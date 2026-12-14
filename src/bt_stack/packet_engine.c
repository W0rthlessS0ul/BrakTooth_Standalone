/*
 * BrakS (Braktooth Standalone)
 * Copyright (c) 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#include "packet_engine.h"
#include "lwbt_shim.h"
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>
#include "esp_bt.h"

#include "web_server.h"
#include "exploits.h"

#define PKT_RING_SIZE 32

typedef struct {
    pkt_source_t src;
    bt_packet_t  pkt;
} bt_pkt_ring_item_t;

static portMUX_TYPE s_mac_spinlock  = portMUX_INITIALIZER_UNLOCKED;
static portMUX_TYPE s_scan_spinlock = portMUX_INITIALIZER_UNLOCKED;

static QueueHandle_t s_hci_rx_queue = NULL;

static bt_pkt_ring_item_t s_pkt_ring[PKT_RING_SIZE];
static volatile uint32_t  s_ring_head = 0;
static volatile uint32_t  s_ring_tail = 0;

static bt_hci_rx_handler_t s_hci_rx_handler  = NULL;
static bt_tx_pre_handler_t  s_tx_pre_handler  = NULL;
static bt_tx_post_handler_t s_tx_post_handler = NULL;
static bt_rx_pre_handler_t  s_rx_pre_handler  = NULL;
static bt_rx_post_handler_t s_rx_post_handler = NULL;

bt_scan_device_t g_scan_devices[50] = {0};
uint16_t         g_scan_device_count = 0;

static void vhci_send_avail_cb(void)
{
}

static int vhci_recv_cb(uint8_t *data, uint16_t len)
{
    packet_engine_dispatch_hci_rx(data, len);
    return 0;
}

static const esp_vhci_host_callback_t s_vhci_cb = {
    .notify_host_send_available = vhci_send_avail_cb,
    .notify_host_recv           = vhci_recv_cb,
};

void packet_engine_init(void)
{
    s_ring_head = 0;
    s_ring_tail = 0;

    if (s_hci_rx_queue == NULL) {
        s_hci_rx_queue = xQueueCreate(16, sizeof(bt_packet_t));
    }

    esp_vhci_host_register_callback(&s_vhci_cb);
    enable_lmp_sniffing = 1;
}

void bt_set_mac_addr(const uint8_t mac[6])
{
    if (!mac) return;

    uint8_t bd_addr_le[6] = {
        mac[5],
        mac[4],
        mac[3],
        mac[2],
        mac[1],
        mac[0]
    };

    volatile uint8_t *bdaddr_ptr = (volatile uint8_t *)co_default_bdaddr;

    portENTER_CRITICAL(&s_mac_spinlock);
    for (int i = 0; i < 6; i++) {
        bdaddr_ptr[i] = bd_addr_le[i];
    }
    portEXIT_CRITICAL(&s_mac_spinlock);
}

int hci_rx(bt_packet_t *pkt, uint32_t timeout_ms)
{
    if (!s_hci_rx_queue || !pkt) return 0;
    TickType_t ticks = (timeout_ms == 0) ? 0 : pdMS_TO_TICKS(timeout_ms);
    if (xQueueReceive(s_hci_rx_queue, pkt, ticks) == pdTRUE) {
        return pkt->len;
    }
    return 0;
}

int rx_pre(bt_packet_t *pkt, uint32_t timeout_ms)
{
    (void)pkt;
    (void)timeout_ms;
    return 0;
}

int rx_post(bt_packet_t *pkt, uint32_t timeout_ms)
{
    (void)pkt;
    (void)timeout_ms;
    return 0;
}

int tx_post(bt_packet_t *pkt, uint32_t timeout_ms)
{
    (void)pkt;
    (void)timeout_ms;
    return 0;
}

void hci_rx_flush(void)
{
    if (s_hci_rx_queue) xQueueReset(s_hci_rx_queue);
}

void rx_pre_flush(void)
{
    s_ring_tail = s_ring_head;
}

void rx_post_flush(void)
{
}

void tx_post_flush(void)
{
    s_ring_tail = s_ring_head;
}

void packet_engine_flush_all(void)
{
    s_ring_tail = s_ring_head;
    if (s_hci_rx_queue) xQueueReset(s_hci_rx_queue);
}

/* ---------------- Hook Handlers Registration ---------------- */

void set_hci_rx_handler(bt_hci_rx_handler_t handler)
{
    s_hci_rx_handler = handler;
}

void set_tx_pre_handler(bt_tx_pre_handler_t handler)
{
    s_tx_pre_handler = handler;
}

void set_tx_post_handler(bt_tx_post_handler_t handler)
{
    s_tx_post_handler = handler;
}

void set_rx_pre_handler(bt_rx_pre_handler_t handler)
{
    s_rx_pre_handler = handler;
}

void set_rx_post_handler(bt_rx_post_handler_t handler)
{
    s_rx_post_handler = handler;
}

void reset_packet_handlers(void)
{
    s_tx_pre_handler  = NULL;
    s_tx_post_handler = NULL;
    s_rx_pre_handler  = NULL;
    s_rx_post_handler = NULL;
    s_hci_rx_handler  = NULL;
}

static inline void IRAM_ATTR ring_push_pkt(pkt_source_t src, const bt_packet_t *pkt)
{
    if (!pkt || pkt->len == 0) return;

    uint32_t head = s_ring_head;
    uint32_t next = (head + 1) & (PKT_RING_SIZE - 1);
    if (next == s_ring_tail) {
        return;
    }

    s_pkt_ring[head].src = src;
    s_pkt_ring[head].pkt = *pkt;
    asm volatile("" ::: "memory");
    s_ring_head = next;
}

pkt_source_t wait_any_pkt(bt_packet_t *pkt, uint32_t timeout_ms)
{
    if (!pkt) return PKT_SRC_NONE;

    TickType_t start = xTaskGetTickCount();
    TickType_t total_ticks = pdMS_TO_TICKS(timeout_ms);

    while (1) {
        uint32_t tail = s_ring_tail;
        if (tail != s_ring_head) {
            pkt_source_t src = s_pkt_ring[tail].src;
            *pkt = s_pkt_ring[tail].pkt;
            asm volatile("" ::: "memory");
            s_ring_tail = (tail + 1) & (PKT_RING_SIZE - 1);
            return src;
        }

        if (timeout_ms == 0 || !(*(volatile bool *)&exploit_active)) {
            return PKT_SRC_NONE;
        }
        if ((xTaskGetTickCount() - start) >= total_ticks) {
            return PKT_SRC_NONE;
        }
        vTaskDelay(1);
    }
}

static inline void IRAM_ATTR build_bt_packet(bt_packet_t *pkt, const uint8_t *data, uint16_t len, const bt_info_t *info)
{
    pkt->len = (len <= sizeof(pkt->data)) ? len : sizeof(pkt->data);
    if (pkt->len > 0) {
        memcpy(pkt->data, data, pkt->len);
    }
    if (info) {
        pkt->info = *info;
    } else {
        memset(&pkt->info, 0, sizeof(pkt->info));
    }
}

/* ---------------- Internal Dispatchers ---------------- */

void packet_engine_dispatch_hci_rx(const uint8_t *pkt_buf, uint16_t len)
{
    if (!pkt_buf || len == 0) return;

    bt_info_t info = {0};
    info.bt_header = 0xFFFFFFFFUL;

    bt_packet_t pkt;
    build_bt_packet(&pkt, pkt_buf, len, &info);

    bt_pkt_log(&pkt, true);
    lwbt_shim_feed_vhci(pkt_buf, len);

    if (s_hci_rx_queue) {
        if (xQueueSend(s_hci_rx_queue, &pkt, 0) != pdTRUE) {
            bt_packet_t dummy;
            xQueueReceive(s_hci_rx_queue, &dummy, 0);
            xQueueSend(s_hci_rx_queue, &pkt, 0);
        }
    }

    if (s_hci_rx_handler) {
        s_hci_rx_handler(&pkt);
    }
}

bt_hook_action_t IRAM_ATTR packet_engine_dispatch_tx_pre(uint8_t *pkt_buf, uint16_t *len, bt_info_t *info)
{
    if (!s_tx_pre_handler || !pkt_buf || !len) {
        return BT_HOOK_PASS;
    }

    bt_packet_t pkt;
    build_bt_packet(&pkt, pkt_buf, *len, info);

    bt_hook_action_t act = s_tx_pre_handler(&pkt);
    if (act == BT_HOOK_PASS || act == BT_HOOK_MODIFIED) {
        uint16_t new_len = (pkt.len <= sizeof(pkt.data)) ? pkt.len : sizeof(pkt.data);
        if (new_len > 0) {
            memcpy(pkt_buf, pkt.data, new_len);
        }
        *len = new_len;
        if (info) {
            *info = pkt.info;
        }
    }
    return act;
}

void IRAM_ATTR packet_engine_dispatch_tx_post(const uint8_t *pkt_buf, uint16_t len, const bt_info_t *info)
{
    if (!pkt_buf || len == 0) return;

    bt_packet_t pkt;
    build_bt_packet(&pkt, pkt_buf, len, info);

    ring_push_pkt(PKT_SRC_TX_POST, &pkt);
    if (s_tx_post_handler) {
        s_tx_post_handler(&pkt);
    }
}

bt_hook_action_t IRAM_ATTR packet_engine_dispatch_rx_pre(uint8_t *pkt_buf, uint16_t *len, bt_info_t *info)
{
    if (!pkt_buf || !len || *len == 0) {
        return BT_HOOK_PASS;
    }

    if (info && !info->is_fhs && !info->is_eir && *len >= 4) {
        if (pkt_buf[1] == 0x03 && pkt_buf[2] == 0xEE && pkt_buf[3] == 0x1D) {
            return BT_HOOK_PASS;
        }
    }

    bt_packet_t pkt;
    build_bt_packet(&pkt, pkt_buf, *len, info);

    if (bt_pkt_is_l2cap(&pkt)) {
        lwbt_shim_feed_l2cap(pkt_buf, *len, bt_pkt_get_llid(&pkt));
    }

    ring_push_pkt(PKT_SRC_RX_PRE, &pkt);

    if (s_rx_pre_handler) {
        bt_hook_action_t act = s_rx_pre_handler(&pkt);
        if (act == BT_HOOK_PASS || act == BT_HOOK_MODIFIED) {
            uint16_t new_len = (pkt.len <= sizeof(pkt.data)) ? pkt.len : sizeof(pkt.data);
            if (new_len > 0) {
                memcpy(pkt_buf, pkt.data, new_len);
            }
            *len = new_len;
        }
        return act;
    }
    return BT_HOOK_PASS;
}

void packet_engine_dispatch_rx_post(const uint8_t *pkt_buf, uint16_t len, const bt_info_t *info)
{
    if (!pkt_buf || len == 0) return;

    if (s_rx_post_handler) {
        bt_packet_t pkt;
        build_bt_packet(&pkt, pkt_buf, len, info);
        s_rx_post_handler(&pkt);
    }
}

/* ---------------- Transmission Helpers ---------------- */

bool tx_send_lmp(const uint8_t *payload, uint16_t len)
{
    if (!payload || len == 0 || len > 17) return false;
    uint8_t raw[2 + 17] = {0};
    acl_header_t *acl_hdr = (acl_header_t *)raw;
    acl_hdr->fields.llid = 3;
    acl_hdr->fields.flow = 1;
    acl_hdr->fields.length = len;
    memcpy(raw + 2, payload, len);
    return internal_custom_send_lmp(raw, len + 2, 0) == 1;
}

bool tx_send_raw(const uint8_t *raw_buf, uint16_t len)
{
    if (!raw_buf || len < 4) return false;
    return custom_send_lmp((uint8_t *)raw_buf, len, 0, 0) == 1;
}

bool tx_send_hci(const uint8_t *raw_buf, uint16_t len)
{
    if (!raw_buf || len < 4) return false;

    bt_info_t info = {0};
    info.bt_header = 0xFFFFFFFFUL;

    bt_packet_t pkt;
    build_bt_packet(&pkt, raw_buf, len, &info);
    bt_pkt_log(&pkt, false);

    esp_vhci_host_send_packet((uint8_t *)raw_buf, len);
    return true;
}

/* ---------------- Helper Inspection Utilities ---------------- */

static size_t log_append_str(char *dst, size_t dst_sz, size_t pos, const char *s)
{
    if (!s || pos >= dst_sz) return pos;
    while (*s && pos + 1 < dst_sz) {
        dst[pos++] = *s++;
    }
    dst[pos] = '\0';
    return pos;
}

static size_t log_append_bytes(char *dst, size_t dst_sz, size_t pos, const char *s, size_t n)
{
    if (!s || pos >= dst_sz) return pos;
    for (size_t i = 0; i < n && s[i] && pos + 1 < dst_sz; i++) {
        dst[pos++] = s[i];
    }
    dst[pos] = '\0';
    return pos;
}

static size_t log_match_arrow(const char *p)
{
    size_t k = 0;
    while (p[k] == ' ') k++;
    if (strncmp(p + k, "<--", 3) == 0 || strncmp(p + k, "-->", 3) == 0) {
        return k + 3;
    }
    return 0;
}

const char *bt_log_colorize(const char *src, char *dst, size_t dst_sz)
{
    if (!src || !dst || dst_sz == 0) return "";

    static const char *ansi_reset     = "\033[0m";
    static const char *ansi_d_rx      = "\033[38;2;63;185;80m";
    static const char *ansi_d_tx      = "\033[38;2;0;191;165m";
    static const char *ansi_s_info    = "\033[1;38;2;88;166;255m";
    static const char *ansi_s_err     = "\033[1;38;2;248;81;73m";
    static const char *ansi_s_vuln    = "\033[1;38;2;63;185;80m";
    static const char *ansi_s_safe    = "\033[1;38;2;139;148;158m";
    static const char *ansi_tone_vuln = "\033[38;2;126;231;135m";
    static const char *ansi_tone_err  = "\033[38;2;255;161;152m";

    static const struct {
        const char *tag;
        size_t len;
        const char *color;
    } protos[] = {
        { "[BrakS]", 7, "\033[1;38;2;208;215;222m" },
        { "[HCI]",   5, "\033[38;2;163;113;247m"   },
        { "[LMP]",   5, "\033[38;2;240;136;62m"    },
        { "[L2CAP]", 7, "\033[38;2;88;166;255m"    },
        { "[SDP]",   5, "\033[38;2;63;185;80m"     },
    };

    size_t pos = 0;
    const char *p = src;
    dst[0] = '\0';

    while (*p == ' ') {
        pos = log_append_bytes(dst, dst_sz, pos, p++, 1);
    }

    for (size_t i = 0; i < sizeof(protos) / sizeof(protos[0]); i++) {
        bool match = true;
        for (size_t j = 0; j < protos[i].len; j++) {
            char a = p[j];
            char b = protos[i].tag[j];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (b >= 'A' && b <= 'Z') b += 32;
            if (a != b) {
                match = false;
                break;
            }
        }
        if (match) {
            const char *tag_color = protos[i].color;
            const char *after_tag = p + protos[i].len;
            size_t mod_len = 0;

            if (after_tag[0] == '[' && after_tag[2] == ']' &&
                (after_tag[1] == '*' || after_tag[1] == '!' || after_tag[1] == '+' || after_tag[1] == '-')) {
                switch (after_tag[1]) {
                    case '*': tag_color = ansi_s_info; break;
                    case '!': tag_color = ansi_s_err;  break;
                    case '+': tag_color = ansi_s_vuln; break;
                    case '-': tag_color = ansi_s_safe; break;
                }
                mod_len = 3;
            }

            size_t arrow_span = log_match_arrow(after_tag + mod_len);
            pos = log_append_str(dst, dst_sz, pos, tag_color);
            pos = log_append_bytes(dst, dst_sz, pos, p, protos[i].len);
            if (arrow_span > 0) {
                pos = log_append_bytes(dst, dst_sz, pos, after_tag + mod_len, arrow_span);
            }
            pos = log_append_str(dst, dst_sz, pos, ansi_reset);
            p = after_tag + mod_len + arrow_span;

            if (mod_len > 0 && *p != ' ' && *p != '\0' && *p != '\r' && *p != '\n') {
                pos = log_append_bytes(dst, dst_sz, pos, " ", 1);
            }
            break;
        }
    }

    while (*p == ' ') {
        pos = log_append_bytes(dst, dst_sz, pos, p++, 1);
    }

    if ((strncmp(p, "RX", 2) == 0 || strncmp(p, "TX", 2) == 0) && p[2] == ' ') {
        size_t arrow_len = log_match_arrow(p + 2);
        if (arrow_len > 0) {
            const char *dir_color = (p[0] == 'R') ? ansi_d_rx : ansi_d_tx;
            size_t span = 2 + arrow_len;
            pos = log_append_str(dst, dst_sz, pos, dir_color);
            pos = log_append_bytes(dst, dst_sz, pos, p, span);
            pos = log_append_str(dst, dst_sz, pos, ansi_reset);
            p += span;
        }
    }

    const char *tone = NULL;
    while (*p) {
        if (*p == '\r' || *p == '\n') {
            if (tone) {
                pos = log_append_str(dst, dst_sz, pos, ansi_reset);
                tone = NULL;
            }
            pos = log_append_bytes(dst, dst_sz, pos, p++, 1);
            continue;
        }

        if (p[0] == '[' && p[2] == ']' &&
            (p[1] == '*' || p[1] == '!' || p[1] == '+' || p[1] == '-')) {
            const char *sc = ansi_s_info;
            if (p[1] == '!') {
                sc = ansi_s_err;
                if (!tone) tone = ansi_tone_err;
            } else if (p[1] == '+') {
                sc = ansi_s_vuln;
                tone = ansi_tone_vuln;
            } else if (p[1] == '-') {
                sc = ansi_s_safe;
            }

            size_t span = 3 + log_match_arrow(p + 3);
            pos = log_append_str(dst, dst_sz, pos, sc);
            pos = log_append_bytes(dst, dst_sz, pos, p, span);
            pos = log_append_str(dst, dst_sz, pos, ansi_reset);
            if (tone) {
                pos = log_append_str(dst, dst_sz, pos, tone);
            }
            p += span;
            continue;
        }

        pos = log_append_bytes(dst, dst_sz, pos, p++, 1);
    }

    if (tone) {
        log_append_str(dst, dst_sz, pos, ansi_reset);
    }

    return dst;
}

void bt_log_out(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    web_log_vpush(fmt, args);
    va_end(args);
}

void bt_pkt_log(const bt_packet_t *pkt, bool is_rx)
{
    if (bt_pkt_is_hci(pkt)) {
        if (pkt->data[0] == 0x01 && pkt->len >= 4) {
            uint16_t opcode = (uint16_t)pkt->data[1] | ((uint16_t)pkt->data[2] << 8);
            bt_log_out("[HCI] %s %s (0x%04X)\n",
                       is_rx ? "RX <--" : "TX -->",
                       hci_cmd_to_str(opcode),
                       opcode);
        } else if (pkt->data[0] == 0x04 && pkt->len >= 3) {
            uint8_t evt = pkt->data[1];
            if (evt == 0x0E && pkt->len >= 7) {
                uint16_t op = (uint16_t)pkt->data[4] | ((uint16_t)pkt->data[5] << 8);
                bt_log_out("[HCI] %s %s (%s, st=0x%02X)\n",
                           is_rx ? "RX <--" : "TX -->",
                           hci_evt_to_str(evt),
                           hci_cmd_to_str(op),
                           pkt->data[6]);
            } else if (evt == 0x0F && pkt->len >= 7) {
                uint16_t op = (uint16_t)pkt->data[5] | ((uint16_t)pkt->data[6] << 8);
                bt_log_out("[HCI] %s %s (%s, st=0x%02X)\n",
                           is_rx ? "RX <--" : "TX -->",
                           hci_evt_to_str(evt),
                           hci_cmd_to_str(op),
                           pkt->data[3]);
            } else {
                bt_log_out("[HCI] %s %s (0x%02X)\n",
                           is_rx ? "RX <--" : "TX -->",
                           hci_evt_to_str(evt),
                           evt);
            }
        }
    }
    else if (pkt && pkt->info.is_fhs) {
        bt_log_out("[Baseband] %s FHS\n", is_rx ? "RX <--" : "TX -->");
    }
    else if (bt_pkt_is_sdp(pkt, is_rx)) {
        uint8_t pdu = bt_pkt_get_sdp_pdu(pkt);
        bt_log_out("[SDP] %s %s\n", is_rx ? "RX <--" : "TX -->", sdp_pdu_to_str(pdu));
    }
    else if (bt_pkt_is_l2cap(pkt)) {
        uint8_t opcode = bt_pkt_get_l2cap_opcode(pkt);
        bt_log_out("[L2CAP] %s %s\n", is_rx ? "RX <--" : "TX -->", l2cap_opcode_to_str(opcode));
    }
    else if (bt_pkt_is_lmp(pkt)) {
        uint8_t opcode = bt_pkt_get_opcode(pkt);
        uint8_t ext_opcode = (opcode == 127) ? bt_pkt_get_ext_opcode(pkt) : 0;
        bool tid = pkt->data[0] & 0x01;

        bt_log_out("[LMP] %s %s|(%s)\n",
                   is_rx ? "RX <--" : "TX -->",
                   (opcode == 127) ? lmp_ext_opcode_to_str(ext_opcode) : lmp_opcode_to_str(opcode),
                   tid ? "S" : "M");
    }
}

void uint32_to_bytes(uint32_t value, uint8_t bytes[4]) {
    bytes[0] = (uint8_t)(value & 0xFF);
    bytes[1] = (uint8_t)((value >> 8) & 0xFF);
    bytes[2] = (uint8_t)((value >> 16) & 0xFF);
    bytes[3] = (uint8_t)((value >> 24) & 0xFF);
}

uint32_t bytes_to_uint32(const uint8_t bytes[4]) {
    return ((uint32_t)bytes[0]) |
           ((uint32_t)bytes[1] << 8) |
           ((uint32_t)bytes[2] << 16) |
           ((uint32_t)bytes[3] << 24);
}

void bt_scan_clear(void)
{
    portENTER_CRITICAL(&s_scan_spinlock);
    memset(g_scan_devices, 0, sizeof(g_scan_devices));
    g_scan_device_count = 0;
    portEXIT_CRITICAL(&s_scan_spinlock);
}

static void parse_eir_name(const uint8_t *eir, uint16_t eir_len, char *out_name, size_t out_sz)
{
    if (!out_name || out_sz == 0) return;
    out_name[0] = '\0';

    uint16_t pos = 0;
    while (pos < eir_len) {
        uint8_t field_len = eir[pos];
        if (field_len == 0 || pos + 1 + field_len > eir_len) break;

        uint8_t type = eir[pos + 1];
        if (type == 0x08 || type == 0x09) {
            size_t copy_len = field_len - 1;
            if (copy_len >= out_sz) copy_len = out_sz - 1;
            memcpy(out_name, &eir[pos + 2], copy_len);
            out_name[copy_len] = '\0';
            if (type == 0x09) return;
        }
        pos += 1 + field_len;
    }
}

static bool bt_scan_upsert(const uint8_t mac_le[6], uint32_t cod, int8_t rssi, const char *name, uint16_t *out_idx)
{
    uint8_t mac_be[6] = {
        mac_le[5], mac_le[4], mac_le[3],
        mac_le[2], mac_le[1], mac_le[0]
    };

    portENTER_CRITICAL(&s_scan_spinlock);

    for (uint16_t i = 0; i < g_scan_device_count; i++) {
        if (memcmp(g_scan_devices[i].mac, mac_be, 6) == 0) {
            g_scan_devices[i].cod = cod;
            if (rssi != -127) g_scan_devices[i].rssi = rssi;

            bool got_new_name = (g_scan_devices[i].name[0] == '\0' && name && name[0] != '\0');
            if (name && name[0] != '\0') {
                strncpy(g_scan_devices[i].name, name, sizeof(g_scan_devices[i].name) - 1);
                g_scan_devices[i].name[sizeof(g_scan_devices[i].name) - 1] = '\0';
            }
            if (out_idx) *out_idx = i;
            portEXIT_CRITICAL(&s_scan_spinlock);
            return got_new_name;
        }
    }

    if (g_scan_device_count < 50) {
        uint16_t idx = g_scan_device_count++;
        bt_scan_device_t *dev = &g_scan_devices[idx];
        memcpy(dev->mac, mac_be, 6);
        dev->cod = cod;
        dev->rssi = rssi;
        dev->name[0] = '\0';
        if (name && name[0] != '\0') {
            strncpy(dev->name, name, sizeof(dev->name) - 1);
            dev->name[sizeof(dev->name) - 1] = '\0';
        }
        if (out_idx) *out_idx = idx;
        portEXIT_CRITICAL(&s_scan_spinlock);
        return true;
    }

    portEXIT_CRITICAL(&s_scan_spinlock);
    return false;
}

bool bt_scan_process_packet(bt_packet_t *pkt)
{
    if (!bt_pkt_is_hci(pkt) || pkt->len < 4 || pkt->data[0] != 0x04) return false;

    uint8_t evt_code = pkt->data[1];
    uint16_t idx = 0;
    bool added_any = false;

    if (evt_code == 0x02) {
        uint8_t n = pkt->data[3];
        if (pkt->len < 4 + n * 14) return false;

        for (uint8_t i = 0; i < n; i++) {
            const uint8_t *mac_le = &pkt->data[4 + i * 6];
            const uint8_t *cod_p  = &pkt->data[4 + n * 9 + i * 3];
            uint32_t cod = (uint32_t)cod_p[0] | ((uint32_t)cod_p[1] << 8) | ((uint32_t)cod_p[2] << 16);

            if (bt_scan_upsert(mac_le, cod, -127, NULL, &idx)) {
                added_any = true;
                bt_log_out("[BrakS] MAC: %02X:%02X:%02X:%02X:%02X:%02X | Name: %s | CoD: %06X | RSSI: %d\n",
                           g_scan_devices[idx].mac[0], g_scan_devices[idx].mac[1], g_scan_devices[idx].mac[2],
                           g_scan_devices[idx].mac[3], g_scan_devices[idx].mac[4], g_scan_devices[idx].mac[5],
                           g_scan_devices[idx].name[0] ? g_scan_devices[idx].name : "Unknown",
                           g_scan_devices[idx].cod, g_scan_devices[idx].rssi);
            }
        }
    }
    else if (evt_code == 0x22) {
        uint8_t n = pkt->data[3];
        if (pkt->len < 4 + n * 14) return false;

        for (uint8_t i = 0; i < n; i++) {
            const uint8_t *mac_le = &pkt->data[4 + i * 6];
            const uint8_t *cod_p  = &pkt->data[4 + n * 8 + i * 3];
            uint32_t cod = (uint32_t)cod_p[0] | ((uint32_t)cod_p[1] << 8) | ((uint32_t)cod_p[2] << 16);
            int8_t rssi  = (int8_t)pkt->data[4 + n * 13 + i];

            if (bt_scan_upsert(mac_le, cod, rssi, NULL, &idx)) {
                added_any = true;
                bt_log_out("[BrakS] MAC: %02X:%02X:%02X:%02X:%02X:%02X | Name: %s | CoD: %06X | RSSI: %d\n",
                           g_scan_devices[idx].mac[0], g_scan_devices[idx].mac[1], g_scan_devices[idx].mac[2],
                           g_scan_devices[idx].mac[3], g_scan_devices[idx].mac[4], g_scan_devices[idx].mac[5],
                           g_scan_devices[idx].name[0] ? g_scan_devices[idx].name : "Unknown",
                           g_scan_devices[idx].cod, g_scan_devices[idx].rssi);
            }
        }
    }
    else if (evt_code == 0x2F && pkt->len >= 18) {
        const uint8_t *mac_le = &pkt->data[4];
        const uint8_t *cod_p  = &pkt->data[12];
        uint32_t cod = (uint32_t)cod_p[0] | ((uint32_t)cod_p[1] << 8) | ((uint32_t)cod_p[2] << 16);
        int8_t rssi  = (int8_t)pkt->data[17];

        char name[32];
        parse_eir_name(&pkt->data[18], pkt->len - 18, name, sizeof(name));

        if (bt_scan_upsert(mac_le, cod, rssi, name, &idx)) {
            added_any = true;
            bt_log_out("[BrakS] MAC: %02X:%02X:%02X:%02X:%02X:%02X | Name: %s | CoD: %06X | RSSI: %d\n",
                       g_scan_devices[idx].mac[0], g_scan_devices[idx].mac[1], g_scan_devices[idx].mac[2],
                       g_scan_devices[idx].mac[3], g_scan_devices[idx].mac[4], g_scan_devices[idx].mac[5],
                       g_scan_devices[idx].name[0] ? g_scan_devices[idx].name : "Unknown",
                       g_scan_devices[idx].cod, g_scan_devices[idx].rssi);
        }
    }

    return added_any;
}

uint8_t IRAM_ATTR bt_pkt_get_llid(const bt_packet_t *pkt)
{
    if (!pkt) return 0;
    return (pkt->info.bt_header >> 16) & 0x03;
}

bool IRAM_ATTR bt_pkt_is_hci(const bt_packet_t *pkt)
{
    if (!pkt || pkt->len < 3) return false;
    return pkt->info.bt_header == 0xFFFFFFFFUL;
}

bool IRAM_ATTR bt_pkt_is_lmp(const bt_packet_t *pkt)
{
    if (!pkt || pkt->len == 0 || pkt->info.is_fhs || pkt->info.is_eir || bt_pkt_is_hci(pkt)) {
        return false;
    }
    uint8_t llid = bt_pkt_get_llid(pkt);
    return (llid == 3) || (pkt->info.bt_header == 0);
}

bool IRAM_ATTR bt_pkt_is_l2cap(const bt_packet_t *pkt)
{
    if (!pkt || pkt->len == 0 || pkt->info.is_fhs || pkt->info.is_eir) {
        return false;
    }
    uint8_t llid = bt_pkt_get_llid(pkt);
    return (llid == 2) || (llid == 1);
}

bool IRAM_ATTR bt_pkt_is_sdp(const bt_packet_t *pkt, bool is_rx)
{
    static uint16_t sdp_rx_cid = 0;
    static uint16_t sdp_tx_cid = 0;
    static uint8_t  sdp_req_id = 0;

    if (!bt_pkt_is_l2cap(pkt) || pkt->len < 4) {
        return false;
    }

    uint8_t  llid = bt_pkt_get_llid(pkt);
    uint16_t cid  = (uint16_t)pkt->data[2] | ((uint16_t)pkt->data[3] << 8);

    if (llid == 2 && cid == 0x0001 && pkt->len >= 12) {
        uint8_t code = pkt->data[4];
        uint8_t id   = pkt->data[5];

        if (code == 0x02) {
            uint16_t psm  = (uint16_t)pkt->data[8]  | ((uint16_t)pkt->data[9] << 8);
            uint16_t scid = (uint16_t)pkt->data[10] | ((uint16_t)pkt->data[11] << 8);
            if (psm == 0x0001) {
                sdp_rx_cid = 0;
                sdp_tx_cid = 0;
                sdp_req_id = id;
                if (is_rx) sdp_tx_cid = scid;
                else       sdp_rx_cid = scid;
            }
        } else if (code == 0x03 && id == sdp_req_id && pkt->len >= 14) {
            uint16_t dcid   = (uint16_t)pkt->data[8]  | ((uint16_t)pkt->data[9] << 8);
            uint16_t result = (uint16_t)pkt->data[12] | ((uint16_t)pkt->data[13] << 8);
            if (result == 0x0000) {
                if (is_rx) sdp_tx_cid = dcid;
                else       sdp_rx_cid = dcid;
            }
        } else if (code == 0x06) {
            uint16_t dcid = (uint16_t)pkt->data[8]  | ((uint16_t)pkt->data[9] << 8);
            uint16_t scid = (uint16_t)pkt->data[10] | ((uint16_t)pkt->data[11] << 8);
            if (dcid == sdp_rx_cid || dcid == sdp_tx_cid ||
                scid == sdp_rx_cid || scid == sdp_tx_cid) {
                sdp_rx_cid = 0;
                sdp_tx_cid = 0;
            }
        }
        return false;
    }

    uint16_t target_cid = is_rx ? sdp_rx_cid : sdp_tx_cid;
    return (target_cid != 0) && (cid == target_cid);
}

uint8_t IRAM_ATTR bt_pkt_get_sdp_pdu(const bt_packet_t *pkt)
{
    if (!pkt || pkt->len < 5 || bt_pkt_get_llid(pkt) != 2) {
        return 0xFF;
    }
    return pkt->data[4];
}

uint8_t IRAM_ATTR bt_pkt_get_l2cap_opcode(const bt_packet_t *pkt)
{
    if (!bt_pkt_is_l2cap(pkt)) {
        return 0xFF;
    }
    return pkt->data[4];
}

uint8_t IRAM_ATTR bt_pkt_get_opcode(const bt_packet_t *pkt)
{
    if (!pkt || pkt->len < 1 || pkt->info.is_fhs || pkt->info.is_eir) {
        return 0xFF;
    }
    return (pkt->data[0] >> 1) & 0x7F;
}

uint8_t IRAM_ATTR bt_pkt_get_ext_opcode(const bt_packet_t *pkt)
{
    if (!pkt || pkt->len < 2 || pkt->info.is_fhs || pkt->info.is_eir) {
        return 0xFF;
    }
    return pkt->data[1];
}

const char *hci_cmd_to_str(uint16_t opcode)
{
    switch (opcode) {
        case 0x0401: return "HCI_Inquiry";
        case 0x0402: return "HCI_Inquiry_Cancel";
        case 0x0405: return "HCI_Create_Connection";
        case 0x0406: return "HCI_Disconnect";
        case 0x0408: return "HCI_Create_Connection_Cancel";
        case 0x0409: return "HCI_Accept_Connection_Request";
        case 0x040A: return "HCI_Reject_Connection_Request";
        case 0x040B: return "HCI_Link_Key_Request_Reply";
        case 0x040D: return "HCI_PIN_Code_Request_Reply";
        case 0x0419: return "HCI_Remote_Name_Request";
        case 0x041B: return "HCI_Read_Remote_Supported_Features";
        case 0x041D: return "HCI_Read_Remote_Version_Information";
        case 0x042B: return "HCI_IO_Capability_Request_Reply";
        case 0x0C01: return "HCI_Set_Event_Mask";
        case 0x0C03: return "HCI_Reset";
        case 0x0C05: return "HCI_Set_Event_Filter";
        case 0x0C13: return "HCI_Write_Local_Name";
        case 0x0C1A: return "HCI_Write_Scan_Enable";
        case 0x0C24: return "HCI_Write_Class_Of_Device";
        case 0x0C45: return "HCI_Write_Inquiry_Mode";
        case 0x0C52: return "HCI_Write_Extended_Inquiry_Response";
        case 0x0C56: return "HCI_Write_Simple_Pairing_Mode";
        case 0x1001: return "HCI_Read_Local_Version_Information";
        case 0x1009: return "HCI_Read_BD_ADDR";
        default:     return "HCI_CMD_UNKNOWN";
    }
}

const char *hci_evt_to_str(uint8_t evt_code)
{
    switch (evt_code) {
        case 0x01: return "Inquiry_Complete";
        case 0x02: return "Inquiry_Result";
        case 0x03: return "Connection_Complete";
        case 0x04: return "Connection_Request";
        case 0x05: return "Disconnection_Complete";
        case 0x06: return "Authentication_Complete";
        case 0x07: return "Remote_Name_Request_Complete";
        case 0x08: return "Encryption_Change";
        case 0x0B: return "Read_Remote_Supported_Features_Complete";
        case 0x0C: return "Read_Remote_Version_Information_Complete";
        case 0x0E: return "Command_Complete";
        case 0x0F: return "Command_Status";
        case 0x10: return "Hardware_Error";
        case 0x13: return "Number_Of_Completed_Packets";
        case 0x17: return "Link_Key_Request";
        case 0x18: return "Link_Key_Notification";
        case 0x22: return "Inquiry_Result_with_RSSI";
        case 0x2F: return "Extended_Inquiry_Result";
        case 0x31: return "IO_Capability_Request";
        case 0x32: return "IO_Capability_Response";
        case 0x36: return "Simple_Pairing_Complete";
        default:   return "HCI_EVT_UNKNOWN";
    }
}

const char *sdp_pdu_to_str(uint8_t pdu_id)
{
    switch (pdu_id) {
        case 0x01: return "SDP_Error_Rsp";
        case 0x02: return "SDP_ServiceSearch_Req";
        case 0x03: return "SDP_ServiceSearch_Rsp";
        case 0x04: return "SDP_ServiceAttribute_Req";
        case 0x05: return "SDP_ServiceAttribute_Rsp";
        case 0x06: return "SDP_ServiceSearchAttribute_Req";
        case 0x07: return "SDP_ServiceSearchAttribute_Rsp";
        default:   return "SDP_UNKNOWN";
    }
}

const char *l2cap_opcode_to_str(uint8_t opcode)
{
    switch (opcode) {
        case 0x01: return "Command_Reject";
        case 0x02: return "Connection_Req";
        case 0x03: return "Connection_Rsp";
        case 0x04: return "Configure_Req";
        case 0x05: return "Configure_Rsp";
        case 0x06: return "Disconnection_Req";
        case 0x07: return "Disconnection_Rsp";
        case 0x08: return "Echo_Req";
        case 0x09: return "Echo_Rsp";
        case 0x0A: return "Information_Req";
        case 0x0B: return "Information_Rsp";
        default:   return "Sig_Unknown";
    }
}

const char *lmp_opcode_to_str(uint8_t opcode)
{
    switch (opcode) {
        case 1:   return "LMP_name_req";
        case 2:   return "LMP_name_res";
        case 3:   return "LMP_accepted";
        case 4:   return "LMP_not_accepted";
        case 5:   return "LMP_clkoffset_req";
        case 6:   return "LMP_clkoffset_res";
        case 7:   return "LMP_detach";
        case 8:   return "LMP_in_rand";
        case 9:   return "LMP_comb_key";
        case 10:  return "LMP_unit_key";
        case 11:  return "LMP_au_rand";
        case 12:  return "LMP_sres";
        case 13:  return "LMP_temp_rand";
        case 14:  return "LMP_temp_key";
        case 15:  return "LMP_encryption_mode_req";
        case 16:  return "LMP_encryption_key_size_req";
        case 17:  return "LMP_start_encryption_req";
        case 18:  return "LMP_stop_encryption_req";
        case 19:  return "LMP_switch_req";
        case 20:  return "LMP_hold";
        case 21:  return "LMP_hold_req";
        case 22:  return "LMP_sniff";
        case 23:  return "LMP_sniff_req";
        case 24:  return "LMP_unsniff_req";
        case 25:  return "LMP_park_req";
        case 26:  return "LMP_park";
        case 27:  return "LMP_set_broadcast_scan_window";
        case 28:  return "LMP_modify_beacon";
        case 29:  return "LMP_unpark_BD_ADDR_req";
        case 30:  return "LMP_unpark_PM_ADDR_req";
        case 31:  return "LMP_incr_power_req";
        case 32:  return "LMP_decr_power_req";
        case 33:  return "LMP_max_power";
        case 34:  return "LMP_min_power";
        case 35:  return "LMP_auto_rate";
        case 36:  return "LMP_preferred_rate";
        case 37:  return "LMP_version_req";
        case 38:  return "LMP_version_res";
        case 39:  return "LMP_features_req";
        case 40:  return "LMP_features_res";
        case 41:  return "LMP_quality_of_service";
        case 42:  return "LMP_quality_of_service_req";
        case 43:  return "LMP_sco_link_req";
        case 44:  return "LMP_remove_sco_link_req";
        case 45:  return "LMP_max_slot";
        case 46:  return "LMP_max_slot_req";
        case 47:  return "LMP_timing_accuracy_req";
        case 48:  return "LMP_timing_accuracy_res";
        case 49:  return "LMP_setup_complete";
        case 50:  return "LMP_use_semi_permanent_key";
        case 51:  return "LMP_host_connection_req";
        case 52:  return "LMP_slot_offset";
        case 53:  return "LMP_page_mode_req";
        case 54:  return "LMP_page_scan_mode_req";
        case 55:  return "LMP_supervision_timeout";
        case 56:  return "LMP_test_activate";
        case 57:  return "LMP_test_control";
        case 58:  return "LMP_encryption_key_size_mask_req";
        case 59:  return "LMP_encryption_key_size_mask_res";
        case 60:  return "LMP_set_AFH";
        case 61:  return "LMP_encapsulated_header";
        case 62:  return "LMP_encapsulated_payload";
        case 63:  return "LMP_simple_pairing_confirm";
        case 64:  return "LMP_simple_pairing_number";
        case 65:  return "LMP_DHkey_check";
        case 66:  return "LMP_pause_encryption_aes_req";
        case 67:  return "LMP_resume_encryption_aes_req";
        case 124: return "LMP_escape_1";
        case 125: return "LMP_escape_2";
        case 126: return "LMP_escape_3";
        case 127: return "LMP_escape_4 (extended)";
        default:  return "LMP_UNKNOWN";
    }
}

const char *lmp_ext_opcode_to_str(uint8_t ext_opcode)
{
    switch (ext_opcode) {
        case 1:   return "LMP_accepted_ext";
        case 2:   return "LMP_not_accepted_ext";
        case 3:   return "LMP_features_req_ext";
        case 4:   return "LMP_features_res_ext";
        case 5:   return "LMP_clk_adj";
        case 6:   return "LMP_clk_adj_ack";
        case 7:   return "LMP_clk_adj_req";
        case 8:   return "LMP_reserved_8";
        case 9:   return "LMP_reserved_9";
        case 10:  return "LMP_reserved_10";
        case 11:  return "LMP_packet_type_table_req";
        case 12:  return "LMP_eSCO_link_req";
        case 13:  return "LMP_remove_eSCO_link_req";
        case 14:  return "LMP_reserved_14";
        case 15:  return "LMP_reserved_15";
        case 16:  return "LMP_channel_classification_req";
        case 17:  return "LMP_channel_classification";
        case 18:  return "LMP_reserved_18";
        case 19:  return "LMP_reserved_19";
        case 20:  return "LMP_reserved_20";
        case 21:  return "LMP_sniff_subrating_req";
        case 22:  return "LMP_sniff_subrating_res";
        case 23:  return "LMP_pause_encryption_req";
        case 24:  return "LMP_resume_encryption_req";
        case 25:  return "LMP_IO_capability_req";
        case 26:  return "LMP_IO_capability_res";
        case 27:  return "LMP_numeric_comparison_failed";
        case 28:  return "LMP_passkey_failed";
        case 29:  return "LMP_OOB_failed";
        case 30:  return "LMP_keypress_notification";
        case 31:  return "LMP_power_control_req";
        case 32:  return "LMP_power_control_res";
        case 33:  return "LMP_ping_req";
        case 34:  return "LMP_ping_res";
        case 35:  return "LMP_SAM_set_type0";
        case 36:  return "LMP_SAM_define_map";
        case 37:  return "LMP_SAM_switch";
        default:  return "LMP_EXT_UNKNOWN";
    }
}