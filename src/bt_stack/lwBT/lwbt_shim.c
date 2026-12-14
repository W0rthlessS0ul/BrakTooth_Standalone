/*
 * BrakS (Braktooth Standalone) - lwBT Compatibility Shim
 * Copyright (c) 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#include "lwbt_shim.h"
#include "lwbt_core.h"
#include <esp_bt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/semphr.h>
#include <freertos/task.h>
#include <stdlib.h>

#include "packet_engine.h"

#define PBUF_HEADROOM     32
#define VHCI_RX_QUEUE_LEN 24
#define VHCI_MAX_PKT_SIZE 360

typedef struct {
    uint16_t len;
    uint8_t  data[VHCI_MAX_PKT_SIZE];
} vhci_rx_item_t;

static SemaphoreHandle_t s_conn_sem = NULL;
static QueueHandle_t     s_vhci_rx_q   = NULL;
static SemaphoreHandle_t s_sdp_done_sem = NULL;
static uint16_t          s_acl_handle  = 0x0080;
static bool              s_acl_active  = false;
static struct bd_addr    s_peer_bdaddr = {0};

static uint8_t s_spp_sdp_record_bytes[] = {
    0x35, 0x08, 0x09, 0x00, 0x00, 0x0A, 0x00, 0x01, 0x00, 0x01,
    0x35, 0x08, 0x09, 0x00, 0x01, 0x35, 0x03, 0x19, 0x11, 0x01,
    0x35, 0x08, 0x09, 0x00, 0x05, 0x35, 0x03, 0x19, 0x10, 0x02
};

void *lwbt_memp_malloc(lwbt_memp_t type)
{
    size_t sz = 0;
    switch (type) {
        case MEMP_L2CAP_PCB:        sz = sizeof(struct l2cap_pcb); break;
        case MEMP_L2CAP_PCB_LISTEN: sz = sizeof(struct l2cap_pcb_listen); break;
        case MEMP_L2CAP_SIG:        sz = sizeof(struct l2cap_sig); break;
        case MEMP_L2CAP_SEG:        sz = sizeof(struct l2cap_seg); break;
        case MEMP_SDP_PCB:          sz = sizeof(struct sdp_pcb); break;
        case MEMP_SDP_RECORD:       sz = sizeof(struct sdp_record); break;
        default: return NULL;
    }
    return calloc(1, sz);
}

void lwbt_memp_free(lwbt_memp_t type, void *mem)
{
    (void)type;
    free(mem);
}

struct lwbt_pbuf *lwbt_pbuf_alloc(pbuf_layer layer, u16_t length, pbuf_type type)
{
    (void)layer; (void)type;
    struct lwbt_pbuf *p = (struct lwbt_pbuf *)calloc(1, sizeof(struct pbuf));
    if (!p) return NULL;

    u16_t total = length + PBUF_HEADROOM;
    p->buf_base = (u8_t *)calloc(1, total);
    if (!p->buf_base) {
        free(p);
        return NULL;
    }
    p->alloc_size = total;
    p->payload    = p->buf_base + PBUF_HEADROOM;
    p->len        = length;
    p->tot_len    = length;
    p->ref        = 1;
    p->next       = NULL;
    return p;
}

u8_t lwbt_pbuf_free(struct lwbt_pbuf *p)
{
    u8_t count = 0;
    while (p != NULL) {
        struct lwbt_pbuf *next = p->next;
        if (--p->ref == 0) {
            free(p->buf_base);
            free(p);
            count++;
        } else {
            break;
        }
        p = next;
    }
    return count;
}

u8_t lwbt_pbuf_header(struct lwbt_pbuf *p, s16_t header_size_increment)
{
    if (!p) return 1;
    u8_t *new_payload = (u8_t *)p->payload - header_size_increment;
    if (new_payload < p->buf_base || new_payload > p->buf_base + p->alloc_size) {
        return 1;
    }
    p->payload  = new_payload;
    p->len     += header_size_increment;
    p->tot_len += header_size_increment;
    return 0;
}

void lwbt_pbuf_realloc(struct lwbt_pbuf *p, u16_t new_len)
{
    if (!p || new_len >= p->tot_len) return;
    u16_t shrink = p->tot_len - new_len;
    p->tot_len = new_len;
    if (p->len >= shrink) p->len -= shrink;
}

void lwbt_pbuf_chain(struct lwbt_pbuf *h, struct lwbt_pbuf *t)
{
    if (!h || !t) return;
    struct lwbt_pbuf *cur = h;
    while (cur->next != NULL) {
        cur->tot_len += t->tot_len;
        cur = cur->next;
    }
    cur->tot_len += t->tot_len;
    cur->next = t;
    t->ref++;
}

struct lwbt_pbuf *lwbt_pbuf_dechain(struct lwbt_pbuf *p)
{
    if (!p || !p->next) return NULL;
    struct lwbt_pbuf *q = p->next;
    p->next = NULL;
    p->tot_len = p->len;
    return q;
}

u16_t lp_pdu_maxsize(void)
{
    return 250;
}

u8_t lp_is_connected(struct bd_addr *bdaddr)
{
    return (s_acl_active && bd_addr_cmp(bdaddr, &s_peer_bdaddr)) ? 1 : 0;
}

err_t lp_connect_req(struct bd_addr *bdaddr, u8_t role_switch)
{
    (void)bdaddr; (void)role_switch;
    return ERR_OK;
}

err_t lp_write_flush_timeout(struct bd_addr *bdaddr, u16_t flushto)
{
    (void)bdaddr; (void)flushto;
    return ERR_OK;
}

err_t lp_acl_write(struct bd_addr *bdaddr, struct lwbt_pbuf *p, u16_t len, u8_t pb)
{
    (void)bdaddr;
    if (!p || len == 0 || len + 5 > VHCI_MAX_PKT_SIZE) return ERR_BUF;

    uint8_t hci_acl[VHCI_MAX_PKT_SIZE];
    hci_acl[0] = 0x02;
    uint8_t hci_pb = (pb == L2CAP_ACL_CONT) ? 0x01 : 0x02;
    hci_acl[1] = (uint8_t)(s_acl_handle & 0xFF);
    hci_acl[2] = (uint8_t)(((s_acl_handle >> 8) & 0x0F) | (hci_pb << 4));
    hci_acl[3] = (uint8_t)(len & 0xFF);
    hci_acl[4] = (uint8_t)((len >> 8) & 0xFF);

    uint16_t copied = 0;
    for (struct lwbt_pbuf *q = p; q != NULL && copied < len; q = q->next) {
        uint16_t chunk = (q->len <= (len - copied)) ? q->len : (len - copied);
        memcpy(&hci_acl[5 + copied], q->payload, chunk);
        copied += chunk;
    }

    log_to_engine(&hci_acl[5], copied, hci_pb, false);

    for (int i = 0; i < 30; i++) {
        if (esp_vhci_host_check_send_available()) {
            esp_vhci_host_send_packet(hci_acl, 5 + copied);
            return ERR_OK;
        }
        vTaskDelay(pdMS_TO_TICKS(1));
    }
    return ERR_MEM;
}

static err_t on_incoming_sdp_l2cap_conn(void *arg, struct l2cap_pcb *pcb, err_t err)
{
    (void)arg; (void)err;
    l2cap_recv(pcb, sdp_recv);
    return ERR_OK;
}

static err_t on_out_sdp_l2cap_disconn_cfm(void *arg, struct l2cap_pcb *pcb)
{
    (void)arg;
    l2cap_close(pcb);
    if (s_sdp_done_sem) xSemaphoreGive(s_sdp_done_sem);
    return ERR_OK;
}

static void on_sdp_attributes_searched(void *arg, struct sdp_pcb *sdppcb, u16_t attribl_bc, struct lwbt_pbuf *p)
{
    (void)arg; (void)attribl_bc; (void)p;
    struct l2cap_pcb *lpcb = sdppcb->l2cappcb;
    sdp_free(sdppcb);
    if (lpcb) {
        l2ca_disconnect_req(lpcb, on_out_sdp_l2cap_disconn_cfm);
    }
}

static err_t on_out_sdp_l2cap_conn_cfm(void *arg, struct l2cap_pcb *lpcb, u16_t result, u16_t status)
{
    (void)arg; (void)status;
    if (result != L2CAP_CONN_SUCCESS) {
        l2cap_close(lpcb);
        if (s_sdp_done_sem) xSemaphoreGive(s_sdp_done_sem);
        return ERR_CONN;
    }

    l2cap_recv(lpcb, sdp_recv);

    struct sdp_pcb *sdppcb = sdp_new(lpcb);
    if (!sdppcb) return ERR_MEM;

    static u8_t ssp[]     = { 0x35, 0x03, 0x19, 0x10, 0x02 };
    static u8_t attrids[] = { 0x35, 0x05, 0x0A, 0x00, 0x00, 0xFF, 0xFF };
    return sdp_service_search_attrib_req(sdppcb, 0xFFFF, ssp, sizeof(ssp), attrids, sizeof(attrids), on_sdp_attributes_searched);
}

void log_to_engine(const uint8_t *l2cap_buf, uint16_t len, uint8_t pb, bool is_rx)
{
    if (!l2cap_buf || len == 0) return;

    bt_packet_t pkt;
    pkt.len = (len <= sizeof(pkt.data)) ? len : sizeof(pkt.data);
    memcpy(pkt.data, l2cap_buf, pkt.len);

    uint8_t llid = (pb == 0x01) ? 1 : 2;
    pkt.info.bt_header = ((uint32_t)llid << 16);

    bt_pkt_log(&pkt, is_rx);
}

void lwbt_shim_reset_conn(void)
{
    s_acl_active = false;
    if (s_conn_sem) {
        xSemaphoreTake(s_conn_sem, 0);
    }
}

void lwbt_shim_on_connected(const uint8_t target_mac_be[6])
{
    s_peer_bdaddr.addr[0] = target_mac_be[5];
    s_peer_bdaddr.addr[1] = target_mac_be[4];
    s_peer_bdaddr.addr[2] = target_mac_be[3];
    s_peer_bdaddr.addr[3] = target_mac_be[2];
    s_peer_bdaddr.addr[4] = target_mac_be[1];
    s_peer_bdaddr.addr[5] = target_mac_be[0];
}

bool lwbt_run_sdp_discovery(const uint8_t target_mac_be[6], bool trigger_auth_after)
{
    lwbt_shim_on_connected(target_mac_be);
    if (!s_sdp_done_sem) s_sdp_done_sem = xSemaphoreCreateBinary();
    xSemaphoreTake(s_sdp_done_sem, 0);

    if (!s_acl_active && s_conn_sem) {
        xSemaphoreTake(s_conn_sem, pdMS_TO_TICKS(3000));
    }
    if (!s_acl_active) {
        return false;
    }

    struct l2cap_pcb *pcb = l2cap_new();
    if (!pcb) return false;

    if (l2ca_connect_req(pcb, &s_peer_bdaddr, SDP_PSM, 0, on_out_sdp_l2cap_conn_cfm) != ERR_OK) {
        l2cap_close(pcb);
        return false;
    }

    xSemaphoreTake(s_sdp_done_sem, pdMS_TO_TICKS(1000));

    if (trigger_auth_after) {
        uint8_t auth_cmd[6] = {
            0x01, 0x11, 0x04, 0x02,
            (uint8_t)(s_acl_handle & 0xFF),
            (uint8_t)(s_acl_handle >> 8)
        };
        tx_send_hci(auth_cmd, sizeof(auth_cmd));
    }
    return true;
}

bool lwbt_send_raw_signal(uint8_t code, const uint8_t *payload, uint16_t len)
{
    struct lwbt_pbuf *data = NULL;
    if (len > 0 && payload) {
        data = pbuf_alloc(PBUF_RAW, len, PBUF_RAM);
        if (!data) return false;
        memcpy(data->payload, payload, len);
    }
    return l2cap_signal(NULL, code, 0, &s_peer_bdaddr, data) == ERR_OK;
}

static void lwbt_vhci_worker(void *arg)
{
    (void)arg;
    vhci_rx_item_t item;
    while (true) {
        if (xQueueReceive(s_vhci_rx_q, &item, pdMS_TO_TICKS(1000)) == pdTRUE) {
            if (item.data[0] == 0x04 && item.len >= 6 && item.data[1] == 0x03 && item.data[3] == 0x00) {
                s_acl_handle = item.data[4] | (item.data[5] << 8);
                s_acl_active = true;
                if (s_conn_sem) xSemaphoreGive(s_conn_sem);
            }
            else if (item.data[0] == 0x04 && item.len >= 7 && item.data[1] == 0x05) {
                s_acl_active = false;
                lp_disconnect_ind(&s_peer_bdaddr);
                l2cap_reset_all();
                struct l2cap_pcb *lpcb = l2cap_new();
                if (lpcb) l2cap_connect_ind(lpcb, SDP_PSM, on_incoming_sdp_l2cap_conn);
            }
            else if (item.data[0] == 0x02 && item.len > 5) {
                log_to_engine(&item.data[5], item.len - 5, (item.data[2] >> 4) & 0x03, true);

                uint16_t payload_len = item.len - 5;
                struct lwbt_pbuf *p = pbuf_alloc(PBUF_RAW, payload_len, PBUF_RAM);
                if (p) {
                    memcpy((uint8_t *)p->payload - HCI_ACL_HDR_LEN, &item.data[1], HCI_ACL_HDR_LEN);
                    memcpy(p->payload, &item.data[5], payload_len);
                    l2cap_input(p, &s_peer_bdaddr);
                }
            }
            else if (item.data[0] == 0x04 && item.len >= 9 && item.data[1] == 0x17) {
                // HCI_Link_Key_Request
                uint8_t cmd[10] = {0x01, 0x0C, 0x04, 0x06};
                memcpy(&cmd[4], &item.data[3], 6);
                esp_vhci_host_send_packet(cmd, sizeof(cmd));
            }
            else if (item.data[0] == 0x04 && item.len >= 9 && item.data[1] == 0x31) {
                // HCI_IO_Capability_Request
                uint8_t cmd[13] = {0x01, 0x2B, 0x04, 0x09};
                memcpy(&cmd[4], &item.data[3], 6);
                cmd[10] = 0x01;
                cmd[11] = 0x00;
                cmd[12] = 0x04;
                esp_vhci_host_send_packet(cmd, sizeof(cmd));
            }
            else if (item.data[0] == 0x04 && item.len >= 13 && item.data[1] == 0x33) {
                // HCI_User_Confirmation_Request
                uint8_t cmd[10] = {0x01, 0x2C, 0x04, 0x06};
                memcpy(&cmd[4], &item.data[3], 6);
                esp_vhci_host_send_packet(cmd, sizeof(cmd));
            }
            else if (item.data[0] == 0x04 && item.len >= 6 && item.data[1] == 0x06 && item.data[3] == 0x00) {
                // HCI_Authentication_Complete
                uint8_t cmd[7] = {
                    0x01, 0x13, 0x04, 0x03,
                    (uint8_t)(s_acl_handle & 0xFF),
                    (uint8_t)(s_acl_handle >> 8),
                    0x01
                };
                esp_vhci_host_send_packet(cmd, sizeof(cmd));
            }
        } else {
            l2cap_tmr();
        }
    }
}

void lwbt_shim_feed_vhci(const uint8_t *data, uint16_t len)
{
    if (!s_vhci_rx_q || !data || len == 0 || len > VHCI_MAX_PKT_SIZE) return;

    bool is_acl = (data[0] == 0x02);
    bool is_evt = (data[0] == 0x04 && len >= 4 &&
                  (data[1] == 0x03 || data[1] == 0x05 || data[1] == 0x06 ||
                   data[1] == 0x17 || data[1] == 0x31 || data[1] == 0x33));

    if (is_acl || is_evt) {
        vhci_rx_item_t item;
        item.len = len;
        memcpy(item.data, data, len);
        if (xPortInIsrContext()) {
            BaseType_t woken = pdFALSE;
            xQueueSendFromISR(s_vhci_rx_q, &item, &woken);
            if (woken) portYIELD_FROM_ISR();
        } else {
            xQueueSend(s_vhci_rx_q, &item, 0);
        }
    }
}

void lwbt_shim_feed_l2cap(const uint8_t *l2cap_data, uint16_t len, uint8_t llid)
{
    if (!s_vhci_rx_q || !l2cap_data || len == 0 || (len + 5) > VHCI_MAX_PKT_SIZE) return;

    vhci_rx_item_t item;
    uint8_t pb = (llid == 1) ? 0x01 : 0x02;
    item.len = len + 5;
    item.data[0] = 0x02;
    item.data[1] = (uint8_t)(s_acl_handle & 0xFF);
    item.data[2] = (uint8_t)(((s_acl_handle >> 8) & 0x0F) | (pb << 4));
    item.data[3] = (uint8_t)(len & 0xFF);
    item.data[4] = (uint8_t)((len >> 8) & 0xFF);
    memcpy(&item.data[5], l2cap_data, len);

    if (xPortInIsrContext()) {
        BaseType_t woken = pdFALSE;
        xQueueSendFromISR(s_vhci_rx_q, &item, &woken);
        if (woken) portYIELD_FROM_ISR();
    } else {
        xQueueSend(s_vhci_rx_q, &item, 0);
    }
}

void lwbt_shim_init(void)
{
    l2cap_init();
    sdp_init();

    struct sdp_record *rec = sdp_record_new(s_spp_sdp_record_bytes, sizeof(s_spp_sdp_record_bytes));
    if (rec) sdp_register_service(rec);

    struct l2cap_pcb *lpcb = l2cap_new();
    if (lpcb) l2cap_connect_ind(lpcb, SDP_PSM, on_incoming_sdp_l2cap_conn);

    if (!s_vhci_rx_q) {
        s_vhci_rx_q = xQueueCreate(VHCI_RX_QUEUE_LEN, sizeof(vhci_rx_item_t));
        xTaskCreatePinnedToCore(lwbt_vhci_worker, "lwbt_vhci", 4096, NULL, 6, NULL, 1);
    }
}