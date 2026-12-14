#ifndef PACKET_ENGINE_H
#define PACKET_ENGINE_H

#include <stdbool.h>
#include <stdint.h>
#include "btlib.h"

typedef struct {
    uint8_t  mac[6];
    uint32_t cod;
    int8_t   rssi;
    char     name[32];
} bt_scan_device_t;

typedef struct {
    uint8_t data[256];
    uint16_t len;
    bt_info_t info;
} bt_packet_t;

typedef enum {
    BT_HOOK_PASS     = 0,
    BT_HOOK_MODIFIED = 1,
    BT_HOOK_DROP     = -1
} bt_hook_action_t;

typedef enum {
    PKT_SRC_NONE = 0,
    PKT_SRC_RX_PRE,
    PKT_SRC_TX_POST
} pkt_source_t;

extern bt_scan_device_t g_scan_devices[50];
extern uint16_t         g_scan_device_count;

typedef void (*bt_hci_rx_handler_t)(const bt_packet_t *pkt);
typedef bt_hook_action_t (*bt_tx_pre_handler_t)(bt_packet_t *pkt);
typedef void (*bt_tx_post_handler_t)(const bt_packet_t *pkt);
typedef bt_hook_action_t (*bt_rx_pre_handler_t)(bt_packet_t *pkt);
typedef void (*bt_rx_post_handler_t)(const bt_packet_t *pkt);

pkt_source_t wait_any_pkt(bt_packet_t *pkt, uint32_t timeout_ms);

void packet_engine_init(void);

void bt_set_mac_addr(const uint8_t mac[6]);

int hci_rx(bt_packet_t *pkt, uint32_t timeout_ms);
int rx_pre(bt_packet_t *pkt, uint32_t timeout_ms);
int rx_post(bt_packet_t *pkt, uint32_t timeout_ms);
int tx_post(bt_packet_t *pkt, uint32_t timeout_ms);

void hci_rx_flush(void);
void rx_pre_flush(void);
void rx_post_flush(void);
void tx_post_flush(void);
void packet_engine_flush_all(void);

/* ---------------- Hook Handlers Registration ---------------- */

void set_hci_rx_handler(bt_hci_rx_handler_t handler);
void set_tx_pre_handler(bt_tx_pre_handler_t handler);
void set_tx_post_handler(bt_tx_post_handler_t handler);
void set_rx_pre_handler(bt_rx_pre_handler_t handler);
void set_rx_post_handler(bt_rx_post_handler_t handler);
void reset_packet_handlers(void);

/* ---------------- Packet Transmission Helpers ---------------- */

bool tx_send_lmp(const uint8_t *payload, uint16_t len);
bool tx_send_raw(const uint8_t *raw_buf, uint16_t len);
bool tx_send_hci(const uint8_t *raw_buf, uint16_t len);

/* ---------------- Helper Inspection Utilities ---------------- */

void bt_log_out(const char *fmt, ...);
void bt_pkt_log(const bt_packet_t *pkt, bool is_rx);

void uint32_to_bytes(uint32_t value, uint8_t bytes[4]);
uint32_t bytes_to_uint32(const uint8_t bytes[4]);

void bt_scan_clear(void);
bool bt_scan_process_packet(bt_packet_t *pkt);

uint8_t IRAM_ATTR bt_pkt_get_llid(const bt_packet_t *pkt);
bool IRAM_ATTR bt_pkt_is_lmp(const bt_packet_t *pkt);
bool IRAM_ATTR bt_pkt_is_l2cap(const bt_packet_t *pkt);
bool IRAM_ATTR bt_pkt_is_sdp(const bt_packet_t *pkt, bool is_rx);
bool IRAM_ATTR bt_pkt_is_hci(const bt_packet_t *pkt);

uint8_t IRAM_ATTR bt_pkt_get_sdp_pdu(const bt_packet_t *pkt);
uint8_t IRAM_ATTR bt_pkt_get_l2cap_opcode(const bt_packet_t *pkt);
uint8_t IRAM_ATTR bt_pkt_get_opcode(const bt_packet_t *pkt);
uint8_t IRAM_ATTR bt_pkt_get_ext_opcode(const bt_packet_t *pkt);

const char *sdp_pdu_to_str(uint8_t opcode);
const char *l2cap_opcode_to_str(uint8_t opcode);
const char *lmp_opcode_to_str(uint8_t opcode);
const char *lmp_ext_opcode_to_str(uint8_t ext_opcode);
const char *hci_cmd_to_str(uint16_t opcode);
const char *hci_evt_to_str(uint8_t evt_code);

void packet_engine_dispatch_hci_rx(const uint8_t *pkt_buf, uint16_t len);
bt_hook_action_t IRAM_ATTR packet_engine_dispatch_tx_pre(uint8_t *pkt_buf, uint16_t *len, bt_info_t *info);
void IRAM_ATTR packet_engine_dispatch_tx_post(const uint8_t *pkt_buf, uint16_t len, const bt_info_t *info);
bt_hook_action_t IRAM_ATTR packet_engine_dispatch_rx_pre(uint8_t *pkt_buf, uint16_t *len, bt_info_t *info);
void packet_engine_dispatch_rx_post(const uint8_t *pkt_buf, uint16_t len, const bt_info_t *info);

#endif