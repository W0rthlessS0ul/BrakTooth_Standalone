/*
 * Based on ESP32 Bluetooth Classic Sniffer / Firmware Patching Framework
 * Copyright (c) 2020-2022 Matheus Garbelini
 *
 * Modified for BrakS (Braktooth Standalone), 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#ifndef __BTLIB__
#define __BTLIB__

#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include "rompatcher.h"

// BT Macros
// TX
#define BT_HEADER_BASE(x) (*((uint32_t *)(0x3FFB23BC + x)))
#define ACL_HEADER_BASE(x) (*((uint16_t *)(0x3FFB23BE + x)))
#define ACL_PDU_CONTROL_BASE(x) ((uint8_t *)(*((uint16_t *)(0x3FFB23C2 + x)) + 0x3FFB0000))
#define ACL_PDU_DATA_BASE(x) ((uint8_t *)(*((uint16_t *)(0x3FFB23C0 + x)) + 0x3FFB0000))
#define PATCH_ADDR_LD_PAGE_EM_INIT 0x4003cdeb
// RX
#define ACL_BUFFER_BASE (0x3FFB238EU + (ld_env[426] * 0xe))
#define ACL_BUFFER_LMP_VALUE (*((uint16_t *)ACL_BUFFER_BASE))
#define ACL_BUFFER_LMP_PAYLOAD ((uint8_t *)(ACL_BUFFER_LMP_VALUE + 0x3FFB0000))
#define ACL_BUFFER_DATA_VALUE (*((uint16_t *)(ACL_BUFFER_BASE - 2)))
#define ACL_BUFFER_DATA_PAYLOAD ((uint8_t *)(ACL_BUFFER_DATA_VALUE + 0x3FFB0000))
#define ACL_BUFFER_HEADER (*((uint16_t *)(ACL_BUFFER_BASE - 6))) // 6 bytes down
#define BT_HEADER (*((uint16_t *)(ACL_BUFFER_BASE - 8)))         // 8 bytes down
#define BT_FULL_HEADER (*((uint32_t *)(ACL_BUFFER_BASE - 8)))    // 8 bytes down, includes ACL header
#define ACL_BUFFER_LMP_BASE(x) ((uint8_t *)(*((uint16_t *)(0x3FFB238EU + x)) + 0x3FFB0000U))
#define ACL_BUFFER_DATA_BASE(x) ((uint8_t *)(*((uint16_t *)(0x3FFB238CU + x)) + 0x3FFB0000U))
#define ACL_RX_RF_STATS (*((uint16_t *)(ACL_BUFFER_BASE - 4)))
#define ACL_RX_RF_STATS_CHANNEL ((ACL_RX_RF_STATS >> 8) & 0x7F)

// Misc Macros
#define UPDATE_ADDRESS_HOOK(a, b) (*((uint32_t *)a) = (uint32_t)&b)
#define GET_VALUE_FROM_ARRAY8_SAFE(ptr_addr, addr_offset, array_offset) ((*(uint32_t *)(ptr_addr) > 0 ? (*(uint8_t **)(ptr_addr) + addr_offset)[array_offset] : 0))
#define GET_PTT_ACL(offset) GET_VALUE_FROM_ARRAY8_SAFE(ld_acl_env, offset, 0xc1)
#define GET_FLOW_ACL(offset) GET_VALUE_FROM_ARRAY8_SAFE(ld_acl_env, offset, 0xc2)
#define GET_RX_ENCRYPTED(offset) (((*((uint16_t *)(0x3ffb1e06 + (offset * 0x66))) >> 8) & 0b111) > 0)
#define GET_TX_ENCRYPTED(offset) ((*((uint16_t *)(0x3ffb1e06 + (offset * 0x66))) & 0b111) > 0)

#define CONCAT11(a, b) ((uint16_t)((uint16_t)a << 8) | b)

// Misc Defines
#define CUSTOM_LMP_MAGIC 0x12345678
#define CUSTOM_LMP_RETRY_MAGIC 0x12345689
#define MAX_PKTS_IN 128 // Maximum packets in the queue

// Reversed defines
#define _DAT_ram_3ff71064 (*((uint32_t *)0x3ff71064))
#define _DAT_ram_3ff7102c (*((uint32_t *)0x3ff7102c))
#define _DAT_ram_3ff71024 (*((uint32_t *)0x3ff71024))
#define _DAT_ram_3ffb96c8 (*((uint32_t *)0x3ffb96c8))
#define DAT_ram_3ffb2384 (*((uint32_t *)0x3ffb2384))
#define DAT_ram_3ffb2382 (*((uint32_t *)0x3ffb2382))
#define DAT_ram_3ffb1e44 (*((uint32_t *)0x3ffb1e44))
#define DAT_ram_3ff71064 (*((uint32_t *)0x3ff71064))
#define DAT_ram_3ffb23c2 (*((uint32_t *)0x3ffb23c2))
#define DAT_ram_3ffb23ba (*((uint32_t *)0x3ffb23ba))
#define DAT_ram_3ffb23c0 (*((uint32_t *)0x3ffb23c0))
#define DAT_ram_3ffb23be (*((uint32_t *)0x3ffb23be))
#define DAT_ram_3ffb23bc (*((uint32_t *)0x3ffb23bc))
#define DAT_ram_3ffb1e0a (*((uint32_t *)0x3ffb1e0a))
#define DAT_ram_3ffb1e50 (*((uint32_t *)0x3ffb1e50))
#define DAT_ram_3ffb1e52 (*((uint32_t *)0x3ffb1e52))
#define DAT_ram_3ffb1dee (*((uint32_t *)0x3ffb1dee))
#define DAT_ram_3ffb1e04 (*((uint32_t *)0x3ffb1e04))
#define DAT_ram_3ffb1df8 (*((uint32_t *)0x3ffb1df8))
#define DAT_ram_3ffb1dfa (*((uint32_t *)0x3ffb1dfa))
#define DAT_ram_3ffb1dfc (*((uint32_t *)0x3ffb1dfc))
#define DAT_ram_3ffb1dfe (*((uint32_t *)0x3ffb1dfe))
#define DAT_ram_3ffb1e00 (*((uint32_t *)0x3ffb1e00))
#define DAT_ram_3ffb1e02 (*((uint32_t *)0x3ffb1e02))
#define DAT_ram_3ffb1e06 (*((uint32_t *)0x3ffb1e06))
#define DAT_ram_3ffb1e4c (*((uint32_t *)0x3ffb1e4c))
#define DAT_ram_3ffb1e08 (*((uint32_t *)0x3ffb1e08))
#define DAT_ram_3ffb1df0 (*((uint32_t *)0x3ffb1df0))
#define DAT_ram_3ffb1df2 (*((uint32_t *)0x3ffb1df2))
#define DAT_ram_3ffb1df4 (*((uint32_t *)0x3ffb1df4))
#define DAT_ram_3ffb1df6 (*((uint32_t *)0x3ffb1df6))
#define DAT_ram_3ffb1e4e (*((uint32_t *)0x3ffb1e4e))

// ROM Function Pointers
#define r_ke_state_get_ptr 0x3ffafe78
#define r_ke_state_set_ptr 0x3ffafe74
#define r_lmp_unpack_ptr 0x3FFAE764
#define r_ld_acl_lmp_tx_ptr 0x3FFAEC50
#define r_co_list_push_back_ptr 0x3FFAFD74
#define r_co_slot_to_duration_ptr 0x3FFAFDA8
#define r_ke_timer_set_ptr 0x3FFAFE90
#define r_ld_fm_prog_enable_ptr 0x3FFAED60
#define r_ld_fm_prog_push_ptr 0x3ffaed68
#define r_lc_release_ptr 0x3ffaeb04
#define r_ld_acl_rx_enc_ptr 0x3ffaec80
#define r_ld_acl_tx_enc_ptr 0x3ffaec7c
#define r_lc_start_enc_ptr 0x3ffaea64
#define r_ld_acl_edr_set_ptr 0x3ffaeca4
#define r_ld_page_start_ptr 0x3ffaedd8
#define r_ld_util_fhs_pk_ptr 0x3ffaee94
#define r_ld_util_fhs_unpk_ptr 0x3ffaee8c
#define r_bt_util_buf_lmp_tx_alloc_ptr 0x3ffae714
#define r_bt_util_buf_lmp_tx_free_ptr 0x3ffae718
#define r_bt_util_buf_acl_tx_alloc_ptr 0x3ffae724
#define r_bt_util_buf_acl_tx_free_ptr 0x3ffae728
#define r_lc_send_lmp_ptr 0x3ffae918
#define r_ld_acl_allowed_tx_packet_types_set_ptr 0x3ffaeca8
// ROM Functions frame isr callbacks
#define lc_acl_frm_cbk 0x40034414
#define ld_page_frm_cbk 0x4003d280
#define ld_acl_clk_isr_addr 0x40030cf8
#define ld_page_evt_start_cbk_addr 0x4003cf40
#define ld_page_evt_canceled_cbk_addr 0x4003d0f0

// Global pointers macros (mapped directly to hardware/ROM DRAM addresses)
#define sw_to_hw          ((uint8_t *)0x3FFB8D40)
#define ld_acl_env        ((uint8_t *)0x3FFB8258)
#define r_ip_funcs_p      ((uint32_t *)0x3FFAE70C)
#define ld_env            ((uint8_t *)0x3FFB9510)
#define ld_sched_env      ((uint8_t *)0x3ffb830c)
#define rwip_rf           ((uint8_t *)0x3ffbdb28)
#define co_default_bdaddr ((uint8_t *)0x3ffae704)

// Global pointers macros
#define ld_page_env *((uint32_t *)0x3ffb82f0)
#define r_plf_funcs_p *((uint32_t *)0x3ffb8360)

// Pre defined packets
extern uint8_t pkt_lmp_not_accepted_switch_req[];
extern uint8_t pkt_hci_evt_reset[];

// Structs
typedef struct
{
    uint32_t *next;
    uint16_t buf_idx;
    uint16_t length;
} lmp_packet_t;

typedef struct
{
    uint16_t buf_idx;
    uint16_t length;
} acl_packet_t;

typedef union {
    uint16_t raw_header;
    struct __attribute__((packed)) {
        uint8_t llid : 2;
        uint8_t flow : 1;
        uint16_t length : 10;
        uint8_t rfu : 3;
    } fields;
} acl_header_t;

typedef union {
    uint16_t raw_header;
    struct __attribute__((packed)) {
        uint8_t lt_address : 3;
        uint8_t type : 4;
        uint8_t flow : 1;
        uint8_t arqn : 1;
        uint8_t seqn : 1;
        uint16_t hec : 8;
    } fields;
} bt_header_t;

typedef union {
    uint32_t raw_header;
    struct __attribute__((packed)) {
        bt_header_t bt_header;
        acl_header_t acl_header;
    } fields;
} bt_acl_header_t;

typedef struct
{
    uint32_t p1;
    uint32_t p2;
    uint32_t *callback_fcn;
} rx_isr_struct;

typedef struct __attribute__((packed)) {
    uint32_t bt_clock;
    uint8_t channel : 7;
    uint32_t bt_header;
    uint8_t ptt : 1;
    uint8_t role : 1;
    uint8_t custom_lmp : 1;
    uint8_t retry_flag : 1;
    uint8_t direction : 1;
    uint8_t tx_encrypted : 1;
    uint8_t rx_encrypted : 1;
    uint8_t fast_tx : 1;
    uint8_t is_fhs : 1;
    uint8_t intercept_req : 1;
    uint8_t is_eir : 1;
} bt_info_t;

typedef struct __attribute__((packed)) {
    uint16_t size[MAX_PKTS_IN];
    uint8_t *pkt_buffer[MAX_PKTS_IN];
    uint8_t idx;
    bt_info_t bt_info[MAX_PKTS_IN];
    volatile uint8_t queue_spinlock;
} bt_packets_t;

typedef struct
{
    uint16_t size[MAX_PKTS_IN];
    uint8_t *pkt_buffer[MAX_PKTS_IN];
    WORD_ALIGNED_ATTR uint8_t buf_pool[MAX_PKTS_IN][2048];
    uint8_t idx;
    uint8_t idx_pool;
    uint8_t sent;
    uint8_t long_transfer[MAX_PKTS_IN];
    volatile uint queue_spinlock;
    bt_info_t bt_info[MAX_PKTS_IN];
} bt_packets_dma_t;

enum KE_STATE {
    KE_STATE_START = 0x02,
    KE_STATE_VERSION_REQ_TX = 0x16,
    KE_STATE_FEATURE_TX = 0x17,
    KE_STATE_FEATURE_EXT_TX = 0x18,
    KE_STATE_PACKET_TYPE = 0x3C,
    KE_STATE_DETACH_TX = 0x19,
    KE_STATE_DETACH_RX = 0x1C,
    KE_STATE_RELEASE = 0x1B,
    KE_STATE_START_ENC_TX = 0x2C,
    KE_STATE_START_ENC_KEY_SIZE_TX = 0x2A,
    KE_STATE_CLK_OFFSET_REQ_TX = 0x08,
};

extern const uint8_t hec_tbl[32];

// Extern Options
extern uint8_t enable_intercept_tx;
extern uint8_t enable_lmp_sniffing;
extern uint8_t enable_rx_bypass;
extern uint8_t enable_bypass_on_demand;
extern uint8_t disable_role_switch;
extern uint8_t disable_poll_null;

// Extern
extern TaskHandle_t uart_tx_task_handle;
extern TaskHandle_t uart_rx_task_handle;
extern volatile bt_packets_t queue_hci_rx_packets;
extern volatile bt_packets_t queue_hci_tx_packets;
extern volatile bt_packets_t queue_acl_rx_packets;
extern volatile bt_packets_t queue_acl_tx_packets;
extern volatile uint8_t custom_lmp_req;
extern volatile uint8_t spinlock_uart_busy;
extern volatile uint8_t spinlock_tx_intercept_lmp;
extern volatile uint8_t spinlock_tx_intercept_data;
extern uint IRAM_ATTR dma_write_acl_tx(bt_info_t bt_info, uint8_t *dst_array, uint8_t *src_array, uint16_t src_len);

// Hook Functions
uint32_t hook_tx_acl_control(uint16_t offset, lmp_packet_t *lmp_packet, uint32_t interrupt_ctx, uint8_t custom_lmp, uint8_t retry_flag, uint param_1);
void hook_tx_acl_data(uint16_t offset, uint16_t *len);
uint32_t hook_lc_lmp_rx_handler(uint32_t param_1, uint8_t *param_2, uint32_t param_3);
void hook_ld_page_em_init(uint16_t offset);

// Prototypes
uint32_t reversed_r_ld_acl_lmp_tx(uint param_1, uint param_2, uint32_t custom_flag);

// ROM Functions
extern uint16_t *lc_default_state_tab_p_get(void);
extern uint ld_acl_tx_packet_type_select(int param_1, uint param_2, uint8_t *param_3);
extern uint32_t r_ld_acl_lmp_tx(uint32_t param1, lmp_packet_t *lmp_packet);
extern uint32_t r_global_int_disable(void);
extern uint32_t r_global_int_restore(uint32_t param_1);
extern int *r_co_list_push_back(int param_1, uint8_t *list_hdr);
extern int *r_co_list_pop_front(int **param_1);
extern int ld_acl_sched(int param_1);
extern void *r_llm_util_set_public_addr(void *bd_addr);
extern int ld_acl_sniff_sched(int param_1, int param_2);
extern uint lc_op_loc_unsniff_req_handler(uint32_t param_1, uint32_t param_2, uint32_t param_3);
extern uint r_ld_read_clock(void);
extern uint lc_afh_update_ind_handler(uint32_t param_1, uint32_t param_2, uint32_t param_3);
extern uint r_ea_elt_remove(int param_1);
extern uint r_lmp_unpack(int *param_1, uint8_t *param_2, uint8_t *param_3);
extern uint lc_op_loc_switch_req_handler(uint32_t param_1, uint32_t param_2, uint32_t param_3);
extern uint lc_lmp_rx_handler(uint32_t param_1, uint8_t *param_2, uint32_t param_3);
extern uint32_t lc_sync_rx_ind_handler(uint32_t param_1, uint16_t *param_2, uint32_t param_3);
extern uint32_t lc_pca_sscan_start_req_handler(uint32_t param_1, uint16_t *param_2, uint32_t param_3);
extern uint32_t lc_lmp_tx_cfm_handler(uint32_t param_1, uint16_t *param_2, uint32_t param_3);
extern uint r_ld_acl_data_tx(uint param_1, char *param_2);
extern int uart_tx_one_char(uint8_t c);
extern uint32_t r_bt_util_buf_lmp_tx_alloc(void);
extern uint32_t r_bt_util_buf_lmp_tx_free(uint16_t idx);
extern uint32_t r_bt_util_buf_acl_tx_alloc(void);
extern uint32_t r_bt_util_buf_acl_tx_free(uint16_t idx);
extern uint r_ke_state_get(uint param1);
extern uint r_ke_state_set(uint param1, char param_2);
extern uint r_ld_acl_rssi_delta_get(uint param_1);
extern uint8_t *r_lc_release(uint param_1);
extern ushort *r_ld_acl_rx_enc(uint param_1, uint param_2);
extern ushort *r_ld_acl_tx_enc(uint param_1, uint param_2);
extern uint8_t *r_lc_start_enc(uint param_1);
extern ushort *r_ld_fm_prog_push(uint param_1, uint param_2, char param_3, uint param_4, int callback);
extern uint r_ld_acl_t_poll_get(uint param_1);
extern uint r_co_slot_to_duration(uint param_1);
extern uint32_t *r_ke_timer_set(ushort param_1, uint param_2, uint param_3);
extern uint32_t *r_ke_msg_alloc(uint16_t param_1, uint16_t param_2, uint16_t param_3, uint param_4);
extern uint32_t r_ld_acl_lmp_flush(uint param_1);
extern uint32_t r_ld_acl_flow_on(uint param_1);
extern uint r_ld_fm_prog_enable(uint32_t param_1, uint8_t param_2);
extern uint8_t *r_ld_acl_edr_set(uint param_1, uint param_2);
extern uint r_ld_acl_role_get(uint param_1);
extern uint32_t r_ld_page_start(void *param_1);
extern uint32_t r_ea_elt_insert(int **param_1);
extern ushort *r_ke_malloc(int param_1, uint param_2);
extern uint8_t *r_ld_util_bch_create(uint8_t *bd_address, int param_2);
extern uint32_t *r_ld_acl_allowed_tx_packet_types_set(uint param1, ushort param2);
extern uint r_ld_util_fhs_pk(uint param_1, uint8_t *param_2, uint param_3, uint param_4, uint8_t *param_5, uint8_t *param_6, uint8_t param_7, uint8_t param_8);
extern uint r_ld_util_fhs_unpk(uint param_1, uint8_t *param_2, uint8_t *param_3, uint8_t *param_4, uint8_t *param_5, uint *param_6, uint8_t *param_7);

// Function pointers to ROM
#define ld_acl_resched           ((uint (*)(uint, int *))0x40033814)
#define ld_acl_test_mode_update  ((uint8_t *(*)(uint8_t *))0x40032050)
#define ld_acl_end               ((uint32_t (*)(uint))0x40033140)
#define ld_acl_rsw_end           ((uint32_t (*)(int, int))0x40032bc0)
#define ld_acl_rx_isr            ((uint8_t *(*)(uint))0x40033aa8)
#define ld_acl_frm_cbk           ((uint16_t *(*)(uint16_t *, uint, uint32_t, uint))0x40034414)
#define ld_page_evt_start_cbk    ((uint8_t *(*)(int))0x4003cf40)
#define ld_page_evt_canceled_cbk ((uint8_t *(*)(int **))0x4003d0f0)
#define ld_page_em_init          ((uint32_t (*)(void))0x4003cb34)
#define ld_page_end              ((uint (*)(uint8_t))0x4003cea8)

// Dummy function pointers
typedef uint32_t(code6)(int, int, int, int, int, int);
typedef uint32_t(code5)(int, int, int, int, int);
typedef uint32_t(code4)(int, int, int, int);
typedef uint32_t(code3)(int, int, int);
typedef uint32_t(code2)(int, int);
typedef uint32_t(code1)(int);
typedef uint32_t(code0)(void);

// Misc vars
extern uint16_t custom_lmp_header;
extern uint16_t custom_bt_header;

static inline uint8_t reverse8(uint8_t data)
{
    uint8_t reversed = 0;
    for (size_t i = 0; i < 8; i++) {
        reversed |= ((data >> i) & 0x01) << (7 - i);
    }
    return reversed;
}

static inline uint8_t hec_compute(uint16_t data, uint8_t hec)
{
    extern const uint8_t hec_tbl[32];
    hec = reverse8(hec);
    hec = (hec >> 5) ^ hec_tbl[(data ^ hec) & 0x1f];
    hec = (hec >> 5) ^ hec_tbl[((data >> 5) ^ hec) & 0x1f];
    return hec;
}

// BT Functions
uint8_t custom_send_lmp(uint8_t *buf, uint16_t buf_size, uint32_t conn_handler, uint8_t retry_flag);
uint8_t internal_custom_send_lmp(uint8_t *buf, uint16_t buf_size, uint32_t conn_handler);
uint8_t IRAM_ATTR pkt_queue_push(bt_packets_t *pkt_queue, uint8_t *r_buf, uint16_t r_size, bt_info_t *bt_info);
uint8_t IRAM_ATTR pkt_queue_push_dma(bt_packets_dma_t *pkt_queue, uint8_t *r_buf, uint16_t r_size, bt_info_t *bt_info);
void IRAM_ATTR pkt_queue_pop(bt_packets_t *pkt_queue);
void IRAM_ATTR pkt_queue_pop_dma(bt_packets_dma_t *pkt_queue);
void IRAM_ATTR pkt_queue_clear(bt_packets_t *pkt_queue);
void IRAM_ATTR pkt_queue_clear_dma(bt_packets_t *pkt_queue);
void print_bt_header(uint16_t bt_header);
uint32_t custom_lc_reset_lc_default_state_funcs(void);
uint32_t reversed_ld_page_em_init(void);
uint32_t reversed_r_ld_page_start(void *param_1);
int **reversed_ld_page_frm_cbk(uint32_t param_1, uint32_t param_2, uint32_t param_3, uint32_t param_4);
int *reversed_r_co_list_push_back(int *param_1, uint32_t *list_hdr);
uint reversed_r_co_slot_to_duration(uint slots);
uint reversed_r_ld_acl_role_get(uint param_1);

#endif
