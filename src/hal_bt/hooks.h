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

#ifndef HOOKS_H
#define HOOKS_H

#include <stdint.h>
#include <stdio.h>

#include "btlib.h"
#include "packet_engine.h"
#include "configs.h"

#define DIRECTION_RX 1
#define DIRECTION_TX 0

extern uint8_t buffer_lmp_interception[2048];
extern rx_isr_struct *saved_list_hdr;
extern uint8_t custom_lmp_sent;
extern uint8_t tx_encrypted;
extern uint8_t rx_encrypted;
extern volatile uint8_t spinlock_tx_intercept_lmp;

uint32_t hook_tx_acl_control(uint16_t offset, lmp_packet_t *lmp_packet, uint32_t interrupt_ctx, uint8_t custom_lmp, uint8_t retry_flag, uint param_1);
void hook_tx_acl_data(uint16_t offset, uint16_t *len);
void IRAM_ATTR patch_ld_acl_tx_lmp(XtExcFrame *frame);
void IRAM_ATTR patch_empty_tx_buf(XtExcFrame *frame);
uint16_t *hook_ld_acl_frm_cbk(uint16_t *param_1, uint param_2, uint32_t param_3, uint param_4);
int *IRAM_ATTR hook_frame_isr(int param_1, rx_isr_struct *list_hdr);
void *IRAM_ATTR hook_frame_isr_callback(int param_1, int param_2, int param_3, int param_4);
uint32_t hook_lc_lmp_rx_handler(uint32_t param_1, uint8_t *param_2, uint32_t param_3);
uint32_t IRAM_ATTR *hook_r_ke_timer_set(ushort param_1, uint param_2, uint param_3);
uint hook_r_ld_fm_prog_enable(uint32_t param_1, uint8_t param_2);
ushort *hook_r_ld_fm_prog_push(uint param_1, uint param_2, char param_3, uint param_4, int callback);
uint8_t *hook_r_lc_release(uint param_1);
uint8_t *hook_r_lc_start_enc(uint param_1);
ushort *hook_r_ld_acl_rx_enc(uint param_1, uint param_2);
ushort *hook_r_ld_acl_tx_enc(uint param_1, uint param_2);
uint8_t *hook_r_ld_acl_edr_set(uint param_1, uint param_2);
void hook_ld_page_em_init(uint16_t offset);
void IRAM_ATTR handle_fhs(uint32_t dir, uint32_t *hdr_addr, uint8_t *buf_addr);
uint hook_r_ld_util_fhs_unpk(uint param_1, uint8_t *param_2, uint8_t *param_3, uint8_t *param_4, uint8_t *param_5, uint *param_6, uint8_t *param_7);
void IRAM_ATTR handle_eir(uint32_t dir, uint32_t *hdr_addr, uint8_t *buf_addr);
void IRAM_ATTR patch_ld_page_start(XtExcFrame *frame);
void IRAM_ATTR patch_ld_iscan_start(XtExcFrame *frame);
void IRAM_ATTR patch_ld_acl_rsw_start(XtExcFrame *frame);
uint IRAM_ATTR hook_r_ld_util_fhs_pk(uint param_1, uint8_t *param_2, uint param_3, uint param_4, uint8_t *param_5, uint8_t *param_6, uint8_t param_7, uint8_t param_8);
uint32_t *hook_r_ld_acl_allowed_tx_packet_types_set(uint param1, uint param2);
IRAM_ATTR uint hook_r_ke_state_set(uint param1, char param_2);
IRAM_ATTR uint hook_r_ke_state_get(uint param1);
void bt_apply_rom_hooks(void);

#endif
