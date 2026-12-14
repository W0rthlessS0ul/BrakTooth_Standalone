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

#include "hooks.h"

uint8_t buffer_lmp_interception[2048];
rx_isr_struct *saved_list_hdr = NULL;
uint8_t custom_lmp_sent = 0;
uint8_t tx_encrypted = 0;
uint8_t rx_encrypted = 0;
volatile uint8_t spinlock_tx_intercept_lmp = 0;
static bool s_rx_drop_current = false;

uint32_t hook_tx_acl_control(uint16_t offset, lmp_packet_t *lmp_packet, uint32_t interrupt_ctx, uint8_t custom_lmp, uint8_t retry_flag, uint param_1)
{
    if (!enable_lmp_sniffing)
        return 0;

    if (lmp_packet) {
        if (custom_lmp && !retry_flag)
            custom_lmp_sent = 1;

        acl_header_t *acl_hdr = (acl_header_t *)&ACL_HEADER_BASE(offset);
        uint8_t *pkt_buffer = (uint8_t *)(0x3FFB0000 + lmp_packet->buf_idx);

        if (disable_role_switch) {
            uint8_t opcode = ((*pkt_buffer >> 1) & 0x7F);
            if (opcode == 39) {
                // Modify LMP_features_req to disable role switching
                pkt_buffer[1] = pkt_buffer[1] & 0b11011111;
            }
        }

        bt_info_t bt_info = {0};
        bt_info.direction = DIRECTION_TX;
        bt_info.bt_header = BT_HEADER_BASE(offset);
        bt_info.bt_clock = r_ld_read_clock();
        bt_info.custom_lmp = custom_lmp;
        bt_info.retry_flag = retry_flag;
        bt_info.ptt = GET_PTT_ACL(param_1);
        bt_info.role = r_ld_acl_role_get(param_1);
        bt_info.intercept_req = 1;
        bt_info.tx_encrypted = GET_TX_ENCRYPTED(param_1);
        bt_info.rx_encrypted = GET_RX_ENCRYPTED(param_1);

        // If rx_bypass is enabled and this is a stack packet (not custom), suppress transmission!
        if (enable_rx_bypass && !custom_lmp) {
            BT_HEADER_BASE(offset) = 0;
            lmp_packet->length = 0;
            return 0;
        }

        uint32_t orig_hdr = bt_info.bt_header;

        // TX PRE: synchronous in-flight inspection and modification
        bt_hook_action_t act = packet_engine_dispatch_tx_pre(pkt_buffer, &lmp_packet->length, &bt_info);
        if (act == BT_HOOK_MODIFIED) {
            BT_HEADER_BASE(offset) = bt_info.bt_header;
            if (bt_info.bt_header == orig_hdr) {
                acl_hdr->fields.length = lmp_packet->length;
                bt_info.bt_header = BT_HEADER_BASE(offset);
            }
        } else if (act == BT_HOOK_DROP) {
            BT_HEADER_BASE(offset) = 0;
            lmp_packet->length = 0;
            acl_hdr->fields.length = 0;
            return 0;
        }

        // TX POST: push to tx_post queue and notify listeners
        packet_engine_dispatch_tx_post(pkt_buffer, lmp_packet->length, &bt_info);
    }
    return 0;
}

// LMP TX (Task)
void hook_tx_acl_data(uint16_t offset, uint16_t *len)
{
    if (!enable_lmp_sniffing)
        return;

    if (len) {
        bt_acl_header_t *bt_acl_hdr = (bt_acl_header_t *)&BT_HEADER_BASE(offset);
        acl_header_t *acl_hdr = (acl_header_t *)&ACL_HEADER_BASE(offset);
        uint8_t *data_pkt = ACL_PDU_DATA_BASE(offset);
        uint16_t acl_len = acl_hdr->fields.length;
        register uint32_t *stack_addr asm("a1");
        uint8_t conn_index = stack_addr[0x10];

        bt_info_t bt_info = {0};
        bt_info.direction = DIRECTION_TX;
        bt_info.bt_header = bt_acl_hdr->raw_header;
        bt_info.bt_clock = r_ld_read_clock();
        bt_info.ptt = GET_PTT_ACL(conn_index);
        bt_info.role = r_ld_acl_role_get(conn_index);
        bt_info.intercept_req = 1;
        bt_info.tx_encrypted = GET_TX_ENCRYPTED(conn_index);
        bt_info.rx_encrypted = GET_RX_ENCRYPTED(conn_index);

        uint32_t orig_hdr = bt_info.bt_header;

        bt_hook_action_t act = packet_engine_dispatch_tx_pre(data_pkt, &acl_len, &bt_info);
        if (act == BT_HOOK_MODIFIED) {
            BT_HEADER_BASE(offset) = bt_info.bt_header;
            if (bt_info.bt_header == orig_hdr) {
                acl_hdr->fields.length = acl_len;
                bt_info.bt_header = BT_HEADER_BASE(offset);
            }
        } else if (act == BT_HOOK_DROP) {
            BT_HEADER_BASE(offset) = 0;
            acl_hdr->fields.length = 0;
            return;
        }

        packet_engine_dispatch_tx_post(data_pkt, acl_len, &bt_info);
    }
}

// LMP TX (ISR)
void IRAM_ATTR patch_ld_acl_tx_lmp(XtExcFrame *frame)
{
    register uint32_t *stack_addr asm("a1");
    uint8_t conn_index = ((stack_addr[0x10] >> 2) > 0 ? 1 : 0);

    bt_info_t bt_info = {0};
    bt_info.direction = DIRECTION_TX;
    bt_info.bt_header = *(uint32_t *)(frame->a4 + 2);
    bt_info.bt_clock = r_ld_read_clock();
    bt_info.ptt = GET_PTT_ACL(conn_index);
    bt_info.fast_tx = 1;
    bt_info.role = r_ld_acl_role_get(conn_index);
    bt_info.intercept_req = 1;
    bt_info.tx_encrypted = GET_TX_ENCRYPTED(conn_index);
    bt_info.rx_encrypted = GET_RX_ENCRYPTED(conn_index);

    uint8_t *pkt_buffer = 0x3ffb0000 + *((uint16_t *)(frame->a4 + 8));
    uint16_t acl_length = (bt_info.bt_header >> 19) & 0x3FF;

    if (enable_rx_bypass) {
        *(uint32_t *)(frame->a4 + 2) = 0;
        return;
    }

    uint32_t orig_hdr = bt_info.bt_header;

    bt_hook_action_t act = packet_engine_dispatch_tx_pre(pkt_buffer, &acl_length, &bt_info);
    if (act == BT_HOOK_MODIFIED) {
        if (bt_info.bt_header != orig_hdr) {
            *(uint32_t *)(frame->a4 + 2) = bt_info.bt_header;
        } else {
            bt_info.bt_header = (bt_info.bt_header & ~(0x3FFU << 19)) | (((uint32_t)acl_length & 0x3FFU) << 19);
            *(uint32_t *)(frame->a4 + 2) = bt_info.bt_header;
        }
    } else if (act == BT_HOOK_DROP) {
        *(uint32_t *)(frame->a4 + 2) = 0;
        return;
    }

    packet_engine_dispatch_tx_post(pkt_buffer, acl_length, &bt_info);
}

void IRAM_ATTR patch_empty_tx_buf(XtExcFrame *frame)
{
    frame->a4 = 0;
    frame->a7 = 0x3ffb23c2 + frame->a4;
    r_ke_state_set(1, 0);
    r_ld_acl_lmp_flush(0);
}

uint16_t *hook_ld_acl_frm_cbk(uint16_t *param_1, uint param_2, uint32_t param_3, uint param_4)
{
    rompatcher_add(0, 0x40030681, 0, &patch_ld_acl_tx_lmp, ROMPATCHER_LEVEL_DEFAULT);
    return ld_acl_frm_cbk(param_1, param_2, param_3, param_4);
}

int *IRAM_ATTR hook_frame_isr(int param_1, rx_isr_struct *list_hdr)
{
    static uint8_t last_channel;
    acl_header_t acl_hdr;

    saved_list_hdr = list_hdr;

    if (enable_lmp_sniffing) {
        if (list_hdr->callback_fcn == lc_acl_frm_cbk) {
            list_hdr->callback_fcn = hook_ld_acl_frm_cbk;

            bt_info_t bt_info = {0};
            bt_info.channel = ACL_RX_RF_STATS_CHANNEL;

            if ((last_channel == bt_info.channel) || !enable_lmp_sniffing)
                goto r_end;

            uint8_t conn_index = list_hdr[1].p1 & 0xFF;

            last_channel = bt_info.channel;
            bt_info.direction = DIRECTION_RX;
            bt_info.bt_header = BT_FULL_HEADER;
            bt_info.bt_clock = r_ld_read_clock();
            bt_info.ptt = GET_PTT_ACL(conn_index);
            bt_info.role = r_ld_acl_role_get(conn_index);

            acl_hdr.raw_header = ACL_BUFFER_HEADER;

            if (acl_hdr.fields.length) {
                bt_info.tx_encrypted = GET_TX_ENCRYPTED(conn_index);
                bt_info.rx_encrypted = GET_RX_ENCRYPTED(conn_index);

                uint8_t *payload_ptr = NULL;
                switch (acl_hdr.fields.llid) {
                case 1:
                case 2:
                    payload_ptr = ACL_BUFFER_DATA_PAYLOAD;
                    break;
                case 3:
                    payload_ptr = (acl_hdr.fields.length <= 17 ? ACL_BUFFER_LMP_PAYLOAD : ACL_BUFFER_DATA_PAYLOAD);
                    break;
                default:
                    break;
                }

                if (payload_ptr) {
                    uint16_t cur_len = acl_hdr.fields.length;
                    bt_hook_action_t act = packet_engine_dispatch_rx_pre(payload_ptr, &cur_len, &bt_info);
                    if (act == BT_HOOK_DROP) {
                        s_rx_drop_current = true;
                    }
                }
            }
        }
    }
r_end:
    return r_co_list_push_back(param_1, list_hdr);
}

// Handler to execute or reject frame_isr callbacks
void *IRAM_ATTR hook_frame_isr_callback(int param_1, int param_2, int param_3, int param_4)
{
    ((code4 *)saved_list_hdr->callback_fcn)(param_1, param_2, param_3, param_4);
}

uint32_t hook_lc_lmp_rx_handler(uint32_t param_1, uint8_t *param_2, uint32_t param_3)
{
    if (disable_role_switch) {
        uint8_t opcode = ((*param_2 >> 1) & 0x7F);
        if (opcode == 19) {
            internal_custom_send_lmp(pkt_lmp_not_accepted_switch_req, 3, 0);
            return 0;
        }
    }

    {
        uint8_t opcode = ((*param_2 >> 1) & 0x7F);
        if (opcode == 1) {   // LMP_name_req
            uint8_t tid = param_2[0] & 0x01;
            uint8_t req_offset = param_2[1];

            size_t name_len = strlen(bt_name);
            if (name_len > 248) {
                name_len = 248;
            }

            uint8_t name_res[17] = {0};
            name_res[0] = (2 << 1) | tid;
            name_res[1] = req_offset;
            name_res[2] = (uint8_t)name_len;

            if (req_offset < name_len) {
                size_t chunk = name_len - req_offset;
                if (chunk > 14) {
                    chunk = 14;
                }
                memcpy(&name_res[3], bt_name + req_offset, chunk);
            }

            tx_send_lmp(name_res, sizeof(name_res));
            return 0;
        }
    }

    if (enable_bypass_on_demand && custom_lmp_sent) {
        custom_lmp_sent = 0;
        return 0;
    }

    if (enable_rx_bypass || s_rx_drop_current) {
        s_rx_drop_current = false;
        return 0;
    }

    uint res = lc_lmp_rx_handler(param_1, param_2, param_3);

    // RX POST: packet accepted and processed by stack
    bt_info_t bt_info = {0};
    bt_info.direction = DIRECTION_RX;
    bt_info.bt_clock = r_ld_read_clock();
    packet_engine_dispatch_rx_post(param_2, 17, &bt_info);

    return res;
}

uint32_t IRAM_ATTR *hook_r_ke_timer_set(ushort param_1, uint param_2, uint param_3)
{
    return r_ke_timer_set(param_1, param_2, param_3);
}

uint hook_r_ld_fm_prog_enable(uint32_t param_1, uint8_t param_2)
{
    return r_ld_fm_prog_enable(param_1, param_2);
}

ushort *hook_r_ld_fm_prog_push(uint param_1, uint param_2, char param_3, uint param_4, int callback)
{
    return r_ld_fm_prog_push(param_1, param_2, param_3, param_4, callback);
}

uint8_t *hook_r_lc_release(uint param_1)
{
    return r_lc_release(param_1);
}

uint8_t *hook_r_lc_start_enc(uint param_1)
{
    uint8_t ret = r_lc_start_enc(param_1);
    return ret;
}

ushort *hook_r_ld_acl_rx_enc(uint param_1, uint param_2)
{
    ushort ret = r_ld_acl_rx_enc(param_1, param_2);
    return ret;
}

ushort *hook_r_ld_acl_tx_enc(uint param_1, uint param_2)
{
    ushort ret = r_ld_acl_tx_enc(param_1, param_2);
    return ret;
}

uint8_t *hook_r_ld_acl_edr_set(uint param_1, uint param_2)
{
    return r_ld_acl_edr_set(param_1, param_2);
}

void hook_ld_page_em_init(uint16_t offset)
{
    if (!enable_lmp_sniffing)
        return;

    bt_info_t bt_info = {0};
    bt_info.direction = DIRECTION_TX;
    bt_info.bt_header = BT_HEADER_BASE(offset);
    bt_info.bt_clock = r_ld_read_clock();
    bt_info.custom_lmp = 0;
    bt_info.retry_flag = 0;
    bt_info.fast_tx = 0;
    bt_info.ptt = 0;
    bt_info.role = 0;
    bt_info.is_fhs = 1;
}

void IRAM_ATTR handle_fhs(uint32_t dir, uint32_t *hdr_addr, uint8_t *buf_addr)
{
    if (!enable_lmp_sniffing)
        return;

    bt_info_t bt_info = {0};
    bt_info.direction = dir;
    bt_info.bt_header = *hdr_addr;
    bt_info.bt_clock = r_ld_read_clock();
    bt_info.ptt = GET_PTT_ACL(0);
    bt_info.is_fhs = 1;
}

uint IRAM_ATTR hook_r_ld_util_fhs_unpk(uint param_1, uint8_t *param_2, uint8_t *param_3, uint8_t *param_4, uint8_t *param_5, uint *param_6, uint8_t *param_7)
{
    uint8_t *fhs_buf = (uint8_t *)(0x3ffb0000 + param_1);

    bt_info_t bt_info = {0};
    bt_info.direction = DIRECTION_RX;
    bt_info.bt_header = 0x00920390;
    bt_info.bt_clock = r_ld_read_clock();
    bt_info.channel = ACL_RX_RF_STATS_CHANNEL;
    bt_info.is_fhs = 1;

    if (enable_lmp_sniffing) {
        uint16_t fhs_len = 18;
        packet_engine_dispatch_rx_pre(fhs_buf, &fhs_len, &bt_info);
    }

    uint ret = r_ld_util_fhs_unpk(param_1, param_2, param_3, param_4, param_5, param_6, param_7);

    return ret;
}

void IRAM_ATTR handle_eir(uint32_t dir, uint32_t *hdr_addr, uint8_t *buf_addr)
{
    if (!enable_lmp_sniffing)
        return;

    bt_info_t bt_info = {0};
    acl_header_t acl_hdr;
    bt_info.channel = ACL_RX_RF_STATS_CHANNEL;
    bt_info.direction = dir;
    bt_info.bt_header = *hdr_addr;
    bt_info.bt_clock = r_ld_read_clock();
    bt_info.ptt = GET_PTT_ACL(0);
    bt_info.role = r_ld_acl_role_get(0);
    bt_info.is_eir = 1;

    acl_hdr.raw_header = (uint16_t)(bt_info.bt_header >> 16);
}

void IRAM_ATTR patch_ld_page_start(XtExcFrame *frame)
{
    handle_fhs(DIRECTION_TX, 0x3ffb23bc, 0x3ffb262c);
}

void IRAM_ATTR patch_ld_iscan_start(XtExcFrame *frame)
{
    handle_fhs(DIRECTION_TX, 0x3ffb2452, 0x3ffb2618);

    if (frame->a6 != 0) {
        handle_eir(DIRECTION_TX, 0x3ffb245c, 0x3ffb2640);
    }
}

void IRAM_ATTR patch_ld_acl_rsw_start(XtExcFrame *frame)
{
    handle_fhs(DIRECTION_TX, frame->a3 - 6, frame->a3);
}

uint IRAM_ATTR hook_r_ld_util_fhs_pk(uint param_1, uint8_t *param_2, uint param_3, uint param_4, uint8_t *param_5, uint8_t *param_6, uint8_t param_7, uint8_t param_8)
{
    uint32_t ret_addr = (uint32_t)__builtin_return_address(0) - 0x40000000U;
    void (*rom_bch_create)(uint8_t *lap, uint8_t *bch) = (void (*)(uint8_t *, uint8_t *))0x40040fcc;

    uint8_t *spoof_bd = (uint8_t *)co_default_bdaddr;

    if (param_5 && param_2 && (uint32_t)param_5 >= 0x3FFAE000U && (uint32_t)param_5 < 0x40000000U) {
        if (memcmp(param_5, spoof_bd, 6) != 0) {
            memcpy(param_5, spoof_bd, 6);
            rom_bch_create(param_5, param_2);
        }
    }

    uint ret = r_ld_util_fhs_pk(param_1, param_2, param_3, param_4, param_5, param_6, param_7, param_8);

    if (ret_addr == 0x4003BC14U) {
        rompatcher_add(0, 0x4003bce5, 0, patch_ld_iscan_start, ROMPATCHER_LEVEL_DEFAULT);
    }
    else if (ret_addr == 0x4003D975U) {
        rompatcher_add(0, 0x4003cdfa, 0, patch_ld_page_start, ROMPATCHER_LEVEL_DEFAULT);
    }
    else if (ret_addr == 0x40035f28U) {
        rompatcher_add(1, 0x40033120, 0, patch_ld_acl_rsw_start, ROMPATCHER_LEVEL_DEFAULT);
    }

    return ret;
}

uint32_t *hook_r_ld_acl_allowed_tx_packet_types_set(uint param1, uint param2)
{
    return r_ld_acl_allowed_tx_packet_types_set(param1, param2);
}

IRAM_ATTR uint hook_r_ke_state_set(uint param1, char param_2)
{
    uint res = r_ke_state_set(param1, param_2);
    return res;
}

IRAM_ATTR uint hook_r_ke_state_get(uint param1)
{
    uint res = r_ke_state_get(param1);
    return res;
}

void bt_apply_rom_hooks()
{
    UPDATE_ADDRESS_HOOK(r_ld_acl_lmp_tx_ptr, reversed_r_ld_acl_lmp_tx);
    UPDATE_ADDRESS_HOOK(r_co_list_push_back_ptr, reversed_r_co_list_push_back);
    UPDATE_ADDRESS_HOOK(r_co_slot_to_duration_ptr, reversed_r_co_slot_to_duration);
    UPDATE_ADDRESS_HOOK(r_ke_timer_set_ptr, hook_r_ke_timer_set);
    UPDATE_ADDRESS_HOOK(r_ld_fm_prog_enable_ptr, hook_r_ld_fm_prog_enable);
    UPDATE_ADDRESS_HOOK(r_ld_fm_prog_push_ptr, hook_r_ld_fm_prog_push);
    UPDATE_ADDRESS_HOOK(r_lc_release_ptr, hook_r_lc_release);
    UPDATE_ADDRESS_HOOK(r_lc_start_enc_ptr, hook_r_lc_start_enc);
    UPDATE_ADDRESS_HOOK(r_ld_acl_rx_enc_ptr, hook_r_ld_acl_rx_enc);
    UPDATE_ADDRESS_HOOK(r_ld_acl_tx_enc_ptr, hook_r_ld_acl_tx_enc);
    UPDATE_ADDRESS_HOOK(r_ld_acl_edr_set_ptr, hook_r_ld_acl_edr_set);
    UPDATE_ADDRESS_HOOK(r_ld_util_fhs_pk_ptr, hook_r_ld_util_fhs_pk);
    UPDATE_ADDRESS_HOOK(r_ld_util_fhs_unpk_ptr, hook_r_ld_util_fhs_unpk);
}