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

#include "btlib.h"
#include <esp_log.h>
#include <rom/ets_sys.h>
#include <stdlib.h>

// Pre defined packets
uint8_t pkt_lmp_not_accepted_switch_req[] = {0x1f, 0x00, 0x08, 0x27, 0x1A};
uint8_t pkt_hci_evt_reset[] = {0x04, 0x03, 0x0c, 00};

// HEC table
const uint8_t hec_tbl[32] = {
    0x00, 0xce, 0x57, 0x99, 0xae, 0x60, 0xf9, 0x37,
    0x97, 0x59, 0xc0, 0x0e, 0x39, 0xf7, 0x6e, 0xa0,
    0xe5, 0x2b, 0xb2, 0x7c, 0x4b, 0x85, 0x1c, 0xd2,
    0x72, 0xbc, 0x25, 0xeb, 0xdc, 0x12, 0x8b, 0x45,
};

// Options
uint8_t enable_intercept_tx = 0;
uint8_t enable_lmp_sniffing = 0;
uint8_t enable_rx_bypass = 0;
uint8_t enable_bypass_on_demand = 0;
uint8_t disable_role_switch = 0;
uint8_t disable_poll_null = 0;

// Tasks and queues
TaskHandle_t uart_tx_task_handle = NULL;
TaskHandle_t uart_rx_task_handle = NULL;
volatile bt_packets_t queue_hci_rx_packets = {0};
volatile bt_packets_t queue_hci_tx_packets = {0};
volatile bt_packets_t queue_acl_rx_packets = {0};
volatile bt_packets_t queue_acl_tx_packets = {0};
volatile uint8_t custom_lmp_req = 0;
volatile uint8_t spinlock_uart_busy = 0;
volatile uint8_t spinlock_tx_intercept_data = 0;

// Misc vars
uint16_t custom_lmp_header = 0;
uint16_t custom_bt_header = 0;

// -------- BT Functions ------------

uint8_t custom_send_lmp(uint8_t *buf, uint16_t buf_size, uint32_t conn_handler, uint8_t retry_flag)
{
    // Get Current BT Status
    uint32_t status = r_ke_state_get(1);
    int iVar5 = *(int *)(ld_acl_env + (conn_handler * 4));
    if (status != 0 && iVar5 != 0 && (*(uint8_t *)(iVar5 + 0xc5) < 2)) {
        static lmp_packet_t *pkt_buf = NULL;
        if ((pkt_buf = (lmp_packet_t *)r_bt_util_buf_lmp_tx_alloc())) {
            bt_header_t *bt_hdr = (bt_header_t *)buf;
            acl_header_t *acl_hdr = (acl_header_t *)(buf + 2);
            custom_bt_header = bt_hdr->raw_header;
            custom_lmp_header = acl_hdr->raw_header;
            pkt_buf->length = acl_hdr->fields.length;
            if (pkt_buf->length > 17)
                pkt_buf->length = 17;
            memcpy((void *)(pkt_buf->buf_idx + 0x3FFB0000), buf + 4, pkt_buf->length);
            if (reversed_r_ld_acl_lmp_tx(conn_handler, (uint)pkt_buf, (retry_flag == 0 ? CUSTOM_LMP_MAGIC : CUSTOM_LMP_RETRY_MAGIC)) == 0) {
            }
            return 1;
        }
        else {
            return 0;
        }
    }
    return 0;
}

// Send LMP Only (No BT Header present)
uint8_t internal_custom_send_lmp(uint8_t *buf, uint16_t buf_size, uint32_t conn_handler)
{
    // Get Current BT Status
    uint32_t status = r_ke_state_get(1);
    int iVar5 = *(int *)(ld_acl_env + (conn_handler * 4));
    if (status != 0 && iVar5 != 0 && (*(uint8_t *)(iVar5 + 0xc5) < 2)) {
        static lmp_packet_t *pkt_buf = NULL;
        if ((pkt_buf = (lmp_packet_t *)r_bt_util_buf_lmp_tx_alloc())) {
            acl_header_t *acl_hdr = (acl_header_t *)buf;
            if (acl_hdr->fields.length > 17)
                acl_hdr->fields.length = 17;

            pkt_buf->length = acl_hdr->fields.length;
            memcpy((void *)(pkt_buf->buf_idx + 0x3FFB0000), buf + 2, pkt_buf->length);

            reversed_r_ld_acl_lmp_tx(conn_handler, (uint)pkt_buf, 0);
        }
        return 1;
    }
    return 0;
}

// ----------------------- Utils ---------------------------
uint8_t IRAM_ATTR pkt_queue_push(bt_packets_t *pkt_queue, uint8_t *r_buf, uint16_t r_size, bt_info_t *bt_info)
{
    if (pkt_queue->idx < MAX_PKTS_IN) {
        uint8_t *buffer_queue = NULL;

        if (r_size) {
            buffer_queue = malloc(r_size);
            if (!buffer_queue)
                return 0;
            memcpy(buffer_queue, r_buf, r_size);
        }

        while (pkt_queue->queue_spinlock)
            ;
        pkt_queue->queue_spinlock = 1;
        pkt_queue->size[pkt_queue->idx] = r_size;
        pkt_queue->pkt_buffer[pkt_queue->idx] = buffer_queue;
        if (bt_info) {
            pkt_queue->bt_info[pkt_queue->idx] = *bt_info;
        }
        pkt_queue->idx = pkt_queue->idx + 1;
        pkt_queue->queue_spinlock = 0;
        return 1;
    }
    return 0;
}

uint8_t IRAM_ATTR pkt_queue_push_dma(bt_packets_dma_t *pkt_queue, uint8_t *r_buf, uint16_t r_size, bt_info_t *bt_info)
{
    uint16_t o_size = r_size;
    uint8_t offset = 2; // 2B headroom for short packets

    if (bt_info != NULL)
        r_size += 13; // BT header (11) + 2 (SPI byte flags)

    if (r_size > 32) {
        r_size -= (32 - 4 - 1); // exclude spi hdr (4B) + last block seq (1B)
        uint32_t bits;
        __asm__ __volatile__("nsau %1,%0"
                             : "=r"(bits)
                             : "r"(r_size));
        bits = (32 - bits);
        r_size = (1 << bits);
        offset = 4; // 4B Headroom for long packets
    }
    else {
        r_size = 32;
    }

    if (pkt_queue->idx <= MAX_PKTS_IN) {
        while (pkt_queue->queue_spinlock)
            ;
        pkt_queue->queue_spinlock = 1;

        uint8_t c_idx = pkt_queue->idx;
        pkt_queue->sent = false;
        pkt_queue->size[c_idx] = r_size;
        pkt_queue->pkt_buffer[c_idx] = (uint8_t *)pkt_queue->buf_pool[pkt_queue->idx_pool];

        if (bt_info != NULL) {
            dma_write_acl_tx(*bt_info, pkt_queue->pkt_buffer[c_idx] + offset, r_buf, o_size);
        }
        else {
            memcpy(pkt_queue->pkt_buffer[c_idx] + offset, r_buf, o_size);
        }

        if (offset > 2) {
            pkt_queue->long_transfer[c_idx] = 1;
            pkt_queue->pkt_buffer[c_idx][1] = 0x55; // Long
            *((uint16_t *)(pkt_queue->pkt_buffer[c_idx] + 2)) = r_size;
        }
        else {
            pkt_queue->long_transfer[c_idx] = 0;
            pkt_queue->pkt_buffer[c_idx][1] = 0xAA; // Short
        }

        pkt_queue->idx_pool = (pkt_queue->idx_pool + 1) % (MAX_PKTS_IN - 1);
        pkt_queue->idx++;
        pkt_queue->queue_spinlock = 0;

        return 1;
    }
    return 0;
}

void IRAM_ATTR pkt_queue_pop(bt_packets_t *pkt_queue)
{
    while (pkt_queue->queue_spinlock)
        ;
    pkt_queue->queue_spinlock = 1;
    if (pkt_queue->idx) {
        if (pkt_queue->size[0])
            free(pkt_queue->pkt_buffer[0]);
        for (uint8_t i = 0; i < pkt_queue->idx - 1; i++) {
            pkt_queue->pkt_buffer[i] = pkt_queue->pkt_buffer[i + 1];
            pkt_queue->size[i] = pkt_queue->size[i + 1];
            pkt_queue->bt_info[i] = pkt_queue->bt_info[i + 1];
        }
        pkt_queue->idx--;
    }
    pkt_queue->queue_spinlock = 0;
}

void IRAM_ATTR pkt_queue_pop_dma(bt_packets_dma_t *pkt_queue)
{
    while (pkt_queue->queue_spinlock)
        ;
    pkt_queue->queue_spinlock = 1;
    if (pkt_queue->idx) {
        for (uint8_t i = 0; i < pkt_queue->idx - 1; i++) {
            pkt_queue->pkt_buffer[i] = pkt_queue->pkt_buffer[i + 1];
            pkt_queue->size[i] = pkt_queue->size[i + 1];
            pkt_queue->bt_info[i] = pkt_queue->bt_info[i + 1];
            pkt_queue->long_transfer[i] = pkt_queue->long_transfer[i + 1];
        }
        pkt_queue->sent = false;
        pkt_queue->idx--;
    }
    pkt_queue->queue_spinlock = 0;
}

void IRAM_ATTR pkt_queue_clear(bt_packets_t *pkt_queue)
{
    while (pkt_queue->idx) {
        pkt_queue_pop(pkt_queue);
    }
}

void IRAM_ATTR pkt_queue_clear_dma(bt_packets_t *pkt_queue)
{
    while (pkt_queue->idx) {
        pkt_queue_pop_dma((bt_packets_dma_t *)pkt_queue);
    }
}

void print_bt_header(uint16_t bt_header)
{
    uint8_t lt_addr = bt_header & 0b111;
    uint8_t pkt_type = ((bt_header >> 3) & 0b1111);
    uint8_t flow = ((bt_header >> 7) & 0b1);
    uint8_t arqn = ((bt_header >> 8) & 0b1);
    uint8_t seqn = ((bt_header >> 9) & 0b1);
    uint8_t hec = bt_header >> 10;

    const char *type_str = NULL;

    switch (pkt_type) {
    case 0:
        type_str = "NULL";
        break;
    case 1:
        type_str = "POLL";
        break;
    case 2:
        type_str = "FHS";
        break;
    case 3:
        type_str = "DM1";
        break;
    case 4:
        type_str = "DH1";
        break;
    case 8:
        type_str = "3-DH1";
        break;
    case 9:
        type_str = "AUX";
        break;
    case 0xA:
        type_str = "DM3";
        break;
    case 0xE:
        type_str = "DM5";
        break;
    case 0xF:
        type_str = "DH5";
        break;
    default:
        type_str = "Ukn";
        break;
    }

    ets_printf("%d,%s,%d,%d,%d,%d\n", lt_addr, type_str, flow, arqn, seqn, hec);
}

// Custom callback handler
uint32_t custom_lc_reset_lc_default_state_funcs(void)
{
    uint16_t uVar1;
    code3 *pcVar2;
    uint16_t *puVar3;

    puVar3 = lc_default_state_tab_p_get();
    do {
        uVar1 = *puVar3;
        if (uVar1 == 0x522) {
            return 0x525;
        }
        if (uVar1 == 0x50e) {
            *(code3 **)(puVar3 + 2) = (code3 *)lc_op_loc_unsniff_req_handler;
        }
        else {
            if (uVar1 < 0x50f) {
                if (uVar1 == 0x508) {
                    pcVar2 = (code3 *)lc_afh_update_ind_handler;
                }
                else {
                    if (uVar1 == 0x50c) {
                        pcVar2 = (code3 *)lc_op_loc_switch_req_handler;
                    }
                    else {
                        if (uVar1 != 0x501)
                            goto LAB_ram_40128ec0;
                        pcVar2 = (code3 *)hook_lc_lmp_rx_handler;
                    }
                }
                *(code3 **)(puVar3 + 2) = pcVar2;
            }
            else {
                if (uVar1 == 0x52f) {
                    *(code3 **)(puVar3 + 2) = (code3 *)lc_sync_rx_ind_handler;
                }
                else {
                    if (uVar1 == 0x533) {
                        pcVar2 = (code3 *)lc_pca_sscan_start_req_handler;
                    }
                    else {
                        if (uVar1 != 0x525)
                            goto LAB_ram_40128ec0;
                        pcVar2 = (code3 *)lc_lmp_tx_cfm_handler;
                    }
                    *(code3 **)(puVar3 + 2) = pcVar2;
                }
            }
        }
    LAB_ram_40128ec0:
        puVar3 = puVar3 + 4;
    } while (true);
}

uint32_t reversed_r_ld_acl_lmp_tx(uint param_1, uint param_2, uint32_t custom_flag)
{
    bool bVar1;
    uint32_t uVar2;
    int iVar3;
    uint clock;
    int iVar5;
    uint8_t bVar6;
    uint uVar7;
    uint8_t bVar8;
    uint unaff_a12;
    uint unaff_a13;
    uint32_t uVar9 = 0;

    if (!param_2)
        return 0;

    uint8_t retry_flag = (custom_flag == CUSTOM_LMP_RETRY_MAGIC);
    uint8_t custom_lmp_req = (custom_flag == CUSTOM_LMP_MAGIC || retry_flag);

    param_1 = param_1 & 0xff;

    if (sw_to_hw[22] != 0xff) {
        clock = 1 << (0x20 - ((sw_to_hw[22] & 3) * -8 + ' '));
        *((uint32_t *)0x3ff71064) = ((clock ^ 0xffffffff) & *((uint32_t *)0x3ff71064)) | clock;
    }
    if (sw_to_hw[21] != 0xff) {
        clock = 1 << (0x20 - ((sw_to_hw[21] & 3) * -8 + ' '));
        *((uint32_t *)0x3ff71064) = ((clock ^ 0xffffffff) & *((uint32_t *)0x3ff71064)) | clock;
    }

    iVar5 = *(int *)(ld_acl_env + param_1 * 4);
    uVar2 = 0xc;
    if (iVar5 != 0) {
        uVar2 = 0;
        if (*(uint8_t *)(iVar5 + 0xc5) < 2) {

            iVar3 = (((uint)*(uint8_t *)(iVar5 + 0xb2) * 2 + (uint)*(uint8_t *)(iVar5 + 0xc4)) & 0xff) * 10;
            unaff_a13 = 7;

            // Overwrite ACL header
            if (custom_lmp_req) {
                *(ushort *)(0x3ffb23bc + iVar3) = custom_bt_header;
                *(ushort *)(0x3ffb23be + iVar3) = custom_lmp_header;
            }
            else {
                *(ushort *)(0x3ffb23bc + iVar3) = (*(ushort *)(0x3ffb23bc + iVar3) & 0xff87) | 0x18;
                *(ushort *)(0x3ffb23be + iVar3) = (ushort)*(uint8_t *)(param_2 + 6) << 3 | 7;
            }

            *(ushort *)(0x3ffb23c2 + iVar3) = *(ushort *)(param_2 + 4);
            // Hook TX packet here to capture ACL Header
            hook_tx_acl_control(iVar3, (lmp_packet_t *)param_2, uVar9, custom_lmp_req, retry_flag, param_1);

            // Enable TX
            *(ushort *)(0x3ffb23ba + iVar3) = *(ushort *)(0x3ffb23ba + iVar3) & 0x7fff;

            bVar8 = sw_to_hw[21];
            bVar1 = *(char *)(iVar5 + 0xc4) == '\0';
            param_2 = (uint)sw_to_hw[21];
            *(bool *)(iVar5 + 0xc4) = bVar1;
            bVar6 = sw_to_hw[21];
            if (bVar8 != 0xff) {
                bVar8 = bVar8 << 3;
                unaff_a13 = 0xffffffff;
                param_2 = (4 << (0x20 - (' ' - (bVar8 & 0x1f))) ^ 0xffffffffU) & *((uint32_t *)0x3ff71064);
                *((uint32_t *)0x3ff71064) = ((uint)bVar1 << 2) << (0x20 - (' ' - (bVar8 & 0x1f))) | param_2;
            }
            clock = (uint)*(uint8_t *)(iVar5 + 0xc5) + 1;
            unaff_a12 = clock & 0xff;
            *(uint8_t *)(iVar5 + 0xc5) = (uint8_t)unaff_a12;
            if (bVar6 != 0xff) {
                bVar6 = bVar6 << 3;
                unaff_a12 = ((clock & 3) << 4) << (0x20 - (' ' - (bVar6 & 0x1f)));
                param_2 = 0xffffffff;
                unaff_a13 = *((uint32_t *)0x3ff71064);
                *((uint32_t *)0x3ff71064) =
                    unaff_a12 | ((0x30 << (0x20 - (' ' - (bVar6 & 0x1f))) ^ 0xffffffffU) & *((uint32_t *)0x3ff71064));
            }
            *(uint8_t *)(iVar5 + 0xbe) = 1;
            if ((*(char *)(iVar5 + 0xb4) == '\0') &&
                ((*(char *)(iVar5 + 0xb5) == '\0' ||
                  ((*(char *)(iVar5 + 0xb5) == '\x02' && (*(char *)(iVar5 + 0xf1) != '\0')))))) {
                iVar3 = *(int *)(ld_acl_env + param_1 * 4);
                clock = r_ld_read_clock();
                uVar7 = (*(int *)(iVar3 + 8) - clock) & 0x7ffffff;
                param_2 = 0x4000000;
                if ((uVar7 < 0x4000001) && (param_2 = 10, 10 < uVar7)) {
                    r_ea_elt_remove(iVar3);
                    *(uint *)(iVar3 + 8) = clock;
                    if (*(char *)(iVar5 + 0xb5) == '\0') {
                        ld_acl_sched(param_1);
                    }
                    else {
                        ld_acl_sniff_sched(param_1, clock);
                        param_2 = clock;
                    }
                }
            }
        }
        else {
            r_co_list_push_back(iVar5 + 0x40, (uint8_t *)param_2);
        }
    }
    if (sw_to_hw[22] != 0xff) {
        *((uint32_t *)0x3ff71064) =
            (uint)(0xfffffffefffffffe >> ((sw_to_hw[22] & 3) * -8 + 0x20)) & *((uint32_t *)0x3ff71064);
    }
    if (sw_to_hw[21] != 0xff) {
        *((uint32_t *)0x3ff71064) =
            (uint)(0xfffffffefffffffe >> ((sw_to_hw[21] & 3) * -8 + 0x20)) & *((uint32_t *)0x3ff71064);
    }
    return uVar2;
}

uint32_t reversed_ld_page_em_init(void)
{
    uint8_t bVar1;
    char cVar2;
    int iVar3;
    ushort *puVar4;
    int iVar5;
    ushort *puVar6;
    ushort *puVar7;
    ushort *puVar8;

    iVar5 = ld_page_env;
    bVar1 = *(uint8_t *)(ld_page_env + 0x41);
    iVar3 = (uint)bVar1 * 0x66;
    puVar4 = (ushort *)(&DAT_ram_3ffb1dee + iVar3);
    puVar8 = (ushort *)(&DAT_ram_3ffb1e04 + iVar3);

    *puVar4 = (*puVar4 & 0xffe0) | 4;

    *(uint16_t *)(&DAT_ram_3ffb1df8 + iVar3) = *(uint16_t *)(iVar5 + 0x28);
    *(uint16_t *)(&DAT_ram_3ffb1dfa + iVar3) = *(uint16_t *)(iVar5 + 0x2a);
    *(uint16_t *)(&DAT_ram_3ffb1dfc + iVar3) = *(uint16_t *)(iVar5 + 0x2c);
    *(uint16_t *)(&DAT_ram_3ffb1dfe + iVar3) = *(uint16_t *)(iVar5 + 0x44);
    *(uint16_t *)(&DAT_ram_3ffb1e00 + iVar3) = *(uint16_t *)(iVar5 + 0x46);
    *(ushort *)(&DAT_ram_3ffb1e02 + iVar3) = (ushort)*(uint8_t *)(iVar5 + 0x48) & 3;

    *puVar8 = (ushort)rwip_rf[44] | (*puVar8 & 0xff00);
    puVar6 = (ushort *)(&DAT_ram_3ffb1e06 + iVar3);

    *puVar6 = *puVar6 & 0xfff7;
    puVar7 = (ushort *)(&DAT_ram_3ffb1e4c + iVar3);

    *puVar7 = *puVar7 & 0x7fff;
    *puVar7 = *puVar7 & 0xfbff;
    *puVar7 = *puVar7 & 0xfffe;
    *puVar7 = *puVar7 & 0xfffd;
    *puVar7 = *puVar7 & 0xdfff;
    *puVar7 = *puVar7 & 0xefff;

    *puVar8 = (*puVar8 & 0x7fff) | 0x8000;

    *(uint16_t *)(&DAT_ram_3ffb1e08 + iVar3) = 0x30;
    *(uint16_t *)(&DAT_ram_3ffb1df0 + iVar3) = 0;
    *(uint16_t *)(&DAT_ram_3ffb1df2 + iVar3) = *(uint16_t *)(iVar5 + 0x3c);
    *(uint16_t *)(&DAT_ram_3ffb1df4 + iVar3) = 0;

    *puVar6 = *puVar6 & 0x1fff;
    puVar7 = &DAT_ram_3ffb1df6 + (uint)bVar1 * 0x33;

    *puVar7 = *puVar7 & 0x7fff;
    *puVar7 = *puVar7 & 0xbfff;
    *puVar7 = *puVar7 & 0xefff;
    *puVar6 = *puVar6 & 0xfffc;
    *puVar6 = *puVar6 & 0xfcff;
    *puVar6 = *puVar6 & 0xfffb;
    *puVar6 = *puVar6 & 0xfbff;
    *puVar6 = *puVar6 & 0xff7f;
    cVar2 = *(char *)(iVar5 + 0x54);

    *puVar7 = *puVar7 & 0xf7ff;
    if (cVar2 == '\0') {
        iVar5 = ((uint)*(uint8_t *)(iVar5 + 0x41) & 0x7f) * 0x14;

        *(uint16_t *)(&DAT_ram_3ffb23bc + iVar5) = 0x390;
        *(uint16_t *)(&DAT_ram_3ffb23be + iVar5) = 0x92;
        *(uint16_t *)(&DAT_ram_3ffb23c0 + iVar5) = 0;
        *(uint16_t *)(&DAT_ram_3ffb23c2 + iVar5) = 0x262c;
        *(uint16_t *)(&DAT_ram_3ffb23ba + iVar5) = 0;

        hook_ld_page_em_init(iVar5);

        *(short *)(&DAT_ram_3ffb1e0a + iVar3) = (short)iVar5 + 0x23ba;
    }
    else {
        *(uint16_t *)(&DAT_ram_3ffb1e0a + iVar3) = 0;
    }
    if (false) {
        (**(code3 **)(r_plf_funcs_p + 0x14))((int)"(((uint16_t)aclincpriostep << 13) & ~((uint16_t)0x0000E000)) == 0", (int)"ld_page.c", 0xa33);
    }
    if (false) {
        (**(code3 **)(r_plf_funcs_p + 0x14))((int)"(((uint16_t)aclminprio << 8) & ~((uint16_t)0x00001F00)) == 0", (int)"ld_page.c", 0xa34);
    }
    if (false) {
        (**(code3 **)(r_plf_funcs_p + 0x14))((int)"(((uint16_t)accurrentprio << 0) & ~((uint16_t)0x0000001F)) == 0", (int)"ld_page.c", 0xa36);
    }

    *(uint16_t *)(&DAT_ram_3ffb1e50 + iVar3) = 0x2808;
    *(uint16_t *)(&DAT_ram_3ffb1e52 + iVar3) = 0;

    *puVar4 = 0x5704;
    return 0x5704;
}

uint32_t reversed_r_ld_page_start(void *param_1)
{
    uint8_t uVar1;
    int **ppiVar2;
    uint16_t uVar3;
    uint32_t uVar4;
    int *piVar5;
    int **__dest;
    uint uVar6;
    uint uVar7;
    uint uVar8;
    uint8_t *unaff_a14 = NULL;
    uint32_t unaff_a15 = 0;
    int iVar9;

    uVar4 = 0xc;
    if (ld_page_env == 0) {
        ld_page_env = (uint32_t)r_ke_malloc(0x58, 0);
        if (ld_page_env != 0) {
            piVar5 = (int *)r_ld_read_clock();
            ppiVar2 = (int **)ld_page_env;
            uVar8 = ((int)piVar5 + (uint)*(ushort *)((int)param_1 + 0xc)) & 0x7ffffff;
            uVar7 = (uVar8 - (int)piVar5) & 0x7ffffff;
            if (0x4000000 < uVar7) {
                uVar7 = -((uint)((int)piVar5 - uVar8) & 0x7ffffff);
            }
            memset((void *)ld_page_env, 0, 0x58);
            *(code1 **)(ppiVar2 + 9) = (code1 *)ld_page_evt_canceled_cbk;
            *(code1 **)(ppiVar2 + 7) = (code1 *)ld_page_evt_start_cbk;
            *(uint8_t *)((int)ppiVar2 + 0x19) = 2;
            *(uint8_t *)((int)ppiVar2 + 0x16) = 8;
            uVar3 = _DAT_ram_3ffb96c8;
            ppiVar2[2] = piVar5;
            *(uint16_t *)(ppiVar2 + 4) = 0x4841;
            __dest = ppiVar2 + 10;
            *(uint16_t *)((int)ppiVar2 + 0x12) = uVar3;
            memcpy(__dest, param_1, 6);
            *(uint8_t *)((int)ppiVar2 + 0x41) = *(uint8_t *)((int)param_1 + 0x11);
            ppiVar2[0xc] = *(int **)((int)param_1 + 8);
            *(uint16_t *)(ppiVar2 + 0xf) = *(uint16_t *)((int)param_1 + 0xc);
            *(uint8_t *)(ppiVar2 + 0x10) = *(uint8_t *)((int)param_1 + 0x12);
            uVar1 = *(uint8_t *)((int)param_1 + 0x13);
            *(uint16_t *)((int)ppiVar2 + 0x3e) = *(uint16_t *)((int)param_1 + 0xe);
            *(uint8_t *)(ppiVar2 + 0x15) = uVar1;
            *(uint8_t *)((int)ppiVar2 + 0x43) = 0;
            if (sw_to_hw[17] != 0xff) {
                _DAT_ram_3ff71064 =
                    (0x80 << (0x20 - ((sw_to_hw[17] & 3) * -8 + ' ')) ^ 0xffffffffU) & _DAT_ram_3ff71064;
            }
            ppiVar2[0xd] = (int *)0xffffffff;
            r_ld_util_bch_create((uint8_t *)__dest, (int)(ppiVar2 + 0x11));
            uVar8 = (uint)*(uint8_t *)(ppiVar2 + 0x15);
            if (*(uint8_t *)(ppiVar2 + 0x15) == 0) {
                unaff_a14 = ld_env;
                unaff_a15 = 0x3ffb9516;
                r_ld_util_fhs_pk(0x262c, ld_env + 0x1a2, uVar8, uVar8, ld_env, ld_env + 6,
                                 *(uint8_t *)(ppiVar2 + 0x10), 0);
            }

            reversed_ld_page_em_init();

            _DAT_ram_3ff71024 = _DAT_ram_3ff71024 & 0x7fffffff;

            uVar6 = (uint)*(ushort *)((int)ppiVar2 + 0x3e) << 0x10;
            if ((uVar6 & 0xf800ffff) != 0) {
                (**(code6 **)(r_plf_funcs_p + 0x14))((int)"(((uint32_t)abtpagetime << 16) & ~((uint32_t)0x07FF0000)) == 0", (int)"ld_page.c",
                                                     0x847, uVar8, (int)unaff_a14, unaff_a15);
            }

            _DAT_ram_3ff71024 =
                (uint)(0x7800 < uVar7 + 0x4000) << 0x1e |
                (uVar6 | (_DAT_ram_3ff71024 & 0xf800ffff)) & 0x2fffffff | 0x90000000;

            iVar9 = r_ea_elt_insert(ppiVar2);
            if (iVar9 == 0) {
                *(uint8_t *)((int)ppiVar2 + 0x42) = 0;
                return 0;
            }
            (**(code6 **)(r_plf_funcs_p + 0x14))((int)"0", (int)"ld_page.c", 0x328, uVar8, (int)unaff_a14, unaff_a15);
            return 0xc;
        }
        (**(code3 **)(r_plf_funcs_p + 0x14))((int)"0", (int)"ld_page.c", 0x32d);
    }
    return uVar4;
}

int **reversed_ld_page_frm_cbk(uint32_t param_1, uint32_t param_2, uint32_t param_3, uint32_t param_4)
{
    uint8_t bVar1;
    ushort uVar2;
    int **ppiVar3;
    uint uVar4;
    ushort *puVar5;
    ushort *puVar6;
    short *psVar7;
    uint8_t uVar8;
    uint32_t unaff_a13;
    int *piVar9;
    int iVar10;
    int iVar11;

    param_4 = param_4 & 0xff;
    if (param_4 == 0) {
        ppiVar3 = (int **)ld_page_env;
        r_ea_elt_remove((int)ld_page_env);
        *(uint8_t *)((int)ppiVar3 + 0x42) = 0;
        ld_page_evt_canceled_cbk(ppiVar3);
        return ppiVar3;
    }
    if (param_4 != 1) {
        ppiVar3 = *(int ***)(r_plf_funcs_p + 0x18);
        (*(code4 *)ppiVar3)(param_2 & 0xff, param_4, (int)"ld_page.c", 0x2b6);
        return ppiVar3;
    }
    if (sw_to_hw[17] != 0xff) {
        uVar4 = 0x40 << (0x20 - ((sw_to_hw[17] & 3) * -8 + ' '));
        _DAT_ram_3ff71064 = ((uVar4 ^ 0xffffffff) & _DAT_ram_3ff71064) | uVar4;
    }
    if (ld_page_env == 0) {
        (**(code3 **)(r_plf_funcs_p + 0x14))((int)"0", (int)"ld_page.c", 0x292);
        goto LAB_ram_4003d7ac;
    }
    ppiVar3 = (int **)ld_page_env;
    r_ea_elt_remove((int)ld_page_env);
    if (*(char *)((int)ppiVar3 + 0x42) == '\x02') {
        ld_page_end(0x16);
        if ((short)(&DAT_ram_3ffb2382)[(uint)ld_env[426] * 7] < 0) {
            if ((uint)(*(ushort *)(&DAT_ram_3ffb2384 + (uint)ld_env[426] * 0xe) >> 0xb) !=
                (uint)*(uint8_t *)((int)ppiVar3 + 0x41)) {
                unaff_a13 = 0x201;
                (**(code4 **)(r_plf_funcs_p + 0x18))((uint)*(uint8_t *)((int)ppiVar3 + 0x41),
                                                     (uint)(*(ushort *)(&DAT_ram_3ffb2384 + (uint)ld_env[426] * 0xe) >> 0xb),
                                                     (int)"ld_page.c", 0x201);
            }

            (&DAT_ram_3ffb2382)[(uint)ld_env[426] * 7] =
                (&DAT_ram_3ffb2382)[(uint)ld_env[426] * 7] & 0x7fff;
            uVar4 = ((uint)ld_env[426] + 1) & 3;
            ld_env[426] = (uint8_t)uVar4;

            if (uVar4 * 0xe + 0x2382 != (_DAT_ram_3ff7102c & 0x7fff)) {
                (**(code4 **)(r_plf_funcs_p + 0x14))(
                    (int)"(EM_BT_RXDESC_OFFSET + ld_env.curr_rxdesc_index * REG_EM_BT_RXDESC_SIZE) ==bt_et_currentrxdescptr_currentrxdescptr_getf()", (int)"ld_page.c", 0x209, unaff_a13);
            }
            psVar7 = (short *)&DAT_ram_3ffb2382;
            iVar11 = 0;
            do {
                if (*psVar7 < 0) {
                    (**(code4 **)(r_plf_funcs_p + 0x18))((uint)ld_env[426], iVar11, (int)"ld_page.c", 0x20c);
                }
                iVar11 = iVar11 + 1;
                psVar7 = psVar7 + 7;
            } while (iVar11 != 4);
        }
        goto LAB_ram_4003d7ac;
    }
    piVar9 = (int *)r_ld_read_clock();
    *(uint8_t *)((int)ppiVar3 + 0x42) = 0;
    bVar1 = *(uint8_t *)((int)ppiVar3 + 0x43);
    ppiVar3[2] = piVar9;
    uVar4 = (uint)*(uint8_t *)((int)ppiVar3 + 0x41);
    if (bVar1 == 0) {
        if ((*(char *)(ppiVar3 + 0x15) == '\0') || (-1 < *(short *)(&DAT_ram_3ffb1e44 + uVar4 * 0x66))) {
            iVar11 = uVar4 * 0x66;
            if ((*(short *)(&DAT_ram_3ffb1e44 + iVar11) < 0) &&
                (((*(ushort *)(&DAT_ram_3ffb1e4e + iVar11) & 0x2000) != 0 &&
                  (puVar5 = (ushort *)(&DAT_ram_3ffb1dee + iVar11), (*puVar5 & 0x1f) == 6)))) {
                piVar9 = (int *)(((int)piVar9 + 0x21U) & 0x7ffffff);
                *(uint8_t *)((int)ppiVar3 + 0x16) = 0x14;
                ppiVar3[0xe] = piVar9;
                *(uint16_t *)((int)ppiVar3 + 0x12) = 0xe2e;
                ppiVar3[3] = piVar9;
                *(uint16_t *)(ppiVar3 + 4) = 0x8842;
                iVar10 = r_ea_elt_insert(ppiVar3);
                if (iVar10 == 0) {
                    *puVar5 = (*puVar5 & 0xffe0) | 2;
                    *(ushort *)(&DAT_ram_3ffb1df8 + iVar11) = CONCAT11(ld_env[1], ld_env[0]);
                    *(ushort *)(&DAT_ram_3ffb1dfa + iVar11) = CONCAT11(ld_env[3], ld_env[2]);
                    *(ushort *)(&DAT_ram_3ffb1dfc + iVar11) = CONCAT11(ld_env[5], ld_env[4]);
                    *(ushort *)(&DAT_ram_3ffb1dfe + iVar11) = CONCAT11(ld_env[419], ld_env[418]);
                    *(ushort *)(&DAT_ram_3ffb1e00 + iVar11) = CONCAT11(ld_env[421], ld_env[420]);
                    *(ushort *)(&DAT_ram_3ffb1e02 + iVar11) = (ushort)ld_env[422] & 3;
                    puVar5 = &DAT_ram_3ffb1df6 + uVar4 * 0x33;

                    *puVar5 = *puVar5 & 0xbfff;
                    bVar1 = *(uint8_t *)(ppiVar3 + 0x10);
                    if (((uint)bVar1 << 8 & 0xfffff8ff) != 0) {
                        (**(code3 **)(r_plf_funcs_p + 0x14))((int)"(((uint16_t)aclltaddr << 8) & ~((uint16_t)0x00000700)) == 0", (int)"ld_page.c",
                                                              0x1c5);
                    }

                    *puVar5 = (*puVar5 & 0xf8ff) | (ushort)((uint)bVar1 << 8);

                    *(ushort *)(&DAT_ram_3ffb1e04 + iVar11) =
                        (*(ushort *)(&DAT_ram_3ffb1e04 + iVar11) & 0x7fff) | 0x8000;

                    *(ushort *)(&DAT_ram_3ffb1e06 + iVar11) = *(ushort *)(&DAT_ram_3ffb1e06 + iVar11) & 0xfff7;

                    *(uint16_t *)(&DAT_ram_3ffb1e0a + iVar11) = 0;
                    puVar5 = (ushort *)(&DAT_ram_3ffb1e4c + iVar11);

                    *puVar5 = (*puVar5 & 0xefff) | 0x1000;
                    *puVar5 = (*puVar5 & 0xdfff) | 0x2000;

                    *(uint16_t *)(&DAT_ram_3ffb1df2 + iVar11) = 0;
                    *(uint16_t *)(&DAT_ram_3ffb1df4 + iVar11) = 0;
                    *(uint8_t *)((int)ppiVar3 + 0x43) = 1;
                    if (sw_to_hw[17] != 0xff) {
                        uVar4 = 0x80 << (0x20 - ((sw_to_hw[17] & 3) * -8 + ' '));
                        _DAT_ram_3ff71064 = ((uVar4 ^ 0xffffffff) & _DAT_ram_3ff71064) | uVar4;
                    }
                    goto LAB_ram_4003d7ac;
                }
            }
            *(uint8_t *)((int)ppiVar3 + 0x16) = 8;
            *(uint16_t *)((int)ppiVar3 + 0x12) = _DAT_ram_3ffb96c8;
            *(uint16_t *)(ppiVar3 + 4) = 0x8841;
            ppiVar3[3] = ppiVar3[0xd];
            iVar11 = r_ea_elt_insert(ppiVar3);
            if (iVar11 == 0)
                goto LAB_ram_4003d7ac;
            goto LAB_ram_4003d640;
        }
    LAB_ram_4003d3e4:
        uVar8 = 0;
    }
    else {
        if (bVar1 != 1) {
            (**(code4 **)(r_plf_funcs_p + 0x18))((uint)bVar1, 0, (int)"ld_page.c", 0x28a);
            goto LAB_ram_4003d7ac;
        }
        puVar5 = (ushort *)&DAT_ram_3ffb2382 + (uint)ld_env[426] * 7;
        if ((short)*puVar5 < 0) {
            puVar6 = (ushort *)(&DAT_ram_3ffb2384 + (uint)ld_env[426] * 0xe);
            ld_env[426] = (ld_env[426] + 1) & 3;
            uVar2 = *puVar6;
            if ((uint)(*puVar6 >> 0xb) != (uint)*(uint8_t *)((int)ld_page_env + 0x41)) {
                unaff_a13 = 0x103;
                (**(code5 **)(r_plf_funcs_p + 0x18))((uint)*(uint8_t *)((int)ld_page_env + 0x41), (uint)(*puVar6 >> 0xb), (int)"ld_page.c", 0x103, (uint)uVar2);
            }

            *puVar5 = *puVar5 & 0x7fff;

            if ((uint)ld_env[426] * 0xe + 0x2382 != (_DAT_ram_3ff7102c & 0x7fff)) {
                (**(code5 **)(r_plf_funcs_p + 0x14))(
                    (int)"(EM_BT_RXDESC_OFFSET + ld_env.curr_rxdesc_index * REG_EM_BT_RXDESC_SIZE) ==bt_et_currentrxdescptr_currentrxdescptr_getf()", (int)"ld_page.c", 0x110, unaff_a13, (uint)uVar2);
            }
            psVar7 = (short *)&DAT_ram_3ffb2382;
            iVar11 = 0;
            do {
                if (*psVar7 < 0) {
                    (**(code4 **)(r_plf_funcs_p + 0x18))((uint)ld_env[426], iVar11, (int)"ld_page.c", 0x20c);
                }
                iVar11 = iVar11 + 1;
                psVar7 = psVar7 + 7;
            } while (iVar11 != 4);
            if ((uVar2 & 3) == 0)
                goto LAB_ram_4003d3e4;
        }
        iVar11 = r_ea_elt_insert(ppiVar3);
        bVar1 = sw_to_hw[17];
        if (iVar11 == 0)
            goto LAB_ram_4003d7ac;
        *(uint8_t *)((int)ppiVar3 + 0x43) = 0;
        if (bVar1 != 0xff) {
            _DAT_ram_3ff71064 =
                (0x80 << (0x20 - ((bVar1 & 3) * -8 + ' ')) ^ 0xffffffffU) & _DAT_ram_3ff71064;
        }
        *(uint8_t *)((int)ppiVar3 + 0x16) = 8;
        *(uint16_t *)((int)ppiVar3 + 0x12) = _DAT_ram_3ffb96c8;
        *(uint16_t *)(ppiVar3 + 4) = 0x8841;
        ppiVar3[3] = ppiVar3[0xd];
        iVar11 = r_ea_elt_insert(ppiVar3);
        if (iVar11 == 0) {
            ld_page_em_init();
            goto LAB_ram_4003d7ac;
        }
    LAB_ram_4003d640:
        uVar8 = 4;
    }
    ld_page_end(uVar8);
LAB_ram_4003d7ac:
    if (sw_to_hw[17] == 0xff) {
        return (int **)0xff;
    }

    _DAT_ram_3ff71064 =
        (0x40 << (0x20 - ((sw_to_hw[17] & 3) * -8 + ' ')) ^ 0xffffffffU) & _DAT_ram_3ff71064;
    return (int **)&DAT_ram_3ff71064;
}

int *reversed_r_co_list_push_back(int *param_1, uint32_t *list_hdr)
{
    uint uVar1;

    if (list_hdr == NULL) {
        (**(code3 **)(r_plf_funcs_p + 0x14))((int)"list_hdr != NULL", (int)"co_list.c", 0x6f);
    }
    if (*param_1 == 0) {
        *(uint32_t **)param_1 = list_hdr;
    }
    else {
        *(uint32_t **)param_1[1] = list_hdr;
    }
    *(uint32_t **)(param_1 + 1) = list_hdr;
    *list_hdr = 0;
    uVar1 = param_1[2] + 1;
    param_1[2] = uVar1;
    if ((uint)param_1[3] < uVar1) {
        param_1[3] = uVar1;
    }
    return param_1;
}

uint reversed_r_co_slot_to_duration(uint slots)
{
    slots = slots & 0xffff;
    if (slots < 0x20) {
        slots = 0x20;
    }
    return slots >> 4;
}

uint reversed_r_ld_acl_role_get(uint param_1)
{
    uint uVar1 = 0xff;
    uint8_t **acl_env_tab = (uint8_t **)0x3FFB8258;
    if (acl_env_tab[param_1 & 0xff] != (uint8_t *)0x0) {
        uVar1 = (uint)acl_env_tab[param_1 & 0xff][0xb3];
    }
    return uVar1;
}
