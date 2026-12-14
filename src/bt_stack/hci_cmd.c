/*
 * BrakS (Braktooth Standalone)
 * Copyright (c) 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#include "hci_cmd.h"
#include "esp_coexist.h"
#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>
#include <freertos/task.h>
#include <stdio.h>
#include <string.h>
#include <stdarg.h>

bool hci_wait_cmd_complete(uint16_t opcode, uint32_t timeout_ms)
{
    uint8_t op_lo = (uint8_t)(opcode & 0xFF);
    uint8_t op_hi = (uint8_t)((opcode >> 8) & 0xFF);

    TickType_t start = xTaskGetTickCount();
    TickType_t total_ticks = pdMS_TO_TICKS(timeout_ms);
    bt_packet_t pkt;

    do {
        TickType_t elapsed = xTaskGetTickCount() - start;
        uint32_t rem_ms = (elapsed < total_ticks)
            ? (uint32_t)((total_ticks - elapsed) * portTICK_PERIOD_MS)
            : 0;

        if (hci_rx(&pkt, rem_ms) > 0) {
            if (pkt.len >= 7 &&
                pkt.data[0] == 0x04 &&
                pkt.data[1] == 0x0E &&
                pkt.data[4] == op_lo &&
                pkt.data[5] == op_hi) {
                return pkt.data[6] == 0x00;
            }
        }
    } while ((xTaskGetTickCount() - start) < total_ticks);

    return false;
}

bool HCI_Create_Connection(uint8_t mac[6]){
    uint8_t HCI_Create_Connection[17] = {
        0x01, 0x05, 0x04, 0x0D,
        mac[5], mac[4], mac[3], mac[2], mac[1], mac[0],
        0x18, 0xCC,
        0x01,
        0x00,
        0x00, 0x00,
        0x00
    };

    esp_coex_preference_set(ESP_COEX_PREFER_WIFI);

    uint8_t write_page_to[6] = { 0x01, 0x18, 0x0C, 0x02, 0x00, 0x04 };
    hci_rx_flush();
    tx_send_hci(write_page_to, sizeof(write_page_to));
    hci_wait_cmd_complete(0x0C18, 1000);
    
    lwbt_shim_reset_conn();
    hci_rx_flush();
    tx_send_hci(HCI_Create_Connection, sizeof(HCI_Create_Connection));  

    int timeout = 50;
    while (timeout-- > 0) {
        vTaskDelay(pdMS_TO_TICKS(100));
        
        int conn_ptr = *(int *)(ld_acl_env + 0);
        if (conn_ptr != 0) {
            vTaskDelay(pdMS_TO_TICKS(50));
            return true;
        }
    }
    return false;
}

bool HCI_Reset(void)
{
    uint8_t HCI_Reset[4] = {
        0x01, 0x03, 0x0C, 0x00
    };

    hci_rx_flush();
    tx_send_hci(HCI_Reset, sizeof(HCI_Reset));

    bool ok = hci_wait_cmd_complete(0x0C03, 2000);
    esp_coex_preference_set(ESP_COEX_PREFER_WIFI);

    uint8_t set_afh[14] = {
        0x01, 0x3F, 0x0C, 0x0A,
        0x00, 0x00, 0x80, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F
    };
    tx_send_hci(set_afh, sizeof(set_afh));
    hci_wait_cmd_complete(0x0C3F, 1000);

    return ok;
}

bool HCI_SPP(void)
{
    uint8_t HCI_Set_Event_Mask[12] = {
        0x01, 0x01, 0x0C, 0x08,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F
    };
    hci_rx_flush();
    tx_send_hci(HCI_Set_Event_Mask, sizeof(HCI_Set_Event_Mask));
    if (!hci_wait_cmd_complete(0x0C01, 1000)) {
        return false;
    }

    uint8_t HCI_Write_SSP[5] = {
        0x01, 0x56, 0x0C, 0x01, 0x01
    };
    hci_rx_flush();
    tx_send_hci(HCI_Write_SSP, sizeof(HCI_Write_SSP));
    return hci_wait_cmd_complete(0x0C56, 1000);
}

bool HCI_Set_Inquiry_Mode(uint8_t mode)
{
    uint8_t HCI_Set_Event_Mask[12] = {
        0x01, 0x01, 0x0C, 0x08,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x3F
    };
    hci_rx_flush();
    tx_send_hci(HCI_Set_Event_Mask, sizeof(HCI_Set_Event_Mask));
    if (!hci_wait_cmd_complete(0x0C01, 1000)) return false;

    uint8_t HCI_Write_Inquiry_Mode[5] = {
        0x01, 0x45, 0x0C, 0x01, mode
    };
    hci_rx_flush();
    tx_send_hci(HCI_Write_Inquiry_Mode, sizeof(HCI_Write_Inquiry_Mode));
    return hci_wait_cmd_complete(0x0C45, 1000);
}

bool HCI_Inquiry(void)
{
    if (!HCI_Set_Inquiry_Mode(0x02)) {
        return false;
    }

    uint8_t HCI_Inquiry[9] = {
        0x01, 0x01, 0x04, 0x05, 0x33, 0x8B, 0x9E, 0x04, 0x00
    };

    bt_scan_clear();
    hci_rx_flush();
    tx_send_hci(HCI_Inquiry, sizeof(HCI_Inquiry));

    bt_packet_t pkt;
    while (hci_rx(&pkt, 7000) > 0) {
        if (pkt.data[0] == 0x04 && (pkt.data[1] == 0x02 || pkt.data[1] == 0x22 || pkt.data[1] == 0x2F)) {
            bt_scan_process_packet(&pkt);
        }
        if (pkt.data[0] == 0x04 && pkt.data[1] == 0x01) {
            return pkt.data[3] == 0x00;
        }
    }

    return false;
}