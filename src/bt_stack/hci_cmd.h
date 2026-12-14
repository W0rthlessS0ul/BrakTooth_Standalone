/*
 * BrakS (Braktooth Standalone)
 * Copyright (c) 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#ifndef HCI_CMD
#define HCI_CMD

#include <stdbool.h>
#include <stdint.h>

#include "btlib.h"
#include "packet_engine.h"

typedef struct {
    uint16_t len;
    uint8_t data[260];
} hci_rx_pkt_t;

bool HCI_Create_Connection(uint8_t mac[6]);
bool HCI_Reset();
bool HCI_SPP();
bool HCI_Inquiry();

#endif