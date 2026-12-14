/*
 * BrakS (Braktooth Standalone) - lwBT Compatibility Shim
 * Copyright (c) 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#pragma once
#include <stdint.h>
#include <stdbool.h>

void lwbt_shim_init(void);
void lwbt_shim_reset_conn(void);
void lwbt_shim_on_connected(const uint8_t target_mac_be[6]);

bool lwbt_run_sdp_discovery(const uint8_t target_mac_be[6], bool trigger_auth_after);

bool lwbt_send_raw_signal(uint8_t code, const uint8_t *payload, uint16_t len);

void lwbt_shim_feed_vhci(const uint8_t *data, uint16_t len);