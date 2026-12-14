/*
 * Based on ESP32 Firmware Patching Framework
 * Copyright (c) 2020-2022 Matheus Garbelini
 *
 * Modified for BrakS (Braktooth Standalone), 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#include "rompatcher.h"
#include <esp_system.h>

rompatcher_config_t rompatcher_config[2] = {0};
RTC_NOINIT_ATTR uint32_t noinit_reset_reason;

void IRAM_ATTR rompatcher_handler(XtExcFrame *frame)
{
    uint8_t id = 0;
    uint32_t brk_addr1;

    RSR(128, brk_addr1);
    if (frame->pc == brk_addr1)
    {
        breakpoint_del(0);
    }
    else
    {
        breakpoint_del(1);
        id = 1;
    };

    rompatcher_config_t *rc = &rompatcher_config[id];

    if (rc->interrupt_level != ROMPATCHER_LEVEL_DEFAULT)
        SET_INTERRUPT_LEVEL(rc->interrupt_level);

    if (rc->callback)
    {
        rc->callback(frame);
        frame->pc += rc->return_offset;
    }
}
