/*
 * BrakS (Braktooth Standalone)
 * Copyright (c) 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#include <driver/gpio.h>
#include <esp_bt.h>
#include <esp_log.h>
#include <esp_task_wdt.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>
#include <nvs.h>
#include <nvs_flash.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/time.h>
#include <time.h>

#include "lwbt_shim.h"
#include "btlib.h"
#include "hooks.h"
#include "exploits.h"
#include "packet_engine.h"
#include "web_server.h"
#include "serial_cli.h"

void setup_bt(void)
{
    esp_bt_controller_config_t bt_cfg = BT_CONTROLLER_INIT_CONFIG_DEFAULT();

    if (esp_bt_controller_init(&bt_cfg) != ESP_OK) {
        bt_log_out("[BrakS][!] Failed to init BT controller\n");
        return;
    }

    if (esp_bt_controller_enable(ESP_BT_MODE_CLASSIC_BT) != ESP_OK) {
        bt_log_out("[BrakS][!] Failed to enable BT controller\n");
        return;
    }
}

void app_main(void)
{
    esp_err_t ret = nvs_flash_init();
    if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ret = nvs_flash_init();
    }
    ESP_ERROR_CHECK(ret);

    setup_bt();
    lwbt_shim_init();
    packet_engine_init();
    bt_apply_rom_hooks();

    volatile uint8_t detached = 0;
    if (detached) {
        hook_tx_acl_control(0, 0, 0, 0, 0, 0);
        hook_tx_acl_data(0, 0);
        hook_frame_isr(0, 0);
        hook_frame_isr_callback(0, 0, 0, 0);
        reversed_r_ld_acl_lmp_tx(0, 0, 0);
        custom_lc_reset_lc_default_state_funcs();
    }

    web_server_init();
    serial_cli_init();
}