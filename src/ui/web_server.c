/*
 * BrakS (Braktooth Standalone)
 * Copyright (c) 2026 W0rthlessS0ul
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; version 2 of the License.
 */

#include "web_server.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "esp_event.h"
#include "esp_http_server.h"
#include "esp_coexist.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "tcpip_adapter.h"

#include "html_assets.h"
#include "configs.h"
#include "exploits.h"
#include "hci_cmd.h"
#include "packet_engine.h"

#define LOG_BUF_SIZE   8192
#define LOG_CHUNK_MAX  1400
#define LOG_QUEUE_LEN  256
#define LOG_LINE_MAX   96

typedef struct {
    char text[LOG_LINE_MAX];
} web_log_msg_t;

extern const char *bt_log_colorize(const char *src, char *dst, size_t dst_sz);

static portMUX_TYPE s_log_mux = portMUX_INITIALIZER_UNLOCKED;
static QueueHandle_t s_log_queue = NULL;
static char s_log_buf[LOG_BUF_SIZE];
static size_t s_log_head = 0;
static size_t s_log_tail = 0;

static uint8_t s_target_mac[6] = {0};
static uint8_t s_exploit_id = 0;
static exploit_args_t s_task_args = {0};
static volatile bool s_scanning = false;

static void web_log_task(void *arg)
{
    (void)arg;
    web_log_msg_t msg;
    char colored[256];

    while (1) {
        if (xQueueReceive(s_log_queue, &msg, portMAX_DELAY) == pdTRUE) {
            size_t len = strlen(msg.text);

            taskENTER_CRITICAL(&s_log_mux);
            for (size_t i = 0; i < len; i++) {
                s_log_buf[s_log_head] = msg.text[i];
                s_log_head = (s_log_head + 1) % LOG_BUF_SIZE;
                if (s_log_head == s_log_tail) {
                    s_log_tail = (s_log_tail + 1) % LOG_BUF_SIZE;
                }
            }
            taskEXIT_CRITICAL(&s_log_mux);

            fputs(bt_log_colorize(msg.text, colored, sizeof(colored)), stdout);
        }
    }
}

static void web_log_init(void)
{
    if (s_log_queue == NULL) {
        s_log_queue = xQueueCreate(LOG_QUEUE_LEN, sizeof(web_log_msg_t));
        if (s_log_queue != NULL) {
            xTaskCreatePinnedToCore(web_log_task, "web_log", 3072, NULL, 2, NULL, 1);
        }
    }
}

void web_log_vpush(const char *fmt, va_list args)
{
    web_log_msg_t msg;
    int len = vsnprintf(msg.text, sizeof(msg.text) - 1, fmt, args);

    if (len <= 0) return;
    if (len >= (int)(sizeof(msg.text) - 1)) len = sizeof(msg.text) - 2;
    if (msg.text[len - 1] != '\n') {
        msg.text[len++] = '\n';
        msg.text[len] = '\0';
    }

    if (s_log_queue == NULL) {
        if (!xPortInIsrContext()) {
            char colored[256];
            fputs(bt_log_colorize(msg.text, colored, sizeof(colored)), stdout);
        }
        return;
    }

    if (xPortInIsrContext()) {
        BaseType_t woken = pdFALSE;
        xQueueSendFromISR(s_log_queue, &msg, &woken);
        if (woken) {
            portYIELD_FROM_ISR();
        }
    } else {
        xQueueSend(s_log_queue, &msg, 0);
    }
}

void web_log_push(const char *fmt, ...)
{
    va_list args;
    va_start(args, fmt);
    web_log_vpush(fmt, args);
    va_end(args);
}

static void url_decode(char *dst, const char *src, size_t dst_sz)
{
    size_t di = 0;
    for (size_t si = 0; src[si] != '\0' && di + 1 < dst_sz; si++) {
        if (src[si] == '%' && src[si + 1] && src[si + 2]) {
            char hex[3] = { src[si + 1], src[si + 2], '\0' };
            dst[di++] = (char)strtol(hex, NULL, 16);
            si += 2;
        } else {
            dst[di++] = src[si];
        }
    }
    dst[di] = '\0';
}

static bool parse_mac(const char *str, uint8_t mac[6])
{
    unsigned int b[6];
    int n = 0;
    if (sscanf(str, "%2x:%2x:%2x:%2x:%2x:%2x%n",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &n) != 6 || str[n] != '\0') {
        return false;
    }
    for (int i = 0; i < 6; i++) {
        mac[i] = (uint8_t)b[i];
    }
    return true;
}

static esp_err_t index_get_handler(httpd_req_t *req)
{
    httpd_resp_set_type(req, "text/html");
    httpd_resp_set_hdr(req, "Content-Encoding", "gzip");
    return httpd_resp_send(req, (const char *)index_html_gz, index_html_gz_len);
}

static esp_err_t start_get_handler(httpd_req_t *req)
{
    if (exploit_active || s_scanning) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Busy");
        return ESP_FAIL;
    }

    char query[96] = {0};
    char raw_mac[36] = {0};
    char mac_str[18] = {0};
    char id_str[8] = {0};

    if (httpd_req_get_url_query_str(req, query, sizeof(query)) != ESP_OK ||
        httpd_query_key_value(query, "mac", raw_mac, sizeof(raw_mac)) != ESP_OK ||
        httpd_query_key_value(query, "id", id_str, sizeof(id_str)) != ESP_OK) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Missing mac or id");
        return ESP_FAIL;
    }

    url_decode(mac_str, raw_mac, sizeof(mac_str));
    if (!parse_mac(mac_str, s_target_mac)) {
        httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Invalid MAC format");
        return ESP_FAIL;
    }

    s_exploit_id = (uint8_t)strtoul(id_str, NULL, 10);

    taskENTER_CRITICAL(&s_log_mux);
    s_log_tail = s_log_head;
    taskEXIT_CRITICAL(&s_log_mux);

    s_task_args.id = s_exploit_id;
    memcpy(s_task_args.mac, s_target_mac, sizeof(s_target_mac));
    esp_coex_preference_set(ESP_COEX_PREFER_WIFI);
    exploit_active = true;

    if (xTaskCreatePinnedToCore(exploit_exec, "exploit_exec", 8192, &s_task_args, 3, NULL, 1) != pdPASS) {
        exploit_active = false;
        httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Failed to start task");
        return ESP_FAIL;
    }

    return httpd_resp_sendstr(req, "OK");
}

static esp_err_t stop_get_handler(httpd_req_t *req)
{
    exploit_active = false;
    return httpd_resp_sendstr(req, "OK");
}

static void scan_task(void *arg)
{
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(200));

    esp_wifi_stop();
    esp_coex_preference_set(ESP_COEX_PREFER_BT);

    HCI_Inquiry();

    esp_wifi_start();
    esp_wifi_set_protocol(ESP_IF_WIFI_AP, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);
    esp_wifi_set_max_tx_power(60);
    esp_wifi_set_bandwidth(ESP_IF_WIFI_AP, WIFI_BW_HT20);
    esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
    esp_coex_preference_set(ESP_COEX_PREFER_WIFI);

    s_scanning = false;
    vTaskDelete(NULL);
}

static esp_err_t scan_get_handler(httpd_req_t *req)
{
    httpd_resp_set_type(req, "application/json");

    char query[32] = {0};
    char get_val[8] = {0};
    bool want_results = (httpd_req_get_url_query_str(req, query, sizeof(query)) == ESP_OK &&
                         httpd_query_key_value(query, "get", get_val, sizeof(get_val)) == ESP_OK);

    if (!want_results) {
        if (exploit_active || s_scanning) {
            httpd_resp_send_err(req, HTTPD_400_BAD_REQUEST, "Busy");
            return ESP_FAIL;
        }

        s_scanning = true;
        if (xTaskCreatePinnedToCore(scan_task, "bt_scan", 4096, NULL, 3, NULL, 1) != pdPASS) {
            s_scanning = false;
            httpd_resp_send_err(req, HTTPD_500_INTERNAL_SERVER_ERROR, "Failed to start scan");
            return ESP_FAIL;
        }

        return httpd_resp_sendstr(req, "{\"status\":\"started\"}");
    }

    if (s_scanning) {
        return httpd_resp_sendstr(req, "{\"scanning\":true}");
    }

    if (g_scan_device_count == 0) {
        return httpd_resp_sendstr(req, "[]");
    }

    char *json = malloc(4096);
    if (!json) {
        return httpd_resp_sendstr(req, "[]");
    }

    size_t off = 0;
    json[off++] = '[';

    for (uint16_t i = 0; i < g_scan_device_count; i++) {
        char safe_name[64];
        size_t di = 0;
        for (size_t si = 0; g_scan_devices[i].name[si] != '\0' && di + 2 < sizeof(safe_name); si++) {
            unsigned char c = (unsigned char)g_scan_devices[i].name[si];
            if (c == '"' || c == '\\') {
                safe_name[di++] = '\\';
                safe_name[di++] = (char)c;
            } else if (c >= 0x20) {
                safe_name[di++] = (char)c;
            }
        }
        safe_name[di] = '\0';

        int n;
        if (g_scan_devices[i].rssi != -127) {
            n = snprintf(json + off, 4096 - off,
                         "%s{\"name\":\"%s\",\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"rssi\":%d}",
                         (i > 0) ? "," : "",
                         safe_name,
                         g_scan_devices[i].mac[0], g_scan_devices[i].mac[1], g_scan_devices[i].mac[2],
                         g_scan_devices[i].mac[3], g_scan_devices[i].mac[4], g_scan_devices[i].mac[5],
                         g_scan_devices[i].rssi);
        } else {
            n = snprintf(json + off, 4096 - off,
                         "%s{\"name\":\"%s\",\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\"}",
                         (i > 0) ? "," : "",
                         safe_name,
                         g_scan_devices[i].mac[0], g_scan_devices[i].mac[1], g_scan_devices[i].mac[2],
                         g_scan_devices[i].mac[3], g_scan_devices[i].mac[4], g_scan_devices[i].mac[5]);
        }

        if (n < 0 || off + (size_t)n >= 4094) break;
        off += (size_t)n;
    }

    json[off++] = ']';
    json[off] = '\0';

    esp_err_t res = httpd_resp_send(req, json, off);
    free(json);
    return res;
}

static esp_err_t logs_get_handler(httpd_req_t *req)
{
    static char chunk[LOG_CHUNK_MAX];

    httpd_resp_set_type(req, "text/plain");

    chunk[0] = exploit_active ? '1' : '0';
    size_t count = 1;

    taskENTER_CRITICAL(&s_log_mux);
    while (s_log_tail != s_log_head && count < LOG_CHUNK_MAX - 1) {
        chunk[count++] = s_log_buf[s_log_tail];
        s_log_tail = (s_log_tail + 1) % LOG_BUF_SIZE;
    }
    taskEXIT_CRITICAL(&s_log_mux);

    return httpd_resp_send(req, chunk, count);
}

static esp_err_t status_get_handler(httpd_req_t *req)
{
    char resp[128];
    snprintf(resp, sizeof(resp),
             "{\"running\":%s,\"mac\":\"%02X:%02X:%02X:%02X:%02X:%02X\",\"id\":%u}",
             exploit_active ? "true" : "false",
             s_target_mac[0], s_target_mac[1], s_target_mac[2],
             s_target_mac[3], s_target_mac[4], s_target_mac[5],
             s_exploit_id);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, resp);
}

static void wifi_init_softap(void)
{
    tcpip_adapter_init();
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    wifi_config_t ap_cfg = {0};
    ap_cfg.ap.channel = 1;
    ap_cfg.ap.max_connection = 2;
    ap_cfg.ap.beacon_interval = 100;

    size_t ssid_len = strlen(ap_ssid);
    if (ssid_len > sizeof(ap_cfg.ap.ssid)) ssid_len = sizeof(ap_cfg.ap.ssid);
    memcpy(ap_cfg.ap.ssid, ap_ssid, ssid_len);
    ap_cfg.ap.ssid_len = (uint8_t)ssid_len;

    size_t pass_len = strlen(ap_pass);
    if (pass_len >= 8) {
        if (pass_len >= sizeof(ap_cfg.ap.password)) pass_len = sizeof(ap_cfg.ap.password) - 1;
        memcpy(ap_cfg.ap.password, ap_pass, pass_len);
        ap_cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
    } else {
        ap_cfg.ap.authmode = WIFI_AUTH_OPEN;
    }

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(ESP_IF_WIFI_AP, &ap_cfg));
    ESP_ERROR_CHECK(esp_wifi_start());
    esp_wifi_set_protocol(ESP_IF_WIFI_AP, WIFI_PROTOCOL_11B | WIFI_PROTOCOL_11G);
    esp_wifi_set_bandwidth(ESP_IF_WIFI_AP, WIFI_BW_HT20);
    esp_wifi_set_max_tx_power(60);
    esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
    esp_coex_preference_set(ESP_COEX_PREFER_WIFI);
}

void web_server_init(void)
{
    web_log_init();
    wifi_init_softap();

    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.core_id = 1;
    config.task_priority = tskIDLE_PRIORITY + 6;
    config.stack_size = 6144;
    config.max_open_sockets = 10;
    config.lru_purge_enable = true;
    config.recv_wait_timeout = 3;
    config.send_wait_timeout = 3;

    httpd_handle_t server = NULL;
    if (httpd_start(&server, &config) == ESP_OK) {
        const httpd_uri_t uris[] = {
            { .uri = "/",           .method = HTTP_GET, .handler = index_get_handler },
            { .uri = "/api/start",  .method = HTTP_GET, .handler = start_get_handler },
            { .uri = "/api/stop",   .method = HTTP_GET, .handler = stop_get_handler },
            { .uri = "/api/scan",   .method = HTTP_GET, .handler = scan_get_handler },
            { .uri = "/api/logs",   .method = HTTP_GET, .handler = logs_get_handler },
            { .uri = "/api/status", .method = HTTP_GET, .handler = status_get_handler },
        };
        for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
            httpd_register_uri_handler(server, &uris[i]);
        }
    }
}