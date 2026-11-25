#pragma once
#include <stdbool.h>
#include "esp_err.h"
typedef struct {
    char sta_ssid[33], sta_password[65], ap_ssid[33], ap_password[65];
    char address[256], uuid[37], transport[4], path[256], host[256];
    unsigned short port;
} proxy_settings_t;
esp_err_t settings_load(proxy_settings_t *s);
esp_err_t settings_save(const proxy_settings_t *s);
bool settings_wifi_password_valid(const char *password, bool allow_empty);
/* NULL means valid. With require_node=false a completely empty node is allowed. */
const char *settings_node_error(const proxy_settings_t *s, bool require_node);
