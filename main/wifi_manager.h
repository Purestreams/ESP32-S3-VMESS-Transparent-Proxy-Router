#pragma once
#include "settings.h"
#include <stdbool.h>
#include "esp_netif.h"
esp_err_t wifi_manager_start(const proxy_settings_t *s);
esp_netif_t *wifi_manager_sta(void);
esp_netif_t *wifi_manager_ap(void);
bool wifi_manager_connected(void);
bool wifi_manager_time_synced(void);
bool wifi_manager_subnet_conflict(void);
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
esp_err_t wifi_manager_test_cycle_sta(void);
#endif
