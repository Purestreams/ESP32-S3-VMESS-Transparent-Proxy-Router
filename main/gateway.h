#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "settings.h"
#include "esp_netif.h"
esp_err_t gateway_start(const proxy_settings_t *config, esp_netif_t *ap);
const char *gateway_status(void);
bool gateway_napt_enabled(void);
/* Tag outcomes with the upstream network generation at session start. */
uint32_t gateway_proxy_epoch(void);
void gateway_network_changed(void);
void gateway_record_proxy_result(uint32_t epoch, bool success);
#if CONFIG_PROXY_RELAY_SELFTEST
unsigned gateway_test_proxy_result(void);
#endif
