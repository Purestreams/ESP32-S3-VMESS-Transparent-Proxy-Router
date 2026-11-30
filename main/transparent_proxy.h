#pragma once
#include "esp_err.h"
#include <stdbool.h>
#include "settings.h"
/* Starts a bounded listener; the caller may attach the lwIP redirect only after
 * this function succeeds. Settings must stay valid throughout its lifetime. */
esp_err_t transparent_proxy_start(const proxy_settings_t *config);
/* Gateway startup can prepare a listener without accepting until the redirect
 * hook has been attached. Abort is valid only before commit. */
esp_err_t transparent_proxy_prepare(const proxy_settings_t *config);
esp_err_t transparent_proxy_activate(void);
void transparent_proxy_commit(void);
void transparent_proxy_abort_prepare(void);
unsigned transparent_proxy_forwarded(void);
unsigned transparent_proxy_active(void);
unsigned transparent_proxy_peak_active(void);
unsigned transparent_proxy_capacity_rejections(void);
unsigned transparent_proxy_memory_rejections(void);
#if CONFIG_PROXY_RELAY_SELFTEST || CONFIG_PROXY_WIFI_INJECT_SELFTEST
unsigned transparent_proxy_test_upload_stack_min(void);
unsigned transparent_proxy_test_relay_stack_min(void);
unsigned transparent_proxy_test_upload_read_max(void);
#endif

#if CONFIG_PROXY_RELAY_SELFTEST
bool transparent_proxy_test_timeout_failures(void);
#endif
