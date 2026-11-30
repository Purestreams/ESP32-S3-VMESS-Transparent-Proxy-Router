#include "esp_log.h"
#include "nvs_flash.h"
#include "settings.h"
#include "wifi_manager.h"
#include "web_config.h"
#include "lwip_redirect.h"
#include "gateway.h"
#include "boot_button.h"
#include "memory_diagnostics.h"
#include "sdkconfig.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#if CONFIG_PROXY_TEST_EVENT_VMESS
void vmess_event_selftest_start(void);
#endif
#if CONFIG_PROXY_TEST_SHARED_RELAY_CORE
void relay_mux_selftest_start(void);
#endif
#if CONFIG_PROXY_RELAY_SELFTEST
void relay_selftest_start(void);
#endif
#if CONFIG_PROXY_NETWORK_BENCHMARK
void network_benchmark_start(void);
#endif
#if CONFIG_PROXY_DIRECT_VMESS_BENCHMARK
void vmess_benchmark_start(void);
#endif
#if CONFIG_PROXY_REDIRECT_SELFTEST
void lwip_redirect_selftest_start(void);
#endif
#if CONFIG_PROXY_VMESS_SELFTEST
void vmess_session_selftest_start(void);
#endif
#if CONFIG_PROXY_CRYPTO_SELFTEST
void vmess_crypto_selftest_start(void);
#endif
#if CONFIG_PROXY_WS_SELFTEST
void ws_selftest_start(void);
#endif
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
esp_err_t wifi_inject_prepare(esp_netif_t *ap);
#endif
#if CONFIG_PROXY_TEST_TIMEWAIT_UNREAD
void timewait_selftest_start(void);
#endif
void app_main(void) {
    ESP_ERROR_CHECK(memory_diagnostics_start());
    lwip_redirect_init();
    esp_err_t e = nvs_flash_init();
    /* Do not silently erase saved configuration and administrator credentials
     * on NVS errors. Recovery requires an explicit service action. */
    ESP_ERROR_CHECK(e);
    static proxy_settings_t config;
    ESP_ERROR_CHECK(settings_load(&config));
    ESP_ERROR_CHECK(wifi_manager_start(&config));
    ESP_ERROR_CHECK(web_config_start(&config));
    ESP_ERROR_CHECK(boot_button_start());
#if CONFIG_PROXY_NETWORK_BENCHMARK
    network_benchmark_start();
#endif
#if CONFIG_PROXY_DIRECT_VMESS_BENCHMARK
    vmess_benchmark_start();
#endif
#if !CONFIG_PROXY_QEMU_OPENETH
    /* esp_wifi_start is asynchronous; NAPT requires the AP netif to be up. */
    for (int i=0;i<100 && !esp_netif_is_netif_up(wifi_manager_ap());i++) vTaskDelay(pdMS_TO_TICKS(100));
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    ESP_ERROR_CHECK(wifi_inject_prepare(wifi_manager_ap()));
#endif
    e=esp_netif_is_netif_up(wifi_manager_ap()) ? gateway_start(&config,wifi_manager_ap()) : ESP_ERR_INVALID_STATE;
    if (e!=ESP_OK) ESP_LOGW("main","Gateway not fully active: %s",esp_err_to_name(e));
#endif
#if CONFIG_PROXY_TEST_EVENT_VMESS
    vmess_event_selftest_start();
#endif
#if CONFIG_PROXY_TEST_SHARED_RELAY_CORE
    relay_mux_selftest_start();
#endif
#if CONFIG_PROXY_RELAY_SELFTEST
    relay_selftest_start();
#endif
#if CONFIG_PROXY_REDIRECT_SELFTEST
    lwip_redirect_selftest_start();
#endif
#if CONFIG_PROXY_VMESS_SELFTEST
    vmess_session_selftest_start();
#endif
#if CONFIG_PROXY_CRYPTO_SELFTEST
    vmess_crypto_selftest_start();
#endif
#if CONFIG_PROXY_WS_SELFTEST
    ws_selftest_start();
#endif
#if CONFIG_PROXY_TEST_TIMEWAIT_UNREAD
    timewait_selftest_start();
#endif
#if CONFIG_PROXY_QEMU_OPENETH
    ESP_LOGW("main", "QEMU profile does not attach a production SoftAP");
#endif
}
