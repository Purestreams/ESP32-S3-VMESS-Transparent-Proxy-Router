#include "gateway.h"
#include "dns_proxy.h"
#include "lwip_redirect.h"
#include "transparent_proxy.h"
#include "wifi_manager.h"
#include "proxy_mode.h"
#include <stdatomic.h>
#include <string.h>
#include "esp_log.h"
#include "esp_netif_net_stack.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "lwip/tcpip.h"
static atomic_bool started, napt;
static const proxy_settings_t *active_config;
/* Upper bits hold the network generation; lower two bits: unknown, success,
 * failure. A single atomic prevents old sessions from overwriting a reset. */
static atomic_uint proxy_state;
struct attach_context { struct netif *netif; SemaphoreHandle_t done; err_t result; };
static void attach_on_core(void *arg) {
    struct attach_context *c=arg; c->result=lwip_redirect_attach(c->netif); xSemaphoreGive(c->done);
}
esp_err_t gateway_start(const proxy_settings_t *cfg,esp_netif_t *ap) {
    if (!cfg || !ap) return ESP_ERR_INVALID_ARG;
    struct netif *netif=esp_netif_get_netif_impl(ap); if (!netif) return ESP_ERR_INVALID_STATE;
    struct attach_context c={.netif=netif,.result=ERR_IF}; c.done=xSemaphoreCreateBinary();
    if (!c.done) return ESP_ERR_NO_MEM;
    esp_err_t e=transparent_proxy_prepare(cfg);
    if (e!=ESP_OK) { vSemaphoreDelete(c.done); return e; }
    e=dns_proxy_start(cfg);
    if (e!=ESP_OK) { transparent_proxy_abort_prepare(); vSemaphoreDelete(c.done); return e; }
    e=transparent_proxy_activate();
    if (e!=ESP_OK) { dns_proxy_abort_start(); transparent_proxy_abort_prepare(); vSemaphoreDelete(c.done); return e; }
    err_t err=tcpip_callback(attach_on_core,&c);
    if (err==ERR_OK) xSemaphoreTake(c.done,portMAX_DELAY);
    vSemaphoreDelete(c.done);
    if (err!=ERR_OK || c.result!=ERR_OK) { dns_proxy_abort_start(); transparent_proxy_abort_prepare(); return ESP_FAIL; }
    transparent_proxy_commit();
    active_config=cfg;started=true;
    e=esp_netif_napt_enable(ap); if (e==ESP_OK) napt=true;
    else ESP_LOGE("gateway","NAPT unavailable: %s",esp_err_to_name(e));
    return e;
}
const char *gateway_status(void) {
    if (wifi_manager_subnet_conflict()) return "upstream subnet overlaps AP";
    if (!started) return "not started";
    if (proxy_mode_enabled() && settings_node_error(active_config,true)) return "not started";
    if (!napt) return "NAPT unavailable";
    if (!wifi_manager_connected()) return "waiting for upstream";
    if (!proxy_mode_enabled()) return "direct";
    if (!wifi_manager_time_synced()) return "waiting for clock";
    unsigned result=atomic_load(&proxy_state)&3u;
    return result==1 ? "connected" : result==2 ? "last connection failed" : "not yet tested";
}
bool gateway_napt_enabled(void) { return atomic_load(&napt); }
uint32_t gateway_proxy_epoch(void) { return atomic_load(&proxy_state)&~3u; }
void gateway_network_changed(void) {
    unsigned old=atomic_load(&proxy_state),next;
    do { next=(old+4u)&~3u; } while (!atomic_compare_exchange_weak(&proxy_state,&old,next));
}
void gateway_record_proxy_result(uint32_t epoch,bool success) {
    unsigned old=atomic_load(&proxy_state);
    while ((old&~3u)==epoch && !atomic_compare_exchange_weak(&proxy_state,&old,epoch|(success ? 1u : 2u))) {}
}
#if CONFIG_PROXY_RELAY_SELFTEST
unsigned gateway_test_proxy_result(void) { return atomic_load(&proxy_state)&3u; }
#endif
