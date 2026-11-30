#include "proxy_mode.h"
#include "gateway.h"
#include <stdatomic.h>
#include "esp_log.h"
static atomic_bool enabled=ATOMIC_VAR_INIT(true);
bool proxy_mode_enabled(void) { return atomic_load(&enabled); }
void proxy_mode_toggle(void) {
    bool previous=atomic_load(&enabled);
    while (!atomic_compare_exchange_weak(&enabled,&previous,!previous)) {}
    gateway_network_changed();
    ESP_LOGI("proxy_mode","mode=%s",!previous?"proxy":"direct");
}
