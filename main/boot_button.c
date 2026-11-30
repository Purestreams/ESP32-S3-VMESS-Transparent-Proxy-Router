#include "sdkconfig.h"
#include "boot_button.h"
#include "proxy_mode.h"
#include "driver/gpio.h"
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "nvs_flash.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#define BOOT_PIN GPIO_NUM_0
#define DEBOUNCE_MS 50u
#define RESET_HOLD_MS 10000u
static const char *TAG="boot_button";
boot_button_action_t boot_button_step(boot_button_state_t *s,bool pressed,uint32_t now) {
    if (pressed && !s->down) { s->down=true;s->long_fired=false;s->since=now;return BUTTON_NONE; }
    if (pressed && s->down && !s->long_fired && (uint32_t)(now-s->since)>=RESET_HOLD_MS) {
        s->long_fired=true;return BUTTON_FACTORY_RESET;
    }
    if (!pressed && s->down) {
        uint32_t duration=(uint32_t)(now-s->since);bool held=s->long_fired;
        s->down=false;s->long_fired=false;
        if (!held && duration>=RESET_HOLD_MS) return BUTTON_FACTORY_RESET;
        if (!held && duration>=DEBOUNCE_MS) return BUTTON_SHORT;
    }
    return BUTTON_NONE;
}
static void execute(boot_button_action_t action) {
    if (action==BUTTON_SHORT) { proxy_mode_toggle();return; }
    if (action==BUTTON_FACTORY_RESET) {
        ESP_LOGW(TAG,"factory reset: erasing NVS settings and credentials");
        esp_err_t e=nvs_flash_erase();
        if (e!=ESP_OK) { ESP_LOGE(TAG,"factory reset failed: %s",esp_err_to_name(e));return; }
        esp_restart();
    }
}
#if !CONFIG_PROXY_QEMU_OPENETH
static void button_task(void *arg) {
    (void)arg;boot_button_state_t state={0};
    /* Holding BOOT while powering on is a boot strap, not a reset request. */
    while (gpio_get_level(BOOT_PIN)==0) vTaskDelay(pdMS_TO_TICKS(25));
    bool raw=false, stable=false; uint32_t changed=0;
    for (;;) {
        uint32_t now=(uint32_t)(esp_timer_get_time()/1000);
        bool sample=gpio_get_level(BOOT_PIN)==0;
        if (sample!=raw) { raw=sample; changed=now; }
        if (raw!=stable && (uint32_t)(now-changed)>=DEBOUNCE_MS) stable=raw;
        execute(boot_button_step(&state,stable,now));
        vTaskDelay(pdMS_TO_TICKS(25));
    }
}
#endif
esp_err_t boot_button_start(void) {
#if CONFIG_PROXY_QEMU_OPENETH
    return ESP_OK;
#else
    gpio_config_t cfg={.pin_bit_mask=1ULL<<BOOT_PIN,.mode=GPIO_MODE_INPUT,.pull_up_en=GPIO_PULLUP_ENABLE,.pull_down_en=GPIO_PULLDOWN_DISABLE,.intr_type=GPIO_INTR_DISABLE};
    esp_err_t e=gpio_config(&cfg);if(e!=ESP_OK)return e;
    return xTaskCreatePinnedToCore(button_task,"boot_button",4096,NULL,4,NULL,0)==pdPASS?ESP_OK:ESP_ERR_NO_MEM;
#endif
}
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
static boot_button_state_t simulated;
void boot_button_test_event(bool pressed) {
    execute(boot_button_step(&simulated,pressed,(uint32_t)(esp_timer_get_time()/1000)));
}
#endif
