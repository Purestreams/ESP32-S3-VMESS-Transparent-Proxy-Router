#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "sdkconfig.h"
#include "esp_err.h"
esp_err_t boot_button_start(void);
/* Shared by GPIO polling and simulator tests. Times are monotonic milliseconds. */
typedef struct { bool down, long_fired; uint32_t since; } boot_button_state_t;
typedef enum { BUTTON_NONE, BUTTON_SHORT, BUTTON_FACTORY_RESET } boot_button_action_t;
boot_button_action_t boot_button_step(boot_button_state_t *s,bool pressed,uint32_t now);
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
void boot_button_test_event(bool pressed);
#endif
