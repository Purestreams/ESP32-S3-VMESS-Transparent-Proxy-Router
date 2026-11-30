#pragma once
#include <stdbool.h>
/* Startup default is proxy; this volatile selection is not saved across resets. */
bool proxy_mode_enabled(void);
void proxy_mode_toggle(void);
