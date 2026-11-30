#pragma once
#include <stdbool.h>
#include "esp_err.h"
esp_err_t memory_diagnostics_start(void);
unsigned memory_diagnostics_failed_attempts(void);
unsigned memory_diagnostics_last_failed_size(void);
unsigned memory_diagnostics_last_failed_caps(void);
#include "sdkconfig.h"
#if CONFIG_PROXY_HEAP_FORENSICS
esp_err_t memory_diagnostics_trace_start(void);
void memory_diagnostics_checkpoint(const char *label, bool dump);
#endif
