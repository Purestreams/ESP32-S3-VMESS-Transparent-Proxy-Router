#include "memory_diagnostics.h"
#include "esp_heap_caps.h"
#include "esp_attr.h"
#include <stdatomic.h>
#if CONFIG_PROXY_HEAP_FORENSICS
#include "esp_heap_trace.h"
#include "esp_log.h"
static heap_trace_record_t trace_records[512];
static atomic_bool trace_enabled;
esp_err_t memory_diagnostics_trace_start(void) {
    esp_err_t e=heap_trace_init_standalone(trace_records,512);
    if(e!=ESP_OK)return e;
    e=heap_trace_start(HEAP_TRACE_ALL);
    if(e==ESP_OK)atomic_store(&trace_enabled,true);
    return e;
}
void memory_diagnostics_checkpoint(const char *label,bool dump) {
    if(!atomic_load(&trace_enabled))return;
    bool ok=heap_caps_check_integrity_all(true);
    heap_trace_summary_t summary={0};esp_err_t e=heap_trace_summary(&summary);
    ESP_LOGI("heap_forensics","%s integrity=%d records=%u capacity=%u overflow=%u summary_err=%d",label,ok,(unsigned)summary.count,(unsigned)summary.capacity,(unsigned)summary.has_overflowed,e);
    if(dump || !ok)heap_trace_dump();
}
#endif
static atomic_uint failed_attempts, last_failed_size, last_failed_caps;
static void IRAM_ATTR allocation_failed(size_t size,uint32_t caps,const char *function_name) {
    (void)function_name;
    atomic_store_explicit(&last_failed_size,(unsigned)size,memory_order_relaxed);
    atomic_store_explicit(&last_failed_caps,caps,memory_order_relaxed);
    atomic_fetch_add_explicit(&failed_attempts,1,memory_order_relaxed);
}
esp_err_t memory_diagnostics_start(void) { return heap_caps_register_failed_alloc_callback(allocation_failed); }
unsigned memory_diagnostics_failed_attempts(void) { return atomic_load_explicit(&failed_attempts,memory_order_relaxed); }
unsigned memory_diagnostics_last_failed_size(void) { return atomic_load_explicit(&last_failed_size,memory_order_relaxed); }
unsigned memory_diagnostics_last_failed_caps(void) { return atomic_load_explicit(&last_failed_caps,memory_order_relaxed); }
