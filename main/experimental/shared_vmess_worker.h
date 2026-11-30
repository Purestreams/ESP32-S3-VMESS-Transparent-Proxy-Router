#pragma once
#include <stdint.h>
#include "settings.h"
#include "esp_err.h"
/* submit takes ownership of fd and token only on success. -2 is a memory
 * pressure rejection; other failures return -1. Done is called once after
 * both sockets and all worker-owned state have been released. */
typedef void (*shared_vmess_done_fn)(void *token, bool node_success);
esp_err_t shared_vmess_worker_start(void);
void shared_vmess_worker_stop(void);
/* Close a rejected downstream socket; caller retains mapping until return. */
void shared_vmess_abort_fd(int fd);
int shared_vmess_submit(int fd, const uint8_t dest[4], uint16_t port,
                        const proxy_settings_t *settings, void *token,
                        shared_vmess_done_fn done);
unsigned shared_vmess_downstream_backpressure(void);
unsigned shared_vmess_downstream_blocked(void);
unsigned shared_vmess_pool_allocated(void);
unsigned shared_vmess_pool_waiters(void);
unsigned shared_vmess_pool_in_use(void);
unsigned shared_vmess_pool_used_bytes(void);
unsigned shared_vmess_pool_allocation_count(void);
unsigned shared_vmess_memory_pressure(void);
unsigned shared_vmess_abort_linger_failures(void);
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
int shared_vmess_diagnostic_request(bool trim);
unsigned shared_vmess_diagnostic_value(unsigned index);
#endif
