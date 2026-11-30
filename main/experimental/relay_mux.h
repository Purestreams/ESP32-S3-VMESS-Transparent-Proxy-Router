#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Experimental raw byte-stream relay. It does not implement VMess or WS and
 * is not attached to the production transparent proxy. Both fds transfer
 * ownership to the relay only on a successful add. All calls are single-owner. */
typedef struct relay_mux relay_mux_t;
relay_mux_t *relay_mux_create(size_t max_connections, size_t pool_buffers, size_t buffer_size);
int relay_mux_add(relay_mux_t *mux, int downstream_fd, int upstream_fd);
int relay_mux_step(relay_mux_t *mux, unsigned timeout_ms);
size_t relay_mux_active(const relay_mux_t *mux);
size_t relay_mux_buffers_in_use(const relay_mux_t *mux);
bool relay_mux_pool_is_external(const relay_mux_t *mux);
uint64_t relay_mux_bytes_forwarded(const relay_mux_t *mux);
void relay_mux_destroy(relay_mux_t *mux);
