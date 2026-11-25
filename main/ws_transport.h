#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdatomic.h>
#include <sys/types.h>
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"

typedef struct {
    int fd;
    SemaphoreHandle_t write_lock;
    uint64_t remaining;
    uint8_t fragment_open;
    uint8_t current_fin;
    atomic_bool closed;
    atomic_uint_least32_t last_io_ms;
    uint32_t idle_timeout_ms;
} ws_transport_t;

/* The caller owns fd, sets socket timeouts, and closes it after ws_destroy.
 * Any error makes the transport unusable. A successful handshake consumes only
 * HTTP bytes, even when the first WebSocket frame arrived in the same packet.
 * One reader and one writer may operate concurrently. */
int ws_handshake(ws_transport_t *ws, int fd, const char *host, const char *path);
void ws_set_idle_timeout(ws_transport_t *ws, uint32_t milliseconds);
ssize_t ws_write(ws_transport_t *ws, const void *buffer, size_t length);
ssize_t ws_read(ws_transport_t *ws, void *buffer, size_t length);
void ws_destroy(ws_transport_t *ws);
