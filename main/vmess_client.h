#pragma once
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include "settings.h"

typedef struct vmess_client vmess_client_t;
/* One reader and one writer may operate simultaneously. Only close after both
 * have stopped. open requires an accurate system clock and a configured node.
 * Destination is an IPv4 address in network byte order (four octets). */
vmess_client_t *vmess_client_open(const proxy_settings_t *cfg, const uint8_t dest[4], uint16_t port);
/* Set before starting concurrent I/O. Zero disables idle expiry. Activity in
 * either direction refreshes it. DNS uses the default 30 seconds. */
void vmess_client_set_idle_timeout(vmess_client_t *s, uint32_t milliseconds);
/* Safe to query from the relay task while its writer is active. */
bool vmess_client_idle_expired(vmess_client_t *s);
ssize_t vmess_client_write(vmess_client_t *s, const void *data, size_t len);
ssize_t vmess_client_read(vmess_client_t *s, void *data, size_t len);
/* End the request stream while still permitting response reads. */
int vmess_client_shutdown_write(vmess_client_t *s);
void vmess_client_close(vmess_client_t *s);
/* Interrupt blocked session I/O from the other direction before joining tasks. */
void vmess_client_abort(vmess_client_t *s);
#if CONFIG_PROXY_TEST_MBOX_TRACE
int vmess_client_test_socket(const vmess_client_t *s);
#endif
#if CONFIG_PROXY_CRYPTO_SELFTEST
/* Test-only loopback exercise at the final permissible GCM counters. */
bool vmess_client_counter_selftest(void);
bool vmess_client_idle_selftest(void);
#endif

#if CONFIG_PROXY_VMESS_SELFTEST
void vmess_test_fail_timeout(int option);
bool vmess_test_timeout_socket_closed(void);
#endif
