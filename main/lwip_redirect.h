#pragma once
#include <stdint.h>
#include <stdbool.h>
#include "sdkconfig.h"
#include "lwip/err.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"

#define REDIRECT_PORT 15000
void lwip_redirect_init(void);
/* Attach must run on the lwIP TCP/IP thread after the downstream netif is up.
 * Before attachment and NAPT, the input hook drops nonlocal AP unicast. The
 * listener must be ready before attach. */
err_t lwip_redirect_attach(struct netif *downstream);
int lwip_redirect_ip4_input(struct pbuf *p, struct netif *input);
int lwip_redirect_canforward(struct pbuf *p, uint32_t destination);
#define PROXY_UDP_DIAG_CAPACITY 16
typedef struct {
    uint32_t client, target, first_ms, last_ms, packets;
    uint64_t bytes;
    uint16_t port;
} proxy_udp_diagnostic_t;
/* Copies a bounded snapshot. IPv4 addresses are host-order numeric values;
 * timestamps are monotonic milliseconds since boot (32-bit wrapping). */
unsigned lwip_redirect_udp_snapshot(proxy_udp_diagnostic_t *out, unsigned capacity,
                                    uint32_t *untracked);
/* Convert an accepted socket's synthetic peer port into its original target.
 * Arguments and results are host-order numeric IPv4 addresses and ports.
 * A claimed entry must be released after its connection is closed. */
int lwip_redirect_claim(uint32_t client_ip, uint16_t synthetic_port,
                        uint32_t *target_ip, uint16_t *target_port);
int lwip_redirect_claim_mode(uint32_t client_ip, uint16_t synthetic_port, uint32_t *target_ip, uint16_t *target_port, bool *direct);
void lwip_redirect_release(uint32_t client_ip, uint16_t synthetic_port);
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
unsigned lwip_redirect_claimed_count(void);
unsigned lwip_redirect_unclaimed_count(void);
unsigned lwip_redirect_retired_count(void);
unsigned lwip_redirect_full_count(void);
unsigned lwip_redirect_reject_sent_count(void);
unsigned lwip_redirect_reject_error_count(void);
#endif
#if CONFIG_PROXY_RELAY_SELFTEST
/* Failure injection only in the QEMU relay test profile. */
void lwip_redirect_fail_next_attach_for_test(void);
#endif

#if CONFIG_PROXY_REDIRECT_SELFTEST
/* Test-only adjustment of a mapping timestamp, in milliseconds. */
bool lwip_redirect_test_age(uint32_t client, uint16_t port, uint32_t age);
#endif
