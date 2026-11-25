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
/* Convert an accepted socket's synthetic peer port into its original target.
 * Arguments and results are host-order numeric IPv4 addresses and ports.
 * A claimed entry must be released after its connection is closed. */
int lwip_redirect_claim(uint32_t client_ip, uint16_t synthetic_port,
                        uint32_t *target_ip, uint16_t *target_port);
void lwip_redirect_release(uint32_t client_ip, uint16_t synthetic_port);
#if CONFIG_PROXY_RELAY_SELFTEST
/* Failure injection only in the QEMU relay test profile. */
void lwip_redirect_fail_next_attach_for_test(void);
#endif

#if CONFIG_PROXY_REDIRECT_SELFTEST
/* Test-only adjustment of a mapping timestamp, in milliseconds. */
bool lwip_redirect_test_age(uint32_t client, uint16_t port, uint32_t age);
#endif
