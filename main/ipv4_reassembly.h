#pragma once
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "sdkconfig.h"
/* Called on lwIP's core thread. Always consumes the fragment. A completed,
 * contiguous datagram is returned to the caller, otherwise NULL. */
struct pbuf *proxy_ipv4_reassemble(struct pbuf *fragment, struct netif *input);
void proxy_ipv4_reassembly_start(void);
/* Diagnostic: call only on lwIP core thread. */
unsigned proxy_ipv4_reassembly_pending(void);
#if CONFIG_PROXY_REDIRECT_SELFTEST
enum proxy_reassembly_failure { REASS_FAIL_SLOT=1, REASS_FAIL_GROW, REASS_FAIL_OUTPUT };
void proxy_ipv4_reassembly_fail_next(enum proxy_reassembly_failure stage);
#endif
