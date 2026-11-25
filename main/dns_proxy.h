#pragma once
#include <stddef.h>
#include "sdkconfig.h"
#include <stdint.h>
#include "esp_err.h"
#include "settings.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#define DNS_PROXY_MAX_MESSAGE 1232
/* Start before attaching redirect. The config and netif must outlive jobs. */
esp_err_t dns_proxy_start(const proxy_settings_t *config);
/* Only valid while the redirect hook is not attached and no jobs are queued. */
void dns_proxy_abort_start(void);
/* Called only by lwIP core on the downstream input path. Copies the query. */
int dns_proxy_enqueue(struct netif *downstream, uint32_t client, uint16_t client_port,
                      uint32_t original_server, const struct pbuf *packet,
                      uint16_t offset, uint16_t length);

#if CONFIG_PROXY_RELAY_SELFTEST || CONFIG_PROXY_WIFI_INJECT_SELFTEST
unsigned dns_proxy_test_stack_min(void);
#endif
