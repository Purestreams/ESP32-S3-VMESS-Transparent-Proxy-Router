#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "sdkconfig.h"
#include <sys/socket.h>
#include <arpa/inet.h>

/* Return a host-order IPv4 number shared by UDP and TCP DNS interception. */
static inline bool dns_resolver_ipv4(uint32_t *result) {
    struct in_addr address;
    if (!result || inet_pton(AF_INET,CONFIG_PROXY_DNS_RESOLVER,&address)!=1) return false;
    uint32_t ip=ntohl(address.s_addr), first=ip>>24;
    if (!first || first==127 || first>=224) return false;
    *result=ip; return true;
}
