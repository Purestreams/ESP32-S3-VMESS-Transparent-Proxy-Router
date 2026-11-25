#pragma once
#include "lwip_redirect.h"
#define LWIP_HOOK_IP4_INPUT(p, netif) lwip_redirect_ip4_input((p), (netif))
#define LWIP_HOOK_IP4_CANFORWARD(p, dest) lwip_redirect_canforward((p), (dest))
