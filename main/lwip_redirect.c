#include "lwip_redirect.h"
#include "dns_proxy.h"
#include "proxy_mode.h"
#include "dns_resolver.h"
#include "ipv4_reassembly.h"
#include "sdkconfig.h"
#if CONFIG_LWIP_IPV6_FORWARD
#error "IPv6 forwarding is unsupported: it would bypass the IPv4 proxy policy"
#endif
#include "lwip/ip4.h"
#include <stdbool.h>
#include <string.h>
#include <stdatomic.h>
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "lwip/inet_chksum.h"
#include "lwip/prot/ip.h"
#include "lwip/sys.h"
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
#include "esp_log.h"
#endif

/* Keep enough tombstones for ordinary bursts of short HTTP connections while
 * keeping synthetic ports disjoint and memory usage bounded. */
#define FLOW_COUNT CONFIG_PROXY_FLOW_CAPACITY
#define SYNTH_BASE 40000
#define PENDING_MS 30000u
#define RELEASED_MS (2u * CONFIG_LWIP_TCP_MSL + 2u * CONFIG_LWIP_TCP_TMR_INTERVAL)
struct flow { uint32_t client, target, updated; uint16_t client_port, target_port; bool used, claimed, retired, direct; };
static struct flow flows[FLOW_COUNT];
static portMUX_TYPE guard=portMUX_INITIALIZER_UNLOCKED;
static proxy_udp_diagnostic_t udp_diagnostics[PROXY_UDP_DIAG_CAPACITY];
static uint32_t udp_untracked;
static void udp_record_drop(uint32_t client,uint32_t target,uint16_t port,uint16_t bytes) {
    uint32_t now=sys_now();
    portENTER_CRITICAL(&guard);
    proxy_udp_diagnostic_t *entry=NULL;
    for(unsigned i=0;i<PROXY_UDP_DIAG_CAPACITY;i++) {
        proxy_udp_diagnostic_t *candidate=&udp_diagnostics[i];
        if(candidate->packets && candidate->client==client && candidate->target==target && candidate->port==port) { entry=candidate;break; }
        if(!entry && !candidate->packets) entry=candidate;
    }
    if(entry) {
        if(!entry->packets) { entry->client=client;entry->target=target;entry->port=port;entry->first_ms=now; }
        if(entry->packets!=UINT32_MAX) entry->packets++;
        if(UINT64_MAX-entry->bytes>=bytes) entry->bytes+=bytes; else entry->bytes=UINT64_MAX;
        entry->last_ms=now;
    } else if(udp_untracked!=UINT32_MAX) udp_untracked++;
    portEXIT_CRITICAL(&guard);
}
unsigned lwip_redirect_udp_snapshot(proxy_udp_diagnostic_t *out,unsigned capacity,uint32_t *untracked) {
    unsigned count=0;
    portENTER_CRITICAL(&guard);
    for(unsigned i=0;i<PROXY_UDP_DIAG_CAPACITY && count<capacity;i++)
        if(udp_diagnostics[i].packets) out[count++]=udp_diagnostics[i];
    if(untracked) *untracked=udp_untracked;
    portEXIT_CRITICAL(&guard);
    return count;
}
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
static unsigned flow_full_count;
static unsigned flow_reject_sent,flow_reject_error;
#endif
void lwip_redirect_init(void) {}
static struct netif *downstream;
static netif_output_fn original_output;
#if CONFIG_PROXY_RELAY_SELFTEST
static atomic_bool fail_next_attach;
void lwip_redirect_fail_next_attach_for_test(void) { atomic_store(&fail_next_attach,true); }
#endif
static uint16_t be16(const uint8_t *p) { return ((uint16_t)p[0]<<8)|p[1]; }
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
int lwip_redirect_canforward(struct pbuf *p,uint32_t destination) {
    (void)destination;
    uint8_t ttl;
    /* ESP-IDF 5.4.2 decrements an unsigned TTL before checking for expiry.
     * Drop zero here, after NAPT has selected forwarding but before decrement;
     * packets addressed to the device never enter this forwarding hook. */
    if (pbuf_copy_partial(p,&ttl,1,8)!=1 || ttl==0) return 0;
    return -1;
}
static void put16(uint8_t *p,uint16_t n) { p[0]=n>>8; p[1]=n; }
static void put32(uint8_t *p,uint32_t n) { p[0]=n>>24; p[1]=n>>16; p[2]=n>>8; p[3]=n; }
/* Reply only to a validated, unmapped SYN when allocation really failed.
 * Use the original output function: output_rewrite must not reinterpret an
 * unrelated target port that happens to equal REDIRECT_PORT. */
static err_t reject_new_syn(struct netif *netif,uint32_t client,uint32_t target,
                           uint16_t cp,uint16_t tp,uint32_t sequence,size_t data_len) {
    ip4_addr_t src,dst;src.addr=lwip_htonl(target);dst.addr=lwip_htonl(client);
    if(!target || ip4_addr_ismulticast(&src) || ip4_addr_isbroadcast(&src,netif))return ERR_VAL;
    struct pbuf *reply=pbuf_alloc(PBUF_LINK,40,PBUF_RAM);if(!reply)return ERR_MEM;
    err_t result=ERR_BUF;
    uint8_t wire[40]={0};wire[0]=0x45;put16(wire+2,40);wire[8]=64;wire[9]=IP_PROTO_TCP;
    put32(wire+12,target);put32(wire+16,client);
    put16(wire+20,tp);put16(wire+22,cp);put32(wire+28,sequence+1u+(uint32_t)data_len);
    wire[32]=0x50;wire[33]=0x14;
    uint16_t ip_sum=inet_chksum(wire,20);memcpy(wire+10,&ip_sum,2);
    if(pbuf_take(reply,wire,sizeof(wire))!=ERR_OK)goto out;
    if(pbuf_remove_header(reply,20))goto out;
    uint16_t tcp_sum=inet_chksum_pseudo(reply,IP_PROTO_TCP,20,&src,&dst);
    if(pbuf_add_header_force(reply,20))goto out;
    if(pbuf_take_at(reply,&tcp_sum,sizeof(tcp_sum),36)!=ERR_OK)goto out;
    result=original_output(netif,reply,&dst);
out:
    pbuf_free(reply);
    return result;
}
/* RFC 1624 update, using values expressed in network-order numeric form. */
static uint16_t adjust(uint16_t c, uint16_t old, uint16_t value) {
    uint32_t s=(uint16_t)~c+(uint16_t)~old+value;
    s=(s&0xffff)+(s>>16); s=(s&0xffff)+(s>>16); return (uint16_t)~s;
}
static uint16_t replace32(uint16_t c, uint32_t old, uint32_t value) {
    return adjust(adjust(c,old>>16,value>>16),old,value);
}
/* Local, private, link-local, multicast, special/reserved traffic bypasses the
 * proxy. Upstream LANs in RFC1918 are therefore not intercepted. */
static bool external(uint32_t ip) {
    uint8_t a=ip>>24, b=ip>>16, c=ip>>8, d=ip;
    /* 192.0.0.0/24 is special-purpose, but .9 and .10 are globally
     * reachable anycast assignments. 192.0.2.0/24 is documentation. */
    bool local_192_0 = a==192 && b==0 && ((c==0 && d!=9 && d!=10) || c==2);
    return a!=0 && a!=10 && a!=127 && a<224 && !(a==100 && b>=64 && b<=127) &&
           !(a==169 && b==254) && !(a==172 && b>=16 && b<=31) && !(a==192 && b==168) &&
           !local_192_0 && !(a==192 && b==88 && c==99) &&
           !(a==198 && (b==18 || b==19 || (b==51 && c==100))) &&
           !(a==203 && b==0 && c==113) && ip!=0xffffffff;
}
static bool client_address(uint32_t ip) { return (ip & 0xffffff00u)==0xc0a80400u && (ip&255)>1 && (ip&255)<255; }
/* The input hook runs before lwIP initializes its current-packet context.
 * Construct the TTL error on the known downstream netif and quote the full
 * original IP header, including options, and the first eight payload bytes. */
static void send_ttl_error(struct pbuf *original,struct netif *input,uint32_t client,uint32_t target,size_t ihl) {
    ip4_addr_t destination,original_dst;
    destination.addr=lwip_htonl(client);original_dst.addr=lwip_htonl(target);
    if (!target || ip4_addr_ismulticast(&original_dst) || ip4_addr_isbroadcast(&original_dst,input)) return;
    size_t quote=ihl+8;uint8_t data[8+60+8]={11,0,0,0,0,0,0,0};
    if (pbuf_copy_partial(original,data+8,quote,0)!=quote) return;
    uint16_t checksum=inet_chksum(data,8+quote);memcpy(data+2,&checksum,2);
    struct pbuf *reply=pbuf_alloc(PBUF_IP,8+quote,PBUF_RAM);if (!reply) return;
    if (pbuf_take(reply,data,8+quote)==ERR_OK)
        ip4_output_if(reply,netif_ip4_addr(input),&destination,64,0,IP_PROTO_ICMP,input);
    pbuf_free(reply);
}
/* The upstream may use globally routed addresses rather than RFC1918.  This
 * hook runs on the TCP/IP thread, which also owns netif_default and its IP. */
static bool upstream_subnet(uint32_t target) {
    struct netif *upstream=netif_default;
    if (!upstream || upstream==downstream || !netif_is_up(upstream)) return false;
    uint32_t address=lwip_ntohl(ip4_addr_get_u32(netif_ip4_addr(upstream)));
    uint32_t mask=lwip_ntohl(ip4_addr_get_u32(netif_ip4_netmask(upstream)));
    return address && mask && (target & mask)==(address & mask);
}
static int find_original(uint32_t client, uint16_t cp, uint32_t target, uint16_t tp, bool create, bool direct) {
    int found=-1, free_slot=-1; uint32_t now=sys_now();
    portENTER_CRITICAL(&guard);
    for (int i=0;i<FLOW_COUNT;i++) {
        struct flow *f=&flows[i];
        if (f->used && !f->claimed && (uint32_t)(now-f->updated) > (f->retired ? RELEASED_MS : PENDING_MS)) f->used=false;
        if (f->used && f->client==client && f->client_port==cp && f->target==target && f->target_port==tp) { found=i; break; }
        if (!f->used && free_slot<0) free_slot=i;
    }
    if (found<0 && create && free_slot>=0) {
        found=free_slot; flows[found]=(struct flow){.client=client,.target=target,.client_port=cp,.target_port=tp,.used=true,.direct=direct};
    }
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
    if(found<0 && create && free_slot<0)flow_full_count++;
#endif
    if (found>=0) flows[found].updated=now;
    portEXIT_CRITICAL(&guard); return found;
}
static bool flow_retired(int index) {
    bool retired=false;portENTER_CRITICAL(&guard);
    if(index>=0 && index<FLOW_COUNT)retired=flows[index].used && flows[index].retired;
    portEXIT_CRITICAL(&guard);return retired;
}
int lwip_redirect_claim_mode(uint32_t client, uint16_t port, uint32_t *target, uint16_t *tp, bool *direct) {
    int i=(int)port-SYNTH_BASE; if (i<0 || i>=FLOW_COUNT || !target || !tp) return -1;
    uint32_t resolver;if (!dns_resolver_ipv4(&resolver)) return -1;
    int result=-1; portENTER_CRITICAL(&guard);
    if (flows[i].used && !flows[i].claimed && !flows[i].retired && flows[i].client==client) {
        flows[i].claimed=true; *target=flows[i].target_port==53 ? resolver : flows[i].target; *tp=flows[i].target_port; if (direct) *direct=flows[i].direct; result=0;
    }
    portEXIT_CRITICAL(&guard); return result;
}
int lwip_redirect_claim(uint32_t client,uint16_t port,uint32_t *target,uint16_t *tp) {
    return lwip_redirect_claim_mode(client,port,target,tp,NULL);
}
void lwip_redirect_release(uint32_t client, uint16_t port) {
    int i=(int)port-SYNTH_BASE; if (i<0 || i>=FLOW_COUNT) return;
    portENTER_CRITICAL(&guard);
    if (flows[i].used && flows[i].client==client) { flows[i].claimed=false; flows[i].retired=true; flows[i].updated=sys_now(); }
    portEXIT_CRITICAL(&guard);
}
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
unsigned lwip_redirect_claimed_count(void) {
    unsigned count=0;
    portENTER_CRITICAL(&guard);
    for(int i=0;i<FLOW_COUNT;i++)if(flows[i].used && flows[i].claimed)count++;
    portEXIT_CRITICAL(&guard);
    return count;
}
unsigned lwip_redirect_unclaimed_count(void) {
    unsigned count=0;portENTER_CRITICAL(&guard);
    for(int i=0;i<FLOW_COUNT;i++)if(flows[i].used && !flows[i].claimed)count++;
    portEXIT_CRITICAL(&guard);return count;
}
unsigned lwip_redirect_retired_count(void) {
    unsigned count=0;portENTER_CRITICAL(&guard);
    for(int i=0;i<FLOW_COUNT;i++)if(flows[i].used && flows[i].retired)count++;
    portEXIT_CRITICAL(&guard);return count;
}
unsigned lwip_redirect_full_count(void) {
    portENTER_CRITICAL(&guard);unsigned count=flow_full_count;portEXIT_CRITICAL(&guard);return count;
}
unsigned lwip_redirect_reject_sent_count(void) {
    portENTER_CRITICAL(&guard);unsigned n=flow_reject_sent;portEXIT_CRITICAL(&guard);return n;
}
unsigned lwip_redirect_reject_error_count(void) {
    portENTER_CRITICAL(&guard);unsigned n=flow_reject_error;portEXIT_CRITICAL(&guard);return n;
}
#endif
#if CONFIG_PROXY_REDIRECT_SELFTEST
bool lwip_redirect_test_age(uint32_t client,uint16_t port,uint32_t age) {
    int i=(int)port-SYNTH_BASE;bool ok=false;
    if (i<0 || i>=FLOW_COUNT) return false;
    portENTER_CRITICAL(&guard);
    if (flows[i].used && flows[i].client==client) { flows[i].updated=sys_now()-age;ok=true; }
    portEXIT_CRITICAL(&guard);return ok;
}
#endif
static err_t output_rewrite(struct netif *netif, struct pbuf *p, const ip4_addr_t *destination) {
    uint8_t ip[60], tcp[20];
    if (p->tot_len<40 || pbuf_copy_partial(p,ip,20,0)!=20 || (ip[0]>>4)!=4 || ip[9]!=6) goto send;
    size_t ihl=(ip[0]&15)*4; if (ihl<20 || ihl>60 || p->tot_len<ihl+20 || pbuf_copy_partial(p,ip,ihl,0)!=ihl || pbuf_copy_partial(p,tcp,20,ihl)!=20) goto send;
    if (be16(tcp)!=REDIRECT_PORT) goto send;
    int idx=(int)be16(tcp+2)-SYNTH_BASE; uint32_t client=be32(ip+16), target=0; uint16_t cp=0,tp=0;
    if (idx<0 || idx>=FLOW_COUNT) goto send;
    portENTER_CRITICAL(&guard);
    if (flows[idx].used && flows[idx].client==client) { target=flows[idx].target; cp=flows[idx].client_port; tp=flows[idx].target_port; flows[idx].updated=sys_now(); }
    portEXIT_CRITICAL(&guard);
    if (!target) goto send;
    uint32_t src=be32(ip+12); uint16_t old_dst=be16(tcp+2);
    put16(ip+10,replace32(be16(ip+10),src,target)); put32(ip+12,target);
    uint16_t sum=replace32(be16(tcp+16),src,target);
    sum=adjust(sum,REDIRECT_PORT,tp); sum=adjust(sum,old_dst,cp);
    put16(tcp,tp); put16(tcp+2,cp); put16(tcp+16,sum);
    /* TCP keeps its pbuf for retransmission. Never rewrite it in place. */
    struct pbuf *copy=pbuf_clone(PBUF_LINK,PBUF_RAM,p);
    if (!copy) return ERR_MEM;
    if (pbuf_take_at(copy,ip,ihl,0)!=ERR_OK || pbuf_take_at(copy,tcp,20,ihl)!=ERR_OK) { pbuf_free(copy); return ERR_BUF; }
    err_t result=original_output(netif,copy,destination);
    pbuf_free(copy);
    return result;
send:
    return original_output(netif,p,destination);
}
err_t lwip_redirect_attach(struct netif *netif) {
#if CONFIG_PROXY_RELAY_SELFTEST
    if (atomic_exchange(&fail_next_attach,false)) return ERR_IF;
#endif
    if (!netif || !netif->output || downstream) return ERR_ARG;
    downstream=netif; original_output=netif->output; netif->output=output_rewrite; proxy_ipv4_reassembly_start(); return ERR_OK;
}
int lwip_redirect_ip4_input(struct pbuf *p, struct netif *input) {
    uint8_t ip[60], tcp[20];
    if (p->tot_len<20 || pbuf_copy_partial(p,ip,20,0)!=20 || (ip[0]>>4)!=4) return 0;
    uint32_t client=be32(ip+12), target=be32(ip+16);
    /* lwIP routes even with NAPT disabled. Enforce the startup boundary at
     * input, where the ingress interface is available, including for spoofed
     * source addresses. Keep local management and DHCP broadcasts working. */
    if (input && lwip_ntohl(ip4_addr_get_u32(netif_ip4_addr(input)))==0xc0a80401u &&
        (!downstream || input!=downstream || !input->napt)) {
        ip4_addr_t dest; dest.addr=lwip_htonl(target);
        if (target!=0xc0a80401u && !ip4_addr_ismulticast(&dest) && !ip4_addr_isbroadcast(&dest,input)) {
            pbuf_free(p); return 1;
        }
    }
    if (!downstream) return 0;
    if (input!=downstream) {
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
        /* Test-only visibility into upstream DNS replies, without names. */
        if (ip[9]==17) {
            size_t h=(ip[0]&15u)*4u;uint8_t udp[12];
            if (h>=20 && h<=60 && pbuf_copy_partial(p,udp,sizeof(udp),h)==sizeof(udp) && be16(udp)==53)
                ESP_LOGI("dns_trace","upstream reply src=%lu id=%u flags=%04x",(unsigned long)be32(ip+12),be16(udp+8),be16(udp+10));
        }
#endif
        /* ESP-IDF's NAPT lookup runs before lwIP's own IP reassembly and
         * interprets each fragment as if it contained a transport header.
         * Reassemble packets addressed to this interface first, including
         * locally destined traffic, then let the ordinary input path choose
         * between NAPT forwarding and local delivery. */
        uint32_t local=lwip_ntohl(ip4_addr_get_u32(netif_ip4_addr(input)));
        if (local && target==local && (ip[9]==6 || ip[9]==17) && (be16(ip+6)&0x3fff)) {
            struct pbuf *assembled=proxy_ipv4_reassemble(p,input);
            if (assembled) ip4_input(assembled,input);
            return 1;
        }
        return 0;
    }
    if (!client_address(client)) {
        /* Keep DHCP/broadcast and packets addressed to the gateway local,
         * but never route a spoofed source around the transparent proxy. */
        ip4_addr_t dest; dest.addr=lwip_htonl(target);
        uint32_t local=lwip_ntohl(ip4_addr_get_u32(netif_ip4_addr(input)));
        if (target!=local && !ip4_addr_ismulticast(&dest) && !ip4_addr_isbroadcast(&dest,input)) goto drop;
        return 0;
    }
    if ((ip[9]==6 || ip[9]==17) && (be16(ip+6)&0x3fff)) {
        struct pbuf *assembled=proxy_ipv4_reassemble(p,input);
        if (assembled) ip4_input(assembled,input);
        return 1;
    }
    if (ip[9]==17) {
        size_t h=(ip[0]&15)*4; uint16_t total=be16(ip+2); uint8_t udp[8];
        if (h<20 || h>60 || p->len<h || total<h+8 || total>p->tot_len || pbuf_copy_partial(p,udp,8,h)!=8) goto drop;
        if (be16(udp+2)!=53) {
            /* Keep local/LAN traffic and explicit direct mode working. Other
             * UDP cannot use VMess: never let NAPT silently bypass it. */
            if (proxy_mode_enabled() && external(target) && !upstream_subnet(target)) {
                uint8_t ntp_first=0;
                bool ntp=be16(udp+2)==123 && be16(udp+4)==total-h && total>=h+8+48 &&
                    pbuf_copy_partial(p,&ntp_first,1,h+8)==1 &&
                    (ntp_first&7u)==3u && ((ntp_first>>3)&7u)>=3u && ((ntp_first>>3)&7u)<=4u;
                if(!ntp) {
                    udp_record_drop(client,target,be16(udp+2),total-h);
                    goto drop;
                }
            }
            return 0;
        }
        if (pbuf_copy_partial(p,ip,h,0)!=h || inet_chksum(ip,h)!=0 || !be16(udp) || be16(udp+4)!=total-h) goto drop;
        /* A nonlocal DNS packet would have crossed this router. Rewriting it
         * as local must not resurrect a packet whose hop limit has expired. */
        uint32_t local=lwip_ntohl(ip4_addr_get_u32(netif_ip4_addr(input)));
        if (!local) goto drop;
        bool expired=target!=local && ip[8]<=1;
        if (total<p->tot_len) pbuf_realloc(p,total);
        if (be16(udp+6)) {
            if (pbuf_remove_header(p,h)) goto drop;
            ip4_addr_t src,dst; src.addr=lwip_htonl(client); dst.addr=lwip_htonl(target);
            uint16_t sum=inet_chksum_pseudo(p,IP_PROTO_UDP,total-h,&src,&dst);
            /* Restore exactly the header just removed; Wi-Fi RX may be PBUF_REF. */
            if (pbuf_add_header_force(p,h)) goto drop;
            if (sum) goto drop;
        }
        if (expired) { send_ttl_error(p,input,client,target,h);goto drop; }
        dns_proxy_enqueue(input,client,be16(udp),target,p,h+8,total-h-8);
        goto drop;
    }
    if (ip[9]!=6) return 0;
    size_t preliminary_h=(ip[0]&15)*4; uint8_t ports[4];
    if (!external(target) || upstream_subnet(target)) {
        if (preliminary_h<20 || preliminary_h>60 || pbuf_copy_partial(p,ports,4,preliminary_h)!=4 || be16(ports+2)!=53) return 0;
    }
    size_t ihl=(ip[0]&15)*4; uint16_t total=be16(ip+2);
    if (ihl<20 || ihl>60 || p->len<ihl || total<ihl+20 || total>p->tot_len || pbuf_copy_partial(p,ip,ihl,0)!=ihl || inet_chksum(ip,ihl)!=0 || (be16(ip+6)&0x3fff)) goto drop;
    /* Do not let an invalid TCP checksum become valid after rewriting. */
    if (total<p->tot_len) pbuf_realloc(p,total);
    if (pbuf_remove_header(p,ihl)) goto drop;
    ip4_addr_t src,dst; src.addr=lwip_htonl(client); dst.addr=lwip_htonl(target);
    uint16_t checksum=inet_chksum_pseudo(p,IP_PROTO_TCP,total-ihl,&src,&dst);
    /* Restore exactly the header just removed; Wi-Fi RX may be PBUF_REF. */
    if (pbuf_add_header_force(p,ihl)) goto drop;
    if (checksum || pbuf_copy_partial(p,tcp,20,ihl)!=20 || ((tcp[12]>>4)*4)<20 || ((tcp[12]>>4)*4)>total-ihl) goto drop;
    uint16_t cp=be16(tcp),tp=be16(tcp+2); if (!cp || !tp) goto drop;
    uint32_t local=lwip_ntohl(ip4_addr_get_u32(netif_ip4_addr(input)));
    if (!local) goto drop;
    if (target!=local && ip[8]<=1) { send_ttl_error(p,input,client,target,ihl);goto drop; }
    bool syn=(tcp[13]&0x17)==0x02;
    bool direct=!proxy_mode_enabled();
    int idx=find_original(client,cp,target,tp,false,false);
    /* A retired tuple must not open a new SYN_RCVD PCB on its old synthetic
     * port. It remains reserved for delayed packets and output rewriting.
     * Existing pending/active SYN retransmissions still go to lwIP. */
    if(idx>=0 && syn && flow_retired(idx))goto drop;
    /* Keep an already-proxied flow mapped. New direct connections use NAPT,
     * except DNS addressed to the gateway, which needs a local TCP relay. */
    if (direct && target!=local && idx<0) return 0;
    if (idx<0 && syn) {
        idx=find_original(client,cp,target,tp,true,direct);
        /* Ignore malformed combinations, ACKs and RSTs: only a clean SYN
         * (plus optional ECN bits) with no matching mapping is refused. */
        if(idx<0 && (tcp[13]&0x3fu)==0x02u) {
            err_t result=reject_new_syn(input,client,target,cp,tp,be32(tcp+4),total-ihl-((tcp[12]>>4)*4));
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
            portENTER_CRITICAL(&guard);
            if(result==ERR_OK)flow_reject_sent++;else flow_reject_error++;
            portEXIT_CRITICAL(&guard);
#else
            (void)result;
#endif
        }
    }
    if (idx<0) goto drop;
    uint16_t new_cp=SYNTH_BASE+idx;
    put16(ip+10,replace32(be16(ip+10),target,local)); put32(ip+16,local);
    uint16_t sum=replace32(be16(tcp+16),target,local);
    sum=adjust(sum,cp,new_cp); sum=adjust(sum,tp,REDIRECT_PORT);
    put16(tcp,new_cp); put16(tcp+2,REDIRECT_PORT); put16(tcp+16,sum);
    if (pbuf_take_at(p,ip,ihl,0)!=ERR_OK || pbuf_take_at(p,tcp,20,ihl)!=ERR_OK) goto drop;
    return 0;
drop:
    pbuf_free(p); return 1;
}
