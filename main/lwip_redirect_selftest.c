#include "sdkconfig.h"
#if CONFIG_PROXY_REDIRECT_SELFTEST
#include <string.h>
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/inet_chksum.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "lwip/tcpip.h"
#include "lwip/lwip_napt.h"
#include "subnet_utils.h"
#include "lwip_redirect.h"
#include "proxy_mode.h"
#include "ipv4_reassembly.h"
#include "lwip/timeouts.h"
#include "apps/dhcpserver/dhcpserver.h"
static struct netif fake, upstream;
static struct netif dhcp_interface;
static uint8_t dhcp_reply[1024];
static size_t dhcp_reply_len;
static uint8_t upstream_packet[128];
static size_t upstream_len;
static bool capture_large;
static bool large_error;
static uint8_t large_udp[4000];
static size_t large_received;
static unsigned large_fragments;
static uint8_t captured[4][128];
static size_t lengths[4];
static int captured_count;
static bool local_udp_received;
static void local_udp_receive(void *arg,struct udp_pcb *pcb,struct pbuf *p,const ip_addr_t *addr,u16_t port) {
    (void)arg;(void)pcb;
    uint8_t first=0;
    local_udp_received=port==123 && ip4_addr_get_u32(ip_2_ip4(addr))==lwip_htonl(0x08080808u) &&
                       p->tot_len==48 && pbuf_copy_partial(p,&first,1,0)==1 && first==0x1b;
    pbuf_free(p);
}
static uint16_t read16(const uint8_t *p) { return ((uint16_t)p[0]<<8)|p[1]; }
static uint32_t read32(const uint8_t *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void put16(uint8_t *p,uint16_t n) { p[0]=n>>8; p[1]=n; }
static void put32(uint8_t *p,uint32_t n) { p[0]=n>>24; p[1]=n>>16; p[2]=n>>8; p[3]=n; }
static err_t capture(struct netif *netif, struct pbuf *p,const ip4_addr_t *dst) {
    (void)netif; (void)dst;
    if (captured_count<4 && p->tot_len<=sizeof(captured[0])) {
        lengths[captured_count]=p->tot_len;
        pbuf_copy_partial(p,captured[captured_count],p->tot_len,0); captured_count++;
    }
    return ERR_OK;
}
static err_t capture_up(struct netif *n,struct pbuf *p,const ip4_addr_t *dst) {
    (void)n; (void)dst;
    /* A real Ethernet/Wi-Fi output must prepend a link-layer header. */
    if (pbuf_add_header(p,14)) { ESP_LOGE("redirect_test","forwarded packet lacks link headroom");return ERR_BUF; }
    if (pbuf_remove_header(p,14)) return ERR_BUF;
    if (capture_large) {
        uint8_t h[20];
        if (p->tot_len<20 || p->tot_len>1500 || pbuf_copy_partial(p,h,20,0)!=20 ||
            h[0]!=0x45 || read16(h+2)!=p->tot_len || read16(h+4)!=0x5a31 || inet_chksum(h,20) || h[8]!=63 || h[9]!=17 ||
            read32(h+12)!=0x0a010001u || read32(h+16)!=0x08080808u ||
            (size_t)(read16(h+6)&0x1fff)*8!=large_received ||
            large_received+p->tot_len-20>sizeof(large_udp) ||
            (!!(read16(h+6)&0x2000)!=(large_received+p->tot_len-20<sizeof(large_udp))) ||
            pbuf_copy_partial(p,large_udp+large_received,p->tot_len-20,20)!=p->tot_len-20) {
            large_error=true;return ERR_VAL;
        }
        large_received+=p->tot_len-20;large_fragments++;return ERR_OK;
    }
    if (p->tot_len>sizeof(upstream_packet)) return ERR_BUF;
    upstream_len=p->tot_len; pbuf_copy_partial(p,upstream_packet,upstream_len,0); return ERR_OK;
}
static err_t upstream_init(struct netif *n) { n->name[0]='u';n->name[1]='p';n->output=capture_up;n->mtu=1500;return ERR_OK; }
static err_t fake_init(struct netif *netif) { netif->name[0]='t'; netif->name[1]='s'; netif->output=capture; netif->mtu=1500; netif->flags=NETIF_FLAG_BROADCAST; return ERR_OK; }
static err_t capture_dhcp(struct netif *n,struct pbuf *p,const ip4_addr_t *dst) {
    (void)n; (void)dst;
    if (p->tot_len>sizeof(dhcp_reply)) return ERR_BUF;
    dhcp_reply_len=pbuf_copy_partial(p,dhcp_reply,p->tot_len,0); return ERR_OK;
}
static err_t dhcp_init(struct netif *n) {
    n->name[0]='d'; n->name[1]='h'; n->output=capture_dhcp; n->mtu=1500;
    n->flags=NETIF_FLAG_BROADCAST; return ERR_OK;
}
static bool dhcp_offer_check(void) {
    ip4_addr_t ip,mask,gw; IP4_ADDR(&ip,192,168,4,1); IP4_ADDR(&mask,255,255,255,0); gw=ip;
    if (!netif_add(&dhcp_interface,&ip,&mask,&gw,NULL,dhcp_init,ip4_input)) return false;
    netif_set_up(&dhcp_interface); netif_set_link_up(&dhcp_interface);
    dhcps_t *server=dhcps_new(); bool good=false;
    if (!server || dhcps_start(server,&dhcp_interface,ip)!=ERR_OK) goto done;
    /* Broadcast DHCPDISCOVER, with UDP checksum omitted as IPv4 permits. */
    uint8_t packet[20+8+244]={0}; packet[0]=0x45; put16(packet+2,sizeof(packet));
    packet[8]=64;packet[9]=17;put32(packet+16,0xffffffff);put16(packet+20,68);put16(packet+22,67);put16(packet+24,sizeof(packet)-20);
    uint8_t *dhcp=packet+28;dhcp[0]=1;dhcp[1]=1;dhcp[2]=6;dhcp[4]=0x12;dhcp[5]=0x34;
    dhcp[10]=0x80;dhcp[28]=0x02;dhcp[33]=0x42;
    dhcp[236]=0x63;dhcp[237]=0x82;dhcp[238]=0x53;dhcp[239]=0x63;
    dhcp[240]=53;dhcp[241]=1;dhcp[242]=1;dhcp[243]=255;
    uint16_t sum=inet_chksum(packet,20);memcpy(packet+10,&sum,2);
    struct pbuf *p=pbuf_alloc(PBUF_RAW,sizeof(packet),PBUF_RAM);
    if (!p) goto stop;
    if (pbuf_take(p,packet,sizeof(packet))!=ERR_OK) { pbuf_free(p); goto stop; }
    dhcp_reply_len=0;ip4_input(p,&dhcp_interface);
    if (dhcp_reply_len<28+240 || dhcp_reply[9]!=17 || read16(dhcp_reply+20)!=67 || read16(dhcp_reply+22)!=68 ||
        read32(dhcp_reply+28+16)!=0xc0a80402u) goto stop;
    bool dns=false,offer=false;
    for (size_t i=28+240;i<dhcp_reply_len;) {
        uint8_t code=dhcp_reply[i++];if (code==255) break;if (!code) continue;
        if (i>=dhcp_reply_len) goto stop;
        uint8_t n=dhcp_reply[i++];if (i+n>dhcp_reply_len) goto stop;
        if (code==6 && n==4 && read32(dhcp_reply+i)==0xc0a80401u) dns=true;
        if (code==53 && n==1 && dhcp_reply[i]==2) offer=true;
        i+=n;
    }
    good=dns && offer;
stop:
    dhcps_stop(server,&dhcp_interface);
done:
    if (server) dhcps_delete(server);
    netif_remove(&dhcp_interface); return good;
}
static struct pbuf *syn_client(uint32_t client,uint32_t dst,uint16_t port,bool corrupt,bool split) {
    uint8_t b[40]={0}; b[0]=0x45; put16(b+2,40); put16(b+4,123); b[8]=64; b[9]=6;
    put32(b+12,client); put32(b+16,dst); put16(b+20,50123); put16(b+22,port);
    put32(b+24,0x12345678); b[32]=0x50; b[33]=2; put16(b+34,4096);
    struct pbuf *p=pbuf_alloc(PBUF_RAW,split?20:40,PBUF_RAM); if (!p) return NULL;
    if (split) { struct pbuf *q=pbuf_alloc(PBUF_RAW,20,PBUF_RAM); if (!q) { pbuf_free(p); return NULL; } pbuf_cat(p,q); }
    pbuf_take(p,b,40); pbuf_remove_header(p,20);
    ip4_addr_t src, target; src.addr=lwip_htonl(client); target.addr=lwip_htonl(dst);
    uint16_t sum=inet_chksum_pseudo(p,6,20,&src,&target); pbuf_add_header(p,20);
    memcpy(b+36,&sum,2); sum=inet_chksum(b,20); memcpy(b+10,&sum,2); if (corrupt) b[39]^=1;
    pbuf_take(p,b,40); return p;
}
static struct pbuf *syn(uint32_t dst,uint16_t port,bool corrupt,bool split) {
    return syn_client(0xc0a80402u,dst,port,corrupt,split);
}
static bool flow_capacity_check(void) {
    for (unsigned i=0;i<300;i++) {
        uint32_t destination=0x0b000001u+i,target;uint16_t port;
        struct pbuf *p=syn(destination,80,false,false);if (!p) return false;
        if (lwip_redirect_ip4_input(p,&fake)!=0) {
            ESP_LOGE("redirect_test","flow capacity exhausted at %u",i);return false;
        }
        uint8_t packet[40];bool good=pbuf_copy_partial(p,packet,sizeof(packet),0)==sizeof(packet) &&
            read32(packet+16)==0xc0a80401u;
        pbuf_free(p);if (!good) return false;
        uint16_t synthetic=read16(packet+20);
        if (lwip_redirect_claim(0xc0a80402u,synthetic,&target,&port) || target!=destination || port!=80) return false;
        lwip_redirect_release(0xc0a80402u,synthetic);
    }
    return true;
}
static bool synthetic_flow(uint32_t destination,uint16_t *synthetic) {
    struct pbuf *p=syn(destination,80,false,false);if (!p) return false;
    if (lwip_redirect_ip4_input(p,&fake)!=0) return false;
    uint8_t b[40];bool ok=pbuf_copy_partial(p,b,sizeof(b),0)==sizeof(b);
    if (ok) *synthetic=read16(b+20);
    pbuf_free(p);return ok;
}
static bool flow_lifetime_check(void) {
    const uint32_t client=0xc0a80402u,hold=2u*CONFIG_LWIP_TCP_MSL+2u*CONFIG_LWIP_TCP_TMR_INTERVAL;
    uint32_t target;uint16_t port,a,b,c,d;
    if (!synthetic_flow(0x0bffff01u,&a) || lwip_redirect_claim(client,a,&target,&port) || target!=0x0bffff01u) return false;
    lwip_redirect_release(client,a);
    if (!lwip_redirect_test_age(client,a,hold-2000) || !synthetic_flow(0x0bffff02u,&b) || a==b) return false;
    if (lwip_redirect_claim(client,b,&target,&port) || target!=0x0bffff02u) return false;
    lwip_redirect_release(client,b);
    if (!lwip_redirect_test_age(client,a,hold+1000) || !synthetic_flow(0x0bffff03u,&c) || c!=a) return false;
    if (lwip_redirect_claim(client,c,&target,&port) || target!=0x0bffff03u) return false;
    /* Claimed mappings cannot expire, even when older than the hold time. */
    if (!lwip_redirect_test_age(client,c,hold+1000) || !synthetic_flow(0x0bffff04u,&d) || d==c) return false;
    lwip_redirect_release(client,c);
    /* An unclaimed SYN mapping can be reused after its pending timeout. */
    if (!lwip_redirect_test_age(client,d,31000) || !synthetic_flow(0x0bffff05u,&b) || b!=d) return false;
    if (lwip_redirect_claim(client,b,&target,&port) || target!=0x0bffff05u) return false;
    lwip_redirect_release(client,b);return true;
}
static struct pbuf *udp_packet(uint32_t src_ip,uint32_t dst_ip,uint16_t src_port,uint16_t dst_port) {
    uint8_t b[76]={0}; b[0]=0x45; put16(b+2,sizeof(b)); b[8]=64; b[9]=17;
    put32(b+12,src_ip); put32(b+16,dst_ip); put16(b+20,src_port); put16(b+22,dst_port); put16(b+24,56); b[28]=0x1b;
    struct pbuf *p=pbuf_alloc(PBUF_LINK,sizeof(b),PBUF_RAM); if (!p) return NULL;
    pbuf_take(p,b,sizeof(b)); pbuf_remove_header(p,20);
    ip4_addr_t src,dst; src.addr=lwip_htonl(src_ip); dst.addr=lwip_htonl(dst_ip);
    uint16_t sum=inet_chksum_pseudo(p,17,56,&src,&dst); if (!sum) sum=0xffff; pbuf_add_header(p,20);
    memcpy(b+26,&sum,2); sum=inet_chksum(b,20); memcpy(b+10,&sum,2); pbuf_take(p,b,sizeof(b)); return p;
}
static struct pbuf *fragment(struct pbuf *whole,uint16_t offset,uint16_t n,bool more) {
    uint8_t b[76]; if (n+20>sizeof(b) || pbuf_copy_partial(whole,b,20,0)!=20 || pbuf_copy_partial(whole,b+20,n,20+offset)!=n) return NULL;
    put16(b+2,20+n); put16(b+6,(offset/8)|(more?0x2000:0)); put16(b+10,0);
    uint16_t checksum=inet_chksum(b,20); memcpy(b+10,&checksum,2);
    struct pbuf *p=pbuf_alloc(PBUF_LINK,20+n,PBUF_RAM); if (!p) return NULL;
    if (pbuf_take(p,b,20+n)!=ERR_OK) { pbuf_free(p); return NULL; } return p;
}
static bool udp_valid(const uint8_t *b,size_t n,uint32_t src_ip,uint32_t dst_ip,uint16_t dst_port) {
    if (n!=76 || b[9]!=17 || read32(b+12)!=src_ip || read32(b+16)!=dst_ip || read16(b+22)!=dst_port || inet_chksum(b,20)) return false;
    struct pbuf *p=pbuf_alloc(PBUF_RAW,n-20,PBUF_RAM); if (!p) return false; pbuf_take(p,b+20,n-20);
    ip4_addr_t src,dst; src.addr=lwip_htonl(src_ip); dst.addr=lwip_htonl(dst_ip);
    bool ok=inet_chksum_pseudo(p,17,n-20,&src,&dst)==0; pbuf_free(p); return ok;
}
/* Reassemble AP ingress fragments, NAPT, then fragment at the uplink MTU. */
static bool large_forward_check(void) {
    static uint8_t packet[4020];
    memset(packet,0,sizeof(packet));packet[0]=0x45;put16(packet+2,sizeof(packet));put16(packet+4,0x5a31);
    packet[8]=64;packet[9]=17;put32(packet+12,0xc0a80402u);put32(packet+16,0x08080808u);
    put16(packet+20,52002);put16(packet+22,123);put16(packet+24,4000);
    for (unsigned i=28;i<sizeof(packet);i++) packet[i]=(uint8_t)(i*7u);
    struct pbuf *udp=pbuf_alloc(PBUF_RAW,4000,PBUF_RAM);if (!udp) return false;
    pbuf_take(udp,packet+20,4000);ip4_addr_t src,dst;src.addr=lwip_htonl(0xc0a80402u);dst.addr=lwip_htonl(0x08080808u);
    uint16_t sum=inet_chksum_pseudo(udp,17,4000,&src,&dst);pbuf_free(udp);
    if (!sum) sum=0xffff;
    memcpy(packet+26,&sum,2);
    sum=inet_chksum(packet,20);memcpy(packet+10,&sum,2);
    capture_large=true;large_error=false;large_received=0;large_fragments=0;
    for (int i=3;i>=0;i--) {
        uint8_t fragment_header[20];memcpy(fragment_header,packet,20);
        put16(fragment_header+2,1020);
        /* The last datagram fragment is the one at offset 3000. */
        put16(fragment_header+6,(i*1000/8)|(i==3?0:0x2000));put16(fragment_header+10,0);
        sum=inet_chksum(fragment_header,20);memcpy(fragment_header+10,&sum,2);
        struct pbuf *p=pbuf_alloc(PBUF_LINK,1020,PBUF_RAM);
        if (!p || pbuf_take(p,fragment_header,20)!=ERR_OK || pbuf_take_at(p,packet+20+i*1000,1000,20)!=ERR_OK) {
            if (p) pbuf_free(p);
            capture_large=false;return false;
        }
        ip4_input(p,&fake);
    }
    capture_large=false;
    if (large_error || large_received!=sizeof(large_udp) || large_fragments!=3 ||
        read16(large_udp+2)!=123 || read16(large_udp+4)!=4000 ||
        memcmp(large_udp+8,packet+28,3992)) return false;
    udp=pbuf_alloc(PBUF_RAW,4000,PBUF_RAM);if (!udp) return false;
    pbuf_take(udp,large_udp,4000);src.addr=lwip_htonl(0x0a010001u);
    bool good=inet_chksum_pseudo(udp,17,4000,&src,&dst)==0;pbuf_free(udp);return good;
}
static bool validate(const uint8_t *b,size_t len,uint32_t source,uint16_t source_port,uint32_t client) {
    if (len<40 || read32(b+12)!=source || read32(b+16)!=client || read16(b+20)!=source_port || read16(b+22)!=50123 || (b[33]&0x12)!=0x12 || inet_chksum(b,20)) return false;
    struct pbuf *p=pbuf_alloc(PBUF_RAW,len-20,PBUF_RAM); if (!p) return false;
    pbuf_take(p,b+20,len-20); ip4_addr_t src,dst; src.addr=lwip_htonl(source); dst.addr=lwip_htonl(client);
    bool ok=inet_chksum_pseudo(p,6,len-20,&src,&dst)==0; pbuf_free(p); return ok;
}
static void finish_expiration(void *arg) {
    (void)arg;
    unsigned n=proxy_ipv4_reassembly_pending();
    unsigned stack=uxTaskGetStackHighWaterMark(NULL)*sizeof(StackType_t);
    if (n || stack<768) ESP_LOGE("redirect_test","FAIL: %u fragment slots, lwip_stack_min=%u",n,stack);
    else ESP_LOGI("redirect_test","PASS: DHCP DNS, TCP rewrite, multi-client collision, flow lifetime, 300 flow mappings, NAPT, fragment ECN/TTL, MTU refragmentation and cache expiry; lwip_stack_min=%u",stack);
}
static bool set_fragment_id(struct pbuf *p,uint16_t id) {
    uint8_t h[20]; if (pbuf_copy_partial(p,h,20,0)!=20) return false;
    put16(h+4,id); put16(h+10,0); uint16_t c=inet_chksum(h,20); memcpy(h+10,&c,2);
    return pbuf_take_at(p,h,20,0)==ERR_OK;
}
static bool set_ttl(struct pbuf *p,uint8_t ttl) {
    uint8_t h[20];if (pbuf_copy_partial(p,h,20,0)!=20) return false;
    h[8]=ttl;put16(h+10,0);uint16_t sum=inet_chksum(h,20);memcpy(h+10,&sum,2);
    return pbuf_take_at(p,h,20,0)==ERR_OK;
}
static struct pbuf *large_fragment(uint32_t offset,uint16_t length,bool more,uint8_t ihl) {
    uint8_t data[60+1024]={0};
    if (length>1024 || (offset&7) || ihl<20 || ihl>60 || (ihl&3)) return NULL;
    data[0]=0x40|(ihl/4);put16(data+2,ihl+length);put16(data+4,0x4a51);
    put16(data+6,(offset/8)|(more?0x2000:0));data[8]=64;data[9]=17;
    put32(data+12,0xc0a80402u);put32(data+16,0x08080808u);
    for (uint16_t i=0;i<length;i++) data[ihl+i]=(uint8_t)((offset+i)*7u);
    uint16_t checksum=inet_chksum(data,ihl);memcpy(data+10,&checksum,2);
    struct pbuf *p=pbuf_alloc(PBUF_RAW,ihl+length,PBUF_RAM);
    if (p && pbuf_take(p,data,ihl+length)!=ERR_OK) { pbuf_free(p);return NULL; }
    return p;
}
static bool fragment_ttl_check(void) {
    for (unsigned reverse=0;reverse<2;reverse++) {
        struct pbuf *first=large_fragment(0,8,true,20),*last=large_fragment(8,8,false,20);
        if (!first || !last || !set_ttl(last,1)) { if (first) pbuf_free(first);if (last) pbuf_free(last);return false; }
        struct pbuf *result=proxy_ipv4_reassemble(reverse?last:first,&fake);
        if (result) { pbuf_free(result);pbuf_free(reverse?first:last);return false; }
        result=proxy_ipv4_reassemble(reverse?first:last,&fake);
        if (!result) return false;
        uint8_t header[20];bool good=pbuf_copy_partial(result,header,20,0)==20 && header[8]==1 && !inet_chksum(header,20);
        pbuf_free(result);if (!good) return false;
    }
    return !proxy_ipv4_reassembly_pending();
}
static bool set_tos(struct pbuf *p,uint8_t tos) {
    uint8_t h[20];if (pbuf_copy_partial(p,h,20,0)!=20) return false;
    h[1]=tos;put16(h+10,0);uint16_t sum=inet_chksum(h,20);memcpy(h+10,&sum,2);
    return pbuf_take_at(p,h,20,0)==ERR_OK;
}
static bool fragment_ecn_check(void) {
    for (unsigned a=0;a<4;a++) for (unsigned b=0;b<4;b++) for (unsigned reverse=0;reverse<2;reverse++) {
        struct pbuf *first=large_fragment(0,8,true,20),*last=large_fragment(8,8,false,20);
        if (!first || !last || !set_tos(first,0xa8|a) || !set_tos(last,0x50|b)) {
            if (first) pbuf_free(first);
            if (last) pbuf_free(last);
            return false;
        }
        struct pbuf *result=proxy_ipv4_reassemble(reverse?last:first,&fake);
        if (result) { pbuf_free(result);pbuf_free(reverse?first:last);return false; }
        result=proxy_ipv4_reassemble(reverse?first:last,&fake);
        bool invalid=(a==0)!=(b==0);
        if (invalid) { if (result) { pbuf_free(result);return false; } }
        else {
            if (!result) return false;
            unsigned expected=(a==3 || b==3)?3:(a==1 || b==1)?1:(a==2 || b==2)?2:0;
            uint8_t h[20];bool good=pbuf_copy_partial(result,h,20,0)==20 && h[1]==(0xa8|expected) && !inet_chksum(h,20);
            pbuf_free(result);if (!good) return false;
        }
        if (proxy_ipv4_reassembly_pending()) return false;
    }
    return true;
}
static bool fragment_interface_check(void) {
    /* Two datagrams have identical keys but different contents and arrive
     * interleaved on AP and STA, with opposite fragment order. */
    const uint8_t ap_first[8]={'a','p','-','f','i','r','s','t'};
    const uint8_t ap_last[8] ={'a','p','-','l','a','s','t','!'};
    const uint8_t sta_first[8]={'s','t','a','f','i','r','s','t'};
    const uint8_t sta_last[8] ={'s','t','a','-','l','a','s','t'};
    uint8_t data[16];
    struct pbuf *p=large_fragment(0,8,true,20);if (!p) return false;
    if (pbuf_take_at(p,ap_first,8,20)!=ERR_OK) { pbuf_free(p);return false; }
    struct pbuf *result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    p=large_fragment(8,8,false,20);if (!p) return false;
    if (pbuf_take_at(p,sta_last,8,20)!=ERR_OK) { pbuf_free(p);return false; }
    result=proxy_ipv4_reassemble(p,&upstream);if (result) { pbuf_free(result);return false; }
    if (proxy_ipv4_reassembly_pending()!=2) return false;
    p=large_fragment(8,8,false,20);if (!p) return false;
    if (pbuf_take_at(p,ap_last,8,20)!=ERR_OK) { pbuf_free(p);return false; }
    result=proxy_ipv4_reassemble(p,&fake);if (!result) return false;
    bool ok=pbuf_copy_partial(result,data,sizeof(data),20)==sizeof(data) &&
            !memcmp(data,ap_first,8) && !memcmp(data+8,ap_last,8);
    pbuf_free(result);if (!ok) return false;
    p=large_fragment(0,8,true,20);if (!p) return false;
    if (pbuf_take_at(p,sta_first,8,20)!=ERR_OK) { pbuf_free(p);return false; }
    result=proxy_ipv4_reassemble(p,&upstream);if (!result) return false;
    ok=pbuf_copy_partial(result,data,sizeof(data),20)==sizeof(data) &&
       !memcmp(data,sta_first,8) && !memcmp(data+8,sta_last,8);
    pbuf_free(result);return ok && !proxy_ipv4_reassembly_pending();
}
static bool ttl_zero_forward_check(uint16_t mapped) {
    for (unsigned direction=0;direction<2;direction++) for (unsigned fragmented=0;fragmented<2;fragmented++) {
        struct pbuf *p=direction?udp_packet(0x08080808,0x0a010001,123,mapped):udp_packet(0xc0a80402,0x08080808,52001,123);
        if (!p) return false;
        struct netif *input=direction?&upstream:&fake;
        upstream_len=0;captured_count=0;
        if (fragmented) {
            struct pbuf *first=fragment(p,0,24,true),*last=fragment(p,24,32,false);pbuf_free(p);
            if (!first || !last || !set_ttl(last,0)) { if (first) pbuf_free(first);if (last) pbuf_free(last);return false; }
            ip4_input(last,input);ip4_input(first,input);
        } else {
            if (!set_ttl(p,0)) { pbuf_free(p);return false; }
            ip4_input(p,input);
        }
        if (upstream_len || captured_count) return false;
    }
    struct udp_pcb *pcb=udp_new();if (!pcb) return false;
    if (udp_bind(pcb,IP_ADDR_ANY,18080)!=ERR_OK) { udp_remove(pcb);return false; }
    udp_recv(pcb,local_udp_receive,NULL);local_udp_received=false;
    struct pbuf *p=udp_packet(0x08080808,0x0a010001,123,18080);
    if (!p || !set_ttl(p,0)) { if (p) pbuf_free(p);udp_remove(pcb);return false; }
    ip4_input(p,&upstream);udp_remove(pcb);return local_udp_received;
}
static bool large_reassembly_check(void) {
    const uint32_t total=65515u,last=(total/1024u)*1024u;
    uint32_t heap_before=esp_get_free_heap_size();
    struct pbuf *p=large_fragment(last,total-last,false,20);if (!p) return false;
    struct pbuf *whole=proxy_ipv4_reassemble(p,&fake);if (whole) { pbuf_free(whole);return false; }
    for (uint32_t offset=0;offset<last;offset+=1024) {
        p=large_fragment(offset,1024,true,20);if (!p) return false;
        whole=proxy_ipv4_reassemble(p,&fake);
        if (whole && offset+1024!=last) { pbuf_free(whole);return false; }
    }
    if (!whole || whole->tot_len!=65535u) { if (whole) pbuf_free(whole);return false; }
    uint8_t h[20],buf[256];
    bool good=pbuf_copy_partial(whole,h,20,0)==20 && read16(h+2)==65535u && !inet_chksum(h,20);
    for (uint32_t offset=0;good && offset<total;offset+=sizeof(buf)) {
        uint16_t n=total-offset<sizeof(buf)?total-offset:sizeof(buf);
        if (pbuf_copy_partial(whole,buf,n,20+offset)!=n) { good=false;break; }
        for (uint16_t i=0;i<n;i++) if (buf[i]!=(uint8_t)((offset+i)*7u)) { good=false;break; }
    }
    pbuf_free(whole);
    /* The same payload cannot be combined with a 60-byte first header. */
    p=large_fragment(last,total-last,false,20);if (!p) return false;
    whole=proxy_ipv4_reassemble(p,&fake);if (whole) { pbuf_free(whole);return false; }
    p=large_fragment(0,8,true,60);if (!p) return false;
    whole=proxy_ipv4_reassemble(p,&fake);
    if (whole) { pbuf_free(whole);return false; }
    return good && !proxy_ipv4_reassembly_pending() && esp_get_free_heap_size()+256>=heap_before;
}
static bool reassembly_allocation_failure_check(void) {
    uint32_t heap_before=esp_get_free_heap_size();
    struct pbuf *p,*result;
    proxy_ipv4_reassembly_fail_next(REASS_FAIL_SLOT);
    p=large_fragment(0,8,true,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    if (proxy_ipv4_reassembly_pending()) return false;
    proxy_ipv4_reassembly_fail_next(REASS_FAIL_GROW);
    p=large_fragment(0,8,true,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    if (proxy_ipv4_reassembly_pending()) return false;
    /* A failed growth after an earlier successful allocation must free both. */
    p=large_fragment(0,8,true,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    proxy_ipv4_reassembly_fail_next(REASS_FAIL_GROW);
    p=large_fragment(2048,8,true,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    if (proxy_ipv4_reassembly_pending()) return false;
    p=large_fragment(0,8,true,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    proxy_ipv4_reassembly_fail_next(REASS_FAIL_OUTPUT);
    p=large_fragment(8,8,false,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    if (proxy_ipv4_reassembly_pending()) return false;
    /* A later valid datagram must still complete using the reclaimed slot. */
    p=large_fragment(0,8,true,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (result) { pbuf_free(result);return false; }
    p=large_fragment(8,8,false,20);if (!p) return false;
    result=proxy_ipv4_reassemble(p,&fake);if (!result) return false;
    pbuf_free(result);
    return !proxy_ipv4_reassembly_pending() && esp_get_free_heap_size()+256>=heap_before;
}
static void run(void *arg) {
    (void)arg; ip4_addr_t ip, mask, gw; IP4_ADDR(&ip,192,168,4,1); IP4_ADDR(&mask,255,255,255,0); IP4_ADDR(&gw,0,0,0,0);
    if (!subnet_overlaps(0xc0a80480,0xffffff80,0xc0a80401,0xffffff00) ||
        !subnet_overlaps(0xc0a80101,0xffff0000,0xc0a80401,0xffffff00) ||
        !subnet_overlaps(0x0a000001,0,0xc0a80401,0xffffff00) ||
        subnet_overlaps(0xc0a80501,0xffffff00,0xc0a80401,0xffffff00) ||
        subnet_overlaps(0,0xffffff00,0xc0a80401,0xffffff00)) {
        ESP_LOGE("redirect_test","subnet overlap classification failed");goto fail;
    }
    if (!dhcp_offer_check()) goto fail;
    if (!netif_add(&fake,&ip,&mask,&gw,NULL,fake_init,ip4_input)) goto fail;
    netif_set_up(&fake); netif_set_link_up(&fake);
    if (!fragment_ttl_check() || !fragment_interface_check() || !fragment_ecn_check()) { ESP_LOGE("redirect_test","fragment TTL, ECN or interface isolation failed");goto fail; }
    if (!large_reassembly_check() || !reassembly_allocation_failure_check()) goto fail;
    /* Exercise the real forwarding path before attachment, with an upstream
     * route present: neither an ordinary nor a spoofed AP source may escape. */
    struct netif *saved_default=netif_default;
    IP4_ADDR(&ip,10,1,0,1);IP4_ADDR(&mask,255,255,255,0);IP4_ADDR(&gw,10,1,0,254);
    if (!netif_add(&upstream,&ip,&mask,&gw,NULL,upstream_init,ip4_input)) goto fail;
    netif_set_up(&upstream);netif_set_link_up(&upstream);netif_set_default(&upstream);
    upstream_len=0;
    struct pbuf *pre_forward=udp_packet(0xc0a80402,0x08080808,51997,123);
    if (!pre_forward) goto fail;
    ip4_input(pre_forward,&fake);
    pre_forward=udp_packet(0xc0a80502,0x08080808,51997,123);
    if (!pre_forward) goto fail;
    ip4_input(pre_forward,&fake);
    netif_set_default(saved_default);netif_remove(&upstream);
    if (upstream_len) { ESP_LOGE("redirect_test","upstream packet before attach");goto fail; }
    struct pbuf *pre_attach=udp_packet(0xc0a80402,0x08080808,51998,123);
    if (!pre_attach) goto fail;
    if (lwip_redirect_ip4_input(pre_attach,&fake)!=1) { pbuf_free(pre_attach);ESP_LOGE("redirect_test","forward allowed before attach");goto fail; }
    struct tcp_pcb *pcb=tcp_new(); if (!pcb || tcp_bind(pcb,IP_ADDR_ANY,REDIRECT_PORT)!=ERR_OK) goto fail;
    pcb=tcp_listen(pcb); if (!pcb || lwip_redirect_attach(&fake)!=ERR_OK) goto fail;
    if (!ip_napt_enable_netif(&fake,1)) goto fail;
    struct pbuf *p=syn(0x08080808,80,false,false); if (!p) goto fail; ip4_input(p,&fake);
    p=syn(0x01010101,443,false,false); if (!p) goto fail; ip4_input(p,&fake);
    if (captured_count!=2 || !validate(captured[0],lengths[0],0x08080808,80,0xc0a80402u) || !validate(captured[1],lengths[1],0x01010101,443,0xc0a80402u)) goto fail;
    uint32_t target; uint16_t port;
    if (lwip_redirect_claim(0xc0a80402,40000,&target,&port) || target!=0x08080808 || port!=80) goto fail;
    if (lwip_redirect_claim(0xc0a80402,40001,&target,&port) || target!=0x01010101 || port!=443) goto fail;
    if (!lwip_redirect_claim(0xc0a80402,40000,&target,&port)) goto fail;
    /* A second client uses the exact same source port and destination. */
    p=syn_client(0xc0a80403u,0x08080808u,80,false,false);if (!p) goto fail;ip4_input(p,&fake);
    if (captured_count!=3 || !validate(captured[2],lengths[2],0x08080808u,80,0xc0a80403u)) goto fail;
    if (!lwip_redirect_claim(0xc0a80402u,40002,&target,&port)) goto fail;
    if (lwip_redirect_claim(0xc0a80403u,40002,&target,&port) || target!=0x08080808u || port!=80) goto fail;
    lwip_redirect_release(0xc0a80403u,40002);captured_count=2;
    p=syn(0x09090909,80,false,true); if (!p) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=0) goto fail;
    uint8_t modified[40]; if (pbuf_copy_partial(p,modified,40,0)!=40 || read32(modified+16)!=0xc0a80401 || read16(modified+22)!=REDIRECT_PORT) goto fail;
    pbuf_free(p);
    p=syn(0x08080404,80,true,false); if (!p) goto fail; ip4_input(p,&fake);
    if (captured_count!=2) goto fail;
    p=syn(0x08080404,80,false,false); if (!p || !set_ttl(p,1)) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=1) { pbuf_free(p);goto fail; }
    if (captured_count!=3 || lengths[2]!=56 || captured[2][9]!=1 || read32(captured[2]+12)!=0xc0a80401u ||
        read32(captured[2]+16)!=0xc0a80402u || captured[2][20]!=11 || captured[2][21]!=0 ||
        inet_chksum(captured[2],20) || inet_chksum(captured[2]+20,lengths[2]-20) ||
        read32(captured[2]+28+16)!=0x08080404u) goto fail;
    captured_count=2;
    p=syn(0x08080404,80,false,false); if (!p || !set_ttl(p,2)) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=0 || pbuf_copy_partial(p,modified,40,0)!=40 || read32(modified+16)!=0xc0a80401) goto fail;
    pbuf_free(p);
    p=syn(0xc0a80401,53,false,false); if (!p || !set_ttl(p,1)) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=0 || pbuf_copy_partial(p,modified,40,0)!=40 || read16(modified+22)!=REDIRECT_PORT) goto fail;
    pbuf_free(p);
    p=syn(0xc0a80101,80,false,false); if (!p) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=0) goto fail;
    pbuf_free(p);
    /* Proxy mode must drop ordinary public UDP without changing NTP or LAN. */
    p=udp_packet(0xc0a80402u,0x08080808u,52000,443);if (!p) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=1) { pbuf_free(p);ESP_LOGE("redirect_test","public UDP escaped");goto fail; }
    proxy_udp_diagnostic_t udp_diag[PROXY_UDP_DIAG_CAPACITY];uint32_t udp_untracked=0;
    unsigned udp_count=lwip_redirect_udp_snapshot(udp_diag,PROXY_UDP_DIAG_CAPACITY,&udp_untracked);
    bool udp_found=false;
    for(unsigned i=0;i<udp_count;i++) if(udp_diag[i].client==0xc0a80402u && udp_diag[i].target==0x08080808u && udp_diag[i].port==443 && udp_diag[i].packets==1) udp_found=true;
    if(!udp_found || udp_untracked) { ESP_LOGE("redirect_test","UDP diagnostics missing");goto fail; }
    /* The table cannot grow under a stream of distinct destinations. */
    for(unsigned i=0;i<PROXY_UDP_DIAG_CAPACITY+2;i++) {
        p=udp_packet(0xc0a80402u,0x08080808u,52000,(uint16_t)(10000+i));if(!p) goto fail;
        if(lwip_redirect_ip4_input(p,&fake)!=1) { pbuf_free(p);goto fail; }
    }
    udp_count=lwip_redirect_udp_snapshot(udp_diag,PROXY_UDP_DIAG_CAPACITY,&udp_untracked);
    if(udp_count!=PROXY_UDP_DIAG_CAPACITY || udp_untracked!=3) { ESP_LOGE("redirect_test","UDP diagnostics capacity");goto fail; }
    proxy_mode_toggle();
    p=udp_packet(0xc0a80402u,0x08080808u,52000,443);if (!p) { proxy_mode_toggle();goto fail; }
    if(lwip_redirect_ip4_input(p,&fake)!=0) { proxy_mode_toggle();ESP_LOGE("redirect_test","direct UDP blocked");goto fail; }
    pbuf_free(p);proxy_mode_toggle();
    p=udp_packet(0xc0a80402u,0xc0a80101u,52000,1900);if (!p) goto fail;
    if(lwip_redirect_ip4_input(p,&fake)!=0) { ESP_LOGE("redirect_test","LAN UDP dropped");goto fail; }
    pbuf_free(p);
    /* A blanket 192.0.0.0/16 bypass wrongly excluded public destinations. */
    const uint32_t addresses[]={0xc0000101u,0xc0000009u,0xc000000au,0xc0000008u,0xc0000201u};
    for (unsigned i=0;i<sizeof(addresses)/sizeof(addresses[0]);i++) {
        p=syn(addresses[i],80,false,false); if (!p) goto fail;
        if (lwip_redirect_ip4_input(p,&fake)!=0 || pbuf_copy_partial(p,modified,40,0)!=40 ||
            read32(modified+16)!=(i<3 ? 0xc0a80401u : addresses[i])) goto fail;
        pbuf_free(p);
    }
    const struct { uint32_t address;bool intercepted; } special_cases[]={
        {0xc05862ffu,true},{0xc0586300u,false},{0xc05863ffu,false},{0xc0586400u,true},
        {0xc63363ffu,true},{0xc6336400u,false},{0xc63364ffu,false},{0xc6336500u,true},
        {0xcb0070ffu,true},{0xcb007100u,false},{0xcb0071ffu,false},{0xcb007200u,true},
        {0x643fffffu,true},{0x64400000u,false},{0x647fffffu,false},{0x64800000u,true}
    };
    for (unsigned i=0;i<sizeof(special_cases)/sizeof(special_cases[0]);i++) {
        p=syn(special_cases[i].address,80,false,false);if (!p) goto fail;
        if (lwip_redirect_ip4_input(p,&fake)!=0 || pbuf_copy_partial(p,modified,40,0)!=40 ||
            read32(modified+16)!=(special_cases[i].intercepted?0xc0a80401u:special_cases[i].address)) {
            ESP_LOGE("redirect_test","special address classification index=%u",i);pbuf_free(p);goto fail;
        }
        pbuf_free(p);
    }
    const uint32_t reserved_dns[]={0xc0586301u,0xc6336401u,0xcb007101u};
    for (unsigned i=0;i<sizeof(reserved_dns)/sizeof(reserved_dns[0]);i++) {
        p=syn(reserved_dns[i],53,false,false);if (!p) goto fail;
        if (lwip_redirect_ip4_input(p,&fake)!=0 || pbuf_copy_partial(p,modified,40,0)!=40 ||
            read32(modified+16)!=0xc0a80401u || read16(modified+22)!=REDIRECT_PORT) { pbuf_free(p);goto fail; }
        pbuf_free(p);
    }
    /* A globally routed upstream subnet must bypass the proxy as well. */
    IP4_ADDR(&ip,11,2,3,4); IP4_ADDR(&mask,255,255,255,0); IP4_ADDR(&gw,11,2,3,1);
    if (!netif_add(&upstream,&ip,&mask,&gw,NULL,upstream_init,ip4_input)) goto fail;
    netif_set_up(&upstream); netif_set_link_up(&upstream); netif_set_default(&upstream);
    p=syn(0x0b020305,80,false,false); if (!p) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=0 || pbuf_copy_partial(p,modified,40,0)!=40 || read32(modified+16)!=0x0b020305) goto fail;
    pbuf_free(p);
    p=syn(0x0b020405,80,false,false); if (!p) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=0 || pbuf_copy_partial(p,modified,40,0)!=40 || read32(modified+16)!=0xc0a80401) goto fail;
    pbuf_free(p);
    uint8_t ntp[76]={0}; ntp[0]=0x45; put16(ntp+2,sizeof(ntp)); ntp[8]=64; ntp[9]=17;
    put32(ntp+12,0xc0a80402); put32(ntp+16,0x08080808); put16(ntp+20,12345); put16(ntp+22,123); put16(ntp+24,56);ntp[28]=0x23;
    uint16_t ip_sum=inet_chksum(ntp,20); memcpy(ntp+10,&ip_sum,2);
    p=pbuf_alloc(PBUF_RAW,sizeof(ntp),PBUF_RAM); if (!p || pbuf_take(p,ntp,sizeof(ntp))!=ERR_OK) goto fail;
    if (lwip_redirect_ip4_input(p,&fake)!=0) goto fail;
    pbuf_free(p);
    ntp[28]=0x24; /* Server mode must not use the client NTP exception. */
    p=pbuf_alloc(PBUF_RAW,sizeof(ntp),PBUF_RAM);if(!p || pbuf_take(p,ntp,sizeof(ntp))!=ERR_OK) goto fail;
    if(lwip_redirect_ip4_input(p,&fake)!=1) { pbuf_free(p);ESP_LOGE("redirect_test","invalid NTP forwarded");goto fail; }
    lwip_redirect_release(0xc0a80402,40000); lwip_redirect_release(0xc0a80402,40001);
    IP4_ADDR(&ip,10,1,0,1); IP4_ADDR(&mask,255,255,255,0); IP4_ADDR(&gw,10,1,0,254);
    netif_set_addr(&upstream,&ip,&mask,&gw);
    if (!ip_napt_enable_netif(&fake,0)) goto fail;
    /* IP forwarding remains active without NAPT in ESP-IDF. Do not allow
     * direct upstream packets if gateway startup has not enabled NAPT. */
    upstream_len=0;
    p=udp_packet(0xc0a80402,0x08080808,51999,123); if (!p) goto fail;
    ip4_input(p,&fake);
    if (upstream_len) { ESP_LOGE("redirect_test","forwarded with NAPT disabled");goto fail; }
    p=udp_packet(0xc0a80502,0x08080808,51999,123); if (!p) goto fail;
    ip4_input(p,&fake);
    if (upstream_len) { ESP_LOGE("redirect_test","forwarded spoofed source with NAPT disabled");goto fail; }
    if (!ip_napt_enable_netif(&fake,1)) goto fail;
    upstream_len=0;
    p=udp_packet(0xc0a80502,0x08080808,51999,123); if (!p) goto fail; ip4_input(p,&fake);
    if (upstream_len) { ESP_LOGE("redirect_test","forwarded spoofed source with NAPT enabled");goto fail; }
    p=syn_client(0xc0a80502,0x08080808,80,false,false); if (!p) goto fail; ip4_input(p,&fake);
    if (upstream_len) { ESP_LOGE("redirect_test","forwarded spoofed TCP with NAPT enabled");goto fail; }
    /* The AP network, gateway and broadcast addresses are not client hosts.
     * They must not escape even when NAPT is enabled. */
    const uint32_t invalid_sources[]={0,0xc0a80400u,0xc0a80401u,0xc0a804ffu,0x7f000001u,0x08080808u};
    for (unsigned i=0;i<sizeof(invalid_sources)/sizeof(invalid_sources[0]);i++) {
        p=udp_packet(invalid_sources[i],0x08080808,51998,53);if (!p) goto fail;
        if (lwip_redirect_ip4_input(p,&fake)!=1) { ESP_LOGE("redirect_test","invalid source accepted i=%u",i);pbuf_free(p);goto fail; }
    }
    /* An unknown source may still send DHCP broadcast and local packets. */
    const uint32_t local_destinations[]={0xffffffffu,0xc0a804ffu,0xc0a80401u,0xe00000fbu};
    for (unsigned i=0;i<sizeof(local_destinations)/sizeof(local_destinations[0]);i++) {
        p=udp_packet(0,local_destinations[i],68,67);if (!p) goto fail;
        if (lwip_redirect_ip4_input(p,&fake)!=0) { ESP_LOGE("redirect_test","local destination dropped i=%u",i);goto fail; }
        pbuf_free(p);
    }
    p=udp_packet(0xc0a80502,0x08080808,51997,53);if (!p) goto fail;
    struct pbuf *spoof_first=fragment(p,0,24,true),*spoof_last=fragment(p,24,32,false);pbuf_free(p);
    if (!spoof_first || !spoof_last) { if (spoof_first) pbuf_free(spoof_first);if (spoof_last) pbuf_free(spoof_last);goto fail; }
    if (lwip_redirect_ip4_input(spoof_last,&fake)!=1) { pbuf_free(spoof_last);pbuf_free(spoof_first);goto fail; }
    if (lwip_redirect_ip4_input(spoof_first,&fake)!=1) { pbuf_free(spoof_first);goto fail; }
    if (proxy_ipv4_reassembly_pending()) { ESP_LOGE("redirect_test","pending reassembly present");goto fail; }
    ESP_LOGI("redirect_test","source guard: spoofed addresses and fragments dropped; local and DHCP destinations preserved");
    /* The remaining NAPT/fragment vectors carry synthetic non-NTP payloads;
     * exercise generic routing in explicit direct mode. */
    proxy_mode_toggle();
    p=udp_packet(0xc0a80402,0x08080808,52000,123); if (!p) goto fail; ip4_input(p,&fake);
    if (!udp_valid(upstream_packet,upstream_len,0x0a010001,0x08080808,123)) goto fail;
    uint16_t mapped=read16(upstream_packet+20);
    p=udp_packet(0x08080808,0x0a010001,123,mapped); if (!p) goto fail; ip4_input(p,&upstream);
    if (captured_count!=3 || !udp_valid(captured[2],lengths[2],0x08080808,0xc0a80402,52000)) goto fail;
    p=udp_packet(0xc0a80402,0x08080808,52001,123); if (!p) goto fail;
    struct pbuf *first=fragment(p,0,24,true), *last=fragment(p,24,32,false); pbuf_free(p);
    if (!first || !last) { if (first) pbuf_free(first); if (last) pbuf_free(last); goto fail; }
    upstream_len=0; ip4_input(last,&fake); if (upstream_len) { pbuf_free(first); goto fail; }
    ip4_input(first,&fake);
    if (!udp_valid(upstream_packet,upstream_len,0x0a010001,0x08080808,123)) goto fail;
    mapped=read16(upstream_packet+20); p=udp_packet(0x08080808,0x0a010001,123,mapped); if (!p) goto fail; ip4_input(p,&upstream);
    if (captured_count!=4 || !udp_valid(captured[3],lengths[3],0x08080808,0xc0a80402,52001)) goto fail;
    /* A fragmented response must be reassembled before lwIP's NAPT lookup. */
    captured_count=0;
    p=udp_packet(0x08080808,0x0a010001,123,mapped);if (!p) goto fail;
    first=fragment(p,0,24,true);last=fragment(p,24,32,false);pbuf_free(p);
    if (!first || !last) { if (first) pbuf_free(first);if (last) pbuf_free(last);goto fail; }
    ip4_input(last,&upstream);
    if (captured_count) { pbuf_free(first);goto fail; }
    ip4_input(first,&upstream);
    if (captured_count!=1 || !udp_valid(captured[0],lengths[0],0x08080808,0xc0a80402,52001)) {
        ESP_LOGE("redirect_test","fragmented NAPT response failed");goto fail;
    }
    struct udp_pcb *local_udp=udp_new();
    if (!local_udp || udp_bind(local_udp,IP_ADDR_ANY,18080)!=ERR_OK) { if (local_udp) udp_remove(local_udp);goto fail; }
    udp_recv(local_udp,local_udp_receive,NULL);local_udp_received=false;
    p=udp_packet(0x08080808,0x0a010001,123,18080);
    if (!p) { udp_remove(local_udp);goto fail; }
    first=fragment(p,0,24,true);last=fragment(p,24,32,false);pbuf_free(p);
    if (!first || !last) { if (first) pbuf_free(first);if (last) pbuf_free(last);udp_remove(local_udp);goto fail; }
    ip4_input(last,&upstream);ip4_input(first,&upstream);udp_remove(local_udp);
    if (!local_udp_received) { ESP_LOGE("redirect_test","fragmented local UDP failed");goto fail; }
    p=udp_packet(0xc0a80402,0x08080808,52003,123);if (!p) goto fail;
    first=fragment(p,0,24,true);last=fragment(p,24,32,false);pbuf_free(p);
    if (!first || !last || !set_ttl(last,1)) { if (first) pbuf_free(first);if (last) pbuf_free(last);goto fail; }
    upstream_len=0;captured_count=0;ip4_input(last,&fake);ip4_input(first,&fake);
    if (upstream_len || captured_count!=1 || lengths[0]<28 || captured[0][9]!=1 || captured[0][20]!=11 || captured[0][21]!=0) {
        ESP_LOGE("redirect_test","expired fragment forwarded");goto fail;
    }
    if (!ttl_zero_forward_check(mapped)) { ESP_LOGE("redirect_test","TTL zero forwarding or local delivery failed");goto fail; }
    if (!large_forward_check()) { ESP_LOGE("redirect_test","large NAPT forwarding failed");goto fail; }
    proxy_mode_toggle();
    if (!flow_lifetime_check() || !flow_capacity_check()) goto fail;
    for (int i=0;i<3;i++) {
        p=udp_packet(0xc0a80402,0x08080808,53000+i,123); if (!p) goto fail;
        first=fragment(p,0,24,true); pbuf_free(p);
        if (!first || !set_fragment_id(first,100+i)) { if (first) pbuf_free(first); goto fail; }
        ip4_input(first,&fake);
    }
    if (proxy_ipv4_reassembly_pending()!=2) goto fail;
    sys_timeout(21000,finish_expiration,NULL); return;
fail:
    ESP_LOGE("redirect_test","FAIL outputs=%d",captured_count);
}
void lwip_redirect_selftest_start(void) { tcpip_callback(run,NULL); }
#endif
