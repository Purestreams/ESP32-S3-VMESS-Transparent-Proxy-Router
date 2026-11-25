#include "ipv4_reassembly.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include "lwip/inet_chksum.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
/* Bounded independent cache: never mix upstream lwIP reassembly with AP data. */
#define REASS_SLOTS 2
#define REASS_MAX_PAYLOAD (65535u-20u)
#define REASS_TIMEOUT_MS 15000u
#define REASS_SWEEP_MS 5000u
struct slot {
    struct netif *netif;
    uint32_t src,dst,updated;
    uint16_t id,end,covered,max_seen;
    uint32_t capacity;
    uint8_t proto, header_len, min_ttl, ecn_seen;
    bool first,last;
    uint8_t header[60];
    /* Fragment offsets and all non-final lengths are multiples of eight. */
    uint8_t bitmap[(REASS_MAX_PAYLOAD+63)/64];
    uint8_t *payload;
};
static struct slot *slots[REASS_SLOTS];
#if CONFIG_PROXY_REDIRECT_SELFTEST
static enum proxy_reassembly_failure fail_stage;
void proxy_ipv4_reassembly_fail_next(enum proxy_reassembly_failure stage) { fail_stage=stage; }
static bool fail_alloc(enum proxy_reassembly_failure stage) {
    if (fail_stage!=stage) return false;
    fail_stage=0;return true;
}
#define TEST_FAIL(stage) fail_alloc(stage)
#else
#define TEST_FAIL(stage) false
#endif
static uint16_t be16(const uint8_t *p) { return ((uint16_t)p[0]<<8)|p[1]; }
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3]; }
static void clear_slot(int n) { if (slots[n]) free(slots[n]->payload);free(slots[n]); slots[n]=NULL; }
static void expire(void *unused) {
    (void)unused; uint32_t now=sys_now();
    for (int i=0;i<REASS_SLOTS;i++) if (slots[i] && (uint32_t)(now-slots[i]->updated)>=REASS_TIMEOUT_MS) clear_slot(i);
    sys_timeout(REASS_SWEEP_MS,expire,NULL);
}
void proxy_ipv4_reassembly_start(void) { sys_timeout(REASS_SWEEP_MS,expire,NULL); }
unsigned proxy_ipv4_reassembly_pending(void) { unsigned n=0; for (int i=0;i<REASS_SLOTS;i++) n+=slots[i]!=NULL; return n; }
struct pbuf *proxy_ipv4_reassemble(struct pbuf *p,struct netif *input) {
    uint8_t h[60]; struct pbuf *result=NULL;
    if (!p || p->tot_len<20 || pbuf_copy_partial(p,h,20,0)!=20 || (h[0]>>4)!=4) goto out;
    uint8_t ihl=(h[0]&15u)*4u;
    if (ihl<20 || ihl>60 || p->tot_len<ihl || pbuf_copy_partial(p,h,ihl,0)!=ihl || inet_chksum(h,ihl)) goto out;
    uint16_t total=be16(h+2), bits=be16(h+6); uint32_t offset=(bits&0x1fffu)*8u;
    if ((bits&0xc000) || total<ihl || total>p->tot_len) goto out;
    uint32_t length=total-ihl, end=offset+length;
    if (!length || end>REASS_MAX_PAYLOAD || ((bits&0x2000) && (length&7))) goto out;
    uint32_t src=be32(h+12),dst=be32(h+16),now=sys_now(); uint16_t id=be16(h+4); int index=-1,available=-1;
    for (int i=0;i<REASS_SLOTS;i++) {
        struct slot *s=slots[i];
        if (s && (uint32_t)(now-s->updated)>=REASS_TIMEOUT_MS) { clear_slot(i); s=NULL; }
        if (s && s->netif==input && s->src==src && s->dst==dst && s->id==id && s->proto==h[9]) { index=i; break; }
        if (!s && available<0) available=i;
    }
    if (index<0) {
        if (available<0) goto out;
        index=available; slots[index]=TEST_FAIL(REASS_FAIL_SLOT)?NULL:calloc(1,sizeof(*slots[index])); if (!slots[index]) goto out;
        slots[index]->netif=input; slots[index]->src=src; slots[index]->dst=dst; slots[index]->id=id; slots[index]->proto=h[9];
        slots[index]->min_ttl=h[8];
    }
    struct slot *s=slots[index]; s->updated=now;
    if (h[8]<s->min_ttl) s->min_ttl=h[8];
    s->ecn_seen|=1u<<(h[1]&3u);
    /* Not-ECT mixed with ECN-capable or congestion-marked fragments cannot
     * safely carry a congestion indication to the transport endpoint. */
    if ((s->ecn_seen&1u) && (s->ecn_seen&0x0eu)) goto invalid;
    if ((s->first && end+s->header_len>65535u) || (!offset && ((end>s->max_seen?end:s->max_seen)+ihl>65535u))) goto invalid;
    if ((s->last && end>s->end) || (!(bits&0x2000) && ((s->last && end!=s->end) || end<s->max_seen))) goto invalid;
    uint32_t first_block=offset/8,last_block=(end+7)/8;
    for (uint32_t i=first_block;i<last_block;i++) if (s->bitmap[i>>3] & (1u<<(i&7))) goto invalid;
    if (end>s->capacity) {
        uint32_t capacity=(end+2047u)&~2047u;
        if (capacity>REASS_MAX_PAYLOAD) capacity=REASS_MAX_PAYLOAD;
        uint8_t *grown=TEST_FAIL(REASS_FAIL_GROW)?NULL:realloc(s->payload,capacity);
        if (!grown) goto invalid;
        s->payload=grown;s->capacity=capacity;
    }
    if (pbuf_copy_partial(p,s->payload+offset,length,ihl)!=length) goto invalid;
    for (uint32_t i=first_block;i<last_block;i++) s->bitmap[i>>3] |= 1u<<(i&7);
    s->covered+=length; if (end>s->max_seen) s->max_seen=end;
    if (!offset) { memcpy(s->header,h,ihl); s->header_len=ihl; s->first=true; }
    if (!(bits&0x2000)) { s->last=true; s->end=end; }
    if (s->first && s->last && s->covered==s->end) {
        uint16_t n=s->end+s->header_len; s->header[2]=n>>8; s->header[3]=n; s->header[6]=0; s->header[7]=0;
        /* Every fragment must survive this router; do not revive a fragment
         * whose TTL expired merely because the first fragment had more hops. */
        s->header[8]=s->min_ttl;
        /* CE takes precedence; for mixed ECT(0)/ECT(1), retain ECT(1). */
        uint8_t ecn=(s->ecn_seen&8u)?3:(s->ecn_seen&2u)?1:(s->ecn_seen&4u)?2:0;
        s->header[1]=(s->header[1]&0xfcu)|ecn;s->header[10]=0; s->header[11]=0;
        uint16_t sum=inet_chksum(s->header,s->header_len); memcpy(s->header+10,&sum,2);
        /* Reassembled traffic may be forwarded without proxying (e.g. NTP).
         * The upstream netif needs room to prepend its link-layer header. */
        result=TEST_FAIL(REASS_FAIL_OUTPUT)?NULL:pbuf_alloc(PBUF_LINK,n,PBUF_RAM);
        if (result && (pbuf_take_at(result,s->header,s->header_len,0)!=ERR_OK || pbuf_take_at(result,s->payload,s->end,s->header_len)!=ERR_OK)) { pbuf_free(result); result=NULL; }
        clear_slot(index);
    }
    goto out;
invalid:
    clear_slot(index);
out:
    if (p) pbuf_free(p);
    return result;
}
