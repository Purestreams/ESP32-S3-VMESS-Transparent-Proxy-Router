#include "dns_proxy.h"
#include "dns_resolver.h"
#include "proxy_mode.h"
#include "vmess_client.h"
#include "gateway.h"
#include <stdbool.h>
#include <limits.h>
#include <stdatomic.h>
#include "sdkconfig.h"
#include <stdlib.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lwip/udp.h"
#include "lwip/tcpip.h"
#define DNS_QUEUE_DEPTH 8
#define DNS_WORKERS 2
struct dns_job { struct netif *netif; uint32_t client, server; uint16_t port, len, udp_limit, question_end; bool direct; uint8_t data[DNS_PROXY_MAX_MESSAGE]; };
static QueueHandle_t queue;
static TaskHandle_t workers[DNS_WORKERS];
static const proxy_settings_t *settings;
static uint32_t resolver_address;
#if CONFIG_PROXY_RELAY_SELFTEST || CONFIG_PROXY_WIFI_INJECT_SELFTEST
static atomic_uint dns_stack_min=UINT_MAX;
unsigned dns_proxy_test_stack_min(void) {
    unsigned n=atomic_load(&dns_stack_min);return n==UINT_MAX ? 0 : n;
}
static void record_dns_stack(void) {
    unsigned n=uxTaskGetStackHighWaterMark(NULL)*sizeof(StackType_t),old=atomic_load(&dns_stack_min);
    while (n<old && !atomic_compare_exchange_weak(&dns_stack_min,&old,n)) {}
}
#define RECORD_DNS_STACK() record_dns_stack()
#else
#define RECORD_DNS_STACK() ((void)0)
#endif
static int session_read_all(vmess_client_t *s, uint8_t *p, size_t n) {
    while (n) { ssize_t r=vmess_client_read(s,p,n); if (r<=0) return -1; p+=r; n-=r; }
    return 0;
}
static void send_response(void *arg) {
    struct dns_job *j=arg;
    struct udp_pcb *pcb=udp_new_ip_type(IPADDR_TYPE_V4);
    if (pcb && udp_bind(pcb,IP_ANY_TYPE,53)==ERR_OK) {
        struct pbuf *p=pbuf_alloc(PBUF_TRANSPORT,j->len,PBUF_RAM);
        if (p) {
            if (pbuf_take(p,j->data,j->len)==ERR_OK) {
                ip_addr_t src,dst; IP_ADDR4(&src,j->server>>24,(j->server>>16)&255,(j->server>>8)&255,j->server&255);
                IP_ADDR4(&dst,j->client>>24,(j->client>>16)&255,(j->client>>8)&255,j->client&255);
                udp_sendto_if_src(pcb,p,&dst,j->port,j->netif,&src);
            }
            pbuf_free(p);
        }
    }
    if (pcb) udp_remove(pcb);
    free(j);
}
/* Bound and validate names before looking for the EDNS UDP size. Compression
 * pointers must reference earlier bytes in the DNS body; checking each jump
 * prevents cycles even for nested pointers. */
static bool skip_name(const uint8_t *p,size_t len,size_t *off,bool compression) {
    size_t i=*off,expanded=0,limit=len;bool jumped=false;
    while (i<limit) {
        size_t at=i;uint8_t n=p[i++];
        if (!n) { if (++expanded>255) return false;if (!jumped) *off=i;return true; }
        if ((n&0xc0)==0xc0) {
            if (!compression || i>=limit) return false;
            size_t target=((size_t)(n&0x3f)<<8)|p[i++];
            if (target<12 || target>=at) return false;
            if (!jumped) { *off=i;jumped=true; }
            limit=at;i=target;continue;
        }
        if ((n&0xc0) || n>63 || i+n>limit) return false;
        expanded+=1+n;if (expanded>=255) return false;
        i+=n;
    }
    return false;
}
static bool query_limits(struct dns_job *j) {
    const uint8_t *p=j->data; size_t len=j->len, off=12;
    if (len<12 || p[4]!=0 || p[5]>1 || (p[2]&0x80)) return false;
    if (p[5]) {
        if (!skip_name(p,len,&off,false) || off-12>255 || off+4>len) return false;
        off+=4;
    }
    j->question_end=off; j->udp_limit=512;
    unsigned count=((unsigned)p[6]<<8)|p[7]; count+=((unsigned)p[8]<<8)|p[9]; count+=((unsigned)p[10]<<8)|p[11];
    for (unsigned i=0;i<count;i++) {
        if (!skip_name(p,len,&off,true) || off+10>len) return false;
        unsigned type=((unsigned)p[off]<<8)|p[off+1], size=((unsigned)p[off+2]<<8)|p[off+3];
        unsigned rdlen=((unsigned)p[off+8]<<8)|p[off+9]; off+=10;
        if (off+rdlen>len) return false;
        if (type==41) { if (size<512) size=512; j->udp_limit=size>DNS_PROXY_MAX_MESSAGE?DNS_PROXY_MAX_MESSAGE:size; }
        off+=rdlen;
    }
    return off==len;
}
static void truncate_response(struct dns_job *j) {
    uint16_t flags=((uint16_t)j->data[2]<<8)|j->data[3];
    flags=0x8200|(flags&0x7900); /* response, truncated, original opcode/RD */
    j->data[2]=flags>>8; j->data[3]=flags;
    memset(j->data+6,0,6); j->len=j->question_end;
}
/* The first question is uncompressed in accepted queries. Compare labels
 * case-insensitively but keep QTYPE and QCLASS byte-exact. */
static bool response_matches(const uint8_t *header,const uint8_t *question,
                             const uint8_t *original,size_t n,uint8_t opcode) {
    if (!(header[2]&0x80) || (header[2]&0x78)!=opcode || header[4]!=0) return false;
    if (!n) return header[5]==0;
    if (header[5]!=1 || n<5) return false;
    size_t i=0;
    while (i<n-4) {
        uint8_t label=original[i];
        if (question[i++]!=label) return false;
        if (!label) return i==n-4 && memcmp(question+i,original+i,4)==0;
        if (label>63 || i+label>n-4) return false;
        for (size_t k=0;k<label;k++,i++) {
            uint8_t a=original[i], b=question[i];
            if (a>='A' && a<='Z') a+='a'-'A';
            if (b>='A' && b<='Z') b+='a'-'A';
            if (a!=b) return false;
        }
    }
    return false;
}
/* Direct mode retains the local DHCP DNS address but sends DNS via the STA
 * without VMess. Connected UDP sockets also filter unexpected senders. */
static bool direct_query(struct dns_job *j,uint32_t address) {
    int fd=socket(AF_INET,SOCK_DGRAM,0);if(fd<0)return false;
    struct timeval timeout={.tv_sec=5};
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    const uint16_t port=CONFIG_PROXY_TEST_DIRECT_DNS_PORT;
#else
    const uint16_t port=53;
#endif
    struct sockaddr_in server={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr.s_addr=htonl(address)};
    uint8_t original[259],id[2]={j->data[0],j->data[1]},opcode=j->data[2]&0x78;
    size_t qlen=j->question_end-12;memcpy(original,j->data+12,qlen);
    bool ok=false;
    if (setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))==0 &&
        connect(fd,(struct sockaddr *)&server,sizeof(server))==0 && send(fd,j->data,j->len,0)==j->len) {
        ssize_t n=recv(fd,j->data,sizeof(j->data),0);
        if (n>=12+(ssize_t)qlen && j->data[0]==id[0] && j->data[1]==id[1] && response_matches(j->data,j->data+12,original,qlen,opcode)) {
            if (n>j->udp_limit || n==(ssize_t)sizeof(j->data)) truncate_response(j);
            else j->len=(uint16_t)n;
            ok=true;
        }
    }
    close(fd);return ok;
}
static void dns_worker(void *arg) {
    (void)arg; uint32_t address=resolver_address;
    const uint8_t resolver[4]={address>>24,address>>16,address>>8,address};
    for (;;) {
        struct dns_job *j=NULL;
        if (xQueueReceive(queue,&j,portMAX_DELAY)!=pdTRUE) continue;
        if (j->direct) {
            if (direct_query(j,address)) { if (tcpip_callback(send_response,j)!=ERR_OK) free(j); }
            else free(j);
            RECORD_DNS_STACK();continue;
        }
        uint8_t id[2]={j->data[0],j->data[1]}, lenbuf[2]={(uint8_t)(j->len>>8),(uint8_t)j->len};
        uint8_t original_question[259], response_question[259];
        size_t question_len=j->question_end-12;
        memcpy(original_question,j->data+12,question_len);
        uint8_t opcode=j->data[2]&0x78;
        uint32_t epoch=gateway_proxy_epoch();
        vmess_client_t *s=vmess_client_open(settings,resolver,53);
        if (!s) { gateway_record_proxy_result(epoch,false); free(j); RECORD_DNS_STACK(); continue; }
        bool ok=vmess_client_write(s,lenbuf,2)==2 && vmess_client_write(s,j->data,j->len)==j->len && !session_read_all(s,lenbuf,2);
        uint16_t len=((uint16_t)lenbuf[0]<<8)|lenbuf[1];
        uint8_t response_header[12];
        if (ok && len>j->udp_limit && len>=12+question_len &&
            !session_read_all(s,response_header,sizeof(response_header)) && !session_read_all(s,response_question,question_len) &&
            response_header[0]==id[0] && response_header[1]==id[1] && response_matches(response_header,response_question,original_question,question_len,opcode)) {
            /* Check the complete question before asking the client to retry TCP. */
            gateway_record_proxy_result(epoch,true); truncate_response(j); vmess_client_close(s);
            if (tcpip_callback(send_response,j)!=ERR_OK) free(j);
        } else if (ok && len>=12+question_len && len<=j->udp_limit && !session_read_all(s,j->data,len) &&
                   j->data[0]==id[0] && j->data[1]==id[1] && response_matches(j->data,j->data+12,original_question,question_len,opcode)) {
            gateway_record_proxy_result(epoch,true); j->len=len; vmess_client_close(s);
            if (tcpip_callback(send_response,j)!=ERR_OK) free(j);
        } else { gateway_record_proxy_result(epoch,false); vmess_client_close(s); free(j); }
        RECORD_DNS_STACK();
    }
}
esp_err_t dns_proxy_start(const proxy_settings_t *cfg) {
    if (!cfg || queue) return ESP_ERR_INVALID_STATE;
    if (!dns_resolver_ipv4(&resolver_address)) return ESP_ERR_INVALID_ARG;
    queue=xQueueCreate(DNS_QUEUE_DEPTH,sizeof(struct dns_job*)); if (!queue) return ESP_ERR_NO_MEM;
    settings=cfg;
    for (int i=0;i<DNS_WORKERS;i++) {
        if (xTaskCreatePinnedToCore(dns_worker,"dns_proxy",8192,NULL,5,&workers[i],1)!=pdPASS) {
            /* The redirect hook is not attached until startup succeeds, so no
             * jobs can be queued while the partially started pool is removed. */
            while (i>0) { --i; vTaskDelete(workers[i]); workers[i]=NULL; }
            vQueueDelete(queue); queue=NULL; return ESP_ERR_NO_MEM;
        }
    }
    return ESP_OK;
}
void dns_proxy_abort_start(void) {
    for (int i=0;i<DNS_WORKERS;i++) if (workers[i]) { vTaskDelete(workers[i]); workers[i]=NULL; }
    if (queue) { vQueueDelete(queue); queue=NULL; }
    settings=NULL;
}
int dns_proxy_enqueue(struct netif *netif,uint32_t client,uint16_t port,uint32_t server,const struct pbuf *p,uint16_t offset,uint16_t len) {
    if (!queue || !netif || !p || len<12 || len>DNS_PROXY_MAX_MESSAGE) return -1;
    struct dns_job *j=malloc(sizeof(*j)); if (!j) return -1;
    j->direct=!proxy_mode_enabled(); j->netif=netif; j->client=client; j->port=port; j->server=server; j->len=len;
    if (pbuf_copy_partial(p,j->data,len,offset)!=len || !query_limits(j) || xQueueSend(queue,&j,0)!=pdTRUE) { free(j); return -1; }
    return 0;
}
