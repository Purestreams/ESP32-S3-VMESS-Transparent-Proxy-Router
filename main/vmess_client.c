#include "vmess_client.h"
#include "vmess_crypto.h"
#include "ws_transport.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <time.h>
#include <unistd.h>
#include "esp_random.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "esp_log.h"
#include "esp_memory_utils.h"
#include "sdkconfig.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
#include "lwip/dns.h"
#include "lwip/ip_addr.h"
#endif
#define RX_FRAME_MAX (16384 + 16)
#define TX_PLAIN_MAX CONFIG_PROXY_TX_CHUNK_BYTES
struct vmess_client {
    int fd;
    bool use_ws, ws_ready, write_done, read_done, response_ready;
    atomic_bool failed;
    atomic_uint_least32_t last_io_ms;
    uint32_t idle_timeout_ms;
    ws_transport_t ws;
    uint8_t req_key[16], req_iv[16], resp_key[16], resp_iv[16], marker;
    uint32_t tx_counter, rx_counter;
    uint8_t *rx_frame;
    size_t rx_pos, rx_len, rx_capacity;
};
#if CONFIG_PROXY_TEST_MBOX_TRACE
int vmess_client_test_socket(const vmess_client_t *s) { return s ? s->fd : -1; }
#endif
static int uuid_parse(const char *s, uint8_t out[16]) {
    if (!s || strlen(s) != 36) return -1;
    unsigned j=0; int half=-1;
    for (int i=0; i<36; i++) {
        if (i==8 || i==13 || i==18 || i==23) { if (s[i]!='-') return -1; continue; }
        int c=(unsigned char)s[i], v;
        if (c>='0' && c<='9') v=c-'0'; else if (c>='a' && c<='f') v=c-'a'+10;
        else if (c>='A' && c<='F') v=c-'A'+10; else return -1;
        if (half<0) half=v; else { out[j++]=(half<<4)|v; half=-1; }
    }
    return j==16 ? 0 : -1;
}
#if CONFIG_PROXY_VMESS_SELFTEST
/* Fault injection is restricted to the single-task VMess session test build. */
static int test_timeout_failure, test_timeout_fd = -1;
void vmess_test_fail_timeout(int option) { test_timeout_failure=option; test_timeout_fd=-1; }
bool vmess_test_timeout_socket_closed(void) {
    return test_timeout_failure==0 && test_timeout_fd>=0 &&
           fcntl(test_timeout_fd,F_GETFL,0)<0 && errno==EBADF;
}
#endif
static int set_socket_timeout(int fd,int option,const struct timeval *timeout) {
#if CONFIG_PROXY_VMESS_SELFTEST
    if (test_timeout_failure==option) {
        test_timeout_failure=0; test_timeout_fd=fd; errno=ENOBUFS; return -1;
    }
#endif
    return setsockopt(fd,SOL_SOCKET,option,timeout,sizeof(*timeout));
}
static int connect_node(const char *address, uint16_t port) {
    char service[6]; snprintf(service, sizeof(service), "%u", port);
    struct addrinfo hints = {.ai_family=AF_INET,.ai_socktype=SOCK_STREAM}, *list=NULL;
    int lookup=getaddrinfo(address,service,&hints,&list);
    /* lwIP maps resolver failures, including timeouts, to EAI_FAIL.
     * Retry once; a persistent or negative answer still fails boundedly. */
    if (lookup==EAI_FAIL) {
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
        char server[48];ipaddr_ntoa_r(dns_getserver(0),server,sizeof(server));
        ESP_LOGI("dns_trace","resolver at retry=%s",server);
#endif
        ESP_LOGW("vmess_client","node address lookup failed; retrying");
        vTaskDelay(pdMS_TO_TICKS(250));
        lookup=getaddrinfo(address,service,&hints,&list);
    }
    if (lookup) { ESP_LOGW("vmess_client","node address resolution failed: %d",lookup);return -1; }
    int fd=-1;
    for (struct addrinfo *a=list; a; a=a->ai_next) {
        fd=socket(a->ai_family,a->ai_socktype,a->ai_protocol); if (fd<0) continue;
        int flags=fcntl(fd,F_GETFL,0);
        if (flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK)<0) { close(fd); fd=-1; continue; }
        int r=connect(fd,a->ai_addr,a->ai_addrlen);
        if (r<0 && errno==EINPROGRESS) {
            fd_set wf; FD_ZERO(&wf); FD_SET(fd,&wf); struct timeval wait={.tv_sec=10};
            r=select(fd+1,NULL,&wf,NULL,&wait);
            if (r>0) { int error=0; socklen_t n=sizeof(error); r=getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n); if (!r && error) { errno=error; r=-1; } }
            else r=-1;
        }
        if (!r && fcntl(fd,F_SETFL,flags)==0) {
            struct timeval timeout={.tv_sec=1};
            if (set_socket_timeout(fd,SO_RCVTIMEO,&timeout)) {
                close(fd); fd=-1; continue;
            }
            timeout.tv_sec=30;
            if (set_socket_timeout(fd,SO_SNDTIMEO,&timeout)) {
                close(fd); fd=-1; continue;
            }
            break;
        }
        close(fd); fd=-1;
    }
    freeaddrinfo(list);
    if (fd<0) ESP_LOGW("vmess_client","node connection failed: errno=%d",errno);
    return fd;
}
static uint32_t monotonic_ms(void) { return (uint32_t)(esp_timer_get_time()/1000); }
static void touch(vmess_client_t *s) { atomic_store(&s->last_io_ms,monotonic_ms()); }
void vmess_client_set_idle_timeout(vmess_client_t *s,uint32_t milliseconds) {
    if (!s) return;
    s->idle_timeout_ms=milliseconds; touch(s);
    if (s->ws_ready) ws_set_idle_timeout(&s->ws,milliseconds);
}
bool vmess_client_idle_expired(vmess_client_t *s) {
    return !s || (s->idle_timeout_ms && (uint32_t)(monotonic_ms()-atomic_load(&s->last_io_ms))>=s->idle_timeout_ms);
}
static int send_all(vmess_client_t *s, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t r;
        if (s->use_ws) r=ws_write(&s->ws,p,n);
        else do { r=send(s->fd,p,n,0); } while (r<0 && errno==EINTR);
        if (r<=0) { s->failed=true; return -1; }
        touch(s); p+=r; n-=r;
    }
    return 0;
}
static int receive_all(vmess_client_t *s, uint8_t *p, size_t n) {
    while (n) {
        ssize_t r;
        if (s->use_ws) r=ws_read(&s->ws,p,n);
        else do { r=recv(s->fd,p,n,0); } while (r<0 && errno==EINTR);
        if (!s->use_ws && r<0 && (errno==EAGAIN || errno==EWOULDBLOCK) && !s->failed &&
            !vmess_client_idle_expired(s)) continue;
        if (r<=0) { ESP_LOGW("vmess_client","receive failed r=%d errno=%d elapsed=%lu limit=%lu ws=%d",(int)r,errno,(unsigned long)(monotonic_ms()-atomic_load(&s->last_io_ms)),(unsigned long)s->idle_timeout_ms,s->use_ws); s->failed=true; return -1; }
        touch(s); p+=r; n-=r;
    }
    return 0;
}
vmess_client_t *vmess_client_open(const proxy_settings_t *cfg, const uint8_t dest[4], uint16_t port) {
    uint8_t uuid[16], cmd[16], random[4], conn[8], request[64], header[128], hash[32];
    size_t n, wire_len; time_t now=time(NULL);
    if (!cfg || !dest || !port || !cfg->address[0] || !cfg->port || now<1609459200 || uuid_parse(cfg->uuid,uuid) ||
        (strcmp(cfg->transport,"tcp") && strcmp(cfg->transport,"ws"))) return NULL;
    vmess_client_t *s=calloc(1,sizeof(*s)); if (!s) return NULL;
    s->fd=-1; atomic_init(&s->failed,false); atomic_init(&s->last_io_ms,monotonic_ms()); s->idle_timeout_ms=30000;
    s->fd=connect_node(cfg->address,cfg->port); if (s->fd<0) goto fail;
    s->use_ws=!strcmp(cfg->transport,"ws");
    if (s->use_ws) {
        char host[264];
        if (cfg->host[0]) snprintf(host,sizeof(host),"%s",cfg->host);
        else snprintf(host,sizeof(host),"%s:%u",cfg->address,cfg->port);
        if (ws_handshake(&s->ws,s->fd,host,cfg->path)) goto fail;
        s->ws_ready=true;
    }
    esp_fill_random(s->req_key,16); esp_fill_random(s->req_iv,16); esp_fill_random(&s->marker,1);
    esp_fill_random(random,4); esp_fill_random(conn,8);
    if (vmess_cmd_key(uuid,cmd) || vmess_request_ipv4(s->req_key,s->req_iv,s->marker,dest,port,request,sizeof(request),&n) ||
        vmess_seal_header(cmd,(uint64_t)now,random,conn,request,n,header,sizeof(header),&wire_len) ||
        mbedtls_sha256(s->req_key,16,hash,0)) goto fail;
    memcpy(s->resp_key,hash,16);
    if (mbedtls_sha256(s->req_iv,16,hash,0)) goto fail;
    memcpy(s->resp_iv,hash,16);
    if (send_all(s,header,wire_len)) goto fail;
    mbedtls_platform_zeroize(cmd,sizeof(cmd)); mbedtls_platform_zeroize(hash,sizeof(hash));
    return s;
fail:
    mbedtls_platform_zeroize(cmd,sizeof(cmd)); mbedtls_platform_zeroize(hash,sizeof(hash));
    vmess_client_close(s); return NULL;
}
static int write_chunk(vmess_client_t *s, const uint8_t *data, size_t len) {
    uint8_t small_frame[2048+18], *frame=small_frame; size_t n;
    if (s->tx_counter>UINT16_MAX) { ESP_LOGW("vmess_client","TX nonce limit reached; application must reconnect"); return -1; }
    if (len>2048) {
#if CONFIG_SPIRAM
        frame=heap_caps_malloc(len+18,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
#else
        frame=malloc(len+18);
#endif
        if (!frame) return -1;
    }
    int result=vmess_seal_chunk(s->req_key,s->req_iv,(uint16_t)s->tx_counter,data,len,frame,len+18,&n);
    if (!result) { s->tx_counter++; result=send_all(s,frame,n); }
    if (frame!=small_frame) free(frame);
    return result;
}
ssize_t vmess_client_write(vmess_client_t *s, const void *data, size_t len) {
    if (!s || (!data && len) || s->write_done || s->failed || len>SSIZE_MAX) return -1;
    const uint8_t *p=data; size_t done=0;
    while (done<len) { size_t n=len-done; if (n>TX_PLAIN_MAX) n=TX_PLAIN_MAX;
        if (write_chunk(s,p+done,n)) { s->failed=true; return -1; } done+=n; }
    return done;
}
int vmess_client_shutdown_write(vmess_client_t *s) {
    static const uint8_t empty=0;
    if (!s || s->failed) return -1;
    if (s->write_done) return 0;
    if (write_chunk(s,&empty,0)) { s->failed=true; return -1; }
    s->write_done=true;
    /* A raw TCP tunnel can signal transport EOF while still receiving.
     * WebSocket must retain its write side for pong/close control frames. */
    if (!s->ws_ready && shutdown(s->fd,SHUT_WR)) { s->failed=true; return -1; }
    return 0;
}
ssize_t vmess_client_read(vmess_client_t *s, void *data, size_t len) {
    if (!s || (!data && len) || s->failed || len>SSIZE_MAX) return -1;
    if (!len || s->read_done) return 0;
    if (!s->response_ready) {
        uint8_t hdr[18+256+16], plain[256]; uint16_t n; size_t got;
        if (receive_all(s,hdr,18) || vmess_response_length(s->req_key,s->req_iv,hdr,&n) || n<4 || n>sizeof(plain) ||
            receive_all(s,hdr+18,n+16) || vmess_open_response_header(s->req_key,s->req_iv,s->marker,hdr,18+n+16,plain,sizeof(plain),&got)) goto fail;
        s->response_ready=true;
    }
    if (s->rx_pos==s->rx_len) {
        if (s->rx_counter>UINT16_MAX) { ESP_LOGW("vmess_client","RX nonce limit reached; application must reconnect"); goto fail; }
        uint8_t length[2];
        if (receive_all(s,length,sizeof(length))) goto fail;
        size_t n=((size_t)length[0]<<8)|length[1];
        if (n<16 || n>RX_FRAME_MAX) goto fail;
        if (s->rx_capacity<n+2) {
            /* The previous authenticated plaintext has been consumed. Do
             * not hold both old and new frames during growth on small RAM. */
            if (s->rx_frame) { mbedtls_platform_zeroize(s->rx_frame,s->rx_capacity); free(s->rx_frame); }
            s->rx_frame=NULL; s->rx_capacity=0;
            /* Keep modest headroom for varying chunks without rounding an
             * 8 KiB chunk up to a full 16 KiB on RAM-constrained devices. */
            size_t required=n+2, extra=required/8;
            if (extra<128) extra=128;
            size_t capacity=(required+extra+255)&~(size_t)255;
            if (capacity>RX_FRAME_MAX+2) capacity=RX_FRAME_MAX+2;
#if CONFIG_SPIRAM
            s->rx_frame=heap_caps_malloc(capacity,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
            if (!s->rx_frame) s->rx_frame=malloc(capacity);
#else
            s->rx_frame=malloc(capacity);
#endif
            if (!s->rx_frame) goto fail;
            s->rx_capacity=capacity;
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
            ESP_LOGI("vmess_test","RX buffer memory=%s bytes=%u",esp_ptr_external_ram(s->rx_frame)?"PSRAM":"internal",(unsigned)s->rx_capacity);
#endif
        }
        memcpy(s->rx_frame,length,sizeof(length));
        if (receive_all(s,s->rx_frame+2,n)) goto fail;
        /* Authenticate the entire chunk before exposing plaintext. */
        if (vmess_open_chunk(s->resp_key,s->resp_iv,(uint16_t)s->rx_counter,s->rx_frame,n+2,s->rx_frame+2,s->rx_capacity-2,&s->rx_len)) goto fail;
        s->rx_counter++; s->rx_pos=0;
        if (!s->rx_len) { s->read_done=true; return 0; }
    }
    size_t n=s->rx_len-s->rx_pos; if (n>len) n=len;
    memcpy(data,s->rx_frame+2+s->rx_pos,n); s->rx_pos+=n;
#if !CONFIG_SPIRAM
    /* Large authenticated frames otherwise keep scarce internal RAM for the
     * lifetime of a connection after their plaintext has been consumed. */
    if (s->rx_pos==s->rx_len && s->rx_capacity>4096) {
        mbedtls_platform_zeroize(s->rx_frame,s->rx_capacity); free(s->rx_frame);
        s->rx_frame=NULL; s->rx_capacity=s->rx_pos=s->rx_len=0;
    }
#endif
    return n;
fail:
    s->failed=true; return -1;
}
void vmess_client_close(vmess_client_t *s) {
    if (!s) return;
    if (s->ws_ready) ws_destroy(&s->ws);
    if (s->fd>=0) close(s->fd);
    if (s->rx_frame) { mbedtls_platform_zeroize(s->rx_frame,s->rx_capacity); free(s->rx_frame); }
    mbedtls_platform_zeroize(s,sizeof(*s)); free(s);
}
void vmess_client_abort(vmess_client_t *s) {
    if (!s) return;
    s->failed=true;
    if (s->fd>=0) shutdown(s->fd,SHUT_RDWR);
}
#if CONFIG_PROXY_CRYPTO_SELFTEST
/* Run a genuine simultaneous TCP writer and reader with a short idle limit. */
struct idle_test_state { vmess_client_t *client; int peer; SemaphoreHandle_t writer_done,peer_done; bool writer_ok,peer_ok; };
static void idle_test_writer(void *arg) {
    struct idle_test_state *t=arg;t->writer_ok=true;
    for (int i=0;i<8;i++) {
        vTaskDelay(pdMS_TO_TICKS(600));
        if (vmess_client_write(t->client,"x",1)!=1) { t->writer_ok=false;break; }
    }
    xSemaphoreGive(t->writer_done);vTaskDelete(NULL);
}
static void idle_test_peer(void *arg) {
    struct idle_test_state *t=arg;uint8_t frame[19];t->peer_ok=true;
    for (int i=0;i<8;i++) {
        size_t pos=0;
        while (pos<sizeof(frame)) {
            ssize_t n=recv(t->peer,frame+pos,sizeof(frame)-pos,0);
            if (n<=0) { t->peer_ok=false;goto done; } pos+=(size_t)n;
        }
        if (frame[0]!=0 || frame[1]!=17) { t->peer_ok=false;goto done; }
    }
    if (send(t->peer,"y",1,0)!=1) t->peer_ok=false;
done:
    xSemaphoreGive(t->peer_done);vTaskDelete(NULL);
}
bool vmess_client_idle_selftest(void) {
    int listener=-1,peer=-1;bool ok=false,writer_started=false,peer_started=false;
    vmess_client_t *s=NULL;struct idle_test_state t={0};uint8_t byte=0;
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    listener=socket(AF_INET,SOCK_STREAM,0);if (listener<0 || bind(listener,(struct sockaddr*)&a,sizeof(a)) || listen(listener,1)) goto done;
    socklen_t n=sizeof(a);if (getsockname(listener,(struct sockaddr*)&a,&n)) goto done;
    s=calloc(1,sizeof(*s));if (!s) goto done;s->fd=-1;
    atomic_init(&s->failed,false);atomic_init(&s->last_io_ms,monotonic_ms());s->idle_timeout_ms=2500;
    s->fd=socket(AF_INET,SOCK_STREAM,0);if (s->fd<0 || connect(s->fd,(struct sockaddr*)&a,sizeof(a))) goto done;
    peer=accept(listener,NULL,NULL);if (peer<0) goto done;
    struct timeval timeout={.tv_sec=1};if (setsockopt(s->fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) goto done;
    timeout.tv_sec=10;if (setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) goto done;
    t.client=s;t.peer=peer;t.writer_done=xSemaphoreCreateBinary();t.peer_done=xSemaphoreCreateBinary();
    if (!t.writer_done || !t.peer_done) goto done;
    if (xTaskCreatePinnedToCore(idle_test_peer,"idle_peer",4096,&t,5,NULL,1)!=pdPASS) goto done;
    peer_started=true;
    if (xTaskCreatePinnedToCore(idle_test_writer,"idle_writer",8192,&t,5,NULL,1)!=pdPASS) goto done;
    writer_started=true;
    if (receive_all(s,&byte,1) || byte!='y') goto done;
    xSemaphoreTake(t.writer_done,portMAX_DELAY);writer_started=false;
    xSemaphoreTake(t.peer_done,portMAX_DELAY);peer_started=false;
    if (!t.writer_ok || !t.peer_ok) goto done;
    /* The same socket, without activity, must now expire. */
    int64_t before=esp_timer_get_time();
    if (receive_all(s,&byte,1)!=-1) goto done;
    int64_t elapsed=esp_timer_get_time()-before;
    ok=elapsed>=2000000 && elapsed<=6500000;
done:
    if (writer_started || peer_started) { if (s && s->fd>=0) shutdown(s->fd,SHUT_RDWR);if (peer>=0) shutdown(peer,SHUT_RDWR); }
    if (writer_started) xSemaphoreTake(t.writer_done,portMAX_DELAY);
    if (peer_started) xSemaphoreTake(t.peer_done,portMAX_DELAY);
    if (t.writer_done) vSemaphoreDelete(t.writer_done);
    if (t.peer_done) vSemaphoreDelete(t.peer_done);
    if (peer>=0) close(peer);
    if (listener>=0) close(listener);
    vmess_client_close(s);return ok;
}
/* Exercise the session guards through actual lwIP sockets without sending
 * 65,536 records. This code is absent from the production build. */
bool vmess_client_counter_selftest(void) {
    int listener=-1,peer=-1;bool ok=false;vmess_client_t *s=NULL;
    uint8_t *large=NULL,*wire=NULL,*decoded=NULL;
    uint8_t frame[32],plain[8],byte=0x5a;size_t n=0,got=0;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    listener=socket(AF_INET,SOCK_STREAM,0);if (listener<0) goto done;
    if (bind(listener,(struct sockaddr *)&addr,sizeof(addr)) || listen(listener,1)) goto done;
    socklen_t alen=sizeof(addr);if (getsockname(listener,(struct sockaddr *)&addr,&alen)) goto done;
    s=calloc(1,sizeof(*s));if (!s) goto done;s->fd=-1;
    atomic_init(&s->failed,false);atomic_init(&s->last_io_ms,monotonic_ms());s->idle_timeout_ms=3000;
    s->fd=socket(AF_INET,SOCK_STREAM,0);if (s->fd<0 || connect(s->fd,(struct sockaddr *)&addr,sizeof(addr))) goto done;
    peer=accept(listener,NULL,NULL);if (peer<0) goto done;
    struct timeval timeout={.tv_sec=1};if (setsockopt(peer,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) goto done;
    large=malloc(2048);wire=malloc(2066);decoded=malloc(2048);
    if (!large || !wire || !decoded) goto done;
    for (size_t i=0;i<2048;i++) large[i]=(uint8_t)(i%251);
    if (vmess_client_write(s,large,2048)!=2048 || s->tx_counter!=1) goto done;
    while (got<2066) { ssize_t r=recv(peer,wire+got,2066-got,0);if (r<=0) goto done;got+=(size_t)r; }
    if (vmess_open_chunk(s->req_key,s->req_iv,0,wire,got,decoded,2048,&n) || n!=2048 || memcmp(decoded,large,n)) goto done;
#if CONFIG_PROXY_TX_CHUNK_BYTES > 2048
    free(large);free(wire);free(decoded);large=NULL;wire=NULL;decoded=NULL;
    large=malloc(TX_PLAIN_MAX);wire=malloc(TX_PLAIN_MAX+18);decoded=malloc(TX_PLAIN_MAX);
    if (!large || !wire || !decoded) goto done;
    for (size_t i=0;i<TX_PLAIN_MAX;i++) large[i]=(uint8_t)(i%251);
    if (vmess_client_write(s,large,TX_PLAIN_MAX)!=TX_PLAIN_MAX || s->tx_counter!=2) goto done;
    got=0;while (got<TX_PLAIN_MAX+18) { ssize_t r=recv(peer,wire+got,TX_PLAIN_MAX+18-got,0);if (r<=0) goto done;got+=(size_t)r; }
    if (vmess_open_chunk(s->req_key,s->req_iv,1,wire,got,decoded,TX_PLAIN_MAX,&n) || n!=TX_PLAIN_MAX || memcmp(decoded,large,n)) goto done;
    ESP_LOGI("vmess_crypto_test","large chunk PASS bytes=%u",(unsigned)TX_PLAIN_MAX);
#endif
    got=0;
    s->tx_counter=UINT16_MAX;
    if (vmess_client_write(s,&byte,1)!=1 || s->tx_counter!=65536u) goto done;
    while (got<19) { ssize_t r=recv(peer,frame+got,19-got,0);if (r<=0) goto done;got+=(size_t)r; }
    if (vmess_open_chunk(s->req_key,s->req_iv,UINT16_MAX,frame,got,plain,sizeof(plain),&n) || n!=1 || plain[0]!=byte) goto done;
    if (vmess_client_write(s,&byte,1)!=-1 || !atomic_load(&s->failed)) goto done;
    if (recv(peer,frame,sizeof(frame),0)>=0 || (errno!=EAGAIN && errno!=EWOULDBLOCK)) goto done;
    /* The end marker also needs a unique nonce; exhaustion must not emit one. */
    atomic_store(&s->failed,false);
    if (vmess_client_shutdown_write(s)!=-1 || !atomic_load(&s->failed)) goto done;
    if (recv(peer,frame,sizeof(frame),0)>=0 || (errno!=EAGAIN && errno!=EWOULDBLOCK)) goto done;
    /* Reset only the test object's failure flag to exercise RX independently. */
    atomic_store(&s->failed,false);
    s->response_ready=true;s->rx_counter=UINT16_MAX;
    if (vmess_seal_chunk(s->resp_key,s->resp_iv,UINT16_MAX,&byte,1,frame,sizeof(frame),&n)) goto done;
    if (send(peer,frame,n,0)!=(ssize_t)n || vmess_client_read(s,plain,sizeof(plain))!=1 || plain[0]!=byte || s->rx_counter!=65536u) goto done;
    /* A second record must be rejected before counter 0 can be reused. */
    if (vmess_seal_chunk(s->resp_key,s->resp_iv,0,&byte,1,frame,sizeof(frame),&n)) goto done;
    if (send(peer,frame,n,0)!=(ssize_t)n || vmess_client_read(s,plain,sizeof(plain))!=-1) goto done;
    /* Use a different test key to reserve the final nonce for authenticated
     * EOF, then verify that repeating shutdown does not send a second frame. */
    atomic_store(&s->failed,false);s->req_key[0]^=0xa5;s->tx_counter=UINT16_MAX;
    if (vmess_client_shutdown_write(s) || s->tx_counter!=65536u) goto done;
    got=0;while (got<18) { ssize_t r=recv(peer,frame+got,18-got,0);if (r<=0) goto done;got+=(size_t)r; }
    if (vmess_open_chunk(s->req_key,s->req_iv,UINT16_MAX,frame,got,plain,sizeof(plain),&n) || n!=0) goto done;
    if (vmess_client_shutdown_write(s) || recv(peer,frame,sizeof(frame),0)!=0) goto done;
    if (vmess_client_write(s,&byte,1)!=-1) goto done;
    ok=true;
done:
    if (peer>=0) close(peer);
    if (listener>=0) close(listener);
    free(large);free(wire);free(decoded);
    vmess_client_close(s);return ok;
}
#endif
