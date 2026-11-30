#include "vmess_handshake.h"
#include "frame_pool.h"
#include "wifi_manager.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#define CLIENTS 12
static const uint8_t UUID[16]={0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef};
static const uint8_t DEST[4]={127,0,0,1};
static const char REQUEST[]="GET /event HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
#define BODY_BYTES CONFIG_PROXY_TEST_EVENT_BODY_BYTES
static char response_header[96];static size_t response_header_len;
static uint8_t expected_byte(size_t pos) {
    if(pos<response_header_len)return (uint8_t)response_header[pos];
    size_t offset=pos-response_header_len;
    return BODY_BYTES==6 ? (uint8_t)"OK123\n"[offset] : (uint8_t)(offset%251);
}
struct session {
    int fd;bool connecting,tx_init,tx_done,rx_init,done,wait_logged,pool_requested;
    vmess_handshake_t hs;vmess_frame_tx_t tx;vmess_frame_rx_t rx;
    uint8_t tx_storage[128];size_t reply_len;
    int64_t last_frame_progress;
};
static int clock_sync(void) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(19000)};inet_pton(AF_INET,"10.0.2.2",&a.sin_addr);
    for(int i=0;i<80 && !wifi_manager_connected();i++)vTaskDelay(pdMS_TO_TICKS(250));
    if(!wifi_manager_connected())return -1;
    for(int i=0;i<80;i++) {
        int fd=socket(AF_INET,SOCK_STREAM,0);
        int connected=-1;
        if(fd>=0 && fd<FD_SETSIZE) {
            int flags=fcntl(fd,F_GETFL,0);
            if(flags>=0 && !fcntl(fd,F_SETFL,flags|O_NONBLOCK)) {
                connected=connect(fd,(struct sockaddr *)&a,sizeof(a));
                if(connected<0 && errno==EINPROGRESS) {
                    fd_set wr;FD_ZERO(&wr);FD_SET(fd,&wr);struct timeval timeout={.tv_sec=1};
                    if(select(fd+1,NULL,&wr,NULL,&timeout)>0) {
                        int error=0;socklen_t len=sizeof(error);
                        connected=getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) || error ? -1 : 0;
                    }
                }
                if(connected==0 && fcntl(fd,F_SETFL,flags)<0)connected=-1;
            }
        }
        if(fd>=0 && connected==0) {
            uint8_t b[8];size_t n=0;while(n<8) { ssize_t r=recv(fd,b+n,8-n,0);if(r<=0)break;n+=(size_t)r; }close(fd);
            if(n!=8)return -1;
            uint64_t t=0;for(int j=0;j<8;j++)t=(t<<8)|b[j];struct timeval tv={.tv_sec=t};return settimeofday(&tv,NULL);
        }
        if(fd>=0)close(fd);
        vTaskDelay(pdMS_TO_TICKS(250));
    }
    return -1;
}
static bool bad_response_test(void) {
    vmess_handshake_t h;vmess_frame_rx_t rx;uint8_t bad[18]={0};size_t n=0,used=0;
    if(vmess_handshake_init(&h,UUID,DEST,19003,(uint64_t)time(NULL)))return false;
    if(!vmess_handshake_pending(&h,&n) || !n || vmess_handshake_sent(&h,n))return false;
    vm_hs_state_t state=VM_HS_RESPONSE;
    for(size_t i=0;i<sizeof(bad);i++) {
        state=vmess_handshake_feed(&h,bad+i,1,&used);
        if(used!=1 || (i+1<sizeof(bad) && state!=VM_HS_RESPONSE))return false;
    }
    bool ok=state==VM_HS_ERROR && vmess_handshake_init_rx(&h,&rx)==-1;
    vmess_handshake_clear(&h);return ok;
}
static int close_failed_session(frame_pool_t *pool,struct session *s,size_t owner) {
    vmess_frame_rx_clear(&s->rx);
    if(s->pool_requested && frame_pool_cancel(pool,owner,0))return -1;
    s->pool_requested=false;
    vmess_frame_tx_clear(&s->tx);vmess_handshake_clear(&s->hs);
    if(s->fd>=0)close(s->fd);
    s->fd=-1;s->done=true;return 0;
}
static bool again(void) { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR; }
static void test_task(void *arg) {
    (void)arg;bool ok=false;int completed=0,evicted=0,failed=0;size_t ready_count=0;struct session *s=NULL;frame_pool_t *pool=NULL;
    size_t before=heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT),held=0;
    int header_n=snprintf(response_header,sizeof(response_header),"HTTP/1.1 200 OK\r\nContent-Length: %u\r\nConnection: close\r\n\r\n",(unsigned)BODY_BYTES);
    if(header_n<0 || (size_t)header_n>=sizeof(response_header))goto done;
    response_header_len=(size_t)header_n;
    ESP_LOGI("event_vmess_test","starting clock sync");
    if(clock_sync() || !bad_response_test())goto done;
    ESP_LOGI("event_vmess_test","PASS corrupted response header rejected");
#if CONFIG_PROXY_TEST_EVENT_ELASTIC_POOL
    pool=frame_pool_create_elastic(CLIENTS,5,4,2,1,44068,32768);
#else
    pool=frame_pool_create(CLIENTS,5,4,2,1);
#endif
    if(!pool)goto done;
    ESP_LOGI("event_vmess_test","pool bytes=%u",(unsigned)frame_pool_capacity_bytes(pool));
    s=calloc(CLIENTS,sizeof(*s));if(!s)goto done;
    for(int i=0;i<CLIENTS;i++)s[i].fd=-1;
    for(int i=0;i<CLIENTS;i++) {
        s[i].fd=socket(AF_INET,SOCK_STREAM,0);if(s[i].fd<0 || s[i].fd>=FD_SETSIZE)goto setup_failed;
        int f=fcntl(s[i].fd,F_GETFL,0);if(f<0 || fcntl(s[i].fd,F_SETFL,f|O_NONBLOCK)<0)goto setup_failed;
        if(vmess_handshake_init(&s[i].hs,UUID,DEST,19003,(uint64_t)time(NULL)))goto setup_failed;
        struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons(19001)};inet_pton(AF_INET,"10.0.2.2",&dst.sin_addr);
        int r=connect(s[i].fd,(struct sockaddr *)&dst,sizeof(dst));
        if(r<0 && errno!=EINPROGRESS)goto setup_failed;
        s[i].connecting=r<0;
        continue;
 setup_failed:
        if(close_failed_session(pool,&s[i],(size_t)i))goto done;
        failed++;
        ESP_LOGI("event_vmess_test","session_failed count=%d authenticated_bytes=0",failed);
    }
    held=heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
    int64_t deadline=esp_timer_get_time()+60000000,last_wait_report=0;
    while(completed+evicted+failed<CLIENTS && esp_timer_get_time()<deadline) {
        fd_set rd,wr;FD_ZERO(&rd);FD_ZERO(&wr);int maxfd=-1;bool pending_plaintext=false;
        for(int i=0;i<CLIENTS;i++)if(!s[i].done) {
#if CONFIG_PROXY_TEST_EVENT_PROGRESS_SECONDS > 0
            if(frame_pool_owner_blocks_waiters(pool,(size_t)i,0) && s[i].rx_init && s[i].rx.state==VM_RX_NEED_INPUT && s[i].rx.buffer &&
               esp_timer_get_time()-s[i].last_frame_progress >= (int64_t)CONFIG_PROXY_TEST_EVENT_PROGRESS_SECONDS*1000000) {
                if(close_failed_session(pool,&s[i],(size_t)i))goto done;
                evicted++;
                ESP_LOGI("event_vmess_test","stalled frame evicted count=%d authenticated_bytes=%u",evicted,(unsigned)s[i].reply_len);continue;
            }
#endif
            if(s[i].rx_init && s[i].rx.state==VM_RX_READY) {
                uint8_t plaintext[256];size_t budget=2048;
                while(budget && s[i].rx.plain_pos<s[i].rx.plain_len) {
                    size_t limit=budget<sizeof(plaintext)?budget:sizeof(plaintext);
                    size_t n=vmess_frame_rx_read(&s[i].rx,plaintext,limit);if(!n)goto done;
                    for(size_t j=0;j<n;j++) {
                        if(s[i].reply_len>=response_header_len+BODY_BYTES || plaintext[j]!=expected_byte(s[i].reply_len))goto done;
                        s[i].reply_len++;
                    }
                    budget-=n;
                }
                if(s[i].rx.plain_pos==s[i].rx.plain_len) {
                    uint8_t *storage=vmess_frame_rx_release(&s[i].rx);
                    if(!storage || frame_pool_release(pool,(size_t)i,0,storage))goto done;
                    s[i].pool_requested=false;
                    if(s[i].reply_len==response_header_len+BODY_BYTES) {
                        s[i].done=true;close(s[i].fd);s[i].fd=-1;completed++;
                        ESP_LOGI("event_vmess_test","session_done count=%d",completed);continue;
                    }
                } else pending_plaintext=true;
            }
            if(s[i].rx_init && s[i].rx.state==VM_RX_NEED_BUFFER) {
                uint8_t *buf=NULL;size_t capacity=0,required=vmess_frame_rx_required(&s[i].rx);
                frame_pool_result_t result=frame_pool_request(pool,(size_t)i,0,required,&buf,&capacity);
                if(result==FRAME_POOL_ERROR)goto done;
                s[i].pool_requested=true;
                if(result==FRAME_POOL_WAIT && !s[i].wait_logged) {
                    ESP_LOGI("event_vmess_test","pool wait count=%u",(unsigned)frame_pool_waiting(pool));s[i].wait_logged=true;
                }
                if(result==FRAME_POOL_GRANTED) {
                    s[i].wait_logged=false;
                    if(vmess_frame_rx_buffer(&s[i].rx,buf,capacity))goto done;
                    s[i].last_frame_progress=esp_timer_get_time();
                    ESP_LOGI("event_vmess_test","frame granted in_use=%u",(unsigned)frame_pool_in_use(pool));
                    ESP_LOGI("event_vmess_test","pool allocated=%u",(unsigned)frame_pool_capacity_bytes(pool));
                    ESP_LOGI("event_vmess_test","frame required=%u",(unsigned)required);
                }
            }
            if(s[i].connecting || !s[i].tx_done)FD_SET(s[i].fd,&wr);
            if(!s[i].connecting && s[i].hs.state!=VM_HS_SEND && (!s[i].rx_init || s[i].rx.state==VM_RX_NEED_INPUT))FD_SET(s[i].fd,&rd);
            if(s[i].fd>maxfd)maxfd=s[i].fd;
        }
        if(completed+evicted+failed==CLIENTS)break;
        int64_t now_us=esp_timer_get_time();
        if(frame_pool_waiting(pool) && now_us-last_wait_report>=1000000) {
            ESP_LOGI("event_vmess_test","pool waiters=%u loops=%u",(unsigned)frame_pool_waiting(pool),(unsigned)ready_count);
            last_wait_report=now_us;
        }
        struct timeval tv={.tv_sec=pending_plaintext?0:1};int result=select(maxfd+1,&rd,&wr,NULL,&tv);
        if(result<0) { if(errno==EINTR)continue;goto done; }
        for(int offset=0;offset<CLIENTS;offset++) {
            int i=(offset+(int)(ready_count%CLIENTS))%CLIENTS;struct session *c=&s[i];if(c->done)continue;
            if(FD_ISSET(c->fd,&wr)) {
                if(c->connecting) { int error=0;socklen_t n=sizeof(error);if(getsockopt(c->fd,SOL_SOCKET,SO_ERROR,&error,&n) || error)goto session_failed;c->connecting=false; }
                size_t n=0;const uint8_t *p=NULL;
                if(c->hs.state==VM_HS_SEND)p=vmess_handshake_pending(&c->hs,&n);
                else {
                    if(!c->tx_init) {
                        if(vmess_handshake_init_tx(&c->hs,&c->tx) || vmess_frame_tx_prepare(&c->tx,c->tx_storage,sizeof(c->tx_storage),(const uint8_t *)REQUEST,sizeof(REQUEST)-1,false))goto session_failed;
                        if(vmess_handshake_init_tx(&c->hs,&c->tx)!=-1)goto session_failed;
                        c->tx_init=true;
                    }
                    p=vmess_frame_tx_pending(&c->tx,&n);
                }
                if(p && n) {
                    if(n>11)n=11;
                    ssize_t sent=send(c->fd,p,n,0);
                    if(sent<0 && !again())goto session_failed;
                    if(sent>0) {
                        if(c->hs.state==VM_HS_SEND) { if(vmess_handshake_sent(&c->hs,(size_t)sent))goto session_failed; }
                        else if(vmess_frame_tx_consume(&c->tx,(size_t)sent))goto session_failed;
                    }
                    if(c->tx_init && !vmess_frame_tx_pending(&c->tx,&n)) { if(vmess_frame_tx_release(&c->tx)!=c->tx_storage)goto session_failed;c->tx_done=true; }
                }
            }
            if(!c->connecting && FD_ISSET(c->fd,&rd)) {
                uint8_t bytes[256];size_t want=0;
                if(c->hs.state==VM_HS_RESPONSE)want=c->hs.response_need-c->hs.response_have;
                else if(c->rx_init && c->rx.state==VM_RX_NEED_INPUT) {
                    want=c->rx.header_used<2 ? 2-c->rx.header_used : c->rx.wire_len+2-c->rx.frame_used;
                }
                if(!want)goto session_failed;
                if(want>sizeof(bytes))want=sizeof(bytes);
                ssize_t n=recv(c->fd,bytes,want,0);if(n==0)goto session_failed;if(n<0) { if(again())continue;goto session_failed; }
                size_t used=0;
                if(c->hs.state==VM_HS_RESPONSE) {
                    vm_hs_state_t state=vmess_handshake_feed(&c->hs,bytes,(size_t)n,&used);
                    if(state==VM_HS_ERROR || used!=(size_t)n)goto session_failed;
                    if(state==VM_HS_READY) { if(vmess_handshake_init_rx(&c->hs,&c->rx) || vmess_handshake_init_rx(&c->hs,&c->rx)!=-1)goto session_failed;c->rx_init=true; }
                } else if(c->rx_init) {
                    vm_rx_result_t state=vmess_frame_rx_feed(&c->rx,bytes,(size_t)n,&used);
                    if(c->rx.buffer && used)c->last_frame_progress=esp_timer_get_time();
                    if(state==VM_RX_ERROR || used!=(size_t)n || state==VM_RX_EOF)goto session_failed;
                } else goto session_failed;
            }
            continue;
 session_failed:
            if(close_failed_session(pool,c,(size_t)i))goto done;
            failed++;
            ESP_LOGI("event_vmess_test","session_failed count=%d authenticated_bytes=%u",failed,(unsigned)c->reply_len);
        }
        ready_count++;
    }
    ok=completed+evicted+failed==CLIENTS && failed==CONFIG_PROXY_TEST_EVENT_EXPECT_FAILURES &&
       (CONFIG_PROXY_TEST_EVENT_EXPECT_CLOSED == 0 ? evicted == 0 :
        evicted > 0 && evicted <= CONFIG_PROXY_TEST_EVENT_EXPECT_CLOSED);
 done:
    if(s) {
        for(int i=0;i<CLIENTS;i++) { if(s[i].fd>=0)close(s[i].fd);vmess_frame_tx_clear(&s[i].tx);vmess_frame_rx_clear(&s[i].rx);vmess_handshake_clear(&s[i].hs); }
        free(s);
    }
    if(pool && (frame_pool_in_use(pool) || frame_pool_waiting(pool)))ok=false;
    frame_pool_destroy(pool);
    ESP_LOGI("event_vmess_test","%s completed=%d evicted=%d internal_before=%u internal_held=%u internal_after=%u failed=%d",ok?"PASS":"FAIL",completed,evicted,(unsigned)before,(unsigned)held,(unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT),failed);
    vTaskDelete(NULL);
}
void vmess_event_selftest_start(void) { if(xTaskCreatePinnedToCore(test_task,"event_vmess",8192,NULL,5,NULL,0)!=pdPASS)ESP_LOGE("event_vmess_test","FAIL task allocation"); }
