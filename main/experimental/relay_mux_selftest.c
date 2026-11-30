#include "relay_mux.h"
#include "frame_pool.h"
#include "vmess_frame_rx.h"
#include "vmess_frame_tx.h"
#include "vmess_crypto.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_memory_utils.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#define PAIRS CONFIG_PROXY_TEST_SHARED_RELAY_PAIRS
#define SIZE 1024
struct endpoint { int fd; size_t sent,received; bool shutdown,eof; unsigned char tag; };
static struct endpoint peers[PAIRS][2];
static int pair(int *outer,int *inner) {
    int listener=-1,a=-1,b=-1;int result=-1;
    listener=socket(AF_INET,SOCK_STREAM,0);if(listener<0)goto done;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    if(bind(listener,(struct sockaddr *)&addr,sizeof(addr)) || listen(listener,1))goto done;
    socklen_t n=sizeof(addr);if(getsockname(listener,(struct sockaddr *)&addr,&n))goto done;
    a=socket(AF_INET,SOCK_STREAM,0);if(a<0 || connect(a,(struct sockaddr *)&addr,sizeof(addr)))goto done;
    b=accept(listener,NULL,NULL);if(b<0)goto done;
    int flags=fcntl(a,F_GETFL,0);if(flags<0 || fcntl(a,F_SETFL,flags|O_NONBLOCK))goto done;
    *outer=a;*inner=b;a=b=-1;result=0;
 done:
    if(result) ESP_LOGE("mux_core_test","loopback pair failed errno=%d",errno);
    if(listener>=0)close(listener);
    if(a>=0)close(a);
    if(b>=0)close(b);
    return result;
}
static bool maximum_frame_test(void) {
    enum { PLAIN_SIZE=16384, WIRE_SIZE=PLAIN_SIZE+18 };
    uint8_t key[16]={7},iv[16]={9};size_t wire_len=0,pos=0;bool ok=false;
    uint8_t *plain=malloc(PLAIN_SIZE),*wire=malloc(WIRE_SIZE),*storage=malloc(WIRE_SIZE);
    vmess_frame_rx_t rx;vmess_frame_rx_init(&rx,key,iv);
    if(!plain || !wire || !storage)goto done;
    for(size_t i=0;i<PLAIN_SIZE;i++)plain[i]=(uint8_t)(i%251);
    if(vmess_seal_chunk(key,iv,0,plain,PLAIN_SIZE,wire,WIRE_SIZE,&wire_len) || wire_len!=WIRE_SIZE)goto done;
    vm_rx_result_t result=VM_RX_NEED_INPUT;
    while(pos<wire_len && result!=VM_RX_ERROR && result!=VM_RX_READY) {
        size_t consumed=0,n=wire_len-pos;if(n>127)n=127;
        result=vmess_frame_rx_feed(&rx,wire+pos,n,&consumed);pos+=consumed;
        if(result==VM_RX_NEED_BUFFER) { if(vmess_frame_rx_buffer(&rx,storage,WIRE_SIZE))goto done;result=VM_RX_NEED_INPUT; }
        else if(result==VM_RX_NEED_INPUT && !consumed)goto done;
    }
    if(result!=VM_RX_READY)goto done;
    uint8_t buf[256];size_t got=0;
    while(got<PLAIN_SIZE) { size_t n=vmess_frame_rx_read(&rx,buf,sizeof(buf));if(!n || memcmp(buf,plain+got,n))goto done;got+=n; }
    ok=vmess_frame_rx_release(&rx)==storage;
 done:
    vmess_frame_rx_clear(&rx);free(plain);free(wire);free(storage);return ok;
}
static bool frame_test(void) {
    uint8_t key[16]={1},iv[16]={2},plain[501],wire[519],storage[519],decoded[501];
    for(size_t i=0;i<sizeof(plain);i++)plain[i]=(uint8_t)(i%251);
    size_t wire_len=0;if(vmess_seal_chunk(key,iv,0,plain,sizeof(plain),wire,sizeof(wire),&wire_len))return false;
    for(int trial=0;trial<2;trial++) {
        vmess_frame_rx_t rx;vmess_frame_rx_init(&rx,key,iv);size_t pos=0;vm_rx_result_t result=VM_RX_NEED_INPUT;
        if(trial)wire[wire_len-1]^=1;
        while(pos<wire_len && result!=VM_RX_ERROR && result!=VM_RX_READY) {
            size_t consumed=0,n=wire_len-pos;if(n>3)n=3;
            result=vmess_frame_rx_feed(&rx,wire+pos,n,&consumed);pos+=consumed;
            if(result==VM_RX_NEED_BUFFER) {
                if(vmess_frame_rx_required(&rx)!=wire_len || vmess_frame_rx_buffer(&rx,storage,sizeof(storage)))return false;
                result=VM_RX_NEED_INPUT;
            } else if(result==VM_RX_NEED_INPUT && !consumed)return false;
        }
        if(trial) {
            if(result!=VM_RX_ERROR || vmess_frame_rx_read(&rx,decoded,sizeof(decoded))!=0)return false;
            for(size_t i=0;i<sizeof(storage);i++)if(storage[i])return false;
        } else {
            if(result!=VM_RX_READY || vmess_frame_rx_release(&rx)!=NULL)return false;
            size_t got=0;while(got<sizeof(decoded)) { size_t n=vmess_frame_rx_read(&rx,decoded+got,37);if(!n)return false;got+=n; }
            if(memcmp(plain,decoded,sizeof(plain)) || vmess_frame_rx_release(&rx)!=storage || rx.counter!=1)return false;
        }
        vmess_frame_rx_clear(&rx);
    }
    vmess_frame_rx_t end;size_t consumed=0,empty_len=0;const uint8_t empty=0;
    if(vmess_seal_chunk(key,iv,0,&empty,0,wire,sizeof(wire),&empty_len))return false;
    vmess_frame_rx_init(&end,key,iv);
    if(vmess_frame_rx_feed(&end,wire,empty_len,&consumed)!=VM_RX_NEED_BUFFER || consumed!=2 ||
       vmess_frame_rx_required(&end)!=empty_len || vmess_frame_rx_buffer(&end,storage,empty_len-1)!=-1 ||
       vmess_frame_rx_buffer(&end,storage,sizeof(storage)))return false;
    if(vmess_frame_rx_feed(&end,wire+2,empty_len-2,&consumed)!=VM_RX_EOF || consumed!=empty_len-2 ||
       vmess_frame_rx_release(&end)!=storage || vmess_frame_rx_feed(&end,NULL,0,&consumed)!=VM_RX_EOF)return false;
    vmess_frame_rx_clear(&end);
    vmess_frame_rx_t invalid;uint8_t oversized[2]={0xff,0xff};vmess_frame_rx_init(&invalid,key,iv);
    if(vmess_frame_rx_feed(&invalid,oversized,sizeof(oversized),&consumed)!=VM_RX_ERROR || consumed!=2)return false;
    vmess_frame_rx_clear(&invalid);
    vmess_frame_rx_t exhausted;consumed=99;vmess_frame_rx_init(&exhausted,key,iv);exhausted.counter=65536;
    bool ok=vmess_frame_rx_feed(&exhausted,NULL,0,&consumed)==VM_RX_ERROR && !consumed;
    vmess_frame_rx_clear(&exhausted);return ok;
}
static bool tx_frame_test(void) {
    uint8_t key[16]={1},iv[16]={2},plain[501],wire[519],received[519],output[501];
    for(size_t i=0;i<sizeof(plain);i++)plain[i]=(uint8_t)(i%251);
    vmess_frame_tx_t tx;vmess_frame_rx_t rx;vmess_frame_tx_init(&tx,key,iv);vmess_frame_rx_init(&rx,key,iv);
    if(vmess_frame_tx_prepare(&tx,wire,sizeof(wire),plain,sizeof(plain),false) || tx.counter!=1 ||
       vmess_frame_tx_prepare(&tx,wire,sizeof(wire),plain,sizeof(plain),false)!=-1 ||
       vmess_frame_tx_release(&tx)!=NULL)return false;
    vm_rx_result_t result=VM_RX_NEED_INPUT;
    while(result!=VM_RX_READY && result!=VM_RX_ERROR) {
        size_t n=0,used=0;const uint8_t *p=vmess_frame_tx_pending(&tx,&n);if(!p || !n)return false;if(n>7)n=7;
        result=vmess_frame_rx_feed(&rx,p,n,&used);
        if(vmess_frame_tx_consume(&tx,used))return false;
        if(result==VM_RX_NEED_BUFFER) {
            if(vmess_frame_rx_buffer(&rx,received,sizeof(received)))return false;
            result=VM_RX_NEED_INPUT;
        } else if(result==VM_RX_NEED_INPUT && !used)return false;
    }
    if(result!=VM_RX_READY || vmess_frame_rx_read(&rx,output,sizeof(output))!=sizeof(output) ||
       memcmp(output,plain,sizeof(plain)) || vmess_frame_rx_release(&rx)!=received ||
       vmess_frame_tx_release(&tx)!=wire || tx.counter!=1)return false;
    if(vmess_frame_tx_prepare(&tx,wire,sizeof(wire),NULL,0,true) ||
       vmess_frame_tx_prepare(&tx,wire,sizeof(wire),plain,sizeof(plain),false)!=-1)return false;
    size_t n=0;const uint8_t *pending=vmess_frame_tx_pending(&tx,&n);
    if(!pending || n!=18 || vmess_frame_tx_consume(&tx,n) || vmess_frame_tx_release(&tx)!=wire ||
       vmess_frame_tx_prepare(&tx,wire,sizeof(wire),plain,sizeof(plain),false)!=-1)return false;
    vmess_frame_tx_clear(&tx);vmess_frame_rx_clear(&rx);
    vmess_frame_tx_init(&tx,key,iv);tx.counter=65536;
    bool ok=vmess_frame_tx_prepare(&tx,wire,sizeof(wire),plain,sizeof(plain),false)==-1;
    vmess_frame_tx_clear(&tx);return ok;
}
static bool pool_test(void) {
    frame_pool_t *p=frame_pool_create(4,1,1,1,1);if(!p)return false;
    uint8_t *small=NULL,*medium=NULL,*large=NULL,*control=NULL,*waiter=NULL;size_t n=0;bool ok=false;
    if(frame_pool_request(p,0,0,512,&small,&n)!=FRAME_POOL_GRANTED || n!=512)goto done;
    if(frame_pool_request(p,1,0,513,&medium,&n)!=FRAME_POOL_GRANTED || n!=2048)goto done;
    if(frame_pool_request(p,2,0,16402,&large,&n)!=FRAME_POOL_GRANTED || n!=16402)goto done;
    if(frame_pool_request(p,3,0,500,&waiter,&n)!=FRAME_POOL_WAIT || frame_pool_waiting(p)!=1)goto done;
    if(frame_pool_request(p,3,1,300,&control,&n)!=FRAME_POOL_GRANTED || n!=512)goto done;
#if CONFIG_SPIRAM
    if(!esp_ptr_external_ram(small) || !esp_ptr_external_ram(medium) || !esp_ptr_external_ram(large))goto done;
#else
    if(esp_ptr_external_ram(small) || esp_ptr_external_ram(medium) || esp_ptr_external_ram(large))goto done;
#endif
    if(esp_ptr_external_ram(control))goto done;
    memset(small,0x5a,512);
    if(frame_pool_release(p,0,0,small) || frame_pool_request(p,3,0,500,&waiter,&n)!=FRAME_POOL_GRANTED || waiter!=small)goto done;
    for(size_t i=0;i<512;i++)if(waiter[i])goto done;
    if(frame_pool_release(p,3,0,waiter) || frame_pool_release(p,3,1,control) || frame_pool_release(p,1,0,medium) ||
       frame_pool_release(p,2,0,large) || frame_pool_in_use(p) || frame_pool_waiting(p))goto done;
    ok=true;
 done:
    frame_pool_destroy(p);return ok;
}
static void selftest(void *arg) {
    (void)arg;
    bool buffers_ok=pool_test();
    ESP_LOGI("frame_pool_test","%s: size classes, FIFO, reserved control, memory placement and zeroization",buffers_ok?"PASS":"FAIL");
    bool frames_ok=buffers_ok && frame_test() && maximum_frame_test() && tx_frame_test();
    ESP_LOGI("mux_frame_test","%s: split AEAD, max frame, partial writes, EOF, tamper and nonce checks",frames_ok?"PASS":"FAIL");
    size_t initial=heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
    relay_mux_t *mux=relay_mux_create(PAIRS,4,256);bool ok=frames_ok && mux!=NULL;
    for(int i=0;i<PAIRS;i++)for(int d=0;d<2;d++)peers[i][d].fd=-1;
    for(int i=0;i<PAIRS && ok;i++) {
        int ia=-1,ib=-1;
        if(pair(&peers[i][0].fd,&ia) || pair(&peers[i][1].fd,&ib)) { if(ia>=0)close(ia);if(ib>=0)close(ib);ok=false;break; }
        if(relay_mux_add(mux,ia,ib)) { ESP_LOGE("mux_core_test","add failed: errno=%d fds=%d,%d",errno,ia,ib);close(ia);close(ib);ok=false;break; }
        peers[i][0].tag=(unsigned char)(i*2+1);peers[i][1].tag=(unsigned char)(i*2+2);
    }
    size_t held=heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT);
    bool external=relay_mux_pool_is_external(mux);
    int64_t deadline=esp_timer_get_time()+20000000;
    while(ok && esp_timer_get_time()<deadline) {
        for(int i=0;i<PAIRS && ok;i++)for(int d=0;d<2 && ok;d++) {
            struct endpoint *p=&peers[i][d];unsigned char buf[256];
            if(p->sent<SIZE) {
                size_t n=SIZE-p->sent;if(n>sizeof(buf))n=sizeof(buf);memset(buf,p->tag,n);
                ssize_t written=send(p->fd,buf,n,0);
                if(written>0)p->sent+=(size_t)written;
                else if(written==0 || (errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR))ok=false;
            } else if(!p->shutdown) { if(shutdown(p->fd,SHUT_WR))ok=false;else p->shutdown=true; }
            if(!p->eof) {
                ssize_t n=recv(p->fd,buf,sizeof(buf),0);
                if(n>0) { for(ssize_t j=0;j<n;j++)if(buf[j]!=peers[i][1-d].tag)ok=false;p->received+=(size_t)n;if(p->received>SIZE)ok=false; }
                else if(n==0)p->eof=true;
                else if(errno!=EAGAIN && errno!=EWOULDBLOCK && errno!=EINTR)ok=false;
            }
        }
        if(ok && relay_mux_step(mux,10)<0)ok=false;
        bool complete=relay_mux_active(mux)==0;
        for(int i=0;i<PAIRS;i++)for(int d=0;d<2;d++)if(peers[i][d].received!=SIZE || !peers[i][d].eof)complete=false;
        if(complete)break;
    }
    if(!mux || relay_mux_active(mux) || relay_mux_buffers_in_use(mux) || relay_mux_bytes_forwarded(mux)!=PAIRS*2*SIZE)ok=false;
    /* The relay may close just before the final EOF is read by its peer. */
    for(int i=0;i<PAIRS;i++)for(int d=0;d<2;d++) {
        if(peers[i][d].fd>=0)close(peers[i][d].fd);
        if(peers[i][d].received!=SIZE)ok=false;
    }
    if(!ok) ESP_LOGE("mux_core_test","details active=%u buffers=%u bytes=%llu peer_received=%u,%u errno=%d",(unsigned)relay_mux_active(mux),(unsigned)relay_mux_buffers_in_use(mux),(unsigned long long)relay_mux_bytes_forwarded(mux),(unsigned)peers[0][0].received,(unsigned)peers[0][1].received,errno);
    relay_mux_destroy(mux);
    ESP_LOGI("mux_core_test","%s: %d raw loopback relays, 4 shared 256-byte buffers, bidirectional integrity and half-close",ok?"PASS":"FAIL",PAIRS);
    ESP_LOGI("mux_core_test","internal initial=%u held=%u minimum=%u pool=%s",(unsigned)initial,(unsigned)held,(unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT),external?"PSRAM":"internal");
    vTaskDelete(NULL);
}
void relay_mux_selftest_start(void) { if(xTaskCreatePinnedToCore(selftest,"mux_core_test",6144,NULL,5,NULL,1)!=pdPASS)ESP_LOGE("mux_core_test","FAIL: task allocation"); }
