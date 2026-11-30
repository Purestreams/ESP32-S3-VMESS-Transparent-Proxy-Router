#include "transparent_proxy.h"
#include "sdkconfig.h"
#include "lwip_redirect.h"
#include "vmess_client.h"
#include "gateway.h"
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
#include "experimental/shared_vmess_worker.h"
#endif
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "esp_log.h"
#include "esp_heap_caps.h"
#if CONFIG_PROXY_TEST_RELAY_PROFILE
#include "esp_timer.h"
#endif
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#define MAX_RELAY_CONNECTIONS CONFIG_PROXY_MAX_RELAY_CONNECTIONS
static const char *TAG="transparent_proxy";
#if CONFIG_PROXY_TEST_MBOX_TRACE
extern void relay_test_register_mbox(int fd,unsigned role);
#endif
static const proxy_settings_t *settings;
static SemaphoreHandle_t slots;
static SemaphoreHandle_t start_gate;
static TaskHandle_t listener_task;
static int listener_fd=-1;
static atomic_uint forwarded, active, peak_active, capacity_rejections, memory_rejections;
#if CONFIG_PROXY_RELAY_SELFTEST || CONFIG_PROXY_WIFI_INJECT_SELFTEST
static atomic_uint upload_stack_min=UINT_MAX, relay_stack_min=UINT_MAX, upload_read_max;
unsigned transparent_proxy_test_relay_stack_min(void) {
    unsigned n=atomic_load(&relay_stack_min);return n==UINT_MAX ? 0 : n;
}
static void record_relay_stack(void) {
    unsigned n=uxTaskGetStackHighWaterMark(NULL)*sizeof(StackType_t),old=atomic_load(&relay_stack_min);
    while (n<old && !atomic_compare_exchange_weak(&relay_stack_min,&old,n)) {}
}
unsigned transparent_proxy_test_upload_stack_min(void) {
    unsigned n=atomic_load(&upload_stack_min);return n==UINT_MAX ? 0 : n;
}
unsigned transparent_proxy_test_upload_read_max(void) { return atomic_load(&upload_read_max); }
static void record_upload_read(unsigned n) {
    unsigned old=atomic_load(&upload_read_max);
    while (n>old && !atomic_compare_exchange_weak(&upload_read_max,&old,n)) {}
}
static void record_upload_stack(void) {
    unsigned n=uxTaskGetStackHighWaterMark(NULL)*sizeof(StackType_t),old=atomic_load(&upload_stack_min);
    while (n<old && !atomic_compare_exchange_weak(&upload_stack_min,&old,n)) {}
}
#endif
struct relay { int client; int direct_fd; bool direct; uint32_t client_ip; uint16_t peer_port; vmess_client_t *vmess; SemaphoreHandle_t upload_done; atomic_bool failed;
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
bool claimed; uint32_t destination_ip; uint16_t destination_port; uint32_t epoch;
#endif
#if CONFIG_PROXY_TEST_RAW_RELAY
    int raw_fd;
#endif
#if CONFIG_PROXY_TEST_RELAY_PROFILE
    uint64_t upload_recv_us,upload_write_us,download_read_us,download_write_us;
    uint64_t upload_recv_max_us,upload_write_max_us,download_read_max_us,download_write_max_us;
    uint32_t upload_reads,upload_writes,download_reads,download_writes,upload_bytes,download_bytes;
#endif
};
static int socket_write_all(int fd, const uint8_t *p, size_t n) {
    while (n) {
        ssize_t r=send(fd,p,n,0); if (r<0 && errno==EINTR) continue;
        if (r<=0) return -1;
        p+=r; n-=r;
    }
    return 0;
}
static int stream_open(struct relay *r,const uint8_t dest[4],uint16_t port) {
#if CONFIG_PROXY_TEST_RAW_RELAY
    (void)dest;(void)port;
    r->raw_fd=socket(AF_INET,SOCK_STREAM,0);if(r->raw_fd<0)return -1;
    struct timeval timeout={.tv_sec=30};
    if(setsockopt(r->raw_fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)) ||
       setsockopt(r->raw_fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)))return -1;
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(19003)};
    if(inet_pton(AF_INET,"10.0.2.2",&addr.sin_addr)!=1 || connect(r->raw_fd,(struct sockaddr *)&addr,sizeof(addr)))return -1;
    return 0;
#else
    if (r->direct) {
        r->direct_fd=socket(AF_INET,SOCK_STREAM,0);if(r->direct_fd<0)return -1;
        struct timeval timeout={.tv_sec=30};
        if (setsockopt(r->direct_fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)) || setsockopt(r->direct_fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))) return -1;
        struct sockaddr_in target={.sin_family=AF_INET,.sin_port=htons(port)};
        memcpy(&target.sin_addr,dest,4);
        int flags=fcntl(r->direct_fd,F_GETFL,0);
        if (flags<0 || fcntl(r->direct_fd,F_SETFL,flags|O_NONBLOCK)<0) return -1;
        int result=connect(r->direct_fd,(struct sockaddr *)&target,sizeof(target));
        if (result<0 && errno==EINPROGRESS) {
            fd_set writable;FD_ZERO(&writable);FD_SET(r->direct_fd,&writable);
            struct timeval wait={.tv_sec=10};
            result=select(r->direct_fd+1,NULL,&writable,NULL,&wait);
            if (result>0) { int error=0;socklen_t size=sizeof(error);
                result=getsockopt(r->direct_fd,SOL_SOCKET,SO_ERROR,&error,&size);
                if (!result && error) { errno=error;result=-1; }
            } else result=-1;
        }
        return !result && fcntl(r->direct_fd,F_SETFL,flags)==0 ? 0 : -1;
    }
    r->vmess=vmess_client_open(settings,dest,port);
    if(!r->vmess)return -1;
    vmess_client_set_idle_timeout(r->vmess,CONFIG_PROXY_RELAY_IDLE_SECONDS * 1000U);return 0;
#endif
}
static ssize_t stream_write(struct relay *r,const uint8_t *data,size_t len) {
#if CONFIG_PROXY_TEST_RAW_RELAY
    return socket_write_all(r->raw_fd,data,len) ? -1 : (ssize_t)len;
#else
    if (r->direct) return socket_write_all(r->direct_fd,data,len) ? -1 : (ssize_t)len;
    return vmess_client_write(r->vmess,data,len);
#endif
}
static ssize_t stream_read(struct relay *r,uint8_t *data,size_t len) {
#if CONFIG_PROXY_TEST_RAW_RELAY
    ssize_t n;do { n=recv(r->raw_fd,data,len,0); } while(n<0 && errno==EINTR);return n;
#else
    if (r->direct) { ssize_t n;do { n=recv(r->direct_fd,data,len,0); } while(n<0 && errno==EINTR);return n; }
    return vmess_client_read(r->vmess,data,len);
#endif
}
static int stream_shutdown_write(struct relay *r) {
#if CONFIG_PROXY_TEST_RAW_RELAY
    ESP_LOGI("raw_close_debug","shutdown_wr fd=%d failed=%d",r->raw_fd,(int)r->failed);
    int result=shutdown(r->raw_fd,SHUT_WR);
    ESP_LOGI("raw_close_debug","shutdown_wr_done fd=%d result=%d errno=%d",r->raw_fd,result,errno);
    return result;
#else
    if (r->direct) return shutdown(r->direct_fd,SHUT_WR);
    return vmess_client_shutdown_write(r->vmess);
#endif
}
static void stream_abort(struct relay *r) {
#if CONFIG_PROXY_TEST_RAW_RELAY
    if(r->raw_fd>=0) { ESP_LOGI("raw_close_debug","abort fd=%d failed=%d",r->raw_fd,(int)r->failed);shutdown(r->raw_fd,SHUT_RDWR); }
#else
    if (r->direct) { if(r->direct_fd>=0) shutdown(r->direct_fd,SHUT_RDWR); }
    else vmess_client_abort(r->vmess);
#endif
}
static bool stream_idle_expired(struct relay *r) {
#if CONFIG_PROXY_TEST_RAW_RELAY
    (void)r;return false;
#else
    if (r->direct) return false;
    return vmess_client_idle_expired(r->vmess);
#endif
}
static void stream_close(struct relay *r) {
#if CONFIG_PROXY_TEST_RAW_RELAY
    if(r->raw_fd>=0) { ESP_LOGI("raw_close_debug","close fd=%d failed=%d",r->raw_fd,(int)r->failed);close(r->raw_fd);ESP_LOGI("raw_close_debug","close_done fd=%d",r->raw_fd); }
#else
    if(r->direct && r->direct_fd>=0) close(r->direct_fd);
    if(r->vmess)vmess_client_close(r->vmess);
#endif
}
static void upload(void *arg) {
    struct relay *r=arg;
#if CONFIG_PROXY_TX_CHUNK_BYTES > 2048
#if CONFIG_SPIRAM
    uint8_t *buffer=heap_caps_malloc(CONFIG_PROXY_TX_CHUNK_BYTES,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
#else
    uint8_t *buffer=malloc(CONFIG_PROXY_TX_CHUNK_BYTES);
#endif
    if (!buffer) { r->failed=true; goto upload_end; }
#else
    uint8_t buffer[2048];
#endif
    for (;;) {
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        int64_t started=esp_timer_get_time();
#endif
        ssize_t n=recv(r->client,buffer,CONFIG_PROXY_TX_CHUNK_BYTES,0);
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        uint64_t elapsed=esp_timer_get_time()-started;r->upload_recv_us+=elapsed;if(elapsed>r->upload_recv_max_us)r->upload_recv_max_us=elapsed;r->upload_reads++;
#endif
        if (n<0 && errno==EINTR) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) { if (!r->failed) continue; break; }
        if (n==0) { if (stream_shutdown_write(r)) r->failed=true; break; }
        if(n<0) { r->failed=true;break; }
        bool input_eof=false;
#if CONFIG_PROXY_TX_CHUNK_BYTES > 2048
        /* Merge only bytes already queued: do not delay interactive traffic. */
        while ((size_t)n<CONFIG_PROXY_TX_CHUNK_BYTES) {
            ssize_t extra=recv(r->client,buffer+n,CONFIG_PROXY_TX_CHUNK_BYTES-n,MSG_DONTWAIT);
            if (extra>0) { n+=extra; continue; }
            if (extra==0) { input_eof=true; break; }
            if (errno==EINTR) continue;
            if (errno!=EAGAIN && errno!=EWOULDBLOCK) r->failed=true;
            break;
        }
#endif
#if CONFIG_PROXY_RELAY_SELFTEST || CONFIG_PROXY_WIFI_INJECT_SELFTEST
        record_upload_read((unsigned)n);
#endif
        if (r->failed) break;
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        started=esp_timer_get_time();
#endif
        ssize_t written=stream_write(r,buffer,n);
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        elapsed=esp_timer_get_time()-started;r->upload_write_us+=elapsed;if(elapsed>r->upload_write_max_us)r->upload_write_max_us=elapsed;r->upload_writes++;if(written>0)r->upload_bytes+=written;
#endif
        if(written!=n) { r->failed=true;break; }
        if (input_eof) { if (stream_shutdown_write(r)) r->failed=true; break; }
    }
#if CONFIG_PROXY_TX_CHUNK_BYTES > 2048
    free(buffer);
upload_end:
#endif
    if (r->failed) { shutdown(r->client,SHUT_RDWR); stream_abort(r); }
#if CONFIG_PROXY_RELAY_SELFTEST || CONFIG_PROXY_WIFI_INJECT_SELFTEST
    record_upload_stack();
#endif
    xSemaphoreGive(r->upload_done); vTaskDelete(NULL);
}
static void relay_task(void *arg) {
    struct relay *r=arg; uint32_t ip; uint16_t port;
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
    if(r->claimed) { ip=r->destination_ip;port=r->destination_port; }
    else
#endif
    if (lwip_redirect_claim_mode(r->client_ip,r->peer_port,&ip,&port,&r->direct)) goto done;
    uint8_t dest[4]={ip>>24,ip>>16,ip>>8,ip};
    uint32_t epoch=gateway_proxy_epoch();
    if (stream_open(r,dest,port)) { if (!r->direct) gateway_record_proxy_result(epoch,false); goto release; }
#if CONFIG_PROXY_TEST_MBOX_TRACE
    relay_test_register_mbox(r->client,1);
#if CONFIG_PROXY_TEST_RAW_RELAY
    relay_test_register_mbox(r->raw_fd,2);
#else
    relay_test_register_mbox(vmess_client_test_socket(r->vmess),2);
#endif
#endif
    r->upload_done=xSemaphoreCreateBinary(); if (!r->upload_done) goto release;
    if (xTaskCreatePinnedToCore(upload,"proxy_upload",8192,r,5,NULL,1)!=pdPASS) goto release;
    atomic_fetch_add(&forwarded,1);
    uint8_t buffer[2048];
    bool checked=false;
    for (;;) {
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        int64_t started=esp_timer_get_time();
#endif
        ssize_t n=stream_read(r,buffer,sizeof(buffer));
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        uint64_t elapsed=esp_timer_get_time()-started;r->download_read_us+=elapsed;if(elapsed>r->download_read_max_us)r->download_read_max_us=elapsed;r->download_reads++;
#endif
        /* A later authenticated-frame failure must replace an earlier
         * success. A downstream-side abort does not diagnose the node. */
        if (!r->direct && !r->failed && (!checked || n<0)) gateway_record_proxy_result(epoch,n>=0);
        checked=true;
        if (n==0) { shutdown(r->client,SHUT_WR); break; }
        if(n<0) { r->failed=true;break; }
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        started=esp_timer_get_time();
#endif
        int write_error=socket_write_all(r->client,buffer,n);
#if CONFIG_PROXY_TEST_RELAY_PROFILE
        elapsed=esp_timer_get_time()-started;r->download_write_us+=elapsed;if(elapsed>r->download_write_max_us)r->download_write_max_us=elapsed;r->download_writes++;if(!write_error)r->download_bytes+=n;
#endif
        if(write_error) { r->failed=true;break; }
    }
    if (r->failed) { shutdown(r->client,SHUT_RDWR); stream_abort(r); }
    while (xSemaphoreTake(r->upload_done,pdMS_TO_TICKS(1000))!=pdTRUE) {
        if (r->failed || stream_idle_expired(r)) {
            r->failed=true; shutdown(r->client,SHUT_RDWR); stream_abort(r);
            xSemaphoreTake(r->upload_done,portMAX_DELAY);
            break;
        }
    }
release:
#if CONFIG_PROXY_TEST_RELAY_PROFILE
    ESP_LOGI("relay_profile","upload_recv_us=%llu upload_write_us=%llu download_read_us=%llu download_write_us=%llu upload_recv_max_us=%llu upload_write_max_us=%llu download_read_max_us=%llu download_write_max_us=%llu upload_reads=%lu upload_writes=%lu download_reads=%lu download_writes=%lu upload_bytes=%lu download_bytes=%lu",
        (unsigned long long)r->upload_recv_us,(unsigned long long)r->upload_write_us,(unsigned long long)r->download_read_us,(unsigned long long)r->download_write_us,
        (unsigned long long)r->upload_recv_max_us,(unsigned long long)r->upload_write_max_us,(unsigned long long)r->download_read_max_us,(unsigned long long)r->download_write_max_us,
        (unsigned long)r->upload_reads,(unsigned long)r->upload_writes,(unsigned long)r->download_reads,(unsigned long)r->download_writes,(unsigned long)r->upload_bytes,(unsigned long)r->download_bytes);
#endif
    if (r->upload_done) vSemaphoreDelete(r->upload_done);
    stream_close(r);
#if CONFIG_PROXY_RELAY_SELFTEST
    ESP_LOGI("relay_test","proxy_result_after_relay=%u",gateway_test_proxy_result());
#endif
    lwip_redirect_release(r->client_ip,r->peer_port);
done:
#if CONFIG_PROXY_RELAY_SELFTEST || CONFIG_PROXY_WIFI_INJECT_SELFTEST
    record_relay_stack();
#endif
    close(r->client); free(r); xSemaphoreGive(slots); atomic_fetch_sub(&active,1); vTaskDelete(NULL);
}
#if CONFIG_PROXY_RELAY_SELFTEST
static atomic_int test_timeout_failure;
#endif
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
static void shared_relay_done(void *token,bool node_success) {
    struct relay *r=token;
    gateway_record_proxy_result(r->epoch,node_success);
    lwip_redirect_release(r->client_ip,r->peer_port);
    free(r);xSemaphoreGive(slots);atomic_fetch_sub(&active,1);
}
#endif
static int set_client_timeout(int fd,int option,const struct timeval *timeout) {
#if CONFIG_PROXY_RELAY_SELFTEST
    int expected=option;
    if (atomic_compare_exchange_strong(&test_timeout_failure,&expected,0)) {
        errno=ENOBUFS; return -1;
    }
#endif
    return setsockopt(fd,SOL_SOCKET,option,timeout,sizeof(*timeout));
}
static void listen_task(void *arg) {
    int listener=(int)(intptr_t)arg;
    xSemaphoreTake(start_gate,portMAX_DELAY);
    for (;;) {
        struct sockaddr_in peer; socklen_t len=sizeof(peer);
        int client=accept(listener,(struct sockaddr*)&peer,&len);
        if (client<0) { if (errno==EINTR) continue; vTaskDelay(pdMS_TO_TICKS(100)); continue; }
        if (xSemaphoreTake(slots,0)!=pdTRUE) { atomic_fetch_add(&capacity_rejections,1); close(client); continue; }
        const uint32_t caps=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
        bool insufficient=heap_caps_get_free_size(caps)<CONFIG_PROXY_ADMISSION_MIN_INTERNAL;
#if !CONFIG_PROXY_QEMU_OPENETH
        insufficient=insufficient || heap_caps_get_largest_free_block(caps)<CONFIG_PROXY_ADMISSION_MIN_BLOCK;
#endif
        if (insufficient) {
            atomic_fetch_add(&memory_rejections,1); close(client); xSemaphoreGive(slots); continue;
        }
        struct timeval timeout={.tv_sec=1};
        if (set_client_timeout(client,SO_RCVTIMEO,&timeout)) {
            close(client); xSemaphoreGive(slots); continue;
        }
        timeout.tv_sec=30;
        if (set_client_timeout(client,SO_SNDTIMEO,&timeout)) {
            close(client); xSemaphoreGive(slots); continue;
        }
        struct relay *r=calloc(1,sizeof(*r));
        if (!r) { close(client); xSemaphoreGive(slots); continue; }
        r->direct_fd=-1; r->client=client; r->client_ip=ntohl(peer.sin_addr.s_addr); r->peer_port=ntohs(peer.sin_port); atomic_init(&r->failed,false);
#if CONFIG_PROXY_TEST_RAW_RELAY
        r->raw_fd=-1;
#endif
        unsigned current=atomic_fetch_add(&active,1)+1, peak=atomic_load(&peak_active);
        while (peak<current && !atomic_compare_exchange_weak(&peak_active,&peak,current)) {}
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
        if (lwip_redirect_claim_mode(r->client_ip,r->peer_port,&r->destination_ip,&r->destination_port,&r->direct)) {
            close(client);free(r);xSemaphoreGive(slots);atomic_fetch_sub(&active,1);continue;
        }
        r->claimed=true;
        if (!r->direct && strcmp(settings->transport,"tcp")==0) {
            uint32_t ip=r->destination_ip;uint8_t dest[4]={ip>>24,ip>>16,ip>>8,ip};
            r->epoch=gateway_proxy_epoch();
            int result=shared_vmess_submit(client,dest,r->destination_port,settings,r,shared_relay_done);
            if(result) {
                if(result==-2)atomic_fetch_add(&memory_rejections,1);
                shared_vmess_abort_fd(client);lwip_redirect_release(r->client_ip,r->peer_port);free(r);xSemaphoreGive(slots);atomic_fetch_sub(&active,1);
            } else atomic_fetch_add(&forwarded,1);
            continue;
        }
#endif
        if (xTaskCreatePinnedToCore(relay_task,"proxy_relay",8192,r,5,NULL,1)!=pdPASS) {
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
            if(r->claimed)lwip_redirect_release(r->client_ip,r->peer_port);
#endif
            close(client); free(r); xSemaphoreGive(slots); atomic_fetch_sub(&active,1); }
    }
}
esp_err_t transparent_proxy_prepare(const proxy_settings_t *cfg) {
    if (!cfg || slots) return ESP_ERR_INVALID_STATE;
    slots=xSemaphoreCreateCounting(MAX_RELAY_CONNECTIONS,MAX_RELAY_CONNECTIONS); if (!slots) return ESP_ERR_NO_MEM;
    start_gate=xSemaphoreCreateBinary(); if (!start_gate) goto fail;
    int fd=socket(AF_INET,SOCK_STREAM,0); if (fd<0) goto fail;
    int on=1; setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&on,sizeof(on));
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(REDIRECT_PORT),.sin_addr.s_addr=htonl(INADDR_ANY)};
#if !CONFIG_PROXY_QEMU_OPENETH
    addr.sin_addr.s_addr=inet_addr("192.168.4.1");
#endif
    if (bind(fd,(struct sockaddr*)&addr,sizeof(addr)) || listen(fd,MAX_RELAY_CONNECTIONS)) { close(fd); goto fail; }
    settings=cfg;
    listener_fd=fd; return ESP_OK;
fail:
    if (start_gate) { vSemaphoreDelete(start_gate); start_gate=NULL; }
    vSemaphoreDelete(slots); slots=NULL; return ESP_FAIL;
}
esp_err_t transparent_proxy_activate(void) {
    if (listener_fd<0 || listener_task) return ESP_ERR_INVALID_STATE;
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
    if(shared_vmess_worker_start()!=ESP_OK)return ESP_ERR_NO_MEM;
#endif
    return xTaskCreatePinnedToCore(listen_task,"proxy_listen",4096,(void*)(intptr_t)listener_fd,5,&listener_task,1)==pdPASS ? ESP_OK : ESP_ERR_NO_MEM;
}
void transparent_proxy_commit(void) {
    xSemaphoreGive(start_gate);
    ESP_LOGI(TAG,"listener ready on %d",REDIRECT_PORT);
}
void transparent_proxy_abort_prepare(void) {
    if (listener_task) { vTaskDelete(listener_task); listener_task=NULL; }
    if (listener_fd>=0) { close(listener_fd); listener_fd=-1; }
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
    shared_vmess_worker_stop();
#endif
    if (start_gate) { vSemaphoreDelete(start_gate); start_gate=NULL; }
    if (slots) { vSemaphoreDelete(slots); slots=NULL; }
    settings=NULL;
}
esp_err_t transparent_proxy_start(const proxy_settings_t *cfg) {
    esp_err_t e=transparent_proxy_prepare(cfg);
    if (e!=ESP_OK) return e;
    e=transparent_proxy_activate();
    if (e!=ESP_OK) { transparent_proxy_abort_prepare(); return e; }
    transparent_proxy_commit(); return ESP_OK;
}
unsigned transparent_proxy_forwarded(void) { return atomic_load(&forwarded); }
unsigned transparent_proxy_active(void) { return atomic_load(&active); }
unsigned transparent_proxy_peak_active(void) { return atomic_load(&peak_active); }
unsigned transparent_proxy_capacity_rejections(void) { return atomic_load(&capacity_rejections); }
unsigned transparent_proxy_memory_rejections(void) { return atomic_load(&memory_rejections); }

#if CONFIG_PROXY_RELAY_SELFTEST
bool transparent_proxy_test_timeout_failures(void) {
    for (int i=0;i<16;i++) {
        int fd=socket(AF_INET,SOCK_STREAM,0);
        if (fd<0) return false;
        struct timeval timeout={.tv_sec=3};
        struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(REDIRECT_PORT),
                                 .sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
        if (setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))) { close(fd); return false; }
        atomic_store(&test_timeout_failure,(i&1)?SO_SNDTIMEO:SO_RCVTIMEO);
        if (connect(fd,(struct sockaddr *)&addr,sizeof(addr))) { close(fd);return false; }
        char byte; ssize_t n=recv(fd,&byte,1,0); close(fd);
        if (n!=0 || atomic_load(&test_timeout_failure)) return false;
        for (int j=0;j<100 && uxSemaphoreGetCount(slots)!=MAX_RELAY_CONNECTIONS;j++) vTaskDelay(pdMS_TO_TICKS(10));
        if (uxSemaphoreGetCount(slots)!=MAX_RELAY_CONNECTIONS || atomic_load(&active)) return false;
    }
    return true;
}
#endif
