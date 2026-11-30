#include "shared_vmess_worker.h"
#include "frame_pool.h"
#include "vmess_handshake.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#if CONFIG_PROXY_SHARED_BUDGET_ADMISSION_TEST
#include "transparent_proxy.h"
#endif
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
#include "memory_diagnostics.h"
#endif
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
#include "memory_pressure.h"
#endif
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/netdb.h"
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
#include "lwip/tcpip.h"
#include "lwip/priv/tcp_priv.h"
#endif
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CAP CONFIG_PROXY_MAX_RELAY_CONNECTIONS
#define UP_CHUNK CONFIG_PROXY_SHARED_UP_CHUNK
#define POOL_BUDGET CONFIG_PROXY_FRAME_POOL_BUDGET
#define TAG "shared_vmess"
struct incoming { int fd; struct sockaddr_in node; uint8_t uuid[16], dest[4]; uint16_t port; void *token; shared_vmess_done_fn done; };
struct session {
    bool used, connecting, tx_init, rx_init, rx_pool, down_eof, up_shutdown, response_eof, down_shutdown, node_success, backpressure_logged;
    int down, up; void *token; shared_vmess_done_fn done;
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    unsigned up_local_port;
#endif
    int64_t handshake_started,rx_progress;
    vmess_handshake_t hs; vmess_frame_tx_t tx; vmess_frame_rx_t rx;
    uint8_t *tx_buffer;
};
static QueueHandle_t queue; static TaskHandle_t task;
static struct session *sessions;static frame_pool_t *shared_pool;
static uint8_t *down_plain;
static atomic_uint downstream_backpressure,downstream_blocked,pool_allocated,pool_waiters,pool_in_use,pool_used_bytes,pool_allocation_count;
static atomic_uint pressure_level;
static atomic_uint abort_linger_failures;
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
static unsigned diag_socket_port(int fd,bool peer) {
    struct sockaddr_in addr={0};socklen_t len=sizeof(addr);
    int result=peer ? getpeername(fd,(struct sockaddr *)&addr,&len) : getsockname(fd,(struct sockaddr *)&addr,&len);
    return result==0 && addr.sin_family==AF_INET ? ntohs(addr.sin_port) : 0;
}
#endif
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
static atomic_bool pcb_snapshot_pending;
/* Values are published by the owning worker or TCP/IP core only. */
static atomic_uint diag_values[12];
static void pcb_snapshot(void *arg) {
    (void)arg;LWIP_ASSERT_CORE_LOCKED();
    unsigned total=0,tw=0,bound=0,listen=0,all_unsent=0,all_unacked=0,queued_pbufs=0;
    for(const struct tcp_pcb *p=tcp_active_pcbs;p;p=p->next) {
        unsigned unsent=0,unacked=0,unsent_pbufs=0,unacked_pbufs=0;
        for(const struct tcp_seg *s=p->unsent;s;s=s->next) { unsent++;if(s->p)unsent_pbufs+=pbuf_clen(s->p); }
        for(const struct tcp_seg *s=p->unacked;s;s=s->next) { unacked++;if(s->p)unacked_pbufs+=pbuf_clen(s->p); }
        all_unsent+=unsent;all_unacked+=unacked;queued_pbufs+=unsent_pbufs+unacked_pbufs;
        ESP_LOGI(TAG,"pcb local_port=%u remote_port=%u state=%u snd_buf=%u snd_queue=%u rcv_wnd=%u unsent_seg=%u unsent_pbuf=%u unacked_seg=%u unacked_pbuf=%u",(unsigned)p->local_port,(unsigned)p->remote_port,(unsigned)p->state,(unsigned)p->snd_buf,(unsigned)p->snd_queuelen,(unsigned)p->rcv_wnd,unsent,unsent_pbufs,unacked,unacked_pbufs);
        total++;
    }
    for(const struct tcp_pcb *p=tcp_tw_pcbs;p;p=p->next)tw++;
    for(const struct tcp_pcb *p=tcp_bound_pcbs;p;p=p->next)bound++;
    for(const struct tcp_pcb_listen *p=tcp_listen_pcbs.listen_pcbs;p;p=p->next)listen++;
    atomic_store(&diag_values[0],total);atomic_store(&diag_values[1],tw);
    atomic_store(&diag_values[2],bound);atomic_store(&diag_values[3],listen);
    atomic_store(&diag_values[9],all_unsent);atomic_store(&diag_values[10],all_unacked);atomic_store(&diag_values[11],queued_pbufs);
    atomic_fetch_add(&diag_values[4],1);
    ESP_LOGI(TAG,"pcb snapshot active=%u",total);
    atomic_store(&pcb_snapshot_pending,false);
}
#endif
static bool again(void) { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR; }
static int nonblock(int fd) { int f=fcntl(fd,F_GETFL,0);return f<0 || fcntl(fd,F_SETFL,f|O_NONBLOCK)<0 ? -1:0; }
void shared_vmess_abort_fd(int fd) {
    if(fd<0)return;
#if CONFIG_PROXY_SHARED_ABORTIVE_CLOSE_TEST
    struct linger option={.l_onoff=1,.l_linger=0};
    if(setsockopt(fd,SOL_SOCKET,SO_LINGER,&option,sizeof(option))) {
        atomic_fetch_add(&abort_linger_failures,1);
        ESP_LOGE(TAG,"unable to configure abortive close errno=%d",errno);
    }
#endif
    close(fd);
}
static void close_one(struct session *s,frame_pool_t *pool,size_t id,bool abort_downstream) {
    if(!s->used)return;
#if CONFIG_PROXY_HEAP_FORENSICS
    ESP_LOGI(TAG,"heap_close session=%u down_fd=%d up_fd=%d down_port=%u up_port=%u abort=%d",(unsigned)id,s->down,s->up,diag_socket_port(s->down,false),diag_socket_port(s->up,false),abort_downstream);
    memory_diagnostics_checkpoint("before_session_close",true);
#endif
    vmess_frame_rx_clear(&s->rx);
    if(s->rx_pool) { if(frame_pool_cancel(pool,id,0))ESP_LOGE(TAG,"pool ownership error"); }
    vmess_frame_tx_clear(&s->tx);free(s->tx_buffer);vmess_handshake_clear(&s->hs);
    if(s->down>=0) { if(abort_downstream)shared_vmess_abort_fd(s->down);else close(s->down); }
    if(s->up>=0)close(s->up);
#if CONFIG_PROXY_HEAP_FORENSICS
    memory_diagnostics_checkpoint("after_socket_close",true);
#endif
    shared_vmess_done_fn done=s->done;void *token=s->token;bool success=s->node_success;
    memset(s,0,sizeof(*s));if(done)done(token,success);
}
static int uuid_parse(const char *p,uint8_t out[16]) {
    if(!p || strlen(p)!=36)return -1;
    unsigned j=0;int half=-1;
    for(int i=0;i<36;i++) { if(i==8||i==13||i==18||i==23) { if(p[i]!='-')return -1;continue; }
        int c=(unsigned char)p[i],v=c>='0'&&c<='9'?c-'0':c>='a'&&c<='f'?c-'a'+10:c>='A'&&c<='F'?c-'A'+10:-1;
        if(v<0)return -1;
        if(half<0)half=v;else { out[j++]=(uint8_t)((half<<4)|v);half=-1; }
    }return j==16?0:-1;
}
static void start_one(struct incoming *a,struct session *ss,frame_pool_t *pool) {
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
    if(a->fd==-1) {
        size_t used=frame_pool_used_bytes(pool),before=frame_pool_capacity_bytes(pool);
        size_t freed=frame_pool_trim(pool);
        atomic_store(&diag_values[5],(unsigned)freed);
        atomic_store(&diag_values[6],(unsigned)used);
        atomic_store(&diag_values[7],(unsigned)frame_pool_allocations(pool));
        atomic_store(&pool_allocated,(unsigned)frame_pool_capacity_bytes(pool));
        atomic_store(&pool_used_bytes,(unsigned)frame_pool_used_bytes(pool));
        atomic_store(&pool_allocation_count,(unsigned)frame_pool_allocations(pool));
        ESP_LOGI(TAG,"diagnostic trim before=%u used=%u freed=%u",(unsigned)before,(unsigned)used,(unsigned)freed);
        atomic_fetch_add(&diag_values[8],1);return;
    }
#endif
    size_t i=0;while(i<CAP && ss[i].used)i++;
    if(i==CAP) { shared_vmess_abort_fd(a->fd);a->done(a->token,false);return; }
    struct session *s=&ss[i];memset(s,0,sizeof(*s));s->used=true;s->down=a->fd;s->up=-1;s->token=a->token;s->done=a->done;
    s->handshake_started=esp_timer_get_time();
    time_t now=time(NULL);
    if(now<1609459200 || s->down>=FD_SETSIZE || nonblock(s->down) ||
       vmess_handshake_init(&s->hs,a->uuid,a->dest,a->port,(uint64_t)now))goto fail;
    s->up=socket(AF_INET,SOCK_STREAM,0);if(s->up<0 || s->up>=FD_SETSIZE || nonblock(s->up))goto fail;
    int r=connect(s->up,(struct sockaddr *)&a->node,sizeof(a->node));
    if(r<0 && errno!=EINPROGRESS)goto fail;
    s->connecting=r<0;
    ESP_LOGI(TAG,"accepted transparent VMess TCP session");
    return;
fail:close_one(s,pool,i,true);
}
static uint8_t *payload_alloc(size_t n) {
    uint8_t *p=NULL;
#if CONFIG_SPIRAM
    p=heap_caps_malloc(n,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
#endif
    if(!p)p=malloc(n);
    return p;
}
static int prepare_send(struct session *s,const uint8_t *data,size_t n,bool end) {
    s->tx_buffer=payload_alloc(n+18);if(!s->tx_buffer)return -1;
    if(vmess_frame_tx_prepare(&s->tx,s->tx_buffer,n+18,data,n,end)) { free(s->tx_buffer);s->tx_buffer=NULL;return -1; }
    return 0;
}
static int pool_acquire(struct session *s,frame_pool_t *pool,size_t i) {
    if(!s->rx_init || s->rx.state!=VM_RX_NEED_BUFFER)return 0;
    uint8_t *buffer=NULL;size_t cap=0;
    frame_pool_result_t r=frame_pool_request(pool,i,0,vmess_frame_rx_required(&s->rx),&buffer,&cap);
    if(r==FRAME_POOL_ERROR)return -1;
    s->rx_pool=true;
    if(r==FRAME_POOL_GRANTED) {
        if(vmess_frame_rx_buffer(&s->rx,buffer,cap))return -1;
        s->rx_progress=esp_timer_get_time();
    }
    return 0;
}
static int receive_up(struct session *s) {
    uint8_t buf[1024];size_t want;
    if(s->hs.state==VM_HS_RESPONSE)want=s->hs.response_need-s->hs.response_have;
    else if(s->rx_init && s->rx.state==VM_RX_NEED_INPUT)
        want=s->rx.header_used<2 ? 2-s->rx.header_used : s->rx.wire_len+2-s->rx.frame_used;
    else return -1;
    if(!want)return -1;
    if(want>sizeof(buf))want=sizeof(buf);
    ssize_t n=recv(s->up,buf,want,0);
    if(n<0) { if(again())return 0;ESP_LOGW(TAG,"upstream recv errno=%d",errno);return -1; }
    if(!n) {
#if CONFIG_PROXY_SHARED_BOUNDARY_EOF_COMPAT
        if(s->hs.state==VM_HS_READY && s->rx_init && s->rx.state==VM_RX_NEED_INPUT &&
           s->rx.header_used==0 && s->rx.frame_used==0 && !s->rx.buffer) {
            ESP_LOGW(TAG,"accepting unauthenticated boundary EOF in compatibility mode");
            s->response_eof=true;return 0;
        }
#endif
        ESP_LOGW(TAG,"unexpected upstream transport EOF");return -1;
    }
    if(s->rx_pool && n>0)s->rx_progress=esp_timer_get_time();
    size_t used=0;
    if(s->hs.state==VM_HS_RESPONSE) {
        vm_hs_state_t st=vmess_handshake_feed(&s->hs,buf,(size_t)n,&used);
        if(st==VM_HS_ERROR || used!=(size_t)n) { ESP_LOGW(TAG,"VMess response header rejected");return -1; }
        if(st==VM_HS_READY) { if(vmess_handshake_init_rx(&s->hs,&s->rx))return -1;s->rx_init=true;s->node_success=true; }
    } else {
        vm_rx_result_t st=vmess_frame_rx_feed(&s->rx,buf,(size_t)n,&used);
        if(st==VM_RX_ERROR || used!=(size_t)n) { ESP_LOGW(TAG,"VMess response frame rejected");return -1; }
        if(st==VM_RX_EOF)s->response_eof=true;
    }
    return 0;
}
static int write_up(struct session *s) {
    if(s->connecting) { int e=0;socklen_t n=sizeof(e);if(getsockopt(s->up,SOL_SOCKET,SO_ERROR,&e,&n)||e)return -1;s->connecting=false; }
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    if(!s->up_local_port)s->up_local_port=diag_socket_port(s->up,false);
#endif
    size_t n=0;const uint8_t *p;
    if(s->hs.state==VM_HS_SEND) {
        p=vmess_handshake_pending(&s->hs,&n);
        if(!p || !n)return -1;
        ssize_t sent=send(s->up,p,n,0);if(sent<0)return again()?0:-1;if(!sent)return -1;
        if(vmess_handshake_sent(&s->hs,(size_t)sent))return -1;
        if(s->hs.state!=VM_HS_SEND) { if(vmess_handshake_init_tx(&s->hs,&s->tx))return -1;s->tx_init=true; }
        return 0;
    }
    p=vmess_frame_tx_pending(&s->tx,&n);if(!p)return 0;
    ssize_t sent=send(s->up,p,n,0);if(sent<0)return again()?0:-1;if(!sent)return -1;
    if(vmess_frame_tx_consume(&s->tx,(size_t)sent))return -1;
    if(!vmess_frame_tx_pending(&s->tx,&n)) {
        if(vmess_frame_tx_release(&s->tx)!=s->tx_buffer)return -1;
        free(s->tx_buffer);s->tx_buffer=NULL;
        if(s->down_eof) { if(shutdown(s->up,SHUT_WR)<0 && errno!=ENOTCONN)return -1;s->up_shutdown=true; }
    }return 0;
}
static int write_down(struct session *s,frame_pool_t *pool,size_t id) {
    size_t n=s->rx.plain_len-s->rx.plain_pos;
    if(!n)return -1;
    if(n>UP_CHUNK)n=UP_CHUNK;
    ssize_t w=send(s->down,s->rx.buffer+2+s->rx.plain_pos,n,0);
    if(w<0) {
        if(!again())return -1;
        if(errno!=EINTR) {
            atomic_fetch_add(&downstream_backpressure,1);
            if(!s->backpressure_logged) { ESP_LOGI(TAG,"downstream backpressure");s->backpressure_logged=true; }
        }
        return 0;
    }
    if(!w)return -1;
    s->rx.plain_pos+=(size_t)w;
    s->rx_progress=esp_timer_get_time();
    if(s->rx.plain_pos==s->rx.plain_len) {
        uint8_t *p=vmess_frame_rx_release(&s->rx);
        if(!p || frame_pool_release(pool,id,0,p))return -1;
        s->rx_pool=false;
    }return 0;
}
static int read_down(struct session *s) {
    ssize_t n=recv(s->down,down_plain,UP_CHUNK,0);
    if(n<0)return again()?0:-1;
    if(!n) { s->down_eof=true;return prepare_send(s,NULL,0,true); }
    return prepare_send(s,down_plain,(size_t)n,false);
}
static void worker(void *arg) {
    (void)arg;struct session *ss=sessions;frame_pool_t *pool=shared_pool;
    size_t cursor=0;
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
    int64_t next_largest_check=0;size_t largest_snapshot=SIZE_MAX;
    memory_pressure_t pressure=MEM_NORMAL;
#endif
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    int64_t last_diagnostic=0;
#endif
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
    int64_t last_pcb_diagnostic=0;
#endif
    for(;;) {
        /* Publish cleanup before potentially blocking forever on an empty queue. */
        atomic_store(&pool_allocated,(unsigned)frame_pool_capacity_bytes(pool));
        atomic_store(&pool_used_bytes,(unsigned)frame_pool_used_bytes(pool));
        atomic_store(&pool_allocation_count,(unsigned)frame_pool_allocations(pool));
        atomic_store(&pool_waiters,(unsigned)frame_pool_waiting(pool));
        atomic_store(&pool_in_use,(unsigned)frame_pool_in_use(pool));
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
        {
            const uint32_t caps=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
            size_t available=heap_caps_get_free_size(caps);
#if !CONFIG_PROXY_QEMU_OPENETH
            if(esp_timer_get_time()>=next_largest_check || available<65536) {
                largest_snapshot=heap_caps_get_largest_free_block(caps);
                next_largest_check=esp_timer_get_time()+250000;
            }
#endif
            memory_pressure_t previous=pressure;
            pressure=memory_pressure_step(pressure,available,largest_snapshot);
            atomic_store(&pressure_level,(unsigned)pressure);
            if(pressure>=MEM_PRESSURE)frame_pool_trim(pool);
            if(previous!=pressure)ESP_LOGI(TAG,"memory pressure=%u free=%u largest=%u",(unsigned)pressure,(unsigned)available,(unsigned)largest_snapshot);
        }
#endif
        struct incoming a;bool any=false;for(size_t i=0;i<CAP;i++)if(ss[i].used) { any=true;break; }
        if(!any && xQueueReceive(queue,&a,portMAX_DELAY)==pdTRUE)start_one(&a,ss,pool);
        while(xQueueReceive(queue,&a,0)==pdTRUE)start_one(&a,ss,pool);
        fd_set rd,wr;FD_ZERO(&rd);FD_ZERO(&wr);int max=-1;
        for(size_t i=0;i<CAP;i++)if(ss[i].used) {
            struct session *s=&ss[i];
            if((s->connecting || s->hs.state==VM_HS_SEND) && esp_timer_get_time()-s->handshake_started>30000000LL) {
                close_one(s,pool,i,true);continue;
            }
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
            if(s->rx_pool && pressure>=MEM_SEVERE &&
               frame_pool_owner_blocks_waiters(pool,i,0) &&
               esp_timer_get_time()-s->rx_progress>=(int64_t)CONFIG_PROXY_SHARED_PRESSURE_SECONDS*1000000) {
                ESP_LOGW(TAG,"reclaim stalled frame under pressure");close_one(s,pool,i,true);continue;
            }
#endif
            if(
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
               (pressure<MEM_PRESSURE || s->rx_pool) &&
#endif
               pool_acquire(s,pool,i)) { close_one(s,pool,i,true);continue; }
            if(s->response_eof && s->rx_pool) {
                uint8_t *p=vmess_frame_rx_release(&s->rx);
                if(!p || frame_pool_release(pool,i,0,p)) { close_one(s,pool,i,true);continue; }
                s->rx_pool=false;
            }
            if(s->response_eof && !s->down_shutdown) { shutdown(s->down,SHUT_WR);s->down_shutdown=true; }
            if(s->response_eof && s->up_shutdown) { close_one(s,pool,i,false);continue; }
            if(s->connecting || s->hs.state==VM_HS_SEND || s->tx_buffer)FD_SET(s->up,&wr);
            if(!s->response_eof && !s->connecting && (s->hs.state==VM_HS_RESPONSE || (s->rx_init && s->rx.state==VM_RX_NEED_INPUT)))FD_SET(s->up,&rd);
            if(s->tx_init && !s->down_eof && !s->tx_buffer
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
               && pressure<MEM_PRESSURE
#endif
               )FD_SET(s->down,&rd);
            if(s->rx_init && s->rx.state==VM_RX_READY)FD_SET(s->down,&wr);
            if(s->down>max)max=s->down;
            if(s->up>max)max=s->up;
        }
        atomic_store(&pool_allocated,(unsigned)frame_pool_capacity_bytes(pool));
        atomic_store(&pool_waiters,(unsigned)frame_pool_waiting(pool));
        atomic_store(&pool_in_use,(unsigned)frame_pool_in_use(pool));
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
        if(frame_pool_waiting(pool) && esp_timer_get_time()-last_diagnostic>5000000) {
            last_diagnostic=esp_timer_get_time();
            uint32_t caps=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
            ESP_LOGI(TAG,"diagnostic waiters=%u pool=%u free=%u minimum=%u largest=%u alloc_fails=%u last_size=%u last_caps=%u",(unsigned)frame_pool_waiting(pool),(unsigned)frame_pool_capacity_bytes(pool),(unsigned)heap_caps_get_free_size(caps),(unsigned)heap_caps_get_minimum_free_size(caps),(unsigned)heap_caps_get_largest_free_block(caps),memory_diagnostics_failed_attempts(),memory_diagnostics_last_failed_size(),memory_diagnostics_last_failed_caps());
            for(size_t i=0;i<CAP;i++)if(ss[i].used)
                ESP_LOGI(TAG,"session=%u up_local=%u down_peer=%u hs=%d rx=%d frame=%u/%u plain=%u/%u pool=%d progress_age_ms=%llu down_eof=%d up_shutdown=%d response_eof=%d",(unsigned)i,ss[i].up_local_port,diag_socket_port(ss[i].down,true),(int)ss[i].hs.state,(int)ss[i].rx.state,(unsigned)ss[i].rx.frame_used,(unsigned)(ss[i].rx.wire_len+2),(unsigned)ss[i].rx.plain_pos,(unsigned)ss[i].rx.plain_len,ss[i].rx_pool,(unsigned long long)(ss[i].rx_progress ? (esp_timer_get_time()-ss[i].rx_progress)/1000 : 0),ss[i].down_eof,ss[i].up_shutdown,ss[i].response_eof);
        }
#endif
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
        if(max>=0 && esp_timer_get_time()-last_pcb_diagnostic>=1000000) {
            bool expected=false;
            if(atomic_compare_exchange_strong(&pcb_snapshot_pending,&expected,true)) {
                if(tcpip_try_callback(pcb_snapshot,NULL)!=ERR_OK)atomic_store(&pcb_snapshot_pending,false);
                else last_pcb_diagnostic=esp_timer_get_time();
            }
        }
#endif
        if(max<0)continue;
        struct timeval timeout={.tv_usec=100000};int n=select(max+1,&rd,&wr,NULL,&timeout);
        if(n<0) { if(errno==EINTR)continue;ESP_LOGE(TAG,"select failed: %d",errno);for(size_t i=0;i<CAP;i++)close_one(&ss[i],pool,i,true);continue; }
        for(size_t off=0;off<CAP;off++) {
            size_t i=(cursor+off)%CAP;struct session *s=&ss[i];if(!s->used)continue;
            if(s->rx_init && s->rx.state==VM_RX_READY && !FD_ISSET(s->down,&wr)) {
                atomic_fetch_add(&downstream_blocked,1);
                if(!s->backpressure_logged) { ESP_LOGI(TAG,"downstream not writable");s->backpressure_logged=true; }
            }
            int failure=0;
            if(FD_ISSET(s->up,&wr) && write_up(s))failure=1;
            else if(FD_ISSET(s->up,&rd) && receive_up(s))failure=2;
            else if(FD_ISSET(s->down,&wr) && write_down(s,pool,i))failure=3;
            else if(FD_ISSET(s->down,&rd) && read_down(s))failure=4;
            if(failure) {
                ESP_LOGW(TAG,"session=%u failure_phase=%d errno=%d hs=%d rx=%d frame=%u/%u",(unsigned)i,failure,errno,(int)s->hs.state,(int)s->rx.state,(unsigned)s->rx.frame_used,(unsigned)(s->rx.wire_len+2));
                close_one(s,pool,i,true);
            }
        }cursor=(cursor+1)%CAP;
    }
}
esp_err_t shared_vmess_worker_start(void) {
    if(queue)return ESP_ERR_INVALID_STATE;
    queue=xQueueCreate(CAP,sizeof(struct incoming));if(!queue)return ESP_ERR_NO_MEM;
    sessions=calloc(CAP,sizeof(*sessions));
    shared_pool=frame_pool_create_elastic(CAP,CONFIG_PROXY_FRAME_POOL_SMALL,CONFIG_PROXY_FRAME_POOL_MEDIUM,CONFIG_PROXY_FRAME_POOL_LARGE,1,POOL_BUDGET,32768);
    down_plain=payload_alloc(UP_CHUNK);
    if(!sessions || !shared_pool || !down_plain || xTaskCreatePinnedToCore(worker,"shared_vmess",8192,NULL,5,&task,1)!=pdPASS) {
        free(sessions);sessions=NULL;frame_pool_destroy(shared_pool);shared_pool=NULL;free(down_plain);down_plain=NULL;vQueueDelete(queue);queue=NULL;return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}
/* Called during abort, before the listener is committed and accepts work. */
void shared_vmess_worker_stop(void) {
    if(task) { vTaskDelete(task);task=NULL; }
    free(sessions);sessions=NULL;frame_pool_destroy(shared_pool);shared_pool=NULL;free(down_plain);down_plain=NULL;
    if(queue) { vQueueDelete(queue);queue=NULL; }
}
int shared_vmess_submit(int fd,const uint8_t dest[4],uint16_t port,const proxy_settings_t *cfg,void *token,shared_vmess_done_fn done) {
    if(!queue || !task || !cfg || !done)return -1;
#if CONFIG_PROXY_SHARED_BUDGET_ADMISSION_TEST
    size_t required=(size_t)CONFIG_PROXY_SHARED_BUDGET_RESERVE+
        (size_t)transparent_proxy_active()*CONFIG_PROXY_SHARED_BUDGET_PER_RELAY;
    if(heap_caps_get_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT)<required)return -2;
#endif
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
    /* Check the current snapshot as well as the worker's hysteretic state. */
    const uint32_t caps=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
    size_t available=heap_caps_get_free_size(caps);
#if CONFIG_PROXY_QEMU_OPENETH
    size_t largest=SIZE_MAX;
#else
    size_t largest=heap_caps_get_largest_free_block(caps);
#endif
    memory_pressure_t state=memory_pressure_step((memory_pressure_t)atomic_load(&pressure_level),available,largest);
    if(state>=MEM_PRESSURE)return -2;
#endif
    struct incoming a={.fd=fd,.port=port,.token=token,.done=done};memcpy(a.dest,dest,4);
    if(uuid_parse(cfg->uuid,a.uuid))return -1;
    struct addrinfo hints={.ai_family=AF_INET,.ai_socktype=SOCK_STREAM},*result=NULL;
    if(getaddrinfo(cfg->address,NULL,&hints,&result) || !result)return -1;
    memcpy(&a.node,result->ai_addr,sizeof(a.node));freeaddrinfo(result);a.node.sin_port=htons(cfg->port);
    return xQueueSend(queue,&a,0)==pdTRUE ? 0:-1;
}
unsigned shared_vmess_downstream_backpressure(void) { return atomic_load(&downstream_backpressure); }
unsigned shared_vmess_downstream_blocked(void) { return atomic_load(&downstream_blocked); }
unsigned shared_vmess_pool_allocated(void) { return atomic_load(&pool_allocated); }
unsigned shared_vmess_pool_waiters(void) { return atomic_load(&pool_waiters); }
unsigned shared_vmess_pool_in_use(void) { return atomic_load(&pool_in_use); }
unsigned shared_vmess_pool_used_bytes(void) { return atomic_load(&pool_used_bytes); }
unsigned shared_vmess_pool_allocation_count(void) { return atomic_load(&pool_allocation_count); }
unsigned shared_vmess_memory_pressure(void) { return atomic_load(&pressure_level); }
unsigned shared_vmess_abort_linger_failures(void) { return atomic_load(&abort_linger_failures); }
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
int shared_vmess_diagnostic_request(bool trim) {
    if(!queue || !task)return -1;
    bool expected=false;
    if(!atomic_compare_exchange_strong(&pcb_snapshot_pending,&expected,true))return -1;
    if(tcpip_try_callback(pcb_snapshot,NULL)!=ERR_OK) { atomic_store(&pcb_snapshot_pending,false);return -1; }
    if(trim) { struct incoming a={.fd=-1};return xQueueSend(queue,&a,0)==pdTRUE ? 0:-1; }
    return 0;
}
unsigned shared_vmess_diagnostic_value(unsigned index) { return index<12?atomic_load(&diag_values[index]):0; }
#endif
