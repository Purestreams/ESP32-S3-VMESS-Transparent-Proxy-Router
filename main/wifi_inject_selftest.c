#include "sdkconfig.h"
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "esp_log.h"
#include "esp_system.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "esp_debug_helpers.h"
#include "esp_cpu_utils.h"
#include "esp_rom_sys.h"
#include "lwip/ip4.h"
#include "lwip/memp.h"
#include "lwip/tcp.h"
#include "lwip/tcpip.h"
#if CONFIG_PROXY_TCP_PCB_FREE_TRACE
void __real_memp_free(memp_t type, void *mem);
void *__real_memp_malloc(memp_t type);
/* Fixed tables only. A free is a duplicate only when this address was already
 * freed and has not been returned by malloc since. The real free still runs. */
#define PCB_LIVE 128
#define PCB_RING 512
struct pcb_life {
    void *addr;
    uint32_t generation;
    uint32_t alloc_pc;
    uint32_t free_pc;
    uint32_t sequence;
    TaskHandle_t alloc_task;
    TaskHandle_t free_task;
    void *netconn;
    uint16_t local_port;
    uint16_t remote_port;
    uint32_t rcv_wnd;
    uint16_t tcp_flags;
    uint8_t state;
    uint8_t reused;
};
static struct pcb_life pcb_live[PCB_LIVE];
static struct pcb_life pcb_ring[PCB_RING];
static unsigned pcb_ring_next;
static uint32_t pcb_generation, pcb_sequence;
static uint32_t pcb_live_full, pcb_ring_overwrites, pcb_untracked_free, pcb_duplicate, pcb_missed_free;
static uint32_t normalize_pc(uint32_t caller) {
    if (caller & 0x80000000) caller=(caller & 0x3fffffff) | 0x40000000;
    return caller;
}
static int live_find(void *addr) {
    for (int i=0;i<PCB_LIVE;i++) if (pcb_live[i].addr==addr) return i;
    return -1;
}
static void mark_reused(void *addr) {
    for (unsigned i=0;i<PCB_RING;i++) if (pcb_ring[i].addr==addr) pcb_ring[i].reused=1;
}
static int newest_unreused(void *addr, struct pcb_life *out) {
    int found=-1; uint32_t best=0;
    for (unsigned i=0;i<PCB_RING;i++) if (pcb_ring[i].addr==addr && !pcb_ring[i].reused && pcb_ring[i].sequence>=best) {
        best=pcb_ring[i].sequence; found=(int)i;
    }
    if (found<0) return 0;
    *out=pcb_ring[found];
    return 1;
}
static void capture_pcs(uint32_t out[8]) {
    esp_backtrace_frame_t frame;
    esp_backtrace_get_start(&frame.pc,&frame.sp,&frame.next_pc);
    for (int i=0;i<8;i++) {
        out[i]=esp_cpu_process_stack_pc(frame.pc);
        if (!esp_backtrace_get_next_frame(&frame)) { while (++i<8) out[i]=0; return; }
    }
}
static void push_ring(const struct pcb_life *life) {
    if (pcb_ring[pcb_ring_next].addr) pcb_ring_overwrites++;
    pcb_ring[pcb_ring_next]=*life;
    pcb_ring[pcb_ring_next].reused=0;
    pcb_ring_next=(pcb_ring_next+1)%PCB_RING;
}
void *__wrap_memp_malloc(memp_t type) {
    void *mem=__real_memp_malloc(type);
    if (type==MEMP_TCP_PCB && mem) {
        mark_reused(mem);
        int slot=live_find(mem);
        if (slot>=0) pcb_missed_free++;
        else {
            slot=-1;
            for (int i=0;i<PCB_LIVE;i++) if (!pcb_live[i].addr) { slot=i; break; }
        }
        if (slot<0) pcb_live_full++;
        else {
            memset(&pcb_live[slot],0,sizeof(pcb_live[slot]));
            pcb_live[slot].addr=mem;
            pcb_live[slot].generation=++pcb_generation;
            pcb_live[slot].alloc_pc=normalize_pc((uint32_t)__builtin_return_address(0));
            pcb_live[slot].sequence=++pcb_sequence;
            pcb_live[slot].alloc_task=xTaskGetCurrentTaskHandle();
        }
    }
    return mem;
}
void __wrap_memp_free(memp_t type, void *mem) {
    if (type==MEMP_TCP_PCB && mem) {
        uint32_t caller=normalize_pc((uint32_t)__builtin_return_address(0));
        int slot=live_find(mem);
        if (slot>=0) {
            const struct tcp_pcb *pcb=mem;
            pcb_live[slot].free_pc=caller;
            pcb_live[slot].free_task=xTaskGetCurrentTaskHandle();
            pcb_live[slot].netconn=pcb->callback_arg;
            pcb_live[slot].local_port=pcb->local_port;
            pcb_live[slot].remote_port=pcb->remote_port;
            pcb_live[slot].rcv_wnd=pcb->rcv_wnd;
            pcb_live[slot].tcp_flags=pcb->flags;
            pcb_live[slot].state=(uint8_t)pcb->state;
            pcb_live[slot].sequence=++pcb_sequence;
            push_ring(&pcb_live[slot]);
            pcb_live[slot].addr=NULL;
        } else {
            struct pcb_life prev;
            if (newest_unreused(mem,&prev)) {
                uint32_t now[8]; capture_pcs(now);
                pcb_duplicate++;
                esp_rom_printf("pcb duplicate %p gen %u alloc %08x free %08x now %08x state %u ports %u %u wnd %u flags %04x netconn %p seq %u\n",
                    mem,prev.generation,prev.alloc_pc,prev.free_pc,caller,(unsigned)prev.state,
                    (unsigned)prev.local_port,(unsigned)prev.remote_port,(unsigned)prev.rcv_wnd,
                    (unsigned)prev.tcp_flags,prev.netconn,prev.sequence);
                esp_rom_printf("tasks alloc %s free %s now %s counts dup %u untracked %u live_full %u ring_over %u missed %u\nnow",
                    prev.alloc_task?pcTaskGetName(prev.alloc_task):"-",
                    prev.free_task?pcTaskGetName(prev.free_task):"-",
                    pcTaskGetName(NULL),pcb_duplicate,pcb_untracked_free,pcb_live_full,pcb_ring_overwrites,pcb_missed_free);
                for (int n=0;n<8;n++) esp_rom_printf(" %08x", now[n]);
                esp_rom_printf("\n");
            } else pcb_untracked_free++;
        }
    }
    __real_memp_free(type, mem);
}
#endif
#include "wifi_manager.h"
#include "transparent_proxy.h"
#include "dns_proxy.h"
#define MAX_PACKET 1600
static struct netif *ap;
static netif_output_fn previous_output;
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
static netif_output_fn previous_sta_output;
static struct netif *sta_netif;
#endif
static QueueHandle_t output_queue;
static SemaphoreHandle_t installed;
static SemaphoreHandle_t writer_done;
static atomic_bool bridge_running, started;
static int bridge_fd=-1;
struct packet { uint16_t len; uint8_t data[MAX_PACKET]; };
static int write_all(int fd,const void *buffer,size_t len) {
    const uint8_t *p=buffer; while (len) { ssize_t n=send(fd,p,len,0); if (n<0 && errno==EINTR) continue; if (n<=0) return -1; p+=n;len-=n; } return 0;
}
static int read_all(int fd,void *buffer,size_t len) {
    uint8_t *p=buffer; while (len) { ssize_t n=recv(fd,p,len,0); if (n<0 && errno==EINTR) continue; if (n<=0) return -1; p+=n;len-=n; } return 0;
}
static err_t capture(struct netif *n,struct pbuf *p,const ip4_addr_t *dst) {
    uint8_t ip[20];
    if (p->tot_len<20 || pbuf_copy_partial(p,ip,20,0)!=20 || memcmp(ip+16,"\xc0\xa8\x04",3) || (ip[19]!=3 && ip[19]!=4)) return previous_output(n,p,dst);
    if (!bridge_running) return ERR_RTE;
    if (p->tot_len>MAX_PACKET) return ERR_BUF;
    struct packet *item=malloc(sizeof(*item)); if (!item) return ERR_MEM;
    item->len=p->tot_len;pbuf_copy_partial(p,item->data,item->len,0);
    if (xQueueSend(output_queue,&item,0)!=pdTRUE) { free(item);return ERR_MEM; }
    return ERR_OK;
}
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
static err_t capture_sta(struct netif *n,struct pbuf *p,const ip4_addr_t *dst) {
    uint8_t h[20],udp[12];
    if (p->tot_len>=32 && pbuf_copy_partial(p,h,20,0)==20 && (h[0]>>4)==4 && h[9]==17) {
        size_t ihl=(h[0]&15u)*4u;
        if (ihl>=20 && ihl<=60 && pbuf_copy_partial(p,udp,sizeof(udp),ihl)==sizeof(udp)) {
            if (udp[2]==0 && udp[3]==53)
                ESP_LOGI("dns_trace","STA sent query id=%u",((unsigned)udp[8]<<8)|udp[9]);
#if CONFIG_PROXY_TEST_SNTP_FAILOVER
            if (udp[2]==(19123>>8) && udp[3]==(19123&255))
                ESP_LOGI("dns_trace","SNTP destination=%u.%u.%u.%u",h[16],h[17],h[18],h[19]);
#endif
        }
    }
    return previous_sta_output(n,p,dst);
}
#endif
static void install(void *arg) {
    (void)arg;if (ap && ap->output) { previous_output=ap->output;ap->output=capture; }
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
    if (sta_netif && sta_netif->output) { previous_sta_output=sta_netif->output;sta_netif->output=capture_sta; }
#endif
    xSemaphoreGive(installed);
}
esp_err_t wifi_inject_prepare(esp_netif_t *netif) {
    ap=esp_netif_get_netif_impl(netif);
#if CONFIG_PROXY_DNS_TRACE_SELFTEST
    sta_netif=esp_netif_get_netif_impl(wifi_manager_sta());
#endif
    output_queue=xQueueCreate(32,sizeof(struct packet*));installed=xSemaphoreCreateBinary();
    if (!ap || !output_queue || !installed) return ESP_FAIL;
    if (tcpip_callback(install,NULL)!=ERR_OK || xSemaphoreTake(installed,pdMS_TO_TICKS(5000))!=pdTRUE || !previous_output) return ESP_FAIL;
    vSemaphoreDelete(installed);installed=NULL;return ESP_OK;
}
static void inject(void *arg) { ip4_input(arg,ap); }
static void writer(void *arg) {
    (void)arg;while (bridge_running) { struct packet *p;if (xQueueReceive(output_queue,&p,pdMS_TO_TICKS(100))!=pdTRUE) continue;
        uint8_t size[2]={p->len>>8,p->len};int failed=write_all(bridge_fd,size,2)||write_all(bridge_fd,p->data,p->len);free(p);
        if (failed) { bridge_running=false;shutdown(bridge_fd,SHUT_RDWR);break; } }
    xSemaphoreGive(writer_done);
    vTaskDelete(NULL);
}
static void run(void *arg) {
    (void)arg;bool writer_created=false, success=false;
    while (!wifi_manager_connected()) vTaskDelay(pdMS_TO_TICKS(250));
    struct sockaddr_in host={.sin_family=AF_INET,.sin_port=htons(19004)};inet_pton(AF_INET,"10.0.2.1",&host.sin_addr);
    for (int i=0;i<120;i++) { bridge_fd=socket(AF_INET,SOCK_STREAM,0);if (bridge_fd>=0 && !connect(bridge_fd,(void*)&host,sizeof(host))) break;if (bridge_fd>=0) close(bridge_fd);bridge_fd=-1;vTaskDelay(pdMS_TO_TICKS(250)); }
    uint8_t clock[8];if (bridge_fd<0 || read_all(bridge_fd,clock,sizeof(clock))) goto fail;
#if CONFIG_PROXY_TEST_LOCAL_SNTP || CONFIG_PROXY_TEST_PUBLIC_SNTP
    /* In this profile, exercise the SNTP callback rather than setting time
     * from the test bridge. The eight bridge bytes are deliberately ignored. */
    if (!wifi_manager_time_synced()) goto fail;
    ESP_LOGI("wifi_inject_test","using synchronized SNTP clock");
#else
    uint64_t now=0;for (int i=0;i<8;i++) now=(now<<8)|clock[i];
    struct timeval tv={.tv_sec=now};if (settimeofday(&tv,NULL)) goto fail;
#endif
    writer_done=xSemaphoreCreateBinary();if (!writer_done) goto fail;
    bridge_running=true;
    if (xTaskCreatePinnedToCore(writer,"wifi_test_out",4096,NULL,5,NULL,1)!=pdPASS) goto fail;
    writer_created=true;
    ESP_LOGI("wifi_inject_test","READY");
    for (;;) { uint8_t h[2],bytes[MAX_PACKET];if (read_all(bridge_fd,h,2)) break;uint16_t n=((uint16_t)h[0]<<8)|h[1];
        if (n<20 || n>MAX_PACKET || read_all(bridge_fd,bytes,n)) goto fail;
        /* Model the headroom left after the real Wi-Fi receive path removes
         * its link header; directly forwarded traffic may need it again. */
        struct pbuf *p=pbuf_alloc(PBUF_LINK,n,PBUF_RAM);if (!p) goto fail;
        if (pbuf_take(p,bytes,n)!=ERR_OK || tcpip_callback(inject,p)!=ERR_OK) { pbuf_free(p);goto fail; }
    }
    success=true;
fail:
    bridge_running=false;
    if (bridge_fd>=0) shutdown(bridge_fd,SHUT_RDWR);
    if (writer_created) xSemaphoreTake(writer_done,portMAX_DELAY);
    if (bridge_fd>=0) { close(bridge_fd);bridge_fd=-1; }
    if (writer_done) { vSemaphoreDelete(writer_done);writer_done=NULL; }
    struct packet *p;while (xQueueReceive(output_queue,&p,0)==pdTRUE) free(p);
    TaskHandle_t tcpip=xTaskGetHandle(TCPIP_THREAD_NAME);
    unsigned lwip_stack=tcpip ? uxTaskGetStackHighWaterMark(tcpip)*sizeof(StackType_t) : 0;
    if (success) ESP_LOGI("wifi_inject_test","DONE heap_free=%lu heap_min=%lu internal_min=%lu psram_min=%lu upload_stack_min=%u upload_read_max=%u relay_stack_min=%u dns_stack_min=%u lwip_stack_min=%u",(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size(),(unsigned long)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT),(unsigned long)heap_caps_get_minimum_free_size(MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT),transparent_proxy_test_upload_stack_min(),transparent_proxy_test_upload_read_max(),transparent_proxy_test_relay_stack_min(),dns_proxy_test_stack_min(),lwip_stack);
    else ESP_LOGE("wifi_inject_test","FAIL");
    started=false;vTaskDelete(NULL);
}
esp_err_t wifi_inject_start(void) {
    if (!previous_output || atomic_exchange(&started,true)) return ESP_ERR_INVALID_STATE;
    if (xTaskCreatePinnedToCore(run,"wifi_test",6144,NULL,5,NULL,1)!=pdPASS) { started=false;return ESP_ERR_NO_MEM; }
    return ESP_OK;
}
#endif
