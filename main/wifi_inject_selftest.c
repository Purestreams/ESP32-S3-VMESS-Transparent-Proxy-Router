#include "sdkconfig.h"
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
#include <arpa/inet.h>
#include <errno.h>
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
#include "lwip/ip4.h"
#include "lwip/tcpip.h"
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
