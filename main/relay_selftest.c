#include "sdkconfig.h"
#if CONFIG_PROXY_RELAY_SELFTEST
#include <arpa/inet.h>
#include <errno.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/ip4.h"
#include "lwip/stats.h"
#include "lwip/sys.h"
#include "lwip/lwip_napt.h"
#include "lwip/tcpip.h"
#include "lwip_redirect.h"
#include "transparent_proxy.h"
#include "dns_proxy.h"
#include "gateway.h"
#include "wifi_manager.h"
#define MAX_PACKET 1600
static struct netif fake;
static int bridge_fd=-1;
static QueueHandle_t outgoing;
static SemaphoreHandle_t attached;
static proxy_settings_t config;
static atomic_uint capture_no_headroom,capture_oversize,capture_alloc_fail,capture_queue_full,inject_callback_fail,bridge_send_fail;
#if CONFIG_PROXY_TEST_MBOX_TRACE
#include "lwip/priv/sockets_priv.h"
#include "lwip/api.h"
static atomic_uint mbox_post_fail,mbox_last_pc,mbox_pc[8],mbox_pc_count[8],mbox_pc_overflow;
static atomic_uint mbox_client_ptr,mbox_node_ptr,mbox_bridge_ptr,mbox_client_fail,mbox_node_fail,mbox_bridge_fail,mbox_other_fail;
void relay_test_register_mbox(int fd,unsigned role) {
    struct lwip_sock *sock=lwip_socket_dbg_get_socket(fd);
    if(!sock || !sock->conn)return;
    unsigned ptr=(uintptr_t)&sock->conn->recvmbox;
    if(role==1)atomic_store(&mbox_client_ptr,ptr);
    else if(role==2)atomic_store(&mbox_node_ptr,ptr);
    else if(role==3)atomic_store(&mbox_bridge_ptr,ptr);
}
extern err_t __real_sys_mbox_trypost(sys_mbox_t *mbox,void *msg);
err_t __wrap_sys_mbox_trypost(sys_mbox_t *mbox,void *msg) {
    err_t result=__real_sys_mbox_trypost(mbox,msg);
    if(result!=ERR_OK) {
        unsigned pc=(uintptr_t)__builtin_return_address(0);atomic_fetch_add(&mbox_post_fail,1);atomic_store(&mbox_last_pc,pc);
        unsigned ptr=(uintptr_t)mbox;
        if(ptr==atomic_load(&mbox_client_ptr))atomic_fetch_add(&mbox_client_fail,1);
        else if(ptr==atomic_load(&mbox_node_ptr))atomic_fetch_add(&mbox_node_fail,1);
        else if(ptr==atomic_load(&mbox_bridge_ptr))atomic_fetch_add(&mbox_bridge_fail,1);
        else atomic_fetch_add(&mbox_other_fail,1);
        bool found=false;
        for(unsigned i=0;i<8;i++) {
            unsigned current=atomic_load(&mbox_pc[i]);
            if(!current) { unsigned zero=0;atomic_compare_exchange_strong(&mbox_pc[i],&zero,pc);current=atomic_load(&mbox_pc[i]); }
            if(current==pc) { atomic_fetch_add(&mbox_pc_count[i],1);found=true;break; }
        }
        if(!found)atomic_fetch_add(&mbox_pc_overflow,1);
    }
    return result;
}
static bool validate_mbox_trace(void) {
    sys_mbox_t box;int item=1;void *received=NULL;
    atomic_store(&mbox_post_fail,0);atomic_store(&mbox_last_pc,0);atomic_store(&mbox_pc_overflow,0);
    atomic_store(&mbox_client_fail,0);atomic_store(&mbox_node_fail,0);atomic_store(&mbox_bridge_fail,0);atomic_store(&mbox_other_fail,0);
    for(unsigned i=0;i<8;i++) { atomic_store(&mbox_pc[i],0);atomic_store(&mbox_pc_count[i],0); }
    if(sys_mbox_new(&box,1)!=ERR_OK)return false;
    bool ok=sys_mbox_trypost(&box,&item)==ERR_OK && sys_mbox_trypost(&box,&item)!=ERR_OK && atomic_load(&mbox_post_fail)==1;
    sys_arch_mbox_tryfetch(&box,&received);sys_mbox_free(&box);
    atomic_store(&mbox_post_fail,0);atomic_store(&mbox_last_pc,0);atomic_store(&mbox_pc_overflow,0);
    atomic_store(&mbox_client_fail,0);atomic_store(&mbox_node_fail,0);atomic_store(&mbox_bridge_fail,0);atomic_store(&mbox_other_fail,0);
    for(unsigned i=0;i<8;i++) { atomic_store(&mbox_pc[i],0);atomic_store(&mbox_pc_count[i],0); }
    return ok && received==&item;
}
#endif
struct packet { uint16_t len; uint8_t data[MAX_PACKET]; };
#if CONFIG_PROXY_REF_PBUF_TEST
struct reference_packet { struct pbuf_custom custom; uint8_t payload[MAX_PACKET]; };
static void free_reference_packet(struct pbuf *p) { free(p); }
static struct pbuf *allocate_input_packet(uint16_t n) {
    struct reference_packet *packet=malloc(sizeof(*packet));
    if (!packet) return NULL;
    packet->custom.custom_free_function=free_reference_packet;
    struct pbuf *p=pbuf_alloced_custom(PBUF_RAW,n,PBUF_REF,&packet->custom,packet->payload,sizeof(packet->payload));
    if (!p) free(packet);
    return p;
}
#else
static struct pbuf *allocate_input_packet(uint16_t n) { return pbuf_alloc(PBUF_RAW,n,PBUF_RAM); }
#endif
static int send_all(int fd,const void *buf,size_t n) {
    const uint8_t *p=buf; while (n) { ssize_t r=send(fd,p,n,0); if (r<0 && errno==EINTR) continue; if (r<=0) return -1; p+=r; n-=r; } return 0;
}
static int read_all(int fd,void *buf,size_t n) {
    uint8_t *p=buf; while (n) { ssize_t r=recv(fd,p,n,0); if (r<0 && errno==EINTR) continue; if (r<=0) return -1; p+=r; n-=r; } return 0;
}
static int connect_host(int port) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(port)}; inet_pton(AF_INET,"10.0.2.2",&a.sin_addr);
    for (int i=0;i<80;i++) { int fd=socket(AF_INET,SOCK_STREAM,0); if (fd>=0 && !connect(fd,(struct sockaddr*)&a,sizeof(a))) return fd; if (fd>=0) close(fd); vTaskDelay(pdMS_TO_TICKS(250)); }
    return -1;
}
static err_t capture(struct netif *n,struct pbuf *p,const ip4_addr_t *addr) {
    (void)n; (void)addr;
    /* An Ethernet output needs link-layer headroom, just like the SoftAP. */
    if (pbuf_add_header(p,14)) { atomic_fetch_add(&capture_no_headroom,1);return ERR_BUF; }
    if (pbuf_remove_header(p,14)) { atomic_fetch_add(&capture_no_headroom,1);return ERR_BUF; }
    if (p->tot_len>MAX_PACKET) { atomic_fetch_add(&capture_oversize,1);return ERR_BUF; }
    struct packet *packet=malloc(sizeof(*packet)); if (!packet) { atomic_fetch_add(&capture_alloc_fail,1);return ERR_MEM; }
    packet->len=p->tot_len; pbuf_copy_partial(p,packet->data,packet->len,0);
    if (xQueueSend(outgoing,&packet,0)!=pdTRUE) { atomic_fetch_add(&capture_queue_full,1);free(packet); return ERR_MEM; }
    return ERR_OK;
}
static err_t init_netif(struct netif *n) { n->name[0]='t';n->name[1]='s';n->output=capture;n->mtu=1500;return ERR_OK; }
static void attach(void *arg) {
    (void)arg; ip4_addr_t ip,mask,gw; IP4_ADDR(&ip,192,168,4,1); IP4_ADDR(&mask,255,255,255,0); IP4_ADDR(&gw,0,0,0,0);
    if (netif_add(&fake,&ip,&mask,&gw,NULL,init_netif,ip4_input)) {
        netif_set_up(&fake); netif_set_link_up(&fake);
        if (lwip_redirect_attach(&fake)==ERR_OK && ip_napt_enable_netif(&fake,1)) xSemaphoreGive(attached);
    }
}
static void inject(void *arg) { struct pbuf *p=arg; ip4_input(p,&fake); }
static void bridge_output(void *arg) {
    (void)arg;
    for (;;) { struct packet *p; if (xQueueReceive(outgoing,&p,portMAX_DELAY)!=pdTRUE) continue;
        uint8_t size[2]={p->len>>8,p->len}; int r=send_all(bridge_fd,size,2) || send_all(bridge_fd,p->data,p->len); free(p);
        if (r) { atomic_fetch_add(&bridge_send_fail,1);break; }
    }
    vTaskDelete(NULL);
}
static void test_task(void *arg) {
    (void)arg; int fd=connect_host(19000); uint8_t startup[9];
    if (fd<0 || read_all(fd,startup,sizeof(startup))) goto fail;
    close(fd); uint64_t now=0; for (int i=0;i<8;i++) now=(now<<8)|startup[i];
    struct timeval tv={.tv_sec=now}; if (settimeofday(&tv,NULL)) goto fail;
    strcpy(config.address,"10.0.2.2"); config.port=startup[8]=='W'?19002:19001;
    strcpy(config.uuid,"01234567-89ab-cdef-0123-456789abcdef");
    strcpy(config.transport,startup[8]=='W'?"ws":"tcp"); strcpy(config.path,"/vmess"); strcpy(config.host,"example.test");
    outgoing=xQueueCreate(32,sizeof(struct packet*)); attached=xSemaphoreCreateBinary(); if (!outgoing || !attached) goto fail;
    uint32_t old_epoch=gateway_proxy_epoch();
    gateway_record_proxy_result(old_epoch,true);if (gateway_test_proxy_result()!=1) goto fail;
    gateway_network_changed();if (gateway_test_proxy_result()!=0) goto fail;
    gateway_record_proxy_result(old_epoch,false);if (gateway_test_proxy_result()!=0) goto fail;
    gateway_record_proxy_result(old_epoch,true);if (gateway_test_proxy_result()!=0) goto fail;
    uint32_t current_epoch=gateway_proxy_epoch();
    gateway_record_proxy_result(current_epoch,false);if (gateway_test_proxy_result()!=2) goto fail;
    gateway_record_proxy_result(current_epoch,true);if (gateway_test_proxy_result()!=1) goto fail;
    gateway_network_changed();if (gateway_test_proxy_result()!=0) goto fail;
    ESP_LOGI("relay_test","PASS: stale network generation cannot overwrite proxy status");
    /* Inject a failure in the actual gateway attachment callback repeatedly;
     * subsequent startup must still bind the same listener and create workers. */
    uint32_t rollback_heap=esp_get_free_heap_size();
    for (int i=0;i<5;i++) {
        lwip_redirect_fail_next_attach_for_test();
        if (gateway_start(&config,wifi_manager_sta())!=ESP_FAIL || strcmp(gateway_status(),"not started")) goto fail;
    }
    vTaskDelay(pdMS_TO_TICKS(500));
    if (esp_get_free_heap_size()+2048<rollback_heap) goto fail;
    ESP_LOGI("relay_test","PASS: five failed gateway attachments rolled back; heap_before=%lu heap_after=%lu",(unsigned long)rollback_heap,(unsigned long)esp_get_free_heap_size());
    if (transparent_proxy_start(&config)!=ESP_OK || dns_proxy_start(&config)!=ESP_OK || tcpip_callback(attach,NULL)!=ERR_OK || xSemaphoreTake(attached,pdMS_TO_TICKS(5000))!=pdTRUE) goto fail;
    uint32_t timeout_heap=esp_get_free_heap_size();
    if (!transparent_proxy_test_timeout_failures()) goto fail;
    vTaskDelay(pdMS_TO_TICKS(500));
    if (esp_get_free_heap_size()+8192<timeout_heap) goto fail;
    ESP_LOGI("relay_test","PASS: 16 downstream timeout option failures closed sockets and restored slots; heap_before=%lu heap_after=%lu",(unsigned long)timeout_heap,(unsigned long)esp_get_free_heap_size());
#if CONFIG_PROXY_TEST_MBOX_TRACE
    if(!validate_mbox_trace())goto fail;
    ESP_LOGI("relay_test","PASS: mailbox failure tracer validated");
#endif
    bridge_fd=connect_host(19004); if (bridge_fd<0) goto fail;
#if CONFIG_PROXY_TEST_MBOX_TRACE
    relay_test_register_mbox(bridge_fd,3);
#endif
#if CONFIG_PROXY_TEST_BRIDGE_NODELAY
    int nodelay=1;
    if (setsockopt(bridge_fd,IPPROTO_TCP,TCP_NODELAY,&nodelay,sizeof(nodelay))) goto fail;
#endif
    if (xTaskCreatePinnedToCore(bridge_output,"test_output",4096,NULL,5,NULL,1)!=pdPASS) goto fail;
    uint32_t heap_before=esp_get_free_heap_size();
#if CONFIG_PROXY_REF_PBUF_TEST
    ESP_LOGI("relay_test","external reference RX pbufs enabled");
#endif
    ESP_LOGI("relay_test","READY mode=%s",config.transport);
    for (;;) {
        uint8_t size[2]; if (read_all(bridge_fd,size,2)) break;
        uint16_t n=((uint16_t)size[0]<<8)|size[1]; if (n<20 || n>MAX_PACKET) goto fail;
        struct pbuf *p=allocate_input_packet(n); if (!p) goto fail;
        uint8_t bytes[MAX_PACKET]; if (read_all(bridge_fd,bytes,n) || pbuf_take(p,bytes,n)!=ERR_OK) { pbuf_free(p); goto fail; }
        if (tcpip_callback(inject,p)!=ERR_OK) { atomic_fetch_add(&inject_callback_fail,1);pbuf_free(p); goto fail; }
    }
    vTaskDelay(pdMS_TO_TICKS(1000));
    ESP_LOGI("bridge_stats","no_headroom=%u oversize=%u alloc_fail=%u queue_full=%u callback_fail=%u send_fail=%u",
        atomic_load(&capture_no_headroom),atomic_load(&capture_oversize),atomic_load(&capture_alloc_fail),
        atomic_load(&capture_queue_full),atomic_load(&inject_callback_fail),atomic_load(&bridge_send_fail));
#if CONFIG_PROXY_TEST_MBOX_TRACE
    ESP_LOGI("mbox_trace","post_failures=%u last_pc=0x%08x",atomic_load(&mbox_post_fail),atomic_load(&mbox_last_pc));
    ESP_LOGI("mbox_trace","client=%u node=%u bridge=%u other=%u",atomic_load(&mbox_client_fail),atomic_load(&mbox_node_fail),atomic_load(&mbox_bridge_fail),atomic_load(&mbox_other_fail));
    for(unsigned i=0;i<8;i++)if(atomic_load(&mbox_pc[i]))
        ESP_LOGI("mbox_trace","site=0x%08x failures=%u",atomic_load(&mbox_pc[i]),atomic_load(&mbox_pc_count[i]));
    if(atomic_load(&mbox_pc_overflow))ESP_LOGW("mbox_trace","untracked_sites=%u",atomic_load(&mbox_pc_overflow));
#endif
#if CONFIG_LWIP_STATS
    stats_display();
#endif
    ESP_LOGI("relay_test","DONE forwarded=%u heap_before=%lu heap_after=%lu heap_min=%lu upload_stack_min=%u upload_read_max=%u relay_stack_min=%u dns_stack_min=%u",transparent_proxy_forwarded(),(unsigned long)heap_before,(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size(),transparent_proxy_test_upload_stack_min(),transparent_proxy_test_upload_read_max(),transparent_proxy_test_relay_stack_min(),dns_proxy_test_stack_min());
    vTaskDelete(NULL); return;
fail:
    ESP_LOGE("relay_test","FAIL"); vTaskDelete(NULL);
}
void relay_selftest_start(void) { xTaskCreatePinnedToCore(test_task,"relay_test",8192,NULL,5,NULL,1); }
#endif
