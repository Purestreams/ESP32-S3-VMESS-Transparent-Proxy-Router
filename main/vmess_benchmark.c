#include "sdkconfig.h"
#if CONFIG_PROXY_DIRECT_VMESS_BENCHMARK
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "vmess_client.h"
#include "wifi_manager.h"

static const char *TAG="vmess_benchmark";
struct sender { vmess_client_t *stream;uint32_t size;SemaphoreHandle_t done;int failed;uint64_t write_us; };
static int read_all(int fd,void *buf,size_t n) {
    uint8_t *p=buf;while(n) { ssize_t r=recv(fd,p,n,0);if(r<0 && errno==EINTR)continue;if(r<=0)return -1;p+=r;n-=r; }return 0;
}
static int connect_host(int port) {
    struct sockaddr_in host={.sin_family=AF_INET,.sin_port=htons(port)};inet_pton(AF_INET,"10.0.2.2",&host.sin_addr);
    for(int i=0;i<80;i++) {
        int fd=socket(AF_INET,SOCK_STREAM,0);if(fd>=0 && !connect(fd,(struct sockaddr *)&host,sizeof(host)))return fd;
        if(fd>=0)close(fd);
        vTaskDelay(pdMS_TO_TICKS(250));
    }
    return -1;
}
static void upload(void *arg) {
    struct sender *s=arg;uint8_t data[2048];
    for(uint32_t off=0;off<s->size;) {
        size_t n=s->size-off;if(n>sizeof(data))n=sizeof(data);
        for(size_t i=0;i<n;i++)data[i]=((off+i)*7)%251;
        int64_t t=esp_timer_get_time();ssize_t written=vmess_client_write(s->stream,data,n);s->write_us+=esp_timer_get_time()-t;
        if(written!=(ssize_t)n) { s->failed=1;vmess_client_abort(s->stream);break; }off+=n;
    }
    if(!s->failed && vmess_client_shutdown_write(s->stream)) { s->failed=1;vmess_client_abort(s->stream); }
    xSemaphoreGive(s->done);vTaskDelete(NULL);
}
static void run(void *arg) {
    (void)arg;int fd=-1,control=-1;vmess_client_t *stream=NULL;struct sender sender={0};bool running=false,passed=false;
    uint8_t startup[13],data[2048];uint64_t read_us=0;uint32_t received=0;int64_t start;
    uint32_t heap_before_open=0;
    while(!wifi_manager_connected())vTaskDelay(pdMS_TO_TICKS(100));
    fd=connect_host(19000);
    if(fd<0 || read_all(fd,startup,sizeof(startup)))goto fail;
    close(fd);fd=-1;uint64_t now=0;for(int i=0;i<8;i++)now=(now<<8)|startup[i];
    struct timeval tv={.tv_sec=now};if(settimeofday(&tv,NULL))goto fail;
    uint32_t size=((uint32_t)startup[9]<<24)|((uint32_t)startup[10]<<16)|((uint32_t)startup[11]<<8)|startup[12];
    if(size<1024 || size>4u*1024u*1024u)goto fail;
    proxy_settings_t config={0};strcpy(config.address,"10.0.2.2");config.port=startup[8]=='W'?19002:19001;
    strcpy(config.uuid,"01234567-89ab-cdef-0123-456789abcdef");strcpy(config.transport,startup[8]=='W'?"ws":"tcp");
    strcpy(config.path,"/vmess");strcpy(config.host,"example.test");
    const uint8_t dest[4]={8,8,8,8};heap_before_open=esp_get_free_heap_size();stream=vmess_client_open(&config,dest,80);if(!stream)goto fail;
    vmess_client_set_idle_timeout(stream,120000);sender.stream=stream;sender.size=size;sender.done=xSemaphoreCreateBinary();if(!sender.done)goto fail;
    control=connect_host(19004);if(control<0 || read_all(control,data,1))goto fail;
    uint32_t heap_before=esp_get_free_heap_size();start=esp_timer_get_time();
    if(xTaskCreatePinnedToCore(upload,"bench_upload",8192,&sender,5,NULL,1)!=pdPASS)goto fail;
    running=true;
    while(received<size) {
        size_t want=size-received;if(want>sizeof(data))want=sizeof(data);
        int64_t t=esp_timer_get_time();ssize_t n=vmess_client_read(stream,data,want);read_us+=esp_timer_get_time()-t;
        if(n<=0)goto fail;
        for(ssize_t i=0;i<n;i++)if(data[i]!=((received+i)*11)%251)goto fail;
        received+=n;
    }
    if(vmess_client_read(stream,data,1)!=0)goto fail;
    xSemaphoreTake(sender.done,portMAX_DELAY);running=false;if(sender.failed)goto fail;
    if(send(control,"D",1,0)!=1)goto fail;
    ESP_LOGI(TAG,"PASS mode=%c bytes=%lu elapsed_us=%llu write_us=%llu read_us=%llu heap_before=%lu heap_after=%lu heap_min=%lu",
        startup[8],(unsigned long)size,(unsigned long long)(esp_timer_get_time()-start),(unsigned long long)sender.write_us,(unsigned long long)read_us,
        (unsigned long)heap_before,(unsigned long)esp_get_free_heap_size(),(unsigned long)esp_get_minimum_free_heap_size());
    passed=true;
    goto done;
fail:
    ESP_LOGE(TAG,"FAIL received=%lu",(unsigned long)received);
done:
    if(fd>=0)close(fd);
    if(control>=0)close(control);
    if(running) { vmess_client_abort(stream);xSemaphoreTake(sender.done,portMAX_DELAY); }
    if(sender.done)vSemaphoreDelete(sender.done);
    if(stream)vmess_client_close(stream);
    if(passed) { vTaskDelay(pdMS_TO_TICKS(500));ESP_LOGI(TAG,"CLEAN heap_before_open=%lu heap_after_close=%lu",(unsigned long)heap_before_open,(unsigned long)esp_get_free_heap_size()); }
    vTaskDelete(NULL);
}
void vmess_benchmark_start(void) { xTaskCreatePinnedToCore(run,"vmess_bench",8192,NULL,5,NULL,1); }
#endif
