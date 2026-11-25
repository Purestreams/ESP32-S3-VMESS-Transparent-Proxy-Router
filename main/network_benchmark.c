#include "sdkconfig.h"
#if CONFIG_PROXY_NETWORK_BENCHMARK
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/inet.h"
#include "lwip/stats.h"
#include "wifi_manager.h"

#define PORT 19010
#define BLOCK 4096
#define MAX_BYTES (16u * 1024u * 1024u)
static const char *TAG="network_benchmark";
static uint8_t pattern[BLOCK];

static int read_all(int fd,void *buf,size_t n) {
    uint8_t *p=buf;while(n) { ssize_t r=recv(fd,p,n,0);if(r<0 && errno==EINTR)continue;if(r<=0)return -1;p+=r;n-=r; }return 0;
}
static int send_all(int fd,const void *buf,size_t n) {
    const uint8_t *p=buf;while(n) { ssize_t r=send(fd,p,n,0);if(r<0 && errno==EINTR)continue;if(r<=0)return -1;p+=r;n-=r; }return 0;
}
struct duplex_job { int fd;uint32_t size;SemaphoreHandle_t done;int failed; };
static void duplex_send(void *arg) {
    struct duplex_job *job=arg;
    for(uint32_t done=0;done<job->size;) {
        size_t n=job->size-done;if(n>BLOCK)n=BLOCK;
        if(send_all(job->fd,pattern,n)) { job->failed=1;shutdown(job->fd,SHUT_RDWR);break; }
        done+=n;
    }
    xSemaphoreGive(job->done);vTaskDelete(NULL);
}
static void serve(int fd) {
    uint8_t hdr[5],buf[BLOCK];
    if(read_all(fd,hdr,sizeof(hdr)))return;
    uint32_t size=((uint32_t)hdr[1]<<24)|((uint32_t)hdr[2]<<16)|((uint32_t)hdr[3]<<8)|hdr[4];
    if(!size || size>MAX_BYTES || (hdr[0]!='U' && hdr[0]!='D' && hdr[0]!='B'))return;
    if(hdr[0]=='B') {
        struct duplex_job job={.fd=fd,.size=size};
        job.done=xSemaphoreCreateBinary();if(!job.done)return;
        if(xTaskCreatePinnedToCore(duplex_send,"bench_tx",4096,&job,5,NULL,1)!=pdPASS) { vSemaphoreDelete(job.done);return; }
        bool failed=false;
        for(uint32_t done=0;done<size;) {
            size_t n=size-done;if(n>BLOCK)n=BLOCK;
            if(read_all(fd,buf,n) || memcmp(buf,pattern,n)) { failed=true;shutdown(fd,SHUT_RDWR);break; }
            done+=n;
        }
        xSemaphoreTake(job.done,portMAX_DELAY);vSemaphoreDelete(job.done);
        if(failed || job.failed)ESP_LOGW(TAG,"duplex transfer failed");
        else ESP_LOGI(TAG,"DUPLEX PASS bytes=%lu",(unsigned long)size);
        return;
    }
    for(uint32_t done=0;done<size;) {
        size_t n=size-done;if(n>BLOCK)n=BLOCK;
        if(hdr[0]=='U') { if(read_all(fd,buf,n) || memcmp(buf,pattern,n))return; }
        else if(send_all(fd,pattern,n))return;
        done+=n;
    }
    if(hdr[0]=='U')send_all(fd,"OK",2);
}
static void benchmark_task(void *arg) {
    (void)arg;for(unsigned i=0;i<BLOCK;i++)pattern[i]=i%251;
    while(!wifi_manager_connected())vTaskDelay(pdMS_TO_TICKS(100));
    int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0)goto done;
    int on=1;setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&on,sizeof(on));
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(PORT),.sin_addr.s_addr=htonl(INADDR_ANY)};
    if(bind(fd,(struct sockaddr *)&a,sizeof(a)) || listen(fd,2)) { close(fd);goto done; }
    ESP_LOGI(TAG,"READY port=%d",PORT);
    for(;;) {
        int c=accept(fd,NULL,NULL);if(c<0) { if(errno==EINTR)continue;break; }
        struct timeval timeout={.tv_sec=30};
        setsockopt(c,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(c,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
        serve(c);close(c);
#if CONFIG_LWIP_STATS
        stats_display();
#endif
    }
    close(fd);
done:
    ESP_LOGE(TAG,"server stopped");vTaskDelete(NULL);
}
void network_benchmark_start(void) { xTaskCreatePinnedToCore(benchmark_task,"net_bench",8192,NULL,5,NULL,1); }
#endif
