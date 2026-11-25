#include "sdkconfig.h"
#if CONFIG_PROXY_VMESS_SELFTEST
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <string.h>
#include "esp_log.h"
#include "esp_system.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "settings.h"
#include "vmess_client.h"
static int set_test_time(void) {
    struct sockaddr_in addr = {.sin_family=AF_INET,.sin_port=htons(19000)};
    inet_pton(AF_INET,"10.0.2.2",&addr.sin_addr);
    for (int i=0; i<80; i++) {
        int fd=socket(AF_INET,SOCK_STREAM,0);
        if (fd>=0 && !connect(fd,(struct sockaddr*)&addr,sizeof(addr))) {
            uint8_t b[8]; size_t pos=0;
            while (pos<sizeof(b)) { ssize_t n=recv(fd,b+pos,sizeof(b)-pos,0); if (n<=0) break; pos+=n; }
            close(fd); if (pos!=8) return -1;
            uint64_t t=0; for (int j=0; j<8; j++) t=(t<<8)|b[j];
            struct timeval tv={.tv_sec=t}; return settimeofday(&tv,NULL);
        }
        if (fd>=0) close(fd);
        vTaskDelay(pdMS_TO_TICKS(250));
    }
    return -1;
}
static int run_one(const char *transport, int port) {
    proxy_settings_t c = {0};
    strcpy(c.address,"10.0.2.2"); c.port=port;
    strcpy(c.uuid,"01234567-89ab-cdef-0123-456789abcdef");
    strcpy(c.transport,transport); strcpy(c.path,"/vmess"); strcpy(c.host,"example.test");
    const uint8_t dest[4]={127,0,0,1};
    vmess_client_t *s=vmess_client_open(&c,dest,19003);
    if (!s) { ESP_LOGE("vmess_session_test", "%s open failed",transport); return -1; }
    const char req[]="GET /payload HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n";
    const char expected[]="HTTP/1.1 200 OK\r\nContent-Length: 20000\r\nConnection: close\r\n\r\n";
    int result=-1; uint8_t buf[777]; size_t n=0;
    if (vmess_client_write(s,req,sizeof(req)-1)!=(ssize_t)(sizeof(req)-1) || vmess_client_shutdown_write(s)) goto done;
    const size_t total=sizeof(expected)-1+20000;
    while (n<total) {
        ssize_t r=vmess_client_read(s,buf,sizeof(buf));
        if (r<=0 || n+(size_t)r>total) { ESP_LOGE("vmess_session_test", "%s read failed at %u",transport,(unsigned)n); goto done; }
        for (ssize_t i=0; i<r; i++) {
            size_t at=n+i;
            uint8_t want=at<sizeof(expected)-1 ? (uint8_t)expected[at] : (uint8_t)((at-(sizeof(expected)-1))%251);
            if (buf[i]!=want) { ESP_LOGE("vmess_session_test", "%s mismatch at %u",transport,(unsigned)at); goto done; }
        }
        n+=r;
    }
    if (vmess_client_read(s,buf,sizeof(buf)) != 0) { ESP_LOGE("vmess_session_test", "%s EOF failed",transport); goto done; }
    result=0;
done:
    vmess_client_close(s); return result;
}
static int timeout_failure_test(void) {
    proxy_settings_t c = {0};
    strcpy(c.address,"10.0.2.2"); c.port=19001;
    strcpy(c.uuid,"01234567-89ab-cdef-0123-456789abcdef");
    strcpy(c.transport,"tcp");
    const uint8_t dest[4]={127,0,0,1};
    uint32_t before=esp_get_free_heap_size();
    for (int i=0;i<16;i++) {
        vmess_test_fail_timeout((i&1)?SO_SNDTIMEO:SO_RCVTIMEO);
        vmess_client_t *s=vmess_client_open(&c,dest,19003);
        if (s) { vmess_client_close(s); return -1; }
        if (!vmess_test_timeout_socket_closed()) return -1;
    }
    vTaskDelay(pdMS_TO_TICKS(1000));
    uint32_t after=esp_get_free_heap_size();
    ESP_LOGI("vmess_session_test","timeout option failures: 16 closed sockets; heap_before=%lu heap_after=%lu",(unsigned long)before,(unsigned long)after);
    return after+8192 < before ? -1 : 0;
}
static void selftest(void *arg) {
    (void)arg;
    if (set_test_time()) goto fail;
    if (timeout_failure_test()) goto fail;
    uint32_t start=esp_get_free_heap_size();
    for (int i=0; i<3; i++) if (run_one("tcp",19001) || run_one("ws",19002)) goto fail;
    uint32_t end=esp_get_free_heap_size(), minimum=esp_get_minimum_free_heap_size();
    if (end+8192 < start) { ESP_LOGE("vmess_session_test", "heap fell from %lu to %lu",(unsigned long)start,(unsigned long)end); goto fail; }
    ESP_LOGI("vmess_session_test", "PASS tcp/ws HTTP response; heap_before=%lu heap_after=%lu heap_min=%lu",(unsigned long)start,(unsigned long)end,(unsigned long)minimum);
    vTaskDelete(NULL); return;
fail:
    ESP_LOGE("vmess_session_test", "FAIL"); vTaskDelete(NULL);
}
void vmess_session_selftest_start(void) { xTaskCreatePinnedToCore(selftest,"vmess_test",12288,NULL,5,NULL,1); }
#endif
