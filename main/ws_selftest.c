#include "sdkconfig.h"
#if CONFIG_PROXY_WS_SELFTEST
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "ws_transport.h"
static int connect_server(void) {
    struct sockaddr_in dest = {.sin_family = AF_INET, .sin_port = htons(18765)};
    inet_pton(AF_INET, "10.0.2.2", &dest.sin_addr);
    for (int i = 0; i < 80; i++) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd >= 0) {
            struct timeval timeout = {.tv_sec = 1};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
            if (!connect(fd, (struct sockaddr *)&dest, sizeof(dest))) return fd;
            close(fd);
        }
        vTaskDelay(pdMS_TO_TICKS(250));
    }
    return -1;
}
struct writer_test { ws_transport_t *ws; SemaphoreHandle_t done; bool ok; };
static void writer_test_task(void *arg) {
    struct writer_test *t=arg; t->ok=true;
    for (int i=0;i<8;i++) {
        vTaskDelay(pdMS_TO_TICKS(600));
        if (ws_write(t->ws,"x",1)!=1) { t->ok=false;break; }
    }
    xSemaphoreGive(t->done);vTaskDelete(NULL);
}
static void selftest(void *arg) {
    (void)arg; int fd = connect_server(); ws_transport_t ws = {0};
    if (fd < 0 || ws_handshake(&ws, fd, "example.test", "/vmess?x=1")) goto fail;
    uint8_t payload[130]; for (int i=0; i<130; i++) payload[i] = (uint8_t)i;
    if (ws_write(&ws, payload, sizeof(payload)) != sizeof(payload)) goto fail;
    uint8_t received[140]; size_t used = 0;
    while (used < sizeof(received)) {
        ssize_t n = ws_read(&ws, received + used, sizeof(received) - used);
        if (n <= 0) goto fail;
        used += n;
    }
    if (memcmp(received, "fragmented", 10) || memcmp(received + 10, payload, 130)) goto fail;
    size_t total=0;
    while (total<65536) {
        size_t want=sizeof(received);if (want>65536-total) want=65536-total;
        ssize_t n=ws_read(&ws,received,want);if (n<=0) goto fail;
        for (ssize_t i=0;i<n;i++) if (received[i]!=(uint8_t)((total+i)%251)) goto fail;
        total+=n;
    }
    if (ws_read(&ws, received, sizeof(received)) != 0) goto fail;
    ws_destroy(&ws); close(fd); fd = connect_server();
    if (fd < 0) goto fail;
    if (ws_handshake(&ws, fd, "example.test", "/vmess?x=1") == 0) goto fail;
    close(fd); fd=connect_server();
    if (fd<0 || ws_handshake(&ws,fd,"example.test","/vmess?x=1")) goto fail;
    ws_set_idle_timeout(&ws,2500); int64_t start=esp_timer_get_time();
    if (ws_read(&ws,received,sizeof(received))!=-1) goto fail;
    int64_t elapsed=esp_timer_get_time()-start;
    if (elapsed<2000000 || elapsed>6500000) goto fail;
    ws_destroy(&ws); close(fd); fd=connect_server();
    if (fd<0) goto fail;
    start=esp_timer_get_time();
    if (ws_handshake(&ws,fd,"example.test","/vmess?x=1")==0) goto fail;
    elapsed=esp_timer_get_time()-start;
    if (elapsed<2000000 || elapsed>6500000) goto fail;
    close(fd); fd=connect_server();
    if (fd<0 || ws_handshake(&ws,fd,"example.test","/vmess?x=1")) goto fail;
    ws_set_idle_timeout(&ws,2500);
    struct writer_test writer={.ws=&ws,.done=xSemaphoreCreateBinary(),.ok=false};
    if (!writer.done) goto fail;
    if (xTaskCreatePinnedToCore(writer_test_task,"ws_writer_test",3072,&writer,5,NULL,1)!=pdPASS) { vSemaphoreDelete(writer.done);goto fail; }
    /* Always join before freeing the shared transport or stack state. */
    ssize_t response=ws_read(&ws,received,sizeof(received));
    xSemaphoreTake(writer.done,portMAX_DELAY);vSemaphoreDelete(writer.done);
    if (!writer.ok || response!=2 || memcmp(received,"ok",2)) goto fail;
    ws_destroy(&ws); close(fd);
    for (int i=0;i<7;i++) {
        fd=connect_server();if (fd<0 || ws_handshake(&ws,fd,"example.test","/vmess?x=1")) goto fail;
        if (ws_read(&ws,received,sizeof(received))!=-1) goto fail;
        ws_destroy(&ws);close(fd);fd=-1;
    }
    ESP_LOGI("ws_selftest", "PASS: handshake, masking, empty fragmentation, 64-bit frame, ping/pong, close validation, invalid accept, slow handshake deadline, bidirectional idle timeout");
    vTaskDelete(NULL); return;
fail:
    ws_destroy(&ws); if (fd >= 0) close(fd);
    ESP_LOGE("ws_selftest", "FAIL"); vTaskDelete(NULL);
}
void ws_selftest_start(void) { xTaskCreatePinnedToCore(selftest, "ws_selftest", 6144, NULL, 5, NULL, 1); }
#endif
