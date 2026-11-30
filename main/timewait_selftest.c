#include "sdkconfig.h"
#if CONFIG_PROXY_TEST_TIMEWAIT_UNREAD
/* A socket shuts down TX, the peer closes, and the application never reads
 * the EOF: the netconn stays attached to a TIME_WAIT PCB. lwIP reclaims that
 * PCB (oldest TIME_WAIT at the PCB cap, or 2*MSL expiry); the netconn must
 * not keep a pointer to it. */
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "lwip/tcpip.h"
#include "lwip/api.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/priv/sockets_priv.h"

#define TAG "twtest"
#define PORT 18087

struct probe { uint16_t port; int fd; int tw; void *conn_pcb; SemaphoreHandle_t done; };
static void probe_cb(void *arg) {
    struct probe *p=arg; p->tw=0; p->conn_pcb=NULL;
    for (struct tcp_pcb *q=tcp_tw_pcbs;q;q=q->next) if (q->local_port==p->port) p->tw++;
    struct lwip_sock *s=lwip_socket_dbg_get_socket(p->fd);
    if (s && s->conn) p->conn_pcb=s->conn->pcb.tcp;
    xSemaphoreGive(p->done);
}
static void probe(struct probe *p) { tcpip_callback(probe_cb,p); xSemaphoreTake(p->done,portMAX_DELAY); }

static int pair(int listener, int *client, int *server) {
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(PORT)}; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    *client=socket(AF_INET,SOCK_STREAM,0); if (*client<0) return -1;
    if (connect(*client,(void*)&a,sizeof(a))) { close(*client); return -1; }
    *server=accept(listener,NULL,NULL); if (*server<0) { close(*client); return -1; }
    return 0;
}

/* recv() results on a TIME_WAIT socket that lwIP has not reclaimed. */
static int control_r1, control_r2, control_e2;
static bool control(int listener) {
    int a,b; char c;
    if (pair(listener,&a,&b)) return false;
    shutdown(a,SHUT_WR); (void)recv(b,&c,1,0); close(b);
    vTaskDelay(pdMS_TO_TICKS(200));
    control_r1=recv(a,&c,1,MSG_DONTWAIT);
    errno=0; control_r2=recv(a,&c,1,MSG_DONTWAIT); control_e2=errno;
    int cl=close(a);
    ESP_LOGI(TAG,"control: recv=%d recv2=%d errno2=%d close=%d",control_r1,control_r2,control_e2,cl);
    return control_r1==0 && cl==0;
}

static bool scenario(int listener, bool expire) {
    const char *mode=expire?"expire":"kill";
    int a,b; char c;
    if (pair(listener,&a,&b)) { ESP_LOGE(TAG,"%s: pair failed errno=%d",mode,errno); return false; }
    struct sockaddr_in me; socklen_t len=sizeof(me); getsockname(a,(void*)&me,&len);
    struct probe p={.port=ntohs(me.sin_port),.fd=a,.done=xSemaphoreCreateBinary()};
    shutdown(a,SHUT_WR);
    if (recv(b,&c,1,0)!=0) ESP_LOGW(TAG,"%s: peer did not read EOF",mode);
    close(b);
    for (int i=0;i<100;i++) { probe(&p); if (p.tw) break; vTaskDelay(pdMS_TO_TICKS(20)); }
    if (!p.tw || !p.conn_pcb) { ESP_LOGE(TAG,"%s: no attached TIME_WAIT (tw=%d pcb=%p)",mode,p.tw,p.conn_pcb); return false; }
    ESP_LOGI(TAG,"%s: fd=%d port=%u TIME_WAIT attached pcb=%p, EOF unread",mode,a,p.port,p.conn_pcb);

    int churn=0;
    if (expire) {
        for (int i=0;i<(2*CONFIG_LWIP_TCP_MSL+15000)/500 && p.tw;i++) { vTaskDelay(pdMS_TO_TICKS(500)); probe(&p); }
    } else {
        for (;churn<200 && p.tw;churn++) {
            int x,y;
            if (pair(listener,&x,&y)) { ESP_LOGE(TAG,"kill: churn pair %d failed errno=%d",churn,errno); break; }
            close(x); (void)recv(y,&c,1,0); close(y);
            probe(&p);
        }
    }
    if (p.tw) { ESP_LOGE(TAG,"%s: TIME_WAIT PCB not reclaimed",mode); return false; }
    bool ok=p.conn_pcb==NULL;
    ESP_LOGI(TAG,"%s: reclaimed after churn=%d; netconn pcb=%p (%s)",mode,churn,p.conn_pcb,ok?"detached":"DANGLING");
    if (!ok) return false;   /* recv/close would touch freed memory */
    int r=recv(a,&c,1,MSG_DONTWAIT);
    errno=0; int r2=recv(a,&c,1,MSG_DONTWAIT); int e2=errno;
    int cl=close(a);
    bool integrity=heap_caps_check_integrity_all(true);
    ESP_LOGI(TAG,"%s: recv=%d recv2=%d errno2=%d close=%d heap_integrity=%d",mode,r,r2,e2,cl,integrity);
    vSemaphoreDelete(p.done);
    /* A read after EOF fails either way; errno is ECONNRESET here, ENOTCONN in the control. */
    return r==control_r1 && r2==control_r2 && cl==0 && integrity;
}

static void run(void *arg) {
    (void)arg;
    vTaskDelay(pdMS_TO_TICKS(3000));
    int l=socket(AF_INET,SOCK_STREAM,0); int one=1;
    setsockopt(l,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one));
    struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(PORT)}; a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    bool ok=l>=0 && !bind(l,(void*)&a,sizeof(a)) && !listen(l,4);
    ok=ok && control(l);
    bool killed=ok && scenario(l,false);
    bool expired=ok && scenario(l,true);
    ok=killed && expired;
    if (l>=0) close(l);
    ESP_LOGI(TAG,"TWTEST %s heap_free=%u",ok?"PASS":"FAIL",(unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    vTaskDelete(NULL);
}
void timewait_selftest_start(void) { xTaskCreate(run,"twtest",4096,NULL,5,NULL); }
#endif
