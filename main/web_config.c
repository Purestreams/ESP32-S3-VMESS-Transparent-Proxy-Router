#include "web_config.h"
#include "wifi_manager.h"
#include "gateway.h"
#include "dns_resolver.h"
#include "transparent_proxy.h"
#include "proxy_mode.h"
#include "boot_button.h"
#include "memory_diagnostics.h"
#include "lwip_redirect.h"
#include "sdkconfig.h"
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
#include "experimental/shared_vmess_worker.h"
#endif
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include "cJSON.h"
#include "esp_http_server.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "esp_app_desc.h"
#include "esp_chip_info.h"
#include "esp_flash.h"
#if CONFIG_SPIRAM
#include "esp_psram.h"
#endif
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static proxy_settings_t *config;
extern const char web_ui_html_start[] asm("_binary_web_ui_html_start");
static bool management_host(httpd_req_t *r) {
    char host[64];size_t n=httpd_req_get_hdr_value_len(r,"Host");
    if (!n || n>=sizeof(host) || httpd_req_get_hdr_value_str(r,"Host",host,sizeof(host))!=ESP_OK) return false;
    if (!strcmp(host,"192.168.4.1") || !strcmp(host,"192.168.4.1:80")) return true;
#if CONFIG_PROXY_QEMU_OPENETH
    /* Host forwarding gives QEMU a loopback origin and an arbitrary port. */
    const char *port=NULL;
    if (!strncmp(host,"127.0.0.1:",10)) port=host+10;
    else if (!strncmp(host,"localhost:",10)) port=host+10;
    if (port && *port) {
        unsigned value=0;
        for (const char *p=port;*p;p++) {
            if (*p<'0' || *p>'9') return false;
            value=value*10+(unsigned)(*p-'0');if (value>65535) return false;
        }
        return value!=0;
    }
#endif
    return false;
}
static bool allow_management(httpd_req_t *r) {
    if (!management_host(r)) return false;
#if CONFIG_PROXY_QEMU_OPENETH
    (void)r; return true;
#else
    struct sockaddr_storage local={0}; socklen_t n=sizeof(local); esp_netif_ip_info_t ip={0};
    esp_netif_t *ap=wifi_manager_ap();
    if (!ap || getsockname(httpd_req_to_sockfd(r),(struct sockaddr*)&local,&n) ||
        esp_netif_get_ip_info(ap,&ip)!=ESP_OK || !ip.ip.addr) return false;
    if (local.ss_family==AF_INET) return ((struct sockaddr_in*)&local)->sin_addr.s_addr==ip.ip.addr;
#if CONFIG_LWIP_IPV6
    if (local.ss_family==AF_INET6) {
        const uint8_t *address=((struct sockaddr_in6*)&local)->sin6_addr.s6_addr;
        static const uint8_t prefix[12]={0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        return memcmp(address,prefix,sizeof(prefix))==0 && memcmp(address+12,&ip.ip.addr,4)==0;
    }
#endif
    return false;
#endif
}
static esp_err_t index_get(httpd_req_t *r) { if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    httpd_resp_set_type(r, "text/html; charset=utf-8"); return httpd_resp_sendstr(r, web_ui_html_start); }
static esp_err_t json_send(httpd_req_t *r, cJSON *o) {
    char *out = cJSON_PrintUnformatted(o); cJSON_Delete(o);
    if (!out) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
    httpd_resp_set_type(r, "application/json"); esp_err_t e = httpd_resp_sendstr(r, out); free(out); return e;
}
static esp_err_t config_get(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    cJSON *o = cJSON_CreateObject(); if (!o) return ESP_ERR_NO_MEM;
#define ADD(k) cJSON_AddStringToObject(o, #k, config->k)
    ADD(sta_ssid); ADD(ap_ssid); ADD(ap_password); ADD(address); ADD(transport); ADD(path); ADD(host);
    cJSON_AddBoolToObject(o,"sta_password_set",config->sta_password[0]!=0);
    cJSON_AddBoolToObject(o,"ap_password_set",config->ap_password[0]!=0);
    cJSON_AddBoolToObject(o,"uuid_set",config->uuid[0]!=0);
#undef ADD
    cJSON_AddNumberToObject(o, "port", config->port); return json_send(r, o);
}
static esp_err_t status_get(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    cJSON *o = cJSON_CreateObject(); if (!o) return ESP_ERR_NO_MEM;
    esp_netif_ip_info_t ip = {0}; esp_netif_get_ip_info(wifi_manager_sta(), &ip);
    char buf[16]; snprintf(buf, sizeof(buf), IPSTR, IP2STR(&ip.ip));
    cJSON_AddStringToObject(o, "sta_ip", buf);
    cJSON_AddBoolToObject(o, "sta_connected", wifi_manager_connected());
    cJSON_AddBoolToObject(o, "subnet_conflict", wifi_manager_subnet_conflict());
    cJSON_AddBoolToObject(o, "time_synced", wifi_manager_time_synced());
    cJSON_AddNumberToObject(o, "unix_time", (double)time(NULL));
    cJSON_AddBoolToObject(o, "napt_enabled", gateway_napt_enabled());
    uint32_t resolver;
    cJSON_AddStringToObject(o, "dns_resolver", CONFIG_PROXY_DNS_RESOLVER);
    cJSON_AddBoolToObject(o, "dns_resolver_valid", dns_resolver_ipv4(&resolver));
    cJSON_AddStringToObject(o, "proxy", gateway_status());
    cJSON_AddStringToObject(o, "mode", proxy_mode_enabled()?"proxy":"direct");
    cJSON_AddNumberToObject(o,"uptime_seconds",(double)(esp_timer_get_time()/1000000));
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    cJSON_AddStringToObject(o,"build_profile","simulation");
#elif CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
    cJSON_AddStringToObject(o,"build_profile","shared-experimental");
#else
    cJSON_AddStringToObject(o,"build_profile","standard");
#endif
    cJSON_AddNumberToObject(o, "forwarded_connections", transparent_proxy_forwarded());
    cJSON_AddNumberToObject(o, "active_connections", transparent_proxy_active());
    proxy_udp_diagnostic_t udp_entries[PROXY_UDP_DIAG_CAPACITY];
    uint32_t udp_untracked=0;
    unsigned udp_count=lwip_redirect_udp_snapshot(udp_entries,PROXY_UDP_DIAG_CAPACITY,&udp_untracked);
    cJSON_AddNumberToObject(o,"unsupported_udp_untracked",udp_untracked);
    cJSON *udp_array=cJSON_AddArrayToObject(o,"unsupported_udp");
    if(udp_array) for(unsigned i=0;i<udp_count;i++) {
        const proxy_udp_diagnostic_t *e=&udp_entries[i];
        cJSON *entry=cJSON_CreateObject();if(!entry) break;
        char source[16],destination[16];
        snprintf(source,sizeof(source),"%u.%u.%u.%u",(unsigned)(e->client>>24),(unsigned)((e->client>>16)&255),(unsigned)((e->client>>8)&255),(unsigned)(e->client&255));
        snprintf(destination,sizeof(destination),"%u.%u.%u.%u",(unsigned)(e->target>>24),(unsigned)((e->target>>16)&255),(unsigned)((e->target>>8)&255),(unsigned)(e->target&255));
        cJSON_AddStringToObject(entry,"source",source);
        cJSON_AddStringToObject(entry,"destination",destination);
        cJSON_AddNumberToObject(entry,"port",e->port);
        cJSON_AddNumberToObject(entry,"packets",e->packets);
        cJSON_AddNumberToObject(entry,"bytes",(double)e->bytes);
        cJSON_AddNumberToObject(entry,"first_ms",e->first_ms);
        cJSON_AddNumberToObject(entry,"last_ms",e->last_ms);
        cJSON_AddStringToObject(entry,"reason","unsupported_udp_proxy_mode");
        cJSON_AddItemToArray(udp_array,entry);
    }
#if CONFIG_PROXY_EXPERIMENTAL_SHARED_WORKER
    cJSON_AddNumberToObject(o, "shared_downstream_eagain", shared_vmess_downstream_backpressure());
    cJSON_AddNumberToObject(o, "shared_downstream_blocked", shared_vmess_downstream_blocked());
    cJSON_AddNumberToObject(o, "shared_pool_allocated", shared_vmess_pool_allocated());
    cJSON_AddNumberToObject(o, "shared_pool_waiters", shared_vmess_pool_waiters());
    cJSON_AddNumberToObject(o, "shared_pool_in_use", shared_vmess_pool_in_use());
    cJSON_AddNumberToObject(o, "shared_pool_used_bytes", shared_vmess_pool_used_bytes());
    cJSON_AddNumberToObject(o, "shared_pool_allocations", shared_vmess_pool_allocation_count());
    cJSON_AddNumberToObject(o, "shared_memory_pressure", shared_vmess_memory_pressure());
    cJSON_AddNumberToObject(o, "shared_abort_linger_failures", shared_vmess_abort_linger_failures());
#if CONFIG_PROXY_SHARED_MEMORY_PRESSURE_TEST
    cJSON_AddBoolToObject(o, "shared_memory_pressure_enabled", true);
#else
    cJSON_AddBoolToObject(o, "shared_memory_pressure_enabled", false);
#endif
    cJSON_AddNumberToObject(o, "shared_claimed_mappings", lwip_redirect_claimed_count());
    cJSON_AddNumberToObject(o, "shared_mapping_full_events", lwip_redirect_full_count());
    cJSON_AddNumberToObject(o, "shared_mapping_reject_queued", lwip_redirect_reject_sent_count());
    cJSON_AddNumberToObject(o, "shared_mapping_reject_errors", lwip_redirect_reject_error_count());
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
    cJSON_AddNumberToObject(o,"shared_unclaimed_mappings",lwip_redirect_unclaimed_count());
    cJSON_AddNumberToObject(o,"shared_retired_mappings",lwip_redirect_retired_count());
    const char *names[]={"pcb_active","pcb_time_wait","pcb_bound","pcb_listen","pcb_snapshot_seq","pool_trim_freed","pool_used_bytes_at_trim","pool_allocations_at_trim","pool_trim_seq","tcp_unsent_segments","tcp_unacked_segments","tcp_send_queue_pbufs"};
    for(unsigned i=0;i<12;i++)cJSON_AddNumberToObject(o,names[i],shared_vmess_diagnostic_value(i));
    const uint32_t dma=MALLOC_CAP_INTERNAL|MALLOC_CAP_DMA|MALLOC_CAP_8BIT;
    cJSON_AddNumberToObject(o,"internal_dma_free",heap_caps_get_free_size(dma));
    cJSON_AddNumberToObject(o,"internal_dma_largest",heap_caps_get_largest_free_block(dma));
    cJSON_AddNumberToObject(o,"task_count",uxTaskGetNumberOfTasks());
#endif
#endif
    cJSON_AddNumberToObject(o, "max_connections", CONFIG_PROXY_MAX_RELAY_CONNECTIONS);
    cJSON_AddNumberToObject(o, "peak_connections", transparent_proxy_peak_active());
    cJSON_AddNumberToObject(o, "capacity_rejections", transparent_proxy_capacity_rejections());
    cJSON_AddNumberToObject(o, "memory_rejections", transparent_proxy_memory_rejections());
    cJSON_AddNumberToObject(o, "allocation_failed_attempts", memory_diagnostics_failed_attempts());
    cJSON_AddNumberToObject(o, "allocation_last_failed_size", memory_diagnostics_last_failed_size());
    cJSON_AddNumberToObject(o, "allocation_last_failed_caps", memory_diagnostics_last_failed_caps());
    const uint32_t internal=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
    cJSON_AddNumberToObject(o, "internal_heap_free", heap_caps_get_free_size(internal));
    cJSON_AddNumberToObject(o, "internal_heap_minimum", heap_caps_get_minimum_free_size(internal));
#if CONFIG_PROXY_QEMU_OPENETH
    /* This QEMU version faults while walking the internal heap, including
     * heap_caps_check_integrity_all before any relay is started. */
    cJSON_AddNullToObject(o, "internal_heap_largest");
#else
    cJSON_AddNumberToObject(o, "internal_heap_largest", heap_caps_get_largest_free_block(internal));
#endif
    cJSON_AddNumberToObject(o, "idle_timeout_seconds", CONFIG_PROXY_RELAY_IDLE_SECONDS);
    cJSON_AddNumberToObject(o, "free_heap", esp_get_free_heap_size()); return json_send(r, o);
}
static esp_err_t device_get(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    cJSON *o=cJSON_CreateObject(); if (!o) return ESP_ERR_NO_MEM;
    esp_chip_info_t info; esp_chip_info(&info);
    uint32_t flash_size=0; (void)esp_flash_get_size(NULL,&flash_size);
    size_t psram_size=0;
#if CONFIG_SPIRAM
    psram_size=esp_psram_get_size();
#endif
    cJSON_AddStringToObject(o,"firmware_version",esp_app_get_description()->version);
    cJSON_AddStringToObject(o,"chip",CONFIG_IDF_TARGET);
    cJSON_AddNumberToObject(o,"cpu_cores",info.cores);
    cJSON_AddNumberToObject(o,"cpu_mhz",CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    cJSON_AddNumberToObject(o,"flash_bytes",flash_size);
    cJSON_AddNumberToObject(o,"psram_bytes",psram_size);
    cJSON_AddStringToObject(o,"idf_version",esp_get_idf_version());
    return json_send(r,o);
}
static bool copy_field(cJSON *o, const char *key, char *out, size_t size) {
    cJSON *v = cJSON_GetObjectItemCaseSensitive(o, key);
    if (!cJSON_IsString(v) || strlen(v->valuestring) >= size) return false;
    strcpy(out, v->valuestring); return true;
}
/* Settings are a flat object of strings and a number. Reject nested values
 * before invoking cJSON so untrusted input cannot exhaust the HTTP task's
 * stack in its recursive parser. Also reject NUL escapes because cJSON uses
 * C strings and would otherwise expose only the prefix. */
static bool json_flat_without_nul(const char *body, size_t len) {
    bool in_string=false, object_seen=false, object_closed=false;
    if (memchr(body,0,len)) return false;
    for (size_t i=0;i<len;i++) {
        unsigned char c=(unsigned char)body[i];
        if (!in_string) {
            if (c=='"') in_string=true;
            else if (c=='[' || c==']') return false;
            else if (c=='{') { if (object_seen) return false; object_seen=true; }
            else if (c=='}') { if (!object_seen || object_closed) return false; object_closed=true; }
            continue;
        }
        if (c=='"') { in_string=false; continue; }
        if (c=='\\' && ++i<len && body[i]=='u' && i+4<len &&
            body[i+1]=='0' && body[i+2]=='0' && body[i+3]=='0' && body[i+4]=='0') return false;
    }
    return true;
}
static bool unique_object_keys(const cJSON *o) {
    if (!cJSON_IsObject(o)) return false;
    for (const cJSON *a=o->child;a;a=a->next)
        for (const cJSON *b=a->next;b;b=b->next)
            if (a->string && b->string && !strcmp(a->string,b->string)) return false;
    return true;
}
static void restart_task(void *p) { (void)p; vTaskDelay(pdMS_TO_TICKS(1000)); esp_restart(); }
static bool json_content_type(httpd_req_t *r) {
    char value[128];
    size_t n=httpd_req_get_hdr_value_len(r,"Content-Type");
    if (!n || n>=sizeof(value) || httpd_req_get_hdr_value_str(r,"Content-Type",value,sizeof(value))!=ESP_OK) return false;
    const char *p=value;while (*p==' ' || *p=='\t') p++;
    static const char media[]="application/json";
    if (strncasecmp(p,media,sizeof(media)-1)) return false;
    p+=sizeof(media)-1;while (*p==' ' || *p=='\t') p++;
    return !*p || *p==';';
}
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
esp_err_t wifi_inject_start(void);
#if CONFIG_PROXY_HEAP_FORENSICS
static esp_err_t test_heap_trace(httpd_req_t *r) {
    if(!allow_management(r))return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if(memory_diagnostics_trace_start()!=ESP_OK)return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Trace unavailable");
    memory_diagnostics_checkpoint("trace_started",false);
    return httpd_resp_sendstr(r,"Heap trace started");
}
static esp_err_t test_heap_check(httpd_req_t *r) {
    if(!allow_management(r))return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if(!heap_caps_check_integrity_all(true))return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Heap integrity failed");
    return httpd_resp_sendstr(r,"Heap integrity OK");
}
#endif
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
static esp_err_t test_memory_diagnostic(httpd_req_t *r) {
    if(!allow_management(r))return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    char query[24]={0},value[4]={0};bool trim=false;
    if(httpd_req_get_url_query_str(r,query,sizeof(query))==ESP_OK &&
       httpd_query_key_value(query,"trim",value,sizeof(value))==ESP_OK) {
        if(strcmp(value,"0") && strcmp(value,"1"))return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Invalid trim");
        trim=value[0]=='1';
    }
    if(shared_vmess_diagnostic_request(trim))return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Diagnostic busy");
    return httpd_resp_sendstr(r,"Diagnostic queued");
}
#endif
static esp_err_t test_button(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    char query[32],value[4];
    if (httpd_req_get_url_query_str(r,query,sizeof(query))!=ESP_OK || httpd_query_key_value(query,"pressed",value,sizeof(value))!=ESP_OK || (strcmp(value,"0") && strcmp(value,"1"))) return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Invalid button event");
    boot_button_test_event(value[0]=='1');
    return httpd_resp_sendstr(r,"OK");
}
static esp_err_t test_bridge_start(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (wifi_inject_start()!=ESP_OK) return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Could not start bridge");
    return httpd_resp_sendstr(r,"Bridge starting");
}
static esp_err_t test_wifi_cycle(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (wifi_manager_test_cycle_sta()!=ESP_OK) return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Could not cycle STA");
    return httpd_resp_sendstr(r,"Cycling STA");
}
#endif
static esp_err_t config_post(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (!json_content_type(r)) return httpd_resp_send_err(r,HTTPD_400_BAD_REQUEST,"Content-Type must be application/json");
    if (r->content_len <= 0 || r->content_len > 4096) return httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST, "Invalid length");
    char *body = malloc(r->content_len + 1); if (!body) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
    int pos = 0, n; while (pos < r->content_len) { n = httpd_req_recv(r, body + pos, r->content_len - pos); if (n <= 0) { free(body); return ESP_FAIL; } pos += n; }
    body[pos] = 0;
    cJSON *o = json_flat_without_nul(body,pos) ? cJSON_ParseWithLengthOpts(body,pos+1,NULL,1) : NULL;
    free(body);
    if (!o || !unique_object_keys(o)) { cJSON_Delete(o); return httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST, "Invalid or ambiguous JSON"); }
    proxy_settings_t next = *config;
#define COPY(k) copy_field(o, #k, next.k, sizeof(next.k))
    bool ok = COPY(sta_ssid) && COPY(ap_ssid) && COPY(address) && COPY(transport) && COPY(path) && COPY(host);
    /* Omitted secret fields retain their values; an explicit empty string can
     * clear the upstream password for an open network. */
    if (cJSON_GetObjectItemCaseSensitive(o,"sta_password")) ok=ok && COPY(sta_password);
    if (cJSON_GetObjectItemCaseSensitive(o,"ap_password")) ok=ok && COPY(ap_password);
    if (cJSON_GetObjectItemCaseSensitive(o,"uuid")) ok=ok && COPY(uuid);
#undef COPY
    cJSON *p = cJSON_GetObjectItemCaseSensitive(o, "port");
    ok = ok && cJSON_IsNumber(p) && p->valuedouble >= 0 && p->valuedouble <= 65535 && p->valuedouble == (int)p->valuedouble;
    if (ok) next.port = (unsigned short)p->valueint;
    ok = ok && next.ap_ssid[0] && settings_wifi_password_valid(next.ap_password, true)
        && settings_wifi_password_valid(next.sta_password, true);
    const char *node_error=ok ? settings_node_error(&next,false) : NULL;
    cJSON_Delete(o);
    if (!ok) return httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST, "Invalid configuration");
    if (node_error) return httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST, node_error);
    if (settings_save(&next) != ESP_OK) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "NVS save failed");
    if (xTaskCreate(restart_task, "restart", 2048, NULL, 2, NULL) != pdPASS) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "Saved; restart manually");
    return httpd_resp_sendstr(r, "Saved; restarting");
}
esp_err_t web_config_start(proxy_settings_t *s) {
    config = s; httpd_config_t hc = HTTPD_DEFAULT_CONFIG(); hc.core_id = 0;
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    hc.max_uri_handlers=11;
#endif
    httpd_handle_t h = NULL; esp_err_t e = httpd_start(&h, &hc); if (e != ESP_OK) return e;
    httpd_uri_t uris[] = {{.uri="/", .method=HTTP_GET, .handler=index_get}, {.uri="/api/config", .method=HTTP_GET, .handler=config_get}, {.uri="/api/config", .method=HTTP_POST, .handler=config_post}, {.uri="/api/status", .method=HTTP_GET, .handler=status_get}, {.uri="/api/device", .method=HTTP_GET, .handler=device_get}};
    for (size_t i = 0; i < sizeof(uris)/sizeof(uris[0]); i++) { e = httpd_register_uri_handler(h, &uris[i]); if (e != ESP_OK) { httpd_stop(h); return e; } }
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
#if CONFIG_PROXY_HEAP_FORENSICS
    httpd_uri_t trace_uri={.uri="/api/test/heap-trace",.method=HTTP_POST,.handler=test_heap_trace};
    e=httpd_register_uri_handler(h,&trace_uri);if(e!=ESP_OK) { httpd_stop(h);return e; }
    httpd_uri_t check_uri={.uri="/api/test/heap-check",.method=HTTP_POST,.handler=test_heap_check};
    e=httpd_register_uri_handler(h,&check_uri);if(e!=ESP_OK) { httpd_stop(h);return e; }
#endif
#if CONFIG_PROXY_SHARED_PCB_DIAGNOSTICS
    httpd_uri_t memory_uri={.uri="/api/test/memory",.method=HTTP_POST,.handler=test_memory_diagnostic};
    e=httpd_register_uri_handler(h,&memory_uri);if(e!=ESP_OK) { httpd_stop(h);return e; }
#endif
    httpd_uri_t button_uri={.uri="/api/test/button",.method=HTTP_POST,.handler=test_button};
    e=httpd_register_uri_handler(h,&button_uri);if (e!=ESP_OK) { httpd_stop(h);return e; }
    httpd_uri_t test_uri={.uri="/api/test/wifi-cycle",.method=HTTP_POST,.handler=test_wifi_cycle};
    e=httpd_register_uri_handler(h,&test_uri);if (e!=ESP_OK) { httpd_stop(h);return e; }
    httpd_uri_t bridge_uri={.uri="/api/test/bridge-start",.method=HTTP_POST,.handler=test_bridge_start};
    e=httpd_register_uri_handler(h,&bridge_uri);if (e!=ESP_OK) { httpd_stop(h);return e; }
#endif
    return ESP_OK;
}
