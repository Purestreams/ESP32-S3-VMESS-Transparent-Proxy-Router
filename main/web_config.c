#include "web_config.h"
#include "wifi_manager.h"
#include "gateway.h"
#include "dns_resolver.h"
#include "transparent_proxy.h"
#include "sdkconfig.h"
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include "cJSON.h"
#include "esp_http_server.h"
#include "esp_system.h"
#include "esp_random.h"
#include "nvs.h"
#include "mbedtls/sha256.h"
#include "mbedtls/base64.h"
#include "mbedtls/platform_util.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

static proxy_settings_t *config;
static unsigned char admin_hash[32];
/* The initial password is generated once per device and printed only after it
 * has been committed. NVS errors fail closed rather than resetting credentials. */
static esp_err_t admin_init(void) {
    nvs_handle_t h; esp_err_t e=nvs_open("web_admin",NVS_READWRITE,&h);
    if (e!=ESP_OK) return e;
    size_t n=sizeof(admin_hash); e=nvs_get_blob(h,"hash",admin_hash,&n);
    if (e==ESP_ERR_NVS_NOT_FOUND) {
        unsigned char random[16]; char password[33];
        esp_fill_random(random,sizeof(random));
        for (size_t i=0;i<sizeof(random);i++) snprintf(password+i*2,3,"%02x",random[i]);
        mbedtls_platform_zeroize(random,sizeof(random));
        if (mbedtls_sha256((unsigned char*)password,32,admin_hash,0)) e=ESP_FAIL;
        else if ((e=nvs_set_blob(h,"hash",admin_hash,sizeof(admin_hash)))==ESP_OK && (e=nvs_commit(h))==ESP_OK)
            printf("web_admin_initial=admin:%s\n",password);
        mbedtls_platform_zeroize(password,sizeof(password));
    } else if (e==ESP_OK && n!=sizeof(admin_hash)) e=ESP_ERR_NVS_INVALID_LENGTH;
    nvs_close(h); return e;
}
static bool admin_authorized(httpd_req_t *r) {
    char hdr[160]; unsigned char decoded[110],hash[32]={0}; size_t out=0;
    size_t n=httpd_req_get_hdr_value_len(r,"Authorization");
    if (!n || n>=sizeof(hdr) || httpd_req_get_hdr_value_str(r,"Authorization",hdr,sizeof(hdr))!=ESP_OK ||
        strncmp(hdr,"Basic ",6) || mbedtls_base64_decode(decoded,sizeof(decoded),&out,(unsigned char*)hdr+6,n-6) ||
        out<7 || out>70 || memcmp(decoded,"admin:",6)) return false;
    bool ok=mbedtls_sha256(decoded+6,out-6,hash,0)==0;
    unsigned diff=0; for (size_t i=0;i<sizeof(hash);i++) diff|=hash[i]^admin_hash[i];
    mbedtls_platform_zeroize(decoded,sizeof(decoded)); mbedtls_platform_zeroize(hash,sizeof(hash));
    mbedtls_platform_zeroize(hdr,sizeof(hdr)); return ok && !diff;
}
static esp_err_t admin_challenge(httpd_req_t *r) {
    httpd_resp_set_status(r,"401 Unauthorized");
    httpd_resp_set_hdr(r,"WWW-Authenticate","Basic realm=\"ESP32 Proxy\"");
    httpd_resp_set_hdr(r,"Cache-Control","no-store");
    return httpd_resp_sendstr(r,"Authentication required");
}
static const char page[] = "<!doctype html><meta charset=utf-8><title>ESP32 Proxy setup</title>"
"<h1>ESP32 Proxy setup</h1><p>Secret fields left blank retain their current values. HTTP is not encrypted; use a trusted network.</p><p>For a WPA2/WPA3 upstream, use its passphrase. A 64-character hexadecimal WPA2 key may require the WPA2-only firmware profile.</p>"
"<form id=f></form><label><input type=checkbox id=opensta> Upstream Wi-Fi is open (clear saved STA password)</label><br><button onclick=save()>Save and restart</button><pre id=status></pre>"
"<script>let keys=['sta_ssid','sta_password','ap_ssid','ap_password','address','port','uuid','transport','path','host'];"
"const form=document.getElementById('f'),state=document.getElementById('status');"
"async function refresh(){try{let r=await fetch('/api/status',{cache:'no-store'});if(!r.ok)throw Error();state.textContent=JSON.stringify(await r.json(),null,2)}catch(e){state.textContent='Status unavailable'}finally{setTimeout(refresh,3000)}}"
"async function init(){try{let r=await fetch('/api/config',{cache:'no-store'});if(!r.ok)throw Error();let c=await r.json();for(let k of keys){let l=document.createElement('label');l.textContent=k+' ';let i=document.createElement('input');i.name=k;i.value=c[k]==null?'':c[k];if(k.includes('password')||k==='uuid'){i.type='password';i.placeholder=c[k+'_set']?'Leave blank to keep current value':'Not set'}l.append(i,document.createElement('br'));form.append(l)}await refresh()}catch(e){state.textContent='Configuration unavailable'}}"
"async function save(){try{let c=Object.fromEntries(new FormData(form));for(let k of ['sta_password','ap_password','uuid'])if(!c[k])delete c[k];if(document.getElementById('opensta').checked)c.sta_password='';c.port=Number(c.port);let r=await fetch('/api/config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(c)});alert(await r.text())}catch(e){alert('Save failed')}}init()</script>";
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
    if (!admin_authorized(r)) return admin_challenge(r);
    httpd_resp_set_type(r, "text/html; charset=utf-8"); return httpd_resp_sendstr(r, page); }
static esp_err_t json_send(httpd_req_t *r, cJSON *o) {
    char *out = cJSON_PrintUnformatted(o); cJSON_Delete(o);
    if (!out) return httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "Out of memory");
    httpd_resp_set_type(r, "application/json"); esp_err_t e = httpd_resp_sendstr(r, out); free(out); return e;
}
static esp_err_t config_get(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (!admin_authorized(r)) return admin_challenge(r);
    cJSON *o = cJSON_CreateObject(); if (!o) return ESP_ERR_NO_MEM;
#define ADD(k) cJSON_AddStringToObject(o, #k, config->k)
    ADD(sta_ssid); ADD(ap_ssid); ADD(address); ADD(transport); ADD(path); ADD(host);
    cJSON_AddBoolToObject(o,"sta_password_set",config->sta_password[0]!=0);
    cJSON_AddBoolToObject(o,"ap_password_set",config->ap_password[0]!=0);
    cJSON_AddBoolToObject(o,"uuid_set",config->uuid[0]!=0);
#undef ADD
    cJSON_AddNumberToObject(o, "port", config->port); return json_send(r, o);
}
static esp_err_t status_get(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (!admin_authorized(r)) return admin_challenge(r);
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
    cJSON_AddNumberToObject(o, "forwarded_connections", transparent_proxy_forwarded());
    cJSON_AddNumberToObject(o, "active_connections", transparent_proxy_active());
    cJSON_AddNumberToObject(o, "max_connections", CONFIG_PROXY_MAX_RELAY_CONNECTIONS);
    cJSON_AddNumberToObject(o, "idle_timeout_seconds", CONFIG_PROXY_RELAY_IDLE_SECONDS);
    cJSON_AddNumberToObject(o, "free_heap", esp_get_free_heap_size()); return json_send(r, o);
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
static esp_err_t test_bridge_start(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (!admin_authorized(r)) return admin_challenge(r);
    if (wifi_inject_start()!=ESP_OK) return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Could not start bridge");
    return httpd_resp_sendstr(r,"Bridge starting");
}
static esp_err_t test_wifi_cycle(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (!admin_authorized(r)) return admin_challenge(r);
    if (wifi_manager_test_cycle_sta()!=ESP_OK) return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Could not cycle STA");
    return httpd_resp_sendstr(r,"Cycling STA");
}
#endif
static esp_err_t config_post(httpd_req_t *r) {
    if (!allow_management(r)) return httpd_resp_send_err(r,HTTPD_403_FORBIDDEN,"AP only");
    if (!admin_authorized(r)) return admin_challenge(r);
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
    ok = ok && next.ap_ssid[0] && settings_wifi_password_valid(next.ap_password, false)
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
    esp_err_t auth=admin_init(); if (auth!=ESP_OK) return auth;
    config = s; httpd_config_t hc = HTTPD_DEFAULT_CONFIG(); hc.core_id = 0;
    httpd_handle_t h = NULL; esp_err_t e = httpd_start(&h, &hc); if (e != ESP_OK) return e;
    httpd_uri_t uris[] = {{.uri="/", .method=HTTP_GET, .handler=index_get}, {.uri="/api/config", .method=HTTP_GET, .handler=config_get}, {.uri="/api/config", .method=HTTP_POST, .handler=config_post}, {.uri="/api/status", .method=HTTP_GET, .handler=status_get}};
    for (size_t i = 0; i < sizeof(uris)/sizeof(uris[0]); i++) { e = httpd_register_uri_handler(h, &uris[i]); if (e != ESP_OK) { httpd_stop(h); return e; } }
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    httpd_uri_t test_uri={.uri="/api/test/wifi-cycle",.method=HTTP_POST,.handler=test_wifi_cycle};
    e=httpd_register_uri_handler(h,&test_uri);if (e!=ESP_OK) { httpd_stop(h);return e; }
    httpd_uri_t bridge_uri={.uri="/api/test/bridge-start",.method=HTTP_POST,.handler=test_bridge_start};
    e=httpd_register_uri_handler(h,&bridge_uri);if (e!=ESP_OK) { httpd_stop(h);return e; }
#endif
    return ESP_OK;
}
