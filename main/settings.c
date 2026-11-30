#include "settings.h"
#include <string.h>
#include <ctype.h>
#include "nvs.h"
#include "esp_random.h"
#include "esp_mac.h"
#include <stdio.h>

bool settings_wifi_password_valid(const char *password, bool allow_empty) {
    size_t n = strlen(password);
    if (!n) return allow_empty;
    if (n >= 8 && n <= 63) return true;
    if (n != 64) return false;
    for (size_t i = 0; i < n; ++i)
        if (!isxdigit((unsigned char)password[i])) return false;
    return true;
}

static bool uuid_valid(const char *s) {
    if (strlen(s)!=36) return false;
    for (int i=0;i<36;i++) {
        if (i==8 || i==13 || i==18 || i==23) { if (s[i]!='-') return false; }
        else if (!isxdigit((unsigned char)s[i])) return false;
    }
    return true;
}
static bool safe_ws_field(const char *s) {
    for (;*s;s++) if ((unsigned char)*s<=0x20 || (unsigned char)*s>=0x7f) return false;
    return true;
}
const char *settings_node_error(const proxy_settings_t *s, bool require_node) {
    if (!s) return "Missing configuration";
    if (strcmp(s->transport,"tcp") && strcmp(s->transport,"ws")) return "Transport must be tcp or ws";
    if (s->path[0]!='/' || !safe_ws_field(s->path)) return "WebSocket path must start with / and contain no spaces or control characters";
    if (!safe_ws_field(s->host)) return "Invalid WebSocket Host";
    bool has_node=s->address[0] || s->port || s->uuid[0];
    if (!has_node && !require_node) return NULL;
    if (!s->address[0] || !s->port || !s->uuid[0]) return "Node address, port and UUID are all required";
    for (const unsigned char *p=(const unsigned char *)s->address;*p;p++) {
        if (!((*p>='a' && *p<='z') || (*p>='A' && *p<='Z') || (*p>='0' && *p<='9') || *p=='.' || *p=='-' || *p=='_')) return "Invalid node address";
    }
    if (!uuid_valid(s->uuid)) return "Invalid UUID";
    return NULL;
}

static esp_err_t default_ap_name(nvs_handle_t h,char out[33]) {
    char suffix[9]={0}; size_t n=sizeof(suffix);
    esp_err_t e=nvs_get_str(h,"ap_suffix",suffix,&n);
    bool valid=e==ESP_OK && n==sizeof(suffix);
    for (size_t i=0;valid && i<8;i++) valid=suffix[i]>='A' && suffix[i]<='Z';
    if (!valid) {
        if (e!=ESP_OK && e!=ESP_ERR_NVS_NOT_FOUND && e!=ESP_ERR_NVS_INVALID_LENGTH) return e;
        uint8_t random[8],mac[6]={0};esp_fill_random(random,sizeof(random));(void)esp_read_mac(mac,ESP_MAC_WIFI_SOFTAP);
        for (size_t i=0;i<8;i++) suffix[i]='A'+((unsigned)random[i]+mac[i%6])%26;
        suffix[8]=0;
        if ((e=nvs_set_str(h,"ap_suffix",suffix))!=ESP_OK || (e=nvs_commit(h))!=ESP_OK) return e;
    }
    snprintf(out,33,"ESP32-Proxy-%s",suffix);return ESP_OK;
}
esp_err_t settings_load(proxy_settings_t *s) {
    memset(s, 0, sizeof(*s));
    strcpy(s->transport, "tcp");
    strcpy(s->path, "/");
    nvs_handle_t h;
    esp_err_t e=nvs_open("proxy",NVS_READWRITE,&h);
    if (e != ESP_OK) return e;
    e=default_ap_name(h,s->ap_ssid);
    if (e!=ESP_OK) { nvs_close(h);return e; }
    size_t n = sizeof(*s);
    proxy_settings_t stored;
    e = nvs_get_blob(h, "config", &stored, &n);
    nvs_close(h);
    if (e == ESP_OK && n == sizeof(stored)) {
#define TERMINATE(k) stored.k[sizeof(stored.k)-1] = '\0'
        TERMINATE(sta_ssid); TERMINATE(sta_password); TERMINATE(ap_ssid); TERMINATE(ap_password);
        TERMINATE(address); TERMINATE(uuid); TERMINATE(transport); TERMINATE(path); TERMINATE(host);
#undef TERMINATE
        if (!stored.ap_ssid[0] || !settings_wifi_password_valid(stored.ap_password, true)) {
            strcpy(stored.ap_ssid, s->ap_ssid);
            strcpy(stored.ap_password, s->ap_password);
        }
        if (!settings_wifi_password_valid(stored.sta_password, true)) {
            stored.sta_ssid[0] = '\0';
            stored.sta_password[0] = '\0';
        }
        *s = stored;
    } else if (e == ESP_ERR_NVS_NOT_FOUND || e == ESP_ERR_NVS_INVALID_LENGTH || e == ESP_OK) {
        /* Keep the provisioning defaults when a prior record is missing or incompatible. */
        e = ESP_OK;
    }
    return e;
}
esp_err_t settings_save(const proxy_settings_t *s) {
    nvs_handle_t h;
    esp_err_t e = nvs_open("proxy", NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_blob(h, "config", s, sizeof(*s));
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}
