#include "settings.h"
#include <string.h>
#include <ctype.h>
#include "nvs.h"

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

esp_err_t settings_load(proxy_settings_t *s) {
    memset(s, 0, sizeof(*s));
    strcpy(s->ap_ssid, "ESP32-Proxy-AP");
    strcpy(s->ap_password, "configure-me");
    strcpy(s->transport, "tcp");
    strcpy(s->path, "/");
    nvs_handle_t h;
    esp_err_t e = nvs_open("proxy", NVS_READONLY, &h);
    if (e == ESP_ERR_NVS_NOT_FOUND) return ESP_OK;
    if (e != ESP_OK) return e;
    size_t n = sizeof(*s);
    proxy_settings_t stored;
    e = nvs_get_blob(h, "config", &stored, &n);
    nvs_close(h);
    if (e == ESP_OK && n == sizeof(stored)) {
#define TERMINATE(k) stored.k[sizeof(stored.k)-1] = '\0'
        TERMINATE(sta_ssid); TERMINATE(sta_password); TERMINATE(ap_ssid); TERMINATE(ap_password);
        TERMINATE(address); TERMINATE(uuid); TERMINATE(transport); TERMINATE(path); TERMINATE(host);
#undef TERMINATE
        if (!stored.ap_ssid[0] || !settings_wifi_password_valid(stored.ap_password, false)) {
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
