#include "sdkconfig.h"
#if !CONFIG_PROXY_QEMU_OPENETH
#if !CONFIG_LWIP_DHCPS_ADD_DNS
#error "SoftAP DHCP must advertise the AP address as a DNS server"
#endif
#include "wifi_manager.h"
#include "gateway.h"
#include "subnet_utils.h"
#include <string.h>
#include "esp_event.h"
#include "esp_wifi.h"
#include "esp_log.h"
#include "esp_netif_sntp.h"
#include <stdatomic.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
static esp_netif_t *sta, *ap_netif;
static atomic_bool connected, synced, subnet_conflict;
static void clock_sync(struct timeval *tv) { (void)tv; synced=true; }
static atomic_bool connect_sta;
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
static atomic_bool test_cycling;
extern uint8_t *esp_wifi_ap_get_prof_pmk_internal(void);
static void test_ap_pmk(const proxy_settings_t *s) {
    if (!s || strlen(s->ap_password)!=64 || !settings_wifi_password_valid(s->ap_password,false)) return;
    const uint8_t *pmk=esp_wifi_ap_get_prof_pmk_internal();bool match=pmk!=NULL;
    for (unsigned i=0;match && i<32;i++) {
        unsigned char a=s->ap_password[2*i],b=s->ap_password[2*i+1];
        unsigned hi=a<='9'?a-'0':(a|32)-'a'+10,lo=b<='9'?b-'0':(b|32)-'a'+10;
        match=pmk[i]==((hi<<4)|lo);
    }
    ESP_LOGI("wifi_test","AP 64-hex key equals raw PMK: %s",match?"yes":"no");
}
static void test_cycle_task(void *arg) {
    (void)arg;esp_wifi_disconnect();test_cycling=false;
    vTaskDelete(NULL);
}
esp_err_t wifi_manager_test_cycle_sta(void) {
    if (!connect_sta || !connected || atomic_exchange(&test_cycling,true)) return ESP_ERR_INVALID_STATE;
    if (xTaskCreatePinnedToCore(test_cycle_task,"wifi_test_cycle",3072,NULL,5,NULL,1)!=pdPASS) { test_cycling=false;return ESP_ERR_NO_MEM; }
    return ESP_OK;
}
#endif
static void events(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg; (void)data;
#if CONFIG_PROXY_WIFI_INJECT_SELFTEST
    if (base==WIFI_EVENT && id==WIFI_EVENT_AP_START) test_ap_pmk((const proxy_settings_t *)arg);
#endif
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START && connect_sta) esp_wifi_connect();
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        connected=false;
        gateway_network_changed();
        ESP_LOGI("wifi_manager","STA disconnected");
        if (connect_sta && !subnet_conflict) esp_wifi_connect();
    }
    if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        esp_netif_ip_info_t upstream={0}, downstream={0};
        if (esp_netif_get_ip_info(sta,&upstream)==ESP_OK && esp_netif_get_ip_info(ap_netif,&downstream)==ESP_OK &&
            subnet_overlaps(upstream.ip.addr,upstream.netmask.addr,downstream.ip.addr,downstream.netmask.addr)) {
            subnet_conflict=true;connected=false;
            ESP_LOGE("wifi_manager","upstream subnet overlaps AP; disconnecting STA to preserve management");
            esp_wifi_disconnect();
        } else { gateway_network_changed();connected=true;esp_netif_sntp_start(); }
    }
    if (base == IP_EVENT && id == IP_EVENT_STA_LOST_IP) { connected=false;gateway_network_changed(); }
}
esp_netif_t *wifi_manager_sta(void) { return sta; }
esp_netif_t *wifi_manager_ap(void) { return ap_netif; }
bool wifi_manager_connected(void) { return connected; }
bool wifi_manager_time_synced(void) { return synced; }
bool wifi_manager_subnet_conflict(void) { return subnet_conflict; }
esp_err_t wifi_manager_start(const proxy_settings_t *s) {
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    sta = esp_netif_create_default_wifi_sta();
    ap_netif=esp_netif_create_default_wifi_ap();
    if (!sta || !ap_netif) return ESP_FAIL;
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, events, (void *)s));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, events, NULL));
#if CONFIG_LWIP_SNTP_MAX_SERVERS < 3
#error "Configure at least three SNTP servers for clock bootstrap failover"
#endif
#if CONFIG_PROXY_TEST_SNTP_FAILOVER
    /* Two TEST-NET destinations are unresponsive; the third is the fixture. */
    esp_sntp_config_t sntp=ESP_NETIF_SNTP_DEFAULT_CONFIG_MULTIPLE(3,ESP_SNTP_SERVER_LIST("192.0.2.1","198.51.100.1","10.0.2.1"));
#elif CONFIG_PROXY_TEST_LOCAL_SNTP
    esp_sntp_config_t sntp=ESP_NETIF_SNTP_DEFAULT_CONFIG("10.0.2.1");
#else
    /* Numeric final fallback still works when upstream DNS is unavailable. */
    esp_sntp_config_t sntp=ESP_NETIF_SNTP_DEFAULT_CONFIG_MULTIPLE(3,ESP_SNTP_SERVER_LIST("pool.ntp.org","time.google.com","162.159.200.1"));
#endif
    sntp.start=false; sntp.sync_cb=clock_sync;
    ESP_ERROR_CHECK(esp_netif_sntp_init(&sntp));
    wifi_config_t ap = {0}, station = {0};
    memcpy(ap.ap.ssid, s->ap_ssid, strlen(s->ap_ssid));
    ap.ap.ssid_len = strlen(s->ap_ssid);
    memcpy(ap.ap.password, s->ap_password, strlen(s->ap_password));
    ap.ap.max_connection = 4;
    ap.ap.authmode = s->ap_password[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    memcpy(station.sta.ssid, s->sta_ssid, strlen(s->sta_ssid));
    memcpy(station.sta.password, s->sta_password, strlen(s->sta_password));
    connect_sta = s->sta_ssid[0] != 0;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
    if (connect_sta) {
        esp_err_t e = esp_wifi_set_config(WIFI_IF_STA, &station);
        if (e != ESP_OK) {
            ESP_LOGW("wifi_manager", "STA configuration rejected (%s); provisioning AP remains available", esp_err_to_name(e));
            connect_sta = false;
        }
    }
    return esp_wifi_start();
}

#endif
