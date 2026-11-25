#include "sdkconfig.h"
#if CONFIG_PROXY_QEMU_OPENETH
#include "wifi_manager.h"
#include "gateway.h"
#include "esp_eth.h"
#include "esp_event.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_log.h"
#include <stdatomic.h>
static esp_netif_t *netif;
static esp_eth_handle_t eth;
static atomic_bool connected;
static void events(void *arg,esp_event_base_t base,int32_t id,void *data) {
    (void)arg; (void)data;
    if (base==IP_EVENT && id==IP_EVENT_ETH_GOT_IP) { gateway_network_changed();connected=true; }
    if (base==ETH_EVENT && id==ETHERNET_EVENT_DISCONNECTED) { connected=false;gateway_network_changed(); }
}
esp_netif_t *wifi_manager_sta(void) { return netif; }
esp_netif_t *wifi_manager_ap(void) { return NULL; }
bool wifi_manager_connected(void) { return connected; }
bool wifi_manager_time_synced(void) { return false; }
bool wifi_manager_subnet_conflict(void) { return false; }
esp_err_t wifi_manager_start(const proxy_settings_t *settings) {
    (void)settings;
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT,IP_EVENT_ETH_GOT_IP,events,NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(ETH_EVENT,ETHERNET_EVENT_DISCONNECTED,events,NULL));
    esp_netif_config_t netif_config = ESP_NETIF_DEFAULT_ETH();
    netif = esp_netif_new(&netif_config);
    if (!netif) return ESP_ERR_NO_MEM;
    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.phy_addr = 1;
    phy_config.reset_gpio_num = -1;
    phy_config.autonego_timeout_ms = 100;
    esp_eth_mac_t *mac = esp_eth_mac_new_openeth(&mac_config);
    esp_eth_phy_t *phy = esp_eth_phy_new_dp83848(&phy_config);
    if (!mac || !phy) return ESP_ERR_NO_MEM;
    esp_eth_config_t config = ETH_DEFAULT_CONFIG(mac, phy);
    ESP_ERROR_CHECK(esp_eth_driver_install(&config, &eth));
    uint8_t address[6];
    ESP_ERROR_CHECK(esp_read_mac(address, ESP_MAC_ETH));
    ESP_ERROR_CHECK(esp_eth_ioctl(eth, ETH_CMD_S_MAC_ADDR, address));
    esp_eth_netif_glue_handle_t glue = esp_eth_new_netif_glue(eth);
    if (!glue) return ESP_ERR_NO_MEM;
    ESP_ERROR_CHECK(esp_netif_attach(netif, glue));
    ESP_LOGW("qemu_network", "QEMU Ethernet replaces Wi-Fi; no SoftAP is emulated");
    return esp_eth_start(eth);
}
#endif
