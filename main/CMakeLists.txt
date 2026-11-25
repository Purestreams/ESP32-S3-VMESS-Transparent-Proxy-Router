idf_component_register(SRCS "main.c" "wifi_manager.c" "qemu_network.c" "web_config.c" "settings.c" "gateway.c" "dns_proxy.c" "transparent_proxy.c" "relay_selftest.c" "network_benchmark.c" "vmess_benchmark.c" "wifi_inject_selftest.c" "ipv4_reassembly.c" "lwip_redirect.c" "lwip_redirect_selftest.c" "vmess_client.c" "vmess_session_selftest.c" "vmess_crypto.c" "vmess_crypto_selftest.c" "ws_transport.c" "ws_selftest.c" INCLUDE_DIRS "." REQUIRES esp_eth esp_wifi esp_event esp_netif esp_http_server nvs_flash json mbedtls esp_timer)
if(CONFIG_PROXY_TEST_MBOX_TRACE)
    target_link_options(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=sys_mbox_trypost")
endif()
