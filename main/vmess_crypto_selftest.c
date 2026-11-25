#include "sdkconfig.h"
#if CONFIG_PROXY_CRYPTO_SELFTEST
#include <stdio.h>
#include <string.h>
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "vmess_crypto.h"
#include "vmess_client.h"
static void hex(const char *label, const uint8_t *p, size_t n) {
    printf("%s=", label); for (size_t i=0; i<n; i++) printf("%02x", p[i]); printf("\n");
}
static void selftest(void *arg) {
    (void)arg;
    const char *p1="Demo Path for KDF Value Test", *p2="Demo Path for KDF Value Test2", *p3="Demo Path for KDF Value Test3";
    const vmess_slice_t path[] = {{(const uint8_t*)p1,strlen(p1)}, {(const uint8_t*)p2,strlen(p2)}, {(const uint8_t*)p3,strlen(p3)}};
    static const uint8_t expected[] = {0x53,0xe9,0xd7,0xe1,0xbd,0x7b,0xd2,0x50,0x22,0xb7,0x1e,0xad,0x07,0xd8,0xa5,0x96,0xef,0xc8,0xa8,0x45,0xc7,0x88,0x86,0x52,0xfd,0x68,0x4b,0x49,0x03,0xdc,0x88,0x92};
    const char *keystr = "Demo Key for KDF Value Test";
    uint8_t hash[32], uuid[16], key[16], random[4] = {0x10,0x11,0x12,0x13}, conn[8], iv[16], output[128], clear[128]; size_t n, m;
    for (int i=0; i<16; i++) { uuid[i]=i; iv[i]=0xa0+i; }
    for (int i=0; i<8; i++) conn[i]=0x20+i;
    if (vmess_kdf((const uint8_t*)keystr, strlen(keystr), path, 3, hash) || memcmp(hash, expected, 32)) goto fail;
    if (vmess_cmd_key(uuid, key)) goto fail;
    uint8_t body_key[16], request[64]; size_t request_len;
    const uint8_t address[4] = {203,0,113,7};
    for (int i=0; i<16; i++) body_key[i] = 0x40+i;
    if (vmess_request_ipv4(body_key, iv, 0x23, address, 443, request, sizeof(request), &request_len)) goto fail;
    if (vmess_seal_header(key, 1700000000, random, conn, request, request_len, output, sizeof(output), &n)) goto fail;
    hex("VMESS_HEADER", output, n);
    const uint8_t body[] = "hello vmess";
    if (vmess_seal_chunk(key, iv, 7, body, sizeof(body)-1, output, sizeof(output), &n)) goto fail;
    hex("VMESS_CHUNK", output, n);
    if (vmess_open_chunk(key, iv, 7, output, n, clear, sizeof(clear), &m) || m != sizeof(body)-1 || memcmp(clear, body, m)) goto fail;
    if (vmess_open_chunk(key, iv, 7, output, n, output+2, sizeof(output)-2, &m) || m != sizeof(body)-1 || memcmp(output+2, body, m)) goto fail;
    if (vmess_seal_chunk(key, iv, 7, body, sizeof(body)-1, output, sizeof(output), &n)) goto fail;
    output[n-1] ^= 1;
    if (!vmess_open_chunk(key, iv, 7, output, n, clear, sizeof(clear), &m)) goto fail;
    if (!vmess_open_chunk(key, iv, 7, output, n, output+2, sizeof(output)-2, &m)) goto fail;
    for (size_t i=0;i<sizeof(body)-1;i++) if (output[2+i]) goto fail;
    static const uint8_t response[] = {0x9d,0x20,0xaf,0x8d,0x9f,0x26,0x38,0xf3,0x4b,0xa1,0x98,0x4f,0x14,0xa0,0x48,0x88,0x07,0x57,0x56,0xa3,0xc2,0x7e,0x13,0x35,0xf0,0xb0,0x91,0x69,0x8a,0xfe,0x90,0x0c,0x9e,0x49,0xdc,0xb8,0xba,0xb1};
    if (vmess_open_response_header(body_key, iv, 0x23, response, sizeof(response), clear, sizeof(clear), &m) || m != 4 || memcmp(clear, "\x23\x00\x00\x00", 4)) goto fail;
    if (!vmess_open_response_header(body_key, iv, 0x24, response, sizeof(response), clear, sizeof(clear), &m)) goto fail;
    if (!vmess_client_counter_selftest() || !vmess_client_idle_selftest()) goto fail;
    ESP_LOGI("vmess_crypto_test", "PASS: KDF, AEAD, tamper rejection, single 2048-byte chunk, counter exhaustion, authenticated EOF and TCP activity timeout");
    vTaskDelete(NULL); return;
fail:
    ESP_LOGE("vmess_crypto_test", "FAIL"); vTaskDelete(NULL);
}
void vmess_crypto_selftest_start(void) { xTaskCreatePinnedToCore(selftest, "crypto_test", 8192, NULL, 5, NULL, 1); }
#endif
