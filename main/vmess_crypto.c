#include "vmess_crypto.h"
#include <string.h>
#include <stdbool.h>
#include "mbedtls/aes.h"
#include "mbedtls/gcm.h"
#include "mbedtls/md5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

/* VMess KDF is recursively nested HMAC, not a chain of HMAC results. */
static int nested_hmac(unsigned level, const vmess_slice_t *keys,
                       const uint8_t *msg, size_t len, uint8_t out[32]) {
    if (!level) return mbedtls_sha256(msg, len, out, 0);
    if (len > 320 || keys[level-1].len > 64) return -1;
    uint8_t buf[384], inner[32];
    memset(buf, 0x36, 64);
    for (size_t i=0; i<keys[level-1].len; i++) buf[i] ^= keys[level-1].data[i];
    memcpy(buf+64, msg, len);
    int r = nested_hmac(level-1, keys, buf, len+64, inner);
    if (!r) {
        memset(buf, 0x5c, 64);
        for (size_t i=0; i<keys[level-1].len; i++) buf[i] ^= keys[level-1].data[i];
        memcpy(buf+64, inner, 32);
        r = nested_hmac(level-1, keys, buf, 96, out);
    }
    mbedtls_platform_zeroize(buf, sizeof(buf));
    mbedtls_platform_zeroize(inner, sizeof(inner));
    return r;
}
int vmess_kdf(const uint8_t *key, size_t key_len, const vmess_slice_t *path,
              size_t count, uint8_t out[32]) {
    static const uint8_t root[] = "VMess AEAD KDF";
    if (!key || !out || key_len > 64 || count > 3 || (count && !path)) return -1;
    vmess_slice_t keys[4] = {{root, sizeof(root)-1}};
    for (size_t i=0; i<count; i++) {
        if ((!path[i].data && path[i].len) || path[i].len > 64) return -1;
        keys[i+1] = path[i];
    }
    return nested_hmac(count+1, keys, key, key_len, out);
}
int vmess_cmd_key(const uint8_t uuid[16], uint8_t out[16]) {
    static const char salt[] = "c48619fe-8f02-49e0-b9e9-edf763e17e21";
    if (!uuid || !out) return -1;
    uint8_t input[16 + sizeof(salt)-1];
    memcpy(input, uuid, 16); memcpy(input+16, salt, sizeof(salt)-1);
    int r = mbedtls_md5(input, sizeof(input), out);
    mbedtls_platform_zeroize(input, sizeof(input)); return r;
}
static uint32_t crc32(const uint8_t *p, size_t n) {
    uint32_t crc = 0xffffffff;
    for (size_t i=0; i<n; i++) { crc ^= p[i]; for (unsigned j=0; j<8; j++) crc = (crc >> 1) ^ (0xedb88320u & -(crc & 1)); }
    return ~crc;
}
static int gcm(bool encrypt, const uint8_t key[16], const uint8_t nonce[12],
               const uint8_t *aad, size_t aad_len, const uint8_t *in, size_t len,
               const uint8_t *tag_in, uint8_t *out, uint8_t *tag_out) {
    mbedtls_gcm_context ctx; mbedtls_gcm_init(&ctx);
    int r = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES, key, 128);
    if (!r && encrypt) r = mbedtls_gcm_crypt_and_tag(&ctx, MBEDTLS_GCM_ENCRYPT, len, nonce, 12, aad, aad_len, in, out, 16, tag_out);
    if (!r && !encrypt) r = mbedtls_gcm_auth_decrypt(&ctx, len, nonce, 12, aad, aad_len, tag_in, 16, in, out);
    mbedtls_gcm_free(&ctx); return r;
}
static int derive(const uint8_t key[16], const char *label, const uint8_t auth[16], const uint8_t nonce[8], uint8_t out[32]) {
    vmess_slice_t path[] = {{(const uint8_t *)label, strlen(label)}, {auth,16}, {nonce,8}};
    return vmess_kdf(key, 16, path, 3, out);
}
int vmess_seal_header(const uint8_t key[16], uint64_t time, const uint8_t random[4],
                      const uint8_t conn[8], const uint8_t *payload, size_t len,
                      uint8_t *out, size_t cap, size_t *out_len) {
    if (!key || !random || !conn || (!payload && len) || !out || !out_len || len > 65535 || cap < len+58) return -1;
    uint8_t id[16], dkey[32], div[32], size[2];
    for (unsigned i=0; i<8; i++) id[i] = time >> (56-8*i);
    memcpy(id+8, random, 4); uint32_t crc = crc32(id, 12);
    for (unsigned i=0; i<4; i++) id[12+i] = crc >> (24-8*i);
    const vmess_slice_t label = {(const uint8_t *)"AES Auth ID Encryption", 22};
    int r = vmess_kdf(key, 16, &label, 1, dkey);
    mbedtls_aes_context aes; mbedtls_aes_init(&aes);
    if (!r) r = mbedtls_aes_setkey_enc(&aes, dkey, 128);
    if (!r) r = mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, id, out);
    mbedtls_aes_free(&aes);
    if (!r) r = derive(key, "VMess Header AEAD Key_Length", out, conn, dkey);
    if (!r) r = derive(key, "VMess Header AEAD Nonce_Length", out, conn, div);
    size[0] = len >> 8; size[1] = len;
    if (!r) r = gcm(true, dkey, div, out, 16, size, 2, NULL, out+16, out+18);
    memcpy(out+34, conn, 8);
    if (!r) r = derive(key, "VMess Header AEAD Key", out, conn, dkey);
    if (!r) r = derive(key, "VMess Header AEAD Nonce", out, conn, div);
    if (!r) r = gcm(true, dkey, div, out, 16, payload, len, NULL, out+42, out+42+len);
    if (!r) *out_len = len+58;
    mbedtls_platform_zeroize(id, sizeof(id)); mbedtls_platform_zeroize(dkey, sizeof(dkey)); mbedtls_platform_zeroize(div, sizeof(div));
    return r;
}
static void chunk_nonce(const uint8_t iv[16], uint16_t counter, uint8_t out[12]) {
    memcpy(out, iv, 12); out[0] = counter >> 8; out[1] = counter;
}
int vmess_seal_chunk(const uint8_t key[16], const uint8_t iv[16], uint16_t counter,
                     const uint8_t *plain, size_t len, uint8_t *out, size_t cap, size_t *out_len) {
    if (!key || !iv || (!plain && len) || !out || !out_len || len > 65519 || cap < len+18) return -1;
    uint8_t nonce[12]; chunk_nonce(iv, counter, nonce); size_t n = len+16;
    out[0] = n >> 8; out[1] = n;
    int r = gcm(true, key, nonce, NULL, 0, plain, len, NULL, out+2, out+2+len);
    if (!r) *out_len = len+18;
    return r;
}
int vmess_open_chunk(const uint8_t key[16], const uint8_t iv[16], uint16_t counter,
                     const uint8_t *frame, size_t len, uint8_t *out, size_t cap, size_t *out_len) {
    if (!key || !iv || !frame || !out || !out_len || len < 18) return -1;
    size_t n = ((size_t)frame[0]<<8)|frame[1]; if (n < 16 || n+2 != len || cap < n-16) return -1;
    uint8_t nonce[12]; chunk_nonce(iv, counter, nonce);
    int r = gcm(false, key, nonce, NULL, 0, frame+2, n-16, frame+len-16, out, NULL);
    if (!r) *out_len = n-16;
    return r;
}
int vmess_request_ipv4(const uint8_t body_key[16], const uint8_t body_iv[16],
                       uint8_t marker, const uint8_t address[4], uint16_t port,
                       uint8_t *out, size_t cap, size_t *out_len) {
    if (!body_key || !body_iv || !address || !port || !out || !out_len || cap < 49) return -1;
    size_t n = 0; out[n++] = 1;
    memcpy(out+n, body_iv, 16); n += 16;
    memcpy(out+n, body_key, 16); n += 16;
    out[n++] = marker;
    out[n++] = 1; /* chunk stream */
    out[n++] = 3; /* AES-128-GCM, no padding */
    out[n++] = 0; /* reserved */
    out[n++] = 1; /* TCP */
    out[n++] = port >> 8; out[n++] = port;
    out[n++] = 1; /* IPv4 */
    memcpy(out+n, address, 4); n += 4;
    uint32_t hash = 2166136261u;
    for (size_t i=0; i<n; i++) { hash ^= out[i]; hash *= 16777619u; }
    for (int i=3; i>=0; i--) out[n++] = hash >> (i*8);
    *out_len = n; return 0;
}
static int response_derive(const uint8_t key[16], const char *label, uint8_t out[32]) {
    const vmess_slice_t path = {(const uint8_t *)label, strlen(label)};
    return vmess_kdf(key, 16, &path, 1, out);
}
int vmess_open_response_header(const uint8_t req_key[16], const uint8_t req_iv[16],
                               uint8_t marker, const uint8_t *wire, size_t len,
                               uint8_t *out, size_t cap, size_t *out_len) {
    if (!req_key || !req_iv || !wire || !out || !out_len || len < 38) return -1;
    uint8_t resp_key[32], resp_iv[32], key[32], nonce[32], size[2]; int r;
    r = mbedtls_sha256(req_key, 16, resp_key, 0);
    if (!r) r = mbedtls_sha256(req_iv, 16, resp_iv, 0);
    if (!r) r = response_derive(resp_key, "AEAD Resp Header Len Key", key);
    if (!r) r = response_derive(resp_iv, "AEAD Resp Header Len IV", nonce);
    if (!r) r = gcm(false, key, nonce, NULL, 0, wire, 2, wire+2, size, NULL);
    size_t n = r ? 0 : ((size_t)size[0]<<8)|size[1];
    if (!r && (n < 4 || n > cap || n+34 != len)) r = -1;
    if (!r) r = response_derive(resp_key, "AEAD Resp Header Key", key);
    if (!r) r = response_derive(resp_iv, "AEAD Resp Header IV", nonce);
    if (!r) r = gcm(false, key, nonce, NULL, 0, wire+18, n, wire+18+n, out, NULL);
    if (!r && (out[0] != marker || ((size_t)out[3] + 4 != n))) r = -1;
    if (!r) *out_len = n;
    mbedtls_platform_zeroize(resp_key, sizeof(resp_key)); mbedtls_platform_zeroize(resp_iv, sizeof(resp_iv));
    mbedtls_platform_zeroize(key, sizeof(key)); mbedtls_platform_zeroize(nonce, sizeof(nonce));
    return r;
}
int vmess_response_length(const uint8_t req_key[16], const uint8_t req_iv[16],
                          const uint8_t wire[18], uint16_t *length) {
    if (!req_key || !req_iv || !wire || !length) return -1;
    uint8_t rkey[32], riv[32], key[32], nonce[32], size[2];
    int r = mbedtls_sha256(req_key, 16, rkey, 0);
    if (!r) r = mbedtls_sha256(req_iv, 16, riv, 0);
    if (!r) r = response_derive(rkey, "AEAD Resp Header Len Key", key);
    if (!r) r = response_derive(riv, "AEAD Resp Header Len IV", nonce);
    if (!r) r = gcm(false, key, nonce, NULL, 0, wire, 2, wire+2, size, NULL);
    if (!r) *length = ((uint16_t)size[0]<<8) | size[1];
    mbedtls_platform_zeroize(rkey, sizeof(rkey)); mbedtls_platform_zeroize(riv, sizeof(riv));
    mbedtls_platform_zeroize(key, sizeof(key)); mbedtls_platform_zeroize(nonce, sizeof(nonce));
    return r;
}
