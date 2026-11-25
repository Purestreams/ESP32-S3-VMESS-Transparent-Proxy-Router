#pragma once
#include <stddef.h>
#include <stdint.h>

/* VMess AEAD KDF: binary path components are permitted. At most 3 path
 * components, each at most 64 bytes. */
typedef struct { const uint8_t *data; size_t len; } vmess_slice_t;
int vmess_kdf(const uint8_t *key, size_t key_len, const vmess_slice_t *path,
              size_t path_len, uint8_t out[32]);
int vmess_cmd_key(const uint8_t uuid[16], uint8_t out[16]);
/* Seal an already encoded VMess request payload. The caller must supply a
 * current Unix timestamp and cryptographically random 4- and 8-byte values.
 * Output: encrypted auth ID, encrypted length, nonce, encrypted payload. */
int vmess_seal_header(const uint8_t cmd_key[16], uint64_t unix_time,
                      const uint8_t auth_random[4], const uint8_t conn_nonce[8],
                      const uint8_t *payload, size_t payload_len,
                      uint8_t *out, size_t capacity, size_t *out_len);
/* VMess AES-GCM chunk format: 2-byte big endian ciphertext+tag length,
 * ciphertext, 16-byte tag. Counter values must never repeat with the same key
 * and IV. Caller is responsible for retiring a session before counter wraps. */
int vmess_seal_chunk(const uint8_t key[16], const uint8_t iv[16], uint16_t counter,
                     const uint8_t *plain, size_t len, uint8_t *out, size_t cap,
                     size_t *out_len);
int vmess_open_chunk(const uint8_t key[16], const uint8_t iv[16], uint16_t counter,
                     const uint8_t *frame, size_t len, uint8_t *out, size_t cap,
                     size_t *out_len);
/* Encode the standard, unpadded TCP/IPv4 request payload with chunk stream and
 * AES-128-GCM security. The body key/IV and response marker must be random. */
int vmess_request_ipv4(const uint8_t body_key[16], const uint8_t body_iv[16],
                       uint8_t response_marker, const uint8_t address[4], uint16_t port,
                       uint8_t *out, size_t capacity, size_t *out_len);
/* Decrypt the entire AEAD response header, validate the marker and command
 * length, and return the plaintext response header. */
int vmess_open_response_header(const uint8_t request_key[16], const uint8_t request_iv[16],
                               uint8_t expected_marker, const uint8_t *wire, size_t wire_len,
                               uint8_t *out, size_t capacity, size_t *out_len);
int vmess_response_length(const uint8_t request_key[16], const uint8_t request_iv[16],
                          const uint8_t wire[18], uint16_t *length);
