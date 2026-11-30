#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
typedef struct {
    uint8_t key[16], iv[16];
    uint8_t *buffer;
    size_t capacity, length, offset;
    uint32_t counter;
    bool terminal;
} vmess_frame_tx_t;
/* A caller-owned buffer holds the full encrypted chunk until every byte is
 * written. A counter is consumed on successful preparation, never on retry.
 * The caller must use a fresh key/IV for every VMess session. */
void vmess_frame_tx_init(vmess_frame_tx_t *t,const uint8_t key[16],const uint8_t iv[16]);
int vmess_frame_tx_prepare(vmess_frame_tx_t *t,uint8_t *storage,size_t capacity,const uint8_t *plain,size_t length,bool end);
const uint8_t *vmess_frame_tx_pending(const vmess_frame_tx_t *t,size_t *length);
int vmess_frame_tx_consume(vmess_frame_tx_t *t,size_t length);
uint8_t *vmess_frame_tx_release(vmess_frame_tx_t *t);
void vmess_frame_tx_clear(vmess_frame_tx_t *t);
