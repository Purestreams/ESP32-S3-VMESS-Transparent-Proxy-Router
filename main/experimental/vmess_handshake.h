#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "vmess_frame_rx.h"
#include "vmess_frame_tx.h"
/* Pure nonblocking VMess TCP AEAD handshake; networking and node DNS remain
 * the caller's responsibility. One owner drives the state and buffers. */
typedef enum { VM_HS_SEND=0, VM_HS_RESPONSE=1, VM_HS_READY=2, VM_HS_ERROR=-1 } vm_hs_state_t;
typedef struct {
    uint8_t request[128], response[18+256+16];
    uint8_t request_key[16], request_iv[16], response_key[16], response_iv[16], marker;
    size_t request_len, request_sent, response_have, response_need;
    vm_hs_state_t state;
    bool tx_taken,rx_taken;
} vmess_handshake_t;
int vmess_handshake_init(vmess_handshake_t *h,const uint8_t uuid[16],const uint8_t dest[4],uint16_t port,uint64_t unix_time);
const uint8_t *vmess_handshake_pending(const vmess_handshake_t *h,size_t *length);
int vmess_handshake_sent(vmess_handshake_t *h,size_t count);
vm_hs_state_t vmess_handshake_feed(vmess_handshake_t *h,const uint8_t *data,size_t len,size_t *consumed);
/* The request data can be encoded after the header is sent. Reading response
 * data is allowed only after the authenticated response header is READY. */
int vmess_handshake_init_tx(vmess_handshake_t *h,vmess_frame_tx_t *tx);
int vmess_handshake_init_rx(vmess_handshake_t *h,vmess_frame_rx_t *rx);
void vmess_handshake_clear(vmess_handshake_t *h);
