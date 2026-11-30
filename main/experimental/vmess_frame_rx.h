#pragma once
#include <stddef.h>
#include <stdint.h>

typedef enum { VM_RX_NEED_INPUT=0, VM_RX_NEED_BUFFER=1, VM_RX_READY=2, VM_RX_EOF=3, VM_RX_ERROR=-1 } vm_rx_result_t;
typedef struct {
    uint8_t key[16], iv[16], header[2];
    uint8_t *buffer;
    size_t header_used, wire_len, frame_used, capacity, plain_len, plain_pos;
    uint32_t counter;
    vm_rx_result_t state;
} vmess_frame_rx_t;
/* Storage is supplied by the caller, which retains ownership. No plaintext is
 * exposed before the entire frame has been authenticated. Single-owner only. Keys and IVs must be freshly generated for each VMess session. */
void vmess_frame_rx_init(vmess_frame_rx_t *r,const uint8_t key[16],const uint8_t iv[16]);
vm_rx_result_t vmess_frame_rx_feed(vmess_frame_rx_t *r,const uint8_t *data,size_t length,size_t *consumed);
size_t vmess_frame_rx_required(const vmess_frame_rx_t *r);
int vmess_frame_rx_buffer(vmess_frame_rx_t *r,uint8_t *storage,size_t capacity);
size_t vmess_frame_rx_read(vmess_frame_rx_t *r,uint8_t *out,size_t capacity);
/* Detach the caller's storage only after plaintext has been consumed. */
uint8_t *vmess_frame_rx_release(vmess_frame_rx_t *r);
void vmess_frame_rx_clear(vmess_frame_rx_t *r);
