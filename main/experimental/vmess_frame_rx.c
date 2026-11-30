#include "vmess_frame_rx.h"
#include "vmess_crypto.h"
#include "mbedtls/platform_util.h"
#include <stdbool.h>
#include <string.h>
#define MAX_FRAME (16384u+16u)
void vmess_frame_rx_init(vmess_frame_rx_t *r,const uint8_t key[16],const uint8_t iv[16]) {
    memset(r,0,sizeof(*r));memcpy(r->key,key,16);memcpy(r->iv,iv,16);r->state=VM_RX_NEED_INPUT;
}
size_t vmess_frame_rx_required(const vmess_frame_rx_t *r) {
    return r && r->state==VM_RX_NEED_BUFFER ? r->wire_len+2 : 0;
}
int vmess_frame_rx_buffer(vmess_frame_rx_t *r,uint8_t *storage,size_t capacity) {
    if(!r || r->state!=VM_RX_NEED_BUFFER || !storage || capacity<r->wire_len+2)return -1;
    r->buffer=storage;r->capacity=capacity;memcpy(storage,r->header,2);r->frame_used=2;r->state=VM_RX_NEED_INPUT;return 0;
}
vm_rx_result_t vmess_frame_rx_feed(vmess_frame_rx_t *r,const uint8_t *data,size_t len,size_t *consumed) {
    if(consumed)*consumed=0;
    if(!r || !consumed || (!data && len))return VM_RX_ERROR;
    if(r->state!=VM_RX_NEED_INPUT)return r->state;
    if(r->counter>UINT16_MAX) { r->state=VM_RX_ERROR;return r->state; }
    while(*consumed<len && r->header_used<2)r->header[r->header_used++]=data[(*consumed)++];
    if(r->header_used<2)return VM_RX_NEED_INPUT;
    if(!r->buffer) {
        r->wire_len=((size_t)r->header[0]<<8)|r->header[1];
        if(r->wire_len<16 || r->wire_len>MAX_FRAME) { r->state=VM_RX_ERROR;return r->state; }
        r->state=VM_RX_NEED_BUFFER;return r->state;
    }
    size_t remaining=r->wire_len+2-r->frame_used, take=len-*consumed;
    if(take>remaining)take=remaining;
    if(take) { memcpy(r->buffer+r->frame_used,data+*consumed,take);r->frame_used+=take;*consumed+=take; }
    if(r->frame_used<r->wire_len+2)return VM_RX_NEED_INPUT;
    if(vmess_open_chunk(r->key,r->iv,(uint16_t)r->counter,r->buffer,r->wire_len+2,
                        r->buffer+2,r->capacity-2,&r->plain_len)) {
        mbedtls_platform_zeroize(r->buffer,r->capacity);r->state=VM_RX_ERROR;return r->state;
    }
    r->counter++;r->plain_pos=0;r->state=r->plain_len?VM_RX_READY:VM_RX_EOF;return r->state;
}
size_t vmess_frame_rx_read(vmess_frame_rx_t *r,uint8_t *out,size_t capacity) {
    if(!r || r->state!=VM_RX_READY || (!out && capacity))return 0;
    size_t n=r->plain_len-r->plain_pos;if(n>capacity)n=capacity;
    if(n)memcpy(out,r->buffer+2+r->plain_pos,n);
    r->plain_pos+=n;return n;
}
uint8_t *vmess_frame_rx_release(vmess_frame_rx_t *r) {
    if(!r || !r->buffer || (r->state==VM_RX_READY && r->plain_pos!=r->plain_len) ||
       (r->state!=VM_RX_READY && r->state!=VM_RX_EOF && r->state!=VM_RX_ERROR))return NULL;
    uint8_t *storage=r->buffer;mbedtls_platform_zeroize(storage,r->capacity);
    r->buffer=NULL;r->capacity=r->header_used=r->wire_len=r->frame_used=r->plain_len=r->plain_pos=0;
    if(r->state==VM_RX_READY)r->state=VM_RX_NEED_INPUT;
    return storage;
}
void vmess_frame_rx_clear(vmess_frame_rx_t *r) {
    if(!r)return;
    if(r->buffer)mbedtls_platform_zeroize(r->buffer,r->capacity);
    mbedtls_platform_zeroize(r,sizeof(*r));
}
