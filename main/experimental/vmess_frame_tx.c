#include "vmess_frame_tx.h"
#include "vmess_crypto.h"
#include "mbedtls/platform_util.h"
#include <string.h>
#define MAX_PLAINTEXT 16384u
void vmess_frame_tx_init(vmess_frame_tx_t *t,const uint8_t key[16],const uint8_t iv[16]) {
    memset(t,0,sizeof(*t));memcpy(t->key,key,16);memcpy(t->iv,iv,16);
}
int vmess_frame_tx_prepare(vmess_frame_tx_t *t,uint8_t *storage,size_t capacity,const uint8_t *plain,size_t length,bool end) {
    if(!t || !storage || t->buffer || t->terminal || t->counter>UINT16_MAX ||
       length>MAX_PLAINTEXT || capacity<length+18 || (!plain && length) || (end && length) || (!end && !length))return -1;
    static const uint8_t empty=0;
    size_t wire=0;
    if(vmess_seal_chunk(t->key,t->iv,(uint16_t)t->counter,plain?plain:&empty,length,storage,capacity,&wire)) {
        mbedtls_platform_zeroize(storage,capacity);return -1;
    }
    t->counter++;t->buffer=storage;t->capacity=capacity;t->length=wire;t->offset=0;t->terminal=end;return 0;
}
const uint8_t *vmess_frame_tx_pending(const vmess_frame_tx_t *t,size_t *length) {
    if(!length)return NULL;
    *length=t && t->buffer ? t->length-t->offset:0;
    return *length?t->buffer+t->offset:NULL;
}
int vmess_frame_tx_consume(vmess_frame_tx_t *t,size_t length) {
    if(!t || !t->buffer || length>t->length-t->offset)return -1;
    t->offset+=length;return 0;
}
uint8_t *vmess_frame_tx_release(vmess_frame_tx_t *t) {
    if(!t || !t->buffer || t->offset!=t->length)return NULL;
    uint8_t *storage=t->buffer;mbedtls_platform_zeroize(storage,t->capacity);
    t->buffer=NULL;t->capacity=t->length=t->offset=0;return storage;
}
void vmess_frame_tx_clear(vmess_frame_tx_t *t) {
    if(!t)return;
    if(t->buffer)mbedtls_platform_zeroize(t->buffer,t->capacity);
    mbedtls_platform_zeroize(t,sizeof(*t));
}
