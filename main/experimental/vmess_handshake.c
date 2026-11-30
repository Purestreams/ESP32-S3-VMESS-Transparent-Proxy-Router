#include "vmess_handshake.h"
#include "vmess_crypto.h"
#include "esp_random.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"
#include <string.h>
int vmess_handshake_init(vmess_handshake_t *h,const uint8_t uuid[16],const uint8_t dest[4],uint16_t port,uint64_t now) {
    if(!h || !uuid || !dest || !port || now<1609459200u)return -1;
    memset(h,0,sizeof(*h));h->state=VM_HS_ERROR;
    uint8_t cmd[16]={0},random[4],conn[8],payload[64],hash[32]={0};size_t n=0;
    esp_fill_random(h->request_key,16);esp_fill_random(h->request_iv,16);esp_fill_random(&h->marker,1);
    esp_fill_random(random,sizeof(random));esp_fill_random(conn,sizeof(conn));
    int error=vmess_cmd_key(uuid,cmd) || vmess_request_ipv4(h->request_key,h->request_iv,h->marker,dest,port,payload,sizeof(payload),&n) ||
        vmess_seal_header(cmd,now,random,conn,payload,n,h->request,sizeof(h->request),&h->request_len) ||
        mbedtls_sha256(h->request_key,16,hash,0);
    if(!error) { memcpy(h->response_key,hash,16);error=mbedtls_sha256(h->request_iv,16,hash,0); }
    if(!error) { memcpy(h->response_iv,hash,16);h->response_need=18;h->state=VM_HS_SEND; }
    mbedtls_platform_zeroize(cmd,sizeof(cmd));mbedtls_platform_zeroize(hash,sizeof(hash));
    mbedtls_platform_zeroize(payload,sizeof(payload));mbedtls_platform_zeroize(random,sizeof(random));mbedtls_platform_zeroize(conn,sizeof(conn));
    if(error) { vmess_handshake_clear(h);h->state=VM_HS_ERROR;return -1; }
    return 0;
}
const uint8_t *vmess_handshake_pending(const vmess_handshake_t *h,size_t *length) {
    if(!length)return NULL;
    *length=h && h->state==VM_HS_SEND?h->request_len-h->request_sent:0;
    return *length?h->request+h->request_sent:NULL;
}
int vmess_handshake_sent(vmess_handshake_t *h,size_t count) {
    if(!h || h->state!=VM_HS_SEND || count>h->request_len-h->request_sent)return -1;
    h->request_sent+=count;if(h->request_sent==h->request_len)h->state=VM_HS_RESPONSE;return 0;
}
vm_hs_state_t vmess_handshake_feed(vmess_handshake_t *h,const uint8_t *data,size_t len,size_t *consumed) {
    if(consumed)*consumed=0;
    if(!h || !consumed || (!data && len))return VM_HS_ERROR;
    if(h->state!=VM_HS_RESPONSE)return h->state;
    while(*consumed<len && h->state==VM_HS_RESPONSE) {
        size_t n=h->response_need-h->response_have;if(n>len-*consumed)n=len-*consumed;
        memcpy(h->response+h->response_have,data+*consumed,n);h->response_have+=n;*consumed+=n;
        if(h->response_have!=h->response_need)break;
        if(h->response_need==18) {
            uint16_t plain_len=0;
            if(vmess_response_length(h->request_key,h->request_iv,h->response,&plain_len) || plain_len<4 || plain_len>256) { h->state=VM_HS_ERROR;break; }
            h->response_need=18+(size_t)plain_len+16;
        } else {
            uint8_t plain[256];size_t nplain=0;
            int error=vmess_open_response_header(h->request_key,h->request_iv,h->marker,h->response,h->response_need,plain,sizeof(plain),&nplain);
            mbedtls_platform_zeroize(plain,sizeof(plain));
            h->state=error?VM_HS_ERROR:VM_HS_READY;
        }
    }
    return h->state;
}
int vmess_handshake_init_tx(vmess_handshake_t *h,vmess_frame_tx_t *tx) {
    if(!h || !tx || h->tx_taken || (h->state!=VM_HS_RESPONSE && h->state!=VM_HS_READY))return -1;
    h->tx_taken=true;vmess_frame_tx_init(tx,h->request_key,h->request_iv);return 0;
}
int vmess_handshake_init_rx(vmess_handshake_t *h,vmess_frame_rx_t *rx) {
    if(!h || !rx || h->rx_taken || h->state!=VM_HS_READY)return -1;
    h->rx_taken=true;vmess_frame_rx_init(rx,h->response_key,h->response_iv);return 0;
}
void vmess_handshake_clear(vmess_handshake_t *h) { if(h)mbedtls_platform_zeroize(h,sizeof(*h)); }
