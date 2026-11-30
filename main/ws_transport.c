#include "ws_transport.h"
#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include "esp_random.h"
#if CONFIG_PROXY_TEST_WS_PSRAM_HANDSHAKE
#include "esp_heap_caps.h"
#include "esp_memory_utils.h"
#include "esp_log.h"
#endif
#include "esp_timer.h"
#include "mbedtls/base64.h"
#include "mbedtls/sha1.h"

#define WS_HEADER_LIMIT 4096
#define WS_WRITE_LIMIT 16384
#define WS_FRAME_LIMIT (1024 * 1024)
#if CONFIG_PROXY_WS_SELFTEST
#define WS_HANDSHAKE_TIMEOUT_MS 2500u
#else
#define WS_HANDSHAKE_TIMEOUT_MS 30000u
#endif

static uint32_t monotonic_ms(void) { return (uint32_t)(esp_timer_get_time()/1000); }
static void touch(ws_transport_t *ws) { atomic_store(&ws->last_io_ms,monotonic_ms()); }
static ssize_t read_some(ws_transport_t *ws,void *out,size_t n) {
    for (;;) {
        if (ws->closed) return -1;
        ssize_t r=recv(ws->fd,out,n,0);
        if (r>0) { touch(ws); return r; }
        if (r<0 && errno==EINTR) continue;
        if (r<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) {
            if (ws->idle_timeout_ms && (uint32_t)(monotonic_ms()-atomic_load(&ws->last_io_ms))>=ws->idle_timeout_ms) return -1;
            continue;
        }
        return -1;
    }
}
/* A peer that sends one byte before every socket timeout must not keep a
 * connection slot occupied forever while never completing the upgrade. */
static int read_handshake_byte(ws_transport_t *ws,uint8_t *out,uint32_t started) {
    for (;;) {
        if (ws->closed || (uint32_t)(monotonic_ms()-started)>=WS_HANDSHAKE_TIMEOUT_MS) return -1;
        ssize_t n=recv(ws->fd,out,1,0);
        if (n==1) { touch(ws);return 0; }
        if (n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) continue;
        return -1;
    }
}
static int read_all(ws_transport_t *ws,void *out,size_t n) {
    uint8_t *p=out;
    while (n) { ssize_t r=read_some(ws,p,n); if (r<=0) return -1; p+=r; n-=r; }
    return 0;
}
void ws_set_idle_timeout(ws_transport_t *ws,uint32_t milliseconds) {
    if (!ws) return;
    ws->idle_timeout_ms=milliseconds; touch(ws);
}
static int write_all(int fd, const void *in, size_t n) {
    const uint8_t *p = in;
    while (n) {
        ssize_t r = send(fd, p, n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        p += r; n -= r;
    }
    return 0;
}
static bool has_token(const char *s, const char *wanted) {
    size_t wanted_len = strlen(wanted);
    while (*s) {
        while (*s == ' ' || *s == '\t' || *s == ',') s++;
        const char *end = s;
        while (*end && *end != ',') end++;
        const char *trim = end;
        while (trim > s && (trim[-1] == ' ' || trim[-1] == '\t')) trim--;
        if ((size_t)(trim - s) == wanted_len && !strncasecmp(s, wanted, wanted_len)) return true;
        s = end;
    }
    return false;
}
static bool safe_field(const char *s) {
    if (!s || !*s) return false;
    for (; *s; s++) if ((unsigned char)*s <= 0x20 || (unsigned char)*s >= 0x7f) return false;
    return true;
}
static bool valid_utf8(const uint8_t *p,size_t n) {
    size_t i=0;
    while (i<n) {
        uint8_t c=p[i++];if (c<0x80) continue;
        unsigned need;uint32_t value,min;
        if (c>=0xc2 && c<=0xdf) { need=1;value=c&0x1f;min=0x80; }
        else if (c>=0xe0 && c<=0xef) { need=2;value=c&0x0f;min=0x800; }
        else if (c>=0xf0 && c<=0xf4) { need=3;value=c&0x07;min=0x10000; }
        else return false;
        if (need>n-i) return false;
        while (need--) { c=p[i++];if ((c&0xc0)!=0x80) return false;value=(value<<6)|(c&0x3f); }
        if (value<min || value>0x10ffff || (value>=0xd800 && value<=0xdfff)) return false;
    }
    return true;
}
static unsigned close_error(const uint8_t *p,size_t n) {
    if (!n) return 0;
    if (n==1) return 1002;
    unsigned code=((unsigned)p[0]<<8)|p[1];
    if (code<1000 || code>=5000 || (code>=1016 && code<3000) ||
        code==1004 || code==1005 || code==1006 || code==1015) return 1002;
    return valid_utf8(p+2,n-2) ? 0 : 1007;
}
static int send_frame(ws_transport_t *ws, uint8_t opcode, const uint8_t *data, size_t length) {
    uint8_t header[14], mask[4], chunk[512];
    size_t hn = 0;
    header[hn++] = 0x80 | opcode;
    if (length < 126) header[hn++] = 0x80 | (uint8_t)length;
    else { header[hn++] = 0x80 | 126; header[hn++] = length >> 8; header[hn++] = length; }
    esp_fill_random(mask, sizeof(mask));
    memcpy(header + hn, mask, 4); hn += 4;
    if (xSemaphoreTake(ws->write_lock, portMAX_DELAY) != pdTRUE) return -1;
    int result = -1;
    if (ws->closed || write_all(ws->fd, header, hn)) goto done;
    touch(ws);
    for (size_t offset = 0; offset < length;) {
        size_t n = length - offset; if (n > sizeof(chunk)) n = sizeof(chunk);
        for (size_t i = 0; i < n; i++) chunk[i] = data[offset+i] ^ mask[(offset+i)&3];
        if (write_all(ws->fd, chunk, n)) goto done;
        touch(ws);
        offset += n;
    }
    result = 0;
    if (opcode == 8) ws->closed = 1;
done:
    if (result) ws->closed = 1;
    xSemaphoreGive(ws->write_lock);
    return result;
}
int ws_handshake(ws_transport_t *ws, int fd, const char *host, const char *path) {
    memset(ws, 0, sizeof(*ws)); atomic_init(&ws->closed, false); atomic_init(&ws->last_io_ms,monotonic_ms()); ws->idle_timeout_ms=30000; ws->fd = fd;
    if (!safe_field(host) || !safe_field(path) || path[0] != '/') return -1;
    ws->write_lock = xSemaphoreCreateMutex();
    if (!ws->write_lock) return -1;
    uint8_t random[16], digest[20]; char key[25], expected[29]; size_t out;
    esp_fill_random(random, sizeof(random));
    if (mbedtls_base64_encode((unsigned char *)key, sizeof(key), &out, random, sizeof(random))) goto fail;
    char concat[25 + 36 + 1];
    int n = snprintf(concat, sizeof(concat), "%s258EAFA5-E914-47DA-95CA-C5AB0DC85B11", key);
    if (n != 60 || mbedtls_sha1((const unsigned char *)concat, n, digest) ||
        mbedtls_base64_encode((unsigned char *)expected, sizeof(expected), &out, digest, sizeof(digest))) goto fail;
#if CONFIG_PROXY_TEST_WS_PSRAM_HANDSHAKE
    char *buf=heap_caps_malloc(WS_HEADER_LIMIT+1,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
    if (!buf) buf=malloc(WS_HEADER_LIMIT+1);
    if (buf) ESP_LOGI("ws_test","handshake buffer=%s bytes=%u",esp_ptr_external_ram(buf)?"PSRAM":"internal",WS_HEADER_LIMIT+1);
#else
    char *buf=malloc(WS_HEADER_LIMIT+1);
#endif
    if (!buf) goto fail;
    n = snprintf(buf, WS_HEADER_LIMIT + 1, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, host, key);
    if (n < 0 || n > WS_HEADER_LIMIT || write_all(fd, buf, n)) goto fail_buf;
    size_t used = 0; uint32_t started=monotonic_ms();
    while (used < WS_HEADER_LIMIT) {
        if (read_handshake_byte(ws,(uint8_t *)buf+used,started)) goto fail_buf;
        used++;
        if (used >= 4 && !memcmp(buf + used - 4, "\r\n\r\n", 4)) break;
    }
    if (used < 4 || memcmp(buf + used - 4, "\r\n\r\n", 4)) goto fail_buf;
    buf[used] = 0;
    char *line_end = strstr(buf, "\r\n");
    if (!line_end) goto fail_buf;
    *line_end = 0;
    if (strncmp(buf, "HTTP/1.1 101", 12) || (buf[12] && buf[12] != ' ')) goto fail_buf;
    bool upgrade = false, connection = false, accept = false;
    for (char *line = line_end + 2; *line;) {
        line_end = strstr(line, "\r\n"); if (!line_end) goto fail_buf;
        if (line_end == line) break;
        *line_end = 0;
        char *colon = strchr(line, ':'); if (!colon) goto fail_buf;
        *colon++ = 0; while (*colon == ' ' || *colon == '\t') colon++;
        char *end = colon + strlen(colon); while (end > colon && (end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
        if (!strcasecmp(line, "Upgrade")) upgrade |= has_token(colon, "websocket");
        else if (!strcasecmp(line, "Connection")) connection |= has_token(colon, "upgrade");
        else if (!strcasecmp(line, "Sec-WebSocket-Accept")) { if (accept || strcmp(colon, expected)) goto fail_buf; accept = true; }
        else if (!strcasecmp(line, "Sec-WebSocket-Extensions") || !strcasecmp(line, "Sec-WebSocket-Protocol")) goto fail_buf;
        line = line_end + 2;
    }
    free(buf);
    if (upgrade && connection && accept) return 0;
    goto fail;
fail_buf:
    free(buf);
fail:
    ws_destroy(ws); return -1;
}
ssize_t ws_write(ws_transport_t *ws, const void *buffer, size_t length) {
    if (!ws || !ws->write_lock || (!buffer && length) || ws->closed) return -1;
    if (length > SSIZE_MAX) return -1;
    const uint8_t *p = buffer; size_t sent = 0;
    while (sent < length) {
        size_t n = length - sent; if (n > WS_WRITE_LIMIT) n = WS_WRITE_LIMIT;
        if (send_frame(ws, 2, p + sent, n)) return -1;
        sent += n;
    }
    return (ssize_t)sent;
}
ssize_t ws_read(ws_transport_t *ws, void *buffer, size_t length) {
    if (!ws || !ws->write_lock || (!buffer && length) || length > SSIZE_MAX) return -1;
    if (!length) return 0;
    if (ws->closed) return 0;
    unsigned close_status=1002;
    for (;;) {
        if (ws->remaining) {
            size_t n = ws->remaining < length ? (size_t)ws->remaining : length;
            ssize_t r=read_some(ws,buffer,n);
            if (r <= 0) goto fail;
            ws->remaining -= r;
            if (!ws->remaining && ws->current_fin) ws->fragment_open = 0;
            return r;
        }
        uint8_t h[2], ext[8];
        if (read_all(ws, h, 2)) goto fail;
        uint8_t op = h[0] & 15; bool fin = (h[0] & 0x80) != 0;
        if ((h[0] & 0x70) || (h[1] & 0x80)) goto protocol_error;
        uint64_t len = h[1] & 0x7f;
        if (len == 126) { if (read_all(ws, ext, 2)) goto fail; len = ((unsigned)ext[0] << 8) | ext[1]; if (len < 126) goto protocol_error; }
        else if (len == 127) { if (read_all(ws, ext, 8)) goto fail; if (ext[0] & 0x80) goto protocol_error; len = 0; for (int i=0; i<8; i++) len = (len << 8) | ext[i]; if (len < 65536) goto protocol_error; }
        if (op & 8) {
            if (!fin || len > 125 || (op != 8 && op != 9 && op != 10)) goto protocol_error;
            uint8_t control[125]; if (read_all(ws, control, (size_t)len)) goto fail;
            if (op == 8) { unsigned error=close_error(control,(size_t)len); if (error) { close_status=error;goto protocol_error; } send_frame(ws, 8, control, (size_t)len); ws->closed = 1; return 0; }
            if (op == 9 && send_frame(ws, 10, control, (size_t)len)) goto fail;
            continue;
        }
        if (len > WS_FRAME_LIMIT) { close_status=1009;goto protocol_error; }
        if (op == 2) { if (ws->fragment_open) goto protocol_error; ws->fragment_open = !fin; }
        else if (op == 0) { if (!ws->fragment_open) goto protocol_error; }
        else if (op == 1 && !ws->fragment_open) { close_status=1003;goto protocol_error; }
        else goto protocol_error;
        ws->current_fin = fin; ws->remaining = len;
        if (!len && fin) ws->fragment_open = 0;
    }
protocol_error: {
    uint8_t reason[2]={(uint8_t)(close_status>>8),(uint8_t)close_status};
    send_frame(ws,8,reason,sizeof(reason));
}
fail:
    ws->closed = 1; return -1;
}
void ws_destroy(ws_transport_t *ws) {
    if (!ws) return;
    if (ws->write_lock) vSemaphoreDelete(ws->write_lock);
    ws->write_lock = NULL; ws->closed = 1;
}
