#include "relay_mux.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#include "esp_heap_caps.h"
#include "esp_memory_utils.h"
#endif

#define NO_BUFFER ((size_t)-1)
struct block { size_t next, begin, end; unsigned char data[]; };
struct direction { size_t block; bool eof, shutdown; };
struct connection { int fd[2]; bool used; struct direction dir[2]; };
struct relay_mux { size_t capacity, pool_count, block_size, stride, free_head, used_blocks, active, cursor; uint64_t bytes; struct connection *conn; unsigned char *pool; };
static struct block *block_at(relay_mux_t *m,size_t i) { return (struct block *)(void *)(m->pool+i*m->stride); }
static size_t acquire(relay_mux_t *m) {
    size_t i=m->free_head;if(i==NO_BUFFER)return i;
    struct block *b=block_at(m,i);m->free_head=b->next;b->begin=b->end=0;m->used_blocks++;return i;
}
static void release(relay_mux_t *m,size_t i) {
    struct block *b=block_at(m,i);b->next=m->free_head;m->free_head=i;m->used_blocks--;
}
static void close_connection(relay_mux_t *m,struct connection *c) {
    if(!c->used)return;
    for(int d=0;d<2;d++) { if(c->dir[d].block!=NO_BUFFER)release(m,c->dir[d].block);close(c->fd[d]); }
    memset(c,0,sizeof(*c));m->active--;
}
relay_mux_t *relay_mux_create(size_t count,size_t blocks,size_t bytes) {
    if(!count || !blocks || !bytes || count>1024 || blocks>4096 || bytes>65536) { errno=EINVAL;return NULL; }
    size_t align=sizeof(size_t), raw=sizeof(struct block)+bytes;
    size_t stride=(raw+align-1)&~(align-1);
    if(blocks>SIZE_MAX/stride || count>SIZE_MAX/sizeof(struct connection)) { errno=ENOMEM;return NULL; }
    relay_mux_t *m=calloc(1,sizeof(*m));if(!m)return NULL;
    m->conn=calloc(count,sizeof(*m->conn));
#if defined(ESP_PLATFORM) && CONFIG_SPIRAM
    m->pool=heap_caps_malloc(blocks*stride,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
    if(!m->pool)m->pool=malloc(blocks*stride);
#else
    m->pool=malloc(blocks*stride);
#endif
    if(!m->conn||!m->pool) { free(m->conn);free(m->pool);free(m);return NULL; }
    m->capacity=count;m->pool_count=blocks;m->block_size=bytes;m->stride=stride;m->free_head=0;
    for(size_t i=0;i<blocks;i++)block_at(m,i)->next=i+1<blocks?i+1:NO_BUFFER;
    return m;
}
int relay_mux_add(relay_mux_t *m,int a,int b) {
    if(!m || a<0 || b<0 || a==b || a>=FD_SETSIZE || b>=FD_SETSIZE) { errno=EINVAL;return -1; }
    for(size_t i=0;i<m->capacity;i++)if(m->conn[i].used && (m->conn[i].fd[0]==a || m->conn[i].fd[1]==a || m->conn[i].fd[0]==b || m->conn[i].fd[1]==b)) { errno=EINVAL;return -1; }
    size_t pos;for(pos=0;pos<m->capacity && m->conn[pos].used;pos++) {} if(pos==m->capacity) { errno=ENOSPC;return -1; }
    int fa=fcntl(a,F_GETFL,0),fb=fcntl(b,F_GETFL,0);if(fa<0||fb<0)return -1;
    if(fcntl(a,F_SETFL,fa|O_NONBLOCK)<0)return -1;
    if(fcntl(b,F_SETFL,fb|O_NONBLOCK)<0) { int saved=errno;(void)fcntl(a,F_SETFL,fa);errno=saved;return -1; }
    struct connection *c=&m->conn[pos];memset(c,0,sizeof(*c));c->fd[0]=a;c->fd[1]=b;c->used=true;c->dir[0].block=c->dir[1].block=NO_BUFFER;m->active++;return 0;
}
static bool temporary_error(void) { return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR; }
int relay_mux_step(relay_mux_t *m,unsigned timeout_ms) {
    if(!m) { errno=EINVAL;return -1; }
    fd_set readers,writers;FD_ZERO(&readers);FD_ZERO(&writers);int maxfd=-1;
    for(size_t i=0;i<m->capacity;i++)if(m->conn[i].used) {
        struct connection *c=&m->conn[i];
        for(int d=0;d<2;d++) {
            struct direction *q=&c->dir[d];
            if(!q->eof && q->block==NO_BUFFER && m->free_head!=NO_BUFFER)FD_SET(c->fd[d],&readers);
            if(q->block!=NO_BUFFER)FD_SET(c->fd[1-d],&writers);
            if(c->fd[d]>maxfd)maxfd=c->fd[d];
        }
    }
    struct timeval tv={.tv_sec=timeout_ms/1000,.tv_usec=(timeout_ms%1000)*1000};
    int ready=select(maxfd+1,&readers,&writers,NULL,&tv);
    if(ready<0) { if(errno==EINTR)return 0;return -1; }
    for(size_t k=0;k<m->capacity;k++) {
        size_t i=(m->cursor+k)%m->capacity;struct connection *c=&m->conn[i];if(!c->used)continue;
        bool bad=false;
        for(int d=0;d<2 && !bad;d++) {
            struct direction *q=&c->dir[d];
            if(q->block!=NO_BUFFER && FD_ISSET(c->fd[1-d],&writers)) {
                struct block *b=block_at(m,q->block);
#ifdef MSG_NOSIGNAL
                ssize_t n=send(c->fd[1-d],b->data+b->begin,b->end-b->begin,MSG_NOSIGNAL);
#else
                ssize_t n=send(c->fd[1-d],b->data+b->begin,b->end-b->begin,0);
#endif
                if(n>0) { b->begin+=(size_t)n;m->bytes+=(size_t)n;if(b->begin==b->end) { release(m,q->block);q->block=NO_BUFFER; } }
                else if(n==0 || !temporary_error())bad=true;
            }
            if(!bad && !q->eof && q->block==NO_BUFFER && m->free_head!=NO_BUFFER && FD_ISSET(c->fd[d],&readers)) {
                size_t index=acquire(m);struct block *b=block_at(m,index);
                ssize_t n=recv(c->fd[d],b->data,m->block_size,0);
                if(n>0) { b->end=(size_t)n;q->block=index; }
                else { release(m,index);if(n==0)q->eof=true;else if(!temporary_error())bad=true; }
            }
            if(!bad && q->eof && q->block==NO_BUFFER && !q->shutdown) {
                if(shutdown(c->fd[1-d],SHUT_WR)<0 && errno!=ENOTCONN)bad=true;
                q->shutdown=true;
            }
        }
        if(bad || (c->dir[0].shutdown && c->dir[1].shutdown))close_connection(m,c);
    }
    m->cursor=(m->cursor+1)%m->capacity;return ready;
}
size_t relay_mux_active(const relay_mux_t *m) { return m?m->active:0; }
size_t relay_mux_buffers_in_use(const relay_mux_t *m) { return m?m->used_blocks:0; }
bool relay_mux_pool_is_external(const relay_mux_t *m) {
#ifdef ESP_PLATFORM
    return m && m->pool && esp_ptr_external_ram(m->pool);
#else
    (void)m;return false;
#endif
}
uint64_t relay_mux_bytes_forwarded(const relay_mux_t *m) { return m?m->bytes:0; }
void relay_mux_destroy(relay_mux_t *m) {
    if(!m)return;
    for(size_t i=0;i<m->capacity;i++)close_connection(m,&m->conn[i]);
    free(m->conn);free(m->pool);free(m);
}
