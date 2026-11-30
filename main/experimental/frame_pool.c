#include "frame_pool.h"
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#include "esp_heap_caps.h"
#endif
/* Full ciphertext framing: 2-byte length + 16 KiB plaintext + 16-byte tag. */
#define SMALL 512u
#define MEDIUM 2048u
#define LARGE (16384u+18u)
#define NONE ((size_t)-1)
struct block { uint8_t *ptr;size_t capacity;unsigned cls;bool used; };
struct request { size_t block;uint64_t ticket;unsigned cls;unsigned state; };
struct frame_pool { size_t owners,count,in_use,waiting,bytes,budget,internal_reserve,allocations;bool elastic;uint64_t next_ticket;struct block *blocks;struct request *requests; };
static void wipe(void *p,size_t n) { volatile uint8_t *v=p;while(n--)*v++=0; }
size_t frame_pool_trim(frame_pool_t *p) {
    if(!p || !p->elastic)return 0;
    size_t freed=0;
    for(size_t i=0;i<p->count;i++) {
        struct block *b=&p->blocks[i];
        if(!b->used && b->ptr && (b->cls==1 || b->cls==2)) {
            wipe(b->ptr,b->capacity);free(b->ptr);b->ptr=NULL;p->bytes-=b->capacity;freed+=b->capacity;
        }
    }
    return freed;
}
static bool allocate_block(frame_pool_t *p,struct block *b) {
    if(b->ptr)return true;
    if(b->capacity>p->budget-p->bytes)frame_pool_trim(p);
    if(b->capacity>p->budget-p->bytes)return false;
#ifdef ESP_PLATFORM
#if CONFIG_SPIRAM
    if(b->cls!=3 && heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT)>=b->capacity)
        b->ptr=heap_caps_malloc(b->capacity,MALLOC_CAP_SPIRAM|MALLOC_CAP_8BIT);
#endif
    uint32_t caps=MALLOC_CAP_INTERNAL|MALLOC_CAP_8BIT;
    size_t free_internal=heap_caps_get_free_size(caps);
    if(!b->ptr && free_internal>=p->internal_reserve &&
       b->capacity<=free_internal-p->internal_reserve &&
       heap_caps_get_largest_free_block(caps)>=b->capacity)b->ptr=heap_caps_malloc(b->capacity,caps);
#else
    b->ptr=malloc(b->capacity);
#endif
    if(!b->ptr) {
        /* Another size class may have cached idle blocks. Release them once
         * under allocation pressure before leaving the request queued. */
        if(p->elastic && frame_pool_trim(p))return allocate_block(p,b);
        return false;
    }
    p->bytes+=b->capacity;p->allocations++;return true;
}
static void assign(frame_pool_t *p) {
    for(size_t i=0;i<p->count;i++) {
        struct block *b=&p->blocks[i];if(b->used)continue;
        size_t best=NONE;uint64_t ticket=UINT64_MAX;
        for(size_t j=0;j<p->owners*2;j++) {
            struct request *r=&p->requests[j];
            if(r->state==1 && r->cls==b->cls && r->ticket<ticket) { best=j;ticket=r->ticket; }
        }
        if(best!=NONE && allocate_block(p,b)) { struct request *r=&p->requests[best];b->used=true;r->block=i;r->state=2;p->waiting--;p->in_use++; }
    }
}
static frame_pool_t *create_pool(size_t owners,size_t small,size_t medium,size_t large,size_t control,bool elastic,size_t budget,size_t reserve) {
    if(!owners || owners>256 || small>256 || medium>256 || large>256 || control>256 || !(small+medium+large+control))return NULL;
    frame_pool_t *p=calloc(1,sizeof(*p));if(!p)return NULL;
    p->owners=owners;p->count=small+medium+large+control;p->elastic=elastic;p->budget=budget;p->internal_reserve=reserve;
    p->blocks=calloc(p->count,sizeof(*p->blocks));p->requests=calloc(owners*2,sizeof(*p->requests));
    if(!p->blocks || !p->requests)goto fail;
    for(size_t i=0;i<p->count;i++) {
        struct block *b=&p->blocks[i];
        b->cls=i<small?0:i<small+medium?1:i<small+medium+large?2:3;
        b->capacity=b->cls==0||b->cls==3?SMALL:b->cls==1?MEDIUM:LARGE;
        if((!elastic || b->cls==0 || b->cls==3) && !allocate_block(p,b))goto fail;
    }
    return p;
fail:
    frame_pool_destroy(p);return NULL;
}
frame_pool_t *frame_pool_create(size_t owners,size_t small,size_t medium,size_t large,size_t control) {
    return create_pool(owners,small,medium,large,control,false,SIZE_MAX,0);
}
frame_pool_t *frame_pool_create_elastic(size_t owners,size_t small,size_t medium,size_t large,size_t control,size_t budget,size_t reserve) {
    return create_pool(owners,small,medium,large,control,true,budget,reserve);
}
frame_pool_result_t frame_pool_request(frame_pool_t *p,size_t owner,int control,size_t required,uint8_t **buffer,size_t *capacity) {
    if(buffer)*buffer=NULL;
    if(capacity)*capacity=0;
    if(!p || owner>=p->owners || (control!=0 && control!=1) || !required || !buffer || !capacity)return FRAME_POOL_ERROR;
    unsigned cls=control?3:required<=SMALL?0:required<=MEDIUM?1:2;
    if(required>(control?SMALL:LARGE))return FRAME_POOL_ERROR;
    bool available_class=false;
    for(size_t i=0;i<p->count;i++)if(p->blocks[i].cls==cls) { available_class=true;break; }
    if(!available_class)return FRAME_POOL_ERROR;
    struct request *r=&p->requests[owner*2+(size_t)control];
    if(r->state && r->cls!=cls)return FRAME_POOL_ERROR;
    if(!r->state) {
        /* Refuse at counter wrap; existing waiters must not reorder. */
        if(p->next_ticket==UINT64_MAX)return FRAME_POOL_ERROR;
        r->cls=cls;r->ticket=++p->next_ticket;r->state=1;r->block=NONE;p->waiting++;
    }
    assign(p);
    if(r->state==1)return FRAME_POOL_WAIT;
    struct block *b=&p->blocks[r->block];*buffer=b->ptr;*capacity=b->capacity;return FRAME_POOL_GRANTED;
}
int frame_pool_release(frame_pool_t *p,size_t owner,int control,uint8_t *buffer) {
    if(!p || owner>=p->owners || (control!=0 && control!=1))return -1;
    struct request *r=&p->requests[owner*2+(size_t)control];
    if(r->state!=2 || r->block>=p->count || p->blocks[r->block].ptr!=buffer)return -1;
    struct block *b=&p->blocks[r->block];wipe(b->ptr,b->capacity);b->used=false;p->in_use--;memset(r,0,sizeof(*r));assign(p);return 0;
}
int frame_pool_cancel(frame_pool_t *p,size_t owner,int control) {
    if(!p || owner>=p->owners || (control!=0 && control!=1))return -1;
    struct request *r=&p->requests[owner*2+(size_t)control];
    if(r->state==2) return frame_pool_release(p,owner,control,p->blocks[r->block].ptr);
    if(r->state!=1)return -1;
    p->waiting--;memset(r,0,sizeof(*r));assign(p);return 0;
}
size_t frame_pool_in_use(const frame_pool_t *p) { return p?p->in_use:0; }
size_t frame_pool_waiting(const frame_pool_t *p) { return p?p->waiting:0; }
int frame_pool_owner_blocks_waiters(const frame_pool_t *p,size_t owner,int control) {
    if(!p || owner>=p->owners || (control!=0 && control!=1))return 0;
    const struct request *held=&p->requests[owner*2+(size_t)control];if(held->state!=2)return 0;
    for(size_t i=0;i<p->owners*2;i++)if(p->requests[i].state==1 && p->requests[i].cls==held->cls)return 1;
    return 0;
}
size_t frame_pool_capacity_bytes(const frame_pool_t *p) { return p?p->bytes:0; }
size_t frame_pool_used_bytes(const frame_pool_t *p) {
    size_t n=0;if(p)for(size_t i=0;i<p->count;i++)if(p->blocks[i].used)n+=p->blocks[i].capacity;return n;
}
size_t frame_pool_allocations(const frame_pool_t *p) { return p?p->allocations:0; }
void frame_pool_destroy(frame_pool_t *p) {
    if(!p)return;
    if(p->blocks)for(size_t i=0;i<p->count;i++)if(p->blocks[i].ptr) { wipe(p->blocks[i].ptr,p->blocks[i].capacity);free(p->blocks[i].ptr); }
    free(p->blocks);free(p->requests);free(p);
}
