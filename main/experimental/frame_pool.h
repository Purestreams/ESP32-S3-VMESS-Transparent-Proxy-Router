#pragma once
#include <stddef.h>
#include <stdint.h>
/* Single-worker pool. A data owner and a control owner each hold at most one
 * block. FIFO applies within each exact size class. Control has a dedicated
 * 512-byte block and never consumes data blocks. */
typedef struct frame_pool frame_pool_t;
typedef enum { FRAME_POOL_ERROR=-1, FRAME_POOL_WAIT=0, FRAME_POOL_GRANTED=1 } frame_pool_result_t;
frame_pool_t *frame_pool_create(size_t owners, size_t small, size_t medium, size_t large, size_t control);
/* Elastic pools reserve only small/control blocks; medium/large blocks are
 * allocated on demand up to budget bytes and may be trimmed when idle.
 * internal_reserve is kept free when allocating from internal ESP RAM. */
frame_pool_t *frame_pool_create_elastic(size_t owners, size_t small, size_t medium, size_t large, size_t control, size_t budget, size_t internal_reserve);
size_t frame_pool_trim(frame_pool_t *p);
frame_pool_result_t frame_pool_request(frame_pool_t *p,size_t owner,int control,size_t required,uint8_t **buffer,size_t *capacity);
int frame_pool_release(frame_pool_t *p,size_t owner,int control,uint8_t *buffer);
int frame_pool_cancel(frame_pool_t *p,size_t owner,int control);
size_t frame_pool_in_use(const frame_pool_t *p);
size_t frame_pool_waiting(const frame_pool_t *p);
/* Whether waiters need the same size class as an owner’s held block. */
int frame_pool_owner_blocks_waiters(const frame_pool_t *p,size_t owner,int control);
size_t frame_pool_capacity_bytes(const frame_pool_t *p);
size_t frame_pool_used_bytes(const frame_pool_t *p);
size_t frame_pool_allocations(const frame_pool_t *p);
void frame_pool_destroy(frame_pool_t *p);
