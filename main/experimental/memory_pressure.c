#include "memory_pressure.h"
#include <stdint.h>
memory_pressure_t memory_pressure_step(memory_pressure_t current,size_t free_bytes,size_t largest) {
    memory_pressure_t next=free_bytes<16384 ? MEM_EMERGENCY : free_bytes<32768 ? MEM_SEVERE :
        free_bytes<49152 ? MEM_PRESSURE : free_bytes<65536 ? MEM_CAUTION : MEM_NORMAL;
    if(largest<4096 && next<MEM_EMERGENCY)next=MEM_EMERGENCY;
    else if(largest<8192 && next<MEM_SEVERE)next=MEM_SEVERE;
    if(current>MEM_EMERGENCY)current=MEM_EMERGENCY;
    if(next<current) {
        static const size_t recovery[]={0,65536+8192,49152+8192,32768+8192,16384+8192};
        if(free_bytes<recovery[current])return current;
    }
    return next;
}
