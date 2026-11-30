#pragma once
#include <stddef.h>
typedef enum { MEM_NORMAL, MEM_CAUTION, MEM_PRESSURE, MEM_SEVERE, MEM_EMERGENCY } memory_pressure_t;
/* A snapshot and a policy, not a reservation. Largest is SIZE_MAX if unknown. */
memory_pressure_t memory_pressure_step(memory_pressure_t current,size_t free_bytes,size_t largest);
