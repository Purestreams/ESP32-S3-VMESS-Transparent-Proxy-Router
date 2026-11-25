#pragma once
#include <stdbool.h>
#include <stdint.h>

/* All values must use the same byte order. A zero address denotes an
 * interface that has not obtained a usable IPv4 configuration yet. */
static inline bool subnet_overlaps(uint32_t a, uint32_t amask, uint32_t b, uint32_t bmask) {
    return a && b && ((a ^ b) & amask & bmask)==0;
}
