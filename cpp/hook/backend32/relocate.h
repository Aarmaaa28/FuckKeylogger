#ifndef _RELOCATE_H
#define _RELOCATE_H

#include <stdbool.h>
#include <stdint.h>

bool relocateInstruction(uint32_t target_addr, void *orig_instructions, int length,
    void *trampoline_instructions, int *orig_boundaries, int *trampoline_boundaries,
    int *count, int *trampoline_length);

#endif