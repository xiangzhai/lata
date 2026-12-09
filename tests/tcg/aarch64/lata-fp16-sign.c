/*
 * LATA FP16 vector sign-operation regression test.
 *
 * AdvSIMD FNEG/FABS with 8 halfword elements used to be routed to the FP16
 * two-register-misc handler, which rejected everything but conversions.
 * Both operations are bit masks on bit 15 of each element.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>

int main(void)
{
    static const uint16_t in[8] = {
        0x0000, 0x8000, 0x3c00, 0xbc00, 0x7e00, 0xfe00, 0x7fff, 0xffff
    };
    uint16_t neg[8], absv[8];
    int failures = 0;

    __asm__ volatile(
        "ldr q1, [%[i]]\n\t"
        "fneg v0.8h, v1.8h\n\t"
        "fabs v2.8h, v1.8h\n\t"
        "str q0, [%[n]]\n\t"
        "str q2, [%[a]]"
        : : [i] "r"(in), [n] "r"(neg), [a] "r"(absv)
        : "v0", "v1", "v2", "memory");

    for (unsigned i = 0; i < 8; i++) {
        if (neg[i] != (uint16_t)(in[i] ^ 0x8000)) {
            printf("FAIL: fneg %u got %#x want %#x\n", i, neg[i], in[i] ^ 0x8000);
            failures++;
        }
        if (absv[i] != (uint16_t)(in[i] & 0x7fff)) {
            printf("FAIL: fabs %u got %#x want %#x\n", i, absv[i], in[i] & 0x7fff);
            failures++;
        }
    }

    if (failures)
        return 1;
    printf("PASS: fneg/fabs.8h\n");
    return 0;
}
