/*
 * LATA PMULL.P64 regression test.
 *
 * PMULL/PMULL2 with size 3 used to be decoded and then rejected as an
 * undefined instruction.  It is a carry-less 64 x 64 -> 128 multiply; Q
 * selects the low (PMULL) or high (PMULL2) 64-bit lane of each source.
 * The expected values below are the polynomial products of the inputs.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>

struct vector {
    uint64_t lo;
    uint64_t hi;
};

static struct vector run(uint64_t a, uint64_t b, int high)
{
    uint64_t va[2] = { a, a };
    uint64_t vb[2] = { b, b };
    uint64_t out[2];

    if (!high) {
        __asm__ volatile(
            "ldr q1, [%[a]]\n\t"
            "ldr q2, [%[b]]\n\t"
            "pmull v0.1q, v1.1d, v2.1d\n\t"
            "str q0, [%[o]]"
            : : [a] "r"(va), [b] "r"(vb), [o] "r"(out)
            : "v0", "v1", "v2", "memory");
    } else {
        __asm__ volatile(
            "ldr q1, [%[a]]\n\t"
            "ldr q2, [%[b]]\n\t"
            "pmull2 v0.1q, v1.2d, v2.2d\n\t"
            "str q0, [%[o]]"
            : : [a] "r"(va), [b] "r"(vb), [o] "r"(out)
            : "v0", "v1", "v2", "memory");
    }

    struct vector r = { out[0], out[1] };
    return r;
}

int main(void)
{
    static const struct {
        uint64_t a, b, lo, hi;
    } cases[] = {
        { 0x0123456789abcdefULL, 0xfedcba9876543210ULL, 0x40a0789828c810f0ULL, 0x00e038d8688850b0ULL },
        { 0xffffffffffffffffULL, 0xffffffffffffffffULL, 0x5555555555555555ULL, 0x5555555555555555ULL },
        { 0x8000000000000001ULL, 0x8000000000000001ULL, 0x0000000000000001ULL, 0x4000000000000000ULL },
        { 0x0000000000000001ULL, 0x0000000000000001ULL, 0x0000000000000001ULL, 0x0000000000000000ULL },
        { 0x0123456789abcdefULL, 0x0123456789abcdefULL, 0x4041444550515455ULL, 0x0001040510111415ULL },
        { 0xfedcba9876543210ULL, 0x0000000000000002ULL, 0xfdb97530eca86420ULL, 0x0000000000000001ULL },
    };
    int failures = 0;

    for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        for (int high = 0; high < 2; high++) {
            struct vector got = run(cases[i].a, cases[i].b, high);
            if (got.lo != cases[i].lo || got.hi != cases[i].hi) {
                printf("FAIL: %s a=%#llx b=%#llx: got %#llx:%#llx want %#llx:%#llx\n",
                       high ? "pmull2" : "pmull",
                       (unsigned long long)cases[i].a,
                       (unsigned long long)cases[i].b,
                       (unsigned long long)got.lo, (unsigned long long)got.hi,
                       (unsigned long long)cases[i].lo,
                       (unsigned long long)cases[i].hi);
                failures++;
            }
        }
    }

    if (failures)
        return 1;
    printf("PASS: pmull.p64\n");
    return 0;
}
