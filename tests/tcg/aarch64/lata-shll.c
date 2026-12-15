/*
 * Regression test: SHLL/SHLL2 must write back an unmapped destination register.
 *
 * handle_shll() allocated its destination with alloc_fpr_src() and never called
 * store_fpr_dst().  For destination vectors v5-v31, which are memory backed
 * rather than pinned to a host register, the widened result was computed in a
 * temporary and dropped, leaving the guest register unchanged.  SHLL/SHLL2 are
 * aliases of SSHLL/USHLL with the shift equal to the element size.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(const char *name, const void *got, const void *want, size_t n)
{
    if (memcmp(got, want, n) != 0) {
        fprintf(stderr, "FAIL: %s\n  got:  ", name);
        for (size_t i = 0; i < n; i++)
            fprintf(stderr, "%02x", ((const uint8_t *) got)[i]);
        fprintf(stderr, "\n  want: ");
        for (size_t i = 0; i < n; i++)
            fprintf(stderr, "%02x", ((const uint8_t *) want)[i]);
        fprintf(stderr, "\n");
        failures++;
    }
}

int main(void)
{
    uint8_t in[16], out[16], want[16];
    for (int i = 0; i < 16; i++)
        in[i] = (uint8_t) (i * 17 + 3);

    /* SHLL/SHLL2 byte -> halfword, shift 8. */
    memset(out, 0xaa, sizeof(out));
    memset(want, 0, sizeof(want));
    for (int i = 0; i < 8; i++) {
        uint16_t v = (uint16_t) in[i] << 8;
        memcpy(want + i * 2, &v, 2);
    }
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "shll v5.8h, v1.8b, #8\n\t"
        "str q5, [%[out]]\n\t"
        : : [in] "r"(in), [out] "r"(out) : "v1", "v5", "memory");
    check("shll v5.8h, v1.8b, #8", out, want, sizeof(out));

    memset(out, 0xaa, sizeof(out));
    memset(want, 0, sizeof(want));
    for (int i = 0; i < 8; i++) {
        uint16_t v = (uint16_t) in[8 + i] << 8;
        memcpy(want + i * 2, &v, 2);
    }
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "shll2 v31.8h, v1.16b, #8\n\t"
        "str q31, [%[out]]\n\t"
        : : [in] "r"(in), [out] "r"(out) : "v1", "v31", "memory");
    check("shll2 v31.8h, v1.16b, #8", out, want, sizeof(out));

    /* SHLL/SHLL2 halfword -> word, shift 16. */
    memset(out, 0xaa, sizeof(out));
    memset(want, 0, sizeof(want));
    {
        uint32_t v = (uint32_t) in[0] | ((uint32_t) in[1] << 8);
        v <<= 16;
        memcpy(want, &v, 4);
        v = (uint32_t) in[2] | ((uint32_t) in[3] << 8);
        v <<= 16;
        memcpy(want + 4, &v, 4);
        v = (uint32_t) in[4] | ((uint32_t) in[5] << 8);
        v <<= 16;
        memcpy(want + 8, &v, 4);
        v = (uint32_t) in[6] | ((uint32_t) in[7] << 8);
        v <<= 16;
        memcpy(want + 12, &v, 4);
    }
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "shll v17.4s, v1.4h, #16\n\t"
        "str q17, [%[out]]\n\t"
        : : [in] "r"(in), [out] "r"(out) : "v1", "v17", "memory");
    check("shll v17.4s, v1.4h, #16", out, want, sizeof(out));

    memset(out, 0xaa, sizeof(out));
    memset(want, 0, sizeof(want));
    for (int i = 0; i < 4; i++) {
        uint32_t v = (uint32_t) in[8 + i * 2] |
                     ((uint32_t) in[9 + i * 2] << 8);
        v <<= 16;
        memcpy(want + i * 4, &v, 4);
    }
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "shll2 v6.4s, v1.8h, #16\n\t"
        "str q6, [%[out]]\n\t"
        : : [in] "r"(in), [out] "r"(out) : "v1", "v6", "memory");
    check("shll2 v6.4s, v1.8h, #16", out, want, sizeof(out));

    /* SHLL/SHLL2 word -> doubleword, shift 32. */
    memset(out, 0xaa, sizeof(out));
    memset(want, 0, sizeof(want));
    for (int i = 0; i < 2; i++) {
        uint64_t v = (uint64_t) in[i * 4] |
                     ((uint64_t) in[i * 4 + 1] << 8) |
                     ((uint64_t) in[i * 4 + 2] << 16) |
                     ((uint64_t) in[i * 4 + 3] << 24);
        v <<= 32;
        memcpy(want + i * 8, &v, 8);
    }
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "shll v7.2d, v1.2s, #32\n\t"
        "str q7, [%[out]]\n\t"
        : : [in] "r"(in), [out] "r"(out) : "v1", "v7", "memory");
    check("shll v7.2d, v1.2s, #32", out, want, sizeof(out));

    memset(out, 0xaa, sizeof(out));
    memset(want, 0, sizeof(want));
    for (int i = 0; i < 2; i++) {
        uint64_t v = (uint64_t) in[8 + i * 4] |
                     ((uint64_t) in[9 + i * 4] << 8) |
                     ((uint64_t) in[10 + i * 4] << 16) |
                     ((uint64_t) in[11 + i * 4] << 24);
        v <<= 32;
        memcpy(want + i * 8, &v, 8);
    }
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "shll2 v18.2d, v1.4s, #32\n\t"
        "str q18, [%[out]]\n\t"
        : : [in] "r"(in), [out] "r"(out) : "v1", "v18", "memory");
    check("shll2 v18.2d, v1.4s, #32", out, want, sizeof(out));

    if (failures)
        return 1;
    printf("PASS: shll/shll2 write back unmapped destinations\n");
    return 0;
}
