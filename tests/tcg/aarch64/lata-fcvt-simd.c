/*
 * Regression test: scalar AdvSIMD FCVTNS/FCVTMS/FCVTPS/FCVTZS/FCVTAS must
 * write back an unmapped destination register.
 *
 * handle_fcvt() allocated its destination with alloc_fpr_dst() and never called
 * store_fpr_dst(), so for destinations v5-v31 (memory backed) the converted
 * integer was dropped and the guest register stayed unchanged.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check32(const char *name, const uint32_t got[4], int32_t want)
{
    uint32_t expect[4] = { (uint32_t) want, 0, 0, 0 };
    if (memcmp(got, expect, sizeof(expect)) != 0) {
        printf("FAIL: %s got %08x %08x %08x %08x want %08x 0 0 0\n",
               name, got[0], got[1], got[2], got[3], (uint32_t) want);
        failures++;
    }
}

static void check64(const char *name, const uint64_t got[2], int64_t want)
{
    uint64_t expect[2] = { (uint64_t) want, 0 };
    if (memcmp(got, expect, sizeof(expect)) != 0) {
        printf("FAIL: %s got %016llx %016llx want %016llx 0\n",
               name, (unsigned long long) got[0], (unsigned long long) got[1],
               (unsigned long long) expect[0]);
        failures++;
    }
}

#define TEST32(name, insn, value, want, vreg)                                 \
    do {                                                                      \
        float in = (value);                                                   \
        uint32_t out[4];                                                      \
        __asm__ volatile(                                                     \
            "ldr s1, [%[in]]\n\t"                                           \
            "movi v" #vreg ".16b, #0xaa\n\t"                                \
            insn " s" #vreg ", s1\n\t"                                      \
            "str q" #vreg ", [%[out]]\n\t"                                  \
            : : [in] "r"(&in), [out] "r"(out) : "v1", "v" #vreg, "memory");   \
        check32(name, out, (want));                                           \
    } while (0)

#define TEST64(name, insn, value, want, vreg)                                 \
    do {                                                                      \
        double in = (value);                                                  \
        uint64_t out[2];                                                      \
        __asm__ volatile(                                                     \
            "ldr d1, [%[in]]\n\t"                                           \
            "movi v" #vreg ".16b, #0xaa\n\t"                                \
            insn " d" #vreg ", d1\n\t"                                      \
            "str q" #vreg ", [%[out]]\n\t"                                  \
            : : [in] "r"(&in), [out] "r"(out) : "v1", "v" #vreg, "memory");   \
        check64(name, out, (want));                                           \
    } while (0)

int main(void)
{
    TEST32("fcvtns s5, s1", "fcvtns", 2.5f, 2, 5);
    TEST32("fcvtms s6, s1", "fcvtms", -2.5f, -3, 6);
    TEST32("fcvtps s17, s1", "fcvtps", -2.5f, -2, 17);
    TEST32("fcvtzs s18, s1", "fcvtzs", 3.75f, 3, 18);
    TEST32("fcvtas s31, s1", "fcvtas", -2.5f, -3, 31);
    TEST32("fcvtzu s7, s1", "fcvtzu", 3.75f, 3, 7);
    TEST64("fcvtns d5, d1", "fcvtns", -3.75, -4, 5);
    TEST64("fcvtms d19, d1", "fcvtms", -3.25, -4, 19);
    TEST64("fcvtzs d30, d1", "fcvtzs", 2.9, 2, 30);
    TEST64("fcvtzu d8, d1", "fcvtzu", 2.9, 2, 8);

    if (failures)
        return 1;
    printf("PASS: scalar simd fcvt writes back unmapped destinations\n");
    return 0;
}
