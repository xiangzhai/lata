/*
 * Regression test: a fused compare/branch must clear deferred upper SIMD
 * lanes on its taken edge too.
 *
 * Scalar writes to a SIMD/FP register (such as LDR S5/D5) defer clearing the
 * untouched upper lanes and only mark the register dirty.  The CMP+B.cond
 * fusion emitted lata_vec_materialize_all_dirty() after the conditional
 * branch, so the taken edge skipped it and later full-register reads saw stale
 * upper lanes.  Fix: materialize before emitting the conditional branch.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>

static int failures;

__asm__(
".text\n"
".p2align 2\n"
".globl cmp_branch_vec_cmpi\n"
"cmp_branch_vec_cmpi:\n"
"    ldr q5, [x1]\n"
"    ldr s5, [x2]\n"
"    cmp x3, #0x123\n"
"    b.eq 1f\n"
"    str q5, [x0]\n"
"    ret\n"
"1:  str q5, [x0]\n"
"    ret\n"
".p2align 2\n"
".globl cmp_branch_vec_cmps\n"
"cmp_branch_vec_cmps:\n"
"    ldr q6, [x1]\n"
"    ldr s6, [x2]\n"
"    cmp x3, x4\n"
"    b.eq 2f\n"
"    str q6, [x0]\n"
"    ret\n"
"2:  str q6, [x0]\n"
"    ret\n"
".p2align 2\n"
".globl cmp_branch_vec_cmpe\n"
"cmp_branch_vec_cmpe:\n"
"    ldr q7, [x1]\n"
"    ldr d7, [x2]\n"
"    cmp x3, w4, uxtw #2\n"
"    b.eq 3f\n"
"    str q7, [x0]\n"
"    ret\n"
"3:  str q7, [x0]\n"
"    ret\n"
".p2align 2\n"
".globl cmp_branch_vec_shift\n"
"cmp_branch_vec_shift:\n"
"    ldr q8, [x1]\n"
"    ldr s8, [x2]\n"
"    cmp x3, x4, lsl #2\n"
"    b.eq 4f\n"
"    str q8, [x0]\n"
"    ret\n"
"4:  str q8, [x0]\n"
"    ret\n"
);

void cmp_branch_vec_cmpi(uint64_t out[2], const uint64_t oldv[2],
                         const uint32_t *val, uint64_t x, uint64_t y);
void cmp_branch_vec_cmps(uint64_t out[2], const uint64_t oldv[2],
                         const uint32_t *val, uint64_t x, uint64_t y);
void cmp_branch_vec_cmpe(uint64_t out[2], const uint64_t oldv[2],
                         const uint32_t *val, uint64_t x, uint64_t y);
void cmp_branch_vec_shift(uint64_t out[2], const uint64_t oldv[2],
                          const uint32_t *val, uint64_t x, uint64_t y);

static void check(const char *name, const uint64_t out[2], uint64_t want_low)
{
    if (out[0] != want_low || out[1] != 0) {
        printf("FAIL: %s got %016llx %016llx want %016llx 0000000000000000\n",
               name, (unsigned long long) out[0], (unsigned long long) out[1],
               (unsigned long long) want_low);
        failures++;
    }
}

int main(void)
{
    const uint64_t oldv[2] = { 0xaaaaaaaaaaaaaaaaULL, 0xbbbbbbbbbbbbbbbbULL };
    const uint32_t sval = 0x11223344u;
    const uint64_t dval = 0x1122334455667788ULL;
    uint64_t out[2] = { 0, 0 };

    cmp_branch_vec_cmpi(out, oldv, &sval, 0x123, 0);
    check("cmp immediate", out, sval);
    cmp_branch_vec_cmps(out, oldv, &sval, 7, 7);
    check("cmp register", out, sval);
    cmp_branch_vec_cmpe(out, oldv, (const uint32_t *) &dval, 4, 1);
    check("cmp extended", out, dval);
    cmp_branch_vec_shift(out, oldv, &sval, 20, 5);
    check("cmp shifted", out, sval);

    if (failures)
        return 1;
    printf("PASS: fused compare/branch materializes dirty SIMD on taken edge\n");
    return 0;
}
