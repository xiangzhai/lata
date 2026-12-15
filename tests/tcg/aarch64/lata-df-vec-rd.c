/*
 * Regression test: cross-instruction vector liveness must treat AdvSIMD
 * read-modify-write instructions (FMLA/MLA/BSL/...) and single-element
 * structure loads (LD1 {Vt.T}[index]) as reads of the old destination.
 *
 * With the dataflow optimisation enabled, a preceding scalar load such as
 * LDR S5 defers clearing the untouched upper lanes.  If the following
 * instruction's fact record omits the destination read, that scalar write is
 * not marked dirty/materialized before the instruction consumes the stale
 * lanes, so the vector result depends on garbage and LD1 preserves it.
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
".globl df_vec_rd_fmla\n"
"df_vec_rd_fmla:\n"
"    ldr q5, [x1]\n"
"    ldr q6, [x1, #16]\n"
"    ldr q7, [x1, #32]\n"
"    ldr s5, [x2]\n"
"    fmla v5.4s, v6.4s, v7.4s\n"
"    str q5, [x0]\n"
"    cbz x3, 1f\n"
"    ret\n"
"1:  ret\n"
".p2align 2\n"
".globl df_vec_rd_ld1\n"
"df_vec_rd_ld1:\n"
"    ldr q5, [x1]\n"
"    ldr s5, [x2]\n"
"    ld1 {v5.s}[1], [x1]\n"
"    str q5, [x0]\n"
"    cbz x3, 2f\n"
"    ret\n"
"2:  ret\n"
);

void df_vec_rd_fmla(uint32_t out[4], const uint64_t in[6],
                    const uint32_t *low, uint64_t flag);
void df_vec_rd_ld1(uint32_t out[4], const uint32_t in[4],
                   const uint32_t *low, uint64_t flag);

int main(void)
{
    const uint64_t fmla_in[6] = {
        0x3f8000003f800000ULL, 0x3f8000003f800000ULL,
        0x4000000040000000ULL, 0x4000000040000000ULL,
        0x4040000040400000ULL, 0x4040000040400000ULL,
    };
    const uint32_t ld1_in[4] = {
        0x11111111u, 0x22222222u, 0x33333333u, 0x44444444u,
    };
    const uint32_t low = 0x40800000u;
    uint32_t out[4];

    for (int i = 0; i < 8; i++) {
        df_vec_rd_fmla(out, fmla_in, &low, 1);
        if (out[0] != 0x41200000u || out[1] != 0x40c00000u ||
            out[2] != 0x40c00000u || out[3] != 0x40c00000u) {
            printf("FAIL: FMLA reads stale upper lanes: %08x %08x %08x %08x\n",
                   out[0], out[1], out[2], out[3]);
            failures++;
        }
    }

    for (int i = 0; i < 8; i++) {
        df_vec_rd_ld1(out, ld1_in, &low, 1);
        if (out[0] != 0x40800000u || out[1] != 0x11111111u ||
            out[2] != 0 || out[3] != 0) {
            printf("FAIL: LD1 element load keeps stale lanes: %08x %08x %08x %08x\n",
                   out[0], out[1], out[2], out[3]);
            failures++;
        }
    }

    if (failures)
        return 1;
    printf("PASS: read-modify-write SIMD uses high lanes from scalar writes\n");
    return 0;
}
