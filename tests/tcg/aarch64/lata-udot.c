/*
 * LATA UDOT/SDOT regression test.
 *
 * The IR1 dispatch used to classify the AdvSIMD three-register-same-extra
 * dot-product encodings as FCADD (bit 29 is set in both, and the old check
 * ignored the opcode field).  UDOT then executed complex adds instead of
 * multiplies.  JSC's BitVector::count() is built from UDOT; a wrong count
 * made a WTF hash table grow to a garbage size and hit a RELEASE_ASSERT.
 *
 * The dot-product handler also used to overwrite Vd instead of accumulating
 * into it, and grouped two bytes per lane instead of the four an ARM lane
 * holds.  Each case below pins one of those properties, and the Q=0 case
 * checks that the upper 64 bits of the destination are left alone.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;

static void check(const char *what, uint32_t got, uint32_t want)
{
    if (got != want) {
        printf("FAIL: %s: got %#x, want %#x\n", what, got, want);
        failures++;
    }
}

int main(void)
{
    uint8_t bytes[16];
    uint32_t acc[4];
    uint32_t out[4];

    for (unsigned i = 0; i < 16; i++)
        bytes[i] = i;
    memset(acc, 0, sizeof(acc));

    /* UDOT.4S: lane i sums bytes 4i..4i+3.  Two 64-bit halves must be
     * combined before the pair sums are placed in a lane. */
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "movi v2.16b, #1\n\t"
        "ldr q0, [%[acc]]\n\t"
        "udot v0.4s, v1.16b, v2.16b\n\t"
        "str q0, [%[out]]\n\t"
        :
        : [in] "r"(bytes), [acc] "r"(acc), [out] "r"(out)
        : "v0", "v1", "v2", "memory");
    check("udot lane 0", out[0], 6);
    check("udot lane 1", out[1], 22);
    check("udot lane 2", out[2], 38);
    check("udot lane 3", out[3], 54);

    /* UDOT accumulates into Vd. */
    acc[0] = acc[1] = acc[2] = acc[3] = 0x1000;
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "movi v2.16b, #1\n\t"
        "ldr q0, [%[acc]]\n\t"
        "udot v0.4s, v1.16b, v2.16b\n\t"
        "str q0, [%[out]]\n\t"
        :
        : [in] "r"(bytes), [acc] "r"(acc), [out] "r"(out)
        : "v0", "v1", "v2", "memory");
    check("udot acc lane 0", out[0], 0x1006);
    check("udot acc lane 1", out[1], 0x1016);
    check("udot acc lane 2", out[2], 0x1026);
    check("udot acc lane 3", out[3], 0x1036);

    /* Unsigned bytes are not sign-extended. */
    memset(bytes, 0xff, sizeof(bytes));
    memset(acc, 0, sizeof(acc));
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "movi v2.16b, #1\n\t"
        "ldr q0, [%[acc]]\n\t"
        "udot v0.4s, v1.16b, v2.16b\n\t"
        "str q0, [%[out]]\n\t"
        :
        : [in] "r"(bytes), [acc] "r"(acc), [out] "r"(out)
        : "v0", "v1", "v2", "memory");
    check("udot 0xff lane 0", out[0], 4 * 255);
    check("udot 0xff lane 3", out[3], 4 * 255);

    /* SDOT: -1 times 1, four bytes per lane. */
    memset(bytes, 0xff, sizeof(bytes));
    memset(acc, 0, sizeof(acc));
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "movi v2.16b, #1\n\t"
        "ldr q0, [%[acc]]\n\t"
        "sdot v0.4s, v1.16b, v2.16b\n\t"
        "str q0, [%[out]]\n\t"
        :
        : [in] "r"(bytes), [acc] "r"(acc), [out] "r"(out)
        : "v0", "v1", "v2", "memory");
    check("sdot lane 0", out[0], (uint32_t)-4);
    check("sdot lane 3", out[3], (uint32_t)-4);

    /* UDOT.2S updates only the low two lanes and leaves the upper half. */
    for (unsigned i = 0; i < 16; i++)
        bytes[i] = i;
    acc[0] = 0x11111111;
    acc[1] = 0x22222222;
    acc[2] = 0xaaaaaaaa;
    acc[3] = 0xbbbbbbbb;
    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "movi v2.16b, #1\n\t"
        "ldr q0, [%[acc]]\n\t"
        "udot v0.2s, v1.8b, v2.8b\n\t"
        "str q0, [%[out]]\n\t"
        :
        : [in] "r"(bytes), [acc] "r"(acc), [out] "r"(out)
        : "v0", "v1", "v2", "memory");
    check("udot.2s lane 0", out[0], 0x11111111 + 6);
    check("udot.2s lane 1", out[1], 0x22222222 + 22);
    check("udot.2s upper 0", out[2], 0xaaaaaaaa);
    check("udot.2s upper 1", out[3], 0xbbbbbbbb);

    if (failures) {
        printf("FAILED (%d)\n", failures);
        return 1;
    }
    printf("PASS: udot/sdot\n");
    return 0;
}
