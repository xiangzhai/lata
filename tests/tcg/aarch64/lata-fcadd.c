/*
 * Regression test: FCADD with single-precision lanes.
 *
 * FCADD .4s is encoded with size==2 (the code checked size==0, so it always
 * took the double-precision path and produced garbage), and the 4S
 * translation needs eight host floating-point temporaries.  LSX vilvl/vilvh
 * also name their second source first, which the old lane shuffles got
 * backwards.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>

static int failures;

static void check(const char *what, const float *got, const float *want)
{
    for (int i = 0; i < 4; i++) {
        if (got[i] != want[i]) {
            printf("FAIL: %s lane %d: got %f, want %f\n",
                   what, i, got[i], want[i]);
            failures++;
        }
    }
}

int main(void)
{
    float in[4] = { 1.0f, 2.0f, 3.0f, 4.0f };
    float other[4] = { 10.0f, 20.0f, 30.0f, 40.0f };
    float out[4];
    float want90[4] = { -19.0f, 12.0f, -37.0f, 34.0f };
    float want270[4] = { 21.0f, -8.0f, 43.0f, -26.0f };

    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "ldr q2, [%[other]]\n\t"
        "fcadd v0.4s, v1.4s, v2.4s, #90\n\t"
        "str q0, [%[out]]\n\t"
        :
        : [in] "r"(in), [other] "r"(other), [out] "r"(out)
        : "v0", "v1", "v2", "memory");
    check("fcadd #90", out, want90);

    __asm__ volatile(
        "ldr q1, [%[in]]\n\t"
        "ldr q2, [%[other]]\n\t"
        "fcadd v0.4s, v1.4s, v2.4s, #270\n\t"
        "str q0, [%[out]]\n\t"
        :
        : [in] "r"(in), [other] "r"(other), [out] "r"(out)
        : "v0", "v1", "v2", "memory");
    check("fcadd #270", out, want270);

    if (failures) {
        return 1;
    }
    printf("PASS: fcadd 4s\n");
    return 0;
}
