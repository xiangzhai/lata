/*
 * LATA SHA-512 crypto-instruction regression test.
 *
 * The three-register SHA-512 opcode is bits 11:10 and bit 14 selects the
 * SM3/SM4 group.  The translator used to read bit 10 as the group selector
 * and bits 13:12 as the opcode, so SHA512H2 was executed as SM3PARTW1 and
 * SHA512SU1 as SHA512H.  TLS 1.3 suites that use SHA-384 then failed with
 * "bad record mac".
 *
 * Each instruction is checked against the SHA-512 round functions written
 * out in C.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>

static uint64_t rotr(uint64_t x, unsigned n)
{
    return (x >> n) | (x << (64 - n));
}

static uint64_t big_sigma0(uint64_t x)
{
    return rotr(x, 28) ^ rotr(x, 34) ^ rotr(x, 39);
}

static uint64_t big_sigma1(uint64_t x)
{
    return rotr(x, 14) ^ rotr(x, 18) ^ rotr(x, 41);
}

static uint64_t small_sigma0(uint64_t x)
{
    return rotr(x, 1) ^ rotr(x, 8) ^ (x >> 7);
}

static uint64_t small_sigma1(uint64_t x)
{
    return rotr(x, 19) ^ rotr(x, 61) ^ (x >> 6);
}

static uint64_t choose(uint64_t x, uint64_t y, uint64_t z)
{
    return (x & y) ^ (~x & z);
}

static uint64_t majority(uint64_t x, uint64_t y, uint64_t z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}

static void sha512h_ref(uint64_t d[2], const uint64_t n[2], const uint64_t m[2])
{
    uint64_t d0 = d[0], d1 = d[1];
    d1 += big_sigma1(m[1]) + choose(m[1], n[0], n[1]);
    d0 += big_sigma1(d1 + m[0]) + choose(d1 + m[0], m[1], n[0]);
    d[0] = d0;
    d[1] = d1;
}

static void sha512h2_ref(uint64_t d[2], const uint64_t n[2], const uint64_t m[2])
{
    uint64_t d0 = d[0], d1 = d[1];
    d1 += big_sigma0(m[0]) + majority(n[0], m[1], m[0]);
    d0 += big_sigma0(d1) + majority(d1, m[0], m[1]);
    d[0] = d0;
    d[1] = d1;
}

static void sha512su0_ref(uint64_t d[2], const uint64_t n[2])
{
    uint64_t d0 = d[0], d1 = d[1];
    d0 += small_sigma0(d1);
    d1 += small_sigma0(n[0]);
    d[0] = d0;
    d[1] = d1;
}

static void sha512su1_ref(uint64_t d[2], const uint64_t n[2], const uint64_t m[2])
{
    d[0] += small_sigma1(n[0]) + m[0];
    d[1] += small_sigma1(n[1]) + m[1];
}

static int check(const char *name, const uint64_t got[2], const uint64_t want[2])
{
    if (got[0] == want[0] && got[1] == want[1])
        return 0;
    printf("FAIL: %s got %016llx:%016llx want %016llx:%016llx\n", name,
           (unsigned long long)got[0], (unsigned long long)got[1],
           (unsigned long long)want[0], (unsigned long long)want[1]);
    return 1;
}

int main(void)
{
    const uint64_t d[2] = { 0x0123456789abcdefULL, 0xfedcba9876543210ULL };
    const uint64_t n[2] = { 0x1111222233334444ULL, 0x5555666677778888ULL };
    const uint64_t m[2] = { 0x9999aaaabbbbccccULL, 0xddddeeeeffff0000ULL };
    uint64_t got[2], want[2];
    int failures = 0;

    __asm__ volatile("ldr q0, [%[d]]\n\t"
                     "ldr q1, [%[n]]\n\t"
                     "ldr q2, [%[m]]\n\t"
                     "sha512h q0, q1, v2.2d\n\t"
                     "str q0, [%[o]]"
                     : : [d] "r"(d), [n] "r"(n), [m] "r"(m), [o] "r"(got)
                     : "v0", "v1", "v2", "memory");
    want[0] = d[0]; want[1] = d[1];
    sha512h_ref(want, n, m);
    failures += check("sha512h", got, want);

    __asm__ volatile("ldr q0, [%[d]]\n\t"
                     "ldr q1, [%[n]]\n\t"
                     "ldr q2, [%[m]]\n\t"
                     "sha512h2 q0, q1, v2.2d\n\t"
                     "str q0, [%[o]]"
                     : : [d] "r"(d), [n] "r"(n), [m] "r"(m), [o] "r"(got)
                     : "v0", "v1", "v2", "memory");
    want[0] = d[0]; want[1] = d[1];
    sha512h2_ref(want, n, m);
    failures += check("sha512h2", got, want);

    __asm__ volatile("ldr q0, [%[d]]\n\t"
                     "ldr q1, [%[n]]\n\t"
                     "sha512su0 v0.2d, v1.2d\n\t"
                     "str q0, [%[o]]"
                     : : [d] "r"(d), [n] "r"(n), [o] "r"(got)
                     : "v0", "v1", "memory");
    want[0] = d[0]; want[1] = d[1];
    sha512su0_ref(want, n);
    failures += check("sha512su0", got, want);

    __asm__ volatile("ldr q0, [%[d]]\n\t"
                     "ldr q1, [%[n]]\n\t"
                     "ldr q2, [%[m]]\n\t"
                     "sha512su1 v0.2d, v1.2d, v2.2d\n\t"
                     "str q0, [%[o]]"
                     : : [d] "r"(d), [n] "r"(n), [m] "r"(m), [o] "r"(got)
                     : "v0", "v1", "v2", "memory");
    want[0] = d[0]; want[1] = d[1];
    sha512su1_ref(want, n, m);
    failures += check("sha512su1", got, want);

    if (failures)
        return 1;
    printf("PASS: sha512 instructions\n");
    return 0;
}
