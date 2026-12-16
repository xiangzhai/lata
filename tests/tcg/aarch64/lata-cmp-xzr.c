/*
 * LATA compare/flag-writing results-elision regression test.
 *
 * ADDS/SUBS (immediate, shifted and extended register) and logical ANDS/
 * BICS with Rd=XZR must still produce exact NZCV flags and must not modify
 * their source registers when the untaken result write is elided.
 */

#include <stdint.h>
#include <stdio.h>

static uint32_t nzcv_add64(uint64_t a, uint64_t b, uint64_t cin)
{
    unsigned __int128 s = (unsigned __int128)a + b + cin;
    uint64_t r = (uint64_t)s;
    return ((uint32_t)(r >> 63) << 31) |
           ((uint32_t)(r == 0) << 30) |
           ((uint32_t)((uint64_t)(s >> 64) & 1) << 29) |
           ((uint32_t)((((a ^ r) & (b ^ r)) >> 63) & 1) << 28);
}

static uint32_t nzcv_sub64(uint64_t a, uint64_t b)
{
    uint64_t r = a - b;
    return ((uint32_t)(r >> 63) << 31) |
           ((uint32_t)(r == 0) << 30) |
           ((uint32_t)(a >= b) << 29) |
           ((uint32_t)((((a ^ b) & (a ^ r)) >> 63) & 1) << 28);
}

static uint32_t nzcv_add32(uint32_t a, uint32_t b)
{
    uint64_t s = (uint64_t)a + b;
    uint32_t r = (uint32_t)s;
    return ((r >> 31) << 31) | ((r == 0) << 30) |
           ((uint32_t)((s >> 32) & 1) << 29) |
           ((uint32_t)((((a ^ r) & (b ^ r)) >> 31) & 1) << 28);
}

static uint32_t nzcv_sub32(uint32_t a, uint32_t b)
{
    uint32_t r = a - b;
    return ((r >> 31) << 31) | ((r == 0) << 30) |
           ((uint32_t)(a >= b) << 29) |
           ((uint32_t)((((a ^ b) & (a ^ r)) >> 31) & 1) << 28);
}

static uint32_t nzcv_logic64(uint64_t r)
{
    return ((uint32_t)(r >> 63) << 31) | ((uint32_t)(r == 0) << 30);
}

static uint32_t nzcv_logic32(uint32_t r)
{
    return ((r >> 31) << 31) | ((uint32_t)(r == 0) << 30);
}

static const uint64_t vals[] = {
    0, 1, 17, 0x7fffffffffffffffULL, 0x8000000000000000ULL,
    0xffffffffffffffffULL, 0x63309429d6d1c7c0ULL,
    0x00000000ffffffffULL, 0xffffffff00000000ULL,
};

#define CHECK(cond, what) do {                                         \
    if (!(cond)) {                                                     \
        printf("FAIL: %s\n", what);                                    \
        failures++;                                                    \
    }                                                                  \
} while (0)

#define RUN_CMP_IMM(NAME, INSN, IMM, EXPECT, BITS)                      \
    static int test_##NAME(void)                                       \
    {                                                                  \
        int failures = 0;                                              \
        for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {  \
            uint64_t a = (BITS) == 64 ? vals[i] :                    \
                         (uint32_t)(vals[i] * 0x9e3779b97f4a7c15ULL);  \
            uint64_t outa, flags;                                      \
            asm volatile(                                              \
                "mov x19, %2\n\t"                                      \
                INSN "\n\t"                                           \
                "mrs x22, nzcv\n\t"                                    \
                "mov %0, x19\n\t"                                      \
                "mov %1, x22"                                          \
                : "=&r"(outa), "=&r"(flags)                            \
                : "r"(a)                                               \
                : "x19", "x22", "cc");                                \
            CHECK(outa == a, #NAME " source changed");                \
            CHECK(flags == (EXPECT), #NAME " flags");                 \
        }                                                              \
        return failures;                                               \
    }

#define RUN_CMP_REG(NAME, INSN, EXPECT)                                \
    static int test_##NAME(void)                                       \
    {                                                                  \
        int failures = 0;                                              \
        for (size_t i = 0; i < sizeof(vals) / sizeof(vals[0]); i++) {  \
            for (size_t j = 0; j < sizeof(vals) / sizeof(vals[0]); j++) \
            {                                                          \
                uint64_t a = vals[i], b = vals[j];                     \
                uint64_t outa, outb, flags;                            \
                uint64_t preset = 0x30000000ULL;                       \
                asm volatile(                                          \
                    "mov x19, %3\n\t"                                  \
                    "mov x20, %4\n\t"                                  \
                    "mov x21, %5\n\t"                                  \
                    "msr nzcv, x21\n\t"                                \
                    INSN "\n\t"                                       \
                    "mrs x22, nzcv\n\t"                                \
                    "mov %0, x19\n\t"                                  \
                    "mov %1, x20\n\t"                                  \
                    "mov %2, x22"                                      \
                    : "=&r"(outa), "=&r"(outb), "=&r"(flags)          \
                    : "r"(a), "r"(b), "r"(preset)                     \
                    : "x19", "x20", "x21", "x22", "cc");             \
                CHECK(outa == a && outb == b, #NAME " source changed");\
                CHECK(flags == (EXPECT), #NAME " flags");             \
            }                                                          \
        }                                                              \
        return failures;                                               \
    }

RUN_CMP_IMM(cmp_xzr_imm64, "cmp x19, #17", 17,
            nzcv_sub64(a, 17), 64)
RUN_CMP_IMM(cmn_xzr_imm64, "cmn x19, #17", 17,
            nzcv_add64(a, 17, 0), 64)
RUN_CMP_IMM(cmp_xzr_imm32, "cmp w19, #17", 17,
            nzcv_sub32((uint32_t)a, 17), 32)
RUN_CMP_IMM(cmn_xzr_imm32, "cmn w19, #17", 17,
            nzcv_add32((uint32_t)a, 17), 32)
RUN_CMP_IMM(cmp_xzr_imm_zero64, "cmp x19, #0", 0,
            nzcv_sub64(a, 0), 64)
RUN_CMP_IMM(cmn_xzr_imm_zero64, "cmn x19, #0", 0,
            nzcv_add64(a, 0, 0), 64)
RUN_CMP_IMM(cmp_xzr_imm_zero32, "cmp w19, #0", 0,
            nzcv_sub32((uint32_t)a, 0), 32)
RUN_CMP_IMM(cmn_xzr_imm_zero32, "cmn w19, #0", 0,
            nzcv_add32((uint32_t)a, 0), 32)

RUN_CMP_REG(cmp_xzr_shifted, "cmp x19, x20, lsl #1",
            nzcv_sub64(a, b << 1))
RUN_CMP_REG(cmn_xzr_shifted, "cmn x19, x20, lsr #3",
            nzcv_add64(a, b >> 3, 0))
RUN_CMP_REG(cmp_xzr_ext_sxtw, "cmp x19, w20, sxtw #2",
            nzcv_sub64(a, (uint64_t)((int64_t)(int32_t)(uint32_t)b << 2)))
RUN_CMP_REG(cmn_xzr_ext_uxtw, "cmn x19, w20, uxtw #2",
            nzcv_add64(a, (uint64_t)(uint32_t)b << 2, 0))
RUN_CMP_REG(tst_xzr64, "tst x19, x20",
            nzcv_logic64(a & b))
RUN_CMP_REG(tst_xzr32, "tst w19, w20",
            nzcv_logic32((uint32_t)a & (uint32_t)b))
RUN_CMP_REG(bics_xzr64, "bics xzr, x19, x20",
            nzcv_logic64(a & ~b))

int main(void)
{
    int failures = 0;

    failures += test_cmp_xzr_imm64();
    failures += test_cmn_xzr_imm64();
    failures += test_cmp_xzr_imm32();
    failures += test_cmn_xzr_imm32();
    failures += test_cmp_xzr_imm_zero64();
    failures += test_cmn_xzr_imm_zero64();
    failures += test_cmp_xzr_imm_zero32();
    failures += test_cmn_xzr_imm_zero32();
    failures += test_cmp_xzr_shifted();
    failures += test_cmn_xzr_shifted();
    failures += test_cmp_xzr_ext_sxtw();
    failures += test_cmn_xzr_ext_uxtw();
    failures += test_tst_xzr64();
    failures += test_tst_xzr32();
    failures += test_bics_xzr64();

    if (failures) {
        printf("lata-cmp-xzr: %d failures\n", failures);
        return 1;
    }
    printf("lata-cmp-xzr: all tests passed\n");
    return 0;
}
