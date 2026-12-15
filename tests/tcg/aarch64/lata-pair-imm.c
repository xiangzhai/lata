/*
 * LATA STP/LDP immediate-offset regression test.
 *
 * Exercises 32/64-bit and vector pair loads/stores with signed immediate
 * offsets, including positive and negative offsets and the vector offsets
 * that used to go through a temporary address register.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fputc('\n', stderr); \
        failures++; \
    } \
} while (0)

int main(void)
{
    uint64_t buf[64] __attribute__((aligned(16)));
    uint64_t v1 = 0x1122334455667788ULL;
    uint64_t v2 = 0x99aabbccddeeff00ULL;
    uint64_t a = 0, b = 0;
    uint32_t w1 = 0x12345678u, w2 = 0x9abcdef0u;
    uint32_t x = 0, y = 0;
    uint64_t base;

    memset(buf, 0, sizeof(buf));

    __asm__ volatile(
        "mov x9, %[p]\n\t"
        "stp %[v1], %[v2], [x9, #16]\n\t"
        "ldp %[a], %[b], [x9, #16]\n\t"
        "mov %[base], x9\n\t"
        : [a] "=&r"(a), [b] "=&r"(b), [base] "=&r"(base)
        : [p] "r"(buf), [v1] "r"(v1), [v2] "r"(v2)
        : "x9", "memory");
    CHECK(base == (uint64_t) buf, "base changed by STP offset");
    CHECK(buf[2] == v1 && buf[3] == v2, "STP offset wrote wrong slot: %llx %llx",
          (unsigned long long) buf[2], (unsigned long long) buf[3]);
    CHECK(a == v1 && b == v2, "STP/LDP X offset: %llx %llx",
          (unsigned long long) a, (unsigned long long) b);

    /* Base register aliases the first destination: both loads must use the
     * original base address. */
    {
        uint64_t alias_base, alias_other;
        __asm__ volatile(
            "mov x9, %[p]\n\t"
            "ldp x9, %[other], [x9, #16]\n\t"
            "mov %[first], x9\n\t"
            : [first] "=&r"(alias_base), [other] "=&r"(alias_other)
            : [p] "r"(buf)
            : "x9", "memory");
        CHECK(alias_base == v1 && alias_other == v2,
              "LDP base alias: %llx %llx",
              (unsigned long long) alias_base,
              (unsigned long long) alias_other);
    }

    __asm__ volatile(
        "mov x9, %[p]\n\t"
        "stp %w[w1], %w[w2], [x9, #-16]\n\t"
        "ldp %w[x], %w[y], [x9, #-16]\n\t"
        : [x] "=&r"(x), [y] "=&r"(y)
        : [p] "r"(buf + 32), [w1] "r"(w1), [w2] "r"(w2)
        : "x9", "memory");
    CHECK(x == w1 && y == w2, "STP/LDP W negative offset: %x %x", x, y);

    /* Vector pair: q registers at a positive offset. */
    __asm__ volatile(
        "mov x9, %[p]\n\t"
        "movi v0.4s, #1\n\t"
        "movi v1.4s, #2\n\t"
        "stp q0, q1, [x9, #32]\n\t"
        "ldp q2, q3, [x9, #32]\n\t"
        "umov w10, v2.s[0]\n\t"
        "umov w11, v3.s[0]\n\t"
        "mov %w[x], w10\n\t"
        "mov %w[y], w11\n\t"
        : [x] "=&r"(x), [y] "=&r"(y)
        : [p] "r"(buf)
        : "x9", "x10", "x11", "v0", "v1", "v2", "v3", "memory");
    CHECK(x == 1 && y == 2, "STP/LDP Q offset: %u %u", x, y);

    if (failures) {
        fprintf(stderr, "lata-pair-imm: %d failure(s)\n", failures);
        return 1;
    }
    puts("lata-pair-imm: all tests passed");
    return 0;
}
