/*
 * LATA STR immediate-offset regression test.
 *
 * Covers byte/halfword/word/doubleword immediate stores at small and large
 * offsets, including the path where an offset is added to the base register.
 * The translator must emit the store without clobbering the base register or
 * producing a stale value when several offsets share one base.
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
    uint8_t buf[0x1000] __attribute__((aligned(16)));
    uint8_t small[64] __attribute__((aligned(16)));
    uint64_t out;
    uint64_t base_after;

    memset(buf, 0, sizeof(buf));
    memset(small, 0xaa, sizeof(small));

    /* Small offsets through one base register. */
    __asm__ volatile(
        "mov x9, %[p]\n\t"
        "mov w10, #0x55\n\t"
        "strb w10, [x9, #1]\n\t"
        "mov w10, #0x1234\n\t"
        "strh w10, [x9, #6]\n\t"
        "movz w10, #0xcdef\n\t"
        "movk w10, #0x89ab, lsl #16\n\t"
        "str w10, [x9, #12]\n\t"
        "movz x10, #0x7788\n\t"
        "movk x10, #0x5566, lsl #16\n\t"
        "movk x10, #0x3344, lsl #32\n\t"
        "movk x10, #0x1122, lsl #48\n\t"
        "str x10, [x9, #24]\n\t"
        : [p] "=r"(out)
        : "0"(small)
        : "x9", "x10", "memory");
    CHECK(out == (uint64_t) small, "base register changed by small stores");
    CHECK(small[0] == 0xaa && small[1] == 0x55 && small[2] == 0xaa,
          "STRB offset result: %02x %02x %02x", small[0], small[1], small[2]);
    CHECK(small[6] == 0x34 && small[7] == 0x12, "STRH offset result: %02x %02x",
          small[6], small[7]);
    CHECK(small[12] == 0xef && small[13] == 0xcd &&
          small[14] == 0xab && small[15] == 0x89,
          "STR W offset result: %02x%02x%02x%02x",
          small[12], small[13], small[14], small[15]);
    CHECK(memcmp(&small[24], "\x88\x77\x66\x55\x44\x33\x22\x11", 8) == 0,
          "STR X offset result");

    /* Large immediate offset (> 0x7ff), which needs an address temp. */
    __asm__ volatile(
        "mov x9, %[p]\n\t"
        "mov x10, %[in]\n\t"
        "str x10, [x9, #0x820]\n\t"
        "ldr x11, [x9, #0x820]\n\t"
        "mov %[v], x11\n\t"
        "mov %[b], x9\n\t"
        : [v] "=r"(out), [b] "=&r"(base_after)
        : [p] "r"(buf), [in] "r"(0x1122334455667788ULL)
        : "x9", "x10", "x11", "memory");
    CHECK(out == 0x1122334455667788ULL, "STR large offset value: %llx",
          (unsigned long long) out);
    CHECK(base_after == (uint64_t) buf, "base register changed by large store");

    /* Consecutive offsets must not reuse a clobbered base temp. */
    __asm__ volatile(
        "mov x9, %[p]\n\t"
        "movz w10, #0x1111\n\t"
        "movk w10, #0x1111, lsl #16\n\t"
        "str w10, [x9, #0x10]\n\t"
        "movz w10, #0x2222\n\t"
        "movk w10, #0x2222, lsl #16\n\t"
        "str w10, [x9, #0x20]\n\t"
        "movz w10, #0x3333\n\t"
        "movk w10, #0x3333, lsl #16\n\t"
        "str w10, [x9, #0x30]\n\t"
        : [p] "=r"(out)
        : "0"(small)
        : "x9", "x10", "memory");
    CHECK(out == (uint64_t) small, "base register changed by consecutive stores");
    CHECK(small[0x10] == 0x11 && small[0x20] == 0x22 && small[0x30] == 0x33,
          "consecutive offset stores: %02x %02x %02x",
          small[0x10], small[0x20], small[0x30]);

    if (failures) {
        fprintf(stderr, "lata-str-imm: %d failure(s)\n", failures);
        return 1;
    }
    puts("lata-str-imm: all tests passed");
    return 0;
}
