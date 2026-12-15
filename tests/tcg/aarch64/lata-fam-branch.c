/*
 * LATA FAM fast-path and PC-address cleaning regression test.
 *
 * Exercise indirect calls/returns through several registers, W-write high-bit
 * clearing, memory addressing, C calls with register arguments, and a
 * jump-table switch that repeatedly hits the FAM fast indirect-branch path.
 */
#include <stdint.h>
#include <stdio.h>

__asm__(
".text\n"
".p2align 2\n"
".global lata_fam_arith\n"
"lata_fam_arith:\n"
"  mov x11, x0\n"
"  mov x12, x1\n"
"  mov x16, x2\n"
"  add x11, x11, x12\n"
"  sub x12, x12, x16\n"
"  eor x16, x11, x12\n"
"  mov w3, w16\n"
"  mov w6, w12\n"
"  mov w7, w11\n"
"  add x0, x3, x6\n"
"  eor x0, x0, x7\n"
"  ret\n"
".p2align 2\n"
".global lata_fam_mem\n"
"lata_fam_mem:\n"
"  mov x11, x0\n"
"  mov x12, x1\n"
"  mov x16, x1\n"
"  add x16, x16, #3\n"
"  str x12, [x11, #0]\n"
"  str x16, [x11, #8]\n"
"  str x12, [x11, #16]\n"
"  mov x3, #8\n"
"  ldr x6, [x11, x3]\n"
"  ldr x7, [x11, #16]\n"
"  add x16, x6, x7\n"
"  mov x0, x16\n"
"  ret\n"
".p2align 2\n"
".global lata_call_reg_fns\n"
"lata_call_reg_fns:\n"
"  stp x29, x30, [sp, #-16]!\n"
"  stp x19, x20, [sp, #-16]!\n"
"  mov x19, x3\n"
"  mov x11, x0\n"
"  mov x12, x1\n"
"  mov x16, x2\n"
"  mov x0, x19\n"
"  blr x11\n"
"  mov x6, x0\n"
"  add x0, x19, #1\n"
"  blr x12\n"
"  add x20, x6, x0\n"
"  add x0, x19, #2\n"
"  blr x16\n"
"  add x0, x20, x0\n"
"  ldp x19, x20, [sp], #16\n"
"  ldp x29, x30, [sp], #16\n"
"  ret\n"
".p2align 2\n"
".global lata_call_via_x11_x16\n"
"lata_call_via_x11_x16:\n"
"  stp x29, x30, [sp, #-16]!\n"
"  mov x11, x0\n"
"  mov x16, x1\n"
"  mov x0, x2\n"
"  blr x11\n"
"  mov x0, x0\n"
"  mov x2, x0\n"
"  mov x0, x3\n"
"  blr x16\n"
"  add x0, x0, x2\n"
"  ldp x29, x30, [sp], #16\n"
"  ret\n"
);

uint64_t lata_fam_arith(uint64_t a, uint64_t b, uint64_t c);
uint64_t lata_fam_mem(uint64_t *buf, uint64_t val);
uint64_t lata_call_reg_fns(uint64_t fn1, uint64_t fn2, uint64_t fn3,
                           uint64_t arg);
uint64_t lata_call_via_x11_x16(uint64_t fn1, uint64_t fn2, uint64_t a,
                               uint64_t b);

__attribute__((noinline)) static uint64_t sum8(uint64_t a0, uint64_t a1,
                                                uint64_t a2, uint64_t a3,
                                                uint64_t a4, uint64_t a5,
                                                uint64_t a6, uint64_t a7)
{
    return a0 + 2 * a1 + 3 * a2 + 4 * a3 + 5 * a4 + 6 * a5 + 7 * a6 +
           8 * a7;
}

__attribute__((noinline)) static uint64_t mul3(uint64_t x) { return x * 3; }
__attribute__((noinline)) static uint64_t add7(uint64_t x) { return x + 7; }
__attribute__((noinline)) static uint64_t xor5(uint64_t x) { return x ^ 5; }

__attribute__((noinline)) static int jump_table(unsigned x)
{
    switch (x) {
    case 0: return 11;
    case 1: return 23;
    case 2: return 37;
    case 3: return 41;
    case 4: return 59;
    case 5: return 61;
    case 6: return 73;
    case 7: return 89;
    case 8: return 97;
    case 9: return 101;
    case 10: return 113;
    case 11: return 127;
    case 12: return 131;
    case 13: return 149;
    case 14: return 157;
    case 15: return 163;
    default: return 0;
    }
}

int main(void)
{
    static const int table[16] = {
        11, 23, 37, 41, 59, 61, 73, 89, 97, 101, 113, 127, 131, 149, 157, 163
    };
    uint64_t buf[4] = { 0, 0, 0, 0 };
    uint64_t a = 0x123456789abcdef0ULL;
    uint64_t b = 0xfedcba9876543210ULL;
    uint64_t c = 0x0f0f0f0f0f0f0f0fULL;

    uint64_t s11 = a + b;
    uint64_t s12 = b - c;
    uint64_t s16 = s11 ^ s12;
    uint64_t want = ((uint64_t)(uint32_t)s16 + (uint64_t)(uint32_t)s12) ^
                    (uint64_t)(uint32_t)s11;
    if (lata_fam_arith(a, b, c) != want) {
        printf("FAIL: arith mapping\n");
        return 1;
    }

    if (lata_fam_mem(buf, 0x1122334455667788ULL) !=
            0x1122334455667788ULL + 3 + 0x1122334455667788ULL) {
        printf("FAIL: memory mapping\n");
        return 2;
    }
    if (buf[0] != 0x1122334455667788ULL ||
        buf[1] != 0x1122334455667788ULL + 3 ||
        buf[2] != 0x1122334455667788ULL) {
        printf("FAIL: stores through mapped base\n");
        return 3;
    }

    for (uint64_t i = 0; i < 20000; i++) {
        uint64_t arg = i & 0xff;
        uint64_t r = lata_call_reg_fns((uint64_t)mul3, (uint64_t)add7,
                                       (uint64_t)xor5, arg);
        uint64_t exp = (arg * 3) + ((arg + 1) + 7) + ((arg + 2) ^ 5);
        if (r != exp) {
            printf("FAIL: indirect call mapping at %llu: got %llu want %llu\n",
                   (unsigned long long)i, (unsigned long long)r,
                   (unsigned long long)exp);
            return 4;
        }
        uint64_t r2 = lata_call_via_x11_x16((uint64_t)add7,
                                            (uint64_t)mul3,
                                            (i & 0xffff) << 12,
                                            (i & 0xffff) << 12);
        uint64_t v = (i & 0xffff) << 12;
        if (r2 != ((v + 7) + v * 3)) {
            printf("FAIL: second indirect call mapping at %llu\n",
                   (unsigned long long)i);
            return 5;
        }
    }

    for (uint64_t i = 0; i < 10000; i++) {
        uint64_t r = sum8(i, i + 1, i + 2, i + 3, i + 4, i + 5, i + 6, i + 7);
        uint64_t exp = 0;
        for (uint64_t k = 0; k < 8; k++)
            exp += (k + 1) * (i + k);
        if (r != exp) {
            printf("FAIL: sum8 at %llu\n", (unsigned long long)i);
            return 6;
        }
    }

    for (unsigned round = 0; round < 1000; round++) {
        for (unsigned x = 0; x < 16; x++) {
            if (jump_table(x) != table[x]) {
                printf("FAIL: jump table case %u\n", x);
                return 7;
            }
        }
    }

    puts("lata-fam-branch: all tests passed");
    return 0;
}
