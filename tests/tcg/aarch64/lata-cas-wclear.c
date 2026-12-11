/*
 * Regression test: a 64-bit CAS must not see stale high bits from a
 * preceding W write.
 *
 * The translator defers clearing the upper 32 bits of a guest register after
 * a W write (w_write_flag).  CAS never called clear_gpr_high() on its
 * operands, so a 64-bit compare or store used the old high half: a W write
 * of 0x80000000 compared as 0xffffffff80000000.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdint.h>
#include <stdio.h>

static int failures;

static void check(const char *what, uint64_t got, uint64_t want)
{
    if (got != want) {
        printf("FAIL: %s: got %#llx, want %#llx\n",
               what, (unsigned long long)got, (unsigned long long)want);
        failures++;
    }
}

int main(void)
{
    /* The low half is 0x80000000 and the high half is stale garbage.  A W
     * ALU write must make the guest X register 0x0000000080000000, while the
     * host register still holds the sign-extended 0xffffffff80000000. */
    uint64_t junk = 0xdeadbeef80000000ULL;
    uint64_t expected = 0x123456789abcdef0ULL;
    uint64_t new_value = 0xa5a5a5a5deadbeefULL;
    volatile uint64_t slot;

    /* Compare expected: W write of 0x80000000 must compare as zero-extended. */
    slot = 0x0000000080000000ULL;
    __asm__ volatile(
        "ldr x1, [%[junk]]\n\t"
        "add w1, w1, #0\n\t"
        "ldr x2, [%[new_value]]\n\t"
        "casal x1, x2, [%[slot]]\n\t"
        :
        : [junk] "r"(&junk), [new_value] "r"(&new_value), [slot] "r"(&slot)
        : "x1", "x2", "memory");
    check("casal expected", slot, new_value);

    /* Store value: the 64-bit store must also use the zero-extended X reg. */
    slot = expected;
    __asm__ volatile(
        "ldr x1, [%[expected]]\n\t"
        "ldr x2, [%[junk]]\n\t"
        "add w2, w2, #0\n\t"
        "casal x1, x2, [%[slot]]\n\t"
        :
        : [expected] "r"(&expected), [junk] "r"(&junk), [slot] "r"(&slot)
        : "x1", "x2", "memory");
    check("casal new value", slot, 0x0000000080000000ULL);

    if (failures) {
        return 1;
    }
    printf("PASS: casal W-write\n");
    return 0;
}
