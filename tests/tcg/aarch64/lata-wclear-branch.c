/*
 * LATA fused compare/branch W-write high-clear regression test.
 *
 * A 32-bit write must zero the upper 32 bits of its destination.  The fused
 * CMP+branch pattern used to emit the boundary high-clear after the branch
 * instruction, so the taken edge kept stale high bits from the source.
 *
 * x19 carries a tagged length with bit 32 set, as JSC does while looking up an
 * interned string.  After "mov w9, w19", the compare-and-branch must leave
 * x9 = 6.  Using x9 as a 64-bit byte offset has to read the expected word; a
 * stale bit 32 lands in the 4 GiB hole above the test image and faults.
 */

#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>

static sigjmp_buf fault_jmp;

static void on_fault(int sig)
{
    (void)sig;
    siglongjmp(fault_jmp, 1);
}

static const uint8_t buf[8] = { 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h' };

int main(void)
{
    const uint64_t tagged_len = 0x100000006ULL;
    uint32_t out = 0;

    signal(SIGSEGV, on_fault);
    signal(SIGBUS, on_fault);

    if (sigsetjmp(fault_jmp, 1) != 0) {
        printf("FAIL: stale high bits survived fused cmp/branch\n");
        return 1;
    }

    asm volatile(
        "mov x19, %[len]\n\t"
        "mov x8, %[buf]\n\t"
        "mov w9, w19\n\t"
        "cmp w19, #8\n\t"
        "b.lo 1f\n\t"
        "mov %w[out], #0\n\t"
        "b 2f\n\t"
        "1:\n\t"
        "sub x9, x9, #4\n\t"
        "ldr w0, [x8, x9]\n\t"
        "mov %w[out], w0\n\t"
        "2:\n\t"
        : [out] "=&r"(out)
        : [len] "r"(tagged_len), [buf] "r"((uint64_t)buf)
        : "x0", "x8", "x9", "x19", "memory");

    if (out != 0x66656463U) {
        printf("FAIL: read %#x, expected 0x66656463\n", out);
        return 1;
    }

    printf("lata-wclear-branch: all tests passed\n");
    return 0;
}
