/*
 * LATA ARM_CP_IO system-register regression test.
 *
 * CNTVCT_EL0 is a per-CPU counter with a side-effecting read, so it is marked
 * ARM_CP_IO in the architectural register table.  The translator used to
 * abort on any ARM_CP_IO access (claude's Bun runtime reads CNTVCT_EL0), and
 * the access must instead go through the cpreg read helper and end the TB.
 *
 * CNTFRQ_EL0 is a normal CP register and doubles as a check that the helper
 * path still yields sane values.  Do not test CNTPCT_EL0 here: at EL0 it is
 * gated by CNTKCTL_EL0.EL0PCTEN and is expected to raise SIGILL when disabled.
 */

#include <stdint.h>
#include <stdio.h>

static uint64_t read_cntvct(void)
{
    uint64_t value;

    asm volatile("isb\n\t"
                 "mrs %0, cntvct_el0" : "=r"(value));
    return value;
}

int main(void)
{
    uint64_t first, second, freq;

    first = read_cntvct();
    for (volatile uint64_t i = 0; i < 100000; i++) {
    }
    second = read_cntvct();
    asm volatile("mrs %0, cntfrq_el0" : "=r"(freq));

    if (freq == 0) {
        printf("FAIL: CNTFRQ_EL0 reads as zero\n");
        return 1;
    }
    if (first == 0) {
        printf("FAIL: CNTVCT_EL0 reads as zero\n");
        return 1;
    }
    if (second <= first) {
        printf("FAIL: CNTVCT_EL0 did not advance (%llu -> %llu)\n",
               (unsigned long long)first, (unsigned long long)second);
        return 1;
    }

    printf("lata-sysreg-io: all tests passed (freq=%llu delta=%llu)\n",
           (unsigned long long)freq, (unsigned long long)(second - first));
    return 0;
}
