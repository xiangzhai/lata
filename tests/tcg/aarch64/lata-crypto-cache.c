/*
 * Regression test: crypto helper call must not clobber helper argument a0
 * when the GPR cache occupies all six normal itemp registers.
 *
 * Loading six cached guest registers and then executing AESE/AESMC in the
 * same TB used to allocate ITEMP6 (host a0) for the temporary holding the
 * helper address.  That overwrote the env+register pointer passed as the
 * helper's first argument and crashed in helper_crypto_aese().
 */
#include <stdint.h>
#include <stdio.h>

int main(void)
{
    uint64_t in[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint64_t out[8] = { 0 };
    uint64_t state[4] = { 0, 0, 0, 0 };
    int failures = 0;

    __asm__ __volatile__(
        "ldp x11, x12, [%0]\n"
        "ldp x13, x14, [%0, #16]\n"
        "ldp x15, x16, [%0, #32]\n"
        "movi v0.16b, #0\n"
        "movi v1.16b, #0\n"
        "aese v0.16b, v1.16b\n"
        "aesmc v2.16b, v0.16b\n"
        "stp x11, x12, [%1]\n"
        "stp x13, x14, [%1, #16]\n"
        "stp x15, x16, [%1, #32]\n"
        "stp q0, q2, [%2]\n"
        :
        : "r"(in), "r"(out), "r"(state)
        : "x11", "x12", "x13", "x14", "x15", "x16",
          "v0", "v1", "v2", "memory");

    for (int i = 0; i < 6; i++) {
        if (out[i] != in[i]) {
            printf("FAIL: cached GPR %d corrupted: %llx != %llx\n",
                   i, (unsigned long long)out[i],
                   (unsigned long long)in[i]);
            failures++;
        }
    }
    for (int i = 0; i < 4; i++) {
        if (state[i] != UINT64_C(0x6363636363636363)) {
            printf("FAIL: crypto state[%d]=%016llx want 6363636363636363\n",
                   i, (unsigned long long)state[i]);
            failures++;
        }
    }
    if (failures) {
        return 1;
    }
    puts("lata-crypto-cache: all tests passed");
    return 0;
}
