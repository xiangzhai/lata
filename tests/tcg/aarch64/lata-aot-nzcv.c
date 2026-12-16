/*
 * AOT NZCV/fused compare-branch regression test.
 *
 * Different seeds exercise fused CMP+B.COND edges and NZCV save/restore
 * across linked TBs; the cached TBs must reproduce the exact result.
 */
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline)) static uint64_t flag_work(uint64_t x)
{
    uint64_t acc = 0;

    for (int i = 0; i < 128; i++) {
        uint64_t y = x ^ ((uint64_t)i * 0x9e3779b97f4a7c15ULL);
        if (y < x) {
            acc += y;
        }
        if (y == 0) {
            acc ^= 0x55aa55aaULL;
        }
        if ((int64_t)y >= 0) {
            acc ^= y >> 3;
        }
        x = y + (acc & 7);
        if ((y & 0xff) == 0x5a) {
            acc += 17;
        }
        if ((int32_t)y < (int32_t)x) {
            acc -= (uint64_t)i;
        }
    }
    return acc ^ x;
}

int main(void)
{
    uint64_t acc = 0;
    for (uint64_t seed = 1; seed <= 16; seed++) {
        acc ^= flag_work(seed * 0x123456789abcdefULL);
    }
    printf("lata-aot-nzcv result: %016llx\n", (unsigned long long)acc);
    return acc == 0;
}
