/*
 * LATA AOT regression test.
 *
 * Run twice by the test harness: the first run produces an AOT cache,
 * the second must load it and produce identical output.  The workload
 * exercises direct/indirect branches, recursion, PC-relative addressing,
 * loops (multi-TB TUs), helper calls, vectors and memory operations.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile uint64_t memory_pool[32] = {
    0x0123456789abcdefULL, 0xfedcba9876543210ULL, 3, 5, 7, 11, 13, 17,
    0x1111222233334444ULL, 0x5555666677778888ULL, 0x9999aaaabbbbccccULL,
    0xddddeeeeffff0000ULL, 21, 34, 55, 89, 144, 233, 377, 610,
};

__attribute__((noinline)) static uint64_t fib(uint64_t n)
{
    if (n < 2) {
        return n;
    }
    return fib(n - 1) + fib(n - 2);
}

__attribute__((noinline)) static uint64_t mix(uint64_t x, uint64_t y)
{
    for (int i = 0; i < 48; i++) {
        uint64_t v = memory_pool[(i + (int)x) & 31];
        x = (x ^ (y << 7)) + v + (uint64_t)i;
        y = (y * 33) ^ (x >> 11) ^ (v >> 3);
        if ((i & 7) == 3) {
            x += (uint64_t)(int64_t)(int32_t)memory_pool[i & 31];
        }
    }
    return x ^ y;
}

typedef uint64_t (*op_fn)(uint64_t, uint64_t);

__attribute__((noinline)) static uint64_t op_add(uint64_t a, uint64_t b)
{
    return a + b;
}

__attribute__((noinline)) static uint64_t op_sub(uint64_t a, uint64_t b)
{
    return a - b;
}

__attribute__((noinline)) static uint64_t op_xor(uint64_t a, uint64_t b)
{
    return a ^ b;
}

static const char *const strings[] = {
    "alpha", "bravo", "charlie", "delta", "echo", "foxtrot",
};

static uint64_t vector_mix(uint64_t seed)
{
    uint64_t out = 0;
    uint64_t a = seed ^ 0x5a5a5a5a5a5a5a5aULL;
    uint64_t b = seed + 0x1111111111111111ULL;
    asm volatile(
        "fmov d0, %1\n"
        "fmov d1, %2\n"
        "add v0.2d, v0.2d, v1.2d\n"
        "umov %0, v0.d[0]\n"
        : "=r"(out)
        : "r"(a), "r"(b)
        : "v0", "v1");
    return out ^ seed;
}

int main(void)
{
    op_fn ops[3] = { op_add, op_sub, op_xor };
    uint64_t acc = 0;
    int failures = 0;

    for (uint64_t i = 0; i < 24; i++) {
        acc += fib(i) + mix(i + 0x12345678ULL, i * 17 + 9);
        acc ^= ops[i % 3](acc, i * 0x100000001ULL);
    }
    for (int i = 0; i < 6; i++) {
        acc += (uint64_t)strlen(strings[i]) * (i + 3);
    }
    acc ^= vector_mix(acc);

    printf("lata-aot result: %016llx\n", (unsigned long long)acc);
    if (acc == 0) {
        failures++;
        printf("FAIL: zero result\n");
    }
    return failures ? 1 : 0;
}
