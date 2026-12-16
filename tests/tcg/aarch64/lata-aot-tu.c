/*
 * AOT multi-TB TU regression test.
 *
 * Exercises same-page branch chains, conditional edges, indirect calls and
 * recursive/loop control flow so AOT generation snapshots multi-member TUs
 * with linked/unlinked edges and unlink stubs.  The cached run must restore
 * equivalent branch targets and fall back cleanly where a TU edge cannot be
 * represented.
 */
#include <stdint.h>
#include <stdio.h>

extern uint64_t lata_tu_edges(uint64_t x, uint64_t y);

__asm__(
    ".text\n"
    ".p2align 2\n"
    ".global lata_tu_edges\n"
    ".type lata_tu_edges, %function\n"
    "lata_tu_edges:\n"
    "    cmp x0, #1\n"
    "    b.eq .Ltu_e1\n"
    "    cmp x0, #2\n"
    "    b.eq .Ltu_e2\n"
    "    cmp x0, #3\n"
    "    b.eq .Ltu_e3\n"
    "    cmp x0, #4\n"
    "    b.eq .Ltu_e4\n"
    "    cmp x0, #5\n"
    "    b.eq .Ltu_e5\n"
    "    cmp x0, #6\n"
    "    b.eq .Ltu_e6\n"
    "    cmp x0, #7\n"
    "    b.eq .Ltu_e7\n"
    "    add x0, x0, x1\n"
    "    ret\n"
    ".Ltu_e1:\n"
    "    add x0, x1, #11\n"
    "    ret\n"
    ".Ltu_e2:\n"
    "    sub x0, x1, #7\n"
    "    ret\n"
    ".Ltu_e3:\n"
    "    add x0, x1, #0x5a\n"
    "    ret\n"
    ".Ltu_e4:\n"
    "    lsl x0, x1, #2\n"
    "    ret\n"
    ".Ltu_e5:\n"
    "    lsr x0, x1, #3\n"
    "    ret\n"
    ".Ltu_e6:\n"
    "    add x0, x1, x1, lsl #3\n"
    "    ret\n"
    ".Ltu_e7:\n"
    "    neg x0, x1\n"
    "    ret\n"
    ".size lata_tu_edges, .-lata_tu_edges\n"
);

__attribute__((noinline)) static uint64_t switch_work(uint64_t x)
{
    uint64_t acc = x;

    for (unsigned i = 0; i < 64; i++) {
        switch ((x + i) & 15) {
        case 0: acc += 3; break;
        case 1: acc ^= 0x11; break;
        case 2: acc -= 7; break;
        case 3: acc = (acc << 1) | (acc >> 63); break;
        case 4: acc += acc >> 5; break;
        case 5: acc ^= acc << 3; break;
        case 6: acc = ~acc; break;
        case 7: acc += i * 17; break;
        case 8: acc -= i * 5; break;
        case 9: acc = (acc * 3) ^ 0xa5; break;
        case 10: acc += 0x1234; break;
        case 11: acc = (acc >> 2) + x; break;
        case 12: acc ^= i; break;
        case 13: acc += lata_tu_edges((x + i) & 7, acc); break;
        case 14: acc = lata_tu_edges(6, acc); break;
        default: acc += lata_tu_edges(3, acc); break;
        }
        x = (x * 6364136223846793005ULL) + 1;
    }
    return acc;
}

__attribute__((noinline)) static uint64_t recurse_a(uint64_t n, uint64_t x);
__attribute__((noinline)) static uint64_t recurse_b(uint64_t n, uint64_t x)
{
    if (n == 0) {
        return x;
    }
    if (n & 1) {
        return recurse_a(n - 1, x + n) ^ 0x55aa;
    }
    return recurse_a(n - 1, x * 3) + 7;
}

__attribute__((noinline)) static uint64_t recurse_a(uint64_t n, uint64_t x)
{
    if (n == 0) {
        return x ^ 0x1234;
    }
    if ((x & 3) == 0) {
        return recurse_b(n - 1, x + 1);
    }
    return recurse_b(n - 1, x ^ (n * 9));
}

typedef uint64_t (*fn_t)(uint64_t);
__attribute__((noinline)) static uint64_t f0(uint64_t x) { return x + 1; }
__attribute__((noinline)) static uint64_t f1(uint64_t x) { return x ^ 5; }
__attribute__((noinline)) static uint64_t f2(uint64_t x) { return x * 7; }
__attribute__((noinline)) static uint64_t f3(uint64_t x) { return x - 3; }

int main(void)
{
    fn_t table[4] = { f0, f1, f2, f3 };
    uint64_t acc = 0;

    for (uint64_t seed = 1; seed <= 64; seed++) {
        uint64_t v = switch_work(seed * 0x9e3779b97f4a7c15ULL);
        v ^= recurse_a(20, v);
        for (int i = 0; i < 16; i++) {
            v = table[(v + (uint64_t)i) & 3](v);
            v ^= lata_tu_edges((v + (uint64_t)i) & 15, v);
        }
        acc ^= v + seed;
    }
    printf("lata-aot-tu result: %016llx\n", (unsigned long long)acc);
    return acc == 0;
}
