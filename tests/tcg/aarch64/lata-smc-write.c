/*
 * LATA self-modifying code write-fault regression test.
 *
 * Writing directly to an executable page that already has translated TBs
 * raises a write fault from the host page protection.  LATA emulates the
 * faulting store and invalidates only intersecting TBs; this test covers
 * byte/word/doubleword stores and a multi-byte memcpy update, and verifies
 * that other translated stubs on the same page still execute correctly.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int (*stub_fn)(void);

static uint32_t movz_w0(uint32_t value)
{
    return 0x52800000u | ((value & 0xffffu) << 5); /* movz w0, #value */
}

static void put_stub(uint8_t *p, uint32_t value)
{
    uint32_t insns[2] = { movz_w0(value), 0xd65f03c0u }; /* ret */
    memcpy(p, insns, sizeof(insns));
}

int main(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0)
        return 2;
    uint8_t *page = mmap(NULL, (size_t) page_size * 2,
                         PROT_READ | PROT_WRITE | PROT_EXEC,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("mmap");
        return 2;
    }

    uint8_t *s1 = page + 64;
    uint8_t *s2 = page + 128;
    uint8_t *s3 = page + 512;
    uint8_t *s4 = page + 768;
    uint8_t *s5 = page + 896;
    put_stub(s1, 1);
    put_stub(s2, 7);
    put_stub(s3, 11);
    put_stub(s4, 21);
    put_stub(s5, 31);
    __builtin___clear_cache((char *) page,
                            (char *) page + (size_t) page_size * 2);

    stub_fn f1 = (stub_fn) s1;
    stub_fn f2 = (stub_fn) s2;
    stub_fn f3 = (stub_fn) s3;
    stub_fn f4 = (stub_fn) s4;
    stub_fn f5 = (stub_fn) s5;
    if (f1() != 1 || f2() != 7 || f3() != 11 || f4() != 21 || f5() != 31) {
        printf("FAIL: initial stubs\n");
        return 1;
    }

    /* 32-bit direct store fault, patching only s1. */
    *(volatile uint32_t *) s1 = movz_w0(2);
    __builtin___clear_cache((char *) s1, (char *) s1 + 8);
    if (f1() != 2 || f2() != 7 || f3() != 11) {
        printf("FAIL: 32-bit SMC store: %d %d %d\n", f1(), f2(), f3());
        return 1;
    }

    /* 8-bit and 16-bit stores into an instruction word. */
    uint32_t insn = movz_w0(0x1234);
    *(volatile uint8_t *) s1 = (uint8_t) insn;
    *(volatile uint8_t *) (s1 + 1) = (uint8_t) (insn >> 8);
    *(volatile uint16_t *) (s1 + 2) = (uint16_t) (insn >> 16);
    __builtin___clear_cache((char *) s1, (char *) s1 + 8);
    if (f1() != 0x1234) {
        printf("FAIL: 8/16-bit SMC stores: %d\n", f1());
        return 1;
    }

    /* 64-bit store writes both the movz and ret instructions. */
    uint64_t pair = (uint64_t) movz_w0(0x5678) |
                    ((uint64_t) 0xd65f03c0u << 32);
    *(volatile uint64_t *) s2 = pair;
    __builtin___clear_cache((char *) s2, (char *) s2 + 8);
    if (f2() != 0x5678 || f1() != 0x1234 || f3() != 11) {
        printf("FAIL: 64-bit SMC store: %d %d %d\n", f2(), f1(), f3());
        return 1;
    }


    /* Vector and scalar FP stores generated for wide/temporary copies. */
    typedef uint64_t v2u64 __attribute__((vector_size(16)));
    v2u64 vstub = {
        (uint64_t) movz_w0(0x2222) | ((uint64_t) 0xd65f03c0u << 32),
        UINT64_C(0xd503201fd503201f), /* two nops */
    };
    *(volatile v2u64 *) s4 = vstub;
    __builtin___clear_cache((char *) s4, (char *) s4 + 16);
    if (f4() != 0x2222) {
        printf("FAIL: vector SMC store: %d\n", f4());
        return 1;
    }
    union { uint64_t u; double d; } fpstub;
    fpstub.u = (uint64_t) movz_w0(0x3333) |
               ((uint64_t) 0xd65f03c0u << 32);
    *(volatile double *) s5 = fpstub.d;
    __builtin___clear_cache((char *) s5, (char *) s5 + 8);
    if (f5() != 0x3333) {
        printf("FAIL: FP SMC store: %d\n", f5());
        return 1;
    }
    /* Larger memcpy update exercises the fallback path as well. */
    uint32_t replacement[2] = { movz_w0(99), 0xd65f03c0u };
    memcpy(s3, replacement, sizeof(replacement));
    __builtin___clear_cache((char *) s3, (char *) s3 + 8);
    if (f3() != 99 || f1() != 0x1234 || f2() != 0x5678 ||
        f4() != 0x2222 || f5() != 0x3333) {
        printf("FAIL: memcpy SMC update: %d %d %d\n", f3(), f1(), f2());
        return 1;
    }

    munmap(page, (size_t) page_size * 2);
    puts("lata-smc-write: all tests passed");
    return 0;
}
