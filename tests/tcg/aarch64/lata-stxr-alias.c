/*
 * LATA STXR status/operand aliasing regression test.
 *
 * STXR with Rs == Rt is CONSTRAINED UNPREDICTABLE in the architecture, but real
 * code (Darling's launchd reached it under LATA) executes it, and the translator
 * must not abort on it.  Each case in lata_store_exclusive reads the stored value
 * before SC writes the status back, so a shared register is well defined there.
 *
 * The emitted function is "LDXR W2, [X1] ; STXR W0, W0, [X1] ; RET", called as
 * uint32_t fn(uint64_t value, uint32_t *addr): x0 is the value, x1 the address,
 * and the exclusive store's status is returned in w0.
 */

#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

#define INSN_LDXR_W2_X1  0x885f7c22U
#define INSN_STXR_W0_W0  0x88007c20U
#define INSN_RET         0xd65f03c0U

int main(void)
{
    const size_t page_size = sysconf(_SC_PAGESIZE);
    uint32_t (*fn)(uint64_t, uint32_t *);
    uint32_t *code;
    uint32_t mem = 0xa5a5a5a5U;
    uint32_t status;

    void *map = mmap(NULL, page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED) {
        perror("mmap code page");
        return 1;
    }

    code = map;
    code[0] = INSN_LDXR_W2_X1;
    code[1] = INSN_STXR_W0_W0;
    code[2] = INSN_RET;

    __builtin___clear_cache((char *)map, (char *)map + 3 * sizeof(uint32_t));

    fn = (uint32_t (*)(uint64_t, uint32_t *))map;

    status = fn(0x11223344U, &mem);
    if (status != 0) {
        printf("FAIL: stxr w0, w0, [x1] status %u, expected 0\n", status);
        return 1;
    }
    if (mem != 0x11223344U) {
        printf("FAIL: stxr w0, w0, [x1] stored 0x%x, expected 0x11223344\n", mem);
        return 1;
    }

    printf("lata-stxr-alias: all tests passed\n");
    return 0;
}
