/*
 * LATA family indirect-branch cache invalidation regression test.
 *
 * mprotect() changes page permissions and flushes the translated page.  LATA's
 * FAM cache must drop the entries for that page, otherwise an indirect call
 * keeps jumping to the old translated code after the instruction bytes change.
 * The test also fills stubs across the whole page, so a page invalidation that
 * only clears part of the page's hash block leaves a stale entry behind.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef int (*stub_fn)(void);

#define STUB_COUNT 256
#define MAX_PAGES  20

static volatile stub_fn stubs[MAX_PAGES][STUB_COUNT];

static uint32_t movz_w0(uint32_t value)
{
    return 0x52800000u | ((value & 0xffffu) << 5); /* movz w0, #value */
}

static void write_stub(uint8_t *address, uint32_t value)
{
    uint32_t insns[2] = { movz_w0(value), 0xd65f03c0u }; /* ret */
    memcpy(address, insns, sizeof(insns));
}

static int make_code(size_t pages, uint8_t **out, size_t *stride)
{
    long page_size = sysconf(_SC_PAGESIZE);
    uint8_t *code;
    size_t step;

    if (page_size <= 0)
        return -1;
    step = ((size_t) page_size / STUB_COUNT) & ~(size_t) 7;
    if (step < 8)
        return -1;
    code = mmap(NULL, (size_t) page_size * pages,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED)
        return -1;
    *out = code;
    *stride = step;
    return 0;
}

static int fill_and_call(uint8_t *code, size_t stride, uint32_t value, int rounds)
{
    uint8_t *page = code;

    for (int p = 0; p < MAX_PAGES; p++) {
        uint8_t *base = page + (size_t) p * (size_t) sysconf(_SC_PAGESIZE);
        for (int i = 0; i < STUB_COUNT; i++) {
            write_stub(base + (size_t) i * stride, value);
            stubs[p][i] = (stub_fn) (base + (size_t) i * stride);
        }
    }
    __builtin___clear_cache((char *) code,
                            (char *) code + (size_t) sysconf(_SC_PAGESIZE) * MAX_PAGES);
    for (int r = 0; r < rounds; r++) {
        for (int p = 0; p < MAX_PAGES; p++) {
            for (int i = 0; i < STUB_COUNT; i++) {
                if (stubs[p][i]() != (int) value)
                    return -1;
            }
        }
    }
    return 0;
}

int main(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    uint8_t *code;
    size_t stride;
    int failures = 0;

    if (make_code(MAX_PAGES, &code, &stride) != 0) {
        perror("mmap");
        return 2;
    }

    if (fill_and_call(code, stride, 1, 8) != 0) {
        fprintf(stderr, "initial stubs failed\n");
        return 3;
    }

    /* Single page: rewrite one stub after making the page non-executable. */
    if (mprotect(code, (size_t) page_size, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect page RW");
        return 4;
    }
    write_stub(code + (size_t) 200 * stride, 2);
    __builtin___clear_cache((char *) code, (char *) code + page_size);
    if (mprotect(code, (size_t) page_size, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect page RX");
        return 5;
    }

    for (int round = 0; round < 16; round++) {
        for (int i = 0; i < STUB_COUNT; i++) {
            int want = (i == 200) ? 2 : 1;
            if (stubs[0][i]() != want) {
                fprintf(stderr, "stale FAM entry for stub %d: got %d want %d\n",
                        i, stubs[0][i](), want);
                failures++;
                if (failures > 4)
                    goto done;
            }
        }
    }

    /* Range: toggle all pages at once, then rewrite one stub in page 5. */
    if (mprotect(code, (size_t) page_size * MAX_PAGES,
                 PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect range RW");
        return 6;
    }
    write_stub(code + (size_t) 5 * page_size + (size_t) 123 * stride, 3);
    __builtin___clear_cache((char *) code,
                            (char *) code + (size_t) page_size * MAX_PAGES);
    if (mprotect(code, (size_t) page_size * MAX_PAGES,
                 PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect range RX");
        return 7;
    }

    for (int round = 0; round < 16; round++) {
        for (int p = 0; p < MAX_PAGES; p++) {
            for (int i = 0; i < STUB_COUNT; i++) {
                int want = 1;
                if (p == 0 && i == 200)
                    want = 2;
                if (p == 5 && i == 123)
                    want = 3;
                if (stubs[p][i]() != want) {
                    fprintf(stderr,
                            "stale range entry page %d stub %d: got %d want %d\n",
                            p, i, stubs[p][i](), want);
                    failures++;
                    if (failures > 4)
                        goto done;
                }
            }
        }
    }

done:
    munmap(code, (size_t) page_size * MAX_PAGES);
    if (failures) {
        fprintf(stderr, "lata-fam-invalidate: %d failure(s)\n", failures);
        return 1;
    }
    puts("lata-fam-invalidate: all tests passed");
    return 0;
}
