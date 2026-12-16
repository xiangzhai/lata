/*
 * AOT file-backed executable mmap relocation/invalidation test.
 *
 * A tiny AArch64 code blob is written to a file and mapped at a different
 * guest address on each run.  Cached TBs contain ADR (guest pointer) and
 * direct branch relocations that must be patched for the new mapping.
 * Additional mappings exercise unmapping, MAP_FIXED replacement with a
 * different file, mremap movement and mprotect-driven SMC invalidation.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MREMAP_MAYMOVE
#define MREMAP_MAYMOVE 1
#endif
#ifndef MREMAP_FIXED
#define MREMAP_FIXED 2
#endif

static const char blob_name[] = "lata-aot-mmap-blob.bin";
static const char alt_name[] = "lata-aot-mmap-alt.bin";

static uint32_t movz_w0(uint32_t value)
{
    return 0x52800000u | ((value & 0xffffu) << 5);
}

static int create_blob_named(const char *name, uint32_t branch_value)
{
    int fd = open(name, O_RDWR | O_CREAT | O_EXCL, 0600);
    uint8_t page[4096];
    uint32_t *insn;

    if (fd < 0) {
        if (errno == EEXIST) {
            return 0;
        }
        return -1;
    }
    memset(page, 0, sizeof(page));
    insn = (uint32_t *)page;
    /* 0: adr x0, #12; 4: ret; 8: nop; 12: target/trap */
    insn[0] = 0x10000060u; /* adr x0, .+12 */
    insn[1] = 0xd65f03c0u; /* ret */
    insn[2] = 0xd503201fu; /* nop */
    insn[3] = 0xd503201fu; /* target at +12 */
    /* 16: b .+8 (to 24); 20: mov w0,#1; 24: mov w0,#value; 28: ret */
    insn[4] = 0x14000002u;
    insn[5] = movz_w0(1);
    insn[6] = movz_w0(branch_value);
    insn[7] = 0xd65f03c0u;
    if (write(fd, page, sizeof(page)) != (ssize_t)sizeof(page)) {
        close(fd);
        unlink(name);
        return -1;
    }
    close(fd);
    return 0;
}

static int map_blob_named(const char *name, uintptr_t base, int prot)
{
    int fd = open(name, O_RDONLY);
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    void *p;

    if (fd < 0) {
        return -1;
    }
    p = mmap((void *)base, page_size, prot,
             MAP_PRIVATE | MAP_FIXED, fd, 0);
    close(fd);
    if (p == MAP_FAILED || (uintptr_t)p != base) {
        printf("mmap %s at %#lx failed: %p errno=%d\n",
               name, (unsigned long)base, p, errno);
        return -1;
    }
    __builtin___clear_cache((char *)base, (char *)(base + page_size));
    return 0;
}

static int check_mapping(const char *name, uintptr_t base, uint32_t want,
                         bool keep)
{
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    uintptr_t (*fn_ptr)(void);
    uint32_t (*fn_branch)(void);
    uintptr_t got_ptr;
    uint32_t got_val;

    if (map_blob_named(name, base, PROT_READ | PROT_EXEC) != 0) {
        return 1;
    }
    fn_ptr = (uintptr_t (*)(void))base;
    fn_branch = (uint32_t (*)(void))(base + 16);
    got_ptr = fn_ptr();
    got_val = fn_branch();
    if (got_ptr != base + 12 || got_val != want) {
        printf("FAIL: mapping %#lx got ptr=%#lx val=%u want=%u\n",
               (unsigned long)base, (unsigned long)got_ptr, got_val, want);
        munmap((void *)base, page_size);
        return 1;
    }
    if (!keep && munmap((void *)base, page_size) != 0) {
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int which = argc > 1 ? atoi(argv[1]) : 0;
    uintptr_t base = which ? 0x18000000UL : 0x10000000UL;
    uintptr_t remap_base = base + 0x01000000UL;
    uintptr_t fixed_base = base + 0x02000000UL;
    uintptr_t old_mr_base = base + 0x03000000UL;
    uintptr_t new_mr_base = base + 0x04000000UL;
    uintptr_t mp_base = base + 0x05000000UL;
    long page_size = sysconf(_SC_PAGESIZE);
    uint32_t *insn;

    if (page_size <= 0 ||
        create_blob_named(blob_name, 42) != 0 ||
        create_blob_named(alt_name, 99) != 0) {
        perror("create blob");
        return 2;
    }

    /* Different guest base on the second run; unmaps between mappings. */
    if (check_mapping(blob_name, base, 42, false) ||
        check_mapping(blob_name, remap_base, 42, true)) {
        return 1;
    }

    /* MAP_FIXED overwrite with a different backing file. */
    if (check_mapping(blob_name, fixed_base, 42, false) ||
        check_mapping(alt_name, fixed_base, 99, false)) {
        return 1;
    }

    /* mremap movement: old AOT segment must be dropped, new mapping is JIT. */
    if (map_blob_named(blob_name, old_mr_base, PROT_READ | PROT_EXEC) != 0) {
        return 1;
    }
    {
        uint32_t (*fn_branch)(void) = (uint32_t (*)(void))(old_mr_base + 16);
        void *moved = mremap((void *)old_mr_base, (size_t)page_size,
                             (size_t)page_size,
                             MREMAP_MAYMOVE | MREMAP_FIXED,
                             (void *)new_mr_base);
        if (moved == MAP_FAILED || (uintptr_t)moved != new_mr_base) {
            printf("FAIL: mremap old=%#lx -> %p errno=%d\n",
                   (unsigned long)old_mr_base, moved, errno);
            return 1;
        }
        fn_branch = (uint32_t (*)(void))(new_mr_base + 16);
        if (fn_branch() != 42 || ((uintptr_t (*)(void))new_mr_base)() !=
                                    new_mr_base + 12) {
            printf("FAIL: function after mremap\n");
            return 1;
        }
        munmap(moved, (size_t)page_size);
    }

    /* mprotect to RW, patch the private page, restore RX and re-execute. */
    if (map_blob_named(blob_name, mp_base, PROT_READ | PROT_EXEC) != 0) {
        return 1;
    }
    if (((uint32_t (*)(void))(mp_base + 16))() != 42) {
        printf("FAIL: pre-mprotect branch\n");
        return 1;
    }
    if (mprotect((void *)mp_base, (size_t)page_size,
                 PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect RW");
        return 1;
    }
    insn = (uint32_t *)(mp_base + 24);
    *insn = movz_w0(77);
    __builtin___clear_cache((char *)(mp_base + 24), (char *)(mp_base + 28));
    if (mprotect((void *)mp_base, (size_t)page_size,
                 PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect RX");
        return 1;
    }
    if (((uint32_t (*)(void))(mp_base + 16))() != 77) {
        printf("FAIL: post-SMC branch returned %u\n",
               ((uint32_t (*)(void))(mp_base + 16))());
        return 1;
    }
    munmap((void *)mp_base, (size_t)page_size);

    /* Private writable+exec mapping: direct store goes through the
     * protected-store SMC path and must invalidate the cached TB. */
    if (map_blob_named(blob_name, mp_base,
                       PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return 1;
    }
    if (((uint32_t (*)(void))(mp_base + 16))() != 42) {
        printf("FAIL: pre-SMC branch\n");
        return 1;
    }
    insn = (uint32_t *)(mp_base + 24);
    *insn = movz_w0(88);
    __builtin___clear_cache((char *)(mp_base + 24), (char *)(mp_base + 28));
    if (((uint32_t (*)(void))(mp_base + 16))() != 88) {
        printf("FAIL: protected-store SMC branch returned %u\n",
               ((uint32_t (*)(void))(mp_base + 16))());
        return 1;
    }
    munmap((void *)mp_base, (size_t)page_size);

    printf("lata-aot-mmap: all tests passed\n");
    return 0;
}
