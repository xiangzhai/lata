/*
 * Regression test: the LATA page-protection query syscall (0x4c41).
 *
 * Darling's darlingserver asks the guest for the protection it sees instead
 * of reading /proc/self/maps, because a host page can be larger than a guest
 * page and the translator never maps guest pages executable on the host.
 * The syscall returns PAGE_BITS (same values as PROT_*) of the page holding
 * the address, or -ENOMEM when the page is not mapped.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/syscall.h>

#define LATA_PAGE_FLAGS_SYSCALL 0x4c41

static int failures;

static void check(const char *what, void *addr, long want)
{
    long got = syscall(LATA_PAGE_FLAGS_SYSCALL, addr);

    if (got != want) {
        printf("FAIL: %s: got %ld, want %ld (errno %d)\n",
               what, got, want, errno);
        failures++;
    }
}

int main(void)
{
    long pagesz = sysconf(_SC_PAGESIZE);
    void *p;

    p = mmap(NULL, pagesz, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    check("PROT_READ", p, PROT_READ);

    if (mprotect(p, pagesz, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect rw");
        return 1;
    }
    check("PROT_READ|PROT_WRITE", p, PROT_READ | PROT_WRITE);

    if (mprotect(p, pagesz, PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect rx");
        return 1;
    }
    check("PROT_READ|PROT_EXEC", p, PROT_READ | PROT_EXEC);

    if (mprotect(p, pagesz, PROT_NONE) != 0) {
        perror("mprotect none");
        return 1;
    }
    check("PROT_NONE", p, 0);

    if (munmap(p, pagesz) != 0) {
        perror("munmap");
        return 1;
    }
    {
        long got;

        errno = 0;
        got = syscall(LATA_PAGE_FLAGS_SYSCALL, p);
        if (got != -1 || errno != ENOMEM) {
            printf("FAIL: unmapped: got %ld errno %d, want -1/ENOMEM\n",
                   got, errno);
            failures++;
        }
    }

    if (failures) {
        return 1;
    }
    printf("PASS: page protection query\n");
    return 0;
}
