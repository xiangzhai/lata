/*
 * Regression test: guest PROT_EXEC must survive on the host mapping.
 *
 * target_to_host_prot() used to map every executable guest page as read-only
 * on the host because translated code never executes from it.  Darling's
 * emulated kernel derives guest protections from /proc/self/maps, so a
 * read-only host mapping made every executable guest region look read-only
 * and broke e.g. mach_vm_remap() of executable memory.
 *
 * /proc/self/maps of a linux-user guest is the host process's map, so the
 * protection bits below are the actual host protections.
 *
 * Copyright (c) 2026, Loongson Technology. All rights reserved.
 * DO NOT ALTER OR REMOVE COPYRIGHT NOTICES OR THIS FILE HEADER.
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>

static int perms_of(void *addr, char *out, size_t outlen)
{
    /* /proc/thread-self/maps is not one of the guest /proc files QEMU
     * emulates, so it shows the real host protections of our mapping. */
    FILE *f = fopen("/proc/thread-self/maps", "r");
    char line[512];
    unsigned long start, end;
    char perms[16];

    if (!f) {
        perror("fopen /proc/thread-self/maps");
        return -1;
    }

    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "%lx-%lx %15s", &start, &end, perms) != 3) {
            continue;
        }
        if ((unsigned long)addr >= start && (unsigned long)addr < end) {
            snprintf(out, outlen, "%s", perms);
            fclose(f);
            return 0;
        }
    }

    fclose(f);
    return -1;
}

static int failures;

static void check(const char *what, void *addr, int want_exec)
{
    char perms[16];

    if (perms_of(addr, perms, sizeof(perms)) < 0) {
        printf("FAIL: %s: region not found in /proc/thread-self/maps\n", what);
        failures++;
        return;
    }
    if ((perms[2] == 'x') != want_exec) {
        printf("FAIL: %s: perms %s, want exec=%d\n",
               what, perms, want_exec);
        failures++;
    }
}

int main(void)
{
    long pagesz = sysconf(_SC_PAGESIZE);
    void *p;

    p = mmap(NULL, pagesz, PROT_READ | PROT_EXEC,
             MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    check("mmap PROT_READ|PROT_EXEC", p, 1);

    if (mprotect(p, pagesz, PROT_READ | PROT_WRITE) != 0) {
        perror("mprotect rw");
        return 1;
    }
    check("mprotect PROT_READ|PROT_WRITE", p, 0);

    if (mprotect(p, pagesz, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect rwx");
        return 1;
    }
    check("mprotect PROT_READ|PROT_WRITE|PROT_EXEC", p, 1);

    munmap(p, pagesz);

    if (failures) {
        return 1;
    }
    printf("PASS: guest PROT_EXEC kept on the host mapping\n");
    return 0;
}
