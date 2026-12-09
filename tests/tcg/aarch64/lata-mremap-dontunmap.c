/*
 * LATA MREMAP_DONTUNMAP regression test.
 *
 * mremap(..., MREMAP_DONTUNMAP) moves the pages to the new mapping and leaves
 * a zero-filled mapping at the old address.  The old mapping must stay
 * accessible: MREMAP_DONTUNMAP exists to keep callers from losing the address
 * range.  LATA used to run mmap_reserve_or_unmap() on the old range because it
 * treated every successful mremap as a move, so the first access to the old
 * address faulted.  Bun's AOT image loader uses this pattern.
 */

#define _GNU_SOURCE

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef MREMAP_DONTUNMAP
#define MREMAP_DONTUNMAP 4
#endif

int main(void)
{
    const size_t page = (size_t)sysconf(_SC_PAGESIZE);
    char *old;
    char *new;

    old = mmap(NULL, page, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (old == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    strcpy(old, "hello");

    errno = 0;
    new = mremap(old, page, page, MREMAP_MAYMOVE | MREMAP_DONTUNMAP, NULL);
    if (new == MAP_FAILED) {
        printf("FAIL: mremap(MREMAP_DONTUNMAP): %s (errno=%d)\n",
               strerror(errno), errno);
        return 1;
    }
    if (new == old) {
        printf("FAIL: MREMAP_DONTUNMAP returned the same address\n");
        return 1;
    }
    if (strcmp(new, "hello") != 0) {
        printf("FAIL: new mapping does not hold the moved data: '%s'\n", new);
        return 1;
    }

    /* The old address must remain mapped (zero-filled), not unmapped. */
    old[0] = 'X';
    if (old[0] != 'X') {
        printf("FAIL: old mapping is not accessible after DONTUNMAP\n");
        return 1;
    }

    printf("lata-mremap-dontunmap: all tests passed\n");
    return 0;
}
