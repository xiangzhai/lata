/*
 * AOT page-flags (PROT_BTI / PAGE_BTI) regression test.
 *
 * A file-backed executable page is mapped either without or with PROT_BTI.
 * The code branches indirectly to an instruction without a BTI landing pad.
 * Without PROT_BTI the call returns 7; with PROT_BTI it must raise SIGILL.
 * The cache must record page flags and reject entries whose current page
 * flags differ, falling back to JIT instead of reusing stale BTI semantics.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#ifndef PROT_BTI
#define PROT_BTI 0x10
#endif

static const char blob_name[] = "lata-aot-bti-blob.bin";
static sigjmp_buf jump_env;
static volatile sig_atomic_t saw_sigill;

static void sigill_handler(int sig, siginfo_t *info, void *ctx)
{
    (void)sig;
    (void)info;
    (void)ctx;
    saw_sigill = 1;
    siglongjmp(jump_env, 1);
}

static int create_blob(void)
{
    int fd = open(blob_name, O_RDWR | O_CREAT | O_EXCL, 0600);
    uint32_t code[4];

    if (fd < 0) {
        if (errno == EEXIST) {
            return 0;
        }
        return -1;
    }
    /* adr x16, +8; br x16; mov w0, #7; ret */
    code[0] = 0x10000050u;
    code[1] = 0xd61f0200u;
    code[2] = 0x528000e0u;
    code[3] = 0xd65f03c0u;
    if (write(fd, code, sizeof(code)) != (ssize_t)sizeof(code)) {
        close(fd);
        unlink(blob_name);
        return -1;
    }
    close(fd);
    return 0;
}

int main(int argc, char **argv)
{
    int protected_page = argc > 1 ? atoi(argv[1]) != 0 : 0;
    long page_size = sysconf(_SC_PAGESIZE);
    int prot = PROT_READ | PROT_EXEC | (protected_page ? PROT_BTI : 0);
    uintptr_t base = 0x16000000UL;
    struct sigaction sa;
    int fd;
    void *p;
    int ret;

    if (page_size <= 0 || create_blob() != 0) {
        perror("create blob");
        return 2;
    }
    fd = open(blob_name, O_RDONLY);
    if (fd < 0) {
        perror("open blob");
        return 2;
    }
    p = mmap((void *)base, (size_t)page_size, prot,
             MAP_PRIVATE | MAP_FIXED, fd, 0);
    close(fd);
    if (p == MAP_FAILED || (uintptr_t)p != base) {
        printf("FAIL: mmap prot=%#x: %p errno=%d\n", prot, p, errno);
        return 2;
    }
    __builtin___clear_cache((char *)base, (char *)(base + page_size));

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigill_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGILL, &sa, NULL) != 0) {
        perror("sigaction");
        return 2;
    }

    if (sigsetjmp(jump_env, 1) == 0) {
        ret = ((int (*)(void))base)();
        if (saw_sigill) {
            puts("lata-aot-bti: sigill");
        } else if (ret == 7) {
            puts("lata-aot-bti: returned 7");
        } else {
            printf("FAIL: unexpected return %d\n", ret);
            return 1;
        }
    } else {
        puts("lata-aot-bti: sigill");
    }
    /* Keep the mapping alive so the exit snapshot can AOT-cache its TBs. */
    return 0;
}
