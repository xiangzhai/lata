/*
 * AOT guest signal/unwind regression test.
 *
 * Faulting instructions live in TBs restored from AOT on the second run.
 * The handlers verify that the restored guest PC and general registers match
 * the faulting instruction for both SIGSEGV (NULL load) and SIGBUS (mapped
 * file truncated behind a mapping), then resume via siglongjmp.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <setjmp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

extern void sig_fault_fn(void);
extern void sig_bus_fn(const void *p);

__asm__(
    ".text\n"
    ".p2align 2\n"
    ".global sig_fault_fn\n"
    ".type sig_fault_fn, %function\n"
    "sig_fault_fn:\n"
    "    mov x11, #0x1234\n"
    "    mov x12, #0x5678\n"
    "    mov x0, #0\n"
    "    ldr w0, [x0]\n"
    "    ret\n"
    ".size sig_fault_fn, .-sig_fault_fn\n"
    "\n"
    ".p2align 2\n"
    ".global sig_bus_fn\n"
    ".type sig_bus_fn, %function\n"
    "sig_bus_fn:\n"
    "    mov x11, #0x4321\n"
    "    mov x12, #0x8765\n"
    "    ldr w0, [x0]\n"
    "    ret\n"
    ".size sig_bus_fn, .-sig_bus_fn\n"
);

static sigjmp_buf jump_env;
static volatile sig_atomic_t sig_count;
static volatile sig_atomic_t check_ok;
static volatile uintptr_t actual_pc;
static volatile uint64_t actual_x1;
static volatile uint64_t actual_x2;
static int wanted_sig;
static uintptr_t expected_pc;
static uintptr_t fault_pc_start;
static uint32_t expected_x1, expected_x2;
static bool aot_enabled;

static void fault_handler(int sig, siginfo_t *info, void *ctx)
{
    ucontext_t *uc = (ucontext_t *)ctx;
    uintptr_t pc = uc->uc_mcontext.pc;
    uint64_t x1 = uc->uc_mcontext.regs[11];
    uint64_t x2 = uc->uc_mcontext.regs[12];
    bool pc_ok;

    (void)info;
    sig_count++;
    actual_pc = pc;
    actual_x1 = x1;
    actual_x2 = x2;
    if (aot_enabled) {
        pc_ok = (pc == expected_pc);
    } else {
        /* TU mode without AOT metadata may report the TB start PC. */
        pc_ok = (pc >= fault_pc_start && pc <= expected_pc);
    }
    check_ok = (sig == wanted_sig) && pc_ok &&
               (x1 == expected_x1) && (x2 == expected_x2);
    siglongjmp(jump_env, 1);
}

static int run_fault(int sig, void (*fn)(const void *), const void *arg,
                     uintptr_t expected, uintptr_t start,
                     uint32_t x1, uint32_t x2)
{
    wanted_sig = sig;
    expected_pc = expected;
    fault_pc_start = start;
    expected_x1 = x1;
    expected_x2 = x2;
    sig_count = 0;
    check_ok = 0;

    if (sigsetjmp(jump_env, 1) == 0) {
        fn(arg);
        printf("FAIL: expected signal %d was not raised\n", sig);
        return 1;
    }
    if (sig_count != 1 || !check_ok) {
        printf("FAIL: sig=%d count=%d ok=%d expected=%#lx actual=%#lx "
               "x1=%#llx/%#x x2=%#llx/%#x\n",
               sig, (int)sig_count, (int)check_ok,
               (unsigned long)expected, (unsigned long)actual_pc,
               (unsigned long long)actual_x1, x1,
               (unsigned long long)actual_x2, x2);
        return 1;
    }
    return 0;
}

int main(void)
{
    struct sigaction sa;
    const char *aot = getenv("LATA_AOT");
    long page_size = sysconf(_SC_PAGESIZE);
    char blob_name[] = "lata-aot-signal-bus.bin";
    int fd;
    void *map;
    int rc = 0;

    aot_enabled = aot && atoi(aot) != 0;
    if (page_size <= 0) {
        return 2;
    }

    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = fault_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) != 0 ||
        sigaction(SIGBUS, &sa, NULL) != 0) {
        perror("sigaction");
        return 2;
    }

    rc |= run_fault(SIGSEGV, (void (*)(const void *))sig_fault_fn, NULL,
                    (uintptr_t)&sig_fault_fn + 12,
                    (uintptr_t)&sig_fault_fn, 0x1234, 0x5678);

    fd = open(blob_name, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        perror("open bus blob");
        return 2;
    }
    if (write(fd, "A", 1) != 1) {
        close(fd);
        return 2;
    }
    map = mmap(NULL, (size_t)page_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        perror("mmap bus blob");
        return 2;
    }
    fd = open(blob_name, O_RDWR);
    if (fd < 0 || ftruncate(fd, 0) != 0) {
        perror("truncate bus blob");
        return 2;
    }
    close(fd);
    __builtin___clear_cache((char *)map, (char *)map + page_size);

    rc |= run_fault(SIGBUS, (void (*)(const void *))sig_bus_fn, map,
                    (uintptr_t)&sig_bus_fn + 8,
                    (uintptr_t)&sig_bus_fn, 0x4321, 0x8765);
    munmap(map, (size_t)page_size);
    if (rc != 0) {
        return 1;
    }
    printf("lata-aot-signal: all tests passed\n");
    return 0;
}
