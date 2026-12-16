/*
 * AOT mprotect/SMC invalidation regression test.
 *
 * A static text page is executed, switched to writable/executable, patched,
 * and re-executed.  Another function is toggled through a non-executable
 * mprotect state and back.  AOT must not reuse stale cached TBs for the
 * modified page and must correctly fall back to JIT.
 */
#include <stdint.h>
#include <stdio.h>
#include <sys/mman.h>
#include <unistd.h>

extern int inv_patch_target(void);
extern int inv_protect_target(void);

__asm__(
    ".text\n"
    ".p2align 12\n"
    ".global inv_patch_target\n"
    ".type inv_patch_target, %function\n"
    "inv_patch_target:\n"
    "    mov w0, #1\n"
    "    ret\n"
    ".size inv_patch_target, .-inv_patch_target\n"
    "\n"
    ".p2align 12\n"
    ".global inv_protect_target\n"
    ".type inv_protect_target, %function\n"
    "inv_protect_target:\n"
    "    mov w0, #5\n"
    "    ret\n"
    ".size inv_protect_target, .-inv_protect_target\n"
    ".space 4096\n"
);

int main(void)
{
    long page_size = sysconf(_SC_PAGESIZE);
    uintptr_t p1, p2;
    uint32_t *insn;

    if (page_size <= 0) {
        return 2;
    }
    if (inv_patch_target() != 1 || inv_protect_target() != 5) {
        printf("FAIL: initial text calls\n");
        return 1;
    }

    p1 = (uintptr_t)&inv_patch_target & ~((uintptr_t)page_size - 1);
    if (mprotect((void *)p1, (size_t)page_size,
                 PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("mprotect RWX");
        return 2;
    }
    insn = (uint32_t *)(uintptr_t)&inv_patch_target;
    *insn = 0x52800040u; /* mov w0, #2 */
    __builtin___clear_cache((char *)&inv_patch_target,
                            (char *)&inv_patch_target + 8);
    if (inv_patch_target() != 2) {
        printf("FAIL: patched target returned %d (want 2)\n",
               inv_patch_target());
        return 1;
    }

    p2 = (uintptr_t)&inv_protect_target & ~((uintptr_t)page_size - 1);
    if (mprotect((void *)p2, (size_t)page_size, PROT_READ) != 0) {
        perror("mprotect R");
        return 2;
    }
    if (mprotect((void *)p2, (size_t)page_size,
                 PROT_READ | PROT_EXEC) != 0) {
        perror("mprotect RX");
        return 2;
    }
    if (inv_protect_target() != 5 || inv_patch_target() != 2) {
        printf("FAIL: post-mprotect calls %d %d\n",
               inv_protect_target(), inv_patch_target());
        return 1;
    }

    printf("lata-aot-invalidate: all tests passed\n");
    return 0;
}
