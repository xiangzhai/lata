/*
 * LATA barrier/TB-boundary regression test.
 *
 * ISB and SB end a TB by emitting an unconditional TU edge, but they were
 * not treated as TB terminators when decoding the IR1 list.  The translator
 * therefore appended the following guest instructions to the same TB, and
 * the barrier's edge was later patched to the TB's next_pc, skipping every
 * instruction between the barrier and the end of the TB.  A loop such as
 * musl's mutex spin path then never executed its load/decrement and spun
 * forever.
 *
 * They also need to flush pending 32-bit GPR high-half clears before leaving
 * the TB, just like other TB-ending branches.  Otherwise a later 64-bit read
 * in the successor TB observes stale upper bits.
 */
#include <stdio.h>

extern int isb_tb_test(void);
extern int sb_tb_test(void);
extern unsigned long isb_wzero_test(void);
extern unsigned long sb_wzero_test(void);

__asm__(
    ".text\n"
    ".p2align 2\n"
    ".global isb_tb_test\n"
    ".type isb_tb_test, %function\n"
    "isb_tb_test:\n"
    "    mov w0, #0\n"
    "    isb\n"
    "    mov w0, #1\n"
    "    cmp w0, #1\n"
    "    b.ne .Lisb_bad\n"
    ".Lisb_fall:\n"
    "    adds w0, w0, #4\n"
    "    b .Lisb_done\n"
    ".Lisb_bad:\n"
    "    mov w0, #2\n"
    "    cmp w0, #2\n"
    "    b .Lisb_done\n"
    ".Lisb_done:\n"
    "    ret\n"
    ".size isb_tb_test, .-isb_tb_test\n"
    "\n"
    ".p2align 2\n"
    ".global sb_tb_test\n"
    ".type sb_tb_test, %function\n"
    "sb_tb_test:\n"
    "    mov w0, #0\n"
    "    sb\n"
    "    mov w0, #1\n"
    "    cmp w0, #1\n"
    "    b.ne .Lsb_bad\n"
    ".Lsb_fall:\n"
    "    adds w0, w0, #8\n"
    "    b .Lsb_done\n"
    ".Lsb_bad:\n"
    "    mov w0, #2\n"
    "    cmp w0, #2\n"
    "    b .Lsb_done\n"
    ".Lsb_done:\n"
    "    ret\n"
    ".size sb_tb_test, .-sb_tb_test\n"
    "\n"
    ".p2align 2\n"
    ".global isb_wzero_test\n"
    ".type isb_wzero_test, %function\n"
    "isb_wzero_test:\n"
    "    mov x0, #-2\n"
    "    add w0, w0, #1\n"
    "    isb\n"
    "    lsr x0, x0, #32\n"
    "    ret\n"
    ".size isb_wzero_test, .-isb_wzero_test\n"
    "\n"
    ".p2align 2\n"
    ".global sb_wzero_test\n"
    ".type sb_wzero_test, %function\n"
    "sb_wzero_test:\n"
    "    mov x0, #-2\n"
    "    add w0, w0, #1\n"
    "    sb\n"
    "    lsr x0, x0, #32\n"
    "    ret\n"
    ".size sb_wzero_test, .-sb_wzero_test\n"
);

int main(void)
{
    int r_isb = isb_tb_test();
    int r_sb = sb_tb_test();
    unsigned long w_isb = isb_wzero_test();
    unsigned long w_sb = sb_wzero_test();

    if (r_isb != 5 || r_sb != 9 || w_isb != 0 || w_sb != 0) {
        printf("FAIL: barrier TB boundary: isb=%d (want 5) sb=%d (want 9) "
               "isb_hi=%#lx sb_hi=%#lx (want 0)\n",
               r_isb, r_sb, w_isb, w_sb);
        return 1;
    }
    printf("lata-isb-tb: all tests passed\n");
    return 0;
}
