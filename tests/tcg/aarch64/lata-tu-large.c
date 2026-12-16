/*
 * LATA large-TU / exit-request branch regression test.
 *
 * TU compaction moves unlink stubs and other cold code to the tail of the
 * TU.  The TB-entry exit-request check used to branch to its slow path at the
 * end of the TB; in a large TU that cold block was moved more than a bcc16
 * branch can reach, tripping the TU direct-branch relocation assertion.
 * Keep the check's slow path local to the TB entry and exercise a large TU
 * made of helper-heavy widening instructions.
 */
#include <stdio.h>

extern void lata_tu_large_test(void);

__asm__(
    ".text\n"
    ".p2align 12\n"
    ".global lata_tu_large_test\n"
    ".type lata_tu_large_test, %function\n"
    "lata_tu_large_test:\n"
    "    movi v0.16b, #0\n"
    "    movi v1.4h, #0\n"
    "    movi v2.4h, #0\n"
    ".Ltu0:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu1\n"
    ".Ltu1:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu2\n"
    ".Ltu2:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu3\n"
    ".Ltu3:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu4\n"
    ".Ltu4:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu5\n"
    ".Ltu5:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu6\n"
    ".Ltu6:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu7\n"
    ".Ltu7:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu8\n"
    ".Ltu8:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu9\n"
    ".Ltu9:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu10\n"
    ".Ltu10:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu11\n"
    ".Ltu11:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu12\n"
    ".Ltu12:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu13\n"
    ".Ltu13:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu14\n"
    ".Ltu14:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu15\n"
    ".Ltu15:\n"
    ".rept 60\n"
    "    sqdmlal v0.4s, v1.4h, v2.4h\n"
    ".endr\n"
    "    b .Ltu16\n"
    ".Ltu16:\n"
    "    ret\n"
    ".size lata_tu_large_test, .-lata_tu_large_test\n"
);

int main(void)
{
    lata_tu_large_test();
    printf("lata-tu-large: all tests passed\n");
    return 0;
}
