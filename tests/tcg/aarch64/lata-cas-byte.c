/*
 * Regression test: byte/halfword CAS translation must not exhaust the itemp
 * pool when rs, rt and rn all live in unmapped (GPR-cache) registers.
 *
 * With the cached address operand pinned, the old translation held one more
 * temporary than the seven-itemp pool provides and aborted during translation.
 */
#include <stdint.h>
#include <stdio.h>

static volatile uint32_t slot32;
static volatile uint16_t slot16;

extern uint32_t casb_test(uint32_t *addr, uint32_t expected, uint32_t desired);
extern uint32_t cash_test(uint16_t *addr, uint32_t expected, uint32_t desired);

__asm__(
    ".text\n"
    ".p2align 2\n"
    ".global casb_test\n"
    ".type casb_test, %function\n"
    "casb_test:\n"
    "    mov x13, x0\n"
    "    mov w11, w1\n"
    "    mov w12, w2\n"
    "    casab w11, w12, [x13]\n"
    "    mov w0, w11\n"
    "    ret\n"
    ".size casb_test, .-casb_test\n"
    "\n"
    ".p2align 2\n"
    ".global cash_test\n"
    ".type cash_test, %function\n"
    "cash_test:\n"
    "    mov x16, x0\n"
    "    mov w14, w1\n"
    "    mov w15, w2\n"
    "    casah w14, w15, [x16]\n"
    "    mov w0, w14\n"
    "    ret\n"
    ".size cash_test, .-cash_test\n"
);

int main(void)
{
    uint32_t old32;
    uint32_t old16;

    slot32 = 0x11223344u;
    old32 = casb_test((uint32_t *)&slot32, 0x44u, 0xaau);
    if (old32 != 0x44u || slot32 != 0x112233aau) {
        printf("FAIL: casab old=%#x slot=%#x\n", old32, slot32);
        return 1;
    }

    slot16 = 0xbeefu;
    old16 = cash_test((uint16_t *)&slot16, 0xbeefu, 0x1234u);
    if (old16 != 0xbeefu || slot16 != 0x1234u) {
        printf("FAIL: casah old=%#x slot=%#x\n", old16, slot16);
        return 1;
    }

    printf("lata-cas-byte: all tests passed\n");
    return 0;
}
