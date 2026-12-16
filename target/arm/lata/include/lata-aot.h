#ifndef LATA_AOT_H
#define LATA_AOT_H

#include "qemu/osdep.h"
#include "exec/translation-block.h"
#include "target/arm/lata/include/ir2.h"

#define LATA_AOT_MAGIC 0x4c4154414f543031ULL
#define LATA_AOT_VERSION 2u

typedef enum LataAotRelKind {
    LATA_AOT_REL_NONE = 0,
    LATA_AOT_REL_HOST_PTR = 1,
    LATA_AOT_REL_GUEST_PTR = 2,
    LATA_AOT_REL_TB_PTR = 3,
    LATA_AOT_REL_BRANCH_CTX_TO_NATIVE = 4,
    LATA_AOT_REL_BRANCH_CTX_FROM_NATIVE = 5,
    LATA_AOT_REL_BRANCH_CTX_FROM_NATIVE_RET0 = 6,
} LataAotRelKind;

typedef struct LataAotReloc {
    uint32_t tc_offset;   /* offset in TB code */
    uint16_t kind;
    uint16_t aux;
    int64_t addend;
} LataAotReloc;

typedef struct LataAotTbMeta {
    uint32_t rel_count;
    LataAotReloc *relocs;
    uint32_t unwind_count;
    int64_t *unwind_guest_off; /* guest pc relative to TB pc */
    uint32_t *unwind_host_end; /* host end offset relative TB/TU code */
    bool from_aot;
} LataAotTbMeta;

/* Runtime/tracking */
void lata_aot_init(void);
void lata_aot_on_exit(void);
void lata_aot_on_fork_child(void);
void lata_aot_on_mmap(uint64_t start, uint64_t len, int prot, int flags,
                      int fd, uint64_t offset);
void lata_aot_on_mprotect(uint64_t start, uint64_t len, int prot);
void lata_aot_on_munmap(uint64_t start, uint64_t len);
void lata_aot_on_mremap(uint64_t old_addr, uint64_t old_size,
                        uint64_t new_addr, uint64_t new_size);
void lata_aot_mark_smc(uint64_t start, uint64_t last);
TranslationBlock *lata_aot_lookup(CPUState *cpu, uint64_t pc,
                                  uint64_t cs_base, uint32_t flags,
                                  uint32_t cflags);
void lata_aot_tb_translated(TranslationBlock *tb);

/* Translation-time emission hooks */
uintptr_t lata_aot_anchor_addr(void);
bool lata_aot_translation_enabled(void);
void lata_aot_emit_host_ptr(IR2_OPND opnd, uint64_t ptr);
void lata_aot_emit_guest_ptr(IR2_OPND opnd, uint64_t addr);
void lata_aot_emit_tb_ptr(IR2_OPND opnd, TranslationBlock *tb, int slot);
void lata_aot_note_ctx_branch(int kind);
void lata_aot_record_assemble_reloc(uint32_t tc_offset, uint16_t kind,
                                     uint16_t aux, int64_t addend);
void lata_aot_adjust_cold_relocs(TranslationBlock *tb, uint32_t hot_size,
                                 uintptr_t old_cold_rx, uintptr_t new_cold_rx,
                                 uintptr_t new_tb_rx);
void lata_aot_note_unwind(uint64_t guest_pc, uint32_t host_end);
void lata_aot_tr_begin(TranslationBlock *tb);
void lata_aot_tr_finish(TranslationBlock *tb);
void lata_aot_tb_meta_free(TranslationBlock *tb);
bool lata_aot_unwind_from_tb(TranslationBlock *tb, uintptr_t host_pc,
                             uint64_t *data, int *insns_left);

#endif
