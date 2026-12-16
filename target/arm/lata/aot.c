#include "qemu/osdep.h"
#include "qemu-version.h"
#include "qemu.h"
#include "qemu/cacheflush.h"
#include "qemu/log.h"
#include "qemu/units.h"
#include "exec/exec-all.h"
#include "exec/cpu-all.h"
#include "exec/translate-all.h"
#include "accel/tcg/internal.h"
#include "tcg/tcg.h"
#include "target/arm/cpu.h"
#include "target/arm/lata/include/lata.h"
#include "target/arm/lata/include/lata-options.h"
#include "target/arm/lata/include/lata-aot.h"
#include "target/arm/lata/include/tu.h"
#include "target/arm/lata/include/la-append.h"
#include <sys/stat.h>
#include <sys/file.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>

#if defined(CONFIG_LATA) && defined(CONFIG_USER_ONLY)

#define LATA_AOT_MARKER_MAGIC 0x4c410000u
#define LATA_AOT_PAGE_SMC     1u
#define LATA_AOT_PAGE_NOINFO  2u
#define LATA_AOT_FILE_OFF_NONE UINT64_MAX

typedef struct LataAotEdgeRec {
    uint32_t kind;
    uint32_t branch_kind;
    uint32_t state;
    uint32_t fallback_reason;
    uint64_t guest_pc_file;
    uint64_t fallback_guest_pc_file;
    uint32_t branch_offset;
    uint32_t unlink_stub_offset;
    uint32_t branch_island_offset;
    uint32_t saved_insn;
    uint32_t local_unlink_stub_offset;
    uint32_t reserved;
} LataAotEdgeRec;

typedef struct LataAotHeader {
    uint64_t magic;
    uint32_t version;
    uint32_t header_size;
    uint64_t build_key;
    uint64_t lib_size;
    uint64_t lib_mtime_sec;
    uint32_t lib_mtime_nsec;
    uint32_t reserved;
    uint64_t lib_dev;
    uint64_t lib_ino;

    uint32_t segments_num;
    uint32_t units_num;
    uint32_t tbs_num;
    uint32_t relocs_num;
    uint32_t unwinds_num;
    uint32_t reserved2;

    uint64_t segments_off;
    uint64_t units_off;
    uint64_t tbs_off;
    uint64_t relocs_off;
    uint64_t unwinds_off;
    uint64_t code_off;
    uint64_t code_size;
    uint64_t total_size;
} LataAotHeader;

typedef struct LataAotSegRec {
    uint64_t file_offset;
    uint64_t seg_len;
    uint32_t prot;
    uint32_t reserved;
} LataAotSegRec;

typedef struct LataAotUnitRec {
    uint64_t entry_file_off;
    uint32_t code_off;
    uint32_t code_size;
    uint32_t tb_first;
    uint32_t tb_count;
    uint32_t segment_index;
    uint32_t reserved;
} LataAotUnitRec;

typedef struct LataAotTbRec {
    uint64_t pc_file_off;
    uint64_t cs_base;
    uint64_t next_pc_file;
    uint64_t target_pc_file;
    uint64_t guest_hash;
    uint32_t flags;
    uint32_t cflags;
    uint32_t size;
    uint32_t icount;
    uint32_t code_off_in_unit;
    uint32_t code_size;
    uint32_t jmp_reset_offset[2];
    uint32_t jmp_insn_offset[2];
    uint32_t nzcv_save[2];
    uint32_t reloc_first;
    uint32_t reloc_count;
    uint32_t unwind_first;
    uint32_t unwind_count;
    uint32_t last_ir1_type;
    uint32_t page_flags;
    uint8_t is_first_tb;
    uint8_t tu_has_edges;
    uint8_t nzcv_use;
    uint8_t tu_tb_mode;
    LataAotEdgeRec edges[2];
} LataAotTbRec;

typedef struct LataAotUnwindRec {
    int64_t guest_pc_off;
    uint32_t host_end_off;
    uint32_t reserved;
} LataAotUnwindRec;

typedef struct LataAotLookup {
    uint32_t unit_idx;
    uint32_t tb_idx;
} LataAotLookup;

typedef struct LataAotLib {
    struct LataAotLib *next;
    char *path;
    uint64_t dev, ino, size, mtime_sec, mtime_nsec;
    uint64_t build_key;
    void *map;
    size_t map_len;
    const LataAotHeader *hdr;
    const LataAotSegRec *seg_recs;
    const LataAotUnitRec *units;
    const LataAotTbRec *tbs;
    const LataAotReloc *relocs;
    const LataAotUnwindRec *unwinds;
    const uint8_t *code;
    GHashTable *by_pc_file; /* uint64 pc_file -> GSList of LataAotLookup* */
    bool loaded;
    bool load_failed;
} LataAotLib;

typedef struct LataAotSeg {
    struct LataAotSeg *next;
    char *path;
    uint64_t dev, ino, size, mtime_sec, mtime_nsec;
    uint64_t file_offset;
    uint64_t vaddr;
    uint64_t len;
    int prot;
    int flags;
    uint8_t *page_state;
    uint32_t page_count;
    LataAotLib *lib;
    bool lib_checked;
} LataAotSeg;

static LataAotSeg *lata_aot_segs;
static LataAotLib *lata_aot_libs;
static bool lata_aot_ready;
static bool lata_aot_cache_writable;
static char *lata_aot_cache_dir_path;
static uint64_t lata_aot_runtime_key;
static uint64_t lata_aot_dynamic_tbs;
static uint64_t lata_aot_loaded_units;
static uint64_t lata_aot_loaded_tbs;
static uint64_t lata_aot_smc_pages;
static bool lata_aot_in_exit;
static bool lata_aot_fork_child;

static GArray *lata_aot_cur_relocs;
static GArray *lata_aot_cur_unwinds;

typedef struct LataAotOutTb {
    LataAotTbRec rec;
} LataAotOutTb;

typedef struct LataAotOutUnit {
    LataAotUnitRec rec;
} LataAotOutUnit;

static uint64_t aot_hash_update(uint64_t h, const void *data, size_t len)
{
    const uint8_t *p = data;

    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

static uint64_t aot_hash_str(uint64_t h, const char *s)
{
    return aot_hash_update(h, s, strlen(s) + 1);
}

static uint64_t aot_guest_hash(const void *data, size_t len)
{
    return aot_hash_update(UINT64_C(1469598103934665603), data, len);
}

uintptr_t lata_aot_anchor_addr(void)
{
    return (uintptr_t)&lata_aot_anchor_addr;
}

static uint64_t lata_aot_compute_runtime_key(void)
{
    uint64_t h = UINT64_C(1469598103934665603);
    struct stat st;
    int vals[] = {
        LATA_AOT_VERSION,
        option_lata_dataflow_opt,
        option_fp_precise,
        option_fam_jmp_cache,
        qemu_host_page_size,
        (int)sizeof(CPUARMState),
        (int)offsetof(CPUARMState, regs),
        (int)offsetof(CPUARMState, pc),
        (int)offsetof(CPUARMState, vfp),
        (int)sizeof(TranslationBlock),
    };

    h = aot_hash_update(h, &reserved_va, sizeof(reserved_va));
    h = aot_hash_update(h, vals, sizeof(vals));
#ifdef CONFIG_LATA_TU
    {
        int v = 1;
        h = aot_hash_update(h, &v, sizeof(v));
    }
#endif
#ifdef CONFIG_LATA_INDIRECT_JMP
    {
        int v = 2;
        h = aot_hash_update(h, &v, sizeof(v));
    }
#endif
#ifdef CONFIG_LATA_INSTS_PATTERN
    {
        int v = 3;
        h = aot_hash_update(h, &v, sizeof(v));
    }
#endif
    if (stat("/proc/self/exe", &st) == 0) {
        h = aot_hash_update(h, &st.st_dev, sizeof(st.st_dev));
        h = aot_hash_update(h, &st.st_ino, sizeof(st.st_ino));
        h = aot_hash_update(h, &st.st_size, sizeof(st.st_size));
        h = aot_hash_update(h, &st.st_mtim, sizeof(st.st_mtim));
        h = aot_hash_update(h, &st.st_ctim, sizeof(st.st_ctim));
    }
    h = aot_hash_str(h, QEMU_FULL_VERSION);
    return h;
}

bool lata_aot_translation_enabled(void)
{
    if (!option_lata_aot) {
        return false;
    }
#ifdef CONFIG_LATA_DEBUG
    if (option_lata_dump || option_lata_trace_tb || option_lata_trace_ir1 ||
        option_lata_trace_runtime || option_lata_trace_vec ||
        option_lata_dump_ir1 || option_lata_dump_ir2 ||
        option_lata_dump_host || lata_break_insn) {
        return false;
    }
#endif
    return true;
}

static void aot_emit_li4(IR2_OPND rd, uint64_t value)
{
    la_lu12i_w(rd, (int)((value >> 12) & 0xfffff));
    la_ori(rd, rd, (int)(value & 0xfff));
    la_lu32i_d(rd, (int)((value >> 32) & 0xfffff));
    la_lu52i_d(rd, rd, (int)((value >> 52) & 0xfff));
}

static void aot_emit_marker(uint16_t kind, uint16_t aux, int64_t addend)
{
    IR2_INST *ir2;
    IR2_OPND op;

    if (!lsenv || !lsenv->tr_data || !lata_aot_translation_enabled()) {
        return;
    }
    ir2 = ir2_allocate();
    ir2->_opcode = LISA_X86_INST;
    ir2->op_count = 4;
    ir2_opnd_build(&op, IR2_OPND_IMM, (int)(LATA_AOT_MARKER_MAGIC | kind));
    ir2->_opnd[0] = op;
    ir2_opnd_build(&op, IR2_OPND_IMM, (int)(uint32_t)addend);
    op._assist = (int32_t)(uint32_t)((uint64_t)addend >> 32);
    ir2->_opnd[1] = op;
    ir2_opnd_build(&op, IR2_OPND_IMM, aux);
    ir2->_opnd[2] = op;
    ir2_opnd_build(&op, IR2_OPND_IMM, 0);
    ir2->_opnd[3] = op;
    ir2_append(ir2);
}

void lata_aot_emit_host_ptr(IR2_OPND opnd, uint64_t ptr)
{
    TranslationBlock *tb = lsenv && lsenv->tr_data ? lsenv->tr_data->curr_tb : NULL;

    if (!tb || !lata_aot_translation_enabled()) {
        li_d(opnd, (int64_t)ptr);
        return;
    }
    aot_emit_marker(LATA_AOT_REL_HOST_PTR, 0,
                    (int64_t)((intptr_t)ptr - (intptr_t)lata_aot_anchor_addr()));
    aot_emit_li4(opnd, ptr);
}

void lata_aot_emit_guest_ptr(IR2_OPND opnd, uint64_t addr)
{
    TranslationBlock *tb = lsenv && lsenv->tr_data ? lsenv->tr_data->curr_tb : NULL;

    if (!tb || !lata_aot_translation_enabled()) {
        li_d(opnd, (int64_t)addr);
        return;
    }
    aot_emit_marker(LATA_AOT_REL_GUEST_PTR, 0,
                    (int64_t)addr - (int64_t)tb->pc);
    aot_emit_li4(opnd, addr);
}

void lata_aot_emit_tb_ptr(IR2_OPND opnd, TranslationBlock *tb, int slot)
{
    uint64_t value = (uint64_t)(uintptr_t)tb | (uint64_t)slot;

    if (!lata_aot_translation_enabled()) {
        li_d(opnd, (int64_t)value);
        return;
    }
    aot_emit_marker(LATA_AOT_REL_TB_PTR, (uint16_t)slot, 0);
    aot_emit_li4(opnd, value);
}

void lata_aot_note_ctx_branch(int kind)
{
    if (!lata_aot_translation_enabled()) {
        return;
    }
    aot_emit_marker((uint16_t)kind, 0, 0);
}


void lata_aot_adjust_cold_relocs(TranslationBlock *tb, uint32_t hot_size,
                                 uintptr_t old_cold_rx, uintptr_t new_cold_rx,
                                 uintptr_t new_tb_rx)
{
    LataAotTbMeta *meta = tb ? tb->lata_aot_meta : NULL;

    if (!meta || !old_cold_rx || !new_cold_rx) {
        return;
    }
    for (uint32_t i = 0; i < meta->rel_count; i++) {
        LataAotReloc *rel = &meta->relocs[i];
        if (rel->tc_offset >= hot_size) {
            uintptr_t old_addr = old_cold_rx + (rel->tc_offset - hot_size);
            rel->tc_offset = (uint32_t)(new_cold_rx + (old_addr - old_cold_rx) -
                                        new_tb_rx);
        }
    }
}

void lata_aot_tr_begin(TranslationBlock *tb)
{
    if (!lata_aot_cur_relocs) {
        lata_aot_cur_relocs = g_array_new(FALSE, FALSE, sizeof(LataAotReloc));
    } else {
        g_array_set_size(lata_aot_cur_relocs, 0);
    }
    if (!lata_aot_cur_unwinds) {
        lata_aot_cur_unwinds =
            g_array_new(FALSE, FALSE, sizeof(LataAotUnwindRec));
    } else {
        g_array_set_size(lata_aot_cur_unwinds, 0);
    }
    (void)tb;
}

void lata_aot_note_unwind(uint64_t guest_pc, uint32_t host_end)
{
    TranslationBlock *tb = lsenv && lsenv->tr_data ? lsenv->tr_data->curr_tb : NULL;
    LataAotUnwindRec u;

    if (!tb || !lata_aot_translation_enabled() || !lata_aot_cur_unwinds) {
        return;
    }
    u.guest_pc_off = (int64_t)guest_pc - (int64_t)tb->pc;
    u.host_end_off = host_end;
    u.reserved = 0;
    g_array_append_val(lata_aot_cur_unwinds, u);
}

void lata_aot_record_assemble_reloc(uint32_t tc_offset, uint16_t kind,
                                     uint16_t aux, int64_t addend)
{
    LataAotReloc rel;

    if (!lata_aot_cur_relocs || !lata_aot_translation_enabled()) {
        return;
    }
    rel.tc_offset = tc_offset;
    rel.kind = kind;
    rel.aux = aux;
    rel.addend = addend;
    g_array_append_val(lata_aot_cur_relocs, rel);
}

void lata_aot_tr_finish(TranslationBlock *tb)
{
    LataAotTbMeta *meta;
    uint32_t n;

    if (!tb || !lata_aot_translation_enabled()) {
        return;
    }
    if (tb->lata_aot_meta) {
        return;
    }
    meta = g_new0(LataAotTbMeta, 1);
    n = lata_aot_cur_relocs ? lata_aot_cur_relocs->len : 0;
    meta->rel_count = n;
    if (n) {
        meta->relocs = g_new(LataAotReloc, n);
        memcpy(meta->relocs, lata_aot_cur_relocs->data,
               n * sizeof(LataAotReloc));
    }
    if (lata_aot_cur_unwinds && lata_aot_cur_unwinds->len) {
        uint32_t un = lata_aot_cur_unwinds->len;
        meta->unwind_count = un;
        meta->unwind_guest_off = g_new(int64_t, un);
        meta->unwind_host_end = g_new(uint32_t, un);
        for (uint32_t i = 0; i < un; i++) {
            LataAotUnwindRec *u =
                &g_array_index(lata_aot_cur_unwinds, LataAotUnwindRec, i);
            meta->unwind_guest_off[i] = u->guest_pc_off;
            meta->unwind_host_end[i] = u->host_end_off;
        }
    }
    tb->lata_aot_meta = meta;
    if (lata_aot_cur_relocs) {
        g_array_set_size(lata_aot_cur_relocs, 0);
    }
    if (lata_aot_cur_unwinds) {
        g_array_set_size(lata_aot_cur_unwinds, 0);
    }
}

void lata_aot_tb_meta_free(TranslationBlock *tb)
{
    LataAotTbMeta *meta = tb ? tb->lata_aot_meta : NULL;

    if (!meta) {
        return;
    }
    g_free(meta->relocs);
    g_free(meta->unwind_guest_off);
    g_free(meta->unwind_host_end);
    g_free(meta);
    tb->lata_aot_meta = NULL;
}

void lata_aot_tb_translated(TranslationBlock *tb)
{
    if (!lata_aot_ready || !tb || !lata_aot_translation_enabled()) {
        return;
    }
    lata_aot_dynamic_tbs++;
}

static char *aot_cache_dir(void)
{
    if (option_lata_aot_dir && *option_lata_aot_dir) {
        return g_strdup(option_lata_aot_dir);
    }
    return g_build_filename(g_get_user_cache_dir(), "lata", "aot", NULL);
}

static char *aot_cache_file(const char *path, const char *suffix)
{
    g_autofree char *hash = g_compute_checksum_for_string(G_CHECKSUM_SHA256,
                                                           path, -1);
    g_autofree char *name = g_strdup_printf("v%u-%016" PRIx64 "-%s.aot%s",
                                            LATA_AOT_VERSION,
                                            lata_aot_runtime_key, hash,
                                            suffix ? suffix : "");
    return g_build_filename(lata_aot_cache_dir_path, name, NULL);
}

static void aot_debug(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void aot_debug(const char *fmt, ...)
{
    va_list ap;

    if (!option_lata_aot_debug) {
        return;
    }
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
}

static LataAotSeg *aot_find_seg(uint64_t pc)
{
    for (LataAotSeg *s = lata_aot_segs; s; s = s->next) {
        if (pc >= s->vaddr && pc < s->vaddr + s->len) {
            return s;
        }
    }
    return NULL;
}

static LataAotLib *aot_find_lib_identity(const char *path, uint64_t dev,
                                         uint64_t ino, uint64_t size,
                                         uint64_t mtime_sec,
                                         uint64_t mtime_nsec)
{
    for (LataAotLib *l = lata_aot_libs; l; l = l->next) {
        if (!strcmp(l->path, path) && l->dev == dev && l->ino == ino &&
            l->size == size && l->mtime_sec == mtime_sec &&
            l->mtime_nsec == mtime_nsec) {
            return l;
        }
    }
    return NULL;
}

static void aot_build_lib_lookup(LataAotLib *lib)
{
    lib->by_pc_file = g_hash_table_new_full(g_int64_hash, g_int64_equal,
                                            g_free, NULL);
    for (uint32_t i = 0; i < lib->hdr->units_num; i++) {
        const LataAotUnitRec *u = &lib->units[i];
        if (u->tb_first + u->tb_count > lib->hdr->tbs_num) {
            continue;
        }
        for (uint32_t j = 0; j < u->tb_count; j++) {
            const LataAotTbRec *t = &lib->tbs[u->tb_first + j];
            LataAotLookup *e = g_new(LataAotLookup, 1);
            uint64_t *key = g_new(uint64_t, 1);
            GSList *list;

            e->unit_idx = i;
            e->tb_idx = u->tb_first + j;
            *key = t->pc_file_off;
            list = g_hash_table_lookup(lib->by_pc_file, key);
            list = g_slist_prepend(list, e);
            g_hash_table_replace(lib->by_pc_file, key, list);
        }
    }
}

static bool aot_validate_header(const LataAotHeader *h, size_t file_size,
                                const char *path, const struct stat *st)
{
    if (h->magic != LATA_AOT_MAGIC || h->version != LATA_AOT_VERSION ||
        h->header_size != sizeof(LataAotHeader)) {
        return false;
    }
    if (h->build_key != lata_aot_runtime_key) {
        aot_debug("aot: %s build key mismatch\n", path);
        return false;
    }
    if (h->lib_size != (uint64_t)st->st_size ||
        h->lib_mtime_sec != (uint64_t)st->st_mtime ||
        h->lib_mtime_nsec != (uint32_t)st->st_mtim.tv_nsec ||
        h->lib_dev != (uint64_t)st->st_dev ||
        h->lib_ino != (uint64_t)st->st_ino) {
        aot_debug("aot: %s library identity mismatch\n", path);
        return false;
    }
    if (h->total_size != file_size ||
        h->segments_off + (uint64_t)h->segments_num * sizeof(LataAotSegRec) > file_size ||
        h->units_off + (uint64_t)h->units_num * sizeof(LataAotUnitRec) > file_size ||
        h->tbs_off + (uint64_t)h->tbs_num * sizeof(LataAotTbRec) > file_size ||
        h->relocs_off + (uint64_t)h->relocs_num * sizeof(LataAotReloc) > file_size ||
        h->unwinds_off + (uint64_t)h->unwinds_num * sizeof(LataAotUnwindRec) > file_size ||
        h->code_off + h->code_size > file_size) {
        aot_debug("aot: %s invalid table bounds\n", path);
        return false;
    }
    if (h->units_num > 1000000 || h->tbs_num > 1000000 ||
        h->segments_num > 100000 || h->relocs_num > 10000000) {
        return false;
    }
    return true;
}

static LataAotLib *aot_load_lib(const char *path, uint64_t dev, uint64_t ino,
                                uint64_t size, uint64_t mtime_sec,
                                uint64_t mtime_nsec, const struct stat *st)
{
    LataAotLib *lib = aot_find_lib_identity(path, dev, ino, size,
                                            mtime_sec, mtime_nsec);
    char *file_path;
    int fd;
    struct stat fst;
    void *map = MAP_FAILED;
    LataAotHeader *hdr;

    if (lib) {
        return lib->loaded ? lib : NULL;
    }
    lib = g_new0(LataAotLib, 1);
    lib->path = g_strdup(path);
    lib->dev = dev;
    lib->ino = ino;
    lib->size = size;
    lib->mtime_sec = mtime_sec;
    lib->mtime_nsec = mtime_nsec;
    lib->next = lata_aot_libs;
    lata_aot_libs = lib;

    if (!option_lata_aot_load) {
        return NULL;
    }
    file_path = aot_cache_file(path, NULL);
    fd = open(file_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        g_free(file_path);
        return NULL;
    }
    if (fstat(fd, &fst) < 0 || !S_ISREG(fst.st_mode) ||
        fst.st_size < (off_t)sizeof(LataAotHeader)) {
        close(fd);
        g_free(file_path);
        return NULL;
    }
    map = mmap(NULL, fst.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    g_free(file_path);
    if (map == MAP_FAILED) {
        return NULL;
    }
    hdr = map;
    if (!aot_validate_header(hdr, fst.st_size, path, st)) {
        munmap(map, fst.st_size);
        return NULL;
    }
    lib->map = map;
    lib->map_len = fst.st_size;
    lib->hdr = hdr;
    lib->seg_recs = (const LataAotSegRec *)((const uint8_t *)map + hdr->segments_off);
    lib->units = (const LataAotUnitRec *)((const uint8_t *)map + hdr->units_off);
    lib->tbs = (const LataAotTbRec *)((const uint8_t *)map + hdr->tbs_off);
    lib->relocs = (const LataAotReloc *)((const uint8_t *)map + hdr->relocs_off);
    lib->unwinds = (const LataAotUnwindRec *)((const uint8_t *)map + hdr->unwinds_off);
    lib->code = (const uint8_t *)map + hdr->code_off;
    aot_build_lib_lookup(lib);
    lib->loaded = true;
    aot_debug("aot: loaded %s units=%u tbs=%u\n", path,
              hdr->units_num, hdr->tbs_num);
    return lib;
}

static bool aot_get_file_identity(int fd, char **out_path, struct stat *st)
{
    char link_path[64];
    char proc_path[PATH_MAX];
    char real_path[PATH_MAX];
    ssize_t n;

    if (fstat(fd, st) < 0 || !S_ISREG(st->st_mode)) {
        return false;
    }
    snprintf(link_path, sizeof(link_path), "/proc/self/fd/%d", fd);
    n = readlink(link_path, proc_path, sizeof(proc_path) - 1);
    if (n <= 0) {
        return false;
    }
    proc_path[n] = 0;
    if (strstr(proc_path, " (deleted)")) {
        return false;
    }
    if (!realpath(proc_path, real_path)) {
        if (proc_path[0] != '/') {
            return false;
        }
        strncpy(real_path, proc_path, sizeof(real_path) - 1);
        real_path[sizeof(real_path) - 1] = 0;
    }
    *out_path = g_strdup(real_path);
    return true;
}

static LataAotSeg *aot_new_seg(const char *path, const struct stat *st,
                               uint64_t file_offset, uint64_t vaddr,
                               uint64_t len, int prot, int flags)
{
    LataAotSeg *s = g_new0(LataAotSeg, 1);

    s->path = g_strdup(path);
    s->dev = st->st_dev;
    s->ino = st->st_ino;
    s->size = st->st_size;
    s->mtime_sec = st->st_mtime;
    s->mtime_nsec = st->st_mtim.tv_nsec;
    s->file_offset = file_offset;
    s->vaddr = vaddr;
    s->len = len;
    s->prot = prot;
    s->flags = flags;
    s->page_count = (uint32_t)((len + TARGET_PAGE_SIZE - 1) / TARGET_PAGE_SIZE);
    s->next = lata_aot_segs;
    lata_aot_segs = s;
    return s;
}

static void aot_free_seg(LataAotSeg *s)
{
    g_free(s->path);
    g_free(s->page_state);
    g_free(s);
}

static void aot_seg_split_at(LataAotSeg *s, uint64_t addr)
{
    uint64_t s_end = s->vaddr + s->len;
    LataAotSeg *right;

    if (addr <= s->vaddr || addr >= s_end) {
        return;
    }
    right = g_new0(LataAotSeg, 1);
    right->path = g_strdup(s->path);
    right->dev = s->dev;
    right->ino = s->ino;
    right->size = s->size;
    right->mtime_sec = s->mtime_sec;
    right->mtime_nsec = s->mtime_nsec;
    right->file_offset = s->file_offset + (addr - s->vaddr);
    right->vaddr = addr;
    right->len = s_end - addr;
    right->prot = s->prot;
    right->flags = s->flags;
    right->page_count = (uint32_t)((right->len + TARGET_PAGE_SIZE - 1) /
                                   TARGET_PAGE_SIZE);
    right->lib = s->lib;
    right->lib_checked = s->lib_checked;
    right->next = s->next;
    s->next = right;
    s->len = addr - s->vaddr;
    s->page_count = (uint32_t)((s->len + TARGET_PAGE_SIZE - 1) /
                               TARGET_PAGE_SIZE);
    g_free(s->page_state);
    s->page_state = NULL;
}

static void aot_seg_remove_range(uint64_t start, uint64_t end)
{
    for (LataAotSeg *s = lata_aot_segs; s; s = s->next) {
        if (s->vaddr < end && s->vaddr + s->len > start) {
            aot_seg_split_at(s, start);
            aot_seg_split_at(s, end);
        }
    }
    LataAotSeg **pp = &lata_aot_segs;
    while (*pp) {
        LataAotSeg *s = *pp;
        if (s->vaddr >= start && s->vaddr + s->len <= end) {
            *pp = s->next;
            aot_free_seg(s);
        } else {
            pp = &s->next;
        }
    }
}

void lata_aot_on_mmap(uint64_t start, uint64_t len, int prot, int flags,
                      int fd, uint64_t offset)
{
    char *path = NULL;
    struct stat st;

    if (!lata_aot_ready) {
        return;
    }
    if (flags & MAP_ANONYMOUS) {
        return;
    }
    if (!aot_get_file_identity(fd, &path, &st)) {
        return;
    }
    aot_seg_remove_range(start, start + len);
    (void)aot_new_seg(path, &st, offset, start, len, prot, flags);
    aot_debug("aot: mmap %s off=%" PRIx64 " va=%" PRIx64 " len=%" PRIx64
              " prot=%x\n", path, offset, start, len, prot);
    g_free(path);
}

void lata_aot_on_mprotect(uint64_t start, uint64_t len, int prot)
{
    uint64_t end = start + len;

    if (!lata_aot_ready) {
        return;
    }
    for (LataAotSeg *s = lata_aot_segs; s; s = s->next) {
        if (s->vaddr < end && s->vaddr + s->len > start) {
            aot_seg_split_at(s, start);
            aot_seg_split_at(s, end);
        }
    }
    for (LataAotSeg *s = lata_aot_segs; s; s = s->next) {
        if (s->vaddr >= start && s->vaddr + s->len <= end) {
            int old_prot = s->prot;
            s->prot = prot;
            if (((old_prot & PROT_EXEC) && (prot & PROT_WRITE)) ||
                ((old_prot & PROT_EXEC) && !(prot & PROT_EXEC))) {
                if (!s->page_state) {
                    s->page_state = g_new0(uint8_t, s->page_count);
                }
                for (uint32_t i = 0; i < s->page_count; i++) {
                    if (!(s->page_state[i] & LATA_AOT_PAGE_SMC)) {
                        s->page_state[i] |= LATA_AOT_PAGE_SMC;
                        lata_aot_smc_pages++;
                    }
                }
            }
        }
    }
}

void lata_aot_on_munmap(uint64_t start, uint64_t len)
{
    if (!lata_aot_ready) {
        return;
    }
    aot_seg_remove_range(start, start + len);
}

void lata_aot_on_mremap(uint64_t old_addr, uint64_t old_size,
                        uint64_t new_addr, uint64_t new_size)
{
    if (!lata_aot_ready) {
        return;
    }
    aot_seg_remove_range(old_addr, old_addr + old_size);
    (void)new_addr;
    (void)new_size;
}

void lata_aot_mark_smc(uint64_t start, uint64_t last)
{
    if (!lata_aot_ready) {
        return;
    }
    for (LataAotSeg *s = lata_aot_segs; s; s = s->next) {
        if (!(s->prot & PROT_EXEC)) {
            continue;
        }
        uint64_t lo = MAX(start, s->vaddr);
        uint64_t hi = MIN(last + 1, s->vaddr + s->len);

        if (lo >= hi) {
            continue;
        }
        if (!s->page_state) {
            s->page_state = g_new0(uint8_t, s->page_count);
        }
        uint64_t p0 = (lo - s->vaddr) / TARGET_PAGE_SIZE;
        uint64_t p1 = (hi - s->vaddr + TARGET_PAGE_SIZE - 1) / TARGET_PAGE_SIZE;
        for (uint64_t i = p0; i < p1 && i < s->page_count; i++) {
            if (!(s->page_state[i] & LATA_AOT_PAGE_SMC)) {
                s->page_state[i] |= LATA_AOT_PAGE_SMC;
                lata_aot_smc_pages++;
            }
        }
    }
}

static LataAotLib *aot_lib_for_seg(LataAotSeg *seg)
{
    struct stat st;

    if (seg->lib) {
        return seg->lib;
    }
    if (seg->lib_checked) {
        return NULL;
    }
    seg->lib_checked = true;
    if (!(seg->prot & PROT_EXEC) ||
        ((seg->flags & MAP_SHARED) && (seg->prot & PROT_WRITE))) {
        return NULL;
    }
    if (stat(seg->path, &st) < 0) {
        return NULL;
    }
    if ((uint64_t)st.st_size != seg->size ||
        (uint64_t)st.st_mtime != seg->mtime_sec ||
        (uint32_t)st.st_mtim.tv_nsec != seg->mtime_nsec) {
        return NULL;
    }
    seg->lib = aot_load_lib(seg->path, seg->dev, seg->ino, seg->size,
                            seg->mtime_sec, seg->mtime_nsec, &st);
    return seg->lib;
}

static bool aot_runtime_pc_for_file_off(LataAotLib *lib, uint64_t file_off,
                                        uint64_t *out_pc, LataAotSeg **out_seg)
{
    if (file_off == LATA_AOT_FILE_OFF_NONE) {
        *out_pc = 0;
        if (out_seg) {
            *out_seg = NULL;
        }
        return true;
    }
    for (LataAotSeg *s = lata_aot_segs; s; s = s->next) {
        if (s->lib != lib) {
            continue;
        }
        if (file_off >= s->file_offset &&
            file_off < s->file_offset + s->len) {
            *out_pc = s->vaddr + (file_off - s->file_offset);
            if (out_seg) {
                *out_seg = s;
            }
            return true;
        }
    }
    return false;
}

static void aot_patch_li4(uint32_t *p, uint64_t value)
{
    p[0] = (p[0] & 0xfe00001fu) |
           ((((uint32_t)(value >> 12)) & 0xfffffu) << 5);
    p[1] = (p[1] & 0xffc003ffu) |
           (((uint32_t)value & 0xfffu) << 10);
    p[2] = (p[2] & 0xfe00001fu) |
           ((((uint32_t)(value >> 32)) & 0xfffffu) << 5);
    p[3] = (p[3] & 0xffc003ffu) |
           ((((uint32_t)(value >> 52)) & 0xfffu) << 10);
}

static void aot_patch_b(uint32_t *p, uintptr_t target)
{
    int64_t disp = ((int64_t)target - (int64_t)(uintptr_t)p) >> 2;

    *p = 0x50000000u | (((uint32_t)disp & 0xffffu) << 10) |
         (((uint32_t)disp >> 16) & 0x3ffu);
}

static uint32_t aot_relevant_page_flags(uint64_t pc)
{
    return page_get_flags(pc) & (PAGE_BITS | PAGE_BTI | PAGE_MTE);
}

static void aot_mark_page_state(LataAotSeg *seg, uint64_t pc, uint8_t bit)
{
    uint64_t idx;

    if (!seg || pc < seg->vaddr || pc >= seg->vaddr + seg->len) {
        return;
    }
    if (!seg->page_state) {
        seg->page_state = g_new0(uint8_t, seg->page_count);
    }
    idx = (pc - seg->vaddr) / TARGET_PAGE_SIZE;
    if (idx < seg->page_count && !(seg->page_state[idx] & bit)) {
        seg->page_state[idx] |= bit;
        if (bit & LATA_AOT_PAGE_SMC) {
            lata_aot_smc_pages++;
        }
    }
}

static bool aot_verify_unit_guests(LataAotLib *lib, uint32_t unit_idx)
{
    const LataAotUnitRec *u = &lib->units[unit_idx];

    if (u->tb_first + u->tb_count > lib->hdr->tbs_num) {
        return false;
    }
    for (uint32_t j = 0; j < u->tb_count; j++) {
        const LataAotTbRec *t = &lib->tbs[u->tb_first + j];
        uint64_t rt_pc;
        LataAotSeg *seg = NULL;
        uint64_t hash;

        if (!aot_runtime_pc_for_file_off(lib, t->pc_file_off, &rt_pc, &seg)) {
            aot_debug("aot: verify no seg for pc_file=%" PRIx64 "\n", t->pc_file_off);
            return false;
        }
        if (!seg || !(seg->prot & PROT_EXEC)) {
            aot_debug("aot: verify seg not exec at %" PRIx64 " prot=%x\n", rt_pc, seg ? seg->prot : -1);
            return false;
        }
        if (t->size == 0 || t->size > TARGET_PAGE_SIZE * 2) {
            aot_debug("aot: verify bad size %u at %" PRIx64 "\n", t->size, rt_pc);
            return false;
        }
        if (!(page_get_flags(rt_pc) & PAGE_READ)) {
            aot_debug("aot: verify page not readable at %" PRIx64 " flags=%x\n", rt_pc, page_get_flags(rt_pc));
            return false;
        }
        if (aot_relevant_page_flags(rt_pc) != t->page_flags) {
            aot_debug("aot: page flags mismatch at %" PRIx64 " (have %#x want %#x)\n",
                      rt_pc, aot_relevant_page_flags(rt_pc), t->page_flags);
            return false;
        }
        hash = aot_guest_hash(g2h_untagged(rt_pc), t->size);
        if (hash != t->guest_hash) {
            aot_mark_page_state(seg, rt_pc, LATA_AOT_PAGE_SMC);
            aot_debug("aot: guest hash mismatch at %" PRIx64 "\n", rt_pc);
            return false;
        }
    }
    return true;
}

static LataAotTbMeta *aot_meta_from_rec(LataAotLib *lib,
                                        const LataAotTbRec *t)
{
    LataAotTbMeta *meta = g_new0(LataAotTbMeta, 1);

    meta->rel_count = t->reloc_count;
    if (t->reloc_count) {
        meta->relocs = g_new(LataAotReloc, t->reloc_count);
        memcpy(meta->relocs, &lib->relocs[t->reloc_first],
               t->reloc_count * sizeof(LataAotReloc));
    }
    meta->unwind_count = t->unwind_count;
    if (t->unwind_count) {
        meta->unwind_guest_off = g_new(int64_t, t->unwind_count);
        meta->unwind_host_end = g_new(uint32_t, t->unwind_count);
        for (uint32_t i = 0; i < t->unwind_count; i++) {
            const LataAotUnwindRec *u =
                &lib->unwinds[t->unwind_first + i];
            meta->unwind_guest_off[i] = u->guest_pc_off;
            meta->unwind_host_end[i] = u->host_end_off;
        }
    }
    meta->from_aot = true;
    return meta;
}

static void aot_apply_relocs(LataAotLib *lib, const LataAotTbRec *t,
                             TranslationBlock *tb, uint8_t *unit_rw,
                             uintptr_t anchor, uint64_t tb_pc)
{
    uint8_t *tb_rw = unit_rw + t->code_off_in_unit;

    for (uint32_t i = 0; i < t->reloc_count; i++) {
        const LataAotReloc *rel = &lib->relocs[t->reloc_first + i];
        uint32_t *p = (uint32_t *)(tb_rw + rel->tc_offset);

        switch (rel->kind) {
        case LATA_AOT_REL_HOST_PTR:
            aot_patch_li4(p, (uint64_t)((intptr_t)anchor + rel->addend));
            break;
        case LATA_AOT_REL_GUEST_PTR:
            aot_patch_li4(p, (uint64_t)((int64_t)tb_pc + rel->addend));
            break;
        case LATA_AOT_REL_TB_PTR:
            aot_patch_li4(p, (uint64_t)(uintptr_t)tb | rel->aux);
            break;
        case LATA_AOT_REL_BRANCH_CTX_TO_NATIVE:
            aot_patch_b(p, context_switch_bt_to_native);
            break;
        case LATA_AOT_REL_BRANCH_CTX_FROM_NATIVE:
            aot_patch_b(p, context_switch_native_to_bt);
            break;
        case LATA_AOT_REL_BRANCH_CTX_FROM_NATIVE_RET0:
            aot_patch_b(p, context_switch_native_to_bt_ret_0);
            break;
        default:
            break;
        }
    }
}

static TranslationBlock *aot_recover_unit(CPUState *cpu, LataAotSeg *seg,
                                          LataAotLib *lib, uint32_t unit_idx,
                                          uint64_t request_pc,
                                          uint64_t request_cs_base,
                                          uint32_t request_flags,
                                          uint32_t request_cflags)
{
    const LataAotUnitRec *u = &lib->units[unit_idx];
    TranslationBlock **tbs = NULL;
    uint64_t *pcs = NULL;
    uint8_t *unit_rw = NULL;
    const uint8_t *unit_rx = NULL;
    uintptr_t old_code_ptr = 0;
    size_t alloc_size;
    TranslationBlock *matched_tb = NULL;

    if (u->tb_count == 0 || u->tb_count > 1024 ||
        u->tb_first + u->tb_count > lib->hdr->tbs_num ||
        u->code_off + u->code_size > lib->hdr->code_size ||
        u->code_size == 0 || u->code_size > (16 * 1024 * 1024)) {
        return NULL;
    }
    if (!aot_verify_unit_guests(lib, unit_idx)) {
        aot_debug("aot: unit %u guest verify failed\n", unit_idx);
        return NULL;
    }
    for (uint32_t j = 0; j < u->tb_count; j++) {
        const LataAotTbRec *t = &lib->tbs[u->tb_first + j];
        if (t->code_off_in_unit > u->code_size ||
            t->code_size > u->code_size - t->code_off_in_unit ||
            t->reloc_first + t->reloc_count > lib->hdr->relocs_num ||
            t->unwind_first + t->unwind_count > lib->hdr->unwinds_num) {
            return NULL;
        }
        for (uint32_t k = 0; k < t->reloc_count; k++) {
            const LataAotReloc *rel = &lib->relocs[t->reloc_first + k];
            uint64_t slots = (rel->kind >= LATA_AOT_REL_HOST_PTR &&
                              rel->kind <= LATA_AOT_REL_TB_PTR) ? 16 : 4;
            if (rel->kind < LATA_AOT_REL_HOST_PTR ||
                rel->kind > LATA_AOT_REL_BRANCH_CTX_FROM_NATIVE_RET0 ||
                (uint64_t)t->code_off_in_unit + rel->tc_offset + slots >
                    u->code_size) {
                return NULL;
            }
        }
    }
    tbs = g_new0(TranslationBlock *, u->tb_count);
    pcs = g_new0(uint64_t, u->tb_count);
    bool request_found = false;
    for (uint32_t j = 0; j < u->tb_count; j++) {
        const LataAotTbRec *t = &lib->tbs[u->tb_first + j];
        LataAotSeg *tseg = NULL;

        if (!aot_runtime_pc_for_file_off(lib, t->pc_file_off, &pcs[j],
                                         &tseg) || !tseg) {
            goto fail;
        }
        uint64_t pidx = (pcs[j] - tseg->vaddr) / TARGET_PAGE_SIZE;
        if (tseg->page_state && pidx < tseg->page_count &&
            (tseg->page_state[pidx] & LATA_AOT_PAGE_SMC)) {
            goto fail;
        }
        if (pcs[j] == request_pc && t->cs_base == request_cs_base &&
            t->flags == request_flags &&
            (t->cflags & ~CF_INVALID) == (request_cflags & ~CF_INVALID)) {
            request_found = true;
        }
        if (get_page_addr_code(cpu->env_ptr, pcs[j]) == (tb_page_addr_t)-1) {
            goto fail;
        }
    }
    if (!request_found) {
        goto fail;
    }
    alloc_size = ROUND_UP(u->code_size, CODE_GEN_ALIGN);
    if ((uintptr_t)tcg_ctx->code_gen_ptr + alloc_size + 4096 >=
        (uintptr_t)tcg_ctx->code_gen_highwater) {
        goto fail;
    }
    old_code_ptr = (uintptr_t)tcg_ctx->code_gen_ptr;
    qatomic_set(&tcg_ctx->code_gen_ptr,
                (void *)((uintptr_t)tcg_ctx->code_gen_ptr +
                         ROUND_UP((uintptr_t)tcg_ctx->code_gen_ptr,
                                  CODE_GEN_ALIGN) -
                         (uintptr_t)tcg_ctx->code_gen_ptr));
    unit_rw = tcg_ctx->code_gen_ptr;
    unit_rx = tcg_splitwx_to_rx(unit_rw);
    memcpy(unit_rw, lib->code + u->code_off, u->code_size);
    memset(unit_rw + u->code_size, 0, alloc_size - u->code_size);
    qatomic_set(&tcg_ctx->code_gen_ptr, (void *)((uintptr_t)unit_rw + alloc_size));

    for (uint32_t j = 0; j < u->tb_count; j++) {
        const LataAotTbRec *t = &lib->tbs[u->tb_first + j];
        TranslationBlock *tb = tcg_tb_alloc_full(tcg_ctx);
        struct separated_data *sd;

        if (!tb) {
            goto fail;
        }
        sd = tb->s_data;
        memset(tb, 0, sizeof(*tb));
        tb->s_data = sd;
        memset(sd, 0, sizeof(*sd));
        qemu_spin_init(&tb->jmp_lock);
        tb->pc = pcs[j];
        tb->cs_base = t->cs_base;
        tb->flags = t->flags;
        tb->cflags = t->cflags;
        tb->size = t->size;
        tb->icount = t->icount;
        tb->last_ir1_type = t->last_ir1_type;
        tb->codesize = t->code_size;
        tb->tc.ptr = unit_rx + t->code_off_in_unit;
        tb->tc.size = t->code_size;
        tb->tc.offset_in_tu = t->code_off_in_unit;
        tb->env = cpu->env_ptr;
        tb->lata_aot_meta = aot_meta_from_rec(lib, t);
        for (int n = 0; n < 2; n++) {
            tb->jmp_reset_offset[n] = t->jmp_reset_offset[n];
            tb->jmp_insn_offset[n] = t->jmp_insn_offset[n];
#ifdef CONFIG_LATA_INSTS_PATTERN
            tb->nzcv_save[n] = t->nzcv_save[n];
#endif
        }
#ifdef CONFIG_LATA_INSTS_PATTERN
        tb->nzcv_use = t->nzcv_use;
#endif
        tb->tu_has_edges = t->tu_has_edges;
        sd->is_first_tb = t->is_first_tb ? 1 : 0;
        sd->tu_id = pcs[0];
        if (t->is_first_tb) {
            sd->tu_size = u->code_size;
        }
        sd->tu_tb_mode = t->tu_tb_mode;
        uint64_t runtime_pc;
        if (aot_runtime_pc_for_file_off(lib, t->next_pc_file, &runtime_pc, NULL)) {
            tb->next_pc = runtime_pc;
        }
        if (aot_runtime_pc_for_file_off(lib, t->target_pc_file, &runtime_pc, NULL)) {
            tb->target_pc = runtime_pc;
        }
        for (int n = 0; n < 2; n++) {
            LataTUEdge *e = &tb->tu_edges[n];
            const LataAotEdgeRec *er = &t->edges[n];
            e->kind = er->kind;
            e->branch_kind = er->branch_kind;
            e->state = er->state;
            e->fallback_reason = er->fallback_reason;
            if (!aot_runtime_pc_for_file_off(lib, er->guest_pc_file,
                                             &e->guest_pc, NULL)) {
                e->guest_pc = 0;
            }
            if (!aot_runtime_pc_for_file_off(lib, er->fallback_guest_pc_file,
                                             &e->fallback_guest_pc, NULL)) {
                e->fallback_guest_pc = 0;
            }
            e->branch_offset = er->branch_offset;
            e->unlink_stub_offset = er->unlink_stub_offset;
            e->branch_island_offset = er->branch_island_offset;
            e->saved_insn = er->saved_insn;
            e->local_unlink_stub_offset = er->local_unlink_stub_offset;
            e->target_tb = NULL;
        }
        tbs[j] = tb;
    }
    for (uint32_t j = 0; j < u->tb_count; j++) {
        const LataAotTbRec *t = &lib->tbs[u->tb_first + j];
        aot_apply_relocs(lib, t, tbs[j], unit_rw, lata_aot_anchor_addr(),
                         pcs[j]);
    }
    flush_idcache_range((uintptr_t)unit_rx, (uintptr_t)unit_rw, u->code_size);
    for (uint32_t j = 0; j < u->tb_count; j++) {
        TranslationBlock *tb = tbs[j];
        tb_page_addr_t phys_pc = get_page_addr_code(cpu->env_ptr, tb->pc);
        TranslationBlock *existing;

        tb_set_page_addr0(tb, phys_pc);
        tb_set_page_addr1(tb, -1);
        if (phys_pc != (tb_page_addr_t)-1) {
            tb_lock_page0(phys_pc);
        }
        tcg_tb_insert(tb);
        existing = tb_link_page(tb);
        if (existing != tb) {
            tcg_tb_remove(tb);
            aot_debug("aot: existing TB for %" PRIx64 "\n", tb->pc);
            if (tb->pc == request_pc) {
                matched_tb = existing;
            }
            continue;
        }
        if (tb->pc == request_pc) {
            matched_tb = tb;
        }
#ifdef CONFIG_LATA_INDIRECT_JMP
        lata_fam_add_tb(cpu->env_ptr, tb);
#endif
        lata_aot_loaded_tbs++;
    }
    lata_aot_loaded_units++;
    aot_debug("aot: recovered unit %u pc=%" PRIx64 " tbs=%u matched=%p\n",
              unit_idx, request_pc, u->tb_count, (void *)matched_tb);
    if (matched_tb) {
        const char *marker = getenv("LATA_AOT_TEST_LOAD_MARKER");
        if (marker) {
            int fd = open(marker, O_WRONLY | O_CREAT | O_APPEND, 0600);
            if (fd >= 0) {
                dprintf(fd, "%s\n", lib->path);
                close(fd);
            }
        }
    }
    g_free(tbs);
    g_free(pcs);
    return matched_tb;

fail:
    aot_debug("aot: recover unit failed in %s\n", lib->path);
    if (unit_rw) {
        qatomic_set(&tcg_ctx->code_gen_ptr, (void *)old_code_ptr);
    }
    g_free(tbs);
    g_free(pcs);
    return NULL;
}

TranslationBlock *lata_aot_lookup(CPUState *cpu, uint64_t pc,
                                  uint64_t cs_base, uint32_t flags,
                                  uint32_t cflags)
{
    LataAotSeg *seg;
    LataAotLib *lib;
    uint64_t pc_file;
    GSList *entries;

    if (!lata_aot_ready || !lata_aot_translation_enabled() ||
        !option_lata_aot_load) {
        return NULL;
    }
    seg = aot_find_seg(pc);
    if (!seg) {
        return NULL;
    }
    if (!(seg->prot & PROT_EXEC)) {
        return NULL;
    }
    if ((seg->flags & MAP_SHARED) && (seg->prot & PROT_WRITE)) {
        return NULL;
    }
    if ((seg->file_offset + (pc - seg->vaddr)) < seg->file_offset) {
        return NULL;
    }
    if (seg->page_state) {
        uint64_t idx = (pc - seg->vaddr) / TARGET_PAGE_SIZE;
        if (idx < seg->page_count &&
            (seg->page_state[idx] & (LATA_AOT_PAGE_SMC | LATA_AOT_PAGE_NOINFO))) {
            return NULL;
        }
    }
    lib = aot_lib_for_seg(seg);
    if (!lib) {
        return NULL;
    }
    pc_file = seg->file_offset + (pc - seg->vaddr);
    entries = g_hash_table_lookup(lib->by_pc_file, &pc_file);
    for (GSList *l = entries; l; l = l->next) {
        LataAotLookup *e = l->data;
        const LataAotUnitRec *u = &lib->units[e->unit_idx];
        const LataAotTbRec *t = &lib->tbs[e->tb_idx];

        if (u->tb_first + u->tb_count > lib->hdr->tbs_num) {
            continue;
        }
        if (t->cs_base != cs_base || t->flags != flags ||
            (t->cflags & ~CF_INVALID) != (cflags & ~CF_INVALID)) {
            continue;
        }
        return aot_recover_unit(cpu, seg, lib, e->unit_idx, pc, cs_base,
                                flags, cflags);
    }
    return NULL;
}

/* ---------- AOT generation ---------- */

typedef struct AotGenTb {
    TranslationBlock *tb;
    LataAotSeg *seg;
    uint64_t pc_file;
} AotGenTb;

typedef struct AotGenUnit {
    GPtrArray *members; /* AotGenTb */
    TranslationBlock *first;
    uint64_t entry_file_off;
    LataAotSeg *seg;
    uint32_t code_off;
    uint32_t code_size;
    uint8_t *code_copy;
    bool valid;
} AotGenUnit;

typedef struct AotGenLib {
    char *path;
    uint64_t dev, ino, size, mtime_sec, mtime_nsec;
    GPtrArray *tbs; /* AotGenTb* */
    GArray *seg_recs; /* LataAotSegRec */
    GArray *units; /* LataAotOutUnit */
    GArray *tb_recs; /* LataAotTbRec */
    GArray *relocs; /* LataAotReloc */
    GArray *unwinds; /* LataAotUnwindRec */
    GByteArray *code;
    struct stat st;
} AotGenLib;

static gint aot_gen_tb_cmp(gconstpointer a, gconstpointer b)
{
    const AotGenTb *ta = *(const AotGenTb * const *)a;
    const AotGenTb *tb = *(const AotGenTb * const *)b;

    if (ta->pc_file != tb->pc_file) {
        return ta->pc_file < tb->pc_file ? -1 : 1;
    }
    if (ta->tb->cflags != tb->tb->cflags) {
        return ta->tb->cflags < tb->tb->cflags ? -1 : 1;
    }
    return 0;
}

static gint aot_unit_member_cmp(gconstpointer a, gconstpointer b)
{
    const AotGenTb *ma = *(const AotGenTb * const *)a;
    const AotGenTb *mb = *(const AotGenTb * const *)b;

    return (int)ma->tb->tc.offset_in_tu - (int)mb->tb->tc.offset_in_tu;
}

static gint aot_gen_unit_cmp(gconstpointer a, gconstpointer b)
{
    const AotGenUnit *ua = *(const AotGenUnit * const *)a;
    const AotGenUnit *ub = *(const AotGenUnit * const *)b;

    if (ua->entry_file_off != ub->entry_file_off) {
        return ua->entry_file_off < ub->entry_file_off ? -1 : 1;
    }
    return 0;
}

static bool aot_tb_eligible(TranslationBlock *tb, LataAotSeg **out_seg,
                            uint64_t *out_pc_file)
{
    LataAotSeg *seg;

    if (!tb || !tb->tc.ptr || !tb->size || !tb->icount ||
        !tb->lata_aot_meta || (tb->cflags & CF_INVALID)) {
        return false;
    }
    if (tb_page_addr1(tb) != (tb_page_addr_t)-1) {
        return false;
    }
    seg = aot_find_seg(tb->pc);
    if (!seg || !(seg->prot & PROT_EXEC) ||
        ((seg->flags & MAP_SHARED) && (seg->prot & PROT_WRITE))) {
        return false;
    }
    if (seg->file_offset + (tb->pc - seg->vaddr) < seg->file_offset) {
        return false;
    }
    *out_seg = seg;
    *out_pc_file = seg->file_offset + (tb->pc - seg->vaddr);
    return true;
}

/* Last segment matched while snapshotting a library; generation processes
 * TBs one library at a time and is serialized under mmap_lock, so this turns
 * the per-edge segment scan from O(all segments) into O(1) for the hot case. */
static LataAotSeg *aot_pc_file_cache;

static uint64_t aot_pc_to_file_off(const char *path, uint64_t dev, uint64_t ino,
                                   uint64_t size, uint64_t mtime_sec,
                                   uint64_t mtime_nsec, uint64_t pc)
{
    LataAotSeg *s = aot_pc_file_cache;

    if (s && pc >= s->vaddr && pc < s->vaddr + s->len &&
        !strcmp(s->path, path) && s->dev == dev && s->ino == ino &&
        s->size == size && s->mtime_sec == mtime_sec &&
        s->mtime_nsec == mtime_nsec) {
        return s->file_offset + (pc - s->vaddr);
    }
    for (s = lata_aot_segs; s; s = s->next) {
        if (!strcmp(s->path, path) && s->dev == dev && s->ino == ino &&
            s->size == size && s->mtime_sec == mtime_sec &&
            s->mtime_nsec == mtime_nsec) {
            if (pc >= s->vaddr && pc < s->vaddr + s->len) {
                aot_pc_file_cache = s;
                return s->file_offset + (pc - s->vaddr);
            }
        }
    }
    return LATA_AOT_FILE_OFF_NONE;
}

static uint32_t aot_find_or_add_seg_rec(AotGenLib *gl, LataAotSeg *seg)
{
    for (uint32_t i = 0; i < gl->seg_recs->len; i++) {
        LataAotSegRec *r = &g_array_index(gl->seg_recs, LataAotSegRec, i);
        if (r->file_offset == seg->file_offset && r->seg_len == seg->len) {
            return i;
        }
    }
    LataAotSegRec r = {
        .file_offset = seg->file_offset,
        .seg_len = seg->len,
        .prot = seg->prot,
        .reserved = 0,
    };
    g_array_append_val(gl->seg_recs, r);
    return gl->seg_recs->len - 1;
}

static gboolean aot_gen_collect_tb(gpointer key, gpointer value, gpointer data)
{
    GHashTable *libs = data;
    TranslationBlock *tb = value;
    AotGenTb *gt;
    LataAotSeg *seg;
    uint64_t pc_file;
    AotGenLib *gl;
    GPtrArray *arr;

    if (!aot_tb_eligible(tb, &seg, &pc_file)) {
        return FALSE;
    }
    gl = g_hash_table_lookup(libs, seg->path);
    if (!gl) {
        struct stat st;

        if (stat(seg->path, &st) < 0) {
            return FALSE;
        }
        gl = g_new0(AotGenLib, 1);
        gl->path = g_strdup(seg->path);
        gl->dev = seg->dev;
        gl->ino = seg->ino;
        gl->size = seg->size;
        gl->mtime_sec = seg->mtime_sec;
        gl->mtime_nsec = seg->mtime_nsec;
        gl->st = st;
        gl->tbs = g_ptr_array_new_with_free_func(g_free);
        gl->seg_recs = g_array_new(FALSE, FALSE, sizeof(LataAotSegRec));
        gl->units = g_array_new(FALSE, FALSE, sizeof(LataAotOutUnit));
        gl->tb_recs = g_array_new(FALSE, FALSE, sizeof(LataAotTbRec));
        gl->relocs = g_array_new(FALSE, FALSE, sizeof(LataAotReloc));
        gl->unwinds = g_array_new(FALSE, FALSE, sizeof(LataAotUnwindRec));
        gl->code = g_byte_array_new();
        g_hash_table_insert(libs, g_strdup(seg->path), gl);
    }
    arr = gl->tbs;
    gt = g_new0(AotGenTb, 1);
    gt->tb = tb;
    gt->seg = seg;
    gt->pc_file = pc_file;
    g_ptr_array_add(arr, gt);
    return FALSE;
}

static bool aot_gen_unit_copy_code(AotGenUnit *gu, GByteArray *code,
                                   uint32_t *out_code_off)
{
    TranslationBlock *first = gu->first;
    uint32_t code_size;
    uint8_t *copy;
    LataAotSeg *seg = gu->seg;
    uint64_t seg_end_vaddr = seg->vaddr + seg->len;

    if (first->pc >= seg_end_vaddr) {
        return false;
    }
#ifdef CONFIG_LATA_TU
    if (!gu->members->len || !first->s_data ||
        gu->members->len > MAX_TB_IN_TU) {
        return false;
    }
    code_size = first->s_data->tu_size;
#else
    code_size = first->tc.size;
#endif
    if (code_size == 0 || code_size > 4 * 1024 * 1024) {
        return false;
    }
    copy = g_memdup2(tcg_splitwx_to_rw(first->tc.ptr), code_size);
    if (!copy) {
        return false;
    }
#ifdef CONFIG_LATA_TU
    for (uint32_t i = 0; i < gu->members->len; i++) {
        AotGenTb *m = g_ptr_array_index(gu->members, i);
        TranslationBlock *tb = m->tb;
        uint32_t base = (uint32_t)((uintptr_t)tb->tc.ptr -
                                    (uintptr_t)first->tc.ptr);
        if (base + tb->tc.size > code_size) {
            g_free(copy);
            return false;
        }
        for (int n = 0; n < 2; n++) {
            LataTUEdge *e = &tb->tu_edges[n];
            if (e->branch_offset != LATA_TU_EDGE_OFFSET_INVALID &&
                e->unlink_stub_offset != TU_UNLINK_STUB_INVALID &&
                base + e->branch_offset + 4 <= code_size &&
                base + e->unlink_stub_offset < code_size) {
                uint32_t branch = base + e->branch_offset;
                uint32_t stub = base + e->unlink_stub_offset;
                int64_t disp = ((int64_t)stub - (int64_t)branch) >> 2;
                *(uint32_t *)(copy + branch) =
                    0x50000000u | (((uint32_t)disp & 0xffffu) << 10) |
                    (((uint32_t)disp >> 16) & 0x3ffu);
            }
        }
        if (tb->jmp_insn_offset[0] != TB_JMP_OFFSET_INVALID &&
            base + tb->jmp_insn_offset[0] + 4 <= code_size) {
            *(uint32_t *)(copy + base + tb->jmp_insn_offset[0]) = 0x50000c00u;
        }
        if (tb->jmp_insn_offset[1] != TB_JMP_OFFSET_INVALID &&
            base + tb->jmp_insn_offset[1] + 4 <= code_size) {
            *(uint32_t *)(copy + base + tb->jmp_insn_offset[1]) = 0x50000c00u;
        }
#ifdef CONFIG_LATA_INSTS_PATTERN
        for (int n = 0; n < 2; n++) {
            if (tb->nzcv_save[n] != TB_JMP_OFFSET_INVALID &&
                base + tb->nzcv_save[n] + 4 <= code_size) {
                *(uint32_t *)(copy + base + tb->nzcv_save[n]) = 0x50000400u;
            }
        }
#endif
    }
#else
    if (first->jmp_insn_offset[0] != TB_JMP_OFFSET_INVALID &&
        first->jmp_insn_offset[0] + 4 <= code_size) {
        *(uint32_t *)(copy + first->jmp_insn_offset[0]) = 0x50000c00u;
    }
    if (first->jmp_insn_offset[1] != TB_JMP_OFFSET_INVALID &&
        first->jmp_insn_offset[1] + 4 <= code_size) {
        *(uint32_t *)(copy + first->jmp_insn_offset[1]) = 0x50000c00u;
    }
#endif
    while (code->len & 15) {
        uint8_t zero = 0;
        g_byte_array_append(code, &zero, 1);
    }
    *out_code_off = code->len;
    g_byte_array_append(code, copy, code_size);
    g_free(copy);
    gu->code_size = code_size;
    gu->code_copy = NULL;
    return true;
}

static LataAotEdgeRec aot_capture_edge(TranslationBlock *tb, int n,
                                       const char *path, uint64_t dev,
                                       uint64_t ino, uint64_t size,
                                       uint64_t mtime_sec, uint64_t mtime_nsec)
{
    LataTUEdge *e = &tb->tu_edges[n];
    LataAotEdgeRec er = { 0 };

    er.guest_pc_file = LATA_AOT_FILE_OFF_NONE;
    er.fallback_guest_pc_file = LATA_AOT_FILE_OFF_NONE;
    er.kind = e->kind;
    er.branch_kind = e->branch_kind;
    er.state = e->state;
    er.fallback_reason = e->fallback_reason;
    if (e->branch_offset != LATA_TU_EDGE_OFFSET_INVALID &&
        e->unlink_stub_offset != TU_UNLINK_STUB_INVALID) {
        er.state = LATA_TU_EDGE_UNLINKED;
    }
    if (e->guest_pc) {
        er.guest_pc_file = aot_pc_to_file_off(path, dev, ino, size,
                                              mtime_sec, mtime_nsec,
                                              e->guest_pc);
    }
    if (e->fallback_guest_pc) {
        er.fallback_guest_pc_file =
            aot_pc_to_file_off(path, dev, ino, size, mtime_sec, mtime_nsec,
                               e->fallback_guest_pc);
    }
    er.branch_offset = e->branch_offset;
    er.unlink_stub_offset = e->unlink_stub_offset;
    er.branch_island_offset = e->branch_island_offset;
    er.saved_insn = e->saved_insn;
    er.local_unlink_stub_offset = e->local_unlink_stub_offset;
    return er;
}

static void aot_gen_append_tb(AotGenLib *gl, AotGenUnit *gu, AotGenTb *gt,
                              uint64_t unit_code_off, uint32_t *tb_rec_idx)
{
    TranslationBlock *tb = gt->tb;
    LataAotTbRec rec = { 0 };
    LataAotTbMeta *meta = tb->lata_aot_meta;
    uint32_t seg_idx = aot_find_or_add_seg_rec(gl, gt->seg);

    rec.pc_file_off = gt->pc_file;
    rec.cs_base = tb->cs_base;
    rec.flags = tb->flags;
    rec.cflags = tb->cflags;
    rec.size = tb->size;
    rec.icount = tb->icount;
    rec.code_off_in_unit = (uint32_t)((uintptr_t)tb->tc.ptr -
                                      (uintptr_t)gu->first->tc.ptr);
    rec.code_size = tb->tc.size;
    rec.last_ir1_type = tb->last_ir1_type;
    rec.is_first_tb = (tb == gu->first) ? 1 : 0;
    rec.tu_has_edges = tb->tu_has_edges;
#ifdef CONFIG_LATA_INSTS_PATTERN
    rec.nzcv_use = tb->nzcv_use;
    for (int n = 0; n < 2; n++) {
        rec.nzcv_save[n] = tb->nzcv_save[n];
    }
#endif
    rec.tu_tb_mode = tb->s_data ? tb->s_data->tu_tb_mode : 0;
    for (int n = 0; n < 2; n++) {
        rec.jmp_reset_offset[n] = tb->jmp_reset_offset[n];
        rec.jmp_insn_offset[n] = tb->jmp_insn_offset[n];
        rec.edges[n] = aot_capture_edge(tb, n, gl->path, gl->dev, gl->ino,
                                        gl->size, gl->mtime_sec,
                                        gl->mtime_nsec);
    }
    if (tb->next_pc) {
        rec.next_pc_file = aot_pc_to_file_off(gl->path, gl->dev, gl->ino,
                                              gl->size, gl->mtime_sec,
                                              gl->mtime_nsec, tb->next_pc);
    }
    if (tb->target_pc) {
        rec.target_pc_file = aot_pc_to_file_off(gl->path, gl->dev, gl->ino,
                                                gl->size, gl->mtime_sec,
                                                gl->mtime_nsec, tb->target_pc);
    }
    rec.guest_hash = aot_guest_hash(g2h_untagged(tb->pc), tb->size);
    rec.page_flags = aot_relevant_page_flags(tb->pc);
    rec.next_pc_file = LATA_AOT_FILE_OFF_NONE;
    rec.target_pc_file = LATA_AOT_FILE_OFF_NONE;
    rec.reloc_first = gl->relocs->len;
    rec.reloc_count = meta ? meta->rel_count : 0;
    if (meta && meta->rel_count) {
        g_array_append_vals(gl->relocs, meta->relocs, meta->rel_count);
    }
    rec.unwind_first = gl->unwinds->len;
    rec.unwind_count = meta ? meta->unwind_count : 0;
    if (meta && meta->unwind_count) {
        for (uint32_t i = 0; i < meta->unwind_count; i++) {
            LataAotUnwindRec u = {
                .guest_pc_off = meta->unwind_guest_off[i],
                .host_end_off = meta->unwind_host_end[i],
                .reserved = 0,
            };
            g_array_append_val(gl->unwinds, u);
        }
    }
    gl->tb_recs = g_array_append_vals(gl->tb_recs, &rec, 1);
    *tb_rec_idx = gl->tb_recs->len - 1;
    (void)seg_idx;
    (void)unit_code_off;
}

static bool aot_write_lib_file(AotGenLib *gl)
{
    LataAotHeader hdr = { 0 };
    size_t total, off;
    uint8_t *buf = NULL;
    char *file_path = NULL;
    char *lock_path = NULL;
    char *tmp_path = NULL;
    int lock_fd = -1;
    int fd = -1;
    bool ok = false;

    if (!gl->units->len || !gl->tb_recs->len) {
        return true;
    }
    hdr.magic = LATA_AOT_MAGIC;
    hdr.version = LATA_AOT_VERSION;
    hdr.header_size = sizeof(hdr);
    hdr.build_key = lata_aot_runtime_key;
    hdr.lib_size = gl->size;
    hdr.lib_mtime_sec = gl->mtime_sec;
    hdr.lib_mtime_nsec = (uint32_t)gl->mtime_nsec;
    hdr.lib_dev = gl->dev;
    hdr.lib_ino = gl->ino;
    hdr.segments_num = gl->seg_recs->len;
    hdr.units_num = gl->units->len;
    hdr.tbs_num = gl->tb_recs->len;
    hdr.relocs_num = gl->relocs->len;
    hdr.unwinds_num = gl->unwinds->len;
    hdr.segments_off = ROUND_UP(sizeof(LataAotHeader), 8);
    off = hdr.segments_off;
    hdr.units_off = ROUND_UP(off + (uint64_t)hdr.segments_num * sizeof(LataAotSegRec), 8);
    off = hdr.units_off;
    hdr.tbs_off = ROUND_UP(off + (uint64_t)hdr.units_num * sizeof(LataAotUnitRec), 8);
    off = hdr.tbs_off;
    hdr.relocs_off = ROUND_UP(off + (uint64_t)hdr.tbs_num * sizeof(LataAotTbRec), 8);
    off = hdr.relocs_off;
    hdr.unwinds_off = ROUND_UP(off + (uint64_t)hdr.relocs_num * sizeof(LataAotReloc), 8);
    off = hdr.unwinds_off;
    hdr.code_off = ROUND_UP(off + (uint64_t)hdr.unwinds_num * sizeof(LataAotUnwindRec), 16);
    hdr.code_size = gl->code->len;
    hdr.total_size = hdr.code_off + hdr.code_size;
    total = hdr.total_size;
    if (total > 512ULL * 1024 * 1024) {
        aot_debug("aot: skip oversized cache for %s (%zu)\n", gl->path, total);
        return true;
    }
    buf = g_malloc0(total);
    memcpy(buf, &hdr, sizeof(hdr));
    memcpy(buf + hdr.segments_off, gl->seg_recs->data,
           hdr.segments_num * sizeof(LataAotSegRec));
    memcpy(buf + hdr.units_off, gl->units->data,
           hdr.units_num * sizeof(LataAotUnitRec));
    memcpy(buf + hdr.tbs_off, gl->tb_recs->data,
           hdr.tbs_num * sizeof(LataAotTbRec));
    if (hdr.relocs_num) {
        memcpy(buf + hdr.relocs_off, gl->relocs->data,
               hdr.relocs_num * sizeof(LataAotReloc));
    }
    if (hdr.unwinds_num) {
        memcpy(buf + hdr.unwinds_off, gl->unwinds->data,
               hdr.unwinds_num * sizeof(LataAotUnwindRec));
    }
    memcpy(buf + hdr.code_off, gl->code->data, hdr.code_size);

    g_mkdir_with_parents(lata_aot_cache_dir_path, 0700);
    file_path = aot_cache_file(gl->path, NULL);
    lock_path = aot_cache_file(gl->path, ".lock");
    lock_fd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
    if (lock_fd >= 0) {
        flock(lock_fd, LOCK_EX);
    }
    tmp_path = g_strdup_printf("%s.tmp.%d", file_path, (int)getpid());
    unlink(tmp_path);
    fd = open(tmp_path, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
    if (fd >= 0) {
        size_t done = 0;
        while (done < total) {
            ssize_t n = write(fd, buf + done, total - done);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                break;
            }
            done += n;
        }
        if (done == total && fsync(fd) == 0) {
            if (close(fd) == 0 && rename(tmp_path, file_path) == 0) {
                ok = true;
            } else {
                fd = -1;
            }
        } else {
            close(fd);
            fd = -1;
        }
        if (fd >= 0) {
            close(fd);
        }
    }
    if (lock_fd >= 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
    }
    if (!ok) {
        unlink(tmp_path);
        aot_debug("aot: failed to publish %s\n", file_path);
    } else {
        aot_debug("aot: wrote %s units=%u tbs=%u code=%zu\n", file_path,
                  hdr.units_num, hdr.tbs_num, (size_t)hdr.code_size);
    }
    g_free(tmp_path);
    g_free(lock_path);
    g_free(file_path);
    g_free(buf);
    return ok;
}

static void aot_gen_lib(AotGenLib *gl)
{
    GPtrArray *sorted;
    GPtrArray *units = g_ptr_array_new_with_free_func(g_free);
    GHashTable *first_map;
#ifdef CONFIG_LATA_TU
    GHashTable *unit_map;
#endif
    uint32_t code_off;

    aot_pc_file_cache = NULL;
    g_ptr_array_sort(gl->tbs, aot_gen_tb_cmp);
    sorted = gl->tbs;
    first_map = g_hash_table_new_full(g_int64_hash, g_int64_equal, g_free, NULL);
#ifdef CONFIG_LATA_TU
    unit_map = g_hash_table_new(g_direct_hash, g_direct_equal);
    for (uint32_t i = 0; i < sorted->len; i++) {
        AotGenTb *gt = g_ptr_array_index(sorted, i);
        TranslationBlock *tb = gt->tb;
        if (tb->s_data && tb->s_data->is_first_tb) {
            uint64_t *key = g_new(uint64_t, 1);
            *key = tb->s_data->tu_id;
            g_hash_table_insert(first_map, key, gt);
        }
    }
    for (uint32_t i = 0; i < sorted->len; i++) {
        AotGenTb *gt = g_ptr_array_index(sorted, i);
        TranslationBlock *tb = gt->tb;
        uint64_t tu_id = tb->s_data ? tb->s_data->tu_id : 0;
        AotGenTb *first = g_hash_table_lookup(first_map, &tu_id);
        AotGenUnit *gu;

        if (!first) {
            continue;
        }
        gu = g_hash_table_lookup(unit_map, first->tb);
        if (!gu) {
            gu = g_new0(AotGenUnit, 1);
            gu->members = g_ptr_array_new();
            gu->first = first->tb;
            gu->entry_file_off = first->pc_file;
            gu->seg = first->seg;
            g_ptr_array_add(units, gu);
            g_hash_table_insert(unit_map, first->tb, gu);
        }
        g_ptr_array_add(gu->members, gt);
    }
    for (uint32_t i = 0; i < units->len; i++) {
        AotGenUnit *gu = g_ptr_array_index(units, i);
        if (gu->members->len > 1) {
            g_ptr_array_sort(gu->members, aot_unit_member_cmp);
        }
        bool ok = true;
        for (uint32_t j = 0; j < gu->members->len; j++) {
            AotGenTb *m = g_ptr_array_index(gu->members, j);
            if (m->seg != gu->seg) {
                ok = false;
                break;
            }
        }
        gu->valid = ok;
    }
#else
    for (uint32_t i = 0; i < sorted->len; i++) {
        AotGenTb *gt = g_ptr_array_index(sorted, i);
        AotGenUnit *gu = g_new0(AotGenUnit, 1);
        gu->members = g_ptr_array_new();
        gu->first = gt->tb;
        gu->entry_file_off = gt->pc_file;
        gu->seg = gt->seg;
        g_ptr_array_add(gu->members, gt);
        gu->valid = true;
        g_ptr_array_add(units, gu);
    }
#endif
    /* sort valid units by entry file offset */
    g_ptr_array_sort(units, aot_gen_unit_cmp);
    for (uint32_t i = 0; i < units->len; i++) {
        AotGenUnit *gu = g_ptr_array_index(units, i);
        LataAotOutUnit out = { 0 };
        uint32_t unit_idx = gl->units->len;

        if (!gu->valid) {
            continue;
        }
        if (!aot_gen_unit_copy_code(gu, gl->code, &code_off)) {
            continue;
        }
        out.rec.entry_file_off = gu->entry_file_off;
        out.rec.code_off = code_off;
        out.rec.code_size = gu->code_size;
        out.rec.tb_first = gl->tb_recs->len;
        out.rec.tb_count = gu->members->len;
        out.rec.segment_index = aot_find_or_add_seg_rec(gl, gu->seg);
        g_array_append_val(gl->units, out);
        for (uint32_t j = 0; j < gu->members->len; j++) {
            AotGenTb *m = g_ptr_array_index(gu->members, j);
            uint32_t tb_idx;
            aot_gen_append_tb(gl, gu, m, code_off, &tb_idx);
        }
        (void)unit_idx;
    }
    for (uint32_t i = 0; i < units->len; i++) {
        AotGenUnit *gu = g_ptr_array_index(units, i);
        g_ptr_array_unref(gu->members);
    }
    g_ptr_array_unref(units);
    g_hash_table_destroy(first_map);
#ifdef CONFIG_LATA_TU
    g_hash_table_destroy(unit_map);
#endif
    aot_pc_file_cache = NULL;
    aot_write_lib_file(gl);
}

static void aot_gen_lib_free(gpointer p)
{
    AotGenLib *gl = p;

    g_free(gl->path);
    g_ptr_array_unref(gl->tbs);
    g_array_unref(gl->seg_recs);
    g_array_unref(gl->units);
    g_array_unref(gl->tb_recs);
    g_array_unref(gl->relocs);
    g_array_unref(gl->unwinds);
    g_byte_array_unref(gl->code);
    g_free(gl);
}

void lata_aot_on_fork_child(void)
{
    lata_aot_fork_child = true;
}

void lata_aot_on_exit(void)
{
    GHashTable *libs;
    GHashTableIter it;
    gpointer k, v;

    if (!lata_aot_ready || !option_lata_aot || lata_aot_in_exit ||
        lata_aot_fork_child) {
        return;
    }
    if (!lata_aot_cache_writable || option_lata_aot_generate == 0 ||
        (option_lata_aot_generate < 0 && lata_aot_dynamic_tbs < 16)) {
        if (option_lata_aot_stats) {
            fprintf(stderr, "[LATA AOT] stats: dynamic_tbs=%" PRIu64
                    " loaded_units=%" PRIu64 " loaded_tbs=%" PRIu64
                    " smc_pages=%" PRIu64 "\n", lata_aot_dynamic_tbs,
                    lata_aot_loaded_units, lata_aot_loaded_tbs,
                    lata_aot_smc_pages);
        }
        return;
    }
    lata_aot_in_exit = true;
    mmap_lock();
    libs = g_hash_table_new_full(g_str_hash, g_str_equal, g_free,
                                 aot_gen_lib_free);
    tcg_tb_foreach(aot_gen_collect_tb, libs);
    /* snapshot generation mutates TB code/unlinks TU edges; do it under lock */
    g_hash_table_iter_init(&it, libs);
    while (g_hash_table_iter_next(&it, &k, &v)) {
        aot_gen_lib(v);
    }
    g_hash_table_destroy(libs);
    mmap_unlock();
    lata_aot_in_exit = false;
    if (option_lata_aot_stats) {
        fprintf(stderr, "[LATA AOT] stats: dynamic_tbs=%" PRIu64
                " loaded_units=%" PRIu64 " loaded_tbs=%" PRIu64
                " smc_pages=%" PRIu64 "\n", lata_aot_dynamic_tbs,
                lata_aot_loaded_units, lata_aot_loaded_tbs,
                lata_aot_smc_pages);
    }
}

void lata_aot_init(void)
{
    if (!option_lata_aot) {
        return;
    }
    if (lata_aot_ready) {
        return;
    }
    lata_aot_runtime_key = lata_aot_compute_runtime_key();
    lata_aot_cache_dir_path = aot_cache_dir();
    g_mkdir_with_parents(lata_aot_cache_dir_path, 0700);
    lata_aot_cache_writable =
        access(lata_aot_cache_dir_path, W_OK | X_OK) == 0;
    if (!lata_aot_cache_writable) {
        aot_debug("aot: cache directory %s is not writable; skipping exit generation\n",
                  lata_aot_cache_dir_path);
    }
    lata_aot_ready = true;
    fprintf(stderr, "[LATA AOT] enabled (cache=%s)\n", lata_aot_cache_dir_path);
}

bool lata_aot_unwind_from_tb(TranslationBlock *tb, uintptr_t host_pc,
                             uint64_t *data, int *insns_left)
{
    LataAotTbMeta *meta = tb ? tb->lata_aot_meta : NULL;
    uintptr_t iter_pc;

    if (!meta || !meta->unwind_count) {
        return false;
    }
    host_pc -= GETPC_ADJ;
    iter_pc = (uintptr_t)tb->tc.ptr;
    if (host_pc < iter_pc) {
        return false;
    }
    memset(data, 0, sizeof(uint64_t) * TARGET_INSN_START_WORDS);
    for (uint32_t i = 0; i < meta->unwind_count; i++) {
        iter_pc = (uintptr_t)tb->tc.ptr + meta->unwind_host_end[i];
        if (iter_pc > host_pc) {
            data[0] = (uint64_t)((int64_t)tb->pc +
                                 meta->unwind_guest_off[i]);
            *insns_left = meta->unwind_count - i;
            return true;
        }
    }
    return false;
}

#else

uintptr_t lata_aot_anchor_addr(void) { return 0; }
bool lata_aot_translation_enabled(void) { return false; }
void lata_aot_emit_host_ptr(IR2_OPND o, uint64_t p) { li_d(o, (int64_t)p); }
void lata_aot_emit_guest_ptr(IR2_OPND o, uint64_t a) { li_d(o, (int64_t)a); }
void lata_aot_emit_tb_ptr(IR2_OPND o, TranslationBlock *t, int s)
{
    li_d(o, (int64_t)((uint64_t)(uintptr_t)t | (uint64_t)s));
}
void lata_aot_note_ctx_branch(int kind) { (void)kind; }
void lata_aot_record_assemble_reloc(uint32_t o, uint16_t k, uint16_t a,
                                     int64_t d)
{ (void)o; (void)k; (void)a; (void)d; }
void lata_aot_adjust_cold_relocs(TranslationBlock *tb, uint32_t hot_size, uintptr_t oc, uintptr_t nc, uintptr_t nt) { (void)tb; (void)hot_size; (void)oc; (void)nc; (void)nt; }
void lata_aot_note_unwind(uint64_t g, uint32_t h) { (void)g; (void)h; }
void lata_aot_tr_begin(TranslationBlock *tb) { (void)tb; }
void lata_aot_tr_finish(TranslationBlock *tb) { (void)tb; }
void lata_aot_tb_meta_free(TranslationBlock *tb) { (void)tb; }
void lata_aot_tb_translated(TranslationBlock *tb) { (void)tb; }
void lata_aot_init(void) {}
void lata_aot_on_fork_child(void) {}
void lata_aot_on_exit(void) {}
void lata_aot_on_mmap(uint64_t s, uint64_t l, int p, int f, int fd, uint64_t o)
{ (void)s; (void)l; (void)p; (void)f; (void)fd; (void)o; }
void lata_aot_on_mprotect(uint64_t s, uint64_t l, int p)
{ (void)s; (void)l; (void)p; }
void lata_aot_on_munmap(uint64_t s, uint64_t l) { (void)s; (void)l; }
void lata_aot_on_mremap(uint64_t oa, uint64_t os, uint64_t na, uint64_t ns)
{ (void)oa; (void)os; (void)na; (void)ns; }
void lata_aot_mark_smc(uint64_t s, uint64_t l) { (void)s; (void)l; }
TranslationBlock *lata_aot_lookup(CPUState *c, uint64_t pc, uint64_t cb,
                                  uint32_t f, uint32_t cf)
{ (void)c; (void)pc; (void)cb; (void)f; (void)cf; return NULL; }
bool lata_aot_unwind_from_tb(TranslationBlock *tb, uintptr_t hp,
                             uint64_t *d, int *left)
{ (void)tb; (void)hp; (void)d; (void)left; return false; }

#endif
