// fishhook_min.c
// Rebind C symbol trong process đã load. Hỗ trợ:
//   - Mach-O bind kiểu cũ (__la_symbol_ptr / __nl_symbol_ptr + indirect symtab)
//   - Chained fixups (iOS 13+, kể cả arm64e) — phần lớn app hiện nay dùng cái này
// Không phụ thuộc substrate / ellekit / jailbreak.
//
// Ý tưởng: duyệt toàn bộ image dyld đã load, tìm các slot GOT trỏ tới symbol cần đổi,
// ghi đè bằng địa chỉ hàm thay thế. Với arm64e thì tự dò xem slot đang được ký PAC
// kiểu gì rồi ký y hệt cho con trỏ mới (không thì gọi vào sẽ crash).

#include "fishhook_min.h"

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <sys/mman.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

#if __has_include(<ptrauth.h>)
#  include <ptrauth.h>
#  define FH_HAS_PTRAUTH 1
#endif

#ifndef LC_DYLD_CHAINED_FIXUPS
#  define LC_DYLD_CHAINED_FIXUPS 0x80000034
#endif
#ifndef LC_DYLD_EXPORTS_TRIE
#  define LC_DYLD_EXPORTS_TRIE   0x80000033
#endif

#define FH_CHAIN_NONE  0xFFFF
#define FH_CHAIN_MULTI 0x8000

// pointer_format (dyld_chained_ptr_format)
enum {
    FH_PTR_ARM64E          = 1,
    FH_PTR_64              = 2,
    FH_PTR_32              = 3,
    FH_PTR_64_OFFSET       = 6,
    FH_PTR_ARM64E_OFFSET   = 7,
    FH_PTR_ARM64E_USERLAND = 8,
    FH_PTR_ARM64E_FIRMWARE = 10,
    FH_PTR_ARM64E_USERLAND24 = 12
};

struct fh_cf_header {
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
};

struct fh_starts_image {
    uint32_t seg_count;
    uint32_t seg_info_offset[1];
};

struct fh_starts_seg {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
    uint16_t page_start[1];
};

static void fh_log(const char *fmt, ...) {
#if DEBUG
    va_list ap; va_start(ap, fmt);
    NSLogv([NSString stringWithFormat:@"%s", fmt], ap);
    va_end(ap);
#else
    (void)fmt;
#endif
}

static int fh_is_arm64e(const struct mach_header_64 *mh) {
    return (mh->cputype & 0x00FFFFFF) == 12 /* CPU_TYPE_ARM64 */
        && (mh->cpusubtype & 0x00FFFFFF) == 2 /* CPU_SUBTYPE_ARM64E */;
}

static uintptr_t fh_slide(const struct mach_header_64 *mh) {
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
            if (strcmp(sc->segname, "__TEXT") == 0)
                return (uintptr_t)mh - (uintptr_t)sc->vmaddr;
        }
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
    return 0;
}

static int fh_writable(void *addr, size_t len) {
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)(getpagesize() - 1);
    size_t span = ((uintptr_t)addr + len) - page;
    return mprotect((void *)page, span, PROT_READ | PROT_WRITE) == 0;
}

static void fh_restore(void *addr, size_t len, int prot) {
    uintptr_t page = (uintptr_t)addr & ~(uintptr_t)(getpagesize() - 1);
    size_t span = ((uintptr_t)addr + len) - page;
    mprotect((void *)page, span, prot);
}

// Ký PAC cho con trỏ mới giống hệt cách slot hiện tại đang được ký.
static uint64_t fh_pac_like(uint64_t existing, void *orig, void *repl) {
#ifdef FH_HAS_PTRAUTH
    void *e = (void *)(uintptr_t)existing;
    if (e != orig && ptrauth_strip(e, ptrauth_key_asia) == orig) {
        if (ptrauth_sign_unauthenticated(orig, ptrauth_key_asia, 0) == e) {
            return (uint64_t)(uintptr_t)ptrauth_sign_unauthenticated(repl, ptrauth_key_asia, 0);
        }
    }
#endif
    return (uint64_t)(uintptr_t)repl;
}

// ---------- chained fixups ----------

static const char *fh_import_name(const uint8_t *imports, uint32_t idx,
                                  uint32_t format, const char *syms) {
    if (format == 1) { // DYLD_CHAINED_IMPORT
        uint32_t v; memcpy(&v, imports + (size_t)idx * 4, 4);
        return syms + (v >> 9);
    }
    if (format == 2) { // DYLD_CHAINED_IMPORT_ADDEND
        uint32_t v; memcpy(&v, imports + (size_t)idx * 8, 4);
        return syms + (v >> 9);
    }
    if (format == 3) { // DYLD_CHAINED_IMPORT_ADDEND64
        uint64_t v; memcpy(&v, imports + (size_t)idx * 16, 8);
        return syms + (uint32_t)(v >> 32);
    }
    return NULL;
}

static int fh_chain_is_bind(uint64_t raw, uint16_t fmt) {
    if (fmt == FH_PTR_64 || fmt == FH_PTR_64_OFFSET)
        return (int)((raw >> 63) & 1);
    return (int)((raw >> 62) & 1); // arm64e family
}

static uint32_t fh_chain_next(uint64_t raw, uint16_t fmt) {
    if (fmt == FH_PTR_64 || fmt == FH_PTR_64_OFFSET)
        return (uint32_t)((raw >> 51) & 0xFFF);
    return (uint32_t)((raw >> 51) & 0x7FF);
}

static uint32_t fh_chain_ordinal(uint64_t raw, uint16_t fmt) {
    if (fmt == FH_PTR_64 || fmt == FH_PTR_64_OFFSET)
        return (uint32_t)(raw & 0xFFFFFF);
    if (fmt == FH_PTR_ARM64E_USERLAND24)
        return (uint32_t)(raw & 0xFFFFFF);
    return (uint32_t)(raw & 0xFFFF);
}

static int fh_chain_stride(uint16_t fmt) {
    if (fmt == FH_PTR_64 || fmt == FH_PTR_64_OFFSET) return 4;
    return 8;
}

static int fh_do_chained(const struct mach_header_64 *mh,
                         const struct fh_cf_header *cf,
                         const char *sym, void *repl, void **original) {
    const struct fh_starts_image *starts =
        (const struct fh_starts_image *)((const uint8_t *)cf + cf->starts_offset);
    const uint8_t *imports = (const uint8_t *)cf + cf->imports_offset;
    const char *syms       = (const char *)cf + cf->symbols_offset;
    uintptr_t slide        = fh_slide(mh);

    // Thu thập danh sách segment theo đúng thứ tự trong header
    const struct segment_command_64 *segs[128];
    uint32_t nsegs = 0;
    const struct load_command *lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds && nsegs < 128; i++) {
        if (lc->cmd == LC_SEGMENT_64)
            segs[nsegs++] = (const struct segment_command_64 *)lc;
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }

    int hit = 0;
    uint32_t nseg_info = starts->seg_count;
    if (nseg_info > nsegs) nseg_info = nsegs;

    for (uint32_t si = 0; si < nseg_info; si++) {
        uint32_t off = starts->seg_info_offset[si];
        if (off == 0) continue;
        const struct fh_starts_seg *ss =
            (const struct fh_starts_seg *)((const uint8_t *)starts + off);
        const struct segment_command_64 *sc = segs[si];
        uint16_t fmt = ss->pointer_format;
        int stride = fh_chain_stride(fmt);

        for (uint16_t p = 0; p < ss->page_count; p++) {
            uint16_t start = ss->page_start[p];
            if (start == FH_CHAIN_NONE || (start & FH_CHAIN_MULTI)) continue;

            uintptr_t page_addr = slide + (uintptr_t)sc->vmaddr + (uintptr_t)p * ss->page_size;
            uintptr_t cur = page_addr + start;

            for (int guard = 0; guard < 1000000; guard++) {
                uint64_t raw = 0;
                memcpy(&raw, (const void *)cur, 8);

                if (fh_chain_is_bind(raw, fmt)) {
                    uint32_t ord = fh_chain_ordinal(raw, fmt);
                    const char *nm = fh_import_name(imports, ord, cf->imports_format, syms);
                    if (nm && (strcmp(nm, sym) == 0 || (nm[0] == '_' && strcmp(nm + 1, sym) == 0))) {
                        uint64_t existing = raw;
                        uint64_t newval = fh_pac_like(existing, (void *)(uintptr_t)existing, repl);
                        // với bind thì giá trị hiện tại đã được dyld resolve -> chính là hàm gốc
                        if (original && *original == NULL) {
#ifdef FH_HAS_PTRAUTH
                            *original = ptrauth_strip((void *)(uintptr_t)existing, ptrauth_key_asia);
#else
                            *original = (void *)(uintptr_t)existing;
#endif
                        }
                        if (fh_writable((void *)cur, 8)) {
                            memcpy((void *)cur, &newval, 8);
                            hit = 1;
                        }
                        break;
                    }
                }

                uint32_t next = fh_chain_next(raw, fmt);
                if (next == 0) break;
                cur += (uintptr_t)next * stride;
            }
        }
    }
    return hit;
}

// ---------- classic bind ----------

static int fh_do_classic(const struct mach_header_64 *mh,
                         const char *sym, void *repl, void **original) {
    const struct symtab_command *symtab = NULL;
    const struct dysymtab_command *dysym = NULL;
    uintptr_t slide = fh_slide(mh);
    int hit = 0;

    const struct load_command *lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SYMTAB) symtab = (const struct symtab_command *)lc;
        if (lc->cmd == LC_DYSYMTAB) dysym = (const struct dysymtab_command *)lc;
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
    if (!symtab || !dysym) return 0;

    const struct nlist_64 *nl_tab =
        (const struct nlist_64 *)(slide + (uintptr_t)symtab->symoff);
    const char *str_tab = (const char *)(slide + (uintptr_t)symtab->stroff);
    const uint32_t *ind_tab =
        (const uint32_t *)(slide + (uintptr_t)dysym->indirectsymoff);

    lc = (const struct load_command *)(mh + 1);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *sc = (const struct segment_command_64 *)lc;
            if (strcmp(sc->segname, "__DATA") == 0 ||
                strcmp(sc->segname, "__DATA_CONST") == 0) {
                const struct section_64 *sect = (const struct section_64 *)(sc + 1);
                for (uint32_t s = 0; s < sc->nsects; s++, sect++) {
                    if (strcmp(sect->sectname, "__la_symbol_ptr") != 0 &&
                        strcmp(sect->sectname, "__nl_symbol_ptr") != 0)
                        continue;
                    if (sect->reserved1 == 0) continue;

                    uint32_t count = sect->size / 8;
                    void **slots = (void **)(slide + (uintptr_t)sect->offset);
                    for (uint32_t k = 0; k < count; k++) {
                        uint32_t idx = ind_tab[sect->reserved1 + k];
                        if (idx == INDIRECT_SYMBOL_LOCAL || idx == INDIRECT_SYMBOL_ABS) continue;
                        const struct nlist_64 *nl = &nl_tab[idx];
                        if (nl->n_un.n_strx == 0) continue;
                        const char *nm = str_tab + nl->n_un.n_strx;
                        if (strcmp(nm, sym) != 0) continue;

                        if (original && *original == NULL) {
#ifdef FH_HAS_PTRAUTH
                            *original = ptrauth_strip(slots[k], ptrauth_key_asia);
#else
                            *original = slots[k];
#endif
                        }
                        uint64_t existing = (uint64_t)(uintptr_t)slots[k];
                        uint64_t newval = fh_pac_like(existing, slots[k], repl);
                        if (fh_writable(&slots[k], 8)) {
                            memcpy(&slots[k], &newval, 8);
                            fh_restore(&slots[k], 8, PROT_READ);
                            hit = 1;
                        }
                    }
                }
            }
        }
        lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
    }
    return hit;
}

// ---------- public ----------

int fh_rebind_symbol(const char *symbol, void *replacement, void **original) {
    if (!symbol || !replacement) return 0;
    int hit = 0;
    uint32_t total = _dyld_image_count();
    for (uint32_t i = 0; i < total; i++) {
        const struct mach_header_64 *mh =
            (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!mh || mh->magic != MH_MAGIC_64) continue;

        const struct fh_cf_header *cf = NULL;
        const struct load_command *lc = (const struct load_command *)(mh + 1);
        for (uint32_t c = 0; c < mh->ncmds; c++) {
            if (lc->cmd == LC_DYLD_CHAINED_FIXUPS) {
                cf = (const struct fh_cf_header *)
                    ((const uint8_t *)mh + ((const struct linkedit_data_command *)lc)->dataoff);
                break;
            }
            lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize);
        }
        if (cf) {
            hit |= fh_do_chained(mh, cf, symbol, replacement, original);
        } else {
            hit |= fh_do_classic(mh, symbol, replacement, original);
        }
    }
    return hit;
}
