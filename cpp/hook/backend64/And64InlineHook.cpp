/*
 * Based on and64inlinehook by rprop (r_prop@outlook.com), 2018/04/18.
 * https://github.com/rprop/and64inlinehook
 *
 * MIT License
 *
 * Copyright (c) 2018 rprop (r_prop@outlook.com)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#if defined(__aarch64__)

#define  __STDC_FORMAT_MACROS
#include "And64InlineHook.hpp"
#include <sys/mman.h>
#include <unistd.h>
#include <android/log.h>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <unordered_map>
#include <mutex>

#include "../backend_flags.h"

constexpr int32_t A64_MAX_BACKUPS = 64;
constexpr int32_t A64_MAX_INSTRUCTIONS = 5;
constexpr int32_t A64_MAX_REFERENCES = A64_MAX_INSTRUCTIONS * 2;
constexpr uint32_t A64_NOP = 0xd503201fu;
#define   A64_LOGE(...)        ((void)__android_log_print(ANDROID_LOG_ERROR, "A64_HOOK", __VA_ARGS__))
#define   A64_LOGI(...)        ((void)__android_log_print(ANDROID_LOG_INFO, "A64_HOOK", __VA_ARGS__))
typedef uint32_t *__restrict *__restrict instruction;
struct context
{
    struct fix_info
    {
        uint32_t *bp;
        uint32_t  ls; // left-shift counts
        uint32_t  ad; // & operand
    };
    struct insns_info
    {
        union
        {
            uint64_t insu;
            int64_t  ins;
            void    *insp;
        };
        fix_info fmap[A64_MAX_REFERENCES];
    };
    int64_t    basep;
    int64_t    endp;
    insns_info dat[A64_MAX_INSTRUCTIONS];

public:
    inline bool is_in_fixing_range(const int64_t absolute_addr) {
        return absolute_addr >= this->basep && absolute_addr < this->endp;
    }
    inline intptr_t get_ref_ins_index(const int64_t absolute_addr) {
        return static_cast<intptr_t>((absolute_addr - this->basep) / sizeof(uint32_t));
    }
    inline intptr_t get_and_set_current_index(uint32_t *__restrict inp, uint32_t *__restrict outp) {
        intptr_t current_idx = this->get_ref_ins_index(reinterpret_cast<int64_t>(inp));
        this->dat[current_idx].insp = outp;
        return current_idx;
    }
    inline void reset_current_ins(const intptr_t idx, uint32_t *__restrict outp) {
        this->dat[idx].insp = outp;
    }
    void insert_fix_map(const intptr_t idx, uint32_t *bp, uint32_t ls = 0u, uint32_t ad = 0xffffffffu) {
        for (auto &f : this->dat[idx].fmap) {
            if (f.bp == nullptr) {
                f.bp = bp;
                f.ls = ls;
                f.ad = ad;
                return;
            }
        }
    }
    void process_fix_map(const intptr_t idx) {
        for (auto &f : this->dat[idx].fmap) {
            if (f.bp == nullptr) break;
            *(f.bp) = *(f.bp) | (((int32_t(this->dat[idx].ins - reinterpret_cast<int64_t>(f.bp)) >> 2) << f.ls) & f.ad);
            f.bp = nullptr;
        }
    }
};


static inline uintptr_t A64GetPageSize()
{
    static const uintptr_t kPageSize = []() -> uintptr_t {
        long sz = ::sysconf(_SC_PAGESIZE);
        return sz > 0 ? static_cast<uintptr_t>(sz) : 4096u;
    }();
    return kPageSize;
}

#define ALIGN_UP(x, n)              (((x) + ((n) - 1)) & ~((n) - 1))
#define ALIGN_DOWN(x, n)            ((x) & -(n))
#define TO_INTPTR(p)                (reinterpret_cast<intptr_t>(p))
#define TO_UINTPTR(p)               (reinterpret_cast<uintptr_t>(p))
#define TO_PTR(p)                   (reinterpret_cast<void*>(p))
#define PAGE_SIZE_DYN               A64GetPageSize()
#define PAGE_ALIGN(n)               ALIGN_UP(static_cast<uintptr_t>(n), PAGE_SIZE_DYN)
#define TO_PTR_ALIGN(x)             TO_PTR(ALIGN_DOWN(reinterpret_cast<uintptr_t>(x), PAGE_SIZE_DYN))
#define COUNTOF(x)                  static_cast<intptr_t>(sizeof(x) / sizeof((x)[0]))
#define ATOMIC_CMPSWAP(p, v, n)     __sync_bool_compare_and_swap(p, v, n)
#define FLUSH_CACHE(c, n)           __builtin___clear_cache(reinterpret_cast<char *>(c), reinterpret_cast<char *>(c) + (n))
#define MAKE_RWX(p, n)              ::mprotect(TO_PTR_ALIGN(p), \
                                              ALIGN_UP(TO_UINTPTR(p) + (n), PAGE_SIZE_DYN) - ALIGN_DOWN(TO_UINTPTR(p), PAGE_SIZE_DYN), \
                                              PROT_READ | PROT_WRITE | PROT_EXEC)
#define MAKE_RX(p, n)              ::mprotect(TO_PTR_ALIGN(p), \
                                              ALIGN_UP(TO_UINTPTR(p) + (n), PAGE_SIZE_DYN) - ALIGN_DOWN(TO_UINTPTR(p), PAGE_SIZE_DYN), \
                                              PROT_READ | PROT_EXEC)


static bool FixBranchImm(instruction inpp, instruction outpp, context *ctxp)
{
    static constexpr uint32_t mbits = 6u;
    static constexpr uint32_t mask  = 0xfc000000u; // 0b11111100000000000000000000000000
    static constexpr uint32_t rmask = 0x03ffffffu; // 0b00000011111111111111111111111111
    static constexpr uint32_t op_b  = 0x14000000u; // "b"  addr_pcrel26
    static constexpr uint32_t op_bl = 0x94000000u; // "bl" addr_pcrel26

    const uint32_t ins = *(*inpp);
    const uint32_t opc = ins & mask;
    switch (opc) {
    case op_b:
    case op_bl:
        {
            intptr_t current_idx  = ctxp->get_and_set_current_index(*inpp, *outpp);
            // sign-extend the immediate before adding it to the instruction address.
            int64_t absolute_addr = reinterpret_cast<int64_t>(*inpp) + (static_cast<int32_t>(ins << mbits) >> (mbits - 2u));
            // convert the byte difference to an instruction offset.
            int64_t new_pc_offset = static_cast<int64_t>(absolute_addr - reinterpret_cast<int64_t>(*outpp)) >> 2;
            bool special_fix_type = ctxp->is_in_fixing_range(absolute_addr);
            // check whether this branch needs an absolute jump.
            if (!special_fix_type && llabs(new_pc_offset) >= (rmask >> 1)) {
                bool b_aligned = (reinterpret_cast<uint64_t>(*outpp + 2) & 7u) == 0u;
                if (opc == op_b) {
                    if (b_aligned != true) {
                        (*outpp)[0] = A64_NOP;
                        ctxp->reset_current_ins(current_idx, ++(*outpp));
                    }
                    (*outpp)[0] = 0x58000051u; // ldr x17, #0x8
                    (*outpp)[1] = 0xd61f0220u; // br x17
                    memcpy(*outpp + 2, &absolute_addr, sizeof(absolute_addr));
                    *outpp += 4;
                } else {
                    if (b_aligned == true) {
                        (*outpp)[0] = A64_NOP;
                        ctxp->reset_current_ins(current_idx, ++(*outpp));
                    }
                    (*outpp)[0] = 0x58000071u; // ldr x17, #12
                    (*outpp)[1] = 0x1000009eu; // adr x30, #16
                    (*outpp)[2] = 0xd61f0220u; // br x17
                    memcpy(*outpp + 3, &absolute_addr, sizeof(absolute_addr));
                    *outpp += 5;
                }
            } else {
                if (special_fix_type) {
                    intptr_t ref_idx = ctxp->get_ref_ins_index(absolute_addr);
                    if (ref_idx <= current_idx) {
                        new_pc_offset = static_cast<int64_t>(ctxp->dat[ref_idx].ins - reinterpret_cast<int64_t>(*outpp)) >> 2;
                    } else {
                        ctxp->insert_fix_map(ref_idx, *outpp, 0u, rmask);
                        new_pc_offset = 0;
                    }
                }

                (*outpp)[0] = opc | (new_pc_offset & ~mask);
                ++(*outpp);
            }

            ++(*inpp);
            return ctxp->process_fix_map(current_idx), true;
        }
    }
    return false;
}


static bool FixCondCompTestBranch(instruction inpp, instruction outpp, context *ctxp)
{
    static constexpr uint32_t lsb     = 5u;
    static constexpr uint32_t lmask01 = 0xff00001fu; // 0b11111111000000000000000000011111
    static constexpr uint32_t mask0   = 0xff000010u; // 0b11111111000000000000000000010000
    static constexpr uint32_t op_bc   = 0x54000000u; // "b.c"  addr_pcrel19
    static constexpr uint32_t mask1   = 0x7f000000u; // 0b01111111000000000000000000000000
    static constexpr uint32_t op_cbz  = 0x34000000u; // "cbz"  rt, addr_pcrel19
    static constexpr uint32_t op_cbnz = 0x35000000u; // "cbnz" rt, addr_pcrel19
    static constexpr uint32_t lmask2  = 0xfff8001fu; // 0b11111111111110000000000000011111
    static constexpr uint32_t mask2   = 0x7f000000u; // 0b01111111000000000000000000000000
    static constexpr uint32_t op_tbz  = 0x36000000u; // 0b00110110000000000000000000000000 "tbz"  rt, bit_num, addr_pcrel14
    static constexpr uint32_t op_tbnz = 0x37000000u; // 0b00110111000000000000000000000000 "tbnz" rt, bit_num, addr_pcrel14

    const uint32_t ins = *(*inpp);
    uint32_t     lmask = lmask01;
    if ((ins & mask0) != op_bc) {
        uint32_t opc   = ins & mask1;
        if (opc != op_cbz && opc != op_cbnz) {
            opc = ins & mask2;
            if (opc != op_tbz && opc != op_tbnz) {
                return false;
            }
            lmask = lmask2;
        }
    }

    const uint32_t msb    = __builtin_clz(~lmask);
    intptr_t current_idx  = ctxp->get_and_set_current_index(*inpp, *outpp);
    int64_t absolute_addr = reinterpret_cast<int64_t>(*inpp) + (static_cast<int32_t>((ins & ~lmask) << msb) >> (lsb - 2u + msb));
    // convert the byte difference to an instruction offset.
    int64_t new_pc_offset = static_cast<int64_t>(absolute_addr - reinterpret_cast<int64_t>(*outpp)) >> 2;
    bool special_fix_type = ctxp->is_in_fixing_range(absolute_addr);
    if (!special_fix_type && llabs(new_pc_offset) >= (~lmask >> (lsb + 1))) {
        if ((reinterpret_cast<uint64_t>(*outpp + 4) & 7u) != 0u) {
            (*outpp)[0] = A64_NOP;
            ctxp->reset_current_ins(current_idx, ++(*outpp));
        }
        (*outpp)[0] = (((8u >> 2u) << lsb) & ~lmask) | (ins & lmask); // b.c #0x8
        (*outpp)[1] = 0x14000005u; // b #0x14
        (*outpp)[2] = 0x58000051u; // ldr x17, #0x8
        (*outpp)[3] = 0xd61f0220u; // br x17
        memcpy(*outpp + 4, &absolute_addr, sizeof(absolute_addr));
        *outpp += 6;
    } else {
        if (special_fix_type) {
            intptr_t ref_idx = ctxp->get_ref_ins_index(absolute_addr);
            if (ref_idx <= current_idx) {
                new_pc_offset = static_cast<int64_t>(ctxp->dat[ref_idx].ins - reinterpret_cast<int64_t>(*outpp)) >> 2;
            } else {
                ctxp->insert_fix_map(ref_idx, *outpp, lsb, ~lmask);
                new_pc_offset = 0;
            }
        }

        (*outpp)[0] = (static_cast<uint32_t>(new_pc_offset << lsb) & ~lmask) | (ins & lmask);
        ++(*outpp);
    }

    ++(*inpp);
    return ctxp->process_fix_map(current_idx), true;
}


static bool FixLoadLit(instruction inpp, instruction outpp, context *ctxp)
{
    const uint32_t ins = *(*inpp);

    // prefetch instructions do not need relocation.
    // http://infocenter.arm.com/help/topic/com.arm.doc.100069_0608_00_en/pge1427897420050.html
    if ((ins & 0xff000000u) == 0xd8000000u) {
        ctxp->process_fix_map(ctxp->get_and_set_current_index(*inpp, *outpp));
        ++(*inpp);
        return true;
    }

    static constexpr uint32_t msb        = 8u;
    static constexpr uint32_t lsb        = 5u;
    static constexpr uint32_t mask_30    = 0x40000000u; // 0b01000000000000000000000000000000
    static constexpr uint32_t mask_31    = 0x80000000u; // 0b10000000000000000000000000000000
    static constexpr uint32_t lmask      = 0xff00001fu; // 0b11111111000000000000000000011111
    static constexpr uint32_t mask_ldr   = 0xbf000000u; // 0b10111111000000000000000000000000
    static constexpr uint32_t op_ldr     = 0x18000000u; // 0b00011000000000000000000000000000 "ldr wt/xt, label" | addr_pcrel19
    static constexpr uint32_t mask_ldrv  = 0x3f000000u; // 0b00111111000000000000000000000000
    static constexpr uint32_t op_ldrv    = 0x1c000000u; // 0b00011100000000000000000000000000 "ldr st/dt/qt, label" | addr_pcrel19
    static constexpr uint32_t mask_ldrsw = 0xff000000u; // 0b11111111000000000000000000000000
    static constexpr uint32_t op_ldrsw   = 0x98000000u; // "ldrsw xt, label" | addr_pcrel19 | load register signed word
    // ldr s0, #0 | 0b00011100000000000000000000000000 | 32-bit
    // ldr d0, #0 | 0b01011100000000000000000000000000 | 64-bit
    // ldr q0, #0 | 0b10011100000000000000000000000000 | 128-bit
    // invalid    | 0b11011100000000000000000000000000 | may be 256-bit

    uint32_t  mask     = mask_ldr;
    uintptr_t faligned = (ins & mask_30) ? 7u : 3u;
    if ((ins & mask_ldr) != op_ldr) {
        mask = mask_ldrv;
        if (faligned != 7u)
            faligned = (ins & mask_31) ? 15u : 3u;
        if ((ins & mask_ldrv) != op_ldrv) {
            if ((ins & mask_ldrsw) != op_ldrsw) {
                return false;
            }
            mask     = mask_ldrsw;
            faligned = 7u;
        }
    }

    intptr_t current_idx  = ctxp->get_and_set_current_index(*inpp, *outpp);
    int64_t absolute_addr = reinterpret_cast<int64_t>(*inpp) + ((static_cast<int32_t>(ins << msb) >> (msb + lsb - 2u)) & ~3u);
    // convert the byte difference to an instruction offset.
    int64_t new_pc_offset = static_cast<int64_t>(absolute_addr - reinterpret_cast<int64_t>(*outpp)) >> 2;
    bool special_fix_type = ctxp->is_in_fixing_range(absolute_addr);
    // mixed data and code can break the special-case fix.
    if (special_fix_type || (llabs(new_pc_offset) + (faligned + 1u - 4u) / 4u) >= (~lmask >> (lsb + 1))) { // inaccurate, but it works
        while ((reinterpret_cast<uint64_t>(*outpp + 2) & faligned) != 0u) {
            *(*outpp)++ = A64_NOP;
        }
        ctxp->reset_current_ins(current_idx, *outpp);

        // the fetch can fail when the target is writable rather than constant.
        // the special-case path can also overwrite nearby data.
        uint32_t ns = static_cast<uint32_t>((faligned + 1) / sizeof(uint32_t));
        (*outpp)[0] = (((8u >> 2u) << lsb) & ~mask) | (ins & lmask); // ldr #0x8
        (*outpp)[1] = 0x14000001u + ns; // b #0xc
        memcpy(*outpp + 2, reinterpret_cast<void *>(absolute_addr), faligned + 1);
        *outpp += 2 + ns;
    } else {
        faligned >>= 2; // new_pc_offset is shifted and 4-byte aligned
        while ((new_pc_offset & faligned) != 0) {
            *(*outpp)++   = A64_NOP;
            new_pc_offset = static_cast<int64_t>(absolute_addr - reinterpret_cast<int64_t>(*outpp)) >> 2;
        }
        ctxp->reset_current_ins(current_idx, *outpp);

        (*outpp)[0] = (static_cast<uint32_t>(new_pc_offset << lsb) & ~mask) | (ins & lmask);
        ++(*outpp);
    }

    ++(*inpp);
    return ctxp->process_fix_map(current_idx), true;
}


static bool FixPCRelAddr(instruction inpp, instruction outpp, context *ctxp)
{
    // http://infocenter.arm.com/help/topic/com.arm.doc.100069_0608_00_en/pge1427897645644.html
    static constexpr uint32_t msb     = 8u;
    static constexpr uint32_t lsb     = 5u;
    static constexpr uint32_t mask    = 0x9f000000u; // 0b10011111000000000000000000000000
    static constexpr uint32_t rmask   = 0x0000001fu; // 0b00000000000000000000000000011111
    static constexpr uint32_t lmask   = 0xff00001fu; // 0b11111111000000000000000000011111
    static constexpr uint32_t fmask   = 0x00ffffffu; // 0b00000000111111111111111111111111
    static constexpr uint32_t max_val = 0x001fffffu; // 0b00000000000111111111111111111111
    static constexpr uint32_t op_adr  = 0x10000000u; // "adr"  rd, addr_pcrel21
    static constexpr uint32_t op_adrp = 0x90000000u; // "adrp" rd, addr_adrp

    const uint32_t ins = *(*inpp);
    intptr_t current_idx;
    switch (ins & mask) {
    case op_adr:
        {
            current_idx           = ctxp->get_and_set_current_index(*inpp, *outpp);
            int64_t lsb_bytes     = static_cast<uint32_t>(ins << 1u) >> 30u;
            int64_t absolute_addr = reinterpret_cast<int64_t>(*inpp) + (((static_cast<int32_t>(ins << msb) >> (msb + lsb - 2u)) & ~3u) | lsb_bytes);
            int64_t new_pc_offset = static_cast<int64_t>(absolute_addr - reinterpret_cast<int64_t>(*outpp));
            bool special_fix_type = ctxp->is_in_fixing_range(absolute_addr);
            if (!special_fix_type && llabs(new_pc_offset) >= (max_val >> 1)) {
                if ((reinterpret_cast<uint64_t>(*outpp + 2) & 7u) != 0u) {
                    (*outpp)[0] = A64_NOP;
                    ctxp->reset_current_ins(current_idx, ++(*outpp));
                }

                (*outpp)[0] = 0x58000000u | (((8u >> 2u) << lsb) & ~mask) | (ins & rmask); // ldr #0x8
                (*outpp)[1] = 0x14000003u; // b #0xc
                memcpy(*outpp + 2, &absolute_addr, sizeof(absolute_addr));
                *outpp += 4;
            } else {
                if (special_fix_type) {
                    intptr_t ref_idx = ctxp->get_ref_ins_index(static_cast<std::int64_t>(absolute_addr & ~3ull));
                    if (ref_idx <= current_idx) {
                        new_pc_offset = static_cast<int64_t>(ctxp->dat[ref_idx].ins - reinterpret_cast<int64_t>(*outpp));
                    } else {
                        ctxp->insert_fix_map(ref_idx, *outpp, lsb, fmask);
                        new_pc_offset = 0;
                    }
                }

                // preserve the unchanged least-significant byte with lmask.
                (*outpp)[0] = (static_cast<uint32_t>(new_pc_offset << (lsb - 2u)) & fmask) | (ins & lmask);
                ++(*outpp);
            }
        }
        break;
    case op_adrp:
        {
            current_idx = ctxp->get_and_set_current_index(*inpp, *outpp);
            const int32_t lsb_bytes = static_cast<int32_t>(static_cast<uint32_t>(ins << 1u) >> 30u);
            const int64_t absolute_addr = (reinterpret_cast<int64_t>(*inpp) & ~0xfffll)
                + ((((static_cast<int32_t>(ins << msb) >> (msb + lsb - 2u)) & ~3u) | lsb_bytes) << 12);
            if ((reinterpret_cast<uint64_t>(*outpp + 2) & 7u) != 0u) {
                (*outpp)[0] = A64_NOP;
                ctxp->reset_current_ins(current_idx, ++(*outpp));
            }
            (*outpp)[0] = 0x58000000u | (((8u >> 2u) << lsb) & ~mask) | (ins & rmask);
            (*outpp)[1] = 0x14000003u;
            memcpy(*outpp + 2, &absolute_addr, sizeof(absolute_addr));
            *outpp += 4;
        }
        break;
    default:
        return false;
    }

    ctxp->process_fix_map(current_idx);
    ++(*inpp);
    return true;
}


static void FixInsns(uint32_t *__restrict inp, int32_t count, uint32_t *__restrict outp)
{
    context ctx;
    ctx.basep = reinterpret_cast<int64_t>(inp);
    ctx.endp  = reinterpret_cast<int64_t>(inp + count);
    memset(ctx.dat, 0, sizeof(ctx.dat));
    static_assert(sizeof(ctx.dat) / sizeof(ctx.dat[0]) == A64_MAX_INSTRUCTIONS,
                  "A64_MAX_INSTRUCTIONS does not match the relocation context.");
#ifndef NDEBUG
    if (count > A64_MAX_INSTRUCTIONS) {
        A64_LOGE("too many instructions to relocate.");
    }
#endif // ndebug

    uint32_t *const outp_base = outp;

    while (--count >= 0) {
        if (FixBranchImm(&inp, &outp, &ctx)) continue;
        if (FixCondCompTestBranch(&inp, &outp, &ctx)) continue;
        if (FixLoadLit(&inp, &outp, &ctx)) continue;
        if (FixPCRelAddr(&inp, &outp, &ctx)) continue;

        // copy instructions that do not need pc-relative fixups.
        ctx.process_fix_map(ctx.get_and_set_current_index(inp, outp));
        *(outp++) = *(inp++);
    }

    static constexpr uint_fast64_t mask = 0x03ffffffu; // 0b00000011111111111111111111111111
    auto callback  = reinterpret_cast<int64_t>(inp);
    auto pc_offset = static_cast<int64_t>(callback - reinterpret_cast<int64_t>(outp)) >> 2;
    if (llabs(pc_offset) >= (mask >> 1)) {
        if ((reinterpret_cast<uint64_t>(outp + 2) & 7u) != 0u) {
            outp[0] = A64_NOP;
            ++outp;
        }
        outp[0] = 0x58000051u; // ldr x17, #0x8
        outp[1] = 0xd61f0220u; // br x17
        *reinterpret_cast<int64_t *>(outp + 2) = callback;
        outp += 4;
    } else {
        outp[0] = 0x14000000u | (pc_offset & mask); // "b" addr_pcrel26
        ++outp;
    }

    const uintptr_t total = (outp - outp_base) * sizeof(uint32_t);
    FLUSH_CACHE(outp_base, total); // make the new instructions visible to the cpu.
}


struct PageProtection {
    uintptr_t start;
    int prot;
};

struct BackupData {
    std::int32_t trampoline_id;
    std::int32_t count;
    std::uint32_t data[A64_MAX_INSTRUCTIONS];
    std::uint32_t patched_data[A64_MAX_INSTRUCTIONS];
    void* trampoline;
    std::size_t trampoline_size;
    int page_count;
    PageProtection pages[4];
};

static std::mutex g_trampolines_mutex;
static void* g_trampolines[A64_MAX_BACKUPS]{};
static std::size_t g_trampoline_sizes[A64_MAX_BACKUPS]{};

static std::mutex g_backups_mutex;
static std::unordered_map<void*, BackupData> g_backups;
static std::mutex g_hook_mutex;


static int ProtectionFromPermissions(const char* permissions)
{
    if (permissions == nullptr) return PROT_NONE;
    int prot = 0;
    if (permissions[0] == 'r') prot |= PROT_READ;
    if (permissions[1] == 'w') prot |= PROT_WRITE;
    if (permissions[2] == 'x') prot |= PROT_EXEC;
    return prot;
}

static bool CapturePageProtections(void* symbol, std::size_t size,
    PageProtection* pages, int& page_count)
{
    if (symbol == nullptr || size == 0 || pages == nullptr) return false;
    const uintptr_t first = reinterpret_cast<uintptr_t>(TO_PTR_ALIGN(symbol));
    const uintptr_t last = reinterpret_cast<uintptr_t>(TO_PTR_ALIGN(
        reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(symbol) + size - 1u)));
    page_count = 0;
    for (uintptr_t page = first; page <= last; page += PAGE_SIZE_DYN) {
        if (page_count >= 4) return false;
        bool found = false;
        FILE* maps = std::fopen("/proc/self/maps", "r");
        if (maps == nullptr) return false;
        char line[1024];
        while (std::fgets(line, sizeof(line), maps) != nullptr) {
            unsigned long start = 0;
            unsigned long end = 0;
            char permissions[5] = {};
            if (std::sscanf(line, "%lx-%lx %4s", &start, &end, permissions) != 3) continue;
            if (page >= static_cast<uintptr_t>(start) && page < static_cast<uintptr_t>(end)) {
                pages[page_count++] = { page, ProtectionFromPermissions(permissions) };
                found = true;
                break;
            }
        }
        std::fclose(maps);
        if (!found) return false;
    }
    return page_count > 0;
}

static bool MakeTargetWritable(const PageProtection* pages, int page_count)
{
    for (int i = 0; i < page_count; ++i) {
        if (::mprotect(reinterpret_cast<void*>(pages[i].start), PAGE_SIZE_DYN,
                PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            for (int j = 0; j < i; ++j) {
                (void)::mprotect(reinterpret_cast<void*>(pages[j].start), PAGE_SIZE_DYN, pages[j].prot);
            }
            return false;
        }
    }
    return true;
}

static bool RestorePageProtections(const PageProtection* pages, int page_count)
{
    bool ok = true;
    for (int i = 0; i < page_count; ++i) {
        if (::mprotect(reinterpret_cast<void*>(pages[i].start), PAGE_SIZE_DYN, pages[i].prot) != 0) {
            ok = false;
        }
    }
    return ok;
}

static bool PatchWords(uint32_t* target, const uint32_t* expected,
    const uint32_t* replacement, std::size_t count)
{
    for (std::size_t i = 0; i < count; ++i) {
        if (!ATOMIC_CMPSWAP(target + i, expected[i], replacement[i])) {
            for (std::size_t j = 0; j < i; ++j) {
                (void)ATOMIC_CMPSWAP(target + j, replacement[j], expected[j]);
            }
            return false;
        }
    }
    return true;
}

static uint32_t* AllocateTrampoline(int32_t& trampoline_id, std::size_t& trampoline_size)
{
    std::lock_guard<std::mutex> lock{ g_trampolines_mutex };
    const std::size_t size = static_cast<std::size_t>(A64_MAX_INSTRUCTIONS) * 10u * sizeof(uint32_t);
    for (int32_t i = 0; i < A64_MAX_BACKUPS; ++i) {
        if (g_trampolines[i] != nullptr) continue;
        void* memory = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
            MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
        if (memory == MAP_FAILED) break;
        g_trampolines[i] = memory;
        g_trampoline_sizes[i] = size;
        trampoline_id = i;
        trampoline_size = size;
        return static_cast<uint32_t*>(memory);
    }
    trampoline_id = -1;
    trampoline_size = 0;
    return nullptr;
}

static void DeallocateTrampoline(int32_t trampoline_id)
{
    if (trampoline_id < 0 || trampoline_id >= A64_MAX_BACKUPS) return;
    std::lock_guard<std::mutex> lock{ g_trampolines_mutex };
    if (g_trampolines[trampoline_id] == nullptr) return;
    (void)::munmap(g_trampolines[trampoline_id], g_trampoline_sizes[trampoline_id]);
    g_trampolines[trampoline_id] = nullptr;
    g_trampoline_sizes[trampoline_id] = 0;
}


static A64HookError A64HookFunctionV(void* const symbol, void* const replace,
    void* const rwx, const uintptr_t rwx_size, const int32_t trampoline_id)
{
    static constexpr uint_fast64_t mask = 0x03ffffffu;
    std::lock_guard<std::mutex> hook_lock{ g_hook_mutex };

    if (symbol == nullptr || replace == nullptr) return A64_HOOK_MPROTECT_FAILED;
    {
        std::lock_guard<std::mutex> lock{ g_backups_mutex };
        if (g_backups.find(symbol) != g_backups.end()) {
            A64_LOGE("a hook is already installed at %p.", symbol);
            return A64_HOOK_ALREADY_HOOKED;
        }
    }

    auto* original = static_cast<uint32_t*>(symbol);
    auto* trampoline = static_cast<uint32_t*>(rwx);
    const auto pc_offset = static_cast<int64_t>(TO_INTPTR(replace) - TO_INTPTR(symbol)) >> 2;
    const bool far_branch = llabs(pc_offset) >= (mask >> 1);
    const int32_t count = far_branch
        ? ((reinterpret_cast<uint64_t>(original + 2) & 7u) != 0u ? 5 : 4)
        : 1;
    const std::size_t patch_size = static_cast<std::size_t>(count) * sizeof(uint32_t);

    if (trampoline != nullptr) {
        if (rwx_size < static_cast<uintptr_t>(count) * 10u * sizeof(uint32_t)) {
            A64_LOGE("the executable area is too small for %zu bytes of backup instructions.",
                static_cast<std::size_t>(count) * 10u * sizeof(uint32_t));
            return A64_HOOK_RWX_TOO_SMALL;
        }
        FixInsns(original, count, trampoline);
        if (MAKE_RX(trampoline, rwx_size) != 0) {
            A64_LOGE("could not protect trampoline at %p (errno %d).", trampoline, errno);
            return A64_HOOK_MPROTECT_FAILED;
        }
    }

    BackupData backup{};
    backup.trampoline_id = trampoline_id;
    backup.trampoline = rwx;
    backup.trampoline_size = trampoline != nullptr ? static_cast<std::size_t>(rwx_size) : 0;
    backup.count = count;
    if (!CapturePageProtections(symbol, patch_size, backup.pages, backup.page_count)) {
        A64_LOGE("could not read page protections for %p.", symbol);
        return A64_HOOK_MPROTECT_FAILED;
    }
    if (!MakeTargetWritable(backup.pages, backup.page_count)) {
        A64_LOGE("could not change memory protection (errno %d, address %p, size %zu).",
            errno, symbol, patch_size);
        return A64_HOOK_MPROTECT_FAILED;
    }

    std::memcpy(backup.data, original, patch_size);
    uint32_t replacement[A64_MAX_INSTRUCTIONS]{};
    if (far_branch) {
        if (count == 5) replacement[0] = A64_NOP;
        replacement[count - 4] = 0x58000051u; // ldr x17, #8
        replacement[count - 3] = 0xd61f0220u; // br x17
        const int64_t address = TO_INTPTR(replace);
        std::memcpy(replacement + count - 2, &address, sizeof(address));
    } else {
        replacement[0] = 0x14000000u | (pc_offset & mask);
    }

    std::memcpy(backup.patched_data, replacement, patch_size);
    if (!PatchWords(original, backup.data, replacement, static_cast<std::size_t>(count))) {
        (void)RestorePageProtections(backup.pages, backup.page_count);
        A64_LOGE("could not patch %p because the target changed concurrently.", symbol);
        return A64_HOOK_PATCH_FAILED;
    }
    FLUSH_CACHE(symbol, patch_size);

    if (!RestorePageProtections(backup.pages, backup.page_count)) {
        A64_LOGE("could not restore page protections for %p (errno %d); keeping the active hook.",
            symbol, errno);
    }
    {
        std::lock_guard<std::mutex> lock{ g_backups_mutex };
        g_backups.emplace(symbol, backup);
    }

    A64_LOGI("installed inline hook %p -> %p; overwrote %zu bytes.", symbol, replace, patch_size);
    return A64_HOOK_SUCCESS;
}


A64HookError A64HookFunction(void* const symbol, void* const replace, void** result)
{
    if (result != nullptr) *result = nullptr;
    void* trampoline = nullptr;
    int32_t trampoline_id = -1;
    std::size_t trampoline_size = 0;
    if (result != nullptr) {
        trampoline = AllocateTrampoline(trampoline_id, trampoline_size);
        if (trampoline == nullptr) return A64_HOOK_TRAMPOLINE_ALLOCATION_FAILED;
        *result = trampoline;
    }

    A64HookError hook_result = A64HookFunctionV(symbol, replace, trampoline,
        static_cast<uintptr_t>(trampoline_size), trampoline_id);
    if (hook_result != A64_HOOK_SUCCESS && trampoline_id != -1) {
        DeallocateTrampoline(trampoline_id);
    }
    if (hook_result != A64_HOOK_SUCCESS && result != nullptr) {
        *result = nullptr;
    }
    return hook_result;
}

A64HookError A64UnHookFunction(void* const symbol)
{
    std::lock_guard<std::mutex> hook_lock{ g_hook_mutex };
    BackupData backup{};
    {
        std::lock_guard<std::mutex> lock{ g_backups_mutex };
        const auto it = g_backups.find(symbol);
        if (it == g_backups.end()) return A64_HOOK_NOT_HOOKED;
        backup = it->second;
    }

    const std::size_t patch_size = static_cast<std::size_t>(backup.count) * sizeof(uint32_t);
    if (!MakeTargetWritable(backup.pages, backup.page_count)) {
        A64_LOGE("could not change memory protection (errno %d, address %p, size %zu).",
            errno, symbol, patch_size);
        return A64_HOOK_MPROTECT_FAILED;
    }
    if (!PatchWords(static_cast<uint32_t*>(symbol), backup.patched_data, backup.data,
            static_cast<std::size_t>(backup.count))) {
        (void)RestorePageProtections(backup.pages, backup.page_count);
        A64_LOGE("could not restore %p because the target changed concurrently.", symbol);
        return A64_HOOK_PATCH_FAILED;
    }
    FLUSH_CACHE(symbol, patch_size);
    if (!RestorePageProtections(backup.pages, backup.page_count)) {
        A64_LOGE("could not restore page protections for %p (errno %d).", symbol, errno);
        return A64_HOOK_MPROTECT_FAILED;
    }

    {
        std::lock_guard<std::mutex> lock{ g_backups_mutex };
        g_backups.erase(symbol);
    }
    if (backup.trampoline_id != -1) DeallocateTrampoline(backup.trampoline_id);
    A64_LOGI("removed inline hook at %p; restored %zu bytes.", symbol, patch_size);
    return A64_HOOK_SUCCESS;
}

#endif // defined(__aarch64__)
