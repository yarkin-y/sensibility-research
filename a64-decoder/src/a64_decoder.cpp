#include "sensibility/a64.hpp"
#include "sensibility/a64_semantics.hpp"

#include <cstdio>
#include <sstream>

namespace sensibility::recomp {

namespace {

constexpr uint32_t bits(uint32_t v, int hi, int lo) {
    return (v >> lo) & ((1u << (hi - lo + 1)) - 1u);
}

constexpr uint32_t bit(uint32_t v, int pos) {
    return (v >> pos) & 1u;
}

std::string reg_gp(uint8_t r, bool sf64, bool sp_is_31) {
    if (r == 31u) {
        if (sp_is_31) return sf64 ? "sp" : "wsp";
        return sf64 ? "xzr" : "wzr";
    }
    return (sf64 ? "x" : "w") + std::to_string(r);
}

std::string reg_fp(uint8_t r, uint8_t size) {
    const char p = (size == 0u) ? 'b' : (size == 1u) ? 'h' : (size == 2u) ? 's' : (size == 3u) ? 'd' : 'q';
    return std::string(1, p) + std::to_string(r);
}

std::string reg_vec_arr(uint8_t r, uint8_t esize, uint8_t q) {
    const char* suf = "";
    if (esize == 1u) suf = q ? ".16b" : ".8b";
    else if (esize == 2u) suf = q ? ".8h" : ".4h";
    else if (esize == 4u) suf = q ? ".4s" : ".2s";
    else suf = q ? ".2d" : ".1d";
    return "v" + std::to_string(r) + suf;
}

const char* cond_name(uint8_t c) {
    static constexpr const char* kConds[16] = {
        "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"
    };
    return kConds[c & 15u];
}

const char* shift_name(uint8_t st) {
    static constexpr const char* kSh[4] = {"lsl", "lsr", "asr", "ror"};
    return kSh[st & 3u];
}

const char* extend_name(uint8_t ex) {
    static constexpr const char* kEx[8] = {
        "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"
    };
    return kEx[ex & 7u];
}

std::string hex_imm(uint64_t v) {
    char buf[32];
    std::snprintf(buf, sizeof(buf), "#0x%llx", static_cast<unsigned long long>(v));
    return std::string(buf);
}

std::string signed_imm(int64_t v) {
    if (v >= 0) return "#" + std::to_string(v);
    return "#-" + std::to_string(-v);
}

A64Insn decode_dp_imm(uint32_t raw, A64Insn insn) {
    const uint32_t op0 = bits(raw, 25, 23);
    const bool sf = bit(raw, 31) != 0;
    insn.sf = sf;

    if (op0 <= 1u) { // ADR / ADRP
        const uint64_t imm21 = (static_cast<uint64_t>(bits(raw, 23, 5)) << 2) | bits(raw, 30, 29);
        const int64_t simm = sign_extend(imm21, 21u);
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.sf = true;
        if (bit(raw, 31) == 0u) {
            insn.op = A64Op::Adr;
            insn.imm = static_cast<int64_t>(insn.va) + simm;
        } else {
            insn.op = A64Op::Adrp;
            insn.imm = static_cast<int64_t>((insn.va & ~0xFFFULL) + (static_cast<uint64_t>(simm) << 12));
        }
        return insn;
    }

    if (op0 == 2u || op0 == 3u) { // Add / Sub imm
        const bool sub = bit(raw, 30) != 0;
        const bool s = bit(raw, 29) != 0;
        const uint8_t sh = static_cast<uint8_t>(bit(raw, 22));
        const uint64_t imm12 = static_cast<uint64_t>(bits(raw, 21, 10)) << (sh ? 12u : 0u);
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        insn.uimm = imm12;
        insn.imm = static_cast<int64_t>(imm12);
        insn.shift_amt = sh ? 12u : 0u;
        insn.setflags = s;
        if (!sub && !s) insn.op = A64Op::AddImm;
        else if (!sub && s) insn.op = A64Op::AddsImm;
        else if (sub && !s) insn.op = A64Op::SubImm;
        else insn.op = A64Op::SubsImm;
        return insn;
    }

    if (op0 == 4u) { // Logical imm
        const uint32_t opc = bits(raw, 30, 29);
        const uint8_t N = static_cast<uint8_t>(bit(raw, 22));
        const uint8_t immr = static_cast<uint8_t>(bits(raw, 21, 16));
        const uint8_t imms = static_cast<uint8_t>(bits(raw, 15, 10));
        const auto bm = decode_bit_masks(N, imms, immr, true, sf ? 64u : 32u);
        if (!bm.valid) return insn;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        insn.uimm = bm.wmask;
        insn.setflags = (opc == 3u);
        if (opc == 0u) insn.op = A64Op::AndImm;
        else if (opc == 1u) insn.op = A64Op::OrrImm;
        else if (opc == 2u) insn.op = A64Op::EorImm;
        else insn.op = A64Op::AndsImm;
        return insn;
    }

    if (op0 == 5u) { // Move wide
        const uint32_t opc = bits(raw, 30, 29);
        const uint8_t hw = static_cast<uint8_t>(bits(raw, 22, 21));
        if (!sf && hw >= 2u) return insn;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.uimm = bits(raw, 20, 5);
        insn.shift_amt = hw;
        if (opc == 0u) insn.op = A64Op::Movn;
        else if (opc == 2u) insn.op = A64Op::Movz;
        else if (opc == 3u) insn.op = A64Op::Movk;
        return insn;
    }

    if (op0 == 6u) { // Bitfield
        const uint32_t opc = bits(raw, 30, 29);
        const uint8_t N = static_cast<uint8_t>(bit(raw, 22));
        const uint8_t immr = static_cast<uint8_t>(bits(raw, 21, 16));
        const uint8_t imms = static_cast<uint8_t>(bits(raw, 15, 10));
        if (opc > 2u || (sf ? (N != 1u) : (N != 0u))) return insn;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        insn.subop = N;
        insn.shift_amt = immr;
        insn.index = imms;
        if (opc == 0u) insn.op = A64Op::Sbfm;
        else if (opc == 1u) insn.op = A64Op::Bfm;
        else insn.op = A64Op::Ubfm;
        return insn;
    }

    if (op0 == 7u && bits(raw, 30, 29) == 0u && bit(raw, 21) == 0u) { // EXTR
        const uint8_t N = static_cast<uint8_t>(bit(raw, 22));
        const uint8_t imms = static_cast<uint8_t>(bits(raw, 15, 10));
        if ((sf ? (N != 1u) : (N != 0u || (imms & 0x20u) != 0u))) return insn;
        insn.op = A64Op::Extr;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        insn.rm = static_cast<uint8_t>(bits(raw, 20, 16));
        insn.shift_amt = imms;
        return insn;
    }

    return insn;
}

A64Insn decode_branch_sys(uint32_t raw, A64Insn insn) {
    // Conditional branch immediate: 0101 0100 imm19 0 cond
    if ((raw & 0xFF000010u) == 0x54000000u) {
        insn.op = A64Op::BCond;
        insn.cond = static_cast<uint8_t>(bits(raw, 3, 0));
        insn.imm = static_cast<int64_t>(insn.va) + (sign_extend(bits(raw, 23, 5), 19u) << 2);
        return insn;
    }
    // B / BL
    if ((raw & 0x7C000000u) == 0x14000000u) {
        insn.op = bit(raw, 31) ? A64Op::Bl : A64Op::B;
        insn.imm = static_cast<int64_t>(insn.va) + (sign_extend(bits(raw, 25, 0), 26u) << 2);
        return insn;
    }
    // CBZ / CBNZ
    if ((raw & 0x7E000000u) == 0x34000000u) {
        insn.op = bit(raw, 24) ? A64Op::Cbnz : A64Op::Cbz;
        insn.sf = bit(raw, 31) != 0;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.imm = static_cast<int64_t>(insn.va) + (sign_extend(bits(raw, 23, 5), 19u) << 2);
        return insn;
    }
    // TBZ / TBNZ
    if ((raw & 0x7E000000u) == 0x36000000u) {
        insn.op = bit(raw, 24) ? A64Op::Tbnz : A64Op::Tbz;
        insn.sf = bit(raw, 31) != 0;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.index = static_cast<uint8_t>((bit(raw, 31) << 5) | bits(raw, 23, 19));
        insn.imm = static_cast<int64_t>(insn.va) + (sign_extend(bits(raw, 18, 5), 14u) << 2);
        return insn;
    }
    // Unconditional branch register (BR, BLR, RET, PAC forms)
    if ((raw & 0xFE000000u) == 0xD6000000u) {
        const uint32_t opc = bits(raw, 24, 21);
        const uint32_t op2 = bits(raw, 20, 16);
        const uint32_t op3 = bits(raw, 15, 10);
        const uint32_t rn = bits(raw, 9, 5);
        const uint32_t op4 = bits(raw, 4, 0);
        if (opc == 0u && op2 == 31u && op3 == 0u && op4 == 0u) {
            insn.op = A64Op::Br; insn.rn = static_cast<uint8_t>(rn); return insn;
        }
        if (opc == 1u && op2 == 31u && op3 == 0u && op4 == 0u) {
            insn.op = A64Op::Blr; insn.rn = static_cast<uint8_t>(rn); return insn;
        }
        if (opc == 2u && op2 == 31u && op3 == 0u && op4 == 0u) {
            insn.op = A64Op::Ret; insn.rn = static_cast<uint8_t>(rn); return insn;
        }
        // PAC pointer-auth indirect branches: BRAA/BRAB/BRAAZ/BRABZ/BLRAA/BLRAB/BLRAAZ/BLRABZ/RETAA/RETAB
        if ((opc == 8u || opc == 9u) && op2 == 31u && (op3 == 2u || op3 == 3u)) {
            const uint32_t z = bit(raw, 24);
            if (z == 0u) { // BR*Z / BLR*Z / RETAA / RETAB
                if ((op3 == 2u || op3 == 3u) && rn == 31u && op4 == 31u && opc == 8u) {
                    insn.op = A64Op::Ret; insn.rn = 30u; return insn;
                }
            }
            if (opc == 8u && op4 == 0u && op3 == 2u) { insn.op = A64Op::Br; insn.rn = static_cast<uint8_t>(rn); return insn; }
            if (opc == 8u && op3 == 3u) { insn.op = A64Op::Br; insn.rn = static_cast<uint8_t>(rn); return insn; }
            if (opc == 9u && (op3 == 2u || op3 == 3u)) { insn.op = A64Op::Blr; insn.rn = static_cast<uint8_t>(rn); return insn; }
        }
        if (raw == 0xD65F0BFFu || raw == 0xD65F0FFFULL) {
            insn.op = A64Op::Ret; insn.rn = 30u; return insn;
        }
    }
    // System / Hint / Barrier / MRS / MSR
    if ((raw & 0xFFC00000u) == 0xD5000000u) {
        if (raw == 0xD503201Fu) { insn.op = A64Op::Nop; return insn; }
        // HINT space (includes PACIASP, AUTIASP, PACIBSP, AUTIBSP, BTI, YIELD, WFE, WFI, SEV)
        if ((raw & 0xFFFFF01Fu) == 0xD503201Fu) {
            insn.op = A64Op::Hint;
            insn.uimm = bits(raw, 11, 5);
            return insn;
        }
        if ((raw & 0xFFFFFC1Fu) == 0xD50320DFu || raw == 0xD50320FFu || raw == 0xD50324FFu) {
            insn.op = A64Op::Hint; return insn;
        }
        // Barrier DMB/DSB/ISB/CLREX
        if ((raw & 0xFFFFF01Fu) == 0xD503301Fu && (bits(raw, 7, 5) == 2u || bits(raw, 7, 5) == 4u ||
            bits(raw, 7, 5) == 5u || bits(raw, 7, 5) == 6u)) {
            insn.op = A64Op::Barrier;
            insn.uimm = bits(raw, 11, 5);
            return insn;
        }
        // MSR (imm) / MRS / MSR (reg)
        if (bit(raw, 20) == 1u) {
            const bool is_mrs = bit(raw, 21) != 0;
            insn.op = is_mrs ? A64Op::Mrs : A64Op::Msr;
            insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
            const uint32_t sysid = bits(raw, 19, 5);
            // FPCR: op0=3,op1=3,CRn=4,CRm=4,op2=0 -> bits[19:5] = (1<<14)|(3<<11)|(4<<7)|(4<<3)|0 = 0x5A20
            // FPSR: (1<<14)|(3<<11)|(4<<7)|(4<<3)|1 = 0x5A21
            // TPIDRRO_EL0: op0=3,op1=3,CRn=13,CRm=0,op2=3 -> 0x5E83
            if (sysid == 0x5A20u) insn.subop = 1u;
            else if (sysid == 0x5A21u) insn.subop = 2u;
            else if (sysid == 0x5E83u) insn.subop = 3u;
            else insn.subop = 0u;
            insn.uimm = sysid;
            return insn;
        }
    }
    // BRK #imm16
    if ((raw & 0xFFE0001Fu) == 0xD4200000u) {
        insn.op = A64Op::Brk;
        insn.uimm = bits(raw, 20, 5);
        return insn;
    }
    return insn;
}

A64Insn decode_load_store(uint32_t raw, A64Insn insn) {
    const uint32_t op0 = bits(raw, 31, 28);
    const uint32_t op1 = bit(raw, 26); // V bit for many forms
    const uint32_t op2 = bits(raw, 24, 23);

    // AdvSIMD Load/Store multiple/single structures: bits(29,25)==0b00110, bit(31)==0 (0x0C / 0x0D)
    if ((raw & 0xBE000000u) == 0x0C000000u) {
        const uint8_t q = static_cast<uint8_t>(bit(raw, 30));
        const bool is_load = bit(raw, 22) != 0;
        const bool post = bit(raw, 23) != 0;
        const uint8_t rm = static_cast<uint8_t>(bits(raw, 20, 16));
        const uint8_t rn = static_cast<uint8_t>(bits(raw, 9, 5));
        const uint8_t rt = static_cast<uint8_t>(bits(raw, 4, 0));

        if (bit(raw, 24) == 0u) { // multiple structures
            if (!post && rm != 0u) return insn;
            const uint32_t opcode = bits(raw, 15, 12);
            const uint8_t sz = static_cast<uint8_t>(bits(raw, 11, 10));
            uint8_t rcount = 0;
            uint8_t nstruct = 0;
            if (opcode == 7u) { rcount = 1u; nstruct = 1u; }
            else if (opcode == 10u) { rcount = 2u; nstruct = 1u; }
            else if (opcode == 6u) { rcount = 3u; nstruct = 1u; }
            else if (opcode == 2u) { rcount = 4u; nstruct = 1u; }
            else if (opcode == 8u && !(sz == 3u && q == 0u)) { rcount = 2u; nstruct = 2u; }
            else if (opcode == 4u && !(sz == 3u && q == 0u)) { rcount = 3u; nstruct = 3u; }
            else if (opcode == 0u && !(sz == 3u && q == 0u)) { rcount = 4u; nstruct = 4u; }
            if (nstruct > 0u) {
                insn.op = (nstruct == 1u)
                    ? (is_load ? A64Op::Ld1Mult : A64Op::St1Mult)
                    : (is_load ? A64Op::LdNMult : A64Op::StNMult);
                insn.rd = rt; insn.rn = rn; insn.rm = post ? rm : 31u;
                insn.rcount = rcount;
                insn.subop = nstruct;
                insn.q = q;
                insn.size = sz;
                insn.esize = static_cast<uint8_t>(1u << sz);
                insn.post_index = post;
                insn.writeback = post;
                insn.uimm = static_cast<uint64_t>(rcount) * (q ? 16u : 8u);
                return insn;
            }
        } else { // single structure or LD1R..LD4R
            if (!post && rm != 0u) return insn;
            const uint32_t R = bit(raw, 21);
            const uint32_t opcode = bits(raw, 15, 13);
            const uint32_t S = bit(raw, 12);
            const uint32_t sz = bits(raw, 11, 10);
            if (is_load && opcode == 6u) { // LD1R..LD4R
                const uint8_t nregs = static_cast<uint8_t>(((S << 1) | R) + 1u);
                insn.op = (nregs == 1u) ? A64Op::Ld1R : A64Op::LdNR;
                insn.rd = rt; insn.rn = rn; insn.rm = post ? rm : 31u;
                insn.rcount = nregs;
                insn.subop = nregs;
                insn.q = q; insn.size = static_cast<uint8_t>(sz);
                insn.esize = static_cast<uint8_t>(1u << sz);
                insn.uimm = static_cast<uint64_t>(nregs) * insn.esize;
                insn.post_index = post; insn.writeback = post;
                return insn;
            }
            if (opcode <= 5u) { // LD1..LD4 / ST1..ST4 single structure
                const uint8_t nregs = static_cast<uint8_t>((((opcode & 1u) << 1) | R) + 1u);
                const uint32_t base_opc = opcode & ~1u;
                uint8_t esz = 1u, idx = 0;
                if (base_opc == 0u) { esz = 1u; idx = static_cast<uint8_t>((q << 3) | (S << 2) | sz); }
                else if (base_opc == 2u && (sz & 1u) == 0u) { esz = 2u; idx = static_cast<uint8_t>((q << 2) | (S << 1) | (sz >> 1)); }
                else if (base_opc == 4u && sz == 0u) { esz = 4u; idx = static_cast<uint8_t>((q << 1) | S); }
                else if (base_opc == 4u && sz == 1u && S == 0u) { esz = 8u; idx = q; }
                else return insn;
                insn.op = (nregs == 1u)
                    ? (is_load ? A64Op::Ld1Single : A64Op::St1Single)
                    : (is_load ? A64Op::LdNSingle : A64Op::StNSingle);
                insn.rd = rt; insn.rn = rn; insn.rm = post ? rm : 31u;
                insn.rcount = nregs; insn.subop = nregs;
                insn.esize = esz; insn.index = idx;
                insn.uimm = static_cast<uint64_t>(nregs) * esz;
                insn.post_index = post; insn.writeback = post;
                return insn;
            }
        }
        return insn;
    }

    // Exclusive / Ordered / Atomic (bit(29)==0, bit(27)==0, bit(26)==0, bit(25)==0)
    if ((raw & 0x3F000000u) == 0x08000000u) {
        const uint8_t sz = static_cast<uint8_t>(bits(raw, 31, 30));
        const uint8_t esz = static_cast<uint8_t>(1u << sz);
        const uint32_t o2 = bit(raw, 23);
        const uint32_t L = bit(raw, 22);
        const uint32_t o1 = bit(raw, 21);
        const uint32_t o0 = bit(raw, 15);
        (void)o0;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        insn.rm = static_cast<uint8_t>(bits(raw, 20, 16));
        insn.esize = esz;
        insn.sf = (sz == 3u);
        if (o1 == 0u && o2 == 1u && L == 1u) { insn.op = A64Op::Ldar; return insn; }
        if (o1 == 0u && o2 == 1u && L == 0u) { insn.op = A64Op::Stlr; return insn; }
        if (o1 == 0u && o2 == 0u && L == 1u) { insn.op = A64Op::Ldxr; return insn; }
        if (o1 == 0u && o2 == 0u && L == 0u) { insn.op = A64Op::Stxr; return insn; }
        if (o1 == 1u && o2 == 1u && bits(raw, 14, 10) == 0x1Fu) { // CAS / CASA / CASL / CASAL
            insn.op = A64Op::Cas; return insn;
        }
        return insn;
    }

    // ARMv8.3-RCPC LDAPRB / LDAPRH / LDAPR (single-threaded semantic match to LDAR)
    if ((raw & 0x3FFFFC00u) == 0x38BFC000u) {
        const uint8_t sz = static_cast<uint8_t>(bits(raw, 31, 30));
        insn.op = A64Op::Ldar;
        insn.esize = static_cast<uint8_t>(1u << sz);
        insn.sf = (sz == 3u);
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        return insn;
    }

    // Atomic LDADD / SWP in load/store reg space (bit29=1,bit27=1,bit24=0,bit21=1,bits11:10=0)
    if ((raw & 0x3B200C00u) == 0x38200000u) {
        const uint8_t sz = static_cast<uint8_t>(bits(raw, 31, 30));
        const uint32_t opc = bits(raw, 14, 12);
        const uint32_t o3 = bit(raw, 15);
        insn.esize = static_cast<uint8_t>(1u << sz);
        insn.sf = (sz == 3u);
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        insn.rm = static_cast<uint8_t>(bits(raw, 20, 16));
        if (o3 == 0u && opc == 0u) { insn.op = A64Op::Ldadd; return insn; }
        if (o3 == 1u && opc == 0u) { insn.op = A64Op::Swp; return insn; }
    }

    // Load register literal: bits(29,27) == 0b011, bits(25,24) == 0b00
    if (bits(raw, 29, 27) == 3u && bits(raw, 25, 24) == 0u) {
        const uint32_t opc = bits(raw, 31, 30);
        const int64_t off = sign_extend(bits(raw, 23, 5), 19u) << 2;
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.imm = static_cast<int64_t>(insn.va) + off;
        if (op1 == 0u) {
            if (opc == 0u) { insn.op = A64Op::LdrLit; insn.esize = 4u; insn.sf = false; }
            else if (opc == 1u) { insn.op = A64Op::LdrLit; insn.esize = 8u; insn.sf = true; }
            else if (opc == 2u) { insn.op = A64Op::LdrswLit; insn.esize = 4u; insn.sf = true; insn.is_signed = true; }
        } else {
            if (opc == 0u) { insn.op = A64Op::LdrFpLit; insn.esize = 4u; insn.size = 2u; }
            else if (opc == 1u) { insn.op = A64Op::LdrFpLit; insn.esize = 8u; insn.size = 3u; }
            else if (opc == 2u) { insn.op = A64Op::LdrFpLit; insn.esize = 16u; insn.size = 4u; }
        }
        return insn;
    }

    // Load/Store Pair: bits(29,27) == 0b101
    if (bits(raw, 29, 27) == 5u) {
        const uint32_t opc = bits(raw, 31, 30);
        const uint32_t mode = bits(raw, 25, 23); // 0=NP, 1=post, 2=signed, 3=pre
        const bool is_load = bit(raw, 22) != 0;
        if (mode > 3u) return insn;
        const bool np = (mode == 0u);
        const bool post = (mode == 1u);
        const bool wb = (mode == 1u || mode == 3u);
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
        insn.rt2 = static_cast<uint8_t>(bits(raw, 14, 10));
        insn.post_index = post;
        insn.writeback = wb;
        const int64_t imm7 = sign_extend(bits(raw, 21, 15), 7u);
        if (op1 == 0u) {
            if (opc == 3u) return insn;
            const uint8_t esz = (opc == 2u) ? 8u : 4u;
            insn.esize = esz;
            insn.sf = (opc != 0u);
            insn.is_signed = (opc == 1u);
            insn.imm = imm7 * static_cast<int64_t>(esz);
            if (np) insn.op = is_load ? A64Op::Ldnp : A64Op::Stnp;
            else if (opc == 1u && is_load) insn.op = A64Op::Ldpsw;
            else insn.op = is_load ? A64Op::Ldp : A64Op::Stp;
        } else {
            if (opc == 3u) return insn;
            const uint8_t esz = static_cast<uint8_t>(4u << opc);
            insn.esize = esz;
            insn.size = static_cast<uint8_t>(2u + opc);
            insn.imm = imm7 * static_cast<int64_t>(esz);
            if (np) insn.op = is_load ? A64Op::LdnpFp : A64Op::StnpFp;
            else insn.op = is_load ? A64Op::LdpFp : A64Op::StpFp;
        }
        return insn;
    }

    // Load/Store single register: bits(29,27) == 0b111
    if (bits(raw, 29, 27) == 7u) {
        const uint32_t sz = bits(raw, 31, 30);
        const uint32_t opc = bits(raw, 23, 22);
        insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
        insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));

        const uint8_t scale = (op1 == 1u && (opc & 2u) != 0u) ? 4u : static_cast<uint8_t>(sz);
        const uint8_t esz = static_cast<uint8_t>(1u << scale);
        insn.esize = esz;
        insn.size = scale;

        const bool unsigned_imm = bit(raw, 24) != 0;
        bool is_unscaled = false, is_reg = false;
        if (unsigned_imm) {
            insn.imm = static_cast<int64_t>(bits(raw, 21, 10)) << scale;
        } else if (bit(raw, 21) == 0u) {
            const uint32_t sub = bits(raw, 11, 10);
            if (sub == 2u) return insn; // LDTR/STTR not handled
            insn.imm = sign_extend(bits(raw, 20, 12), 9u);
            if (sub == 0u) is_unscaled = true;
            else if (sub == 1u) { insn.writeback = true; insn.post_index = true; }
            else { insn.writeback = true; insn.post_index = false; }
        } else {
            if (bits(raw, 11, 10) != 2u) return insn;
            is_reg = true;
            insn.rm = static_cast<uint8_t>(bits(raw, 20, 16));
            insn.extend_type = static_cast<uint8_t>(bits(raw, 15, 13));
            insn.shift_amt = bit(raw, 12) ? scale : 0u;
        }

        if (op1 == 0u) {
            if (sz == 3u && opc == 2u) { insn.op = A64Op::Prfm; return insn; }
            const bool is_load = (opc != 0u);
            const bool is_signed = (opc >= 2u);
            insn.is_signed = is_signed;
            insn.sf = (sz == 3u) || (is_signed && (opc & 1u) == 0u);
            if (sz == 0u) {
                if (!is_load) insn.op = is_reg ? A64Op::StrbReg : (is_unscaled ? A64Op::Sturb : A64Op::StrbImm);
                else if (is_signed) insn.op = is_reg ? A64Op::LdrsbReg : (is_unscaled ? A64Op::Ldursb : A64Op::LdrsbImm);
                else insn.op = is_reg ? A64Op::LdrbReg : (is_unscaled ? A64Op::Ldurb : A64Op::LdrbImm);
            } else if (sz == 1u) {
                if (!is_load) insn.op = is_reg ? A64Op::StrhReg : (is_unscaled ? A64Op::Sturh : A64Op::StrhImm);
                else if (is_signed) insn.op = is_reg ? A64Op::LdrshReg : (is_unscaled ? A64Op::Ldursh : A64Op::LdrshImm);
                else insn.op = is_reg ? A64Op::LdrhReg : (is_unscaled ? A64Op::Ldurh : A64Op::LdrhImm);
            } else if (sz == 2u && opc == 2u) {
                insn.op = is_reg ? A64Op::LdrswReg : (is_unscaled ? A64Op::Ldursw : A64Op::LdrswImm);
                insn.sf = true;
            } else {
                if (!is_load) insn.op = is_reg ? A64Op::StrReg : (is_unscaled ? A64Op::Stur : A64Op::StrImm);
                else insn.op = is_reg ? A64Op::LdrReg : (is_unscaled ? A64Op::Ldur : A64Op::LdrImm);
            }
        } else {
            const bool is_load = (opc & 1u) != 0;
            if (is_load) insn.op = is_reg ? A64Op::LdrFpReg : (is_unscaled ? A64Op::LdurFp : A64Op::LdrFpImm);
            else insn.op = is_reg ? A64Op::StrFpReg : (is_unscaled ? A64Op::SturFp : A64Op::StrFpImm);
        }
        return insn;
    }

    (void)op0;
    (void)op2;
    return insn;
}

A64Insn decode_dp_reg(uint32_t raw, A64Insn insn) {
    const bool sf = bit(raw, 31) != 0;
    const uint32_t op0 = bit(raw, 30);
    const uint32_t op1 = bit(raw, 28);
    const uint32_t op2 = bits(raw, 24, 21);
    insn.sf = sf;
    insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
    insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
    insn.rm = static_cast<uint8_t>(bits(raw, 20, 16));

    if (op1 == 0u && op2 < 8u) { // Logical (shifted reg)
        const uint32_t opc = bits(raw, 30, 29);
        const uint32_t N = bit(raw, 21);
        const uint8_t sh = static_cast<uint8_t>(bits(raw, 15, 10));
        if (!sf && sh >= 32u) return insn;
        insn.shift_type = static_cast<uint8_t>(bits(raw, 23, 22));
        insn.shift_amt = sh;
        insn.setflags = (opc == 3u);
        if (opc == 0u) insn.op = N ? A64Op::BicReg : A64Op::AndReg;
        else if (opc == 1u) insn.op = N ? A64Op::OrnReg : A64Op::OrrReg;
        else if (opc == 2u) insn.op = N ? A64Op::EonReg : A64Op::EorReg;
        else insn.op = N ? A64Op::BicsReg : A64Op::AndsReg;
        return insn;
    }

    if (op1 == 0u && op2 >= 8u && bit(raw, 21) == 0u) { // Add/sub shifted reg
        const uint32_t stype = bits(raw, 23, 22);
        const uint8_t sh = static_cast<uint8_t>(bits(raw, 15, 10));
        if (stype == 3u || (!sf && sh >= 32u)) return insn;
        const bool sub = op0 != 0u;
        const bool s = bit(raw, 29) != 0;
        insn.shift_type = static_cast<uint8_t>(stype);
        insn.shift_amt = sh;
        insn.setflags = s;
        if (!sub && !s) insn.op = A64Op::AddReg;
        else if (!sub && s) insn.op = A64Op::AddsReg;
        else if (sub && !s) insn.op = A64Op::SubReg;
        else insn.op = A64Op::SubsReg;
        return insn;
    }

    if (op1 == 0u && op2 >= 8u && bit(raw, 21) == 1u) { // Add/sub extended reg
        if (bits(raw, 23, 22) != 0u) return insn;
        const uint8_t sh = static_cast<uint8_t>(bits(raw, 12, 10));
        if (sh > 4u) return insn;
        const bool sub = op0 != 0u;
        const bool s = bit(raw, 29) != 0;
        insn.extend_type = static_cast<uint8_t>(bits(raw, 15, 13));
        insn.shift_amt = sh;
        insn.setflags = s;
        if (!sub && !s) insn.op = A64Op::AddExt;
        else if (!sub && s) insn.op = A64Op::AddsExt;
        else if (sub && !s) insn.op = A64Op::SubExt;
        else insn.op = A64Op::SubsExt;
        return insn;
    }

    if (op1 == 1u && op2 == 0u && bits(raw, 15, 10) == 0u) { // ADC/SBC
        const bool sub = op0 != 0u;
        const bool s = bit(raw, 29) != 0;
        insn.setflags = s;
        if (!sub && !s) insn.op = A64Op::Adc;
        else if (!sub && s) insn.op = A64Op::Adcs;
        else if (sub && !s) insn.op = A64Op::Sbc;
        else insn.op = A64Op::Sbcs;
        return insn;
    }

    if (op1 == 1u && op2 == 2u && bit(raw, 10) == 0u && bit(raw, 4) == 0u && bit(raw, 29) == 1u) { // CCMN / CCMP
        insn.cond = static_cast<uint8_t>(bits(raw, 15, 12));
        insn.subop = static_cast<uint8_t>(bits(raw, 3, 0));
        const bool is_imm = bit(raw, 11) != 0;
        const bool is_cmp = op0 != 0u;
        if (is_imm) insn.op = is_cmp ? A64Op::CcmpImm : A64Op::CcmnImm;
        else insn.op = is_cmp ? A64Op::CcmpReg : A64Op::CcmnReg;
        return insn;
    }

    if (op1 == 1u && op2 == 4u && bit(raw, 11) == 0u && bit(raw, 29) == 0u) { // CSEL/CSINC/CSINV/CSNEG
        const uint32_t op_sub = (op0 << 1) | bit(raw, 10);
        insn.cond = static_cast<uint8_t>(bits(raw, 15, 12));
        if (op_sub == 0u) insn.op = A64Op::Csel;
        else if (op_sub == 1u) insn.op = A64Op::Csinc;
        else if (op_sub == 2u) insn.op = A64Op::Csinv;
        else insn.op = A64Op::Csneg;
        return insn;
    }

    if (op1 == 1u && op2 == 6u && bit(raw, 29) == 0u) {
        const uint32_t opcode = bits(raw, 15, 10);
        if (op0 == 1u && bits(raw, 20, 16) == 0u) { // 1-source
            if (opcode == 0u) insn.op = A64Op::Rbit;
            else if (opcode == 1u) insn.op = A64Op::Rev16;
            else if (opcode == 2u) insn.op = sf ? A64Op::Rev32 : A64Op::Rev64;
            else if (opcode == 3u && sf) insn.op = A64Op::Rev64;
            else if (opcode == 4u) insn.op = A64Op::Clz;
            else if (opcode == 5u) insn.op = A64Op::Cls;
            return insn;
        }
        if (op0 == 0u) { // 2-source
            if (opcode == 2u) insn.op = A64Op::Udiv;
            else if (opcode == 3u) insn.op = A64Op::Sdiv;
            else if (opcode == 8u) insn.op = A64Op::Lslv;
            else if (opcode == 9u) insn.op = A64Op::Lsrv;
            else if (opcode == 10u) insn.op = A64Op::Asrv;
            else if (opcode == 11u) insn.op = A64Op::Rorv;
            return insn;
        }
    }

    if (op1 == 1u && op2 >= 8u) { // 3-source MADD / MSUB / *L / *H
        const uint32_t op31 = bits(raw, 23, 21);
        const uint32_t o0 = bit(raw, 15);
        (void)o0;
        insn.ra = static_cast<uint8_t>(bits(raw, 14, 10));
        if (op31 == 0u) insn.op = o0 ? A64Op::Msub : A64Op::Madd;
        else if (sf && op31 == 1u) insn.op = o0 ? A64Op::Smsubl : A64Op::Smaddl;
        else if (sf && op31 == 2u && o0 == 0u) insn.op = A64Op::Smulh;
        else if (sf && op31 == 5u) insn.op = o0 ? A64Op::Umsubl : A64Op::Umaddl;
        else if (sf && op31 == 6u && o0 == 0u) insn.op = A64Op::Umulh;
        return insn;
    }

    return insn;
}

A64Insn decode_scalar_fp(uint32_t raw, A64Insn insn) {
    const bool sf = bit(raw, 31) != 0;
    const uint32_t ftype = bits(raw, 23, 22);
    const uint8_t sz = (ftype == 0u) ? 2u : (ftype == 1u) ? 3u : (ftype == 3u) ? 1u : 0u;
    insn.sf = sf;
    insn.size = sz;
    insn.esize = static_cast<uint8_t>(1u << sz);
    insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
    insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
    insn.rm = static_cast<uint8_t>(bits(raw, 20, 16));

    // FP 3-source: 0b0001_1111 (op1=0, op0=0, M=0, bit24=1)
    if (bit(raw, 24) == 1u && bit(raw, 29) == 0u && sz >= 2u) {
        const uint32_t o1 = bit(raw, 21);
        const uint32_t o0 = bit(raw, 15);
        (void)o0;
        insn.ra = static_cast<uint8_t>(bits(raw, 14, 10));
        if (o1 == 0u) insn.op = o0 ? A64Op::FmsubS : A64Op::FmaddS;
        else insn.op = o0 ? A64Op::FnmsubS : A64Op::FnmaddS;
        return insn;
    }

    // Conversion between FP and Int: fixed-point (bit21=0) or integer (bit21=1, bits15:10=0)
    if (bit(raw, 24) == 0u && bit(raw, 29) == 0u && bits(raw, 15, 10) == 0u && sz >= 1u) {
        const uint32_t rmode = bits(raw, 19, 18);
        const uint32_t opcode = bits(raw, 18, 16); // full 3 bits [18:16]
        const uint32_t rmode2 = bits(raw, 20, 19);
        if (bit(raw, 21) == 0u) { // fixed-point
            const uint8_t fbits = static_cast<uint8_t>(64u - bits(raw, 15, 10));
            insn.shift_amt = fbits;
            if (rmode2 == 0u && opcode == 2u) { insn.op = A64Op::ScvtfS; return insn; }
            if (rmode2 == 0u && opcode == 3u) { insn.op = A64Op::UcvtfS; return insn; }
            if (rmode2 == 3u && opcode == 0u) { insn.op = A64Op::FcvtzsS; return insn; }
            if (rmode2 == 3u && opcode == 1u) { insn.op = A64Op::FcvtzuS; return insn; }
        }
        (void)rmode;
        if (bit(raw, 21) == 1u) {
            if (rmode2 == 0u && opcode == 2u) { insn.op = A64Op::ScvtfS; return insn; }
            if (rmode2 == 0u && opcode == 3u) { insn.op = A64Op::UcvtfS; return insn; }
            if (rmode2 == 3u && opcode == 0u) { insn.op = A64Op::FcvtzsS; return insn; }
            if (rmode2 == 3u && opcode == 1u) { insn.op = A64Op::FcvtzuS; return insn; }
            if (opcode == 6u && rmode2 == 0u) { insn.op = A64Op::FmovFpToGpr; return insn; }
            if (opcode == 7u && rmode2 == 0u) { insn.op = A64Op::FmovGprToFp; return insn; }
            if (opcode == 6u && rmode2 == 1u && sf && ftype == 2u) { insn.op = A64Op::FmovVecTopToGpr; return insn; }
            if (opcode == 7u && rmode2 == 1u && sf && ftype == 2u) { insn.op = A64Op::FmovGprToVecTop; return insn; }
            if (opcode <= 1u || (rmode2 == 0u && opcode <= 1u)) {
                // FCVTNS/NU (rmode=0), FCVTPS/PU (rmode=1), FCVTMS/MU (rmode=2), FCVTAS/AU (rmode=0,op=4/5)
                insn.op = A64Op::FcvtFpToInt;
                insn.is_signed = (opcode & 1u) == 0u;
                insn.subop = (opcode >= 4u) ? 4u : static_cast<uint8_t>(rmode2);
                return insn;
            }
            if (opcode == 4u || opcode == 5u) {
                insn.op = A64Op::FcvtFpToInt;
                insn.is_signed = (opcode == 4u);
                insn.subop = 4u;
                return insn;
            }
        }
    }

    // Fixed-point conversion with nonzero scale (bit21 == 0, bits 15:10 != 0)
    if (bit(raw, 24) == 0u && bit(raw, 29) == 0u && bit(raw, 21) == 0u && sz >= 2u) {
        const uint32_t rmode2 = bits(raw, 20, 19);
        const uint32_t opcode = bits(raw, 18, 16);
        insn.shift_amt = static_cast<uint8_t>(64u - bits(raw, 15, 10));
        if (rmode2 == 0u && opcode == 2u) { insn.op = A64Op::ScvtfS; return insn; }
        if (rmode2 == 0u && opcode == 3u) { insn.op = A64Op::UcvtfS; return insn; }
        if (rmode2 == 3u && opcode == 0u) { insn.op = A64Op::FcvtzsS; return insn; }
        if (rmode2 == 3u && opcode == 1u) { insn.op = A64Op::FcvtzuS; return insn; }
    }

    if (bit(raw, 24) == 0u && bit(raw, 21) == 1u && sz >= 1u) {
        const uint32_t lo = bits(raw, 15, 10);
        if ((lo & 0x1Fu) == 0x10u && bits(raw, 20, 15) < 0x18u) { // 1-src
            const uint32_t opc = bits(raw, 20, 15);
            if (opc == 0u) insn.op = A64Op::FmovFpReg;
            else if (opc == 1u) insn.op = A64Op::FabsS;
            else if (opc == 2u) insn.op = A64Op::FnegS;
            else if (opc == 3u) insn.op = A64Op::FsqrtS;
            else if (opc == 4u || opc == 5u || opc == 7u) {
                insn.op = A64Op::FcvtFp;
                insn.esize = (opc == 4u) ? 2u : (opc == 5u) ? 3u : 1u;
            } else if (opc >= 8u && opc <= 15u) {
                insn.op = A64Op::FrintS;
                if (opc == 8u) insn.subop = 0u;
                else if (opc == 9u) insn.subop = 1u;
                else if (opc == 10u) insn.subop = 2u;
                else if (opc == 11u) insn.subop = 3u;
                else if (opc == 12u) insn.subop = 4u;
                else insn.subop = 6u;
            }
            return insn;
        }
        if (bits(raw, 13, 10) == 0x8u && bits(raw, 4, 0) <= 0x18u && (bits(raw, 2, 0) == 0u)) { // FCMP
            insn.op = A64Op::FcmpS;
            insn.is_scalar = (bit(raw, 3) != 0);
            insn.is_signal_nan = (bit(raw, 4) != 0);
            return insn;
        }
        if (bits(raw, 12, 10) == 0x4u && bits(raw, 9, 5) == 0u) { // FMOV #imm8
            const uint8_t imm8 = static_cast<uint8_t>(bits(raw, 20, 13));
            insn.op = A64Op::FmovFpImm;
            insn.uimm = (sz == 2u) ? fp8_imm_to_f32_bits(imm8) : fp8_imm_to_f64_bits(imm8);
            return insn;
        }
        if (bits(raw, 11, 10) == 0x1u) { // FCCMP / FCCMPE
            insn.op = A64Op::FccmpS;
            insn.cond = static_cast<uint8_t>(bits(raw, 15, 12));
            insn.subop = static_cast<uint8_t>(bits(raw, 3, 0));
            insn.is_signal_nan = (bit(raw, 4) != 0);
            return insn;
        }
        if (bits(raw, 11, 10) == 0x2u) { // FP 2-source
            const uint32_t opc = bits(raw, 15, 12);
            if (opc == 0u) insn.op = A64Op::FmulS;
            else if (opc == 1u) insn.op = A64Op::FdivS;
            else if (opc == 2u) insn.op = A64Op::FaddS;
            else if (opc == 3u) insn.op = A64Op::FsubS;
            else if (opc == 4u) insn.op = A64Op::FmaxS;
            else if (opc == 5u) insn.op = A64Op::FminS;
            else if (opc == 6u) insn.op = A64Op::FmaxnmS;
            else if (opc == 7u) insn.op = A64Op::FminnmS;
            else if (opc == 8u) insn.op = A64Op::FnmulS;
            return insn;
        }
        if (bits(raw, 11, 10) == 0x3u) { // FCSEL
            insn.op = A64Op::FcselS;
            insn.cond = static_cast<uint8_t>(bits(raw, 15, 12));
            return insn;
        }
    }

    return insn;
}

A64Insn decode_advsimd(uint32_t raw, A64Insn insn) {
    const uint8_t q = static_cast<uint8_t>(bit(raw, 30));
    const uint32_t u = bit(raw, 29);
    const uint32_t bit28 = bit(raw, 28);
    const uint32_t bit24 = bit(raw, 24);
    const uint32_t bit21 = bit(raw, 21);
    const bool is_scalar = (bit28 == 1u);

    insn.q = q;
    insn.is_scalar = is_scalar;
    insn.rd = static_cast<uint8_t>(bits(raw, 4, 0));
    insn.rn = static_cast<uint8_t>(bits(raw, 9, 5));
    insn.rm = static_cast<uint8_t>(bits(raw, 20, 16));

    // AdvSIMD copy (vector or scalar): bits(28:25)==0111, bit24=0, bit21=0, bit15=0, bit10=1
    if (bit24 == 0u && bit21 == 0u && bit(raw, 10) == 1u && bits(raw, 23, 22) == 0u && bit(raw, 15) == 0u) {
        const uint32_t imm5 = bits(raw, 20, 16);
        const uint32_t imm4 = bits(raw, 14, 11);
        int lsb = 0;
        while (lsb < 4 && ((imm5 >> lsb) & 1u) == 0u) ++lsb;
        if (lsb < 4) {
            const uint8_t esz = static_cast<uint8_t>(1u << lsb);
            const uint8_t idx = static_cast<uint8_t>(imm5 >> (lsb + 1));
            insn.esize = esz;
            if (!is_scalar && u == 0u && imm4 == 0u && bit(raw, 15) == 0u) {
                insn.op = A64Op::SimdDupElt; insn.subop = idx; return insn;
            }
            if (!is_scalar && u == 0u && imm4 == 1u && bit(raw, 15) == 0u) {
                insn.op = A64Op::SimdDupGpr; return insn;
            }
            if (!is_scalar && u == 0u && imm4 == 3u && bit(raw, 15) == 0u) {
                insn.op = A64Op::SimdInsGpr; insn.index = idx; return insn;
            }
            if (!is_scalar && u == 0u && imm4 == 5u && bit(raw, 15) == 0u) {
                insn.op = A64Op::SimdSmov; insn.subop = idx; insn.sf = (q != 0u); return insn;
            }
            if (!is_scalar && u == 0u && imm4 == 7u && bit(raw, 15) == 0u) {
                insn.op = A64Op::SimdUmov; insn.subop = idx; return insn;
            }
            if (!is_scalar && u == 1u && bit(raw, 15) == 0u) {
                insn.op = A64Op::SimdInsElt; insn.index = idx; insn.subop = static_cast<uint8_t>(imm4 >> lsb); return insn;
            }
            if (is_scalar && u == 1u && imm4 == 0u) { // scalar DUP Vd, Vn.Ts[idx] (actually u=0 for scalar DUP!)
                return insn;
            }
            if (is_scalar && u == 0u && imm4 == 0u) {
                insn.op = A64Op::SimdDupElt; insn.subop = idx; insn.q = 0u; return insn;
            }
        }
    }

    // AdvSIMD EXT: 0 Q 1 01110 00 0 Rm 0 imm4 0 Rn Rd
    if (!is_scalar && u == 1u && bit24 == 0u && bit21 == 0u && bits(raw, 23, 22) == 0u &&
        bit(raw, 15) == 0u && bit(raw, 10) == 0u && (q == 1u || bit(raw, 14) == 0u)) {
        insn.op = A64Op::SimdExt;
        insn.index = static_cast<uint8_t>(bits(raw, 14, 11));
        insn.esize = 1u;
        return insn;
    }

    // AdvSIMD TBL / TBX: 0 Q 0 01110 00 0 Rm 0 len[1:0] op 0 0 Rn Rd
    if (!is_scalar && u == 0u && bit24 == 0u && bit21 == 0u && bits(raw, 23, 22) == 0u &&
        bit(raw, 15) == 0u && bits(raw, 11, 10) == 0u) {
        insn.op = bit(raw, 12) ? A64Op::SimdTbx : A64Op::SimdTbl;
        insn.rcount = static_cast<uint8_t>(bits(raw, 14, 13) + 1u);
        insn.esize = 1u;
        return insn;
    }

    // AdvSIMD Permute (UZP1, TRN1, ZIP1, UZP2, TRN2, ZIP2): bits(23,22)=sz, bit21=0, bits(15,12)=..., bit11=0, bit10=1? Wait: encoding 0 Q 0 01110 size 0 Rm 0 opc 10 Rn Rd
    if (!is_scalar && u == 0u && bit24 == 0u && bit21 == 0u && bits(raw, 15, 15) == 0u && bits(raw, 11, 10) == 2u) {
        const uint8_t sz = static_cast<uint8_t>(bits(raw, 23, 22));
        const uint8_t opc = static_cast<uint8_t>(bits(raw, 14, 12));
        if (opc == 1u || opc == 2u || opc == 3u || opc == 5u || opc == 6u || opc == 7u) {
            insn.op = A64Op::SimdPerm;
            insn.subop = opc;
            insn.esize = static_cast<uint8_t>(1u << sz);
            return insn;
        }
    }

    // AdvSIMD Modified Immediate: bits(28:24)==0b01111 (bit24=1), bit23=0, immh(bits22:19)==0, bit10=1
    if (!is_scalar && bit24 == 1u && bits(raw, 23, 19) == 0u && bit(raw, 10) == 1u) {
        const uint8_t cmode = static_cast<uint8_t>(bits(raw, 15, 12));
        const uint8_t o2 = static_cast<uint8_t>(bit(raw, 11));
        const uint8_t imm8 = static_cast<uint8_t>((bits(raw, 18, 16) << 5) | bits(raw, 9, 5));
        if (o2 == 0u) {
            insn.cmode = cmode;
            insn.subop = static_cast<uint8_t>(u);
            insn.uimm = imm8;
            if ((cmode & 0xEu) == 0xEu && (cmode & 1u) == 1u) insn.op = A64Op::SimdFmovImm;
            else if (u == 1u && (cmode & 1u) == 0u && cmode <= 0xAu) insn.op = A64Op::SimdMvni;
            else insn.op = A64Op::SimdMovi;
            return insn;
        }
    }

    // AdvSIMD Vector or Scalar x Indexed Element: bit24=1, bit10=0 (FP FMLA/FMLS/FMUL have sz_hi=bit23=1)
    if (bit24 == 1u && bit(raw, 10) == 0u && bits(raw, 15, 12) != 0u) {
        const uint32_t opcode = bits(raw, 15, 12);
        const uint32_t sz_lo = bit(raw, 22);
        const uint32_t sz_hi = bit(raw, 23);
        const uint32_t L = bit(raw, 21);
        const uint32_t H = bit(raw, 11);
        if (sz_hi == 1u && u == 0u && (opcode == 1u || opcode == 5u || opcode == 9u)) {
            if (!is_scalar || q == 1u) {
                insn.esize = (sz_lo == 0u) ? 4u : 8u;
                insn.index = (sz_lo == 0u) ? static_cast<uint8_t>((H << 1) | L) : static_cast<uint8_t>(H);
                if (opcode == 1u) insn.op = A64Op::SimdFmlaElt;
                else if (opcode == 5u) insn.op = A64Op::SimdFmlsElt;
                else insn.op = A64Op::SimdFmulElt;
                return insn;
            }
        }
    }

    // AdvSIMD Shift by Immediate: bit24=1, bit23=0, immh(bits22:19)!=0, bit10=1
    if (bit24 == 1u && bit(raw, 23) == 0u && bits(raw, 22, 19) != 0u && bit(raw, 10) == 1u) {
        const uint32_t immh = bits(raw, 22, 19);
        const uint32_t immb = bits(raw, 18, 16);
        const uint32_t opcode = bits(raw, 15, 11);
        uint8_t esz = 0, shift = 0;
        if (immh >= 8u) { esz = 8u; shift = static_cast<uint8_t>((immh << 3) | immb); }
        else if (immh >= 4u) { esz = 4u; shift = static_cast<uint8_t>((immh << 3) | immb); }
        else if (immh >= 2u) { esz = 2u; shift = static_cast<uint8_t>((immh << 3) | immb); }
        else if (immh >= 1u) { esz = 1u; shift = static_cast<uint8_t>((immh << 3) | immb); }
        if (esz > 0u) {
            const uint8_t ebits = static_cast<uint8_t>(esz * 8u);
            insn.esize = esz;
            if (u == 0u && opcode == 10u) { insn.op = A64Op::SimdShlImm; insn.shift_amt = static_cast<uint8_t>(shift - ebits); return insn; }
            if (u == 0u && opcode == 0u)  { insn.op = A64Op::SimdSshrImm; insn.shift_amt = static_cast<uint8_t>(ebits * 2u - shift); return insn; }
            if (u == 1u && opcode == 0u)  { insn.op = A64Op::SimdUshrImm; insn.shift_amt = static_cast<uint8_t>(ebits * 2u - shift); return insn; }
            if (u == 1u && opcode == 10u) { insn.op = A64Op::SimdSliImm; insn.shift_amt = static_cast<uint8_t>(shift - ebits); return insn; }
            if (u == 1u && opcode == 8u)  { insn.op = A64Op::SimdSriImm; insn.shift_amt = static_cast<uint8_t>(ebits * 2u - shift); return insn; }
            if (!is_scalar && u == 0u && opcode == 16u && esz <= 4u) {
                insn.op = A64Op::SimdShrnImm; insn.esize = static_cast<uint8_t>(esz * 2u);
                insn.shift_amt = static_cast<uint8_t>(ebits * 2u - shift); return insn;
            }
            if (!is_scalar && opcode == 20u && esz <= 4u) {
                insn.op = u ? A64Op::SimdUshll : A64Op::SimdSshll;
                insn.esize = esz;
                insn.shift_amt = static_cast<uint8_t>(shift - ebits); return insn;
            }
            // Vector / scalar SCVTF/UCVTF fixed/int via shift? Fixed-point is here (opcode=28/29/30/31)
            if (opcode == 28u && esz >= 4u) { insn.op = u ? A64Op::SimdUcvtf : A64Op::SimdScvtf; insn.shift_amt = static_cast<uint8_t>(ebits * 2u - shift); return insn; }
            if (opcode == 31u && esz >= 4u) { insn.op = u ? A64Op::SimdFcvtzu : A64Op::SimdFcvtzs; insn.shift_amt = static_cast<uint8_t>(ebits * 2u - shift); return insn; }
        }
    }

    // AdvSIMD Across Lanes: bit24=0, bit21=1, bits(19:17)==0b110, bits(11:10)==2
    if (!is_scalar && bit24 == 0u && bit21 == 1u && bits(raw, 20, 17) == 0xCu && bits(raw, 11, 10) == 2u) {
        const uint8_t sz = static_cast<uint8_t>(bits(raw, 23, 22));
        const uint32_t opc = bits(raw, 16, 12);
        if (opc == 0x0Cu && (sz == 0u || sz == 2u)) {
            insn.op = A64Op::SimdFmaxv; insn.subop = 1u; insn.esize = (sz & 1u) ? 8u : 4u; return insn; // FMAXNMV
        }
        if (opc == 0x0Fu && (sz == 0u || sz == 2u)) {
            insn.op = (u == 0u) ? A64Op::SimdFmaxv : A64Op::SimdFminv;
            insn.subop = 0u; insn.esize = 4u; return insn;
        }
        if (opc == 0x0Cu && u == 1u && sz == 2u) {
            insn.op = A64Op::SimdFminv; insn.subop = 1u; insn.esize = 4u; return insn; // FMINNMV
        }
        if (sz <= 2u && (opc == 0x0Au || opc == 0x1Au || opc == 0x1Bu)) {
            insn.esize = static_cast<uint8_t>(1u << sz);
            insn.op = A64Op::SimdAcrossInt;
            if (opc == 0x1Bu) insn.subop = 0u; // ADDV
            else if (opc == 0x0Au) insn.subop = u ? 3u : 1u; // UMAXV / SMAXV
            else insn.subop = u ? 4u : 2u; // UMINV / SMINV
            return insn;
        }
        return insn;
    }

    // AdvSIMD Two-register Miscellaneous: bit24=0, bit21=1, bits(20:17)==0b0000, bits(11:10)==2
    if (bit24 == 0u && bit21 == 1u && bits(raw, 20, 17) == 0x0u && bits(raw, 11, 10) == 2u) {
        const uint8_t sz = static_cast<uint8_t>(bits(raw, 23, 22));
        const uint32_t opc = bits(raw, 16, 12);
        const uint8_t fp_sz = (sz & 1u) ? 8u : 4u;

        if (!is_scalar && u == 0u && opc == 0x00u && sz <= 2u) { insn.op = A64Op::SimdRev; insn.subop = 8u; insn.esize = static_cast<uint8_t>(1u << sz); return insn; } // REV64
        if (!is_scalar && u == 1u && opc == 0x00u && sz <= 1u) { insn.op = A64Op::SimdRev; insn.subop = 4u; insn.esize = static_cast<uint8_t>(1u << sz); return insn; } // REV32
        if (!is_scalar && u == 0u && opc == 0x01u && sz == 0u) { insn.op = A64Op::SimdRev; insn.subop = 2u; insn.esize = 1u; return insn; } // REV16
        if (!is_scalar && opc == 0x05u && u == 1u && sz == 0u) { insn.op = A64Op::SimdNot; insn.esize = 1u; return insn; }
        if (opc == 0x0Bu) { insn.op = u ? A64Op::SimdNeg : A64Op::SimdAbs; insn.esize = static_cast<uint8_t>(1u << sz); return insn; }
        if (opc == 0x08u || opc == 0x09u || opc == 0x0Au) {
            insn.op = A64Op::SimdCmZero; insn.esize = static_cast<uint8_t>(1u << sz);
            if (opc == 0x08u) insn.subop = u ? 1u : 0u;
            else if (opc == 0x09u) insn.subop = u ? 3u : 2u;
            else if (u == 0u) insn.subop = 4u;
            return insn;
        }
        if (opc == 0x0Cu || opc == 0x0Du || opc == 0x0Eu) {
            insn.op = A64Op::SimdFcmZero; insn.esize = fp_sz;
            if (opc == 0x0Cu) insn.subop = u ? 1u : 0u;
            else if (opc == 0x0Du) insn.subop = u ? 3u : 2u;
            else if (u == 0u) insn.subop = 4u;
            return insn;
        }
        if (opc == 0x0Fu && (sz & 2u) != 0u) {
            insn.op = u ? A64Op::SimdFneg : A64Op::SimdFabs; insn.esize = fp_sz; return insn;
        }
        if (opc == 0x1Fu && u == 1u && (sz & 2u) != 0u) {
            insn.op = A64Op::SimdFsqrt; insn.esize = fp_sz; return insn;
        }
        if (opc == 0x18u || opc == 0x19u) {
            insn.op = A64Op::SimdFrint; insn.esize = fp_sz;
            if (opc == 0x18u && u == 0u) insn.subop = ((sz & 2u) ? 4u : 0u);
            else if (opc == 0x18u && u == 1u) insn.subop = ((sz & 2u) ? 6u : 1u);
            else if (opc == 0x19u && u == 0u) insn.subop = 2u;
            else insn.subop = ((sz & 2u) ? 6u : 3u);
            return insn;
        }
        if (opc == 0x1Du && (sz & 2u) == 0u) {
            insn.op = u ? A64Op::SimdUcvtf : A64Op::SimdScvtf; insn.esize = (sz & 1u) ? 8u : 4u; return insn;
        }
        if (opc == 0x1Bu && (sz & 2u) != 0u) {
            insn.op = u ? A64Op::SimdFcvtzu : A64Op::SimdFcvtzs; insn.esize = (sz & 1u) ? 8u : 4u; return insn;
        }
        if (!is_scalar && opc == 0x12u && u == 0u && sz <= 2u) {
            insn.op = A64Op::SimdXtn; insn.esize = static_cast<uint8_t>(2u << sz); return insn;
        }
        if (!is_scalar && opc == 0x16u && u == 0u && sz <= 1u) {
            insn.op = A64Op::SimdFcvtn; insn.esize = (sz == 1u) ? 8u : 4u; return insn;
        }
        if (!is_scalar && opc == 0x17u && u == 0u && sz <= 1u) {
            insn.op = A64Op::SimdFcvtl; insn.esize = (sz == 1u) ? 4u : 2u; return insn;
        }
        return insn;
    }

    // AdvSIMD Three Same: bit24=0, bit21=1, bit10=1
    if (bit24 == 0u && bit21 == 1u && bit(raw, 10) == 1u) {
        const uint8_t sz = static_cast<uint8_t>(bits(raw, 23, 22));
        const uint32_t opc = bits(raw, 15, 11);
        const uint8_t ies = static_cast<uint8_t>(1u << sz);
        const uint8_t fes = (sz & 1u) ? 8u : 4u;

        // Logical bitwise vector ops (sz encodes op)
        if (!is_scalar && opc == 0x03u) {
            insn.esize = 1u;
            if (u == 0u && sz == 0u) insn.op = A64Op::SimdAnd;
            else if (u == 0u && sz == 1u) insn.op = A64Op::SimdBic;
            else if (u == 0u && sz == 2u) insn.op = A64Op::SimdOrr;
            else if (u == 0u && sz == 3u) insn.op = A64Op::SimdOrn;
            else if (u == 1u && sz == 0u) insn.op = A64Op::SimdEor;
            else if (u == 1u && sz == 1u) insn.op = A64Op::SimdBsl;
            else if (u == 1u && sz == 2u) insn.op = A64Op::SimdBit;
            else insn.op = A64Op::SimdBif;
            return insn;
        }

        // Integer ops
        if (opc == 0x10u) { insn.op = u ? A64Op::SimdSub : A64Op::SimdAdd; insn.esize = ies; return insn; }
        if (!is_scalar && opc == 0x13u && u == 0u) { insn.op = A64Op::SimdMul; insn.esize = ies; return insn; }
        if (opc == 0x06u) { insn.op = u ? A64Op::SimdCmhs : A64Op::SimdCmgt; insn.esize = ies; return insn; }
        if (opc == 0x07u) { insn.op = u ? A64Op::SimdCmhi : A64Op::SimdCmge; insn.esize = ies; return insn; }
        if (opc == 0x11u) { insn.op = u ? A64Op::SimdCmeq : A64Op::SimdCmtst; insn.esize = ies; return insn; }
        if (!is_scalar && opc == 0x0Cu) { insn.op = A64Op::SimdMinMaxInt; insn.subop = u ? 3u : 1u; insn.esize = ies; return insn; } // UMAX / SMAX
        if (!is_scalar && opc == 0x0Du) { insn.op = A64Op::SimdMinMaxInt; insn.subop = u ? 2u : 0u; insn.esize = ies; return insn; } // UMIN / SMIN
        if (opc == 0x17u && u == 0u) { insn.op = A64Op::SimdAddp; insn.esize = ies; return insn; }

        // Floating-point three same
        const bool hi = (sz & 2u) != 0u;
        insn.esize = fes;
        if (opc == 0x1Au && u == 0u) { insn.op = hi ? A64Op::SimdFsub : A64Op::SimdFadd; return insn; }
        if (opc == 0x1Au && u == 1u && !hi) { insn.op = A64Op::SimdFaddp; return insn; }
        if (!is_scalar && opc == 0x1Bu && u == 1u && !hi) { insn.op = A64Op::SimdFmul; return insn; }
        if (opc == 0x1Bu && u == 0u && hi) { insn.op = A64Op::SimdFmulx; return insn; }
        if (!is_scalar && opc == 0x1Fu && u == 1u && !hi) { insn.op = A64Op::SimdFdiv; return insn; }
        if (!is_scalar && opc == 0x19u && u == 0u) { insn.op = hi ? A64Op::SimdFmls : A64Op::SimdFmla; return insn; }
        if (!is_scalar && opc == 0x1Eu && u == 0u) { insn.op = hi ? A64Op::SimdFmin : A64Op::SimdFmax; return insn; }
        if (!is_scalar && opc == 0x18u && u == 0u) { insn.op = hi ? A64Op::SimdFminnm : A64Op::SimdFmaxnm; return insn; }
        if (opc == 0x1Eu && u == 1u) { insn.op = hi ? A64Op::SimdFminp : A64Op::SimdFmaxp; insn.subop = 0u; return insn; }
        if (opc == 0x18u && u == 1u) { insn.op = hi ? A64Op::SimdFminp : A64Op::SimdFmaxp; insn.subop = 1u; return insn; }
        if (opc == 0x1Cu && u == 0u && !hi) { insn.op = A64Op::SimdFcmeq; return insn; }
        if (opc == 0x1Cu && u == 1u) { insn.op = hi ? A64Op::SimdFcmgt : A64Op::SimdFcmge; return insn; }
    }

    return insn;
}

} // namespace

A64Insn decode_a64(uint32_t raw, uint64_t va) {
    A64Insn insn;
    insn.va = va;
    insn.raw = raw;
    const uint32_t op0 = bits(raw, 28, 25);

    if ((op0 & 0xEu) == 0x8u) return decode_dp_imm(raw, insn);
    if ((op0 & 0xEu) == 0xAu) return decode_branch_sys(raw, insn);
    if ((op0 & 0x5u) == 0x4u) return decode_load_store(raw, insn);
    if ((op0 & 0x7u) == 0x5u) return decode_dp_reg(raw, insn);
    if ((op0 & 0x7u) == 0x7u) {
        if ((raw & 0x5E000000u) == 0x1E000000u) {
            auto r = decode_scalar_fp(raw, insn);
            if (r.op != A64Op::Unknown) return r;
        }
        return decode_advsimd(raw, insn);
    }
    return insn;
}

std::string disasm_a64(const A64Insn& insn) {
    std::ostringstream oss;
    auto reg_elem = [](uint8_t esz, uint8_t idx) -> std::string {
        const char ch = (esz == 1u) ? 'b' : (esz == 2u) ? 'h' : (esz == 4u) ? 's' : 'd';
        return std::string(".") + ch + "[" + std::to_string(idx) + "]";
    };

    switch (insn.op) {
        case A64Op::Nop: return "nop";
        case A64Op::Hint: return "hint " + hex_imm(insn.uimm);
        case A64Op::Barrier: return "dmb " + hex_imm(insn.uimm);
        case A64Op::Prfm: return "prfm";
        case A64Op::Brk: return "brk " + hex_imm(insn.uimm);
        case A64Op::Mrs: return "mrs " + reg_gp(insn.rd, true, false) + ", " + hex_imm(insn.uimm);
        case A64Op::Msr: return "msr " + hex_imm(insn.uimm) + ", " + reg_gp(insn.rd, true, false);

        case A64Op::Adr:  return "adr " + reg_gp(insn.rd, true, false) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::Adrp: return "adrp " + reg_gp(insn.rd, true, false) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));

        case A64Op::Movz: return "movz " + reg_gp(insn.rd, insn.sf, false) + ", " + hex_imm(insn.uimm) +
                                 (insn.shift_amt ? (", lsl #" + std::to_string(insn.shift_amt * 16u)) : "");
        case A64Op::Movn: return "movn " + reg_gp(insn.rd, insn.sf, false) + ", " + hex_imm(insn.uimm) +
                                 (insn.shift_amt ? (", lsl #" + std::to_string(insn.shift_amt * 16u)) : "");
        case A64Op::Movk: return "movk " + reg_gp(insn.rd, insn.sf, false) + ", " + hex_imm(insn.uimm) +
                                 (insn.shift_amt ? (", lsl #" + std::to_string(insn.shift_amt * 16u)) : "");

        case A64Op::B:     return "b " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::Bl:    return "bl " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::BCond: return std::string("b.") + cond_name(insn.cond) + " " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::Cbz:   return "cbz " + reg_gp(insn.rd, insn.sf, false) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::Cbnz:  return "cbnz " + reg_gp(insn.rd, insn.sf, false) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::Tbz:   return "tbz " + reg_gp(insn.rd, insn.sf, false) + ", #" + std::to_string(insn.index) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::Tbnz:  return "tbnz " + reg_gp(insn.rd, insn.sf, false) + ", #" + std::to_string(insn.index) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::Br:    return "br " + reg_gp(insn.rn, true, false);
        case A64Op::Blr:   return "blr " + reg_gp(insn.rn, true, false);
        case A64Op::Ret:   return (insn.rn == 30u) ? "ret" : ("ret " + reg_gp(insn.rn, true, false));

        case A64Op::SubsImm:
            if (insn.rd == 31u) return "cmp " + reg_gp(insn.rn, insn.sf, true) + ", " + hex_imm(insn.uimm);
            return "subs " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, true) + ", " + hex_imm(insn.uimm);
        case A64Op::AddsImm:
            if (insn.rd == 31u) return "cmn " + reg_gp(insn.rn, insn.sf, true) + ", " + hex_imm(insn.uimm);
            return "adds " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, true) + ", " + hex_imm(insn.uimm);
        case A64Op::AddImm:
            if (insn.uimm == 0u && (insn.rd == 31u || insn.rn == 31u)) {
                return "mov " + reg_gp(insn.rd, insn.sf, true) + ", " + reg_gp(insn.rn, insn.sf, true);
            }
            return "add " + reg_gp(insn.rd, insn.sf, true) + ", " + reg_gp(insn.rn, insn.sf, true) + ", " + hex_imm(insn.uimm);
        case A64Op::SubImm:
            return "sub " + reg_gp(insn.rd, insn.sf, true) + ", " + reg_gp(insn.rn, insn.sf, true) + ", " + hex_imm(insn.uimm);

        case A64Op::OrrReg:
            if (insn.rn == 31u && insn.shift_amt == 0u && insn.shift_type == 0u) {
                return "mov " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rm, insn.sf, false);
            }
            return "orr " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) + ", " + reg_gp(insn.rm, insn.sf, false);
        case A64Op::AndImm: case A64Op::OrrImm: case A64Op::EorImm: case A64Op::AndsImm: {
            const char* mn = (insn.op == A64Op::AndImm) ? "and" : (insn.op == A64Op::OrrImm) ? "orr" : (insn.op == A64Op::EorImm) ? "eor" : "ands";
            return std::string(mn) + " " + reg_gp(insn.rd, insn.sf, !insn.setflags) + ", " + reg_gp(insn.rn, insn.sf, false) + ", " + hex_imm(insn.uimm);
        }
        case A64Op::AddReg: case A64Op::AddsReg: case A64Op::SubReg: case A64Op::SubsReg:
        case A64Op::AndReg: case A64Op::BicReg: case A64Op::OrnReg: case A64Op::EorReg:
        case A64Op::EonReg: case A64Op::AndsReg: case A64Op::BicsReg: {
            const char* mn =
                (insn.op == A64Op::AddReg) ? "add" : (insn.op == A64Op::AddsReg) ? "adds" :
                (insn.op == A64Op::SubReg) ? "sub" : (insn.op == A64Op::SubsReg) ? "subs" :
                (insn.op == A64Op::AndReg) ? "and" : (insn.op == A64Op::BicReg) ? "bic" :
                (insn.op == A64Op::OrnReg) ? "orn" : (insn.op == A64Op::EorReg) ? "eor" :
                (insn.op == A64Op::EonReg) ? "eon" : (insn.op == A64Op::AndsReg) ? "ands" : "bics";
            oss << mn << " " << reg_gp(insn.rd, insn.sf, false) << ", " << reg_gp(insn.rn, insn.sf, false) << ", " << reg_gp(insn.rm, insn.sf, false);
            if (insn.shift_amt) oss << ", " << shift_name(insn.shift_type) << " #" << static_cast<int>(insn.shift_amt);
            return oss.str();
        }
        case A64Op::AddExt: case A64Op::AddsExt: case A64Op::SubExt: case A64Op::SubsExt: {
            const char* mn = (insn.op == A64Op::AddExt) ? "add" : (insn.op == A64Op::AddsExt) ? "adds" :
                             (insn.op == A64Op::SubExt) ? "sub" : "subs";
            oss << mn << " " << reg_gp(insn.rd, insn.sf, !insn.setflags) << ", " << reg_gp(insn.rn, insn.sf, true)
                << ", " << reg_gp(insn.rm, (insn.extend_type & 3u) == 3u, false) << ", " << extend_name(insn.extend_type);
            if (insn.shift_amt) oss << " #" << static_cast<int>(insn.shift_amt);
            return oss.str();
        }
        case A64Op::Sbfm: case A64Op::Bfm: case A64Op::Ubfm: {
            const uint8_t bits = insn.sf ? 64u : 32u;
            if (insn.op == A64Op::Ubfm && insn.index + 1u == insn.shift_amt) {
                return "lsl " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) + ", #" + std::to_string(bits - insn.shift_amt);
            }
            if (insn.op == A64Op::Ubfm && insn.index == bits - 1u) {
                return "lsr " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) + ", #" + std::to_string(insn.shift_amt);
            }
            if (insn.op == A64Op::Sbfm && insn.index == bits - 1u) {
                return "asr " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) + ", #" + std::to_string(insn.shift_amt);
            }
            const char* mn = (insn.op == A64Op::Sbfm) ? "sbfm" : (insn.op == A64Op::Bfm) ? "bfm" : "ubfm";
            return std::string(mn) + " " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) +
                   ", #" + std::to_string(insn.shift_amt) + ", #" + std::to_string(insn.index);
        }
        case A64Op::Madd:
            if (insn.ra == 31u) return "mul " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) + ", " + reg_gp(insn.rm, insn.sf, false);
            return "madd " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) + ", " + reg_gp(insn.rm, insn.sf, false) + ", " + reg_gp(insn.ra, insn.sf, false);

        case A64Op::Ldp: case A64Op::Stp: case A64Op::Ldpsw: case A64Op::Ldnp: case A64Op::Stnp: {
            const char* mn = (insn.op == A64Op::Ldp) ? "ldp" : (insn.op == A64Op::Stp) ? "stp" :
                             (insn.op == A64Op::Ldpsw) ? "ldpsw" : (insn.op == A64Op::Ldnp) ? "ldnp" : "stnp";
            const bool sf = insn.esize == 8u;
            oss << mn << " " << reg_gp(insn.rd, sf, false) << ", " << reg_gp(insn.rt2, sf, false) << ", [sp";
            if (insn.rn != 31u) { oss.str(""); oss << mn << " " << reg_gp(insn.rd, sf, false) << ", " << reg_gp(insn.rt2, sf, false) << ", [" << reg_gp(insn.rn, true, true); }
            if (insn.post_index) oss << "], " << signed_imm(insn.imm);
            else if (insn.writeback) oss << ", " << signed_imm(insn.imm) << "]!";
            else if (insn.imm != 0) oss << ", " << signed_imm(insn.imm) << "]";
            else oss << "]";
            return oss.str();
        }
        case A64Op::LdpFp: case A64Op::StpFp: case A64Op::LdnpFp: case A64Op::StnpFp: {
            const char* mn = (insn.op == A64Op::LdpFp) ? "ldp" : (insn.op == A64Op::StpFp) ? "stp" : (insn.op == A64Op::LdnpFp) ? "ldnp" : "stnp";
            oss << mn << " " << reg_fp(insn.rd, insn.size) << ", " << reg_fp(insn.rt2, insn.size) << ", [" << reg_gp(insn.rn, true, true);
            if (insn.post_index) oss << "], " << signed_imm(insn.imm);
            else if (insn.writeback) oss << ", " << signed_imm(insn.imm) << "]!";
            else if (insn.imm != 0) oss << ", " << signed_imm(insn.imm) << "]";
            else oss << "]";
            return oss.str();
        }
        case A64Op::LdrImm: case A64Op::StrImm: case A64Op::Ldur: case A64Op::Stur:
        case A64Op::LdrbImm: case A64Op::StrbImm: case A64Op::LdrhImm: case A64Op::StrhImm:
        case A64Op::LdrswImm: case A64Op::LdrsbImm: case A64Op::LdrshImm:
        case A64Op::Ldurb: case A64Op::Sturb: case A64Op::Ldurh: case A64Op::Sturh:
        case A64Op::Ldursb: case A64Op::Ldursh: case A64Op::Ldursw: {
            const bool st = (insn.op == A64Op::StrImm || insn.op == A64Op::Stur || insn.op == A64Op::StrbImm || insn.op == A64Op::Sturb || insn.op == A64Op::StrhImm || insn.op == A64Op::Sturh);
            const char* mn = st ? (insn.esize == 1u ? "strb" : insn.esize == 2u ? "strh" : "str")
                                : (insn.esize == 1u ? (insn.is_signed ? "ldrsb" : "ldrb") :
                                   insn.esize == 2u ? (insn.is_signed ? "ldrsh" : "ldrh") :
                                   (insn.is_signed ? "ldrsw" : "ldr"));
            oss << mn << " " << reg_gp(insn.rd, insn.sf, false) << ", [" << reg_gp(insn.rn, true, true);
            if (insn.post_index) oss << "], " << signed_imm(insn.imm);
            else if (insn.writeback) oss << ", " << signed_imm(insn.imm) << "]!";
            else if (insn.imm != 0) oss << ", " << signed_imm(insn.imm) << "]";
            else oss << "]";
            return oss.str();
        }
        case A64Op::LdrFpImm: case A64Op::StrFpImm: case A64Op::LdurFp: case A64Op::SturFp: {
            const bool st = (insn.op == A64Op::StrFpImm || insn.op == A64Op::SturFp);
            oss << (st ? "str " : "ldr ") << reg_fp(insn.rd, insn.size) << ", [" << reg_gp(insn.rn, true, true);
            if (insn.post_index) oss << "], " << signed_imm(insn.imm);
            else if (insn.writeback) oss << ", " << signed_imm(insn.imm) << "]!";
            else if (insn.imm != 0) oss << ", " << signed_imm(insn.imm) << "]";
            else oss << "]";
            return oss.str();
        }
        case A64Op::Ld1Mult: case A64Op::St1Mult: {
            oss << (insn.op == A64Op::Ld1Mult ? "ld1 {" : "st1 {");
            for (uint8_t r = 0; r < insn.rcount; ++r) {
                if (r) oss << ", ";
                oss << reg_vec_arr(static_cast<uint8_t>((insn.rd + r) & 31u), insn.esize, insn.q);
            }
            oss << "}, [" << reg_gp(insn.rn, true, true) << "]";
            if (insn.post_index) oss << ", " << (insn.rm < 31u ? reg_gp(insn.rm, true, false) : ("#" + std::to_string(insn.uimm)));
            return oss.str();
        }
        case A64Op::LdNMult: case A64Op::StNMult: {
            const char* mn = (insn.op == A64Op::LdNMult)
                ? (insn.rcount == 2u ? "ld2 {" : insn.rcount == 3u ? "ld3 {" : "ld4 {")
                : (insn.rcount == 2u ? "st2 {" : insn.rcount == 3u ? "st3 {" : "st4 {");
            oss << mn;
            for (uint8_t r = 0; r < insn.rcount; ++r) {
                if (r) oss << ", ";
                oss << reg_vec_arr(static_cast<uint8_t>((insn.rd + r) & 31u), insn.esize, insn.q);
            }
            oss << "}, [" << reg_gp(insn.rn, true, true) << "]";
            if (insn.post_index) oss << ", " << (insn.rm < 31u ? reg_gp(insn.rm, true, false) : ("#" + std::to_string(insn.uimm)));
            return oss.str();
        }
        case A64Op::Ld1R:
            oss << "ld1r {" << reg_vec_arr(insn.rd, insn.esize, insn.q) << "}, [" << reg_gp(insn.rn, true, true) << "]";
            if (insn.post_index) oss << ", " << (insn.rm < 31u ? reg_gp(insn.rm, true, false) : ("#" + std::to_string(insn.esize)));
            return oss.str();
        case A64Op::LdNR: {
            const char* mn = (insn.rcount == 2u) ? "ld2r {" : (insn.rcount == 3u) ? "ld3r {" : "ld4r {";
            oss << mn;
            for (uint8_t r = 0; r < insn.rcount; ++r) {
                if (r) oss << ", ";
                oss << reg_vec_arr(static_cast<uint8_t>((insn.rd + r) & 31u), insn.esize, insn.q);
            }
            oss << "}, [" << reg_gp(insn.rn, true, true) << "]";
            if (insn.post_index) oss << ", " << (insn.rm < 31u ? reg_gp(insn.rm, true, false) : ("#" + std::to_string(insn.uimm)));
            return oss.str();
        }
        case A64Op::SimdExt:
            return "ext " + reg_vec_arr(insn.rd, 1u, insn.q) + ", " + reg_vec_arr(insn.rn, 1u, insn.q) + ", " +
                   reg_vec_arr(insn.rm, 1u, insn.q) + ", #" + std::to_string(insn.index);
        case A64Op::SimdTbl: case A64Op::SimdTbx: {
            oss << (insn.op == A64Op::SimdTbl ? "tbl " : "tbx ") << reg_vec_arr(insn.rd, 1u, insn.q) << ", {";
            for (uint8_t r = 0; r < insn.rcount; ++r) {
                if (r) oss << ", ";
                oss << "v" << static_cast<unsigned>((insn.rn + r) & 31u) << ".16b";
            }
            oss << "}, " << reg_vec_arr(insn.rm, 1u, insn.q);
            return oss.str();
        }
        case A64Op::SimdSshll: case A64Op::SimdUshll: {
            const char* mn = (insn.op == A64Op::SimdSshll) ? (insn.q ? "sshll2 " : "sshll ") : (insn.q ? "ushll2 " : "ushll ");
            return std::string(mn) + reg_vec_arr(insn.rd, static_cast<uint8_t>(insn.esize * 2u), 1u) + ", " +
                   reg_vec_arr(insn.rn, insn.esize, insn.q) + ", #" + std::to_string(insn.shift_amt);
        }
        case A64Op::Lslv: case A64Op::Lsrv: case A64Op::Asrv: case A64Op::Rorv: case A64Op::Udiv: case A64Op::Sdiv: {
            const char* mn = (insn.op == A64Op::Lslv) ? "lsl" : (insn.op == A64Op::Lsrv) ? "lsr" :
                             (insn.op == A64Op::Asrv) ? "asr" : (insn.op == A64Op::Rorv) ? "ror" :
                             (insn.op == A64Op::Udiv) ? "udiv" : "sdiv";
            return std::string(mn) + " " + reg_gp(insn.rd, insn.sf, false) + ", " +
                   reg_gp(insn.rn, insn.sf, false) + ", " + reg_gp(insn.rm, insn.sf, false);
        }
        case A64Op::Smaddl: case A64Op::Smsubl: case A64Op::Umaddl: case A64Op::Umsubl: {
            const char* mn = (insn.op == A64Op::Smaddl) ? "smaddl" : (insn.op == A64Op::Smsubl) ? "smsubl" :
                             (insn.op == A64Op::Umaddl) ? "umaddl" : "umsubl";
            return std::string(mn) + " " + reg_gp(insn.rd, true, false) + ", " + reg_gp(insn.rn, false, false) +
                   ", " + reg_gp(insn.rm, false, false) + ", " + reg_gp(insn.ra, true, false);
        }
        case A64Op::CcmnReg: case A64Op::CcmpReg: case A64Op::CcmnImm: case A64Op::CcmpImm: {
            const bool is_cmn = (insn.op == A64Op::CcmnReg || insn.op == A64Op::CcmnImm);
            const bool is_imm = (insn.op == A64Op::CcmnImm || insn.op == A64Op::CcmpImm);
            return std::string(is_cmn ? "ccmn " : "ccmp ") + reg_gp(insn.rn, insn.sf, false) + ", " +
                   (is_imm ? hex_imm(insn.rm) : reg_gp(insn.rm, insn.sf, false)) + ", " + hex_imm(insn.subop) + ", " + cond_name(insn.cond);
        }
        case A64Op::LdrReg: case A64Op::StrReg: case A64Op::LdrbReg: case A64Op::StrbReg:
        case A64Op::LdrhReg: case A64Op::StrhReg: case A64Op::LdrswReg: {
            const bool st = (insn.op == A64Op::StrReg || insn.op == A64Op::StrbReg || insn.op == A64Op::StrhReg);
            const char* mn = st ? (insn.esize == 1u ? "strb" : insn.esize == 2u ? "strh" : "str")
                                : (insn.op == A64Op::LdrbReg ? "ldrb" : insn.op == A64Op::LdrhReg ? "ldrh" :
                                   insn.op == A64Op::LdrswReg ? "ldrsw" : "ldr");
            oss << mn << " " << reg_gp(insn.rd, insn.sf, false) << ", [" << reg_gp(insn.rn, true, true)
                << ", " << reg_gp(insn.rm, (insn.extend_type & 3u) == 3u, false);
            if (insn.extend_type != 3u || insn.shift_amt != 0u) {
                oss << ", " << extend_name(insn.extend_type);
                if (insn.shift_amt) oss << " #" << static_cast<int>(insn.shift_amt);
            }
            oss << "]";
            return oss.str();
        }
        case A64Op::Cas: {
            const char* mn = (insn.esize == 1u ? "casb " : insn.esize == 2u ? "cash " : "cas ");
            return std::string(mn) + reg_gp(insn.rm, insn.sf, false) + ", " + reg_gp(insn.rd, insn.sf, false) +
                   ", [" + reg_gp(insn.rn, true, true) + "]";
        }

        case A64Op::ScvtfS:   return "scvtf " + reg_fp(insn.rd, insn.size) + ", " + reg_gp(insn.rn, insn.sf, false);
        case A64Op::UcvtfS:   return "ucvtf " + reg_fp(insn.rd, insn.size) + ", " + reg_gp(insn.rn, insn.sf, false);
        case A64Op::FcvtzsS:  return "fcvtzs " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FcvtzuS:  return "fcvtzu " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FmovGprToFp: return "fmov " + reg_fp(insn.rd, insn.size) + ", " + reg_gp(insn.rn, insn.size == 3u, false);
        case A64Op::FmovFpToGpr: return "fmov " + reg_gp(insn.rd, insn.size == 3u, false) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FmovFpReg: return "fmov " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FmovFpImm: return "fmov " + reg_fp(insn.rd, insn.size) + ", " + hex_imm(insn.uimm);
        case A64Op::FabsS:     return "fabs " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FnegS:     return "fneg " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FsqrtS:    return "fsqrt " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FcvtFp:    return "fcvt " + reg_fp(insn.rd, insn.esize) + ", " + reg_fp(insn.rn, insn.size);
        case A64Op::FcmpS:     return (insn.is_signal_nan ? "fcmpe " : "fcmp ") + reg_fp(insn.rn, insn.size) + ", " + (insn.is_scalar ? "#0.0" : reg_fp(insn.rm, insn.size));
        case A64Op::FcselS:    return "fcsel " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size) + ", " + reg_fp(insn.rm, insn.size) + ", " + cond_name(insn.cond);
        case A64Op::Csel: case A64Op::Csinc: case A64Op::Csinv: case A64Op::Csneg: {
            const char* mn = (insn.op == A64Op::Csel) ? "csel" : (insn.op == A64Op::Csinc) ? "csinc" : (insn.op == A64Op::Csinv) ? "csinv" : "csneg";
            return std::string(mn) + " " + reg_gp(insn.rd, insn.sf, false) + ", " + reg_gp(insn.rn, insn.sf, false) + ", " + reg_gp(insn.rm, insn.sf, false) + ", " + cond_name(insn.cond);
        }
        case A64Op::LdrLit: case A64Op::LdrswLit:
            return std::string(insn.op == A64Op::LdrswLit ? "ldrsw " : "ldr ") + reg_gp(insn.rd, insn.sf, false) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::LdrFpLit:
            return "ldr " + reg_fp(insn.rd, insn.size) + ", " + hex_imm(static_cast<uint64_t>(insn.imm));
        case A64Op::LdrFpReg:
            return "ldr " + reg_fp(insn.rd, insn.size) + ", [" + reg_gp(insn.rn, true, true) + ", " +
                   reg_gp(insn.rm, (insn.extend_type & 3u) == 3u, false) + "]";
        case A64Op::FccmpS:
            return (insn.is_signal_nan ? "fccmpe " : "fccmp ") + reg_fp(insn.rn, insn.size) + ", " +
                   reg_fp(insn.rm, insn.size) + ", " + hex_imm(insn.subop) + ", " + cond_name(insn.cond);
        case A64Op::Ldar:
            return (insn.esize == 1u ? "ldarb " : insn.esize == 2u ? "ldarh " : "ldar ") +
                   reg_gp(insn.rd, insn.sf, false) + ", [" + reg_gp(insn.rn, true, true) + "]";
        case A64Op::FnmulS:
            return "fnmul " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size) + ", " + reg_fp(insn.rm, insn.size);
        case A64Op::SimdFmlaElt: case A64Op::SimdFmlsElt: case A64Op::SimdFmulElt: {
            const char* mn = (insn.op == A64Op::SimdFmlaElt) ? "fmla" : (insn.op == A64Op::SimdFmlsElt) ? "fmls" : "fmul";
            const std::string dstr = insn.is_scalar ? reg_fp(insn.rd, insn.esize == 8u ? 3u : 2u) : reg_vec_arr(insn.rd, insn.esize, insn.q);
            const std::string nstr = insn.is_scalar ? reg_fp(insn.rn, insn.esize == 8u ? 3u : 2u) : reg_vec_arr(insn.rn, insn.esize, insn.q);
            return std::string(mn) + " " + dstr + ", " + nstr + ", v" + std::to_string(insn.rm) + reg_elem(insn.esize, insn.index);
        }
        case A64Op::FaddS: case A64Op::FsubS: case A64Op::FmulS: case A64Op::FdivS:
        case A64Op::FminS: case A64Op::FmaxS: case A64Op::FminnmS: case A64Op::FmaxnmS: {
            const char* mn = (insn.op == A64Op::FaddS) ? "fadd" : (insn.op == A64Op::FsubS) ? "fsub" :
                             (insn.op == A64Op::FmulS) ? "fmul" : (insn.op == A64Op::FdivS) ? "fdiv" :
                             (insn.op == A64Op::FminS) ? "fmin" : (insn.op == A64Op::FmaxS) ? "fmax" :
                             (insn.op == A64Op::FminnmS) ? "fminnm" : "fmaxnm";
            return std::string(mn) + " " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size) + ", " + reg_fp(insn.rm, insn.size);
        }
        case A64Op::FmaddS: case A64Op::FmsubS: case A64Op::FnmaddS: case A64Op::FnmsubS: {
            const char* mn = (insn.op == A64Op::FmaddS) ? "fmadd" : (insn.op == A64Op::FmsubS) ? "fmsub" :
                             (insn.op == A64Op::FnmaddS) ? "fnmadd" : "fnmsub";
            return std::string(mn) + " " + reg_fp(insn.rd, insn.size) + ", " + reg_fp(insn.rn, insn.size) +
                   ", " + reg_fp(insn.rm, insn.size) + ", " + reg_fp(insn.ra, insn.size);
        }

        case A64Op::SimdFadd: case A64Op::SimdFsub: case A64Op::SimdFmul: case A64Op::SimdFdiv:
        case A64Op::SimdFmla: case A64Op::SimdFmls: case A64Op::SimdFmin: case A64Op::SimdFmax:
        case A64Op::SimdFminnm: case A64Op::SimdFmaxnm: {
            const char* mn = (insn.op == A64Op::SimdFadd) ? "fadd" : (insn.op == A64Op::SimdFsub) ? "fsub" :
                             (insn.op == A64Op::SimdFmul) ? "fmul" : (insn.op == A64Op::SimdFdiv) ? "fdiv" :
                             (insn.op == A64Op::SimdFmla) ? "fmla" : (insn.op == A64Op::SimdFmls) ? "fmls" :
                             (insn.op == A64Op::SimdFmin) ? "fmin" : (insn.op == A64Op::SimdFmax) ? "fmax" :
                             (insn.op == A64Op::SimdFminnm) ? "fminnm" : "fmaxnm";
            return std::string(mn) + " " + reg_vec_arr(insn.rd, insn.esize, insn.q) + ", " +
                   reg_vec_arr(insn.rn, insn.esize, insn.q) + ", " + reg_vec_arr(insn.rm, insn.esize, insn.q);
        }
        case A64Op::SimdFabs: case A64Op::SimdFneg: case A64Op::SimdFsqrt: {
            const char* mn = (insn.op == A64Op::SimdFabs) ? "fabs" : (insn.op == A64Op::SimdFneg) ? "fneg" : "fsqrt";
            return std::string(mn) + " " + reg_vec_arr(insn.rd, insn.esize, insn.q) + ", " + reg_vec_arr(insn.rn, insn.esize, insn.q);
        }
        case A64Op::SimdInsElt:
            return "ins v" + std::to_string(insn.rd) + reg_elem(insn.esize, insn.index) + ", v" +
                   std::to_string(insn.rn) + reg_elem(insn.esize, insn.subop);
        case A64Op::SimdDupElt:
            return "dup " + reg_vec_arr(insn.rd, insn.esize, insn.q) + ", v" + std::to_string(insn.rn) + reg_elem(insn.esize, insn.subop);
        case A64Op::SimdMovi:
            return "movi " + reg_vec_arr(insn.rd, 4u, insn.q) + ", " + hex_imm(insn.uimm);

        case A64Op::Unknown: {
            char buf[32];
            std::snprintf(buf, sizeof(buf), ".word 0x%08x", insn.raw);
            return std::string(buf);
        }
        default: {
            char buf[48];
            std::snprintf(buf, sizeof(buf), "op%u 0x%08x", static_cast<unsigned>(insn.op), insn.raw);
            return std::string(buf);
        }
    }
}

} // namespace sensibility::recomp
