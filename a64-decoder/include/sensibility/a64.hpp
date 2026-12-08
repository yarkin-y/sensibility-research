#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace sensibility::recomp {

enum class A64Op : uint16_t {
    Unknown = 0,
    Nop,
    Hint,
    Barrier,
    Prfm,
    Brk,

    // PC-relative & wide moves
    Adr,
    Adrp,
    Movz,
    Movn,
    Movk,

    // Control flow
    B,
    Bl,
    BCond,
    Cbz,
    Cbnz,
    Tbz,
    Tbnz,
    Br,
    Blr,
    Ret,

    // System registers
    Mrs,
    Msr,

    // Integer arithmetic & logical
    AddImm,
    AddsImm,
    SubImm,
    SubsImm,
    AddReg,
    AddsReg,
    SubReg,
    SubsReg,
    AddExt,
    AddsExt,
    SubExt,
    SubsExt,
    Adc,
    Adcs,
    Sbc,
    Sbcs,
    AndImm,
    OrrImm,
    EorImm,
    AndsImm,
    AndReg,
    BicReg,
    OrrReg,
    OrnReg,
    EorReg,
    EonReg,
    AndsReg,
    BicsReg,
    Sbfm,
    Bfm,
    Ubfm,
    Extr,
    CcmnReg,
    CcmpReg,
    CcmnImm,
    CcmpImm,
    Csel,
    Csinc,
    Csinv,
    Csneg,
    Rbit,
    Rev16,
    Rev32,
    Rev64,
    Clz,
    Cls,
    Lslv,
    Lsrv,
    Asrv,
    Rorv,
    Sdiv,
    Udiv,
    Madd,
    Msub,
    Smaddl,
    Smsubl,
    Umaddl,
    Umsubl,
    Smulh,
    Umulh,

    // General-purpose & scalar FP load/store
    LdrImm,
    StrImm,
    LdrReg,
    StrReg,
    LdrLit,
    Ldur,
    Stur,
    LdrswImm,
    LdrswReg,
    LdrswLit,
    Ldursw,
    LdrbImm,
    StrbImm,
    LdrbReg,
    StrbReg,
    Ldurb,
    Sturb,
    LdrsbImm,
    LdrsbReg,
    Ldursb,
    LdrhImm,
    StrhImm,
    LdrhReg,
    StrhReg,
    Ldurh,
    Sturh,
    LdrshImm,
    LdrshReg,
    Ldursh,
    Ldp,
    Stp,
    Ldpsw,
    Ldnp,
    Stnp,
    Ldar,
    Stlr,
    Ldxr,
    Stxr,
    Cas,
    Ldadd,
    Swp,
    LdrFpImm,
    StrFpImm,
    LdrFpReg,
    StrFpReg,
    LdrFpLit,
    LdurFp,
    SturFp,
    LdpFp,
    StpFp,
    LdnpFp,
    StnpFp,

    // AdvSIMD structure load/store
    Ld1Mult,
    St1Mult,
    Ld1R,
    Ld1Single,
    St1Single,
    LdNMult,
    StNMult,
    LdNR,
    LdNSingle,
    StNSingle,

    // Scalar floating-point
    FmovGprToFp,
    FmovFpToGpr,
    FmovGprToVecTop,
    FmovVecTopToGpr,
    FmovFpReg,
    FmovFpImm,
    FabsS,
    FnegS,
    FsqrtS,
    FrintS,
    FcvtFp,
    FaddS,
    FsubS,
    FmulS,
    FnmulS,
    FdivS,
    FminS,
    FmaxS,
    FminnmS,
    FmaxnmS,
    FmaddS,
    FmsubS,
    FnmaddS,
    FnmsubS,
    FcmpS,
    FccmpS,
    FcselS,
    ScvtfS,
    UcvtfS,
    FcvtzsS,
    FcvtzuS,
    FcvtFpToInt,

    // AdvSIMD vector & scalar SIMD
    SimdMovi,
    SimdMvni,
    SimdFmovImm,
    SimdDupElt,
    SimdDupGpr,
    SimdInsElt,
    SimdInsGpr,
    SimdUmov,
    SimdSmov,
    SimdAdd,
    SimdSub,
    SimdMul,
    SimdNeg,
    SimdAbs,
    SimdAnd,
    SimdBic,
    SimdOrr,
    SimdOrn,
    SimdEor,
    SimdNot,
    SimdBsl,
    SimdBit,
    SimdBif,
    SimdCmgt,
    SimdCmge,
    SimdCmeq,
    SimdCmhi,
    SimdCmhs,
    SimdCmtst,
    SimdCmZero,
    SimdAddp,
    SimdAddv,
    SimdMinMaxInt,
    SimdAcrossInt,
    SimdShlImm,
    SimdSshrImm,
    SimdUshrImm,
    SimdSliImm,
    SimdSriImm,
    SimdShrnImm,
    SimdExt,
    SimdTbl,
    SimdTbx,
    SimdPerm,
    SimdRev,
    SimdXtn,
    SimdSshll,
    SimdUshll,
    SimdSxtl,
    SimdUxtl,
    SimdFadd,
    SimdFsub,
    SimdFmul,
    SimdFdiv,
    SimdFmulx,
    SimdFmla,
    SimdFmls,
    SimdFmlaElt,
    SimdFmlsElt,
    SimdFmulElt,
    SimdFmin,
    SimdFmax,
    SimdFminnm,
    SimdFmaxnm,
    SimdFabs,
    SimdFneg,
    SimdFsqrt,
    SimdFrint,
    SimdFcmeq,
    SimdFcmge,
    SimdFcmgt,
    SimdFcmZero,
    SimdFaddp,
    SimdFmaxp,
    SimdFminp,
    SimdFmaxv,
    SimdFminv,
    SimdScvtf,
    SimdUcvtf,
    SimdFcvtzs,
    SimdFcvtzu,
    SimdFcvtn,
    SimdFcvtl,
};

struct A64Insn {
    uint64_t va = 0;
    uint32_t raw = 0;
    A64Op op = A64Op::Unknown;
    uint8_t rd = 0;
    uint8_t rn = 0;
    uint8_t rm = 0;
    uint8_t ra = 0;
    uint8_t rt2 = 0;
    bool sf = false;
    uint8_t size = 0;       // log2(bytes): 0=B, 1=H, 2=S, 3=D, 4=Q
    uint8_t esize = 0;      // element size in bytes: 1, 2, 4, 8
    uint8_t q = 0;          // 0=64-bit, 1=128-bit
    uint8_t lanes = 0;      // number of lanes
    uint8_t index = 0;      // lane / bit / sysreg index
    uint8_t rcount = 1;     // register count (1..4) for ld1/st1
    uint8_t cmode = 0;
    uint8_t subop = 0;      // rounding mode / sub-variant / sysreg id
    uint8_t shift_type = 0; // 0=LSL, 1=LSR, 2=ASR, 3=ROR
    uint8_t shift_amt = 0;
    uint8_t extend_type = 0;
    uint8_t cond = 0;
    bool writeback = false;
    bool post_index = false;
    bool setflags = false;
    bool is_signed = false;
    bool is_scalar = false;
    bool is_signal_nan = false; // fcme vs fcmp, or imm8 flag
    int64_t imm = 0;
    uint64_t uimm = 0;
};

struct A64Cpu {
    static constexpr uint64_t kReturnSentinel = 0xFFFFFFFFFFFF0000ULL;

    alignas(16) uint8_t v[32][16]{};
    uint64_t x[31]{};
    uint64_t sp = 0;
    uint64_t pc = 0;
    uint64_t tpidrro_el0 = 0;
    uint64_t steps = 0;
    uint32_t nzcv = 0; // bits [31:28] hold N(31), Z(30), C(29), V(28)
    uint32_t fpcr = 0;
    uint32_t fpsr = 0;
    uint32_t pad_ = 0;
    std::vector<uint8_t> stack;

    explicit A64Cpu(size_t stack_bytes = (1u << 20))
        : stack(stack_bytes, 0) {
        reset();
    }

    void reset() {
        for (auto& reg : x) reg = 0;
        for (auto& vec : v) {
            for (auto& b : vec) b = 0;
        }
        nzcv = 0;
        fpcr = 0;
        fpsr = 0;
        tpidrro_el0 = 0;
        pc = 0;
        steps = 0;
        if (!stack.empty()) {
            const uintptr_t top = reinterpret_cast<uintptr_t>(stack.data() + stack.size() - 64);
            sp = static_cast<uint64_t>(top & ~uintptr_t{0xFULL});
        } else {
            sp = 0;
        }
        x[30] = kReturnSentinel;
    }
};

A64Insn decode_a64(uint32_t raw, uint64_t va = 0);
std::string disasm_a64(const A64Insn& insn);

} // namespace sensibility::recomp
