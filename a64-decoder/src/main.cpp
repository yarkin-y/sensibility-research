#include "sensibility/a64.hpp"
#include "sensibility/a64_semantics.hpp"

#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

using namespace sensibility::recomp;

namespace {

int g_failures = 0;

void check(bool cond, const char* msg) {
    if (!cond) {
        std::cerr << "[FAIL] " << msg << "\n";
        ++g_failures;
    } else {
        std::cout << "[PASS] " << msg << "\n";
    }
}

void write_v_f32x4(A64Cpu& cpu, uint8_t reg, float a, float b, float c, float d) {
    const float vals[4] = {a, b, c, d};
    std::memcpy(cpu.v[reg], vals, sizeof(vals));
}

void read_v_f32x4(const A64Cpu& cpu, uint8_t reg, float out[4]) {
    std::memcpy(out, cpu.v[reg], sizeof(float) * 4);
}

int run_selftest() {
    std::cout << "Sensibility AArch64 Decoder & IEEE-754/NEON Semantic Self-Test\n";
    std::cout << "==============================================================\n";

    // 1. Decode & disassemble representative ARMv8-A instructions
    struct DecodeCase {
        uint32_t raw;
        A64Op expected_op;
        const char* label;
    };
    const DecodeCase decode_cases[] = {
        {0x9100A020u, A64Op::AddImm,    "ADD X0, X1, #0x28"},
        {0x8B020020u, A64Op::AddReg,    "ADD X0, X1, X2"},
        {0xD65F03C0u, A64Op::Ret,       "RET"},
        {0x1E212800u, A64Op::FaddS,     "FADD S0, S0, S1"},
        {0x1F010800u, A64Op::FmaddS,    "FMADD S0, S0, S1, S2"},
        {0x1E217800u, A64Op::FminnmS,   "FMINNM S0, S0, S1"},
        {0x4E21D400u, A64Op::SimdFadd,  "FADD V0.4S, V0.4S, V1.4S"},
        {0x4E21CC00u, A64Op::SimdFmla,  "FMLA V0.4S, V0.4S, V1.4S"},
        {0x4EA1C400u, A64Op::SimdFminnm,"FMINNM V0.4S, V0.4S, V1.4S"},
    };

    bool all_decoded = true;
    for (const auto& tc : decode_cases) {
        const A64Insn insn = decode_a64(tc.raw, 0x1000);
        if (insn.op != tc.expected_op) {
            std::cerr << "  Mismatch for " << tc.label << " (raw=0x"
                      << std::hex << tc.raw << std::dec << ") disasm=" << disasm_a64(insn) << "\n";
            all_decoded = false;
        }
    }
    check(all_decoded, "Decode 9 representative scalar ALU, branch, scalar FP & NEON 4S encodings");

    // 2. Execute integer ADD (immediate + shifted register)
    {
        A64Cpu cpu;
        cpu.x[1] = 100;
        cpu.x[2] = 23;
        const A64Insn add_imm = decode_a64(0x9100A020u, 0x1000); // ADD X0, X1, #40
        const bool ok1 = exec_a64_data_insn(cpu, add_imm);
        const A64Insn add_reg = decode_a64(0x8B020000u, 0x1004); // ADD X0, X0, X2
        const bool ok2 = exec_a64_data_insn(cpu, add_reg);
        check(ok1 && ok2 && cpu.x[0] == 163, "Execute 64-bit integer ALU sequence (100 + 40 + 23 == 163)");
    }

    // 3. Execute scalar FMINNM IEEE-754-2008 NaN-ignoring & signed-zero semantics
    {
        const float qnan = std::numeric_limits<float>::quiet_NaN();
        const float r_nan_num = arm_fminnm_f32(qnan, 3.5f);
        const float r_num_nan = arm_fminnm_f32(-2.25f, qnan);
        const float r_neg_zero = arm_fminnm_f32(+0.0f, -0.0f);
        const bool ok = (r_nan_num == 3.5f) &&
                        (r_num_nan == -2.25f) &&
                        (std::bit_cast<uint32_t>(r_neg_zero) == 0x80000000u);
        check(ok, "ARMv8-A FMINNM bit-exact IEEE-754-2008 NaN suppression & -0.0 precedence");
    }

    // 4. Execute NEON 128-bit vector FADD.4S + FMLA.4S (core DSP multiply-accumulate kernel)
    {
        A64Cpu cpu;
        write_v_f32x4(cpu, 0, 1.0f, -2.0f, 0.5f, 4.0f);  // acc / lhs
        write_v_f32x4(cpu, 1, 0.25f, 3.0f, -0.5f, 2.0f); // rhs
        write_v_f32x4(cpu, 2, 2.0f, 0.5f, 4.0f, -1.0f);  // scale

        // V0.4S = V0.4S + V1.4S -> {1.25, 1.0, 0.0, 6.0}
        const A64Insn fadd4s = decode_a64(0x4E21D400u, 0x2000);
        const bool ok1 = exec_a64_data_insn(cpu, fadd4s);

        // V0.4S += V1.4S * V2.4S -> {1.25+0.5, 1.0+1.5, 0.0-2.0, 6.0-2.0} = {1.75, 2.5, -2.0, 4.0}
        const A64Insn fmla4s = decode_a64(0x4E22CC20u, 0x2004); // FMLA V0.4S, V1.4S, V2.4S
        const bool ok2 = exec_a64_data_insn(cpu, fmla4s);

        float out[4]{};
        read_v_f32x4(cpu, 0, out);
        const bool exact = (out[0] == 1.75f && out[1] == 2.5f && out[2] == -2.0f && out[3] == 4.0f);
        check(ok1 && ok2 && exact, "Execute 128-bit NEON FADD.4S + FMLA.4S DSP kernel (0-ULP)");
    }

    // 5. Execute NEON FMINNM.4S with mixed NaN / -0.0 / finite lanes
    {
        A64Cpu cpu;
        const float qnan = std::numeric_limits<float>::quiet_NaN();
        write_v_f32x4(cpu, 0, qnan, -0.0f, 5.0f, -3.0f);
        write_v_f32x4(cpu, 1, 1.5f, +0.0f, qnan, -7.0f);
        const A64Insn fminnm4s = decode_a64(0x4EA1C400u, 0x2008); // FMINNM V0.4S, V0.4S, V1.4S
        const bool ok = exec_a64_data_insn(cpu, fminnm4s);
        float out[4]{};
        read_v_f32x4(cpu, 0, out);
        const bool exact = (out[0] == 1.5f) &&
                           (std::bit_cast<uint32_t>(out[1]) == 0x80000000u) &&
                           (out[2] == 5.0f) &&
                           (out[3] == -7.0f);
        check(ok && exact, "Execute 128-bit NEON FMINNM.4S across NaN and signed-zero lanes");
    }

    std::cout << "\nResult: " << (g_failures == 0 ? "ALL PASSED" : "FAILED") << "\n";
    return g_failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 1 || (argc == 2 && std::string(argv[1]) == "--selftest")) {
        return run_selftest();
    }
    if (argc >= 2 && (std::string(argv[1]) == "-h" || std::string(argv[1]) == "--help")) {
        std::cout << "Usage:\n"
                  << "  a64-decoder --selftest\n"
                  << "  a64-decoder <hex_insn_u32> [hex_insn_u32 ...]\n";
        return 0;
    }

    uint64_t va = 0x1000;
    for (int i = 1; i < argc; ++i) {
        char* end = nullptr;
        const unsigned long val = std::strtoul(argv[i], &end, 16);
        if (!end || *end != '\0') {
            std::cerr << "Invalid hex instruction word: " << argv[i] << "\n";
            return 2;
        }
        const A64Insn insn = decode_a64(static_cast<uint32_t>(val), va);
        std::cout << "0x" << std::hex << std::setw(8) << std::setfill('0') << va
                  << ": " << std::setw(8) << insn.raw << "  "
                  << std::dec << disasm_a64(insn) << "\n";
        va += 4;
    }
    return 0;
}
