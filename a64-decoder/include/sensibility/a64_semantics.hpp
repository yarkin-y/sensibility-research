#pragma once

#include "sensibility/a64.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

#if defined(_M_X64) || defined(_M_AMD64) || defined(__x86_64__)
#define SENSIBILITY_A64_X64_SSE2 1
#include <emmintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#endif
#else
#define SENSIBILITY_A64_X64_SSE2 0
#endif

namespace sensibility::recomp {

// -----------------------------------------------------------------------------
// Low-level bit, register, and memory helpers
// -----------------------------------------------------------------------------

inline uint64_t read_gpr(const A64Cpu& cpu, uint8_t reg, bool sp_is_reg31 = false, bool sf64 = true) {
    uint64_t v = 0;
    if (reg < 31u) {
        v = cpu.x[reg];
    } else if (sp_is_reg31) {
        v = cpu.sp;
    } else {
        v = 0;
    }
    return sf64 ? v : static_cast<uint32_t>(v);
}

inline void write_gpr(A64Cpu& cpu, uint8_t reg, uint64_t val, bool sp_is_reg31 = false, bool sf64 = true) {
    const uint64_t masked = sf64 ? val : static_cast<uint64_t>(static_cast<uint32_t>(val));
    if (reg < 31u) {
        cpu.x[reg] = masked;
    } else if (sp_is_reg31) {
        cpu.sp = masked;
    }
}

template <typename T>
inline T mem_read(uint64_t addr) {
    T v{};
    std::memcpy(&v, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), sizeof(T));
    return v;
}

template <typename T>
inline void mem_write(uint64_t addr, const T& val) {
    std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), &val, sizeof(T));
}

inline uint32_t f32_to_bits(float f) {
    uint32_t b = 0;
    std::memcpy(&b, &f, 4);
    return b;
}

inline float bits_to_f32(uint32_t b) {
    float f = 0.0f;
    std::memcpy(&f, &b, 4);
    return f;
}

inline uint64_t f64_to_bits(double d) {
    uint64_t b = 0;
    std::memcpy(&b, &d, 8);
    return b;
}

inline double bits_to_f64(uint64_t b) {
    double d = 0.0;
    std::memcpy(&d, &b, 8);
    return d;
}

inline float read_s(const A64Cpu& cpu, uint8_t reg) {
    float f = 0.0f;
    std::memcpy(&f, cpu.v[reg], 4);
    return f;
}

inline double read_d(const A64Cpu& cpu, uint8_t reg) {
    double d = 0.0;
    std::memcpy(&d, cpu.v[reg], 8);
    return d;
}

inline void write_s_bits(A64Cpu& cpu, uint8_t reg, uint32_t bits) {
    std::memset(cpu.v[reg], 0, 16);
    std::memcpy(cpu.v[reg], &bits, 4);
}

inline void write_s(A64Cpu& cpu, uint8_t reg, float val) {
    std::memset(cpu.v[reg], 0, 16);
    std::memcpy(cpu.v[reg], &val, 4);
}

inline void write_d_bits(A64Cpu& cpu, uint8_t reg, uint64_t bits) {
    std::memset(cpu.v[reg], 0, 16);
    std::memcpy(cpu.v[reg], &bits, 8);
}

inline void write_d(A64Cpu& cpu, uint8_t reg, double val) {
    std::memset(cpu.v[reg], 0, 16);
    std::memcpy(cpu.v[reg], &val, 8);
}

inline void write_q(A64Cpu& cpu, uint8_t reg, uint64_t lo, uint64_t hi) {
    std::memcpy(cpu.v[reg], &lo, 8);
    std::memcpy(cpu.v[reg] + 8, &hi, 8);
}

inline uint64_t read_vec_lane_u(const A64Cpu& cpu, uint8_t reg, uint8_t esize, uint8_t lane) {
    const uint8_t off = static_cast<uint8_t>(lane * esize);
    uint64_t v = 0;
    std::memcpy(&v, cpu.v[reg] + off, esize);
    return v;
}

inline void write_vec_lane_u(A64Cpu& cpu, uint8_t reg, uint8_t esize, uint8_t lane, uint64_t val) {
    const uint8_t off = static_cast<uint8_t>(lane * esize);
    std::memcpy(cpu.v[reg] + off, &val, esize);
}

inline void clear_vec_upper64(A64Cpu& cpu, uint8_t reg, uint8_t q) {
    if (q == 0) {
        std::memset(cpu.v[reg] + 8, 0, 8);
    }
}

// -----------------------------------------------------------------------------
// Condition codes, NZCV flags, shifts, bitmasks, and integer ALU helpers
// -----------------------------------------------------------------------------

inline bool cond_holds(uint8_t cond, uint32_t nzcv) {
    const bool N = ((nzcv >> 31) & 1u) != 0;
    const bool Z = ((nzcv >> 30) & 1u) != 0;
    const bool C = ((nzcv >> 29) & 1u) != 0;
    const bool V = ((nzcv >> 28) & 1u) != 0;
    bool res = false;
    switch (cond & 0xEu) {
        case 0x0u: res = Z; break;             // EQ / NE
        case 0x2u: res = C; break;             // CS / CC
        case 0x4u: res = N; break;             // MI / PL
        case 0x6u: res = V; break;             // VS / VC
        case 0x8u: res = C && !Z; break;       // HI / LS
        case 0xAu: res = (N == V); break;      // GE / LT
        case 0xCu: res = (N == V) && !Z; break;// GT / LE
        case 0xEu: res = true; break;          // AL / NV
        default: res = true; break;
    }
    if ((cond & 1u) != 0 && (cond & 0xEu) != 0xEu) {
        res = !res;
    }
    return res;
}

inline uint64_t ones_u64(uint32_t n) {
    if (n == 0u) return 0ULL;
    if (n >= 64u) return ~0ULL;
    return (1ULL << n) - 1ULL;
}

inline uint64_t ror_bits(uint64_t x, uint32_t shift, uint32_t bits) {
    const uint64_t mask = ones_u64(bits);
    x &= mask;
    shift %= bits;
    if (shift == 0u) return x;
    return ((x >> shift) | (x << (bits - shift))) & mask;
}

inline uint64_t replicate_bits(uint64_t pattern, uint32_t esize, uint32_t total_bits) {
    uint64_t res = 0;
    for (uint32_t pos = 0; pos < total_bits; pos += esize) {
        res |= (pattern << pos);
    }
    return res & ones_u64(total_bits);
}

struct BitMaskResult {
    bool valid = false;
    uint64_t wmask = 0;
    uint64_t tmask = 0;
};

inline BitMaskResult decode_bit_masks(uint8_t immN, uint8_t imms, uint8_t immr,
                                      bool immediate, uint8_t datasize) {
    const uint32_t comb = (static_cast<uint32_t>(immN & 1u) << 6) | (~static_cast<uint32_t>(imms) & 0x3Fu);
    int len = -1;
    for (int bit = 6; bit >= 0; --bit) {
        if ((comb >> bit) & 1u) {
            len = bit;
            break;
        }
    }
    if (len < 1) return {};
    const uint32_t esize = 1u << static_cast<uint32_t>(len);
    if (datasize < esize) return {};
    const uint32_t levels = esize - 1u;
    if (immediate && (static_cast<uint32_t>(imms) & levels) == levels) {
        return {};
    }
    const uint32_t S = static_cast<uint32_t>(imms) & levels;
    const uint32_t R = static_cast<uint32_t>(immr) & levels;
    const uint32_t diff = (S - R) & levels;
    const uint64_t welem = ones_u64(S + 1u);
    const uint64_t telem = ones_u64(diff + 1u);
    BitMaskResult out;
    out.valid = true;
    out.wmask = replicate_bits(ror_bits(welem, R, esize), esize, datasize);
    out.tmask = replicate_bits(telem, esize, datasize);
    return out;
}

inline uint64_t shift_reg(uint64_t val, uint8_t shift_type, uint8_t amount, bool sf64) {
    const uint32_t bits = sf64 ? 64u : 32u;
    const uint64_t mask = ones_u64(bits);
    val &= mask;
    amount %= static_cast<uint8_t>(bits);
    if (amount == 0u) return val;
    switch (shift_type & 3u) {
        case 0u: return (val << amount) & mask;                                  // LSL
        case 1u: return val >> amount;                                           // LSR
        case 2u:                                                                 // ASR
            if (sf64) {
                return static_cast<uint64_t>(static_cast<int64_t>(val) >> amount);
            } else {
                return static_cast<uint64_t>(static_cast<uint32_t>(
                    static_cast<int32_t>(static_cast<uint32_t>(val)) >> amount));
            }
        case 3u: return ror_bits(val, amount, bits);                             // ROR
        default: return val;
    }
}

inline uint64_t extend_reg(uint64_t val, uint8_t extend_type, uint8_t shift, bool sf64) {
    uint64_t ext = val;
    switch (extend_type & 7u) {
        case 0u: ext = static_cast<uint8_t>(val); break;                         // UXTB
        case 1u: ext = static_cast<uint16_t>(val); break;                        // UXTH
        case 2u: ext = static_cast<uint32_t>(val); break;                        // UXTW
        case 3u: ext = val; break;                                               // UXTX
        case 4u: ext = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(val))); break;  // SXTB
        case 5u: ext = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(val))); break; // SXTH
        case 6u: ext = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(val))); break; // SXTW
        case 7u: ext = val; break;                                               // SXTX
        default: break;
    }
    const uint64_t mask = sf64 ? ~0ULL : 0xFFFFFFFFULL;
    return (ext << (shift & 7u)) & mask;
}

inline uint64_t add_with_carry(uint64_t x, uint64_t y, uint64_t carry_in,
                               bool sf64, uint32_t& out_nzcv) {
    const uint64_t mask = sf64 ? ~0ULL : 0xFFFFFFFFULL;
    const uint32_t sign_shift = sf64 ? 63u : 31u;
    const uint64_t a = x & mask;
    const uint64_t b = y & mask;
    const uint64_t cin = carry_in & 1ULL;

    const uint64_t s1 = (a + b) & mask;
    const bool c1 = s1 < a;
    const uint64_t res = (s1 + cin) & mask;
    const bool c2 = res < s1;

    const uint32_t N = static_cast<uint32_t>((res >> sign_shift) & 1ULL);
    const uint32_t Z = (res == 0ULL) ? 1u : 0u;
    const uint32_t C = (c1 || c2) ? 1u : 0u;
    const uint32_t V = static_cast<uint32_t>((((a ^ res) & (b ^ res)) >> sign_shift) & 1ULL);
    out_nzcv = (N << 31) | (Z << 30) | (C << 29) | (V << 28);
    return res;
}

inline int64_t sign_extend(uint64_t val, uint8_t bits) {
    const uint64_t m = 1ULL << (bits - 1u);
    val &= ones_u64(bits);
    return static_cast<int64_t>((val ^ m) - m);
}

inline uint64_t mul_high_signed(int64_t a, int64_t b) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64))
    int64_t hi = 0;
    (void)_mul128(a, b, &hi);
    return static_cast<uint64_t>(hi);
#elif defined(__SIZEOF_INT128__)
    return static_cast<uint64_t>((static_cast<__int128>(a) * static_cast<__int128>(b)) >> 64);
#else
    const uint64_t ua = static_cast<uint64_t>(a);
    const uint64_t ub = static_cast<uint64_t>(b);
    const uint64_t alo = ua & 0xFFFFFFFFULL, ahi = ua >> 32;
    const uint64_t blo = ub & 0xFFFFFFFFULL, bhi = ub >> 32;
    const uint64_t p0 = alo * blo;
    const uint64_t p1 = ahi * blo + (p0 >> 32);
    const uint64_t p2 = alo * bhi + (p1 & 0xFFFFFFFFULL);
    uint64_t hi = ahi * bhi + (p1 >> 32) + (p2 >> 32);
    if (a < 0) hi -= ub;
    if (b < 0) hi -= ua;
    return hi;
#endif
}

inline uint64_t mul_high_unsigned(uint64_t a, uint64_t b) {
#if defined(_MSC_VER) && (defined(_M_X64) || defined(_M_AMD64))
    return __umulh(a, b);
#elif defined(__SIZEOF_INT128__)
    return static_cast<uint64_t>((static_cast<unsigned __int128>(a) * static_cast<unsigned __int128>(b)) >> 64);
#else
    const uint64_t alo = a & 0xFFFFFFFFULL, ahi = a >> 32;
    const uint64_t blo = b & 0xFFFFFFFFULL, bhi = b >> 32;
    const uint64_t p0 = alo * blo;
    const uint64_t p1 = ahi * blo + (p0 >> 32);
    const uint64_t p2 = alo * bhi + (p1 & 0xFFFFFFFFULL);
    return ahi * bhi + (p1 >> 32) + (p2 >> 32);
#endif
}

// -----------------------------------------------------------------------------
// ARM IEEE-754 NaN propagation, rounding, and conversion helpers (/fp:strict safe)
// -----------------------------------------------------------------------------

constexpr uint32_t kArmDefaultNanF32 = 0x7FC00000u;
constexpr uint64_t kArmDefaultNanF64 = 0x7FF8000000000000ULL;

inline bool is_f32_nan(uint32_t b) {
    return (b & 0x7F800000u) == 0x7F800000u && (b & 0x007FFFFFu) != 0u;
}
inline bool is_f32_snan(uint32_t b) {
    return is_f32_nan(b) && ((b & 0x00400000u) == 0u);
}
inline uint32_t quiet_f32_nan(uint32_t b) {
    return b | 0x00400000u;
}

inline bool is_f64_nan(uint64_t b) {
    return (b & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL && (b & 0x000FFFFFFFFFFFFFULL) != 0ULL;
}
inline bool is_f64_snan(uint64_t b) {
    return is_f64_nan(b) && ((b & 0x0008000000000000ULL) == 0ULL);
}
inline uint64_t quiet_f64_nan(uint64_t b) {
    return b | 0x0008000000000000ULL;
}

inline float arm_nan_select_f32(float a) {
    const uint32_t ba = f32_to_bits(a);
    return bits_to_f32(is_f32_nan(ba) ? quiet_f32_nan(ba) : kArmDefaultNanF32);
}

inline float arm_nan_select_f32(float a, float b) {
    const uint32_t ba = f32_to_bits(a);
    const uint32_t bb = f32_to_bits(b);
    if (is_f32_snan(ba)) return bits_to_f32(quiet_f32_nan(ba));
    if (is_f32_snan(bb)) return bits_to_f32(quiet_f32_nan(bb));
    if (is_f32_nan(ba)) return bits_to_f32(quiet_f32_nan(ba));
    if (is_f32_nan(bb)) return bits_to_f32(quiet_f32_nan(bb));
    return bits_to_f32(kArmDefaultNanF32);
}

inline float arm_nan_select_f32(float a, float b, float c) {
    const uint32_t ba = f32_to_bits(a);
    const uint32_t bb = f32_to_bits(b);
    const uint32_t bc = f32_to_bits(c);
    if (is_f32_snan(ba)) return bits_to_f32(quiet_f32_nan(ba));
    if (is_f32_snan(bb)) return bits_to_f32(quiet_f32_nan(bb));
    if (is_f32_snan(bc)) return bits_to_f32(quiet_f32_nan(bc));
    if (is_f32_nan(ba)) return bits_to_f32(quiet_f32_nan(ba));
    if (is_f32_nan(bb)) return bits_to_f32(quiet_f32_nan(bb));
    if (is_f32_nan(bc)) return bits_to_f32(quiet_f32_nan(bc));
    return bits_to_f32(kArmDefaultNanF32);
}

inline double arm_nan_select_f64(double a) {
    const uint64_t ba = f64_to_bits(a);
    return bits_to_f64(is_f64_nan(ba) ? quiet_f64_nan(ba) : kArmDefaultNanF64);
}

inline double arm_nan_select_f64(double a, double b) {
    const uint64_t ba = f64_to_bits(a);
    const uint64_t bb = f64_to_bits(b);
    if (is_f64_snan(ba)) return bits_to_f64(quiet_f64_nan(ba));
    if (is_f64_snan(bb)) return bits_to_f64(quiet_f64_nan(bb));
    if (is_f64_nan(ba)) return bits_to_f64(quiet_f64_nan(ba));
    if (is_f64_nan(bb)) return bits_to_f64(quiet_f64_nan(bb));
    return bits_to_f64(kArmDefaultNanF64);
}

inline double arm_nan_select_f64(double a, double b, double c) {
    const uint64_t ba = f64_to_bits(a);
    const uint64_t bb = f64_to_bits(b);
    const uint64_t bc = f64_to_bits(c);
    if (is_f64_snan(ba)) return bits_to_f64(quiet_f64_nan(ba));
    if (is_f64_snan(bb)) return bits_to_f64(quiet_f64_nan(bb));
    if (is_f64_snan(bc)) return bits_to_f64(quiet_f64_nan(bc));
    if (is_f64_nan(ba)) return bits_to_f64(quiet_f64_nan(ba));
    if (is_f64_nan(bb)) return bits_to_f64(quiet_f64_nan(bb));
    if (is_f64_nan(bc)) return bits_to_f64(quiet_f64_nan(bc));
    return bits_to_f64(kArmDefaultNanF64);
}

inline float fp_fix_nan(float r, float a) {
    return is_f32_nan(f32_to_bits(r)) ? arm_nan_select_f32(a) : r;
}
inline float fp_fix_nan(float r, float a, float b) {
    return is_f32_nan(f32_to_bits(r)) ? arm_nan_select_f32(a, b) : r;
}
inline float fp_fix_nan(float r, float a, float b, float c) {
    return is_f32_nan(f32_to_bits(r)) ? arm_nan_select_f32(a, b, c) : r;
}
inline double fp_fix_nan(double r, double a) {
    return is_f64_nan(f64_to_bits(r)) ? arm_nan_select_f64(a) : r;
}
inline double fp_fix_nan(double r, double a, double b) {
    return is_f64_nan(f64_to_bits(r)) ? arm_nan_select_f64(a, b) : r;
}
inline double fp_fix_nan(double r, double a, double b, double c) {
    return is_f64_nan(f64_to_bits(r)) ? arm_nan_select_f64(a, b, c) : r;
}

inline float arm_fmin_f32(float a, float b) {
    const uint32_t ba = f32_to_bits(a), bb = f32_to_bits(b);
    if (is_f32_nan(ba) || is_f32_nan(bb)) return arm_nan_select_f32(a, b);
    if (a == 0.0f && b == 0.0f) return ((ba | bb) & 0x80000000u) ? bits_to_f32(0x80000000u) : 0.0f;
    return (a < b) ? a : b;
}

inline float arm_fmax_f32(float a, float b) {
    const uint32_t ba = f32_to_bits(a), bb = f32_to_bits(b);
    if (is_f32_nan(ba) || is_f32_nan(bb)) return arm_nan_select_f32(a, b);
    if (a == 0.0f && b == 0.0f) return ((ba & bb) & 0x80000000u) ? bits_to_f32(0x80000000u) : 0.0f;
    return (a > b) ? a : b;
}

inline float arm_fminnm_f32(float a, float b) {
    const uint32_t ba = f32_to_bits(a), bb = f32_to_bits(b);
    if (is_f32_snan(ba) || is_f32_snan(bb)) return arm_nan_select_f32(a, b);
    if (is_f32_nan(ba) && is_f32_nan(bb)) return arm_nan_select_f32(a, b);
    if (is_f32_nan(ba)) return b;
    if (is_f32_nan(bb)) return a;
    if (a == 0.0f && b == 0.0f) return ((ba | bb) & 0x80000000u) ? bits_to_f32(0x80000000u) : 0.0f;
    return (a < b) ? a : b;
}

inline float arm_fmaxnm_f32(float a, float b) {
    const uint32_t ba = f32_to_bits(a), bb = f32_to_bits(b);
    if (is_f32_snan(ba) || is_f32_snan(bb)) return arm_nan_select_f32(a, b);
    if (is_f32_nan(ba) && is_f32_nan(bb)) return arm_nan_select_f32(a, b);
    if (is_f32_nan(ba)) return b;
    if (is_f32_nan(bb)) return a;
    if (a == 0.0f && b == 0.0f) return ((ba & bb) & 0x80000000u) ? bits_to_f32(0x80000000u) : 0.0f;
    return (a > b) ? a : b;
}

inline double arm_fmin_f64(double a, double b) {
    const uint64_t ba = f64_to_bits(a), bb = f64_to_bits(b);
    if (is_f64_nan(ba) || is_f64_nan(bb)) return arm_nan_select_f64(a, b);
    if (a == 0.0 && b == 0.0) return ((ba | bb) & 0x8000000000000000ULL) ? bits_to_f64(0x8000000000000000ULL) : 0.0;
    return (a < b) ? a : b;
}

inline double arm_fmax_f64(double a, double b) {
    const uint64_t ba = f64_to_bits(a), bb = f64_to_bits(b);
    if (is_f64_nan(ba) || is_f64_nan(bb)) return arm_nan_select_f64(a, b);
    if (a == 0.0 && b == 0.0) return ((ba & bb) & 0x8000000000000000ULL) ? bits_to_f64(0x8000000000000000ULL) : 0.0;
    return (a > b) ? a : b;
}

inline double arm_fminnm_f64(double a, double b) {
    const uint64_t ba = f64_to_bits(a), bb = f64_to_bits(b);
    if (is_f64_snan(ba) || is_f64_snan(bb)) return arm_nan_select_f64(a, b);
    if (is_f64_nan(ba) && is_f64_nan(bb)) return arm_nan_select_f64(a, b);
    if (is_f64_nan(ba)) return b;
    if (is_f64_nan(bb)) return a;
    if (a == 0.0 && b == 0.0) return ((ba | bb) & 0x8000000000000000ULL) ? bits_to_f64(0x8000000000000000ULL) : 0.0;
    return (a < b) ? a : b;
}

inline double arm_fmaxnm_f64(double a, double b) {
    const uint64_t ba = f64_to_bits(a), bb = f64_to_bits(b);
    if (is_f64_snan(ba) || is_f64_snan(bb)) return arm_nan_select_f64(a, b);
    if (is_f64_nan(ba) && is_f64_nan(bb)) return arm_nan_select_f64(a, b);
    if (is_f64_nan(ba)) return b;
    if (is_f64_nan(bb)) return a;
    if (a == 0.0 && b == 0.0) return ((ba & bb) & 0x8000000000000000ULL) ? bits_to_f64(0x8000000000000000ULL) : 0.0;
    return (a > b) ? a : b;
}

// Rounding modes: 0=N (ties to even), 1=P (+inf), 2=M (-inf), 3=Z (toward 0), 4=A (ties away), 6=X/I
inline float arm_frint_f32(float x, uint8_t rmode) {
    const uint32_t b = f32_to_bits(x);
    if (is_f32_nan(b)) return arm_nan_select_f32(x);
    float r = x;
    switch (rmode) {
        case 0u:
        case 6u:
        case 7u: { // round to nearest ties to even (preserving signed 0)
            const float a = std::fabs(x);
            if (a >= 8388608.0f) return x;
            r = std::trunc(x);
            const float diff = a - std::fabs(r);
            const int64_t ir = static_cast<int64_t>(r);
            if (diff > 0.5f || (diff == 0.5f && (ir & 1LL) != 0)) {
                r += (std::signbit(x) ? -1.0f : 1.0f);
            }
            if (r == 0.0f && (b & 0x80000000u)) r = bits_to_f32(0x80000000u);
            break;
        }
        case 1u: r = std::ceil(x); break;
        case 2u: r = std::floor(x); break;
        case 3u: r = std::trunc(x); break;
        case 4u: r = std::round(x); break;
        default: r = std::nearbyint(x); break;
    }
    return r;
}

inline double arm_frint_f64(double x, uint8_t rmode) {
    const uint64_t b = f64_to_bits(x);
    if (is_f64_nan(b)) return arm_nan_select_f64(x);
    double r = x;
    switch (rmode) {
        case 0u:
        case 6u:
        case 7u: {
            const double a = std::fabs(x);
            if (a >= 4503599627370496.0) return x;
            r = std::trunc(x);
            const double diff = a - std::fabs(r);
            const int64_t ir = static_cast<int64_t>(r);
            if (diff > 0.5 || (diff == 0.5 && (ir & 1LL) != 0)) {
                r += (std::signbit(x) ? -1.0 : 1.0);
            }
            if (r == 0.0 && (b & 0x8000000000000000ULL)) r = bits_to_f64(0x8000000000000000ULL);
            break;
        }
        case 1u: r = std::ceil(x); break;
        case 2u: r = std::floor(x); break;
        case 3u: r = std::trunc(x); break;
        case 4u: r = std::round(x); break;
        default: r = std::nearbyint(x); break;
    }
    return r;
}

// Saturating float -> integer conversions
inline uint64_t arm_f32_to_int(float x, uint8_t rmode, bool is_signed, bool sf64) {
    if (is_f32_nan(f32_to_bits(x))) return 0ULL;
    const double r = static_cast<double>(arm_frint_f32(x, rmode));
    if (is_signed) {
        if (sf64) {
            if (r >= 9223372036854775808.0) return static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
            if (r <= -9223372036854775808.0) return static_cast<uint64_t>((std::numeric_limits<int64_t>::min)());
            return static_cast<uint64_t>(static_cast<int64_t>(r));
        } else {
            if (r >= 2147483647.0) return static_cast<uint32_t>((std::numeric_limits<int32_t>::max)());
            if (r <= -2147483648.0) return static_cast<uint32_t>((std::numeric_limits<int32_t>::min)());
            return static_cast<uint32_t>(static_cast<int32_t>(r));
        }
    } else {
        if (r <= 0.0) return 0ULL;
        if (sf64) {
            if (r >= 18446744073709551616.0) return (std::numeric_limits<uint64_t>::max)();
            if (r >= 9223372036854775808.0) {
                return static_cast<uint64_t>(static_cast<int64_t>(r - 9223372036854775808.0)) + (1ULL << 63);
            }
            return static_cast<uint64_t>(r);
        } else {
            if (r >= 4294967295.0) return static_cast<uint64_t>((std::numeric_limits<uint32_t>::max)());
            return static_cast<uint64_t>(static_cast<uint32_t>(r));
        }
    }
}

inline uint64_t arm_f64_to_int(double x, uint8_t rmode, bool is_signed, bool sf64) {
    if (is_f64_nan(f64_to_bits(x))) return 0ULL;
    const double r = arm_frint_f64(x, rmode);
    if (is_signed) {
        if (sf64) {
            if (r >= 9223372036854775808.0) return static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
            if (r <= -9223372036854775808.0) return static_cast<uint64_t>((std::numeric_limits<int64_t>::min)());
            return static_cast<uint64_t>(static_cast<int64_t>(r));
        } else {
            if (r >= 2147483647.0) return static_cast<uint32_t>((std::numeric_limits<int32_t>::max)());
            if (r <= -2147483648.0) return static_cast<uint32_t>((std::numeric_limits<int32_t>::min)());
            return static_cast<uint32_t>(static_cast<int32_t>(r));
        }
    } else {
        if (r <= 0.0) return 0ULL;
        if (sf64) {
            if (r >= 18446744073709551616.0) return (std::numeric_limits<uint64_t>::max)();
            if (r >= 9223372036854775808.0) {
                return static_cast<uint64_t>(static_cast<int64_t>(r - 9223372036854775808.0)) + (1ULL << 63);
            }
            return static_cast<uint64_t>(r);
        } else {
            if (r >= 4294967295.0) return static_cast<uint64_t>((std::numeric_limits<uint32_t>::max)());
            return static_cast<uint64_t>(static_cast<uint32_t>(r));
        }
    }
}

// Single-rounding integer -> float conversions (sticky-bit halving trick for 64-bit)
inline float u64_to_f32_single_round(uint64_t u) {
    if ((u >> 63) == 0ULL) {
        return static_cast<float>(static_cast<int64_t>(u));
    }
    const uint64_t halved = (u >> 1) | (u & 1ULL);
    return static_cast<float>(static_cast<int64_t>(halved)) * 2.0f;
}

inline float i64_to_f32_single_round(int64_t s) {
    if (s == (std::numeric_limits<int64_t>::min)()) {
        return -9223372036854775808.0f;
    }
    const bool neg = (s < 0);
    const uint64_t mag = neg ? static_cast<uint64_t>(-s) : static_cast<uint64_t>(s);
    const float r = u64_to_f32_single_round(mag);
    return neg ? -r : r;
}

inline double u64_to_f64_single_round(uint64_t u) {
    if ((u >> 63) == 0ULL) {
        return static_cast<double>(static_cast<int64_t>(u));
    }
    const uint64_t halved = (u >> 1) | (u & 1ULL);
    return static_cast<double>(static_cast<int64_t>(halved)) * 2.0;
}

// VFP8 immediate expansion (1-bit sign, 3-bit exp inverted+bias, 4-bit mantissa)
inline uint32_t fp8_imm_to_f32_bits(uint8_t imm8) {
    const uint32_t sign = (static_cast<uint32_t>(imm8) & 0x80u) << 24;
    const uint32_t b6 = (imm8 >> 6) & 1u;
    const uint32_t exp_low = (imm8 >> 4) & 3u;
    const uint32_t frac = imm8 & 0xFu;
    const uint32_t exp = ((b6 ^ 1u) << 7) | (b6 ? 0x7Cu : 0u) | exp_low;
    return sign | (exp << 23) | (frac << 19);
}

inline uint64_t fp8_imm_to_f64_bits(uint8_t imm8) {
    const uint64_t sign = (static_cast<uint64_t>(imm8) & 0x80ULL) << 56;
    const uint64_t b6 = (imm8 >> 6) & 1u;
    const uint64_t exp_low = (imm8 >> 4) & 3u;
    const uint64_t frac = imm8 & 0xFu;
    const uint64_t exp = ((b6 ^ 1ULL) << 10) | (b6 ? 0x3FCULL : 0ULL) | exp_low;
    return sign | (exp << 52) | (frac << 48);
}

inline uint64_t advsimd_expand_imm(uint8_t op, uint8_t cmode, uint8_t imm8) {
    uint64_t res = 0;
    const uint8_t cm_hi = cmode & 0xEu;
    if (cm_hi == 0x0u || cm_hi == 0x2u || cm_hi == 0x4u || cm_hi == 0x6u) {
        const uint32_t shift = static_cast<uint32_t>(cmode >> 1) * 8u;
        const uint32_t val = static_cast<uint32_t>(imm8) << shift;
        res = static_cast<uint64_t>(val) | (static_cast<uint64_t>(val) << 32);
    } else if (cm_hi == 0x8u || cm_hi == 0xAu) {
        const uint32_t shift = (cmode & 2u) ? 8u : 0u;
        const uint64_t val = static_cast<uint64_t>(static_cast<uint16_t>(static_cast<uint32_t>(imm8) << shift));
        res = val | (val << 16) | (val << 32) | (val << 48);
    } else if (cm_hi == 0xCu) {
        const uint32_t shift = (cmode & 1u) ? 16u : 8u;
        const uint32_t fill = (cmode & 1u) ? 0xFFFFu : 0xFFu;
        const uint32_t val = (static_cast<uint32_t>(imm8) << shift) | fill;
        res = static_cast<uint64_t>(val) | (static_cast<uint64_t>(val) << 32);
    } else if (cm_hi == 0xEu) {
        if ((cmode & 1u) == 0u) {
            if (op == 0u) {
                for (int b = 0; b < 8; ++b) res |= (static_cast<uint64_t>(imm8) << (b * 8));
            } else {
                for (int b = 0; b < 8; ++b) {
                    if ((imm8 >> b) & 1u) res |= (0xFFULL << (b * 8));
                }
            }
        } else {
            if (op == 0u) {
                const uint32_t fb = fp8_imm_to_f32_bits(imm8);
                res = static_cast<uint64_t>(fb) | (static_cast<uint64_t>(fb) << 32);
            } else {
                res = fp8_imm_to_f64_bits(imm8);
            }
        }
    }
    return res;
}

inline float fp16_to_f32(uint16_t h) {
    const uint32_t sign = (static_cast<uint32_t>(h) & 0x8000u) << 16;
    const uint32_t exp = (h >> 10) & 0x1Fu;
    uint32_t frac = h & 0x3FFu;
    if (exp == 0u) {
        if (frac == 0u) return bits_to_f32(sign);
        int e = -14;
        while ((frac & 0x400u) == 0u) { frac <<= 1; --e; }
        frac &= 0x3FFu;
        return bits_to_f32(sign | (static_cast<uint32_t>(e + 127) << 23) | (frac << 13));
    }
    if (exp == 0x1Fu) {
        if (frac == 0u) return bits_to_f32(sign | 0x7F800000u);
        return bits_to_f32(sign | 0x7FC00000u | (frac << 13));
    }
    return bits_to_f32(sign | ((exp + 112u) << 23) | (frac << 13));
}

inline uint16_t f32_to_fp16(float f) {
    const uint32_t b = f32_to_bits(f);
    const uint16_t sign = static_cast<uint16_t>((b >> 16) & 0x8000u);
    const int exp = static_cast<int>((b >> 23) & 0xFFu) - 127;
    uint32_t frac = b & 0x7FFFFFu;
    if (((b >> 23) & 0xFFu) == 0xFFu) {
        if (frac == 0u) return static_cast<uint16_t>(sign | 0x7C00u);
        return static_cast<uint16_t>(sign | 0x7E00u | static_cast<uint16_t>(frac >> 13));
    }
    if (exp > 15) return static_cast<uint16_t>(sign | 0x7C00u);
    if (exp >= -14) {
        frac += 0x1000u + ((frac >> 13) & 1u);
        int e16 = exp + 15;
        if (frac & 0x800000u) { frac = 0; ++e16; }
        if (e16 >= 31) return static_cast<uint16_t>(sign | 0x7C00u);
        return static_cast<uint16_t>(sign | (static_cast<uint16_t>(e16) << 10) | static_cast<uint16_t>(frac >> 13));
    }
    if (exp < -25) return sign;
    const uint32_t mant = 0x800000u | frac;
    const int rshift = -14 - exp + 13;
    const uint32_t rem_mask = (1u << rshift) - 1u;
    uint32_t half_m = mant >> rshift;
    const uint32_t rem = mant & rem_mask;
    const uint32_t half = 1u << (rshift - 1);
    if (rem > half || (rem == half && (half_m & 1u))) ++half_m;
    return static_cast<uint16_t>(sign | static_cast<uint16_t>(half_m));
}

// -----------------------------------------------------------------------------
// Semantic execution primitives callable directly from lifted C++ and interpreter
// -----------------------------------------------------------------------------

inline void sem_mov_wide(A64Cpu& c, A64Op op, uint8_t rd, uint16_t imm16, uint8_t hw, bool sf64) {
    const uint64_t shifted = static_cast<uint64_t>(imm16) << (hw * 16u);
    uint64_t res = 0;
    if (op == A64Op::Movz) {
        res = shifted;
    } else if (op == A64Op::Movn) {
        res = ~shifted;
    } else {
        const uint64_t mask = ~(0xFFFFULL << (hw * 16u));
        res = (read_gpr(c, rd, false, sf64) & mask) | shifted;
    }
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_add_sub_imm(A64Cpu& c, bool is_sub, bool setflags, bool sf64,
                            uint8_t rd, uint8_t rn, uint64_t imm12_shifted) {
    const uint64_t lhs = read_gpr(c, rn, true, sf64);
    const uint64_t rhs = is_sub ? ~imm12_shifted : imm12_shifted;
    uint32_t new_nzcv = c.nzcv;
    const uint64_t res = add_with_carry(lhs, rhs, is_sub ? 1ULL : 0ULL, sf64, new_nzcv);
    if (setflags) {
        c.nzcv = new_nzcv;
    }
    write_gpr(c, rd, res, !setflags, sf64);
}

inline void sem_add_sub_reg(A64Cpu& c, bool is_sub, bool setflags, bool sf64,
                            uint8_t rd, uint8_t rn, uint8_t rm, uint8_t stype, uint8_t samt) {
    const uint64_t lhs = read_gpr(c, rn, false, sf64);
    const uint64_t rhs_s = shift_reg(read_gpr(c, rm, false, sf64), stype, samt, sf64);
    const uint64_t rhs = is_sub ? ~rhs_s : rhs_s;
    uint32_t new_nzcv = c.nzcv;
    const uint64_t res = add_with_carry(lhs, rhs, is_sub ? 1ULL : 0ULL, sf64, new_nzcv);
    if (setflags) c.nzcv = new_nzcv;
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_add_sub_ext(A64Cpu& c, bool is_sub, bool setflags, bool sf64,
                            uint8_t rd, uint8_t rn, uint8_t rm, uint8_t ext, uint8_t samt) {
    const uint64_t lhs = read_gpr(c, rn, true, sf64);
    const uint64_t rhs_e = extend_reg(read_gpr(c, rm, false, sf64), ext, samt, sf64);
    const uint64_t rhs = is_sub ? ~rhs_e : rhs_e;
    uint32_t new_nzcv = c.nzcv;
    const uint64_t res = add_with_carry(lhs, rhs, is_sub ? 1ULL : 0ULL, sf64, new_nzcv);
    if (setflags) c.nzcv = new_nzcv;
    write_gpr(c, rd, res, !setflags, sf64);
}

inline void sem_adc_sbc(A64Cpu& c, bool is_sub, bool setflags, bool sf64,
                        uint8_t rd, uint8_t rn, uint8_t rm) {
    const uint64_t lhs = read_gpr(c, rn, false, sf64);
    const uint64_t rhs0 = read_gpr(c, rm, false, sf64);
    const uint64_t rhs = is_sub ? ~rhs0 : rhs0;
    const uint64_t cin = (c.nzcv >> 29) & 1ULL;
    uint32_t new_nzcv = c.nzcv;
    const uint64_t res = add_with_carry(lhs, rhs, cin, sf64, new_nzcv);
    if (setflags) c.nzcv = new_nzcv;
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_logical_imm(A64Cpu& c, A64Op op, bool sf64, uint8_t rd, uint8_t rn, uint64_t imm) {
    const uint64_t lhs = read_gpr(c, rn, false, sf64);
    const uint64_t mask = sf64 ? ~0ULL : 0xFFFFFFFFULL;
    uint64_t res = 0;
    bool setflags = false;
    switch (op) {
        case A64Op::AndImm: res = lhs & imm; break;
        case A64Op::OrrImm: res = lhs | imm; break;
        case A64Op::EorImm: res = lhs ^ imm; break;
        case A64Op::AndsImm: res = lhs & imm; setflags = true; break;
        default: break;
    }
    res &= mask;
    if (setflags) {
        const uint32_t N = static_cast<uint32_t>((res >> (sf64 ? 63u : 31u)) & 1ULL);
        const uint32_t Z = (res == 0ULL) ? 1u : 0u;
        c.nzcv = (N << 31) | (Z << 30);
    }
    write_gpr(c, rd, res, !setflags, sf64);
}

inline void sem_logical_reg(A64Cpu& c, A64Op op, bool sf64, uint8_t rd, uint8_t rn, uint8_t rm,
                            uint8_t stype, uint8_t samt) {
    const uint64_t lhs = read_gpr(c, rn, false, sf64);
    const uint64_t rhs = shift_reg(read_gpr(c, rm, false, sf64), stype, samt, sf64);
    const uint64_t mask = sf64 ? ~0ULL : 0xFFFFFFFFULL;
    uint64_t res = 0;
    bool setflags = false;
    switch (op) {
        case A64Op::AndReg: res = lhs & rhs; break;
        case A64Op::BicReg: res = lhs & ~rhs; break;
        case A64Op::OrrReg: res = lhs | rhs; break;
        case A64Op::OrnReg: res = lhs | ~rhs; break;
        case A64Op::EorReg: res = lhs ^ rhs; break;
        case A64Op::EonReg: res = lhs ^ ~rhs; break;
        case A64Op::AndsReg: res = lhs & rhs; setflags = true; break;
        case A64Op::BicsReg: res = lhs & ~rhs; setflags = true; break;
        default: break;
    }
    res &= mask;
    if (setflags) {
        const uint32_t N = static_cast<uint32_t>((res >> (sf64 ? 63u : 31u)) & 1ULL);
        const uint32_t Z = (res == 0ULL) ? 1u : 0u;
        c.nzcv = (N << 31) | (Z << 30);
    }
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_bitfield(A64Cpu& c, A64Op op, bool sf64, uint8_t rd, uint8_t rn,
                         uint8_t immN, uint8_t immr, uint8_t imms) {
    const uint8_t bits = sf64 ? 64u : 32u;
    const auto bm = decode_bit_masks(immN, imms, immr, false, bits);
    if (!bm.valid) return;
    const uint64_t src = read_gpr(c, rn, false, sf64);
    const uint64_t dst = (op == A64Op::Bfm) ? read_gpr(c, rd, false, sf64) : 0ULL;
    const uint64_t rsrc = ror_bits(src, immr, bits);
    const uint64_t bot = (dst & ~bm.wmask) | (rsrc & bm.wmask);
    uint64_t top = 0;
    if (op == A64Op::Sbfm) {
        const bool sbit = ((src >> (imms & (bits - 1u))) & 1ULL) != 0ULL;
        top = sbit ? ones_u64(bits) : 0ULL;
    } else if (op == A64Op::Bfm) {
        top = dst;
    }
    const uint64_t res = (top & ~bm.tmask) | (bot & bm.tmask);
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_extr(A64Cpu& c, bool sf64, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t lsb) {
    const uint8_t bits = sf64 ? 64u : 32u;
    const uint64_t mask = ones_u64(bits);
    const uint64_t hi = read_gpr(c, rn, false, sf64) & mask;
    const uint64_t lo = read_gpr(c, rm, false, sf64) & mask;
    uint64_t res = lo;
    if (lsb > 0u && lsb < bits) {
        res = ((lo >> lsb) | (hi << (bits - lsb))) & mask;
    }
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_ccmp(A64Cpu& c, bool is_cmn, bool is_imm, bool sf64,
                     uint8_t rn, uint8_t rm_or_imm5, uint8_t nzcv_imm, uint8_t cond) {
    if (!cond_holds(cond, c.nzcv)) {
        c.nzcv = static_cast<uint32_t>(nzcv_imm & 0xFu) << 28;
        return;
    }
    const uint64_t lhs = read_gpr(c, rn, false, sf64);
    const uint64_t rhs0 = is_imm ? static_cast<uint64_t>(rm_or_imm5) : read_gpr(c, rm_or_imm5, false, sf64);
    const uint64_t rhs = is_cmn ? rhs0 : ~rhs0;
    uint32_t new_nzcv = 0;
    (void)add_with_carry(lhs, rhs, is_cmn ? 0ULL : 1ULL, sf64, new_nzcv);
    c.nzcv = new_nzcv;
}

inline void sem_csel(A64Cpu& c, A64Op op, bool sf64, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t cond) {
    uint64_t res = 0;
    if (cond_holds(cond, c.nzcv)) {
        res = read_gpr(c, rn, false, sf64);
    } else {
        const uint64_t mval = read_gpr(c, rm, false, sf64);
        switch (op) {
            case A64Op::Csel:  res = mval; break;
            case A64Op::Csinc: res = mval + 1ULL; break;
            case A64Op::Csinv: res = ~mval; break;
            case A64Op::Csneg: res = (~mval) + 1ULL; break;
            default: break;
        }
    }
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_int_1src(A64Cpu& c, A64Op op, bool sf64, uint8_t rd, uint8_t rn) {
    const uint64_t x = read_gpr(c, rn, false, sf64);
    uint64_t res = 0;
    switch (op) {
        case A64Op::Rbit: {
            const uint8_t bits = sf64 ? 64u : 32u;
            for (uint8_t i = 0; i < bits; ++i) {
                if ((x >> i) & 1ULL) res |= (1ULL << (bits - 1u - i));
            }
            break;
        }
        case A64Op::Rev16: {
            const uint8_t bytes = sf64 ? 8u : 4u;
            for (uint8_t i = 0; i < bytes; i += 2u) {
                const uint64_t b0 = (x >> (i * 8u)) & 0xFFULL;
                const uint64_t b1 = (x >> ((i + 1u) * 8u)) & 0xFFULL;
                res |= (b0 << ((i + 1u) * 8u)) | (b1 << (i * 8u));
            }
            break;
        }
        case A64Op::Rev32: {
            const uint32_t lo = static_cast<uint32_t>(x);
            const uint32_t b_lo = ((lo & 0xFFu) << 24) | ((lo & 0xFF00u) << 8) | ((lo >> 8) & 0xFF00u) | ((lo >> 24) & 0xFFu);
            res = b_lo;
            if (sf64) {
                const uint32_t hi = static_cast<uint32_t>(x >> 32);
                const uint32_t b_hi = ((hi & 0xFFu) << 24) | ((hi & 0xFF00u) << 8) | ((hi >> 8) & 0xFF00u) | ((hi >> 24) & 0xFFu);
                res |= (static_cast<uint64_t>(b_hi) << 32);
            }
            break;
        }
        case A64Op::Rev64: {
            for (uint8_t i = 0; i < 8u; ++i) {
                res |= (((x >> (i * 8u)) & 0xFFULL) << ((7u - i) * 8u));
            }
            break;
        }
        case A64Op::Clz: {
            if (sf64) res = static_cast<uint64_t>(std::countl_zero(x));
            else res = static_cast<uint64_t>(std::countl_zero(static_cast<uint32_t>(x)));
            break;
        }
        case A64Op::Cls: {
            if (sf64) {
                const uint64_t top = (x >> 63) & 1ULL;
                const uint64_t flipped = (top ? ~x : x) << 1;
                res = static_cast<uint64_t>(std::min<int>(63, std::countl_zero(flipped | 1ULL)));
            } else {
                const uint32_t w = static_cast<uint32_t>(x);
                const uint32_t top = (w >> 31) & 1u;
                const uint32_t flipped = (top ? ~w : w) << 1;
                res = static_cast<uint64_t>(std::min<int>(31, std::countl_zero(flipped | 1u)));
            }
            break;
        }
        default: break;
    }
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_int_2src(A64Cpu& c, A64Op op, bool sf64, uint8_t rd, uint8_t rn, uint8_t rm) {
    const uint64_t n = read_gpr(c, rn, false, sf64);
    const uint64_t m = read_gpr(c, rm, false, sf64);
    uint64_t res = 0;
    switch (op) {
        case A64Op::Lslv: res = shift_reg(n, 0u, static_cast<uint8_t>(m), sf64); break;
        case A64Op::Lsrv: res = shift_reg(n, 1u, static_cast<uint8_t>(m), sf64); break;
        case A64Op::Asrv: res = shift_reg(n, 2u, static_cast<uint8_t>(m), sf64); break;
        case A64Op::Rorv: res = shift_reg(n, 3u, static_cast<uint8_t>(m), sf64); break;
        case A64Op::Udiv:
            if (m == 0ULL) res = 0ULL;
            else if (sf64) res = n / m;
            else res = static_cast<uint32_t>(n) / static_cast<uint32_t>(m);
            break;
        case A64Op::Sdiv:
            if (m == 0ULL) res = 0ULL;
            else if (sf64) {
                const int64_t sn = static_cast<int64_t>(n);
                const int64_t sm = static_cast<int64_t>(m);
                res = (sn == (std::numeric_limits<int64_t>::min)() && sm == -1LL)
                    ? static_cast<uint64_t>(sn)
                    : static_cast<uint64_t>(sn / sm);
            } else {
                const int32_t sn = static_cast<int32_t>(static_cast<uint32_t>(n));
                const int32_t sm = static_cast<int32_t>(static_cast<uint32_t>(m));
                res = (sn == (std::numeric_limits<int32_t>::min)() && sm == -1)
                    ? static_cast<uint32_t>(sn)
                    : static_cast<uint32_t>(sn / sm);
            }
            break;
        default: break;
    }
    write_gpr(c, rd, res, false, sf64);
}

inline void sem_int_3src(A64Cpu& c, A64Op op, bool sf64, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t ra) {
    const uint64_t n = read_gpr(c, rn, false, sf64);
    const uint64_t m = read_gpr(c, rm, false, sf64);
    const uint64_t a = read_gpr(c, ra, false, true);
    uint64_t res = 0;
    switch (op) {
        case A64Op::Madd: res = a + n * m; break;
        case A64Op::Msub: res = a - n * m; break;
        case A64Op::Smaddl: {
            const int64_t prod = static_cast<int64_t>(static_cast<int32_t>(n)) * static_cast<int64_t>(static_cast<int32_t>(m));
            res = a + static_cast<uint64_t>(prod);
            sf64 = true;
            break;
        }
        case A64Op::Smsubl: {
            const int64_t prod = static_cast<int64_t>(static_cast<int32_t>(n)) * static_cast<int64_t>(static_cast<int32_t>(m));
            res = a - static_cast<uint64_t>(prod);
            sf64 = true;
            break;
        }
        case A64Op::Umaddl: {
            const uint64_t prod = static_cast<uint64_t>(static_cast<uint32_t>(n)) * static_cast<uint64_t>(static_cast<uint32_t>(m));
            res = a + prod;
            sf64 = true;
            break;
        }
        case A64Op::Umsubl: {
            const uint64_t prod = static_cast<uint64_t>(static_cast<uint32_t>(n)) * static_cast<uint64_t>(static_cast<uint32_t>(m));
            res = a - prod;
            sf64 = true;
            break;
        }
        case A64Op::Smulh:
            res = mul_high_signed(static_cast<int64_t>(n), static_cast<int64_t>(m));
            sf64 = true;
            break;
        case A64Op::Umulh:
            res = mul_high_unsigned(n, m);
            sf64 = true;
            break;
        default: break;
    }
    write_gpr(c, rd, res, false, sf64);
}

// -----------------------------------------------------------------------------
// Load / Store & Structure memory primitives
// -----------------------------------------------------------------------------

inline uint64_t compute_ea_offset(A64Cpu& c, uint8_t rn, uint8_t rm, uint8_t ext, uint8_t shift,
                                  int64_t imm, bool is_reg_offset, bool writeback, bool post_index) {
    const uint64_t base = read_gpr(c, rn, true, true);
    uint64_t off = 0;
    if (is_reg_offset) {
        off = extend_reg(read_gpr(c, rm, false, true), ext, shift, true);
    } else {
        off = static_cast<uint64_t>(imm);
    }
    const uint64_t eff = post_index ? base : (base + off);
    if (writeback) {
        write_gpr(c, rn, base + off, true, true);
    }
    return eff;
}

inline void sem_ldr_gpr(A64Cpu& c, uint8_t rt, uint64_t addr, uint8_t esize, bool is_signed, bool sf64) {
    uint64_t val = 0;
    if (esize == 1u) {
        const uint8_t b = mem_read<uint8_t>(addr);
        val = is_signed ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(b))) : b;
    } else if (esize == 2u) {
        const uint16_t h = mem_read<uint16_t>(addr);
        val = is_signed ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(h))) : h;
    } else if (esize == 4u) {
        const uint32_t w = mem_read<uint32_t>(addr);
        val = is_signed ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(w))) : w;
    } else {
        val = mem_read<uint64_t>(addr);
    }
    write_gpr(c, rt, val, false, sf64);
}

inline void sem_str_gpr(const A64Cpu& c, uint8_t rt, uint64_t addr, uint8_t esize) {
    const uint64_t v = read_gpr(c, rt, false, true);
    if (esize == 1u) mem_write<uint8_t>(addr, static_cast<uint8_t>(v));
    else if (esize == 2u) mem_write<uint16_t>(addr, static_cast<uint16_t>(v));
    else if (esize == 4u) mem_write<uint32_t>(addr, static_cast<uint32_t>(v));
    else mem_write<uint64_t>(addr, v);
}

inline void sem_ldr_fp(A64Cpu& c, uint8_t rt, uint64_t addr, uint8_t esize) {
    std::memset(c.v[rt], 0, 16);
    std::memcpy(c.v[rt], reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), esize);
}

inline void sem_str_fp(const A64Cpu& c, uint8_t rt, uint64_t addr, uint8_t esize) {
    std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), c.v[rt], esize);
}

inline void sem_ldp_gpr(A64Cpu& c, uint8_t rt, uint8_t rt2, uint64_t addr, uint8_t esize, bool is_signed) {
    sem_ldr_gpr(c, rt, addr, esize, is_signed, esize == 8u || is_signed);
    sem_ldr_gpr(c, rt2, addr + esize, esize, is_signed, esize == 8u || is_signed);
}

inline void sem_stp_gpr(const A64Cpu& c, uint8_t rt, uint8_t rt2, uint64_t addr, uint8_t esize) {
    sem_str_gpr(c, rt, addr, esize);
    sem_str_gpr(c, rt2, addr + esize, esize);
}

inline void sem_ldp_fp(A64Cpu& c, uint8_t rt, uint8_t rt2, uint64_t addr, uint8_t esize) {
    sem_ldr_fp(c, rt, addr, esize);
    sem_ldr_fp(c, rt2, addr + esize, esize);
}

inline void sem_stp_fp(const A64Cpu& c, uint8_t rt, uint8_t rt2, uint64_t addr, uint8_t esize) {
    sem_str_fp(c, rt, addr, esize);
    sem_str_fp(c, rt2, addr + esize, esize);
}

inline void sem_ld1_mult(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t rcount,
                         uint8_t q, bool post_index, uint64_t imm_off) {
    uint64_t addr = read_gpr(c, rn, true, true);
#if SENSIBILITY_A64_X64_SSE2
    if (q != 0u) {
        for (uint8_t r = 0; r < rcount; ++r) {
            const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
            const __m128i vec = _mm_loadu_si128(reinterpret_cast<const __m128i*>(static_cast<uintptr_t>(addr)));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[reg]), vec);
            addr += 16u;
        }
    } else
#endif
    {
        const uint8_t bytes_per_reg = q ? 16u : 8u;
        for (uint8_t r = 0; r < rcount; ++r) {
            const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
            std::memset(c.v[reg], 0, 16);
            std::memcpy(c.v[reg], reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), bytes_per_reg);
            addr += bytes_per_reg;
        }
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : imm_off;
        write_gpr(c, rn, read_gpr(c, rn, true, true) + step, true, true);
    }
}

inline void sem_st1_mult(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t rcount,
                         uint8_t q, bool post_index, uint64_t imm_off) {
    uint64_t addr = read_gpr(c, rn, true, true);
#if SENSIBILITY_A64_X64_SSE2
    if (q != 0u) {
        for (uint8_t r = 0; r < rcount; ++r) {
            const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
            const __m128i vec = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[reg]));
            _mm_storeu_si128(reinterpret_cast<__m128i*>(static_cast<uintptr_t>(addr)), vec);
            addr += 16u;
        }
    } else
#endif
    {
        const uint8_t bytes_per_reg = q ? 16u : 8u;
        for (uint8_t r = 0; r < rcount; ++r) {
            const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), c.v[reg], bytes_per_reg);
            addr += bytes_per_reg;
        }
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : imm_off;
        write_gpr(c, rn, read_gpr(c, rn, true, true) + step, true, true);
    }
}

inline void sem_ldn_mult(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t rcount,
                         uint8_t esize, uint8_t q, bool post_index, uint64_t imm_off) {
    uint64_t addr = read_gpr(c, rn, true, true);
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    std::array<std::array<uint8_t, 16>, 4> out{};
    for (uint8_t l = 0; l < lanes; ++l) {
        for (uint8_t r = 0; r < rcount; ++r) {
            std::memcpy(out[r].data() + l * esize,
                        reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), esize);
            addr += esize;
        }
    }
    for (uint8_t r = 0; r < rcount; ++r) {
        const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
        std::memcpy(c.v[reg], out[r].data(), 16);
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : imm_off;
        write_gpr(c, rn, read_gpr(c, rn, true, true) + step, true, true);
    }
}

inline void sem_stn_mult(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t rcount,
                         uint8_t esize, uint8_t q, bool post_index, uint64_t imm_off) {
    uint64_t addr = read_gpr(c, rn, true, true);
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    for (uint8_t l = 0; l < lanes; ++l) {
        for (uint8_t r = 0; r < rcount; ++r) {
            const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)),
                        c.v[reg] + l * esize, esize);
            addr += esize;
        }
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : imm_off;
        write_gpr(c, rn, read_gpr(c, rn, true, true) + step, true, true);
    }
}

inline void sem_ldnr(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t rcount, uint8_t esize,
                     uint8_t q, bool post_index) {
    const uint64_t base = read_gpr(c, rn, true, true);
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    for (uint8_t r = 0; r < rcount; ++r) {
        const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
        uint64_t elem = 0;
        std::memcpy(&elem, reinterpret_cast<const void*>(static_cast<uintptr_t>(base + static_cast<uint64_t>(r) * esize)), esize);
        std::memset(c.v[reg], 0, 16);
        for (uint8_t l = 0; l < lanes; ++l) {
            write_vec_lane_u(c, reg, esize, l, elem);
        }
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : (static_cast<uint64_t>(rcount) * esize);
        write_gpr(c, rn, base + step, true, true);
    }
}

inline void sem_ldn_single(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t rcount, uint8_t esize,
                           uint8_t index, bool post_index) {
    const uint64_t base = read_gpr(c, rn, true, true);
    for (uint8_t r = 0; r < rcount; ++r) {
        const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
        uint64_t elem = 0;
        std::memcpy(&elem, reinterpret_cast<const void*>(static_cast<uintptr_t>(base + static_cast<uint64_t>(r) * esize)), esize);
        write_vec_lane_u(c, reg, esize, index, elem);
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : (static_cast<uint64_t>(rcount) * esize);
        write_gpr(c, rn, base + step, true, true);
    }
}

inline void sem_stn_single(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t rcount, uint8_t esize,
                           uint8_t index, bool post_index) {
    const uint64_t base = read_gpr(c, rn, true, true);
    for (uint8_t r = 0; r < rcount; ++r) {
        const uint8_t reg = static_cast<uint8_t>((rt + r) & 31u);
        const uint64_t elem = read_vec_lane_u(c, reg, esize, index);
        std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(base + static_cast<uint64_t>(r) * esize)), &elem, esize);
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : (static_cast<uint64_t>(rcount) * esize);
        write_gpr(c, rn, base + step, true, true);
    }
}

inline void sem_ld1r(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t esize,
                     uint8_t q, bool post_index) {
    const uint64_t base = read_gpr(c, rn, true, true);
    uint64_t elem = 0;
    std::memcpy(&elem, reinterpret_cast<const void*>(static_cast<uintptr_t>(base)), esize);
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    std::memset(c.v[rt], 0, 16);
    for (uint8_t l = 0; l < lanes; ++l) {
        write_vec_lane_u(c, rt, esize, l, elem);
    }
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : esize;
        write_gpr(c, rn, base + step, true, true);
    }
}

inline void sem_ld1_single(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t esize,
                           uint8_t index, bool post_index) {
    const uint64_t base = read_gpr(c, rn, true, true);
    uint64_t elem = 0;
    std::memcpy(&elem, reinterpret_cast<const void*>(static_cast<uintptr_t>(base)), esize);
    write_vec_lane_u(c, rt, esize, index, elem);
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : esize;
        write_gpr(c, rn, base + step, true, true);
    }
}

inline void sem_st1_single(A64Cpu& c, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t esize,
                           uint8_t index, bool post_index) {
    const uint64_t base = read_gpr(c, rn, true, true);
    const uint64_t elem = read_vec_lane_u(c, rt, esize, index);
    std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(base)), &elem, esize);
    if (post_index) {
        const uint64_t step = (rm < 31u) ? read_gpr(c, rm, false, true) : esize;
        write_gpr(c, rn, base + step, true, true);
    }
}

inline void sem_atomic(A64Cpu& c, A64Op op, uint8_t rt, uint8_t rn, uint8_t rm, uint8_t esize) {
    const uint64_t addr = read_gpr(c, rn, true, true);
    const uint64_t mask = ones_u64(esize * 8u);
    uint64_t old = 0;
    std::memcpy(&old, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), esize);
    if (op == A64Op::Cas) {
        const uint64_t expected = read_gpr(c, rm, false, true) & mask;
        const uint64_t desired = read_gpr(c, rt, false, true) & mask;
        if (old == expected) {
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), &desired, esize);
        }
        write_gpr(c, rm, old, false, esize == 8u);
    } else if (op == A64Op::Swp) {
        const uint64_t desired = read_gpr(c, rm, false, true) & mask;
        std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), &desired, esize);
        write_gpr(c, rt, old, false, esize == 8u);
    } else if (op == A64Op::Ldadd) {
        const uint64_t addv = (old + (read_gpr(c, rm, false, true) & mask)) & mask;
        std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), &addv, esize);
        write_gpr(c, rt, old, false, esize == 8u);
    }
}

// -----------------------------------------------------------------------------
// Scalar FP primitives
// -----------------------------------------------------------------------------

inline void sem_fp_1src(A64Cpu& c, A64Op op, uint8_t size, uint8_t subop, uint8_t rd, uint8_t rn) {
    if (size == 2u) {
        const float n = read_s(c, rn);
        float r = n;
        switch (op) {
            case A64Op::FmovFpReg: r = n; break;
            case A64Op::FabsS:     r = bits_to_f32(f32_to_bits(n) & 0x7FFFFFFFu); break;
            case A64Op::FnegS:     r = bits_to_f32(f32_to_bits(n) ^ 0x80000000u); break;
            case A64Op::FsqrtS:    r = fp_fix_nan(std::sqrt(n), n); break;
            case A64Op::FrintS:    r = arm_frint_f32(n, subop); break;
            default: break;
        }
        write_s(c, rd, r);
    } else if (size == 3u) {
        const double n = read_d(c, rn);
        double r = n;
        switch (op) {
            case A64Op::FmovFpReg: r = n; break;
            case A64Op::FabsS:     r = bits_to_f64(f64_to_bits(n) & 0x7FFFFFFFFFFFFFFFULL); break;
            case A64Op::FnegS:     r = bits_to_f64(f64_to_bits(n) ^ 0x8000000000000000ULL); break;
            case A64Op::FsqrtS:    r = fp_fix_nan(std::sqrt(n), n); break;
            case A64Op::FrintS:    r = arm_frint_f64(n, subop); break;
            default: break;
        }
        write_d(c, rd, r);
    }
}

inline void sem_fcvt_fp(A64Cpu& c, uint8_t src_size, uint8_t dst_size, uint8_t rd, uint8_t rn) {
    if (src_size == 2u && dst_size == 3u) {
        const float s = read_s(c, rn);
        const uint32_t bs = f32_to_bits(s);
        if (is_f32_nan(bs)) {
            const uint64_t frac = static_cast<uint64_t>(bs & 0x007FFFFFu) << 29;
            const uint64_t sign = static_cast<uint64_t>(bs & 0x80000000u) << 32;
            write_d_bits(c, rd, sign | 0x7FF8000000000000ULL | frac);
        } else {
            write_d(c, rd, static_cast<double>(s));
        }
    } else if (src_size == 3u && dst_size == 2u) {
        const double d = read_d(c, rn);
        const uint64_t bd = f64_to_bits(d);
        if (is_f64_nan(bd)) {
            const uint32_t frac = static_cast<uint32_t>((bd & 0x000FFFFFFFFFFFFFULL) >> 29);
            const uint32_t sign = static_cast<uint32_t>((bd >> 32) & 0x80000000ULL);
            write_s_bits(c, rd, sign | 0x7FC00000u | frac);
        } else {
            write_s(c, rd, static_cast<float>(d));
        }
    } else if (src_size == 1u && dst_size == 2u) {
        uint16_t h = 0;
        std::memcpy(&h, c.v[rn], 2);
        write_s(c, rd, fp16_to_f32(h));
    } else if (src_size == 2u && dst_size == 1u) {
        const uint16_t h = f32_to_fp16(read_s(c, rn));
        std::memset(c.v[rd], 0, 16);
        std::memcpy(c.v[rd], &h, 2);
    } else if (src_size == 1u && dst_size == 3u) {
        uint16_t h = 0;
        std::memcpy(&h, c.v[rn], 2);
        write_d(c, rd, static_cast<double>(fp16_to_f32(h)));
    } else if (src_size == 3u && dst_size == 1u) {
        const uint16_t h = f32_to_fp16(static_cast<float>(read_d(c, rn)));
        std::memset(c.v[rd], 0, 16);
        std::memcpy(c.v[rd], &h, 2);
    }
}

inline void sem_fp_2src(A64Cpu& c, A64Op op, uint8_t size, uint8_t rd, uint8_t rn, uint8_t rm) {
    if (size == 2u) {
        const float n = read_s(c, rn);
        const float m = read_s(c, rm);
        float r = 0.0f;
        switch (op) {
            case A64Op::FaddS:   r = fp_fix_nan(n + m, n, m); break;
            case A64Op::FsubS:   r = fp_fix_nan(n - m, n, m); break;
            case A64Op::FmulS:   r = fp_fix_nan(n * m, n, m); break;
            case A64Op::FnmulS:  r = fp_fix_nan(-(n * m), n, m); break;
            case A64Op::FdivS:   r = fp_fix_nan(n / m, n, m); break;
            case A64Op::FminS:   r = arm_fmin_f32(n, m); break;
            case A64Op::FmaxS:   r = arm_fmax_f32(n, m); break;
            case A64Op::FminnmS: r = arm_fminnm_f32(n, m); break;
            case A64Op::FmaxnmS: r = arm_fmaxnm_f32(n, m); break;
            default: break;
        }
        write_s(c, rd, r);
    } else if (size == 3u) {
        const double n = read_d(c, rn);
        const double m = read_d(c, rm);
        double r = 0.0;
        switch (op) {
            case A64Op::FaddS:   r = fp_fix_nan(n + m, n, m); break;
            case A64Op::FsubS:   r = fp_fix_nan(n - m, n, m); break;
            case A64Op::FmulS:   r = fp_fix_nan(n * m, n, m); break;
            case A64Op::FnmulS:  r = fp_fix_nan(-(n * m), n, m); break;
            case A64Op::FdivS:   r = fp_fix_nan(n / m, n, m); break;
            case A64Op::FminS:   r = arm_fmin_f64(n, m); break;
            case A64Op::FmaxS:   r = arm_fmax_f64(n, m); break;
            case A64Op::FminnmS: r = arm_fminnm_f64(n, m); break;
            case A64Op::FmaxnmS: r = arm_fmaxnm_f64(n, m); break;
            default: break;
        }
        write_d(c, rd, r);
    }
}

inline void sem_fp_3src(A64Cpu& c, A64Op op, uint8_t size, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t ra) {
    if (size == 2u) {
        const float n = read_s(c, rn);
        const float m = read_s(c, rm);
        const float a = read_s(c, ra);
        float r = 0.0f;
        switch (op) {
            case A64Op::FmaddS:  r = fp_fix_nan(std::fma(n, m, a), n, m, a); break;
            case A64Op::FmsubS:  r = fp_fix_nan(std::fma(-n, m, a), n, m, a); break;
            case A64Op::FnmaddS: {
                const float neg_n = bits_to_f32(f32_to_bits(n) ^ 0x80000000u);
                const float neg_a = bits_to_f32(f32_to_bits(a) ^ 0x80000000u);
                r = fp_fix_nan(std::fma(neg_n, m, neg_a), n, m, a);
                break;
            }
            case A64Op::FnmsubS: {
                const float neg_a = bits_to_f32(f32_to_bits(a) ^ 0x80000000u);
                r = fp_fix_nan(std::fma(n, m, neg_a), n, m, a);
                break;
            }
            default: break;
        }
        write_s(c, rd, r);
    } else if (size == 3u) {
        const double n = read_d(c, rn);
        const double m = read_d(c, rm);
        const double a = read_d(c, ra);
        double r = 0.0;
        switch (op) {
            case A64Op::FmaddS:  r = fp_fix_nan(std::fma(n, m, a), n, m, a); break;
            case A64Op::FmsubS:  r = fp_fix_nan(std::fma(-n, m, a), n, m, a); break;
            case A64Op::FnmaddS: {
                const double neg_n = bits_to_f64(f64_to_bits(n) ^ 0x8000000000000000ULL);
                const double neg_a = bits_to_f64(f64_to_bits(a) ^ 0x8000000000000000ULL);
                r = fp_fix_nan(std::fma(neg_n, m, neg_a), n, m, a);
                break;
            }
            case A64Op::FnmsubS: {
                const double neg_a = bits_to_f64(f64_to_bits(a) ^ 0x8000000000000000ULL);
                r = fp_fix_nan(std::fma(n, m, neg_a), n, m, a);
                break;
            }
            default: break;
        }
        write_d(c, rd, r);
    }
}

inline void sem_fcmp(A64Cpu& c, uint8_t size, uint8_t rn, uint8_t rm, bool cmp_zero) {
    if (size == 2u) {
        const float n = read_s(c, rn);
        const float m = cmp_zero ? 0.0f : read_s(c, rm);
        if (is_f32_nan(f32_to_bits(n)) || is_f32_nan(f32_to_bits(m))) {
            c.nzcv = 0x30000000u; // N=0, Z=0, C=1, V=1
        } else if (n == m) {
            c.nzcv = 0x60000000u; // N=0, Z=1, C=1, V=0
        } else if (n < m) {
            c.nzcv = 0x80000000u; // N=1, Z=0, C=0, V=0
        } else {
            c.nzcv = 0x20000000u; // N=0, Z=0, C=1, V=0
        }
    } else if (size == 3u) {
        const double n = read_d(c, rn);
        const double m = cmp_zero ? 0.0 : read_d(c, rm);
        if (is_f64_nan(f64_to_bits(n)) || is_f64_nan(f64_to_bits(m))) {
            c.nzcv = 0x30000000u;
        } else if (n == m) {
            c.nzcv = 0x60000000u;
        } else if (n < m) {
            c.nzcv = 0x80000000u;
        } else {
            c.nzcv = 0x20000000u;
        }
    }
}

inline void sem_fccmp(A64Cpu& c, uint8_t size, uint8_t rn, uint8_t rm, uint8_t nzcv_imm, uint8_t cond) {
    if (cond_holds(cond, c.nzcv)) {
        sem_fcmp(c, size, rn, rm, false);
    } else {
        c.nzcv = static_cast<uint32_t>(nzcv_imm & 0xFu) << 28;
    }
}

inline void sem_fcsel(A64Cpu& c, uint8_t size, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t cond) {
    const uint8_t src = cond_holds(cond, c.nzcv) ? rn : rm;
    if (size == 2u) write_s_bits(c, rd, f32_to_bits(read_s(c, src)));
    else if (size == 3u) write_d_bits(c, rd, f64_to_bits(read_d(c, src)));
}

inline void sem_int_to_fp(A64Cpu& c, bool is_signed, bool sf64, uint8_t size, uint8_t rd, uint8_t rn, uint8_t fbits = 0) {
    const uint64_t raw = read_gpr(c, rn, false, sf64);
    const double scale = (fbits > 0) ? std::ldexp(1.0, -static_cast<int>(fbits)) : 1.0;
    if (size == 2u) {
        float res = 0.0f;
        if (sf64) {
            res = is_signed ? i64_to_f32_single_round(static_cast<int64_t>(raw))
                            : u64_to_f32_single_round(raw);
            if (fbits > 0) res = static_cast<float>(static_cast<double>(res) * scale);
        } else {
            res = is_signed ? static_cast<float>(static_cast<int32_t>(static_cast<uint32_t>(raw)))
                            : static_cast<float>(static_cast<uint32_t>(raw));
            if (fbits > 0) res *= static_cast<float>(scale);
        }
        write_s(c, rd, res);
    } else if (size == 3u) {
        double res = 0.0;
        if (sf64) {
            res = is_signed ? static_cast<double>(static_cast<int64_t>(raw))
                            : u64_to_f64_single_round(raw);
        } else {
            res = is_signed ? static_cast<double>(static_cast<int32_t>(static_cast<uint32_t>(raw)))
                            : static_cast<double>(static_cast<uint32_t>(raw));
        }
        if (fbits > 0) res *= scale;
        write_d(c, rd, res);
    }
}

inline void sem_fp_to_int(A64Cpu& c, uint8_t rmode, bool is_signed, bool sf64, uint8_t size,
                          uint8_t rd, uint8_t rn, uint8_t fbits = 0) {
    const double scale = (fbits > 0) ? std::ldexp(1.0, static_cast<int>(fbits)) : 1.0;
    uint64_t res = 0;
    if (size == 2u) {
        const float s = read_s(c, rn);
        res = (fbits > 0)
            ? arm_f64_to_int(static_cast<double>(s) * scale, rmode, is_signed, sf64)
            : arm_f32_to_int(s, rmode, is_signed, sf64);
    } else if (size == 3u) {
        const double d = read_d(c, rn);
        res = arm_f64_to_int((fbits > 0) ? (d * scale) : d, rmode, is_signed, sf64);
    }
    write_gpr(c, rd, res, false, sf64);
}

// -----------------------------------------------------------------------------
// AdvSIMD Vector & Scalar SIMD helpers
// -----------------------------------------------------------------------------

inline void sem_simd_int_alu(A64Cpu& c, A64Op op, uint8_t rd, uint8_t rn, uint8_t rm,
                             uint8_t esize, uint8_t q, bool is_scalar) {
#if SENSIBILITY_A64_X64_SSE2
    if (!is_scalar) {
        const __m128i vn = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[rn]));
        const __m128i vm = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[rm]));
        bool handled = true;
        __m128i vr = _mm_setzero_si128();
        switch (op) {
            case A64Op::SimdAnd: vr = _mm_and_si128(vn, vm); break;
            case A64Op::SimdBic: vr = _mm_andnot_si128(vm, vn); break;
            case A64Op::SimdOrr: vr = _mm_or_si128(vn, vm); break;
            case A64Op::SimdOrn: vr = _mm_or_si128(vn, _mm_xor_si128(vm, _mm_set1_epi32(-1))); break;
            case A64Op::SimdEor: vr = _mm_xor_si128(vn, vm); break;
            case A64Op::SimdNot: vr = _mm_xor_si128(vn, _mm_set1_epi32(-1)); break;
            case A64Op::SimdAdd:
                if (esize == 1u) vr = _mm_add_epi8(vn, vm);
                else if (esize == 2u) vr = _mm_add_epi16(vn, vm);
                else if (esize == 4u) vr = _mm_add_epi32(vn, vm);
                else vr = _mm_add_epi64(vn, vm);
                break;
            case A64Op::SimdSub:
                if (esize == 1u) vr = _mm_sub_epi8(vn, vm);
                else if (esize == 2u) vr = _mm_sub_epi16(vn, vm);
                else if (esize == 4u) vr = _mm_sub_epi32(vn, vm);
                else vr = _mm_sub_epi64(vn, vm);
                break;
            case A64Op::SimdCmeq:
                if (esize == 1u) vr = _mm_cmpeq_epi8(vn, vm);
                else if (esize == 2u) vr = _mm_cmpeq_epi16(vn, vm);
                else if (esize == 4u) vr = _mm_cmpeq_epi32(vn, vm);
                else handled = false;
                break;
            case A64Op::SimdCmgt:
                if (esize == 1u) vr = _mm_cmpgt_epi8(vn, vm);
                else if (esize == 2u) vr = _mm_cmpgt_epi16(vn, vm);
                else if (esize == 4u) vr = _mm_cmpgt_epi32(vn, vm);
                else handled = false;
                break;
            default:
                handled = false;
                break;
        }
        if (handled) {
            if (q == 0u) vr = _mm_move_epi64(vr);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), vr);
            return;
        }
    }
#endif
    const uint8_t lanes = is_scalar ? 1u : static_cast<uint8_t>((q ? 16u : 8u) / esize);
    const uint64_t mask = ones_u64(esize * 8u);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < lanes; ++i) {
        const uint64_t a = read_vec_lane_u(c, rn, esize, i) & mask;
        const uint64_t b = read_vec_lane_u(c, rm, esize, i) & mask;
        const int64_t sa = sign_extend(a, static_cast<uint8_t>(esize * 8u));
        const int64_t sb = sign_extend(b, static_cast<uint8_t>(esize * 8u));
        uint64_t r = 0;
        switch (op) {
            case A64Op::SimdAdd:   r = (a + b) & mask; break;
            case A64Op::SimdSub:   r = (a - b) & mask; break;
            case A64Op::SimdMul:   r = (a * b) & mask; break;
            case A64Op::SimdNeg:   r = (0ULL - a) & mask; break;
            case A64Op::SimdAbs:   r = static_cast<uint64_t>(sa < 0 ? -sa : sa) & mask; break;
            case A64Op::SimdAnd:   r = (a & b) & mask; break;
            case A64Op::SimdBic:   r = (a & ~b) & mask; break;
            case A64Op::SimdOrr:   r = (a | b) & mask; break;
            case A64Op::SimdOrn:   r = (a | ~b) & mask; break;
            case A64Op::SimdEor:   r = (a ^ b) & mask; break;
            case A64Op::SimdNot:   r = (~a) & mask; break;
            case A64Op::SimdCmgt:  r = (sa > sb) ? mask : 0ULL; break;
            case A64Op::SimdCmge:  r = (sa >= sb) ? mask : 0ULL; break;
            case A64Op::SimdCmeq:  r = (a == b) ? mask : 0ULL; break;
            case A64Op::SimdCmhi:  r = (a > b) ? mask : 0ULL; break;
            case A64Op::SimdCmhs:  r = (a >= b) ? mask : 0ULL; break;
            case A64Op::SimdCmtst: r = ((a & b) != 0ULL) ? mask : 0ULL; break;
            default: break;
        }
        std::memcpy(out.data() + i * esize, &r, esize);
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_minmax_int(A64Cpu& c, uint8_t subop, uint8_t rd, uint8_t rn, uint8_t rm,
                                uint8_t esize, uint8_t q) {
    // subop: 0=smin, 1=smax, 2=umin, 3=umax
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    const uint64_t mask = ones_u64(esize * 8u);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < lanes; ++i) {
        const uint64_t a = read_vec_lane_u(c, rn, esize, i) & mask;
        const uint64_t b = read_vec_lane_u(c, rm, esize, i) & mask;
        const int64_t sa = sign_extend(a, static_cast<uint8_t>(esize * 8u));
        const int64_t sb = sign_extend(b, static_cast<uint8_t>(esize * 8u));
        uint64_t r = a;
        switch (subop) {
            case 0u: r = (sa < sb) ? a : b; break;
            case 1u: r = (sa > sb) ? a : b; break;
            case 2u: r = (a < b) ? a : b; break;
            case 3u: r = (a > b) ? a : b; break;
            default: break;
        }
        std::memcpy(out.data() + i * esize, &r, esize);
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_cmzero_int(A64Cpu& c, uint8_t subop, uint8_t rd, uint8_t rn,
                                uint8_t esize, uint8_t q, bool is_scalar) {
    // subop: 0=cmgt #0, 1=cmge #0, 2=cmeq #0, 3=cmle #0, 4=cmlt #0
    const uint8_t lanes = is_scalar ? 1u : static_cast<uint8_t>((q ? 16u : 8u) / esize);
    const uint64_t mask = ones_u64(esize * 8u);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < lanes; ++i) {
        const int64_t sa = sign_extend(read_vec_lane_u(c, rn, esize, i), static_cast<uint8_t>(esize * 8u));
        bool hit = false;
        switch (subop) {
            case 0u: hit = (sa > 0); break;
            case 1u: hit = (sa >= 0); break;
            case 2u: hit = (sa == 0); break;
            case 3u: hit = (sa <= 0); break;
            case 4u: hit = (sa < 0); break;
            default: break;
        }
        const uint64_t r = hit ? mask : 0ULL;
        std::memcpy(out.data() + i * esize, &r, esize);
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_bitwise3(A64Cpu& c, A64Op op, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t q) {
#if SENSIBILITY_A64_X64_SSE2
    const __m128i vd = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[rd]));
    const __m128i vn = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[rn]));
    const __m128i vm = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[rm]));
    __m128i vr = _mm_setzero_si128();
    if (op == A64Op::SimdBsl) vr = _mm_or_si128(_mm_and_si128(vd, vn), _mm_andnot_si128(vd, vm));
    else if (op == A64Op::SimdBit) vr = _mm_or_si128(_mm_andnot_si128(vm, vd), _mm_and_si128(vn, vm));
    else vr = _mm_or_si128(_mm_and_si128(vd, vm), _mm_andnot_si128(vm, vn));
    if (q == 0u) vr = _mm_move_epi64(vr);
    _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), vr);
#else
    const uint8_t nbytes = q ? 16u : 8u;
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < nbytes; ++i) {
        const uint8_t d = c.v[rd][i];
        const uint8_t n = c.v[rn][i];
        const uint8_t m = c.v[rm][i];
        if (op == A64Op::SimdBsl) out[i] = static_cast<uint8_t>((d & n) | (~d & m));
        else if (op == A64Op::SimdBit) out[i] = static_cast<uint8_t>((d & ~m) | (n & m));
        else out[i] = static_cast<uint8_t>((d & m) | (n & ~m)); // BIF
    }
    std::memcpy(c.v[rd], out.data(), 16);
#endif
}

inline void sem_simd_fp_2op(A64Cpu& c, A64Op op, uint8_t rd, uint8_t rn, uint8_t rm,
                            uint8_t esize, uint8_t q, bool is_scalar) {
#if SENSIBILITY_A64_X64_SSE2
    if (!is_scalar && esize == 4u) {
        const __m128 vn = _mm_loadu_ps(reinterpret_cast<const float*>(c.v[rn]));
        const __m128 vm = _mm_loadu_ps(reinterpret_cast<const float*>(c.v[rm]));
        if (op == A64Op::SimdFadd || op == A64Op::SimdFsub || op == A64Op::SimdFmul || op == A64Op::SimdFdiv) {
            const __m128 vr = (op == A64Op::SimdFadd) ? _mm_add_ps(vn, vm)
                            : (op == A64Op::SimdFsub) ? _mm_sub_ps(vn, vm)
                            : (op == A64Op::SimdFmul) ? _mm_mul_ps(vn, vm)
                                                      : _mm_div_ps(vn, vm);
            const int unord = _mm_movemask_ps(_mm_cmpunord_ps(vr, vr));
            if ((unord & (q ? 0xF : 0x3)) == 0) {
                const __m128i stored = (q == 0u) ? _mm_move_epi64(_mm_castps_si128(vr)) : _mm_castps_si128(vr);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), stored);
                return;
            }
        } else if (op == A64Op::SimdFmin || op == A64Op::SimdFmax) {
            const int unord = _mm_movemask_ps(_mm_or_ps(_mm_cmpunord_ps(vn, vn), _mm_cmpunord_ps(vm, vm)));
            if ((unord & (q ? 0xF : 0x3)) == 0) {
                const __m128 eq = _mm_cmpeq_ps(vn, vm);
                const __m128 vr = (op == A64Op::SimdFmin)
                    ? _mm_or_ps(_mm_and_ps(eq, _mm_or_ps(vn, vm)), _mm_andnot_ps(eq, _mm_min_ps(vn, vm)))
                    : _mm_or_ps(_mm_and_ps(eq, _mm_and_ps(vn, vm)), _mm_andnot_ps(eq, _mm_max_ps(vn, vm)));
                const __m128i stored = (q == 0u) ? _mm_move_epi64(_mm_castps_si128(vr)) : _mm_castps_si128(vr);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), stored);
                return;
            }
        } else if (op == A64Op::SimdFcmeq || op == A64Op::SimdFcmge || op == A64Op::SimdFcmgt) {
            const __m128 vr = (op == A64Op::SimdFcmeq) ? _mm_cmpeq_ps(vn, vm)
                            : (op == A64Op::SimdFcmge) ? _mm_cmpge_ps(vn, vm)
                                                        : _mm_cmpgt_ps(vn, vm);
            const __m128i stored = (q == 0u) ? _mm_move_epi64(_mm_castps_si128(vr)) : _mm_castps_si128(vr);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), stored);
            return;
        }
    } else if (!is_scalar && esize == 8u && q != 0u) {
        const __m128d vn = _mm_loadu_pd(reinterpret_cast<const double*>(c.v[rn]));
        const __m128d vm = _mm_loadu_pd(reinterpret_cast<const double*>(c.v[rm]));
        if (op == A64Op::SimdFadd || op == A64Op::SimdFsub || op == A64Op::SimdFmul || op == A64Op::SimdFdiv) {
            const __m128d vr = (op == A64Op::SimdFadd) ? _mm_add_pd(vn, vm)
                             : (op == A64Op::SimdFsub) ? _mm_sub_pd(vn, vm)
                             : (op == A64Op::SimdFmul) ? _mm_mul_pd(vn, vm)
                                                       : _mm_div_pd(vn, vm);
            if (_mm_movemask_pd(_mm_cmpunord_pd(vr, vr)) == 0) {
                _mm_storeu_pd(reinterpret_cast<double*>(c.v[rd]), vr);
                return;
            }
        } else if (op == A64Op::SimdFmin || op == A64Op::SimdFmax) {
            if (_mm_movemask_pd(_mm_or_pd(_mm_cmpunord_pd(vn, vn), _mm_cmpunord_pd(vm, vm))) == 0) {
                const __m128d eq = _mm_cmpeq_pd(vn, vm);
                const __m128d vr = (op == A64Op::SimdFmin)
                    ? _mm_or_pd(_mm_and_pd(eq, _mm_or_pd(vn, vm)), _mm_andnot_pd(eq, _mm_min_pd(vn, vm)))
                    : _mm_or_pd(_mm_and_pd(eq, _mm_and_pd(vn, vm)), _mm_andnot_pd(eq, _mm_max_pd(vn, vm)));
                _mm_storeu_pd(reinterpret_cast<double*>(c.v[rd]), vr);
                return;
            }
        }
    }
#endif
    const uint8_t lanes = is_scalar ? 1u : static_cast<uint8_t>((q ? 16u : 8u) / esize);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < lanes; ++i) {
        if (esize == 4u) {
            const float n = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, i)));
            const float m = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rm, 4, i)));
            const float d = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rd, 4, i)));
            float r = 0.0f;
            uint32_t mask_r = 0;
            bool is_cmp = false;
            switch (op) {
                case A64Op::SimdFadd:   r = fp_fix_nan(n + m, n, m); break;
                case A64Op::SimdFsub:   r = fp_fix_nan(n - m, n, m); break;
                case A64Op::SimdFmul:   r = fp_fix_nan(n * m, n, m); break;
                case A64Op::SimdFmulx:
                    r = ((std::isinf(n) && m == 0.0f) || (n == 0.0f && std::isinf(m)))
                        ? ((std::signbit(n) ^ std::signbit(m)) ? -2.0f : 2.0f)
                        : fp_fix_nan(n * m, n, m);
                    break;
                case A64Op::SimdFdiv:   r = fp_fix_nan(n / m, n, m); break;
                case A64Op::SimdFmla:   r = fp_fix_nan(std::fma(n, m, d), n, m, d); break;
                case A64Op::SimdFmls: {
                    const float neg_n = bits_to_f32(f32_to_bits(n) ^ 0x80000000u);
                    r = fp_fix_nan(std::fma(neg_n, m, d), n, m, d);
                    break;
                }
                case A64Op::SimdFmin:   r = arm_fmin_f32(n, m); break;
                case A64Op::SimdFmax:   r = arm_fmax_f32(n, m); break;
                case A64Op::SimdFminnm: r = arm_fminnm_f32(n, m); break;
                case A64Op::SimdFmaxnm: r = arm_fmaxnm_f32(n, m); break;
                case A64Op::SimdFcmeq:  is_cmp = true; mask_r = (n == m) ? 0xFFFFFFFFu : 0u; break;
                case A64Op::SimdFcmge:  is_cmp = true; mask_r = (n >= m) ? 0xFFFFFFFFu : 0u; break;
                case A64Op::SimdFcmgt:  is_cmp = true; mask_r = (n > m) ? 0xFFFFFFFFu : 0u; break;
                default: break;
            }
            const uint32_t raw_r = is_cmp ? mask_r : f32_to_bits(r);
            std::memcpy(out.data() + i * 4u, &raw_r, 4u);
        } else {
            const double n = bits_to_f64(read_vec_lane_u(c, rn, 8, i));
            const double m = bits_to_f64(read_vec_lane_u(c, rm, 8, i));
            const double d = bits_to_f64(read_vec_lane_u(c, rd, 8, i));
            double r = 0.0;
            uint64_t mask_r = 0;
            bool is_cmp = false;
            switch (op) {
                case A64Op::SimdFadd:   r = fp_fix_nan(n + m, n, m); break;
                case A64Op::SimdFsub:   r = fp_fix_nan(n - m, n, m); break;
                case A64Op::SimdFmul:   r = fp_fix_nan(n * m, n, m); break;
                case A64Op::SimdFmulx:
                    r = ((std::isinf(n) && m == 0.0) || (n == 0.0 && std::isinf(m)))
                        ? ((std::signbit(n) ^ std::signbit(m)) ? -2.0 : 2.0)
                        : fp_fix_nan(n * m, n, m);
                    break;
                case A64Op::SimdFdiv:   r = fp_fix_nan(n / m, n, m); break;
                case A64Op::SimdFmla:   r = fp_fix_nan(std::fma(n, m, d), n, m, d); break;
                case A64Op::SimdFmls: {
                    const double neg_n = bits_to_f64(f64_to_bits(n) ^ 0x8000000000000000ULL);
                    r = fp_fix_nan(std::fma(neg_n, m, d), n, m, d);
                    break;
                }
                case A64Op::SimdFmin:   r = arm_fmin_f64(n, m); break;
                case A64Op::SimdFmax:   r = arm_fmax_f64(n, m); break;
                case A64Op::SimdFminnm: r = arm_fminnm_f64(n, m); break;
                case A64Op::SimdFmaxnm: r = arm_fmaxnm_f64(n, m); break;
                case A64Op::SimdFcmeq:  is_cmp = true; mask_r = (n == m) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL; break;
                case A64Op::SimdFcmge:  is_cmp = true; mask_r = (n >= m) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL; break;
                case A64Op::SimdFcmgt:  is_cmp = true; mask_r = (n > m) ? 0xFFFFFFFFFFFFFFFFULL : 0ULL; break;
                default: break;
            }
            const uint64_t raw_r = is_cmp ? mask_r : f64_to_bits(r);
            std::memcpy(out.data() + i * 8u, &raw_r, 8u);
        }
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_fp_elt(A64Cpu& c, A64Op op, uint8_t rd, uint8_t rn, uint8_t rm,
                            uint8_t index, uint8_t esize, uint8_t q, bool is_scalar) {
    const uint8_t lanes = is_scalar ? 1u : static_cast<uint8_t>((q ? 16u : 8u) / esize);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < lanes; ++i) {
        if (esize == 4u) {
            const float n = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, i)));
            const float m = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rm, 4, index)));
            const float d = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rd, 4, i)));
            float r = 0.0f;
            if (op == A64Op::SimdFmulElt) r = fp_fix_nan(n * m, n, m);
            else if (op == A64Op::SimdFmlaElt) r = fp_fix_nan(std::fma(n, m, d), n, m, d);
            else {
                const float neg_n = bits_to_f32(f32_to_bits(n) ^ 0x80000000u);
                r = fp_fix_nan(std::fma(neg_n, m, d), n, m, d);
            }
            const uint32_t raw_r = f32_to_bits(r);
            std::memcpy(out.data() + i * 4u, &raw_r, 4u);
        } else {
            const double n = bits_to_f64(read_vec_lane_u(c, rn, 8, i));
            const double m = bits_to_f64(read_vec_lane_u(c, rm, 8, index));
            const double d = bits_to_f64(read_vec_lane_u(c, rd, 8, i));
            double r = 0.0;
            if (op == A64Op::SimdFmulElt) r = fp_fix_nan(n * m, n, m);
            else if (op == A64Op::SimdFmlaElt) r = fp_fix_nan(std::fma(n, m, d), n, m, d);
            else {
                const double neg_n = bits_to_f64(f64_to_bits(n) ^ 0x8000000000000000ULL);
                r = fp_fix_nan(std::fma(neg_n, m, d), n, m, d);
            }
            const uint64_t raw_r = f64_to_bits(r);
            std::memcpy(out.data() + i * 8u, &raw_r, 8u);
        }
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_fp_1op(A64Cpu& c, A64Op op, uint8_t subop, uint8_t rd, uint8_t rn,
                            uint8_t esize, uint8_t q, bool is_scalar) {
#if SENSIBILITY_A64_X64_SSE2
    if (!is_scalar && (op == A64Op::SimdFabs || op == A64Op::SimdFneg || op == A64Op::SimdFsqrt)) {
        if (esize == 4u) {
            const __m128i vn_i = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[rn]));
            if (op == A64Op::SimdFabs) {
                __m128i vr = _mm_and_si128(vn_i, _mm_set1_epi32(0x7FFFFFFF));
                if (q == 0u) vr = _mm_move_epi64(vr);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), vr);
                return;
            }
            if (op == A64Op::SimdFneg) {
                __m128i vr = _mm_xor_si128(vn_i, _mm_set1_epi32(static_cast<int>(0x80000000u)));
                if (q == 0u) vr = _mm_move_epi64(vr);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), vr);
                return;
            }
            const __m128 vr = _mm_sqrt_ps(_mm_castsi128_ps(vn_i));
            if ((_mm_movemask_ps(_mm_cmpunord_ps(vr, vr)) & (q ? 0xF : 0x3)) == 0) {
                const __m128i stored = (q == 0u) ? _mm_move_epi64(_mm_castps_si128(vr)) : _mm_castps_si128(vr);
                _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]), stored);
                return;
            }
        } else if (esize == 8u && q != 0u) {
            const __m128i vn_i = _mm_loadu_si128(reinterpret_cast<const __m128i*>(c.v[rn]));
            if (op == A64Op::SimdFabs) {
                _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]),
                                 _mm_and_si128(vn_i, _mm_set1_epi64x(0x7FFFFFFFFFFFFFFFLL)));
                return;
            }
            if (op == A64Op::SimdFneg) {
                _mm_storeu_si128(reinterpret_cast<__m128i*>(c.v[rd]),
                                 _mm_xor_si128(vn_i, _mm_set1_epi64x(static_cast<int64_t>(0x8000000000000000ULL))));
                return;
            }
            const __m128d vr = _mm_sqrt_pd(_mm_castsi128_pd(vn_i));
            if (_mm_movemask_pd(_mm_cmpunord_pd(vr, vr)) == 0) {
                _mm_storeu_pd(reinterpret_cast<double*>(c.v[rd]), vr);
                return;
            }
        }
    }
#endif
    const uint8_t lanes = is_scalar ? 1u : static_cast<uint8_t>((q ? 16u : 8u) / esize);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < lanes; ++i) {
        if (esize == 4u) {
            const uint32_t bn = static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, i));
            const float n = bits_to_f32(bn);
            uint32_t raw_r = 0;
            switch (op) {
                case A64Op::SimdFabs:   raw_r = bn & 0x7FFFFFFFu; break;
                case A64Op::SimdFneg:   raw_r = bn ^ 0x80000000u; break;
                case A64Op::SimdFsqrt:  raw_r = f32_to_bits(fp_fix_nan(std::sqrt(n), n)); break;
                case A64Op::SimdFrint:  raw_r = f32_to_bits(arm_frint_f32(n, subop)); break;
                case A64Op::SimdFcmZero: {
                    bool hit = false;
                    switch (subop) {
                        case 0u: hit = (n > 0.0f); break;
                        case 1u: hit = (n >= 0.0f); break;
                        case 2u: hit = (n == 0.0f); break;
                        case 3u: hit = (n <= 0.0f); break;
                        case 4u: hit = (n < 0.0f); break;
                        default: break;
                    }
                    raw_r = hit ? 0xFFFFFFFFu : 0u;
                    break;
                }
                case A64Op::SimdScvtf:  raw_r = f32_to_bits(static_cast<float>(static_cast<int32_t>(bn))); break;
                case A64Op::SimdUcvtf:  raw_r = f32_to_bits(static_cast<float>(bn)); break;
                case A64Op::SimdFcvtzs: raw_r = static_cast<uint32_t>(arm_f32_to_int(n, 3u, true, false)); break;
                case A64Op::SimdFcvtzu: raw_r = static_cast<uint32_t>(arm_f32_to_int(n, 3u, false, false)); break;
                default: break;
            }
            std::memcpy(out.data() + i * 4u, &raw_r, 4u);
        } else {
            const uint64_t bn = read_vec_lane_u(c, rn, 8, i);
            const double n = bits_to_f64(bn);
            uint64_t raw_r = 0;
            switch (op) {
                case A64Op::SimdFabs:   raw_r = bn & 0x7FFFFFFFFFFFFFFFULL; break;
                case A64Op::SimdFneg:   raw_r = bn ^ 0x8000000000000000ULL; break;
                case A64Op::SimdFsqrt:  raw_r = f64_to_bits(fp_fix_nan(std::sqrt(n), n)); break;
                case A64Op::SimdFrint:  raw_r = f64_to_bits(arm_frint_f64(n, subop)); break;
                case A64Op::SimdFcmZero: {
                    bool hit = false;
                    switch (subop) {
                        case 0u: hit = (n > 0.0); break;
                        case 1u: hit = (n >= 0.0); break;
                        case 2u: hit = (n == 0.0); break;
                        case 3u: hit = (n <= 0.0); break;
                        case 4u: hit = (n < 0.0); break;
                        default: break;
                    }
                    raw_r = hit ? 0xFFFFFFFFFFFFFFFFULL : 0ULL;
                    break;
                }
                case A64Op::SimdScvtf:  raw_r = f64_to_bits(static_cast<double>(static_cast<int64_t>(bn))); break;
                case A64Op::SimdUcvtf:  raw_r = f64_to_bits(u64_to_f64_single_round(bn)); break;
                case A64Op::SimdFcvtzs: raw_r = arm_f64_to_int(n, 3u, true, true); break;
                case A64Op::SimdFcvtzu: raw_r = arm_f64_to_int(n, 3u, false, true); break;
                default: break;
            }
            std::memcpy(out.data() + i * 8u, &raw_r, 8u);
        }
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_pairwise_fp(A64Cpu& c, A64Op op, uint8_t subop, uint8_t rd, uint8_t rn, uint8_t rm,
                                 uint8_t esize, uint8_t q, bool is_scalar) {
    if (is_scalar) {
        if (esize == 4u) {
            const float a = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, 0)));
            const float b = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, 1)));
            float r = 0.0f;
            if (op == A64Op::SimdFaddp) r = fp_fix_nan(a + b, a, b);
            else if (op == A64Op::SimdFmaxp) r = subop ? arm_fmaxnm_f32(a, b) : arm_fmax_f32(a, b);
            else r = subop ? arm_fminnm_f32(a, b) : arm_fmin_f32(a, b);
            write_s(c, rd, r);
        } else {
            const double a = bits_to_f64(read_vec_lane_u(c, rn, 8, 0));
            const double b = bits_to_f64(read_vec_lane_u(c, rn, 8, 1));
            double r = 0.0;
            if (op == A64Op::SimdFaddp) r = fp_fix_nan(a + b, a, b);
            else if (op == A64Op::SimdFmaxp) r = subop ? arm_fmaxnm_f64(a, b) : arm_fmax_f64(a, b);
            else r = subop ? arm_fminnm_f64(a, b) : arm_fmin_f64(a, b);
            write_d(c, rd, r);
        }
        return;
    }

    const uint8_t half_lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    std::array<uint8_t, 16> out{};
    for (uint8_t p = 0; p < half_lanes; ++p) {
        const uint8_t src_reg = (p < half_lanes / 2u) ? rn : rm;
        const uint8_t pair_idx = (p < half_lanes / 2u) ? p : static_cast<uint8_t>(p - half_lanes / 2u);
        const uint8_t l0 = static_cast<uint8_t>(pair_idx * 2u);
        const uint8_t l1 = static_cast<uint8_t>(l0 + 1u);
        if (esize == 4u) {
            const float a = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, src_reg, 4, l0)));
            const float b = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, src_reg, 4, l1)));
            float r = 0.0f;
            if (op == A64Op::SimdFaddp) r = fp_fix_nan(a + b, a, b);
            else if (op == A64Op::SimdFmaxp) r = subop ? arm_fmaxnm_f32(a, b) : arm_fmax_f32(a, b);
            else r = subop ? arm_fminnm_f32(a, b) : arm_fmin_f32(a, b);
            const uint32_t raw_r = f32_to_bits(r);
            std::memcpy(out.data() + p * 4u, &raw_r, 4u);
        } else {
            const double a = bits_to_f64(read_vec_lane_u(c, src_reg, 8, l0));
            const double b = bits_to_f64(read_vec_lane_u(c, src_reg, 8, l1));
            double r = 0.0;
            if (op == A64Op::SimdFaddp) r = fp_fix_nan(a + b, a, b);
            else if (op == A64Op::SimdFmaxp) r = subop ? arm_fmaxnm_f64(a, b) : arm_fmax_f64(a, b);
            else r = subop ? arm_fminnm_f64(a, b) : arm_fmin_f64(a, b);
            const uint64_t raw_r = f64_to_bits(r);
            std::memcpy(out.data() + p * 8u, &raw_r, 8u);
        }
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_across_fp(A64Cpu& c, bool is_max, bool is_nm, uint8_t rd, uint8_t rn, uint8_t esize, uint8_t q) {
    if (esize == 4u) {
        const uint8_t lanes = q ? 4u : 2u;
        float acc = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, 0)));
        for (uint8_t i = 1; i < lanes; ++i) {
            const float x = bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, i)));
            if (is_max) acc = is_nm ? arm_fmaxnm_f32(acc, x) : arm_fmax_f32(acc, x);
            else acc = is_nm ? arm_fminnm_f32(acc, x) : arm_fmin_f32(acc, x);
        }
        write_s(c, rd, acc);
    }
}

inline void sem_simd_across_int(A64Cpu& c, uint8_t subop, uint8_t rd, uint8_t rn, uint8_t esize, uint8_t q) {
    // subop: 0=addv, 1=smaxv, 2=sminv, 3=umaxv, 4=uminv
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    const uint64_t mask = ones_u64(esize * 8u);
    uint64_t acc = read_vec_lane_u(c, rn, esize, 0) & mask;
    for (uint8_t i = 1; i < lanes; ++i) {
        const uint64_t v = read_vec_lane_u(c, rn, esize, i) & mask;
        const int64_t sa = sign_extend(acc, static_cast<uint8_t>(esize * 8u));
        const int64_t sv = sign_extend(v, static_cast<uint8_t>(esize * 8u));
        if (subop == 0u) acc = (acc + v) & mask;
        else if (subop == 1u) { if (sv > sa) acc = v; }
        else if (subop == 2u) { if (sv < sa) acc = v; }
        else if (subop == 3u) { if (v > acc) acc = v; }
        else if (subop == 4u) { if (v < acc) acc = v; }
    }
    std::memset(c.v[rd], 0, 16);
    std::memcpy(c.v[rd], &acc, esize);
}

inline void sem_simd_addp_int(A64Cpu& c, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t esize, uint8_t q, bool is_scalar) {
    if (is_scalar) {
        const uint64_t a = read_vec_lane_u(c, rn, 8, 0);
        const uint64_t b = read_vec_lane_u(c, rn, 8, 1);
        write_d_bits(c, rd, a + b);
        return;
    }
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    const uint64_t mask = ones_u64(esize * 8u);
    std::array<uint8_t, 16> out{};
    for (uint8_t p = 0; p < lanes; ++p) {
        const uint8_t src = (p < lanes / 2u) ? rn : rm;
        const uint8_t base_l = static_cast<uint8_t>((p < lanes / 2u ? p : p - lanes / 2u) * 2u);
        const uint64_t sum = ((read_vec_lane_u(c, src, esize, base_l) & mask) +
                              (read_vec_lane_u(c, src, esize, base_l + 1u) & mask)) & mask;
        std::memcpy(out.data() + p * esize, &sum, esize);
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_copy(A64Cpu& c, A64Op op, uint8_t rd, uint8_t rn,
                          uint8_t esize, uint8_t dst_idx, uint8_t src_idx, uint8_t q, bool is_signed) {
    const uint8_t lanes = static_cast<uint8_t>((q ? 16u : 8u) / esize);
    if (op == A64Op::SimdDupElt) {
        const uint64_t elem = read_vec_lane_u(c, rn, esize, src_idx);
        std::memset(c.v[rd], 0, 16);
        for (uint8_t i = 0; i < lanes; ++i) write_vec_lane_u(c, rd, esize, i, elem);
    } else if (op == A64Op::SimdDupGpr) {
        const uint64_t elem = read_gpr(c, rn, false, true) & ones_u64(esize * 8u);
        std::memset(c.v[rd], 0, 16);
        for (uint8_t i = 0; i < lanes; ++i) write_vec_lane_u(c, rd, esize, i, elem);
    } else if (op == A64Op::SimdInsElt) {
        const uint64_t elem = read_vec_lane_u(c, rn, esize, src_idx);
        write_vec_lane_u(c, rd, esize, dst_idx, elem);
    } else if (op == A64Op::SimdInsGpr) {
        const uint64_t elem = read_gpr(c, rn, false, true) & ones_u64(esize * 8u);
        write_vec_lane_u(c, rd, esize, dst_idx, elem);
    } else if (op == A64Op::SimdUmov) {
        const uint64_t elem = read_vec_lane_u(c, rn, esize, src_idx);
        write_gpr(c, rd, elem, false, esize == 8u);
    } else if (op == A64Op::SimdSmov) {
        const uint64_t elem = read_vec_lane_u(c, rn, esize, src_idx);
        const int64_t se = sign_extend(elem, static_cast<uint8_t>(esize * 8u));
        write_gpr(c, rd, static_cast<uint64_t>(se), false, is_signed);
    }
}

inline void sem_simd_imm(A64Cpu& c, A64Op op, uint8_t rd, uint8_t cmode, uint8_t op_bit, uint8_t imm8, uint8_t q) {
    uint64_t pat = advsimd_expand_imm(op_bit, cmode, imm8);
    if (op == A64Op::SimdMvni) pat = ~pat;
    write_q(c, rd, pat, q ? pat : 0ULL);
}

inline void sem_simd_shift_imm(A64Cpu& c, A64Op op, uint8_t rd, uint8_t rn,
                               uint8_t esize, uint8_t shift_amt, uint8_t q, bool is_scalar) {
    const uint8_t ebits = static_cast<uint8_t>(esize * 8u);
    const uint64_t mask = ones_u64(ebits);
    if (op == A64Op::SimdShrnImm) {
        const uint8_t dst_esize = esize / 2u;
        const uint8_t dst_bits = static_cast<uint8_t>(dst_esize * 8u);
        const uint64_t dmask = ones_u64(dst_bits);
        const uint8_t dst_off = q ? 8u : 0u;
        if (!q) std::memset(c.v[rd], 0, 16);
        const uint8_t count = static_cast<uint8_t>(16u / esize);
        for (uint8_t i = 0; i < count; ++i) {
            const uint64_t src = read_vec_lane_u(c, rn, esize, i);
            const uint64_t narrowed = (src >> shift_amt) & dmask;
            std::memcpy(c.v[rd] + dst_off + i * dst_esize, &narrowed, dst_esize);
        }
        return;
    }

    const uint8_t lanes = is_scalar ? 1u : static_cast<uint8_t>((q ? 16u : 8u) / esize);
    std::array<uint8_t, 16> out{};
    if (op == A64Op::SimdSliImm || op == A64Op::SimdSriImm) {
        std::memcpy(out.data(), c.v[rd], 16);
    }
    for (uint8_t i = 0; i < lanes; ++i) {
        const uint64_t src = read_vec_lane_u(c, rn, esize, i) & mask;
        const uint64_t dst = read_vec_lane_u(c, rd, esize, i) & mask;
        uint64_t r = 0;
        switch (op) {
            case A64Op::SimdShlImm: r = (shift_amt < ebits) ? ((src << shift_amt) & mask) : 0ULL; break;
            case A64Op::SimdUshrImm: r = (shift_amt < ebits) ? (src >> shift_amt) : 0ULL; break;
            case A64Op::SimdSshrImm: {
                const int64_t s = sign_extend(src, ebits);
                const uint8_t sh = static_cast<uint8_t>(std::min<int>(shift_amt, ebits - 1));
                r = static_cast<uint64_t>(s >> sh) & mask;
                break;
            }
            case A64Op::SimdSliImm: {
                const uint64_t keep_mask = ones_u64(shift_amt);
                r = ((dst & keep_mask) | ((src << shift_amt) & mask)) & mask;
                break;
            }
            case A64Op::SimdSriImm: {
                const uint64_t keep_mask = (shift_amt < ebits) ? ~ones_u64(ebits - shift_amt) : mask;
                r = ((dst & (keep_mask & mask)) | ((shift_amt < ebits) ? (src >> shift_amt) : 0ULL)) & mask;
                break;
            }
            default: break;
        }
        std::memcpy(out.data() + i * esize, &r, esize);
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_ext(A64Cpu& c, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t imm4, uint8_t q) {
    std::array<uint8_t, 32> cat{};
    const uint8_t nbytes = q ? 16u : 8u;
    std::memcpy(cat.data(), c.v[rn], nbytes);
    std::memcpy(cat.data() + nbytes, c.v[rm], nbytes);
    std::memset(c.v[rd], 0, 16);
    std::memcpy(c.v[rd], cat.data() + (imm4 & 0xFu), nbytes);
}

inline void sem_simd_tbl_tbx(A64Cpu& c, bool is_tbx, uint8_t rd, uint8_t rn, uint8_t rm, uint8_t rcount, uint8_t q) {
    const uint8_t nbytes = q ? 16u : 8u;
    std::array<uint8_t, 16> out{};
    if (is_tbx) {
        std::memcpy(out.data(), c.v[rd], nbytes);
    }
    const uint8_t total_tbl_bytes = static_cast<uint8_t>(rcount * 16u);
    for (uint8_t i = 0; i < nbytes; ++i) {
        const uint8_t idx = c.v[rm][i];
        if (idx < total_tbl_bytes) {
            const uint8_t reg = static_cast<uint8_t>((rn + (idx >> 4)) & 31u);
            out[i] = c.v[reg][idx & 15u];
        }
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_shll(A64Cpu& c, bool is_unsigned, uint8_t rd, uint8_t rn, uint8_t esize, uint8_t shift_amt, uint8_t q) {
    const uint8_t src_bits = static_cast<uint8_t>(esize * 8u);
    const uint8_t dst_esize = static_cast<uint8_t>(esize * 2u);
    const uint8_t count = static_cast<uint8_t>(8u / esize);
    const uint8_t lane_base = q ? count : 0u;
    const uint64_t dmask = ones_u64(dst_esize * 8u);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < count; ++i) {
        const uint64_t raw = read_vec_lane_u(c, rn, esize, static_cast<uint8_t>(lane_base + i));
        const uint64_t ext = is_unsigned ? raw : static_cast<uint64_t>(sign_extend(raw, src_bits));
        const uint64_t val = (ext << shift_amt) & dmask;
        std::memcpy(out.data() + i * dst_esize, &val, dst_esize);
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_perm(A64Cpu& c, uint8_t subop, uint8_t rd, uint8_t rn, uint8_t rm,
                          uint8_t esize, uint8_t q) {
    // subop: 1=uzp1, 2=trn1, 3=zip1, 5=uzp2, 6=trn2, 7=zip2
    const uint8_t nbytes = q ? 16u : 8u;
    const uint8_t lanes = static_cast<uint8_t>(nbytes / esize);
    std::array<uint8_t, 16> out{};
    for (uint8_t i = 0; i < lanes; ++i) {
        uint64_t val = 0;
        if (subop == 3u) { // zip1
            const uint8_t src = (i & 1u) ? rm : rn;
            val = read_vec_lane_u(c, src, esize, i / 2u);
        } else if (subop == 7u) { // zip2
            const uint8_t src = (i & 1u) ? rm : rn;
            val = read_vec_lane_u(c, src, esize, static_cast<uint8_t>(lanes / 2u + i / 2u));
        } else if (subop == 1u) { // uzp1
            const uint8_t src = (i < lanes / 2u) ? rn : rm;
            const uint8_t idx = (i < lanes / 2u) ? static_cast<uint8_t>(i * 2u) : static_cast<uint8_t>((i - lanes / 2u) * 2u);
            val = read_vec_lane_u(c, src, esize, idx);
        } else if (subop == 5u) { // uzp2
            const uint8_t src = (i < lanes / 2u) ? rn : rm;
            const uint8_t idx = (i < lanes / 2u) ? static_cast<uint8_t>(i * 2u + 1u) : static_cast<uint8_t>((i - lanes / 2u) * 2u + 1u);
            val = read_vec_lane_u(c, src, esize, idx);
        } else if (subop == 2u) { // trn1
            const uint8_t src = (i & 1u) ? rm : rn;
            val = read_vec_lane_u(c, src, esize, i & ~1u);
        } else if (subop == 6u) { // trn2
            const uint8_t src = (i & 1u) ? rm : rn;
            val = read_vec_lane_u(c, src, esize, static_cast<uint8_t>((i & ~1u) + 1u));
        }
        std::memcpy(out.data() + i * esize, &val, esize);
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_rev(A64Cpu& c, uint8_t container_bytes, uint8_t rd, uint8_t rn,
                         uint8_t esize, uint8_t q) {
    const uint8_t nbytes = q ? 16u : 8u;
    std::array<uint8_t, 16> out{};
    const uint8_t elems_per_c = static_cast<uint8_t>(container_bytes / esize);
    const uint8_t containers = static_cast<uint8_t>(nbytes / container_bytes);
    for (uint8_t k = 0; k < containers; ++k) {
        for (uint8_t i = 0; i < elems_per_c; ++i) {
            const uint8_t src_off = static_cast<uint8_t>(k * container_bytes + i * esize);
            const uint8_t dst_off = static_cast<uint8_t>(k * container_bytes + (elems_per_c - 1u - i) * esize);
            std::memcpy(out.data() + dst_off, c.v[rn] + src_off, esize);
        }
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

inline void sem_simd_narrow_widen(A64Cpu& c, A64Op op, uint8_t rd, uint8_t rn, uint8_t esize, uint8_t q) {
    std::array<uint8_t, 16> out{};
    if (op == A64Op::SimdXtn) {
        if (q) std::memcpy(out.data(), c.v[rd], 16);
        const uint8_t dst_esize = static_cast<uint8_t>(esize / 2u);
        const uint8_t count = static_cast<uint8_t>(8u / dst_esize);
        const uint8_t dst_off = q ? 8u : 0u;
        for (uint8_t i = 0; i < count; ++i) {
            const uint64_t v = read_vec_lane_u(c, rn, esize, i);
            std::memcpy(out.data() + dst_off + i * dst_esize, &v, dst_esize);
        }
    } else if (op == A64Op::SimdFcvtn) {
        if (q) std::memcpy(out.data(), c.v[rd], 16);
        const uint8_t dst_off = q ? 8u : 0u;
        if (esize == 8u) {
            for (uint8_t i = 0; i < 2u; ++i) {
                const float f = static_cast<float>(bits_to_f64(read_vec_lane_u(c, rn, 8, i)));
                const uint32_t fb = f32_to_bits(f);
                std::memcpy(out.data() + dst_off + i * 4u, &fb, 4u);
            }
        } else if (esize == 4u) {
            for (uint8_t i = 0; i < 4u; ++i) {
                const uint16_t h = f32_to_fp16(bits_to_f32(static_cast<uint32_t>(read_vec_lane_u(c, rn, 4, i))));
                std::memcpy(out.data() + dst_off + i * 2u, &h, 2u);
            }
        }
    } else if (op == A64Op::SimdFcvtl) {
        const uint8_t src_off = q ? 8u : 0u;
        if (esize == 4u) {
            for (uint8_t i = 0; i < 2u; ++i) {
                uint32_t fb = 0;
                std::memcpy(&fb, c.v[rn] + src_off + i * 4u, 4u);
                const uint64_t db = f64_to_bits(static_cast<double>(bits_to_f32(fb)));
                std::memcpy(out.data() + i * 8u, &db, 8u);
            }
        } else if (esize == 2u) {
            for (uint8_t i = 0; i < 4u; ++i) {
                uint16_t hb = 0;
                std::memcpy(&hb, c.v[rn] + src_off + i * 2u, 2u);
                const uint32_t fb = f32_to_bits(fp16_to_f32(hb));
                std::memcpy(out.data() + i * 4u, &fb, 4u);
            }
        }
    }
    std::memcpy(c.v[rd], out.data(), 16);
}

// Unified single-instruction interpreter dispatch (also verifies semantic consistency)
inline bool exec_a64_data_insn(A64Cpu& c, const A64Insn& insn, uint8_t* image_base = nullptr) {
    switch (insn.op) {
        case A64Op::Nop:
        case A64Op::Hint:
        case A64Op::Barrier:
        case A64Op::Prfm:
            return true;

        case A64Op::Mrs:
            if (insn.subop == 1u) write_gpr(c, insn.rd, c.fpcr, false, true);
            else if (insn.subop == 2u) write_gpr(c, insn.rd, c.fpsr, false, true);
            else if (insn.subop == 3u) write_gpr(c, insn.rd, c.tpidrro_el0, false, true);
            else write_gpr(c, insn.rd, 0, false, true);
            return true;

        case A64Op::Msr:
            if (insn.subop == 1u) c.fpcr = static_cast<uint32_t>(read_gpr(c, insn.rd, false, true));
            else if (insn.subop == 2u) c.fpsr = static_cast<uint32_t>(read_gpr(c, insn.rd, false, true));
            return true;

        case A64Op::Adr:
        case A64Op::Adrp: {
            const uint64_t target_va = static_cast<uint64_t>(insn.imm);
            const uint64_t val = image_base ? (reinterpret_cast<uint64_t>(image_base) + target_va) : target_va;
            write_gpr(c, insn.rd, val, false, true);
            return true;
        }

        case A64Op::Movz:
        case A64Op::Movn:
        case A64Op::Movk:
            sem_mov_wide(c, insn.op, insn.rd, static_cast<uint16_t>(insn.uimm), insn.shift_amt, insn.sf);
            return true;

        case A64Op::AddImm:  sem_add_sub_imm(c, false, false, insn.sf, insn.rd, insn.rn, insn.uimm); return true;
        case A64Op::AddsImm: sem_add_sub_imm(c, false, true,  insn.sf, insn.rd, insn.rn, insn.uimm); return true;
        case A64Op::SubImm:  sem_add_sub_imm(c, true,  false, insn.sf, insn.rd, insn.rn, insn.uimm); return true;
        case A64Op::SubsImm: sem_add_sub_imm(c, true,  true,  insn.sf, insn.rd, insn.rn, insn.uimm); return true;

        case A64Op::AddReg:  sem_add_sub_reg(c, false, false, insn.sf, insn.rd, insn.rn, insn.rm, insn.shift_type, insn.shift_amt); return true;
        case A64Op::AddsReg: sem_add_sub_reg(c, false, true,  insn.sf, insn.rd, insn.rn, insn.rm, insn.shift_type, insn.shift_amt); return true;
        case A64Op::SubReg:  sem_add_sub_reg(c, true,  false, insn.sf, insn.rd, insn.rn, insn.rm, insn.shift_type, insn.shift_amt); return true;
        case A64Op::SubsReg: sem_add_sub_reg(c, true,  true,  insn.sf, insn.rd, insn.rn, insn.rm, insn.shift_type, insn.shift_amt); return true;

        case A64Op::AddExt:  sem_add_sub_ext(c, false, false, insn.sf, insn.rd, insn.rn, insn.rm, insn.extend_type, insn.shift_amt); return true;
        case A64Op::AddsExt: sem_add_sub_ext(c, false, true,  insn.sf, insn.rd, insn.rn, insn.rm, insn.extend_type, insn.shift_amt); return true;
        case A64Op::SubExt:  sem_add_sub_ext(c, true,  false, insn.sf, insn.rd, insn.rn, insn.rm, insn.extend_type, insn.shift_amt); return true;
        case A64Op::SubsExt: sem_add_sub_ext(c, true,  true,  insn.sf, insn.rd, insn.rn, insn.rm, insn.extend_type, insn.shift_amt); return true;

        case A64Op::Adc:  sem_adc_sbc(c, false, false, insn.sf, insn.rd, insn.rn, insn.rm); return true;
        case A64Op::Adcs: sem_adc_sbc(c, false, true,  insn.sf, insn.rd, insn.rn, insn.rm); return true;
        case A64Op::Sbc:  sem_adc_sbc(c, true,  false, insn.sf, insn.rd, insn.rn, insn.rm); return true;
        case A64Op::Sbcs: sem_adc_sbc(c, true,  true,  insn.sf, insn.rd, insn.rn, insn.rm); return true;

        case A64Op::AndImm:
        case A64Op::OrrImm:
        case A64Op::EorImm:
        case A64Op::AndsImm:
            sem_logical_imm(c, insn.op, insn.sf, insn.rd, insn.rn, insn.uimm);
            return true;

        case A64Op::AndReg:
        case A64Op::BicReg:
        case A64Op::OrrReg:
        case A64Op::OrnReg:
        case A64Op::EorReg:
        case A64Op::EonReg:
        case A64Op::AndsReg:
        case A64Op::BicsReg:
            sem_logical_reg(c, insn.op, insn.sf, insn.rd, insn.rn, insn.rm, insn.shift_type, insn.shift_amt);
            return true;

        case A64Op::Sbfm:
        case A64Op::Bfm:
        case A64Op::Ubfm:
            sem_bitfield(c, insn.op, insn.sf, insn.rd, insn.rn, insn.subop, insn.shift_amt, insn.index);
            return true;

        case A64Op::Extr:
            sem_extr(c, insn.sf, insn.rd, insn.rn, insn.rm, insn.shift_amt);
            return true;

        case A64Op::CcmnReg: sem_ccmp(c, true,  false, insn.sf, insn.rn, insn.rm, insn.subop, insn.cond); return true;
        case A64Op::CcmpReg: sem_ccmp(c, false, false, insn.sf, insn.rn, insn.rm, insn.subop, insn.cond); return true;
        case A64Op::CcmnImm: sem_ccmp(c, true,  true,  insn.sf, insn.rn, insn.rm, insn.subop, insn.cond); return true;
        case A64Op::CcmpImm: sem_ccmp(c, false, true,  insn.sf, insn.rn, insn.rm, insn.subop, insn.cond); return true;

        case A64Op::Csel:
        case A64Op::Csinc:
        case A64Op::Csinv:
        case A64Op::Csneg:
            sem_csel(c, insn.op, insn.sf, insn.rd, insn.rn, insn.rm, insn.cond);
            return true;

        case A64Op::Rbit:
        case A64Op::Rev16:
        case A64Op::Rev32:
        case A64Op::Rev64:
        case A64Op::Clz:
        case A64Op::Cls:
            sem_int_1src(c, insn.op, insn.sf, insn.rd, insn.rn);
            return true;

        case A64Op::Lslv:
        case A64Op::Lsrv:
        case A64Op::Asrv:
        case A64Op::Rorv:
        case A64Op::Sdiv:
        case A64Op::Udiv:
            sem_int_2src(c, insn.op, insn.sf, insn.rd, insn.rn, insn.rm);
            return true;

        case A64Op::Madd:
        case A64Op::Msub:
        case A64Op::Smaddl:
        case A64Op::Smsubl:
        case A64Op::Umaddl:
        case A64Op::Umsubl:
        case A64Op::Smulh:
        case A64Op::Umulh:
            sem_int_3src(c, insn.op, insn.sf, insn.rd, insn.rn, insn.rm, insn.ra);
            return true;

        case A64Op::LdrImm:
        case A64Op::Ldur:
        case A64Op::LdrbImm:
        case A64Op::Ldurb:
        case A64Op::LdrsbImm:
        case A64Op::Ldursb:
        case A64Op::LdrhImm:
        case A64Op::Ldurh:
        case A64Op::LdrshImm:
        case A64Op::Ldursh:
        case A64Op::LdrswImm:
        case A64Op::Ldursw:
        case A64Op::LdrReg:
        case A64Op::LdrbReg:
        case A64Op::LdrsbReg:
        case A64Op::LdrhReg:
        case A64Op::LdrshReg:
        case A64Op::LdrswReg: {
            const bool is_reg = (insn.op == A64Op::LdrReg || insn.op == A64Op::LdrbReg || insn.op == A64Op::LdrsbReg ||
                                 insn.op == A64Op::LdrhReg || insn.op == A64Op::LdrshReg || insn.op == A64Op::LdrswReg);
            const uint64_t addr = compute_ea_offset(c, insn.rn, insn.rm, insn.extend_type, insn.shift_amt,
                                                    insn.imm, is_reg, insn.writeback, insn.post_index);
            sem_ldr_gpr(c, insn.rd, addr, insn.esize, insn.is_signed, insn.sf);
            return true;
        }

        case A64Op::StrImm:
        case A64Op::Stur:
        case A64Op::StrbImm:
        case A64Op::Sturb:
        case A64Op::StrhImm:
        case A64Op::Sturh:
        case A64Op::StrReg:
        case A64Op::StrbReg:
        case A64Op::StrhReg: {
            const bool is_reg = (insn.op == A64Op::StrReg || insn.op == A64Op::StrbReg || insn.op == A64Op::StrhReg);
            const uint64_t addr = compute_ea_offset(c, insn.rn, insn.rm, insn.extend_type, insn.shift_amt,
                                                    insn.imm, is_reg, insn.writeback, insn.post_index);
            sem_str_gpr(c, insn.rd, addr, insn.esize);
            return true;
        }

        case A64Op::LdrLit:
        case A64Op::LdrswLit: {
            const uint64_t va = static_cast<uint64_t>(insn.imm);
            const uint64_t addr = image_base ? (reinterpret_cast<uint64_t>(image_base) + va) : va;
            sem_ldr_gpr(c, insn.rd, addr, insn.esize, insn.is_signed, insn.sf);
            return true;
        }

        case A64Op::LdrFpImm:
        case A64Op::LdurFp:
        case A64Op::LdrFpReg: {
            const bool is_reg = (insn.op == A64Op::LdrFpReg);
            const uint64_t addr = compute_ea_offset(c, insn.rn, insn.rm, insn.extend_type, insn.shift_amt,
                                                    insn.imm, is_reg, insn.writeback, insn.post_index);
            sem_ldr_fp(c, insn.rd, addr, insn.esize);
            return true;
        }

        case A64Op::StrFpImm:
        case A64Op::SturFp:
        case A64Op::StrFpReg: {
            const bool is_reg = (insn.op == A64Op::StrFpReg);
            const uint64_t addr = compute_ea_offset(c, insn.rn, insn.rm, insn.extend_type, insn.shift_amt,
                                                    insn.imm, is_reg, insn.writeback, insn.post_index);
            sem_str_fp(c, insn.rd, addr, insn.esize);
            return true;
        }

        case A64Op::LdrFpLit: {
            const uint64_t va = static_cast<uint64_t>(insn.imm);
            const uint64_t addr = image_base ? (reinterpret_cast<uint64_t>(image_base) + va) : va;
            sem_ldr_fp(c, insn.rd, addr, insn.esize);
            return true;
        }

        case A64Op::Ldp:
        case A64Op::Ldpsw:
        case A64Op::Ldnp: {
            const uint64_t addr = compute_ea_offset(c, insn.rn, 31u, 0u, 0u, insn.imm, false, insn.writeback, insn.post_index);
            sem_ldp_gpr(c, insn.rd, insn.rt2, addr, insn.esize, insn.is_signed);
            return true;
        }

        case A64Op::Stp:
        case A64Op::Stnp: {
            const uint64_t addr = compute_ea_offset(c, insn.rn, 31u, 0u, 0u, insn.imm, false, insn.writeback, insn.post_index);
            sem_stp_gpr(c, insn.rd, insn.rt2, addr, insn.esize);
            return true;
        }

        case A64Op::LdpFp:
        case A64Op::LdnpFp: {
            const uint64_t addr = compute_ea_offset(c, insn.rn, 31u, 0u, 0u, insn.imm, false, insn.writeback, insn.post_index);
            sem_ldp_fp(c, insn.rd, insn.rt2, addr, insn.esize);
            return true;
        }

        case A64Op::StpFp:
        case A64Op::StnpFp: {
            const uint64_t addr = compute_ea_offset(c, insn.rn, 31u, 0u, 0u, insn.imm, false, insn.writeback, insn.post_index);
            sem_stp_fp(c, insn.rd, insn.rt2, addr, insn.esize);
            return true;
        }

        case A64Op::Ldar:
        case A64Op::Ldxr:
            sem_ldr_gpr(c, insn.rd, read_gpr(c, insn.rn, true, true), insn.esize, false, insn.sf);
            return true;

        case A64Op::Stlr:
            sem_str_gpr(c, insn.rd, read_gpr(c, insn.rn, true, true), insn.esize);
            return true;

        case A64Op::Stxr:
            sem_str_gpr(c, insn.rd, read_gpr(c, insn.rn, true, true), insn.esize);
            write_gpr(c, insn.rm, 0ULL, false, false);
            return true;

        case A64Op::Cas:
        case A64Op::Ldadd:
        case A64Op::Swp:
            sem_atomic(c, insn.op, insn.rd, insn.rn, insn.rm, insn.esize);
            return true;

        case A64Op::Ld1Mult:
            sem_ld1_mult(c, insn.rd, insn.rn, insn.rm, insn.rcount, insn.q, insn.post_index, insn.uimm);
            return true;
        case A64Op::St1Mult:
            sem_st1_mult(c, insn.rd, insn.rn, insn.rm, insn.rcount, insn.q, insn.post_index, insn.uimm);
            return true;
        case A64Op::Ld1R:
            sem_ld1r(c, insn.rd, insn.rn, insn.rm, insn.esize, insn.q, insn.post_index);
            return true;
        case A64Op::Ld1Single:
            sem_ld1_single(c, insn.rd, insn.rn, insn.rm, insn.esize, insn.index, insn.post_index);
            return true;
        case A64Op::St1Single:
            sem_st1_single(c, insn.rd, insn.rn, insn.rm, insn.esize, insn.index, insn.post_index);
            return true;
        case A64Op::LdNMult:
            sem_ldn_mult(c, insn.rd, insn.rn, insn.rm, insn.rcount, insn.esize, insn.q, insn.post_index, insn.uimm);
            return true;
        case A64Op::StNMult:
            sem_stn_mult(c, insn.rd, insn.rn, insn.rm, insn.rcount, insn.esize, insn.q, insn.post_index, insn.uimm);
            return true;
        case A64Op::LdNR:
            sem_ldnr(c, insn.rd, insn.rn, insn.rm, insn.rcount, insn.esize, insn.q, insn.post_index);
            return true;
        case A64Op::LdNSingle:
            sem_ldn_single(c, insn.rd, insn.rn, insn.rm, insn.rcount, insn.esize, insn.index, insn.post_index);
            return true;
        case A64Op::StNSingle:
            sem_stn_single(c, insn.rd, insn.rn, insn.rm, insn.rcount, insn.esize, insn.index, insn.post_index);
            return true;

        case A64Op::FmovGprToFp:
            if (insn.size == 2u) write_s_bits(c, insn.rd, static_cast<uint32_t>(read_gpr(c, insn.rn, false, false)));
            else write_d_bits(c, insn.rd, read_gpr(c, insn.rn, false, true));
            return true;
        case A64Op::FmovFpToGpr:
            if (insn.size == 2u) write_gpr(c, insn.rd, f32_to_bits(read_s(c, insn.rn)), false, false);
            else write_gpr(c, insn.rd, f64_to_bits(read_d(c, insn.rn)), false, true);
            return true;
        case A64Op::FmovGprToVecTop:
            write_vec_lane_u(c, insn.rd, 8u, 1u, read_gpr(c, insn.rn, false, true));
            return true;
        case A64Op::FmovVecTopToGpr:
            write_gpr(c, insn.rd, read_vec_lane_u(c, insn.rn, 8u, 1u), false, true);
            return true;
        case A64Op::FmovFpImm:
            if (insn.size == 2u) write_s_bits(c, insn.rd, static_cast<uint32_t>(insn.uimm));
            else write_d_bits(c, insn.rd, insn.uimm);
            return true;

        case A64Op::FmovFpReg:
        case A64Op::FabsS:
        case A64Op::FnegS:
        case A64Op::FsqrtS:
        case A64Op::FrintS:
            sem_fp_1src(c, insn.op, insn.size, insn.subop, insn.rd, insn.rn);
            return true;

        case A64Op::FcvtFp:
            sem_fcvt_fp(c, insn.size, insn.esize, insn.rd, insn.rn);
            return true;

        case A64Op::FaddS:
        case A64Op::FsubS:
        case A64Op::FmulS:
        case A64Op::FnmulS:
        case A64Op::FdivS:
        case A64Op::FminS:
        case A64Op::FmaxS:
        case A64Op::FminnmS:
        case A64Op::FmaxnmS:
            sem_fp_2src(c, insn.op, insn.size, insn.rd, insn.rn, insn.rm);
            return true;

        case A64Op::FmaddS:
        case A64Op::FmsubS:
        case A64Op::FnmaddS:
        case A64Op::FnmsubS:
            sem_fp_3src(c, insn.op, insn.size, insn.rd, insn.rn, insn.rm, insn.ra);
            return true;

        case A64Op::FcmpS:  sem_fcmp(c, insn.size, insn.rn, insn.rm, insn.is_scalar); return true;
        case A64Op::FccmpS: sem_fccmp(c, insn.size, insn.rn, insn.rm, insn.subop, insn.cond); return true;
        case A64Op::FcselS: sem_fcsel(c, insn.size, insn.rd, insn.rn, insn.rm, insn.cond); return true;

        case A64Op::ScvtfS: sem_int_to_fp(c, true,  insn.sf, insn.size, insn.rd, insn.rn, insn.shift_amt); return true;
        case A64Op::UcvtfS: sem_int_to_fp(c, false, insn.sf, insn.size, insn.rd, insn.rn, insn.shift_amt); return true;
        case A64Op::FcvtzsS: sem_fp_to_int(c, 3u, true,  insn.sf, insn.size, insn.rd, insn.rn, insn.shift_amt); return true;
        case A64Op::FcvtzuS: sem_fp_to_int(c, 3u, false, insn.sf, insn.size, insn.rd, insn.rn, insn.shift_amt); return true;
        case A64Op::FcvtFpToInt: sem_fp_to_int(c, insn.subop, insn.is_signed, insn.sf, insn.size, insn.rd, insn.rn, 0); return true;

        case A64Op::SimdMovi:
        case A64Op::SimdMvni:
        case A64Op::SimdFmovImm:
            sem_simd_imm(c, insn.op, insn.rd, insn.cmode, insn.subop, static_cast<uint8_t>(insn.uimm), insn.q);
            return true;

        case A64Op::SimdDupElt:
        case A64Op::SimdDupGpr:
        case A64Op::SimdInsElt:
        case A64Op::SimdInsGpr:
        case A64Op::SimdUmov:
        case A64Op::SimdSmov:
            sem_simd_copy(c, insn.op, insn.rd, insn.rn, insn.esize, insn.index, insn.subop, insn.q, insn.sf);
            return true;

        case A64Op::SimdAdd:
        case A64Op::SimdSub:
        case A64Op::SimdMul:
        case A64Op::SimdNeg:
        case A64Op::SimdAbs:
        case A64Op::SimdAnd:
        case A64Op::SimdBic:
        case A64Op::SimdOrr:
        case A64Op::SimdOrn:
        case A64Op::SimdEor:
        case A64Op::SimdNot:
        case A64Op::SimdCmgt:
        case A64Op::SimdCmge:
        case A64Op::SimdCmeq:
        case A64Op::SimdCmhi:
        case A64Op::SimdCmhs:
        case A64Op::SimdCmtst:
            sem_simd_int_alu(c, insn.op, insn.rd, insn.rn, insn.rm, insn.esize, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdMinMaxInt:
            sem_simd_minmax_int(c, insn.subop, insn.rd, insn.rn, insn.rm, insn.esize, insn.q);
            return true;

        case A64Op::SimdCmZero:
            sem_simd_cmzero_int(c, insn.subop, insn.rd, insn.rn, insn.esize, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdAddp:
            sem_simd_addp_int(c, insn.rd, insn.rn, insn.rm, insn.esize, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdAcrossInt:
            sem_simd_across_int(c, insn.subop, insn.rd, insn.rn, insn.esize, insn.q);
            return true;

        case A64Op::SimdBsl:
        case A64Op::SimdBit:
        case A64Op::SimdBif:
            sem_simd_bitwise3(c, insn.op, insn.rd, insn.rn, insn.rm, insn.q);
            return true;

        case A64Op::SimdFadd:
        case A64Op::SimdFsub:
        case A64Op::SimdFmul:
        case A64Op::SimdFmulx:
        case A64Op::SimdFdiv:
        case A64Op::SimdFmla:
        case A64Op::SimdFmls:
        case A64Op::SimdFmin:
        case A64Op::SimdFmax:
        case A64Op::SimdFminnm:
        case A64Op::SimdFmaxnm:
        case A64Op::SimdFcmeq:
        case A64Op::SimdFcmge:
        case A64Op::SimdFcmgt:
            sem_simd_fp_2op(c, insn.op, insn.rd, insn.rn, insn.rm, insn.esize, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdFmulElt:
        case A64Op::SimdFmlaElt:
        case A64Op::SimdFmlsElt:
            sem_simd_fp_elt(c, insn.op, insn.rd, insn.rn, insn.rm, insn.index, insn.esize, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdFabs:
        case A64Op::SimdFneg:
        case A64Op::SimdFsqrt:
        case A64Op::SimdFrint:
        case A64Op::SimdFcmZero:
        case A64Op::SimdScvtf:
        case A64Op::SimdUcvtf:
        case A64Op::SimdFcvtzs:
        case A64Op::SimdFcvtzu:
            sem_simd_fp_1op(c, insn.op, insn.subop, insn.rd, insn.rn, insn.esize, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdFaddp:
        case A64Op::SimdFmaxp:
        case A64Op::SimdFminp:
            sem_simd_pairwise_fp(c, insn.op, insn.subop, insn.rd, insn.rn, insn.rm, insn.esize, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdFmaxv:
            sem_simd_across_fp(c, true, insn.subop != 0u, insn.rd, insn.rn, insn.esize, insn.q);
            return true;
        case A64Op::SimdFminv:
            sem_simd_across_fp(c, false, insn.subop != 0u, insn.rd, insn.rn, insn.esize, insn.q);
            return true;

        case A64Op::SimdShlImm:
        case A64Op::SimdSshrImm:
        case A64Op::SimdUshrImm:
        case A64Op::SimdSliImm:
        case A64Op::SimdSriImm:
        case A64Op::SimdShrnImm:
            sem_simd_shift_imm(c, insn.op, insn.rd, insn.rn, insn.esize, insn.shift_amt, insn.q, insn.is_scalar);
            return true;

        case A64Op::SimdExt:
            sem_simd_ext(c, insn.rd, insn.rn, insn.rm, insn.index, insn.q);
            return true;

        case A64Op::SimdTbl:
        case A64Op::SimdTbx:
            sem_simd_tbl_tbx(c, insn.op == A64Op::SimdTbx, insn.rd, insn.rn, insn.rm, insn.rcount, insn.q);
            return true;

        case A64Op::SimdSshll:
        case A64Op::SimdUshll:
            sem_simd_shll(c, insn.op == A64Op::SimdUshll, insn.rd, insn.rn, insn.esize, insn.shift_amt, insn.q);
            return true;

        case A64Op::SimdPerm:
            sem_simd_perm(c, insn.subop, insn.rd, insn.rn, insn.rm, insn.esize, insn.q);
            return true;

        case A64Op::SimdRev:
            sem_simd_rev(c, insn.subop, insn.rd, insn.rn, insn.esize, insn.q);
            return true;

        case A64Op::SimdXtn:
        case A64Op::SimdFcvtn:
        case A64Op::SimdFcvtl:
            sem_simd_narrow_widen(c, insn.op, insn.rd, insn.rn, insn.esize, insn.q);
            return true;

        default:
            return false;
    }
}

} // namespace sensibility::recomp
