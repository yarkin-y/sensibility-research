// Self-test for the System V AMD64 <-> Microsoft x64 ABI thunks in sysv_abi_x64.asm.
//
// In Sensibility these thunks let a Windows process call into unmodified x86_64 Mach-O code
// (which uses the System V calling convention) and let that code call back into Windows-side
// shims for the macOS library functions it imports. This standalone sample exercises both
// directions without any Apple code:
//
//   1. Forward:  MS x64 C++  --sensibility_sysv_invoke-->  System V callee (written in MASM)
//   2. Reverse:  System V caller --JIT import thunk--> sensibility_sysv_import_entry
//                --> sensibility_shim_dispatch (MS x64 C++) --> back to System V caller
//
// Build: see README.md in this folder.

#include <windows.h>

#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

// ---- Register frames shared with the assembly (offsets are load-bearing) -------------------
struct alignas(16) SysVCallFrame {
    uint64_t target_fn = 0;                 // 0x00
    uint64_t gp[6]{};                       // 0x08: rdi, rsi, rdx, rcx, r8, r9
    uint64_t stack_arg_count = 0;           // 0x38
    uint64_t stack_args[12]{};              // 0x40: args[6..17]
    alignas(16) uint8_t xmm[8][16]{};       // 0xA0: xmm0..xmm7
    uint64_t ret_rax = 0;                   // 0x120
    uint64_t ret_rdx = 0;                   // 0x128
    alignas(16) uint8_t ret_xmm0[16]{};     // 0x130
    alignas(16) uint8_t ret_xmm1[16]{};     // 0x140
};
static_assert(offsetof(SysVCallFrame, stack_arg_count) == 0x38);
static_assert(offsetof(SysVCallFrame, xmm) == 0xA0);
static_assert(offsetof(SysVCallFrame, ret_rax) == 0x120);
static_assert(offsetof(SysVCallFrame, ret_xmm0) == 0x130);

struct alignas(16) SysVImportContext {
    uint64_t gp[6]{};                            // 0x00
    const uint64_t* caller_stack_args = nullptr; // 0x30
    uint64_t ret_rax = 0;                        // 0x38
    uint64_t ret_rdx = 0;                        // 0x40
    uint64_t reserved48 = 0;                     // 0x48
    alignas(16) uint8_t xmm[8][16]{};            // 0x50
    alignas(16) uint8_t ret_xmm0[16]{};          // 0xD0
    alignas(16) uint8_t ret_xmm1[16]{};          // 0xE0
};
static_assert(sizeof(SysVImportContext) == 0xF0);
static_assert(offsetof(SysVImportContext, ret_xmm0) == 0xD0);

extern "C" {
void sensibility_sysv_invoke(SysVCallFrame* frame);
void sensibility_sysv_import_entry();
uint64_t sensibility_sysv_selftest_callee(uint64_t, uint64_t, uint64_t, uint64_t,
                                          uint64_t, uint64_t, uint64_t, uint64_t);
void sensibility_shim_dispatch(uint32_t import_id, SysVImportContext* ctx);
}

// ---- Minimal shim registry + JIT import thunks ---------------------------------------------
using ShimFn = void (*)(SysVImportContext*);
static std::vector<ShimFn> g_shims;

extern "C" void sensibility_shim_dispatch(uint32_t import_id, SysVImportContext* ctx) {
    if (import_id < g_shims.size() && g_shims[import_id]) g_shims[import_id](ctx);
}

// Emits:  mov r10d, imm32 ; mov rax, imm64 ; jmp rax
// so that every imported symbol gets a unique entry point that tags the call with its id.
static void* make_import_thunk(uint32_t id) {
    uint8_t code[] = {0x41, 0xBA, 0, 0, 0, 0,                 // mov r10d, id
                      0x48, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0,     // mov rax, entry
                      0xFF, 0xE0};                            // jmp rax
    const uint64_t entry = reinterpret_cast<uint64_t>(&sensibility_sysv_import_entry);
    std::memcpy(code + 2, &id, 4);
    std::memcpy(code + 8, &entry, 8);
    void* mem = VirtualAlloc(nullptr, sizeof(code), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    std::memcpy(mem, code, sizeof(code));
    DWORD old = 0;
    VirtualProtect(mem, sizeof(code), PAGE_EXECUTE_READ, &old);
    FlushInstructionCache(GetCurrentProcess(), mem, sizeof(code));
    return mem;
}

static int g_failures = 0;
static void check(bool ok, const char* what) {
    std::printf("[%s] %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++g_failures;
}

int main() {
    // 1. Forward call: 6 integer registers + 2 stack arguments + 8 XMM registers.
    SysVCallFrame f{};
    f.target_fn = reinterpret_cast<uint64_t>(&sensibility_sysv_selftest_callee);
    for (int i = 0; i < 6; ++i) f.gp[i] = 10ull * (i + 1);   // 10..60
    f.stack_arg_count = 2;
    f.stack_args[0] = 70;
    f.stack_args[1] = 80;
    for (int i = 0; i < 8; ++i) {
        const float v = 0.5f * static_cast<float>(i + 1);    // 0.5..4.0, sum 18
        std::memcpy(f.xmm[i], &v, 4);
    }
    sensibility_sysv_invoke(&f);
    float fsum = 0.0f;
    std::memcpy(&fsum, f.ret_xmm0, 4);
    check(f.ret_rax == 360, "forward: 6 GPR + 2 stack args summed in System V callee (RAX)");
    check(f.ret_rdx == (70ull ^ 80ull), "forward: secondary return register (RDX)");
    check(std::fabs(fsum - 18.0f) < 1e-6f, "forward: XMM0..XMM7 passed, XMM0 returned");

    // 2. Reverse call: System V code calls an "imported" function implemented in C++.
    g_shims.push_back([](SysVImportContext* ctx) {
        uint64_t total = ctx->caller_stack_args[0];
        for (uint64_t v : ctx->gp) total += v;
        ctx->ret_rax = total;
        float x0 = 0.0f;
        std::memcpy(&x0, ctx->xmm[0], 4);
        const float r = x0 * 2.5f;
        std::memcpy(ctx->ret_xmm0, &r, 4);
    });
    void* thunk = make_import_thunk(0);

    SysVCallFrame r{};
    r.target_fn = reinterpret_cast<uint64_t>(thunk);
    for (int i = 0; i < 6; ++i) r.gp[i] = static_cast<uint64_t>(i + 1);  // 1..6
    r.stack_arg_count = 1;
    r.stack_args[0] = 7;
    const float arg = 4.0f;
    std::memcpy(r.xmm[0], &arg, 4);
    sensibility_sysv_invoke(&r);
    float rx = 0.0f;
    std::memcpy(&rx, r.ret_xmm0, 4);
    check(r.ret_rax == 28, "reverse: JIT thunk captured 6 GPR + stack arg in C++ shim");
    check(std::fabs(rx - 10.0f) < 1e-6f, "reverse: float result returned through XMM0");

    VirtualFree(thunk, 0, MEM_RELEASE);
    std::printf("\n%s\n", g_failures == 0 ? "All ABI thunk checks passed." : "Some checks FAILED.");
    return g_failures == 0 ? 0 : 1;
}
