# Architecture & Verification Notes

This note summarizes three core engineering design decisions behind Sensibility and surfaces the bundle triage & codebase composition breakdown from the research report.

## 1. Bundle Triage & Clean-Room Codebase Breakdown

Before writing any loader or recompiler code, `macho-triage` classified all 88 Mach-O binaries inside the Logic Pro 13.0 bundle into four execution tiers based on architecture slices, dynamic library dependencies, and Objective-C/Swift runtime surface:

![Bundle Triage and Codebase Composition](figures/fig2_triage_codebase.png)

- **Tier 1 (41 binaries):** Pure C/C++ DSP and audio-engine frameworks (`MADSP`, `MAAudioEngine`, `MACore`)—prime targets for headless bridging and AOT recompilation.
- **Tier 2 (20 binaries):** Mixed C++/ObjC utility libraries with bounded Foundation surface.
- **Tier 3 (20 binaries):** AppKit/UIKit/SwiftUI interface layers intentionally kept out of scope for headless execution.
- **Quarantined (7 binaries):** Licensing, signing, and platform-security components strictly excluded under the non-circumvention boundary.

## 2. System V AMD64 ↔ Microsoft x64 ABI Thunking

macOS `x86_64` binaries expect the System V AMD64 ABI, while Windows hosts execute under Microsoft x64. Rather than emulating instructions, Sensibility bridges calls directly in `abi-thunks/sysv_abi_x64.asm`:

- **Outbound calls (Win64 → SysV):** Saves Windows callee-saved registers (`RDI`, `RSI`, `XMM6–XMM15`, `MXCSR`), remaps arguments into System V registers (`RDI, RSI, RDX, RCX, R8, R9` + `XMM0–XMM7`), maintains 16-byte stack alignment, and invokes the Mach-O entry point directly.
- **Inbound shim calls (SysV → Win64):** Runtime-generated import thunks translate System V calls into Windows x64 shims (`darwin_shim`, `vdsp_shim`) with proper 32-byte shadow space and `___chkstk_darwin` stack probing.

## 3. Formal Equivalence with Z3 (`QF_BVFP`)

In Phase 5, every lifted ARM64→x86_64 SSE2 floating-point sequence is checked at two layers:
1. **Universal SMT theorems (`verify_phase5_z3.py --theorems-only`):** Bit-vector + IEEE-754 floating-point (`QF_BVFP`) proofs showing zero counterexamples (`unsat`) across all $2^{32}$ / $2^{64}$ inputs, including `-0.0`, subnormals, infinities, and quiet/signaling NaNs.
2. **Independent emulator oracle (`verify_phase5_unicorn.py`):** Differential trace comparison against Unicorn 2.1.4 (QEMU AArch64) verifying `0`-ULP agreement across 10 subsystem groups.
