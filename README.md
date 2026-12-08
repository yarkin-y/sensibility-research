<div align="center">

# Sensibility

### Native Windows x64 Interoperability for Logic Pro via Binary Bridging, AOT ARM64 Recompilation & Formal Verification

[![CI](https://github.com/yarkin-y/sensibility-research/actions/workflows/ci.yml/badge.svg)](https://github.com/yarkin-y/sensibility-research/actions/workflows/ci.yml)
![C++20 / MASM64](https://img.shields.io/badge/C%2B%2B20%20%2F%20MASM64-00599C?logo=cplusplus&logoColor=white)
![Z3 + Unicorn](https://img.shields.io/badge/verified-Z3%20%2B%20Unicorn-1B365D)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?logo=windows&logoColor=white)
![Status](https://img.shields.io/badge/status-Phase%205%20of%207%20Complete-2A7B88)

**[Read the Technical Research Report (PDF, 7 pages)](Sensibility_Research_Paper.pdf)** · **[Architecture Notes](docs/architecture.md)**

</div>

---

## Overview

**Sensibility** is a clean-room systems engineering project that executes Apple **Logic Pro Creator Studio 13.0** DSP engines natively on **Windows 11 x64**—with zero virtualization, zero macOS guest OS, and zero redistributed Apple binaries.

Because macOS 26 / Logic Pro 13.0 ships **universal (`x86_64` + `arm64`)** frameworks for `MADSP` but **arm64-only** binaries for `MAAudioEngine`, Sensibility combines a custom PE-hosted Mach-O64 loader + MASM64 ABI bridge with an ahead-of-time (AOT) ARM64-to-x86_64 static recompiler verified bit-for-bit using **Z3 SMT (`QF_BVFP`)** and **Unicorn (QEMU AArch64)**.

This repository is a **curated public portfolio** containing the full technical report, visual architecture/verification figures, four standalone buildable C++20/MASM64 code samples (CI-verified on Windows x64), and the Phase 5 formal verification harnesses.

## Verified Results (Phases 1–5)

| Metric | Verified Result |
| :--- | :--- |
| **Codebase scale** | **27,803 active LOC** of C++20, MASM64, and verification tooling (`0` compiler warnings) |
| **Test suites** | **3/3 CTest suites (31/31 groups)** passing in `Release` (`/O2 /fp:strict`) and `Debug` |
| **Bundle triage** | **88 binaries** parsed & classified (41 Tier-1, 20 Tier-2, 20 Tier-3, 7 Quarantined) |
| **`.logicx` container** | **49/49 packages** lossless round-trip; `0`-sample PCM24 error vs. macOS `split-04.wav` |
| **`MADSP` `x86_64` bridge** | **8 modules**, 159,293 rebases, 18,456 binds, 101 shims, **186 plug-ins**, 500/500 fuzz `0`-ULP |
| **ARM64 AOT decode** | **99.95%** across `MAAudioEngine` (2.50M insns) and `MADSP` arm64 (3.41M insns) |
| **Formal verification** | **938/938 Z3 5.5.0 `QF_BVFP` `unsat`**, 270,336 fuzz trials (`0` mismatches), 10/10 Unicorn groups `0`-ULP |

## Architecture

![Sensibility Dual-Path Interoperability Architecture](docs/figures/fig1_architecture.png)

Sensibility resolves the mixed-architecture problem through two native Windows x64 execution paths:

| Path | Mechanism | Status |
| :--- | :--- | :--- |
| **1. `x86_64` binary bridge** | Custom PE-hosted Mach-O64 loader, hand-written MASM64 System V ↔ MS x64 ABI thunks, scoped Darwin / CoreFoundation / `vDSP` shims | **Complete** |
| **2. `arm64` AOT recompiler** | ARMv8-A decoder, CFG & jump-table recovery, C++20/SSE2 lifter, Z3 SMT + Unicorn AArch64 formal equivalence gate | **Complete** |

## Formal Verification Pipeline

![Phase 5 ARM64 Recompilation and Formal Verification](docs/figures/fig3_recomp_verification.png)

## Roadmap (Phases 1–7)

![Sensibility Project Roadmap](docs/figures/fig4_roadmap.png)

| Phase | Milestone | Status |
| :--- | :--- | :--- |
| **P1** | Native `.logicx` parser (`bplist00`, `ProjectData`, 19 FourCC records) & WAV/PCM24 render | **Complete** |
| **P2** | Universal Mach-O bundle triage (88 binaries) & dyld symbol corpus extraction | **Complete** |
| **P3** | C++20 native engine rewrite (27.8k LOC, zero warnings, full test harness) | **Complete** |
| **P4** | Headless `x86_64` Mach-O loader, MASM64 ABI thunks & 101 Darwin/`vDSP` shims hosting 186 `MADSP` plug-ins | **Complete** |
| **P5** | Static ARM64→x86_64 AOT recompiler + Z3 (`QF_BVFP`) & Unicorn AArch64 verification | **Complete** |
| **P6** | Native Windows UI (`Direct2D`/`WASAPI`) & interactive real-time DSP transport | **Planned** |
| **P7** | Production packaging, installer & end-to-end user-supplied BYOB workflow | **Planned** |

## Repository Layout

```text
sensibility-research/
├── .github/workflows/ci.yml           # Windows x64 MSVC/MASM64 CI + Z3 formal proofs
├── Sensibility_Research_Paper.pdf     # 7-page technical report (Phases 1–5)
├── docs/
│   ├── architecture.md                # Deep-dive notes on ABI thunks, Z3 & bundle triage
│   └── figures/                       # Architecture, triage, verification & roadmap PNGs
├── macho-triage/                      # Standalone C++20 Mach-O / Universal binary analyzer
├── abi-thunks/                        # Hand-written MASM64 System V <-> MS x64 ABI bridge + self-test
├── a64-decoder/                       # Standalone C++20 ARMv8-A decoder & IEEE-754/NEON semantics
├── bplist/                            # Standalone C++20 Apple bplist00 binary plist parser
├── verification/                      # Phase 5 Z3 (QF_BVFP) & Unicorn AArch64 verification harnesses
├── build.ps1                          # Builds and runs all 4 native Windows C++20/MASM64 samples
├── LICENSE                            # MIT License (for public showcase samples & scripts)
└── README.md
```

## Buildable Code Samples

- **[`macho-triage/`](macho-triage):** Zero-dependency C++20 Universal/64-bit Mach-O binary analyzer (`LC_SEGMENT_64`, `LC_SYMTAB`, `LC_FUNCTION_STARTS`, `LC_DYLD_CHAINED_FIXUPS`, ObjC/Swift metadata, JSON output).
- **[`abi-thunks/`](abi-thunks):** Hand-written MASM64 thunks bridging macOS System V AMD64 and Windows x64 calling conventions (`XMM6–XMM15`, `MXCSR`, stack alignment, `___chkstk_darwin`, JIT import thunk self-test).
- **[`a64-decoder/`](a64-decoder):** Standalone C++20 ARMv8-A instruction decoder, disassembler, and bit-exact IEEE-754/NEON execution engine with self-test and CLI hex disassembler.
- **[`bplist/`](bplist):** Dependency-free C++20 Apple `bplist00` binary plist parser with synthetic binary-plist unit test and JSON pretty-printer.
- **[`verification/`](verification):** Independent Z3 SMT (`QF_BVFP`) theorem prover (`--theorems-only` runs in CI with zero Apple binaries) and Unicorn 2.1.4 AArch64 hardware-emulator oracle.

**Build & run all four native samples** (Windows x64, Visual Studio 2022+ C++ Build Tools, CMake, Ninja):

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
.\macho-triage\build\macho-triage.exe "C:\path\to\TargetBundle.app"
```

## Legal & Clean-Room Boundary

Sensibility strictly follows a **Bring-Your-Own-Binaries (BYOB)** model. This repository contains **zero** Apple binaries, disassembly, extracted lookup tables, proprietary headers, or DRM/licensing code. All public code samples, figures, and verification harnesses are original clean-room implementations authored for research and interoperability.

Licensed under the [MIT License](LICENSE).
