<div align="center">

# Sensibility

### Native Windows x64 Interoperability for Logic Pro via Binary Bridging, AOT ARM64 Recompilation & Formal Verification

![C++20](https://img.shields.io/badge/C%2B%2B-20-00599C?logo=cplusplus&logoColor=white)
![MASM64](https://img.shields.io/badge/asm-MASM64-6E4C13)
![Z3 + Unicorn](https://img.shields.io/badge/verified-Z3%20%2B%20Unicorn-1B365D)
![Platform](https://img.shields.io/badge/platform-Windows%20x64-0078D6?logo=windows&logoColor=white)
![Status](https://img.shields.io/badge/status-Phase%205%20of%207%20Complete-2A7B88)

**[Read the Technical Research Report (PDF, 7 pages)](paper/Sensibility_Research_Paper.pdf)**

</div>

---

## Overview

Logic Pro is a flagship professional digital audio workstation (DAW) exclusive to macOS. **Sensibility** is a long-term independent systems engineering project building a native Windows x64 counterpart with two goals (pinned baseline: Logic Pro Creator Studio 13.0, build 7801, macOS 26.5.2):

1. **Bit-exact DSP and engine parity:** Rendered audio and internal engine math match Logic Pro with formal 0-ULP verification.
2. **Lossless `.logicx` project interchange:** Native Logic projects open, edit, and save on Windows while remaining intact in macOS Logic Pro.

Rather than emulating all of macOS or manually rewriting 300+ MB of proprietary machine code, Sensibility combines three complementary techniques:

- **Load** Apple's existing `x86_64` Universal slices directly into a Windows process (`MADSP.framework` and closure).
- **Recompile** `arm64`-only engine code (`MAAudioEngine.framework`) ahead of time into strict-FP C++20 + SSE2, gated by Z3 SMT proofs and Unicorn AArch64 emulation.
- **Replace** macOS UI and audio drivers with native Windows subsystems.

This repository is a **curated public portfolio** containing the full technical report, visual architecture/verification figures, two standalone buildable C++20/MASM64 code samples, and the Phase 5 formal verification harnesses.

## Verified Engineering Highlights (Phases 1–5 Complete)

All **3/3 CTest suites** and **31/31 verification groups** pass in both `Release` (`/O2 /fp:strict`) and `Debug` (`/Od /fp:strict`) builds with **0 compiler warnings**.

| Area | Result |
| --- | --- |
| **Codebase scale** | **27,803 active LOC** of C++20, MASM64, and verification tooling (`0` compiler warnings) |
| **Mach-O triage** | All **88** bundle binaries classified automatically (`41` Tier-1, `20` Tier-2, `20` Tier-3, `7` Quarantined) |
| **Project format** | **49 / 49** `.logicx` projects round-trip bit-identically; direct PCM24 render matches macOS bounce with **0-sample error** |
| **`x86_64` binary bridge** | `MADSP.framework` loaded natively on Windows: **159,293** rebases, **18,456** symbol binds, **101** active shims, **186** plug-ins registered, **0** unimplemented calls |
| **DSP invariance & fuzzing** | All 7 compressor circuits, Channel EQ, 14-room ChromaVerb, FFT Convolver, and MoogTFilter pass **500 / 500** randomized fuzz runs at **0-ULP** block-size invariance |
| **ARM64 static recompiler** | **99.95%** instruction decode coverage across `MAAudioEngine` (`2.50M` insns) & `MADSP` arm64 (`3.41M` insns); `827` jump tables resolved |
| **Formal Z3 & Unicorn gate** | **938 / 938** Z3 `QF_BVFP` SMT-LIB 2.6 obligations proven **`unsat`**, **270,336** differential fuzz trials (`0` mismatches), and **10 / 10** Unicorn AArch64 subsystem groups at **0-ULP** parity |

## Architecture

![Sensibility three-tier hybrid architecture](docs/figures/fig1_architecture.png)

| Tier | Technique | Status |
| --- | --- | --- |
| **1. `x86_64` binary bridge** | Custom PE-hosted Mach-O64 loader, hand-written MASM64 System V ↔ MS x64 ABI thunks, scoped Darwin / CoreFoundation / `vDSP` shims | **Complete** |
| **2. ARM64 AOT recompiler** | AArch64 → C++20 static lifter with strict 128-bit SSE2 lowering (`/fp:strict`), Z3 `QF_BVFP` SMT proofs, and Unicorn AArch64 trace replay | **Complete** |
| **3. Native Windows host** | Offline strict-FP engine active today; lock-free ASIO / WASAPI DAG, VST3 / CLAP hosting, and Direct3D 12 / Vulkan UI in Phase 6 | **Next** |

### Phase 5 Formal Verification & Coverage

![AArch64 decode coverage and Z3 formal proof distribution](docs/figures/fig3_recomp_verification.png)

## Roadmap

![Sensibility seven-phase engineering roadmap](docs/figures/fig4_roadmap.png)

| Phase | Scope | Status |
| --- | --- | --- |
| **P1** | Strict-FP C++20 foundation, 88-binary Mach-O triage tool, lossless `.logicx` container | **Complete** |
| **P2** | Verified 8-dylib macOS `26.5.2` `dyld` corpus, Obj-C/Swift/C++ vtable & cross-slice symbol DB | **Complete** |
| **P3** | `.logicx` (`ProjectData`) schema recovery (tempo, regions, fades, MIDI/SMF, automation) & in-place editor | **Complete** |
| **P4** | Headless `x86_64` Mach-O loader, MASM64 ABI thunks & 101 Darwin/`vDSP` shims hosting 186 `MADSP` plug-ins | **Complete** |
| **P5** | AOT ARM64 → C++20 static recompiler, strict SSE2 lowering, Z3 (`938/938 unsat`) & Unicorn (`10/10 0-ULP`) gate | **Complete** |
| **P6** | Lock-free ASIO / WASAPI Exclusive audio graph (`RealtimeSanitizer`), VST3/CLAP interop & Direct3D 12 / Vulkan UI | **Next** |
| **P7** | Unattended 100+ project Mac ↔ Windows differential corpus CI, AAF/SMF/BWF parity & clean-machine BYOB pilot | **Planned** |

## Repository Contents

```text
sensibility-research/
├── paper/
│   └── Sensibility_Research_Paper.pdf       # Full 7-page technical research report
├── docs/figures/                            # Architecture, triage, verification & roadmap charts
├── showcase/
│   ├── macho-triage/                        # Standalone C++20 Mach-O / Universal binary analyzer
│   ├── abi-thunks/                          # Hand-written MASM64 System V <-> MS x64 ABI bridge + self-test
│   ├── build.ps1                            # Builds and runs both native Windows C++20/MASM64 samples
│   └── verification/
│       ├── verify_phase5_z3.py              # Z3 5.5.0 QF_BVFP formal proof runner (938/938 unsat)
│       └── verify_phase5_unicorn.py         # Independent Unicorn/QEMU AArch64 0-ULP trace oracle
├── LICENSE
└── README.md
```

## Standalone Code Samples & Verification Harnesses

All code samples below are extracted cleanly from the private repository and contain **zero Apple binaries or proprietary data**.

### [`showcase/macho-triage`](showcase/macho-triage) — Dependency-Free Mach-O / FAT Analyzer (C++20)
Parses Universal (`FAT`) and 64-bit Mach-O headers, load commands, segments/sections, ULEB128 `LC_FUNCTION_STARTS`, chained fixups, export tries, Objective-C/Swift metadata, and `@rpath` dependency edges, automatically classifying binaries into migration tiers and quarantining licensing/telemetry modules.

### [`showcase/abi-thunks`](showcase/abi-thunks) — System V AMD64 ↔ Microsoft x64 ABI Bridge (MASM64 + C++)
Hand-written MASM64 thunks bridging macOS System V AMD64 and Windows x64 calling conventions—preserving callee-saved `XMM6–XMM15` and `MXCSR`, aligning stacks, implementing `___chkstk_darwin`, and exercising a full round-trip JIT-emitted import thunk self-test.

### [`showcase/verification`](showcase/verification) — Phase 5 Formal SMT & AArch64 Emulator Oracles (Python)
- `verify_phase5_z3.py`: Runs `z3-solver` over generated `QF_BVFP` SMT-LIB 2.6 obligations (`18` universal SSE2 vector lowering theorems + `920` binary pure-block slices = `938/938 unsat`).
- `verify_phase5_unicorn.py`: Independent Unicorn/QEMU AArch64 (`2.1.4`) Mach-O emulator replaying all `10` lifted subsystem groups at `0`-ULP bitwise parity.

**Build & run the C++20/MASM64 samples** (Windows x64, Visual Studio 2022+ C++ Build Tools, CMake, Ninja):

```powershell
powershell -ExecutionPolicy Bypass -File .\showcaseuild.ps1
.\showcase\macho-triageuild\macho-triage.exe "C:\path	o\Any.app"
```

## Skills Demonstrated

- **Low-level systems & binary engineering:** Custom Mach-O64 executable loading, chained fixup relocations, export tries, MASM64 calling-convention thunks, virtual memory protection.
- **Compiler & static recompilation:** AArch64 instruction decoding (`99.95%` coverage), CFG & jump-table recovery, strict IEEE-754 (`/fp:strict`) SSE2 lowering with ARM canonical NaN semantics.
- **Formal verification & testing:** Z3 `QF_BVFP` SMT proving, Unicorn/QEMU AArch64 differential emulation, randomized fuzzing, block-size invariance, and lossless container round-trip testing.
- **Audio / DSP engineering:** Bit-exact PCM/Float32 rendering, ULP-level comparison, real-time audio graph architecture.

## Why the Full Source Is Private

Sensibility is actively progressing toward Phases 6 and 7, and its final licensing model has not yet been decided. This public portfolio shares the architecture, verified benchmarks, and representative code; I am happy to walk through the full private codebase during technical interviews.

## Legal & Clean-Room Policy

Sensibility is an independent interoperability research project and is **not affiliated with, endorsed by, or sponsored by Apple Inc.** Logic Pro and macOS are trademarks of Apple Inc. All tooling follows a strict **Bring Your Own Licensed Bundle (BYOB)** policy: no Apple binaries, disassembly, lookup tables, or factory assets are stored or distributed. Licensing, receipt, subscription, and telemetry frameworks are permanently quarantined and never loaded, patched, or bypassed.

## Author

**yarkin-y** · [github.com/yarkin-y](https://github.com/yarkin-y)

Copyright © 2026 yarkin-y. All rights reserved. See [LICENSE](LICENSE).
