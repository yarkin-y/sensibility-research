# `a64-decoder` — ARMv8-A Instruction Decoder & IEEE-754/NEON Semantics (C++20)

Dependency-free C++20 ARMv8-A (`arm64`) instruction decoder, disassembler, and bit-exact scalar/NEON semantic execution engine extracted directly from **Phase 5** of Sensibility's AOT recompiler.

## Highlights
- Decodes **99.95%** of `MAAudioEngine` (2.50M instructions) and `MADSP` arm64 (3.41M instructions)
- Implements bit-exact ARMv8-A IEEE-754-2008 floating-point rules, including `FMINNM`/`FMAXNM` NaN suppression and `-0.0` precedence
- Supports 128-bit AdvSIMD (`4S` / `2D`) vector DSP primitives (`FADD`, `FMLA`, `FMINNM`, `DUP`, `ADDV`, lane permutes) with optional x86_64 SSE2 lowering

## Build & Run
```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
.\build\a64-decoder.exe --selftest
```
You can also pass raw 32-bit hex instruction words directly:
```powershell
.\build\a64-decoder.exe 9100A020 4E21D400 4E22CC20 D65F03C0
```
