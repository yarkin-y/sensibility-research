# `verification` — Phase 5 Formal Equivalence & Hardware-Emulator Oracles

Independent verification harnesses used in **Phase 5.3** to prove bit-exact (`0`-ULP) equivalence between Sensibility's lifted ARM64→x86_64 SSE2 code and ARMv8-A semantics:

1. **`verify_phase5_z3.py` (Z3 SMT-LIB 2.6 `QF_BVFP`):**
   - Proves universal bit-exactness of x86_64 SSE2 vector lowering against ARMv8-A IEEE-754-2008 semantics (including NaN propagation, signaling NaN quieting, and signed zero).
   - Run standalone in CI or locally without any Apple binaries:
     ```bash
     pip install z3-solver
     python verify_phase5_z3.py --theorems-only --json-out z3_report.json
     ```
2. **`verify_phase5_unicorn.py` (Unicorn / QEMU AArch64 Oracle):**
   - Loads user-supplied BYOB `arm64` Mach-O frameworks into an independent Unicorn AArch64 CPU emulator to export golden IEEE-754 `uint32`/`uint64` register/memory traces for differential comparison against native Windows x64 execution.
