# `abi-thunks` — System V AMD64 ↔ Microsoft x64 ABI Bridge (MASM64 + C++20)

Hand-written MASM64 (`ml64`) calling-convention bridge used in **Phase 4** of Sensibility to invoke macOS `x86_64` Mach-O functions directly inside a native Windows x64 process and route callbacks back to Windows C++ shims.

## Calling-Convention Differences Bridged
| Property | macOS System V AMD64 | Windows Microsoft x64 |
| :--- | :--- | :--- |
| Integer arguments | `RDI, RSI, RDX, RCX, R8, R9` | `RCX, RDX, R8, R9` |
| Floating-point arguments | `XMM0–XMM7` | `XMM0–XMM3` |
| Callee-saved GPRs | `RBX, RBP, R12–R15` | `RBX, RBP, RDI, RSI, R12–R15` |
| Callee-saved XMMs | None | `XMM6–XMM15` |
| Shadow space | None (128-byte red zone) | 32-byte home space |
| Stack probing | `___chkstk_darwin` (`RAX` bytes) | `__chkstk` |

## What the Self-Test Verifies
- Round-trip Windows → System V → Windows register preservation (`RDI`, `RSI`, `XMM6–XMM15`, `MXCSR`)
- 16-byte stack alignment across nested calls and `___chkstk_darwin` multi-page stack probes
- Runtime JIT-emitted import thunk dispatch

## Build & Run (Windows x64)
```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
.\build\abi-thunk-selftest.exe
```
