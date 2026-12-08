# `macho-triage` — Dependency-Free Mach-O / Universal Binary Analyzer (C++20)

Zero-dependency C++20 analyzer for macOS `MH_MAGIC_64` and Universal (`FAT_MAGIC` / `FAT_MAGIC_64`) Mach-O binaries. Used in **Phase 2** of Sensibility to classify all 88 binaries in a macOS `.app` bundle into bridging tiers without relying on `otool`, `lipo`, or Apple SDK headers.

## What It Parses
- Universal FAT headers (32-bit and 64-bit, big-endian byte-swapping)
- 64-bit Mach-O load commands (`LC_SEGMENT_64`, `LC_SYMTAB`, `LC_DYSYMTAB`, `LC_FUNCTION_STARTS`, `LC_DYLD_CHAINED_FIXUPS`, `LC_LOAD_DYLIB`, `LC_LOAD_WEAK_DYLIB`, `LC_REEXPORT_DYLIB`)
- `__objc_classlist` and `__swift5_types` section counts for runtime surface estimation
- Automatic Tier 1 / Tier 2 / Tier 3 / Quarantined classification with JSON export

## Build & Run (Windows x64)
```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
.\build\macho-triage.exe "C:\path\to\TargetBundle.app" --json-out triage.json
```
Single-binary mode also accepts any standalone Mach-O or Universal FAT binary.
