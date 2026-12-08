# `bplist` — Dependency-Free Apple `bplist00` Binary Plist Parser (C++20)

Zero-dependency C++20 parser for Apple's binary property list format (`bplist00`), extracted from **Phase 1** of Sensibility's `.logicx` project container reader.

## Supported `bplist00` Types
- Dictionaries, arrays, and sets (with cycle/bounds checks)
- Big-endian signed/unsigned integers (1–8 bytes) and IEEE-754 `float32`/`float64`
- ASCII strings, UTF-16BE Unicode strings, raw binary data, booleans, null, and CoreFoundation dates
- Direct conversion to Sensibility's lightweight `JsonValue` DOM

## Build & Run
```powershell
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
.\build\bplist-tool.exe --selftest
.\build\bplist-tool.exe path\to\ProjectInformation.plist
```
