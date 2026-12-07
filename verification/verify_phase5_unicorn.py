#!/usr/bin/env python3
"""
Clean-room Phase 5.3 Independent ARM64 Hardware-Emulator Trace Oracle (Unicorn / QEMU AArch64).

Loads local BYOB arm64 Mach-O frameworks (MACore, MAAudioEngine, MADSP) directly into an
independent Unicorn AArch64 CPU emulator, executes raw Apple ARM64 machine code across all
Phase 5 subsystems, and exports bit-exact IEEE-754 uint32/uint64 golden traces into
build-native/phase5/arm64_unicorn_traces.json.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import math
import struct
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

import unicorn as uc
import unicorn.arm64_const as uac


FAT_MAGIC_BE = 0xCAFEBABE
FAT_MAGIC_64_BE = 0xCAFEBABF
MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C

LC_SYMTAB = 0x02
LC_SEGMENT_64 = 0x19
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034

STOP_ADDR = 0x7FFF00000000
IMP_BASE = 0x7FFE00000000
STACK_BASE = 0x200000000
STACK_SIZE = 0x00100000
HEAP_BASE = 0x300000000
HEAP_SIZE = 0x04000000
TLS_BASE = 0x280000000
TLS_SIZE = 0x00010000

ARM64_RET_INSN = struct.pack("<I", 0xD65F03C0)


def f32_bits(val: float) -> int:
    return struct.unpack("<I", struct.pack("<f", float(val)))[0]


def bits_f32(bits: int) -> float:
    return struct.unpack("<f", struct.pack("<I", bits & 0xFFFFFFFF))[0]


def bits_f64(bits: int) -> float:
    return struct.unpack("<d", struct.pack("<Q", bits & 0xFFFFFFFFFFFFFFFF))[0]


def f64_bits(val: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", float(val)))[0]


def read_uleb128(data: bytes, pos: int, end: int) -> Tuple[int, int]:
    res = 0
    shift = 0
    while pos < end:
        b = data[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
        if shift >= 64:
            break
    return res, pos


def extract_arm64_slice(macho_path: Path) -> bytes:
    raw = macho_path.read_bytes()
    if len(raw) < 32:
        raise RuntimeError(f"Mach-O too small: {macho_path}")
    magic_be = struct.unpack_from(">I", raw, 0)[0]
    if magic_be in (FAT_MAGIC_BE, FAT_MAGIC_64_BE):
        is_fat64 = (magic_be == FAT_MAGIC_64_BE)
        nfat = struct.unpack_from(">I", raw, 4)[0]
        esz = 32 if is_fat64 else 20
        for i in range(nfat):
            pos = 8 + i * esz
            cputype = struct.unpack_from(">I", raw, pos)[0]
            if is_fat64:
                off = struct.unpack_from(">Q", raw, pos + 8)[0]
                sz = struct.unpack_from(">Q", raw, pos + 16)[0]
            else:
                off = struct.unpack_from(">I", raw, pos + 8)[0]
                sz = struct.unpack_from(">I", raw, pos + 12)[0]
            if cputype == CPU_TYPE_ARM64:
                return raw[off : off + sz]
        raise RuntimeError(f"No arm64 slice in universal Mach-O: {macho_path}")
    magic_le, cputype_le = struct.unpack_from("<II", raw, 0)
    if magic_le == MH_MAGIC_64 and cputype_le == CPU_TYPE_ARM64:
        return raw
    raise RuntimeError(f"Unsupported Mach-O header: {macho_path}")


def walk_exports(buf: bytes, start: int, cur: int, end: int, prefix: str, out: Dict[str, int]) -> None:
    if cur < start or cur >= end:
        return
    term_sz, p = read_uleb128(buf, cur, end)
    children = p + term_sz
    if term_sz > 0 and children <= end:
        flags, info_p = read_uleb128(buf, p, children)
        kind = flags & 0x03
        if (flags & 0x18) == 0 and kind in (0, 1) and prefix:
            off, _ = read_uleb128(buf, info_p, children)
            if kind == 0 and prefix not in out:
                out[prefix] = off
    if children >= end:
        return
    cnt = buf[children]
    cp = children + 1
    for _ in range(cnt):
        if cp >= end:
            break
        nul = buf.find(b"\x00", cp, end)
        if nul < 0:
            break
        edge = buf[cp:nul].decode("utf-8", errors="replace")
        child_off, cp = read_uleb128(buf, nul + 1, end)
        if child_off != 0 and start + child_off < end:
            walk_exports(buf, start, start + child_off, end, prefix + edge, out)


class ParsedMachO:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data = extract_arm64_slice(path)
        self.sha256 = hashlib.sha256(self.data).hexdigest()
        self.segments: List[Tuple[str, int, int, int, int]] = []
        self.min_va = (1 << 64) - 1
        self.max_va = 0
        self.symbol_to_va: Dict[str, int] = {}
        self.chained_imports: List[Tuple[int, int, str]] = []
        self.chained_fixups_off = 0
        self.chained_fixups_sz = 0
        self._parse()

    def _parse(self) -> None:
        s = self.data
        ncmds = struct.unpack_from("<I", s, 16)[0]
        symoff = nsyms = stroff = strsize = 0
        trie_off = trie_sz = 0
        pos = 32
        for _ in range(ncmds):
            cmd, cmdsz = struct.unpack_from("<II", s, pos)
            if cmd == LC_SEGMENT_64 and cmdsz >= 72:
                segname = s[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", s, pos + 24)
                if segname != "__PAGEZERO" and vmsize > 0:
                    self.min_va = min(self.min_va, vmaddr)
                    self.max_va = max(self.max_va, vmaddr + vmsize)
                    self.segments.append((segname, vmaddr, vmsize, fileoff, filesize))
            elif cmd == LC_SYMTAB and cmdsz >= 24:
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", s, pos + 8)
            elif cmd == LC_DYLD_EXPORTS_TRIE and cmdsz >= 16:
                trie_off, trie_sz = struct.unpack_from("<II", s, pos + 8)
            elif cmd == LC_DYLD_CHAINED_FIXUPS and cmdsz >= 16:
                self.chained_fixups_off, self.chained_fixups_sz = struct.unpack_from("<II", s, pos + 8)
            pos += cmdsz

        self.mapped_span = (self.max_va - self.min_va + 0x3FFF) & ~0x3FFF

        if trie_off > 0 and trie_off + trie_sz <= len(s):
            exp: Dict[str, int] = {}
            walk_exports(s, trie_off, trie_off, trie_off + trie_sz, "", exp)
            for sym, off in exp.items():
                self.symbol_to_va.setdefault(sym, self.min_va + off)

        if symoff > 0 and stroff > 0 and symoff + nsyms * 16 <= len(s):
            strtab = s[stroff : stroff + strsize]
            for i in range(nsyms):
                strx, ntype, _, _, nval = struct.unpack_from("<IBBHQ", s, symoff + i * 16)
                if (ntype & 0x0E) == 0x0E and strx < strsize and nval >= self.min_va:
                    nul = strtab.find(b"\x00", strx)
                    sym = (strtab[strx:nul] if nul >= 0 else strtab[strx:]).decode("utf-8", errors="ignore")
                    if sym:
                        self.symbol_to_va.setdefault(sym, nval)

        if self.chained_fixups_off > 0 and self.chained_fixups_off + 28 <= len(s):
            cf = self.chained_fixups_off
            _, starts_off, imports_off, syms_off, imports_cnt, imports_fmt, _ = struct.unpack_from("<7I", s, cf)
            for i in range(imports_cnt):
                addend = 0
                if imports_fmt == 1:
                    r = struct.unpack_from("<I", s, cf + imports_off + i * 4)[0]
                    ord_raw = r & 0xFF
                    lib_ord = ord_raw - 256 if ord_raw >= 0xFD else ord_raw
                    name_off = (r >> 9) & 0x7FFFFF
                elif imports_fmt == 2:
                    r, addend = struct.unpack_from("<Ii", s, cf + imports_off + i * 8)
                    ord_raw = r & 0xFF
                    lib_ord = ord_raw - 256 if ord_raw >= 0xFD else ord_raw
                    name_off = (r >> 9) & 0x7FFFFF
                elif imports_fmt == 3:
                    r, addend = struct.unpack_from("<Qq", s, cf + imports_off + i * 16)
                    ord_raw = r & 0xFFFF
                    lib_ord = ord_raw - 65536 if ord_raw >= 0xFFFD else ord_raw
                    name_off = (r >> 32) & 0xFFFFFFFF
                else:
                    raise RuntimeError(f"Unsupported chained imports format {imports_fmt}")
                npos = cf + syms_off + name_off
                nul = s.find(b"\x00", npos)
                name = (s[npos:nul] if nul >= 0 else s[npos:]).decode("utf-8", errors="replace")
                self.chained_imports.append((lib_ord, addend, name))


def setup_ucrt() -> ctypes.CDLL:
    crt = ctypes.CDLL("ucrtbase")
    for fn1 in ("sinf", "cosf", "tanf", "asinf", "acosf", "atanf", "expf", "exp2f", "logf", "log2f", "log10f", "floorf", "ceilf", "sqrtf", "tanhf"):
        if hasattr(crt, fn1):
            f = getattr(crt, fn1)
            f.argtypes = [ctypes.c_float]
            f.restype = ctypes.c_float
    for fn2 in ("powf", "atan2f", "fmodf"):
        if hasattr(crt, fn2):
            f = getattr(crt, fn2)
            f.argtypes = [ctypes.c_float, ctypes.c_float]
            f.restype = ctypes.c_float
    for dn1 in ("sin", "cos", "tan", "asin", "acos", "atan", "exp", "exp2", "log", "log2", "log10", "fabs", "floor", "ceil", "sqrt", "tanh"):
        if hasattr(crt, dn1):
            f = getattr(crt, dn1)
            f.argtypes = [ctypes.c_double]
            f.restype = ctypes.c_double
    for dn2 in ("pow", "atan2", "fmod"):
        if hasattr(crt, dn2):
            f = getattr(crt, dn2)
            f.argtypes = [ctypes.c_double, ctypes.c_double]
            f.restype = ctypes.c_double
    return crt


class Arm64UnicornHarness:
    def __init__(self) -> None:
        self.mu = uc.Uc(uc.UC_ARCH_ARM64, uc.UC_MODE_ARM)
        self.mu.ctl_set_cpu_model(uac.UC_CPU_ARM64_MAX)
        cpacr = self.mu.reg_read(uac.UC_ARM64_REG_CPACR_EL1)
        self.mu.reg_write(uac.UC_ARM64_REG_CPACR_EL1, cpacr | 0x300000)

        self.mu.mem_map(STACK_BASE, STACK_SIZE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.mu.mem_map(HEAP_BASE, HEAP_SIZE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.mu.mem_map(TLS_BASE, TLS_SIZE, uc.UC_PROT_READ | uc.UC_PROT_WRITE)
        self.mu.mem_map(STOP_ADDR, 0x1000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        self.mu.mem_write(STOP_ADDR, ARM64_RET_INSN)

        self.mu.mem_map(IMP_BASE, 0x100000, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
        self.mu.reg_write(uac.UC_ARM64_REG_TPIDR_EL0, TLS_BASE)
        self.mu.reg_write(uac.UC_ARM64_REG_TPIDRRO_EL0, TLS_BASE)

        self.heap_cursor = HEAP_BASE
        self.crt = setup_ucrt()
        self.trampolines: Dict[int, str] = {}
        self.next_imp_addr = IMP_BASE
        self.external_impls: Dict[str, int] = {}
        self.data_backings: Dict[str, int] = {}
        self.unimplemented_imports: List[str] = []
        self.hook_handle = self.mu.hook_add(uc.UC_HOOK_CODE, self._on_import_hook, None, IMP_BASE, IMP_BASE + 0x100000)

        self.stack_chk_guard_addr = self.alloc(16, 16)
        self.mu.mem_write(self.stack_chk_guard_addr, struct.pack("<Q", 0x53454E53413634))

    def alloc(self, size: int, align: int = 16) -> int:
        a = max(16, align)
        sz = max(16, size)
        ptr = (self.heap_cursor + a - 1) & ~(a - 1)
        if ptr + sz > HEAP_BASE + HEAP_SIZE:
            raise RuntimeError("Unicorn heap exhausted")
        self.mu.mem_write(ptr, b"\x00" * sz)
        self.heap_cursor = ptr + sz
        return ptr

    def alloc_bytes(self, data: bytes, align: int = 16) -> int:
        p = self.alloc(len(data), align)
        self.mu.mem_write(p, data)
        return p

    def write_f32_array(self, ptr: int, vals: List[float]) -> None:
        self.mu.mem_write(ptr, struct.pack(f"<{len(vals)}f", *vals))

    def read_f32_bits_array(self, ptr: int, count: int) -> List[int]:
        raw = self.mu.mem_read(ptr, count * 4)
        return list(struct.unpack(f"<{count}I", raw))

    def _register_trampoline(self, name: str) -> int:
        addr = self.next_imp_addr
        self.next_imp_addr += 4
        self.mu.mem_write(addr, ARM64_RET_INSN)
        self.trampolines[addr] = name
        return addr

    def load_image(self, macho: ParsedMachO, base_addr: int) -> int:
        span = (macho.mapped_span + 0xFFFF) & ~0xFFFF
        self.mu.mem_map(base_addr, span, uc.UC_PROT_ALL)
        s = macho.data
        for segname, vmaddr, vmsize, fileoff, filesize in macho.segments:
            if filesize > 0 and fileoff + filesize <= len(s):
                dst = base_addr + (vmaddr - macho.min_va)
                self.mu.mem_write(dst, s[fileoff : fileoff + filesize])

        if macho.chained_fixups_off > 0:
            cf = macho.chained_fixups_off
            starts_off = struct.unpack_from("<I", s, cf + 4)[0]
            st_base = cf + starts_off
            seg_cnt = struct.unpack_from("<I", s, st_base)[0]
            for si_idx in range(seg_cnt):
                rel = struct.unpack_from("<I", s, st_base + 4 + si_idx * 4)[0]
                if rel == 0:
                    continue
                si = st_base + rel
                page_sz, ptr_fmt = struct.unpack_from("<HH", s, si + 4)
                seg_off = struct.unpack_from("<Q", s, si + 8)[0]
                page_cnt = struct.unpack_from("<H", s, si + 20)[0]
                for p in range(page_cnt):
                    pstart = struct.unpack_from("<H", s, si + 22 + p * 2)[0]
                    if pstart == 0xFFFF:
                        continue
                    cur = seg_off + p * page_sz + (pstart & 0x7FFF)
                    while cur + 8 <= macho.mapped_span:
                        slot_va = base_addr + cur
                        val = struct.unpack_from("<Q", bytes(self.mu.mem_read(slot_va, 8)))[0]
                        is_bind = ((val >> 63) & 1) != 0
                        nxt = (val >> 51) & 0xFFF
                        if is_bind:
                            ord_idx = val & 0xFFFFFF
                            inline_addend = (val >> 24) & 0xFF
                            lib_ord, imp_addend, imp_name = macho.chained_imports[ord_idx]
                            target = 0
                            if lib_ord <= 0 and imp_name in macho.symbol_to_va:
                                target = base_addr + (macho.symbol_to_va[imp_name] - macho.min_va) + imp_addend + inline_addend
                            elif imp_name in self.external_impls:
                                target = self.external_impls[imp_name]
                            elif imp_name == "___stack_chk_guard":
                                target = self.stack_chk_guard_addr
                            elif imp_name.startswith(("__ZTI", "__ZTS", "__ZTV", "_OBJC_", "___CFConstantString")):
                                if imp_name not in self.data_backings:
                                    self.data_backings[imp_name] = self.alloc(64, 16)
                                target = self.data_backings[imp_name] + imp_addend + inline_addend
                            else:
                                target = self._register_trampoline(imp_name)
                            self.mu.mem_write(slot_va, struct.pack("<Q", target & 0xFFFFFFFFFFFFFFFF))
                        else:
                            raw_t = val & 0xFFFFFFFFF
                            rebased = (base_addr + raw_t) if ptr_fmt == 6 else (base_addr + (raw_t - macho.min_va))
                            self.mu.mem_write(slot_va, struct.pack("<Q", rebased))
                        if nxt == 0:
                            break
                        cur += nxt * 4
        return base_addr

    def _on_import_hook(self, uc_inst: uc.Uc, address: int, size: int, user_data: object) -> None:
        name = self.trampolines.get(address)
        if name is None:
            return
        mu = uc_inst
        x0 = mu.reg_read(uac.UC_ARM64_REG_X0)
        x1 = mu.reg_read(uac.UC_ARM64_REG_X1)
        x2 = mu.reg_read(uac.UC_ARM64_REG_X2)
        x3 = mu.reg_read(uac.UC_ARM64_REG_X3)
        x4 = mu.reg_read(uac.UC_ARM64_REG_X4)

        if name in ("_bzero", "___bzero"):
            if x1 > 0:
                mu.mem_write(x0, b"\x00" * x1)
            return
        if name == "_memset":
            if x2 > 0:
                mu.mem_write(x0, bytes([x1 & 0xFF]) * x2)
            return
        if name in ("_memcpy", "_memmove"):
            if x2 > 0:
                mu.mem_write(x0, bytes(mu.mem_read(x1, x2)))
            return
        if name in ("_malloc", "__Znwm", "__Znam"):
            mu.reg_write(uac.UC_ARM64_REG_X0, self.alloc(x0, 16))
            return
        if name == "_calloc":
            mu.reg_write(uac.UC_ARM64_REG_X0, self.alloc(x0 * x1, 16))
            return
        if name == "_posix_memalign":
            ptr = self.alloc(x2, x1)
            mu.mem_write(x0, struct.pack("<Q", ptr))
            mu.reg_write(uac.UC_ARM64_REG_X0, 0)
            return
        if name in ("_free", "__ZdlPv", "__ZdaPv", "_madvise"):
            if name == "_madvise":
                mu.reg_write(uac.UC_ARM64_REG_X0, 0)
            return
        if name == "___cxa_guard_acquire":
            b = mu.mem_read(x0, 1)[0]
            mu.reg_write(uac.UC_ARM64_REG_X0, 1 if b == 0 else 0)
            return
        if name == "___cxa_guard_release":
            mu.mem_write(x0, b"\x01")
            return
        if name == "___cxa_guard_abort":
            mu.mem_write(x0, b"\x00")
            return
        if name == "_vDSP_vfill":
            val_raw = bytes(mu.mem_read(x0, 4))
            ic = ctypes.c_int64(x2).value
            for i in range(x3):
                mu.mem_write(x1 + i * ic * 4, val_raw)
            return
        if name == "_vDSP_vclr":
            ic = ctypes.c_int64(x1).value
            for i in range(x2):
                mu.mem_write(x0 + i * ic * 4, b"\x00\x00\x00\x00")
            return
        if name == "_vDSP_vgen":
            def f32v(x: float) -> float:
                return ctypes.c_float(x).value
            a = struct.unpack("<f", bytes(mu.mem_read(x0, 4)))[0]
            b = struct.unpack("<f", bytes(mu.mem_read(x1, 4)))[0]
            ic = ctypes.c_int64(x3).value
            n = x4
            if n == 1:
                mu.mem_write(x2, struct.pack("<f", a))
            elif n > 1:
                diff = f32v(b - a)
                denom = f32v(float(n - 1))
                for i in range(n):
                    ratio = f32v(f32v(float(i)) / denom)
                    v = f32v(a + f32v(diff * ratio))
                    mu.mem_write(x2 + i * ic * 4, struct.pack("<f", v))
            return
        if name == "___sincosf_stret":
            s0 = bits_f32(mu.reg_read(uac.UC_ARM64_REG_S0))
            mu.reg_write(uac.UC_ARM64_REG_S0, f32_bits(self.crt.sinf(s0)))
            mu.reg_write(uac.UC_ARM64_REG_S1, f32_bits(self.crt.cosf(s0)))
            return
        if name == "_fabsf":
            mu.reg_write(uac.UC_ARM64_REG_S0, mu.reg_read(uac.UC_ARM64_REG_S0) & 0x7FFFFFFF)
            return
        if name.startswith("_"):
            fn_name = name[1:]
            if hasattr(self.crt, fn_name):
                fn = getattr(self.crt, fn_name)
                if fn_name in ("powf", "atan2f", "fmodf"):
                    a = bits_f32(mu.reg_read(uac.UC_ARM64_REG_S0))
                    b = bits_f32(mu.reg_read(uac.UC_ARM64_REG_S1))
                    mu.reg_write(uac.UC_ARM64_REG_S0, f32_bits(fn(a, b)))
                    return
                if fn_name in ("pow", "atan2", "fmod"):
                    a = bits_f64(mu.reg_read(uac.UC_ARM64_REG_D0))
                    b = bits_f64(mu.reg_read(uac.UC_ARM64_REG_D1))
                    mu.reg_write(uac.UC_ARM64_REG_D0, f64_bits(fn(a, b)))
                    return
                if fn_name.endswith("f"):
                    a = bits_f32(mu.reg_read(uac.UC_ARM64_REG_S0))
                    mu.reg_write(uac.UC_ARM64_REG_S0, f32_bits(fn(a)))
                    return
                a = bits_f64(mu.reg_read(uac.UC_ARM64_REG_D0))
                mu.reg_write(uac.UC_ARM64_REG_D0, f64_bits(fn(a)))
                return

        self.unimplemented_imports.append(name)

    def call(
        self,
        func_va: int,
        x: Optional[List[int]] = None,
        s: Optional[List[int]] = None,
        d: Optional[List[int]] = None,
    ) -> Tuple[int, int, int]:
        self.mu.reg_write(uac.UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
        self.mu.reg_write(uac.UC_ARM64_REG_X30, STOP_ADDR)
        if x:
            for idx, val in enumerate(x):
                self.mu.reg_write(uac.UC_ARM64_REG_X0 + idx, val & 0xFFFFFFFFFFFFFFFF)
        if s:
            for idx, bits in enumerate(s):
                self.mu.reg_write(uac.UC_ARM64_REG_S0 + idx, bits & 0xFFFFFFFF)
        if d:
            for idx, bits in enumerate(d):
                self.mu.reg_write(uac.UC_ARM64_REG_D0 + idx, bits & 0xFFFFFFFFFFFFFFFF)
        self.mu.emu_start(func_va, STOP_ADDR, timeout=10_000_000, count=20_000_000)
        return (
            self.mu.reg_read(uac.UC_ARM64_REG_X0),
            self.mu.reg_read(uac.UC_ARM64_REG_S0) & 0xFFFFFFFF,
            self.mu.reg_read(uac.UC_ARM64_REG_D0),
        )


def det_signal(count: int, seed_mul: float = 0.7, freq: float = 0.13) -> List[int]:
    out: List[int] = []
    for i in range(count):
        v = ctypes.c_float(seed_mul * math.sin(freq * float(i) + 0.25) - 0.12 * math.cos(0.31 * float(i))).value
        out.append(f32_bits(v))
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description="Sensibility Phase 5.3 Independent Unicorn AArch64 Oracle")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--build-dir", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    build_dir = (args.build_dir or (repo_root / "build-native")).resolve()
    app_root = repo_root / "Logic Pro Creator Studio.app"
    json_out = (args.json_out or (build_dir / "phase5" / "arm64_unicorn_traces.json")).resolve()
    json_out.parent.mkdir(parents=True, exist_ok=True)

    macore_bin = app_root / "Contents" / "Frameworks" / "MACore.framework" / "Versions" / "A" / "MACore"
    ma_bin = app_root / "Contents" / "Frameworks" / "MAAudioEngine.framework" / "Versions" / "A" / "MAAudioEngine"
    madsp_bin = app_root / "Contents" / "Frameworks" / "MADSP.framework" / "Versions" / "A" / "MADSP"

    if not (macore_bin.exists() and ma_bin.exists() and madsp_bin.exists()):
        print("[SKIP] Local BYOB Logic Pro frameworks not present for Unicorn trace generation.")
        return 0

    t0 = time.perf_counter()
    macore = ParsedMachO(macore_bin)
    ma = ParsedMachO(ma_bin)
    madsp = ParsedMachO(madsp_bin)

    # 1. Host Unicorn AArch64 instance for MACore + MAAudioEngine
    h = Arm64UnicornHarness()
    mc_base = 0x120000000
    ma_base = 0x100000000
    h.load_image(macore, mc_base)
    mc_sym = lambda name: mc_base + (macore.symbol_to_va[name] - macore.min_va)
    h.external_impls["_GetChannelIDBitMask"] = mc_sym("_GetChannelIDBitMask")
    h.load_image(ma, ma_base)
    ma_sym = lambda name: ma_base + (ma.symbol_to_va[name] - ma.min_va)

    traces: Dict[str, object] = {
        "oracle": f"Unicorn-AArch64-{uc.__version__}",
        "macore_sha256": macore.sha256,
        "maaudioengine_sha256": ma.sha256,
        "madsp_sha256": madsp.sha256,
    }

    # Group 1: MACore _GetChannelIDBitMask (0..35)
    chan_masks = []
    for fmt in range(36):
        rx0, _, _ = h.call(mc_sym("_GetChannelIDBitMask"), x=[fmt])
        chan_masks.append({"bus_format": fmt, "mask_hex": hex(rx0)})
    traces["macore_channel_masks"] = chan_masks

    # Group 2: CalcEqPowerGain
    eq_cases = []
    for pos, length in [(0, 512), (5, 512), (64, 512), (256, 512), (512, 512), (1024, 4096)]:
        _, rs0, _ = h.call(ma_sym("__Z15CalcEqPowerGainll"), x=[pos, length])
        eq_cases.append({"pos": pos, "len": length, "bits_u32": rs0})
    traces["calc_eq_power_gain"] = eq_cases

    # Group 3: CalcPanValues (laws 0..6 x 5 normalized pans in [0.0, 1.0])
    pan_cases = []
    l_ptr = h.alloc(16, 16)
    r_ptr = h.alloc(16, 16)
    for law in range(7):
        for pan_val in (0.0, 0.25, 0.5, 0.75, 1.0):
            h.mu.mem_write(l_ptr, b"\x00\x00\x00\x00")
            h.mu.mem_write(r_ptr, b"\x00\x00\x00\x00")
            pb = f32_bits(pan_val)
            h.call(ma_sym("__Z13CalcPanValues7ePanLawfRfS0_"), x=[law, l_ptr, r_ptr], s=[pb])
            pan_cases.append({
                "law": law,
                "pan_bits_u32": pb,
                "left_bits_u32": h.read_f32_bits_array(l_ptr, 1)[0],
                "right_bits_u32": h.read_f32_bits_array(r_ptr, 1)[0],
            })
    traces["calc_pan_values"] = pan_cases

    # Group 4: 8 DOTLibrary NEON kernels (count=32, align_off in {0, 1})
    dot_in_src = det_signal(40, 0.65, 0.19)
    dot_in_dst = det_signal(40, -0.45, 0.27)
    scale_bits = f32_bits(0.625)
    dot_cases = []
    dot_specs = [
        ("_DOTLibrary_MD_AddToMixUnity4", False, False),
        ("_DOTLibrary_MD_AddToMixScale4", False, True),
        ("_DOTLibrary_MD_AddToMixUnity8", False, False),
        ("_DOTLibrary_MD_AddToMixScale8", False, True),
        ("_DOTLibrary_MD_MulVolumeUnity4", True, False),
        ("_DOTLibrary_MD_MulVolumeScale4", True, True),
        ("_DOTLibrary_MD_MulVolumeUnity8", True, False),
        ("_DOTLibrary_MD_MulVolumeScale8", True, True),
    ]
    for sym, is_mul, _ in dot_specs:
        for align_off in (0, 1):
            cnt = 32
            src_mem = h.alloc(40 * 4, 16)
            dst_mem = h.alloc(40 * 4, 16)
            h.mu.mem_write(src_mem, struct.pack("<40I", *dot_in_src))
            h.mu.mem_write(dst_mem, struct.pack("<40I", *dot_in_dst))
            src_ptr = src_mem + align_off * 4
            dst_ptr = dst_mem + align_off * 4
            p_mem = h.alloc(80, 16)
            if not is_mul:
                p_bytes = struct.pack(
                    "<12IQQi3i",
                    scale_bits, scale_bits, scale_bits, scale_bits,
                    0, 0, 0, 0, 0, 0, 0, 0,
                    src_ptr, dst_ptr, cnt, 0, 0, 0,
                )
            else:
                p_bytes = struct.pack(
                    "<12IQii",
                    scale_bits, scale_bits, scale_bits, scale_bits,
                    0, 0, 0, 0, 0, 0, 0, 0,
                    dst_ptr, cnt, 0,
                )
            h.mu.mem_write(p_mem, p_bytes)
            h.call(ma_sym(sym), x=[p_mem])
            max4 = list(struct.unpack("<4I", bytes(h.mu.mem_read(p_mem + 32, 16))))
            out_buf = h.read_f32_bits_array(dst_ptr, cnt)
            dot_cases.append({
                "symbol": sym,
                "align_off": align_off,
                "count": cnt,
                "scale_bits_u32": scale_bits,
                "src_bits_u32": dot_in_src[align_off : align_off + cnt],
                "dst_init_bits_u32": dot_in_dst[align_off : align_off + cnt],
                "dst_out_bits_u32": out_buf,
                "peak0_bits_u32": max4[0],
                "peak1_bits_u32": max4[1],
            })
    traces["dot_kernels"] = dot_cases

    # Group 5: CMonoFloatList AddSamples + ScaleSamples + FindPeak
    mfl_n = 64
    mfl_sl = det_signal(mfl_n, 0.5, 0.1)
    mfl_sr = det_signal(mfl_n, -0.35, 0.07)
    mfl_dl = [f32_bits(0.1)] * mfl_n
    mfl_dr = [f32_bits(-0.2)] * mfl_n
    p_sl = h.alloc_bytes(struct.pack(f"<{mfl_n}I", *mfl_sl), 16)
    p_sr = h.alloc_bytes(struct.pack(f"<{mfl_n}I", *mfl_sr), 16)
    p_dl = h.alloc_bytes(struct.pack(f"<{mfl_n}I", *mfl_dl), 16)
    p_dr = h.alloc_bytes(struct.pack(f"<{mfl_n}I", *mfl_dr), 16)
    src_list = h.alloc_bytes(struct.pack("<17QII", p_sl, p_sr, *([0] * 15), 0, 0), 16)
    dst_list = h.alloc_bytes(struct.pack("<17QII", p_dl, p_dr, *([0] * 15), 0, 0), 16)
    h.call(ma_sym("__Z10AddSamplesRK14CMonoFloatListS1_llllf"), x=[dst_list, src_list, mfl_n, 0x3, 0, 0], s=[f32_bits(0.75)])
    h.call(ma_sym("__Z12ScaleSamplesRK14CMonoFloatListllff"), x=[dst_list, mfl_n, 0x3], s=[f32_bits(1.0), f32_bits(0.25)])
    _, pk_bits, _ = h.call(ma_sym("__Z8FindPeakRK14CMonoFloatListll15TAudioBusFormat"), x=[dst_list, 0, mfl_n, 2])
    traces["mono_float_list"] = {
        "frames": mfl_n,
        "src_l_bits_u32": mfl_sl,
        "src_r_bits_u32": mfl_sr,
        "out_l_bits_u32": h.read_f32_bits_array(p_dl, mfl_n),
        "out_r_bits_u32": h.read_f32_bits_array(p_dr, mfl_n),
        "peak_bits_u32": pk_bits,
    }

    # Group 6: MDDelayCompPlug (delay=37, frames=128)
    dc_n = 128
    dc_in_l = det_signal(dc_n, 0.6, 0.21)
    dc_in_r = det_signal(dc_n, -0.5, 0.17)
    p_dci_l = h.alloc_bytes(struct.pack(f"<{dc_n}I", *dc_in_l), 16)
    p_dci_r = h.alloc_bytes(struct.pack(f"<{dc_n}I", *dc_in_r), 16)
    p_dco_l = h.alloc(dc_n * 4, 16)
    p_dco_r = h.alloc(dc_n * 4, 16)
    dc_in_list = h.alloc_bytes(struct.pack("<17QII", p_dci_l, p_dci_r, *([0] * 15), 0, 0), 16)
    dc_out_list = h.alloc_bytes(struct.pack("<17QII", p_dco_l, p_dco_r, *([0] * 15), 0, 0), 16)
    dc_obj = h.alloc(192, 16)
    h.call(ma_sym("__ZN15MDDelayCompPlugC1E15TAudioBusFormat"), x=[dc_obj, 2])
    h.call(ma_sym("__ZN15MDDelayCompPlug8SetDelayElib"), x=[dc_obj, 37, 1, 0])
    h.call(ma_sym("__ZN15MDDelayCompPlug7ProcessERK14CMonoFloatListS2_l"), x=[dc_obj, dc_in_list, dc_out_list, dc_n])
    h.call(ma_sym("__ZN15MDDelayCompPlugD1Ev"), x=[dc_obj])
    traces["delay_comp"] = {
        "delay": 37,
        "frames": dc_n,
        "in_l_bits_u32": dc_in_l,
        "in_r_bits_u32": dc_in_r,
        "out_l_bits_u32": h.read_f32_bits_array(p_dco_l, dc_n),
        "out_r_bits_u32": h.read_f32_bits_array(p_dco_r, dc_n),
    }

    # Group 7: MDPlug::MDRamp
    ramp_obj = h.alloc(16, 16)
    ramp_buf = h.alloc(64 * 4, 16)
    lvl_ptr = h.alloc(16, 16)
    h.call(ma_sym("__ZN6MDPlug6MDRampC1Ev"), x=[ramp_obj])
    h.call(ma_sym("__ZN6MDPlug6MDRamp8SetLevelEfii"), x=[ramp_obj, 0, 0], s=[f32_bits(0.2)])
    h.call(ma_sym("__ZN6MDPlug6MDRamp8SetLevelEfii"), x=[ramp_obj, 48, 8], s=[f32_bits(0.8)])
    h.call(ma_sym("__ZN6MDPlug6MDRamp10CreateRampEPfj"), x=[ramp_obj, ramp_buf, 64])
    rx_act, _, _ = h.call(ma_sym("__ZN6MDPlug6MDRamp6ActiveEv"), x=[ramp_obj])
    h.call(ma_sym("__ZN6MDPlug6MDRamp8GetLevelERf"), x=[ramp_obj, lvl_ptr])
    traces["md_ramp"] = {
        "frames": 64,
        "ramp_bits_u32": h.read_f32_bits_array(ramp_buf, 64),
        "active": int(rx_act & 0xFFFFFFFF) != 0,
        "level_bits_u32": h.read_f32_bits_array(lvl_ptr, 1)[0],
    }

    # Group 8: _ApplyFadeForARA
    fade_cases = []
    fade_in = det_signal(64, 0.8, 0.09)
    fade_in_r = det_signal(64, -0.7, 0.11)
    for curve, ftype in ((0, 1), (-50, 1), (50, 2)):
        pl = h.alloc_bytes(struct.pack("<64I", *fade_in), 16)
        pr = h.alloc_bytes(struct.pack("<64I", *fade_in_r), 16)
        h.call(ma_sym("_ApplyFadeForARA"), x=[pl, pr, 64, 0, 64, curve & 0xFFFFFFFF, ftype])
        fade_cases.append({
            "curve": curve,
            "fade_type": ftype,
            "frames": 64,
            "in_l_bits_u32": fade_in,
            "in_r_bits_u32": fade_in_r,
            "out_l_bits_u32": h.read_f32_bits_array(pl, 64),
            "out_r_bits_u32": h.read_f32_bits_array(pr, 64),
        })
    traces["apply_fade_ara"] = fade_cases

    # Group 9: SpatialAudio::ParameterEventQueue
    q_obj = h.alloc(0x5010, 16)
    param_buf = h.alloc(64, 16)
    h.mu.mem_write(param_buf + 16, b"gain")
    h.mu.mem_write(param_buf + 39, b"\x04")
    for idx in range(5):
        h.call(ma_sym("__ZN12SpatialAudio19ParameterEventQueue9PushEventEjPNS_9ParameterEl"), x=[q_obj, 10 + idx, param_buf, idx * 16])
    h.call(ma_sym("__ZN12SpatialAudio19ParameterEventQueue8PopEventEv"), x=[q_obj])
    h.call(ma_sym("__ZN12SpatialAudio19ParameterEventQueue8PopEventEv"), x=[q_obj])
    q_cnt, _, _ = h.call(ma_sym("__ZNK12SpatialAudio19ParameterEventQueue17GetNumberOfEventsEv"), x=[q_obj])
    q_front, _, _ = h.call(ma_sym("__ZN12SpatialAudio19ParameterEventQueue12CurrentEventEv"), x=[q_obj])
    front_id = struct.unpack("<I", bytes(h.mu.mem_read(q_front, 4)))[0] if q_front else 0
    front_off = struct.unpack("<q", bytes(h.mu.mem_read(q_front + 32, 8)))[0] if q_front else 0
    traces["param_event_queue"] = {
        "count": int(q_cnt & 0xFFFFFFFF),
        "front_id": int(front_id),
        "front_offset": int(front_off),
    }

    # Group 10: MADSP arm64 MoogTFilter in separate Unicorn instance
    hm = Arm64UnicornHarness()
    md_base = 0x100000000
    hm.load_image(madsp, md_base)
    md_sym = lambda name: md_base + (madsp.symbol_to_va[name] - madsp.min_va)
    moog_n = 256
    moog_in = det_signal(moog_n, 0.55, 0.15)
    moog_obj = hm.alloc(0x100, 16)
    moog_buf = hm.alloc_bytes(struct.pack(f"<{moog_n}I", *moog_in), 16)
    hm.call(md_sym("__ZN16AlchemyAudioLib211MoogTFilterC1Ev"), x=[moog_obj])
    hm.mu.mem_write(moog_obj + 0x2C, struct.pack("<ffff", 44100.0, 72.0, 0.75, 1.8))
    hm.mu.mem_write(moog_obj + 0x94, b"\x01")
    hm.call(md_sym("__ZN16AlchemyAudioLib211MoogTFilter12updateParamsEj"), x=[moog_obj, 0])
    hm.call(md_sym("__ZN16AlchemyAudioLib211MoogTFilter12clearHistoryEv"), x=[moog_obj])
    hm.call(md_sym("__ZN16AlchemyAudioLib211MoogTFilter7processEPfi"), x=[moog_obj, moog_buf, moog_n])
    traces["madsp_moog_filter"] = {
        "frames": moog_n,
        "in_bits_u32": moog_in,
        "out_bits_u32": hm.read_f32_bits_array(moog_buf, moog_n),
    }
    hm.call(md_sym("__ZN16AlchemyAudioLib211MoogTFilterD1Ev"), x=[moog_obj])

    unimpl = sorted(set(h.unimplemented_imports + hm.unimplemented_imports))
    traces["unimplemented_imports"] = unimpl
    traces["elapsed_sec"] = round(time.perf_counter() - t0, 3)

    json_out.write_text(json.dumps(traces, indent=2) + "\n", encoding="utf-8")
    summary = {
        "oracle": traces["oracle"],
        "elapsed_sec": traces["elapsed_sec"],
        "unimplemented_imports": unimpl,
        "channel_masks": len(chan_masks),
        "eq_power_cases": len(eq_cases),
        "pan_cases": len(pan_cases),
        "dot_cases": len(dot_cases),
        "fade_cases": len(fade_cases),
        "moog_frames": moog_n,
    }
    print(json.dumps(summary, indent=2))
    return 0 if len(unimpl) == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
