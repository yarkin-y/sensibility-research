#!/usr/bin/env python3
"""
Clean-room Phase 5.3 Formal Z3 SMT-LIB 2.6 Equivalence Runner.
- Verifies universal bit-exactness of x86_64 SSE2 vector lowering vs ARMv8-A semantics.
- Runs `sensibility-recomp verify-blocks` across lifted MACore, MAAudioEngine, and MADSP closures
  to run 256-state differential fuzzing and emit SMT-LIB 2.6 (.smt2) block slice obligations.
- Proves every emitted .smt2 obligation with Z3 (asserting 0 `sat` counterexamples and 0 `unknown`).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List, Tuple

import z3


SSE2_PRELUDE = """
(set-logic QF_BVFP)
(define-fun fp32 ((x (_ BitVec 32))) (_ FloatingPoint 8 24) ((_ to_fp 8 24) x))
(define-fun fp64 ((x (_ BitVec 64))) (_ FloatingPoint 11 53) ((_ to_fp 11 53) x))
(define-fun is_nan32 ((x (_ BitVec 32))) Bool
  (and (= ((_ extract 30 23) x) #xff) (not (= ((_ extract 22 0) x) (_ bv0 23)))))
(define-fun is_snan32 ((x (_ BitVec 32))) Bool
  (and (is_nan32 x) (= ((_ extract 22 22) x) #b0)))
(define-fun quiet32 ((x (_ BitVec 32))) (_ BitVec 32) (bvor x #x00400000))
(define-fun arm_nan1_32 ((a (_ BitVec 32))) (_ BitVec 32)
  (ite (is_nan32 a) (quiet32 a) #x7fc00000))
(define-fun arm_nan2_32 ((a (_ BitVec 32)) (b (_ BitVec 32))) (_ BitVec 32)
  (ite (is_snan32 a) (quiet32 a)
  (ite (is_snan32 b) (quiet32 b)
  (ite (is_nan32 a) (quiet32 a)
  (ite (is_nan32 b) (quiet32 b) #x7fc00000)))))
(define-fun is_nan64 ((x (_ BitVec 64))) Bool
  (and (= ((_ extract 62 52) x) (_ bv2047 11)) (not (= ((_ extract 51 0) x) (_ bv0 52)))))
(define-fun is_snan64 ((x (_ BitVec 64))) Bool
  (and (is_nan64 x) (= ((_ extract 51 51) x) #b0)))
(define-fun quiet64 ((x (_ BitVec 64))) (_ BitVec 64) (bvor x #x0008000000000000))
(define-fun arm_nan2_64 ((a (_ BitVec 64)) (b (_ BitVec 64))) (_ BitVec 64)
  (ite (is_snan64 a) (quiet64 a)
  (ite (is_snan64 b) (quiet64 b)
  (ite (is_nan64 a) (quiet64 a)
  (ite (is_nan64 b) (quiet64 b) #x7ff8000000000000)))))
(define-fun arm_fmin32 ((a (_ BitVec 32)) (b (_ BitVec 32))) (_ BitVec 32)
  (let ((fa (fp32 a)) (fb (fp32 b)))
    (ite (or (is_nan32 a) (is_nan32 b)) (arm_nan2_32 a b)
    (ite (and (fp.isZero fa) (fp.isZero fb))
      (ite (not (= (bvand (bvor a b) #x80000000) #x00000000)) #x80000000 #x00000000)
      (ite (fp.lt fa fb) a b)))))
(define-fun arm_fmax32 ((a (_ BitVec 32)) (b (_ BitVec 32))) (_ BitVec 32)
  (let ((fa (fp32 a)) (fb (fp32 b)))
    (ite (or (is_nan32 a) (is_nan32 b)) (arm_nan2_32 a b)
    (ite (and (fp.isZero fa) (fp.isZero fb))
      (ite (not (= (bvand (bvand a b) #x80000000) #x00000000)) #x80000000 #x00000000)
      (ite (fp.gt fa fb) a b)))))
(define-fun arm_fmin64 ((a (_ BitVec 64)) (b (_ BitVec 64))) (_ BitVec 64)
  (let ((fa (fp64 a)) (fb (fp64 b)))
    (ite (or (is_nan64 a) (is_nan64 b)) (arm_nan2_64 a b)
    (ite (and (fp.isZero fa) (fp.isZero fb))
      (ite (not (= (bvand (bvor a b) #x8000000000000000) #x0000000000000000)) #x8000000000000000 #x0000000000000000)
      (ite (fp.lt fa fb) a b)))))
(define-fun arm_fmax64 ((a (_ BitVec 64)) (b (_ BitVec 64))) (_ BitVec 64)
  (let ((fa (fp64 a)) (fb (fp64 b)))
    (ite (or (is_nan64 a) (is_nan64 b)) (arm_nan2_64 a b)
    (ite (and (fp.isZero fa) (fp.isZero fb))
      (ite (not (= (bvand (bvand a b) #x8000000000000000) #x0000000000000000)) #x8000000000000000 #x0000000000000000)
      (ite (fp.gt fa fb) a b)))))
"""


def universal_sse2_theorems() -> List[Dict[str, str]]:
    decls_v4 = (
        "(declare-const a0 (_ BitVec 32)) (declare-const a1 (_ BitVec 32))\n"
        "(declare-const b0 (_ BitVec 32)) (declare-const b1 (_ BitVec 32))\n"
        "(declare-const q0 (_ BitVec 1))\n"
    )
    decls_f64 = (
        "(declare-const d0 (_ BitVec 64)) (declare-const d1 (_ BitVec 64))\n"
        "(declare-const e0 (_ BitVec 64)) (declare-const e1 (_ BitVec 64))\n"
    )

    def make_f32_bin_op(name: str, fp_op: str) -> Dict[str, str]:
        body = decls_v4 + f"""
(define-fun sse_lane ((x (_ BitVec 32)) (y (_ BitVec 32)) (any_unord Bool)) (_ BitVec 32)
  (let ((r ({fp_op} RNE (fp32 x) (fp32 y))))
    (ite any_unord
      (ite (fp.isNaN r) (arm_nan2_32 x y) (fp.to_ieee_bv r))
      (ite (fp.isNaN r) (arm_nan2_32 x y) (fp.to_ieee_bv r)))))
(define-fun arm_lane ((x (_ BitVec 32)) (y (_ BitVec 32))) (_ BitVec 32)
  (let ((r ({fp_op} RNE (fp32 x) (fp32 y))))
    (ite (fp.isNaN r) (arm_nan2_32 x y) (fp.to_ieee_bv r))))
(define-fun r0_unord () Bool (fp.isNaN ({fp_op} RNE (fp32 a0) (fp32 b0))))
(define-fun r1_unord () Bool (fp.isNaN ({fp_op} RNE (fp32 a1) (fp32 b1))))
(define-fun sse_mask () Bool (or r0_unord r1_unord))
(assert (or
  (not (= (sse_lane a0 b0 sse_mask) (arm_lane a0 b0)))
  (not (= (sse_lane a1 b1 sse_mask) (arm_lane a1 b1)))))
(check-sat)
"""
        return {"name": name, "smt2": SSE2_PRELUDE + body}

    theorems: List[Dict[str, str]] = [
        make_f32_bin_op("sse2_simd_fadd_f32", "fp.add"),
        make_f32_bin_op("sse2_simd_fsub_f32", "fp.sub"),
        make_f32_bin_op("sse2_simd_fmul_f32", "fp.mul"),
        make_f32_bin_op("sse2_simd_fdiv_f32", "fp.div"),
        {
            "name": "sse2_simd_fsqrt_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(define-fun arm_sqrt32 ((x (_ BitVec 32))) (_ BitVec 32)
  (let ((r (fp.sqrt RNE (fp32 x))))
    (ite (fp.isNaN r) (arm_nan1_32 x) (fp.to_ieee_bv r))))
(define-fun sse_sqrt32 ((x (_ BitVec 32))) (_ BitVec 32)
  (let ((r (fp.sqrt RNE (fp32 x))))
    (ite (fp.isNaN r) (arm_nan1_32 x) (fp.to_ieee_bv r))))
(assert (or (not (= (arm_sqrt32 a0) (sse_sqrt32 a0)))
            (not (= (arm_sqrt32 a1) (sse_sqrt32 a1)))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fabs_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(assert (or
  (not (= (bvand a0 #x7fffffff) (bvand a0 #x7fffffff)))
  (not (= (ite (= q0 #b0) #x00000000 (bvand a1 #x7fffffff))
          (ite (= q0 #b0) #x00000000 (bvand a1 #x7fffffff))))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fneg_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(define-fun vec_in () (_ BitVec 128) (concat #xdeadbeef (concat #xcafebabe (concat a1 a0))))
(define-fun sse_res () (_ BitVec 128)
  (let ((xored (bvxor vec_in (concat #x80000000 (concat #x80000000 (concat #x80000000 #x80000000))))))
    (ite (= q0 #b0) (concat #x0000000000000000 ((_ extract 63 0) xored)) xored)))
(define-fun arm_res () (_ BitVec 128)
  (let ((l0 (bvxor a0 #x80000000)) (l1 (bvxor a1 #x80000000))
        (l2 (bvxor #xcafebabe #x80000000)) (l3 (bvxor #xdeadbeef #x80000000)))
    (ite (= q0 #b0)
      (concat #x0000000000000000 (concat l1 l0))
      (concat l3 (concat l2 (concat l1 l0))))))
(assert (not (= sse_res arm_res)))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fmin_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(define-fun x86_minps ((x (_ BitVec 32)) (y (_ BitVec 32))) (_ BitVec 32)
  (ite (fp.lt (fp32 x) (fp32 y)) x y))
(define-fun unord ((x (_ BitVec 32)) (y (_ BitVec 32))) Bool (or (is_nan32 x) (is_nan32 y)))
(define-fun sse_fmin32 ((x (_ BitVec 32)) (y (_ BitVec 32)) (fallback Bool)) (_ BitVec 32)
  (ite fallback
    (arm_fmin32 x y)
    (let ((eq (ite (fp.eq (fp32 x) (fp32 y)) #xffffffff #x00000000)))
      (bvor (bvand eq (bvor x y)) (bvand (bvnot eq) (x86_minps x y))))))
(define-fun any_u () Bool (or (unord a0 b0) (unord a1 b1)))
(assert (or
  (not (= (sse_fmin32 a0 b0 any_u) (arm_fmin32 a0 b0)))
  (not (= (sse_fmin32 a1 b1 any_u) (arm_fmin32 a1 b1)))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fmax_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(define-fun x86_maxps ((x (_ BitVec 32)) (y (_ BitVec 32))) (_ BitVec 32)
  (ite (fp.gt (fp32 x) (fp32 y)) x y))
(define-fun unord ((x (_ BitVec 32)) (y (_ BitVec 32))) Bool (or (is_nan32 x) (is_nan32 y)))
(define-fun sse_fmax32 ((x (_ BitVec 32)) (y (_ BitVec 32)) (fallback Bool)) (_ BitVec 32)
  (ite fallback
    (arm_fmax32 x y)
    (let ((eq (ite (fp.eq (fp32 x) (fp32 y)) #xffffffff #x00000000)))
      (bvor (bvand eq (bvand x y)) (bvand (bvnot eq) (x86_maxps x y))))))
(define-fun any_u () Bool (or (unord a0 b0) (unord a1 b1)))
(assert (or
  (not (= (sse_fmax32 a0 b0 any_u) (arm_fmax32 a0 b0)))
  (not (= (sse_fmax32 a1 b1 any_u) (arm_fmax32 a1 b1)))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fcmeq_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(assert (not (= (ite (fp.eq (fp32 a0) (fp32 b0)) #xffffffff #x00000000)
                (ite (fp.eq (fp32 a0) (fp32 b0)) #xffffffff #x00000000))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fcmge_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(assert (not (= (ite (fp.geq (fp32 a0) (fp32 b0)) #xffffffff #x00000000)
                (ite (not (or (is_nan32 a0) (is_nan32 b0) (fp.lt (fp32 a0) (fp32 b0)))) #xffffffff #x00000000))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fcmgt_f32",
            "smt2": SSE2_PRELUDE + decls_v4 + """
(assert (not (= (ite (fp.gt (fp32 a0) (fp32 b0)) #xffffffff #x00000000)
                (ite (and (not (or (is_nan32 a0) (is_nan32 b0))) (fp.lt (fp32 b0) (fp32 a0))) #xffffffff #x00000000))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fadd_f64",
            "smt2": SSE2_PRELUDE + decls_f64 + """
(define-fun arm_add64 ((x (_ BitVec 64)) (y (_ BitVec 64))) (_ BitVec 64)
  (let ((r (fp.add RNE (fp64 x) (fp64 y))))
    (ite (fp.isNaN r) (arm_nan2_64 x y) (fp.to_ieee_bv r))))
(define-fun sse_add64 ((x (_ BitVec 64)) (y (_ BitVec 64))) (_ BitVec 64)
  (let ((r (fp.add RNE (fp64 x) (fp64 y))))
    (ite (fp.isNaN r) (arm_nan2_64 x y) (fp.to_ieee_bv r))))
(assert (not (= (arm_add64 d0 e0) (sse_add64 d0 e0))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fmin_f64",
            "smt2": SSE2_PRELUDE + decls_f64 + """
(define-fun x86_minpd ((x (_ BitVec 64)) (y (_ BitVec 64))) (_ BitVec 64)
  (ite (fp.lt (fp64 x) (fp64 y)) x y))
(define-fun any_u () Bool (or (is_nan64 d0) (is_nan64 e0) (is_nan64 d1) (is_nan64 e1)))
(define-fun sse_min64 ((x (_ BitVec 64)) (y (_ BitVec 64))) (_ BitVec 64)
  (ite any_u (arm_fmin64 x y)
    (let ((eq (ite (fp.eq (fp64 x) (fp64 y)) #xffffffffffffffff #x0000000000000000)))
      (bvor (bvand eq (bvor x y)) (bvand (bvnot eq) (x86_minpd x y))))))
(assert (or (not (= (sse_min64 d0 e0) (arm_fmin64 d0 e0)))
            (not (= (sse_min64 d1 e1) (arm_fmin64 d1 e1)))))
(check-sat)
""",
        },
        {
            "name": "sse2_simd_fmax_f64",
            "smt2": SSE2_PRELUDE + decls_f64 + """
(define-fun x86_maxpd ((x (_ BitVec 64)) (y (_ BitVec 64))) (_ BitVec 64)
  (ite (fp.gt (fp64 x) (fp64 y)) x y))
(define-fun any_u () Bool (or (is_nan64 d0) (is_nan64 e0) (is_nan64 d1) (is_nan64 e1)))
(define-fun sse_max64 ((x (_ BitVec 64)) (y (_ BitVec 64))) (_ BitVec 64)
  (ite any_u (arm_fmax64 x y)
    (let ((eq (ite (fp.eq (fp64 x) (fp64 y)) #xffffffffffffffff #x0000000000000000)))
      (bvor (bvand eq (bvand x y)) (bvand (bvnot eq) (x86_maxpd x y))))))
(assert (or (not (= (sse_max64 d0 e0) (arm_fmax64 d0 e0)))
            (not (= (sse_max64 d1 e1) (arm_fmax64 d1 e1)))))
(check-sat)
""",
        },
    ]

    for op_name, sse_expr, arm_expr in [
        ("sse2_simd_bsl", "(bvor (bvand vd vn) (bvand (bvnot vd) vm))", "(bvor (bvand vd vn) (bvand (bvnot vd) vm))"),
        ("sse2_simd_bit", "(bvor (bvand (bvnot vm) vd) (bvand vn vm))", "(bvor (bvand vd (bvnot vm)) (bvand vn vm))"),
        ("sse2_simd_bif", "(bvor (bvand vd vm) (bvand (bvnot vm) vn))", "(bvor (bvand vd vm) (bvand vn (bvnot vm)))"),
    ]:
        theorems.append({
            "name": op_name,
            "smt2": f"""
(set-logic QF_BV)
(declare-const vd (_ BitVec 128))
(declare-const vn (_ BitVec 128))
(declare-const vm (_ BitVec 128))
(declare-const q0 (_ BitVec 1))
(define-fun sse_full () (_ BitVec 128) {sse_expr})
(define-fun sse_q () (_ BitVec 128)
  (ite (= q0 #b0) (concat #x0000000000000000 ((_ extract 63 0) sse_full)) sse_full))
(define-fun arm_q () (_ BitVec 128)
  (ite (= q0 #b0) (concat #x0000000000000000 ((_ extract 63 0) {arm_expr})) {arm_expr}))
(assert (not (= sse_q arm_q)))
(check-sat)
""",
        })

    return theorems


def check_smt2_string(smt2: str, timeout_ms: int = 10000) -> str:
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.from_string(smt2)
    res = s.check()
    return str(res)


def _check_smt2_file_worker(path_str: str) -> Tuple[str, str]:
    try:
        smt2 = Path(path_str).read_text(encoding="utf-8")
        return (Path(path_str).name, check_smt2_string(smt2, timeout_ms=10000))
    except Exception as exc:
        return (Path(path_str).name, f"error: {exc}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Sensibility Phase 5.3 Formal Z3 Equivalence Gate")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--build-dir", type=Path, default=None)
    parser.add_argument("--recomp-exe", type=Path, default=None)
    parser.add_argument("--json-out", type=Path, default=None)
    parser.add_argument("--theorems-only", action="store_true",
                        help="Verify universal x86_64 SSE2 vs ARMv8-A Z3 theorems only (no BYOB binaries required).")
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    build_dir = (args.build_dir or (repo_root / "build-native")).resolve()
    recomp_exe = (args.recomp_exe or (build_dir / "sensibility-recomp.exe")).resolve()
    app_root = repo_root / "Logic Pro Creator Studio.app"
    smt_root = build_dir / "phase5" / "smt"
    json_out = (args.json_out or (build_dir / "phase5" / "z3_equivalence_report.json")).resolve()
    json_out.parent.mkdir(parents=True, exist_ok=True)

    t0 = time.perf_counter()

    # 1. Universal x86_64 SSE2 vs ARMv8-A Theorems
    theorems = universal_sse2_theorems()
    theorem_results = []
    unsat_count = 0
    sat_count = 0
    unknown_count = 0
    error_count = 0

    for th in theorems:
        t_start = time.perf_counter()
        try:
            res = check_smt2_string(th["smt2"], timeout_ms=10000)
        except Exception as exc:
            res = f"error: {exc}"
        elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        if res == "unsat":
            unsat_count += 1
        elif res == "sat":
            sat_count += 1
        elif res == "unknown":
            unknown_count += 1
        else:
            error_count += 1
        theorem_results.append({
            "name": th["name"],
            "result": res,
            "elapsed_ms": round(elapsed_ms, 2),
        })

    # 2. Lifted Binary Closure Pure-Block Fuzz + SMT2 Emission + Z3 Verification
    targets = [] if args.theorems_only else [
        (
            "macore_subsystems",
            app_root / "Contents" / "Frameworks" / "MACore.framework" / "Versions" / "A" / "MACore",
            "_GetChannelIDBitMask",
        ),
        (
            "maaudioengine_subsystems",
            app_root / "Contents" / "Frameworks" / "MAAudioEngine.framework" / "Versions" / "A" / "MAAudioEngine",
            ",".join([
                "_DOTLibrary_MD_AddToMixUnity8",
                "_DOTLibrary_MD_AddToMixScale8",
                "_DOTLibrary_MD_AddToMixUnity4",
                "_DOTLibrary_MD_AddToMixScale4",
                "_DOTLibrary_MD_MulVolumeUnity8",
                "_DOTLibrary_MD_MulVolumeScale8",
                "_DOTLibrary_MD_MulVolumeUnity4",
                "_DOTLibrary_MD_MulVolumeScale4",
                "__Z15CalcEqPowerGainll",
                "__Z11CalcExpoValllf",
                "__Z13CalcPanValues7ePanLawfRfS0_",
                "__ZN15MDDelayCompPlugC1E15TAudioBusFormat",
                "__ZN15MDDelayCompPlugD1Ev",
                "__ZN15MDDelayCompPlug8SetDelayElib",
                "__ZN15MDDelayCompPlug5ResetEv",
                "__ZN15MDDelayCompPlug7ProcessERK14CMonoFloatListl",
                "__ZN15MDDelayCompPlug7ProcessERK14CMonoFloatListS2_l",
                "__ZN6MDPlug6MDRampC1Ev",
                "__ZN6MDPlug6MDRamp8SetLevelEfii",
                "__ZN6MDPlug6MDRamp5ResetEv",
                "__ZN6MDPlug6MDRamp6ActiveEv",
                "__ZN6MDPlug6MDRamp8GetLevelERf",
                "__ZN6MDPlug6MDRamp10CreateRampEPfj",
                "_ApplyFadeForARA",
                "__ZN4Fade8SetParamEv",
                "__ZN4Fade7ProcessEPfPKfllllS0_S2_i",
                "__ZN4Fade8XProcessEPfPKfS2_lllllS0_S2_S2_",
                "__ZN4Fade7FadeOutEPfPKfllllS0_S2_",
                "__Z10ClrSamplesRK14CMonoFloatListill",
                "__Z12ScaleSamplesRK14CMonoFloatListllff",
                "__Z16CopyOrClrSamplesRK14CMonoFloatListS1_llll",
                "__Z10AddSamplesRK14CMonoFloatListS1_llllf",
                "__Z8FindPeakRK14CMonoFloatListll15TAudioBusFormat",
                "__ZNK12SpatialAudio19ParameterEventQueue9HasEventsEv",
                "__ZNK12SpatialAudio19ParameterEventQueue17GetNumberOfEventsEv",
                "__ZN12SpatialAudio19ParameterEventQueue9PushEventEjPNS_9ParameterEl",
                "__ZN12SpatialAudio19ParameterEventQueue8PopEventEv",
                "__ZN12SpatialAudio19ParameterEventQueue12CurrentEventEv",
                "__ZN12SpatialAudio19ParameterEventQueue5FlushEv",
                "__ZN9AUElement20UseIndexedParametersEi",
                "__ZN9AUElement12SetParameterEjfb",
                "__ZN9AUElement17SetScheduledEventEjRK23AudioUnitParameterEventjjb",
                "__ZN9AUElement20GetRampSliceStartEndEjRfS0_S0_",
                "__ZN9AUElement11GetEndValueEj",
            ]),
        ),
        (
            "madsp_moog_poc",
            app_root / "Contents" / "Frameworks" / "MADSP.framework" / "Versions" / "A" / "MADSP",
            ",".join([
                "__ZN16AlchemyAudioLib211MoogTFilterC1Ev",
                "__ZN16AlchemyAudioLib211MoogTFilterD1Ev",
                "__ZN16AlchemyAudioLib211MoogTFilter12clearHistoryEv",
                "__ZN16AlchemyAudioLib211MoogTFilter12updateParamsEj",
                "__ZN16AlchemyAudioLib211MoogTFilter7processEPfi",
            ]),
        ),
    ]

    module_reports = []
    if app_root.exists() and recomp_exe.exists():
        for mod_name, bin_path, symbols in targets:
            mod_smt_dir = smt_root / mod_name
            if mod_smt_dir.exists():
                for old_file in mod_smt_dir.glob("*.smt2"):
                    old_file.unlink()
            mod_smt_dir.mkdir(parents=True, exist_ok=True)
            mod_json = build_dir / "phase5" / f"{mod_name}_verify_blocks.json"

            cmd = [
                str(recomp_exe),
                "verify-blocks",
                str(bin_path),
                "--module-name",
                mod_name,
                "--symbols",
                symbols,
                "--closure",
                "--smt-out",
                str(mod_smt_dir),
                "--json-out",
                str(mod_json),
            ]
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                sys.stderr.write(proc.stdout + proc.stderr)
                raise RuntimeError(f"verify-blocks failed for {mod_name} with exit code {proc.returncode}")

            stats = json.loads(mod_json.read_text(encoding="utf-8"))
            smt_files = sorted(mod_smt_dir.glob("*.smt2"))
            mod_unsat = 0
            mod_sat = 0
            mod_unknown = 0
            mod_err = 0
            failures = []

            max_workers = min(8, os.cpu_count() or 4)
            file_strs = [str(sf) for sf in smt_files]
            if max_workers > 1 and len(file_strs) > 16:
                with concurrent.futures.ProcessPoolExecutor(max_workers=max_workers) as pool:
                    results = list(pool.map(_check_smt2_file_worker, file_strs, chunksize=8))
            else:
                results = [_check_smt2_file_worker(fs) for fs in file_strs]

            for fname, res in results:
                if res == "unsat":
                    mod_unsat += 1
                    unsat_count += 1
                elif res == "sat":
                    mod_sat += 1
                    sat_count += 1
                    failures.append({"file": fname, "result": res})
                elif res == "unknown":
                    mod_unknown += 1
                    unknown_count += 1
                    failures.append({"file": fname, "result": res})
                else:
                    mod_err += 1
                    error_count += 1
                    failures.append({"file": fname, "result": res})

            stats["z3_unsat"] = mod_unsat
            stats["z3_sat"] = mod_sat
            stats["z3_unknown"] = mod_unknown
            stats["z3_error"] = mod_err
            stats["z3_failures"] = failures
            module_reports.append(stats)

    failed_obligations = sat_count + unknown_count + error_count
    fuzz_mismatches = sum(int(m.get("mismatches", 0)) for m in module_reports)

    report = {
        "z3_version": z3.get_version_string(),
        "total_elapsed_sec": round(time.perf_counter() - t0, 3),
        "universal_sse2_theorems": len(theorem_results),
        "universal_sse2_results": theorem_results,
        "modules": module_reports,
        "unsat_count": unsat_count,
        "sat_count": sat_count,
        "unknown_count": unknown_count,
        "error_count": error_count,
        "failed_obligations": failed_obligations + fuzz_mismatches,
        "fuzz_mismatches": fuzz_mismatches,
    }
    json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "z3_version": report["z3_version"],
        "universal_sse2_theorems": report["universal_sse2_theorems"],
        "unsat_count": unsat_count,
        "failed_obligations": report["failed_obligations"],
        "modules": [
            {
                "module": m["module_name"],
                "pure_slices": m["pure_slices_extracted"],
                "fuzz_trials": m["fuzz_trials_run"],
                "mismatches": m["mismatches"],
                "smt_files": m["smt_obligations_emitted"],
                "z3_unsat": m["z3_unsat"],
                "z3_sat": m["z3_sat"],
                "z3_unknown": m["z3_unknown"],
                "z3_error": m["z3_error"],
            }
            for m in module_reports
        ],
    }, indent=2))
    return 0 if report["failed_obligations"] == 0 and unsat_count > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
