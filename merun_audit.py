#!/usr/bin/env python3
"""
merun_audit.py — Zero-Dependency Blind Artifact & Static ISA Gate Auditor
Companion CLI for MerunBench v1.2 (ZND-33), integrating:
  - ZND-32: SHA-256 cryptographic commitment & virgin-seed verification (SHA256(C ":" B), uint64_le)
  - ZND-06: Static assembly ISA Gate auditing (MSVC dumpbin / GNU objdump, incl. cvtt*2si & inline stack probes)
  - ZND-05: Six-gate fail-closed Blind Artifact Review (G1-G6) independently re-deriving verdicts from raw fields

Author:  R. Morbeck (Merun Labs, Brasilia, DF, Brazil)
ORCID:   0009-0009-8291-4263
License: MIT
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import re
import sys
import time
from typing import Dict, List, Optional

RE_FP   = re.compile(
    r"\b(addss|subss|mulss|divss|addsd|subsd|mulsd|divsd|v?cvtt?[a-z0-9]*|"
    r"ucomis[sd]|comis[sd]|sqrt[sp][sd]|vadd[ps][sd]|vsub[ps][sd]|vmul[ps][sd]|vdiv[ps][sd])\b",
    re.I,
)
RE_FMA  = re.compile(r"\bv?f(?:n)?m(?:add|sub)[0-9]{3}[ps][sd]\b", re.I)
RE_DIV  = re.compile(r"\b(div|idiv)\b", re.I)
RE_CHK  = re.compile(r"\b__chkstk\b|\bor\s+(?:QWORD\s+PTR\s+)?\[rsp\],\s*0x0\b", re.I)
RE_EVEX = re.compile(r"\b(zmm\d+|k[0-7])\b", re.I)


def pct_sorted(vals: List[float], p: float) -> float:
    if not vals:
        return 0.0
    s = sorted(vals)
    idx = p * (len(s) - 1)
    lo = int(idx)
    hi = min(lo + 1, len(s) - 1)
    f = idx - lo
    return s[lo] * (1.0 - f) + s[hi] * f


def verify_commitment(manifest_str: str, beacon: str, claimed_commit: str, claimed_seed: int) -> bool:
    c_hex = hashlib.sha256(manifest_str.encode("utf-8")).hexdigest()
    if c_hex != claimed_commit:
        return False
    s_dig = hashlib.sha256(f"{c_hex}:{beacon}".encode("utf-8")).digest()
    seed = int.from_bytes(s_dig[:8], "little")
    return seed == claimed_seed


def audit_disasm_symbol(asm_text: str, symbol: str) -> dict:
    """Counts forbidden ISA instructions inside a named disassembly symbol (MSVC dumpbin or GNU/LLVM objdump)."""
    in_sym = False
    counts = {"insns": 0, "fp": 0, "fma": 0, "div": 0, "chkstk": 0, "evex": 0}
    sym_hdr = re.compile(rf"^(?:[0-9A-Fa-f]+\s+<{re.escape(symbol)}(?:\.[^>]*)?>|\s*{re.escape(symbol)})\s*:", re.M)
    next_hdr = re.compile(r"^(?:[0-9A-Fa-f]+\s+<[^>]+>|[A-Za-z_?@.$][A-Za-z0-9_?@.$<>]*)\s*:")
    insn_re = re.compile(r"^\s*[0-9A-Fa-f]{3,16}:\s+(?:[0-9A-Fa-f]{2}\s+)+\s*([A-Za-z].*)$")

    for line in asm_text.splitlines():
        if not in_sym:
            if sym_hdr.match(line):
                in_sym = True
            continue
        if next_hdr.match(line) and not line.startswith(" "):
            break
        m = insn_re.match(line)
        if m:
            asm_op = m.group(1)
            counts["insns"] += 1
            if RE_FP.search(asm_op):
                counts["fp"] += 1
            if RE_FMA.search(asm_op):
                counts["fma"] += 1
            if RE_DIV.search(asm_op):
                counts["div"] += 1
            if RE_CHK.search(asm_op):
                counts["chkstk"] += 1
            if RE_EVEX.search(asm_op):
                counts["evex"] += 1
    return counts


def audit_bundle(
    bundle: dict,
    manifest_str: Optional[str] = None,
    beacon: Optional[str] = None,
    asm_path: Optional[pathlib.Path] = None,
    zero_fp_symbols: Optional[List[str]] = None,
    max_riqr_pct: float = 5.0,
) -> dict:
    t0 = time.perf_counter()
    report: Dict[str, object] = {"g1_commitment": "SKIP", "g3_isa": {}, "benchmarks": [], "elapsed_us": 0.0}

    # G1: Cryptographic commitment & virgin seed; extract pre-registered declared_classes ONLY from verified manifest
    prereg_classes: Dict[str, str] = {}
    if manifest_str is not None and beacon is not None:
        ok = verify_commitment(manifest_str, beacon, bundle["commitment_sha256"], int(bundle["virgin_seed_u64"]))
        report["g1_commitment"] = "PASS" if ok else "FAIL_CLASS_A"
        if ok:
            try:
                m_obj = json.loads(manifest_str)
                if isinstance(m_obj.get("declared_classes"), dict):
                    prereg_classes = {str(k): str(v) for k, v in m_obj["declared_classes"].items()}
            except json.JSONDecodeError:
                pass

    # G3: Static disassembly ISA gate (fail-closed if symbol has 0 instructions)
    isa_ok_global = True
    if asm_path is not None and zero_fp_symbols:
        asm_text = asm_path.read_text(encoding="utf-8", errors="replace")
        for sym in zero_fp_symbols:
            c = audit_disasm_symbol(asm_text, sym)
            viol = c["fp"] + c["fma"] + c["div"] + c["chkstk"] + c["evex"]
            c["pass"] = (c["insns"] > 0 and viol == 0)
            if not c["pass"]:
                isa_ok_global = False
            report["g3_isa"][sym] = c

    # G2, G4, G5, G6 per benchmark entry — strictly re-derived from raw fields
    for bm in bundle.get("benchmarks", []):
        name = bm["name"]
        gates: List[str] = []

        # G2: Independent bit-exact parity verification from raw checksums (never trust parity_ok alone)
        base_chk = bm.get("base_checksum")
        cand_chk = bm.get("cand_checksum")
        raw_parity_ok = (base_chk is not None and cand_chk is not None and base_chk == cand_chk)
        if not raw_parity_ok or not bm.get("parity_ok", False):
            gates.append("G2_PARITY")

        # G3: Static ISA gate status
        if not isa_ok_global:
            gates.append("G3_ISA")

        # G4: Independent recomputation of median speedup & rIQR from raw paired_ratios
        ratios = bm.get("paired_ratios")
        if isinstance(ratios, list) and len(ratios) >= 3:
            med_sp = pct_sorted(ratios, 0.50)
            q1 = pct_sorted(ratios, 0.25)
            q3 = pct_sorted(ratios, 0.75)
            recomp_riqr = (100.0 * (q3 - q1) / med_sp) if med_sp > 0.0 else 999.0
            rep_sp = float(bm.get("paired_speedup", -1.0))
            rep_riqr = float(bm.get("paired_riqr_pct", 999.0))
            if abs(med_sp - rep_sp) > max(1e-3, 1e-3 * abs(med_sp)) or abs(recomp_riqr - rep_riqr) > 0.05:
                gates.append("G4_TAMPERED_STATS")
            if recomp_riqr > max_riqr_pct:
                gates.append("G4_RIQR")
        else:
            gates.append("G4_MISSING_RAW_RATIOS")
            med_sp = float(bm.get("paired_speedup", 0.0))
            recomp_riqr = float(bm.get("paired_riqr_pct", 999.0))

        declared = bm.get("verdict", "")
        regime_note = bm.get("regime_note", "")
        prereg_cls = prereg_classes.get(name, "")

        # G5 / G6: Verdict strictly re-derived from raw measurements + G1-committed class declarations
        if gates:
            audit_verdict = "NOISY_RETRY" if gates == ["G4_RIQR"] else "REJECT_CLASS_A"
        elif prereg_cls == "CONDITIONAL_C":
            if regime_note:
                audit_verdict = "CONDITIONAL_C"
            else:
                gates.append("G6_MISSING_REGIME_NOTE")
                audit_verdict = "REJECT_CLASS_A"
        elif med_sp < 1.0:
            if prereg_cls == "BOUND_CLASS_B":
                audit_verdict = "BOUND_CLASS_B"
            else:
                gates.append("G5_REGRESSION")
                audit_verdict = "REJECT_CLASS_A"
        else:
            audit_verdict = "APPROVE"

        report["benchmarks"].append({
            "name": name,
            "declared": declared,
            "audited": audit_verdict,
            "match": (declared == audit_verdict),
            "paired_speedup": med_sp,
            "paired_riqr_pct": recomp_riqr,
            "failed_gates": gates,
        })

    report["elapsed_us"] = (time.perf_counter() - t0) * 1e6
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="MerunBench v1.2 Blind Artifact & ISA Gate Auditor")
    ap.add_argument("bundle_json", type=pathlib.Path, help="JSON bundle emitted by merun_bench.h")
    ap.add_argument("--manifest", type=str, default=None, help="Canonical manifest string for G1 verification")
    ap.add_argument("--manifest-file", type=pathlib.Path, default=None, help="Path to canonical manifest file for G1 verification")
    ap.add_argument("--beacon", type=str, default=None, help="Public beacon string for virgin-seed verification")
    ap.add_argument("--asm", type=pathlib.Path, default=None, help="Disassembly text file (dumpbin/objdump)")
    ap.add_argument("--zero-fp-sym", action="append", default=[], help="Symbol required to pass 0-FP/DIV/CHK/EVEX gate (repeatable)")
    ap.add_argument("--isa-funcs", nargs="+", default=[], help="One or more symbols required to pass 0-FP/DIV/CHK/EVEX gate")
    ap.add_argument("--max-riqr", type=float, default=5.0, help="Fail-closed rIQR threshold (default 5.0%%)")
    args = ap.parse_args()

    symbols = list(dict.fromkeys(list(args.zero_fp_sym) + list(args.isa_funcs)))
    manifest_str = args.manifest_file.read_text(encoding="utf-8") if args.manifest_file else args.manifest
    bundle = json.loads(args.bundle_json.read_text(encoding="utf-8"))
    rep = audit_bundle(bundle, manifest_str, args.beacon, args.asm, symbols, args.max_riqr)

    print(f"MERUN_AUDIT v1.2 | G1_COMMIT={rep['g1_commitment']} | elapsed={rep['elapsed_us']:.1f} us")
    for sym, c in rep["g3_isa"].items():
        print(f"  ISA_GATE {sym:<28} insns={c['insns']:3d} FP={c['fp']} FMA={c['fma']} DIV={c['div']} CHK={c['chkstk']} EVEX={c['evex']} -> {'PASS' if c['pass'] else 'FAIL'}")
    all_match = True
    for b in rep["benchmarks"]:
        if not b["match"]:
            all_match = False
        print(
            f"  BENCH    {b['name']:<28} speedup={b['paired_speedup']:6.3f}x "
            f"rIQR={b['paired_riqr_pct']:5.2f}% declared={b['declared']:<14} "
            f"audited={b['audited']:<14} match={b['match']}"
        )
    ok = (rep["g1_commitment"] != "FAIL_CLASS_A") and all_match and all(c["pass"] for c in rep["g3_isa"].values())
    print(f"AUDIT_SUMMARY status={'PASS' if ok else 'FAIL'} verified_benchmarks={len(rep['benchmarks'])}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
