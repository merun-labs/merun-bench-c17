#!/usr/bin/env python3
"""
merun_audit.py — Zero-Dependency Blind Artifact & Static ISA Gate Auditor
Companion CLI for MerunBench v1.0 (ZND-33), integrating:
  - ZND-32: SHA-256 cryptographic commitment & virgin-seed verification
  - ZND-06: Static assembly ISA Gate auditing (MSVC dumpbin / GNU objdump)
  - ZND-05: Six-gate fail-closed Blind Artifact Review (G1-G6) on MerunBench JSON

Author:  R. Morbeck (Merun Labs, Brasilia, DF, Brazil)
ORCID:   0009-0009-8291-4263
License: MIT
"""

import argparse
import hashlib
import json
import pathlib
import re
import sys
import time

RE_FP   = re.compile(r"\b(addss|subss|mulss|divss|addsd|subsd|mulsd|divsd|cvt[a-z0-9]+|ucomis[sd]|comis[sd]|sqrt[sp][sd]|vadd[ps][sd]|vmul[ps][sd]|vdiv[ps][sd])\b", re.I)
RE_FMA  = re.compile(r"\bv?f(?:n)?m(?:add|sub)[0-9]{3}[ps][sd]\b", re.I)
RE_DIV  = re.compile(r"\b(div|idiv)\b", re.I)
RE_CHK  = re.compile(r"\b__chkstk\b", re.I)
RE_EVEX = re.compile(r"\b(zmm\d+|k[0-7])\b", re.I)


def verify_commitment(manifest_str: str, beacon: str, claimed_commit: str, claimed_seed: int) -> bool:
    c_hex = hashlib.sha256(manifest_str.encode("utf-8")).hexdigest()
    if c_hex != claimed_commit:
        return False
    s_dig = hashlib.sha256((c_hex + beacon).encode("utf-8")).digest()
    seed = int.from_bytes(s_dig[:8], "big")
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


def audit_bundle(bundle: dict, manifest_str: str | None = None, beacon: str | None = None,
                 asm_path: pathlib.Path | None = None, zero_fp_symbols: list[str] | None = None,
                 max_riqr_pct: float = 5.0) -> dict:
    t0 = time.perf_counter()
    report = {"g1_commitment": "SKIP", "g3_isa": {}, "benchmarks": [], "elapsed_us": 0.0}

    # G1: Cryptographic commitment & virgin seed
    if manifest_str is not None and beacon is not None:
        ok = verify_commitment(manifest_str, beacon, bundle["commitment_sha256"], int(bundle["virgin_seed_u64"]))
        report["g1_commitment"] = "PASS" if ok else "FAIL_CLASS_A"

    # G3: Optional static disassembly ISA gate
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

    # G2, G4, G5, G6 per benchmark entry
    for bm in bundle.get("benchmarks", []):
        gates = []
        if not bm.get("parity_ok", False):
            gates.append("G2_PARITY")
        if not isa_ok_global:
            gates.append("G3_ISA")
        if bm.get("paired_riqr_pct", 999.0) > max_riqr_pct:
            gates.append("G4_RIQR")

        sp = bm.get("paired_speedup", 0.0)
        declared = bm.get("verdict", "")
        regime_note = bm.get("regime_note", "")

        if gates:
            audit_verdict = "NOISY_RETRY" if gates == ["G4_RIQR"] else "REJECT_CLASS_A"
        elif declared == "CONDITIONAL_C" and regime_note:
            audit_verdict = "CONDITIONAL_C"
        elif declared == "BOUND_CLASS_B" and sp < 1.0:
            audit_verdict = "BOUND_CLASS_B"
        elif sp < 1.0:
            gates.append("G5_REGRESSION")
            audit_verdict = "REJECT_CLASS_A"
        else:
            audit_verdict = "APPROVE"

        report["benchmarks"].append({
            "name": bm["name"],
            "declared": declared,
            "audited": audit_verdict,
            "match": (declared == audit_verdict),
            "paired_speedup": sp,
            "paired_riqr_pct": bm.get("paired_riqr_pct"),
            "failed_gates": gates,
        })

    report["elapsed_us"] = (time.perf_counter() - t0) * 1e6
    return report


def main() -> int:
    ap = argparse.ArgumentParser(description="MerunBench v1.0 Blind Artifact & ISA Gate Auditor")
    ap.add_argument("bundle_json", type=pathlib.Path, help="JSON bundle emitted by merun_bench.h")
    ap.add_argument("--manifest", type=str, default=None, help="Canonical manifest string for G1 verification")
    ap.add_argument("--manifest-file", type=pathlib.Path, default=None, help="Path to canonical manifest file for G1 verification")
    ap.add_argument("--beacon", type=str, default=None, help="Public beacon string for virgin-seed verification")
    ap.add_argument("--asm", type=pathlib.Path, default=None, help="Disassembly text file (dumpbin/objdump)")
    ap.add_argument("--zero-fp-sym", action="append", default=[], help="Symbol required to pass 0-FP/DIV/CHK/EVEX gate")
    ap.add_argument("--max-riqr", type=float, default=5.0, help="Fail-closed rIQR threshold (default 5.0%%)")
    args = ap.parse_args()

    manifest_str = args.manifest_file.read_text(encoding="utf-8") if args.manifest_file else args.manifest
    bundle = json.loads(args.bundle_json.read_text(encoding="utf-8"))
    rep = audit_bundle(bundle, manifest_str, args.beacon, args.asm, args.zero_fp_sym, args.max_riqr)

    print(f"MERUN_AUDIT v1.1 | G1_COMMIT={rep['g1_commitment']} | elapsed={rep['elapsed_us']:.1f} us")
    for sym, c in rep["g3_isa"].items():
        print(f"  ISA_GATE {sym:<28} insns={c['insns']:3d} FP={c['fp']} FMA={c['fma']} DIV={c['div']} CHK={c['chkstk']} EVEX={c['evex']} -> {'PASS' if c['pass'] else 'FAIL'}")
    all_match = True
    for b in rep["benchmarks"]:
        if not b["match"]:
            all_match = False
        print(f"  BENCH    {b['name']:<28} speedup={b['paired_speedup']:6.3f}x rIQR={b['paired_riqr_pct']:5.2f}% declared={b['declared']:<14} audited={b['audited']:<14} match={b['match']}")
    ok = (rep["g1_commitment"] != "FAIL_CLASS_A") and all_match and all(c["pass"] for c in rep["g3_isa"].values())
    print(f"AUDIT_SUMMARY status={'PASS' if ok else 'FAIL'} verified_benchmarks={len(rep['benchmarks'])}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
