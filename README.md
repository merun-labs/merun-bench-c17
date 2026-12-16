# merun-bench-c17

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Standard: ISO C17](https://img.shields.io/badge/Standard-ISO%20C17-00599C.svg)]()
[![ORCID](https://img.shields.io/badge/ORCID-0009--0009--8291--4263-A6CE39.svg)](https://orcid.org/0009-0009-8291-4263)

**Reproducible artifact for ZND-33:** *"MerunBench v1.0: A Zero-Dependency, Cryptographically Grounded, Adversarial Benchmarking Suite for C/SIMD Systems"* (R. Morbeck, Merun Labs, Brasília, DF, Brazil).

## Drop-In Single-Header Usage (`merun_bench.h`)

Copy **`merun_bench.h`** into any ISO C17 or C++ project — zero external libraries, zero CMake boilerplate:

```c
#include "merun_bench.h"

int main(void) {
    mb_pin_core(2); /* Avoid Windows Core-0 DPC/interrupt noise (ZND-03) */
    char commit_hex[65];
    uint64_t seed = mb_derive_virgin_seed("{"bench":"my_kernel","r":15}", "public-beacon", commit_hex);

    mb_config_t cfg = { "my_fast_vs_ref", 15, 3, 100, 5.0, 0, 0, "" };
    mb_result_t res = mb_run_abba(&cfg, ref_kernel, fast_kernel, &ctx, seed);

    mb_print_markdown_header();
    mb_print_markdown_row(&res);
    mb_write_json_bundle("merun_bench_report.json", commit_hex, seed, &res, 1);
    return 0;
}
```

Then audit the emitted JSON + compiled disassembly blindly via **`merun_audit.py`**:
```bash
python3 merun_audit.py merun_bench_report.json \
  --manifest-file merun_bench_manifest.json \
  --beacon "merun-public-beacon-2026-12-16" \
  --asm example_suite.asm --zero-fp-sym popcount_swar
```

## Comparison vs. Mainstream Tools

| Defense / Capability | Google Benchmark | `hyperfine` | Criterion | **`MerunBench v1.0`** |
| :--- | :---: | :---: | :---: | :---: |
| Single-header ISO C17 (zero deps) | No | No | No | **Yes (`merun_bench.h`)** |
| Mandatory bit-exact parity gate (`G2`) | No | No | No | **Yes (Fail-Closed)** |
| Palindromic `ABBA` drift cancellation | No (Seq) | No (Seq) | No (Seq) | **Yes (`A-B-B-A`)** |
| Non-parametric paired `p50` + `rIQR <= 5%` | Mean/CV | Mean/SD | Bootstrap | **Yes (`G4`)** |
| Embedded FIPS 180-4 `SHA-256` + virgin seed | No | No | No | **Yes (`G1`, `9.8 us`)** |
| Static disassembly ISA Gate (`FP/DIV/CHK`) | No | No | No | **Yes (`G3`)** |
| 3-Class A/B/C taxonomy + blind JSON auditor | No | JSON only | HTML/JSON | **Yes (`G1`–`G6`)** |

## Reference End-to-End Suite Results (`MSVC 18 x64 /O2 /W4 /WX`, Core `2`, `r = 15` ABBA)

| Benchmark Case | Parity | Base `p50` (`ns`) | Cand `p50` (`ns`) | Paired Speedup | `rIQR` | Sign Win | Audited Verdict |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| `popcount_swar_vs_kernighan` | OK | `964,225.00` | `63,000.00` | **`15.278x`** | **`0.71%`** | `15/15` | **`APPROVE`** (`match=True`) |
| `popcount_bitloop_vs_swar` | OK | `63,025.00` | `676,550.00` | **`0.093x`** | **`1.18%`** | `0/15` | **`REJECT_CLASS_A`** (`match=True`) |
| `fir3_q16sat_vs_fp64` | OK | `24,695.83` | `41,227.08` | **`0.599x`** | **`0.91%`** | `0/15` | **`BOUND_CLASS_B`** (`match=True`) |
| `scrub_64B_vol64_vs_os` | OK | `23.58` | `3.89` | **`6.066x`** | **`0.69%`** | `15/15` | **`CONDITIONAL_C`** (`match=True`) |
| `scrub_16KiB_vol64_vs_os` | OK | `156.38` | `519.25` | **`0.301x`** | **`0.54%`** | `0/15` | **`CONDITIONAL_C`** (`match=True`) |

- **Harness Self-Overhead:** `86.60 us` for 15 full ABBA rounds (`1.40 ns/iter`); embedded `SHA-256` pre-registration `9.80 us`.
- **Blind Audit (`merun_audit.py`):** `G1_COMMIT=PASS`, `ISA_GATE 2/2 PASS` (`popcount_swar` 153 insns, `fir3_q16_sat_cand` 37 insns — both `0 FP/FMA/DIV/CHK/EVEX`), `5/5` verdict parity in `5.26 ms`.

## The Merun Labs Grounded Benchmarking Canon

- **`ZND-01`** ([`abba-bench-c17`](https://doi.org/10.5281/zenodo.25294443)): Palindromic ABBA interleaving, `rIQR <= 5%` gate & Class A/B/C taxonomy.
- **`ZND-02`** ([`l1i-footprint-bench`](https://doi.org/10.5281/zenodo.25294686)): Beyond SLOC — Functional Density & `32 KiB` L1I cache budgets.
- **`ZND-03`** (`os-noise-bench-c17`): OS scheduler noise, Windows Core-0 DPC tax & non-parametric tail isolation.
- **`ZND-04`** (`ci-regression-gate-c17`): Local zero-cloud CI regression detection (`+2.0%` MDE, `0.0%` FAR).
- **`ZND-05`** (`blind-artifact-audit`): Six-gate (`G1`–`G6`) adversarial blind artifact review protocol.
- **`ZND-06`** ([`isa-gate-c17`](https://doi.org/10.5281/zenodo.25294688)): Six-class static assembly ISA gates for zero-FP C17 libraries.
- **`ZND-32`** (`prereg-sha256-bench`): Cryptographic `SHA-256` pre-registration & virgin-seed derivation against $p$-hacking.
- **`ZND-33`** (`merun-bench-c17` — *this repository*): Unified single-header C17 library (`merun_bench.h`) + CLI blind auditor (`merun_audit.py`).

## Quick Reproduction

### Linux / macOS (GCC or Clang)
```bash
make test
```

### Windows (MSVC x64 Developer Command Prompt)
```bat
build_msvc.bat
```

## Companion Papers & Provenance

- **Bilingual Preprints (`CC BY 4.0`):** `paper/ZND-33_MerunBench_v1_Single_Header_C17_EN.pdf` (`EN`) · `paper/ZND-33_MerunBench_v1_Single_Header_C17_PT-BR.pdf` (`PT-BR`) *(attached upon Zenodo release after Bitcoin prior-art confirmation)*.
- **Prior-Art Anchoring:** Independent Bitcoin blockchain timestamping via RegistrarObra (`proof/registrarobra/`, added upon block confirmation prior to public release).

## Methodology Note

*AI-Accelerated Research:* Conception, architecture, experimental hypotheses, engineering decisions, and full accountability belong to the human author (R. Morbeck, Merun Labs). AI coding and editorial assistants were used to accelerate drafting, typesetting, and bilingual editing; all benchmarks, disassembly audits, and verification runs were executed deterministically on real hardware and are independently reproducible with the build scripts above.

## License

Code is released under the **MIT License** (`LICENSE`). Accompanying bilingual preprints (`EN` and `PT-BR`) in `paper/` and on Zenodo are licensed under **CC BY 4.0**.
