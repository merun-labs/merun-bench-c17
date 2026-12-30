# merun-bench-c17

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25305910.svg)](https://doi.org/10.5281/zenodo.25305910)
[![Standard: ISO C17](https://img.shields.io/badge/Standard-ISO%20C17-00599C.svg)]()
[![ORCID](https://img.shields.io/badge/ORCID-0009--0009--8291--4263-A6CE39.svg)](https://orcid.org/0009-0009-8291-4263)
[![Bitcoin Prior Art](https://img.shields.io/badge/Bitcoin%20Block-%23980431-F7931A.svg)](proof/registrarobra/README.md)

**Reproducible artifact (`v1.2.0`, self-contained C17/Python benchmark suite) for ZND-33:** *"MerunBench: A Zero-Dependency, Cryptographically Grounded, Adversarial Benchmarking Suite for C/SIMD Systems"* (R. Morbeck, Merun Labs, Brasília, DF, Brazil).

## Drop-In Single-Header Usage (`merun_bench.h`)

Copy **`merun_bench.h`** into any ISO C17 or C++ project — zero external libraries, zero CMake boilerplate:

```c
#include "merun_bench.h"

int main(void) {
    mb_pin_core(2); /* Avoid Windows Core-0 DPC/interrupt noise (ZND-03) */
    char commit_hex[65];
    uint64_t seed = mb_derive_virgin_seed("{\"bench\":\"my_kernel\",\"r\":15}", "public-beacon", commit_hex);

    /* batch_iters = 0 enables adaptive auto-batching for sub-100 ns kernels */
    mb_config_t cfg = { "my_fast_vs_ref", 15, 3, 0, 5.0, 0, 0, "" };
    mb_result_t res = mb_run_abba(&cfg, ref_kernel, fast_kernel, &ctx, seed);

    mb_print_markdown_header();
    mb_print_markdown_row(&res);
    mb_write_json_bundle("merun_bench_report.json", commit_hex, seed, &res, 1);
    return 0;
}
```

Then audit the emitted JSON + compiled disassembly (`MSVC dumpbin /disasm` or `GNU/LLVM objdump -d -M intel`) blindly via **`merun_audit.py`**:
```bash
python3 merun_audit.py merun_bench_report.json \
  --manifest-file merun_bench_manifest.json \
  --beacon "merun-public-beacon-2026-12-17" \
  --asm example_suite.asm \
  --isa-funcs popcount_swar fir3_q16_sat_cand popcnt32_swar_1w
```

## Comparison vs. Mainstream Tools

| Defense / Capability | Google Benchmark | `hyperfine` | Criterion | **`MerunBench v1.2`** |
| :--- | :---: | :---: | :---: | :---: |
| Single-header ISO C17 (zero deps) | No | No | No | **Yes (`merun_bench.h`)** |
| Mandatory bit-exact parity gate (`G2`) | No | No | No | **Yes (Fail-Closed)** |
| Palindromic `ABBA` drift cancellation | Opt-in random | No (Seq) | No (Seq) | **Yes (`A-B-B-A`)** |
| Paired `p50` + `rIQR <= 5%` + Boot CI + Wilcoxon/Sign + Cliff's $\delta$ | Mean/CV | Mean/SD | Bootstrap | **Yes (C17 built-in `G4/G5`)** |
| Adaptive auto-batching (`< 100 ns` kernels) | Yes | Subprocess | Yes | **Yes (`batch_iters = 0`)** |
| Embedded FIPS 180-4 `SHA-256` + virgin seed | No | No | No | **Yes (`G1`, `7.7–11.1 us`)** |
| Dual-`dumpbin`/`objdump` Static ISA Gate | No | No | No | **Yes (`G3`)** |
| 3-Class A/B/C taxonomy + 5-gate blind JSON auditor | No | JSON only | HTML/JSON | **Yes (`G1`–`G5`)** |

## Dual-Silicon Bare-Metal Reference Results (`v1.2.0`, Core `2`, `r = 15` ABBA, `B = 4,000` Boot CI)

Evaluated across **Windows 11 / `AMD Ryzen 9 3950X` (`MSVC 19.50 /O2 /W4 /WX`, v1.1)** and **bare-metal Ubuntu 26.04.1 LTS / `Intel Core Ultra 9 275HX` (`GCC 15.2.0 -O2 -Wall -Wextra -Werror`, v1.2)** — archived in [`results/linux_merun_bench_report.json`](results/linux_merun_bench_report.json) and [`results/linux_arrow_lake_v12.txt`](results/linux_arrow_lake_v12.txt) with unified `ZND-32` little-endian commitment `eab70164...124f714` (`VIRGIN_SEED=15378097496532905149`, `G1_COMMIT=PASS`), `3/3` ISA Gate `PASS`, and `6/6` exact blind-audit matches (`AUDIT_SUMMARY status=PASS`, exit `0`):

| Benchmark Case (`B_W / B_L`) | Win11 v1.1 / AMD Zen 2 (`MSVC 19.50`) | `rIQR` | Verdict | Linux v1.2 / Intel Arrow Lake (`GCC 15.2`) | `rIQR` | Verdict |
| :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| `popcount_swar_vs_kernighan` (`2/2`) | **`15.199x`** `[15.03, 15.25]` | `1.40%` | `APPROVE` | **`40.004x`** `[39.94, 40.07]` | **`0.36%`** | `APPROVE` |
| `popcount_bitloop_vs_swar` (`2/2`) | **`0.093x`** `[0.092, 0.093]` | `0.50%` | `REJECT_CLASS_A` | **`0.031x`** `[0.031, 0.031]` | **`0.13%`** | `REJECT_CLASS_A` |
| `fir3_q16sat_vs_fp64` (`24/24`) | **`0.598x`** `[0.596, 0.601]` | `0.92%` | **`BOUND_CLASS_B`** | **`1.076x`** `[1.074, 1.077]` | **`0.28%`** | **`APPROVE`** |
| `scrub_64B_vol64_vs_os` (`8k/84.6k`) | **`6.709x`** `[6.702, 6.764]` | `0.83%` | `CONDITIONAL_C` | **`2.775x`** `[2.763, 2.776]` | **`0.52%`** | `CONDITIONAL_C` |
| `scrub_16KiB_vol64_vs_os` (`400/2.5k`) | **`0.298x`** `[0.293, 0.301]` | `2.43%` | `CONDITIONAL_C` | **`0.287x`** `[0.287, 0.288]` | **`0.38%`** | `CONDITIONAL_C` |
| `popcnt32_1w_autobatch` (`99k/192k`) | **`9.759x`** (`1.48 ns`) | `1.52%` | `APPROVE` | **`16.187x`** (**`0.78 ns`**) | `6.16%`* | `NOISY_RETRY`* |

*\*Under desktop `loadavg = 1.49`, `popcnt32_1w_autobatch` honestly triggered fail-closed `NOISY_RETRY` (`match=True` in blind audit); idle v1.1 run achieved `14.822x`, `rIQR = 0.32%`, `APPROVE`.*

- **Cross-Compiler Class-B Inversion (Confirmed with Exact 64-Bit Q16.16 Accumulator Parity `0x000000001398ac66`):** `fir3_q16sat_vs_fp64` is `BOUND_CLASS_B` (`0.598x`) on Zen 2 / `MSVC 19.50` yet flips to `APPROVE` (`1.076x`, `rIQR = 0.28%`, `33` zero-FP insns) on Arrow Lake / `GCC 15.2.0`.
- **Dual-ABI Static ISA Gate (`3/3 PASS`):** `popcount_swar` (`153` MSVC / `52` GCC insns), `fir3_q16_sat_cand` (`32` / `33` insns), and `popcnt32_swar_1w` (`17` / `19` insns) all verified at `FP=0 FMA=0 DIV=0 CHK=0 EVEX=0`.
- **Harness + Bootstrap/Wilcoxon Overhead:** `5.64 ms` (`1.25 ns/iter` noop) on AMD Zen 2; `4.91 ms` (`0.59 ns/iter` noop) on Intel Arrow Lake v1.2; blind audit completes in `1.77 ms`.

## The Merun Labs Grounded Benchmarking Canon

- **`ZND-01`** ([`abba-bench-c17`](https://doi.org/10.5281/zenodo.25294442)): Palindromic ABBA interleaving, `rIQR <= 5%` gate & Class A/B/C taxonomy.
- **`ZND-02`** ([`l1i-footprint-bench`](https://doi.org/10.5281/zenodo.25294685)): Beyond SLOC — Functional Density & L1I cache budgets (`32 KiB` vs. `64 KiB`).
- **`ZND-03`** ([`os-noise-bench-c17`](https://doi.org/10.5281/zenodo.25305914)): OS scheduler noise, Windows Core-0 DPC tax vs. Linux hybrid P/E-core & CFS breakdown.
- **`ZND-04`** ([`ci-regression-gate-c17`](https://doi.org/10.5281/zenodo.25305918)): Local zero-cloud CI regression detection (`+2.0%` MDE, `0.0%` FAR across `560` trials).
- **`ZND-05`** ([`blind-artifact-audit`](https://doi.org/10.5281/zenodo.25305925)): Six-gate (`G1`–`G6`) adversarial blind artifact review protocol.
- **`ZND-06`** ([`isa-gate-c17`](https://doi.org/10.5281/zenodo.25294687)): Six-class static assembly ISA gates across 3 compilers and 2 ABIs.
- **`ZND-32`** ([`prereg-sha256-bench`](https://doi.org/10.5281/zenodo.25305923)): Cryptographic `SHA-256` pre-registration & virgin-seed derivation against $p$-hacking.
- **`ZND-33`** ([`merun-bench-c17`](https://doi.org/10.5281/zenodo.25305910) — *this repository*): Unified single-header C17 library (`merun_bench.h`) + cross-platform CLI blind auditor (`merun_audit.py`).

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

- **Bilingual Preprints (`v1.4`, `CC BY 4.0`):** [`paper/ZND-33_MerunBench_v1_Single_Header_C17_EN.pdf`](paper/ZND-33_MerunBench_v1_Single_Header_C17_EN.pdf) (`EN`) · [`paper/ZND-33_MerunBench_v1_Single_Header_C17_PT-BR.pdf`](paper/ZND-33_MerunBench_v1_Single_Header_C17_PT-BR.pdf) (`PT-BR`).
- **Prior-Art Anchoring (Bitcoin Block `#980431`):** Independent Bitcoin mainnet timestamping via RegistrarObra in [`proof/registrarobra/`](proof/registrarobra/README.md) (`TX 649e5a3540511b4a08b392751b2f48c07128f000c3e2c7defbe2efbcd43c861f` — 8-language certificates + `.ots` OpenTimestamps proofs for the `v1.0` prior-art release).

## Methodology Note

*AI-Accelerated Research:* Conception, architecture, experimental hypotheses, engineering decisions, and full accountability belong to the human author (R. Morbeck, Merun Labs). AI coding and editorial assistants were used to accelerate drafting, typesetting, and bilingual editing; all benchmarks, disassembly audits, and verification runs were executed deterministically on real hardware and are independently reproducible with the build scripts above.

## License

Code is released under the **MIT License** (`LICENSE`). Accompanying bilingual preprints (`EN` and `PT-BR`) in `paper/` and on Zenodo are licensed under **CC BY 4.0**.
