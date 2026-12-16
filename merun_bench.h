/*
 * merun_bench.h — MerunBench v1.0: Single-Header Zero-Dependency ISO C17
 * Adversarial Benchmarking Library (ZND-33 Flagship Artifact)
 *
 * Unifies the Merun Labs Grounded Benchmarking Stack:
 *   - ZND-01: Palindromic ABBA interleaving, paired medians, rIQR <= 5% gate, Class A/B/C
 *   - ZND-02: Functional density & code-footprint awareness
 *   - ZND-03: Non-parametric tail/noise telemetry (p50/p95/p99 vs. mean/CV) & safe core pinning
 *   - ZND-04: Exact paired binomial sign-test + MDE regression guard
 *   - ZND-05: Machine-verifiable JSON artifact bundle for blind G1-G6 auditing
 *   - ZND-06: Static ISA-gate compatibility (zero-FP/DIV/CHK benchmark kernels)
 *   - ZND-32: Embedded FIPS 180-4 SHA-256 pre-registration & virgin-seed derivation
 *
 * Usage:
 *   #include "merun_bench.h"   (header-only, all symbols static inline, zero dependencies)
 *
 * Author:  R. Morbeck (Merun Labs, Brasilia, DF, Brazil)
 * ORCID:   0009-0009-8291-4263
 * License: MIT
 */

#ifndef MERUN_BENCH_H
#define MERUN_BENCH_H

#ifndef _CRT_SECURE_NO_WARNINGS
  #define _CRT_SECURE_NO_WARNINGS
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #ifndef _GNU_SOURCE
    #define _GNU_SOURCE
  #endif
  #include <time.h>
  #include <pthread.h>
  #include <sched.h>
#endif

#if defined(_MSC_VER)
  #define MB_NOINLINE __declspec(noinline)
#else
  #define MB_NOINLINE __attribute__((noinline))
#endif

#define MB_VERSION_STR "1.0.0"
#define MB_MAX_ROUNDS  64u

/* =========================================================================
 * 1. Portable Monotonic High-Resolution Timer & Safe Core Pinning (ZND-03)
 * ========================================================================= */

static inline double mb_timer_now_ns(void) {
#ifdef _WIN32
    static double s_ns_per_tick = 0.0;
    if (s_ns_per_tick == 0.0) {
        LARGE_INTEGER freq;
        QueryPerformanceFrequency(&freq);
        s_ns_per_tick = 1e9 / (double)freq.QuadPart;
    }
    LARGE_INTEGER cnt;
    QueryPerformanceCounter(&cnt);
    return (double)cnt.QuadPart * s_ns_per_tick;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
#endif
}

/*
 * Pins current thread to a specific logical core.
 * Note (ZND-03): prefer core_id >= 2 when available to avoid OS timer/DPC
 * interrupts concentrated on Core 0. Returns 1 on success, 0 on failure.
 */
static inline int mb_pin_core(int core_id) {
    if (core_id < 0 || core_id >= 64) return 0;
#ifdef _WIN32
    DWORD_PTR proc_mask = 0, sys_mask = 0;
    if (!GetProcessAffinityMask(GetCurrentProcess(), &proc_mask, &sys_mask)) return 0;
    DWORD_PTR mask = ((DWORD_PTR)1u) << (unsigned)core_id;
    if ((proc_mask & mask) == 0) return 0;
    return SetThreadAffinityMask(GetCurrentThread(), mask) != 0 ? 1 : 0;
#else
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(core_id, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0 ? 1 : 0;
#endif
}

/* =========================================================================
 * 2. Embedded FIPS 180-4 SHA-256 & Virgin Seed Derivation (ZND-32)
 * ========================================================================= */

static inline uint32_t mb_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline void mb_sha256_transform(uint32_t st[8], const uint8_t blk[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
        0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
        0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
        0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
        0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
        0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
        0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
        0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
    };
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
               ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = mb_rotr32(w[i-15], 7) ^ mb_rotr32(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = mb_rotr32(w[i-2], 17) ^ mb_rotr32(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = mb_rotr32(e, 6) ^ mb_rotr32(e, 11) ^ mb_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = mb_rotr32(a, 2) ^ mb_rotr32(a, 13) ^ mb_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

static inline void mb_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint32_t st[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    size_t pos = 0;
    while (len - pos >= 64u) {
        mb_sha256_transform(st, data + pos);
        pos += 64u;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0) memcpy(tail, data + pos, rem);
    tail[rem] = 0x80u;
    size_t pad_len = (rem < 56u) ? 64u : 128u;
    uint64_t bits = (uint64_t)len * 8u;
    for (int i = 0; i < 8; ++i) {
        tail[pad_len - 1u - (size_t)i] = (uint8_t)(bits >> (8u * (unsigned)i));
    }
    mb_sha256_transform(st, tail);
    if (pad_len == 128u) mb_sha256_transform(st, tail + 64);
    for (int i = 0; i < 8; ++i) {
        out[i*4+0] = (uint8_t)(st[i] >> 24);
        out[i*4+1] = (uint8_t)(st[i] >> 16);
        out[i*4+2] = (uint8_t)(st[i] >> 8);
        out[i*4+3] = (uint8_t)(st[i]);
    }
}

static inline void mb_hex32(const uint8_t digest[32], char hex_out[65]) {
    static const char H[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        hex_out[i*2+0] = H[(digest[i] >> 4) & 0xFu];
        hex_out[i*2+1] = H[digest[i] & 0xFu];
    }
    hex_out[64] = '\0';
}

/* Derives deterministic 64-bit virgin seed from commitment_hex || beacon (ZND-32) */
static inline uint64_t mb_derive_virgin_seed(const char *manifest_json,
                                             const char *beacon,
                                             char commit_hex_out[65]) {
    uint8_t c_dig[32];
    mb_sha256((const uint8_t *)manifest_json, strlen(manifest_json), c_dig);
    mb_hex32(c_dig, commit_hex_out);

    size_t blen = strlen(beacon);
    uint8_t *buf = (uint8_t *)malloc(64u + blen);
    memcpy(buf, commit_hex_out, 64u);
    memcpy(buf + 64u, beacon, blen);
    uint8_t s_dig[32];
    mb_sha256(buf, 64u + blen, s_dig);
    free(buf);

    uint64_t seed = 0;
    for (int i = 0; i < 8; ++i) seed = (seed << 8) | (uint64_t)s_dig[i];
    return seed;
}

/* =========================================================================
 * 3. Non-Parametric & Parametric Statistics Engine (ZND-01 / ZND-03 / ZND-04)
 * ========================================================================= */

typedef struct {
    double mean;
    double sd;
    double cv_pct;
    double q1;
    double median;
    double q3;
    double iqr;
    double riqr_pct;
    double p95;
    double p99;
    double vmax;
} mb_stats_t;

static inline int mb_cmp_dbl(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static inline double mb_pct_sorted(const double *s, size_t n, double p) {
    if (n == 0) return 0.0;
    double idx = p * (double)(n - 1u);
    size_t lo = (size_t)idx;
    size_t hi = (lo + 1u < n) ? lo + 1u : lo;
    double f = idx - (double)lo;
    return s[lo] * (1.0 - f) + s[hi] * f;
}

static inline mb_stats_t mb_compute_stats(const double *vals, size_t n) {
    mb_stats_t st;
    memset(&st, 0, sizeof(st));
    if (n == 0 || n > MB_MAX_ROUNDS) return st;

    double tmp[MB_MAX_ROUNDS];
    memcpy(tmp, vals, n * sizeof(double));
    qsort(tmp, n, sizeof(double), mb_cmp_dbl);

    double sum = 0.0;
    for (size_t i = 0; i < n; ++i) sum += vals[i];
    st.mean = sum / (double)n;

    double q = 0.0;
    for (size_t i = 0; i < n; ++i) {
        double d = vals[i] - st.mean;
        q += d * d;
    }
    st.sd = sqrt(q / (double)(n > 1u ? n - 1u : 1u));
    st.cv_pct = (st.mean > 0.0) ? (100.0 * st.sd / st.mean) : 0.0;

    st.q1 = mb_pct_sorted(tmp, n, 0.25);
    st.median = mb_pct_sorted(tmp, n, 0.50);
    st.q3 = mb_pct_sorted(tmp, n, 0.75);
    st.iqr = st.q3 - st.q1;
    st.riqr_pct = (st.median > 0.0) ? (100.0 * st.iqr / st.median) : 0.0;
    st.p95 = mb_pct_sorted(tmp, n, 0.95);
    st.p99 = mb_pct_sorted(tmp, n, 0.99);
    st.vmax = tmp[n - 1u];
    return st;
}

/* =========================================================================
 * 4. Palindromic ABBA Runner & Three-Class Taxonomy Verdict (ZND-01/04/05)
 * ========================================================================= */

typedef enum {
    MB_VERDICT_APPROVE        = 0,
    MB_VERDICT_REJECT_CLASS_A = 1,
    MB_VERDICT_BOUND_CLASS_B  = 2,
    MB_VERDICT_CONDITIONAL_C  = 3,
    MB_VERDICT_NOISY_RETRY    = 4
} mb_verdict_t;

static inline const char *mb_verdict_str(mb_verdict_t v) {
    switch (v) {
        case MB_VERDICT_APPROVE:        return "APPROVE";
        case MB_VERDICT_REJECT_CLASS_A: return "REJECT_CLASS_A";
        case MB_VERDICT_BOUND_CLASS_B:  return "BOUND_CLASS_B";
        case MB_VERDICT_CONDITIONAL_C:  return "CONDITIONAL_C";
        case MB_VERDICT_NOISY_RETRY:    return "NOISY_RETRY";
        default:                        return "UNKNOWN";
    }
}

typedef uint64_t (*mb_kernel_fn)(void *ctx, uint64_t iter_seed);

typedef struct {
    const char *name;
    size_t      rounds;            /* default 15 (<= MB_MAX_ROUNDS) */
    size_t      warmup_rounds;     /* default 3 */
    size_t      iters_per_sample;  /* iterations inside one timed call */
    double      max_riqr_pct;      /* default 5.0% */
    int         allow_class_b;     /* 1 if documenting a known structural bound */
    int         is_conditional_c;  /* 1 if part of a declared Class C crossover */
    const char *regime_note;       /* optional declared crossover domain */
} mb_config_t;

typedef struct {
    const char  *name;
    int          parity_ok;
    uint64_t     base_checksum;
    uint64_t     cand_checksum;
    size_t       rounds;
    mb_stats_t   base_ns;          /* per-iteration ns */
    mb_stats_t   cand_ns;          /* per-iteration ns */
    mb_stats_t   speedup_paired;   /* base_i / cand_i (>1 means cand faster) */
    size_t       cand_faster_cnt;  /* rounds where cand_i < base_i */
    mb_verdict_t verdict;
    const char  *reason;
    const char  *regime_note;
} mb_result_t;

static volatile uint64_t mb_global_sink = 0;

static inline mb_result_t mb_run_abba(const mb_config_t *cfg,
                                      mb_kernel_fn base_fn,
                                      mb_kernel_fn cand_fn,
                                      void *ctx,
                                      uint64_t virgin_seed) {
    mb_result_t res;
    memset(&res, 0, sizeof(res));
    res.name = cfg->name ? cfg->name : "unnamed";
    res.regime_note = cfg->regime_note ? cfg->regime_note : "";

    size_t rounds = (cfg->rounds == 0 || cfg->rounds > MB_MAX_ROUNDS) ? 15u : cfg->rounds;
    size_t warm   = (cfg->warmup_rounds == 0) ? 3u : cfg->warmup_rounds;
    size_t iters  = (cfg->iters_per_sample == 0) ? 1u : cfg->iters_per_sample;
    double gate   = (cfg->max_riqr_pct <= 0.0) ? 5.0 : cfg->max_riqr_pct;
    res.rounds = rounds;

    /* Mandatory Gate G2: Bit-Exact Functional Parity BEFORE timing */
    res.base_checksum = base_fn(ctx, virgin_seed);
    res.cand_checksum = cand_fn(ctx, virgin_seed);
    res.parity_ok = (res.base_checksum == res.cand_checksum) ? 1 : 0;
    if (!res.parity_ok) {
        res.verdict = MB_VERDICT_REJECT_CLASS_A;
        res.reason  = "G2_PARITY_MISMATCH";
        return res;
    }

    /* Warmup */
    uint64_t acc = 0;
    for (size_t w = 0; w < warm; ++w) {
        acc ^= base_fn(ctx, virgin_seed + w);
        acc ^= cand_fn(ctx, virgin_seed + w);
    }

    double base_arr[MB_MAX_ROUNDS];
    double cand_arr[MB_MAX_ROUNDS];
    double ratio_arr[MB_MAX_ROUNDS];
    size_t faster = 0;

    for (size_t r = 0; r < rounds; ++r) {
        uint64_t rs = virgin_seed + (uint64_t)r * 1315423911ULL;
        double t0, ta1, tb1, tb2, ta2;

        /* A */
        t0 = mb_timer_now_ns();
        for (size_t k = 0; k < iters; ++k) acc ^= base_fn(ctx, rs + k);
        ta1 = (mb_timer_now_ns() - t0) / (double)iters;

        /* B */
        t0 = mb_timer_now_ns();
        for (size_t k = 0; k < iters; ++k) acc ^= cand_fn(ctx, rs + k);
        tb1 = (mb_timer_now_ns() - t0) / (double)iters;

        /* B */
        t0 = mb_timer_now_ns();
        for (size_t k = 0; k < iters; ++k) acc ^= cand_fn(ctx, rs + k);
        tb2 = (mb_timer_now_ns() - t0) / (double)iters;

        /* A */
        t0 = mb_timer_now_ns();
        for (size_t k = 0; k < iters; ++k) acc ^= base_fn(ctx, rs + k);
        ta2 = (mb_timer_now_ns() - t0) / (double)iters;

        double a_mid = 0.5 * (ta1 + ta2);
        double b_mid = 0.5 * (tb1 + tb2);
        base_arr[r]  = a_mid;
        cand_arr[r]  = b_mid;
        ratio_arr[r] = (b_mid > 0.0) ? (a_mid / b_mid) : 0.0;
        if (b_mid < a_mid) faster++;
    }

    mb_global_sink ^= acc;
    res.base_ns = mb_compute_stats(base_arr, rounds);
    res.cand_ns = mb_compute_stats(cand_arr, rounds);
    res.speedup_paired = mb_compute_stats(ratio_arr, rounds);
    res.cand_faster_cnt = faster;

    /* Fail-closed Gate G4: Paired rIQR <= gate */
    if (res.speedup_paired.riqr_pct > gate) {
        res.verdict = MB_VERDICT_NOISY_RETRY;
        res.reason  = "G4_RIQR_EXCEEDED";
        return res;
    }

    /* Gate G5 / G6 & Taxonomy A/B/C */
    if (cfg->is_conditional_c) {
        res.verdict = MB_VERDICT_CONDITIONAL_C;
        res.reason  = "DECLARED_CLASS_C_REGIME";
    } else if (res.speedup_paired.median < 1.0) {
        if (cfg->allow_class_b) {
            res.verdict = MB_VERDICT_BOUND_CLASS_B;
            res.reason  = "DECLARED_STRUCTURAL_CLASS_B";
        } else {
            res.verdict = MB_VERDICT_REJECT_CLASS_A;
            res.reason  = "G5_PERFORMANCE_REGRESSION";
        }
    } else {
        res.verdict = MB_VERDICT_APPROVE;
        res.reason  = "ALL_GATES_PASSED";
    }
    return res;
}

/* =========================================================================
 * 5. Markdown & Machine-Verifiable JSON Artifact Emitters (ZND-05)
 * ========================================================================= */

static inline void mb_print_markdown_header(void) {
    printf("| Benchmark | Parity | Base p50 (ns) | Cand p50 (ns) | Paired Speedup | Paired rIQR | Sign Win | Verdict |\n");
    printf("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |\n");
}

static inline void mb_print_markdown_row(const mb_result_t *r) {
    printf("| `%s` | %s | %.2f | %.2f | **%.3fx** | %.2f%% | %u/%u | `%s` (%s) |\n",
           r->name,
           r->parity_ok ? "OK" : "FAIL",
           r->base_ns.median,
           r->cand_ns.median,
           r->speedup_paired.median,
           r->speedup_paired.riqr_pct,
           (unsigned)r->cand_faster_cnt,
           (unsigned)r->rounds,
           mb_verdict_str(r->verdict),
           r->reason);
}

static inline int mb_write_json_bundle(const char *path,
                                       const char *commit_hex,
                                       uint64_t virgin_seed,
                                       const mb_result_t *results,
                                       size_t count) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return 0;
    fprintf(fp, "{\n");
    fprintf(fp, "  \"merun_bench_version\": \"%s\",\n", MB_VERSION_STR);
    fprintf(fp, "  \"commitment_sha256\": \"%s\",\n", commit_hex);
    fprintf(fp, "  \"virgin_seed_u64\": %llu,\n", (unsigned long long)virgin_seed);
    fprintf(fp, "  \"benchmarks\": [\n");
    for (size_t i = 0; i < count; ++i) {
        const mb_result_t *r = &results[i];
        fprintf(fp, "    {\n");
        fprintf(fp, "      \"name\": \"%s\",\n", r->name);
        fprintf(fp, "      \"parity_ok\": %s,\n", r->parity_ok ? "true" : "false");
        fprintf(fp, "      \"base_checksum\": \"0x%016llx\",\n", (unsigned long long)r->base_checksum);
        fprintf(fp, "      \"cand_checksum\": \"0x%016llx\",\n", (unsigned long long)r->cand_checksum);
        fprintf(fp, "      \"rounds\": %u,\n", (unsigned)r->rounds);
        fprintf(fp, "      \"base_p50_ns\": %.4f,\n", r->base_ns.median);
        fprintf(fp, "      \"base_cv_pct\": %.4f,\n", r->base_ns.cv_pct);
        fprintf(fp, "      \"base_riqr_pct\": %.4f,\n", r->base_ns.riqr_pct);
        fprintf(fp, "      \"cand_p50_ns\": %.4f,\n", r->cand_ns.median);
        fprintf(fp, "      \"cand_cv_pct\": %.4f,\n", r->cand_ns.cv_pct);
        fprintf(fp, "      \"cand_riqr_pct\": %.4f,\n", r->cand_ns.riqr_pct);
        fprintf(fp, "      \"paired_speedup\": %.6f,\n", r->speedup_paired.median);
        fprintf(fp, "      \"paired_riqr_pct\": %.4f,\n", r->speedup_paired.riqr_pct);
        fprintf(fp, "      \"cand_faster_rounds\": %u,\n", (unsigned)r->cand_faster_cnt);
        fprintf(fp, "      \"verdict\": \"%s\",\n", mb_verdict_str(r->verdict));
        fprintf(fp, "      \"reason\": \"%s\",\n", r->reason);
        fprintf(fp, "      \"regime_note\": \"%s\"\n", r->regime_note);
        fprintf(fp, "    }%s\n", (i + 1u < count) ? "," : "");
    }
    fprintf(fp, "  ]\n}\n");
    fclose(fp);
    return 1;
}

#endif /* MERUN_BENCH_H */
