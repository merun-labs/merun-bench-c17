/*
 * merun_bench.h — MerunBench v1.2: Single-Header Zero-Dependency ISO C17
 * Adversarial Benchmarking Library (ZND-33 Reference Artifact)
 *
 * Unifies the Merun Labs Grounded Benchmarking Stack:
 *   - ZND-01: Palindromic ABBA interleaving, paired medians, rIQR <= 5% gate, Class A/B/C
 *   - ZND-03: Non-parametric tail/noise telemetry (p50/p95/p99 vs. mean/CV) & Core >= 2 pinning
 *   - ZND-04: Exact paired binomial sign-test + exact Wilcoxon Signed-Rank (on ln(ratio))
 *   - ZND-05: Machine-verifiable JSON artifact bundle (with raw per-round ratios) for blind G1-G6 auditing
 *   - ZND-06: Static ISA-gate compatibility (zero-FP/DIV/CHK/EVEX benchmark kernels)
 *   - ZND-32: Embedded FIPS 180-4 SHA-256 pre-registration & virgin-seed derivation (SHA256(C ":" B), uint64_le)
 *   - v1.2  : Deterministic 95% Percentile Bootstrap CI (B=4000, xorshift64*), exact Wilcoxon Signed-Rank
 *             p-value on ln(base_i / cand_i) (2^n exact for n<=20; tie-corrected normal approx for n>20),
 *             exact two-sided binomial sign-test, Cliff's Delta effect size, & <100 ns auto-batching
 *
 * Usage:
 *   #include "merun_bench.h"   (header-only, all symbols static inline, zero external dependencies)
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

#ifdef _WIN32
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #if defined(__linux__) && !defined(_GNU_SOURCE)
    #define _GNU_SOURCE
  #endif
  #include <time.h>
  #if defined(__linux__)
    #include <pthread.h>
    #include <sched.h>
  #endif
#endif

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>

#if defined(_MSC_VER)
  #define MB_NOINLINE __declspec(noinline)
#else
  #define MB_NOINLINE __attribute__((noinline))
#endif

#define MB_VERSION_STR "1.2.0"
#define MB_MAX_ROUNDS  64u
#define MB_BOOT_ITERS  4000u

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
#elif defined(__linux__)
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(core_id, &set);
    return pthread_setaffinity_np(pthread_self(), sizeof(set), &set) == 0 ? 1 : 0;
#else
    /* Non-Linux POSIX targets (e.g., macOS) do not expose pthread_setaffinity_np */
    (void)core_id;
    return 0;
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

/*
 * Derives deterministic 64-bit virgin seed matching ZND-32 canonical convention:
 *   seed = uint64_le(SHA256(commit_hex ":" beacon)[0..7])
 */
static inline uint64_t mb_derive_virgin_seed(const char *manifest_json,
                                             const char *beacon,
                                             char commit_hex_out[65]) {
    uint8_t c_dig[32];
    mb_sha256((const uint8_t *)manifest_json, strlen(manifest_json), c_dig);
    mb_hex32(c_dig, commit_hex_out);

    size_t blen = strlen(beacon);
    uint8_t *buf = (uint8_t *)malloc(64u + 1u + blen);
    memcpy(buf, commit_hex_out, 64u);
    buf[64u] = (uint8_t)':';
    memcpy(buf + 65u, beacon, blen);
    uint8_t s_dig[32];
    mb_sha256(buf, 65u + blen, s_dig);
    free(buf);

    uint64_t seed = 0;
    for (int i = 0; i < 8; ++i) seed |= ((uint64_t)s_dig[i]) << (8u * (unsigned)i);
    return seed;
}

/* =========================================================================
 * 3. Non-Parametric Statistics + Bootstrap CI + Wilcoxon + Cliff's Delta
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
    double ci95_lo;   /* 95% non-parametric percentile bootstrap CI lower bound */
    double ci95_hi;   /* 95% non-parametric percentile bootstrap CI upper bound */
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

static inline uint64_t mb_xorshift64(uint64_t *s) {
    uint64_t x = *s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *s = x;
    return x * 0x2545F4914F6CDD1DULL;
}

/* Deterministic percentile bootstrap 95% CI for sample median (ACM/IEEE standard) */
static inline void mb_bootstrap_median_ci95(const double *vals, size_t n,
                                            uint64_t seed,
                                            double *out_lo, double *out_hi) {
    if (n == 0 || n > MB_MAX_ROUNDS) { *out_lo = 0.0; *out_hi = 0.0; return; }
    double *meds = (double *)malloc(MB_BOOT_ITERS * sizeof(double));
    double sample[MB_MAX_ROUNDS];
    uint64_t st = seed ? seed : 0x9e3779b97f4a7c15ULL;

    for (size_t b = 0; b < MB_BOOT_ITERS; ++b) {
        for (size_t i = 0; i < n; ++i) {
            size_t idx = (size_t)(mb_xorshift64(&st) % (uint64_t)n);
            sample[i] = vals[idx];
        }
        qsort(sample, n, sizeof(double), mb_cmp_dbl);
        meds[b] = mb_pct_sorted(sample, n, 0.50);
    }
    qsort(meds, MB_BOOT_ITERS, sizeof(double), mb_cmp_dbl);
    *out_lo = mb_pct_sorted(meds, MB_BOOT_ITERS, 0.025);
    *out_hi = mb_pct_sorted(meds, MB_BOOT_ITERS, 0.975);
    free(meds);
}

static inline mb_stats_t mb_compute_stats(const double *vals, size_t n, uint64_t boot_seed) {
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
    mb_bootstrap_median_ci95(vals, n, boot_seed, &st.ci95_lo, &st.ci95_hi);
    return st;
}

typedef struct { double ad; int sign; } mb_wdiff_t;
static inline int mb_cmp_wdiff(const void *a, const void *b) {
    double da = ((const mb_wdiff_t *)a)->ad;
    double db = ((const mb_wdiff_t *)b)->ad;
    return (da > db) - (da < db);
}

/*
 * Exact two-sided Wilcoxon Signed-Rank Test on paired log-ratios d_i = ln(base_i / cand_i).
 * Uses exact 2^m enumeration for m <= 20 (for m=15, 32,768 states < 0.3 ms);
 * tie-corrected normal approximation with continuity correction for m > 20.
 */
static inline double mb_wilcoxon_signed_rank_p(const double *base, const double *cand, size_t n) {
    mb_wdiff_t diffs[MB_MAX_ROUNDS];
    size_t m = 0;
    for (size_t i = 0; i < n && i < MB_MAX_ROUNDS; ++i) {
        double d = (base[i] > 0.0 && cand[i] > 0.0) ? log(base[i] / cand[i]) : (base[i] - cand[i]);
        if (fabs(d) > 1e-15) {
            diffs[m].ad = fabs(d);
            diffs[m].sign = (d > 0.0) ? 1 : -1;
            m++;
        }
    }
    if (m == 0) return 1.0;
    qsort(diffs, m, sizeof(mb_wdiff_t), mb_cmp_wdiff);

    /* Assign mid-ranks for ties and accumulate tie variance correction sum(t^3 - t) */
    double ranks[MB_MAX_ROUNDS];
    double tie_corr = 0.0;
    for (size_t i = 0; i < m; ) {
        size_t j = i + 1u;
        while (j < m && fabs(diffs[j].ad - diffs[i].ad) <= 1e-15) j++;
        double avg_r = 0.5 * (double)(i + 1u + j);
        double t = (double)(j - i);
        if (t > 1.0) tie_corr += (t * t * t - t);
        for (size_t k = i; k < j; ++k) ranks[k] = avg_r;
        i = j;
    }

    double w_pos = 0.0, w_neg = 0.0;
    for (size_t i = 0; i < m; ++i) {
        if (diffs[i].sign > 0) w_pos += ranks[i];
        else                   w_neg += ranks[i];
    }
    double w_obs = (w_pos < w_neg) ? w_pos : w_neg;

    if (m <= 20u) {
        uint32_t total = 1u << (unsigned)m;
        uint32_t extreme = 0;
        for (uint32_t mask = 0; mask < total; ++mask) {
            double wp = 0.0;
            for (size_t i = 0; i < m; ++i) {
                if ((mask >> (unsigned)i) & 1u) wp += ranks[i];
            }
            if (wp <= w_obs + 1e-12) extreme++;
        }
        double p = 2.0 * (double)extreme / (double)total;
        return (p > 1.0) ? 1.0 : p;
    }

    double mu = (double)m * (double)(m + 1u) / 4.0;
    double var = ((double)m * (double)(m + 1u) * (double)(2u * m + 1u) / 24.0) - (tie_corr / 48.0);
    if (var <= 0.0) return 1.0;
    double z = (fabs(w_obs - mu) - 0.5) / sqrt(var);
    if (z <= 0.0) return 1.0;
    double p = erfc(z / sqrt(2.0));
    return (p > 1.0) ? 1.0 : p;
}

/* Exact two-sided paired binomial sign-test p-value for k successes in n trials (ZND-04) */
static inline double mb_sign_test_p(size_t k, size_t n) {
    if (n == 0) return 1.0;
    size_t tail = (k < n - k) ? k : (n - k);
    double sum = 0.0;
    double binom = 1.0;
    for (size_t i = 0; i <= tail; ++i) {
        if (i > 0) binom = binom * (double)(n - i + 1u) / (double)i;
        sum += binom;
    }
    double p = 2.0 * sum * ldexp(1.0, -(int)n);
    return (p > 1.0) ? 1.0 : p;
}

/*
 * Cliff's Delta non-parametric effect size:
 *   delta = (#{base_i > cand_j} - #{base_i < cand_j}) / (n * n)
 * Positive (+1.0) means candidate is uniformly faster (lower latency) than baseline.
 */
static inline double mb_cliffs_delta(const double *base, const double *cand, size_t n) {
    if (n == 0) return 0.0;
    int64_t gt = 0, lt = 0;
    for (size_t i = 0; i < n; ++i) {
        for (size_t j = 0; j < n; ++j) {
            if (base[i] > cand[j])      gt++;
            else if (base[i] < cand[j]) lt++;
        }
    }
    return (double)(gt - lt) / ((double)n * (double)n);
}

static inline const char *mb_cliffs_label(double delta) {
    double a = fabs(delta);
    if (a < 0.147) return "negligible";
    if (a < 0.330) return "small";
    if (a < 0.474) return "medium";
    return "large";
}

/* =========================================================================
 * 4. Palindromic ABBA Runner, <100 ns Batching & Three-Class Verdicts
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
    size_t      iters_per_sample;  /* batch size B (0 => auto-calibrate >= 150 us) */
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
    size_t       batch_iters;      /* actual B used per timed sample */
    mb_stats_t   base_ns;          /* per-iteration ns */
    mb_stats_t   cand_ns;          /* per-iteration ns */
    mb_stats_t   speedup_paired;   /* base_i / cand_i (>1 means cand faster) */
    double       paired_ratios[MB_MAX_ROUNDS]; /* raw per-round ABBA ratios for blind recomputation */
    size_t       cand_faster_cnt;  /* rounds where cand_i < base_i */
    double       sign_test_p;      /* exact two-sided binomial sign-test p-value (ZND-04) */
    double       wilcoxon_p;       /* exact two-sided Wilcoxon Signed-Rank p-value on ln(ratio) */
    double       cliffs_delta;     /* non-parametric effect size in [-1, +1] */
    const char  *effect_label;     /* negligible / small / medium / large */
    mb_verdict_t verdict;
    const char  *reason;
    const char  *regime_note;
} mb_result_t;

static volatile uint64_t mb_global_sink = 0;

/* Auto-calibrates batch size B so one timed block spans >= target_ns (e.g. 150,000 ns) */
static inline size_t mb_calibrate_batch(mb_kernel_fn fn, void *ctx, uint64_t seed, double target_ns) {
    size_t b = 1u;
    uint64_t acc = 0;
    for (int step = 0; step < 24; ++step) {
        double t0 = mb_timer_now_ns();
        for (size_t k = 0; k < b; ++k) acc ^= fn(ctx, seed + k);
        double dt = mb_timer_now_ns() - t0;
        if (dt >= target_ns || b >= (1u << 22)) break;
        if (dt < 500.0) b *= 16u;
        else {
            size_t est = (size_t)ceil((double)b * (target_ns / dt));
            b = (est > b) ? est : (b * 2u);
        }
    }
    mb_global_sink ^= acc;
    return b;
}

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
    double gate   = (cfg->max_riqr_pct <= 0.0) ? 5.0 : cfg->max_riqr_pct;
    res.rounds = rounds;

    /* Mandatory Gate G2: Bit-Exact Functional Parity BEFORE timing */
    res.base_checksum = base_fn(ctx, virgin_seed);
    res.cand_checksum = cand_fn(ctx, virgin_seed);
    res.parity_ok = (res.base_checksum == res.cand_checksum) ? 1 : 0;
    if (!res.parity_ok) {
        res.verdict = MB_VERDICT_REJECT_CLASS_A;
        res.reason  = "G2_PARITY_MISMATCH";
        res.effect_label = "n/a";
        return res;
    }

    /* Ultra-short <100 ns auto-batching if iters_per_sample == 0 */
    size_t iters = cfg->iters_per_sample;
    if (iters == 0) {
        size_t b1 = mb_calibrate_batch(base_fn, ctx, virgin_seed, 150000.0);
        size_t b2 = mb_calibrate_batch(cand_fn, ctx, virgin_seed, 150000.0);
        iters = (b1 > b2) ? b1 : b2;
    }
    res.batch_iters = iters;

    /* Warmup */
    uint64_t acc = 0;
    for (size_t w = 0; w < warm; ++w) {
        for (size_t k = 0; k < (iters > 64u ? 64u : iters); ++k) {
            acc ^= base_fn(ctx, virgin_seed + w + k);
            acc ^= cand_fn(ctx, virgin_seed + w + k);
        }
    }

    double base_arr[MB_MAX_ROUNDS];
    double cand_arr[MB_MAX_ROUNDS];
    double ratio_arr[MB_MAX_ROUNDS];
    size_t faster = 0;

    for (size_t r = 0; r < rounds; ++r) {
        uint64_t rs = virgin_seed + (uint64_t)r * 1315423911ULL;
        double t0, ta1, tb1, tb2, ta2;

        t0 = mb_timer_now_ns();
        for (size_t k = 0; k < iters; ++k) acc ^= base_fn(ctx, rs + k);
        ta1 = (mb_timer_now_ns() - t0) / (double)iters;

        t0 = mb_timer_now_ns();
        for (size_t k = 0; k < iters; ++k) acc ^= cand_fn(ctx, rs + k);
        tb1 = (mb_timer_now_ns() - t0) / (double)iters;

        t0 = mb_timer_now_ns();
        for (size_t k = 0; k < iters; ++k) acc ^= cand_fn(ctx, rs + k);
        tb2 = (mb_timer_now_ns() - t0) / (double)iters;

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
    for (size_t r = 0; r < rounds; ++r) res.paired_ratios[r] = ratio_arr[r];
    res.base_ns = mb_compute_stats(base_arr, rounds, virgin_seed ^ 0x1111ULL);
    res.cand_ns = mb_compute_stats(cand_arr, rounds, virgin_seed ^ 0x2222ULL);
    res.speedup_paired = mb_compute_stats(ratio_arr, rounds, virgin_seed ^ 0x3333ULL);
    res.cand_faster_cnt = faster;
    res.sign_test_p = mb_sign_test_p(faster, rounds);
    res.wilcoxon_p = mb_wilcoxon_signed_rank_p(base_arr, cand_arr, rounds);
    res.cliffs_delta = mb_cliffs_delta(base_arr, cand_arr, rounds);
    res.effect_label = mb_cliffs_label(res.cliffs_delta);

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
    printf("| Benchmark | B | Base p50/p95/p99 (ns) | Cand p50/p95/p99 (ns) | Speedup [95%% Boot CI] | rIQR | Wilcoxon p | Cliff d | Verdict |\n");
    printf("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |\n");
}

static inline void mb_print_markdown_row(const mb_result_t *r) {
    printf("| `%s` | %u | %.2f / %.2f / %.2f | %.2f / %.2f / %.2f | **%.3fx** [%.3f, %.3f] | %.2f%% | %.2e | %+.2f (%s) | `%s` |\n",
           r->name,
           (unsigned)r->batch_iters,
           r->base_ns.median, r->base_ns.p95, r->base_ns.p99,
           r->cand_ns.median, r->cand_ns.p95, r->cand_ns.p99,
           r->speedup_paired.median,
           r->speedup_paired.ci95_lo,
           r->speedup_paired.ci95_hi,
           r->speedup_paired.riqr_pct,
           r->wilcoxon_p,
           r->cliffs_delta,
           r->effect_label,
           mb_verdict_str(r->verdict));
}

static inline int mb_write_json_bundle_ex(const char *path,
                                          const char *commit_hex,
                                          uint64_t virgin_seed,
                                          int pinned_core,
                                          const mb_result_t *results,
                                          size_t count) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return 0;
    fprintf(fp, "{\n");
    fprintf(fp, "  \"merun_bench_version\": \"%s\",\n", MB_VERSION_STR);
    fprintf(fp, "  \"pinned_core\": %d,\n", pinned_core);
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
        fprintf(fp, "      \"batch_iters\": %u,\n", (unsigned)r->batch_iters);
        fprintf(fp, "      \"base_p50_ns\": %.4f,\n", r->base_ns.median);
        fprintf(fp, "      \"base_p95_ns\": %.4f,\n", r->base_ns.p95);
        fprintf(fp, "      \"base_p99_ns\": %.4f,\n", r->base_ns.p99);
        fprintf(fp, "      \"base_max_ns\": %.4f,\n", r->base_ns.vmax);
        fprintf(fp, "      \"base_ci95_lo_ns\": %.4f,\n", r->base_ns.ci95_lo);
        fprintf(fp, "      \"base_ci95_hi_ns\": %.4f,\n", r->base_ns.ci95_hi);
        fprintf(fp, "      \"base_cv_pct\": %.4f,\n", r->base_ns.cv_pct);
        fprintf(fp, "      \"base_riqr_pct\": %.4f,\n", r->base_ns.riqr_pct);
        fprintf(fp, "      \"cand_p50_ns\": %.4f,\n", r->cand_ns.median);
        fprintf(fp, "      \"cand_p95_ns\": %.4f,\n", r->cand_ns.p95);
        fprintf(fp, "      \"cand_p99_ns\": %.4f,\n", r->cand_ns.p99);
        fprintf(fp, "      \"cand_max_ns\": %.4f,\n", r->cand_ns.vmax);
        fprintf(fp, "      \"cand_ci95_lo_ns\": %.4f,\n", r->cand_ns.ci95_lo);
        fprintf(fp, "      \"cand_ci95_hi_ns\": %.4f,\n", r->cand_ns.ci95_hi);
        fprintf(fp, "      \"cand_cv_pct\": %.4f,\n", r->cand_ns.cv_pct);
        fprintf(fp, "      \"cand_riqr_pct\": %.4f,\n", r->cand_ns.riqr_pct);
        fprintf(fp, "      \"paired_speedup\": %.6f,\n", r->speedup_paired.median);
        fprintf(fp, "      \"paired_p95\": %.6f,\n", r->speedup_paired.p95);
        fprintf(fp, "      \"paired_p99\": %.6f,\n", r->speedup_paired.p99);
        fprintf(fp, "      \"paired_ci95_lo\": %.6f,\n", r->speedup_paired.ci95_lo);
        fprintf(fp, "      \"paired_ci95_hi\": %.6f,\n", r->speedup_paired.ci95_hi);
        fprintf(fp, "      \"paired_riqr_pct\": %.4f,\n", r->speedup_paired.riqr_pct);
        fprintf(fp, "      \"paired_ratios\": [");
        for (size_t k = 0; k < r->rounds; ++k) {
            fprintf(fp, "%.6f%s", r->paired_ratios[k], (k + 1u < r->rounds) ? ", " : "");
        }
        fprintf(fp, "],\n");
        fprintf(fp, "      \"cand_faster_rounds\": %u,\n", (unsigned)r->cand_faster_cnt);
        fprintf(fp, "      \"sign_test_p\": %.8e,\n", r->sign_test_p);
        fprintf(fp, "      \"wilcoxon_p\": %.8e,\n", r->wilcoxon_p);
        fprintf(fp, "      \"cliffs_delta\": %.6f,\n", r->cliffs_delta);
        fprintf(fp, "      \"effect_label\": \"%s\",\n", r->effect_label);
        fprintf(fp, "      \"verdict\": \"%s\",\n", mb_verdict_str(r->verdict));
        fprintf(fp, "      \"reason\": \"%s\",\n", r->reason);
        fprintf(fp, "      \"regime_note\": \"%s\"\n", r->regime_note);
        fprintf(fp, "    }%s\n", (i + 1u < count) ? "," : "");
    }
    fprintf(fp, "  ]\n}\n");
    fclose(fp);
    return 1;
}

static inline int mb_write_json_bundle(const char *path,
                                       const char *commit_hex,
                                       uint64_t virgin_seed,
                                       const mb_result_t *results,
                                       size_t count) {
    return mb_write_json_bundle_ex(path, commit_hex, virgin_seed, -1, results, count);
}

#endif /* MERUN_BENCH_H */
