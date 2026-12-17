/*
 * example_suite.c — MerunBench v1.1 End-to-End Reference Suite (ZND-33)
 * Demonstrates all 4 taxonomy verdicts + auto-batching (<100 ns) on real
 * silicon via single-header `merun_bench.h`, emits `merun_bench_report.json`
 * for `merun_audit.py`, and measures harness + SHA-256 pre-reg overhead.
 *
 * Author:  R. Morbeck (Merun Labs, Brasilia, DF, Brazil)
 * ORCID:   0009-0009-8291-4263
 * License: MIT
 */

#include "merun_bench.h"

#define POP_N 65536u
#define FIR_N 32768u
#define SCRUB_LARGE 16384u

typedef struct {
    uint32_t pop_data[POP_N];
    int32_t  fir_q16_in[FIR_N];
    double   fir_fp64_in[FIR_N];
    uint64_t scrub_buf[SCRUB_LARGE / 8u]; /* 8-byte aligned; strict-aliasing safe */
} suite_ctx_t;

static suite_ctx_t g_ctx;

/* --- Case 1 (APPROVE): Kernighan vs. Branchless SWAR Popcount --- */
MB_NOINLINE static uint64_t popcount_kernighan(void *vctx, uint64_t seed) {
    const suite_ctx_t *c = (const suite_ctx_t *)vctx;
    uint32_t mask = (uint32_t)seed;
    uint64_t total = 0;
    for (size_t i = 0; i < POP_N; ++i) {
        uint32_t x = c->pop_data[i] ^ mask;
        while (x) { x &= (x - 1u); total++; }
    }
    return total;
}

MB_NOINLINE static uint64_t popcount_swar(void *vctx, uint64_t seed) {
    const suite_ctx_t *c = (const suite_ctx_t *)vctx;
    uint32_t mask = (uint32_t)seed;
    uint64_t total = 0;
    for (size_t i = 0; i < POP_N; ++i) {
        uint32_t x = c->pop_data[i] ^ mask;
        x = x - ((x >> 1) & 0x55555555u);
        x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
        x = (x + (x >> 4)) & 0x0F0F0F0Fu;
        total += (uint64_t)((x * 0x01010101u) >> 24);
    }
    return total;
}

/* --- Case 2 (REJECT_CLASS_A): Deliberate Bit-by-Bit Regression vs. SWAR --- */
MB_NOINLINE static uint64_t popcount_bitloop_regressive(void *vctx, uint64_t seed) {
    const suite_ctx_t *c = (const suite_ctx_t *)vctx;
    uint32_t mask = (uint32_t)seed;
    uint64_t total = 0;
    for (size_t i = 0; i < POP_N; ++i) {
        uint32_t x = c->pop_data[i] ^ mask;
        for (int b = 0; b < 32; ++b) total += (x >> b) & 1u;
    }
    return total;
}

/* --- Case 3 (BOUND_CLASS_B): Hardware FP64 vs. Zero-FP Saturating Q16.16 FIR ---
 * Both kernels evaluate the exact same 3-tap FIR with identical Q16-representable
 * bias (seed & 15) / 65536.0 on 24-bit inputs (integer multiples of 2^-8), so every
 * intermediate sum is exact in binary64 (< 2^38 < 2^53) and matches Q16.16 bit-for-bit.
 * The returned checksum is the true 64-bit fixed-point accumulator (non-trivial parity).
 */
MB_NOINLINE static uint64_t fir3_fp64_base(void *vctx, uint64_t seed) {
    const suite_ctx_t *c = (const suite_ctx_t *)vctx;
    double acc = 0.0;
    double bias = (double)(seed & 15u) / 65536.0;
    for (size_t i = 1; i + 1 < FIR_N; ++i) {
        acc += 0.25 * c->fir_fp64_in[i - 1] + 0.50 * c->fir_fp64_in[i] + 0.25 * c->fir_fp64_in[i + 1] + bias;
    }
    int64_t acc_q16 = (int64_t)llround(acc * 65536.0);
    mb_global_sink ^= (uint64_t)acc_q16;
    return (uint64_t)acc_q16;
}

MB_NOINLINE static uint64_t fir3_q16_sat_cand(void *vctx, uint64_t seed) {
    const suite_ctx_t *c = (const suite_ctx_t *)vctx;
    int64_t acc = 0;
    int32_t bias = (int32_t)(seed & 15u);
    for (size_t i = 1; i + 1 < FIR_N; ++i) {
        int64_t s = ((int64_t)c->fir_q16_in[i - 1] + 2 * (int64_t)c->fir_q16_in[i] + (int64_t)c->fir_q16_in[i + 1]) >> 2;
        if (s > INT32_MAX) s = INT32_MAX;
        if (s < INT32_MIN) s = INT32_MIN;
        acc += s + bias;
    }
    mb_global_sink ^= (uint64_t)acc;
    return (uint64_t)acc;
}

/* --- Case 4 (CONDITIONAL_C): Memory Scrubbing Crossover (64 B vs. 16 KiB) --- */
static inline void scrub_vol_u64(uint64_t *ptr, size_t n_bytes) {
    volatile uint64_t *p = (volatile uint64_t *)ptr;
    for (size_t i = 0; i < n_bytes / 8u; ++i) p[i] = 0;
}
static inline void scrub_os(void *ptr, size_t n_bytes) {
#ifdef _WIN32
    SecureZeroMemory(ptr, n_bytes);
#elif defined(__GLIBC__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    explicit_bzero(ptr, n_bytes);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < n_bytes; ++i) p[i] = 0;
#endif
}

MB_NOINLINE static uint64_t scrub_64_os(void *vctx, uint64_t seed) {
    suite_ctx_t *c = (suite_ctx_t *)vctx;
    volatile uint8_t *v = (volatile uint8_t *)c->scrub_buf;
    v[0] = (uint8_t)seed;
    v[63] = (uint8_t)(seed >> 8);
    scrub_os(c->scrub_buf, 64u);
    return (uint64_t)v[0] + (uint64_t)v[63];
}
MB_NOINLINE static uint64_t scrub_64_u64(void *vctx, uint64_t seed) {
    suite_ctx_t *c = (suite_ctx_t *)vctx;
    volatile uint8_t *v = (volatile uint8_t *)c->scrub_buf;
    v[0] = (uint8_t)seed;
    v[63] = (uint8_t)(seed >> 8);
    scrub_vol_u64(c->scrub_buf, 64u);
    return (uint64_t)v[0] + (uint64_t)v[63];
}
MB_NOINLINE static uint64_t scrub_16k_os(void *vctx, uint64_t seed) {
    suite_ctx_t *c = (suite_ctx_t *)vctx;
    volatile uint8_t *v = (volatile uint8_t *)c->scrub_buf;
    v[0] = (uint8_t)seed;
    v[SCRUB_LARGE - 1u] = (uint8_t)(seed >> 8);
    scrub_os(c->scrub_buf, SCRUB_LARGE);
    return (uint64_t)v[0] + (uint64_t)v[SCRUB_LARGE - 1u];
}
MB_NOINLINE static uint64_t scrub_16k_u64(void *vctx, uint64_t seed) {
    suite_ctx_t *c = (suite_ctx_t *)vctx;
    volatile uint8_t *v = (volatile uint8_t *)c->scrub_buf;
    v[0] = (uint8_t)seed;
    v[SCRUB_LARGE - 1u] = (uint8_t)(seed >> 8);
    scrub_vol_u64(c->scrub_buf, SCRUB_LARGE);
    return (uint64_t)v[0] + (uint64_t)v[SCRUB_LARGE - 1u];
}

/* --- Case 5 (AUTO-BATCHED <100 ns): Single-word popcount auto-calibrated --- */
MB_NOINLINE static uint64_t popcnt32_kern_1w(void *vctx, uint64_t seed) {
    (void)vctx;
    uint32_t x = (uint32_t)(seed * 2654435761u), c = 0;
    while (x) { x &= (x - 1u); ++c; }
    return (uint64_t)c;
}
MB_NOINLINE static uint64_t popcnt32_swar_1w(void *vctx, uint64_t seed) {
    (void)vctx;
    uint32_t x = (uint32_t)(seed * 2654435761u);
    x = x - ((x >> 1) & 0x55555555u);
    x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
    return (uint64_t)((((x + (x >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24);
}

/* --- Harness self-overhead micro-probe --- */
MB_NOINLINE static uint64_t noop_kernel(void *vctx, uint64_t seed) {
    (void)vctx;
    return seed ^ 0x55AA55AAULL;
}

static void init_ctx(uint64_t seed) {
    uint64_t s = seed;
    for (size_t i = 0; i < POP_N; ++i) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        g_ctx.pop_data[i] = (uint32_t)(s >> 32);
    }
    for (size_t i = 0; i < FIR_N; ++i) {
        s = s * 6364136223846793005ULL + 1442695040888963407ULL;
        int32_t v = (int32_t)((int16_t)(s >> 48)) * 256;
        g_ctx.fir_q16_in[i] = v;
        g_ctx.fir_fp64_in[i] = (double)v / 65536.0;
    }
    memset(g_ctx.scrub_buf, 0xA5, sizeof(g_ctx.scrub_buf));
}

int main(void) {
    /* Safe core affinity: prefer Core 2 to avoid Windows Core-0 DPC interrupts (ZND-03) */
    int pinned_core = mb_pin_core(2) ? 2 : (mb_pin_core(0) ? 0 : -1);

    /* Step 1: Cryptographic Pre-Registration & Virgin Seed Derivation (ZND-32) */
    const char *manifest = "{\"suite\":\"merun-bench-c17\",\"version\":\"1.2.0\",\"rounds\":15,\"max_riqr_pct\":5.0,\"declared_classes\":{\"fir3_q16sat_vs_fp64\":\"BOUND_CLASS_B\",\"scrub_64B_vol64_vs_os\":\"CONDITIONAL_C\",\"scrub_16KiB_vol64_vs_os\":\"CONDITIONAL_C\"}}";
    const char *beacon   = "merun-public-beacon-2026-12-17";
    char commit_hex[65];

    double t_sha0 = mb_timer_now_ns();
    uint64_t virgin_seed = mb_derive_virgin_seed(manifest, beacon, commit_hex);
    double sha_us = (mb_timer_now_ns() - t_sha0) / 1000.0;

    printf("MERUN_BENCH v%s | pinned_core=%d | COMMIT=%s | VIRGIN_SEED=%llu | prereg_time=%.2f us\n\n",
           MB_VERSION_STR, pinned_core, commit_hex, (unsigned long long)virgin_seed, sha_us);

    init_ctx(virgin_seed);

    /* Step 2: Execute 6 grounded benchmark cases (including auto-batched <100 ns kernel) */
    mb_result_t results[6];

    mb_config_t c1 = { "popcount_swar_vs_kernighan", 15, 8, 2, 5.0, 0, 0, "" };
    results[0] = mb_run_abba(&c1, popcount_kernighan, popcount_swar, &g_ctx, virgin_seed);

    mb_config_t c2 = { "popcount_bitloop_vs_swar",   15, 3, 2, 5.0, 0, 0, "" };
    results[1] = mb_run_abba(&c2, popcount_swar, popcount_bitloop_regressive, &g_ctx, virgin_seed);

    mb_config_t c3 = { "fir3_q16sat_vs_fp64",        15, 3, 24, 5.0, 1, 0, "Class B: 0-FP integer vs pipelined FP64 FPU" };
    results[2] = mb_run_abba(&c3, fir3_fp64_base, fir3_q16_sat_cand, &g_ctx, virgin_seed);

    mb_config_t c4 = { "scrub_64B_vol64_vs_os",      15, 3, 0,    5.0, 0, 1, "Class C crossover ~512B: vol64 wins <=256B" };
    results[3] = mb_run_abba(&c4, scrub_64_os, scrub_64_u64, &g_ctx, virgin_seed);

    mb_config_t c5 = { "scrub_16KiB_vol64_vs_os",    15, 3, 0,    5.0, 0, 1, "Class C crossover ~512B: OS rep stosb wins >=1KiB" };
    results[4] = mb_run_abba(&c5, scrub_16k_os, scrub_16k_u64, &g_ctx, virgin_seed);

    mb_config_t c6 = { "popcnt32_1w_autobatch",      15, 3, 0,    5.0, 0, 0, "" };
    results[5] = mb_run_abba(&c6, popcnt32_kern_1w, popcnt32_swar_1w, &g_ctx, virgin_seed);

    /* Harness overhead measurement */
    double t_oh0 = mb_timer_now_ns();
    mb_config_t c_noop = { "harness_noop_overhead", 15, 3, 1000, 100.0, 0, 0, "" };
    mb_result_t r_noop = mb_run_abba(&c_noop, noop_kernel, noop_kernel, &g_ctx, virgin_seed);
    double harness_us = (mb_timer_now_ns() - t_oh0) / 1000.0;

    mb_print_markdown_header();
    for (int i = 0; i < 6; ++i) mb_print_markdown_row(&results[i]);

    printf("\nHARNESS_OVERHEAD total_15_ABBA_rounds=%.2f us | noop_per_iter=%.2f ns\n",
           harness_us, r_noop.base_ns.median);

    if (!mb_write_json_bundle_ex("merun_bench_report.json", commit_hex, virgin_seed, pinned_core, results, 6)) {
        fprintf(stderr, "ERROR writing merun_bench_report.json\n");
        return 1;
    }
    {
        FILE *mf = fopen("merun_bench_manifest.json", "wb");
        if (!mf) return 1;
        fwrite(manifest, 1, strlen(manifest), mf);
        fclose(mf);
    }
    printf("JSON_WRITTEN merun_bench_report.json merun_bench_manifest.json\n");
    return 0;
}
