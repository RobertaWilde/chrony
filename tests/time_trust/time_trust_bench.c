/*
 * Overhead benchmark for time_trust.
 *
 * The legacy path is a compact, direct implementation of the common existing
 * time-source evaluation shape: age filtering, timestamp propagation, qsort
 * and median selection.  The new path calls the production TT_Evaluate() API,
 * including validation, fixed state, consensus clustering, anchor handling
 * and mutex synchronization.
 */

#define _POSIX_C_SOURCE 200809L

#include "../../time_trust.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BENCH_SEC_NS UINT64_C(1000000000)
#define BENCH_BASE_WALL INT64_C(1780000000) * BENCH_SEC_NS
#define BENCH_BASE_MONO UINT64_C(1000000000000)
#define BENCH_MAX_SOURCES TT_HARD_MAX_SOURCES

typedef struct {
    int64_t wall_ns;
    uint64_t monotonic_ns;
    uint64_t uncertainty_ns;
} BenchSource;

static uint64_t
monotonic_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * BENCH_SEC_NS + (uint64_t)ts.tv_nsec;
}

static int
compare_int64(const void *left, const void *right)
{
    int64_t a = *(const int64_t *)left;
    int64_t b = *(const int64_t *)right;

    if (a < b)
        return -1;
    if (a > b)
        return 1;
    return 0;
}

static int64_t
legacy_median_evaluate(const BenchSource *sources, uint32_t count,
                       uint64_t now)
{
    int64_t times[BENCH_MAX_SOURCES];
    uint32_t available = 0;
    uint32_t i;

    for (i = 0; i < count; i++) {
        uint64_t age;

        if (sources[i].monotonic_ns > now)
            continue;
        age = now - sources[i].monotonic_ns;
        if (age > UINT64_C(1800) * BENCH_SEC_NS)
            continue;

        times[available++] = sources[i].wall_ns + (int64_t)age;
    }

    if (available == 0)
        return 0;

    qsort(times, available, sizeof(times[0]), compare_int64);
    return times[available / 2];
}

static double
elapsed_ns(const struct timespec *start, const struct timespec *end)
{
    return (double)(end->tv_sec - start->tv_sec) * 1.0e9 +
           (double)(end->tv_nsec - start->tv_nsec);
}

static uint64_t
run_legacy_round(const BenchSource *sources, uint32_t count, uint64_t now,
                 uint64_t iterations, uint64_t *checksum)
{
    struct timespec start;
    struct timespec end;
    uint64_t i;
    uint64_t accumulator = 0;
    uint64_t before = monotonic_ns();

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (i = 0; i < iterations; i++)
        accumulator ^= (uint64_t)legacy_median_evaluate(sources, count, now);
    clock_gettime(CLOCK_MONOTONIC, &end);

    *checksum ^= accumulator ^ before;
    return (uint64_t)elapsed_ns(&start, &end);
}

static uint64_t
run_trust_round(TT_Context *context, uint64_t now, uint64_t iterations,
                uint64_t *checksum)
{
    struct timespec start;
    struct timespec end;
    uint64_t i;
    uint64_t accumulator = 0;
    uint64_t before = monotonic_ns();

    clock_gettime(CLOCK_MONOTONIC, &start);
    for (i = 0; i < iterations; i++) {
        TT_Result result;
        TT_Status status = TT_Evaluate(context, now, &result);

        if (status != TT_OK)
            abort();
        accumulator ^= (uint64_t)result.time_ns ^
                        (uint64_t)result.verdict;
    }
    clock_gettime(CLOCK_MONOTONIC, &end);

    *checksum ^= accumulator ^ before;
    return (uint64_t)elapsed_ns(&start, &end);
}

static int
compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;

    if (a < b)
        return -1;
    if (a > b)
        return 1;
    return 0;
}

static uint64_t
median_u64(uint64_t *values, uint32_t count)
{
    qsort(values, count, sizeof(values[0]), compare_u64);
    return values[count / 2];
}

static int
bench_size(uint32_t source_count, uint64_t iterations, uint32_t rounds)
{
    BenchSource sources[BENCH_MAX_SOURCES];
    uint64_t legacy_times[16];
    uint64_t trust_times[16];
    uint64_t legacy_checksum = 0;
    uint64_t trust_checksum = 0;
    uint64_t legacy_median_ns;
    uint64_t trust_median_ns;
    double legacy_per_op;
    double trust_per_op;
    double ratio;
    TT_Config config;
    TT_Context *context = NULL;
    uint32_t round;
    uint32_t i;

    if (rounds > 16)
        rounds = 16;

    TT_ConfigInit(&config);
    config.max_sources = source_count;
    config.single_source_policy = TT_SINGLE_POLICY_ANY_FRESH;
    config.sample_max_age_ns = UINT64_C(1800) * BENCH_SEC_NS;
    config.agreement_span_ns = UINT64_C(2) * BENCH_SEC_NS;

    if (TT_Create(&config, &context) != TT_OK) {
        fprintf(stderr, "TT_Create failed\n");
        return 1;
    }

    for (i = 0; i < source_count; i++) {
        int64_t offset_ns = ((int64_t)i - (int64_t)(source_count / 2)) *
                            1000;

        sources[i].wall_ns = BENCH_BASE_WALL + offset_ns;
        sources[i].monotonic_ns = BENCH_BASE_MONO;
        sources[i].uncertainty_ns = TT_NSEC_PER_MSEC;

        if (TT_AddSource(context, i + 1, NULL) != TT_OK ||
            TT_SubmitSample(context, &(TT_Sample){
                .size = (uint32_t)sizeof(TT_Sample),
                .source_id = i + 1,
                .wall_ns = sources[i].wall_ns,
                .monotonic_ns = sources[i].monotonic_ns,
                .uncertainty_ns = sources[i].uncertainty_ns,
                .quality_permille = 1000
            }) != TT_OK) {
            fprintf(stderr, "setup failed at source %" PRIu32 "\n", i);
            TT_Destroy(context);
            return 1;
        }
    }

    for (round = 0; round < rounds + 2; round++) {
        run_legacy_round(sources, source_count, BENCH_BASE_MONO,
                         iterations / 4, &legacy_checksum);
        run_trust_round(context, BENCH_BASE_MONO, iterations / 4,
                        &trust_checksum);
    }

    for (round = 0; round < rounds; round++) {
        legacy_times[round] = run_legacy_round(
            sources, source_count, BENCH_BASE_MONO, iterations,
            &legacy_checksum);
        trust_times[round] = run_trust_round(
            context, BENCH_BASE_MONO, iterations, &trust_checksum);
    }

    legacy_median_ns = median_u64(legacy_times, rounds);
    trust_median_ns = median_u64(trust_times, rounds);
    legacy_per_op = (double)legacy_median_ns / (double)iterations;
    trust_per_op = (double)trust_median_ns / (double)iterations;
    ratio = trust_per_op / legacy_per_op;

    printf("sources=%3" PRIu32 " iterations=%" PRIu64 " rounds=%" PRIu32
           "\n", source_count, iterations, rounds);
    printf("  legacy median : %8.2f ns/op (median round %" PRIu64 " ns)\n",
           legacy_per_op, legacy_median_ns);
    printf("  TT_Evaluate  : %8.2f ns/op (median round %" PRIu64 " ns)\n",
           trust_per_op, trust_median_ns);
    printf("  micro ratio vs minimal median: %.4fx "
           "(profiling only; the 1.05x gate uses "
           "run_chrony_bench.sh)\n", ratio);
    printf("  checksums     : legacy=%" PRIx64 " trust=%" PRIx64 "\n",
           legacy_checksum, trust_checksum);

    TT_Destroy(context);

    return 0;
}

int
main(int argc, char **argv)
{
    uint64_t iterations = 200000;
    uint32_t rounds = 5;
    int result;
    int i;

    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--iterations") && i + 1 < argc)
            iterations = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--rounds") && i + 1 < argc)
            rounds = (uint32_t)strtoul(argv[++i], NULL, 10);
        else {
            fprintf(stderr,
                    "usage: %s [--iterations N] [--rounds N]\n",
                    argv[0]);
            return 1;
        }
    }

    result = bench_size(8, iterations, rounds);
    if (result != 0)
        return result;
    result = bench_size(64, iterations, rounds);
    if (result != 0)
        return result;

    return 0;
}
