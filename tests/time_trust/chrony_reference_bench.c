/*
 * Compare TT_Evaluate() against Chrony's existing source-selection path
 * (SRC_SelectSource()) on a 64-source workload.
 *
 * This tool is not part of the default standalone `make` target.  Build it
 * after configuring and building Chrony, for example with:
 *
 *   cc -O2 -g -Wall -pthread -I. -Itest/unit \
 *     tests/time_trust/chrony_reference_bench.c time_trust.o \
 *     $(ls *.o | grep -v '^main.o$') -lm -lnettle -o /tmp/chrony_trust_bench
 */

#include "config.h"
#include "sysincl.h"

#include "conf.h"
#include "localp.h"
#include "local.h"
#include "logging.h"
#include "reference.h"
#include "sched.h"
#include "sources.h"
#include "srcparams.h"
#include "util.h"
#include "ntp_sources.h"

#include "../../time_trust.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BENCH_SOURCE_COUNT 64u
#define BENCH_SAMPLES_PER_SOURCE 8
#define BENCH_ITERATIONS 5000
#define BENCH_ROUNDS 5

static uint64_t
bench_now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) +
           (uint64_t)ts.tv_nsec;
}

static double
elapsed_ns(uint64_t start, uint64_t end)
{
    return (double)(end - start);
}

static double
dummy_read_frequency(void)
{
    return 0.0;
}

static double
dummy_set_frequency(double frequency_ppm)
{
    (void)frequency_ppm;
    return 0.0;
}

static void
dummy_accrue_offset(double offset, double correction_rate)
{
    (void)offset;
    (void)correction_rate;
}

static int
dummy_apply_step_offset(double offset)
{
    (void)offset;
    return 0;
}

static void
dummy_offset_convert(struct timespec *raw, double *corrected, double *error)
{
    (void)raw;
    if (corrected)
        *corrected = 0.0;
    if (error)
        *error = 0.0;
}

static int
compare_u64(const void *left, const void *right)
{
    uint64_t a = *(const uint64_t *)left;
    uint64_t b = *(const uint64_t *)right;

    return (a > b) - (a < b);
}

static uint64_t
median_u64(uint64_t *values, uint32_t count)
{
    qsort(values, count, sizeof(values[0]), compare_u64);
    return values[count / 2];
}

static void
setup_chrony_sources(SRC_Instance *instances)
{
    uint32_t source_index;
    uint32_t sample_index;

    LOG_Initialise();
    LOG_SetMinSeverity(LOGS_FATAL);
    CNF_Initialise(0, 0);
    LCL_Initialise();
    lcl_RegisterSystemDrivers(dummy_read_frequency, dummy_set_frequency,
                              dummy_accrue_offset, dummy_apply_step_offset,
                              dummy_offset_convert, NULL);
    SCH_Initialise();
    SRC_Initialise();
    REF_Initialise();
    NSR_Initialise();
    REF_SetMode(REF_ModeIgnore);

    for (source_index = 0; source_index < BENCH_SOURCE_COUNT;
         source_index++) {
        IPAddr address;

        memset(&address, 0, sizeof(address));
        address.family = IPADDR_INET4;
        address.addr.in4 = (10u << 24) | (source_index & 0xffu);

        instances[source_index] = SRC_CreateNewInstance(
            UTI_IPToRefid(&address), SRC_NTP, 0, 0, &address,
            SRC_DEFAULT_MINSAMPLES, SRC_DEFAULT_MAXSAMPLES, 0.0, 1.0,
            SRC_DEFAULT_MAXUNREACH);
        SRC_UpdateReachability(instances[source_index], 1);

        for (sample_index = 0; sample_index < BENCH_SAMPLES_PER_SOURCE;
             sample_index++) {
            NTP_Sample sample;
            double age_seconds =
                (double)(BENCH_SAMPLES_PER_SOURCE - sample_index) * 0.5;

            memset(&sample, 0, sizeof(sample));
            SCH_GetLastEventTime(&sample.time, NULL, NULL);
            UTI_AddDoubleToTimespec(&sample.time, -age_seconds,
                                    &sample.time);
            sample.offset =
                ((double)source_index - (double)(BENCH_SOURCE_COUNT / 2)) *
                1.0e-6 + (double)sample_index * 1.0e-9;
            sample.peer_delay = 0.002 * (double)(source_index + 1);
            sample.peer_dispersion = 0.004;
            sample.root_delay = sample.peer_delay;
            sample.root_dispersion = sample.peer_dispersion;

            SRC_AccumulateSample(instances[source_index], &sample);
        }
        SRC_UpdateStatus(instances[source_index], 1, 1);
    }
}

static TT_Context *
setup_trust_context(void)
{
    TT_Config config;
    TT_Context *context = NULL;
    uint32_t source_index;

    TT_ConfigInit(&config);
    config.max_sources = BENCH_SOURCE_COUNT;
    config.single_source_policy = TT_SINGLE_POLICY_ANY_FRESH;
    config.sample_max_age_ns = UINT64_C(1800) * TT_NSEC_PER_SEC;
    config.agreement_span_ns = UINT64_C(2) * TT_NSEC_PER_SEC;

    if (TT_Create(&config, &context) != TT_OK)
        return NULL;

    for (source_index = 0; source_index < BENCH_SOURCE_COUNT;
         source_index++) {
        TT_Sample sample;
        int64_t offset_ns =
            ((int64_t)source_index - (int64_t)(BENCH_SOURCE_COUNT / 2)) *
            1000;

        if (TT_AddSource(context, source_index + 1, NULL) != TT_OK)
            return NULL;
        TT_SampleInit(&sample, source_index + 1,
                      INT64_C(1780000000) * TT_NSEC_PER_SEC + offset_ns,
                      UINT64_C(1000000000000));
        sample.uncertainty_ns = TT_NSEC_PER_MSEC;
        if (TT_SubmitSample(context, &sample) != TT_OK)
            return NULL;
    }

    return context;
}

static uint64_t
run_chrony_round(SRC_Instance *instances, uint64_t iterations,
                 uint64_t *checksum)
{
    uint64_t start;
    uint64_t end;
    uint64_t i;
    uint64_t accumulator = 0;

    for (i = 0; i < 100; i++)
        SRC_SelectSource(instances[0]);

    start = bench_now_ns();
    for (i = 0; i < iterations; i++) {
        SRC_SelectSource(instances[0]);
        accumulator += (uint64_t)SRC_ReadNumberOfSources();
    }
    end = bench_now_ns();
    *checksum ^= accumulator;
    return end - start;
}

static uint64_t
run_trust_round(TT_Context *context, uint64_t iterations,
                uint64_t *checksum)
{
    uint64_t start;
    uint64_t end;
    uint64_t i;
    uint64_t accumulator = 0;

    for (i = 0; i < 100; i++) {
        TT_Result result;
        if (TT_Evaluate(context, UINT64_C(1000000000000), &result) != TT_OK)
            abort();
    }

    start = bench_now_ns();
    for (i = 0; i < iterations; i++) {
        TT_Result result;
        if (TT_Evaluate(context, UINT64_C(1000000000000), &result) != TT_OK)
            abort();
        accumulator ^= (uint64_t)result.time_ns;
    }
    end = bench_now_ns();
    *checksum ^= accumulator;
    return end - start;
}

int
main(void)
{
    SRC_Instance instances[BENCH_SOURCE_COUNT];
    TT_Context *trust_context;
    uint64_t chrony_times[BENCH_ROUNDS];
    uint64_t trust_times[BENCH_ROUNDS];
    uint64_t chrony_checksum = 0;
    uint64_t trust_checksum = 0;
    uint64_t chrony_median;
    uint64_t trust_median;
    double chrony_per_op;
    double trust_per_op;
    double ratio;
    uint32_t round;

    setup_chrony_sources(instances);
    trust_context = setup_trust_context();
    if (!trust_context) {
        fprintf(stderr, "failed to set up trust context\n");
        return 1;
    }

    for (round = 0; round < BENCH_ROUNDS; round++) {
        chrony_times[round] = run_chrony_round(
            instances, BENCH_ITERATIONS, &chrony_checksum);
        trust_times[round] = run_trust_round(
            trust_context, BENCH_ITERATIONS, &trust_checksum);
    }

    chrony_median = median_u64(chrony_times, BENCH_ROUNDS);
    trust_median = median_u64(trust_times, BENCH_ROUNDS);
    chrony_per_op = elapsed_ns(0, chrony_median) / (double)BENCH_ITERATIONS;
    trust_per_op = elapsed_ns(0, trust_median) / (double)BENCH_ITERATIONS;
    ratio = trust_per_op / chrony_per_op;

    printf("Chrony SRC_SelectSource: %9.2f ns/op\n", chrony_per_op);
    printf("TT_Evaluate           : %9.2f ns/op\n", trust_per_op);
    printf("TT/Chrony ratio       : %.4fx (requirement <= 1.0500x)\n", ratio);
    printf("checksums             : chrony=%" PRIx64 " trust=%" PRIx64 "\n",
           chrony_checksum, trust_checksum);

    TT_Destroy(trust_context);
    return ratio <= 1.05 ? 0 : 2;
}
