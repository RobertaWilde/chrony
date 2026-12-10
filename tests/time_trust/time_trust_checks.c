/*
 * Deterministic and concurrency checks for time_trust.
 *
 * This file has no main() so it can be linked by the standalone test runner
 * or included by the Chrony unit-test wrapper.
 */

#include "../../time_trust.h"

#include <stdio.h>
#include <stdlib.h>

#ifndef TT_NO_PTHREAD_CHECKS
#include <pthread.h>
#include <stdatomic.h>
#endif

int tt_run_all_checks(void);

#define TT_TEST_SEC INT64_C(1000000000)
#define TT_TEST_DAY (INT64_C(86400) * TT_TEST_SEC)
#define TT_BASE_WALL (INT64_C(1780000000) * TT_TEST_SEC)
#define TT_BASE_MONO UINT64_C(1000000000000)

static unsigned int tt_check_failures;

#define TT_CHECK(condition) do { \
    if (!(condition)) { \
        printf("TT CHECK FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        tt_check_failures++; \
    } \
} while (0)

#define TT_CHECK_STATUS(expression, expected) do { \
    TT_Status tt_status_value = (expression); \
    if (tt_status_value != (expected)) { \
        printf("TT CHECK FAIL %s:%d: %s -> %s (%d), expected %s (%d)\n", \
               __FILE__, __LINE__, #expression, \
               TT_StatusString(tt_status_value), (int)tt_status_value, \
               TT_StatusString(expected), (int)(expected)); \
        tt_check_failures++; \
    } \
} while (0)

static TT_Context *
make_test_context(TT_SinglePolicy policy, uint32_t max_sources)
{
    TT_Config config;
    TT_Context *context = NULL;

    TT_ConfigInit(&config);
    config.max_sources = max_sources;
    config.single_source_policy = policy;
    config.sample_max_age_ns = UINT64_C(300) * TT_NSEC_PER_SEC;
    config.agreement_span_ns = UINT64_C(2) * TT_NSEC_PER_SEC;
    config.jump_tolerance_ns = UINT64_C(2) * TT_NSEC_PER_SEC;
    config.anchor_max_age_ns = UINT64_C(3600) * TT_NSEC_PER_SEC;
    config.anchor_tolerance_ns = UINT64_C(10) * TT_NSEC_PER_SEC;

    TT_CHECK_STATUS(TT_Create(&config, &context), TT_OK);
    return context;
}

static void
add_test_source(TT_Context *context, uint32_t id, uint32_t flags)
{
    TT_SourceConfig config;

    TT_SourceConfigInit(&config);
    config.flags = flags;
    TT_CHECK_STATUS(TT_AddSource(context, id, &config), TT_OK);
}

static void
submit_test_sample(TT_Context *context, uint32_t id, int64_t wall_ns,
                   uint64_t monotonic_ns, uint64_t uncertainty_ns)
{
    TT_Sample sample;

    TT_SampleInit(&sample, id, wall_ns, monotonic_ns);
    sample.uncertainty_ns = uncertainty_ns;
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_OK);
}

static void
check_api_and_capacity(void)
{
    TT_Context *context = NULL;
    TT_Context *bad_context = NULL;
    TT_Config bad_config;
    TT_Result result;
    TT_Sample sample;
    TT_Stats stats;

    printf("  api and hard capacity\n");

    TT_CHECK_STATUS(TT_Create(NULL, NULL), TT_E_INVALID_ARG);
    TT_CHECK_STATUS(TT_Create(NULL, &context), TT_OK);
    TT_CHECK(context != NULL);

    TT_CHECK_STATUS(TT_Evaluate(NULL, TT_BASE_MONO, &result), TT_E_INVALID_ARG);
    TT_CHECK_STATUS(TT_Evaluate(context, TT_BASE_MONO, NULL), TT_E_INVALID_ARG);
    TT_CHECK_STATUS(TT_Evaluate(context, TT_BASE_MONO, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_FAIL_CLOSED);
    TT_CHECK((result.reason_mask & TT_REASON_NO_SOURCES) != 0);

    TT_ConfigInit(&bad_config);
    bad_config.max_sources = TT_HARD_MAX_SOURCES + 1;
    TT_CHECK_STATUS(TT_Create(&bad_config, &bad_context), TT_E_INVALID_ARG);
    TT_CHECK(bad_context == NULL);

    TT_Destroy(context);

    context = make_test_context(TT_SINGLE_POLICY_ANY_FRESH, 4);
    TT_CHECK(context != NULL);

    add_test_source(context, 1, 0);
    add_test_source(context, 2, 0);
    add_test_source(context, 3, 0);
    add_test_source(context, 4, 0);
    TT_CHECK(TT_GetSourceCount(context) == 4);
    TT_CHECK_STATUS(TT_AddSource(context, 5, NULL), TT_E_CAPACITY);
    TT_CHECK_STATUS(TT_AddSource(context, 1, NULL), TT_E_DUPLICATE_SOURCE);
    TT_CHECK_STATUS(TT_RemoveSource(context, 2), TT_OK);
    TT_CHECK(TT_GetSourceCount(context) == 3);
    TT_CHECK_STATUS(TT_AddSource(context, 5, NULL), TT_OK);
    TT_CHECK(TT_GetSourceCount(context) == 4);
    TT_CHECK_STATUS(TT_RemoveSource(context, 99), TT_E_UNKNOWN_SOURCE);

    TT_SampleInit(&sample, 99, TT_BASE_WALL, TT_BASE_MONO);
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_E_UNKNOWN_SOURCE);

    TT_SampleInit(&sample, 1, TT_BASE_WALL, TT_BASE_MONO);
    sample.wall_ns = TT_MIN_VALID_WALL_NS - 1;
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_E_RANGE);

    TT_SampleInit(&sample, 1, TT_BASE_WALL, TT_BASE_MONO);
    sample.wall_ns = TT_MAX_VALID_WALL_NS + 1;
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_E_RANGE);

    TT_SampleInit(&sample, 1, TT_BASE_WALL, TT_BASE_MONO);
    sample.quality_permille = 1001;
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_E_RANGE);

    TT_SampleInit(&sample, 1, TT_BASE_WALL, TT_BASE_MONO);
    sample.flags = 0x80000000u;
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_E_INVALID_ARG);

    TT_SampleInit(&sample, 1, TT_BASE_WALL, TT_BASE_MONO);
    sample.size = 0;
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_E_INVALID_ARG);

    TT_SampleInit(&sample, 1, TT_BASE_WALL, TT_BASE_MONO);
    sample.uncertainty_ns = UINT64_C(3601) * TT_NSEC_PER_SEC;
    TT_CHECK_STATUS(TT_SubmitSample(context, &sample), TT_E_RANGE);
    TT_CHECK_STATUS(TT_GetStats(context, &stats), TT_OK);
    TT_CHECK(stats.rejected_inputs >= 1);

    TT_Destroy(context);

    context = make_test_context(TT_SINGLE_POLICY_ANY_FRESH,
                                TT_HARD_MAX_SOURCES);
    TT_CHECK(context != NULL);
    for (uint32_t id = 1; id <= TT_HARD_MAX_SOURCES; id++)
        add_test_source(context, id, 0);
    TT_CHECK(TT_GetSourceCount(context) == TT_HARD_MAX_SOURCES);
    TT_CHECK_STATUS(TT_AddSource(context, TT_HARD_MAX_SOURCES + 1, NULL),
                    TT_E_CAPACITY);
    submit_test_sample(context, TT_HARD_MAX_SOURCES, TT_BASE_WALL,
                       TT_BASE_MONO, TT_NSEC_PER_MSEC);
    TT_CHECK_STATUS(TT_Evaluate(context, TT_BASE_MONO, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == TT_BASE_WALL);
    TT_CHECK(result.trusted_count == 1);
    TT_Destroy(context);
}

static void
check_single_source(void)
{
    TT_Context *context;
    TT_Result result;
    TT_CertWindow window;
    TT_CertDecision decision;
    const uint64_t mono = TT_BASE_MONO;
    const int64_t wall = TT_BASE_WALL;

    printf("  single source policy and certificate use\n");

    context = make_test_context(TT_SINGLE_POLICY_TRUSTED_ONLY, 1);
    TT_CHECK(context != NULL);
    add_test_source(context, 7, TT_SOURCE_TRUSTED);
    submit_test_sample(context, 7, wall, mono, 10 * TT_NSEC_PER_MSEC);

    TT_CHECK_STATUS(TT_Evaluate(context, mono + TT_NSEC_PER_SEC, &result),
                    TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == wall + TT_TEST_SEC);
    TT_CHECK(result.used_count == 1);
    TT_CHECK(result.trusted_count == 1);
    TT_CHECK(result.trusted_ids[0] == 7);
    TT_CHECK(result.confidence_permille == 1000);

    window.not_before_ns = result.time_ns - TT_TEST_DAY;
    window.not_after_ns = result.time_ns + 30 * TT_TEST_DAY;
    TT_CHECK_STATUS(TT_CheckCertWindow(context, mono + TT_NSEC_PER_SEC,
                                       &window, TT_NSEC_PER_SEC, 0,
                                       &decision), TT_OK);
    TT_CHECK(decision.accepted == 1);
    TT_CHECK(decision.verdict == TT_VERDICT_TRUSTED);
    TT_Destroy(context);

    context = make_test_context(TT_SINGLE_POLICY_TRUSTED_ONLY, 1);
    TT_CHECK(context != NULL);
    add_test_source(context, 1, 0);
    submit_test_sample(context, 1, wall, mono, 0);
    TT_CHECK_STATUS(TT_Evaluate(context, mono, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_FAIL_CLOSED);
    TT_CHECK((result.reason_mask & TT_REASON_SINGLE_NOT_TRUSTED) != 0);
    window.not_before_ns = wall - TT_TEST_DAY;
    window.not_after_ns = wall + TT_TEST_DAY;
    TT_CHECK_STATUS(TT_CheckCertWindow(context, mono, &window,
                                       TT_NSEC_PER_SEC, 0, &decision), TT_OK);
    TT_CHECK(decision.accepted == 0);
    TT_Destroy(context);

    context = make_test_context(TT_SINGLE_POLICY_AUTHENTICATED, 1);
    TT_CHECK(context != NULL);
    add_test_source(context, 2, TT_SOURCE_AUTHENTICATED);
    submit_test_sample(context, 2, wall, mono, 0);
    TT_CHECK_STATUS(TT_Evaluate(context, mono, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_Destroy(context);

    context = make_test_context(TT_SINGLE_POLICY_ANY_FRESH, 1);
    TT_CHECK(context != NULL);
    add_test_source(context, 3, 0);
    submit_test_sample(context, 3, wall, mono, 0);
    TT_CHECK_STATUS(TT_Evaluate(context, mono, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == wall);
    TT_Destroy(context);
}

static void
check_multiple_sources(void)
{
    TT_Context *context;
    TT_Result result;
    TT_CertWindow window;
    TT_CertDecision decision;
    const uint64_t mono = TT_BASE_MONO + UINT64_C(1000) * TT_NSEC_PER_SEC;

    printf("  multiple agreeing sources\n");

    context = make_test_context(TT_SINGLE_POLICY_ANY_FRESH, 8);
    TT_CHECK(context != NULL);
    add_test_source(context, 1, 0);
    add_test_source(context, 2, 0);
    add_test_source(context, 3, 0);

    submit_test_sample(context, 1, TT_BASE_WALL - 20 * TT_NSEC_PER_MSEC,
                       mono, TT_NSEC_PER_MSEC);
    submit_test_sample(context, 2, TT_BASE_WALL, mono, TT_NSEC_PER_MSEC);
    submit_test_sample(context, 3, TT_BASE_WALL + 20 * TT_NSEC_PER_MSEC,
                       mono, TT_NSEC_PER_MSEC);

    TT_CHECK_STATUS(TT_Evaluate(context, mono, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == TT_BASE_WALL);
    TT_CHECK(result.used_count == 3);
    TT_CHECK(result.trusted_count == 3);
    TT_CHECK(result.trusted_ids[0] == 1);
    TT_CHECK(result.trusted_ids[1] == 2);
    TT_CHECK(result.trusted_ids[2] == 3);

    window.not_before_ns = TT_BASE_WALL - 30 * TT_TEST_DAY;
    window.not_after_ns = TT_BASE_WALL + 30 * TT_TEST_DAY;
    TT_CHECK_STATUS(TT_CheckCertWindow(context, mono, &window,
                                       TT_NSEC_PER_SEC, 0, &decision), TT_OK);
    TT_CHECK(decision.accepted == 1);

    TT_CHECK_STATUS(TT_Evaluate(context, mono + 500 * TT_NSEC_PER_MSEC,
                                &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns ==
             TT_BASE_WALL + 500 * (int64_t)TT_NSEC_PER_MSEC);

    TT_Destroy(context);
}

static void
check_conflict_and_certificate_attack(void)
{
    TT_Context *context;
    TT_Context *naive_context;
    TT_Result result;
    TT_CertWindow expired_window;
    TT_CertDecision decision;
    const uint64_t mono = TT_BASE_MONO + UINT64_C(2000) * TT_NSEC_PER_SEC;
    const int64_t fake_wall = TT_BASE_WALL - 100 * TT_TEST_DAY;

    printf("  source conflict and expired-certificate attack\n");

    expired_window.not_before_ns = TT_BASE_WALL - 400 * TT_TEST_DAY;
    expired_window.not_after_ns = TT_BASE_WALL - 30 * TT_TEST_DAY;

    /* The attacker's fake time is inside the expired certificate window. */
    TT_CHECK(fake_wall > expired_window.not_before_ns);
    TT_CHECK(fake_wall < expired_window.not_after_ns);

    context = make_test_context(TT_SINGLE_POLICY_ANY_FRESH, 4);
    TT_CHECK(context != NULL);
    add_test_source(context, 1, 0);
    add_test_source(context, 2, 0);
    add_test_source(context, 3, 0);
    submit_test_sample(context, 1, TT_BASE_WALL, mono, 0);
    submit_test_sample(context, 2, TT_BASE_WALL + 10 * TT_NSEC_PER_MSEC,
                       mono, 0);
    submit_test_sample(context, 3, fake_wall, mono, 0);

    TT_CHECK_STATUS(TT_Evaluate(context, mono, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == TT_BASE_WALL);
    TT_CHECK(result.used_count == 2);
    TT_CHECK(result.conflict_count == 1);
    TT_CHECK(result.rejected_count == 1);
    TT_CHECK((result.reason_mask & TT_REASON_CONFLICT_OUTLIER) != 0);
    TT_CHECK(result.trusted_count == 2);
    TT_CHECK(result.trusted_ids[0] == 1);
    TT_CHECK(result.trusted_ids[1] == 2);

    TT_CHECK_STATUS(TT_CheckCertWindow(context, mono, &expired_window,
                                       TT_NSEC_PER_SEC, 0, &decision), TT_OK);
    TT_CHECK(decision.accepted == 0);
    TT_CHECK(decision.validation_time_ns == TT_BASE_WALL);
    TT_CHECK((decision.reason_mask & TT_REASON_CERT_EXPIRED) != 0);
    TT_Destroy(context);

    /* A policy that blindly accepts an isolated source demonstrates the old
     * bypass.  The production default and consensus path do not do this. */
    naive_context = make_test_context(TT_SINGLE_POLICY_ANY_FRESH, 1);
    TT_CHECK(naive_context != NULL);
    add_test_source(naive_context, 3, 0);
    submit_test_sample(naive_context, 3, fake_wall, mono, 0);
    TT_CHECK_STATUS(TT_CheckCertWindow(naive_context, mono, &expired_window,
                                       TT_NSEC_PER_SEC, 0, &decision), TT_OK);
    TT_CHECK(decision.accepted == 1);
    TT_Destroy(naive_context);
}

static void
check_large_jump_and_source_failure(void)
{
    TT_Context *context;
    TT_Result result;
    TT_CertWindow window;
    TT_CertDecision decision;
    uint64_t mono0 = TT_BASE_MONO + UINT64_C(5000) * TT_NSEC_PER_SEC;
    uint64_t mono1 = mono0 + UINT64_C(64) * TT_NSEC_PER_SEC;
    uint64_t mono2 = mono1 + UINT64_C(128) * TT_NSEC_PER_SEC;
    uint64_t mono3 = mono2 + UINT64_C(10) * TT_NSEC_PER_SEC;
    uint64_t mono4 = mono2 + UINT64_C(4000) * TT_NSEC_PER_SEC;
    int64_t wall0 = TT_BASE_WALL;
    int64_t wall1 = wall0 + UINT64_C(64) * TT_NSEC_PER_SEC;
    int64_t forged_wall = wall1 + 365 * TT_TEST_DAY;
    int64_t expected_after_jump = wall1 + UINT64_C(128) * TT_NSEC_PER_SEC;

    printf("  forged jump and source failure\n");

    context = make_test_context(TT_SINGLE_POLICY_TRUSTED_ONLY, 1);
    TT_CHECK(context != NULL);
    add_test_source(context, 1, TT_SOURCE_TRUSTED | TT_SOURCE_AUTHENTICATED);

    submit_test_sample(context, 1, wall0, mono0, 0);
    TT_CHECK_STATUS(TT_Evaluate(context, mono0, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == wall0);

    submit_test_sample(context, 1, wall1, mono1, 0);
    TT_CHECK_STATUS(TT_Evaluate(context, mono1, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == wall1);

    submit_test_sample(context, 1, forged_wall, mono2, 0);
    TT_CHECK_STATUS(TT_Evaluate(context, mono2, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(result.time_ns == expected_after_jump);
    TT_CHECK((result.reason_mask & TT_REASON_JUMP) != 0);
    TT_CHECK(result.rejected_count >= 1);
    TT_CHECK(result.trusted_ids[0] == 1);

    window.not_before_ns = expected_after_jump - TT_TEST_DAY;
    window.not_after_ns = expected_after_jump + TT_TEST_DAY;
    TT_CHECK_STATUS(TT_CheckCertWindow(context, mono2, &window,
                                       TT_NSEC_PER_SEC, 0, &decision), TT_OK);
    TT_CHECK(decision.accepted == 1);

    /* The source is removed/fails.  The recent anchor propagates monotonic
     * time and produces an explicit degraded output. */
    TT_CHECK_STATUS(TT_RemoveSource(context, 1), TT_OK);
    TT_CHECK_STATUS(TT_Evaluate(context, mono3, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_DEGRADED);
    TT_CHECK(result.time_ns == expected_after_jump +
                             10 * TT_TEST_SEC);
    TT_CHECK((result.reason_mask & TT_REASON_ANCHOR_FALLBACK) != 0);

    TT_CHECK_STATUS(TT_CheckCertWindow(context, mono3, &window,
                                       TT_NSEC_PER_SEC, 0, &decision), TT_OK);
    TT_CHECK(decision.accepted == 0);
    TT_CHECK_STATUS(TT_CheckCertWindow(context, mono3, &window,
                                       TT_NSEC_PER_SEC, 1, &decision), TT_OK);
    TT_CHECK(decision.accepted == 1);

    /* The continuity anchor eventually expires; the component fail-closes. */
    TT_CHECK_STATUS(TT_Evaluate(context, mono4, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_FAIL_CLOSED);
    TT_CHECK(result.time_ns == 0);
    TT_CHECK((result.reason_mask & TT_REASON_ANCHOR_FALLBACK) != 0);
    TT_Destroy(context);

    /* A source that stops sending before anchor expiry is reported stale but
     * still yields propagated anchor time. */
    context = make_test_context(TT_SINGLE_POLICY_TRUSTED_ONLY, 1);
    TT_CHECK(context != NULL);
    add_test_source(context, 1, TT_SOURCE_TRUSTED);
    submit_test_sample(context, 1, wall0, mono0, 0);
    TT_CHECK_STATUS(TT_Evaluate(context, mono0, &result), TT_OK);
    TT_CHECK_STATUS(TT_Evaluate(context, mono0 + UINT64_C(301) *
                                TT_NSEC_PER_SEC, &result), TT_OK);
    TT_CHECK(result.verdict == TT_VERDICT_DEGRADED);
    TT_CHECK(result.time_ns == wall0 + 301 * TT_TEST_SEC);
    TT_CHECK(result.stale_count == 1);
    TT_Destroy(context);
}

#ifndef TT_NO_PTHREAD_CHECKS

typedef struct {
    TT_Context *context;
    uint32_t source_id;
    uint32_t iterations;
    uint64_t base_monotonic_ns;
    int64_t base_wall_ns;
    atomic_uint errors;
} TT_SubmitWorker;

typedef struct {
    TT_Context *context;
    uint32_t iterations;
    uint64_t now_monotonic_ns;
    atomic_uint errors;
} TT_QueryWorker;

static void *
submit_worker_main(void *argument)
{
    TT_SubmitWorker *worker = argument;
    uint32_t i;

    for (i = 0; i < worker->iterations; i++) {
        TT_Sample sample;
        uint64_t monotonic_ns = worker->base_monotonic_ns +
                                (uint64_t)i * 100000ULL;
        int64_t wall_ns = worker->base_wall_ns + (int64_t)i * 100000;
        TT_Status status;

        TT_SampleInit(&sample, worker->source_id, wall_ns, monotonic_ns);
        sample.uncertainty_ns = TT_NSEC_PER_MSEC;
        status = TT_SubmitSample(worker->context, &sample);
        if (status != TT_OK)
            atomic_fetch_add(&worker->errors, 1);
    }

    return NULL;
}

static void *
query_worker_main(void *argument)
{
    TT_QueryWorker *worker = argument;
    TT_CertWindow window = {
        TT_BASE_WALL - TT_TEST_DAY,
        TT_BASE_WALL + TT_TEST_DAY
    };
    uint32_t i;

    for (i = 0; i < worker->iterations; i++) {
        TT_Result result;
        TT_CertDecision decision;
        TT_Status status;

        status = TT_Evaluate(worker->context, worker->now_monotonic_ns,
                             &result);
        if (status != TT_OK || result.verdict > TT_VERDICT_TRUSTED)
            atomic_fetch_add(&worker->errors, 1);

        status = TT_CheckCertWindow(worker->context,
                                    worker->now_monotonic_ns, &window,
                                    TT_NSEC_PER_SEC, 0, &decision);
        if (status != TT_OK)
            atomic_fetch_add(&worker->errors, 1);
    }

    return NULL;
}

typedef struct {
    TT_Context *context;
    uint32_t iterations;
    atomic_uint errors;
} TT_InvalidWorker;

static void *
invalid_worker_with_counter(void *argument)
{
    TT_InvalidWorker *worker = argument;
    uint32_t i;

    for (i = 0; i < worker->iterations; i++) {
        TT_Sample sample;
        TT_SampleInit(&sample, 1, TT_MIN_VALID_WALL_NS - 1,
                      TT_BASE_MONO + (uint64_t)i);
        if (TT_SubmitSample(worker->context, &sample) != TT_E_RANGE)
            atomic_fetch_add(&worker->errors, 1);
    }

    return NULL;
}

static void *
stats_worker_main(void *argument)
{
    TT_Context *context = argument;
    uint32_t i;

    for (i = 0; i < 2000; i++) {
        TT_Stats stats;
        (void)TT_GetStats(context, &stats);
        (void)TT_GetSourceCount(context);
    }

    return NULL;
}

static void
check_concurrency(void)
{
    enum { SUBMITTER_COUNT = 8, QUERY_COUNT = 4 };
    pthread_t threads[SUBMITTER_COUNT + QUERY_COUNT + 2];
    TT_SubmitWorker submitters[SUBMITTER_COUNT];
    TT_QueryWorker query_workers[QUERY_COUNT];
    TT_InvalidWorker invalid_worker;
    TT_Context *context;
    TT_Result final_result;
    uint64_t now = TT_BASE_MONO + UINT64_C(10) * TT_NSEC_PER_SEC;
    uint32_t iterations = 1000;
    const char *environment_iterations = getenv("TT_STRESS_ITERATIONS");
    uint32_t thread_count = 0;

    if (environment_iterations) {
        int parsed = atoi(environment_iterations);
        if (parsed > 0 && parsed <= 20000)
            iterations = (uint32_t)parsed;
    }

    printf("  concurrent queries and updates (%u iterations/worker)\n",
           iterations);

    context = make_test_context(TT_SINGLE_POLICY_ANY_FRESH, 16);
    TT_CHECK(context != NULL);

    for (uint32_t i = 0; i < SUBMITTER_COUNT; i++) {
        add_test_source(context, i + 1, 0);
        submitters[i].context = context;
        submitters[i].source_id = i + 1;
        submitters[i].iterations = iterations;
        submitters[i].base_monotonic_ns = TT_BASE_MONO;
        submitters[i].base_wall_ns = TT_BASE_WALL;
        atomic_init(&submitters[i].errors, 0);
        TT_CHECK(pthread_create(&threads[thread_count++], NULL,
                                 submit_worker_main, &submitters[i]) == 0);
    }

    for (uint32_t i = 0; i < QUERY_COUNT; i++) {
        query_workers[i].context = context;
        query_workers[i].iterations = iterations;
        query_workers[i].now_monotonic_ns = now;
        atomic_init(&query_workers[i].errors, 0);
        TT_CHECK(pthread_create(&threads[thread_count++], NULL,
                                 query_worker_main, &query_workers[i]) == 0);
    }

    invalid_worker.context = context;
    invalid_worker.iterations = iterations;
    atomic_init(&invalid_worker.errors, 0);
    TT_CHECK(pthread_create(&threads[thread_count++], NULL,
                            invalid_worker_with_counter,
                            &invalid_worker) == 0);
    TT_CHECK(pthread_create(&threads[thread_count++], NULL,
                            stats_worker_main, context) == 0);

    for (uint32_t i = 0; i < thread_count; i++)
        pthread_join(threads[i], NULL);

    for (uint32_t i = 0; i < SUBMITTER_COUNT; i++)
        TT_CHECK(atomic_load(&submitters[i].errors) == 0);
    for (uint32_t i = 0; i < QUERY_COUNT; i++)
        TT_CHECK(atomic_load(&query_workers[i].errors) == 0);
    TT_CHECK(atomic_load(&invalid_worker.errors) == 0);

    TT_CHECK_STATUS(TT_Evaluate(context, now, &final_result), TT_OK);
    TT_CHECK(final_result.verdict == TT_VERDICT_TRUSTED);
    TT_CHECK(final_result.time_ns ==
             TT_BASE_WALL + 10 * TT_TEST_SEC);
    TT_CHECK(final_result.used_count == SUBMITTER_COUNT);
    TT_CHECK(final_result.trusted_count == SUBMITTER_COUNT);

    TT_Destroy(context);
}

#endif /* TT_NO_PTHREAD_CHECKS */

int
tt_run_all_checks(void)
{
    tt_check_failures = 0;

    printf("time_trust component checks\n");
    check_api_and_capacity();
    check_single_source();
    check_multiple_sources();
    check_conflict_and_certificate_attack();
    check_large_jump_and_source_failure();
#ifndef TT_NO_PTHREAD_CHECKS
    check_concurrency();
#endif

    if (tt_check_failures == 0)
        printf("time_trust checks: PASS\n");
    else
        printf("time_trust checks: FAIL (%u failures)\n",
               tt_check_failures);

    return tt_check_failures ? 1 : 0;
}
