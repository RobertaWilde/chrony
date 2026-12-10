/*
 * Runnable end-to-end demonstration of the four required source states and
 * the expired-certificate hijack scenario.
 */

#define _POSIX_C_SOURCE 200809L

#include "../../time_trust.h"

#include <stdio.h>
#include <stdint.h>

#define DEMO_SEC INT64_C(1000000000)
#define DEMO_DAY (INT64_C(86400) * DEMO_SEC)
#define NOW_WALL (INT64_C(1780000000) * DEMO_SEC)
#define NOW_MONO UINT64_C(1000000000000)

static unsigned demo_failures;

#define DEMO_CHECK(condition) do { \
    if (!(condition)) { \
        printf("DEMO CHECK FAILED at %d: %s\n", __LINE__, #condition); \
        demo_failures++; \
    } \
} while (0)

static TT_Context *
make_demo_context(TT_SinglePolicy policy, uint32_t max_sources)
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
    if (TT_Create(&config, &context) != TT_OK)
        return NULL;
    return context;
}

static void
add_source(TT_Context *context, uint32_t id, uint32_t flags)
{
    TT_SourceConfig config;

    TT_SourceConfigInit(&config);
    config.flags = flags;
    DEMO_CHECK(TT_AddSource(context, id, &config) == TT_OK);
}

static void
submit(TT_Context *context, uint32_t id, int64_t wall, uint64_t mono)
{
    TT_Sample sample;

    TT_SampleInit(&sample, id, wall, mono);
    sample.uncertainty_ns = TT_NSEC_PER_MSEC;
    DEMO_CHECK(TT_SubmitSample(context, &sample) == TT_OK);
}

static void
print_result(const char *label, const TT_Result *result)
{
    printf("  %-28s verdict=%-13s time=%lld ns used=%u conflict=%u "
           "reason=0x%08x\n",
           label, TT_VerdictString(result->verdict),
           (long long)result->time_ns, result->used_count,
           result->conflict_count, result->reason_mask);
}

int
main(void)
{
    TT_Context *context;
    TT_Result result;
    TT_CertWindow expired_window;
    TT_CertDecision decision;

    printf("time_trust scenario demonstration\n");

    /* 1. One explicitly trusted source. */
    context = make_demo_context(TT_SINGLE_POLICY_TRUSTED_ONLY, 1);
    DEMO_CHECK(context != NULL);
    add_source(context, 1, TT_SOURCE_TRUSTED);
    submit(context, 1, NOW_WALL, NOW_MONO);
    DEMO_CHECK(TT_Evaluate(context, NOW_MONO, &result) == TT_OK);
    print_result("single trusted source", &result);
    DEMO_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    DEMO_CHECK(result.time_ns == NOW_WALL);
    TT_Destroy(context);

    /* 2. Three independent sources agree. */
    context = make_demo_context(TT_SINGLE_POLICY_ANY_FRESH, 3);
    DEMO_CHECK(context != NULL);
    add_source(context, 1, 0);
    add_source(context, 2, 0);
    add_source(context, 3, 0);
    submit(context, 1, NOW_WALL - 2 * TT_NSEC_PER_MSEC, NOW_MONO);
    submit(context, 2, NOW_WALL, NOW_MONO);
    submit(context, 3, NOW_WALL + 2 * TT_NSEC_PER_MSEC, NOW_MONO);
    DEMO_CHECK(TT_Evaluate(context, NOW_MONO, &result) == TT_OK);
    print_result("three agreeing sources", &result);
    DEMO_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    DEMO_CHECK(result.time_ns == NOW_WALL);
    DEMO_CHECK(result.used_count == 3);
    TT_Destroy(context);

    /* 3. Two honest sources versus a hijacked source claiming a time inside
     *    an expired certificate's validity window. */
    expired_window.not_before_ns = NOW_WALL - 400 * DEMO_DAY;
    expired_window.not_after_ns = NOW_WALL - 30 * DEMO_DAY;
    context = make_demo_context(TT_SINGLE_POLICY_ANY_FRESH, 3);
    DEMO_CHECK(context != NULL);
    add_source(context, 1, 0);
    add_source(context, 2, 0);
    add_source(context, 3, 0);
    submit(context, 1, NOW_WALL, NOW_MONO);
    submit(context, 2, NOW_WALL + TT_NSEC_PER_MSEC, NOW_MONO);
    submit(context, 3, NOW_WALL - 100 * DEMO_DAY, NOW_MONO);
    DEMO_CHECK(TT_Evaluate(context, NOW_MONO, &result) == TT_OK);
    print_result("source conflict / hijack", &result);
    DEMO_CHECK(result.verdict == TT_VERDICT_TRUSTED);
    DEMO_CHECK(result.time_ns == NOW_WALL);
    DEMO_CHECK(result.conflict_count == 1);
    DEMO_CHECK(TT_CheckCertWindow(context, NOW_MONO, &expired_window,
                                  TT_NSEC_PER_SEC, 0, &decision) == TT_OK);
    printf("  expired certificate accepted? %s (reason=0x%08x)\n",
           decision.accepted ? "YES - BYPASS" : "NO - rejected",
           decision.reason_mask);
    DEMO_CHECK(decision.accepted == 0);
    DEMO_CHECK((decision.reason_mask & TT_REASON_CERT_EXPIRED) != 0);

    /* 4. The evaluated source set disappears; the recent anchor provides a
     *    bounded degraded time instead of a crash or arbitrary timestamp. */
    DEMO_CHECK(TT_RemoveSource(context, 1) == TT_OK);
    DEMO_CHECK(TT_RemoveSource(context, 2) == TT_OK);
    DEMO_CHECK(TT_RemoveSource(context, 3) == TT_OK);
    DEMO_CHECK(TT_Evaluate(context, NOW_MONO + 5 * TT_NSEC_PER_SEC,
                            &result) == TT_OK);
    print_result("all sources failed", &result);
    DEMO_CHECK(result.verdict == TT_VERDICT_DEGRADED);
    DEMO_CHECK(result.time_ns == NOW_WALL + 5 * DEMO_SEC);
    TT_Destroy(context);

    if (demo_failures) {
        printf("demo: FAILED (%u checks)\n", demo_failures);
        return 1;
    }

    printf("demo: PASS\n");
    return 0;
}
