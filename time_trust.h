/*
 * time_trust.h - Bounded, thread-safe time-source credibility evaluator.
 *
 * The component is intentionally independent of Chrony internals.  A time
 * service feeds it validated source observations and uses the returned
 * verdict/time before making security-sensitive decisions such as certificate
 * validity checks.
 *
 * The core algorithm is deterministic and fail-closed: malformed input,
 * stale data, large jumps and unsupported quorums produce an explicit
 * TT_VERDICT_FAIL_CLOSED result rather than an exception or an unchecked
 * pointer.
 */

#ifndef TIME_TRUST_H
#define TIME_TRUST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TT_API_VERSION 1u

/* Hard compile-time bound on concurrently occupied source states. */
#define TT_HARD_MAX_SOURCES 256u
#define TT_DEFAULT_MAX_SOURCES 64u

#define TT_NSEC_PER_SEC INT64_C(1000000000)
#define TT_NSEC_PER_MSEC UINT64_C(1000000)
#define TT_NSEC_PER_DAY INT64_C(86400000000000)

/* Sanity range used for claimed wall-clock timestamps: 2000-01-01 through
 * 2100-01-01 UTC.  Values outside this range are rejected as forged or
 * malformed rather than being fed to certificate checks. */
#define TT_MIN_VALID_WALL_NS INT64_C(946684800000000000)
#define TT_MAX_VALID_WALL_NS INT64_C(4102444800000000000)

/* Pass this as now_monotonic_ns to use CLOCK_MONOTONIC inside the library. */
#define TT_NOW_AUTO UINT64_MAX

typedef enum {
    TT_OK = 0,
    TT_E_INVALID_ARG = -1,
    TT_E_CAPACITY = -2,
    TT_E_UNKNOWN_SOURCE = -3,
    TT_E_DUPLICATE_SOURCE = -4,
    TT_E_NO_MEMORY = -5,
    TT_E_LOCK = -6,
    TT_E_RANGE = -7
} TT_Status;

typedef enum {
    /* No trustworthy current time is available.  Callers must not use
     * result.time_ns for certificate validation. */
    TT_VERDICT_FAIL_CLOSED = 0,

    /* Time is derived from a recent trusted anchor and monotonic elapsed
     * time.  It is usable for ordinary clock tracking, but certificate
     * checks should require TT_VERDICT_TRUSTED unless policy explicitly
     * allows degraded operation. */
    TT_VERDICT_DEGRADED = 1,

    /* At least one policy-eligible source or a sufficient consensus cluster
     * supports the output time. */
    TT_VERDICT_TRUSTED = 2
} TT_Verdict;

/* Policy for the special case where exactly one fresh candidate is present.
 * A single unauthenticated network source cannot provide Byzantine safety;
 * the default therefore requires explicit operator trust or a local reference
 * clock. */
typedef enum {
    TT_SINGLE_POLICY_TRUSTED_ONLY = 0,
    TT_SINGLE_POLICY_AUTHENTICATED = 1,
    TT_SINGLE_POLICY_ANY_FRESH = 2
} TT_SinglePolicy;

enum TT_SourceFlags {
    /* Operator/config has explicitly trusted this source, corresponding to
     * Chrony's "trust" selection option or a local reference clock policy. */
    TT_SOURCE_TRUSTED = 0x00000001u,

    /* The transport or NTP/NTS authentication layer verified the source.
     * Authentication protects integrity; it does not by itself prove that a
     * compromised but authenticated source reports the correct time. */
    TT_SOURCE_AUTHENTICATED = 0x00000002u,

    /* A locally attached reference clock (PPS, SHM, RTC under policy, etc.). */
    TT_SOURCE_LOCAL_REFERENCE = 0x00000004u
};

enum TT_SampleFlags {
    /* The time service has independently authorized a real clock step.
     * This resets the per-source jump baseline.  It must not be set merely
     * because a source claims a large offset. */
    TT_SAMPLE_EXPLICIT_STEP = 0x00000001u
};

/* Reason bits are observational and can be combined. */
enum TT_Reason {
    TT_REASON_OK = 1u << 0,
    TT_REASON_NO_SOURCES = 1u << 1,
    TT_REASON_NO_FRESH_SAMPLE = 1u << 2,
    TT_REASON_INVALID_TIMESTAMP = 1u << 3,
    TT_REASON_STALE = 1u << 4,
    TT_REASON_JUMP = 1u << 5,
    TT_REASON_ANCHOR_MISMATCH = 1u << 6,
    TT_REASON_CONFLICT_OUTLIER = 1u << 7,
    TT_REASON_NO_QUORUM = 1u << 8,
    TT_REASON_SINGLE_NOT_TRUSTED = 1u << 9,
    TT_REASON_ANCHOR_FALLBACK = 1u << 10,
    TT_REASON_CAPACITY = 1u << 11,
    TT_REASON_INVALID_ARG = 1u << 12,
    TT_REASON_CERT_NOT_BEFORE = 1u << 13,
    TT_REASON_CERT_EXPIRED = 1u << 14
};

typedef struct TT_Config {
    uint32_t size;

    /* Must be in [1, TT_HARD_MAX_SOURCES]. */
    uint32_t max_sources;
    TT_SinglePolicy single_source_policy;
    uint32_t reserved_flags;

    /* Observations older than this are not used as current candidates. */
    uint64_t sample_max_age_ns;

    /* Maximum inclusive time spread for members of one consensus cluster. */
    uint64_t agreement_span_ns;

    /* Allowed discrepancy between claimed wall-clock progress and local
     * monotonic progress between consecutive observations. */
    uint64_t jump_tolerance_ns;

    /* Maximum accepted reported uncertainty.  Larger values are rejected. */
    uint64_t max_uncertainty_ns;

    /* Maximum age of a continuity anchor used for source-failure fallback. */
    uint64_t anchor_max_age_ns;

    /* Allowed difference between a candidate and the anchor-propagated time. */
    uint64_t anchor_tolerance_ns;

    /* Minimum cluster size considered for multi-source consensus. */
    uint32_t min_cluster_sources;

    /* Minimum per-mille of fresh candidates required in the winning cluster.
     * 501 implements a strict majority. */
    uint32_t quorum_permille;
} TT_Config;

typedef struct TT_SourceConfig {
    uint32_t size;
    uint32_t flags; /* TT_SourceFlags bits */

    /* Zero means inherit TT_Config.max_uncertainty_ns. */
    uint64_t max_uncertainty_ns;

    /* Zero means inherit TT_Config.jump_tolerance_ns. */
    uint64_t jump_tolerance_ns;
} TT_SourceConfig;

typedef struct TT_Sample {
    uint32_t size;
    uint32_t source_id;

    /* Optional source-local sequence number.  It is recorded but not used as
     * a security anchor because sequence spaces and ordering vary. */
    uint64_t sequence;

    /* Source-claimed UTC time at the measurement instant, in nanoseconds
     * since 1970-01-01T00:00:00Z. */
    int64_t wall_ns;

    /* Local CLOCK_MONOTONIC timestamp at which the observation was received
     * or measured.  This clock is not subject to wall-clock steps. */
    uint64_t monotonic_ns;

    /* Non-negative uncertainty bound in nanoseconds. */
    uint64_t uncertainty_ns;

    /* Optional quality in [0,1000]; TT_SampleInit uses 1000. */
    uint32_t quality_permille;
    uint32_t flags; /* TT_SampleFlags bits */
} TT_Sample;

typedef struct TT_Anchor {
    int64_t wall_ns;
    uint64_t monotonic_ns;
    uint64_t uncertainty_ns;
} TT_Anchor;

typedef struct TT_Result {
    uint32_t size;
    TT_Verdict verdict;
    uint32_t reason_mask;

    /* Recommended current UTC time.  Meaningful only when verdict is
     * TT_VERDICT_TRUSTED or TT_VERDICT_DEGRADED. */
    int64_t time_ns;
    uint64_t uncertainty_ns;
    uint32_t confidence_permille;

    uint32_t source_count;
    uint32_t sample_count;
    uint32_t fresh_count;
    uint32_t used_count;
    uint32_t stale_count;
    uint32_t rejected_count;
    uint32_t conflict_count;

    uint32_t trusted_count;
    uint32_t trusted_ids[TT_HARD_MAX_SOURCES];
} TT_Result;

typedef struct TT_CertWindow {
    int64_t not_before_ns;
    int64_t not_after_ns;
} TT_CertWindow;

typedef struct TT_CertDecision {
    uint32_t size;
    TT_Verdict verdict;
    uint32_t reason_mask;
    int64_t validation_time_ns;
    uint64_t uncertainty_ns;

    /* Nonzero only when a trusted (or explicitly policy-allowed degraded)
     * time lies inside the certificate validity window with skew margin. */
    int accepted;
} TT_CertDecision;

typedef struct TT_Stats {
    uint32_t size;
    uint32_t source_count;
    uint32_t max_sources;
    uint64_t evaluations;
    uint64_t submissions;
    uint64_t rejected_inputs;
    uint32_t anchor_valid;
} TT_Stats;

typedef struct TT_Context TT_Context;

void TT_ConfigInit(TT_Config *config);
void TT_SourceConfigInit(TT_SourceConfig *config);
void TT_SampleInit(TT_Sample *sample, uint32_t source_id, int64_t wall_ns,
                   uint64_t monotonic_ns);
uint64_t TT_NowMonotonicNs(void);

TT_Status TT_Create(const TT_Config *config, TT_Context **context);
void TT_Destroy(TT_Context *context);

TT_Status TT_AddSource(TT_Context *context, uint32_t source_id,
                       const TT_SourceConfig *source_config);
TT_Status TT_RemoveSource(TT_Context *context, uint32_t source_id);
TT_Status TT_ResetSource(TT_Context *context, uint32_t source_id);
uint32_t TT_GetSourceCount(TT_Context *context);
TT_Status TT_GetStats(TT_Context *context, TT_Stats *stats);

/* Submit one observation.  Syntactically valid but suspicious observations
 * are stored for diagnostics; the evaluator excludes or quarantines their
 * effect.  Invalid arguments/ranges return an error and do not mutate state
 * except the rejected-input counter. */
TT_Status TT_SubmitSample(TT_Context *context, const TT_Sample *sample);

TT_Status TT_SetAnchor(TT_Context *context, const TT_Anchor *anchor);
TT_Status TT_ClearAnchor(TT_Context *context);

/* Evaluate all current source state.  The result is fully populated even on
 * fail-closed verdicts.  This function is safe to call concurrently from
 * multiple threads; calls are serialized by an internal mutex. */
TT_Status TT_Evaluate(TT_Context *context, uint64_t now_monotonic_ns,
                      TT_Result *result);

/* Convenience wrapper for time-service clock callbacks. */
TT_Status TT_GetTrustedTime(TT_Context *context, uint64_t now_monotonic_ns,
                            int64_t *time_ns, TT_Verdict *verdict);

/* Evaluate the source set and check a certificate validity window using the
 * evaluated time.  Degraded time is rejected for certificate checks unless
 * allow_degraded is nonzero. */
TT_Status TT_CheckCertWindow(TT_Context *context, uint64_t now_monotonic_ns,
                             const TT_CertWindow *window, uint64_t skew_ns,
                             int allow_degraded, TT_CertDecision *decision);

const char *TT_StatusString(TT_Status status);
const char *TT_VerdictString(TT_Verdict verdict);
const char *TT_ReasonName(uint32_t reason_bit);

#ifdef __cplusplus
}
#endif

#endif /* TIME_TRUST_H */
