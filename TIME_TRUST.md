# Time-source credibility evaluator

`time_trust` is a small, dependency-free C11 component for a time service
(such as `chronyd`) that needs to decide which reported time is credible
before using it for clock control or security checks. It is designed for the
failure mode in which an internal time source is hijacked and supplies a
wrong wall clock, causing certificate validity windows to be evaluated at an
attacker-chosen time.

The public ABI is in `time_trust.h`; the implementation is in
`time_trust.c`. The component does not perform TLS or certificate parsing
itself. It evaluates source observations and optionally checks a caller-supplied
certificate validity interval using the evaluated time.

## Guarantees

- Fixed source-state capacity: `TT_HARD_MAX_SOURCES` is 256. A context contains
  a fixed `TT_SourceState[256]` array; `TT_Config.max_sources` can only be set
  from 1 to 256. Adding beyond the limit returns `TT_E_CAPACITY`.
- Four source states are handled explicitly:
  - one healthy, policy-eligible source produces `TT_VERDICT_TRUSTED`;
  - multiple agreeing sources produce a robust consensus time;
  - conflicting sources are clustered, with the majority/quorum cluster
    selected and outliers reported;
  - stale/removed/failed sources fall back to a recent monotonic anchor as
    `TT_VERDICT_DEGRADED`, or fail closed when the anchor is too old.
- Forged or malformed timestamps are rejected by range validation. Abrupt
  wall-clock jumps relative to monotonic progress quarantine the latest
  observation and retain the last locally accepted sample.
- Every evaluation returns a fully populated `TT_Result`; invalid API use is
  reported through `TT_Status`, while untrusted time is represented by
  `TT_VERDICT_FAIL_CLOSED` with a reason mask. The caller never receives an
  uninitialized output or a crash on adversarial input.
- All mutable context state is protected by one pthread mutex. Each concurrent
  caller owns its `TT_Result`; there is no shared result buffer.
- Certificate checks default to accepting only `TT_VERDICT_TRUSTED`. Degraded
  anchor time can be allowed explicitly, but never silently.

## Trust model and the single-source limit

A single unauthenticated network source cannot provide unconditional protection
against a fully malicious source that consistently reports a plausible wrong
time. The default `TT_SINGLE_POLICY_TRUSTED_ONLY` therefore trusts a singleton
only when the service marks it with `TT_SOURCE_TRUSTED` or
`TT_SOURCE_LOCAL_REFERENCE` (for example an operator-configured trusted source
or a local reference clock). `TT_SINGLE_POLICY_AUTHENTICATED` additionally
accepts sources whose transport/NTS authentication succeeded, and
`TT_SINGLE_POLICY_ANY_FRESH` is available for controlled test or legacy
deployments.

For startup or all-source failure, the time service can supply a continuity
anchor with `TT_SetAnchor()`, typically the last persisted trusted time plus a
monotonic timestamp. The evaluator propagates that anchor with
`CLOCK_MONOTONIC` elapsed time and bounds the fallback age. A hijacked source
that disagrees with the anchor is marked `TT_REASON_ANCHOR_MISMATCH` and
excluded.

## Evaluation algorithm

1. Validate the sample size, source registration, wall-time sanity range,
   quality, flags and uncertainty bound.
2. Compare claimed wall-clock progress with local monotonic progress between
   consecutive observations. A discrepancy beyond
   `jump_tolerance_ns + uncertainty_ns` marks the latest sample suspicious;
   the previous good sample remains available.
3. At query time, propagate each usable sample to `now_monotonic_ns`:
   `estimated_time = wall_ns + (now - monotonic_ns)`, with a small 1 ppm
   uncertainty growth allowance.
4. Exclude stale, future-monotonic and anchor-inconsistent candidates.
5. Sort candidates by estimated time and find the widest best cluster whose
   spread is within `agreement_span_ns`. Cluster choice prioritizes size, then
   trust/quality/uncertainty weight, then tightness.
6. Require `min_cluster_sources` and `quorum_permille` (default 2 and 501,
   i.e. a strict majority). An explicit trusted/local cluster can resolve an
   exact split after anchor filtering.
7. Return a weighted median of the winning cluster and copy its source IDs
   into `TT_Result.trusted_ids`. The winning time updates the internal
   continuity anchor.
8. If no cluster is accepted, use a fresh anchor for a degraded bounded output;
   otherwise return fail-closed time zero and a reason mask.

## Quick start

```c
#include "time_trust.h"

TT_Config config;
TT_Context *trust;
TT_ConfigInit(&config);
config.max_sources = 64;
config.single_source_policy = TT_SINGLE_POLICY_TRUSTED_ONLY;

if (TT_Create(&config, &trust) != TT_OK)
    return 1;

TT_SourceConfig source_config;
TT_SourceConfigInit(&source_config);
source_config.flags = TT_SOURCE_TRUSTED | TT_SOURCE_AUTHENTICATED;
TT_AddSource(trust, /* source_id */ 1, &source_config);

TT_Sample sample;
TT_SampleInit(&sample, 1, trusted_wall_ns, local_receive_mono_ns);
sample.uncertainty_ns = 10 * TT_NSEC_PER_MSEC;
TT_SubmitSample(trust, &sample);

TT_Result result;
if (TT_Evaluate(trust, TT_NowMonotonicNs(), &result) == TT_OK &&
    result.verdict == TT_VERDICT_TRUSTED) {
    time_t certificate_time = (time_t)(result.time_ns / TT_NSEC_PER_SEC);
    /* Use certificate_time for TLS/NTS certificate verification. */
} else {
    /* Fail closed: do not enable time-based certificate acceptance. */
}

TT_Destroy(trust);
```

Certificate-window helper:

```c
TT_CertWindow window = {
    .not_before_ns = certificate_not_before_ns,
    .not_after_ns  = certificate_not_after_ns
};
TT_CertDecision decision;

TT_Status status = TT_CheckCertWindow(
    trust, TT_NowMonotonicNs(), &window,
    60 * TT_NSEC_PER_SEC, /* skew_ns */
    0,                   /* do not accept degraded time for certs */
    &decision);

if (status == TT_OK && decision.accepted) {
    /* Certificate is valid at the evaluated trusted time. */
}
```

For a GnuTLS global time callback, a service-owned context can be wrapped as:

```c
static time_t
trusted_gnutls_time(time_t *t)
{
    TT_Result result;

    if (TT_Evaluate(g_time_trust, TT_NowMonotonicNs(), &result) == TT_OK &&
        result.verdict == TT_VERDICT_TRUSTED) {
        time_t seconds = (time_t)(result.time_ns / TT_NSEC_PER_SEC);
        if (t)
            *t = seconds;
        return seconds;
    }

    /* 1970 is before normal X.509 validity windows, so verification fails
     * closed instead of trusting the hijacked system wall clock. */
    if (t)
        *t = 0;
    return 0;
}
```

Feed observations from the existing NTP/reference-clock receive path using the
same source ID space as `SRC_Instance`/ref IDs and a monotonic receive
timestamp. The component is already added to `OBJS` in `Makefile.in`; the
Chrony unit wrapper is `test/unit/time_trust_checks.c`.

## Verification

Standalone deterministic, scenario and concurrency checks:

```sh
make -C tests/time_trust check
./tests/time_trust/time_trust_demo
```

The checked scenarios include:

- capacity rejection at 4 and at the 256 hard limit;
- invalid wall times, quality, flags, ABI size and unknown sources;
- trusted/untrusted/authenticated/any single-source policies;
- three agreeing sources and nanosecond propagation;
- two honest sources versus a one-year-shifted attacker inside an expired
  certificate window;
- a repeated large jump with last-good retention and anchor fallback/expiry;
- 8 submitter threads, 4 query threads, an invalid-input thread and a stats
  thread.

Sanitizer and race runs:

```sh
make -C tests/time_trust asan
TT_STRESS_ITERATIONS=10000 make -C tests/time_trust race
```

Observed in the delivery environment (GCC 15, Ubuntu, x86-64):

- `make -C tests/time_trust check`: PASS.
- AddressSanitizer + UndefinedBehaviorSanitizer run: PASS.
- ThreadSanitizer with 10,000 iterations per worker: PASS, no data race.
- A separate 1,000,000-case random malformed-input fuzz run under
  ASan/UBSan: `TT_FUZZ_OK`.
- `make -C test/unit check`: all tests PASS or expected SKIP for NTS tests
  disabled by the local configure options; `time_trust_checks` PASS.

## Performance

The acceptance comparison against the real Chrony source-selection path uses
64 sources, 8 samples per source and repeated `SRC_SelectSource()` calls:

```sh
./tests/time_trust/run_chrony_bench.sh
```

Observed median-style per-query costs over repeated runs were approximately:

- `Chrony SRC_SelectSource`: 3.14-3.42 µs/op;
- `TT_Evaluate`: 0.84-0.91 µs/op;
- ratio `TT_Evaluate / SRC_SelectSource`: about 0.265x.

This is well below the required 1.05x upper bound. A separate microbenchmark
in `tests/time_trust/time_trust_bench.c` compares the full API with a minimal
qsort/median stub and is useful for profiling component internals; that stub is
not the representative existing Chrony evaluation path.

## Files

- `time_trust.h`: public C ABI and configuration/result types.
- `time_trust.c`: fixed-state evaluator, consensus, anchor and certificate
  window logic.
- `tests/time_trust/time_trust_checks.c`: scenario and concurrency checks.
- `tests/time_trust/time_trust_main.c`: standalone test entry point.
- `tests/time_trust/time_trust_demo.c`: executable four-scenario demo.
- `tests/time_trust/time_trust_bench.c`: standalone microbenchmark.
- `tests/time_trust/chrony_reference_bench.c`: Chrony `SRC_SelectSource`
  comparison harness.
- `tests/time_trust/run_chrony_bench.sh`: reproducible Chrony benchmark script.
- `tests/time_trust/Makefile`: standalone build and sanitizer targets.
- `test/unit/time_trust_checks.c`: Chrony unit-test wrapper.
- `Makefile.in`: builds `time_trust.o` as part of `chronyd`.
