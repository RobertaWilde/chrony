/*
 * time_trust.c - Implementation of the bounded time-source trust evaluator.
 *
 * See time_trust.h for the security and threading contract.
 */

#define _POSIX_C_SOURCE 200809L

#include "time_trust.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define TT_SEC_NS UINT64_C(1000000000)
#define TT_DAY_NS (UINT64_C(86400) * TT_SEC_NS)
#define TT_MAX_DURATION_NS (UINT64_C(100) * TT_DAY_NS)

#define TT_KNOWN_SOURCE_FLAGS \
    (TT_SOURCE_TRUSTED | TT_SOURCE_AUTHENTICATED | TT_SOURCE_LOCAL_REFERENCE)
#define TT_KNOWN_SAMPLE_FLAGS (TT_SAMPLE_EXPLICIT_STEP)

typedef struct {
    uint32_t occupied;
    uint32_t id;
    uint32_t flags;
    uint64_t max_uncertainty_ns;
    uint64_t jump_tolerance_ns;
    uint64_t anomaly_count;
    uint64_t submit_count;

    TT_Sample sample;
    TT_Sample good_sample;

    int has_sample;
    int has_good;
    int has_previous;
    int latest_suspicious;

    int64_t previous_wall_ns;
    uint64_t previous_monotonic_ns;
} TT_SourceState;

struct TT_Context {
    pthread_mutex_t lock;
    TT_Config config;
    TT_SourceState sources[TT_HARD_MAX_SOURCES];
    uint32_t source_count;
    uint64_t evaluations;
    uint64_t submissions;
    uint64_t rejected_inputs;

    int anchor_valid;
    TT_Anchor anchor;
};

typedef struct {
    uint32_t slot;
    uint32_t id;
    uint32_t flags;
    uint32_t warning_mask;
    int64_t time_ns;
    uint64_t uncertainty_ns;
    uint64_t weight;
} TT_Candidate;

void
TT_ConfigInit(TT_Config *config)
{
    if (!config)
        return;

    memset(config, 0, sizeof(*config));
    config->size = (uint32_t)sizeof(*config);
    config->max_sources = TT_DEFAULT_MAX_SOURCES;
    config->single_source_policy = TT_SINGLE_POLICY_TRUSTED_ONLY;
    config->sample_max_age_ns = UINT64_C(1800) * TT_SEC_NS;
    config->agreement_span_ns = TT_SEC_NS;
    config->jump_tolerance_ns = UINT64_C(2) * TT_SEC_NS;
    config->max_uncertainty_ns = UINT64_C(3600) * TT_SEC_NS;
    config->anchor_max_age_ns = UINT64_C(3600) * TT_SEC_NS;
    config->anchor_tolerance_ns = UINT64_C(10) * TT_SEC_NS;
    config->min_cluster_sources = 2;
    config->quorum_permille = 501;
}

void
TT_SourceConfigInit(TT_SourceConfig *config)
{
    if (!config)
        return;

    memset(config, 0, sizeof(*config));
    config->size = (uint32_t)sizeof(*config);
}

void
TT_SampleInit(TT_Sample *sample, uint32_t source_id, int64_t wall_ns,
               uint64_t monotonic_ns)
{
    if (!sample)
        return;

    memset(sample, 0, sizeof(*sample));
    sample->size = (uint32_t)sizeof(*sample);
    sample->source_id = source_id;
    sample->wall_ns = wall_ns;
    sample->monotonic_ns = monotonic_ns;
    sample->quality_permille = 1000;
}

uint64_t
TT_NowMonotonicNs(void)
{
    struct timespec now;

    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0)
        return 0;

    return (uint64_t)now.tv_sec * TT_SEC_NS + (uint64_t)now.tv_nsec;
}

static int
config_is_valid(const TT_Config *config)
{
    if (!config || config->size != (uint32_t)sizeof(*config))
        return 0;
    if (config->max_sources < 1 || config->max_sources > TT_HARD_MAX_SOURCES)
        return 0;
    if (config->single_source_policy > TT_SINGLE_POLICY_ANY_FRESH)
        return 0;
    if (config->sample_max_age_ns == 0 ||
        config->sample_max_age_ns > TT_MAX_DURATION_NS)
        return 0;
    if (config->agreement_span_ns > (uint64_t)INT64_MAX ||
        config->jump_tolerance_ns > TT_MAX_DURATION_NS ||
        config->max_uncertainty_ns > TT_MAX_DURATION_NS ||
        config->anchor_max_age_ns == 0 ||
        config->anchor_max_age_ns > TT_MAX_DURATION_NS ||
        config->anchor_tolerance_ns > TT_MAX_DURATION_NS)
        return 0;
    if (config->min_cluster_sources < 1 ||
        config->min_cluster_sources > TT_HARD_MAX_SOURCES)
        return 0;
    if (config->quorum_permille < 1 || config->quorum_permille > 1000)
        return 0;

    return 1;
}

TT_Status
TT_Create(const TT_Config *config, TT_Context **context_out)
{
    TT_Config effective_config;
    TT_Context *context;

    if (!context_out)
        return TT_E_INVALID_ARG;

    if (config) {
        if (!config_is_valid(config))
            return TT_E_INVALID_ARG;
        effective_config = *config;
    } else {
        TT_ConfigInit(&effective_config);
    }

    context = calloc(1, sizeof(*context));
    if (!context)
        return TT_E_NO_MEMORY;

    if (pthread_mutex_init(&context->lock, NULL) != 0) {
        free(context);
        return TT_E_LOCK;
    }

    context->config = effective_config;
    *context_out = context;

    return TT_OK;
}

void
TT_Destroy(TT_Context *context)
{
    if (!context)
        return;

    pthread_mutex_destroy(&context->lock);
    free(context);
}

static int
find_source_locked(const TT_Context *context, uint32_t source_id)
{
    uint32_t i;

    for (i = 0; i < TT_HARD_MAX_SOURCES; i++) {
        if (context->sources[i].occupied &&
            context->sources[i].id == source_id)
            return (int)i;
    }

    return -1;
}

TT_Status
TT_AddSource(TT_Context *context, uint32_t source_id,
             const TT_SourceConfig *source_config)
{
    TT_SourceState *source;
    uint32_t flags = 0;
    uint64_t max_uncertainty;
    uint64_t jump_tolerance;
    uint32_t i;

    if (!context)
        return TT_E_INVALID_ARG;
    if (source_config && source_config->size != (uint32_t)sizeof(*source_config))
        return TT_E_INVALID_ARG;
    if (source_config && (source_config->flags & ~TT_KNOWN_SOURCE_FLAGS))
        return TT_E_INVALID_ARG;
    if (source_config &&
        ((source_config->max_uncertainty_ns != 0 &&
          source_config->max_uncertainty_ns > TT_MAX_DURATION_NS) ||
         (source_config->jump_tolerance_ns != 0 &&
          source_config->jump_tolerance_ns > TT_MAX_DURATION_NS)))
        return TT_E_INVALID_ARG;

    if (source_config)
        flags = source_config->flags;

    pthread_mutex_lock(&context->lock);

    if (find_source_locked(context, source_id) >= 0) {
        pthread_mutex_unlock(&context->lock);
        return TT_E_DUPLICATE_SOURCE;
    }
    if (context->source_count >= context->config.max_sources) {
        pthread_mutex_unlock(&context->lock);
        return TT_E_CAPACITY;
    }

    for (i = 0; i < TT_HARD_MAX_SOURCES; i++) {
        if (!context->sources[i].occupied)
            break;
    }
    if (i == TT_HARD_MAX_SOURCES) {
        pthread_mutex_unlock(&context->lock);
        return TT_E_CAPACITY;
    }

    max_uncertainty = context->config.max_uncertainty_ns;
    jump_tolerance = context->config.jump_tolerance_ns;
    if (source_config) {
        if (source_config->max_uncertainty_ns != 0)
            max_uncertainty = source_config->max_uncertainty_ns;
        if (source_config->jump_tolerance_ns != 0)
            jump_tolerance = source_config->jump_tolerance_ns;
    }

    source = &context->sources[i];
    memset(source, 0, sizeof(*source));
    source->occupied = 1;
    source->id = source_id;
    source->flags = flags;
    source->max_uncertainty_ns = max_uncertainty;
    source->jump_tolerance_ns = jump_tolerance;
    context->source_count++;

    pthread_mutex_unlock(&context->lock);
    return TT_OK;
}

TT_Status
TT_RemoveSource(TT_Context *context, uint32_t source_id)
{
    int index;

    if (!context)
        return TT_E_INVALID_ARG;

    pthread_mutex_lock(&context->lock);
    index = find_source_locked(context, source_id);
    if (index < 0) {
        pthread_mutex_unlock(&context->lock);
        return TT_E_UNKNOWN_SOURCE;
    }

    memset(&context->sources[index], 0, sizeof(context->sources[index]));
    context->source_count--;

    pthread_mutex_unlock(&context->lock);
    return TT_OK;
}

TT_Status
TT_ResetSource(TT_Context *context, uint32_t source_id)
{
    TT_SourceState *source;
    uint32_t id;
    uint32_t flags;
    uint64_t max_uncertainty;
    uint64_t jump_tolerance;
    int index;

    if (!context)
        return TT_E_INVALID_ARG;

    pthread_mutex_lock(&context->lock);
    index = find_source_locked(context, source_id);
    if (index < 0) {
        pthread_mutex_unlock(&context->lock);
        return TT_E_UNKNOWN_SOURCE;
    }

    source = &context->sources[index];
    id = source->id;
    flags = source->flags;
    max_uncertainty = source->max_uncertainty_ns;
    jump_tolerance = source->jump_tolerance_ns;

    memset(source, 0, sizeof(*source));
    source->occupied = 1;
    source->id = id;
    source->flags = flags;
    source->max_uncertainty_ns = max_uncertainty;
    source->jump_tolerance_ns = jump_tolerance;

    pthread_mutex_unlock(&context->lock);
    return TT_OK;
}

uint32_t
TT_GetSourceCount(TT_Context *context)
{
    uint32_t count;

    if (!context)
        return 0;

    pthread_mutex_lock(&context->lock);
    count = context->source_count;
    pthread_mutex_unlock(&context->lock);
    return count;
}

TT_Status
TT_GetStats(TT_Context *context, TT_Stats *stats)
{
    if (!context || !stats)
        return TT_E_INVALID_ARG;

    pthread_mutex_lock(&context->lock);
    memset(stats, 0, sizeof(*stats));
    stats->size = (uint32_t)sizeof(*stats);
    stats->source_count = context->source_count;
    stats->max_sources = context->config.max_sources;
    stats->evaluations = context->evaluations;
    stats->submissions = context->submissions;
    stats->rejected_inputs = context->rejected_inputs;
    stats->anchor_valid = (uint32_t)context->anchor_valid;
    pthread_mutex_unlock(&context->lock);

    return TT_OK;
}

TT_Status
TT_SetAnchor(TT_Context *context, const TT_Anchor *anchor)
{
    if (!context || !anchor)
        return TT_E_INVALID_ARG;
    if (anchor->wall_ns < TT_MIN_VALID_WALL_NS ||
        anchor->wall_ns > TT_MAX_VALID_WALL_NS)
        return TT_E_RANGE;

    pthread_mutex_lock(&context->lock);
    context->anchor = *anchor;
    context->anchor_valid = 1;
    pthread_mutex_unlock(&context->lock);

    return TT_OK;
}

TT_Status
TT_ClearAnchor(TT_Context *context)
{
    if (!context)
        return TT_E_INVALID_ARG;

    pthread_mutex_lock(&context->lock);
    memset(&context->anchor, 0, sizeof(context->anchor));
    context->anchor_valid = 0;
    pthread_mutex_unlock(&context->lock);

    return TT_OK;
}

static uint64_t
add_clamped_u64(uint64_t left, uint64_t right)
{
    if (right > UINT64_MAX - left)
        return UINT64_MAX;
    return left + right;
}

static int
jump_discrepancy_exceeds(int64_t wall_delta_ns, uint64_t monotonic_delta_ns,
                          uint64_t tolerance_ns)
{
    if (wall_delta_ns >= 0) {
        uint64_t wall_delta = (uint64_t)wall_delta_ns;

        if (wall_delta >= monotonic_delta_ns)
            return wall_delta - monotonic_delta_ns > tolerance_ns;
        return monotonic_delta_ns - wall_delta > tolerance_ns;
    }

    return add_clamped_u64((uint64_t)(-wall_delta_ns),
                           monotonic_delta_ns) > tolerance_ns;
}

TT_Status
TT_SubmitSample(TT_Context *context, const TT_Sample *sample)
{
    TT_SourceState *source;
    uint64_t uncertainty_limit;
    uint64_t jump_tolerance;
    uint64_t threshold;
    int64_t wall_delta;
    uint64_t monotonic_delta;
    int index;
    int suspicious = 0;

    if (!context || !sample)
        return TT_E_INVALID_ARG;
    if (sample->size != (uint32_t)sizeof(*sample))
        return TT_E_INVALID_ARG;
    if (sample->wall_ns < TT_MIN_VALID_WALL_NS ||
        sample->wall_ns > TT_MAX_VALID_WALL_NS)
        return TT_E_RANGE;
    if (sample->quality_permille > 1000)
        return TT_E_RANGE;
    if (sample->flags & ~TT_KNOWN_SAMPLE_FLAGS)
        return TT_E_INVALID_ARG;

    pthread_mutex_lock(&context->lock);

    index = find_source_locked(context, sample->source_id);
    if (index < 0) {
        pthread_mutex_unlock(&context->lock);
        return TT_E_UNKNOWN_SOURCE;
    }

    source = &context->sources[index];
    uncertainty_limit = source->max_uncertainty_ns;
    if (sample->uncertainty_ns > uncertainty_limit) {
        context->rejected_inputs++;
        pthread_mutex_unlock(&context->lock);
        return TT_E_RANGE;
    }

    context->submissions++;

    if (source->has_previous &&
        !(sample->flags & TT_SAMPLE_EXPLICIT_STEP)) {
        wall_delta = sample->wall_ns - source->previous_wall_ns;
        if (sample->monotonic_ns >= source->previous_monotonic_ns) {
            monotonic_delta = sample->monotonic_ns -
                              source->previous_monotonic_ns;
        } else {
            monotonic_delta = 0;
        }
        jump_tolerance = source->jump_tolerance_ns;
        threshold = add_clamped_u64(jump_tolerance, sample->uncertainty_ns);
        if (jump_discrepancy_exceeds(wall_delta, monotonic_delta, threshold)) {
            suspicious = 1;
            source->anomaly_count++;
        }
    }

    source->previous_wall_ns = source->sample.wall_ns;
    source->previous_monotonic_ns = source->sample.monotonic_ns;
    source->has_previous = source->has_sample;

    source->sample = *sample;
    source->has_sample = 1;
    source->latest_suspicious = suspicious;
    source->submit_count++;

    /* Keep the last observation that passed the local progression check so
     * that a single abrupt forged jump does not erase the source's usable
     * state.  Consensus and anchor checks still reject coordinated outliers. */
    if (!suspicious || (sample->flags & TT_SAMPLE_EXPLICIT_STEP) ||
        !source->has_good) {
        source->good_sample = *sample;
        source->has_good = 1;
    }

    pthread_mutex_unlock(&context->lock);
    return TT_OK;
}

static int
compare_candidates(const void *left, const void *right)
{
    const TT_Candidate *a = left;
    const TT_Candidate *b = right;

    if (a->time_ns < b->time_ns)
        return -1;
    if (a->time_ns > b->time_ns)
        return 1;
    if (a->id < b->id)
        return -1;
    if (a->id > b->id)
        return 1;
    return 0;
}

static uint64_t
candidate_weight(const TT_SourceState *source, const TT_Sample *sample)
{
    uint64_t weight = 1000;

    if (source->flags & TT_SOURCE_TRUSTED)
        weight += 5000;
    if (source->flags & TT_SOURCE_AUTHENTICATED)
        weight += 2000;
    if (source->flags & TT_SOURCE_LOCAL_REFERENCE)
        weight += 4000;
    weight += sample->quality_permille;
    if (sample->uncertainty_ns < TT_SEC_NS)
        weight += 500;

    return weight;
}

static void
emit_trusted_cluster(TT_Context *context, TT_Result *result,
                     const TT_Candidate *candidates, uint32_t start,
                     uint32_t length, uint64_t now_monotonic_ns,
                     uint32_t warnings, uint32_t fresh_count)
{
    uint64_t total_weight = 0;
    uint64_t accumulated_weight = 0;
    uint64_t max_uncertainty = 0;
    int64_t minimum_time = candidates[start].time_ns;
    int64_t maximum_time = candidates[start].time_ns;
    int64_t chosen_time;
    uint32_t i;

    for (i = 0; i < length; i++) {
        const TT_Candidate *candidate = &candidates[start + i];

        total_weight += candidate->weight;
        if (candidate->uncertainty_ns > max_uncertainty)
            max_uncertainty = candidate->uncertainty_ns;
        if (candidate->time_ns < minimum_time)
            minimum_time = candidate->time_ns;
        if (candidate->time_ns > maximum_time)
            maximum_time = candidate->time_ns;
    }

    chosen_time = candidates[start].time_ns;
    for (i = 0; i < length; i++) {
        accumulated_weight += candidates[start + i].weight;
        if (accumulated_weight * 2 >= total_weight) {
            chosen_time = candidates[start + i].time_ns;
            break;
        }
    }

    result->verdict = TT_VERDICT_TRUSTED;
    result->reason_mask = TT_REASON_OK | warnings;
    result->time_ns = chosen_time;
    result->uncertainty_ns =
        add_clamped_u64(max_uncertainty, (uint64_t)(maximum_time - minimum_time));
    result->used_count = length;
    result->trusted_count = length;
    result->confidence_permille =
        fresh_count ? (uint32_t)(1000ULL * length / fresh_count) : 1000u;

    for (i = 0; i < length && result->trusted_count <= TT_HARD_MAX_SOURCES; i++)
        result->trusted_ids[i] = candidates[start + i].id;

    context->anchor_valid = 1;
    context->anchor.wall_ns = chosen_time;
    context->anchor.monotonic_ns = now_monotonic_ns;
    context->anchor.uncertainty_ns = result->uncertainty_ns;
}

static int
emit_anchor_fallback(TT_Context *context, TT_Result *result,
                     uint64_t now_monotonic_ns, uint32_t warnings,
                     uint32_t missing_reason)
{
    uint64_t age;

    result->verdict = TT_VERDICT_FAIL_CLOSED;
    result->reason_mask = warnings | missing_reason | TT_REASON_ANCHOR_FALLBACK;
    result->time_ns = 0;
    result->uncertainty_ns = 0;

    if (!context->anchor_valid || context->anchor.monotonic_ns > now_monotonic_ns)
        return 0;

    age = now_monotonic_ns - context->anchor.monotonic_ns;
    if (age > context->config.anchor_max_age_ns) {
        result->reason_mask |= TT_REASON_NO_FRESH_SAMPLE;
        return 0;
    }

    result->verdict = TT_VERDICT_DEGRADED;
    result->time_ns = context->anchor.wall_ns + (int64_t)age;
    result->uncertainty_ns =
        add_clamped_u64(context->anchor.uncertainty_ns, age / 1000000ULL);
    result->confidence_permille = 500;
    return 1;
}

TT_Status
TT_Evaluate(TT_Context *context, uint64_t now_monotonic_ns, TT_Result *result)
{
    TT_Config *config;
    TT_Result local_result;
    TT_Candidate raw_candidates[TT_HARD_MAX_SOURCES];
    TT_Candidate candidates[TT_HARD_MAX_SOURCES];
    uint64_t now;
    uint32_t raw_count = 0;
    uint32_t candidate_count = 0;
    uint32_t stale_count = 0;
    uint32_t jump_count = 0;
    uint32_t anchor_rejected_count = 0;
    uint32_t warning_mask = 0;
    uint32_t best_start = 0;
    uint32_t best_length = 0;
    uint64_t best_weight = 0;
    int64_t best_span = 0;
    uint32_t i;
    int accepted = 0;
    uint32_t missing_reason = 0;

    if (!context || !result)
        return TT_E_INVALID_ARG;

    now = (now_monotonic_ns == TT_NOW_AUTO) ? TT_NowMonotonicNs()
                                           : now_monotonic_ns;

    pthread_mutex_lock(&context->lock);
    config = &context->config;
    context->evaluations++;

    memset(&local_result, 0, sizeof(local_result));
    local_result.size = (uint32_t)sizeof(local_result);
    local_result.verdict = TT_VERDICT_FAIL_CLOSED;
    local_result.source_count = context->source_count;

    for (i = 0; i < TT_HARD_MAX_SOURCES; i++) {
        TT_SourceState *source = &context->sources[i];
        const TT_Sample *sample = &source->sample;
        TT_Candidate *candidate;
        uint32_t source_warnings = 0;
        uint64_t age;
        int64_t estimated_time;
        uint64_t uncertainty;

        if (!source->occupied)
            continue;
        if (source->has_sample)
            local_result.sample_count++;
        if (!source->has_sample)
            continue;

        /* A newly submitted jump is quarantined by using the last locally
         * accepted observation for this source. */
        if (source->latest_suspicious && source->has_good) {
            sample = &source->good_sample;
            source_warnings |= TT_REASON_JUMP;
            warning_mask |= TT_REASON_JUMP;
            jump_count++;
        }

        if (sample->monotonic_ns > now) {
            stale_count++;
            warning_mask |= TT_REASON_INVALID_TIMESTAMP;
            continue;
        }

        age = now - sample->monotonic_ns;
        if (age > config->sample_max_age_ns) {
            stale_count++;
            warning_mask |= TT_REASON_STALE;
            continue;
        }

        estimated_time = sample->wall_ns + (int64_t)age;
        uncertainty = add_clamped_u64(sample->uncertainty_ns,
                                      age / 1000000ULL);

        if (context->anchor_valid) {
            uint64_t anchor_age;

            if (now >= context->anchor.monotonic_ns)
                anchor_age = now - context->anchor.monotonic_ns;
            else
                anchor_age = UINT64_MAX;

            if (anchor_age <= config->anchor_max_age_ns) {
                int64_t expected_time =
                    context->anchor.wall_ns + (int64_t)anchor_age;
                int64_t delta = estimated_time - expected_time;
                uint64_t absolute_delta = delta < 0
                    ? (uint64_t)(-delta) : (uint64_t)delta;
                uint64_t tolerance =
                    add_clamped_u64(config->anchor_tolerance_ns, uncertainty);

                if (absolute_delta > tolerance) {
                    source_warnings |= TT_REASON_ANCHOR_MISMATCH;
                    warning_mask |= TT_REASON_ANCHOR_MISMATCH;
                }
            }
        }

        candidate = &raw_candidates[raw_count++];
        candidate->slot = i;
        candidate->id = source->id;
        candidate->flags = source->flags;
        candidate->warning_mask = source_warnings;
        candidate->time_ns = estimated_time;
        candidate->uncertainty_ns = uncertainty;
        candidate->weight = candidate_weight(source, sample);
    }

    local_result.stale_count = stale_count;
    local_result.fresh_count = raw_count;

    for (i = 0; i < raw_count; i++) {
        if (raw_candidates[i].warning_mask & TT_REASON_ANCHOR_MISMATCH) {
            anchor_rejected_count++;
        } else {
            candidates[candidate_count++] = raw_candidates[i];
        }
    }

    qsort(candidates, candidate_count, sizeof(candidates[0]),
          compare_candidates);

    if (candidate_count > 0) {
        uint32_t right = 0;
        uint64_t window_weight = 0;

        for (uint32_t left = 0; left < candidate_count; left++) {
            uint32_t length;
            uint64_t weight;
            int64_t span;
            int better;

            while (right < candidate_count &&
                   candidates[right].time_ns - candidates[left].time_ns <=
                       (int64_t)config->agreement_span_ns) {
                window_weight += candidates[right].weight;
                right++;
            }

            length = right - left;
            weight = window_weight;
            span = candidates[right - 1].time_ns - candidates[left].time_ns;

            better = best_length == 0 || length > best_length ||
                     (length == best_length && weight > best_weight) ||
                     (length == best_length && weight == best_weight &&
                      span < best_span);
            if (better) {
                best_start = left;
                best_length = length;
                best_weight = weight;
                best_span = span;
            }

            window_weight -= candidates[left].weight;
        }

        local_result.conflict_count = candidate_count - best_length;
    }

    if (candidate_count == 0) {
        missing_reason = local_result.sample_count
            ? TT_REASON_NO_FRESH_SAMPLE : TT_REASON_NO_SOURCES;
    } else if (candidate_count == 1) {
        const TT_Candidate *candidate = &candidates[0];
        int allowed = 0;

        switch (config->single_source_policy) {
        case TT_SINGLE_POLICY_ANY_FRESH:
            allowed = 1;
            break;
        case TT_SINGLE_POLICY_AUTHENTICATED:
            allowed = (candidate->flags &
                       (TT_SOURCE_AUTHENTICATED | TT_SOURCE_TRUSTED |
                        TT_SOURCE_LOCAL_REFERENCE)) != 0;
            break;
        case TT_SINGLE_POLICY_TRUSTED_ONLY:
        default:
            allowed = (candidate->flags &
                       (TT_SOURCE_TRUSTED | TT_SOURCE_LOCAL_REFERENCE)) != 0;
            break;
        }

        if (allowed) {
            emit_trusted_cluster(context, &local_result, candidates, 0, 1,
                                 now, warning_mask, raw_count);
            accepted = 1;
        } else {
            missing_reason = TT_REASON_SINGLE_NOT_TRUSTED;
        }
    } else {
        uint64_t quorum_numerator = (uint64_t)config->quorum_permille *
                                     candidate_count;
        uint64_t quorum_denominator = 1000ULL * best_length;
        int has_quorum = best_length >= config->min_cluster_sources &&
                         quorum_numerator <= quorum_denominator;
        int trusted_cluster = 0;

        for (i = 0; i < best_length; i++) {
            if (candidates[best_start + i].flags &
                (TT_SOURCE_TRUSTED | TT_SOURCE_LOCAL_REFERENCE)) {
                trusted_cluster = 1;
                break;
            }
        }

        /* An explicit operator-trusted/local source can resolve an exact
         * split when no majority exists.  Anchor mismatch has already removed
         * sources inconsistent with the continuity anchor. */
        if (has_quorum || trusted_cluster) {
            emit_trusted_cluster(context, &local_result, candidates,
                                 best_start, best_length, now, warning_mask,
                                 raw_count);
            accepted = 1;
        } else {
            missing_reason = TT_REASON_NO_QUORUM;
        }
    }

    if (accepted) {
        if (candidate_count > best_length)
            local_result.reason_mask |= TT_REASON_CONFLICT_OUTLIER;
        local_result.rejected_count = anchor_rejected_count +
                                      (candidate_count - best_length) +
                                      jump_count;
    } else {
        if (candidate_count > 1 && best_length < candidate_count)
            warning_mask |= TT_REASON_CONFLICT_OUTLIER;

        emit_anchor_fallback(context, &local_result, now, warning_mask,
                             missing_reason);

        local_result.trusted_count = 0;
        local_result.used_count = 0;
        local_result.rejected_count = stale_count + raw_count + jump_count;
        local_result.conflict_count =
            candidate_count > best_length ? candidate_count - best_length : 0;
    }

    *result = local_result;
    pthread_mutex_unlock(&context->lock);

    return TT_OK;
}

TT_Status
TT_GetTrustedTime(TT_Context *context, uint64_t now_monotonic_ns,
                  int64_t *time_ns, TT_Verdict *verdict)
{
    TT_Result result;
    TT_Status status;

    status = TT_Evaluate(context, now_monotonic_ns, &result);
    if (status != TT_OK)
        return status;

    if (time_ns)
        *time_ns = result.time_ns;
    if (verdict)
        *verdict = result.verdict;

    return TT_OK;
}

TT_Status
TT_CheckCertWindow(TT_Context *context, uint64_t now_monotonic_ns,
                  const TT_CertWindow *window, uint64_t skew_ns,
                  int allow_degraded, TT_CertDecision *decision)
{
    TT_Result result;
    TT_Status status;
    uint64_t validation_time;
    uint64_t forward_time;
    uint64_t backward_time;

    if (!context || !window || !decision)
        return TT_E_INVALID_ARG;
    if (window->not_before_ns > window->not_after_ns)
        return TT_E_RANGE;
    if (window->not_before_ns < TT_MIN_VALID_WALL_NS ||
        window->not_after_ns > TT_MAX_VALID_WALL_NS ||
        skew_ns > TT_MAX_DURATION_NS)
        return TT_E_RANGE;

    status = TT_Evaluate(context, now_monotonic_ns, &result);
    if (status != TT_OK)
        return status;

    memset(decision, 0, sizeof(*decision));
    decision->size = (uint32_t)sizeof(*decision);
    decision->verdict = result.verdict;
    decision->reason_mask = result.reason_mask;
    decision->validation_time_ns = result.time_ns;
    decision->uncertainty_ns = result.uncertainty_ns;
    decision->accepted = 0;

    if (result.verdict != TT_VERDICT_TRUSTED &&
        !(allow_degraded && result.verdict == TT_VERDICT_DEGRADED))
        return TT_OK;

    validation_time = (uint64_t)result.time_ns;
    forward_time = add_clamped_u64(validation_time, skew_ns);
    backward_time = validation_time >= skew_ns ? validation_time - skew_ns : 0;

    if (forward_time < (uint64_t)window->not_before_ns) {
        decision->reason_mask |= TT_REASON_CERT_NOT_BEFORE;
        return TT_OK;
    }
    if (backward_time > (uint64_t)window->not_after_ns) {
        decision->reason_mask |= TT_REASON_CERT_EXPIRED;
        return TT_OK;
    }

    decision->accepted = 1;
    return TT_OK;
}

const char *
TT_StatusString(TT_Status status)
{
    switch (status) {
    case TT_OK:
        return "ok";
    case TT_E_INVALID_ARG:
        return "invalid argument";
    case TT_E_CAPACITY:
        return "source capacity exceeded";
    case TT_E_UNKNOWN_SOURCE:
        return "unknown source";
    case TT_E_DUPLICATE_SOURCE:
        return "duplicate source";
    case TT_E_NO_MEMORY:
        return "out of memory";
    case TT_E_LOCK:
        return "mutex initialization failed";
    case TT_E_RANGE:
        return "value out of range";
    }
    return "unknown status";
}

const char *
TT_VerdictString(TT_Verdict verdict)
{
    switch (verdict) {
    case TT_VERDICT_FAIL_CLOSED:
        return "fail-closed";
    case TT_VERDICT_DEGRADED:
        return "degraded anchor";
    case TT_VERDICT_TRUSTED:
        return "trusted";
    }
    return "unknown verdict";
}

const char *
TT_ReasonName(uint32_t reason_bit)
{
    switch (reason_bit) {
    case TT_REASON_OK:
        return "ok";
    case TT_REASON_NO_SOURCES:
        return "no sources";
    case TT_REASON_NO_FRESH_SAMPLE:
        return "no fresh sample";
    case TT_REASON_INVALID_TIMESTAMP:
        return "invalid timestamp";
    case TT_REASON_STALE:
        return "stale";
    case TT_REASON_JUMP:
        return "large jump";
    case TT_REASON_ANCHOR_MISMATCH:
        return "anchor mismatch";
    case TT_REASON_CONFLICT_OUTLIER:
        return "conflict outlier";
    case TT_REASON_NO_QUORUM:
        return "no quorum";
    case TT_REASON_SINGLE_NOT_TRUSTED:
        return "single source not trusted";
    case TT_REASON_ANCHOR_FALLBACK:
        return "anchor fallback";
    case TT_REASON_CAPACITY:
        return "capacity";
    case TT_REASON_INVALID_ARG:
        return "invalid argument";
    case TT_REASON_CERT_NOT_BEFORE:
        return "certificate not yet valid";
    case TT_REASON_CERT_EXPIRED:
        return "certificate expired";
    }
    return "unknown reason";
}
