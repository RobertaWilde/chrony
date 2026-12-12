/*
  chronyd/chronyc - Programs for keeping computer clocks accurate.

 **********************************************************************
 * Copyright (C) Miroslav Lichvar  2026
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of version 2 of the GNU General Public License as
 * published by the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along
 * with this program; if not, write to the Free Software Foundation, Inc.,
 * 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
 *
 **********************************************************************

  =======================================================================

  Trusted time for certificate validation

  */

#include "config.h"

#include "sysincl.h"

#include "certtime.h"

#include <pthread.h>

#include "util.h"

/* Minimum frequency uncertainty used while the reference is unavailable.
   This prevents a source outage from being treated as a perfect holdover. */
#define DEFAULT_DRIFT 1.0e-6

/* The clock starts in bootstrap mode, becomes trusted after a reference
   sample with a bounded error, falls back to degraded holdover when the
   source is lost, and becomes untrusted when the error bound is exceeded
   or the clock is stepped by an unknown amount. */
static struct {
  CERTTIME_State state;
  struct timespec anchor_wall;
  double anchor_mono;
  double anchor_error;
  double drift;
  uint32_t source;
  int synchronised;
  int ever_synchronised;
  int initialised;
  int bootstrap_started;
  double bootstrap_mono;
} clock_state;

static pthread_mutex_t clock_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ================================================== */

static void
reset_state(void)
{
  memset(&clock_state, 0, sizeof (clock_state));
  clock_state.state = CERTTIME_BOOTSTRAP;
  clock_state.initialised = 1;
}

/* ================================================== */

static void
reset_state_locked(void)
{
  if (!clock_state.initialised)
    reset_state();
}

/* ================================================== */

static double
get_elapsed(double mono)
{
  if (!clock_state.bootstrap_started || mono < clock_state.anchor_mono)
    return 0.0;

  return mono - clock_state.anchor_mono;
}

/* ================================================== */

static double
get_error_locked(double mono)
{
  double elapsed, drift;

  reset_state_locked();

  if (clock_state.state == CERTTIME_BOOTSTRAP) {
    elapsed = clock_state.bootstrap_started ? mono - clock_state.bootstrap_mono : 0.0;
    if (elapsed < 0.0)
      elapsed = 0.0;
    if (elapsed > CERTTIME_BOOTSTRAP_MAX_AGE) {
      clock_state.state = CERTTIME_UNTRUSTED;
      return INFINITY;
    }
    return 0.0;
  }

  if (clock_state.state == CERTTIME_UNTRUSTED)
    return INFINITY;

  elapsed = get_elapsed(mono);
  drift = MAX(clock_state.drift, DEFAULT_DRIFT);

  return clock_state.anchor_error + elapsed * drift;
}

/* ================================================== */

void
CERTTIME_Reset(void)
{
  pthread_mutex_lock(&clock_mutex);
  reset_state();
  pthread_mutex_unlock(&clock_mutex);
}

/* ================================================== */

void
CERTTIME_Update(struct timespec *wall, double mono, int synchronised,
                double max_error, double drift, uint32_t source)
{
  pthread_mutex_lock(&clock_mutex);
  reset_state_locked();

  if (synchronised) {
    if (!isfinite(max_error) || max_error < 0.0)
      max_error = INFINITY;
    if (!isfinite(drift) || drift < 0.0)
      drift = 0.0;

    clock_state.anchor_wall = *wall;
    clock_state.anchor_mono = mono;
    clock_state.anchor_error = max_error;
    clock_state.drift = drift;
    clock_state.source = source;
    clock_state.synchronised = 1;
    clock_state.ever_synchronised = 1;
    clock_state.bootstrap_started = 1;
    clock_state.state = clock_state.anchor_error <= CERTTIME_MAX_ERROR ?
                        CERTTIME_TRUSTED : CERTTIME_DEGRADED;
  } else {
    if (clock_state.ever_synchronised) {
      clock_state.anchor_wall = *wall;
      clock_state.anchor_mono = mono;
      clock_state.synchronised = 0;
      clock_state.state = CERTTIME_DEGRADED;
    } else if (!clock_state.bootstrap_started) {
      clock_state.anchor_wall = *wall;
      clock_state.anchor_mono = mono;
      clock_state.bootstrap_mono = mono;
      clock_state.bootstrap_started = 1;
      clock_state.state = CERTTIME_BOOTSTRAP;
    }
  }

  pthread_mutex_unlock(&clock_mutex);
}

/* ================================================== */

void
CERTTIME_SetUnsynchronised(struct timespec *wall, double mono)
{
  pthread_mutex_lock(&clock_mutex);
  reset_state_locked();

  if (clock_state.ever_synchronised) {
    clock_state.anchor_wall = *wall;
    clock_state.anchor_mono = mono;
    clock_state.synchronised = 0;
    clock_state.state = CERTTIME_DEGRADED;
  } else {
    clock_state.anchor_wall = *wall;
    clock_state.anchor_mono = mono;
    clock_state.bootstrap_mono = mono;
    clock_state.bootstrap_started = 1;
    clock_state.state = CERTTIME_BOOTSTRAP;
  }

  pthread_mutex_unlock(&clock_mutex);
}

/* ================================================== */

void
CERTTIME_NotifyUnknownStep(void)
{
  pthread_mutex_lock(&clock_mutex);
  reset_state_locked();

  if (clock_state.ever_synchronised) {
    clock_state.synchronised = 0;
    clock_state.state = CERTTIME_UNTRUSTED;
  }

  pthread_mutex_unlock(&clock_mutex);
}

/* ================================================== */

void
CERTTIME_GetSnapshot(struct timespec *wall, double mono, CERTTIME_Snapshot *snapshot)
{
  double error;

  pthread_mutex_lock(&clock_mutex);
  reset_state_locked();

  if (!clock_state.bootstrap_started) {
    clock_state.anchor_wall = *wall;
    clock_state.anchor_mono = mono;
    clock_state.bootstrap_mono = mono;
    clock_state.bootstrap_started = 1;
  }

  error = get_error_locked(mono);

  snapshot->time = *wall;
  snapshot->error = error;
  snapshot->usable = error <= CERTTIME_MAX_ERROR &&
                     clock_state.state != CERTTIME_UNTRUSTED;
  snapshot->synchronised = clock_state.synchronised;
  snapshot->state = snapshot->usable ? clock_state.state : CERTTIME_UNTRUSTED;
  snapshot->source = clock_state.source;

  pthread_mutex_unlock(&clock_mutex);
}

/* ================================================== */

int
CERTTIME_IsUsable(struct timespec *wall, double mono)
{
  CERTTIME_Snapshot snapshot;

  CERTTIME_GetSnapshot(wall, mono, &snapshot);
  return snapshot.usable;
}

/* ================================================== */

int
CERTTIME_IsCertificateValid(struct timespec *wall, double mono,
                            time_t not_before, time_t not_after,
                            double *uncertainty)
{
  CERTTIME_Snapshot snapshot;
  double now, earliest, latest;

  if (uncertainty)
    *uncertainty = INFINITY;

  if (not_before == (time_t)-1 || not_after == (time_t)-1 || not_after < not_before)
    return 0;

  CERTTIME_GetSnapshot(wall, mono, &snapshot);
  if (uncertainty)
    *uncertainty = snapshot.error;

  if (!snapshot.usable || snapshot.error > CERTTIME_MAX_ERROR)
    return 0;

  now = UTI_TimespecToDouble(&snapshot.time);
  earliest = now - snapshot.error;
  latest = now + snapshot.error;

  /* Both ends of the uncertainty interval must be inside the validity
     interval.  This is conservative at the boundaries and makes it
     impossible to accept a certificate which may already be expired. */
  return (double)not_before <= earliest && latest <= (double)not_after;
}
