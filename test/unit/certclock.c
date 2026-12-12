/*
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
 */

#include <config.h>
#include "test.h"

#include <certtime.h>
#include <util.h>

#if defined(__has_include)
#if __has_include(<threads.h>)
#include <threads.h>
#define HAVE_C11_THREADS 1
#endif
#endif

#ifdef HAVE_C11_THREADS
#define THREADS 8
#define ITERATIONS 20000
#endif

static void
set_time(struct timespec *ts, double seconds)
{
  UTI_DoubleToTimespec(seconds, ts);
}

static void
test_certificate_boundaries(void)
{
  struct timespec wall;
  CERTTIME_Snapshot snapshot;
  double uncertainty;

  CERTTIME_Reset();
  set_time(&wall, 1000.0);
  CERTTIME_Update(&wall, 10.0, 1, 0.025, 1.0e-7, 1);

  CERTTIME_GetSnapshot(&wall, 10.0, &snapshot);
  TEST_CHECK(snapshot.state == CERTTIME_TRUSTED);
  TEST_CHECK(snapshot.synchronised);
  TEST_CHECK(snapshot.usable);
  TEST_CHECK(snapshot.source == 1);
  TEST_CHECK(fabs(snapshot.error - 0.025) < 1e-9);

  TEST_CHECK(CERTTIME_IsCertificateValid(&wall, 10.0, 900, 1100, NULL));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 10.0, 900, 999, NULL));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 10.0, 900, 1000, NULL));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 10.0, 1000, 1100, NULL));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 10.0, 1001, 1100, NULL));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 10.0, 1100, 900, NULL));
  TEST_CHECK(CERTTIME_IsCertificateValid(&wall, 10.0, 0, 1100, NULL));
  uncertainty = 0.0;
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 10.0, (time_t)-1, 1100,
                                          &uncertainty));
  TEST_CHECK(isinf(uncertainty));

  CERTTIME_Update(&wall, 20.0, 1, CERTTIME_MAX_ERROR + 0.001, 1.0e-7, 1);
  CERTTIME_GetSnapshot(&wall, 20.0, &snapshot);
  TEST_CHECK(snapshot.state == CERTTIME_UNTRUSTED);
  TEST_CHECK(!CERTTIME_IsUsable(&wall, 20.0));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 20.0, 900, 1100, NULL));

  CERTTIME_Update(&wall, 30.0, 1, NAN, NAN, 1);
  TEST_CHECK(!CERTTIME_IsUsable(&wall, 30.0));
}

static void
test_bootstrap(void)
{
  struct timespec wall;
  CERTTIME_Snapshot snapshot;

  CERTTIME_Reset();
  set_time(&wall, 1000.0);
  CERTTIME_GetSnapshot(&wall, 1.0, &snapshot);
  TEST_CHECK(snapshot.state == CERTTIME_BOOTSTRAP);
  TEST_CHECK(snapshot.usable);
  TEST_CHECK(CERTTIME_IsCertificateValid(&wall, 1.0, 900, 1100, NULL));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 1.0, 900, 999, NULL));

  set_time(&wall, 1000.0 + CERTTIME_BOOTSTRAP_MAX_AGE + 1.0);
  CERTTIME_GetSnapshot(&wall, CERTTIME_BOOTSTRAP_MAX_AGE + 2.0, &snapshot);
  TEST_CHECK(snapshot.state == CERTTIME_UNTRUSTED);
  TEST_CHECK(!snapshot.usable);
}

static void
test_failover_and_steps(void)
{
  struct timespec wall;
  CERTTIME_Snapshot snapshot;

  CERTTIME_Reset();
  set_time(&wall, 2000.0);
  CERTTIME_Update(&wall, 100.0, 1, 0.010, 1.0e-7, 1);
  TEST_CHECK(CERTTIME_IsCertificateValid(&wall, 100.0, 1900, 2100, NULL));

  set_time(&wall, 2050.0);
  CERTTIME_SetUnsynchronised(&wall, 150.0);
  CERTTIME_GetSnapshot(&wall, 150.0, &snapshot);
  TEST_CHECK(snapshot.state == CERTTIME_DEGRADED);
  TEST_CHECK(snapshot.usable);
  TEST_CHECK(!snapshot.synchronised);
  TEST_CHECK(CERTTIME_IsCertificateValid(&wall, 150.0, 1900, 2100, NULL));

  set_time(&wall, 2100.0);
  TEST_CHECK(CERTTIME_IsUsable(&wall, 60000.0) == 0);
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 60000.0, 1900, 2100, NULL));

  set_time(&wall, 2060.0);
  CERTTIME_Update(&wall, 160.0, 1, 0.005, 1.0e-7, 2);
  CERTTIME_GetSnapshot(&wall, 160.0, &snapshot);
  TEST_CHECK(snapshot.state == CERTTIME_TRUSTED);
  TEST_CHECK(snapshot.source == 2);

  CERTTIME_NotifyUnknownStep();
  TEST_CHECK(!CERTTIME_IsUsable(&wall, 160.0));
  TEST_CHECK(!CERTTIME_IsCertificateValid(&wall, 160.0, 1900, 2100, NULL));

  CERTTIME_Update(&wall, 170.0, 1, 0.005, 1.0e-7, 2);
  TEST_CHECK(CERTTIME_IsUsable(&wall, 170.0));
}

static void
test_seven_days(void)
{
  struct timespec wall;
  CERTTIME_Snapshot snapshot;
  double true_time, local_time, elapsed, actual_error, worst_error;
  int i;

  CERTTIME_Reset();
  true_time = local_time = 1000000.0;
  worst_error = 0.0;

  for (i = 0; i <= 7 * 86400 / 64; i++) {
    if (i > 0) {
      elapsed = 64.0;
      true_time += elapsed;
      local_time += elapsed * (1.0 + 2.0e-6);
    }

    /* A new reference sample corrects the accumulated oscillator error.
       The remaining measurement error is bounded by the reported error. */
    actual_error = 0.004 + (i % 5) * 0.001;
    local_time = true_time + ((i % 2) ? actual_error : -actual_error);

    set_time(&wall, local_time);
    CERTTIME_Update(&wall, i * 64.0, 1, 0.010, 2.0e-6, 1);
    CERTTIME_GetSnapshot(&wall, i * 64.0, &snapshot);

    TEST_CHECK(snapshot.usable);
    TEST_CHECK(snapshot.error <= CERTTIME_MAX_ERROR);
    TEST_CHECK(snapshot.error >= fabs(local_time - true_time));
    TEST_CHECK(CERTTIME_IsCertificateValid(&wall, i * 64.0,
                                           (time_t)(true_time - 3600),
                                           (time_t)(true_time + 3600), NULL));
    worst_error = MAX(worst_error, fabs(local_time - true_time));
  }

  TEST_CHECK(worst_error <= CERTTIME_MAX_ERROR);
}

#ifdef HAVE_C11_THREADS
struct thread_arg {
  int id;
  int writer;
};

static int
run_thread(void *anything)
{
  struct thread_arg *arg = anything;
  struct timespec wall;
  CERTTIME_Snapshot snapshot;
  int i;

  for (i = 0; i < ITERATIONS; i++) {
    if (arg->writer) {
      set_time(&wall, 3000.0 + arg->id * 0.001 + i * 1e-6);
      CERTTIME_Update(&wall, 1000.0 + i * 1e-6, 1,
                      0.001 + (i % 40) * 0.001, 1.0e-7, arg->id + 1);
    } else {
      set_time(&wall, 3000.0);
      CERTTIME_GetSnapshot(&wall, 1000.0 + i * 1e-6, &snapshot);
      if (snapshot.error < 0.0 || snapshot.state > CERTTIME_UNTRUSTED)
        return 1;
      CERTTIME_IsCertificateValid(&wall, 1000.0 + i * 1e-6, 2000, 4000, NULL);
    }
  }

  return 0;
}

static void
test_concurrent_access(void)
{
  struct thread_arg args[THREADS];
  thrd_t threads[THREADS];
  struct timespec wall;
  int result;
  int i;

  CERTTIME_Reset();
  for (i = 0; i < THREADS; i++) {
    args[i].id = i;
    args[i].writer = i < THREADS / 2;
    TEST_CHECK(thrd_create(&threads[i], run_thread, &args[i]) == thrd_success);
  }

  for (i = 0; i < THREADS; i++) {
    TEST_CHECK(thrd_join(threads[i], &result) == thrd_success);
    TEST_CHECK(result == 0);
  }

  set_time(&wall, 4000.0);
  CERTTIME_Update(&wall, 2000.0, 1, 0.005, 1.0e-7, 1);
  TEST_CHECK(CERTTIME_IsUsable(&wall, 2000.0));
}
#endif

static void
test_update_overhead(void)
{
  struct timespec wall, start, end;
  double elapsed;
  int i;

  CERTTIME_Reset();
  set_time(&wall, 5000.0);
  clock_gettime(CLOCK_MONOTONIC, &start);

  for (i = 0; i < 1000000; i++)
    CERTTIME_Update(&wall, 3000.0 + i * 1e-6, 1, 0.010, 1.0e-7, 1);

  clock_gettime(CLOCK_MONOTONIC, &end);
  elapsed = UTI_DiffTimespecsToDouble(&end, &start);

  /* The update path is constant-time and must not add a measurable
     load to the synchronization loop. */
  TEST_CHECK(elapsed < 2.0);
  TEST_CHECK(CERTTIME_IsCertificateValid(&wall, 3000.0 + 999999 * 1e-6,
                                         4900, 5100, NULL));
}

void
test_unit(void)
{
  test_certificate_boundaries();
  test_bootstrap();
  test_failover_and_steps();
  test_seven_days();
#ifdef HAVE_C11_THREADS
  test_concurrent_access();
#endif
  test_update_overhead();
}
