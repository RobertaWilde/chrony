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

#ifndef GOT_CERTTIME_H
#define GOT_CERTTIME_H

#include "sysincl.h"

/* Maximum accepted uncertainty of the wall clock.  Certificates are
   validated against both ends of the uncertainty interval, so a
   certificate which is expired within this interval is rejected. */
#define CERTTIME_MAX_ERROR 0.050

/* Maximum time without a valid reference update before the initial
   clock (e.g. an RTC) is no longer considered usable for bootstrap. */
#define CERTTIME_BOOTSTRAP_MAX_AGE (7 * 86400.0)

typedef enum {
  CERTTIME_BOOTSTRAP,
  CERTTIME_TRUSTED,
  CERTTIME_DEGRADED,
  CERTTIME_UNTRUSTED,
} CERTTIME_State;

typedef struct {
  struct timespec time;
  double error;
  int usable;
  int synchronised;
  CERTTIME_State state;
  uint32_t source;
} CERTTIME_Snapshot;

/* All functions below are safe to call concurrently. */

/* Forget all state.  The next snapshot starts in bootstrap mode. */
extern void CERTTIME_Reset(void);

/* Update the clock estimate from a reference sample.

   wall is the current cooked wall time, mono is the monotonic time at
   which the sample was taken, max_error is the estimated maximum error
   of the wall clock, drift is the frequency uncertainty in seconds per
   second, and source identifies the selected time source. */
extern void CERTTIME_Update(struct timespec *wall, double mono, int synchronised,
                            double max_error, double drift, uint32_t source);

/* Notify the module that the selected source is no longer available.
   The last good estimate is kept for a bounded holdover period. */
extern void CERTTIME_SetUnsynchronised(struct timespec *wall, double mono);

/* An unknown clock step invalidates the current estimate.  A new
   reference sample is required before time is trusted again. */
extern void CERTTIME_NotifyUnknownStep(void);

/* Get a consistent snapshot of the trusted clock.  wall and mono must
   describe the current clock reading. */
extern void CERTTIME_GetSnapshot(struct timespec *wall, double mono,
                                 CERTTIME_Snapshot *snapshot);

/* Check whether the clock is usable for certificate validation. */
extern int CERTTIME_IsUsable(struct timespec *wall, double mono);

/* Check a certificate validity interval against the trusted clock.  The
   complete interval [not_before, not_after] must be covered by the time
   uncertainty interval.  Returns the uncertainty used in the check. */
extern int CERTTIME_IsCertificateValid(struct timespec *wall, double mono,
                                       time_t not_before, time_t not_after,
                                       double *uncertainty);

#endif /* GOT_CERTTIME_H */
