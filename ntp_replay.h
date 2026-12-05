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

  NTP packet replay protection
  */

#ifndef GOT_NTP_REPLAY_H
#define GOT_NTP_REPLAY_H

#include "addressing.h"

#define NRP_WINDOW_SIZE 64

typedef enum {
  NRP_ACCEPTED = 0,
  NRP_DUPLICATE,
  NRP_OUT_OF_WINDOW,
  NRP_CONTENT_MISMATCH,
} NRP_Result;

typedef struct {
  uint64_t checks;
  uint64_t accepted;
  uint64_t duplicates;
  uint64_t out_of_window;
  uint64_t content_mismatches;
} NRP_Stats;

extern void NRP_Initialise(void);
extern void NRP_Finalise(void);

/* Check a sequence number against the sliding window for this source and
   key generation.  The content hash is used to distinguish a duplicate of
   an already accepted packet from a different packet reusing the same
   sequence number.  Both cases are rejected. */
extern NRP_Result NRP_Check(const IPAddr *source, uint32_t key_id,
                            uint32_t key_generation, uint64_t sequence,
                            uint64_t content_hash);

/* Get the next sequence number for an outgoing packet using the specified
   key.  Sequence numbers are independent for each key generation. */
extern uint64_t NRP_NextSequence(uint32_t key_id, uint32_t key_generation);

/* Calculate a fast 64-bit fingerprint of packet content. */
extern uint64_t NRP_GetContentHash(const void *data, int length);

extern void NRP_GetStats(NRP_Stats *stats);

#endif /* GOT_NTP_REPLAY_H */
