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
#include <sysincl.h>
#include <util.h>
#include "test.h"

#include <ntp_replay.c>

void
test_unit(void)
{
  IPAddr source, source2;
  NRP_Stats replay_stats;
  unsigned char packet[64];
  struct timespec start, end;
  uint64_t i, hash1, hash2, elapsed, sequence;
  int j;

  NRP_Initialise();

  TST_GetRandomAddress(&source, IPADDR_INET4, 32);
  TST_GetRandomAddress(&source2, IPADDR_INET6, 128);
  hash1 = NRP_GetContentHash("content-a", 9);
  hash2 = NRP_GetContentHash("content-b", 9);

  /* Basic sliding, duplicate detection, and a bounded sequence rollback */
  TEST_CHECK(NRP_Check(&source, 10, 1, 0, hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 1, 0, hash1) == NRP_DUPLICATE);
  TEST_CHECK(NRP_Check(&source, 10, 1, 0, hash2) == NRP_CONTENT_MISMATCH);
  TEST_CHECK(NRP_Check(&source, 10, 1, 1, hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 1, NRP_WINDOW_SIZE - 2, hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 1, 1, hash1) == NRP_DUPLICATE);

  /* Window boundary: the oldest sequence still in the window is accepted,
     one sequence older is rejected */
  TEST_CHECK(NRP_Check(&source, 10, 1, 1000, hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 1, 1000 - NRP_WINDOW_SIZE + 1,
                       hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 1, 1000 - NRP_WINDOW_SIZE,
                       hash1) == NRP_OUT_OF_WINDOW);

  /* A large jump moves the window; the previous highest is now outside */
  TEST_CHECK(NRP_Check(&source, 10, 1, 2000, hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 1, 1000, hash1) == NRP_OUT_OF_WINDOW);
  TEST_CHECK(NRP_Check(&source, 10, 1, 1999, hash2) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 1, 1999, hash1) == NRP_CONTENT_MISMATCH);

  /* Switching the key generation starts a new independent window, and
     switching back preserves the old window. */
  TEST_CHECK(NRP_Check(&source, 10, 2, 1, hash2) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 10, 2, 1, hash2) == NRP_DUPLICATE);
  TEST_CHECK(NRP_Check(&source, 10, 1, 2000 - NRP_WINDOW_SIZE,
                       hash1) == NRP_OUT_OF_WINDOW);

  /* Changing the key ID is a separate replay domain */
  TEST_CHECK(NRP_Check(&source, 11, 2, 1, hash1) == NRP_ACCEPTED);

  /* A different source has its own window */
  TEST_CHECK(NRP_Check(&source2, 10, 1, 1, hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source2, 10, 1, 1, hash2) == NRP_CONTENT_MISMATCH);

  /* Same sequence number with different content is rejected even if the
     packet is otherwise in the current window. */
  TEST_CHECK(NRP_Check(&source, 12, 3, 500, hash1) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 12, 3, 500, hash2) == NRP_CONTENT_MISMATCH);
  TEST_CHECK(NRP_Check(&source, 12, 3, 499, hash2) == NRP_ACCEPTED);
  TEST_CHECK(NRP_Check(&source, 12, 3, 499, hash1) == NRP_CONTENT_MISMATCH);

  NRP_GetStats(&replay_stats);
  TEST_CHECK(replay_stats.checks == 23);
  TEST_CHECK(replay_stats.duplicates == 3);
  TEST_CHECK(replay_stats.out_of_window == 3);
  TEST_CHECK(replay_stats.content_mismatches == 5);

  /* Outgoing sequence numbers increase independently per key generation. */
  sequence = NRP_NextSequence(10, 1);
  TEST_CHECK(sequence > 0);
  TEST_CHECK(NRP_NextSequence(10, 1) == sequence + 1);
  sequence = NRP_NextSequence(10, 2);
  TEST_CHECK(sequence > 0);
  TEST_CHECK(NRP_NextSequence(10, 2) == sequence + 1);
  TEST_CHECK(NRP_NextSequence(11, 1) > 0);

  /* Performance gate: 100k sequential replay checks must finish in 300 ms. */
  NRP_Initialise();
  TST_GetRandomAddress(&source, IPADDR_INET4, 32);
  memset(packet, 0, sizeof (packet));

  clock_gettime(CLOCK_MONOTONIC, &start);
  for (i = 1; i <= 100000; i++) {
    packet[0] = i;
    hash1 = NRP_GetContentHash(packet, sizeof (packet));
    if (NRP_Check(&source, 20, 4, i, hash1) != NRP_ACCEPTED) {
      TST_Fail(__LINE__);
      exit(1);
    }
  }
  clock_gettime(CLOCK_MONOTONIC, &end);
  elapsed = (UTI_DiffTimespecsToDouble(&end, &start) * 1000.0);

  printf("\n100k replay checks: %"PRIu64" ms\n", elapsed);
  TEST_CHECK(elapsed <= 300);

  for (j = 0; j < 10000; j++) {
    uint64_t seq = (uint64_t)j * 100;

    TEST_CHECK(NRP_Check(&source, 21, 5, seq, hash2) == NRP_ACCEPTED);
    TEST_CHECK(NRP_Check(&source, 21, 5, seq, hash1) == NRP_CONTENT_MISMATCH);
  }

  NRP_Finalise();
}
