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

#include "config.h"

#include "sysincl.h"

#include "ntp_replay.h"

/* Keep the table small enough to fit in a few caches, but large enough to
   track the usual number of NTP sources and key generations.  Entries are
   replaced in LRU order when the table is full. */
#define NRP_TABLE_SIZE 1024
#define NRP_TX_TABLE_SIZE 64

/* Replay window table: (source, key ID, key generation) -> seen sequence
   window.  Bit zero in "seen" represents the highest accepted sequence and
   higher bits represent lower sequence numbers. */
typedef struct {
  int used;
  int started;
  IPAddr source;
  uint32_t key_id;
  uint32_t key_generation;
  uint64_t highest;
  uint64_t seen;
  uint64_t fingerprints[NRP_WINDOW_SIZE];
  uint64_t stamp;
} NRP_Entry;

typedef struct {
  uint64_t sequence;
  uint64_t stamp;
  uint32_t key_id;
  uint32_t key_generation;
  int used;
} NRP_TxEntry;

static NRP_Entry table[NRP_TABLE_SIZE];
static NRP_TxEntry tx_table[NRP_TX_TABLE_SIZE];
static uint64_t stamp;
static NRP_Stats stats;
static int initialised;

/* ================================================== */

static uint64_t
mix_hash(uint64_t hash, uint64_t value)
{
  hash ^= value + 0x9e3779b97f4a7c15ULL + (hash << 6) + (hash >> 2);
  hash *= 0xbf58476d1ce4e5b9ULL;
  return hash ^ (hash >> 32);
}

/* ================================================== */

static uint64_t
get_entry_hash(const IPAddr *source, uint32_t key_id, uint32_t key_generation)
{
  uint64_t hash;
  int i;

  hash = 0xcbf29ce484222325ULL;
  hash = mix_hash(hash, source->family);

  if (source->family == IPADDR_INET4) {
    hash = mix_hash(hash, source->addr.in4);
  } else if (source->family == IPADDR_INET6) {
    for (i = 0; i < 16; i++)
      hash = mix_hash(hash, source->addr.in6[i]);
  } else {
    hash = mix_hash(hash, source->addr.id);
  }

  hash = mix_hash(hash, key_id);
  hash = mix_hash(hash, key_generation);

  return hash;
}

/* ================================================== */

static int
same_source(const NRP_Entry *entry, const IPAddr *source,
            uint32_t key_id, uint32_t key_generation)
{
  if (entry->source.family != source->family ||
      entry->key_id != key_id ||
      entry->key_generation != key_generation)
    return 0;

  switch (source->family) {
    case IPADDR_INET4:
      return entry->source.addr.in4 == source->addr.in4;
    case IPADDR_INET6:
      return !memcmp(entry->source.addr.in6, source->addr.in6, 16);
    case IPADDR_ID:
      return entry->source.addr.id == source->addr.id;
    default:
      return 1;
  }
}

/* ================================================== */

static uint64_t
get_sequence_base(void)
{
  struct timespec ts;

  clock_gettime(CLOCK_MONOTONIC, &ts);

  return ((uint64_t)ts.tv_sec << 32) | (uint32_t)ts.tv_nsec;
}

/* ================================================== */

static NRP_Entry *
get_entry(const IPAddr *source, uint32_t key_id, uint32_t key_generation)
{
  NRP_Entry *entry, *oldest;
  uint64_t hash;
  int i, index;

  hash = get_entry_hash(source, key_id, key_generation);

  for (i = 0; i < NRP_TABLE_SIZE; i++) {
    index = (hash + i) % NRP_TABLE_SIZE;
    entry = &table[index];

    if (!entry->used)
      break;

    if (same_source(entry, source, key_id, key_generation)) {
      entry->stamp = ++stamp;
      return entry;
    }
  }

  if (i == NRP_TABLE_SIZE) {
    oldest = &table[0];
    for (i = 1; i < NRP_TABLE_SIZE; i++) {
      if (table[i].stamp < oldest->stamp)
        oldest = &table[i];
    }
    entry = oldest;
  }

  memset(entry, 0, sizeof (*entry));
  entry->used = 1;
  entry->source = *source;
  entry->key_id = key_id;
  entry->key_generation = key_generation;
  entry->stamp = ++stamp;

  return entry;
}

/* ================================================== */

void
NRP_Initialise(void)
{
  memset(table, 0, sizeof (table));
  memset(tx_table, 0, sizeof (tx_table));
  memset(&stats, 0, sizeof (stats));
  stamp = 0;
  initialised = 1;
}

/* ================================================== */

void
NRP_Finalise(void)
{
  memset(table, 0, sizeof (table));
  memset(tx_table, 0, sizeof (tx_table));
  memset(&stats, 0, sizeof (stats));
  stamp = 0;
  initialised = 0;
}

/* ================================================== */

uint64_t
NRP_GetContentHash(const void *data, int length)
{
  const unsigned char *p = data;
  uint64_t hash;
  int i;

  hash = 0xcbf29ce484222325ULL;
  for (i = 0; i < length; i++) {
    hash ^= p[i];
    hash *= 0x100000001b3ULL;
  }

  return hash;
}

/* ================================================== */

NRP_Result
NRP_Check(const IPAddr *source, uint32_t key_id, uint32_t key_generation,
          uint64_t sequence, uint64_t content_hash)
{
  NRP_Entry *entry;
  uint64_t offset, previous_bits;
  NRP_Result result;

  if (!initialised)
    NRP_Initialise();

  stats.checks++;
  entry = get_entry(source, key_id, key_generation);

  if (!entry->started) {
    entry->started = 1;
    entry->highest = sequence;
    entry->seen = 1;
    entry->fingerprints[0] = content_hash;
    result = NRP_ACCEPTED;
  } else if (sequence > entry->highest) {
    offset = sequence - entry->highest;

    if (offset >= NRP_WINDOW_SIZE) {
      entry->seen = 1;
      memset(entry->fingerprints, 0, sizeof (entry->fingerprints));
    } else {
      memmove(&entry->fingerprints[offset], &entry->fingerprints[0],
              (NRP_WINDOW_SIZE - offset) * sizeof (entry->fingerprints[0]));
      memset(entry->fingerprints, 0, offset * sizeof (entry->fingerprints[0]));
      entry->seen = (entry->seen << offset) | 1;
    }

    entry->highest = sequence;
    entry->fingerprints[0] = content_hash;
    result = NRP_ACCEPTED;
  } else {
    offset = entry->highest - sequence;

    if (offset >= NRP_WINDOW_SIZE) {
      result = NRP_OUT_OF_WINDOW;
    } else {
      previous_bits = 1ULL << offset;

      if (entry->seen & previous_bits) {
        result = entry->fingerprints[offset] == content_hash ?
                 NRP_DUPLICATE : NRP_CONTENT_MISMATCH;
      } else {
        entry->seen |= previous_bits;
        entry->fingerprints[offset] = content_hash;
        result = NRP_ACCEPTED;
      }
    }
  }

  switch (result) {
    case NRP_ACCEPTED:
      stats.accepted++;
      break;
    case NRP_DUPLICATE:
      stats.duplicates++;
      break;
    case NRP_OUT_OF_WINDOW:
      stats.out_of_window++;
      break;
    case NRP_CONTENT_MISMATCH:
      stats.content_mismatches++;
      break;
    default:
      assert(0);
  }

  return result;
}

/* ================================================== */

uint64_t
NRP_NextSequence(uint32_t key_id, uint32_t key_generation)
{
  NRP_TxEntry *entry, *oldest;
  int i;

  if (!initialised)
    NRP_Initialise();

  entry = NULL;
  for (i = 0; i < NRP_TX_TABLE_SIZE; i++) {
    if (tx_table[i].used &&
        tx_table[i].key_id == key_id &&
        tx_table[i].key_generation == key_generation) {
      entry = &tx_table[i];
      break;
    }
  }

  if (!entry) {
    for (i = 0; i < NRP_TX_TABLE_SIZE; i++) {
      if (!tx_table[i].used) {
        entry = &tx_table[i];
        break;
      }
    }

    if (!entry) {
      oldest = &tx_table[0];
      for (i = 1; i < NRP_TX_TABLE_SIZE; i++) {
        if (tx_table[i].stamp < oldest->stamp)
          oldest = &tx_table[i];
      }
      entry = oldest;
    }

    entry->used = 1;
    entry->key_id = key_id;
    entry->key_generation = key_generation;
    entry->sequence = get_sequence_base();
  }

  entry->sequence++;
  if (!entry->sequence)
    entry->sequence = 1;
  entry->stamp = ++stamp;

  return entry->sequence;
}

/* ================================================== */

void
NRP_GetStats(NRP_Stats *s)
{
  *s = stats;
}
