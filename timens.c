/*
  Time namespace clock isolation and conversion
  */

#include "config.h"

#include "sysincl.h"

#include "memory.h"
#include "timens.h"

#define NSEC_PER_SEC 1000000000LL
#define HASH_BUCKETS 257
#define MAX_HISTORY 256

typedef struct {
  int64_t reference_ns;
  int64_t offset_ns;
  int64_t floor_ns;
  int64_t mapped_reference_ns;
} TNS_Epoch;

typedef struct TNS_Namespace {
  char name[TNS_MAX_NAME_LENGTH];
  int64_t offset_ns;
  int64_t reference_ns;
  uint64_t generation;
  uint64_t id;
  TNS_Epoch *history;
  unsigned int history_length;
  struct TNS_Namespace *next;
} TNS_Namespace;

static TNS_Namespace *buckets[HASH_BUCKETS];
static unsigned int namespace_count;
static uint64_t next_id = 1;
static int initialised;

static unsigned int
hash_name(const char *name)
{
  unsigned int hash = 2166136261U;

  while (*name) {
    hash ^= (unsigned char)*name++;
    hash *= 16777619U;
  }

  return hash % HASH_BUCKETS;
}

static TNS_Namespace *
find_namespace(const char *name)
{
  TNS_Namespace *ns;

  if (!name)
    return NULL;

  for (ns = buckets[hash_name(name)]; ns; ns = ns->next) {
    if (!strcmp(ns->name, name))
      return ns;
  }

  return NULL;
}

static int
add_overflow(int64_t a, int64_t b, int64_t *result)
{
  if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b))
    return 0;

  *result = a + b;
  return 1;
}

static int
sub_overflow(int64_t a, int64_t b, int64_t *result)
{
  if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b))
    return 0;

  *result = a - b;
  return 1;
}

static int
double_to_ns(double value, int64_t *result)
{
  if (!isfinite(value) || value > (double)INT64_MAX / NSEC_PER_SEC ||
      value < (double)INT64_MIN / NSEC_PER_SEC)
    return 0;

  *result = (int64_t)llround(value * NSEC_PER_SEC);
  return 1;
}

static int
timespec_to_ns(const struct timespec *ts, int64_t *result)
{
  int64_t sec_ns;

  if (ts->tv_nsec < 0 || ts->tv_nsec >= NSEC_PER_SEC)
    return 0;

  if (ts->tv_sec > INT64_MAX / NSEC_PER_SEC ||
      ts->tv_sec < INT64_MIN / NSEC_PER_SEC)
    return 0;

  if (!add_overflow((int64_t)ts->tv_sec * NSEC_PER_SEC, ts->tv_nsec, &sec_ns))
    return 0;

  *result = sec_ns;
  return 1;
}

static void
ns_to_timespec(int64_t ns, struct timespec *ts)
{
  ts->tv_sec = ns / NSEC_PER_SEC;
  ts->tv_nsec = ns % NSEC_PER_SEC;

  if (ts->tv_nsec < 0) {
    ts->tv_sec--;
    ts->tv_nsec += NSEC_PER_SEC;
  }
}

static int
map_ns_to_host(TNS_Namespace *ns, int64_t input_ns, int64_t *host_ns)
{
  TNS_Epoch *epoch;
  int64_t natural_ns;
  unsigned int lo, hi, mid;

  if (!ns->history_length)
    return TNS_ERROR_NOT_FOUND;

  lo = 0;
  hi = ns->history_length;
  while (lo < hi) {
    mid = lo + (hi - lo) / 2;
    if (ns->history[mid].reference_ns <= input_ns)
      lo = mid + 1;
    else
      hi = mid;
  }

  if (lo == 0) {
    epoch = &ns->history[0];
  } else {
    epoch = &ns->history[lo - 1];
  }

  if (!sub_overflow(input_ns, epoch->offset_ns, &natural_ns))
    return TNS_ERROR_OVERFLOW;

  if (lo > 0 && natural_ns < epoch->floor_ns)
    natural_ns = epoch->floor_ns;

  *host_ns = natural_ns;
  return TNS_SUCCESS;
}

static int
map_host_to_ns(TNS_Namespace *ns, int64_t host_ns, int64_t *output_ns)
{
  TNS_Epoch *epoch;
  int64_t natural_ns;
  unsigned int lo, hi, mid;

  if (!ns->history_length)
    return TNS_ERROR_NOT_FOUND;

  lo = 0;
  hi = ns->history_length;
  while (lo < hi) {
    mid = lo + (hi - lo) / 2;
    if (ns->history[mid].mapped_reference_ns <= host_ns)
      lo = mid + 1;
    else
      hi = mid;
  }

  if (lo == 0) {
    epoch = &ns->history[0];
  } else {
    epoch = &ns->history[lo - 1];
  }

  if (!add_overflow(host_ns, epoch->offset_ns, &natural_ns))
    return TNS_ERROR_OVERFLOW;

  if (lo > 0) {
    if (natural_ns < epoch->reference_ns)
      natural_ns = epoch->reference_ns;

    if (lo < ns->history_length &&
        natural_ns >= ns->history[lo].reference_ns)
      natural_ns = ns->history[lo].reference_ns - 1;
  }

  *output_ns = natural_ns;
  return TNS_SUCCESS;
}

static int
append_epoch(TNS_Namespace *ns, int64_t offset_ns, int64_t reference_ns)
{
  TNS_Epoch *epoch, *history;
  int64_t old_mapped_ns, desired_ns, floor_ns;
  unsigned int new_length;

  if (ns->history_length &&
      reference_ns < ns->history[ns->history_length - 1].reference_ns)
    return TNS_ERROR_INVALID;

  if (ns->history_length) {
    if (map_ns_to_host(ns, reference_ns, &old_mapped_ns) != TNS_SUCCESS)
      return TNS_ERROR_OVERFLOW;
  } else {
    old_mapped_ns = 0;
  }

  if (!sub_overflow(reference_ns, offset_ns, &desired_ns))
    return TNS_ERROR_OVERFLOW;

  floor_ns = desired_ns;
  if (ns->history_length && old_mapped_ns > floor_ns)
    floor_ns = old_mapped_ns;

  if (ns->history_length == MAX_HISTORY) {
    memmove(ns->history, ns->history + 1,
            (MAX_HISTORY - 1) * sizeof (ns->history[0]));
    new_length = MAX_HISTORY - 1;
  } else {
    new_length = ns->history_length;
  }

  history = ReallocArray(TNS_Epoch, new_length + 1, ns->history);
  if (!history)
    return TNS_ERROR_LIMIT;

  ns->history = history;
  epoch = &history[new_length];
  epoch->reference_ns = reference_ns;
  epoch->offset_ns = offset_ns;
  epoch->floor_ns = floor_ns;
  epoch->mapped_reference_ns = floor_ns;
  ns->history_length = new_length + 1;
  ns->offset_ns = offset_ns;
  ns->reference_ns = reference_ns;
  ns->generation++;

  return TNS_SUCCESS;
}

static void
free_namespace(TNS_Namespace *ns)
{
  Free(ns->history);
  Free(ns);
}

void
TNS_Initialise(void)
{
  memset(buckets, 0, sizeof (buckets));
  namespace_count = 0;
  next_id = 1;
  initialised = 1;
}

void
TNS_Finalise(void)
{
  TNS_Namespace *ns, *next;
  unsigned int i;

  for (i = 0; i < HASH_BUCKETS; i++) {
    for (ns = buckets[i]; ns; ns = next) {
      next = ns->next;
      free_namespace(ns);
    }
    buckets[i] = NULL;
  }

  namespace_count = 0;
  initialised = 0;
}

int
TNS_CreateNs(const char *name, int64_t offset_ns, int64_t reference_ns)
{
  TNS_Namespace *ns;
  unsigned int hash;
  int r;

  if (!initialised || !name || !*name || strlen(name) >= TNS_MAX_NAME_LENGTH)
    return TNS_ERROR_INVALID;

  if (find_namespace(name))
    return TNS_ERROR_EXISTS;

  if (namespace_count >= TNS_MAX_NAMESPACES)
    return TNS_ERROR_LIMIT;

  ns = MallocNew(TNS_Namespace);
  memset(ns, 0, sizeof (*ns));
  snprintf(ns->name, sizeof (ns->name), "%s", name);
  ns->id = next_id++;

  r = append_epoch(ns, offset_ns, reference_ns);
  if (r != TNS_SUCCESS) {
    free_namespace(ns);
    return r;
  }

  hash = hash_name(ns->name);
  ns->next = buckets[hash];
  buckets[hash] = ns;
  namespace_count++;

  return TNS_SUCCESS;
}

int
TNS_Create(const char *name, double offset, const struct timespec *reference)
{
  int64_t offset_ns, reference_ns;

  if (!double_to_ns(offset, &offset_ns) || !reference ||
      !timespec_to_ns(reference, &reference_ns))
    return TNS_ERROR_INVALID;

  return TNS_CreateNs(name, offset_ns, reference_ns);
}

int
TNS_UpdateOffsetNs(const char *name, int64_t offset_ns, int64_t reference_ns)
{
  TNS_Namespace *ns;

  if (!initialised)
    return TNS_ERROR_INVALID;

  ns = find_namespace(name);
  if (!ns)
    return TNS_ERROR_NOT_FOUND;

  return append_epoch(ns, offset_ns, reference_ns);
}

int
TNS_UpdateOffset(const char *name, double offset, const struct timespec *reference)
{
  int64_t offset_ns, reference_ns;

  if (!double_to_ns(offset, &offset_ns) || !reference ||
      !timespec_to_ns(reference, &reference_ns))
    return TNS_ERROR_INVALID;

  return TNS_UpdateOffsetNs(name, offset_ns, reference_ns);
}

int
TNS_Delete(const char *name)
{
  TNS_Namespace **link, *ns;
  unsigned int hash;

  if (!initialised || !name || !*name)
    return TNS_ERROR_INVALID;

  hash = hash_name(name);
  for (link = &buckets[hash]; (ns = *link); link = &ns->next) {
    if (!strcmp(ns->name, name)) {
      *link = ns->next;
      free_namespace(ns);
      namespace_count--;
      return TNS_SUCCESS;
    }
  }

  return TNS_ERROR_NOT_FOUND;
}

unsigned int
TNS_GetNamespaceCount(void)
{
  return namespace_count;
}

int
TNS_GetEntry(unsigned int index, TNS_Entry *entry)
{
  TNS_Namespace *ns;
  unsigned int i;

  if (!initialised || !entry)
    return TNS_ERROR_INVALID;

  if (index >= namespace_count)
    return TNS_ERROR_NOT_FOUND;

  for (i = 0; i < HASH_BUCKETS; i++) {
    for (ns = buckets[i]; ns; ns = ns->next) {
      if (index == 0)
        break;
      index--;
    }
    if (index == 0 && ns)
      break;
  }

  if (!ns)
    return TNS_ERROR_NOT_FOUND;

  snprintf(entry->name, sizeof (entry->name), "%s", ns->name);
  entry->offset_ns = ns->offset_ns;
  entry->reference_ns = ns->reference_ns;
  entry->generation = ns->generation;
  entry->id = ns->id;

  return TNS_SUCCESS;
}

int
TNS_FindEntry(const char *name, TNS_Entry *entry)
{
  TNS_Namespace *ns;

  if (!initialised || !entry)
    return TNS_ERROR_INVALID;

  ns = find_namespace(name);
  if (!ns)
    return TNS_ERROR_NOT_FOUND;

  snprintf(entry->name, sizeof (entry->name), "%s", ns->name);
  entry->offset_ns = ns->offset_ns;
  entry->reference_ns = ns->reference_ns;
  entry->generation = ns->generation;
  entry->id = ns->id;

  return TNS_SUCCESS;
}

int
TNS_ToHostNs(const char *name, int64_t namespace_ns, int64_t *host_ns)
{
  TNS_Namespace *ns;

  if (!host_ns)
    return TNS_ERROR_INVALID;

  if (!name) {
    *host_ns = namespace_ns;
    return TNS_SUCCESS;
  }

  if (!initialised)
    return TNS_ERROR_INVALID;

  ns = find_namespace(name);
  if (!ns)
    return TNS_ERROR_NOT_FOUND;

  return map_ns_to_host(ns, namespace_ns, host_ns);
}

int
TNS_FromHostNs(const char *name, int64_t host_ns, int64_t *namespace_ns)
{
  TNS_Namespace *ns;

  if (!namespace_ns)
    return TNS_ERROR_INVALID;

  if (!name) {
    *namespace_ns = host_ns;
    return TNS_SUCCESS;
  }

  if (!initialised)
    return TNS_ERROR_INVALID;

  ns = find_namespace(name);
  if (!ns)
    return TNS_ERROR_NOT_FOUND;

  return map_host_to_ns(ns, host_ns, namespace_ns);
}

int
TNS_ConvertNs(const char *src, const char *dst, int64_t input_ns, int64_t *output_ns)
{
  int64_t host_ns;
  int r;

  if (!output_ns)
    return TNS_ERROR_INVALID;

  r = TNS_ToHostNs(src, input_ns, &host_ns);
  if (r != TNS_SUCCESS)
    return r;

  return TNS_FromHostNs(dst, host_ns, output_ns);
}

int
TNS_ToHostTimespec(const char *name, const struct timespec *namespace_ts,
                   struct timespec *host_ts)
{
  int64_t namespace_ns, host_ns;
  int r;

  if (!namespace_ts || !host_ts || !timespec_to_ns(namespace_ts, &namespace_ns))
    return TNS_ERROR_INVALID;

  r = TNS_ToHostNs(name, namespace_ns, &host_ns);
  if (r != TNS_SUCCESS)
    return r;

  ns_to_timespec(host_ns, host_ts);
  return TNS_SUCCESS;
}

int
TNS_FromHostTimespec(const char *name, const struct timespec *host_ts,
                     struct timespec *namespace_ts)
{
  int64_t host_ns, namespace_ns;
  int r;

  if (!host_ts || !namespace_ts || !timespec_to_ns(host_ts, &host_ns))
    return TNS_ERROR_INVALID;

  r = TNS_FromHostNs(name, host_ns, &namespace_ns);
  if (r != TNS_SUCCESS)
    return r;

  ns_to_timespec(namespace_ns, namespace_ts);
  return TNS_SUCCESS;
}

int
TNS_ConvertTimespec(const char *src, const char *dst,
                    const struct timespec *input_ts, struct timespec *output_ts)
{
  int64_t input_ns, output_ns;
  int r;

  if (!input_ts || !output_ts || !timespec_to_ns(input_ts, &input_ns))
    return TNS_ERROR_INVALID;

  r = TNS_ConvertNs(src, dst, input_ns, &output_ns);
  if (r != TNS_SUCCESS)
    return r;

  ns_to_timespec(output_ns, output_ts);
  return TNS_SUCCESS;
}
