/*
  Header for time namespace clock isolation and conversion
  */

#ifndef GOT_TIMENS_H
#define GOT_TIMENS_H

#include "sysincl.h"

#define TNS_MAX_NAME_LENGTH 64
#define TNS_MAX_NAMESPACES 1024

typedef enum {
  TNS_SUCCESS = 0,
  TNS_ERROR_INVALID = -1,
  TNS_ERROR_NOT_FOUND = -2,
  TNS_ERROR_EXISTS = -3,
  TNS_ERROR_OVERFLOW = -4,
  TNS_ERROR_LIMIT = -5,
} TNS_Status;

typedef struct {
  char name[TNS_MAX_NAME_LENGTH];
  int64_t offset_ns;
  int64_t reference_ns;
  uint64_t generation;
  uint64_t id;
} TNS_Entry;

extern void TNS_Initialise(void);
extern void TNS_Finalise(void);

extern int TNS_CreateNs(const char *name, int64_t offset_ns, int64_t reference_ns);
extern int TNS_Create(const char *name, double offset, const struct timespec *reference);

extern int TNS_UpdateOffsetNs(const char *name, int64_t offset_ns, int64_t reference_ns);
extern int TNS_UpdateOffset(const char *name, double offset,
                            const struct timespec *reference);

extern int TNS_Delete(const char *name);

extern unsigned int TNS_GetNamespaceCount(void);
extern int TNS_GetEntry(unsigned int index, TNS_Entry *entry);
extern int TNS_FindEntry(const char *name, TNS_Entry *entry);

/* A NULL namespace denotes the host (unnamespaced) clock.  A positive offset
   means the namespace clock is ahead of the host clock. */
extern int TNS_ToHostNs(const char *name, int64_t namespace_ns, int64_t *host_ns);
extern int TNS_FromHostNs(const char *name, int64_t host_ns, int64_t *namespace_ns);
extern int TNS_ConvertNs(const char *src, const char *dst, int64_t input_ns,
                         int64_t *output_ns);

extern int TNS_ToHostTimespec(const char *name, const struct timespec *namespace_ts,
                              struct timespec *host_ts);
extern int TNS_FromHostTimespec(const char *name, const struct timespec *host_ts,
                                struct timespec *namespace_ts);
extern int TNS_ConvertTimespec(const char *src, const char *dst,
                               const struct timespec *input_ts,
                               struct timespec *output_ts);

#endif /* GOT_TIMENS_H */
