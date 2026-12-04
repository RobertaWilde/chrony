/*
  Tests for time namespace clock isolation and conversion
 */

#include <config.h>
#include "test.h"

#include <conf.h>
#include <timens.h>
#include <util.h>

#define NSEC_PER_SEC 1000000000LL

static void
check_conversion(const char *src, const char *dst, int64_t input_ns,
                 int64_t expected_ns)
{
  int64_t output_ns;

  TEST_CHECK(TNS_ConvertNs(src, dst, input_ns, &output_ns) == TNS_SUCCESS);
  TEST_CHECK(output_ns == expected_ns);
}

void
test_unit(void)
{
  TNS_Entry entry;
  struct timespec ts, ts2;
  int64_t host_ns, namespace_ns, previous_ns, output_ns;
  struct timespec start, end;
  char conf[][80] = {
    "driftfile /tmp/chrony.drift",
    "logdir /tmp",
    "timens ahead 2.0 1000.0",
    "timens behind -3.0 1000.0",
    "timens active -0.25 1000.5",
    "lognamespace away",
  };
  volatile int64_t sink = 0;
  int i;

  TNS_Initialise();
  CNF_Initialise(0, 0);

  for (i = 0; i < sizeof conf / sizeof conf[0]; i++)
    CNF_ParseLine(NULL, i + 1, conf[i]);

  TEST_CHECK(TNS_GetNamespaceCount() == 3);
  TEST_CHECK(TNS_FindEntry("ahead", &entry) == TNS_SUCCESS);
  TEST_CHECK(!strcmp(entry.name, "ahead"));
  TEST_CHECK(entry.offset_ns == 2 * NSEC_PER_SEC);
  TEST_CHECK(entry.reference_ns == 1000 * NSEC_PER_SEC);
  TEST_CHECK(entry.generation == 1);

  ts.tv_sec = 1000;
  ts.tv_nsec = 0;
  TEST_CHECK(TNS_ToHostTimespec("ahead", &ts, &ts2) == TNS_SUCCESS);
  TEST_CHECK(ts2.tv_sec == 998 && ts2.tv_nsec == 0);
  TEST_CHECK(TNS_FromHostTimespec("ahead", &ts2, &ts) == TNS_SUCCESS);
  TEST_CHECK(ts.tv_sec == 1000 && ts.tv_nsec == 0);

  ts.tv_sec = 1000;
  ts.tv_nsec = 0;
  TEST_CHECK(TNS_ToHostTimespec("behind", &ts, &ts2) == TNS_SUCCESS);
  TEST_CHECK(ts2.tv_sec == 1003 && ts2.tv_nsec == 0);

  check_conversion("ahead", "behind", 1000 * NSEC_PER_SEC, 995 * NSEC_PER_SEC);
  check_conversion("behind", "ahead", 1000 * NSEC_PER_SEC,
                   1005 * NSEC_PER_SEC);
  check_conversion(NULL, "behind", 1000 * NSEC_PER_SEC, 997 * NSEC_PER_SEC);
  check_conversion("ahead", NULL, 1000 * NSEC_PER_SEC, 998 * NSEC_PER_SEC);
  check_conversion(NULL, NULL, 1000 * NSEC_PER_SEC, 1000 * NSEC_PER_SEC);

  TEST_CHECK(TNS_CreateNs("rollback", 0, 1000 * NSEC_PER_SEC) == TNS_SUCCESS);
  TEST_CHECK(TNS_ToHostNs("rollback", 1000 * NSEC_PER_SEC, &previous_ns) ==
             TNS_SUCCESS);
  TEST_CHECK(previous_ns == 1000 * NSEC_PER_SEC);

  TEST_CHECK(TNS_UpdateOffsetNs("rollback", 200 * NSEC_PER_SEC,
                                1000 * NSEC_PER_SEC) == TNS_SUCCESS);
  TEST_CHECK(TNS_FindEntry("rollback", &entry) == TNS_SUCCESS);
  TEST_CHECK(entry.offset_ns == 200 * NSEC_PER_SEC);
  TEST_CHECK(entry.generation == 2);
  check_conversion("ahead", "behind", 1000 * NSEC_PER_SEC, 995 * NSEC_PER_SEC);

  TEST_CHECK(TNS_ToHostNs("rollback", 1000 * NSEC_PER_SEC, &output_ns) ==
             TNS_SUCCESS);
  TEST_CHECK(output_ns >= previous_ns);
  previous_ns = output_ns;

  for (i = 0; i < 300; i++) {
    TEST_CHECK(TNS_ToHostNs("rollback",
                            (1000 + i) * NSEC_PER_SEC, &output_ns) ==
               TNS_SUCCESS);
    TEST_CHECK(output_ns >= previous_ns);
    previous_ns = output_ns;
  }

  TEST_CHECK(TNS_FromHostNs("rollback", 1000 * NSEC_PER_SEC, &namespace_ns) ==
             TNS_SUCCESS);
  TEST_CHECK(namespace_ns >= 1000 * NSEC_PER_SEC);
  previous_ns = INT64_MIN;
  for (i = 900; i < 1300; i++) {
    TEST_CHECK(TNS_FromHostNs("rollback", i * NSEC_PER_SEC, &namespace_ns) ==
               TNS_SUCCESS);
    TEST_CHECK(namespace_ns >= previous_ns);
    previous_ns = namespace_ns;
  }

  TEST_CHECK(TNS_Delete("behind") == TNS_SUCCESS);
  TEST_CHECK(TNS_GetNamespaceCount() == 3);
  TEST_CHECK(TNS_GetEntry(0, &entry) == TNS_SUCCESS);
  TEST_CHECK(TNS_ToHostNs("behind", 1000 * NSEC_PER_SEC, &host_ns) ==
             TNS_ERROR_NOT_FOUND);
  TEST_CHECK(TNS_FromHostNs("behind", 1000 * NSEC_PER_SEC, &namespace_ns) ==
             TNS_ERROR_NOT_FOUND);
  TEST_CHECK(TNS_ConvertNs("ahead", "behind", 1000 * NSEC_PER_SEC, &output_ns) ==
             TNS_ERROR_NOT_FOUND);
  check_conversion("ahead", "rollback", 1000 * NSEC_PER_SEC,
                   998 * NSEC_PER_SEC);

  clock_gettime(CLOCK_MONOTONIC, &start);
  for (i = 0; i < 1000000; i++) {
    TEST_CHECK(TNS_ConvertNs("ahead", "rollback", (1000 + i) * NSEC_PER_SEC,
                             &output_ns) == TNS_SUCCESS);
    sink += output_ns;
  }
  clock_gettime(CLOCK_MONOTONIC, &end);

  TEST_CHECK(UTI_DiffTimespecsToDouble(&end, &start) < 0.5);
  TEST_CHECK(sink != 0);

  CNF_Finalise();
  TNS_Finalise();
  TEST_CHECK(TNS_GetNamespaceCount() == 0);
  TEST_CHECK(TNS_FindEntry("ahead", &entry) == TNS_ERROR_INVALID);
}
