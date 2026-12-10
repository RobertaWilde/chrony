/*
 * Chrony unit-test wrapper for the standalone time_trust checks.
 */

#include <config.h>

#include "test.h"

#include "../../time_trust.h"

/* The Chrony unit build puts the repository's own sched.h on the include
 * path, which shadows the system header required by pthread.h under GNU
 * feature macros.  Concurrency is covered by the standalone TSan/race target. */
#define TT_NO_PTHREAD_CHECKS 1
#include "../../tests/time_trust/time_trust_checks.c"

void
test_unit(void)
{
    if (tt_run_all_checks() != 0)
        exit(1);
}
