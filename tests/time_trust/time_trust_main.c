#include <stdio.h>

int tt_run_all_checks(void);

int
main(void)
{
    return tt_run_all_checks() == 0 ? 0 : 1;
}
