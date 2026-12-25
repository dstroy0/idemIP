// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file case_select.c
 * @brief One case of a suite alone, for a build with IDEMIP_CASE_SELECT on.
 *
 * The runner asks UnityTestMatches() before each case. The environment variable IDEMIP_CASE has the full name of the
 * one case that runs. Without it, each case runs. tools/dev_env/tracecover.py and tools/dev_env/tracemutate.py use this
 * to see what one case does.
 */

#include <stdlib.h>
#include <string.h>

#include "unity.h"

int UnityTestMatches(void);

int UnityTestMatches(void)
{
    const char *const wanted = getenv("IDEMIP_CASE");
    return (wanted == NULL || strcmp(wanted, Unity.CurrentTestName) == 0) ? 1 : 0;
}
