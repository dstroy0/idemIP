// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file case_select.c
 * @brief One case of a suite alone, for a build with IDEMIP_CASE_SELECT on.
 *
 * The runner asks UnityTestMatches() before each case. The environment variable IDEMIP_CASE has the full name of the
 * one case that runs. Without it, each case runs. tools/dev_env/tracecover.py and tools/dev_env/tracemutate.py use this
 * to see what one case does. With the variable IDEMIP_FIRST_FAULT, the program ends behind the first case that fails,
 * for tools/dev_env/coupling.py.
 */

#include "support/idemip_os.h"

#include "unity.h"

#define NAME_MAX_BYTES 256u

int UnityTestMatches(void);

int UnityTestMatches(void)
{
    // cellul loads the last word of a text whole, so these two have room for it.
    static const char variable[EMBED_SIZEOF("IDEMIP_CASE") + MMGR_SWAR_BYTES - 1u] = "IDEMIP_CASE";
    static const char first[EMBED_SIZEOF("IDEMIP_FIRST_FAULT") + MMGR_SWAR_BYTES - 1u] = "IDEMIP_FIRST_FAULT";
    static char wanted[NAME_MAX_BYTES + MMGR_SWAR_BYTES];
    if (Unity.TestFailures != 0 && idemip_os_variable(first, wanted, NAME_MAX_BYTES) >= 0)
    {
        idemip_os_end(1);
    }
    if (idemip_os_variable(variable, wanted, NAME_MAX_BYTES) < 0)
    {
        return 1;
    }
    // The name that Unity has is a literal with no room behind its end, so the compare takes one octet of it at a time.
    // A load of a whole word there stops a build with the sanitizers.
    embed_iword verdict = MMGR_SWAR_GO;
    embed_u32 at = 0u;
    while (verdict == MMGR_SWAR_GO)
    {
        verdict = EMBED_CALL(cellul.step_byte, VerboProgrediorCfg, .byte_left = (embed_u8)Unity.CurrentTestName[at],
                             .byte_right = (embed_u8)wanted[at]);
        at++;
    }
    return verdict == MMGR_SWAR_YES ? 1 : 0;
}
