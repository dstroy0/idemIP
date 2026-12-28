// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// One step of a phase of the tick. The steps of a phase have a limit, so a phase with no end fails and does not run on.

#ifndef IDEMIP_TEST_SUPPORT_PHASE_STEP_H
#define IDEMIP_TEST_SUPPORT_PHASE_STEP_H

#include "src/core/tick.h"
#include "unity.h"

#define PHASE_STEPS_MAX 300u

static unsigned g_phase_steps;

// True where the phase took a step. The last step of the phase gives false.
static inline embed_bool phase_step(embed_u8 *tick, void (*const phase)(embed_u8 *work))
{
    phase(tick);
    if (IDEMIP_TICK_IO(tick)->status != IDEMIP_OK)
    {
        g_phase_steps = 0u;
        return EMBED_FALSE;
    }
    g_phase_steps++;
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(PHASE_STEPS_MAX, g_phase_steps, "a phase of the tick has no end");
    return EMBED_TRUE;
}

#endif // IDEMIP_TEST_SUPPORT_PHASE_STEP_H
