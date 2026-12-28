// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The ticks of a model of a host that had no work, although the wait ahead of them said that there is some. A sweep can
// do its work with no step, so some of them are good. A host that wakes each millisecond for nothing has many.

#ifndef IDEMIP_TEST_SUPPORT_IDLE_WAKE_H
#define IDEMIP_TEST_SUPPORT_IDLE_WAKE_H

#include "src/idemip_config.h"
#include "unity.h"

#define IDLE_WAKES_MAX 40u

static unsigned g_idle_wakes;
static embed_u32 g_idle_ms; // the time of the last of them

// @p due is a wait of zero ahead of the tick at @p now_ms, and @p worked is a step or a frame of it. A unit that looks
// at another one from time to time has a gap between its wakes, so only wakes in successive milliseconds count.
static inline void idle_wake(embed_u32 now_ms, embed_bool due, embed_bool worked)
{
    const embed_bool next = (embed_bool)(now_ms - g_idle_ms <= 1u);
    g_idle_wakes = (!due || worked) ? 0u : next ? g_idle_wakes + 1u : 1u;
    g_idle_ms = now_ms;
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(IDLE_WAKES_MAX, g_idle_wakes, "the host wakes again and again with no work");
}

#endif // IDEMIP_TEST_SUPPORT_IDLE_WAKE_H
