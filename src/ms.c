// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ms.c
 * @brief The arithmetic over the epoch: a lifetime into it, and it into two words and back.
 *
 * Every entry below takes one parameter, a pointer to MsCtx. These are functions of their operands
 * and of nothing else - no clock is read here, and nothing is held.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/ms.h"

/** @brief Milliseconds in a second, the scale between an RFC lifetime field and the epoch. */
#define IDEMIP_MS_PER_S 1000u

EMBED_BEGIN_DECLS

// The widest lifetime a 32-bit RFC seconds field can name has to convert into the epoch whole and
// still leave room to be added to a stamp, or a deadline would land behind the stamp that made it.
EMBED_STATIC_ASSERT((IdemIpMs)0xFFFFFFFFu * (IdemIpMs)IDEMIP_MS_PER_S < (IdemIpMs)0xFFFFFFFFFFFFFFFFu / 2u,
                    "the widest RFC lifetime field must convert into IdemIpMs with room to be added to a stamp");

EMBED_STATIC_ASSERT(EMBED_SIZEOF(IdemIpMs) == 8u, "idemip_ms_hi and idemip_ms_lo split a 64-bit epoch in two halves");

/** @brief One conversion, split or join. */
typedef struct
{
    IdemIpMs t;         /**< An epoch value being split. */
    embed_u32 seconds;  /**< An RFC lifetime field, seconds. */
    embed_u32 hi;       /**< The high half, joining. */
    embed_u32 lo;       /**< The low half, joining. */
    embed_u32 *hi_word; /**< The high word extend raises on each wrap. */
    embed_u32 *last_ms; /**< The last reading extend saw, updated to now_ms. */
    embed_u32 now_ms;   /**< The reading extend takes. */
} MsCtx;

/**
 * @brief One RFC lifetime field, seconds, as milliseconds on the epoch.
 * @param m The conversion.
 * @return That many milliseconds, as a duration.
 *
 * 1000 is 1024 - 16 - 8, so the scale is three shifts and two subtractions and no multiply. This is
 * for the moment a lifetime is taken, which turns it into a deadline; the sweep that reads that
 * deadline compares two epoch values and scales nothing.
 *
 * The result is a duration. It names no instant until it is added to an epoch value.
 */
EMBED_INLINE IdemIpMs ms_from_s(const MsCtx *m)
{
    IdemIpMs s = (IdemIpMs)m->seconds;
    return (s << 10) - (s << 4) - (s << 3);
}

/** @brief The high half of an epoch value. */
EMBED_INLINE embed_u32 ms_hi(const MsCtx *m)
{
    return (embed_u32)(m->t >> 32);
}

/** @brief Its low half. */
EMBED_INLINE embed_u32 ms_lo(const MsCtx *m)
{
    return (embed_u32)(m->t & 0xFFFFFFFFu);
}

/** @brief The two halves back into one epoch value. */
EMBED_INLINE IdemIpMs ms_join(const MsCtx *m)
{
    return ((IdemIpMs)m->hi << 32) | (IdemIpMs)m->lo;
}

/**
 * @brief idemip_clock_refresh over two loose words rather than an IdemIpClock.
 * @param m The reading.
 * @return The epoch, the high word having been raised if the reading wrapped.
 *
 * The same wrap rule and the same epoch. It opens no pass, so a function that calls this has no
 * stamp(). A module that measures a pass holds an IdemIpClock.
 */
EMBED_INLINE IdemIpMs ms_extend(const MsCtx *m)
{
    if (m->now_ms < *m->last_ms)
    {
        (*m->hi_word)++;
    }
    *m->last_ms = m->now_ms;
    return ((IdemIpMs)(*m->hi_word) << 32) | (IdemIpMs)m->now_ms;
}

/* The namespace is a table of function pointers with the caller's argument lists in their types,
   so these are what it points at. Each builds the context and hands it to the body above. */

IdemIpMs idemip_ms_from_s(embed_u32 seconds)
{
    return EMBED_CALL(ms_from_s, MsCtx, .seconds = seconds);
}

embed_u32 idemip_ms_hi(IdemIpMs t)
{
    return EMBED_CALL(ms_hi, MsCtx, .t = t);
}

embed_u32 idemip_ms_lo(IdemIpMs t)
{
    return EMBED_CALL(ms_lo, MsCtx, .t = t);
}

IdemIpMs idemip_ms_join(embed_u32 hi, embed_u32 lo)
{
    return EMBED_CALL(ms_join, MsCtx, .hi = hi, .lo = lo);
}

IdemIpMs idemip_ms_extend(embed_u32 *last_ms, embed_u32 *hi, embed_u32 now_ms)
{
    return EMBED_CALL(ms_extend, MsCtx, .last_ms = last_ms, .hi_word = hi, .now_ms = now_ms);
}

embed_u32 idemip_ms_sooner(embed_u32 until_ms, embed_u32 now_ms, embed_u32 deadline_ms)
{
    const embed_u32 left = deadline_ms - now_ms;
    const embed_u32 wait = (left < 0x80000000u) ? left : 0u;
    return (wait < until_ms) ? wait : until_ms;
}

embed_u32 idemip_ms_nearer(embed_u32 until_ms, IdemIpMs now, IdemIpMs at)
{
    const IdemIpMs left = (at > now) ? at - now : 0u;
    // Explicit cast narrows the wait, which its bound has below 32 bits.
    const embed_u32 wait = (left < IDEMIP_MS_WAIT_MAX) ? (embed_u32)left : IDEMIP_MS_WAIT_MAX;
    return (wait < until_ms) ? wait : until_ms;
}

// 1000 is 8 times 125, so an eighth of the span over 125 is the same count. The eighth has 39 bits at most, and the two
// divisions of its halves are 32 bits wide each.
embed_u32 idemip_ms_to_s(IdemIpMs length)
{
    const IdemIpMs eighth = length >> 3;
    // Explicit casts narrow the two parts: 23 bits, and 16 bits.
    const embed_u32 high = (embed_u32)(eighth >> 16);
    const embed_u32 low = (embed_u32)(eighth & 0xFFFFu);
    return ((high / 125u) << 16) + ((((high % 125u) << 16) | low) / 125u);
}

EMBED_END_DECLS
