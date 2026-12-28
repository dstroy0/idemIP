// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ms.h
 * @brief The epoch everything is timed against, and the arithmetic over it.
 *
 * Milliseconds, sixty-four bits. One RFC lifetime field scales into it, and a target whose
 * registers do not hold 64 bits splits it in two halves and joins them back.
 *
 * Nothing here reads a clock. These are functions of their operands: what supplies the reading is
 * clock.h, which is built on this.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_MS_H
#define IDEMIP_MS_H

#include "src/idemip_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief The clock everything is timed against: milliseconds, sixty-four bits.
 *
 * One word on a 64-bit target, two on a 32-bit one, four on a 16-bit one, so it is always a whole
 * number of dumb loads. Milliseconds throughout, so nothing is ever rounded to a second, and a span
 * of 584 million years, so a lifetime the RFCs state in a 32-bit seconds field converts into it
 * whole. It is one scalar, so an interval is one subtraction and a correction for deterministic
 * timing is one addition.
 */
typedef embed_u64 IdemIpMs;

/** @brief The wait of a unit that has no work and no timer. */
#define IDEMIP_TIMEOUT_FOREVER 0xFFFFFFFFu

/** @brief The longest wait to a deadline of the 64-bit clock: half a wrap of the clock of the caller. */
#define IDEMIP_MS_WAIT_MAX 0x7FFFFFFFu

// The assert that this is a whole number of embed_word sits in common.h, where that type is
// declared: this header is under it and cannot see it.

/** @brief Dispatch table. Addressed by offset, so the layout is asserted below. */
typedef struct
{
    IdemIpMs (*from_s)(embed_u32 seconds);
    embed_u32 (*hi)(IdemIpMs t);
    embed_u32 (*lo)(IdemIpMs t);
    IdemIpMs (*join)(embed_u32 hi, embed_u32 lo);
    IdemIpMs (*extend)(embed_u32 *last_ms, embed_u32 *hi, embed_u32 now_ms);
    embed_u32 (*sooner)(embed_u32 until_ms, embed_u32 now_ms, embed_u32 deadline_ms);
    embed_u32 (*nearer)(embed_u32 until_ms, IdemIpMs now, IdemIpMs at);
    embed_u32 (*to_s)(IdemIpMs length);
} MsNs;
EMBED_TABLE_LAYOUT(MsNs, from_s, hi, lo, join, extend, sooner, nearer, to_s);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is
 *         still the whole surface: call through it.
 *  @{ */
IdemIpMs idemip_ms_from_s(embed_u32 seconds);
embed_u32 idemip_ms_hi(IdemIpMs t);
embed_u32 idemip_ms_lo(IdemIpMs t);
IdemIpMs idemip_ms_join(embed_u32 hi, embed_u32 lo);
IdemIpMs idemip_ms_extend(embed_u32 *last_ms, embed_u32 *hi, embed_u32 now_ms);

/**
 * @brief The smaller of two waits: @p until_ms, and the one from @p now_ms to @p deadline_ms.
 *
 * The clock wraps, so a deadline up to half a wrap before the clock is due, and its wait is 0.
 */
embed_u32 idemip_ms_sooner(embed_u32 until_ms, embed_u32 now_ms, embed_u32 deadline_ms);

/**
 * @brief The smaller of two waits: @p until_ms, and the one from @p now to @p at on the 64-bit clock.
 *
 * A unit extends the clock of 32 bits itself, and it has to see each wrap. So the second wait has IDEMIP_MS_WAIT_MAX
 * as its bound.
 */
embed_u32 idemip_ms_nearer(embed_u32 until_ms, IdemIpMs now, IdemIpMs at);

/**
 * @brief The whole seconds of @p length, which is the lifetime of an RFC or a part of one.
 *
 * @warning A span of 2^32 seconds or more wraps. No field of an RFC has one.
 */
embed_u32 idemip_ms_to_s(IdemIpMs length);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's. gcc devirtualizes a call through one down to the
 * inlined body and cannot do that through an extern one, where the table is in another
 * translation unit and every call is a load and an indirect jump.
 */
EMBED_TABLE_STORAGE MsNs ms EMBED_UNUSED = {
    .from_s = idemip_ms_from_s,
    .hi = idemip_ms_hi,
    .lo = idemip_ms_lo,
    .join = idemip_ms_join,
    .extend = idemip_ms_extend,
    .sooner = idemip_ms_sooner,
    .nearer = idemip_ms_nearer,
    .to_s = idemip_ms_to_s,
};

EMBED_END_DECLS

#endif // IDEMIP_MS_H
