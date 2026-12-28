// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file scale.h
 * @brief A value times one number over another one, in words of 32 bits.
 *
 * The product of two windows has 64 bits. A machine word of 32 bits has no divide for it, and a compiler then calls its
 * own runtime. Each step here is an operation of 32 bits, so the object code has no such call.
 */

#ifndef IDEMIP_SCALE_H
#define IDEMIP_SCALE_H

#include "src/idemip_config.h"

EMBED_BEGIN_DECLS

/**
 * @brief The quotient of @p value times @p by, plus @p rest, over @p over, rounded down.
 * @param value The first factor.
 * @param by    The second factor.
 * @param over  The divisor. It is not zero.
 * @param rest  What the product takes before the divide, and then the remainder [BORROWS].
 * @return      The quotient. One past 32 bits gives 0xFFFFFFFF, and its remainder is 0.
 */
embed_u32 idemip_scale(embed_u32 value, embed_u32 by, embed_u32 over, embed_u32 *rest);

/** @brief The sum of @p one and @p other, and 0xFFFFFFFF where it does not fit. */
EMBED_INLINE embed_u32 idemip_sum(embed_u32 one, embed_u32 other)
{
    const embed_u32 sum = one + other;
    return (sum < one) ? 0xFFFFFFFFu : sum;
}

EMBED_END_DECLS

#endif // IDEMIP_SCALE_H
