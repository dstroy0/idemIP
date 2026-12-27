// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file scale.c
 * @brief The product of two words of 32 bits, over a third one.
 *
 * The product is in two words. The divide is algorithm D of Knuth, The Art of Computer Programming, volume 2,
 * sec 4.3.1, with digits of 16 bits. So each quotient of a digit is a divide of 32 bits.
 */

#include "src/scale.h"

EMBED_BEGIN_DECLS

// One digit of the quotient. @p over has its high bit set, and @p rest is less than it. The top half of the divisor
// gives a guess that is at most two too high, and the low half of the divisor corrects it.
static embed_u32 scale_digit(embed_u32 *rest, embed_u32 next, embed_u32 over)
{
    const embed_u32 top = over >> 16;
    const embed_u32 bottom = over & 0xFFFFu;
    embed_u32 digit = *rest / top;
    embed_u32 left = *rest % top;
    while (left <= 0xFFFFu && (digit > 0xFFFFu || (digit * bottom) > ((left << 16) | next)))
    {
        digit--;
        left += top;
    }
    // The two terms can wrap, and their difference is less than the divisor.
    *rest = ((*rest << 16) | next) - (digit * over);
    return digit;
}

embed_u32 idemip_scale(embed_u32 value, embed_u32 by, embed_u32 over, embed_u32 *rest)
{
    // The product, from four products of halves. No sum below wraps, but for the one with the carry.
    const embed_u32 low = (value & 0xFFFFu) * (by & 0xFFFFu);
    const embed_u32 middle = ((value >> 16) * (by & 0xFFFFu)) + (low >> 16);
    const embed_u32 cross = ((value & 0xFFFFu) * (by >> 16)) + (middle & 0xFFFFu);
    const embed_u32 product = (cross << 16) | (low & 0xFFFFu);
    embed_u32 below = product + *rest;
    const embed_u32 carry = (below < product) ? 1u : 0u;
    embed_u32 above = ((value >> 16) * (by >> 16)) + (middle >> 16) + (cross >> 16) + carry;
    if (above >= over)
    {
        *rest = 0u;
        return 0xFFFFFFFFu;
    }
    if (over <= 0xFFFFu)
    {
        // The remainder has 16 bits, so it and the next digit are one word.
        const embed_u32 first = (above << 16) | (below >> 16);
        const embed_u32 second = ((first % over) << 16) | (below & 0xFFFFu);
        *rest = second % over;
        return ((first / over) << 16) | (second / over);
    }
    embed_u32 shift = 0u;
    embed_u32 divisor = over;
    while ((divisor & 0x80000000u) == 0u)
    {
        divisor <<= 1;
        shift++;
    }
    // Two shifts, because one by 32 has no value.
    above = (above << shift) | ((below >> 1) >> (31u - shift));
    below <<= shift;
    const embed_u32 first = scale_digit(&above, below >> 16, divisor);
    const embed_u32 second = scale_digit(&above, below & 0xFFFFu, divisor);
    *rest = above >> shift;
    return (first << 16) | second;
}

EMBED_END_DECLS
