// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static uint32_t scale_digit(uint32_t *rest, uint32_t next, uint32_t over)
{
    const uint32_t top = over >> 16;
    const uint32_t bottom = over & 0xFFFFu;
    uint32_t digit = *rest / top;
    uint32_t left = *rest % top;
    while (left <= 0xFFFFu && (digit > 0xFFFFu || (digit * bottom) > ((left << 16) | next)))
    {
        digit--;
        left += top;
    }
    // The two terms can wrap, and their difference is less than the divisor.
    *rest = ((*rest << 16) | next) - (digit * over);
    return digit;
}

uint32_t idemip_scale(uint32_t value, uint32_t by, uint32_t over, uint32_t *rest)
{
    // The product, from four products of halves. No sum below wraps, but for the one with the carry.
    const uint32_t low = (value & 0xFFFFu) * (by & 0xFFFFu);
    const uint32_t middle = ((value >> 16) * (by & 0xFFFFu)) + (low >> 16);
    const uint32_t cross = ((value & 0xFFFFu) * (by >> 16)) + (middle & 0xFFFFu);
    const uint32_t product = (cross << 16) | (low & 0xFFFFu);
    uint32_t below = product + *rest;
    const uint32_t carry = (below < product) ? 1u : 0u;
    uint32_t above = ((value >> 16) * (by >> 16)) + (middle >> 16) + (cross >> 16) + carry;
    if (above >= over)
    {
        *rest = 0u;
        return 0xFFFFFFFFu;
    }
    if (over <= 0xFFFFu)
    {
        // The remainder has 16 bits, so it and the next digit are one word.
        const uint32_t first = (above << 16) | (below >> 16);
        const uint32_t second = ((first % over) << 16) | (below & 0xFFFFu);
        *rest = second % over;
        return ((first / over) << 16) | (second / over);
    }
    uint32_t shift = 0u;
    uint32_t divisor = over;
    while ((divisor & 0x80000000u) == 0u)
    {
        divisor <<= 1;
        shift++;
    }
    // Two shifts, because one by 32 has no value.
    above = (above << shift) | ((below >> 1) >> (31u - shift));
    below <<= shift;
    const uint32_t first = scale_digit(&above, below >> 16, divisor);
    const uint32_t second = scale_digit(&above, below & 0xFFFFu, divisor);
    *rest = above >> shift;
    return (first << 16) | second;
}

EMBED_END_DECLS
