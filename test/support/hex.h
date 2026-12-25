// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file hex.h
 * @brief The octets of a value that a document prints as hexadecimal text.
 */

#ifndef IDEMIP_TEST_HEX_H
#define IDEMIP_TEST_HEX_H

#include "src/common.h"

/** @brief The octets of the text @p hex, at @p out. The return is their number. */
static inline size_t from_hex(uint8_t *out, const char *hex)
{
    size_t at = 0u;
    for (; hex[at * 2u] != '\0'; at++)
    {
        uint8_t value = 0u;
        for (size_t digit = 0u; digit < 2u; digit++)
        {
            const char glyph = hex[(at * 2u) + digit];
            value = (uint8_t)((value << 4) | (uint8_t)((glyph <= '9') ? (glyph - '0') : (glyph - 'a' + 10)));
        }
        out[at] = value;
    }
    return at;
}

#endif // IDEMIP_TEST_HEX_H
