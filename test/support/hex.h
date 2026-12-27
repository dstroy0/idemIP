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
static inline embed_word from_hex(embed_u8 *out, const char *hex)
{
    embed_word at = 0u;
    for (; hex[at * 2u] != '\0'; at++)
    {
        embed_u8 value = 0u;
        for (embed_word digit = 0u; digit < 2u; digit++)
        {
            const char glyph = hex[(at * 2u) + digit];
            value = (embed_u8)((value << 4) | (embed_u8)((glyph <= '9') ? (glyph - '0') : (glyph - 'a' + 10)));
        }
        out[at] = value;
    }
    return at;
}

#endif // IDEMIP_TEST_HEX_H
