// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mix.h
 * @brief The exclusive or of octets, a word at a time.
 */

#ifndef IDEMIP_CRYPTO_MIX_H
#define IDEMIP_CRYPTO_MIX_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/**
 * @brief Write the exclusive or of the @p len octets at @p left and at @p right to @p out.
 *
 * @p out can be the same address as @p left or @p right. No address needs an alignment. The last octets that are no
 * full word go one at a time.
 */
EMBED_INLINE void idemip_mix(embed_u8 *out, const embed_u8 *left, const embed_u8 *right, embed_word len)
{
    embed_word at = 0u;
    for (; (embed_word)(len - at) >= EMBED_SIZEOF(embed_word); at += EMBED_SIZEOF(embed_word))
    {
        const embed_word one = EMBED_CALL(proxim.load, ProximusCfg, .at = left + at);
        const embed_word two = EMBED_CALL(proxim.load, ProximusCfg, .at = right + at);
        EMBED_CALL(proxim.put, ProximusCfg, .dst = out + at, .val = one ^ two);
    }
    for (; at < len; at++)
    {
        // Explicit cast narrows the promoted result back to its octet.
        out[at] = (embed_u8)(left[at] ^ right[at]);
    }
}

/** @brief The exclusive or of each octet at @p block with @p octet. @p len is a multiple of the octets of a word. */
EMBED_INLINE void idemip_mix_octet(embed_u8 *block, embed_u8 octet, embed_word len)
{
    // All ones over 255 is a word with a 1 in each octet, so the product has the octet in each place.
    const embed_word each = ((embed_word) ~(embed_word)0u / 255u) * octet;
    for (embed_word at = 0u; at < len; at += EMBED_SIZEOF(embed_word))
    {
        const embed_word word = EMBED_CALL(proxim.load, ProximusCfg, .at = block + at);
        EMBED_CALL(proxim.put, ProximusCfg, .dst = block + at, .val = word ^ each);
    }
}

EMBED_END_DECLS

#endif // IDEMIP_CRYPTO_MIX_H
