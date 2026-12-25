// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file same.h
 * @brief A compare for tags, MACs and digests, whose time does not show where the first difference is.
 */

#ifndef IDEMIP_CRYPTO_SAME_H
#define IDEMIP_CRYPTO_SAME_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/**
 * @brief EMBED_TRUE where the @p len octets at @p left and at @p right are the same.
 *
 * The compare reads each octet of the two, and its one branch is the result. RFC 8439 sec 4: "implementation MUST use a
 * constant-time comparison function".
 */
EMBED_INLINE embed_bool idemip_same(const uint8_t *left, const uint8_t *right, size_t len)
{
    embed_word difference = 0u;
    size_t at = 0u;
    for (; (len - at) >= sizeof(embed_word); at += sizeof(embed_word))
    {
        const embed_word one = EMBED_CALL(proxim.load, ProximusCfg, .at = left + at);
        const embed_word two = EMBED_CALL(proxim.load, ProximusCfg, .at = right + at);
        difference |= one ^ two;
    }
    // The last octets that are no full word.
    for (; at < len; at++)
    {
        difference |= (embed_word)(left[at] ^ right[at]);
    }
    return (embed_bool)(difference == 0u);
}

EMBED_END_DECLS

#endif // IDEMIP_CRYPTO_SAME_H
