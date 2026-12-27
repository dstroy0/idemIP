// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file same_octet.h
 * @brief The compare of two values of 8 bits that are secrets, with bit operations alone.
 *
 * A module reads each entry of a table, and takes the one that a secret selects. The compare has no branch. It has no
 * subtraction either, because MemorySanitizer follows a secret through each bit operation, and not through a borrow.
 * Thus the build of IDEMIP_CONSTANT_TIME sees a branch on the result.
 */

#ifndef IDEMIP_CRYPTO_SAME_OCTET_H
#define IDEMIP_CRYPTO_SAME_OCTET_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/** @brief 1 where @p left and @p right are the same, and 0 where they are not. The two are less than 256. */
EMBED_INLINE embed_u32 idemip_same_octet(embed_u32 left, embed_u32 right)
{
    embed_u32 differs = left ^ right;
    differs |= differs >> 4;
    differs |= differs >> 2;
    differs |= differs >> 1;
    return (differs & 1u) ^ 1u;
}

EMBED_END_DECLS

#endif // IDEMIP_CRYPTO_SAME_OCTET_H
