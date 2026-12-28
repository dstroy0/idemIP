// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ghash.h
 * @brief The GHASH function of SP 800-38D sec 6.4, which GCM uses.
 *
 * No table and no branch depends on the hash subkey or on the data. The product in the field comes from multiplications
 * of 32-bit words that keep 32 bits of the result, because some processors have a time for the longer product that
 * depends on its operands.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_MAC_GHASH_H
#define IDEMIP_CRYPTO_MAC_GHASH_H

#include "src/common.h"

#if IDEMIP_ENABLE_AES_GCM

EMBED_BEGIN_DECLS

/** @brief SP 800-38D sec 6.3, the block of 128 bits, in octets. */
#define IDEMIP_GHASH_BLOCK 16u

/** @brief Octets of the working set: the nine sums of the subkey and of the value in both bit orders, the value and the
 *         product. */
#define IDEMIP_GHASH_WORK_BYTES 192u

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * The working set must start on IDEMIP_ALIGN, because it has words.
 *
 * @var GhashNs::key   take the hash subkey, IDEMIP_GHASH_BLOCK octets, and start a hash
 * @var GhashNs::begin start a hash under the same subkey
 * @var GhashNs::take  add @p len octets at @p data to the hash. Zeros fill the last block of each call, as GCM fills
 * its two inputs.
 * @var GhashNs::value write the hash of the blocks so far, IDEMIP_GHASH_BLOCK octets, at @p out
 */
typedef struct
{
    void (*key)(embed_u8 *work, const embed_u8 *subkey);
    void (*begin)(embed_u8 *work);
    void (*take)(embed_u8 *work, const embed_u8 *data, embed_word len);
    void (*value)(const embed_u8 *work, embed_u8 *out);
} GhashNs;
EMBED_TABLE_LAYOUT(GhashNs, key, begin, take, value);

/** @name The entries the table points at.
 *  @{ */
void idemip_ghash_key(embed_u8 *work, const embed_u8 *subkey);
void idemip_ghash_begin(embed_u8 *work);
void idemip_ghash_take(embed_u8 *work, const embed_u8 *data, embed_word len);
void idemip_ghash_value(const embed_u8 *work, embed_u8 *out);
/** @} */

EMBED_TABLE_STORAGE GhashNs ghash EMBED_UNUSED = {
    .key = idemip_ghash_key,
    .begin = idemip_ghash_begin,
    .take = idemip_ghash_take,
    .value = idemip_ghash_value,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_GCM

#endif // IDEMIP_CRYPTO_MAC_GHASH_H
