// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file kdf_counter.h
 * @brief The key derivation of SP 800-108 in counter mode, with HMAC-SHA-256 as its function and a counter of 32 bits.
 *
 * The caller gives the fixed input data: the label, the zero octet, the context and the length, as its protocol has
 * them.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_KDF_KDF_COUNTER_H
#define IDEMIP_CRYPTO_KDF_KDF_COUNTER_H

#include "src/common.h"

#if IDEMIP_ENABLE_KDF_COUNTER

#include "src/sha256.h" // the size of the working set of the HMAC

EMBED_BEGIN_DECLS

/** @brief Octets of the working set: the HMAC, the counter and a pad. It must start on IDEMIP_ALIGN, because the HMAC
 * has words. */
#define IDEMIP_KDF_COUNTER_WORK_BYTES (IDEMIP_SHA256_STREAM_BYTES + 8u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var KdfCounterNs::derive write @p out_len octets at @p out from the key @p key and the fixed input data @p fixed. It
 *                           returns EMBED_FALSE for no octets, and for more than IDEMIP_KDF_COUNTER_BLOCKS_MAX blocks.
 */
typedef struct
{
    embed_bool (*derive)(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *fixed,
                         embed_word fixed_len, embed_u8 *out, embed_word out_len);
} KdfCounterNs;
EMBED_TABLE_LAYOUT(KdfCounterNs, derive);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_kdf_counter_derive(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *fixed,
                                     embed_word fixed_len, embed_u8 *out, embed_word out_len);
/** @} */

EMBED_TABLE_STORAGE KdfCounterNs kdf_counter EMBED_UNUSED = {
    .derive = idemip_kdf_counter_derive,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_KDF_COUNTER

#endif // IDEMIP_CRYPTO_KDF_KDF_COUNTER_H
