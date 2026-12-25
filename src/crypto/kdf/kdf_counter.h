// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
 *                           returns EMBED_FALSE for no octets, and for more octets than the counter has blocks for.
 * @var KdfCounterNs::wipe   zero the working set, so nothing of a key stays in it
 */
typedef struct
{
    embed_bool (*derive)(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *fixed, size_t fixed_len,
                         uint8_t *out, size_t out_len);
    void (*wipe)(uint8_t *work);
} KdfCounterNs;
EMBED_TABLE_LAYOUT(KdfCounterNs, derive, wipe);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_kdf_counter_derive(uint8_t *work, const uint8_t *key, size_t key_len, const uint8_t *fixed,
                                     size_t fixed_len, uint8_t *out, size_t out_len);
void idemip_kdf_counter_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE KdfCounterNs kdf_counter EMBED_UNUSED = {
    .derive = idemip_kdf_counter_derive,
    .wipe = idemip_kdf_counter_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_KDF_COUNTER

#endif // IDEMIP_CRYPTO_KDF_KDF_COUNTER_H
