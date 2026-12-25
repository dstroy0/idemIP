// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_gcm.h
 * @brief AES-128-GCM and AES-256-GCM (SP 800-38D, RFC 5116 sec 5.1 and sec 5.2).
 *
 * The nonce has 12 octets and the tag has 16, as RFC 5116 has them. The open entry checks the tag before it decrypts.
 * Thus it writes no octet of a record that is not right.
 */

#ifndef IDEMIP_CRYPTO_AEAD_AES_GCM_H
#define IDEMIP_CRYPTO_AEAD_AES_GCM_H

#include "src/common.h"

#if IDEMIP_ENABLE_AES_GCM

#include "src/crypto/aead/aead.h"      // the record, and the shape of the table
#include "src/crypto/cipher/aes_ctr.h" // the size of the working set of the counter mode
#include "src/crypto/mac/ghash.h"      // the size of the working set of the hash

EMBED_BEGIN_DECLS

/** @brief Octets of the working set: the counter mode, the hash, the counter block and the tag. It must start on
 *         IDEMIP_ALIGN, because it has words. */
#define IDEMIP_AES_GCM_WORK_BYTES (IDEMIP_AES_CTR_WORK_BYTES + IDEMIP_GHASH_WORK_BYTES + (2u * IDEMIP_AES_BLOCK))

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_aes_gcm_key(uint8_t *work, const uint8_t *key, size_t len);
embed_bool idemip_aes_gcm_seal(uint8_t *work, const AeadRecord *record, uint8_t *tag);
embed_bool idemip_aes_gcm_open(uint8_t *work, const AeadRecord *record, const uint8_t *tag);
void idemip_aes_gcm_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE AeadNs aes_gcm EMBED_UNUSED = {
    .key = idemip_aes_gcm_key,
    .seal = idemip_aes_gcm_seal,
    .open = idemip_aes_gcm_open,
    .wipe = idemip_aes_gcm_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_GCM

#endif // IDEMIP_CRYPTO_AEAD_AES_GCM_H
