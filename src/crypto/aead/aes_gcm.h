// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_gcm.h
 * @brief AES-128-GCM and AES-256-GCM (SP 800-38D, RFC 5116 sec 5.1 and sec 5.2).
 *
 * The nonce has 12 octets and the tag has 16, as RFC 5116 has them. The open entry checks the tag before it decrypts.
 * Thus it writes no octet of a record that is not right.
 *
 * The table aes_gcm_parts opens a record that is longer than the buffer of its receiver.
 */

#ifndef IDEMIP_CRYPTO_AEAD_AES_GCM_H
#define IDEMIP_CRYPTO_AEAD_AES_GCM_H

#include "src/common.h"

#if IDEMIP_ENABLE_AES_GCM

#include "src/crypto/aead/aead.h"      // the record, and the shape of the table
#include "src/crypto/cipher/aes_ctr.h" // the size of the working set of the counter mode
#include "src/crypto/mac/ghash.h"      // the size of the working set of the hash

EMBED_BEGIN_DECLS

/** @brief Octets of the working set: the counter mode, the hash, the counter block, the tag and the two lengths. It
 *         must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_AES_GCM_WORK_BYTES (IDEMIP_AES_CTR_WORK_BYTES + IDEMIP_GHASH_WORK_BYTES + (3u * IDEMIP_AES_BLOCK))

/**
 * @brief Dispatch table of a record that comes in parts. The assert below holds its layout.
 *
 * The working set has the key of the key entry of aes_gcm. The ciphertext goes through take, check compares the tag,
 * and part then decrypts the same ciphertext. Thus the receiver keeps the ciphertext, but in pieces of its own. No part
 * gives an octet of a record before its tag is right. Each refusal ends the record, and only begin starts one more. A
 * call of the key, seal or open entry of aes_gcm on the same working set ends it too.
 *
 * @var AesGcmPartsNs::begin start the record that has the nonce and the associated data of @p record. The text of
 *                           @p record is unread. It returns EMBED_FALSE for a record that GCM does not have.
 * @var AesGcmPartsNs::take  hash the next @p len octets of ciphertext at @p in. Each call but the last has a multiple
 * of 16 octets. It returns EMBED_FALSE behind a shorter call, behind check, and for a text that is too long.
 * @var AesGcmPartsNs::check whether @p tag, IDEMIP_AEAD_TAG_LEN octets, is the tag of the record. EMBED_TRUE starts the
 *                           text for part.
 * @var AesGcmPartsNs::part  decrypt the next @p len octets of ciphertext at @p in, and write them at @p out. The two
 * can be the same address. Each part but the last has a multiple of 16 octets. It returns EMBED_FALSE, and writes
 * nothing, where check did not give EMBED_TRUE, behind a shorter part, and for more octets than take had.
 */
typedef struct
{
    embed_bool (*begin)(uint8_t *work, const AeadRecord *record);
    embed_bool (*take)(uint8_t *work, const uint8_t *in, size_t len);
    embed_bool (*check)(uint8_t *work, const uint8_t *tag);
    embed_bool (*part)(uint8_t *work, const uint8_t *in, uint8_t *out, size_t len);
} AesGcmPartsNs;
EMBED_TABLE_LAYOUT(AesGcmPartsNs, begin, take, check, part);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_aes_gcm_key(uint8_t *work, const uint8_t *key, size_t len);
embed_bool idemip_aes_gcm_seal(uint8_t *work, const AeadRecord *record, uint8_t *tag);
embed_bool idemip_aes_gcm_open(uint8_t *work, const AeadRecord *record, const uint8_t *tag);
void idemip_aes_gcm_wipe(uint8_t *work);
embed_bool idemip_aes_gcm_begin(uint8_t *work, const AeadRecord *record);
embed_bool idemip_aes_gcm_take(uint8_t *work, const uint8_t *in, size_t len);
embed_bool idemip_aes_gcm_check(uint8_t *work, const uint8_t *tag);
embed_bool idemip_aes_gcm_part(uint8_t *work, const uint8_t *in, uint8_t *out, size_t len);
/** @} */

EMBED_TABLE_STORAGE AeadNs aes_gcm EMBED_UNUSED = {
    .key = idemip_aes_gcm_key,
    .seal = idemip_aes_gcm_seal,
    .open = idemip_aes_gcm_open,
    .wipe = idemip_aes_gcm_wipe,
};

EMBED_TABLE_STORAGE AesGcmPartsNs aes_gcm_parts EMBED_UNUSED = {
    .begin = idemip_aes_gcm_begin,
    .take = idemip_aes_gcm_take,
    .check = idemip_aes_gcm_check,
    .part = idemip_aes_gcm_part,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_GCM

#endif // IDEMIP_CRYPTO_AEAD_AES_GCM_H
