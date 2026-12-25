// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_ctr.h
 * @brief The counter mode of SP 800-38A sec 6.5 over AES-128 and AES-256.
 *
 * GCM and CCM run on this mode too. They have a counter in the last octets of the block, and a nonce in front of it.
 * Thus the caller tells how many octets the counter has.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_CIPHER_AES_CTR_H
#define IDEMIP_CRYPTO_CIPHER_AES_CTR_H

#include "src/common.h"

#if IDEMIP_ENABLE_AES_CTR

#include "src/crypto/cipher/aes.h" // the cipher, and the size of its working set

EMBED_BEGIN_DECLS

/** @brief Blocks that one call of the cipher gets. The software cipher does two at a time. A call of an accelerator has
 *  a cost of its own, such as a lock and the load of the key. Thus an accelerator gets more. */
#if IDEMIP_AES_ENGINE
#define IDEMIP_AES_CTR_RUN 16u
#else
#define IDEMIP_AES_CTR_RUN 2u
#endif

/** @brief Octets of the working set: the cipher, and the blocks of one run. */
#define IDEMIP_AES_CTR_WORK_BYTES (IDEMIP_AES_WORK_BYTES + (IDEMIP_AES_CTR_RUN * IDEMIP_AES_BLOCK))

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * The working set must start on IDEMIP_ALIGN, because the cipher has words.
 *
 * @var AesCtrNs::key     expand the key of @p len octets at @p key, 16 or 32. It returns EMBED_FALSE for another
 * length.
 * @var AesCtrNs::encrypt encrypt the one block at @p in under that key, and write it at @p out. A mode uses this for
 * the blocks that are not the key stream.
 * @var AesCtrNs::crypt   add the key stream to @p len octets at @p in, and write them at @p out. The two can be the
 * same address. @p counter is the first counter block, and the call moves it to the block behind the last one that it
 * used. The counter is the last @p width octets of that block, 1 to 16, with the high-order octet first. The stream
 * starts at a block, so a message in parts has whole blocks in each part but the last.
 * @var AesCtrNs::wipe    zero the working set, so nothing of the key stays in it
 */
typedef struct
{
    embed_bool (*key)(uint8_t *work, const uint8_t *key, size_t len);
    void (*encrypt)(uint8_t *work, const uint8_t *in, uint8_t *out);
    embed_bool (*crypt)(uint8_t *work, uint8_t *counter, uint32_t width, const uint8_t *in, uint8_t *out, size_t len);
    void (*wipe)(uint8_t *work);
} AesCtrNs;
EMBED_TABLE_LAYOUT(AesCtrNs, key, encrypt, crypt, wipe);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_aes_ctr_key(uint8_t *work, const uint8_t *key, size_t len);
void idemip_aes_ctr_encrypt(uint8_t *work, const uint8_t *in, uint8_t *out);
embed_bool idemip_aes_ctr_crypt(uint8_t *work, uint8_t *counter, uint32_t width, const uint8_t *in, uint8_t *out,
                                size_t len);
void idemip_aes_ctr_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE AesCtrNs aes_ctr EMBED_UNUSED = {
    .key = idemip_aes_ctr_key,
    .encrypt = idemip_aes_ctr_encrypt,
    .crypt = idemip_aes_ctr_crypt,
    .wipe = idemip_aes_ctr_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_CTR

#endif // IDEMIP_CRYPTO_CIPHER_AES_CTR_H
