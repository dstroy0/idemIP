// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes.h
 * @brief FIPS 197 AES-128 and AES-256, the forward cipher over blocks.
 *
 * Each mode in this library runs the cipher in the forward direction alone. Thus the inverse cipher is not here.
 *
 * No table and no branch depends on the key or on the data. Thus the time of a call shows neither. The cipher has its
 * state as eight planes of bits, and the S-box is a circuit of logic gates over them. One pass does two blocks.
 *
 * Where IDEMIP_AES_ENGINE is 1, the accelerator of aes_engine.h does the cipher, and the working set has the key.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_CIPHER_AES_H
#define IDEMIP_CRYPTO_CIPHER_AES_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/** @brief FIPS 197 sec 3.1, the block of 128 bits, in octets. */
#define IDEMIP_AES_BLOCK 16u

/** @brief FIPS 197 sec 5, the key of AES-128, in octets. */
#define IDEMIP_AES128_KEY_LEN 16u

/** @brief FIPS 197 sec 5, the key of AES-256, in octets. */
#define IDEMIP_AES256_KEY_LEN 32u

/** @brief Octets in front of the round keys: the planes, the count of the rounds and a pad. */
#define IDEMIP_AES_HEAD_BYTES 40u

#if IDEMIP_AES_ENGINE

/** @brief Octets of the working set for a key of AES-128: the head and the key, which the accelerator expands. */
#define IDEMIP_AES128_WORK_BYTES (IDEMIP_AES_HEAD_BYTES + IDEMIP_AES128_KEY_LEN)

/** @brief Octets of the working set for a key of each length: the head and the key of AES-256. */
#define IDEMIP_AES_WORK_BYTES (IDEMIP_AES_HEAD_BYTES + IDEMIP_AES256_KEY_LEN)

#else

/** @brief Octets of the working set for a key of AES-128: the head and the eleven round keys. */
#define IDEMIP_AES128_WORK_BYTES (IDEMIP_AES_HEAD_BYTES + (11u * IDEMIP_AES_BLOCK))

/** @brief Octets of the working set for a key of each length: the head and the fifteen round keys of AES-256. */
#define IDEMIP_AES_WORK_BYTES (IDEMIP_AES_HEAD_BYTES + (15u * IDEMIP_AES_BLOCK))

#endif

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * The working set must start on IDEMIP_ALIGN, because the planes are words.
 *
 * @var AesNs::key     expand the key of @p len octets at @p key into @p work. It returns EMBED_FALSE for a length that
 *                     is not one of the two, and @p work then stays as it was.
 * @var AesNs::encrypt encrypt @p blocks blocks at @p in, each one for itself, and write them at @p out. The two can be
 *                     the same address.
 */
typedef struct
{
    embed_bool (*key)(embed_u8 *work, const embed_u8 *key, embed_word len);
    void (*encrypt)(embed_u8 *work, const embed_u8 *in, embed_u8 *out, embed_word blocks);
} AesNs;
EMBED_TABLE_LAYOUT(AesNs, key, encrypt);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_aes_key(embed_u8 *work, const embed_u8 *key, embed_word len);
void idemip_aes_encrypt(embed_u8 *work, const embed_u8 *in, embed_u8 *out, embed_word blocks);
/** @} */

EMBED_TABLE_STORAGE AesNs aes EMBED_UNUSED = {
    .key = idemip_aes_key,
    .encrypt = idemip_aes_encrypt,
};

EMBED_END_DECLS

#endif // IDEMIP_CRYPTO_CIPHER_AES_H
