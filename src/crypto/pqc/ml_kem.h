// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ml_kem.h
 * @brief The key-encapsulation mechanism ML-KEM-768 of FIPS 203.
 *
 * One side makes a key pair and sends the encapsulation key. The peer makes a shared secret and a ciphertext from it,
 * and the decapsulation key gives the same secret from the ciphertext.
 *
 * The module draws the random octets itself, from the function that the caller gives. It has no entry that takes a
 * seed, because FIPS 203 sec 3.3 permits one for tests alone. A test gives the seed through that function.
 *
 * No branch and no address depends on a secret, and no secret goes into a division. The matrix comes from the public
 * key, and the count of its samples is public too.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_PQC_ML_KEM_H
#define IDEMIP_CRYPTO_PQC_ML_KEM_H

#include "src/common.h"

#if IDEMIP_ENABLE_ML_KEM

#include "src/crypto/hash/sha3.h"     // the size of a sponge
#include "src/crypto/random_octets.h" // the source of the seeds

EMBED_BEGIN_DECLS

/** @name The sizes of ML-KEM-768 in octets, FIPS 203 sec 8.
 *  @{ */
#define IDEMIP_ML_KEM_PUBLIC_LEN 1184u ///< the encapsulation key
#define IDEMIP_ML_KEM_SECRET_LEN 2400u ///< the decapsulation key
#define IDEMIP_ML_KEM_CIPHER_LEN 1088u ///< the ciphertext
#define IDEMIP_ML_KEM_SHARED_LEN 32u   ///< the shared secret
/** @} */

/** @brief Octets of the working set: the sponge, five polynomials, one part of a ciphertext, four seeds and a flag. It
 * must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_ML_KEM_WORK_BYTES (IDEMIP_SHA3_WORK_BYTES + (5u * 512u) + 320u + (5u * 32u) + 8u)

/** @brief Octets of the room that the check of a key pair writes to: a ciphertext and two shared secrets. */
#define IDEMIP_ML_KEM_CHECK_BYTES (IDEMIP_ML_KEM_CIPHER_LEN + (2u * IDEMIP_ML_KEM_SHARED_LEN))

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var MlKemNs::generate write a new encapsulation key at @p key and its decapsulation key at @p secret
 * @var MlKemNs::encaps   write a shared secret at @p shared and its ciphertext at @p cipher, for the encapsulation key
 *                        @p key of @p key_len octets
 * @var MlKemNs::decaps   write the shared secret of the ciphertext @p cipher at @p shared, with the decapsulation key
 *                        @p secret
 * @var MlKemNs::check    EMBED_TRUE where the key pair @p key and @p secret from a different source passes the checks
 *                        of FIPS 203 sec 7.1. @p room has IDEMIP_ML_KEM_CHECK_BYTES, and a shared secret stays in it
 *
 * @p random must have 192 bits of security strength or more, as FIPS 203 sec 3.3 has it.
 *
 * generate returns EMBED_FALSE where @p random has no octets. encaps also returns it for a key that FIPS 203 sec 7.2
 * refuses. decaps returns it for a key or a ciphertext that sec 7.3 refuses. A ciphertext that does not come from the
 * key is no error: the shared secret is then a pseudorandom one, and the return does not tell it.
 *
 * The working set keeps the secrets of the call until the release of its cell. After a return of EMBED_FALSE it wrote
 * nothing to its outputs.
 */
typedef struct
{
    embed_bool (*generate)(embed_u8 *work, RandomOctets random, embed_u8 *key, embed_u8 *secret);
    embed_bool (*encaps)(embed_u8 *work, RandomOctets random, const embed_u8 *key, embed_word key_len, embed_u8 *cipher,
                         embed_u8 *shared);
    embed_bool (*decaps)(embed_u8 *work, const embed_u8 *secret, embed_word secret_len, const embed_u8 *cipher,
                         embed_word cipher_len, embed_u8 *shared);
    embed_bool (*check)(embed_u8 *work, RandomOctets random, const embed_u8 *key, embed_word key_len,
                        const embed_u8 *secret, embed_word secret_len, embed_u8 *room);
} MlKemNs;
EMBED_TABLE_LAYOUT(MlKemNs, generate, encaps, decaps, check);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_ml_kem_generate(embed_u8 *work, RandomOctets random, embed_u8 *key, embed_u8 *secret);
embed_bool idemip_ml_kem_encaps(embed_u8 *work, RandomOctets random, const embed_u8 *key, embed_word key_len,
                                embed_u8 *cipher, embed_u8 *shared);
embed_bool idemip_ml_kem_decaps(embed_u8 *work, const embed_u8 *secret, embed_word secret_len, const embed_u8 *cipher,
                                embed_word cipher_len, embed_u8 *shared);
embed_bool idemip_ml_kem_check(embed_u8 *work, RandomOctets random, const embed_u8 *key, embed_word key_len,
                               const embed_u8 *secret, embed_word secret_len, embed_u8 *room);
/** @} */

EMBED_TABLE_STORAGE MlKemNs ml_kem EMBED_UNUSED = {
    .generate = idemip_ml_kem_generate,
    .encaps = idemip_ml_kem_encaps,
    .decaps = idemip_ml_kem_decaps,
    .check = idemip_ml_kem_check,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ML_KEM

#endif // IDEMIP_CRYPTO_PQC_ML_KEM_H
