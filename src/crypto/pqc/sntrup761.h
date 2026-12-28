// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sntrup761.h
 * @brief The key-encapsulation mechanism sntrup761 of Streamlined NTRU Prime.
 *
 * One side makes a key pair and sends the encapsulation key. The peer makes a shared secret and a ciphertext from it,
 * and the decapsulation key gives the same secret from the ciphertext.
 *
 * SSH uses it with X25519 in the key exchange sntrup761x25519-sha512. OpenSSH defines its octets, and this module gives
 * and takes the same ones. For the same random octets it also makes the same key pair and the same ciphertext.
 *
 * No branch and no address depends on a secret, and no secret goes into a division. The count of the attempts of a key
 * generation is public, because an attempt that fails leaves nothing in the key.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_PQC_SNTRUP761_H
#define IDEMIP_CRYPTO_PQC_SNTRUP761_H

#include "src/common.h"

#if IDEMIP_ENABLE_SNTRUP761

#include "src/crypto/hash/sha512.h"   // the size of its working set
#include "src/crypto/random_octets.h" // the source of the seeds

EMBED_BEGIN_DECLS

/** @name The sizes in octets.
 *  @{ */
#define IDEMIP_SNTRUP761_PUBLIC_LEN 1158u ///< the encapsulation key
#define IDEMIP_SNTRUP761_SECRET_LEN 1763u ///< the decapsulation key
#define IDEMIP_SNTRUP761_CIPHER_LEN 1039u ///< the ciphertext
#define IDEMIP_SNTRUP761_SHARED_LEN 32u   ///< the shared secret
/** @} */

/** @brief The place of the encapsulation key in the decapsulation key. */
#define IDEMIP_SNTRUP761_SECRET_AT_PUBLIC 382u

/** @brief Octets of the working set: a hash, four polynomials of 762 numbers, three small ones, and the secret with its
 * hashes. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_SNTRUP761_WORK_BYTES (IDEMIP_SHA512_WORK_BYTES + (4u * 1524u) + (3u * 761u) + 533u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Sntrup761Ns::generate write a new encapsulation key at @p key and its decapsulation key at @p secret
 * @var Sntrup761Ns::encaps   write a shared secret at @p shared and its ciphertext at @p cipher, for the encapsulation
 *                            key @p key of @p key_len octets
 * @var Sntrup761Ns::decaps   write the shared secret of the ciphertext @p cipher at @p shared, with the decapsulation
 *                            key @p secret
 *
 * Each entry returns EMBED_FALSE for a wrong length and where @p random has no octets. generate also returns it where
 * each of 16 attempts gives a polynomial with no inverse, which octets of a good source do not do.
 *
 * A ciphertext that does not come from the key is no error: the shared secret is then a pseudorandom one, and the
 * return does not tell it.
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
} Sntrup761Ns;
EMBED_TABLE_LAYOUT(Sntrup761Ns, generate, encaps, decaps);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_sntrup761_generate(embed_u8 *work, RandomOctets random, embed_u8 *key, embed_u8 *secret);
embed_bool idemip_sntrup761_encaps(embed_u8 *work, RandomOctets random, const embed_u8 *key, embed_word key_len,
                                   embed_u8 *cipher, embed_u8 *shared);
embed_bool idemip_sntrup761_decaps(embed_u8 *work, const embed_u8 *secret, embed_word secret_len,
                                   const embed_u8 *cipher, embed_word cipher_len, embed_u8 *shared);
/** @} */

EMBED_TABLE_STORAGE Sntrup761Ns sntrup761 EMBED_UNUSED = {
    .generate = idemip_sntrup761_generate,
    .encaps = idemip_sntrup761_encaps,
    .decaps = idemip_sntrup761_decaps,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SNTRUP761

#endif // IDEMIP_CRYPTO_PQC_SNTRUP761_H
