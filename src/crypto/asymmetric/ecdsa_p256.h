// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ecdsa_p256.h
 * @brief The deterministic ECDSA of FIPS 186-5 sec 6 on the curve P-256 with SHA-256.
 *
 * The per-message secret number comes from the private key and the message, as FIPS 186-5 sec A.3.3 and RFC 6979 tell.
 * Thus a signature needs no random numbers.
 *
 * No branch and no address depends on the private key or on a per-message secret number. A call that has one of them
 * zeros its working set before it returns.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_ECDSA_P256_H
#define IDEMIP_CRYPTO_ASYMMETRIC_ECDSA_P256_H

#include "src/common.h"

#if IDEMIP_ENABLE_ECDSA_P256

#include "src/crypto/asymmetric/p256.h" // the working set of the curve
#include "src/sha256.h"                 // the working set of the hash

EMBED_BEGIN_DECLS

/** @brief The octets of a private key, with the high-order octet first. */
#define IDEMIP_ECDSA_P256_SECRET_LEN 32u

/** @brief The octets of a public key: 0x04, x and y. */
#define IDEMIP_ECDSA_P256_PUBLIC_LEN IDEMIP_P256_PUBLIC_LEN

/** @brief The octets of a signature: r and s, each with the high-order octet first. */
#define IDEMIP_ECDSA_P256_SIG_LEN 64u

/** @brief Octets of the working set: that of the curve, that of the hash, the key and the value of the generator with
 * its seed, and four numbers. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_ECDSA_P256_WORK_BYTES (EMBED_SIZEOF(P256Work) + IDEMIP_SHA256_STREAM_BYTES + (8u * 32u))

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * * @var EcdsaP256Ns::generate   draw a new private key from @p random to @p secret, and write its public key at @p out
 * @var EcdsaP256Ns::public_key write the public key of the private key @p secret at @p out
 * @var EcdsaP256Ns::sign       write the signature of the @p len octets at @p msg under @p secret at @p out
 * @var EcdsaP256Ns::verify     EMBED_TRUE where @p sig is a signature of the @p len octets at @p msg under the public
 *                              key @p key, which must be a point of the curve
 *
 * generate returns EMBED_FALSE where the source has no octets, or where they give no key, which occurs one time in
 * 2^32. The caller can call it again. public_key and sign return EMBED_FALSE where the private key is not from 1 to n
 * - 1. sign also returns it with zeros at @p out where r or s is 0, or after a fault of the arithmetic. FIPS 186-5 sec
 * 6 permits a key of ECDSA for signatures alone.
 */
typedef struct
{
    embed_bool (*generate)(embed_u8 *work, RandomOctets random, embed_u8 *secret, embed_u8 *out);
    embed_bool (*public_key)(embed_u8 *work, const embed_u8 *secret, embed_u8 *out);
    embed_bool (*sign)(embed_u8 *work, const embed_u8 *secret, const embed_u8 *msg, embed_word len, embed_u8 *out);
    embed_bool (*verify)(embed_u8 *work, const embed_u8 *key, const embed_u8 *msg, embed_word len, const embed_u8 *sig);
} EcdsaP256Ns;
EMBED_TABLE_LAYOUT(EcdsaP256Ns, generate, public_key, sign, verify);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_ecdsa_p256_generate(embed_u8 *work, RandomOctets random, embed_u8 *secret, embed_u8 *out);
embed_bool idemip_ecdsa_p256_public_key(embed_u8 *work, const embed_u8 *secret, embed_u8 *out);
embed_bool idemip_ecdsa_p256_sign(embed_u8 *work, const embed_u8 *secret, const embed_u8 *msg, embed_word len,
                                  embed_u8 *out);
embed_bool idemip_ecdsa_p256_verify(embed_u8 *work, const embed_u8 *key, const embed_u8 *msg, embed_word len,
                                    const embed_u8 *sig);
/** @} */

EMBED_TABLE_STORAGE EcdsaP256Ns ecdsa_p256 EMBED_UNUSED = {
    .generate = idemip_ecdsa_p256_generate,
    .public_key = idemip_ecdsa_p256_public_key,
    .sign = idemip_ecdsa_p256_sign,
    .verify = idemip_ecdsa_p256_verify,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ECDSA_P256

#endif // IDEMIP_CRYPTO_ASYMMETRIC_ECDSA_P256_H
