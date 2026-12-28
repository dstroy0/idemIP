// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ecdh_p256.h
 * @brief The Diffie-Hellman exchange on the curve P-256, the 256-bit random ECP group of RFC 5903 sec 3.1.
 *
 * No branch and no address depends on the secret number or on the shared secret. Each call zeros its working set before
 * it returns.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_ECDH_P256_H
#define IDEMIP_CRYPTO_ASYMMETRIC_ECDH_P256_H

#include "src/common.h"

#if IDEMIP_ENABLE_ECDH_P256

#include "src/crypto/asymmetric/p256.h" // the working set of the curve

EMBED_BEGIN_DECLS

/** @brief The octets of a secret number and of a shared secret, with the high-order octet first. */
#define IDEMIP_ECDH_P256_LEN 32u

/** @brief The octets of a public key: 0x04, x and y. */
#define IDEMIP_ECDH_P256_PUBLIC_LEN IDEMIP_P256_PUBLIC_LEN

/** @brief Octets of the working set. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_ECDH_P256_WORK_BYTES (EMBED_SIZEOF(P256Work))

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * * @var EcdhP256Ns::generate   draw a new secret number from @p random to @p secret, and write its public key at @p
 * out
 * @var EcdhP256Ns::public_key write the public key of the secret number @p secret at @p out
 * @var EcdhP256Ns::shared     write the shared secret with the public key @p peer at @p out: the x coordinate of the
 *                             common point, as RFC 5903 sec 7 has it
 *
 * generate returns EMBED_FALSE where the source has no octets, or where they give no key, which occurs one time in
 * 2^32. The caller can call it again. The others return EMBED_FALSE where the secret number is not from 1 to n - 1, or
 * where @p peer is no point of the curve.
 */
typedef struct
{
    embed_bool (*generate)(embed_u8 *work, RandomOctets random, embed_u8 *secret, embed_u8 *out);
    embed_bool (*public_key)(embed_u8 *work, const embed_u8 *secret, embed_u8 *out);
    embed_bool (*shared)(embed_u8 *work, const embed_u8 *secret, const embed_u8 *peer, embed_u8 *out);
} EcdhP256Ns;
EMBED_TABLE_LAYOUT(EcdhP256Ns, generate, public_key, shared);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_ecdh_p256_generate(embed_u8 *work, RandomOctets random, embed_u8 *secret, embed_u8 *out);
embed_bool idemip_ecdh_p256_public_key(embed_u8 *work, const embed_u8 *secret, embed_u8 *out);
embed_bool idemip_ecdh_p256_shared(embed_u8 *work, const embed_u8 *secret, const embed_u8 *peer, embed_u8 *out);
/** @} */

EMBED_TABLE_STORAGE EcdhP256Ns ecdh_p256 EMBED_UNUSED = {
    .generate = idemip_ecdh_p256_generate,
    .public_key = idemip_ecdh_p256_public_key,
    .shared = idemip_ecdh_p256_shared,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ECDH_P256

#endif // IDEMIP_CRYPTO_ASYMMETRIC_ECDH_P256_H
