// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ed25519.h
 * @brief The signature Ed25519 of RFC 8032 sec 5.1.
 *
 * No branch and no address depends on the private key or on a number that comes from it. The verify entry takes public
 * values alone, and its time depends on them.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_ED25519_H
#define IDEMIP_CRYPTO_ASYMMETRIC_ED25519_H

#include "src/common.h"

#if IDEMIP_ENABLE_ED25519

#include "src/crypto/hash/sha512.h" // the size of the working set of the hash

EMBED_BEGIN_DECLS

/** @brief RFC 8032 sec 5.1.5, the octets of a private key and of a public key. */
#define IDEMIP_ED25519_KEY_LEN 32u

/** @brief RFC 8032 sec 5.1.6, the octets of a signature: the point R and the number S. */
#define IDEMIP_ED25519_SIG_LEN 64u

/** @brief Octets of the working set: the hash, a wide number, four digests, 27 elements of the field and the scratch of
 * a product. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_ED25519_WORK_BYTES (IDEMIP_SHA512_WORK_BYTES + (64u * 8u) + (3u * 64u) + 32u + (27u * 32u) + 64u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Ed25519Ns::public_key write the public key of the private key @p seed at @p out. The private key is 32 random
 * octets.
 * @var Ed25519Ns::sign       write the signature of the @p len octets at @p msg under the private key @p seed at @p
 * sig, IDEMIP_ED25519_SIG_LEN octets
 * @var Ed25519Ns::verify     EMBED_TRUE where @p sig is the signature of the @p len octets at @p msg under the public
 * key
 *                            @p key
 * @var Ed25519Ns::wipe       zero the working set, so nothing of a private key stays in it
 */
typedef struct
{
    void (*public_key)(uint8_t *work, const uint8_t *seed, uint8_t *out);
    void (*sign)(uint8_t *work, const uint8_t *seed, const uint8_t *msg, size_t len, uint8_t *sig);
    embed_bool (*verify)(uint8_t *work, const uint8_t *key, const uint8_t *msg, size_t len, const uint8_t *sig);
    void (*wipe)(uint8_t *work);
} Ed25519Ns;
EMBED_TABLE_LAYOUT(Ed25519Ns, public_key, sign, verify, wipe);

/** @name The entries the table points at.
 *  @{ */
void idemip_ed25519_public_key(uint8_t *work, const uint8_t *seed, uint8_t *out);
void idemip_ed25519_sign(uint8_t *work, const uint8_t *seed, const uint8_t *msg, size_t len, uint8_t *sig);
embed_bool idemip_ed25519_verify(uint8_t *work, const uint8_t *key, const uint8_t *msg, size_t len, const uint8_t *sig);
void idemip_ed25519_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE Ed25519Ns ed25519 EMBED_UNUSED = {
    .public_key = idemip_ed25519_public_key,
    .sign = idemip_ed25519_sign,
    .verify = idemip_ed25519_verify,
    .wipe = idemip_ed25519_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ED25519

#endif // IDEMIP_CRYPTO_ASYMMETRIC_ED25519_H
