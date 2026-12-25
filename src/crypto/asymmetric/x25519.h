// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x25519.h
 * @brief The function X25519 of RFC 7748 sec 5, for a Diffie-Hellman exchange.
 *
 * No branch and no address depends on the scalar.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_X25519_H
#define IDEMIP_CRYPTO_ASYMMETRIC_X25519_H

#include "src/common.h"

#if IDEMIP_ENABLE_X25519

EMBED_BEGIN_DECLS

/** @brief RFC 7748 sec 5, the octets of a scalar, of a coordinate u and of a shared secret. */
#define IDEMIP_X25519_LEN 32u

/** @brief Octets of the working set: the scalar, eleven elements of the field and the scratch of a product. It must
 * start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_X25519_WORK_BYTES (IDEMIP_X25519_LEN + (11u * 32u) + 64u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var X25519Ns::public_key write X25519(@p scalar, 9) at @p out, the public key of the 32 random octets @p scalar
 * @var X25519Ns::shared     write X25519(@p scalar, @p point) at @p out, the shared secret with the public key @p point
 * of the peer. The return is EMBED_FALSE where the secret is all zeros, which a point of small order gives (RFC 7748
 * sec 6.1). A protocol must not use that secret.
 * @var X25519Ns::wipe       zero the working set, so nothing of the scalar stays in it
 *
 * @p out can be the same address as an input. Each value has IDEMIP_X25519_LEN octets.
 */
typedef struct
{
    void (*public_key)(uint8_t *work, const uint8_t *scalar, uint8_t *out);
    embed_bool (*shared)(uint8_t *work, const uint8_t *scalar, const uint8_t *point, uint8_t *out);
    void (*wipe)(uint8_t *work);
} X25519Ns;
EMBED_TABLE_LAYOUT(X25519Ns, public_key, shared, wipe);

/** @name The entries the table points at.
 *  @{ */
void idemip_x25519_public_key(uint8_t *work, const uint8_t *scalar, uint8_t *out);
embed_bool idemip_x25519_shared(uint8_t *work, const uint8_t *scalar, const uint8_t *point, uint8_t *out);
void idemip_x25519_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE X25519Ns x25519 EMBED_UNUSED = {
    .public_key = idemip_x25519_public_key,
    .shared = idemip_x25519_shared,
    .wipe = idemip_x25519_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_X25519

#endif // IDEMIP_CRYPTO_ASYMMETRIC_X25519_H
