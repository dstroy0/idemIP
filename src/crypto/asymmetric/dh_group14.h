// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dh_group14.h
 * @brief The Diffie-Hellman exchange in the group of 2048 bits of RFC 3526 sec 3, group 14.
 *
 * RFC 4253 sec 8 has the exchange: each side has a secret number x and sends 2^x modulo p, and the shared secret is the
 * number of the peer to the power x. The module refuses a number that RFC 8268 sec 4 does not permit.
 *
 * No branch and no address depends on the secret number or on the shared secret.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_DH_GROUP14_H
#define IDEMIP_CRYPTO_ASYMMETRIC_DH_GROUP14_H

#include "src/common.h"

#if IDEMIP_ENABLE_DH_GROUP14

EMBED_BEGIN_DECLS

/** @brief The octets of a public number and of a shared secret, and the most octets of a secret number. */
#define IDEMIP_DH_GROUP14_LEN 256u

/** @brief The fewest octets of a secret number: 224 bits. RFC 3526 sec 8 has 220 bits as the least exponent for this
 * group. */
#define IDEMIP_DH_GROUP14_SECRET_MIN 28u

/** @brief Octets of the working set: three numbers, the table of the power, and the scratch of a product. It must start
 * on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_DH_GROUP14_WORK_BYTES ((((1u << IDEMIP_MODN_WINDOW) + 5u) * IDEMIP_DH_GROUP14_LEN) + 8u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var DhGroup14Ns::public_key write 2^x modulo p at @p out, the public number of the secret number x
 * @var DhGroup14Ns::shared     write y^x modulo p at @p out, the shared secret with the public number @p peer
 * @var DhGroup14Ns::wipe       zero the working set, so nothing of the secret number stays in it
 *
 * @p secret has the @p secret_len octets of x with the high-order octet first, IDEMIP_DH_GROUP14_SECRET_MIN to
 * IDEMIP_DH_GROUP14_LEN. The caller draws them from its random numbers. The time depends on @p secret_len and not on
 * the octets: 40 octets make a call about 6 times shorter than 256. RFC 3526 sec 8 gives 220 to 320 bits as the
 * sufficient size for this group, and sec 1 has more than two times the bits of the strength of the system.
 *
 * The return is EMBED_FALSE where @p secret_len is out of its limits, where x is not in 1 < x < q, with q = (p - 1) / 2
 * (RFC 4253 sec 8), or where a public number or the shared secret is not in 1 < y < p - 1 (RFC 8268 sec 4). Each public
 * number, @p peer and @p out have IDEMIP_DH_GROUP14_LEN octets. @p out can be the same address as an input. The caller
 * does not use @p out after a return of EMBED_FALSE.
 */
typedef struct
{
    embed_bool (*public_key)(uint8_t *work, const uint8_t *secret, size_t secret_len, uint8_t *out);
    embed_bool (*shared)(uint8_t *work, const uint8_t *secret, size_t secret_len, const uint8_t *peer, uint8_t *out);
    void (*wipe)(uint8_t *work);
} DhGroup14Ns;
EMBED_TABLE_LAYOUT(DhGroup14Ns, public_key, shared, wipe);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_dh_group14_public_key(uint8_t *work, const uint8_t *secret, size_t secret_len, uint8_t *out);
embed_bool idemip_dh_group14_shared(uint8_t *work, const uint8_t *secret, size_t secret_len, const uint8_t *peer,
                                    uint8_t *out);
void idemip_dh_group14_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE DhGroup14Ns dh_group14 EMBED_UNUSED = {
    .public_key = idemip_dh_group14_public_key,
    .shared = idemip_dh_group14_shared,
    .wipe = idemip_dh_group14_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_DH_GROUP14

#endif // IDEMIP_CRYPTO_ASYMMETRIC_DH_GROUP14_H
