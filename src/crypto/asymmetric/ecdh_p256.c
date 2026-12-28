// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ecdh_p256.c
 * @brief The Diffie-Hellman exchange on the curve P-256, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/ecdh_p256.h"

#if IDEMIP_ENABLE_ECDH_P256

EMBED_BEGIN_DECLS

#define ECDH_WORK(w) ((P256Work *)(void *)(w))

embed_bool idemip_ecdh_p256_generate(embed_u8 *work, RandomOctets random, embed_u8 *secret, embed_u8 *out)
{
    const embed_bool good = idemip_p256_generate(ECDH_WORK(work), random, secret, out);
    return good;
}

embed_bool idemip_ecdh_p256_public_key(embed_u8 *work, const embed_u8 *secret, embed_u8 *out)
{
    const embed_bool good = idemip_p256_public(ECDH_WORK(work), secret, out);
    return good;
}

// The secret number is from 1 to n - 1 and the point of the peer has the prime order n, so the common point is not the
// identity.
//
// RFC 5903 sec 7: "Each component MUST have bit length as given in the following table." It is 256 bits here, with
// zeros in front where the number is shorter.
embed_bool idemip_ecdh_p256_shared(embed_u8 *work, const embed_u8 *secret, const embed_u8 *peer, embed_u8 *out)
{
    P256Work *const set = ECDH_WORK(work);
    idemip_modn_begin();
    embed_u32 good = idemip_p256_scalar(set->scalar, secret) & idemip_p256_read(set, peer);
    if (good != 0u)
    {
        idemip_p256_mul(set, set->scalar);
        good = idemip_p256_affine(set, set->chosen.x, set->chosen.y);
        idemip_modn_write(out, IDEMIP_ECDH_P256_LEN, set->chosen.x);
    }
    idemip_modn_end();
    return (embed_bool)(good != 0u);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ECDH_P256
