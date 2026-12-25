// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

static void ecdh_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_ECDH_P256_WORK_BYTES);
}

embed_bool idemip_ecdh_p256_generate(uint8_t *work, RandomOctets random, uint8_t *secret, uint8_t *out)
{
    const embed_bool good = idemip_p256_generate(ECDH_WORK(work), random, secret, out);
    ecdh_wipe(work);
    return good;
}

embed_bool idemip_ecdh_p256_public_key(uint8_t *work, const uint8_t *secret, uint8_t *out)
{
    const embed_bool good = idemip_p256_public(ECDH_WORK(work), secret, out);
    ecdh_wipe(work);
    return good;
}

// The secret number is from 1 to n - 1 and the point of the peer has the prime order n, so the common point is not the
// // identity.
//
// RFC 5903 sec 7: "Each component MUST have bit length as given in the following table." It is 256 bits here, with
// zeros in front where the number is shorter.
embed_bool idemip_ecdh_p256_shared(uint8_t *work, const uint8_t *secret, const uint8_t *peer, uint8_t *out)
{
    P256Work *const set = ECDH_WORK(work);
    idemip_modn_begin();
    uint32_t good = idemip_p256_scalar(set->scalar, secret) & idemip_p256_read(set, peer);
    if (good != 0u)
    {
        idemip_p256_mul(set, set->scalar);
        good = idemip_p256_affine(set, set->chosen.x, set->chosen.y);
        idemip_modn_write(out, IDEMIP_ECDH_P256_LEN, set->chosen.x);
    }
    idemip_modn_end();
    ecdh_wipe(work);
    return (embed_bool)(good != 0u);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ECDH_P256
