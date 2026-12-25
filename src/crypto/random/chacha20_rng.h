// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file chacha20_rng.h
 * @brief Random octets from the key stream of ChaCha20, with a new key behind each call.
 *
 * The caller gives a function that writes octets from the random number generator of its platform. Those octets are the
 * key. Each call takes its next key from the same key stream and drops the old one, so a key that leaks later does not
 * show the octets of an earlier call. The generator takes a new key from the platform after IDEMIP_RNG_RESEED_BYTES
 * octets.
 *
 * It is not an approved generator of SP 800-90A. hmac_drbg.h has one.
 *
 * The working set is the generator, and two working sets are two generators. The begin entry comes first.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_RANDOM_CHACHA20_RNG_H
#define IDEMIP_CRYPTO_RANDOM_CHACHA20_RNG_H

#include "src/common.h"

#if IDEMIP_ENABLE_CHACHA20_RNG

#include "src/crypto/cipher/chacha20.h" // the size of the working set of the cipher

EMBED_BEGIN_DECLS

/** @brief Octets of the working set: the platform, the count, two keys, the nonce and the cipher. It must start on
 *         IDEMIP_ALIGN, because it has words. */
#define IDEMIP_CHACHA20_RNG_WORK_BYTES                                                                                 \
    (24u + (2u * IDEMIP_CHACHA20_KEY_LEN) + IDEMIP_CHACHA20_NONCE64_LEN + IDEMIP_CHACHA20_WORK_BYTES)

/** @brief The generator of the platform: write @p len random octets at @p out, or return EMBED_FALSE. */
typedef embed_bool (*Chacha20RngSeed)(uint8_t *out, size_t len);

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Chacha20RngNs::begin  start a generator over @p seed. It takes its first key with its first call.
 * @var Chacha20RngNs::fill   write @p len random octets at @p out. The return is EMBED_FALSE where the generator needs
 * a key and the platform gives none. @p out then stays as it was.
 * @var Chacha20RngNs::reseed take a new key from the platform now
 * @var Chacha20RngNs::wipe   zero the working set. The generator then needs its begin entry again.
 */
typedef struct
{
    void (*begin)(uint8_t *work, Chacha20RngSeed seed);
    embed_bool (*fill)(uint8_t *work, uint8_t *out, size_t len);
    embed_bool (*reseed)(uint8_t *work);
    void (*wipe)(uint8_t *work);
} Chacha20RngNs;
EMBED_TABLE_LAYOUT(Chacha20RngNs, begin, fill, reseed, wipe);

/** @name The entries the table points at.
 *  @{ */
void idemip_chacha20_rng_begin(uint8_t *work, Chacha20RngSeed seed);
embed_bool idemip_chacha20_rng_fill(uint8_t *work, uint8_t *out, size_t len);
embed_bool idemip_chacha20_rng_reseed(uint8_t *work);
void idemip_chacha20_rng_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE Chacha20RngNs chacha20_rng EMBED_UNUSED = {
    .begin = idemip_chacha20_rng_begin,
    .fill = idemip_chacha20_rng_fill,
    .reseed = idemip_chacha20_rng_reseed,
    .wipe = idemip_chacha20_rng_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_RNG

#endif // IDEMIP_CRYPTO_RANDOM_CHACHA20_RNG_H
