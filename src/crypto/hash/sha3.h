// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha3.h
 * @brief FIPS 202 SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256.
 *
 * The digest entry and the xof entry take a message in one part. A message in parts goes through the sponge: begin
 * sets the rate and the domain, take adds octets, close adds the padding, and squeeze gives the output. The squeeze
 * entry can come again and again, and each call gives the next octets.
 *
 * The caller hands a working set of IDEMIP_SHA3_WORK_BYTES, and it is the whole sponge. Thus two hashes that run at
 * the same time have two working sets.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_HASH_SHA3_H
#define IDEMIP_CRYPTO_HASH_SHA3_H

#include "src/common.h"

#if IDEMIP_ENABLE_SHA3

EMBED_BEGIN_DECLS

/** @brief Octets of the state of Keccak-p[1600], FIPS 202 sec 3.1. */
#define IDEMIP_SHA3_STATE_BYTES 200u

/** @name The digests of FIPS 202 sec 6.1, in octets.
 *  @{ */
#define IDEMIP_SHA3_224_LEN 28u
#define IDEMIP_SHA3_256_LEN 32u
#define IDEMIP_SHA3_384_LEN 48u
#define IDEMIP_SHA3_512_LEN 64u
/** @} */

/** @brief The rate of the SHA-3 hash with a digest of @p len_ octets: the capacity is two digests, FIPS 202 sec 6.1. */
#define IDEMIP_SHA3_RATE(len_) (IDEMIP_SHA3_STATE_BYTES - (2u * (len_)))

/** @name The rates of FIPS 202 sec 6.2, in octets.
 *  @{ */
#define IDEMIP_SHAKE128_RATE 168u
#define IDEMIP_SHAKE256_RATE 136u
/** @} */

/** @name The domain: the suffix bits of FIPS 202 sec 6.1 and sec 6.2, and the first bit of the padding of sec 5.1.
 *  @{ */
#define IDEMIP_SHA3_DOMAIN 0x06u
#define IDEMIP_SHAKE_DOMAIN 0x1Fu
/** @} */

/**
 * @brief Octets of the working set: the state, the rate, the domain, the position in the block and the phase.
 *
 * The working set must start on IDEMIP_ALIGN, because it has words.
 */
#define IDEMIP_SHA3_WORK_BYTES (IDEMIP_SHA3_STATE_BYTES + (4u * 4u))

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var Sha3Ns::begin   empty the sponge and set the rate and the domain. The rate is in octets, a multiple of 8 below
 *                      IDEMIP_SHA3_STATE_BYTES. EMBED_FALSE refuses a different rate and changes nothing
 * @var Sha3Ns::take    add @p len octets at @p msg. EMBED_FALSE after close, and on a wiped working set
 * @var Sha3Ns::close   add the domain and the padding of sec 5.1. EMBED_FALSE where the sponge is closed, and on a wiped
 *                      working set
 * @var Sha3Ns::squeeze the next @p len octets of the output, at @p out. EMBED_FALSE before close
 * @var Sha3Ns::digest  the SHA-3 digest of @p digest_len octets of a message in one part, at @p out. EMBED_FALSE
 *                      where no hash of sec 6.1 has that length
 * @var Sha3Ns::xof     @p out_len octets of SHAKE128 or SHAKE256 over a message in one part. The rate selects the
 *                      function. EMBED_FALSE where the rate is not one of the two
 * @var Sha3Ns::wipe    zero the working set, so nothing of a secret is left in it
 */
typedef struct
{
    embed_bool (*begin)(uint8_t *work, uint32_t rate, uint8_t domain);
    embed_bool (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    embed_bool (*close)(uint8_t *work);
    embed_bool (*squeeze)(uint8_t *work, uint8_t *out, size_t len);
    embed_bool (*digest)(uint8_t *work, const uint8_t *msg, size_t len, uint8_t *out, size_t digest_len);
    embed_bool (*xof)(uint8_t *work, uint32_t rate, const uint8_t *msg, size_t len, uint8_t *out, size_t out_len);
    void (*wipe)(uint8_t *work);
} Sha3Ns;
EMBED_TABLE_LAYOUT(Sha3Ns, begin, take, close, squeeze, digest, xof, wipe);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is the surface.
 *  @{ */
embed_bool idemip_sha3_begin(uint8_t *work, uint32_t rate, uint8_t domain);
embed_bool idemip_sha3_take(uint8_t *work, const uint8_t *msg, size_t len);
embed_bool idemip_sha3_close(uint8_t *work);
embed_bool idemip_sha3_squeeze(uint8_t *work, uint8_t *out, size_t len);
embed_bool idemip_sha3_digest(uint8_t *work, const uint8_t *msg, size_t len, uint8_t *out, size_t digest_len);
embed_bool idemip_sha3_xof(uint8_t *work, uint32_t rate, const uint8_t *msg, size_t len, uint8_t *out, size_t out_len);
void idemip_sha3_wipe(uint8_t *work);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's, so a call through it resolves to the function it names.
 */
EMBED_TABLE_STORAGE Sha3Ns sha3 EMBED_UNUSED = {
    .begin = idemip_sha3_begin,
    .take = idemip_sha3_take,
    .close = idemip_sha3_close,
    .squeeze = idemip_sha3_squeeze,
    .digest = idemip_sha3_digest,
    .xof = idemip_sha3_xof,
    .wipe = idemip_sha3_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SHA3

#endif // IDEMIP_CRYPTO_HASH_SHA3_H
