// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file prehash.h
 * @brief The hash of a message in front of a signature, for HashML-DSA of FIPS 204 and HashSLH-DSA of FIPS 205.
 *
 * The two standards sign the object identifier of the hash and the digest, in the place of a long message. This module
 * writes the two parts.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_PQC_PREHASH_H
#define IDEMIP_CRYPTO_PQC_PREHASH_H

#include "src/common.h"

#if IDEMIP_ENABLE_ML_DSA || IDEMIP_ENABLE_SLH_DSA

#include "src/crypto/hash/sha3.h"   // the size of its working set
#include "src/crypto/hash/sha512.h" // the size of its working set
#include "src/sha256.h"             // the size of its working set

EMBED_BEGIN_DECLS

/** @name The hash. The number is the last arc of its identifier 2.16.840.1.101.3.4.2, FIPS 204 sec 5.4.1.
 *  @{ */
#define IDEMIP_PREHASH_SHA256 1u
#define IDEMIP_PREHASH_SHA384 2u
#define IDEMIP_PREHASH_SHA512 3u
#define IDEMIP_PREHASH_SHA224 4u
#define IDEMIP_PREHASH_SHA512_224 5u
#define IDEMIP_PREHASH_SHA512_256 6u
#define IDEMIP_PREHASH_SHA3_224 7u
#define IDEMIP_PREHASH_SHA3_256 8u
#define IDEMIP_PREHASH_SHA3_384 9u
#define IDEMIP_PREHASH_SHA3_512 10u
#define IDEMIP_PREHASH_SHAKE128 11u ///< 32 octets of its output
#define IDEMIP_PREHASH_SHAKE256 12u ///< 64 octets of its output
/** @} */

/** @brief Octets of the longest output: the identifier with its tag and its length, and a digest. */
#define IDEMIP_PREHASH_MAX_LEN (11u + 64u)

/** @brief Octets of the working set: the largest one of the three hash modules. It must start on IDEMIP_ALIGN. */
#define IDEMIP_PREHASH_WORK_BYTES IDEMIP_SHA512_WORK_BYTES
EMBED_STATIC_ASSERT(IDEMIP_PREHASH_WORK_BYTES >= IDEMIP_SHA256_STREAM_BYTES &&
                        IDEMIP_PREHASH_WORK_BYTES >= IDEMIP_SHA3_WORK_BYTES,
                    "IDEMIP_PREHASH_WORK_BYTES must hold the working set of each hash");

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var PrehashNs::strength the bits of security strength of @p hash against a collision and a second preimage, or 0
 *                          for a number that is no hash
 * @var PrehashNs::make     write the identifier of @p hash and the digest of the message at @p out. The return is the
 *                          count of the octets, or 0 for a number that is no hash. It leaves zeros in the working set
 */
typedef struct
{
    uint32_t (*strength)(uint32_t hash);
    size_t (*make)(uint8_t *work, uint32_t hash, const uint8_t *msg, size_t len, uint8_t *out);
} PrehashNs;
EMBED_TABLE_LAYOUT(PrehashNs, strength, make);

/** @name The entries the table points at.
 *  @{ */
uint32_t idemip_prehash_strength(uint32_t hash);
size_t idemip_prehash_make(uint8_t *work, uint32_t hash, const uint8_t *msg, size_t len, uint8_t *out);
/** @} */

EMBED_TABLE_STORAGE PrehashNs prehash EMBED_UNUSED = {
    .strength = idemip_prehash_strength,
    .make = idemip_prehash_make,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ML_DSA || IDEMIP_ENABLE_SLH_DSA

#endif // IDEMIP_CRYPTO_PQC_PREHASH_H
