// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file slh_dsa.h
 * @brief The signatures SLH-DSA and HashSLH-DSA of FIPS 205, with the 12 parameter sets.
 *
 * The security comes from the hash functions alone. A key is short and a signature is long. The sets with the letter s
 * have the shorter signatures, and the sets with the letter f make a signature in less time.
 *
 * The module draws the random octets itself, from the function that the caller gives. Each signature is the hedged one
 * of FIPS 205 sec 9.2.
 *
 * No branch and no address depends on a secret. The signature itself gives each index that the module uses.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_PQC_SLH_DSA_H
#define IDEMIP_CRYPTO_PQC_SLH_DSA_H

#include "src/common.h"

#if IDEMIP_ENABLE_SLH_DSA

#include "src/crypto/hash/sha3.h"     // the size of its working set
#include "src/crypto/hash/sha512.h"   // the size of its working set
#include "src/crypto/pqc/prehash.h"   // the numbers of the hashes
#include "src/crypto/random_octets.h" // the source of the seeds
#include "src/sha256.h"               // the size of its working set

EMBED_BEGIN_DECLS

/** @name The parameter sets of FIPS 205 sec 11.
 *  @{ */
#define IDEMIP_SLH_DSA_SHA2_128S 0u
#define IDEMIP_SLH_DSA_SHA2_128F 1u
#define IDEMIP_SLH_DSA_SHA2_192S 2u
#define IDEMIP_SLH_DSA_SHA2_192F 3u
#define IDEMIP_SLH_DSA_SHA2_256S 4u
#define IDEMIP_SLH_DSA_SHA2_256F 5u
#define IDEMIP_SLH_DSA_SHAKE_128S 6u
#define IDEMIP_SLH_DSA_SHAKE_128F 7u
#define IDEMIP_SLH_DSA_SHAKE_192S 8u
#define IDEMIP_SLH_DSA_SHAKE_192F 9u
#define IDEMIP_SLH_DSA_SHAKE_256S 10u
#define IDEMIP_SLH_DSA_SHAKE_256F 11u
#define IDEMIP_SLH_DSA_SETS 12u ///< the count of the sets
/** @} */

/** @name The largest sizes in octets, for a buffer that holds each set. The sizes entry gives those of one set.
 *  @{ */
#define IDEMIP_SLH_DSA_PUBLIC_MAX 64u
#define IDEMIP_SLH_DSA_SECRET_MAX 128u
#define IDEMIP_SLH_DSA_SIGNATURE_MAX 49856u
#define IDEMIP_SLH_DSA_CONTEXT_MAX 255u ///< the longest context
/** @} */

/** @name The forms of a message.
 *  @{ */
#define IDEMIP_SLH_DSA_PURE 0u    ///< the message, FIPS 205 sec 10.2.1
#define IDEMIP_SLH_DSA_PREHASH 1u ///< the message, for HashSLH-DSA of FIPS 205 sec 10.2.2
/** @} */

/** @brief Octets of the working set: a SHA-256 set, four SHA-512 sets, and the addresses, the nodes and the digests. It
 * must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_SLH_DSA_WORK_BYTES (IDEMIP_SHA256_STREAM_BYTES + (4u * IDEMIP_SHA512_WORK_BYTES) + 1040u)

/** @brief The sizes of a parameter set, in octets. */
typedef struct
{
    embed_u16 public_len;
    embed_u16 secret_len;
    embed_u16 signature_len;
} SlhDsaSizes;

/** @brief A message and its form. */
typedef struct
{
    const embed_u8 *octets;  ///< the message
    embed_word len;          ///< its length
    const embed_u8 *context; ///< the context, or EMBED_NULL where there is none
    embed_word context_len;  ///< its length, IDEMIP_SLH_DSA_CONTEXT_MAX or less
    embed_u32 form;          ///< IDEMIP_SLH_DSA_PURE or IDEMIP_SLH_DSA_PREHASH
    embed_u32 hash;          ///< for IDEMIP_SLH_DSA_PREHASH, the number of the hash in prehash.h
} SlhDsaMessage;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var SlhDsaNs::sizes    the sizes of the parameter set @p set, or EMBED_NULL where it is not one
 * @var SlhDsaNs::generate write a new public key at @p key and its private key at @p secret
 * @var SlhDsaNs::check    EMBED_TRUE where the root in the private key @p secret is the root of its seeds
 * @var SlhDsaNs::sign     write the signature of @p message at @p signature
 * @var SlhDsaNs::verify   EMBED_TRUE where @p signature is a signature of @p message under the public key @p key
 *
 * @p random must have 128, 192 or 256 bits of security strength, as the number in the name of the set tells, FIPS 205
 * sec 3.1.
 *
 * Each entry returns EMBED_FALSE for an unknown set, for a length that is not the one of the set, and where @p random
 * has no octets. The entries with a message refuse an unknown form, a context that is too long and a hash that is
 * weaker than the set. A sign or a generate that returns EMBED_FALSE wrote nothing to its outputs.
 *
 * The working set keeps the secrets of the call until the release of its cell.
 */
typedef struct
{
    const SlhDsaSizes *(*sizes)(embed_u32 set);
    embed_bool (*generate)(embed_u8 *work, embed_u32 set, RandomOctets random, embed_u8 *key, embed_u8 *secret);
    embed_bool (*check)(embed_u8 *work, embed_u32 set, const embed_u8 *secret, embed_word secret_len);
    embed_bool (*sign)(embed_u8 *work, embed_u32 set, RandomOctets random, const embed_u8 *secret,
                       embed_word secret_len, const SlhDsaMessage *message, embed_u8 *signature);
    embed_bool (*verify)(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                         const SlhDsaMessage *message, const embed_u8 *signature, embed_word signature_len);
} SlhDsaNs;
EMBED_TABLE_LAYOUT(SlhDsaNs, sizes, generate, check, sign, verify);

/** @name The entries the table points at.
 *  @{ */
const SlhDsaSizes *idemip_slh_dsa_sizes(embed_u32 set);
embed_bool idemip_slh_dsa_generate(embed_u8 *work, embed_u32 set, RandomOctets random, embed_u8 *key, embed_u8 *secret);
embed_bool idemip_slh_dsa_check(embed_u8 *work, embed_u32 set, const embed_u8 *secret, embed_word secret_len);
embed_bool idemip_slh_dsa_sign(embed_u8 *work, embed_u32 set, RandomOctets random, const embed_u8 *secret,
                               embed_word secret_len, const SlhDsaMessage *message, embed_u8 *signature);
embed_bool idemip_slh_dsa_verify(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                                 const SlhDsaMessage *message, const embed_u8 *signature, embed_word signature_len);
/** @} */

EMBED_TABLE_STORAGE SlhDsaNs slh_dsa EMBED_UNUSED = {
    .sizes = idemip_slh_dsa_sizes,
    .generate = idemip_slh_dsa_generate,
    .check = idemip_slh_dsa_check,
    .sign = idemip_slh_dsa_sign,
    .verify = idemip_slh_dsa_verify,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SLH_DSA

#endif // IDEMIP_CRYPTO_PQC_SLH_DSA_H
