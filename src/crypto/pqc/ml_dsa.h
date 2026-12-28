// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ml_dsa.h
 * @brief The signatures ML-DSA-44, ML-DSA-65 and ML-DSA-87 of FIPS 204, and HashML-DSA.
 *
 * The module draws the random octets itself, from the function that the caller gives. Each signature is the hedged one
 * of FIPS 204 sec 3.4. A key can also come from its stored seed, which FIPS 204 sec 3.6.3 permits.
 *
 * A signer can hash a long message apart from the key: the represent entry makes the message representative of FIPS 204
 * sec 6.2, and the sign entry takes it.
 *
 * No address depends on a secret, and no secret goes into a division. The count of the attempts of a signature does not
 * depend on the key, because each attempt takes a new mask.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_PQC_ML_DSA_H
#define IDEMIP_CRYPTO_PQC_ML_DSA_H

#include "src/common.h"

#if IDEMIP_ENABLE_ML_DSA

#include "src/crypto/hash/sha3.h"     // the size of a sponge
#include "src/crypto/pqc/prehash.h"   // the numbers of the hashes
#include "src/crypto/random_octets.h" // the source of the seeds

EMBED_BEGIN_DECLS

/** @name The parameter sets of FIPS 204 sec 4.
 *  @{ */
// FIPS 204 sec 4 has the parameter sets.
#define IDEMIP_ML_DSA_44 0u
#define IDEMIP_ML_DSA_65 1u
#define IDEMIP_ML_DSA_87 2u
/** @} */

/** @name The sizes in octets, FIPS 204 sec 4 Table 2. A buffer for each set has the sizes of ML-DSA-87.
 *  @{ */
#define IDEMIP_ML_DSA_44_PUBLIC_LEN 1312u
#define IDEMIP_ML_DSA_44_SECRET_LEN 2560u
#define IDEMIP_ML_DSA_44_SIGNATURE_LEN 2420u
#define IDEMIP_ML_DSA_65_PUBLIC_LEN 1952u
#define IDEMIP_ML_DSA_65_SECRET_LEN 4032u
#define IDEMIP_ML_DSA_65_SIGNATURE_LEN 3309u
#define IDEMIP_ML_DSA_87_PUBLIC_LEN 2592u
#define IDEMIP_ML_DSA_87_SECRET_LEN 4896u
#define IDEMIP_ML_DSA_87_SIGNATURE_LEN 4627u
#define IDEMIP_ML_DSA_SEED_LEN 32u      ///< the seed of a key
#define IDEMIP_ML_DSA_REPRESENT_LEN 64u ///< the message representative
#define IDEMIP_ML_DSA_CONTEXT_MAX 255u  ///< the longest context
/** @} */

/** @name The forms of a message.
 *  @{ */
#define IDEMIP_ML_DSA_PURE 0u      ///< the message, FIPS 204 sec 5.2
#define IDEMIP_ML_DSA_PREHASH 1u   ///< the message, for HashML-DSA of FIPS 204 sec 5.4.1
#define IDEMIP_ML_DSA_REPRESENT 2u ///< the output of the represent entry
/** @} */

/** @brief Octets of the working set of represent and verify: two sponges, the digests, one packed part and four
 * polynomials. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_ML_DSA_VERIFY_WORK_BYTES                                                                                \
    ((2u * IDEMIP_SHA3_WORK_BYTES) + 384u + 640u + (4u * 1024u) + (8u * IDEMIP_ENABLE_TWIDDLE_CHECK))

/** @brief Octets of the working set of each other entry, which has 11 polynomials. */
#define IDEMIP_ML_DSA_WORK_BYTES (IDEMIP_ML_DSA_VERIFY_WORK_BYTES + (7u * 1024u))

/** @brief The sizes of a parameter set, in octets. */
typedef struct
{
    embed_u16 public_len;
    embed_u16 secret_len;
    embed_u16 signature_len;
} MlDsaSizes;

/** @brief A message and its form. */
typedef struct
{
    const embed_u8 *octets;  ///< the message, or its representative
    embed_word len;          ///< its length, which is IDEMIP_ML_DSA_REPRESENT_LEN for a representative
    const embed_u8 *context; ///< the context, or EMBED_NULL where there is none
    embed_word context_len;  ///< its length, IDEMIP_ML_DSA_CONTEXT_MAX or less, and 0 for a representative
    embed_u32 form;          ///< IDEMIP_ML_DSA_PURE, IDEMIP_ML_DSA_PREHASH or IDEMIP_ML_DSA_REPRESENT
    embed_u32 hash;          ///< for IDEMIP_ML_DSA_PREHASH, the number of the hash in prehash.h
} MlDsaMessage;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var MlDsaNs::sizes     the sizes of the parameter set @p set, or EMBED_NULL where it is not one
 * @var MlDsaNs::generate  write a new public key at @p key and its private key at @p secret. The seed goes to @p seed
 *                         where that is not EMBED_NULL. A stored seed needs the same protection as the private key
 * @var MlDsaNs::expand    write the two keys of a stored seed
 * @var MlDsaNs::check     write the public key of the private key @p secret at @p key. EMBED_FALSE where the parts of
 *                         the private key do not agree, and then @p key has zeros
 * @var MlDsaNs::represent write the message representative of a pure message or of a HashML-DSA message at @p out
 * @var MlDsaNs::sign      write the signature of @p message at @p signature
 * @var MlDsaNs::verify    EMBED_TRUE where @p signature is a signature of @p message under the public key @p key
 *
 * @p random must have 192 bits of security strength for ML-DSA-65 and 256 bits for ML-DSA-87, as FIPS 204 sec 3.6.1 has
 * it. It should have 192 bits for ML-DSA-44.
 *
 * Each entry returns EMBED_FALSE for an unknown set, for a length that is not the one of the set, and where @p random
 * has no octets. The entries with a message refuse an unknown form, a context that is too long, a representative of a
 * different length and a hash that is weaker than the set. sign refuses a private key with a number that is not in its
 * range.
 *
 * The working set keeps the secrets of the call until the release of its cell. After a return of EMBED_FALSE no part of
 * a signature or of a private key is in an output.
 */
typedef struct
{
    const MlDsaSizes *(*sizes)(embed_u32 set);
    embed_bool (*generate)(embed_u8 *work, embed_u32 set, RandomOctets random, embed_u8 *key, embed_u8 *secret,
                           embed_u8 *seed);
    embed_bool (*expand)(embed_u8 *work, embed_u32 set, const embed_u8 *seed, embed_u8 *key, embed_u8 *secret);
    embed_bool (*check)(embed_u8 *work, embed_u32 set, const embed_u8 *secret, embed_word secret_len, embed_u8 *key);
    embed_bool (*represent)(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                            const MlDsaMessage *message, embed_u8 *out);
    embed_bool (*sign)(embed_u8 *work, embed_u32 set, RandomOctets random, const embed_u8 *secret,
                       embed_word secret_len, const MlDsaMessage *message, embed_u8 *signature);
    embed_bool (*verify)(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                         const MlDsaMessage *message, const embed_u8 *signature, embed_word signature_len);
} MlDsaNs;
EMBED_TABLE_LAYOUT(MlDsaNs, sizes, generate, expand, check, represent, sign, verify);

/** @name The entries the table points at.
 *  @{ */
const MlDsaSizes *idemip_ml_dsa_sizes(embed_u32 set);
embed_bool idemip_ml_dsa_generate(embed_u8 *work, embed_u32 set, RandomOctets random, embed_u8 *key, embed_u8 *secret,
                                  embed_u8 *seed);
embed_bool idemip_ml_dsa_expand(embed_u8 *work, embed_u32 set, const embed_u8 *seed, embed_u8 *key, embed_u8 *secret);
embed_bool idemip_ml_dsa_check(embed_u8 *work, embed_u32 set, const embed_u8 *secret, embed_word secret_len,
                               embed_u8 *key);
embed_bool idemip_ml_dsa_represent(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                                   const MlDsaMessage *message, embed_u8 *out);
embed_bool idemip_ml_dsa_sign(embed_u8 *work, embed_u32 set, RandomOctets random, const embed_u8 *secret,
                              embed_word secret_len, const MlDsaMessage *message, embed_u8 *signature);
embed_bool idemip_ml_dsa_verify(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                                const MlDsaMessage *message, const embed_u8 *signature, embed_word signature_len);
/** @} */

EMBED_TABLE_STORAGE MlDsaNs ml_dsa EMBED_UNUSED = {
    .sizes = idemip_ml_dsa_sizes,
    .generate = idemip_ml_dsa_generate,
    .expand = idemip_ml_dsa_expand,
    .check = idemip_ml_dsa_check,
    .represent = idemip_ml_dsa_represent,
    .sign = idemip_ml_dsa_sign,
    .verify = idemip_ml_dsa_verify,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ML_DSA

#endif // IDEMIP_CRYPTO_PQC_ML_DSA_H
