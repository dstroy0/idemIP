// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file rsa.h
 * @brief The RSA signatures of RFC 8017 and FIPS 186-5 sec 5: RSASSA-PSS of sec 8.1 and RSASSA-PKCS1-v1_5 of sec 8.2.
 *
 * A key has a modulus of 2048 to IDEMIP_RSA_BITS_MAX bits, and an even count of them. The public exponent is odd and
 * from 2^16 + 1 to 2^256 - 1. The hash is SHA-256, and SHA-384 or SHA-512 where the build has IDEMIP_ENABLE_SHA512. The
 * digest length of a message is the choice: 32, 48 or 64 octets.
 *
 * No branch and no address depends on the private exponent. The key, the message and the signature of a verification
 * are no secrets.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_RSA_H
#define IDEMIP_CRYPTO_ASYMMETRIC_RSA_H

#include "src/common.h"

#if IDEMIP_ENABLE_RSA

#include "src/crypto/asymmetric/modn.h" // the modulus, which the working set has
#include "src/crypto/hash/sha512.h"     // the size of a hash
#include "src/crypto/random_octets.h"   // the source of a salt
#include "src/sha256.h"                 // the size of a hash

EMBED_BEGIN_DECLS

/** @brief The fewest octets of a modulus. */
#define IDEMIP_RSA_LEN_MIN 256u

/** @brief The most octets of a modulus and of a signature. */
#define IDEMIP_RSA_LEN_MAX (IDEMIP_RSA_BITS_MAX / 8u)

/** @brief Octets of the longest digest and of the working set of its hash. */
#if IDEMIP_ENABLE_SHA512
#define IDEMIP_RSA_DIGEST_MAX IDEMIP_SHA512_LEN
#define IDEMIP_RSA_HASH_BYTES IDEMIP_SHA512_WORK_BYTES
#else
#define IDEMIP_RSA_DIGEST_MAX IDEMIP_SHA256_LEN
#define IDEMIP_RSA_HASH_BYTES IDEMIP_SHA256_STREAM_BYTES
#endif

/** @brief Octets of the working set of a verification: the modulus, the hash, four numbers, two encoded messages, the
 * scratch of a product, a digest and eight octets. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_RSA_VERIFY_BYTES                                                                                        \
    (sizeof(ModnModulus) + IDEMIP_RSA_HASH_BYTES + (7u * IDEMIP_RSA_LEN_MAX) + 8u + IDEMIP_RSA_DIGEST_MAX + 8u)

/** @brief Octets of the working set of a signature: that of a verification, the exponent and the table of the power. It
 * must start on IDEMIP_ALIGN. */
#define IDEMIP_RSA_SIGN_BYTES (IDEMIP_RSA_VERIFY_BYTES + (((1u << IDEMIP_MODN_WINDOW) + 2u) * IDEMIP_RSA_LEN_MAX))

/**
 * @brief One key, RFC 8017 sec 3. Each number has the high-order octet first, and the modulus has no zero octet in
 * front.
 */
typedef struct
{
    const uint8_t *modulus;  ///< n
    size_t modulus_len;      ///< the octets of n, which are the octets of a signature
    const uint8_t *exponent; ///< e in the key of a verification, and d in the key of a signature
    size_t exponent_len;     ///< the octets of the exponent, modulus_len at most
} RsaKey;

/** @brief One message with the choice of its hash. */
typedef struct
{
    const uint8_t *text;
    size_t len;
    size_t digest; ///< the octets of the digest: 32, 48 or 64
} RsaMessage;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var RsaNs::pkcs1_sign   write the RSASSA-PKCS1-v1_5 signature of @p message under the private @p key at @p out,
 *                          which has the octets of the modulus. @p work has IDEMIP_RSA_SIGN_BYTES
 * @var RsaNs::pss_sign     the same for RSASSA-PSS, with MGF1 over the hash of the message. The salt has the octets
 * of the digest, and it comes from @p random
 * @var RsaNs::pkcs1_verify EMBED_TRUE where @p sig is the RSASSA-PKCS1-v1_5 signature of @p message under the public
 *                          @p key. @p work has IDEMIP_RSA_VERIFY_BYTES
 * @var RsaNs::pss_verify   the same for RSASSA-PSS, with MGF1 over the hash of the message and a salt of the octets of
 *                          the digest, as RFC 8446 sec 4.2.3 has it
 * @var RsaNs::wipe         zero the working set of a signature, so nothing of the exponent stays in it
 *
 * The return is also EMBED_FALSE for a key or a message that the module cannot use: a modulus out of its sizes or even,
 * an exponent out of its range, or a digest that the build does not have. The private exponent d is odd, less than the
 * modulus and more than 2^(bits / 2), as FIPS 186-5 sec A.1.1 has it. RFC 8017 sec 8 requires RSASSA-PSS in new
 * applications.
 */
typedef struct
{
    embed_bool (*pkcs1_sign)(uint8_t *work, const RsaKey *key, const RsaMessage *message, uint8_t *out);
    embed_bool (*pss_sign)(uint8_t *work, const RsaKey *key, const RsaMessage *message, RandomOctets random,
                           uint8_t *out);
    embed_bool (*pkcs1_verify)(uint8_t *work, const RsaKey *key, const RsaMessage *message, const uint8_t *sig,
                               size_t sig_len);
    embed_bool (*pss_verify)(uint8_t *work, const RsaKey *key, const RsaMessage *message, const uint8_t *sig,
                             size_t sig_len);
    void (*wipe)(uint8_t *work);
} RsaNs;
EMBED_TABLE_LAYOUT(RsaNs, pkcs1_sign, pss_sign, pkcs1_verify, pss_verify, wipe);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_rsa_pkcs1_sign(uint8_t *work, const RsaKey *key, const RsaMessage *message, uint8_t *out);
embed_bool idemip_rsa_pss_sign(uint8_t *work, const RsaKey *key, const RsaMessage *message, RandomOctets random,
                               uint8_t *out);
embed_bool idemip_rsa_pkcs1_verify(uint8_t *work, const RsaKey *key, const RsaMessage *message, const uint8_t *sig,
                                   size_t sig_len);
embed_bool idemip_rsa_pss_verify(uint8_t *work, const RsaKey *key, const RsaMessage *message, const uint8_t *sig,
                                 size_t sig_len);
void idemip_rsa_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE RsaNs rsa EMBED_UNUSED = {
    .pkcs1_sign = idemip_rsa_pkcs1_sign,
    .pss_sign = idemip_rsa_pss_sign,
    .pkcs1_verify = idemip_rsa_pkcs1_verify,
    .pss_verify = idemip_rsa_pss_verify,
    .wipe = idemip_rsa_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_RSA

#endif // IDEMIP_CRYPTO_ASYMMETRIC_RSA_H
