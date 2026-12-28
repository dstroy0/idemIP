// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ecdsa_p256.c
 * @brief The deterministic ECDSA of FIPS 186-5 sec 6 on the curve P-256 with SHA-256, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/ecdsa_p256.h"

#if IDEMIP_ENABLE_ECDSA_P256

#include "src/crypto/reveal.h"

EMBED_BEGIN_DECLS

#define ECDSA_WORDS IDEMIP_P256_WORDS
#define ECDSA_LEN IDEMIP_P256_LEN ///< the octets of a scalar and of a digest

EMBED_STATIC_ASSERT(ECDSA_LEN == IDEMIP_SHA256_LEN, "the digest must have the bits of the order of the curve");

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    P256Work curve;
    embed_u32 hash[IDEMIP_SHA256_STREAM_BYTES / 4u];
    embed_u8 key[ECDSA_LEN];        ///< Key of FIPS 186-5 sec A.3.3
    embed_u8 value[ECDSA_LEN];      ///< V of FIPS 186-5 sec A.3.3
    embed_u8 seed[2u * ECDSA_LEN];  ///< seed_material: the private key and the digest
    embed_u32 digest[ECDSA_WORDS];  ///< e
    embed_u32 inverse[ECDSA_WORDS]; ///< the form of 1 / k, or of 1 / s
    embed_u32 sig_r[ECDSA_WORDS];   ///< r
    embed_u32 sig_s[ECDSA_WORDS];   ///< s
} EcdsaWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(EcdsaWork) == IDEMIP_ECDSA_P256_WORK_BYTES,
                    "IDEMIP_ECDSA_P256_WORK_BYTES must span the curve, the hash, the generator and the numbers");

#define ECDSA_WORK(w) ((EcdsaWork *)(void *)(w))
#define ECDSA_HASH(set) ((embed_u8 *)(void *)(set)->hash)

// The number e of the message, less than the order.
//
// FIPS 186-5 sec 6.4.1 steps 1b to 2b. FIPS 186-5 sec 6.4.2 steps 2b to 3b. The digest and the order have 256 bits
// each, so E is the full digest.
//
// FIPS 186-5 sec B.2.4 steps 1 to 2. FIPS 186-5 sec B.2.4 step 1b. FIPS 186-5 sec B.2.4 steps 1c to 6c.
//
// FIPS 186-5 sec 3.2: "a message digest shall be generated on the information to be signed".
//
// FIPS 186-5 sec 3.3: "a message digest shall be generated on the data whose signature is to be verified".
//
// FIPS 186-5 sec 6.1.1: "A hash function that provides a lower security strength than is associated with the bit length
// of n shall not be used."
//
// FIPS 186-5 sec 6.4: "An approved hash function or an XOF shall be used during the generation of digital signatures."
// "The security strength associated with the bit length of n and the security strength of the hash function (or XOF)
// should be the same". SHA-256 and the curve have the same strength.
//
// FIPS 186-5 sec 6.4: "ordinarily should not be used".
static void ecdsa_digest(EcdsaWork *set, const embed_u8 *msg, embed_word len)
{
    sha256.begin(ECDSA_HASH(set));
    sha256.take(ECDSA_HASH(set), msg, len);
    idemip_modn_read(set->digest, ECDSA_WORDS, sha256.finish(ECDSA_HASH(set)), ECDSA_LEN);
    idemip_modn_once(set->digest, 0u, &idemip_p256_order);
}

// --- the per-message secret number --------------------------------------------

// V = HMAC(Key, V).
static void ecdsa_next(EcdsaWork *set)
{
    sha256.hmac_begin(ECDSA_HASH(set), set->key, ECDSA_LEN);
    sha256.take(ECDSA_HASH(set), set->value, ECDSA_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->value, .at = sha256.hmac_finish(ECDSA_HASH(set)),
               .size = (embed_word)ECDSA_LEN);
}

// Key = HMAC(Key, V || mark || the first seed_len octets of the seed), and then the next V.
static void ecdsa_update(EcdsaWork *set, embed_u8 mark, embed_word seed_len)
{
    sha256.hmac_begin(ECDSA_HASH(set), set->key, ECDSA_LEN);
    sha256.take(ECDSA_HASH(set), set->value, ECDSA_LEN);
    sha256.take(ECDSA_HASH(set), &mark, 1u);
    sha256.take(ECDSA_HASH(set), set->seed, seed_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->key, .at = sha256.hmac_finish(ECDSA_HASH(set)),
               .size = (embed_word)ECDSA_LEN);
    ecdsa_next(set);
}

// The secret number k goes to the scalar of the curve. A candidate that is not from 1 to n - 1 gives no part of a
// signature, so a branch can depend on that.
//
// FIPS 186-5 sec A.3.3 steps 1b to 5b. RFC 6979 sec 3.2 steps a to h.
//
// FIPS 186-5 sec 6.3: "shall be generated prior to the generation of each digital signature for use during the
// signature generation process."
//
// FIPS 186-5 sec 6.3.2 has the function of the message and of the private key.
//
// FIPS 186-5 sec 3.2: "additional information shall be obtained" and "a random per-message secret number shall be
// obtained for ECDSA".
//
// FIPS 186-5 sec 6.4.1: "A value k shall be generated at each invocation of the signature generation algorithm."
//
// FIPS 186-5 sec A.3: "one of these two methods or another approved method shall be used" and "The cryptographic
// routine in which these values are used shall know which of these methods has been used."
//
// FIPS 186-5 sec A.3.3: "HMAC_DRBG shall be used with the same hash function as the one used to process the message M".
//
// FIPS 186-5 sec A.3.3 steps 1 to 3 have the inputs.
static void ecdsa_number(EcdsaWork *set, const embed_u8 *secret)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->seed, .at = secret, .size = (embed_word)ECDSA_LEN);
    idemip_modn_write(set->seed + ECDSA_LEN, ECDSA_LEN, set->digest);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->key, .val = 0x00, .bytes = (embed_word)ECDSA_LEN);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->value, .val = 0x01, .bytes = (embed_word)ECDSA_LEN);
    ecdsa_update(set, 0x00u, EMBED_SIZEOF(set->seed));
    ecdsa_update(set, 0x01u, EMBED_SIZEOF(set->seed));
    ecdsa_next(set);
    while (idemip_p256_scalar(set->curve.scalar, set->value) == 0u)
    {
        ecdsa_update(set, 0x00u, 0u);
        ecdsa_next(set);
    }
}

// --- the signature ----------------------------------------------------------

// The affine x of the point in the curve, modulo the order. The prime is less than two times the order. The return is 1
// for a point of the curve, and 0 for the identity or after a fault.
static embed_u32 ecdsa_point_x(EcdsaWork *set, embed_u32 *out)
{
    const embed_u32 good = idemip_p256_affine(&set->curve, out, set->curve.chosen.y);
    idemip_modn_once(out, 0u, &idemip_p256_order);
    return good;
}

// The private key is in the scalar of the curve. A signature with a fault can show the private key, so zeros go out in
// place of it.
//
// FIPS 186-5 sec 6.4.1 steps 3b to 9b.
static embed_bool ecdsa_make(EcdsaWork *set, const embed_u8 *secret, embed_u8 *out)
{
    const ModnModulus *const order = &idemip_p256_order;
    embed_u32 *const wide = set->curve.wide;
    ecdsa_number(set, secret);
    idemip_modn_begin();
    idemip_modn_enter(set->sig_s, set->curve.scalar, order, wide);
    idemip_p256_inverse(set->inverse, set->sig_s, order, wide);
    idemip_p256_base(&set->curve);
    idemip_p256_mul(&set->curve, set->curve.scalar);
    embed_u32 good = ecdsa_point_x(set, set->sig_r);
    // The product of a form and a number is a number.
    idemip_modn_read(set->sig_s, ECDSA_WORDS, secret, ECDSA_LEN);
    idemip_modn_enter(set->sig_s, set->sig_s, order, wide);
    idemip_modn_mul(set->sig_s, set->sig_s, set->sig_r, order, wide);
    idemip_modn_add(set->sig_s, set->sig_s, set->digest, order);
    idemip_modn_mul(set->sig_s, set->sig_s, set->inverse, order, wide);
    idemip_modn_end();
    good &= (idemip_modn_zero(set->sig_r, ECDSA_WORDS) | idemip_modn_zero(set->sig_s, ECDSA_WORDS)) ^ 1u;
    // The caller has a signature or a failure, so the verdict is public.
    idemip_reveal(&good, EMBED_SIZEOF(good));
    // The words behind the first one of the number 1 are zeros.
    idemip_modn_take(set->sig_r, idemip_modn_one + 1, good ^ 1u, ECDSA_WORDS);
    idemip_modn_take(set->sig_s, idemip_modn_one + 1, good ^ 1u, ECDSA_WORDS);
    idemip_modn_write(out, ECDSA_LEN, set->sig_r);
    idemip_modn_write(out + ECDSA_LEN, ECDSA_LEN, set->sig_s);
    return (embed_bool)(good != 0u);
}

// Step 10, "Securely destroy k" and its inverse, is the release of the cell of @p work. The return is that of step 11.
//
// FIPS 186-5 sec 6.4.1 steps 11b to 12b: "If r = 0 or if s = 0, and k was generated deterministically (using the
// procedure in 6.3.2), then output failure."
//
// FIPS 186-5 sec 3: "Digital signature generation shall be performed as discussed in Section 3.2."
//
// FIPS 186-5 sec 3.2: "a digital signature shall be generated in accordance with this standard."
//
// FIPS 186-5 sec 6.3: "This secret number shall be protected from unauthorized disclosure and modification."
//
// FIPS 186-5 sec 6.4 steps 1 to 5. FIPS 186-5 sec 6.4: "shall be generated as specified in Section 6.4.1".
//
// FIPS 186-5 sec 6.4.1: "shall be protected from unauthorized disclosure and modification" and "However, should it
// occur, the signature generation algorithm aborts and outputs failure."
//
// FIPS 186-5 sec 6.4.1 steps 1 to 3 have the inputs.
embed_bool idemip_ecdsa_p256_sign(embed_u8 *work, const embed_u8 *secret, const embed_u8 *msg, embed_word len,
                                  embed_u8 *out)
{
    EcdsaWork *const set = ECDSA_WORK(work);
    embed_bool good = EMBED_FALSE;
    if (idemip_p256_scalar(set->curve.scalar, secret) != 0u)
    {
        ecdsa_digest(set, msg, len);
        good = ecdsa_make(set, secret, out);
    }
    return good;
}

embed_bool idemip_ecdsa_p256_generate(embed_u8 *work, RandomOctets random, embed_u8 *secret, embed_u8 *out)
{
    const embed_bool good = idemip_p256_generate(&ECDSA_WORK(work)->curve, random, secret, out);
    return good;
}

embed_bool idemip_ecdsa_p256_public_key(embed_u8 *work, const embed_u8 *secret, embed_u8 *out)
{
    const embed_bool good = idemip_p256_public(&ECDSA_WORK(work)->curve, secret, out);
    return good;
}

// Verify the numbers r and s with the public key in the point of the curve.
//
// FIPS 186-5 sec 6.4.2 steps 4b to 9b.
static embed_bool ecdsa_check(EcdsaWork *set)
{
    const ModnModulus *const order = &idemip_p256_order;
    embed_u32 *const wide = set->curve.wide;
    embed_u32 *const left = set->sig_s;
    embed_u32 *const right = set->curve.scalar;
    idemip_modn_enter(set->curve.scalar, set->sig_s, order, wide);
    idemip_p256_inverse(set->inverse, set->curve.scalar, order, wide);
    idemip_modn_mul(left, set->digest, set->inverse, order, wide);
    idemip_modn_mul(right, set->sig_r, set->inverse, order, wide);
    idemip_p256_mul_two(&set->curve, left, right);
    const embed_u32 good = ecdsa_point_x(set, set->inverse);
    idemip_modn_sub(set->inverse, set->inverse, set->sig_r, order);
    return (embed_bool)((good & idemip_modn_zero(set->inverse, ECDSA_WORDS)) != 0u);
}

// FIPS 186-5 sec 6.4.2 steps 1b to 3b: "The validity of the public key Q should also be checked".
//
// FIPS 186-5 sec 3: "Digital signature verification and validation shall be performed as discussed in Section 3.3."
//
// FIPS 186-5 sec 3.3: "the digital signature shall be considered valid" and "the digital signature shall be considered
// invalid".
//
// FIPS 186-5 sec 6.4: "A digital signature shall be verified as specified in Section 6.4.2".
//
// FIPS 186-5 sec 6.4.2 steps 1 to 3 have the inputs.
embed_bool idemip_ecdsa_p256_verify(embed_u8 *work, const embed_u8 *key, const embed_u8 *msg, embed_word len,
                                    const embed_u8 *sig)
{
    EcdsaWork *const set = ECDSA_WORK(work);
    if ((idemip_p256_scalar(set->sig_r, sig) & idemip_p256_scalar(set->sig_s, sig + ECDSA_LEN)) == 0u)
    {
        return EMBED_FALSE;
    }
    ecdsa_digest(set, msg, len);
    idemip_modn_begin();
    const embed_bool good = (embed_bool)(idemip_p256_read(&set->curve, key) != 0u && ecdsa_check(set));
    idemip_modn_end();
    return good;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ECDSA_P256
