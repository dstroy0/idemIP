// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file modn.h
 * @brief The numbers modulo an odd number of 256 to 4096 bits, for Diffie-Hellman, RSA and ECDSA. It is no entry of the
 * library.
 *
 * A number has the words of its modulus with the low one first, and it is less than the modulus. The products are in
 * the form of Montgomery: the form of a number x is x * R modulo the modulus, with R = 2^(32 * words). The enter
 * function gives the form, and the leave function gives the number again. A sum and a difference are the same in the
 * two forms.
 *
 * No branch and no address depends on a number. The public power is the exception: its exponent is no secret.
 *
 * @p wide is a scratch of IDEMIP_MODN_WIDE(words) words in the working set of the caller, because the parts of a
 * product are as secret as the numbers. The output of each function can be one of its inputs.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_MODN_H
#define IDEMIP_CRYPTO_ASYMMETRIC_MODN_H

#include "src/common.h"

#if IDEMIP_ENABLE_DH_GROUP14 || IDEMIP_ENABLE_RSA || IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256

EMBED_BEGIN_DECLS

/** @brief The most words of a modulus. */
#define IDEMIP_MODN_WORDS_MAX 128u

/** @brief The words of the scratch of a product. */
#define IDEMIP_MODN_WIDE(words_) ((words_) + 2u)

/** @brief The words of the table of the secret power: one number for each value of a step, and one more. */
#define IDEMIP_MODN_TABLE(words_) (((1u << IDEMIP_MODN_WINDOW) + 1u) * (words_))

/** @brief One modulus. */
typedef struct
{
    const embed_u32 *value;  ///< the modulus m, which is odd
    const embed_u32 *square; ///< R^2 modulo m
    embed_u32 inverse;       ///< -1 / m modulo 2^32
    embed_u32 words;         ///< the words of m, IDEMIP_MODN_WORDS_MAX at most. The last one is not zero.
    embed_u32 bits;          ///< the bits of m
} ModnModulus;

/** @brief The number 1. The words behind the first one are zeros. */
extern const embed_u32 idemip_modn_one[IDEMIP_MODN_WORDS_MAX];

/** @brief Start a number of products. An accelerator goes to this module until the end function. */
void idemip_modn_begin(void);

/** @brief The products are at their end. */
void idemip_modn_end(void);

/**
 * @brief Make @p modulus from the words at @p value, with R^2 at @p square. The two stay at their address while the
 * modulus is in use. The return is EMBED_FALSE where the number is even or its last word is zero. The time
 * depends on the modulus, which is no secret.
 */
embed_bool idemip_modn_prepare(ModnModulus *modulus, const embed_u32 *value, embed_u32 *square, embed_u32 words,
                               embed_u32 *wide);

/** @brief The number of @p len octets with the high-order octet first. The octets above the words are not read. */
void idemip_modn_read(embed_u32 *out, embed_u32 words, const embed_u8 *in, embed_word len);

/** @brief The @p len low-order octets of a number, with the high-order one first. The number has their words. */
void idemip_modn_write(embed_u8 *out, embed_word len, const embed_u32 *in);

/** @brief 1 where @p left is less than @p right, and 0 where it is not. */
embed_u32 idemip_modn_less(const embed_u32 *left, const embed_u32 *right, embed_u32 words);

/** @brief 1 where the number is zero, and 0 where it is not. */
embed_u32 idemip_modn_zero(const embed_u32 *in, embed_u32 words);

/** @brief Copy @p in to @p out where @p take is 1, and leave @p out where it is 0. */
void idemip_modn_take(embed_u32 *out, const embed_u32 *in, embed_u32 take, embed_u32 words);

/** @brief Take the modulus one time from a number that is less than two times the modulus, with @p top above its words.
 */
void idemip_modn_once(embed_u32 *number, embed_u32 top, const ModnModulus *modulus);

/** @brief out = left + right. */
void idemip_modn_add(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus);

/** @brief out = left - right. */
void idemip_modn_sub(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus);

/** @brief out = left * right / R. */
void idemip_modn_mul(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus,
                     embed_u32 *wide);

/** @brief The form of the number @p in. */
void idemip_modn_enter(embed_u32 *out, const embed_u32 *in, const ModnModulus *modulus, embed_u32 *wide);

/** @brief The number of the form @p in. */
void idemip_modn_leave(embed_u32 *out, const embed_u32 *in, const ModnModulus *modulus, embed_u32 *wide);

/**
 * @brief The form of @p base to the power @p exponent, for a secret exponent of @p count words. @p base is a form too.
 * @p table has IDEMIP_MODN_TABLE(words) words, and it has the powers of the base after the call. The time depends on
 * @p count and on the words of the modulus alone. @p out is not @p base.
 */
void idemip_modn_power(embed_u32 *out, const embed_u32 *base, const embed_u32 *exponent, embed_u32 count,
                       const ModnModulus *modulus, embed_u32 *table, embed_u32 *wide);

/**
 * @brief The form of @p base to the power of the @p len octets at @p exponent, with the high-order octet first. The
 * time shows the exponent, so it must be a public one. It is not zero, and @p out is not @p base.
 */
void idemip_modn_public_power(embed_u32 *out, const embed_u32 *base, const embed_u8 *exponent, embed_word len,
                              const ModnModulus *modulus, embed_u32 *wide);

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_DH_GROUP14 || IDEMIP_ENABLE_RSA || IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256

#endif // IDEMIP_CRYPTO_ASYMMETRIC_MODN_H
