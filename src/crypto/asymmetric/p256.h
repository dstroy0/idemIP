// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file p256.h
 * @brief The points of the curve P-256, RFC 5903 sec 3.1, for ECDSA and ECDH. It is no entry of the library.
 *
 * A point is (X : Y : Z) with x = X / Z and y = Y / Z, and the identity has Z = 0. The coordinates are in the form of
 * modn.h. A scalar is a plain number of eight words.
 *
 * No branch and no address depends on a scalar or on a point.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_P256_H
#define IDEMIP_CRYPTO_ASYMMETRIC_P256_H

#include "src/common.h"

#if IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256

#include "src/crypto/asymmetric/modn.h"
#include "src/crypto/random_octets.h" // the source of a key

EMBED_BEGIN_DECLS

/** @brief The octets of a coordinate and of a scalar. */
#define IDEMIP_P256_LEN 32u

/** @brief The octets of a public key: 0x04, x and y, the uncompressed form of RFC 5480 sec 2.2. */
#define IDEMIP_P256_PUBLIC_LEN 65u

/** @brief The words of a coordinate and of a scalar. */
#define IDEMIP_P256_WORDS 8u

/** @brief The points of the table of a multiplication. */
#define IDEMIP_P256_TABLE 16u

/** @brief The numbers that one step of a formula can name in the working set: three points and five more. */
#define IDEMIP_P256_SLOTS 14u

/** @brief One point. */
typedef struct
{
    uint32_t x[IDEMIP_P256_WORDS];
    uint32_t y[IDEMIP_P256_WORDS];
    uint32_t z[IDEMIP_P256_WORDS];
} P256Point;

/** @brief The working set of a call. */
typedef struct
{
    P256Point table[IDEMIP_P256_TABLE];
    P256Point chosen;                                    ///< one point of the table
    P256Point point;                                     ///< the point of the caller, and the result
    uint32_t scalar[IDEMIP_P256_WORDS];                  ///< the secret of the caller
    uint32_t slot[IDEMIP_P256_SLOTS][IDEMIP_P256_WORDS]; ///< the numbers of a formula
    uint32_t wide[IDEMIP_MODN_WIDE(IDEMIP_P256_WORDS)];  ///< the scratch of a product
} P256Work;

/** @brief The prime p of the field. */
extern const ModnModulus idemip_p256_prime;

/** @brief The order n of the base point. */
extern const ModnModulus idemip_p256_order;

/** @brief Read a scalar of IDEMIP_P256_LEN octets. The return is 1 where it is from 1 to n - 1, and 0 where not. */
uint32_t idemip_p256_scalar(uint32_t *out, const uint8_t *in);

/**
 * @brief Read the public key at @p in to the point of the working set. The return is 1 for a point of the curve, and 0
 * for other octets.
 */
uint32_t idemip_p256_read(P256Work *set, const uint8_t *in);

/** @brief The point of the working set becomes @p scalar times itself. */
void idemip_p256_mul(P256Work *set, const uint32_t *scalar);

/**
 * @brief The point of the working set becomes @p left times the base point and @p right times itself. The scalars are
 * no secrets of a signature.
 */
void idemip_p256_mul_two(P256Work *set, const uint32_t *left, const uint32_t *right);

/** @brief The base point goes to the point of the working set. */
void idemip_p256_base(P256Work *set);

/**
 * @brief The plain coordinates of the point of the working set. The return is 1 where they are those of a point of the
 * curve, and 0 for the identity or after a fault of the arithmetic.
 */
uint32_t idemip_p256_affine(P256Work *set, uint32_t *x, uint32_t *y);

/**
 * @brief Write the public key of the @p secret of IDEMIP_P256_LEN octets to @p out. The return is EMBED_FALSE where the
 * secret is not from 1 to n - 1.
 */
embed_bool idemip_p256_public(P256Work *set, const uint8_t *secret, uint8_t *out);

/**
 * @brief Draw a new key: the secret of IDEMIP_P256_LEN octets goes to @p secret and its public key to @p out. The
 * return is EMBED_FALSE where the source has no octets, or where they give no key, which occurs one time in 2^32. The
 * two keys are zeros then.
 */
embed_bool idemip_p256_generate(P256Work *set, RandomOctets random, uint8_t *secret, uint8_t *out);

/** @brief The inverse of the form @p in modulo @p modulus, which is a prime of the curve. @p out is not @p in. */
void idemip_p256_inverse(uint32_t *out, const uint32_t *in, const ModnModulus *modulus, uint32_t *wide);

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256

#endif // IDEMIP_CRYPTO_ASYMMETRIC_P256_H
