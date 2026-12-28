// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fe25519.h
 * @brief The field of integers modulo p = 2^255 - 19, for X25519 and Ed25519. It is no entry of the library.
 *
 * An element has eight words with the low one first, and it is always less than p. Thus one element has one form, and a
 * compare of the words is a compare of the elements.
 *
 * No branch and no address depends on an element. @p wide is a scratch of IDEMIP_FE25519_WIDE words in the working set
 * of the caller, because the parts of a product are as secret as the elements. The output of each function can be one
 * of its inputs.
 */

#ifndef IDEMIP_CRYPTO_ASYMMETRIC_FE25519_H
#define IDEMIP_CRYPTO_ASYMMETRIC_FE25519_H

#include "src/common.h"

#if IDEMIP_ENABLE_X25519 || IDEMIP_ENABLE_ED25519

EMBED_BEGIN_DECLS

/** @brief The words of an element. */
#define IDEMIP_FE25519_WORDS 8u

/** @brief The octets of an element. */
#define IDEMIP_FE25519_LEN 32u

/** @brief The words of the scratch: a product of two elements. */
#define IDEMIP_FE25519_WIDE 16u

/** @brief The elements that a power needs. */
#define IDEMIP_FE25519_SPARE 2u

/** @brief One element, less than p. */
typedef struct
{
    embed_u32 word[IDEMIP_FE25519_WORDS]; ///< the low word first
} Fe25519;

/** @brief The element of a small number @p value. */
void idemip_fe25519_set(Fe25519 *out, embed_u32 value);

/** @brief out = left + right. */
void idemip_fe25519_add(Fe25519 *out, const Fe25519 *left, const Fe25519 *right, embed_u32 *wide);

/** @brief out = left - right. */
void idemip_fe25519_sub(Fe25519 *out, const Fe25519 *left, const Fe25519 *right, embed_u32 *wide);

/** @brief out = left * right. */
void idemip_fe25519_mul(Fe25519 *out, const Fe25519 *left, const Fe25519 *right, embed_u32 *wide);

/** @brief out = in * factor, for a factor of one word. */
void idemip_fe25519_scale(Fe25519 *out, const Fe25519 *in, embed_u32 factor, embed_u32 *wide);

/** @brief out = in to the power 2^@p count. */
void idemip_fe25519_square(Fe25519 *out, const Fe25519 *in, embed_u32 count, embed_u32 *wide);

/** @brief out = 1 / in, and 0 for 0. @p out is not @p in. @p spare has IDEMIP_FE25519_SPARE elements. */
void idemip_fe25519_invert(Fe25519 *out, const Fe25519 *in, Fe25519 *spare, embed_u32 *wide);

/** @brief out = in to the power (p - 5) / 8. @p out is not @p in. @p spare has IDEMIP_FE25519_SPARE elements. */
void idemip_fe25519_root(Fe25519 *out, const Fe25519 *in, Fe25519 *spare, embed_u32 *wide);

/** @brief Change the places of the two elements where @p swap is 1, and leave them where it is 0. */
void idemip_fe25519_swap(Fe25519 *left, Fe25519 *right, embed_u32 swap);

/** @brief Copy @p in to @p out where @p take is 1, and leave @p out where it is 0. */
void idemip_fe25519_take(Fe25519 *out, const Fe25519 *in, embed_u32 take);

/** @brief The element of 32 octets, with the low-order octet first and with no bit 255. The return is EMBED_FALSE where
 * the number was not less than p. The element is the rest modulo p then. */
embed_bool idemip_fe25519_read(Fe25519 *out, const embed_u8 *in, embed_u32 *wide);

/** @brief The 32 octets of an element, with the low-order octet first. The bit 255 is 0. */
void idemip_fe25519_write(embed_u8 *out, const Fe25519 *in);

/** @brief EMBED_TRUE where the two elements are the same. */
embed_bool idemip_fe25519_same(const Fe25519 *left, const Fe25519 *right);

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_X25519 || IDEMIP_ENABLE_ED25519

#endif // IDEMIP_CRYPTO_ASYMMETRIC_FE25519_H
