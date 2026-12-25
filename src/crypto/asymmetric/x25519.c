// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file x25519.c
 * @brief The function X25519 of RFC 7748 sec 5, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/x25519.h"

#if IDEMIP_ENABLE_X25519

#include "src/crypto/asymmetric/fe25519.h"
#include "src/crypto/reveal.h"

EMBED_BEGIN_DECLS

#define X25519_BITS 255u   ///< RFC 7748 sec 5, the bits of the scalar that the ladder takes
#define X25519_BASE 9u     ///< RFC 7748 sec 4.1, the coordinate u of the base point
#define X25519_A24 121665u ///< RFC 7748 sec 5, (486662 - 2) / 4

// The working set. No array here has automatic storage duration, so all of it is the caller's. The names are those of
// RFC 7748 sec 5.
typedef struct
{
    uint8_t scalar[IDEMIP_X25519_LEN];
    Fe25519 x_1;
    Fe25519 x_2;
    Fe25519 z_2;
    Fe25519 x_3;
    Fe25519 z_3;
    Fe25519 sum_2;                       ///< A, and then AA
    Fe25519 difference_2;                ///< B, then BB, and then E
    Fe25519 sum_3;                       ///< C, then CB, and then the last sum
    Fe25519 difference_3;                ///< D, and then DA
    Fe25519 spare[IDEMIP_FE25519_SPARE]; ///< for the inverse
    uint32_t wide[IDEMIP_FE25519_WIDE];  ///< for a product
} X25519Work;
EMBED_STATIC_ASSERT(sizeof(X25519Work) == IDEMIP_X25519_WORK_BYTES,
                    "IDEMIP_X25519_WORK_BYTES must span the scalar, the elements and the scratch");

#define X25519_WORK(w) ((X25519Work *)(void *)(w))

// One bit of the ladder, RFC 7748 sec 5, from A = x_2 + z_2 to z_2 = E * (AA + a24 * E).
static void x25519_step(X25519Work *set)
{
    uint32_t *const wide = set->wide;
    idemip_fe25519_add(&set->sum_2, &set->x_2, &set->z_2, wide);
    idemip_fe25519_sub(&set->difference_2, &set->x_2, &set->z_2, wide);
    idemip_fe25519_add(&set->sum_3, &set->x_3, &set->z_3, wide);
    idemip_fe25519_sub(&set->difference_3, &set->x_3, &set->z_3, wide);
    idemip_fe25519_mul(&set->difference_3, &set->difference_3, &set->sum_2, wide);
    idemip_fe25519_mul(&set->sum_3, &set->sum_3, &set->difference_2, wide);
    idemip_fe25519_add(&set->x_3, &set->difference_3, &set->sum_3, wide);
    idemip_fe25519_square(&set->x_3, &set->x_3, 1u, wide);
    idemip_fe25519_sub(&set->z_3, &set->difference_3, &set->sum_3, wide);
    idemip_fe25519_square(&set->z_3, &set->z_3, 1u, wide);
    idemip_fe25519_mul(&set->z_3, &set->z_3, &set->x_1, wide);
    idemip_fe25519_square(&set->sum_2, &set->sum_2, 1u, wide);
    idemip_fe25519_square(&set->difference_2, &set->difference_2, 1u, wide);
    idemip_fe25519_mul(&set->x_2, &set->sum_2, &set->difference_2, wide);
    idemip_fe25519_sub(&set->difference_2, &set->sum_2, &set->difference_2, wide);
    idemip_fe25519_scale(&set->sum_3, &set->difference_2, X25519_A24, wide);
    idemip_fe25519_add(&set->sum_3, &set->sum_3, &set->sum_2, wide);
    idemip_fe25519_mul(&set->z_2, &set->difference_2, &set->sum_3, wide);
}

// The ladder of RFC 7748 sec 5 over the coordinate in x_1. The scalar has the bits that decodeScalar25519 sets and
// clears.
//
// RFC 7748 sec 5: "The cswap function SHOULD be implemented in constant time". "For X25519, the unused, most
// significant bit MUST be zero."
static void x25519_ladder(X25519Work *set, const uint8_t *scalar, uint8_t *out)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->scalar, .at = scalar, .size = (size_t)IDEMIP_X25519_LEN);
    set->scalar[0] &= 248u;
    // Explicit cast narrows the promoted result back to its octet.
    set->scalar[IDEMIP_X25519_LEN - 1u] = (uint8_t)((set->scalar[IDEMIP_X25519_LEN - 1u] & 127u) | 64u);
    idemip_fe25519_set(&set->x_2, 1u);
    idemip_fe25519_set(&set->z_2, 0u);
    set->x_3 = set->x_1;
    idemip_fe25519_set(&set->z_3, 1u);
    uint32_t swap = 0u;
    for (uint32_t left = X25519_BITS; left > 0u; left--)
    {
        const uint32_t at = left - 1u;
        const uint32_t bit = ((uint32_t)set->scalar[at >> 3] >> (at & 7u)) & 1u;
        idemip_fe25519_swap(&set->x_2, &set->x_3, swap ^ bit);
        idemip_fe25519_swap(&set->z_2, &set->z_3, swap ^ bit);
        swap = bit;
        x25519_step(set);
    }
    // The three low bits of the scalar are 0, so the last swap of RFC 7748 sec 5 changes nothing.
    idemip_fe25519_invert(&set->z_3, &set->z_2, set->spare, set->wide);
    idemip_fe25519_mul(&set->x_2, &set->x_2, &set->z_3, set->wide);
    idemip_fe25519_write(out, &set->x_2);
}

void idemip_x25519_public_key(uint8_t *work, const uint8_t *scalar, uint8_t *out)
{
    X25519Work *const set = X25519_WORK(work);
    idemip_fe25519_set(&set->x_1, X25519_BASE);
    x25519_ladder(set, scalar, out);
}

// RFC 7748 sec 5: "implementations of X25519 (but not X448) MUST mask the most significant bit in the final byte", and
// "Implementations MUST accept non-canonical values and process them as if they had been reduced modulo the field
// prime."
embed_bool idemip_x25519_shared(uint8_t *work, const uint8_t *scalar, const uint8_t *point, uint8_t *out)
{
    X25519Work *const set = X25519_WORK(work);
    (void)idemip_fe25519_read(&set->x_1, point, set->wide);
    x25519_ladder(set, scalar, out);
    idemip_fe25519_set(&set->x_1, 0u);
    // The caller ends the exchange on this verdict, so it is public.
    const embed_bool zero = idemip_fe25519_same(&set->x_2, &set->x_1);
    idemip_reveal(&zero, sizeof zero);
    return (embed_bool)!zero;
}

void idemip_x25519_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_X25519_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_X25519
