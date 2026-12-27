// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file p256.c
 * @brief The points of the curve P-256, y^2 = x^3 - 3x + b, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/p256.h"

#if IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256

#include "src/crypto/reveal.h"
#include "src/crypto/same_octet.h"

EMBED_BEGIN_DECLS

#define P256_WORDS IDEMIP_P256_WORDS
#define P256_WINDOW 4u       ///< the bits of a scalar that one step takes
#define P256_UNCOMPRESSED 4u ///< RFC 5480 sec 2.2, the first octet of a public key in the uncompressed form

// --- the numbers of the curve ----------------------------------------------

static const embed_u32 P256_PRIME[P256_WORDS] = {0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u,
                                                 0x00000000u, 0x00000000u, 0x00000001u, 0xFFFFFFFFu};
static const embed_u32 P256_PRIME_SQUARE[P256_WORDS] = {0x00000003u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFBu,
                                                        0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFDu, 0x00000004u};
static const embed_u32 P256_ORDER[P256_WORDS] = {0xFC632551u, 0xF3B9CAC2u, 0xA7179E84u, 0xBCE6FAADu,
                                                 0xFFFFFFFFu, 0xFFFFFFFFu, 0x00000000u, 0xFFFFFFFFu};
static const embed_u32 P256_ORDER_SQUARE[P256_WORDS] = {0xBE79EEA2u, 0x83244C95u, 0x49BD6FA6u, 0x4699799Cu,
                                                        0x2B6BEC59u, 0x2845B239u, 0xF3D95620u, 0x66E12D94u};

// FIPS 186-5 sec 3.1: "the intended signatory shall first obtain appropriate domain parameters" and "shall obtain
// assurance of the validity of those domain parameters". The parameters are constants of the library, and a key can
// have no others.
//
// FIPS 186-5 sec 3.3: "the verifier shall also obtain the domain parameters".
//
// FIPS 186-5 sec 6.1.2: "Each key pair shall be correctly associated with one specific set of domain parameters" and
// "The domain parameters shall be protected from unauthorized modification".
//
// FIPS 186-5 sec 6.2.2 steps 1 to 3. FIPS 186-5 sec 6.2.2: "The validity of the domain parameters shall be assured" and
// "Each key pair shall be associated with the domain parameters under which the key pair was generated" and "A key pair
// shall only be used to generate and verify signatures using the domain parameters associated with that key pair."
//
// FIPS 186-5 sec 6.4.2: "the validity of the domain parameters shall be assured prior to the verification and
// validation of a digital signature".
//
// FIPS 186-5 sec A.2: "G, n, h) shall have been obtained as specified in Section 3.1."
const ModnModulus idemip_p256_prime = {
    .value = P256_PRIME, .square = P256_PRIME_SQUARE, .inverse = 1u, .words = P256_WORDS, .bits = 256u};
const ModnModulus idemip_p256_order = {
    .value = P256_ORDER, .square = P256_ORDER_SQUARE, .inverse = 0xEE00BC4Fu, .words = P256_WORDS, .bits = 256u};

// The power that gives an inverse, for each of the two primes: the prime less 2.
static const embed_u8 P256_PRIME_POWER[IDEMIP_P256_LEN] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x00u, 0x01u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u,
    0x00u, 0x00u, 0x00u, 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFDu};
static const embed_u8 P256_ORDER_POWER[IDEMIP_P256_LEN] = {
    0xFFu, 0xFFu, 0xFFu, 0xFFu, 0x00u, 0x00u, 0x00u, 0x00u, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu,
    0xBCu, 0xE6u, 0xFAu, 0xADu, 0xA7u, 0x17u, 0x9Eu, 0x84u, 0xF3u, 0xB9u, 0xCAu, 0xC2u, 0xFCu, 0x63u, 0x25u, 0x4Fu};

// The forms of the number b of the curve and of the base point.
static const embed_u32 P256_CURVE_B[P256_WORDS] = {0x29C4BDDFu, 0xD89CDF62u, 0x78843090u, 0xACF005CDu,
                                                   0xF7212ED6u, 0xE5A220ABu, 0x04874834u, 0xDC30061Du};
static const P256Point P256_BASE = {
    .x = {0x18A9143Cu, 0x79E730D4u, 0x5FEDB601u, 0x75BA95FCu, 0x77622510u, 0x79FB732Bu, 0xA53755C6u, 0x18905F76u},
    .y = {0xCE95560Au, 0xDDF25357u, 0xBA19E45Cu, 0x8B4AB8E4u, 0xDD21F325u, 0xD2E88688u, 0x25885D85u, 0x8571FF18u},
    .z = {0x00000001u, 0x00000000u, 0x00000000u, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0x00000000u}};

// --- the formulas ------------------------------------------------------------

// The complete formulas of Renes, Costello and Batina (2016) for a curve of prime order with a = -3: algorithm 4 adds
// two points, and algorithm 6 doubles one. They give the right point for each input, the identity too. Thus the steps
// are always the same.
typedef enum
{
    P256_MUL,
    P256_ADD,
    P256_SUB
} P256Operation;

// The numbers of a step. The first fourteen are the slots of the working set.
typedef enum
{
    P256_X1,
    P256_Y1,
    P256_Z1,
    P256_X2,
    P256_Y2,
    P256_Z2,
    P256_X3,
    P256_Y3,
    P256_Z3,
    P256_T0,
    P256_T1,
    P256_T2,
    P256_T3,
    P256_T4,
    P256_B
} P256Slot;
EMBED_STATIC_ASSERT(P256_B == IDEMIP_P256_SLOTS, "IDEMIP_P256_SLOTS must be the count of the numbers in front of b");

typedef struct
{
    embed_u8 operation;
    embed_u8 out;
    embed_u8 left;
    embed_u8 right;
} P256Step;

static const P256Step P256_SUM[43u] = {
    {P256_MUL, P256_T0, P256_X1, P256_X2}, {P256_MUL, P256_T1, P256_Y1, P256_Y2}, {P256_MUL, P256_T2, P256_Z1, P256_Z2},
    {P256_ADD, P256_T3, P256_X1, P256_Y1}, {P256_ADD, P256_T4, P256_X2, P256_Y2}, {P256_MUL, P256_T3, P256_T3, P256_T4},
    {P256_ADD, P256_T4, P256_T0, P256_T1}, {P256_SUB, P256_T3, P256_T3, P256_T4}, {P256_ADD, P256_T4, P256_Y1, P256_Z1},
    {P256_ADD, P256_X3, P256_Y2, P256_Z2}, {P256_MUL, P256_T4, P256_T4, P256_X3}, {P256_ADD, P256_X3, P256_T1, P256_T2},
    {P256_SUB, P256_T4, P256_T4, P256_X3}, {P256_ADD, P256_X3, P256_X1, P256_Z1}, {P256_ADD, P256_Y3, P256_X2, P256_Z2},
    {P256_MUL, P256_X3, P256_X3, P256_Y3}, {P256_ADD, P256_Y3, P256_T0, P256_T2}, {P256_SUB, P256_Y3, P256_X3, P256_Y3},
    {P256_MUL, P256_Z3, P256_B, P256_T2},  {P256_SUB, P256_X3, P256_Y3, P256_Z3}, {P256_ADD, P256_Z3, P256_X3, P256_X3},
    {P256_ADD, P256_X3, P256_X3, P256_Z3}, {P256_SUB, P256_Z3, P256_T1, P256_X3}, {P256_ADD, P256_X3, P256_T1, P256_X3},
    {P256_MUL, P256_Y3, P256_B, P256_Y3},  {P256_ADD, P256_T1, P256_T2, P256_T2}, {P256_ADD, P256_T2, P256_T1, P256_T2},
    {P256_SUB, P256_Y3, P256_Y3, P256_T2}, {P256_SUB, P256_Y3, P256_Y3, P256_T0}, {P256_ADD, P256_T1, P256_Y3, P256_Y3},
    {P256_ADD, P256_Y3, P256_T1, P256_Y3}, {P256_ADD, P256_T1, P256_T0, P256_T0}, {P256_ADD, P256_T0, P256_T1, P256_T0},
    {P256_SUB, P256_T0, P256_T0, P256_T2}, {P256_MUL, P256_T1, P256_T4, P256_Y3}, {P256_MUL, P256_T2, P256_T0, P256_Y3},
    {P256_MUL, P256_Y3, P256_X3, P256_Z3}, {P256_ADD, P256_Y3, P256_Y3, P256_T2}, {P256_MUL, P256_X3, P256_T3, P256_X3},
    {P256_SUB, P256_X3, P256_X3, P256_T1}, {P256_MUL, P256_Z3, P256_T4, P256_Z3}, {P256_MUL, P256_T1, P256_T3, P256_T0},
    {P256_ADD, P256_Z3, P256_Z3, P256_T1},
};

static const P256Step P256_DOUBLE[34u] = {
    {P256_MUL, P256_T0, P256_X1, P256_X1}, {P256_MUL, P256_T1, P256_Y1, P256_Y1}, {P256_MUL, P256_T2, P256_Z1, P256_Z1},
    {P256_MUL, P256_T3, P256_X1, P256_Y1}, {P256_ADD, P256_T3, P256_T3, P256_T3}, {P256_MUL, P256_Z3, P256_X1, P256_Z1},
    {P256_ADD, P256_Z3, P256_Z3, P256_Z3}, {P256_MUL, P256_Y3, P256_B, P256_T2},  {P256_SUB, P256_Y3, P256_Y3, P256_Z3},
    {P256_ADD, P256_X3, P256_Y3, P256_Y3}, {P256_ADD, P256_Y3, P256_X3, P256_Y3}, {P256_SUB, P256_X3, P256_T1, P256_Y3},
    {P256_ADD, P256_Y3, P256_T1, P256_Y3}, {P256_MUL, P256_Y3, P256_X3, P256_Y3}, {P256_MUL, P256_X3, P256_X3, P256_T3},
    {P256_ADD, P256_T3, P256_T2, P256_T2}, {P256_ADD, P256_T2, P256_T2, P256_T3}, {P256_MUL, P256_Z3, P256_B, P256_Z3},
    {P256_SUB, P256_Z3, P256_Z3, P256_T2}, {P256_SUB, P256_Z3, P256_Z3, P256_T0}, {P256_ADD, P256_T3, P256_Z3, P256_Z3},
    {P256_ADD, P256_Z3, P256_Z3, P256_T3}, {P256_ADD, P256_T3, P256_T0, P256_T0}, {P256_ADD, P256_T0, P256_T3, P256_T0},
    {P256_SUB, P256_T0, P256_T0, P256_T2}, {P256_MUL, P256_T0, P256_T0, P256_Z3}, {P256_ADD, P256_Y3, P256_Y3, P256_T0},
    {P256_MUL, P256_T0, P256_Y1, P256_Z1}, {P256_ADD, P256_T0, P256_T0, P256_T0}, {P256_MUL, P256_Z3, P256_T0, P256_Z3},
    {P256_SUB, P256_X3, P256_X3, P256_Z3}, {P256_MUL, P256_Z3, P256_T0, P256_T1}, {P256_ADD, P256_Z3, P256_Z3, P256_Z3},
    {P256_ADD, P256_Z3, P256_Z3, P256_Z3},
};

static const embed_u32 *p256_number(const P256Work *set, embed_u8 slot)
{
    return (slot == P256_B) ? P256_CURVE_B : set->slot[slot];
}

// Copy a point between two addresses.
static void p256_copy(void *out, const void *in)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = EMBED_SIZEOF(P256Point));
}

static void p256_run(P256Work *set, const P256Step *steps, embed_u32 count, P256Point *out)
{
    for (embed_u32 at = 0u; at < count; at++)
    {
        embed_u32 *const to = set->slot[steps[at].out];
        const embed_u32 *const left = p256_number(set, steps[at].left);
        const embed_u32 *const right = p256_number(set, steps[at].right);
        switch (steps[at].operation)
        {
        case P256_MUL:
            idemip_modn_mul(to, left, right, &idemip_p256_prime, set->wide);
            break;
        case P256_ADD:
            idemip_modn_add(to, left, right, &idemip_p256_prime);
            break;
        default:
            idemip_modn_sub(to, left, right, &idemip_p256_prime);
            break;
        }
    }
    p256_copy(out, set->slot[P256_X3]);
}

// out = left + right. The output can be an input.
static void p256_add(P256Work *set, P256Point *out, const P256Point *left, const P256Point *right)
{
    p256_copy(set->slot[P256_X1], left);
    p256_copy(set->slot[P256_X2], right);
    p256_run(set, P256_SUM, 43u, out);
}

// Double the point @p count times.
static void p256_double(P256Work *set, P256Point *point, embed_u32 count)
{
    for (embed_u32 turn = 0u; turn < count; turn++)
    {
        p256_copy(set->slot[P256_X1], point);
        p256_run(set, P256_DOUBLE, 34u, point);
    }
}

// The identity, (0 : 1 : 0).
static void p256_identity(P256Point *point)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = point, .val = 0, .bytes = EMBED_SIZEOF(*point));
    idemip_modn_take(point->y, P256_BASE.z, 1u, P256_WORDS);
}

// Add the entry @p wanted of the table to the point of the working set. The loop reads each entry, so no address shows
// the one it takes.
static void p256_add_entry(P256Work *set, embed_u32 wanted)
{
    for (embed_u32 entry = 0u; entry < IDEMIP_P256_TABLE; entry++)
    {
        const embed_u32 take = idemip_same_octet(wanted, entry);
        idemip_modn_take(set->chosen.x, set->table[entry].x, take, P256_WORDS);
        idemip_modn_take(set->chosen.y, set->table[entry].y, take, P256_WORDS);
        idemip_modn_take(set->chosen.z, set->table[entry].z, take, P256_WORDS);
    }
    p256_add(set, &set->point, &set->point, &set->chosen);
}

// The bits of a scalar from the bit @p low, as many as @p mask has.
static embed_u32 p256_bits(const embed_u32 *scalar, embed_u32 low, embed_u32 mask)
{
    return (scalar[low >> 5] >> (low & 31u)) & mask;
}

// Each scalar has the same steps, and the table gives its entries with no address that shows the one that it takes.
//
// FIPS 186-5 sec 6: "Care must be taken to protect implementations against attacks, such as side-channel attacks or
// fault attacks". The affine function tells of a result that is no point of the curve.
//
// RFC 6979 sec 4: "implementations SHOULD use defensive measures to avoid leaking the private key through a side
// channel."
//
// RFC 5903 sec 3.1: "IKE and IKEv2 implementations SHOULD support an ECP group with the following characteristics."
void idemip_p256_mul(P256Work *set, const embed_u32 *scalar)
{
    p256_identity(&set->table[0]);
    for (embed_u32 entry = 1u; entry < IDEMIP_P256_TABLE; entry++)
    {
        p256_add(set, &set->table[entry], &set->table[entry - 1u], &set->point);
    }
    p256_identity(&set->point);
    for (embed_u32 low = 256u; low > 0u;)
    {
        low -= P256_WINDOW;
        p256_double(set, &set->point, P256_WINDOW);
        p256_add_entry(set, p256_bits(scalar, low, IDEMIP_P256_TABLE - 1u));
    }
}

// The entry i + 4 * j of the table is i times the base point and j times the point. Thus one step takes two bits of
// each scalar, and the two multiplications have the same doubles.
void idemip_p256_mul_two(P256Work *set, const embed_u32 *left, const embed_u32 *right)
{
    p256_identity(&set->table[0]);
    for (embed_u32 entry = 1u; entry < IDEMIP_P256_TABLE; entry++)
    {
        const embed_bool first = (embed_bool)((entry & 3u) == 0u);
        p256_add(set, &set->table[entry], &set->table[entry - (first ? 4u : 1u)], first ? &set->point : &P256_BASE);
    }
    p256_identity(&set->point);
    for (embed_u32 low = 256u; low > 0u;)
    {
        low -= 2u;
        p256_double(set, &set->point, 2u);
        p256_add_entry(set, p256_bits(left, low, 3u) + (p256_bits(right, low, 3u) << 2));
    }
}

void idemip_p256_base(P256Work *set)
{
    p256_copy(&set->point, &P256_BASE);
}

// --- the octets --------------------------------------------------------------

// The verdict is public. A number that is out of the range is no key and no part of a signature.
embed_u32 idemip_p256_scalar(embed_u32 *out, const embed_u8 *in)
{
    idemip_modn_read(out, P256_WORDS, in, IDEMIP_P256_LEN);
    const embed_u32 good = idemip_modn_less(out, P256_ORDER, P256_WORDS) & (idemip_modn_zero(out, P256_WORDS) ^ 1u);
    idemip_reveal(&good, EMBED_SIZEOF(good));
    return good;
}

// 1 where the forms @p x and @p y are those of a point of the curve: (x^2 - 3) * x + b less y^2 is zero.
static embed_u32 p256_on_curve(P256Work *set, const embed_u32 *x, const embed_u32 *y)
{
    const ModnModulus *const prime = &idemip_p256_prime;
    embed_u32 *const curve = set->slot[P256_T1];
    embed_u32 *const square = set->slot[P256_T2];
    idemip_modn_mul(curve, x, x, prime, set->wide);
    for (embed_u32 turn = 0u; turn < 3u; turn++)
    {
        idemip_modn_sub(curve, curve, P256_BASE.z, prime);
    }
    idemip_modn_mul(curve, curve, x, prime, set->wide);
    idemip_modn_add(curve, curve, P256_CURVE_B, prime);
    idemip_modn_mul(square, y, y, prime, set->wide);
    idemip_modn_sub(curve, curve, square, prime);
    return idemip_modn_zero(curve, P256_WORDS);
}

// The curve has the cofactor 1, so each point of it has the order n. RFC 5480 sec 2.2 has the forms of a public key in
// its first octet, and the module takes the uncompressed one.
embed_u32 idemip_p256_read(P256Work *set, const embed_u8 *in)
{
    const ModnModulus *const prime = &idemip_p256_prime;
    embed_u32 *const x = set->point.x;
    embed_u32 *const y = set->point.y;
    idemip_modn_read(x, P256_WORDS, in + 1, IDEMIP_P256_LEN);
    idemip_modn_read(y, P256_WORDS, in + 1 + IDEMIP_P256_LEN, IDEMIP_P256_LEN);
    const embed_u32 small = idemip_modn_less(x, P256_PRIME, P256_WORDS) & idemip_modn_less(y, P256_PRIME, P256_WORDS);
    idemip_modn_enter(x, x, prime, set->wide);
    idemip_modn_enter(y, y, prime, set->wide);
    idemip_modn_take(set->point.z, P256_BASE.z, 1u, P256_WORDS);
    const embed_u32 form = (in[0] == P256_UNCOMPRESSED) ? 1u : 0u;
    return form & small & p256_on_curve(set, x, y);
}

// The power of the prime less 2 is the inverse. The exponent is no secret, so the time does not depend on the number.
//
// FIPS 186-5 sec B.1 permits another algorithm with an equivalent result.
void idemip_p256_inverse(embed_u32 *out, const embed_u32 *in, const ModnModulus *modulus, embed_u32 *wide)
{
    const embed_u8 *const power = (modulus == &idemip_p256_prime) ? P256_PRIME_POWER : P256_ORDER_POWER;
    idemip_modn_public_power(out, in, power, IDEMIP_P256_LEN, modulus, wide);
}

// The inverse of the Z of the identity is 0, and (0, 0) is no point of the curve. The verdict is public, because it is
// 1 for each secret, and 0 after a fault alone.
embed_u32 idemip_p256_affine(P256Work *set, embed_u32 *x, embed_u32 *y)
{
    const ModnModulus *const prime = &idemip_p256_prime;
    embed_u32 *const inverse = set->slot[P256_T0];
    idemip_p256_inverse(inverse, set->point.z, prime, set->wide);
    idemip_modn_mul(x, set->point.x, inverse, prime, set->wide);
    idemip_modn_mul(y, set->point.y, inverse, prime, set->wide);
    const embed_u32 good = p256_on_curve(set, x, y);
    idemip_reveal(&good, EMBED_SIZEOF(good));
    idemip_modn_leave(x, x, prime, set->wide);
    idemip_modn_leave(y, y, prime, set->wide);
    return good;
}

// FIPS 186-5 sec A.2.2 steps 5c to 6c.
embed_bool idemip_p256_public(P256Work *set, const embed_u8 *secret, embed_u8 *out)
{
    if (idemip_p256_scalar(set->scalar, secret) == 0u)
    {
        return EMBED_FALSE;
    }
    idemip_modn_begin();
    idemip_p256_base(set);
    idemip_p256_mul(set, set->scalar);
    embed_u32 *const x = set->chosen.x;
    embed_u32 *const y = set->chosen.y;
    const embed_u32 good = idemip_p256_affine(set, x, y);
    idemip_modn_end();
    out[0] = P256_UNCOMPRESSED;
    idemip_modn_write(out + 1, IDEMIP_P256_LEN, x);
    idemip_modn_write(out + 1 + IDEMIP_P256_LEN, IDEMIP_P256_LEN, y);
    return (embed_bool)(good != 0u);
}

// The random number x is good from 0 to n - 2, and the secret is x + 1. For another x the secret is 0, which gives no
// public key.
//
// FIPS 186-5 sec A.2.2 steps 1c to 4c. FIPS 186-5 sec A.4.2 steps 1b to 6b.
//
// FIPS 186-5 sec 6.2.1 has the key pair. FIPS 186-5 sec A.2.2 step 1. FIPS 186-5 sec A.2.2 steps 1b to 2b. FIPS 186-5
// sec A.4.2 steps 1 to 2.
//
// FIPS 186-5 sec 3.1: "Each intended signatory shall obtain a digital signature key pair".
//
// FIPS 186-5 sec A.2: "One of these two methods shall be used to generate d and Q for both ECDSA and deterministic
// ECDSA."
//
// FIPS 186-5 sec A.2.2: "invalid values for d and Q should be returned". They are zeros here.
embed_bool idemip_p256_generate(P256Work *set, RandomOctets random, embed_u8 *secret, embed_u8 *out)
{
    embed_u32 *const number = set->scalar;
    embed_bool good = random(secret, IDEMIP_P256_LEN);
    if (good)
    {
        idemip_modn_read(number, P256_WORDS, secret, IDEMIP_P256_LEN);
        const embed_u32 below = idemip_modn_less(number, P256_ORDER, P256_WORDS);
        idemip_modn_add(number, number, idemip_modn_one, &idemip_p256_order);
        // The words behind the first one of the number 1 are zeros.
        idemip_modn_take(number, idemip_modn_one + 1, below ^ 1u, P256_WORDS);
        idemip_modn_write(secret, IDEMIP_P256_LEN, number);
        good = idemip_p256_public(set, secret, out);
    }
    if (!good)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = secret, .val = 0, .bytes = (embed_word)IDEMIP_P256_LEN);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = (embed_word)IDEMIP_P256_PUBLIC_LEN);
    }
    return good;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256
