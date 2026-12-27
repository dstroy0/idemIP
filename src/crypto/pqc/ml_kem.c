// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ml_kem.c
 * @brief ML-KEM-768 of FIPS 203, in the caller's working set.
 */

#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/pqc/ml_kem.h"
#include "src/crypto/pqc/twiddle.h"
#include "src/crypto/reveal.h"

#if IDEMIP_ENABLE_ML_KEM

EMBED_BEGIN_DECLS

#define KEM_N 256u    ///< the coefficients of a polynomial
#define KEM_LAYERS 7u ///< the layers of the transform, which ends at two coefficients
#define KEM_Q 3329u   ///< the prime q
#define KEM_K 3u      ///< the polynomials of a vector
#define KEM_DU 10u    ///< the bits of a coefficient of u in a ciphertext
#define KEM_DV 4u     ///< the bits of a coefficient of v in a ciphertext
#define KEM_FULL 12u  ///< the bits of a coefficient in a key

#define KEM_POLY_LEN 384u ///< the octets of a polynomial in a key
#define KEM_ROW_LEN 320u  ///< the octets of a polynomial of u in a ciphertext
#define KEM_SEED_LEN 32u
#define KEM_NOISE_LEN 128u ///< the octets of a sample with eta 2

// The places in a decapsulation key, FIPS 203 sec 6.1.
#define KEM_AT_KEY (KEM_K * KEM_POLY_LEN)
#define KEM_AT_HASH (KEM_AT_KEY + IDEMIP_ML_KEM_PUBLIC_LEN)
#define KEM_AT_REJECT (KEM_AT_HASH + KEM_SEED_LEN)
EMBED_STATIC_ASSERT(KEM_AT_REJECT + KEM_SEED_LEN == IDEMIP_ML_KEM_SECRET_LEN,
                    "FIPS 203 sec 6.1: a decapsulation key must have the four parts");
EMBED_STATIC_ASSERT(KEM_AT_KEY + KEM_SEED_LEN == IDEMIP_ML_KEM_PUBLIC_LEN,
                    "FIPS 203 sec 5.1: an encapsulation key must have the vector and the seed");
EMBED_STATIC_ASSERT((KEM_K * KEM_ROW_LEN) + KEM_NOISE_LEN == IDEMIP_ML_KEM_CIPHER_LEN,
                    "FIPS 203 sec 5.2: a ciphertext must have the vector and the last polynomial");
EMBED_STATIC_ASSERT(IDEMIP_SHAKE128_RATE <= KEM_ROW_LEN, "one block of the matrix function must fit in the octets");

// A product here goes through a Montgomery reduction with R = 2^16, so it has the factor 1 / R.
#define KEM_NEGATIVE_INVERSE 3327u ///< -1 / q modulo R
#define KEM_TO_FORM 1353u          ///< R^2 modulo q: a product with it takes one factor 1 / R away
#define KEM_LAST 1441u             ///< R^2 / 128 modulo q, for the end of the inverse transform
#define KEM_HALF 1664u             ///< (q - 1) / 2
#define KEM_RECIPROCAL 2580335u    ///< 2^33 / q

typedef struct
{
    embed_u16 value[KEM_N]; ///< from 0 to q - 1
} KemPoly;

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 sponge[IDEMIP_SHA3_WORK_BYTES / 4u];
    KemPoly vector[KEM_K]; ///< the transform of s, or of y
    KemPoly sum;           ///< a row of a product with the vector
    KemPoly part;          ///< an entry of the matrix, a noise, or a polynomial of a key or of a ciphertext
    embed_u8 octets[KEM_ROW_LEN];
    embed_u8 seed[KEM_SEED_LEN];         ///< d, or m
    embed_u32 reject[KEM_SEED_LEN / 4u]; ///< z, or the secret of a ciphertext that is not right
    embed_u32 shared[KEM_SEED_LEN / 4u]; ///< the first half of G: rho, or K
    embed_u8 noise[KEM_SEED_LEN];        ///< the second half of G: sigma, or r
    embed_u8 hash[KEM_SEED_LEN];         ///< H of the encapsulation key
    embed_u32 differs;                   ///< not 0 where the two ciphertexts differ
    embed_u32 fault;                     ///< not 0 where a twiddle constant was wrong
} KemWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(KemWork) == IDEMIP_ML_KEM_WORK_BYTES,
                    "IDEMIP_ML_KEM_WORK_BYTES must span the sponge, the polynomials, the octets and the seeds");

#define KEM_WORK(w) ((KemWork *)(void *)(w))
#define KEM_SPONGE(set) ((embed_u8 *)(void *)(set)->sponge)
#define KEM_SHARED(set) ((embed_u8 *)(void *)(set)->shared)
#define KEM_REJECT(set) ((embed_u8 *)(void *)(set)->reject)

// The root 17 to the power of BitRev7(i), modulo q and with the factor R.
//
// FIPS 203 sec A has the powers.
static const embed_u16 KEM_ROOTS[128u] = {
    2285u, 2571u, 2970u, 1812u, 1493u, 1422u, 287u,  202u,  3158u, 622u,  1577u, 182u,  962u,  2127u, 1855u, 1468u,
    573u,  2004u, 264u,  383u,  2500u, 1458u, 1727u, 3199u, 2648u, 1017u, 732u,  608u,  1787u, 411u,  3124u, 1758u,
    1223u, 652u,  2777u, 1015u, 2036u, 1491u, 3047u, 1785u, 516u,  3321u, 3009u, 2663u, 1711u, 2167u, 126u,  1469u,
    2476u, 3239u, 3058u, 830u,  107u,  1908u, 3082u, 2378u, 2931u, 961u,  1821u, 2604u, 448u,  2264u, 677u,  2054u,
    2226u, 430u,  555u,  843u,  2078u, 871u,  1550u, 105u,  422u,  587u,  177u,  3094u, 3038u, 2869u, 1574u, 1653u,
    3083u, 778u,  1159u, 3182u, 2552u, 1483u, 2727u, 1119u, 1739u, 644u,  2457u, 349u,  418u,  329u,  3173u, 3254u,
    817u,  1097u, 603u,  610u,  1322u, 2044u, 1864u, 384u,  2114u, 3193u, 1218u, 1994u, 2455u, 220u,  2142u, 1670u,
    2144u, 1799u, 2051u, 794u,  1819u, 2475u, 2459u, 478u,  3221u, 3021u, 996u,  991u,  958u,  1869u, 1522u, 1628u,
};

static void kem_copy(void *out, const void *in, embed_word len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = len);
}

// --- numbers modulo q -------------------------------------------------------

// A number that is less than 2 * q, modulo q.
static embed_u16 kem_once(embed_u32 value)
{
    const embed_u32 less = value - KEM_Q;
    // Explicit cast narrows a number that is less than q. The high bit is 1 where the subtraction went below zero.
    return (embed_u16)(less + ((0u - (less >> 31)) & KEM_Q));
}

// The product of two numbers and 1 / R, modulo q. The sum has 16 zeros in its low bits and is less than 2 * q * R.
static embed_u16 kem_mul(embed_u32 left, embed_u32 right)
{
    const embed_u32 product = left * right;
    const embed_u32 high = (product + (((product * KEM_NEGATIVE_INVERSE) & 0xFFFFu) * KEM_Q)) >> 16;
    idemip_follow(&high, EMBED_SIZEOF(high), &product, EMBED_SIZEOF(product));
    return kem_once(high);
}

static void kem_add(KemPoly *sum, const KemPoly *other)
{
    for (embed_u32 at = 0u; at < KEM_N; at++)
    {
        sum->value[at] = kem_once((embed_u32)sum->value[at] + other->value[at]);
    }
}

static void kem_scale(KemPoly *poly, embed_u32 factor)
{
    for (embed_u32 at = 0u; at < KEM_N; at++)
    {
        poly->value[at] = kem_mul(poly->value[at], factor);
    }
}

// --- the check of the twiddle constants --------------------------------------

#if IDEMIP_ENABLE_TWIDDLE_CHECK
#define KEM_ONE 2285u ///< 1 with the factor R
#define KEM_MINUS_ONE (KEM_Q - KEM_ONE)
#define KEM_HALF_ORDER ((KEM_Q - 1u) >> 1) ///< the exponent of the witness
#define KEM_TOP 64u                        ///< the place of the root to the power of 1
#define KEM_FIRST 2226u                    ///< the root 17 with the factor R

// The witness 3 with the factor R. 3329 is 13 * 2^8 + 1.
static const embed_u16 KEM_WITNESS = 197u;
#endif

// The root at a place of the table.
EMBED_INLINE embed_u32 kem_root(embed_u32 place)
{
    return IDEMIP_TWIDDLE(embed_u16, &KEM_ROOTS[place]);
}

// The butterflies of a group took @p zeta for the root at @p place, and the working set keeps each difference.
//
// The place of a root has its exponent with the bits in reverse. So a place with more than one bit has the product of
// the roots at its lowest bit and at the others. The root at one bit is the square of the root at the next higher bit,
// the root at the highest bit is 17, the root of the standard, and the square of the first root is -1. Only one table
// obeys all of that, so no set of wrong roots does. A comparison of a product with the same product made again has no
// such power, because the two have the same wrong root (Gupta, arXiv 2610.30383 sec 5.1).
//
// The place and the root are public.
EMBED_INLINE void kem_hold(KemWork *set, embed_u32 place, embed_u32 zeta)
{
#if IDEMIP_ENABLE_TWIDDLE_CHECK
    const embed_u32 low = place & (0u - place);
    if (low != place)
    {
        set->fault |= zeta ^ kem_mul(kem_root(place ^ low), kem_root(low));
        return;
    }
    const embed_u32 above = kem_root((place == KEM_TOP) ? place : (place << 1));
    set->fault |= zeta ^ ((place == KEM_TOP) ? KEM_FIRST : kem_mul(above, above));
    set->fault |= (place == 1u) ? (kem_mul(zeta, zeta) ^ KEM_MINUS_ONE) : 0u;
#else
    (void)set;
    (void)place;
    (void)zeta;
#endif
}

// The start of an entry: the certificate of Proth for the modulus. A witness to the power of half of q - 1 gives -1
// only where q is prime, and the products are those of the transform.
EMBED_INLINE void kem_certify(KemWork *set)
{
#if IDEMIP_ENABLE_TWIDDLE_CHECK
    const embed_u32 witness = IDEMIP_TWIDDLE(embed_u16, &KEM_WITNESS);
    embed_u32 power = KEM_ONE;
    for (embed_u32 bit = 1u << 10; bit > 0u; bit >>= 1)
    {
        power = kem_mul(power, power);
        power = ((KEM_HALF_ORDER & bit) != 0u) ? kem_mul(power, witness) : power;
    }
    set->fault = power ^ KEM_MINUS_ONE;
#else
    (void)set;
#endif
}

// The end of an entry: whether each constant that it used is right. The answer is about public numbers.
EMBED_INLINE embed_bool kem_sound(const KemWork *set)
{
#if IDEMIP_ENABLE_TWIDDLE_CHECK
    return (embed_bool)(set->fault == 0u);
#else
    (void)set;
    return EMBED_TRUE;
#endif
}

// --- the transform ----------------------------------------------------------

// FIPS 203 sec 4.3 Algorithm 9 steps 1 to 14.
static void kem_transform(KemWork *set, KemPoly *poly)
{
    embed_u32 root = 1u;
    // The count of the groups of a layer is a power of two, so the compiler has no divide to make for it.
    for (embed_u32 layer = 0u; layer < KEM_LAYERS; layer++)
    {
        const embed_u32 len = (KEM_N >> 1) >> layer;
        for (embed_u32 group = 0u; group < (1u << layer); group++)
        {
            const embed_u32 start = group * (len << 1);
            const embed_u32 zeta = kem_root(root);
            for (embed_u32 at = start; at < start + len; at++)
            {
                const embed_u32 low = poly->value[at];
                const embed_u32 high = kem_mul(zeta, poly->value[at + len]);
                poly->value[at] = kem_once(low + high);
                poly->value[at + len] = kem_once((low + KEM_Q) - high);
            }
            kem_hold(set, root, zeta);
            root++;
        }
    }
}

// The input is a sum of products, and the last factor takes 1 / R out of it.
//
// FIPS 203 sec 4.3 Algorithm 10 steps 1 to 15.
static void kem_inverse(KemWork *set, KemPoly *poly)
{
    embed_u32 root = 127u;
    for (embed_u32 layer = KEM_LAYERS; layer > 0u; layer--)
    {
        const embed_u32 len = KEM_N >> layer;
        for (embed_u32 group = 0u; group < (1u << (layer - 1u)); group++)
        {
            const embed_u32 start = group * (len << 1);
            const embed_u32 zeta = kem_root(root);
            for (embed_u32 at = start; at < start + len; at++)
            {
                const embed_u32 low = poly->value[at];
                const embed_u32 high = poly->value[at + len];
                poly->value[at] = kem_once(low + high);
                poly->value[at + len] = kem_mul(zeta, (high + KEM_Q) - low);
            }
            kem_hold(set, root, zeta);
            root--;
        }
    }
    kem_scale(poly, KEM_LAST);
}

// Add the product of a0 + a1 * X and b0 + b1 * X modulo X^2 - gamma, FIPS 203 sec 4.3.1 Algorithm 12 steps 1 to 3.
//
// FIPS 203 sec 4.3.1 has the product of two polynomials.
static void kem_multiply_pair(embed_u16 *sum, const embed_u16 *left, const embed_u16 *right, embed_u32 gamma)
{
    const embed_u32 square = kem_mul(kem_mul(left[1], right[1]), gamma);
    sum[0] = kem_once((embed_u32)sum[0] + kem_once(kem_mul(left[0], right[0]) + square));
    const embed_u32 cross = kem_once((embed_u32)kem_mul(left[0], right[1]) + kem_mul(left[1], right[0]));
    sum[1] = kem_once((embed_u32)sum[1] + cross);
}

// Add the product of two transforms to the sum. The number gamma of the second pair is the negative of the first one.
//
// FIPS 203 sec 4.3.1 Algorithm 11 steps 1 to 4.
static void kem_multiply_add(KemWork *set, KemPoly *sum, const KemPoly *left, const KemPoly *right)
{
    for (embed_u32 at = 0u; at < KEM_N; at += 4u)
    {
        const embed_u32 place = 64u + (at >> 2);
        const embed_u32 gamma = kem_root(place);
        kem_multiply_pair(&sum->value[at], &left->value[at], &right->value[at], gamma);
        kem_multiply_pair(&sum->value[at + 2u], &left->value[at + 2u], &right->value[at + 2u], KEM_Q - gamma);
        kem_hold(set, place, gamma);
    }
}

// --- the octets of a polynomial ---------------------------------------------

// The number 2^bits * value / q to the nearest integer, modulo 2^bits, FIPS 203 sec 4.2.1. The product with 2^33 / q
// gives the quotient for each value from 0 to q - 1 and each count of bits here, so no secret goes into a division.
//
// FIPS 203 sec 4.2.1: "Floating-point computations shall not be used."
//
// FIPS 203 sec 3.3: "Implementations of ML-KEM shall not use floating-point arithmetic".
static embed_u32 kem_compress(embed_u32 value, embed_u32 bits)
{
    const embed_u64 wide = (embed_u64)((value << bits) + KEM_HALF) * KEM_RECIPROCAL;
    // Explicit cast narrows a quotient that is 2^bits at most.
    const embed_u32 quotient = (embed_u32)(wide >> 33);
    idemip_follow(&quotient, EMBED_SIZEOF(quotient), &wide, EMBED_SIZEOF(wide));
    return quotient & ((1u << bits) - 1u);
}

// Write each coefficient in @p bits bits, with a compression where they are fewer than 12.
//
// FIPS 203 sec 4.2.1 Algorithm 5 steps 1 to 9. FIPS 203 sec 4.2.1 Algorithm 3 steps 1 to 5.
static void kem_pack(embed_u8 *out, const KemPoly *poly, embed_u32 bits)
{
    embed_u32 hold = 0u;
    embed_u32 have = 0u;
    for (embed_u32 at = 0u; at < KEM_N; at++)
    {
        const embed_u32 value = poly->value[at];
        hold |= ((bits == KEM_FULL) ? value : kem_compress(value, bits)) << have;
        have += bits;
        while (have >= 8u)
        {
            // Explicit cast keeps the low octet.
            *out = (embed_u8)hold;
            out++;
            hold >>= 8;
            have -= 8u;
        }
    }
}

// Read each coefficient from @p bits bits, with a decompression where they are fewer than 12. The return is 1 where
// each number of 12 bits is less than q.
//
// FIPS 203 sec 4.2.1 Algorithm 6 steps 1 to 5. FIPS 203 sec 4.2.1 Algorithm 4 steps 1 to 8.
static embed_u32 kem_unpack(KemPoly *poly, const embed_u8 *in, embed_u32 bits)
{
    embed_u32 hold = 0u;
    embed_u32 have = 0u;
    embed_u32 below = 1u;
    for (embed_u32 at = 0u; at < KEM_N; at++)
    {
        while (have < bits)
        {
            hold |= (embed_u32)*in << have;
            in++;
            have += 8u;
        }
        const embed_u32 value = hold & ((1u << bits) - 1u);
        hold >>= bits;
        have -= bits;
        below &= (value - KEM_Q) >> 31;
        poly->value[at] = kem_once((bits == KEM_FULL) ? value : (((value * KEM_Q) + ((1u << bits) >> 1)) >> bits));
    }
    return below;
}

// --- the hashes and the samples ---------------------------------------------

// H of the encapsulation key, FIPS 203 sec 4.1.
//
// FIPS 203 sec 4.1: "shall be instantiated as H(s) ∶= SHA3-256(s) and J(s) ∶= SHAKE256(s,8⋅32)".
//
// FIPS 203 sec 4.1: "Each function shall be instantiated by means of an approved hash function or an approved
// eXtendable-Output Function (XOF), as prescribed below."
static void kem_hash(KemWork *set, const embed_u8 *key)
{
    (void)sha3.digest(KEM_SPONGE(set), key, IDEMIP_ML_KEM_PUBLIC_LEN, set->hash, KEM_SEED_LEN);
}

// The two halves of G over the seed and @p len octets behind it, FIPS 203 sec 4.1.
//
// FIPS 203 sec 4.1: "The function G shall be instantiated as G(c) ∶= SHA3-512(c)."
static void kem_expand(KemWork *set, const embed_u8 *behind, embed_word len)
{
    (void)sha3.begin(KEM_SPONGE(set), IDEMIP_SHA3_RATE(IDEMIP_SHA3_512_LEN), IDEMIP_SHA3_DOMAIN);
    (void)sha3.take(KEM_SPONGE(set), set->seed, KEM_SEED_LEN);
    (void)sha3.take(KEM_SPONGE(set), behind, len);
    (void)sha3.close(KEM_SPONGE(set));
    (void)sha3.squeeze(KEM_SPONGE(set), KEM_SHARED(set), KEM_SEED_LEN);
    (void)sha3.squeeze(KEM_SPONGE(set), set->noise, KEM_SEED_LEN);
}

// The four samples of @p four that are less than q, from the place @p have on. The return is the count of the
// coefficients.
static embed_u32 kem_samples(KemPoly *out, embed_u64 four, embed_u32 have)
{
    for (embed_u32 shift = 0u; shift < 48u; shift += KEM_FULL)
    {
        // Explicit cast narrows to the low 32 bits, and the mask leaves the 12 of a sample.
        const embed_u32 value = (embed_u32)(four >> shift) & 0xFFFu;
        if (value < KEM_Q && have < KEM_N)
        {
            // Explicit cast narrows a number that is less than q.
            out->value[have] = (embed_u16)value;
            have++;
        }
    }
    return have;
}

// The entry of the matrix for the two last octets of the seed goes to the part. The octets come in blocks of the rate,
// which is a multiple of 3. The count of the blocks has no limit.
//
// FIPS 203 sec 4.2.2 Algorithm 7 steps 1 to 17. FIPS 203 sec 4.1 Algorithm 2 steps 1 to 8.
//
// FIPS 203 sec 4.1 steps 1 to 3.
// FIPS 203 sec 4.2.2 has the samples.
//
// FIPS 203 sec B: "Implementations should not bound this loop, if at all possible."
static void kem_matrix(KemWork *set, const embed_u8 *rho, embed_u32 first, embed_u32 second)
{
    // Explicit casts narrow two numbers that are 2 at most.
    const embed_u8 place[2] = {(embed_u8)first, (embed_u8)second};
    (void)sha3.begin(KEM_SPONGE(set), IDEMIP_SHAKE128_RATE, IDEMIP_SHAKE_DOMAIN);
    (void)sha3.take(KEM_SPONGE(set), rho, KEM_SEED_LEN);
    (void)sha3.take(KEM_SPONGE(set), place, EMBED_SIZEOF(place));
    (void)sha3.close(KEM_SPONGE(set));
    embed_u32 have = 0u;
    while (have < KEM_N)
    {
        (void)sha3.squeeze(KEM_SPONGE(set), set->octets, IDEMIP_SHAKE128_RATE);
        // A read has eight octets, and six of them are four samples. The array is longer than the block, so the last
        // read is in it.
        for (embed_u32 at = 0u; at < IDEMIP_SHAKE128_RATE; at += 6u)
        {
            const embed_u64 four =
                EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = set->octets + at, .width = MMGR_ENDIAN_64);
            have = kem_samples(&set->part, four, have);
        }
    }
}

// A polynomial of the distribution with eta 2, from the noise seed and @p count. Each word gives eight coefficients:
// the bits of a coefficient are four, and it is the sum of the first two less the sum of the last two.
//
// FIPS 203 sec 4.2.2 Algorithm 8 steps 1 to 7.
//
// FIPS 203 sec 4.1: "it shall be instantiated as PRFη (s,b) ∶= SHAKE256(s‖b,8⋅64⋅η)".
static void kem_sample(KemWork *set, embed_u32 count, KemPoly *out)
{
    // Explicit cast narrows a count that is 6 at most.
    const embed_u8 last = (embed_u8)count;
    (void)sha3.begin(KEM_SPONGE(set), IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN);
    (void)sha3.take(KEM_SPONGE(set), set->noise, KEM_SEED_LEN);
    (void)sha3.take(KEM_SPONGE(set), &last, 1u);
    (void)sha3.close(KEM_SPONGE(set));
    (void)sha3.squeeze(KEM_SPONGE(set), set->octets, KEM_NOISE_LEN);
    for (embed_u32 at = 0u; at < KEM_N; at += 2u)
    {
        const embed_u32 octet = set->octets[at >> 1];
        const embed_u32 sums = (octet & 0x55u) + ((octet >> 1) & 0x55u);
        out->value[at] = kem_once(((sums & 3u) + KEM_Q) - ((sums >> 2) & 3u));
        out->value[at + 1u] = kem_once((((sums >> 4) & 3u) + KEM_Q) - (sums >> 6));
    }
}

// An output stays where @p sound is true. Where a constant was wrong, it goes to zeros.
static void kem_keep(embed_u8 *out, embed_word len, embed_bool sound)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0, .bytes = sound ? 0u : len);
}

// --- the encryption inside the mechanism ------------------------------------

// The key pair of the seed. The steps go row by row, so the matrix and the noise e need the room of one polynomial.
//
// FIPS 203 sec 5.1 Algorithm 13 steps 1 to 21.
//
// FIPS 203 sec 3.3: "The public-key encryption scheme K-PKE described in Section 5 shall not be used as a stand-alone
// cryptographic scheme." The function is not in a header.
//
// FIPS 203 sec 3.2: "shall not be used as a stand-alone scheme (see Section 3.3)."
//
// FIPS 203 sec 5 step 1.
static void kem_make(KemWork *set, embed_u8 *key, embed_u8 *secret)
{
    const embed_u8 rank = KEM_K;
    kem_expand(set, &rank, 1u);
    idemip_reveal(KEM_SHARED(set), KEM_SEED_LEN); // rho is a part of the public key
    for (embed_u32 row = 0u; row < KEM_K; row++)
    {
        kem_sample(set, row, &set->vector[row]);
        kem_transform(set, &set->vector[row]);
        kem_pack(secret + (row * KEM_POLY_LEN), &set->vector[row], KEM_FULL);
    }
    for (embed_u32 row = 0u; row < KEM_K; row++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &set->sum, .val = 0, .bytes = EMBED_SIZEOF(set->sum));
        for (embed_u32 column = 0u; column < KEM_K; column++)
        {
            kem_matrix(set, KEM_SHARED(set), column, row);
            kem_multiply_add(set, &set->sum, &set->part, &set->vector[column]);
        }
        kem_scale(&set->sum, KEM_TO_FORM);
        kem_sample(set, KEM_K + row, &set->part);
        kem_transform(set, &set->part);
        kem_add(&set->sum, &set->part);
        kem_pack(key + (row * KEM_POLY_LEN), &set->sum, KEM_FULL);
    }
    kem_copy(key + KEM_AT_KEY, KEM_SHARED(set), KEM_SEED_LEN);
}

// One polynomial of a ciphertext goes to @p out, or the compare with the octets at @p given goes to the flag.
static void kem_give(KemWork *set, embed_u32 bits, embed_u8 *out, const embed_u8 *given, embed_word place)
{
    // Explicit cast narrows the octets of one polynomial, 384 at most.
    const embed_word len = (embed_word)((KEM_N >> 3) * bits);
    kem_pack(set->octets, &set->sum, bits);
    if (given == EMBED_NULL)
    {
        kem_copy(out + place, set->octets, len);
        return;
    }
    // Explicit cast: the verdict is 0 or 1. It stays a secret.
    set->differs |= (embed_u32)span.eq(set->octets, given + place, len) ^ 1u;
}

// Encrypt the seed with the noise seed. The ciphertext goes to @p out, or it is compared with the one at @p given.
//
// FIPS 203 sec 5.2 Algorithm 14 steps 1 to 24.
//
// FIPS 203 sec 5 step 2.
static void kem_encrypt(KemWork *set, const embed_u8 *key, embed_u8 *out, const embed_u8 *given)
{
    for (embed_u32 row = 0u; row < KEM_K; row++)
    {
        kem_sample(set, row, &set->vector[row]);
        kem_transform(set, &set->vector[row]);
    }
    for (embed_u32 row = 0u; row < KEM_K; row++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = &set->sum, .val = 0, .bytes = EMBED_SIZEOF(set->sum));
        for (embed_u32 column = 0u; column < KEM_K; column++)
        {
            kem_matrix(set, key + KEM_AT_KEY, row, column);
            kem_multiply_add(set, &set->sum, &set->part, &set->vector[column]);
        }
        kem_inverse(set, &set->sum);
        kem_sample(set, KEM_K + row, &set->part);
        kem_add(&set->sum, &set->part);
        kem_give(set, KEM_DU, out, given, (embed_word)row * KEM_ROW_LEN);
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &set->sum, .val = 0, .bytes = EMBED_SIZEOF(set->sum));
    for (embed_u32 row = 0u; row < KEM_K; row++)
    {
        (void)kem_unpack(&set->part, key + (row * KEM_POLY_LEN), KEM_FULL);
        kem_multiply_add(set, &set->sum, &set->part, &set->vector[row]);
    }
    kem_inverse(set, &set->sum);
    kem_sample(set, 2u * KEM_K, &set->part);
    kem_add(&set->sum, &set->part);
    (void)kem_unpack(&set->part, set->seed, 1u);
    kem_add(&set->sum, &set->part);
    kem_give(set, KEM_DV, out, given, (embed_word)KEM_K * KEM_ROW_LEN);
}

// The seed that the ciphertext has goes to the working set.
//
// FIPS 203 sec 5.3 Algorithm 15 steps 1 to 8.
//
// FIPS 203 sec 5 step 3.
static void kem_decrypt(KemWork *set, const embed_u8 *secret, const embed_u8 *cipher)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &set->sum, .val = 0, .bytes = EMBED_SIZEOF(set->sum));
    for (embed_u32 row = 0u; row < KEM_K; row++)
    {
        (void)kem_unpack(&set->vector[0], cipher + (row * KEM_ROW_LEN), KEM_DU);
        kem_transform(set, &set->vector[0]);
        (void)kem_unpack(&set->part, secret + (row * KEM_POLY_LEN), KEM_FULL);
        kem_multiply_add(set, &set->sum, &set->vector[0], &set->part);
    }
    kem_inverse(set, &set->sum);
    (void)kem_unpack(&set->part, cipher + (KEM_K * KEM_ROW_LEN), KEM_DV);
    for (embed_u32 at = 0u; at < KEM_N; at++)
    {
        set->sum.value[at] = kem_once(((embed_u32)set->part.value[at] + KEM_Q) - set->sum.value[at]);
    }
    kem_pack(set->seed, &set->sum, 1u);
}

// --- the entries ------------------------------------------------------------

// FIPS 203 sec 7.1 Algorithm 19 steps 1 to 7. FIPS 203 sec 6.1 Algorithm 16 steps 1 to 4.
//
// FIPS 203 sec 3.3: "These random bytes shall be generated using an approved RBG".
//
// FIPS 203 sec 7 step 1.
//
// FIPS 203 sec 3.3: "A fresh string of random bytes must be generated for every such invocation."
//
// FIPS 203 sec 3.3: "The interfaces for these functions should not be made available to applications other than for
// testing purposes." A key generation and an encapsulation "shall be performed by the cryptographic module."
//
// FIPS 203 sec 6: "should not be made available to applications other than for testing purposes, and the random seeds
// (as specified in ML-KEM.KeyGen and ML-KEM.Encaps in Section 7) shall be generated by the cryptographic module."
embed_bool idemip_ml_kem_generate(embed_u8 *work, RandomOctets random, embed_u8 *key, embed_u8 *secret)
{
    KemWork *const set = KEM_WORK(work);
    const embed_bool good = (embed_bool)(random(set->seed, KEM_SEED_LEN) && random(KEM_REJECT(set), KEM_SEED_LEN));
    if (!good)
    {
        return EMBED_FALSE;
    }
    kem_certify(set);
    kem_make(set, key, secret);
    kem_hash(set, key);
    kem_copy(secret + KEM_AT_KEY, key, IDEMIP_ML_KEM_PUBLIC_LEN);
    kem_copy(secret + KEM_AT_HASH, set->hash, KEM_SEED_LEN);
    kem_copy(secret + KEM_AT_REJECT, KEM_REJECT(set), KEM_SEED_LEN);
    const embed_bool sound = kem_sound(set);
    kem_keep(key, IDEMIP_ML_KEM_PUBLIC_LEN, sound);
    kem_keep(secret, IDEMIP_ML_KEM_SECRET_LEN, sound);
    return sound;
}

// The check of an encapsulation key, FIPS 203 sec 7.2 steps 1 to 2. A number of 12 bits that is q or more does not come
// back from its integer.
static embed_bool kem_valid(KemWork *set, const embed_u8 *key, embed_word key_len)
{
    if (key_len != IDEMIP_ML_KEM_PUBLIC_LEN)
    {
        return EMBED_FALSE;
    }
    embed_u32 below = 1u;
    for (embed_u32 row = 0u; row < KEM_K; row++)
    {
        below &= kem_unpack(&set->part, key + (row * KEM_POLY_LEN), KEM_FULL);
    }
    return (embed_bool)(below != 0u);
}

// FIPS 203 sec 7.2 Algorithm 20 steps 1 to 6. FIPS 203 sec 6.2 Algorithm 17 steps 1 to 3.
//
// FIPS 203 sec 7.2: "ML-KEM.Encaps shall not be run with an encapsulation key that has not been checked as above."
//
// FIPS 203 sec 7 step 2.
//
// FIPS 203 sec 3.3: "Implementers shall ensure that ML-KEM.Encaps and ML-KEM.Decaps are only executed on inputs that
// have been checked, as described in Section 7."
//
// FIPS 203 sec 7: "implementers shall ensure that the parameter set used in any particular invocation of ML-KEM.Encaps
// or ML-KEM.Decaps matches the parameter set associated to the provided inputs."
embed_bool idemip_ml_kem_encaps(embed_u8 *work, RandomOctets random, const embed_u8 *key, embed_word key_len,
                                embed_u8 *cipher, embed_u8 *shared)
{
    KemWork *const set = KEM_WORK(work);
    const embed_bool good = (embed_bool)(kem_valid(set, key, key_len) && random(set->seed, KEM_SEED_LEN));
    if (!good)
    {
        return EMBED_FALSE;
    }
    kem_certify(set);
    kem_hash(set, key);
    kem_expand(set, set->hash, KEM_SEED_LEN);
    kem_encrypt(set, key, cipher, EMBED_NULL);
    kem_copy(shared, KEM_SHARED(set), IDEMIP_ML_KEM_SHARED_LEN);
    const embed_bool sound = kem_sound(set);
    kem_keep(cipher, IDEMIP_ML_KEM_CIPHER_LEN, sound);
    kem_keep(shared, IDEMIP_ML_KEM_SHARED_LEN, sound);
    return sound;
}

// The shared secret of the seed, or the one of the rejection where the two ciphertexts differ. The words of the two
// change places under a mask, so the time does not tell which one it is.
//
// FIPS 203 sec 6.3 Algorithm 18 steps 1 to 12.
//
// FIPS 203 sec 6.3: "in the same manner as should have been done in encapsulation."
static void kem_open(KemWork *set, const embed_u8 *secret, const embed_u8 *cipher, embed_u8 *shared)
{
    kem_decrypt(set, secret, cipher);
    kem_expand(set, secret + KEM_AT_HASH, KEM_SEED_LEN);
    (void)sha3.begin(KEM_SPONGE(set), IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN);
    (void)sha3.take(KEM_SPONGE(set), secret + KEM_AT_REJECT, KEM_SEED_LEN);
    (void)sha3.take(KEM_SPONGE(set), cipher, IDEMIP_ML_KEM_CIPHER_LEN);
    (void)sha3.close(KEM_SPONGE(set));
    (void)sha3.squeeze(KEM_SPONGE(set), KEM_REJECT(set), KEM_SEED_LEN);
    set->differs = 0u;
    kem_encrypt(set, secret + KEM_AT_KEY, EMBED_NULL, cipher);
    const embed_u32 mask = 0u - set->differs;
    for (embed_u32 at = 0u; at < (KEM_SEED_LEN / 4u); at++)
    {
        set->shared[at] ^= (set->shared[at] ^ set->reject[at]) & mask;
    }
    kem_copy(shared, KEM_SHARED(set), IDEMIP_ML_KEM_SHARED_LEN);
}

// FIPS 203 sec 7.3 Algorithm 21 steps 1 to 2. FIPS 203 sec 7.3 steps 1 to 3.
//
// FIPS 203 sec 7.3: "ML-KEM.Decaps shall not be run with a decapsulation key or a ciphertext unless both have been
// checked." and "Ciphertext checking shall be performed with every execution of ML-KEM.Decaps."
//
// FIPS 203 sec 7 step 3.
//
// FIPS 203 sec 3.3: "Implementers shall ensure that ML-KEM.Encaps and ML-KEM.Decaps are only executed on inputs that
// have been checked, as described in Section 7."
embed_bool idemip_ml_kem_decaps(embed_u8 *work, const embed_u8 *secret, embed_word secret_len, const embed_u8 *cipher,
                                embed_word cipher_len, embed_u8 *shared)
{
    KemWork *const set = KEM_WORK(work);
    if (cipher_len != IDEMIP_ML_KEM_CIPHER_LEN || secret_len != IDEMIP_ML_KEM_SECRET_LEN)
    {
        return EMBED_FALSE;
    }
    kem_hash(set, secret + KEM_AT_KEY);
    const embed_bool good = span.eq(set->hash, secret + KEM_AT_HASH, KEM_SEED_LEN);
    idemip_reveal(&good, EMBED_SIZEOF(good)); // the hash of the public key says nothing of the secret
    if (!good)
    {
        return EMBED_FALSE;
    }
    kem_certify(set);
    kem_open(set, secret, cipher, shared);
    const embed_bool sound = kem_sound(set);
    kem_keep(shared, IDEMIP_ML_KEM_SHARED_LEN, sound);
    return sound;
}

// The encapsulation makes the check of the encapsulation key, and the decapsulation makes the one of the decapsulation
// key. The two must then give one secret.
//
// FIPS 203 sec 7.1 steps 2 to 4.
embed_bool idemip_ml_kem_check(embed_u8 *work, RandomOctets random, const embed_u8 *key, embed_word key_len,
                               const embed_u8 *secret, embed_word secret_len, embed_u8 *room)
{
    embed_u8 *const first = room + IDEMIP_ML_KEM_CIPHER_LEN;
    embed_u8 *const second = first + IDEMIP_ML_KEM_SHARED_LEN;
    embed_bool good =
        (embed_bool)(idemip_ml_kem_encaps(work, random, key, key_len, room, first) &&
                     idemip_ml_kem_decaps(work, secret, secret_len, room, IDEMIP_ML_KEM_CIPHER_LEN, second));
    if (good)
    {
        good = span.eq(first, second, IDEMIP_ML_KEM_SHARED_LEN);
        idemip_reveal(&good, EMBED_SIZEOF(good)); // the caller gets the verdict on the pair
    }
    return good;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ML_KEM
