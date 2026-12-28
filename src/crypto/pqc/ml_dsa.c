// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ml_dsa.c
 * @brief ML-DSA and HashML-DSA of FIPS 204, in the caller's working set.
 *
 * The working set has no matrix and no secret vector. Each entry of the matrix comes from its seed where a product
 * needs it, and each secret polynomial comes from the private key. A signature makes each polynomial of the mask two
 * times.
 */

#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/pqc/ml_dsa.h"
#include "src/crypto/pqc/twiddle.h"
#include "src/crypto/reveal.h"

#if IDEMIP_ENABLE_ML_DSA

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define DSA_N 256u                     ///< the coefficients of a polynomial
#define DSA_LAYERS 8u                  ///< the layers of the transform, which ends at one coefficient
#define DSA_Q 8380417u                 ///< the prime q
#define DSA_DROP 13u                   ///< d: the low bits of t that are not in a public key
#define DSA_T0_TOP 4096u               ///< 2^(d - 1): the largest coefficient of t0
#define DSA_T1_BITS 10u                ///< the bits of a coefficient of t1
#define DSA_SMALL ((DSA_Q - 1u) / 88u) ///< gamma2 of ML-DSA-44
#define DSA_LARGE ((DSA_Q - 1u) / 32u) ///< gamma2 of the other two sets

#define DSA_SEED_LEN 32u  ///< rho, K, the seed of a key and the random octets of a signature
#define DSA_LONG_LEN 64u  ///< rho', rho'', tr and the message representative
#define DSA_PART_LEN 640u ///< the longest packed polynomial: 20 bits for each coefficient

// The places in a private key, FIPS 204 sec 7.2 Algorithm 24.
#define DSA_AT_K DSA_SEED_LEN
#define DSA_AT_TR (DSA_AT_K + DSA_SEED_LEN)
#define DSA_AT_S (DSA_AT_TR + DSA_LONG_LEN)

// A product here goes through a Montgomery reduction with R = 2^32, so it has the factor 1 / R.
#define DSA_NEGATIVE_INVERSE 4236238847u ///< -1 / q modulo R
#define DSA_LAST 41978u                  ///< R^2 / 256 modulo q, for the end of the inverse transform

typedef struct
{
    embed_u32 value[DSA_N]; ///< from 0 to q - 1
} DsaPoly;

// The working set. No array here has automatic storage duration, so all of it is the caller's. The entries of a
// verification have the first four polynomials alone.
typedef struct
{
    embed_u32 sponge[IDEMIP_SHA3_WORK_BYTES / 4u]; ///< the samples
    embed_u32 hash[IDEMIP_SHA3_WORK_BYTES / 4u];   ///< the digests, which stay open across a sample
    embed_u8 seeds[2u * DSA_LONG_LEN]; ///< rho, rho' and K of a new key, or the random octets of a signature
    embed_u8 represent[DSA_LONG_LEN];  ///< the message representative
    embed_u8 digest[DSA_LONG_LEN];     ///< tr
    embed_u8 mask[DSA_LONG_LEN];       ///< rho'', the seed of the masks
    embed_u8 commit[DSA_LONG_LEN];     ///< the hash of the commitment
    embed_u8 part[DSA_PART_LEN];       ///< a packed polynomial, or one block of a sample
#if IDEMIP_ENABLE_TWIDDLE_CHECK
    embed_u32 fault; ///< not 0 where a twiddle constant was wrong
    embed_u32 spare; ///< makes the size a multiple of 8
#endif
    DsaPoly poly[11];
} DsaWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(DsaWork) == IDEMIP_ML_DSA_WORK_BYTES,
                    "IDEMIP_ML_DSA_WORK_BYTES must span the sponges, the digests, the part and the polynomials");
EMBED_STATIC_ASSERT(EMBED_OFFSETOF(DsaWork, poly) + (4u * EMBED_SIZEOF(DsaPoly)) == IDEMIP_ML_DSA_VERIFY_WORK_BYTES,
                    "IDEMIP_ML_DSA_VERIFY_WORK_BYTES must span the first four polynomials");
EMBED_STATIC_ASSERT(IDEMIP_PREHASH_WORK_BYTES <= 4u * EMBED_SIZEOF(DsaPoly) && IDEMIP_PREHASH_MAX_LEN <= DSA_PART_LEN,
                    "a hash of a message must fit in the polynomials, and its output in the part");

#define DSA_WORK(w) ((DsaWork *)(void *)(w))
#define DSA_SPONGE(set) ((embed_u8 *)(void *)(set)->sponge)
#define DSA_HASH(set) ((embed_u8 *)(void *)(set)->hash)

// A parameter set of FIPS 204 sec 4 Table 1.
typedef struct
{
    MlDsaSizes sizes;
    embed_u8 rows;       ///< k
    embed_u8 columns;    ///< l
    embed_u8 eta;        ///< the largest coefficient of a secret polynomial
    embed_u8 eta_bits;   ///< its bits in a private key
    embed_u8 ones;       ///< tau: the coefficients of a challenge that are not 0
    embed_u8 hints;      ///< omega: the largest count of the hints
    embed_u8 commit_len; ///< lambda / 4: the octets of the hash of the commitment
    embed_u8 mask_bits;  ///< the bits of a coefficient of z in a signature
    embed_u8 high_bits;  ///< the bits of the high part of a coefficient
    embed_u8 high_count; ///< the count of the high parts: (q - 1) / (2 * gamma2)
    embed_u8 beta;       ///< tau * eta
    embed_u32 mask_top;  ///< gamma1: the largest coefficient of a mask
    embed_u32 low_top;   ///< gamma2: the largest low part of a coefficient
} DsaSet;

static const DsaSet DSA_SETS[3] = {
    {{IDEMIP_ML_DSA_44_PUBLIC_LEN, IDEMIP_ML_DSA_44_SECRET_LEN, IDEMIP_ML_DSA_44_SIGNATURE_LEN},
     4u,
     4u,
     2u,
     3u,
     39u,
     80u,
     32u,
     18u,
     6u,
     44u,
     78u,
     131072u,
     DSA_SMALL},
    {{IDEMIP_ML_DSA_65_PUBLIC_LEN, IDEMIP_ML_DSA_65_SECRET_LEN, IDEMIP_ML_DSA_65_SIGNATURE_LEN},
     6u,
     5u,
     4u,
     4u,
     49u,
     55u,
     48u,
     20u,
     4u,
     16u,
     196u,
     524288u,
     DSA_LARGE},
    {{IDEMIP_ML_DSA_87_PUBLIC_LEN, IDEMIP_ML_DSA_87_SECRET_LEN, IDEMIP_ML_DSA_87_SIGNATURE_LEN},
     8u,
     7u,
     2u,
     3u,
     60u,
     75u,
     64u,
     20u,
     4u,
     16u,
     120u,
     524288u,
     DSA_LARGE},
};

// The root 1753 to the power of BitRev8(i), modulo q and with the factor R. No step reads the first one.
//
// FIPS 204 sec B has the powers.
//
// FIPS 204 sec 7.5 Algorithm 43 steps 1 to 7.
static const embed_u32 DSA_ROOTS[DSA_N] = {
    0u,       25847u,   5771523u, 7861508u, 237124u,  7602457u, 7504169u, 466468u,  1826347u, 2353451u, 8021166u,
    6288512u, 3119733u, 5495562u, 3111497u, 2680103u, 2725464u, 1024112u, 7300517u, 3585928u, 7830929u, 7260833u,
    2619752u, 6271868u, 6262231u, 4520680u, 6980856u, 5102745u, 1757237u, 8360995u, 4010497u, 280005u,  2706023u,
    95776u,   3077325u, 3530437u, 6718724u, 4788269u, 5842901u, 3915439u, 4519302u, 5336701u, 3574422u, 5512770u,
    3539968u, 8079950u, 2348700u, 7841118u, 6681150u, 6736599u, 3505694u, 4558682u, 3507263u, 6239768u, 6779997u,
    3699596u, 811944u,  531354u,  954230u,  3881043u, 3900724u, 5823537u, 2071892u, 5582638u, 4450022u, 6851714u,
    4702672u, 5339162u, 6927966u, 3475950u, 2176455u, 6795196u, 7122806u, 1939314u, 4296819u, 7380215u, 5190273u,
    5223087u, 4747489u, 126922u,  3412210u, 7396998u, 2147896u, 2715295u, 5412772u, 4686924u, 7969390u, 5903370u,
    7709315u, 7151892u, 8357436u, 7072248u, 7998430u, 1349076u, 1852771u, 6949987u, 5037034u, 264944u,  508951u,
    3097992u, 44288u,   7280319u, 904516u,  3958618u, 4656075u, 8371839u, 1653064u, 5130689u, 2389356u, 8169440u,
    759969u,  7063561u, 189548u,  4827145u, 3159746u, 6529015u, 5971092u, 8202977u, 1315589u, 1341330u, 1285669u,
    6795489u, 7567685u, 6940675u, 5361315u, 4499357u, 4751448u, 3839961u, 2091667u, 3407706u, 2316500u, 3817976u,
    5037939u, 2244091u, 5933984u, 4817955u, 266997u,  2434439u, 7144689u, 3513181u, 4860065u, 4621053u, 7183191u,
    5187039u, 900702u,  1859098u, 909542u,  819034u,  495491u,  6767243u, 8337157u, 7857917u, 7725090u, 5257975u,
    2031748u, 3207046u, 4823422u, 7855319u, 7611795u, 4784579u, 342297u,  286988u,  5942594u, 4108315u, 3437287u,
    5038140u, 1735879u, 203044u,  2842341u, 2691481u, 5790267u, 1265009u, 4055324u, 1247620u, 2486353u, 1595974u,
    4613401u, 1250494u, 2635921u, 4832145u, 5386378u, 1869119u, 1903435u, 7329447u, 7047359u, 1237275u, 5062207u,
    6950192u, 7929317u, 1312455u, 3306115u, 6417775u, 7100756u, 1917081u, 5834105u, 7005614u, 1500165u, 777191u,
    2235880u, 3406031u, 7838005u, 5548557u, 6709241u, 6533464u, 5796124u, 4656147u, 594136u,  4603424u, 6366809u,
    2432395u, 2454455u, 8215696u, 1957272u, 3369112u, 185531u,  7173032u, 5196991u, 162844u,  1616392u, 3014001u,
    810149u,  1652634u, 4686184u, 6581310u, 5341501u, 3523897u, 3866901u, 269760u,  2213111u, 7404533u, 1717735u,
    472078u,  7953734u, 1723600u, 6577327u, 1910376u, 6712985u, 7276084u, 8119771u, 4546524u, 5441381u, 6144432u,
    7959518u, 6094090u, 183443u,  7403526u, 1612842u, 4834730u, 7826001u, 3919660u, 8332111u, 7018208u, 3937738u,
    1400424u, 7534263u, 1976782u,
};

static void dsa_copy(embed_u8 *out, const embed_u8 *in, embed_word len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = len);
}

static void dsa_zero(void *at, embed_word len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = at, .val = 0, .bytes = len);
}

// --- numbers modulo q -------------------------------------------------------

// A number that is less than 2 * q, modulo q.
static embed_u32 dsa_once(embed_u32 value)
{
    const embed_u32 less = value - DSA_Q;
    return less + ((0u - (less >> 31)) & DSA_Q);
}

// The product of two numbers and 1 / R, modulo q. One factor is less than q and the other one is less than 2 * q. The
// sum has 32 zeros in its low bits and is less than 2 * q * R.
//
// FIPS 204 sec A Algorithm 49 steps 1 to 4.
static embed_u32 dsa_mul(embed_u32 left, embed_u32 right)
{
    const embed_u64 product = (embed_u64)left * right;
    // Explicit cast keeps the product modulo R.
    const embed_u32 factor = (embed_u32)product * DSA_NEGATIVE_INVERSE;
    // Explicit cast narrows a quotient that is less than 2 * q.
    const embed_u32 high = (embed_u32)((product + ((embed_u64)factor * DSA_Q)) >> 32);
    idemip_follow(&high, EMBED_SIZEOF(high), &product, EMBED_SIZEOF(product));
    return dsa_once(high);
}

// 1 where each coefficient, as a number from -q / 2 to q / 2, has a magnitude that is less than @p bound. The time does
// not depend on the coefficients.
static embed_u32 dsa_within(const DsaPoly *poly, embed_u32 bound)
{
    embed_u32 good = 1u;
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        good &= (dsa_once(poly->value[at] + (bound - 1u)) - ((2u * bound) - 1u)) >> 31;
    }
    return good;
}

// --- the check of the twiddle constants --------------------------------------

#if IDEMIP_ENABLE_TWIDDLE_CHECK
#define DSA_ONE 4193792u ///< 1 with the factor R
#define DSA_MINUS_ONE (DSA_Q - DSA_ONE)
#define DSA_HALF_ORDER ((DSA_Q - 1u) >> 1) ///< the exponent of the witness
#define DSA_TOP 128u                       ///< the place of the root to the power of 1
#define DSA_FIRST 2091667u                 ///< the root 1753 with the factor R

// The witness 5 with the factor R. 8380417 is 1023 * 2^13 + 1.
static const embed_u32 DSA_WITNESS = 4208126u;
#endif

// The root at a place of the table.
EMBED_INLINE embed_u32 dsa_root(embed_u32 place)
{
    return IDEMIP_TWIDDLE(embed_u32, &DSA_ROOTS[place]);
}

// The butterflies of a group took @p zeta for the root at @p place, and the working set keeps each difference.
//
// The place of a root has its exponent with the bits in reverse. So a place with more than one bit has the product of
// the roots at its lowest bit and at the others. The root at one bit is the square of the root at the next higher bit,
// the root at the highest bit is 1753, the root of the standard, and the square of the first root is -1. Only one table
// obeys all of that, so no set of wrong roots does. A comparison of a product with the same product made again has no
// such power, because the two have the same wrong root (Gupta, arXiv 2610.30383 sec 5.1).
//
// The place and the root are public.
EMBED_INLINE void dsa_hold(DsaWork *set, embed_u32 place, embed_u32 zeta)
{
#if IDEMIP_ENABLE_TWIDDLE_CHECK
    const embed_u32 low = place & (0u - place);
    if (low != place)
    {
        set->fault |= zeta ^ dsa_mul(dsa_root(place ^ low), dsa_root(low));
        return;
    }
    const embed_u32 above = dsa_root((place == DSA_TOP) ? place : (place << 1));
    set->fault |= zeta ^ ((place == DSA_TOP) ? DSA_FIRST : dsa_mul(above, above));
    set->fault |= (place == 1u) ? (dsa_mul(zeta, zeta) ^ DSA_MINUS_ONE) : 0u;
#else
    (void)set;
    (void)place;
    (void)zeta;
#endif
}

// The start of an entry: the certificate of Proth for the modulus. A witness to the power of half of q - 1 gives -1
// only where q is prime, and the products are those of the transform.
EMBED_INLINE void dsa_certify(DsaWork *set)
{
#if IDEMIP_ENABLE_TWIDDLE_CHECK
    const embed_u32 witness = IDEMIP_TWIDDLE(embed_u32, &DSA_WITNESS);
    embed_u32 power = DSA_ONE;
    for (embed_u32 bit = 1u << 21; bit > 0u; bit >>= 1)
    {
        power = dsa_mul(power, power);
        power = ((DSA_HALF_ORDER & bit) != 0u) ? dsa_mul(power, witness) : power;
    }
    set->fault = power ^ DSA_MINUS_ONE;
#else
    (void)set;
#endif
}

// The end of an entry: whether each constant that it used is right. The answer is about public numbers.
EMBED_INLINE embed_bool dsa_sound(const DsaWork *set)
{
#if IDEMIP_ENABLE_TWIDDLE_CHECK
    return (embed_bool)(set->fault == 0u);
#else
    (void)set;
    return EMBED_TRUE;
#endif
}

// --- the transform ----------------------------------------------------------

// FIPS 204 sec 7.5 Algorithm 41 steps 1 to 20.
//
// FIPS 204 sec 7.5 has the transform.
static void dsa_transform(DsaWork *set, DsaPoly *poly)
{
    embed_u32 root = 0u;
    // The count of the groups of a layer is a power of two, so the compiler has no divide to make for it.
    for (embed_u32 layer = 0u; layer < DSA_LAYERS; layer++)
    {
        const embed_u32 len = (DSA_N >> 1) >> layer;
        for (embed_u32 group = 0u; group < (1u << layer); group++)
        {
            const embed_u32 start = group * (len << 1);
            root++;
            const embed_u32 zeta = dsa_root(root);
            for (embed_u32 at = start; at < start + len; at++)
            {
                const embed_u32 low = poly->value[at];
                const embed_u32 high = dsa_mul(zeta, poly->value[at + len]);
                poly->value[at] = dsa_once(low + high);
                poly->value[at + len] = dsa_once((low + DSA_Q) - high);
            }
            dsa_hold(set, root, zeta);
        }
    }
}

// The input is a sum of products, and the last factor takes 1 / R out of it. The root is not negative here: the
// difference changes its sign in its place.
//
// FIPS 204 sec 7.5 Algorithm 42 steps 1 to 25.
static void dsa_inverse(DsaWork *set, DsaPoly *poly)
{
    embed_u32 root = DSA_N;
    for (embed_u32 layer = DSA_LAYERS; layer > 0u; layer--)
    {
        const embed_u32 len = DSA_N >> layer;
        for (embed_u32 group = 0u; group < (1u << (layer - 1u)); group++)
        {
            const embed_u32 start = group * (len << 1);
            root--;
            const embed_u32 zeta = dsa_root(root);
            for (embed_u32 at = start; at < start + len; at++)
            {
                const embed_u32 low = poly->value[at];
                const embed_u32 high = poly->value[at + len];
                poly->value[at] = dsa_once(low + high);
                poly->value[at + len] = dsa_mul(zeta, (high + DSA_Q) - low);
            }
            dsa_hold(set, root, zeta);
        }
    }
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        poly->value[at] = dsa_mul(DSA_LAST, poly->value[at]);
    }
}

// Add the product of two transforms to the sum.
//
// FIPS 204 sec 7.6 Algorithm 45 steps 1 to 4. FIPS 204 sec 7.6 Algorithm 44 steps 1 to 4.
static void dsa_multiply_add(DsaPoly *sum, const DsaPoly *left, const DsaPoly *right)
{
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        sum->value[at] = dsa_once(sum->value[at] + dsa_mul(left->value[at], right->value[at]));
    }
}

// The product of the challenge, which is a transform, and a polynomial goes to the place of the polynomial. The caller
// has one polynomial of a vector at a time.
//
// FIPS 204 sec 7.6 Algorithm 47 steps 1 to 4.
static void dsa_challenge_times(DsaWork *set, DsaPoly *poly, const DsaPoly *challenge)
{
    dsa_transform(set, poly);
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        poly->value[at] = dsa_mul(challenge->value[at], poly->value[at]);
    }
    dsa_inverse(set, poly);
}

// --- the high part and the low part -----------------------------------------

// The high part of a number from 0 to q - 1. A product with a reciprocal gives the quotient for each such number, so no
// secret goes into a division.
//
// FIPS 204 sec 7.4 Algorithm 36 steps 1 to 8. FIPS 204 sec 7.4 Algorithm 37 steps 1 to 2.
//
// FIPS 204 sec 7.4 has the parts of a number.
//
// FIPS 204 sec 3.6.4: "Implementations of ML-DSA shall not use floating-point arithmetic".
static embed_u32 dsa_high(const DsaSet *param, embed_u32 value)
{
    const embed_u32 scaled = (value + 127u) >> 7;
    const embed_u32 high =
        (param->low_top == DSA_LARGE) ? (((scaled * 1025u) + 2097152u) >> 22) : (((scaled * 11275u) + 8388608u) >> 24);
    return high & (0u - ((high - param->high_count) >> 31));
}

// The low part of a number, modulo q.
//
// FIPS 204 sec 7.4 Algorithm 38 steps 1 to 2.
static embed_u32 dsa_low(const DsaSet *param, embed_u32 value)
{
    return dsa_once((value + DSA_Q) - (dsa_high(param, value) * 2u * param->low_top));
}

// The high part that the hint corrects. The input is public.
//
// FIPS 204 sec 7.4 Algorithm 40 steps 1 to 5.
static embed_u32 dsa_use_hint(const DsaSet *param, embed_u32 value, embed_bool hint)
{
    const embed_u32 high = dsa_high(param, value);
    if (!hint)
    {
        return high;
    }
    const embed_u32 low = dsa_low(param, value);
    const embed_bool up = (embed_bool)(low != 0u && low <= param->low_top);
    if (up)
    {
        return (high + 1u == param->high_count) ? 0u : (high + 1u);
    }
    return (high == 0u) ? (param->high_count - 1u) : (high - 1u);
}

// --- the octets of a polynomial ---------------------------------------------

// Write each coefficient in @p bits bits. Where @p top is not 0, the field has the top less the coefficient. The octets
// go out in words of 32 bits, and 256 fields always end with a full word.
//
// FIPS 204 sec 7.1 Algorithm 16 steps 1 to 5. FIPS 204 sec 7.1 Algorithm 17 steps 1 to 5.
// FIPS 204 sec 7.1 Algorithm 9 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 12 steps 1 to 5.
//
// FIPS 204 sec 7.1 has the octets of a polynomial.
static void dsa_pack(embed_u8 *out, const DsaPoly *poly, embed_u32 bits, embed_u32 top)
{
    embed_u64 hold = 0u;
    embed_u32 have = 0u;
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        const embed_u32 value = poly->value[at];
        hold |= (embed_u64)((top != 0u) ? dsa_once((top + DSA_Q) - value) : value) << have;
        have += bits;
        if (have >= 32u)
        {
            // Explicit cast keeps the low word.
            EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out, .val = (embed_u32)hold, .width = MMGR_ENDIAN_32);
            out += 4;
            hold >>= 32;
            have -= 32u;
        }
    }
}

// Read each coefficient from @p bits bits, in words of 32 bits.
//
// FIPS 204 sec 7.1 Algorithm 18 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 19 steps 1 to 6.
// FIPS 204 sec 7.1 Algorithm 10 steps 1 to 5. FIPS 204 sec 7.1 Algorithm 13 steps 1 to 8.
static void dsa_unpack(DsaPoly *poly, const embed_u8 *in, embed_u32 bits, embed_u32 top)
{
    embed_u64 hold = 0u;
    embed_u32 have = 0u;
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        if (have < bits)
        {
            hold |= EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = in, .width = MMGR_ENDIAN_32) << have;
            in += 4;
            have += 32u;
        }
        // Explicit cast narrows a field of 20 bits at most.
        const embed_u32 value = (embed_u32)(hold & ((1u << bits) - 1u));
        hold >>= bits;
        have -= bits;
        poly->value[at] = (top != 0u) ? dsa_once((top + DSA_Q) - value) : value;
    }
}

// The places of the packed polynomials in a private key: s1 and s2 have one count, and t0 comes behind them.
static const embed_u8 *dsa_at_s(const DsaSet *param, const embed_u8 *secret, embed_u32 index)
{
    return secret + DSA_AT_S + ((embed_word)index * 32u * param->eta_bits);
}

static const embed_u8 *dsa_at_t0(const DsaSet *param, const embed_u8 *secret, embed_u32 row)
{
    return dsa_at_s(param, secret, (embed_u32)param->rows + param->columns) + ((embed_word)row * 32u * DSA_DROP);
}

// A polynomial of s1 or s2. The return is 1 where each coefficient is in its range.
//
// FIPS 204 sec 7.2 Algorithm 25 steps 1 to 11.
static embed_u32 dsa_secret(const DsaSet *param, const embed_u8 *secret, embed_u32 index, DsaPoly *out)
{
    dsa_unpack(out, dsa_at_s(param, secret, index), param->eta_bits, param->eta);
    return dsa_within(out, (embed_u32)param->eta + 1u);
}

// --- the hashes and the samples ---------------------------------------------

// FIPS 204 sec 3.7 step 1.
// FIPS 204 sec 3.7 steps 3b to 6b.
static void dsa_begin(embed_u8 *sponge, embed_u32 rate, const embed_u8 *seed, embed_word len)
{
    (void)sha3.begin(sponge, rate, IDEMIP_SHAKE_DOMAIN);
    (void)sha3.take(sponge, seed, len);
}

// Start a sample from a seed and the two octets behind it.
//
// FIPS 204 sec 7.1 Algorithm 11 steps 1 to 6.
static void dsa_sample(DsaWork *set, embed_u32 rate, const embed_u8 *seed, embed_word len, embed_u32 first,
                       embed_u32 second)
{
    // Explicit casts keep the low octet of each number.
    const embed_u8 behind[2] = {(embed_u8)first, (embed_u8)second};
    dsa_begin(DSA_SPONGE(set), rate, seed, len);
    (void)sha3.take(DSA_SPONGE(set), behind, EMBED_SIZEOF(behind));
    (void)sha3.close(DSA_SPONGE(set));
}

// FIPS 204 sec 3.7 steps 2 to 4.
// FIPS 204 sec 3.7 steps 1b to 2b.
// FIPS 204 sec 3.7 steps 7b to 8b.
static void dsa_end(embed_u8 *sponge, embed_u8 *out, embed_word len)
{
    (void)sha3.close(sponge);
    (void)sha3.squeeze(sponge, out, len);
}

// The two samples of @p both that are less than q, from the place @p have on. The return is the count of the
// coefficients.
static embed_u32 dsa_samples(DsaPoly *out, embed_u64 both, embed_u32 have)
{
    for (embed_u32 shift = 0u; shift < 48u; shift += 24u)
    {
        // Explicit cast narrows to the low 32 bits, and the mask leaves the 23 of a sample.
        const embed_u32 value = (embed_u32)(both >> shift) & 0x7FFFFFu;
        if (value < DSA_Q && have < DSA_N)
        {
            out->value[have] = value;
            have++;
        }
    }
    return have;
}

// An entry of the matrix, as a transform. The octets come in blocks of the rate, which is a multiple of 3. The count of
// the blocks has no limit.
//
// FIPS 204 sec 7.3 Algorithm 30 steps 1 to 11. FIPS 204 sec 7.3 Algorithm 32 steps 1 to 7.
// FIPS 204 sec 7.1 Algorithm 14 steps 1 to 8.
//
// FIPS 204 sec 7.3 has the samples.
//
// FIPS 204 sec C: "Implementations should not bound the number of iterations in these loops or the amount of output
// that is extracted from the XOFs when executing these functions."
static void dsa_matrix(DsaWork *set, const embed_u8 *rho, embed_u32 row, embed_u32 column, DsaPoly *out)
{
    dsa_sample(set, IDEMIP_SHAKE128_RATE, rho, DSA_SEED_LEN, column, row);
    embed_u32 have = 0u;
    while (have < DSA_N)
    {
        (void)sha3.squeeze(DSA_SPONGE(set), set->part, IDEMIP_SHAKE128_RATE);
        // A read has eight octets, and six of them are two samples. The array is longer than the block, so the last
        // read is in it.
        for (embed_u32 at = 0u; at < IDEMIP_SHAKE128_RATE; at += 6u)
        {
            const embed_u64 both =
                EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = set->part + at, .width = MMGR_ENDIAN_64);
            have = dsa_samples(out, both, have);
        }
    }
}

// A secret coefficient from four bits, at the place @p have. The return is the count of the coefficients. The product
// gives the quotient by 5 for each number that is less than 15. The time shows which numbers go away, and they are
// not in the key.
//
// FIPS 204 sec 7.1 Algorithm 15 steps 1 to 6.
static embed_u32 dsa_small(const DsaSet *param, embed_u32 half, DsaPoly *out, embed_u32 have)
{
    const embed_bool two = (embed_bool)(param->eta == 2u);
    const embed_bool over = (embed_bool)(half >= (two ? 15u : 9u));
    idemip_reveal(&over, EMBED_SIZEOF(over));
    if (over)
    {
        return have;
    }
    const embed_u32 value = two ? (half - (((half * 205u) >> 10) * 5u)) : half;
    out->value[have] = dsa_once((param->eta + DSA_Q) - value);
    return have + 1u;
}

// A polynomial of s1 or s2 from the seed rho' and its number. The count of the octets has no limit.
//
// FIPS 204 sec 7.3 Algorithm 31 steps 1 to 17. FIPS 204 sec 7.3 Algorithm 33 steps 1 to 7.
static void dsa_short(DsaWork *set, const DsaSet *param, embed_u32 index, DsaPoly *out)
{
    dsa_sample(set, IDEMIP_SHAKE256_RATE, set->seeds + DSA_SEED_LEN, DSA_LONG_LEN, index, 0u);
    embed_u32 have = 0u;
    while (have < DSA_N)
    {
        (void)sha3.squeeze(DSA_SPONGE(set), set->part, IDEMIP_SHAKE256_RATE);
        embed_u32 at = 0u;
        while (at < (2u * IDEMIP_SHAKE256_RATE) && have < DSA_N)
        {
            const embed_u32 octet = set->part[at >> 1];
            have = dsa_small(param, ((at & 1u) == 0u) ? (octet & 15u) : (octet >> 4), out, have);
            at++;
        }
    }
}

// The mask with the number @p count.
//
// FIPS 204 sec 7.3 Algorithm 34 steps 1 to 7.
//
// FIPS 204 sec 3.4: "the signer’s commitment value y must not be used to sign more than one message, and it must not be
// easily guessed by an attacker."
static void dsa_mask(DsaWork *set, const DsaSet *param, embed_u32 count, DsaPoly *out)
{
    dsa_sample(set, IDEMIP_SHAKE256_RATE, set->mask, DSA_LONG_LEN, count, count >> 8);
    (void)sha3.squeeze(DSA_SPONGE(set), set->part, (embed_word)32u * param->mask_bits);
    dsa_unpack(out, set->part, param->mask_bits, param->mask_top);
}

// The transform of the challenge that the hash of a commitment gives. The first 8 octets are the signs.
//
// FIPS 204 sec 7.3 Algorithm 29 steps 1 to 14.
static void dsa_challenge(DsaWork *set, const DsaSet *param, const embed_u8 *commit, DsaPoly *out)
{
    dsa_zero(out, EMBED_SIZEOF(*out));
    dsa_begin(DSA_SPONGE(set), IDEMIP_SHAKE256_RATE, commit, param->commit_len);
    dsa_end(DSA_SPONGE(set), set->part, 8u);
    embed_u64 signs = EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = set->part, .width = MMGR_ENDIAN_64);
    for (embed_u32 at = DSA_N - param->ones; at < DSA_N; at++)
    {
        do
        {
            (void)sha3.squeeze(DSA_SPONGE(set), set->part, 1u);
        } while (set->part[0] > at);
        const embed_u32 pick = set->part[0];
        out->value[at] = out->value[pick];
        out->value[pick] = ((signs & 1u) != 0u) ? (DSA_Q - 1u) : 1u;
        signs >>= 1;
    }
    dsa_transform(set, out);
}

// tr: the digest of the public key.
static void dsa_key_digest(DsaWork *set, const DsaSet *param, const embed_u8 *key)
{
    dsa_begin(DSA_HASH(set), IDEMIP_SHAKE256_RATE, key, param->sizes.public_len);
    dsa_end(DSA_HASH(set), set->digest, DSA_LONG_LEN);
}

// The message representative goes to the working set. The polynomials have nothing yet, so a hash of the message takes
// their place. A signature must have a hash with lambda bits of strength, and lambda is 4 times the octets of the hash
// of a commitment.
//
// FIPS 204 sec 5.2 Algorithm 2 steps 1 to 10. FIPS 204 sec 5.3 Algorithm 3 steps 1 to 5.
// FIPS 204 sec 5.4.1 Algorithm 4 steps 10 to 23.
// FIPS 204 sec 5.4.1 Algorithm 5 steps 1 to 18.
static embed_bool dsa_represent(DsaWork *set, const DsaSet *param, const embed_u8 *digest, const MlDsaMessage *message)
{
    if (message->form == IDEMIP_ML_DSA_REPRESENT)
    {
        if (message->len != DSA_LONG_LEN || message->context_len != 0u)
        {
            return EMBED_FALSE;
        }
        dsa_copy(set->represent, message->octets, DSA_LONG_LEN);
        return EMBED_TRUE;
    }
    if (message->form > IDEMIP_ML_DSA_PREHASH || message->context_len > IDEMIP_ML_DSA_CONTEXT_MAX)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *octets = message->octets;
    embed_word len = message->len;
    if (message->form == IDEMIP_ML_DSA_PREHASH)
    {
        if (prehash.strength(message->hash) < 4u * (embed_u32)param->commit_len)
        {
            return EMBED_FALSE;
        }
        len = prehash.make((embed_u8 *)(void *)set->poly, message->hash, octets, len, set->part);
        octets = set->part;
    }
    // Explicit casts narrow a form that is 1 at most and a length that is 255 at most.
    const embed_u8 head[2] = {(embed_u8)message->form, (embed_u8)message->context_len};
    dsa_begin(DSA_HASH(set), IDEMIP_SHAKE256_RATE, digest, DSA_LONG_LEN);
    (void)sha3.take(DSA_HASH(set), head, EMBED_SIZEOF(head));
    (void)sha3.take(DSA_HASH(set), message->context, message->context_len);
    (void)sha3.take(DSA_HASH(set), octets, len);
    dsa_end(DSA_HASH(set), set->represent, DSA_LONG_LEN);
    return EMBED_TRUE;
}

// --- the keys ---------------------------------------------------------------

// A row of t = A * s1 + s2 in two parts. The first polynomials have the transform of s1. t1 goes to @p high, and t0
// goes to @p low, modulo q.
//
// FIPS 204 sec 7.4 Algorithm 35 steps 1 to 3. FIPS 204 sec 7.6 Algorithm 48 steps 1 to 7.
static void dsa_row(DsaWork *set, const DsaSet *param, const embed_u8 *rho, embed_u32 row, DsaPoly *low, DsaPoly *high,
                    const DsaPoly *second)
{
    dsa_zero(low, EMBED_SIZEOF(*low));
    for (embed_u32 column = 0u; column < param->columns; column++)
    {
        dsa_matrix(set, rho, row, column, high);
        dsa_multiply_add(low, high, &set->poly[column]);
    }
    dsa_inverse(set, low);
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        const embed_u32 value = dsa_once(low->value[at] + second->value[at]);
        const embed_u32 top = (value + (DSA_T0_TOP - 1u)) >> DSA_DROP;
        high->value[at] = top;
        low->value[at] = dsa_once((value + DSA_Q) - (top << DSA_DROP));
    }
}

// The key pair of a seed.
//
// FIPS 204 sec 6.1 Algorithm 6 steps 1 to 11. FIPS 204 sec 7.2 Algorithm 22 steps 1 to 5.
// FIPS 204 sec 7.2 Algorithm 24 steps 1 to 11.
//
// FIPS 204 sec 6.1 has the key pair of a seed.
static void dsa_make(DsaWork *set, const DsaSet *param, const embed_u8 *seed, embed_u8 *key, embed_u8 *secret)
{
    dsa_begin(DSA_HASH(set), IDEMIP_SHAKE256_RATE, seed, DSA_SEED_LEN);
    (void)sha3.take(DSA_HASH(set), &param->rows, 1u);
    (void)sha3.take(DSA_HASH(set), &param->columns, 1u);
    dsa_end(DSA_HASH(set), set->seeds, EMBED_SIZEOF(set->seeds));
    idemip_reveal(set->seeds, DSA_SEED_LEN); // rho is a part of the public key
    dsa_copy(key, set->seeds, DSA_SEED_LEN);
    dsa_copy(secret, set->seeds, DSA_SEED_LEN);
    dsa_copy(secret + DSA_AT_K, set->seeds + DSA_SEED_LEN + DSA_LONG_LEN, DSA_SEED_LEN);

    const embed_word short_len = (embed_word)32u * param->eta_bits;
    embed_u8 *place = secret + DSA_AT_S;
    for (embed_u32 column = 0u; column < param->columns; column++)
    {
        dsa_short(set, param, column, &set->poly[column]);
        dsa_pack(place, &set->poly[column], param->eta_bits, param->eta);
        dsa_transform(set, &set->poly[column]);
        place += short_len;
    }
    embed_u8 *last = place + ((embed_word)param->rows * short_len);
    DsaPoly *const low = &set->poly[param->columns];
    DsaPoly *const high = low + 1;
    DsaPoly *const second = low + 2;
    for (embed_u32 row = 0u; row < param->rows; row++)
    {
        dsa_short(set, param, param->columns + row, second);
        dsa_pack(place, second, param->eta_bits, param->eta);
        dsa_row(set, param, set->seeds, row, low, high, second);
        dsa_pack(key + DSA_SEED_LEN + ((embed_word)row * 32u * DSA_T1_BITS), high, DSA_T1_BITS, 0u);
        dsa_pack(last, low, DSA_DROP, DSA_T0_TOP);
        place += short_len;
        last += (embed_word)32u * DSA_DROP;
    }
    dsa_key_digest(set, param, key);
    dsa_copy(secret + DSA_AT_TR, set->digest, DSA_LONG_LEN);
}

// The pair, or zeros where a constant was wrong.
static embed_bool dsa_pair(DsaWork *set, const DsaSet *param, const embed_u8 *seed, embed_u8 *key, embed_u8 *secret)
{
    dsa_certify(set);
    dsa_make(set, param, seed, key, secret);
    const embed_bool sound = dsa_sound(set);
    dsa_zero(key, sound ? 0u : param->sizes.public_len);
    dsa_zero(secret, sound ? 0u : param->sizes.secret_len);
    return sound;
}

const MlDsaSizes *idemip_ml_dsa_sizes(embed_u32 set)
{
    return (set <= IDEMIP_ML_DSA_87) ? &DSA_SETS[set].sizes : EMBED_NULL;
}

// FIPS 204 sec 5.1 Algorithm 1 steps 1 to 5.
//
// FIPS 204 sec 3.6.1: "The seed ξ shall be a fresh (i.e., not previously used) random value generated using an approved
// RBG, as prescribed in SP 800-90A, SP 800-90B, and SP 800-90C".
//
// FIPS 204 sec 6: "should not be made available to applications, as any random values required for key generation and
// signature generation shall be generated by the cryptographic module."
embed_bool idemip_ml_dsa_generate(embed_u8 *work, embed_u32 set, RandomOctets random, embed_u8 *key, embed_u8 *secret,
                                  embed_u8 *seed)
{
    DsaWork *const own = DSA_WORK(work);
    if (set > IDEMIP_ML_DSA_87)
    {
        return EMBED_FALSE;
    }
    if (!random(own->commit, DSA_SEED_LEN))
    {
        return EMBED_FALSE;
    }
    const embed_bool sound = dsa_pair(own, &DSA_SETS[set], own->commit, key, secret);
    if (sound && seed != EMBED_NULL)
    {
        dsa_copy(seed, own->commit, DSA_SEED_LEN);
    }
    return sound;
}

// FIPS 204 sec 3.6.3 step 1.
embed_bool idemip_ml_dsa_expand(embed_u8 *work, embed_u32 set, const embed_u8 *seed, embed_u8 *key, embed_u8 *secret)
{
    DsaWork *const own = DSA_WORK(work);
    if (set > IDEMIP_ML_DSA_87)
    {
        return EMBED_FALSE;
    }
    return dsa_pair(own, &DSA_SETS[set], seed, key, secret);
}

// Make t from rho, s1 and s2 again. Its low part must be t0, and the digest of the public key must be tr.
static embed_u32 dsa_check(DsaWork *set, const DsaSet *param, const embed_u8 *secret, embed_u8 *key)
{
    embed_u32 good = 1u;
    for (embed_u32 column = 0u; column < param->columns; column++)
    {
        good &= dsa_secret(param, secret, column, &set->poly[column]);
        dsa_transform(set, &set->poly[column]);
    }
    DsaPoly *const low = &set->poly[param->columns];
    DsaPoly *const high = low + 1;
    DsaPoly *const second = low + 2;
    const embed_word low_len = (embed_word)32u * DSA_DROP;
    for (embed_u32 row = 0u; row < param->rows; row++)
    {
        good &= dsa_secret(param, secret, param->columns + row, second);
        dsa_row(set, param, secret, row, low, high, second);
        dsa_pack(key + DSA_SEED_LEN + ((embed_word)row * 32u * DSA_T1_BITS), high, DSA_T1_BITS, 0u);
        dsa_pack(set->part, low, DSA_DROP, DSA_T0_TOP);
        good &= (embed_u32)span.eq(set->part, dsa_at_t0(param, secret, row), low_len); // 0 or 1
    }
    dsa_copy(key, secret, DSA_SEED_LEN);
    dsa_key_digest(set, param, key);
    good &= (embed_u32)span.eq(set->digest, secret + DSA_AT_TR, DSA_LONG_LEN); // 0 or 1
    idemip_reveal(&good, EMBED_SIZEOF(good));                                  // the caller gets the verdict on the key
    return good;
}

embed_bool idemip_ml_dsa_check(embed_u8 *work, embed_u32 set, const embed_u8 *secret, embed_word secret_len,
                               embed_u8 *key)
{
    DsaWork *const own = DSA_WORK(work);
    if (set > IDEMIP_ML_DSA_87 || secret_len != DSA_SETS[set].sizes.secret_len)
    {
        return EMBED_FALSE;
    }
    dsa_certify(own);
    const embed_u32 right = dsa_check(own, &DSA_SETS[set], secret, key);
    const embed_bool good = (embed_bool)(right != 0u && dsa_sound(own));
    if (!good)
    {
        dsa_zero(key, DSA_SETS[set].sizes.public_len);
    }
    return good;
}

// --- the signature ----------------------------------------------------------

// The commitment of the masks from @p count on goes to the first polynomials, and its hash to the working set. The
// hash is public, because the challenge comes from it and the signature has it.
//
// FIPS 204 sec 7.2 Algorithm 28 steps 1 to 5.
static void dsa_commit(DsaWork *set, const DsaSet *param, const embed_u8 *secret, embed_u32 count, DsaPoly *mask,
                       DsaPoly *entry)
{
    dsa_zero(set->poly, param->rows * EMBED_SIZEOF(DsaPoly));
    for (embed_u32 column = 0u; column < param->columns; column++)
    {
        dsa_mask(set, param, count + column, mask);
        dsa_transform(set, mask);
        for (embed_u32 row = 0u; row < param->rows; row++)
        {
            dsa_matrix(set, secret, row, column, entry);
            dsa_multiply_add(&set->poly[row], entry, mask);
        }
    }
    dsa_begin(DSA_HASH(set), IDEMIP_SHAKE256_RATE, set->represent, DSA_LONG_LEN);
    for (embed_u32 row = 0u; row < param->rows; row++)
    {
        dsa_inverse(set, &set->poly[row]);
        for (embed_u32 at = 0u; at < DSA_N; at++)
        {
            entry->value[at] = dsa_high(param, set->poly[row].value[at]);
        }
        dsa_pack(set->part, entry, param->high_bits, 0u);
        (void)sha3.take(DSA_HASH(set), set->part, (embed_word)32u * param->high_bits);
    }
    dsa_end(DSA_HASH(set), set->commit, param->commit_len);
    idemip_reveal(set->commit, param->commit_len);
}

// 1 where each coefficient is within the bound. A signature shows that its attempt is good, and the time shows the
// count of the other ones. Thus the verdict on a polynomial is public.
static embed_u32 dsa_verdict(const DsaPoly *poly, embed_u32 bound)
{
    const embed_u32 good = dsa_within(poly, bound);
    idemip_reveal(&good, EMBED_SIZEOF(good));
    return good;
}

// The response goes to the signature. The return is 0 where a coefficient tells too much of the key. The sum of two
// vectors goes one polynomial at a time.
//
// FIPS 204 sec 7.6 Algorithm 46 steps 1 to 4.
static embed_u32 dsa_respond(DsaWork *set, const DsaSet *param, const embed_u8 *secret, embed_u32 count,
                             DsaPoly *challenge, embed_u8 *signature)
{
    DsaPoly *const mask = challenge + 1;
    DsaPoly *const entry = challenge + 2;
    for (embed_u32 column = 0u; column < param->columns; column++)
    {
        (void)dsa_secret(param, secret, column, entry);
        dsa_challenge_times(set, entry, challenge);
        dsa_mask(set, param, count + column, mask);
        for (embed_u32 at = 0u; at < DSA_N; at++)
        {
            mask->value[at] = dsa_once(mask->value[at] + entry->value[at]);
        }
        if (dsa_verdict(mask, param->mask_top - param->beta) == 0u)
        {
            return 0u;
        }
        dsa_pack(signature + param->commit_len + ((embed_word)column * 32u * param->mask_bits), mask, param->mask_bits,
                 param->mask_top);
    }
    return 1u;
}

// Take the product of the challenge and s2 from a row of the commitment. The return is 0 where the low part tells too
// much of the key.
static embed_u32 dsa_low_good(DsaWork *set, const DsaSet *param, const embed_u8 *secret, embed_u32 row,
                              const DsaPoly *challenge, DsaPoly *low, DsaPoly *entry)
{
    DsaPoly *const commit = &set->poly[row];
    (void)dsa_secret(param, secret, param->columns + row, entry);
    dsa_challenge_times(set, entry, challenge);
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        commit->value[at] = dsa_once((commit->value[at] + DSA_Q) - entry->value[at]);
        low->value[at] = dsa_low(param, commit->value[at]);
    }
    return dsa_verdict(low, param->low_top - param->beta);
}

// The hints of a row of the commitment go to their list, behind the first @p count of them. The return is the new
// count, or a number that is more than omega where the attempt fails. The response and the low part of each row are
// good here. Thus the hints are public: they come from the response, the challenge and t.
//
// FIPS 204 sec 7.4 Algorithm 39 steps 1 to 3.
static embed_u32 dsa_hint(DsaWork *set, const DsaSet *param, const embed_u8 *secret, embed_u32 row, DsaPoly *challenge,
                          embed_u8 *list, embed_u32 count)
{
    DsaPoly *const entry = challenge + 2;
    const embed_u32 failed = (embed_u32)param->hints + 1u;
    const DsaPoly *const commit = &set->poly[row];
    dsa_unpack(entry, dsa_at_t0(param, secret, row), DSA_DROP, DSA_T0_TOP);
    dsa_challenge_times(set, entry, challenge);
    if (dsa_verdict(entry, param->low_top) == 0u)
    {
        return failed;
    }
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        const embed_u32 moved = dsa_high(param, dsa_once(commit->value[at] + entry->value[at]));
        const embed_bool hint = (embed_bool)(moved != dsa_high(param, commit->value[at]));
        idemip_reveal(&hint, EMBED_SIZEOF(hint));
        if (hint)
        {
            if (count == param->hints)
            {
                return failed;
            }
            // Explicit cast narrows a place that is 255 at most.
            list[count] = (embed_u8)at;
            count++;
        }
    }
    return count;
}

// One attempt with the masks from @p count on. The return is 0 where it fails.
//
// FIPS 204 sec 7.2 Algorithm 26 steps 1 to 6. FIPS 204 sec 7.1 Algorithm 20 steps 1 to 12.
static embed_u32 dsa_attempt(DsaWork *set, const DsaSet *param, const embed_u8 *secret, embed_u32 count,
                             embed_u8 *signature)
{
    DsaPoly *const challenge = &set->poly[param->rows];
    DsaPoly *const mask = challenge + 1;
    DsaPoly *const entry = challenge + 2;
    dsa_commit(set, param, secret, count, mask, entry);
    dsa_challenge(set, param, set->commit, challenge);
    if (dsa_respond(set, param, secret, count, challenge, signature) == 0u)
    {
        return 0u;
    }
    for (embed_u32 row = 0u; row < param->rows; row++)
    {
        if (dsa_low_good(set, param, secret, row, challenge, mask, entry) == 0u)
        {
            return 0u;
        }
    }
    embed_u8 *const list = signature + param->commit_len + ((embed_word)param->columns * 32u * param->mask_bits);
    dsa_zero(list, (embed_word)param->hints + param->rows);
    embed_u32 hints = 0u;
    for (embed_u32 row = 0u; row < param->rows; row++)
    {
        hints = dsa_hint(set, param, secret, row, challenge, list, hints);
        if (hints > param->hints)
        {
            return 0u;
        }
        // Explicit cast narrows a count that is omega at most.
        list[param->hints + row] = (embed_u8)hints;
    }
    dsa_copy(signature, set->commit, param->commit_len);
    return 1u;
}

// The private key is good, the message has its representative, and the random octets are there. Each attempt takes new
// masks, and a mask has a number of two octets. The masks come again after 65536, so the loop ends there.
//
// FIPS 204 sec 6.2 Algorithm 7 steps 1 to 34.
//
// FIPS 204 sec 6.2: "the signing algorithm shall return a constant that represents an error and no other output,
// destroying the results of the unsuccessful signing attempts."
static embed_u32 dsa_sign(DsaWork *set, const DsaSet *param, const embed_u8 *secret, embed_u8 *signature)
{
    dsa_begin(DSA_HASH(set), IDEMIP_SHAKE256_RATE, secret + DSA_AT_K, DSA_SEED_LEN);
    (void)sha3.take(DSA_HASH(set), set->seeds, DSA_SEED_LEN);
    (void)sha3.take(DSA_HASH(set), set->represent, DSA_LONG_LEN);
    dsa_end(DSA_HASH(set), set->mask, DSA_LONG_LEN);
    for (embed_u32 count = 0u; count + param->columns <= 65536u; count += param->columns)
    {
        if (dsa_attempt(set, param, secret, count, signature) != 0u)
        {
            return 1u;
        }
        if (!dsa_sound(set))
        {
            break; // with a wrong constant, no attempt can be good
        }
    }
    dsa_zero(signature, param->sizes.signature_len);
    return 0u;
}

// 1 where each coefficient of s1 and s2 in the private key is in its range.
//
// FIPS 204 sec 7.2: "skDecode should only be run on inputs that come from trusted sources." The library refuses a
// coefficient out of its range too.
static embed_u32 dsa_secret_good(DsaWork *set, const DsaSet *param, const embed_u8 *secret)
{
    embed_u32 good = 1u;
    for (embed_u32 index = 0u; index < (embed_u32)param->rows + param->columns; index++)
    {
        good &= dsa_secret(param, secret, index, &set->poly[0]);
    }
    idemip_reveal(&good, EMBED_SIZEOF(good)); // the caller gets the verdict on the key
    return good;
}

// FIPS 204 sec 5.2 Algorithm 2 steps 1 to 12. FIPS 204 sec 5.4.1 Algorithm 4 steps 1 to 25.
//
// FIPS 204 sec 3.4: "this variant should not be used on platforms where side-channel attacks are a concern". It is the
// deterministic one, and the library does not have it.
//
// FIPS 204 sec 3.6.1: "While this value should ideally be generated by an approved RBG" and "hedged signatures should
// be used".
//
// FIPS 204 sec 5.4: "the 32-byte random value rnd shall be generated by the cryptographic module that generates the
// signature".
embed_bool idemip_ml_dsa_sign(embed_u8 *work, embed_u32 set, RandomOctets random, const embed_u8 *secret,
                              embed_word secret_len, const MlDsaMessage *message, embed_u8 *signature)
{
    DsaWork *const own = DSA_WORK(work);
    if (set > IDEMIP_ML_DSA_87 || secret_len != DSA_SETS[set].sizes.secret_len)
    {
        return EMBED_FALSE;
    }
    const DsaSet *const param = &DSA_SETS[set];
    dsa_certify(own);
    const embed_bool good =
        (embed_bool)(dsa_represent(own, param, secret + DSA_AT_TR, message) &&
                     dsa_secret_good(own, param, secret) != 0u && random(own->seeds, DSA_SEED_LEN) &&
                     dsa_sign(own, param, secret, signature) != 0u);
    if (good && !dsa_sound(own))
    {
        dsa_zero(signature, param->sizes.signature_len);
        return EMBED_FALSE;
    }
    return good;
}

// --- the verification -------------------------------------------------------

// The places of a row must go up, and the octets behind the last place must be 0.
//
// FIPS 204 sec 7.1 Algorithm 21 steps 1 to 20.
//
// FIPS 204 sec 7.1: "y[Index] says which coefficient in h[i] should be 1".
static embed_bool dsa_hints_good(const DsaSet *param, const embed_u8 *list)
{
    embed_u32 index = 0u;
    for (embed_u32 row = 0u; row < param->rows; row++)
    {
        const embed_u32 end = list[param->hints + row];
        if (end < index || end > param->hints)
        {
            return EMBED_FALSE;
        }
        for (embed_u32 at = index + 1u; at < end; at++)
        {
            if (list[at - 1u] >= list[at])
            {
                return EMBED_FALSE;
            }
        }
        index = end;
    }
    embed_u32 left = 0u;
    for (embed_u32 at = index; at < param->hints; at++)
    {
        left |= list[at];
    }
    return (embed_bool)(left == 0u);
}

// A row of the commitment that the signature gives. The high parts with their hints go to @p sum.
static void dsa_verify_row(DsaWork *set, const DsaSet *param, const embed_u8 *key, const embed_u8 *signature,
                           embed_u32 row, const embed_u8 *place, const embed_u8 *end)
{
    const DsaPoly *const challenge = &set->poly[3];
    DsaPoly *const sum = &set->poly[0];
    DsaPoly *const entry = &set->poly[1];
    DsaPoly *const other = &set->poly[2];
    dsa_zero(sum, EMBED_SIZEOF(*sum));
    for (embed_u32 column = 0u; column < param->columns; column++)
    {
        dsa_matrix(set, key, row, column, entry);
        dsa_unpack(other, signature + param->commit_len + ((embed_word)column * 32u * param->mask_bits),
                   param->mask_bits, param->mask_top);
        dsa_transform(set, other);
        dsa_multiply_add(sum, entry, other);
    }
    dsa_unpack(entry, key + DSA_SEED_LEN + ((embed_word)row * 32u * DSA_T1_BITS), DSA_T1_BITS, 0u);
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        // The negative of t1 * 2^d, modulo q. The largest t1 is 1023, and its product is less than q.
        entry->value[at] = dsa_once(DSA_Q - (entry->value[at] << DSA_DROP));
    }
    dsa_transform(set, entry);
    dsa_multiply_add(sum, entry, challenge);
    dsa_inverse(set, sum);
    for (embed_u32 at = 0u; at < DSA_N; at++)
    {
        const embed_bool hint = (embed_bool)(place != end && *place == at);
        sum->value[at] = dsa_use_hint(param, sum->value[at], hint);
        if (hint)
        {
            place++;
        }
    }
}

// The lengths are right, and the message has its representative.
//
// FIPS 204 sec 6.3 Algorithm 8 steps 1 to 13. FIPS 204 sec 7.2 Algorithm 23 steps 1 to 5.
// FIPS 204 sec 7.2 Algorithm 27 steps 1 to 6.
//
// FIPS 204 sec 6.3: "hash it; this should match".
static embed_bool dsa_verify(DsaWork *set, const DsaSet *param, const embed_u8 *key, const embed_u8 *signature)
{
    const embed_u8 *const list = signature + param->commit_len + ((embed_word)param->columns * 32u * param->mask_bits);
    if (!dsa_hints_good(param, list))
    {
        return EMBED_FALSE;
    }
    DsaPoly *const challenge = &set->poly[3];
    for (embed_u32 column = 0u; column < param->columns; column++)
    {
        dsa_unpack(challenge, signature + param->commit_len + ((embed_word)column * 32u * param->mask_bits),
                   param->mask_bits, param->mask_top);
        if (dsa_within(challenge, param->mask_top - param->beta) == 0u)
        {
            return EMBED_FALSE;
        }
    }
    dsa_challenge(set, param, signature, challenge);
    dsa_begin(DSA_HASH(set), IDEMIP_SHAKE256_RATE, set->represent, DSA_LONG_LEN);
    const embed_u8 *place = list;
    for (embed_u32 row = 0u; row < param->rows; row++)
    {
        const embed_u8 *const end = list + list[param->hints + row];
        dsa_verify_row(set, param, key, signature, row, place, end);
        dsa_pack(set->part, &set->poly[0], param->high_bits, 0u);
        (void)sha3.take(DSA_HASH(set), set->part, (embed_word)32u * param->high_bits);
        place = end;
    }
    dsa_end(DSA_HASH(set), set->commit, param->commit_len);
    return span.eq(set->commit, signature, param->commit_len);
}

// FIPS 204 sec 5.3 Algorithm 3 steps 1 to 6. FIPS 204 sec 5.4.1 Algorithm 5 steps 1 to 19.
//
// FIPS 204 sec 3.6.2: "it shall return false whenever the lengths of either of these inputs differ from their lengths
// specified in this standard."
//
// FIPS 204 sec 6.3: "it shall return false whenever the length of either of these inputs differs from its specified
// length."
embed_bool idemip_ml_dsa_verify(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                                const MlDsaMessage *message, const embed_u8 *signature, embed_word signature_len)
{
    DsaWork *const own = DSA_WORK(work);
    if (set > IDEMIP_ML_DSA_87 || key_len != DSA_SETS[set].sizes.public_len ||
        signature_len != DSA_SETS[set].sizes.signature_len)
    {
        return EMBED_FALSE;
    }
    const DsaSet *const param = &DSA_SETS[set];
    dsa_certify(own);
    dsa_key_digest(own, param, key);
    // A wrong constant can make a forged signature agree, so the verdict takes the check too.
    return (embed_bool)(dsa_represent(own, param, own->digest, message) && dsa_verify(own, param, key, signature) &&
                        dsa_sound(own));
}

// FIPS 204 sec 6.2: the message representative can come from a different module.
embed_bool idemip_ml_dsa_represent(embed_u8 *work, embed_u32 set, const embed_u8 *key, embed_word key_len,
                                   const MlDsaMessage *message, embed_u8 *out)
{
    DsaWork *const own = DSA_WORK(work);
    if (set > IDEMIP_ML_DSA_87 || key_len != DSA_SETS[set].sizes.public_len || message->form == IDEMIP_ML_DSA_REPRESENT)
    {
        return EMBED_FALSE;
    }
    dsa_key_digest(own, &DSA_SETS[set], key);
    const embed_bool good = dsa_represent(own, &DSA_SETS[set], own->digest, message);
    if (good)
    {
        dsa_copy(out, own->represent, DSA_LONG_LEN);
    }
    return good;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ML_DSA
