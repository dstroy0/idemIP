// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sntrup761.c
 * @brief sntrup761 of Streamlined NTRU Prime, in the caller's working set.
 *
 * A polynomial has 761 coefficients, and x^761 is x + 1. Two kinds of them occur:
 * - a full one has numbers modulo 4591, from 0 to 4590;
 * - a small one has the coefficients -1, 0 and 1. A short one is a small one with 286 coefficients that are not 0.
 *
 * Some steps take a number modulo 4591 as the one between -2295 and 2295. Such a step adds 2295 first. The result is
 * from 0 to 4590, and has the same remainder modulo 3 as the number between -2295 and 2295, because 3 divides 2295.
 */

#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/pqc/sntrup761.h"
#include "src/crypto/reveal.h"

#if IDEMIP_ENABLE_SNTRUP761

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define SNT_P 761u          ///< the coefficients of a polynomial
#define SNT_Q 4591u         ///< the prime q
#define SNT_INVERSE 935518u ///< the integer part of 2^32 / q
#define SNT_W 286u          ///< the coefficients of a short polynomial that are not 0
#define SNT_HALF 2295u      ///< (q - 1) / 2
#define SNT_THIRD 3061u     ///< 1 / 3 modulo q
#define SNT_ROUNDED 1531u   ///< the count of the multiples of 3 between -2295 and 2295
#define SNT_TOP 512u        ///< the largest power of 2 below 761
#define SNT_ATTEMPTS 16u    ///< the attempts to find a polynomial with an inverse
#define SNT_PLANE 24u       ///< the words with one bit for each coefficient
#define SNT_STEPS 1521u     ///< the steps of an inversion: 2 p - 1

#define SNT_SMALL_LEN 191u ///< the octets of a small polynomial
#define SNT_HASH_LEN 32u
#define SNT_FULL_LEN (IDEMIP_SNTRUP761_CIPHER_LEN - SNT_HASH_LEN) ///< the octets of a rounded polynomial
#define SNT_LEVELS 10u                                            ///< the halvings from 761 values to one
#define SNT_LIMIT 16384u                                          ///< a modulus of an encoding is below it

// The parts of a decapsulation key: two small polynomials, the encapsulation key, the secret of a rejection, and the
// hash of the encapsulation key.
#define SNT_AT_INVERSE SNT_SMALL_LEN
#define SNT_AT_KEY IDEMIP_SNTRUP761_SECRET_AT_PUBLIC
#define SNT_AT_REJECT (SNT_AT_KEY + IDEMIP_SNTRUP761_PUBLIC_LEN)
#define SNT_AT_HASH (SNT_AT_REJECT + SNT_SMALL_LEN)
EMBED_STATIC_ASSERT(SNT_AT_KEY == 2u * SNT_SMALL_LEN && SNT_AT_HASH + SNT_HASH_LEN == IDEMIP_SNTRUP761_SECRET_LEN,
                    "the parts must fill the decapsulation key");

// The octets in front of the hashes.
#define SNT_SHARED_REJECT 0u
#define SNT_SHARED 1u
#define SNT_CONFIRM 2u
#define SNT_SECRET 3u
#define SNT_KEY 4u

// One level of an encoding. All its values have one modulus, and only the last value has a different one.
typedef struct
{
    uint16_t len;  ///< the count of the values
    uint16_t each; ///< their modulus
    uint16_t last; ///< the modulus of the last one
    uint16_t at;   ///< the place of its octets
} SntLevel;

// A small polynomial with one bit for each coefficient. The word behind the last one is always 0.
typedef struct
{
    uint32_t plus[SNT_PLANE + 1u];  ///< the coefficients that are 1
    uint32_t minus[SNT_PLANE + 1u]; ///< the coefficients that are -1
} SntPlanes;

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t hash[IDEMIP_SHA512_WORK_BYTES / 4u];
    union {
        uint32_t keys[2u * (SNT_P + 1u)]; ///< what a sort puts in sequence
        uint16_t poly[4][SNT_P + 1u];     ///< full polynomials, and the four of an inversion
        SntPlanes planes[4];              ///< the four polynomials of an inversion modulo 3
    } area;
    uint32_t code[(SNT_SMALL_LEN + 1u) / 4u];  ///< the octets of the short polynomial that is the secret
    uint32_t other[(SNT_SMALL_LEN + 1u) / 4u]; ///< the octets that take its place after a rejection
    SntLevel levels[SNT_LEVELS];
    uint8_t digest[SNT_HASH_LEN];
    uint8_t cache[SNT_HASH_LEN]; ///< the hash of the encapsulation key
    int8_t small[3][SNT_P];
    uint8_t spare[5]; ///< makes the size a multiple of 8
} SntWork;
EMBED_STATIC_ASSERT(sizeof(SntWork) == IDEMIP_SNTRUP761_WORK_BYTES,
                    "IDEMIP_SNTRUP761_WORK_BYTES must span the hash, the polynomials, the secret and its hashes");
EMBED_STATIC_ASSERT(IDEMIP_SNTRUP761_CIPHER_LEN <= 2u * (SNT_P + 1u),
                    "one full polynomial must have room for a ciphertext");

#define SNT_WORK(w) ((SntWork *)(void *)(w))
#define SNT_OCTETS(words) ((uint8_t *)(void *)(words))

static void snt_copy(uint8_t *out, const uint8_t *in, size_t len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = len);
}

// --- numbers -----------------------------------------------------------------

// All ones where @p value is not 0.
static uint32_t snt_not_zero(uint32_t value)
{
    return 0u - ((value | (0u - value)) >> 31);
}

// The remainder modulo q of a number above -2^13 q.
//
// The product with the inverse gives the quotient or the number below it, so one subtraction is left.
static uint32_t snt_reduce(int32_t number)
{
    // Explicit casts: the sum with 2^13 q is not negative, and the high word of the product has 32 bits.
    const uint32_t positive = (uint32_t)(number + (int32_t)(SNT_Q << 13));
    const uint32_t quotient = (uint32_t)(((uint64_t)positive * SNT_INVERSE) >> 32);
    const uint32_t rest = positive - (quotient * SNT_Q) - SNT_Q;
    return rest + (SNT_Q & (0u - (rest >> 31)));
}

// The sum of two numbers modulo q.
static uint32_t snt_add(uint32_t left, uint32_t right)
{
    const uint32_t rest = left + right - SNT_Q;
    return rest + (SNT_Q & (0u - (rest >> 31)));
}

// The remainder modulo 3 of the number between -2295 and 2295, as -1, 0 or 1.
static int32_t snt_to_small(uint32_t number)
{
    const uint32_t positive = snt_add(number, SNT_HALF);
    // The product is the quotient for each number below 2^14.
    const uint32_t rest = positive - (3u * ((positive * 10923u) >> 15));
    // Explicit cast: 2 becomes -1.
    return (int32_t)rest - (3 * (int32_t)(rest >> 1));
}

// A small number modulo q.
static uint16_t snt_from_small(int32_t number)
{
    // Explicit casts: a negative number has its high bit set, and the sum is below q.
    return (uint16_t)((uint32_t)number + (SNT_Q & (0u - ((uint32_t)number >> 31))));
}

// 1 / @p number modulo q, or 0 for 0: the number to the power q - 2.
static uint32_t snt_invert(uint32_t number)
{
    uint32_t result = 1u;
    // The bits of the power are public.
    for (uint32_t bit = 1u << 12; bit > 0u; bit >>= 1)
    {
        // Explicit casts: a product is below 2^25.
        result = snt_reduce((int32_t)(result * result));
        if (((SNT_Q - 2u) & bit) != 0u)
        {
            result = snt_reduce((int32_t)(result * number));
        }
    }
    return result;
}

// --- polynomials -------------------------------------------------------------

// The product of a full polynomial and a small one. The output has a place of its own.
//
// Each coefficient above x^760 goes to two places, because x^761 is x + 1.
static void snt_multiply(uint16_t *out, const uint16_t *left, const int8_t *right)
{
    int32_t before = 0;
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        int32_t low = 0;
        int32_t high = 0;
        for (uint32_t index = 0u; index <= at; index++)
        {
            low += (int32_t)left[index] * right[at - index];
        }
        for (uint32_t index = at + 1u; index < SNT_P; index++)
        {
            high += (int32_t)left[index] * right[SNT_P + at - index];
        }
        // Explicit cast narrows a number below q. The sum has 1,522 products at most.
        out[at] = (uint16_t)snt_reduce(low + high + before);
        before = high;
    }
}

// One step of a greatest common divisor changes the places of two pairs of polynomials, or it does not. The return is
// all ones where it does: where @p delta is above 0 and the second polynomial has a constant term.
static uint32_t snt_change(uint32_t *delta, uint32_t constant)
{
    // The count of the steps is small, so the high bit of delta is its sign.
    const uint32_t mask = (0u - ((0u - *delta) >> 31)) & snt_not_zero(constant);
    *delta = (*delta ^ (mask & (*delta ^ (0u - *delta)))) + 1u;
    return mask;
}

// Let two polynomials change places under @p mask, and add the first one to the second one: one time where @p plus is
// all ones, and minus one time where @p minus is. All 32 coefficients of a word go at the same time.
static void snt_planes_step(SntPlanes *first, SntPlanes *second, uint32_t mask, uint32_t plus, uint32_t minus)
{
    for (uint32_t at = 0u; at < SNT_PLANE; at++)
    {
        const uint32_t change_plus = mask & (first->plus[at] ^ second->plus[at]);
        const uint32_t change_minus = mask & (first->minus[at] ^ second->minus[at]);
        first->plus[at] ^= change_plus;
        first->minus[at] ^= change_minus;
        const uint32_t up = second->plus[at] ^ change_plus;
        const uint32_t down = second->minus[at] ^ change_minus;
        const uint32_t more = (first->plus[at] & plus) | (first->minus[at] & minus);
        const uint32_t less = (first->minus[at] & plus) | (first->plus[at] & minus);
        const uint32_t zero = ~(up | down);
        const uint32_t same = ~(more | less);
        // Modulo 3, 1 + 1 is -1 and -1 - 1 is 1.
        second->plus[at] = (up & same) | (zero & more) | (down & less);
        second->minus[at] = (down & same) | (zero & less) | (up & more);
    }
}

// Write 1 / @p in modulo 3 at @p out. The return is EMBED_FALSE where there is no inverse.
//
// The steps are those of a greatest common divisor, and their count is always the same. The four polynomials are the
// two of the divisor, and the two that become the inverse.
static embed_bool snt_reciprocal_small(SntWork *set, const int8_t *in, int8_t *out)
{
    SntPlanes *const first = &set->area.planes[0];
    SntPlanes *const second = &set->area.planes[1];
    SntPlanes *const third = &set->area.planes[2];
    SntPlanes *const fourth = &set->area.planes[3];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->area.planes, .val = 0, .bytes = sizeof set->area.planes);
    // x^761 - x - 1 with its coefficients in the other direction.
    first->plus[0] = 1u;
    first->minus[SNT_P >> 5] = (3u << ((SNT_P - 1u) & 31u));
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        const uint32_t place = SNT_P - 1u - at;
        // Explicit casts: -1 has its high bit set, and 1 has the low bit alone.
        const uint32_t minus = (uint32_t)(int32_t)in[at] >> 31;
        second->minus[place >> 5] |= minus << (place & 31u);
        second->plus[place >> 5] |= (((uint32_t)(int32_t)in[at] & 1u) ^ minus) << (place & 31u);
    }
    fourth->plus[0] = 1u;
    uint32_t delta = 1u;
    for (uint32_t step = 0u; step < SNT_STEPS; step++)
    {
        const uint32_t up = 0u - (second->plus[0] & 1u);
        const uint32_t down = 0u - (second->minus[0] & 1u);
        // The constant term of the first one is always 1 or -1. The sum must have no constant term.
        const uint32_t negative = 0u - (first->minus[0] & 1u);
        const uint32_t plus = (down & ~negative) | (up & negative);
        const uint32_t minus = (up & ~negative) | (down & negative);
        const uint32_t mask = snt_change(&delta, up | down);
        for (uint32_t at = SNT_PLANE - 1u; at > 0u; at--)
        {
            third->plus[at] = (third->plus[at] << 1) | (third->plus[at - 1u] >> 31);
            third->minus[at] = (third->minus[at] << 1) | (third->minus[at - 1u] >> 31);
        }
        third->plus[0] <<= 1;
        third->minus[0] <<= 1;
        snt_planes_step(first, second, mask, plus, minus);
        snt_planes_step(third, fourth, mask, plus, minus);
        for (uint32_t at = 0u; at < SNT_PLANE; at++)
        {
            second->plus[at] = (second->plus[at] >> 1) | (second->plus[at + 1u] << 31);
            second->minus[at] = (second->minus[at] >> 1) | (second->minus[at + 1u] << 31);
        }
    }
    // Explicit casts: each bit becomes 0 or 1, and the difference is a small number.
    const int32_t scale = 1 - (2 * (int32_t)(first->minus[0] & 1u));
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        const uint32_t place = SNT_P - 1u - at;
        const int32_t up = (int32_t)((third->plus[place >> 5] >> (place & 31u)) & 1u);
        const int32_t down = (int32_t)((third->minus[place >> 5] >> (place & 31u)) & 1u);
        out[at] = (int8_t)(scale * (up - down));
    }
    const embed_bool found = (embed_bool)(delta == 0u);
    idemip_reveal(&found, sizeof found); // a polynomial with no inverse is not in a key
    return found;
}

// Write 1 / (3 @p in) modulo q at the first polynomial of the area.
//
// Each short polynomial has an inverse, because x^761 - x - 1 has no divisor modulo q. The steps are those of the
// inversion modulo 3.
static void snt_reciprocal(SntWork *set, const int8_t *in)
{
    uint16_t *const first = set->area.poly[0];
    uint16_t *const second = set->area.poly[1];
    uint16_t *const third = set->area.poly[2];
    uint16_t *const fourth = set->area.poly[3];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set->area.poly, .val = 0, .bytes = sizeof set->area.poly);
    first[0] = 1u;
    first[SNT_P - 1u] = SNT_Q - 1u;
    first[SNT_P] = SNT_Q - 1u;
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        second[SNT_P - 1u - at] = snt_from_small(in[at]);
    }
    fourth[0] = SNT_THIRD;
    uint32_t delta = 1u;
    for (uint32_t step = 0u; step < SNT_STEPS; step++)
    {
        const uint32_t mask = snt_change(&delta, second[0]);
        // Each step that is left takes one coefficient of the first pair.
        const uint32_t left = SNT_STEPS - 1u - step;
        const uint32_t end = (left < SNT_P) ? left : SNT_P;
        for (uint32_t at = 0u; at <= end; at++)
        {
            const uint32_t change = mask & ((uint32_t)first[at] ^ second[at]);
            // Explicit casts narrow a change of 16 bits.
            first[at] = (uint16_t)(first[at] ^ change);
            second[at] = (uint16_t)(second[at] ^ change);
        }
        // Explicit casts: each number is below q, and so is each remainder.
        const int32_t by_first = (int32_t)first[0];
        const int32_t by_second = (int32_t)second[0];
        for (uint32_t at = 0u; at < end; at++)
        {
            // The constant term becomes 0, so each coefficient goes down one place.
            second[at] = (uint16_t)snt_reduce((by_first * second[at + 1u]) - (by_second * first[at + 1u]));
        }
        second[end] = 0u;
        // Each step adds one coefficient to the second pair. The third polynomial goes up one place first.
        for (uint32_t at = (step < SNT_P) ? step : SNT_P; at > 0u; at--)
        {
            const uint32_t change = mask & ((uint32_t)third[at - 1u] ^ fourth[at]);
            third[at] = (uint16_t)(third[at - 1u] ^ change);
            fourth[at] = (uint16_t)snt_reduce((by_first * (int32_t)(fourth[at] ^ change)) - (by_second * third[at]));
        }
        third[0] = (uint16_t)(mask & fourth[0]);
        fourth[0] = (uint16_t)snt_reduce((by_first * (int32_t)(fourth[0] & ~mask)) - (by_second * third[0]));
    }
    const uint32_t scale = snt_invert(first[0]);
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        // Explicit casts: a product of two numbers below q.
        first[at] = (uint16_t)snt_reduce((int32_t)(scale * third[SNT_P - 1u - at]));
    }
}

// --- random polynomials --------------------------------------------------------

// Random words, with the low octet first.
static embed_bool snt_words(SntWork *set, RandomOctets random)
{
    uint32_t *const keys = set->area.keys;
    if (!random(SNT_OCTETS(keys), (size_t)SNT_P * 4u))
    {
        return EMBED_FALSE;
    }
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        keys[at] =
            (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = SNT_OCTETS(keys + at), .width = MMGR_ENDIAN_32);
    }
    return EMBED_TRUE;
}

// A small polynomial.
static embed_bool snt_random_small(SntWork *set, RandomOctets random, int8_t *out)
{
    if (!snt_words(set, random))
    {
        return EMBED_FALSE;
    }
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        // Explicit casts narrow a number from 0 to 2.
        out[at] = (int8_t)((int32_t)(((set->area.keys[at] & 0x3FFFFFFFu) * 3u) >> 30) - 1);
    }
    return EMBED_TRUE;
}

// Put the words in sequence, the smallest one first. The time and the addresses depend on the count alone.
//
// This is the network of Batcher: Knuth, The Art of Computer Programming, volume 3, sec 5.2.2, Algorithm M.
static void snt_sort(uint32_t *keys)
{
    for (uint32_t part = SNT_TOP; part > 0u; part >>= 1)
    {
        uint32_t want = 0u;
        uint32_t apart = part;
        for (uint32_t far = SNT_TOP; far >= part; far >>= 1)
        {
            for (uint32_t at = 0u; at < (SNT_P - apart); at++)
            {
                // The two places are public.
                if ((at & part) == want)
                {
                    const uint32_t low = keys[at];
                    const uint32_t high = keys[at + apart];
                    // Explicit cast keeps the high word: all ones where the second one is below the first one.
                    const uint32_t change = (low ^ high) & (uint32_t)(((uint64_t)high - low) >> 32);
                    keys[at] = low ^ change;
                    keys[at + apart] = high ^ change;
                }
            }
            want = part;
            apart = far - part;
        }
    }
}

// A short polynomial: the first 286 words get a coefficient that is not 0, and then the sort mixes them.
static embed_bool snt_random_short(SntWork *set, RandomOctets random, int8_t *out)
{
    uint32_t *const keys = set->area.keys;
    if (!snt_words(set, random))
    {
        return EMBED_FALSE;
    }
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        keys[at] = (at < SNT_W) ? (keys[at] & ~1u) : ((keys[at] & ~2u) | 1u);
    }
    snt_sort(keys);
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        // Explicit casts narrow a number from 0 to 2.
        out[at] = (int8_t)((int32_t)(keys[at] & 3u) - 1);
    }
    return EMBED_TRUE;
}

// --- octets ------------------------------------------------------------------

// Two bits for each coefficient of a small polynomial.
static void snt_small_encode(uint8_t *out, const int8_t *in)
{
    for (uint32_t at = 0u; at < SNT_P; at += 4u)
    {
        uint32_t octet = 0u;
        for (uint32_t index = at; index < (at + 4u) && index < SNT_P; index++)
        {
            // Explicit cast: the sum is from 0 to 2.
            octet |= (uint32_t)(in[index] + 1) << (2u * (index - at));
        }
        // Explicit cast narrows 8 bits.
        out[at >> 2] = (uint8_t)octet;
    }
}

static void snt_small_decode(int8_t *out, const uint8_t *in)
{
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        // Explicit casts narrow a number of two bits.
        out[at] = (int8_t)((int32_t)(((uint32_t)in[at >> 2] >> (2u * (at & 3u))) & 3u) - 1);
    }
}

// The modulus of a pair without the octets that go out, and the bits of those octets.
static uint32_t snt_shrink(uint32_t *modulus)
{
    uint32_t bits = 0u;
    while (*modulus >= SNT_LIMIT)
    {
        *modulus = (*modulus + 255u) >> 8;
        bits += 8u;
    }
    return bits;
}

// The levels of an encoding of 761 values below @p modulus. The return is the modulus of the last value.
//
// A level makes one value of each pair, and the octets that do not fit go out. A value with no pair goes to the next
// level as it is.
static uint32_t snt_levels(SntLevel *levels, uint32_t modulus, uint32_t *place)
{
    uint32_t each = modulus;
    uint32_t last = modulus;
    uint32_t at = 0u;
    uint32_t len = SNT_P;
    for (uint32_t level = 0u; level < SNT_LEVELS; level++)
    {
        // Explicit casts: a length is 761 at most, a modulus is below 2^14, and a place is below 1,158.
        levels[level] =
            (SntLevel){.len = (uint16_t)len, .each = (uint16_t)each, .last = (uint16_t)last, .at = (uint16_t)at};
        const uint32_t even = 1u - (len & 1u);
        uint32_t product = each * each;
        at += ((len >> 1) - even) * (snt_shrink(&product) >> 3);
        if (even != 0u)
        {
            last *= each;
            at += snt_shrink(&last) >> 3;
        }
        each = product;
        len = (len + 1u) >> 1;
    }
    *place = at;
    return last;
}

// The octets of the 761 values in @p values, each one below @p modulus. The values change.
static void snt_encode(SntWork *set, uint8_t *out, uint16_t *values, uint32_t modulus)
{
    uint32_t place = 0u;
    (void)snt_levels(set->levels, modulus, &place);
    uint8_t *const end = out + place;
    for (uint32_t level = 0u; level < SNT_LEVELS; level++)
    {
        const uint32_t len = set->levels[level].len;
        const uint32_t each = set->levels[level].each;
        for (uint32_t at = 0u; at < (len >> 1); at++)
        {
            uint32_t size = each * (((2u * at) + 2u == len) ? set->levels[level].last : each);
            uint32_t value = values[2u * at] + (values[(2u * at) + 1u] * each);
            for (uint32_t bits = snt_shrink(&size); bits > 0u; bits -= 8u)
            {
                // Explicit cast keeps the low octet.
                *out = (uint8_t)value;
                out++;
                value >>= 8;
            }
            // Explicit cast narrows a value below 2^14.
            values[at] = (uint16_t)value;
        }
        if ((len & 1u) != 0u)
        {
            values[len >> 1] = values[len - 1u];
        }
    }
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = end, .val = values[0], .width = MMGR_ENDIAN_16);
}

// 2^32 over @p by, rounded down, one bit at a time. @p by is 2 or more.
static uint32_t snt_inverse(uint32_t by)
{
    uint32_t rest = 1u;
    uint32_t out = 0u;
    for (uint32_t bit = 0u; bit < 32u; bit++)
    {
        rest <<= 1;
        out <<= 1;
        if (rest >= by)
        {
            rest -= by;
            out |= 1u;
        }
    }
    return out;
}

// @p value over @p by, with the remainder in @p rest. @p inverse is that of @p by, so the quotient from the product is
// right or one too low. The time of a divide instruction depends on its operands, so src/crypto has none.
static uint32_t snt_over(uint32_t value, uint32_t by, uint32_t inverse, uint32_t *rest)
{
    // Explicit casts widen the product to 64 bits, and take its high half.
    uint32_t quotient = (uint32_t)(((uint64_t)value * inverse) >> 32);
    uint32_t left = value - (quotient * by);
    if (left >= by)
    {
        left -= by;
        quotient++;
    }
    *rest = left;
    return quotient;
}

// The 761 values of an encoding, each one below @p modulus. The octets are public.
static void snt_decode(SntWork *set, uint16_t *values, const uint8_t *in, uint32_t modulus)
{
    uint32_t place = 0u;
    const uint32_t top = snt_levels(set->levels, modulus, &place);
    uint32_t rest = 0u;
    (void)snt_over((uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = in + place, .width = MMGR_ENDIAN_16),
                   top, snt_inverse(top), &rest);
    // Explicit casts narrow remainders below 2^14.
    values[0] = (uint16_t)rest;
    for (uint32_t level = SNT_LEVELS; level > 0u; level--)
    {
        const SntLevel *const from = &set->levels[level - 1u];
        const uint32_t len = from->len;
        const uint32_t each = from->each;
        uint32_t size = each * each;
        const uint32_t octets = snt_shrink(&size) >> 3;
        const uint32_t each_inverse = snt_inverse(each);
        const uint32_t last_inverse = snt_inverse(from->last);
        if ((len & 1u) != 0u)
        {
            values[len - 1u] = values[len >> 1];
        }
        // The last pair comes first, so no value goes over one that a pair still needs.
        for (uint32_t at = len >> 1; at > 0u; at--)
        {
            const embed_bool end = (embed_bool)((2u * at) == len);
            const uint32_t second = end ? from->last : each;
            const uint8_t *const octet = in + from->at + ((at - 1u) * octets);
            size = each * second;
            const uint32_t bits = snt_shrink(&size);
            uint32_t value = (uint32_t)values[at - 1u] << bits;
            for (uint32_t index = 0u; (8u * index) < bits; index++)
            {
                value += (uint32_t)octet[index] << (8u * index);
            }
            const uint32_t high = snt_over(value, each, each_inverse, &rest);
            values[(2u * at) - 2u] = (uint16_t)rest;
            (void)snt_over(high, second, end ? last_inverse : each_inverse, &rest);
            values[(2u * at) - 1u] = (uint16_t)rest;
        }
    }
}

// --- hashes ------------------------------------------------------------------

// The first 32 octets of the SHA-512 of a number, the 32 octets of the digest where @p more is not NULL, and a message.
static void snt_hash(SntWork *set, uint8_t number, const uint8_t *more, const uint8_t *msg, size_t len, uint8_t *out)
{
    uint8_t *const hash = SNT_OCTETS(set->hash);
    sha512.begin(hash);
    sha512.take(hash, &number, 1u);
    if (more != NULL)
    {
        sha512.take(hash, more, SNT_HASH_LEN);
    }
    sha512.take(hash, msg, len);
    snt_copy(out, sha512.finish(hash), SNT_HASH_LEN);
}

// The ciphertext of the short polynomial @p secret under the key. Its octets go to the code, and their hash to the
// digest.
static void snt_hide(SntWork *set, const uint8_t *key, const uint8_t *cache, const int8_t *secret, uint8_t *cipher)
{
    uint16_t *const full = set->area.poly[0];
    uint16_t *const product = set->area.poly[1];
    snt_small_encode(SNT_OCTETS(set->code), secret);
    snt_decode(set, full, key, SNT_Q);
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        // Explicit casts here narrow numbers below q. The encoding has the sum of each number and 2295.
        full[at] = (uint16_t)snt_add(full[at], SNT_Q - SNT_HALF);
    }
    snt_multiply(product, full, secret);
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        // The next multiple of 3 as its number. The product is the quotient for each number below 2^14.
        product[at] = (uint16_t)(((snt_add(product[at], SNT_HALF) + 1u) * 10923u) >> 15);
    }
    snt_encode(set, cipher, product, SNT_ROUNDED);
    snt_hash(set, SNT_SECRET, NULL, SNT_OCTETS(set->code), SNT_SMALL_LEN, set->digest);
    snt_hash(set, SNT_CONFIRM, set->digest, cache, SNT_HASH_LEN, cipher + SNT_FULL_LEN);
}

// --- the entries -------------------------------------------------------------

// The secret polynomials: a small one with an inverse modulo 3 at @p top, its inverse at @p inverse, and a short one at
// @p bottom.
static embed_bool snt_draw(SntWork *set, RandomOctets random, int8_t *top, int8_t *inverse, int8_t *bottom)
{
    embed_bool found = EMBED_FALSE;
    for (uint32_t attempt = 0u; attempt < SNT_ATTEMPTS && !found; attempt++)
    {
        if (!snt_random_small(set, random, top))
        {
            return EMBED_FALSE;
        }
        found = snt_reciprocal_small(set, top, inverse);
    }
    return (embed_bool)(found && snt_random_short(set, random, bottom));
}

embed_bool idemip_sntrup761_generate(uint8_t *work, RandomOctets random, uint8_t *key, uint8_t *secret)
{
    SntWork *const set = SNT_WORK(work);
    int8_t *const top = set->small[0];
    int8_t *const inverse = set->small[1];
    int8_t *const bottom = set->small[2];
    const embed_bool good =
        (embed_bool)(snt_draw(set, random, top, inverse, bottom) && random(SNT_OCTETS(set->other), SNT_SMALL_LEN));
    if (good)
    {
        uint16_t *const full = set->area.poly[1];
        snt_reciprocal(set, bottom);
        snt_multiply(full, set->area.poly[0], top);
        for (uint32_t at = 0u; at < SNT_P; at++)
        {
            // Explicit cast narrows a number below q.
            full[at] = (uint16_t)snt_add(full[at], SNT_HALF);
        }
        snt_encode(set, key, full, SNT_Q);
        snt_small_encode(secret, bottom);
        snt_small_encode(secret + SNT_AT_INVERSE, inverse);
        snt_copy(secret + SNT_AT_KEY, key, IDEMIP_SNTRUP761_PUBLIC_LEN);
        snt_copy(secret + SNT_AT_REJECT, SNT_OCTETS(set->other), SNT_SMALL_LEN);
        snt_hash(set, SNT_KEY, NULL, key, IDEMIP_SNTRUP761_PUBLIC_LEN, secret + SNT_AT_HASH);
    }
    return good;
}

embed_bool idemip_sntrup761_encaps(uint8_t *work, RandomOctets random, const uint8_t *key, size_t key_len,
                                   uint8_t *cipher, uint8_t *shared)
{
    SntWork *const set = SNT_WORK(work);
    const embed_bool good =
        (embed_bool)(key_len == IDEMIP_SNTRUP761_PUBLIC_LEN && snt_random_short(set, random, set->small[0]));
    if (good)
    {
        snt_hash(set, SNT_KEY, NULL, key, IDEMIP_SNTRUP761_PUBLIC_LEN, set->cache);
        snt_hide(set, key, set->cache, set->small[0], cipher);
        snt_hash(set, SNT_SHARED, set->digest, cipher, IDEMIP_SNTRUP761_CIPHER_LEN, shared);
    }
    return good;
}

// The short polynomial of a ciphertext goes to @p out. Where the result is not a short one, a fixed short one goes
// there.
static void snt_decrypt(SntWork *set, const uint8_t *secret, const uint8_t *cipher, int8_t *out)
{
    uint16_t *const full = set->area.poly[0];
    uint16_t *const product = set->area.poly[1];
    int8_t *const factor = set->small[1];
    snt_decode(set, full, cipher, SNT_ROUNDED);
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        // Explicit casts here narrow numbers below q. The encoding has the number of each multiple of 3.
        full[at] = (uint16_t)snt_add(3u * full[at], SNT_Q - SNT_HALF);
    }
    snt_small_decode(factor, secret);
    snt_multiply(product, full, factor);
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        full[at] = snt_from_small(snt_to_small(snt_reduce(3 * (int32_t)product[at])));
    }
    // The product of two small polynomials has coefficients between -2283 and 2283, so it is exact modulo q.
    snt_small_decode(factor, secret + SNT_AT_INVERSE);
    snt_multiply(product, full, factor);
    uint32_t weight = 0u;
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        const int32_t number = snt_to_small(product[at]);
        // Explicit casts: -1 and 1 have the low bit, and the number is a small one.
        weight += (uint32_t)number & 1u;
        out[at] = (int8_t)number;
    }
    // Explicit cast: 0 or -1.
    const int32_t keep = (int32_t)(snt_not_zero(weight ^ SNT_W) + 1u);
    for (uint32_t at = 0u; at < SNT_P; at++)
    {
        const int32_t fixed = (at < SNT_W) ? 1 : 0;
        // Explicit cast narrows a small number.
        out[at] = (int8_t)(fixed + (keep * (out[at] - fixed)));
    }
}

embed_bool idemip_sntrup761_decaps(uint8_t *work, const uint8_t *secret, size_t secret_len, const uint8_t *cipher,
                                   size_t cipher_len, uint8_t *shared)
{
    SntWork *const set = SNT_WORK(work);
    if (secret_len != IDEMIP_SNTRUP761_SECRET_LEN || cipher_len != IDEMIP_SNTRUP761_CIPHER_LEN)
    {
        return EMBED_FALSE;
    }
    uint8_t *const again = SNT_OCTETS(set->area.poly[3]);
    snt_decrypt(set, secret, cipher, set->small[0]);
    snt_hide(set, secret + SNT_AT_KEY, secret + SNT_AT_HASH, set->small[0], again);
    // The secret of the rejection takes the place of the short polynomial where the two ciphertexts differ. The words
    // change under a mask, so the time does not tell which one it is.
    set->other[(SNT_SMALL_LEN + 1u) / 4u - 1u] = 0u;
    snt_copy(SNT_OCTETS(set->other), secret + SNT_AT_REJECT, SNT_SMALL_LEN);
    SNT_OCTETS(set->code)[SNT_SMALL_LEN] = 0u;
    const uint32_t mask = (uint32_t)span.eq(cipher, again, IDEMIP_SNTRUP761_CIPHER_LEN) - 1u;
    for (uint32_t at = 0u; at < ((SNT_SMALL_LEN + 1u) / 4u); at++)
    {
        set->code[at] ^= (set->code[at] ^ set->other[at]) & mask;
    }
    snt_hash(set, SNT_SECRET, NULL, SNT_OCTETS(set->code), SNT_SMALL_LEN, set->digest);
    // Explicit cast: 1 for the secret, and 0 for a rejection.
    snt_hash(set, (uint8_t)(SNT_SHARED + mask), set->digest, cipher, IDEMIP_SNTRUP761_CIPHER_LEN, shared);
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SNTRUP761
