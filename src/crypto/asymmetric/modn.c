// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file modn.c
 * @brief The numbers modulo an odd number, on words of 32 bits with products of 64 bits.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/modn.h"

#if IDEMIP_ENABLE_DH_GROUP14 || IDEMIP_ENABLE_RSA || IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256

#include "src/crypto/asymmetric/modn_engine.h" // the accelerator, where the program has one

#include "src/crypto/same_octet.h"

EMBED_BEGIN_DECLS

#define MODN_LOW 0xFFFFFFFFu ///< the low word of a sum of 64 bits
#define MODN_ENTRIES (1u << IDEMIP_MODN_WINDOW)

EMBED_STATIC_ASSERT(IDEMIP_MODN_WINDOW == 1u || IDEMIP_MODN_WINDOW == 2u || IDEMIP_MODN_WINDOW == 4u,
                    "IDEMIP_MODN_WINDOW must be 1, 2 or 4, so a word has a whole number of steps");

const embed_u32 idemip_modn_one[IDEMIP_MODN_WORDS_MAX] = {1u};

embed_u32 idemip_modn_less(const embed_u32 *left, const embed_u32 *right, embed_u32 words)
{
    embed_u64 borrow = 0u;
    for (embed_u32 at = 0u; at < words; at++)
    {
        borrow = ((embed_u64)left[at] - right[at] - borrow) >> 63;
    }
    return (embed_u32)borrow;
}

embed_u32 idemip_modn_zero(const embed_u32 *in, embed_u32 words)
{
    embed_u32 any = 0u;
    for (embed_u32 at = 0u; at < words; at++)
    {
        any |= in[at];
    }
    // The high bit of any or of its negative is 1 for each number that is not zero.
    return ((any | (0u - any)) >> 31) ^ 1u;
}

void idemip_modn_take(embed_u32 *out, const embed_u32 *in, embed_u32 take, embed_u32 words)
{
    const embed_u32 mask = 0u - take;
    for (embed_u32 at = 0u; at < words; at++)
    {
        out[at] ^= (out[at] ^ in[at]) & mask;
    }
}

void idemip_modn_once(embed_u32 *number, embed_u32 top, const ModnModulus *modulus)
{
    // The number is not less than the modulus where it has a top, or where the modulus is not above its words.
    const embed_u32 more = top | (idemip_modn_less(number, modulus->value, modulus->words) ^ 1u);
    const embed_u32 mask = 0u - more;
    embed_u64 borrow = 0u;
    for (embed_u32 at = 0u; at < modulus->words; at++)
    {
        // The difference of 64 bits has all ones in its high word where it is negative.
        const embed_u64 part = (embed_u64)number[at] - (modulus->value[at] & mask) - borrow;
        // Explicit cast keeps the low word. The rest is the borrow of the next one.
        number[at] = (embed_u32)(part & MODN_LOW);
        borrow = part >> 63;
    }
}

void idemip_modn_add(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus)
{
    embed_u64 sum = 0u;
    for (embed_u32 at = 0u; at < modulus->words; at++)
    {
        sum += (embed_u64)left[at] + right[at];
        out[at] = (embed_u32)(sum & MODN_LOW);
        sum >>= 32;
    }
    idemip_modn_once(out, (embed_u32)sum, modulus);
}

void idemip_modn_sub(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus)
{
    embed_u64 borrow = 0u;
    for (embed_u32 at = 0u; at < modulus->words; at++)
    {
        const embed_u64 part = (embed_u64)left[at] - right[at] - borrow;
        out[at] = (embed_u32)(part & MODN_LOW);
        borrow = part >> 63;
    }
    // Where the difference is negative, the modulus goes on it.
    const embed_u32 more = 0u - (embed_u32)borrow;
    embed_u64 sum = 0u;
    for (embed_u32 at = 0u; at < modulus->words; at++)
    {
        sum += (embed_u64)out[at] + (modulus->value[at] & more);
        out[at] = (embed_u32)(sum & MODN_LOW);
        sum >>= 32;
    }
}

#if IDEMIP_MODN_ENGINE

void idemip_modn_begin(void)
{
    idemip_modn_engine.begin();
}

void idemip_modn_end(void)
{
    idemip_modn_engine.end();
}

void idemip_modn_mul(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus,
                     embed_u32 *wide)
{
    (void)wide;
    idemip_modn_engine.mul(out, left, right, modulus);
}

#else

void idemip_modn_begin(void)
{
    // The software product has nothing to start.
}

void idemip_modn_end(void)
{
    // The software product has nothing to end.
}

// Each turn adds the product of one word of the left number, and then a multiple of the modulus that makes the low word
// zero. The scratch goes down by that word. It is less than two times the modulus after each turn.
void idemip_modn_mul(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus,
                     embed_u32 *wide)
{
    const embed_u32 words = modulus->words;
    for (embed_u32 at = 0u; at < IDEMIP_MODN_WIDE(words); at++)
    {
        wide[at] = 0u;
    }
    for (embed_u32 row = 0u; row < words; row++)
    {
        const embed_u32 factor = left[row];
        embed_u64 sum = 0u;
        for (embed_u32 at = 0u; at < words; at++)
        {
            // A product of two words, a word and a carry of one word are 2^64 - 1 at most together.
            sum += ((embed_u64)factor * right[at]) + wide[at];
            wide[at] = (embed_u32)(sum & MODN_LOW);
            sum >>= 32;
        }
        sum += wide[words];
        wide[words] = (embed_u32)(sum & MODN_LOW);
        wide[words + 1u] = (embed_u32)(sum >> 32);
        const embed_u32 times = wide[0] * modulus->inverse;
        sum = (((embed_u64)times * modulus->value[0]) + wide[0]) >> 32;
        for (embed_u32 at = 1u; at < words; at++)
        {
            sum += ((embed_u64)times * modulus->value[at]) + wide[at];
            wide[at - 1u] = (embed_u32)(sum & MODN_LOW);
            sum >>= 32;
        }
        sum += wide[words];
        wide[words - 1u] = (embed_u32)(sum & MODN_LOW);
        // Explicit cast narrows the carry, which is 1 at most.
        wide[words] = wide[words + 1u] + (embed_u32)(sum >> 32);
    }
    idemip_modn_once(wide, wide[words], modulus);
    for (embed_u32 at = 0u; at < words; at++)
    {
        out[at] = wide[at];
    }
}

#endif // IDEMIP_MODN_ENGINE

// Double the number @p count times.
static void modn_double(embed_u32 *number, embed_u32 count, const ModnModulus *modulus)
{
    for (embed_u32 turn = 0u; turn < count; turn++)
    {
        idemip_modn_add(number, number, number, modulus);
    }
}

embed_bool idemip_modn_prepare(ModnModulus *modulus, const embed_u32 *value, embed_u32 *square, embed_u32 words,
                               embed_u32 *wide)
{
    if ((value[0] & 1u) == 0u || value[words - 1u] == 0u)
    {
        return EMBED_FALSE;
    }
    modulus->value = value;
    modulus->square = square;
    modulus->words = words;
    embed_u32 spare = 0u;
    while (((value[words - 1u] << spare) >> 31) == 0u)
    {
        spare++;
    }
    modulus->bits = (words << 5) - spare;
    // An odd number is its own inverse modulo 8, and each turn doubles the bits that are right: 3, 6, 12, 24, 48.
    embed_u32 inverse = value[0];
    for (embed_u32 turn = 0u; turn < 4u; turn++)
    {
        inverse *= 2u - (value[0] * inverse);
    }
    modulus->inverse = 0u - inverse;
    // The high bit of the modulus alone is less than the modulus. The double of it goes to R, modulo the modulus.
    for (embed_u32 at = 0u; at < words; at++)
    {
        square[at] = 0u;
    }
    square[words - 1u] = 0x80000000u >> spare;
    // The form of 2^words, and then its square five times: that is the form of 2^(32 * words), which is R^2.
    modn_double(square, spare + 1u + words, modulus);
    for (embed_u32 turn = 0u; turn < 5u; turn++)
    {
        idemip_modn_mul(square, square, square, modulus, wide);
    }
    return EMBED_TRUE;
}

// FIPS 186-5 sec B.2.1 step 1. FIPS 186-5 sec B.2.1 step 1b. FIPS 186-5 sec B.2.1 steps 1c to 3c.
void idemip_modn_read(embed_u32 *out, embed_u32 words, const embed_u8 *in, embed_word len)
{
    embed_word left = len;
    for (embed_u32 at = 0u; at < words; at++)
    {
        embed_u32 word = 0u;
        if (left >= 4u)
        {
            // Explicit cast narrows a rest that the test holds at 4 or more.
            left = (embed_word)(left - 4u);
            // Explicit cast narrows the read to its width.
            word = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = in + left, .width = MMGR_ENDIAN_32);
        }
        else if (left != 0u)
        {
            // The octets in front of the last whole word are the high ones. Explicit cast narrows three octets at most.
            word = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = in, .width = (mmgr_endian_width)(left));
            left = 0u;
        }
        else
        {
            // The number has ended, and each word above it is zero.
        }
        out[at] = word;
    }
}

// FIPS 186-5 sec B.2.2 step 1. FIPS 186-5 sec B.2.2 step 1b. FIPS 186-5 sec B.2.2 steps 1c to 3c. FIPS 186-5 sec B.2.3
// step 1. FIPS 186-5 sec B.2.3 step 1b. FIPS 186-5 sec B.2.3 steps 1c to 3c.
//
// FIPS 186-5 sec B.2.2: "the bits bi shall satisfy".
void idemip_modn_write(embed_u8 *out, embed_word len, const embed_u32 *in)
{
    embed_word left = len;
    embed_u32 at = 0u;
    while (left >= 4u)
    {
        // Explicit cast narrows a rest that the loop holds at 4 or more.
        left = (embed_word)(left - 4u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + left, .val = in[at], .width = MMGR_ENDIAN_32);
        at++;
    }
    // The octets in front of the first whole word.
    embed_u32 shift = 0u;
    while (left > 0u)
    {
        left--;
        // Explicit cast keeps the low octet.
        out[left] = (embed_u8)(in[at] >> shift);
        shift += 8u;
    }
}

void idemip_modn_enter(embed_u32 *out, const embed_u32 *in, const ModnModulus *modulus, embed_u32 *wide)
{
    idemip_modn_mul(out, in, modulus->square, modulus, wide);
}

void idemip_modn_leave(embed_u32 *out, const embed_u32 *in, const ModnModulus *modulus, embed_u32 *wide)
{
    idemip_modn_mul(out, in, idemip_modn_one, modulus, wide);
}

// The entry @p wanted of the table goes to @p out. The loop reads each entry, so no address shows the one it takes.
static void modn_select(embed_u32 *out, const embed_u32 *table, embed_u32 wanted, embed_u32 words)
{
    for (embed_u32 entry = 0u; entry < MODN_ENTRIES; entry++)
    {
        const embed_u32 take = idemip_same_octet(wanted, entry);
        idemip_modn_take(out, table + ((embed_word)entry * words), take, words);
    }
}

void idemip_modn_power(embed_u32 *out, const embed_u32 *base, const embed_u32 *exponent, embed_u32 count,
                       const ModnModulus *modulus, embed_u32 *table, embed_u32 *wide)
{
    const embed_u32 words = modulus->words;
    embed_u32 *const chosen = table + ((embed_word)MODN_ENTRIES * words);
    idemip_modn_enter(table, idemip_modn_one, modulus, wide);
    for (embed_u32 entry = 1u; entry < MODN_ENTRIES; entry++)
    {
        idemip_modn_mul(table + ((embed_word)entry * words), table + ((embed_word)(entry - 1u) * words), base, modulus,
                        wide);
    }
    idemip_modn_take(out, table, 1u, words);
    for (embed_u32 left = count * (32u / IDEMIP_MODN_WINDOW); left > 0u; left--)
    {
        const embed_u32 bit = (left - 1u) * IDEMIP_MODN_WINDOW;
        for (embed_u32 turn = 0u; turn < IDEMIP_MODN_WINDOW; turn++)
        {
            idemip_modn_mul(out, out, out, modulus, wide);
        }
        modn_select(chosen, table, (exponent[bit >> 5] >> (bit & 31u)) & (MODN_ENTRIES - 1u), words);
        idemip_modn_mul(out, out, chosen, modulus, wide);
    }
}

void idemip_modn_public_power(embed_u32 *out, const embed_u32 *base, const embed_u8 *exponent, embed_word len,
                              const ModnModulus *modulus, embed_u32 *wide)
{
    idemip_modn_enter(out, idemip_modn_one, modulus, wide);
    embed_bool begun = EMBED_FALSE;
    for (embed_word bit = 0u; bit < (len << 3); bit++)
    {
        if (begun)
        {
            idemip_modn_mul(out, out, out, modulus, wide);
        }
        if ((((embed_u32)exponent[bit >> 3] >> (7u - (bit & 7u))) & 1u) != 0u)
        {
            idemip_modn_mul(out, out, base, modulus, wide);
            begun = EMBED_TRUE;
        }
    }
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_DH_GROUP14 || IDEMIP_ENABLE_RSA || IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256
