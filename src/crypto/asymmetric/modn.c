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

const uint32_t idemip_modn_one[IDEMIP_MODN_WORDS_MAX] = {1u};

uint32_t idemip_modn_less(const uint32_t *left, const uint32_t *right, uint32_t words)
{
    uint64_t borrow = 0u;
    for (uint32_t at = 0u; at < words; at++)
    {
        borrow = ((uint64_t)left[at] - right[at] - borrow) >> 63;
    }
    return (uint32_t)borrow;
}

uint32_t idemip_modn_zero(const uint32_t *in, uint32_t words)
{
    uint32_t any = 0u;
    for (uint32_t at = 0u; at < words; at++)
    {
        any |= in[at];
    }
    // The high bit of any or of its negative is 1 for each number that is not zero.
    return ((any | (0u - any)) >> 31) ^ 1u;
}

void idemip_modn_take(uint32_t *out, const uint32_t *in, uint32_t take, uint32_t words)
{
    const uint32_t mask = 0u - take;
    for (uint32_t at = 0u; at < words; at++)
    {
        out[at] ^= (out[at] ^ in[at]) & mask;
    }
}

void idemip_modn_once(uint32_t *number, uint32_t top, const ModnModulus *modulus)
{
    // The number is not less than the modulus where it has a top, or where the modulus is not above its words.
    const uint32_t more = top | (idemip_modn_less(number, modulus->value, modulus->words) ^ 1u);
    const uint32_t mask = 0u - more;
    uint64_t borrow = 0u;
    for (uint32_t at = 0u; at < modulus->words; at++)
    {
        // The difference of 64 bits has all ones in its high word where it is negative.
        const uint64_t part = (uint64_t)number[at] - (modulus->value[at] & mask) - borrow;
        // Explicit cast keeps the low word. The rest is the borrow of the next one.
        number[at] = (uint32_t)(part & MODN_LOW);
        borrow = part >> 63;
    }
}

void idemip_modn_add(uint32_t *out, const uint32_t *left, const uint32_t *right, const ModnModulus *modulus)
{
    uint64_t sum = 0u;
    for (uint32_t at = 0u; at < modulus->words; at++)
    {
        sum += (uint64_t)left[at] + right[at];
        out[at] = (uint32_t)(sum & MODN_LOW);
        sum >>= 32;
    }
    idemip_modn_once(out, (uint32_t)sum, modulus);
}

void idemip_modn_sub(uint32_t *out, const uint32_t *left, const uint32_t *right, const ModnModulus *modulus)
{
    uint64_t borrow = 0u;
    for (uint32_t at = 0u; at < modulus->words; at++)
    {
        const uint64_t part = (uint64_t)left[at] - right[at] - borrow;
        out[at] = (uint32_t)(part & MODN_LOW);
        borrow = part >> 63;
    }
    // Where the difference is negative, the modulus goes on it.
    const uint32_t more = 0u - (uint32_t)borrow;
    uint64_t sum = 0u;
    for (uint32_t at = 0u; at < modulus->words; at++)
    {
        sum += (uint64_t)out[at] + (modulus->value[at] & more);
        out[at] = (uint32_t)(sum & MODN_LOW);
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

void idemip_modn_mul(uint32_t *out, const uint32_t *left, const uint32_t *right, const ModnModulus *modulus,
                     uint32_t *wide)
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
void idemip_modn_mul(uint32_t *out, const uint32_t *left, const uint32_t *right, const ModnModulus *modulus,
                     uint32_t *wide)
{
    const uint32_t words = modulus->words;
    for (uint32_t at = 0u; at < IDEMIP_MODN_WIDE(words); at++)
    {
        wide[at] = 0u;
    }
    for (uint32_t row = 0u; row < words; row++)
    {
        const uint32_t factor = left[row];
        uint64_t sum = 0u;
        for (uint32_t at = 0u; at < words; at++)
        {
            // A product of two words, a word and a carry of one word are 2^64 - 1 at most together.
            sum += ((uint64_t)factor * right[at]) + wide[at];
            wide[at] = (uint32_t)(sum & MODN_LOW);
            sum >>= 32;
        }
        sum += wide[words];
        wide[words] = (uint32_t)(sum & MODN_LOW);
        wide[words + 1u] = (uint32_t)(sum >> 32);
        const uint32_t times = wide[0] * modulus->inverse;
        sum = (((uint64_t)times * modulus->value[0]) + wide[0]) >> 32;
        for (uint32_t at = 1u; at < words; at++)
        {
            sum += ((uint64_t)times * modulus->value[at]) + wide[at];
            wide[at - 1u] = (uint32_t)(sum & MODN_LOW);
            sum >>= 32;
        }
        sum += wide[words];
        wide[words - 1u] = (uint32_t)(sum & MODN_LOW);
        // Explicit cast narrows the carry, which is 1 at most.
        wide[words] = wide[words + 1u] + (uint32_t)(sum >> 32);
    }
    idemip_modn_once(wide, wide[words], modulus);
    for (uint32_t at = 0u; at < words; at++)
    {
        out[at] = wide[at];
    }
}

#endif // IDEMIP_MODN_ENGINE

// Double the number @p count times.
static void modn_double(uint32_t *number, uint32_t count, const ModnModulus *modulus)
{
    for (uint32_t turn = 0u; turn < count; turn++)
    {
        idemip_modn_add(number, number, number, modulus);
    }
}

embed_bool idemip_modn_prepare(ModnModulus *modulus, const uint32_t *value, uint32_t *square, uint32_t words,
                               uint32_t *wide)
{
    if ((value[0] & 1u) == 0u || value[words - 1u] == 0u)
    {
        return EMBED_FALSE;
    }
    modulus->value = value;
    modulus->square = square;
    modulus->words = words;
    uint32_t spare = 0u;
    while (((value[words - 1u] << spare) >> 31) == 0u)
    {
        spare++;
    }
    modulus->bits = (words << 5) - spare;
    // An odd number is its own inverse modulo 8, and each turn doubles the bits that are right: 3, 6, 12, 24, 48.
    uint32_t inverse = value[0];
    for (uint32_t turn = 0u; turn < 4u; turn++)
    {
        inverse *= 2u - (value[0] * inverse);
    }
    modulus->inverse = 0u - inverse;
    // The high bit of the modulus alone is less than the modulus. The double of it goes to R, modulo the modulus.
    for (uint32_t at = 0u; at < words; at++)
    {
        square[at] = 0u;
    }
    square[words - 1u] = 0x80000000u >> spare;
    // The form of 2^words, and then its square five times: that is the form of 2^(32 * words), which is R^2.
    modn_double(square, spare + 1u + words, modulus);
    for (uint32_t turn = 0u; turn < 5u; turn++)
    {
        idemip_modn_mul(square, square, square, modulus, wide);
    }
    return EMBED_TRUE;
}

// FIPS 186-5 sec B.2.1 step 1. FIPS 186-5 sec B.2.1 step 1b. FIPS 186-5 sec B.2.1 steps 1c to 3c.
void idemip_modn_read(uint32_t *out, uint32_t words, const uint8_t *in, size_t len)
{
    size_t left = len;
    for (uint32_t at = 0u; at < words; at++)
    {
        uint32_t word = 0u;
        if (left >= 4u)
        {
            left -= 4u;
            // Explicit cast narrows the read to its width.
            word = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = in + left, .width = MMGR_ENDIAN_32);
        }
        else if (left != 0u)
        {
            // The octets in front of the last whole word are the high ones. Explicit cast narrows three octets at most.
            word = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = in, .width = (mmgr_endian_width)(left));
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
void idemip_modn_write(uint8_t *out, size_t len, const uint32_t *in)
{
    size_t left = len;
    uint32_t at = 0u;
    for (; left >= 4u; at++)
    {
        left -= 4u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + left, .val = in[at], .width = MMGR_ENDIAN_32);
    }
    // The octets in front of the first whole word.
    for (uint32_t shift = 0u; left > 0u; shift += 8u)
    {
        left--;
        // Explicit cast keeps the low octet.
        out[left] = (uint8_t)(in[at] >> shift);
    }
}

void idemip_modn_enter(uint32_t *out, const uint32_t *in, const ModnModulus *modulus, uint32_t *wide)
{
    idemip_modn_mul(out, in, modulus->square, modulus, wide);
}

void idemip_modn_leave(uint32_t *out, const uint32_t *in, const ModnModulus *modulus, uint32_t *wide)
{
    idemip_modn_mul(out, in, idemip_modn_one, modulus, wide);
}

// The entry @p wanted of the table goes to @p out. The loop reads each entry, so no address shows the one it takes.
static void modn_select(uint32_t *out, const uint32_t *table, uint32_t wanted, uint32_t words)
{
    for (uint32_t entry = 0u; entry < MODN_ENTRIES; entry++)
    {
        const uint32_t take = idemip_same_octet(wanted, entry);
        idemip_modn_take(out, table + ((size_t)entry * words), take, words);
    }
}

void idemip_modn_power(uint32_t *out, const uint32_t *base, const uint32_t *exponent, uint32_t count,
                       const ModnModulus *modulus, uint32_t *table, uint32_t *wide)
{
    const uint32_t words = modulus->words;
    uint32_t *const chosen = table + ((size_t)MODN_ENTRIES * words);
    idemip_modn_enter(table, idemip_modn_one, modulus, wide);
    for (uint32_t entry = 1u; entry < MODN_ENTRIES; entry++)
    {
        idemip_modn_mul(table + ((size_t)entry * words), table + ((size_t)(entry - 1u) * words), base, modulus, wide);
    }
    idemip_modn_take(out, table, 1u, words);
    for (uint32_t left = count * (32u / IDEMIP_MODN_WINDOW); left > 0u; left--)
    {
        const uint32_t bit = (left - 1u) * IDEMIP_MODN_WINDOW;
        for (uint32_t turn = 0u; turn < IDEMIP_MODN_WINDOW; turn++)
        {
            idemip_modn_mul(out, out, out, modulus, wide);
        }
        modn_select(chosen, table, (exponent[bit >> 5] >> (bit & 31u)) & (MODN_ENTRIES - 1u), words);
        idemip_modn_mul(out, out, chosen, modulus, wide);
    }
}

void idemip_modn_public_power(uint32_t *out, const uint32_t *base, const uint8_t *exponent, size_t len,
                              const ModnModulus *modulus, uint32_t *wide)
{
    idemip_modn_enter(out, idemip_modn_one, modulus, wide);
    embed_bool begun = EMBED_FALSE;
    for (size_t bit = 0u; bit < (len << 3); bit++)
    {
        if (begun)
        {
            idemip_modn_mul(out, out, out, modulus, wide);
        }
        if ((((uint32_t)exponent[bit >> 3] >> (7u - (bit & 7u))) & 1u) != 0u)
        {
            idemip_modn_mul(out, out, base, modulus, wide);
            begun = EMBED_TRUE;
        }
    }
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_DH_GROUP14 || IDEMIP_ENABLE_RSA || IDEMIP_ENABLE_ECDSA_P256 || IDEMIP_ENABLE_ECDH_P256
