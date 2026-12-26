// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ghash.c
 * @brief The GHASH function of SP 800-38D sec 6.4 with multiplications of 32-bit words, in the caller's working set.
 *
 * A block is four words, and word 0 has its last four octets. The bits of the field element are in reverse order in
 * these words (SP 800-38D sec 6.3). The product of two reverse elements is the reverse of the product, one bit to the
 * right.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/mac/ghash.h"

#if IDEMIP_ENABLE_AES_GCM

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define GHASH_WORDS 4u  ///< the 32-bit words of a block
#define GHASH_SUMS 9u   ///< the factors of the nine word products that give the product of two blocks
#define GHASH_ORDERS 2u ///< the bit orders: 0 as the block has it, 1 with each word in reverse

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t subkey[GHASH_ORDERS][GHASH_SUMS]; ///< the sums of the hash subkey
    uint32_t factor[GHASH_ORDERS][GHASH_SUMS]; ///< the sums of the value, and then the nine products
    uint32_t value[GHASH_WORDS];               ///< the hash of the blocks so far
    uint32_t product[2u * GHASH_WORDS];        ///< the product of 256 bits
} GhashWork;
EMBED_STATIC_ASSERT(sizeof(GhashWork) == IDEMIP_GHASH_WORK_BYTES,
                    "IDEMIP_GHASH_WORK_BYTES must span the sums, the value and the product");

#define GHASH_WORK(w)                                                                                                  \
    _Generic((w), const uint8_t *: (const GhashWork *)(const void *)(w), default: (GhashWork *)(void *)(w))

// The bits of a word in reverse order.
static uint32_t ghash_reverse(uint32_t word)
{
    uint32_t turned = ((word & 0x55555555u) << 1) | ((word >> 1) & 0x55555555u);
    turned = ((turned & 0x33333333u) << 2) | ((turned >> 2) & 0x33333333u);
    turned = ((turned & 0x0F0F0F0Fu) << 4) | ((turned >> 4) & 0x0F0F0F0Fu);
    turned = ((turned & 0x00FF00FFu) << 8) | ((turned >> 8) & 0x00FF00FFu);
    return (turned << 16) | (turned >> 16);
}

// The low 32 bits of the product with no carries. Each operand has one bit of four in a part, and at most eight ones
// meet in a place. Thus a sum stays in its four bits, and its lowest bit is the sum with no carry.
static uint32_t ghash_multiply(uint32_t left, uint32_t right)
{
    const uint32_t left0 = left & 0x11111111u;
    const uint32_t left1 = left & 0x22222222u;
    const uint32_t left2 = left & 0x44444444u;
    const uint32_t left3 = left & 0x88888888u;
    const uint32_t right0 = right & 0x11111111u;
    const uint32_t right1 = right & 0x22222222u;
    const uint32_t right2 = right & 0x44444444u;
    const uint32_t right3 = right & 0x88888888u;
    const uint32_t sum0 = (left0 * right0) ^ (left1 * right3) ^ (left2 * right2) ^ (left3 * right1);
    const uint32_t sum1 = (left0 * right1) ^ (left1 * right0) ^ (left2 * right3) ^ (left3 * right2);
    const uint32_t sum2 = (left0 * right2) ^ (left1 * right1) ^ (left2 * right0) ^ (left3 * right3);
    const uint32_t sum3 = (left0 * right3) ^ (left1 * right2) ^ (left2 * right1) ^ (left3 * right0);
    return (sum0 & 0x11111111u) | (sum1 & 0x22222222u) | (sum2 & 0x44444444u) | (sum3 & 0x88888888u);
}

// The nine sums of the words of a block, in each bit order: the four words, the two pairs, the two crosses and all
// four.
static void ghash_spread(uint32_t (*sums)[GHASH_SUMS], const uint32_t *block)
{
    for (uint32_t order = 0u; order < GHASH_ORDERS; order++)
    {
        uint32_t *const out = sums[order];
        for (uint32_t word = 0u; word < GHASH_WORDS; word++)
        {
            out[word] = (order == 0u) ? block[word] : ghash_reverse(block[word]);
        }
        out[4] = out[0] ^ out[1];
        out[5] = out[2] ^ out[3];
        out[6] = out[0] ^ out[2];
        out[7] = out[1] ^ out[3];
        out[8] = out[6] ^ out[7];
    }
}

// SP 800-38D sec 6.3 steps 1 to 4, the value times the hash subkey in the field, by the method of Karatsuba with nine
// products.
//
// The products of the words as they are give the low half of each word product. Those of the reverse words give the
// high half, in reverse and one bit too high.
static void ghash_product(GhashWork *set)
{
    uint32_t *const product = set->product;
    ghash_spread(set->factor, set->value);
    for (uint32_t word = 0u; word < 2u * GHASH_WORDS; word++)
    {
        product[word] = 0u;
    }
    for (uint32_t order = 0u; order < GHASH_ORDERS; order++)
    {
        uint32_t *const part = set->factor[order];
        for (uint32_t sum = 0u; sum < GHASH_SUMS; sum++)
        {
            const uint32_t low = ghash_multiply(part[sum], set->subkey[order][sum]);
            part[sum] = (order == 0u) ? low : (ghash_reverse(low) >> 1);
        }
        const uint32_t first = part[4] ^ part[0] ^ part[1];
        const uint32_t second = part[5] ^ part[2] ^ part[3];
        product[order] ^= part[0];
        product[order + 1u] ^= first;
        product[order + 2u] ^= part[1] ^ part[6] ^ part[0] ^ part[2];
        product[order + 3u] ^= part[8] ^ part[6] ^ part[7] ^ first ^ second;
        product[order + 4u] ^= part[2] ^ part[7] ^ part[1] ^ part[3];
        product[order + 5u] ^= second;
        product[order + 6u] ^= part[3];
    }
    // One bit to the left puts the reverse product in its place.
    for (uint32_t word = (2u * GHASH_WORDS) - 1u; word != 0u; word--)
    {
        product[word] = (product[word] << 1) | (product[word - 1u] >> 31);
    }
    product[0] <<= 1;
    // The four low words have the powers from 128 up. The polynomial x^128 + x^7 + x^2 + x + 1 folds each into the
    // words above it.
    for (uint32_t word = 0u; word < GHASH_WORDS; word++)
    {
        const uint32_t fold = product[word];
        product[word + 4u] ^= fold ^ (fold >> 1) ^ (fold >> 2) ^ (fold >> 7);
        product[word + 3u] ^= (fold << 31) ^ (fold << 30) ^ (fold << 25);
    }
    for (uint32_t word = 0u; word < GHASH_WORDS; word++)
    {
        set->value[word] = product[word + 4u];
    }
}

void idemip_ghash_key(uint8_t *work, const uint8_t *subkey)
{
    GhashWork *const set = GHASH_WORK(work);
    for (uint32_t word = 0u; word < GHASH_WORDS; word++)
    {
        // Explicit cast narrows the read to its width.
        set->value[word] = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = subkey + ((3u - word) << 2),
                                                .width = MMGR_ENDIAN_32);
    }
    ghash_spread(set->subkey, set->value);
    idemip_ghash_begin(work);
}

// SP 800-38D sec 6.4 step 2, the value of zeros.
void idemip_ghash_begin(uint8_t *work)
{
    GhashWork *const set = GHASH_WORK(work);
    for (uint32_t word = 0u; word < GHASH_WORDS; word++)
    {
        set->value[word] = 0u;
    }
}

// SP 800-38D sec 6.4 steps 1 and 3: each block goes into the value, and the product with the hash subkey follows.
void idemip_ghash_take(uint8_t *work, const uint8_t *data, size_t len)
{
    GhashWork *const set = GHASH_WORK(work);
    const uint8_t *from = data;
    size_t left = len;
    while (left >= IDEMIP_GHASH_BLOCK)
    {
        for (uint32_t word = 0u; word < GHASH_WORDS; word++)
        {
            // Explicit cast narrows the read to its width.
            set->value[word] ^= (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = from + ((3u - word) << 2),
                                                     .width = MMGR_ENDIAN_32);
        }
        ghash_product(set);
        from += IDEMIP_GHASH_BLOCK;
        left -= IDEMIP_GHASH_BLOCK;
    }
    if (left != 0u)
    {
        size_t at = 0u;
        for (; (left - at) >= 4u; at += 4u)
        {
            // Explicit cast narrows the read to its width.
            set->value[3u - (at >> 2)] ^=
                (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = from + at, .width = MMGR_ENDIAN_32);
        }
        // The last octets that are no full word.
        for (; at < left; at++)
        {
            set->value[3u - (at >> 2)] ^= (uint32_t)from[at] << (24u - ((at & 3u) << 3));
        }
        ghash_product(set);
    }
}

// SP 800-38D sec 6.4 step 4.
void idemip_ghash_value(const uint8_t *work, uint8_t *out)
{
    const GhashWork *const set = GHASH_WORK(work);
    for (uint32_t word = 0u; word < GHASH_WORDS; word++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + ((3u - word) << 2), .val = set->value[word],
                   .width = MMGR_ENDIAN_32);
    }
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_GCM
