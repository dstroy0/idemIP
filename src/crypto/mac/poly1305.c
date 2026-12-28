// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file poly1305.c
 * @brief The Poly1305 authenticator of RFC 8439 sec 2.5, in the caller's working set.
 *
 * A number modulo 2^130 - 5 has five parts of 26 bits, with the low part first. No branch depends on the key or on the
 * message.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/mac/poly1305.h"

#if IDEMIP_ENABLE_CHACHA20_POLY1305

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define POLY_PARTS 5u        ///< the parts of a number
#define POLY_WORDS 4u        ///< the words of a block, and of the number s
#define POLY_MASK 0x3FFFFFFu ///< the 26 bits of a part
#define POLY_TOP 0x1000000u  ///< the bit 128 of a full block, in its last part

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 factor[POLY_PARTS];        ///< the number r
    embed_u32 folded[POLY_PARTS];        ///< r times 5, for the products from 2^130 up
    embed_u32 sum[POLY_PARTS];           ///< the accumulator
    embed_u32 last[POLY_WORDS];          ///< the number s, which the finish adds
    embed_u8 block[IDEMIP_POLY1305_LEN]; ///< the block in progress, and then the tag
    embed_u32 held;                      ///< its octets
} PolyWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(PolyWork) == IDEMIP_POLY1305_WORK_BYTES,
                    "IDEMIP_POLY1305_WORK_BYTES must span the four numbers, the block and its count");

#define POLY_WORK(w) ((PolyWork *)(void *)(w))

// A word with its low-order octet first, RFC 8439 sec 2.5.
static embed_u32 poly_rd(const embed_u8 *at)
{
    // Explicit cast narrows the read to the 32 bits that MMGR_ENDIAN_32 reads.
    return (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
}

// Add the block to the accumulator and multiply it by r, RFC 8439 sec 2.5.1. @p top is POLY_TOP for a full block and 0
// for a last block that has its bit 1 in its octets.
static void poly_block(PolyWork *set, const embed_u8 *block, embed_u32 top)
{
    const embed_u32 *const factor = set->factor;
    const embed_u32 *const folded = set->folded;
    const embed_u32 word0 = poly_rd(block);
    const embed_u32 word1 = poly_rd(block + 4);
    const embed_u32 word2 = poly_rd(block + 8);
    const embed_u32 word3 = poly_rd(block + 12);
    // The widths of the products are 64 bits. A part has 27 bits at most here, and r times 5 has 29. Thus five products
    // go in 59 bits.
    const embed_u64 part0 = set->sum[0] + (word0 & POLY_MASK);
    const embed_u64 part1 = set->sum[1] + (((word0 >> 26) | (word1 << 6)) & POLY_MASK);
    const embed_u64 part2 = set->sum[2] + (((word1 >> 20) | (word2 << 12)) & POLY_MASK);
    const embed_u64 part3 = set->sum[3] + (((word2 >> 14) | (word3 << 18)) & POLY_MASK);
    const embed_u64 part4 = set->sum[4] + ((word3 >> 8) | top);
    embed_u64 total =
        (part0 * factor[0]) + (part1 * folded[4]) + (part2 * folded[3]) + (part3 * folded[2]) + (part4 * folded[1]);
    // Explicit casts narrow each total to the 26 bits of its part. The rest of it is the carry into the next one.
    set->sum[0] = (embed_u32)(total & POLY_MASK);
    total = (total >> 26) + (part0 * factor[1]) + (part1 * factor[0]) + (part2 * folded[4]) + (part3 * folded[3]) +
            (part4 * folded[2]);
    set->sum[1] = (embed_u32)(total & POLY_MASK);
    total = (total >> 26) + (part0 * factor[2]) + (part1 * factor[1]) + (part2 * factor[0]) + (part3 * folded[4]) +
            (part4 * folded[3]);
    set->sum[2] = (embed_u32)(total & POLY_MASK);
    total = (total >> 26) + (part0 * factor[3]) + (part1 * factor[2]) + (part2 * factor[1]) + (part3 * factor[0]) +
            (part4 * folded[4]);
    set->sum[3] = (embed_u32)(total & POLY_MASK);
    total = (total >> 26) + (part0 * factor[4]) + (part1 * factor[3]) + (part2 * factor[2]) + (part3 * factor[1]) +
            (part4 * factor[0]);
    set->sum[4] = (embed_u32)(total & POLY_MASK);
    // 2^130 is 5 modulo 2^130 - 5, so the carry out of the last part goes into the first one.
    total = ((total >> 26) * 5u) + set->sum[0];
    set->sum[0] = (embed_u32)(total & POLY_MASK);
    set->sum[1] += (embed_u32)(total >> 26);
}

// RFC 8439 sec 2.5 and sec 2.5.1: r is the first half of the key with the clamp 0x0ffffffc0ffffffc0ffffffc0fffffff, and
// s is the second half.
void idemip_poly1305_begin(embed_u8 *work, const embed_u8 *key)
{
    PolyWork *const set = POLY_WORK(work);
    const embed_u32 word0 = poly_rd(key);
    const embed_u32 word1 = poly_rd(key + 4);
    const embed_u32 word2 = poly_rd(key + 8);
    const embed_u32 word3 = poly_rd(key + 12);
    set->factor[0] = word0 & 0x3FFFFFFu;
    set->factor[1] = ((word0 >> 26) | (word1 << 6)) & 0x3FFFF03u;
    set->factor[2] = ((word1 >> 20) | (word2 << 12)) & 0x3FFC0FFu;
    set->factor[3] = ((word2 >> 14) | (word3 << 18)) & 0x3F03FFFu;
    set->factor[4] = (word3 >> 8) & 0x00FFFFFu;
    for (embed_u32 part = 0u; part < POLY_PARTS; part++)
    {
        set->folded[part] = set->factor[part] * 5u;
        set->sum[part] = 0u;
    }
    for (embed_u32 word = 0u; word < POLY_WORDS; word++)
    {
        set->last[word] = poly_rd(key + IDEMIP_POLY1305_LEN + (word << 2));
    }
    set->held = 0u;
}

void idemip_poly1305_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    PolyWork *const set = POLY_WORK(work);
    const embed_u8 *from = msg;
    embed_word left = len;
    while (left != 0u)
    {
        if (set->held == 0u && left >= IDEMIP_POLY1305_LEN)
        {
            poly_block(set, from, POLY_TOP);
            from += IDEMIP_POLY1305_LEN;
            // Explicit cast narrows a rest that the test holds at one block or more.
            left = (embed_word)(left - IDEMIP_POLY1305_LEN);
            continue;
        }
        const embed_word room = (embed_word)(IDEMIP_POLY1305_LEN - set->held);
        const embed_word part = (left < room) ? left : room;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + set->held, .at = from, .size = part);
        from += part;
        left -= part;
        // Explicit cast narrows the count, which is sixteen at most.
        set->held += (embed_u32)part;
        if (set->held == IDEMIP_POLY1305_LEN)
        {
            poly_block(set, set->block, POLY_TOP);
            set->held = 0u;
        }
    }
}

// RFC 8439 sec 2.5.1: a short last block has one octet 1 behind its octets, and then zeros. The tag is the accumulator
// modulo 2^130 - 5, plus s, modulo 2^128.
const embed_u8 *idemip_poly1305_finish(embed_u8 *work)
{
    PolyWork *const set = POLY_WORK(work);
    embed_u32 *const sum = set->sum;
    if (set->held != 0u)
    {
        set->block[set->held] = 1u;
        mmgr_buf_zero(set->block + set->held + 1u, (embed_word)(IDEMIP_POLY1305_LEN - 1u - set->held));
        poly_block(set, set->block, 0u);
    }
    // Two passes of carries put 26 bits in each part.
    embed_u32 carry = 0u;
    for (embed_u32 pass = 0u; pass < 2u; pass++)
    {
        for (embed_u32 part = 0u; part < POLY_PARTS; part++)
        {
            sum[part] += carry;
            carry = sum[part] >> 26;
            sum[part] &= POLY_MASK;
        }
        carry *= 5u;
    }
    sum[0] += carry;
    // The accumulator plus 5 has the bit 130 where the accumulator is 2^130 - 5 or more. That sum without the bit is
    // then the accumulator modulo 2^130 - 5. The mask adds the 5 in that case alone, and no branch shows it.
    carry = 5u;
    for (embed_u32 part = 0u; part < POLY_PARTS; part++)
    {
        carry = (sum[part] + carry) >> 26;
    }
    carry = (0u - carry) & 5u;
    for (embed_u32 part = 0u; part < POLY_PARTS; part++)
    {
        sum[part] += carry;
        carry = sum[part] >> 26;
        sum[part] &= POLY_MASK;
    }
    embed_u64 total = 0u;
    for (embed_u32 word = 0u; word < POLY_WORDS; word++)
    {
        // Word n has the bits from 32n up: those that part n has left, and the low ones of part n + 1.
        const embed_u32 low = sum[word] >> (6u * word);
        const embed_u32 high = sum[word + 1u] << (26u - (6u * word));
        total += (embed_u64)(low | high) + set->last[word];
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = set->block + (word << 2), .val = total & 0xFFFFFFFFu,
                   .width = MMGR_ENDIAN_32);
        total >>= 32;
    }
    return set->block;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_POLY1305
