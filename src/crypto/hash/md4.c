// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file md4.c
 * @brief RFC 1320 MD4 in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths and the feature gate

#include "src/crypto/hash/md4.h"

#if IDEMIP_ENABLE_MD4

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define MD4_WORDS 4u                        ///< A, B, C and D of sec 3.3
#define MD4_ROUNDS 3u                       ///< the rounds of sec 3.4
#define MD4_LEN_OFF (IDEMIP_MD4_BLOCK - 8u) ///< where the 64-bit length sits, sec 3.2

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_stored_u64 total;           ///< octets taken so far
    embed_u32 state[MD4_WORDS];       ///< A, B, C and D
    embed_u8 digest[IDEMIP_MD4_LEN];  ///< the closed digest, in the order of the wire
    embed_u8 block[IDEMIP_MD4_BLOCK]; ///< the block in progress
} Md4Work;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Md4Work) == IDEMIP_MD4_WORK_BYTES,
                    "IDEMIP_MD4_WORK_BYTES must span the length, the state, the digest and the block");

#define MD4_WORK(w) ((Md4Work *)(void *)(w))

// Sec 3.3, the four words with the low-order byte first.
static const embed_u32 md4_init[MD4_WORDS] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};

// Sec 3.4, the constant that each round adds.
static const embed_u32 md4_add[MD4_ROUNDS] = {0u, 0x5a827999u, 0x6ed9eba1u};

// Sec 3.4, the four shift amounts of each round.
static const embed_u8 md4_shift[MD4_ROUNDS][4] = {
    {3u, 7u, 11u, 19u},
    {3u, 5u, 9u, 13u},
    {3u, 9u, 11u, 15u},
};

// Sec 3.4, the word of the block that each operation of a round reads: the k of [abcd k s].
static const embed_u8 md4_pick[MD4_ROUNDS][16] = {
    {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u},
    {0u, 4u, 8u, 12u, 1u, 5u, 9u, 13u, 2u, 6u, 10u, 14u, 3u, 7u, 11u, 15u},
    {0u, 8u, 4u, 12u, 2u, 10u, 6u, 14u, 1u, 9u, 5u, 13u, 3u, 11u, 7u, 15u},
};

// The function of the round, F, G or H of sec 3.4.
static embed_u32 md4_mix(embed_u32 round, embed_u32 word_b, embed_u32 word_c, embed_u32 word_d)
{
    switch (round)
    {
    case 0u:
        return (word_b & word_c) | (~word_b & word_d);
    case 1u:
        return (word_b & word_c) | (word_b & word_d) | (word_c & word_d);
    default:
        return word_b ^ word_c ^ word_d;
    }
}

// One 64-octet block into the state, sec 3.4.
static void md4_block(embed_u32 *state, const embed_u8 *block)
{
    embed_u32 word_a = state[0];
    embed_u32 word_b = state[1];
    embed_u32 word_c = state[2];
    embed_u32 word_d = state[3];
    for (embed_u32 round = 0u; round < MD4_ROUNDS; round++)
    {
        for (embed_u32 step = 0u; step < 16u; step++)
        {
            const embed_u8 *const at = block + ((embed_word)md4_pick[round][step] << 2);
            // Explicit cast narrows the 64-bit read to the 32 bits MMGR_ENDIAN_32 reads.
            const embed_u32 word =
                (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
            const embed_u32 sum = word_a + md4_mix(round, word_b, word_c, word_d) + word + md4_add[round];
            const embed_u32 shift = md4_shift[round][step & 3u];
            word_a = word_d;
            word_d = word_c;
            word_c = word_b;
            word_b = (sum << shift) | (sum >> (32u - shift));
        }
    }
    state[0] += word_a;
    state[1] += word_b;
    state[2] += word_c;
    state[3] += word_d;
}

// The octets of the message so far.
static embed_u64 md4_total(const Md4Work *set)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &set->total);
}

static void md4_total_set(Md4Work *set, embed_u64 total)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &set->total, .count = total);
}

void idemip_md4_begin(embed_u8 *work)
{
    Md4Work *const set = MD4_WORK(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->state, .at = md4_init, .size = EMBED_SIZEOF(md4_init));
    md4_total_set(set, 0u);
}

void idemip_md4_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    Md4Work *const set = MD4_WORK(work);
    const embed_u64 total = md4_total(set);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    embed_word used = (embed_word)(total & (IDEMIP_MD4_BLOCK - 1u));
    const embed_u8 *at = msg;
    embed_word left = len;
    md4_total_set(set, total + len);
    while (left != 0u)
    {
        const embed_word room = IDEMIP_MD4_BLOCK - used;
        const embed_word part = (left < room) ? left : room;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + used, .at = at, .size = part);
        at += part;
        left -= part;
        used += part;
        if (used == IDEMIP_MD4_BLOCK)
        {
            md4_block(set->state, set->block);
            used = 0u;
        }
    }
}

// Sec 3.1 and sec 3.2: the 0x80 mark, zeros, and the length in bits, with the low-order word first.
const embed_u8 *idemip_md4_finish(embed_u8 *work)
{
    Md4Work *const set = MD4_WORK(work);
    const embed_u64 total = md4_total(set);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    embed_word used = (embed_word)(total & (IDEMIP_MD4_BLOCK - 1u));
    set->block[used] = 0x80u;
    used++;
    if (used > MD4_LEN_OFF)
    {
        mmgr_buf_zero(set->block + used, IDEMIP_MD4_BLOCK - used);
        md4_block(set->state, set->block);
        used = 0u;
    }
    mmgr_buf_zero(set->block + used, MD4_LEN_OFF - used);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = set->block + MD4_LEN_OFF, .val = total << 3,
               .width = MMGR_ENDIAN_64);
    md4_block(set->state, set->block);
    for (embed_word word = 0u; word < MD4_WORDS; word++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = set->digest + (word << 2), .val = set->state[word],
                   .width = MMGR_ENDIAN_32);
    }
    return set->digest;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_MD4
