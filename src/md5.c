// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file md5.c
 * @brief RFC 1321 MD5 and RFC 2104 HMAC-MD5 in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/md5.h"

EMBED_BEGIN_DECLS

#define MD5_WORDS 4u                        ///< the state words A, B, C and D of sec 3.3
#define MD5_ROUNDS 64u                      ///< the operations of sec 3.4, four rounds of sixteen
#define MD5_LEN_OFF (IDEMIP_MD5_BLOCK - 8u) ///< where the 64-bit length sits, sec 3.2
#define MD5_IPAD 0x36u                      ///< RFC 2104 sec 2, "ipad = the byte 0x36 repeated B times"
#define MD5_OPAD 0x5Cu                      ///< RFC 2104 sec 2, "opad = the byte 0x5C repeated B times"

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_stored_u64 total;           ///< octets taken so far
    embed_u32 state[MD5_WORDS];       ///< A, B, C and D
    embed_u32 outer[MD5_WORDS];       ///< the state behind the block K XOR opad of an HMAC
    embed_u8 digest[IDEMIP_MD5_LEN];  ///< the closed digest, in the order of the wire
    embed_u8 block[IDEMIP_MD5_BLOCK]; ///< the block in progress
} Md5Work;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Md5Work) == IDEMIP_MD5_WORK_BYTES,
                    "IDEMIP_MD5_WORK_BYTES must span the length, the two states, the digest and the block");

#define MD5_WORK(w) ((Md5Work *)(void *)(w))

// Sec 3.4: "Let T[i] denote the i-th element of the table, which is equal to the integer part of 4294967296
// times abs(sin(i)), where i is in radians."
static const embed_u32 md5_t[MD5_ROUNDS] = {
    0xd76aa478u, 0xe8c7b756u, 0x242070dbu, 0xc1bdceeeu, 0xf57c0fafu, 0x4787c62au, 0xa8304613u, 0xfd469501u,
    0x698098d8u, 0x8b44f7afu, 0xffff5bb1u, 0x895cd7beu, 0x6b901122u, 0xfd987193u, 0xa679438eu, 0x49b40821u,
    0xf61e2562u, 0xc040b340u, 0x265e5a51u, 0xe9b6c7aau, 0xd62f105du, 0x02441453u, 0xd8a1e681u, 0xe7d3fbc8u,
    0x21e1cde6u, 0xc33707d6u, 0xf4d50d87u, 0x455a14edu, 0xa9e3e905u, 0xfcefa3f8u, 0x676f02d9u, 0x8d2a4c8au,
    0xfffa3942u, 0x8771f681u, 0x6d9d6122u, 0xfde5380cu, 0xa4beea44u, 0x4bdecfa9u, 0xf6bb4b60u, 0xbebfbc70u,
    0x289b7ec6u, 0xeaa127fau, 0xd4ef3085u, 0x04881d05u, 0xd9d4d039u, 0xe6db99e5u, 0x1fa27cf8u, 0xc4ac5665u,
    0xf4292244u, 0x432aff97u, 0xab9423a7u, 0xfc93a039u, 0x655b59c3u, 0x8f0ccc92u, 0xffeff47du, 0x85845dd1u,
    0x6fa87e4fu, 0xfe2ce6e0u, 0xa3014314u, 0x4e0811a1u, 0xf7537e82u, 0xbd3af235u, 0x2ad7d2bbu, 0xeb86d391u,
};

// Sec 3.3, the four words with the low-order byte first.
static const embed_u32 md5_init[MD5_WORDS] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u};

// Sec 3.4, the four shift amounts of each round.
static const embed_u8 md5_shift[4][4] = {
    {7u, 12u, 17u, 22u},
    {5u, 9u, 14u, 20u},
    {4u, 11u, 16u, 23u},
    {6u, 10u, 15u, 21u},
};

// The function of the round, F, G, H or I of sec 3.4.
static embed_u32 md5_mix(embed_u32 round, embed_u32 word_b, embed_u32 word_c, embed_u32 word_d)
{
    switch (round)
    {
    case 0u:
        return (word_b & word_c) | (~word_b & word_d);
    case 1u:
        return (word_b & word_d) | (word_c & ~word_d);
    case 2u:
        return word_b ^ word_c ^ word_d;
    default:
        return word_c ^ (word_b | ~word_d);
    }
}

// The word of the block that operation @p step of @p round reads, as the sec 3.4 lists give k.
static embed_u32 md5_pick(embed_u32 round, embed_u32 step)
{
    static const embed_u8 first[4] = {0u, 1u, 5u, 0u};
    static const embed_u8 stride[4] = {1u, 5u, 3u, 7u};
    return ((embed_u32)first[round] + ((embed_u32)stride[round] * step)) & 15u;
}

// One 64-octet block into the state, sec 3.4.
static void md5_block(embed_u32 *state, const embed_u8 *block)
{
    embed_u32 word_a = state[0];
    embed_u32 word_b = state[1];
    embed_u32 word_c = state[2];
    embed_u32 word_d = state[3];
    for (embed_u32 step = 0u; step < MD5_ROUNDS; step++)
    {
        const embed_u32 round = step >> 4;
        const embed_u8 *const at = block + (md5_pick(round, step & 15u) << 2);
        // Explicit cast narrows the 64-bit read to the 32 bits MMGR_ENDIAN_32 reads.
        const embed_u32 word =
            (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
        const embed_u32 sum = word_a + md5_mix(round, word_b, word_c, word_d) + word + md5_t[step];
        const embed_u32 shift = md5_shift[round][step & 3u];
        word_a = word_d;
        word_d = word_c;
        word_c = word_b;
        word_b += (sum << shift) | (sum >> (32u - shift));
    }
    state[0] += word_a;
    state[1] += word_b;
    state[2] += word_c;
    state[3] += word_d;
}

// The octets of the message so far.
static embed_u64 md5_total(const Md5Work *set)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &set->total);
}

static void md5_total_set(Md5Work *set, embed_u64 total)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &set->total, .count = total);
}

// Starts a digest whose first block is the RFC 2104 key block XOR @p pad. The key is in the block, with zeros
// behind it.
static void md5_key_block(Md5Work *set, embed_u8 pad)
{
    for (embed_word at = 0u; at < IDEMIP_MD5_BLOCK; at++)
    {
        // Explicit cast narrows the promoted result back to its octet.
        set->block[at] = (embed_u8)(set->block[at] ^ pad);
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->state, .at = md5_init, .size = EMBED_SIZEOF(md5_init));
    md5_block(set->state, set->block);
}

void idemip_md5_begin(embed_u8 *work)
{
    Md5Work *const set = MD5_WORK(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->state, .at = md5_init, .size = EMBED_SIZEOF(md5_init));
    md5_total_set(set, 0u);
}

void idemip_md5_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    Md5Work *const set = MD5_WORK(work);
    const embed_u64 total = md5_total(set);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    embed_word held = (embed_word)(total & (IDEMIP_MD5_BLOCK - 1u));
    const embed_u8 *at = msg;
    embed_word left = len;
    md5_total_set(set, total + len);
    while (left != 0u)
    {
        const embed_word room = IDEMIP_MD5_BLOCK - held;
        const embed_word part = (left < room) ? left : room;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + held, .at = at, .size = part);
        at += part;
        left -= part;
        held += part;
        if (held == IDEMIP_MD5_BLOCK)
        {
            md5_block(set->state, set->block);
            held = 0u;
        }
    }
}

// Sec 3.1 and sec 3.2: the 0x80 mark, zeros, and the length in bits, "low-order word first".
const embed_u8 *idemip_md5_finish(embed_u8 *work)
{
    Md5Work *const set = MD5_WORK(work);
    const embed_u64 total = md5_total(set);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    embed_word held = (embed_word)(total & (IDEMIP_MD5_BLOCK - 1u));
    set->block[held] = 0x80u;
    held++;
    if (held > MD5_LEN_OFF)
    {
        mmgr_buf_zero(set->block + held, IDEMIP_MD5_BLOCK - held);
        md5_block(set->state, set->block);
        held = 0u;
    }
    mmgr_buf_zero(set->block + held, MD5_LEN_OFF - held);
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = set->block + MD5_LEN_OFF, .val = total << 3,
               .width = MMGR_ENDIAN_64);
    md5_block(set->state, set->block);
    for (embed_word word = 0u; word < MD5_WORDS; word++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = set->digest + (word << 2), .val = set->state[word],
                   .width = MMGR_ENDIAN_32);
    }
    return set->digest;
}

// RFC 2104 sec 2: "Applications that use keys longer than B bytes will first hash the key using H and then use
// the resultant L byte string as the actual key to HMAC." The outer state is taken here, so hmac_finish
// needs no key.
void idemip_md5_hmac_begin(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    Md5Work *const set = MD5_WORK(work);
    const embed_u8 *from = key;
    embed_word take = len;
    if (len > IDEMIP_MD5_BLOCK)
    {
        idemip_md5_begin(work);
        idemip_md5_take(work, key, len);
        from = idemip_md5_finish(work);
        take = IDEMIP_MD5_LEN;
    }
    mmgr_buf_zero(set->block, IDEMIP_MD5_BLOCK);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block, .at = from, .size = take);
    md5_key_block(set, MD5_OPAD);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->outer, .at = set->state, .size = EMBED_SIZEOF(set->outer));
    // The block holds K XOR opad, so this value gives K XOR ipad.
    md5_key_block(set, MD5_OPAD ^ MD5_IPAD);
    md5_total_set(set, IDEMIP_MD5_BLOCK);
}

// RFC 2104 sec 2: "H(K XOR opad, H(K XOR ipad, text))".
const embed_u8 *idemip_md5_hmac_finish(embed_u8 *work)
{
    Md5Work *const set = MD5_WORK(work);
    const embed_u8 *const inner = idemip_md5_finish(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->state, .at = set->outer, .size = EMBED_SIZEOF(set->state));
    md5_total_set(set, IDEMIP_MD5_BLOCK);
    idemip_md5_take(work, inner, IDEMIP_MD5_LEN);
    return idemip_md5_finish(work);
}

EMBED_END_DECLS
