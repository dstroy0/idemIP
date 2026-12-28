// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha1.c
 * @brief FIPS 180-4 SHA-1 and RFC 2104 HMAC-SHA-1 in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/sha1.h"

#include "endian/endian.h"
#include "src/crypto/mix.h"
#include "src/sha_engine.h" // the block compression of an accelerator

EMBED_BEGIN_DECLS

#define SHA1_WORDS 5u                         ///< the working variables a to e of sec 6.1.2
#define SHA1_WINDOW 16u                       ///< the words of the schedule that a round can read
#define SHA1_ROUNDS 80u                       ///< the rounds of sec 6.1.2 step 3
#define SHA1_LEN_OFF (IDEMIP_SHA1_BLOCK - 8u) ///< where the 64-bit length sits, sec 5.1.1
#define SHA1_IPAD 0x36u                       ///< RFC 2104 sec 2, "ipad = the byte 0x36 repeated B times"
#define SHA1_OPAD 0x5Cu                       ///< RFC 2104 sec 2, "opad = the byte 0x5C repeated B times"

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_stored_u64 total;            ///< octets taken so far
    embed_u32 state[SHA1_WORDS];       ///< the hash value
    embed_u32 outer[SHA1_WORDS];       ///< the state behind the block K XOR opad of an HMAC
    embed_u8 digest[IDEMIP_SHA1_LEN];  ///< the closed digest, in the order of the wire
    embed_u8 block[IDEMIP_SHA1_BLOCK]; ///< the block in progress
    embed_u32 sched[SHA1_WINDOW];      ///< the message schedule W, the last sixteen words of it
    embed_u32 pad;
} Sha1Work;
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(Sha1Work) == IDEMIP_SHA1_WORK_BYTES,
    "IDEMIP_SHA1_WORK_BYTES must span the length, the two states, the digest, the block and the window");

#define SHA1_WORK(w) ((Sha1Work *)(void *)(w))

// FIPS 180-4 sec 5.3.1: "For SHA-1, the initial hash value, H(0), shall consist of the following five 32-bit words".
static const embed_u32 sha1_init[SHA1_WORDS] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};

#if IDEMIP_SHA_ENGINE

// Compress @p blocks blocks of 512 bits at @p blk into the state, FIPS 180-4 sec 6.1.2, by the accelerator.
static void sha1_run(Sha1Work *set, const embed_u8 *blk, embed_word blocks)
{
    idemip_sha_engine.block1(set->state, blk, blocks);
}

#else // the software rounds

// FIPS 180-4 sec 4.2.1, the constant of each twenty rounds.
static const embed_u32 sha1_k[4] = {0x5a827999u, 0x6ed9eba1u, 0x8f1bbcdcu, 0xca62c1d6u};

static embed_u32 sha1_rotl(embed_u32 word, embed_u32 shift)
{
    return (word << shift) | (word >> (32u - shift));
}

// The function of the round, Ch, Parity or Maj of FIPS 180-4 sec 4.1.1.
static embed_u32 sha1_mix(embed_u32 part, embed_u32 word_b, embed_u32 word_c, embed_u32 word_d)
{
    switch (part)
    {
    case 0u:
        return (word_b & word_c) ^ (~word_b & word_d);
    case 2u:
        return (word_b & word_c) ^ (word_b & word_d) ^ (word_c & word_d);
    default:
        return word_b ^ word_c ^ word_d;
    }
}

// Word W of the schedule for round @p round, FIPS 180-4 sec 6.1.2 step 1. The window keeps the last sixteen words, and
// a mask reaches the places of 3, 8, 14 and 16 rounds ago.
static embed_u32 sha1_word(Sha1Work *set, const embed_u8 *blk, embed_u32 round)
{
    embed_u32 *const slot = &set->sched[round & (SHA1_WINDOW - 1u)];
    if (round < SHA1_WINDOW)
    {
        // Explicit cast narrows the read to its width.
        *slot =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + (round << 2), .width = MMGR_ENDIAN_32);
    }
    else
    {
        *slot =
            sha1_rotl(set->sched[(round - 3u) & (SHA1_WINDOW - 1u)] ^ set->sched[(round - 8u) & (SHA1_WINDOW - 1u)] ^
                          set->sched[(round - 14u) & (SHA1_WINDOW - 1u)] ^ *slot,
                      1u);
    }
    return *slot;
}

// The block in progress into the state, FIPS 180-4 sec 6.1.2 steps 2 to 4.
static void sha1_compress(Sha1Work *set, const embed_u8 *blk)
{
    embed_u32 word_a = set->state[0];
    embed_u32 word_b = set->state[1];
    embed_u32 word_c = set->state[2];
    embed_u32 word_d = set->state[3];
    embed_u32 word_e = set->state[4];
    for (embed_u32 part = 0u; part < 4u; part++)
    {
        for (embed_u32 step = 0u; step < (SHA1_ROUNDS >> 2); step++)
        {
            const embed_u32 round = (part * (SHA1_ROUNDS >> 2)) + step;
            const embed_u32 sum = sha1_rotl(word_a, 5u) + sha1_mix(part, word_b, word_c, word_d) + word_e +
                                  sha1_k[part] + sha1_word(set, blk, round);
            word_e = word_d;
            word_d = word_c;
            word_c = sha1_rotl(word_b, 30u);
            word_b = word_a;
            word_a = sum;
        }
    }
    set->state[0] += word_a;
    set->state[1] += word_b;
    set->state[2] += word_c;
    set->state[3] += word_d;
    set->state[4] += word_e;
}

// Compress @p blocks blocks at @p blk, one behind the other.
static void sha1_run(Sha1Work *set, const embed_u8 *blk, embed_word blocks)
{
    for (embed_word block = 0u; block < blocks; block++)
    {
        sha1_compress(set, blk + (block * IDEMIP_SHA1_BLOCK));
    }
}

#endif // IDEMIP_SHA_ENGINE

// The block in progress into the state.
static void sha1_block(Sha1Work *set)
{
    sha1_run(set, set->block, 1u);
}

// The octets of the message so far.
static embed_u64 sha1_total(const Sha1Work *set)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &set->total);
}

static void sha1_total_set(Sha1Work *set, embed_u64 total)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &set->total, .count = total);
}

// Starts a digest whose first block is the RFC 2104 key block XOR @p pad. The key is in the block, with zeros
// behind it.
static void sha1_key_block(Sha1Work *set, embed_u8 pad)
{
    idemip_mix_octet(set->block, pad, IDEMIP_SHA1_BLOCK);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->state, .at = sha1_init, .size = EMBED_SIZEOF(sha1_init));
    sha1_block(set);
}

// FIPS 180-4 sec 6.1.1 step 1. Sec 5.3: "Before hash computation begins for each of the secure hash algorithms, the
// initial hash value, H(0), must be set."
void idemip_sha1_begin(embed_u8 *work)
{
    Sha1Work *const set = SHA1_WORK(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->state, .at = sha1_init, .size = EMBED_SIZEOF(sha1_init));
    sha1_total_set(set, 0u);
}

// FIPS 180-4 sec 5.2.1, the blocks of 512 bits. Sec 5.2: "The message and its padding must be parsed into N m-bit
// blocks."
void idemip_sha1_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    Sha1Work *const set = SHA1_WORK(work);
    const embed_u64 total = sha1_total(set);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    const embed_word held = (embed_word)(total & (IDEMIP_SHA1_BLOCK - 1u));
    const embed_u8 *at = msg;
    embed_word left = len;
    sha1_total_set(set, total + len);
    if (held != 0u)
    {
        const embed_word room = IDEMIP_SHA1_BLOCK - held;
        if (left < room)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = set->block + held, .src = at, .bytes = left);
            return;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + held, .at = at, .size = room);
        sha1_block(set);
        at += room;
        left -= room;
    }
    const embed_word blocks = left / IDEMIP_SHA1_BLOCK;
    if (blocks != 0u)
    {
        sha1_run(set, at, blocks);
        at += blocks * IDEMIP_SHA1_BLOCK;
        // Explicit cast narrows the rest: the blocks are whole parts of it.
        left = (embed_word)(left - (blocks * IDEMIP_SHA1_BLOCK));
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = set->block, .src = at, .bytes = left);
}

// FIPS 180-4 sec 6.1.1 step 2 and sec 5.1.1: the 0x80 mark, zeros, and the length in bits, with the high-order octet
// first. "The length of the padded message should now be a multiple of 512 bits."
const embed_u8 *idemip_sha1_finish(embed_u8 *work)
{
    Sha1Work *const set = SHA1_WORK(work);
    const embed_u64 total = sha1_total(set);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    embed_word held = (embed_word)(total & (IDEMIP_SHA1_BLOCK - 1u));
    set->block[held] = 0x80u;
    held++;
    if (held > SHA1_LEN_OFF)
    {
        mmgr_buf_zero(set->block + held, IDEMIP_SHA1_BLOCK - held);
        sha1_block(set);
        held = 0u;
    }
    mmgr_buf_zero(set->block + held, SHA1_LEN_OFF - held);
    // Explicit casts narrow the count of bits to its high word and its low word.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->block + SHA1_LEN_OFF, .val = (embed_u32)(total >> 29),
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->block + SHA1_LEN_OFF + 4u, .val = (embed_u32)(total << 3),
               .width = MMGR_ENDIAN_32);
    sha1_block(set);
    for (embed_word word = 0u; word < SHA1_WORDS; word++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->digest + (word << 2), .val = set->state[word],
                   .width = MMGR_ENDIAN_32);
    }
    return set->digest;
}

// RFC 2104 sec 2: "Applications that use keys longer than B bytes will first hash the key using H and then use
// the resultant L byte string as the actual key to HMAC." This call takes the outer state, so
// hmac_finish needs no key.
void idemip_sha1_hmac_begin(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    Sha1Work *const set = SHA1_WORK(work);
    const embed_u8 *from = key;
    embed_word take = len;
    if (len > IDEMIP_SHA1_BLOCK)
    {
        idemip_sha1_begin(work);
        idemip_sha1_take(work, key, len);
        from = idemip_sha1_finish(work);
        take = IDEMIP_SHA1_LEN;
    }
    mmgr_buf_zero(set->block, IDEMIP_SHA1_BLOCK);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block, .at = from, .size = take);
    sha1_key_block(set, SHA1_OPAD);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->outer, .at = set->state, .size = EMBED_SIZEOF(set->outer));
    // The block holds K XOR opad, so this value gives K XOR ipad.
    sha1_key_block(set, SHA1_OPAD ^ SHA1_IPAD);
    sha1_total_set(set, IDEMIP_SHA1_BLOCK);
}

// RFC 2104 sec 2: "H(K XOR opad, H(K XOR ipad, text))".
const embed_u8 *idemip_sha1_hmac_finish(embed_u8 *work)
{
    Sha1Work *const set = SHA1_WORK(work);
    const embed_u8 *const inner = idemip_sha1_finish(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->state, .at = set->outer, .size = EMBED_SIZEOF(set->state));
    sha1_total_set(set, IDEMIP_SHA1_BLOCK);
    idemip_sha1_take(work, inner, IDEMIP_SHA1_LEN);
    return idemip_sha1_finish(work);
}

EMBED_END_DECLS
