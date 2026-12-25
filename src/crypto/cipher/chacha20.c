// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file chacha20.c
 * @brief The ChaCha20 cipher of RFC 8439 sec 2, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/cipher/chacha20.h"

#if IDEMIP_ENABLE_CHACHA20_POLY1305

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define CHACHA_WORDS 16u    ///< RFC 8439 sec 2.3, the words of the state
#define CHACHA_KEY_AT 4u    ///< RFC 8439 sec 2.3, the first word of the key
#define CHACHA_COUNT_AT 12u ///< RFC 8439 sec 2.3, the word of the counter
#define CHACHA_DOUBLES 10u  ///< RFC 8439 sec 2.3, the pairs of a column round and a diagonal round

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t state[CHACHA_WORDS];          ///< the constants, the key, the counter and the nonce
    uint32_t round[CHACHA_WORDS];          ///< the state of the rounds
    uint8_t stream[IDEMIP_CHACHA20_BLOCK]; ///< one block of the key stream
    uint32_t nonce_len;                    ///< 12 or 8, which tells the length of the counter
    uint32_t pad;
} ChachaWork;
EMBED_STATIC_ASSERT(sizeof(ChachaWork) == IDEMIP_CHACHA20_WORK_BYTES,
                    "IDEMIP_CHACHA20_WORK_BYTES must span the two states, the key stream and the length");

#define CHACHA_WORK(w) ((ChachaWork *)(void *)(w))

// A word with its low-order octet first, RFC 8439 sec 2.3.
static uint32_t chacha_rd(const uint8_t *at)
{
    // Explicit cast narrows the read to the 32 bits that MMGR_ENDIAN_32 reads.
    return (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
}

static uint32_t chacha_rotl(uint32_t word, uint32_t count)
{
    return (word << count) | (word >> (32u - count));
}

// RFC 8439 sec 2.1, the quarter round over four words of the state.
static void chacha_quarter(uint32_t *word, uint32_t at_a, uint32_t at_b, uint32_t at_c, uint32_t at_d)
{
    uint32_t word_a = word[at_a];
    uint32_t word_b = word[at_b];
    uint32_t word_c = word[at_c];
    uint32_t word_d = word[at_d];
    word_a += word_b;
    word_d = chacha_rotl(word_d ^ word_a, 16u);
    word_c += word_d;
    word_b = chacha_rotl(word_b ^ word_c, 12u);
    word_a += word_b;
    word_d = chacha_rotl(word_d ^ word_a, 8u);
    word_c += word_d;
    word_b = chacha_rotl(word_b ^ word_c, 7u);
    word[at_a] = word_a;
    word[at_b] = word_b;
    word[at_c] = word_c;
    word[at_d] = word_d;
}

// RFC 8439 sec 2.3, the block function: twenty rounds over a copy of the state, and the sum of the two.
static void chacha_block(ChachaWork *set)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->round, .at = set->state, .size = sizeof set->round);
    for (uint32_t turn = 0u; turn < CHACHA_DOUBLES; turn++)
    {
        chacha_quarter(set->round, 0u, 4u, 8u, 12u);
        chacha_quarter(set->round, 1u, 5u, 9u, 13u);
        chacha_quarter(set->round, 2u, 6u, 10u, 14u);
        chacha_quarter(set->round, 3u, 7u, 11u, 15u);
        chacha_quarter(set->round, 0u, 5u, 10u, 15u);
        chacha_quarter(set->round, 1u, 6u, 11u, 12u);
        chacha_quarter(set->round, 2u, 7u, 8u, 13u);
        chacha_quarter(set->round, 3u, 4u, 9u, 14u);
    }
    for (uint32_t word = 0u; word < CHACHA_WORDS; word++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = set->stream + (word << 2),
                   .val = set->round[word] + set->state[word], .width = MMGR_ENDIAN_32);
    }
}

// RFC 8439 sec 2.3, the state: the four constants, the eight words of the key, the counter and the nonce.
embed_bool idemip_chacha20_key(uint8_t *work, const uint8_t *key, const uint8_t *nonce, size_t nonce_len)
{
    static const uint32_t constant[CHACHA_KEY_AT] = {0x61707865u, 0x3320646Eu, 0x79622D32u, 0x6B206574u};
    ChachaWork *const set = CHACHA_WORK(work);
    if (nonce_len != IDEMIP_CHACHA20_NONCE_LEN && nonce_len != IDEMIP_CHACHA20_NONCE64_LEN)
    {
        return EMBED_FALSE;
    }
    for (uint32_t word = 0u; word < CHACHA_KEY_AT; word++)
    {
        set->state[word] = constant[word];
    }
    for (uint32_t word = 0u; word < (IDEMIP_CHACHA20_KEY_LEN >> 2); word++)
    {
        set->state[CHACHA_KEY_AT + word] = chacha_rd(key + (word << 2));
    }
    // Explicit cast narrows the length, which is 12 or 8.
    set->nonce_len = (uint32_t)nonce_len;
    // The nonce is at the end of the state, and the counter has the words in front of it.
    for (uint32_t word = 0u; word < (set->nonce_len >> 2); word++)
    {
        set->state[(CHACHA_WORDS - (set->nonce_len >> 2)) + word] = chacha_rd(nonce + (word << 2));
    }
    return EMBED_TRUE;
}

// RFC 8439 sec 2.4. The counter goes up by one for each block, and the last block uses the first octets of its key
// stream.
embed_bool idemip_chacha20_crypt(uint8_t *work, uint64_t counter, const uint8_t *in, uint8_t *out, size_t len)
{
    ChachaWork *const set = CHACHA_WORK(work);
    const uint64_t blocks = ((uint64_t)len / IDEMIP_CHACHA20_BLOCK) + (((len % IDEMIP_CHACHA20_BLOCK) != 0u) ? 1u : 0u);
    const embed_bool narrow = (embed_bool)(set->nonce_len == IDEMIP_CHACHA20_NONCE_LEN);
    // The largest number of blocks in front of the wrap of a counter of 32 bits is 2^32 less the counter.
    if (narrow && (counter > 0xFFFFFFFFu || blocks > (0x100000000u - counter)))
    {
        return EMBED_FALSE;
    }
    uint64_t count = counter;
    const uint8_t *from = in;
    uint8_t *to = out;
    size_t left = len;
    while (left != 0u)
    {
        const size_t now = (left < IDEMIP_CHACHA20_BLOCK) ? left : IDEMIP_CHACHA20_BLOCK;
        // Explicit casts give each half of the counter to its word.
        set->state[CHACHA_COUNT_AT] = (uint32_t)(count & 0xFFFFFFFFu);
        if (!narrow)
        {
            set->state[CHACHA_COUNT_AT + 1u] = (uint32_t)(count >> 32);
        }
        chacha_block(set);
        for (size_t at = 0u; at < now; at++)
        {
            // Explicit cast narrows the promoted result back to its octet.
            to[at] = (uint8_t)(from[at] ^ set->stream[at]);
        }
        from += now;
        to += now;
        left -= now;
        count++;
    }
    return EMBED_TRUE;
}

void idemip_chacha20_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_CHACHA20_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_CHACHA20_POLY1305
