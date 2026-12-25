// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha256.c
 * @brief FIPS 180-4 SHA-256 in the caller's working set.
 *
 * The working set carves into the eight running hash words of FIPS 180-4 sec 5.3.3, the sixteen-word
 * message schedule window of sec 6.2.2, and the padded last block of sec 5.1.1. No array here has
 * automatic storage duration, so all three are regions of the caller's bytes.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/sha256.h"

#include "src/sha_engine.h" // the block compression of an accelerator

EMBED_BEGIN_DECLS

#define SHA256_WINDOW 16u                                        ///< the schedule words a round reaches back over
#define SHA256_LEN_OFF (IDEMIP_SHA256_BLOCK - 8u)                ///< where the 64-bit length sits, sec 5.1.1
#define SHA256_ROUNDS 64u                                        ///< the rounds of sec 6.2.2 step 3
#define SHA256_OFF_STATE 0u                                      ///< the eight hash words
#define SHA256_OFF_SCHED (IDEMIP_SHA256_WORDS * 4u)              ///< the schedule window
#define SHA256_OFF_PAD (SHA256_OFF_SCHED + (SHA256_WINDOW * 4u)) ///< the padded last block

EMBED_STATIC_ASSERT(SHA256_OFF_PAD + IDEMIP_SHA256_BLOCK == IDEMIP_SHA256_WORK_BYTES,
                    "IDEMIP_SHA256_WORK_BYTES must span the words, the schedule window and the padded block");
EMBED_STATIC_ASSERT((SHA256_WINDOW & (SHA256_WINDOW - 1u)) == 0u,
                    "the schedule window must be a power of two: a round reaches it with a mask");

#define SHA256_STATE(w) ((uint32_t *)(void *)((w) + SHA256_OFF_STATE))
#define SHA256_SCHED(w) ((uint32_t *)(void *)((w) + SHA256_OFF_SCHED))
#define SHA256_PAD(w) ((w) + SHA256_OFF_PAD)

// What a message in parts keeps between calls, behind the working set of the digest entry.
typedef struct
{
    embed_stored_u64 total;              ///< octets taken so far
    uint32_t state[IDEMIP_SHA256_WORDS]; ///< the running hash words
    uint8_t block[IDEMIP_SHA256_BLOCK];  ///< the block in progress
} Sha256Stream;
EMBED_STATIC_ASSERT(IDEMIP_SHA256_WORK_BYTES + sizeof(Sha256Stream) == IDEMIP_SHA256_STREAM_BYTES,
                    "IDEMIP_SHA256_STREAM_BYTES must span the working set, the count, the words and the block");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_WORK_BYTES % _Alignof(Sha256Stream) == 0u,
                    "the stream must start on the alignment of its count");

#define SHA256_STREAM(w) ((Sha256Stream *)(void *)((w) + IDEMIP_SHA256_WORK_BYTES))

#if IDEMIP_SHA_ENGINE

// Compress one 512-bit block into the hash words at @p state, FIPS 180-4 sec 6.2.2, by the accelerator. It keeps
// its own schedule, and thus the window at @p sched has no use here.
static void sha256_block(uint32_t *state, uint32_t *sched, const uint8_t *blk)
{
    (void)sched;
    idemip_sha_engine.block256(state, blk);
}

#else // the software rounds

// FIPS 180-4 sec 4.2.2, the sixty-four K constants.
static const uint32_t sha256_k[SHA256_ROUNDS] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static uint32_t sha256_rotr(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

// The six functions of FIPS 180-4 sec 4.1.2 the rounds are built from.
static uint32_t sha256_ch(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & y) ^ (~x & z);
}
static uint32_t sha256_maj(uint32_t x, uint32_t y, uint32_t z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}
static uint32_t sha256_bsig0(uint32_t x)
{
    return sha256_rotr(x, 2u) ^ sha256_rotr(x, 13u) ^ sha256_rotr(x, 22u);
}
static uint32_t sha256_bsig1(uint32_t x)
{
    return sha256_rotr(x, 6u) ^ sha256_rotr(x, 11u) ^ sha256_rotr(x, 25u);
}
static uint32_t sha256_ssig0(uint32_t x)
{
    return sha256_rotr(x, 7u) ^ sha256_rotr(x, 18u) ^ (x >> 3u);
}
static uint32_t sha256_ssig1(uint32_t x)
{
    return sha256_rotr(x, 17u) ^ sha256_rotr(x, 19u) ^ (x >> 10u);
}

// Compress one 512-bit block into the running hash words, FIPS 180-4 sec 6.2.2 steps 1 to 4. The schedule keeps
// sixteen words and not sixty-four: round r reads W[r], and the four places it needs are r-16, r-15,
// r-7 and r-2, all inside a sixteen-wide window. So the slot that round r writes still holds W[r-16]
// when it reads the other three. The window is a power of two, so a mask reaches a place.
static void sha256_block(uint32_t *h, uint32_t *sched, const uint8_t *blk)
{
    for (uint32_t i = 0u; i < SHA256_WINDOW; i++)
    {
        sched[i] = idemip_rd32(blk + (i << 2));
    }

    uint32_t a = h[0];
    uint32_t b = h[1];
    uint32_t c = h[2];
    uint32_t d = h[3];
    uint32_t e = h[4];
    uint32_t f = h[5];
    uint32_t g = h[6];
    uint32_t hh = h[7];

    for (uint32_t r = 0u; r < SHA256_ROUNDS; r++)
    {
        const uint32_t j = r & (SHA256_WINDOW - 1u);
        if (r >= SHA256_WINDOW)
        {
            sched[j] += sha256_ssig0(sched[(j + 1u) & (SHA256_WINDOW - 1u)]) + sched[(j + 9u) & (SHA256_WINDOW - 1u)] +
                        sha256_ssig1(sched[(j + 14u) & (SHA256_WINDOW - 1u)]);
        }
        const uint32_t t1 = hh + sha256_bsig1(e) + sha256_ch(e, f, g) + sha256_k[r] + sched[j];
        const uint32_t t2 = sha256_bsig0(a) + sha256_maj(a, b, c);
        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

#endif // IDEMIP_SHA_ENGINE

// FIPS 180-4 sec 5.3.3, H(0).
static const uint32_t sha256_h0[IDEMIP_SHA256_WORDS] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

// FIPS 180-4 sec 5.3.2, H(0) of SHA-224.
static const uint32_t sha224_h0[IDEMIP_SHA256_WORDS] = {
    0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u, 0xffc00b31u, 0x68581511u, 0x64f98fa7u, 0xbefa4fa4u,
};

// Compress each whole block at @p msg into @p state, where it lies. The return is the count of octets in those
// blocks.
static size_t sha256_whole(uint8_t *work, uint32_t *state, const uint8_t *msg, size_t len)
{
    size_t done = 0u;
    while (len - done >= IDEMIP_SHA256_BLOCK)
    {
        sha256_block(state, SHA256_SCHED(work), msg + done);
        done += IDEMIP_SHA256_BLOCK;
    }
    return done;
}

// Close the hash words of the working set. The tail goes into the padded block: the @p left octets at @p tail,
// the 0x80 mark, zeros, and the length of the message in bits as the last eight octets (FIPS 180-4 sec 5.1.1).
// A tail that leaves no room for the length takes a block of its own.
static void sha256_close(uint8_t *work, const uint8_t *tail, size_t left, uint64_t total)
{
    uint8_t *const pad = SHA256_PAD(work);

    mmgr_buf_zero(pad, IDEMIP_SHA256_BLOCK);
    if (left != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = pad, .at = tail, .size = left);
    }
    pad[left] = 0x80u;
    if (left >= SHA256_LEN_OFF)
    {
        sha256_block(SHA256_STATE(work), SHA256_SCHED(work), pad);
        mmgr_buf_zero(pad, IDEMIP_SHA256_BLOCK);
    }

    const uint64_t bits = total << 3u;
    // Explicit cast narrows each half of the 64-bit length, which the shift and the mask hold to 32 bits.
    idemip_wr32(pad + SHA256_LEN_OFF, (uint32_t)(bits >> 32u));
    idemip_wr32(pad + SHA256_LEN_OFF + 4u, (uint32_t)(bits & 0xFFFFFFFFu));
    sha256_block(SHA256_STATE(work), SHA256_SCHED(work), pad);
}

// The digest of a message in one part, FIPS 180-4 sec 6.2.
void idemip_sha256_digest(uint8_t *work, const uint8_t *msg, size_t len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = SHA256_STATE(work), .at = sha256_h0, .size = sizeof sha256_h0);
    const size_t done = sha256_whole(work, SHA256_STATE(work), msg, len);
    sha256_close(work, msg + done, len - done, len);
}

// An index past H(7) names no word of the digest, so it reads zero.
uint32_t idemip_sha256_word(const uint8_t *work, uint8_t index)
{
    if (index >= IDEMIP_SHA256_WORDS)
    {
        return 0u;
    }
    return ((const uint32_t *)(const void *)(work + SHA256_OFF_STATE))[index];
}

void idemip_sha256_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_SHA256_WORK_BYTES);
}

// The octets of the message so far.
static uint64_t sha256_total(const Sha256Stream *stream)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &stream->total);
}

static void sha256_total_set(Sha256Stream *stream, uint64_t total)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &stream->total, .count = total);
}

// Start a stream from the hash words at @p seed.
static void sha256_seed(uint8_t *work, const uint32_t *seed)
{
    Sha256Stream *const stream = SHA256_STREAM(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = stream->state, .at = seed, .size = sizeof stream->state);
    sha256_total_set(stream, 0u);
}

// FIPS 180-4 sec 6.2.1.
void idemip_sha256_begin(uint8_t *work)
{
    sha256_seed(work, sha256_h0);
}

// FIPS 180-4 sec 6.3: SHA-224 is SHA-256 with the hash words of sec 5.3.2 and the first 224 bits of the digest.
void idemip_sha256_begin224(uint8_t *work)
{
    sha256_seed(work, sha224_h0);
}

// The octets fill the block in progress first. Then each whole block compresses where it lies, and the tail
// starts the next block.
void idemip_sha256_take(uint8_t *work, const uint8_t *msg, size_t len)
{
    Sha256Stream *const stream = SHA256_STREAM(work);
    const uint64_t total = sha256_total(stream);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    const size_t used = (size_t)(total & (IDEMIP_SHA256_BLOCK - 1u));
    const uint8_t *at = msg;
    size_t left = len;
    sha256_total_set(stream, total + len);
    if (used != 0u)
    {
        const size_t room = IDEMIP_SHA256_BLOCK - used;
        if (left < room)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = stream->block + used, .src = at, .bytes = left);
            return;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = stream->block + used, .at = at, .size = room);
        sha256_block(stream->state, SHA256_SCHED(work), stream->block);
        at += room;
        left -= room;
    }
    const size_t done = sha256_whole(work, stream->state, at, left);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = stream->block, .src = at + done, .bytes = left - done);
}

// The padded blocks compress into a copy of the hash words. Thus the running hash takes more octets after this.
// The padded block has no use after its compression, and the digest goes there.
const uint8_t *idemip_sha256_finish(uint8_t *work)
{
    const Sha256Stream *const stream = SHA256_STREAM(work);
    uint32_t *const state = SHA256_STATE(work);
    uint8_t *const out = SHA256_PAD(work);
    const uint64_t total = sha256_total(stream);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = state, .at = stream->state, .size = sizeof stream->state);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    sha256_close(work, stream->block, (size_t)(total & (IDEMIP_SHA256_BLOCK - 1u)), total);
    for (size_t word = 0u; word < IDEMIP_SHA256_WORDS; word++)
    {
        idemip_wr32(out + (word << 2), state[word]);
    }
    return out;
}

void idemip_sha256_stream_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_SHA256_STREAM_BYTES);
}

EMBED_END_DECLS
