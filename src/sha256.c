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

// FIPS 180-4 sec 5.3.3: "For SHA-256, the initial hash value, H(0), shall consist of the following eight 32-bit words".
static const uint32_t sha256_h0[IDEMIP_SHA256_WORDS] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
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
static void sha256_block(uint8_t *work, const uint8_t *blk)
{
    uint32_t *const h = SHA256_STATE(work);
    uint32_t *const sched = SHA256_SCHED(work);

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

// Whole blocks compress where they lie. The tail goes into the padded block: what is left, the 0x80
// mark, zeros, and the message length in bits as the last eight octets (FIPS 180-4 sec 5.1.1). A tail
// that leaves no room for the length takes a block of its own.
//
// FIPS 180-4 sec 6.2.1 steps 1 and 2, with the blocks of sec 5.2.1. Sec 5.3: "Before hash computation begins for each
// of the secure hash algorithms, the initial hash value, H(0), must be set." Sec 5.2: "The message and its padding must
// be parsed into N m-bit blocks." Sec 5.1.1: "The length of the padded message should now be a multiple of 512 bits."
void idemip_sha256_digest(uint8_t *work, const uint8_t *msg, size_t len)
{
    uint8_t *const pad = SHA256_PAD(work);
    const uint8_t *at = msg;
    size_t left = len;

    EMBED_CALL(proxim.read, ProximusCfg, .dst = SHA256_STATE(work), .at = sha256_h0, .size = sizeof sha256_h0);

    while (left >= IDEMIP_SHA256_BLOCK)
    {
        sha256_block(work, at);
        at += IDEMIP_SHA256_BLOCK;
        left -= IDEMIP_SHA256_BLOCK;
    }

    mmgr_buf_zero(pad, IDEMIP_SHA256_BLOCK);
    if (left != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = pad, .at = at, .size = left);
    }
    pad[left] = 0x80u;
    if (left >= SHA256_LEN_OFF)
    {
        sha256_block(work, pad);
        mmgr_buf_zero(pad, IDEMIP_SHA256_BLOCK);
    }

    const uint64_t bits = (uint64_t)len << 3u;
    // Explicit cast narrows each half of the 64-bit length, which the shift and the mask hold to 32 bits.
    idemip_wr32(pad + SHA256_LEN_OFF, (uint32_t)(bits >> 32u));
    idemip_wr32(pad + SHA256_LEN_OFF + 4u, (uint32_t)(bits & 0xFFFFFFFFu));
    sha256_block(work, pad);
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

EMBED_END_DECLS
