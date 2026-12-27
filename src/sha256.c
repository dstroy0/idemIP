// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha256.c
 * @brief FIPS 180-4 SHA-256 in the caller's working set.
 *
 * The working set carves into the eight running hash words of FIPS 180-4 sec 5.3.3 and the padded last block of
 * sec 5.1.1. No array here has automatic storage duration, so both are regions of the caller's bytes.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/sha256.h"

#include "src/crypto/mix.h"
#include "src/sha_engine.h" // the block compression of an accelerator

EMBED_BEGIN_DECLS

#define SHA256_LEN_OFF (IDEMIP_SHA256_BLOCK - 8u) ///< where the 64-bit length sits, sec 5.1.1
#define SHA256_ROUNDS 64u                         ///< the rounds of sec 6.2.2 step 3
#define SHA256_OFF_STATE 0u                       ///< the eight hash words
#define SHA256_OFF_PAD (IDEMIP_SHA256_WORDS * 4u) ///< the padded last block
#define SHA256_IPAD 0x36u                         ///< RFC 2104 sec 2, "ipad = the byte 0x36 repeated B times"
#define SHA256_OPAD 0x5Cu                         ///< RFC 2104 sec 2, "opad = the byte 0x5C repeated B times"

EMBED_STATIC_ASSERT(SHA256_OFF_PAD + IDEMIP_SHA256_BLOCK == IDEMIP_SHA256_WORK_BYTES,
                    "IDEMIP_SHA256_WORK_BYTES must span the words and the padded block");

#define SHA256_STATE(w) ((embed_u32 *)(void *)((w) + SHA256_OFF_STATE))
#define SHA256_PAD(w) ((w) + SHA256_OFF_PAD)

// What a message in parts keeps between calls, behind the working set of the digest entry.
typedef struct
{
    embed_stored_u64 total;               ///< octets taken so far
    embed_u32 state[IDEMIP_SHA256_WORDS]; ///< the running hash words
    embed_u32 outer[IDEMIP_SHA256_WORDS]; ///< the hash words behind the block K XOR opad of an HMAC
    embed_u8 block[IDEMIP_SHA256_BLOCK];  ///< the block in progress
} Sha256Stream;
EMBED_STATIC_ASSERT(
    IDEMIP_SHA256_WORK_BYTES + EMBED_SIZEOF(Sha256Stream) == IDEMIP_SHA256_STREAM_BYTES,
    "IDEMIP_SHA256_STREAM_BYTES must span the working set, the count, the two sets of words and the block");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_WORK_BYTES % _Alignof(Sha256Stream) == 0u,
                    "the stream must start on the alignment of its count");

#define SHA256_STREAM(w) ((Sha256Stream *)(void *)((w) + IDEMIP_SHA256_WORK_BYTES))

#if IDEMIP_SHA_ENGINE

// Compress @p blocks blocks of 512 bits into the hash words at @p state, FIPS 180-4 sec 6.2.2, by the accelerator.
static void sha256_run(embed_u32 *state, const embed_u8 *blk, embed_word blocks)
{
    idemip_sha_engine.block256(state, blk, blocks);
}

static void sha256_block(embed_u32 *state, const embed_u8 *blk)
{
    sha256_run(state, blk, 1u);
}

#else // the software rounds

// FIPS 180-4 sec 4.2.2, the sixty-four K constants.
static const embed_u32 sha256_k[SHA256_ROUNDS] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static embed_u32 sha256_rotr(embed_u32 x, embed_u32 n)
{
    return (x >> n) | (x << (32u - n));
}

// The six FIPS 180-4 sec 4.1.2 functions that the rounds use.
static embed_u32 sha256_ch(embed_u32 x, embed_u32 y, embed_u32 z)
{
    return (x & y) ^ (~x & z);
}
static embed_u32 sha256_maj(embed_u32 x, embed_u32 y, embed_u32 z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}
static embed_u32 sha256_bsig0(embed_u32 x)
{
    return sha256_rotr(x, 2U) ^ sha256_rotr(x, 13U) ^ sha256_rotr(x, 22U);
}
static embed_u32 sha256_bsig1(embed_u32 x)
{
    return sha256_rotr(x, 6U) ^ sha256_rotr(x, 11U) ^ sha256_rotr(x, 25U);
}
static embed_u32 sha256_ssig0(embed_u32 x)
{
    return sha256_rotr(x, 7U) ^ sha256_rotr(x, 18U) ^ (x >> 3U);
}
static embed_u32 sha256_ssig1(embed_u32 x)
{
    return sha256_rotr(x, 17U) ^ sha256_rotr(x, 19U) ^ (x >> 10U);
}

// Compress one 512-bit block into the hash words at @p h, FIPS 180-4 sec 6.2.2 steps 1 to 4. The block is whole: the
// caller does the padding and the length.
//
// The eight hash words and the sixteen words of the schedule are shift registers. A round moves the hash words one
// place and takes one word of the schedule. After sixteen rounds each register is at its first place again. Thus
// the loop does sixteen rounds in one pass, and no word moves.
static void sha256_block(embed_u32 *h, const embed_u8 *blk)
{
    // Explicit cast narrows the read to its width.
    embed_u32 m0 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m1 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 4, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m2 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 8, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m3 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 12, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m4 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 16, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m5 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 20, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m6 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 24, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m7 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 28, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m8 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 32, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m9 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 36, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m10 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 40, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m11 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 44, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m12 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 48, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m13 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 52, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m14 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 56, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    embed_u32 m15 = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 60, .width = MMGR_ENDIAN_32);

    embed_u32 v0 = h[0];
    embed_u32 v1 = h[1];
    embed_u32 v2 = h[2];
    embed_u32 v3 = h[3];
    embed_u32 v4 = h[4];
    embed_u32 v5 = h[5];
    embed_u32 v6 = h[6];
    embed_u32 v7 = h[7];

    // Four passes of sixteen rounds. A round writes two hash words: h becomes the next a, and d becomes the next e.
    // No round reads the schedule that the last pass makes.
    const embed_u32 *k = sha256_k;
    for (embed_u32 pass = 0u; pass < 4u; pass++)
    {
        embed_u32 t1_00 = v7 + sha256_bsig1(v4) + sha256_ch(v4, v5, v6) + k[0] + m0;
        embed_u32 t2_00 = sha256_bsig0(v0) + sha256_maj(v0, v1, v2);
        v3 += t1_00;
        v7 = t1_00 + t2_00;

        embed_u32 t1_01 = v6 + sha256_bsig1(v3) + sha256_ch(v3, v4, v5) + k[1] + m1;
        embed_u32 t2_01 = sha256_bsig0(v7) + sha256_maj(v7, v0, v1);
        v2 += t1_01;
        v6 = t1_01 + t2_01;

        embed_u32 t1_02 = v5 + sha256_bsig1(v2) + sha256_ch(v2, v3, v4) + k[2] + m2;
        embed_u32 t2_02 = sha256_bsig0(v6) + sha256_maj(v6, v7, v0);
        v1 += t1_02;
        v5 = t1_02 + t2_02;

        embed_u32 t1_03 = v4 + sha256_bsig1(v1) + sha256_ch(v1, v2, v3) + k[3] + m3;
        embed_u32 t2_03 = sha256_bsig0(v5) + sha256_maj(v5, v6, v7);
        v0 += t1_03;
        v4 = t1_03 + t2_03;

        embed_u32 t1_04 = v3 + sha256_bsig1(v0) + sha256_ch(v0, v1, v2) + k[4] + m4;
        embed_u32 t2_04 = sha256_bsig0(v4) + sha256_maj(v4, v5, v6);
        v7 += t1_04;
        v3 = t1_04 + t2_04;

        embed_u32 t1_05 = v2 + sha256_bsig1(v7) + sha256_ch(v7, v0, v1) + k[5] + m5;
        embed_u32 t2_05 = sha256_bsig0(v3) + sha256_maj(v3, v4, v5);
        v6 += t1_05;
        v2 = t1_05 + t2_05;

        embed_u32 t1_06 = v1 + sha256_bsig1(v6) + sha256_ch(v6, v7, v0) + k[6] + m6;
        embed_u32 t2_06 = sha256_bsig0(v2) + sha256_maj(v2, v3, v4);
        v5 += t1_06;
        v1 = t1_06 + t2_06;

        embed_u32 t1_07 = v0 + sha256_bsig1(v5) + sha256_ch(v5, v6, v7) + k[7] + m7;
        embed_u32 t2_07 = sha256_bsig0(v1) + sha256_maj(v1, v2, v3);
        v4 += t1_07;
        v0 = t1_07 + t2_07;

        embed_u32 t1_08 = v7 + sha256_bsig1(v4) + sha256_ch(v4, v5, v6) + k[8] + m8;
        embed_u32 t2_08 = sha256_bsig0(v0) + sha256_maj(v0, v1, v2);
        v3 += t1_08;
        v7 = t1_08 + t2_08;

        embed_u32 t1_09 = v6 + sha256_bsig1(v3) + sha256_ch(v3, v4, v5) + k[9] + m9;
        embed_u32 t2_09 = sha256_bsig0(v7) + sha256_maj(v7, v0, v1);
        v2 += t1_09;
        v6 = t1_09 + t2_09;

        embed_u32 t1_10 = v5 + sha256_bsig1(v2) + sha256_ch(v2, v3, v4) + k[10] + m10;
        embed_u32 t2_10 = sha256_bsig0(v6) + sha256_maj(v6, v7, v0);
        v1 += t1_10;
        v5 = t1_10 + t2_10;

        embed_u32 t1_11 = v4 + sha256_bsig1(v1) + sha256_ch(v1, v2, v3) + k[11] + m11;
        embed_u32 t2_11 = sha256_bsig0(v5) + sha256_maj(v5, v6, v7);
        v0 += t1_11;
        v4 = t1_11 + t2_11;

        embed_u32 t1_12 = v3 + sha256_bsig1(v0) + sha256_ch(v0, v1, v2) + k[12] + m12;
        embed_u32 t2_12 = sha256_bsig0(v4) + sha256_maj(v4, v5, v6);
        v7 += t1_12;
        v3 = t1_12 + t2_12;

        embed_u32 t1_13 = v2 + sha256_bsig1(v7) + sha256_ch(v7, v0, v1) + k[13] + m13;
        embed_u32 t2_13 = sha256_bsig0(v3) + sha256_maj(v3, v4, v5);
        v6 += t1_13;
        v2 = t1_13 + t2_13;

        embed_u32 t1_14 = v1 + sha256_bsig1(v6) + sha256_ch(v6, v7, v0) + k[14] + m14;
        embed_u32 t2_14 = sha256_bsig0(v2) + sha256_maj(v2, v3, v4);
        v5 += t1_14;
        v1 = t1_14 + t2_14;

        embed_u32 t1_15 = v0 + sha256_bsig1(v5) + sha256_ch(v5, v6, v7) + k[15] + m15;
        embed_u32 t2_15 = sha256_bsig0(v1) + sha256_maj(v1, v2, v3);
        v4 += t1_15;
        v0 = t1_15 + t2_15;

        k += 16;

        // W[i] = W[i-16] + sigma0(W[i-15]) + W[i-7] + sigma1(W[i-2]). The word that takes W[i] has W[i-16]
        // until then, and the other three are in the same sixteen words.
        m0 += sha256_ssig0(m1) + m9 + sha256_ssig1(m14);
        m1 += sha256_ssig0(m2) + m10 + sha256_ssig1(m15);
        m2 += sha256_ssig0(m3) + m11 + sha256_ssig1(m0);
        m3 += sha256_ssig0(m4) + m12 + sha256_ssig1(m1);
        m4 += sha256_ssig0(m5) + m13 + sha256_ssig1(m2);
        m5 += sha256_ssig0(m6) + m14 + sha256_ssig1(m3);
        m6 += sha256_ssig0(m7) + m15 + sha256_ssig1(m4);
        m7 += sha256_ssig0(m8) + m0 + sha256_ssig1(m5);
        m8 += sha256_ssig0(m9) + m1 + sha256_ssig1(m6);
        m9 += sha256_ssig0(m10) + m2 + sha256_ssig1(m7);
        m10 += sha256_ssig0(m11) + m3 + sha256_ssig1(m8);
        m11 += sha256_ssig0(m12) + m4 + sha256_ssig1(m9);
        m12 += sha256_ssig0(m13) + m5 + sha256_ssig1(m10);
        m13 += sha256_ssig0(m14) + m6 + sha256_ssig1(m11);
        m14 += sha256_ssig0(m15) + m7 + sha256_ssig1(m12);
        m15 += sha256_ssig0(m0) + m8 + sha256_ssig1(m13);
    }

    // Step 4. After 64 rounds v0 to v7 are a to h again.
    h[0] += v0;
    h[1] += v1;
    h[2] += v2;
    h[3] += v3;
    h[4] += v4;
    h[5] += v5;
    h[6] += v6;
    h[7] += v7;
}

// Compress @p blocks blocks at @p blk, one behind the other.
static void sha256_run(embed_u32 *h, const embed_u8 *blk, embed_word blocks)
{
    for (embed_word block = 0u; block < blocks; block++)
    {
        sha256_block(h, blk + (block * IDEMIP_SHA256_BLOCK));
    }
}

#endif // IDEMIP_SHA_ENGINE

// FIPS 180-4 sec 5.3.3: "For SHA-256, the initial hash value, H(0), shall consist of the following eight 32-bit
// words".
static const embed_u32 sha256_h0[IDEMIP_SHA256_WORDS] = {
    0x6a09e667u, 0xbb67ae85u, 0x3c6ef372u, 0xa54ff53au, 0x510e527fu, 0x9b05688cu, 0x1f83d9abu, 0x5be0cd19u,
};

// FIPS 180-4 sec 5.3.2: "For SHA-224, the initial hash value, H(0), shall consist of the following eight 32-bit
// words".
static const embed_u32 sha224_h0[IDEMIP_SHA256_WORDS] = {
    0xc1059ed8u, 0x367cd507u, 0x3070dd17u, 0xf70e5939u, 0xffc00b31u, 0x68581511u, 0x64f98fa7u, 0xbefa4fa4u,
};

// Compress each whole block at @p msg into @p state, where it lies. The return is the count of octets in those
// blocks.
static embed_word sha256_whole(embed_u32 *state, const embed_u8 *msg, embed_word len)
{
    const embed_word blocks = len / IDEMIP_SHA256_BLOCK;
    if (blocks != 0u)
    {
        sha256_run(state, msg, blocks);
    }
    return blocks * IDEMIP_SHA256_BLOCK;
}

// FIPS 180-4 sec 5.1.1: "The length of the padded message should now be a multiple of 512 bits."
//
// Close the hash words of the working set. The tail goes into the padded block: the @p left octets at @p tail,
// the 0x80 mark, zeros, and the length of the message in bits as the last eight octets (FIPS 180-4 sec 5.1.1).
// A tail that leaves no room for the length takes a block of its own.
static void sha256_close(embed_u8 *work, const embed_u8 *tail, embed_word left, embed_u64 total)
{
    embed_u8 *const pad = SHA256_PAD(work);

    mmgr_buf_zero(pad, IDEMIP_SHA256_BLOCK);
    if (left != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = pad, .at = tail, .size = left);
    }
    pad[left] = 0x80u;
    if (left >= SHA256_LEN_OFF)
    {
        sha256_block(SHA256_STATE(work), pad);
        mmgr_buf_zero(pad, IDEMIP_SHA256_BLOCK);
    }

    const embed_u64 bits = total << 3u;
    // Explicit cast narrows each half of the 64-bit length, which the shift and the mask hold to 32 bits.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = pad + SHA256_LEN_OFF, .val = (embed_u32)(bits >> 32u),
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = pad + SHA256_LEN_OFF + 4u, .val = (embed_u32)(bits & 0xFFFFFFFFu),
               .width = MMGR_ENDIAN_32);
    sha256_block(SHA256_STATE(work), pad);
}

// The digest of a message in one part: FIPS 180-4 sec 6.2.1 steps 1 and 2, with the blocks of sec 5.2.1. Sec 5.3:
// "Before hash computation begins for each of the secure hash algorithms, the initial hash value, H(0), must be set."
// Sec 5.2: "The message and its padding must be parsed into N m-bit blocks."
void idemip_sha256_digest(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = SHA256_STATE(work), .at = sha256_h0, .size = EMBED_SIZEOF(sha256_h0));
    const embed_word done = sha256_whole(SHA256_STATE(work), msg, len);
    sha256_close(work, msg + done, len - done, len);
}

// An index past H(7) names no word of the digest, so it reads zero.
embed_u32 idemip_sha256_word(const embed_u8 *work, embed_u8 index)
{
    if (index >= IDEMIP_SHA256_WORDS)
    {
        return 0u;
    }
    return ((const embed_u32 *)(const void *)(work + SHA256_OFF_STATE))[index];
}

// The hash words in the order of the wire, at the start of the padded block. The block has no use after its
// compression.
static const embed_u8 *sha256_give(embed_u8 *work)
{
    const embed_u32 *const state = SHA256_STATE(work);
    embed_u8 *const out = SHA256_PAD(work);
    for (embed_word word = 0u; word < IDEMIP_SHA256_WORDS; word++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + (word << 2), .val = state[word],
                   .width = MMGR_ENDIAN_32);
    }
    return out;
}

// The octets of the message so far.
static embed_u64 sha256_total(const Sha256Stream *stream)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &stream->total);
}

static void sha256_total_set(Sha256Stream *stream, embed_u64 total)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &stream->total, .count = total);
}

// Start a stream from the hash words at @p seed.
static void sha256_seed(embed_u8 *work, const embed_u32 *seed)
{
    Sha256Stream *const stream = SHA256_STREAM(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = stream->state, .at = seed, .size = EMBED_SIZEOF(stream->state));
    sha256_total_set(stream, 0u);
}

// FIPS 180-4 sec 6.2.1 step 1. Sec 5.3: "Before hash computation begins for each of the secure hash algorithms, the
// initial hash value, H(0), must be set."
void idemip_sha256_begin(embed_u8 *work)
{
    sha256_seed(work, sha256_h0);
}

// FIPS 180-4 sec 6.3 steps 1 and 2: "The initial hash value, H(0), shall be set as specified in Sec. 5.3.2". The
// digest is the first 224 bits.
void idemip_sha256_begin224(embed_u8 *work)
{
    sha256_seed(work, sha224_h0);
}

// FIPS 180-4 sec 5.2.1, the blocks of 512 bits. Sec 5.2: "The message and its padding must be parsed into N m-bit
// blocks."
//
// The octets fill the block in progress first. Then each whole block compresses where it lies, and the tail
// starts the next block.
void idemip_sha256_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    Sha256Stream *const stream = SHA256_STREAM(work);
    const embed_u64 total = sha256_total(stream);
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    const embed_word used = (embed_word)(total & (IDEMIP_SHA256_BLOCK - 1u));
    const embed_u8 *at = msg;
    embed_word left = len;
    sha256_total_set(stream, total + len);
    if (used != 0u)
    {
        const embed_word room = IDEMIP_SHA256_BLOCK - used;
        if (left < room)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = stream->block + used, .src = at, .bytes = left);
            return;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = stream->block + used, .at = at, .size = room);
        sha256_block(stream->state, stream->block);
        at += room;
        left -= room;
    }
    const embed_word done = sha256_whole(stream->state, at, left);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = stream->block, .src = at + done, .bytes = left - done);
}

// The padded blocks compress into a copy of the hash words. Thus the running hash takes more octets after this.
// The padded block has no use after its compression, and the digest goes there.
const embed_u8 *idemip_sha256_finish(embed_u8 *work)
{
    const Sha256Stream *const stream = SHA256_STREAM(work);
    embed_u32 *const state = SHA256_STATE(work);
    const embed_u64 total = sha256_total(stream);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = state, .at = stream->state, .size = EMBED_SIZEOF(stream->state));
    // Explicit cast narrows the count: the mask holds it below the 64 octets of a block.
    sha256_close(work, stream->block, (embed_word)(total & (IDEMIP_SHA256_BLOCK - 1u)), total);
    return sha256_give(work);
}

// Compress the RFC 2104 key block XOR @p pad into the first hash words. The key is in the block, with zeros behind it.
static void sha256_key_block(Sha256Stream *stream, embed_u8 pad)
{
    idemip_mix_octet(stream->block, pad, IDEMIP_SHA256_BLOCK);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = stream->state, .at = sha256_h0, .size = EMBED_SIZEOF(sha256_h0));
    sha256_block(stream->state, stream->block);
}

// FIPS 198-1 sec 1: "HMAC shall use an Approved cryptographic hash function". Sec 3: "When an application uses a K
// longer than B-bytes, then it shall first hash the K using H". RFC 2104 sec 2: "Applications that use keys longer than
// B bytes will first hash the key using H and then use the resultant L byte string as the actual key to HMAC." This
// call takes the outer state, so hmac_finish needs no key.
void idemip_sha256_hmac_begin(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    Sha256Stream *const stream = SHA256_STREAM(work);
    const embed_u8 *from = key;
    embed_word take = len;
    if (len > IDEMIP_SHA256_BLOCK)
    {
        idemip_sha256_begin(work);
        idemip_sha256_take(work, key, len);
        from = idemip_sha256_finish(work);
        take = IDEMIP_SHA256_LEN;
    }
    mmgr_buf_zero(stream->block, IDEMIP_SHA256_BLOCK);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = stream->block, .src = from, .bytes = take);
    sha256_key_block(stream, SHA256_OPAD);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = stream->outer, .at = stream->state,
               .size = EMBED_SIZEOF(stream->outer));
    // The block has K XOR opad, so this value gives K XOR ipad.
    sha256_key_block(stream, SHA256_OPAD ^ SHA256_IPAD);
    sha256_total_set(stream, IDEMIP_SHA256_BLOCK);
}

// FIPS 198-1 sec 5: "leftmost bits of the output of the HMAC function shall be used as the MAC". They are the first
// octets of the value. FIPS 198-1 sec 4: the MAC is H((K0 XOR opad) || H((K0 XOR ipad) || text)). RFC 2104 sec 2: "H(K
// XOR opad, H(K XOR ipad, text))". The digest of the text is at the start of the padded block, and the outer hash takes
// it there. The running hash and the outer state stay. Thus the caller can add more octets and call hmac_finish again.
const embed_u8 *idemip_sha256_hmac_finish(embed_u8 *work)
{
    const Sha256Stream *const stream = SHA256_STREAM(work);
    embed_u32 *const state = SHA256_STATE(work);
    embed_u8 *const pad = SHA256_PAD(work);
    (void)idemip_sha256_finish(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = state, .at = stream->outer, .size = EMBED_SIZEOF(stream->outer));
    mmgr_buf_zero(pad + IDEMIP_SHA256_LEN, IDEMIP_SHA256_BLOCK - IDEMIP_SHA256_LEN);
    pad[IDEMIP_SHA256_LEN] = 0x80u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = pad + SHA256_LEN_OFF + 4u,
               .val = (IDEMIP_SHA256_BLOCK + IDEMIP_SHA256_LEN) << 3u, .width = MMGR_ENDIAN_32);
    sha256_block(state, pad);
    return sha256_give(work);
}

EMBED_END_DECLS
