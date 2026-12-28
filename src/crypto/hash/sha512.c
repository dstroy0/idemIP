// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha512.c
 * @brief FIPS 180-4 SHA-512, SHA-384, SHA-512/224 and SHA-512/256 in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths and the feature gate

#include "src/crypto/hash/sha512.h"

#if IDEMIP_ENABLE_SHA512

#include "endian/endian.h"
#include "src/crypto/mix.h"
#include "src/sha_engine.h" // the block compression of an accelerator

EMBED_BEGIN_DECLS

#define SHA512_WORDS 8u                            ///< the hash words of sec 5.3.5
#define SHA512_ROUNDS 80u                          ///< the rounds of sec 6.4.2 step 3
#define SHA512_IPAD 0x36u                          ///< RFC 2104 sec 2, "ipad = the byte 0x36 repeated B times"
#define SHA512_OPAD 0x5Cu                          ///< RFC 2104 sec 2, "opad = the byte 0x5C repeated B times"
#define SHA512_LEN_OFF (IDEMIP_SHA512_BLOCK - 16u) ///< where the 128-bit length sits, sec 5.1.2

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_stored_u64 total;                ///< octets taken so far
    embed_stored_u64 mac_len;              ///< octets of the digest that the outer hash of an HMAC takes
    embed_stored_u64 state[SHA512_WORDS];  ///< the running hash words
    embed_stored_u64 outer[SHA512_WORDS];  ///< the hash words behind the block K XOR opad of an HMAC
    embed_stored_u64 closed[SHA512_WORDS]; ///< the hash words that finish closes
    embed_u8 block[IDEMIP_SHA512_BLOCK];   ///< the block in progress
    embed_u8 pad[IDEMIP_SHA512_BLOCK];     ///< the padded last block, and then the digest
} Sha512Work;
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(Sha512Work) == IDEMIP_SHA512_WORK_BYTES,
    "IDEMIP_SHA512_WORK_BYTES must span the two counts, the three sets of hash words and the two blocks");

#define SHA512_WORK(w) ((Sha512Work *)(void *)(w))

// The 64-bit number in a stored form. A cell of 32-bit words starts on four octets, and the stored form takes that
// alignment.
static embed_u64 sha512_get(const embed_stored_u64 *stored)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = stored);
}

static void sha512_set(embed_stored_u64 *stored, embed_u64 number)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = stored, .count = number);
}

#if IDEMIP_SHA_ENGINE

// Compress @p blocks blocks of 1024 bits into the hash words at @p state, FIPS 180-4 sec 6.4.2, by the accelerator.
static void sha512_run(embed_stored_u64 *state, const embed_u8 *blk, embed_word blocks)
{
    idemip_sha_engine.block512(state, blk, blocks);
}

static void sha512_block(embed_stored_u64 *state, const embed_u8 *blk)
{
    sha512_run(state, blk, 1u);
}

#else // the software rounds

// FIPS 180-4 sec 4.2.3, the eighty K constants.
static const embed_u64 sha512_k[SHA512_ROUNDS] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL, 0x3956c25bf348b538ULL,
    0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL, 0xd807aa98a3030242ULL, 0x12835b0145706fbeULL,
    0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL, 0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL,
    0xc19bf174cf692694ULL, 0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL, 0x983e5152ee66dfabULL,
    0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL, 0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL,
    0x06ca6351e003826fULL, 0x142929670a0e6e70ULL, 0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL,
    0x53380d139d95b3dfULL, 0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL, 0xd192e819d6ef5218ULL,
    0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL, 0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL,
    0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL, 0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL,
    0x682e6ff3d6b2b8a3ULL, 0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL, 0xca273eceea26619cULL,
    0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL, 0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL,
    0x113f9804bef90daeULL, 0x1b710b35131c471bULL, 0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL,
    0x431d67c49c100d4cULL, 0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

static embed_u64 sha512_rotr(embed_u64 x, embed_u32 n)
{
    return (x >> n) | (x << (64u - n));
}

// The six FIPS 180-4 sec 4.1.3 functions that the rounds use.
static embed_u64 sha512_ch(embed_u64 x, embed_u64 y, embed_u64 z)
{
    return (x & y) ^ (~x & z);
}
static embed_u64 sha512_maj(embed_u64 x, embed_u64 y, embed_u64 z)
{
    return (x & y) ^ (x & z) ^ (y & z);
}
static embed_u64 sha512_bsig0(embed_u64 x)
{
    return sha512_rotr(x, 28u) ^ sha512_rotr(x, 34u) ^ sha512_rotr(x, 39u);
}
static embed_u64 sha512_bsig1(embed_u64 x)
{
    return sha512_rotr(x, 14u) ^ sha512_rotr(x, 18u) ^ sha512_rotr(x, 41u);
}
static embed_u64 sha512_ssig0(embed_u64 x)
{
    return sha512_rotr(x, 1u) ^ sha512_rotr(x, 8u) ^ (x >> 7u);
}
static embed_u64 sha512_ssig1(embed_u64 x)
{
    return sha512_rotr(x, 19u) ^ sha512_rotr(x, 61u) ^ (x >> 6u);
}

// Compress one 1024-bit block into the hash words at @p h, FIPS 180-4 sec 6.4.2 steps 1 to 4. The block is whole: the
// caller does the padding and the length.
//
// The eight hash words and the sixteen words of the schedule are shift registers. A round moves the hash words one
// place and takes one word of the schedule. After sixteen rounds each register is at its first place again. Thus
// the loop does sixteen rounds in one pass, and no word moves.
static void sha512_block(embed_stored_u64 *h, const embed_u8 *blk)
{
    embed_u64 m0 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk, .width = MMGR_ENDIAN_64);
    embed_u64 m1 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 8, .width = MMGR_ENDIAN_64);
    embed_u64 m2 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 16, .width = MMGR_ENDIAN_64);
    embed_u64 m3 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 24, .width = MMGR_ENDIAN_64);
    embed_u64 m4 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 32, .width = MMGR_ENDIAN_64);
    embed_u64 m5 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 40, .width = MMGR_ENDIAN_64);
    embed_u64 m6 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 48, .width = MMGR_ENDIAN_64);
    embed_u64 m7 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 56, .width = MMGR_ENDIAN_64);
    embed_u64 m8 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 64, .width = MMGR_ENDIAN_64);
    embed_u64 m9 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 72, .width = MMGR_ENDIAN_64);
    embed_u64 m10 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 80, .width = MMGR_ENDIAN_64);
    embed_u64 m11 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 88, .width = MMGR_ENDIAN_64);
    embed_u64 m12 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 96, .width = MMGR_ENDIAN_64);
    embed_u64 m13 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 104, .width = MMGR_ENDIAN_64);
    embed_u64 m14 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 112, .width = MMGR_ENDIAN_64);
    embed_u64 m15 = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = blk + 120, .width = MMGR_ENDIAN_64);

    embed_u64 v0 = sha512_get(&h[0]);
    embed_u64 v1 = sha512_get(&h[1]);
    embed_u64 v2 = sha512_get(&h[2]);
    embed_u64 v3 = sha512_get(&h[3]);
    embed_u64 v4 = sha512_get(&h[4]);
    embed_u64 v5 = sha512_get(&h[5]);
    embed_u64 v6 = sha512_get(&h[6]);
    embed_u64 v7 = sha512_get(&h[7]);

    // Five passes of sixteen rounds. A round writes two hash words: h becomes the next a, and d becomes the next e.
    // No round reads the schedule that the last pass makes.
    const embed_u64 *k = sha512_k;
    for (embed_u32 pass = 0u; pass < 5u; pass++)
    {
        embed_u64 t1_00 = v7 + sha512_bsig1(v4) + sha512_ch(v4, v5, v6) + k[0] + m0;
        embed_u64 t2_00 = sha512_bsig0(v0) + sha512_maj(v0, v1, v2);
        v3 += t1_00;
        v7 = t1_00 + t2_00;

        embed_u64 t1_01 = v6 + sha512_bsig1(v3) + sha512_ch(v3, v4, v5) + k[1] + m1;
        embed_u64 t2_01 = sha512_bsig0(v7) + sha512_maj(v7, v0, v1);
        v2 += t1_01;
        v6 = t1_01 + t2_01;

        embed_u64 t1_02 = v5 + sha512_bsig1(v2) + sha512_ch(v2, v3, v4) + k[2] + m2;
        embed_u64 t2_02 = sha512_bsig0(v6) + sha512_maj(v6, v7, v0);
        v1 += t1_02;
        v5 = t1_02 + t2_02;

        embed_u64 t1_03 = v4 + sha512_bsig1(v1) + sha512_ch(v1, v2, v3) + k[3] + m3;
        embed_u64 t2_03 = sha512_bsig0(v5) + sha512_maj(v5, v6, v7);
        v0 += t1_03;
        v4 = t1_03 + t2_03;

        embed_u64 t1_04 = v3 + sha512_bsig1(v0) + sha512_ch(v0, v1, v2) + k[4] + m4;
        embed_u64 t2_04 = sha512_bsig0(v4) + sha512_maj(v4, v5, v6);
        v7 += t1_04;
        v3 = t1_04 + t2_04;

        embed_u64 t1_05 = v2 + sha512_bsig1(v7) + sha512_ch(v7, v0, v1) + k[5] + m5;
        embed_u64 t2_05 = sha512_bsig0(v3) + sha512_maj(v3, v4, v5);
        v6 += t1_05;
        v2 = t1_05 + t2_05;

        embed_u64 t1_06 = v1 + sha512_bsig1(v6) + sha512_ch(v6, v7, v0) + k[6] + m6;
        embed_u64 t2_06 = sha512_bsig0(v2) + sha512_maj(v2, v3, v4);
        v5 += t1_06;
        v1 = t1_06 + t2_06;

        embed_u64 t1_07 = v0 + sha512_bsig1(v5) + sha512_ch(v5, v6, v7) + k[7] + m7;
        embed_u64 t2_07 = sha512_bsig0(v1) + sha512_maj(v1, v2, v3);
        v4 += t1_07;
        v0 = t1_07 + t2_07;

        embed_u64 t1_08 = v7 + sha512_bsig1(v4) + sha512_ch(v4, v5, v6) + k[8] + m8;
        embed_u64 t2_08 = sha512_bsig0(v0) + sha512_maj(v0, v1, v2);
        v3 += t1_08;
        v7 = t1_08 + t2_08;

        embed_u64 t1_09 = v6 + sha512_bsig1(v3) + sha512_ch(v3, v4, v5) + k[9] + m9;
        embed_u64 t2_09 = sha512_bsig0(v7) + sha512_maj(v7, v0, v1);
        v2 += t1_09;
        v6 = t1_09 + t2_09;

        embed_u64 t1_10 = v5 + sha512_bsig1(v2) + sha512_ch(v2, v3, v4) + k[10] + m10;
        embed_u64 t2_10 = sha512_bsig0(v6) + sha512_maj(v6, v7, v0);
        v1 += t1_10;
        v5 = t1_10 + t2_10;

        embed_u64 t1_11 = v4 + sha512_bsig1(v1) + sha512_ch(v1, v2, v3) + k[11] + m11;
        embed_u64 t2_11 = sha512_bsig0(v5) + sha512_maj(v5, v6, v7);
        v0 += t1_11;
        v4 = t1_11 + t2_11;

        embed_u64 t1_12 = v3 + sha512_bsig1(v0) + sha512_ch(v0, v1, v2) + k[12] + m12;
        embed_u64 t2_12 = sha512_bsig0(v4) + sha512_maj(v4, v5, v6);
        v7 += t1_12;
        v3 = t1_12 + t2_12;

        embed_u64 t1_13 = v2 + sha512_bsig1(v7) + sha512_ch(v7, v0, v1) + k[13] + m13;
        embed_u64 t2_13 = sha512_bsig0(v3) + sha512_maj(v3, v4, v5);
        v6 += t1_13;
        v2 = t1_13 + t2_13;

        embed_u64 t1_14 = v1 + sha512_bsig1(v6) + sha512_ch(v6, v7, v0) + k[14] + m14;
        embed_u64 t2_14 = sha512_bsig0(v2) + sha512_maj(v2, v3, v4);
        v5 += t1_14;
        v1 = t1_14 + t2_14;

        embed_u64 t1_15 = v0 + sha512_bsig1(v5) + sha512_ch(v5, v6, v7) + k[15] + m15;
        embed_u64 t2_15 = sha512_bsig0(v1) + sha512_maj(v1, v2, v3);
        v4 += t1_15;
        v0 = t1_15 + t2_15;

        k += 16;

        // W[i] = W[i-16] + sigma0(W[i-15]) + W[i-7] + sigma1(W[i-2]). The word that takes W[i] has W[i-16]
        // until then, and the other three are in the same sixteen words.
        m0 += sha512_ssig0(m1) + m9 + sha512_ssig1(m14);
        m1 += sha512_ssig0(m2) + m10 + sha512_ssig1(m15);
        m2 += sha512_ssig0(m3) + m11 + sha512_ssig1(m0);
        m3 += sha512_ssig0(m4) + m12 + sha512_ssig1(m1);
        m4 += sha512_ssig0(m5) + m13 + sha512_ssig1(m2);
        m5 += sha512_ssig0(m6) + m14 + sha512_ssig1(m3);
        m6 += sha512_ssig0(m7) + m15 + sha512_ssig1(m4);
        m7 += sha512_ssig0(m8) + m0 + sha512_ssig1(m5);
        m8 += sha512_ssig0(m9) + m1 + sha512_ssig1(m6);
        m9 += sha512_ssig0(m10) + m2 + sha512_ssig1(m7);
        m10 += sha512_ssig0(m11) + m3 + sha512_ssig1(m8);
        m11 += sha512_ssig0(m12) + m4 + sha512_ssig1(m9);
        m12 += sha512_ssig0(m13) + m5 + sha512_ssig1(m10);
        m13 += sha512_ssig0(m14) + m6 + sha512_ssig1(m11);
        m14 += sha512_ssig0(m15) + m7 + sha512_ssig1(m12);
        m15 += sha512_ssig0(m0) + m8 + sha512_ssig1(m13);
    }

    // Step 4. After 80 rounds v0 to v7 are a to h again.
    sha512_set(&h[0], sha512_get(&h[0]) + v0);
    sha512_set(&h[1], sha512_get(&h[1]) + v1);
    sha512_set(&h[2], sha512_get(&h[2]) + v2);
    sha512_set(&h[3], sha512_get(&h[3]) + v3);
    sha512_set(&h[4], sha512_get(&h[4]) + v4);
    sha512_set(&h[5], sha512_get(&h[5]) + v5);
    sha512_set(&h[6], sha512_get(&h[6]) + v6);
    sha512_set(&h[7], sha512_get(&h[7]) + v7);
}

// Compress @p blocks blocks at @p blk, one behind the other.
static void sha512_run(embed_stored_u64 *h, const embed_u8 *blk, embed_word blocks)
{
    for (embed_word block = 0u; block < blocks; block++)
    {
        sha512_block(h, blk + (block * IDEMIP_SHA512_BLOCK));
    }
}

#endif // IDEMIP_SHA_ENGINE

// FIPS 180-4 sec 5.3.5: "For SHA-512, the initial hash value, H(0), shall consist of the following eight 64-bit
// words".
static const embed_u64 sha512_h0[SHA512_WORDS] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
    0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

// FIPS 180-4 sec 5.3.4: "For SHA-384, the initial hash value, H(0), shall consist of the following eight 64-bit
// words".
static const embed_u64 sha384_h0[SHA512_WORDS] = {
    0xcbbb9d5dc1059ed8ULL, 0x629a292a367cd507ULL, 0x9159015a3070dd17ULL, 0x152fecd8f70e5939ULL,
    0x67332667ffc00b31ULL, 0x8eb44a8768581511ULL, 0xdb0c2e0d64f98fa7ULL, 0x47b5481dbefa4fa4ULL,
};

// FIPS 180-4 sec 5.3.6: "The initial hash value for SHA-512/t, for a given value of t, shall be generated by the
// SHA-512/t IV Generation Function". The values here are its results, which the document prints. "For SHA-512/224, the
// initial hash value, H(0), shall consist of the following eight 64-bit words".
static const embed_u64 sha512_224_h0[SHA512_WORDS] = {
    0x8c3d37c819544da2ULL, 0x73e1996689dcd4d6ULL, 0x1dfab7ae32ff9c82ULL, 0x679dd514582f9fcfULL,
    0x0f6d2b697bd44da8ULL, 0x77e36f7304c48942ULL, 0x3f9d85a86a1d36c8ULL, 0x1112e6ad91d692a1ULL,
};

// FIPS 180-4 sec 5.3.6: "For SHA-512/256, the initial hash value, H(0), shall consist of the following eight 64-bit
// words".
static const embed_u64 sha512_256_h0[SHA512_WORDS] = {
    0x22312194fc2bf72cULL, 0x9f555fa3c84c64c2ULL, 0x2393b86b6f53b151ULL, 0x963877195940eabdULL,
    0x96283ee2a88effe3ULL, 0xbe5e1e2553863992ULL, 0x2b0199fc2c85b8aaULL, 0x0eb72ddc81c52ca2ULL,
};

// The closed hash words in the order of the wire, at the start of the padded block. The block has no use after its
// compression.
static const embed_u8 *sha512_give(Sha512Work *set)
{
    for (embed_word word = 0u; word < SHA512_WORDS; word++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->pad + (word << 3), .val = sha512_get(&set->closed[word]),
                   .width = MMGR_ENDIAN_64);
    }
    return set->pad;
}

// Start a digest from the hash words at @p seed. The digest has no outer hash, so the length of its MAC is zero.
static void sha512_seed(embed_u8 *work, const embed_u64 *seed)
{
    Sha512Work *const set = SHA512_WORK(work);
    for (embed_word word = 0u; word < SHA512_WORDS; word++)
    {
        sha512_set(&set->state[word], seed[word]);
    }
    sha512_set(&set->total, 0u);
    sha512_set(&set->mac_len, 0u);
}

// FIPS 180-4 sec 6.4.1 step 1. Sec 5.3: "Before hash computation begins for each of the secure hash algorithms, the
// initial hash value, H(0), must be set."
void idemip_sha512_begin(embed_u8 *work)
{
    sha512_seed(work, sha512_h0);
}

// FIPS 180-4 sec 6.5 steps 1 and 2: "The initial hash value, H(0), shall be set as specified in Sec. 5.3.4". The
// digest is the first 384 bits.
void idemip_sha512_begin384(embed_u8 *work)
{
    sha512_seed(work, sha384_h0);
}

// FIPS 180-4 sec 6.6 steps 1 and 2: "The initial hash value, H(0), shall be set as specified in Sec. 5.3.6.1". The
// digest is the first 224 bits.
void idemip_sha512_begin512_224(embed_u8 *work)
{
    sha512_seed(work, sha512_224_h0);
}

// FIPS 180-4 sec 6.7 steps 1 and 2: "The initial hash value, H(0), shall be set as specified in Sec. 5.3.6.2". The
// digest is the first 256 bits.
void idemip_sha512_begin512_256(embed_u8 *work)
{
    sha512_seed(work, sha512_256_h0);
}

// FIPS 180-4 sec 5.2.2, the blocks of 1024 bits. Sec 5.2: "The message and its padding must be parsed into N m-bit
// blocks."
//
// The octets fill the block in progress first. Then each whole block compresses where it lies, and the tail starts
// the next block.
void idemip_sha512_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    Sha512Work *const set = SHA512_WORK(work);
    const embed_u64 total = sha512_get(&set->total);
    // Explicit cast narrows the count: the mask holds it below the 128 octets of a block.
    const embed_word used = (embed_word)(total & (IDEMIP_SHA512_BLOCK - 1u));
    const embed_u8 *at = msg;
    embed_word left = len;
    sha512_set(&set->total, total + len);
    if (used != 0u)
    {
        const embed_word room = IDEMIP_SHA512_BLOCK - used;
        if (left < room)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = set->block + used, .src = at, .bytes = left);
            return;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + used, .at = at, .size = room);
        sha512_block(set->state, set->block);
        at += room;
        left -= room;
    }
    const embed_word blocks = left / IDEMIP_SHA512_BLOCK;
    if (blocks != 0u)
    {
        sha512_run(set->state, at, blocks);
        at += blocks * IDEMIP_SHA512_BLOCK;
        // Explicit cast narrows the rest: the blocks are whole parts of it.
        left = (embed_word)(left - (blocks * IDEMIP_SHA512_BLOCK));
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = set->block, .src = at, .bytes = left);
}

// FIPS 180-4 sec 6.4.1 step 2 and sec 5.1.2: "The length of the padded message should now be a multiple of 1024 bits."
//
// The padded block has the tail of the message, the 0x80 mark, zeros, and the length of the message in bits as the
// last sixteen octets (FIPS 180-4 sec 5.1.2). A tail that leaves no room for the length takes a block of its own.
// The padded blocks compress into a copy of the hash words. Thus the running hash takes more octets after this.
const embed_u8 *idemip_sha512_finish(embed_u8 *work)
{
    Sha512Work *const set = SHA512_WORK(work);
    const embed_u64 total = sha512_get(&set->total);
    // Explicit cast narrows the count: the mask holds it below the 128 octets of a block.
    const embed_word used = (embed_word)(total & (IDEMIP_SHA512_BLOCK - 1u));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->closed, .at = set->state, .size = EMBED_SIZEOF(set->closed));
    mmgr_buf_zero(set->pad, IDEMIP_SHA512_BLOCK);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = set->pad, .src = set->block, .bytes = used);
    set->pad[used] = 0x80u;
    if (used >= SHA512_LEN_OFF)
    {
        sha512_block(set->closed, set->pad);
        mmgr_buf_zero(set->pad, IDEMIP_SHA512_BLOCK);
    }
    // The count of octets has 64 bits. Thus the count of bits has 67, and the high half of the length has three.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->pad + SHA512_LEN_OFF, .val = total >> 61u,
               .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->pad + SHA512_LEN_OFF + 8u, .val = total << 3u,
               .width = MMGR_ENDIAN_64);
    sha512_block(set->closed, set->pad);
    return sha512_give(set);
}

// Compress the RFC 2104 key block XOR @p pad into the hash words at @p seed. The key is in the block, with zeros behind
// it.
static void sha512_key_block(embed_u8 *work, const embed_u64 *seed, embed_u8 pad)
{
    Sha512Work *const set = SHA512_WORK(work);
    idemip_mix_octet(set->block, pad, IDEMIP_SHA512_BLOCK);
    sha512_seed(work, seed);
    sha512_block(set->state, set->block);
}

// FIPS 198-1 sec 1: "HMAC shall use an Approved cryptographic hash function". Sec 3: "When an application uses a K
// longer than B-bytes, then it shall first hash the K using H". RFC 2104 sec 2: "Applications that use keys longer than
// B bytes will first hash the key using H and then use the resultant L byte string as the actual key to HMAC." This
// call takes the outer state, so hmac_finish needs no key.
static void sha512_hmac(embed_u8 *work, const embed_u64 *seed, embed_word digest_len, const embed_u8 *key,
                        embed_word len)
{
    Sha512Work *const set = SHA512_WORK(work);
    const embed_u8 *from = key;
    embed_word take = len;
    if (len > IDEMIP_SHA512_BLOCK)
    {
        sha512_seed(work, seed);
        idemip_sha512_take(work, key, len);
        from = idemip_sha512_finish(work);
        take = digest_len;
    }
    mmgr_buf_zero(set->block, IDEMIP_SHA512_BLOCK);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = set->block, .src = from, .bytes = take);
    sha512_key_block(work, seed, SHA512_OPAD);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->outer, .at = set->state, .size = EMBED_SIZEOF(set->outer));
    // The block has K XOR opad, so this value gives K XOR ipad.
    sha512_key_block(work, seed, SHA512_OPAD ^ SHA512_IPAD);
    sha512_set(&set->total, IDEMIP_SHA512_BLOCK);
    sha512_set(&set->mac_len, digest_len);
}

void idemip_sha512_hmac_begin(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    sha512_hmac(work, sha512_h0, IDEMIP_SHA512_LEN, key, len);
}

void idemip_sha512_hmac_begin384(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    sha512_hmac(work, sha384_h0, IDEMIP_SHA384_LEN, key, len);
}

// FIPS 198-1 sec 5: "leftmost bits of the output of the HMAC function shall be used as the MAC". They are the first
// octets of the value. FIPS 198-1 sec 4: the MAC is H((K0 XOR opad) || H((K0 XOR ipad) || text)). RFC 2104 sec 2: "H(K
// XOR opad, H(K XOR ipad, text))". The digest of the text is at the start of the padded block, and the outer hash takes
// it there. The running hash and the outer state stay. Thus the caller can add more octets and call hmac_finish again.
const embed_u8 *idemip_sha512_hmac_finish(embed_u8 *work)
{
    Sha512Work *const set = SHA512_WORK(work);
    // Explicit cast narrows the count, which is the length of one of the two digests.
    const embed_word inner = (embed_word)sha512_get(&set->mac_len);
    (void)idemip_sha512_finish(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->closed, .at = set->outer, .size = EMBED_SIZEOF(set->closed));
    mmgr_buf_zero(set->pad + inner, IDEMIP_SHA512_BLOCK - inner);
    set->pad[inner] = 0x80u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->pad + SHA512_LEN_OFF + 8u,
               .val = (embed_u64)(IDEMIP_SHA512_BLOCK + inner) << 3u, .width = MMGR_ENDIAN_64);
    sha512_block(set->closed, set->pad);
    return sha512_give(set);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SHA512
