// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The hashes with an accelerator, IDEMIP_SHA_ENGINE at 1. The suite compiles the hash modules itself, with that
// value, and it defines the table of sha_engine.h. The compressions here are the text of FIPS 180-4 sec 6.1.2, sec
// 6.2.2 and sec 6.4.2, with all the words of the schedule. Thus they share nothing with the software rounds of the
// library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/hash/sha512.h"
#include "src/sha1.h"
#include "src/sha256.h"
#include "src/sha_engine.h"

#include <unity.h>

static embed_u32 g_blocks;
static embed_u32 g_calls; // the calls of the engine

void setUp(void)
{
    g_blocks = 0u;
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

static embed_u32 rotr(embed_u32 x, embed_u32 n)
{
    return (x >> n) | (x << (32u - n));
}

// FIPS 180-4 sec 6.1.2, steps 1 to 4, with the functions of sec 4.1.1 and the constants of sec 4.2.1.
static void engine_one1(embed_u32 *state, const embed_u8 *block)
{
    static const embed_u32 constant[4] = {0x5a827999u, 0x6ed9eba1u, 0x8f1bbcdcu, 0xca62c1d6u};
    embed_u32 w[80];
    embed_u32 v[5];
    g_blocks++;
    for (embed_word t = 0u; t < 16u; t++)
    {
        w[t] = ((embed_u32)block[4u * t] << 24) | ((embed_u32)block[4u * t + 1u] << 16) |
               ((embed_u32)block[4u * t + 2u] << 8) | block[4u * t + 3u];
    }
    for (embed_word t = 16u; t < 80u; t++)
    {
        w[t] = rotr(w[t - 3u] ^ w[t - 8u] ^ w[t - 14u] ^ w[t - 16u], 31u);
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = v, .at = state, .size = EMBED_SIZEOF(v));
    for (embed_word t = 0u; t < 80u; t++)
    {
        const embed_u32 parity = v[1] ^ v[2] ^ v[3];
        const embed_u32 choose = (v[1] & v[2]) ^ (~v[1] & v[3]);
        const embed_u32 majority = (v[1] & v[2]) ^ (v[1] & v[3]) ^ (v[2] & v[3]);
        const embed_u32 f = t < 20u ? choose : (t >= 40u && t < 60u) ? majority : parity;
        const embed_u32 sum = rotr(v[0], 27u) + f + v[4] + constant[t / 20u] + w[t];
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = v + 1, .src = v, .bytes = 4u * EMBED_SIZEOF(v[0]));
        v[2] = rotr(v[2], 2u);
        v[0] = sum;
    }
    for (embed_word i = 0u; i < 5u; i++)
    {
        state[i] += v[i];
    }
}

static const embed_u32 K[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

// FIPS 180-4 sec 6.2.2, steps 1 to 4.
static void engine_one256(embed_u32 *state, const embed_u8 *block)
{
    embed_u32 w[64];
    embed_u32 v[8];
    g_blocks++;
    for (embed_word t = 0u; t < 16u; t++)
    {
        w[t] = ((embed_u32)block[4u * t] << 24) | ((embed_u32)block[4u * t + 1u] << 16) |
               ((embed_u32)block[4u * t + 2u] << 8) | block[4u * t + 3u];
    }
    for (embed_word t = 16u; t < 64u; t++)
    {
        const embed_u32 s0 = rotr(w[t - 15u], 7u) ^ rotr(w[t - 15u], 18u) ^ (w[t - 15u] >> 3);
        const embed_u32 s1 = rotr(w[t - 2u], 17u) ^ rotr(w[t - 2u], 19u) ^ (w[t - 2u] >> 10);
        w[t] = s1 + w[t - 7u] + s0 + w[t - 16u];
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = v, .at = state, .size = EMBED_SIZEOF(v));
    for (embed_word t = 0u; t < 64u; t++)
    {
        const embed_u32 e1 = rotr(v[4], 6u) ^ rotr(v[4], 11u) ^ rotr(v[4], 25u);
        const embed_u32 t1 = v[7] + e1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[t] + w[t];
        const embed_u32 e0 = rotr(v[0], 2u) ^ rotr(v[0], 13u) ^ rotr(v[0], 22u);
        const embed_u32 t2 = e0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = v + 1, .src = v, .bytes = 7u * EMBED_SIZEOF(v[0]));
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (embed_word i = 0u; i < 8u; i++)
    {
        state[i] += v[i];
    }
}

static embed_u64 rotr64(embed_u64 x, embed_u32 n)
{
    return (x >> n) | (x << (64u - n));
}

static const embed_u64 K512[80] = {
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

// FIPS 180-4 sec 6.4.2, steps 1 to 4.
static void engine_one512(embed_stored_u64 *state, const embed_u8 *block)
{
    embed_u64 w[80];
    embed_u64 v[8];
    g_blocks++;
    for (embed_word t = 0u; t < 16u; t++)
    {
        w[t] = 0u;
        for (embed_word i = 0u; i < 8u; i++)
        {
            w[t] = (w[t] << 8) | block[8u * t + i];
        }
    }
    for (embed_word t = 16u; t < 80u; t++)
    {
        const embed_u64 s0 = rotr64(w[t - 15u], 1u) ^ rotr64(w[t - 15u], 8u) ^ (w[t - 15u] >> 7);
        const embed_u64 s1 = rotr64(w[t - 2u], 19u) ^ rotr64(w[t - 2u], 61u) ^ (w[t - 2u] >> 6);
        w[t] = s1 + w[t - 7u] + s0 + w[t - 16u];
    }
    for (embed_word i = 0u; i < 8u; i++)
    {
        v[i] = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = state + i);
    }
    for (embed_word t = 0u; t < 80u; t++)
    {
        const embed_u64 e1 = rotr64(v[4], 14u) ^ rotr64(v[4], 18u) ^ rotr64(v[4], 41u);
        const embed_u64 t1 = v[7] + e1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K512[t] + w[t];
        const embed_u64 e0 = rotr64(v[0], 28u) ^ rotr64(v[0], 34u) ^ rotr64(v[0], 39u);
        const embed_u64 t2 = e0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = v + 1, .src = v, .bytes = 7u * EMBED_SIZEOF(v[0]));
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (embed_word i = 0u; i < 8u; i++)
    {
        v[i] += EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = state + i);
        EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = state + i, .count = v[i]);
    }
}

static void engine_block1(embed_u32 *state, const embed_u8 *block, embed_word blocks)
{
    g_calls++;
    for (embed_word at = 0u; at < blocks; at++)
    {
        engine_one1(state, block + (at * IDEMIP_SHA1_BLOCK));
    }
}

static void engine_block256(embed_u32 *state, const embed_u8 *block, embed_word blocks)
{
    g_calls++;
    for (embed_word at = 0u; at < blocks; at++)
    {
        engine_one256(state, block + (at * IDEMIP_SHA256_BLOCK));
    }
}

static void engine_block512(embed_stored_u64 *state, const embed_u8 *block, embed_word blocks)
{
    g_calls++;
    for (embed_word at = 0u; at < blocks; at++)
    {
        engine_one512(state, block + (at * IDEMIP_SHA512_BLOCK));
    }
}

const ShaEngine idemip_sha_engine = {.block1 = engine_block1, .block256 = engine_block256, .block512 = engine_block512};

static embed_u64 g_stream256[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define STREAM256 ((embed_u8 *)(void *)g_stream256)

// RFC 6234 sec 8.5, TEST2_1 of SHA-256 and of SHA-224: 56 octets, which take two blocks.
#define TEST2_1 "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"

static const embed_u8 SHA256_TEST2[IDEMIP_SHA256_LEN] = {
    0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
    0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
};
static const embed_u8 SHA224_TEST2[IDEMIP_SHA224_LEN] = {
    0x75, 0x38, 0x8b, 0x16, 0x51, 0x27, 0x76, 0xcc, 0x5d, 0xba, 0x5d, 0xa1, 0xfd, 0x89,
    0x01, 0x50, 0xb0, 0xc6, 0x45, 0x5c, 0xb4, 0xf5, 0x8b, 0x19, 0x52, 0x52, 0x25, 0x25,
};

// RFC 6234 sec 8.5, TEST2_1 of SHA-1, and RFC 2202 sec 3, test case 2 of HMAC-SHA-1. The HMAC has two key blocks, one
// block of the text and one of the inner digest.
void test_sha1_takes_its_blocks_from_the_engine(void)
{
    static embed_u64 words[(IDEMIP_SHA1_WORK_BYTES + 7u) / 8u];
    static const embed_u8 digest[IDEMIP_SHA1_LEN] = {
        0x84, 0x98, 0x3e, 0x44, 0x1c, 0x3b, 0xd2, 0x6e, 0xba, 0xae,
        0x4a, 0xa1, 0xf9, 0x51, 0x29, 0xe5, 0xe5, 0x46, 0x70, 0xf1,
    };
    static const embed_u8 mac[IDEMIP_SHA1_LEN] = {
        0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74,
        0x16, 0xd5, 0xf1, 0x84, 0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79,
    };
    embed_u8 *const work = (embed_u8 *)(void *)words;
    sha1.begin(work);
    sha1.take(work, (const embed_u8 *)TEST2_1, 56u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(digest, sha1.finish(work), IDEMIP_SHA1_LEN);
    TEST_ASSERT_EQUAL_UINT32(2u, g_blocks);

    g_blocks = 0u;
    sha1.hmac_begin(work, (const embed_u8 *)"Jefe", 4u);
    sha1.take(work, (const embed_u8 *)"what do ya want for nothing?", 28u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac, sha1.hmac_finish(work), IDEMIP_SHA1_LEN);
    TEST_ASSERT_EQUAL_UINT32(4u, g_blocks);
}

// The digest entry gives each block to the engine, and it gives no other block.
void test_the_digest_takes_its_blocks_from_the_engine(void)
{
    sha256.digest(STREAM256, (const embed_u8 *)TEST2_1, 56u);
    TEST_ASSERT_EQUAL_UINT32(2u, g_blocks);
    for (embed_u8 word = 0u; word < IDEMIP_SHA256_WORDS; word++)
    {
        // Explicit cast narrows the read to its width.
        TEST_ASSERT_EQUAL_HEX32((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = SHA256_TEST2 + 4u * word,
                                                      .width = MMGR_ENDIAN_32),
                                sha256.word(STREAM256, word));
    }
}

void test_the_stream_takes_its_blocks_from_the_engine(void)
{
    sha256.begin(STREAM256);
    sha256.take(STREAM256, (const embed_u8 *)TEST2_1, 20u);
    sha256.take(STREAM256, (const embed_u8 *)TEST2_1 + 20, 36u);
    TEST_ASSERT_EQUAL_UINT32(0u, g_blocks);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST2, sha256.finish(STREAM256), IDEMIP_SHA256_LEN);
    TEST_ASSERT_EQUAL_UINT32(2u, g_blocks);

    sha256.begin224(STREAM256);
    sha256.take(STREAM256, (const embed_u8 *)TEST2_1, 56u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA224_TEST2, sha256.finish(STREAM256), IDEMIP_SHA224_LEN);
}

// FIPS 180-4 sec 5.2: "The message and its padding must be parsed into N m-bit blocks." The whole blocks of a message
// are one call, and the padded block is one more.
void test_the_whole_blocks_of_a_message_are_one_call(void)
{
    static embed_u8 msg[5u * IDEMIP_SHA512_BLOCK];
    static embed_u64 words1[(IDEMIP_SHA1_WORK_BYTES + 7u) / 8u];
    static embed_u64 words512[IDEMIP_SHA512_WORK_BYTES / 8u];
    embed_u8 *const work1 = (embed_u8 *)(void *)words1;
    embed_u8 *const work512 = (embed_u8 *)(void *)words512;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .val = 0x33, .bytes = EMBED_SIZEOF(msg));
    g_calls = 0u;
    sha256.begin(STREAM256);
    sha256.take(STREAM256, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_EQUAL_UINT32(1u, g_calls);
    (void)sha256.finish(STREAM256);
    TEST_ASSERT_EQUAL_UINT32(2u, g_calls);
    TEST_ASSERT_EQUAL_UINT32(11u, g_blocks);

    g_calls = 0u;
    g_blocks = 0u;
    sha1.begin(work1);
    sha1.take(work1, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_EQUAL_UINT32(1u, g_calls);
    (void)sha1.finish(work1);
    TEST_ASSERT_EQUAL_UINT32(2u, g_calls);
    TEST_ASSERT_EQUAL_UINT32(11u, g_blocks);

    g_calls = 0u;
    g_blocks = 0u;
    sha512.begin(work512);
    sha512.take(work512, msg, EMBED_SIZEOF(msg));
    TEST_ASSERT_EQUAL_UINT32(1u, g_calls);
    (void)sha512.finish(work512);
    TEST_ASSERT_EQUAL_UINT32(2u, g_calls);
    TEST_ASSERT_EQUAL_UINT32(6u, g_blocks);
}

// A block of the message goes to the engine at the address where it lies, which can be odd.
void test_a_block_at_an_odd_address_gives_the_same_digest(void)
{
    static embed_u8 msg[129];
    static embed_u64 straight[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .val = 0x5A, .bytes = EMBED_SIZEOF(msg));
    sha256.digest((embed_u8 *)(void *)straight, msg, 128u);
    sha256.digest(STREAM256, msg + 1, 128u);
    for (embed_u8 word = 0u; word < IDEMIP_SHA256_WORDS; word++)
    {
        TEST_ASSERT_EQUAL_HEX32(sha256.word((embed_u8 *)(void *)straight, word), sha256.word(STREAM256, word));
    }
}

static embed_u64 g_words512[IDEMIP_SHA512_WORK_BYTES / 8u];
#define WORK512 ((embed_u8 *)(void *)g_words512)

static const embed_u8 SHA512_TEST2[IDEMIP_SHA512_LEN] = {
    0x8e, 0x95, 0x9b, 0x75, 0xda, 0xe3, 0x13, 0xda, 0x8c, 0xf4, 0xf7, 0x28, 0x14, 0xfc, 0x14, 0x3f,
    0x8f, 0x77, 0x79, 0xc6, 0xeb, 0x9f, 0x7f, 0xa1, 0x72, 0x99, 0xae, 0xad, 0xb6, 0x88, 0x90, 0x18,
    0x50, 0x1d, 0x28, 0x9e, 0x49, 0x00, 0xf7, 0xe4, 0x33, 0x1b, 0x99, 0xde, 0xc4, 0xb5, 0x43, 0x3a,
    0xc7, 0xd3, 0x29, 0xee, 0xb6, 0xdd, 0x26, 0x54, 0x5e, 0x96, 0xe5, 0x5b, 0x87, 0x4b, 0xe9, 0x09,
};

// RFC 6234 sec 8.5, TEST2_2 of SHA-512: 112 octets, which take two blocks.
void test_sha512_takes_its_blocks_from_the_engine(void)
{
    static const char msg[] = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                              "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    sha512.begin(WORK512);
    sha512.take(WORK512, (const embed_u8 *)msg, 112u);
    TEST_ASSERT_EQUAL_UINT32(0u, g_blocks);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA512_TEST2, sha512.finish(WORK512), IDEMIP_SHA512_LEN);
    TEST_ASSERT_EQUAL_UINT32(2u, g_blocks);
}
