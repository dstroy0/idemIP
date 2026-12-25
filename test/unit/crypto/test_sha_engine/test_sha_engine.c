// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The hashes with an accelerator, IDEMIP_SHA_ENGINE at 1. The suite compiles the hash modules itself, with that
// value, and it defines the table of sha_engine.h. The compression here is the text of FIPS 180-4 sec 6.2.2 with
// all sixty-four words of the schedule. Thus it shares nothing with the software rounds of the library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/sha256.h"
#include "src/sha_engine.h"

#include <unity.h>

static uint32_t g_blocks;

void setUp(void)
{
    g_blocks = 0u;
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

static uint32_t rotr(uint32_t x, uint32_t n)
{
    return (x >> n) | (x << (32u - n));
}

static const uint32_t K[64] = {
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
static void engine_block256(uint32_t *state, const uint8_t *block)
{
    uint32_t w[64];
    uint32_t v[8];
    g_blocks++;
    for (size_t t = 0u; t < 16u; t++)
    {
        w[t] = ((uint32_t)block[4u * t] << 24) | ((uint32_t)block[4u * t + 1u] << 16) |
               ((uint32_t)block[4u * t + 2u] << 8) | block[4u * t + 3u];
    }
    for (size_t t = 16u; t < 64u; t++)
    {
        const uint32_t s0 = rotr(w[t - 15u], 7u) ^ rotr(w[t - 15u], 18u) ^ (w[t - 15u] >> 3);
        const uint32_t s1 = rotr(w[t - 2u], 17u) ^ rotr(w[t - 2u], 19u) ^ (w[t - 2u] >> 10);
        w[t] = s1 + w[t - 7u] + s0 + w[t - 16u];
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = v, .at = state, .size = sizeof v);
    for (size_t t = 0u; t < 64u; t++)
    {
        const uint32_t e1 = rotr(v[4], 6u) ^ rotr(v[4], 11u) ^ rotr(v[4], 25u);
        const uint32_t t1 = v[7] + e1 + ((v[4] & v[5]) ^ (~v[4] & v[6])) + K[t] + w[t];
        const uint32_t e0 = rotr(v[0], 2u) ^ rotr(v[0], 13u) ^ rotr(v[0], 22u);
        const uint32_t t2 = e0 + ((v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]));
        EMBED_CALL(memor.move_up, MemoriaCfg, .dst = v + 1, .src = v, .bytes = 7u * sizeof v[0]);
        v[4] += t1;
        v[0] = t1 + t2;
    }
    for (size_t i = 0u; i < 8u; i++)
    {
        state[i] += v[i];
    }
}

const ShaEngine idemip_sha_engine = {.block256 = engine_block256};

static uint64_t g_stream256[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define STREAM256 ((uint8_t *)(void *)g_stream256)

// RFC 6234 sec 8.5, TEST2_1 of SHA-256 and of SHA-224: 56 octets, which take two blocks.
#define TEST2_1 "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"

static const uint8_t SHA256_TEST2[IDEMIP_SHA256_LEN] = {
    0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
    0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
};
static const uint8_t SHA224_TEST2[IDEMIP_SHA224_LEN] = {
    0x75, 0x38, 0x8b, 0x16, 0x51, 0x27, 0x76, 0xcc, 0x5d, 0xba, 0x5d, 0xa1, 0xfd, 0x89,
    0x01, 0x50, 0xb0, 0xc6, 0x45, 0x5c, 0xb4, 0xf5, 0x8b, 0x19, 0x52, 0x52, 0x25, 0x25,
};

// The digest entry gives each block to the engine, and it gives no other block.
void test_the_digest_takes_its_blocks_from_the_engine(void)
{
    sha256.digest(STREAM256, (const uint8_t *)TEST2_1, 56u);
    TEST_ASSERT_EQUAL_UINT32(2u, g_blocks);
    for (uint8_t word = 0u; word < IDEMIP_SHA256_WORDS; word++)
    {
        TEST_ASSERT_EQUAL_HEX32(idemip_rd32(SHA256_TEST2 + 4u * word), sha256.word(STREAM256, word));
    }
}

void test_the_stream_takes_its_blocks_from_the_engine(void)
{
    sha256.begin(STREAM256);
    sha256.take(STREAM256, (const uint8_t *)TEST2_1, 20u);
    sha256.take(STREAM256, (const uint8_t *)TEST2_1 + 20, 36u);
    TEST_ASSERT_EQUAL_UINT32(0u, g_blocks);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST2, sha256.finish(STREAM256), IDEMIP_SHA256_LEN);
    TEST_ASSERT_EQUAL_UINT32(2u, g_blocks);

    sha256.begin224(STREAM256);
    sha256.take(STREAM256, (const uint8_t *)TEST2_1, 56u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA224_TEST2, sha256.finish(STREAM256), IDEMIP_SHA224_LEN);
}

// A block of the message goes to the engine at the address where it lies, which can be odd.
void test_a_block_at_an_odd_address_gives_the_same_digest(void)
{
    static uint8_t msg[129];
    static uint64_t straight[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = msg, .val = 0x5A, .bytes = sizeof msg);
    sha256.digest((uint8_t *)(void *)straight, msg, 128u);
    sha256.digest(STREAM256, msg + 1, 128u);
    for (uint8_t word = 0u; word < IDEMIP_SHA256_WORDS; word++)
    {
        TEST_ASSERT_EQUAL_HEX32(sha256.word((uint8_t *)(void *)straight, word), sha256.word(STREAM256, word));
    }
}
