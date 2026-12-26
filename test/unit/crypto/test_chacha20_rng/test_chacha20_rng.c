// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The generator over the key stream of ChaCha20. The values are from a second program, over the ChaCha20 of OpenSSL.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/random/chacha20_rng.h"
#include "src/sha256.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on eight octets so its words are aligned.
static uint64_t g_words[(IDEMIP_CHACHA20_RNG_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

// The noise of this suite: an xorshift generator, a source that repeats one value, one that has too many zeros, and one
// that gives nothing.
enum
{
    NOISE_GOOD,
    NOISE_STUCK,
    NOISE_ZEROS,
    NOISE_NONE,
};
static uint32_t g_noise_kind;
static uint32_t g_noise_word;
static uint32_t g_noise_count;

static void noise_set(uint32_t kind)
{
    g_noise_kind = kind;
    g_noise_word = 0x9E3779B9u;
    g_noise_count = 0u;
}

static embed_bool noise(uint8_t *samples, size_t count)
{
    for (size_t at = 0u; at < count; at++)
    {
        g_noise_word ^= g_noise_word << 13;
        g_noise_word ^= g_noise_word >> 17;
        g_noise_word ^= g_noise_word << 5;
        samples[at] = (uint8_t)(g_noise_word >> 24);
        if (g_noise_kind == NOISE_STUCK)
        {
            samples[at] = 0x5Au;
        }
        else if (g_noise_kind == NOISE_ZEROS && (g_noise_count % 4u) != 3u)
        {
            samples[at] = 0u;
        }
        g_noise_count++;
    }
    return (embed_bool)(g_noise_kind != NOISE_NONE);
}

static const uint8_t SWEEP[32] = {
    0x31, 0xc7, 0xd8, 0xb8, 0xf3, 0xe4, 0xb3, 0x5e, 0x78, 0x83, 0x51, 0x87, 0x50, 0x79, 0x97, 0x3a,
    0x10, 0xc8, 0x84, 0x30, 0x62, 0x8d, 0x8a, 0xdb, 0xbb, 0x98, 0xe9, 0xdd, 0x8a, 0xa5, 0xa7, 0x10,
};

static uint8_t g_out[IDEMIP_RNG_RESEED_BYTES + 1u];

static void rng_begin(uint32_t kind)
{
    noise_set(kind);
    chacha20_rng.begin(WORK, noise);
}

// Calls of 0 to 199 octets, all of them from one key of the platform.
void test_each_length_gives_the_values_of_openssl(void)
{
    static uint64_t hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    uint8_t *const hash = (uint8_t *)(void *)hash_words;
    rng_begin(NOISE_GOOD);
    sha256.begin(hash);
    for (size_t len = 0u; len < 200u; len++)
    {
        g_out[len] = 0xEEu;
        TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, len));
        TEST_ASSERT_EQUAL_HEX8(0xEEu, g_out[len]);
        sha256.take(hash, g_out, len);
    }
    TEST_ASSERT_EQUAL_UINT32(40u, g_noise_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(hash), sizeof SWEEP);
}

// No octet of the output and none of the old key is in the working set behind a call.
void test_the_old_key_is_not_there(void)
{
    uint8_t seed[40];
    uint8_t out[64];
    noise_set(NOISE_GOOD);
    (void)noise(seed, sizeof seed);
    rng_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, out, sizeof out));
    for (size_t at = 0u; at + 8u <= IDEMIP_CHACHA20_RNG_WORK_BYTES; at++)
    {
        for (size_t part = 0u; part < 32u; part += 8u)
        {
            TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = WORK + at, .other = seed + part, .bytes = 8u) !=
                             0);
            TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = WORK + at, .other = out + part, .bytes = 8u) !=
                             0);
        }
    }
}

// A new key comes at IDEMIP_RNG_RESEED_BYTES octets, for a call that gets there and for one behind it.
void test_the_octets_from_one_key(void)
{
    rng_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, IDEMIP_RNG_RESEED_BYTES - 1u));
    TEST_ASSERT_EQUAL_UINT32(40u, g_noise_count);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, 1u));
    TEST_ASSERT_EQUAL_UINT32(80u, g_noise_count);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, sizeof g_out));
    TEST_ASSERT_EQUAL_UINT32(120u, g_noise_count);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, 1u));
    TEST_ASSERT_EQUAL_UINT32(160u, g_noise_count);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, 1u));
    TEST_ASSERT_TRUE(chacha20_rng.reseed(WORK));
    TEST_ASSERT_EQUAL_UINT32(200u, g_noise_count);
}

// A key that gave its octets is spent. Where the platform then has nothing, the old key gives no more.
void test_a_spent_key_with_no_next_one(void)
{
    rng_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, IDEMIP_RNG_RESEED_BYTES - 1u));
    noise_set(NOISE_NONE);
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(chacha20_rng.fill(WORK, g_out, 1u));
    TEST_ASSERT_EQUAL_HEX8(9u, g_out[0]);
}

// A platform that gives nothing stops the generator, and what it left there is no key.
void test_a_platform_with_no_octets(void)
{
    rng_begin(NOISE_NONE);
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(chacha20_rng.fill(WORK, g_out, 1u));
    noise_set(NOISE_GOOD);
    TEST_ASSERT_TRUE(chacha20_rng.reseed(WORK));
    noise_set(NOISE_NONE);
    TEST_ASSERT_FALSE(chacha20_rng.reseed(WORK));
    TEST_ASSERT_FALSE(chacha20_rng.fill(WORK, g_out, 1u));
    TEST_ASSERT_EQUAL_HEX8(9u, g_out[0]);
    noise_set(NOISE_GOOD);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, 1u));
    chacha20_rng.wipe(WORK);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_CHACHA20_RNG_WORK_BYTES);
}
