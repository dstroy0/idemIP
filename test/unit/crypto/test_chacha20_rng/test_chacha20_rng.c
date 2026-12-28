// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static embed_u64 g_words[(IDEMIP_CHACHA20_RNG_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

// The noise of this suite: an xorshift generator, a source that repeats one value, one that has too many zeros, and one
// that gives nothing.
enum
{
    NOISE_GOOD,
    NOISE_STUCK,
    NOISE_ZEROS,
    NOISE_NONE,
};
static embed_u32 g_noise_kind;
static embed_u32 g_noise_word;
static embed_u32 g_noise_count;

static void noise_set(embed_u32 kind)
{
    g_noise_kind = kind;
    g_noise_word = 0x9E3779B9u;
    g_noise_count = 0u;
}

static embed_bool noise(embed_u8 *samples, embed_word count)
{
    for (embed_word at = 0u; at < count; at++)
    {
        g_noise_word ^= g_noise_word << 13;
        g_noise_word ^= g_noise_word >> 17;
        g_noise_word ^= g_noise_word << 5;
        samples[at] = (embed_u8)(g_noise_word >> 24);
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

static const embed_u8 SWEEP[32] = {
    0x31, 0xc7, 0xd8, 0xb8, 0xf3, 0xe4, 0xb3, 0x5e, 0x78, 0x83, 0x51, 0x87, 0x50, 0x79, 0x97, 0x3a,
    0x10, 0xc8, 0x84, 0x30, 0x62, 0x8d, 0x8a, 0xdb, 0xbb, 0x98, 0xe9, 0xdd, 0x8a, 0xa5, 0xa7, 0x10,
};

static embed_u8 g_out[IDEMIP_RNG_RESEED_BYTES + 1u];

static void rng_begin(embed_u32 kind)
{
    noise_set(kind);
    chacha20_rng.begin(WORK, noise);
}

// Calls of 0 to 199 octets, all of them from one key of the platform.
void test_each_length_gives_the_values_of_openssl(void)
{
    static embed_u64 hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    embed_u8 *const hash = (embed_u8 *)(void *)hash_words;
    rng_begin(NOISE_GOOD);
    sha256.begin(hash);
    for (embed_word len = 0u; len < 200u; len++)
    {
        g_out[len] = 0xEEu;
        TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, len));
        TEST_ASSERT_EQUAL_HEX8(0xEEu, g_out[len]);
        sha256.take(hash, g_out, len);
    }
    TEST_ASSERT_EQUAL_UINT32(40u, g_noise_count);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(hash), EMBED_SIZEOF(SWEEP));
}

// No octet of the output and none of the old key is in the working set behind a call.
void test_the_old_key_is_not_there(void)
{
    embed_u8 seed[40];
    embed_u8 out[64];
    noise_set(NOISE_GOOD);
    (void)noise(seed, EMBED_SIZEOF(seed));
    rng_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, out, EMBED_SIZEOF(out)));
    for (embed_word at = 0u; at + 8u <= IDEMIP_CHACHA20_RNG_WORK_BYTES; at++)
    {
        for (embed_word part = 0u; part < 32u; part += 8u)
        {
            TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = WORK + at, .other = seed + part, .bytes = 8u) !=
                             0);
            TEST_ASSERT_TRUE(EMBED_CALL(memor.cmp, MemoriaCfg, .src = WORK + at, .other = out + part, .bytes = 8u) !=
                             0);
        }
    }
}

// Fill @p octets. A word of 16 bits does not count them, so the calls have 32768 octets at most.
static embed_bool fill_long(embed_u32 octets)
{
    const embed_u32 most = (EMBED_WORD_BITS > 16) ? octets : 32768u;
    embed_bool good = EMBED_TRUE;
    while (octets != 0u && good)
    {
        const embed_u32 now = (octets < most) ? octets : most;
        good = chacha20_rng.fill(WORK, g_out, (embed_word)now);
        octets -= now;
    }
    return good;
}

// A new key comes at IDEMIP_RNG_RESEED_BYTES octets, for a call that gets there and for one behind it.
void test_the_octets_from_one_key(void)
{
    rng_begin(NOISE_GOOD);
    TEST_ASSERT_TRUE(fill_long(IDEMIP_RNG_RESEED_BYTES - 1u));
    TEST_ASSERT_EQUAL_UINT32(40u, g_noise_count);
    TEST_ASSERT_TRUE(chacha20_rng.fill(WORK, g_out, 1u));
    TEST_ASSERT_EQUAL_UINT32(80u, g_noise_count);
    TEST_ASSERT_TRUE(fill_long(EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT32(120u, g_noise_count);
#if EMBED_WORD_BITS == 16
    // The calls of a word of 16 bits stop at the bound, and one octet has the new key. The rest of its octets go here.
    TEST_ASSERT_TRUE(fill_long(IDEMIP_RNG_RESEED_BYTES - 2u));
#endif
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
    TEST_ASSERT_TRUE(fill_long(IDEMIP_RNG_RESEED_BYTES - 1u));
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
}
