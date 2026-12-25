// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// HMAC_DRBG of SP 800-90A sec 10.1.2 with SHA-512, and the draws of SP 800-90C sec 5. The values are from a second
// program, which gives the vector of the CAVP in the self test too.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/random/hmac_drbg.h"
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
static uint64_t g_words[(IDEMIP_HMAC_DRBG_WORK_BYTES + 7u) / 8u];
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

static uint64_t g_source_words[(IDEMIP_ENTROPY_SOURCE_WORK_BYTES + 7u) / 8u];
#define SOURCE ((uint8_t *)(void *)g_source_words)
static uint64_t g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((uint8_t *)(void *)g_hash_words)
static uint8_t g_out[IDEMIP_HMAC_DRBG_REQUEST_MAX + 1u];

static void fill(uint8_t *out, size_t len, uint32_t step, uint32_t start)
{
    for (size_t at = 0u; at < len; at++)
    {
        out[at] = (uint8_t)((at * step) + start);
    }
}

// A generator with no seed, over noise of one kind.
static void draw_begin(uint32_t kind)
{
    noise_set(kind);
    entropy_source.begin(SOURCE, noise);
    hmac_drbg.begin(WORK);
}

// A generator with a seed of fixed octets.
static HmacDrbgInput seed_fixed(void)
{
    static uint8_t octets[48];
    const HmacDrbgInput input = {.entropy = octets, .entropy_len = 32u, .nonce = octets + 32, .nonce_len = 16u};
    fill(octets, sizeof octets, 1u, 1u);
    hmac_drbg.begin(WORK);
    TEST_ASSERT_TRUE(hmac_drbg.instantiate(WORK, &input));
    return input;
}

static const uint8_t SWEEP[32] = {
    0x0b, 0xfa, 0x32, 0xe7, 0x33, 0xac, 0x80, 0x23, 0xde, 0xd5, 0x03, 0xa6, 0x55, 0x90, 0x97, 0x21,
    0x34, 0x7a, 0x8f, 0xf9, 0x84, 0x65, 0xc2, 0xee, 0x41, 0xb6, 0xa2, 0xf5, 0x2d, 0x4b, 0xae, 0xde,
};
#if IDEMIP_NOISE_MIN_ENTROPY == 8u
static const uint8_t DRAWS[32] = {
    0x11, 0x0a, 0x3b, 0x6f, 0x86, 0x6d, 0x89, 0x23, 0x31, 0x1c, 0xd4, 0xf2, 0xa2, 0x3b, 0x41, 0x0d,
    0x30, 0x68, 0x90, 0xc1, 0x2a, 0xe2, 0xb7, 0x84, 0x6c, 0xfd, 0x39, 0x13, 0x06, 0x31, 0x54, 0xaa,
};
#elif IDEMIP_NOISE_MIN_ENTROPY == 64u
static const uint8_t DRAWS[32] = {
    0x02, 0xa1, 0x67, 0x78, 0x1e, 0xe4, 0xd8, 0x1d, 0xf5, 0x83, 0x35, 0x33, 0xa4, 0xc2, 0x4f, 0xed,
    0x16, 0xe2, 0x99, 0xf4, 0xe2, 0xcf, 0xf6, 0xd3, 0xbf, 0xff, 0x76, 0x78, 0x47, 0xa0, 0x63, 0xda,
};
#endif

// SP 800-90A sec 10.1.2.2 to sec 10.1.2.5, with inputs of many lengths, with and without the additional input.
void test_each_length_gives_the_values_of_the_second_program(void)
{
    sha256.begin(HASH);
    for (uint32_t len = 1u; len < 200u; len++)
    {
        uint8_t entropy[72];
        uint8_t nonce[24];
        uint8_t more[70];
        HmacDrbgInput input = {.entropy = entropy, .entropy_len = 32u + (len % 40u)};
        input.nonce = nonce;
        input.nonce_len = 16u + (len % 9u);
        input.more = more;
        input.more_len = len % 70u;
        fill(entropy, input.entropy_len, 7u, len);
        fill(nonce, input.nonce_len, 5u, len);
        fill(more, input.more_len, 3u, len);
        hmac_drbg.begin(WORK);
        TEST_ASSERT_TRUE(hmac_drbg.instantiate(WORK, &input));
        TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, more, input.more_len, g_out, len));
        sha256.take(HASH, g_out, len);
        input.entropy_len = 32u + (len % 5u);
        input.nonce_len = 0u;
        fill(entropy, input.entropy_len, 9u, len);
        TEST_ASSERT_TRUE(hmac_drbg.reseed(WORK, &input));
        g_out[len] = 0xEEu;
        TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, g_out, len));
        TEST_ASSERT_EQUAL_HEX8(0xEEu, g_out[len]);
        sha256.take(HASH, g_out, len);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(HASH), sizeof SWEEP);
}

// SP 800-90C sec 5.2 and sec 5.3 item 6: the first seed has 384 bits, and one of 256 bits comes behind 2^17 bits of
// output.
void test_the_draws_take_their_seeds(void)
{
    static const uint32_t lengths[6] = {64u, 16319u, 1u, 1u, 65536u, 100u};
    draw_begin(NOISE_GOOD);
    sha256.begin(HASH);
    for (uint32_t row = 0u; row < 6u; row++)
    {
        TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, lengths[row]));
        sha256.take(HASH, g_out, lengths[row]);
        const uint32_t more = (row < 3u) ? 0u : ((row < 5u) ? 1u : 2u);
        TEST_ASSERT_EQUAL_UINT32(1024u + IDEMIP_ENTROPY_SAMPLES(384u) + (more * IDEMIP_ENTROPY_SAMPLES(256u)),
                                 g_noise_count);
    }
#if IDEMIP_NOISE_MIN_ENTROPY == 8u || IDEMIP_NOISE_MIN_ENTROPY == 64u
    TEST_ASSERT_EQUAL_HEX8_ARRAY(DRAWS, sha256.finish(HASH), sizeof DRAWS);
#endif
}

// SP 800-90A sec 10.1.2.5 step 1: a generator with too many requests needs a new seed. The draw takes it, and the
// generate entry has a refusal.
void test_the_number_of_requests_from_one_seed(void)
{
    draw_begin(NOISE_GOOD);
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
    for (uint64_t request = 0u; request < IDEMIP_HMAC_DRBG_RESEED_INTERVAL; request++)
    {
        TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    }
    const uint32_t before = g_noise_count;
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL_UINT32(before + IDEMIP_ENTROPY_SAMPLES(256u), g_noise_count);
    TEST_ASSERT_TRUE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 1u));
}

// A source that gives nothing stops the draw, for a first seed and for a new one. The generator stays as it was.
void test_a_draw_with_no_entropy(void)
{
    draw_begin(NOISE_NONE);
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL(HMAC_DRBG_EMPTY, hmac_drbg.state(WORK));
    g_noise_kind = NOISE_GOOD;
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 16384u));
    g_noise_kind = NOISE_NONE;
    g_out[0] = 9u;
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
    TEST_ASSERT_EQUAL_HEX8(9u, g_out[0]);
    TEST_ASSERT_EQUAL(HMAC_DRBG_SEEDED, hmac_drbg.state(WORK));
    g_noise_kind = NOISE_GOOD;
    TEST_ASSERT_TRUE(hmac_drbg.draw(WORK, SOURCE, g_out, 1u));
}

// SP 800-90A sec 10.1 Table 2 and sec 8.6.7: the lengths of the inputs and of a request.
void test_what_the_generator_refuses(void)
{
    static uint8_t before[IDEMIP_HMAC_DRBG_WORK_BYTES];
    const HmacDrbgInput good = seed_fixed();
    EMBED_CALL(proxim.read, ProximusCfg, .dst = before, .at = WORK, .size = sizeof before);
    HmacDrbgInput input = good;
    input.entropy_len = 31u;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input = good;
    input.nonce_len = 15u;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &good));
    input.nonce_len = 0u;
    input.entropy_len = 31u;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, 0u));
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, g_out, IDEMIP_HMAC_DRBG_REQUEST_MAX + 1u));
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, 0u));
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, SOURCE, g_out, IDEMIP_HMAC_DRBG_REQUEST_MAX + 1u));
#if SIZE_MAX > 0xFFFFFFFFu
    const size_t past = 0x100000001u;
    input = good;
    input.entropy_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input = good;
    input.nonce_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input = good;
    input.more_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    input.nonce_len = 0u;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
    input.more_len = 0u;
    input.entropy_len = past;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
    TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, g_out, past, g_out, 1u));
#endif
    TEST_ASSERT_EQUAL_HEX8_ARRAY(before, WORK, sizeof before);
}

// SP 800-90A sec 11.3 and sec 9.4. The two leave a generator with no seed.
void test_the_self_test_and_the_wipe(void)
{
    HmacDrbgInput input = seed_fixed();
    TEST_ASSERT_EQUAL(HMAC_DRBG_SEEDED, hmac_drbg.state(WORK));
    TEST_ASSERT_TRUE(hmac_drbg.self_test(WORK));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_HMAC_DRBG_WORK_BYTES);
    TEST_ASSERT_EQUAL(HMAC_DRBG_EMPTY, hmac_drbg.state(WORK));
    input = seed_fixed();
    hmac_drbg.wipe(WORK);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_HMAC_DRBG_WORK_BYTES);
    input.nonce_len = 0u;
    TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &input));
}
