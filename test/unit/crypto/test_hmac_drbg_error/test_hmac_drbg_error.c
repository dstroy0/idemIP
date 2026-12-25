// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// HMAC_DRBG over a SHA-512 that is not right: the entries below come in the place of those of the library. The
// known-answer test then fails, SP 800-90A sec 11.3.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/random/hmac_drbg.h"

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

void idemip_sha512_begin(uint8_t *work)
{
    (void)work;
}
void idemip_sha512_begin384(uint8_t *work)
{
    (void)work;
}
void idemip_sha512_begin512_224(uint8_t *work)
{
    (void)work;
}
void idemip_sha512_begin512_256(uint8_t *work)
{
    (void)work;
}
void idemip_sha512_take(uint8_t *work, const uint8_t *msg, size_t len)
{
    (void)work;
    (void)msg;
    (void)len;
}
void idemip_sha512_hmac_begin(uint8_t *work, const uint8_t *key, size_t len)
{
    (void)work;
    (void)key;
    (void)len;
}
void idemip_sha512_hmac_begin384(uint8_t *work, const uint8_t *key, size_t len)
{
    (void)work;
    (void)key;
    (void)len;
}
void idemip_sha512_wipe(uint8_t *work)
{
    (void)work;
}
const uint8_t *idemip_sha512_finish(uint8_t *work)
{
    return work;
}
const uint8_t *idemip_sha512_hmac_finish(uint8_t *work)
{
    return work;
}

static uint32_t g_noise_count;
static embed_bool noise(uint8_t *samples, size_t count)
{
    (void)samples;
    g_noise_count += (uint32_t)count;
    return EMBED_FALSE;
}

// SP 800-90A sec 11.3.6: each entry has a refusal then, and no seed ends it. The begin entry starts a new generator.
void test_a_self_test_that_fails_stops_the_generator(void)
{
    static uint64_t source_words[(IDEMIP_ENTROPY_SOURCE_WORK_BYTES + 7u) / 8u];
    uint8_t *const source = (uint8_t *)(void *)source_words;
    static const uint8_t octets[48] = {1u};
    const HmacDrbgInput input = {.entropy = octets, .entropy_len = 32u, .nonce = octets + 32, .nonce_len = 16u};
    const HmacDrbgInput again = {.entropy = octets, .entropy_len = 32u};
    uint8_t out[1] = {9u};
    entropy_source.begin(source, noise);
    hmac_drbg.begin(WORK);
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, source, out, sizeof out));
    for (uint32_t turn = 0u; turn < 2u; turn++)
    {
        TEST_ASSERT_EQUAL(HMAC_DRBG_ERROR, hmac_drbg.state(WORK));
        TEST_ASSERT_FALSE(hmac_drbg.self_test(WORK));
        TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
        TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &again));
        TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, NULL, 0u, out, sizeof out));
        TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, source, out, sizeof out));
        hmac_drbg.wipe(WORK);
    }
    TEST_ASSERT_EQUAL_UINT32(0u, g_noise_count);
    TEST_ASSERT_EQUAL_HEX8(9u, out[0]);
    hmac_drbg.begin(WORK);
    TEST_ASSERT_EQUAL(HMAC_DRBG_EMPTY, hmac_drbg.state(WORK));
}
