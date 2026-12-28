// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static embed_u64 g_words[(IDEMIP_HMAC_DRBG_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

void idemip_sha512_begin(embed_u8 *work)
{
    work[0] = 0u;
}
void idemip_sha512_begin384(embed_u8 *work)
{
    work[0] = 0u;
}
void idemip_sha512_begin512_224(embed_u8 *work)
{
    work[0] = 0u;
}
void idemip_sha512_begin512_256(embed_u8 *work)
{
    work[0] = 0u;
}
void idemip_sha512_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    work[0] = 0u;
    (void)msg;
    (void)len;
}
void idemip_sha512_hmac_begin(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    work[0] = 0u;
    (void)key;
    (void)len;
}
void idemip_sha512_hmac_begin384(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    work[0] = 0u;
    (void)key;
    (void)len;
}
const embed_u8 *idemip_sha512_finish(embed_u8 *work)
{
    work[0] = 0u;
    return work;
}
const embed_u8 *idemip_sha512_hmac_finish(embed_u8 *work)
{
    work[0] = 0u;
    return work;
}

static embed_u32 g_noise_count;
static embed_bool noise(embed_u8 *samples, embed_word count)
{
    samples[0] = 0u;
    g_noise_count += (embed_u32)count;
    return EMBED_FALSE;
}

// SP 800-90A sec 11.4.2: each entry has a refusal then, and no seed ends it. The begin entry starts a new generator.
//
// SP 800-90A sec 11.3.1: "Known-answer tests shall be conducted on each DRBG function within a boundary or sub-
// boundary prior to the first use of that DRBG (e.g., during the power-on self-testing sequence)."
// SP 800-90A sec 11.3: "However, errors encountered during health testing shall be handled as discussed in Section
// 11.4.2."
// SP 800-90A sec 11.3: "All data output from the DRBG mechanism boundary (or sub-boundary) shall be inhibited while
// these tests are performed."
// SP 800-90A sec 11.3.1: "In this case, the DRBG mechanism shall enter an error state and output an error indicator
// (see Section 11.4)."
// SP 800-90A sec 11.4.1: "Catastrophic errors (i.e., errors indicated by the CATASTROPHIC_ERROR_FLAG in the
// pseudocode) detected during normal operation shall be treated in the same manner as an error detected during health
// testing (see Section 11.4.2)."
// SP 800-90A sec 11.4.2: "Errors detected during health testing shall be perceived as catastrophic DRBG failures."
// SP 800-90A sec 11.4.2: "When a DRBG fails a health test or a catastrophic error is detected during normal
// operation, the DRBG shall enter an error state and output an error indicator."
// SP 800-90A sec 11.4.2: "The DRBG shall not perform any instantiate, generate or reseed operations while in the
// error state, and pseudorandom bits shall not be output when an error state exists."
// SP 800-90A sec 11.4.2: "When in an error state, user intervention (e.g., power cycling of the DRBG) shall be
// required to exit the error state, and the DRBG shall be re- instantiated"
// SP 800-90A sec 11.4: "The error handling routines should indicate the type of error."
//
// SP 800-90C sec 8.1.2.2: "When such failures are detected that affect the RBG, the RBG operation shall be
// terminated."
void test_a_self_test_that_fails_stops_the_generator(void)
{
    static embed_u64 source_words[(IDEMIP_ENTROPY_SOURCE_WORK_BYTES + 7u) / 8u];
    embed_u8 *const source = (embed_u8 *)(void *)source_words;
    static const embed_u8 octets[48] = {1u};
    const HmacDrbgInput input = {.entropy = octets, .entropy_len = 32u, .nonce = octets + 32, .nonce_len = 16u};
    const HmacDrbgInput again = {.entropy = octets, .entropy_len = 32u};
    embed_u8 out[1] = {9u};
    entropy_source.begin(source, noise);
    hmac_drbg.begin(WORK, EMBED_NULL, 0u);
    TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, source, out, EMBED_SIZEOF(out)));
    for (embed_u32 turn = 0u; turn < 2u; turn++)
    {
        TEST_ASSERT_EQUAL(HMAC_DRBG_ERROR, hmac_drbg.state(WORK));
        TEST_ASSERT_FALSE(hmac_drbg.self_test(WORK));
        TEST_ASSERT_FALSE(hmac_drbg.health_test(WORK, source));
        TEST_ASSERT_FALSE(hmac_drbg.renew(WORK, source));
        TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
        TEST_ASSERT_FALSE(hmac_drbg.reseed(WORK, &again));
        TEST_ASSERT_FALSE(hmac_drbg.generate(WORK, EMBED_NULL, 0u, out, EMBED_SIZEOF(out)));
        TEST_ASSERT_FALSE(hmac_drbg.draw(WORK, source, out, EMBED_SIZEOF(out)));
    }
    TEST_ASSERT_EQUAL_UINT32(0u, g_noise_count);
    TEST_ASSERT_EQUAL_HEX8(9u, out[0]);
    hmac_drbg.begin(WORK, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL(HMAC_DRBG_UNTESTED, hmac_drbg.state(WORK));
    // SP 800-90A sec 11.3.1: "Known-answer tests shall be conducted on each DRBG function within a boundary or sub-
    // boundary prior to the first use of that DRBG".
    TEST_ASSERT_FALSE(hmac_drbg.instantiate(WORK, &input));
    TEST_ASSERT_EQUAL(HMAC_DRBG_ERROR, hmac_drbg.state(WORK));
}
