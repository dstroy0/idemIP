// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// FIPS 180-4 SHA-1 and RFC 2104 HMAC-SHA-1. The digests are the examples that NIST publishes for SHA-1 (one block, two
// blocks), the long message of RFC 3174, and the seven cases of RFC 2202 sec 3.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/sha1.h"

#include "support/fill_bytes.h"
#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on a word so the state is aligned.
static uint64_t g_words[(IDEMIP_SHA1_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

// One octet of a value that the document prints as hexadecimal text.
static uint8_t hex_octet(const char *hex, size_t at)
{
    uint8_t value = 0u;
    for (size_t digit = 0u; digit < 2u; digit++)
    {
        const char glyph = hex[(at * 2u) + digit];
        value = (uint8_t)((value << 4) | (uint8_t)((glyph <= '9') ? (glyph - '0') : (glyph - 'a' + 10)));
    }
    return value;
}

static void expect_hex(const char *hex, const uint8_t *got, size_t len)
{
    for (size_t at = 0u; at < len; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(hex_octet(hex, at), got[at]);
    }
}

static const uint8_t g_two_blocks[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
#define TWO_BLOCKS_HEX "84983e441c3bd26ebaae4aa1f95129e5e54670f1"

// The message of no octet, of one block, of two blocks where the length has no room in the first, and of one million
// octets.
void test_the_digests_that_nist_publishes(void)
{
    static uint8_t run[1000];
    sha1.begin(WORK);
    expect_hex("da39a3ee5e6b4b0d3255bfef95601890afd80709", sha1.finish(WORK), IDEMIP_SHA1_LEN);
    sha1.begin(WORK);
    sha1.take(WORK, (const uint8_t *)"abc", 3u);
    expect_hex("a9993e364706816aba3e25717850c26c9cd0d89d", sha1.finish(WORK), IDEMIP_SHA1_LEN);
    sha1.begin(WORK);
    sha1.take(WORK, g_two_blocks, 56u);
    expect_hex(TWO_BLOCKS_HEX, sha1.finish(WORK), IDEMIP_SHA1_LEN);
    fill_bytes(run, 'a', sizeof run);
    sha1.begin(WORK);
    for (size_t i = 0u; i < 1000u; i++)
    {
        sha1.take(WORK, run, sizeof run);
    }
    expect_hex("34aa973cd4c4daa4f61eeb2bdbad27316534016f", sha1.finish(WORK), IDEMIP_SHA1_LEN);
}

// The digest is over the message, and not over the parts it came in.
void test_the_parts_of_a_message_do_not_change_its_digest(void)
{
    for (size_t part = 1u; part <= 56u; part++)
    {
        sha1.begin(WORK);
        for (size_t at = 0u; at < 56u; at += part)
        {
            sha1.take(WORK, g_two_blocks + at, (part < 56u - at) ? part : (56u - at));
        }
        expect_hex(TWO_BLOCKS_HEX, sha1.finish(WORK), IDEMIP_SHA1_LEN);
    }
}

static uint8_t g_key[80];
static uint8_t g_data[50];

static void expect_hmac(const uint8_t *key, size_t key_len, const uint8_t *data, size_t len, const char *hex)
{
    sha1.hmac_begin(WORK, key, key_len);
    sha1.take(WORK, data, len);
    expect_hex(hex, sha1.hmac_finish(WORK), IDEMIP_SHA1_LEN);
}

// RFC 2202 sec 3, cases 1 to 5: a key no longer than the block.
void test_rfc2202_sec3_the_cases_with_a_short_key(void)
{
    fill_bytes(g_key, 0x0Bu, 20u);
    expect_hmac(g_key, 20u, (const uint8_t *)"Hi There", 8u, "b617318655057264e28bc0b6fb378c8ef146be00");
    expect_hmac((const uint8_t *)"Jefe", 4u, (const uint8_t *)"what do ya want for nothing?", 28u,
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    fill_bytes(g_key, 0xAAu, 20u);
    fill_bytes(g_data, 0xDDu, 50u);
    expect_hmac(g_key, 20u, g_data, 50u, "125d7342b9ac11cd91a39af48aa17b4f63f175d3");
    for (uint8_t i = 0u; i < 25u; i++)
    {
        g_key[i] = (uint8_t)(i + 1u);
    }
    fill_bytes(g_data, 0xCDu, 50u);
    expect_hmac(g_key, 25u, g_data, 50u, "4c9007f4026250c6bc8414f9bf50c86c2d7235da");
    fill_bytes(g_key, 0x0Cu, 20u);
    expect_hmac(g_key, 20u, (const uint8_t *)"Test With Truncation", 20u, "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04");
}

// RFC 2202 sec 3, cases 6 and 7: a key of 80 octets, which RFC 2104 sec 2 hashes first.
void test_rfc2202_sec3_the_cases_with_a_key_past_the_block(void)
{
    fill_bytes(g_key, 0xAAu, 80u);
    expect_hmac(g_key, 80u, (const uint8_t *)"Test Using Larger Than Block-Size Key - Hash Key First", 54u,
                "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    expect_hmac(g_key, 80u,
                (const uint8_t *)"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", 73u,
                "e8e99d0f45237d786d6bbaa7965c7808bbff1a91");
}

void test_a_wipe_leaves_nothing_of_the_key(void)
{
    fill_bytes(g_key, 0xAAu, 20u);
    sha1.hmac_begin(WORK, g_key, 20u);
    sha1.wipe(WORK);
    for (size_t at = 0u; at < IDEMIP_SHA1_WORK_BYTES; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, WORK[at]);
    }
}
