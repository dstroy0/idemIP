// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static embed_u64 g_words[(IDEMIP_SHA1_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

// One octet of a value that the document prints as hexadecimal text.
static embed_u8 hex_octet(const char *hex, embed_word at)
{
    embed_u8 value = 0u;
    for (embed_word digit = 0u; digit < 2u; digit++)
    {
        const char glyph = hex[(at * 2u) + digit];
        value = (embed_u8)((value << 4) | (embed_u8)((glyph <= '9') ? (glyph - '0') : (glyph - 'a' + 10)));
    }
    return value;
}

static void expect_hex(const char *hex, const embed_u8 *got, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(hex_octet(hex, at), got[at]);
    }
}

static const embed_u8 g_two_blocks[] = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
#define TWO_BLOCKS_HEX "84983e441c3bd26ebaae4aa1f95129e5e54670f1"

// The message of no octet, of one block, of two blocks where the length has no room in the first, and of one million
// octets.
void test_the_digests_that_nist_publishes(void)
{
    static embed_u8 run[1000];
    sha1.begin(WORK);
    expect_hex("da39a3ee5e6b4b0d3255bfef95601890afd80709", sha1.finish(WORK), IDEMIP_SHA1_LEN);
    sha1.begin(WORK);
    sha1.take(WORK, (const embed_u8 *)"abc", 3u);
    expect_hex("a9993e364706816aba3e25717850c26c9cd0d89d", sha1.finish(WORK), IDEMIP_SHA1_LEN);
    sha1.begin(WORK);
    sha1.take(WORK, g_two_blocks, 56u);
    expect_hex(TWO_BLOCKS_HEX, sha1.finish(WORK), IDEMIP_SHA1_LEN);
    fill_bytes(run, 'a', EMBED_SIZEOF(run));
    sha1.begin(WORK);
    for (embed_word i = 0u; i < 1000u; i++)
    {
        sha1.take(WORK, run, EMBED_SIZEOF(run));
    }
    expect_hex("34aa973cd4c4daa4f61eeb2bdbad27316534016f", sha1.finish(WORK), IDEMIP_SHA1_LEN);
}

// The digest is over the message, and not over the parts it came in.
void test_the_parts_of_a_message_do_not_change_its_digest(void)
{
    for (embed_word part = 1u; part <= 56u; part++)
    {
        sha1.begin(WORK);
        for (embed_word at = 0u; at < 56u; at += part)
        {
            sha1.take(WORK, g_two_blocks + at, (embed_word)((part < 56u - at) ? part : (56u - at)));
        }
        expect_hex(TWO_BLOCKS_HEX, sha1.finish(WORK), IDEMIP_SHA1_LEN);
    }
}

static embed_u8 g_key[80];
static embed_u8 g_data[50];

static void expect_hmac(const embed_u8 *key, embed_word key_len, const embed_u8 *data, embed_word len, const char *hex)
{
    sha1.hmac_begin(WORK, key, key_len);
    sha1.take(WORK, data, len);
    expect_hex(hex, sha1.hmac_finish(WORK), IDEMIP_SHA1_LEN);
}

// RFC 2202 sec 3, cases 1 to 5: a key no longer than the block.
void test_rfc2202_sec3_the_cases_with_a_short_key(void)
{
    fill_bytes(g_key, 0x0Bu, 20u);
    expect_hmac(g_key, 20u, (const embed_u8 *)"Hi There", 8u, "b617318655057264e28bc0b6fb378c8ef146be00");
    expect_hmac((const embed_u8 *)"Jefe", 4u, (const embed_u8 *)"what do ya want for nothing?", 28u,
                "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    fill_bytes(g_key, 0xAAu, 20u);
    fill_bytes(g_data, 0xDDu, 50u);
    expect_hmac(g_key, 20u, g_data, 50u, "125d7342b9ac11cd91a39af48aa17b4f63f175d3");
    for (embed_u8 i = 0u; i < 25u; i++)
    {
        g_key[i] = (embed_u8)(i + 1u);
    }
    fill_bytes(g_data, 0xCDu, 50u);
    expect_hmac(g_key, 25u, g_data, 50u, "4c9007f4026250c6bc8414f9bf50c86c2d7235da");
    fill_bytes(g_key, 0x0Cu, 20u);
    expect_hmac(g_key, 20u, (const embed_u8 *)"Test With Truncation", 20u, "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04");
}

// RFC 2202 sec 3, cases 6 and 7: a key of 80 octets, which RFC 2104 sec 2 hashes first.
void test_rfc2202_sec3_the_cases_with_a_key_past_the_block(void)
{
    fill_bytes(g_key, 0xAAu, 80u);
    expect_hmac(g_key, 80u, (const embed_u8 *)"Test Using Larger Than Block-Size Key - Hash Key First", 54u,
                "aa4ae5e15272d00e95705637ce8a3b55ed402112");
    expect_hmac(g_key, 80u,
                (const embed_u8 *)"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", 73u,
                "e8e99d0f45237d786d6bbaa7965c7808bbff1a91");
}
