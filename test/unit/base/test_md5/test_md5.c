// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 1321 MD5 and RFC 2104 HMAC-MD5. The digests are the RFC 1321 Appendix A.5 test suite and the seven
// HMAC-MD5 cases of RFC 2202 sec 2.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/md5.h"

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
static embed_u64 g_words[(IDEMIP_MD5_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static embed_word text_len(const char *text)
{
    embed_word len = 0u;
    while (text[len] != 0)
    {
        len++;
    }
    return len;
}

// One octet of a digest that the RFC prints as hexadecimal text.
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

static void expect_hex(const char *hex, const embed_u8 *digest)
{
    for (embed_word at = 0u; at < IDEMIP_MD5_LEN; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(hex_octet(hex, at), digest[at]);
    }
}

typedef struct
{
    const char *text;
    const char *digest;
} Md5Vector;

static const Md5Vector g_suite[7] = {
    {"", "d41d8cd98f00b204e9800998ecf8427e"},
    {"a", "0cc175b9c0f1b6a831c399e269772661"},
    {"abc", "900150983cd24fb0d6963f7d28e17f72"},
    {"message digest", "f96b697d7cb7938d525a2f31aaf161d0"},
    {"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"},
    {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"},
    {"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
     "57edf4a22be3c955ac49da2e2107b67a"},
};

// RFC 1321 Appendix A.5. The sixth message leaves no room for the length in its block, and the seventh spans
// more than one block.
void test_rfc1321_a5_the_test_suite(void)
{
    for (embed_word i = 0u; i < 7u; i++)
    {
        md5.begin(WORK);
        md5.take(WORK, (const embed_u8 *)g_suite[i].text, text_len(g_suite[i].text));
        expect_hex(g_suite[i].digest, md5.finish(WORK));
    }
}

// The digest is over the message, and not over the parts it came in.
void test_the_parts_of_a_message_do_not_change_its_digest(void)
{
    const embed_u8 *const text = (const embed_u8 *)g_suite[6].text;
    for (embed_word part = 1u; part <= 80u; part++)
    {
        md5.begin(WORK);
        for (embed_word at = 0u; at < 80u; at += part)
        {
            md5.take(WORK, text + at, (embed_word)((part < 80u - at) ? part : (80u - at)));
        }
        expect_hex(g_suite[6].digest, md5.finish(WORK));
    }
}

static embed_u8 g_key[80];
static embed_u8 g_data[50];

static void expect_hmac(embed_word key_len, const embed_u8 *data, embed_word len, const char *hex)
{
    md5.hmac_begin(WORK, g_key, key_len);
    md5.take(WORK, data, len);
    expect_hex(hex, md5.hmac_finish(WORK));
}

// RFC 2202 sec 2, test cases 1 to 5: a key no longer than the block.
void test_rfc2202_sec2_the_cases_with_a_short_key(void)
{
    fill_bytes(g_key, 0x0Bu, 16u);
    expect_hmac(16u, (const embed_u8 *)"Hi There", 8u, "9294727a3638bb1c13f48ef8158bfc9d");

    static const char jefe[] = "Jefe";
    for (embed_word i = 0u; i < 4u; i++)
    {
        g_key[i] = (embed_u8)jefe[i];
    }
    expect_hmac(4u, (const embed_u8 *)"what do ya want for nothing?", 28u, "750c783e6ab0b503eaa86e310a5db738");

    fill_bytes(g_key, 0xAAu, 16u);
    fill_bytes(g_data, 0xDDu, 50u);
    expect_hmac(16u, g_data, 50u, "56be34521d144c88dbb8c733f0e8b3f6");

    for (embed_u8 i = 0u; i < 25u; i++)
    {
        g_key[i] = (embed_u8)(i + 1u);
    }
    fill_bytes(g_data, 0xCDu, 50u);
    expect_hmac(25u, g_data, 50u, "697eaf0aca3a3aea3a75164746ffaa79");

    fill_bytes(g_key, 0x0Cu, 16u);
    expect_hmac(16u, (const embed_u8 *)"Test With Truncation", 20u, "56461ef2342edc00f9bab995690efd4c");
}

// RFC 2202 sec 2, test cases 6 and 7: a key of 80 octets, which RFC 2104 sec 2 hashes first.
void test_rfc2202_sec2_the_cases_with_a_key_past_the_block(void)
{
    fill_bytes(g_key, 0xAAu, 80u);
    expect_hmac(80u, (const embed_u8 *)"Test Using Larger Than Block-Size Key - Hash Key First", 54u,
                "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd");
    expect_hmac(80u, (const embed_u8 *)"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", 73u,
                "6f630fad67cda0ee1fb1f562db3aa53e");
}
