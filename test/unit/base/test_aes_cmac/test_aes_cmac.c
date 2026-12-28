// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// AES-128 as a CMAC. The values are the examples of RFC 4493 sec 4, which are those of NIST SP 800-38B, and seven more
// lengths from OpenSSL, which is an independent program.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/aes_cmac.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on a word so the planes are aligned.
static embed_u64 g_words[(IDEMIP_AES_CMAC_WORK_BYTES + 7u) / 8u];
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

static void from_hex(embed_u8 *out, const char *hex, embed_word len)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = hex_octet(hex, at);
    }
}

typedef struct
{
    embed_word len;
    const char *mac;
} CmacVector;

static const CmacVector g_rfc4493[4] = {
    {0u, "bb1d6929e95937287fa37d129b756746"},
    {16u, "070a16b46b4d4144f79bdd9dd04a287c"},
    {40u, "dfa66747de9ae63030ca32611497c827"},
    {64u, "51f0bebf7e3b9d92fc49741779363cfe"},
};
#define RFC4493_KEY "2b7e151628aed2a6abf7158809cf4f3c"
#define RFC4493_MSG                                                                                                    \
    "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"                                                 \
    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710"

// RFC 4493 sec 4: no octet, one full block, a short last block, and four full blocks. The parts that a message comes in
// do not change its MAC. The key is the one that FIPS 197 sec A.1 expands.
//
// RFC 4493 sec 2.2: "If the size of the input message block is equal to a positive multiple of the block size (namely,
// 128 bits), the last block shall be exclusive-OR'ed with K1 before processing." RFC 4493 sec 2.2: "Otherwise, the last
// block shall be padded with 10^i (notation is described in section 2.1) and exclusive-OR'ed with K2." RFC 4493
// sec 2.4: "If the input length is 0 (null), the number of blocks to be processed shall be 1, and the flag shall be
// marked as not-complete-block (false)."
void test_rfc4493_sec4_the_four_examples(void)
{
    embed_u8 key[16];
    embed_u8 msg[64];
    from_hex(key, RFC4493_KEY, EMBED_SIZEOF(key));
    from_hex(msg, RFC4493_MSG, EMBED_SIZEOF(msg));
    for (embed_word i = 0u; i < 4u; i++)
    {
        for (embed_word part = 1u; part <= 64u; part++)
        {
            const embed_word len = g_rfc4493[i].len;
            aes_cmac.begin(WORK, key);
            for (embed_word at = 0u; at < len; at += part)
            {
                const embed_word rest = len - at;
                aes_cmac.take(WORK, msg + at, (part < rest) ? part : rest);
            }
            expect_hex(g_rfc4493[i].mac, aes_cmac.finish(WORK), IDEMIP_AES_CMAC_LEN);
        }
    }
}

// Octet i of the message is 7i + 3, and octet i of the key is 13 times the length + 29i.
static const CmacVector g_openssl[7] = {
    {1u, "b805b29f7c7d6e7b65ef8740b9b0d62a"},    {15u, "7287aeb9ff5fe415ae924720c2d1c1ad"},
    {17u, "049828545b11ada56ff9960ee7ee8e73"},   {31u, "3d56dda01bb8b9bf032956981b9d19bf"},
    {33u, "849b285596c96db1feb709ee5a2c7a69"},   {255u, "318fa89c93af5ff486326782026c11e6"},
    {1000u, "5f3ed512d31c67db7bbaaff1d7bdc158"},
};

void test_other_keys_and_lengths_match_openssl(void)
{
    static embed_u8 msg[1000];
    embed_u8 key[16];
    for (embed_word at = 0u; at < EMBED_SIZEOF(msg); at++)
    {
        msg[at] = (embed_u8)((at * 7u) + 3u);
    }
    for (embed_word i = 0u; i < 7u; i++)
    {
        for (embed_word at = 0u; at < EMBED_SIZEOF(key); at++)
        {
            key[at] = (embed_u8)((g_openssl[i].len * 13u) + (at * 29u));
        }
        aes_cmac.begin(WORK, key);
        aes_cmac.take(WORK, msg, g_openssl[i].len);
        expect_hex(g_openssl[i].mac, aes_cmac.finish(WORK), IDEMIP_AES_CMAC_LEN);
    }
}
