// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
static uint64_t g_words[(IDEMIP_AES_CMAC_WORK_BYTES + 7u) / 8u];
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

static void from_hex(uint8_t *out, const char *hex, size_t len)
{
    for (size_t at = 0u; at < len; at++)
    {
        out[at] = hex_octet(hex, at);
    }
}

typedef struct
{
    size_t len;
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
void test_rfc4493_sec4_the_four_examples(void)
{
    uint8_t key[16];
    uint8_t msg[64];
    from_hex(key, RFC4493_KEY, sizeof key);
    from_hex(msg, RFC4493_MSG, sizeof msg);
    for (size_t i = 0u; i < 4u; i++)
    {
        for (size_t part = 1u; part <= 64u; part++)
        {
            const size_t len = g_rfc4493[i].len;
            aes_cmac.begin(WORK, key);
            for (size_t at = 0u; at < len; at += part)
            {
                aes_cmac.take(WORK, msg + at, (part < len - at) ? part : (len - at));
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
    static uint8_t msg[1000];
    uint8_t key[16];
    for (size_t at = 0u; at < sizeof msg; at++)
    {
        msg[at] = (uint8_t)((at * 7u) + 3u);
    }
    for (size_t i = 0u; i < 7u; i++)
    {
        for (size_t at = 0u; at < sizeof key; at++)
        {
            key[at] = (uint8_t)((g_openssl[i].len * 13u) + (at * 29u));
        }
        aes_cmac.begin(WORK, key);
        aes_cmac.take(WORK, msg, g_openssl[i].len);
        expect_hex(g_openssl[i].mac, aes_cmac.finish(WORK), IDEMIP_AES_CMAC_LEN);
    }
}

// SP 800-38B sec 5.3: "Any intermediate value in the computation of the subkey, in particular, CIPHK(0b), shall also be
// secret." Sec 6.1 has it as "any intermediate value in the computation of the subkey, in particular, CIPHK(0b), shall
// be secret".
void test_a_wipe_leaves_nothing_of_the_key(void)
{
    uint8_t key[16];
    from_hex(key, RFC4493_KEY, sizeof key);
    aes_cmac.begin(WORK, key);
    aes_cmac.wipe(WORK);
    for (size_t at = 0u; at < IDEMIP_AES_CMAC_WORK_BYTES; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, WORK[at]);
    }
}
