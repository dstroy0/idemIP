// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// HKDF, RFC 5869, and HKDF-Expand-Label, RFC 8446 sec 7.1. The vectors are the three cases of RFC 5869 with SHA-256.
// The other values are from a second program, over the HMAC of OpenSSL.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/kdf/hkdf.h"
#include "src/sha256.h"

#include "support/hex.h"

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
static embed_u64 g_words[(IDEMIP_HKDF_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static void fill(embed_u8 *out, embed_word len, embed_u32 step, embed_u32 start)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * step) + start);
    }
}

typedef struct
{
    const char *salt;
    const char *ikm;
    const char *info;
    const char *prk;
    const char *okm;
} HkdfCase;

static const HkdfCase CASES[3] = {
    {"000102030405060708090a0b0c", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "f0f1f2f3f4f5f6f7f8f9",
     "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
     "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"},
    {"606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90919293949596979"
     "8999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
     "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f30313233343536373"
     "8393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
     "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecfd0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e"
     "8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
     "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
     "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b83"
     "67793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"},
    {"", "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "",
     "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
     "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"},
};
static const embed_u8 VALUES_256[32] = {
    0x53, 0x69, 0xaf, 0xd1, 0x08, 0x98, 0xc3, 0x7b, 0x99, 0x53, 0x72, 0xc8, 0x47, 0x08, 0x6d, 0x66,
    0x93, 0x1a, 0x73, 0x37, 0x95, 0xdb, 0xff, 0xeb, 0x29, 0x29, 0x69, 0xd3, 0xde, 0x28, 0xa5, 0x64,
};
#if IDEMIP_ENABLE_SHA512
static const embed_u8 VALUES_384[32] = {
    0xcb, 0xf5, 0x36, 0xed, 0xe6, 0x16, 0xc6, 0x7b, 0x7a, 0x7a, 0x5e, 0x4a, 0xf6, 0x3f, 0x71, 0x39,
    0x2f, 0x31, 0x81, 0xd8, 0xa6, 0xb9, 0xc4, 0xe6, 0xde, 0x56, 0x7a, 0x30, 0x04, 0x28, 0xff, 0x2f,
};
#endif

// RFC 5869 sec 2.2 and sec 2.3, with the vectors of sec A.1 to sec A.3.
void test_the_cases_of_rfc_5869(void)
{
    for (embed_word row = 0u; row < 3u; row++)
    {
        embed_u8 salt[80];
        embed_u8 ikm[80];
        embed_u8 info[80];
        embed_u8 prk[32];
        embed_u8 okm[82];
        embed_u8 got[83];
        const embed_word salt_len = from_hex(salt, CASES[row].salt);
        const embed_word ikm_len = from_hex(ikm, CASES[row].ikm);
        const embed_word info_len = from_hex(info, CASES[row].info);
        const embed_word len = from_hex(okm, CASES[row].okm);
        from_hex(prk, CASES[row].prk);
        TEST_ASSERT_TRUE(hkdf.extract(WORK, IDEMIP_SHA256_LEN, salt, salt_len, ikm, ikm_len, got));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(prk, got, EMBED_SIZEOF(prk));
        got[len] = 0xEEu;
        TEST_ASSERT_TRUE(hkdf.expand(WORK, IDEMIP_SHA256_LEN, prk, info, info_len, got, len));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(okm, got, len);
        TEST_ASSERT_EQUAL_HEX8(0xEEu, got[len]);
    }
}

// A long salt, no salt, the lengths at each edge of a block, the longest output, and labels up to the longest one.
static void expect_values(embed_word size, const embed_u8 *want)
{
    static embed_u64 hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    static embed_u8 out[255u * 48u];
    static char long_label[250];
    embed_u8 *const hash = (embed_u8 *)(void *)hash_words;
    const embed_word lengths[7] = {0u, 1u, (embed_u16)((embed_u16)size - 1u), size, size + 1u, 3u * size, 255u * size};
    const embed_word label_lengths[3] = {12u, size, 100u};
    embed_u8 secret[48];
    embed_u8 salt[200];
    embed_u8 ikm[77];
    embed_u8 info[90];
    embed_u8 empty[32];
    embed_u8 context[255];
    from_hex(empty, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    EMBED_CALL(memor.set, MemoriaCfg, .dst = context, .val = 'y', .bytes = EMBED_SIZEOF(context));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_label, .val = 'x', .bytes = EMBED_SIZEOF(long_label) - 1u);
    const HkdfLabel labels[4] = {
        {.secret = secret,
         .prefix = "tls13 ",
         .label = "derived",
         .context = empty,
         .context_len = EMBED_SIZEOF(empty)},
        {.secret = secret, .prefix = "tls13 ", .label = "key"},
        {.secret = secret, .prefix = "dtls13", .label = "sn"},
        {.secret = secret,
         .prefix = "tls13 ",
         .label = long_label,
         .context = context,
         .context_len = EMBED_SIZEOF(context)},
    };
    fill(secret, EMBED_SIZEOF(secret), 7u, 1u);
    fill(salt, EMBED_SIZEOF(salt), 3u, 2u);
    fill(ikm, EMBED_SIZEOF(ikm), 5u, 3u);
    fill(info, EMBED_SIZEOF(info), 11u, 4u);
    sha256.begin(hash);
    TEST_ASSERT_TRUE(hkdf.extract(WORK, size, salt, EMBED_SIZEOF(salt), ikm, EMBED_SIZEOF(ikm), out));
    sha256.take(hash, out, size);
    TEST_ASSERT_TRUE(hkdf.extract(WORK, size, EMBED_NULL, 0u, EMBED_NULL, 0u, out));
    sha256.take(hash, out, size);
    for (embed_word row = 0u; row < 7u; row++)
    {
        TEST_ASSERT_TRUE(hkdf.expand(WORK, size, secret, info, lengths[row] % 90u, out, lengths[row]));
        sha256.take(hash, out, lengths[row]);
    }
    for (embed_word row = 0u; row < 4u; row++)
    {
        for (embed_word at = 0u; at < 3u; at++)
        {
            TEST_ASSERT_TRUE(hkdf.expand_label(WORK, size, &labels[row], out, label_lengths[at]));
            sha256.take(hash, out, label_lengths[at]);
        }
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(hash), IDEMIP_SHA256_LEN);
}

void test_each_hash_gives_the_values_of_the_second_program(void)
{
    expect_values(IDEMIP_SHA256_LEN, VALUES_256);
#if IDEMIP_ENABLE_SHA512
    expect_values(IDEMIP_SHA384_LEN, VALUES_384);
#endif
}

// RFC 5869 sec 2.3 has 255 blocks at most, and RFC 8446 sec 7.1 has labels and contexts of 255 octets at most. A hash
// that the module does not have is a refusal too.
void test_what_hkdf_refuses(void)
{
    static embed_u8 out[(255u * 48u) + 1u];
    static char long_label[251];
    static const embed_u8 secret[48] = {0u};
    HkdfLabel label = {.secret = secret, .prefix = "tls13 ", .label = long_label};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = long_label, .val = 'x', .bytes = EMBED_SIZEOF(long_label) - 1u);
    out[0] = 9u;
    TEST_ASSERT_FALSE(hkdf.expand(WORK, IDEMIP_SHA256_LEN, secret, EMBED_NULL, 0u, out, (255u * 32u) + 1u));
    TEST_ASSERT_FALSE(hkdf.expand(WORK, 20u, secret, EMBED_NULL, 0u, out, 1u));
    TEST_ASSERT_FALSE(hkdf.extract(WORK, 64u, EMBED_NULL, 0u, EMBED_NULL, 0u, out));
    TEST_ASSERT_FALSE(hkdf.expand_label(WORK, IDEMIP_SHA256_LEN, &label, out, 1u));
    label.label = "key";
    label.context = secret;
    label.context_len = 256u;
    TEST_ASSERT_FALSE(hkdf.expand_label(WORK, IDEMIP_SHA256_LEN, &label, out, 1u));
#if !IDEMIP_ENABLE_SHA512
    TEST_ASSERT_FALSE(hkdf.extract(WORK, 48u, EMBED_NULL, 0u, EMBED_NULL, 0u, out));
#endif
    TEST_ASSERT_EQUAL_HEX8(9u, out[0]);
}
