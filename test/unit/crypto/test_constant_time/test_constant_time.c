// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The time of the cryptography does not depend on a key or on a message. Each case marks its key and its message as
// secret with support/secret.h, and compares the result with a published value. In the build of IDEMIP_CONSTANT_TIME a
// branch or an address that a secret decides stops the suite. test/constant_time/leak.c proves that the build sees one.
//
// The length of a key and of a message is no secret. MemorySanitizer does not see the time of one instruction, such as
// a multiplication or a division that takes longer for some operands.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/aes_cmac.h"
#include "src/crypto/hash/md4.h"
#include "src/crypto/hash/sha3.h"
#include "src/crypto/hash/sha512.h"
#include "src/md5.h"
#include "src/sha1.h"
#include "src/sha256.h"

#include "support/rfc4231.h"
#include "support/secret.h"
#include <unity.h>

#define SECRET_MAX 256u
#define SET_BYTES 1024u

static uint8_t g_key[SECRET_MAX];
static uint8_t g_text[SECRET_MAX];
static uint64_t g_set[SET_BYTES / 8u];
#define SET ((uint8_t *)(void *)g_set)

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_key, .val = 0, .bytes = sizeof g_key);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_text, .val = 0, .bytes = sizeof g_text);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_set, .val = 0, .bytes = sizeof g_set);
}

void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// A secret copy of a public vector, which keeps no mark on the vector itself.
static const uint8_t *secret(uint8_t *copy, const uint8_t *from, size_t len)
{
    TEST_ASSERT_TRUE(len <= SECRET_MAX);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = from, .bytes = len);
    secret_mark(copy, len);
    return copy;
}

// The result came from the secret, and it is the published value.
static void expect(const uint8_t *want, const uint8_t *got, size_t len)
{
    TEST_ASSERT_TRUE_MESSAGE(secret_reached(got, len), "the mark of the secret did not reach the result");
    secret_reveal(got, len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, got, len);
}

static const uint8_t HMAC_TEXT[] = "what do ya want for nothing?";
#define HMAC_TEXT_LEN (sizeof HMAC_TEXT - 1u)
#if IDEMIP_ENABLE_SHA3 || IDEMIP_ENABLE_MD4
static const uint8_t ABC[3] = {'a', 'b', 'c'};
#endif

// FIPS 197 sec 6.4: "Protecting implementations of the AES algorithm against implementation attacks where applicable
// should be considered." The vectors are those of RFC 4493 sec 4 for 40 and 64 octets, so both subkeys have a case.
void test_the_time_of_aes_cmac_shows_no_secret(void)
{
    static const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t text[64] = {
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
        0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
        0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
    };
    static const uint8_t mac40[16] = {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                                      0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27};
    static const uint8_t mac64[16] = {0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
                                      0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe};
    aes_cmac.begin(SET, secret(g_key, key, sizeof key));
    aes_cmac.take(SET, secret(g_text, text, sizeof text), 40u);
    expect(mac40, aes_cmac.finish(SET), sizeof mac40);
    aes_cmac.begin(SET, g_key);
    aes_cmac.take(SET, g_text, 64u);
    expect(mac64, aes_cmac.finish(SET), sizeof mac64);
    aes_cmac.wipe(SET);
}

// RFC 2202 sec 2, test case 2 of HMAC-MD5.
void test_the_time_of_hmac_md5_shows_no_secret(void)
{
    static const uint8_t mac[IDEMIP_MD5_LEN] = {0x75, 0x0c, 0x78, 0x3e, 0x6a, 0xb0, 0xb5, 0x03,
                                                0xea, 0xa8, 0x6e, 0x31, 0x0a, 0x5d, 0xb7, 0x38};
    md5.hmac_begin(SET, secret(g_key, HMAC2_KEY, sizeof HMAC2_KEY), sizeof HMAC2_KEY);
    md5.take(SET, secret(g_text, HMAC_TEXT, HMAC_TEXT_LEN), HMAC_TEXT_LEN);
    expect(mac, md5.hmac_finish(SET), sizeof mac);
    md5.wipe(SET);
}

// RFC 2202 sec 3, test case 2 of HMAC-SHA-1.
void test_the_time_of_hmac_sha1_shows_no_secret(void)
{
    static const uint8_t mac[IDEMIP_SHA1_LEN] = {0xef, 0xfc, 0xdf, 0x6a, 0xe5, 0xeb, 0x2f, 0xa2, 0xd2, 0x74,
                                                 0x16, 0xd5, 0xf1, 0x84, 0xdf, 0x9c, 0x25, 0x9a, 0x7c, 0x79};
    sha1.hmac_begin(SET, secret(g_key, HMAC2_KEY, sizeof HMAC2_KEY), sizeof HMAC2_KEY);
    sha1.take(SET, secret(g_text, HMAC_TEXT, HMAC_TEXT_LEN), HMAC_TEXT_LEN);
    expect(mac, sha1.hmac_finish(SET), sizeof mac);
    sha1.wipe(SET);
}

// The cases of RFC 4231, which include a key longer than the block of each hash.
void test_the_time_of_hmac_sha2_shows_no_secret(void)
{
    for (size_t i = 0u; i < sizeof HMAC_CASES / sizeof HMAC_CASES[0]; i++)
    {
        const HmacCase *const one = &HMAC_CASES[i];
        const uint8_t *const key = secret(g_key, one->key, one->key_len);
        const uint8_t *const text = secret(g_text, one->text, one->text_len);
        sha256.hmac_begin(SET, key, one->key_len);
        sha256.take(SET, text, one->text_len);
        expect(one->sha256, sha256.hmac_finish(SET), one->cut ? one->cut : IDEMIP_SHA256_LEN);
        sha256.stream_wipe(SET);
#if IDEMIP_ENABLE_SHA512
        sha512.hmac_begin384(SET, key, one->key_len);
        sha512.take(SET, text, one->text_len);
        expect(one->sha384, sha512.hmac_finish(SET), one->cut ? one->cut : IDEMIP_SHA384_LEN);
        sha512.hmac_begin(SET, key, one->key_len);
        sha512.take(SET, text, one->text_len);
        expect(one->sha512, sha512.hmac_finish(SET), one->cut ? one->cut : IDEMIP_SHA512_LEN);
        sha512.wipe(SET);
#endif
    }
}

// SHA3-256 of "abc", from the example values of NIST, and the first 32 octets of SHAKE128 of the same message.
void test_the_time_of_the_sponge_shows_no_secret(void)
{
#if IDEMIP_ENABLE_SHA3
    static const uint8_t digest[IDEMIP_SHA3_256_LEN] = {
        0x3a, 0x98, 0x5d, 0xa7, 0x4f, 0xe2, 0x25, 0xb2, 0x04, 0x5c, 0x17, 0x2d, 0x6b, 0xd3, 0x90, 0xbd,
        0x85, 0x5f, 0x08, 0x6e, 0x3e, 0x9d, 0x52, 0x5b, 0x46, 0xbf, 0xe2, 0x45, 0x11, 0x43, 0x15, 0x32,
    };
    static const uint8_t output[32] = {
        0x58, 0x81, 0x09, 0x2d, 0xd8, 0x18, 0xbf, 0x5c, 0xf8, 0xa3, 0xdd, 0xb7, 0x93, 0xfb, 0xcb, 0xa7,
        0x40, 0x97, 0xd5, 0xc5, 0x26, 0xa6, 0xd3, 0x5f, 0x97, 0xb8, 0x33, 0x51, 0x94, 0x0f, 0x2c, 0xc8,
    };
    uint8_t out[32];
    const uint8_t *const text = secret(g_text, ABC, sizeof ABC);
    TEST_ASSERT_TRUE(sha3.digest(SET, text, sizeof ABC, out, sizeof digest));
    expect(digest, out, sizeof digest);
    TEST_ASSERT_TRUE(sha3.xof(SET, IDEMIP_SHAKE128_RATE, text, sizeof ABC, out, sizeof out));
    expect(output, out, sizeof output);
    sha3.wipe(SET);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_SHA3 is 0");
#endif
}

// RFC 1320 Appendix A.5: "MD4 (\"abc\") = a448017aaf21d8525fc10ae87aa6729d".
void test_the_time_of_md4_shows_no_secret(void)
{
#if IDEMIP_ENABLE_MD4
    static const uint8_t digest[IDEMIP_MD4_LEN] = {0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52,
                                                   0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6, 0x72, 0x9d};
    md4.begin(SET);
    md4.take(SET, secret(g_text, ABC, sizeof ABC), sizeof ABC);
    expect(digest, md4.finish(SET), sizeof digest);
    md4.wipe(SET);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_MD4 is 0");
#endif
}

// TCP-AO and TCP Fast Open compare a MAC with span.eq. The time does not show which octet differs, and only the verdict
// comes out. The lengths put a part of the MAC in whole words and a part behind them.
void test_the_time_of_a_compare_shows_no_secret(void)
{
    for (size_t len = 1u; len <= 20u; len++)
    {
        for (size_t at = 0u; at <= len; at++)
        {
            setUp();
            // The place len is past the span, so the two spans are equal there.
            g_text[at] = 0x80u;
            secret_mark(g_key, sizeof g_key);
            secret_mark(g_text, sizeof g_text);
            embed_bool same = span.eq(g_key, g_text, len);
            TEST_ASSERT_TRUE(secret_reached(&same, sizeof same));
            secret_reveal(&same, sizeof same);
            TEST_ASSERT_EQUAL_INT((at == len) ? EMBED_TRUE : EMBED_FALSE, same);
        }
    }
}
