// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The Diffie-Hellman exchange on P-256. The vector is that of RFC 5903 sec 8.1, and OpenSSL gives the values of the
// sweep.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/ecdh_p256.h"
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

static embed_u64 g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((embed_u8 *)(void *)g_hash_words)

// The working set, on eight octets so its words are aligned.
static embed_u64 g_words[(IDEMIP_ECDH_P256_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static const char *const SECRET_I = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
static const char *const SECRET_R = "c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53";
static const char *const KEY_I = "04dad0b65394221cf9b051e1feca5787d098dfe637fc90b9ef945d0c37725811805271a0461cdb8252d61"
                                 "f1c456fa3e59ab1f45b33accf5f58389e0577b8990bb3";
static const char *const KEY_R = "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e815"
                                 "7854c13c58d6aac23f046ada30f8353e74f33039872ab";
static const char *const SHARED = "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de";
static const char *const BAD_KEYS[5] = {
    "0560fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f51"
    "77a3c294d4462299", // another first octet
    "04ffffffff00000001000000000000000000000001000000000000000000000004459243b9aa581806fe913bce99817ade11ca503c64d9a3c5"
    "33415c083248fbcc", // x is not less than p
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6ffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffff", // y is not less than p
    "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f51"
    "77a3c294d4462290", // no point of the curve
    "040000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
    "0000000000000000", // zeros
};
static const embed_u8 SWEEP[32] = {
    0x70, 0x52, 0x86, 0x73, 0x80, 0x62, 0x6a, 0x88, 0x39, 0x5c, 0x41, 0xaf, 0x02, 0x01, 0x05, 0x4b,
    0xe2, 0xef, 0x2f, 0xec, 0xb9, 0xca, 0x80, 0x74, 0xb3, 0xa2, 0x8f, 0x8d, 0x10, 0x23, 0x70, 0xfa,
};

// RFC 5903 sec 7: "The Diffie-Hellman shared secret value consists of the x value of the Diffie-Hellman common value."
//
// RFC 5903 sec 7: "Each component MUST have bit length as given in the following table."
void test_the_vector_of_rfc_5903(void)
{
    embed_u8 secret[2][IDEMIP_ECDH_P256_LEN];
    embed_u8 key[2][IDEMIP_ECDH_P256_PUBLIC_LEN];
    embed_u8 want[IDEMIP_ECDH_P256_LEN];
    embed_u8 out[IDEMIP_ECDH_P256_PUBLIC_LEN];
    from_hex(secret[0], SECRET_I);
    from_hex(secret[1], SECRET_R);
    from_hex(key[0], KEY_I);
    from_hex(key[1], KEY_R);
    from_hex(want, SHARED);
    for (embed_word side = 0u; side < 2u; side++)
    {
        TEST_ASSERT_TRUE(ecdh_p256.public_key(WORK, secret[side], out));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(key[side], out, EMBED_SIZEOF(key[side]));
        TEST_ASSERT_TRUE(ecdh_p256.shared(WORK, secret[side], key[1u - side], out));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, EMBED_SIZEOF(want));
    }
}

static void secret_of(embed_u8 *out, const char *name, embed_u8 row)
{
    sha256.begin(HASH);
    sha256.take(HASH, (const embed_u8 *)name, 3u);
    sha256.take(HASH, &row, 1u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha256.finish(HASH), .size = 32u);
}

void test_twenty_exchanges_give_the_secrets_of_openssl(void)
{
    static embed_u64 running[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    embed_u8 *const all = (embed_u8 *)(void *)running;
    sha256.begin(all);
    for (embed_u8 row = 0u; row < 20u; row++)
    {
        embed_u8 one[32];
        embed_u8 two[32];
        embed_u8 key[IDEMIP_ECDH_P256_PUBLIC_LEN];
        embed_u8 out[IDEMIP_ECDH_P256_LEN];
        secret_of(one, "one", row);
        secret_of(two, "two", row);
        TEST_ASSERT_TRUE(ecdh_p256.public_key(WORK, one, key));
        sha256.take(all, key, EMBED_SIZEOF(key));
        TEST_ASSERT_TRUE(ecdh_p256.public_key(WORK, two, key));
        TEST_ASSERT_TRUE(ecdh_p256.shared(WORK, one, key, out));
        sha256.take(all, out, EMBED_SIZEOF(out));
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(all), EMBED_SIZEOF(SWEEP));
}

void test_a_key_or_a_secret_out_of_its_range_is_refused(void)
{
    embed_u8 secret[IDEMIP_ECDH_P256_LEN];
    embed_u8 key[IDEMIP_ECDH_P256_PUBLIC_LEN];
    embed_u8 out[IDEMIP_ECDH_P256_PUBLIC_LEN];
    from_hex(secret, SECRET_I);
    for (embed_word row = 0u; row < EMBED_SIZEOF(BAD_KEYS) / EMBED_SIZEOF(BAD_KEYS[0]); row++)
    {
        from_hex(key, BAD_KEYS[row]);
        TEST_ASSERT_FALSE(ecdh_p256.shared(WORK, secret, key, out));
    }
    from_hex(key, KEY_R);
    static const char *const edge[2] = {
        "0000000000000000000000000000000000000000000000000000000000000000",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
    };
    for (embed_word row = 0u; row < 2u; row++)
    {
        from_hex(secret, edge[row]);
        TEST_ASSERT_FALSE(ecdh_p256.shared(WORK, secret, key, out));
        TEST_ASSERT_FALSE(ecdh_p256.public_key(WORK, secret, out));
    }
}

// The source of random octets. It has none where g_dry is true.
static embed_u8 g_random[32];
static embed_bool g_dry;
static embed_bool draw(embed_u8 *out, embed_word len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = g_random, .size = len);
    return (embed_bool)!g_dry;
}

// FIPS 186-5 sec A.2.2 steps 1c to 6c. FIPS 186-5 sec A.4.2 steps 1b to 6b.
//
// The random number x gives the secret x + 1. It is good from 0 to n - 2.
//
// FIPS 186-5 sec 6.2.1 has the key pair. FIPS 186-5 sec A.2.2 step 1. FIPS 186-5 sec A.2.2 steps 1b to 2b. FIPS 186-5
// sec A.4.2 steps 1 to 2.
//
// FIPS 186-5 sec 3.1: "Each intended signatory shall obtain a digital signature key pair".
//
// FIPS 186-5 sec A.2: "One of these two methods shall be used to generate d and Q for both ECDSA and deterministic
// ECDSA."
//
// FIPS 186-5 sec A.2.2: "invalid values for d and Q should be returned". They are zeros here.
void test_a_new_key_comes_from_the_random_octets(void)
{
    static const char *const good[3][2] = {
        {"0000000000000000000000000000000000000000000000000000000000000000",
         "0000000000000000000000000000000000000000000000000000000000000001"},
        {"c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1432",
         "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433"},
        {"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
         "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"},
    };
    static const char *const bad[3] = {
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    embed_u8 want[65];
    embed_u8 secret[32];
    embed_u8 key[65];
    g_dry = EMBED_FALSE;
    for (embed_word at = 0u; at < 3u; at++)
    {
        from_hex(g_random, good[at][0]);
        TEST_ASSERT_TRUE(ecdh_p256.generate(WORK, draw, secret, key));
        from_hex(want, good[at][1]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, secret, EMBED_SIZEOF(secret));
        TEST_ASSERT_TRUE(ecdh_p256.public_key(WORK, secret, want));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, key, EMBED_SIZEOF(key));
    }
    for (embed_word at = 0u; at < 3u; at++)
    {
        from_hex(g_random, bad[at]);
        TEST_ASSERT_FALSE(ecdh_p256.generate(WORK, draw, secret, key));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, secret, EMBED_SIZEOF(secret));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, key, EMBED_SIZEOF(key));
    }
    from_hex(g_random, good[1][0]);
    key[0] = 1u;
    g_dry = EMBED_TRUE;
    TEST_ASSERT_FALSE(ecdh_p256.generate(WORK, draw, secret, key));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, secret, EMBED_SIZEOF(secret));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, key, EMBED_SIZEOF(key));
}
