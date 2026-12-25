// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The deterministic ECDSA of FIPS 186-5 on P-256. The vectors are those of RFC 6979 sec A.2.5, and OpenSSL gives the
// values of the sweep.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/ecdsa_p256.h"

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

static uint64_t g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((uint8_t *)(void *)g_hash_words)

// The working set, on eight octets so its words are aligned.
static uint64_t g_words[(IDEMIP_ECDSA_P256_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

#define ZEROS "0000000000000000000000000000000000000000000000000000000000000000"
#define ORDER "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"

typedef struct
{
    size_t len;
    const char *message;
    const char *secret;
    const char *key;
    const char *sig;
} Row;

static const Row ROWS[3] = {
    {6u, "sample", "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
     "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5"
     "177a3c294d4462299",
     "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064"
     "dc4ab2f843acda8"},
    {4u, "test", "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
     "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5"
     "177a3c294d4462299",
     "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367019f4113742a2b14bd25926b49c649155f267e60d3814b4c0"
     "cc84250e46f0083"},
    {6u, "sample", "42424242424242424242424242424242424242424242424200000000138d7fd7",
     "04412a25fb902b6723d8da69b1fe8a7e2b4c99b37b2432fe31503c08eab9609c2d088e3ae131a6ef6d6996b92ba25d0ec14c6c8db630d0f09"
     "a6f3a66cd16c005da",
     "2e555805c84a97cab46081ad343587368558dd82397914ab1657d4e02b48bbc7f594e30cc9e3a50cd97b5a9f161c32ed19e7949275de72c56"
     "a0635a3e6c333d3"},
};
static const char *const IDENTITY = "28815b9a52dcc43d91fe0e07a91bb000f5f475306723ba5e6392aee8be90ee9c000000000000000000"
                                    "0000000000000000000000000000000000000000003039";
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
static const uint8_t SWEEP[32] = {
    0xd2, 0x3e, 0x52, 0xd3, 0x3a, 0x8d, 0x75, 0x0c, 0x3f, 0xde, 0x8b, 0x77, 0x5a, 0xd6, 0x17, 0x39,
    0x06, 0x71, 0x22, 0xb8, 0xe5, 0xc4, 0x7e, 0xf4, 0x5d, 0x5c, 0x53, 0x06, 0xc1, 0xff, 0x78, 0x07,
};

// FIPS 186-5 sec 6.4.1 steps 1b to 12b. FIPS 186-5 sec A.3.3 steps 1b to 5b. RFC 6979 sec 3.2 steps a to h.
//
// FIPS 186-5 sec 6.3: "shall be generated prior to the generation of each digital signature for use during the
// signature generation process."
//
// FIPS 186-5 sec A.2.2 steps 5c to 6c. The first two rows are those of RFC 6979 sec A.2.5. The key of the third one has
// a first candidate that is not less than n, and OpenSSL gives the same signature.
//
// FIPS 186-5 sec B.2.4 steps 1 to 2. FIPS 186-5 sec B.2.4 step 1b. FIPS 186-5 sec B.2.4 steps 1c to 6c.
//
// FIPS 186-5 sec 3.2: "a message digest shall be generated on the information to be signed".
//
// FIPS 186-5 sec 3.3: "a message digest shall be generated on the data whose signature is to be verified".
//
// FIPS 186-5 sec 6.1.1: "A hash function that provides a lower security strength than is associated with the bit length
// of n shall not be used."
//
// FIPS 186-5 sec 6.4: "An approved hash function or an XOF shall be used during the generation of digital signatures."
// SHA-256 and the curve have the same strength, as "should be the same" and "ordinarily should not be used" ask.
//
// FIPS 186-5 sec 6.3.2 has the function of the message and of the private key.
//
// FIPS 186-5 sec 3.2: "additional information shall be obtained" and "a random per-message secret number shall be
// obtained for ECDSA".
//
// FIPS 186-5 sec 6.4.1: "A value k shall be generated at each invocation of the signature generation algorithm."
//
// FIPS 186-5 sec A.3: "one of these two methods or another approved method shall be used" and "The cryptographic
// routine in which these values are used shall know which of these methods has been used."
//
// FIPS 186-5 sec A.3.3: "HMAC_DRBG shall be used with the same hash function as the one used to process the message M".
//
// FIPS 186-5 sec 3: "Digital signature generation shall be performed as discussed in Section 3.2."
//
// FIPS 186-5 sec 3.2: "a digital signature shall be generated in accordance with this standard."
//
// FIPS 186-5 sec 6.3: "This secret number shall be protected from unauthorized disclosure and modification."
//
// FIPS 186-5 sec 6.4 steps 1 to 5. FIPS 186-5 sec 6.4: "shall be generated as specified in Section 6.4.1".
//
// FIPS 186-5 sec 6.4.1: "shall be protected from unauthorized disclosure and modification" and "However, should it
// occur, the signature generation algorithm aborts and outputs failure."
//
// FIPS 186-5 sec 6.4: "An approved hash function or an XOF shall be used during the generation of digital signatures."
// "The security strength associated with the bit length of n and the security strength of the hash function (or XOF)
// should be the same". SHA-256 and the curve have the same strength.
//
// FIPS 186-5 sec 6.4: "ordinarily should not be used".
//
// FIPS 186-5 sec A.3.3 steps 1 to 3 have the inputs.
//
// FIPS 186-5 sec 6.4.1 steps 1 to 3 have the inputs.
void test_the_published_signatures(void)
{
    for (size_t at = 0u; at < sizeof ROWS / sizeof ROWS[0]; at++)
    {
        const uint8_t *const message = (const uint8_t *)ROWS[at].message;
        uint8_t secret[IDEMIP_ECDSA_P256_SECRET_LEN];
        uint8_t key[IDEMIP_ECDSA_P256_PUBLIC_LEN];
        uint8_t want[IDEMIP_ECDSA_P256_SIG_LEN];
        uint8_t out[IDEMIP_ECDSA_P256_PUBLIC_LEN];
        from_hex(secret, ROWS[at].secret);
        from_hex(key, ROWS[at].key);
        from_hex(want, ROWS[at].sig);
        TEST_ASSERT_TRUE(ecdsa_p256.public_key(WORK, secret, out));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(key, out, sizeof key);
        TEST_ASSERT_TRUE(ecdsa_p256.sign(WORK, secret, message, ROWS[at].len, out));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, sizeof want);
        TEST_ASSERT_TRUE(ecdsa_p256.verify(WORK, key, message, ROWS[at].len, want));
    }
}

static void fill(uint8_t *out, size_t len, size_t step, size_t start)
{
    for (size_t at = 0u; at < len; at++)
    {
        out[at] = (uint8_t)((at * step) + start);
    }
}

// FIPS 186-5 sec 6.4.2 steps 1b to 9b.
//
// FIPS 186-5 sec 3: "Digital signature verification and validation shall be performed as discussed in Section 3.3."
//
// FIPS 186-5 sec 3.3: "the digital signature shall be considered valid" and "the digital signature shall be considered
// invalid".
//
// FIPS 186-5 sec 6.4: "A digital signature shall be verified as specified in Section 6.4.2".
//
// FIPS 186-5 sec 6.4.2 steps 1 to 3 have the inputs.
void test_forty_keys_give_the_signatures_of_openssl(void)
{
    static uint64_t running[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    uint8_t *const all = (uint8_t *)(void *)running;
    sha256.begin(all);
    for (uint8_t row = 0u; row < 40u; row++)
    {
        uint8_t message[200];
        uint8_t key[IDEMIP_ECDSA_P256_PUBLIC_LEN];
        uint8_t sig[IDEMIP_ECDSA_P256_SIG_LEN];
        const size_t len = (size_t)row * 5u;
        fill(message, len + 1u, 7u, row); // the second verification reads one octet more
        sha256.begin(HASH);
        sha256.take(HASH, (const uint8_t *)"ecdsa", 5u);
        sha256.take(HASH, &row, 1u);
        const uint8_t *const secret = sha256.finish(HASH);
        TEST_ASSERT_TRUE(ecdsa_p256.public_key(WORK, secret, key));
        TEST_ASSERT_TRUE(ecdsa_p256.sign(WORK, secret, message, len, sig));
        TEST_ASSERT_TRUE(ecdsa_p256.verify(WORK, key, message, len, sig));
        TEST_ASSERT_FALSE(ecdsa_p256.verify(WORK, key, message, len + 1u, sig));
        sha256.take(all, key, sizeof key);
        sha256.take(all, sig, sizeof sig);
        sig[row] ^= 0x10u;
        TEST_ASSERT_FALSE(ecdsa_p256.verify(WORK, key, message, len, sig));
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(all), sizeof SWEEP);
}

static embed_bool verify(const char *key_hex, const char *sig_hex)
{
    uint8_t key[IDEMIP_ECDSA_P256_PUBLIC_LEN];
    uint8_t sig[IDEMIP_ECDSA_P256_SIG_LEN];
    from_hex(key, key_hex);
    from_hex(sig, sig_hex);
    return ecdsa_p256.verify(WORK, key, (const uint8_t *)"sample", 6u, sig);
}

// FIPS 186-5 sec 6.4.2 step 1b. FIPS 186-5 sec 6.4.2 step 6b.
//
// FIPS 186-5 sec 6.4.2: "The validity of the public key Q should also be checked".
//
// FIPS 186-5 sec 3: "Digital signature verification and validation shall be performed as discussed in Section 3.3."
//
// FIPS 186-5 sec 3.3: "the digital signature shall be considered valid" and "the digital signature shall be considered
// invalid".
//
// FIPS 186-5 sec 6.4: "A digital signature shall be verified as specified in Section 6.4.2".
//
// FIPS 186-5 sec 6.4.2 steps 1 to 3 have the inputs.
void test_a_signature_and_a_key_out_of_their_range_are_refused(void)
{
    uint8_t sig[IDEMIP_ECDSA_P256_SIG_LEN];
    uint8_t key[IDEMIP_ECDSA_P256_PUBLIC_LEN];
    static const char *const edge[2] = {ZEROS, ORDER};
    from_hex(key, ROWS[0].key);
    for (size_t half = 0u; half < 2u; half++)
    {
        for (size_t row = 0u; row < 2u; row++)
        {
            from_hex(sig, ROWS[0].sig);
            from_hex(sig + (32u * half), edge[row]);
            TEST_ASSERT_FALSE(ecdsa_p256.verify(WORK, key, (const uint8_t *)"sample", 6u, sig));
        }
    }
    TEST_ASSERT_TRUE(verify(ROWS[0].key, ROWS[0].sig));
    TEST_ASSERT_FALSE(verify(ROWS[0].key, IDENTITY));
    for (size_t row = 0u; row < sizeof BAD_KEYS / sizeof BAD_KEYS[0]; row++)
    {
        TEST_ASSERT_FALSE(verify(BAD_KEYS[row], ROWS[0].sig));
    }
}

// FIPS 186-5 sec 6.4.1 has a private key in the interval from 1 to n - 1.
void test_a_private_key_out_of_its_range_is_refused(void)
{
    uint8_t secret[IDEMIP_ECDSA_P256_SECRET_LEN];
    uint8_t out[IDEMIP_ECDSA_P256_PUBLIC_LEN];
    static const char *const edge[2] = {ZEROS, ORDER};
    for (size_t row = 0u; row < 2u; row++)
    {
        from_hex(secret, edge[row]);
        TEST_ASSERT_FALSE(ecdsa_p256.public_key(WORK, secret, out));
        TEST_ASSERT_FALSE(ecdsa_p256.sign(WORK, secret, secret, 1u, out));
    }
    // The order has an odd low octet, so this is n - 1.
    secret[31] ^= 1u;
    TEST_ASSERT_TRUE(ecdsa_p256.public_key(WORK, secret, out));
    TEST_ASSERT_TRUE(ecdsa_p256.sign(WORK, secret, secret, 1u, out));
}

// FIPS 186-5 sec 6.4.1 step 10b.
//
// FIPS 186-5 sec 3: "Digital signature generation shall be performed as discussed in Section 3.2."
//
// FIPS 186-5 sec 3.2: "a digital signature shall be generated in accordance with this standard."
//
// FIPS 186-5 sec 6.3: "This secret number shall be protected from unauthorized disclosure and modification."
//
// FIPS 186-5 sec 6.4 steps 1 to 5. FIPS 186-5 sec 6.4: "shall be generated as specified in Section 6.4.1".
//
// FIPS 186-5 sec 6.4.1: "shall be protected from unauthorized disclosure and modification" and "However, should it
// occur, the signature generation algorithm aborts and outputs failure."
//
// FIPS 186-5 sec 6.4.1 steps 1 to 3 have the inputs.
void test_a_call_with_a_secret_leaves_zeros(void)
{
    uint8_t secret[IDEMIP_ECDSA_P256_SECRET_LEN];
    uint8_t out[IDEMIP_ECDSA_P256_PUBLIC_LEN];
    from_hex(secret, ROWS[0].secret);
    TEST_ASSERT_TRUE(ecdsa_p256.sign(WORK, secret, secret, 1u, out));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_ECDSA_P256_WORK_BYTES);
    TEST_ASSERT_TRUE(ecdsa_p256.public_key(WORK, secret, out));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_ECDSA_P256_WORK_BYTES);
}

// The source of random octets. It has none where g_dry is true.
static uint8_t g_random[32];
static embed_bool g_dry;
static embed_bool draw(uint8_t *out, size_t len)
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
        {"c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6720",
         "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721"},
        {"ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc63254f",
         "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550"},
    };
    static const char *const bad[3] = {
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550",
        "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    };
    uint8_t want[65];
    uint8_t secret[32];
    uint8_t key[65];
    g_dry = EMBED_FALSE;
    for (size_t at = 0u; at < 3u; at++)
    {
        from_hex(g_random, good[at][0]);
        TEST_ASSERT_TRUE(ecdsa_p256.generate(WORK, draw, secret, key));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, sizeof(P256Work));
        from_hex(want, good[at][1]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, secret, sizeof secret);
        TEST_ASSERT_TRUE(ecdsa_p256.public_key(WORK, secret, want));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, key, sizeof key);
    }
    for (size_t at = 0u; at < 3u; at++)
    {
        from_hex(g_random, bad[at]);
        TEST_ASSERT_FALSE(ecdsa_p256.generate(WORK, draw, secret, key));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, secret, sizeof secret);
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, key, sizeof key);
    }
    from_hex(g_random, good[1][0]);
    key[0] = 1u;
    g_dry = EMBED_TRUE;
    TEST_ASSERT_FALSE(ecdsa_p256.generate(WORK, draw, secret, key));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, secret, sizeof secret);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, key, sizeof key);
}
