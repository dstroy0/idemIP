// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The modules of big numbers with an accelerator, IDEMIP_MODN_ENGINE at 1. The suite compiles the modules itself, with
// that value, and it defines the table of modn_engine.h. The product here adds and halves one bit at a time. Thus it
// shares nothing with the software product of the library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/dh_group14.h"
#include "src/crypto/asymmetric/ecdh_p256.h"
#include "src/crypto/asymmetric/ecdsa_p256.h"
#include "src/crypto/asymmetric/modn_engine.h"
#include "src/crypto/asymmetric/rsa.h"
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

static embed_u32 g_begins;
static embed_u32 g_ends;
static embed_u32 g_products;
static embed_u32 g_fault; // the number of the product that gets another bit, or 0 for none

static void engine_begin(void)
{
    TEST_ASSERT_EQUAL_UINT32(g_ends, g_begins);
    g_begins++;
}

static void engine_end(void)
{
    g_ends++;
    TEST_ASSERT_EQUAL_UINT32(g_ends, g_begins);
}

// sum = sum + number, and the return is the carry.
static embed_u32 plus(embed_u32 *sum, const embed_u32 *number, embed_u32 words)
{
    embed_u64 carry = 0u;
    for (embed_u32 at = 0u; at < words; at++)
    {
        carry += (embed_u64)sum[at] + number[at];
        sum[at] = (embed_u32)carry;
        carry >>= 32;
    }
    return (embed_u32)carry;
}

// For each bit of the left number: add the right one where the bit is 1, make the sum even with the modulus, and halve
// it.
static void engine_mul(embed_u32 *out, const embed_u32 *left, const embed_u32 *right, const ModnModulus *modulus)
{
    static embed_u32 sum[IDEMIP_MODN_WORDS_MAX];
    const embed_u32 words = modulus->words;
    TEST_ASSERT_EQUAL_UINT32(g_ends + 1u, g_begins);
    g_products++;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = sum, .val = 0, .bytes = EMBED_SIZEOF(sum));
    embed_u32 top = 0u;
    for (embed_u32 bit = 0u; bit < (32u * words); bit++)
    {
        if (((left[bit / 32u] >> (bit % 32u)) & 1u) != 0u)
        {
            top += plus(sum, right, words);
        }
        if ((sum[0] & 1u) != 0u)
        {
            top += plus(sum, modulus->value, words);
        }
        for (embed_u32 at = 0u; at < words; at++)
        {
            sum[at] = (sum[at] >> 1) | (((at + 1u < words) ? sum[at + 1u] : top) << 31);
        }
        top >>= 1;
    }
    // The sum is less than two times the modulus. All ones less a number is its negative less 1.
    embed_bool more = (embed_bool)(top != 0u);
    if (!more)
    {
        // The highest word that is not the same decides, and two equal numbers have the difference 0.
        embed_u32 high = words - 1u;
        while (high > 0u && sum[high] == modulus->value[high])
        {
            high--;
        }
        more = (embed_bool)(sum[high] >= modulus->value[high]);
    }
    embed_u64 borrow = 0u;
    for (embed_u32 at = 0u; at < words; at++)
    {
        const embed_u64 part = (embed_u64)sum[at] - (more ? modulus->value[at] : 0u) - borrow;
        out[at] = (embed_u32)part;
        borrow = part >> 63;
    }
    if (g_products == g_fault)
    {
        out[0] ^= 2u;
    }
}

const ModnEngine idemip_modn_engine = {.begin = engine_begin, .mul = engine_mul, .end = engine_end};

static void balanced(void)
{
    TEST_ASSERT_TRUE(g_products > 0u);
    TEST_ASSERT_TRUE(g_begins > 0u);
    TEST_ASSERT_EQUAL_UINT32(g_begins, g_ends);
    g_products = 0u;
}

static embed_u64 g_words[(IDEMIP_RSA_SIGN_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static void same_hash(const char *want_hex, const embed_u8 *number, embed_word len)
{
    embed_u8 want[32];
    from_hex(want, want_hex);
    sha256.begin(HASH);
    sha256.take(HASH, number, len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(HASH), EMBED_SIZEOF(want));
}

void test_group_14_takes_its_products_from_the_engine(void)
{
    embed_u8 secret[256];
    embed_u8 peer[256];
    embed_u8 out[256];
    const embed_word len = from_hex(secret, "0793dbcae8af30f7c70b53bf64d0b50f658c6762df7142dcaf29e6f877744cca");
    from_hex(peer,
             "9fbbb8aa77ba2b6180c4d8f4c07022e9b8e82a5682e6269c6f1475c2e5dc02a8e2bbee0e65aaf6d2d9e84499b47a50457499"
             "d8d4e72f2a5c8f0308992a0a167d9026fb70ad5e95645ba25b76e0418f1986c11fd2f7e7ea99a17072d527f02acef22d5416"
             "80b55ae60909a3c456abf1c8b8991b3873cad77a82a49ebcd12e73b816acdd823e829ba435ea0c84e4e593afc5ca0479ff02"
             "efc251320d025d503c2b696383d43029c841223d96f5d28104200c507e6802f5d1c133c25a4f0cc5f569e4aec5fbc6d6d783"
             "188704d51c002d4cbf03805381a63b88d82feee4ca42ec295d5edebe1a9d33aa3828253d67437f2a67e282c17f19b0b1e139"
             "776df537ecb6");
    TEST_ASSERT_TRUE(dh_group14.public_key(WORK, secret, len, out));
    same_hash("5d257ea19ff7df92d9f8ee6d37d36bddda353a70ddc1dd9e32aedd02e4288cd2", out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(dh_group14.shared(WORK, secret, len, peer, out));
    same_hash("cf295453213faec1aa4fbc518a0818fc5d0c765695047f12777b1dc6bdbed8ec", out, EMBED_SIZEOF(out));
    balanced();
}

void test_rsa_takes_its_products_from_the_engine(void)
{
    static const embed_u8 text[] = "The signatures of RFC 8017 are over this message.";
    static const embed_u8 f4[3] = {1u, 0u, 1u};
    embed_u8 modulus[256];
    embed_u8 secret[256];
    embed_u8 out[256];
    from_hex(modulus,
             "e193a065280fdb665d2d24d09284c1c3755b9929d952e98c24531c1978bc4102323e6f6d14c0a74e22833002e584da4453ef"
             "a212772abe782ae3ac97ec466825cf60303ef31ab48682e3cd625eae3dcf475319cc10f1f3e76ee474a8bfef5568643f08f9"
             "d690308b5894db1f2c734090e0c82cd9aea7fd60a3827e7beaa8268d02a8cf79381138460f7098ae3bc65eaf4757aac4983e"
             "dee0753238eb2d388fb6f3a264a17f550ab6d9d58372695af969345cebfa1dcc0f2235f0220a6ea6d58ae497dcd76bc24985"
             "f8a7c4991c9a88c176f7e106d6d9fe634338e10168e71baea3af6824bd936155215a1952cfa367d8156a355a7ed2184d2000"
             "507dd58b216f");
    from_hex(secret,
             "2df904c4e8f3c65ea7d9b5f98e0ae16480ec009c9f4e7f0b9131a0f5edfdcbeff32677560f572e21c5f5df988f8752667f86"
             "c48ca7ddbdc0c6d8ecc96f9d6fc758eabd1a6f383f97746091f09ce43cf39c112b1e444bd34e14f3197574dc8597076b335c"
             "9ba67a4643f0de718d8115a51132aab5589ba30f8973646cc3c7ae4747cfc2a6e5e44bdcc663436c60b0ef29b3e03b736abc"
             "e75328a2714e375162b8fd00909e745416ade1d9b8f8983bb0b23336bcf9baaa8831e8ac37cc8c9cd772fdfe2e805bb90344"
             "74b1f528618ce72964ae027ff2b38d8b17e63f44aea277ce97b1314c377ad62ca1f267ff57d27fc2418a6786f5b677297d8f"
             "0a5c89328961");
    const RsaMessage message = {.text = text, .len = EMBED_SIZEOF(text) - 1u, .digest = 32u};
    RsaKey key = {.modulus = modulus, .modulus_len = 256u, .exponent = secret, .exponent_len = 256u};
    TEST_ASSERT_TRUE(rsa.pkcs1_sign(WORK, &key, &message, out));
    same_hash("2c5281b592b732f1d075615ea086b499f3da24a1f05b7734abb46cd42863318d", out, EMBED_SIZEOF(out));
    key.exponent = f4;
    key.exponent_len = EMBED_SIZEOF(f4);
    TEST_ASSERT_TRUE(rsa.pkcs1_verify(WORK, &key, &message, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(rsa.pss_verify(WORK, &key, &message, out, EMBED_SIZEOF(out)));
    // The accelerator goes back to the program also where the key is refused.
    key.exponent_len = 2u;
    TEST_ASSERT_FALSE(rsa.pkcs1_verify(WORK, &key, &message, out, EMBED_SIZEOF(out)));
    TEST_ASSERT_FALSE(rsa.pkcs1_sign(WORK, &key, &message, out));
    balanced();
}

void test_p256_takes_its_products_from_the_engine(void)
{
    embed_u8 secret[32];
    embed_u8 key[65];
    embed_u8 want[65];
    embed_u8 out[65];
    from_hex(secret, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    from_hex(want, "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f"
                   "2f1b20c2d7e9f5177a3c294d4462299");
    TEST_ASSERT_TRUE(ecdsa_p256.public_key(WORK, secret, key));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, key, EMBED_SIZEOF(key));
    from_hex(want, "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e"
                   "900dbb9aff4064dc4ab2f843acda8");
    TEST_ASSERT_TRUE(ecdsa_p256.sign(WORK, secret, (const embed_u8 *)"sample", 6u, out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, 64u);
    TEST_ASSERT_TRUE(ecdsa_p256.verify(WORK, key, (const embed_u8 *)"sample", 6u, out));
    TEST_ASSERT_FALSE(ecdsa_p256.verify(WORK, key, (const embed_u8 *)"simple", 6u, out));
    from_hex(secret, "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433");
    from_hex(key, "04d12dfb5289c8d4f81208b70270398c342296970a0bccb74c736fc7554494bf6356fbf3ca366cc23e8157854c13c58d6aac"
                  "23f046ada30f8353e74f33039872ab");
    from_hex(want, "d6840f6b42f6edafd13116e0e12565202fef8e9ece7dce03812464d04b9442de");
    TEST_ASSERT_TRUE(ecdh_p256.shared(WORK, secret, key, out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, 32u);
    balanced();
}

// FIPS 186-5 sec 6: "Care must be taken to protect implementations against attacks, such as side-channel attacks or
// fault attacks".
void test_a_fault_of_the_engine_gives_no_signature(void)
{
    embed_u8 secret[32];
    embed_u8 key[65];
    embed_u8 out[65];
    from_hex(secret, "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    from_hex(key, "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2"
                  "f1b20c2d7e9f5177a3c294d4462299");
    // Each of these products is in the multiplication of the point.
    for (embed_u32 fault = 1000u; fault < 4000u; fault += 499u)
    {
        g_fault = fault;
        g_products = 0u;
        TEST_ASSERT_FALSE(ecdsa_p256.sign(WORK, secret, (const embed_u8 *)"sample", 6u, out));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, out, 64u);
        g_products = 0u;
        TEST_ASSERT_FALSE(ecdsa_p256.public_key(WORK, secret, out));
        g_products = 0u;
        TEST_ASSERT_FALSE(ecdh_p256.shared(WORK, secret, key, out));
    }
    g_fault = 0u;
    balanced();
}
