// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// X25519, RFC 7748 sec 5. The vectors are those of sec 5.2 and sec 6.1, and OpenSSL gives the values of the sweep.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/x25519.h"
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
static embed_u64 g_words[(IDEMIP_X25519_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static void fill(embed_u8 *out, embed_word len, embed_u32 step, embed_u32 start)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * step) + start);
    }
}

static const char *const VECTORS[2][3] = {
    {"a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
     "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
     "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"},
    {"4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d",
     "e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493",
     "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"},
};
// The keys of Alice and Bob and their secret, RFC 7748 sec 6.1.
static const char *const EXCHANGE[5] = {
    "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
};
// The points of small order: 0, 1, the two of order 8, p - 1, and p and p + 1, which are 0 and 1 again.
static const char *const SMALL[7] = {
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
};
static const embed_u8 SWEEP[32] = {
    0xfe, 0xfb, 0x04, 0x1c, 0x9e, 0xbf, 0xa0, 0x48, 0x45, 0x17, 0xa3, 0xd5, 0xae, 0xdb, 0x56, 0x0d,
    0x77, 0xe2, 0x4e, 0xbb, 0x26, 0x9e, 0x7e, 0x4c, 0x96, 0x23, 0x24, 0xa1, 0xcb, 0x85, 0xcb, 0xa2,
};

// RFC 7748 sec 5: "implementations of X25519 (but not X448) MUST mask the most significant bit in the final byte". The
// second vector has that bit. "For X25519, the unused, most significant bit MUST be zero."
void test_the_vectors_of_rfc_7748(void)
{
    for (embed_word row = 0u; row < 2u; row++)
    {
        embed_u8 scalar[32];
        embed_u8 point[32];
        embed_u8 want[32];
        embed_u8 out[32];
        from_hex(scalar, VECTORS[row][0]);
        from_hex(point, VECTORS[row][1]);
        from_hex(want, VECTORS[row][2]);
        TEST_ASSERT_TRUE(x25519.shared(WORK, scalar, point, out));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, EMBED_SIZEOF(want));
        point[31] ^= 0x80u;
        TEST_ASSERT_TRUE(x25519.shared(WORK, scalar, point, out));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, EMBED_SIZEOF(want));
        TEST_ASSERT_EQUAL_HEX8(0u, out[31] & 0x80u);
    }
}

// The chain of RFC 7748 sec 5.2, where each result is the next scalar and the scalar is the next point.
void test_a_thousand_turns(void)
{
    embed_u8 scalar[32] = {9u};
    embed_u8 point[32] = {9u};
    embed_u8 want[32];
    for (embed_u32 turn = 1u; turn <= 1000u; turn++)
    {
        embed_u8 next[32];
        TEST_ASSERT_TRUE(x25519.shared(WORK, scalar, point, next));
        EMBED_CALL(proxim.read, ProximusCfg, .dst = point, .at = scalar, .size = EMBED_SIZEOF(point));
        EMBED_CALL(proxim.read, ProximusCfg, .dst = scalar, .at = next, .size = EMBED_SIZEOF(scalar));
        if (turn == 1u)
        {
            from_hex(want, "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079");
            TEST_ASSERT_EQUAL_HEX8_ARRAY(want, scalar, EMBED_SIZEOF(want));
        }
    }
    from_hex(want, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, scalar, EMBED_SIZEOF(want));
}

void test_the_exchange_of_rfc_7748(void)
{
    embed_u8 value[5][32];
    embed_u8 out[32];
    for (embed_word row = 0u; row < 5u; row++)
    {
        from_hex(value[row], EXCHANGE[row]);
    }
    x25519.public_key(WORK, value[0], out);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(value[1], out, EMBED_SIZEOF(out));
    x25519.public_key(WORK, value[2], out);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(value[3], out, EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(x25519.shared(WORK, value[0], value[3], out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(value[4], out, EMBED_SIZEOF(out));
    // The output goes over the scalar here.
    TEST_ASSERT_TRUE(x25519.shared(WORK, value[2], value[1], value[2]));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(value[4], value[2], EMBED_SIZEOF(out));
}

void test_the_values_of_openssl(void)
{
    static embed_u64 two_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    embed_u8 *const seeds = (embed_u8 *)(void *)two_words;
    sha256.begin(HASH);
    for (embed_u32 row = 0u; row < 60u; row++)
    {
        const embed_u8 number = (embed_u8)row;
        embed_u8 scalar[32];
        embed_u8 point[32];
        embed_u8 out[32];
        sha256.begin(seeds);
        sha256.take(seeds, (const embed_u8 *)"scalar", 6u);
        sha256.take(seeds, &number, 1u);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = scalar, .at = sha256.finish(seeds), .size = EMBED_SIZEOF(scalar));
        sha256.begin(seeds);
        sha256.take(seeds, (const embed_u8 *)"point", 5u);
        sha256.take(seeds, &number, 1u);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = point, .at = sha256.finish(seeds), .size = EMBED_SIZEOF(point));
        x25519.public_key(WORK, scalar, out);
        sha256.take(HASH, out, EMBED_SIZEOF(out));
        TEST_ASSERT_TRUE(x25519.shared(WORK, scalar, point, out));
        sha256.take(HASH, out, EMBED_SIZEOF(out));
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(HASH), EMBED_SIZEOF(SWEEP));
}

// RFC 7748 sec 5: "Implementations MUST accept non-canonical values and process them as if they had been reduced modulo
// the field prime." The number p + 9 is the base point.
void test_a_point_that_is_not_canonical(void)
{
    embed_u8 scalar[32];
    embed_u8 point[32];
    embed_u8 want[32];
    embed_u8 out[32];
    fill(scalar, EMBED_SIZEOF(scalar), 7u, 3u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = point, .val = 0xFF, .bytes = EMBED_SIZEOF(point));
    point[0] = 0xEDu + 9u;
    x25519.public_key(WORK, scalar, want);
    TEST_ASSERT_TRUE(x25519.shared(WORK, scalar, point, out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, EMBED_SIZEOF(want));
}

// RFC 7748 sec 6.1: a point of small order gives zeros, and the entry says so.
void test_a_point_of_small_order(void)
{
    embed_u8 scalar[32];
    fill(scalar, EMBED_SIZEOF(scalar), 7u, 3u);
    for (embed_word row = 0u; row < EMBED_SIZEOF(SMALL) / EMBED_SIZEOF(SMALL[0]); row++)
    {
        embed_u8 point[32];
        embed_u8 out[32];
        from_hex(point, SMALL[row]);
        TEST_ASSERT_FALSE(x25519.shared(WORK, scalar, point, out));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, out, EMBED_SIZEOF(out));
    }
}
