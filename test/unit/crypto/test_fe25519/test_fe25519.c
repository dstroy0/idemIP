// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The field modulo 2^255 - 19 of X25519 and Ed25519. The values come from plain integers in a second program. Each pair
// of the numbers goes through each function, and the numbers have the edges of the words and of p.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/asymmetric/fe25519.h"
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

static uint64_t g_hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define HASH ((uint8_t *)(void *)g_hash_words)

static const char *const VALUES[40] = {
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0200000000000000000000000000000000000000000000000000000000000000",
    "1200000000000000000000000000000000000000000000000000000000000000",
    "1300000000000000000000000000000000000000000000000000000000000000",
    "1400000000000000000000000000000000000000000000000000000000000000",
    "2600000000000000000000000000000000000000000000000000000000000000",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ebffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "daffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "d9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000000000000000000000000000000000000000000000000040",
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffff00000000",
    "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "0000000000000000ffffffffffffffffffffffffffffffffffffffffffffff7f",
    "5555555555555555555555555555555555555555555555555555555555555555",
    "ffffffff00000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000001000000000000000000000000000000",
    "ffffffffffffffffffffffffffffffff00000000000000000000000000000000",
    "f6ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff3f",
    "6aad39f4c2aaed1a8a27e534ce4aa7426078fe43c27a88b4ada9dd74482b8410",
    "232cae48c88fff9b500f0b4cca8e9f33a72971aa44125c7294d11bb5c82df818",
    "52c00060c28921553a62c526134241b82b54e7a6e2d5c69174e5e75e2a082b6e",
    "d99a08e47ccc61a0c7fd186f5fc43b369986715a5578f834b4324705f5921425",
    "0102016c9e45bf9fcd7bc5036e3c2e972bed6264cf29988e59785274c6502d2b",
    "57ac9570ee671978bc641eb94c0e31eb21eb4ef5d7853da56a0ecc50676b1848",
    "52d68e7732bc13156cefd33dc459bff2be5653a3566c3d4fa23ab942f6766043",
    "78408cf78b253434bee6f24cf56c3e9a471ec54a6fc4e51e90817f9660fc714a",
    "c6f5ebb9d94d0d82716ebba90b240ee61f26ec6bc234178918d842d051ee8a41",
    "724465604de8b434765c05e53ba85134cd5093f295427106a576e65e1a99c443",
    "dd93539a31e9c2b5dd66a5bd642f743cd11c6f64d4411757d1a41f0aed60594c",
    "1132ea3f86b7928a72d12242c66b7e4e484cfea1205d1445613c96bd5a0bf65a",
    "0e170b151670e2c3d932c254c8643c1e041421c003bb7a0bbffe3eb32c0c3169",
    "4b77fe0050ade3f673512d0695ee17f8fd13d8972f0392c0b80a3e509a19033d",
    "13b5e7857d0a0c37b8407af248c56e0c1fe9f4bdc1163d4b27a961356e651735",
    "1ab405cc295e1e9e307c739d83664b2259de939351012a121212c10a27052805",
    "f417eccb0e89c5cf84761a5978a1f11fcdccd4d174e6c726ce04f0e27033940b",
    "7937dfa763bc8d0209100df52b40a1bfcea20c6b8300a2fb21cbe78b70a3c943",
    "9cbd64027f45101008a382429db76492fdf8bc4758c2da3d907fc5b8e9eb2553",
    "20917875652ee1ac97a229a1f7d2e8b7de7810be457f2f7ff1805355fdafdb1f",
};
static const uint8_t SWEEP[32] = {
    0xe8, 0x5c, 0x35, 0x46, 0x13, 0x0a, 0x5a, 0xbd, 0xb6, 0x1a, 0xd9, 0xa0, 0x50, 0x6f, 0xb3, 0xec,
    0xc7, 0x37, 0x04, 0xf2, 0x8f, 0x5d, 0xcf, 0xbc, 0x17, 0x31, 0x4c, 0xe2, 0x92, 0x66, 0xb0, 0xdc,
};

static uint32_t g_wide[IDEMIP_FE25519_WIDE];

static void take(const Fe25519 *element)
{
    uint8_t octets[32];
    idemip_fe25519_write(octets, element);
    sha256.take(HASH, octets, sizeof octets);
}

static Fe25519 value(size_t row)
{
    uint8_t octets[32];
    Fe25519 out;
    from_hex(octets, VALUES[row]);
    TEST_ASSERT_TRUE(idemip_fe25519_read(&out, octets, g_wide));
    return out;
}

void test_each_pair_gives_the_values_of_plain_integers(void)
{
    const size_t count = sizeof VALUES / sizeof VALUES[0];
    sha256.begin(HASH);
    for (size_t row = 0u; row < count; row++)
    {
        const Fe25519 left = value(row);
        Fe25519 spare[IDEMIP_FE25519_SPARE];
        Fe25519 out;
        for (size_t other = 0u; other < count; other++)
        {
            const Fe25519 right = value(other);
            // The output is another element here, and one of the inputs in the next block.
            idemip_fe25519_add(&out, &left, &right, g_wide);
            take(&out);
            idemip_fe25519_sub(&out, &left, &right, g_wide);
            take(&out);
            idemip_fe25519_mul(&out, &left, &right, g_wide);
            take(&out);
            Fe25519 same = right;
            idemip_fe25519_mul(&same, &left, &same, g_wide);
            TEST_ASSERT_TRUE(idemip_fe25519_same(&same, &out));
            idemip_fe25519_scale(&out, &left, right.word[0], g_wide);
            take(&out);
            TEST_ASSERT_EQUAL(row == other, idemip_fe25519_same(&left, &right));
        }
        idemip_fe25519_square(&out, &left, 1u, g_wide);
        take(&out);
        idemip_fe25519_square(&out, &left, 3u, g_wide);
        take(&out);
        idemip_fe25519_invert(&out, &left, spare, g_wide);
        take(&out);
        idemip_fe25519_root(&out, &left, spare, g_wide);
        take(&out);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(HASH), sizeof SWEEP);
}

// The numbers p to 2^255 - 1 have the rest modulo p as their element, and the bit 255 is no part of a number.
void test_a_number_that_is_not_less_than_p(void)
{
    for (uint32_t above = 0u; above < 19u; above++)
    {
        uint8_t octets[32];
        Fe25519 out;
        Fe25519 want;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = octets, .val = 0xFF, .bytes = sizeof octets);
        octets[0] = (uint8_t)(0xEDu + above);
        octets[31] = (above & 1u) ? 0xFFu : 0x7Fu;
        TEST_ASSERT_FALSE(idemip_fe25519_read(&out, octets, g_wide));
        idemip_fe25519_set(&want, above);
        TEST_ASSERT_TRUE(idemip_fe25519_same(&want, &out));
    }
}

// RFC 7748 sec 5: "The cswap function SHOULD be implemented in constant time (i.e., independent of the swap argument)."
// The two functions have one path, and their argument is a mask.
//
// FIPS 186-5 sec 7.1: "Care must be taken to protect implementations against attacks, such as side-channel attacks and
// fault attacks".
void test_the_swap_and_the_take(void)
{
    const Fe25519 one = value(20u);
    const Fe25519 two = value(21u);
    Fe25519 left = one;
    Fe25519 right = two;
    idemip_fe25519_swap(&left, &right, 0u);
    TEST_ASSERT_TRUE(idemip_fe25519_same(&left, &one) && idemip_fe25519_same(&right, &two));
    idemip_fe25519_swap(&left, &right, 1u);
    TEST_ASSERT_TRUE(idemip_fe25519_same(&left, &two) && idemip_fe25519_same(&right, &one));
    idemip_fe25519_take(&left, &right, 0u);
    TEST_ASSERT_TRUE(idemip_fe25519_same(&left, &two));
    idemip_fe25519_take(&left, &right, 1u);
    TEST_ASSERT_TRUE(idemip_fe25519_same(&left, &one));
}
