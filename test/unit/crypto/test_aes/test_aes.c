// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// FIPS 197 AES-128 and AES-256. The values are those of FIPS 197 appendix B and appendix C, and the four blocks of SP
// 800-38A sec F.1.1 and sec F.1.5.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/cipher/aes.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on eight octets so the planes are aligned. The octets behind a set of AES-128 stay as they were.
static uint64_t g_words[(IDEMIP_AES_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

static void from_hex(uint8_t *out, const char *hex)
{
    for (size_t at = 0u; hex[at * 2u] != '\0'; at++)
    {
        uint8_t value = 0u;
        for (size_t digit = 0u; digit < 2u; digit++)
        {
            const char glyph = hex[(at * 2u) + digit];
            value = (uint8_t)((value << 4) | (uint8_t)((glyph <= '9') ? (glyph - '0') : (glyph - 'a' + 10)));
        }
        out[at] = value;
    }
}

static void expect_blocks(const char *key, size_t key_len, const char *plain, const char *cipher, size_t blocks)
{
    uint8_t key_octets[IDEMIP_AES256_KEY_LEN];
    uint8_t in[4u * IDEMIP_AES_BLOCK];
    uint8_t want[4u * IDEMIP_AES_BLOCK];
    uint8_t out[(4u * IDEMIP_AES_BLOCK) + 1u];
    from_hex(key_octets, key);
    from_hex(in, plain);
    from_hex(want, cipher);
    TEST_ASSERT_TRUE(aes.key(WORK, key_octets, key_len));
    for (size_t count = 0u; count <= blocks; count++)
    {
        const size_t len = count * IDEMIP_AES_BLOCK;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xEE, .bytes = sizeof out);
        aes.encrypt(WORK, in, out, count);
        if (len != 0u)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, len);
        }
        TEST_ASSERT_EQUAL_HEX8(0xEEu, out[len]);
    }
    // In place.
    aes.encrypt(WORK, in, in, blocks);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, in, blocks * IDEMIP_AES_BLOCK);
}

// FIPS 197 sec 5.1 Algorithm 1 steps 1 to 14 with the steps of sec 5.1.1, sec 5.1.2, sec 5.1.3 and sec 5.1.4.
// FIPS 197 sec 5.2 Algorithm 2 steps 1 to 18, the key expansion, for 128 bits and for 256 bits.
// The values come out only where each step is right, with the state of sec 3.4 and the arithmetic of sec 4.
// FIPS 197 sec B has the first value. FIPS 197 sec C has the place of the other ones.
//
// FIPS 197 sec 6.1: "An implementation of the AES algorithm shall support at least one of the three key lengths".
void test_the_examples_of_fips_197(void)
{
    expect_blocks("2b7e151628aed2a6abf7158809cf4f3c", IDEMIP_AES128_KEY_LEN, "3243f6a8885a308d313198a2e0370734",
                  "3925841d02dc09fbdc118597196a0b32", 1u);
    expect_blocks("000102030405060708090a0b0c0d0e0f", IDEMIP_AES128_KEY_LEN, "00112233445566778899aabbccddeeff",
                  "69c4e0d86a7b0430d8cdb78070b4c55a", 1u);
    expect_blocks("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", IDEMIP_AES256_KEY_LEN,
                  "00112233445566778899aabbccddeeff", "8ea2b7ca516745bfeafc49904b496089", 1u);
}

// FIPS 197 sec A.3 has the key of 256 bits.
//
// FIPS 197 sec 6.4: "Protecting implementations of the AES algorithm against implementation attacks where applicable
// should be considered." The cipher on planes gives the output of the standard. SP 800-38A sec F.1.1 and sec F.1.5. One
// pass does two blocks, so each count of blocks up to four gives the first ones.
void test_the_blocks_do_not_change_each_other(void)
{
    static const char plain[] = "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                                "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710";
    expect_blocks("2b7e151628aed2a6abf7158809cf4f3c", IDEMIP_AES128_KEY_LEN, plain,
                  "3ad77bb40d7a3660a89ecaf32466ef97f5d3d58503b9699de785895a96fdbaaf"
                  "43b1cd7f598ece23881b00e3ed0306887b0c785e27e8ad3f8223207104725dd4",
                  4u);
    expect_blocks("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", IDEMIP_AES256_KEY_LEN, plain,
                  "f3eed1bdb5d2a03c064b5a7e3db181f8591ccb10d410ed26dc5ba74a31362870"
                  "b6ed21b99ca6f4f9f153e7b1beafed1d23304b7a39f9f3ff067d8d8f9e24ecc7",
                  4u);
}

// A key of another length is a refusal, and the key before it stays.
void test_a_key_of_another_length_is_refused(void)
{
    static const uint8_t key[33] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const size_t refused[] = {0u, 8u, 15u, 17u, 24u, 31u, 33u};
    uint8_t before[IDEMIP_AES_WORK_BYTES];
    TEST_ASSERT_TRUE(aes.key(WORK, key, IDEMIP_AES128_KEY_LEN));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = before, .at = WORK, .size = sizeof before);
    for (size_t at = 0u; at < sizeof refused / sizeof refused[0]; at++)
    {
        TEST_ASSERT_FALSE(aes.key(WORK, key, refused[at]));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(before, WORK, sizeof before);
    }
}

// A key of AES-128 stays inside IDEMIP_AES128_WORK_BYTES, and the wipe takes the size of the set.
void test_a_short_key_stays_in_its_short_working_set(void)
{
    static const uint8_t key[16] = {1u, 2u, 3u};
    uint8_t block[IDEMIP_AES_BLOCK] = {0u};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = WORK, .val = 0xA5, .bytes = IDEMIP_AES_WORK_BYTES);
    TEST_ASSERT_TRUE(aes.key(WORK, key, sizeof key));
    aes.encrypt(WORK, block, block, 1u);
    aes.wipe(WORK, IDEMIP_AES128_WORK_BYTES);
    for (size_t at = 0u; at < IDEMIP_AES_WORK_BYTES; at++)
    {
        TEST_ASSERT_EQUAL_HEX8((at < IDEMIP_AES128_WORK_BYTES) ? 0x00u : 0xA5u, WORK[at]);
    }
}
