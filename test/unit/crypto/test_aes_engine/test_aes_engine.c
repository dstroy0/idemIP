// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// AES with an accelerator, IDEMIP_AES_ENGINE at 1. The suite compiles the cipher module and the CMAC itself, with that
// value, and it defines the table of aes_engine.h. The cipher here is the text of FIPS 197 sec 5 on octets, with an
// S-box that it calculates. Thus it shares nothing with the software cipher of the library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/aes_cmac.h"
#include "src/aes_engine.h"
#include "src/crypto/cipher/aes.h"
#include "src/crypto/cipher/aes_ctr.h"

#include <unity.h>

static size_t g_blocks;
static uint32_t g_calls; // the calls of the engine

// FIPS 197 sec 4.2, the product in the field.
static uint8_t times(uint8_t left, uint8_t right)
{
    uint8_t sum = 0u;
    while (right != 0u)
    {
        sum = (uint8_t)(sum ^ ((right & 1u) ? left : 0u));
        left = (uint8_t)((left << 1) ^ ((left & 0x80u) ? 0x1Bu : 0u));
        right >>= 1;
    }
    return sum;
}

// FIPS 197 sec 5.1.1: the inverse, which is the power 254, and the affine transformation.
static uint8_t box(uint8_t value)
{
    uint8_t inverse = 1u;
    for (int step = 0; step < 254; step++)
    {
        inverse = times(inverse, value);
    }
    uint8_t out = 0x63u;
    for (int turn = 0; turn < 5; turn++)
    {
        out = (uint8_t)(out ^ (uint8_t)((inverse << turn) | (inverse >> (8 - turn))));
    }
    return out;
}

// FIPS 197 sec 5.2 and sec 5.1.
static void engine_encrypt(const uint8_t *key, size_t key_len, const uint8_t *in, uint8_t *out, size_t blocks)
{
    uint8_t words[60][4];
    const size_t nk = key_len / 4u;
    const size_t rounds = nk + 6u;
    uint8_t rcon = 1u;
    g_calls++;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = words, .at = key, .size = key_len);
    for (size_t i = nk; i < 4u * (rounds + 1u); i++)
    {
        uint8_t last[4];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = last, .at = words[i - 1u], .size = 4u);
        if (i % nk == 0u)
        {
            const uint8_t first = last[0];
            last[0] = (uint8_t)(box(last[1]) ^ rcon);
            last[1] = box(last[2]);
            last[2] = box(last[3]);
            last[3] = box(first);
            rcon = times(rcon, 2u);
        }
        else if (nk > 6u && i % nk == 4u)
        {
            for (size_t at = 0u; at < 4u; at++)
            {
                last[at] = box(last[at]);
            }
        }
        for (size_t at = 0u; at < 4u; at++)
        {
            words[i][at] = (uint8_t)(words[i - nk][at] ^ last[at]);
        }
    }
    for (size_t block = 0u; block < blocks; block++)
    {
        uint8_t state[16];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = state, .at = in + (16u * block), .size = 16u);
        for (size_t round = 0u; round <= rounds; round++)
        {
            if (round != 0u)
            {
                uint8_t moved[16];
                for (size_t at = 0u; at < 16u; at++)
                {
                    moved[at] = box(state[(at + (4u * (at % 4u))) % 16u]);
                }
                for (size_t at = 0u; at < 16u; at++)
                {
                    const uint8_t *const column = moved + (at & ~(size_t)3u);
                    state[at] = (round == rounds) ? moved[at]
                                                  : (uint8_t)(times(moved[at], 2u) ^ times(column[(at + 1u) % 4u], 3u) ^
                                                              column[(at + 2u) % 4u] ^ column[(at + 3u) % 4u]);
                }
            }
            for (size_t at = 0u; at < 16u; at++)
            {
                state[at] = (uint8_t)(state[at] ^ words[(4u * round) + (at / 4u)][at % 4u]);
            }
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + (16u * block), .at = state, .size = 16u);
        g_blocks++;
    }
}

const AesEngine idemip_aes_engine = {.encrypt = engine_encrypt};

void setUp(void)
{
    g_blocks = 0u;
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

static uint64_t g_words[(IDEMIP_AES_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

// FIPS 197 appendix C.1 and appendix C.3, by the engine.
void test_the_cipher_is_that_of_the_engine(void)
{
    static const uint8_t want128[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
                                        0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    static const uint8_t want256[16] = {0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf,
                                        0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49, 0x60, 0x89};
    uint8_t key[32];
    uint8_t in[48];
    uint8_t out[48];
    for (size_t at = 0u; at < sizeof key; at++)
    {
        key[at] = (uint8_t)at;
    }
    for (size_t at = 0u; at < sizeof in; at++)
    {
        in[at] = (uint8_t)(0x11u * (at % 16u));
    }
    TEST_ASSERT_TRUE(aes.key(WORK, key, IDEMIP_AES128_KEY_LEN));
    aes.encrypt(WORK, in, out, 3u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want128, out, 16u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want128, out + 32u, 16u);
    TEST_ASSERT_EQUAL_UINT32(3u, (uint32_t)g_blocks);
    TEST_ASSERT_TRUE(aes.key(WORK, key, IDEMIP_AES256_KEY_LEN));
    aes.encrypt(WORK, in, out, 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want256, out, 16u);
    TEST_ASSERT_EQUAL_UINT32(4u, (uint32_t)g_blocks);

    TEST_ASSERT_FALSE(aes.key(WORK, key, 24u));
    aes.wipe(WORK, IDEMIP_AES_WORK_BYTES);
    for (size_t at = 0u; at < IDEMIP_AES_WORK_BYTES; at++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, WORK[at]);
    }
}

// RFC 4493 sec 4, example 3: 40 octets. The MAC has three blocks of the message and the zero block of the subkeys.
void test_the_cmac_takes_its_blocks_from_the_engine(void)
{
    static uint64_t words[(IDEMIP_AES_CMAC_WORK_BYTES + 7u) / 8u];
    static const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t message[40] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d,
                                        0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57,
                                        0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf,
                                        0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11};
    static const uint8_t want[16] = {0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
                                     0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27};
    uint8_t *const work = (uint8_t *)(void *)words;
    aes_cmac.begin(work, key);
    aes_cmac.take(work, message, sizeof message);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, aes_cmac.finish(work), sizeof want);
    TEST_ASSERT_EQUAL_UINT32(4u, (uint32_t)g_blocks);
}

// SP 800-38A sec F.5.1: four blocks of the counter mode are one call. A text of 40 blocks and 5 octets has three calls:
// two runs of 16 blocks, and one of 9. Its octets are those of the same text in parts of one block.
void test_the_counter_mode_gives_the_engine_runs_of_blocks(void)
{
    static uint64_t words[(IDEMIP_AES_CTR_WORK_BYTES + 7u) / 8u];
    static const uint8_t key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
    static const uint8_t first[16] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
                                      0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff};
    static const uint8_t plain[64] = {0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73,
                                      0x93, 0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7,
                                      0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4,
                                      0x11, 0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45,
                                      0xdf, 0x4f, 0x9b, 0x17, 0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10};
    static const uint8_t want[64] = {0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26, 0x1b, 0xef, 0x68, 0x64, 0x99,
                                     0x0d, 0xb6, 0xce, 0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff, 0x86, 0x17,
                                     0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff, 0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3,
                                     0x5e, 0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab, 0x1e, 0x03, 0x1d, 0xda,
                                     0x2f, 0xbe, 0x03, 0xd1, 0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee};
    static uint8_t whole[645];
    static uint8_t parts[645];
    uint8_t *const work = (uint8_t *)(void *)words;
    uint8_t counter[16];
    uint8_t out[64];
    TEST_ASSERT_TRUE(aes_ctr.key(work, key, sizeof key));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = counter, .at = first, .size = sizeof counter);
    g_calls = 0u;
    TEST_ASSERT_TRUE(aes_ctr.crypt(work, counter, 16u, plain, out, sizeof plain));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, sizeof want);
    TEST_ASSERT_EQUAL_UINT32(1u, g_calls);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = whole, .val = 0x5C, .bytes = sizeof whole);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = parts, .val = 0x5C, .bytes = sizeof parts);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = counter, .at = first, .size = sizeof counter);
    g_calls = 0u;
    TEST_ASSERT_TRUE(aes_ctr.crypt(work, counter, 16u, whole, whole, sizeof whole));
    TEST_ASSERT_EQUAL_UINT32(3u, g_calls);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = counter, .at = first, .size = sizeof counter);
    for (size_t at = 0u; at < sizeof parts; at += 16u)
    {
        const size_t part = ((sizeof parts - at) < 16u) ? (sizeof parts - at) : 16u;
        TEST_ASSERT_TRUE(aes_ctr.crypt(work, counter, 16u, parts + at, parts + at, part));
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(parts, whole, sizeof whole);
    aes_ctr.wipe(work);
}
