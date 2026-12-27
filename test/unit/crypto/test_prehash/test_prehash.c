// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The identifier and the digest in front of HashML-DSA and HashSLH-DSA. The digests come from OpenSSL, through hashlib.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/pqc/prehash.h"
#include "support/hex.h"

#include <unity.h>

static embed_u64 g_work[(IDEMIP_PREHASH_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_work)

typedef struct
{
    embed_u32 hash;
    embed_u32 strength;
    const char *empty; ///< the output for the empty message
    const char *full;  ///< the output for the 300 octets
} Row;

static const Row ROWS[] = {
    {IDEMIP_PREHASH_SHA256, 128u,
     "0609608648016503040201e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "060960864801650304020196403923019e5d4b6f7424021fd9acadc00ae2a8c83e38e9d50d41c33d1ef3c4"},
    {IDEMIP_PREHASH_SHA384, 192u,
     "060960864801650304020238b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f1489"
     "8b95b",
     "06096086480165030402027b81e6ac13658d9506a9e752f41776e3feca6909ddb19679c006da316f275cca9a64ef7824892e25eee1df993b4"
     "627d5"},
    {IDEMIP_PREHASH_SHA512, 256u,
     "0609608648016503040203cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877"
     "eec2f63b931bd47417a81a538327af927da3e",
     "06096086480165030402039172ad33e553f1a66276f78886f0f5145a1932e8d3ab5add38fa796d4b89a1cf98bbb062d38039fe79cb997a745"
     "481a96a4c89931680fe8e312efbcced99e818"},
    {IDEMIP_PREHASH_SHA224, 112u, "0609608648016503040204d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f",
     "06096086480165030402046543b1cd6f9bf671e435ce2cf358c808beeffab877fc007db2b3c19d"},
    {IDEMIP_PREHASH_SHA512_224, 112u, "06096086480165030402056ed0dd02806fa89e25de060c19d3ac86cabb87d6a0ddd05c333b84f4",
     "0609608648016503040205401998eec082bcd09fc475174c2370fd29f3a69608a2d463603c8f9c"},
    {IDEMIP_PREHASH_SHA512_256, 128u,
     "0609608648016503040206c672b8d1ef56ed28ab87c3622c5114069bdd3ad7b8f9737498d0c01ecef0967a",
     "0609608648016503040206b6197ffe4e36219d9aafc9146205c99040ab3a8572090f23959a7f1fd43fd9c9"},
    {IDEMIP_PREHASH_SHA3_224, 112u, "06096086480165030402076b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
     "06096086480165030402076164e1f95e8ee3b25cbdc7afdc12b4f75834728fc4d833e31a0c0db0"},
    {IDEMIP_PREHASH_SHA3_256, 128u,
     "0609608648016503040208a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
     "0609608648016503040208a3304578010ebef8c1b677b25e8f7feb153f55bfbd9e54f2fd9a41b38032b245"},
    {IDEMIP_PREHASH_SHA3_384, 192u,
     "06096086480165030402090c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d"
     "5f004",
     "060960864801650304020901c6cb00ab459b89529fdda90822dc4e810529e4421450d35fd7b7fa551e06de3a3b2914d9dfc7cfc207c5ae231"
     "3d1a0"},
    {IDEMIP_PREHASH_SHA3_512, 256u,
     "060960864801650304020aa69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3"
     "ac558f500199d95b6d3e301758586281dcd26",
     "060960864801650304020a89203290d3e58dfa87c9803a3f7cca4da37ce40dcadb2bdf00bb88eface9c71cee8f46acefc0cb4575fc215551d"
     "9b0ddaf06558753ec0526e2cfd73cd662b22f"},
    {IDEMIP_PREHASH_SHAKE128, 128u,
     "060960864801650304020b7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
     "060960864801650304020bcaa6ea9d5a245f79cdee033897244e71e75b3e22c6fb271117d13c0e80963a2d"},
    {IDEMIP_PREHASH_SHAKE256, 256u,
     "060960864801650304020c46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b"
     "592f6fc821c49479ab48640292eacb3b7c4be",
     "060960864801650304020c752887a3dba18aec443e6facafe3e88e82194265fcd9b4c310948762d9b0d2ecc75f53118edfd4207b2907f80c4"
     "d8dc05f158a91d3130db2a488506088007b7e"},
};

void setUp(void)
{
    // Each case makes its own state.
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

static void expect(const Row *row, const embed_u8 *msg, embed_word len, const char *text)
{
    embed_u8 expected[IDEMIP_PREHASH_MAX_LEN];
    embed_u8 made[IDEMIP_PREHASH_MAX_LEN + 1u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = made, .val = 0xA5, .bytes = EMBED_SIZEOF(made));
    const embed_word expected_len = from_hex(expected, text);
    TEST_ASSERT_EQUAL_UINT(expected_len, prehash.make(WORK, row->hash, msg, len, made));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(expected, made, expected_len);
    TEST_ASSERT_EQUAL_HEX8(0xA5, made[expected_len]);
}

void test_the_identifier_and_the_digest_of_each_hash(void)
{
    static embed_u8 message[300];
    for (embed_u32 at = 0u; at < EMBED_SIZEOF(message); at++)
    {
        message[at] = (embed_u8)((at * 5u) + 217u + ((at * 7u) >> 3));
    }
    for (embed_u32 row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        expect(&ROWS[row], message, 0u, ROWS[row].empty);
        expect(&ROWS[row], message, EMBED_SIZEOF(message), ROWS[row].full);
    }
}

void test_the_strength_of_each_hash(void)
{
    for (embed_u32 row = 0u; row < EMBED_SIZEOF(ROWS) / EMBED_SIZEOF(ROWS[0]); row++)
    {
        TEST_ASSERT_EQUAL_UINT32(ROWS[row].strength, prehash.strength(ROWS[row].hash));
    }
}

void test_a_number_that_is_no_hash(void)
{
    embed_u8 made[IDEMIP_PREHASH_MAX_LEN] = {0u};
    TEST_ASSERT_EQUAL_UINT32(0u, prehash.strength(0u));
    TEST_ASSERT_EQUAL_UINT32(0u, prehash.strength(IDEMIP_PREHASH_SHAKE256 + 1u));
    TEST_ASSERT_EQUAL_UINT(0u, prehash.make(WORK, 0u, made, 1u, made));
    TEST_ASSERT_EQUAL_UINT(0u, prehash.make(WORK, IDEMIP_PREHASH_SHAKE256 + 1u, made, 1u, made));
    TEST_ASSERT_EQUAL_HEX8(0u, made[0]);
}
