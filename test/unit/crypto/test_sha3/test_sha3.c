// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// FIPS 202 SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256.
//
// The vectors are rows of the NIST CAVP files SHA3_256ShortMsg.rsp, SHA3_256LongMsg.rsp, SHA3_512ShortMsg.rsp,
// SHAKE128ShortMsg.rsp and SHAKE256ShortMsg.rsp, and the NIST example values for SHA3-224 and SHA3-384. Each file gives
// four lengths: no octets, three octets, one octet less than the rate, and the rate. At one octet less, the domain and
// the last bit of the padding go into the same octet.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/hash/sha3.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

static embed_u8 nib(char c)
{
    return (embed_u8)(c <= '9' ? c - '0' : ((c | 0x20) - 'a' + 10));
}

static embed_word unhex(const char *h, embed_u8 *out)
{
    embed_word n = 0;
    for (; h[0] && h[1]; h += 2)
    {
        out[n++] = (embed_u8)((nib(h[0]) << 4) | nib(h[1]));
    }
    return n;
}

// The rows of the NIST CAVP files. Each name has its message or its digest in hexadecimal digits.
// SHA3-256, rate 136: Len 0, 24, 1080 (135 octets = rate-1) and 1088 (136 = one rate).
static const char *const S256_MSG[4] = {
    "", "b053fa",
    "b1f6076509938432145bb15dbe1a7b2e007934be5f753908b50fd24333455970a7429f2ffbd28bd6fe1804c4688311f3"
    "18fe3fcd9f6744410243e115bcb00d7e039a4fee4c326c2d119c42abd2e8f4155a44472643704cc0bc72403b8a8ab0fd"
    "4d68e04a059d6e5ed45033b906326abb4eb4147052779bad6a03b55ca5bd8b140e131bed2dfada",
    "56ea14d7fcb0db748ff649aaa5d0afdc2357528a9aad6076d73b2805b53d89e73681abfad26bee6c0f3d20215295f354"
    "f538ae80990d2281be6de0f6919aa9eb048c26b524f4d91ca87b54c0c54aa9b54ad02171e8bf31e8d158a9f586e92ffc"
    "e994ecce9a5185cc80364d50a6f7b94849a914242fcb73f33a86ecc83c3403630d20650ddb8cd9c4"};
static const char *const S256_MD[4] = {"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
                                       "9d0ff086cd0ec06a682c51c094dc73abdc492004292344bd41b82a60498ccfdb",
                                       "f82d9602b231d332d902cb6436b15aef89acc591cb8626233ced20c0a6e80d7a",
                                       "4beae3515ba35ec8cbd1d94567e22b0d7809c466abfbafe9610349597ba15b45"};

// SHA3-512, rate 72: Len 0, 24, 568 (71 = rate-1) and 576 (72 = one rate).
static const char *const S512_MSG[4] = {
    "", "37d518",
    "b0de0430c200d74bf41ea0c92f8f28e11b68006a884e0d4b0d884533ee58b38a438cc1a75750b6434f467e2d0cd9aa40"
    "52ceb793291b93ef83fd5d8620456ce1aff2941b3605a4",
    "0ce9f8c3a990c268f34efd9befdb0f7c4ef8466cfdb01171f8de70dc5fefa92acbe93d29e2ac1a5c2979129f1ab08c0e"
    "77de7924ddf68a209cdfa0adc62f85c18637d9c6b33f4ff8"};
static const char *const S512_MD[4] = {
    "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558"
    "f500199d95b6d3e301758586281dcd26",
    "4aa96b1547e6402c0eee781acaa660797efe26ec00b4f2e0aec4a6d10688dd64cbd7f12b3b6c7f802e2096c041208b92"
    "89aec380d1a748fdfcd4128553d781e3",
    "9e9e469ca9226cd012f5c9cc39c96adc22f420030fcee305a0ed27974e3c802701603dac873ae4476e9c3d57e5552448"
    "3fc01adaef87daa9e304078c59802757",
    "b018a20fcf831dde290e4fb18c56342efe138472cbe142da6b77eea4fce52588c04c808eb32912faa345245a850346fa"
    "ec46c3a16d39bd2e1ddb1816bc57d2da"};

// SHAKE128, rate 168, 128-bit output: Len 0, 24, 1336 (167 = rate-1) and 1344 (168 = one rate).
static const char *const K128_MSG[4] = {
    "", "1b3b6e",
    "18636f702f216b1b9302e59d82192f4e002f82d526c3f04cbd4f9b9f0bcd2535ed7a67d326da66bdf7fc821ef0fff1a9"
    "05d56c81e4472856863908d104301133ad111e39552cd542ef78d9b35f20419b893f4a93aee848e9f86ae3fd53d27fea"
    "7fb1fc69631fa0f3a5ff51267785086ab4f682d42baf394b3b6992e9a0bb58a38ce0692df9bbaf183e18523ee1352c5f"
    "ad817e0c04a3e1c476be7f5e92f482a6fb29cd4bbf09ea",
    "5d9ff9fe63c328ddbe0c865ac6ba605c52a14ee8e4870ba320ce849283532f2551959e74cf1a54c8b30ed75dd92e0766"
    "37e4ad5213b3574e73d6640bd6245bc121378174dccdaa769e6e4f2dc650e1166c775d0a982021c0b160fe9438098e86"
    "b6cdc786f2a6d1ef68751551f7e99773daa28598d9961002c0b47ab511c8707df69f9b32796b723bf7685251d2c0d085"
    "67ad4e8540ddcc1b8a1a01f6c92aaaadcaf42301d9e53463"};
static const char *const K128_OUT[4] = {"7f9c2ba4e88f827d616045507605853e", "d7335497e4cd3666885edbb0824d7a75",
                                        "b7b9db481898f888e5ee4ed629859844", "f50af2684408915871948779a14c147c"};

// SHAKE256, rate 136, 256-bit output: Len 0, 24, 1080 (135 = rate-1) and 1088 (136 = one rate).
static const char *const K256_MSG[4] = {
    "", "21eda6",
    "362f1eb00b37a9613b1ae82b90452579d42f8b1f9ede95f86badc6cdf04c9b79af08be4bc94d7cac136979026b92a2d4"
    "4d2b642ea1431b47d75fce61367919f171486a007cc271d19de0d1c4c6a11c7a2251fe3aee0bb8938a7dd043d0eb0758"
    "a4768c95cc9f6f1703075839487879b47c29c10b2c3e5326ac8f363c65aa4ef76f1b8bd363eb60",
    "d8f12b97f81d47aebbfb7314ff04172cf2be71c3778e238bcccdeecb691fbd542b00e5b7b1a0abb507f107f781fea700"
    "ea7e375fdea9e029754a0ea62216774bda3c59e8783d022360fe9625621c0d93e27f7bc03632942150716f019d048a75"
    "2ccc0f93139c55df0f4aaa066a0550cf22e8c54e47d0475ba56b9842a392ffbc6bd98f1e4b64abd1"};
static const char *const K256_OUT[4] = {"46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f",
                                        "f7d02b4512be5ddcc25d148c71664dfd34e16abea26d6e7287f45e08ed6fcd87",
                                        "c6ce60c1852ea780ed845aac4ca6a30e09f5c0064c9675865178717cfeb1dc97",
                                        "e2e1c432dd07c2ee89a78f31211c92eeb5306c4fa4db93c4e5cd43080d6079e4"};

// SHA3_256LongMsg.rsp, first row: Len 2184 (273 octets), which is three absorb blocks at rate 136.
static const char *const S256_LONG_MSG =
    "b1caa396771a09a1db9bc20543e988e359d47c2a616417bbca1b62cb02796a888fc6eeff5c0b5c3d5062fcb4256f6ae1"
    "782f492c1cf03610b4a1fb7b814c057878e1190b9835425c7a4a0e182ad1f91535ed2a35033a5d8c670e21c575ff43c1"
    "94a58a82d4a1a44881dd61f9f8161fc6b998860cbe4975780be93b6f87980bad0a99aa2cb7556b478ca35d1f3746c33e"
    "2bb7c47af426641cc7bbb3425e2144820345e1d0ea5b7da2c3236a52906acdc3b4d34e474dd714c0c40bf006a3a1d889"
    "a632983814bbc4a14fe5f159aa89249e7c738b3b73666bac2a615a83fd21ae0a1ce7352ade7b278b587158fd2fabb217"
    "aa1fe31d0bda53272045598015a8ae4d8cec226fefa58daa05500906c4d85e7567";
static const char *const S256_LONG_MD = "cb5648a1d61c6c5bdacd96f81c9591debc3950dcf658145b8d996570ba881a05";

// ---- SHA3-224 and SHA3-384 (FIPS 202 sec 6.1) -----------------------------
// The NIST example values for the empty message, "abc", and the 448-bit message
// "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".
static const char *const S3_MSG[3] = {
    "", "616263",
    "6162636462636465636465666465666765666768666768696768696a68696a6b696a6b6c6a6b6c6d6b6c6d6e6c6d6e6f6d6e6f706e6f7071"};
static const char *const S224_MD[3] = {"6b4e03423667dbb73b6e15454f0eb1abd4597f9a1b078e3f5b5a6bc7",
                                       "e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf",
                                       "8a24108b154ada21c9fd5574494479ba5c7e7ab76ef264ead0fcce33"};
static const char *const S384_MD[3] = {
    "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004",
    "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25",
    "991c665755eb3a4b6bbdfb75c78a492e8c56a22c5c4d7e429bfdbc32b9d4ad5aa04a1f076e62fea19eef51acd0657c22"};

// The working set, on eight octets, the alignment of its lanes.
static embed_u64 g_words[(IDEMIP_SHA3_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static embed_u8 g_msg[512];
static embed_u8 g_want[64];
static embed_u8 g_got[64];

static void expect_digest(const char *msg, const char *want, embed_word digest_len)
{
    const embed_word len = unhex(msg, g_msg);
    TEST_ASSERT_EQUAL_UINT(digest_len, unhex(want, g_want));
    TEST_ASSERT_TRUE(sha3.digest(WORK, g_msg, len, g_got, digest_len));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_want, g_got, digest_len, want);
}

static void expect_xof(embed_u32 rate, const char *msg, const char *want)
{
    const embed_word len = unhex(msg, g_msg);
    const embed_word out_len = unhex(want, g_want);
    TEST_ASSERT_TRUE(sha3.xof(WORK, rate, g_msg, len, g_got, out_len));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_want, g_got, out_len, want);
}

// FIPS 202 sec 6.1. The rows of the four digests, and one message of three blocks. A digest comes out right only where
// each part of the sponge is right: FIPS 202 sec 3.1.2, sec 3.1.3, sec 3.2.1 steps 1 to 3, sec 3.2.2 steps 1 to 4,
// sec 3.2.3 steps 1 and 2, sec 3.2.4 steps 1 and 2, sec 3.2.5 steps 1 to 4, sec 3.2.5 steps 1b to 5b, sec 3.3 steps 1
// to 4, sec 3.4, sec 4 steps 1 to 10, sec 5.1 steps 1 and 2, sec 5.2 and sec B.2.
void test_the_four_digests(void)
{
    for (embed_word i = 0u; i < 4u; i++)
    {
        expect_digest(S256_MSG[i], S256_MD[i], IDEMIP_SHA3_256_LEN);
        expect_digest(S512_MSG[i], S512_MD[i], IDEMIP_SHA3_512_LEN);
    }
    for (embed_word i = 0u; i < 3u; i++)
    {
        expect_digest(S3_MSG[i], S224_MD[i], IDEMIP_SHA3_224_LEN);
        expect_digest(S3_MSG[i], S384_MD[i], IDEMIP_SHA3_384_LEN);
    }
    expect_digest(S256_LONG_MSG, S256_LONG_MD, IDEMIP_SHA3_256_LEN);
}

// FIPS 202 sec 6.2.
void test_the_two_extendable_functions(void)
{
    for (embed_word i = 0u; i < 4u; i++)
    {
        expect_xof(IDEMIP_SHAKE128_RATE, K128_MSG[i], K128_OUT[i]);
        expect_xof(IDEMIP_SHAKE256_RATE, K256_MSG[i], K256_OUT[i]);
    }
}

// A length that no hash of sec 6.1 has, and a rate that is not one of the two of sec 6.2.
void test_a_length_or_a_rate_of_no_function_is_refused(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_got, .val = 0xEE, .bytes = EMBED_SIZEOF(g_got));
    TEST_ASSERT_FALSE(sha3.digest(WORK, g_msg, 3u, g_got, 20u));
    TEST_ASSERT_FALSE(sha3.xof(WORK, IDEMIP_SHA3_RATE(IDEMIP_SHA3_512_LEN), g_msg, 3u, g_got, 32u));
    TEST_ASSERT_EACH_EQUAL_HEX8(0xEE, g_got, EMBED_SIZEOF(g_got));
}

// FIPS 202 sec 4 steps 4 and 6: the parts of a message do not change its digest. The parts end before a block edge, on
// it and past it, and a part of no octets adds nothing.
void test_a_message_in_parts_gives_the_same_digest(void)
{
    static const embed_word PARTS[] = {1u, 0u, 134u, 1u, 100u, 36u, 1u};
    const embed_word len = unhex(S256_LONG_MSG, g_msg);
    embed_word at = 0u;
    TEST_ASSERT_TRUE(sha3.begin(WORK, IDEMIP_SHA3_RATE(IDEMIP_SHA3_256_LEN), IDEMIP_SHA3_DOMAIN));
    for (embed_word i = 0u; i < EMBED_SIZEOF(PARTS) / EMBED_SIZEOF(PARTS[0]); i++)
    {
        TEST_ASSERT_TRUE(sha3.take(WORK, g_msg + at, PARTS[i]));
        at += PARTS[i];
    }
    TEST_ASSERT_EQUAL_UINT(len, at);
    TEST_ASSERT_TRUE(sha3.close(WORK));
    TEST_ASSERT_TRUE(sha3.squeeze(WORK, g_got, IDEMIP_SHA3_256_LEN));
    (void)unhex(S256_LONG_MD, g_want);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_want, g_got, IDEMIP_SHA3_256_LEN);
}

// FIPS 202 sec 4 steps 1 and 2: one octet in each call, for a message of one whole block. The padding then has a block
// of its own.
void test_a_message_of_one_block_in_single_octets(void)
{
    const embed_word len = unhex(K256_MSG[3], g_msg);
    TEST_ASSERT_TRUE(sha3.begin(WORK, IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN));
    for (embed_word i = 0u; i < len; i++)
    {
        TEST_ASSERT_TRUE(sha3.take(WORK, g_msg + i, 1u));
    }
    TEST_ASSERT_TRUE(sha3.close(WORK));
    TEST_ASSERT_TRUE(sha3.squeeze(WORK, g_got, 32u));
    (void)unhex(K256_OUT[3], g_want);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_want, g_got, 32u);
}

// FIPS 202 sec 4 steps 8 to 10: three octets in each call, as the sampler of FIPS 203 takes them, give the octets of
// one long call. The output passes two block edges.
void test_the_output_in_parts_is_the_same_output(void)
{
    static embed_u8 whole[400];
    static embed_u8 parts[400];
    TEST_ASSERT_TRUE(sha3.xof(WORK, IDEMIP_SHAKE128_RATE, (const embed_u8 *)"abc", 3u, whole, EMBED_SIZEOF(whole)));
    TEST_ASSERT_TRUE(sha3.begin(WORK, IDEMIP_SHAKE128_RATE, IDEMIP_SHAKE_DOMAIN));
    TEST_ASSERT_TRUE(sha3.take(WORK, (const embed_u8 *)"abc", 3u));
    TEST_ASSERT_TRUE(sha3.close(WORK));
    for (embed_word at = 0u; at < EMBED_SIZEOF(parts); at += 3u)
    {
        const embed_word left = EMBED_SIZEOF(parts) - at;
        TEST_ASSERT_TRUE(sha3.squeeze(WORK, parts + at, left < 3u ? left : 3u));
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(whole, parts, EMBED_SIZEOF(whole));
}

// A rate of zero, one that leaves no capacity, and one that is not in whole lanes.
void test_begin_refuses_a_rate_and_changes_nothing(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_words, .val = 0x5A, .bytes = EMBED_SIZEOF(g_words));
    TEST_ASSERT_FALSE(sha3.begin(WORK, 0u, IDEMIP_SHAKE_DOMAIN));
    TEST_ASSERT_FALSE(sha3.begin(WORK, IDEMIP_SHA3_STATE_BYTES, IDEMIP_SHAKE_DOMAIN));
    TEST_ASSERT_FALSE(sha3.begin(WORK, 135u, IDEMIP_SHAKE_DOMAIN));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x5A, WORK, IDEMIP_SHA3_WORK_BYTES);
}

// No output comes before the padding, and no octet goes in behind it. Neither refusal changes the output.
void test_a_call_out_of_order_is_refused(void)
{
    const embed_word len = unhex(K256_MSG[1], g_msg);
    TEST_ASSERT_TRUE(sha3.begin(WORK, IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN));
    TEST_ASSERT_FALSE(sha3.squeeze(WORK, g_got, 8u));
    TEST_ASSERT_TRUE(sha3.take(WORK, g_msg, len));
    TEST_ASSERT_TRUE(sha3.close(WORK));
    TEST_ASSERT_FALSE(sha3.take(WORK, g_msg, len));
    TEST_ASSERT_FALSE(sha3.close(WORK));
    TEST_ASSERT_TRUE(sha3.squeeze(WORK, g_got, 32u));
    (void)unhex(K256_OUT[1], g_want);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_want, g_got, 32u);
}

void test_a_working_set_with_no_begin_takes_nothing(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = WORK, .val = 0, .bytes = IDEMIP_SHA3_WORK_BYTES);
    // A working set with no begin has no rate, so it takes nothing and gives nothing.
    TEST_ASSERT_FALSE(sha3.close(WORK));
    TEST_ASSERT_FALSE(sha3.take(WORK, g_msg, 3u));
    TEST_ASSERT_FALSE(sha3.squeeze(WORK, g_got, 8u));
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, WORK, IDEMIP_SHA3_WORK_BYTES);
}
