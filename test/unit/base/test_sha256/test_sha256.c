// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// FIPS 180-4 SHA-256. The vectors are the examples of NIST for one block and for two, and messages that put the
// padding of sec 5.1.1 at each of its edges.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/sha256.h"

#include "support/rfc4231.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on a word so the hash words and the schedule are aligned.
static embed_u32 g_words[IDEMIP_SHA256_WORK_BYTES / 4u];
#define WORK ((embed_u8 *)(void *)g_words)

static embed_u8 g_msg[128];

static void expect_digest(const embed_u8 *msg, embed_word len, const embed_u32 *want)
{
    sha256.digest(WORK, msg, len);
    for (embed_u8 i = 0u; i < IDEMIP_SHA256_WORDS; i++)
    {
        TEST_ASSERT_EQUAL_HEX32(want[i], sha256.word(WORK, i));
    }
}

static void fill_a(embed_word len)
{
    for (embed_word i = 0u; i < len; i++)
    {
        g_msg[i] = (embed_u8)'a';
    }
}

// The empty message: no whole block, and the padded block holds only the mark and the length.
void test_the_empty_message(void)
{
    static const embed_u32 want[8] = {0xe3b0c442u, 0x98fc1c14u, 0x9afbf4c8u, 0x996fb924u,
                                      0x27ae41e4u, 0x649b934cu, 0xa495991bu, 0x7852b855u};
    expect_digest(g_msg, 0u, want);
}

// The example of NIST with one block, the message abc.
void test_the_one_block_message(void)
{
    static const embed_u32 want[8] = {0xba7816bfu, 0x8f01cfeau, 0x414140deu, 0x5dae2223u,
                                      0xb00361a3u, 0x96177a9cu, 0xb410ff61u, 0xf20015adu};
    expect_digest((const embed_u8 *)"abc", 3u, want);
}

// The example of NIST with two blocks: 56 octets leave no room for the 64-bit length in the same block, so the
// length takes a block of its own (FIPS 180-4 sec 5.1.1).
void test_the_two_block_message(void)
{
    static const embed_u32 want[8] = {0x248d6a61u, 0xd20638b8u, 0xe5c02693u, 0x0c3e6039u,
                                      0xa33ce459u, 0x64ff2167u, 0xf6ecedd4u, 0x19db06c1u};
    expect_digest((const embed_u8 *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56u, want);
}

// 55 octets are the most that the mark and the length still fit behind in one block.
void test_fifty_five_octets_fit_one_block(void)
{
    static const embed_u32 want[8] = {0x9f4390f8u, 0xd30c2dd9u, 0x2ec9f095u, 0xb65e2b9au,
                                      0xe9b0a925u, 0xa5258e24u, 0x1c9f1e91u, 0x0f734318u};
    fill_a(55u);
    expect_digest(g_msg, 55u, want);
}

// A whole block compresses where it lies, and nothing of the message is left for the padded block.
void test_a_whole_block_leaves_no_tail(void)
{
    static const embed_u32 want[8] = {0xffe054feu, 0x7ae0cb6du, 0xc65c3af9u, 0xb61d5209u,
                                      0xf439851du, 0xb43d0ba5u, 0x997337dfu, 0x154668ebu};
    fill_a(64u);
    expect_digest(g_msg, 64u, want);
}

// A whole block, then a tail of 48 octets.
void test_a_message_past_one_block(void)
{
    static const embed_u32 want[8] = {0xcf5b16a7u, 0x78af8380u, 0x036ce59eu, 0x7b049237u,
                                      0x0b249b11u, 0xe8f07a51u, 0xafac4503u, 0x7afee9d1u};
    static const char long_msg[] = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                                   "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    expect_digest((const embed_u8 *)long_msg, 112u, want);
}

// The digest is eight words. An index past H(7) names none of them.
void test_a_word_past_the_digest_reads_zero(void)
{
    sha256.digest(WORK, (const embed_u8 *)"abc", 3u);
    TEST_ASSERT_EQUAL_HEX32(0u, sha256.word(WORK, IDEMIP_SHA256_WORDS));
    TEST_ASSERT_NOT_EQUAL(0u, sha256.word(WORK, 0u));
}

// ---------------------------------------------------------------------------
// A message in parts. The vectors are those of RFC 6234 sec 8.5: TEST1, TEST2_1, TEST3 and TEST4.
// ---------------------------------------------------------------------------

// The working set of a stream, on eight octets, the alignment of its count.
static embed_u64 g_stream[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
#define STREAM ((embed_u8 *)(void *)g_stream)

#define TEST1 "abc"
#define TEST2_1 "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
#define TEST4_PART "0123456701234567012345670123456701234567012345670123456701234567"

static const embed_u8 SHA256_TEST1[IDEMIP_SHA256_LEN] = {
    0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
    0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
};
static const embed_u8 SHA256_TEST2[IDEMIP_SHA256_LEN] = {
    0x24, 0x8d, 0x6a, 0x61, 0xd2, 0x06, 0x38, 0xb8, 0xe5, 0xc0, 0x26, 0x93, 0x0c, 0x3e, 0x60, 0x39,
    0xa3, 0x3c, 0xe4, 0x59, 0x64, 0xff, 0x21, 0x67, 0xf6, 0xec, 0xed, 0xd4, 0x19, 0xdb, 0x06, 0xc1,
};
static const embed_u8 SHA256_TEST3[IDEMIP_SHA256_LEN] = {
    0xcd, 0xc7, 0x6e, 0x5c, 0x99, 0x14, 0xfb, 0x92, 0x81, 0xa1, 0xc7, 0xe2, 0x84, 0xd7, 0x3e, 0x67,
    0xf1, 0x80, 0x9a, 0x48, 0xa4, 0x97, 0x20, 0x0e, 0x04, 0x6d, 0x39, 0xcc, 0xc7, 0x11, 0x2c, 0xd0,
};
static const embed_u8 SHA256_TEST4[IDEMIP_SHA256_LEN] = {
    0x59, 0x48, 0x47, 0x32, 0x84, 0x51, 0xbd, 0xfa, 0x85, 0x05, 0x62, 0x25, 0x46, 0x2c, 0xc1, 0xd8,
    0x67, 0xd8, 0x77, 0xfb, 0x38, 0x8d, 0xf0, 0xce, 0x35, 0xf2, 0x5a, 0xb5, 0x56, 0x2b, 0xfb, 0xb5,
};
static const embed_u8 SHA224_EMPTY[IDEMIP_SHA224_LEN] = {
    0xd1, 0x4a, 0x02, 0x8c, 0x2a, 0x3a, 0x2b, 0xc9, 0x47, 0x61, 0x02, 0xbb, 0x28, 0x82,
    0x34, 0xc4, 0x15, 0xa2, 0xb0, 0x1f, 0x82, 0x8e, 0xa6, 0x2a, 0xc5, 0xb3, 0xe4, 0x2f,
};
static const embed_u8 SHA224_TEST1[IDEMIP_SHA224_LEN] = {
    0x23, 0x09, 0x7d, 0x22, 0x34, 0x05, 0xd8, 0x22, 0x86, 0x42, 0xa4, 0x77, 0xbd, 0xa2,
    0x55, 0xb3, 0x2a, 0xad, 0xbc, 0xe4, 0xbd, 0xa0, 0xb3, 0xf7, 0xe3, 0x6c, 0x9d, 0xa7,
};
static const embed_u8 SHA224_TEST2[IDEMIP_SHA224_LEN] = {
    0x75, 0x38, 0x8b, 0x16, 0x51, 0x27, 0x76, 0xcc, 0x5d, 0xba, 0x5d, 0xa1, 0xfd, 0x89,
    0x01, 0x50, 0xb0, 0xc6, 0x45, 0x5c, 0xb4, 0xf5, 0x8b, 0x19, 0x52, 0x52, 0x25, 0x25,
};
static const embed_u8 SHA224_TEST3[IDEMIP_SHA224_LEN] = {
    0x20, 0x79, 0x46, 0x55, 0x98, 0x0c, 0x91, 0xd8, 0xbb, 0xb4, 0xc1, 0xea, 0x97, 0x61,
    0x8a, 0x4b, 0xf0, 0x3f, 0x42, 0x58, 0x19, 0x48, 0xb2, 0xee, 0x4e, 0xe7, 0xad, 0x67,
};
static const embed_u8 SHA224_TEST4[IDEMIP_SHA224_LEN] = {
    0x56, 0x7f, 0x69, 0xf1, 0x68, 0xcd, 0x78, 0x44, 0xe6, 0x52, 0x59, 0xce, 0x65, 0x8f,
    0xe7, 0xaa, 0xdf, 0xa2, 0x52, 0x16, 0xe6, 0x8e, 0xca, 0x0e, 0xb7, 0xab, 0x82, 0x62,
};

// Adds the same part @p times times.
static void take_times(const embed_u8 *part, embed_word len, embed_word times)
{
    for (embed_word i = 0u; i < times; i++)
    {
        sha256.take(STREAM, part, len);
    }
}

// RFC 6234 sec 8.5, the SHA256 rows. TEST3 is one million 'a', and TEST4 is 64 octets ten times.
void test_the_stream_gives_the_digests_of_rfc_6234(void)
{
    static embed_u8 part[1000];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = part, .val = 'a', .bytes = EMBED_SIZEOF(part));

    sha256.begin(STREAM);
    sha256.take(STREAM, (const embed_u8 *)TEST1, 3u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST1, sha256.finish(STREAM), IDEMIP_SHA256_LEN);

    sha256.begin(STREAM);
    sha256.take(STREAM, (const embed_u8 *)TEST2_1, 56u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST2, sha256.finish(STREAM), IDEMIP_SHA256_LEN);

    sha256.begin(STREAM);
    take_times(part, EMBED_SIZEOF(part), 1000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST3, sha256.finish(STREAM), IDEMIP_SHA256_LEN);

    sha256.begin(STREAM);
    take_times((const embed_u8 *)TEST4_PART, 64u, 10u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST4, sha256.finish(STREAM), IDEMIP_SHA256_LEN);
}

// FIPS 180-4 sec 6.3 steps 1 and 2: "The initial hash value, H(0), shall be set as specified in Sec. 5.3.2". Sec
// 5.3.2: "For SHA-224, the initial hash value, H(0), shall consist of the following eight 32-bit words".
//
// RFC 6234 sec 8.5, the SHA224 rows, and the digest of the empty message.
void test_the_stream_gives_the_sha224_digests_of_rfc_6234(void)
{
    static embed_u8 part[1000];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = part, .val = 'a', .bytes = EMBED_SIZEOF(part));

    sha256.begin224(STREAM);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA224_EMPTY, sha256.finish(STREAM), IDEMIP_SHA224_LEN);

    sha256.take(STREAM, (const embed_u8 *)TEST1, 3u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA224_TEST1, sha256.finish(STREAM), IDEMIP_SHA224_LEN);

    sha256.begin224(STREAM);
    sha256.take(STREAM, (const embed_u8 *)TEST2_1, 56u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA224_TEST2, sha256.finish(STREAM), IDEMIP_SHA224_LEN);

    sha256.begin224(STREAM);
    take_times(part, EMBED_SIZEOF(part), 1000u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA224_TEST3, sha256.finish(STREAM), IDEMIP_SHA224_LEN);

    sha256.begin224(STREAM);
    take_times((const embed_u8 *)TEST4_PART, 64u, 10u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA224_TEST4, sha256.finish(STREAM), IDEMIP_SHA224_LEN);
}

// The parts of a message do not change its digest. The message has two blocks and a tail, so a cut falls before
// a block edge, on it and past it. A part of no octets changes nothing.
void test_each_cut_of_a_message_gives_one_digest(void)
{
    static embed_u8 msg[150];
    for (embed_word i = 0u; i < EMBED_SIZEOF(msg); i++)
    {
        msg[i] = (embed_u8)(i * 7u);
    }
    sha256.digest(WORK, msg, EMBED_SIZEOF(msg));
    for (embed_word cut = 0u; cut <= EMBED_SIZEOF(msg); cut++)
    {
        sha256.begin(STREAM);
        sha256.take(STREAM, msg, cut);
        sha256.take(STREAM, msg, 0u);
        sha256.take(STREAM, msg + cut, EMBED_SIZEOF(msg) - cut);
        const embed_u8 *const got = sha256.finish(STREAM);
        for (embed_u8 word = 0u; word < IDEMIP_SHA256_WORDS; word++)
        {
            // Explicit cast narrows the read to its width.
            TEST_ASSERT_EQUAL_HEX32(
                sha256.word(WORK, word),
                (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = got + 4u * word, .width = MMGR_ENDIAN_32));
            TEST_ASSERT_EQUAL_HEX32(sha256.word(WORK, word), sha256.word(STREAM, word));
        }
    }
}

// The finish entry leaves the running hash as it was: the same digest comes again, and the stream takes the rest
// of the message.
void test_finish_leaves_the_stream_open(void)
{
    sha256.begin(STREAM);
    sha256.take(STREAM, (const embed_u8 *)TEST2_1, 3u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST1, sha256.finish(STREAM), IDEMIP_SHA256_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST1, sha256.finish(STREAM), IDEMIP_SHA256_LEN);
    sha256.take(STREAM, (const embed_u8 *)TEST2_1 + 3, 53u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SHA256_TEST2, sha256.finish(STREAM), IDEMIP_SHA256_LEN);
}

// RFC 2104 sec 2 and FIPS 198-1 sec 4, with SHA-256. The seven cases of RFC 4231 sec 4.2 to sec 4.8. FIPS 198-1 sec 1:
// "HMAC shall use an Approved cryptographic hash function".
// FIPS 198-1 sec 5: "leftmost bits of the output of the HMAC function shall be used as the MAC". The fifth case has a
// MAC of 128 bits.
void test_hmac_sha256_gives_the_macs_of_rfc_4231(void)
{
    for (embed_word i = 0u; i < EMBED_SIZEOF(HMAC_CASES) / EMBED_SIZEOF(HMAC_CASES[0]); i++)
    {
        const HmacCase *const one = &HMAC_CASES[i];
        sha256.hmac_begin(STREAM, one->key, one->key_len);
        sha256.take(STREAM, one->text, one->text_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(one->mac_sha256, sha256.hmac_finish(STREAM), one->cut ? one->cut : 32u);
    }
}

// RFC 2104 sec 2: "Applications that use keys longer than B bytes will first hash the key using H and then use the
// resultant L byte string as the actual key to HMAC." FIPS 198-1 sec 3: "When an application uses a K longer than
// B-bytes, then it shall first hash the K using H". A key of one block stays as it is, and one more octet makes the
// digest of the key the key.
void test_hmac_sha256_hashes_a_key_above_one_block(void)
{
    static embed_u8 key[64u + 1u];
    embed_u8 want[32u];
    embed_u8 digest[32u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = key, .val = 0x5a, .bytes = EMBED_SIZEOF(key));
    sha256.begin(STREAM);
    sha256.take(STREAM, key, EMBED_SIZEOF(key));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = digest, .at = sha256.finish(STREAM), .size = EMBED_SIZEOF(digest));

    sha256.hmac_begin(STREAM, digest, EMBED_SIZEOF(digest));
    sha256.take(STREAM, (const embed_u8 *)"abc", 3u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = want, .at = sha256.hmac_finish(STREAM), .size = EMBED_SIZEOF(want));
    sha256.hmac_begin(STREAM, key, EMBED_SIZEOF(key));
    sha256.take(STREAM, (const embed_u8 *)"abc", 3u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.hmac_finish(STREAM), EMBED_SIZEOF(want));

    // The key of one block: the inner and the outer hash of RFC 2104 sec 2, by hand.
    embed_u8 pad[64u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = pad, .val = 0x5a ^ 0x36, .bytes = EMBED_SIZEOF(pad));
    sha256.begin(STREAM);
    sha256.take(STREAM, pad, EMBED_SIZEOF(pad));
    sha256.take(STREAM, (const embed_u8 *)"abc", 3u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = digest, .at = sha256.finish(STREAM), .size = EMBED_SIZEOF(digest));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = pad, .val = 0x5a ^ 0x5c, .bytes = EMBED_SIZEOF(pad));
    sha256.begin(STREAM);
    sha256.take(STREAM, pad, EMBED_SIZEOF(pad));
    sha256.take(STREAM, digest, EMBED_SIZEOF(digest));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = want, .at = sha256.finish(STREAM), .size = EMBED_SIZEOF(want));
    sha256.hmac_begin(STREAM, key, EMBED_SIZEOF(pad));
    sha256.take(STREAM, (const embed_u8 *)"abc", 3u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.hmac_finish(STREAM), EMBED_SIZEOF(want));
}

// The text in two parts gives the MAC of the text in one part, and hmac_finish leaves the MAC open.
void test_hmac_sha256_takes_its_text_in_parts(void)
{
    const HmacCase *const one = &HMAC_CASES[6];
    for (embed_word cut = 0u; cut <= one->text_len; cut++)
    {
        sha256.hmac_begin(STREAM, one->key, one->key_len);
        sha256.take(STREAM, one->text, cut);
        (void)sha256.hmac_finish(STREAM);
        sha256.take(STREAM, one->text + cut, one->text_len - cut);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(one->mac_sha256, sha256.hmac_finish(STREAM), 32u);
    }
}
