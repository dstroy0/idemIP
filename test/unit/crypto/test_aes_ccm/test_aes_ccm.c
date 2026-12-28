// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// AES-128-CCM and AES-256-CCM, SP 800-38C. The first three vectors have the operands and the ciphertexts of its
// examples 1 to 3. OpenSSL gave their tags, because the examples have a shorter tag, which goes into the first block.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/aead/aes_ccm.h"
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

#define SWEEP_MAX 100u

// The working set, on eight octets so its words are aligned.
static embed_u64 g_words[(IDEMIP_AES_CCM_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

typedef struct
{
    const char *key;
    const char *nonce;
    const char *aad;
    const char *plain;
    const char *cipher;
    const char *tag;
} AeadVector;

static void expect(const AeadVector *vector)
{
    embed_u8 key[32];
    embed_u8 nonce[16];
    embed_u8 aad[32u];
    embed_u8 plain[64];
    embed_u8 cipher[64];
    embed_u8 want[16];
    embed_u8 out[65];
    embed_u8 tag[16];
    const embed_word key_len = from_hex(key, vector->key);
    AeadRecord record = {.nonce = nonce, .aad = aad, .in = plain, .out = out};
    record.nonce_len = from_hex(nonce, vector->nonce);
    record.aad_len = from_hex(aad, vector->aad);
    record.len = from_hex(plain, vector->plain);
    from_hex(cipher, vector->cipher);
    from_hex(want, vector->tag);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0xEE, .bytes = EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, key_len));
    TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, tag, EMBED_SIZEOF(tag));
    TEST_ASSERT_EQUAL_HEX8(0xEEu, out[record.len]);
    if (record.len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(cipher, out, record.len);
    }
    // Open in place. A tag alone does not open.
    record.in = out;
    TEST_ASSERT_EQUAL(record.len != 0u, aes_ccm.open(WORK, &record, want));
    if (record.len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(plain, out, record.len);
    }
}

// Each length of a text up to SWEEP_MAX, with associated data of 0 to 39 octets. The digest is over each ciphertext and
// tag, and OpenSSL gave the same one.
static void expect_sweep(embed_word key_len, const embed_u8 *want)
{
    static embed_u64 hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    embed_u8 *const hash = (embed_u8 *)(void *)hash_words;
    embed_u8 key[32];
    for (embed_word at = 0u; at < EMBED_SIZEOF(key); at++)
    {
        key[at] = (embed_u8)((at * 7u) + 1u);
    }
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, key_len));
    sha256.begin(hash);
    for (embed_word len = 0u; len <= SWEEP_MAX; len++)
    {
        embed_u8 nonce[16];
        embed_u8 aad[40];
        embed_u8 text[SWEEP_MAX + 1u];
        embed_u8 tag[16];
        const AeadRecord record = {.nonce = nonce,
                                   .nonce_len = 7u + (len % 7u),
                                   .aad = aad,
                                   .aad_len = (embed_u16)((len * 7u) % 40u),
                                   .in = text,
                                   .len = len,
                                   .out = text};
        for (embed_word at = 0u; at < EMBED_SIZEOF(nonce); at++)
        {
            nonce[at] = (embed_u8)((at * 5u) + len);
        }
        for (embed_word at = 0u; at < EMBED_SIZEOF(aad); at++)
        {
            aad[at] = (embed_u8)((at * 17u) + (len * 3u));
        }
        for (embed_word at = 0u; at < len; at++)
        {
            text[at] = (embed_u8)((at * 31u) + len);
        }
        TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &record, tag));
        sha256.take(hash, text, len);
        sha256.take(hash, tag, EMBED_SIZEOF(tag));
        TEST_ASSERT_EQUAL(len != 0u, aes_ccm.open(WORK, &record, tag));
        for (embed_word at = 0u; at < len; at++)
        {
            TEST_ASSERT_EQUAL_HEX8((embed_u8)((at * 31u) + len), text[at]);
        }
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(hash), IDEMIP_SHA256_LEN);
}

static const AeadVector VECTORS[4] = {
    {"404142434445464748494a4b4c4d4e4f", "10111213141516", "0001020304050607", "20212223", "7162015b",
     "2bb57c0af45e4d8304f05f45993f1517"},
    {"404142434445464748494a4b4c4d4e4f", "1011121314151617", "000102030405060708090a0b0c0d0e0f",
     "202122232425262728292a2b2c2d2e2f", "d2a1f0e051ea5f62081a7792073d593d", "9c301d3354b0f1c2e3a1d612f4964b69"},
    {"404142434445464748494a4b4c4d4e4f", "101112131415161718191a1b", "000102030405060708090a0b0c0d0e0f10111213",
     "202122232425262728292a2b2c2d2e2f3031323334353637", "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5",
     "c87ae488918de93f17dd3e4934347f44"},
    {"404142434445464748494a4b4c4d4e4f404142434445464748494a4b4c4d4e4f", "101112131415161718191a1b1c", "", "", "",
     "e7f8581c6f1bf83f6b126b0ce45f1b12"},
};

static const embed_u8 SWEEP_128[32] = {
    0x56, 0xeb, 0x08, 0x17, 0x2b, 0xf6, 0x7a, 0xe2, 0x2f, 0x87, 0x12, 0x5a, 0xa7, 0xce, 0x97, 0x04,
    0xf5, 0xdd, 0x20, 0xae, 0xb3, 0xcb, 0x3d, 0x18, 0x54, 0xa8, 0xcc, 0x41, 0x6d, 0x1c, 0x2a, 0xe2,
};
static const embed_u8 SWEEP_256[32] = {
    0xae, 0x5a, 0x05, 0x2d, 0x8a, 0x31, 0x6b, 0x67, 0x68, 0x62, 0x9f, 0xf4, 0x05, 0x36, 0xde, 0x05,
    0x03, 0xf4, 0xb9, 0x7b, 0xc5, 0x9b, 0xda, 0x90, 0x1c, 0xdf, 0xc4, 0x4d, 0xc1, 0xec, 0x6a, 0xb2,
};

// SP 800-38C sec B.2: "a value of Tlen smaller than 64 should not be used", and "Tlen should be at least 64".
// SP 800-38C sec 6.1 steps 1 to 8 and SP 800-38C sec 6.2 steps 2 to 10. The vectors also prove the formatting of
// SP 800-38C sec A.2.3.
// SP 800-38C sec 5.1: "The underlying block cipher algorithm shall be approved", and "the block size of the block
// cipher algorithm shall be 128 bits". SP 800-38C sec 5.4: "The CCM data elements N, P, and A shall be formatted into a
// non-empty sequence of complete data blocks", and "the following three properties shall hold for the formatting
// function". They are SP 800-38C sec 5.4 steps 1 to 3. SP 800-38C sec A.2.1: "The Reserved bit is reserved to enable
// future extensions of the formatting; it shall be set". SP 800-38C sec A.3: "The Reserved bits are reserved for future
// expansions and shall be set to 0", and "Bits 3, 4, and 5 shall also be set to 0". SP 800-38C sec 5.3: "The bit length
// of T, denoted Tlen, is a parameter of the mode that shall be fixed". SP 800-38C sec 5.4: "No value of Tlen smaller
// than 32 shall be valid." SP 800-38C sec B.2: "a value of Tlen that is less than 64 shall not be used".
void test_the_operands_of_the_examples(void)
{
    for (embed_word row = 0u; row < EMBED_SIZEOF(VECTORS) / EMBED_SIZEOF(VECTORS[0]); row++)
    {
        expect(&VECTORS[row]);
    }
}

// RFC 5116 sec 4: "The value of A_MAX MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets."
// SP 800-38C sec A.2.2: from 65280 octets, the length of the associated data goes in six octets and not in two.
void test_long_associated_data(void)
{
    static const embed_u32 lengths[3] = {0xFEFFu, 0xFF00u, 0x10001u};
    static const char *const sealed[3] = {"f82b3965672f612e5a4dbad42fa9d1b914d5f4",
                                          "f82b3910502b4ad3a20a99dd13b5b6beeaf897",
                                          "f82b39f91f7b6970be013d38dade53f89a72c5"};
    const embed_u32 rows = (EMBED_WORD_BITS > 16) ? 3u : 2u; // a word of 16 bits does not have the last length
    static embed_u8 aad[0x10001];
    embed_u8 key[16];
    embed_u8 nonce[12];
    for (embed_u32 at = 0u; at < EMBED_SIZEOF(aad); at++)
    {
        aad[at] = (embed_u8)(at * 3u);
    }
    for (embed_word at = 0u; at < EMBED_SIZEOF(key); at++)
    {
        key[at] = (embed_u8)((at * 7u) + 1u);
    }
    for (embed_word at = 0u; at < EMBED_SIZEOF(nonce); at++)
    {
        nonce[at] = (embed_u8)at;
    }
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, EMBED_SIZEOF(key)));
    for (embed_u32 row = 0u; row < rows; row++)
    {
        embed_u8 text[3] = {1u, 2u, 3u};
        embed_u8 want[19];
        embed_u8 tag[16];
        const AeadRecord record = {.nonce = nonce,
                                   .nonce_len = EMBED_SIZEOF(nonce),
                                   .aad = aad,
                                   .aad_len = (embed_word)lengths[row],
                                   .in = text,
                                   .len = EMBED_SIZEOF(text),
                                   .out = text};
        from_hex(want, sealed[row]);
        TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &record, tag));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, text, EMBED_SIZEOF(text));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want + 3, tag, EMBED_SIZEOF(tag));
    }
}

// RFC 5116 sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", and
// "MUST accept any associated data with a length between zero and A_MAX octets".
void test_each_length_gives_the_values_of_openssl(void)
{
    expect_sweep(16u, SWEEP_128);
    expect_sweep(32u, SWEEP_256);
}

// SP 800-38C sec 6.2: "When the error message INVALID is returned, the payload P and the MAC T shall not be revealed",
// and "the implementation shall ensure that an unauthorized party cannot distinguish whether the error message results
// from Step 7 or from Step 10".
// Each bit of the tag, and a bit of the nonce, the associated data and the ciphertext. The output has zeros.
// RFC 5116 sec 2.1: "partially encrypted or partially decrypted data MUST NOT be returned".
void test_a_record_that_is_not_right_does_not_open(void)
{
    static const embed_u8 key[16] = {1u, 2u, 3u};
    embed_u8 nonce[12] = {4u, 5u};
    embed_u8 aad[20] = {6u};
    embed_u8 cipher[33] = {7u};
    embed_u8 plain[33];
    embed_u8 tag[16];
    AeadRecord record = {
        .nonce = nonce, .nonce_len = 12u, .aad = aad, .aad_len = 20u, .in = cipher, .len = 33u, .out = cipher};
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &record, tag));
    record.out = plain;
    for (embed_word bit = 0u; bit < 128u; bit++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = plain, .val = 0x5A, .bytes = EMBED_SIZEOF(plain));
        tag[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
        TEST_ASSERT_EACH_EQUAL_HEX8(0u, plain, EMBED_SIZEOF(plain));
        tag[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
    }
    nonce[11] ^= 1u;
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    nonce[11] ^= 1u;
    aad[19] ^= 0x80u;
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    aad[19] ^= 0x80u;
    record.aad_len = 19u;
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    record.aad_len = 20u;
    cipher[32] ^= 1u;
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    cipher[32] ^= 1u;
    record.len = 32u;
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    record.len = 33u;
    TEST_ASSERT_TRUE(aes_ccm.open(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(7u, plain[0]);
}

static void expect_refused(embed_word nonce_len, embed_word aad_len, embed_word len)
{
    static const embed_u8 nonce[16] = {0u};
    embed_u8 text[4] = {1u, 2u, 3u, 4u};
    embed_u8 tag[16] = {9u};
    const AeadRecord record = {
        .nonce = nonce, .nonce_len = nonce_len, .aad = text, .aad_len = aad_len, .in = text, .len = len, .out = text};
    TEST_ASSERT_FALSE(aes_ccm.seal(WORK, &record, tag));
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(1u, text[0]);
    TEST_ASSERT_EQUAL_HEX8(9u, tag[0]);
}

// RFC 5116 sec 2.1: "Otherwise, the number of octets in the nonce SHOULD be twelve (12)." RFC 5116
// sec 4: "The value of P_MAX MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4:
// "The value of A_MAX MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4: "Each
// AEAD algorithm MUST accept any nonce with a length between N_MIN and N_MAX octets", and "Each algorithm SHOULD accept
// a nonce with a length of twelve (12) octets." SP 800-38C sec A.2.2: the length of the associated data goes in two
// octets, in six or in ten.
void test_the_length_in_front_of_the_associated_data(void)
{
    static const embed_u64 lengths[6] = {1u, 0xFEFFu, 0xFF00u, 0xFFFFFFFFu, 0x100000000u, 0xFFFFFFFFFFFFFFFFu};
    static const char *const heads[6] = {
        "0001", "feff", "fffe0000ff00", "fffeffffffff", "ffff0000000100000000", "ffffffffffffffffffff"};
    for (embed_word row = 0u; row < 6u; row++)
    {
        embed_u8 want[10];
        embed_u8 out[10];
        const embed_word len = from_hex(want, heads[row]);
        TEST_ASSERT_EQUAL(len, idemip_aes_ccm_aad_head(out, lengths[row]));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, out, len);
    }
}

// SP 800-38C sec 5.1: "The total number of invocations of the block cipher algorithm during the lifetime of the key
// shall be limited to 261."
// The count is in the first eight octets of the working set, and a new key starts it again.
void test_a_key_has_a_last_call(void)
{
    static const embed_u8 key[16] = {0u};
    static const embed_u8 nonce[12] = {0u};
    embed_u8 text[1] = {7u};
    embed_u8 tag[16];
    const AeadRecord record = {.nonce = nonce,
                               .nonce_len = EMBED_SIZEOF(nonce),
                               .aad = text,
                               .aad_len = 0u,
                               .in = text,
                               .len = EMBED_SIZEOF(text),
                               .out = text};
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, EMBED_SIZEOF(key)));
    g_words[0] = IDEMIP_AES_CCM_CALLS_MAX - 7u;
    TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &record, tag));
    const embed_u8 sealed = text[0];
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    TEST_ASSERT_FALSE(aes_ccm.seal(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(sealed, text[0]);
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_ccm.open(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(7u, text[0]);

    // Two calls, two for the block of the text, and the blocks of 33 octets with their length ahead of them.
    static const embed_u8 aad[33] = {1u};
    AeadRecord with = record;
    with.aad = aad;
    with.aad_len = EMBED_SIZEOF(aad);
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &with, tag));
    TEST_ASSERT_EQUAL(2u + 2u + 4u, g_words[0]);
}

// SP 800-38C sec 6.2 step 1: a ciphertext that is a tag alone does not open, and its tag is the right one here. RFC
// 5116 sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", so it does
// seal.
void test_a_tag_alone_does_not_open(void)
{
    static const embed_u8 key[16] = {0u};
    static const embed_u8 nonce[12] = {0u};
    static const embed_u8 aad[4] = {1u, 2u, 3u, 4u};
    embed_u8 text[1] = {7u};
    embed_u8 tag[16];
    AeadRecord record = {.nonce = nonce,
                         .nonce_len = EMBED_SIZEOF(nonce),
                         .aad = aad,
                         .aad_len = EMBED_SIZEOF(aad),
                         .in = text,
                         .len = 0u,
                         .out = text};
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &record, tag));
    TEST_ASSERT_FALSE(aes_ccm.open(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(7u, text[0]);
    record.len = EMBED_SIZEOF(text);
    TEST_ASSERT_TRUE(aes_ccm.seal(WORK, &record, tag));
    TEST_ASSERT_TRUE(aes_ccm.open(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(7u, text[0]);
}

// SP 800-38C sec 6: "The prerequisites and inputs shall meet the requirements in Section 5." SP 800-38C sec A.1: "The
// bit length of each input string, i.e., N, A, and P, shall be a multiple of 8 bits", and "each input string shall be
// an octet string". The nonce has 7 to 13 octets, and the length of the text goes in the octets that it leaves.
// RFC 5116 sec 2.1: "it MUST return an error code and it MUST NOT output any other information".
void test_a_record_that_ccm_does_not_have(void)
{
    static const embed_u8 key[16] = {0u};
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, EMBED_SIZEOF(key)));
    expect_refused(6u, 0u, 4u);
    expect_refused(14u, 0u, 4u);
#if EMBED_WORD_BITS > 16
    expect_refused(13u, 0u, 0x10000u);
    expect_refused(12u, 0u, 0x1000000u);
#endif
}

// RFC 5116 sec 2.1: "For each AEAD algorithm, the length of K MUST be fixed."
// A key of another length is a refusal. RFC 5116 sec 4:
// "Each AEAD algorithm MUST only accept keys with a fixed key length K_LEN, and MUST NOT require any
// particular data format for the keys provided as input."
void test_a_key_of_another_length_is_a_refusal(void)
{
    static const embed_u8 key[33] = {0u};
    TEST_ASSERT_FALSE(aes_ccm.key(WORK, key, 24u));
    TEST_ASSERT_FALSE(aes_ccm.key(WORK, key, 33u));
    TEST_ASSERT_TRUE(aes_ccm.key(WORK, key, 32u));
}
