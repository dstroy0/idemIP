// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// AES-128-GCM and AES-256-GCM, SP 800-38D. The vectors are the test cases 1 to 4 and 13 to 16 of the GCM specification
// that McGrew and Viega gave to NIST.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/aead/aes_gcm.h"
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
static embed_u64 g_words[(IDEMIP_AES_GCM_WORK_BYTES + 7u) / 8u];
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
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, key_len));
    TEST_ASSERT_TRUE(aes_gcm.seal(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, tag, EMBED_SIZEOF(tag));
    TEST_ASSERT_EQUAL_HEX8(0xEEu, out[record.len]);
    if (record.len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(cipher, out, record.len);
    }
    // Open in place.
    record.in = out;
    TEST_ASSERT_TRUE(aes_gcm.open(WORK, &record, want));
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
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, key_len));
    sha256.begin(hash);
    for (embed_word len = 0u; len <= SWEEP_MAX; len++)
    {
        embed_u8 nonce[16];
        embed_u8 aad[40];
        embed_u8 text[SWEEP_MAX + 1u];
        embed_u8 tag[16];
        const AeadRecord record = {.nonce = nonce,
                                   .nonce_len = 12u,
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
        TEST_ASSERT_TRUE(aes_gcm.seal(WORK, &record, tag));
        sha256.take(hash, text, len);
        sha256.take(hash, tag, EMBED_SIZEOF(tag));
        TEST_ASSERT_TRUE(aes_gcm.open(WORK, &record, tag));
        for (embed_word at = 0u; at < len; at++)
        {
            TEST_ASSERT_EQUAL_HEX8((embed_u8)((at * 31u) + len), text[at]);
        }
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, sha256.finish(hash), IDEMIP_SHA256_LEN);
}

static const AeadVector VECTORS[8] = {
    {"00000000000000000000000000000000", "000000000000000000000000", "", "", "", "58e2fccefa7e3061367f1d57a4e7455a"},
    {"00000000000000000000000000000000", "000000000000000000000000", "", "00000000000000000000000000000000",
     "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"},
    {"feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657b"
     "a637b391aafd255",
     "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973"
     "d58e091473f5985",
     "4d5c2af327cd64a62cf35abd2ba6fab4"},
    {"feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657b"
     "a637b39",
     "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973"
     "d58e091",
     "5bc94fbc3221a5db94fae95ae7121a47"},
    {"0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "", "", "",
     "530f8afbc74536b9a963b4f1c4cb738b"},
    {"0000000000000000000000000000000000000000000000000000000000000000", "000000000000000000000000", "",
     "00000000000000000000000000000000", "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"},
    {"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888", "",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657b"
     "a637b391aafd255",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0ab"
     "cc9f662898015ad",
     "b094dac5d93471bdec1a502270e3cc6c"},
    {"feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308", "cafebabefacedbaddecaf888",
     "feedfacedeadbeeffeedfacedeadbeefabaddad2",
     "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657b"
     "a637b39",
     "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0ab"
     "cc9f662",
     "76fc6ece0f4e1768cddf8853bb2d551b"},
};

static const embed_u8 SWEEP_128[32] = {
    0xb6, 0x67, 0x92, 0xf6, 0x08, 0xb2, 0x1c, 0xb7, 0xd9, 0xc7, 0x58, 0xcc, 0xbe, 0xa3, 0x07, 0x53,
    0x0f, 0xb3, 0x71, 0xc2, 0x79, 0xf1, 0x1f, 0x1d, 0xe1, 0x35, 0x31, 0xcb, 0x41, 0x54, 0x01, 0x9c,
};
static const embed_u8 SWEEP_256[32] = {
    0x09, 0xb4, 0x4b, 0x5b, 0x0b, 0xd0, 0x94, 0xc1, 0x53, 0x4c, 0x9b, 0x1f, 0x45, 0x90, 0xde, 0x04,
    0x81, 0x26, 0xc9, 0xfd, 0xde, 0x8f, 0x98, 0x2d, 0xa6, 0x77, 0x83, 0x96, 0x13, 0x3f, 0x57, 0x2d,
};

// SP 800-38D sec 7.1 steps 1 to 7 and SP 800-38D sec 7.2 steps 1 to 8. The vectors also prove the parts: SP 800-38D
// sec 6.2, SP 800-38D sec 6.3 steps 1 to 4, SP 800-38D sec 6.4 steps 1 to 4 and SP 800-38D sec 6.5 steps 1 to 9.
// SP 800-38D sec 5.1: "The underlying block cipher shall be approved, the block size shall be 128 bits, and the key
// size shall be at least 128 bits." SP 800-38D sec 5.2.1: "An implementation shall not support values for t that are
// different", and "A single, fixed value for t from among the supported choices shall be associated with each key."
void test_the_cases_of_the_specification(void)
{
    for (embed_word row = 0u; row < EMBED_SIZEOF(VECTORS) / EMBED_SIZEOF(VECTORS[0]); row++)
    {
        expect(&VECTORS[row]);
    }
}

// RFC 5116 sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", and
// "MUST accept any associated data with a length between zero and A_MAX octets".
void test_each_length_gives_the_values_of_openssl(void)
{
    expect_sweep(16u, SWEEP_128);
    expect_sweep(32u, SWEEP_256);
}

// SP 800-38D sec 5.2.2: "The values for len(C), len (A), and len(IV) that an implementation supports for the
// authenticated decryption function shall be the same".
// Each bit of the tag, and a bit of the nonce, the associated data and the ciphertext. The output stays as it was.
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
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_gcm.seal(WORK, &record, tag));
    record.out = plain;
    for (embed_word bit = 0u; bit < 128u; bit++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = plain, .val = 0x5A, .bytes = EMBED_SIZEOF(plain));
        tag[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, tag));
        TEST_ASSERT_EACH_EQUAL_HEX8(0x5Au, plain, EMBED_SIZEOF(plain));
        tag[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
    }
    nonce[11] ^= 1u;
    TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, tag));
    nonce[11] ^= 1u;
    aad[19] ^= 0x80u;
    TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, tag));
    aad[19] ^= 0x80u;
    record.aad_len = 19u;
    TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, tag));
    record.aad_len = 20u;
    cipher[32] ^= 1u;
    TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, tag));
    cipher[32] ^= 1u;
    record.len = 32u;
    TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, tag));
    record.len = 33u;
    TEST_ASSERT_TRUE(aes_gcm.open(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(7u, plain[0]);
}

static void expect_refused(embed_word nonce_len, embed_word aad_len, embed_word len)
{
    static const embed_u8 nonce[16] = {0u};
    embed_u8 text[4] = {1u, 2u, 3u, 4u};
    embed_u8 tag[16] = {9u};
    const AeadRecord record = {
        .nonce = nonce, .nonce_len = nonce_len, .aad = text, .aad_len = aad_len, .in = text, .len = len, .out = text};
    TEST_ASSERT_FALSE(aes_gcm.seal(WORK, &record, tag));
    TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, tag));
    TEST_ASSERT_EQUAL_HEX8(1u, text[0]);
    TEST_ASSERT_EQUAL_HEX8(9u, tag[0]);
}

// SP 800-38D sec 5.2.1: "The bit lengths of the input strings to the authenticated encryption function shall meet the
// following requirements", "the bit lengths of the plaintext, the AAD, and the IV shall all be multiples of 8", and "A
// single set of supported bit lengths for each of the three inputs should be established for the entire
// implementation". SP 800-38D sec 7: "The prerequisites and the other inputs shall meet the requirements in Sec. 5."
// RFC 5116 sec 2.1: "Otherwise, the number of octets in the nonce SHOULD be twelve (12)." RFC 5116 sec 4: "The value of
// P_MAX MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4: "The value of A_MAX
// MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4: "Each AEAD algorithm MUST
// accept any nonce with a length between N_MIN and N_MAX octets", and "Each algorithm SHOULD accept a nonce with a
// length of twelve (12) octets." SP 800-38D sec 7.2 step 1 is the refusal, and RFC 5116 sec 5.1 has the length of the
// nonce. RFC 5116 sec 2.1: "it MUST return an error code and it MUST NOT output any other information".
void test_a_record_that_gcm_does_not_have(void)
{
    static const embed_u8 key[16] = {0u};
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, EMBED_SIZEOF(key)));
    expect_refused(0u, 0u, 4u);
    expect_refused(11u, 0u, 4u);
    expect_refused(13u, 0u, 4u);
#if EMBED_WORD_BITS > 32
    expect_refused(12u, 0u, 0xFFFFFFFE1u);
    expect_refused(12u, 0x2000000000000000u, 4u);
    static const embed_u8 nonce[12] = {0u};
    const AeadRecord long_aad = {
        .nonce = nonce, .nonce_len = EMBED_SIZEOF(nonce), .aad = key, .aad_len = 0x2000000000000000u};
    TEST_ASSERT_FALSE(aes_gcm_parts.begin(WORK, &long_aad));
#endif
}

// RFC 5116 sec 2.1: "For each AEAD algorithm, the length of K MUST be fixed."
// A key of another length is a refusal. RFC 5116 sec 4:
// "Each AEAD algorithm MUST only accept keys with a fixed key length K_LEN, and MUST NOT require any
// particular data format for the keys provided as input."
void test_a_key_of_another_length_is_a_refusal(void)
{
    static const embed_u8 key[33] = {0u};
    TEST_ASSERT_FALSE(aes_gcm.key(WORK, key, 24u));
    TEST_ASSERT_FALSE(aes_gcm.key(WORK, key, 33u));
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, 32u));
}

// Open the @p len octets at @p text in parts of @p step octets, in place. The return is what check gave.
static embed_bool open_in_parts(const AeadRecord *record, embed_u8 *text, embed_word len, embed_word step,
                                const embed_u8 *tag)
{
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, record));
    for (embed_word at = 0u; at < len; at += step)
    {
        TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, text + at, (embed_word)((len - at < step) ? len - at : step)));
    }
    const embed_bool right = aes_gcm_parts.check(WORK, tag);
    for (embed_word at = 0u; at < len; at += step)
    {
        TEST_ASSERT_EQUAL(
            right, aes_gcm_parts.part(WORK, text + at, text + at, (embed_word)((len - at < step) ? len - at : step)));
    }
    return right;
}

// SP 800-38D sec 7.2 steps 1 to 8 for a record in parts. Each length of a text and each size of a part gives the text
// of the record that is sealed in one call.
void test_a_record_in_parts_opens(void)
{
    static const embed_u8 key[32] = {3u, 1u, 4u};
    static const embed_u8 nonce[12] = {1u, 5u};
    static const embed_u8 aad[20] = {9u, 2u};
    static const embed_word steps[] = {16u, 32u, 48u, 112u};
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, EMBED_SIZEOF(key)));
    for (embed_word len = 0u; len <= SWEEP_MAX; len++)
    {
        for (embed_word row = 0u; row < EMBED_SIZEOF(steps) / EMBED_SIZEOF(steps[0]); row++)
        {
            embed_u8 text[SWEEP_MAX + 1u];
            embed_u8 tag[16];
            const AeadRecord record = {.nonce = nonce,
                                       .nonce_len = 12u,
                                       .aad = aad,
                                       .aad_len = len % 21u,
                                       .in = text,
                                       .len = len,
                                       .out = text};
            for (embed_word at = 0u; at < len; at++)
            {
                text[at] = (embed_u8)((at * 31u) + len);
            }
            TEST_ASSERT_TRUE(aes_gcm.seal(WORK, &record, tag));
            TEST_ASSERT_TRUE(open_in_parts(&record, text, len, steps[row], tag));
            for (embed_word at = 0u; at < len; at++)
            {
                TEST_ASSERT_EQUAL_HEX8((embed_u8)((at * 31u) + len), text[at]);
            }
        }
    }
}

// SP 800-38D sec 7.2 step 8: each bit of the tag, and a bit of the associated data and of each octet, gives a refusal.
// No octet of the text comes out behind it.
void test_a_record_in_parts_that_is_not_right(void)
{
    static const embed_u8 key[16] = {1u, 2u, 3u};
    static const embed_u8 nonce[12] = {4u, 5u};
    embed_u8 aad[20] = {6u};
    embed_u8 cipher[40] = {7u};
    embed_u8 text[40];
    embed_u8 tag[16];
    const AeadRecord record = {.nonce = nonce,
                               .nonce_len = 12u,
                               .aad = aad,
                               .aad_len = EMBED_SIZEOF(aad),
                               .in = cipher,
                               .len = EMBED_SIZEOF(cipher),
                               .out = cipher};
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_gcm.seal(WORK, &record, tag));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text, .src = cipher, .bytes = EMBED_SIZEOF(text));
    for (embed_word bit = 0u; bit < 128u; bit++)
    {
        tag[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_FALSE(open_in_parts(&record, text, EMBED_SIZEOF(text), 16u, tag));
        tag[bit / 8u] ^= (embed_u8)(1u << (bit % 8u));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(cipher, text, EMBED_SIZEOF(text));
    }
    for (embed_word at = 0u; at < EMBED_SIZEOF(cipher); at++)
    {
        text[at] ^= 1u;
        TEST_ASSERT_FALSE(open_in_parts(&record, text, EMBED_SIZEOF(text), 16u, tag));
        text[at] ^= 1u;
        TEST_ASSERT_EQUAL_HEX8_ARRAY(cipher, text, EMBED_SIZEOF(text));
    }
    aad[19] ^= 1u;
    TEST_ASSERT_FALSE(open_in_parts(&record, text, EMBED_SIZEOF(text), 16u, tag));
    aad[19] ^= 1u;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cipher, text, EMBED_SIZEOF(text));
    TEST_ASSERT_TRUE(open_in_parts(&record, text, EMBED_SIZEOF(text), 16u, tag));
}

// SP 800-38D sec 7.2 step 8 gives the text behind a right tag only. Thus each call out of its order is a refusal, and
// the record is over behind it. A record of 40 octets has its right tag here.
void test_the_order_of_a_record_in_parts(void)
{
    static const embed_u8 key[16] = {1u, 2u, 3u};
    static const embed_u8 nonce[12] = {4u, 5u};
    embed_u8 cipher[40] = {7u};
    embed_u8 out[48];
    embed_u8 tag[16];
    const AeadRecord record = {
        .nonce = nonce, .nonce_len = 12u, .aad = nonce, .in = cipher, .len = EMBED_SIZEOF(cipher), .out = cipher};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0x5A, .bytes = EMBED_SIZEOF(out));
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_gcm.seal(WORK, &record, tag));

    // no record
    TEST_ASSERT_FALSE(aes_gcm_parts.take(WORK, cipher, 40u));
    TEST_ASSERT_FALSE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, cipher, out, 40u));

    // part before check
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, cipher, 40u));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, cipher, out, 40u));
    TEST_ASSERT_FALSE(aes_gcm_parts.check(WORK, tag));

    // more octets in part than in take
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, cipher, 40u));
    TEST_ASSERT_TRUE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, cipher, out, 48u));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, cipher, out, 40u));

    // take after check
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, cipher, 40u));
    TEST_ASSERT_TRUE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_FALSE(aes_gcm_parts.take(WORK, cipher, 0u));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, cipher, out, 40u));

    // check after check
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, cipher, 40u));
    TEST_ASSERT_TRUE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_FALSE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, cipher, out, 40u));

    // a record in one call between check and part
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, cipher, 40u));
    TEST_ASSERT_TRUE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_FALSE(aes_gcm.open(WORK, &record, cipher));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, cipher, out, 40u));
    TEST_ASSERT_EACH_EQUAL_HEX8(0x5Au, out, EMBED_SIZEOF(out));
}

// Octets behind a block that is not whole have no place in the record, and neither has a text past the longest one.
// SP 800-38D sec 7.2 step 1 is the refusal of a nonce that GCM does not have. No tag is right behind a refusal.
void test_a_part_that_has_no_place(void)
{
    static const embed_u8 key[16] = {0u};
    static const embed_u8 nonce[13] = {0u};
    embed_u8 text[32] = {1u};
    embed_u8 out[32];
    embed_u8 tag[16];
    AeadRecord record = {.nonce = nonce, .nonce_len = 12u, .aad = text, .in = text, .len = 15u, .out = text};
    TEST_ASSERT_TRUE(aes_gcm.key(WORK, key, EMBED_SIZEOF(key)));
    TEST_ASSERT_TRUE(aes_gcm.seal(WORK, &record, tag));
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, text, 15u));
    TEST_ASSERT_FALSE(aes_gcm_parts.take(WORK, text, 16u));
    TEST_ASSERT_FALSE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, text, 15u));
    TEST_ASSERT_TRUE(aes_gcm_parts.check(WORK, tag));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, text, out, 14u));
    TEST_ASSERT_FALSE(aes_gcm_parts.part(WORK, text, out, 15u));
#if EMBED_WORD_BITS > 32
    TEST_ASSERT_TRUE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_TRUE(aes_gcm_parts.take(WORK, text, 16u));
    TEST_ASSERT_FALSE(aes_gcm_parts.take(WORK, text, 0xFFFFFFFD1u));
    TEST_ASSERT_FALSE(aes_gcm_parts.check(WORK, tag));
#endif
    record.nonce_len = 13u;
    TEST_ASSERT_FALSE(aes_gcm_parts.begin(WORK, &record));
    TEST_ASSERT_FALSE(aes_gcm_parts.take(WORK, text, 16u));
    TEST_ASSERT_FALSE(aes_gcm_parts.check(WORK, tag));
}
