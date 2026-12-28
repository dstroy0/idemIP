// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Poly1305, RFC 8439 sec 2.5. The vectors are that of sec 2.5.2 and the vectors 5 to 11 of sec A.3, which are the edges
// of the reduction. The values of the sweep are from OpenSSL.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/mac/poly1305.h"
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

// The working set, on eight octets so its words are aligned.
static embed_u64 g_words[(IDEMIP_POLY1305_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static void fill(embed_u8 *out, embed_word len, embed_u32 step, embed_u32 start)
{
    for (embed_word at = 0u; at < len; at++)
    {
        out[at] = (embed_u8)((at * step) + start);
    }
}

typedef struct
{
    const char *key;
    const char *text;
    const char *tag;
} PolyVector;

static const PolyVector VECTORS[8] = {
    {"0200000000000000000000000000000000000000000000000000000000000000", "ffffffffffffffffffffffffffffffff",
     "03000000000000000000000000000000"},
    {"02000000000000000000000000000000ffffffffffffffffffffffffffffffff", "02000000000000000000000000000000",
     "03000000000000000000000000000000"},
    {"0100000000000000000000000000000000000000000000000000000000000000",
     "fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000",
     "05000000000000000000000000000000"},
    {"0100000000000000000000000000000000000000000000000000000000000000",
     "fffffffffffffffffffffffffffffffffbfefefefefefefefefefefefefefefe01010101010101010101010101010101",
     "00000000000000000000000000000000"},
    {"0200000000000000000000000000000000000000000000000000000000000000", "fdffffffffffffffffffffffffffffff",
     "faffffffffffffffffffffffffffffff"},
    {"0100000000000000040000000000000000000000000000000000000000000000",
     "e33594d7505e43b900000000000000003394d7505e4379cd01000000000000000000000000000000000000000000000001000000000000000"
     "000000000000000",
     "14000000000000005500000000000000"},
    {"0100000000000000040000000000000000000000000000000000000000000000",
     "e33594d7505e43b900000000000000003394d7505e4379cd010000000000000000000000000000000000000000000000",
     "13000000000000000000000000000000"},
    {"85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b",
     "43727970746f6772617068696320466f72756d2052657365617263682047726f7570", "a8061dc1305136c6c22b8baf0c0127a9"},
};
static const embed_u8 SWEEP[32] = {
    0xf8, 0x2b, 0x0f, 0xcd, 0x9b, 0x28, 0xe6, 0x10, 0xda, 0x96, 0x91, 0x3c, 0xf7, 0x85, 0x29, 0xb6,
    0x33, 0x94, 0x9d, 0x06, 0xa4, 0x12, 0x06, 0xea, 0xec, 0xb7, 0xcd, 0x03, 0x5d, 0x3c, 0x57, 0x53,
};
static const embed_u8 ONES[16] = {
    0x90, 0x0f, 0xe3, 0x2b, 0xc1, 0x5f, 0xa8, 0xd7, 0xbc, 0xa8, 0xef, 0xe4, 0xc7, 0xe3, 0x7e, 0xb1,
};

void test_the_vectors_of_rfc_8439(void)
{
    for (embed_word row = 0u; row < EMBED_SIZEOF(VECTORS) / EMBED_SIZEOF(VECTORS[0]); row++)
    {
        embed_u8 key[32];
        embed_u8 text[64];
        embed_u8 want[16];
        from_hex(key, VECTORS[row].key);
        from_hex(want, VECTORS[row].tag);
        const embed_word len = from_hex(text, VECTORS[row].text);
        poly1305.begin(WORK, key);
        poly1305.take(WORK, text, len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, poly1305.finish(WORK), EMBED_SIZEOF(want));
    }
}

// Each length up to 130 octets, in one part, in two parts at each cut, and in single octets.
void test_each_length_gives_the_values_of_openssl(void)
{
    static embed_u64 hash_words[(IDEMIP_SHA256_STREAM_BYTES + 7u) / 8u];
    embed_u8 *const hash = (embed_u8 *)(void *)hash_words;
    sha256.begin(hash);
    for (embed_word len = 0u; len <= 130u; len++)
    {
        embed_u8 key[32];
        embed_u8 text[130];
        embed_u8 want[16];
        fill(key, EMBED_SIZEOF(key), 7u, (embed_u32)len);
        fill(text, len, 31u, (embed_u32)len);
        poly1305.begin(WORK, key);
        poly1305.take(WORK, text, len);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = want, .at = poly1305.finish(WORK), .size = EMBED_SIZEOF(want));
        sha256.take(hash, want, EMBED_SIZEOF(want));
        for (embed_word cut = 0u; cut <= len; cut++)
        {
            poly1305.begin(WORK, key);
            poly1305.take(WORK, text, cut);
            poly1305.take(WORK, text + cut, len - cut);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(want, poly1305.finish(WORK), EMBED_SIZEOF(want));
        }
        poly1305.begin(WORK, key);
        for (embed_word at = 0u; at < len; at++)
        {
            poly1305.take(WORK, text + at, 1u);
        }
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, poly1305.finish(WORK), EMBED_SIZEOF(want));
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(SWEEP, sha256.finish(hash), EMBED_SIZEOF(SWEEP));
}

// The largest numbers in each place.
void test_all_ones(void)
{
    embed_u8 text[64];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = text, .val = 0xFF, .bytes = EMBED_SIZEOF(text));
    poly1305.begin(WORK, text);
    poly1305.take(WORK, text, EMBED_SIZEOF(text));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ONES, poly1305.finish(WORK), EMBED_SIZEOF(ONES));
}
