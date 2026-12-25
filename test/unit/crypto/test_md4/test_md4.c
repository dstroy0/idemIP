// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 1320 MD4. The vectors are the test suite of RFC 1320 appendix A.5, and the NT hash that MS-NLMP sec 4.2.2.1.1
// gives.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/crypto/hash/md4.h"

#include "cellularum_laboro/cellularum_laboro.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The working set, on eight octets, the alignment of its count.
static uint64_t g_words[(IDEMIP_MD4_WORK_BYTES + 7u) / 8u];
#define WORK ((uint8_t *)(void *)g_words)

typedef struct
{
    char text[81];
    uint8_t digest[IDEMIP_MD4_LEN];
} Vector;

static const Vector SUITE[7] = {
    {"", {0x31, 0xd6, 0xcf, 0xe0, 0xd1, 0x6a, 0xe9, 0x31, 0xb7, 0x3c, 0x59, 0xd7, 0xe0, 0xc0, 0x89, 0xc0}},
    {"a", {0xbd, 0xe5, 0x2c, 0xb3, 0x1d, 0xe3, 0x3e, 0x46, 0x24, 0x5e, 0x05, 0xfb, 0xdb, 0xd6, 0xfb, 0x24}},
    {"abc", {0xa4, 0x48, 0x01, 0x7a, 0xaf, 0x21, 0xd8, 0x52, 0x5f, 0xc1, 0x0a, 0xe8, 0x7a, 0xa6, 0x72, 0x9d}},
    {"message digest",
     {0xd9, 0x13, 0x0a, 0x81, 0x64, 0x54, 0x9f, 0xe8, 0x18, 0x87, 0x48, 0x06, 0xe1, 0xc7, 0x01, 0x4b}},
    {"abcdefghijklmnopqrstuvwxyz",
     {0xd7, 0x9e, 0x1c, 0x30, 0x8a, 0xa5, 0xbb, 0xcd, 0xee, 0xa8, 0xed, 0x63, 0xdf, 0x41, 0x2d, 0xa9}},
    {"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
     {0x04, 0x3f, 0x85, 0x82, 0xf2, 0x41, 0xdb, 0x35, 0x1c, 0xe6, 0x27, 0xe1, 0x53, 0xe7, 0xf0, 0xe4}},
    {"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
     {0xe3, 0x3b, 0x4d, 0xdc, 0x9c, 0x38, 0xf2, 0x19, 0x9c, 0x3e, 0x7b, 0x16, 0x4f, 0xcc, 0x05, 0x36}},
};

// RFC 1320 appendix A.5. The message of 62 octets leaves no room for the length, and the message of 80 passes a block.
void test_the_suite_of_rfc_1320(void)
{
    for (size_t i = 0u; i < 7u; i++)
    {
        md4.begin(WORK);
        md4.take(WORK, (const uint8_t *)SUITE[i].text,
                 EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = SUITE[i].text, .cap = sizeof SUITE[i].text));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(SUITE[i].digest, md4.finish(WORK), IDEMIP_MD4_LEN, SUITE[i].text);
    }
}

// MS-NLMP sec 4.2.2.1.1: NTOWFv1 of the password "Password", which is the MD4 of its UTF-16LE text.
void test_the_nt_hash_of_ms_nlmp(void)
{
    static const uint8_t text[16] = {'P', 0, 'a', 0, 's', 0, 's', 0, 'w', 0, 'o', 0, 'r', 0, 'd', 0};
    static const uint8_t want[IDEMIP_MD4_LEN] = {
        0xa4, 0xf4, 0x9c, 0x40, 0x65, 0x10, 0xbd, 0xca, 0xb6, 0x82, 0x4e, 0xe7, 0xc3, 0x0f, 0xd8, 0x52,
    };
    md4.begin(WORK);
    md4.take(WORK, text, sizeof text);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(want, md4.finish(WORK), IDEMIP_MD4_LEN);
}

// The parts of a message do not change its digest, and a part of no octets changes nothing.
void test_each_cut_of_a_message_gives_one_digest(void)
{
    const uint8_t *const msg = (const uint8_t *)SUITE[6].text;
    for (size_t cut = 0u; cut <= 80u; cut++)
    {
        md4.begin(WORK);
        md4.take(WORK, msg, cut);
        md4.take(WORK, msg, 0u);
        md4.take(WORK, msg + cut, 80u - cut);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(SUITE[6].digest, md4.finish(WORK), IDEMIP_MD4_LEN);
    }
}

void test_wipe_clears_the_working_set(void)
{
    md4.begin(WORK);
    md4.take(WORK, (const uint8_t *)SUITE[6].text, 80u);
    (void)md4.finish(WORK);
    md4.wipe(WORK);
    for (size_t i = 0u; i < IDEMIP_MD4_WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, WORK[i]);
    }
}
