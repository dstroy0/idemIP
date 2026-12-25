// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// FIPS 180-4 SHA-256. The vectors are the examples of NIST for one block and for two, and messages that put the
// padding of sec 5.1.1 at each of its edges.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/sha256.h"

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
static uint32_t g_words[IDEMIP_SHA256_WORK_BYTES / 4u];
#define WORK ((uint8_t *)(void *)g_words)

static uint8_t g_msg[128];

static void expect_digest(const uint8_t *msg, size_t len, const uint32_t *want)
{
    sha256.digest(WORK, msg, len);
    for (uint8_t i = 0u; i < IDEMIP_SHA256_WORDS; i++)
    {
        TEST_ASSERT_EQUAL_HEX32(want[i], sha256.word(WORK, i));
    }
}

static void fill_a(size_t len)
{
    for (size_t i = 0u; i < len; i++)
    {
        g_msg[i] = (uint8_t)'a';
    }
}

// The empty message: no whole block, and the padded block holds only the mark and the length.
void test_the_empty_message(void)
{
    static const uint32_t want[8] = {0xe3b0c442u, 0x98fc1c14u, 0x9afbf4c8u, 0x996fb924u,
                                     0x27ae41e4u, 0x649b934cu, 0xa495991bu, 0x7852b855u};
    expect_digest(g_msg, 0u, want);
}

// The example of NIST with one block, the message abc.
void test_the_one_block_message(void)
{
    static const uint32_t want[8] = {0xba7816bfu, 0x8f01cfeau, 0x414140deu, 0x5dae2223u,
                                     0xb00361a3u, 0x96177a9cu, 0xb410ff61u, 0xf20015adu};
    expect_digest((const uint8_t *)"abc", 3u, want);
}

// The example of NIST with two blocks: 56 octets leave no room for the 64-bit length in the same block, so the
// length takes a block of its own (FIPS 180-4 sec 5.1.1).
void test_the_two_block_message(void)
{
    static const uint32_t want[8] = {0x248d6a61u, 0xd20638b8u, 0xe5c02693u, 0x0c3e6039u,
                                     0xa33ce459u, 0x64ff2167u, 0xf6ecedd4u, 0x19db06c1u};
    expect_digest((const uint8_t *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56u, want);
}

// 55 octets are the most that the mark and the length still fit behind in one block.
void test_fifty_five_octets_fit_one_block(void)
{
    static const uint32_t want[8] = {0x9f4390f8u, 0xd30c2dd9u, 0x2ec9f095u, 0xb65e2b9au,
                                     0xe9b0a925u, 0xa5258e24u, 0x1c9f1e91u, 0x0f734318u};
    fill_a(55u);
    expect_digest(g_msg, 55u, want);
}

// A whole block compresses where it lies, and nothing of the message is left for the padded block.
void test_a_whole_block_leaves_no_tail(void)
{
    static const uint32_t want[8] = {0xffe054feu, 0x7ae0cb6du, 0xc65c3af9u, 0xb61d5209u,
                                     0xf439851du, 0xb43d0ba5u, 0x997337dfu, 0x154668ebu};
    fill_a(64u);
    expect_digest(g_msg, 64u, want);
}

// A whole block, then a tail of 48 octets.
void test_a_message_past_one_block(void)
{
    static const uint32_t want[8] = {0xcf5b16a7u, 0x78af8380u, 0x036ce59eu, 0x7b049237u,
                                     0x0b249b11u, 0xe8f07a51u, 0xafac4503u, 0x7afee9d1u};
    static const char long_msg[] = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
                                   "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    expect_digest((const uint8_t *)long_msg, 112u, want);
}

// The digest is eight words. An index past H(7) names none of them, and wipe leaves nothing.
void test_a_word_past_the_digest_reads_zero_and_wipe_clears(void)
{
    sha256.digest(WORK, (const uint8_t *)"abc", 3u);
    TEST_ASSERT_EQUAL_HEX32(0u, sha256.word(WORK, IDEMIP_SHA256_WORDS));
    TEST_ASSERT_NOT_EQUAL(0u, sha256.word(WORK, 0u));
    sha256.wipe(WORK);
    for (size_t i = 0u; i < sizeof g_words / sizeof g_words[0]; i++)
    {
        TEST_ASSERT_EQUAL_HEX32(0u, g_words[i]);
    }
}
