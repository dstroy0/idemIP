// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The keyed permutation. NIST SP 800-38G prints vectors for AES alone, so the values here come from an independent
// model (Python hashlib) of the rounds that permute.c documents. test_sha256 and test/acvp hold the hash to the vectors
// of NIST.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/permute.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The work region, on a word of eight octets so it is aligned.
static embed_u64 g_words[(IDEMIP_PERMUTE_WORK_BYTES + 7u) / 8u];
#define WORK ((embed_u8 *)(void *)g_words)

static const embed_u8 g_key[IDEMIP_PERMUTE_KEY_BYTES] = {0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
                                                         0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu};
static const embed_u8 g_other_key[IDEMIP_PERMUTE_KEY_BYTES] = {0x50u};

static embed_u32 place(const embed_u8 *key, embed_u32 tweak, embed_u32 value, embed_u8 width)
{
    const IdemIpPermuteArgs args = {.work = WORK, .key = key, .tweak = tweak, .value = value, .width = width};
    return permute.forward(&args);
}

void test_the_places_match_the_independent_model(void)
{
    TEST_ASSERT_EQUAL_HEX32(0x7B06D361u, place(g_key, 0u, 0u, 32u));
    TEST_ASSERT_EQUAL_HEX32(0x13C8F81Cu, place(g_key, 0u, 1u, 32u));
    TEST_ASSERT_EQUAL_HEX32(0x5C5C8CCBu, place(g_key, 0x01020304u, 0xFFFFFFFFu, 32u));
    TEST_ASSERT_EQUAL_HEX32(0x00000239u, place(g_key, 7u, 5u, 12u));
    TEST_ASSERT_EQUAL_HEX32(0x000001FEu, place(g_key, 7u, 5u, 11u));
}

// Each value of a width has its own place below 2^width, for an even width and an odd one.
void test_each_value_has_its_own_place(void)
{
    static embed_u8 taken[1u << 13];
    for (embed_u8 width = 2u; width <= 13u; width++)
    {
        const embed_u32 count = 1u << width;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = taken, .val = 0, .bytes = EMBED_SIZEOF(taken));
        for (embed_u32 value = 0u; value < count; value++)
        {
            const embed_u32 at = place(g_key, 3u, value, width);
            TEST_ASSERT_LESS_THAN_UINT32(count, at);
            TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, taken[at], "two values have one place");
            taken[at] = 1u;
        }
    }
}

// SP 800-38G Appendix C: another tweak is another permutation, and so is another key.
void test_the_key_and_the_tweak_each_select_the_permutation(void)
{
    embed_u32 same_tweak = 0u;
    embed_u32 same_key = 0u;
    for (embed_u32 value = 0u; value < 1024u; value++)
    {
        const embed_u32 at = place(g_key, 1u, value, 12u);
        same_tweak += (at == place(g_key, 2u, value, 12u)) ? 1u : 0u;
        same_key += (at == place(g_other_key, 1u, value, 12u)) ? 1u : 0u;
    }
    TEST_ASSERT_LESS_THAN_UINT32(8u, same_tweak);
    TEST_ASSERT_LESS_THAN_UINT32(8u, same_key);
}
