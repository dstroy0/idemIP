// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A value times one number over another one, in words of 32 bits. The host has 64 bits, so its product and its quotient
// are the oracle here.

#include "src/scale.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

static void scales(embed_u32 value, embed_u32 by, embed_u32 over, embed_u32 rest)
{
    const embed_u64 whole = ((embed_u64)value * by) + rest;
    embed_u32 left = rest;
    const embed_u32 got = idemip_scale(value, by, over, &left);
    if ((whole / over) > 0xFFFFFFFFULL)
    {
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(0xFFFFFFFFu, got, "a quotient past 32 bits is the largest one");
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, left, "and it has no remainder");
        return;
    }
    TEST_ASSERT_EQUAL_HEX32((embed_u32)(whole / over), got);
    TEST_ASSERT_EQUAL_HEX32((embed_u32)(whole % over), left);
}

void test_a_product_past_32_bits_keeps_each_octet(void)
{
    embed_u32 left = 0u;
    TEST_ASSERT_EQUAL_UINT32(3000000000u, idemip_scale(3000000000u, 1460u, 1460u, &left));
    TEST_ASSERT_EQUAL_UINT32(0u, left);
    TEST_ASSERT_EQUAL_UINT32(2100000000u, idemip_scale(3000000000u, 7u, 10u, &left));
    TEST_ASSERT_EQUAL_UINT32(0u, left);
}

void test_the_remainder_of_one_call_goes_into_the_next(void)
{
    // 10 over 3, three times, is 10 with no remainder.
    embed_u32 left = 0u;
    embed_u32 sum = idemip_scale(10u, 1u, 3u, &left);
    sum += idemip_scale(10u, 1u, 3u, &left);
    sum += idemip_scale(10u, 1u, 3u, &left);
    TEST_ASSERT_EQUAL_UINT32(10u, sum);
    TEST_ASSERT_EQUAL_UINT32(0u, left);
}

void test_a_quotient_past_32_bits_is_the_largest_one(void)
{
    scales(0xFFFFFFFFu, 2u, 1u, 0u);
    scales(0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu, 0u);
    scales(0xFFFFFFFFu, 1u, 1u, 1u);
}

// The top half of the divisor gives the first guess of a digit, and the guess can be one or two too high.
void test_a_guess_that_is_too_high_comes_down(void)
{
    scales(0x7FFFFFFFu, 0xFFFFFFFFu, 0x8000FFFFu, 0u);
    scales(0x8000FFFEu, 0xFFFFFFFFu, 0x8000FFFFu, 0u);
    scales(0xFFFFFFFEu, 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFEu);
}

void test_each_edge_times_each_edge_over_each_edge(void)
{
    static const embed_u32 edges[] = {0u,          1u,          2u,          3u,          0x7FFFu,     0x8000u,
                                      0xFFFEu,     0xFFFFu,     0x10000u,    0x10001u,    0x1FFFFu,    0x7FFF8000u,
                                      0x7FFFFFFFu, 0x80000000u, 0x80000001u, 0x8000FFFFu, 0xFFFF0000u, 0xFFFFFFFFu};
    const embed_word count = EMBED_SIZEOF(edges) / EMBED_SIZEOF(edges[0]);
    for (embed_word value = 0u; value < count; value++)
    {
        for (embed_word by = 0u; by < count; by++)
        {
            for (embed_word over = 1u; over < count; over++) // the first edge is 0, and it is no divisor
            {
                scales(edges[value], edges[by], edges[over], 0u);
                scales(edges[value], edges[by], edges[over], edges[over] - 1u);
                scales(edges[value], edges[by], edges[over], 0xFFFFFFFFu);
            }
        }
    }
}

void test_a_sum_past_32_bits_is_the_largest_one(void)
{
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFEu, idemip_sum(0xFFFFFFFDu, 1u));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, idemip_sum(0xFFFFFFFEu, 1u));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, idemip_sum(0xFFFFFFFFu, 1u));
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, idemip_sum(0x80000000u, 0x80000001u));
}
