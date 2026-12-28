// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

// The random order of the DHCP options (RFC 7844 sec 3.1).

#include "src/shuffle.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to set up: each case holds its own list.
}

void tearDown(void)
{
    // Nothing to release.
}

// A list of no code or of one code has one order, and no octet of it is read or written.
void test_a_list_of_one_or_none_stays_as_it_is(void)
{
    embed_u8 list[2] = {7u, 9u};
    embed_u32 word = 5u;
    shuffle.run(&(IdemIpShuffleArgs){.list = EMBED_NULL, .word = &word, .count = 0u});
    shuffle.run(&(IdemIpShuffleArgs){.list = list, .word = &word, .count = 1u});
    TEST_ASSERT_EQUAL_UINT8(7u, list[0]);
    TEST_ASSERT_EQUAL_UINT8(9u, list[1]);
    TEST_ASSERT_EQUAL_UINT32(5u, word);
}

// Each of the six orders of three codes comes about as often as another, and no code goes missing.
void test_each_order_comes_equally_often(void)
{
    embed_u32 seen[64] = {0u};
    embed_u32 word = 1u;
    for (embed_u32 i = 0u; i < 6000u; i++)
    {
        embed_u8 list[3] = {1u, 2u, 3u};
        shuffle.run(&(IdemIpShuffleArgs){.list = list, .word = &word, .count = 3u});
        TEST_ASSERT_EQUAL_UINT8(6u, list[0] + list[1] + list[2]);
        TEST_ASSERT_EQUAL_UINT8(6u, list[0] * list[1] * list[2]);
        seen[(list[0] << 4) | (list[1] << 2) | list[2]]++;
    }
    embed_u32 orders = 0u;
    for (embed_u32 i = 0u; i < 64u; i++)
    {
        if (seen[i] != 0u)
        {
            orders++;
            TEST_ASSERT_UINT32_WITHIN(150u, 1000u, seen[i]);
        }
    }
    TEST_ASSERT_EQUAL_UINT32(6u, orders);
}
