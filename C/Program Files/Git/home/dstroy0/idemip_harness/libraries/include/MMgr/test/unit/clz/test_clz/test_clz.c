// MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
//
/**
 * @file test_clz.c
 * @brief Exercises clz.lead and clz.trail at every bit position, at both ends of a word, and at
 *        the zero neither entry tells apart from a single set bit.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-30
 */
#include "clz/clz.h"

#include "unity.h"

/**
 * @brief Prepares the fixture Unity runs before each case in this suite.
 *
 * @note Empty because clz.lead and clz.trail declare no static storage and read only args->val. So
 *       nothing carries from one case into the next.
 */
void setUp(void)
{
}

/**
 * @brief Releases the fixture Unity runs after each case in this suite.
 *
 * @note Empty because every case here holds its operands in automatic storage, and so no case leaves an
 *       allocation to release.
 */
void tearDown(void)
{
}

/**
 * @brief Checks clz.lead against the known count at all 64 single-bit positions.
 *
 * @note Each position gets two measurements. The second value sets every bit below the highest one, and therefore
 *       an implementation that reads anything but the highest set bit fails here.
 */
void test_the_leading_zero_count_at_every_position(void)
{
    for (unsigned bit = 0; bit < 64u; bit++)
    {
        const embed_u64 single = (embed_u64)1 << bit;

        // Explicit cast takes the unsigned loop counter into the int the subtraction and Unity's
        // integer assertion both work in. The bound of 63 on bit means the value survives it
        TEST_ASSERT_EQUAL_INT_MESSAGE(63 - (int)bit, EMBED_CALL(clz.lead, ClzCfg, .val = single),
                                      "wrong count for a single set bit");

        const embed_u64 noisy = single | (single - 1u);

        // Explicit cast takes the unsigned loop counter into the int the subtraction and Unity's
        // integer assertion both work in. The bound of 63 on bit means the value survives it
        TEST_ASSERT_EQUAL_INT(63 - (int)bit, EMBED_CALL(clz.lead, ClzCfg, .val = noisy));
    }
}

/**
 * @brief Checks clz.trail against the known count at all 64 single-bit positions.
 *
 * @note Each position gets two measurements. The second value sets every bit above the lowest one, and therefore
 *       an implementation that reads anything but the lowest set bit fails here.
 */
void test_the_trailing_zero_count_at_every_position(void)
{
    for (unsigned bit = 0; bit < 64u; bit++)
    {
        const embed_u64 single = (embed_u64)1 << bit;

        // Explicit cast takes the unsigned loop counter into the int Unity's integer assertion
        // compares in. The bound of 63 on bit means the value survives it
        TEST_ASSERT_EQUAL_INT_MESSAGE((int)bit, EMBED_CALL(clz.trail, ClzCfg, .val = single),
                                      "wrong count for a single set bit");

        const embed_u64 noisy = ~(embed_u64)0 << bit;

        // Explicit cast takes the unsigned loop counter into the int Unity's integer assertion
        // compares in. The bound of 63 on bit means the value survives it
        TEST_ASSERT_EQUAL_INT_MESSAGE((int)bit, EMBED_CALL(clz.trail, ClzCfg, .val = noisy),
                                      "only the lowest set bit decides a trailing count");
    }
}

/**
 * @brief Checks that a bit set at position 0 does not move what clz.lead reports.
 *
 * @note The loop starts at position 1. At position 0 the added low bit is itself the highest set
 *       bit, which repeats what test_the_leading_zero_count_at_every_position already measures.
 */
void test_the_leading_count_reads_the_highest_set_bit_alone(void)
{
    for (unsigned bit = 1; bit < 64u; bit++)
    {
        const embed_u64 highest = (embed_u64)1 << bit;

        // Explicit cast takes the unsigned loop counter into the int the subtraction and Unity's
        // integer assertion both work in. The bound of 63 on bit means the value survives it
        TEST_ASSERT_EQUAL_INT_MESSAGE(63 - (int)bit, EMBED_CALL(clz.lead, ClzCfg, .val = highest | 1u),
                                      "a bit set at the bottom must not move the leading count");
    }
}

/**
 * @brief Checks that a bit set at position 63 does not move what clz.trail reports.
 *
 * @note The loop stops before position 63. There the added high bit is itself the lowest set bit,
 *       which repeats what test_the_trailing_zero_count_at_every_position already measures.
 */
void test_the_trailing_count_reads_the_lowest_set_bit_alone(void)
{
    for (unsigned bit = 0; bit < 63u; bit++)
    {
        const embed_u64 lowest = (embed_u64)1 << bit;
        const embed_u64 top = (embed_u64)1 << 63;

        // Explicit cast takes the unsigned loop counter into the int Unity's integer assertion
        // compares in. The bound of 62 on bit here means the value survives it
        TEST_ASSERT_EQUAL_INT_MESSAGE((int)bit, EMBED_CALL(clz.trail, ClzCfg, .val = lowest | top),
                                      "a bit set at the top must not move the trailing count");
    }
}

/**
 * @brief Checks that the two counts of one set bit sum to 63 at every position.
 *
 * @note A word holds 64 bits, and so one set bit leaves 63 zeros divided between the two ends. A count
 *       that is off by one at either end fails this sum.
 */
void test_the_two_counts_bracket_a_single_set_bit(void)
{
    for (unsigned bit = 0; bit < 64u; bit++)
    {
        const embed_u64 single = (embed_u64)1 << bit;
        const embed_iword lead = EMBED_CALL(clz.lead, ClzCfg, .val = single);
        const embed_iword trail = EMBED_CALL(clz.trail, ClzCfg, .val = single);

        // Explicit casts take both counts from embed_iword into the int Unity's integer assertion
        // compares in. The clz.h notes give each count as 0 through 63. So the sum stays at 63 and fits
        // whichever of the two types is narrower
        TEST_ASSERT_EQUAL_INT_MESSAGE(63, (int)lead + (int)trail,
                                      "one set bit leaves 63 zeros split between the two ends");
    }
}

/**
 * @brief Checks that a word with every bit set counts zero at both ends.
 *
 * @note Both ends answer 0 here because bit 0 and bit 63 are both set. An implementation that
 *       returned a width and not a count would pass the single-bit cases above and fail here.
 */
void test_a_full_word_counts_no_zeros_at_either_end(void)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, EMBED_CALL(clz.lead, ClzCfg, .val = ~(embed_u64)0),
                                  "a word with every bit set has no leading zeros");
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, EMBED_CALL(clz.trail, ClzCfg, .val = ~(embed_u64)0),
                                  "a word with every bit set has no trailing zeros");
}

/**
 * @brief Checks that both counts answer 63 for a value of zero.
 *
 * @note clz.h warns that clz.lead gives 0 the same answer as 1, and that clz.trail gives 0 the same
 *       answer as 2^63. This pins both warnings. A caller that can receive zero knows it has to
 *       test for zero before the call.
 */
void test_zero_is_not_told_apart_from_the_single_bit_at_the_end_each_counts_from(void)
{
    TEST_ASSERT_EQUAL_INT_MESSAGE(63, EMBED_CALL(clz.lead, ClzCfg, .val = 0u),
                                  "the header warns that zero and one give the same leading count");
    TEST_ASSERT_EQUAL_INT_MESSAGE(EMBED_CALL(clz.lead, ClzCfg, .val = 1u), EMBED_CALL(clz.lead, ClzCfg, .val = 0u),
                                  "a caller that can be passed zero has to test for it first");

    TEST_ASSERT_EQUAL_INT_MESSAGE(63, EMBED_CALL(clz.trail, ClzCfg, .val = 0u),
                                  "the header warns that zero and the top bit give the same trailing count");
    TEST_ASSERT_EQUAL_INT_MESSAGE(EMBED_CALL(clz.trail, ClzCfg, .val = (embed_u64)1 << 63),
                                  EMBED_CALL(clz.trail, ClzCfg, .val = 0u),
                                  "a caller that can be passed zero has to test for it first");
}

/**
 * @brief Checks that both counts stay within 0 through 63 across a run of set bits that grows.
 *
 * @note The loop shifts a set bit in on each step, and so it measures the 64 values of the form 2^n
 *       minus 1. A count outside the documented range would index past a lane table at any caller
 *       that used it as an index.
 */
void test_both_counts_stay_inside_the_documented_range(void)
{
    embed_u64 walk = 1u;

    for (int step = 0; step < 64; step++)
    {
        const embed_iword lead = EMBED_CALL(clz.lead, ClzCfg, .val = walk);
        const embed_iword trail = EMBED_CALL(clz.trail, ClzCfg, .val = walk);

        // Explicit casts take the count from embed_iword into int so both halves of the range test
        // compare in one type. The two halves join because a count is in range only when
        // both hold, and neither half carries a side effect
        TEST_ASSERT_TRUE_MESSAGE((int)lead >= 0 && (int)lead <= 63, "a leading count outside 0 through 63");
        // Explicit casts take the count from embed_iword into int so both halves of the range test
        // compare in one type. The two halves join because a count is in range only when
        // both hold, and neither half carries a side effect
        TEST_ASSERT_TRUE_MESSAGE((int)trail >= 0 && (int)trail <= 63, "a trailing count outside 0 through 63");
        walk = (walk << 1) | 1u;
    }
}
