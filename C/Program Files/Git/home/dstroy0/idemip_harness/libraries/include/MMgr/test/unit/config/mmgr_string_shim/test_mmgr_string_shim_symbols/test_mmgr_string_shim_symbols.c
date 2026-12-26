/*
 * MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file test_mmgr_string_shim_symbols.c
 * @brief memset, memcpy, memmove and memcmp of src/config/mmgr_string_shim.c, at each count that takes another path.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-11-23
 *
 * @note The suite calls each definition by EMBED_WEAK_NAME. Under gcc and clang that is the name itself, which the
 *       shim's target gives the link before the C library. Under MSVC it is the name with _default after it, the body
 *       of the shim, which a C runtime in the link does not hide.
 * @note The counts run from 0 past two lanes, four words and the odd bytes, and so each loop of each backend runs,
 *       and the straight tail stores each count of odd bytes.
 * @note A guard byte on each side of each region holds its value, and so a write past either end fails a case.
 */
#include "mmgr.h"

#include "embed_lane.h"
#include "unity.h"

#define COUNT_MAX ((2u * EMBED_LANE_BYTES) + (4u * sizeof(embed_word)) + sizeof(embed_word) + 3u)
#define GUARD_BYTE 0xA5u
#define SHIFT_MAX 9u
#define ROOM (COUNT_MAX + (2u * EMBED_LANE_BYTES) + SHIFT_MAX)

void *EMBED_WEAK_NAME(memset)(void *dest, int value, size_t bytes);
void *EMBED_WEAK_NAME(memcpy)(void *dest, const void *source, size_t bytes);
void *EMBED_WEAK_NAME(memmove)(void *dest, const void *source, size_t bytes);
int EMBED_WEAK_NAME(memcmp)(const void *left, const void *right, size_t bytes);
size_t EMBED_WEAK_NAME(strlen)(const char *text);
size_t EMBED_WEAK_NAME(strnlen)(const char *text, size_t limit);
int EMBED_WEAK_NAME(strcmp)(const char *left, const char *right);
int EMBED_WEAK_NAME(strncmp)(const char *left, const char *right, size_t limit);
char *EMBED_WEAK_NAME(strchr)(const char *text, int value);
char *EMBED_WEAK_NAME(strncpy)(char *dest, const char *source, size_t limit);
size_t EMBED_WEAK_NAME(strlcpy)(char *dest, const char *source, size_t limit);
char *EMBED_WEAK_NAME(strcat)(char *dest, const char *source);
char *EMBED_WEAK_NAME(strcpy)(char *dest, const char *source);
char *EMBED_WEAK_NAME(strrchr)(const char *text, int value);
char *EMBED_WEAK_NAME(strstr)(const char *haystack, const char *needle);
void EMBED_WEAK_NAME(bzero)(void *dest, size_t bytes);

static EMBED_ALIGN(EMBED_LANE_BYTES) uint8_t s_region[ROOM];
static EMBED_ALIGN(EMBED_LANE_BYTES) uint8_t s_source[ROOM];
static EMBED_ALIGN(EMBED_LANE_BYTES) uint8_t s_expected[ROOM];

// Each byte of a region at a value of its place, so a byte that lands at another place reads as another value. Each
// value is below 0x80, and so a byte one above it does not wrap
static void pattern(uint8_t *region, size_t bytes, uint8_t seed)
{
    for (size_t place = 0u; place < bytes; place++)
    {
        // Explicit cast keeps the low seven bits of the place and the seed
        region[place] = (uint8_t)(((place * 7u) + seed) & 0x7Fu);
    }
}

// The guard bytes around the bytes at the start of s_region plus EMBED_LANE_BYTES
static void guards_held(size_t count, const char *message)
{
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(GUARD_BYTE, s_region[EMBED_LANE_BYTES - 1u], message);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(GUARD_BYTE, s_region[EMBED_LANE_BYTES + count], message);
}

void setUp(void)
{
    for (size_t place = 0u; place < ROOM; place++)
    {
        s_region[place] = GUARD_BYTE;
    }
    pattern(s_source, ROOM, 3u);
}

void tearDown(void)
{
}

void test_memset_fills_each_count_and_writes_no_byte_past_it(void)
{
    for (size_t count = 0u; count <= COUNT_MAX; count++)
    {
        setUp();
        uint8_t *const dest = &s_region[EMBED_LANE_BYTES];
        TEST_ASSERT_EQUAL_PTR(dest, EMBED_WEAK_NAME(memset)(dest, 0x5C, count));
        if (count != 0u)
        {
            TEST_ASSERT_EACH_EQUAL_HEX8_MESSAGE(0x5Cu, dest, count, "each byte of the count takes the fill");
        }
        guards_held(count, "the fill writes no byte past either end");
    }
}

void test_memset_keeps_the_low_byte_of_the_value(void)
{
    uint8_t *const dest = &s_region[EMBED_LANE_BYTES];
    (void)EMBED_WEAK_NAME(memset)(dest, 0x1F3, 5u);
    TEST_ASSERT_EACH_EQUAL_HEX8(0xF3u, dest, 5u);
    guards_held(5u, "a value past one byte writes its low byte alone");
}

void test_memcpy_copies_each_count_and_writes_no_byte_past_it(void)
{
    for (size_t count = 0u; count <= COUNT_MAX; count++)
    {
        setUp();
        uint8_t *const dest = &s_region[EMBED_LANE_BYTES];
        TEST_ASSERT_EQUAL_PTR(dest, EMBED_WEAK_NAME(memcpy)(dest, s_source, count));
        if (count != 0u)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(s_source, dest, count, "each byte of the count is the source's");
        }
        guards_held(count, "the copy writes no byte past either end");
    }
}

// The bytes that a move of count bytes from from to to leaves, built from a copy of the region first
static void moved(size_t from, size_t to, size_t count)
{
    for (size_t place = 0u; place < ROOM; place++)
    {
        s_expected[place] = s_region[place];
    }
    for (size_t place = 0u; place < count; place++)
    {
        s_expected[to + place] = s_source[from + place];
    }
}

void test_memmove_moves_each_count_down_over_its_own_source(void)
{
    for (size_t shift = 1u; shift <= SHIFT_MAX; shift++)
    {
        for (size_t count = 0u; count <= COUNT_MAX; count++)
        {
            setUp();
            pattern(s_region, ROOM, 11u);
            pattern(s_source, ROOM, 11u);
            moved(EMBED_LANE_BYTES + shift, EMBED_LANE_BYTES, count);
            uint8_t *const dest = &s_region[EMBED_LANE_BYTES];
            TEST_ASSERT_EQUAL_PTR(dest, EMBED_WEAK_NAME(memmove)(dest, dest + shift, count));
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(s_expected, s_region, ROOM, "a move down over its source");
        }
    }
}

void test_memmove_moves_each_count_up_over_its_own_source(void)
{
    for (size_t shift = 1u; shift <= SHIFT_MAX; shift++)
    {
        for (size_t count = 0u; count <= COUNT_MAX; count++)
        {
            setUp();
            pattern(s_region, ROOM, 13u);
            pattern(s_source, ROOM, 13u);
            moved(EMBED_LANE_BYTES, EMBED_LANE_BYTES + shift, count);
            uint8_t *const source = &s_region[EMBED_LANE_BYTES];
            TEST_ASSERT_EQUAL_PTR(source + shift, EMBED_WEAK_NAME(memmove)(source + shift, source, count));
            TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(s_expected, s_region, ROOM, "a move up over its source");
        }
    }
}

void test_memcmp_answers_zero_for_equal_bytes_and_the_sign_of_the_first_difference(void)
{
    for (size_t count = 0u; count <= COUNT_MAX; count++)
    {
        pattern(s_region, ROOM, 3u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, EMBED_WEAK_NAME(memcmp)(s_region, s_source, count), "equal bytes give 0");
        for (size_t differ = 0u; differ < count; differ++)
        {
            pattern(s_region, ROOM, 3u);
            // Explicit cast raises the byte by one in its type, so the region sorts after the source there
            s_region[differ] = (uint8_t)(s_source[differ] + 1u);
            TEST_ASSERT_TRUE_MESSAGE(EMBED_WEAK_NAME(memcmp)(s_region, s_source, count) > 0, "a larger byte first");
            TEST_ASSERT_TRUE_MESSAGE(EMBED_WEAK_NAME(memcmp)(s_source, s_region, count) < 0, "a smaller byte first");
        }
    }
}

// A string of length bytes at shift past a lane boundary in region, each byte nonzero, then the terminator. Explicit
// casts give the byte address the char type of the string functions
static char *text_at(uint8_t *region, size_t shift, size_t length, uint8_t seed)
{
    pattern(region + shift, length, seed);
    for (size_t place = 0u; place < length; place++)
    {
        region[shift + place] = (uint8_t)(region[shift + place] | 0x01u);
    }
    region[shift + length] = 0u;
    return (char *)(region + shift);
}

void test_strlen_counts_each_length_at_each_start(void)
{
    for (size_t shift = 0u; shift <= SHIFT_MAX; shift++)
    {
        for (size_t length = 0u; length <= COUNT_MAX; length++)
        {
            const char *const text = text_at(s_source, shift, length, 5u);
            TEST_ASSERT_EQUAL_size_t_MESSAGE(length, EMBED_WEAK_NAME(strlen)(text), "the bytes before the terminator");
        }
    }
}

void test_strnlen_stops_at_the_limit_or_the_terminator(void)
{
    const char *const text = text_at(s_source, 1u, 20u, 5u);
    TEST_ASSERT_EQUAL_size_t(20u, EMBED_WEAK_NAME(strnlen)(text, 64u));
    TEST_ASSERT_EQUAL_size_t(20u, EMBED_WEAK_NAME(strnlen)(text, 20u));
    TEST_ASSERT_EQUAL_size_t(7u, EMBED_WEAK_NAME(strnlen)(text, 7u));
    TEST_ASSERT_EQUAL_size_t(0u, EMBED_WEAK_NAME(strnlen)(text, 0u));
}

void test_strcmp_orders_at_each_place_of_difference(void)
{
    for (size_t length = 0u; length <= COUNT_MAX; length++)
    {
        const char *const right = text_at(s_source, 3u, length, 9u);
        char *const left = text_at(s_region, 5u, length, 9u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(0, EMBED_WEAK_NAME(strcmp)(left, right), "equal strings give 0");
        for (size_t differ = 0u; differ < length; differ++)
        {
            (void)text_at(s_region, 5u, length, 9u);
            // Explicit cast raises the byte by two in its type, and its low bit stays set, so the byte is not 0
            left[differ] = (char)(uint8_t)((uint8_t)right[differ] + 2u);
            TEST_ASSERT_TRUE_MESSAGE(EMBED_WEAK_NAME(strcmp)(left, right) > 0, "a larger byte first");
            TEST_ASSERT_TRUE_MESSAGE(EMBED_WEAK_NAME(strcmp)(right, left) < 0, "a smaller byte first");
        }
    }
}

void test_strcmp_orders_a_prefix_first_and_reads_bytes_unsigned(void)
{
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strcmp)("abc", "abcd") < 0);
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strcmp)("abcd", "abc") > 0);
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strcmp)("", "a") < 0);
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strcmp)("\xC3", "a") > 0);
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strcmp)("a", "\xC3") < 0);
}

// A copy of text at place in s_region. The compiler does not know the bytes of the copy at a call. So the call goes
// to the shim, and the compiler does not fold it to a constant
static char *text_held(size_t place, const char *text)
{
    // Explicit cast gives the byte address the char type of the string functions
    char *const held = (char *)&s_region[place];
    (void)EMBED_WEAK_NAME(strcpy)(held, text);
    return held;
}

void test_strncmp_compares_inside_the_limit_alone(void)
{
    TEST_ASSERT_EQUAL_INT(0, EMBED_WEAK_NAME(strncmp)(text_held(0u, "abcX"), text_held(8u, "abcY"), 3u));
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strncmp)(text_held(0u, "abcX"), text_held(8u, "abcY"), 4u) < 0);
    TEST_ASSERT_EQUAL_INT(0, EMBED_WEAK_NAME(strncmp)(text_held(0u, "abc"), text_held(8u, "abc"), 10u));
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strncmp)(text_held(0u, "ab"), text_held(8u, "abc"), 10u) < 0);
    TEST_ASSERT_TRUE(EMBED_WEAK_NAME(strncmp)(text_held(0u, "abc"), text_held(8u, "ab"), 10u) > 0);
    TEST_ASSERT_EQUAL_INT(0, EMBED_WEAK_NAME(strncmp)(text_held(0u, "x"), text_held(8u, "y"), 0u));
}

void test_strchr_finds_the_first_byte_before_the_terminator(void)
{
    static const char text[] = "a,b,c";
    TEST_ASSERT_EQUAL_PTR(&text[1], EMBED_WEAK_NAME(strchr)(text, ','));
    TEST_ASSERT_EQUAL_PTR(&text[0], EMBED_WEAK_NAME(strchr)(text, 'a'));
    TEST_ASSERT_EQUAL_PTR(&text[5], EMBED_WEAK_NAME(strchr)(text, 0));
    TEST_ASSERT_NULL(EMBED_WEAK_NAME(strchr)(text, 'z'));
    TEST_ASSERT_EQUAL_PTR(&text[4], EMBED_WEAK_NAME(strchr)(text, 0x100 + 'c'));
}

void test_strchr_finds_no_byte_past_the_terminator(void)
{
    static const char text[] = "ab\0cd";
    TEST_ASSERT_NULL(EMBED_WEAK_NAME(strchr)(text, 'c'));
}

void test_strncpy_fills_with_zeros_to_the_limit(void)
{
    char *const dest = (char *)&s_region[EMBED_LANE_BYTES];
    TEST_ASSERT_EQUAL_PTR(dest, EMBED_WEAK_NAME(strncpy)(dest, "abc", 8u));
    TEST_ASSERT_EQUAL_MEMORY("abc\0\0\0\0\0", dest, 8u);
    guards_held(8u, "the copy writes no byte past the limit");
}

void test_strncpy_writes_no_terminator_when_the_source_fills_the_limit(void)
{
    char *const dest = (char *)&s_region[EMBED_LANE_BYTES];
    (void)EMBED_WEAK_NAME(strncpy)(dest, "abcdef", 4u);
    TEST_ASSERT_EQUAL_MEMORY("abcd", dest, 4u);
    guards_held(4u, "the copy writes no byte past the limit");
}

void test_strlcpy_answers_the_length_of_the_source(void)
{
    char *const dest = (char *)&s_region[EMBED_LANE_BYTES];
    TEST_ASSERT_EQUAL_size_t(3u, EMBED_WEAK_NAME(strlcpy)(dest, "abc", 8u));
    TEST_ASSERT_EQUAL_STRING("abc", dest);
    setUp();
    TEST_ASSERT_EQUAL_size_t(6u, EMBED_WEAK_NAME(strlcpy)(dest, "abcdef", 4u));
    TEST_ASSERT_EQUAL_STRING("abc", dest);
    guards_held(4u, "the copy writes no byte past the limit");
    setUp();
    TEST_ASSERT_EQUAL_size_t(6u, EMBED_WEAK_NAME(strlcpy)(dest, "abcdef", 0u));
    guards_held(0u, "a limit of 0 writes nothing");
}

void test_strcat_adds_the_source_and_its_terminator(void)
{
    char *const dest = (char *)&s_region[EMBED_LANE_BYTES];
    (void)EMBED_WEAK_NAME(strlcpy)(dest, "abc", 4u);
    TEST_ASSERT_EQUAL_PTR(dest, EMBED_WEAK_NAME(strcat)(dest, "de"));
    TEST_ASSERT_EQUAL_STRING("abcde", dest);
    guards_held(6u, "the add writes no byte past its terminator");
}

void test_strcpy_copies_each_length_and_its_terminator(void)
{
    for (size_t length = 0u; length <= COUNT_MAX; length++)
    {
        setUp();
        const char *const source = text_at(s_source, 3u, length, 7u);
        char *const dest = (char *)&s_region[EMBED_LANE_BYTES];
        TEST_ASSERT_EQUAL_PTR(dest, EMBED_WEAK_NAME(strcpy)(dest, source));
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(source, dest, length + 1u, "the bytes and the terminator of the source");
        guards_held(length + 1u, "the copy writes no byte past the terminator");
    }
}

void test_strrchr_finds_the_last_byte_before_the_terminator(void)
{
    static const char text[] = "a,b,c";
    TEST_ASSERT_EQUAL_PTR(&text[3], EMBED_WEAK_NAME(strrchr)(text, ','));
    TEST_ASSERT_EQUAL_PTR(&text[5], EMBED_WEAK_NAME(strrchr)(text, 0));
    TEST_ASSERT_NULL(EMBED_WEAK_NAME(strrchr)(text, 'z'));
    static const char cut[] = "ab\0ab";
    TEST_ASSERT_EQUAL_PTR(&cut[1], EMBED_WEAK_NAME(strrchr)(cut, 'b'));
}

void test_strstr_finds_the_first_place_of_the_needle(void)
{
    static const char text[] = "abcabcd";
    TEST_ASSERT_EQUAL_PTR(&text[0], EMBED_WEAK_NAME(strstr)(text, "abc"));
    TEST_ASSERT_EQUAL_PTR(&text[3], EMBED_WEAK_NAME(strstr)(text, "abcd"));
    TEST_ASSERT_EQUAL_PTR(&text[0], EMBED_WEAK_NAME(strstr)(text, text_held(0u, "")));
    TEST_ASSERT_NULL(EMBED_WEAK_NAME(strstr)(text, "abcde"));
    TEST_ASSERT_NULL(EMBED_WEAK_NAME(strstr)(text, "x"));
    static const char cut[] = "ab\0cd";
    TEST_ASSERT_NULL(EMBED_WEAK_NAME(strstr)(cut, "cd"));
}

void test_bzero_clears_each_count_and_writes_no_byte_past_it(void)
{
    for (size_t count = 0u; count <= COUNT_MAX; count++)
    {
        setUp();
        uint8_t *const dest = &s_region[EMBED_LANE_BYTES];
        EMBED_WEAK_NAME(bzero)(dest, count);
        if (count != 0u)
        {
            TEST_ASSERT_EACH_EQUAL_HEX8_MESSAGE(0u, dest, count, "each byte of the count is 0");
        }
        guards_held(count, "the clear writes no byte past either end");
    }
}
