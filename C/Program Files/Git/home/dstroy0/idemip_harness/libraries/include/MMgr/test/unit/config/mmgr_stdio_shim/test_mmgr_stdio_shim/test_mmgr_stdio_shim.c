#include "mmgr_stdio_shim.h"

#include "unity.h"

#include <string.h>

static char s_shim_text[128];
static char s_library_text[128];

void setUp(void)
{
    memset(s_shim_text, 0x7F, sizeof s_shim_text);
    memset(s_library_text, 0x7F, sizeof s_library_text);
}

void tearDown(void)
{
}

void test_shim_header_is_self_contained(void)
{
    TEST_PASS_MESSAGE("mmgr_stdio_shim.h compiled with no header before it");
}

// The C library is the oracle. The parentheses around its name stop the function-like macro
void test_snprintf_agrees_with_the_c_library_in_text_and_count(void)
{
    const int shim_count =
        snprintf(s_shim_text, sizeof s_shim_text, "%s=%5d|%-6.2f|%#x|%c", "key", -42, 3.14159, 0xbeefu, 'z');
    const int library_count =
        (snprintf)(s_library_text, sizeof s_library_text, "%s=%5d|%-6.2f|%#x|%c", "key", -42, 3.14159, 0xbeefu, 'z');

    TEST_ASSERT_EQUAL_STRING(s_library_text, s_shim_text);
    TEST_ASSERT_EQUAL_INT(library_count, shim_count);
}

void test_snprintf_writes_what_fits_and_a_terminator_and_counts_the_whole(void)
{
    const int shim_count = snprintf(s_shim_text, 6u, "%s%d", "abcdef", 12345);

    TEST_ASSERT_EQUAL_INT(11, shim_count);
    TEST_ASSERT_EQUAL_STRING("abcde", s_shim_text);
    TEST_ASSERT_EQUAL_HEX8(0x7F, (uint8_t)s_shim_text[6]);
}

void test_snprintf_of_no_text_and_no_capacity_only_counts(void)
{
    TEST_ASSERT_EQUAL_INT(7, snprintf(NULL, 0u, "%d-%s", 123, "abc"));
}

void test_snprintf_of_a_format_with_no_arguments_copies_it(void)
{
    TEST_ASSERT_EQUAL_INT(5, snprintf(s_shim_text, sizeof s_shim_text, "plain"));
    TEST_ASSERT_EQUAL_STRING("plain", s_shim_text);
}

void test_sprintf_agrees_with_the_c_library(void)
{
    const int shim_count = sprintf(s_shim_text, "%08.3f|%llu|%s", -2.5, 18446744073709551615ULL, "end");
    const int library_count = (sprintf)(s_library_text, "%08.3f|%llu|%s", -2.5, 18446744073709551615ULL, "end");

    TEST_ASSERT_EQUAL_STRING(s_library_text, s_shim_text);
    TEST_ASSERT_EQUAL_INT(library_count, shim_count);
}
