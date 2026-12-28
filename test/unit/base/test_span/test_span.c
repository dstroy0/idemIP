// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// common.h's two span tests, which run over the machine's word.
//
// Nine call sites read them: RFC 4291 sec 2.5.2's unspecified address in icmp6_in, ip6_forward, dad,
// rdnss and netif, sec 2.5.3's ::1 in loopif, RFC 1122 sec 3.2.1.3 (a)'s "{ 0, 0 }" in the three pcb
// tables, and RFC 4291 sec 2.3's prefix match in ip6_addr. A word covers eight octets at most, so
// every case below crosses the word loop's entry, its body and its tail, and every alignment a word
// load can meet.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"

#include <unity.h>

#define SPAN 96u
#define ALIGNS 9u

// Aligned to IDEMIP_ALIGN and a word longer than the longest span either helper is asked for. The
// aligned base makes the nine offsets below every alignment a word load can meet, and not nine offsets
// from the address the linker gives the array.
//
// The helpers read no octet past a span, so the slack stays unread. The cases below set the octet
// immediately past each span, and a helper that read past a span would see it.
static _Alignas(IDEMIP_ALIGN) embed_u8 buf[SPAN + ALIGNS + EMBED_SIZEOF(embed_word)];
static _Alignas(IDEMIP_ALIGN) embed_u8 other[SPAN + ALIGNS + EMBED_SIZEOF(embed_word)];

void setUp(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = EMBED_SIZEOF(buf));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = other, .val = 0, .bytes = EMBED_SIZEOF(other));
}

void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The definition each helper is meant to compute, written out on its own terms so nothing is shared
// with the code under test.
static int reference_zero(const embed_u8 *p, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        if (p[i] != 0u)
        {
            return 0;
        }
    }
    return 1;
}

static int reference_eq(const embed_u8 *a, const embed_u8 *b, embed_word n)
{
    for (embed_word i = 0; i < n; i++)
    {
        if (a[i] != b[i])
        {
            return 0;
        }
    }
    return 1;
}

// --- the word path against the definition ------------------------------------

// A zeroed span is zero at every length and from every address a span can begin at.
void test_a_zeroed_span_reads_zero_at_every_length_and_alignment(void)
{
    for (embed_word off = 0; off < ALIGNS; off++)
    {
        for (embed_word n = 0; n <= SPAN; n++)
        {
            TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_zero(buf + off, n), "a zeroed span did not read zero");
        }
    }
}

// One octet set anywhere in a span is what makes it not zero, wherever the span begins and whichever
// side of the word loop's boundary that octet falls on. The octet outside the span must not be read.
void test_one_set_octet_anywhere_makes_a_span_not_zero(void)
{
    for (embed_word off = 0; off < ALIGNS; off++)
    {
        for (embed_word n = 1u; n <= 40u; n++)
        {
            for (embed_word at = 0; at < n; at++)
            {
                EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = EMBED_SIZEOF(buf));
                buf[off + at] = 0x80u;
                TEST_ASSERT_FALSE_MESSAGE(idemip_bytes_zero(buf + off, n), "a set octet was not seen");
                TEST_ASSERT_EQUAL_INT(reference_zero(buf + off, n), (int)idemip_bytes_zero(buf + off, n));
            }
            // One octet past the end belongs to nobody, so it cannot change the answer.
            EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = EMBED_SIZEOF(buf));
            buf[off + n] = 0xFFu;
            TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_zero(buf + off, n), "an octet past the end was read");
        }
    }
}

// Two spans are the same exactly when every octet is, and one octet apart anywhere is what makes
// them differ.
void test_equality_matches_the_definition_at_every_length_and_alignment(void)
{
    for (embed_word off = 0; off < ALIGNS; off++)
    {
        for (embed_word n = 0; n <= 40u; n++)
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0, .bytes = EMBED_SIZEOF(buf));
            EMBED_CALL(memor.set, MemoriaCfg, .dst = other, .val = 0, .bytes = EMBED_SIZEOF(other));
            for (embed_word i = 0; i < EMBED_SIZEOF(buf); i++)
            {
                buf[i] = (embed_u8)((i * 37u) ^ 0xA5u);
                other[i] = buf[i];
            }
            TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_eq(buf + off, other + off, n), "equal spans did not compare equal");

            for (embed_word at = 0; at < n; at++)
            {
                other[off + at] = (embed_u8)(buf[off + at] ^ 0x01u);
                TEST_ASSERT_FALSE_MESSAGE(idemip_bytes_eq(buf + off, other + off, n), "a differing octet was not seen");
                TEST_ASSERT_EQUAL_INT(reference_eq(buf + off, other + off, n),
                                      (int)idemip_bytes_eq(buf + off, other + off, n));
                other[off + at] = buf[off + at];
            }
            // One octet past the end belongs to nobody.
            other[off + n] = (embed_u8)(buf[off + n] ^ 0xFFu);
            TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_eq(buf + off, other + off, n), "an octet past the end was read");
        }
    }
}

// An empty span holds no octet that could differ, so it is zero and it equals anything.
void test_an_empty_span_is_zero_and_equal(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = buf, .val = 0xFFu, .bytes = EMBED_SIZEOF(buf));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = other, .val = 0x00u, .bytes = EMBED_SIZEOF(other));
    TEST_ASSERT_TRUE(idemip_bytes_zero(buf, 0u));
    TEST_ASSERT_TRUE(idemip_bytes_eq(buf, other, 0u));
}

// The two spans a stack actually hands them: RFC 4291 sec 2 addresses are sixteen octets and RFC 791
// sec 3.1 ones are four, and both are what a word loop plus its tail has to cover exactly.
void test_the_address_widths_the_call_sites_use(void)
{
    // Each carries the slack the two fixtures above carry. A width is passed as the width itself, so
    // the slack is never in a span.
    embed_u8 a6[16u + EMBED_SIZEOF(embed_word)];
    embed_u8 b6[16u + EMBED_SIZEOF(embed_word)];
    mmgr_buf_zero(a6, EMBED_SIZEOF(a6));
    mmgr_buf_zero(b6, EMBED_SIZEOF(b6));
    TEST_ASSERT_TRUE(idemip_bytes_zero(a6, 16u));
    TEST_ASSERT_TRUE(idemip_bytes_eq(a6, b6, 16u));

    // RFC 4291 sec 2.5.3's ::1 is fifteen zero octets and a low octet of one, which loopif reads as
    // a zero test over the leading fifteen.
    a6[15] = 0x01u;
    TEST_ASSERT_FALSE(idemip_bytes_zero(a6, 16u));
    TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_zero(a6, 15u), "::1 is zero over its leading fifteen octets");
    TEST_ASSERT_FALSE(idemip_bytes_eq(a6, b6, 16u));

    embed_u8 a4[4u + EMBED_SIZEOF(embed_word)];
    embed_u8 b4[4u + EMBED_SIZEOF(embed_word)];
    mmgr_buf_zero(a4, EMBED_SIZEOF(a4));
    mmgr_buf_zero(b4, EMBED_SIZEOF(b4));
    b4[3] = 1u;
    TEST_ASSERT_TRUE_MESSAGE(idemip_bytes_zero(a4, 4u), "RFC 1122 sec 3.2.1.3 (a) is four zero octets");
    TEST_ASSERT_FALSE(idemip_bytes_zero(b4, 4u));
    TEST_ASSERT_FALSE(idemip_bytes_eq(a4, b4, 4u));
    TEST_ASSERT_TRUE(idemip_bytes_eq(a4, b4, 3u));
}
