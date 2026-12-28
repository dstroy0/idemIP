// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 1071, the internet checksum. The worked example in section 3 is the vector.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/checksum.h"

#include <unity.h>

void setUp(void)
{
    // Nothing to arrange: every case builds the state it needs.
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The octets RFC 1071 sec 3 tabulates.
static const embed_u8 rfc1071_example[8] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};

// RFC 1071 sec 3, the "Normal Order" column: Sum1 is 2ddf0 before the carries fold, Sum2 is ddf2
// after, and the checksum is Sum2's complement. sec 1's end-around carry adds "any overflows from the
// most significant bits ... into the least significant bits", and repeating that until there are none
// left makes the two one number written two ways; the accumulator reports it folded, which is
// what makes the value the same however a span was split or whichever route a call took through it.
void test_rfc1071_section3_example(void)
{
    embed_u32 sum = idemip_cksum_accum(0u, rfc1071_example, EMBED_SIZEOF(rfc1071_example));
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0xddf2u, sum, "the accumulator reports the section 3 Sum2");

    // The table's own arithmetic: Sum1 with its carries folded is Sum2.
    embed_u32 sum1 = 0x2ddf0u;
    TEST_ASSERT_EQUAL_HEX32(0xddf2u, (sum1 & 0xFFFFu) + (sum1 >> 16));

    // idemip_cksum_final folds and complements in one step, so Sum2 is recovered by undoing the
    // complement. Folding an already-folded sum is the same sum, which is what lets it run on both.
    embed_u16 final = idemip_cksum_final(sum);
    TEST_ASSERT_EQUAL_HEX16(0xddf2u, (embed_u16)~final);
    TEST_ASSERT_EQUAL_HEX16(0x220du, final);
    TEST_ASSERT_EQUAL_HEX16(0x220du, idemip_cksum_final(sum1));
    TEST_ASSERT_EQUAL_HEX16(0x220du, idemip_cksum(rfc1071_example, EMBED_SIZEOF(rfc1071_example)));
}

// RFC 1071 sec 3 also sums the same octets byte-swapped and reaches f2dd, whose final swap is
// ddf2 again. Section 2(B): "consistently swapping bytes simply rotates the bits within the sum".
void test_rfc1071_byte_order_independence(void)
{
    const embed_u8 swapped[8] = {0x01, 0x00, 0x03, 0xf2, 0xf5, 0xf4, 0xf7, 0xf6};
    embed_u16 a = (embed_u16)~idemip_cksum_final(idemip_cksum_accum(0u, rfc1071_example, 8u));
    embed_u16 b = (embed_u16)~idemip_cksum_final(idemip_cksum_accum(0u, swapped, 8u));
    TEST_ASSERT_EQUAL_HEX16(0xddf2u, a);
    TEST_ASSERT_EQUAL_HEX16(0xf2ddu, b);
    // The final swap of f2dd is ddf2, which is the same sum.
    TEST_ASSERT_EQUAL_HEX16(a, (embed_u16)((b >> 8) | (b << 8)));
}

// RFC 1071 sec 1: a span carrying its own checksum sums to all ones, whose complement is zero.
void test_checksum_over_itself_is_zero(void)
{
    embed_u8 buf[10];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = buf, .at = rfc1071_example, .size = EMBED_SIZEOF(rfc1071_example));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 8,
               .val = idemip_cksum(rfc1071_example, EMBED_SIZEOF(rfc1071_example)), .width = MMGR_ENDIAN_16);
    TEST_ASSERT_TRUE(idemip_cksum_valid(buf, EMBED_SIZEOF(buf)));
}

// A span whose checksum does not match its octets does not sum to all ones, so it does not verify.
void test_checksum_over_a_changed_span_is_not_valid(void)
{
    embed_u8 buf[10];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = buf, .at = rfc1071_example, .size = EMBED_SIZEOF(rfc1071_example));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 8,
               .val = idemip_cksum(rfc1071_example, EMBED_SIZEOF(rfc1071_example)), .width = MMGR_ENDIAN_16);
    buf[0] = (embed_u8)(buf[0] ^ 0x01u);
    TEST_ASSERT_FALSE(idemip_cksum_valid(buf, EMBED_SIZEOF(buf)));
}

// RFC 1071 sec 1: an odd count takes the final byte as [Z,0]. The pad completes the word and is
// never sent, so a trailing zero byte cannot change the result.
void test_odd_length_pads_high_half(void)
{
    const embed_u8 odd[3] = {0x12, 0x34, 0x56};
    const embed_u8 padded[4] = {0x12, 0x34, 0x56, 0x00};
    TEST_ASSERT_EQUAL_HEX16(idemip_cksum(padded, EMBED_SIZEOF(padded)), idemip_cksum(odd, EMBED_SIZEOF(odd)));
}

// The sum is order independent over 16-bit words (RFC 1071 sec 1, "byte order independence" and
// the associativity of the one's complement add), so accumulating in two calls matches one.
void test_accumulation_splits(void)
{
    embed_u32 whole = idemip_cksum_accum(0u, rfc1071_example, 8u);
    embed_u32 split = idemip_cksum_accum(idemip_cksum_accum(0u, rfc1071_example, 4u), rfc1071_example + 4u, 4u);
    TEST_ASSERT_EQUAL_HEX32(whole, split);
}

// An empty span contributes nothing, so the complement of zero is all ones.
void test_empty_span(void)
{
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, idemip_cksum(rfc1071_example, 0u));
}

// --- the word path against the definition ------------------------------------

// RFC 1071 sec 1 written out on its own terms, with nothing shared with the unit under test:
// "Adjacent octets to be checksummed are paired to form 16-bit integers, and the 1's complement sum of
// these 16-bit integers is formed", then "the 1's complement of this sum is placed in the checksum
// field". The pairs are [A,B] and an odd count takes the last byte as [Z,0]. Every carry is applied as
// it goes, so the value is the folded one whatever the length.
static embed_u16 reference_sum(const embed_u8 *p, embed_word len)
{
    embed_u32 sum = 0u;
    embed_word i = 0u;
    while (i + 1u < len)
    {
        sum += (((embed_u32)p[i] << 8) | (embed_u32)p[i + 1u]);
        sum = (sum & 0xFFFFu) + (sum >> 16);
        i += 2u;
    }
    if (i < len)
    {
        sum += ((embed_u32)p[i] << 8);
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (embed_u16)sum;
}

// sec 2 (C)'s parallel sum is only the same number if it agrees with sec 1 for every length and at
// every address a span can begin at. A word covers eight octets at most, so a run of nine start
// offsets crosses every alignment a word load can meet, and lengths through 96 cross the word loop's
// entry, its body and its tail. The bytes are a fixed pattern with a 0xFF run and a zero run in it,
// so a carry lands inside the loop rather than only at the fold.
// RFC 1071 sec 2: "Each 16-bit addition may produce new end-around carries that must be added."
void test_the_word_path_matches_the_section_1_definition(void)
{
    static embed_u8 buf[128];
    for (embed_word i = 0; i < EMBED_SIZEOF(buf); i++)
    {
        buf[i] = (embed_u8)((i * 37u) ^ 0xA5u);
    }
    buf[16] = 0xFFu;
    buf[17] = 0xFFu;
    buf[18] = 0xFFu;
    buf[19] = 0xFFu;
    buf[32] = 0x00u;
    buf[33] = 0x00u;

    for (embed_word off = 0; off <= 8u; off++)
    {
        for (embed_word len = 0; len + off <= 96u; len++)
        {
            const embed_u8 *p = buf + off;
            embed_u16 want = reference_sum(p, len);
            embed_u32 got = idemip_cksum_accum(0u, p, len);
            TEST_ASSERT_EQUAL_HEX32_MESSAGE(want, got, "the word path disagreed with RFC 1071 sec 1");
            // sec 1: the checksum is that sum complemented.
            TEST_ASSERT_EQUAL_HEX16((embed_u16)~want, idemip_cksum_final(got));
        }
    }
}

// A running sum is the same number however the span was cut, which is what lets a pseudo-header and
// a payload be summed in two calls. Every cut point of a span is taken, so a cut that lands mid-word
// is covered as well as one that lands on a word boundary.
void test_a_split_sum_matches_a_whole_one_at_every_cut(void)
{
    static embed_u8 buf[80];
    for (embed_word i = 0; i < EMBED_SIZEOF(buf); i++)
    {
        buf[i] = (embed_u8)(0xF0u - (embed_u8)(i * 11u));
    }

    for (embed_word len = 0; len <= EMBED_SIZEOF(buf); len += 2u) // a cut is only defined on a 16-bit boundary
    {
        embed_u32 whole = idemip_cksum_accum(0u, buf, len);
        for (embed_word cut = 0; cut <= len; cut += 2u)
        {
            embed_u32 split = idemip_cksum_accum(idemip_cksum_accum(0u, buf, cut), buf + cut, len - cut);
            TEST_ASSERT_EQUAL_HEX32_MESSAGE(whole, split, "a split sum differed from the whole one");
        }
    }
}

// sec 1: a span carrying its own checksum sums to all ones, whose complement is zero. Run over every
// length the word path takes, so a sealed span verifies whichever route the sum went.
void test_a_sealed_span_verifies_at_every_length(void)
{
    static embed_u8 buf[72];
    for (embed_word len = 4u; len <= EMBED_SIZEOF(buf); len++)
    {
        for (embed_word i = 0; i < len; i++)
        {
            buf[i] = (embed_u8)((i * 29u) + (embed_u8)len);
        }
        buf[2] = 0u;
        buf[3] = 0u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = buf + 2u, .val = idemip_cksum(buf, len),
                   .width = MMGR_ENDIAN_16);
        TEST_ASSERT_TRUE_MESSAGE(idemip_cksum_valid(buf, len), "a span carrying its own sum did not verify");
    }
}
