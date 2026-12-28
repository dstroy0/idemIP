// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 4884 states how a compliant application reads an extendable ICMP error message, and this suite
// asserts it:
//
//   sec 5.4: "If the length attribute is zero, the compliant application MUST determine that the
//   message contains no extensions."
//   sec 9: "Upon receipt of an ICMP message, application software must check it for syntactic
//   correctness. The extension checksum must be verified."
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/icmp/icmp_ext.h"

#include <unity.h>

#define BODY_CAP 512u

static embed_u8 body[BODY_CAP];

void setUp(void)
{
    for (embed_word i = 0u; i < BODY_CAP; i++)
    {
        body[i] = (embed_u8)(0x40u + (i & 0x3Fu));
    }
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// An extension header at @p at: @p version in the top four bits, the Reserved bits zero, and the
// Checksum zero.
static void put_ext_hdr(embed_word at, embed_u8 version)
{
    body[at] = (embed_u8)(version << IDEMIP_ICMP_EXT_VERSION_SHIFT);
    body[at + 1u] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = body + at + IDEMIP_ICMP_EXT_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
}

// An object header at @p at whose Length is @p len, Class-Num 1, C-Type 1.
static void put_obj(embed_word at, embed_u16 len)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = body + at, .val = len, .width = MMGR_ENDIAN_16);
    body[at + 2u] = 1u;
    body[at + 3u] = 1u;
}

// The Checksum of the structure at @p at, @p len octets, over the structure with the field zero.
static void seal(embed_word at, embed_word len)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = body + at + IDEMIP_ICMP_EXT_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = body + at + IDEMIP_ICMP_EXT_OFF_CKSUM,
               .val = idemip_cksum(body + at, len), .width = MMGR_ENDIAN_16);
}

static void assert_refused(IdemIpIcmpExtSplit split)
{
    TEST_ASSERT_FALSE(split.ok);
    TEST_ASSERT_EQUAL_UINT(0u, split.quote_len);
    TEST_ASSERT_EQUAL_UINT(0u, split.ext_len);
}

static void assert_split(IdemIpIcmpExtSplit split, embed_word quote_len, embed_word ext_len)
{
    TEST_ASSERT_TRUE(split.ok);
    TEST_ASSERT_EQUAL_UINT(quote_len, split.quote_len);
    TEST_ASSERT_EQUAL_UINT(ext_len, split.ext_len);
}

// --- sec 5.4 and sec 5.5 -----------------------------------------------------

// A zero length attribute means no extensions, even when a valid structure lies at octet 128: sec 5.5
// "If the length attribute is zero, the compliant application MUST determine that the message
// contains no extensions."
void test_a_zero_length_attribute_means_no_extensions(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 8u);
    seal(128u, 12u);
    assert_split(icmp_ext.split(body, 140u, 0u), 140u, 0u);
}

// --- sec 9 -------------------------------------------------------------------

// "Improperly specified length attributes and other syntax problems may result in buffer overruns."
void test_a_length_attribute_past_the_body_is_refused(void)
{
    assert_refused(icmp_ext.split(body, 100u, 104u));
}

// A field that fills the body leaves no octet for a structure, and needs no 128 octets.
void test_a_field_that_fills_the_body_carries_no_structure(void)
{
    assert_split(icmp_ext.split(body, 32u, 32u), 32u, 0u);
}

// sec 4: a structure follows a field of at least 128 octets.
//
// RFC 4884 sec 3: "the "original datagram" field MUST contain at least 128 octets."
// RFC 4884 sec 4: "the "original datagram" field MUST contain at least 128 octets."
void test_a_structure_behind_a_short_field_is_refused(void)
{
    put_ext_hdr(124u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(128u, 4u);
    assert_refused(icmp_ext.split(body, 132u, 124u));
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 4u);
    assert_split(icmp_ext.split(body, 136u, 128u), 128u, 8u);
}

// sec 7: "An all-zero value means that no checksum was transmitted."
void test_a_structure_with_no_checksum_is_split(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 8u);
    assert_split(icmp_ext.split(body, 140u, 128u), 128u, 12u);
}

// A longer field, and a structure of two objects whose checksum holds.
void test_a_checked_structure_of_two_objects_is_split(void)
{
    put_ext_hdr(136u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(140u, 4u);
    put_obj(144u, 12u);
    seal(136u, 20u);
    assert_split(icmp_ext.split(body, 156u, 136u), 136u, 20u);
}

// sec 9: "The extension checksum must be verified."
void test_a_structure_whose_checksum_fails_is_refused(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 8u);
    seal(128u, 12u);
    body[138] ^= 0x01u;
    assert_refused(icmp_ext.split(body, 140u, 128u));
}

// sec 7: "exactly one Extension Header followed by one or more objects".
void test_a_structure_with_no_object_is_refused(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    assert_refused(icmp_ext.split(body, 132u, 128u));
}

// sec 7: "This is version 2."
void test_a_structure_of_another_version_is_refused(void)
{
    put_ext_hdr(128u, 1u);
    put_obj(132u, 4u);
    assert_refused(icmp_ext.split(body, 136u, 128u));
}

// sec 8: the Length counts "the object header and object payload", so it is at least four.
void test_an_object_shorter_than_its_header_is_refused(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 0u);
    assert_refused(icmp_ext.split(body, 136u, 128u));
}

// sec 8: "Each extension object contains one or more 32-bit words".
void test_an_object_of_part_words_is_refused(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 6u);
    assert_refused(icmp_ext.split(body, 140u, 128u));
}

// An object that runs past the structure.
void test_an_object_past_the_structure_is_refused(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 12u);
    assert_refused(icmp_ext.split(body, 140u, 128u));
}

// Octets behind the last object that cannot hold an object header.
void test_a_tail_shorter_than_an_object_header_is_refused(void)
{
    put_ext_hdr(128u, IDEMIP_ICMP_EXT_VERSION);
    put_obj(132u, 4u);
    assert_refused(icmp_ext.split(body, 138u, 128u));
}
