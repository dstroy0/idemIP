// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the UDP options of RFC 9868. Each area is written here octet by octet, with its OCS from the code of
// this file, so read does not test itself against build.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/udp/udp_options.h"

#include "src/udp/udp.h"
#include <unity.h>

static embed_u8 g_dgram[256];
static UdpOptions g_out;

void setUp(void)
{
    mmgr_buf_zero(g_dgram, EMBED_SIZEOF(g_dgram));
    g_out = (UdpOptions){.req = 0xFFFFFFFFu, .present = 0xFFFFu};
}
void tearDown(void)
{
    // No case leaves a state behind it.
}

#if IDEMIP_ENABLE_UDP_OPTIONS

// The sum of RFC 1071 over 16-bit words, with an odd last octet in the high half.
static embed_u16 sum16(const embed_u8 *p, embed_word len, embed_u32 sum)
{
    for (embed_word i = 0u; i < len; i++)
    {
        sum += ((i & 1u) == 0u) ? ((embed_u32)p[i] << 8) : (embed_u32)p[i];
    }
    while ((sum >> 16) != 0u)
    {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (embed_u16)sum;
}

// A datagram of @p data octets of user data, then the options at @p opts with their OCS. @return its IP payload.
static embed_word area(embed_word data, const embed_u8 *opts, embed_word count)
{
    mmgr_buf_zero(g_dgram, EMBED_SIZEOF(g_dgram));
    idemip_udp_build(g_dgram, 1000u, 2000u, (embed_u16)(8u + data));
    idemip_udp_set_cksum(g_dgram, 0x1234u);
    for (embed_word i = 0u; i < data; i++)
    {
        g_dgram[8u + i] = (embed_u8)(i + 1u);
    }
    const embed_word ocs = (embed_word)((embed_word)8u + data + (data & 1u));
    for (embed_word i = 0u; i < count; i++)
    {
        g_dgram[ocs + 2u + i] = opts[i];
    }
    const embed_word len = (embed_word)((embed_word)ocs + 2u + count);
    // The length of the area has the octet of alignment in it.
    const embed_u16 sum = (embed_u16)~sum16(g_dgram + ocs, len - ocs, (embed_u32)(len - 8u - data));
    g_dgram[ocs] = (embed_u8)(sum >> 8);
    g_dgram[ocs + 1u] = (embed_u8)sum;
    return len;
}

static IdemIpUdpOptionsVerdict read_len(embed_word len)
{
    return udp_options.read(&(UdpOptionsReadArgs){.udp = g_dgram, .len = len}, &g_out);
}

#define READ(data_, ...)                                                                                               \
    read_len(area((data_), (const embed_u8[]){__VA_ARGS__}, EMBED_SIZEOF(((const embed_u8[]){__VA_ARGS__}))))

static void expect_empty(void)
{
    static const UdpOptions none;
    TEST_ASSERT_EQUAL_MEMORY(&none, &g_out, EMBED_SIZEOF(none));
}

#endif

// RFC 7143 sec A.4 has CRC32c examples with their octets on the wire: aa 36 91 8a, 43 ab a8 62, 4e 79 dd 46 and
// 5c db 3f 11. RFC 9868 sec 11.3 has the CRC of the APC "as used for iSCSI".
void test_the_crc32c_has_the_values_of_rfc_7143(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    embed_u8 in[32];
    static const embed_u8 wire[4][4] = {{0xAAu, 0x36u, 0x91u, 0x8Au},
                                        {0x43u, 0xABu, 0xA8u, 0x62u},
                                        {0x4Eu, 0x79u, 0xDDu, 0x46u},
                                        {0x5Cu, 0xDBu, 0x3Fu, 0x11u}};
    for (embed_word row = 0u; row < 4u; row++)
    {
        for (embed_word i = 0u; i < EMBED_SIZEOF(in); i++)
        {
            const embed_u8 each[] = {0x00u, 0xFFu, (embed_u8)i, (embed_u8)(31u - i)};
            in[i] = each[row];
        }
        const embed_u32 crc = udp_options.crc32c(in, EMBED_SIZEOF(in));
        for (embed_word i = 0u; i < 4u; i++)
        {
            TEST_ASSERT_EQUAL_HEX8(wire[row][i], (embed_u8)(crc >> (8u * i)));
        }
    }
    TEST_ASSERT_EQUAL_HEX32(0u, udp_options.crc32c(in, 0u));
#endif
}

// RFC 9868 sec 7: the surplus area is what the IP payload has past the UDP Length. With none, nothing changes.
void test_a_datagram_with_no_surplus_area_has_no_options(void)
{
    idemip_udp_build(g_dgram, 1000u, 2000u, 12u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_NONE,
                          udp_options.read(&(UdpOptionsReadArgs){.udp = g_dgram, .len = 12u}, &g_out));
    TEST_ASSERT_EQUAL_UINT16(0u, g_out.present);
#if !IDEMIP_ENABLE_UDP_OPTIONS
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED,
                          udp_options.read(&(UdpOptionsReadArgs){.udp = g_dgram, .len = 20u}, &g_out));
    TEST_ASSERT_EQUAL_UINT(
        0u, udp_options.build(&(UdpOptionsBuildArgs){.udp = g_dgram, .cap = EMBED_SIZEOF(g_dgram), .set = &g_out}));
    TEST_ASSERT_EQUAL_HEX32(0u, udp_options.crc32c(g_dgram, 4u));
#endif
}

// RFC 9868 sec 11: each option, for user data of an even and of an odd count. An odd one has a zero octet ahead of the
// OCS.
//
// RFC 9868 sec 10: "An endpoint supporting UDP Options MUST support those marked with an '*' above: EOL, NOP, APC,
// FRAG, MDS, MRDS, REQ, and RES."
// RFC 9868 sec 14: "options MUST be processed by receivers, if present (presuming UDP Options are supported at that
// receiver)."
void test_each_option_is_read(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    for (embed_word data = 0u; data < 4u; data++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(data, 4, 4, 0x05, 0xDC, 5, 5, 0x0B, 0x6E, 2, 6, 6, 0xA1,
                                                            0xA2, 0xA3, 0xA4, 1, 7, 6, 0xB1, 0xB2, 0xB3, 0xB4, 8, 10, 1,
                                                            2, 3, 4, 5, 6, 7, 8, 127, 6, 0x12, 0x34, 9, 9, 0, 0));
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_MDS | IDEMIP_UDP_HAS_MRDS | IDEMIP_UDP_HAS_REQ | IDEMIP_UDP_HAS_RES |
                                    IDEMIP_UDP_HAS_TIME | IDEMIP_UDP_HAS_EXP,
                                g_out.present);
        TEST_ASSERT_EQUAL_UINT16(1500u, g_out.mds);
        TEST_ASSERT_EQUAL_UINT16(2926u, g_out.mrds);
        TEST_ASSERT_EQUAL_UINT8(2u, g_out.mrds_segs);
        TEST_ASSERT_EQUAL_HEX32(0xA1A2A3A4u, g_out.req);
        TEST_ASSERT_EQUAL_HEX32(0xB1B2B3B4u, g_out.res);
        TEST_ASSERT_EQUAL_HEX32(0x01020304u, g_out.tsval);
        TEST_ASSERT_EQUAL_HEX32(0x05060708u, g_out.tsecr);
        TEST_ASSERT_EQUAL_UINT8(127u, g_dgram[g_out.exp_off]);
        TEST_ASSERT_EQUAL_UINT16(6u, g_out.exp_len);
        TEST_ASSERT_FALSE(g_out.apc_failed);
        TEST_ASSERT_FALSE(g_out.nop_run);
    }
#endif
}

// RFC 9868 sec 9 and sec 14: a bad OCS, a zero OCS with a UDP checksum, and an octet of alignment that is not zero have
// the options ignored. The user data still goes to the application. A zero OCS is good with a zero UDP checksum.
//
// RFC 9868 sec 8: "Option area bytes used for alignment before the OCS MUST be zero. If this is not the case, all
// options MUST be ignored and the surplus area silently discarded."
// RFC 9868 sec 8: "If this is not the case, all options MUST be ignored and the surplus area silently discarded."
// RFC 9868 sec 9: "If the receiver validation of the OCS fails, all options MUST be ignored and the surplus area
// silently discarded."
// RFC 9868 sec 8: "Option area bytes used for alignment before the OCS MUST be zero."
void test_an_area_that_fails_its_checksum_is_ignored(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    static const embed_u8 mds[] = {4, 4, 0x05, 0xDC};
    embed_word len = area(4u, mds, EMBED_SIZEOF(mds));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(len));
    g_dgram[len - 1u] ^= 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, read_len(len));
    expect_empty();

    len = area(4u, mds, EMBED_SIZEOF(mds));
    g_dgram[12] = 0u;
    g_dgram[13] = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, read_len(len));
    idemip_udp_set_cksum(g_dgram, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(len));
    TEST_ASSERT_EQUAL_UINT16(1500u, g_out.mds);

    len = area(3u, mds, EMBED_SIZEOF(mds));
    g_dgram[11] = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, read_len(len));
    // An area with no room for the OCS.
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, read_len(12u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(area(2u, mds, 0u)));
    expect_empty();
#endif
}

// RFC 9868 sec 10: a Length that underruns the option or overruns the area, and one "smaller than the minimum for the
// corresponding Kind", have all options discarded. Octets after EOL that are not zero have the same (sec 11.1).
//
// RFC 9868 sec 10: "Option Lengths (or Extended Lengths, where applicable) smaller than the minimum for the
// corresponding Kind MUST be treated as an error."
// RFC 9868 sec 10: "Such errors call into question the remainder of the surplus area and thus MUST result in all UDP
// Options being silently discarded."
// RFC 9868 sec 10: "Options with inherently invalid Length field values, i.e., those that indicate underruns of the
// option itself or overruns of the surplus area (pointing past the end of the IP payload), MUST be treated as an
// indication of a malformed surplus area, and all options MUST silently be discarded."
// RFC 9868 sec 11.1: "Bytes after EOL in the surplus area or the options area of a UDP fragment MAY be checked as being
// zero on receipt but MUST NOT be otherwise processed (except for OCS calculation, which zeros would not affect) and
// MUST NOT be passed to the user."
// RFC 9868 sec 11.1: "If a receiver elects to check the bytes following EOL and finds that they are not all set to
// zero, it MUST silently discard the options area."
// RFC 9868 sec 11.10: "The length of the Experimental Option MUST be at least 4 to account for the Kind, Len, and
// 16-bit UDP ExID"
// RFC 9868 sec 14: "Any options whose length exceeds that of the UDP packet (i.e., intending to use data that would
// have been beyond the surplus area) SHOULD be silently ignored"
void test_a_length_that_cannot_be_discards_all_options(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 9, 1));          // below its own header
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 9, 5, 0, 0));    // past the area
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 9));             // no Length
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 9, 255, 0));     // half an Extended Length
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 9, 255, 0, 3));  // below its own header
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 9, 255, 0, 5));  // past the area
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 6, 6, 1, 2, 3, 4, 4, 3, 1)); // MDS
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 6, 6, 1, 2, 3, 4, 5, 4, 1, 1)); // MRDS
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 6, 5, 1, 1, 1));    // REQ
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 7, 5, 1, 1, 1));    // RES
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 8, 6, 1, 1, 1, 1)); // TIME
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 127, 3, 1));        // EXP
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 127, 255, 0, 5, 1));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 4, 4, 1, 2, 0, 0, 1, 0));
    expect_empty();
    // The least Length of each format is right: an MDS, an unknown option in the two formats, and an EXP.
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(2u, 4, 4, 1, 2, 9, 2, 9, 255, 0, 4, 127, 4, 1, 1));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_MDS | IDEMIP_UDP_HAS_EXP, g_out.present);
#endif
}

// RFC 9868 sec 10: "Receivers supporting UDP Options MUST silently ignore unknown or malformed SAFE Options". The ones
// around them still count, in both formats. Of an option that comes two times, "a receiver MUST interpret only the
// first".
//
// RFC 9868 sec 10: "Any UDP Option whose length is larger than 254 MUST use the UDP Option extended format shown in
// Figure 6."
// RFC 9868 sec 10: "UDP Options MUST be interpreted in the order in which they occur in the surplus area or, in the
// case of UDP fragments, in the order in which they appear in the UDP fragment option area"
// RFC 9868 sec 10: "a receiver MUST interpret only the first instance of that option and MUST ignore later instances."
// RFC 9868 sec 14: "All options MUST be processed by receivers in the order encountered in the options area."
// RFC 9868 sec 19: "All UDP Options other than UNSAFE ones MUST be ignored if not supported or upon failure (e.g.,
// APC)."
void test_an_unknown_a_malformed_and_a_repeated_option_are_passed_over(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(1u, 9, 2, 100, 3, 7, 191, 255, 0, 5, 9, 4, 5, 1, 1, 1, 7, 7, 0,
                                                        0, 0, 0, 5, 4, 4, 2, 0, 4, 4, 3, 0));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_MDS, g_out.present);
    TEST_ASSERT_EQUAL_UINT16(0x0200u, g_out.mds);

    // Sec 10 has the extended format for a Length above 254 alone, so a known option in it is malformed.
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(1u, 4, 255, 0, 4, 2, 255, 0, 6, 7, 7, 4, 4, 1, 2));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_APC | IDEMIP_UDP_HAS_MDS, g_out.present);
    TEST_ASSERT_EQUAL_HEX16(0x0102u, g_out.mds);
    TEST_ASSERT_TRUE(g_out.apc_failed);

    // An experiment in the extended format, then a second one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(1u, 127, 255, 0, 7, 0xAB, 0xCD, 1, 127, 4, 1, 1));
    TEST_ASSERT_EQUAL_UINT16(7u, g_out.exp_len);
    TEST_ASSERT_EQUAL_UINT16(12u, g_out.exp_off);
#endif
}

// RFC 9868 sec 11.2: "UDP packets SHOULD NOT use more than seven consecutive NOPs", and a receiver logs ones that
// persist.
void test_eight_nops_in_succession_are_reported(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(2u, 1, 1, 1, 1, 1, 1, 1, 9, 2, 1, 1, 1, 1, 1, 1, 1));
    TEST_ASSERT_FALSE(g_out.nop_run);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(2u, 1, 1, 1, 1, 1, 1, 1, 1, 1, 4, 4, 1, 1));
    TEST_ASSERT_TRUE(g_out.nop_run);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_MDS, g_out.present);
#endif
}

// RFC 9868 sec 11.3: "UDP packets with incorrect APC Option checksum fields SHOULD be passed to the application with an
// indication of APC Option checksum failure", and one "with unrecognized APC lengths MUST receive the same treatment".
void test_the_apc_is_checked_over_the_user_data(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    embed_u8 apc[] = {2, 6, 0, 0, 0, 0};
    (void)area(5u, apc, EMBED_SIZEOF(apc));
    const embed_u32 crc = udp_options.crc32c(g_dgram + 8u, 5u);
    for (embed_word i = 0u; i < 4u; i++)
    {
        apc[2u + i] = (embed_u8)(crc >> (8u * i));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(area(5u, apc, EMBED_SIZEOF(apc))));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_APC, g_out.present);
    TEST_ASSERT_FALSE(g_out.apc_failed);

    apc[2] ^= 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(area(5u, apc, EMBED_SIZEOF(apc))));
    TEST_ASSERT_TRUE(g_out.apc_failed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, READ(5u, 2, 4, 1, 1, 4, 4, 1, 1));
    TEST_ASSERT_TRUE(g_out.apc_failed);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_APC | IDEMIP_UDP_HAS_MDS, g_out.present);
#endif
}

// RFC 9868 sec 11.4, Figures 10 and 11 (erratum 8708 corrects the caption of the second to the terminal format).
void test_a_fragment_gives_its_place_and_its_data(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    // The FRAG option is at 10, so 10 + 10 + 4 is the start of the data. An option of the fragment is ahead of it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_FRAGMENT,
                          READ(0u, 3, 10, 0, 24, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 4, 4, 5, 5, 77, 88, 99));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_FRAG | IDEMIP_UDP_HAS_MDS, g_out.present);
    TEST_ASSERT_EQUAL_HEX32(0xDEADBEEFu, g_out.frag_id);
    TEST_ASSERT_EQUAL_HEX16(0x0102u, g_out.frag_offset);
    TEST_ASSERT_FALSE(g_out.frag_last);
    TEST_ASSERT_EQUAL_UINT16(24u, g_out.frag_start);
    TEST_ASSERT_EQUAL_UINT16(3u, g_out.frag_len);
    TEST_ASSERT_EQUAL_UINT8(77u, g_dgram[g_out.frag_start]);

    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_FRAGMENT, READ(0u, 3, 12, 0, 22, 0, 0, 0, 1, 0, 0, 0, 10, 77, 88));
    TEST_ASSERT_TRUE(g_out.frag_last);
    TEST_ASSERT_EQUAL_UINT16(10u, g_out.rdos);
    TEST_ASSERT_EQUAL_UINT16(2u, g_out.frag_len);

    // The APC "is reported to the user and useful only per-datagram", so a fragment has it as an unknown option.
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_FRAGMENT,
                          READ(0u, 2, 6, 9, 9, 9, 9, 3, 12, 0, 28, 0, 0, 0, 1, 0, 0, 0, 10, 77, 88));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_FRAG, g_out.present);
    TEST_ASSERT_FALSE(g_out.apc_failed);
#endif
}

// RFC 9868 sec 11.4: a FRAG option behind user data has all options ignored. Sec 10 has the same for a second one. The
// data starts after the option and in the area, the options of a fragment stop where it starts, and the RDOS of the
// terminal one is in the datagram. A FRAG in a datagram that came from fragments has no meaning.
//
// RFC 9868 sec 10: "If FRAG occurs more than once, the options area MUST be considered malformed and MUST NOT be
// processed."
// RFC 9868 sec 11.4: "If the user data is not empty, all UDP Options MUST be silently ignored and the user data
// received MUST be sent to the user."
void test_a_fragment_that_contradicts_itself_is_ignored(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(2u, 3, 10, 0, 22, 0, 0, 0, 1, 0, 0, 77));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED,
                          READ(0u, 3, 10, 0, 30, 0, 0, 0, 1, 0, 0, 3, 10, 0, 30, 0, 0, 0, 1, 0, 0, 77));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(0u, 3, 10, 0, 19, 0, 0, 0, 1, 0, 0, 77));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(0u, 3, 10, 0, 22, 0, 0, 0, 1, 0, 0, 77));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(0u, 3, 10, 0, 22, 0, 0, 0, 1, 0, 0, 4, 4, 1, 1));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(0u, 3, 12, 0, 22, 0, 0, 0, 1, 0, 0, 0, 7, 77, 88));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, READ(0u, 3, 12, 0, 22, 0, 0, 0, 1, 0, 4, 0, 15, 77, 88));
    expect_empty();

    static const embed_u8 frag[] = {3, 10, 0, 20, 0, 0, 0, 1, 0, 0, 77};
    const embed_word len = area(0u, frag, EMBED_SIZEOF(frag));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_FRAGMENT, read_len(len));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_UDP_OPTIONS_IGNORED,
        udp_options.read(&(UdpOptionsReadArgs){.udp = g_dgram, .len = len, .reassembled = EMBED_TRUE}, &g_out));
#endif
}

// RFC 9868 sec 10 and sec 12: an UNSAFE option that a receiver does not support ends the options, and the user data
// does not go to the application. In a fragment, the datagram that it is a part of goes too. "A malformed FRAG Option
// ... SHALL be treated as an unsupported UNSAFE Option."
//
// RFC 9868 sec 10: "A malformed FRAG Option is an exception to this rule; it SHALL be treated as an unsupported UNSAFE
// Option."
// RFC 9868 sec 10: "Receivers supporting UDP Options that receive unsupported options in the UNSAFE range MUST
// terminate all option processing and MUST silently drop all UDP Options in that datagram."
void test_an_unsafe_option_drops_the_user_data(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    static const embed_u8 kinds[] = {192u, 193u, 254u, 255u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(kinds); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_UNSAFE, READ(2u, 4, 4, 1, 2, kinds[i], 4, 1, 1));
        expect_empty();
        TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT,
                              READ(0u, 3, 10, 0, 22, 0, 0, 0, 9, 0, 0, kinds[i], 2, 77));
        TEST_ASSERT_EQUAL_UINT32(9u, g_out.frag_id);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_FRAG, g_out.present);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_UNSAFE, READ(0u, 3, 11, 0, 22, 0, 0, 0, 9, 0, 0, 0, 77));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_UNSAFE, READ(0u, 3, 255, 0, 10, 0, 22, 0, 0, 0, 9, 77));
#endif
}

#if IDEMIP_ENABLE_UDP_OPTIONS
// A datagram of @p data octets with a UDP checksum of @p udp_sum, for build.
static UdpOptionsBuildArgs to_build(embed_word data, embed_u16 udp_sum, const UdpOptions *set)
{
    (void)area(data, EMBED_NULL, 0u);
    idemip_udp_set_cksum(g_dgram, udp_sum);
    for (embed_word i = 8u + data; i < EMBED_SIZEOF(g_dgram); i++)
    {
        g_dgram[i] = 0xEEu;
    }
    return (UdpOptionsBuildArgs){.udp = g_dgram, .cap = EMBED_SIZEOF(g_dgram), .set = set};
}
#endif

// RFC 9868 sec 10: "'Must-support' options other than NOP and EOL MUST be placed by the transmitter before other SAFE
// UDP Options", so TIME is the last. The octets are written out for one datagram, and read gives each option back.
//
// RFC 9868 sec 10: "Any UDP Option other than NOP or EOL whose length is 254 or less MUST use the UDP Option default
// format shown in Figure 5."
// RFC 9868 sec 10: "For compactness, UDP Options SHOULD use the smallest option format possible."
// RFC 9868 sec 10: "An endpoint supporting UDP Options MUST support those marked with an '*' above: EOL, NOP, APC,
// FRAG, MDS, MRDS, REQ, and RES."
// RFC 9868 sec 10: "Other than FRAG, NOP, EXP, and UEXP, each option SHOULD NOT occur more than once in a single UDP
// datagram."
// RFC 9868 sec 10: "Options other than OCS, AUTH, and UENC MUST NOT include fields whose values depend on the contents
// of the surplus area."
// RFC 9868 sec 10: "options other than NOP and EOL MUST be placed by the transmitter before other SAFE UDP Options."
// RFC 9868 sec 11.2: "UDP packets SHOULD NOT use more than seven consecutive NOPs, i.e., to support alignment up to
// 8-byte boundaries."
// RFC 9868 sec 25.2: "Such implementations SHOULD return options in an order not related to their sequence in the
// received packet."
void test_built_options_are_the_ones_that_a_receiver_reads(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    const UdpOptions set = {.present = IDEMIP_UDP_HAS_APC | IDEMIP_UDP_HAS_MDS | IDEMIP_UDP_HAS_MRDS |
                                       IDEMIP_UDP_HAS_REQ | IDEMIP_UDP_HAS_RES | IDEMIP_UDP_HAS_TIME,
                            .mds = 1472u,
                            .mrds = 2926u,
                            .mrds_segs = 2u,
                            .req = 0x11223344u,
                            .res = 0x55667788u,
                            .tsval = 0x99AABBCCu,
                            .tsecr = 1u};
    for (embed_word data = 0u; data < 5u; data++)
    {
        const UdpOptionsBuildArgs args = to_build(data, 0x1234u, &set);
        const embed_word start = (embed_word)((embed_word)8u + data + (data & 1u) + 2u);
        const embed_word len = udp_options.build(&args);
        TEST_ASSERT_EQUAL_UINT(start + 37u, len);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_UDP_OPT_TIME, g_dgram[len - 10u]);
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xEEu, g_dgram[len], "an octet past the datagram changed");
        TEST_ASSERT_EQUAL_UINT16((embed_u16)(8u + data), idemip_udp_len(g_dgram));
        // Sec 9: the sum of the area and its length is zero, so the UDP checksum holds over the whole IP payload also.
        TEST_ASSERT_EQUAL_HEX16(
            0xFFFFu, sum16(g_dgram + start - 2u, (embed_word)(len - start + 2u), (embed_u32)(len - 8u - data)));
        TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(len));
        TEST_ASSERT_EQUAL_MEMORY(&set, &g_out, EMBED_SIZEOF(set));
    }

    const UdpOptions mds = {.present = IDEMIP_UDP_HAS_MDS, .mds = 0x0102u};
    const UdpOptionsBuildArgs args = to_build(1u, 0x1234u, &mds);
    static const embed_u8 wire[] = {0x00, 0xFA, 0xF2, 0x04, 0x04, 0x01, 0x02};
    TEST_ASSERT_EQUAL_UINT(16u, udp_options.build(&args));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(wire, g_dgram + 9u, EMBED_SIZEOF(wire));
#endif
}

// RFC 9868 sec 9: "The OCS MUST be non-zero when the UDP checksum is non-zero", and a sum of zero goes out as 0xFFFF.
// It can stay unused with a zero UDP checksum alone.
//
// RFC 9868 sec 9: "UDP Option implementations MUST default to using the OCS (i.e., as a non-zero value)"
void test_the_ocs_is_zero_only_when_it_is_not_used(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    // The words 0x0404 and MDS, with the length 6 of the area, have the sum 0xFFFF.
    UdpOptions set = {.present = IDEMIP_UDP_HAS_MDS, .mds = (embed_u16)(0xFFFFu - 0x0404u - 6u)};
    UdpOptionsBuildArgs args = to_build(2u, 0x1234u, &set);
    TEST_ASSERT_EQUAL_UINT(16u, udp_options.build(&args));
    TEST_ASSERT_EQUAL_HEX8(0xFFu, g_dgram[10]);
    TEST_ASSERT_EQUAL_HEX8(0xFFu, g_dgram[11]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(16u));

    args.no_ocs = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, udp_options.build(&args), "a datagram with a checksum went out with no OCS");
    set.mds = 1500u;
    args = to_build(2u, 0u, &set);
    TEST_ASSERT_EQUAL_UINT(16u, udp_options.build(&args));
    TEST_ASSERT_TRUE_MESSAGE((g_dgram[10] | g_dgram[11]) != 0u, "the OCS is not the default");
    args.no_ocs = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT(16u, udp_options.build(&args));
    TEST_ASSERT_EQUAL_HEX8(0u, g_dgram[10] | g_dgram[11]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(16u));
#endif
}

// RFC 9868 sec 11.1 and sec 15: a datagram with a least length ends its options with EOL, and the rest is zero.
//
// RFC 9868 sec 11.1: "When the UDP Options do not consume the entire surplus area or the options area of a UDP
// fragment, the last non-NOP Option MUST be EOL."
// RFC 9868 sec 11.1: "NOPs SHOULD NOT be used as padding before the EOL Option."
// RFC 9868 sec 11.1: "All bytes after EOL in the surplus area or the options area of a UDP fragment MUST be set to zero
// on transmit."
// RFC 9868 sec 11.2: "UDP packets SHOULD NOT use NOPs at the end of the options area as a substitute for EOL followed
// by zero-fill."
void test_a_least_length_is_filled_behind_eol(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    const UdpOptions set = {.present = IDEMIP_UDP_HAS_REQ, .req = 7u};
    const UdpOptions none = {0};
    UdpOptionsBuildArgs args = to_build(2u, 0x1234u, &set);
    args.min_len = 40u;
    TEST_ASSERT_EQUAL_UINT(40u, udp_options.build(&args));
    for (embed_word i = 18u; i < 40u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, g_dgram[i]);
    }
    TEST_ASSERT_EQUAL_HEX8(0xEEu, g_dgram[40]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(40u));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_REQ, g_out.present);

    // No option and no length to reach: the datagram goes as it is. A length alone still has the OCS.
    args = to_build(2u, 0x1234u, &none);
    TEST_ASSERT_EQUAL_UINT(10u, udp_options.build(&args));
    TEST_ASSERT_EQUAL_HEX8(0xEEu, g_dgram[10]);
    args.min_len = 11u;
    TEST_ASSERT_EQUAL_UINT(12u, udp_options.build(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(12u));
#endif
}

// RFC 9868 sec 11.4: a fragment has no user data, and its data comes after its options.
//
// RFC 9868 sec 11.4: "When FRAG is present, it SHOULD come as early as possible in the UDP Options list."
void test_a_built_fragment_is_the_one_that_a_receiver_reads(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    static const embed_u8 data[] = {0xD1, 0xD2, 0xD3};
    UdpOptions set = {.present = IDEMIP_UDP_HAS_FRAG | IDEMIP_UDP_HAS_MRDS | IDEMIP_UDP_HAS_APC,
                      .mrds = 2926u,
                      .mrds_segs = 2u,
                      .frag_id = 0xCAFE0001u,
                      .frag_offset = 100u};
    for (int last = 0; last < 2; last++)
    {
        set.frag_last = (last != 0) ? EMBED_TRUE : EMBED_FALSE;
        set.rdos = (last != 0) ? 111u : 0u;
        UdpOptionsBuildArgs args = to_build(0u, 0x1234u, &set);
        args.frag_data = data;
        args.frag_len = EMBED_SIZEOF(data);
        args.min_len = 200u;
        const embed_word start = 10u + ((last != 0) ? 12u : 10u) + 5u;
        TEST_ASSERT_EQUAL_UINT(start + 3u, udp_options.build(&args));
        TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_FRAGMENT, read_len(start + 3u));
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_FRAG | IDEMIP_UDP_HAS_MRDS, g_out.present);
        TEST_ASSERT_EQUAL_HEX32(0xCAFE0001u, g_out.frag_id);
        TEST_ASSERT_EQUAL_UINT16(100u, g_out.frag_offset);
        TEST_ASSERT_EQUAL_INT(last, g_out.frag_last);
        TEST_ASSERT_EQUAL_UINT16(set.rdos, g_out.rdos);
        TEST_ASSERT_EQUAL_UINT16((embed_u16)start, g_out.frag_start);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(data, g_dgram + start, EMBED_SIZEOF(data));
        args.cap = start + 2u;
        TEST_ASSERT_EQUAL_UINT(0u, udp_options.build(&args));
    }
    set.rdos = 7u;
    UdpOptionsBuildArgs args = to_build(0u, 0x1234u, &set);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, udp_options.build(&args), "the RDOS was in the UDP header");
    set.rdos = 112u;
    args.frag_data = data;
    args.frag_len = EMBED_SIZEOF(data);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, udp_options.build(&args), "the RDOS was past the original datagram");
    set.rdos = 111u;
    args = to_build(1u, 0x1234u, &set);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, udp_options.build(&args), "a fragment went out behind user data");
#endif
}

// Options that do not fit change no octet.
void test_options_with_no_room_leave_the_buffer(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    const UdpOptions set = {.present = IDEMIP_UDP_HAS_MDS, .mds = 1500u};
    UdpOptionsBuildArgs args = to_build(2u, 0x1234u, &set);
    args.cap = 15u;
    TEST_ASSERT_EQUAL_UINT(0u, udp_options.build(&args));
    args.cap = 9u;
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, udp_options.build(&args), "the user data is longer than the buffer");
    args.cap = EMBED_SIZEOF(g_dgram);
    args.min_len = EMBED_SIZEOF(g_dgram) + 1u;
    TEST_ASSERT_EQUAL_UINT(0u, udp_options.build(&args));
#if EMBED_WORD_BITS > 16
    args.cap = 0x20000u;
    args.min_len = 0x10000u;
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, udp_options.build(&args), "an IP payload of 65536 octets");
#endif
    TEST_ASSERT_EQUAL_HEX8(0xEEu, g_dgram[10]);
    // The sum of the parts passes 65535, and with a word of 16 bits it is not a number of the word.
    static const embed_u8 data[1] = {0xD1u};
    const UdpOptions part = {.present = IDEMIP_UDP_HAS_FRAG, .frag_id = 1u, .frag_offset = 8u};
    args = to_build(0u, 0x1234u, &part);
    args.cap = 0xFFFFu;
    args.frag_data = data;
    args.frag_len = 0xFFF8u;
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, udp_options.build(&args), "a fragment that ends past 65535");
#endif
}

// RFC 9868 sec 25.3: "The number of non-zero TLVs allowed in such cases MUST be at least as many as the number of
// concurrent options supported with an additional few to account for unexpected unknown options".
//
// RFC 9868 sec 25.2: "excessive sequences of valid repeating options (e.g., NOPs) SHOULD detect excessive numbers of
// such occurrences and limit resources they use"
// RFC 9868 sec 25.3: "SHOULD also limit processing of TLVs, in number of non-padding options, total length, or both."
// RFC 9868 sec 25.3: "The number of non-zero TLVs allowed in such cases MUST be at least as many as the number of
// concurrent options supported with an additional few to account for unexpected unknown options but SHOULD also
// consider being adaptive and based on the implementation to avoid locking in that limit globally."
void test_a_datagram_with_too_many_options_has_none(void)
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    static embed_u8 opts[4u + (3u * IDEMIP_UDP_OPTIONS_LIMIT)] = {4u, 4u, 1u, 2u};
    embed_word len = 4u;
    // An unknown option of two octets, and a NOP that does not count.
    for (unsigned i = 1u; i < IDEMIP_UDP_OPTIONS_LIMIT; i++)
    {
        opts[len] = 9u;
        opts[len + 1u] = 2u;
        opts[len + 2u] = 1u;
        len += 3u;
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_READ, read_len(area(2u, opts, len)));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_MDS, g_out.present);
    opts[len] = 9u;
    opts[len + 1u] = 2u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_IGNORED, read_len(area(2u, opts, len + 2u)));
    expect_empty();
#endif
}
