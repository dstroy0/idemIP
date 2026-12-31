// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 894, Ethernet II framing for IP. RFC 894 prints no octet figure, so the byte values it
// actually fixes are the IPv4 type code 0800 ("Frame Format"), the broadcast address
// FF-FF-FF-FF-FF-FF ("Address Mappings"), and the two data field bounds 46 and 1500. The header
// layout itself comes from RFC 2464 sec 3, whose figure draws the two 48-bit addresses and the
// 16-bit type code; the ARP type code comes from RFC 1042 "Frame Format and MAC Level Issues",
// which prints the Assigned Numbers values in decimal. The addresses in the frame vectors below are
// arbitrary locally administered ones: only their positions are asserted, never their values.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ethernet/ethernet.h"

#include "src/ethernet/ethernet_defines.h"
#include "support/fill_bytes.h"
#include <unity.h>

// A frame, and a canary past the longest one RFC 894 allows so a write off the end is visible.
#define CANARY 0x5Au
#define FRAME_CAP ((embed_word)IDEMIP_ETH_FRAME_MAX)
static embed_u8 frame[IDEMIP_ETH_FRAME_MAX + 8];

static const embed_u8 vec_dst[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
static const embed_u8 vec_src[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 vec_broadcast[IDEMIP_MAC_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

// The 14 octets an IPv4 frame carries with those two addresses: dst, src, then 08 00.
static const embed_u8 vec_ip4_header[IDEMIP_ETH_HDR_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02,
                                                            0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00};

void setUp(void)
{
    mmgr_buf_zero(frame, FRAME_CAP);
    fill_bytes(frame + FRAME_CAP, CANARY, EMBED_SIZEOF(frame) - FRAME_CAP);
}

void tearDown(void)
{
    for (embed_word i = FRAME_CAP; i < EMBED_SIZEOF(frame); i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, frame[i], "a write landed past IDEMIP_ETH_FRAME_MAX");
    }
}

// --- the type codes ----------------------------------------------------------

// RFC 894 "Frame Format": "The type field of the Ethernet frame must contain the value hexadecimal
// 0800."
void test_rfc894_ipv4_type_code_is_0800(void)
{
    TEST_ASSERT_EQUAL_HEX16(0x0800u, IDEMIP_ETHERTYPE_IPV4);
    idemip_eth_build(frame, vec_dst, vec_src, IDEMIP_ETHERTYPE_IPV4);
    TEST_ASSERT_EQUAL_HEX8(0x08u, frame[IDEMIP_ETH_OFF_TYPE]);
    TEST_ASSERT_EQUAL_HEX8(0x00u, frame[IDEMIP_ETH_OFF_TYPE + 1u]);
    TEST_ASSERT_EQUAL_HEX16(0x0800u, idemip_eth_type(frame));
}

// RFC 1042 "Frame Format and MAC Level Issues": "the remaining 16 bits are the EtherType from
// Assigned Numbers [7] (IP = 2048, ARP = 2054)". RFC 826 itself names the value only symbolically,
// as ether_type$ADDRESS_RESOLUTION, so this is where the number comes from.
void test_rfc1042_assigned_type_codes_in_decimal(void)
{
    TEST_ASSERT_EQUAL_UINT16(2048u, IDEMIP_ETHERTYPE_IPV4);
    TEST_ASSERT_EQUAL_UINT16(2054u, IDEMIP_ETHERTYPE_ARP);
    TEST_ASSERT_EQUAL_HEX16(0x0806u, IDEMIP_ETHERTYPE_ARP);

    idemip_eth_build(frame, vec_broadcast, vec_src, IDEMIP_ETHERTYPE_ARP);
    TEST_ASSERT_EQUAL_HEX8(0x08u, frame[IDEMIP_ETH_OFF_TYPE]);
    TEST_ASSERT_EQUAL_HEX8(0x06u, frame[IDEMIP_ETH_OFF_TYPE + 1u]);
}

// RFC 2464 sec 3 prints the type code as a bit figure: 1 0 0 0 0 1 1 0 1 1 0 1 1 1 0 1. Assembled
// most significant bit first, that is the 86DD the same section states in hex.
void test_rfc2464_ipv6_type_code_bit_figure(void)
{
    const embed_u8 bits[16] = {1, 0, 0, 0, 0, 1, 1, 0, 1, 1, 0, 1, 1, 1, 0, 1};
    embed_u16 assembled = 0u;
    for (embed_word i = 0; i < 16; i++)
    {
        assembled = (embed_u16)((assembled << 1) | bits[i]);
    }
    TEST_ASSERT_EQUAL_HEX16(0x86DDu, assembled);
    TEST_ASSERT_EQUAL_HEX16(assembled, IDEMIP_ETHERTYPE_IPV6);

    idemip_eth_build(frame, vec_dst, vec_src, IDEMIP_ETHERTYPE_IPV6);
    TEST_ASSERT_EQUAL_HEX8(0x86u, frame[IDEMIP_ETH_OFF_TYPE]);
    TEST_ASSERT_EQUAL_HEX8(0xDDu, frame[IDEMIP_ETH_OFF_TYPE + 1u]);
    TEST_ASSERT_EQUAL_HEX16(0x86DDu, idemip_eth_type(frame));
}

// --- the layout --------------------------------------------------------------

// RFC 2464 sec 3: "The Ethernet header contains the Destination and Source Ethernet addresses and
// the Ethernet type code", two 48-bit addresses then one 16-bit code, 14 octets in all.
void test_header_is_two_addresses_then_a_type_code(void)
{
    TEST_ASSERT_EQUAL_UINT(14u, IDEMIP_ETH_HDR_LEN);
    TEST_ASSERT_EQUAL_UINT(6u, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ETH_OFF_DST);
    TEST_ASSERT_EQUAL_UINT(6u, IDEMIP_ETH_OFF_SRC);
    TEST_ASSERT_EQUAL_UINT(12u, IDEMIP_ETH_OFF_TYPE);
    TEST_ASSERT_EQUAL_UINT(14u, IDEMIP_ETH_OFF_PAYLOAD);
}

// An accessor hands back a pointer into the frame, so a field is read where it lies and nothing is
// copied out of the DMA buffer.
void test_addresses_are_read_in_place(void)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = frame, .at = vec_ip4_header, .size = EMBED_SIZEOF(vec_ip4_header));
    TEST_ASSERT_EQUAL_PTR(frame + 0, idemip_eth_dst(frame));
    TEST_ASSERT_EQUAL_PTR(frame + 6, idemip_eth_src(frame));
    TEST_ASSERT_EQUAL_PTR(frame + 14, idemip_eth_payload(frame));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec_dst, idemip_eth_dst(frame), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec_src, idemip_eth_src(frame), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX16(0x0800u, idemip_eth_type(frame));
}

// The engine puts a frame wherever its descriptor points, so the type code is assembled from its
// two octets and reads the same at every address, aligned or not.
void test_type_code_reads_the_same_at_any_frame_address(void)
{
    for (embed_word off = 0; off < 4; off++)
    {
        mmgr_buf_zero(frame, FRAME_CAP);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = frame + off, .at = vec_ip4_header,
                   .size = EMBED_SIZEOF(vec_ip4_header));
        TEST_ASSERT_EQUAL_HEX16(0x0800u, idemip_eth_type(frame + off));
        TEST_ASSERT_EQUAL_UINT8_ARRAY(vec_src, idemip_eth_src(frame + off), IDEMIP_MAC_LEN);
    }
}

// --- build -------------------------------------------------------------------

// RFC 1042: "all hosts must be able to communicate using the standard (non-trailer) method." The header of IP is right
// behind this one.
void test_build_writes_exactly_the_header(void)
{
    fill_bytes(frame, 0xC3, FRAME_CAP);
    idemip_eth_build(frame, vec_dst, vec_src, IDEMIP_ETHERTYPE_IPV4);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec_ip4_header, frame, IDEMIP_ETH_HDR_LEN);
    // The data field is the caller's, so build did not touch the first octet of it.
    TEST_ASSERT_EQUAL_HEX8(0xC3u, frame[IDEMIP_ETH_OFF_PAYLOAD]);
}

void test_build_then_parse_round_trips(void)
{
    idemip_eth_build(frame, vec_src, vec_dst, IDEMIP_ETHERTYPE_ARP);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec_src, idemip_eth_dst(frame), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(vec_dst, idemip_eth_src(frame), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_ARP, idemip_eth_type(frame));
}

// --- the broadcast address ---------------------------------------------------

// RFC 894 "Address Mappings", Broadcast Address: "the broadcast Ethernet address (of all binary
// ones, FF-FF-FF-FF-FF-FF hex)".
void test_broadcast_address_is_all_ones(void)
{
    TEST_ASSERT_TRUE(idemip_eth_is_broadcast(vec_broadcast));
    TEST_ASSERT_FALSE(idemip_eth_is_broadcast(vec_dst));

    // One octet short of all ones is not the broadcast address, at any of the six positions.
    for (embed_word i = 0; i < IDEMIP_MAC_LEN; i++)
    {
        embed_u8 mac[IDEMIP_MAC_LEN];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = mac, .at = vec_broadcast, .size = EMBED_SIZEOF(mac));
        mac[i] = 0xFEu;
        TEST_ASSERT_FALSE_MESSAGE(idemip_eth_is_broadcast(mac), "an address with one clear bit read as broadcast");
    }

    // A multicast address with the group bit set is not the broadcast address either.
    const embed_u8 ip4_multicast[IDEMIP_MAC_LEN] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0x01};
    TEST_ASSERT_FALSE(idemip_eth_is_broadcast(ip4_multicast));
}

void test_a_broadcast_destination_is_recognized_in_a_frame(void)
{
    idemip_eth_build(frame, vec_broadcast, vec_src, IDEMIP_ETHERTYPE_ARP);
    TEST_ASSERT_TRUE(idemip_eth_is_broadcast(idemip_eth_dst(frame)));
    TEST_ASSERT_FALSE(idemip_eth_is_broadcast(idemip_eth_src(frame)));
}

// --- the data field bounds ---------------------------------------------------

// RFC 894: "The minimum length of the data field of a packet sent over an Ethernet is 46 octets."
void test_min_payload_is_46_octets(void)
{
    TEST_ASSERT_EQUAL_UINT(46u, IDEMIP_ETH_MIN_PAYLOAD);
    TEST_ASSERT_EQUAL_UINT(60u, IDEMIP_ETH_FRAME_MIN);
    TEST_ASSERT_EQUAL_UINT(46u, idemip_eth_padded_payload(0u));
    TEST_ASSERT_EQUAL_UINT(46u, idemip_eth_padded_payload(45u));
    TEST_ASSERT_EQUAL_UINT(46u, idemip_eth_padded_payload(46u));
    TEST_ASSERT_EQUAL_UINT(47u, idemip_eth_padded_payload(47u));
    TEST_ASSERT_EQUAL_UINT(60u, idemip_eth_frame_len(0u));
    TEST_ASSERT_EQUAL_UINT(60u, idemip_eth_frame_len(46u));
    TEST_ASSERT_EQUAL_UINT(61u, idemip_eth_frame_len(47u));
}

// RFC 894: "the maximum length of an IP datagram sent over an Ethernet is 1500 octets."
void test_max_payload_is_1500_octets(void)
{
    TEST_ASSERT_EQUAL_UINT(1500u, IDEMIP_ETH_MAX_PAYLOAD);
    TEST_ASSERT_EQUAL_UINT(1514u, IDEMIP_ETH_FRAME_MAX);
    TEST_ASSERT_EQUAL_UINT(1514u, idemip_eth_frame_len(1500u));
}

// RFC 894: "If necessary, the data field should be padded (with octets of zero) to meet the
// Ethernet minimum frame size."
void test_pad_zeroes_the_shortfall(void)
{
    fill_bytes(frame, 0xFF, FRAME_CAP);
    idemip_eth_build(frame, vec_dst, vec_src, IDEMIP_ETHERTYPE_IPV4);
    fill_bytes(frame + IDEMIP_ETH_OFF_PAYLOAD, 0xAA, 4u);

    TEST_ASSERT_EQUAL_UINT(46u, idemip_eth_pad(frame, 4u));

    // The four data octets survived, the 42 pad octets are zero, and nothing past 60 moved.
    for (embed_word i = 0; i < 4u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0xAAu, frame[IDEMIP_ETH_OFF_PAYLOAD + i]);
    }
    for (embed_word i = 4u; i < IDEMIP_ETH_MIN_PAYLOAD; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, frame[IDEMIP_ETH_OFF_PAYLOAD + i], "the pad is not zero");
    }
    TEST_ASSERT_EQUAL_HEX8(0xFFu, frame[IDEMIP_ETH_FRAME_MIN]);
}

// A data field already at or past 46 octets needs no pad, so nothing is written.
void test_a_full_length_payload_is_not_padded(void)
{
    fill_bytes(frame, 0xC3, FRAME_CAP);
    idemip_eth_build(frame, vec_dst, vec_src, IDEMIP_ETHERTYPE_IPV4);

    TEST_ASSERT_EQUAL_UINT(46u, idemip_eth_pad(frame, 46u));
    for (embed_word i = 0; i < IDEMIP_ETH_MIN_PAYLOAD; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, frame[IDEMIP_ETH_OFF_PAYLOAD + i], "pad wrote over the data field");
    }

    TEST_ASSERT_EQUAL_UINT(1500u, idemip_eth_pad(frame, 1500u));
    TEST_ASSERT_EQUAL_HEX8(0xC3u, frame[IDEMIP_ETH_FRAME_MAX - 1u]);
}

// RFC 894: "The data field contains the IP header followed immediately by the IP data", so the
// datagram starts at the fifteenth octet of the frame.
void test_payload_follows_the_header(void)
{
    idemip_eth_build(frame, vec_dst, vec_src, IDEMIP_ETHERTYPE_IPV4);
    frame[IDEMIP_ETH_OFF_PAYLOAD] = 0x45u; // an IPv4 version and IHL, RFC 791 sec 3.1
    TEST_ASSERT_EQUAL_PTR(frame + IDEMIP_ETH_HDR_LEN, idemip_eth_payload(frame));
    TEST_ASSERT_EQUAL_HEX8(0x45u, *idemip_eth_payload(frame));
}

// RFC 1042 puts an EtherType behind eight octets: "the assigned global SAP value for SNAP" in both
// SAP fields, the "Unnumbered Information format, control code 3", and a zero Organization Code. A
// header differing in any one of those six octets is not that header, so each is read.
void test_the_snap_header_is_read_octet_by_octet(void)
{
    embed_u8 llc[8];
    static const embed_u8 good[8] = {0xAAu, 0xAAu, 0x03u, 0u, 0u, 0u, 0x08u, 0x00u};
    EMBED_CALL(proxim.read, ProximusCfg, .dst = llc, .at = good, .size = EMBED_SIZEOF(llc));
    TEST_ASSERT_TRUE_MESSAGE(idemip_llc_is_snap(llc), "the header RFC 1042 gives was not read as one");

    // One octet at a time, each of the six the test reads.
    static const embed_u8 at[6] = {IDEMIP_LLC_OFF_DSAP, IDEMIP_LLC_OFF_SSAP,     IDEMIP_LLC_OFF_CONTROL,
                                   IDEMIP_LLC_OFF_ORG,  IDEMIP_LLC_OFF_ORG + 1u, IDEMIP_LLC_OFF_ORG + 2u};
    for (unsigned k = 0; k < 6u; k++)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = llc, .at = good, .size = EMBED_SIZEOF(llc));
        llc[at[k]] = (embed_u8)(llc[at[k]] + 1u);
        TEST_ASSERT_FALSE_MESSAGE(idemip_llc_is_snap(llc), "a header differing from RFC 1042's was read as one");
    }
}
