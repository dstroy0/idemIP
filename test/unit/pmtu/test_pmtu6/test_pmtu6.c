// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 8201 sec 4 and sec 5.2: what a Packet Too Big says of a path. The RFC prints no example message, so each case
// states one of its sentences.

#include "src/pmtu/pmtu6.h"

#include "src/icmp/icmpv6.h"
#include "src/ip/ipv6.h"
#include "support/borrows.h"
#include <unity.h>

// 2001:db8::1 and 2001:db8::ff, of the RFC 3849 documentation prefix.
static const uint8_t g_dst[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x01u};
static const uint8_t g_last[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0xFFu};

static uint8_t g_msg[192];

void setUp(void)
{
    mmgr_buf_zero(g_msg, sizeof g_msg);
}

void tearDown(void)
{
}

// A message with a quoted IPv6 header, and its octets.
static size_t build(uint8_t type, uint8_t code, uint32_t mtu, uint8_t next_hdr)
{
    g_msg[0] = type;
    g_msg[1] = code;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + 4, .val = mtu, .width = MMGR_ENDIAN_32);
    uint8_t *const quote = g_msg + IDEMIP_ICMP6_ERR_HDR_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = quote, .val = 0x60000000u, .width = MMGR_ENDIAN_32);
    quote[6] = next_hdr;
    quote[7] = 64u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = quote + IDEMIP_IP6_OFF_DST, .src = g_dst, .bytes = 16u);
    return IDEMIP_PMTU6_MSG_MIN;
}

// A Routing header of RFC 8200 sec 4.4 with one address.
static size_t add_routing(size_t at, uint8_t segments_left)
{
    g_msg[at] = IDEMIP_IP6_NH_NONE;
    g_msg[at + 1u] = 2u;
    g_msg[at + 2u] = 4u;
    g_msg[at + 3u] = segments_left;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + at + 8u, .src = g_last, .bytes = 16u);
    return at + 24u;
}

// RFC 4443 sec 3.2 has the Code "ignored by the receiver".
void test_the_path_of_a_message(void)
{
    for (unsigned code = 0u; code < 3u; code++)
    {
        const size_t len = build(IDEMIP_ICMP6_PACKET_TOO_BIG, (uint8_t)(code * 0x7Fu), 1400u, IDEMIP_IP6_NH_UDP);
        const uint8_t *const dst = pmtu6.destination(g_msg, len);
        TEST_ASSERT_EQUAL_PTR(idemip_ip6_dst(g_msg + IDEMIP_ICMP6_ERR_HDR_LEN), dst);
        TEST_ASSERT_EQUAL_UINT16(1400u, pmtu6.estimate(g_msg, 1500u));
    }
}

void test_a_message_that_says_nothing_of_a_path(void)
{
    const size_t len = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1400u, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_NULL(pmtu6.destination(NULL, len));
    TEST_ASSERT_NULL(pmtu6.destination(g_msg, len - 1u));
    g_msg[IDEMIP_ICMP6_ERR_HDR_LEN] = 0x40u;
    TEST_ASSERT_NULL(pmtu6.destination(g_msg, len));
    (void)build(IDEMIP_ICMP6_DEST_UNREACHABLE, 0u, 1400u, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_NULL(pmtu6.destination(g_msg, len));
}

// RFC 8201 sec 4: "If a node receives a Packet Too Big message reporting a next-hop MTU that is less than the IPv6
// minimum link MTU, it must discard it." RFC 8021 sec 4 has the same rule.
//
// RFC 8201 sec 4: "A node must not reduce its estimate of the Path MTU below the IPv6 minimum link MTU on receipt of a
// Packet Too Big message."
void test_an_mtu_below_the_minimum_is_no_message(void)
{
    size_t len = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1279u, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_NULL(pmtu6.destination(g_msg, len));
    len = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 0u, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_NULL(pmtu6.destination(g_msg, len));
    len = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1280u, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_NOT_NULL(pmtu6.destination(g_msg, len));
    TEST_ASSERT_EQUAL_UINT16(1280u, pmtu6.estimate(g_msg, 1500u));
}

// RFC 8201 sec 4: "A node must not increase its estimate of the Path MTU in response to the contents of a Packet Too
// Big message."
//
// RFC 8201 sec 6: "must not raise its estimate of the PMTU based on a Packet Too Big message"
void test_a_message_never_raises_the_estimate(void)
{
    const uint32_t reported[] = {1400u, 1401u, 9000u, 0x10000u + 1300u, 0xFFFFFFFFu};
    for (size_t i = 0u; i < sizeof reported / sizeof reported[0]; i++)
    {
        (void)build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, reported[i], IDEMIP_IP6_NH_UDP);
        TEST_ASSERT_EQUAL_UINT16(1400u, pmtu6.estimate(g_msg, 1400u));
    }
}

// The note of RFC 8201 sec 5.2: "If Segments Left is equal to zero, the destination address is in the Destination
// Address field in the IPv6 header. If Segments Left is greater than zero, the destination address is the last address
// (Address[n]) in the Routing header."
void test_a_routing_header_can_name_the_path(void)
{
    const size_t at = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1400u, IDEMIP_IP6_NH_ROUTING);
    size_t len = add_routing(at, 0u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_dst, pmtu6.destination(g_msg, len), 16u);
    len = add_routing(at, 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_last, pmtu6.destination(g_msg, len), 16u);
    // One with no room for an address has none.
    g_msg[at + 1u] = 1u;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_dst, pmtu6.destination(g_msg, len), 16u);
}

void test_a_routing_header_behind_another_header(void)
{
    // The Reserved octet of a Fragment header is no length (RFC 8200 sec 4.5).
    size_t at = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1400u, IDEMIP_IP6_NH_FRAGMENT);
    g_msg[at] = IDEMIP_IP6_NH_ROUTING;
    g_msg[at + 1u] = 0xFFu;
    size_t len = add_routing(at + 8u, 2u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_last, pmtu6.destination(g_msg, len), 16u);

    // A Destination Options header of 16 octets, whose octet 3 is not Segments Left.
    setUp();
    at = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1400u, IDEMIP_IP6_NH_DSTOPTS);
    g_msg[at] = IDEMIP_IP6_NH_ROUTING;
    g_msg[at + 1u] = 1u;
    g_msg[at + 3u] = 12u;
    len = add_routing(at + 16u, 1u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_last, pmtu6.destination(g_msg, len), 16u);
}

// RFC 4443 sec 3.2 quotes no more than has room, so the quote can stop in a header.
void test_a_quote_that_stops_in_a_header(void)
{
    const size_t at = build(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1400u, IDEMIP_IP6_NH_ROUTING);
    const size_t len = add_routing(at, 1u);
    for (size_t cut = at; cut < len; cut++)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_dst, pmtu6.destination(g_msg, cut), 16u);
    }
}
