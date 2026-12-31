// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for sixrd: the addresses of a 6rd domain, with the example that RFC 5969 sec 7.1.1 prints.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ipv6_defines.h"
#include "src/ip/sixrd.h"

#include <unity.h>

// RFC 5969 sec 7.1.1: "a CE IPv4 address of 10.100.100.1, a BR IPv4 address of 10.0.0.1, an IPv4MaskLen of 8,
// 2001:db8::/32 as the 6rdPrefix".
#define SITE 0x0A646401u
#define RELAY 0x0A000001u
#define OTHER 0x0A010203u

static const SixrdDomain g_example = {
    .prefix = {0x20u, 0x01u, 0x0Du, 0xB8u}, .relay = RELAY, .prefix_len = 32u, .mask_len = 8u};
// 2001:db8:6464:100::/56, "delegated prefix null route"
static const embed_u8 g_site_prefix[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x64u, 0x64u, 0x01u};
// 2001:db8:0:100::, "default route"
static const embed_u8 g_relay_prefix[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x00u, 0x00u, 0x01u};
static const embed_u8 g_outside[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x48u, 0x60u, [15] = 0x88u};

static embed_u8 g_packet[IDEMIP_IPV6_HDR_LEN];

void setUp(void)
{
    mmgr_buf_zero(g_packet, EMBED_SIZEOF(g_packet));
    g_packet[0] = 0x60u;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// A packet between two addresses.
static const embed_u8 *packet(const embed_u8 *src, const embed_u8 *dst)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_packet + IDEMIP_IP6_OFF_SRC, .src = src, .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_packet + IDEMIP_IP6_OFF_DST, .src = dst, .bytes = IDEMIP_IP6_ADDR_LEN);
    return g_packet;
}

// An address of the site whose router has @p site.
static void address_of(embed_u32 site, embed_u8 *out)
{
    (void)sixrd_map.delegated(&g_example, site, out);
    out[15] = 1u;
}

// The table of sec 7.1.1 has both prefixes.
//
// RFC 5969 sec 7: "For a given 6rd domain, the BR and CE MUST be configured with the following four 6rd elements."
void test_the_example_of_the_rfc(void)
{
    embed_u8 out[IDEMIP_IP6_ADDR_LEN];
    TEST_ASSERT_TRUE(sixrd_map.valid(&g_example));
    TEST_ASSERT_EQUAL_UINT8(56u, sixrd_map.delegated(&g_example, SITE, out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_site_prefix, out, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(56u, sixrd_map.delegated(&g_example, RELAY, out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_relay_prefix, out, IDEMIP_IP6_ADDR_LEN);
}

// Each length of a prefix and of a mask gives the bits in their place, one at a time, with noise past the prefix.
void test_the_bits_of_the_address_are_behind_each_prefix(void)
{
    for (embed_u8 mask = 0u; mask <= 32u; mask++)
    {
        for (embed_u8 len = 0u; (embed_u32)len + 32u - mask <= 128u; len++)
        {
            SixrdDomain domain = {.relay = RELAY, .prefix_len = len, .mask_len = mask};
            for (unsigned i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
            {
                domain.prefix[i] = 0xA5u;
            }
            embed_u8 out[IDEMIP_IP6_ADDR_LEN];
            const unsigned whole = (unsigned)len + 32u - mask;
            TEST_ASSERT_EQUAL_UINT8(whole, sixrd_map.delegated(&domain, SITE, out));
            for (unsigned bit = 0u; bit < 128u; bit++)
            {
                const unsigned got = (out[bit / 8u] >> (7u - (bit % 8u))) & 1u;
                const unsigned of_prefix = (0xA5u >> (7u - (bit % 8u))) & 1u;
                const unsigned of_site = (bit >= len && bit < whole) ? (SITE >> (31u - mask - (bit - len))) & 1u : 0u;
                TEST_ASSERT_EQUAL_UINT((bit < len) ? of_prefix : of_site, got);
            }
            // The way back: a destination in that prefix has the same IPv4 address.
            TEST_ASSERT_EQUAL_HEX32(SITE, sixrd_map.endpoint(&domain, SITE, out, EMBED_FALSE));
        }
    }
}

// A packet inside the domain goes to the router of its site, and each other one to the relay. A router in the hub and
// spoke mode has the relay for both.
//
// RFC 7084 sec 4.4.1: "the CE router MUST support 6rd in "hub and spoke" mode."
void test_the_end_of_the_tunnel_for_a_destination(void)
{
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    address_of(OTHER, dst);
    TEST_ASSERT_EQUAL_HEX32(OTHER, sixrd_map.endpoint(&g_example, SITE, dst, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX32(RELAY, sixrd_map.endpoint(&g_example, SITE, dst, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(RELAY, sixrd_map.endpoint(&g_example, SITE, g_outside, EMBED_FALSE));
}

// RFC 5969 sec 9.2: "If the two source addresses do not match, the packet MUST be dropped and a counter incremented to
// indicate that a potential spoofing attack may be underway."
// RFC 5969 sec 9.2: "Additionally, a CE MUST allow forwarding of packets sourced by the configured BR IPv4 address."
void test_the_two_source_addresses_of_a_packet_agree(void)
{
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    embed_u8 mine[IDEMIP_IP6_ADDR_LEN];
    address_of(OTHER, src);
    address_of(SITE, mine);
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_OK, sixrd_map.accepts(&g_example, SITE, OTHER, packet(src, mine)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_SPOOFED, sixrd_map.accepts(&g_example, SITE, OTHER + 1u, packet(src, mine)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_SPOOFED, sixrd_map.accepts(&g_example, SITE, OTHER, packet(g_outside, mine)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_OK, sixrd_map.accepts(&g_example, SITE, RELAY, packet(g_outside, mine)));
}

// RFC 5969 sec 9.2: "By default, the CE router MUST drop packets received on the 6rd virtual interface (i.e., after
// decapsulation of IPv4) for IPv6 destinations not within its own 6rd delegated prefix."
void test_a_packet_for_another_site_does_not_go_on(void)
{
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    address_of(OTHER, dst);
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_ELSEWHERE, sixrd_map.accepts(&g_example, SITE, RELAY, packet(g_outside, dst)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_ELSEWHERE,
                          sixrd_map.accepts(&g_example, SITE, RELAY, packet(g_outside, g_outside)));
    // Positive control: the same packet for this site goes on.
    address_of(SITE, dst);
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_OK, sixrd_map.accepts(&g_example, SITE, RELAY, packet(g_outside, dst)));
}

// RFC 4213 sec 3.6: "After the decapsulation, the node MUST silently discard a packet with an invalid IPv6 source
// address." The section has four kinds, and the unspecified address is in none of them.
// RFC 4213 sec 3.6: "The list of invalid source addresses SHOULD include at least"
void test_a_source_address_that_is_never_valid(void)
{
    static const embed_u8 bad[4][IDEMIP_IP6_ADDR_LEN] = {
        {0xFFu, 0x02u, [15] = 1u},               // multicast
        {[15] = 1u},                             // loopback
        {[12] = 192u, 0u, 2u, 1u},               // IPv4-compatible
        {[10] = 0xFFu, 0xFFu, 192u, 0u, 2u, 1u}, // IPv4-mapped
    };
    static const embed_u8 unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};
    embed_u8 mine[IDEMIP_IP6_ADDR_LEN];
    address_of(SITE, mine);
    for (unsigned i = 0u; i < 4u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_SOURCE, sixrd_map.accepts(&g_example, SITE, RELAY, packet(bad[i], mine)));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_OK, sixrd_map.accepts(&g_example, SITE, RELAY, packet(unspecified, mine)));
}

// RFC 5969 sec 7.1.1: "the sum of (32 - IPv4MaskLen) + 6rdPrefixLen MUST be less than or equal to 128." and "Any value
// greater than 32 is invalid."
void test_the_bounds_of_a_domain(void)
{
    SixrdDomain domain = g_example;
    domain.mask_len = 0u;
    domain.prefix_len = 96u;
    TEST_ASSERT_TRUE(sixrd_map.valid(&domain)); // 96 and 32 are 128
    domain.prefix_len = 97u;
    TEST_ASSERT_FALSE(sixrd_map.valid(&domain));
    domain.prefix_len = 128u;
    domain.mask_len = 32u;
    TEST_ASSERT_TRUE(sixrd_map.valid(&domain));
    domain.mask_len = 33u;
    TEST_ASSERT_FALSE(sixrd_map.valid(&domain));
    domain = g_example;
    domain.relay = 0u;
    TEST_ASSERT_FALSE(sixrd_map.valid(&domain));
    embed_u8 out[IDEMIP_IP6_ADDR_LEN];
    TEST_ASSERT_EQUAL_UINT8(0u, sixrd_map.delegated(&domain, SITE, out));
    // A prefix of 200 bits is in no address, so nothing goes and nothing comes.
    domain = g_example;
    domain.prefix_len = 200u;
    address_of(SITE, out);
    TEST_ASSERT_EQUAL_HEX32(0u, sixrd_map.endpoint(&domain, SITE, out, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_SIXRD_ELSEWHERE, sixrd_map.accepts(&domain, SITE, RELAY, packet(g_outside, out)));
}

// RFC 5969 sec 7.1.1: "The bits in the prefix after the 6rdPrefixlen number of bits are reserved and MUST be
// initialized to zero by the sender and ignored by the receiver."
// RFC 5969 sec 7.1.1: "In such a case, a CE MUST support at least one BR IPv4 address and MAY support more than one."
void test_the_option_of_dhcpv4(void)
{
    embed_u8 content[26] = {8u, 32u, 0x20u, 0x01u, 0x0Du, 0xB8u, 0xFFu, [18] = 10u, 0u, 0u, 1u, 10u, 0u, 0u, 2u};
    SixrdDomain got = {.mask_len = 99u};
    TEST_ASSERT_TRUE(sixrd_map.option(content, IDEMIP_SIXRD_DHCP4_OPTION_MIN, &got));
    TEST_ASSERT_EQUAL_HEX32(RELAY, got.relay);
    TEST_ASSERT_EQUAL_UINT8(8u, got.mask_len);
    TEST_ASSERT_EQUAL_UINT8(32u, got.prefix_len);
    embed_u8 out[IDEMIP_IP6_ADDR_LEN];
    TEST_ASSERT_EQUAL_UINT8(56u, sixrd_map.delegated(&got, SITE, out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_site_prefix, out, IDEMIP_IP6_ADDR_LEN);
    // More than one relay: the first one counts.
    TEST_ASSERT_TRUE(sixrd_map.option(content, 26u, &got));
    TEST_ASSERT_EQUAL_HEX32(RELAY, got.relay);
    // A length that is short or has a part of an address, and a mask that is not valid, change nothing.
    got.relay = 7u;
    TEST_ASSERT_FALSE(sixrd_map.option(content, 21u, &got));
    TEST_ASSERT_FALSE(sixrd_map.option(content, 24u, &got));
    content[0] = 33u;
    TEST_ASSERT_FALSE(sixrd_map.option(content, IDEMIP_SIXRD_DHCP4_OPTION_MIN, &got));
    TEST_ASSERT_EQUAL_HEX32(7u, got.relay);
}
