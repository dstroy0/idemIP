// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for ip6_options: each limit of RFC 8504 sec 5.3, at its bound and one past it.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip6_options.h"
#include "src/ip/ipv6_defines.h"

#include <unity.h>

#define HBH IDEMIP_IP6_NH_HOPOPT
#define DST IDEMIP_IP6_NH_DSTOPTS
#define PADN IDEMIP_IP6_OPT_PADN
#define SKIP 0x1Eu // RFC 4727 sec 8: an experimental option type with the action bits 00

static embed_u8 g_packet[512];
static embed_word g_len;     // the octets of the packet up to now
static embed_word g_next_at; // the Next Header field that the next header goes in

// The limits that the section prints.
static const Ip6OptionLimits g_limits = {.pad1_max = 7u, .padn_max = 7u, .count_max = 8u};

void setUp(void)
{
    mmgr_buf_zero(g_packet, EMBED_SIZEOF(g_packet));
    g_packet[0] = 0x60u;
    g_packet[IDEMIP_IP6_OFF_NEXT_HDR] = IDEMIP_IP6_NH_NONE;
    g_len = IDEMIP_IPV6_HDR_LEN;
    g_next_at = IDEMIP_IP6_OFF_NEXT_HDR;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// One options header at the end of the packet. The octets that @p len leaves of the last eight are options of Pad1.
static void put(embed_u8 type, const embed_u8 *options, embed_word len)
{
    const embed_word total = (len + 2u + 7u) & ~7u;
    g_packet[g_next_at] = type;
    g_next_at = g_len;
    g_packet[g_len] = IDEMIP_IP6_NH_NONE;
    g_packet[g_len + 1u] = (embed_u8)((total >> 3) - 1u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_packet + g_len + 2u, .src = options, .bytes = len);
    g_len += total;
}

static embed_bool over_of(const Ip6OptionLimits *limits)
{
    const IdemIpIp6Chain chain = idemip_ip6_walk(g_packet, g_len);
    TEST_ASSERT_TRUE(chain.ok);
    return ip6_options.over(g_packet, &chain, limits);
}

static embed_bool over(void)
{
    return over_of(&g_limits);
}

void test_a_packet_with_no_options_header_is_in_the_limits(void)
{
    TEST_ASSERT_FALSE(over());
    g_packet[IDEMIP_IP6_OFF_NEXT_HDR] = IDEMIP_IP6_NH_ROUTING;
    g_packet[40] = IDEMIP_IP6_NH_NONE;
    mmgr_buf_zero(g_packet + 41u, 23u);
    g_packet[41] = 2u; // 24 octets, and what is in them is no option
    g_len = 64u;
    TEST_ASSERT_FALSE(over());
}

// "A host MAY limit the number of consecutive PAD1 options in destination options or hop-by-hop options to 7."
//
// RFC 8504 sec 5.3: "if padding of 8 or more bytes is required, then the PADN option SHOULD be used."
void test_the_pad1_options_in_a_row(void)
{
    static const embed_u8 seven[14] = {SKIP, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, PADN, 0u, 0u, 0u, 0u};
    static const embed_u8 eight[14] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, PADN, 4u, 0u, 0u, 0u, 0u};
    static const embed_u8 apart[14] = {0u, 0u, 0u, 0u, 0u, PADN, 0u, 0u, 0u, 0u, 0u, 0u, PADN, 0u};
    put(HBH, seven, EMBED_SIZEOF(seven));
    put(DST, apart, EMBED_SIZEOF(apart));
    TEST_ASSERT_FALSE(over());
    put(DST, eight, EMBED_SIZEOF(eight));
    TEST_ASSERT_TRUE(over());
    TEST_ASSERT_FALSE(over_of(&(Ip6OptionLimits){0}));
}

// RFC 8504: "A host MAY limit the number of bytes in a PADN option to be less than 8." RFC 8200 sec 4.2 counts the type
// and the length in the octets of the padding.
//
// RFC 8504 sec 5.3: "if a PADN option is present that has a length greater than 7, the packet SHOULD be silently
// discarded."
void test_the_octets_of_a_padn_option(void)
{
    static const embed_u8 seven[14] = {PADN, 5u, 0u, 0u, 0u, 0u, 0u, PADN, 5u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 eight[14] = {PADN, 6u, 0u, 0u, 0u, 0u, 0u, 0u, PADN, 4u, 0u, 0u, 0u, 0u};
    put(HBH, seven, EMBED_SIZEOF(seven));
    TEST_ASSERT_FALSE(over());
    put(DST, eight, EMBED_SIZEOF(eight));
    TEST_ASSERT_TRUE(over());
    TEST_ASSERT_FALSE(over_of(&(Ip6OptionLimits){0}));
}

// "A host MAY impose a limit on the maximum number of non-padding options allowed in the destination options and
// hop-by-hop extension headers." The default is 8, for each header alone.
//
// RFC 8504 sec 5.3: "the maximum number SHOULD be configurable, and the default value SHOULD be set to 8."
// RFC 8504 sec 5.3: "If a packet is received and the number of destination or hop-by-hop options exceeds the limit,
// then the packet SHOULD be silently discarded."
void test_the_options_that_are_not_padding(void)
{
    embed_u8 options[22];
    for (embed_word i = 0u; i < EMBED_SIZEOF(options); i += 2u)
    {
        options[i] = (i < 16u) ? SKIP : PADN;
        options[i + 1u] = 0u;
    }
    put(HBH, options, EMBED_SIZEOF(options));
    put(DST, options, EMBED_SIZEOF(options));
    TEST_ASSERT_FALSE(over());
    options[20] = SKIP;
    put(DST, options, EMBED_SIZEOF(options));
    TEST_ASSERT_TRUE(over());
    TEST_ASSERT_FALSE(over_of(&(Ip6OptionLimits){.count_max = 9u}));
    TEST_ASSERT_FALSE(over_of(&(Ip6OptionLimits){0}));
}

// "A host MAY impose a limit on the maximum length of Destination Options or Hop-by-Hop Options extension headers."
//
// RFC 8504 sec 5.3: "This value SHOULD be configurable, and the default is to accept options of any length."
// RFC 8504 sec 5.3: "Hop Options extension header exceeds the length limit, then the packet SHOULD be silently
// discarded."
void test_the_length_of_a_header(void)
{
    static const embed_u8 options[14] = {SKIP, 12u};
    put(DST, options, EMBED_SIZEOF(options));
    TEST_ASSERT_FALSE(over());
    TEST_ASSERT_FALSE(over_of(&(Ip6OptionLimits){.header_max = 16u}));
    TEST_ASSERT_TRUE(over_of(&(Ip6OptionLimits){.header_max = 15u}));
}

// "A host MAY disallow unknown options in destination options or hop-by-hop options."
//
// RFC 8504 sec 5.3: "This SHOULD be configurable where the default is to accept unknown options and process them per
// [RFC8200]."
// RFC 8504 sec 5.3: "If a packet with unknown options is received and the host is configured to disallow them, then the
// packet SHOULD be silently discarded."
void test_the_options_that_this_node_does_not_know(void)
{
    const Ip6OptionLimits known = {.known_only = EMBED_TRUE};
    static const embed_u8 alert[6] = {IDEMIP_IP6_OPT_ROUTER_ALERT, 2u, 0u, 0u, PADN, 0u};
    static const embed_u8 other[6] = {SKIP, 4u};
    put(HBH, alert, EMBED_SIZEOF(alert));
    TEST_ASSERT_FALSE(over_of(&known));
    put(DST, other, EMBED_SIZEOF(other));
    TEST_ASSERT_TRUE(over_of(&known));
    TEST_ASSERT_FALSE(over());
    // RFC 2711 sec 2.1 has the Router Alert in the other header alone.
    setUp();
    put(DST, alert, EMBED_SIZEOF(alert));
    TEST_ASSERT_TRUE(over_of(&known));
    // Another type in the Hop-by-Hop Options header, and then the type of the Router Alert with a length that it has
    // not.
    setUp();
    put(HBH, other, EMBED_SIZEOF(other));
    TEST_ASSERT_TRUE(over_of(&known));
    static const embed_u8 long_alert[6] = {IDEMIP_IP6_OPT_ROUTER_ALERT, 4u};
    setUp();
    put(HBH, long_alert, EMBED_SIZEOF(long_alert));
    TEST_ASSERT_TRUE(over_of(&known));
}

// The walk stops its own test of the options at the first one that the node refuses. A length behind that one can be
// wrong, and nothing past the header is read.
void test_an_option_that_runs_past_its_header_ends_the_test(void)
{
    static const embed_u8 refused[6] = {0x9Eu, 1u, 0u, PADN, 0u, 0u};
    static const embed_u8 runs[6] = {PADN, 200u, 0u, 0u, 0u, 0u};
    static const embed_u8 cut[6] = {PADN, 3u, 0u, 0u, 0u, PADN};
    put(HBH, refused, EMBED_SIZEOF(refused));
    put(DST, runs, EMBED_SIZEOF(runs));
    TEST_ASSERT_FALSE(over());
    put(DST, cut, EMBED_SIZEOF(cut));
    TEST_ASSERT_FALSE(over());
}

// RFC 8200 sec 4.5: the octets behind a Fragment header with an offset are a part of the packet, and no header.
void test_the_octets_of_a_later_fragment_are_no_options(void)
{
    static const embed_u8 options[6] = {0u};
    static const embed_u8 many[14] = {0u};
    put(HBH, options, EMBED_SIZEOF(options));
    g_packet[g_next_at] = IDEMIP_IP6_NH_FRAGMENT;
    idemip_ip6_frag_build(g_packet + g_len, DST, 8u, EMBED_FALSE, 7u);
    g_len += 8u;
    const embed_word fragment = g_len;
    g_len += 2u + EMBED_SIZEOF(many);
    g_packet[fragment + 1u] = 1u;
    TEST_ASSERT_FALSE(over());
    // The same octets in the first fragment are the header.
    idemip_ip6_frag_build(g_packet + fragment - 8u, DST, 0u, EMBED_TRUE, 7u);
    g_packet[fragment] = IDEMIP_IP6_NH_NONE;
    TEST_ASSERT_TRUE(over());
}
