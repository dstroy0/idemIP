// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The way of a datagram through a router: RFC 1812 sec 5.2.1 and RFC 8200 sec 3. Each case gives the unit one datagram
// for another host, and reads the frames of the two rings, the message for the source, and the counters.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/core/forward.h"

#include "src/icmp/icmp.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "support/router.h"
#include "support/wire_audit.h"
#include <unity.h>

static ForwardIo *io(void)
{
    return IDEMIP_FORWARD_IO(r.forward);
}

static ForwardInputArgs arrival(embed_u8 netif)
{
    return (ForwardInputArgs){
        .datagram = r_in + IDEMIP_ETH_HDR_LEN, .link_dst = r_mac[netif], .now_ms = ROUTER_NOW, .netif = netif};
}

static IdemIpStatus input(const ForwardInputArgs *args)
{
    io()->input_args = *args;
    Forward.input(r.forward);
    return io()->status;
}

static IdemIpStatus from(embed_u8 netif)
{
    const ForwardInputArgs args = arrival(netif);
    return input(&args);
}

static void owes(embed_u8 type, embed_u8 code, embed_u32 word)
{
    TEST_ASSERT_TRUE_MESSAGE(io()->owed, "the source gets no message");
    TEST_ASSERT_EQUAL_UINT8(type, io()->owed_type);
    TEST_ASSERT_EQUAL_UINT8(code, io()->owed_code);
    TEST_ASSERT_EQUAL_HEX32(word, io()->owed_word);
}

static void silent(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_FALSE_MESSAGE(io()->owed, "the source gets a message");
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
}

void setUp(void)
{
    wire_audit_excused = 0u;
    router_up();
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- IPv4 --------------------------------------------------------------------

#if IDEMIP_ENABLE_IPV4
static void set_ttl(embed_u8 *ip, embed_u8 ttl)
{
    idemip_ip4_set_ttl(ip, ttl);
    idemip_ip4_recksum(ip);
}
#endif

// RFC 1812 sec 5.3.1: "Each router (or other module) that handles a packet MUST decrement the TTL by at least one". The
// frame that came stays as it was, because an ICMP message quotes it.
//
// RFC 1812 sec 5.3.1: "When a router forwards a packet, it MUST reduce the TTL by at least one."
void test_a_datagram_goes_on_with_one_less_time_to_live(void)
{
#if IDEMIP_ENABLE_IPV4
    static embed_u8 before[IDEMIP_ETH_FRAME_MAX];
    static const embed_u32 dst[2] = {R4_HOST1, R4_FAR};
    static const embed_u8 *const mac[2] = {r_host_mac[1], r_gateway_mac};
    for (unsigned i = 0u; i < 2u; i++)
    {
        embed_u8 *const ip = r_datagram4(R4_HOST0, dst[i], 0u, 100u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = before, .src = r_in, .bytes = EMBED_SIZEOF(before));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        TEST_ASSERT_FALSE(io()->owed);
        TEST_ASSERT_EQUAL_MEMORY(before, r_in, EMBED_SIZEOF(before));
        const embed_u8 *const out = r_sent(i, 1u, mac[i]);
        set_ttl(ip, 63u);
        TEST_ASSERT_EQUAL_MEMORY(ip, out, 120u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(out, 120u));
    }
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP4_OUT_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_IP4_IN_NO_ROUTES));
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// Two datagrams with the DF bit and one Identification go on, and each keeps the two.
//
// RFC 6864 sec 4.1: "All devices that examine IPv4 headers MUST ignore the IPv4 ID field of atomic datagrams."
// RFC 6864 sec 4.3: "IPv4 datagram transit devices MUST NOT clear the DF bit."
void test_a_router_leaves_the_identification_and_the_df_bit(void)
{
#if IDEMIP_ENABLE_IPV4
    for (unsigned i = 0u; i < 2u; i++)
    {
        embed_u8 *const ip = r_datagram4(R4_HOST0, R4_HOST1, 0u, 100u);
        ip[IDEMIP_IP4_OFF_FLAGS_FRAG] |= 0x40u;
        set_ttl(ip, 64u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        const embed_u8 *const out = r_sent(i, 1u, r_host_mac[1]);
        TEST_ASSERT_TRUE(idemip_ip4_df(out));
        TEST_ASSERT_EQUAL_HEX16(0x1234u, idemip_ip4_id(out));
    }
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 4.3.3.1, sec 4.3.3.4 and RFC 1191 sec 4: what the source hears of a datagram that goes no further.
//
// RFC 1812 sec 5.2.4.3: "the packet MUST be discarded and an appropriate ICMP error generated"
// RFC 1812 sec 5.2.7.1: "A router MUST be able to generate ICMP Destination Unreachable messages and SHOULD choose a
// response code that most closely matches the reason the message is being generated."
// RFC 1812 sec 5.2.7.1: "This code SHOULD NOT be generated since it would imply on the part of the router that the
// destination network does not exist (net unreachable code 0 SHOULD be used in place of code 6)"
// RFC 1812 sec 5.2.7.1: "Routers SHOULD NOT generate Code 8; whichever of Codes 0 (Network Unreachable) and 1 (Host
// Unreachable) is appropriate SHOULD be used instead."
// RFC 1812 sec 5.2.7.1: "A router MUST use this modified form when originating Code 4 Destination Unreachable
// messages."
void test_the_message_for_a_datagram_that_goes_no_further(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *ip = r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
    set_ttl(ip, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS));

    // RFC 1191 sec 4 has the MTU of the next hop in the message.
    r_bind_netif(1u, 600u);
    ip = r_datagram4(R4_HOST0, R4_HOST1, 0u, 700u);
    idemip_ip4_set_flags_frag(ip, IDEMIP_IP4_FLAG_DF);
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 4u, 600u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_OUT_FRAG_REQDS));
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_OUT_FRAG_FAILS));

    // RFC 1812 sec 4.3.2.7 has no message about an ICMP error message, and the datagram is as long as before.
    ip[9] = (embed_u8)IDEMIP_IP4_PROTO_ICMP;
    ip[IDEMIP_IPV4_HDR_LEN] = (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE;
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    TEST_ASSERT_FALSE(io()->owed);
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP4_OUT_FRAG_FAILS));

    // RFC 791 sec 3.2: "Every internet module must be able to forward a datagram of 68 octets without further
    // fragmentation." So a link with a smaller MTU is no way out.
    r_bind_netif(1u, 67u);
    (void)r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_NO_ROUTES));
    r_bind_netif(1u, 600u);

    // sec 4.3.3.1: code 0 for no route, and code 11 for routes with another Type of Service alone.
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    nf->addr4_args = (NetifAddr4Args){.addr = R4_OWN1, .netmask = R4_MASK, .index = 1u};
    Netif.set_addr4(r.netif);
    (void)r_datagram4(R4_HOST0, R4_FAR, 0u, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP4_IN_NO_ROUTES));
    r_route4(R4_FAR & R4_MASK, R4_MASK, R4_GATEWAY, 1u, 0x10u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 11u, 0u);
    TEST_ASSERT_EQUAL_UINT32(3u, r_count(IDEMIP_STAT_IP4_IN_NO_ROUTES));
    TEST_ASSERT_EQUAL_UINT32(5u, r_count(IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.3.12.3: a datagram whose way is an interface that is down gets the message, and goes on when the
// interface is up.
//
// RFC 1812 sec 5.3.12.3: "The router SHOULD send ICMP destination unreachable or ICMP redirect messages, as
// appropriate, in reply to all packets that it is unable to forward due to the interface being unavailable."
void test_a_link_that_is_down_is_no_way(void)
{
#if IDEMIP_ENABLE_IPV4
    static const embed_u16 flag[2] = {IDEMIP_NETIF_FLAG_LINK_UP, IDEMIP_NETIF_FLAG_UP};
    static const embed_u32 dst[2] = {R4_HOST1, R4_FAR};
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    for (unsigned i = 0u; i < 4u; i++)
    {
        (void)r_datagram4(R4_HOST0, dst[i >> 1], 0u, 8u);
        nf->if_args = (NetifIfArgs){.clear = flag[i & 1u], .index = 1u};
        Netif.set_flags(r.netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
        owes((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 0u, 0u);
        nf->if_args = (NetifIfArgs){.set = flag[i & 1u], .index = 1u};
        Netif.set_flags(r.netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    }
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.3.4, sec 5.3.7, RFC 2644 sec 3 and RFC 3927 sec 7 discard each of these, and none of them has a
// message.
//
// RFC 1812 sec 4.3.2.7: "an ICMP error message MUST NOT be sent in any case where this memo states that a packet is to
// be silently discarded."
void test_a_datagram_that_a_router_discards_in_silence(void)
{
#if IDEMIP_ENABLE_IPV4
    typedef struct
    {
        embed_u32 src;
        embed_u32 dst;
        const embed_u8 *link;
        IdemIpStatsCounter counter;
    } Bad;
    static const embed_u8 group[IDEMIP_MAC_LEN] = {0x01u, 0u, 0x5Eu, 0u, 0u, 1u};
    static const Bad bad[] = {
        {0x7F000001u, R4_HOST1, r_mac[0], IDEMIP_STAT_IP4_IN_HDR_ERRORS},
        {R4_OWN0 | 0xFFu, R4_HOST1, r_mac[0], IDEMIP_STAT_IP4_IN_HDR_ERRORS},
        {R4_HOST0, 0xF0000001u, r_mac[0], IDEMIP_STAT_IP4_IN_ADDR_ERRORS},
        {R4_HOST0, 0xA9FE0105u, r_mac[0], IDEMIP_STAT_IP4_IN_ADDR_ERRORS},
        {R4_HOST0, 0xFFFFFFFFu, r_mac[0], IDEMIP_STAT_IP4_IN_ADDR_ERRORS},
        {R4_HOST0, R4_HOST1, r_broadcast, IDEMIP_STAT_IP4_IN_DISCARDS},
        {R4_HOST0, R4_HOST1, group, IDEMIP_STAT_IP4_IN_DISCARDS},
        {R4_HOST0, R4_OWN1 | 0xFFu, r_mac[0], IDEMIP_STAT_IP4_IN_DISCARDS},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        const embed_u32 count = r_count(bad[i].counter);
        (void)r_datagram4(bad[i].src, bad[i].dst, 0u, 8u);
        ForwardInputArgs args = arrival(0u);
        args.link_dst = bad[i].link;
        (void)input(&args);
        silent();
        TEST_ASSERT_EQUAL_UINT32(count + 1u, r_count(bad[i].counter));
    }
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS));

    // RFC 2644 sec 3 has an option for the directed broadcast, and the frame is then one for each host of the link.
    IDEMIP_IP4_FORWARD_IO(r.ip4_forward)->policy_args = (Ip4ForwardPolicyArgs){.set = IDEMIP_IP4_FORWARD_P_DIRECTED};
    Ip4Forward.set_policy(r.ip4_forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    (void)r_sent(0u, 1u, r_broadcast);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.2.6 and RFC 791 sec 3.2: a longer datagram goes in fragments.
//
// RFC 1812 sec 4.2.2.7: "Fragmentation, as described in [INTERNET:1], MUST be supported by a router."
// RFC 1812 sec 5.2.6: "a router MUST support IP fragmentation."
//
// RFC 894: "Gateway implementations MUST be prepared to accept full-length packets and fragment them if necessary."
// RFC 1042: "Gateway implementations must be prepared to accept full-length packets and fragment them when necessary."
void test_a_long_datagram_goes_in_fragments(void)
{
#if IDEMIP_ENABLE_IPV4
    r_bind_netif(1u, 600u);
    (void)r_datagram4(R4_HOST0, R4_HOST1, 0u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
    TEST_ASSERT_EQUAL_UINT16(596u, idemip_ip4_total_len(r_sent(0u, 1u, r_host_mac[1])));
    TEST_ASSERT_EQUAL_UINT16(20u + 424u, idemip_ip4_total_len(r_sent(1u, 1u, r_host_mac[1])));
    TEST_ASSERT_EQUAL_UINT8(63u, idemip_ip4_ttl(r_sent(1u, 1u, r_host_mac[1])));
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.2.7.2: a datagram that goes out by the interface that it came on, to a better gateway of its source.
//
// RFC 1812 sec 5.2.7.2: "If a router is not able to generate Code 3 Redirects then it MUST generate Code 1 Redirects in
// situations where a Code 3 Redirect is called for."
// RFC 1812 sec 5.2.7.2: "Routers MUST be able to generate the Redirect for Host message (Code 1)"
void test_a_redirect_for_a_host_of_the_same_link(void)
{
#if IDEMIP_ENABLE_IPV4
    r_route4(R4_FAR & R4_MASK, R4_MASK, R4_OTHER0, 0u, 0u);
    r_learn4(0u, R4_OTHER0, r_gateway_mac);
    (void)r_datagram4(R4_HOST0, R4_FAR, 0u, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    owes((embed_u8)IDEMIP_ICMP_REDIRECT, 1u, R4_OTHER0);
    (void)r_sent(0u, 0u, r_gateway_mac);
    // The source of this one is on another network.
    (void)r_datagram4(R4_HOST1, R4_FAR, 0u, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_FALSE(io()->owed);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.2.4.3 rule 3 has the Type of Service of the datagram in the choice of its route, and in the look for
// the way back to its source.
void test_the_type_of_service_is_in_the_choice_of_a_route(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
    idemip_ip4_set_tos(ip, 0x10u);
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    const Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(r.ip4_route);
    TEST_ASSERT_EQUAL_HEX8(0x10u, table->lookup_args.tos);
    TEST_ASSERT_TRUE(table->lookup_args.forwarding);
#if IDEMIP_ENABLE_IP4_REVERSE_PATH
    io()->if_args.index = 0u;
    io()->if_args.check_source = EMBED_TRUE;
    io()->if_args.source_method = IDEMIP_IP4_REVERSE_PATH_STRICT;
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_EQUAL_HEX8(0x10u, table->reverse_path_args.tos);
#endif
#endif
}

// RFC 1812 sec 5.3.13.5 has the address of this router on the network of the next hop, where the interface has two.
void test_a_recorded_route_has_the_address_of_the_network(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS && IDEMIP_IP4_ADDRESSES > 1u
    static const embed_u8 record[8] = {IDEMIP_IP4_OPT_RR, 7u, 4u, 0u, 0u, 0u, 0u, 0u};
    const embed_u32 own = 0xC6120001u; // RFC 2544 has 198.18.0.0/15 for tests
    const embed_u32 host = 0xC6120009u;
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    nf->addr4_args = (NetifAddr4Args){.addr = own, .netmask = R4_MASK, .index = 1u};
    Netif.add_addr4(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    r_learn4(1u, host, r_host_mac[1]);
    embed_u8 *const ip = r_datagram4(R4_HOST0, host, 8u, 8u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV4_HDR_LEN, .src = record, .bytes = EMBED_SIZEOF(record));
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    const embed_u8 *const out = r_sent(0u, 1u, r_host_mac[1]);
    TEST_ASSERT_EQUAL_HEX32(own, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = out + IDEMIP_IPV4_HDR_LEN + 3u, .width = MMGR_ENDIAN_32));
#endif
}

// RFC 1812 sec 5.3.8 has the check as an option per interface, and "it MUST be disabled by default".
//
// RFC 1812 sec 5.3.8: "A router SHOULD IMPLEMENT the ability to filter traffic based on a comparison of the source
// address of a packet and the forwarding table for a logical interface on which the packet was received."
// RFC 1812 sec 5.3.8: "If this filtering is enabled, the router MUST silently discard a packet if the interface on
// which the packet was received is not the interface on which a packet would be forwarded to reach the address
// contained in the source address."
void test_the_check_of_a_source_address(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_REVERSE_PATH
    (void)r_datagram4(R4_HOST1 + 1u, R4_HOST1, 0u, 8u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, from(0u), "the check is on by default");
    r_logged = 0u;
    io()->if_args.index = 0u;
    io()->if_args.check_source = EMBED_TRUE;
    io()->if_args.source_method = IDEMIP_IP4_REVERSE_PATH_STRICT;
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    (void)from(0u);
    silent();
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DISCARDS));
    (void)r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
#else
    TEST_IGNORE_MESSAGE("the build does not check a source address");
#endif
}

// The strict method of RFC 3704 sec 2.2, which is off until a person asks for it. RFC 4443 sec 3.1: "If the reason for
// the failure to deliver is that the packet with this source address is not allowed due to ingress or egress filtering
// policies, the Code field is set to 5."
//
// RFC 7084 sec 4.5: "The IPv6 CE router SHOULD support ingress filtering in accordance with BCP 38 [RFC2827]."
// RFC 4213 sec 3.6: "It is RECOMMENDED that the implementations provide a single knob to make it easier to for the
// administrators to enable strict ingress filtering toward edge networks."
void test_the_check_of_an_ipv6_source_address(void)
{
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_REVERSE_PATH
    static const RouterAddr6 other_link = R6(1u, 10u);
    static const RouterAddr6 nowhere = R6(7u, 1u);
    static const RouterAddr6 local[2] = {R6_LL(9u), R6_LL(10u)};
    (void)r_packet6(other_link, r6_host[1], 8u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, from(0u), "the check is on by default");
    r_logged = 0u;
    io()->if_args.index = 0u;
    io()->if_args.nd6 = r.nd6[0];
    io()->if_args.check_source6 = EMBED_TRUE;
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    (void)from(0u);
    owes((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_SRC_POLICY, 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_IN_DISCARDS));
    (void)r_packet6(nowhere, r6_host[1], 8u);
    (void)from(0u);
    owes((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_SRC_POLICY, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
    (void)r_packet6(r6_host[0], r6_host[1], 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    // A link-local source is on the link that it came by, and the other interface has no check.
    r_learn6(0u, local[1], r_host_mac[0]);
    (void)r_packet6(local[0], local[1], 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    (void)r_packet6(nowhere, r6_host[0], 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(1u));
    // No path goes back to the loopback address. RFC 4291 sec 2.5.3 has no message for it.
    static const RouterAddr6 loopback = {[15] = 1u};
    (void)r_packet6(loopback, r6_host[1], 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    TEST_ASSERT_FALSE(io()->owed);
#else
    TEST_IGNORE_MESSAGE("the build does not check an IPv6 source address");
#endif
}

// RFC 1812 sec 5.3.13.5: the router puts its address in a Record Route, the one of the interface that the datagram
// leaves by. An option in error gets a Parameter Problem, whose pointer is in the first octet of the word.
//
// RFC 1812 sec 5.3.13.5: "If provided, such an option MUST default to enabling the record-route."
void test_the_options_of_a_datagram(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    embed_u8 *ip = r_datagram4(R4_HOST0, R4_HOST1, 8u, 8u);
    // Explicit cast narrows the read to its width.
    static const embed_u8 record[8] = {IDEMIP_IP4_OPT_RR, 7u, 4u, 0u, 0u, 0u, 0u, 0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV4_HDR_LEN, .src = record, .bytes = EMBED_SIZEOF(record));
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    const embed_u8 *const out = r_sent(0u, 1u, r_host_mac[1]);
    TEST_ASSERT_EQUAL_HEX32(R4_OWN1,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + IDEMIP_IPV4_HDR_LEN + 3u,
                                                  .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT8(8u, out[IDEMIP_IPV4_HDR_LEN + 2u]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(out, 36u));

    // RFC 7126 sec 4.3.5 has the rule that drops the datagram, and the drop is silent.
    r_logged = 0u;
    ForwardBindArgs bind = io()->bind_args;
    bind.record_route = IDEMIP_IP4_OPTION_DROP;
    io()->bind_args = bind;
    Forward.bind(r.forward);
    r_bind_forward_if(0u);
    r_bind_forward_if(1u);
    (void)from(0u);
    silent();
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DISCARDS));
    r_bind_forward();
    r_bind_forward_if(0u);
    r_bind_forward_if(1u);

    ip[IDEMIP_IPV4_HDR_LEN + 2u] = 3u; // the smallest legal pointer is 4
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, 0u, 22u << 24);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    // A rule of silence is ahead of the message (RFC 1812 sec 4.3.2.7).
    idemip_ip4_set_src(ip, 0x7F000001u);
    idemip_ip4_recksum(ip);
    (void)from(0u);
    silent();
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// A route can name an interface that has no address yet, or none any more. It is no way out: the Record Route option
// would get 0.0.0.0, and an ARP Request with that sender is a probe. The source learns that there is no route.
//
// RFC 1812 sec 4.2.2.2: "When a router inserts its address into such an option, it MUST use the IP address of the
// logical interface on which the packet is being sent."
void test_an_interface_with_no_address_is_no_way_out(void)
{
#if IDEMIP_ENABLE_IPV4
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    r_route4(R4_FAR & R4_MASK, R4_MASK, R4_GATEWAY, 1u, 0u);
    r_learn4(1u, R4_GATEWAY, r_gateway_mac);
    for (unsigned c = 0u; c < 3u; c++)
    {
        nf->addr4_args =
            (NetifAddr4Args){.addr = (c == 1u) ? 0u : R4_OWN1, .netmask = (c == 1u) ? 0u : R4_MASK, .index = 1u};
        Netif.set_addr4(r.netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
        r_logged = 0u;
        embed_u8 *const ip = r_datagram4(R4_HOST0, R4_FAR, 8u, 8u);
        static const embed_u8 record[7] = {IDEMIP_IP4_OPT_RR, 7u, 4u, 0u, 0u, 0u, 0u};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV4_HDR_LEN, .src = record,
                   .bytes = EMBED_SIZEOF(record));
        idemip_ip4_recksum(ip);
        if (c == 1u)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
            owes((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP_DU_NET, 0u);
            TEST_ASSERT_EQUAL_UINT(0u, r_logged);
            continue;
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
        const embed_u8 *const out = r_sent(0u, 1u, r_gateway_mac) + IDEMIP_IPV4_HDR_LEN;
        TEST_ASSERT_EQUAL_HEX32(
            R4_OWN1, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 3, .width = MMGR_ENDIAN_32));
#endif
    }
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.3.13.6: the option has the time with no rule from the caller. RFC 791 sec 3.1 has the high order bit
// on a time that is not from midnight UT.
//
// RFC 1812 sec 5.3.13.6: "If provided, such an option MUST default to off (that is, the router does not ignore the
// timestamp)."
void test_a_timestamp_has_the_time_by_default(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    // The option is one of the host that sent the datagram. The router only fills it.
    wire_audit_excused = 1u << WIRE_IP4_TIMESTAMP;
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_HOST1, 8u, 8u);
    static const embed_u8 stamp[8] = {IDEMIP_IP4_OPT_TS, 8u, 5u, 0u, 0u, 0u, 0u, 0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV4_HDR_LEN, .src = stamp, .bytes = EMBED_SIZEOF(stamp));
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    const embed_u8 *const out = r_sent(0u, 1u, r_host_mac[1]) + IDEMIP_IPV4_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT8(9u, out[2]);
    TEST_ASSERT_EQUAL_HEX8(0x80u, out[4] & 0x80u);
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// A datagram can end with its header, and its buffer can end there too. With no time to put in, it stays as it is. The
// sanitizers show a read past its end.
//
// RFC 1812 sec 5.2.1: "when a packet is delivered locally to the router, its IP header MUST NOT be modified in any way
// (except that a router may be required to insert a timestamp into any Timestamp options in the IP header)."
void test_a_datagram_that_ends_with_its_header_stays_as_it_is(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    static embed_u8 datagram[IDEMIP_IPV4_HDR_LEN + 8u];
    const embed_u8 *const ip = r_datagram4(R4_HOST0, R4_OWN0, EMBED_SIZEOF(datagram) - IDEMIP_IPV4_HDR_LEN, 0u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = datagram, .src = ip, .bytes = IDEMIP_IPV4_HDR_LEN);
    for (unsigned i = IDEMIP_IPV4_HDR_LEN; i < EMBED_SIZEOF(datagram); i++)
    {
        datagram[i] = IDEMIP_IP4_OPT_NOP;
    }
    idemip_ip4_recksum(datagram);
    io()->input_args = arrival(0u);
    io()->input_args.datagram = datagram;
    Forward.arrived(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_NULL(io()->arrived);
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// RFC 1812 sec 5.2.2: a strict source route names each router, so a datagram for another host is off its route. The
// answer is a Parameter Problem "with the pointer pointing at the offending packet's IP destination address".
//
// RFC 1812 sec 5.2.2: "the router SHOULD log the error and SHOULD respond with an ICMP Parameter Problem error with the
// pointer pointing at the offending packet's IP destination address."
void test_a_strict_route_that_does_not_name_this_router(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_HOST1, 8u, 8u);
    embed_u8 *const option = ip + IDEMIP_IPV4_HDR_LEN;
    option[0] = IDEMIP_IP4_OPT_SSRR;
    option[1] = 7u;
    option[2] = 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 3, .val = R4_FAR, .width = MMGR_ENDIAN_32);
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, 0u, (embed_u32)IDEMIP_IP4_OFF_DST << 24);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.3.13.4: the next host of the route takes the place of the destination, and this router the place of
// that host. sec 5.2.4.3 has code 5 for a strict route whose next host is behind a gateway.
//
// RFC 1812 sec 5.3.13.4: "A router MUST implement support for source route options in forwarded packets."
void test_a_step_of_a_source_route(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_OWN0, 8u, 8u);
    embed_u8 *const option = ip + IDEMIP_IPV4_HDR_LEN;
    option[0] = IDEMIP_IP4_OPT_SSRR;
    option[1] = 7u;
    option[2] = 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 3, .val = R4_HOST1, .width = MMGR_ENDIAN_32);
    idemip_ip4_recksum(ip);
    ForwardInputArgs args = arrival(0u);
    args.source_routed = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(&args));
    const embed_u8 *const out = r_sent(0u, 1u, r_host_mac[1]);
    TEST_ASSERT_EQUAL_HEX32(R4_HOST1, idemip_ip4_dst(out));
    TEST_ASSERT_EQUAL_HEX32(R4_OWN1,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + IDEMIP_IPV4_HDR_LEN + 3u,
                                                  .width = MMGR_ENDIAN_32));

    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 3, .val = R4_FAR, .width = MMGR_ENDIAN_32);
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(&args));
    owes((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 5u, 0u);
    // With no step left, the datagram is for this router, and it is no datagram to forward.
    option[2] = 8u;
    idemip_ip4_recksum(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(&args));
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// RFC 4293 sec 5: a datagram that finds no place is an output discard. Its source hears nothing (RFC 1812 sec 4.3.3.3).
void test_a_full_send_path_loses_the_datagram(void)
{
#if IDEMIP_ENABLE_IPV4
    r_room[1] = 0u;
    (void)r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
    unsigned taken = 0u;
    while (from(0u) == IDEMIP_OK)
    {
        taken++;
        TEST_ASSERT_LESS_THAN_UINT(64u, taken);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_FALSE(io()->owed);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT32(taken + 1u, r_count(IDEMIP_STAT_IP4_OUT_FORW_DATAGRAMS));
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// --- IPv6 --------------------------------------------------------------------

// RFC 8200 sec 3 has the Hop Limit "Decremented by 1 by each node that forwards the packet".
void test_a_packet_goes_on_with_one_less_hop(void)
{
#if IDEMIP_ENABLE_IPV6
    static embed_u8 before[IDEMIP_ETH_FRAME_MAX];
    const embed_u8 *const dst[2] = {r6_host[1], r6_far};
    const embed_u8 *const mac[2] = {r_host_mac[1], r_gateway_mac};
    for (unsigned i = 0u; i < 2u; i++)
    {
        embed_u8 *const ip = r_packet6(r6_host[0], dst[i], 100u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = before, .src = r_in, .bytes = EMBED_SIZEOF(before));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        TEST_ASSERT_FALSE(io()->owed);
        TEST_ASSERT_EQUAL_MEMORY(before, r_in, EMBED_SIZEOF(before));
        idemip_ip6_set_hop_limit(ip, 63u);
        TEST_ASSERT_EQUAL_MEMORY(ip, r_sent(i, 1u, mac[i]), 140u);
    }
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP6_IN_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP6_OUT_FORW_DATAGRAMS));
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// A packet of another host goes to the router that answers, and the better one, which does not, gets its solicitation
// with it. The look at the way back to a source sends none, and leaves the probe to the packet that comes next.
//
// RFC 4191 sec 3.5: "In any case, these probes MUST be rate-limited to no more than one per minute per router."
void test_a_forwarded_packet_has_the_better_router_probed(void)
{
#if IDEMIP_ENABLE_IPV6
    static const RouterAddr6 better = R6_LL(0xB2u);
    static const embed_u8 group_mac[IDEMIP_MAC_LEN] = {0x33u, 0x33u, 0xFFu, 0u, 0u, 0xB2u};
    static const embed_u32 later_ms[3] = {0u, IDEMIP_ND6_ROUTER_PROBE_MS - 1u, IDEMIP_ND6_ROUTER_PROBE_MS};
    r_nd6(1u)->router_args = (Nd6RouterArgs){.addr = better, .lifetime_s = 1800u, .prf = IDEMIP_ICMP6_PRF_HIGH};
    Nd6.router_set(r.nd6[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, r_nd6(1u)->status);
    r_nd6(1u)->neighbor_args =
        (Nd6NeighborArgs){.addr = better, .state = IDEMIP_ND6_INCOMPLETE, .is_router = EMBED_TRUE};
    Nd6Cache.neighbor_set(r.nd6[1]);

    (void)r_packet6(r6_far, r6_host[0], 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(1u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, r_logged, "a probe went with no packet for the router");
    unsigned frames = 1u;
    for (unsigned i = 0u; i < 3u; i++)
    {
        (void)r_packet6(r6_host[0], r6_far, 100u);
        ForwardInputArgs args = arrival(0u);
        args.now_ms = ROUTER_NOW + later_ms[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(&args));
        if (i != 1u)
        {
            const embed_u8 *const ask = r_sent(frames, 1u, group_mac) + IDEMIP_IPV6_HDR_LEN;
            TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_NEIGHBOR_SOLICIT, ask[0]);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(better, ask + 8, IDEMIP_IP6_ADDR_LEN);
            frames++;
        }
        TEST_ASSERT_EQUAL_HEX8_ARRAY(r6_far, idemip_ip6_dst(r_sent(frames, 1u, r_gateway_mac)), IDEMIP_IP6_ADDR_LEN);
        frames++;
        TEST_ASSERT_EQUAL_UINT(frames, r_logged);
    }
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 6437 sec 2: "A forwarding node MUST either leave a non-zero flow label value unchanged or change it only for
// compelling operational security reasons as described in Section 6.1."
void test_a_router_leaves_the_flow_label(void)
{
#if IDEMIP_ENABLE_IPV6
    static const embed_u32 labels[3] = {0x12345u, IDEMIP_IP6_FLOW_MASK, 0u};
    for (unsigned i = 0u; i < 3u; i++)
    {
        embed_u8 *const ip = r_packet6(r6_host[0], r6_host[1], 100u);
        // Explicit casts narrow each part of the label to its octet.
        ip[1] = (embed_u8)((ip[1] & 0xF0u) | (labels[i] >> 16));
        ip[2] = (embed_u8)(labels[i] >> 8);
        ip[3] = (embed_u8)labels[i];
        TEST_ASSERT_EQUAL_HEX32(labels[i], idemip_ip6_flow_label(ip));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        TEST_ASSERT_EQUAL_HEX32(labels[i], idemip_ip6_flow_label(r_sent(i, 1u, r_host_mac[1])));
    }
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 4291 sec 2.5.7: "The special behavior of this prefix defined in [RFC3513] must no longer be supported in new
// implementations (i.e., new implementations must treat this prefix as Global Unicast)."
//
// RFC 3879 sec 4: "The special behavior of this prefix MUST no longer be supported in new implementations."
void test_a_router_sends_a_site_local_destination_on(void)
{
#if IDEMIP_ENABLE_IPV6
    static const RouterAddr6 site = {0xFEu, 0xC0u, [15] = 9u};
    (void)r_packet6(r6_host[0], site, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(site, idemip_ip6_dst(r_sent(0u, 1u, r_gateway_mac)), IDEMIP_IP6_ADDR_LEN);
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 4293 sec 5: a packet that finds no place is an output discard.
//
// RFC 4443 sec 3.1: "An ICMPv6 message MUST NOT be generated if a packet is dropped due to congestion."
void test_a_full_send_path_loses_the_packet(void)
{
#if IDEMIP_ENABLE_IPV6
    r_room[1] = 0u;
    (void)r_packet6(r6_host[0], r6_host[1], 8u);
    unsigned taken = 0u;
    while (from(0u) == IDEMIP_OK)
    {
        taken++;
        TEST_ASSERT_LESS_THAN_UINT(64u, taken);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_FALSE(io()->owed);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT32(taken + 1u, r_count(IDEMIP_STAT_IP6_OUT_FORW_DATAGRAMS));
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// The Differentiated Services field and the ECN field go on as they came, with CE among the marks.
//
// RFC 3168 sec 12: "The CE codepoint in a packet header MUST NOT be reset by a router."
void test_a_router_leaves_the_congestion_mark(void)
{
    unsigned index = 0u;
#if IDEMIP_ENABLE_IPV4
    for (embed_u8 mark = 0u; mark <= IDEMIP_ECN_CE; mark++)
    {
        embed_u8 *const ip = r_datagram4(R4_HOST0, R4_HOST1, 0u, 100u);
        idemip_ip4_set_tos(ip, (embed_u8)(0xB8u | mark));
        idemip_ip4_recksum(ip);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        TEST_ASSERT_EQUAL_HEX8(0xB8u | mark, idemip_ip4_tos(r_sent(index, 1u, r_host_mac[1])));
        index++;
    }
#endif
#if IDEMIP_ENABLE_IPV6
    for (embed_u8 mark = 0u; mark <= IDEMIP_ECN_CE; mark++)
    {
        embed_u8 *const ip = r_packet6(r6_host[0], r6_host[1], 100u);
        // The Traffic Class is behind the four bits of the Version.
        ip[0] = 0x6Bu;
        ip[1] = (embed_u8)((0x8u | mark) << 4);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        TEST_ASSERT_EQUAL_HEX8(0xB8u | mark, idemip_ip6_traffic_class(r_sent(index, 1u, r_host_mac[1])));
        index++;
    }
#endif
}

// This router has one behavior, the Default one of RFC 2474 sec 4.1. A packet with each of the 64 codepoints goes on by
// it, and with the codepoint that it came with.
//
// RFC 2474 sec 3: "Packets received with an unrecognized codepoint SHOULD be forwarded as if they were marked for the
// Default behavior"
// RFC 2474 sec 3: "Such packets MUST NOT cause the network node to malfunction."
// RFC 2474 sec 4.1: "A 'default' PHB MUST be available in a DS-compliant node."
// RFC 2474 sec 4.1: "The RECOMMENDED codepoint for the Default PHB is the bit pattern"
// RFC 2474 sec 4.1: "MUST map to a PHB that meets these specifications."
// RFC 2474 sec 4.1: "Where a codepoint is not mapped to a standardized or local use PHB, it SHOULD be mapped to the
// Default PHB."
// RFC 2474 sec 5: "It is RECOMMENDED that PHB implementations do not introduce any packet re-ordering within a
// microflow."
void test_a_router_leaves_each_codepoint(void)
{
    unsigned index = 0u;
    for (unsigned codepoint = 0u; codepoint < 64u; codepoint++)
    {
        // Explicit cast narrows the six bits, which are at the top of the octet
        const embed_u8 field = (embed_u8)(codepoint << 2);
        if (index + 2u > ROUTER_LOG)
        {
            r_logged = 0u;
            r_room[1] = 100u;
            index = 0u;
        }
#if IDEMIP_ENABLE_IPV4
        embed_u8 *const ip4 = r_datagram4(R4_HOST0, R4_HOST1, 0u, 100u);
        idemip_ip4_set_tos(ip4, field);
        idemip_ip4_recksum(ip4);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        TEST_ASSERT_EQUAL_HEX8(field, idemip_ip4_tos(r_sent(index, 1u, r_host_mac[1])));
        index++;
#endif
#if IDEMIP_ENABLE_IPV6
        embed_u8 *const ip6 = r_packet6(r6_host[0], r6_host[1], 100u);
        ip6[0] = (embed_u8)(0x60u | (field >> 4));
        ip6[1] = (embed_u8)(field << 4);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
        TEST_ASSERT_EQUAL_HEX8(field, idemip_ip6_traffic_class(r_sent(index, 1u, r_host_mac[1])));
        index++;
#endif
    }
}

// RFC 4007 sec 9: a packet with a link-local destination stays on the link that it came on. The two links have a
// neighbor with one address here, and the packet goes to the one of its own link.
void test_a_link_local_destination_is_on_the_link_of_the_packet(void)
{
#if IDEMIP_ENABLE_IPV6
    r_learn6(0u, r6_next, r_host_mac[0]);
    r_learn6(1u, r6_next, r_gateway_mac);
    (void)r_packet6(r6_own_ll[1], r6_next, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    (void)r_sent(0u, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(1u));
    (void)r_sent(1u, 1u, r_gateway_mac);
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 4443 sec 3.1, sec 3.2 and sec 3.3.
void test_the_message_for_a_packet_that_goes_no_further(void)
{
#if IDEMIP_ENABLE_IPV6
    embed_u8 *const ip = r_packet6(r6_host[0], r6_host[1], 8u);
    idemip_ip6_set_hop_limit(ip, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_IN_HDR_ERRORS));

    r_bind_netif(1u, 1280u);
    (void)r_packet6(r6_host[0], r6_host[1], 1241u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, 1280u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_OUT_FRAG_FAILS));

    // RFC 4443 sec 3.1 has code 2 for a source whose scope ends on the first link.
    (void)r_packet6(r6_next, r6_host[1], 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    owes((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, 2u, 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));

    // A datagram that comes by interface 1 has no way out of interface 0 for a far host, once its router is gone.
    Nd6.clear(r.nd6[1]);
    const embed_u32 tried = r_count(IDEMIP_STAT_IP6_IN_FORW_DATAGRAMS);
    (void)r_packet6(r6_host[0], r6_far, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    TEST_ASSERT_EQUAL_UINT32(tried + 1u, r_count(IDEMIP_STAT_IP6_IN_FORW_DATAGRAMS));
    owes((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_IN_NO_ROUTES));

    // RFC 4291 sec 2.5.2 and sec 2.5.3 have no message for these.
    static const RouterAddr6 unspecified;
    static const RouterAddr6 loopback = {[15] = 1u};
    (void)r_packet6(unspecified, r6_host[1], 8u);
    (void)from(0u);
    silent();
    (void)r_packet6(r6_host[0], loopback, 8u);
    (void)from(0u);
    silent();
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP6_IN_HDR_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 4861 sec 8.2: the source is a neighbor, and the first hop is on its link. The message has the target, and its
// hardware address "if known".
void test_a_redirect_for_a_neighbor(void)
{
#if IDEMIP_ENABLE_IPV6
    r_learn6(0u, r6_other, r_gateway_mac);
    (void)r_packet6(r6_host[0], r6_other, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    owes((embed_u8)IDEMIP_ICMP6_REDIRECT, 0u, 0u);
    TEST_ASSERT_EQUAL_MEMORY(r6_other, io()->owed_target, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_MEMORY(r_gateway_mac, io()->owed_target_ll, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT32(ROUTER_NOW, IDEMIP_ND6_IO(r.nd6[0])->tick_args.now_ms);

    // The prefix of the link says that a source is a neighbor, also where the cache does not have it.
    static const RouterAddr6 quiet = R6(0u, 0x33u);
    (void)r_packet6(quiet, r6_other, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_TRUE(io()->owed);
    IDEMIP_ND6_IO(r.nd6[0])->tick_args.now_ms = 0u;
    (void)r_packet6(quiet, r6_host[1], 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_FALSE(io()->owed);
    TEST_ASSERT_EQUAL_UINT32(ROUTER_NOW, IDEMIP_ND6_IO(r.nd6[0])->tick_args.now_ms);

    // A neighbor that the cache does not have yet has no known address.
    static const RouterAddr6 unknown = R6(0u, 0x0Bu);
    (void)r_packet6(r6_host[0], unknown, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    owes((embed_u8)IDEMIP_ICMP6_REDIRECT, 0u, 0u);
    TEST_ASSERT_EQUAL_MEMORY(unknown, io()->owed_target, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_NULL(io()->owed_target_ll);

    // A link-local source is a neighbor. One of another network is not, unless the cache of the link has it.
    (void)r_packet6(r6_next, r6_other, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_TRUE(io()->owed);
    (void)r_packet6(r6_far, r6_other, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_FALSE(io()->owed);
    r_learn6(0u, r6_far, r_host_mac[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_TRUE(io()->owed);
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// --- the unit ----------------------------------------------------------------

// An interface that if_bind did not take is no way in and no way out. RFC 1122 sec 3.2.1.3 has a host discard what is
// not for it.
//
// RFC 1812 sec 5.3.11: "For each physical interface, a router SHOULD have a configuration option that specifies whether
// forwarding is enabled on that interface."
// RFC 1812 sec 5.3.11: "MUST silently discard any packets which are received on that interface but are not addressed to
// the router"
// RFC 1812 sec 5.3.11: "MUST NOT send packets out that interface, except for datagrams originated by the router"
void test_an_interface_that_does_not_forward(void)
{
#if IDEMIP_ENABLE_IPV4
    (void)r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
#else
    (void)r_packet6(r6_host[0], r6_host[1], 8u);
#endif
    r_bind_forward();
    r_bind_forward_if(1u);
    (void)from(0u);
    silent();
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_ADDR_ERRORS) + r_count(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
    r_bind_forward();
    r_bind_forward_if(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    TEST_ASSERT_TRUE(io()->owed);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->owed_code);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_NO_ROUTES) + r_count(IDEMIP_STAT_IP6_IN_NO_ROUTES));
}

void test_the_operands_of_the_unit(void)
{
    Forward.clear(EMBED_NULL);
    Forward.bind(EMBED_NULL);
    Forward.if_bind(EMBED_NULL);
    Forward.input(EMBED_NULL);
    ForwardInputArgs args = arrival(0u);
    args.datagram = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(&args));
    args = arrival(0u);
    args.link_dst = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(&args));
    args = arrival(0u);
    args.netif = IDEMIP_NETIF_COUNT;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, input(&args));
    r_in[IDEMIP_ETH_HDR_LEN] = 0x50u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, from(0u), "a version that is neither 4 nor 6");
    TEST_ASSERT_FALSE(io()->owed);

    const ForwardBindArgs good = io()->bind_args;
    ForwardBindArgs bad = good;
    bad.netif = EMBED_NULL;
    io()->bind_args = bad;
    Forward.bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    bad = good;
    bad.output = EMBED_NULL;
    io()->bind_args = bad;
    Forward.bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
#if IDEMIP_ENABLE_IPV4
    for (unsigned i = 0u; i < 2u; i++)
    {
        bad = good;
        bad.ip4_addr = (i == 0u) ? EMBED_NULL : bad.ip4_addr;
        bad.ip4_route = (i == 1u) ? EMBED_NULL : bad.ip4_route;
        io()->bind_args = bad;
        Forward.bind(r.forward);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a decision with no routes");
    }
    // A node can forward one family alone.
    bad = good;
    bad.ip4_forward = EMBED_NULL;
    io()->bind_args = bad;
    Forward.bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    r_bind_forward_if(0u);
    (void)r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
    (void)from(0u);
    silent();
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_ADDR_ERRORS));
#endif
#if IDEMIP_ENABLE_IPV6
    bad = good;
    bad.ip6_forward = EMBED_NULL;
    io()->bind_args = bad;
    Forward.bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    r_bind_forward_if(0u);
    (void)r_packet6(r6_host[0], r6_host[1], 8u);
    (void)from(0u);
    silent();
    // An interface with no cache forwards no IPv6.
    io()->bind_args = good;
    Forward.bind(r.forward);
    io()->if_args = (ForwardIfArgs){.index = 0u};
    Forward.if_bind(r.forward);
    (void)from(0u);
    silent();
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
#endif
    io()->if_args = (ForwardIfArgs){.index = IDEMIP_NETIF_COUNT};
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);

    EMBED_CALL(memor.set, MemoriaCfg, .dst = r.forward, .val = 0u, .bytes = IDEMIP_FORWARD_BORROW);
    io()->bind_args = good;
    Forward.bind(r.forward);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no clear has run");
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    Forward.clear(r.forward);
    io()->if_args = (ForwardIfArgs){.index = 0u};
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no bind has run");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
}

// --- a 6rd tunnel --------------------------------------------------------------

#if IDEMIP_RUNS_SIXRD_IF
#define TUNNEL 2u
static embed_u8 *g_sixrd;
static embed_u8 *g_caches;
static embed_u8 g_long[1500];

// The tunnel over link 1, with its relay behind the gateway. Link 1 has no router of IPv6 any more.
static void tunnel_open(void)
{
    static const SixrdDomain domain = {.prefix = {0x20u, 0x01u, 0x48u, 0x60u}, .relay = R4_FAR, .prefix_len = 32u};
    idemip_test_borrow(&g_sixrd, IDEMIP_SIXRD_IF_BORROW, idemip_owner_sixrd_if);
    idemip_test_borrow(&g_caches, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    Nd6.clear(g_caches);
    SixrdIf.clear(g_sixrd);
    SixrdIfIo *const tunnel = IDEMIP_SIXRD_IF_IO(g_sixrd);
    tunnel->bind_args = (SixrdIfBindArgs){.netif = r.netif, .nd6 = g_caches, .index = TUNNEL, .link = 1u};
    SixrdIf.bind(g_sixrd);
    tunnel->up_args = (SixrdIfUpArgs){.domain = domain, .site = R4_OWN1, .now_ms = ROUTER_NOW};
    SixrdIf.up(g_sixrd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel->status);
    OutputIo *const out = IDEMIP_OUTPUT_IO(r.output);
    out->bind_args.sixrd = g_sixrd;
    Output.bind(r.output);
    out->if_args = (OutputIfArgs){.nd6 = g_caches, .index = TUNNEL};
    Output.if_bind(r.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    io()->if_args = (ForwardIfArgs){.nd6 = g_caches, .index = TUNNEL};
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    r_nd6(1u)->router_args = (Nd6RouterArgs){.addr = r6_next};
    Nd6.router_set(r.nd6[1]);
}

static IdemIpStatus own_sends(embed_u16 len)
{
    OutputIo *const out = IDEMIP_OUTPUT_IO(r.output);
    out->now_ms = ROUTER_NOW;
    out->send6_args = (OutputSend6Args){.payload = g_long,
                                        .dst = r6_far,
                                        .src = r6_own[0],
                                        .payload_len = len,
                                        .proto = 253u,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(r.output);
    return out->status;
}

static void output_runs(embed_u32 now_ms)
{
    do
    {
        IDEMIP_OUTPUT_IO(r.output)->now_ms = now_ms;
        Output.tick(r.output);
    } while (IDEMIP_OUTPUT_IO(r.output)->status == IDEMIP_OK);
}
#endif

// A ring with no room holds the datagrams of the tunnel, and the next packet has no place. One of another host is lost,
// and this node can send its own again.
void test_a_full_send_path_loses_the_packet_of_a_tunnel(void)
{
#if IDEMIP_RUNS_SIXRD_IF
    tunnel_open();
    r_room[1] = 0u;
    (void)r_packet6(r6_host[0], r6_far, 8u);
    unsigned taken = 0u;
    while (from(0u) == IDEMIP_OK)
    {
        taken++;
        TEST_ASSERT_LESS_THAN_UINT(64u, taken);
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS, taken);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, own_sends(8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, own_sends(1400u));
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_OUT_DISCARDS));
    r_room[1] = 100u;
    output_runs(ROUTER_NOW);
    TEST_ASSERT_EQUAL_UINT(taken, r_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, own_sends(8u));
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel");
#endif
}

// A long packet waits in one row, and its fragments need another one. So no second one waits, and a tunnel that goes
// down ends the rest of the first one.
void test_a_long_packet_leaves_a_place_for_its_fragments(void)
{
#if IDEMIP_RUNS_SIXRD_IF
    tunnel_open();
    r_room[1] = 0u;
    for (unsigned i = 1u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, own_sends(1400u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, own_sends(1400u));
    r_room[1] = 100u;
    output_runs(ROUTER_NOW);
    TEST_ASSERT_EQUAL_UINT(2u * (IDEMIP_OUTPUT_DATAGRAMS - 1u), r_logged);
#if IDEMIP_OUTPUT_DATAGRAMS == 2u
    r_room[1] = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, own_sends(1400u));
    IDEMIP_SIXRD_IF_IO(g_sixrd)->down_args.now_ms = ROUTER_NOW;
    SixrdIf.down(g_sixrd);
    r_room[1] = 100u;
    output_runs(ROUTER_NOW);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(3u, r_logged, "the first fragment had its row");
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_OUT_DISCARDS));
#endif
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel");
#endif
}

// RFC 4213 sec 3.5 has a new Identification for each datagram, and RFC 8200 sec 4.5 one for each packet in fragments. A
// unit that gives none stops the packet.
void test_a_tunnel_sends_nothing_with_no_identification(void)
{
#if IDEMIP_RUNS_SIXRD_IF && IDEMIP_ENABLE_IP4_IDENT && IDEMIP_ENABLE_IP6_IDENT
    static embed_u8 kept[IDEMIP_IP4_IDENT_BORROW];
    tunnel_open();
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = kept, .src = r.ident4, .bytes = EMBED_SIZEOF(kept));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = r.ident4, .val = 0u, .bytes = EMBED_SIZEOF(kept));
    (void)r_packet6(r6_host[0], r6_far, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, from(0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, own_sends(8u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, own_sends(1400u), "the packet waits, and each fragment asks again");
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r.ident4, .src = kept, .bytes = EMBED_SIZEOF(kept));
    output_runs(ROUTER_NOW);
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = r.ident6, .val = 0u, .bytes = IDEMIP_IP6_IDENT_BORROW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, own_sends(1400u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, IDEMIP_OUTPUT_IO(r.output)->error);
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel, or its identifications cannot fail");
#endif
}

// The IPv4 link under the tunnel: one that is down, one with an MTU that no router forwards by (RFC 791 sec 3.2 has 68
// octets), and one that has each datagram labelled (RFC 1108), which a header with no options cannot be.
void test_a_link_that_cannot_have_the_datagram_of_a_tunnel(void)
{
#if IDEMIP_RUNS_SIXRD_IF
    static const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    embed_u32 lost = 0u;
    tunnel_open();
    (void)r_packet6(r6_host[0], r6_far, 8u);
#if IDEMIP_ENABLE_IP4_SECURITY
    // RFC 1108 sec 2.3 has 0xAB as Unclassified and 0x3D as Top Secret.
    static const Ip4SecurityTerm none[] = {{0u, 0u}};
    static const Ip4SecuritySystem system = {
        .in = {none, 1u}, .out = {none, 1u}, .level_max = 0x3Du, .level_min = 0xABu};
    static const Ip4SecurityPort marks = {.system = &system,
                                          .in = {none, 1u},
                                          .out = {none, 1u},
                                          .implicit = {.level = 0xABu},
                                          .level_max = 0x3Du,
                                          .level_min = 0xABu,
                                          .required_transmit = EMBED_TRUE};
    nf->if_args = (NetifIfArgs){.security = &marks, .index = 1u};
    Netif.set_security(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, own_sends(8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SECURITY, IDEMIP_OUTPUT_IO(r.output)->error);
    lost++;
    nf->if_args = (NetifIfArgs){.index = 1u};
    Netif.set_security(r.netif);
#endif
    nf->if_args = (NetifIfArgs){.clear = both, .index = 1u};
    Netif.set_flags(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, own_sends(8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, IDEMIP_OUTPUT_IO(r.output)->error);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, from(0u));
    lost += 2u;
    r_bind_netif(1u, 60u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, own_sends(8u));
    lost++;
    TEST_ASSERT_EQUAL_UINT32(lost, r_count(IDEMIP_STAT_IP6_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
    // Positive control: a good link has both packets.
    r_bind_netif(1u, 1500u);
    r_learn4(1u, R4_GATEWAY, r_gateway_mac);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, own_sends(8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel");
#endif
}

// A datagram with no answer comes back for the message to its source. The packet of the tunnel alone loses its IPv4
// header: a datagram of protocol 41 of another host is one of IPv4, and so is each other one.
void test_what_comes_back_is_what_the_host_sent(void)
{
#if IDEMIP_RUNS_SIXRD_IF && IDEMIP_ENABLE_ICMP_ERRORS
    const OutputIo *const out = IDEMIP_OUTPUT_IO(r.output);
    embed_u32 now = ROUTER_NOW;
    tunnel_open();
    ArpTable.clear(r.arp);
    for (unsigned i = 0u; i < 4u; i++)
    {
        const embed_bool six = (embed_bool)(i == 0u || i == 3u);
        embed_u8 *ip = EMBED_NULL;
        if (six)
        {
            static const RouterAddr6 nobody = R6(1u, 0x55u);
            ip = r_packet6(r6_host[0], (i == 0u) ? r6_far : nobody, 8u);
        }
        else
        {
            ip = r_datagram4(R4_HOST0, R4_HOST1, 0u, 60u);
            ip[IDEMIP_IP4_OFF_PROTO] = (i == 1u) ? IDEMIP_SIXRD_PROTO : IDEMIP_IP4_PROTO_UDP;
            idemip_ip4_recksum(ip);
        }
        ForwardInputArgs args = arrival(0u);
        args.now_ms = now;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, input(&args));
        // An entry for a neighbor of IPv6 is one of ndp, which this router does not have. It ends here.
        output_runs(now);
        if (i == 3u)
        {
            static const RouterAddr6 nobody = R6(1u, 0x55u);
            Nd6Io *const nd = IDEMIP_ND6_IO(r.nd6[1]);
            nd->neighbor_args = (Nd6NeighborArgs){.addr = nobody};
            Nd6Cache.neighbor_find(r.nd6[1]);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
            nd->neighbor_args.index = nd->neighbor;
            Nd6Cache.neighbor_remove(r.nd6[1]);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
        }
        now += 60000u;
        output_runs(now);
        Output.undelivered(r.output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        TEST_ASSERT_EQUAL_HEX16(six ? IDEMIP_ETHERTYPE_IPV6 : IDEMIP_ETHERTYPE_IPV4, idemip_eth_type(out->back.frame));
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_ETH_HDR_LEN + (six ? IDEMIP_IPV6_HDR_LEN + 8u : IDEMIP_IPV4_HDR_LEN + 60u),
                                 out->back.len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(r_mac[0], idemip_eth_dst(out->back.frame), IDEMIP_MAC_LEN);
        const embed_u8 *const back = out->back.frame + IDEMIP_ETH_HDR_LEN;
        TEST_ASSERT_EQUAL_UINT8(six ? 6u : 4u, back[0] >> 4);
        TEST_ASSERT_EQUAL_MEMORY(ip + (six ? 8u : 12u), back + (six ? 8u : 12u), 8u);
    }
#else
    TEST_IGNORE_MESSAGE("the build has no 6rd tunnel or no ICMP errors");
#endif
}

// The counters are the caller's choice.
void test_a_router_with_no_counters(void)
{
    io()->bind_args.stats = EMBED_NULL;
    Forward.bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    r_bind_forward_if(0u);
    r_bind_forward_if(1u);
#if IDEMIP_ENABLE_IPV4
    (void)r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u);
#else
    (void)r_packet6(r6_host[0], r6_host[1], 8u);
#endif
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, from(0u));
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    TEST_ASSERT_EQUAL_UINT32(0u,
                             r_count(IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS) + r_count(IDEMIP_STAT_IP6_IN_FORW_DATAGRAMS));
}
