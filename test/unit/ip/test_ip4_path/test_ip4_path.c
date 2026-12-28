// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the path of an IPv4 datagram on its own. test_output takes the same paths to the frames.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_path.h"

#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_route.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "support/borrows.h"
#include <unity.h>

// RFC 5737 sec 3 has these addresses for documentation.
#define LOCAL 0xC0000201u
#define PEER 0xC0000209u
#define GATEWAY 0xC00002FEu
#define FAR 0xCB007109u
#define GROUP 0xEF010203u
#define ANY IDEMIP_PATH_NETIF_ANY

static embed_u8 *netif_mem;
static embed_u8 *ip4_addr_mem;
static embed_u8 *route_mem;
static embed_u8 *phy_mem;
static Ip4PathArgs g_args;
static Ip4Path g_path;

static void set_flags(embed_u8 netif, embed_u16 set, embed_u16 clear)
{
    IDEMIP_NETIF_IO(netif_mem)->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = netif};
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

static void bind_if(embed_u8 netif, embed_u32 addr, embed_u32 mask, embed_u32 gw, embed_u16 flags)
{
    static const embed_u8 mac[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 1u};
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = mac, .mtu = 1500u, .index = netif};
    Netif.bind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    set_flags(netif, (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | flags), 0u);
    nf->addr4_args = (NetifAddr4Args){.addr = addr, .netmask = mask, .gw = gw, .index = netif};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static IdemIpPathError ask(embed_u32 dst, embed_u32 src, embed_u8 on)
{
    g_args.dst = dst;
    g_args.src = src;
    g_args.on = on;
    return ip4_path.choose(&g_args, &g_path);
}

void setUp(void)
{
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&route_mem, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    Netif.clear(netif_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip4Route.clear(route_mem);
    g_args = (Ip4PathArgs){.netif = netif_mem, .ip4_addr = ip4_addr_mem, .ip4_route = route_mem, .now_ms = 5000u};
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

void test_operands_that_no_path_can_have(void)
{
    bind_if(0u, LOCAL, 0xFFFFFF00u, GATEWAY, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.choose(EMBED_NULL, &g_path));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.choose(&g_args, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(PEER, 0u, IDEMIP_NETIF_COUNT));
    g_args.netif = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(PEER, 0u, ANY));
    TEST_ASSERT_EQUAL_UINT8(ANY, g_path.netif);
    g_args.netif = netif_mem;
    g_args.ip4_addr = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(PEER, 0u, ANY));
}

// RFC 1122 sec 3.3.1.1 and sec 3.3.1.2. RFC 950 sec 2.2 has the module "decide if a datagram can be sent directly to
// the destination on the local network or if it must be sent to a gateway".
//
// RFC 1122 sec 3.2.1.3: "A host MUST support the subnet extensions to IP [IP:3]."
// RFC 1812 sec 5.2.4.2: "the following algorithm MUST be used to determine if the Immediate Destination is directly
// accessible"
void test_a_neighbor_is_its_own_next_hop_and_a_far_host_is_not(void)
{
    bind_if(0u, LOCAL, 0xFFFFFF00u, GATEWAY, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(PEER, 0u, ANY));
    TEST_ASSERT_EQUAL_HEX32(PEER, g_path.next_hop);
    TEST_ASSERT_EQUAL_HEX32(LOCAL, g_path.src);
    TEST_ASSERT_FALSE(g_path.routed);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(FAR, 0u, ANY));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, g_path.next_hop);
    TEST_ASSERT_TRUE(g_path.routed);
    TEST_ASSERT_EQUAL_UINT16(1500u, g_path.mtu);
    TEST_ASSERT_EQUAL_UINT8(0u, ip4_path.owner(netif_mem, LOCAL));
    TEST_ASSERT_EQUAL_UINT8(ANY, ip4_path.owner(netif_mem, PEER));
}

// RFC 3021 sec 3.3 (4): "SHOULD NOT originate datagrams addressed to 0.0.0.0 or { <Network-prefix>, 0 }." It goes on:
// "In a point-to-point link with a 31-bit mask, the configuration of such a mask SHOULD allow for the generation of
// datagrams addressed to { <Network-prefix>, 0 }."
//
// RFC 1812 sec 4.2.3.1: "SHOULD NOT originate datagrams addressed to 0.0.0.0 or { <Network-prefix>, 0 }."
// RFC 1812 sec 4.2.3.1: "This option SHOULD default to not generating them."
void test_no_datagram_goes_to_the_address_of_a_network(void)
{
    bind_if(0u, LOCAL, 0xFFFFFF00u, GATEWAY, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_DESTINATION, ask(0u, 0u, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_DESTINATION, ask(LOCAL & 0xFFFFFF00u, 0u, ANY));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_PATH_ERR_NONE, ask(FAR & 0xFFFFFF00u, 0u, ANY),
                                  "no mask here says what it is");
    bind_if(0u, LOCAL | 1u, 0xFFFFFFFEu, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(LOCAL & 0xFFFFFFFEu, 0u, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_UNICAST, g_path.cast);
}

// RFC 1122 sec 3.2.1.3 (g) keeps the loopback interface inside the host, so its record is no link. A group and the
// limited broadcast go out on the first link behind it.
void test_the_loopback_record_is_no_link(void)
{
    bind_if(0u, 0x7F000001u, 0xFF000000u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK);
    bind_if(1u, LOCAL, 0xFFFFFF00u, GATEWAY, 0u);
    static const embed_u32 dst[3] = {GROUP, 0xFFFFFFFFu, PEER};
    for (unsigned i = 0u; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(dst[i], 0u, ANY));
        TEST_ASSERT_EQUAL_UINT8(1u, g_path.netif);
        TEST_ASSERT_EQUAL_HEX32(LOCAL, g_path.src);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(GROUP, 0u, 0u));
}

// A second address runs IPv4 on an interface that has no first one, so the default gateway stays in use. The limited
// broadcast is from the first address. RFC 2131 sec 4.1 has 0 there before a client has its address: "DHCP messages
// broadcast by a client prior to that client obtaining its IP address must have the source address field in the IP
// header set to 0."
void test_an_interface_with_a_second_address_alone(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    bind_if(0u, 0u, 0u, GATEWAY, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(FAR, 0u, ANY));
    IDEMIP_NETIF_IO(netif_mem)->addr4_args = (NetifAddr4Args){.addr = LOCAL, .netmask = 0xFFFFFF00u, .index = 0u};
    Netif.add_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(FAR, 0u, ANY));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, g_path.next_hop);
    TEST_ASSERT_EQUAL_HEX32(LOCAL, g_path.src);
    TEST_ASSERT_TRUE_MESSAGE(g_path.routed, "the gateway has no row in the table");
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(0xFFFFFFFFu, 0u, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_BROADCAST, g_path.cast);
    TEST_ASSERT_EQUAL_HEX32(0u, g_path.src);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(0xFFFFFFFFu, LOCAL, ANY));
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(LOCAL, g_path.src, "a caller can name the second address");
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// --- the datagrams of another host -------------------------------------------

#define LOCAL1 0xC6336401u
#define PEER1 0xC6336409u
#define GATEWAY1 0xC63364FEu
#define STRANGER 0xCB00710Au

static void route_add(embed_u32 dst, embed_u32 mask, embed_u32 gw, embed_u8 netif, embed_u8 tos)
{
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(route_mem);
    route->add_args = (Ip4RouteAddArgs){.dst = dst,
                                        .netmask = mask,
                                        .gw = gw,
                                        .netif = netif,
                                        .tos = tos,
                                        .flags = (gw != 0u) ? (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY : 0u};
    Ip4Route.add(route_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, route->status);
}

// Two networks, 192.0.2.0/24 and 198.51.100.0/24, with a gateway on the second.
static void router_up(void)
{
    bind_if(0u, LOCAL, 0xFFFFFF00u, 0u, 0u);
    bind_if(1u, LOCAL1, 0xFFFFFF00u, GATEWAY1, 0u);
}

#if IDEMIP_ENABLE_FORWARD
static IdemIpPathError forward(embed_u32 dst)
{
    g_args.dst = dst;
    g_args.src = STRANGER;
    g_args.on = ANY;
    return ip4_path.forward(&g_args, &g_path);
}

static void expect(embed_u8 netif, embed_u32 hop, embed_bool direct)
{
    TEST_ASSERT_EQUAL_UINT8(netif, g_path.netif);
    TEST_ASSERT_EQUAL_HEX32(hop, g_path.next_hop);
    TEST_ASSERT_EQUAL(direct, g_path.direct);
    TEST_ASSERT_EQUAL_UINT16(1500u, g_path.mtu);
}
#endif

// RFC 950 sec 2.2 of two links: "the expression in the conditional must then be evaluated for each interface." RFC 1812
// sec 5.2.4.3 rule 2: "Longest Match". The source of the datagram is an address of no interface here.
//
// RFC 1812 sec 4.2.1: "They MUST also implement its mandatory extensions"
// RFC 1812 sec 5.2.4.2: "the following algorithm MUST be used to determine if the Immediate Destination is directly
// accessible"
void test_a_datagram_of_another_host_takes_the_longest_prefix(void)
{
#if IDEMIP_ENABLE_FORWARD
    router_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(PEER1, STRANGER, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(PEER1));
    expect(1u, PEER1, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_UNICAST, g_path.cast);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(FAR));
    expect(1u, GATEWAY1, EMBED_FALSE);
    TEST_ASSERT_EQUAL_HEX32(0u, g_path.probe);
    // A gateway with no news gets a probe on its own interface.
    g_args.now_ms += IDEMIP_IP4_GATEWAY_REROUTE_MS;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(FAR));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY1, g_path.probe);
    TEST_ASSERT_EQUAL_UINT8(1u, g_path.probe_netif);

    // A row with a longer prefix than the connected network is before it, and one with the same length is not.
    route_add(PEER, 0xFFFFFFFFu, GATEWAY1, 1u, 0u);
    route_add(PEER, 0xFFFFFF00u, GATEWAY1, 1u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(PEER));
    expect(1u, GATEWAY1, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(PEER + 1u));
    expect(0u, PEER + 1u, EMBED_TRUE);

    // RFC 1812 sec 5.3.5.2: the last router sends a directed broadcast to each host of its network.
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(LOCAL1 | 0xFFu));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_BROADCAST, g_path.cast);
    // RFC 1812 sec 5.3.5 of the form with a zero: "if they are not, they MUST be treated according to the same rules
    // that apply to packets addressed to the non-obsolete forms". RFC 3021 sec 3.3: "If these packets are not silently
    // discarded, they MUST be treated as IP broadcasts."
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(LOCAL1 & 0xFFFFFF00u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_BROADCAST, g_path.cast);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 1812 sec 4.3.3.1 has one code for a destination that no route has, and two for one whose routes have another Type
// of Service. An address of this node is no way for another host.
void test_a_datagram_of_another_host_with_no_route(void)
{
#if IDEMIP_ENABLE_FORWARD
    bind_if(0u, LOCAL, 0xFFFFFF00u, 0u, 0u);
    bind_if(1u, LOCAL1, 0xFFFFFF00u, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, forward(FAR));
    TEST_ASSERT_FALSE(g_path.tos_blocked);
    route_add(FAR, 0xFFFFFF00u, GATEWAY1, 1u, 0x10u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, forward(FAR));
    TEST_ASSERT_TRUE(g_path.tos_blocked);
    TEST_ASSERT_FALSE(g_path.direct);
    g_args.tos = 0x10u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, forward(FAR));
    g_args.tos = 0u;
    // The row of that Type of Service has the longer prefix, so the connected network behind it is no answer.
    route_add(PEER, 0xFFFFFFFFu, 0u, 0u, 0x10u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, forward(PEER));
    TEST_ASSERT_TRUE(g_path.tos_blocked);
    TEST_ASSERT_TRUE(g_path.direct);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, forward(LOCAL));
    route_add(STRANGER, 0xFFFFFFFFu, GATEWAY1, IDEMIP_NETIF_COUNT, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_PATH_ERR_NO_ROUTE, forward(STRANGER), "the row names no interface");

    Ip4PathArgs bad = g_args;
    bad.ip4_route = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.forward(&bad, &g_path));
    bad = g_args;
    bad.ip4_addr = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.forward(&bad, &g_path));
    bad = g_args;
    bad.netif = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.forward(&bad, &g_path));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.forward(EMBED_NULL, &g_path));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip4_path.forward(&g_args, EMBED_NULL));
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 1812 sec 5.3.8 has the discard "if the interface on which the packet was received is not the interface on which a
// packet would be forwarded to reach the address contained in the source address". That interface can be the one of a
// connected network, which the routing table has no row for.
void test_a_source_address_has_its_way_back(void)
{
#if IDEMIP_ENABLE_FORWARD && IDEMIP_ENABLE_IP4_REVERSE_PATH
    typedef struct
    {
        embed_u32 src;
        embed_u8 on;
        embed_bool strict;
        embed_bool loose;
        embed_bool explicit_route;
    } Way;
    static const Way way[] = {
        {PEER, 0u, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE},      {PEER, 1u, EMBED_FALSE, EMBED_TRUE, EMBED_TRUE},
        {FAR, 1u, EMBED_TRUE, EMBED_TRUE, EMBED_FALSE},      {FAR, 0u, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE},
        {PEER + 1u, 1u, EMBED_TRUE, EMBED_TRUE, EMBED_TRUE}, {PEER + 1u, 0u, EMBED_FALSE, EMBED_TRUE, EMBED_TRUE}};
    router_up();
    route_add(PEER + 1u, 0xFFFFFFFFu, GATEWAY1, 1u, 0u);
    for (embed_word i = 0u; i < EMBED_SIZEOF(way) / EMBED_SIZEOF(way[0]); i++)
    {
        g_args.src = way[i].src;
        g_args.on = way[i].on;
        TEST_ASSERT_EQUAL(way[i].strict, ip4_path.source_ok(&g_args, IDEMIP_IP4_REVERSE_PATH_STRICT));
        TEST_ASSERT_EQUAL(way[i].strict, ip4_path.source_ok(&g_args, IDEMIP_IP4_REVERSE_PATH_FEASIBLE));
        TEST_ASSERT_EQUAL(way[i].loose, ip4_path.source_ok(&g_args, IDEMIP_IP4_REVERSE_PATH_LOOSE));
        TEST_ASSERT_EQUAL(way[i].explicit_route, ip4_path.source_ok(&g_args, IDEMIP_IP4_REVERSE_PATH_EXPLICIT));
    }
#else
    TEST_IGNORE_MESSAGE("the build does not check a source address");
#endif
}
