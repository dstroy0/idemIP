// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the path of an IPv6 packet, over the real tables of two interfaces. Each case sets what a Router
// Advertisement would set, and asks for a path.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip6_path.h"

#include "src/icmp/icmpv6_defines.h" // the Default Router Preference
#include "src/ip/ip6_select.h"
#include "src/nd/nd6.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "support/borrows.h"
#include <unity.h>

#define NOW 5000u
#define ANY IDEMIP_PATH_NETIF_ANY
// RFC 3849 has 2001:db8::/32 for documentation. net is the subnet, and host the end of the address.
#define G6(net_, host_) {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, (net_), 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}
#define LL6(host_) {0xFEu, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}
#define MC6(scop_, host_) {0xFFu, (scop_), 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}

typedef embed_u8 Addr6[IDEMIP_IP6_ADDR_LEN];

static const Addr6 g_none = {0u};
static const Addr6 g_lo = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
static const Addr6 g_ll[2] = {LL6(1u), LL6(2u)};
static const Addr6 g_own[2] = {G6(0u, 1u), G6(1u, 1u)};
static const Addr6 g_router[3] = {LL6(0xA0u), LL6(0xA1u), LL6(0xA2u)};
static const Addr6 g_far = G6(0x77u, 9u);
static const embed_u8 g_mac[2][IDEMIP_MAC_LEN] = {{0x02u, 0u, 0u, 0u, 0u, 1u}, {0x02u, 0u, 0u, 0u, 0u, 2u}};
static const embed_u8 g_router_mac[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 0xAAu};

static embed_u8 *netif_mem;
static embed_u8 *select_mem;
static embed_u8 *loopif_mem;
static embed_u8 *phy_mem;
static embed_u8 *nd_mem[IDEMIP_NETIF_COUNT];
static Ip6PathArgs g_args;
static Ip6Path g_path;

static void add_addr(embed_u8 netif, const embed_u8 *addr, IdemIpNetifAddr6State state)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->addr6_args = (NetifAddr6Args){.addr = addr,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = state,
                                      .index = netif};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static void drop_addr(embed_u8 netif, const embed_u8 *addr)
{
    IDEMIP_NETIF_IO(netif_mem)->addr6_args = (NetifAddr6Args){.addr = addr, .index = netif};
    NetifAddr6.remove(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

static void set_flags(embed_u8 netif, embed_u16 set, embed_u16 clear)
{
    IDEMIP_NETIF_IO(netif_mem)->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = netif};
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

static void bind_if(embed_u8 netif, embed_u16 mtu)
{
    IDEMIP_NETIF_IO(netif_mem)->bind_args =
        (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac[netif], .mtu = mtu, .index = netif};
    Netif.bind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    set_flags(netif, (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP), 0u);
}

static Nd6Io *nd(embed_u8 netif)
{
    IDEMIP_ND6_IO(nd_mem[netif])->tick_args.now_ms = g_args.now_ms;
    return IDEMIP_ND6_IO(nd_mem[netif]);
}

static void add_prefix(embed_u8 netif, const embed_u8 *prefix, embed_u32 lifetime_s)
{
    nd(netif)->prefix_args =
        (Nd6PrefixArgs){.prefix = prefix, .lifetime_s = lifetime_s, .prefix_len = 64u, .on_link = EMBED_TRUE};
    Nd6.prefix_set(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
}

static void add_router(embed_u8 netif, const embed_u8 *router, embed_u8 prf)
{
    nd(netif)->router_args = (Nd6RouterArgs){.addr = router, .lladdr = g_router_mac, .lifetime_s = 1800u, .prf = prf};
    Nd6.router_set(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
}

static embed_u8 neighbor(embed_u8 netif, const embed_u8 *addr, IdemIpNd6State state, embed_bool solicited)
{
    nd(netif)->neighbor_args = (Nd6NeighborArgs){.addr = addr,
                                                 .lladdr = g_router_mac,
                                                 .state = state,
                                                 .is_router = EMBED_TRUE,
                                                 .solicited = solicited,
                                                 .override = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
    return nd(netif)->neighbor;
}

// Whether the Destination Cache has the pair.
static embed_bool cached(embed_u8 netif, const embed_u8 *src, const embed_u8 *dst)
{
    nd(netif)->dest_args = (Nd6DestArgs){.src = src, .dst = dst};
    Nd6Cache.dest_find(nd_mem[netif]);
    return (embed_bool)(nd(netif)->status == IDEMIP_OK);
}

static IdemIpPathError ask(const embed_u8 *dst, const embed_u8 *src, embed_u8 on)
{
    g_args.dst = dst;
    g_args.src = src;
    g_args.on = on;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_path, .val = 0xA5u, .bytes = EMBED_SIZEOF(g_path));
    return ip6_path.choose(&g_args, &g_path);
}

static void expect(IdemIpPathCast cast, embed_u8 netif, const embed_u8 *src, const embed_u8 *hop)
{
    TEST_ASSERT_EQUAL_INT(cast, g_path.cast);
    TEST_ASSERT_EQUAL_UINT8(netif, g_path.netif);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, g_path.src, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(hop, g_path.next_hop, IDEMIP_IP6_ADDR_LEN);
}

void setUp(void)
{
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&select_mem, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&loopif_mem, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    g_args = (Ip6PathArgs){
        .netif = netif_mem, .select = select_mem, .loopif = loopif_mem, .nd6 = nd_mem, .now_ms = NOW, .share_key = 7u};
    Netif.clear(netif_mem);
    Ip6Select.clear(select_mem);
    Loopif.clear(loopif_mem);
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args = (LoopifBindArgs){.addr4 = 0x7F000001u, .addr6 = g_lo, .mtu = 1500u};
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_LOOPIF_IO(loopif_mem)->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        idemip_test_borrow(&nd_mem[i], IDEMIP_ND6_BORROW, idemip_owner_nd6);
        Nd6.clear(nd_mem[i]);
        bind_if(i, 1500u);
        add_addr(i, g_ll[i], IDEMIP_NETIF_ADDR6_PREFERRED);
        add_addr(i, g_own[i], IDEMIP_NETIF_ADDR6_PREFERRED);
        add_prefix(i, g_own[i], IDEMIP_ND6_LIFETIME_INFINITE);
    }
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the destination -----------------------------------------------------------

// RFC 4291 sec 2.5.2 and sec 2.7, and RFC 6890 sec 2.2.3 for the IPv4-mapped block.
void test_an_address_that_is_no_destination_has_no_path(void)
{
    static const Addr6 mapped = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0xFFu, 0xFFu, 192u, 0u, 2u, 1u};
    static const Addr6 reserved = MC6(0u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_DESTINATION, ask(g_none, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_DESTINATION, ask(mapped, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_DESTINATION, ask(reserved, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_UINT8(ANY, g_path.netif);
}

void test_operands_that_no_path_can_have(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip6_path.choose(EMBED_NULL, &g_path));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ip6_path.choose(&g_args, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(EMBED_NULL, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(g_far, EMBED_NULL, IDEMIP_NETIF_COUNT));
    g_args.netif = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(g_far, EMBED_NULL, ANY));
    g_args.netif = netif_mem;
    g_args.select = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(g_far, EMBED_NULL, ANY));
    g_args.select = select_mem;
    g_args.nd6 = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_ARGS, ask(g_far, EMBED_NULL, ANY));
}

// RFC 4291 sec 2.5.3 and sec 2.7: a packet to ::1, to an address of this host or to a group of interface-local scope
// never gets to a link.
void test_a_packet_to_this_host_stays_in_it(void)
{
    static const Addr6 inside = MC6(1u, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_lo, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_HOST, ANY, g_lo, g_lo);
    TEST_ASSERT_EQUAL_UINT16(1500u, g_path.mtu);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, g_path.hop_limit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_own[1], EMBED_NULL, ANY));
    expect(IDEMIP_PATH_HOST, ANY, g_own[1], g_own[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_own[1], g_own[0], ANY));
    expect(IDEMIP_PATH_HOST, ANY, g_own[0], g_own[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_own[1], g_lo, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(inside, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_HOST, ANY, g_lo, inside);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(g_own[1], g_far, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(g_lo, g_none, ANY));
    // RFC 4007 sec 6: a link-local address is one of a zone, so on another link it is another host.
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_ll[0], EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_HOST, g_path.cast);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_ll[0], EMBED_NULL, 1u));
    expect(IDEMIP_PATH_UNICAST, 1u, g_ll[1], g_ll[0]);
    Loopif.clear(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(g_lo, EMBED_NULL, ANY));
    g_args.loopif = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(g_lo, EMBED_NULL, ANY));
}

// --- the next hop --------------------------------------------------------------

// RFC 4861 sec 5.2: a destination that the Prefix List has is a neighbor, and its interface is the one of the prefix.
// RFC 5942 sec 4 has no other destination on a link.
void test_a_destination_on_a_link_is_its_own_next_hop(void)
{
    static const Addr6 peer[2] = {G6(0u, 9u), G6(1u, 9u)};
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer[i], EMBED_NULL, ANY));
        expect(IDEMIP_PATH_UNICAST, i, g_own[i], peer[i]);
        TEST_ASSERT_EQUAL_UINT16(1500u, g_path.mtu);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, g_path.hop_limit);
        TEST_ASSERT_FALSE(g_path.probed);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(g_far, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(peer[0], EMBED_NULL, 1u));
    // A packet can have the source of one interface and go out on another one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer[1], g_own[0], ANY));
    expect(IDEMIP_PATH_UNICAST, 1u, g_own[0], peer[1]);
}

// sec 5.2 has the Default Router List behind it, and sec 6.3.6 the choice there. RFC 4191 sec 3.2 has a more specific
// route before a default one, so the interface with such a route takes the packet.
void test_a_far_destination_goes_through_a_router(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], g_router[0]);
    TEST_ASSERT_TRUE(cached(0u, g_own[0], g_far));

    add_router(1u, g_router[1], IDEMIP_ICMP6_PRF_MEDIUM);
    static const Addr6 other = G6(0x78u, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(other, g_own[1], ANY));
    expect(IDEMIP_PATH_UNICAST, 1u, g_own[1], g_router[1]);
    static const embed_u8 option[24] = {24u,   3u,    64u,   0u,    0u, 0u, 7u, 8u,
                                        0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0x79u};
    nd(1u)->route_args = (Nd6RouteArgs){.router = g_router[1], .option = option, .len = EMBED_SIZEOF(option)};
    Nd6.route_set(nd_mem[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(1u)->status);
    static const Addr6 routed = G6(0x79u, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(routed, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 1u, g_own[1], g_router[1]);
}

// RFC 4861 sec 8.3: a Redirect whose target is the destination makes it a neighbor, which no prefix says. A link-local
// source gets there.
void test_a_redirect_can_make_a_destination_a_neighbor(void)
{
    nd(0u)->dest_args = (Nd6DestArgs){.src = g_ll[0], .dst = g_far, .next_hop = g_far, .neighbor = IDEMIP_ND6_NONE};
    Nd6Cache.dest_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_ll[0], ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_ll[0], g_far);
}

// The packets of such a destination go to the router again when it does not answer. A Redirect gives no neighbor, so
// the entry gets it from the packet that follows.
//
// RFC 7048 sec 3: "In any case, the node SHOULD NOT use an NCE created by a Redirect to send packets if that NCE is in
// the UNREACHABLE state."
void test_a_redirected_destination_that_does_not_answer_goes_through_the_router(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    nd(0u)->dest_args = (Nd6DestArgs){.src = g_own[0], .dst = g_far, .next_hop = g_far, .neighbor = IDEMIP_ND6_NONE};
    Nd6Cache.dest_set(nd_mem[0]);
    const embed_u8 index = neighbor(0u, g_far, IDEMIP_ND6_STALE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], g_far);
    nd(0u)->neighbor_args.index = index;
    Nd6Cache.neighbor_used(nd_mem[0]);
    for (unsigned sweep = 0u; sweep <= IDEMIP_ND6_MAX_UNICAST_SOLICIT; sweep++)
    {
        g_args.now_ms += IDEMIP_ND6_DELAY_FIRST_PROBE_MS + IDEMIP_ND6_RETRANS_TIMER_MS;
        (void)nd(0u);
        Nd6.tick(nd_mem[0]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
    }
    TEST_ASSERT_FALSE_MESSAGE(cached(0u, g_own[0], g_far), "the redirect stayed after its target did not answer");
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], g_router[0]);
}

// The path of a packet that comes from another host.
static IdemIpPathError ask_forward(const embed_u8 *dst, const embed_u8 *src, embed_u8 on)
{
    g_args.forwarding = EMBED_TRUE;
    const IdemIpPathError error = ask(dst, src, on);
    g_args.forwarding = EMBED_FALSE;
    return error;
}

// The source of a packet to forward is an address of no interface here. A packet that this node sends has no such
// source.
void test_a_packet_of_another_host_has_a_path(void)
{
    static const Addr6 host = G6(0u, 0x33u);
    static const Addr6 peer = G6(1u, 9u);
    static const Addr6 group = MC6(0xEu, 5u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(peer, host, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask_forward(peer, host, ANY));
    expect(IDEMIP_PATH_UNICAST, 1u, host, peer);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask_forward(g_far, host, ANY));
    add_router(1u, g_router[1], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask_forward(g_far, host, ANY));
    expect(IDEMIP_PATH_UNICAST, 1u, host, g_router[1]);

    // The scope of a link-local source is for the decision to judge, which has a message for it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask_forward(g_far, g_router[2], ANY));
    expect(IDEMIP_PATH_UNICAST, 1u, g_router[2], g_router[1]);
    // RFC 4007 sec 9: the arrival interface has the zone of a link-local destination.
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask_forward(g_router[0], g_router[2], 1u));
    expect(IDEMIP_PATH_UNICAST, 1u, g_router[2], g_router[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_DESTINATION, ask_forward(group, host, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask_forward(peer, EMBED_NULL, ANY));
}

// RFC 4861 sec 8.2: "A router MUST NOT update its routing tables upon receipt of a Redirect." The Destination Cache has
// what a Redirect said, and RFC 8201 sec 5.2 the path MTU, both for the packets of this node.
void test_forwarding_does_not_use_the_destination_cache(void)
{
    static const Addr6 host = G6(0u, 0x33u);
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask_forward(g_far, host, ANY));
    TEST_ASSERT_FALSE_MESSAGE(cached(0u, host, g_far), "a stranger fills the cache");
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    TEST_ASSERT_TRUE(cached(0u, g_own[0], g_far));

    const embed_u8 *const source[2] = {host, g_own[0]};
    for (unsigned i = 0u; i < 2u; i++)
    {
        nd(0u)->dest_args = (Nd6DestArgs){
            .src = source[i], .dst = g_far, .next_hop = g_router[2], .pmtu = 1300u, .neighbor = IDEMIP_ND6_NONE};
        Nd6Cache.dest_set(nd_mem[0]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask_forward(g_far, host, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, host, g_router[0]);
    TEST_ASSERT_EQUAL_UINT16(1500u, g_path.mtu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], g_router[2]);
    TEST_ASSERT_EQUAL_UINT16(1300u, g_path.mtu);
}

// Two links with a default router each are equal. The one of the source address takes the packet, and else the first.
void test_the_source_decides_between_two_equal_links(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    add_router(1u, g_router[1], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], g_router[0]);
    static const Addr6 other = G6(0x78u, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(other, g_own[1], ANY));
    expect(IDEMIP_PATH_UNICAST, 1u, g_own[1], g_router[1]);
}

// sec 6.3.6 has the routers in turn while no one of them is known to be reachable. sec 5.2 looks in the Destination
// Cache first, so one destination keeps its router and its source address.
void test_a_destination_keeps_its_router(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    add_router(0u, g_router[1], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    const Ip6Path first = g_path;
    for (unsigned turn = 0u; turn < 4u; turn++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(first.next_hop, g_path.next_hop, IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(first.src, g_path.src, IDEMIP_IP6_ADDR_LEN);
    }
}

// sec 7.3.3: a neighbor that does not answer "signals the need for next-hop determination". The entry has the neighbor
// from the packet after the one that made it, so its end takes the entry with it.
void test_a_dead_router_gives_its_destinations_up(void)
{
    static const Addr6 router = LL6(0xB0u);
    nd(0u)->router_args = (Nd6RouterArgs){.addr = router, .lifetime_s = 1800u, .prf = IDEMIP_ICMP6_PRF_MEDIUM};
    Nd6.router_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], router);
    TEST_ASSERT_TRUE(cached(0u, g_own[0], g_far));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, nd(0u)->neighbor);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));

    const embed_u8 index = neighbor(0u, router, IDEMIP_ND6_REACHABLE, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    TEST_ASSERT_TRUE(cached(0u, g_own[0], g_far));
    TEST_ASSERT_EQUAL_UINT8(index, nd(0u)->neighbor);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    nd(0u)->neighbor_args.index = index;
    Nd6Cache.neighbor_remove(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
    TEST_ASSERT_FALSE(cached(0u, g_own[0], g_far));
}

// The same with no source address given: the path has the probe, whichever look at the routers found it.
void test_a_probe_is_there_with_no_source_given(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    (void)neighbor(0u, g_router[0], IDEMIP_ND6_REACHABLE, EMBED_TRUE);
    nd(0u)->router_args = (Nd6RouterArgs){.addr = g_router[1], .lifetime_s = 1800u, .prf = IDEMIP_ICMP6_PRF_HIGH};
    Nd6.router_set(nd_mem[0]);
    nd(0u)->neighbor_args =
        (Nd6NeighborArgs){.addr = g_router[1], .state = IDEMIP_ND6_INCOMPLETE, .is_router = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], g_router[0]);
    TEST_ASSERT_TRUE(g_path.probed);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router[1], g_path.probe, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    TEST_ASSERT_FALSE(g_path.probed);
}

// RFC 4191 sec 3.5: a better router that does not answer gets one Neighbor Solicitation, and the packet goes on.
void test_a_better_router_that_is_dead_gets_a_probe(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    (void)neighbor(0u, g_router[0], IDEMIP_ND6_REACHABLE, EMBED_TRUE);
    nd(0u)->router_args = (Nd6RouterArgs){.addr = g_router[1], .lifetime_s = 1800u, .prf = IDEMIP_ICMP6_PRF_HIGH};
    Nd6.router_set(nd_mem[0]);
    nd(0u)->neighbor_args =
        (Nd6NeighborArgs){.addr = g_router[1], .state = IDEMIP_ND6_INCOMPLETE, .is_router = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], g_router[0]);
    TEST_ASSERT_TRUE(g_path.probed);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router[1], g_path.probe, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    TEST_ASSERT_FALSE_MESSAGE(g_path.probed, "one probe, and the cache has the path after it");
}

// --- the link ------------------------------------------------------------------

// RFC 4007 sec 6: a link-local address and a group without a zone are on the default one, and the source has the zone
// where it is link-local.
void test_a_link_local_destination_is_on_one_link(void)
{
    static const Addr6 peer = LL6(9u);
    static const Addr6 group = MC6(2u, 5u);
    static const Addr6 wide = MC6(0x0Eu, 5u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_ll[0], peer);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, 1u));
    expect(IDEMIP_PATH_UNICAST, 1u, g_ll[1], peer);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(group, g_ll[1], ANY));
    expect(IDEMIP_PATH_GROUP, 1u, g_ll[1], group);
    TEST_ASSERT_EQUAL_UINT8(1u, g_path.hop_limit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(wide, EMBED_NULL, 1u));
    expect(IDEMIP_PATH_GROUP, 1u, g_own[1], wide);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(wide, g_own[1], ANY));
    expect(IDEMIP_PATH_GROUP, 1u, g_own[1], wide);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_PATH_ERR_SOURCE, ask(peer, g_ll[1], 0u), "the source is of another link");
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_UINT8(1u, g_path.netif);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_PATH_ERR_NO_ROUTE, ask(peer, g_ll[0], ANY), "the link of the source is down");
    set_flags(1u, (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(group, EMBED_NULL, ANY));
}

// RFC 8200 sec 5: "IPv6 requires that every link in the Internet have an MTU of 1280 octets or greater." The MTU is the
// lowest one of the interface, of a Router Advertisement (RFC 4861 sec 6.3.4) and of the path (RFC 8201 sec 4).
void test_the_mtu_is_the_lowest_one(void)
{
    static const Addr6 peer = G6(0u, 9u);
    nd(0u)->params_args = (Nd6ParamsArgs){.link_mtu = 1400u, .cur_hop_limit = 33u};
    Nd6.params_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_UINT16(1400u, g_path.mtu);
    TEST_ASSERT_EQUAL_UINT8(33u, g_path.hop_limit);
    IDEMIP_NETIF_IO(netif_mem)->if_args = (NetifIfArgs){.mtu = 1360u, .index = 0u};
    Netif.set_mtu(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_UINT16(1360u, g_path.mtu);

    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    TEST_ASSERT_EQUAL_UINT16(1360u, g_path.mtu);
    static const embed_u16 reported[2] = {1300u, 1480u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        nd(0u)->dest_args =
            (Nd6DestArgs){.src = g_own[0], .dst = g_far, .pmtu = reported[i], .neighbor = IDEMIP_ND6_NONE};
        Nd6Cache.dest_set(nd_mem[0]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
        TEST_ASSERT_EQUAL_UINT16((i == 0u) ? 1300u : 1360u, g_path.mtu);
    }
    IDEMIP_NETIF_IO(netif_mem)->if_args.index = 0u;
    Netif.unbind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(peer, EMBED_NULL, ANY));
    bind_if(0u, 1279u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, ask(peer, EMBED_NULL, ANY));
}

// RFC 8201 sec 3 has the MTU of a path to a group too, and a proxy can be on the way to a neighbor (RFC 4389 sec 4.1).
void test_a_neighbor_and_a_group_have_an_estimate_too(void)
{
    static const Addr6 peer = G6(0u, 9u);
    static const Addr6 group = MC6(5u, 5u);
    const embed_u8 *const to[] = {peer, group};
    for (embed_word i = 0u; i < EMBED_SIZEOF(to) / EMBED_SIZEOF(to[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(to[i], g_own[0], 0u));
        const embed_u16 link_mtu = g_path.mtu;
        nd(0u)->dest_args =
            (Nd6DestArgs){.src = g_own[0], .dst = to[i], .next_hop = to[i], .pmtu = 1300u, .neighbor = IDEMIP_ND6_NONE};
        Nd6Cache.dest_set(nd_mem[0]);
        TEST_ASSERT_GREATER_THAN_UINT16(1300u, link_mtu);
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(to[i], g_own[0], 0u));
        TEST_ASSERT_EQUAL_UINT16(1300u, g_path.mtu);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(to[i], g_path.next_hop, IDEMIP_IP6_ADDR_LEN);
        // The path chooses the source here, and has the estimate of that source.
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(to[i], EMBED_NULL, 0u));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own[0], g_path.src, IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_UINT16(1300u, g_path.mtu);
    }
}

// An interface with no Neighbor Discovery has no neighbor and no router. A group needs neither, and a unique local
// address of the interface is its own proof that the prefix is known-local.
void test_an_interface_without_neighbor_discovery_has_groups_alone(void)
{
    static const Addr6 peer = G6(0u, 9u);
    static const Addr6 group = MC6(2u, 5u);
    static const Addr6 local = {0xFDu, 1u, 1u, 1u, 1u, 0u, 0u, 1u, [15] = 1u};
    add_addr(0u, local, IDEMIP_NETIF_ADDR6_PREFERRED);
    embed_u8 *const held = nd_mem[0];
    nd_mem[0] = EMBED_NULL;
    const IdemIpPathError unicast = ask(peer, EMBED_NULL, ANY);
    const IdemIpPathError link_local = ask(g_router[0], EMBED_NULL, 0u);
    const IdemIpPathError to_group = ask(group, EMBED_NULL, 0u);
    nd_mem[0] = held;
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, unicast);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NO_ROUTE, link_local);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, to_group);
    TEST_ASSERT_EQUAL_UINT16(1500u, g_path.mtu);
    IDEMIP_IP6_SELECT_IO(select_mem)->query_args.addr = local;
    Ip6Select.policy_lookup(select_mem);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ENABLE_IP6_KNOWN_LOCAL ? IDEMIP_IP6_SELECT_LOCAL_LABEL : 13u,
                            IDEMIP_IP6_SELECT_IO(select_mem)->label);
}

// Two routers advertise a prefix with the address of this host in it: a SNAC router the one of 64 bits that the address
// is from, and a router of the site a shorter one. The one of the site is a known-local prefix of 48 bits. With 56 bits
// it is the one of the address, and with 40 bits it is another one, so the address has no known-local prefix then.
//
// RFC 10076 sec 3.3: "PIOs received within fd00::/8 that are not already in the node's known-local ULA list MUST be
// added to the list with an assumed prefix length of /48" and RFC 10076 sec 3.3: "if the ULA interface address was
// generated on the basis of a PIO that has only been seen in RAs in which the SNAC Router flag bit is set, this ULA
// prefix MUST NOT be used as described in this rule (rule 5)."
void test_the_address_of_a_snac_router_makes_no_prefix_known_local(void)
{
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL && IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    static const Addr6 local = {0xFDu, 1u, 1u, 1u, 1u, 1u, 0u, 1u, [15] = 1u};
    static const Addr6 wide = {0xFDu, 1u, 1u, 1u, 1u, 0u, 0u, 0u};
    static const Addr6 site = {0xFDu, 1u, 1u, 1u, 1u, 1u, 1u, 0u, [15] = 9u};
    static const Addr6 peer = G6(0u, 9u);
    static const struct
    {
        const embed_u8 *prefix;
        embed_u8 len;
        embed_u8 label;
    } of_site[2] = {{local, 56u, IDEMIP_IP6_SELECT_LOCAL_LABEL}, {wide, 40u, 13u}};
    for (unsigned i = 0u; i < 4u; i++)
    {
        const unsigned row = i >> 1;
        setUp();
        add_addr(0u, local, IDEMIP_NETIF_ADDR6_PREFERRED);
        for (unsigned k = 0u; k < 2u; k++)
        {
            const embed_bool snac = (embed_bool)(((i + k) & 1u) != 0u);
            nd(0u)->prefix_args = (Nd6PrefixArgs){.router = g_router[k],
                                                  .prefix = snac ? local : of_site[row].prefix,
                                                  .lifetime_s = 9000u,
                                                  .prefix_len = snac ? 64u : of_site[row].len,
                                                  .on_link = EMBED_TRUE,
                                                  .snac = snac};
            Nd6.router_prefix_set(nd_mem[0]);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
        IDEMIP_IP6_SELECT_IO(select_mem)->query_args.addr = site;
        Ip6Select.policy_lookup(select_mem);
        TEST_ASSERT_EQUAL_UINT8(of_site[row].label, IDEMIP_IP6_SELECT_IO(select_mem)->label);
    }
#else
    TEST_IGNORE_MESSAGE("no record of a prefix has its router");
#endif
}

// A SNAC router has a route to the prefix of an address of this host, and it advertises the prefix next to that one.
// The address is from no advertisement, so its own prefix is known-local.
//
// RFC 10076 sec 3.3: "ULA interface addresses from within fd00::/8, particularly ones not created by SLAAC, and not
// already covered by the known-local ULA list, MUST be added to the list with an assumed prefix length of /48."
void test_a_route_of_a_snac_router_leaves_the_address_of_this_host(void)
{
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
    static const Addr6 local = {0xFDu, 1u, 1u, 1u, 1u, 1u, 0u, 1u, [15] = 1u};
    static const Addr6 site = {0xFDu, 1u, 1u, 1u, 1u, 1u, 1u, 0u, [15] = 9u};
    static const Addr6 peer = G6(0u, 9u);
    static const embed_u8 route[16] = {
        IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, 2u, 48u, 0u, 0u, 0u, 0x23u, 0x28u, 0xFDu, 1u, 1u, 1u, 1u, 1u, 0u, 0u};
    add_addr(0u, local, IDEMIP_NETIF_ADDR6_PREFERRED);
    nd(0u)->route_args =
        (Nd6RouteArgs){.router = g_router[0], .option = route, .len = EMBED_SIZEOF(route), .snac = EMBED_TRUE};
    Nd6.route_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    static const Addr6 next = {0xFDu, 1u, 1u, 1u, 1u, 1u, 0u, 2u};
    nd(0u)->prefix_args = (Nd6PrefixArgs){
        .router = g_router[0], .prefix = next, .lifetime_s = 9000u, .prefix_len = 64u, .snac = EMBED_TRUE};
    Nd6.router_prefix_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
#endif
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    IDEMIP_IP6_SELECT_IO(select_mem)->query_args.addr = site;
    Ip6Select.policy_lookup(select_mem);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_SELECT_LOCAL_LABEL, IDEMIP_IP6_SELECT_IO(select_mem)->label);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_IP6_KNOWN_LOCAL is off");
#endif
}

// --- the source ----------------------------------------------------------------

// RFC 6724 sec 4 and sec 5, and RFC 4862 sec 5.4 for an address that is not assigned yet. RFC 4429 sec 2.1 has an
// Optimistic Address as a deprecated one.
//
// RFC 4862 sec 5.5.4: "A deprecated address SHOULD continue to be used as a source address in existing communications,
// but SHOULD NOT be used to initiate new communications if an alternate (non-deprecated) address of sufficient scope
// can easily be used instead."
// RFC 4862 sec 5.5.4: "An invalid address MUST NOT be used as a source address in outgoing communications and MUST NOT
// be recognized as a destination on a receiving interface."
//
// RFC 6724 sec 1: "The selection rules specified in this document MUST NOT be construed to override an application or
// upper layer's explicit choice of a legal destination or source address."
// RFC 6724 sec 4: "if the application or upper layer specifies a source address that is not in the candidate set for
// the destination, then the network layer MUST treat this as an error."
// RFC 6724 sec 4: "If the application or upper layer specifies a source address that is in the candidate set for the
// destination, then the network layer MUST respect that choice."
// RFC 6724 sec 4: "It is RECOMMENDED that the candidate source addresses be the set of unicast addresses assigned to
// the interface that will be used to send to the destination (the 'outgoing' interface)."
void test_the_source_is_an_assigned_address_of_the_interface(void)
{
    static const Addr6 peer = G6(0u, 9u);
    static const Addr6 fresh = G6(0u, 8u);
    drop_addr(0u, g_own[0]);
    add_addr(0u, fresh, IDEMIP_NETIF_ADDR6_TENTATIVE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(peer, fresh, ANY));
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_ll[0], peer);
    drop_addr(0u, fresh);
    add_addr(0u, fresh, IDEMIP_NETIF_ADDR6_DUPLICATE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(peer, fresh, ANY));
    drop_addr(0u, fresh);
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_DEPRECATED);
    add_addr(0u, fresh, IDEMIP_NETIF_ADDR6_PREFERRED);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, fresh, peer);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, g_own[0], ANY));
#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
    drop_addr(0u, fresh);
    drop_addr(0u, g_own[0]);
    add_addr(0u, fresh, IDEMIP_NETIF_ADDR6_OPTIMISTIC);
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_PREFERRED);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, g_own[0], peer);
#endif
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(peer, g_far, ANY));
    // An address whose valid lifetime ended is out of the table.
    drop_addr(0u, g_own[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(peer, g_own[0], ANY));
}

// RFC 4291 sec 2.5.2 has the unspecified address as the source of a host that learns its own. RFC 3590 sec 3 sends an
// MLD Report so, and RFC 4862 sec 5.4.2 a Neighbor Solicitation, both to a group.
void test_the_unspecified_source_goes_to_a_group_alone(void)
{
    static const Addr6 group = MC6(2u, 0x16u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(group, g_none, 1u));
    expect(IDEMIP_PATH_GROUP, 1u, g_none, group);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(g_router[0], g_none, 1u));
    static const Addr6 peer = G6(0u, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(peer, g_none, ANY));
    drop_addr(1u, g_ll[1]);
    drop_addr(1u, g_own[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(group, EMBED_NULL, 1u));
}

// RFC 4007 sec 9 has no router forward a packet whose source is link-local to another link, so it does not go out.
void test_a_link_local_source_stays_before_the_router(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(g_far, g_ll[0], ANY));
    drop_addr(0u, g_own[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_SOURCE, ask(g_far, EMBED_NULL, 0u));
}

// RFC 8028 sec 3.2 and sec 3.3, and RFC 6724 sec 5 rule 5.5: the source and the router are of one prefix, so a packet
// of one provider does not go through the router of another one.
void test_the_source_and_the_router_are_a_pair(void)
{
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    static const Addr6 second = G6(2u, 1u);
    add_addr(0u, second, IDEMIP_NETIF_ADDR6_PREFERRED);
    const embed_u8 *const prefix[2] = {g_own[0], second};
    for (unsigned i = 0u; i < 2u; i++)
    {
        add_router(0u, g_router[i], (i == 1u) ? IDEMIP_ICMP6_PRF_HIGH : IDEMIP_ICMP6_PRF_MEDIUM);
        nd(0u)->prefix_args = (Nd6PrefixArgs){.router = g_router[i],
                                              .prefix = prefix[i],
                                              .lifetime_s = 1800u,
                                              .preferred_s = 1800u,
                                              .prefix_len = 64u,
                                              .on_link = EMBED_TRUE,
                                              .autonomous = EMBED_TRUE};
        Nd6.router_prefix_set(nd_mem[0]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
    }
    for (unsigned i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, prefix[i], ANY));
        expect(IDEMIP_PATH_UNICAST, 0u, prefix[i], g_router[i]);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    expect(IDEMIP_PATH_UNICAST, 0u, second, g_router[1]);
#else
    TEST_IGNORE_MESSAGE("the build keeps no prefix of a router");
#endif
}

// RFC 7084 sec 4.4.1: "In the event that forwarding rules produce a tie between 6rd and native IPv6, by default, the
// IPv6 CE router MUST prefer native IPv6." The place of the tunnel in the table has no effect. A source that is an
// address of the tunnel keeps its interface.
void test_a_tunnel_goes_last_of_two_that_are_equal(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_HIGH);
    add_router(1u, g_router[1], IDEMIP_ICMP6_PRF_LOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, g_path.netif, "two links are in their order");
    set_flags(0u, IDEMIP_NETIF_FLAG_TUNNEL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_UINT8(1u, g_path.netif);
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    // With this option off, the Destination Cache has one path for all the sources.
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, g_own[0], ANY));
    TEST_ASSERT_EQUAL_UINT8(0u, g_path.netif);
#endif
    set_flags(1u, IDEMIP_NETIF_FLAG_TUNNEL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(g_far, EMBED_NULL, ANY));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, g_path.netif, "two tunnels are in their order");
}

// RFC 6724 sec 2.1 has the policy table as the administrator's. A choice writes the candidates and no policy.
void test_a_choice_keeps_the_policy_table(void)
{
    static const Addr6 peer = G6(0u, 9u);
    static const Addr6 prefix = G6(0u, 0u);
    Ip6SelectIo *const select = IDEMIP_IP6_SELECT_IO(select_mem);
    select->policy_args = (Ip6SelectPolicyArgs){.prefix = prefix, .prefix_len = 64u, .precedence = 44u, .label = 77u};
    Ip6Select.policy_set(select_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select->status);
    for (unsigned i = 0u; i < 2u * IDEMIP_IP6_SELECT_SOURCES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_PATH_ERR_NONE, ask(peer, EMBED_NULL, ANY));
    }
    select->query_args = (Ip6SelectQueryArgs){.addr = peer};
    Ip6Select.policy_lookup(select_mem);
    TEST_ASSERT_EQUAL_UINT8(77u, select->label);
}
