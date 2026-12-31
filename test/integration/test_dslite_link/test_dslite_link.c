// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A router whose provider has IPv6 alone, with a host of IPv4 on its other link. The suite plays the AFTR of the
// provider and that host. The router is a whole node of this library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/edge.h"

EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT > 2u, "the tunnel has a row of its own");

// The row of the tunnel. Rows 0 and 1 are the two links of the router.
#define TUNNEL 2u
#define SITE_MASK 0xFFFFFF00u
#define INSIDE 0xC0A80101u  // the address of the router on the link of the host
#define STATION 0xC0A80109u // the host
#define WORLD 0xCB007109u   // RFC 5737 has 203.0.113.0/24 for documentation

static const Addr6 g_aftr = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0xAAu, [15] = 1u};

static embed_u8 *g_dslite;
static embed_u8 *g_reass4;
static embed_u8 *g_reass6;
static embed_u8 *g_route4;
static embed_u8 *g_forward4;
static embed_u8 *g_icmp4;
static embed_u8 g_kept[4][2048];
static embed_u8 g_datagram[2048];

void setUp(void)
{
    edge_reset();
    idemip_test_borrow(&g_dslite, IDEMIP_DSLITE_IF_BORROW, idemip_owner_dslite_if);
    idemip_test_borrow(&g_reass4, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    idemip_test_borrow(&g_reass6, IDEMIP_IP6_REASS_BORROW, idemip_owner_ip6_reass);
    idemip_test_borrow(&g_route4, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&g_forward4, IDEMIP_IP4_FORWARD_BORROW, idemip_owner_ip4_forward);
    idemip_test_borrow(&g_icmp4, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the router ------------------------------------------------------------------

static DsliteIfIo *tunnel(void)
{
    return IDEMIP_DSLITE_IF_IO(g_dslite);
}

static embed_u32 counted_at(embed_u8 row, IdemIpStatsIfCounter id)
{
    IDEMIP_STATS_IO(g_node[0].stats)->if_args = (StatsIfArgs){.netif = row, .id = id};
    Stats.if_read(g_node[0].stats);
    return IDEMIP_STATS_IO(g_node[0].stats)->value;
}

static embed_u32 counted_of(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(g_node[0].stats)->ctr_args.id = id;
    Stats.read(g_node[0].stats);
    return IDEMIP_STATS_IO(g_node[0].stats)->value;
}

static embed_u32 counted_on(IdemIpStatsIfCounter id)
{
    return counted_at(TUNNEL, id);
}

// The row of a tunnel, in the send path and in the receive path.
static void row_is(embed_u8 row, embed_u8 *unit)
{
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    out->if_args = (OutputIfArgs){.dslite = unit, .index = row};
    Output.if_bind(g_node[0].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    di->if_args = (DispatchIfArgs){.dslite = unit, .index = row};
    Dispatch.if_bind(g_node[0].dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
}

// The address of IPv4 on the link of the host, and the units that the nodes of edge.h have no IPv4 in.
static void ipv4_up(void)
{
    const NodeUnits *const n = &g_node[0];
    NetifIo *const nf = IDEMIP_NETIF_IO(n->netif);
    nf->addr4_args = (NetifAddr4Args){.addr = INSIDE, .netmask = SITE_MASK, .index = LAN};
    Netif.set_addr4(n->netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    ArpTableIo *const arp = IDEMIP_ARP_IO(n->arp);
    arp->now_ms = g_now;
    arp->add_args =
        (ArpAddArgs){.spa = STATION, .sha = g_mac[HOST], .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4, .netif = LAN};
    ArpTable.add(n->arp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, arp->status);
    Ip4Reass.clear(g_reass4);
    Ip6Reass.clear(g_reass6);
    Ip4Route.clear(g_route4);
    Ip4Forward.clear(g_forward4);
    IcmpIn.clear(g_icmp4);
    OutputIo *const out = IDEMIP_OUTPUT_IO(n->output);
    out->bind_args.ip4_route = g_route4;
    Output.bind(n->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->dispatch);
    di->bind_args.arp = n->arp;
    di->bind_args.ip4_addr = n->ip4_addr;
    di->bind_args.ip4_reass = g_reass4;
    di->bind_args.ip6_reass = g_reass6;
    di->bind_args.icmp_in = g_icmp4;
    Dispatch.bind(n->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    ForwardIo *const fw = IDEMIP_FORWARD_IO(n->forward);
    fw->bind_args.ip4_addr = n->ip4_addr;
    fw->bind_args.ip4_route = g_route4;
    fw->bind_args.ip4_forward = g_forward4;
    Forward.bind(n->forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fw->status);
    for (embed_u8 i = 0u; i < 3u; i++)
    {
        fw->if_args = (ForwardIfArgs){.nd6 = (i == TUNNEL) ? EMBED_NULL : g_port[i].nd, .index = i};
        Forward.if_bind(n->forward);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fw->status);
    }
}

static IdemIpStatus tunnel_up(void)
{
    tunnel()->up_args.aftr = g_aftr;
    DsliteIf.up(g_dslite);
    return tunnel()->status;
}

static void site_up(void)
{
    delegated();
    DsliteIf.clear(g_dslite);
    tunnel()->bind_args = (DsliteIfBindArgs){.netif = g_node[0].netif, .index = TUNNEL, .link = WAN};
    DsliteIf.bind(g_dslite);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
    ipv4_up();
    row_is(TUNNEL, g_dslite);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel_up());
    g_logged = 0u;
}

// --- the frames ------------------------------------------------------------------

// A datagram of UDP in g_datagram, @p len octets of data.
static embed_u8 *datagram_of(embed_u32 src, embed_u32 dst, embed_word len, embed_u8 tos, embed_bool df)
{
    const IdemIpIp4Fields fields = {.tos = tos,
                                    .total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len),
                                    .id = 0x4242u,
                                    .flags_frag = df ? (embed_u16)IDEMIP_IP4_FLAG_DF : 0u,
                                    .ttl = 64u,
                                    .proto = DATA,
                                    .src = src,
                                    .dst = dst};
    idemip_ip4_build(g_datagram, &fields);
    for (embed_word i = 0u; i < len; i++)
    {
        g_datagram[IDEMIP_IPV4_HDR_LEN + i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    return g_datagram;
}

// The host sends g_datagram to the router.
static void station_sends(void)
{
    static embed_u8 frame[FRAME];
    const embed_word len = idemip_ip4_total_len(g_datagram);
    idemip_eth_build(frame, g_mac[LAN], g_mac[HOST], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN, .src = g_datagram, .bytes = len);
    put_on_wire(HOST, frame, (embed_word)IDEMIP_ETH_HDR_LEN + len);
    run_for(20u);
}

// The packet number @p which that the router sent to an AFTR, or null.
static const embed_u8 *carried_to(const embed_u8 *aftr, unsigned which)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const ip = ip_of(&g_log[i]);
        if (g_log[i].from == WAN && idemip_eth_type(g_log[i].bytes) == IDEMIP_ETHERTYPE_IPV6 &&
            idemip_bytes_eq(idemip_ip6_dst(ip), aftr, IDEMIP_IP6_ADDR_LEN))
        {
            if (which == 0u)
            {
                return ip;
            }
            which--;
        }
    }
    return EMBED_NULL;
}

static const embed_u8 *carried(unsigned which)
{
    return carried_to(g_aftr, which);
}

// The datagram in a packet that is whole, after a check of the header that RFC 2473 sec 5 has.
static const embed_u8 *inner_of(const embed_u8 *packet)
{
    TEST_ASSERT_NOT_NULL_MESSAGE(packet, "nothing went into the tunnel");
    const embed_u8 *const ip = packet + IDEMIP_IPV6_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DSLITE_PROTO, idemip_ip6_next_hdr(packet));
    TEST_ASSERT_EQUAL_HEX8(idemip_ip4_tos(ip), idemip_ip6_traffic_class(packet));
    TEST_ASSERT_EQUAL_UINT16(idemip_ip4_total_len(ip), idemip_ip6_payload_len(packet));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, idemip_ip6_hop_limit(packet));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, FRAME));
    return ip;
}

// The last datagram of IPv4 that the router gave the host.
static const embed_u8 *station_heard(void)
{
    for (unsigned i = g_logged; i != 0u; i--)
    {
        if (g_log[i - 1u].from == LAN && idemip_eth_type(g_log[i - 1u].bytes) == IDEMIP_ETHERTYPE_IPV4)
        {
            return ip_of(&g_log[i - 1u]);
        }
    }
    return EMBED_NULL;
}

// The address of the router that the AFTR sends to.
static const embed_u8 *this_end(void)
{
    static Addr6 out;
    OutputIo *const send = IDEMIP_OUTPUT_IO(g_node[0].output);
    send->now_ms = g_now;
    send->path6_args = (OutputPath6Args){.dst = g_aftr, .netif = WAN};
    Output.path6(g_node[0].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send->status);
    copy_addr(out, send->path.src6);
    return out;
}

static embed_word framed_from(embed_u8 *frame, const embed_u8 *from, embed_u8 traffic_class, embed_word at,
                              embed_word len, embed_bool whole, embed_bool more)
{
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    const embed_word head = whole ? 0u : 8u;
    idemip_eth_build(frame, g_mac[WAN], g_mac[PROVIDER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const IdemIpIp6BuildArgs fields = {.src = from,
                                       .dst = this_end(),
                                       .payload_len = (embed_u16)(head + len),
                                       .next_hdr = whole ? IDEMIP_DSLITE_PROTO : IDEMIP_IP6_NH_FRAGMENT,
                                       .hop_limit = 64u,
                                       .traffic_class = traffic_class};
    idemip_ip6_build(ip, &fields);
    embed_u8 *const body = ip + IDEMIP_IPV6_HDR_LEN;
    if (!whole)
    {
        mmgr_buf_zero(body, 8u);
        body[0] = IDEMIP_DSLITE_PROTO;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = body + 2u, .val = (embed_u16)(at | (more ? 1u : 0u)),
                   .width = MMGR_ENDIAN_16);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = body + head, .src = g_datagram + at, .bytes = len);
    return (embed_word)(IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + head + len);
}

// The datagram of g_datagram comes to the router in one packet.
static void arrives(const embed_u8 *from, embed_u8 traffic_class)
{
    static embed_u8 frame[2048];
    const embed_word len = idemip_ip4_total_len(g_datagram);
    const embed_word framed = framed_from(frame, from, traffic_class, 0u, len, EMBED_TRUE, EMBED_FALSE);
    put_on_wire(PROVIDER, frame, framed);
    run_for(20u);
}

// --- into the tunnel ---------------------------------------------------------------

// RFC 6333 sec 5.2 has the tunnel, and RFC 2473 sec 5 each field of the header. The datagram has the address of the
// host still, because the AFTR has the address translation.
//
// RFC 7084 sec 4.4.2: "The IPv6 CE router MUST NOT perform IPv4 Network Address Translation (NAT) on IPv4 traffic
// encapsulated using DS-Lite."
// RFC 7084 sec 4.4.2: "The IPv6 CE router SHOULD implement DS-Lite functionality."
// RFC 6333 sec 4.2: "A DS-Lite CPE SHOULD NOT operate a NAT function between an internal interface and a B4 interface,"
// RFC 6333 sec 7.1: "Tunneling MUST be done in accordance to [RFC2473] and [RFC4213]."
// RFC 6333 sec 7.1: "Traffic classes ([RFC2474]) from the IPv4 headers MUST be carried over to the IPv6 headers and
// vice versa." RFC 7084 sec 4.4.2: "If DS-Lite is supported, it MUST be implemented according to [RFC6333]."
void test_a_datagram_of_the_site_goes_to_the_aftr(void)
{
    site_up();
    (void)datagram_of(STATION, WORLD, 100u, 0xB9u, EMBED_FALSE);
    station_sends();
    const embed_u8 *const packet = carried(0u);
    const embed_u8 *const ip = inner_of(packet);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(this_end(), idemip_ip6_src(packet), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX32(STATION, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(WORLD, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT8(63u, idemip_ip4_ttl(ip));
    TEST_ASSERT_EQUAL_HEX16(0x4242u, idemip_ip4_id(ip));
    TEST_ASSERT_EQUAL_HEX8(0xB9u, idemip_ip4_tos(ip));
    TEST_ASSERT_EQUAL_MEMORY(g_datagram + IDEMIP_IPV4_HDR_LEN, ip + IDEMIP_IPV4_HDR_LEN, 100u);
    TEST_ASSERT_NULL(carried(1u));
    TEST_ASSERT_EQUAL_UINT32(1u, counted_on(IDEMIP_STAT_IF_OUT_UCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(160u, counted_on(IDEMIP_STAT_IF_OUT_OCTETS));
}

// A datagram of 1500 octets has no room in one packet of the link. The packet goes in fragments, and the datagram in it
// has none.
//
// RFC 6333 sec 5.3: "the B4 element MUST perform fragmentation and reassembly if the outgoing link MTU cannot
// accommodate the extra IPv6 header." RFC 6333 sec 5.3: "The inner IPv4 packet MUST NOT be fragmented." RFC 6333
// sec 5.3: "Fragmentation MUST happen after the encapsulation of the IPv6 packet."
void test_a_full_datagram_goes_in_fragments_of_ipv6(void)
{
    static embed_u8 whole[1500];
    embed_word got = 0u;
    site_up();
    (void)datagram_of(STATION, WORLD, 1480u, 0u, EMBED_FALSE);
    station_sends();
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u8 *const packet = carried(i);
        TEST_ASSERT_NOT_NULL(packet);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_FRAGMENT, idemip_ip6_next_hdr(packet));
        const embed_u8 *const fragment = packet + IDEMIP_IPV6_HDR_LEN;
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_DSLITE_PROTO, fragment[0]);
        TEST_ASSERT_EQUAL_UINT(got, idemip_ip6_frag_offset_bytes(fragment));
        const embed_word len = (embed_word)(idemip_ip6_payload_len(packet) - 8u);
        TEST_ASSERT_LESS_OR_EQUAL_UINT(EMBED_SIZEOF(whole), got + len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole + got, .src = fragment + 8u, .bytes = len);
        got += len;
    }
    TEST_ASSERT_NULL(carried(2u));
    TEST_ASSERT_EQUAL_UINT(1500u, got);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(whole, 1500u));
    TEST_ASSERT_FALSE(idemip_ip4_is_fragment(whole));
    TEST_ASSERT_EQUAL_MEMORY(g_datagram + IDEMIP_IPV4_HDR_LEN, whole + IDEMIP_IPV4_HDR_LEN, 1480u);
}

// RFC 2473 sec 7.2 (a) has a message with the MTU of the tunnel for a datagram that nobody can cut.
void test_a_datagram_that_nobody_can_cut_gets_the_mtu_of_the_tunnel(void)
{
    site_up();
    (void)datagram_of(STATION, WORLD, 1440u, 0u, EMBED_TRUE);
    station_sends();
    TEST_ASSERT_EQUAL_UINT16(1460u, idemip_ip4_total_len(inner_of(carried(0u))));
    g_logged = 0u;
    (void)datagram_of(STATION, WORLD, 1441u, 0u, EMBED_TRUE);
    station_sends();
    TEST_ASSERT_NULL(carried(0u));
    const embed_u8 *const ip = station_heard();
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, ip[IDEMIP_IPV4_HDR_LEN]);
    TEST_ASSERT_EQUAL_UINT8(4u, ip[IDEMIP_IPV4_HDR_LEN + 1u]);
    TEST_ASSERT_EQUAL_UINT16(1460u,
                             (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ip + IDEMIP_IPV4_HDR_LEN + 6u,
                                                   .width = MMGR_ENDIAN_16));
}

// The router of the provider has no hardware address any more, and it does not answer.
static void provider_is_silent(void)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(g_port[WAN].nd);
    nd->neighbor_args = (Nd6NeighborArgs){.addr = g_provider};
    Nd6Cache.neighbor_find(g_port[WAN].nd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    nd->neighbor_args.index = nd->neighbor;
    Nd6Cache.neighbor_remove(g_port[WAN].nd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    // The end of the neighbor takes its router off the list, so an advertisement with no hardware address puts it back.
    nd->router_args = (Nd6RouterArgs){.addr = g_provider, .lifetime_s = 1800u};
    Nd6.router_set(g_port[WAN].nd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
}

// RFC 4861 sec 7.2.2 has the message for a next hop that does not answer. The host hears of it in IPv4, about the
// datagram that it sent.
void test_a_provider_that_does_not_answer_is_an_unreachable_host(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    site_up();
    provider_is_silent();
    (void)datagram_of(STATION, WORLD, 40u, 0u, EMBED_FALSE);
    station_sends();
    run_for(20000u);
    TEST_ASSERT_NULL(carried(0u));
    const embed_u8 *const ip = station_heard();
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, ip[IDEMIP_IPV4_HDR_LEN]);
    TEST_ASSERT_EQUAL_UINT8(1u, ip[IDEMIP_IPV4_HDR_LEN + 1u]);
    TEST_ASSERT_EQUAL_HEX32(WORLD, idemip_ip4_dst(ip + IDEMIP_IPV4_HDR_LEN + 8u));
#else
    TEST_IGNORE_MESSAGE("the build has no ICMP errors");
#endif
}

// --- out of the tunnel ---------------------------------------------------------------

// A packet with a datagram of IPv4 that another host made for an AFTR of its own is no datagram of this tunnel. Where
// the provider does not answer, the host hears of the whole packet in IPv6 (RFC 4443 sec 3.1).
void test_the_tunnel_of_another_host_is_a_packet_like_each_other_one(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    site_up();
    provider_is_silent();
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[1].output);
    out->now_ms = g_now;
    out->send6_args = (OutputSend6Args){.payload = datagram_of(STATION, WORLD, 20u, 0u, EMBED_FALSE),
                                        .dst = g_far,
                                        .payload_len = 40u,
                                        .proto = IDEMIP_DSLITE_PROTO,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(g_node[1].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    run_for(20000u);
    unreachable(LAN, IDEMIP_ICMP6_DU_ADDR_UNREACH);
    const embed_u8 *const quote = ip_of(last(LAN, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE)) + IDEMIP_IPV6_HDR_LEN + 8u;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, idemip_ip6_dst(quote), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DSLITE_PROTO, idemip_ip6_next_hdr(quote));
    TEST_ASSERT_NULL(station_heard());
#else
    TEST_IGNORE_MESSAGE("the build has no ICMP errors");
#endif
}

void test_a_datagram_from_the_aftr_goes_to_the_host(void)
{
    site_up();
    (void)datagram_of(WORLD, STATION, 60u, 0x20u, EMBED_FALSE);
    arrives(g_aftr, 0x20u);
    const embed_u8 *const ip = station_heard();
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_HEX32(WORLD, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_UINT8(63u, idemip_ip4_ttl(ip));
    TEST_ASSERT_EQUAL_MEMORY(g_datagram + IDEMIP_IPV4_HDR_LEN, ip + IDEMIP_IPV4_HDR_LEN, 60u);
    TEST_ASSERT_EQUAL_UINT32(1u, counted_on(IDEMIP_STAT_IF_IN_UCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(120u, counted_on(IDEMIP_STAT_IF_IN_OCTETS));
    // Another node is no AFTR, and its packet has a protocol that nothing here takes.
    g_logged = 0u;
    arrives(g_far, 0u);
    TEST_ASSERT_NULL(station_heard());
    TEST_ASSERT_EQUAL_UINT32(1u, tunnel()->refused);
}

// RFC 6333 sec 5.3: "Reassembly MUST happen before the decapsulation of the IPv4 packet." The datagram has 1500 octets.
//
// RFC 6333 sec 5.3: "the B4 element MUST perform fragmentation and reassembly if the outgoing link MTU cannot
// accommodate the extra IPv6 header."
void test_the_fragments_of_a_packet_are_one_datagram(void)
{
    site_up();
    DispatchIo *const io = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    io->if_args = (DispatchIfArgs){.ndp = g_port[WAN].ndp, .index = WAN}; // each descriptor is a token of the caller
    Dispatch.if_bind(g_node[0].dispatch);
    (void)datagram_of(WORLD, STATION, 1480u, 0u, EMBED_FALSE);
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_word len = framed_from(g_kept[i], g_aftr, 0u, (i == 0u) ? 0u : 800u, (i == 0u) ? 800u : 700u,
                                           EMBED_FALSE, (embed_bool)(i == 0u));
        io->input_args = (DispatchInputArgs){.frame = g_kept[i],
                                             .len = len,
                                             .out = g_scratch[WAN],
                                             .out_cap = IDEMIP_ETH_FRAME_MAX,
                                             .now_ms = g_now,
                                             .desc = (embed_u16)i,
                                             .netif = WAN};
        Dispatch.input(g_node[0].dispatch);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    }
    TEST_ASSERT_EQUAL_UINT8(TUNNEL, io->netif);
    run_for(20u);
    const embed_u8 *const ip = station_heard();
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_UINT16(1500u, idemip_ip4_total_len(ip));
    TEST_ASSERT_EQUAL_MEMORY(g_datagram + IDEMIP_IPV4_HDR_LEN, ip + IDEMIP_IPV4_HDR_LEN, 1480u);
}

// RFC 6333 sec 5.7: "192.0.0.1 is reserved for the AFTR element, and 192.0.0.2 is reserved for the B4 element." The
// AFTR asks the router, and the answer goes back by the tunnel.
void test_the_aftr_can_ask_the_router(void)
{
    site_up();
    embed_u8 *const ip = datagram_of(IDEMIP_DSLITE_AFTR4, IDEMIP_DSLITE_B4, 16u, 0u, EMBED_FALSE);
    embed_u8 *const msg = ip + IDEMIP_IPV4_HDR_LEN;
    ip[IDEMIP_IP4_OFF_PROTO] = IDEMIP_IP4_PROTO_ICMP;
    idemip_ip4_recksum(ip);
    mmgr_buf_zero(msg, 8u);
    msg[0] = 8u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u,
               .val = idemip_cksum_final(idemip_cksum_accum(0u, msg, 16u)), .width = MMGR_ENDIAN_16);
    arrives(g_aftr, 0u);
    const embed_u8 *const answer = inner_of(carried(0u));
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DSLITE_B4, idemip_ip4_src(answer));
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DSLITE_AFTR4, idemip_ip4_dst(answer));
    TEST_ASSERT_EQUAL_UINT8(0u, answer[IDEMIP_IPV4_HDR_LEN]);
}

// --- the send path of the router itself -------------------------------------------------

// A datagram of the router with @p total octets, and with Don't Fragment or as a probe where the case has that.
static IdemIpStatus self_sends(embed_word total, embed_bool df, embed_bool probe)
{
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    out->now_ms = g_now;
    out->send4_args = (OutputSend4Args){.payload = g_datagram,
                                        .dst = WORLD,
                                        .payload_len = (embed_u16)(total - IDEMIP_IPV4_HDR_LEN),
                                        .proto = DATA,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY,
                                        .df = df,
                                        .probe = probe};
    Output.send4(g_node[0].output);
    return out->status;
}

// The send path gets a datagram of the host with @p total octets from the caller, as forward.h gives it.
static IdemIpStatus passes(embed_word total)
{
    static const embed_u8 hop[4] = {192u, 0u, 0u, 1u};
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    const embed_u8 *const ip = datagram_of(STATION, WORLD, (embed_word)(total - IDEMIP_IPV4_HDR_LEN), 0u, EMBED_FALSE);
    out->now_ms = g_now;
    out->forward_args = (OutputForwardArgs){.hdr = ip,
                                            .payload = ip + IDEMIP_IPV4_HDR_LEN,
                                            .next_hop = hop,
                                            .hdr_len = IDEMIP_IPV4_HDR_LEN,
                                            .payload_len = (embed_u16)(total - IDEMIP_IPV4_HDR_LEN),
                                            .mtu = IDEMIP_DSLITE_MTU,
                                            .netif = TUNNEL,
                                            .from = LAN,
                                            .cast = IDEMIP_PATH_UNICAST};
    Output.forward(g_node[0].output);
    return out->status;
}

static IdemIpOutputError refusal(void)
{
    return IDEMIP_OUTPUT_IO(g_node[0].output)->error;
}

// RFC 2473 sec 7.2 (a) has a datagram with Don't Fragment that is too long go no further, and a probe is one too. The
// packet of each other one goes in fragments, up to the MTU of the tunnel.
void test_a_datagram_of_the_router_has_the_mtu_of_the_tunnel(void)
{
    site_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, self_sends(1460u, EMBED_TRUE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, self_sends(1460u, EMBED_FALSE, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, self_sends(1461u, EMBED_TRUE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, refusal());
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, self_sends(1461u, EMBED_FALSE, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, refusal());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, self_sends(1461u, EMBED_FALSE, EMBED_FALSE));
    run_for(2000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, passes(1500u));
    run_for(2000u);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, passes(1501u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, refusal());
}

// With no room for one more datagram, or with no Identification for its fragments, the datagram stays with the caller.
void test_a_send_path_with_no_room_is_busy(void)
{
    site_up();
    IdemIpStatus status = IDEMIP_OK;
    g_no_room = EMBED_TRUE;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, self_sends(60u, EMBED_FALSE, EMBED_FALSE));
    }
    status = self_sends(60u, EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, passes(60u));
    g_no_room = EMBED_FALSE;
    run_for(2000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, self_sends(60u, EMBED_FALSE, EMBED_FALSE), "the positive control");
    run_for(2000u);
#if IDEMIP_ENABLE_IP6_IDENT
    Ip6Ident.clear(g_node[0].ident6);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, self_sends(1500u, EMBED_FALSE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, self_sends(60u, EMBED_FALSE, EMBED_FALSE));
    run_for(2000u);
#endif
#if IDEMIP_ENABLE_IP4_IDENT
    IDEMIP_IP4_IDENT_IO(g_node[0].ident4)->now_ms = g_now;
    for (embed_u32 i = 0u; i <= 65536u; i++)
    {
        Ip4Ident.take(g_node[0].ident4);
    }
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_IDENT_IO(g_node[0].ident4)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, self_sends(60u, EMBED_FALSE, EMBED_FALSE));
#endif
}

// An AFTR with an address of this router is no other end, so nothing goes to it, and the host has no way out.
void test_an_aftr_at_an_address_of_the_router_is_no_way_out(void)
{
    static Addr6 own;
    site_up();
    copy_addr(own, this_end());
    tunnel()->up_args.aftr = own;
    DsliteIf.up(g_dslite);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, self_sends(60u, EMBED_FALSE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OUTPUT_ERR_NO_ROUTE, refusal(), "the node has no loopback interface");
    static embed_u8 *loop;
    idemip_test_borrow(&loop, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    Loopif.clear(loop);
    static const embed_u8 loop6[IDEMIP_IP6_ADDR_LEN] = {[15] = 1u};
    IDEMIP_LOOPIF_IO(loop)->bind_args.addr6 = loop6;
    IDEMIP_LOOPIF_IO(loop)->bind_args.addr4 = 0x7F000001u;
    IDEMIP_LOOPIF_IO(loop)->bind_args.mtu = 1500u;
    Loopif.bind(loop);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_LOOPIF_IO(loop)->status);
    IDEMIP_OUTPUT_IO(g_node[0].output)->bind_args.loopif = loop;
    Output.bind(g_node[0].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_OUTPUT_IO(g_node[0].output)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, self_sends(60u, EMBED_FALSE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_DESTINATION, refusal());
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, passes(60u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_DESTINATION, refusal());
    g_logged = 0u;
    (void)datagram_of(STATION, WORLD, 40u, 0u, EMBED_FALSE);
    station_sends();
#if IDEMIP_ENABLE_ICMP_ERRORS
    const embed_u8 *const ip = station_heard();
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, ip[IDEMIP_IPV4_HDR_LEN]);
#endif
}

void test_the_mtu_is_the_one_of_a_tunnel_that_is_up(void)
{
    embed_u8 *const work = g_node[0].output;
    OutputIo *const out = IDEMIP_OUTPUT_IO(work);
    static const embed_u8 none[2] = {WAN, IDEMIP_NETIF_COUNT};
    site_up();
    out->now_ms = g_now;
    out->if_args.index = TUNNEL;
    Output.mtu_dslite(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    TEST_ASSERT_EQUAL_UINT16(1460u, out->path.mtu);
    for (unsigned i = 0u; i < 2u; i++)
    {
        out->if_args.index = none[i];
        Output.mtu_dslite(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out->status);
    }
    out->if_args.index = TUNNEL;
    DsliteIf.down(g_dslite);
    Output.mtu_dslite(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, out->error);
    Output.mtu_dslite(EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_OUTPUT_BORROW);
    Output.mtu_dslite(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out->status);
}

// --- the receive path ------------------------------------------------------------------

// The packet of an AFTR can come by another link. A router with no tunnel has no use for it, and a packet that is
// longer than the place for a copy cannot get the class of its header.
void test_a_packet_of_the_aftr_by_another_way(void)
{
    static embed_u8 frame[2048];
    site_up();
    (void)datagram_of(WORLD, STATION, 60u, 0u, EMBED_FALSE);
    const embed_word framed = framed_from(frame, g_aftr, 0u, 0u, 80u, EMBED_TRUE, EMBED_FALSE);
    idemip_eth_build(frame, g_mac[LAN], g_mac[HOST], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    put_on_wire(HOST, frame, framed);
    run_for(20u);
    TEST_ASSERT_NOT_NULL(station_heard());
    g_logged = 0u;
    DispatchIo *const io = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    io->input_args = (DispatchInputArgs){
        .frame = g_kept[0],
        .len = framed_from(g_kept[0], g_aftr, 0x20u, 0u, IDEMIP_REASS_BYTES, EMBED_TRUE, EMBED_FALSE),
        .out = g_scratch[WAN],
        .out_cap = IDEMIP_ETH_FRAME_MAX,
        .now_ms = g_now,
        .netif = WAN};
    Dispatch.input(g_node[0].dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_DSLITE, io->drop);
    row_is(TUNNEL, EMBED_NULL);
    arrives(g_aftr, 0u);
    TEST_ASSERT_NULL(station_heard());
    TEST_ASSERT_EQUAL_UINT32(0u, tunnel()->refused);
}

// RFC 6334 sec 5: "if the B4 system is attached to multiple networks that provide the AFTR-Name option, then the B4
// system MUST configure a tunnel for each interface separately, as each DS-Lite tunnel provides IPv4 connectivity for
// each distinct interface." RFC 6333 sec 5.7 has another address of the range for the second one.
void test_each_interface_has_a_tunnel_of_its_own(void)
{
    static const Addr6 other_aftr = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0xABu, [15] = 1u};
    static const embed_u8 row[2] = {TUNNEL, LAN};
    static const embed_u32 mine[2] = {IDEMIP_DSLITE_B4, IDEMIP_DSLITE_B4 + 1u};
    const embed_u8 *const end[2] = {g_aftr, other_aftr};
    static embed_u8 *second;
    site_up();
    idemip_test_borrow(&second, IDEMIP_DSLITE_IF_BORROW, idemip_owner_dslite_if);
    DsliteIf.clear(second);
    DsliteIfIo *const io = IDEMIP_DSLITE_IF_IO(second);
    io->bind_args = (DsliteIfBindArgs){.netif = g_node[0].netif, .addr = mine[1], .index = row[1], .link = WAN};
    DsliteIf.bind(second);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    row_is(row[1], second);
    io->up_args.aftr = other_aftr;
    DsliteIf.up(second);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    for (unsigned i = 0u; i < 2u; i++)
    {
        g_logged = 0u;
        out->now_ms = g_now;
        out->send4_args =
            (OutputSend4Args){.payload = g_datagram, .dst = WORLD, .payload_len = 40u, .proto = DATA, .netif = row[i]};
        Output.send4(g_node[0].output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        run_for(2000u);
        TEST_ASSERT_EQUAL_HEX32(mine[i], idemip_ip4_src(inner_of(carried_to(end[i], 0u))));
        TEST_ASSERT_NULL(carried_to(end[1u - i], 0u));
        const embed_u32 before = counted_at(row[i], IDEMIP_STAT_IF_IN_UCAST_PKTS);
        const embed_u32 beside = counted_at(row[1u - i], IDEMIP_STAT_IF_IN_UCAST_PKTS);
        (void)datagram_of(WORLD, mine[i], 20u, 0u, EMBED_FALSE);
        arrives(end[i], 0u);
        TEST_ASSERT_EQUAL_UINT32(before + 1u, counted_at(row[i], IDEMIP_STAT_IF_IN_UCAST_PKTS));
        TEST_ASSERT_EQUAL_UINT32(beside, counted_at(row[1u - i], IDEMIP_STAT_IF_IN_UCAST_PKTS));
    }
    TEST_ASSERT_EQUAL_UINT32(0u, tunnel()->refused);
    TEST_ASSERT_EQUAL_UINT32(0u, io->refused);
}

// Two tunnels to one AFTR differ by their link alone, and a packet is of the tunnel of the link that it came by.
void test_two_tunnels_to_one_aftr_differ_by_their_link(void)
{
    static embed_u8 *second;
    site_up();
    idemip_test_borrow(&second, IDEMIP_DSLITE_IF_BORROW, idemip_owner_dslite_if);
    DsliteIf.clear(second);
    DsliteIfIo *const io = IDEMIP_DSLITE_IF_IO(second);
    io->bind_args = (DsliteIfBindArgs){.netif = g_node[0].netif, .index = LAN, .link = TUNNEL};
    DsliteIf.bind(second);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    row_is(LAN, second);
    DsliteIf.down(g_dslite); // its row has an address of IPv4, and a tunnel does not come up over such a link
    io->up_args.aftr = g_aftr;
    DsliteIf.up(second);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel_up());
    const embed_u32 before = counted_on(IDEMIP_STAT_IF_IN_UCAST_PKTS);
    (void)datagram_of(WORLD, IDEMIP_DSLITE_B4, 20u, 0u, EMBED_FALSE);
    arrives(g_aftr, 0u);
    TEST_ASSERT_EQUAL_UINT32(before + 1u, counted_on(IDEMIP_STAT_IF_IN_UCAST_PKTS));
}

// The forwarder asks for the MTU of the tunnel at the time of the datagram.
void test_the_forwarder_asks_at_the_time_of_the_datagram(void)
{
    static Addr6 own;
    site_up();
    copy_addr(own, this_end());
    tunnel()->up_args.aftr = own; // no way out, so no later step of the datagram writes the clock
    DsliteIf.up(g_dslite);
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    ForwardIo *const fw = IDEMIP_FORWARD_IO(g_node[0].forward);
    out->now_ms = 0u;
    fw->input_args = (ForwardInputArgs){.datagram = datagram_of(STATION, WORLD, 40u, 0u, EMBED_FALSE),
                                        .link_dst = g_mac[LAN],
                                        .now_ms = g_now,
                                        .netif = LAN};
    Forward.input(g_node[0].forward);
    TEST_ASSERT_EQUAL_UINT32(g_now, out->now_ms);
}

// RFC 8200 sec 4.5 has an Identification of its own for each packet that goes in fragments, and RFC 4293 counts such a
// packet. One that fits has neither.
void test_each_packet_in_fragments_has_its_own_identification(void)
{
    embed_u32 ident[2];
    site_up();
    const embed_u32 before = counted_of(IDEMIP_STAT_IP6_OUT_FRAG_REQDS);
    for (unsigned i = 0u; i < 2u; i++)
    {
        g_logged = 0u;
        (void)datagram_of(STATION, WORLD, 1480u, 0u, EMBED_FALSE);
        station_sends();
        ident[i] = idemip_ip6_frag_ident(carried(0u) + IDEMIP_IPV6_HDR_LEN);
        TEST_ASSERT_EQUAL_HEX32(ident[i], idemip_ip6_frag_ident(carried(1u) + IDEMIP_IPV6_HDR_LEN));
        TEST_ASSERT_EQUAL_UINT32(before + i + 1u, counted_of(IDEMIP_STAT_IP6_OUT_FRAG_REQDS));
    }
    TEST_ASSERT_NOT_EQUAL_HEX32(ident[0], ident[1]);
    (void)datagram_of(STATION, WORLD, 1440u, 0u, EMBED_FALSE);
    station_sends();
    TEST_ASSERT_EQUAL_UINT32(before + 2u, counted_of(IDEMIP_STAT_IP6_OUT_FRAG_REQDS));
}

// A datagram that came out of the tunnel for an address that is not of the site has no way back into it.
void test_nothing_goes_back_into_the_tunnel(void)
{
    site_up();
    (void)datagram_of(WORLD, WORLD + 1u, 20u, 0u, EMBED_FALSE);
    arrives(g_aftr, 0u);
    for (unsigned i = 0u; carried(i) != EMBED_NULL; i++)
    {
        TEST_ASSERT_NOT_EQUAL_HEX32(WORLD + 1u, idemip_ip4_dst(inner_of(carried(i))));
    }
    TEST_ASSERT_NULL(station_heard());
}

// Figure 4 of RFC 6040, for a datagram of IPv4 in a packet of IPv6. The six bits beside that field are those of the
// packet.
//
// RFC 6333 sec 7.1: "Traffic classes ([RFC2474]) from the IPv4 headers MUST be carried over to the IPv6 headers and
// vice versa." RFC 6040 sec 4.2: "To decapsulate the inner header at the tunnel egress, a compliant tunnel egress MUST
// set the outgoing ECN field to the codepoint at the intersection of the appropriate arriving inner header (row) and
// outer header (column) in Figure 4"
void test_a_mark_of_congestion_comes_through(void)
{
    static const embed_u8 figure[4][4] = {{0u, 8u, 8u, 12u}, {1u, 1u, 9u, 3u}, {2u, 1u, 2u, 3u}, {3u, 11u, 3u, 3u}};
    embed_u32 odd = 0u;
    site_up();
    for (unsigned i = 0u; i < 16u; i++)
    {
        const embed_u8 cell = figure[i >> 2][i & 3u];
        g_logged = 0u;
        (void)datagram_of(WORLD, STATION, 8u, (embed_u8)(0xB8u | (i >> 2)), EMBED_FALSE);
        arrives(g_aftr, (embed_u8)(0x10u | (i & 3u)));
        const embed_u8 *const ip = station_heard();
        TEST_ASSERT_EQUAL_INT((cell & 4u) != 0u, ip == EMBED_NULL);
        if (ip != EMBED_NULL)
        {
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x10u | (cell & 3u), idemip_ip4_tos(ip), "the class of the packet");
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, FRAME));
        }
        odd += ((cell & 8u) != 0u) ? 1u : 0u;
        TEST_ASSERT_EQUAL_UINT32(odd, tunnel()->odd_marks);
    }
}

// --- the time of the tunnel --------------------------------------------------------------

// RFC 7084 sec 4.4.2: "If the IPv6 CE router is configured with an IPv4 address on its WAN interface, then the IPv6 CE
// router SHOULD disable the DS-Lite Basic Bridging BroadBand (B4) element."
// RFC 6333 sec 5.6: "if the CPE selects to start in native dual-stack mode, it SHOULD NOT initialize the B4 element."
// RFC 6333 sec 5.6: "The host and the CPE SHOULD select to start only one technology during initialization."
void test_native_ipv4_has_no_tunnel_beside_it(void)
{
    site_up();
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[0].netif);
    nf->addr4_args = (NetifAddr4Args){.addr = 0xC6336405u, .netmask = SITE_MASK, .index = WAN};
    Netif.set_addr4(g_node[0].netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tunnel_up());
    TEST_ASSERT_FALSE(tunnel()->live);
    (void)datagram_of(STATION, WORLD, 20u, 0u, EMBED_FALSE);
    station_sends();
    TEST_ASSERT_NULL(carried(0u));
    const embed_u8 *const ip = station_heard();
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, ip[IDEMIP_IPV4_HDR_LEN]);
    // Positive control: the tunnel comes back when that address is gone.
    nf->addr4_args = (NetifAddr4Args){.index = WAN};
    Netif.set_addr4(g_node[0].netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel_up());
    station_sends();
    (void)inner_of(carried(0u));
    DsliteIf.down(g_dslite);
    g_logged = 0u;
    station_sends();
    TEST_ASSERT_NULL(carried(0u));
}
