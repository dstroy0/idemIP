// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A router whose provider has IPv4 alone, with a host on its other link. The suite plays the relay of the 6rd domain
// and the routers of its other sites. The router and the host are whole nodes of this library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/edge.h"

#include "src/ip/ip4_security.h"

EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT > 2u, "the tunnel has a row of its own");

// The row of the tunnel. Rows 0 and 1 are the two links of the router.
#define TUNNEL 2u
#define NET_MASK 0xFFFFFF00u
#define V4_FRAME_MAX 1514u
// RFC 5969 sec 7.1.1: "a CE IPv4 address of 10.100.100.1, a BR IPv4 address of 10.0.0.1, an IPv4MaskLen of 8,
// 2001:db8::/32 as the 6rdPrefix".
#define SITE 0x0A646401u
#define RELAY 0x0A000001u
#define GATEWAY 0x0A6464FEu
#define OTHER_SITE 0x0A010203u

static const SixrdDomain g_domain = {
    .prefix = {0x20u, 0x01u, 0x0Du, 0xB8u}, .relay = RELAY, .prefix_len = 32u, .mask_len = 8u};
static const Addr6 g_site = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x64u, 0x64u, 0x01u};
static const Addr6 g_other = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x01u, 0x02u, 0x03u, [15] = 5u};
static const Addr6 g_world = {0x20u, 0x01u, 0x48u, 0x60u, [15] = 0x88u};

static embed_u8 *g_sixrd;
static embed_u8 *g_nd;
static embed_u8 *g_reass4;
static embed_u8 *g_reass6;
static embed_u8 g_kept[4][2048]; // the frames of a reassembly stay where the receive path saw them

void setUp(void)
{
    edge_reset();
    idemip_test_borrow(&g_sixrd, IDEMIP_SIXRD_IF_BORROW, idemip_owner_sixrd_if);
    idemip_test_borrow(&g_nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&g_reass4, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    idemip_test_borrow(&g_reass6, IDEMIP_IP6_REASS_BORROW, idemip_owner_ip6_reass);
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the router ------------------------------------------------------------------

static SixrdIfIo *tunnel(void)
{
    return IDEMIP_SIXRD_IF_IO(g_sixrd);
}

static embed_u32 counted(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(g_node[0].stats)->ctr_args.id = id;
    Stats.read(g_node[0].stats);
    return IDEMIP_STATS_IO(g_node[0].stats)->value;
}

static embed_u32 counted_on(IdemIpStatsIfCounter id)
{
    IDEMIP_STATS_IO(g_node[0].stats)->if_args = (StatsIfArgs){.netif = TUNNEL, .id = id};
    Stats.if_read(g_node[0].stats);
    return IDEMIP_STATS_IO(g_node[0].stats)->value;
}

static void learn_gateway(void)
{
    ArpTableIo *const arp = IDEMIP_ARP_IO(g_node[0].arp);
    arp->now_ms = g_now;
    arp->add_args =
        (ArpAddArgs){.spa = GATEWAY, .sha = g_mac[PROVIDER], .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4, .netif = WAN};
    ArpTable.add(g_node[0].arp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, arp->status);
}

// The link of the provider with its address of IPv4, and the units that the nodes of edge.h have no IPv4 in.
static void ipv4_up(void)
{
    const NodeUnits *const n = &g_node[0];
    NetifIo *const nf = IDEMIP_NETIF_IO(n->netif);
    nf->addr4_args = (NetifAddr4Args){.addr = SITE, .netmask = NET_MASK, .gw = GATEWAY, .index = WAN};
    Netif.set_addr4(n->netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    learn_gateway();
    Ip4Reass.clear(g_reass4);
    Ip6Reass.clear(g_reass6);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->dispatch);
    di->bind_args.arp = n->arp;
    di->bind_args.ip4_addr = n->ip4_addr;
    di->bind_args.ip4_reass = g_reass4;
    di->bind_args.ip6_reass = g_reass6;
    di->bind_args.sixrd = g_sixrd;
    Dispatch.bind(n->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    OutputIo *const out = IDEMIP_OUTPUT_IO(n->output);
    out->bind_args.sixrd = g_sixrd;
    Output.bind(n->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
}

// The row of the tunnel in each unit that has one for an interface.
static void tunnel_bind(embed_bool hub, embed_bool limited)
{
    const NodeUnits *const n = &g_node[0];
    Nd6.clear(g_nd);
    SixrdIf.clear(g_sixrd);
    tunnel()->bind_args = (SixrdIfBindArgs){.netif = n->netif,
                                            .nd6 = g_nd,
                                            .subnets = n->subnets,
                                            .index = TUNNEL,
                                            .link = WAN,
                                            .hub = hub,
                                            .limited = limited};
    SixrdIf.bind(g_sixrd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
    OutputIo *const out = IDEMIP_OUTPUT_IO(n->output);
    out->if_args = (OutputIfArgs){.nd6 = g_nd, .index = TUNNEL};
    Output.if_bind(n->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    ForwardIo *const fw = IDEMIP_FORWARD_IO(n->forward);
    fw->if_args = (ForwardIfArgs){.nd6 = g_nd, .index = TUNNEL};
    Forward.if_bind(n->forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fw->status);
    TickIo *const ti = IDEMIP_TICK_IO(n->tick);
    ti->if_args = (TickIfArgs){.nd6 = g_nd, .index = TUNNEL};
    Tick.if_bind(n->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

static void tunnel_up(embed_u32 lease_s)
{
    tunnel()->up_args = (SixrdIfUpArgs){.domain = g_domain, .site = SITE, .lease_s = lease_s, .now_ms = g_now};
    SixrdIf.up(g_sixrd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
}

static void tunnel_down(void)
{
    tunnel()->down_args.now_ms = g_now;
    SixrdIf.down(g_sixrd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
}

// A router with the tunnel as its one way out, and a host that has an address of the site.
static void site_up(embed_bool hub, embed_bool limited)
{
    g_lone = EMBED_TRUE;
    nodes_up();
    ipv4_up();
    tunnel_bind(hub, limited);
    tunnel_up(LIFE);
    run_for(30000u);
    TEST_ASSERT_NOT_NULL_MESSAGE(address(HOST, g_site, EMBED_FALSE), "the host has no address of the site");
    g_logged = 0u;
}

// --- the frames ------------------------------------------------------------------

// The datagram number @p which of protocol 41 that the router sent to its provider, or null.
static const embed_u8 *enclosed(unsigned which)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const ip = ip_of(&g_log[i]);
        if (g_log[i].from == WAN && idemip_eth_type(g_log[i].bytes) == IDEMIP_ETHERTYPE_IPV4 &&
            idemip_ip4_proto(ip) == IDEMIP_SIXRD_PROTO)
        {
            if (which == 0u)
            {
                TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[PROVIDER], g_log[i].bytes, IDEMIP_MAC_LEN);
                return ip;
            }
            which--;
        }
    }
    return EMBED_NULL;
}

// The packet in a datagram, after a check of the header that RFC 4213 sec 3.5 has.
static const embed_u8 *inner_of(const embed_u8 *ip, embed_u32 peer)
{
    TEST_ASSERT_NOT_NULL_MESSAGE(ip, "nothing went into the tunnel");
    const embed_u8 *const packet = ip + IDEMIP_IPV4_HDR_LEN;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, FRAME));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_IPV4_HDR_LEN, idemip_ip4_hdr_len(ip), "there are no IPv4 options");
    TEST_ASSERT_EQUAL_HEX8(idemip_ip6_traffic_class(packet), idemip_ip4_tos(ip));
    TEST_ASSERT_EQUAL_UINT16(idemip_ip6_payload_len(packet) + 60u, idemip_ip4_total_len(ip));
    TEST_ASSERT_FALSE_MESSAGE(idemip_ip4_is_fragment(ip), "a fragment");
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, ip[IDEMIP_IP4_OFF_FLAGS_FRAG], "Don't Fragment is set");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, idemip_ip4_ttl(ip));
    TEST_ASSERT_EQUAL_HEX32(SITE, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(peer, idemip_ip4_dst(ip));
    return packet;
}

static embed_u8 g_packet[2048];

// A packet of DATA in g_packet, @p len octets of data.
static embed_u8 *packet_of(const embed_u8 *src, const embed_u8 *dst, embed_word len, embed_u8 traffic_class)
{
    const IdemIpIp6BuildArgs fields = {.src = src,
                                       .dst = dst,
                                       .payload_len = (embed_u16)len,
                                       .next_hdr = DATA,
                                       .hop_limit = 64u,
                                       .traffic_class = traffic_class};
    idemip_ip6_build(g_packet, &fields);
    for (embed_word i = 0u; i < len; i++)
    {
        g_packet[IDEMIP_IPV6_HDR_LEN + i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    return g_packet;
}

// A datagram of protocol 41 with @p len octets of g_packet from the offset @p at, into a frame.
static embed_word frame_of(embed_u8 *frame, embed_u32 from, embed_u32 to, embed_u8 tos, embed_word at, embed_word len,
                           embed_bool more)
{
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    idemip_eth_build(frame, g_mac[WAN], g_mac[PROVIDER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.tos = tos,
                                    .total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len),
                                    .id = 0x77u,
                                    .flags_frag = (embed_u16)((at >> 3) | (more ? (embed_u16)IDEMIP_IP4_FLAG_MF : 0u)),
                                    .ttl = 60u,
                                    .proto = IDEMIP_SIXRD_PROTO,
                                    .src = from,
                                    .dst = to};
    idemip_ip4_build(ip, &fields);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV4_HDR_LEN, .src = g_packet + at, .bytes = len);
    return (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + len;
}

// The receive path gets a frame that stays in its place, as one in a ring does.
static const DispatchIo *kept(unsigned at, embed_word len)
{
    DispatchIo *const io = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    io->input_args = (DispatchInputArgs){.frame = g_kept[at],
                                         .len = len,
                                         .out = g_scratch[WAN],
                                         .out_cap = IDEMIP_ETH_FRAME_MAX,
                                         .now_ms = g_now,
                                         .rand = 7u,
                                         .desc = (embed_u16)at,
                                         .netif = WAN};
    Dispatch.input(g_node[0].dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    return io;
}

// The packet of g_packet comes to the router in one datagram.
static void arrives_as(embed_u32 from, embed_u32 to, embed_u8 tos)
{
    static embed_u8 frame[FRAME];
    const embed_word len = (embed_word)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(g_packet);
    const embed_word framed = frame_of(frame, from, to, tos, 0u, len, EMBED_FALSE);
    put_on_wire(PROVIDER, frame, framed);
    run_for(20u);
}

static void arrives(embed_u32 from)
{
    arrives_as(from, SITE, 0u);
}

// The last packet that the router gave the host.
static const embed_u8 *host_heard(void)
{
    for (unsigned i = g_logged; i != 0u; i--)
    {
        const embed_u8 *const ip = ip_of(&g_log[i - 1u]);
        if (g_log[i - 1u].from == LAN && idemip_ip6_next_hdr(ip) == DATA)
        {
            return ip;
        }
    }
    return EMBED_NULL;
}

static const embed_u8 *host_address(void)
{
    static Addr6 out;
    copy_addr(out, address(HOST, g_site, EMBED_FALSE));
    return out;
}

// A node sends a packet of DATA.
static IdemIpStatus node_sends(unsigned node, const embed_u8 *dst, embed_u16 len, embed_u8 traffic_class)
{
    static embed_u8 data[1500];
    for (embed_word i = 0u; i < EMBED_SIZEOF(data); i++)
    {
        data[i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[node].output);
    out->now_ms = g_now;
    out->send6_args = (OutputSend6Args){.payload = data,
                                        .dst = dst,
                                        .payload_len = len,
                                        .proto = DATA,
                                        .traffic_class = traffic_class,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(g_node[node].output);
    return out->status;
}

// --- into the tunnel ---------------------------------------------------------------

// RFC 5969 sec 7.1.1 has the default route to the relay. RFC 4213 sec 3.5 has each field of the header, and sec 3.3 has
// the router take one from the Hop Limit, as on each other link.
//
// RFC 5969 sec 4: "This 6rd delegated prefix is used in the same manner as a prefix obtained via DHCPv6 prefix
// delegation [RFC3633]."
// RFC 5969 sec 9: "By default, the IPv6 Traffic Class field MUST be copied to the IPv4 ToS (Type of Service) field."
// RFC 5969 sec 9: "The CE IPv4 address MUST be configured to send and receive packets on this interface."
// RFC 7084 sec 4.4.1: "A CE router MUST allow 6rd and native IPv6 WAN interfaces to be active alone as well as
// simultaneously"
// RFC 4213 sec 3.2.1: "When using the static tunnel MTU, the Don't Fragment bit MUST NOT be set in the encapsulating
// IPv4 header."
// RFC 4213 sec 3.3: "they decrement the hop limit by 1 when forwarding an IPv6 packet."
// RFC 4213 sec 3.5: "Therefore, it SHOULD be possible to administratively specify the source address of a tunnel."
// RFC 7084 sec 4.4.1: "If 6rd is supported, it MUST be implemented according to [RFC5969]."
// RFC 7084 sec 4.4.1: "The CE router SHOULD support 6rd functionality."
// RFC 8504 sec 10.1.1: "If an IPv6 node implements dual stack and tunneling, then [RFC4213] MUST be supported."
void test_a_packet_of_the_site_goes_to_the_relay(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8(56u, tunnel()->prefix_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_site, tunnel()->prefix, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_world, 100u, 0xB9u));
    run_for(2000u);
    const embed_u8 *const packet = inner_of(enclosed(0u), RELAY);
    TEST_ASSERT_EQUAL_HEX8(0xB9u, idemip_ip6_traffic_class(packet));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(63u, idemip_ip6_hop_limit(packet), "the advertisement has 64");
    TEST_ASSERT_EQUAL_UINT16(100u, idemip_ip6_payload_len(packet));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(host_address(), idemip_ip6_src(packet), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_world, idemip_ip6_dst(packet), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0x07u, packet[IDEMIP_IPV6_HDR_LEN + 1u]);
    TEST_ASSERT_NULL(enclosed(1u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, went_out(), "no packet of IPv6 is on the link of the provider");
    TEST_ASSERT_EQUAL_UINT32(1u, counted_on(IDEMIP_STAT_IF_OUT_UCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(160u, counted_on(IDEMIP_STAT_IF_OUT_OCTETS));
}

// RFC 5969 sec 7.1.1 has "direct connect to 6rd" for the prefix of the domain. A router that is a spoke has the relay
// for it too.
//
// RFC 7084 sec 4.4.1: "the CE router MUST support 6rd in "hub and spoke" mode."
void test_another_site_is_direct_or_behind_the_relay(void)
{
    for (unsigned hub = 0u; hub < 2u; hub++)
    {
        setUp();
        site_up((embed_bool)(hub != 0u), EMBED_FALSE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_other, 10u, 0u));
        run_for(2000u);
        (void)inner_of(enclosed(0u), (hub != 0u) ? RELAY : OTHER_SITE);
    }
}

// The packets of the router itself go by the same way, from the address that it has on the link of the host.
void test_the_router_sends_by_the_tunnel_too(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 40u, 0x02u));
    const embed_u8 *const packet = inner_of(enclosed(0u), RELAY);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(address(LAN, g_site, EMBED_FALSE), idemip_ip6_src(packet), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0x02u, idemip_ip6_traffic_class(packet));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, idemip_ip6_hop_limit(packet));
}

// RFC 5969 sec 9.1: "Absent more specific information, the 6rd Tunnel MTU SHOULD default to 1280 bytes." A packet of a
// host that is longer gets the message of RFC 4443 sec 3.2.
//
// RFC 4213 sec 3.2.1: "By default, the MTU MUST be between 1280 and 1480 bytes (inclusive), but it SHOULD be 1280
// bytes."
// RFC 4213 sec 3.2: "However, such a scheme would be inefficient or non-interoperable for three reasons and therefore
// MUST NOT be used"
void test_a_packet_that_is_too_long_gets_the_mtu_of_the_tunnel(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_world, IDEMIP_SIXRD_MTU - IDEMIP_IPV6_HDR_LEN, 0u));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_SIXRD_MTU + IDEMIP_IPV4_HDR_LEN, idemip_ip4_total_len(enclosed(0u)));
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_world, IDEMIP_SIXRD_MTU - IDEMIP_IPV6_HDR_LEN + 1u, 0u));
    run_for(2000u);
    TEST_ASSERT_NULL(enclosed(0u));
    const Packet *const p = last(LAN, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_SIXRD_MTU, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                     .src = ip_of(p) + IDEMIP_IPV6_HDR_LEN + 4u,
                                                                     .width = MMGR_ENDIAN_32));
}

// A long packet of the router itself goes in fragments of IPv6, each of them in a datagram of its own. The second
// packet waits for the rows of the first one.
//
// RFC 4213 sec 3.2: "the encapsulator MUST NOT treat the tunnel as an interface with an MTU of 64 kilobytes, but
// instead either use the fixed static MTU or OPTIONAL dynamic MTU determination based on the IPv4 path MTU to the
// tunnel endpoint."
void test_a_long_packet_of_the_router_goes_in_fragments(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 1400u, 0u));
    run_for(100u);
    embed_word data = 0u;
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u8 *const packet = inner_of(enclosed(i), RELAY);
        TEST_ASSERT_LESS_OR_EQUAL_UINT16(IDEMIP_SIXRD_MTU, idemip_ip6_payload_len(packet) + IDEMIP_IPV6_HDR_LEN);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_FRAGMENT, idemip_ip6_next_hdr(packet));
        const embed_u8 *const fragment = packet + IDEMIP_IPV6_HDR_LEN;
        TEST_ASSERT_EQUAL_UINT(data, idemip_ip6_frag_offset_bytes(fragment));
        TEST_ASSERT_EQUAL_HEX8((embed_u8)((data * 7u) + (data >> 8)), fragment[8]);
        data = (embed_word)(data + idemip_ip6_payload_len(packet) - 8u);
    }
    TEST_ASSERT_EQUAL_UINT(1400u, data);
    TEST_ASSERT_NULL(enclosed(2u));
    TEST_ASSERT_NOT_EQUAL_UINT16(idemip_ip4_id(enclosed(0u)), idemip_ip4_id(enclosed(1u)));
    TEST_ASSERT_EQUAL_UINT32(1u, counted(IDEMIP_STAT_IP6_OUT_FRAG_OKS));
    TEST_ASSERT_EQUAL_UINT32(2u, counted(IDEMIP_STAT_IP6_OUT_FRAG_CREATES));
    // Positive control: the send path has each row free again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 1400u, 0u));
    run_for(100u);
    TEST_ASSERT_NOT_NULL(enclosed(3u));
}

// RFC 1108 sec 2.7.3: "the originator can respond by labelling successive packets transmitted to this destination." The
// datagram of a tunnel has no option, so nothing goes to an end of the tunnel that asks for a label. The other ends
// have no part in it.
void test_an_end_that_asks_for_a_label_gets_no_datagram(void)
{
#if IDEMIP_ENABLE_IP4_SECURITY
    static const Ip4SecurityTerm every[] = {{.all = 0u, .any = IDEMIP_IP4_SECURITY_AUTHORITIES}};
    static const Ip4SecuritySystem whole = {.in = {every, 1u},
                                            .out = {every, 1u},
                                            .level_max = IDEMIP_IP4_SECURITY_TOP_SECRET,
                                            .level_min = IDEMIP_IP4_SECURITY_UNCLASSIFIED};
    static const Ip4SecurityPort port = {.system = &whole,
                                         .in = {every, 1u},
                                         .out = {every, 1u},
                                         .implicit = {.level = IDEMIP_IP4_SECURITY_UNCLASSIFIED},
                                         .authority_error = IDEMIP_IP4_SECURITY_GENSER,
                                         .level_max = IDEMIP_IP4_SECURITY_TOP_SECRET,
                                         .level_min = IDEMIP_IP4_SECURITY_UNCLASSIFIED};
    embed_u8 msg[IDEMIP_ICMP_OFF_QUOTE + IDEMIP_IPV4_HDR_LEN + 8u] = {0u};
    site_up(EMBED_FALSE, EMBED_FALSE);
    // The send path hears of a label with the errors that it has for its routes.
    static embed_u8 *routes;
    idemip_test_borrow(&routes, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    Ip4Route.clear(routes);
    IDEMIP_OUTPUT_IO(g_node[0].output)->bind_args.ip4_route = routes;
    Output.bind(g_node[0].output);
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[0].netif);
    nf->if_args = (NetifIfArgs){.security = &port, .index = WAN};
    Netif.set_security(g_node[0].netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    for (unsigned asked = 0u; asked < 2u; asked++)
    {
        g_logged = 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_world, 20u, 0u));
        run_for(2000u);
        if (asked == 0u)
        {
            (void)inner_of(enclosed(0u), RELAY); // the positive control
        }
        else
        {
            TEST_ASSERT_NULL(enclosed(0u));
        }
        g_logged = 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_other, 20u, 0u));
        run_for(2000u);
        (void)inner_of(enclosed(0u), OTHER_SITE);
        // The relay asks for one, with a quote of a datagram of the tunnel.
        const IdemIpIp4Fields quote = {
            .total_len = IDEMIP_IPV4_HDR_LEN + 8u, .ttl = 60u, .proto = IDEMIP_SIXRD_PROTO, .src = SITE, .dst = RELAY};
        idemip_ip4_build(msg + IDEMIP_ICMP_OFF_QUOTE, &quote);
        idemip_icmp_build_parameter_problem(msg, IDEMIP_ICMP_PP_MISSING_OPTION, IDEMIP_IP4_OPT_SEC, EMBED_SIZEOF(msg));
        OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
        out->now_ms = g_now;
        out->icmp4_args = (OutputIcmp4Args){.msg = msg, .len = EMBED_SIZEOF(msg), .src = RELAY, .netif = WAN};
        Output.icmp4(g_node[0].output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    }
#else
    TEST_IGNORE_MESSAGE("the build has no labels of RFC 1108");
#endif
}

// RFC 4213 sec 3.2.2 has a packet of 1280 octets go through each IPv4 path, in fragments of IPv4 where it must.
void test_a_short_link_divides_the_datagram(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[0].netif);
    nf->bind_args = (NetifBindArgs){.phy = g_node[0].link.phy, .hwaddr = g_mac[WAN], .mtu = 1000u, .index = WAN};
    Netif.bind(g_node[0].netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    set_flags(WAN, (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP), 0u);
    ipv4_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_world, IDEMIP_SIXRD_MTU - IDEMIP_IPV6_HDR_LEN, 0u));
    run_for(2000u);
    const embed_u8 *const one = enclosed(0u);
    const embed_u8 *const two = enclosed(1u);
    TEST_ASSERT_NOT_NULL(one);
    TEST_ASSERT_NOT_NULL(two);
    TEST_ASSERT_NULL(enclosed(2u));
    TEST_ASSERT_EQUAL_UINT16(idemip_ip4_id(one), idemip_ip4_id(two));
    TEST_ASSERT_LESS_OR_EQUAL_UINT16(1000u, idemip_ip4_total_len(one));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_SIXRD_MTU + (2u * IDEMIP_IPV4_HDR_LEN),
                           (unsigned)idemip_ip4_total_len(one) + idemip_ip4_total_len(two));
}

// RFC 4213 sec 3.4: the code of a tunnel that does not deliver is "address unreachable", and the message has the packet
// of the host with no IPv4 header.
void test_a_gateway_that_does_not_answer_is_an_unreachable_address(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    site_up(EMBED_FALSE, EMBED_FALSE);
    ArpTable.clear(g_node[0].arp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_world, 20u, 0u));
    run_for(20000u);
    TEST_ASSERT_NULL(enclosed(0u));
    unreachable(LAN, IDEMIP_ICMP6_DU_ADDR_UNREACH);
    const embed_u8 *const quote = ip_of(last(LAN, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE)) + IDEMIP_IPV6_HDR_LEN + 8u;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_world, idemip_ip6_dst(quote), IDEMIP_IP6_ADDR_LEN);
#else
    TEST_IGNORE_MESSAGE("the build has no ICMP errors");
#endif
}

// An IPv6 address of the domain has any 24 bits in it. One with the form of a broadcast names no router.
void test_an_address_that_names_no_router_gets_nothing(void)
{
    static const Addr6 each = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x64u, 0x64u, 0xFFu, [15] = 1u};
    site_up(EMBED_FALSE, EMBED_FALSE);
    const embed_u32 before = counted(IDEMIP_STAT_IP6_OUT_DISCARDS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, node_sends(0u, each, 20u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, each, 20u, 0u));
    run_for(2000u);
    TEST_ASSERT_NULL(enclosed(0u));
    TEST_ASSERT_EQUAL_UINT32(before + 2u, counted(IDEMIP_STAT_IP6_OUT_DISCARDS));
}

// A tunnel has no neighbor, so it is no link for a group or for an address of a link.
//
// RFC 5969 sec 9: "However, no communication using link-local addresses will occur."
void test_no_group_and_no_link_local_address_is_in_the_tunnel(void)
{
    static const Addr6 dst[2] = {{0xFFu, 0x02u, [15] = 1u}, {0xFEu, 0x80u, [15] = 9u}};
    site_up(EMBED_FALSE, EMBED_FALSE);
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    for (unsigned i = 0u; i < 2u; i++)
    {
        out->path6_args = (OutputPath6Args){.dst = dst[i], .netif = TUNNEL};
        Output.path6(g_node[0].output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out->status);
        // Positive control: the link of the host has both.
        out->path6_args = (OutputPath6Args){.dst = dst[i], .netif = LAN};
        Output.path6(g_node[0].output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    }
}

// --- out of the tunnel ---------------------------------------------------------------

// RFC 4213 sec 3.6: "The encapsulating IPv4 header is discarded, and the resulting packet is checked for validity when
// submitted to the IPv6 layer." The octets that the IPv4 datagram has past the packet are none of it.
//
// RFC 4213 sec 3.6: "When reconstructing the IPv6 packet, the length MUST be determined from the IPv6 payload length
// since the IPv4 packet might be padded"
// RFC 5969 sec 9.2: "Additionally, a CE MUST allow forwarding of packets sourced by the configured BR IPv4 address."
void test_a_packet_out_of_the_tunnel_goes_to_the_host(void)
{
    static embed_u8 frame[FRAME];
    site_up(EMBED_FALSE, EMBED_FALSE);
    (void)packet_of(g_world, host_address(), 100u, 0x20u);
    put_on_wire(PROVIDER, frame, frame_of(frame, RELAY, SITE, 0u, 0u, IDEMIP_IPV6_HDR_LEN + 100u + 12u, EMBED_FALSE));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_got);
    const embed_u8 *const packet = host_heard();
    TEST_ASSERT_EQUAL_UINT8(63u, idemip_ip6_hop_limit(packet));
    TEST_ASSERT_EQUAL_HEX8(0x20u, idemip_ip6_traffic_class(packet));
    TEST_ASSERT_EQUAL_UINT16(100u, idemip_ip6_payload_len(packet));
    TEST_ASSERT_EQUAL_MEMORY(g_packet + IDEMIP_IPV6_HDR_LEN, packet + IDEMIP_IPV6_HDR_LEN, 100u);
    TEST_ASSERT_EQUAL_UINT32(1u, counted_on(IDEMIP_STAT_IF_IN_UCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(172u, counted_on(IDEMIP_STAT_IF_IN_OCTETS));
    // Another site is a direct neighbor.
    (void)packet_of(g_other, host_address(), 8u, 0u);
    arrives(OTHER_SITE);
    TEST_ASSERT_EQUAL_UINT(2u, g_got);
}

// Each packet that must go no further, with no message for it. The spoofed ones alone count as that.
//
// RFC 4213 sec 3.6: "Packets for which the IPv4 source address does not match MUST be discarded and an ICMP message
// SHOULD NOT be generated"
// RFC 4213 sec 3.6: "After the decapsulation, the node MUST silently discard a packet with an invalid IPv6 source
// address."
// RFC 4213 sec 3.6: "The decapsulator MUST verify that the tunnel source address is correct before further processing
// packets, to mitigate the problems with address spoofing"
// RFC 5969 sec 9.2: "the 6rd BR and CE MUST validate the embedded IPv4 source address of the encapsulated IPv6 packet
// with the IPv4 source address it is encapsulated by according to the configured parameters of the 6rd domain."
// RFC 5969 sec 9.2: "If the two source addresses do not match, the packet MUST be dropped and a counter incremented to
// indicate that a potential spoofing attack may be underway."
// RFC 5969 sec 9.2: "By default, the CE router MUST drop packets received on the 6rd virtual interface (i.e., after
// decapsulation of IPv4) for IPv6 destinations not within its own 6rd delegated prefix."
// RFC 4213 sec 5: "IPv4 source address of the packet MUST be the same as configured for the tunnel end-point"
// RFC 4213 sec 5: "IPv6 packets with several, obviously invalid IPv6 source addresses received from the tunnel MUST be
// discarded"
// RFC 4213 sec 5: "such packets MUST be discarded, and an ICMP error message SHOULD NOT be generated"
void test_a_packet_that_is_not_for_this_site_or_lies_goes_no_further(void)
{
    static const Addr6 loopback = {[15] = 1u};
    site_up(EMBED_FALSE, EMBED_FALSE);
    const struct
    {
        const embed_u8 *src;
        const embed_u8 *dst;
        embed_u32 from;
        embed_u32 spoofed;
    } cases[] = {{g_other, host_address(), OTHER_SITE + 1u, 1u},
                 {g_world, host_address(), OTHER_SITE, 1u},
                 {g_world, g_other, RELAY, 0u},
                 {loopback, host_address(), RELAY, 0u}};
    embed_u32 spoofed = 0u;
    for (unsigned i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        g_logged = 0u;
        (void)packet_of(cases[i].src, cases[i].dst, 8u, 0u);
        const DispatchIo *const io =
            kept(0u, frame_of(g_kept[0], cases[i].from, SITE, 0u, 0u, IDEMIP_IPV6_HDR_LEN + 8u, EMBED_FALSE));
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SIXRD, io->drop);
        run_for(20u);
        spoofed += cases[i].spoofed;
        TEST_ASSERT_EQUAL_UINT32(spoofed, tunnel()->spoofed);
        TEST_ASSERT_NULL(enclosed(0u));
        TEST_ASSERT_NULL(host_heard());
        TEST_ASSERT_EQUAL_UINT32(i + 1u, counted_on(IDEMIP_STAT_IF_IN_DISCARDS));
    }
    // Positive control: a true one goes on.
    (void)packet_of(g_other, host_address(), 8u, 0u);
    arrives(OTHER_SITE);
    TEST_ASSERT_EQUAL_UINT(1u, g_got);
}

// RFC 5969 sec 5: "The 6rd CE and BR SHOULD support the IPv6 Subnet-Router anycast address [RFC4291] for its own 6rd
// delegated prefix." The echo of the provider goes to that address, and its answer goes back by the tunnel.
void test_the_provider_can_ask_the_router_of_the_site(void)
{
    embed_u8 *const msg = g_packet + IDEMIP_IPV6_HDR_LEN;
    site_up(EMBED_FALSE, EMBED_FALSE);
    (void)packet_of(g_world, g_site, 16u, 0u);
    idemip_ip6_set_next_hdr(g_packet, IDEMIP_IP6_NH_ICMPV6);
    mmgr_buf_zero(msg, 8u);
    msg[0] = (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(msg, 16u, g_world, g_site), .width = MMGR_ENDIAN_16);
    arrives(RELAY);
    const embed_u8 *const answer = inner_of(enclosed(0u), RELAY);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_site, idemip_ip6_src(answer), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_world, idemip_ip6_dst(answer), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP6_ECHO_REPLY, answer[IDEMIP_IPV6_HDR_LEN]);
}

// A Neighbor Solicitation for @p target from the other site, in g_packet.
static void probe_of(const embed_u8 *target)
{
    embed_u8 *const msg = g_packet + IDEMIP_IPV6_HDR_LEN;
    const embed_word len = IDEMIP_ICMP6_NS_HDR_LEN;
    (void)packet_of(g_other, target, len, 0u);
    idemip_ip6_set_next_hdr(g_packet, IDEMIP_IP6_NH_ICMPV6);
    idemip_ip6_set_hop_limit(g_packet, 255u);
    mmgr_buf_zero(msg, len);
    msg[0] = (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT;
    copy_addr(msg + IDEMIP_ICMP6_OFF_NS_TARGET, target);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(msg, len, g_other, target), .width = MMGR_ENDIAN_16);
}

// The answer comes from the address that the probe names, and not from the one that the router has for a new packet. It
// has the clock of the packet that it answers.
void test_the_answer_to_a_probe_comes_from_the_address_of_the_probe(void)
{
    static const Addr6 second = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x64u, 0x64u, 0x01u, [15] = 0x77u};
    const embed_u8 *const own[2] = {g_site, second};
    site_up(EMBED_FALSE, EMBED_FALSE);
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[0].netif);
    nf->addr6_args = (NetifAddr6Args){.addr = second,
                                      .preferred_s = LIFE,
                                      .valid_s = LIFE,
                                      .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                      .index = index_of(LAN)};
    NetifAddr6.add(g_node[0].netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    for (unsigned i = 0u; i < 2u; i++)
    {
        g_logged = 0u;
        probe_of(own[i]);
        IDEMIP_OUTPUT_IO(g_node[0].output)->now_ms = 0u;
        (void)kept(0u, frame_of(g_kept[0], OTHER_SITE, SITE, 0u, 0u, IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_NS_HDR_LEN,
                                EMBED_FALSE));
        TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_OUTPUT_IO(g_node[0].output)->now_ms);
        run_for(20u);
        const embed_u8 *const packet = inner_of(enclosed(0u), OTHER_SITE);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(own[i], idemip_ip6_src(packet), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(own[i], packet + IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_OFF_NA_TARGET,
                                     IDEMIP_IP6_ADDR_LEN);
    }
}

// RFC 4213 sec 3.8: "Configured tunnel implementations MUST at least accept and respond to the probe packets used by
// Neighbor Unreachability Detection (NUD) [RFC2461]." The answer has no option, because a tunnel has no hardware
// address.
//
// RFC 4213 sec 3.8: "the receiver MUST, while otherwise processing the Neighbor Discovery packet, silently ignore the
// content of any Source Link Layer Address options or Target Link Layer Address options received on the tunnel link."
// RFC 4213 sec 3.8: "the sender of Neighbor Discovery packets SHOULD NOT include Source Link Layer Address options or
// Target Link Layer Address options on the tunnel link."
// RFC 4213 sec 5: "an implementation MUST treat interfaces to different links as separate, e.g., to ensure that
// Neighbor Discovery packets arriving on one link do not affect other links."
void test_the_probe_of_a_neighbor_has_an_answer(void)
{
    embed_u8 *const msg = g_packet + IDEMIP_IPV6_HDR_LEN;
    site_up(EMBED_FALSE, EMBED_FALSE);
    // An address of the router, one that it does not have, another message to the first one, and no send path.
    for (unsigned i = 0u; i < 4u; i++)
    {
        IDEMIP_DISPATCH_IO(g_node[0].dispatch)->bind_args.output = (i == 3u) ? EMBED_NULL : g_node[0].output;
        Dispatch.bind(g_node[0].dispatch);
        const embed_u8 type = (embed_u8)((i == 2u) ? IDEMIP_ICMP6_NEIGHBOR_ADVERT : IDEMIP_ICMP6_NEIGHBOR_SOLICIT);
        const embed_word len = IDEMIP_ICMP6_NS_HDR_LEN + 8u;
        g_logged = 0u;
        (void)packet_of(g_other, g_site, len, 0u);
        idemip_ip6_set_next_hdr(g_packet, IDEMIP_IP6_NH_ICMPV6);
        idemip_ip6_set_hop_limit(g_packet, 255u);
        mmgr_buf_zero(msg, len);
        msg[0] = type;
        copy_addr(msg + IDEMIP_ICMP6_OFF_NS_TARGET, (i == 1u) ? g_world : g_site);
        msg[IDEMIP_ICMP6_NS_HDR_LEN] = IDEMIP_ICMP6_ND_OPT_SLLA;
        msg[IDEMIP_ICMP6_NS_HDR_LEN + 1u] = 1u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
                   .val = idemip_icmp6_cksum_compute(msg, len, g_other, g_site), .width = MMGR_ENDIAN_16);
        arrives(OTHER_SITE);
        if (i != 0u)
        {
            TEST_ASSERT_NULL(enclosed(0u));
            continue;
        }
        // The sender is a neighbor on no link, so no cache has it.
        for (unsigned link = 0u; link < 3u; link++)
        {
            embed_u8 *const cache = (link == TUNNEL) ? g_nd : g_port[link].nd;
            IDEMIP_ND6_IO(cache)->neighbor_args = (Nd6NeighborArgs){.addr = g_other};
            Nd6Cache.neighbor_find(cache);
            TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(cache)->status);
        }
        const embed_u8 *const packet = inner_of(enclosed(0u), OTHER_SITE);
        const embed_u8 *const answer = packet + IDEMIP_IPV6_HDR_LEN;
        TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(packet));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_other, idemip_ip6_dst(packet), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_ICMP6_NA_HDR_LEN, idemip_ip6_payload_len(packet), "an option");
        TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, answer[0]);
        TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_NA_FLAG_R | IDEMIP_ICMP6_NA_FLAG_S, answer[IDEMIP_ICMP6_OFF_NA_FLAGS]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_site, answer + IDEMIP_ICMP6_OFF_NA_TARGET, IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum_compute(answer, IDEMIP_ICMP6_NA_HDR_LEN, g_site, g_other));
    }
}

// A datagram of IPv4 in a packet that is in the tunnel already goes no further. The answer is the one for a Next Header
// that the node does not know.
void test_a_tunnel_in_the_tunnel_is_an_unknown_header(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    site_up(EMBED_FALSE, EMBED_FALSE);
    (void)packet_of(g_world, g_site, 40u, 0u);
    idemip_ip6_set_next_hdr(g_packet, 4u);
    arrives(RELAY);
    const embed_u8 *const answer = inner_of(enclosed(0u), RELAY) + IDEMIP_IPV6_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, answer[0]);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP6_PP_UNREC_NEXT_HDR, answer[1]);
#else
    TEST_IGNORE_MESSAGE("the build has no ICMP errors");
#endif
}

// RFC 7084 sec 4.2 WPD-5 has the rest of the delegated prefix as the null destination, and RFC 5969 sec 7.1.1 has the
// same "black hole route". The packet does not go back into the tunnel.
void test_the_rest_of_the_site_has_no_route(void)
{
    Addr6 dst;
    site_up(EMBED_FALSE, EMBED_FALSE);
    copy_addr(dst, subnet(g_site, 5u));
    dst[15] = 1u;
    (void)packet_of(g_world, dst, 8u, 0u);
    arrives(RELAY);
    const embed_u8 *const answer = inner_of(enclosed(0u), RELAY);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, answer[IDEMIP_IPV6_HDR_LEN]);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP6_DU_NO_ROUTE, answer[IDEMIP_IPV6_HDR_LEN + 1u]);
    TEST_ASSERT_NULL(enclosed(1u));
}

// Each cell of figure 4 of RFC 6040, and the mark that a router of IPv4 made is in the packet that goes on. The mode of
// the way in changes nothing here.
//
// RFC 6040 sec 4.2: "To decapsulate the inner header at the tunnel egress, a compliant tunnel egress MUST set the
// outgoing ECN field to the codepoint at the intersection of the appropriate arriving inner header (row) and outer
// header (column) in Figure 4"
// RFC 6040 sec 4.2: "If the inner ECN field is Not-ECT, the decapsulator MUST NOT propagate any other ECN codepoint
// onwards."
// RFC 6040 sec 4.2: "If the inner ECN field is Not-ECT and the outer ECN field is CE, the decapsulator MUST drop the
// packet."
// RFC 6040 sec 4.2: "the decapsulator MUST forward the outgoing packet with the ECN field cleared to Not-ECT."
// RFC 6040 sec 4.2: "In all other cases where the inner supports ECN, the decapsulator MUST set the outgoing ECN field
// to the more severe marking of the outer and inner ECN fields"
// RFC 6040 sec 4.2: "In these cases, particularly the more dangerous ones, the decapsulator SHOULD log the event and
// MAY also raise an alarm." RFC 6040 sec 4.1: "In normal mode, an encapsulator compliant with this specification MUST
// construct the outer encapsulating IP header by copying the two-bit ECN field of the incoming IP header." RFC 6040
// sec 4.3: "To comply with this specification, a tunnel ingress MUST at least implement normal mode." RFC 6040 sec 4.3:
// "an ingress MUST also implement compatibility mode for backward compatibility with tunnel egresses that do not
// propagate explicit congestion notifications" RFC 3168 sec 9.1.1: "All IP tunnels MUST implement the
// limited-functionality option, and SHOULD support the full-functionality option." RFC 3168 sec 9.1.1: "An IP tunnel
// MUST modify the handling of the DS field octet at IP tunnel endpoints by implementing either the limited-
// functionality or the full-functionality option."
// RFC 6040 sec 4.1: "Two modes of encapsulation are defined here; a REQUIRED 'normal mode' and a 'compatibility mode'"
// RFC 6040 sec 4.3: "it MUST NOT permanently disable ECN processing across the tunnel (i.e., only using compatibility
// mode)."
// RFC 6040 sec 4.3: "it SHOULD use normal mode, in order to support ECN where possible."
// RFC 6040 sec 4.3: "Note that this section started by saying an ingress "MUST implement" normal mode, while it has
// just said an ingress "SHOULD use" normal mode."
void test_a_mark_of_congestion_comes_through_the_tunnel(void)
{
    // The rows are the field of the packet and the columns the one of IPv4: Not-ECT, ECT(1), ECT(0) and CE. 4 is a
    // drop, and 8 more is a pair that the figure has a mark of danger at.
    static const embed_u8 figure[4][4] = {{0u, 8u, 8u, 12u}, {1u, 1u, 9u, 3u}, {2u, 1u, 2u, 3u}, {3u, 11u, 3u, 3u}};
    for (unsigned limited = 0u; limited < 2u; limited++)
    {
        embed_u32 odd = 0u;
        setUp();
        site_up(EMBED_FALSE, (embed_bool)(limited != 0u));
        for (unsigned i = 0u; i < 16u; i++)
        {
            const embed_u8 cell = figure[i >> 2][i & 3u];
            const embed_bool dropped = (embed_bool)((cell & 4u) != 0u);
            g_logged = 0u;
            (void)packet_of(g_world, host_address(), 8u, (embed_u8)(0xB8u | (i >> 2)));
            arrives_as(RELAY, SITE, (embed_u8)(0x10u | (i & 3u)));
            const embed_u8 *const heard = host_heard();
            TEST_ASSERT_EQUAL_INT(dropped, heard == EMBED_NULL);
            if (!dropped)
            {
                TEST_ASSERT_EQUAL_HEX8(0xB8u | (cell & 3u), idemip_ip6_traffic_class(heard));
            }
            odd += ((cell & 8u) != 0u) ? 1u : 0u;
            TEST_ASSERT_EQUAL_UINT32(odd, tunnel()->odd_marks);
        }
        // A datagram that is padded past the place for a copy cannot get the mark, so it goes no further.
        (void)packet_of(g_world, host_address(), 8u, 1u);
        const DispatchIo *const io =
            kept(0u, frame_of(g_kept[0], RELAY, SITE, 3u, 0u, IDEMIP_REASS_BYTES, EMBED_FALSE));
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SIXRD, io->drop);
        // The other way: the limited option has no ECN in the IPv4 header.
        g_logged = 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 8u, 0xB9u));
        TEST_ASSERT_EQUAL_HEX8((limited != 0u) ? 0xB8u : 0xB9u, idemip_ip4_tos(enclosed(0u)));
    }
}

// The ring of the provider is the one of the suite now, so each descriptor is a token of the caller.
static void no_ring(void)
{
    DispatchIo *const io = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    io->if_args = (DispatchIfArgs){.ndp = g_port[WAN].ndp, .index = WAN};
    Dispatch.if_bind(g_node[0].dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

// RFC 4213 sec 3.6: "The decapsulator performs IPv4 reassembly before decapsulating the IPv6 packet." The packet has
// 1480 octets, which a datagram of 1500 octets has room for.
//
// RFC 4213 sec 3.6: "The decapsulator MUST be capable of reassembling an IPv4 packet that is (after the reassembly) the
// maximum of 1500 bytes and the largest (IPv4) interface MTU on the decapsulator."
// RFC 4213 sec 3.6: "The decapsulator MUST be capable of having, on the tunnel interfaces, an IPv6 MRU of at least the
// maximum of 1500 bytes and the largest (IPv6) interface MTU on the decapsulator."
// RFC 4213 sec 3.6: "An implementation MAY have a configuration knob that can be used to set a larger value of the
// tunnel reassembly buffers than the above number, but it MUST NOT be set below the above number."
// RFC 4213 sec 3.2.1: "This memo also includes requirements (see Section 3.6) for the amount of IPv4 reassembly and
// IPv6 MRU that MUST be supported by all the decapsulators."
void test_the_fragments_of_a_datagram_are_one_packet(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    no_ring();
    (void)packet_of(g_world, host_address(), 1440u, 0u);
    const DispatchIo *io = kept(0u, frame_of(g_kept[0], RELAY, SITE, 0u, 0u, 800u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_PINNED, io->act);
    io = kept(1u, frame_of(g_kept[1], RELAY, SITE, 0u, 800u, 680u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_EQUAL_UINT8(TUNNEL, io->netif);
    run_for(2000u);
    const embed_u8 *const packet = host_heard();
    TEST_ASSERT_NOT_NULL(packet);
    TEST_ASSERT_EQUAL_UINT16(1440u, idemip_ip6_payload_len(packet));
    TEST_ASSERT_EQUAL_MEMORY(g_packet + IDEMIP_IPV6_HDR_LEN, packet + IDEMIP_IPV6_HDR_LEN, 1440u);
}

// A packet of IPv6 in fragments, for the router itself. Each frame waits in the ring of the link, and not in one of the
// tunnel, which has none.
void test_a_fragment_out_of_the_tunnel_waits_in_the_ring_of_the_link(void)
{
    static embed_u8 whole[1300];
    Addr6 ours;
    site_up(EMBED_FALSE, EMBED_FALSE);
    no_ring();
    copy_addr(ours, address(LAN, g_site, EMBED_FALSE));
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_word len = 640u;
        embed_u8 *const fragment = packet_of(g_world, ours, 8u + len, 0u) + IDEMIP_IPV6_HDR_LEN;
        idemip_ip6_set_next_hdr(g_packet, IDEMIP_IP6_NH_FRAGMENT);
        mmgr_buf_zero(fragment, 8u);
        fragment[0] = DATA;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = fragment + 2u,
                   .val = (embed_u16)((i * len) | ((i == 0u) ? 1u : 0u)), .width = MMGR_ENDIAN_16);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole + (i * len), .src = fragment + 8u, .bytes = len);
        const DispatchIo *const io =
            kept(i, frame_of(g_kept[i], RELAY, SITE, 0u, 0u, IDEMIP_IPV6_HDR_LEN + 8u + len, EMBED_FALSE));
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_DISPATCH_DESC_HANDLE(WAN, i), IDEMIP_IP6_REASS_IO(g_reass6)->input_args.desc);
        TEST_ASSERT_NOT_EQUAL_HEX32(0u, io->act & IDEMIP_DISPATCH_ACT_PINNED);
    }
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    TEST_ASSERT_EQUAL_UINT8(DATA, io->proto);
    TEST_ASSERT_EQUAL_UINT(1280u, io->payload_len);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV6, idemip_eth_type(io->frame));
    TEST_ASSERT_EQUAL_MEMORY(whole, io->frame + io->payload_off, 1280u);
}

// RFC 4213 sec 3.6 has a check of the interface that a datagram came by as one that an implementation MAY have. This
// one has none, so a datagram to the address of the site by the link of the host is as good as the other one.
void test_a_datagram_of_the_tunnel_can_come_by_another_link(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    (void)packet_of(g_world, host_address(), 8u, 0u);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    const embed_word len = frame_of(g_kept[0], RELAY, SITE, 0u, 0u, IDEMIP_IPV6_HDR_LEN + 8u, EMBED_FALSE);
    io->input_args = (DispatchInputArgs){.frame = g_kept[0],
                                         .len = len,
                                         .out = g_scratch[LAN],
                                         .out_cap = IDEMIP_ETH_FRAME_MAX,
                                         .now_ms = g_now,
                                         .desc = IDEMIP_DISPATCH_DESC_NONE,
                                         .netif = LAN};
    Dispatch.input(g_node[0].dispatch);
    TEST_ASSERT_EQUAL_UINT8(TUNNEL, io->netif);
    run_for(100u);
    TEST_ASSERT_EQUAL_UINT(1u, g_got);
}

// RFC 4213 sec 3.6: a datagram "needs to be verified to belong to one of the configured tunnel interfaces". One that is
// for another address, or that comes while the tunnel is down, is of a protocol that nothing here has.
void test_a_datagram_that_is_of_no_tunnel_is_one_of_an_unknown_protocol(void)
{
    static const embed_u32 more = 0x0A646402u;
    site_up(EMBED_FALSE, EMBED_FALSE);
    const embed_u32 before = counted(IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS);
    embed_u32 unknown = 0u;
#if IDEMIP_IP4_ADDRESSES > 1u
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[0].netif);
    nf->addr4_args = (NetifAddr4Args){.addr = more, .netmask = NET_MASK, .index = WAN};
    Netif.add_addr4(g_node[0].netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    (void)packet_of(g_world, host_address(), 8u, 0u);
    arrives_as(RELAY, more, 0u);
    unknown++;
#endif
    (void)more;
    (void)packet_of(g_world, host_address(), 8u, 0u);
    tunnel_down();
    arrives(RELAY);
    unknown++;
    // A receive path with no tunnel at all has the same end for it.
    tunnel_up(LIFE);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(g_node[0].dispatch);
    di->bind_args.sixrd = EMBED_NULL;
    Dispatch.bind(g_node[0].dispatch);
    arrives(RELAY);
    unknown++;
    TEST_ASSERT_EQUAL_UINT32(before + unknown, counted(IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS));
    TEST_ASSERT_NULL(host_heard());
}

// --- the time of the tunnel --------------------------------------------------------------

// RFC 5969 sec 4: "The prefix lifetimes advertised in Router Advertisements or used by DHCP on the CE LAN side MUST be
// equal to or shorter than the IPv4 address lease time. If the IPv4 lease time is not known, the lifetime of the 6rd
// delegated prefix SHOULD follow the defaults specified in [RFC4861]."
void test_the_prefix_has_no_more_time_than_the_lease(void)
{
    g_lone = EMBED_TRUE;
    nodes_up();
    ipv4_up();
    tunnel_bind(EMBED_FALSE, EMBED_FALSE);
    tunnel_up(7000u);
    run_for(30000u);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(7000u, valid_of(g_site));
    TEST_ASSERT_GREATER_THAN_UINT32(6900u, valid_of(g_site));
    TEST_ASSERT_EQUAL_UINT16(1800u, router_lifetime());
    tunnel_up(0u);
    run_for(700000u);
    TEST_ASSERT_GREATER_THAN_UINT32(IDEMIP_RA_VALID_DEFAULT_S - 3600u, valid_of(g_site));
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_RA_VALID_DEFAULT_S, valid_of(g_site));
}

// A tunnel with no packets of the site sends nothing at all, for two hours.
// RFC 5969 sec 8: "sending NUD or any periodic packets between 6rd CE devices beyond isolated troubleshooting of the
// 6rd mechanism is NOT RECOMMENDED."
void test_a_quiet_tunnel_sends_nothing(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    run_seconds(7200u);
    TEST_ASSERT_EQUAL_UINT32(0u, counted_on(IDEMIP_STAT_IF_OUT_UCAST_PKTS));
    // Positive control: the count has the next packet.
    learn_gateway();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 8u, 0u));
    TEST_ASSERT_EQUAL_UINT32(1u, counted_on(IDEMIP_STAT_IF_OUT_UCAST_PKTS));
}

// The end of the tunnel takes the prefix from the host, and the router is no default router any more (RFC 7084 sec 4.1
// G-5). A tunnel that comes back has it all again.
void test_the_end_of_the_tunnel_ends_its_prefix(void)
{
    site_up(EMBED_FALSE, EMBED_FALSE);
    tunnel_down();
    TEST_ASSERT_EQUAL_UINT8(0u, tunnel()->prefix_len);
    TEST_ASSERT_EQUAL_HEX32(0u, tunnel()->site);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT32(0u, valid_of(g_site));
    TEST_ASSERT_EQUAL_UINT16(0u, router_lifetime());
    TEST_ASSERT_NULL(address(LAN, g_site, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, node_sends(0u, g_world, 8u, 0u));
    TEST_ASSERT_NULL(enclosed(0u));
    tunnel_up(LIFE);
    run_for(30000u);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, valid_of(g_site));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 8u, 0u));
    (void)inner_of(enclosed(0u), RELAY);
}

// A lease with another address gives the site another prefix, and another relay takes the default route.
//
// RFC 5969 sec 4: "changing the IPv4 address will cause a change in the IPv6 delegated prefix"
void test_a_new_domain_takes_the_place_of_the_old_one(void)
{
    static const Addr6 moved = {0x20u, 0x01u, 0x0Du, 0xB8u, 0x64u, 0x64u, 0x02u};
    static const embed_u32 site = 0x0A646402u;
    static const embed_u32 relay = 0x0A000002u;
    site_up(EMBED_FALSE, EMBED_FALSE);
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[0].netif);
    nf->addr4_args = (NetifAddr4Args){.addr = site, .netmask = NET_MASK, .gw = GATEWAY, .index = WAN};
    Netif.set_addr4(g_node[0].netif);
    tunnel()->up_args = (SixrdIfUpArgs){.domain = g_domain, .site = site, .lease_s = LIFE, .now_ms = g_now};
    tunnel()->up_args.domain.relay = relay;
    SixrdIf.up(g_sixrd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tunnel()->status);
    run_for(30000u);
    TEST_ASSERT_EQUAL_UINT32(0u, valid_of(g_site));
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, valid_of(moved));
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(1u, g_world, 8u, 0u));
    run_for(2000u);
    const embed_u8 *const ip = enclosed(0u);
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_HEX32(site, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(relay, idemip_ip4_dst(ip));
}

// --- with native IPv6 ----------------------------------------------------------------------

// The provider has native IPv6 too, with a prefix of its own.
static void both_up(const embed_u8 *native, embed_u8 len)
{
    copy_addr(g_server.prefix[0].prefix, native);
    g_server.prefix[0].len = len;
    delegated();
    ipv4_up();
    tunnel_bind(EMBED_FALSE, EMBED_FALSE);
    tunnel_up(LIFE);
    run_for(30000u);
    g_logged = 0u;
}

static void host_sends_from(const embed_u8 *prefix)
{
    Addr6 src;
    copy_addr(src, address(HOST, prefix, EMBED_FALSE));
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, host_sends(g_world, src));
    run_for(2000u);
}

// RFC 7084 sec 4.4.1: "Each packet sent on a 6rd or native WAN interface MUST be directed such that its source IP
// address is derived from the delegated prefix associated with the particular interface from which the packet is being
// sent"
// RFC 7084 sec 4.4.1: "The CE router MUST allow different as well as identical delegated prefixes to be configured via
// each (6rd or native) WAN interface."
// RFC 7084 sec 4.4.1: "A CE router MUST allow 6rd and native IPv6 WAN interfaces to be active alone as well as
// simultaneously"
void test_the_source_address_has_the_way_out(void)
{
    static const Addr6 native = {0x20u, 0x01u, 0x48u, 0x61u, 0x00u, 0x01u};
    both_up(native, 56u);
    host_sends_from(native);
    TEST_ASSERT_EQUAL_UINT(1u, went_out());
    TEST_ASSERT_NULL(enclosed(0u));
    host_sends_from(g_site);
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
    (void)inner_of(enclosed(0u), RELAY);
    // The router of the native network goes. Its prefix has no way out then, and the one of the site has its own.
    provider_advertises(0u);
    run_for(2000u);
    host_sends_from(native);
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
    TEST_ASSERT_NULL(enclosed(0u));
    host_sends_from(g_site);
    (void)inner_of(enclosed(0u), RELAY);
    // The other way round: with the tunnel down, a packet of the site does not go by the native link.
    provider_advertises(65000u);
    run_for(2000u);
    Addr6 src;
    copy_addr(src, address(HOST, g_site, EMBED_FALSE));
    tunnel_down();
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, host_sends(g_world, src));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
}

// The router chooses a source for itself after the interface. It then goes out by the interface of that source.
void test_the_router_sends_each_source_by_its_interface(void)
{
    static const Addr6 native = {0x20u, 0x01u, 0x48u, 0x61u, 0x00u, 0x01u};
    static const Addr6 *const prefix[2] = {&native, &g_site};
    both_up(native, 56u);
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    for (unsigned i = 0u; i < 2u; i++)
    {
        Addr6 src;
        copy_addr(src, address(LAN, *prefix[i], EMBED_FALSE));
        out->now_ms = g_now;
        out->path6_args = (OutputPath6Args){.dst = g_world, .src = src, .netif = IDEMIP_OUTPUT_NETIF_ANY};
        Output.path6(g_node[0].output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        TEST_ASSERT_EQUAL_UINT8((i == 0u) ? WAN : TUNNEL, out->path.netif);
    }
    // With no source, the native interface is the way, and the address is one of its own.
    out->path6_args = (OutputPath6Args){.dst = g_world, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path6(g_node[0].output);
    TEST_ASSERT_EQUAL_UINT8(WAN, out->path.netif);
    TEST_ASSERT_FALSE(idemip_bytes_eq(out->path.src6, g_site, 7u));
}

// The native link has a router and gives no prefix and no address. The router then has the addresses of the site alone,
// and they go by the tunnel.
void test_a_native_link_with_no_prefix_takes_no_packet_of_the_site(void)
{
    g_server.silent = EMBED_TRUE;
    nodes_up();
    run_for(4000u);
    provider_advertises(65000u);
    ipv4_up();
    tunnel_bind(EMBED_FALSE, EMBED_FALSE);
    tunnel_up(LIFE);
    run_for(30000u);
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 8u, 0u));
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
    (void)inner_of(enclosed(0u), RELAY);
    // With the tunnel held to its row alone, the native link is no way for that source.
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    out->path6_args = (OutputPath6Args){.dst = g_world, .netif = WAN};
    Output.path6(g_node[0].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out->status);
}

// The two interfaces have the same prefix, so each one is a way for its addresses.
//
// RFC 7084 sec 4.4.1: "In the event that forwarding rules produce a tie between 6rd and native IPv6, by default, the
// IPv6 CE router MUST prefer native IPv6."
void test_native_ipv6_goes_before_the_tunnel(void)
{
    both_up(g_site, 56u);
    host_sends_from(g_site);
    TEST_ASSERT_EQUAL_UINT(1u, went_out());
    TEST_ASSERT_NULL(enclosed(0u));
    // The router itself used the tunnel before there was a native way, and it changes to that one too.
    provider_advertises(0u);
    run_for(2000u);
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 8u, 0u));
    (void)inner_of(enclosed(0u), RELAY);
    provider_advertises(65000u);
    run_for(2000u);
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, node_sends(0u, g_world, 8u, 0u));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(1u, went_out());
    TEST_ASSERT_NULL(enclosed(0u));
    // Positive control: the tunnel takes the packet when the native router is gone.
    provider_advertises(0u);
    run_for(2000u);
    host_sends_from(g_site);
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
    (void)inner_of(enclosed(0u), RELAY);
}
