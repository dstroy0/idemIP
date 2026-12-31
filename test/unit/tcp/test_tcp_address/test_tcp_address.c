// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the addresses of an incoming TCP segment, RFC 9293 sec 3.9.2.3. A segment to a broadcast or multicast
// address, and one from an address that names no peer, get no answer and no connection. Each case sends whole frames
// through dispatch, to a listener on each local address and to a port that has none.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/checksum.h"
#include "src/core/dispatch.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv6.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"
#include "support/borrows.h"
#include <unity.h>

// RFC 5737 sec 3 and RFC 3849 have these addresses for documentation.
#define LOCAL_IP4 0xC0000201u
#define REMOTE_IP4 0xC0000209u
#define SUBNET_BROADCAST 0xC00002FFu
#define LIMITED_BROADCAST 0xFFFFFFFFu
#define ALL_SYSTEMS 0xE0000001u
#define GROUP_IP4 0xEF010203u
static const embed_u8 g_local_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                          0,    0,    0,    0,    0, 0, 0, 0x01};
static const embed_u8 g_remote_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                           0,    0,    0,    0,    0, 0, 0, 0x09};
static const embed_u8 g_all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_solicited[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0, 0, 0x01};
static const embed_u8 g_group_ip6[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x05, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0x03};
static const embed_u8 g_unspecified[IDEMIP_IP6_ADDR_LEN] = {0};
static const embed_u8 g_loopback[IDEMIP_IP6_ADDR_LEN] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_any[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
static const embed_u8 g_local_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 g_remote_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x09};
static const embed_u8 g_all_macs[IDEMIP_MAC_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static const embed_u8 g_isn_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x5Au};

#define LISTEN_PORT 5001u
#define SHUT_PORT 5002u

static embed_u8 *work;
static embed_u8 *stats_mem;
static embed_u8 *netif_mem;
static embed_u8 *vlan_mem;
static embed_u8 *ip4_addr_mem;
static embed_u8 *ip6_addr_mem;
static embed_u8 *igmp_mem;
static embed_u8 *mld6_mem;
static embed_u8 *tcp_pcb_mem;
static embed_u8 *tcp_in_mem;
static embed_u8 *tcp_isn_mem;
static embed_u8 *phy_mem;
static embed_u8 g_frame[128];
static embed_u8 g_out[128];

static DispatchIo *io(void)
{
    return IDEMIP_DISPATCH_IO(work);
}

static embed_u32 ctr(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_STATS_IO(stats_mem)->status);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

static void listen_on(embed_u8 version)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->listen_args =
        (TcpPcbListenArgs){.ip = g_any, .port = LISTEN_PORT, .backlog = 4u, .ip_version = version, .rcv_wnd = 4096u};
    TcpPcb.listen(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
}

static void loopback(embed_bool on)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = on ? (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK : 0u;
    ni->if_args.clear = on ? 0u : (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
}

void setUp(void)
{
    idemip_test_borrow(&work, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&ip6_addr_mem, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&igmp_mem, IDEMIP_IGMP_BORROW, idemip_owner_igmp);
    idemip_test_borrow(&mld6_mem, IDEMIP_MLD6_BORROW, idemip_owner_mld6);
    idemip_test_borrow(&tcp_pcb_mem, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_in_mem, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&tcp_isn_mem, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip6Addr.clear(ip6_addr_mem);
    Igmp.clear(igmp_mem);
    Mld6.clear(mld6_mem);
    TcpPcb.clear(tcp_pcb_mem);
    TcpIn.clear(tcp_in_mem);
    TcpIsn.reset(tcp_isn_mem);
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.key = g_isn_key;
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.key_len = EMBED_SIZEOF(g_isn_key);
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.base = 0u;
    TcpIsn.seed(tcp_isn_mem);
    Netif.clear(netif_mem);
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->bind_args.index = 0u;
    ni->bind_args.phy = phy_mem;
    ni->bind_args.hwaddr = g_local_mac;
    ni->bind_args.mtu = 1500u;
    Netif.bind(netif_mem);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = LOCAL_IP4;
    ni->addr4_args.netmask = 0xFFFFFF00u;
    ni->addr4_args.gw = 0u;
    Netif.set_addr4(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_BROADCAST |
                                  IDEMIP_NETIF_FLAG_ETHARP | IDEMIP_NETIF_FLAG_MULTICAST);
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    ni->addr6_args.index = 0u;
    ni->addr6_args.addr = g_local_ip6;
    ni->addr6_args.state = IDEMIP_NETIF_ADDR6_PREFERRED;
    ni->addr6_args.preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    ni->addr6_args.valid_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    Dispatch.clear(work);
    io()->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                         .netif = netif_mem,
                                         .vlan = vlan_mem,
                                         .ip4_addr = ip4_addr_mem,
                                         .group.igmp = igmp_mem,
                                         .ip6_addr = ip6_addr_mem,
                                         .group.mld6 = mld6_mem,
                                         .tcp.pcb = tcp_pcb_mem,
                                         .tcp.in = tcp_in_mem,
                                         .tcp.isn = tcp_isn_mem};
    Dispatch.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->if_args = (DispatchIfArgs){0};
    Dispatch.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    listen_on(4u);
    listen_on(6u);
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

static void put_segment(embed_u8 *seg, embed_u16 port, embed_u8 flags)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = port,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = port,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SEQ, .val = 100u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_ACK,
               .val = ((flags & IDEMIP_TCP_ACK) != 0u) ? 1u : 0u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(((embed_u16)IDEMIP_TCP_DOFF_MIN << IDEMIP_TCP_DOFF_SHIFT) | flags),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_WINDOW, .val = 4096u,
               .width = MMGR_ENDIAN_16);
}

static void input(embed_word len)
{
    io()->input_args = (DispatchInputArgs){.frame = g_frame,
                                           .len = len,
                                           .out = g_out,
                                           .out_cap = EMBED_SIZEOF(g_out),
                                           .now_ms = 1000u,
                                           .desc = IDEMIP_DISPATCH_DESC_NONE};
    Dispatch.input(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

static void send4(const embed_u8 *mac, embed_u32 src, embed_u32 dst, embed_u16 port, embed_u8 flags)
{
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_eth_build(g_frame, mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {
        .total_len = 40u, .id = 1u, .ttl = 64u, .proto = IDEMIP_IP4_PROTO_TCP, .src = src, .dst = dst};
    idemip_ip4_build(g_frame + IDEMIP_ETH_OFF_PAYLOAD, &fields);
    embed_u8 *const seg = g_frame + IDEMIP_ETH_OFF_PAYLOAD + 20u;
    put_segment(seg, port, flags);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, IDEMIP_TCP_HDR_LEN, src, dst), .width = MMGR_ENDIAN_16);
    input(IDEMIP_ETH_OFF_PAYLOAD + 40u);
}

static void send6(const embed_u8 *src, const embed_u8 *dst, embed_u16 port, embed_u8 flags)
{
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_u8 *const ip6 = g_frame + IDEMIP_ETH_OFF_PAYLOAD;
    ip6[0] = 0x60u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip6 + 4, .val = IDEMIP_TCP_HDR_LEN, .width = MMGR_ENDIAN_16);
    ip6[6] = (embed_u8)IDEMIP_IP6_NH_TCP;
    ip6[7] = 64u;
    for (embed_word i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        ip6[IDEMIP_IP6_OFF_SRC + i] = src[i];
        ip6[IDEMIP_IP6_OFF_DST + i] = dst[i];
    }
    embed_u8 *const seg = ip6 + IDEMIP_IPV6_HDR_LEN;
    put_segment(seg, port, flags);
    const embed_u32 sum = idemip_ip6_pseudo_accum(0u, src, dst, IDEMIP_TCP_HDR_LEN, IDEMIP_IP6_NH_TCP);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, seg, IDEMIP_TCP_HDR_LEN)), .width = MMGR_ENDIAN_16);
    input(IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_IPV6_HDR_LEN + IDEMIP_TCP_HDR_LEN);
}

// "MUST silently discard": no segment goes back, no connection opens, and the frame goes no further.
static void expect_silence(IdemIpDispatchDrop why)
{
    TEST_ASSERT_EQUAL_INT(why, io()->drop);
    TEST_ASSERT_TRUE(io()->act & IDEMIP_DISPATCH_ACT_DROP);
    TEST_ASSERT_FALSE(io()->act & (IDEMIP_DISPATCH_ACT_TCP | IDEMIP_DISPATCH_ACT_SEND));
    TEST_ASSERT_EQUAL_UINT32(0u, io()->tcp_act);
    TEST_ASSERT_EQUAL_UINT16(0u, io()->reply.flags);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
}

static void expect_syn_ack(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io()->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, io()->reply.flags);
}

// The segments of each case: a SYN to the listener, and a SYN and an ACK to a port that has none, which draw a reset at
// an address of this host alone.
static const struct
{
    embed_u16 port;
    embed_u8 flags;
} g_segments[] = {{LISTEN_PORT, IDEMIP_TCP_SYN}, {SHUT_PORT, IDEMIP_TCP_SYN}, {SHUT_PORT, IDEMIP_TCP_ACK}};
#define SEGMENTS (EMBED_SIZEOF(g_segments) / EMBED_SIZEOF(g_segments[0]))

static embed_u8 pin_of_connection(void)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    expect_syn_ack();
    tp->pcb_args.index = io()->pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return tp->info.pin;
}

// RFC 1122 sec 3.3.4.2 lets the segments of a connection come on another interface. A link-local peer is on one link
// (RFC 3927 sec 2.6.2, RFC 4007 sec 6), and that link can be the interface 0.
void test_a_connection_of_a_link_local_peer_has_a_pin(void)
{
    static const embed_u8 near6[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u, [15] = 0x09u};
    send4(g_local_mac, REMOTE_IP4, LOCAL_IP4, LISTEN_PORT, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_UINT8(0u, pin_of_connection());
    send4(g_local_mac, 0xA9FE0109u, LOCAL_IP4, LISTEN_PORT, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_UINT8(idemip_pin(0u), pin_of_connection());
    send6(g_remote_ip6, g_local_ip6, LISTEN_PORT, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_UINT8(0u, pin_of_connection());
    send6(near6, g_local_ip6, LISTEN_PORT, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_UINT8(idemip_pin(0u), pin_of_connection());
}

// The same segments between two hosts get their answers, so each refusal below is the address alone.
void test_a_segment_between_two_hosts_gets_its_answer(void)
{
    send4(g_local_mac, REMOTE_IP4, LOCAL_IP4, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_syn_ack();
    send4(g_local_mac, REMOTE_IP4, LOCAL_IP4, SHUT_PORT, IDEMIP_TCP_SYN);
    TEST_ASSERT_TRUE((io()->reply.flags & IDEMIP_TCP_RST) != 0u);
    send6(g_remote_ip6, g_local_ip6, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_syn_ack();
    send6(g_remote_ip6, g_local_ip6, SHUT_PORT, IDEMIP_TCP_SYN);
    TEST_ASSERT_TRUE((io()->reply.flags & IDEMIP_TCP_RST) != 0u);
}

// MUST-57 over IPv4: each broadcast form of RFC 1122 sec 3.2.1.3, the all-hosts group, and a group that this host
// joined.
void test_a_segment_to_an_ipv4_broadcast_or_multicast_address_is_silent(void)
{
    static const embed_u32 groups[] = {LIMITED_BROADCAST, SUBNET_BROADCAST, ALL_SYSTEMS, GROUP_IP4};
    IgmpIo *const ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->group_args.group = GROUP_IP4;
    ig->group_args.netif = 0u;
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    for (embed_word i = 0u; i < EMBED_SIZEOF(groups) / EMBED_SIZEOF(groups[0]); i++)
    {
        for (embed_word s = 0u; s < SEGMENTS; s++)
        {
            send4(g_all_macs, REMOTE_IP4, groups[i], g_segments[s].port, g_segments[s].flags);
            expect_silence(IDEMIP_DISPATCH_DROP_IP_ADDRESS);
        }
    }
}

// MUST-57 over IPv6: the all-nodes group, the solicited-node group of the address of this host, and a group that it
// joined.
void test_a_segment_to_an_ipv6_multicast_address_is_silent(void)
{
    static const embed_u8 *const groups[] = {g_all_nodes, g_solicited, g_group_ip6};
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld6_mem);
    ml->group_args.group = g_group_ip6;
    ml->group_args.netif = 0u;
    Mld6.join(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    for (embed_word i = 0u; i < EMBED_SIZEOF(groups) / EMBED_SIZEOF(groups[0]); i++)
    {
        for (embed_word s = 0u; s < SEGMENTS; s++)
        {
            send6(g_remote_ip6, groups[i], g_segments[s].port, g_segments[s].flags);
            expect_silence(IDEMIP_DISPATCH_DROP_IP_ADDRESS);
        }
    }
}

// The destination of one datagram has no effect on the next one.
void test_a_segment_after_a_broadcast_gets_its_answer(void)
{
    send4(g_all_macs, REMOTE_IP4, LIMITED_BROADCAST, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_silence(IDEMIP_DISPATCH_DROP_IP_ADDRESS);
    send4(g_local_mac, REMOTE_IP4, LOCAL_IP4, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_syn_ack();
    send6(g_remote_ip6, g_all_nodes, SHUT_PORT, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, io()->drop);
    send6(g_remote_ip6, g_local_ip6, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_syn_ack();
}

// MUST-63 over IPv4. RFC 1122 sec 3.2.1.3 (a) and (b) have {0, 0} and {0, <Host-number>} only while a host learns its
// own address, and a broadcast or multicast source is never valid.
void test_a_segment_from_an_ipv4_address_that_names_no_peer_is_silent(void)
{
    static const embed_u32 sources[] = {0u,          0x00000009u,      0x00FFFFFFu, LIMITED_BROADCAST,
                                        ALL_SYSTEMS, SUBNET_BROADCAST, 0x7F000001u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(sources) / EMBED_SIZEOF(sources[0]); i++)
    {
        for (embed_word s = 0u; s < SEGMENTS; s++)
        {
            send4(g_local_mac, sources[i], LOCAL_IP4, g_segments[s].port, g_segments[s].flags);
            expect_silence(IDEMIP_DISPATCH_DROP_IP_SOURCE);
        }
    }
}

// MUST-63 over IPv6: the unspecified address of RFC 4291 sec 2.5.2, a multicast source (sec 2.7), and ::1 from a wire
// (sec 2.5.3).
void test_a_segment_from_an_ipv6_address_that_names_no_peer_is_silent(void)
{
    static const embed_u8 *const sources[] = {g_unspecified, g_all_nodes, g_group_ip6, g_loopback};
    for (embed_word i = 0u; i < EMBED_SIZEOF(sources) / EMBED_SIZEOF(sources[0]); i++)
    {
        for (embed_word s = 0u; s < SEGMENTS; s++)
        {
            send6(sources[i], g_local_ip6, g_segments[s].port, g_segments[s].flags);
            expect_silence(IDEMIP_DISPATCH_DROP_IP_SOURCE);
        }
    }
}

// CVE-1999-0016: a SYN with the address and the port of the listener as its source, so the answer goes to the listener
// itself. On the loopback interface the host does talk to itself, and there the segment is good.
void test_a_segment_from_the_address_of_this_host_is_silent_on_a_wire(void)
{
    for (embed_word s = 0u; s < SEGMENTS; s++)
    {
        send4(g_local_mac, LOCAL_IP4, LOCAL_IP4, g_segments[s].port, g_segments[s].flags);
        expect_silence(IDEMIP_DISPATCH_DROP_IP_SOURCE);
        send6(g_local_ip6, g_local_ip6, g_segments[s].port, g_segments[s].flags);
        expect_silence(IDEMIP_DISPATCH_DROP_IP_SOURCE);
    }
    loopback(EMBED_TRUE);
    send4(g_local_mac, LOCAL_IP4, LOCAL_IP4, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_syn_ack();
    send6(g_local_ip6, g_local_ip6, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_syn_ack();
    send6(g_loopback, g_local_ip6, LISTEN_PORT, IDEMIP_TCP_SYN);
    expect_syn_ack();
    loopback(EMBED_FALSE);
}

// RFC 1122 sec 3.3.6: "A host SHOULD silently discard a datagram that is received via a link-layer broadcast ... but
// does not specify an IP multicast or broadcast destination address."
void test_a_link_layer_broadcast_of_a_datagram_to_one_host_is_silent(void)
{
    for (embed_word s = 0u; s < SEGMENTS; s++)
    {
        send4(g_all_macs, REMOTE_IP4, LOCAL_IP4, g_segments[s].port, g_segments[s].flags);
        expect_silence(IDEMIP_DISPATCH_DROP_IP_ADDRESS);
    }
}
