// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The sender of user datagrams. One host sends to itself, so each datagram goes through the send path, the loopback
// interface and the receive path. Each case runs over each version of IP that the build has.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/udp/udp_out.h"

#include "src/arp/arp_table.h"
#include "src/core/dispatch.h"
#include "src/core/stats.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/vlan.h"
#include "src/ip/flow6.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"
#include "src/mld/mld6.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_pcb.h"
#include "src/udp/udp_reass.h"
#include "src/udp/udplite.h"
#include "support/borrows.h"
#include "support/wire_audit.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)IDEMIP_UDP_OUT_BORROW + 16u)
#define NOW 5000u
#define FROM 4000u
#define TO 4001u

static embed_u8 *work;
static embed_u8 *out_mem;
static embed_u8 *stats_mem;
static embed_u8 *netif_mem;
static embed_u8 *loopif_mem;
static embed_u8 *phy_mem;
static embed_u8 *udp_mem;
static embed_u8 *lite_mem;
static embed_u8 *dispatch_mem;
#if IDEMIP_ENABLE_UDP_OPTIONS
static embed_u8 *reass_mem;
#endif

static const embed_u8 g_mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 0x01};
static const embed_u8 g_key[64] = {1u, 2u, 3u};
static const embed_u8 g_own[2][IDEMIP_UDP_PCB_ADDR_BYTES] = {{192u, 0u, 2u, 1u},
                                                             {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x01u}};
static embed_u8 g_version;
static embed_u8 g_buf[4096];
static embed_u16 g_from;
static embed_u16 g_to;

static UdpOutIo *io(void)
{
    return IDEMIP_UDP_OUT_IO(work);
}

static const DispatchIo *in(void)
{
    return IDEMIP_DISPATCH_IO(dispatch_mem);
}

static const embed_u8 *own(void)
{
    return g_own[(g_version == 6u) ? 1u : 0u];
}

static embed_word ip_header(void)
{
    return (g_version == 6u) ? (embed_word)IDEMIP_IPV6_HDR_LEN : (embed_word)IDEMIP_IPV4_HDR_LEN;
}

static embed_u32 ctr(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

static embed_u16 opened(embed_u16 port, embed_bool lite)
{
    static const embed_u8 any[IDEMIP_UDP_PCB_ADDR_BYTES] = {0u};
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args = (UdpPcbOpenArgs){.ip_version = g_version, .lite = lite};
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    const embed_u16 pcb = up->index;
    if (port != 0u)
    {
        up->bind_args = (UdpPcbAddrArgs){.ip = any, .index = pcb, .port = port};
        UdpPcb.bind(udp_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    }
    return pcb;
}

static void netif_up(void)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac, .mtu = 1500u};
    Netif.bind(netif_mem);
    ni->if_args = (NetifIfArgs){.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP)};
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
#if IDEMIP_ENABLE_IPV4
    // Explicit cast narrows the read to its width.
    ni->addr4_args = (NetifAddr4Args){
        .addr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_own[0], .width = MMGR_ENDIAN_32),
        .netmask = 0xFFFFFF00u};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
#endif
#if IDEMIP_ENABLE_IPV6
    ni->addr6_args = (NetifAddr6Args){.addr = g_own[1],
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = IDEMIP_NETIF_ADDR6_PREFERRED};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
#endif
}

static void send_path_up(void)
{
    static embed_u8 *vlan_mem;
    LoopifIo *const loop = IDEMIP_LOOPIF_IO(loopif_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(out_mem);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    Vlan.clear(vlan_mem);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(dispatch_mem);
    loop->bind_args = (LoopifBindArgs){.mtu = 1500u};
    Output.clear(out_mem);
    Dispatch.clear(dispatch_mem);
    out->bind_args = (OutputBindArgs){.stats = stats_mem, .netif = netif_mem, .loopif = loopif_mem};
    di->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                       .netif = netif_mem,
                                       .loopif = loopif_mem,
                                       .vlan = vlan_mem,
                                       .udp.pcb = udp_mem,
                                       .udp.lite = lite_mem};
#if IDEMIP_ENABLE_IPV4
    static embed_u8 *arp_mem;
    static embed_u8 *addr4_mem;
    idemip_test_borrow(&arp_mem, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&addr4_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    ArpTable.clear(arp_mem);
    Ip4Addr.clear(addr4_mem);
    loop->bind_args.addr4 = 0x7F000001u;
    out->bind_args.arp = arp_mem;
    out->bind_args.ip4_addr = addr4_mem;
    di->bind_args.arp = arp_mem;
    di->bind_args.ip4_addr = addr4_mem;
#if IDEMIP_ENABLE_IP4_IDENT
    static embed_u8 *ident4_mem;
    idemip_test_borrow(&ident4_mem, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(ident4_mem)->key = g_key;
    IDEMIP_IP4_IDENT_IO(ident4_mem)->now_ms = NOW;
    Ip4Ident.clear(ident4_mem);
    out->bind_args.ip4_ident = ident4_mem;
#endif
#endif
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 loop6[IDEMIP_IP6_ADDR_LEN] = {[15] = 1u};
    static embed_u8 *select_mem;
    static embed_u8 *flow_mem;
    static embed_u8 *addr6_mem;
    idemip_test_borrow(&select_mem, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&flow_mem, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&addr6_mem, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    Ip6Select.clear(select_mem);
    Ip6Addr.clear(addr6_mem);
    Flow6.clear(flow_mem);
    IDEMIP_FLOW6_IO(flow_mem)->seed_args.key = g_key;
    Flow6.seed(flow_mem);
    loop->bind_args.addr6 = loop6;
    out->bind_args.ip6_select = select_mem;
    out->bind_args.flow6 = flow_mem;
    di->bind_args.ip6_addr = addr6_mem;
#if IDEMIP_ENABLE_IP6_IDENT
    static embed_u8 *ident6_mem;
    idemip_test_borrow(&ident6_mem, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
    Ip6Ident.clear(ident6_mem);
    IDEMIP_IP6_IDENT_IO(ident6_mem)->key = g_key;
    Ip6Ident.seed(ident6_mem);
    out->bind_args.ip6_ident = ident6_mem;
#endif
#endif
    Loopif.clear(loopif_mem);
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, loop->status);
    Output.bind(out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
}

// The host with its two bindings, over one version of IP.
static void host_up(embed_u8 version)
{
    g_version = version;
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_udp_out);
    idemip_test_borrow(&out_mem, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&loopif_mem, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&udp_mem, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    idemip_test_borrow(&lite_mem, IDEMIP_UDPLITE_BORROW, idemip_owner_udplite);
    idemip_test_borrow(&dispatch_mem, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = CANARY, .bytes = WORK_BYTES);
    Stats.clear(stats_mem);
    Netif.clear(netif_mem);
    UdpPcb.clear(udp_mem);
    UdpLite.clear(lite_mem);
    netif_up();
    send_path_up();
    UdpOut.clear(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->bind_args = (UdpOutBindArgs){.output = out_mem, .udp_pcb = udp_mem, .udplite = lite_mem};
#if IDEMIP_ENABLE_UDP_OPTIONS
    io()->bind_args.key = g_key;
#endif
    UdpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->now_ms = NOW;
    g_from = opened(FROM, EMBED_FALSE);
    g_to = opened(TO, EMBED_FALSE);
#if IDEMIP_ENABLE_UDP_OPTIONS
    idemip_test_borrow(&reass_mem, IDEMIP_UDP_REASS_BORROW, idemip_owner_udp_reass);
    UdpReass.clear(reass_mem);
    IDEMIP_UDP_PCB_IO(udp_mem)->option_args = (UdpPcbOptionArgs){.reass = reass_mem, .index = g_to};
    UdpPcb.set_options(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(udp_mem)->status);
#endif
}

static void check_canary(void)
{
    for (embed_word i = IDEMIP_UDP_OUT_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_UDP_OUT_BORROW");
    }
}

static void each_version(void (*run)(void))
{
#if IDEMIP_ENABLE_IPV4
    host_up(4u);
    run();
    check_canary();
#endif
#if IDEMIP_ENABLE_IPV6
    host_up(6u);
    run();
    check_canary();
#endif
}

void setUp(void)
{
    // Each case makes its own state.
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// The user data, which is different for each length.
static void fill(embed_u16 len)
{
    for (embed_u16 i = 0u; i < len; i++)
    {
        // Explicit cast narrows to one octet of a pattern
        g_buf[IDEMIP_UDP_HDR_LEN + i] = (embed_u8)((i * 7u) + (i >> 8) + len);
    }
}

static UdpOutSendArgs plain(embed_u16 len)
{
    return (UdpOutSendArgs){
        .buf = g_buf, .dst = own(), .cap = EMBED_SIZEOF(g_buf), .len = len, .pcb = g_from, .port = TO};
}

static IdemIpStatus send(const UdpOutSendArgs *args)
{
    fill(args->len);
    io()->send_args = *args;
    UdpOut.send(work);
    return io()->status;
}

static void refused(const UdpOutSendArgs *args, IdemIpOutputError error)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(args));
    TEST_ASSERT_EQUAL_INT(error, io()->error);
    Loopif.claim(loopif_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_LOOPIF_IO(loopif_mem)->status, "a packet went out");
}

// One frame of the loopback interface into the receive path. False for none.
static embed_u8 g_frame[IDEMIP_ETH_FRAME_MAX];
static embed_bool arrive(void)
{
    const LoopifIo *const loop = IDEMIP_LOOPIF_IO(loopif_mem);
    Loopif.claim(loopif_mem);
    if (loop->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_frame, .src = loop->frame, .bytes = loop->len);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(dispatch_mem);
    di->input_args = (DispatchInputArgs){.frame = g_frame,
                                         .len = loop->len,
                                         .now_ms = NOW,
                                         .netif = loop->index,
                                         .desc = IDEMIP_DISPATCH_DESC_NONE,
                                         .copy = loop->copy};
    Loopif.release(loopif_mem);
    Dispatch.input(dispatch_mem);
    return EMBED_TRUE;
}

// The datagram of @p len octets is at its binding, with the octets that fill put there.
static void received(embed_u16 len)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, in()->drop);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DELIVER, in()->act & IDEMIP_DISPATCH_ACT_DELIVER);
    TEST_ASSERT_EQUAL_UINT16(g_to, in()->pcb);
    TEST_ASSERT_NOT_NULL(in()->udp);
    TEST_ASSERT_EQUAL_UINT16(FROM, idemip_udp_src_port(in()->udp));
    TEST_ASSERT_EQUAL_UINT16(TO, idemip_udp_dst_port(in()->udp));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_HDR_LEN + len, idemip_udp_len(in()->udp));
    if (len != 0u)
    {
        TEST_ASSERT_EQUAL_MEMORY(g_buf + IDEMIP_UDP_HDR_LEN, in()->udp + IDEMIP_UDP_HDR_LEN, len);
    }
}

// --- one datagram --------------------------------------------------------------

static void run_plain(void)
{
    static const embed_u16 lens[] = {0u, 1u, 512u, 1452u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(lens) / EMBED_SIZEOF(lens[0]); i++)
    {
        const UdpOutSendArgs args = plain(lens[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
        TEST_ASSERT_EQUAL_UINT16(1u, io()->packets);
        TEST_ASSERT_TRUE(arrive());
        received(lens[i]);
        TEST_ASSERT_NOT_EQUAL(0u, idemip_udp_cksum(in()->udp));
        TEST_ASSERT_FALSE(arrive());
        TEST_ASSERT_EQUAL_UINT32(i + 1u, ctr(IDEMIP_STAT_UDP_OUT_DATAGRAMS));
    }
    UdpOut.resume(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no datagram waits");
}

static void run_zero_sum(void)
{
    // The data that makes the sum zero is the checksum of the same datagram with zeros as its data.
    io()->send_args = plain(2u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_buf + IDEMIP_UDP_HDR_LEN, .val = 0u, .width = MMGR_ENDIAN_16);
    UdpOut.send(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_TRUE(arrive());
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_buf + IDEMIP_UDP_HDR_LEN, .val = idemip_udp_cksum(in()->udp),
               .width = MMGR_ENDIAN_16);
    UdpOut.send(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_TRUE(arrive());
    received(2u);
    TEST_ASSERT_EQUAL_HEX16(0xFFFFu, idemip_udp_cksum(in()->udp));
}

// RFC 768: "If the computed checksum is zero, it is transmitted as all ones"
//
// RFC 8200 sec 8.1: "an IPv6 node must compute a UDP checksum over the packet and the pseudo-header, and, if that
// computation yields a result of zero, it must be changed to hex FFFF for placement in the UDP header."
//
// RFC 6935 sec 5: "an IPv6 node MUST compute a UDP checksum over the packet and the pseudo-header, and, if that
// computation yields a result of zero, the checksum MUST be changed to hex FFFF for placement in the UDP header"
void test_a_sum_of_zero_goes_as_all_ones(void)
{
    each_version(run_zero_sum);
}

// RFC 1122 sec 4.1.3.4: "A host MUST implement the facility to generate and validate UDP checksums."
void test_a_datagram_goes_from_one_binding_to_another(void)
{
    each_version(run_plain);
}

static void run_connected(void)
{
    UdpOutSendArgs args = plain(9u);
    args.dst = EMBED_NULL;
    args.port = 0u;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->connect_args = (UdpPcbAddrArgs){.ip = own(), .index = g_from, .port = TO};
    UdpPcb.connect(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_TRUE(arrive());
    received(9u);
}

// A send with no destination goes to the one of the connect.
void test_a_connected_binding_has_its_destination(void)
{
    each_version(run_connected);
}

static void run_header(void)
{
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->opt_args =
        (UdpPcbOptArgs){.index = g_from, .tos = 0xB8u, .ttl = 9u, .mcast_ttl = 3u, .mcast_pin = idemip_pin(1u)};
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    UdpOutSendArgs args = plain(4u);
    args.df = EMBED_TRUE;
    OutputIo *const out = IDEMIP_OUTPUT_IO(out_mem);
    out->now_ms = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT32(io()->now_ms, out->now_ms);
    TEST_ASSERT_TRUE(arrive());
    received(4u);
    const embed_u8 *const ip = g_frame + IDEMIP_ETH_HDR_LEN;
#if IDEMIP_ENABLE_IPV4
    if (g_version == 4u)
    {
        // Explicit cast narrows the read to its width.
        static const embed_u8 group[4] = {224u, 0u, 0u, 251u};
        TEST_ASSERT_EQUAL_UINT8(9u, idemip_ip4_ttl(ip));
        TEST_ASSERT_EQUAL_HEX8(0xB8u, idemip_ip4_tos(ip));
        TEST_ASSERT_TRUE(out->send4_args.df);
        TEST_ASSERT_FALSE(out->send4_args.probe);
        TEST_ASSERT_EQUAL_HEX8(0xB8u, out->path4_args.tos);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_OUTPUT_NETIF_ANY, out->path4_args.netif, "the binding has no interface");
        // A datagram with no path has the clock of its call too.
        static const embed_u8 class_e[4] = {240u, 0u, 0u, 1u};
        args.dst = class_e;
        out->now_ms = 0u;
        refused(&args, IDEMIP_OUTPUT_ERR_DESTINATION);
        TEST_ASSERT_EQUAL_UINT32(io()->now_ms, out->now_ms);
        args.dst = group;
        args.no_copy = EMBED_TRUE;
        (void)send(&args);
        TEST_ASSERT_EQUAL_UINT8(1u, out->path4_args.netif);
        up->opt_args.mcast_pin = 0u;
        UdpPcb.set_opts(udp_mem);
        (void)send(&args);
        TEST_ASSERT_EQUAL_HEX32(
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = group, .width = MMGR_ENDIAN_32),
            out->send4_args.dst);
        TEST_ASSERT_EQUAL_UINT8(3u, out->send4_args.ttl);
        TEST_ASSERT_TRUE(out->send4_args.no_copy);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (g_version == 6u)
    {
        static const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [15] = 0xFBu};
        TEST_ASSERT_EQUAL_UINT8(9u, idemip_ip6_hop_limit(ip));
        TEST_ASSERT_EQUAL_HEX8(0xB8u, idemip_ip6_traffic_class(ip));
        TEST_ASSERT_TRUE(out->send6_args.df);
        TEST_ASSERT_FALSE(out->send6_args.probe);
        TEST_ASSERT_FALSE(out->send6_args.no_copy);
        TEST_ASSERT_NULL_MESSAGE(out->path6_args.src, "the binding has no address");
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_OUTPUT_NETIF_ANY, out->path6_args.netif, "the binding has no interface");
        args.dst = group;
        (void)send(&args);
        TEST_ASSERT_EQUAL_UINT8(1u, out->path6_args.netif);
    }
#endif
}

// RFC 1122 sec 4.1.4 has the application set the TTL and the TOS of a datagram, and RFC 1112 sec 6.1 the interface of a
// group.
void test_a_datagram_has_the_options_of_its_binding(void)
{
    each_version(run_header);
}

// --- a zero checksum -------------------------------------------------------------

static void run_no_cksum(void)
{
#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    UdpOutSendArgs args = plain(20u);
    args.no_cksum = EMBED_TRUE;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    up->opt_args = (UdpPcbOptArgs){.index = g_from, .ttl = 64u, .mcast_ttl = 1u, .zero_cksum_tx = EMBED_TRUE};
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    up->opt_args =
        (UdpPcbOptArgs){.index = g_to, .ttl = 64u, .mcast_ttl = 1u, .zero_cksum_rx = (embed_bool)(g_version == 6u)};
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_TRUE(arrive());
    received(20u);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_udp_cksum(in()->udp));
    // The permission is for the port, and each datagram says what it has.
    args.no_cksum = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_TRUE(arrive());
    received(20u);
    TEST_ASSERT_NOT_EQUAL_UINT16(0u, idemip_udp_cksum(in()->udp));
#endif
}

// RFC 6936 sec 4 item 3 has the zero Checksum off until the application permits it for a port.
//
// RFC 8200 sec 8.1: "Any node implementing zero-checksum mode must follow the requirements specified in"
// RFC 6936 sec 4: "IPv6 nodes SHOULD, by default, NOT allow the zero UDP checksum method for transmission."
// RFC 6936 sec 4: "to indicate the set of ports that will be enabled to send datagrams with a zero UDP checksum."
// RFC 6936 sec 4: "to indicate that a particular UDP datagram is required to be sent with a UDP checksum."
void test_a_zero_checksum_needs_the_permission_of_the_binding(void)
{
#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
    each_version(run_no_cksum);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_UDP_ZERO_CKSUM is 0");
#endif
}

// --- UDP-Lite ----------------------------------------------------------------------

static void run_lite(void)
{
    const embed_u16 from = opened(FROM, EMBED_TRUE);
    const embed_u16 to = opened(TO, EMBED_TRUE);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    UdpOutSendArgs args = plain(30u);
    args.pcb = from;
    up->opt_args = (UdpPcbOptArgs){.index = to, .ttl = 64u, .mcast_ttl = 1u, .cksum_len_rx = IDEMIP_UDPLITE_COV_MIN};
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    static const embed_u16 covers[] = {0u, 12u, 200u};
    for (embed_word i = 0u; i < 3u; i++)
    {
        up->opt_args = (UdpPcbOptArgs){.index = from, .ttl = 64u, .mcast_ttl = 1u, .cksum_len_tx = covers[i]};
        UdpPcb.set_opts(udp_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
        TEST_ASSERT_TRUE(arrive());
        TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DELIVER, in()->act);
        TEST_ASSERT_EQUAL_UINT16(to, in()->pcb);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_UDPLITE_PROTO, in()->proto);
        const embed_u8 *const at = in()->frame + in()->payload_off;
        TEST_ASSERT_EQUAL_UINT16(FROM, idemip_udp_src_port(at));
        // A coverage past the end is the one of the whole datagram.
        TEST_ASSERT_EQUAL_UINT16((covers[i] == 200u) ? 0u : covers[i], idemip_udplite_cov(at));
        TEST_ASSERT_EQUAL_MEMORY(g_buf + IDEMIP_UDP_HDR_LEN, at + IDEMIP_UDP_HDR_LEN, 30u);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_UDP_OUT_DATAGRAMS), "UDP-Lite is not UDP");
#if IDEMIP_ENABLE_UDP_OPTIONS
    static const UdpOptions set = {.present = IDEMIP_UDP_HAS_MDS, .mds = 1000u};
    UdpOutSendArgs bad = args;
    bad.options = &set;
    refused(&bad, IDEMIP_OUTPUT_ERR_ARGS);
    bad = args;
    bad.fragment = EMBED_TRUE;
    refused(&bad, IDEMIP_OUTPUT_ERR_ARGS);
    bad = args;
    bad.min_len = 100u;
    refused(&bad, IDEMIP_OUTPUT_ERR_ARGS);
#endif
    UdpOutSendArgs zero = args;
    zero.no_cksum = EMBED_TRUE;
    refused(&zero, IDEMIP_OUTPUT_ERR_ARGS);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = lite_mem, .val = 0, .bytes = IDEMIP_UDPLITE_BORROW);
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS); // the unit of the checksum had no clear
    io()->bind_args.udplite = EMBED_NULL;
    UdpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
}

// RFC 3828 sec 3.1 has the Checksum Coverage of the binding in the header.
void test_a_lite_binding_sends_with_its_coverage(void)
{
    each_version(run_lite);
}

#if IDEMIP_ENABLE_UDP_OPTIONS

// --- the options of RFC 9868 ---------------------------------------------------------

static void run_options(void)
{
    static const UdpOptions set = {
        .present = IDEMIP_UDP_HAS_APC | IDEMIP_UDP_HAS_MDS | IDEMIP_UDP_HAS_RES, .mds = 1400u, .res = 0x01020304u};
    UdpOutSendArgs args = plain(33u);
    args.options = &set;
    args.min_len = 200u;
    args.fragment = EMBED_TRUE; // a datagram that goes in one packet has no FRAG option
    args.max_fragment = 9000u;  // more than the path takes
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT16(1u, io()->packets);
    TEST_ASSERT_TRUE(arrive());
    received(33u);
    TEST_ASSERT_EQUAL_UINT(200u, in()->payload_len);
    TEST_ASSERT_EQUAL_HEX16(set.present, in()->udp_datagram_options.present);
    TEST_ASSERT_FALSE(in()->udp_datagram_options.apc_failed);
    TEST_ASSERT_EQUAL_UINT16(1400u, in()->udp_datagram_options.mds);
    TEST_ASSERT_EQUAL_HEX32(0x01020304u, in()->udp_datagram_options.res);
    TEST_ASSERT_EQUAL_HEX16(0u, in()->udp_fragment_options.present);

    // The options have to be ones that the unit puts there, in the room that the caller has for them.
    static const UdpOptions frag = {.present = IDEMIP_UDP_HAS_FRAG};
    static const UdpOptions experiment = {.present = IDEMIP_UDP_HAS_EXP};
    args.options = &frag;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    args.options = &experiment;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    args.options = &set;
    args.cap = 199u;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
}

// RFC 9868 sec 15 has the send function "indicate the options to be added to the corresponding sent datagram", with "a
// minimum datagram length, such that the options list ends in EOL and additional space is zero-filled as needed".
//
// RFC 9868 sec 11.4: "the FRAG Option SHOULD be avoided unless the original datagram requires fragmentation"
// RFC 9868 sec 11.5: "MDS does not indicate a known path MTU and thus MUST NOT be used to limit transmissions."
void test_a_datagram_goes_with_its_options(void)
{
    each_version(run_options);
    wire_audit_looked(WIRE_UDP_UNSAFE);
    wire_audit_looked(WIRE_UDP_EXPERIMENT);
}

// The octets of user data that make a datagram of @p size octets.
static embed_u16 data_of(embed_u16 size)
{
    // Explicit cast narrows a length that is below 65536
    return (embed_u16)(size - IDEMIP_UDP_HDR_LEN);
}

static embed_u16 least_mrds(void)
{
    return (g_version == 6u) ? IDEMIP_UDP_MRDS_IP6 : IDEMIP_UDP_MRDS_IP4;
}

static embed_u32 g_ident;

// Each frame of the loopback interface, and each part that the send path had no room for.
static unsigned all_arrive(void)
{
    unsigned frames = 0u;
    for (unsigned turn = 0u; turn < 64u; turn++)
    {
        const unsigned before = frames;
        while (arrive())
        {
            const embed_u8 *const udp = g_frame + IDEMIP_ETH_HDR_LEN + ip_header();
            TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_HDR_LEN, idemip_udp_len(udp));
            TEST_ASSERT_EQUAL_UINT8(IDEMIP_UDP_OPT_FRAG, udp[IDEMIP_UDP_HDR_LEN + 2u]);
            // Explicit cast narrows the read to its width.
            g_ident = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = udp + IDEMIP_UDP_HDR_LEN + 6u,
                                            .width = MMGR_ENDIAN_32);
            frames++;
        }
        Output.tick(out_mem);
        if (io()->status == IDEMIP_BUSY)
        {
            UdpOut.resume(work);
        }
        else if (frames == before)
        {
            break;
        }
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(frames, io()->packets);
    return frames;
}

static void run_fragments(void)
{
    const embed_u16 len = data_of(least_mrds());
    UdpOutSendArgs args = plain(len);
    args.fragment = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(2u, all_arrive());
    received(len);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_UDP_OUT_DATAGRAMS));
    const embed_u32 first = g_ident;

    // The options of the datagram and the ones of its fragments. The next Identification is not the one after this.
    static const UdpOptions set = {.present = IDEMIP_UDP_HAS_APC | IDEMIP_UDP_HAS_REQ, .req = 5u};
    static const UdpOptions each = {.present = IDEMIP_UDP_HAS_MDS, .mds = 1300u};
    args = plain(2000u);
    args.fragment = EMBED_TRUE;
    args.options = &set;
    args.fragment_options = &each;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(2u, all_arrive());
    received(2000u);
    TEST_ASSERT_EQUAL_HEX16(set.present, in()->udp_datagram_options.present);
    TEST_ASSERT_FALSE(in()->udp_datagram_options.apc_failed);
    TEST_ASSERT_EQUAL_UINT32(5u, in()->udp_datagram_options.req);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_MDS, in()->udp_fragment_options.present);
    TEST_ASSERT_EQUAL_UINT16(1300u, in()->udp_fragment_options.mds);
    TEST_ASSERT_NOT_EQUAL(first, g_ident);
    TEST_ASSERT_NOT_EQUAL(first + 1u, g_ident);

    // An option that only a datagram or only the unit has is none of a fragment.
    static const UdpOptions apc = {.present = IDEMIP_UDP_HAS_APC};
    args.fragment_options = &apc;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
}

// RFC 9868 sec 11.4: "Endpoints supporting UDP Options MUST be capable of fragmenting and reassembling at least two
// fragments, each of a size that will fit within the standard Ethernet MTU of 1,500 bytes." Each datagram has an
// Identification that "SHOULD be generated in a manner similar to that of the IPv6 Fragment ID".
//
// RFC 9868 sec 11.4: "When FRAG is present, it SHOULD come as early as possible in the UDP Options list."
// RFC 9868 sec 11.4: "When FRAG is present, the UDP user data MUST be empty."
// RFC 9868 sec 11.4: "The Identification field is a 32-bit value that MUST be unique over the expected fragment
// reassembly timeout."
// RFC 9868 sec 11.4: "The Identification field SHOULD be generated in a manner similar to that of the IPv6 Fragment ID
// [RFC8200]."
// RFC 9868 sec 11.4: "UDP fragments MUST NOT overlap."
// RFC 9868 sec 11.4: "UDP Options for the original packet MUST be fully prepared before the rest of the fragmentation
// steps that follow here."
// RFC 9868 sec 11.4: "The UDP checksum of the original packet SHOULD be set to zero because it is never transmitted."
// RFC 9868 sec 11.4: "the OCS value of the original packet SHOULD be zero if each fragment will have a non-zero OCS
// value, as will be the case if each fragment's UDP checksum is non-zero."
void test_a_long_datagram_goes_in_udp_fragments(void)
{
    each_version(run_fragments);
}

static void run_peer_limits(void)
{
    const embed_u16 least = least_mrds();
    UdpOutSendArgs args = plain((embed_u16)(data_of(least) + 1u));
    args.fragment = EMBED_TRUE;
    refused(&args, IDEMIP_OUTPUT_ERR_TOO_BIG); // longer than the least MRDS size
    args.mrds = (embed_u16)(least + 1u);
    refused(&args, IDEMIP_OUTPUT_ERR_TOO_BIG); // three fragments
    args.mrds_segs = 3u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(3u, all_arrive());

    // The fragments of 60 octets take 40 of data, and the last one 38.
    args = plain(78u);
    args.fragment = EMBED_TRUE;
    args.max_fragment = 60u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(2u, all_arrive());
    received(78u);
    args.len = 79u;
    refused(&args, IDEMIP_OUTPUT_ERR_TOO_BIG);
    // One octet stays for the last fragment, which has the RDOS.
    args.len = 39u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_TRUE(arrive());
    received(39u);
    TEST_ASSERT_FALSE(arrive());
    args.max_fragment = 46u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(2u, all_arrive());
    received(39u);
    // RFC 4821 sec 9 has a probe go with no fragment, so the size of one does not bound it.
    args.len = 78u;
    args.probe = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_TRUE(arrive());
    received(78u);
    TEST_ASSERT_FALSE(arrive());
    args.probe = EMBED_FALSE;
    args.len = 39u;
    // A fragment with no octet of data in it is none.
    args.max_fragment = 22u;
    args.mrds_segs = 255u;
    refused(&args, IDEMIP_OUTPUT_ERR_TOO_BIG);
}

// RFC 9868 sec 11.6: "If no MRDS Option has been received, a sender MUST assume that MRDS size is 2,926 bytes for IPv4
// and 2,886 bytes for IPv6 and that MRDS segs is 2, i.e., the minimum values allowed."
//
// RFC 9868 sec 11.6: "a sender MUST assume that MRDS size is 2,926 bytes for IPv4 and 2,886 bytes for IPv6 and that
// MRDS segs is 2"
// RFC 4821 sec 9: "All implementations MUST include a mechanism where applications using connectionless protocols can
// send their own probes."
void test_a_datagram_is_no_longer_than_the_peer_takes(void)
{
    each_version(run_peer_limits);
}

static void run_resume(void)
{
    UdpOutSendArgs args = plain(230u);
    args.fragment = EMBED_TRUE;
    args.max_fragment = 60u;
    args.mrds_segs = 8u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, send(&args));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_LOOPIF_FRAMES, IDEMIP_LOOPIF_IO(loopif_mem)->held);
    TEST_ASSERT_EQUAL_UINT16(io()->packets, IDEMIP_LOOPIF_FRAMES + IDEMIP_OUTPUT_DATAGRAMS);
    UdpOut.resume(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_EQUAL_UINT(6u, all_arrive());
    received(230u);
}

// The loopback interface and the rows of the send path have room for a part of the fragments. The rest goes when they
// have room again.
void test_a_datagram_goes_on_where_the_send_path_was_full(void)
{
    each_version(run_resume);
}

static void run_unkeyed(void)
{
    io()->bind_args.key = EMBED_NULL;
    UdpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    UdpOutSendArgs args = plain(2000u);
    args.fragment = EMBED_TRUE;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    args.len = 100u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
}

// The Identification comes from the key, so a program with no key sends no UDP fragment.
void test_a_sender_with_no_key_sends_no_fragment(void)
{
    each_version(run_unkeyed);
}

#endif // IDEMIP_ENABLE_UDP_OPTIONS

// --- the operands ----------------------------------------------------------------------

static void run_operands(void)
{
    const UdpOutSendArgs good = plain(10u);
    UdpOutSendArgs args = good;
    args.buf = EMBED_NULL;
    io()->send_args = args;
    UdpOut.send(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    args = good;
    args.cap = 17u;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    args = good;
    args.pcb = IDEMIP_UDP_PCBS;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    args = good;
    args.pcb = opened(0u, EMBED_FALSE);
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    args = good;
    args.port = 0u;
    refused(&args, IDEMIP_OUTPUT_ERR_ARGS);
    // The send path has no room for a datagram that is longer than its row, and no route to an address of nobody.
    args = good;
    args.len = 2000u;
    refused(&args, IDEMIP_OUTPUT_ERR_TOO_BIG);
    static const embed_u8 nobody[IDEMIP_UDP_PCB_ADDR_BYTES] = {0u};
    args = good;
    args.dst = nobody;
    refused(&args, IDEMIP_OUTPUT_ERR_DESTINATION);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_OUT_DATAGRAMS));

    // A binding to an address sends from it.
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    args.pcb = opened(0u, EMBED_FALSE);
    up->bind_args = (UdpPcbAddrArgs){.ip = own(), .index = args.pcb, .port = FROM + 2u};
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    args.dst = own();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));

    // A header and data past 16 bits. The unit refuses it before it reads the buffer.
    args.len = 65530u;
    args.cap = (EMBED_WORD_BITS > 16) ? 70000u : 0xFFFFu;
    io()->send_args = args;
    UdpOut.send(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

static void run_group_binding(void)
{
    static const embed_u8 group[2][IDEMIP_UDP_PCB_ADDR_BYTES] = {{224u, 0u, 0u, 251u}, {0xFFu, 0x02u, [15] = 0xFBu}};
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    UdpOutSendArgs args = plain(6u);
    args.pcb = opened(0u, EMBED_FALSE);
    up->bind_args = (UdpPcbAddrArgs){.ip = group[(g_version == 6u) ? 1u : 0u], .index = args.pcb, .port = 4002u};
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_TRUE(arrive());
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DELIVER, in()->act);
    const embed_word source = (g_version == 6u) ? (embed_word)IDEMIP_IP6_OFF_SRC : (embed_word)IDEMIP_IP4_OFF_SRC;
    TEST_ASSERT_EQUAL_MEMORY(own(), g_frame + IDEMIP_ETH_HDR_LEN + source, (g_version == 6u) ? 16u : 4u);
}

// RFC 1122 sec 3.2.1.3 has a group in no Source Address, so a binding to a group sends from an address of the host.
void test_a_binding_to_a_group_sends_from_the_host(void)
{
    each_version(run_group_binding);
}

void test_a_bad_operand_sends_nothing(void)
{
    each_version(run_operands);
}

static void run_unbound(void)
{
    UdpOut.clear(EMBED_NULL);
    UdpOut.bind(EMBED_NULL);
    UdpOut.send(EMBED_NULL);
    UdpOut.resume(EMBED_NULL);
    const UdpOutBindArgs units = io()->bind_args;
    UdpOut.clear(work);
    io()->send_args = plain(10u);
    UdpOut.send(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a send before the bind");
    UdpOut.resume(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->bind_args = units;
    io()->bind_args.output = EMBED_NULL;
    UdpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->bind_args = units;
    io()->bind_args.udp_pcb = EMBED_NULL;
    UdpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_UDP_OUT_BORROW);
    io()->bind_args = units;
    UdpOut.bind(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a bind before the clear");
    io()->send_args = plain(10u);
    UdpOut.send(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a send before the clear");
    UdpOut.resume(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a resume before the clear");
}

void test_a_sender_that_is_not_bound_sends_nothing(void)
{
    each_version(run_unbound);
}
