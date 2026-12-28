// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the ICMP errors of a TCP connection. The first cases give the judge each class of RFC 9293 sec 3.9.2.2
// in each state. The others send whole frames through dispatch, which finds the connection from the quote (MUST-54).
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/tcp/tcp_in.h"

#include "src/arp/arp_table.h"
#include "src/checksum.h"
#include "src/core/dispatch.h"
#include "src/core/output.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/icmp/icmp.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv6.h"
#include "src/nd/nd6.h"
#include "src/pmtu/pmtu4.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_isn.h"
#include "src/tcp/tcp_out.h"
#include "support/borrows.h"
#include <unity.h>

// RFC 5737 sec 3 and RFC 3849 have these addresses for documentation.
#define LOCAL_IP4 0xC0000201u
#define REMOTE_IP4 0xC0000209u
#define ROUTER_IP4 0xC00002FEu
static const embed_u8 g_local_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                          0,    0,    0,    0,    0, 0, 0, 0x01};
static const embed_u8 g_remote_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                           0,    0,    0,    0,    0, 0, 0, 0x09};
static const embed_u8 g_local_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 g_remote_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x09};

#define LOCAL_PORT 5001u
#define REMOTE_PORT 5000u

// The connection of each case has the octets 1000 to 1099 in flight, or its SYN alone at 1000.
#define UNA 1000u
#define NXT 1100u

static embed_u8 *work;
static embed_u8 *stats_mem;
static embed_u8 *netif_mem;
static embed_u8 *vlan_mem;
static embed_u8 *ip4_addr_mem;
static embed_u8 *icmp_in_mem;
static embed_u8 *icmp6_in_mem;
static embed_u8 *tcp_pcb_mem;
static embed_u8 *tcp_in_mem;
static embed_u8 *phy_mem;
static embed_u8 g_frame[256];
static embed_u8 g_out[256];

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

static TcpPcbIo *tcb(void)
{
    return IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
}

static void bind(embed_u8 *pcbs, embed_u8 *input)
{
    io()->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                         .netif = netif_mem,
                                         .vlan = vlan_mem,
                                         .ip4_addr = ip4_addr_mem,
                                         .icmp_in = icmp_in_mem,
                                         .icmp6_in = icmp6_in_mem,
                                         .tcp.pcb = pcbs,
                                         .tcp.in = input};
    Dispatch.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->if_args = (DispatchIfArgs){0};
    Dispatch.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

void setUp(void)
{
    idemip_test_borrow(&work, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&icmp_in_mem, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    idemip_test_borrow(&icmp6_in_mem, IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    idemip_test_borrow(&tcp_pcb_mem, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_in_mem, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
    Ip4Addr.clear(ip4_addr_mem);
    IcmpIn.clear(icmp_in_mem);
    Icmp6In.clear(icmp6_in_mem);
    TcpPcb.clear(tcp_pcb_mem);
    TcpIn.clear(tcp_in_mem);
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
    ni->addr4_args.gw = ROUTER_IP4;
    Netif.set_addr4(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_BROADCAST |
                                  IDEMIP_NETIF_FLAG_ETHARP);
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
    bind(tcp_pcb_mem, tcp_in_mem);
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the judge -----------------------------------------------------------------

static IdemIpTcpIcmpVerdict judge(embed_u8 ip_version, embed_u8 type, embed_u8 code, IdemIpTcpState state,
                                  embed_bool ao, embed_bool hard_aborts)
{
    const TcpIcmpArgs args = {.seq = UNA,
                              .snd_una = UNA,
                              .snd_nxt = NXT,
                              .state = state,
                              .ip_version = ip_version,
                              .type = type,
                              .code = code,
                              .ao = ao,
                              .hard_aborts = hard_aborts};
    return tcp_icmp.judge(&args);
}

// RFC 9293 sec 3.9.2.2 has the soft errors and the hard ones. RFC 5927 sec 5.2 has the hard ones of ICMPv6, and has a
// hard error as soft in a synchronized state. The last column is the verdict with TCP-AO (RFC 5925 sec 7.8).
// RFC 9293 MUST-47 has the report of a soft error, and MUST-56 with SHLD-25 the connection that goes on.
//
// RFC 1122 sec 3.2.2.1: "MUST therefore be interpreted as only a hint, not proof, that the specified destination is
// unreachable"
// RFC 1812 sec 6.2: "ICMP Destination Unreachable codes 11 and 12 are additional soft error conditions. Therefore,
// these message MUST NOT cause TCP to abort a connection."
void test_each_error_has_the_verdict_of_its_class(void)
{
    static const struct
    {
        embed_u8 ip_version;
        embed_u8 type;
        embed_u8 code;
        IdemIpTcpIcmpVerdict opening;
        IdemIpTcpIcmpVerdict open;
        IdemIpTcpIcmpVerdict with_ao;
    } cases[] = {
        {4u, 3u, 0u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 3u, 1u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 3u, 2u, IDEMIP_TCP_ICMP_ABORT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_IGNORED},
        {4u, 3u, 3u, IDEMIP_TCP_ICMP_ABORT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_IGNORED},
        {4u, 3u, 4u, IDEMIP_TCP_ICMP_TOO_BIG, IDEMIP_TCP_ICMP_TOO_BIG, IDEMIP_TCP_ICMP_IGNORED},
        {4u, 3u, 5u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 3u, 11u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 3u, 12u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 3u, 13u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 11u, 0u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 11u, 1u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {4u, 12u, 0u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {6u, 1u, 0u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {6u, 1u, 1u, IDEMIP_TCP_ICMP_ABORT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_IGNORED},
        {6u, 1u, 2u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {6u, 1u, 3u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {6u, 1u, 4u, IDEMIP_TCP_ICMP_ABORT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_IGNORED},
        {6u, 1u, 5u, IDEMIP_TCP_ICMP_ABORT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_IGNORED},
        {6u, 1u, 6u, IDEMIP_TCP_ICMP_ABORT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_IGNORED},
        {6u, 2u, 0u, IDEMIP_TCP_ICMP_TOO_BIG, IDEMIP_TCP_ICMP_TOO_BIG, IDEMIP_TCP_ICMP_TOO_BIG},
        {6u, 3u, 0u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {6u, 4u, 1u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
        {6u, 100u, 0u, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT, IDEMIP_TCP_ICMP_SOFT},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const embed_u8 version = cases[i].ip_version;
        const embed_u8 type = cases[i].type;
        const embed_u8 code = cases[i].code;
        for (int state = IDEMIP_TCP_STATE_SYN_SENT; state <= IDEMIP_TCP_STATE_TIME_WAIT; state++)
        {
            const IdemIpTcpState at = (IdemIpTcpState)state;
            const embed_bool opening = (embed_bool)(at <= IDEMIP_TCP_STATE_SYN_RECEIVED);
            TEST_ASSERT_EQUAL_INT(opening ? cases[i].opening : cases[i].open,
                                  judge(version, type, code, at, EMBED_FALSE, EMBED_FALSE));
            // RFC 5925 sec 7.8 is for a synchronized state alone.
            TEST_ASSERT_EQUAL_INT(opening ? cases[i].opening : cases[i].with_ao,
                                  judge(version, type, code, at, EMBED_TRUE, EMBED_FALSE));
            // With SHLD-26 in every state, an open connection has the verdict of one in SYN-SENT.
            TEST_ASSERT_EQUAL_INT(cases[i].opening, judge(version, type, code, at, EMBED_FALSE, EMBED_TRUE));
        }
    }
}

// RFC 5927 sec 4.1: SND.UNA =< SEG.SEQ < SND.NXT, also where the numbers wrap. A hard error on an opening connection
// shows the test, because it is an abort where the test passes.
//
// RFC 5925 sec 7.8: "A TCP-AO implementation SHOULD implement measures to protect ICMP "packet too big" messages,"
void test_an_error_about_no_octet_in_flight_does_nothing(void)
{
    static const struct
    {
        embed_u32 seq;
        embed_u32 una;
        embed_u32 nxt;
        IdemIpTcpIcmpVerdict verdict;
    } cases[] = {{999u, 1000u, 1100u, IDEMIP_TCP_ICMP_STALE},
                 {1000u, 1000u, 1100u, IDEMIP_TCP_ICMP_ABORT},
                 {1099u, 1000u, 1100u, IDEMIP_TCP_ICMP_ABORT},
                 {1100u, 1000u, 1100u, IDEMIP_TCP_ICMP_STALE},
                 {1000u, 1000u, 1000u, IDEMIP_TCP_ICMP_STALE},
                 {0xFFFFFFEFu, 0xFFFFFFF0u, 0x10u, IDEMIP_TCP_ICMP_STALE},
                 {0xFFFFFFF0u, 0xFFFFFFF0u, 0x10u, IDEMIP_TCP_ICMP_ABORT},
                 {0x0Fu, 0xFFFFFFF0u, 0x10u, IDEMIP_TCP_ICMP_ABORT},
                 {0x10u, 0xFFFFFFF0u, 0x10u, IDEMIP_TCP_ICMP_STALE}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const TcpIcmpArgs args = {.seq = cases[i].seq,
                                  .snd_una = cases[i].una,
                                  .snd_nxt = cases[i].nxt,
                                  .state = IDEMIP_TCP_STATE_SYN_SENT,
                                  .ip_version = 4u,
                                  .type = IDEMIP_ICMP_DEST_UNREACHABLE,
                                  .code = IDEMIP_ICMP_DU_PORT};
        TEST_ASSERT_EQUAL_INT(cases[i].verdict, tcp_icmp.judge(&args));
    }
    // No version but 4 and 6 has an ICMP, so nothing about one ends a connection.
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_SOFT, judge(5u, 3u, 3u, IDEMIP_TCP_STATE_SYN_SENT, EMBED_FALSE, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_STALE, judge(4u, 3u, 3u, IDEMIP_TCP_STATE_CLOSED, EMBED_FALSE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_STALE, judge(4u, 3u, 3u, IDEMIP_TCP_STATE_LISTEN, EMBED_FALSE, EMBED_FALSE));
}

// --- through dispatch ------------------------------------------------------------

// A TCB between the two hosts, with the octets UNA to NXT in flight.
static embed_u16 connection(embed_u8 ip_version, IdemIpTcpState state)
{
    static embed_u8 local4[IDEMIP_TCP_PCB_ADDR_BYTES];
    static embed_u8 remote4[IDEMIP_TCP_PCB_ADDR_BYTES];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local4, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = remote4, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);
    tcb()->open_args.ip_version = ip_version;
    TcpPcb.open(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    const embed_u16 pcb = tcb()->index;
    tcb()->addr.bind =
        (TcpPcbAddrArgs){.index = pcb, .ip = (ip_version == 6u) ? g_local_ip6 : local4, .port = LOCAL_PORT};
    TcpPcb.bind(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    tcb()->addr.connect =
        (TcpPcbAddrArgs){.index = pcb, .ip = (ip_version == 6u) ? g_remote_ip6 : remote4, .port = REMOTE_PORT};
    TcpPcb.connect(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    // sec 3.3.2 draws CLOSED to SYN-SENT, and SYN-SENT to ESTABLISHED.
    for (int next = IDEMIP_TCP_STATE_SYN_SENT; next <= (int)state; next += 2)
    {
        tcb()->pcb_args.index = pcb;
        TcpPcb.load(tcp_pcb_mem);
        tcb()->vars.snd_una = UNA;
        tcb()->vars.snd_nxt = NXT;
        tcb()->state = (IdemIpTcpState)next;
        TcpPcb.store(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    }
    return pcb;
}

static IdemIpTcpState state_of(embed_u16 pcb)
{
    tcb()->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    return tcb()->state;
}

static void put_segment(embed_u8 *seg, embed_u16 remote_port, embed_u32 seq)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = LOCAL_PORT,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = remote_port,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SEQ, .val = seq, .width = MMGR_ENDIAN_32);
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
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io()->drop);
    TEST_ASSERT_TRUE(io()->act & IDEMIP_DISPATCH_ACT_DELIVER);
}

static embed_word put_ip4(embed_word off, embed_u8 proto, embed_u32 src, embed_u32 dst, embed_word len, embed_u16 frag)
{
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(20u + len),
                                    .id = 1u,
                                    .flags_frag = frag,
                                    .ttl = 64u,
                                    .proto = proto,
                                    .src = src,
                                    .dst = dst};
    idemip_ip4_build(g_frame + off, &fields);
    return off + 20u;
}

// An ICMPv4 error from the router, with the internet header of a segment of this host and @p octets of the segment.
static void error4(embed_u8 type, embed_u8 code, embed_u8 proto, embed_u16 frag, embed_u16 remote_port, embed_u32 seq,
                   embed_word octets)
{
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const embed_word len = (embed_word)IDEMIP_ICMP_ERR_HDR_LEN + 20u + octets;
    const embed_word msg = put_ip4(IDEMIP_ETH_OFF_PAYLOAD, IDEMIP_IP4_PROTO_ICMP, ROUTER_IP4, LOCAL_IP4, len, 0u);
    g_frame[msg] = type;
    g_frame[msg + 1u] = code;
    const embed_word seg = put_ip4(msg + IDEMIP_ICMP_OFF_QUOTE, proto, LOCAL_IP4, REMOTE_IP4, 20u, frag);
    put_segment(g_frame + seg, remote_port, seq);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + 2u, .val = idemip_cksum(g_frame + msg, len),
               .width = MMGR_ENDIAN_16);
    input(msg + len);
}

// The same for ICMPv6. With @p frag_units, a Fragment header with that offset stands ahead of the segment.
static void error6(embed_u8 type, embed_u8 code, embed_u8 proto, int frag_units, embed_word octets)
{
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word frag_len = (frag_units >= 0) ? 8u : 0u;
    const embed_word len = (embed_word)((embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + 40u + frag_len + octets);
    const embed_word msg = IDEMIP_ETH_OFF_PAYLOAD + 40u;
    embed_u8 *const outer = g_frame + IDEMIP_ETH_OFF_PAYLOAD;
    outer[0] = 0x60u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = outer + 4u, .val = (embed_u16)len, .width = MMGR_ENDIAN_16);
    outer[6] = IDEMIP_IP6_NH_ICMPV6;
    outer[7] = 64u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = outer + IDEMIP_IP6_OFF_SRC, .at = g_remote_ip6, .size = 16u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = outer + IDEMIP_IP6_OFF_DST, .at = g_local_ip6, .size = 16u);
    g_frame[msg] = type;
    g_frame[msg + 1u] = code;
    embed_u8 *const quoted = g_frame + msg + IDEMIP_ICMP6_ERR_HDR_LEN;
    quoted[0] = 0x60u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = quoted + 4u, .val = (embed_u16)(frag_len + 20u),
               .width = MMGR_ENDIAN_16);
    quoted[6] = (frag_units >= 0) ? (embed_u8)IDEMIP_IP6_NH_FRAGMENT : proto;
    quoted[7] = 64u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = quoted + IDEMIP_IP6_OFF_SRC, .at = g_local_ip6, .size = 16u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = quoted + IDEMIP_IP6_OFF_DST, .at = g_remote_ip6, .size = 16u);
    if (frag_units >= 0)
    {
        quoted[40] = proto;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = quoted + 42u,
                   .val = (embed_u16)(((embed_u32)frag_units << 3) | 1u), .width = MMGR_ENDIAN_16);
    }
    put_segment(quoted + 40u + frag_len, REMOTE_PORT, UNA);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + 2u,
               .val = idemip_icmp6_cksum_compute(g_frame + msg, len, g_remote_ip6, g_local_ip6),
               .width = MMGR_ENDIAN_16);
    input(msg + len);
}

// MUST-54 and SHLD-26: a Port Unreachable about the SYN ends the active OPEN, and the caller hears of it as of a reset.
//
// RFC 1122 sec 3.2.2.1: "The transport layer SHOULD use the information appropriately"
// RFC 1122 sec 3.2.2.1: "A transport protocol that has its own mechanism for notifying the sender that a port is
// unreachable (e.g., TCP, which sends RST segments) MUST nevertheless accept an ICMP Port Unreachable for the same
// purpose."
void test_a_hard_error_ends_an_opening_connection(void)
{
    const embed_u16 pcb = connection(4u, IDEMIP_TCP_STATE_SYN_SENT);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_ABORT, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_UINT16(pcb, io()->pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_ICMP, io()->pcb_kind);
    TEST_ASSERT_TRUE(io()->act & IDEMIP_DISPATCH_ACT_TCP);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_RESET | IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_DELETE,
                            io()->tcp_act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT8(0u, tcb()->find_args.netif);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IDEMIP_TCP_IN_IO(tcp_in_mem)->listener);
    // RFC 4022 sec 3: SYN-SENT to CLOSED is a tcpAttemptFails.
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
}

// RFC 9293 SHLD-26 as written, in a build that sets IDEMIP_TCP_ICMP_HARD_ABORTS: the error ends an open connection, and
// RFC 4022 sec 3 has ESTABLISHED to CLOSED as a tcpEstabResets.
void test_a_hard_error_that_ends_an_open_connection_is_counted(void)
{
    if (IDEMIP_TCP_ICMP_HARD_ABORTS == 0)
    {
        TEST_IGNORE_MESSAGE("this build has a hard error as a soft one in a synchronized state");
    }
    const embed_u16 pcb = connection(4u, IDEMIP_TCP_STATE_ESTABLISHED);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
}

// The same error about an open connection is a soft one, and one with a number that is not in flight does nothing.
void test_a_hard_error_does_not_end_an_open_connection(void)
{
    if (IDEMIP_TCP_ICMP_HARD_ABORTS != 0)
    {
        TEST_IGNORE_MESSAGE("this build has a hard error end every connection");
    }
    const embed_u16 pcb = connection(4u, IDEMIP_TCP_STATE_ESTABLISHED);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_SOFT, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_UINT16(pcb, io()->pcb);
    TEST_ASSERT_FALSE(io()->act & IDEMIP_DISPATCH_ACT_TCP);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb));
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, NXT, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_STALE, io()->tcp_icmp_verdict);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_FRAG_NEEDED, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_TOO_BIG, io()->tcp_icmp_verdict);
}

// A quote that names no segment of a connection: another protocol, a later fragment, a short quote and another port.
void test_a_quote_with_no_connection_has_no_verdict(void)
{
    const embed_u16 pcb = connection(4u, IDEMIP_TCP_STATE_SYN_SENT);
    static const struct
    {
        embed_u8 proto;
        embed_u16 frag;
        embed_u16 port;
        embed_word octets;
    } cases[] = {{IDEMIP_IP4_PROTO_UDP, 0u, REMOTE_PORT, 8u},
                 {IDEMIP_IP4_PROTO_TCP, 1u, REMOTE_PORT, 8u},
                 {IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, 7u},
                 {IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT + 1u, 8u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, cases[i].proto, cases[i].frag, cases[i].port, UNA,
               cases[i].octets);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_NONE, io()->tcp_icmp_verdict);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, state_of(pcb));
    }
    // An Echo Reply quotes nothing.
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const embed_word msg = put_ip4(IDEMIP_ETH_OFF_PAYLOAD, IDEMIP_IP4_PROTO_ICMP, ROUTER_IP4, LOCAL_IP4, 40u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + 2u, .val = idemip_cksum(g_frame + msg, 40u),
               .width = MMGR_ENDIAN_16);
    input(msg + 40u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_NONE, io()->tcp_icmp_verdict);
}

// A path with no TCP has no connection to find.
void test_without_the_tcp_borrows_there_is_no_verdict(void)
{
    const embed_u16 pcb = connection(4u, IDEMIP_TCP_STATE_SYN_SENT);
    bind(EMBED_NULL, tcp_in_mem);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_NONE, io()->tcp_icmp_verdict);
    bind(tcp_pcb_mem, EMBED_NULL);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_NONE, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, state_of(pcb));
}

// RFC 7413 sec 4.1.3.1: "Negative responses include the server not acknowledging the data in the SYN, ICMP error
// messages", and one stops Fast Open on the path. An error about a connection that is open, or about one with no Fast
// Open, says nothing of a SYN.
void test_an_error_stops_fast_open_on_its_path(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN && IDEMIP_ENABLE_TCP_ICMP
    static const struct
    {
        IdemIpTcpState state;
        embed_u16 flags;
        embed_u32 seq;
        embed_bool off;
    } row[] = {{IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_CTL_FASTOPEN, UNA, EMBED_FALSE},
               {IDEMIP_TCP_STATE_SYN_SENT, 0u, UNA, EMBED_FALSE},
               {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_CTL_FASTOPEN, NXT, EMBED_FALSE},
               {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_CTL_FASTOPEN, UNA, EMBED_TRUE}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(row) / EMBED_SIZEOF(row[0]); i++)
    {
        setUp();
        const embed_u16 pcb = connection(4u, row[i].state);
        (void)state_of(pcb);
        tcb()->ctl.flags = row[i].flags;
        TcpPcb.store(tcp_pcb_mem);
        error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_HOST, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, row[i].seq,
               8u);
        embed_u8 local4[IDEMIP_TCP_PCB_ADDR_BYTES] = {0u};
        embed_u8 remote4[IDEMIP_TCP_PCB_ADDR_BYTES] = {0u};
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local4, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = remote4, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);
        tcb()->cookie.args = (TcpPcbFastOpenArgs){.local_ip = local4,
                                                  .remote_ip = remote4,
                                                  .now_ms = io()->input_args.now_ms,
                                                  .remote_port = REMOTE_PORT,
                                                  .ip_version = 4u};
        TcpFastopen.get(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
        TEST_ASSERT_EQUAL_MESSAGE(row[i].off, tcb()->cookie.info.off, "of the path");
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN or IDEMIP_ENABLE_TCP_ICMP is 0");
#endif
}

// sec 3.9.2.2: "This applies to ICMPv6 in addition to IPv4 ICMP." The quote can have extension headers.
void test_an_icmpv6_error_finds_its_connection(void)
{
    const embed_u16 pcb = connection(6u, IDEMIP_TCP_STATE_SYN_SENT);
    error6(IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_ADDR_UNREACH, IDEMIP_IP6_NH_TCP, -1, 7u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_ICMP_NONE, io()->tcp_icmp_verdict, "the quote stops in the segment");
    error6(IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH, IDEMIP_IP6_NH_UDP, -1, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_NONE, io()->tcp_icmp_verdict);
    error6(IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH, IDEMIP_IP6_NH_TCP, 1, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_NONE, io()->tcp_icmp_verdict);
    error6(IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_ADDR_UNREACH, IDEMIP_IP6_NH_TCP, -1, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_SOFT, io()->tcp_icmp_verdict);
    error6(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, IDEMIP_IP6_NH_TCP, -1, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_TOO_BIG, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, state_of(pcb));
    error6(IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH, IDEMIP_IP6_NH_TCP, 0, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_ABORT, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_UINT16(pcb, io()->pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
}

#if IDEMIP_ENABLE_IP_OUTPUT
static embed_u8 *output_mem;

static embed_u16 path_mtu(void)
{
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    out->path4_args = (OutputPath4Args){.dst = REMOTE_IP4, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path4(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    return out->path.mtu;
}
#endif

// RFC 5927 sec 4.1: a Datagram Too Big lowers the path of a connection where the quoted sequence number is in flight,
// and one with another number changes nothing. The remote host is behind the router here.
void test_a_datagram_too_big_in_flight_lowers_the_path(void)
{
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *arp_mem = EMBED_NULL;
    embed_u8 *route_mem = EMBED_NULL;
    embed_u8 *pmtu_mem = EMBED_NULL;
    idemip_test_borrow(&output_mem, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&arp_mem, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&route_mem, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&pmtu_mem, IDEMIP_PMTU4_BORROW, idemip_owner_pmtu4);
    ArpTable.clear(arp_mem);
    Ip4Route.clear(route_mem);
    Pmtu4.clear(pmtu_mem);
    Output.clear(output_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    out->bind_args = (OutputBindArgs){
        .netif = netif_mem, .arp = arp_mem, .ip4_addr = ip4_addr_mem, .ip4_route = route_mem, .pmtu4 = pmtu_mem};
#if IDEMIP_ENABLE_IP4_IDENT
    embed_u8 *ident_mem = EMBED_NULL;
    static const embed_u8 key[64] = {9u};
    idemip_test_borrow(&ident_mem, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(ident_mem)->key = key;
    IDEMIP_IP4_IDENT_IO(ident_mem)->start = 0u;
    Ip4Ident.clear(ident_mem);
    out->bind_args.ip4_ident = ident_mem;
#endif
    Output.bind(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    io()->bind_args.output = output_mem;
    Dispatch.bind(work);
    IDEMIP_NETIF_IO(netif_mem)->addr4_args.netmask = 0xFFFFFFF8u;
    Netif.set_addr4(netif_mem);
    (void)connection(4u, IDEMIP_TCP_STATE_ESTABLISHED);
    TEST_ASSERT_EQUAL_UINT16(1500u, path_mtu());
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_FRAG_NEEDED, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, NXT, 8u);
    TEST_ASSERT_EQUAL_UINT16(1500u, path_mtu());
    // The router gives no MTU, and the quoted length is 40. RFC 1191 sec 5 has no plateau below that, so nothing
    // changes.
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_FRAG_NEEDED, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_UINT16(1500u, path_mtu());
    embed_u8 *const msg = g_frame + IDEMIP_ETH_OFF_PAYLOAD + 20u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 6u, .val = 1006u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u,
               .val = idemip_cksum(msg, (embed_word)IDEMIP_ICMP_ERR_HDR_LEN + 28u), .width = MMGR_ENDIAN_16);
    input((embed_word)IDEMIP_ETH_OFF_PAYLOAD + 20u + IDEMIP_ICMP_ERR_HDR_LEN + 28u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_TOO_BIG, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_UINT16(1006u, path_mtu());
#endif
}

// RFC 8201 sec 5.4: the connection that the message is about takes the new size, and it sends the octets again. RFC
// 5927 sec 4.1 has a message about a sequence number that is not in flight change nothing.
void test_a_packet_too_big_reaches_its_connection(void)
{
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_TCP_ICMP
    static const embed_u8 router[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, [15] = 0x55};
    static const embed_u8 octets[NXT - UNA] = {7u};
    static const embed_u8 key[64] = {4u};
    embed_u8 *nd_mem = EMBED_NULL;
    embed_u8 *select_mem = EMBED_NULL;
    embed_u8 *tcp_out_mem = EMBED_NULL;
    embed_u8 *isn_mem = EMBED_NULL;
    idemip_test_borrow(&output_mem, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&nd_mem, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&select_mem, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&tcp_out_mem, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    idemip_test_borrow(&isn_mem, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    Ip6Select.clear(select_mem);
    Nd6.clear(nd_mem);
    IDEMIP_ND6_IO(nd_mem)->router_args = (Nd6RouterArgs){.addr = router, .lladdr = g_remote_mac, .lifetime_s = 1800u};
    Nd6.router_set(nd_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(nd_mem)->status);
    Output.clear(output_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    out->bind_args = (OutputBindArgs){.netif = netif_mem, .ip6_select = select_mem};
#if IDEMIP_ENABLE_IPV4
    embed_u8 *arp_mem = EMBED_NULL;
    idemip_test_borrow(&arp_mem, IDEMIP_ARP_BORROW, idemip_owner_arp);
    ArpTable.clear(arp_mem);
    out->bind_args.arp = arp_mem;
    out->bind_args.ip4_addr = ip4_addr_mem;
#if IDEMIP_ENABLE_IP4_IDENT
    embed_u8 *ident_mem = EMBED_NULL;
    idemip_test_borrow(&ident_mem, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(ident_mem)->key = key;
    Ip4Ident.clear(ident_mem);
    out->bind_args.ip4_ident = ident_mem;
#endif
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    embed_u8 *ident6_mem = EMBED_NULL;
    idemip_test_borrow(&ident6_mem, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
    Ip6Ident.clear(ident6_mem);
    IDEMIP_IP6_IDENT_IO(ident6_mem)->key = key;
    Ip6Ident.seed(ident6_mem);
    out->bind_args.ip6_ident = ident6_mem;
#endif
    Output.bind(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    out->if_args = (OutputIfArgs){.nd6 = nd_mem, .index = 0u};
    Output.if_bind(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    TcpIsn.reset(isn_mem);
    TcpOut.clear(tcp_out_mem);
    TcpOutIo *const send = IDEMIP_TCP_OUT_IO(tcp_out_mem);
    send->bind_args =
        (TcpOutBindArgs){.netif = netif_mem, .output = output_mem, .tcp_pcb = tcp_pcb_mem, .tcp_isn = isn_mem};
    TcpOut.bind(tcp_out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send->status);
    io()->bind_args.output = output_mem;
    io()->bind_args.tcp.isn = isn_mem;
    io()->bind_args.tcp.out = tcp_out_mem;
    Dispatch.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);

    const embed_u16 pcb = connection(6u, IDEMIP_TCP_STATE_ESTABLISHED);
    (void)state_of(pcb);
    tcb()->vars.snd_nxt = UNA;
    tcb()->vars.snd_wnd = 0x4000u;
    tcb()->ctl.cwnd = 0x4000u;
    tcb()->ctl.mss = 1440u;
    tcb()->ctl.rto = 1000u;
    tcb()->ctl.eff_pmtu = 1500u;
    tcb()->ctl.search_high = 1500u;
    tcb()->ctl.search_low = 1500u;
    tcb()->ctl.pmtu_floor = 1280u;
    TcpPcb.store(tcp_pcb_mem);
    send->run_args = (TcpOutRunArgs){.data = octets, .pcb = pcb, .len = EMBED_SIZEOF(octets)};
    TcpOut.write(tcp_out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send->status);
    (void)state_of(pcb);
    TEST_ASSERT_EQUAL_UINT32(NXT, tcb()->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT16(1500u, tcb()->ctl.eff_pmtu);

    error6(IDEMIP_ICMP6_PACKET_TOO_BIG, 0u, IDEMIP_IP6_NH_TCP, -1, 8u);
    embed_u8 *const msg = g_frame + IDEMIP_ETH_OFF_PAYLOAD + 40u;
    const embed_word len = (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + 40u + 8u;
    const embed_u32 numbers[2] = {NXT, UNA};
    for (unsigned i = 0u; i < 2u; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 4u, .val = 1280u, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_ERR_HDR_LEN + 40u + IDEMIP_TCP_OFF_SEQ,
                   .val = numbers[i], .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u,
                   .val = idemip_icmp6_cksum_compute(msg, len, g_remote_ip6, g_local_ip6), .width = MMGR_ENDIAN_16);
        input((embed_word)IDEMIP_ETH_OFF_PAYLOAD + 40u + len);
        (void)state_of(pcb);
        TEST_ASSERT_EQUAL_UINT16((i == 0u) ? 1500u : 1280u, tcb()->ctl.eff_pmtu);
        TEST_ASSERT_EQUAL_UINT32((i == 0u) ? 0u : NXT, tcb()->ctl.high_rxt);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_IP_OUTPUT or IDEMIP_ENABLE_TCP_ICMP is 0");
#endif
}

#if IDEMIP_ENABLE_TCP_AO
// RFC 5925 sec 7.8: a connection with TCP-AO ignores the hard errors, and one connection can ask for them.
//
// RFC 5925 sec 7.8: "A TCP-AO implementation MUST default to ignore incoming ICMPv4 messages of Type 3 (destination
// unreachable), Codes 2-4"
// RFC 5925 sec 7.8: "A TCP-AO implementation SHOULD allow whether such ICMPs are ignored to be configured on a
// per-connection basis."
// RFC 5925 sec 7.8: "An implementation SHOULD allow ignored ICMPs to be logged."
void test_a_connection_with_tcp_ao_ignores_a_hard_error(void)
{
    const embed_u16 pcb = connection(4u, IDEMIP_TCP_STATE_ESTABLISHED);
    (void)state_of(pcb);
    tcb()->ctl.ao.on = EMBED_TRUE;
    TcpPcb.store(tcp_pcb_mem);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_FRAG_NEEDED, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_IGNORED, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_UINT16(pcb, io()->pcb);
    (void)state_of(pcb);
    tcb()->ctl.ao.take_icmp = EMBED_TRUE;
    TcpPcb.store(tcp_pcb_mem);
    error4(IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_FRAG_NEEDED, IDEMIP_IP4_PROTO_TCP, 0u, REMOTE_PORT, UNA, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_TOO_BIG, io()->tcp_icmp_verdict);
}
#endif
