// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the source route options of RFC 791 sec 3.1. The first half has the table alone, and carries a datagram
// through gateways and back. The second half sends whole frames through dispatch, for the connections of RFC 9293 sec
// 3.9.2.1, the Echo Reply of RFC 1122 sec 3.2.2.6 and the refusal of its sec 3.3.5.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/checksum.h"
#include "src/core/dispatch.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ip4_forward_options.h"
#include "src/ip/ip4_source_route.h"
#include "src/ip/ipv4.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"
#include "support/borrows.h"
#include <unity.h>

// RFC 5737 sec 3 has these addresses for documentation.
#define LOCAL_IP4 0xC0000201u
#define REMOTE_IP4 0xCB007109u
#define HOP(n) (0xC6336400u + (embed_u32)(n))
#define LISTEN_PORT 5001u
#define SHUT_PORT 5002u
#define PEER_PORT 40000u
#define PEER_ISS 1000u
#define WND 4096u

static const embed_u8 g_any[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
static const embed_u8 g_local_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 g_remote_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x09};
static const embed_u8 g_isn_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x5Au};

static embed_u8 *work;
static embed_u8 *stats_mem;
static embed_u8 *netif_mem;
static embed_u8 *vlan_mem;
static embed_u8 *ip4_addr_mem;
static embed_u8 *icmp_in_mem;
static embed_u8 *tcp_pcb_mem;
static embed_u8 *tcp_in_mem;
static embed_u8 *tcp_isn_mem;
static embed_u8 *phy_mem;
static embed_u8 g_frame[256];
static embed_u8 g_out[256];
static embed_u8 g_options[40];
static embed_word g_options_len;

static DispatchIo *io(void)
{
    return IDEMIP_DISPATCH_IO(work);
}

static TcpPcbIo *tcb(void)
{
    return IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
}

static embed_u32 ctr(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_STATS_IO(stats_mem)->status);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

void setUp(void)
{
    idemip_test_borrow(&work, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&icmp_in_mem, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    idemip_test_borrow(&tcp_pcb_mem, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_in_mem, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&tcp_isn_mem, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
    Ip4Addr.clear(ip4_addr_mem);
    IcmpIn.clear(icmp_in_mem);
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
                                  IDEMIP_NETIF_FLAG_ETHARP);
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    Dispatch.clear(work);
    io()->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                         .netif = netif_mem,
                                         .vlan = vlan_mem,
                                         .ip4_addr = ip4_addr_mem,
                                         .icmp_in = icmp_in_mem,
                                         .tcp_pcb = tcp_pcb_mem,
                                         .tcp_in = tcp_in_mem,
                                         .tcp_isn = tcp_isn_mem};
    Dispatch.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->if_args = (DispatchIfArgs){0};
    Dispatch.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    tcb()->listen_args =
        (TcpPcbListenArgs){.ip = g_any, .port = LISTEN_PORT, .backlog = 4u, .ip_version = 4u, .rcv_wnd = WND};
    TcpPcb.listen(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    g_options_len = 0u;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the table ---------------------------------------------------------------

// One source route option in the option area, with End of Option List behind it.
static void put_option(embed_u8 type, embed_u8 len, embed_u8 ptr, const embed_u32 *hops, embed_word count)
{
    mmgr_buf_zero(g_options, EMBED_SIZEOF(g_options));
    g_options[0] = type;
    g_options[1] = len;
    g_options[2] = ptr;
    for (embed_word i = 0u; i < count; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_options + 3u + (4u * i), .val = hops[i],
                   .width = MMGR_ENDIAN_32);
    }
    g_options_len = (embed_word)(((3u + (4u * count)) + 3u) & ~3u);
}

// A route of @p count hops that ended here.
static void put_record(embed_u8 type, const embed_u32 *hops, embed_word count)
{
    put_option(type, (embed_u8)(3u + (4u * count)), (embed_u8)(4u + (4u * count)), hops, count);
}

// A header with the options of the case at @p at, and the offset of its payload.
static embed_word put_header(embed_word at, embed_u8 proto, embed_u32 src, embed_u32 dst, embed_word len,
                             embed_u16 flags_frag)
{
    embed_u8 *const hdr = g_frame + at;
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(20u + g_options_len + len),
                                    .id = 1u,
                                    .flags_frag = flags_frag,
                                    .ttl = 64u,
                                    .proto = proto,
                                    .src = src,
                                    .dst = dst};
    idemip_ip4_build(hdr, &fields);
    for (embed_word i = 0u; i < g_options_len; i++)
    {
        hdr[20u + i] = g_options[i];
    }
    idemip_ip4_set_ver_ihl(hdr, (embed_u8)((20u + g_options_len) >> 2));
    idemip_ip4_recksum(hdr);
    return (embed_word)(at + 20u + g_options_len);
}

// The octet that a Parameter Problem about the last header points at.
static embed_u8 g_problem;

static IdemIpIp4RouteKind read_route(Ip4SourceRoute *route)
{
    (void)put_header(0u, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(g_frame, EMBED_SIZEOF(g_frame)));
    route->count = 0xFFu;
    g_problem = 0u;
    const Ip4RouteReadArgs args = {.hdr = g_frame, .return_route = route, .problem = &g_problem};
    const IdemIpIp4RouteKind kind = ip4_source_route.read(&args);
    TEST_ASSERT_EQUAL_MESSAGE(kind == IDEMIP_IP4_ROUTE_BAD, g_problem != 0u, "a bad route alone has a pointer");
    if (kind != IDEMIP_IP4_ROUTE_COMPLETE)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, route->count, "a route that did not end here gives no return route");
    }
    return kind;
}

static void expect_route(const Ip4SourceRoute *route, const embed_u32 *hops, embed_word count, embed_bool strict)
{
    TEST_ASSERT_EQUAL_UINT(count, route->count);
    TEST_ASSERT_EQUAL_INT(strict, route->strict);
    if (count != 0u)
    {
        TEST_ASSERT_EQUAL_HEX32_ARRAY(hops, route->hop, count);
    }
}

// RFC 1122 sec 3.2.1.8 (c): "the datagram received at D will contain the option: {G1, G2, ... Gn >>}", and the
// "recorded route will be reversed".
//
// RFC 791 sec 3.1: "(though it is in the reverse of the order it must be in to be used as a source route)"
void test_a_route_that_ended_here_is_reversed(void)
{
    static const embed_u32 record[] = {HOP(1), HOP(2), HOP(3)};
    static const embed_u32 back[] = {HOP(3), HOP(2), HOP(1)};
    Ip4SourceRoute route;
    put_record(IDEMIP_IP4_OPT_LSRR, record, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
    expect_route(&route, back, 3u, EMBED_FALSE);
    put_record(IDEMIP_IP4_OPT_SSRR, record, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
    expect_route(&route, back, 3u, EMBED_TRUE);
}

// RFC 1122 sec 3.2.1.8 (c), for a source that sent form (B): the record starts with the source. The return route "MUST
// be correctly formed even if the recorded route included the source host".
//
// RFC 1812 sec 4.2.2.1: "it MUST be correctly formed even if it is being created by reversing a recorded route that
// erroneously includes the source host"
void test_the_source_host_is_not_a_hop_of_the_return_route(void)
{
    static const embed_u32 record[] = {REMOTE_IP4, HOP(1), HOP(2)};
    static const embed_u32 back[] = {HOP(2), HOP(1)};
    Ip4SourceRoute route;
    put_record(IDEMIP_IP4_OPT_LSRR, record, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
    expect_route(&route, back, 2u, EMBED_FALSE);
    put_record(IDEMIP_IP4_OPT_LSRR, record, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
    expect_route(&route, EMBED_NULL, 0u, EMBED_FALSE);
}

// An option with no route data is a route that ended, with no gateway in it.
void test_a_route_with_no_address_ended_here(void)
{
    Ip4SourceRoute route;
    put_record(IDEMIP_IP4_OPT_LSRR, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
    expect_route(&route, EMBED_NULL, 0u, EMBED_FALSE);
}

// The option area of 40 octets holds nine addresses.
void test_the_longest_route_fits(void)
{
    embed_u32 record[9];
    embed_u32 back[9];
    for (embed_u32 i = 0u; i < 9u; i++)
    {
        record[i] = HOP(1u + i);
        back[8u - i] = record[i];
    }
    Ip4SourceRoute route;
    put_record(IDEMIP_IP4_OPT_LSRR, record, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
    expect_route(&route, back, 9u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT(40u, ip4_source_route.len(&route));
}

// A pointer inside the option names the next address, so the datagram is not at its destination.
void test_a_route_that_goes_on_is_not_complete(void)
{
    static const embed_u32 record[] = {HOP(1), HOP(2)};
    Ip4SourceRoute route;
    put_option(IDEMIP_IP4_OPT_LSRR, 11u, 4u, record, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_INCOMPLETE, read_route(&route));
    put_option(IDEMIP_IP4_OPT_SSRR, 11u, 8u, record, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_INCOMPLETE, read_route(&route));
}

// The route of an error message about the header of g_frame.
static Ip4SourceRoute route_back(embed_u8 pointer)
{
    (void)put_header(0u, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 0u);
    Ip4SourceRoute route;
    ip4_source_route.back(g_frame, pointer, &route);
    return route;
}

// RFC 1812 sec 4.3.2.6: "the ICMP error message SHOULD also contain a source route option of the same type (strict or
// loose), created by reversing the portion before the pointer of the route recorded in the source route option of the
// original packet".
void test_an_error_goes_back_by_the_part_that_was_used(void)
{
    static const embed_u32 record[] = {HOP(1), HOP(2), HOP(3)};
    static const embed_u32 back[] = {HOP(2), HOP(1)};
    Ip4SourceRoute route = route_back(0u);
    expect_route(&route, EMBED_NULL, 0u, EMBED_FALSE);
    put_option(IDEMIP_IP4_OPT_SSRR, 15u, 12u, record, 3u);
    route = route_back(0u);
    expect_route(&route, back, 2u, EMBED_TRUE);
    put_option(IDEMIP_IP4_OPT_LSRR, 15u, 4u, record, 3u);
    route = route_back(0u);
    expect_route(&route, EMBED_NULL, 0u, EMBED_FALSE);
    // A route that ended here is the return route.
    static const embed_u32 whole[] = {HOP(3), HOP(2), HOP(1)};
    put_record(IDEMIP_IP4_OPT_LSRR, record, 3u);
    route = route_back(0u);
    expect_route(&route, whole, 3u, EMBED_FALSE);
}

// RFC 1812 sec 4.3.2.6 leaves the route out where the message is "an ICMP Parameter Problem complaining about a source
// route option in the original packet". Octet 16 is the Destination Address, which sec 5.2.2 has for a strict route.
void test_an_error_about_the_route_does_not_go_by_it(void)
{
    static const embed_u32 record[] = {HOP(1), HOP(2)};
    static const struct
    {
        embed_u8 pointer;
        embed_u8 count;
    } rows[] = {{0u, 1u}, {8u, 1u}, {16u, 0u}, {19u, 1u}, {20u, 0u}, {30u, 0u}, {31u, 1u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); i++)
    {
        put_option(IDEMIP_IP4_OPT_SSRR, 11u, 8u, record, 2u);
        TEST_ASSERT_EQUAL_UINT8(rows[i].count, route_back(rows[i].pointer).count);
    }
    // No datagram goes by a route that is not well formed, or by an address that is no host.
    put_option(IDEMIP_IP4_OPT_LSRR, 11u, 3u, record, 2u);
    TEST_ASSERT_EQUAL_UINT8(0u, route_back(0u).count);
    static const embed_u32 group[] = {0xE0000005u, HOP(2)};
    put_option(IDEMIP_IP4_OPT_LSRR, 11u, 8u, group, 2u);
    TEST_ASSERT_EQUAL_UINT8(0u, route_back(0u).count);
}

// RFC 6274 sec 3.13.2.3 has the length at 3 + n * 4, the pointer at 4 or more, and the pointer a multiple of 4. The
// Pointer of RFC 792 names the octet with the fault, which is the length where the length is bad.
void test_an_option_that_is_not_well_formed_is_bad(void)
{
    static const embed_u32 record[] = {HOP(1), HOP(2)};
    static const embed_u8 shapes[][2] = {{10u, 12u}, {8u, 12u}, {4u, 8u}, {2u, 4u}, {11u, 0u}, {11u, 3u}, {11u, 13u}};
    Ip4SourceRoute route;
    for (embed_word i = 0u; i < EMBED_SIZEOF(shapes) / EMBED_SIZEOF(shapes[0]); i++)
    {
        put_option(IDEMIP_IP4_OPT_LSRR, shapes[i][0], shapes[i][1], record, 2u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_BAD, read_route(&route));
        TEST_ASSERT_EQUAL_UINT8((shapes[i][0] == 11u) ? 22u : 21u, g_problem);
    }
}

// RFC 6274 sec 3.13.2.3: "if a packet contains more than one LSRR option, it should be dropped", and the same for one
// of each type.
void test_two_source_routes_are_bad(void)
{
    static const embed_u8 types[] = {IDEMIP_IP4_OPT_LSRR, IDEMIP_IP4_OPT_SSRR};
    Ip4SourceRoute route;
    for (embed_word first = 0u; first < 2u; first++)
    {
        for (embed_word second = 0u; second < 2u; second++)
        {
            static const embed_u32 record[] = {HOP(1)};
            put_record(types[first], record, 1u);
            g_options[7] = IDEMIP_IP4_OPT_NOP;
            g_options[8] = types[second];
            g_options[9] = 7u;
            g_options[10] = 8u;
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_options + 11u, .val = HOP(2), .width = MMGR_ENDIAN_32);
            g_options_len = 16u;
            TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_BAD, read_route(&route));
            TEST_ASSERT_EQUAL_UINT8_MESSAGE(28u, g_problem, "the second option is the fault");
        }
    }
}

// Each address of a return route gets the datagram in turn, so one that names no host is refused. A broadcast address
// would give one reply to each host of a network.
void test_a_route_through_an_address_that_names_no_host_is_bad(void)
{
    static const embed_u32 bad[] = {0u, 0x00000009u, 0x7F000001u, 0xE0000001u, 0xF0000001u, 0xFFFFFFFFu};
    Ip4SourceRoute route;
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        const embed_u32 record[] = {HOP(1), bad[i], HOP(3)};
        put_record(IDEMIP_IP4_OPT_LSRR, record, 3u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_BAD, read_route(&route));
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(27u, g_problem, "the second address is the fault");
    }
    // RFC 3927 sec 2.1: a link-local address names one host.
    static const embed_u32 link_local[] = {0xA9FE0101u};
    put_record(IDEMIP_IP4_OPT_LSRR, link_local, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
}

// The walk steps over the options that it does not know, and ends at End of Option List, at a length that is not
// possible, and at the end of the header. RFC 9293 sec 3.9.2 MUST-50 has TCP ignore the options that it does not know.
void test_the_walk_over_the_other_options(void)
{
    static const embed_u32 record[] = {HOP(1)};
    Ip4SourceRoute route;
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_NONE, read_route(&route));

    // RFC 2113 sec 2.1 Router Alert, one No Operation, and then the route.
    static const embed_u8 before[] = {IDEMIP_IP4_OPT_RA, 4u, 0u, 0u, IDEMIP_IP4_OPT_NOP, IDEMIP_IP4_OPT_LSRR, 7u, 8u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(before); i++)
    {
        g_options[i] = before[i];
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_options + 8u, .val = HOP(1), .width = MMGR_ENDIAN_32);
    g_options_len = 12u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, read_route(&route));
    expect_route(&route, record, 1u, EMBED_FALSE);

    g_options[4] = IDEMIP_IP4_OPT_EOL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_NONE, read_route(&route));
    g_options[4] = IDEMIP_IP4_OPT_NOP;
    g_options[1] = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_NONE, read_route(&route));
    g_options[1] = 13u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_NONE, read_route(&route));

    // An option-type octet in the last octet of the header has no length.
    static const embed_u8 last[] = {IDEMIP_IP4_OPT_NOP, IDEMIP_IP4_OPT_NOP, IDEMIP_IP4_OPT_NOP, IDEMIP_IP4_OPT_LSRR};
    for (embed_word i = 0u; i < EMBED_SIZEOF(last); i++)
    {
        g_options[i] = last[i];
    }
    g_options_len = 4u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_NONE, read_route(&route));
}

static embed_word write_route(const Ip4SourceRoute *route, embed_u32 src, embed_u32 dst, embed_u16 total_len)
{
    const IdemIpIp4Fields fields = {
        .total_len = total_len, .id = 1u, .ttl = 64u, .proto = IDEMIP_IP4_PROTO_UDP, .src = src, .dst = dst};
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_ip4_build(g_frame, &fields);
    const Ip4RouteWriteArgs args = {.hdr = g_frame, .route = route};
    return ip4_source_route.write(&args);
}

// RFC 1122 sec 3.2.1.8 (c), form (A): the datagram goes to G1, and the option has G2 and then the destination.
void test_a_route_goes_out_in_the_correct_form(void)
{
    static const embed_u8 option[] = {0x01, 0x83, 0x0B, 0x04, 0xC6, 0x33, 0x64, 0x02, 0xCB, 0x00, 0x71, 0x09};
    Ip4SourceRoute route = {.hop = {HOP(1), HOP(2)}, .count = 2u};
    TEST_ASSERT_EQUAL_UINT(12u, ip4_source_route.len(&route));
    TEST_ASSERT_EQUAL_UINT(12u, write_route(&route, LOCAL_IP4, REMOTE_IP4, 28u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(g_frame, 40u));
    TEST_ASSERT_EQUAL_HEX32(HOP(1), idemip_ip4_dst(g_frame));
    TEST_ASSERT_EQUAL_HEX32(LOCAL_IP4, idemip_ip4_src(g_frame));
    TEST_ASSERT_EQUAL_UINT16(40u, idemip_ip4_total_len(g_frame));
    TEST_ASSERT_EQUAL_UINT(32u, idemip_ip4_hdr_len(g_frame));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, g_frame + 20u, EMBED_SIZEOF(option));
    route.strict = EMBED_TRUE;
    TEST_ASSERT_EQUAL_UINT(12u, write_route(&route, LOCAL_IP4, REMOTE_IP4, 28u));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP4_OPT_SSRR, g_frame[21]);
}

static void expect_no_write(const Ip4SourceRoute *route, embed_u16 total_len)
{
    TEST_ASSERT_EQUAL_UINT(0u, write_route(route, LOCAL_IP4, REMOTE_IP4, total_len));
    TEST_ASSERT_EQUAL_HEX32(REMOTE_IP4, idemip_ip4_dst(g_frame));
    TEST_ASSERT_EQUAL_UINT16(total_len, idemip_ip4_total_len(g_frame));
    TEST_ASSERT_EQUAL_UINT(20u, idemip_ip4_hdr_len(g_frame));
    TEST_ASSERT_TRUE(idemip_ip4_cksum_ok(g_frame));
}

// RFC 1812 sec 4.2.2.1: "A router MUST NOT originate a datagram containing multiple source route options."
void test_a_write_that_cannot_be_right_changes_nothing(void)
{
    Ip4SourceRoute route = {0};
    TEST_ASSERT_EQUAL_UINT(0u, ip4_source_route.len(&route));
    TEST_ASSERT_TRUE(ip4_source_route.valid(&route));
    expect_no_write(&route, 28u);
    route = (Ip4SourceRoute){.hop = {HOP(1), 0xFFFFFFFFu}, .count = 2u};
    expect_no_write(&route, 28u);
    route = (Ip4SourceRoute){.hop = {HOP(1)}, .count = 10u};
    TEST_ASSERT_FALSE(ip4_source_route.valid(&route));
    expect_no_write(&route, 28u);
    route = (Ip4SourceRoute){.hop = {HOP(1)}, .count = 1u};
    expect_no_write(&route, 65528u);
    TEST_ASSERT_EQUAL_UINT(8u, write_route(&route, LOCAL_IP4, REMOTE_IP4, 65527u));
    // RFC 1122 sec 3.2.1.8 (c): "An IP header containing more than one Source Route option MUST NOT be sent".
    const Ip4RouteWriteArgs again = {.hdr = g_frame, .route = &route};
    TEST_ASSERT_EQUAL_UINT(0u, ip4_source_route.write(&again));
}

// RFC 791 sec 3.1, at a gateway: "the next address in the source route replaces the address in the destination address
// field, and the recorded route address replaces the source address just used, and pointer is increased by four."
static void gateway(embed_u32 own)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_HEX32(own, idemip_ip4_dst(g_frame));
    embed_u8 *const option = g_frame + 21u;
    TEST_ASSERT_TRUE(option[2] <= option[1]);
    embed_u8 *const slot = option + option[2] - 1u;
    idemip_ip4_set_dst(g_frame,
                       (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = slot, .width = MMGR_ENDIAN_32));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = slot, .val = own, .width = MMGR_ENDIAN_32);
    option[2] = (embed_u8)(option[2] + 4u);
    idemip_ip4_recksum(g_frame);
}

// A datagram goes through one to nine gateways, and its answer comes back through the same ones.
void test_the_answer_takes_the_route_back(void)
{
    for (embed_u8 count = 1u; count <= 9u; count++)
    {
        Ip4SourceRoute there = {.count = count, .strict = (embed_bool)(count & 1u)};
        for (embed_u8 i = 0u; i < count; i++)
        {
            there.hop[i] = HOP(1u + i);
        }
        TEST_ASSERT_NOT_EQUAL(0u, write_route(&there, REMOTE_IP4, LOCAL_IP4, 28u));
        for (embed_u8 i = 0u; i < count; i++)
        {
            // Explicit cast narrows the read to its width.
            TEST_ASSERT_EQUAL_HEX32(LOCAL_IP4, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                     .src = ip4_source_route.destination(g_frame),
                                                                     .width = MMGR_ENDIAN_32));
            gateway(HOP(1u + i));
        }
        // Explicit cast narrows the read to its width.
        TEST_ASSERT_EQUAL_HEX32(LOCAL_IP4, idemip_ip4_dst(g_frame));
        TEST_ASSERT_EQUAL_HEX32(LOCAL_IP4, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                 .src = ip4_source_route.destination(g_frame),
                                                                 .width = MMGR_ENDIAN_32));
        Ip4SourceRoute back;
        const Ip4RouteReadArgs here = {.hdr = g_frame, .return_route = &back, .problem = &g_problem};
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, ip4_source_route.read(&here));

        TEST_ASSERT_NOT_EQUAL(0u, write_route(&back, LOCAL_IP4, REMOTE_IP4, 28u));
        for (embed_u8 i = count; i > 0u; i--)
        {
            gateway(HOP(i));
        }
        TEST_ASSERT_EQUAL_HEX32(REMOTE_IP4, idemip_ip4_dst(g_frame));
        Ip4SourceRoute again;
        const Ip4RouteReadArgs home = {.hdr = g_frame, .return_route = &again, .problem = &g_problem};
        TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_COMPLETE, ip4_source_route.read(&home));
        expect_route(&again, there.hop, count, there.strict);
    }
}

// The quote of an ICMP error can hold a header that some gateway damaged. The Destination Address is what is left then.
void test_the_destination_of_a_header_without_a_good_route(void)
{
    // Explicit cast narrows the read to its width.
    static const embed_u32 record[] = {HOP(1), HOP(2)};
    (void)put_header(0u, IDEMIP_IP4_PROTO_TCP, LOCAL_IP4, REMOTE_IP4, 20u, 0u);
    TEST_ASSERT_EQUAL_HEX32(REMOTE_IP4, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                              .src = ip4_source_route.destination(g_frame),
                                                              .width = MMGR_ENDIAN_32));
    put_option(IDEMIP_IP4_OPT_LSRR, 10u, 4u, record, 2u);
    (void)put_header(0u, IDEMIP_IP4_PROTO_TCP, LOCAL_IP4, REMOTE_IP4, 20u, 0u);
    TEST_ASSERT_EQUAL_HEX32(REMOTE_IP4, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                              .src = ip4_source_route.destination(g_frame),
                                                              .width = MMGR_ENDIAN_32));
}

// --- through dispatch --------------------------------------------------------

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

static embed_word start_frame(void)
{
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    return IDEMIP_ETH_OFF_PAYLOAD;
}

static void segment(embed_u16 port, embed_u32 seq, embed_u32 ack, embed_u8 flags)
{
    const embed_word at =
        put_header(start_frame(), IDEMIP_IP4_PROTO_TCP, REMOTE_IP4, LOCAL_IP4, IDEMIP_TCP_HDR_LEN, 0u);
    embed_u8 *const seg = g_frame + at;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = PEER_PORT,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = port,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SEQ, .val = seq, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_ACK, .val = ack, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(((embed_u16)IDEMIP_TCP_DOFF_MIN << IDEMIP_TCP_DOFF_SHIFT) | flags),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_WINDOW, .val = WND, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, IDEMIP_TCP_HDR_LEN, REMOTE_IP4, LOCAL_IP4),
               .width = MMGR_ENDIAN_16);
    input(at + IDEMIP_TCP_HDR_LEN);
}

#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE

static void expect_tcb_route(embed_u16 pcb, const embed_u32 *hops, embed_word count)
{
    tcb()->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    expect_route(tcb()->info.route, hops, count, EMBED_FALSE);
}

static IdemIpStatus give_route(embed_u16 pcb, const Ip4SourceRoute *route, embed_bool user)
{
    tcb()->route_args = (TcpPcbRouteArgs){.route = route, .index = pcb, .user = user};
    TcpPcb.route(tcp_pcb_mem);
    return tcb()->status;
}

// The SYN of the peer, with the options of the case.
static embed_u16 passive(void)
{
    segment(LISTEN_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io()->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, io()->reply.flags);
    const embed_u16 pcb = io()->pcb;
    // The caller sent the SYN,ACK.
    tcb()->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(tcb()->vars.iss + 1u, tcb()->vars.snd_nxt);
    return pcb;
}

static embed_u32 snd_nxt(embed_u16 pcb)
{
    tcb()->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    return tcb()->vars.snd_nxt;
}

#endif

// RFC 9293 sec 3.9.2.1 MUST-53: "TCP implementations MUST save the return route and use it for all segments sent on
// this connection". SHLD-24: "the later definition SHOULD override the earlier one".
void test_a_passive_connection_answers_along_the_return_route(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 first[] = {HOP(1), HOP(2)};
    static const embed_u32 first_back[] = {HOP(2), HOP(1)};
    static const embed_u32 second[] = {HOP(7)};
    put_record(IDEMIP_IP4_OPT_LSRR, first, 2u);
    const embed_u16 pcb = passive();
    expect_route(&io()->return_route, first_back, 2u, EMBED_FALSE);
    expect_tcb_route(pcb, first_back, 2u);

    // The ACK of the handshake has no route, and the first one stays.
    g_options_len = 0u;
    segment(LISTEN_PORT, PEER_ISS + 1u, snd_nxt(pcb), IDEMIP_TCP_ACK);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->return_route.count);
    expect_tcb_route(pcb, first_back, 2u);

    // The listener goes, and the connection keeps its rule.
    tcb()->listen_args.port = LISTEN_PORT;
    tcb()->pcb_args.index = 0u;
    TcpPcb.unlisten(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    put_record(IDEMIP_IP4_OPT_LSRR, second, 1u);
    segment(LISTEN_PORT, PEER_ISS + 1u, snd_nxt(pcb), IDEMIP_TCP_ACK);
    expect_tcb_route(pcb, second, 1u);
#endif
}

// A route comes with a SYN that has none, on the ACK of the handshake.
void test_the_first_route_can_come_after_the_syn(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 record[] = {HOP(4)};
    const embed_u16 pcb = passive();
    expect_tcb_route(pcb, EMBED_NULL, 0u);
    put_record(IDEMIP_IP4_OPT_LSRR, record, 1u);
    segment(LISTEN_PORT, PEER_ISS + 1u, snd_nxt(pcb), IDEMIP_TCP_ACK);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED);
    expect_tcb_route(pcb, record, 1u);
#endif
}

// A host that sees none of the connection must not turn it to itself. A sequence number that is in the window alone, or
// an ACK that is out of the range of RFC 5961 sec 5.2, moves no route.
void test_a_forged_segment_does_not_move_the_route(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 good[] = {HOP(1)};
    static const embed_u32 forged[] = {HOP(66)};
    put_record(IDEMIP_IP4_OPT_LSRR, good, 1u);
    const embed_u16 pcb = passive();
    segment(LISTEN_PORT, PEER_ISS + 1u, snd_nxt(pcb), IDEMIP_TCP_ACK);
    const embed_u32 ack = snd_nxt(pcb);
    put_record(IDEMIP_IP4_OPT_LSRR, forged, 1u);
    segment(LISTEN_PORT, PEER_ISS + 2u, ack, IDEMIP_TCP_ACK);
    expect_tcb_route(pcb, good, 1u);
    segment(LISTEN_PORT, PEER_ISS, ack, IDEMIP_TCP_ACK);
    expect_tcb_route(pcb, good, 1u);
    segment(LISTEN_PORT, PEER_ISS + 1u, ack + 1u, IDEMIP_TCP_ACK);
    expect_tcb_route(pcb, good, 1u);
    segment(LISTEN_PORT, PEER_ISS + 1u, ack, 0u);
    expect_tcb_route(pcb, good, 1u);
    segment(LISTEN_PORT, PEER_ISS + 1u, ack, IDEMIP_TCP_SYN);
    expect_tcb_route(pcb, good, 1u);
#endif
}

// RFC 9293 sec 3.9.2.1 MUST-51 and MUST-52: the route of the application "MUST take precedence over a source route
// received in a datagram".
void test_the_route_of_the_application_goes_first(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 received[] = {HOP(1)};
    static const embed_u32 chosen[] = {HOP(8), HOP(9)};
    const Ip4SourceRoute route = {.hop = {HOP(8), HOP(9)}, .count = 2u};
    const Ip4SourceRoute none = {0};
    put_record(IDEMIP_IP4_OPT_LSRR, received, 1u);
    const embed_u16 pcb = passive();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give_route(pcb, &route, EMBED_TRUE));
    segment(LISTEN_PORT, PEER_ISS + 1u, snd_nxt(pcb), IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT8(1u, io()->return_route.count);
    expect_tcb_route(pcb, chosen, 2u);
    // The application takes its route away, and the next route of the peer counts again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give_route(pcb, &none, EMBED_TRUE));
    expect_tcb_route(pcb, EMBED_NULL, 0u);
    segment(LISTEN_PORT, PEER_ISS + 1u, snd_nxt(pcb), IDEMIP_TCP_ACK);
    expect_tcb_route(pcb, received, 1u);
#endif
}

#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
static embed_u16 active(embed_u8 ip_version)
{
    tcb()->open_args.ip_version = ip_version;
    TcpPcb.open(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    return tcb()->index;
}
#endif

// MUST-53 is for a connection that is "OPENed passively". An active one has the route of its application or none.
void test_an_active_connection_takes_no_route_of_the_peer(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 chosen[] = {HOP(1)};
    const Ip4SourceRoute route = {.hop = {HOP(1)}, .count = 1u};
    const embed_u16 pcb = active(4u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give_route(pcb, &route, EMBED_FALSE));
    expect_tcb_route(pcb, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, give_route(pcb, &route, EMBED_TRUE));
    expect_tcb_route(pcb, chosen, 1u);
#endif
}

void test_a_route_that_no_connection_can_have_is_refused(void)
{
    TcpPcb.route(EMBED_NULL);
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const Ip4SourceRoute route = {.hop = {HOP(1)}, .count = 1u};
    const Ip4SourceRoute broadcast = {.hop = {0xFFFFFFFFu}, .count = 1u};
    const embed_u16 pcb = active(4u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give_route(pcb, EMBED_NULL, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give_route(pcb, &broadcast, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give_route(IDEMIP_TCP_PCBS, &route, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give_route((embed_u16)(pcb + 1u), &route, EMBED_TRUE));
#if IDEMIP_ENABLE_IPV6
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, give_route(active(6u), &route, EMBED_TRUE));
#endif
#else
    tcb()->status = IDEMIP_OK;
    TcpPcb.route(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, tcb()->status);
#endif
}

// A reset with no connection goes along the return route too, and the caller reads it from the result.
void test_a_reply_with_no_connection_has_the_return_route(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 record[] = {HOP(1), HOP(2)};
    static const embed_u32 back[] = {HOP(2), HOP(1)};
    put_record(IDEMIP_IP4_OPT_SSRR, record, 2u);
    segment(SHUT_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
    TEST_ASSERT_TRUE((io()->reply.flags & IDEMIP_TCP_RST) != 0u);
    expect_route(&io()->return_route, back, 2u, EMBED_TRUE);
    // The next datagram has no route, and gets none of this one.
    g_options_len = 0u;
    segment(SHUT_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->return_route.count);
#endif
}

// RFC 9293 sec 3.9.2 MUST-50: "a TCP implementation MUST ignore options that it does not understand". The options are
// the Router Alert of RFC 2113, the Stream Identifier that RFC 1122 sec 3.2.1.8 (b) has a host ignore, and a type that
// no document has.
void test_a_connection_opens_past_the_options_that_tcp_does_not_know(void)
{
    static const embed_u8 types[] = {IDEMIP_IP4_OPT_RA, 136u, 0x5Eu};
    for (embed_u16 i = 0u; i < EMBED_SIZEOF(types); i++)
    {
        mmgr_buf_zero(g_options, EMBED_SIZEOF(g_options));
        g_options[0] = types[i];
        g_options[1] = 4u;
        g_options_len = 4u;
        segment(SHUT_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
        TEST_ASSERT_TRUE((io()->reply.flags & IDEMIP_TCP_RST) != 0u);
    }
    segment(LISTEN_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io()->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, io()->reply.flags);
}

// @p error is the type of the ICMP error that the drop owes. A build that drops each source route in silence owes none.
static void expect_drop(IdemIpDispatchDrop why, IdemIpStatsCounter id, embed_u32 count, embed_u8 error)
{
    const embed_bool sent = (embed_bool)(error != 0u && IDEMIP_ENABLE_ICMP_ERRORS && IDEMIP_ENABLE_IP4_SOURCE_ROUTE);
    TEST_ASSERT_EQUAL_INT(why, io()->drop);
    TEST_ASSERT_TRUE(io()->act & IDEMIP_DISPATCH_ACT_DROP);
    TEST_ASSERT_FALSE(io()->act & IDEMIP_DISPATCH_ACT_TCP);
    TEST_ASSERT_EQUAL(sent, (io()->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    if (sent)
    {
        TEST_ASSERT_EQUAL_HEX8(error, g_out[0]);
    }
    TEST_ASSERT_EQUAL_UINT16(0u, io()->reply.flags);
    TEST_ASSERT_EQUAL_UINT32(count, ctr(id));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
}

// RFC 1122 sec 3.3.5: a host that does not forward a datagram with an incomplete source route "SHOULD return an ICMP
// Destination Unreachable (code 5, Source Route Failed) message".
void test_a_route_that_goes_on_gets_source_route_failed(void)
{
    static const embed_u32 record[] = {HOP(1)};
    put_option(IDEMIP_IP4_OPT_LSRR, 7u, 4u, record, 1u);
    segment(LISTEN_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
    expect_drop(IDEMIP_DISPATCH_DROP_SOURCE_ROUTE, IDEMIP_STAT_IP4_IN_DISCARDS, 1u, IDEMIP_ICMP_DEST_UNREACHABLE);
#if IDEMIP_ENABLE_ICMP_ERRORS && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP_DU_SRC_ROUTE_FAILED, g_out[1]);
    TEST_ASSERT_EQUAL_HEX32(REMOTE_IP4, IDEMIP_ICMP_IN_IO(icmp_in_mem)->dst);
    TEST_ASSERT_EQUAL_HEX32(LOCAL_IP4, IDEMIP_ICMP_IN_IO(icmp_in_mem)->src);
#endif

    // RFC 1122 sec 3.2.1.8 (c): "the processing of IP options (including a source route) must precede reassembly".
    const embed_word at =
        put_header(start_frame(), IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 16u, IDEMIP_IP4_FLAG_MF);
    input(at + 16u);
    expect_drop(IDEMIP_DISPATCH_DROP_SOURCE_ROUTE, IDEMIP_STAT_IP4_IN_DISCARDS, 2u, IDEMIP_ICMP_DEST_UNREACHABLE);
}

// RFC 1122 sec 3.3.5: the switch of an interface is for a router. A host has no forwarding unit, so it takes no step.
void test_a_host_with_the_switch_drops_the_route(void)
{
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    static const embed_u32 record[] = {LOCAL_IP4, HOP(1)};
    io()->if_args = (DispatchIfArgs){.source_routing = EMBED_TRUE};
    Dispatch.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    put_option(IDEMIP_IP4_OPT_SSRR, 11u, 4u, record, 2u);
    segment(LISTEN_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
    expect_drop(IDEMIP_DISPATCH_DROP_SOURCE_ROUTE, IDEMIP_STAT_IP4_IN_DISCARDS, 1u, IDEMIP_ICMP_DEST_UNREACHABLE);

    // RFC 1122 sec 3.2.2 has no error about a datagram to a broadcast address.
    const embed_word at = put_header(start_frame(), IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, 0xFFFFFFFFu, 16u, 0u);
    input(at + 16u);
    expect_drop(IDEMIP_DISPATCH_DROP_SOURCE_ROUTE, IDEMIP_STAT_IP4_IN_DISCARDS, 2u, 0u);
#else
    TEST_IGNORE_MESSAGE("this build forwards no source route");
#endif
}

// RFC 6274 sec 3.13.2.3 has the datagram dropped with a counter. With the feature off, each route is dropped the same.
void test_a_bad_route_is_dropped(void)
{
    static const embed_u32 record[] = {0xFFFFFFFFu};
    put_record(IDEMIP_IP4_OPT_LSRR, record, 1u);
    segment(LISTEN_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    expect_drop(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_STAT_IP4_IN_HDR_ERRORS, 1u, IDEMIP_ICMP_PARAMETER_PROBLEM);
#else
    expect_drop(IDEMIP_DISPATCH_DROP_SOURCE_ROUTE, IDEMIP_STAT_IP4_IN_DISCARDS, 1u, 0u);
    static const embed_u32 good[] = {HOP(1)};
    put_record(IDEMIP_IP4_OPT_LSRR, good, 1u);
    segment(LISTEN_PORT, PEER_ISS, 0u, IDEMIP_TCP_SYN);
    expect_drop(IDEMIP_DISPATCH_DROP_SOURCE_ROUTE, IDEMIP_STAT_IP4_IN_DISCARDS, 2u, 0u);
#endif
}

// RFC 1122 sec 3.2.2.6: "the return route MUST be reversed and used as a Source Route option for the Echo Reply
// message." The reply and its option share the largest message, and the reply is cut to what is left.
//
// RFC 1812 sec 4.3.3.6: "If a Source Route option is received in an ICMP Echo Request, the return route MUST be
// reversed and used as a Source Route option for the Echo Reply message"
void test_an_echo_reply_has_the_return_route(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 record[] = {HOP(1), HOP(2)};
    static const embed_u32 back[] = {HOP(2), HOP(1)};
    for (int routed = 0; routed < 2; routed++)
    {
        if (routed != 0)
        {
            put_record(IDEMIP_IP4_OPT_LSRR, record, 2u);
        }
        const embed_word at = put_header(start_frame(), IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, 72u, 0u);
        g_frame[at] = IDEMIP_ICMP_ECHO;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + at + 2u, .val = idemip_cksum(g_frame + at, 72u),
                   .width = MMGR_ENDIAN_16);
        io()->input_args = (DispatchInputArgs){.frame = g_frame,
                                               .len = at + 72u,
                                               .out = g_out,
                                               .out_cap = 72u,
                                               .now_ms = 1000u,
                                               .desc = IDEMIP_DISPATCH_DESC_NONE};
        Dispatch.input(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_TRUE(io()->act & IDEMIP_DISPATCH_ACT_SEND);
        TEST_ASSERT_EQUAL_UINT((routed != 0) ? 60u : 72u, io()->out_len);
        TEST_ASSERT_TRUE(idemip_cksum_valid(g_out, io()->out_len));
        expect_route(&io()->return_route, back, (routed != 0) ? 2u : 0u, EMBED_FALSE);
    }
#endif
}

// RFC 1122 sec 3.2.2.6: the options that recorded the way go back in the Echo Reply. Where the interface has the
// switch, the reply leaves their room. The caller then writes the route, the options and the reply into one datagram.
void test_an_echo_reply_has_room_for_the_recorded_options(void)
{
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    for (embed_u32 on = 0u; on < 2u; on++)
    {
        io()->if_args = (DispatchIfArgs){.echo_options = (embed_bool)on};
        Dispatch.if_bind(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        put_option(IDEMIP_IP4_OPT_RR, 7u, 4u, EMBED_NULL, 0u);
        g_options_len = 8u;
        const embed_word at = put_header(start_frame(), IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, 72u, 0u);
        g_frame[at] = IDEMIP_ICMP_ECHO;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + at + 2u, .val = idemip_cksum(g_frame + at, 72u),
                   .width = MMGR_ENDIAN_16);
        io()->input_args = (DispatchInputArgs){.frame = g_frame,
                                               .len = at + 72u,
                                               .out = g_out,
                                               .out_cap = 72u,
                                               .now_ms = 1000u,
                                               .desc = IDEMIP_DISPATCH_DESC_NONE};
        Dispatch.input(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_TRUE(io()->act & IDEMIP_DISPATCH_ACT_SEND);
        TEST_ASSERT_EQUAL_UINT(72u - (8u * on), io()->out_len);
        TEST_ASSERT_EQUAL_UINT(8u, ip4_forward_options.reply_len(g_frame + io()->ip_off));
    }
#else
    TEST_IGNORE_MESSAGE("this build records nothing in an option");
#endif
}

// RFC 9293 sec 3.9.2.2 MUST-54: the error goes "to the connection that created the error". The quoted Destination
// Address is the first gateway, and the connection is with the last address of the route.
void test_an_error_about_a_routed_segment_finds_its_connection(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE && IDEMIP_ENABLE_TCP_ICMP
    const embed_u16 pcb = passive();
    segment(LISTEN_PORT, PEER_ISS + 1u, snd_nxt(pcb), IDEMIP_TCP_ACK);
    tcb()->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    tcb()->vars.snd_nxt += 100u;
    const embed_u32 seq = tcb()->vars.snd_una;
    TcpPcb.store(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);

    const embed_word len = (embed_word)IDEMIP_ICMP_ERR_HDR_LEN + 28u + 8u;
    const embed_word msg = put_header(start_frame(), IDEMIP_IP4_PROTO_ICMP, HOP(1), LOCAL_IP4, len, 0u);
    embed_u8 *const quoted = g_frame + msg + IDEMIP_ICMP_OFF_QUOTE;
    const IdemIpIp4Fields fields = {
        .total_len = 40u, .id = 1u, .ttl = 64u, .proto = IDEMIP_IP4_PROTO_TCP, .src = LOCAL_IP4, .dst = REMOTE_IP4};
    idemip_ip4_build(quoted, &fields);
    const Ip4SourceRoute route = {.hop = {HOP(1)}, .count = 1u};
    const Ip4RouteWriteArgs args = {.hdr = quoted, .route = &route};
    TEST_ASSERT_EQUAL_UINT(8u, ip4_source_route.write(&args));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = quoted + 28u, .val = LISTEN_PORT, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = quoted + 30u, .val = PEER_PORT, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = quoted + 32u, .val = seq, .width = MMGR_ENDIAN_32);
    g_frame[msg] = IDEMIP_ICMP_DEST_UNREACHABLE;
    g_frame[msg + 1u] = IDEMIP_ICMP_DU_SRC_ROUTE_FAILED;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + 2u, .val = idemip_cksum(g_frame + msg, len),
               .width = MMGR_ENDIAN_16);
    input(msg + len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_SOFT, io()->tcp_icmp_verdict);
    TEST_ASSERT_EQUAL_UINT16(pcb, io()->pcb);
#endif
}
