// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A router with two interfaces, as a whole receive path, send path, forwarding unit and tick. The suite puts one frame
// at an interface and runs the tick. It takes no decision of a router.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/phase_step.h"
#include "test/support/router.h"
#include "test/support/wire_audit.h"

#include "src/core/dispatch.h"
#include "src/core/tick.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmp6_in.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmp_in.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ip4_forward_options.h"
#include "src/ip/ip4_reass.h"
#include "src/ip/ip6_addr.h"
#include "src/raw/raw_pcb.h"
#include <unity.h>

static embed_u8 *g_dispatch;
static embed_u8 *g_tick;
static embed_u8 *g_vlan;
static embed_u8 *g_raw;
#if IDEMIP_ENABLE_IPV4
static embed_u8 *g_icmp4;
#endif
#if IDEMIP_ENABLE_IPV6
static embed_u8 *g_icmp6;
static embed_u8 *g_ip6_addr;
#endif
static embed_u8 g_out[2][IDEMIP_ETH_FRAME_MAX];
// RFC 3692 has this protocol for experiments. A socket of this node takes it.
#define OURS 253u
static embed_u32 g_now;
// The result of the last frame. A later phase of the tick calls dispatch again.
static DispatchIo g_last;

static DispatchIo *seen(void)
{
    return IDEMIP_DISPATCH_IO(g_dispatch);
}

// --- the router --------------------------------------------------------------

static void bind_receive_path(embed_bool router)
{
    Dispatch.clear(g_dispatch);
    seen()->bind_args = (DispatchBindArgs){
        .stats = r.stats, .netif = r.netif, .loopif = r.loopif, .vlan = g_vlan, .raw_pcb = g_raw, .output = r.output};
    seen()->bind_args.forward = router ? r.forward : EMBED_NULL;
#if IDEMIP_ENABLE_IPV4
    seen()->bind_args.arp = r.arp;
    seen()->bind_args.ip4_addr = r.ip4_addr;
    seen()->bind_args.icmp_in = g_icmp4;
#endif
#if IDEMIP_ENABLE_IPV6
    seen()->bind_args.ip6_addr = g_ip6_addr;
    seen()->bind_args.icmp6_in = g_icmp6;
    seen()->bind_args.group.mld6 = r.mld6;
#endif
    Dispatch.bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        seen()->if_args = (DispatchIfArgs){.dma = r.dma[i], .index = i};
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
        seen()->if_args.source_routing = EMBED_TRUE;
#endif
        Dispatch.if_bind(g_dispatch);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    }
}

static void bind_tick(embed_u8 *dispatch)
{
    Tick.clear(g_tick);
    TickIo *const ti = IDEMIP_TICK_IO(g_tick);
    ti->bind_args = (TickBindArgs){
        .dispatch = dispatch, .stats = r.stats, .output = r.output, .netif = r.netif, .loopif = r.loopif};
#if IDEMIP_ENABLE_IPV4
    ti->bind_args.arp = r.arp;
#endif
    Tick.bind(g_tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        ti->if_args = (TickIfArgs){.dma = r.dma[i], .out = g_out[i], .out_cap = IDEMIP_ETH_FRAME_MAX, .index = i};
#if IDEMIP_ENABLE_IPV6
        ti->if_args.nd6 = r.nd6[i];
#endif
        Tick.if_bind(g_tick);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    }
}

void setUp(void)
{
    wire_audit_excused = 0u;
    g_now = ROUTER_NOW;
    router_up();
    idemip_test_borrow(&g_dispatch, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&g_tick, IDEMIP_TICK_BORROW, idemip_owner_tick);
    idemip_test_borrow(&g_vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    Vlan.clear(g_vlan);
    idemip_test_borrow(&g_raw, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    RawPcb.clear(g_raw);
#if IDEMIP_ENABLE_IPV4
    IDEMIP_RAW_PCB_IO(g_raw)->open_args.proto = OURS;
    IDEMIP_RAW_PCB_IO(g_raw)->open_args.ip_version = 4u;
    RawPcb.open(g_raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RAW_PCB_IO(g_raw)->status);
#endif
#if IDEMIP_ENABLE_IPV4
    idemip_test_borrow(&g_icmp4, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    IcmpIn.clear(g_icmp4);
#endif
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&g_icmp6, IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    idemip_test_borrow(&g_ip6_addr, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    Icmp6In.clear(g_icmp6);
    Ip6Addr.clear(g_ip6_addr);
#endif
    bind_receive_path(EMBED_TRUE);
    bind_tick(g_dispatch);
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

// --- the link ----------------------------------------------------------------

static void run_tick(void)
{
    TickIo *const ti = IDEMIP_TICK_IO(g_tick);
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = 0x7A5Cu};
    Tick.open(g_tick);
    while (phase_step(g_tick, Tick.drain))
    {
        g_last = *seen();
    }
    while (phase_step(g_tick, Tick.service))
    {
        // The head of the loop has each step.
    }
    seen()->input_args.frame = EMBED_NULL;
    while (phase_step(g_tick, Tick.flush))
    {
        const DispatchInputArgs *const back = &seen()->input_args;
        if (back->frame != EMBED_NULL)
        {
            TEST_ASSERT_EQUAL_UINT32(g_now, back->now_ms);
            TEST_ASSERT_EQUAL_HEX32(0x7A5Cu, back->rand);
            TEST_ASSERT_EQUAL_UINT16(IDEMIP_DISPATCH_DESC_NONE, back->desc);
            TEST_ASSERT_EQUAL_UINT8(IDEMIP_OUTPUT_IO(r.output)->path.netif, back->netif);
            TEST_ASSERT_EQUAL_PTR(g_out[back->netif], back->out);
        }
        seen()->input_args.frame = EMBED_NULL;
    }
}

// The datagram of r_in, @p len octets of it, comes to the router by one interface.
static void arrive(embed_u8 port, const embed_u8 *datagram, embed_word len)
{
    const embed_u16 type = ((datagram[0] >> 4) == 4u) ? IDEMIP_ETHERTYPE_IPV4 : IDEMIP_ETHERTYPE_IPV6;
    embed_u8 *const frame = r_rx_base(port);
    idemip_eth_build(frame, r_mac[port], r_host_mac[port], type);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN, .src = datagram, .bytes = len);
    r_rx_len[port] = IDEMIP_ETH_HDR_LEN + len;
    run_tick();
}

static void went_on(void)
{
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_FORWARD, g_last.act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, g_last.drop);
}

static void went_no_further(IdemIpDispatchDrop why)
{
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, g_last.act);
    TEST_ASSERT_EQUAL_INT(why, g_last.drop);
}

// --- IPv4 --------------------------------------------------------------------

#if IDEMIP_ENABLE_IPV4
// The ICMP message of a logged frame, which this router sent from one of its addresses to the first host.
static const embed_u8 *message4(unsigned index, embed_u8 type, embed_u8 code)
{
    const embed_u8 *const ip = r_sent(index, 0u, r_host_mac[0]);
    const embed_word hdr_len = idemip_ip4_hdr_len(ip);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(r_log_len[index] - IDEMIP_ETH_HDR_LEN)));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_ICMP, idemip_ip4_proto(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, idemip_ip4_ttl(ip));
    TEST_ASSERT_EQUAL_HEX32(R4_OWN0, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(R4_HOST0, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT8(type, ip[hdr_len]);
    TEST_ASSERT_EQUAL_UINT8(code, ip[hdr_len + 1u]);
    return ip + hdr_len;
}
#endif

// RFC 1812 sec 5.2.2: "If it appears that the packet has been truncated, the packet MUST be discarded, the error SHOULD
// be logged, and the router SHOULD respond with an ICMP Parameter Problem message whose pointer points at the IP total
// length field." A header that is not whole or not correct names no sender, and a host is no router.
//
// RFC 1812 sec 5.2.2: "the router SHOULD verify that the packet length reported by the Link Layer is at least as large
// as the IP total length recorded in the packet's IP header."
void test_a_router_answers_a_truncated_datagram(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_ICMP_ERRORS
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_FAR, 0u, 100u);
    arrive(0u, ip, 80u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, g_last.drop);
    const embed_u8 *const msg = message4(0u, IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER);
    TEST_ASSERT_EQUAL_HEX32(
        (embed_u32)IDEMIP_IP4_OFF_TOTAL_LEN << IDEMIP_ICMP_POINTER_SHIFT,
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_MEMORY(ip, msg + 8, 80u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_IPV4_HDR_LEN + 8u + 80u, idemip_ip4_total_len(r_sent(0u, 0u, r_host_mac[0])));
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_TRUNCATED_PKTS));

    arrive(0u, ip, IDEMIP_IPV4_HDR_LEN - 1u);
    ip[IDEMIP_IP4_OFF_TTL]++;
    arrive(0u, ip, 80u);
    ip[IDEMIP_IP4_OFF_TTL]--;
    idemip_ip4_set_ver_ihl(ip, 15u);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 50u);
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    bind_receive_path(EMBED_FALSE);
    arrive(0u, r_datagram4(R4_HOST0, R4_OWN0, 0u, 100u), 80u);
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    TEST_ASSERT_EQUAL_UINT32(4u, r_count(IDEMIP_STAT_IP4_IN_TRUNCATED_PKTS));
#else
    TEST_IGNORE_MESSAGE("the build has no ICMP errors of IPv4");
#endif
}

// RFC 1812 sec 4.3.2.6: "the ICMP error message SHOULD also contain a source route option of the same type (strict or
// loose), created by reversing the portion before the pointer of the route recorded in the source route option of the
// original packet". The host of this link is the router that the datagram came by. sec 4.3.2.3 has the whole message in
// 576 octets.
//
// RFC 1812 sec 4.2.2.1: "This reversed source route MUST be inserted into datagrams they originate"
void test_an_error_goes_back_by_the_source_route(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_ICMP_ERRORS && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u32 source = 0xCB007209u;
    embed_u8 *const ip = r_datagram4(source, R4_FAR, 12u, 900u);
    embed_u8 *const option = ip + IDEMIP_IPV4_HDR_LEN;
    option[0] = IDEMIP_IP4_OPT_LSRR;
    option[1] = 11u;
    option[2] = 8u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 3, .val = R4_HOST0, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 7, .val = R4_HOST1, .width = MMGR_ENDIAN_32);
    idemip_ip4_set_ttl(ip, 1u);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 932u);
    went_no_further(IDEMIP_DISPATCH_DROP_FORWARD);
    const embed_u8 *const msg = message4(0u, IDEMIP_ICMP_TIME_EXCEEDED, 0u);
    const embed_u8 *const out = r_sent(0u, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_UINT8(28u, idemip_ip4_hdr_len(out));
    // A No Operation octet is in front of the option, and the addresses are then on a boundary of 32 bits.
    // Explicit cast narrows the read to its width.
    static const embed_u8 back[4] = {IDEMIP_IP4_OPT_NOP, IDEMIP_IP4_OPT_LSRR, 7u, 4u};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(back, out + IDEMIP_IPV4_HDR_LEN, EMBED_SIZEOF(back));
    TEST_ASSERT_EQUAL_HEX32(source,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + IDEMIP_IPV4_HDR_LEN + 4u,
                                                  .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT16(576u, idemip_ip4_total_len(out));
    TEST_ASSERT_EQUAL_MEMORY(ip, msg + 8, 540u);
#else
    TEST_IGNORE_MESSAGE("the build has no source route or no ICMP errors of IPv4");
#endif
}

// RFC 1812 sec 4.3.3.1 has the messages, and sec 4.3.2.4 the source address of each: one of the interface that it
// leaves by.
//
// RFC 1812 sec 4.2.1: "Routers MUST implement the IP protocol, as defined by [INTERNET:1]."
// RFC 1812 sec 4.3.2.2: "When originating an ICMP message, the router MUST initialize the TTL."
void test_an_ipv4_router_sends_the_datagram_or_the_message(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *ip = r_datagram4(R4_HOST0, R4_FAR, 0u, 100u);
    arrive(0u, ip, 120u);
    went_on();
    TEST_ASSERT_EQUAL_UINT8(63u, idemip_ip4_ttl(r_sent(0u, 1u, r_gateway_mac)));
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);

#if IDEMIP_ENABLE_ICMP_ERRORS
    idemip_ip4_set_ttl(ip, 1u);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 120u);
    went_no_further(IDEMIP_DISPATCH_DROP_FORWARD);
    const embed_u8 *msg = message4(1u, IDEMIP_ICMP_TIME_EXCEEDED, 0u);
    TEST_ASSERT_EQUAL_MEMORY(ip, msg + 8, 120u);

    r_bind_netif(1u, 600u);
    ip = r_datagram4(R4_HOST0, R4_HOST1, 0u, 700u);
    idemip_ip4_set_flags_frag(ip, IDEMIP_IP4_FLAG_DF);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 720u);
    msg = message4(2u, IDEMIP_ICMP_DEST_UNREACHABLE, 4u);
    TEST_ASSERT_EQUAL_UINT16(
        600u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 6, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    TEST_ASSERT_EQUAL_UINT(3u, r_logged);
#endif
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

#if IDEMIP_ENABLE_IPV4
// A datagram of the protocol that the raw binding of this node takes.
static const embed_u8 *raw_datagram4(embed_u32 dst)
{
    embed_u8 *const ip = r_datagram4(R4_HOST0, dst, 0u, 8u);
    ip[IDEMIP_IP4_OFF_PROTO] = OURS;
    idemip_ip4_recksum(ip);
    return ip;
}
#endif

// RFC 2644 sec 3: "A router MAY have a configuration option to allow it to receive directed broadcast packets, however
// this option MUST be disabled by default, and thus the router MUST NOT receive Network Directed Broadcast packets
// unless specifically configured by the end user." RFC 3021 sec 3.3 has the same words. A host has no such rule, and
// RFC 1122 sec 3.2.1.3 (e) has it take the broadcast. RFC 3021 sec 3.3 (2): "SHOULD silently discard on receipt (i.e.,
// do not even deliver to applications in the router) any packet addressed to 0.0.0.0 or { <Network-prefix>, 0 }." RFC
// 3021 sec 3.1 and sec 3.3: "For other types of links, a packet with such a destination SHOULD be silently discarded."
//
// RFC 1812 sec 4.2.3.1: "This option SHOULD default to discarding them."
void test_a_router_takes_a_directed_broadcast_with_the_option_alone(void)
{
#if IDEMIP_ENABLE_IPV4
    static const embed_u32 none[2] = {R4_OWN0 & R4_MASK, 0u};
    // The address of the network is of this link, and 0.0.0.0 is of no link, so the unit that forwards discards it.
    static const IdemIpDispatchDrop why[2] = {IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_DROP_FORWARD};
    const embed_u8 *const ip = raw_datagram4(R4_OWN0 | ~R4_MASK);
    arrive(0u, ip, 28u);
    went_no_further(IDEMIP_DISPATCH_DROP_IP_ADDRESS);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_ADDR_ERRORS));

    seen()->if_args = (DispatchIfArgs){.dma = r.dma[0], .directed_broadcast = EMBED_TRUE};
    Dispatch.if_bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    arrive(0u, ip, 28u);
    TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, g_last.act);
    for (unsigned i = 0u; i < 2u; i++)
    {
        arrive(0u, raw_datagram4(none[i]), 28u);
        went_no_further(why[i]);
    }

    bind_receive_path(EMBED_FALSE);
    arrive(0u, raw_datagram4(R4_OWN0 | ~R4_MASK), 28u);
    TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, g_last.act);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, r_logged, "none of them gets an answer");
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.2.7.2: the Redirect goes to the source, and the datagram goes on.
void test_an_ipv4_router_redirects_a_host(void)
{
#if IDEMIP_ENABLE_IPV4
    r_route4(R4_FAR & R4_MASK, R4_MASK, R4_OTHER0, 0u, 0u);
    r_learn4(0u, R4_OTHER0, r_gateway_mac);
    arrive(0u, r_datagram4(R4_HOST0, R4_FAR, 0u, 8u), 28u);
    went_on();
    (void)r_sent(0u, 0u, r_gateway_mac);
#if IDEMIP_ENABLE_ICMP_ERRORS
    const embed_u8 *const msg = message4(1u, IDEMIP_ICMP_REDIRECT, 1u);
    TEST_ASSERT_EQUAL_HEX32(
        R4_OTHER0, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
    wire_audit_looked(WIRE_ICMP4_REDIRECT_NET);
#endif
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 4.3.3.1 has code 1 for a host of a connected network that does not answer. One that answers gets the
// datagram, and its source gets no message.
//
// RFC 1812 sec 3.3.2: "The link layer MUST NOT report a Destination Unreachable error to IP solely because there is no
// ARP cache entry for a destination; it SHOULD queue up to a small number of datagrams breifly while performing the ARP
// request/reply sequence"
// RFC 1812 sec 5.2.7.1: "Routers MUST use Host Unreachable or Destination Host Unknown codes whenever other hosts on
// the same destination network might be reachable"
void test_an_ipv4_host_that_does_not_answer_is_unreachable(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_HOST1 + 1u, 0u, 8u);
    arrive(0u, ip, 28u);
    // RFC 1812 sec 4.3.2.3: "the router is not required to undo any modifications to the IP header that are normally
    // performed in forwarding that were performed before the error was detected".
    idemip_ip4_set_ttl(ip, 63u);
    idemip_ip4_recksum(ip);
    went_on();
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_ARP, idemip_eth_type(r_log[0]));
    TEST_ASSERT_EQUAL_UINT8(1u, r_log_if[0]);
    for (unsigned i = 0u; i < 40u; i++)
    {
        g_now += 1000u;
        run_tick();
    }
    unsigned messages = 0u;
    for (unsigned i = 0u; i < r_logged; i++)
    {
        if (idemip_eth_type(r_log[i]) == IDEMIP_ETHERTYPE_IPV4)
        {
#if IDEMIP_ENABLE_ICMP_ERRORS
            const embed_u8 *const msg = message4(i, IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_HOST);
            TEST_ASSERT_EQUAL_MEMORY(ip, msg + 8, 28u);
#endif
            messages++;
        }
    }
    TEST_ASSERT_EQUAL_UINT((unsigned)IDEMIP_ENABLE_ICMP_ERRORS, messages);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_OUT_DISCARDS));

    r_logged = 0u;
    arrive(0u, r_datagram4(R4_HOST0, R4_HOST1 + 2u, 0u, 8u), 28u);
    r_learn4(1u, R4_HOST1 + 2u, r_gateway_mac);
    r_logged = 0u;
    run_tick();
    (void)r_sent(0u, 1u, r_gateway_mac);
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// A tick with no receive path has nobody to build the message, and it does not stop at the datagram.
void test_a_tick_with_no_receive_path_drops_the_datagram(void)
{
#if IDEMIP_ENABLE_IPV4
    arrive(0u, r_datagram4(R4_HOST0, R4_HOST1 + 1u, 0u, 8u), 28u);
    bind_tick(EMBED_NULL);
    for (unsigned i = 0u; i < 40u; i++)
    {
        g_now += 1000u;
        run_tick();
    }
    for (unsigned i = 0u; i < r_logged; i++)
    {
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_ARP, idemip_eth_type(r_log[i]));
    }
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_OUT_DISCARDS));
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.2.5 has the reserved bits of the header, in the Type of Service and in the flags, go through as they
// are.
//
// RFC 1812 sec 4.2.2.3: "A router MUST NOT drop (refuse to receive or forward) a packet merely because one or more of
// these reserved bits has a non-zero value; i.e., the router MUST NOT check the values of thes bits."
// RFC 1812 sec 5.2.5: "Routers MUST NOT drop packets merely because one or more of these reserved bits has a non-zero
// value."
// RFC 1812 sec 5.2.5: "Routers MUST ignore and MUST pass through unchanged the values of these reserved bits."
void test_a_router_does_not_look_at_the_reserved_bits(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_FAR, 0u, 100u);
    idemip_ip4_set_tos(ip, 0x01u);
    idemip_ip4_set_flags_frag(ip, 0x8000u);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 120u);
    went_on();
    const embed_u8 *const out = r_sent(0u, 1u, r_gateway_mac);
    TEST_ASSERT_EQUAL_HEX8(0x01u, idemip_ip4_tos(out));
    TEST_ASSERT_EQUAL_HEX16(0x8000u,
                            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = out + IDEMIP_IP4_OFF_FLAGS_FRAG, .width = MMGR_ENDIAN_16));

    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + IDEMIP_IP4_OFF_DST, .val = R4_OWN0, .width = MMGR_ENDIAN_32);
    idemip_ip4_set_proto(ip, OURS);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 120u);
    TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, g_last.act);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 5.3.3.3 has each precedence go through as it is. A Time to Live of 2 is no reason for a drop either,
// because one more router can still have the destination on its link.
//
// RFC 1812 sec 5.3.1: "a router MUST NOT discard an IP unicast or broadcast packet with a non-zero TTL merely because
// it can predict that another router on the path to the packet's final destination will decrement the TTL to zero."
// RFC 1812 sec 5.3.3.3: "MUST accept and process incoming traffic of all precedence levels normally, unless it has been
// administratively configured to do otherwise."
// RFC 1812 sec 5.3.3.3: "A router MUST NOT refuse to forward datagrams with IP precedence of 6 (Internetwork Control)
// or 7 (Network Control) solely due to precedence cutoff."
// RFC 1812 sec 5.3.3.3: "MUST NOT change precedence settings on packets it did not originate."
void test_a_router_takes_each_precedence(void)
{
#if IDEMIP_ENABLE_IPV4
    for (unsigned precedence = 0u; precedence < 8u; precedence++)
    {
        r_logged = 0u;
        // Explicit cast narrows the three bits, which are at the top of the octet
        const embed_u8 tos = (embed_u8)(precedence << 5);
        embed_u8 *const ip = r_datagram4(R4_HOST0, R4_FAR, 0u, 40u);
        idemip_ip4_set_tos(ip, tos);
        idemip_ip4_set_ttl(ip, 2u);
        idemip_ip4_recksum(ip);
        arrive(0u, ip, 60u);
        went_on();
        const embed_u8 *const out = r_sent(0u, 1u, r_gateway_mac);
        TEST_ASSERT_EQUAL_HEX8(tos, idemip_ip4_tos(out));
        TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip4_ttl(out));
    }
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 3.3.4 has the MTU of an interface as a limit on what goes out alone.
//
// RFC 1812 sec 3.3.4: "a router SHOULD be willing to receive a packet as large as the maximum frame size even if that
// is larger than the MTU."
void test_a_frame_longer_than_the_mtu_is_received(void)
{
#if IDEMIP_ENABLE_IPV4
    r_bind_netif(0u, 600u);
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_OWN0, 0u, 1000u);
    idemip_ip4_set_proto(ip, OURS);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 1020u);
    TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, g_last.act);
    TEST_ASSERT_EQUAL_UINT(1000u, g_last.payload_len);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1122 sec 3.2.1.3 has a host discard a datagram that is not for it. The control is the same datagram at a router.
//
// RFC 1122 sec 3.1: "An Internet host that includes embedded gateway code MUST have a configuration switch to disable
// the gateway function, and this switch MUST default to the non-gateway mode."
// RFC 1122 sec 3.1: "The host software MUST NOT automatically move into gateway mode if the host has more than one
// interface"
// RFC 1812 sec 5.3.12.1: "It SHOULD NOT send ICMP redirect messages."
void test_a_host_does_not_forward(void)
{
#if IDEMIP_ENABLE_IPV4
    const embed_u8 *const ip = r_datagram4(R4_HOST0, R4_FAR, 0u, 100u);
    bind_receive_path(EMBED_FALSE);
    arrive(0u, ip, 120u);
    went_no_further(IDEMIP_DISPATCH_DROP_IP_ADDRESS);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_ADDR_ERRORS));
    bind_receive_path(EMBED_TRUE);
    arrive(0u, ip, 120u);
    went_on();
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_ADDR_ERRORS));
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
// A datagram to the router with a loose source route of two steps.
static embed_u8 *routed(embed_u32 first, embed_u32 second, embed_word len)
{
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_OWN0, 12u, len);
    embed_u8 *const option = ip + IDEMIP_IPV4_HDR_LEN;
    idemip_ip4_set_proto(ip, OURS);
    option[0] = IDEMIP_IP4_OPT_LSRR;
    option[1] = 11u;
    option[2] = 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 3, .val = first, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 7, .val = second, .width = MMGR_ENDIAN_32);
    idemip_ip4_recksum(ip);
    return ip;
}
#endif

// RFC 1812 sec 5.2.4.1: the next host of the route is the next destination. A route can name two addresses of this
// router, one behind the other, and it takes both steps itself.
//
// RFC 1122 sec 3.3.5: "in performing this gateway-like function, the host MUST obey all the relevant rules for a
// gateway forwarding source-routed datagrams"
// RFC 1812 sec 5.2.4.1: "A router MUST use the IP Destination Address, not the Ultimate Destination Address (the last
// address in the source route option), when determining how to handle a packet."
// RFC 1812 sec 11: "the host MUST obey all the relevant rules for a router forwarding source-routed datagrams"
void test_a_source_route_takes_each_step_of_this_router(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    arrive(0u, routed(R4_HOST1, R4_FAR, 8u), 40u);
    went_on();
    const embed_u8 *out = r_sent(0u, 1u, r_host_mac[1]);
    TEST_ASSERT_EQUAL_HEX32(R4_HOST1, idemip_ip4_dst(out));
    TEST_ASSERT_EQUAL_UINT8(8u, out[IDEMIP_IPV4_HDR_LEN + 2u]);

    arrive(0u, routed(R4_OWN1, R4_HOST1, 8u), 40u);
    went_on();
    out = r_sent(1u, 1u, r_host_mac[1]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(out, 40u));
    TEST_ASSERT_EQUAL_HEX32(R4_HOST1, idemip_ip4_dst(out));
    TEST_ASSERT_EQUAL_UINT8(12u, out[IDEMIP_IPV4_HDR_LEN + 2u]);
    TEST_ASSERT_EQUAL_HEX32(R4_OWN1,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + IDEMIP_IPV4_HDR_LEN + 3u,
                                                  .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX32(R4_OWN1,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + IDEMIP_IPV4_HDR_LEN + 7u,
                                                  .width = MMGR_ENDIAN_32));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// The route can end at this router too. Its last address is then the destination that the protocol gets.
//
// RFC 1122 sec 3.2.1.8: "A host MUST support originating a source route and MUST be able to act as the final
// destination of a source route."
// RFC 1122 sec 3.2.1.8: "the option as received (the recorded route) MUST be passed up to the transport layer (or to
// ICMP message processing)"
// RFC 1812 sec 4.2.2.1: "A router MUST be able to act as the final destination of a source route."
// RFC 1812 sec 4.2.2.1: "A router MUST provide a means whereby transport protocols and applications can reverse the
// source route in a received datagram."
// RFC 1812 sec 4.3.3.6: "If a Source Route option is received in an ICMP Echo Request, the return route MUST be
// reversed and used as a Source Route option for the Echo Reply message"
void test_a_source_route_that_ends_at_this_router(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    arrive(0u, routed(R4_OWN0, R4_OWN1, 8u), 40u);
    TEST_ASSERT_EQUAL_HEX32(0u, g_last.act & IDEMIP_DISPATCH_ACT_FORWARD);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS));
    const embed_u8 *const ip = g_last.frame + g_last.ip_off;
    TEST_ASSERT_EQUAL_HEX32(R4_OWN1, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, 40u));
    TEST_ASSERT_EQUAL_UINT8(7u, ip[32u + 1u]);
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, g_last.return_route.count);
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
// A datagram for this router with a Timestamp option of 12 octets, which has room for two times. @p pointer and @p
// flags are its third and its fourth octet.
static embed_u8 *timed(embed_u8 proto, embed_u8 pointer, embed_u8 flags)
{
    embed_u8 *const ip = r_datagram4(R4_HOST0, R4_OWN0, 12u, 8u);
    embed_u8 *const option = ip + IDEMIP_IPV4_HDR_LEN;
    idemip_ip4_set_proto(ip, proto);
    mmgr_buf_zero(option, 12u);
    option[0] = IDEMIP_IP4_OPT_TS;
    option[1] = 12u;
    option[2] = pointer;
    option[3] = flags;
    idemip_ip4_recksum(ip);
    return ip;
}

static embed_u32 word_at(const embed_u8 *at)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = at, .width = MMGR_ENDIAN_32);
}
#endif

// The router puts its time in the option before the protocol gets the datagram. With no room, the overflow count goes
// up. The clock counts from the start of this node, so the high order bit is on (RFC 791 sec 3.1).
//
// RFC 1812 sec 4.2.2.1: "If the router itself receives a datagram containing a Timestamp Option, the router MUST insert
// the current time into the Timestamp Option (if there is space in the option to do so) before passing the option to
// the transport layer or to ICMP for processing." RFC 1812 sec 4.2.2.1: "If space is not present, the router MUST
// increment the Overflow Count in the option."
void test_a_router_puts_its_time_in_a_datagram_for_itself(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    arrive(0u, timed(OURS, 5u, 0u), 40u);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
    const embed_u8 *ip = g_last.frame + g_last.ip_off;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, 40u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(9u, ip[22], "the pointer names the next free place");
    TEST_ASSERT_EQUAL_HEX32(0x80000000u | g_now, word_at(ip + 24));
    TEST_ASSERT_EQUAL_HEX32(0u, word_at(ip + 28));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r_in + IDEMIP_ETH_HDR_LEN + 32u, ip + 32, 8u);

    arrive(0u, timed(OURS, 13u, 0u), 40u);
    ip = g_last.frame + g_last.ip_off;
    TEST_ASSERT_EQUAL_UINT8(13u, ip[22]);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x10u, ip[23], "the overflow count is the high four bits");

    // A datagram with other options alone stays in its own frame.
    embed_u8 *const other = timed(OURS, 5u, 0u);
    other[IDEMIP_IPV4_HDR_LEN] = IDEMIP_IP4_OPT_RR;
    idemip_ip4_recksum(other);
    arrive(0u, other, 40u);
    TEST_ASSERT_EQUAL_HEX32(0u, g_last.act & IDEMIP_DISPATCH_ACT_REASSEMBLED);
    TEST_ASSERT_EQUAL_UINT8(5u, (g_last.frame + g_last.ip_off)[22]);
    TEST_ASSERT_EQUAL_UINT32(3u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// With flag 1 an address goes ahead of each time. It is the one of the interface that the datagram came by.
void test_a_time_of_this_router_has_the_address_of_its_interface(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    static const embed_u32 host[2] = {R4_HOST0, R4_HOST1};
    static const embed_u32 own[2] = {R4_OWN0, R4_OWN1};
    for (embed_u8 port = 0u; port < 2u; port++)
    {
        embed_u8 *const ip = timed(OURS, 5u, 1u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + IDEMIP_IP4_OFF_SRC, .val = host[port],
                   .width = MMGR_ENDIAN_32);
        idemip_ip4_set_dst(ip, own[port]);
        idemip_ip4_recksum(ip);
        arrive(port, ip, 40u);
        const embed_u8 *const got = g_last.frame + g_last.ip_off;
        TEST_ASSERT_EQUAL_UINT8(13u, got[22]);
        TEST_ASSERT_EQUAL_HEX32(own[port], word_at(got + 24));
        TEST_ASSERT_EQUAL_HEX32(0x80000000u | g_now, word_at(got + 28));
    }
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// A host has no such rule, and the rule that the application gives forward.h is for each datagram that this router
// reads.
void test_a_time_that_nobody_asked_this_node_for_stays_out(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    IDEMIP_FORWARD_IO(r.forward)->bind_args.timestamps = IDEMIP_IP4_OPTION_PASS;
    Forward.bind(r.forward);
    arrive(0u, timed(OURS, 5u, 0u), 40u);
    TEST_ASSERT_EQUAL_UINT8(5u, (g_last.frame + g_last.ip_off)[22]);
    IDEMIP_FORWARD_IO(r.forward)->bind_args.timestamps = IDEMIP_IP4_OPTION_DROP;
    Forward.bind(r.forward);
    arrive(0u, timed(OURS, 5u, 0u), 40u);
    went_no_further(IDEMIP_DISPATCH_DROP_IP4_OPTION);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, r_logged, "the rule sends no message");
    bind_receive_path(EMBED_FALSE);
    arrive(0u, timed(OURS, 5u, 0u), 40u);
    TEST_ASSERT_EQUAL_UINT8(5u, (g_last.frame + g_last.ip_off)[22]);
    TEST_ASSERT_EQUAL_UINT32(2u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// An option in error gets the message, and its pointer names the octet. The datagram goes no further.
//
// RFC 1812 sec 4.3.3.5: "A router MUST generate a Parameter Problem message for any error not specifically covered by
// another ICMP message."
void test_a_timestamp_in_error_for_this_router_gets_a_message(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS && IDEMIP_ENABLE_ICMP_ERRORS
    arrive(0u, timed(OURS, 6u, 0u), 40u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP4_OPTION, g_last.drop);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    const embed_u8 *const message = message4(0u, IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER);
    TEST_ASSERT_EQUAL_UINT8(22u, message[4]);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(6u, message[8 + 22], "the header in the message is the one that came");
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// The router writes the time in a borrow of IDEMIP_REASS_BYTES octets. A longer datagram goes no further, and it
// counts.
void test_a_timed_datagram_longer_than_the_buffer_is_dropped(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    static embed_u8 frame[IDEMIP_ETH_HDR_LEN + IDEMIP_REASS_BYTES + 1u];
    for (embed_word more = 0u; more < 2u; more++)
    {
        embed_u8 *const ip = timed(OURS, 5u, 0u);
        idemip_ip4_set_total_len(ip, (embed_u16)(IDEMIP_REASS_BYTES + more));
        idemip_ip4_recksum(ip);
        idemip_eth_build(frame, r_mac[0], r_host_mac[0], IDEMIP_ETHERTYPE_IPV4);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN, .src = ip, .bytes = 40u);
        seen()->input_args = (DispatchInputArgs){.frame = frame,
                                                 .len = IDEMIP_ETH_HDR_LEN + IDEMIP_REASS_BYTES + more,
                                                 .now_ms = g_now,
                                                 .desc = IDEMIP_DISPATCH_DESC_NONE};
        Dispatch.input(g_dispatch);
        TEST_ASSERT_EQUAL((more != 0u), seen()->drop == IDEMIP_DISPATCH_DROP_IP4_OPTION);
        TEST_ASSERT_EQUAL_UINT32((embed_u32)more, r_count(IDEMIP_STAT_IP4_IN_DISCARDS));
    }
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// A datagram that came in fragments gets the time when it is whole, and an option in error stops it there.
void test_a_timed_datagram_in_fragments(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    embed_u8 *reass = EMBED_NULL;
    idemip_test_borrow(&reass, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    Ip4Reass.clear(reass);
    seen()->bind_args.ip4_reass = reass;
    Dispatch.bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    seen()->if_args = (DispatchIfArgs){.index = 0u};
    Dispatch.if_bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    static embed_u8 frame[4][IDEMIP_ETH_FRAME_MAX];
    for (unsigned i = 0u; i < 4u; i++)
    {
        // The second datagram has a pointer in error, and its own Identification.
        const embed_bool good = (embed_bool)(i < 2u);
        embed_u8 *const ip = timed(OURS, good ? 5u : 6u, 0u);
        idemip_ip4_set_id(ip, good ? 1u : 2u);
        idemip_ip4_set_flags_frag(ip, ((i & 1u) == 0u) ? IDEMIP_IP4_FLAG_MF : 1u);
        idemip_ip4_recksum(ip);
        idemip_eth_build(frame[i], r_mac[0], r_host_mac[0], IDEMIP_ETHERTYPE_IPV4);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame[i] + IDEMIP_ETH_HDR_LEN, .src = ip, .bytes = 40u);
        seen()->input_args = (DispatchInputArgs){.frame = frame[i],
                                                 .len = IDEMIP_ETH_HDR_LEN + 40u,
                                                 .out = g_out[0],
                                                 .out_cap = IDEMIP_ETH_FRAME_MAX,
                                                 .now_ms = g_now,
                                                 .desc = (embed_u16)i,
                                                 .netif = 0u};
        Dispatch.input(g_dispatch);
        if (i == 1u)
        {
            const embed_u8 *const whole = seen()->frame + seen()->ip_off;
            TEST_ASSERT_EQUAL_UINT16(48u, idemip_ip4_total_len(whole));
            TEST_ASSERT_EQUAL_UINT8(9u, whole[22]);
            TEST_ASSERT_EQUAL_HEX32(0x80000000u | g_now, word_at(whole + 24));
        }
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP4_OPTION, seen()->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// The reply to an Echo Request has the time of this router one time.
//
// RFC 1812 sec 4.3.3.6: "If a Record Route and/or Timestamp option is received in an ICMP Echo Request, this option
// (these options) SHOULD be updated to include the current router and included in the IP header of the Echo Reply
// message"
void test_an_echo_reply_of_a_router_has_its_time_once(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        seen()->if_args =
            (DispatchIfArgs){.dma = r.dma[i], .index = i, .source_routing = EMBED_TRUE, .echo_options = EMBED_TRUE};
        Dispatch.if_bind(g_dispatch);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    }
    embed_u8 *const ip = timed(IDEMIP_IP4_PROTO_ICMP, 5u, 0u);
    mmgr_buf_zero(ip + 32, 8u);
    ip[32] = IDEMIP_ICMP_ECHO;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + 34, .val = idemip_cksum(ip + 32, 8u),
               .width = MMGR_ENDIAN_16);
    arrive(0u, ip, 40u);
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    (void)message4(0u, IDEMIP_ICMP_ECHO_REPLY, 0u);
    const embed_u8 *const out = r_sent(0u, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_UINT8(32u, idemip_ip4_hdr_len(out));
    TEST_ASSERT_EQUAL_UINT8(9u, out[22]);
    TEST_ASSERT_EQUAL_HEX32(0x80000000u | g_now, word_at(out + 24));
    TEST_ASSERT_EQUAL_HEX32(0u, word_at(out + 28));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// RFC 1122 sec 3.2.1.8 (c) has the options before reassembly. The whole datagram then takes the steps.
//
// RFC 1812 sec 4.2.2.8: "a router MUST support reassembly of datagrams that it delivers to itself."
void test_a_source_route_in_fragments_that_ends_at_this_router(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    embed_u8 *reass = EMBED_NULL;
    idemip_test_borrow(&reass, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    Ip4Reass.clear(reass);
    seen()->bind_args.ip4_reass = reass;
    Dispatch.bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        seen()->if_args = (DispatchIfArgs){.index = i, .source_routing = EMBED_TRUE};
        Dispatch.if_bind(g_dispatch);
    }
    static embed_u8 frame[2][IDEMIP_ETH_FRAME_MAX];
    for (unsigned part = 0u; part < 2u; part++)
    {
        embed_u8 *const ip = routed(R4_OWN0, R4_OWN1, 8u);
        idemip_ip4_set_flags_frag(ip, (part == 0u) ? IDEMIP_IP4_FLAG_MF : 1u);
        idemip_ip4_recksum(ip);
        idemip_eth_build(frame[part], r_mac[0], r_host_mac[0], IDEMIP_ETHERTYPE_IPV4);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame[part] + IDEMIP_ETH_HDR_LEN, .src = ip, .bytes = 40u);
        seen()->input_args = (DispatchInputArgs){.frame = frame[part],
                                                 .len = IDEMIP_ETH_HDR_LEN + 40u,
                                                 .out = g_out[0],
                                                 .out_cap = IDEMIP_ETH_FRAME_MAX,
                                                 .now_ms = g_now,
                                                 .desc = (embed_u16)part,
                                                 .netif = 0u};
        Dispatch.input(g_dispatch);
    }
    TEST_ASSERT_TRUE((seen()->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u);
    const embed_u8 *const ip = seen()->frame + seen()->ip_off;
    TEST_ASSERT_EQUAL_UINT16(48u, idemip_ip4_total_len(ip));
    TEST_ASSERT_EQUAL_HEX32(R4_OWN1, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// RFC 1812 sec 5.2.6 has no reassembly in front of the forwarding. One fragment goes on alone, with its place in the
// datagram, and no other part has to come.
//
// RFC 1812 sec 5.2.6: "A router MUST NOT reassemble any datagram before forwarding it."
void test_a_fragment_of_another_host_goes_on_alone(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *reass = EMBED_NULL;
    idemip_test_borrow(&reass, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    Ip4Reass.clear(reass);
    seen()->bind_args.ip4_reass = reass;
    Dispatch.bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    static const embed_u16 place[3] = {IDEMIP_IP4_FLAG_MF, IDEMIP_IP4_FLAG_MF | 5u, 90u};
    for (unsigned part = 0u; part < 3u; part++)
    {
        // Explicit cast narrows the read to its width.
        r_logged = 0u;
        embed_u8 *const ip = r_datagram4(R4_HOST0, R4_FAR, 0u, 40u);
        idemip_ip4_set_flags_frag(ip, place[part]);
        idemip_ip4_recksum(ip);
        arrive(0u, ip, 60u);
        went_on();
        TEST_ASSERT_EQUAL_HEX16(place[part],
                                (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = r_sent(0u, 1u, r_gateway_mac) + IDEMIP_IP4_OFF_FLAGS_FRAG,
                                                      .width = MMGR_ENDIAN_16));
    }
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_IP4_REASM_REQDS));
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// RFC 1812 sec 4.3.3.6 has the MTU of the networks, and 576 octets at least, as the size of an Echo Request that a
// router receives in fragments and answers.
//
// RFC 1812 sec 4.3.3.6: "A router MUST be prepared to receive, reassemble and echo an ICMP Echo Request datagram at
// least as the maximum of 576 and the MTUs of all the connected networks."
void test_an_echo_request_as_long_as_the_mtu_comes_in_fragments(void)
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *reass = EMBED_NULL;
    idemip_test_borrow(&reass, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    Ip4Reass.clear(reass);
    seen()->bind_args.ip4_reass = reass;
    Dispatch.bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    seen()->if_args = (DispatchIfArgs){.index = 0u};
    Dispatch.if_bind(g_dispatch);
    enum
    {
        MESSAGE = IDEMIP_ETH_MAX_PAYLOAD - IDEMIP_IPV4_HDR_LEN,
        FIRST = 1024
    };
    static embed_u8 frame[2][IDEMIP_ETH_FRAME_MAX];
    static embed_u8 message[MESSAGE];
    for (unsigned i = 0u; i < MESSAGE; i++)
    {
        // Explicit cast narrows a count to the pattern of an octet
        message[i] = (embed_u8)(i * 7u);
    }
    idemip_icmp_build_echo(message, (embed_u8)IDEMIP_ICMP_ECHO, 1u, 2u, MESSAGE);
    r_logged = 0u;
    for (unsigned part = 0u; part < 2u; part++)
    {
        const embed_word len = (part == 0u) ? FIRST : MESSAGE - FIRST;
        embed_u8 *const ip = r_datagram4(R4_HOST0, R4_OWN0, 0u, len);
        idemip_ip4_set_proto(ip, IDEMIP_IP4_PROTO_ICMP);
        idemip_ip4_set_flags_frag(ip, (part == 0u) ? IDEMIP_IP4_FLAG_MF : FIRST >> 3);
        idemip_ip4_recksum(ip);
        idemip_eth_build(frame[part], r_mac[0], r_host_mac[0], IDEMIP_ETHERTYPE_IPV4);
        embed_u8 *const at = frame[part] + IDEMIP_ETH_HDR_LEN;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at, .src = ip, .bytes = IDEMIP_IPV4_HDR_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at + IDEMIP_IPV4_HDR_LEN, .src = message + ((part == 0u) ? 0u : FIRST),
                   .bytes = len);
        seen()->input_args = (DispatchInputArgs){.frame = frame[part],
                                                 .len = IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + len,
                                                 .out = g_out[0],
                                                 .out_cap = IDEMIP_ETH_FRAME_MAX,
                                                 .now_ms = g_now,
                                                 .desc = (embed_u16)part,
                                                 .netif = 0u};
        Dispatch.input(g_dispatch);
    }
    const embed_u8 *const reply = r_sent(0u, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ETH_MAX_PAYLOAD, idemip_ip4_total_len(reply));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, reply[IDEMIP_IPV4_HDR_LEN]);
    TEST_ASSERT_EQUAL_MEMORY(message + IDEMIP_ICMP_ECHO_HDR_LEN, reply + IDEMIP_IPV4_HDR_LEN + IDEMIP_ICMP_ECHO_HDR_LEN,
                             MESSAGE - IDEMIP_ICMP_ECHO_HDR_LEN);
#else
    TEST_IGNORE_MESSAGE("IPv4 is off");
#endif
}

// The steps write the datagram in the buffer of dispatch, so a longer one has no place. One octet less goes in.
void test_a_source_route_longer_than_the_buffer_is_dropped(void)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static embed_u8 frame[IDEMIP_ETH_HDR_LEN + IDEMIP_REASS_BYTES + 1u];
    for (embed_word more = 0u; more < 2u; more++)
    {
        embed_u8 *const ip = routed(R4_OWN0, R4_OWN1, 8u);
        idemip_ip4_set_total_len(ip, (embed_u16)(IDEMIP_REASS_BYTES + more));
        idemip_ip4_recksum(ip);
        idemip_eth_build(frame, r_mac[0], r_host_mac[0], IDEMIP_ETHERTYPE_IPV4);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN, .src = ip, .bytes = 40u);
        seen()->input_args = (DispatchInputArgs){.frame = frame,
                                                 .len = IDEMIP_ETH_HDR_LEN + IDEMIP_REASS_BYTES + more,
                                                 .now_ms = g_now,
                                                 .desc = IDEMIP_DISPATCH_DESC_NONE};
        Dispatch.input(g_dispatch);
        TEST_ASSERT_EQUAL((more != 0u), seen()->drop == IDEMIP_DISPATCH_DROP_SOURCE_ROUTE);
        TEST_ASSERT_EQUAL_UINT32((embed_u32)more, r_count(IDEMIP_STAT_IP4_IN_DISCARDS));
    }
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
#else
    TEST_IGNORE_MESSAGE("the build has no option of a router");
#endif
}

// --- two addresses on one interface ------------------------------------------

#if IDEMIP_IP4_ADDRESSES > 1u

// RFC 2544 has 198.18.0.0/15 for tests. It is a second network on the link of the first interface.
#define SECOND_OWN 0xC6120001u
#define SECOND_HOST 0xC6120009u
#define SECOND_GATEWAY 0xC61200FEu
#define SECOND_BETTER 0xC61200FDu
#define SECOND_ALL 0xC61200FFu

static const embed_u8 g_second_mac[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 0x29u};

static void second_address(void)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    nf->addr4_args = (NetifAddr4Args){.addr = SECOND_OWN, .netmask = R4_MASK, .index = 0u};
    Netif.add_addr4(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

// An ARP REQUEST of the second host comes by the first interface.
static void arp_asks(embed_u32 about)
{
    embed_u8 *const frame = r_rx_base(0u);
    idemip_eth_build(frame, r_broadcast, g_second_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    idemip_arp_build_request(frame + IDEMIP_ETH_HDR_LEN, g_second_mac, SECOND_HOST, about);
    r_rx_len[0] = IDEMIP_ETH_HDR_LEN + IDEMIP_ARP_LEN;
    run_tick();
}

// An ICMP message of @p len octets in r_in, with its checksum, from the second network.
static const embed_u8 *icmp_from(embed_u32 src, embed_u32 dst, embed_word len)
{
    embed_u8 *const ip = r_datagram4(src, dst, 0u, len);
    idemip_ip4_set_proto(ip, IDEMIP_IP4_PROTO_ICMP);
    idemip_ip4_recksum(ip);
    return ip;
}

static embed_u32 hop_to(embed_u32 dst)
{
    OutputIo *const out = IDEMIP_OUTPUT_IO(r.output);
    out->now_ms = g_now;
    out->path4_args = (OutputPath4Args){.dst = dst, .netif = (embed_u8)IDEMIP_OUTPUT_NETIF_ANY};
    Output.path4(r.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    return out->path.next_hop;
}

#endif

// RFC 791 sec 2.3: "Care must be taken in mapping internet addresses to local net addresses"
//
// RFC 791 sec 2.3: "a single physical host must be able to act as if it were several distinct hosts to the extent of
// using several distinct internet addresses"
//
// RFC 791 sec 2.3: "provision must be made for a host to have several physical interfaces to the network with each
// having several logical internet addresses"
//
// RFC 791 sec 3.2: "The local address, assigned by the local network, must allow for a single physical host to act as
// several distinct internet hosts."
//
// RFC 791 sec 3.2: "It must also be allowed for a host to have several physical interfaces and to treat the datagrams
// from several of them as if they were all addressed to a single host."
// RFC 1812 sec 4.3.3.6: "A router MUST implement an ICMP Echo server function that receives Echo Requests sent to the
// router, and sends corresponding Echo Replies."
// RFC 1812 sec 5.2.3: "A router MUST determine which of the these three cases applies using the following rules."
void test_a_node_answers_on_each_of_its_addresses(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    arp_asks(SECOND_OWN);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, r_logged, "the node does not have the address yet");
    second_address();
    arp_asks(SECOND_OWN);
    const embed_u8 *const reply = r_sent(0u, 0u, g_second_mac);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REPLY, idemip_arp_op(reply));
    TEST_ASSERT_EQUAL_HEX32(SECOND_OWN, idemip_arp_spa(reply));
    TEST_ASSERT_EQUAL_HEX32(SECOND_HOST, idemip_arp_tpa(reply));
    arp_asks(R4_OWN0);
    TEST_ASSERT_EQUAL_HEX32(R4_OWN0, idemip_arp_spa(r_sent(1u, 0u, g_second_mac)));
    arp_asks(R4_OWN1);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(2u, r_logged, "the address is one of the other interface");

    // An Echo Request comes by each interface to each address, and the reply is from the address that it asked.
    static const embed_u32 own[3] = {SECOND_OWN, R4_OWN0, R4_OWN1};
    static const embed_u8 port[6] = {0u, 0u, 0u, 1u, 1u, 1u};
    for (unsigned i = 0u; i < 6u; i++)
    {
        r_logged = 0u;
        (void)icmp_from((port[i] == 0u) ? SECOND_HOST : R4_HOST1, own[i % 3u], 40u);
        embed_u8 *const ip = r_in + IDEMIP_ETH_HDR_LEN;
        idemip_icmp_build_echo(ip + IDEMIP_IPV4_HDR_LEN, (embed_u8)IDEMIP_ICMP_ECHO, 1u, (embed_u16)i, 40u);
        arrive(port[i], ip, 60u);
        const embed_u8 *const back = r_sent(0u, port[i], (port[i] == 0u) ? g_second_mac : r_host_mac[1]);
        TEST_ASSERT_EQUAL_HEX32(own[i % 3u], idemip_ip4_src(back));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, back[IDEMIP_IPV4_HDR_LEN]);
    }
    // A request to another host goes on to that host, and the node does not answer it.
    r_logged = 0u;
    (void)icmp_from(SECOND_HOST, R4_HOST1, 40u);
    embed_u8 *const through = r_in + IDEMIP_ETH_HDR_LEN;
    idemip_icmp_build_echo(through + IDEMIP_IPV4_HDR_LEN, (embed_u8)IDEMIP_ICMP_ECHO, 1u, 9u, 40u);
    arrive(0u, through, 60u);
    const embed_u8 *const on = r_sent(0u, 1u, r_host_mac[1]);
    TEST_ASSERT_EQUAL_HEX32(R4_HOST1, idemip_ip4_dst(on));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO, on[IDEMIP_IPV4_HDR_LEN]);
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// RFC 1122 sec 3.2.2.6 has the specific destination as the source of an Echo Reply. For a request to more than one
// host, sec 3.2.1.3 has an address of the interface there, and that one is on the network of the sender.
void test_a_request_to_a_group_has_a_reply_from_the_network_of_its_sender(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    static const embed_u32 group[3] = {0xE0000001u, 0xFFFFFFFFu, SECOND_ALL};
    second_address();
    r_learn4(0u, SECOND_HOST, g_second_mac);
    for (unsigned i = 0u; i < 6u; i++)
    {
        const embed_bool second = (embed_bool)(i < 3u);
        r_logged = 0u;
        const embed_u32 dst = (second || group[i % 3u] != SECOND_ALL) ? group[i % 3u] : (R4_OWN0 | 0xFFu);
        (void)icmp_from(second ? SECOND_HOST : R4_HOST0, dst, 40u);
        embed_u8 *const ip = r_in + IDEMIP_ETH_HDR_LEN;
        idemip_icmp_build_echo(ip + IDEMIP_IPV4_HDR_LEN, (embed_u8)IDEMIP_ICMP_ECHO, 1u, (embed_u16)i, 40u);
        arrive(0u, ip, 60u);
        if (!IDEMIP_ICMP_ECHO_BROADCAST)
        {
            TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, r_logged, "this build discards a request to a group");
            idemip_ip4_set_dst(ip, second ? SECOND_OWN : R4_OWN0);
            idemip_ip4_recksum(ip);
            arrive(0u, ip, 60u);
        }
        const embed_u8 *const back = r_sent(0u, 0u, second ? g_second_mac : r_host_mac[0]);
        TEST_ASSERT_EQUAL_HEX32(second ? SECOND_OWN : R4_OWN0, idemip_ip4_src(back));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, back[IDEMIP_IPV4_HDR_LEN]);
    }
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// RFC 1122 sec 3.3.4.3 has the source address of the network that the peer is on, and an ARP REQUEST has the same one.
void test_a_node_sends_from_the_address_of_the_network(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    static const embed_u8 payload[8] = {1u};
    second_address();
    OutputIo *const out = IDEMIP_OUTPUT_IO(r.output);
    out->now_ms = g_now;
    out->send4_args = (OutputSend4Args){.payload = payload,
                                        .dst = SECOND_HOST,
                                        .payload_len = EMBED_SIZEOF(payload),
                                        .proto = OURS,
                                        .netif = (embed_u8)IDEMIP_OUTPUT_NETIF_ANY};
    Output.send4(r.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    run_tick();
    const embed_u8 *const asks = r_sent(0u, 0u, r_broadcast);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REQUEST, idemip_arp_op(asks));
    TEST_ASSERT_EQUAL_HEX32(SECOND_OWN, idemip_arp_spa(asks));
    r_learn4(0u, SECOND_HOST, g_second_mac);
    run_tick();
    TEST_ASSERT_EQUAL_HEX32(SECOND_OWN, idemip_ip4_src(r_sent(1u, 0u, g_second_mac)));
    TEST_ASSERT_EQUAL_HEX32(R4_HOST0, hop_to(R4_HOST0));
    TEST_ASSERT_EQUAL_HEX32(R4_OWN0, out->path.src);
    r_route4(R4_FAR, R4_MASK, SECOND_GATEWAY, 0u, 0u);
    TEST_ASSERT_EQUAL_HEX32(SECOND_GATEWAY, hop_to(R4_FAR));
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(SECOND_OWN, out->path.src, "the gateway is on the second network");
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// RFC 1122 sec 3.2.1.3 (e): the broadcast address of the second network is one, as a destination and as a source.
void test_each_network_of_an_interface_has_its_broadcast_address(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    const embed_u8 *ip = r_datagram4(SECOND_HOST, SECOND_ALL, 0u, 100u);
    arrive(0u, ip, 120u);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, r_count(IDEMIP_STAT_IP4_IN_RECEIVES), "nothing came");
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(IDEMIP_DISPATCH_ACT_FORWARD, g_last.act, "it goes to the default gateway");
    second_address();
    r_logged = 0u;
    arrive(0u, ip, 120u);
    TEST_ASSERT_EQUAL_HEX32(0u, g_last.act & (embed_u32)IDEMIP_DISPATCH_ACT_FORWARD);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
    ip = r_datagram4(SECOND_ALL, R4_OWN0, 0u, 100u);
    arrive(0u, ip, 120u);
    went_no_further(IDEMIP_DISPATCH_DROP_IP_SOURCE);
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// RFC 1812 sec 5.2.7.2 has the Redirect where the source and the next hop are on one network. Two networks on one link
// have none for each other.
//
// RFC 1812 sec 5.2.7.2: "The source address used in the ICMP Redirect MUST belong to the same logical (sub)net as the
// destination address."
void test_a_router_redirects_inside_each_network_of_an_interface(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    second_address();
    r_learn4(0u, SECOND_HOST, g_second_mac);
    r_learn4(0u, SECOND_GATEWAY, r_gateway_mac);
    const embed_u8 *ip = r_datagram4(SECOND_HOST, R4_HOST0, 0u, 100u);
    arrive(0u, ip, 120u);
    went_on();
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, r_logged, "the next hop is on the other network");
    r_route4(R4_FAR, R4_MASK, SECOND_GATEWAY, 0u, 0u);
    ip = r_datagram4(SECOND_HOST, R4_FAR, 0u, 100u);
    r_logged = 0u;
    arrive(0u, ip, 120u);
    TEST_ASSERT_EQUAL_UINT(2u, r_logged);
    const embed_bool first = (embed_bool)(r_log[0][5] == g_second_mac[5]);
    const embed_u8 *const message = r_sent(first ? 0u : 1u, 0u, g_second_mac);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_REDIRECT, message[IDEMIP_IPV4_HDR_LEN]);
    TEST_ASSERT_EQUAL_HEX32(SECOND_OWN, idemip_ip4_src(message));
    TEST_ASSERT_EQUAL_HEX32(SECOND_GATEWAY, idemip_icmp_gateway(message + IDEMIP_IPV4_HDR_LEN));
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// RFC 1122 sec 3.2.2.2: "A Redirect message SHOULD be silently discarded if the new gateway address it specifies is not
// on the same connected (sub-) net through which the Redirect arrived". That is each network of the interface.
void test_a_host_takes_a_redirect_on_its_second_network(void)
{
#if IDEMIP_IP4_ADDRESSES > 1u
    second_address();
    bind_receive_path(EMBED_FALSE);
    r_route4(R4_FAR, R4_MASK, SECOND_GATEWAY, 0u, 0u);
    static const embed_u32 better[2] = {0xC6120105u, SECOND_BETTER}; // the first is on no network of the interface
    for (unsigned i = 0u; i < 2u; i++)
    {
        TEST_ASSERT_EQUAL_HEX32(SECOND_GATEWAY, hop_to(R4_FAR));
        const embed_word len = IDEMIP_ICMP_ERR_HDR_LEN + IDEMIP_IPV4_HDR_LEN + 8u;
        (void)icmp_from(SECOND_GATEWAY, SECOND_OWN, len);
        embed_u8 *const ip = r_in + IDEMIP_ETH_HDR_LEN;
        embed_u8 *const message = ip + IDEMIP_IPV4_HDR_LEN;
        const IdemIpIp4Fields quoted = {
            .total_len = 28u, .ttl = 64u, .proto = IDEMIP_IP4_PROTO_UDP, .src = SECOND_OWN, .dst = R4_FAR};
        idemip_ip4_build(message + IDEMIP_ICMP_OFF_QUOTE, &quoted);
        idemip_icmp_build_error(message, (embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, better[i], len);
        arrive(0u, ip, IDEMIP_IPV4_HDR_LEN + len);
    }
    TEST_ASSERT_EQUAL_HEX32(SECOND_BETTER, hop_to(R4_FAR));
#else
    TEST_IGNORE_MESSAGE("an interface has one address in this build");
#endif
}

// --- IPv6 --------------------------------------------------------------------

#if IDEMIP_ENABLE_IPV6
static const embed_u8 *message6(unsigned index, const embed_u8 *src, embed_u8 type, embed_u8 code)
{
    const embed_u8 *const ip = r_sent(index, 0u, r_host_mac[0]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_ICMPV6, idemip_ip6_next_hdr(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r6_host[0], idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(type, ip[IDEMIP_IPV6_HDR_LEN]);
    TEST_ASSERT_EQUAL_UINT8(code, ip[IDEMIP_IPV6_HDR_LEN + 1u]);
    return ip + IDEMIP_IPV6_HDR_LEN;
}
#endif

// RFC 4443 sec 2.2 (b): "If the message is a response to a message sent to any other address", the source is one that
// this node has, and the choice is the one of any other packet to that destination.
void test_an_ipv6_router_sends_the_packet_or_the_message(void)
{
#if IDEMIP_ENABLE_IPV6
    embed_u8 *ip = r_packet6(r6_host[0], r6_host[1], 100u);
    arrive(0u, ip, 140u);
    went_on();
    TEST_ASSERT_EQUAL_UINT8(63u, idemip_ip6_hop_limit(r_sent(0u, 1u, r_host_mac[1])));
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
#if IDEMIP_ENABLE_ICMP_ERRORS
    ip[IDEMIP_IP6_OFF_HOP_LIMIT] = 1u;
    arrive(0u, ip, 140u);
    went_no_further(IDEMIP_DISPATCH_DROP_FORWARD);
    const embed_u8 *msg = message6(1u, r6_own[0], IDEMIP_ICMP6_TIME_EXCEEDED, 0u);
    TEST_ASSERT_EQUAL_MEMORY(ip, msg + 8, 140u);

    r_bind_netif(1u, 1280u);
    arrive(0u, r_packet6(r6_host[0], r6_host[1], 1300u), 1340u);
    msg = message6(2u, r6_own[0], IDEMIP_ICMP6_PACKET_TOO_BIG, 0u);
    TEST_ASSERT_EQUAL_UINT32(
        1280u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT(3u, r_logged);
#endif
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 4861 sec 4.5 has the Redirect from the link-local address of the interface, with a Hop Limit of 255.
//
// RFC 8504 sec 5.4: "Routers MUST support the sending of Redirects, though not necessarily for every individual packet
// (e.g., due to rate limiting)."
void test_an_ipv6_router_redirects_a_host(void)
{
#if IDEMIP_ENABLE_IPV6
    r_learn6(0u, r6_other, r_gateway_mac);
    arrive(0u, r_packet6(r6_host[0], r6_other, 8u), 48u);
    went_on();
    (void)r_sent(0u, 0u, r_gateway_mac);
#if IDEMIP_ENABLE_ICMP_ERRORS
    const embed_u8 *const msg = message6(1u, r6_own_ll[0], IDEMIP_ICMP6_REDIRECT, 0u);
    TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(msg - IDEMIP_IPV6_HDR_LEN));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r6_other, msg + 8, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r6_other, msg + 24, IDEMIP_IP6_ADDR_LEN);
    const Icmp6InRedirectArgs *const given = &IDEMIP_ICMP6_IN_IO(g_icmp6)->redirect_args;
    TEST_ASSERT_EQUAL_UINT32(g_now, given->now_ms);
    TEST_ASSERT_NOT_NULL(given->target_ll);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r_gateway_mac, given->target_ll, IDEMIP_MAC_LEN);

    // The rate limit holds some of these back, and a message that a rule holds back is no error.
    unsigned frames = 0u;
    for (unsigned i = 0u; i < 40u; i++)
    {
        r_logged = 0u;
        arrive(0u, r_packet6(r6_host[0], r6_other, 8u), 48u);
        frames += r_logged;
    }
    TEST_ASSERT_LESS_THAN_UINT(80u, frames);
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_ICMP6_OUT_ERRORS));

    // An interface with no link-local address in use has no source for one.
    r_logged = 0u;
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    nf->addr6_args = (NetifAddr6Args){.addr = r6_own_ll[0],
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = IDEMIP_NETIF_ADDR6_TENTATIVE};
    NetifAddr6.add(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    arrive(0u, r_packet6(r6_host[0], r6_other, 8u), 48u);
    went_on();
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
#endif
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 8504 sec 5.4: "The sending of Redirects SHOULD be disabled by default on routers intended to be deployed on core
// networks." The switch is one of the interface that the packet came by, and the packet goes on.
void test_an_interface_can_send_no_redirect(void)
{
    static const embed_bool off[] = {EMBED_FALSE, EMBED_TRUE, EMBED_FALSE};
#if IDEMIP_ENABLE_IPV4
    r_route4(R4_FAR & R4_MASK, R4_MASK, R4_OTHER0, 0u, 0u);
    r_learn4(0u, R4_OTHER0, r_gateway_mac);
#endif
#if IDEMIP_ENABLE_IPV6
    r_learn6(0u, r6_other, r_gateway_mac);
#endif
    for (unsigned i = 0u; i < 3u; i++)
    {
        const unsigned frames = (IDEMIP_ENABLE_ICMP_ERRORS && !off[i]) ? 2u : 1u;
        seen()->if_args = (DispatchIfArgs){.dma = r.dma[0], .no_redirect = off[i]};
        Dispatch.if_bind(g_dispatch);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
#if IDEMIP_ENABLE_IPV4
        r_logged = 0u;
        arrive(0u, r_datagram4(R4_HOST0, R4_FAR, 0u, 8u), 28u);
        went_on();
        (void)r_sent(0u, 0u, r_gateway_mac);
        TEST_ASSERT_EQUAL_UINT(frames, r_logged);
#endif
#if IDEMIP_ENABLE_IPV6
        r_logged = 0u;
        arrive(0u, r_packet6(r6_host[0], r6_other, 8u), 48u);
        went_on();
        (void)r_sent(0u, 0u, r_gateway_mac);
        TEST_ASSERT_EQUAL_UINT(frames, r_logged);
#endif
        g_now += 10000u; // the rate limit has room for one more message
    }
}

// RFC 4861 sec 7.2.2: "If no Neighbor Advertisement is received after MAX_MULTICAST_SOLICIT solicitations, address
// resolution has failed." Its sender then gets a Destination Unreachable of code 3.
void test_an_ipv6_neighbor_that_does_not_answer_is_unreachable(void)
{
#if IDEMIP_ENABLE_IPV6
    static const RouterAddr6 silent = R6(1u, 0x0Bu);
    arrive(0u, r_packet6(r6_host[0], silent, 8u), 48u);
    went_on();
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_NEIGHBOR_SOLICIT, r_log[0][IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN]);
    for (unsigned i = 0u; i < 8u; i++)
    {
        g_now += 1000u;
        run_tick();
    }
    unsigned messages = 0u;
    for (unsigned i = 0u; i < r_logged; i++)
    {
        if (r_log[i][IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN] != (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT)
        {
            const embed_u8 *const msg =
                message6(i, r6_own[0], IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_ADDR_UNREACH);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(r6_host[0], idemip_ip6_src(msg + 8), IDEMIP_IP6_ADDR_LEN);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(silent, idemip_ip6_dst(msg + 8), IDEMIP_IP6_ADDR_LEN);
            messages++;
        }
    }
    TEST_ASSERT_EQUAL_UINT((unsigned)IDEMIP_ENABLE_ICMP_ERRORS, messages);
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 4293 sec 5 has ipSystemStatsInAddrErrors for a packet that a host does not take.
//
// RFC 4861 sec 8.3: "A host MUST NOT send Redirect messages."
void test_an_ipv6_host_does_not_forward(void)
{
#if IDEMIP_ENABLE_IPV6
    const embed_u8 *const ip = r_packet6(r6_host[0], r6_host[1], 8u);
    bind_receive_path(EMBED_FALSE);
    arrive(0u, ip, 48u);
    went_no_further(IDEMIP_DISPATCH_DROP_IP_ADDRESS);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
    bind_receive_path(EMBED_TRUE);
    arrive(0u, ip, 48u);
    went_on();
    TEST_ASSERT_EQUAL_UINT(1u, r_logged);
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 4862 sec 5.4: "Other packets addressed to the tentative address should be silently discarded." The address is not
// one of another host, so a router does not forward the packet to its own link. A duplicate address is one that another
// node has, so the packet is for that node.
void test_a_packet_for_a_tentative_address_of_the_router_does_not_go_on(void)
{
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 states[2] = {IDEMIP_NETIF_ADDR6_TENTATIVE, IDEMIP_NETIF_ADDR6_DUPLICATE};
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    for (unsigned i = 0u; i < 2u; i++)
    {
        nf->addr6_args = (NetifAddr6Args){.addr = r6_host[1],
                                          .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                          .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                          .state = states[i],
                                          .index = 1u};
        NetifAddr6.add(r.netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
        arrive(0u, r_packet6(r6_host[0], r6_host[1], 8u), 48u);
        TEST_ASSERT_EQUAL_UINT(i, r_logged);
        TEST_ASSERT_EQUAL_UINT32(1u, r_count(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
    }
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 8200 sec 4: "Extension headers (except for the Hop-by-Hop Options header) are not processed, inserted, or deleted
// by any node along a packet's delivery path". RFC 9673 sec 5.1: "A router MUST NOT drop a packet solely because it
// contains an Extension Header carrying Hop-by-Hop options", and sec 5.2: "Skipped options do not need to be verified."
// So a router sends a packet on with a header that only the destination reads, whatever is in it.
//
// RFC 8504 sec 5.2: "any forwarding node along an IPv6 packet's path, which forwards the packet for any reason, SHOULD
// do so regardless of any extension headers that are present."
// RFC 9673 sec 5.2: "and it SHOULD skip the remaining options using the"
void test_a_malformed_extension_header_does_not_stop_a_packet(void)
{
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 headers[] = {IDEMIP_IP6_NH_HOPOPT, IDEMIP_IP6_NH_DSTOPTS};
    for (unsigned i = 0u; i < 2u; i++)
    {
        embed_u8 *const ip = r_packet6(r6_host[0], r6_host[1], 8u);
        embed_u8 *const header = ip + IDEMIP_IPV6_HDR_LEN;
        ip[IDEMIP_IP6_OFF_NEXT_HDR] = headers[i];
        mmgr_buf_zero(header, 8u);
        header[0] = IDEMIP_IP6_NH_UDP;
        header[2] = IDEMIP_IP6_OPT_PADN;
        header[3] = 200u; // an option that runs past its header
        arrive(0u, ip, 48u);
        went_on();
        TEST_ASSERT_EQUAL_MEMORY(header, r_sent(i, 1u, r_host_mac[1]) + IDEMIP_IPV6_HDR_LEN, 8u);
    }
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_IP6_IN_HDR_ERRORS));
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// RFC 9673 sec 5.2: a router that cannot process an option treats it as one whose action bits are 00, whatever they
// are. Sec 5.2.1 has the same for a Router Alert of a protocol that the router has no interest in.
//
// RFC 9673 sec 5.1: "it MUST forward the packet normally based on the remaining Extension Header(s) after the Hop-by-
// Hop Options header."
// RFC 9673 sec 5.2: "it SHOULD behave in the same way specified for an unrecognized Option Type when the action bits
// are set to"
// RFC 9673 sec 5.2: "so that if a router is unable to process a specific Hop- by-Hop option (or is not configured to do
// so), it SHOULD behave in the same way"
// RFC 9673 sec 8: "Instead, it SHOULD behave in the same way specified for an unrecognized Option Type"
// RFC 9673 sec 5.2.1: "the router implementation SHOULD forward this packet subject to all normal policies and
// forwarding rules."
void test_a_hop_by_hop_option_does_not_stop_a_packet(void)
{
#if IDEMIP_ENABLE_IPV6
    // The option is one of the host that sent the packet.
    wire_audit_excused = 1u << WIRE_IP6_HOP_OPTION;
    static const embed_u8 types[] = {0x3Eu, 0x7Eu, 0xBEu, 0xFEu, IDEMIP_IP6_OPT_ROUTER_ALERT};
    for (unsigned i = 0u; i < EMBED_SIZEOF(types); i++)
    {
        embed_u8 *const ip = r_packet6(r6_host[0], r6_host[1], 8u);
        embed_u8 *const header = ip + IDEMIP_IPV6_HDR_LEN;
        ip[IDEMIP_IP6_OFF_NEXT_HDR] = IDEMIP_IP6_NH_HOPOPT;
        mmgr_buf_zero(header, 8u);
        header[0] = IDEMIP_IP6_NH_UDP;
        header[2] = types[i];
        header[3] = IDEMIP_IP6_OPT_ROUTER_ALERT_LEN;
        header[6] = IDEMIP_IP6_OPT_PADN;
        arrive(0u, ip, 48u);
        went_on();
        TEST_ASSERT_EQUAL_MEMORY(header, r_sent(i, 1u, r_host_mac[1]) + IDEMIP_IPV6_HDR_LEN, 8u);
    }
    TEST_ASSERT_EQUAL_UINT32(0u, r_count(IDEMIP_STAT_IP6_IN_HDR_ERRORS));
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// --- multicast -----------------------------------------------------------------------------------------------------

#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
#define GROUP4 0xEF010203u
static const embed_u8 g_group4[IDEMIP_QUERIER_ADDR_LEN] = {0xEFu, 1u, 2u, 3u};
static const embed_u8 g_group6[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x0Eu, [15] = 0x77u};
static embed_u8 *g_querier;
static embed_u8 *g_igmp;

// The router part of the group protocols on both links, and the ticks until its first queries went.
static void multicast_router(void)
{
    idemip_test_borrow(&g_querier, IDEMIP_QUERIER_BORROW, idemip_owner_querier);
    QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
    Querier.clear(g_querier);
    idemip_test_borrow(&g_igmp, IDEMIP_IGMP_BORROW, idemip_owner_igmp);
    Igmp.clear(g_igmp);
    q->bind_args = (QuerierBindArgs){.output = r.output, .igmp = g_igmp, .mld6 = r.mld6};
    Querier.bind(g_querier);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, q->status);
    IDEMIP_FORWARD_IO(r.forward)->bind_args.querier = g_querier;
    Forward.bind(r.forward);
    bind_receive_path(EMBED_TRUE);
    seen()->bind_args.group.querier = g_querier;
    seen()->bind_args.group.igmp = g_igmp;
    Dispatch.bind(g_dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        r_bind_forward_if(i);
        seen()->if_args = (DispatchIfArgs){.dma = r.dma[i], .index = i};
        Dispatch.if_bind(g_dispatch);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
        for (embed_u8 version = 4u; version <= 6u; version += 2u)
        {
            q->if_args = (QuerierIfArgs){.now_ms = g_now, .netif = i, .ip_version = version, .on = EMBED_TRUE};
            Querier.if_set(g_querier);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, q->status);
        }
    }
    bind_tick(g_dispatch);
    IDEMIP_TICK_IO(g_tick)->bind_args.querier = g_querier;
    Tick.bind(g_tick);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        IDEMIP_TICK_IO(g_tick)->if_args = (TickIfArgs){
            .dma = r.dma[i], .nd6 = r.nd6[i], .out = g_out[i], .out_cap = IDEMIP_ETH_FRAME_MAX, .index = i};
        Tick.if_bind(g_tick);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(g_tick)->status);
    }
    run_tick();
}

// The frames that went by a port to the MAC address of a group.
static unsigned copies(unsigned from, embed_u8 port, const embed_u8 *mac)
{
    unsigned count = 0u;
    for (unsigned i = from; i < r_logged; i++)
    {
        count += (r_log_if[i] == port && idemip_bytes_eq(r_log[i], mac, IDEMIP_MAC_LEN)) ? 1u : 0u;
    }
    return count;
}

static embed_bool g_igmp_named; // the case names the source of the next message
static embed_u32 g_igmp_source;

// An IGMP message of the host on @p port: an IGMPv2 one, or an IGMPv3 Report with one record and one source at most.
static void igmp_from(embed_u8 port, embed_u8 type, embed_u8 record, embed_u32 source)
{
    const embed_bool v3 = (embed_bool)(type == (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V3);
    const embed_word len = v3 ? 16u + ((source != 0u) ? 4u : 0u) : 8u;
    const embed_u32 host = g_igmp_named ? g_igmp_source : (port == 0u) ? R4_HOST0 : R4_HOST1;
    embed_u8 *const ip = r_datagram4(host, v3 ? IDEMIP_IGMP_V3_ROUTERS : GROUP4, 4u, len);
    static const embed_u8 alert[4] = {IDEMIP_IP4_OPT_RA, 4u, 0u, 0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV4_HDR_LEN, .src = alert, .bytes = 4u);
    idemip_ip4_set_proto(ip, IDEMIP_IGMP_IP_PROTO);
    idemip_ip4_set_ttl(ip, 1u);
    idemip_ip4_recksum(ip);
    embed_u8 *const m = ip + 24;
    mmgr_buf_zero(m, len);
    m[0] = type;
    if (v3)
    {
        m[7] = 1u;
        m[8] = record;
        m[11] = (source != 0u) ? 1u : 0u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + 12, .val = GROUP4, .width = MMGR_ENDIAN_32);
        if (source != 0u)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + 16, .val = source, .width = MMGR_ENDIAN_32);
        }
    }
    else
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + 4, .val = GROUP4, .width = MMGR_ENDIAN_32);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + 2, .val = idemip_cksum(m, len), .width = MMGR_ENDIAN_16);
    arrive(port, ip, 24u + len);
}

// A datagram of the group from @p source, which comes by @p port.
static void group_from(embed_u8 port, embed_u32 source, embed_u8 ttl)
{
    embed_u8 *const ip = r_datagram4(source, GROUP4, 0u, 8u);
    idemip_ip4_set_ttl(ip, ttl);
    idemip_ip4_recksum(ip);
    arrive(port, ip, 28u);
}

static const embed_u8 g_mac4[IDEMIP_MAC_LEN] = {0x01u, 0u, 0x5Eu, 1u, 2u, 3u};
static const embed_u8 g_mac6[IDEMIP_MAC_LEN] = {0x33u, 0x33u, 0u, 0u, 0u, 0x77u};
#endif

#if IDEMIP_ENABLE_IPV6
// The parts of a packet that a host reads and a router does not.
typedef struct
{
    embed_u8 next; // the Next Header of the packet
    embed_u8 drop; // a host does not take it
    embed_u8 at[16];
} Transit;

static const Transit g_transit[] = {
    // Hop-by-Hop Options with an unknown option whose two high bits are 10: discard, and a message (RFC 8200 sec 4.2).
    {0u, 1u, {17u, 0u, 0x9Fu, 4u, 1u, 2u, 3u, 4u}},
    // The Router Alert, with a value that nobody assigned, and then Pad1 and PadN.
    {0u, 0u, {17u, 0u, 5u, 2u, 0xFFu, 0xFFu, 1u, 0u, 0xC0u, 1u, 0xC0u, 2u, 0u, 24u}},
    // UDP with no checksum, with a wrong one, and with a length that ends ahead of the packet.
    {17u, 1u, {0xC0u, 1u, 0xC0u, 2u, 0u, 32u, 0u, 0u}},
    {17u, 1u, {0xC0u, 1u, 0xC0u, 2u, 0u, 32u, 0x12u, 0x34u}},
    {17u, 1u, {0xC0u, 1u, 0xC0u, 2u, 0u, 12u, 0x12u, 0x34u, 9u, 9u, 9u, 9u, 0xC0u, 0xC1u, 200u, 2u}},
    // TCP with a Data Offset of one word, a wrong checksum, and each bit of the ACE field.
    {6u, 1u, {0xC0u, 1u, 0xC0u, 2u, 0u, 0u, 0u, 1u, 0u, 0u, 0u, 1u, 0x11u, 0xD0u}},
    // A first fragment whose chain does not end in it (RFC 7112 sec 5).
    {44u, 1u, {60u, 0u, 0u, 1u, 1u, 2u, 3u, 4u, 17u, 9u, 1u, 1u}},
};
#define TRANSIT_BYTES 32u

static embed_u8 *transit(unsigned index, const embed_u8 *dst, embed_u32 label)
{
    embed_u8 *const ip = r_packet6(r6_host[0], dst, TRANSIT_BYTES);
    ip[IDEMIP_IP6_OFF_NEXT_HDR] = g_transit[index].next;
    // Explicit casts narrow each part of the label to its octet.
    ip[1] = (embed_u8)((ip[1] & 0xF0u) | (label >> 16));
    ip[2] = (embed_u8)(label >> 8);
    ip[3] = (embed_u8)label;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV6_HDR_LEN, .src = g_transit[index].at, .bytes = 16u);
    return ip;
}
#endif

// A router sends each of these on, one time, to the same neighbor, with the Hop Limit alone changed. It does not read
// the options, the header of UDP or of TCP, the chain of a fragment, or the Flow Label.
//
// RFC 9868 sec 16: "UDP Options are no exception and are specified here as "MUST NOT be altered in transit"."
void test_a_router_sends_on_what_it_does_not_read(void)
{
#if IDEMIP_ENABLE_IPV6
    // The options are ones of the host that sent the packet.
    wire_audit_excused = (1u << WIRE_UDP_UNSAFE) | (1u << WIRE_IP6_HOP_OPTION);
    static const embed_u32 labels[3] = {0u, 1u, 0xFFFFFu};
    for (unsigned i = 0u; i < EMBED_SIZEOF(g_transit) / EMBED_SIZEOF(g_transit[0]); i++)
    {
        for (unsigned l = 0u; l < 3u; l++)
        {
            r_logged = 0u;
            embed_u8 *const ip = transit(i, r6_host[1], labels[l]);
            arrive(0u, ip, IDEMIP_IPV6_HDR_LEN + TRANSIT_BYTES);
            went_on();
            TEST_ASSERT_EQUAL_UINT(1u, r_logged);
            idemip_ip6_set_hop_limit(ip, 63u);
            TEST_ASSERT_EQUAL_MEMORY(ip, r_sent(0u, 1u, r_host_mac[1]), IDEMIP_IPV6_HDR_LEN + TRANSIT_BYTES);
        }
    }
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// The same packets to an address of the router. It is a host for these, reads them, and takes none that a host refuses.
void test_a_router_reads_the_same_packets_when_they_are_for_itself(void)
{
#if IDEMIP_ENABLE_IPV6
    for (unsigned i = 0u; i < EMBED_SIZEOF(g_transit) / EMBED_SIZEOF(g_transit[0]); i++)
    {
        r_logged = 0u;
        arrive(0u, transit(i, r6_own[0], 0u), IDEMIP_IPV6_HDR_LEN + TRANSIT_BYTES);
        TEST_ASSERT_EQUAL_HEX32(0u, g_last.act & IDEMIP_DISPATCH_ACT_FORWARD);
        if (g_transit[i].drop != 0u)
        {
            TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, g_last.drop);
        }
#if IDEMIP_ENABLE_ICMP_ERRORS
        if (i == 0u)
        {
            (void)message6(0u, r6_own[0], IDEMIP_ICMP6_PARAMETER_PROBLEM, 2u);
        }
#endif
    }
#else
    TEST_IGNORE_MESSAGE("IPv6 is off");
#endif
}

// The router asks each link in both protocols, from its own address, with the lifetime and the option of the protocol.
//
// RFC 9776 sec 4: "Every IGMP message described in this document is sent with an IP Time-to-Live of 1, IP Precedence of
// Internetwork Control (e.g., Type of Service 0xc0), and carries an IP Router Alert option [RFC2113] in its IP header."
// RFC 9777 sec 5.1.14: "All MLDv2 Queries MUST be sent with a valid IPv6 link-local source address."
// RFC 9777 sec 7.6.2: "All MLDv2 queries MUST be sent with the fe80::/64 link-local source address prefix."
// RFC 3590 sec 4: "MLD Query messages MUST be sent with a valid link-local address as the IPv6 source address."
void test_a_multicast_router_asks_each_link(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u8 all4[IDEMIP_MAC_LEN] = {0x01u, 0u, 0x5Eu, 0u, 0u, 1u};
    static const embed_u8 all6[IDEMIP_MAC_LEN] = {0x33u, 0x33u, 0u, 0u, 0u, 1u};
    multicast_router();
    for (embed_u8 port = 0u; port < 2u; port++)
    {
        TEST_ASSERT_EQUAL_UINT(1u, copies(0u, port, all4));
        TEST_ASSERT_EQUAL_UINT(1u, copies(0u, port, all6));
    }
    for (unsigned i = 0u; i < r_logged; i++)
    {
        const embed_u8 *const ip = r_log[i] + IDEMIP_ETH_HDR_LEN;
        if ((ip[0] >> 4) == 4u)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, 36u));
            TEST_ASSERT_EQUAL_HEX32((r_log_if[i] == 0u) ? R4_OWN0 : R4_OWN1, idemip_ip4_src(ip));
            TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip4_ttl(ip));
            TEST_ASSERT_EQUAL_UINT8(2u, idemip_ip4_proto(ip));
            TEST_ASSERT_EQUAL_HEX8(0xC0u, idemip_ip4_tos(ip));
            TEST_ASSERT_TRUE(idemip_ip4_router_alert(ip));
            TEST_ASSERT_TRUE(idemip_cksum_valid(ip + 24, 12u));
        }
        else
        {
            TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip6_hop_limit(ip));
            TEST_ASSERT_EQUAL_HEX8_ARRAY(r6_own_ll[r_log_if[i]], idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
            TEST_ASSERT_EQUAL_HEX16(0u,
                                    idemip_icmp6_cksum_compute(ip + 48, 28u, idemip_ip6_src(ip), idemip_ip6_dst(ip)));
        }
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A datagram of a group goes to a link when a host there asks for the group, and to no other link. It stops when the
// host leaves and nobody answers.
//
// RFC 1812 sec 5.2.8: "A router SHOULD implement the multicast router part of IGMP."
// RFC 1812 sec 5.3.10: "An IP router SHOULD support forwarding of IP multicast packets, based either on static
// multicast routes or on routes dynamically determined by a multicast routing protocol (e.g., DVMRP [ROUTE:9])."
void test_a_group_goes_to_the_links_that_asked(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    multicast_router();
    unsigned from = r_logged;
    group_from(0u, R4_HOST0, 9u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(from, r_logged, "nobody asked for the group");
    went_no_further(IDEMIP_DISPATCH_DROP_IP_ADDRESS);

    igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2, 0u, 0u);
    from = r_logged;
    group_from(0u, R4_HOST0, 9u);
    went_on();
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, g_mac4));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, copies(from, 0u, g_mac4), "the link that it came by has it already");
    const embed_u8 *const out = r_log[from] + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(out, 28u));
    TEST_ASSERT_EQUAL_UINT8(8u, idemip_ip4_ttl(out));
    TEST_ASSERT_EQUAL_HEX32(R4_HOST0, idemip_ip4_src(out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r_in + IDEMIP_ETH_HDR_LEN + 20u, out + 20, 8u);

    // One that must stay on its link, one from the wrong side, and one that ends its life here.
    from = r_logged;
    group_from(0u, R4_HOST0, 1u);
    TEST_ASSERT_EQUAL_UINT(from, r_logged);
    group_from(0u, R4_HOST1, 9u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(from, r_logged, "its source is behind the other link");
    group_from(1u, R4_HOST1, 9u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(from, r_logged, "the other link has no listener");

    // The host leaves. The router asks about the group at once, and one second later, and then it stops.
    igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_LEAVE, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, g_mac4));
    from = r_logged;
    group_from(0u, R4_HOST0, 9u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, copies(from, 1u, g_mac4), "the group goes on while the router asks");
    g_now += IDEMIP_QUERIER_LMQI_MS;
    from = r_logged;
    run_tick();
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, g_mac4));
    g_now += IDEMIP_QUERIER_LMQI_MS;
    run_tick();
    from = r_logged;
    group_from(0u, R4_HOST0, 9u);
    TEST_ASSERT_EQUAL_UINT(from, r_logged);
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// The time of a group ends between two ticks. The datagram that comes next stays, and no tick has cleaned the table
// yet.
void test_a_group_ends_at_its_time_and_not_at_the_next_tick(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    multicast_router();
    const embed_u32 lives =
        (IDEMIP_IGMP_ROBUSTNESS * IDEMIP_IGMP_QUERY_INTERVAL_MS) + (2u * IDEMIP_QUERIER_RESPONSE_MS);
    for (embed_u32 late = 0u; late < 2u; late++)
    {
        igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2, 0u, 0u);
        g_now += lives - 1u + late;
        const unsigned from = r_logged;
        group_from(0u, R4_HOST0, 9u);
        TEST_ASSERT_EQUAL_UINT(1u - late, copies(from, 1u, g_mac4));
        TEST_ASSERT_EQUAL((late == 0u), (g_last.act & IDEMIP_DISPATCH_ACT_FORWARD) != 0u);
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// The router part gives its own time to the send path, for a caller that has no other unit do it.
void test_a_query_goes_out_at_the_time_of_its_tick(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    multicast_router();
    const unsigned from = r_logged;
    g_now += IDEMIP_IGMP_QUERY_INTERVAL_MS;
    IDEMIP_OUTPUT_IO(r.output)->now_ms = 0u;
    IDEMIP_QUERIER_IO(g_querier)->tick_args.now_ms = g_now;
    Querier.tick(g_querier);
    TEST_ASSERT_EQUAL_UINT(from + 1u, r_logged);
    TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_OUTPUT_IO(r.output)->now_ms);
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// The wait of a tick is the one of the router part where nothing else has work.
void test_the_wait_of_a_tick_has_the_next_query(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    multicast_router();
    TickIo *const ti = IDEMIP_TICK_IO(g_tick);
    embed_u32 least = IDEMIP_TIMEOUT_FOREVER;
    embed_bool equal = EMBED_FALSE;
    unsigned turns = 0u;
    while (turns < 40u && !equal)
    {
        turns++;
        ti->open_args = (TickOpenArgs){.now_ms = g_now};
        Tick.wait(g_tick);
        IDEMIP_QUERIER_IO(g_querier)->tick_args.now_ms = g_now;
        Querier.wait(g_querier);
        least = IDEMIP_QUERIER_IO(g_querier)->until_ms;
        TEST_ASSERT_TRUE(ti->until_ms <= least);
        equal = (embed_bool)(least != 0u && ti->until_ms == least);
        g_now += ti->until_ms;
        run_tick();
    }
    TEST_ASSERT_TRUE_MESSAGE(equal, "no wait was the one to the next Query");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(g_now - ROUTER_NOW, IDEMIP_IGMP_QUERY_INTERVAL_MS / 4u, "the first interval");
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A host that names its sources gets those alone.
//
// RFC 9776 sec 6: "a multicast router to also learn which sources are of interest to neighboring systems, for packets
// sent to any particular multicast address."
// RFC 4607 sec 5.1: "A router that receives an IP datagram with a source-specific destination address MUST silently
// drop it unless a neighboring host or router has communicated a desire to receive packets sent from the source and to
// the destination address of the received packet."
void test_a_group_goes_from_the_sources_that_a_host_named(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    multicast_router();
    igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V3, (embed_u8)IDEMIP_IGMP_ALLOW, R4_HOST0);
    unsigned from = r_logged;
    group_from(0u, R4_HOST0, 9u);
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, g_mac4));
    from = r_logged;
    group_from(0u, R4_HOST0 + 1u, 9u);
    TEST_ASSERT_EQUAL_UINT(from, r_logged);
    igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V3, (embed_u8)IDEMIP_IGMP_TO_EX, R4_HOST0);
    from = r_logged;
    group_from(0u, R4_HOST0 + 1u, 9u);
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, g_mac4));
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A source route whose next step is a group that a host asked for, on an interface that takes source routes and on one
// that does not. No copy goes to the group. The same route to a host goes on by the first interface alone, so the case
// sees a datagram that goes.
// RFC 4607 sec 7.4: "An SSM router SHOULD by default disallow source routing to an SSM destination address."
void test_no_source_route_leads_to_a_group(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    static const embed_u8 group[2][4] = {{232u, 1u, 2u, 3u}, {231u, 1u, 2u, 3u}};
    static const embed_u8 source[4] = {R4_HOST0 >> 24, (R4_HOST0 >> 16) & 0xFFu, (R4_HOST0 >> 8) & 0xFFu,
                                       R4_HOST0 & 0xFFu};
    multicast_router();
    for (unsigned c = 0u; c < 4u; c++)
    {
        const embed_u8 *const to = group[c & 1u];
        IDEMIP_QUERIER_IO(g_querier)->record_args = (QuerierRecordArgs){.group = to,
                                                                        .sources = source,
                                                                        .now_ms = g_now,
                                                                        .nsrc = 1u,
                                                                        .netif = 1u,
                                                                        .ip_version = 4u,
                                                                        .type = (embed_u8)IDEMIP_QUERIER_ALLOW};
        Querier.record(g_querier);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_QUERIER_IO(g_querier)->status);
        seen()->if_args = (DispatchIfArgs){.dma = r.dma[0], .source_routing = (embed_bool)(c >= 2u)};
        Dispatch.if_bind(g_dispatch);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, seen()->status);
        // Explicit cast narrows the read to its width.
        const embed_u32 dst = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = to, .width = MMGR_ENDIAN_32);
        const unsigned from = r_logged;
        arrive(0u, routed(dst, R4_FAR, 8u), 40u);
        for (unsigned i = from; i < r_logged; i++)
        {
            TEST_ASSERT_NOT_EQUAL_HEX32(dst, idemip_ip4_dst(r_log[i] + IDEMIP_ETH_HDR_LEN));
        }
        const unsigned again = r_logged;
        arrive(0u, routed(R4_HOST1, R4_FAR, 8u), 40u);
        TEST_ASSERT_EQUAL_UINT((c >= 2u) ? 1u : 0u, copies(again, 1u, r_host_mac[1]));
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A Query of another router, in IGMPv3 or shorter.
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
static void query_from(embed_u32 source, embed_u32 dst, embed_u8 code, embed_word len, embed_u8 ttl)
{
    embed_u8 *const ip = r_datagram4(source, dst, 4u, len);
    static const embed_u8 alert[4] = {IDEMIP_IP4_OPT_RA, 4u, 0u, 0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV4_HDR_LEN, .src = alert, .bytes = 4u);
    idemip_ip4_set_proto(ip, IDEMIP_IGMP_IP_PROTO);
    idemip_ip4_set_ttl(ip, ttl);
    idemip_ip4_recksum(ip);
    embed_u8 *const m = ip + 24;
    mmgr_buf_zero(m, len);
    m[0] = (embed_u8)IDEMIP_IGMP_TYPE_QUERY;
    m[1] = code;
    if (dst != IDEMIP_IGMP_ALL_SYSTEMS)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + 4, .val = dst, .width = MMGR_ENDIAN_32);
    }
    if (len >= 12u)
    {
        m[8] = 2u;
        m[9] = 0x89u; // 200 seconds
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + 2, .val = idemip_cksum(m, len), .width = MMGR_ENDIAN_16);
    arrive(0u, ip, 24u + len);
}
#endif

// RFC 9776 sec 6: "On each interface over which this protocol is being run, the router MUST enable reception of
// multicast address 224.0.0.22 from all sources (and MUST perform the group member part of IGMPv3 for that address on
// that interface)." RFC 9777 sec 7: "On each interface over which this protocol is being run, the router MUST enable
// reception of the link-scope "all MLDv2-capable routers" multicast address from all sources and MUST perform the
// Multicast Address Listener part of MLDv2 for that address on that interface."
void test_a_multicast_router_is_a_member_of_its_own_group(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u8 routers6[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 2u, [15] = 0x16u};
    multicast_router();
    QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
    // The first Report of each membership goes a moment after the call, and not at once.
    IDEMIP_IGMP_IO(g_igmp)->tick_args.now_ms = g_now;
    Igmp.wait(g_igmp);
    TEST_ASSERT_UINT32_WITHIN(500u, 501u, IDEMIP_IGMP_IO(g_igmp)->until_ms);
    IDEMIP_MLD6_IO(r.mld6)->tick_args.now_ms = g_now;
    Mld6.wait(r.mld6);
    TEST_ASSERT_UINT32_WITHIN(500u, 501u, IDEMIP_MLD6_IO(r.mld6)->until_ms);
    for (unsigned off = 0u; off < 2u; off++)
    {
        for (embed_u8 port = 0u; port < 2u; port++)
        {
            IDEMIP_IGMP_IO(g_igmp)->group_args = (IgmpGroupArgs){.group = IDEMIP_IGMP_V3_ROUTERS, .netif = port};
            Igmp.find(g_igmp);
            TEST_ASSERT_EQUAL(off == 0u, IDEMIP_IGMP_IO(g_igmp)->status == IDEMIP_OK);
            IDEMIP_MLD6_IO(r.mld6)->group_args = (Mld6GroupArgs){.group = routers6, .netif = port};
            Mld6.find(r.mld6);
            TEST_ASSERT_EQUAL(off == 0u, IDEMIP_MLD6_IO(r.mld6)->status == IDEMIP_OK);
            for (embed_u8 version = 4u; version <= 6u; version += 2u)
            {
                q->if_args = (QuerierIfArgs){.now_ms = g_now, .netif = port, .ip_version = version};
                Querier.if_set(g_querier);
            }
        }
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// RFC 9776 sec 6.6.2: "If a router receives an older version General Query, it MUST use the oldest version of IGMP on
// the network." RFC 9776 sec 7.3.1: "If a router is not explicitly configured to use IGMPv1 or IGMPv2 and receives an
// IGMPv1 Query or IGMPv2 General Query, it SHOULD log a warning." RFC 9776 sec 7.3.1: "These warnings MUST be
// rate-limited." RFC 9776 sec 9.1: "Routers SHOULD NOT forward Queries."
void test_a_query_of_another_router(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u8 all4[IDEMIP_MAC_LEN] = {0x01u, 0u, 0x5Eu, 0u, 0u, 1u};
    multicast_router();
    const QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
    igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2, 0u, 0u);
    unsigned from = r_logged;
    query_from(R4_HOST0, GROUP4, 10u, 12u, 9u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, copies(from, 1u, g_mac4), "a Query stays on its link");
    // The router asks the send path for its own address, at the time of the message.
    IDEMIP_OUTPUT_IO(r.output)->now_ms = 0u;
    query_from(R4_HOST0, GROUP4, 10u, 12u, 1u);
    TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_OUTPUT_IO(r.output)->now_ms);
    // An older version, one time in each Query Interval, and a length that no version has.
    query_from(R4_HOST0, IDEMIP_IGMP_ALL_SYSTEMS, 0u, 8u, 1u);
    TEST_ASSERT_TRUE(q->warn);
    query_from(R4_HOST0, IDEMIP_IGMP_ALL_SYSTEMS, 100u, 8u, 1u);
    TEST_ASSERT_FALSE(q->warn);
    query_from(R4_HOST0, IDEMIP_IGMP_ALL_SYSTEMS, 100u, 10u, 1u);
    TEST_ASSERT_FALSE(q->warn);
    g_now += IDEMIP_IGMP_QUERY_INTERVAL_MS;
    query_from(R4_HOST0, IDEMIP_IGMP_ALL_SYSTEMS, 100u, 8u, 1u);
    TEST_ASSERT_TRUE(q->warn);
    // A lower address takes over the first link, and the second one has this router still.
    while (g_now != 0u && copies(from, 0u, all4) == 0u)
    {
        g_now += IDEMIP_IGMP_QUERY_INTERVAL_MS / 4u;
        run_tick();
    }
    query_from(R4_OWN0 - 1u, IDEMIP_IGMP_ALL_SYSTEMS, 100u, 12u, 1u);
    from = r_logged;
    for (unsigned i = 0u; i < 4u; i++)
    {
        g_now += IDEMIP_IGMP_QUERY_INTERVAL_MS / 4u;
        run_tick();
    }
    TEST_ASSERT_EQUAL_UINT(0u, copies(from, 0u, all4));
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, all4));
    // It said 200 seconds, two times, and half of the Query Response Interval.
    g_now += 405000u - IDEMIP_IGMP_QUERY_INTERVAL_MS;
    run_tick();
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 0u, all4));
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// RFC 9776 sec 9.2: "Ignore the Report if you cannot identify the source address of the packet as belonging to a
// network assigned to the interface on which the packet was received." RFC 9776 sec 9.2: "Report messages with a source
// address of 0.0.0.0 SHOULD be accepted on any interface." RFC 9776 sec 9.3: "State- Change Report messages with a
// source address of 0.0.0.0 SHOULD be accepted on any interface." RFC 9776 sec 4.2.14: "Routers MUST accept a report
// with a source address of 0.0.0.0."
// RFC 4607 sec 7.3: "A router SHOULD verify that the source of a subscription request is a valid address for the
// interface on which it was received."
void test_a_report_from_no_host_of_the_link(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u32 source[3] = {R4_FAR, R4_HOST0, 0u};
    for (unsigned i = 0u; i < 3u; i++)
    {
        setUp();
        multicast_router();
        g_igmp_source = source[i];
        g_igmp_named = EMBED_TRUE;
        igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V3, (embed_u8)IDEMIP_IGMP_TO_EX, 0u);
        g_igmp_named = EMBED_FALSE;
        const unsigned from = r_logged;
        group_from(0u, R4_HOST0, 9u);
        TEST_ASSERT_EQUAL_UINT((i == 2u) ? 1u : 0u, copies(from, 1u, g_mac4));
    }
    // A receive path with no interface table knows no network of its link.
    setUp();
    multicast_router();
    seen()->bind_args.netif = EMBED_NULL;
    Dispatch.bind(g_dispatch);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        seen()->if_args = (DispatchIfArgs){.dma = r.dma[i], .index = i};
        Dispatch.if_bind(g_dispatch);
    }
    igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2, 0u, 0u);
    IDEMIP_QUERIER_IO(g_querier)->find_args =
        (QuerierFindArgs){.group = g_group4, .source = g_group4, .now_ms = g_now, .netif = 1u, .ip_version = 4u};
    Querier.find(g_querier);
    TEST_ASSERT_FALSE(IDEMIP_QUERIER_IO(g_querier)->view.forward);
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// The cases in which no copy of a group goes, and no message goes back. A host asked for the group on each link.
//
// RFC 4291 sec 2.5.6: "Routers must not forward any packets with Link-Local source or destination addresses to other
// links."
// RFC 1812 sec 5.3.11: "MUST NOT send packets out that interface, except for datagrams originated by the router"
void test_a_group_that_does_not_go_on(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    for (unsigned c = 0u; c < 14u; c++)
    {
        setUp();
        multicast_router();
        QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
        for (embed_u8 part = 0u; part < 4u; part++)
        {
            const embed_bool six = (embed_bool)((part & 1u) != 0u);
            q->record_args = (QuerierRecordArgs){.group = six ? g_group6 : g_group4,
                                                 .now_ms = g_now,
                                                 .netif = (embed_u8)(part >> 1),
                                                 .ip_version = six ? 6u : 4u,
                                                 .type = (embed_u8)IDEMIP_IGMP_IS_EX};
            Querier.record(g_querier);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, q->status);
        }
        const embed_bool six = (embed_bool)(c >= 7u);
        static const embed_u8 local[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u, [15] = 0x99u};
        const embed_u8 *source = (c == 8u) ? local : (c == 9u) ? r6_host[1] : (c == 10u) ? r6_far : r6_host[0];
        IdemIpIp6BuildArgs head = {
            .src = source, .dst = g_group6, .payload_len = 8u, .next_hdr = 17u, .hop_limit = (c == 7u) ? 1u : 9u};
        ForwardIo *const fw = IDEMIP_FORWARD_IO(r.forward);
        embed_u8 *const ip = r_datagram4(R4_HOST0, GROUP4, 4u, 8u);
        embed_u8 packet[48] = {0u};
        idemip_ip6_build(packet, &head);
        if (c == 1u || c == 2u)
        {
            // A Timestamp option in error, or one that the rule of the application drops.
            const embed_u8 stamp[4] = {IDEMIP_IP4_OPT_TS, 4u, 6u, 0u};
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + 20, .src = stamp, .bytes = 4u);
            idemip_ip4_recksum(ip);
            if (c == 2u)
            {
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
                fw->bind_args.timestamps = IDEMIP_IP4_OPTION_DROP;
#endif
                Forward.bind(r.forward);
                r_bind_forward_if(0u);
                r_bind_forward_if(1u);
            }
        }
        if (c == 3u || c == 11u)
        {
            // The other interface does not forward.
            Forward.bind(r.forward);
            r_bind_forward_if(0u);
        }
        if (c == 4u || c == 12u)
        {
            // Neither version has its forwarding unit.
            fw->bind_args.ip4_forward = EMBED_NULL;
            fw->bind_args.ip6_forward = EMBED_NULL;
            Forward.bind(r.forward);
            r_bind_forward_if(0u);
            r_bind_forward_if(1u);
        }
        if (c == 5u)
        {
            // The interface that it came by does not forward.
            Forward.bind(r.forward);
            r_bind_forward_if(1u);
        }
        if (c == 6u || c == 13u)
        {
            // The other link is down, or the send path has no place.
            IDEMIP_NETIF_IO(r.netif)->if_args =
                (NetifIfArgs){.clear = (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, .index = 1u};
            Netif.set_flags(r.netif);
            r_room[1] = 0u;
        }
        const unsigned from = r_logged;
        arrive(0u, six ? packet : ip, six ? 48u : 32u);
        const embed_bool good = (embed_bool)(c == 0u);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(good ? 1u : 0u, copies(from, 1u, six ? g_mac6 : g_mac4), "a copy of the group");
        TEST_ASSERT_EQUAL_UINT_MESSAGE(from + (good ? 1u : 0u), r_logged, "no message goes back for a group");
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A ring that is full holds as many datagrams as the send path has rows. The next copy is lost, as each other datagram
// is.
void test_a_group_with_no_place_in_the_send_path(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    for (unsigned six = 0u; six < 2u; six++)
    {
        setUp();
        multicast_router();
        QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
        q->record_args = (QuerierRecordArgs){.group = (six != 0u) ? g_group6 : g_group4,
                                             .now_ms = g_now,
                                             .netif = 1u,
                                             .ip_version = (six != 0u) ? 6u : 4u,
                                             .type = (embed_u8)IDEMIP_IGMP_IS_EX};
        Querier.record(g_querier);
        embed_u8 packet[48] = {0u};
        const IdemIpIp6BuildArgs head = {
            .src = r6_host[0], .dst = g_group6, .payload_len = 8u, .next_hdr = 17u, .hop_limit = 9u};
        idemip_ip6_build(packet, &head);
        r_room[1] = 0u;
        const unsigned from = r_logged;
        for (unsigned i = 0u; i <= IDEMIP_OUTPUT_DATAGRAMS; i++)
        {
            const embed_u8 *const ip = (six != 0u) ? packet : r_datagram4(R4_HOST0, GROUP4, 0u, 8u);
            arrive(0u, ip, (six != 0u) ? 48u : 28u);
            TEST_ASSERT_EQUAL(i < IDEMIP_OUTPUT_DATAGRAMS, (g_last.act & IDEMIP_DISPATCH_ACT_FORWARD) != 0u);
        }
        r_room[1] = 100u;
        for (unsigned i = 0u; i < 4u; i++)
        {
            run_tick();
        }
        TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS, copies(from, 1u, (six != 0u) ? g_mac6 : g_mac4));

        // The interface that it comes by forwards IPv4 alone.
        IDEMIP_FORWARD_IO(r.forward)->if_args = (ForwardIfArgs){.index = 0u};
        Forward.if_bind(r.forward);
        const unsigned after = r_logged;
        arrive(0u, (six != 0u) ? packet : r_datagram4(R4_HOST0, GROUP4, 0u, 8u), (six != 0u) ? 48u : 28u);
        TEST_ASSERT_EQUAL_UINT((six != 0u) ? 0u : 1u, copies(after, 1u, (six != 0u) ? g_mac6 : g_mac4));
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// This node is a member too. It has the datagram, and the other link has its copy.
void test_a_router_that_is_a_member_has_the_group_too(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    multicast_router();
    IDEMIP_IGMP_IO(g_igmp)->group_args = (IgmpGroupArgs){.group = GROUP4, .now_ms = g_now, .netif = 0u};
    Igmp.join(g_igmp);
    IDEMIP_MLD6_IO(r.mld6)->group_args = (Mld6GroupArgs){.group = g_group6, .now_ms = g_now, .netif = 0u};
    Mld6.join(r.mld6);
    igmp_from(1u, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2, 0u, 0u);
    QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
    q->record_args = (QuerierRecordArgs){
        .group = g_group6, .now_ms = g_now, .netif = 1u, .ip_version = 6u, .type = (embed_u8)IDEMIP_IGMP_IS_EX};
    Querier.record(g_querier);
    unsigned from = r_logged;
    embed_u32 before = r_count(IDEMIP_STAT_IP4_IN_DELIVERS);
    embed_u8 *const ip = r_datagram4(R4_HOST0, GROUP4, 0u, 8u);
    idemip_ip4_set_proto(ip, OURS);
    idemip_ip4_recksum(ip);
    arrive(0u, ip, 28u);
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, g_mac4));
    TEST_ASSERT_EQUAL_UINT32(before + 1u, r_count(IDEMIP_STAT_IP4_IN_DELIVERS));
    TEST_ASSERT_TRUE((g_last.act & IDEMIP_DISPATCH_ACT_FORWARD) != 0u);

    // A datagram for one host goes its way as before.
    from = r_logged;
    arrive(0u, r_datagram4(R4_HOST0, R4_HOST1, 0u, 8u), 28u);
    (void)r_sent(from, 1u, r_host_mac[1]);

    // A Hop-by-Hop Options header that is longer, or that has another protocol behind it, is no MLD.
    for (unsigned c = 0u; c < 3u; c++)
    {
        embed_u8 packet[72] = {0u};
        const IdemIpIp6BuildArgs head = {
            .src = r6_host[0], .dst = g_group6, .payload_len = 32u, .next_hdr = IDEMIP_IP6_NH_HOPOPT, .hop_limit = 9u};
        idemip_ip6_build(packet, &head);
        packet[40] = (c == 0u) ? 17u : IDEMIP_IP6_NH_ICMPV6;
        packet[41] = (c == 1u) ? 1u : 0u;
        packet[42] = 1u; // PadN, to the end of the header
        packet[43] = (c == 1u) ? 12u : 4u;
        packet[48] = (c == 2u) ? 128u : 0u;
        from = r_logged;
        before = r_count(IDEMIP_STAT_IP6_IN_FORW_DATAGRAMS);
        arrive(0u, packet, 72u);
        TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, g_mac6));
        // RFC 4293 counts there what this node is not the destination of, and it is a member of the group.
        TEST_ASSERT_EQUAL_UINT32(before, r_count(IDEMIP_STAT_IP6_IN_FORW_DATAGRAMS));
    }
    // The wait of the tick has the timers of the router part.
    g_now += 1u;
    IDEMIP_TICK_IO(g_tick)->open_args = (TickOpenArgs){.now_ms = g_now};
    Tick.wait(g_tick);
    IDEMIP_QUERIER_IO(g_querier)->tick_args.now_ms = g_now;
    Querier.wait(g_querier);
    const embed_u32 alone = IDEMIP_QUERIER_IO(g_querier)->until_ms;
    TEST_ASSERT_TRUE(alone > 0u && alone < IDEMIP_IGMP_QUERY_INTERVAL_MS / 4u);
    TEST_ASSERT_TRUE(IDEMIP_TICK_IO(g_tick)->until_ms <= alone);
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
// The three parts of the router other than the one of @p version on the first link are off.
static void one_part_alone(embed_u8 version)
{
    for (embed_u8 part = 0u; part < 4u; part++)
    {
        const embed_u8 of = ((part & 1u) != 0u) ? 6u : 4u;
        if (part > 1u || of != version)
        {
            IDEMIP_QUERIER_IO(g_querier)->if_args =
                (QuerierIfArgs){.now_ms = g_now, .netif = (embed_u8)(part >> 1), .ip_version = of};
            Querier.if_set(g_querier);
        }
    }
}
#endif

// Each form of a Query, over both protocols. The timer of the other querier tells what the router read.
void test_each_form_of_a_query(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u8 low[2][IDEMIP_QUERIER_ADDR_LEN] = {{0xC0u, 0u, 2u, 0u}, {0xFEu, 0x80u}};
    static const embed_u8 high[2][IDEMIP_QUERIER_ADDR_LEN] = {{0xC0u, 0u, 2u, 0xFEu}, {0xFEu, 0x80u, [15] = 0xFEu}};
    typedef struct
    {
        embed_bool higher;
        embed_bool older;
        embed_bool cut;
        embed_u8 qrv;
        embed_u8 qqic;
        embed_u8 nsrc;
        embed_u32 other_ms;
    } Form;
    const embed_u32 half = IDEMIP_QUERIER_RESPONSE_MS / 2u;
    const Form forms[] = {
        {.qrv = 3u, .qqic = 60u, .other_ms = (3u * 60000u) + half},
        {.qrv = 1u, .qqic = 0x89u, .other_ms = 200000u + half},
        {.other_ms = (IDEMIP_IGMP_ROBUSTNESS * IDEMIP_IGMP_QUERY_INTERVAL_MS) + half},
        {.older = EMBED_TRUE, .other_ms = (IDEMIP_IGMP_ROBUSTNESS * IDEMIP_IGMP_QUERY_INTERVAL_MS) + half},
        {.higher = EMBED_TRUE, .qrv = 3u, .qqic = 60u},
        {.nsrc = 1u, .qrv = 3u, .qqic = 60u}, // a General Query has no source
        {.nsrc = 1u, .cut = EMBED_TRUE, .qrv = 3u, .qqic = 60u},
    };
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        const embed_bool six = (embed_bool)(version == 6u);
        const embed_word tail = six ? 24u : 8u;
        const embed_word width = six ? 16u : 4u;
        for (unsigned i = 0u; i < EMBED_SIZEOF(forms) / EMBED_SIZEOF(forms[0]); i++)
        {
            setUp();
            multicast_router();
            QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
            one_part_alone(version); // the wait has the timers of this one alone
            embed_u8 m[64] = {six ? (embed_u8)IDEMIP_ICMP6_MLD_QUERY : (embed_u8)IDEMIP_IGMP_TYPE_QUERY};
            m[tail] = forms[i].qrv;
            m[tail + 1u] = forms[i].qqic;
            m[tail + 3u] = forms[i].nsrc;
            const embed_word whole = (embed_word)(tail + 4u + (forms[i].nsrc * width));
            q->message_args =
                (QuerierMessageArgs){.msg = m,
                                     .from = forms[i].higher ? high[six] : low[six],
                                     .now_ms = g_now,
                                     .len = forms[i].older ? tail : (embed_word)(whole - (forms[i].cut ? 1u : 0u)),
                                     .ip_version = version};
            Querier.message(g_querier);
            q->tick_args.now_ms = g_now;
            Querier.wait(g_querier);
            const embed_u32 next = IDEMIP_IGMP_QUERY_INTERVAL_MS / 4u;
            TEST_ASSERT_EQUAL_UINT32((forms[i].other_ms != 0u) ? forms[i].other_ms : next, q->until_ms);
        }
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A Query of another router about a group and one source lowers the timer of that source, and of no other.
//
// RFC 9776 sec 6.6.1: "When a router sends or receives a query with a clear Suppress Router-Side Processing flag, it
// must update its timers to reflect the correct timeout values for the group or sources being queried."
void test_a_query_of_one_source_lowers_its_timer(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u8 sources[8] = {0xC0u, 0u, 2u, 9u, 0xC0u, 0u, 2u, 10u};
    static const embed_u8 from[4] = {0xC0u, 0u, 2u, 0xFEu};
    multicast_router();
    QuerierIo *const q = IDEMIP_QUERIER_IO(g_querier);
    q->record_args = (QuerierRecordArgs){.group = g_group4,
                                         .sources = sources,
                                         .now_ms = g_now,
                                         .nsrc = 2u,
                                         .ip_version = 4u,
                                         .type = (embed_u8)IDEMIP_IGMP_ALLOW};
    Querier.record(g_querier);
    embed_u8 m[16] = {(embed_u8)IDEMIP_IGMP_TYPE_QUERY, 10u, 0u, 0u, 0xEFu, 1u, 2u, 3u, 2u, 125u, 0u, 1u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = m + 12, .src = sources, .bytes = 4u);
    q->message_args = (QuerierMessageArgs){.msg = m, .from = from, .now_ms = g_now, .len = 16u, .ip_version = 4u};
    Querier.message(g_querier);
    for (unsigned i = 0u; i < 2u; i++)
    {
        q->find_args =
            (QuerierFindArgs){.group = g_group4, .source = sources + (i * 4u), .now_ms = g_now, .ip_version = 4u};
        Querier.find(g_querier);
        TEST_ASSERT_EQUAL(i == 0u, q->view.source_ms == IDEMIP_QUERIER_LMQT_MS);
    }
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// A Query that finds no place in the ring waits, and it goes one time. On a link with no address of this router none
// goes.
void test_a_query_that_finds_no_place_waits(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u8 all4[IDEMIP_MAC_LEN] = {0x01u, 0u, 0x5Eu, 0u, 0u, 1u};
    multicast_router();
    unsigned from = r_logged;
    // Each row of the send path has a datagram that the full ring holds.
    r_room[0] = 0u;
    for (embed_u32 i = 0u; i <= IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        IDEMIP_OUTPUT_IO(r.output)->now_ms = g_now;
        IDEMIP_OUTPUT_IO(r.output)->send4_args = (OutputSend4Args){
            .payload = r_in, .dst = R4_HOST0, .payload_len = 8u, .proto = OURS, .netif = IDEMIP_OUTPUT_NETIF_ANY};
        Output.send4(r.output);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_OUTPUT_IO(r.output)->status);
    g_now += IDEMIP_IGMP_QUERY_INTERVAL_MS / 4u;
    run_tick();
    IDEMIP_QUERIER_IO(g_querier)->tick_args.now_ms = g_now;
    Querier.wait(g_querier);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_QUERIER_IO(g_querier)->until_ms);
    TEST_ASSERT_EQUAL_UINT(0u, copies(from, 0u, all4));
    r_room[0] = 100u;
    run_tick();
    run_tick();
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 0u, all4));

    IDEMIP_NETIF_IO(r.netif)->addr4_args = (NetifAddr4Args){.index = 0u};
    Netif.set_addr4(r.netif);
    from = r_logged;
    g_now += IDEMIP_IGMP_QUERY_INTERVAL_MS;
    run_tick();
    TEST_ASSERT_EQUAL_UINT(0u, copies(from, 0u, all4));
    TEST_ASSERT_EQUAL_UINT(1u, copies(from, 1u, all4));
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// The same for IPv6, with a Report of MLDv1, which goes to the group itself.
void test_a_group_of_ipv6_goes_to_the_links_that_asked(void)
{
#if IDEMIP_RUNS_QUERIER && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
    static const embed_u8 host[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u, [15] = 0x99u};
    multicast_router();
    embed_u8 packet[72];
    for (unsigned asked = 0u; asked < 2u; asked++)
    {
        const IdemIpIp6BuildArgs data = {
            .src = r6_host[0], .dst = g_group6, .payload_len = 8u, .next_hdr = 17u, .hop_limit = 9u};
        mmgr_buf_zero(packet, EMBED_SIZEOF(packet));
        idemip_ip6_build(packet, &data);
        const unsigned from = r_logged;
        arrive(0u, packet, 48u);
        TEST_ASSERT_EQUAL_UINT(asked, copies(from, 1u, g_mac6));
        TEST_ASSERT_EQUAL_UINT(0u, copies(from, 0u, g_mac6));
        if (asked != 0u)
        {
            TEST_ASSERT_EQUAL_UINT8(8u, idemip_ip6_hop_limit(r_log[from] + IDEMIP_ETH_HDR_LEN));
        }
        static const embed_u8 alert[8] = {IDEMIP_IP6_NH_ICMPV6, 0u, 5u, 2u, 0u, 0u, 1u, 0u};
        const IdemIpIp6BuildArgs head = {
            .src = host, .dst = g_group6, .payload_len = 32u, .next_hdr = IDEMIP_IP6_NH_HOPOPT, .hop_limit = 1u};
        mmgr_buf_zero(packet, EMBED_SIZEOF(packet));
        idemip_ip6_build(packet, &head);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet + 40, .src = alert, .bytes = 8u);
        packet[48] = (embed_u8)IDEMIP_ICMP6_MLD_REPORT;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet + 56, .src = g_group6, .bytes = 16u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = packet + 50,
                   .val = idemip_icmp6_cksum_compute(packet + 48, 24u, host, g_group6), .width = MMGR_ENDIAN_16);
        arrive(1u, packet, 72u);
    }
    (void)g_group4;
#else
    TEST_IGNORE_MESSAGE("the build has no multicast router");
#endif
}

// The entry for a datagram that no next hop took has the guard of each entry.
void test_the_entry_with_no_borrow_does_nothing(void)
{
    Dispatch.undelivered(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
}
