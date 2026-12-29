// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A router with two interfaces, as a whole receive path, send path, forwarding unit and tick. The suite puts one frame
// at an interface and runs the tick. It takes no decision of a router.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/phase_step.h"
#include "test/support/router.h"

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
    seen()->bind_args.mld6 = r.mld6;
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

// The entry for a datagram that no next hop took has the guard of each entry.
void test_the_entry_with_no_borrow_does_nothing(void)
{
    Dispatch.undelivered(EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(0u, r_logged);
}
