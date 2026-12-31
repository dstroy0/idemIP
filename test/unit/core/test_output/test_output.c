// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The send path of IPv4, from a payload to the frames of the ring. Two interfaces have a ring each, and the engine of
// each ring keeps a copy of every frame that it gets.

#include "src/arp/arp.h"
#include "src/arp/arp_table.h"
#include "src/core/dispatch.h"
#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/core/tick.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmp.h"
#include "src/icmp/icmp_in.h"
#include "src/icmp/icmp_probe.h"
#include "src/igmp/igmp.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ipv4.h"
#include "src/netif/dma.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/pmtu/pmtu4.h"
#include "src/raw/raw_pcb.h"

#include "src/arp/arp_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/vlan_defines.h"
#include "src/ip/ipv4_defines.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include "support/time_given.h"
#include "support/wire_audit.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_OUTPUT_BORROW + 16))
static embed_u8 *work;
#define STATS_BYTES ((embed_word)(IDEMIP_STATS_BORROW))
static embed_u8 *stats_mem;
#define NETIF_BYTES ((embed_word)(IDEMIP_NETIF_BORROW))
static embed_u8 *netif_mem;
#define LOOPIF_BYTES ((embed_word)(IDEMIP_LOOPIF_BORROW))
static embed_u8 *loopif_mem;
#define VLAN_BYTES ((embed_word)(IDEMIP_VLAN_BORROW))
static embed_u8 *vlan_mem;
#define ARP_BYTES ((embed_word)(IDEMIP_ARP_BORROW))
static embed_u8 *arp_mem;
#define IP4_ADDR_BYTES ((embed_word)(IDEMIP_IP4_ADDR_BORROW))
static embed_u8 *ip4_addr_mem;
#define ROUTE_BYTES ((embed_word)(IDEMIP_IP4_ROUTE_BORROW))
static embed_u8 *route_mem;
#if IDEMIP_ENABLE_IP4_IDENT
#define IDENT_BYTES ((embed_word)(IDEMIP_IP4_IDENT_BORROW))
static embed_u8 *ident_mem;
#endif
#define DMA_BYTES ((embed_word)(IDEMIP_DMA_BORROW))
static embed_u8 *dma_mem[2];
#define DISPATCH_BYTES ((embed_word)(IDEMIP_DISPATCH_BORROW))
static embed_u8 *dispatch_mem;
#define TICK_BYTES ((embed_word)(IDEMIP_TICK_BORROW))
static embed_u8 *tick_mem;
#define ICMP_IN_BYTES ((embed_word)(IDEMIP_ICMP_IN_BORROW))
static embed_u8 *icmp_in_mem;
#define RAW_BYTES ((embed_word)(IDEMIP_RAW_PCB_BORROW))
static embed_u8 *raw_mem;
#if IDEMIP_ENABLE_ICMP_PROBE
#define PROBE_BYTES ((embed_word)(IDEMIP_ICMP_PROBE_BORROW))
static embed_u8 *probe_mem;
#endif
#define PMTU4_BYTES ((embed_word)(IDEMIP_PMTU4_BORROW))
static embed_u8 *pmtu4_mem;
#define PHY_BYTES ((embed_word)(IDEMIP_PHY_BORROW))
static embed_u8 *phy_mem;

ParsMemoriaeInternae(rx_bufs, IDEMIP_RX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(tx0_bufs, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(tx1_bufs, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);

// RFC 5737 has the three networks for documentation.
#define IP0 0xC0000201u
#define PEER0 0xC0000209u
#define PEER1 0xC000020Au
#define PEER2 0xC000020Bu
#define GW0 0xC00002FEu
#define IP1 0xC6336401u
#define PEER_IF1 0xC6336409u
#define FAR 0xCB007105u
#define MASK 0xFFFFFF00u
#define NOW 5000u
#define OTHER 0xCB007100u // a network behind a router of the second interface

static const embed_u8 g_mac[2][IDEMIP_MAC_LEN] = {{0x02, 0, 0, 0, 0, 0x01}, {0x02, 0, 0, 0, 0, 0x02}};
static const embed_u8 g_peer_mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 0x09};
static const embed_u8 g_gw_mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 0xFE};
static const embed_u8 g_bcast[IDEMIP_MAC_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
static embed_u8 g_payload[IDEMIP_OUTPUT_BYTES];

// --- the two engines ---------------------------------------------------------

#define LOG_FRAMES 24u
static embed_u8 g_log[LOG_FRAMES][IDEMIP_ETH_FRAME_MAX];
static embed_word g_log_len[LOG_FRAMES];
static embed_u8 g_log_if[LOG_FRAMES];
static unsigned g_logged;
static unsigned g_room[2];
static unsigned g_late_room; // buffers that the first engine has free right after it refused a claim
static unsigned g_claims[2];
static unsigned g_refused; // the claims that found no buffer in a ring
static embed_u8 *g_claimed[2];
static embed_bool g_refuse_commit;

static embed_u8 *tx_base(unsigned port)
{
    return (port == 0u) ? mmgr_pars_storage_tx0_bufs : mmgr_pars_storage_tx1_bufs;
}

static embed_u8 *port_claim(unsigned port, embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_room[port] == 0u)
    {
        g_refused++;
        g_room[port] = g_late_room;
        g_late_room = 0u;
        return EMBED_NULL;
    }
    g_room[port]--;
    g_claimed[port] =
        tx_base(port) + ((embed_word)(g_claims[port] & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
    g_claims[port]++;
    return g_claimed[port];
}

static embed_bool port_commit(unsigned port, embed_word len)
{
    if (g_refuse_commit)
    {
        return EMBED_FALSE;
    }
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(LOG_FRAMES, g_logged, "the log of the engine is full");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_log[g_logged], .src = g_claimed[port], .bytes = len);
    g_log_len[g_logged] = len;
    g_log_if[g_logged] = (embed_u8)port;
    g_logged++;
    return EMBED_TRUE;
}

static embed_u8 *tx_claim0(embed_word len)
{
    return port_claim(0u, len);
}
static embed_u8 *tx_claim1(embed_word len)
{
    return port_claim(1u, len);
}
static embed_bool tx_commit0(embed_word len)
{
    return port_commit(0u, len);
}
static embed_bool tx_commit1(embed_word len)
{
    return port_commit(1u, len);
}
static IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static const embed_u8 *fake_mac(void)
{
    return g_mac[0];
}
static embed_word g_rx_len;
static embed_word no_rx_claim(const embed_u8 **frame)
{
    (void)frame;
    return 0u;
}
static embed_word fake_rx_claim(const embed_u8 **frame)
{
    const embed_word len = g_rx_len;
    *frame = mmgr_pars_storage_rx_bufs;
    g_rx_len = 0u;
    return len;
}
static void fake_rx_open(void)
{
    // One frame at most is here, so a pass needs no bound.
}
static void fake_rx_release(const embed_u8 *frame)
{
    (void)frame;
}
static void fake_cache(const void *at, embed_word len)
{
    (void)at;
    (void)len;
}
static embed_bool fake_mdio_read(embed_u8 addr, embed_u8 reg, embed_u16 *out)
{
    (void)addr;
    (void)reg;
    *out = 0u;
    return EMBED_TRUE;
}
static embed_bool fake_mdio_write(embed_u8 addr, embed_u8 reg, embed_u16 val)
{
    (void)addr;
    (void)reg;
    (void)val;
    return EMBED_TRUE;
}

#define DRIVER(rx_, claim_, commit_)                                                                                   \
    {                                                                                                                  \
        .link = fake_link,                                                                                             \
        .mac = fake_mac,                                                                                               \
        .rx_claim = (rx_),                                                                                             \
        .rx_open = fake_rx_open,                                                                                       \
        .rx_release = fake_rx_release,                                                                                 \
        .tx_claim = (claim_),                                                                                          \
        .tx_commit = (commit_),                                                                                        \
        .cache_invalidate = fake_cache,                                                                                \
        .cache_clean = fake_cache,                                                                                     \
        .mdio_read = fake_mdio_read,                                                                                   \
        .mdio_write = fake_mdio_write,                                                                                 \
    }
static const IdemIpPhyDriver g_drv[2] = {DRIVER(fake_rx_claim, tx_claim0, tx_commit0),
                                         DRIVER(no_rx_claim, tx_claim1, tx_commit1)};

// --- the host ----------------------------------------------------------------

static OutputIo *io(void)
{
    return IDEMIP_OUTPUT_IO(work);
}

static embed_u32 ctr(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

static embed_u32 if_ctr(embed_u8 netif, IdemIpStatsIfCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->if_args.netif = netif;
    IDEMIP_STATS_IO(stats_mem)->if_args.id = id;
    Stats.if_read(stats_mem);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

static void set_flags(embed_u8 index, embed_u16 set, embed_u16 clear)
{
    IDEMIP_NETIF_IO(netif_mem)->if_args.index = index;
    IDEMIP_NETIF_IO(netif_mem)->if_args.set = set;
    IDEMIP_NETIF_IO(netif_mem)->if_args.clear = clear;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

static void set_addr(embed_u8 index, embed_u32 addr, embed_u32 mask, embed_u32 gw)
{
    IDEMIP_NETIF_IO(netif_mem)->addr4_args = (NetifAddr4Args){.addr = addr, .netmask = mask, .gw = gw, .index = index};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

// The interface with its MTU, its flags and its address. The MTU of IPv4 is the one that the interface was bound with.
static void set_mtu(embed_u8 index, embed_u16 mtu)
{
    IDEMIP_NETIF_IO(netif_mem)->bind_args =
        (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac[index], .mtu = mtu, .index = index};
    Netif.bind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    set_flags(index, (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP), 0u);
    set_addr(index, (index == 0u) ? IP0 : IP1, MASK, (index == 0u) ? GW0 : 0u);
}

static void learn(embed_u32 ip, const embed_u8 *mac, embed_u8 netif)
{
    IDEMIP_ARP_IO(arp_mem)->now_ms = NOW;
    IDEMIP_ARP_IO(arp_mem)->add_args =
        (ArpAddArgs){.spa = ip, .sha = mac, .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4, .netif = netif};
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(arp_mem)->status);
}

static void route_add(embed_u32 dst, embed_u32 mask, embed_u32 gw, embed_u8 netif)
{
    IDEMIP_IP4_ROUTE_IO(route_mem)->add_args = (Ip4RouteAddArgs){
        .dst = dst, .netmask = mask, .gw = gw, .netif = netif, .flags = (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY};
    Ip4Route.add(route_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_ROUTE_IO(route_mem)->status);
}

static void bind_if(embed_u8 index, embed_u8 *dma, embed_u16 vid, embed_bool tagged)
{
    io()->if_args = (OutputIfArgs){.dma = dma, .vid = vid, .tagged = tagged, .index = index};
    Output.if_bind(work);
}

static void bind_units(void)
{
    io()->bind_args = (OutputBindArgs){.stats = stats_mem,
                                       .netif = netif_mem,
                                       .loopif = loopif_mem,
                                       .vlan = vlan_mem,
                                       .arp = arp_mem,
                                       .ip4_addr = ip4_addr_mem,
                                       .ip4_route = route_mem,
                                       .pmtu4 = pmtu4_mem};
#if IDEMIP_ENABLE_IP4_IDENT
    io()->bind_args.ip4_ident = ident_mem;
#endif
}

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_output);
    idemip_test_borrow(&stats_mem, STATS_BYTES, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, NETIF_BYTES, idemip_owner_netif);
    idemip_test_borrow(&loopif_mem, LOOPIF_BYTES, idemip_owner_loopif);
    idemip_test_borrow(&vlan_mem, VLAN_BYTES, idemip_owner_vlan);
    idemip_test_borrow(&arp_mem, ARP_BYTES, idemip_owner_arp);
    idemip_test_borrow(&ip4_addr_mem, IP4_ADDR_BYTES, idemip_owner_ip4_addr);
    idemip_test_borrow(&route_mem, ROUTE_BYTES, idemip_owner_ip4_route);
    idemip_test_borrow(&dma_mem[0], DMA_BYTES, idemip_owner_dma);
    idemip_test_borrow(&dma_mem[1], DMA_BYTES, idemip_owner_dma);
    idemip_test_borrow(&phy_mem, PHY_BYTES, idemip_owner_phy);
    idemip_test_borrow(&pmtu4_mem, PMTU4_BYTES, idemip_owner_pmtu4);
    Pmtu4.clear(pmtu4_mem);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = CANARY, .bytes = WORK_BYTES);
    g_logged = 0u;
    g_rx_len = 0u;
    g_late_room = 0u;
    g_refuse_commit = EMBED_FALSE;
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_payload); i++)
    {
        g_payload[i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
    ArpTable.clear(arp_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip4Route.clear(route_mem);
#if IDEMIP_ENABLE_IP4_IDENT
    static const embed_u8 key[64] = {1u, 2u, 3u};
    idemip_test_borrow(&ident_mem, IDENT_BYTES, idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(ident_mem)->key = key;
    IDEMIP_IP4_IDENT_IO(ident_mem)->start = 0u;
    IDEMIP_IP4_IDENT_IO(ident_mem)->now_ms = NOW;
    Ip4Ident.clear(ident_mem);
#endif
    Loopif.clear(loopif_mem);
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 loop6[IDEMIP_IP6_ADDR_LEN] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u};
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.addr6 = loop6;
#endif
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.addr4 = 0x7F000001u;
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 1500u;
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.index = 0u;
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_LOOPIF_IO(loopif_mem)->status);

    Netif.clear(netif_mem);
    Output.clear(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    bind_units();
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        g_room[i] = 100u;
        g_claims[i] = 0u;
        Dma.clear(dma_mem[i]);
        IDEMIP_DMA_IO(dma_mem[i])->bind_args.drv = &g_drv[i];
        IDEMIP_DMA_IO(dma_mem[i])->bind_args.rx_base = mmgr_pars_storage_rx_bufs;
        IDEMIP_DMA_IO(dma_mem[i])->bind_args.tx_base = tx_base(i);
        Dma.bind(dma_mem[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem[i])->status);
        set_mtu(i, 1500u);
        bind_if(i, dma_mem[i], 0u, EMBED_FALSE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
    io()->now_ms = NOW;
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_OUTPUT_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_OUTPUT_BORROW");
    }
}

static IdemIpStatus send_args(const OutputSend4Args *args)
{
    io()->send4_args = *args;
    Output.send4(work);
    return io()->status;
}

static IdemIpStatus send_to(embed_u32 dst, embed_u16 len)
{
    const OutputSend4Args args = {
        .payload = g_payload, .payload_len = len, .dst = dst, .proto = 253u, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    return send_args(&args);
}

static unsigned run_ticks(embed_u32 now_ms)
{
    io()->now_ms = now_ms;
    Output.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    if (io()->bind_args.ip4_route != EMBED_NULL)
    {
        TEST_ASSERT_EQUAL_UINT32(now_ms, IDEMIP_IP4_ROUTE_IO(route_mem)->now_ms);
    }
    const embed_u32 until = io()->until_ms;
    for (unsigned turns = 0u; turns < 64u; turns++)
    {
        Output.tick(work);
        if (io()->status != IDEMIP_OK)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
            TEST_ASSERT_FALSE_MESSAGE(until != 0u && turns != 0u, "the tick had work before the wait ended");
            return turns;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(EMBED_FALSE, "the tick did not end");
    return 0u;
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    io()->now_ms = now_ms;
    Output.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->until_ms;
}

static const embed_u8 *sent_ip(unsigned index)
{
    TEST_ASSERT_LESS_THAN_UINT(g_logged, index);
    return g_log[index] + IDEMIP_ETH_HDR_LEN;
}

// One whole datagram in frame @p index: the addresses, a header that verifies, and the payload.
static void expect_frame(unsigned index, embed_u8 netif, const embed_u8 *mac, embed_u32 src, embed_u32 dst,
                         embed_u16 len)
{
    const embed_u8 *const ip = sent_ip(index);
    TEST_ASSERT_EQUAL_UINT8(netif, g_log_if[index]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac, g_log[index], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[netif], g_log[index] + IDEMIP_MAC_LEN, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV4, idemip_eth_type(g_log[index]));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(g_log_len[index] - IDEMIP_ETH_HDR_LEN)));
    TEST_ASSERT_EQUAL_HEX32(src, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(dst, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT16(idemip_ip4_hdr_len(ip) + len, idemip_ip4_total_len(ip));
    if (len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, ip + idemip_ip4_hdr_len(ip), len);
    }
}

// --- the usual send ----------------------------------------------------------

// RFC 1122 sec 3.3.1.1 (b) sends straight to a host of a connected network, on the interface of that network and from
// its address. RFC 894 has the shortest frame at 46 octets of data, with zeros behind the datagram. The Total Length
// does not count them. RFC 3828 sec 3.4: "The sender IP module MUST NOT pad the IP payload with extra octets".
//
// RFC 1122 sec 2.3.3: "MUST be able to send and receive packets using RFC-894 encapsulation"
// RFC 1122 sec 3.2.1.7: "When a fixed TTL value is used, it MUST be configurable."
// RFC 1122 sec 3.3.1.1: "The host IP layer MUST operate correctly in a minimal network environment, and in particular,
// when there are no gateways."
// RFC 1812 sec 4.2.2.9: "When a fixed TTL value is used, it MUST be configurable."
// RFC 1812 sec 4.2.2.9: "The number SHOULD exceed the typical internet diameter"
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsOutTransmits MUST be counted here."
void test_a_datagram_to_a_neighbor_goes_out_at_once(void)
{
    learn(PEER0, g_peer_mac, 0u);
    learn(PEER_IF1, g_peer_mac, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 10u));
    TEST_ASSERT_EQUAL_UINT16(1u, io()->frames);
    TEST_ASSERT_EQUAL_HEX32(IP0, io()->path.src);
    TEST_ASSERT_EQUAL_HEX32(PEER0, io()->path.next_hop);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->path.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER_IF1, 100u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 10u);
    expect_frame(1u, 1u, g_peer_mac, IP1, PEER_IF1, 100u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, idemip_ip4_ttl(sent_ip(0u)));
    TEST_ASSERT_EQUAL_HEX8(0u, idemip_ip4_tos(sent_ip(0u)));
    TEST_ASSERT_EQUAL_UINT8(253u, idemip_ip4_proto(sent_ip(0u)));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ETH_HDR_LEN + 46u, g_log_len[0]);
    for (embed_word i = 30u; i < 46u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, sent_ip(0u)[i], "RFC 894 pads with octets of zero");
    }
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_OUT_TRANSMITS));
    TEST_ASSERT_EQUAL_UINT32(150u, ctr(IDEMIP_STAT_IP4_OUT_OCTETS));
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(1u, IDEMIP_STAT_IF_OUT_UCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ETH_HDR_LEN + 120u + IDEMIP_ETH_FCS_LEN, if_ctr(1u, IDEMIP_STAT_IF_OUT_OCTETS));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
}

// The fields that the caller has a choice of are the ones in the header.
//
// RFC 791 sec 3.1: "Bit 0: reserved, must be zero"
//
// RFC 791 sec 3.2: "it must be careful to send well-formed datagrams"
// RFC 1122 sec 3.2.1.6: "The IP layer MUST provide a means for the transport layer to set the TOS field of every
// datagram that is sent; the default is all zero bits."
// RFC 1122 sec 3.2.1.7: "The IP layer MUST provide a means for the transport layer to set the TTL field of every
// datagram that is sent."
// RFC 1122 sec 3.2.1.8: "There MUST be a means for the transport layer to specify IP options to be included in
// transmitted IP datagrams (see Section 3.4)."
// RFC 1122 sec 4.1.3.2: "An application MUST be able to specify IP options to be sent in its UDP datagrams, and UDP
// MUST pass these options to the IP layer."
// RFC 1812 sec 4.2.2.3: "A router MUST NOT set either of these bits to one in datagrams originated by the router."
// RFC 1812 sec 4.2.2.9: "the IP layer MUST provide a means for the transport layer to set the TTL field of every
// datagram that is sent."
void test_the_header_has_what_the_caller_asked_for(void)
{
    static const embed_u8 alert[4] = {IDEMIP_IP4_OPT_RA, 4u, 0u, 0u};
    learn(PEER0, g_peer_mac, 0u);
    const OutputSend4Args args = {.payload = g_payload,
                                  .options = alert,
                                  .dst = PEER0,
                                  .src = IP0,
                                  .payload_len = 24u,
                                  .options_len = 4u,
                                  .proto = 2u,
                                  .tos = 0xC0u,
                                  .ttl = 7u,
                                  .netif = 0u,
                                  // Explicit cast narrows the read to its width.
                                  .df = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 24u);
    const embed_u8 *const ip = sent_ip(0u);
    TEST_ASSERT_EQUAL_UINT8(24u, idemip_ip4_hdr_len(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(alert, ip + IDEMIP_IPV4_HDR_LEN, 4u);
    TEST_ASSERT_EQUAL_HEX8(0xC0u, idemip_ip4_tos(ip));
    TEST_ASSERT_EQUAL_UINT8(7u, idemip_ip4_ttl(ip));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_IP4_FLAG_DF,
                            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ip + IDEMIP_IP4_OFF_FLAGS_FRAG,
                                                  .width = MMGR_ENDIAN_16));
}

// RFC 6864 sec 4.3: no two datagrams that can be fragmented have one Identification. sec 4.1 frees one with DF from it.
// RFC 6864 sec 4.1: "The IPv4 ID field MUST NOT be used for purposes other than fragmentation and reassembly."
// RFC 6864 sec 4.2: "The IPv4 ID of non-atomic datagrams MUST NOT be reused when sending a copy of an earlier
// non-atomic datagram." RFC 6864 sec 4.3: "Sources emitting non-atomic datagrams MUST NOT repeat IPv4 ID values within
// one MDL for a given source address/destination address/protocol tuple."
void test_each_datagram_that_can_be_fragmented_has_its_own_identification(void)
{
    learn(PEER0, g_peer_mac, 0u);
    for (unsigned i = 0u; i < 8u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 8u));
        for (unsigned before = 0u; before < i; before++)
        {
            TEST_ASSERT_NOT_EQUAL_UINT16(idemip_ip4_id(sent_ip(before)), idemip_ip4_id(sent_ip(i)));
        }
    }
}

// RFC 6864 sec 5.2 has the source limit its rate. The datagram is then the caller's still, and nothing counts it.
void test_a_datagram_with_no_identification_left_is_busy(void)
{
#if IDEMIP_ENABLE_IP4_IDENT
    learn(PEER0, g_peer_mac, 0u);
    IDEMIP_IP4_IDENT_IO(ident_mem)->now_ms = NOW;
    for (embed_u32 i = 0u; i < 65536u; i++)
    {
        Ip4Ident.take(ident_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_IDENT_IO(ident_mem)->status);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, send_to(PEER0, 8u));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    const OutputSend4Args atomic = {
        .payload = g_payload, .payload_len = 8u, .dst = PEER0, .netif = IDEMIP_OUTPUT_NETIF_ANY, .df = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_args(&atomic), "sec 4.1 has no limit for an atomic datagram");
    io()->now_ms = NOW + IDEMIP_IP4_IDENT_MDL_MS;
    learn(PEER0, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 8u));
#endif
}

// --- the hardware address ----------------------------------------------------

// RFC 1122 sec 2.3.2.2: the datagram waits for the answer, and goes out with no step of its transport.
//
// RFC 1122 sec 2.4: "The link layer MUST NOT report a Destination Unreachable error to IP solely because there is no
// ARP cache entry for a destination."
// RFC 1812 sec 3.3.2: "The link layer MUST NOT report a Destination Unreachable error to IP solely because there is no
// ARP cache entry for a destination; it SHOULD queue up to a small number of datagrams breifly while performing the ARP
// request/reply sequence"
// RFC 1042 sec 0: "must be done via the dynamic discovery procedure of the Address Resolution Protocol (ARP) [2]."
// RFC 1042 sec 0: "It must also use ARP to translate Internet addresses to IEEE 802 addresses when needed."
void test_a_datagram_waits_for_the_hardware_address(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    TEST_ASSERT_EQUAL_UINT16(0u, io()->frames);
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + 10u));
    IDEMIP_ARP_IO(arp_mem)->now_ms = NOW;
    ArpTable.tick(arp_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ARP_IO(arp_mem)->status, "a REQUEST is due");
    TEST_ASSERT_EQUAL_HEX32(PEER0, IDEMIP_ARP_IO(arp_mem)->ip);
    learn(PEER0, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 20u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 60u);
}

// sec 2.3.2.2 has the latest datagram saved for each address. The one before it is a discard, by RFC 4293 sec 5.
void test_the_latest_datagram_is_the_one_that_waits(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 80u));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    learn(PEER0, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 80u);
}

// The answer came in, and no tick ran before the next send. The first datagram waits for nothing now, so it is not one
// to replace.
void test_a_datagram_with_an_answer_is_not_replaced(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    learn(PEER0, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 80u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 60u);
    expect_frame(1u, 0u, g_peer_mac, IP0, PEER0, 80u);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
}

// A host that does not answer holds no row against the others: with each row in use, the oldest one that waits gives
// way.
void test_a_host_that_does_not_answer_blocks_no_other(void)
{
    for (embed_u32 i = 0u; i <= IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        io()->now_ms = NOW + i;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER1 + i, (embed_u16)(50u + i)));
    }
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    learn(PEER1, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, run_ticks(NOW + 10u), "the first one gave way");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER1 + IDEMIP_OUTPUT_DATAGRAMS + 1u, 90u));
    learn(PEER1 + 1u, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, run_ticks(NOW + 10u), "the second one gave way after it");
    learn(PEER1 + IDEMIP_OUTPUT_DATAGRAMS, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 10u));
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER1 + IDEMIP_OUTPUT_DATAGRAMS, (embed_u16)(50u + IDEMIP_OUTPUT_DATAGRAMS));
}

// RFC 3927 sec 3.2: one link-local address on two links is two hosts, so a datagram for each one waits by itself.
void test_one_address_on_two_links_is_two_datagrams(void)
{
    static const embed_u32 both = 0xA9FE0909u;
    OutputSend4Args args = {.payload = g_payload, .payload_len = 40u, .dst = both, .netif = 0u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    args.netif = 1u;
    args.payload_len = 50u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_UINT32((IDEMIP_OUTPUT_DATAGRAMS > 1u) ? 0u : 1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    learn(both, g_peer_mac, 1u);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    expect_frame(0u, 1u, g_peer_mac, IP1, both, 50u);
}

// An interface that goes down ends the datagram that waits on it, and one that nobody bound has no part in a path.
//
// RFC 1812 sec 3.3.6: "A router MUST have a mechanism to allow routing software to determine whether a physical
// interface is available to send packets or not"
void test_an_interface_that_goes_down_ends_its_datagram(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, 0u);
    IDEMIP_NETIF_IO(netif_mem)->if_args.index = 1u;
    Netif.unbind(netif_mem);
    learn(PEER0, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 60u);
}

// A row waits no longer than ARP asks. The datagram is then a discard, and the row is free.
void test_a_datagram_with_no_answer_is_discarded(void)
{
    const embed_u32 longest = (embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u;
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(NOW));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    TEST_ASSERT_EQUAL_UINT32(longest, wait_at(NOW));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + longest - 1u));
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + longest));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    learn(PEER0, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + longest));
}

// --- the next hop ------------------------------------------------------------

// RFC 1122 sec 3.3.1.1 (c): the frame goes to the gateway, and the datagram to its destination. A row of the table
// comes before the gateway of an interface.
void test_a_far_destination_goes_through_a_gateway(void)
{
    learn(GW0, g_gw_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_HEX32(GW0, io()->path.next_hop);
    expect_frame(0u, 0u, g_gw_mac, IP0, FAR, 40u);
    learn(PEER_IF1, g_peer_mac, 1u);
    route_add(FAR & MASK, MASK, PEER_IF1, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    expect_frame(1u, 1u, g_peer_mac, IP1, FAR, 40u);
    // An interface that the caller names has its own gateway.
    const OutputSend4Args args = {.payload = g_payload, .payload_len = 40u, .dst = FAR, .netif = 0u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(2u, 0u, g_gw_mac, IP0, FAR, 40u);
    const OutputSend4Args same = {.payload = g_payload, .payload_len = 40u, .dst = FAR, .netif = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&same));
    expect_frame(3u, 1u, g_peer_mac, IP1, FAR, 40u);
    bind_units();
    io()->bind_args.ip4_route = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_to(FAR, 40u), "a host with no table has the gateway still");
    expect_frame(4u, 0u, g_gw_mac, IP0, FAR, 40u);
}

// ipSystemStatsOutNoRoutes. An interface that is down reaches nothing.
//
// RFC 791 sec 3.3: "On unsuccessful returns, a reasonable report must be made as to the cause of the problem"
void test_a_destination_with_no_route_is_refused(void)
{
    set_addr(0u, IP0, MASK, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
    set_addr(0u, IP0, MASK, GW0);
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(PEER0, 40u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
    route_add(FAR & MASK, MASK, GW0, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_to(FAR, 40u), "the interface of the route is down");
    const OutputSend4Args args = {.payload = g_payload, .payload_len = 40u, .dst = PEER_IF1, .netif = 0u};
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_args(&args), "the caller named the one that is down");
    TEST_ASSERT_EQUAL_UINT32(5u, ctr(IDEMIP_STAT_IP4_OUT_NO_ROUTES));
    TEST_ASSERT_EQUAL_UINT32(5u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// RFC 3927 sec 2.6.2: a link-local destination, or a link-local source, never goes to a router. The sender asks for the
// destination itself. RFC 3927 sec 2.6.2: "the sender MUST ARP for the destination address and then send its packet
// directly to the destination on the same physical link".
//
// RFC 3927 sec 2.6.2: "This MUST be done whether the interface is configured with a Link-Local or a routable IPv4
// address."
// RFC 3927 sec 2.6.2: "The host MUST NOT send a packet with an IPv4 Link-Local destination address to any router for
// forwarding."
// RFC 3927 sec 2.6.2: "then it MUST ARP for the destination address and then send its packet, with an IPv4 Link-Local
// source address and a routable destination IPv4 address, directly to its destination on the same physical link."
// RFC 3927 sec 2.6.2: "The host MUST NOT send the packet to any router for forwarding."
// RFC 3927 sec 2.7: "An IPv4 packet whose source and/or destination address is in the 169.254/16 prefix MUST NOT be
// sent to any router for forwarding,"
void test_a_link_local_datagram_goes_to_no_router(void)
{
    static const embed_u32 far_ll = 0xA9FE0909u;
    learn(far_ll, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(far_ll, 40u));
    expect_frame(0u, 0u, g_peer_mac, IP0, far_ll, 40u);
    set_addr(0u, 0xA9FE0101u, 0xFFFF0000u, GW0);
    learn(FAR, g_peer_mac, 0u);
    learn(GW0, g_gw_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_HEX32(FAR, io()->path.next_hop);
    expect_frame(1u, 0u, g_peer_mac, 0xA9FE0101u, FAR, 40u);
    set_addr(0u, 0xA9FE0101u, 0xFFFF0000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_to(FAR, 40u), "a host with no gateway asks the link");
    expect_frame(2u, 0u, g_peer_mac, 0xA9FE0101u, FAR, 40u);
    set_addr(0u, IP0, MASK, GW0);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(0xA9FEFFFFu, 40u));
    expect_frame(3u, 0u, g_bcast, IP0, 0xA9FEFFFFu, 40u);
}

// Two interfaces on one network, or one on a part of the network of the other: the longest mask is the nearest, and the
// interface that has the source decides between two that are equal.
void test_the_nearest_interface_has_the_datagram(void)
{
    learn(PEER0, g_peer_mac, 0u);
    learn(PEER0, g_peer_mac, 1u);
    set_addr(1u, 0xC0000205u, 0xFFFFFFF0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    expect_frame(0u, 1u, g_peer_mac, 0xC0000205u, PEER0, 40u);
    set_addr(1u, 0xC0000205u, 0xFFFF0000u, 0u);
    io()->path4_args = (OutputPath4Args){.dst = PEER0, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path4(work);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, io()->path.netif, "a shorter mask is not nearer");
    set_addr(1u, 0xC0000205u, MASK, GW0);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    expect_frame(1u, 0u, g_peer_mac, IP0, PEER0, 40u);
    OutputSend4Args args = {
        .payload = g_payload, .payload_len = 40u, .dst = PEER0, .src = 0xC0000205u, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(2u, 1u, g_peer_mac, 0xC0000205u, PEER0, 40u);
    // sec 3.3.4.3: the same for two interfaces that each have a gateway.
    learn(GW0, g_gw_mac, 0u);
    learn(GW0, g_gw_mac, 1u);
    args.dst = FAR;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(3u, 1u, g_gw_mac, 0xC0000205u, FAR, 40u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    expect_frame(4u, 0u, g_gw_mac, IP0, FAR, 40u);
}

// RFC 1122 sec 3.3.1.1: a limited broadcast or a group goes to the link layer of an interface. RFC 1112 sec 6.1 has the
// default Time to Live of a group at 1, and sec 6.4 the map of its address. sec 3.2.1.3 (e) has the directed broadcast.
//
// RFC 1122 sec 3.3.7: "A host SHOULD support local IP multicasting on all connected networks"
// RFC 1812 sec 4.2.3.2: "An IP router SHOULD support local IP multicasting on all connected networks."
// RFC 1812 sec 4.2.3.2: "it SHOULD use that mapping, and MAY be configurable to use the link layer broadcast instead."
// RFC 1812 sec 5.3.4: "When a router sends a packet as a Link Layer broadcast, the IP destination address MUST be a
// legal IP broadcast or IP multicast address."
// RFC 1112 sec 5: "a host IP implementation must support the transmission of multicast IP datagrams."
// RFC 1112 sec 6.2: "the IP module must be extended to recognize IP host group addresses when routing outgoing
// datagrams."
// RFC 1112 sec 6.2: "the routing logic must be changed to:"
// RFC 1112 sec 6.2: "The IP source address of the outgoing datagram must be one of the individual addresses
// corresponding to the outgoing interface."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsOutMcastPkts MUST be counted here."
void test_a_broadcast_and_a_group_need_no_resolution(void)
{
    static const embed_u8 group_mac[IDEMIP_MAC_LEN] = {0x01, 0x00, 0x5E, 0x01, 0x02, 0x03};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(0xFFFFFFFFu, 40u));
    expect_frame(0u, 0u, g_bcast, IP0, 0xFFFFFFFFu, 40u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(0xC00002FFu, 40u));
    expect_frame(1u, 0u, g_bcast, IP0, 0xC00002FFu, 40u);
    const OutputSend4Args group = {.payload = g_payload, .payload_len = 40u, .dst = 0xE0010203u, .netif = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&group));
    expect_frame(2u, 1u, group_mac, IP1, 0xE0010203u, 40u);
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip4_ttl(sent_ip(2u)));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, idemip_ip4_ttl(sent_ip(0u)));
    const OutputSend4Args by_source = {
        .payload = g_payload, .payload_len = 40u, .dst = 0xE0010203u, .src = IP1, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&by_source));
    expect_frame(3u, 1u, group_mac, IP1, 0xE0010203u, 40u);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_OUT_BCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_OUT_MCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(120u, ctr(IDEMIP_STAT_IP4_OUT_MCAST_OCTETS));
    TEST_ASSERT_EQUAL_UINT32(2u, if_ctr(0u, IDEMIP_STAT_IF_OUT_BROADCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(2u, if_ctr(1u, IDEMIP_STAT_IF_OUT_MULTICAST_PKTS));
}

// An interface that is gone takes the datagrams that wait for it along, and it sends no ARP packet.
void test_an_unbound_interface_ends_what_waits_for_it(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    IDEMIP_NETIF_IO(netif_mem)->if_args.index = 0u;
    Netif.unbind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    io()->arp_args = (OutputArpArgs){.tpa = PEER0, .netif = 0u};
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// RFC 1122 sec 3.2.1.3 (g) and (a): a datagram to an address of this host never gets to a link.
void test_a_datagram_to_this_host_stays_in_it(void)
{
    static const embed_u32 own[] = {0x7F000001u, 0x7F010203u, IP0, IP1};
    const LoopifIo *const loop = IDEMIP_LOOPIF_IO(loopif_mem);
    for (embed_word i = 0u; i < EMBED_SIZEOF(own) / EMBED_SIZEOF(own[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(own[i], 40u));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_OUTPUT_NETIF_ANY, io()->path.netif);
        Loopif.claim(loopif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, loop->status);
        const embed_u8 *const ip = loop->frame + IDEMIP_ETH_HDR_LEN;
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV4, idemip_eth_type(loop->frame));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(loop->len - IDEMIP_ETH_HDR_LEN)));
        TEST_ASSERT_EQUAL_HEX32(own[i], idemip_ip4_dst(ip));
        TEST_ASSERT_EQUAL_HEX32(own[i], idemip_ip4_src(ip));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, ip + IDEMIP_IPV4_HDR_LEN, 40u);
        Loopif.release(loopif_mem);
    }
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    // Each region is full, and the datagram waits for one.
    for (unsigned i = 0u; i < IDEMIP_LOOPIF_FRAMES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(IP0, 40u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(IP0, 41u));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    Loopif.claim(loopif_mem);
    Loopif.release(loopif_mem);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    // A datagram between two addresses of this host has both, and a foreign source has no part in it.
    OutputSend4Args args = {
        .payload = g_payload, .payload_len = 40u, .dst = IP0, .src = 0x7F000001u, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Loopif.claim(loopif_mem);
    Loopif.release(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    args.src = PEER0;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SOURCE, io()->error);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(IP0, 40u));
    Loopif.clear(loopif_mem);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, run_ticks(NOW), "the interface is gone, and the datagram with it");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    for (unsigned unbound = 0u; unbound < 2u; unbound++)
    {
        Loopif.clear(loopif_mem);
        IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 1500u;
        Loopif.bind(loopif_mem);
        for (unsigned i = 0u; i <= IDEMIP_LOOPIF_FRAMES; i++)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(IP0, 40u));
        }
        bind_units();
        io()->bind_args.loopif = EMBED_NULL;
        Output.bind(work);
        TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
        bind_units();
        Output.bind(work);
    }
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    io()->bind_args.loopif = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(IP0, 40u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
}

// The loopback interface has an MTU of its own. A transport that asks for the path gets that one, and a longer datagram
// is refused before it is lost. An interface that nobody bound has no route.
void test_the_path_to_this_host_has_the_mtu_of_its_interface(void)
{
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 600u;
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_LOOPIF_IO(loopif_mem)->status);
    io()->path4_args = (OutputPath4Args){.dst = IP0, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path4(work);
    TEST_ASSERT_EQUAL_UINT16(600u, io()->path.mtu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(IP0, 580u));
    Loopif.claim(loopif_mem);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ETH_HDR_LEN + 600u, IDEMIP_LOOPIF_IO(loopif_mem)->len);
    Loopif.release(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(IP0, 581u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(IP0, 0xFFFFu));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error, "the header and the payload pass 16 bits");
    Loopif.clear(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(IP0, 40u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
}

// --- the source address ------------------------------------------------------

// RFC 1122 sec 3.2.1.3: the source "MUST be one of its own IP addresses". sec 3.2.1.3 (a) has { 0, 0 } for a host that
// learns its address, and only to the limited broadcast.
//
// RFC 791 sec 3.3: "The internet module must check to see that the source address is one of the legal address for
// this host."
// RFC 1122 sec 3.3.4.2: "An application MUST be able to explicitly specify the source address for initiating a
// connection or a request."
// RFC 1122 sec 4.1.3.5: "An application program MUST be able to specify the IP source address to be used for sending a
// UDP datagram"
// RFC 1122 sec 4.1.3.6: "When a host sends a UDP datagram, the source address MUST be (one of) the IP address(es) of
// the host."
// RFC 1812 sec 4.2.2.11: "When a router originates any datagram, the IP source address MUST be one of its own IP
// addresses (but not a broadcast or multicast address)."
void test_the_source_is_an_address_of_this_host(void)
{
    learn(PEER0, g_peer_mac, 0u);
    OutputSend4Args args = {
        .payload = g_payload, .payload_len = 40u, .dst = PEER0, .src = IP1, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_args(&args), "an address of the other interface is its own too");
    expect_frame(0u, 0u, g_peer_mac, IP1, PEER0, 40u);
    static const embed_u32 foreign[] = {PEER1, 0xFFFFFFFFu, 0xE0000001u, 0x7F000001u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(foreign) / EMBED_SIZEOF(foreign[0]); i++)
    {
        args.src = foreign[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SOURCE, io()->error);
    }
    set_addr(0u, 0u, 0u, 0u);
    set_addr(1u, 0u, 0u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_to(0xFFFFFFFFu, 40u), "a DHCP client has no address yet");
    expect_frame(1u, 0u, g_bcast, 0u, 0xFFFFFFFFu, 40u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(0xE0000001u, 40u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SOURCE, io()->error);
    // RFC 9776 sec 4.2.14 has the source 0.0.0.0 for a Report of a system that has no address yet.
    const OutputSend4Args report = {
        .payload = g_payload, .payload_len = 40u, .dst = 0xE0000016u, .proto = 2u, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    static const embed_u8 reports_mac[IDEMIP_MAC_LEN] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0x16};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&report));
    expect_frame(2u, 0u, reports_mac, 0u, 0xE0000016u, 40u);
    OutputSend4Args other = report;
    other.dst = 0xA9FEFFFFu;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_args(&other), "a Report goes to a group");
}

// sec 3.2.1.3 (a), (b) and (f) have forms that are no destination, and RFC 1112 sec 4 has class E for later use.
void test_an_address_that_is_no_destination_is_refused(void)
{
    static const embed_u32 none[] = {0u, 0x00000009u, 0xF0000001u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(none) / EMBED_SIZEOF(none[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(none[i], 40u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_DESTINATION, io()->error);
    }
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// RFC 1122 sec 3.4 GET_SRCADDR and GET_MAXSIZES: a transport asks before it builds its checksum. The path MTU of RFC
// 1191 is on the row of the route.
//
// RFC 1122 sec 3.3.3: "A host MUST implement a mechanism to allow the transport layer to learn MMS_S"
// RFC 1122 sec 3.3.4.2: "In the absence of such a specification, the networking software MUST choose a source address."
// RFC 1122 sec 4.1.3.5: "There SHOULD be a way to communicate the chosen source address up to the application layer"
void test_a_path_has_its_source_and_its_size(void)
{
    io()->path4_args = (OutputPath4Args){.dst = FAR, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_HEX32(IP0, io()->path.src);
    TEST_ASSERT_EQUAL_HEX32(GW0, io()->path.next_hop);
    TEST_ASSERT_EQUAL_UINT16(1500u, io()->path.mtu);
    route_add(0u, 0u, GW0, 0u);
    IDEMIP_IP4_ROUTE_IO(route_mem)->now_ms = NOW;
    IDEMIP_IP4_ROUTE_IO(route_mem)->pmtu_args = (Ip4RoutePmtuArgs){.dst = FAR, .mtu = 1006u};
    Ip4Route.set_pmtu(route_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_ROUTE_IO(route_mem)->status);
    Output.path4(work);
    TEST_ASSERT_EQUAL_UINT16(1006u, io()->path.mtu);
    set_mtu(0u, 900u);
    Output.path4(work);
    TEST_ASSERT_EQUAL_UINT16(900u, io()->path.mtu);
    // RFC 1122 sec 3.3.1.3 has the Type of Service in the choice of a route.
    io()->path4_args.tos = 0x10u;
    Output.path4(work);
    TEST_ASSERT_EQUAL_HEX8(0x10u, IDEMIP_IP4_ROUTE_IO(route_mem)->lookup_args.tos);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS), "a question sends nothing");
}

// --- the fragments -----------------------------------------------------------

// The fragments of the datagram from frame @p first on, put together. Returns how many there were.
static unsigned expect_fragments(unsigned first, embed_u16 mtu, embed_u16 len)
{
    unsigned index = first;
    embed_u16 at = 0u;
    const embed_u16 ident = idemip_ip4_id(sent_ip(first));
    embed_bool more = EMBED_TRUE;
    while (more)
    {
        // Explicit cast narrows the read to its width.
        const embed_u8 *const ip = sent_ip(index);
        const embed_u16 part = (embed_u16)(idemip_ip4_total_len(ip) - idemip_ip4_hdr_len(ip));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(g_log_len[index] - IDEMIP_ETH_HDR_LEN)));
        TEST_ASSERT_LESS_OR_EQUAL_UINT16(mtu, idemip_ip4_total_len(ip));
        TEST_ASSERT_EQUAL_UINT16(ident, idemip_ip4_id(ip));
        TEST_ASSERT_EQUAL_UINT16(at, idemip_ip4_frag_offset_bytes(ip));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload + at, ip + idemip_ip4_hdr_len(ip), part);
        at = (embed_u16)(at + part);
        more = (embed_bool)(((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                   .src = ip + IDEMIP_IP4_OFF_FLAGS_FRAG, .width = MMGR_ENDIAN_16) &
                             IDEMIP_IP4_FLAG_MF) != 0u);
        index++;
    }
    TEST_ASSERT_EQUAL_UINT16(len, at);
    return index - first;
}

// RFC 791 sec 3.2 cuts a datagram that is longer than the MTU, and RFC 4293 sec 5 has a counter for each part of that.
void test_a_long_datagram_goes_in_fragments(void)
{
    learn(PEER0, g_peer_mac, 0u);
    set_mtu(0u, 576u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 1400u));
    TEST_ASSERT_EQUAL_UINT16(3u, io()->frames);
    TEST_ASSERT_EQUAL_UINT(3u, expect_fragments(0u, 576u, 1400u));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_FRAG_REQDS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_FRAG_OKS));
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP4_OUT_FRAG_CREATES));
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP4_OUT_TRANSMITS));
}

// The ring can fill after any fragment. The rest of the datagram goes out when there is room, before a later datagram.
void test_a_full_ring_loses_no_fragment(void)
{
    learn(PEER0, g_peer_mac, 0u);
    set_mtu(0u, 576u);
    for (unsigned room = 0u; room < 3u; room++)
    {
        const unsigned first = g_logged;
        g_room[0] = room;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 1400u));
        TEST_ASSERT_EQUAL_UINT(first + room, g_logged);
        TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
        g_room[0] = 0u;
        TEST_ASSERT_EQUAL_INT((IDEMIP_OUTPUT_DATAGRAMS > 1u) ? IDEMIP_OK : IDEMIP_BUSY, send_to(PEER0, 60u));
        g_room[0] = 1u;
        TEST_ASSERT_NOT_EQUAL(0u, run_ticks(NOW));
        g_room[0] = 100u;
        (void)run_ticks(NOW);
        TEST_ASSERT_EQUAL_UINT(3u, expect_fragments(first, 576u, 1400u));
        if (IDEMIP_OUTPUT_DATAGRAMS > 1u)
        {
            expect_frame(first + 3u, 0u, g_peer_mac, IP0, PEER0, 60u);
        }
    }
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
}

// A ring that fills in a datagram gets no second look in the same call: nothing more can go. The other interface still
// has its turn, and the tick says that a frame went.
void test_a_ring_that_fills_gets_one_look(void)
{
    learn(PEER0, g_peer_mac, 0u);
    learn(PEER_IF1, g_peer_mac, 1u);
    set_mtu(0u, 576u);
    g_room[0] = 1u;
    g_refused = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 1400u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT(1u, g_refused);
    if (IDEMIP_OUTPUT_DATAGRAMS > 1u)
    {
        g_room[1] = 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER_IF1, 60u));
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    }
    g_room[0] = 1u;
    g_room[1] = 1u;
    io()->now_ms = NOW;
    Output.tick(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT((IDEMIP_OUTPUT_DATAGRAMS > 1u) ? 3u : 2u, g_logged);
    g_room[0] = 0u;
    Output.tick(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
}

// Each row has a datagram that is in the ring in part or that waits for the ring, so the next one is the caller's
// still.
void test_no_row_is_busy_and_loses_nothing(void)
{
    learn(PEER0, g_peer_mac, 0u);
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, (embed_u16)(60u + i)));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, send_to(PEER0, 99u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_OUTPUT_DATAGRAMS, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    g_room[0] = 100u;
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS, run_ticks(NOW));
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        expect_frame(i, 0u, g_peer_mac, IP0, PEER0, (embed_u16)(60u + i));
    }
}

// RFC 791 sec 3.2: DF and a longer datagram than the MTU is a discard, and RFC 1191 sec 3 has the source use the MTU.
void test_a_long_datagram_with_df_is_refused(void)
{
    learn(PEER0, g_peer_mac, 0u);
    set_mtu(0u, 576u);
    OutputSend4Args args = {
        .payload = g_payload, .payload_len = 556u, .dst = PEER0, .netif = IDEMIP_OUTPUT_NETIF_ANY, .df = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    args.payload_len = 557u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_UINT16(576u, io()->path.mtu);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_FRAG_FAILS));
    args.df = EMBED_FALSE;
    set_mtu(0u, 67u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_args(&args), "RFC 791 sec 3.2 has 68 octets as the least MTU");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    set_mtu(0u, 576u);
    args.payload_len = (embed_u16)(IDEMIP_OUTPUT_BYTES - IDEMIP_IPV4_HDR_LEN);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_args(&args), "the longest one that a row takes");
    args.payload_len++;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
}

// --- the link ----------------------------------------------------------------

// A driver that cannot queue a frame keeps the buffer that it gave. The same frame goes first on the next try.
void test_a_frame_that_the_driver_refuses_goes_again(void)
{
    learn(PEER0, g_peer_mac, 0u);
    g_refuse_commit = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    io()->arp_args = (OutputArpArgs){.tpa = PEER1, .netif = 0u};
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io()->status, "no frame goes before the built one");
    g_refuse_commit = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 70u));
    TEST_ASSERT_EQUAL_UINT16(2u, io()->frames);
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 60u);
    expect_frame(1u, 0u, g_peer_mac, IP0, PEER0, 70u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(2u, g_claims[0], "no buffer was lost");
    g_refuse_commit = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 80u));
    g_refuse_commit = EMBED_FALSE;
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    expect_frame(2u, 0u, g_peer_mac, IP0, PEER0, 80u);
}

// A ring that lost its buffers, as after a clear, has no way to send. The frame is an error of the interface, and a
// datagram that has no buffer is a discard.
void test_a_ring_that_was_cleared_ends_its_frames(void)
{
    learn(PEER0, g_peer_mac, 0u);
    g_refuse_commit = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    Dma.clear(dma_mem[0]);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_OUT_ERRORS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// An engine frees a buffer at any moment, also between the try of one datagram and the try of the next. The one that
// came first still goes first.
void test_room_that_comes_late_changes_no_order(void)
{
    learn(PEER0, g_peer_mac, 0u);
    if (IDEMIP_OUTPUT_DATAGRAMS > 1u)
    {
        g_room[0] = 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 70u));
        g_late_room = 100u;
        TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, run_ticks(NOW), "the first one had no room, so none is next");
        TEST_ASSERT_EQUAL_UINT(0u, g_logged);
        TEST_ASSERT_EQUAL_UINT(2u, run_ticks(NOW));
        expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 60u);
        expect_frame(1u, 0u, g_peer_mac, IP0, PEER0, 70u);
    }
}

// A full ring on one interface holds up no datagram of the other, fragments or not.
void test_a_full_ring_holds_up_its_interface_alone(void)
{
    learn(PEER0, g_peer_mac, 0u);
    learn(PEER_IF1, g_peer_mac, 1u);
    set_mtu(0u, 576u);
    set_mtu(1u, 576u);
    g_room[0] = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 1400u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    if (IDEMIP_OUTPUT_DATAGRAMS > 1u)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER_IF1, 1400u));
        TEST_ASSERT_EQUAL_UINT(3u, expect_fragments(1u, 576u, 1400u));
        TEST_ASSERT_EQUAL_UINT8(1u, g_log_if[1]);
        g_room[0] = 2u;
        TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
        TEST_ASSERT_EQUAL_UINT(6u, g_logged);
        TEST_ASSERT_EQUAL_UINT16(552u, idemip_ip4_frag_offset_bytes(sent_ip(4u)));
    }
}

// IEEE 802.1Q: a member of a VLAN sends each frame with its tag.
void test_a_tagged_interface_sends_the_tag(void)
{
    // Explicit cast narrows the read to its width.
    learn(PEER0, g_peer_mac, 0u);
    bind_if(0u, dma_mem[0], 100u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 10u));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_VLAN_TPID,
                            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = g_log[0] + IDEMIP_VLAN_OFF_TPID, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX16(100u,
                            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_log[0] + IDEMIP_VLAN_OFF_TCI,
                                                  .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV4,
                            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = g_log[0] + IDEMIP_VLAN_OFF_TYPE, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(g_log[0] + IDEMIP_VLAN_OFF_PAYLOAD, 30u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, g_log[0] + IDEMIP_VLAN_OFF_PAYLOAD + IDEMIP_IPV4_HDR_LEN, 10u);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT(IDEMIP_ETH_HDR_LEN + 46u, g_log_len[0]);
    // A buffer of IDEMIP_DMA_FRAME_MAX octets has the tag too, so the MTU is four octets less where it is 1514.
    io()->path4_args = (OutputPath4Args){.dst = PEER0, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path4(work);
    TEST_ASSERT_EQUAL_UINT16((IDEMIP_DMA_FRAME_MAX >= 1518u) ? 1500u : (IDEMIP_DMA_FRAME_MAX - 18u), io()->path.mtu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, (embed_u16)(io()->path.mtu - IDEMIP_IPV4_HDR_LEN)));
    TEST_ASSERT_EQUAL_UINT16(1u, io()->frames);
    bind_if(0u, dma_mem[0], 0xFFFu, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "IEEE 802.1Q keeps this one");
    bind_if(0u, dma_mem[0], 0u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    bind_if(IDEMIP_NETIF_COUNT, dma_mem[0], 0u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    bind_units();
    io()->bind_args.vlan = EMBED_NULL;
    Output.bind(work);
    bind_if(0u, dma_mem[0], 100u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no unit writes the tag");
}

// RFC 826: a REQUEST goes to each host of the link, and a REPLY to the one that asked. The sender fields are the ones
// of the interface.
// RFC 5227 sec 2.1.1: "The 'sender IP address' field MUST be set to all zeroes; this is to avoid polluting ARP caches
// in other hosts on the same link in the case where the address turns out to be already in use by another host."
//
// Sec 2.1.1: "The client MUST fill in the 'sender hardware address' field of the ARP Request with the hardware address
// of the interface through which it is sending the packet."
//
// Sec 2.1.1: "The 'target IP address' field MUST be set to the address being probed."
//
// RFC 1812 sec 4.2.2.11: "It MUST NOT be sent by routers except that the router MAY use this as a source address as
// part of an initialization procedure"
void test_a_broadcast_has_no_source_where_the_caller_says_so(void)
{
    OutputSend4Args args = {
        .payload = g_payload, .payload_len = 40u, .dst = 0xFFFFFFFFu, .proto = 253u, .no_source = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(0u, 0u, g_bcast, 0u, 0xFFFFFFFFu, 40u);
    // A datagram to a group has a source, whatever the caller says.
    args.dst = 0xE0010203u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_HEX32(IP0, idemip_ip4_src(sent_ip(1u)));
}

void test_a_probe_has_no_sender_address(void)
{
    static const embed_u8 none[IDEMIP_MAC_LEN] = {0u};
    io()->arp_args = (OutputArpArgs){.tpa = PEER1, .netif = 0u};
    Output.arp(work);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(IP0, idemip_arp_spa(g_log[0] + IDEMIP_ETH_HDR_LEN), "a question has its sender");
    io()->arp_args = (OutputArpArgs){.tpa = PEER1, .netif = 0u, .probe = EMBED_TRUE};
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const embed_u8 *const probe = g_log[1] + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_bcast, g_log[1], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REQUEST, idemip_arp_op(probe));
    TEST_ASSERT_EQUAL_HEX32(0u, idemip_arp_spa(probe));
    TEST_ASSERT_EQUAL_HEX32(PEER1, idemip_arp_tpa(probe));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[0], idemip_arp_sha(probe), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(none, idemip_arp_tha(probe), IDEMIP_MAC_LEN);
}

// RFC 3927 sec 2.5: "All ARP packets (*replies* as well as requests) that contain a Link-Local 'sender IP address' MUST
// be sent using link-layer broadcast instead of link-layer unicast."
void test_a_reply_from_a_link_local_address_goes_to_the_whole_link(void)
{
    static const embed_u32 own[3] = {0xA9FE0105u, IP0, 0xA9FEFE07u};
    for (unsigned i = 0u; i < 3u; i++)
    {
        io()->arp_args = (OutputArpArgs){.tha = g_peer_mac, .tpa = PEER0, .spa = own[i], .netif = 0u};
        Output.arp(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        const embed_u8 *const reply = g_log[i] + IDEMIP_ETH_HDR_LEN;
        TEST_ASSERT_EQUAL_HEX8_ARRAY((i == 1u) ? g_peer_mac : g_bcast, g_log[i], IDEMIP_MAC_LEN);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REPLY, idemip_arp_op(reply));
        TEST_ASSERT_EQUAL_HEX32(own[i], idemip_arp_spa(reply));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_peer_mac, idemip_arp_tha(reply), IDEMIP_MAC_LEN, "it has one target");
    }
}

void test_an_arp_packet_goes_out(void)
{
    io()->arp_args = (OutputArpArgs){.tpa = PEER_IF1, .netif = 1u};
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->arp_args = (OutputArpArgs){.tha = g_peer_mac, .tpa = PEER0, .netif = 0u};
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const embed_u8 *const request = g_log[0] + IDEMIP_ETH_HDR_LEN;
    const embed_u8 *const reply = g_log[1] + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT8(1u, g_log_if[0]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_bcast, g_log[0], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_ARP, idemip_eth_type(g_log[0]));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REQUEST, idemip_arp_op(request));
    TEST_ASSERT_EQUAL_HEX32(IP1, idemip_arp_spa(request));
    TEST_ASSERT_EQUAL_HEX32(PEER_IF1, idemip_arp_tpa(request));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[1], idemip_arp_sha(request), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer_mac, g_log[1], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REPLY, idemip_arp_op(reply));
    TEST_ASSERT_EQUAL_HEX32(IP0, idemip_arp_spa(reply));
    TEST_ASSERT_EQUAL_HEX32(PEER0, idemip_arp_tpa(reply));
    g_room[0] = 0u;
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    io()->arp_args.netif = IDEMIP_NETIF_COUNT;
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    io()->arp_args.netif = 0u;
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    bind_if(1u, EMBED_NULL, 0u, EMBED_FALSE);
    io()->arp_args.netif = 1u;
    Output.arp(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "an interface with no ring sends nothing");
}

// An interface with no ring takes a datagram nowhere, so the datagram is a discard and its row is free.
void test_an_interface_with_no_ring_discards(void)
{
    learn(PEER0, g_peer_mac, 0u);
    bind_if(0u, EMBED_NULL, 0u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    // The ring can go while a datagram waits for its hardware address.
    bind_if(0u, dma_mem[0], 0u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0 + 1u, 40u));
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, wait_at(NOW));
    bind_if(0u, EMBED_NULL, 0u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(NOW));
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
}

// --- the source route --------------------------------------------------------

// RFC 1112 sec 6.2: "A host group address must never be placed in the source address field or anywhere in a source
// route or record route option of an outgoing IP datagram." The last address of the option is the destination.
void test_a_source_route_ends_at_one_host(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    learn(PEER1, g_peer_mac, 0u);
    const Ip4SourceRoute route = {.hop = {PEER1}, .count = 1u};
    OutputSend4Args args = {
        .payload = g_payload, .route = &route, .payload_len = 40u, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    static const embed_u32 many[] = {0xE0010203u, 0xFFFFFFFFu};
    for (embed_word i = 0u; i < EMBED_SIZEOF(many) / EMBED_SIZEOF(many[0]); i++)
    {
        args.dst = many[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
        TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    }
    // Explicit cast narrows the read to its width.
    args.dst = FAR;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_HEX32(FAR, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = ip4_source_route.destination(sent_ip(0u)),
                                                       .width = MMGR_ENDIAN_32));
#endif
}

// RFC 1123 sec 6.1.3.4: "When the host name-to-address function encounters a host with multiple addresses, it SHOULD
// rank or sort the addresses using knowledge of the immediately connected network number(s) and any other applicable
// performance or history information."
void test_an_address_of_a_connected_network_goes_first(void)
{
    static const embed_u32 in[] = {0xF0000001u, FAR, PEER0, FAR + 1u, PEER_IF1};
    static const embed_u32 want[] = {PEER0, PEER_IF1, FAR, FAR + 1u, 0xF0000001u};
    enum
    {
        COUNT = EMBED_SIZEOF(in) / EMBED_SIZEOF(in[0])
    };
    embed_u8 rows[COUNT * IDEMIP_IP6_ADDR_LEN] = {0};
    embed_u8 out[COUNT * IDEMIP_IP6_ADDR_LEN];
    for (embed_word i = 0u; i < COUNT; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = rows + (i * IDEMIP_IP6_ADDR_LEN), .val = in[i],
                   .width = MMGR_ENDIAN_32);
    }
    io()->rank_args = (OutputRankArgs){.addrs = rows, .out = out, .count = COUNT};
    Output.rank(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    for (embed_word i = 0u; i < COUNT; i++)
    {
        // Explicit cast narrows the read to its width.
        TEST_ASSERT_EQUAL_HEX32(want[i],
                                (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = out + (i * IDEMIP_IP6_ADDR_LEN), .width = MMGR_ENDIAN_32));
    }
    const OutputRankArgs bad[] = {{.out = out, .count = 1u},
                                  {.addrs = rows, .count = 1u},
                                  {.addrs = rows, .out = out, .count = IDEMIP_DNS_ADDRESSES + 1u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        io()->rank_args = bad[i];
        Output.rank(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    Output.rank(EMBED_NULL);
    io()->rank_args = (OutputRankArgs){.addrs = rows, .out = out, .count = COUNT};
    Output.clear(work);
    Output.rank(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no bind ran on the borrow");
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0u, .bytes = IDEMIP_OUTPUT_BORROW);
    Output.rank(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no clear ran on the borrow");
}

// RFC 1122 sec 3.2.1.8 (c): the datagram goes to the first gateway of the route, and the option has the destination
// last.
//
// RFC 791 sec 3.1: "the gateway or host IP must send the datagram directly to the next address in the source route
// through only the directly connected network indicated in the next address to reach the next gateway or host
// specified in the route"
// RFC 1122 sec 3.2.1.8: "A host MUST support originating a source route and MUST be able to act as the final
// destination of a source route."
void test_a_source_route_goes_to_its_first_gateway(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    learn(PEER1, g_peer_mac, 0u);
    const Ip4SourceRoute route = {.hop = {PEER1, PEER2}, .count = 2u};
    OutputSend4Args args = {// Explicit cast narrows the read to its width.
                            .payload = g_payload,
                            .route = &route,
                            .dst = FAR,
                            .payload_len = 40u,
                            .netif = IDEMIP_OUTPUT_NETIF_ANY};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_HEX32(PEER1, io()->path.next_hop);
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER1, 40u);
    TEST_ASSERT_EQUAL_HEX32(FAR, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = ip4_source_route.destination(sent_ip(0u)),
                                                       .width = MMGR_ENDIAN_32));
    // RFC 791 sec 3.1: each step of a strict route is on a directly connected network.
    learn(GW0, g_gw_mac, 0u);
    const Ip4SourceRoute far_strict = {.hop = {FAR, PEER2}, .count = 2u, .strict = EMBED_TRUE};
    args.route = &far_strict;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
    const Ip4SourceRoute near_strict = {.hop = {PEER1}, .count = 1u, .strict = EMBED_TRUE};
    args.route = &near_strict;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(1u, 0u, g_peer_mac, IP0, PEER1, 40u);
    const Ip4SourceRoute bad = {.hop = {0xFFFFFFFFu}, .count = 1u};
    args.route = &bad;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    args.route = &route;
    args.options = g_payload;
    args.options_len = 4u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_args(&args), "a route goes with no other option");
    const Ip4SourceRoute empty = {0};
    args.route = &empty;
    args.options = EMBED_NULL;
    args.options_len = 0u;
    args.dst = PEER1;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_args(&args), "a route with no address is no route");
    expect_frame(2u, 0u, g_peer_mac, IP0, PEER1, 40u);
#endif
}

// --- the receive path and the tick, which send what they owe ------------------

static embed_u8 g_scratch[IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_in[IDEMIP_ETH_FRAME_MAX];

static const DispatchIo *receiver_up(void)
{
    idemip_test_borrow(&dispatch_mem, DISPATCH_BYTES, idemip_owner_dispatch);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(dispatch_mem);
    idemip_test_borrow(&icmp_in_mem, ICMP_IN_BYTES, idemip_owner_icmp_in);
    idemip_test_borrow(&raw_mem, RAW_BYTES, idemip_owner_raw_pcb);
    IcmpIn.clear(icmp_in_mem);
    RawPcb.clear(raw_mem);
    Dispatch.clear(dispatch_mem);
    di->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                       .netif = netif_mem,
                                       .loopif = loopif_mem,
                                       .vlan = vlan_mem,
                                       .arp = arp_mem,
                                       .ip4_addr = ip4_addr_mem,
                                       .icmp_in = icmp_in_mem,
                                       .raw_pcb = raw_mem,
                                       .output = work};
#if IDEMIP_ENABLE_ICMP_PROBE
    idemip_test_borrow(&probe_mem, PROBE_BYTES, idemip_owner_icmp_probe);
    IcmpProbe.clear(probe_mem);
    IDEMIP_ICMP_PROBE_IO(probe_mem)->bind_args = (IcmpProbeBindArgs){.netif = netif_mem, .arp = arp_mem};
    IcmpProbe.bind(probe_mem);
    di->bind_args.icmp_probe = probe_mem;
#endif
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        di->if_args = (DispatchIfArgs){.index = i, .dma = dma_mem[i]};
        Dispatch.if_bind(dispatch_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    }
    return di;
}

static void receive(embed_word len, embed_u32 now_ms)
{
    IDEMIP_DISPATCH_IO(dispatch_mem)->input_args = (DispatchInputArgs){.frame = g_in,
                                                                       .len = len,
                                                                       .out = g_scratch,
                                                                       .out_cap = EMBED_SIZEOF(g_scratch),
                                                                       .now_ms = now_ms,
                                                                       .rand = 7u,
                                                                       .desc = IDEMIP_DISPATCH_DESC_NONE,
                                                                       .netif = 0u};
    Dispatch.input(dispatch_mem);
}

// A datagram for this host in a frame, from the peer. Returns the octets of the frame.
static embed_word datagram_in(embed_u32 src, embed_u8 proto, const embed_u8 *options, embed_word options_len,
                              const embed_u8 *data, embed_word len)
{
    embed_u8 *const ip = g_in + IDEMIP_ETH_HDR_LEN;
    const embed_word hdr_len = IDEMIP_IPV4_HDR_LEN + options_len;
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(hdr_len + len),
                                    .tos = 0x28u,
                                    .id = 1u,
                                    .ttl = 64u,
                                    .proto = proto,
                                    .src = src,
                                    .dst = IP0};
    idemip_eth_build(g_in, g_mac[0], g_peer_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    idemip_ip4_build(ip, &fields);
    idemip_ip4_set_ver_ihl(ip, (embed_u8)(hdr_len >> 2));
    for (embed_word i = 0u; i < options_len; i++)
    {
        ip[IDEMIP_IPV4_HDR_LEN + i] = options[i];
    }
    idemip_ip4_recksum(ip);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + hdr_len, .src = data, .bytes = len);
    return (embed_word)(IDEMIP_ETH_HDR_LEN + hdr_len + len);
}

static embed_word echo_in(embed_u32 src, const embed_u8 *options, embed_word options_len)
{
    embed_u8 message[24] = {IDEMIP_ICMP_ECHO, 0u, 0u, 0u, 0x12u, 0x34u, 0u, 1u, 0xA5u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 2, .val = idemip_cksum(message, EMBED_SIZEOF(message)),
               .width = MMGR_ENDIAN_16);
    return datagram_in(src, IDEMIP_IP4_PROTO_ICMP, options, options_len, message, EMBED_SIZEOF(message));
}

// A request that is longer than a row of the send path gets a reply of one row, with its header, and that goes in
// fragments.
void test_the_longest_echo_reply_is_one_row(void)
{
    static embed_u8 frame[IDEMIP_ETH_HDR_LEN + IDEMIP_OUTPUT_BYTES + 40u];
    static embed_u8 out[IDEMIP_OUTPUT_BYTES + 40u];
    const embed_word asked = IDEMIP_OUTPUT_BYTES - IDEMIP_IPV4_HDR_LEN + 8u;
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const message = ip + IDEMIP_IPV4_HDR_LEN;
    (void)receiver_up();
    learn(PEER0, g_peer_mac, 0u);
    mmgr_buf_zero(frame, EMBED_SIZEOF(frame));
    idemip_eth_build(frame, g_mac[0], g_peer_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + asked),
                                    .id = 1u,
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_ICMP,
                                    .src = PEER0,
                                    .dst = IP0};
    idemip_ip4_build(ip, &fields);
    message[0] = IDEMIP_ICMP_ECHO;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 2, .val = idemip_cksum(message, asked),
               .width = MMGR_ENDIAN_16);
    IDEMIP_DISPATCH_IO(dispatch_mem)->input_args =
        (DispatchInputArgs){.frame = frame,
                            .len = IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + asked,
                            .out = out,
                            .out_cap = EMBED_SIZEOF(out),
                            .now_ms = NOW,
                            .rand = 7u,
                            .desc = IDEMIP_DISPATCH_DESC_NONE,
                            .netif = 0u};
    Dispatch.input(dispatch_mem);
    embed_word sent = 0u;
    TEST_ASSERT_NOT_EQUAL_UINT(0u, g_logged);
    for (unsigned i = 0u; i < g_logged; i++)
    {
        sent += idemip_ip4_total_len(sent_ip(i));
        sent -= idemip_ip4_hdr_len(sent_ip(i));
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_BYTES - IDEMIP_IPV4_HDR_LEN, sent);
}

// RFC 1122 sec 3.2.2.6 and RFC 1812 sec 4.3.2.5: the reply goes from the address that the request came to, with the TOS
// of the request, and the caller has nothing to send.
void test_an_echo_request_has_its_reply_on_the_link(void)
{
    const DispatchIo *const di = receiver_up();
    learn(PEER0, g_peer_mac, 0u);
    receive(echo_in(PEER0, EMBED_NULL, 0u), NOW);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = sent_ip(0u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer_mac, g_log[0], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, 44u));
    TEST_ASSERT_EQUAL_HEX32(IP0, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(PEER0, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_HEX8(0x28u, idemip_ip4_tos(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, ip[IDEMIP_IPV4_HDR_LEN]);
    TEST_ASSERT_EQUAL_HEX8(0xA5u, ip[IDEMIP_IPV4_HDR_LEN + 8u]);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum(ip + IDEMIP_IPV4_HDR_LEN, 24u));
    TEST_ASSERT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_SEND);
    TEST_ASSERT_EQUAL_UINT(0u, di->out_len);
    // A buffer of the caller that is smaller than a row bounds the message.
    IDEMIP_DISPATCH_IO(dispatch_mem)->input_args.out_cap = 64u;
    Dispatch.input(dispatch_mem);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    // With no row and no room in the ring, the reply is lost. RFC 4293 sec 5 has that as a discard of IP, and it keeps
    // icmpStatsOutErrors for what is wrong within ICMP.
    g_room[0] = 0u;
    for (unsigned i = 0u; i <= IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
        receive(echo_in(PEER0, EMBED_NULL, 0u), NOW);
        TEST_ASSERT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_SEND);
    }
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT32(3u + IDEMIP_OUTPUT_DATAGRAMS, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP4_OUT_ERRORS));
}

// RFC 3927 sec 3.2: a link-local address means one host on each link, so the reply goes by the link of the request.
void test_a_reply_to_a_link_local_address_goes_by_its_own_link(void)
{
    static const embed_u32 peer = 0xA9FE0909u;
    (void)receiver_up();
    learn(peer, g_peer_mac, 0u);
    set_addr(1u, 0xA9FE0101u, 0xFFFF0000u, 0u);
    receive(echo_in(peer, EMBED_NULL, 0u), NOW);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT8(0u, g_log_if[0]);
}

// RFC 1122 sec 3.2.2.6: the Record Route of the request is in the reply with this host in it, and sec 3.2.1.8 (c) has
// the reply go back by the source route that the request came by.
void test_an_echo_reply_has_the_options_of_its_request(void)
{
    static const embed_u8 record[12] = {IDEMIP_IP4_OPT_RR, 11u, 4u};
    (void)receiver_up();
    learn(PEER0, g_peer_mac, 0u);
    // RFC 6274 sec 3.13.2.7 has the Timestamp ignored by default, and the switch is for both options.
    receive(echo_in(PEER0, record, EMBED_SIZEOF(record)), NOW);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT8(20u, idemip_ip4_hdr_len(sent_ip(0u)));
    g_logged = 0u;
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    IDEMIP_DISPATCH_IO(dispatch_mem)->if_args =
        // Explicit cast narrows the read to its width.
        (DispatchIfArgs){.index = 0u, .dma = dma_mem[0], .echo_options = EMBED_TRUE};
    Dispatch.if_bind(dispatch_mem);
    receive(echo_in(PEER0, record, EMBED_SIZEOF(record)), NOW);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = sent_ip(0u);
    TEST_ASSERT_EQUAL_UINT8(32u, idemip_ip4_hdr_len(ip));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, 56u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_OPT_RR, ip[20]);
    TEST_ASSERT_EQUAL_UINT8(8u, ip[22]);
    TEST_ASSERT_EQUAL_HEX32(
        IP0, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ip + 23, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, ip[32]);
    TEST_ASSERT_EQUAL_HEX8(0xA5u, ip[40]);
    // RFC 791 sec 3.1: a timestamp that is not milliseconds since midnight UT has its high order bit set.
    // Explicit cast narrows the read to its width.
    static const embed_u8 stamp[8] = {IDEMIP_IP4_OPT_TS, 8u, 5u, 0u};
    receive(echo_in(PEER0, stamp, EMBED_SIZEOF(stamp)), NOW);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    TEST_ASSERT_EQUAL_HEX32(0x80000000u | NOW, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                     .src = sent_ip(1u) + 24, .width = MMGR_ENDIAN_32));
    // The longest request with options has all of its octets in the reply.
    static embed_u8 message[1500u - 32u];
    mmgr_buf_zero(message, EMBED_SIZEOF(message));
    message[0] = IDEMIP_ICMP_ECHO;
    message[EMBED_SIZEOF(message) - 1u] = 0xC3u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 2, .val = idemip_cksum(message, EMBED_SIZEOF(message)),
               .width = MMGR_ENDIAN_16);
    receive(datagram_in(PEER0, IDEMIP_IP4_PROTO_ICMP, record, EMBED_SIZEOF(record), message, EMBED_SIZEOF(message)),
            NOW);
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    TEST_ASSERT_EQUAL_UINT16(1500u, idemip_ip4_total_len(sent_ip(2u)));
    TEST_ASSERT_EQUAL_HEX8(0xC3u, sent_ip(2u)[1500u - 1u]);
    // Options of a caller and options of a request that are more than 40 octets together: the ones of the caller go.
    static const embed_u8 own[4] = {IDEMIP_IP4_OPT_RA, 4u, 0u, 0u};
    static const embed_u8 longest[40] = {IDEMIP_IP4_OPT_RR, 39u, 4u};
    (void)echo_in(PEER0, longest, EMBED_SIZEOF(longest));
    const OutputSend4Args args = {.payload = g_payload,
                                  .options = own,
                                  .request = g_in + IDEMIP_ETH_HDR_LEN,
                                  .dst = PEER0,
                                  .payload_len = 1500u - 24u,
                                  .options_len = EMBED_SIZEOF(own),
                                  .netif = IDEMIP_OUTPUT_NETIF_ANY};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(3u, 0u, g_peer_mac, IP0, PEER0, 1500u - 24u);
    TEST_ASSERT_EQUAL_UINT8(24u, idemip_ip4_hdr_len(sent_ip(3u)));
#endif
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // The request came from FAR by PEER0, which sent it here.
    const unsigned first = g_logged;
    // Explicit cast narrows the read to its width.
    embed_u8 route[8] = {IDEMIP_IP4_OPT_NOP, IDEMIP_IP4_OPT_LSRR, 7u, 8u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = route + 4, .val = PEER0, .width = MMGR_ENDIAN_32);
    receive(echo_in(FAR, route, EMBED_SIZEOF(route)), NOW);
    TEST_ASSERT_EQUAL_UINT(first + 1u, g_logged);
    TEST_ASSERT_EQUAL_HEX32(PEER0, idemip_ip4_dst(sent_ip(first)));
    TEST_ASSERT_EQUAL_HEX32(FAR, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = ip4_source_route.destination(sent_ip(first)),
                                                       .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, sent_ip(first)[28]);
#endif
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    // Both at once, and then a Record Route that has no place behind the source route: the reply goes with the route
    // alone.
    // Explicit cast narrows the read to its width.
    embed_u8 both[40] = {IDEMIP_IP4_OPT_NOP, IDEMIP_IP4_OPT_LSRR, 7u, 8u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = both + 4, .val = PEER0, .width = MMGR_ENDIAN_32);
    both[8] = IDEMIP_IP4_OPT_RR;
    both[9] = 7u;
    both[10] = 4u;
    receive(echo_in(FAR, both, 16u), NOW);
    TEST_ASSERT_EQUAL_UINT8(36u, idemip_ip4_hdr_len(sent_ip(first + 1u)));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_OPT_RR, sent_ip(first + 1u)[28]);
    TEST_ASSERT_EQUAL_HEX32(IP0, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = sent_ip(first + 1u) + 31,
                                                       .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, sent_ip(first + 1u)[36]);
#endif
}

// RFC 1122 sec 3.2.2.1: a datagram for a protocol that nothing here has gets a Destination Unreachable, with the TOS
// that RFC 1812 sec 4.3.2.5 gives an error. The options of the datagram are for a reply and no error has them.
void test_a_drop_has_its_icmp_error_on_the_link(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    static const embed_u8 record[12] = {IDEMIP_IP4_OPT_RR, 11u, 4u};
    const DispatchIo *const di = receiver_up();
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    IDEMIP_DISPATCH_IO(dispatch_mem)->if_args =
        (DispatchIfArgs){.index = 0u, .dma = dma_mem[0], .echo_options = EMBED_TRUE};
    Dispatch.if_bind(dispatch_mem);
#endif
    learn(PEER0, g_peer_mac, 0u);
    receive(datagram_in(PEER0, 200u, record, EMBED_SIZEOF(record), g_payload, 32u), NOW);
    TEST_ASSERT_NOT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_DROP);
    TEST_ASSERT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_SEND);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = sent_ip(0u);
    TEST_ASSERT_EQUAL_UINT8(20u, idemip_ip4_hdr_len(ip));
    TEST_ASSERT_EQUAL_HEX32(IP0, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(PEER0, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP4_ERR_TOS, idemip_ip4_tos(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, ip[20]);
    TEST_ASSERT_EQUAL_UINT8(2u, ip[21]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_in + IDEMIP_ETH_HDR_LEN, ip + 28, 32u);
    // The timer of a reassembly has the same path out.
    const embed_word len = datagram_in(PEER0, 200u, EMBED_NULL, 0u, g_payload, 32u);
    IDEMIP_DISPATCH_IO(dispatch_mem)->input_args.len = len;
    IDEMIP_DISPATCH_IO(dispatch_mem)->input_args.now_ms = NOW + 1000u;
    Dispatch.time_exceeded(dispatch_mem);
    TEST_ASSERT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_SEND);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    TEST_ASSERT_EQUAL_UINT8(11u, sent_ip(1u)[20]);
    wire_audit_looked(WIRE_ICMP_EXTENSION);
#endif
}

// RFC 8335 sec 4: the Extended Echo Reply has a TTL of 255, the codepoint CS0 and DF. Its source is the destination of
// the request.
//
// RFC 8335 sec 4: "when a node receives an ICMPv4 Extended Echo Request, it MUST format an ICMP Extended Echo Reply as
// follows:"
void test_a_probe_has_its_reply_on_the_link(void)
{
#if IDEMIP_ENABLE_ICMP_PROBE
    static const embed_u8 anyone[4] = {0u};
    embed_u8 ask[64];
    (void)receiver_up();
    IcmpProbeIo *const probe = IDEMIP_ICMP_PROBE_IO(probe_mem);
    learn(PEER0, g_peer_mac, 0u);
    probe->if_args = (IcmpProbeIfArgs){.name = (const embed_u8 *)"eth0", .name_len = 4u, .index = 0u};
    IcmpProbe.if_set(probe_mem);
    probe->set_args = (IcmpProbeSetArgs){.on = EMBED_TRUE, .local = EMBED_TRUE};
    IcmpProbe.set(probe_mem);
    probe->permit_args = (IcmpProbePermitArgs){.prefix = anyone, .ip_version = 4u, .allow = 0xFFu};
    IcmpProbe.permit(probe_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, probe->status);
    probe->request_args = (IcmpProbeRequestArgs){.out = ask,
                                                 .target = (const embed_u8 *)"eth0",
                                                 .out_cap = EMBED_SIZEOF(ask),
                                                 .id = 9u,
                                                 .target_len = 4u,
                                                 .kind = IDEMIP_PROBE_BY_NAME,
                                                 .ip_version = 4u,
                                                 .local = EMBED_TRUE};
    IcmpProbe.request(probe_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, probe->status);
    receive(datagram_in(PEER0, IDEMIP_IP4_PROTO_ICMP, EMBED_NULL, 0u, ask, probe->out_len), NOW);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = sent_ip(0u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_EXT_ECHO_REPLY, ip[20]);
    TEST_ASSERT_EQUAL_HEX32(IP0, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_HEX32(PEER0, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip4_ttl(ip));
    TEST_ASSERT_EQUAL_HEX8(0u, idemip_ip4_tos(ip));
    TEST_ASSERT_TRUE(idemip_ip4_df(ip));
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DISPATCH_IO(dispatch_mem)->act &
                                    (IDEMIP_DISPATCH_ACT_SEND | IDEMIP_DISPATCH_ACT_PROBE));
#endif
}

// RFC 826: the answer goes to the hardware address that asked. With no room in the ring it is BUSY, as with no buffer.
void test_an_arp_request_has_its_reply_on_the_link(void)
{
    const DispatchIo *const di = receiver_up();
    idemip_eth_build(g_in, g_bcast, g_peer_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    idemip_arp_build_request(g_in + IDEMIP_ETH_HDR_LEN, g_peer_mac, PEER0, IP0);
    receive(60u, NOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    TEST_ASSERT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_SEND);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer_mac, g_log[0], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REPLY, idemip_arp_op(g_log[0] + IDEMIP_ETH_HDR_LEN));
    TEST_ASSERT_EQUAL_HEX32(IP0, idemip_arp_spa(g_log[0] + IDEMIP_ETH_HDR_LEN));
    g_room[0] = 0u;
    receive(60u, NOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, di->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
}

// --- the messages about a path -----------------------------------------------

#define GW1 0xC63364FEu
#define TR IDEMIP_IP4_GATEWAY_REROUTE_MS
#define TRY IDEMIP_IP4_GATEWAY_PROBE_MS

// An ICMP message from @p from that quotes a datagram of @p src to @p dst. word is the second one of the message.
static void about_at(embed_u32 now_ms, embed_u32 from, embed_u16 type_code, embed_u32 word, embed_u32 src,
                     embed_u32 dst, embed_u8 proto)
{
    embed_u8 message[IDEMIP_ICMP_OFF_QUOTE + 28u] = {0u};
    const IdemIpIp4Fields quoted = {.total_len = 1400u, .ttl = 9u, .proto = proto, .src = src, .dst = dst};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message, .val = type_code, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 4, .val = word, .width = MMGR_ENDIAN_32);
    idemip_ip4_build(message + IDEMIP_ICMP_OFF_QUOTE, &quoted);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 2, .val = idemip_cksum(message, EMBED_SIZEOF(message)),
               .width = MMGR_ENDIAN_16);
    receive(datagram_in(from, IDEMIP_IP4_PROTO_ICMP, EMBED_NULL, 0u, message, EMBED_SIZEOF(message)), now_ms);
}

static void about(embed_u32 from, embed_u16 type_code, embed_u32 word, embed_u32 src, embed_u32 dst, embed_u8 proto)
{
    about_at(NOW, from, type_code, word, src, dst, proto);
}

static embed_u32 hop_of(embed_u32 dst)
{
    io()->path4_args = (OutputPath4Args){.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->path.next_hop;
}

static embed_u16 mtu_of(embed_u32 dst)
{
    (void)hop_of(dst);
    return io()->path.mtu;
}

// RFC 1122 sec 3.2.2.2: a Redirect changes the first hop of its destination alone. The sender must be that first hop,
// and the gateway a node of the same network.
void test_a_redirect_moves_one_destination(void)
{
    (void)receiver_up();
    learn(GW0, g_gw_mac, 0u);
    learn(PEER1, g_peer_mac, 0u);
    about(PEER2, 0x0501u, PEER1, IP0, FAR, 17u);
    about(GW0, 0x0501u, IP0, IP0, FAR, 17u);
    about(GW0, 0x0501u, PEER1, PEER2, FAR, 17u);
    about(GW0, 0x0501u, IP1, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(GW0, hop_of(FAR), "none of these is a Redirect that a host takes");
    about(GW0, 0x0501u, PEER1, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_HEX32(PEER1, hop_of(FAR));
    TEST_ASSERT_EQUAL_HEX32(GW0, hop_of(FAR + 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    expect_frame(0u, 0u, g_peer_mac, IP0, FAR, 40u);
    // sec 3.3.1.2 has a Network Redirect as the same thing.
    about(PEER1, 0x0500u, PEER2, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_HEX32(PEER2, hop_of(FAR));
}

// RFC 1191 sec 3: a Datagram Too Big lowers the estimate of its path, never raises it, and never goes below 68. sec 6.3
// has the estimate end after a time.
//
// RFC 1812 sec 4.2.3.3: "When a router is originating an IP datagram, it SHOULD use the scheme described in
// [INTERNET:14] to limit the datagram's size."
// RFC 4821 sec 5.2: "The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU
// values reported by ICMP PTB messages."
// RFC 4821 sec 5.2: "the minimum value SHOULD be stored."
// RFC 4821 sec 5.2: "Network or subnet numbers MUST NOT be used as representations of a path,"
// RFC 4821 sec 8: "they SHOULD be fragmented to the Path MTU in the host IP layer even if they are smaller than the MTU
// of the first link, directly attached to the host."
void test_a_datagram_too_big_lowers_the_path(void)
{
    (void)receiver_up();
    learn(GW0, g_gw_mac, 0u);
    about(PEER2, 0x0304u, 1006u, PEER2, FAR, 17u);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1500u, mtu_of(FAR), "the quoted datagram is of another host");
    about(PEER2, 0x0301u, 1006u, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1500u, mtu_of(FAR), "a Host Unreachable has no MTU");
    about(PEER2, 0x0304u, 60u, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(FAR));
    about(PEER2, 0x0304u, 1006u, IP0, PEER0, 17u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no router is on the way to a neighbor");
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(PEER0));
    about(PEER2, 0x0304u, 1006u, IP0, 0xF0000001u, 17u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no datagram of this host went to class E");
    about(PEER2, 0x0304u, 1006u, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_UINT16(1500u, IDEMIP_PMTU4_IO(pmtu4_mem)->too_big_args.first_hop_mtu);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IP4_ROUTE_IO(route_mem)->pmtu_args.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_ROUTE_SCOPE_PREFER, IDEMIP_IP4_ROUTE_IO(route_mem)->pmtu_args.scope);
    TEST_ASSERT_EQUAL_UINT16(1006u, mtu_of(FAR));
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(FAR + 1u));
    about(PEER2, 0x0304u, 1400u, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_UINT16(1006u, mtu_of(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 1400u));
    TEST_ASSERT_EQUAL_UINT(2u, expect_fragments(0u, 1006u, 1400u));
    // sec 5 has the plateau below the quoted length for a router that gives no MTU.
    about(PEER2, 0x0304u, 0u, IP0, FAR + 1u, 17u);
    TEST_ASSERT_EQUAL_UINT16(1006u, mtu_of(FAR + 1u));
    (void)run_ticks(NOW + IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(FAR));
    bind_units();
    io()->bind_args.pmtu4 = EMBED_NULL;
    Output.bind(work);
    io()->now_ms = NOW;
    about(PEER2, 0x0304u, 1006u, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1500u, mtu_of(FAR), "a host without the unit has the MTU of the link");
}

// RFC 4821 sec 9: "There MUST be a mechanism that permits an application to send datagrams that are larger than
// eff_pmtu, the operating systems estimate of the Path MTU, without being fragmented." RFC 4821 sec 9: "If these are
// IPv4 packets, they MUST have the DF bit set."
//
// RFC 4821 sec 4: "All implementations MUST include mechanisms for applications to selectively transmit packets larger
// than the current effective Path MTU, but smaller than the first-hop link MTU."
// RFC 4821 sec 9: "A third mode is REQUIRED where the datagram is sent even if it is larger than the current estimate
// of the Path MTU."
// RFC 8899 sec 3: "The network interface below the PL is REQUIRED to provide a way to transmit a probe packet that is
// larger than the PLPMTU."
// RFC 8899 sec 3: "In IPv4, a probe packet MUST be sent with the Don't Fragment (DF) bit set in the IP header and
// without network layer endpoint fragmentation."
// RFC 8899 sec 4.5: "MUST suspend network layer processing of outgoing packets that enforces a PMTU"
void test_a_probe_goes_past_the_estimate_of_the_path(void)
{
    (void)receiver_up();
    learn(GW0, g_gw_mac, 0u);
    about(PEER2, 0x0304u, 1006u, IP0, FAR, 17u);
    TEST_ASSERT_EQUAL_UINT16(1006u, mtu_of(FAR));
    OutputSend4Args args = {
        .payload = g_payload, .payload_len = 1400u, .dst = FAR, .netif = IDEMIP_OUTPUT_NETIF_ANY, .df = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    args.df = EMBED_FALSE;
    args.probe = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    expect_frame(0u, 0u, g_gw_mac, IP0, FAR, 1400u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_IP4_FLAG_DF, idemip_ip4_flags_frag(sent_ip(0u)));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1006u, mtu_of(FAR), "a probe changes no estimate");
    // The link is the bound of a probe.
    args.payload_len = 1480u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    args.payload_len = 1481u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    args.dst = IP0;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_args(&args), "the path to this host has a bound too");
    args.payload_len = 1400u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
}

// IEEE 802.1Q: the tag takes 4 octets of the buffer of a frame, so a path by a tagged interface has a smaller MTU. The
// path of a datagram to this host has no tag.
void test_a_path_has_the_room_of_its_own_interface(void)
{
    (void)receiver_up();
    learn(PEER_IF1, g_peer_mac, 1u);
    bind_if(1u, dma_mem[1], 100u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(PEER0));
    TEST_ASSERT_EQUAL_UINT16(1496u, mtu_of(PEER_IF1));
    OutputSend4Args args = {.payload = g_payload,
                            .payload_len = 1477u,
                            .dst = PEER_IF1,
                            .proto = 253u,
                            .netif = IDEMIP_OUTPUT_NETIF_ANY,
                            .probe = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    args.payload_len = 1476u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    bind_if(0u, dma_mem[0], 100u, EMBED_TRUE);
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 1500u;
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(IP0));
}

// RFC 1191 sec 3: an attempt to detect an increase "MUST NOT be done less than 5 minutes after a Datagram Too Big
// message has been received for the given destination". A message that does not lower the estimate is one too.
void test_the_last_datagram_too_big_starts_the_clock_again(void)
{
    static const embed_u16 again[] = {1006u, 1400u, 1500u};
    const embed_u32 late = NOW + IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS - 1000u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(again) / EMBED_SIZEOF(again[0]); i++)
    {
        setUp();
        (void)receiver_up();
        learn(GW0, g_gw_mac, 0u);
        about(PEER2, 0x0304u, 1006u, IP0, FAR, 17u);
        about_at(late, PEER2, 0x0304u, again[i], IP0, FAR, 17u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        (void)run_ticks(NOW + IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(1006u, mtu_of(FAR), "the estimate rose after one second");
        (void)run_ticks(late + IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS + IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS);
        TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(FAR));
    }
    // A message that says nothing new of a path with no estimate gives it none, and takes no row for it.
    about(PEER2, 0x0304u, 1500u, IP0, FAR + 1u, 17u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(FAR + 1u));
    IDEMIP_IP4_ROUTE_IO(route_mem)->lookup_args = (Ip4RouteLookupArgs){.dst = FAR + 1u};
    Ip4Route.lookup(route_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_ROUTE_IO(route_mem)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_IP4_ROUTE_IO(route_mem)->path.pmtu);
    // The MTU of the link that the path takes says whether there is an estimate.
    set_mtu(1u, 1400u);
    route_add(OTHER, MASK, PEER_IF1, 1u);
    about(PEER2, 0x0304u, 1400u, IP0, OTHER + 1u, 17u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(1400u, mtu_of(OTHER + 1u));
    TEST_ASSERT_EQUAL_UINT8(1u, io()->path.netif);
    IDEMIP_IP4_ROUTE_IO(route_mem)->lookup_args = (Ip4RouteLookupArgs){.dst = OTHER + 1u};
    Ip4Route.lookup(route_mem);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_IP4_ROUTE_IO(route_mem)->path.pmtu);
}

// RFC 5927 sec 4.1: an ICMP error that names no segment in flight is not to be believed. This host has no such
// connection.
void test_a_datagram_too_big_for_no_connection_changes_nothing(void)
{
    (void)receiver_up();
    about(PEER2, 0x0304u, 1006u, IP0, FAR, IDEMIP_IP4_PROTO_TCP);
    TEST_ASSERT_EQUAL_UINT16((IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP) ? 1500u : 1006u, mtu_of(FAR));
}

// RFC 4293 sec 5 has icmpStatsOutMsgs count the messages "that the entity attempted to send", those of the caller too.
void test_a_message_of_the_caller_counts(void)
{
    OutputSend4Args args = {.payload = g_payload,
                            .payload_len = 20u,
                            .dst = PEER0,
                            .proto = IDEMIP_IP4_PROTO_ICMP,
                            .netif = IDEMIP_OUTPUT_NETIF_ANY};
    learn(PEER0, g_peer_mac, 0u);
    g_payload[0] = IDEMIP_ICMP_ECHO;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS));
    StatsIo *const st = IDEMIP_STATS_IO(stats_mem);
    st->icmp_args = (StatsIcmpArgs){.ip_version = 4u, .type = IDEMIP_ICMP_ECHO, .out = EMBED_TRUE};
    Stats.icmp_count(stats_mem);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_ICMP_MSG_STATS, st->value);
    args.proto = 200u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS));
}

// The answer of a gateway to the probe in frame @p index.
static void answer(unsigned index, embed_u32 gw)
{
    embed_u8 message[IDEMIP_ICMP_ECHO_HDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message, .src = sent_ip(index) + IDEMIP_IPV4_HDR_LEN,
               .bytes = EMBED_SIZEOF(message));
    idemip_icmp_echo_reply(message, EMBED_SIZEOF(message));
    receive(datagram_in(gw, IDEMIP_IP4_PROTO_ICMP, EMBED_NULL, 0u, message, EMBED_SIZEOF(message)), io()->now_ms);
}

static void expect_probe(unsigned index, embed_u32 gw)
{
    const embed_u8 *const ip = sent_ip(index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(g_log_len[index] - IDEMIP_ETH_HDR_LEN)));
    TEST_ASSERT_EQUAL_HEX32(gw, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_HEX32((g_log_if[index] == 0u) ? IP0 : IP1, idemip_ip4_src(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_ICMP, idemip_ip4_proto(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO, ip[IDEMIP_IPV4_HDR_LEN]);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum(ip + IDEMIP_IPV4_HDR_LEN, IDEMIP_ICMP_ECHO_HDR_LEN));
}

// RFC 1122 sec 3.3.1.4: "the IP layer would send a ping to the gateway, followed immediately by the datagram". Nothing
// is sent with no traffic, and an answer ends the probes.
void test_a_quiet_gateway_gets_a_probe_before_the_datagram(void)
{
    (void)receiver_up();
    learn(GW0, g_gw_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    IDEMIP_ARP_IO(arp_mem)->now_ms = NOW + TR;
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, run_ticks(NOW + TR), "no traffic, no probe");
    (void)hop_of(FAR);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, g_logged, "a question sends nothing");
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 41u));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    expect_probe(1u, GW0);
    expect_frame(2u, 0u, g_gw_mac, IP0, FAR, 41u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS));
    answer(1u, GW0);
    io()->now_ms = NOW + TR + (5u * TRY);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 42u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(4u, g_logged, "it answered, so the next probe is far");
    expect_frame(3u, 0u, g_gw_mac, IP0, FAR, 42u);
#endif
}

static void advise_on(embed_u32 dst, embed_u32 now_ms, IdemIpOutputAdvice advice)
{
    io()->now_ms = now_ms;
    io()->path4_args = (OutputPath4Args){.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY, .advice = advice};
    Output.path4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

// RFC 1122 sec 3.3.1.4: "the layers above and/or below the Internet layer SHOULD be able to give 'advice' on the status
// of route cache entries". Bad advice about a path has its gateway asked before the next datagram, and good advice
// keeps the question away.
void test_the_advice_on_a_path_is_about_its_gateway(void)
{
    (void)receiver_up();
    learn(GW0, g_gw_mac, 0u);
    learn(PEER0, g_peer_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    advise_on(PEER0, NOW, IDEMIP_OUTPUT_ADVICE_BAD);
    TEST_ASSERT_EQUAL_HEX32(PEER0, io()->path.next_hop);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 41u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(2u, g_logged, "the path of a neighbor has no gateway");
    advise_on(FAR, NOW, IDEMIP_OUTPUT_ADVICE_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 42u));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    advise_on(FAR, NOW, IDEMIP_OUTPUT_ADVICE_BAD);
    TEST_ASSERT_EQUAL_HEX32(GW0, io()->path.next_hop);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(3u, g_logged, "a question sends nothing");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 43u));
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    expect_probe(3u, GW0);
    expect_frame(4u, 0u, g_gw_mac, IP0, FAR, 43u);
    // The gateway gives no answer, and an acknowledgment that came through it is one.
    advise_on(FAR, NOW + 1u, IDEMIP_OUTPUT_ADVICE_GOOD);
    io()->now_ms = NOW + (5u * TRY);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 44u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(6u, g_logged, "the gateway works, so nothing asks it");
    TEST_ASSERT_EQUAL_HEX32(GW0, hop_of(FAR));
#endif
    // A host with no table has no gateway to remember.
    bind_units();
    io()->bind_args.ip4_route = EMBED_NULL;
    Output.bind(work);
    advise_on(FAR, NOW, IDEMIP_OUTPUT_ADVICE_BAD);
    TEST_ASSERT_EQUAL_HEX32(GW0, io()->path.next_hop);
}

// RFC 1122 sec 3.3.1.5: "the IP layer MUST select a different default gateway (assuming more than one default is
// known)". The gateway of the other interface is one.
void test_a_dead_gateway_gives_its_place_to_another(void)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    learn(GW0, g_gw_mac, 0u);
    learn(GW1, g_peer_mac, 1u);
    set_addr(1u, IP1, MASK, GW1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    for (embed_u32 i = 0u; i < IDEMIP_IP4_GATEWAY_PROBES; i++)
    {
        io()->now_ms = NOW + TR + (i * TRY);
        IDEMIP_ARP_IO(arp_mem)->now_ms = io()->now_ms;
        learn(GW0, g_gw_mac, 0u);
        learn(GW1, g_peer_mac, 1u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
        expect_probe(1u + (2u * i), GW0);
        expect_frame(2u + (2u * i), 0u, g_gw_mac, IP0, FAR, 40u);
    }
    const unsigned first = g_logged;
    io()->now_ms += TRY;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_HEX32(GW1, io()->path.next_hop);
    // The new gateway had no good news in all that time, so it has a probe of its own.
    expect_probe(first, GW1);
    expect_frame(first + 1u, 1u, g_peer_mac, IP1, FAR, 40u);
#endif
}

// RFC 1122 sec 3.3.1.4 has "Failure to ARP" as negative advice. A gateway that is not on its link gets no Echo Request,
// and the datagrams go to the other one after the same count of tries.
void test_a_gateway_that_arp_does_not_find_is_dead(void)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    learn(GW1, g_peer_mac, 1u);
    set_addr(1u, IP1, MASK, GW1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    embed_u32 now = NOW + ((embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, run_ticks(now), "the datagram ends");
    for (embed_u32 i = 0u; i < IDEMIP_IP4_GATEWAY_PROBES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
        TEST_ASSERT_EQUAL_HEX32(GW0, io()->path.next_hop);
        now += TRY;
        io()->now_ms = now;
    }
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_HEX32(GW1, io()->path.next_hop);
    expect_frame(0u, 1u, g_peer_mac, IP1, FAR, 40u);
#endif
}

// The gateway of a probe has no entry of the ARP table. The entry that the probe opens starts at the clock of the call.
void test_a_probe_asks_for_its_gateway(void)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    learn(GW0, g_gw_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    ArpTable.clear(arp_mem);
    const embed_u32 now = NOW + (4u * TR);
    io()->now_ms = now;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 41u));
    ArpTableIo *const ar = IDEMIP_ARP_IO(arp_mem);
    ar->now_ms = now + 1u;
    ArpTable.tick(arp_mem);
    ar->find_args = (ArpFindArgs){.spa = GW0, .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4, .netif = 0u};
    ArpTable.find(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ar->status);
#endif
}

// A probe takes no place from a datagram: with each row in use it waits for a later one.
void test_a_probe_displaces_no_datagram(void)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    learn(GW0, g_gw_mac, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    io()->now_ms = NOW + TR;
    learn(GW0, g_gw_mac, 0u);
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER1 + i, 40u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 41u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_frame(1u, 0u, g_gw_mac, IP0, FAR, 41u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 42u));
    expect_probe(2u, GW0);
    expect_frame(3u, 0u, g_gw_mac, IP0, FAR, 42u);
    // A gateway on an interface with no address of this host cannot be asked.
    set_addr(0u, 0u, 0u, 0u);
    set_addr(1u, 0u, 0u, 0u);
    route_add(0u, 0u, PEER_IF1, 1u);
    io()->now_ms = NOW + (3u * TR);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
#endif
}

// A better gateway that is dead has its slow probe (RFC 1122 sec 3.3.1.5). One on an interface with no address, or on
// one that this build does not have, cannot be asked, and the datagram goes by the gateway in use.
void test_a_gateway_that_cannot_be_asked_holds_up_nothing(void)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(route_mem);
    set_addr(1u, 0u, 0u, 0u);
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u8 netif = (i == 0u) ? 1u : IDEMIP_NETIF_COUNT;
        const unsigned first = g_logged;
        Ip4Route.clear(route_mem);
        route->now_ms = NOW;
        route_add(0u, 0u, PEER_IF1, netif);
        route->lookup_args = (Ip4RouteLookupArgs){.dst = FAR};
        route->advise_args = (Ip4RouteAdviseArgs){.gw = PEER_IF1, .netif = netif, .advice = IDEMIP_IP4_ADVICE_PROBED};
        for (embed_u32 probe = 0u; probe < IDEMIP_IP4_GATEWAY_PROBES; probe++)
        {
            Ip4Route.advise(route_mem);
        }
        route->now_ms = NOW + TRY;
        Ip4Route.lookup(route_mem);
        io()->now_ms = NOW + TRY + IDEMIP_IP4_GATEWAY_RECHECK_MS;
        learn(GW0, g_gw_mac, 0u);
        learn(PEER_IF1, g_peer_mac, netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(i + 1u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS), "one datagram each time");
        TEST_ASSERT_EQUAL_UINT(first + 1u, g_logged);
        expect_frame(first, 0u, g_gw_mac, IP0, FAR, 40u);
        TEST_ASSERT_EQUAL_HEX32(PEER_IF1, route->ask.addr);
    }
    // A host that counts nothing sends its probes as well.
    Ip4Route.clear(route_mem);
    bind_units();
    io()->bind_args.stats = EMBED_NULL;
    Output.bind(work);
    const unsigned first = g_logged;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    io()->now_ms += TR;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(FAR, 40u));
    TEST_ASSERT_EQUAL_UINT(first + 3u, g_logged);
    expect_probe(first + 1u, GW0);
#endif
}

// RFC 3927 sec 2.6.2: a datagram with a link-local source stays on the link of that address, and the gateway of another
// interface has no part in it.
void test_a_link_local_source_stays_on_its_link(void)
{
    static const embed_u32 own = 0xA9FE0101u;
    set_addr(0u, own, 0xFFFF0000u, 0u);
    set_addr(1u, IP1, MASK, GW1);
    learn(FAR, g_peer_mac, 0u);
    const OutputSend4Args args = {
        .payload = g_payload, .payload_len = 40u, .dst = FAR, .src = own, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    expect_frame(0u, 0u, g_peer_mac, own, FAR, 40u);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(GW1, hop_of(FAR), "a source that nobody names is the one of the gateway");
    TEST_ASSERT_EQUAL_HEX32(IP1, io()->path.src);
}

// A table with a row from add in each place has no room for the gateway of an interface, which then has the datagram
// still. A row for an interface that this build does not have is no path.
void test_a_full_table_leaves_the_gateway_of_the_interface(void)
{
    for (embed_u32 i = 0u; i < IDEMIP_IP4_ROUTES; i++)
    {
        route_add(0x0A000000u + (i << 16), 0xFFFF0000u, PEER1, 0u);
    }
    TEST_ASSERT_EQUAL_HEX32(GW0, hop_of(FAR));
    Ip4Route.clear(route_mem);
    route_add(0u, 0u, PEER1, IDEMIP_NETIF_COUNT);
    TEST_ASSERT_EQUAL_HEX32(GW0, hop_of(FAR));
}

// icmp4 takes three messages and refuses each other one, and one that is too short for what it says.
void test_a_message_about_no_path_is_refused(void)
{
    embed_u8 message[IDEMIP_ICMP_OFF_QUOTE + 28u] = {0x05u, 0x01u};
    const IdemIpIp4Fields quoted = {.total_len = 60u, .ttl = 9u, .proto = 17u, .src = IP0, .dst = FAR};
    idemip_ip4_build(message + IDEMIP_ICMP_OFF_QUOTE, &quoted);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 4, .val = PEER1, .width = MMGR_ENDIAN_32);
    const OutputIcmp4Args good = {.msg = message, .len = EMBED_SIZEOF(message), .src = GW0, .netif = 0u};
    OutputIcmp4Args bad[4] = {good, good, good, good};
    bad[0].msg = EMBED_NULL;
    bad[1].len = IDEMIP_ICMP_ECHO_HDR_LEN - 1u;
    bad[2].len = IDEMIP_ICMP_OFF_QUOTE + IDEMIP_IPV4_HDR_LEN - 1u;
    bad[3].src = PEER2;
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        io()->icmp4_args = bad[i];
        Output.icmp4(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    }
    io()->icmp4_args = good;
    Output.icmp4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NONE, io()->error);
    static const embed_u16 others[] = {0x0800u, 0x0B00u, 0x0303u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(others) / EMBED_SIZEOF(others[0]); i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message, .val = others[i], .width = MMGR_ENDIAN_16);
        Output.icmp4(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    // An Echo Reply of a node that is no gateway says nothing about a path.
    message[0] = IDEMIP_ICMP_ECHO_REPLY;
    io()->icmp4_args.src = PEER2;
    Output.icmp4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_IP4_DEAD_GATEWAY ? IDEMIP_BUSY : IDEMIP_ERR, io()->status);
    Output.icmp4(EMBED_NULL);
    bind_units();
    io()->bind_args.ip4_route = EMBED_NULL;
    Output.bind(work);
    Output.icmp4(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a host with no table has no path to change");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    (void)run_ticks(NOW + ((embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0u, .bytes = IDEMIP_OUTPUT_BORROW);
    io()->icmp4_args = good;
    Output.icmp4(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a borrow that nobody cleared");
}

static IdemIpStatus found(embed_u32 dst, embed_u16 mtu)
{
    io()->path4_args = (OutputPath4Args){.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    io()->found_mtu = mtu;
    Output.mtu4(work);
    return io()->status;
}

// A transport found the MTU of its path. The next look at the path has it, and a larger one that a probe proved too. A
// destination on a connected network has no row, so its transport keeps the size for itself.
//
// RFC 4821 sec 5.2: "The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU
// values reported by ICMP PTB messages."
void test_a_size_that_a_transport_finds_is_the_one_of_the_path(void)
{
    route_add(0u, 0u, GW0, 0u);
    const embed_u16 link = mtu_of(FAR);
    // Explicit casts narrow three sizes below the one of the link.
    const embed_u16 less = (embed_u16)(link - 100u);
    const embed_u16 lower = (embed_u16)(link - 200u);
    const embed_u16 least = (embed_u16)(link - 300u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, found(FAR, link));
    TEST_ASSERT_EQUAL_UINT16(link, mtu_of(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, found(FAR, lower));
    TEST_ASSERT_EQUAL_UINT16(link - 200u, mtu_of(FAR));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, found(FAR, less));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(link - 100u, mtu_of(FAR), "the packet arrived, so the path takes it");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(link, mtu_of(FAR + 1u), "another destination is another path");

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, found(PEER0, lower));
    TEST_ASSERT_EQUAL_UINT16(link, mtu_of(PEER0));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, found(0u, lower));
    io()->path4_args = (OutputPath4Args){.dst = FAR, .netif = IDEMIP_NETIF_COUNT};
    Output.mtu4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->path4_args.netif = 0u;
    io()->found_mtu = least;
    Output.mtu4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(link - 300u, mtu_of(FAR));
    Output.mtu4(EMBED_NULL);
    bind_units();
    io()->bind_args.ip4_route = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, found(FAR, lower));
    mmgr_buf_zero(work, IDEMIP_OUTPUT_BORROW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, found(FAR, lower));
}

// One tick, each phase to its end. Returns the steps of the send path.
static unsigned whole_tick(embed_u32 now_ms)
{
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    unsigned sent = 0u;
    ti->open_args = (TickOpenArgs){.now_ms = now_ms, .rand = 7u};
    Tick.open(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    static void (*const phases[])(embed_u8 *) = {Tick.drain, Tick.service, Tick.flush};
    for (embed_word i = 0u; i < 3u; i++)
    {
        for (unsigned turns = 0u; turns < 64u; turns++)
        {
            io()->now_ms = NOT_GIVEN;
            phases[i](tick_mem);
            expect_given(io()->now_ms, now_ms, "the send path has another clock");
            if (ti->status != IDEMIP_OK)
            {
                break;
            }
            sent += (ti->unit == IDEMIP_TICK_UNIT_OUTPUT) ? 1u : 0u;
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ti->status);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_DONE, ti->phase);
    return sent;
}

static void tick_up(void)
{
    (void)receiver_up();
    idemip_test_borrow(&tick_mem, TICK_BYTES, idemip_owner_tick);
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    Tick.clear(tick_mem);
    ti->bind_args = (TickBindArgs){.dispatch = dispatch_mem,
                                   .stats = stats_mem,
                                   .arp = arp_mem,
                                   .output = work,
                                   .netif = netif_mem,
                                   .loopif = loopif_mem};
    Tick.bind(tick_mem);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        ti->if_args = (TickIfArgs){.dma = dma_mem[i], .out = g_scratch, .out_cap = EMBED_SIZEOF(g_scratch), .index = i};
        Tick.if_bind(tick_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    }
}

// RFC 1122 sec 3.2.1.3 (g): a datagram to this host comes in by the loopback interface, and the drain phase takes it.
// The caller does the send and the ticks. One tick takes IDEMIP_LOOPIF_FRAMES frames at most, so two services of this
// host that answer each other do not hold a tick.
void test_a_tick_takes_the_frames_of_the_loopback_interface(void)
{
    embed_u8 message[24] = {IDEMIP_ICMP_ECHO, 0u, 0u, 0u, 0x12u, 0x34u, 0u, 1u, 0xA5u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 2, .val = idemip_cksum(message, EMBED_SIZEOF(message)),
               .width = MMGR_ENDIAN_16);
    tick_up();
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(dispatch_mem);
    set_flags(1u, (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK, 0u);
    set_addr(1u, 0x7F000001u, 0xFF000000u, 0u);
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.index = 1u;
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_LOOPIF_IO(loopif_mem)->status);
    const OutputSend4Args ask = {.payload = message,
                                 .payload_len = EMBED_SIZEOF(message),
                                 .dst = 0x7F000001u,
                                 .proto = IDEMIP_IP4_PROTO_ICMP,
                                 .netif = IDEMIP_OUTPUT_NETIF_ANY};
    for (unsigned i = 0u; i < IDEMIP_LOOPIF_FRAMES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&ask));
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_LOOPIF_FRAMES, if_ctr(1u, IDEMIP_STAT_IF_OUT_UCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_LOOPIF_FRAMES * 62u, if_ctr(1u, IDEMIP_STAT_IF_OUT_OCTETS));

    // The first frame is where the step reports it until the next step.
    ti->open_args = (TickOpenArgs){.now_ms = NOW, .rand = 7u};
    Tick.wait(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ti->until_ms, "a frame of this host waits");
    Tick.open(tick_mem);
    Tick.drain(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    TEST_ASSERT_EQUAL_UINT8(1u, ti->netif);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DISPATCH_DESC_NONE, ti->desc);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ETH_HDR_LEN + 44u, ti->len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(message, di->frame + IDEMIP_ETH_HDR_LEN + 20u, EMBED_SIZEOF(message));
    Loopif.claim(loopif_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_LOOPIF_IO(loopif_mem)->status, "the frame is still out");

    // A tick that opens in the middle of one gives that frame back and takes the others.
    (void)whole_tick(NOW + 1u);
    // The requests of this case and their replies.
    TEST_ASSERT_EQUAL_UINT32(2u * IDEMIP_LOOPIF_FRAMES, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_LOOPIF_FRAMES + 1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS),
                                     "one tick has a bound of its own");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_LOOPIF_FRAMES, ti->frames);
    (void)whole_tick(NOW + 2u);
    TEST_ASSERT_EQUAL_UINT32(2u * IDEMIP_LOOPIF_FRAMES, ctr(IDEMIP_STAT_ICMP4_IN_MSGS));
    Loopif.claim(loopif_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_LOOPIF_IO(loopif_mem)->status, "each frame came in");
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);

    // A second bind gives back the frame that is out, and with no loopback interface there is nothing to take.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&ask));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&ask));
    ti->open_args.now_ms = NOW + 3u;
    Tick.open(tick_mem);
    Tick.drain(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    for (unsigned i = 0u; i < 2u; i++)
    {
        ti->bind_args.dispatch = (i == 0u) ? EMBED_NULL : dispatch_mem;
        ti->bind_args.loopif = (i == 0u) ? loopif_mem : EMBED_NULL;
        Tick.bind(tick_mem);
        Tick.open(tick_mem);
        Tick.drain(tick_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ti->status);
    }
    Loopif.claim(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_LOOPIF_IO(loopif_mem)->status);
}

// Two services of this host that answer each other never stop. A tick takes IDEMIP_LOOPIF_FRAMES of their datagrams and
// ends.
void test_a_service_that_answers_itself_does_not_hold_a_tick(void)
{
    // An Echo Reply is a datagram that gets no answer from the receive path itself.
    embed_u8 message[24] = {IDEMIP_ICMP_ECHO_REPLY};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 2, .val = idemip_cksum(message, EMBED_SIZEOF(message)),
               .width = MMGR_ENDIAN_16);
    const OutputSend4Args answer = {.payload = message,
                                    .payload_len = EMBED_SIZEOF(message),
                                    .dst = IP0,
                                    .proto = IDEMIP_IP4_PROTO_ICMP,
                                    .netif = IDEMIP_OUTPUT_NETIF_ANY};
    tick_up();
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&answer));
    for (embed_u32 tick = 0u; tick < 3u; tick++)
    {
        unsigned taken = 0u;
        ti->open_args = (TickOpenArgs){.now_ms = NOW + tick, .rand = 7u};
        Tick.open(tick_mem);
        for (Tick.drain(tick_mem); ti->status == IDEMIP_OK && taken < 16u; Tick.drain(tick_mem))
        {
            taken++;
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&answer));
        }
        TEST_ASSERT_EQUAL_UINT(IDEMIP_LOOPIF_FRAMES, taken);
    }
}

// --- the group messages -------------------------------------------------------

#define GROUP 0xEF010203u
static embed_u8 *igmp_mem;

static IgmpIo *group_up(void)
{
    idemip_test_borrow(&igmp_mem, IDEMIP_IGMP_BORROW, idemip_owner_igmp);
    Igmp.clear(igmp_mem);
    IgmpIo *const ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->bind_args.output = work;
    Igmp.bind(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    ig->group_args = (IgmpGroupArgs){.group = GROUP, .now_ms = NOW, .rand = 77u, .netif = 0u};
    return ig;
}

// A frame with an IGMP message as RFC 9776 sec 4 has it on the wire. Returns the message.
static const embed_u8 *expect_igmp(unsigned index, embed_u8 netif, embed_u32 dst, embed_u8 type, embed_word len)
{
    const embed_u8 mac[IDEMIP_MAC_LEN] = {0x01u, 0x00u, 0x5Eu, (embed_u8)((dst >> 16) & 0x7Fu), (embed_u8)(dst >> 8),
                                          // Explicit cast narrows the read to its width.
                                          (embed_u8)dst};
    const embed_u8 *const ip = sent_ip(index);
    TEST_ASSERT_EQUAL_UINT8(netif, g_log_if[index]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac, g_log[index], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(g_log_len[index] - IDEMIP_ETH_HDR_LEN)));
    TEST_ASSERT_EQUAL_HEX32(dst, idemip_ip4_dst(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_IP_PROTO, idemip_ip4_proto(ip));
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip4_ttl(ip));
    TEST_ASSERT_EQUAL_HEX8(0xC0u, idemip_ip4_tos(ip));
    TEST_ASSERT_EQUAL_UINT8(24u, idemip_ip4_hdr_len(ip));
    TEST_ASSERT_EQUAL_HEX32(0x94040000u,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ip + IDEMIP_IPV4_HDR_LEN,
                                                  .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT16(24u + len, idemip_ip4_total_len(ip));
    TEST_ASSERT_EQUAL_HEX8(type, ip[24]);
    TEST_ASSERT_TRUE(idemip_cksum_valid(ip + 24, len));
    return ip + 24;
}

static void expect_nothing_owed(void)
{
    const IgmpIo *const ig = IDEMIP_IGMP_IO(igmp_mem);
    TEST_ASSERT_FALSE(ig->owe.report || ig->owe.leave || ig->owe.v3);
}

// RFC 9776 sec 5.1: "A change of interface state causes the system to immediately transmit a State-Change Report from
// that interface", and it goes again as many times as the Robustness Variable has. The tick sends those. Each one has
// the Router Alert option of RFC 2113 sec 2.1: "Copied flag: 1 (all fragments must carry the option)", with the value
// "0 - Router shall examine packet".
void test_a_membership_sends_its_reports(void)
{
    // Explicit cast narrows the read to its width.
    IgmpIo *const ig = group_up();
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    TEST_ASSERT_EQUAL_HEX32(GROUP, ig->group);
    expect_nothing_owed();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *report = expect_igmp(0u, 0u, 0xE0000016u, IDEMIP_IGMP_TYPE_REPORT_V3, 16u);
    TEST_ASSERT_EQUAL_UINT16(1u,
                             (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                   .src = report + IDEMIP_IGMP_OFF_V3_NREC, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX8(4u, report[8]);
    TEST_ASSERT_EQUAL_HEX32(
        GROUP, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = report + 12, .width = MMGR_ENDIAN_32));
    tick_up();
    IDEMIP_TICK_IO(tick_mem)->bind_args.igmp = igmp_mem;
    Tick.bind(tick_mem);
    (void)whole_tick(NOW + IDEMIP_IGMP_V3_UNSOLICITED_MS);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IGMP_ROBUSTNESS, g_logged);
    (void)expect_igmp(IDEMIP_IGMP_ROBUSTNESS - 1u, 0u, 0xE0000016u, IDEMIP_IGMP_TYPE_REPORT_V3, 16u);
    Igmp.leave(igmp_mem);
    report = expect_igmp(IDEMIP_IGMP_ROBUSTNESS, 0u, 0xE0000016u, IDEMIP_IGMP_TYPE_REPORT_V3, 16u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IGMP_TO_IN, report[8]);
    const embed_u32 source = FAR;
    ig->group_args.sources = &source;
    ig->group_args.nsrc = 1u;
    ig->group_args.mode = IDEMIP_IGMP_INCLUDE;
    ig->group_args.netif = 1u;
    Igmp.listen(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    report = expect_igmp(IDEMIP_IGMP_ROBUSTNESS + 1u, 1u, 0xE0000016u, IDEMIP_IGMP_TYPE_REPORT_V3, 20u);
    TEST_ASSERT_EQUAL_HEX32(
        FAR, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = report + 16, .width = MMGR_ENDIAN_32));
}

// RFC 9776 sec 7.2.1: beside a querier of an older version, a host sends the messages of that version. RFC 2236 sec 9
// has a Report go to its group, and a Leave Group to each router. IGMPv1 has no Leave Group.
void test_an_older_querier_has_its_own_messages(void)
{
    IgmpIo *const ig = group_up();
    // Explicit cast narrows the read to its width.
    ig->query_args = (IgmpQueryArgs){.max_resp_ms = 1000u, .now_ms = NOW, .netif = 0u, .general = EMBED_TRUE};
    Igmp.query_in(igmp_mem);
    Igmp.join(igmp_mem);
    expect_nothing_owed();
    const embed_u8 *message = expect_igmp(0u, 0u, GROUP, IDEMIP_IGMP_TYPE_REPORT_V2, 8u);
    TEST_ASSERT_EQUAL_HEX32(
        GROUP, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = message + 4, .width = MMGR_ENDIAN_32));
    // Explicit cast narrows the read to its width.
    ig->tick_args = (IgmpTickArgs){.now_ms = NOW + IDEMIP_IGMP_UNSOLICITED_REPORT_MS};
    Igmp.tick(igmp_mem);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    (void)expect_igmp(1u, 0u, GROUP, IDEMIP_IGMP_TYPE_REPORT_V2, 8u);
    Igmp.leave(igmp_mem);
    expect_nothing_owed();
    message = expect_igmp(2u, 0u, 0xE0000002u, IDEMIP_IGMP_TYPE_LEAVE, 8u);
    TEST_ASSERT_EQUAL_HEX32(
        GROUP, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = message + 4, .width = MMGR_ENDIAN_32));
    ig->query_args.v1 = EMBED_TRUE;
    Igmp.query_in(igmp_mem);
    Igmp.join(igmp_mem);
    (void)expect_igmp(3u, 0u, GROUP, IDEMIP_IGMP_TYPE_REPORT_V1, 8u);
    Igmp.leave(igmp_mem);
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
}

// A full ring holds a Report up and does not lose it. The timers wait behind it, and a newer message takes its place.
void test_a_report_waits_for_its_place(void)
{
    IgmpIo *const ig = group_up();
    learn(PEER0, g_peer_mac, 0u);
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    }
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    expect_nothing_owed();
    ig->tick_args = (IgmpTickArgs){.now_ms = NOW, .rand = 3u};
    Igmp.wait(igmp_mem);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ig->until_ms, "the Report waits for its place alone");
    ig->tick_args.now_ms += IDEMIP_IGMP_V3_UNSOLICITED_MS;
    Igmp.tick(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, ig->expired, "the timers wait");
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    g_room[0] = 100u;
    (void)run_ticks(NOW);
    Igmp.tick(igmp_mem);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + IDEMIP_IGMP_ROBUSTNESS, g_logged);
    for (unsigned i = 0u; i < IDEMIP_IGMP_ROBUSTNESS; i++)
    {
        (void)expect_igmp(IDEMIP_OUTPUT_DATAGRAMS + i, 0u, 0xE0000016u, IDEMIP_IGMP_TYPE_REPORT_V3, 16u);
    }
}

// A bind with no send path ends the message that waits, so neither a change nor a timer waits for it.
void test_a_bind_ends_the_message_that_waits(void)
{
    IgmpIo *const ig = group_up();
    learn(PEER0, g_peer_mac, 0u);
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    }
    Igmp.join(igmp_mem);
    Igmp.leave(igmp_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, ig->status, "the Report of the join waits");
    ig->bind_args.output = EMBED_NULL;
    Igmp.bind(igmp_mem);
    Igmp.leave(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    TEST_ASSERT_TRUE(ig->owe.v3);
    // The caller did not write that Report, and the send path of the next bind does not have it.
    ig->bind_args.output = work;
    Igmp.bind(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    g_room[0] = 100u;
    (void)run_ticks(NOW);
    ig->tick_args = (IgmpTickArgs){.now_ms = NOW, .rand = 3u};
    Igmp.tick(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS, g_logged);
}

// An interface that is down has no router to tell, so its Report ends. A table with no send path leaves each message to
// the caller.
void test_a_report_with_no_path_ends(void)
{
    IgmpIo *const ig = group_up();
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, 0u);
    ig->tick_args = (IgmpTickArgs){.now_ms = NOW};
    Igmp.tick(igmp_mem);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    ig->bind_args.output = EMBED_NULL;
    Igmp.bind(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    Igmp.leave(igmp_mem);
    TEST_ASSERT_TRUE(ig->owe.v3);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    Igmp.bind(EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = igmp_mem, .val = 0u, .bytes = IDEMIP_IGMP_BORROW);
    Igmp.bind(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, ig->status);
}

// RFC 1112 sec 6.2: "If the sending host is itself a member of the destination group on the outgoing interface, a copy
// of the outgoing datagram must be looped-back for local delivery, unless inhibited by the sender."
//
// RFC 1112 sec 6.2: "a copy of the outgoing datagram must be looped-back for local delivery, unless inhibited by the
// sender."
void test_a_member_gets_a_copy_of_its_own_datagram(void)
{
    IgmpIo *const ig = group_up();
    ig->bind_args.output = EMBED_NULL;
    Igmp.bind(igmp_mem);
    Igmp.join(igmp_mem);
    bind_units();
    io()->bind_args.igmp = igmp_mem;
    Output.bind(work);
    tick_up();
    IDEMIP_DISPATCH_IO(dispatch_mem)->bind_args.group.igmp = igmp_mem;
    Dispatch.bind(dispatch_mem);
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(dispatch_mem);
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    // A group with no member here, the group on another interface, and a sender that wants no copy.
    OutputSend4Args args = {.payload = g_payload, .payload_len = 40u, .dst = GROUP, .proto = 253u, .netif = 1u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    args.netif = 0u;
    args.dst = GROUP + 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    args.dst = GROUP;
    args.no_copy = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    ti->open_args = (TickOpenArgs){.now_ms = NOW, .rand = 7u};
    Tick.open(tick_mem);
    Tick.drain(tick_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, ti->status, "none of the three has a copy");
    // The copy is whole where the datagram went in fragments, and it comes in on the interface of the membership.
    set_mtu(0u, 576u);
    args.no_copy = EMBED_FALSE;
    args.payload_len = 1200u;
    const embed_u32 transmits = ctr(IDEMIP_STAT_IP4_OUT_TRANSMITS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
    TEST_ASSERT_EQUAL_UINT(3u, expect_fragments(3u, 576u, 1200u));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(transmits + 3u, ctr(IDEMIP_STAT_IP4_OUT_TRANSMITS), "no link has the copy");
    Tick.open(tick_mem);
    Tick.drain(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    TEST_ASSERT_EQUAL_UINT8(0u, di->netif);
    TEST_ASSERT_EQUAL_UINT(1200u, di->payload_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, di->frame + di->payload_off, 1200u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[0], di->frame + IDEMIP_MAC_LEN, IDEMIP_MAC_LEN);
    TEST_ASSERT_FALSE_MESSAGE(di->input_args.copy, "the mark is of one frame");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_MCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_MULTICAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_OCTETS));
    // A frame of the link counts after it.
    receive(echo_in(PEER0, EMBED_NULL, 0u), NOW);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_UCAST_PKTS));
}

// RFC 9776 sec 3.2: an INCLUDE record takes the sources in its list, and this host is one like each other one. RFC 2236
// sec 3 has a member hear the Report of another one, so the host has no copy of its own Report.
void test_a_copy_obeys_the_membership(void)
{
    IgmpIo *const ig = group_up();
    bind_units();
    io()->bind_args.igmp = igmp_mem;
    Output.bind(work);
    const LoopifIo *const loop = IDEMIP_LOOPIF_IO(loopif_mem);
    const OutputSend4Args args = {.payload = g_payload, .payload_len = 40u, .dst = GROUP, .proto = 253u, .netif = 0u};
    static const embed_u32 sources[2] = {PEER0, IP0};
    for (unsigned i = 0u; i < 2u; i++)
    {
        ig->group_args = (IgmpGroupArgs){
            .group = GROUP, .now_ms = NOW, .rand = 7u, .sources = &sources[i], .nsrc = 1u, .mode = IDEMIP_IGMP_INCLUDE};
        Igmp.listen(igmp_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_args(&args));
        Loopif.claim(loopif_mem);
        TEST_ASSERT_EQUAL_INT((i == 0u) ? IDEMIP_BUSY : IDEMIP_OK, loop->status);
        Loopif.release(loopif_mem);
    }
    Igmp.clear(igmp_mem);
    Igmp.bind(igmp_mem);
    ig->query_args = (IgmpQueryArgs){.max_resp_ms = 1000u, .now_ms = NOW, .netif = 0u, .general = EMBED_TRUE};
    Igmp.query_in(igmp_mem);
    Igmp.join(igmp_mem);
    (void)expect_igmp(g_logged - 1u, 0u, GROUP, IDEMIP_IGMP_TYPE_REPORT_V2, 8u);
    Loopif.claim(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, loop->status);
}

// The table has a place for one message. While it waits, a change of a membership is BUSY and changes nothing, so no
// message of any group is lost.
void test_a_change_waits_behind_a_message(void)
{
    IgmpIo *const ig = group_up();
    learn(PEER0, g_peer_mac, 0u);
    ig->query_args = (IgmpQueryArgs){.max_resp_ms = 1000u, .now_ms = NOW, .netif = 0u, .general = EMBED_TRUE};
    Igmp.query_in(igmp_mem);
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 40u));
    }
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    Igmp.leave(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ig->status);
    ig->group_args.group = GROUP + 1u;
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ig->status);
    Igmp.listen(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ig->status);
    Igmp.find(igmp_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, ig->status, "the change made no record");
    Igmp.leave(igmp_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, ig->status, "a group with no record is no wait");
    g_room[0] = 100u;
    (void)run_ticks(NOW);
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    ig->group_args.group = GROUP;
    Igmp.leave(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 3u, g_logged);
    (void)expect_igmp(IDEMIP_OUTPUT_DATAGRAMS, 0u, GROUP, IDEMIP_IGMP_TYPE_REPORT_V2, 8u);
    (void)expect_igmp(IDEMIP_OUTPUT_DATAGRAMS + 1u, 0u, GROUP + 1u, IDEMIP_IGMP_TYPE_REPORT_V2, 8u);
    (void)expect_igmp(IDEMIP_OUTPUT_DATAGRAMS + 2u, 0u, 0xE0000002u, IDEMIP_IGMP_TYPE_LEAVE, 8u);
}

// RFC 4293 counts a datagram that the link has as sent, so its copy is no discard where the loopback interface goes.
void test_a_copy_with_no_place_is_no_discard(void)
{
    for (unsigned unbound = 0u; unbound < 2u; unbound++)
    {
        for (unsigned i = 0u; i <= IDEMIP_LOOPIF_FRAMES; i++)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(0xE0000001u, 40u));
        }
        if (unbound != 0u)
        {
            bind_units();
            io()->bind_args.loopif = EMBED_NULL;
            Output.bind(work);
        }
        else
        {
            Loopif.clear(loopif_mem);
        }
        TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
        TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
        TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
        IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 1500u;
        Loopif.bind(loopif_mem);
        bind_units();
        Output.bind(work);
    }
}

// RFC 1112 sec 7.2 has each host in the all-hosts group. A full loopback interface holds the copy up and not the link,
// and a host with no loopback interface has no place for one.
void test_a_copy_that_waits_holds_up_no_link(void)
{
    learn(PEER0, g_peer_mac, 0u);
    for (unsigned i = 0u; i < IDEMIP_LOOPIF_FRAMES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(0xE0000001u, 40u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(0xE0000001u, 41u));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_LOOPIF_FRAMES + 1u, g_logged);
    if (IDEMIP_OUTPUT_DATAGRAMS > 1u)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 42u));
        TEST_ASSERT_EQUAL_UINT(IDEMIP_LOOPIF_FRAMES + 2u, g_logged);
    }
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    const LoopifIo *const loop = IDEMIP_LOOPIF_IO(loopif_mem);
    for (unsigned i = 0u; i <= IDEMIP_LOOPIF_FRAMES; i++)
    {
        Loopif.claim(loopif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, loop->status);
        TEST_ASSERT_TRUE(loop->copy);
        TEST_ASSERT_EQUAL_UINT16((i < IDEMIP_LOOPIF_FRAMES) ? 60u : 61u,
                                 idemip_ip4_total_len(loop->frame + IDEMIP_ETH_HDR_LEN));
        Loopif.release(loopif_mem);
        TEST_ASSERT_EQUAL_UINT((i == 0u) ? 1u : 0u, run_ticks(NOW));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(IP1, 40u));
    Loopif.claim(loopif_mem);
    TEST_ASSERT_FALSE(loop->copy);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, loop->index, "the loopback interface is number 0 here");
    Loopif.release(loopif_mem);
    bind_units();
    io()->bind_args.loopif = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(0xE0000001u, 40u));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
}

// The whole of it: a datagram to a host that nobody asked for yet. The tick asks, the answer comes in, and the same
// tick sends the datagram. The caller did one send and two ticks.
// RFC 826: "To actually transmit the Ethernet packet a 48.bit Ethernet address must be generated", and some lower layer
// "must consult the Address Resolution module (perhaps implemented in the Ethernet support module) to convert the
// <protocol type, target protocol address> pair to a 48.bit Ethernet address."
//
// RFC 1122 sec 2.3.3: "Address translation from Internet addresses to link-layer addresses on Ethernet and IEEE 802
// networks MUST be managed by the Address Resolution Protocol (ARP)."
void test_a_tick_resolves_an_address_and_sends_the_datagram(void)
{
    tick_up();
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER_IF1, 60u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_UINT(0u, whole_tick(NOW));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(2u, g_logged, "a REQUEST for each address");
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u8 *const request = g_log[i] + IDEMIP_ETH_HDR_LEN;
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_ARP_OP_REQUEST, idemip_arp_op(request));
        TEST_ASSERT_EQUAL_HEX32((g_log_if[i] == 0u) ? PEER0 : PEER_IF1, idemip_arp_tpa(request));
        TEST_ASSERT_EQUAL_HEX32((g_log_if[i] == 0u) ? IP0 : IP1, idemip_arp_spa(request));
    }
    embed_u8 *const answer = mmgr_pars_storage_rx_bufs;
    idemip_eth_build(answer, g_mac[0], g_peer_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    idemip_arp_build_reply(answer + IDEMIP_ETH_HDR_LEN, g_peer_mac, PEER0, g_mac[0], IP0);
    g_rx_len = 60u;
    TEST_ASSERT_EQUAL_UINT(1u, whole_tick(NOW + 5u));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    expect_frame(2u, 0u, g_peer_mac, IP0, PEER0, 60u);
    // A tick with no send path has the REQUEST for the caller to send, and no step more.
    ti->bind_args.output = EMBED_NULL;
    Tick.bind(tick_mem);
    TEST_ASSERT_EQUAL_UINT(0u, whole_tick(NOW + 2000u));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
}

// --- what is refused ---------------------------------------------------------

void test_operands_that_no_datagram_has_are_refused(void)
{
    learn(PEER0, g_peer_mac, 0u);
    const OutputSend4Args good = {
        .payload = g_payload, .payload_len = 40u, .dst = PEER0, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    OutputSend4Args args = good;
    args.payload = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    args.payload_len = 0u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_args(&args), "a datagram can be a header alone");
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 0u);
    args = good;
    args.options = g_payload;
    args.options_len = 5u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    args.options_len = 44u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    args.options_len = 4u;
    args.options = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    args = good;
    args.netif = IDEMIP_NETIF_COUNT;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_args(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    io()->path4_args = (OutputPath4Args){.dst = PEER0, .netif = IDEMIP_NETIF_COUNT};
    Output.path4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->path4_args.netif = 0u;
    Output.path4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->path4_args.dst = 0u;
    Output.path4(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_DESTINATION, io()->error);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
}

void test_a_borrow_with_no_units_is_refused(void)
{
    static void (*const entries[])(embed_u8 *) = {Output.clear, Output.bind, Output.if_bind, Output.path4,
                                                  Output.send4, Output.arp,  Output.tick,    Output.wait};
    for (embed_word i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](EMBED_NULL);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_OUTPUT_BORROW);
        entries[i](work);
        TEST_ASSERT_EQUAL_INT((i == 0u) ? IDEMIP_OK : IDEMIP_ERR, io()->status);
    }
    Output.clear(work);
    for (embed_word i = 3u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](work);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no unit is bound");
    }
    embed_u8 **const needed[] = {&io()->bind_args.netif, &io()->bind_args.arp, &io()->bind_args.ip4_addr};
    for (embed_word i = 0u; i < EMBED_SIZEOF(needed) / EMBED_SIZEOF(needed[0]); i++)
    {
        bind_units();
        *needed[i] = EMBED_NULL;
        Output.bind(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
#if IDEMIP_ENABLE_IP4_IDENT
    bind_units();
    io()->bind_args.ip4_ident = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
#endif
    bind_units();
    io()->bind_args.stats = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    bind_if(0u, dma_mem[0], 0u, EMBED_FALSE);
    learn(PEER0, g_peer_mac, 0u);
    io()->now_ms = NOW;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_to(PEER0, 40u), "a host can count nothing");
    expect_frame(0u, 0u, g_peer_mac, IP0, PEER0, 40u);
}

// A full ring has no timer, and the driver says nothing when it has room. So the host looks at it again one millisecond
// after the tick that found no place, and it does not turn without a sleep.
void test_a_host_looks_at_a_full_ring_each_millisecond(void)
{
    tick_up();
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    learn(PEER0, g_peer_mac, 0u);
    g_room[0] = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    ti->open_args = (TickOpenArgs){.now_ms = NOW, .rand = 7u};
    Tick.wait(tick_mem);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ti->until_ms, "no tick of this millisecond ran");
    (void)whole_tick(NOW);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    Tick.wait(tick_mem);
    TEST_ASSERT_EQUAL_UINT32(1u, ti->until_ms);
    ti->open_args.now_ms = NOW + 1u;
    Tick.wait(tick_mem);
    TEST_ASSERT_EQUAL_UINT32(0u, ti->until_ms);
    g_room[0] = 100u;
    (void)whole_tick(NOW + 1u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    Tick.wait(tick_mem);
    TEST_ASSERT_GREATER_THAN_UINT32(1u, ti->until_ms);
}

// --- the datagrams of another host -------------------------------------------

#if IDEMIP_ENABLE_FORWARD

static embed_u8 g_hdr[IDEMIP_IPV4_HDR_LEN];
static embed_u8 g_hop[4];

// A datagram from PEER0 that came on interface 0 and goes to @p hop on interface 1, with @p len octets behind it.
static OutputForwardArgs passing(embed_u32 dst, embed_u32 hop, embed_u16 len, embed_u16 flags)
{
    g_hdr[0] = 0x45u;
    g_hdr[1] = 0x10u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 2, .val = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 4, .val = 0x1234u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 6, .val = flags, .width = MMGR_ENDIAN_16);
    g_hdr[8] = 17u;
    g_hdr[9] = 253u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 10, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 12, .val = PEER0, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 16, .val = dst, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 10,
               .val = idemip_cksum_final(idemip_cksum_accum(0u, g_hdr, EMBED_SIZEOF(g_hdr))), .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hop, .val = hop, .width = MMGR_ENDIAN_32);
    return (OutputForwardArgs){.hdr = g_hdr,
                               .payload = g_payload,
                               .next_hop = g_hop,
                               .hdr_len = IDEMIP_IPV4_HDR_LEN,
                               .payload_len = len,
                               .mtu = 1500u,
                               .netif = 1u,
                               .from = 0u,
                               .cast = IDEMIP_PATH_UNICAST};
}

static IdemIpStatus pass_on(const OutputForwardArgs *args)
{
    io()->forward_args = *args;
    Output.forward(work);
    return io()->status;
}

#endif

// RFC 1812 sec 5.2.1.2 has the send of a datagram to its next hop as the last step, and the caller did each one before
// it. So the header goes out as it is, the addresses among it. RFC 4293 sec 5 has a counter of its own for it.
void test_a_datagram_of_another_host_goes_out_as_it_is(void)
{
#if IDEMIP_ENABLE_FORWARD
    learn(PEER_IF1, g_peer_mac, 1u);
    OutputForwardArgs args = passing(FAR, PEER_IF1, 60u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    expect_frame(0u, 1u, g_peer_mac, PEER0, FAR, 60u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_hdr, sent_ip(0u), EMBED_SIZEOF(g_hdr));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_TRANSMITS));

    // RFC 2644 sec 2 lets an administrator have directed broadcasts go on, and the last link has them as broadcasts.
    args = passing(IP1 | 0xFFu, IP1 | 0xFFu, 60u, 0u);
    args.cast = IDEMIP_PATH_BROADCAST;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    expect_frame(1u, 1u, g_bcast, PEER0, IP1 | 0xFFu, 60u);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 1812 sec 4.2.2.7 has a router cut a datagram that is longer than the MTU of the next link, and RFC 791 sec 3.1
// has Don't Fragment forbid that.
void test_a_long_datagram_of_another_host_goes_in_fragments(void)
{
#if IDEMIP_ENABLE_FORWARD
    learn(PEER_IF1, g_peer_mac, 1u);
    OutputForwardArgs args = passing(FAR, PEER_IF1, 1400u, 0u);
    args.mtu = 576u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    TEST_ASSERT_EQUAL_UINT(3u, expect_fragments(0u, 576u, 1400u));
    TEST_ASSERT_EQUAL_HEX16(0x1234u, idemip_ip4_id(sent_ip(0u)));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_FRAG_REQDS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_FRAG_OKS));

    args = passing(FAR, PEER_IF1, 1400u, IDEMIP_IP4_FLAG_DF);
    args.mtu = 576u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_FRAG_FAILS));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 1812 sec 4.3.3.1: with "no path to the destination host", the router sends a Host Unreachable. The source of the
// datagram is another host, so the datagram comes back for the message. One of this host has none.
void test_a_datagram_of_another_host_with_no_answer_comes_back(void)
{
#if IDEMIP_ENABLE_FORWARD
    const embed_u32 longest = (embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0, 60u));
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + longest));
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);

    const OutputForwardArgs args = passing(PEER_IF1, PEER_IF1, 60u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io()->status, "it waits for an answer");
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + (2u * longest)));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
#if IDEMIP_ENABLE_ICMP_ERRORS
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(NOW + (2u * longest)));
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->path.netif);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + 60u, io()->back.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[0], idemip_eth_dst(io()->back.frame), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV4, idemip_eth_type(io()->back.frame));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_hdr, io()->back.frame + IDEMIP_ETH_HDR_LEN, EMBED_SIZEOF(g_hdr));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, io()->back.frame + IDEMIP_ETH_HDR_LEN + EMBED_SIZEOF(g_hdr), 60u);
#endif
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(NOW + (2u * longest)));
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// The caller has one message for each datagram, so each call gives one back. One datagram waits for each next hop.
void test_each_datagram_with_no_answer_comes_back_by_itself(void)
{
#if IDEMIP_ENABLE_FORWARD && IDEMIP_ENABLE_ICMP_ERRORS
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        const OutputForwardArgs args = passing(PEER_IF1 + i, PEER_IF1 + i, 60u, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    }
    (void)run_ticks(NOW + ((embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u));
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        Output.undelivered(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
#else
    TEST_IGNORE_MESSAGE("the build has no message about a datagram of another host");
#endif
}

// The message goes back by the interface that the datagram came on. With that interface gone, there is none.
void test_a_datagram_whose_interface_went_away_does_not_come_back(void)
{
#if IDEMIP_ENABLE_FORWARD
    const OutputForwardArgs args = passing(PEER_IF1, PEER_IF1, 60u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + ((embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u)));
    IDEMIP_NETIF_IO(netif_mem)->if_args.index = 0u;
    Netif.unbind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_NULL(io()->back.frame);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(NOW));
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// A datagram that waits for its message is one that IP discarded. It gives its row to a datagram that can still go, and
// it counts one time.
void test_a_datagram_that_came_back_holds_up_no_other(void)
{
#if IDEMIP_ENABLE_FORWARD
    const embed_u32 later = NOW + ((embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u);
    const OutputForwardArgs args = passing(PEER_IF1, PEER_IF1, 60u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(later));
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(PEER0 + i, 60u));
    }
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        learn(PEER0 + i, g_peer_mac, 0u);
    }
    (void)run_ticks(later);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS, g_logged);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 4293 sec 5 has a datagram that found a path in ipSystemStatsOutForwDatagrams, and one that then has no room in
// ipSystemStatsOutDiscards too.
void test_a_full_send_path_discards_the_datagram_of_another_host(void)
{
#if IDEMIP_ENABLE_FORWARD
    learn(PEER_IF1, g_peer_mac, 1u);
    g_room[1] = 0u;
    const OutputForwardArgs args = passing(FAR, PEER_IF1, 60u, 0u);
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, pass_on(&args));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_OUTPUT_DATAGRAMS + 1u, ctr(IDEMIP_STAT_IP4_OUT_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));

    // A datagram that is longer than a row can go in fragments, but no row has the room for it.
    const OutputForwardArgs large = passing(FAR, PEER_IF1, IDEMIP_OUTPUT_BYTES, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&large));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 1122 sec 3.3.1.4 has a gateway tested while traffic goes through it, and the datagrams of other hosts are such
// traffic.
void test_the_datagrams_of_another_host_have_their_gateway_probed(void)
{
#if IDEMIP_ENABLE_FORWARD && IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    learn(GW0, g_gw_mac, 0u);
    learn(PEER_IF1, g_peer_mac, 1u);
    OutputForwardArgs args = passing(FAR, PEER_IF1, 60u, 0u);
    args.probe = GW0;
    args.probe_netif = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_probe(0u, GW0);
    expect_frame(1u, 1u, g_peer_mac, PEER0, FAR, 60u);
#else
    TEST_IGNORE_MESSAGE("the build has no probe for a datagram of another host");
#endif
}

void test_operands_that_no_datagram_of_another_host_can_have(void)
{
#if IDEMIP_ENABLE_FORWARD
    learn(PEER_IF1, g_peer_mac, 1u);
    Output.forward(EMBED_NULL);
    Output.undelivered(EMBED_NULL);
    const OutputForwardArgs good = passing(FAR, PEER_IF1, 60u, 0u);
    for (unsigned i = 0u; i < 9u; i++)
    {
        OutputForwardArgs args = good;
        args.hdr = (i == 0u) ? EMBED_NULL : args.hdr;
        args.payload = (i == 1u) ? EMBED_NULL : args.payload;
        args.next_hop = (i == 2u) ? EMBED_NULL : args.next_hop;
        args.netif = (i == 3u) ? IDEMIP_NETIF_COUNT : args.netif;
        args.from = (i == 4u) ? IDEMIP_NETIF_COUNT : args.from;
        args.payload_len = (i == 5u) ? 59u : args.payload_len;
        args.hdr_len = (i == 6u) ? 24u : args.hdr_len;
        args.mtu = (i == 7u) ? 67u : args.mtu;
        args.cast = (i == 8u) ? IDEMIP_PATH_HOST : args.cast;
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&args));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    }
    g_hdr[0] = 0x75u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pass_on(&good), "no version of IP");
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_FORW_DATAGRAMS));
    const OutputForwardArgs again = passing(FAR, PEER_IF1, 60u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&again));

    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0u, .bytes = IDEMIP_OUTPUT_BORROW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&again));
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Output.clear(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pass_on(&again), "no bind has run");
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}
