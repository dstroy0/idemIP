// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The send path of IPv6, from a payload to the frames of the ring. Two interfaces have a ring and a Neighbor Discovery
// state each, and the engine of each ring keeps a copy of every frame that it gets.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/core/output.h"

#include "src/arp/arp_table.h"
#include "src/core/dispatch.h"
#include "src/core/stats.h"
#include "src/core/tick.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmp6_in.h"
#include "src/icmp/icmp_probe.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/flow6.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv6.h"
#include "src/mld/mld6.h"
#include "src/nd/nd6.h"
#include "src/netif/dma.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/raw/raw_pcb.h"
#include "support/borrows.h"
#include "support/phase_step.h"
#include <unity.h>

#define CANARY 0x5Au
#define NOW 5000u
#define ANY IDEMIP_OUTPUT_NETIF_ANY
#define NONE 200u // a protocol that no unit knows
#define WORK_BYTES ((embed_word)(IDEMIP_OUTPUT_BORROW) + 16u)
// RFC 3849 has 2001:db8::/32 for documentation. net is the subnet, and host the end of the address.
#define G6(net_, host_) {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, (net_), 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}
#define LL6(host_) {0xFEu, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}
#define MC6(scop_, host_) {0xFFu, (scop_), 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}

typedef embed_u8 Addr6[IDEMIP_IP6_ADDR_LEN];

static const Addr6 g_lo = {[15] = 1u};
static const Addr6 g_ll[2] = {LL6(1u), LL6(2u)};
static const Addr6 g_own[2] = {G6(0u, 1u), G6(1u, 1u)};
static const Addr6 g_peer = G6(0u, 9u);
static const Addr6 g_peer1 = G6(1u, 9u);
static const Addr6 g_far = G6(0x77u, 9u);
static const Addr6 g_router[2] = {LL6(0xA0u), LL6(0xA1u)};
static const Addr6 g_group = MC6(2u, 0x99u);
static const Addr6 g_all_nodes = MC6(2u, 1u);
static const embed_u8 g_mac[2][IDEMIP_MAC_LEN] = {{0x02u, 0u, 0u, 0u, 0u, 1u}, {0x02u, 0u, 0u, 0u, 0u, 2u}};
static const embed_u8 g_peer_mac[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 9u};
static const embed_u8 g_router_mac[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 0xA0u};

static embed_u8 *work;
static embed_u8 *stats_mem;
static embed_u8 *netif_mem;
static embed_u8 *loopif_mem;
static embed_u8 *select_mem;
static embed_u8 *flow_mem;
static embed_u8 *mld_mem;
static embed_u8 *phy_mem;
static embed_u8 *dma_mem[2];
static embed_u8 *nd_mem[2];
#if IDEMIP_ENABLE_IP6_IDENT
static embed_u8 *ident_mem;
#endif
#if IDEMIP_ENABLE_IPV4
static embed_u8 *arp_mem;
static embed_u8 *ip4_addr_mem;
#if IDEMIP_ENABLE_IP4_IDENT
static embed_u8 *ident4_mem;
#endif
#endif
static embed_u8 *tick_mem;
static embed_u8 *dispatch_mem;
static embed_u8 *ip6_addr_mem;
static embed_u8 *icmp6_in_mem;
static embed_u8 *vlan_mem;
static embed_u8 *raw_mem;
#if IDEMIP_ENABLE_ICMP_PROBE
static embed_u8 *probe_mem;
#endif
static embed_u8 g_payload[IDEMIP_OUTPUT_BYTES];
static embed_u8 g_scratch[IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_in[IDEMIP_ETH_FRAME_MAX];
static embed_u32 g_now;
static embed_word g_out_cap;

ParsMemoriaeInternae(rx_bufs, IDEMIP_RX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(tx0_bufs, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(tx1_bufs, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);

// --- the two engines ---------------------------------------------------------

#define LOG_FRAMES 16u
static embed_u8 g_log[LOG_FRAMES][IDEMIP_ETH_FRAME_MAX];
static embed_word g_log_len[LOG_FRAMES];
static embed_u8 g_log_if[LOG_FRAMES];
static unsigned g_logged;
static unsigned g_room[2];
static unsigned g_claims[2];
static embed_u8 *g_claimed[2];

static embed_u8 *port_claim(unsigned port, embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_room[port] == 0u)
    {
        return EMBED_NULL;
    }
    g_room[port]--;
    embed_u8 *const base = (port == 0u) ? mmgr_pars_storage_tx0_bufs : mmgr_pars_storage_tx1_bufs;
    g_claimed[port] = base + ((embed_word)(g_claims[port] & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
    g_claims[port]++;
    return g_claimed[port];
}
static embed_bool port_commit(unsigned port, embed_word len)
{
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
static embed_word no_rx_claim(const embed_u8 **frame)
{
    (void)frame;
    return 0u;
}
static void fake_rx_open(void)
{
    // No frame comes in on a wire here.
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
#define DRIVER(claim_, commit_)                                                                                        \
    {                                                                                                                  \
        .link = fake_link,                                                                                             \
        .mac = fake_mac,                                                                                               \
        .rx_claim = no_rx_claim,                                                                                       \
        .rx_open = fake_rx_open,                                                                                       \
        .rx_release = fake_rx_release,                                                                                 \
        .tx_claim = (claim_),                                                                                          \
        .tx_commit = (commit_),                                                                                        \
        .cache_invalidate = fake_cache,                                                                                \
        .cache_clean = fake_cache,                                                                                     \
        .mdio_read = fake_mdio_read,                                                                                   \
        .mdio_write = fake_mdio_write,                                                                                 \
    }
static const IdemIpPhyDriver g_drv[2] = {DRIVER(tx_claim0, tx_commit0), DRIVER(tx_claim1, tx_commit1)};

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

static void set_flags(embed_u8 netif, embed_u16 set, embed_u16 clear)
{
    IDEMIP_NETIF_IO(netif_mem)->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = netif};
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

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

static Nd6Io *nd(embed_u8 netif)
{
    IDEMIP_ND6_IO(nd_mem[netif])->tick_args.now_ms = io()->now_ms;
    return IDEMIP_ND6_IO(nd_mem[netif]);
}

static void add_router(embed_u8 netif, const embed_u8 *router, embed_u8 prf)
{
    nd(netif)->router_args = (Nd6RouterArgs){.addr = router, .lladdr = g_router_mac, .lifetime_s = 1800u, .prf = prf};
    Nd6.router_set(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
}

// What a solicited Neighbor Advertisement does to the cache.
static void learn(embed_u8 netif, const embed_u8 *addr, const embed_u8 *mac)
{
    nd(netif)->neighbor_args = (Nd6NeighborArgs){
        .addr = addr, .lladdr = mac, .state = IDEMIP_ND6_REACHABLE, .solicited = EMBED_TRUE, .override = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
}

static IdemIpNd6State state_of(embed_u8 netif, const embed_u8 *addr)
{
    nd(netif)->neighbor_args.addr = addr;
    Nd6Cache.neighbor_find(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, nd(netif)->status, "the cache has no such neighbor");
    return nd(netif)->state;
}

static void bind_units(void)
{
    io()->bind_args = (OutputBindArgs){.stats = stats_mem,
                                       .netif = netif_mem,
                                       .loopif = loopif_mem,
                                       .ip6_select = select_mem,
                                       .flow6 = flow_mem,
                                       .mld6 = mld_mem,
                                       .share_key = 7u};
#if IDEMIP_ENABLE_IP6_IDENT
    io()->bind_args.ip6_ident = ident_mem;
#endif
#if IDEMIP_ENABLE_IPV4
    io()->bind_args.arp = arp_mem;
    io()->bind_args.ip4_addr = ip4_addr_mem;
#if IDEMIP_ENABLE_IP4_IDENT
    io()->bind_args.ip4_ident = ident4_mem;
#endif
#endif
}

static void bind_if(embed_u8 netif, embed_u8 *nd6)
{
    io()->if_args = (OutputIfArgs){.dma = dma_mem[netif], .nd6 = nd6, .index = netif};
    Output.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

static OutputSend6Args packet(const embed_u8 *dst, embed_u16 len)
{
    return (OutputSend6Args){.payload = g_payload, .dst = dst, .payload_len = len, .proto = NONE, .netif = ANY};
}

static IdemIpStatus send(const OutputSend6Args *args)
{
    io()->send6_args = *args;
    Output.send6(work);
    return io()->status;
}

static IdemIpStatus send_to(const embed_u8 *dst, embed_u16 len)
{
    const OutputSend6Args args = packet(dst, len);
    return send(&args);
}

static unsigned run_ticks(embed_u32 now_ms)
{
    unsigned turns = 0u;
    io()->now_ms = now_ms;
    Output.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    const embed_u32 until = io()->until_ms;
    Output.tick(work);
    while (io()->status == IDEMIP_OK)
    {
        turns++;
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(PHASE_STEPS_MAX, turns, "the tick of the send path has no end");
        Output.tick(work);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_FALSE_MESSAGE(until != 0u && turns != 0u, "the tick had work before the wait ended");
    return turns;
}

// The packet of a logged frame, after a check of its Ethernet header.
static const embed_u8 *sent(unsigned index, embed_u8 netif, const embed_u8 *mac)
{
    TEST_ASSERT_GREATER_THAN_UINT_MESSAGE(index, g_logged, "no such frame went out");
    TEST_ASSERT_EQUAL_UINT8(netif, g_log_if[index]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac, g_log[index], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[netif], g_log[index] + IDEMIP_MAC_LEN, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV6, idemip_eth_type(g_log[index]));
    return g_log[index] + IDEMIP_ETH_HDR_LEN;
}

// RFC 4861 sec 4.3 and sec 7.1.1: what each receiver of a Neighbor Solicitation tests.
static void solicitation(unsigned index, embed_u8 netif, const embed_u8 *mac, const embed_u8 *src,
                         const embed_u8 *target)
{
    const embed_u8 map[IDEMIP_MAC_LEN] = {0x33u, 0x33u, 0xFFu, target[13], target[14], target[15]};
    const embed_u8 *const ip = sent(index, netif, (mac != EMBED_NULL) ? mac : map);
    const embed_u8 *const msg = ip + IDEMIP_IPV6_HDR_LEN;
    Addr6 dst;
    idemip_ip6_addr_solicited(dst, target);
    TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_ICMPV6, idemip_ip6_next_hdr(ip));
    TEST_ASSERT_EQUAL_UINT16(32u, idemip_ip6_payload_len(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY((mac != EMBED_NULL) ? target : dst, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(135u, msg[0]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(target, idemip_icmp6_nd_target(msg), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_SLLA, msg[24]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_mac[netif], msg + 26, IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum_compute(msg, 32u, idemip_ip6_src(ip), idemip_ip6_dst(ip)));
}

// The packet that waits in the loopback interface, or null.
static const embed_u8 *looped(void)
{
    const LoopifIo *const loop = IDEMIP_LOOPIF_IO(loopif_mem);
    Loopif.claim(loopif_mem);
    if (loop->status != IDEMIP_OK)
    {
        return EMBED_NULL;
    }
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV6, idemip_eth_type(loop->frame));
    const embed_u8 *const ip = loop->frame + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(ip),
                           loop->len);
    Loopif.release(loopif_mem);
    return ip;
}

void setUp(void)
{
    static const embed_u8 key[64] = {1u, 2u, 3u};
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_output);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&loopif_mem, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&select_mem, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&flow_mem, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&mld_mem, IDEMIP_MLD6_BORROW, idemip_owner_mld6);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = CANARY, .bytes = WORK_BYTES);
    Stats.clear(stats_mem);
    Netif.clear(netif_mem);
    Loopif.clear(loopif_mem);
    Ip6Select.clear(select_mem);
    Mld6.clear(mld_mem);
    Flow6.clear(flow_mem);
    IDEMIP_FLOW6_IO(flow_mem)->seed_args.key = key;
    Flow6.seed(flow_mem);
#if IDEMIP_ENABLE_IP6_IDENT
    idemip_test_borrow(&ident_mem, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
    Ip6Ident.clear(ident_mem);
    IDEMIP_IP6_IDENT_IO(ident_mem)->key = key;
    Ip6Ident.seed(ident_mem);
#endif
#if IDEMIP_ENABLE_IPV4
    idemip_test_borrow(&arp_mem, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    ArpTable.clear(arp_mem);
    Ip4Addr.clear(ip4_addr_mem);
#if IDEMIP_ENABLE_IP4_IDENT
    idemip_test_borrow(&ident4_mem, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(ident4_mem)->key = key;
    Ip4Ident.clear(ident4_mem);
#endif
#endif
    LoopifIo *const loop = IDEMIP_LOOPIF_IO(loopif_mem);
    loop->bind_args = (LoopifBindArgs){.addr6 = g_lo, .mtu = 1500u, .index = 0u};
#if IDEMIP_ENABLE_IPV4
    loop->bind_args.addr4 = 0x7F000001u;
#endif
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, loop->status);

    g_logged = 0u;
    g_now = NOW;
    g_out_cap = EMBED_SIZEOF(g_scratch);
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_payload); i++)
    {
        g_payload[i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    Output.clear(work);
    bind_units();
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->now_ms = NOW;
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        g_room[i] = 100u;
        g_claims[i] = 0u;
        idemip_test_borrow(&dma_mem[i], IDEMIP_DMA_BORROW, idemip_owner_dma);
        idemip_test_borrow(&nd_mem[i], IDEMIP_ND6_BORROW, idemip_owner_nd6);
        Dma.clear(dma_mem[i]);
        IDEMIP_DMA_IO(dma_mem[i])->bind_args =
            (DmaBindArgs){.drv = &g_drv[i],
                          .rx_base = mmgr_pars_storage_rx_bufs,
                          .tx_base = (i == 0u) ? mmgr_pars_storage_tx0_bufs : mmgr_pars_storage_tx1_bufs};
        Dma.bind(dma_mem[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem[i])->status);
        IDEMIP_NETIF_IO(netif_mem)->bind_args =
            (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac[i], .mtu = 1500u, .index = i};
        Netif.bind(netif_mem);
        set_flags(i, (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP), 0u);
        add_addr(i, g_ll[i], IDEMIP_NETIF_ADDR6_PREFERRED);
        add_addr(i, g_own[i], IDEMIP_NETIF_ADDR6_PREFERRED);
        Nd6.clear(nd_mem[i]);
        nd(i)->prefix_args = (Nd6PrefixArgs){
            .prefix = g_own[i], .lifetime_s = IDEMIP_ND6_LIFETIME_INFINITE, .prefix_len = 64u, .on_link = EMBED_TRUE};
        Nd6.prefix_set(nd_mem[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(i)->status);
        bind_if(i, nd_mem[i]);
    }
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_OUTPUT_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_OUTPUT_BORROW");
    }
}

// --- one packet --------------------------------------------------------------

// RFC 8504 sec 4: "An IPv6 node MUST include support for one or more IPv6 link-layer specifications."
//
// RFC 8504 sec 5.1: "This specification MUST be supported."
// RFC 8504 sec 5.1: "The node MUST follow the packet transmission rules in RFC 8200."
// RFC 8504 sec 5.1: "All nodes SHOULD support the setting and use of the IPv6 Flow Label field as defined in the IPv6
// Flow Label specification [RFC6437]."
// RFC 8504 sec 5.12: "Nodes SHOULD support ECN [RFC3168] by implementing an interface for the upper layer to access and
// by setting the ECN bits in the IP header."
// RFC 7084 sec 4.2: "If the WAN interface supports Ethernet encapsulation, then the IPv6 CE router MUST support IPv6
// over Ethernet [RFC2464]."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsOutTransmits MUST be counted here."
void test_a_packet_to_a_known_neighbor_goes_out_at_once(void)
{
    learn(0u, g_peer, g_peer_mac);
    OutputSend6Args args = packet(g_peer, 100u);
    args.traffic_class = 0xB8u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = sent(0u, 0u, g_peer_mac);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 100u, g_log_len[0]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own[0], idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0xB8u, idemip_ip6_traffic_class(ip));
    TEST_ASSERT_NOT_EQUAL(0u, idemip_ip6_flow_label(ip));
    TEST_ASSERT_EQUAL_UINT8(NONE, idemip_ip6_next_hdr(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, idemip_ip6_hop_limit(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, ip + IDEMIP_IPV6_HDR_LEN, 100u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own[0], io()->path.src6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer, io()->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->path.netif);
    TEST_ASSERT_EQUAL_UINT16(1500u, io()->path.mtu);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_TRANSMITS));
    TEST_ASSERT_EQUAL_UINT32(140u, ctr(IDEMIP_STAT_IP6_OUT_OCTETS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_OUT_REQUESTS));
    args.hop_limit = 3u;
    args.flow_label = 0x12345u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT8(3u, idemip_ip6_hop_limit(sent(1u, 0u, g_peer_mac)));
    TEST_ASSERT_EQUAL_HEX32(0x12345u, idemip_ip6_flow_label(sent(1u, 0u, g_peer_mac)));
}

// RFC 4861 sec 7.3.3: the first packet to a STALE neighbor starts the DELAY state.
void test_a_packet_to_a_stale_neighbor_starts_its_probe(void)
{
    nd(0u)->neighbor_args = (Nd6NeighborArgs){.addr = g_peer, .lladdr = g_peer_mac, .state = IDEMIP_ND6_STALE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 8u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, state_of(0u, g_peer));
}

// RFC 6724 sec 6: rule 1 has an address with no path last, and rule 5 has the label of the source before another one.
//
// RFC 1123 sec 6.1.3.4: "When the host name-to-address function encounters a host with multiple addresses, it SHOULD
// rank or sort the addresses using knowledge of the immediately connected network number(s) and any other applicable
// performance or history information."
void test_the_addresses_of_a_name_have_the_order_of_rfc_6724(void)
{
    static const Addr6 local = {[0] = 0xFDu, [15] = 9u};
    static const Addr6 none = {0u};
    const embed_u8 *const in[] = {none, local, g_far, g_peer};
    const embed_u8 *const want[] = {g_peer, g_far, local, none};
    embed_u8 rows[4u * IDEMIP_IP6_ADDR_LEN];
    embed_u8 out[4u * IDEMIP_IP6_ADDR_LEN];
    add_router(0u, g_router[0], 0u);
    for (embed_word i = 0u; i < 4u; i++)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rows + (i * IDEMIP_IP6_ADDR_LEN), .src = in[i],
                   .bytes = IDEMIP_IP6_ADDR_LEN);
    }
    // The second call has the same result, so no address of the first one stays in the list.
    for (unsigned call = 0u; call < 2u; call++)
    {
        io()->rank_args = (OutputRankArgs){.addrs = rows, .out = out, .count = 4u, .ipv6 = EMBED_TRUE};
        Output.rank(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        for (embed_word i = 0u; i < 4u; i++)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(want[i], out + (i * IDEMIP_IP6_ADDR_LEN), IDEMIP_IP6_ADDR_LEN);
        }
    }
    io()->bind_args.ip6_select = EMBED_NULL;
    io()->bind_args.ip6_ident = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    Output.rank(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no order without the address selection");
}

// RFC 6724 sec 5: "Implementations MUST provide a mechanism allowing an application to reverse the sense of this
// preference and prefer public addresses over temporary addresses"
// RFC 6724 sec 5: "Use of the mechanism MUST only affect the selection rules for the invoking application."
void test_a_send_can_prefer_a_public_address(void)
{
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    // The temporary address is in the subnet of the far host, so the sort of the two hosts has the source to read.
    static const Addr6 temp = G6(0x77u, 0x55u);
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->addr6_args = (NetifAddr6Args){.addr = temp,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                      .temporary = EMBED_TRUE};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    add_router(0u, g_router[0], 0u);
    learn(0u, g_peer, g_peer_mac);
    static const IdemIpIp6Prefer asks[] = {IDEMIP_IP6_PREFER_PUBLIC, IDEMIP_IP6_PREFER_DEFAULT};
    embed_u8 rows[2u * IDEMIP_IP6_ADDR_LEN];
    embed_u8 order[EMBED_SIZEOF(rows)];
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_bool wants_public = (embed_bool)(asks[i] == IDEMIP_IP6_PREFER_PUBLIC);
        const embed_u8 *const want = wants_public ? g_own[0] : temp;
        io()->path6_args = (OutputPath6Args){.dst = g_peer, .netif = ANY, .prefer = asks[i]};
        Output.path6(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, io()->path.src6, IDEMIP_IP6_ADDR_LEN);
        OutputSend6Args args = packet(g_peer, 20u);
        args.prefer = asks[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, idemip_ip6_src(sent(i, 0u, g_peer_mac)), IDEMIP_IP6_ADDR_LEN);
        // The host whose subnet the source is in goes first, whatever the order of the name.
        const embed_u8 *const last = wants_public ? g_far : g_peer;
        const embed_u8 *const first = wants_public ? g_peer : g_far;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rows, .src = last, .bytes = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rows + IDEMIP_IP6_ADDR_LEN, .src = first,
                   .bytes = IDEMIP_IP6_ADDR_LEN);
        io()->rank_args =
            (OutputRankArgs){.addrs = rows, .out = order, .count = 2u, .ipv6 = EMBED_TRUE, .prefer = asks[i]};
        Output.rank(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(first, order, IDEMIP_IP6_ADDR_LEN);
    }
#else
    TEST_IGNORE_MESSAGE("the build always prefers a temporary address");
#endif
}

static void advise_on(const embed_u8 *dst, IdemIpOutputAdvice advice)
{
    io()->path6_args = (OutputPath6Args){.dst = dst, .netif = ANY, .advice = advice};
    Output.path6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

// RFC 4861 sec 7.3.1: "When available, this upper-layer information SHOULD be used." It is about the first hop, so a
// far host confirms its router.
void test_good_advice_on_a_path_confirms_its_neighbor(void)
{
    const embed_u8 *const first_hop[2] = {g_peer, g_router[0]};
    const embed_u8 *const dst[2] = {g_peer, g_far};
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    for (unsigned i = 0u; i < 2u; i++)
    {
        nd(0u)->neighbor_args =
            (Nd6NeighborArgs){.addr = first_hop[i], .lladdr = g_peer_mac, .state = IDEMIP_ND6_STALE};
        Nd6Cache.neighbor_set(nd_mem[0]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(dst[i], 8u));
        advise_on(dst[i], IDEMIP_OUTPUT_ADVICE_NONE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, state_of(0u, first_hop[i]));
        // RFC 4861 Appendix E.1 has negative advice as no replacement for the detection, which runs already.
        advise_on(dst[i], IDEMIP_OUTPUT_ADVICE_BAD);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, state_of(0u, first_hop[i]));
        advise_on(dst[i], IDEMIP_OUTPUT_ADVICE_GOOD);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, state_of(0u, first_hop[i]));
    }
}

// Advice makes no entry of the cache, and the path to this host has none.
void test_advice_on_a_path_with_no_neighbor_changes_nothing(void)
{
    advise_on(g_peer, IDEMIP_OUTPUT_ADVICE_GOOD);
    nd(0u)->neighbor_args.addr = g_peer;
    Nd6Cache.neighbor_find(nd_mem[0]);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
    advise_on(g_own[0], IDEMIP_OUTPUT_ADVICE_GOOD);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// RFC 4191 sec 3.2: "If there are no routes matching the destination (i.e., no default routes and no more-specific
// routes), then a type C host SHOULD discard the packet and report a Destination Unreachable/No Route To Destination
// error to the upper layer."
// RFC 5942 sec 4: "The host MUST NOT perform address resolution for non-link- local addresses."
void test_a_far_host_is_behind_a_router(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(g_far, 8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_NO_ROUTES));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, g_logged, "a solicitation went about a host that is not on the link");
    add_router(1u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_far, 8u));
    TEST_ASSERT_EQUAL_UINT32(7u, IDEMIP_ND6_IO(nd_mem[1])->router_args.share_key);
    const embed_u8 *const ip = sent(0u, 1u, g_router_mac);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router[0], io()->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
}

void test_operands_that_no_packet_can_have(void)
{
    static const embed_u8 ext[8] = {IDEMIP_IP6_NH_TCP, 0u, 1u, 4u};
    OutputSend6Args args = packet(g_peer, 8u);
    args.ext = ext;
    args.ext_len = 8u;
    args.ext_type = IDEMIP_IP6_NH_DSTOPTS;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    args = packet(g_peer, 8u);
    args.netif = IDEMIP_NETIF_COUNT;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    args = packet(g_peer, 8u);
    args.src = g_peer1;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_SOURCE, io()->error);
    static const Addr6 none = {0u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(none, 8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_DESTINATION, io()->error);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    Output.send6(EMBED_NULL);
    Output.path6(EMBED_NULL);
    Output.solicit6(EMBED_NULL);
}

// The Destination Cache has the MTU that a transport found, and the next look at the path reads it.
//
// RFC 4821 sec 5.2: "The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU
// values reported by ICMP PTB messages."
void test_a_size_that_a_transport_finds_is_the_one_of_the_path(void)
{
    static const embed_u16 sizes[3] = {1300u, 1400u, 1280u};
    for (embed_u8 i = 0u; i < 3u; i++)
    {
        io()->path6_args = (OutputPath6Args){.dst = g_peer, .netif = ANY};
        io()->found_mtu = sizes[i];
        Output.mtu6(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        Output.path6(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_UINT16(sizes[i], io()->path.mtu);
    }
    io()->path6_args.dst = g_far;
    Output.mtu6(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "there is no route");
    Output.mtu6(EMBED_NULL);
    mmgr_buf_zero(work, IDEMIP_OUTPUT_BORROW);
    io()->path6_args = (OutputPath6Args){.dst = g_peer, .netif = ANY};
    Output.mtu6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// The unit has a mark that clear leaves, and IPv6 needs its own units.
void test_a_send_path_that_is_not_ready(void)
{
    mmgr_buf_zero(work, IDEMIP_OUTPUT_BORROW);
    io()->path6_args = (OutputPath6Args){.dst = g_peer, .netif = ANY};
    io()->solicit6_args = (OutputSolicit6Args){.target = g_peer};
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(g_peer, 8u));
    Output.path6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    embed_u8 msg[IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN] = {IDEMIP_ICMP6_PACKET_TOO_BIG, [6] = 5u, [8] = 0x60u};
    io()->icmp6_args = (OutputIcmp6Args){.msg = msg, .len = EMBED_SIZEOF(msg)};
    Output.icmp6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Output.icmp6(EMBED_NULL);
    Output.clear(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send_to(g_peer, 8u), "no unit is bound");
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    bind_units();
    io()->bind_args.ip6_select = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io()->status, "a host with no IPv6 has no unit for it");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(g_peer, 8u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
#if IDEMIP_ENABLE_IP6_IDENT
    bind_units();
    io()->bind_args.ip6_ident = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a fragment has no Identification");
#endif
}

void test_path6_reports_and_sends_nothing(void)
{
    io()->path6_args = (OutputPath6Args){.dst = g_peer1, .netif = ANY};
    Output.path6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own[1], io()->path.src6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer1, io()->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(1u, io()->path.netif);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, io()->path.hop_limit);
    TEST_ASSERT_EQUAL_UINT16(1500u, io()->path.mtu);
    io()->path6_args.dst = g_far;
    Output.path6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// --- address resolution ------------------------------------------------------

// RFC 4861 sec 7.2.2: the solicitation goes to the solicited-node group from the source of the packet, and the packet
// goes when the answer is there.
//
// RFC 4861 sec 4.3: "Otherwise, on link layers that have addresses this option MUST be included in multicast
// solicitations and SHOULD be included in unicast solicitations."
// RFC 4861 sec 7.2.2: "Otherwise, the sender SHOULD include its link-layer address (if it has one) as a Source
// Link-Layer Address option."
// RFC 4861 sec 7.2.2: "While waiting for address resolution to complete, the sender MUST, for each neighbor, retain a
// small queue of packets waiting for address resolution to complete."
// RFC 4861 sec 7.2.2: "The queue MUST hold at least one packet, and MAY contain more."
void test_a_packet_waits_for_the_address_of_its_neighbor(void)
{
    OutputSend6Args args = packet(g_peer, 20u);
    args.src = g_ll[0];
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, state_of(0u, g_peer));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    Output.wait(work);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_TIMEOUT_FOREVER, io()->until_ms, "the neighbor cache has the timer");
    io()->solicit6_args = (OutputSolicit6Args){.target = g_peer, .netif = 0u};
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->path.netif);
    solicitation(0u, 0u, EMBED_NULL, g_ll[0], g_peer);
    learn(0u, g_peer, g_peer_mac);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, sent(1u, 0u, g_peer_mac) + IDEMIP_IPV6_HDR_LEN, 20u);
    // With no packet that waits, the source is an address of the interface, and a probe goes to the neighbor alone.
    io()->solicit6_args = (OutputSolicit6Args){.target = g_peer, .mac = g_peer_mac, .netif = 0u};
    Output.solicit6(work);
    solicitation(2u, 0u, g_peer_mac, g_ll[0], g_peer);
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP6_OUT_TRANSMITS));
}

// The source of the packet that waits is the one of the solicitation, whichever place of the interface has it.
//
// RFC 4861 sec 4.3: "Otherwise, on link layers that have addresses this option MUST be included in multicast
// solicitations and SHOULD be included in unicast solicitations."
// RFC 4861 sec 7.2.2: "If the source address of the packet prompting the solicitation is the same as one of the
// addresses assigned to the outgoing interface, that address SHOULD be placed in the IP Source Address of the outgoing
// solicitation."
// RFC 4861 sec 7.2.2: "If the solicitation is being sent to a solicited-node multicast address, the sender MUST include
// its link-layer address (if it has one) as a Source Link-Layer Address option."
void test_a_solicitation_has_the_source_of_the_packet_that_waits(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer1, 20u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    io()->solicit6_args = (OutputSolicit6Args){.target = g_peer1, .netif = 1u};
    Output.solicit6(work);
    solicitation(0u, 1u, EMBED_NULL, g_own[1], g_peer1);
    // The neighbor of one link has nothing to do with the same address on another link.
    io()->solicit6_args.netif = 0u;
    Output.solicit6(work);
    solicitation(1u, 0u, EMBED_NULL, g_ll[0], g_peer1);
}

// One link-local address can be a neighbor on each link, and each solicitation has the source of its own packet.
void test_a_neighbor_of_each_link_with_one_address(void)
{
    static const Addr6 target = LL6(0x77u);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        OutputSend6Args args = packet(target, 20u);
        args.src = g_own[i];
        args.netif = i;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    }
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        io()->solicit6_args = (OutputSolicit6Args){.target = target, .netif = i};
        Output.solicit6(work);
        solicitation(i, i, EMBED_NULL, g_own[i], target);
    }
}

// RFC 4429 sec 3.2: "A node MUST NOT use an Optimistic Address as the source address of a Neighbor Solicitation." RFC
// 4862 sec 5.4 has a tentative address as no source, and a deprecated one is still one.
void test_a_solicitation_has_an_address_that_is_the_hosts_own(void)
{
    add_addr(0u, g_ll[0], IDEMIP_NETIF_ADDR6_OPTIMISTIC);
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_TENTATIVE);
    OutputSend6Args args = packet(g_peer, 20u);
    args.src = g_ll[0];
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    io()->solicit6_args = (OutputSolicit6Args){.target = g_peer, .netif = 0u};
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_DEPRECATED);
    Output.solicit6(work);
    solicitation(0u, 0u, EMBED_NULL, g_own[0], g_peer);
}

#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD

// The peer has no entry of the Neighbor Cache.
static void expect_no_entry(const embed_u8 *addr)
{
    nd(0u)->neighbor_args.addr = addr;
    Nd6Cache.neighbor_find(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, nd(0u)->status, "an address resolution began");
}

static void send_optimistic(void)
{
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_OPTIMISTIC);
    OutputSend6Args args = packet(g_peer, 20u);
    args.src = g_own[0];
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
}

// RFC 4429 sec 3.2: "When a node has a unicast packet to send from an Optimistic Address to a neighbor, but does not
// know the neighbor's link-layer address, it MUST NOT perform Address Resolution." RFC 4429 sec 3.2: "It SHOULD forward
// the packet to a default router on the link in the hope that the packet will be redirected."
void test_a_packet_from_an_optimistic_address_goes_by_the_router(void)
{
    add_router(0u, g_router[0], 0u);
    nd(0u)->neighbor_args = (Nd6NeighborArgs){.addr = g_peer1, .lladdr = g_peer_mac, .state = IDEMIP_ND6_STALE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    nd(0u)->neighbor_args = (Nd6NeighborArgs){
        .addr = g_router[0], .lladdr = g_router_mac, .state = IDEMIP_ND6_STALE, .is_router = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    send_optimistic();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_NOT_NULL(IDEMIP_ND6_IO(nd_mem[0])->router_args.dst);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer, IDEMIP_ND6_IO(nd_mem[0])->router_args.dst, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(7u, IDEMIP_ND6_IO(nd_mem[0])->router_args.share_key);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_DELAY, state_of(0u, g_router[0]), "the packet went to a STALE router");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, state_of(0u, g_peer1));
    const embed_u8 *const ip = sent(0u, 0u, g_router_mac);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own[0], idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    expect_no_entry(g_peer);
    // A neighbor that the cache knows gets its packet itself.
    learn(0u, g_peer, g_peer_mac);
    send_optimistic();
    (void)sent(1u, 0u, g_peer_mac);
}

// RFC 4429 sec 3.2: "Otherwise, it SHOULD buffer the packet until DAD is complete."
void test_a_packet_from_an_optimistic_address_waits_for_the_end_of_its_test(void)
{
    send_optimistic();
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + 20000u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io()->until_ms);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_NETIF_IO(netif_mem)->addr6_args.tentative, "an address in its test counts too");
    expect_no_entry(g_peer);
    // A router whose hardware address is not known is no way out.
    nd(0u)->router_args = (Nd6RouterArgs){.addr = g_router[0], .lifetime_s = 1800u};
    Nd6.router_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + 20000u));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    expect_no_entry(g_peer);
    nd(0u)->neighbor_args = (Nd6NeighborArgs){.addr = g_router[0], .state = IDEMIP_ND6_INCOMPLETE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + 20000u));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    // The end of the test starts the resolution, and its answer lets the packet out.
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_PREFERRED);
    Output.wait(work);
    TEST_ASSERT_EQUAL_UINT32(0u, io()->until_ms);
    (void)run_ticks(NOW + 20000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, state_of(0u, g_peer));
    learn(0u, g_peer, g_peer_mac);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 20000u));
    (void)sent(0u, 0u, g_peer_mac);
}

// RFC 4862 sec 5.4.5: the address of a duplicate is no address of this host, so its packet goes nowhere.
void test_a_packet_from_an_optimistic_address_ends_with_a_duplicate(void)
{
    send_optimistic();
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->addr6_args = (NetifAddr6Args){.addr = g_own[0], .index = 0u};
    NetifAddr6.remove(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    (void)run_ticks(NOW + 1u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    expect_no_entry(g_peer);
    Output.wait(work);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io()->until_ms);
}

#endif // IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD

void test_a_solicitation_that_cannot_go_out(void)
{
    io()->solicit6_args = (OutputSolicit6Args){.target = g_peer, .netif = 0u};
    g_room[0] = 0u;
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    g_room[0] = 9u;
    io()->solicit6_args.target = EMBED_NULL;
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->solicit6_args = (OutputSolicit6Args){.target = g_peer, .netif = IDEMIP_NETIF_COUNT};
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    io()->solicit6_args.netif = 0u;
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, 0u);
    io()->if_args = (OutputIfArgs){.dma = EMBED_NULL, .nd6 = nd_mem[0], .index = 0u};
    Output.if_bind(work);
    Output.solicit6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// RFC 4861 sec 7.2.2: "When a queue overflows, the new arrival SHOULD replace the oldest entry."
void test_a_new_packet_takes_the_place_of_the_one_before_it(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 30u));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
    learn(0u, g_peer, g_peer_mac);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT16(30u, idemip_ip6_payload_len(sent(0u, 0u, g_peer_mac)));
}

// The entry of a neighbor that gives no answer.
static void forget(embed_u8 netif, const embed_u8 *addr)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, state_of(netif, addr));
    nd(netif)->neighbor_args.index = nd(netif)->neighbor;
    Nd6Cache.neighbor_remove(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
}

// The Destination Unreachable of a packet from src that no neighbor took.
static void unreachable(const embed_u8 *msg_ip, const embed_u8 *src, const embed_u8 *dst, embed_u16 quoted)
{
    TEST_ASSERT_NOT_NULL_MESSAGE(msg_ip, "no message came back");
    const embed_u8 *const msg = msg_ip + IDEMIP_IPV6_HDR_LEN;
    const embed_u16 len = idemip_ip6_payload_len(msg_ip);
    TEST_ASSERT_EQUAL_UINT16(8u + quoted, len);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_ICMPV6, idemip_ip6_next_hdr(msg_ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(msg_ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_dst(msg_ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(1u, msg[0]);
    TEST_ASSERT_EQUAL_UINT8(3u, msg[1]);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, msg + 4, 4u);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum_compute(msg, len, src, src));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(msg + 8), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(dst, idemip_ip6_dst(msg + 8), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, msg + 8 + IDEMIP_IPV6_HDR_LEN, quoted - IDEMIP_IPV6_HDR_LEN);
}

// RFC 4861 sec 7.2.2 has a Destination Unreachable of code 3 for each packet that waited. The source of the packet is
// this host, so the message stays in it. RFC 4443 sec 3.1 has 1280 octets as the most of it.
void test_a_neighbor_that_gives_no_answer_is_unreachable(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    forget(0u, g_peer);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 1u));
    unreachable(looped(), g_own[0], g_peer, 60u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 1400u));
    forget(0u, g_peer);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 2u));
    unreachable(looped(), g_own[0], g_peer, 1232u);
    // The message waits for a place in the loopback interface.
    for (unsigned i = 0u; i < IDEMIP_LOOPIF_FRAMES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_lo, 8u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    forget(0u, g_peer);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 3u));
    for (unsigned i = 0u; i < IDEMIP_LOOPIF_FRAMES; i++)
    {
        TEST_ASSERT_NOT_NULL(looped());
    }
    TEST_ASSERT_NULL(looped());
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 3u));
    unreachable(looped(), g_own[0], g_peer, 60u);
}

// RFC 4443 sec 2.4 (e.1) and (e.2) have no error message for an error message or for a Redirect. A build with no
// loopback interface has no place for one.
void test_no_message_about_a_message(void)
{
    static const embed_u8 types[] = {IDEMIP_ICMP6_TIME_EXCEEDED, IDEMIP_ICMP6_REDIRECT, IDEMIP_ICMP6_ECHO_REQUEST};
    static const embed_u8 ext[8] = {IDEMIP_IP6_NH_ICMPV6, 0u, 1u, 4u};
    OutputSend6Args args = packet(g_peer, 20u);
    args.proto = IDEMIP_IP6_NH_ICMPV6;
    args.ext = ext;
    args.ext_len = EMBED_SIZEOF(ext);
    args.ext_type = IDEMIP_IP6_NH_DSTOPTS;
    for (embed_word i = 0u; i < EMBED_SIZEOF(types); i++)
    {
        g_payload[0] = types[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
        forget(0u, g_peer);
        TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
        TEST_ASSERT_EQUAL_INT(types[i] == IDEMIP_ICMP6_ECHO_REQUEST, looped() != EMBED_NULL);
    }
    args.payload_len = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    forget(0u, g_peer);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_NOT_NULL_MESSAGE(looped(), "a message with no type is no error message");
    bind_units();
    io()->bind_args.loopif = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    forget(0u, g_peer);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_NULL(looped());
    TEST_ASSERT_EQUAL_UINT32(5u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
}

static void fill_cache(embed_u8 netif)
{
    for (embed_u8 i = 0u; i < IDEMIP_ND6_NUM_NEIGHBORS; i++)
    {
        const Addr6 other = G6(0u, (embed_u8)(0x40u + i));
        nd(netif)->neighbor_args = (Nd6NeighborArgs){.addr = other, .state = IDEMIP_ND6_INCOMPLETE};
        Nd6Cache.neighbor_set(nd_mem[netif]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
    }
}

// A cache with no place for the neighbor: the packet waits as long as a resolution takes, and no longer.
void test_a_full_neighbor_cache_holds_a_packet_up(void)
{
    fill_cache(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + 1000u));
    static const Addr6 other = G6(0u, 0x40u);
    forget(0u, other);
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW + 1000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, state_of(0u, g_peer));
    learn(0u, g_peer, g_peer_mac);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW + 1000u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    Nd6.clear(nd_mem[0]);
    fill_cache(0u);
    OutputSend6Args args = packet(g_ll[1], 20u);
    args.netif = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    const embed_u32 end = NOW + 1000u + (IDEMIP_ND6_MAX_MULTICAST_SOLICIT * IDEMIP_ND6_RETRANS_TIMER_MS);
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(end - 1u));
    Output.wait(work);
    TEST_ASSERT_EQUAL_UINT32(1u, io()->until_ms);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(end));
    unreachable(looped(), g_ll[0], g_ll[1], 60u);
}

// An interface that has no Neighbor Discovery any more, or that is down, ends what waits for it.
void test_an_interface_that_goes_takes_its_packets_along(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    bind_if(0u, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    unreachable(looped(), g_own[0], g_peer, 60u);
    bind_if(0u, nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_NULL(looped());
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
}

// RFC 4191 sec 3.5: a packet that goes to another router than the best one has a solicitation to the best one.
// RFC 4191 sec 3.5: "A host MUST NOT probe a router's reachability in the absence of useful traffic that the host would
// have sent to the router if it were reachable."
void test_a_router_that_was_passed_over_gets_a_probe(void)
{
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    learn(0u, g_router[0], g_router_mac);
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, state_of(0u, g_router[0]));
    nd(0u)->router_args = (Nd6RouterArgs){.addr = g_router[1], .lifetime_s = 1800u, .prf = IDEMIP_ICMP6_PRF_HIGH};
    Nd6.router_set(nd_mem[0]);
    nd(0u)->neighbor_args =
        (Nd6NeighborArgs){.addr = g_router[1], .state = IDEMIP_ND6_INCOMPLETE, .is_router = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, g_logged, "a probe went with no packet for the router");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_far, 20u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    solicitation(0u, 0u, EMBED_NULL, g_ll[0], g_router[1]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, idemip_ip6_dst(sent(1u, 0u, g_router_mac)), IDEMIP_IP6_ADDR_LEN);
    // The call reports the path of the packet, not the one of the probe.
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_router[0], io()->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_own[0], io()->path.src6, IDEMIP_IP6_ADDR_LEN);
    // The packet after a path6 takes the path that the cache has by then, so path6 sends the probe.
    static const Addr6 far = G6(0x78u, 9u);
    io()->now_ms = NOW + IDEMIP_ND6_ROUTER_PROBE_MS;
    learn(0u, g_router[0], g_router_mac);
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    io()->path6_args = (OutputPath6Args){.dst = far, .netif = ANY};
    Output.path6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    solicitation(2u, 0u, EMBED_NULL, g_ll[0], g_router[1]);
}

// An interface whose addresses are still in their test sends no probe, and the minute does not start. The packet goes.
void test_a_probe_that_cannot_go_starts_no_minute(void)
{
    learn(0u, g_router[0], g_router_mac);
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    nd(0u)->router_args = (Nd6RouterArgs){.addr = g_router[1], .lifetime_s = 1800u, .prf = IDEMIP_ICMP6_PRF_HIGH};
    Nd6.router_set(nd_mem[0]);
    nd(0u)->neighbor_args =
        (Nd6NeighborArgs){.addr = g_router[1], .state = IDEMIP_ND6_INCOMPLETE, .is_router = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    add_addr(0u, g_ll[0], IDEMIP_NETIF_ADDR6_OPTIMISTIC);
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_OPTIMISTIC);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_far, 20u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, idemip_ip6_dst(sent(0u, 0u, g_router_mac)), IDEMIP_IP6_ADDR_LEN);
    add_addr(0u, g_ll[0], IDEMIP_NETIF_ADDR6_PREFERRED);
    add_addr(0u, g_own[0], IDEMIP_NETIF_ADDR6_PREFERRED);
    static const Addr6 far = G6(0x78u, 9u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(far, 20u));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    solicitation(1u, 0u, EMBED_NULL, g_ll[0], g_router[1]);
}

// The packets of one destination go to the router that answers, and the better one gets a probe in each minute of them.
// Its answer moves the destination to it with the next packet.
//
// RFC 4191 sec 3.5: "This requirement allows the host to discover when router X becomes reachable and to start using
// router X at that time."
void test_one_destination_goes_back_to_the_better_router(void)
{
    static const embed_u8 other_mac_of[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 0x77u};
    learn(0u, g_router[0], g_router_mac);
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    nd(0u)->router_args = (Nd6RouterArgs){.addr = g_router[1], .lifetime_s = 1800u, .prf = IDEMIP_ICMP6_PRF_HIGH};
    Nd6.router_set(nd_mem[0]);
    nd(0u)->neighbor_args =
        (Nd6NeighborArgs){.addr = g_router[1], .state = IDEMIP_ND6_INCOMPLETE, .is_router = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    unsigned frames = 0u;
    for (embed_u32 half = 0u; half < 8u; half++)
    {
        io()->now_ms = NOW + (half * (IDEMIP_ND6_ROUTER_PROBE_MS + 2u) / 2u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_far, 20u));
        if ((half & 1u) == 0u)
        {
            solicitation(frames, 0u, EMBED_NULL, g_ll[0], g_router[1]);
            frames++;
        }
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, idemip_ip6_dst(sent(frames, 0u, g_router_mac)), IDEMIP_IP6_ADDR_LEN);
        frames++;
        TEST_ASSERT_EQUAL_UINT(frames, g_logged);
    }
    nd(0u)->neighbor_args = (Nd6NeighborArgs){.addr = g_router[1],
                                              .lladdr = other_mac_of,
                                              .state = IDEMIP_ND6_REACHABLE,
                                              .is_router = EMBED_TRUE,
                                              .solicited = EMBED_TRUE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_far, 20u));
    TEST_ASSERT_EQUAL_UINT(frames + 1u, g_logged);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, idemip_ip6_dst(sent(frames, 0u, other_mac_of)), IDEMIP_IP6_ADDR_LEN);
}

// --- fragments ---------------------------------------------------------------

static void set_link_mtu(embed_u8 netif, embed_u32 mtu)
{
    nd(netif)->params_args = (Nd6ParamsArgs){.link_mtu = mtu};
    Nd6.params_set(nd_mem[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(netif)->status);
}

// RFC 8200 sec 4.5: the source divides a packet that is longer than the path takes.
//
// RFC 8504 sec 5.1: "Nodes MUST always be able to send, receive, and process Fragment headers."
void test_a_long_packet_goes_in_fragments(void)
{
    learn(0u, g_peer, g_peer_mac);
    set_link_mtu(0u, 1280u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 1240u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, g_logged, "1280 octets are one packet");
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_OUT_FRAG_REQDS));
    embed_u32 ident[2] = {0u, 0u};
    for (unsigned turn = 0u; turn < 2u; turn++)
    {
        g_logged = 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 1400u));
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        embed_word at = 0u;
        for (unsigned i = 0u; i < 2u; i++)
        {
            const embed_u8 *const ip = sent(i, 0u, g_peer_mac);
            const embed_u8 *const part = ip + IDEMIP_IPV6_HDR_LEN;
            const embed_word len = (embed_word)((embed_word)idemip_ip6_payload_len(ip) - IDEMIP_IP6_FRAG_HDR_LEN);
            TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_FRAGMENT, idemip_ip6_next_hdr(ip));
            TEST_ASSERT_LESS_OR_EQUAL_UINT(1280u, IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(ip));
            TEST_ASSERT_EQUAL_UINT8(NONE, part[0]);
            TEST_ASSERT_EQUAL_UINT16(at, idemip_ip6_frag_offset_bytes(part));
            TEST_ASSERT_EQUAL_INT(i == 0u, idemip_ip6_frag_more(part));
            TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload + at, part + IDEMIP_IP6_FRAG_HDR_LEN, len);
            ident[turn] = (i == 0u) ? idemip_ip6_frag_ident(part) : ident[turn];
            TEST_ASSERT_EQUAL_HEX32(ident[turn], idemip_ip6_frag_ident(part));
            at += len;
        }
        TEST_ASSERT_EQUAL_UINT(1400u, at);
    }
    TEST_ASSERT_NOT_EQUAL_MESSAGE(ident[0], ident[1], "two packets have one Identification");
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_OUT_FRAG_REQDS));
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_OUT_FRAG_OKS));
    TEST_ASSERT_EQUAL_UINT32(4u, ctr(IDEMIP_STAT_IP6_OUT_FRAG_CREATES));
}

// The headers that each router reads are in each fragment, and the others in the first one.
void test_the_extension_headers_of_a_long_packet(void)
{
    static const embed_u8 ext[16] = {IDEMIP_IP6_NH_DSTOPTS, 0u, 1u, 4u, 0u, 0u, 0u, 0u, NONE, 0u, 1u, 4u};
    learn(0u, g_peer, g_peer_mac);
    OutputSend6Args args = packet(g_peer, 1440u);
    args.ext = ext;
    args.ext_len = EMBED_SIZEOF(ext);
    args.ext_type = IDEMIP_IP6_NH_HOPOPT;
    set_link_mtu(0u, 1280u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u8 *const ip = sent(i, 0u, g_peer_mac);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_HOPOPT, idemip_ip6_next_hdr(ip));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_FRAGMENT, ip[IDEMIP_IPV6_HDR_LEN]);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_DSTOPTS, ip[IDEMIP_IPV6_HDR_LEN + 8u]);
    }
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ext + 8, sent(0u, 0u, g_peer_mac) + IDEMIP_IPV6_HDR_LEN + 16u, 8u);
}

void test_a_packet_that_is_too_big(void)
{
    learn(0u, g_peer, g_peer_mac);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(g_peer, IDEMIP_OUTPUT_BYTES - IDEMIP_IPV6_HDR_LEN + 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(g_peer, 0xFFFFu));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error, "the header and the payload pass 16 bits");
    set_link_mtu(0u, 1280u);
    OutputSend6Args args = packet(g_peer, 1241u);
    args.df = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_UINT16(1280u, io()->path.mtu);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_FRAG_FAILS));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
#if IDEMIP_ENABLE_IP6_IDENT
    // Without a key there is no Identification, and no wait gives one.
    Ip6Ident.clear(ident_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(g_peer, 1241u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_ARGS, io()->error);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, send_to(g_peer, 1240u), "a whole packet has none");
#endif
}

// A ring that is full in the middle of a packet. The row stays with it, and with no row free the caller comes back.
void test_a_full_ring_holds_a_packet_up(void)
{
    learn(0u, g_peer, g_peer_mac);
    set_link_mtu(0u, 1280u);
    g_room[0] = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 1400u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    for (unsigned i = 1u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 8u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, send_to(g_peer, 8u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_OUTPUT_DATAGRAMS, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    g_room[0] = 100u;
    (void)run_ticks(NOW);
    TEST_ASSERT_EQUAL_UINT(1u + IDEMIP_OUTPUT_DATAGRAMS, g_logged);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_IP6_NH_FRAGMENT, idemip_ip6_next_hdr(sent(1u, 0u, g_peer_mac)),
                                    "the last fragment goes before the next packet");
}

// --- groups and this host ----------------------------------------------------

// RFC 2464 sec 7 has the hardware address of a group, and RFC 3493 sec 5.2 one hop as the default.
//
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsOutMcastPkts MUST be counted here."
void test_a_packet_to_a_group_needs_no_resolution(void)
{
    static const embed_u8 map[IDEMIP_MAC_LEN] = {0x33u, 0x33u, 0u, 0u, 0u, 0x99u};
    OutputSend6Args args = packet(g_group, 20u);
    args.netif = 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    const embed_u8 *const ip = sent(0u, 1u, map);
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip6_hop_limit(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_ll[1], idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_MCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(60u, ctr(IDEMIP_STAT_IP6_OUT_MCAST_OCTETS));
    TEST_ASSERT_NULL_MESSAGE(looped(), "this host is not in the group");
}

// RFC 3493 sec 5.2: "If a multicast datagram is sent to a group to which the sending host itself belongs (on the
// outgoing interface), a copy of the datagram is looped back by the IP layer for local delivery if this option is set
// to 1." RFC 4291 sec 2.8 has the groups that each host is in.
void test_a_host_in_the_group_has_a_copy(void)
{
    static const Addr6 own_node = {0xFFu, 2u, [11] = 1u, [12] = 0xFFu, [15] = 1u};
    static const Addr6 other_node = {0xFFu, 2u, [11] = 1u, [12] = 0xFFu, [15] = 0x55u};
    static const Addr6 second = G6(1u, 0x42u);
    static const Addr6 second_node = {0xFFu, 2u, [11] = 1u, [12] = 0xFFu, [15] = 0x42u};
    IDEMIP_MLD6_IO(mld_mem)->group_args = (Mld6GroupArgs){.group = g_group, .now_ms = NOW, .rand = 1u, .netif = 0u};
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(mld_mem)->status);
    const struct
    {
        const embed_u8 *group;
        embed_u8 netif;
        embed_bool copy;
    } cases[] = {
        {g_all_nodes, 0u, EMBED_TRUE},  {own_node, 0u, EMBED_TRUE}, {other_node, 0u, EMBED_FALSE},
        {g_group, 0u, EMBED_TRUE},      {g_group, 1u, EMBED_FALSE}, {second_node, 1u, EMBED_TRUE},
        {second_node, 0u, EMBED_FALSE},
    };
    add_addr(1u, second, IDEMIP_NETIF_ADDR6_PREFERRED);
    OutputSend6Args args = packet(g_all_nodes, 20u);
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        g_logged = 0u;
        args.dst = cases[i].group;
        args.netif = cases[i].netif;
        IDEMIP_MLD6_IO(mld_mem)->group_args = (Mld6GroupArgs){0};
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const Mld6GroupArgs *const asked = &IDEMIP_MLD6_IO(mld_mem)->group_args;
        TEST_ASSERT_EQUAL_MESSAGE(asked->group != EMBED_NULL, asked->source != EMBED_NULL,
                                  "a group has the source too");
        const embed_u8 *const ip = looped();
        TEST_ASSERT_EQUAL_INT(cases[i].copy, ip != EMBED_NULL);
        if (ip != EMBED_NULL)
        {
            TEST_ASSERT_TRUE(IDEMIP_LOOPIF_IO(loopif_mem)->copy);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(cases[i].group, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
        }
    }
    args.dst = g_all_nodes;
    args.no_copy = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_NULL(looped());
    args.no_copy = EMBED_FALSE;
    // A host does not take its own Neighbor Discovery and MLD messages for those of another node.
    static const embed_u8 types[] = {IDEMIP_ICMP6_NEIGHBOR_ADVERT, IDEMIP_ICMP6_MLD_REPORT, IDEMIP_ICMP6_MLD2_REPORT,
                                     IDEMIP_ICMP6_ECHO_REQUEST};
    args.proto = IDEMIP_IP6_NH_ICMPV6;
    for (embed_word i = 0u; i < EMBED_SIZEOF(types); i++)
    {
        g_logged = 0u;
        g_payload[0] = types[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
        TEST_ASSERT_EQUAL_INT(types[i] == IDEMIP_ICMP6_ECHO_REQUEST, looped() != EMBED_NULL);
    }
    args.payload_len = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_NOT_NULL(looped());
    // Without the units there is no membership to look for, and no place for a copy.
    bind_units();
    io()->bind_args.mld6 = EMBED_NULL;
    Output.bind(work);
    args = packet(g_group, 20u);
    args.netif = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_NULL(looped());
    bind_units();
    io()->bind_args.loopif = EMBED_NULL;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_all_nodes, 20u));
    TEST_ASSERT_NULL(looped());
}

// RFC 4291 sec 2.5.3: a packet to this host goes to no link.
void test_a_packet_to_this_host_stays_in_it(void)
{
    const embed_u8 *const own[] = {g_lo, g_own[0], g_own[1]};
    for (embed_word i = 0u; i < EMBED_SIZEOF(own) / EMBED_SIZEOF(own[0]); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(own[i], 40u));
        TEST_ASSERT_EQUAL_UINT8(ANY, io()->path.netif);
        const embed_u8 *const ip = looped();
        TEST_ASSERT_NOT_NULL(ip);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(own[i], idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(own[i], idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, ip + IDEMIP_IPV6_HDR_LEN, 40u);
    }
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP6_OUT_TRANSMITS));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    // No link divides it, so no fragment is of use.
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 1280u;
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send_to(g_lo, 1241u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
}

// --- with the other units ----------------------------------------------------

// Dispatch and the tick, with the send path.
static DispatchIo *receiver_up(void)
{
    idemip_test_borrow(&tick_mem, IDEMIP_TICK_BORROW, idemip_owner_tick);
    idemip_test_borrow(&dispatch_mem, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&ip6_addr_mem, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&icmp6_in_mem, IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&raw_mem, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    RawPcb.clear(raw_mem);
    Vlan.clear(vlan_mem);
    Ip6Addr.clear(ip6_addr_mem);
    Icmp6In.clear(icmp6_in_mem);
    Dispatch.clear(dispatch_mem);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(dispatch_mem);
    di->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                       .netif = netif_mem,
                                       .loopif = loopif_mem,
                                       .vlan = vlan_mem,
                                       .ip6_addr = ip6_addr_mem,
                                       .icmp6_in = icmp6_in_mem,
                                       .group.mld6 = mld_mem,
                                       .raw_pcb = raw_mem,
                                       .output = work};
#if IDEMIP_ENABLE_ICMP_PROBE
    idemip_test_borrow(&probe_mem, IDEMIP_ICMP_PROBE_BORROW, idemip_owner_icmp_probe);
    IcmpProbe.clear(probe_mem);
    IDEMIP_ICMP_PROBE_IO(probe_mem)->bind_args = (IcmpProbeBindArgs){.netif = netif_mem};
    IcmpProbe.bind(probe_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_PROBE_IO(probe_mem)->status);
    di->bind_args.icmp_probe = probe_mem;
#endif
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    Tick.clear(tick_mem);
    ti->bind_args = (TickBindArgs){
        .dispatch = dispatch_mem, .stats = stats_mem, .output = work, .netif = netif_mem, .loopif = loopif_mem};
    Tick.bind(tick_mem);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        di->if_args = (DispatchIfArgs){.index = i, .dma = dma_mem[i]};
        Dispatch.if_bind(dispatch_mem);
        ti->if_args = (TickIfArgs){
            .dma = dma_mem[i], .nd6 = nd_mem[i], .out = g_scratch, .out_cap = EMBED_SIZEOF(g_scratch), .index = i};
        Tick.if_bind(tick_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    }
    return di;
}

// A packet from the link of one interface.
static void receive(embed_u8 netif, const embed_u8 *src, const embed_u8 *dst, embed_u8 proto, const embed_u8 *data,
                    embed_u16 len)
{
    embed_u8 *const ip = g_in + IDEMIP_ETH_HDR_LEN;
    const IdemIpIp6BuildArgs header = {.src = src, .dst = dst, .payload_len = len, .next_hdr = proto, .hop_limit = 64u};
    embed_u8 map[IDEMIP_MAC_LEN] = {0x33u, 0x33u, dst[12], dst[13], dst[14], dst[15]};
    idemip_eth_build(g_in, (dst[0] == 0xFFu) ? map : g_mac[netif], g_peer_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    idemip_ip6_build(ip, &header);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV6_HDR_LEN, .src = data, .bytes = len);
    IDEMIP_DISPATCH_IO(dispatch_mem)->input_args =
        (DispatchInputArgs){.frame = g_in,
                            .len = (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + len,
                            .out = g_scratch,
                            .out_cap = g_out_cap,
                            .now_ms = g_now,
                            .rand = 7u,
                            .desc = IDEMIP_DISPATCH_DESC_NONE,
                            .netif = netif};
    Dispatch.input(dispatch_mem);
}

static void receive_icmp(embed_u8 netif, const embed_u8 *src, const embed_u8 *dst, embed_u8 *msg, embed_u16 len)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2, .val = idemip_icmp6_cksum_compute(msg, len, src, dst),
               .width = MMGR_ENDIAN_16);
    receive(netif, src, dst, IDEMIP_IP6_NH_ICMPV6, msg, len);
}

static void echo_request(embed_u8 netif, const embed_u8 *src, const embed_u8 *dst, embed_u16 len)
{
    static embed_u8 msg[1400];
    for (embed_word i = 4u; i < EMBED_SIZEOF(msg); i++)
    {
        msg[i] = (embed_u8)(i * 5u);
    }
    msg[0] = IDEMIP_ICMP6_ECHO_REQUEST;
    msg[1] = 0u;
    receive_icmp(netif, src, dst, msg, len);
}

// An ICMPv6 message of this host in a logged frame, whole and with a checksum that holds.
static const embed_u8 *message(unsigned index, embed_u8 netif, const embed_u8 *src, const embed_u8 *dst, embed_u8 type)
{
    const embed_u8 *const ip = sent(index, netif, g_peer_mac);
    const embed_u8 *const msg = ip + IDEMIP_IPV6_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_ICMPV6, idemip_ip6_next_hdr(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(dst, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(type, msg[0]);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum_compute(msg, idemip_ip6_payload_len(ip), src, dst));
    TEST_ASSERT_EQUAL_HEX32(0u, IDEMIP_DISPATCH_IO(dispatch_mem)->act &
                                    (IDEMIP_DISPATCH_ACT_SEND | IDEMIP_DISPATCH_ACT_PROBE));
    return msg;
}

static embed_u16 mtu_of(const embed_u8 *dst, const embed_u8 *src)
{
    io()->now_ms = g_now;
    io()->path6_args = (OutputPath6Args){.dst = dst, .src = src, .netif = ANY};
    Output.path6(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->path.mtu;
}

// RFC 4443 sec 3.2, about a packet of this host that a router could not take.
static void too_big_on(embed_u8 netif, embed_u32 mtu, const embed_u8 *src, const embed_u8 *dst, embed_u8 proto)
{
    static const Addr6 router = G6(0x55u, 1u);
    embed_u8 msg[IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 20u] = {IDEMIP_ICMP6_PACKET_TOO_BIG};
    const IdemIpIp6BuildArgs quoted = {
        .src = src, .dst = dst, .payload_len = 1400u, .next_hdr = proto, .hop_limit = 9u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 4, .val = mtu, .width = MMGR_ENDIAN_32);
    idemip_ip6_build(msg + IDEMIP_ICMP6_ERR_HDR_LEN, &quoted);
    if (proto == IDEMIP_IP6_NH_UDP)
    {
        // A checksum of zero is for a datagram of a binding (RFC 6936 sec 4 item 10), and this host has none.
        msg[IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 6u] = 0x12u;
    }
    receive_icmp(netif, router, g_own[netif], msg, EMBED_SIZEOF(msg));
}

static void too_big(embed_u32 mtu, const embed_u8 *src, const embed_u8 *dst, embed_u8 proto)
{
    too_big_on(0u, mtu, src, dst, proto);
}

static void later(embed_u32 now_ms)
{
    g_now = now_ms;
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        nd(i)->tick_args = (Nd6TickArgs){.now_ms = now_ms, .rand = 7u};
        Nd6.tick(nd_mem[i]);
    }
}

// RFC 8200 sec 4.7 has nothing behind the value 59, so no node asks what it is. Another value that no module has gets
// the Parameter Problem of sec 4.
void test_a_packet_with_no_next_header_has_no_answer(void)
{
    static const embed_u8 octets[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    (void)receiver_up();
    learn(0u, g_peer, g_peer_mac);
    receive(0u, g_peer, g_own[0], IDEMIP_IP6_NH_NONE, octets, EMBED_SIZEOF(octets));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    receive(0u, g_peer, g_own[0], 253u, octets, EMBED_SIZEOF(octets));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    (void)message(0u, 0u, g_own[0], g_peer, IDEMIP_ICMP6_PARAMETER_PROBLEM);
}

// RFC 8201 sec 4 and sec 5.2.
//
// RFC 8504 sec 5.7.1: "'Path MTU Discovery for IP version 6' [RFC8201] SHOULD be supported."
// RFC 8504 sec 5.7.1: "Path MTU Discovery relies on ICMPv6 Packet Too Big (PTB) to determine the MTU of the path (and
// thus these MUST NOT be filtered, as per the recommendation in [RFC4890])."
//
// RFC 8201 sec 4: "When a node receives a Packet Too Big message, it must reduce its estimate of the PMTU for the
// relevant path, based on the value of the MTU field in the message."
// RFC 8201 sec 4: "After receiving a Packet Too Big message, a node must attempt to avoid eliciting more such messages
// in the near future."
// RFC 8201 sec 4: "The node must reduce the size of the packets it is sending along the path."
// RFC 8201 sec 4: "nodes using Path MTU Discovery must detect decreases in PMTU as fast as possible."
// RFC 8201 sec 5.2: "a node must associate a PMTU value with some local representation of a path."
void test_a_packet_too_big_lowers_the_path(void)
{
    static const Addr6 other = G6(0x77u, 0x10u);
    static const Addr6 alien = G6(0x66u, 1u);
    (void)receiver_up();
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    too_big(1300u, alien, g_far, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "the packet is one of another host");
    too_big(1300u, g_own[0], g_own[1], IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a packet to this host goes to no router");
    too_big(1279u, g_own[0], g_far, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "RFC 8201 sec 4 discards it");
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(g_far, g_own[0]));
    too_big(1500u, g_own[0], g_far, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(g_far, g_own[0]));

    too_big(1300u, g_own[0], g_far, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(1300u, mtu_of(g_far, g_own[0]));
    TEST_ASSERT_EQUAL_UINT16(1300u, mtu_of(g_far, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(other, g_own[0]));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_far, 1400u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    TEST_ASSERT_LESS_OR_EQUAL_UINT((embed_word)IDEMIP_ETH_HDR_LEN + 1300u, g_log_len[0]);
}

// RFC 4821 sec 9: "There MUST be a mechanism that permits an application to send datagrams that are larger than
// eff_pmtu, the operating systems estimate of the Path MTU, without being fragmented."
//
// RFC 4821 sec 4: "All implementations MUST include mechanisms for applications to selectively transmit packets larger
// than the current effective Path MTU, but smaller than the first-hop link MTU."
// RFC 4821 sec 9: "A third mode is REQUIRED where the datagram is sent even if it is larger than the current estimate
// of the Path MTU."
// RFC 8899 sec 3: "The network interface below the PL is REQUIRED to provide a way to transmit a probe packet that is
// larger than the PLPMTU."
// RFC 8899 sec 4.5: "MUST suspend network layer processing of outgoing packets that enforces a PMTU"
void test_a_probe_goes_past_the_estimate_of_the_path(void)
{
    (void)receiver_up();
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    set_link_mtu(0u, 1450u);
    too_big(1300u, g_own[0], g_far, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_UINT16(1300u, mtu_of(g_far, EMBED_NULL));
    OutputSend6Args args = packet(g_far, 1400u);
    args.df = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    args.df = EMBED_FALSE;
    args.probe = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 1400u, g_log_len[0]);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1300u, mtu_of(g_far, EMBED_NULL), "a probe changes no estimate");
    // The MTU that the router gives the link is the bound of a probe.
    args.payload_len = 1411u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
}

// IEEE 802.1Q: the tag takes 4 octets of the buffer of a frame, so a path by a tagged interface has a smaller MTU. The
// path of a packet to this host has no tag.
void test_a_path_has_the_room_of_its_own_interface(void)
{
    (void)receiver_up();
    io()->bind_args.vlan = vlan_mem;
    Output.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    bind_if(0u, nd_mem[0]);
    learn(1u, g_peer1, g_peer_mac);
    io()->if_args = (OutputIfArgs){.dma = dma_mem[1], .nd6 = nd_mem[1], .vid = 100u, .tagged = EMBED_TRUE, .index = 1u};
    Output.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(g_peer, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT16(1496u, mtu_of(g_peer1, EMBED_NULL));
    OutputSend6Args args = packet(g_peer1, 1457u);
    args.probe = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    io()->if_args.dma = dma_mem[0];
    io()->if_args.nd6 = nd_mem[0];
    io()->if_args.index = 0u;
    Output.if_bind(work);
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 1500u;
    Loopif.bind(loopif_mem);
    TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(g_own[0], EMBED_NULL));
}

// RFC 8201 sec 4 counts the time from the last message, and not from the last decrease.
void test_the_last_packet_too_big_starts_the_clock_again(void)
{
    static const embed_u32 again[] = {1300u, 1400u, 0x20000u};
    const embed_u32 late = NOW + IDEMIP_PMTU6_PROBE_MS - 1000u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(again) / EMBED_SIZEOF(again[0]); i++)
    {
        setUp();
        (void)receiver_up();
        add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
        too_big(1300u, g_own[0], g_far, IDEMIP_IP6_NH_UDP);
        g_now = late;
        too_big(again[i], g_own[0], g_far, IDEMIP_IP6_NH_UDP);
        later(NOW + IDEMIP_PMTU6_PROBE_MS);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(1300u, mtu_of(g_far, g_own[0]), "the estimate rose after one second");
        later(late + IDEMIP_PMTU6_PROBE_MS);
        TEST_ASSERT_EQUAL_UINT16(1500u, mtu_of(g_far, g_own[0]));
    }
}

// A neighbor behind a proxy (RFC 4389 sec 4.1), and a group (RFC 8201 sec 3).
//
// RFC 8201 sec 3: "Path MTU Discovery must be performed even in cases where a node 'thinks' a destination is attached
// to the same link as itself, as it might have a PMTU lower than the link MTU."
// RFC 8201 sec 5.2: "The local representation of the 'path' to a multicast destination must represent a potentially
// large set of paths."
void test_a_packet_too_big_without_a_router(void)
{
    static const Addr6 group = MC6(5u, 0x99u);
    static const Addr6 link_group = MC6(2u, 0x99u);
    (void)receiver_up();
    too_big(1300u, g_own[0], g_peer, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(nd_mem[0])->dest_args.neighbor,
                                    "no message names one");
    TEST_ASSERT_EQUAL_UINT16(1300u, mtu_of(g_peer, g_own[0]));
    too_big(1300u, g_own[0], group, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_UINT16(1300u, mtu_of(group, g_own[0]));
    too_big(1300u, g_ll[0], link_group, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_UINT16(1300u, mtu_of(link_group, g_ll[0]));
    bind_if(0u, EMBED_NULL);
    too_big(1300u, g_own[0], group, IDEMIP_IP6_NH_UDP);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no Destination Cache has a place for it");
}

// RFC 5927 sec 4.1: an ICMP error that names no segment in flight is not to be believed.
void test_a_packet_too_big_for_no_connection_changes_nothing(void)
{
    (void)receiver_up();
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    too_big(1300u, g_own[0], g_far, IDEMIP_IP6_NH_TCP);
    TEST_ASSERT_EQUAL_UINT16((IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP) ? 1500u : 1300u, mtu_of(g_far, g_own[0]));
}

// RFC 4443 sec 4.2: the source of the reply is the destination of the request.
//
// RFC 8200 sec 5: "the node must be able to accept packets as large as that link's MTU."
void test_an_echo_request_has_its_reply_on_the_link(void)
{
    (void)receiver_up();
    learn(0u, g_peer, g_peer_mac);
    echo_request(0u, g_peer, g_own[0], 60u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const msg = message(0u, 0u, g_own[0], g_peer, IDEMIP_ICMP6_ECHO_REPLY);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_in + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 4u, msg + 4, 56u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    // A buffer that holds the reply and no more is enough.
    g_out_cap = 60u;
    echo_request(0u, g_peer, g_own[0], 60u);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    g_out_cap = EMBED_SIZEOF(g_scratch);
    // The reply is as long as the request, so it can need fragments.
    add_router(0u, g_router[0], IDEMIP_ICMP6_PRF_MEDIUM);
    too_big(1280u, g_own[0], g_far, IDEMIP_IP6_NH_UDP);
    g_logged = 0u;
    echo_request(0u, g_far, g_own[0], 1400u);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_FRAGMENT, idemip_ip6_next_hdr(sent(0u, 0u, g_router_mac)));
}

// RFC 4007 sec 6: a link-local address is one host on each link, so the answer goes by the link of the question.
void test_a_reply_to_a_link_local_address_goes_by_its_own_link(void)
{
    static const Addr6 peer = LL6(0x55u);
    (void)receiver_up();
    learn(1u, peer, g_peer_mac);
    echo_request(1u, peer, g_ll[1], 60u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    (void)message(0u, 1u, g_ll[1], peer, IDEMIP_ICMP6_ECHO_REPLY);
    // A packet of this host to itself comes by the loopback interface, which has neither address.
    set_flags(1u, (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK, 0u);
    echo_request(1u, g_ll[0], g_ll[0], 60u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = looped();
    TEST_ASSERT_NOT_NULL(ip);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_ll[0], idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ECHO_REPLY, ip[IDEMIP_IPV6_HDR_LEN]);
}

// RFC 4007 sec 6: one link-local address can be there on each link, and each link has a host of its own behind it.
void test_one_address_on_two_links(void)
{
    static const Addr6 mine = LL6(0x44u);
    static const Addr6 peer = LL6(0x55u);
    (void)receiver_up();
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        add_addr(i, mine, IDEMIP_NETIF_ADDR6_PREFERRED);
        learn(i, peer, g_peer_mac);
    }
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        echo_request(i, peer, mine, 60u);
        TEST_ASSERT_EQUAL_UINT(i + 1u, g_logged);
        (void)message(i, i, mine, peer, IDEMIP_ICMP6_ECHO_REPLY);
    }
    too_big_on(1u, 1300u, mine, peer, IDEMIP_IP6_NH_UDP);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        io()->path6_args = (OutputPath6Args){.dst = peer, .src = mine, .netif = i};
        Output.path6(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_UINT16((i == 1u) ? 1300u : 1500u, io()->path.mtu);
    }
}

// RFC 4443 sec 2.2 (b): the answer to a group has the source "that would be used to select the source address for any
// other packet originated by the node, given the destination address".
void test_an_answer_to_a_group_has_the_source_of_its_path(void)
{
    static const Addr6 group = MC6(5u, 0x99u);
    static const Addr6 near = LL6(0x55u);
    (void)receiver_up();
    IDEMIP_MLD6_IO(mld_mem)->group_args = (Mld6GroupArgs){.group = group, .netif = 0u};
    Mld6.join(mld_mem);
    learn(0u, g_peer, g_peer_mac);
    learn(0u, near, g_peer_mac);
    echo_request(0u, g_peer, group, 60u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    (void)message(0u, 0u, g_own[0], g_peer, IDEMIP_ICMP6_ECHO_REPLY);
    echo_request(0u, near, g_all_nodes, 60u);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    (void)message(1u, 0u, g_ll[0], near, IDEMIP_ICMP6_ECHO_REPLY);
    // No path goes to that host, so there is no source and no answer.
    echo_request(0u, g_far, group, 60u);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    // A reply to the group asks nothing.
    embed_u8 reply[12] = {IDEMIP_ICMP6_ECHO_REPLY};
    receive_icmp(0u, g_peer, group, reply, EMBED_SIZEOF(reply));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
#if IDEMIP_ENABLE_ICMP_ERRORS
    // RFC 4443 sec 2.4 (e.3) has a message about an option of a packet to a group.
    static const embed_u8 option[8] = {IDEMIP_IP6_NH_NONE, 0u, 0x80u, 4u};
    g_now += 1000u;
    receive(0u, g_peer, group, IDEMIP_IP6_NH_DSTOPTS, option, EMBED_SIZEOF(option));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    (void)message(2u, 0u, g_own[0], g_peer, IDEMIP_ICMP6_PARAMETER_PROBLEM);
#endif
}

void test_a_drop_has_its_icmp_error_on_the_link(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    const DispatchIo *const di = receiver_up();
    learn(0u, g_peer, g_peer_mac);
    receive(0u, g_peer, g_own[0], NONE, g_payload, 32u);
    TEST_ASSERT_NOT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_DROP);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *msg = message(0u, 0u, g_own[0], g_peer, IDEMIP_ICMP6_PARAMETER_PROBLEM);
    TEST_ASSERT_EQUAL_UINT8(1u, msg[1]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_in + IDEMIP_ETH_HDR_LEN, msg + 8, 72u);
    // The timer of a reassembly has the same path out.
    IDEMIP_DISPATCH_IO(dispatch_mem)->input_args.now_ms = g_now + 1000u;
    Dispatch.time_exceeded(dispatch_mem);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    msg = message(1u, 0u, g_own[0], g_peer, IDEMIP_ICMP6_TIME_EXCEEDED);
    TEST_ASSERT_EQUAL_UINT8(1u, msg[1]);
#endif
}

// The message does not come again, so one with no row is a discard of IP (RFC 4293 sec 5).
void test_a_reply_with_no_row_is_a_discard(void)
{
    (void)receiver_up();
    learn(0u, g_peer, g_peer_mac);
    g_room[0] = 0u;
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    }
    echo_request(0u, g_peer, g_own[0], 60u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_OUTPUT_DATAGRAMS + 1u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));
#if IDEMIP_ENABLE_ICMP_MSG_STATS
    // RFC 4293 sec 5 has a row of icmpMsgStatsTable for its type.
    IDEMIP_STATS_IO(stats_mem)->icmp_args =
        (StatsIcmpArgs){.ip_version = IDEMIP_IP6_VERSION, .type = IDEMIP_ICMP6_ECHO_REPLY, .out = EMBED_TRUE};
    Stats.icmp_count(stats_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_STATS_IO(stats_mem)->status);
    TEST_ASSERT_EQUAL_UINT32(1u, IDEMIP_STATS_IO(stats_mem)->value);
#endif
}

// RFC 8335 sec 4: the Extended Echo Reply has a Hop Limit of 255, and its source is the destination of the request.
//
// RFC 8335 sec 4: "When a node receives an ICMPv6 Extended Echo Request, it MUST format an ICMPv6 Extended Echo Reply
// as follows:"
void test_a_probe_has_its_reply_on_the_link(void)
{
#if IDEMIP_ENABLE_ICMP_PROBE
    static const Addr6 anyone = {0u};
    embed_u8 ask[64];
    (void)receiver_up();
    learn(0u, g_peer, g_peer_mac);
    // The default of this host is another one.
    nd(0u)->params_args = (Nd6ParamsArgs){.cur_hop_limit = 33u};
    Nd6.params_set(nd_mem[0]);
    IcmpProbeIo *const probe = IDEMIP_ICMP_PROBE_IO(probe_mem);
    probe->if_args = (IcmpProbeIfArgs){.name = (const embed_u8 *)"eth0", .name_len = 4u, .index = 0u};
    IcmpProbe.if_set(probe_mem);
    probe->set_args = (IcmpProbeSetArgs){.on = EMBED_TRUE, .local = EMBED_TRUE};
    IcmpProbe.set(probe_mem);
    probe->permit_args = (IcmpProbePermitArgs){.prefix = anyone, .ip_version = 6u, .allow = 0xFFu};
    IcmpProbe.permit(probe_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, probe->status);
    probe->request_args = (IcmpProbeRequestArgs){.out = ask,
                                                 .target = (const embed_u8 *)"eth0",
                                                 .src = g_peer,
                                                 .dst = g_own[0],
                                                 .out_cap = EMBED_SIZEOF(ask),
                                                 .id = 9u,
                                                 .target_len = 4u,
                                                 .kind = IDEMIP_PROBE_BY_NAME,
                                                 .ip_version = 6u,
                                                 .local = EMBED_TRUE};
    IcmpProbe.request(probe_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, probe->status);
    receive_icmp(0u, g_peer, g_own[0], ask, (embed_u16)probe->out_len);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    (void)message(0u, 0u, g_own[0], g_peer, IDEMIP_ICMP6_EXT_ECHO_REPLY);
    const embed_u8 *const ip = sent(0u, 0u, g_peer_mac);
    TEST_ASSERT_EQUAL_UINT8(255u, idemip_ip6_hop_limit(ip));
    TEST_ASSERT_EQUAL_HEX8(0u, idemip_ip6_traffic_class(ip));
#endif
}

// --- the group messages -------------------------------------------------------

static const Addr6 g_mld_routers = MC6(2u, 0x16u);
static const Addr6 g_unspecified = {0u};

static Mld6Io *listener_up(void)
{
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld_mem);
    ml->bind_args.output = work;
    Mld6.bind(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    ml->group_args = (Mld6GroupArgs){.group = g_group, .now_ms = NOW, .rand = 77u, .netif = 0u};
    return ml;
}

// A frame with an MLD message as RFC 9777 sec 5 has it on the wire: "a link-local IPv6 Source Address, an IPv6 Hop
// Limit of 1, and an IPv6 Router Alert option [RFC2711] in a Hop-by-Hop Options header". Returns the message.
static const embed_u8 *expect_mld(unsigned index, embed_u8 netif, const embed_u8 *src, const embed_u8 *dst,
                                  embed_u8 type, embed_u16 len)
{
    static const embed_u8 alert[8] = {IDEMIP_IP6_NH_ICMPV6, 0u, 5u, 2u, 0u, 0u, 1u, 0u};
    const embed_u8 mac[IDEMIP_MAC_LEN] = {0x33u, 0x33u, dst[12], dst[13], dst[14], dst[15]};
    const embed_u8 *const ip = sent(index, netif, mac);
    const embed_u8 *const msg = ip + IDEMIP_IPV6_HDR_LEN + EMBED_SIZEOF(alert);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(dst, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_ip6_hop_limit(ip));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_HOPOPT, idemip_ip6_next_hdr(ip));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(alert, ip + IDEMIP_IPV6_HDR_LEN, EMBED_SIZEOF(alert));
    TEST_ASSERT_EQUAL_UINT16(EMBED_SIZEOF(alert) + len, idemip_ip6_payload_len(ip));
    TEST_ASSERT_EQUAL_UINT8(type, msg[0]);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum_compute(msg, len, src, dst));
    TEST_ASSERT_TRUE_MESSAGE(io()->send6_args.no_copy, "a node takes no Report of its own");
    return msg;
}

static void expect_nothing_owed(void)
{
    const Mld6Io *const ml = IDEMIP_MLD6_IO(mld_mem);
    TEST_ASSERT_FALSE(ml->owe.report || ml->owe.done || ml->owe.v2);
}

static void mld_tick(embed_u32 now_ms)
{
    IDEMIP_MLD6_IO(mld_mem)->tick_args = (Mld6TickArgs){.now_ms = now_ms, .rand = 3u};
    Mld6.tick(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(mld_mem)->status);
}

static embed_u32 mld_wait(embed_u32 now_ms)
{
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld_mem);
    ml->tick_args.now_ms = now_ms;
    Mld6.wait(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    return ml->until_ms;
}

// RFC 9777 sec 6.1: a change goes out at once, and again as many times as the Robustness Variable has. The tick sends
// those.
//
// RFC 9777 sec 5: "All MLDv2 messages described in this document MUST be sent with a link-local IPv6 Source Address, an
// IPv6 Hop Limit of 1, and an IPv6 Router Alert option [RFC2711] in a Hop-by-Hop Options header."
void test_a_listener_sends_its_reports(void)
{
    // Explicit cast narrows the read to its width.
    (void)receiver_up();
    Mld6Io *const ml = listener_up();
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_group, ml->group, IDEMIP_IP6_ADDR_LEN);
    expect_nothing_owed();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *report = expect_mld(0u, 0u, g_ll[0], g_mld_routers, IDEMIP_ICMP6_MLD2_REPORT, 28u);
    TEST_ASSERT_EQUAL_UINT16(1u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = report + IDEMIP_ICMP6_OFF_MLD2_NREC,
                                                       .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_MLD2_TO_EX, report[8]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_group, report + 12, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));

    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    ti->bind_args.mld6 = mld_mem;
    Tick.bind(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    ti->open_args = (TickOpenArgs){.now_ms = NOW + IDEMIP_MLD6_UNSOLICITED_MS, .rand = 7u};
    Tick.open(tick_mem);
    while (phase_step(tick_mem, Tick.drain))
    {
        // The head of the loop has each step.
    }
    while (phase_step(tick_mem, Tick.service))
    {
        // The head of the loop has each step.
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_MLD6_ROBUSTNESS, g_logged);
    (void)expect_mld(IDEMIP_MLD6_ROBUSTNESS - 1u, 0u, g_ll[0], g_mld_routers, IDEMIP_ICMP6_MLD2_REPORT, 28u);

    Mld6.leave(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    report = expect_mld(IDEMIP_MLD6_ROBUSTNESS, 0u, g_ll[0], g_mld_routers, IDEMIP_ICMP6_MLD2_REPORT, 28u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_MLD2_TO_IN, report[8]);
    ml->group_args.sources = g_far;
    ml->group_args.nsrc = 1u;
    ml->group_args.mode = IDEMIP_MLD6_INCLUDE;
    ml->group_args.netif = 1u;
    Mld6.listen(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    report = expect_mld(IDEMIP_MLD6_ROBUSTNESS + 1u, 1u, g_ll[1], g_mld_routers, IDEMIP_ICMP6_MLD2_REPORT, 44u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, report + 28, IDEMIP_IP6_ADDR_LEN);
}

// RFC 9777 sec 8.2.1: beside a querier of MLDv1, a host sends the messages of MLDv1. RFC 2710 sec 3.7 has a Report go
// to its group, and a Done to each router. The group has a wider scope here, and the source is link-local still. RFC
// 2710 sec 3.7: "MUST NOT send an MLD message longer than 24 octets".
void test_an_older_querier_has_its_own_messages(void)
{
    static const Addr6 wide = MC6(5u, 0x99u);
    static const Addr6 routers = MC6(2u, 2u);
    Mld6Io *const ml = listener_up();
    ml->group_args.group = wide;
    // Explicit cast narrows the read to its width.
    ml->query_args = (Mld6QueryArgs){.max_resp_ms = 1000u, .now_ms = NOW, .netif = 0u, .general = EMBED_TRUE};
    Mld6.query_in(mld_mem);
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    expect_nothing_owed();
    const embed_u8 *msg = expect_mld(0u, 0u, g_ll[0], wide, IDEMIP_ICMP6_MLD_REPORT, 24u);
    TEST_ASSERT_EQUAL_HEX32(
        0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 4, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(wide, msg + 8, IDEMIP_IP6_ADDR_LEN);
    mld_tick(NOW + IDEMIP_MLD6_JOIN_DELAY_MS);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    (void)expect_mld(1u, 0u, g_ll[0], wide, IDEMIP_ICMP6_MLD_REPORT, 24u);
    Mld6.leave(mld_mem);
    expect_nothing_owed();
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    msg = expect_mld(2u, 0u, g_ll[0], routers, IDEMIP_ICMP6_MLD_DONE, 24u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(wide, msg + 8, IDEMIP_IP6_ADDR_LEN);
}

// A full ring holds a Report up and does not lose it. The timers wait behind it.
void test_a_report_waits_for_its_place(void)
{
    Mld6Io *const ml = listener_up();
    learn(0u, g_peer, g_peer_mac);
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 40u));
    }
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    expect_nothing_owed();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, mld_wait(NOW), "the Report waits for its place alone");
    mld_tick(NOW + IDEMIP_MLD6_UNSOLICITED_MS);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, ml->expired, "the timers wait");
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    // A change waits too, and a call that no wait can help says so.
    Mld6.leave(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ml->status);
    ml->group_args.group = g_mld_routers;
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ml->status);
    Mld6.listen(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, ml->status);
    Mld6.leave(mld_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, ml->status, "a group with no record is no wait");
    ml->group_args.group = g_peer;
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, ml->status, "no wait makes a group of that address");
    ml->group_args.group = EMBED_NULL;
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, ml->status);
    ml->group_args = (Mld6GroupArgs){.group = g_group, .now_ms = NOW, .netif = IDEMIP_NETIF_COUNT};
    Mld6.listen(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, ml->status);

    g_room[0] = 100u;
    (void)run_ticks(NOW);
    mld_tick(NOW + IDEMIP_MLD6_UNSOLICITED_MS);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + IDEMIP_MLD6_ROBUSTNESS, g_logged);
    for (unsigned i = 0u; i < IDEMIP_MLD6_ROBUSTNESS; i++)
    {
        (void)expect_mld(IDEMIP_OUTPUT_DATAGRAMS + i, 0u, g_ll[0], g_mld_routers, IDEMIP_ICMP6_MLD2_REPORT, 28u);
    }
}

// RFC 9777 sec 5.2.14: a Report has the unspecified address "if the sending interface has not acquired a valid
// link-local address yet", and "Once a valid link-local address is available, a node SHOULD generate new MLDv2 Report
// messages for all multicast addresses joined on the interface." No caller has to say so.
//
// RFC 3590 sec 4: "Once a valid link-local address is available, a node SHOULD generate new MLD Report messages for all
// multicast addresses joined on the interface."
// RFC 2711 sec 2.1: "There MUST only be one option of this type, regardless of value, per Hop-by-Hop header."
void test_a_report_from_no_address_goes_again(void)
{
    for (unsigned older = 0u; older < 2u; older++)
    {
        setUp();
        Mld6Io *const ml = listener_up();
        IDEMIP_NETIF_IO(netif_mem)->addr6_args = (NetifAddr6Args){.addr = g_ll[0], .index = 0u};
        NetifAddr6.remove(netif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
        ml->query_args = (Mld6QueryArgs){.max_resp_ms = 1000u, .now_ms = NOW, .netif = 0u, .general = EMBED_TRUE};
        const embed_u8 type = (older != 0u) ? IDEMIP_ICMP6_MLD_REPORT : IDEMIP_ICMP6_MLD2_REPORT;
        const embed_u8 *const to = (older != 0u) ? g_group : g_mld_routers;
        const embed_u16 len = (older != 0u) ? 24u : 28u;
        if (older != 0u)
        {
            Mld6.query_in(mld_mem);
        }
        // The other address of the interface is a global one, which no MLD message can have.
        Mld6.join(mld_mem);
        (void)expect_mld(0u, 0u, g_unspecified, to, type, len);
        const unsigned rounds = (older != 0u) ? 2u : IDEMIP_MLD6_ROBUSTNESS;
        for (unsigned i = 1u; i < rounds + 2u; i++)
        {
            mld_tick(NOW + (i * IDEMIP_MLD6_UNSOLICITED_MS));
        }
        TEST_ASSERT_EQUAL_UINT(rounds, g_logged);
        const embed_u32 before = NOW + ((rounds + 1u) * IDEMIP_MLD6_UNSOLICITED_MS);
        TEST_ASSERT_NOT_EQUAL_UINT32(0u, mld_wait(before));
        add_addr(0u, g_ll[0], IDEMIP_NETIF_ADDR6_PREFERRED);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, mld_wait(before), "the address is there, and no timer says so");
        for (unsigned i = 0u; i < IDEMIP_MLD6_ROBUSTNESS + 2u; i++)
        {
            mld_tick(NOW + 60000u + (i * IDEMIP_MLD6_UNSOLICITED_MS));
        }
        TEST_ASSERT_EQUAL_UINT(rounds + ((older != 0u) ? 1u : IDEMIP_MLD6_ROBUSTNESS), g_logged);
        (void)expect_mld(rounds, 0u, g_ll[0], to, type, len);
    }
}

// An interface that is down has no router to tell. When it comes up, its groups go out as from a new address. A table
// with no send path leaves each message to the caller.
void test_a_report_with_no_path_ends(void)
{
    Mld6Io *const ml = listener_up();
    set_flags(0u, 0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    Mld6.join(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    mld_tick(NOW + IDEMIP_MLD6_UNSOLICITED_MS);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    set_flags(0u, (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP, 0u);
    mld_tick(NOW + 60000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    (void)expect_mld(0u, 0u, g_ll[0], g_mld_routers, IDEMIP_ICMP6_MLD2_REPORT, 28u);
    ml->bind_args.output = EMBED_NULL;
    Mld6.bind(mld_mem);
    Mld6.leave(mld_mem);
    TEST_ASSERT_TRUE(ml->owe.v2);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    Mld6.bind(EMBED_NULL);
    mmgr_buf_zero(mld_mem, IDEMIP_MLD6_BORROW);
    Mld6.bind(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, ml->status);
}

// Each try has a checksum of its own, for the source of that try (RFC 4443 sec 2.3).
void test_a_report_has_its_checksum_after_each_wait(void)
{
    for (unsigned waits = 1u; waits <= 2u; waits++)
    {
        setUp();
        (void)listener_up();
        learn(0u, g_peer, g_peer_mac);
        g_room[0] = 0u;
        for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 40u));
        }
        Mld6.join(mld_mem);
        for (unsigned i = 1u; i < waits; i++)
        {
            mld_tick(NOW);
        }
        g_room[0] = 100u;
        (void)run_ticks(NOW);
        mld_tick(NOW);
        TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
        (void)expect_mld(IDEMIP_OUTPUT_DATAGRAMS, 0u, g_ll[0], g_mld_routers, IDEMIP_ICMP6_MLD2_REPORT, 28u);
    }
}

// A bind with no send path ends the message that waits, so neither a change nor a timer waits for it.
void test_a_bind_ends_the_message_that_waits(void)
{
    Mld6Io *const ml = listener_up();
    learn(0u, g_peer, g_peer_mac);
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 40u));
    }
    Mld6.join(mld_mem);
    Mld6.leave(mld_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, ml->status, "the Report of the join waits");
    ml->bind_args.output = EMBED_NULL;
    Mld6.bind(mld_mem);
    Mld6.leave(mld_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    TEST_ASSERT_TRUE(ml->owe.v2);
    // The caller did not write that Report, and the send path of the next bind does not have it.
    (void)listener_up();
    g_room[0] = 100u;
    (void)run_ticks(NOW);
    mld_tick(NOW);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS, g_logged);
}

// What a call reported before the bind is the caller's, and no tick sends it.
void test_a_bind_takes_no_message_from_before_it(void)
{
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld_mem);
    ml->group_args = (Mld6GroupArgs){.group = g_group, .now_ms = NOW, .netif = 0u};
    ml->query_args = (Mld6QueryArgs){.max_resp_ms = 1000u, .now_ms = NOW, .netif = 0u, .general = EMBED_TRUE};
    Mld6.query_in(mld_mem);
    Mld6.join(mld_mem);
    Mld6.leave(mld_mem);
    TEST_ASSERT_TRUE(ml->owe.done);
    (void)listener_up();
    mld_tick(NOW);
    expect_nothing_owed();
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// RFC 4293 sec 5 has icmpStatsOutMsgs count the messages "that the entity attempted to send", those of the caller too.
void test_a_message_of_the_caller_counts(void)
{
    OutputSend6Args args = packet(g_peer, 20u);
    args.proto = IDEMIP_IP6_NH_ICMPV6;
    learn(0u, g_peer, g_peer_mac);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));
    args.dst = g_far;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, send(&args), "no router is there");
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));
    args.payload_len = 0u;
    (void)send(&args);
    args = packet(g_peer, 20u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    args.proto = IDEMIP_IP6_NH_ICMPV6;
    args.payload = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS), "none of the three is a message of ICMPv6");
    // One that comes again after a BUSY is one message.
    g_room[0] = 0u;
    args.payload = g_payload;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    }
    args.dst = g_peer;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, send(&args));
    TEST_ASSERT_EQUAL_UINT32(2u + IDEMIP_OUTPUT_DATAGRAMS, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS));
}

// The caller does the send and the ticks, and nothing else.
void test_a_tick_resolves_and_sends(void)
{
    const DispatchIo *const di = receiver_up();
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 20u));
    embed_u8 echo[12] = {IDEMIP_ICMP6_ECHO_REQUEST, 0u, 0u, 0u, 0x12u, 0x34u, 0u, 1u, 0xA5u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = echo + 2,
               .val = idemip_icmp6_cksum_compute(echo, EMBED_SIZEOF(echo), g_ll[0], g_all_nodes),
               .width = MMGR_ENDIAN_16);
    OutputSend6Args args = packet(g_all_nodes, EMBED_SIZEOF(echo));
    args.payload = echo;
    args.proto = IDEMIP_IP6_NH_ICMPV6;
    args.src = g_ll[0];
    args.netif = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    // One to an address of this host comes in by the loopback interface.
    embed_u8 to_self[12] = {IDEMIP_ICMP6_ECHO_REQUEST, 0u, 0u, 0u, 0x12u, 0x35u, 0u, 1u, 0xA6u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = to_self + 2,
               .val = idemip_icmp6_cksum_compute(to_self, EMBED_SIZEOF(to_self), g_own[1], g_own[1]),
               .width = MMGR_ENDIAN_16);
    args = packet(g_own[1], EMBED_SIZEOF(to_self));
    args.payload = to_self;
    args.proto = IDEMIP_IP6_NH_ICMPV6;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    unsigned looped_frames = 0u;
    for (embed_u32 second = 0u; second <= IDEMIP_ND6_MAX_MULTICAST_SOLICIT; second++)
    {
        ti->open_args = (TickOpenArgs){.now_ms = NOW + (second * IDEMIP_ND6_RETRANS_TIMER_MS), .rand = 7u};
        Tick.open(tick_mem);
        while (phase_step(tick_mem, Tick.drain))
        {
            looped_frames++;
            TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, di->drop);
            TEST_ASSERT_EQUAL_HEX32(0u, di->act & IDEMIP_DISPATCH_ACT_SEND);
        }
        while (phase_step(tick_mem, Tick.service))
        {
            // The head of the loop has each step.
        }
        while (phase_step(tick_mem, Tick.flush))
        {
            // The head of the loop has each step.
        }
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(4u, looped_frames, "a group copy, a packet to this host, and their replies");
    TEST_ASSERT_EQUAL_UINT(1u + IDEMIP_ND6_MAX_MULTICAST_SOLICIT, g_logged);
    for (unsigned i = 0u; i < IDEMIP_ND6_MAX_MULTICAST_SOLICIT; i++)
    {
        solicitation(1u + i, 0u, EMBED_NULL, g_own[0], g_peer);
    }
    unreachable(looped(), g_own[0], g_peer, 60u);
    // A probe of a neighbor goes to its hardware address (RFC 4861 sec 7.3.3).
    g_logged = 0u;
    nd(0u)->neighbor_args = (Nd6NeighborArgs){.addr = g_peer, .lladdr = g_peer_mac, .state = IDEMIP_ND6_PROBE};
    Nd6Cache.neighbor_set(nd_mem[0]);
    ti->open_args.now_ms = NOW + 60000u;
    Tick.open(tick_mem);
    while (phase_step(tick_mem, Tick.drain))
    {
        // The head of the loop has each step.
    }
    Tick.service(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_UNIT_ND6, ti->unit);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    solicitation(0u, 0u, g_peer_mac, g_ll[0], g_peer);
    // With no send path, the step still says that a solicitation is due.
    ti->bind_args.output = EMBED_NULL;
    Tick.bind(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    ti->open_args.now_ms += IDEMIP_ND6_RETRANS_TIMER_MS;
    Tick.open(tick_mem);
    while (phase_step(tick_mem, Tick.drain))
    {
        // The head of the loop has each step.
    }
    Tick.service(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_UNIT_ND6, ti->unit);
    TEST_ASSERT_TRUE(nd(0u)->solicit);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
}

// A row serves one version and then the other, and the rings have one order for both. The two neighbors have the same
// first octets, and each one has a row of its own.
void test_the_two_versions_have_the_rows_in_common(void)
{
#if IDEMIP_ENABLE_IPV4
    static const Addr6 like4 = G6(0u, 0u);
    IDEMIP_NETIF_IO(netif_mem)->addr4_args =
        (NetifAddr4Args){.addr = 0x20010D01u, .netmask = 0xFFFFFF00u, .gw = 0u, .index = 0u};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    for (unsigned i = 0u; i < 4u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(like4, 1400u));
        io()->send4_args = (OutputSend4Args){
            .payload = g_payload, .dst = 0x20010DB8u, .payload_len = 1400u, .proto = 200u, .netif = ANY};
        Output.send4(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP4_OUT_DISCARDS));
    learn(0u, like4, g_peer_mac);
    IDEMIP_ARP_IO(arp_mem)->now_ms = NOW;
    IDEMIP_ARP_IO(arp_mem)->add_args =
        (ArpAddArgs){.spa = 0x20010DB8u, .sha = g_peer_mac, .pro = (embed_u16)IDEMIP_ETHERTYPE_IPV4, .netif = 0u};
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(arp_mem)->status);
    TEST_ASSERT_EQUAL_UINT(2u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    (void)sent(0u, 0u, g_peer_mac);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV4, idemip_eth_type(g_log[1]));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_TRANSMITS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_OUT_TRANSMITS));
#endif
}

// --- a packet that goes at once ----------------------------------------------

// The sender keeps its message itself, so a packet that finds no room in the ring takes no row. One to a neighbor whose
// hardware address is not known waits for it, as each other packet does (RFC 4861 sec 7.2.2).
void test_a_packet_that_goes_at_once_takes_no_row(void)
{
    static const embed_u8 unknown[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, [15] = 0xEEu};
    learn(0u, g_peer, g_peer_mac);
    OutputSend6Args args = packet(g_peer, 100u);
    args.at_once = EMBED_TRUE;
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS + 1u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, send(&args));
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS), "one packet has more than one request");
    g_room[0] = 100u;
    TEST_ASSERT_EQUAL_UINT(0u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));
    // Each row is free for a packet that waits.
    g_room[0] = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_to(g_peer, 8u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, send_to(g_peer, 8u));
    g_room[0] = 100u;
    (void)run_ticks(NOW);
    g_logged = 0u;
    args.dst = unknown;
    args.netif = 0u;
    args.neighbor = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    learn(0u, unknown, g_peer_mac);
    (void)run_ticks(NOW);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(unknown, idemip_ip6_dst(sent(g_logged - 1u, 0u, g_peer_mac)), IDEMIP_IP6_ADDR_LEN);
}

// Such a packet is one frame, so one that the link has to divide is an error.
//
// RFC 8504 sec 5.4: "nodes MUST NOT employ IPv6 fragmentation for sending any of the following Neighbor Discovery and
// SEcure Neighbor Discovery messages: Neighbor Solicitation, Neighbor Advertisement, Router Solicitation, Router
// Advertisement, Redirect, or Certification Path Solicitation."
//
// RFC 6980 sec 5: "Nodes MUST NOT employ IPv6 fragmentation for sending any of the following Neighbor Discovery and
// SEcure Neighbor Discovery messages"
void test_a_packet_that_goes_at_once_has_no_fragments(void)
{
    learn(0u, g_peer, g_peer_mac);
    nd(0u)->params_args = (Nd6ParamsArgs){.link_mtu = 1280u};
    Nd6.params_set(nd_mem[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd(0u)->status);
    OutputSend6Args args = packet(g_peer, 1300u);
    args.at_once = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    args.payload_len = 1240u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
}

// RFC 4861 sec 7.1.1: a hop limit of 255 proves that its sender is on the link, whatever its prefix is. The sender of
// such an answer says so, and the packet needs no route.
void test_a_packet_to_a_neighbor_needs_no_route(void)
{
    static const embed_u8 away[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0x77, [15] = 9u};
    learn(0u, away, g_peer_mac);
    OutputSend6Args args = packet(away, 8u);
    args.netif = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, send(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_NO_ROUTE, io()->error);
    args.neighbor = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send(&args));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(away, idemip_ip6_dst(sent(0u, 0u, g_peer_mac)), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(away, io()->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
}

// --- the packets of another host ---------------------------------------------

#if IDEMIP_ENABLE_FORWARD

static embed_u8 g_hdr[IDEMIP_IPV6_HDR_LEN];
static const Addr6 g_stranger = G6(0u, 0x33u);

// A packet from a host of link 0 to @p dst, whose next hop is on link 1, with @p len octets behind its header.
static OutputForwardArgs passing(const embed_u8 *dst, const embed_u8 *hop, embed_u16 len)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr, .val = 0x60012345u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 4, .val = len, .width = MMGR_ENDIAN_16);
    g_hdr[6] = NONE;
    g_hdr[7] = 17u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_hdr + 8, .src = g_stranger, .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_hdr + 24, .src = dst, .bytes = IDEMIP_IP6_ADDR_LEN);
    return (OutputForwardArgs){.hdr = g_hdr,
                               .payload = g_payload,
                               .next_hop = hop,
                               .hdr_len = IDEMIP_IPV6_HDR_LEN,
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

// RFC 8200 sec 3 has a node that forwards change the Hop Limit alone, and the caller did. sec 4.5 has a packet divided
// by its source alone.
void test_a_packet_of_another_host_goes_out_as_it_is(void)
{
#if IDEMIP_ENABLE_FORWARD
    learn(1u, g_router[1], g_router_mac);
    OutputForwardArgs args = passing(g_far, g_router[1], 60u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = sent(0u, 1u, g_router_mac);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_hdr, ip, EMBED_SIZEOF(g_hdr));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, ip + EMBED_SIZEOF(g_hdr), 60u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_FORW_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_OUT_REQUESTS));

    args = passing(g_far, g_router[1], 1400u);
    args.mtu = 1280u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OUTPUT_ERR_TOO_BIG, io()->error);
    args = passing(g_far, g_router[1], 60u);
    args.payload_len = 59u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&args));
    args = passing(g_far, g_router[1], 60u);
    args.hdr_len = 48u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&args));
    args = passing(g_far, g_router[1], 60u);
    args.mtu = 1279u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pass_on(&args));
    args = passing(g_far, g_router[1], 60u);
    args.cast = IDEMIP_PATH_BROADCAST;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pass_on(&args), "IPv6 has no broadcast");
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 4861 sec 7.2.2: with no answer, the sender "MUST return ICMP destination unreachable indications with code 3
// (Address Unreachable) for each packet queued awaiting address resolution." The source is another host, so the packet
// comes back for the message, and the loopback interface has none.
void test_a_packet_of_another_host_with_no_answer_comes_back(void)
{
#if IDEMIP_ENABLE_FORWARD
    const OutputForwardArgs args = passing(g_peer1, g_peer1, 60u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pass_on(&args));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, state_of(1u, g_peer1));
    forget(1u, g_peer1);
    TEST_ASSERT_EQUAL_UINT(1u, run_ticks(NOW));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_LOOPIF_IO(loopif_mem)->held, "this node is not the source");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_OUT_DISCARDS));
#if IDEMIP_ENABLE_ICMP_ERRORS
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8(0u, io()->path.netif);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 60u, io()->back.len);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_ETHERTYPE_IPV6, idemip_eth_type(io()->back.frame));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_hdr, io()->back.frame + IDEMIP_ETH_HDR_LEN, EMBED_SIZEOF(g_hdr));
#endif
    Output.undelivered(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}
