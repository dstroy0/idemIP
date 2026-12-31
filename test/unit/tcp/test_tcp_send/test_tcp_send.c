// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The TCP segments that this host sends by itself, from a segment that arrives to the frame of the ring. The engine of
// the ring keeps a copy of every frame that it gets.

#include "src/arp/arp.h"
#include "src/arp/arp_table.h"
#include "src/core/dispatch.h"
#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/core/tick.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/vlan.h"
#include "src/ip/flow6.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ip4_source_route.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv6.h"
#include "src/ip/pseudo.h"
#include "src/nd/nd6.h"
#include "src/netif/dma.h"
#include "src/netif/netif.h"
#include "src/raw/raw_pcb.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_ao.h"
#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_isn.h"
#include "src/tcp/tcp_out.h"
#include "src/tcp/tcp_pcb.h"

#include "src/arp/arp_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include "support/phase_step.h"
#include "support/wire_audit.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_TCP_OUT_BORROW + 16))
static embed_u8 *work;
static embed_u8 *peer_mem; // the builder of the segments that arrive
static embed_u8 *output_mem;
static embed_u8 *stats_mem;
static embed_u8 *netif_mem;
static embed_u8 *arp_mem;
static embed_u8 *ip4_addr_mem;
static embed_u8 *ip6_addr_mem;
static embed_u8 *select_mem;
static embed_u8 *flow_mem;
static embed_u8 *nd_mem;
static embed_u8 *dma_mem;
static embed_u8 *phy_mem;
static embed_u8 *dispatch_mem;
static embed_u8 *tick_mem;
static embed_u8 *raw_mem;
static embed_u8 *vlan_mem;
static embed_u8 *pcb_mem;
static embed_u8 *in_mem;
static embed_u8 *isn_mem;
#if IDEMIP_ENABLE_IP4_IDENT
static embed_u8 *ident4_mem;
#endif
#if IDEMIP_ENABLE_IP6_IDENT
static embed_u8 *ident6_mem;
#endif
#if IDEMIP_ENABLE_TCP_AO
static embed_u8 *ao_mem;
static embed_u8 *ao_peer_mem;
#endif

ParsMemoriaeInternae(rx_bufs, IDEMIP_RX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(tx_bufs, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);

#define NOW 5000u
#define LOCAL_PORT 5001u
#define PEER_PORT 40000u
#define ISS 1000u
#define IRS 7000u
#define WINDOW 0x20000u
#define SCALE 3u

// RFC 5737 and RFC 3849 have the networks for documentation.
static const embed_u8 g_local4[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 1u};
static const embed_u8 g_peer4[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 9u};
static const embed_u8 g_local6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 1u};
static const embed_u8 g_peer6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 9u};
static const embed_u8 g_ll[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, [15] = 1u};
static const embed_u8 g_peer_ll[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, [15] = 9u};
static const embed_u8 g_mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 0x01};
static const embed_u8 g_peer_mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 0x09};
static const embed_u8 g_data[64] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
static embed_u8 g_in[IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_scratch[IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_ver; // the IP version of the case
// The local port that each frame must have. A case whose connection draws its port changes it.
static embed_u16 g_local_port;
static embed_u32 g_now;
static embed_u8 g_netif;  // the interface that the next frame comes on
static embed_u16 g_desc;  // the descriptor of the next frame
static embed_u8 g_events; // what the ticks of the case told the application
static embed_u16 g_event_pcb;

// --- the engine ----------------------------------------------------------------

#define LOG_FRAMES 16u
static embed_u8 g_log[LOG_FRAMES][IDEMIP_ETH_FRAME_MAX];
static embed_bool g_log_probe[LOG_FRAMES]; // the send path had the frame as a probe
static embed_word g_log_len[LOG_FRAMES];
static unsigned g_logged;
static unsigned g_room;
static unsigned g_claims;
static embed_u8 *g_claimed;

static embed_u8 *tx_claim(embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_room == 0u)
    {
        return EMBED_NULL;
    }
    g_room--;
    g_claimed =
        mmgr_pars_storage_tx_bufs + ((embed_word)(g_claims & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
    g_claims++;
    return g_claimed;
}
static embed_bool tx_commit(embed_word len)
{
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(LOG_FRAMES, g_logged, "the log of the engine is full");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_log[g_logged], .src = g_claimed, .bytes = len);
    g_log_probe[g_logged] =
        (g_ver == 4u) ? IDEMIP_OUTPUT_IO(output_mem)->send4_args.probe : IDEMIP_OUTPUT_IO(output_mem)->send6_args.probe;
    g_log_len[g_logged] = len;
    g_logged++;
    return EMBED_TRUE;
}
static IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static const embed_u8 *fake_mac(void)
{
    return g_mac;
}
static embed_word no_rx_claim(const embed_u8 **frame)
{
    (void)frame;
    return 0u;
}
static void fake_rx_open(void)
{
    // No frame is here, so a pass needs no bound.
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
static const IdemIpPhyDriver g_drv = {.link = fake_link,
                                      .mac = fake_mac,
                                      .rx_claim = no_rx_claim,
                                      .rx_open = fake_rx_open,
                                      .rx_release = fake_rx_release,
                                      .tx_claim = tx_claim,
                                      .tx_commit = tx_commit,
                                      .cache_invalidate = fake_cache,
                                      .cache_clean = fake_cache,
                                      .mdio_read = fake_mdio_read,
                                      .mdio_write = fake_mdio_write};

// --- the host --------------------------------------------------------------------

static TcpOutIo *io(void)
{
    return IDEMIP_TCP_OUT_IO(work);
}
static TcpPcbIo *table(void)
{
    return IDEMIP_TCP_PCB_IO(pcb_mem);
}
static DispatchIo *dispatch(void)
{
    return IDEMIP_DISPATCH_IO(dispatch_mem);
}
static const embed_u8 *local(void)
{
    return (g_ver == 4u) ? g_local4 : g_local6;
}
static const embed_u8 *remote(void)
{
    return (g_ver == 4u) ? g_peer4 : g_peer6;
}

static embed_u32 ctr(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

static void add_addr6(const embed_u8 *addr)
{
    IDEMIP_NETIF_IO(netif_mem)->addr6_args = (NetifAddr6Args){.addr = addr,
                                                              .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                                              .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                                              .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                                              .index = 0u};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

static void learn(void)
{
    static const embed_u8 *const neighbors[2] = {g_peer6, g_peer_ll};
    IDEMIP_ARP_IO(arp_mem)->now_ms = NOW;
    IDEMIP_ARP_IO(arp_mem)->add_args =
        // Explicit cast narrows the read to its width.
        (ArpAddArgs){.spa =
                         (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32),
                     .sha = g_peer_mac,
                     .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4};
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(arp_mem)->status);
    for (unsigned i = 0u; i < 2u; i++)
    {
        Nd6Io *const nd = IDEMIP_ND6_IO(nd_mem);
        nd->neighbor_args = (Nd6NeighborArgs){.addr = neighbors[i],
                                              .lladdr = g_peer_mac,
                                              .state = IDEMIP_ND6_REACHABLE,
                                              .solicited = EMBED_TRUE,
                                              .override = EMBED_TRUE};
        Nd6Cache.neighbor_set(nd_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    }
}

static void ip_up(void)
{
    static const embed_u8 key[64] = {1u, 2u, 3u};
    idemip_test_borrow(&arp_mem, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&ip6_addr_mem, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&select_mem, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&flow_mem, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&nd_mem, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&dma_mem, IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&output_mem, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    ArpTable.clear(arp_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip6Addr.clear(ip6_addr_mem);
    Ip6Select.clear(select_mem);
    Flow6.clear(flow_mem);
    IDEMIP_FLOW6_IO(flow_mem)->seed_args.key = key;
    Flow6.seed(flow_mem);
    Nd6.clear(nd_mem);
    Output.clear(output_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    out->bind_args = (OutputBindArgs){.stats = stats_mem,
                                      .netif = netif_mem,
                                      .arp = arp_mem,
                                      .ip4_addr = ip4_addr_mem,
                                      .ip6_select = select_mem,
                                      .flow6 = flow_mem};
#if IDEMIP_ENABLE_IP4_IDENT
    idemip_test_borrow(&ident4_mem, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(ident4_mem)->key = key;
    Ip4Ident.clear(ident4_mem);
    out->bind_args.ip4_ident = ident4_mem;
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    idemip_test_borrow(&ident6_mem, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
    Ip6Ident.clear(ident6_mem);
    IDEMIP_IP6_IDENT_IO(ident6_mem)->key = key;
    Ip6Ident.seed(ident6_mem);
    out->bind_args.ip6_ident = ident6_mem;
#endif
    Output.bind(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);

    Dma.clear(dma_mem);
    IDEMIP_DMA_IO(dma_mem)->bind_args =
        (DmaBindArgs){.drv = &g_drv, .rx_base = mmgr_pars_storage_rx_bufs, .tx_base = mmgr_pars_storage_tx_bufs};
    Dma.bind(dma_mem);
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac, .mtu = 1500u, .index = 0u};
    Netif.bind(netif_mem);
    nf->if_args.index = 0u;
    nf->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    nf->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    // Explicit cast narrows the read to its width.
    nf->addr4_args = (NetifAddr4Args){
        .addr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_local4, .width = MMGR_ENDIAN_32),
        .netmask = 0xFFFFFF00u,
        .index = 0u};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    add_addr6(g_ll);
    add_addr6(g_local6);
    IDEMIP_ND6_IO(nd_mem)->prefix_args = (Nd6PrefixArgs){
        .prefix = g_local6, .lifetime_s = IDEMIP_ND6_LIFETIME_INFINITE, .prefix_len = 64u, .on_link = EMBED_TRUE};
    Nd6.prefix_set(nd_mem);
    out->if_args = (OutputIfArgs){.dma = dma_mem, .nd6 = nd_mem, .index = 0u};
    Output.if_bind(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    out->now_ms = NOW;
}

static void tcp_up(void)
{
    static const embed_u8 secret[IDEMIP_TCP_ISN_SECRET_BYTES] = {9u, 8u, 7u};
    idemip_test_borrow(&pcb_mem, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&in_mem, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&isn_mem, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    idemip_test_borrow(&peer_mem, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    TcpPcb.clear(pcb_mem);
    TcpIn.clear(in_mem);
    TcpIsn.reset(isn_mem);
    IDEMIP_TCP_ISN_IO(isn_mem)->seed_args = (TcpIsnSeedArgs){.key = secret, .key_len = EMBED_SIZEOF(secret)};
    TcpIsn.seed(isn_mem);
    TcpOut.clear(peer_mem);
    TcpOut.clear(work);
    io()->bind_args = (TcpOutBindArgs){
        .stats = stats_mem, .netif = netif_mem, .output = output_mem, .tcp_pcb = pcb_mem, .tcp_isn = isn_mem};
#if IDEMIP_ENABLE_TCP_AO
    idemip_test_borrow(&ao_mem, IDEMIP_TCP_AO_BORROW, idemip_owner_tcp_ao);
    idemip_test_borrow(&ao_peer_mem, IDEMIP_TCP_AO_BORROW, idemip_owner_tcp_ao);
    TcpAo.clear(ao_mem);
    TcpAo.clear(ao_peer_mem);
    io()->bind_args.tcp_ao = ao_mem;
#endif
    TcpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

static void dispatch_up(void)
{
    idemip_test_borrow(&raw_mem, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    idemip_test_borrow(&dispatch_mem, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&tick_mem, IDEMIP_TICK_BORROW, idemip_owner_tick);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    Vlan.clear(vlan_mem);
    RawPcb.clear(raw_mem);
    Dispatch.clear(dispatch_mem);
    dispatch()->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                               .netif = netif_mem,
                                               .arp = arp_mem,
                                               .ip4_addr = ip4_addr_mem,
                                               .ip6_addr = ip6_addr_mem,
                                               .raw_pcb = raw_mem,
                                               .vlan = vlan_mem,
                                               .output = output_mem,
                                               .tcp.pcb = pcb_mem,
                                               .tcp.in = in_mem,
                                               .tcp.isn = isn_mem,
                                               .tcp.out = work};
#if IDEMIP_ENABLE_TCP_AO
    dispatch()->bind_args.tcp.ao = ao_mem;
#endif
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dispatch()->status);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u, .dma = dma_mem};
    Dispatch.if_bind(dispatch_mem);
    Tick.clear(tick_mem);
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    ti->bind_args = (TickBindArgs){
        .dispatch = dispatch_mem, .stats = stats_mem, .output = output_mem, .tcp_out = work, .netif = netif_mem};
    Tick.bind(tick_mem);
    ti->if_args =
        (TickIfArgs){.dma = dma_mem, .nd6 = nd_mem, .out = g_scratch, .out_cap = EMBED_SIZEOF(g_scratch), .index = 0u};
    Tick.if_bind(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

void setUp(void)
{
    g_local_port = LOCAL_PORT;
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_tcp_out);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = CANARY, .bytes = WORK_BYTES);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    Stats.clear(stats_mem);
    Netif.clear(netif_mem);
    g_logged = 0u;
    g_claims = 0u;
    g_room = 100u;
    g_ver = 4u;
    g_now = NOW;
    g_desc = IDEMIP_DISPATCH_DESC_NONE;
    g_netif = 0u;
    g_events = 0u;
    g_event_pcb = IDEMIP_TCP_PCB_NONE;
    ip_up();
    tcp_up();
    dispatch_up();
    learn();
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_TCP_OUT_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_TCP_OUT_BORROW");
    }
}

// --- the segments that arrive -------------------------------------------------------

// The segment of @p args in a frame from the peer. The addresses, the ports and the buffer are the usual ones.
static void receive_with(TcpOutBuildArgs args, embed_u8 tos)
{
    const embed_word header = (g_ver == 4u) ? IDEMIP_IPV4_HDR_LEN : IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const ip = g_in + IDEMIP_ETH_HDR_LEN;
    args.buf = ip + header;
    args.cap = (embed_u16)(EMBED_SIZEOF(g_in) - IDEMIP_ETH_HDR_LEN - header);
    args.local_ip = (args.local_ip == EMBED_NULL) ? remote() : args.local_ip;
    args.remote_ip = (args.remote_ip == EMBED_NULL) ? local() : args.remote_ip;
    args.local_port = PEER_PORT;
    args.remote_port = LOCAL_PORT;
    args.ip_version = g_ver;
    args.data = (args.len != 0u) ? g_data : EMBED_NULL;
    IDEMIP_TCP_OUT_IO(peer_mem)->build_args = args;
    TcpOut.build(peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_OUT_IO(peer_mem)->status);
    const embed_u16 len = IDEMIP_TCP_OUT_IO(peer_mem)->res.built;
    if (g_ver == 4u)
    {
        // Explicit cast narrows the read to its width.
        const IdemIpIp4Fields h = {
            .src = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = args.local_ip, .width = MMGR_ENDIAN_32),
            .dst =
                (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = args.remote_ip, .width = MMGR_ENDIAN_32),
            .total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len),
            .ttl = 64u,
            .proto = IDEMIP_IP4_PROTO_TCP,
            .tos = tos};
        idemip_eth_build(g_in, g_mac, g_peer_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        idemip_ip4_build(ip, &h);
    }
    else
    {
        const IdemIpIp6BuildArgs h = {.src = args.local_ip,
                                      .dst = args.remote_ip,
                                      .payload_len = len,
                                      .next_hdr = IDEMIP_IP6_NH_TCP,
                                      .hop_limit = 64u,
                                      .traffic_class = tos};
        idemip_eth_build(g_in, g_mac, g_peer_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        idemip_ip6_build(ip, &h);
    }
    dispatch()->input_args = (DispatchInputArgs){.frame = g_in,
                                                 .len = (embed_u16)(IDEMIP_ETH_HDR_LEN + header + len),
                                                 .out = g_scratch,
                                                 .out_cap = EMBED_SIZEOF(g_scratch),
                                                 .now_ms = g_now,
                                                 .desc = g_desc,
                                                 .netif = g_netif};
    Dispatch.input(dispatch_mem);
}

static void receive(embed_u32 seq, embed_u32 ack, embed_u16 flags, embed_u16 len)
{
    receive_with((TcpOutBuildArgs){.seq = seq, .ack = ack, .flags = flags, .len = len, .wnd = 0x4000u}, 0u);
}

// The reset of a segment with no connection.
static void reply_args_of_a_reset(void)
{
    io()->reply_args = (TcpOutReplyArgs){.pcb = IDEMIP_TCP_PCB_NONE,
                                         .local_ip = local(),
                                         .remote_ip = remote(),
                                         .ip_version = g_ver,
                                         .flags = IDEMIP_TCP_RST,
                                         .now_ms = g_now};
}

// A connection in @p state with the peer, with nothing in flight.
static embed_u16 connection(embed_u16 ctl_flags)
{
    static const IdemIpTcpState steps[] = {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED};
    TcpPcbIo *const tp = table();
    tp->open_args.ip_version = g_ver;
    TcpPcb.open(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const embed_u16 pcb = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.ip = local(), .port = LOCAL_PORT, .index = pcb};
    TcpPcb.bind(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->addr.connect = (TcpPcbAddrArgs){.ip = remote(), .port = PEER_PORT, .index = pcb};
    TcpPcb.connect(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->pcb_args.index = pcb;
    TcpPcb.load(pcb_mem);
    tp->vars = (IdemIpTcpVars){.snd_una = ISS + 1u,
                               .snd_nxt = ISS + 1u,
                               .snd_wnd = 0x4000u,
                               .snd_up = ISS,
                               .snd_wl1 = IRS + 1u,
                               .snd_wl2 = ISS + 1u,
                               .iss = ISS,
                               .rcv_nxt = IRS + 1u,
                               .rcv_wnd = WINDOW,
                               .rcv_up = IRS + 1u,
                               .irs = IRS};
    tp->ctl.flags = ctl_flags;
    tp->ctl.rcv_scale = SCALE;
    tp->ctl.delack_ms = 0u; // each segment gets its ACK at the end of its batch
    tp->ctl.max_snd_wnd = 0x4000u;
    tp->ctl.last_ack_sent = IRS + 1u;
    tp->ctl.ts_recent_ms = NOW;
    for (unsigned i = 0u; i < EMBED_SIZEOF(steps) / EMBED_SIZEOF(steps[0]); i++)
    {
        tp->state = steps[i];
        TcpPcb.store(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    }
    return pcb;
}

static const TcpPcbCtl *loaded(embed_u16 pcb)
{
    table()->pcb_args.index = pcb;
    TcpPcb.load(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    return &table()->ctl;
}

static void flush(void)
{
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = 7u};
    Tick.open(tick_mem);
    while (phase_step(tick_mem, Tick.drain))
    {
        // The head of the loop has each step.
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

// --- the segments that go out ---------------------------------------------------------

/** @brief One segment in the log, with its addresses, its ports and its checksum tested. */
typedef struct
{
    const embed_u8 *ip;
    const embed_u8 *seg;
    embed_u16 len;
    embed_u16 flags;
    embed_u16 hdr_len;
} Sent;

static Sent sent_between(unsigned index, const embed_u8 *src, const embed_u8 *dst)
{
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(g_logged, index, "no such frame went out");
    const embed_u8 *const ip = g_log[index] + IDEMIP_ETH_HDR_LEN;
    Sent out = {.ip = ip};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer_mac, g_log[index], IDEMIP_MAC_LEN);
    if (g_ver == 4u)
    {
        // Explicit cast narrows the read to its width.
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, (embed_word)(g_log_len[index] - IDEMIP_ETH_HDR_LEN)));
        TEST_ASSERT_EQUAL_HEX32(
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = src, .width = MMGR_ENDIAN_32),
            idemip_ip4_src(ip));
        TEST_ASSERT_EQUAL_HEX32(
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = dst, .width = MMGR_ENDIAN_32),
            idemip_ip4_dst(ip));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_TCP, idemip_ip4_proto(ip));
        // RFC 1191 sec 3: a host that does Path MTU Discovery has DF in each datagram that it sends.
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_IP4_FLAG_DF,
                                (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = ip + IDEMIP_IP4_OFF_FLAGS_FRAG, .width = MMGR_ENDIAN_16));
        out.seg = ip + idemip_ip4_hdr_len(ip);
        out.len = (embed_u16)(idemip_ip4_total_len(ip) - idemip_ip4_hdr_len(ip));
    }
    else
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(dst, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_TCP, idemip_ip6_next_hdr(ip));
        out.seg = ip + IDEMIP_IPV6_HDR_LEN;
        out.len = idemip_ip6_payload_len(ip);
    }
    embed_u32 sum = 0u;
    TEST_ASSERT_TRUE(idemip_pseudo_accum(&sum, g_ver, (embed_u8)IDEMIP_TCP_PROTO, src, dst, out.len));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(sum, out.seg, out.len)));
    TEST_ASSERT_EQUAL_UINT16(g_local_port, idemip_tcp_src_port(out.seg));
    TEST_ASSERT_EQUAL_UINT16(PEER_PORT, idemip_tcp_dst_port(out.seg));
    // Explicit cast narrows the read to its width.
    const embed_u16 word = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                 .src = out.seg + IDEMIP_TCP_OFF_OFFS_FLAGS, .width = MMGR_ENDIAN_16);
    out.flags = (embed_u16)(word & 0x01FFu);
    out.hdr_len = (embed_u16)((word >> IDEMIP_TCP_DOFF_SHIFT) << 2);
    return out;
}

static Sent sent(unsigned index)
{
    return sent_between(index, local(), remote());
}

static void expect_fields(const Sent *got, embed_u32 seq, embed_u32 ack, embed_u16 flags)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_HEX16(flags, got->flags);
    TEST_ASSERT_EQUAL_UINT32(seq, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                        .src = got->seg + IDEMIP_TCP_OFF_SEQ, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(ack, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                        .src = got->seg + IDEMIP_TCP_OFF_ACK, .width = MMGR_ENDIAN_32));
}

static void expect_numbers(const Sent *got, embed_u32 seq, embed_u32 ack, embed_u16 flags)
{
    expect_fields(got, seq, ack, flags);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(got->hdr_len, got->len, "a segment with no data has its header alone");
}

// Dispatch has nothing left for the caller to send.
static void expect_nothing_asked(void)
{
    TEST_ASSERT_EQUAL_HEX32(0u, dispatch()->tcp_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_RST));
}

// --- the resets ------------------------------------------------------------------------

// RFC 9293 sec 3.10.7.1: a segment to no connection gets a reset. With no ACK in it, the reset has "<SEQ=0>
// <ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>", and else "<SEQ=SEG.ACK><CTL=RST>".
void test_a_segment_to_no_connection_gets_a_reset(void)
{
    for (g_ver = 4u; g_ver <= 6u; g_ver += 2u)
    {
        // Explicit cast narrows the read to its width.
        g_logged = 0u;
        receive(300u, 0u, IDEMIP_TCP_SYN, 0u);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        Sent got = sent(0u);
        expect_numbers(&got, 0u, 301u, (embed_u16)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK));
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN, got.len);
        TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                           .src = got.seg + IDEMIP_TCP_OFF_WINDOW,
                                                           .width = MMGR_ENDIAN_16));
        expect_nothing_asked();
        receive(300u, 900u, IDEMIP_TCP_ACK, 4u);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        got = sent(1u);
        expect_numbers(&got, 900u, 0u, IDEMIP_TCP_RST);
        expect_nothing_asked();
        // A reset gets no reset.
        receive(300u, 900u, IDEMIP_TCP_RST, 0u);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    }
    TEST_ASSERT_EQUAL_UINT32(4u, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TEST_ASSERT_EQUAL_UINT32(4u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
}

// RFC 4007 sec 6: a link-local peer is on the link that its segment came from, and another link can have the same
// address.
void test_a_reset_to_a_link_local_peer_stays_on_its_link(void)
{
    static embed_u8 *other_nd;
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    idemip_test_borrow(&other_nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    Nd6.clear(other_nd);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac, .mtu = 1500u, .index = 1u};
    Netif.bind(netif_mem);
    nf->if_args.index = 1u;
    nf->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    nf->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    nf->addr6_args = (NetifAddr6Args){.addr = g_ll,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                      .index = 1u};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    out->if_args = (OutputIfArgs){.dma = dma_mem, .nd6 = other_nd, .index = 1u};
    Output.if_bind(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    dispatch()->if_args = (DispatchIfArgs){.index = 1u, .dma = dma_mem};
    Dispatch.if_bind(dispatch_mem);
    IDEMIP_ND6_IO(other_nd)->neighbor_args = (Nd6NeighborArgs){.addr = g_peer_ll,
                                                               .lladdr = g_peer_mac,
                                                               .state = IDEMIP_ND6_REACHABLE,
                                                               .solicited = EMBED_TRUE,
                                                               .override = EMBED_TRUE};
    Nd6Cache.neighbor_set(other_nd);
    g_ver = 6u;
    for (g_netif = 0u; g_netif < 2u; g_netif++)
    {
        receive_with(
            (TcpOutBuildArgs){.local_ip = g_peer_ll, .remote_ip = g_ll, .seq = 5u, .ack = 77u, .flags = IDEMIP_TCP_ACK},
            0u);
        TEST_ASSERT_EQUAL_UINT(g_netif + 1u, g_logged);
        TEST_ASSERT_EQUAL_UINT8(g_netif, out->path.netif);
        const Sent got = sent_between(g_netif, g_ll, g_peer_ll);
        expect_numbers(&got, 77u, 0u, IDEMIP_TCP_RST);
    }
}

// RFC 9293 sec 3.10.7.2: an ACK to a listener gets a reset.
void test_an_ack_to_a_listener_gets_a_reset(void)
{
    table()->listen_args =
        (TcpPcbListenArgs){.ip = g_local4, .port = LOCAL_PORT, .backlog = 1u, .ip_version = 4u, .rcv_wnd = WINDOW};
    TcpPcb.listen(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    receive(300u, 900u, IDEMIP_TCP_ACK, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    expect_numbers(&got, 900u, 0u, IDEMIP_TCP_RST);
    expect_nothing_asked();
}

// The reset does not come again, so a ring with no place loses it, as the link can. It is no segment sent.
void test_a_reset_with_no_place_ends(void)
{
    connection(0u);
    g_room = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_SYN, 0u);
    }
    const embed_u32 before = ctr(IDEMIP_STAT_TCP_OUT_SEGS);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_SYN, 0u);
    expect_nothing_asked();
    TEST_ASSERT_EQUAL_UINT32(before, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
}

// --- the acknowledgments -----------------------------------------------------------------

// RFC 9293 sec 3.10.7.4 MUST-58 and MUST-59: the segments of one batch get one ACK behind the last of them. Its window
// has the shift of RFC 7323 sec 2.3.
//
// RFC 5681 sec 4.2: "A TCP receiver MUST NOT generate more than one ACK for every incoming segment,"
void test_a_batch_gets_one_ack(void)
{
    for (g_ver = 4u; g_ver <= 6u; g_ver += 2u)
    {
        // Explicit cast narrows the read to its width.
        g_logged = 0u;
        const embed_u16 pcb = connection(0u);
        receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
        receive(IRS + 11u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
        TEST_ASSERT_EQUAL_UINT(0u, g_logged);
        flush();
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const Sent got = sent(0u);
        expect_numbers(&got, ISS + 1u, IRS + 31u, IDEMIP_TCP_ACK);
        TEST_ASSERT_EQUAL_UINT16((WINDOW - 30u) >> SCALE, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                                .src = got.seg + IDEMIP_TCP_OFF_WINDOW,
                                                                                .width = MMGR_ENDIAN_16));
        TEST_ASSERT_EQUAL_UINT32(IRS + 31u, loaded(pcb)->last_ack_sent);
        TEST_ASSERT_EQUAL_UINT8(0u, table()->ctl.ack_segs);
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.ack_deadline);
        flush();
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    }
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
}

// A full ring holds the ACK up and does not lose it.
void test_an_ack_waits_for_its_place(void)
{
    (void)connection(0u);
    g_room = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_SYN, 0u); // the challenge ACK of each one takes a place
    }
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
    Dispatch.tcp_ack(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, dispatch()->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_OUTPUT_DATAGRAMS, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
    g_room = 100u;
    flush();
    flush();
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    const Sent got = sent(IDEMIP_OUTPUT_DATAGRAMS);
    expect_numbers(&got, ISS + 1u, IRS + 11u, IDEMIP_TCP_ACK);
}

// A connection whose peer has no path loses the ACK, and one whose TCB closed has none to send.
void test_an_ack_with_no_path_ends(void)
{
    const embed_u16 pcb = connection(0u);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->if_args.index = 0u;
    nf->if_args.set = 0u;
    nf->if_args.clear = (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP;
    Netif.set_flags(netif_mem);
    Dispatch.tcp_ack(dispatch_mem);
    Dispatch.tcp_ack(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, dispatch()->status);
    nf->if_args.set = (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP;
    nf->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    flush();
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    receive(IRS + 11u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
    table()->pcb_args.index = pcb;
    TcpPcb.close(pcb_mem);
    flush();
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}

// The TCB holds what the ACK told when the ACK has gone, and not before.
void test_the_connection_knows_the_ack_that_went(void)
{
    const embed_u16 pcb = connection(0u);
    (void)loaded(pcb);
    table()->ctl.last_ack_sent = IRS;
    table()->ctl.ack_segs = 1u;
    TcpPcb.store(pcb_mem);
    g_room = 0u;
    io()->reply_args =
        (TcpOutReplyArgs){.pcb = pcb, .seq = ISS + 1u, .ack = IRS + 1u, .flags = IDEMIP_TCP_ACK, .now_ms = NOW};
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TcpOut.reply(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
    TEST_ASSERT_EQUAL_UINT32(IRS + 1u, loaded(pcb)->last_ack_sent);
    TEST_ASSERT_EQUAL_UINT8(0u, table()->ctl.ack_segs);
    table()->ctl.last_ack_sent = IRS;
    table()->ctl.ack_segs = 1u;
    TcpPcb.store(pcb_mem);
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_EQUAL_UINT32(IRS, loaded(pcb)->last_ack_sent);
    TEST_ASSERT_EQUAL_UINT8(1u, table()->ctl.ack_segs);
}

// RFC 5961 sec 4.2 has a challenge ACK for a SYN on a synchronized connection. It answers one segment, so it is no part
// of a batch.
void test_a_challenge_goes_at_once(void)
{
    (void)connection(0u);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_SYN, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    expect_numbers(&got, ISS + 1u, IRS + 1u, IDEMIP_TCP_ACK);
    expect_nothing_asked();
}

// RFC 7323 sec 3.2: "Once TSopt has been successfully negotiated, that is both <SYN> and <SYN,ACK> contain TSopt, the
// TSopt MUST be sent in every non-<RST> segment for the duration of the connection". Its clock has the offset of RFC
// 7323 sec 5.4.
//
// RFC 7323 sec 3.2: "the sender MUST echo a recently received TSval sent by the remote TCP in the TSval field of a
// Timestamps option."
// RFC 7323 sec 3.2: "the TSopt MUST be sent in every non-<RST> segment for the duration of the connection,"
// RFC 7323 sec 5.2: "a Timestamps option SHOULD be included in the <RST>."
void test_an_ack_has_the_timestamps(void)
{
    (void)connection((embed_u16)IDEMIP_TCP_CTL_TS_OK);
    const TcpOutBuildArgs data = {.seq = IRS + 1u,
                                  .ack = ISS + 1u,
                                  .flags = IDEMIP_TCP_ACK,
                                  .len = 10u,
                                  .wnd = 0x4000u,
                                  .opts = IDEMIP_TCP_OUT_OPT_TS,
                                  .tsval = 0x1234u};
    receive_with(data, 0u);
    flush();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, got.hdr_len);
    const embed_u8 *const option = got.seg + IDEMIP_TCP_HDR_LEN + 2u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_TS, option[0]);
    embed_u32 offset = 0u;
#if IDEMIP_ENABLE_TCP_TS_OFFSET
    IDEMIP_TCP_ISN_IO(isn_mem)->gen_args = (TcpIsnGenArgs){.local_ip = local(),
                                                           .remote_ip = remote(),
                                                           .local_port = LOCAL_PORT,
                                                           .remote_port = PEER_PORT,
                                                           // Explicit cast narrows the read to its width.
                                                           .ip_version = 4u};
    TcpIsn.ts_offset(isn_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(isn_mem)->status);
    offset = IDEMIP_TCP_ISN_IO(isn_mem)->ts_offset;
#endif
    TEST_ASSERT_EQUAL_UINT32(NOW + offset, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 2,
                                                                 .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(
        0x1234u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 6, .width = MMGR_ENDIAN_32));
}

// The SACK block @p index of a segment whose options start with the SACK option.
static void expect_block(const Sent *got, unsigned index, embed_u32 left, embed_u32 right)
{
    // Explicit cast narrows the read to its width.
    const embed_u8 *const option = got->seg + IDEMIP_TCP_HDR_LEN + 2u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_SACK, option[0]);
    TEST_ASSERT_LESS_THAN_UINT((option[1] - 2u) / 8u, index);
    TEST_ASSERT_EQUAL_UINT32(left, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                         .src = option + 2u + (8u * index), .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(right, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                          .src = option + 6u + (8u * index), .width = MMGR_ENDIAN_32));
}

// RFC 2018 sec 4: "SACK options SHOULD be included in all ACKs which do not ACK the highest sequence number in the data
// receiver's queue." The first block has the segment that came last, and the others follow, the most recent one ahead.
//
// RFC 2018 sec 4: "If the data receiver generates SACK options under any circumstance, it SHOULD generate them under
// all permitted circumstances."
// RFC 2018 sec 4: "If the data receiver has not received a SACK-Permitted option for a given connection, it MUST NOT
// send SACK options on that connection."
// RFC 2018 sec 4: "The receiver SHOULD send an ACK for every valid segment that arrives containing new data"
// RFC 2018 sec 4: "each of these "duplicate" ACKs SHOULD bear a SACK option."
void test_an_ack_has_the_blocks_above_a_hole(void)
{
    if (IDEMIP_TCP_OOSEQ_SEGS < 4u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer segments than the case needs");
    }
    static const struct
    {
        embed_u32 seq;
        embed_u32 left;
        embed_u32 right;
        embed_u8 blocks;
    } steps[] = {{301u, 301u, 311u, 1u}, {501u, 501u, 511u, 2u}, {311u, 301u, 321u, 2u}, {291u, 291u, 321u, 2u}};
    (void)connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u}; // the queue holds a frame of no ring
    Dispatch.if_bind(dispatch_mem);
    for (unsigned i = 0u; i < EMBED_SIZEOF(steps) / EMBED_SIZEOF(steps[0]); i++)
    {
        g_desc = (embed_u16)i;
        receive(IRS + steps[i].seq, ISS + 1u, IDEMIP_TCP_ACK, 10u);
        flush();
        TEST_ASSERT_EQUAL_UINT(i + 1u, g_logged);
        const Sent got = sent(i);
        expect_numbers(&got, ISS + 1u, IRS + 1u, IDEMIP_TCP_ACK);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 4u + (8u * steps[i].blocks), got.hdr_len);
        expect_block(&got, 0u, IRS + steps[i].left, IRS + steps[i].right);
    }
    const Sent last = sent(3u);
    expect_block(&last, 1u, IRS + 501u, IRS + 511u);
    // The hole up to 291 is full now, so RCV.NXT has the first block, and the other one stays.
    g_desc = IDEMIP_DISPATCH_DESC_NONE;
    dispatch()->tcp_args.pcb = 0u;
    for (unsigned at = 1u; at < 291u; at += 58u)
    {
        receive(IRS + at, ISS + 1u, IDEMIP_TCP_ACK, 58u);
    }
    for (Dispatch.tcp_deliver(dispatch_mem); dispatch()->status == IDEMIP_OK; Dispatch.tcp_deliver(dispatch_mem))
    {
        // The head of the loop has each step.
    }
    flush();
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    const Sent after = sent(4u);
    expect_numbers(&after, ISS + 1u, IRS + 321u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, after.hdr_len);
    expect_block(&after, 0u, IRS + 501u, IRS + 511u);
}

// A segment inside data that is held already names the whole block still.
//
// RFC 2018 sec 4: "MUST specify the contiguous block of data containing the segment which triggered this ACK, unless
// that segment advanced the Acknowledgment Number field in the header."
void test_a_block_holds_a_segment_inside_it(void)
{
    (void)connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u};
    Dispatch.if_bind(dispatch_mem);
    g_desc = 0u;
    receive(IRS + 301u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
    g_desc = 1u;
    receive(IRS + 303u, ISS + 1u, IDEMIP_TCP_ACK, 4u);
    flush();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
#if IDEMIP_ENABLE_TCP_DSACK
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 20u, got.hdr_len);
    expect_block(&got, 0u, IRS + 303u, IRS + 307u);
    expect_block(&got, 1u, IRS + 301u, IRS + 311u);
#else
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, got.hdr_len);
    expect_block(&got, 0u, IRS + 301u, IRS + 311u);
#endif
}

// RFC 2018 sec 4 has no block that is a subset of a block ahead of it. A segment that joins the blocks takes each of
// them out of the list, and the block that it does not reach stays.
//
// RFC 2018 sec 4: "MUST specify the contiguous block of data containing the segment which triggered this ACK, unless
// that segment advanced the Acknowledgment Number field in the header."
void test_a_segment_that_joins_blocks_leaves_one(void)
{
    static const embed_u32 order[] = {301u, 501u, 101u, 321u};
    (void)connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    TcpPcbCtl *const ctl = &table()->ctl;
    for (unsigned i = 0u; i < 4u; i++)
    {
        tcp_sack.hold(ctl, IRS + order[i], IRS + order[i] + 10u);
    }
    tcp_sack.hold(ctl, IRS + 301u, IRS + 331u);
    TEST_ASSERT_EQUAL_UINT8(3u, tcp_sack.blocks(ctl, IRS + 1u));
    static const embed_u32 left[] = {301u, 101u, 501u};
    for (unsigned i = 0u; i < 3u; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(IRS + left[i], ctl->sack_left[i]);
    }
}

#if IDEMIP_ENABLE_TCP_DSACK

/** @brief One segment that comes in, or one block: its first octet and the octet behind its last one. */
typedef struct
{
    embed_u32 left;
    embed_u32 right;
} Range;

// The segments of @p came, in order, each one in a batch of its own. A segment that fills a hole gets the held data
// behind it. @return the last segment that went.
static Sent after_ranges(const Range *came, unsigned count)
{
    TEST_ASSERT_TRUE(count != 0u);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u}; // the queue holds a frame of no ring
    Dispatch.if_bind(dispatch_mem);
    for (unsigned i = 0u; i < count; i++)
    {
        g_desc = (embed_u16)i;
        // Explicit cast narrows the octets of a segment, which g_data bounds.
        receive(IRS + 1u + came[i].left, ISS + 1u, IDEMIP_TCP_ACK, (embed_u16)(came[i].right - came[i].left));
        dispatch()->tcp_args.pcb = 0u;
        for (Dispatch.tcp_deliver(dispatch_mem); dispatch()->status == IDEMIP_OK; Dispatch.tcp_deliver(dispatch_mem))
        {
            // The head of the loop has each step.
        }
        flush();
    }
    TEST_ASSERT_EQUAL_UINT(count, g_logged);
    return sent(count - 1u);
}

// The acknowledgment number and each block of @p got.
static void expect_report(const Sent *got, embed_u32 ack, const Range *blocks, unsigned count)
{
    expect_numbers(got, ISS + 1u, IRS + 1u + ack, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + ((count != 0u) ? 4u + (8u * count) : 0u), got->hdr_len);
    for (unsigned i = 0u; i < count; i++)
    {
        expect_block(got, i, IRS + 1u + blocks[i].left, IRS + 1u + blocks[i].right);
    }
}

// The six examples of RFC 2883 sec 4.1 and sec 4.2, with 20 octets here for the 500 there. Erratum 365 of RFC 2883 has
// 2500-2999 as the second segment that comes in the sixth example.
// RFC 9768 sec 3.1.1: "If SACK is implemented with AccECN, Duplicate Selective Acknowledgement (D-SACK) [RFC2883] MUST
// also be implemented."
static const struct
{
    Range came[4];
    Range blocks[3];
    embed_u32 ack;
    unsigned segments;
    unsigned count;
} g_examples[] = {
    {.came = {{0u, 20u}, {20u, 40u}, {0u, 20u}}, .segments = 3u, .ack = 40u, .blocks = {{0u, 20u}}, .count = 1u},
    {.came = {{0u, 20u}, {20u, 40u}, {60u, 80u}, {0u, 20u}},
     .segments = 4u,
     .ack = 40u,
     .blocks = {{0u, 20u}, {60u, 80u}},
     .count = 2u},
    {.came = {{0u, 20u}, {40u, 60u}, {60u, 80u}, {60u, 80u}},
     .segments = 4u,
     .ack = 20u,
     .blocks = {{60u, 80u}, {40u, 80u}},
     .count = 2u},
    {.came = {{40u, 60u}, {0u, 20u}, {0u, 40u}}, .segments = 3u, .ack = 60u, .blocks = {{0u, 20u}}, .count = 1u},
    {.came = {{80u, 100u}, {0u, 20u}, {40u, 60u}, {0u, 60u}},
     .segments = 4u,
     .ack = 60u,
     .blocks = {{0u, 20u}, {80u, 100u}},
     .count = 2u},
    {.came = {{100u, 120u}, {20u, 40u}, {60u, 80u}, {20u, 80u}},
     .segments = 4u,
     .ack = 0u,
     .blocks = {{20u, 40u}, {20u, 80u}, {100u, 120u}},
     .count = 3u},
};

static void run_example(unsigned index)
{
    (void)connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    const Sent got = after_ranges(g_examples[index].came, g_examples[index].segments);
    expect_report(&got, g_examples[index].ack, g_examples[index].blocks, g_examples[index].count);
}

// RFC 9768 sec 3.1.1: "If SACK is implemented with AccECN, Duplicate Selective Acknowledgement (D-SACK) [RFC2883] MUST
// also be implemented."
void test_a_duplicate_segment_is_reported(void)
{
    run_example(0u);
}

void test_a_duplicate_is_reported_ahead_of_the_held_data(void)
{
    run_example(1u);
}

void test_a_duplicate_of_a_held_segment_has_its_block_next(void)
{
    run_example(2u);
}

void test_the_old_part_of_a_segment_is_reported(void)
{
    run_example(3u);
}

void test_the_first_old_part_of_a_segment_is_reported(void)
{
    run_example(4u);
}

void test_the_first_held_part_of_a_segment_is_reported(void)
{
    if (IDEMIP_TCP_OOSEQ_SEGS < 4u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer segments than the case needs");
    }
    run_example(5u);
}

// A segment that starts at RCV.NXT and runs into the held data has its first duplicate octets there.
void test_the_held_data_that_a_segment_runs_into_is_reported(void)
{
    static const Range came[] = {{20u, 40u}, {0u, 30u}};
    static const Range blocks[] = {{20u, 30u}};
    (void)connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    const Sent got = after_ranges(came, 2u);
    expect_report(&got, 40u, blocks, 1u);
}

// RFC 2883 sec 4 (2): "Each duplicate contiguous sequence of data received is reported in at most one D-SACK block."
void test_a_duplicate_is_reported_one_time(void)
{
    static const Range came[] = {{0u, 20u}, {0u, 20u}, {20u, 40u}};
    (void)connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    const Sent got = after_ranges(came, 3u);
    expect_report(&got, 40u, EMBED_NULL, 0u);
}

// The report waits in the connection while the send path has no place for the segment.
void test_a_duplicate_is_reported_when_the_segment_has_gone(void)
{
    static const Range blocks[] = {{0u, 20u}};
    const embed_u16 pcb = connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
    flush();
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
    TEST_ASSERT_EQUAL_UINT32(IRS + 1u, loaded(pcb)->dup_left);
    TEST_ASSERT_EQUAL_UINT32(IRS + 21u, loaded(pcb)->dup_right);
    flush();
    const Sent got = sent(1u);
    expect_report(&got, 20u, blocks, 1u);
    TEST_ASSERT_EQUAL_UINT32(loaded(pcb)->dup_left, loaded(pcb)->dup_right);
}

// RFC 2883 sec 4 (1): "A D-SACK block is only used to report a duplicate contiguous sequence of data received by the
// receiver in the most recent packet." Thus the acknowledgment of old octets does not wait for the delay.
void test_the_old_part_of_a_segment_gets_its_ack_at_once(void)
{
    static const Range blocks[] = {{10u, 20u}};
    const embed_u16 pcb = connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
    flush();
    (void)loaded(pcb);
    table()->ctl.delack_ms = 200u;
    TcpPcb.store(pcb_mem);
    receive(IRS + 11u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
    flush();
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent got = sent(1u);
    expect_report(&got, 30u, blocks, 1u);
}

// A duplicate of held data takes no place of the queue, so the queue has room for each segment that is new.
void test_a_duplicate_takes_no_place_of_the_queue(void)
{
    const embed_u16 pcb = connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u};
    Dispatch.if_bind(dispatch_mem);
    for (unsigned i = 0u; i < 2u * IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        g_desc = (embed_u16)i;
        receive(IRS + 101u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
        TEST_ASSERT_EQUAL_UINT32((i == 0u) ? IDEMIP_DISPATCH_ACT_PINNED : 0u,
                                 dispatch()->act & IDEMIP_DISPATCH_ACT_PINNED);
    }
    (void)loaded(pcb);
    table()->held.args.index = table()->info.ooseq;
    TcpOos.load(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, table()->held.info.next);
}

// The segments that report nothing: the peer did not agree to SACK, the octet is ahead of the first one of the peer as
// in a probe of RFC 9293 sec 3.8.4, or the segment is a SYN or a reset.
//
// RFC 2018 sec 4: "If the data receiver has not received a SACK-Permitted option for a given connection, it MUST NOT
// send SACK options on that connection."
void test_a_segment_with_no_duplicate_reports_nothing(void)
{
    static const Range twice[] = {{0u, 20u}, {0u, 20u}};
    (void)connection(0u);
    const Sent plain = after_ranges(twice, 2u);
    expect_report(&plain, 20u, EMBED_NULL, 0u);
    const embed_u16 pcb = 0u;
    (void)loaded(pcb);
    table()->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
    TcpPcb.store(pcb_mem);
    receive(IRS, ISS + 1u, IDEMIP_TCP_ACK, 1u);
    flush();
    const Sent probe = sent(2u);
    expect_report(&probe, 20u, EMBED_NULL, 0u);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK | IDEMIP_TCP_RST, 10u);
    TEST_ASSERT_EQUAL_UINT32(loaded(pcb)->dup_left, loaded(pcb)->dup_right);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK | IDEMIP_TCP_SYN, 10u);
    TEST_ASSERT_EQUAL_UINT32(loaded(pcb)->dup_left, loaded(pcb)->dup_right);
}

// After 2^31 octets the ISN of the peer says nothing about the octets that came.
void test_a_long_connection_reports_a_duplicate(void)
{
    const embed_u16 pcb = connection((embed_u16)IDEMIP_TCP_CTL_SACK_OK);
    (void)loaded(pcb);
    table()->vars.irs = IRS + 0x40000000u;
    TcpPcb.store(pcb_mem);
    receive(IRS - 19u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
    flush();
    const Sent got = sent(0u);
    expect_numbers(&got, ISS + 1u, IRS + 1u, IDEMIP_TCP_ACK);
    expect_block(&got, 0u, IRS - 19u, IRS + 1u);
}

#endif // IDEMIP_ENABLE_TCP_DSACK

#if IDEMIP_ENABLE_TCP_ACCECN

// A connection in the AccECN mode, with the counters of RFC 9768 sec 3.2.1.
static embed_u16 accurate(void)
{
    const embed_u16 pcb = connection((embed_u16)IDEMIP_TCP_CTL_ECN_SETUP);
    (void)loaded(pcb);
    (void)tcp_accecn.syn(&table()->ctl.accecn, 7u, 0u);
    TcpPcb.store(pcb_mem);
    return pcb;
}

// Data segment @p index of 10 octets, with the ECN field @p ecn.
static void marked(embed_u32 index, embed_u8 ecn)
{
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u + (10u * index),
                                   .ack = ISS + 1u,
                                   .flags = (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u)),
                                   .len = 10u,
                                   .wnd = 0x4000u},
                 ecn);
}

// RFC 9768 sec 3.2.2.5.1: "An AccECN receiver of a packet MUST emit an ACK if 'n' CE marks have arrived since the
// previous ACK." It has 2 here, and the first mark of a run draws one too. A batch of 13 segments with 12 marks in one
// run would else tell a count that wrapped. The ACK of the marks has each segment before it, so none is owed.
//
// RFC 9768 sec 3.2.2.5.1: "In either case, 'n' MUST be no greater than 7."
void test_the_ce_marks_of_a_batch_get_their_acks(void)
{
    (void)accurate();
    marked(0u, IDEMIP_ECN_ECT0);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    for (embed_u32 i = 1u; i < 13u; i++)
    {
        marked(i, IDEMIP_ECN_CE);
    }
    // The first mark, and then each second one.
    TEST_ASSERT_EQUAL_UINT(6u, g_logged);
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const Sent got = sent(i);
        const embed_u32 marks = 1u + (2u * i);
        expect_numbers(&got, ISS + 1u, IRS + 11u + (10u * marks),
                       (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u + marks)));
    }
    flush();
    TEST_ASSERT_EQUAL_UINT(7u, g_logged);
    flush();
    TEST_ASSERT_EQUAL_UINT(7u, g_logged);
}

// The ACK of a mark waits for the end of the batch where the send path has no place.
void test_the_ack_of_a_ce_mark_waits_for_a_place(void)
{
    (void)accurate();
    g_room = 0u;
    // Each mark starts a run, so each one draws an ACK, and these ACKs fill the send path.
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        marked(2u * i, IDEMIP_ECN_ECT0);
        marked((2u * i) + 1u, IDEMIP_ECN_CE);
        TEST_ASSERT_TRUE((dispatch()->act & IDEMIP_DISPATCH_ACT_ACK_OWED) == 0u);
    }
    marked(2u * IDEMIP_OUTPUT_DATAGRAMS, IDEMIP_ECN_ECT0);
    marked((2u * IDEMIP_OUTPUT_DATAGRAMS) + 1u, IDEMIP_ECN_CE);
    TEST_ASSERT_TRUE((dispatch()->act & IDEMIP_DISPATCH_ACT_ACK_OWED) != 0u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    g_room = 100u;
    flush();
    flush();
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    const Sent last = sent(IDEMIP_OUTPUT_DATAGRAMS);
    const embed_u32 marks = IDEMIP_OUTPUT_DATAGRAMS + 1u;
    expect_numbers(&last, ISS + 1u, IRS + 1u + (20u * marks),
                   (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS((5u + marks) & 7u)));
}

#endif // IDEMIP_ENABLE_TCP_ACCECN

// The list has room for four blocks, and the oldest one gives way. RFC 2018 sec 3 has room for three beside the
// timestamps. With no block, the option is not there.
//
// RFC 9768 sec 3.2.2.5.1: "All that is necessary here is to require that these ACKs of ACKs MUST NOT contain any SACK
// blocks"
// RFC 2018 sec 4: "The data receiver SHOULD include as many distinct SACK blocks as possible in the SACK option."
// RFC 2018 sec 4: "The SACK option SHOULD be filled out by repeating the most recently reported SACK blocks"
void test_the_newest_blocks_go_in_the_room_that_is_there(void)
{
    const embed_u16 pcb = connection((embed_u16)(IDEMIP_TCP_CTL_SACK_OK | IDEMIP_TCP_CTL_TS_OK));
    io()->reply_args =
        (TcpOutReplyArgs){.pcb = pcb, .seq = ISS + 1u, .ack = IRS + 1u, .flags = IDEMIP_TCP_ACK, .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, sent(0u).hdr_len);
    (void)loaded(pcb);
    for (embed_u32 i = 1u; i <= IDEMIP_TCP_SACK_BLOCKS_MAX + 1u; i++)
    {
        tcp_sack.hold(&table()->ctl, IRS + (100u * i), IRS + (100u * i) + 50u);
    }
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_UINT32(IRS + 500u, table()->ctl.sack_left[0]);
    TEST_ASSERT_EQUAL_UINT32(IRS + 200u, table()->ctl.sack_left[3]);
    TcpPcb.store(pcb_mem);
    TcpOut.reply(work);
    const Sent got = sent(1u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u + 4u + 24u, got.hdr_len);
    const embed_u8 *const option = got.seg + IDEMIP_TCP_HDR_LEN + 14u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_SACK, option[0]);
    TEST_ASSERT_EQUAL_UINT8(26u, option[1]);
    TEST_ASSERT_EQUAL_UINT32(
        IRS + 500u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 2, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(
        IRS + 300u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 18, .width = MMGR_ENDIAN_32));
}

// A reset of a connection has no SACK block and tells no acknowledgment. RFC 7323 sec 3.2 has its timestamps as SHOULD.
void test_a_reset_of_a_connection_tells_no_ack(void)
{
    const embed_u16 pcb = connection((embed_u16)(IDEMIP_TCP_CTL_SACK_OK | IDEMIP_TCP_CTL_TS_OK));
    (void)loaded(pcb);
    table()->ctl.ack_segs = 1u;
    tcp_sack.hold(&table()->ctl, IRS + 100u, IRS + 150u);
    TcpPcb.store(pcb_mem);
    io()->reply_args = (TcpOutReplyArgs){.pcb = pcb, .seq = ISS + 1u, .flags = IDEMIP_TCP_RST, .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    const Sent got = sent(0u);
    expect_numbers(&got, ISS + 1u, 0u, IDEMIP_TCP_RST);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, got.hdr_len);
    TEST_ASSERT_EQUAL_UINT8(1u, loaded(pcb)->ack_segs);
}

// With no generator the clock of the timestamps is the bare one, and with no counters nothing is counted.
void test_the_units_that_can_be_missing(void)
{
    const embed_u16 pcb = connection((embed_u16)IDEMIP_TCP_CTL_TS_OK);
    io()->bind_args.stats = EMBED_NULL;
    io()->bind_args.tcp_isn = EMBED_NULL;
    TcpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->reply_args =
        // Explicit cast narrows the read to its width.
        (TcpOutReplyArgs){.pcb = pcb, .seq = ISS + 1u, .ack = IRS + 1u, .flags = IDEMIP_TCP_ACK, .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT32(NOW, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                        .src = sent(0u).seg + IDEMIP_TCP_HDR_LEN + 4u,
                                                        .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
}

// A second interface, and the address @p mine on each of the two, with the mask of 169.254.0.0/16.
static void two_links(const embed_u8 *mine)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac, .mtu = 1500u, .index = 1u};
    Netif.bind(netif_mem);
    out->if_args = (OutputIfArgs){.dma = dma_mem, .index = 1u};
    Output.if_bind(output_mem);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        nf->if_args.index = i;
        nf->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
        nf->if_args.clear = 0u;
        Netif.set_flags(netif_mem);
        // Explicit cast narrows the read to its width.
        nf->addr4_args = (NetifAddr4Args){
            .addr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = mine, .width = MMGR_ENDIAN_32),
            .netmask = 0xFFFF0000u,
            .index = i};
        Netif.set_addr4(netif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    }
}

// RFC 3927 sec 2.6.2 has a link-local peer of IPv4 on the link too.
void test_a_link_local_peer_of_ip4_is_on_its_link(void)
{
    static const embed_u8 mine[IDEMIP_TCP_PCB_ADDR_BYTES] = {169u, 254u, 0u, 1u};
    static const embed_u8 theirs[IDEMIP_TCP_PCB_ADDR_BYTES] = {169u, 254u, 0u, 9u};
    const OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    two_links(mine);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        io()->reply_args = (TcpOutReplyArgs){.pcb = IDEMIP_TCP_PCB_NONE,
                                             .local_ip = mine,
                                             .remote_ip = theirs,
                                             .ip_version = 4u,
                                             .flags = IDEMIP_TCP_RST,
                                             .now_ms = NOW,
                                             .netif = i};
        TcpOut.reply(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_UINT8(i, out->path.netif);
    }
}

// RFC 1122 sec 3.2.1.8 (c): the answer to a segment that came by a source route goes back by its return route.
void test_a_reply_takes_the_return_route(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const embed_u8 far[IDEMIP_TCP_PCB_ADDR_BYTES] = {203u, 0u, 113u, 5u};
    Ip4SourceRoute route = {.count = 1u};
    // Explicit cast narrows the read to its width.
    route.hop[0] = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32);
    io()->reply_args = (TcpOutReplyArgs){.pcb = IDEMIP_TCP_PCB_NONE,
                                         .local_ip = g_local4,
                                         .remote_ip = far,
                                         .route = &route,
                                         .ip_version = 4u,
                                         .flags = IDEMIP_TCP_RST,
                                         // Explicit cast narrows the read to its width.
                                         .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const embed_u8 *const ip = g_log[0] + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_GREATER_THAN_UINT8(IDEMIP_IPV4_HDR_LEN, idemip_ip4_hdr_len(ip));
    TEST_ASSERT_EQUAL_HEX32(
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32),
        idemip_ip4_dst(ip));
    // The checksum is over the last destination (RFC 9293 sec 3.1).
    const embed_u16 len = (embed_u16)(idemip_ip4_total_len(ip) - idemip_ip4_hdr_len(ip));
    embed_u32 sum = 0u;
    TEST_ASSERT_TRUE(idemip_pseudo_accum(&sum, 4u, (embed_u8)IDEMIP_TCP_PROTO, g_local4, far, len));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(sum, ip + idemip_ip4_hdr_len(ip), len)));
#endif
}

// RFC 3168 sec 6.1.3 has the echo in each ACK until a CWR comes. Sec 6.1.4 has the ACK itself with no ECT, and the
// Differentiated Services bits of the connection stay.
//
// RFC 3168 sec 5.2: ""pure" ACK packets MUST NOT indicate ECN-Capability."
void test_an_ack_has_the_echo_of_a_mark(void)
{
    const embed_u16 pcb = connection((embed_u16)IDEMIP_TCP_CTL_ECN_OK);
    table()->opt_args.index = pcb;
    // RFC 9293 MUST-49 has the TTL of the application, and SHLD-22 its Differentiated Services field.
    table()->opt_args.tos = 0xB8u;
    table()->opt_args.ttl = 33u;
    table()->opt_args.ack_now = EMBED_TRUE;
    TcpPcb.opt(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    receive_with(
        (TcpOutBuildArgs){.seq = IRS + 1u, .ack = ISS + 1u, .flags = IDEMIP_TCP_ACK, .len = 10u, .wnd = 0x4000u},
        IDEMIP_ECN_CE);
    flush();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    expect_numbers(&got, ISS + 1u, IRS + 11u, (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE));
    TEST_ASSERT_EQUAL_HEX8(0xB8u, idemip_ip4_tos(got.ip));
    TEST_ASSERT_EQUAL_UINT8(33u, idemip_ip4_ttl(got.ip));
    wire_audit_looked(WIRE_TCP_ACK_ECT);
}

// --- the cookie ------------------------------------------------------------------------------

// RFC 4987 sec 3.6: a SYN with no place gets a SYN,ACK that leaves no state. RFC 9293 sec 3.7.1 MUST-14 has the MSS
// option in it, and its window has no shift.
void test_a_cookie_goes_out_with_its_mss(void)
{
    for (g_ver = 4u; g_ver <= 6u; g_ver += 2u)
    {
        g_logged = 0u;
        TcpPcb.clear(pcb_mem);
        table()->listen_args = (TcpPcbListenArgs){
            .ip = local(), .port = LOCAL_PORT, .backlog = 1u, .ip_version = g_ver, .rcv_wnd = 0x3000u};
        TcpPcb.listen(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
        for (unsigned i = 0u; i < IDEMIP_TCP_PCBS; i++)
        {
            table()->open_args.ip_version = g_ver;
            TcpPcb.open(pcb_mem);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
        }
        // Explicit cast narrows the read to its width.
        receive(300u, 0u, IDEMIP_TCP_SYN, 0u);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const Sent got = sent(0u);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, got.flags);
        TEST_ASSERT_EQUAL_UINT32(301u,
                                 (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = got.seg + IDEMIP_TCP_OFF_ACK, .width = MMGR_ENDIAN_32));
        TEST_ASSERT_EQUAL_UINT16(0x3000u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                .src = got.seg + IDEMIP_TCP_OFF_WINDOW,
                                                                .width = MMGR_ENDIAN_16));
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 4u, got.hdr_len);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_MSS, got.seg[IDEMIP_TCP_HDR_LEN]);
        TEST_ASSERT_EQUAL_UINT16((g_ver == 4u) ? 1460u : 1440u,
                                 (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = got.seg + IDEMIP_TCP_HDR_LEN + 2u,
                                                       .width = MMGR_ENDIAN_16));
        expect_nothing_asked();
    }
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
}

// An interface that the table does not have, or one whose MTU has no place for data, gives no option. The peer then has
// the default of RFC 9293 sec 3.7.1 MUST-15.
void test_a_syn_ack_with_no_interface_has_no_mss(void)
{
    const TcpOutReplyArgs args = {.pcb = IDEMIP_TCP_PCB_NONE,
                                  .local_ip = g_local4,
                                  .remote_ip = g_peer4,
                                  .local_port = LOCAL_PORT,
                                  .remote_port = PEER_PORT,
                                  .ip_version = 4u,
                                  .flags = (embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK),
                                  .now_ms = NOW,
                                  .netif = IDEMIP_NETIF_COUNT};
    io()->reply_args = args;
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN, sent(0u).len);
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac, .mtu = 40u, .index = 1u};
    Netif.bind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    io()->reply_args.netif = 1u;
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN, sent(1u).len);
}

// --- the SYN exchange ----------------------------------------------------------------

// The TCB of an active OPEN, which has its two sockets and its receive window.
static embed_u16 opening(void)
{
    TcpPcbIo *const tp = table();
    tp->open_args.ip_version = g_ver;
    TcpPcb.open(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const embed_u16 pcb = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.ip = local(), .port = LOCAL_PORT, .index = pcb};
    TcpPcb.bind(pcb_mem);
    tp->addr.connect = (TcpPcbAddrArgs){.ip = remote(), .port = PEER_PORT, .index = pcb};
    TcpPcb.connect(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .rcv_wnd = WINDOW, .now_ms = g_now};
    return pcb;
}

// Each step of a tick at @p now_ms, which has no frame to take in.
static void tick_at(embed_u32 now_ms)
{
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    g_now = now_ms;
    ti->open_args = (TickOpenArgs){.now_ms = now_ms};
    Tick.wait(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    const embed_u32 until = ti->until_ms;
    const unsigned logged = g_logged;
    Tick.open(tick_mem);
    while (phase_step(tick_mem, Tick.drain))
    {
        // The head of the loop has each step.
    }
    unsigned steps = 0u;
    while (phase_step(tick_mem, Tick.service))
    {
        g_events |= ti->tcp_events;
        g_event_pcb = (ti->tcp_events != 0u) ? ti->tcp_pcb : g_event_pcb;
        steps++;
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(100u, steps, "a timer runs without an end");
    }
    while (phase_step(tick_mem, Tick.flush))
    {
        steps++;
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_DONE, ti->phase);
    TEST_ASSERT_FALSE_MESSAGE(until != 0u && (steps != 0u || g_logged != logged),
                              "the tick had work before the wait ended");
}

// The options of a SYN that TcpOut sent.
static TcpInOpts options_of(const Sent *got)
{
    static embed_u8 *reader;
    idemip_test_borrow(&reader, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    TcpIn.clear(reader);
    IDEMIP_TCP_IN_IO(reader)->parse_args = (TcpInParseArgs){
        .seg = got->seg, .local_ip = remote(), .remote_ip = local(), .len = got->len, .ip_version = g_ver};
    TcpIn.parse(reader);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_IN_IO(reader)->status);
    return IDEMIP_TCP_IN_IO(reader)->opts;
}

#define SYN_OPTIONS (IDEMIP_TCP_IN_OPT_MSS | IDEMIP_TCP_IN_OPT_WS | IDEMIP_TCP_IN_OPT_TS | IDEMIP_TCP_IN_OPT_SACK_PERM)

// RFC 9293 sec 3.10.1: "An initial send sequence number (ISS) is selected. A SYN segment of the form
// <SEQ=ISS><CTL=SYN> is sent. Set SND.UNA to ISS, SND.NXT to ISS+1, enter SYN-SENT state, and return."
// RFC 9293 SHLD-5 has the MSS option in the SYN, and SHLD-6 the MTU of the interface in it.
//
// RFC 7323 sec 2.2: "a TCP that is prepared to scale windows SHOULD send the option, even if its own scale factor is 1
// and the exponent 0."
// RFC 7323 sec 2.3: "The Window Scale option MUST be sent with shift.cnt = R,"
// RFC 8200 sec 8.3: "an upper-layer protocol must take into account the larger size of the IPv6 header relative to the
// IPv4 header."
// RFC 8200 sec 8.3: "the MSS must be computed as the maximum packet size minus 60 octets,"
void test_an_active_open_sends_its_syn(void)
{
    static const embed_u8 versions[2] = {4u, 6u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        g_ver = versions[i];
        const embed_u16 pcb = opening();
        TcpOut.connect(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const TcpPcbCtl *const ctl = loaded(pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, table()->state);
        TEST_ASSERT_EQUAL_UINT32(table()->vars.iss, table()->vars.snd_una);
        TEST_ASSERT_EQUAL_UINT32(table()->vars.iss + 1u, table()->vars.snd_nxt);
        TEST_ASSERT_EQUAL_UINT32(WINDOW, table()->vars.rcv_wnd);
        const Sent got = sent(0u);
        expect_numbers(&got, table()->vars.iss, 0u, IDEMIP_TCP_SYN);
        TEST_ASSERT_EQUAL_UINT16(got.hdr_len, got.len);
        // RFC 7323 sec 2.2: the window of a SYN has no scale. RFC 9293 MUST-14 has the MSS option in it.
        TEST_ASSERT_EQUAL_HEX16(0xFFFFu, idemip_tcp_window(got.seg));
        const TcpInOpts opts = options_of(&got);
        TEST_ASSERT_EQUAL_HEX8(SYN_OPTIONS, opts.present);
        TEST_ASSERT_EQUAL_UINT16((g_ver == 4u) ? 1460u : 1440u, opts.mss);
        TEST_ASSERT_EQUAL_UINT8(2u, opts.ws);
        TEST_ASSERT_EQUAL_UINT8(2u, ctl->rcv_scale);
        TEST_ASSERT_EQUAL_UINT32(0u, opts.tsecr);
        TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ACTIVE_OPENS));
        TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
        TEST_ASSERT_EQUAL_UINT32(NOW + IDEMIP_TCP_RTO_INIT_MS, ctl->rtx_deadline);
        tearDown();
    }
}

// An option that this end refuses is not in its SYN.
void test_a_syn_has_no_option_that_this_end_refuses(void)
{
    static const embed_u8 refuse[] = {IDEMIP_TCP_REFUSE_WS, IDEMIP_TCP_REFUSE_TS, IDEMIP_TCP_REFUSE_SACK};
    static const embed_u8 gone[] = {IDEMIP_TCP_IN_OPT_WS, IDEMIP_TCP_IN_OPT_TS, IDEMIP_TCP_IN_OPT_SACK_PERM};
    for (unsigned i = 0u; i < EMBED_SIZEOF(refuse); i++)
    {
        setUp();
        const embed_u16 pcb = opening();
        table()->opt_args = (TcpPcbOptArgs){.index = pcb, .ttl = 64u, .refuse = refuse[i]};
        TcpPcb.opt(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
        TcpOut.connect(work);
        const Sent got = sent(0u);
        TEST_ASSERT_EQUAL_HEX8(SYN_OPTIONS & ~gone[i], options_of(&got).present);
        tearDown();
    }
}

// A connection to the peer whose application gave no local address, and @p port as its local port.
static embed_u16 opening_with_no_address(embed_u16 port)
{
    static const embed_u8 none[IDEMIP_IP6_ADDR_LEN] = {0};
    TcpPcbIo *const tp = table();
    tp->open_args.ip_version = g_ver;
    TcpPcb.open(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const embed_u16 pcb = tp->index;
    if (port != IDEMIP_TCP_PCB_PORT_ANY)
    {
        tp->addr.bind = (TcpPcbAddrArgs){.ip = none, .port = port, .index = pcb};
        TcpPcb.bind(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    }
    tp->addr.connect = (TcpPcbAddrArgs){.ip = remote(), .port = PEER_PORT, .index = pcb};
    TcpPcb.connect(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .rcv_wnd = WINDOW, .now_ms = g_now};
    return pcb;
}

// RFC 9293 sec 3.9.1.1 MUST-44: "If an application on a multihomed host does not specify the local IP address when
// actively opening a TCP connection, then the TCP implementation MUST ask the IP layer to select a local IP address
// before sending the (first) SYN". RFC 6056 sec 3.3 has the port of such an open from an unpredictable place.
void test_an_open_with_no_local_address_gets_the_one_of_its_path(void)
{
    static const embed_u8 versions[2] = {4u, 6u};
    for (unsigned i = 0u; i < 4u; i++)
    {
        setUp();
        g_ver = versions[i & 1u];
        const embed_u16 named = (i < 2u) ? (embed_u16)IDEMIP_TCP_PCB_PORT_ANY : (embed_u16)LOCAL_PORT;
        const embed_u16 pcb = opening_with_no_address(named);
        TcpOut.connect(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        // The addresses were in the frame of the call, so no operand names them after it.
        TEST_ASSERT_NULL(table()->addr.bind.ip);
        TEST_ASSERT_NULL(table()->addr.connect.ip);
        TEST_ASSERT_EQUAL_UINT8(0u, table()->addr.bind.pin);
        TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, table()->addr.bind.rand, "the port has no random word");
        (void)loaded(pcb);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(local(), table()->info.local_ip, (g_ver == 4u) ? 4u : IDEMIP_IP6_ADDR_LEN);
        const embed_u16 port = table()->info.local_port;
        g_local_port = port;
        const Sent got = sent(0u);
        expect_numbers(&got, table()->vars.iss, 0u, IDEMIP_TCP_SYN);
        // RFC 6528 sec 3: the ISS is the one of the four numbers and of the clock.
        TcpIsnIo *const drawn = IDEMIP_TCP_ISN_IO(isn_mem);
        drawn->gen_args = (TcpIsnGenArgs){.local_ip = local(),
                                          .remote_ip = remote(),
                                          .now_ms = g_now,
                                          .local_port = port,
                                          .remote_port = PEER_PORT,
                                          .ip_version = g_ver};
        TcpIsn.generate(isn_mem);
        TEST_ASSERT_EQUAL_HEX32(drawn->isn, table()->vars.iss);
        if (named != IDEMIP_TCP_PCB_PORT_ANY)
        {
            TEST_ASSERT_EQUAL_UINT16(named, port);
        }
        else
        {
            TEST_ASSERT_GREATER_OR_EQUAL_UINT16(IDEMIP_TCP_PCB_PORT_EPH_FIRST, port);
        }
    }
}

// RFC 6724 sec 5: "Implementations MUST provide a mechanism allowing an application to reverse the sense of this
// preference and prefer public addresses over temporary addresses"
void test_an_open_can_prefer_a_public_address(void)
{
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    static const IdemIpIp6Prefer asks[] = {IDEMIP_IP6_PREFER_PUBLIC, IDEMIP_IP6_PREFER_DEFAULT};
    embed_u8 temp[IDEMIP_IP6_ADDR_LEN];
    g_ver = 6u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = temp, .src = g_local6, .bytes = EMBED_SIZEOF(temp));
    temp[IDEMIP_IP6_ADDR_LEN - 1u] ^= 0x55u;
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->addr6_args = (NetifAddr6Args){.addr = temp,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                      .temporary = EMBED_TRUE};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u16 pcb = opening_with_no_address(IDEMIP_TCP_PCB_PORT_ANY);
        io()->run_args.prefer = asks[i];
        TcpOut.connect(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        (void)loaded(pcb);
        TEST_ASSERT_EQUAL_HEX8_ARRAY((i == 0u) ? g_local6 : temp, table()->info.local_ip, IDEMIP_IP6_ADDR_LEN);
    }
#else
    TEST_IGNORE_MESSAGE("the build always prefers a temporary address");
#endif
}

// RFC 9293 sec 3.4.1: "A connection is defined by a pair of sockets", so an address that makes the pair of another
// connection opens nothing, and the application can name a different port then.
void test_an_address_that_makes_the_pair_of_another_connection_is_refused(void)
{
    // Explicit cast narrows the read to its width.
    const embed_u16 first = opening();
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    const embed_u16 second = opening_with_no_address(LOCAL_PORT);
    TEST_ASSERT_NOT_EQUAL_UINT16(first, second);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_NULL(table()->addr.connect.ip);
    TEST_ASSERT_NULL(IDEMIP_TCP_ISN_IO(isn_mem)->gen_args.local_ip);
    (void)loaded(second);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, table()->state);
    TEST_ASSERT_EQUAL_HEX32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = table()->info.local_ip,
                                                      .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT16(LOCAL_PORT, table()->info.local_port);
    // The port and the ISN need the key.
    TcpIsn.reset(isn_mem);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
}

// RFC 6298 sec 5: the SYN goes out again after 1, 2, 4 seconds and so on. RFC 9293 sec 3.8.3 (c) closes the connection
// at R2.
// RFC 9293 sec 3.8.3: "SYN retransmissions MUST be handled in the general way just described for data
// retransmissions, including notification of the application layer." SHLD-9 has the event at R1. Sec 3.9.1.8 has it
// in "the conditions that are reported asynchronously to the application".
// RFC 9293 sec 3.9.1.8: "the conditions that are reported asynchronously to the application MUST include".
void test_a_syn_with_no_answer_comes_again_and_then_ends(void)
{
    const embed_u16 pcb = opening();
    table()->opt_args = (TcpPcbOptArgs){.index = pcb, .ttl = 64u, .r2_syn = IDEMIP_TCP_R1 + 1u};
    TcpPcb.opt(pcb_mem);
    TcpOut.connect(work);
    (void)loaded(pcb);
    const embed_u32 first = table()->vars.iss;
    embed_u32 at = NOW;
    embed_u32 rto = IDEMIP_TCP_RTO_INIT_MS;
    for (unsigned again = 1u; again <= IDEMIP_TCP_R1; again++)
    {
        tick_at(at + rto - 1u);
        TEST_ASSERT_EQUAL_UINT(again, g_logged);
        at += rto;
        rto <<= 1;
        tick_at(at);
        TEST_ASSERT_EQUAL_UINT(again + 1u, g_logged);
        const Sent got = sent(again);
        expect_numbers(&got, first, 0u, IDEMIP_TCP_SYN);
        TEST_ASSERT_EQUAL_HEX8(SYN_OPTIONS, options_of(&got).present);
        TEST_ASSERT_EQUAL_UINT32(again, ctr(IDEMIP_STAT_TCP_RETRANS_SEGS));
    }
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(IDEMIP_TCP_OUT_EV_R1, g_events, "RFC 9293 sec 3.8.3 (e)");
    TEST_ASSERT_EQUAL_UINT16(pcb, g_event_pcb);
    g_events = 0u;
    tick_at(at + rto);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_OUT_EV_R1 | IDEMIP_TCP_OUT_EV_TIMEOUT, g_events);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_R1 + 1u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, table()->state);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
    tick_at(at + (rto << 2));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_R1 + 1u, g_logged);
}

// The SYN,ACK ends the timer, gives the RTT, and sets the window of RFC 6928. The ACK goes at the end of the batch.
void test_the_answer_of_a_syn_starts_the_connection(void)
{
    const embed_u16 pcb = opening();
    TcpOut.connect(work);
    (void)loaded(pcb);
    const embed_u32 iss = table()->vars.iss;
    g_now = NOW + 40u;
    receive_with((TcpOutBuildArgs){.seq = IRS,
                                   .ack = iss + 1u,
                                   .flags = IDEMIP_TCP_SYN | IDEMIP_TCP_ACK,
                                   .wnd = 0x4000u,
                                   .mss = 1460u,
                                   .ws = 7u,
                                   .tsval = 99u,
                                   .tsecr = 1u,
                                   .opts = IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_WS | IDEMIP_TCP_OUT_OPT_TS |
                                           IDEMIP_TCP_OUT_OPT_SACK_PERM},
                 0u);
    const TcpPcbCtl *const ctl = loaded(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, table()->state);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, ctl->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT32(40u, ctl->srtt);
    TEST_ASSERT_EQUAL_UINT8(7u, ctl->snd_scale);
    TEST_ASSERT_EQUAL_UINT8(2u, ctl->rcv_scale);
    // RFC 5681 sec 3.1 has 4 segments for an SMSS of at most 1095 octets. The timestamps take 12 octets.
    TEST_ASSERT_EQUAL_UINT32(4u * (IDEMIP_TCP_MSS - 12u), ctl->cwnd);
    flush();
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent got = sent(1u);
    expect_numbers(&got, iss + 1u, IRS + 1u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_IN_OPT_TS, options_of(&got).present);
    TEST_ASSERT_EQUAL_UINT32(99u, options_of(&got).tsecr);
    tick_at(NOW + 100000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(2u, g_logged, "the SYN came again");
}

// RFC 9293 sec 3.10.7.2: the SYN of a listener gets "<SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>", which comes again until its
// ACK is there. RFC 7323 sec 2.2 and sec 3.2 and RFC 2018 sec 2 have it answer with the options of the SYN.
//
// RFC 5681 sec 3.1: "the initial window used by a sender after a correctly transmitted SYN MUST be one segment
// consisting of at most SMSS bytes."
// RFC 7323 sec 2.3: "it SHOULD send its own Window Scale option in the <SYN,ACK> segment."
//
// RFC 3390 sec 1: "If the SYN or SYN/ACK is lost, the initial window used by a sender after a correctly transmitted SYN
// MUST be one segment consisting of MSS bytes."
void test_a_listener_answers_and_comes_again(void)
{
    static const embed_u16 offers[] = {0u, IDEMIP_TCP_OUT_OPT_WS, IDEMIP_TCP_OUT_OPT_TS, IDEMIP_TCP_OUT_OPT_SACK_PERM,
                                       IDEMIP_TCP_OUT_OPT_WS | IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK_PERM};
    static const embed_u8 want[] = {0u, IDEMIP_TCP_IN_OPT_WS, IDEMIP_TCP_IN_OPT_TS, IDEMIP_TCP_IN_OPT_SACK_PERM,
                                    IDEMIP_TCP_IN_OPT_WS | IDEMIP_TCP_IN_OPT_TS | IDEMIP_TCP_IN_OPT_SACK_PERM};
    for (unsigned i = 0u; i < EMBED_SIZEOF(want); i++)
    {
        setUp();
        table()->listen_args =
            (TcpPcbListenArgs){.ip = g_local4, .port = LOCAL_PORT, .backlog = 1u, .ip_version = 4u, .rcv_wnd = 0xFFFFu};
        TcpPcb.listen(pcb_mem);
        receive_with(
            (TcpOutBuildArgs){.seq = 300u, .flags = IDEMIP_TCP_SYN, .wnd = 0x4000u, .tsval = 5u, .opts = offers[i]},
            0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, dispatch()->pcb_kind);
        TEST_ASSERT_EQUAL_HEX32(0u, dispatch()->tcp_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_RST));
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const embed_u16 pcb = dispatch()->pcb;
        (void)loaded(pcb);
        const embed_u32 iss = table()->vars.iss;
        for (unsigned k = 0u; k < 2u; k++)
        {
            const Sent got = sent(k);
            expect_numbers(&got, iss, 301u, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK);
            TEST_ASSERT_EQUAL_HEX8(want[i] | IDEMIP_TCP_IN_OPT_MSS, options_of(&got).present);
            const embed_bool stamped = (embed_bool)((want[i] & IDEMIP_TCP_IN_OPT_TS) != 0u);
            TEST_ASSERT_EQUAL_UINT32(stamped ? 5u : 0u, options_of(&got).tsecr);
            tick_at(NOW + IDEMIP_TCP_RTO_INIT_MS);
            TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        }
        receive_with((TcpOutBuildArgs){.seq = 301u,
                                       .ack = iss + 1u,
                                       .flags = IDEMIP_TCP_ACK,
                                       .wnd = 0x4000u,
                                       .tsval = 6u,
                                       .opts = offers[i] & IDEMIP_TCP_OUT_OPT_TS},
                     0u);
        const TcpPcbCtl *const ctl = loaded(pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, table()->state);
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, ctl->rtx_deadline);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctl->srtt, "RFC 6298 sec 3 has no sample of a segment that went twice");
        // RFC 5681 sec 3.1 has one segment after a SYN,ACK that was lost.
        const embed_bool stamps = (embed_bool)((offers[i] & IDEMIP_TCP_OUT_OPT_TS) != 0u);
        TEST_ASSERT_EQUAL_UINT32(stamps ? IDEMIP_TCP_MSS - 12u : IDEMIP_TCP_MSS, ctl->cwnd);
        tearDown();
    }
}

// RFC 9293 sec 3.5 Figure 7, the simultaneous open: a SYN in SYN-SENT gets the SYN,ACK of this end.
void test_two_syns_that_cross_get_their_answers(void)
{
    const embed_u16 pcb = opening();
    TcpOut.connect(work);
    (void)loaded(pcb);
    const embed_u32 iss = table()->vars.iss;
    receive_with((TcpOutBuildArgs){.seq = IRS, .flags = IDEMIP_TCP_SYN, .wnd = 0x4000u, .opts = IDEMIP_TCP_OUT_OPT_WS},
                 0u);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent got = sent(1u);
    expect_numbers(&got, iss, IRS + 1u, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_IN_OPT_MSS | IDEMIP_TCP_IN_OPT_WS, options_of(&got).present);
    // The ACK is for either of the two, so it gives no sample (RFC 6298 sec 3).
    g_now = NOW + 70u;
    receive(IRS + 1u, iss + 1u, IDEMIP_TCP_ACK, 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, loaded(pcb)->srtt);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, table()->state);
}

// RFC 9293 sec 3.8.4: the idle interval of a connection with keep-alives starts with the connection.
void test_the_keep_alive_interval_starts_with_the_connection(void)
{
    const embed_u16 pcb = opening();
    table()->opt_args = (TcpPcbOptArgs){.index = pcb, .ttl = 64u, .keepalive = EMBED_TRUE, .keep_idle_ms = 9000u};
    TcpPcb.opt(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->keep_deadline);
    receive(IRS, table()->vars.iss + 1u, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, 0u);
    TEST_ASSERT_EQUAL_UINT32(NOW + 9000u, loaded(pcb)->keep_deadline);
}

#if IDEMIP_ENABLE_TCP_FASTOPEN
// The SYN,ACK of @p pcb found no place and goes at the next tick, as the first one.
static void owe_the_syn_ack(embed_u16 pcb)
{
    (void)loaded(pcb);
    table()->ctl.nrtx = 0u;
    table()->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_SYN_OWED;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
}
#endif

// RFC 7413 sec 4.2.2: a cookie request gets its cookie in the SYN,ACK. "If the SYN-ACK timer fires, the server SHOULD
// retransmit a SYN-ACK segment with neither data nor Fast Open options for compatibility reasons." The options do not
// hold a cookie beside a signature.
void test_a_cookie_request_gets_its_cookie(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    const TcpPcbListenArgs listener = {.ip = g_local4,
                                       .port = LOCAL_PORT,
                                       .backlog = 2u,
                                       .ip_version = 4u,
                                       .rcv_wnd = 0xFFFFu,
                                       .fastopen = EMBED_TRUE};
    table()->listen_args = listener;
    TcpPcb.listen(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    const TcpOutBuildArgs syn = {.seq = 300u,
                                 .flags = IDEMIP_TCP_SYN,
                                 .wnd = 0x4000u,
                                 .opts = IDEMIP_TCP_OUT_OPT_FASTOPEN | IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_WS |
                                         IDEMIP_TCP_OUT_OPT_SACK_PERM};
    receive_with(syn, 0u);
    const embed_u16 pcb = dispatch()->pcb;
    tick_at(NOW + IDEMIP_TCP_RTO_INIT_MS);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent answered = sent(0u);
    const TcpInOpts given = options_of(&answered);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_IN_OPT_FASTOPEN, given.present & IDEMIP_TCP_IN_OPT_FASTOPEN);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, given.fastopen_len);
    const Sent repeated = sent(1u);
    TEST_ASSERT_EQUAL_HEX8(given.present & ~IDEMIP_TCP_IN_OPT_FASTOPEN, options_of(&repeated).present);
    // Without the key, and then without the generator, a SYN,ACK goes with no cookie.
    TcpIsn.reset(isn_mem);
    owe_the_syn_ack(pcb);
    loaded(pcb);
    tick_at(table()->ctl.rtx_deadline);
    const Sent keyless = sent(2u);
    TEST_ASSERT_EQUAL_HEX8(0u, options_of(&keyless).present & IDEMIP_TCP_IN_OPT_FASTOPEN);
    io()->bind_args.tcp_isn = EMBED_NULL;
    TcpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    owe_the_syn_ack(pcb);
    loaded(pcb);
    tick_at(table()->ctl.rtx_deadline);
    const Sent alone = sent(3u);
    TEST_ASSERT_EQUAL_HEX8(0u, options_of(&alone).present & IDEMIP_TCP_IN_OPT_FASTOPEN);
    tcp_up();
    dispatch_up();
    table()->listen_args = listener;
    TcpPcb.listen(pcb_mem);
    g_logged = 0u;
    // A SYN with no option gets none.
    TcpOutBuildArgs plain = syn;
    plain.opts = 0u;
    receive_with(plain, 0u);
    const Sent bare = sent(0u);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_IN_OPT_MSS, options_of(&bare).present);
#if IDEMIP_ENABLE_TCP_AO
    // The TCB of the SYN has the signature from here on.
    TcpPcbCtl *const ctl = &table()->ctl;
    (void)loaded(dispatch()->pcb);
    TcpAoIo *const keys = IDEMIP_TCP_AO_IO(ao_mem);
    static const embed_u8 secret[16] = {0x61u, 0x62u, 0x63u};
    keys->key_args = (TcpAoKeyArgs){.key = secret,
                                    .remote_ip = g_peer4,
                                    .key_len = EMBED_SIZEOF(secret),
                                    .ip_version = 4u,
                                    .send_id = 61u,
                                    .recv_id = 84u};
    TcpAo.add(ao_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, keys->status);
    ctl->ao = (TcpPcbAo){.on = EMBED_TRUE, .send_id = 61u, .recv_id = 84u};
    ctl->tx |= (embed_u8)IDEMIP_TCP_TX_COOKIE | (embed_u8)IDEMIP_TCP_TX_WS_OK | (embed_u8)IDEMIP_TCP_TX_SYN_OWED;
    ctl->flags |= (embed_u16)(IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK);
    TcpPcb.store(pcb_mem);
    tick_at(ctl->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent signed_one = sent(1u);
    TEST_ASSERT_EQUAL_HEX8(SYN_OPTIONS, options_of(&signed_one).present);
#endif
#endif
}

// RFC 7413 sec 4.2.2 step 4: "Buffer the data and notify the application." So the application takes the data before the
// connection is ESTABLISHED, and the window opens. The peer can have no connection yet, so no segment goes for the
// window until the connection is there.
// RFC 7413 sec 4.2.2: "If the FastOpened flag is set, the server MUST follow [RFC5681] (based on [RFC3390]) to set the
// initial congestion window for sending more data packets."
void test_an_application_takes_the_data_of_a_syn(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    table()->listen_args = (TcpPcbListenArgs){
        .ip = g_local4, .port = LOCAL_PORT, .backlog = 2u, .ip_version = 4u, .rcv_wnd = 60u, .fastopen = EMBED_TRUE};
    TcpPcb.listen(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(isn_mem);
    isn->gen_args = (TcpIsnGenArgs){.local_ip = g_local4,
                                    .remote_ip = g_peer4,
                                    .now_ms = g_now,
                                    .local_port = LOCAL_PORT,
                                    .remote_port = PEER_PORT,
                                    .ip_version = 4u};
    TcpIsn.fastopen_cookie(isn_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, isn->status);
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_BYTES];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = cookie, .src = isn->fastopen_args.cookie, .bytes = EMBED_SIZEOF(cookie));
    receive_with((TcpOutBuildArgs){.seq = IRS,
                                   .flags = IDEMIP_TCP_SYN,
                                   .wnd = 0x4000u,
                                   .len = 50u,
                                   .fastopen_cookie = cookie,
                                   .fastopen_len = EMBED_SIZEOF(cookie),
                                   .opts = IDEMIP_TCP_OUT_OPT_FASTOPEN},
                 0u);
    const embed_u16 pcb = dispatch()->pcb;
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, (loaded(pcb), table()->state));
    TEST_ASSERT_EQUAL_UINT32(IRS + 51u, table()->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent answered = sent(0u);
    TEST_ASSERT_EQUAL_HEX16_MESSAGE(10u, idemip_tcp_window(answered.seg), "the data of the SYN is in the buffer");
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .len = 51u, .now_ms = g_now};
    TcpOut.taken(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "the SYN had 50 octets");
    io()->run_args.len = 50u;
    TcpOut.taken(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT32(60u, (loaded(pcb), table()->vars.rcv_wnd));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(g_now, table()->ctl.ack_deadline, "the peer stopped, so the update does not wait");
    tick_at(g_now + 1u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, g_logged, "the peer has no connection yet");
    // A tick leaves another TCB in the operand block, so the numbers of this one come out of the table again.
    (void)loaded(pcb);
    const embed_u32 first = table()->vars.iss + 1u;
    receive(IRS + 51u, first, IDEMIP_TCP_ACK, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, (loaded(pcb), table()->state));
    tick_at(g_now + 1u);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent update = sent(1u);
    expect_numbers(&update, first, IRS + 51u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_HEX16(60u, idemip_tcp_window(update.seg));
    // The SYN has no MSS option, so SMSS is the default, and RFC 5681 sec 3.1 has 4 segments for it.
    TEST_ASSERT_EQUAL_UINT32(4u * (embed_u32)IDEMIP_TCP_MSS_DEFAULT_IP4, loaded(pcb)->cwnd);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// A SYN that is due again and finds no place stays due, with no backoff.
void test_a_syn_that_comes_again_waits_for_its_place(void)
{
    const embed_u16 pcb = opening();
    TcpOut.connect(work);
    g_room = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        reply_args_of_a_reset();
        TcpOut.reply(work);
    }
    tick_at(NOW + IDEMIP_TCP_RTO_INIT_MS);
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->nrtx);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_RETRANS_SEGS));
    g_room = 100u;
    tick_at(NOW + IDEMIP_TCP_RTO_INIT_MS + 1u);
    TEST_ASSERT_EQUAL_UINT8(1u, loaded(pcb)->nrtx);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_RETRANS_SEGS));
    TEST_ASSERT_EQUAL_UINT32(NOW + (3u * IDEMIP_TCP_RTO_INIT_MS) + 1u, table()->ctl.rtx_deadline);
}

// A SYN that finds no place goes at the next tick. The OPEN is done, and no backoff counts.
void test_a_syn_waits_for_its_place(void)
{
    g_room = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        reply_args_of_a_reset();
        TcpOut.reply(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
    const embed_u16 pcb = opening();
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, (loaded(pcb), table()->state));
    g_room = 100u;
    tick_at(NOW + 1u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    (void)loaded(pcb);
    const Sent got = sent(IDEMIP_OUTPUT_DATAGRAMS);
    expect_numbers(&got, table()->vars.iss, 0u, IDEMIP_TCP_SYN);
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->nrtx);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_RETRANS_SEGS));
    TEST_ASSERT_EQUAL_UINT32(NOW + 1u + IDEMIP_TCP_RTO_INIT_MS, table()->ctl.rtx_deadline);
}

// An OPEN needs a TCB in CLOSED with two sockets, a window, a generator with a seed, and a path.
void test_an_active_open_refuses_what_it_cannot_do(void)
{
    io()->run_args = (TcpOutRunArgs){.pcb = IDEMIP_TCP_PCBS, .rcv_wnd = WINDOW, .now_ms = NOW};
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    const embed_u16 pcb = opening();
    io()->run_args.rcv_wnd = 0u;
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->run_args.rcv_wnd = WINDOW;
    TcpIsn.reset(isn_mem);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->bind_args.tcp_isn = EMBED_NULL;
    TcpOut.bind(work);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, (loaded(pcb), table()->state));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_ACTIVE_OPENS));
    tcp_up();
    const embed_u16 lost = opening();
    static const embed_u8 far[IDEMIP_TCP_PCB_ADDR_BYTES] = {198u, 51u, 100u, 7u};
    table()->addr.connect = (TcpPcbAddrArgs){.ip = far, .port = PEER_PORT, .index = lost};
    TcpPcb.connect(pcb_mem);
    TcpOut.connect(work); // no gateway is there
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    table()->pcb_args.index = lost;
    TcpPcb.close(pcb_mem);
    const embed_u16 other = opening();
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TcpOut.connect(work); // RFC 9293 sec 3.10.1 has "error: connection already exists" for each other state
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    (void)other;
}

// --- the data path ------------------------------------------------------------------

#define PEER_WINDOW 0x8000u
#define SEG IDEMIP_TCP_MSS

static embed_u8 g_bulk[10u * IDEMIP_TCP_MSS];
static embed_u32 g_first; // the sequence number of the first data octet

static void expect_data(unsigned index, embed_u32 offset, embed_u16 len, embed_u16 flags);
static void fill_the_send_path(void);
static void empty_the_send_path(void);

// A connection that an active OPEN made. The peer answered with @p opts and a window of @p wnd. The log is empty.
static embed_u16 established(embed_u16 opts, embed_u16 wnd)
{
    const embed_u16 pcb = opening();
    table()->opt_args = (TcpPcbOptArgs){.index = pcb, .ttl = 64u, .r2 = IDEMIP_TCP_R1 + 1u};
    TcpPcb.opt(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    TcpOut.connect(work);
    (void)loaded(pcb);
    g_first = table()->vars.iss + 1u;
    receive_with((TcpOutBuildArgs){.seq = IRS,
                                   .ack = g_first,
                                   .flags = IDEMIP_TCP_SYN | IDEMIP_TCP_ACK,
                                   .wnd = wnd,
                                   .mss = 1460u,
                                   .opts = (embed_u16)(opts | IDEMIP_TCP_OUT_OPT_MSS)},
                 0u);
    flush();
    g_logged = 0u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_bulk); i++)
    {
        // Explicit cast narrows a pattern that differs between two octets that are near.
        g_bulk[i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, (loaded(pcb), table()->state));
    return pcb;
}

static IdemIpStatus write_at(embed_u16 pcb, embed_u32 offset, embed_u16 len)
{
    io()->run_args = (TcpOutRunArgs){.data = g_bulk + offset, .len = len, .pcb = pcb, .now_ms = g_now};
    TcpOut.write(work);
    return io()->status;
}

static IdemIpStatus close_now(embed_u16 pcb)
{
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .now_ms = g_now};
    TcpOut.close(work);
    return io()->status;
}

#if IDEMIP_ENABLE_TCP_ACCECN

// An active OPEN that asks for AccECN, with 20 octets in its queue. Then the SYN,ACK comes with ECT(0).
static embed_u16 accurate_with_data(void)
{
    const embed_u16 pcb = opening();
    (void)loaded(pcb);
    table()->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    TcpPcb.store(pcb_mem);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 20u));
    (void)loaded(pcb);
    g_first = table()->vars.iss + 1u;
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    return pcb;
}

static void answer_accurate(void)
{
    receive_with((TcpOutBuildArgs){.seq = IRS,
                                   .ack = g_first,
                                   .flags = (embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(2u)),
                                   .wnd = PEER_WINDOW,
                                   .mss = 1460u,
                                   .opts = (embed_u16)IDEMIP_TCP_OUT_OPT_MSS},
                 IDEMIP_ECN_ECT0);
}

// RFC 9768 sec 3.2.2.1: "If an AccECN TCP Client intends to acknowledge the SYN/ACK with a packet that does not satisfy
// these conditions (e.g., it has data to include on the ACK), it SHOULD first send a pure ACK that does satisfy these
// conditions".
//
// RFC 9768 sec 3.2.2.1: "it SHOULD first send a pure ACK that does satisfy these conditions (see Section 5.2), so that
// it can feed back which of the four values of the IP-ECN field arrived on the SYN/ ACK."
void test_a_pure_ack_goes_ahead_of_the_first_data(void)
{
    (void)accurate_with_data();
    answer_accurate();
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    const Sent pure = sent(1u);
    expect_fields(&pure, g_first, IRS + 1u, (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(4u)));
    TEST_ASSERT_EQUAL_UINT16(pure.hdr_len, pure.len);
    expect_data(2u, 0u, 20u, (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH | IDEMIP_TCP_ACE_FLAGS(5u)));
    flush();
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
}

// With no place for the pure ACK, the data waits behind it. The acknowledgment that the batch owes comes last.
void test_the_first_data_waits_for_the_pure_ack(void)
{
    (void)accurate_with_data();
    fill_the_send_path();
    answer_accurate();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    empty_the_send_path();
    const unsigned data = g_logged - 2u;
    const Sent pure = sent(data - 1u);
    expect_fields(&pure, g_first, IRS + 1u, (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(4u)));
    expect_data(data, 0u, 20u, (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH | IDEMIP_TCP_ACE_FLAGS(5u)));
}

#endif // IDEMIP_ENABLE_TCP_ACCECN

static void nodelay(embed_u16 pcb)
{
    table()->opt_args = (TcpPcbOptArgs){.index = pcb, .ttl = 64u, .r2 = IDEMIP_TCP_R1 + 1u, .nodelay = EMBED_TRUE};
    TcpPcb.opt(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
}

static void acknowledge(embed_u32 octets, embed_u32 wnd)
{
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u, .ack = g_first + octets, .flags = IDEMIP_TCP_ACK, .wnd = wnd}, 0u);
}

// Frame @p index has the octets of g_bulk from @p offset.
static void expect_data(unsigned index, embed_u32 offset, embed_u16 len, embed_u16 flags)
{
    const Sent got = sent(index);
    expect_fields(&got, g_first + offset, IRS + 1u, flags);
    TEST_ASSERT_EQUAL_UINT16(len, got.len - got.hdr_len);
    if (len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_bulk + offset, got.seg + got.hdr_len, len);
    }
}

static IdemIpTcpState state_of(embed_u16 pcb)
{
    (void)loaded(pcb);
    return table()->state;
}

// RFC 9293 sec 3.7.4 and sec 3.8.6.2.1: full segments go, and the rest waits for the ACK of them. RFC 9293 sec 3.9.1.2
// MUST-61 has PSH in the last segment of the queue.
void test_data_goes_in_full_segments_and_the_rest_waits(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, (2u * SEG) + 200u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const OutputPath4Args *const asked = &IDEMIP_OUTPUT_IO(output_mem)->path4_args;
    TEST_ASSERT_EQUAL_UINT8(0u, asked->tos);
#if IDEMIP_ENABLE_IP4_SECURITY
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_HEX32(
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32), asked->last);
#endif
    expect_data(0u, 0u, SEG, IDEMIP_TCP_ACK);
    expect_data(1u, SEG, SEG, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT32(NOW + IDEMIP_TCP_RTO_INIT_MS, loaded(pcb)->rtx_deadline);
    g_now = NOW + 30u;
    acknowledge(2u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    expect_data(2u, 2u * SEG, 200u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, (loaded(pcb), table()->info.unsent));
    acknowledge((2u * SEG) + 200u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, table()->info.unsent, "the queue still has the data");
    TEST_ASSERT_EQUAL_UINT32(3u + 2u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
}

// RFC 6298 sec 3: "A TCP implementation MUST take at least one RTT measurement per RTT".
void test_each_round_trip_has_a_measurement(void)
{
    static const embed_u32 trips[] = {200u, 440u, 120u, 1000u};
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    for (embed_u32 i = 0u; i < EMBED_SIZEOF(trips) / EMBED_SIZEOF(trips[0]); i++)
    {
        const embed_u32 before = loaded(pcb)->srtt;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, i * 100u, 100u));
        g_now += trips[i];
        acknowledge((i + 1u) * 100u, PEER_WINDOW);
        const embed_u32 want = (before == 0u) ? trips[i] : (before - (before >> 3) + (trips[i] >> 3));
        TEST_ASSERT_EQUAL_UINT32(want, loaded(pcb)->srtt);
    }
}

// RFC 6298 sec 5: "An implementation MUST manage the retransmission timer(s) in such a way that a segment is never
// retransmitted too early, i.e., less than one RTO after the previous transmission of that segment."
void test_no_segment_goes_again_before_one_rto(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    embed_u32 last = g_now;
    for (unsigned sent_so_far = 1u; sent_so_far < 4u; sent_so_far++)
    {
        const embed_u32 rto = loaded(pcb)->rto;
        TEST_ASSERT_EQUAL_UINT32(last + rto, table()->ctl.rtx_deadline);
        tick_at(last + rto - 1u);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(sent_so_far, g_logged, "a segment went again before its RTO");
        tick_at(last + rto);
        TEST_ASSERT_EQUAL_UINT(sent_so_far + 1u, g_logged);
        last += rto;
    }
}

// An ECN connection with cwnd at one segment, whose first @p acked octets came back with an ECN-Echo.
static embed_u16 echoed_at_one_segment(embed_u16 opts, embed_u16 queued, embed_u16 acked, embed_u16 wnd)
{
    const embed_u16 pcb = established(opts, PEER_WINDOW);
    (void)loaded(pcb);
    table()->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    table()->ctl.cwnd = SEG;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, queued));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    g_now = NOW + 30u;
    receive_with(
        (TcpOutBuildArgs){
            .seq = IRS + 1u, .ack = g_first + acked, .flags = (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), .wnd = wnd},
        0u);
    return pcb;
}

// RFC 3168 sec 6.1.2: "The sending TCP will then be able to send a new packet only when the retransmit timer expires."
// RFC 9438 sec 4.6: "If congestion events indicated by ECN-Echo ACKs persist, a sender with a _cwnd_ of 1 SMSS MUST
// reduce its sending rate even further."
void test_an_ecn_echo_at_one_segment_holds_the_next_one_until_the_timer(void)
{
    static const embed_u16 offers[] = {0u, IDEMIP_TCP_OUT_OPT_SACK_PERM};
    for (unsigned i = 0u; i < EMBED_SIZEOF(offers) / EMBED_SIZEOF(offers[0]); i++)
    {
        setUp();
        const embed_u16 pcb = echoed_at_one_segment(offers[i], 2u * SEG, SEG, PEER_WINDOW);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, g_logged, "a segment went ahead of the timer");
        const embed_u32 rto = loaded(pcb)->rto;
        const embed_u32 due = table()->ctl.rtx_deadline;
        TEST_ASSERT_EQUAL_UINT32(g_now + rto, due);
#if IDEMIP_ENABLE_TCP_PERSIST
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_TCP_PERSIST_NONE, table()->ctl.persist_kind,
                                        "the data waits for one timer alone");
#endif
        tick_at(due - 1u);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        tick_at(due);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        TEST_ASSERT_EQUAL_UINT32(g_first + (2u * SEG), (loaded(pcb), table()->vars.snd_nxt));
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(rto, loaded(pcb)->rto, "no segment was lost, so the RTO does not double");
        TEST_ASSERT_EQUAL_UINT32(SEG, table()->ctl.cwnd);
        if (offers[i] == 0u)
        {
            TEST_ASSERT_EQUAL_UINT32(due + rto, table()->ctl.rtx_deadline);
        }
    }
}

// A peer with an MSS of ten octets and a large window. One call sends IDEMIP_TCP_BURST_SEGS segments, the tick has no
// wait, and its next step sends the rest.
void test_a_small_mss_makes_no_long_call(void)
{
    static const embed_u16 left = 3u;
    const embed_u16 mss = 10u;
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    nodelay(pcb);
    (void)loaded(pcb);
    table()->ctl.mss = mss;
    table()->ctl.cwnd = 0x4000u;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, (embed_u16)((IDEMIP_TCP_BURST_SEGS + left) * mss)));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_BURST_SEGS, g_logged);
    TEST_ASSERT_EQUAL_UINT32(g_first + (IDEMIP_TCP_BURST_SEGS * mss), (loaded(pcb), table()->vars.snd_nxt));
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .now_ms = g_now};
    TcpOut.wait(work);
    TEST_ASSERT_EQUAL_UINT32(0u, io()->until_ms);
    g_logged = 0u;
    tick_at(g_now + 1u); // the tick of this millisecond is done
    TEST_ASSERT_EQUAL_UINT(left, g_logged);
    for (embed_u16 i = 0u; i < left; i++)
    {
        // Explicit cast narrows the flags of the last segment and of each one ahead of it.
        const embed_u16 push = (embed_u16)((i + 1u == left) ? IDEMIP_TCP_PSH : 0u);
        expect_data(i, (embed_u32)(IDEMIP_TCP_BURST_SEGS + i) * mss, mss, (embed_u16)(IDEMIP_TCP_ACK | push));
    }
}

// The segments of a paced case, one hundred octets each, and what its queue has past the burst.
#define PACED_MSS 100u
#define PACED_MORE 3u
#define PACED_QUEUE ((IDEMIP_TCP_PACING_BURST + PACED_MORE) * PACED_MSS)

// A connection with a round trip of 200 ms and a window of twenty segments. A slow start has no ssthresh to stop it.
static embed_u16 paced(embed_bool slow_start, embed_u32 srtt)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    nodelay(pcb);
    (void)loaded(pcb);
    table()->ctl.mss = PACED_MSS;
    table()->ctl.cwnd = 20u * PACED_MSS;
    table()->ctl.ssthresh = slow_start ? 0x40000000u : table()->ctl.cwnd;
    table()->ctl.srtt = srtt;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    return pcb;
}

// The wait that the unit reports for its next work.
static embed_u32 wait_of(embed_u16 pcb)
{
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .now_ms = g_now};
    TcpOut.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->until_ms;
}

// The burst goes at once. Each later segment goes alone, at its time and not one millisecond before it.
static void expect_pace(embed_bool slow_start, embed_u32 gap)
{
    const embed_u16 pcb = paced(slow_start, 200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, PACED_QUEUE));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_PACING_BURST, g_logged);
    for (unsigned i = 0u; i < PACED_MORE; i++)
    {
        TEST_ASSERT_EQUAL_UINT32(gap, wait_of(pcb));
        tick_at(g_now + gap - 1u);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(IDEMIP_TCP_PACING_BURST + i, g_logged, "a segment went before its time");
        tick_at(g_now + 1u);
        TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_PACING_BURST + i + 1u, g_logged);
    }
}

// 125 percent of 2000 octets in 200 ms is 12.5 octets in each millisecond, so 100 octets take 8 ms.
//
// RFC 9937 sec 6.4: "It is RECOMMENDED that implementations use pacing to reduce the burstiness of data traffic."
void test_a_window_goes_out_over_its_round_trip(void)
{
#if IDEMIP_ENABLE_TCP_PACING
    expect_pace(EMBED_FALSE, (100u * 200u * PACED_MSS) / (IDEMIP_TCP_PACING_AVOIDANCE * 20u * PACED_MSS));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_PACING is 0");
#endif
}

// Slow start has two times its window in a round trip, so 100 octets take 5 ms.
//
// RFC 9937 sec 6.4: "It is RECOMMENDED that implementations use pacing to reduce the burstiness of data traffic."
void test_a_slow_start_has_a_pace_that_doubles_its_window(void)
{
#if IDEMIP_ENABLE_TCP_PACING
    expect_pace(EMBED_TRUE, (100u * 200u * PACED_MSS) / (IDEMIP_TCP_PACING_SLOW_START * 20u * PACED_MSS));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_PACING is 0");
#endif
}

// RFC 9937 sec 6.4 has "pacing transmission bursts after restarting from idle" too. A long idle time gives the credit
// of one burst, and no more.
void test_an_idle_time_gives_the_credit_of_one_burst(void)
{
#if IDEMIP_ENABLE_TCP_PACING
    const embed_u16 pcb = paced(EMBED_FALSE, 200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, PACED_MSS));
    acknowledge(PACED_MSS, PEER_WINDOW);
    (void)loaded(pcb);
    table()->ctl.srtt = 200u;
    TcpPcb.store(pcb_mem);
    g_now += 150u; // more than the time of a burst, and less than the RTO that makes the window small
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, PACED_MSS, PACED_QUEUE));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_PACING_BURST, g_logged);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, wait_of(pcb));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_PACING is 0");
#endif
}

// The timer that overrides the silly window rule sends one segment, and each segment behind it keeps its pace. A round
// trip of ten seconds and a window of two segments have 4 seconds between them, which is more than that timer.
void test_the_override_timer_sends_one_paced_segment(void)
{
#if IDEMIP_ENABLE_TCP_PACING && IDEMIP_ENABLE_TCP_PERSIST
    const embed_u16 pcb = paced(EMBED_FALSE, 10000u);
    table()->ctl.cwnd = 2u * PACED_MSS;
    table()->ctl.ssthresh = table()->ctl.cwnd;
    table()->ctl.pace_credit = 0u;
    table()->ctl.pace_ms = g_now;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 2u * PACED_MSS));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, g_logged, "a segment went with no credit");
    tick_at(g_now + IDEMIP_TCP_SWS_OVERRIDE_MS - 1u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    tick_at(g_now + 1u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_PACING or IDEMIP_ENABLE_TCP_PERSIST is 0");
#endif
}

// The clock counts milliseconds. A round trip of 1 ms has more than the queue in one of them, so nothing waits.
void test_a_round_trip_of_one_millisecond_holds_nothing_back(void)
{
    const embed_u16 pcb = paced(EMBED_FALSE, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, PACED_QUEUE));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_PACING_BURST + PACED_MORE, g_logged);
}

// Positive control: with no round-trip time there is no rate, and the same queue goes at once.
void test_a_connection_with_no_round_trip_time_has_no_pace(void)
{
    const embed_u16 pcb = paced(EMBED_FALSE, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, PACED_QUEUE));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_PACING_BURST + PACED_MORE, g_logged);
}

// The same with an empty queue: the timer ends with no segment and no loss, and the next SEND goes at once.
void test_an_ecn_echo_at_one_segment_with_no_data_ends_with_its_timer(void)
{
    const embed_u16 pcb = echoed_at_one_segment(0u, SEG, SEG, PEER_WINDOW);
    const embed_u32 rto = loaded(pcb)->rto;
    const embed_u32 due = table()->ctl.rtx_deadline;
    TEST_ASSERT_EQUAL_UINT32(g_now + rto, due);
    tick_at(due);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT32(rto, table()->ctl.rto);
    TEST_ASSERT_EQUAL_UINT32(SEG, table()->ctl.cwnd);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG, SEG));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
}

// A SEND while the sender waits goes with the timer, and an ACK of the rest with no echo ends the wait.
void test_a_send_waits_with_an_ecn_echo_until_the_rest_is_acknowledged(void)
{
    const embed_u16 pcb = echoed_at_one_segment(0u, SEG, SEG - 100u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG, SEG));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    acknowledge(SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(g_now + loaded(pcb)->rto, table()->ctl.rtx_deadline);
}

// With octets in flight, the timer that expires is the one of a loss: the octets go again, and the wait ends.
void test_the_timer_of_an_ecn_echo_sends_what_is_in_flight_again(void)
{
    static const embed_u16 offers[] = {0u, IDEMIP_TCP_OUT_OPT_SACK_PERM};
    for (unsigned i = 0u; i < EMBED_SIZEOF(offers) / EMBED_SIZEOF(offers[0]); i++)
    {
        setUp();
        const embed_u16 pcb = echoed_at_one_segment(offers[i], 2u * SEG, SEG - 100u, PEER_WINDOW);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const embed_u32 due = loaded(pcb)->rtx_deadline;
        TEST_ASSERT_EQUAL_UINT32(g_now + table()->ctl.rto, due);
#if IDEMIP_ENABLE_TCP_RACK
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_RACK_TIMER_NONE, table()->ctl.rack_timer);
#endif
        tick_at(due - 1u);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        tick_at(due);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        TEST_ASSERT_EQUAL_UINT32(g_first + SEG, (loaded(pcb), table()->vars.snd_nxt));
        g_now = due + 30u;
        acknowledge(SEG, PEER_WINDOW);
        TEST_ASSERT_EQUAL_UINT(3u, g_logged);
        TEST_ASSERT_EQUAL_UINT32(g_first + (2u * SEG), (loaded(pcb), table()->vars.snd_nxt));
    }
}

#if IDEMIP_ENABLE_TCP_PERSIST
// A zero window has the persist timer in place of the retransmission timer, so the wait of the echo ends there.
void test_a_zero_window_ends_the_wait_of_an_ecn_echo(void)
{
    const embed_u16 pcb = echoed_at_one_segment(0u, 2u * SEG, SEG, 0u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_PERSIST_PROBE, table()->ctl.persist_kind);
    acknowledge(SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
}
#endif

// RFC 9293 sec 3.7.4 MUST-17: the application can turn the Nagle algorithm off.
void test_no_segment_waits_with_nagle_off(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    nodelay(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG + 10u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG + 10u, 5u));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    expect_data(1u, SEG, 10u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    expect_data(2u, SEG + 10u, 5u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// RFC 9293 sec 3.8.6.2.1: the octets of more than one write go in one segment, and a write goes back when each octet of
// it is acknowledged.
// RFC 9293 sec 3.10.2: "If the URGENT flag is set, then SND.UP <- SND.NXT and set the urgent pointer in the outgoing
// segments." MUST-31 has urgent data of any length, and MUST-62 the pointer at the octet that follows it.
void test_an_urgent_write_has_the_pointer_in_each_segment(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    nodelay(pcb);
    io()->run_args =
        (TcpOutRunArgs){.data = g_bulk, .len = 2u * SEG, .pcb = pcb, .now_ms = g_now, .urgent = EMBED_TRUE};
    const unsigned before = g_logged;
    TcpOut.write(work);
#if IDEMIP_ENABLE_TCP_URGENT
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(before + 2u, g_logged);
    for (embed_u16 i = 0u; i < 2u; i++)
    {
        // Explicit cast narrows the read to its width.
        const Sent got = sent(before + i);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_URG, got.flags & IDEMIP_TCP_URG);
        TEST_ASSERT_EQUAL_UINT16((2u - i) * SEG, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                       .src = got.seg + IDEMIP_TCP_OFF_URGENT,
                                                                       .width = MMGR_ENDIAN_16));
    }
    // The data behind the urgent data has no pointer.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 2u * SEG, 100u));
    const Sent plain = sent(before + 2u);
    TEST_ASSERT_EQUAL_HEX16(0u, plain.flags & IDEMIP_TCP_URG);
#else
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a build with no urgent mechanism takes no urgent data");
    TEST_ASSERT_EQUAL_UINT(before, g_logged);
#endif
}

// RFC 9293 SHLD-27: the pushes of the SENDs collapse in one segment. An acknowledgment sends the octets that wait, so
// no write waits without a limit (RFC 9293 MUST-60).
void test_short_writes_go_together(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 100u, 150u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 250u, 400u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_data(0u, 0u, 100u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    expect_data(1u, 100u, SEG, IDEMIP_TCP_ACK);
    acknowledge(300u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    embed_u16 held = 0u;
    for (embed_u16 at = (loaded(pcb), table()->info.unsent); at != IDEMIP_TCP_PCB_NONE; at = table()->segment.info.next)
    {
        table()->segment.args.index = at;
        TcpSeg.load(pcb_mem);
        held++;
    }
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1u, held, "only the third write has octets that wait");
    acknowledge(100u + SEG, PEER_WINDOW);
    expect_data(2u, 100u + SEG, 14u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// RFC 7323 sec 5.2: "if the segment causing the <RST> to be generated contains a Timestamps option, the <RST> should
// also contain a Timestamps option." RFC 7323 sec 5.2: "In the <RST> segment, SEG.TSecr SHOULD be set to SEG.TSval from
// the incoming segment and SEG.TSval SHOULD be set to zero."
//
// RFC 7323 sec 3.2: "and SHOULD be sent in an <RST> segment"
void test_a_reset_has_the_timestamp_of_the_segment_that_it_answers(void)
{
    // No connection has the port of the first segment. The second one acknowledges what the SYN of this host is not.
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        if (i != 0u)
        {
            (void)opening();
            TcpOut.connect(work);
            g_logged = 0u;
        }
        for (unsigned stamps = 0u; stamps < 2u; stamps++)
        {
            receive_with((TcpOutBuildArgs){.seq = 300u,
                                           .ack = 900u,
                                           .flags = IDEMIP_TCP_ACK,
                                           .wnd = PEER_WINDOW,
                                           .tsval = 0x12345678u,
                                           .tsecr = 77u,
                                           .opts = (stamps != 0u) ? (embed_u16)IDEMIP_TCP_OUT_OPT_TS : 0u},
                         0u);
            TEST_ASSERT_EQUAL_UINT(stamps + 1u, g_logged);
            const Sent got = sent(stamps);
            TEST_ASSERT_TRUE((idemip_tcp_flags(got.seg) & IDEMIP_TCP_RST) != 0u);
            const TcpInOpts opts = options_of(&got);
            TEST_ASSERT_EQUAL_HEX8((stamps != 0u) ? IDEMIP_TCP_IN_OPT_TS : 0u, opts.present & IDEMIP_TCP_IN_OPT_TS);
            // The reader keeps no TSecr of a segment with no ACK bit, so the octets of the option have the two values.
            if (stamps != 0u)
            {
                // Explicit cast narrows the read to its width.
                const embed_u8 *const option = got.seg + IDEMIP_TCP_HDR_LEN + 2u;
                TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_OPT_TS, option[0]);
                TEST_ASSERT_EQUAL_HEX32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 2u,
                                                                  .width = MMGR_ENDIAN_32));
                TEST_ASSERT_EQUAL_HEX32(
                    0x12345678u,
                    (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + 6u, .width = MMGR_ENDIAN_32));
            }
        }
    }
}

// RFC 9293 sec 3.8.6.2.1 avoids a silly segment at the edge of the window.
//
// RFC 7323 sec 2.4: "The initial transmission MUST be within the window announced by the most recent <ACK>."
void test_the_window_of_the_peer_bounds_the_data(void)
{
    const embed_u16 pcb = established(0u, SEG + 40u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 2u * SEG));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    acknowledge(SEG, SEG);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_data(1u, SEG, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// RFC 9293 sec 3.8.6.1: a zero window gets a probe after the RTO (SHLD-29), the next ones wait longer (SHLD-30), and
// the connection stays while the peer answers (MUST-37).
void test_a_zero_window_gets_probes(void)
{
#if IDEMIP_ENABLE_TCP_PERSIST
    const embed_u16 pcb = established(0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 50u));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    embed_u32 wait = loaded(pcb)->rto;
    embed_u32 at = NOW;
    for (unsigned i = 0u; i < 2u * IDEMIP_TCP_R1; i++)
    {
        tick_at(at + wait - 1u);
        TEST_ASSERT_EQUAL_UINT(i, g_logged);
        at += wait;
        wait = (wait < 30000u) ? wait << 1 : 60000u;
        tick_at(at);
        TEST_ASSERT_EQUAL_UINT(i + 1u, g_logged);
        expect_data(i, 0u, 1u, IDEMIP_TCP_ACK);
        acknowledge(0u, 0u);
        TEST_ASSERT_EQUAL_UINT(i + 1u, g_logged);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb));
    acknowledge(1u, PEER_WINDOW);
    expect_data(2u * IDEMIP_TCP_R1, 1u, 49u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
#endif
}

// RFC 6298 (5.4) to (5.6), and RFC 5681 sec 3.1: after a timeout, one segment goes, and the ACKs then let the others
// out in slow start.
//
// RFC 2018 sec 5: "The data sender MUST retransmit the segment at the left edge of the window after a retransmit
// timeout, whether or not the SACKed bit is on for that segment."
void test_a_timeout_sends_the_lost_segments_again(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 4u * SEG));
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
    const embed_u32 rto = loaded(pcb)->rto;
    tick_at(NOW + rto);
    tick_at(NOW + rto + 1u);
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    expect_data(4u, 0u, SEG, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_RETRANS_SEGS));
    TEST_ASSERT_EQUAL_UINT32(rto << 1, loaded(pcb)->rto);
    acknowledge(SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(7u, g_logged);
    expect_data(5u, SEG, SEG, IDEMIP_TCP_ACK);
    expect_data(6u, 2u * SEG, SEG, IDEMIP_TCP_ACK);
    acknowledge(3u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(8u, g_logged);
    expect_data(7u, 3u * SEG, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    acknowledge(4u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(8u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(rto, table()->ctl.rto >> 1, "RFC 6298 sec 3 has no sample of these ACKs");
}

// RFC 8985 sec 7: with SACK, the last segment goes again before the timeout, and its ACK names the ones that are lost.
// Sec 7.3 (2) has the round trip of the SYN as the sample that the first probe needs.
void test_a_loss_probe_goes_before_the_timeout(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 4u * SEG));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    const embed_u32 due = table()->ctl.rack_deadline;
    TEST_ASSERT_LESS_THAN_UINT32(NOW + table()->ctl.rto, due);
    tick_at(due);
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    expect_data(4u, 3u * SEG, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    const embed_u32 end = loaded(pcb)->rtx_deadline;
    TEST_ASSERT_EQUAL_UINT32(due + table()->ctl.rto, end);
    // The probe has no answer either, so the timer sends the first segment, and the ACKs let the others out.
    tick_at(end);
    TEST_ASSERT_EQUAL_UINT(6u, g_logged);
    expect_data(5u, 0u, SEG, IDEMIP_TCP_ACK);
    acknowledge(SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(8u, g_logged);
    expect_data(6u, SEG, SEG, IDEMIP_TCP_ACK);
    expect_data(7u, 2u * SEG, SEG, IDEMIP_TCP_ACK);
    acknowledge(3u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(9u, g_logged);
    expect_data(8u, 3u * SEG, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    acknowledge(4u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.rack_deadline);
#endif
}

// The probe names a loss: the peer holds the last segment, and RFC 8985 sec 6.2 marks the ones before it.
void test_the_answer_of_a_loss_probe_starts_the_recovery(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 4u * SEG));
    const embed_u32 due = loaded(pcb)->rack_deadline;
    tick_at(due);
    g_now = due + 5u;
    IDEMIP_TCP_OUT_IO(peer_mem)->ctl.sack_left[0] = g_first + (3u * SEG);
    IDEMIP_TCP_OUT_IO(peer_mem)->ctl.sack_right[0] = g_first + (4u * SEG);
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first,
                                   .flags = IDEMIP_TCP_ACK,
                                   .wnd = PEER_WINDOW,
                                   .sack_blocks = 1u,
                                   .opts = IDEMIP_TCP_OUT_OPT_SACK},
                 0u);
    tick_at(due + 50u);
    TEST_ASSERT_GREATER_THAN_UINT(5u, g_logged);
    expect_data(5u, 0u, SEG, IDEMIP_TCP_ACK);
    TEST_ASSERT_NOT_EQUAL_HEX16(0u, loaded(pcb)->flags & IDEMIP_TCP_CTL_RECOVERY);
#endif
}

// RFC 5681 sec 3.2 and RFC 6582 sec 3.2: the third duplicate ACK sends the first segment again, and a partial ACK sends
// the next one.
//
// RFC 5681 sec 3.2: "The TCP sender SHOULD use the "fast retransmit" algorithm to detect and repair loss, based on
// incoming duplicate ACKs."
void test_three_duplicate_acks_send_the_segment_again(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    // RFC 6582 sec 3.2 step 1 has recover at the ISS, so an ACK of data comes first.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG));
    acknowledge(SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG, 4u * SEG));
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    for (unsigned i = 0u; i < 2u; i++)
    {
        acknowledge(SEG, PEER_WINDOW);
        TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    }
    acknowledge(SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(6u, g_logged);
    expect_data(5u, SEG, SEG, IDEMIP_TCP_ACK);
    acknowledge(3u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(7u, g_logged);
    expect_data(6u, 3u * SEG, SEG, IDEMIP_TCP_ACK);
    acknowledge(5u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(7u, g_logged);
    TEST_ASSERT_EQUAL_HEX16(0u, loaded(pcb)->flags & IDEMIP_TCP_CTL_RECOVERY);
}

// RFC 5681 sec 2: an ACK is a duplicate when "the incoming acknowledgment carries no data", and when its window is the
// last one. The data of a peer that sends too, and its window updates, start no fast retransmit.
void test_data_and_window_updates_are_no_duplicate_acks(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG));
    acknowledge(SEG, 0x4000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG, 4u * SEG));
    for (embed_u32 i = 0u; i < 5u; i++)
    {
        receive(IRS + 1u + (10u * i), g_first + SEG, IDEMIP_TCP_ACK, 10u);
    }
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->dupacks);
    for (embed_u32 i = 1u; i < 6u; i++)
    {
        receive_with((TcpOutBuildArgs){.seq = IRS + 51u,
                                       .ack = g_first + SEG,
                                       .flags = IDEMIP_TCP_ACK,
                                       .wnd = (embed_u16)(0x4000u + (100u * i))},
                     0u);
    }
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->dupacks);
    TEST_ASSERT_EQUAL_HEX16(0u, table()->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_RETRANS_SEGS));
}

// The answer to a window probe says that the window is shut, and not that a segment is lost.
void test_the_answers_to_probes_are_no_duplicate_acks(void)
{
#if IDEMIP_ENABLE_TCP_PERSIST
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG));
    acknowledge(SEG, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG, 100u));
    const embed_u32 cwnd = loaded(pcb)->cwnd;
    for (unsigned i = 0u; i < 5u; i++)
    {
        tick_at(loaded(pcb)->persist_deadline);
        acknowledge(SEG, 0u);
    }
    TEST_ASSERT_EQUAL_UINT(1u + 5u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(cwnd, loaded(pcb)->cwnd);
    TEST_ASSERT_EQUAL_HEX16(0u, table()->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
#endif
}

// RFC 6675 sec 5, or RFC 8985 sec 6.2: the SACK blocks name the one segment that is lost, and it alone goes again.
//
// RFC 2018 sec 8: "the sender MUST NOT discard data before it is acknowledged by the Acknowledgment Number field in the
// TCP header."
// RFC 6675 sec 4: "SACKed data MUST NOT be removed from the TCP's retransmission buffer until the data is cumulatively
// acknowledged"
void test_the_sack_blocks_name_the_lost_segment(void)
{
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 4u * SEG));
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
    g_now = NOW + 50u;
    TcpPcbCtl *const theirs = &IDEMIP_TCP_OUT_IO(peer_mem)->ctl;
    for (unsigned i = 2u; i <= 4u; i++)
    {
        theirs->sack_left[0] = g_first + SEG;
        theirs->sack_right[0] = g_first + (i * SEG);
        receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                       .ack = g_first,
                                       .flags = IDEMIP_TCP_ACK,
                                       .wnd = PEER_WINDOW,
                                       .sack_blocks = 1u,
                                       .opts = IDEMIP_TCP_OUT_OPT_SACK},
                     0u);
    }
    tick_at(NOW + 100u);
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    expect_data(4u, 0u, SEG, IDEMIP_TCP_ACK);
    // The data that a block names stays in the queue, and the Acknowledgment Number alone takes it out.
    (void)loaded(pcb);
    embed_u32 kept = 0u;
    for (embed_u16 at = table()->info.unsent; at != IDEMIP_TCP_PCB_NONE; at = table()->segment.info.next)
    {
        table()->segment.args.index = at;
        TcpSeg.load(pcb_mem);
        kept += table()->segment.info.len;
    }
    TEST_ASSERT_EQUAL_UINT32(4u * SEG, kept);
    acknowledge(4u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, table()->info.unsent);
}

// RFC 6675 sec 5.1: after a timeout, the blocks of the ACKs name what the peer has, and only the rest goes again.
//
// RFC 6675 sec 5.1: "a SACK TCP sender SHOULD utilize all SACK information made available during the loss recovery
// following an RTO."
// RFC 6675 sec 5.1: "Update () SHOULD continue to be used appropriately upon receipt of ACKs."
// RFC 6675 sec 5.1: "a TCP sender SHOULD use this SACK information when determining what data should be sent in each
// segment following an RTO."
void test_the_blocks_after_a_timeout_name_what_does_not_go_again(void)
{
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 4u * SEG));
#if IDEMIP_ENABLE_TCP_RACK
    tick_at(loaded(pcb)->rack_deadline); // the loss probe
#endif
    tick_at(loaded(pcb)->rtx_deadline);
    const unsigned first = g_logged;
    expect_data(first - 1u, 0u, SEG, IDEMIP_TCP_ACK);
    TcpPcbCtl *const theirs = &IDEMIP_TCP_OUT_IO(peer_mem)->ctl;
    theirs->sack_left[0] = g_first + (2u * SEG);
    theirs->sack_right[0] = g_first + (3u * SEG);
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first + SEG,
                                   .flags = IDEMIP_TCP_ACK,
                                   .wnd = PEER_WINDOW,
                                   .sack_blocks = 1u,
                                   .opts = IDEMIP_TCP_OUT_OPT_SACK},
                 0u);
    acknowledge(3u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(first + 2u, g_logged);
    expect_data(first, SEG, SEG, IDEMIP_TCP_ACK);
    expect_data(first + 1u, 3u * SEG, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    acknowledge(4u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
}

// RFC 9293 sec 3.7.1: "for each segment sent, the sender should adjust the data length accordingly". A SACK option
// takes octets of the probe, and RFC 8985 sec 7.3 has the probe end at SND.NXT.
void test_a_loss_probe_with_an_option_ends_at_the_last_octet(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 4u * SEG));
    dispatch()->if_args = (DispatchIfArgs){.index = 0u}; // the queue holds a frame of no ring
    Dispatch.if_bind(dispatch_mem);
    g_desc = 1u;
    receive(IRS + 101u, g_first, IDEMIP_TCP_ACK, 10u);
    flush();
    const unsigned before = g_logged;
    const Sent duplicate = sent(before - 1u);
    expect_block(&duplicate, 0u, IRS + 101u, IRS + 111u);
    tick_at(loaded(pcb)->rack_deadline);
    TEST_ASSERT_EQUAL_UINT(before + 1u, g_logged);
    const Sent got = sent(before);
    expect_block(&got, 0u, IRS + 101u, IRS + 111u);
    const embed_u16 len = (embed_u16)(got.len - got.hdr_len);
    TEST_ASSERT_EQUAL_UINT32(g_first + (4u * SEG), idemip_tcp_seq(got.seg) + len);
    TEST_ASSERT_EQUAL_UINT16(SEG - 12u, len);
    // The ACK of all of it leaves no segment in the table.
    acknowledge(4u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->rack_count);
#endif
}

// RFC 6298 sec 3 takes a sample from a retransmitted segment "when the TCP timestamp option [JBB92] is employed", so
// the RTO comes back down with the first ACK.
//
// RFC 7323 sec 4.2: "an implementation SHOULD try to adhere to the spirit of the history specified in [RFC6298]."
void test_a_stamped_ack_of_a_retransmission_is_a_sample(void)
{
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_TS, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    const embed_u32 rto = loaded(pcb)->rto;
    tick_at(NOW + rto);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(rto << 1, loaded(pcb)->rto);
    const Sent again = sent(1u);
    g_now += 40u;
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first + 100u,
                                   .flags = IDEMIP_TCP_ACK,
                                   .wnd = PEER_WINDOW,
                                   .tsval = 7u,
                                   .tsecr = options_of(&again).tsval,
                                   .opts = IDEMIP_TCP_OUT_OPT_TS},
                 0u);
    TEST_ASSERT_EQUAL_UINT32(g_first + 100u, (loaded(pcb), table()->vars.snd_una));
    TEST_ASSERT_EQUAL_UINT32(rto, table()->ctl.rto);
}

// RFC 9293 sec 3.6 and Figure 12: the CLOSE, FIN-WAIT-1, FIN-WAIT-2, TIME-WAIT and the end after 2 MSL.
void test_a_close_sends_the_fin_and_lingers(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, close_now(pcb));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_FIN_WAIT_1, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_data(1u, 100u, 0u, IDEMIP_TCP_ACK | IDEMIP_TCP_FIN);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, close_now(pcb), "sec 3.10.4: connection closing");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, write_at(pcb, 100u, 1u));
    acknowledge(100u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_FIN_WAIT_1, state_of(pcb));
    acknowledge(101u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_FIN_WAIT_2, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.rtx_deadline);
    receive_with(
        (TcpOutBuildArgs){.seq = IRS + 1u, .ack = g_first + 101u, .flags = IDEMIP_TCP_ACK | IDEMIP_TCP_FIN, .wnd = 9u},
        0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_TIME_WAIT, state_of(pcb));
    const embed_u32 end = table()->ctl.time_wait_deadline;
    tick_at(end - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_TIME_WAIT, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    tick_at(end);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_OUT_EV_CLOSED, g_events);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
}

// RFC 9293 sec 3.10.4: the FIN goes after the data that waits. FIN-WAIT-2 needs the ACK of the FIN itself.
void test_a_close_waits_for_the_queue(void)
{
    const embed_u16 pcb = established(0u, SEG);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG + 60u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, close_now(pcb));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_FIN_WAIT_1, state_of(pcb));
    acknowledge(SEG, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_STATE_FIN_WAIT_1, state_of(pcb), "the FIN did not go out yet");
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    acknowledge(SEG, SEG);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_data(1u, SEG, 60u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH | IDEMIP_TCP_FIN);
    // The FIN is lost, so the timer sends it again with its data.
    const embed_u32 due = loaded(pcb)->rtx_deadline;
#if IDEMIP_ENABLE_TCP_RACK
    TEST_ASSERT_NOT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, due);
#endif
    tick_at(due);
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    expect_data(2u, SEG, 60u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH | IDEMIP_TCP_FIN);
    acknowledge(SEG + 60u, SEG);
    tick_at(loaded(pcb)->rtx_deadline);
    expect_data(g_logged - 1u, SEG + 60u, 0u, IDEMIP_TCP_ACK | IDEMIP_TCP_FIN);
    acknowledge(SEG + 61u, SEG);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_FIN_WAIT_2, state_of(pcb));
}

// RFC 9293 sec 3.10.4, CLOSE-WAIT: the FIN goes, LAST-ACK, and its ACK ends the connection.
void test_a_close_after_the_fin_of_the_peer(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    receive_with(
        (TcpOutBuildArgs){.seq = IRS + 1u, .ack = g_first, .flags = IDEMIP_TCP_ACK | IDEMIP_TCP_FIN, .wnd = 0x4000u},
        0u);
    flush();
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSE_WAIT, state_of(pcb));
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, close_now(pcb));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_LAST_ACK, state_of(pcb));
    const Sent got = sent(0u);
    expect_numbers(&got, g_first, IRS + 2u, IDEMIP_TCP_ACK | IDEMIP_TCP_FIN);
    receive_with((TcpOutBuildArgs){.seq = IRS + 2u, .ack = g_first + 1u, .flags = IDEMIP_TCP_ACK, .wnd = 0x4000u}, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.rtx_deadline);
}

// RFC 9293 sec 3.10.4: a CLOSE in SYN-SENT deletes the TCB, and one in SYN-RECEIVED waits for ESTABLISHED.
void test_a_close_before_the_connection(void)
{
    const embed_u16 pcb = opening();
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, close_now(pcb), "sec 3.10.4: connection does not exist");
    io()->run_args.rcv_wnd = WINDOW;
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, close_now(pcb));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    tick_at(NOW + 5000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    table()->pcb_args.index = pcb;
    TcpPcb.close(pcb_mem);

    table()->listen_args =
        (TcpPcbListenArgs){.ip = g_local4, .port = LOCAL_PORT, .backlog = 1u, .ip_version = 4u, .rcv_wnd = 0xFFFFu};
    TcpPcb.listen(pcb_mem);
    receive_with((TcpOutBuildArgs){.seq = IRS, .flags = IDEMIP_TCP_SYN, .wnd = 0x4000u}, 0u);
    const embed_u16 taken = dispatch()->pcb;
    (void)loaded(taken);
    g_first = table()->vars.iss + 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(taken, 0u, 20u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, close_now(taken));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, close_now(taken));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, write_at(taken, 20u, 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, state_of(taken));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    acknowledge(0u, 0x4000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_FIN_WAIT_1, state_of(taken));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    expect_data(2u, 0u, 20u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH | IDEMIP_TCP_FIN);
}

// RFC 9293 sec 3.10.5: "<SEQ=SND.NXT><CTL=RST>", and each SEND in the queue goes back.
void test_an_abort_sends_a_reset(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .now_ms = g_now};
    TcpOut.abort(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent got = sent(1u);
    expect_numbers(&got, g_first + 100u, 0u, IDEMIP_TCP_RST);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, table()->info.unsent);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TcpOut.abort(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// --- the advice to IP -----------------------------------------------------------------------------------

static void neighbor_is(IdemIpNd6State state)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(nd_mem);
    nd->neighbor_args = (Nd6NeighborArgs){.addr = g_peer6, .lladdr = g_peer_mac, .state = state};
    Nd6Cache.neighbor_find(nd_mem);
    if (nd->status == IDEMIP_OK)
    {
        nd->neighbor_args.index = nd->neighbor;
        Nd6Cache.neighbor_remove(nd_mem);
    }
    Nd6Cache.neighbor_set(nd_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
}

static IdemIpNd6State neighbor_state(void)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(nd_mem);
    nd->neighbor_args.addr = g_peer6;
    Nd6Cache.neighbor_find(nd_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    return nd->state;
}

// RFC 4861 sec 7.3.1: "When available, this upper-layer information SHOULD be used." The ACK of new data is that
// information, and the end of the handshake is it too (sec E.1). Data that arrives can answer a window of long ago.
void test_an_ack_of_new_data_confirms_the_first_hop(void)
{
    g_ver = 6u;
    neighbor_is(IDEMIP_ND6_STALE);
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_REACHABLE, neighbor_state(), "the handshake reached the peer");
    neighbor_is(IDEMIP_ND6_STALE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, neighbor_state());
    acknowledge(0u, PEER_WINDOW);
    receive_with(
        (TcpOutBuildArgs){
            .seq = IRS + 1u, .ack = g_first, .flags = IDEMIP_TCP_ACK, .wnd = PEER_WINDOW, .data = g_data, .len = 8u},
        0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_DELAY, neighbor_state(), "no octet of this end was acknowledged");
    receive_with((TcpOutBuildArgs){.seq = IRS + 9u, .ack = g_first + 100u, .flags = IDEMIP_TCP_ACK, .wnd = PEER_WINDOW},
                 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, neighbor_state());
}

// The routing table of the cases below. With a mask of 29 bits the peer is behind the gateway, which is on the link.
#define GATEWAY 0xC0000202u
static embed_u8 *route_mem;

static void behind_a_gateway(void)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    // Explicit cast narrows the read to its width.
    nf->addr4_args = (NetifAddr4Args){
        .addr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_local4, .width = MMGR_ENDIAN_32),
        .netmask = 0xFFFFFFF8u,
        .index = 0u};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    idemip_test_borrow(&route_mem, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    Ip4Route.clear(route_mem);
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(route_mem);
    // Explicit cast narrows the read to its width.
    route->add_args = (Ip4RouteAddArgs){
        .dst = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32),
        .netmask = 0xFFFFFFFFu,
        .gw = GATEWAY,
        .netif = 0u,
        .flags = (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY};
    Ip4Route.add(route_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, route->status);
    IDEMIP_OUTPUT_IO(output_mem)->bind_args.ip4_route = route_mem;
    Output.bind(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_OUTPUT_IO(output_mem)->status);
    IDEMIP_ARP_IO(arp_mem)->add_args.spa = GATEWAY;
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(arp_mem)->status);
}

// RFC 9293 sec 3.8.3 (b): "When the number of transmissions of the same segment reaches or exceeds threshold R1, pass
// negative advice" to IP. RFC 1122 sec 3.3.1.4: "TCP or any connection-oriented transport protocol should be able to
// give negative advice". The gateway gets a probe in front of the segment that reaches R1, and in front of none before.
void test_a_segment_that_reaches_r1_has_the_gateway_asked(void)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    behind_a_gateway();
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    for (unsigned i = 1u; i < IDEMIP_TCP_R1; i++)
    {
        tick_at(loaded(pcb)->rtx_deadline);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(1u + i, g_logged, "one segment each time");
    }
    tick_at(loaded(pcb)->rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_R1, loaded(pcb)->nrtx);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_OUT_EV_R1, g_events);
    TEST_ASSERT_EQUAL_UINT(2u + IDEMIP_TCP_R1, g_logged);
    const embed_u8 *const probe = g_log[IDEMIP_TCP_R1] + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_ICMP, idemip_ip4_proto(probe));
    TEST_ASSERT_EQUAL_HEX32(GATEWAY, idemip_ip4_dst(probe));
    expect_data(1u + IDEMIP_TCP_R1, 0u, 100u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_IP4_DEAD_GATEWAY is 0");
#endif
}

// RFC 9293 sec 3.8.3 (c) and sec 3.10.8: R2 ends the connection, tells the application, and stops each timer.
void test_data_with_no_answer_ends_the_connection(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    table()->opt_args = (TcpPcbOptArgs){
        .index = pcb, .ttl = 64u, .r2 = IDEMIP_TCP_R1 + 1u, .keepalive = EMBED_TRUE, .keep_idle_ms = 7200000u};
    TcpPcb.opt(pcb_mem);
    (void)loaded(pcb);
    table()->ctl.keep_deadline = NOW + 7200000u;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    for (unsigned i = 0u; i <= IDEMIP_TCP_R1 && loaded(pcb)->rtx_deadline != IDEMIP_TCP_TIMER_OFF; i++)
    {
        tick_at(loaded(pcb)->rtx_deadline);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT(1u + IDEMIP_TCP_R1, g_logged);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_OUT_EV_R1 | IDEMIP_TCP_OUT_EV_TIMEOUT, g_events);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, table()->info.unsent);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.keep_deadline);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
}

// A write is refused where RFC 9293 sec 3.10.2 has an error, and waits where the queue is full.
void test_a_write_refuses_and_waits(void)
{
    const embed_u16 pcb = opening();
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, write_at(pcb, 0u, 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, write_at(IDEMIP_TCP_PCBS, 0u, 1u));
    table()->pcb_args.index = pcb;
    TcpPcb.close(pcb_mem);
    const embed_u16 open = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, write_at(open, 0u, 0u));
    for (unsigned i = 0u; i < IDEMIP_TCP_SEGS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(open, i, 1u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, write_at(open, IDEMIP_TCP_SEGS, 1u));
    acknowledge(1u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(open, IDEMIP_TCP_SEGS, 1u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_data(1u, 1u, IDEMIP_TCP_SEGS - 1u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// A segment that finds no place in the send path goes at the next tick, one time.
void test_data_waits_for_its_place(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    g_room = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        reply_args_of_a_reset();
        TcpOut.reply(work);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    TEST_ASSERT_EQUAL_UINT32(g_first, (loaded(pcb), table()->vars.snd_nxt));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.rtx_deadline);
    g_room = 100u;
    tick_at(NOW + 1u);
    tick_at(NOW + 2u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    expect_data(IDEMIP_OUTPUT_DATAGRAMS, 0u, 100u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// RFC 9293 sec 3.8.6.3: the ACK of one segment waits for the delay, and data takes it along.
void test_a_delayed_ack_goes_at_its_time(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    receive(IRS + 1u, g_first, IDEMIP_TCP_ACK, 10u);
    flush();
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    tick_at(NOW + IDEMIP_TCP_DELACK_MS - 1u);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    tick_at(NOW + IDEMIP_TCP_DELACK_MS);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    expect_numbers(&got, g_first, IRS + 11u, IDEMIP_TCP_ACK);
    receive(IRS + 11u, g_first, IDEMIP_TCP_ACK, 10u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 5u));
    const Sent data = sent(1u);
    expect_fields(&data, g_first, IRS + 21u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->ack_deadline);
}

// RFC 9293 sec 3.8.4: a connection that is quiet gets "SEG.SEQ = SND.NXT-1", and ends when no probe has an answer.
void test_a_quiet_connection_gets_keep_alives(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    table()->opt_args = (TcpPcbOptArgs){.index = pcb,
                                        .ttl = 64u,
                                        .r2 = IDEMIP_TCP_R1 + 1u,
                                        .keepalive = EMBED_TRUE,
                                        .keep_idle_ms = 9000u,
                                        .keep_intvl_ms = 1000u,
                                        .keep_cnt = 2u};
    TcpPcb.opt(pcb_mem);
    acknowledge(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT32(NOW + 9000u, loaded(pcb)->keep_deadline);
    tick_at(NOW + 9000u);
    tick_at(NOW + 10000u);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    const Sent got = sent(1u);
    expect_numbers(&got, g_first - 1u, IRS + 1u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb));
    tick_at(NOW + 11000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_OUT_EV_TIMEOUT, g_events);
}

// RFC 9293 sec 3.8.6.2.2 MUST-39: the window opens again when the application takes its data, and by a segment at
// least. An ACK of its own tells the peer where the window was shut.
//
// RFC 7323 sec 2.4: "the receiver SHOULD track the actual maximum window sequence number"
void test_the_window_opens_when_the_application_takes_its_data(void)
{
    const embed_u16 pcb = opening();
    io()->run_args.rcv_wnd = 100u;
    TcpOut.connect(work);
    loaded(pcb);
    g_first = table()->vars.iss + 1u;
    receive_with(
        (TcpOutBuildArgs){.seq = IRS, .ack = g_first, .flags = IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, .wnd = PEER_WINDOW},
        0u);
    receive(IRS + 1u, g_first, IDEMIP_TCP_ACK, 60u);
    receive(IRS + 61u, g_first, IDEMIP_TCP_ACK, 40u);
    flush();
    TEST_ASSERT_EQUAL_UINT32(0u, (loaded(pcb), table()->vars.rcv_wnd));
    g_logged = 0u;
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .len = 30u, .now_ms = g_now};
    TcpOut.taken(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
#if IDEMIP_ENABLE_TCP_RCV_SWS
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, (loaded(pcb), table()->vars.rcv_wnd), "a silly window");
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
#endif
    io()->run_args.len = 50u;
    TcpOut.taken(work);
    TEST_ASSERT_EQUAL_UINT32(80u, (loaded(pcb), table()->vars.rcv_wnd));
    const Sent got = sent(g_logged - 1u);
    expect_numbers(&got, g_first, IRS + 101u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT16(80u, idemip_tcp_window(got.seg));
    io()->run_args.len = 21u;
    TcpOut.taken(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "20 octets are left");
    TEST_ASSERT_EQUAL_UINT32(80u, (loaded(pcb), table()->vars.rcv_wnd));
}

// The ACK that opens the window finds no place, so the next tick sends it. The peer waits for that window.
void test_the_open_window_waits_for_its_place(void)
{
    const embed_u16 pcb = opening();
    io()->run_args.rcv_wnd = 60u;
    TcpOut.connect(work);
    loaded(pcb);
    g_first = table()->vars.iss + 1u;
    receive_with(
        (TcpOutBuildArgs){.seq = IRS, .ack = g_first, .flags = IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, .wnd = PEER_WINDOW},
        0u);
    receive(IRS + 1u, g_first, IDEMIP_TCP_ACK, 60u);
    flush();
    g_logged = 0u;
    g_room = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        reply_args_of_a_reset();
        TcpOut.reply(work);
    }
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .len = 60u, .now_ms = g_now};
    TcpOut.taken(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    g_room = 100u;
    tick_at(NOW + 1u);
    tick_at(NOW + 2u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    const Sent got = sent(IDEMIP_OUTPUT_DATAGRAMS);
    expect_numbers(&got, g_first, IRS + 61u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT16(60u, idemip_tcp_window(got.seg));
}

// The send path has a datagram in each of its places, and the ring has no room.
static void fill_the_send_path(void)
{
    g_room = 0u;
    for (unsigned i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        reply_args_of_a_reset();
        TcpOut.reply(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
}
// The ring has room again. The first tick empties the send path, and the second one sends what waited.
static void empty_the_send_path(void)
{
    g_room = 100u;
    tick_at(g_now + 1u);
    tick_at(g_now + 1u);
}

// Each timer keeps its deadline while its segment has no place, and the wait costs no retransmission.
void test_each_timer_waits_for_a_place(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    const embed_u32 rto = loaded(pcb)->rto;
    fill_the_send_path();
    tick_at(NOW + rto);
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->nrtx);
    TEST_ASSERT_EQUAL_UINT32(rto, table()->ctl.rto);
    empty_the_send_path();
    TEST_ASSERT_EQUAL_UINT(1u + IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    expect_data(1u + IDEMIP_OUTPUT_DATAGRAMS, 0u, 100u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    TEST_ASSERT_EQUAL_UINT8(1u, loaded(pcb)->nrtx);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_RETRANS_SEGS));
}

void test_a_delayed_ack_and_a_keep_alive_wait_for_a_place(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    receive(IRS + 1u, g_first, IDEMIP_TCP_ACK, 10u);
    fill_the_send_path();
    tick_at(NOW + IDEMIP_TCP_DELACK_MS);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    empty_the_send_path();
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    const Sent ack = sent(IDEMIP_OUTPUT_DATAGRAMS);
    expect_numbers(&ack, g_first, IRS + 11u, IDEMIP_TCP_ACK);

    table()->opt_args = (TcpPcbOptArgs){.index = pcb,
                                        .ttl = 64u,
                                        .keepalive = EMBED_TRUE,
                                        .keep_idle_ms = 9000u,
                                        .keep_intvl_ms = 1000u,
                                        .keep_cnt = 2u};
    TcpPcb.opt(pcb_mem);
    receive(IRS + 11u, g_first, IDEMIP_TCP_ACK, 0u);
    const embed_u32 due = loaded(pcb)->keep_deadline;
    g_logged = 0u;
    fill_the_send_path();
    tick_at(due);
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->keep_cnt_sent);
    empty_the_send_path();
    TEST_ASSERT_EQUAL_UINT8(1u, loaded(pcb)->keep_cnt_sent);
    const Sent probe = sent(g_logged - 1u);
    expect_numbers(&probe, g_first - 1u, IRS + 11u, IDEMIP_TCP_ACK);
}

// RFC 9293 sec 3.8.4: "Keep-alive packets MUST only be sent when no sent data is outstanding".
void test_no_keep_alive_goes_beside_data(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    table()->opt_args = (TcpPcbOptArgs){.index = pcb,
                                        .ttl = 64u,
                                        .keepalive = EMBED_TRUE,
                                        .keep_idle_ms = 9000u,
                                        .keep_intvl_ms = 1000u,
                                        .keep_cnt = 2u};
    TcpPcb.opt(pcb_mem);
    (void)loaded(pcb);
    table()->ctl.keep_deadline = NOW + 50u;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    tick_at(NOW + 50u);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(NOW + 50u + 9000u, loaded(pcb)->keep_deadline);
}

// RFC 9293 sec 3.8.6.1 and sec 3.8.3 (c): a window probe waits for its place, and a peer that answers none of them ends
// the connection.
void test_probes_with_no_answer_end_the_connection(void)
{
#if IDEMIP_ENABLE_TCP_PERSIST
    const embed_u16 pcb = established(0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 50u));
    fill_the_send_path();
    tick_at(loaded(pcb)->persist_deadline);
    TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->nrtx);
    empty_the_send_path();
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    expect_data(IDEMIP_OUTPUT_DATAGRAMS, 0u, 1u, IDEMIP_TCP_ACK);
    for (unsigned i = 0u; i < 40u && state_of(pcb) != IDEMIP_TCP_STATE_CLOSED; i++)
    {
        const embed_u32 probe = loaded(pcb)->persist_deadline;
        const embed_u32 again = table()->ctl.rtx_deadline;
        tick_at((probe != IDEMIP_TCP_TIMER_OFF) ? probe : again);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_OUT_EV_R1 | IDEMIP_TCP_OUT_EV_TIMEOUT, g_events);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->persist_deadline);
#endif
}

// RFC 9293 sec 3.8.6 has the window shut, so the go-back after a timeout waits for it.
void test_a_shut_window_holds_the_lost_segments(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 3u * SEG));
    tick_at(NOW + loaded(pcb)->rto);
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
    acknowledge(SEG, 0u);
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
    acknowledge(SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(6u, g_logged);
    expect_data(4u, SEG, SEG, IDEMIP_TCP_ACK);
    expect_data(5u, 2u * SEG, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// The RFC 4821 search after a black hole of sec 7.7. The numbers are the ones of a path that has 576 octets.
static embed_u16 after_a_black_hole(embed_u16 low, embed_u16 high)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    (void)loaded(pcb);
    table()->ctl.eff_pmtu = low;
    table()->ctl.search_low = low;
    table()->ctl.search_high = high;
    table()->ctl.cwnd = 20u * SEG;
    TcpPcb.store(pcb_mem);
    return pcb;
}

// RFC 4821 sec 7.5 and sec 7.6.1: the first segment is a probe of the size between the two, and the others have the
// size that is known. Its ACK makes the size of the probe the known one.
//
// RFC 4821 sec 5.1: "When conducting a probe, the Packetization Layer MUST determine the probe packet's final size
// including IP headers."
// RFC 4821 sec 7.1: "the Packetization Layer SHOULD create packets of a size less than or equal to eff_pmtu."
// RFC 4821 sec 8: "Packetization Layers SHOULD avoid sending messages that will require fragmentation"
//
// RFC 8201 sec 5.4: "it should not send segments that would result in packets larger than the PMTU, except to probe
// during PMTU Discovery (this probe packet must not be fragmented to the PMTU)."
void test_the_path_mtu_search_sends_a_probe(void)
{
    const embed_u16 pcb = after_a_black_hole(300u, 576u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 1500u));
    const embed_u16 probe = 300u + 138u - 40u;
    expect_data(0u, 0u, probe, IDEMIP_TCP_ACK);
    expect_data(1u, probe, 260u, IDEMIP_TCP_ACK);
    expect_data(2u, probe + 260u, 260u, IDEMIP_TCP_ACK);
    acknowledge(probe, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT16(300u + 138u, loaded(pcb)->eff_pmtu);
    // The path of the send path is the bound where the search knows a larger size.
    acknowledge(probe + (4u * 260u), PEER_WINDOW); // the rest waited for this one (sec 3.7.4)
    acknowledge(1500u, PEER_WINDOW);
    (void)loaded(pcb);
    table()->ctl.eff_pmtu = 9000u;
    table()->ctl.search_low = 9000u;
    table()->ctl.search_high = 9000u;
    TcpPcb.store(pcb_mem);
    const unsigned before = g_logged;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 1500u, SEG));
    expect_data(before, 1500u, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// The path drops the probe and names no size. The peer has the three segments behind it, so the octets of the probe go
// again in segments of the known size, one for each ACK, and the window stays.
//
// RFC 4821 sec 7.6.2: "In this case alone, the loss SHOULD NOT be interpreted as congestion signal."
// RFC 4821 sec 10.1: "Data in the probe gap will need to be retransmitted with multiple smaller segments."
void test_a_probe_that_the_path_drops_goes_again_with_the_window_as_it_is(void)
{
    const embed_u16 pcb = after_a_black_hole(300u, 576u);
    // One segment arrives first. RFC 6582 sec 3.2 step 2 has no fast retransmit ahead of an ACK of data.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    acknowledge(100u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 100u, 398u + (3u * 260u)));
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    expect_data(1u, 100u, 398u, IDEMIP_TCP_ACK);
    const embed_u32 window = loaded(pcb)->cwnd;
    g_now = NOW + 20u;
    for (unsigned i = 0u; i < 3u; i++)
    {
        acknowledge(100u, PEER_WINDOW);
    }
    TEST_ASSERT_EQUAL_UINT(6u, g_logged);
    expect_data(5u, 100u, 260u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT32(window, loaded(pcb)->cwnd);
    TEST_ASSERT_EQUAL_UINT16(300u, table()->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(437u, table()->ctl.search_high);
    acknowledge(360u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(7u, g_logged);
    expect_data(6u, 360u, 260u, IDEMIP_TCP_ACK);
    acknowledge(498u + (3u * 260u), PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT(7u, g_logged);
    TEST_ASSERT_TRUE(loaded(pcb)->cwnd >= window);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(300u, table()->ctl.eff_pmtu, "the ACK of small segments is no ACK of the probe");
}

// --- the client of RFC 7413 ------------------------------------------------------------------------------

#if IDEMIP_ENABLE_TCP_FASTOPEN
static const embed_u8 g_cookie[8] = {0xC0u, 0x0Cu, 0x1Eu, 4u, 5u, 6u, 7u, 8u};

static TcpPcbFastOpenArgs *cache_path(void)
{
    TcpPcbFastOpenArgs *const path = &table()->cookie.args;
    *path = (TcpPcbFastOpenArgs){
        .local_ip = local(), .remote_ip = remote(), .now_ms = g_now, .remote_port = PEER_PORT, .ip_version = g_ver};
    return path;
}

// What the cache has of the path to the peer.
static const TcpPcbFastOpenInfo *cached(void)
{
    (void)cache_path();
    TcpFastopen.get(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    return &table()->cookie.info;
}

static void cache_cookie(embed_u16 mss)
{
    TcpPcbFastOpenArgs *const path = cache_path();
    path->mss = mss;
    path->cookie_len = EMBED_SIZEOF(g_cookie);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path->cookie, .src = g_cookie, .bytes = EMBED_SIZEOF(g_cookie));
    TcpFastopen.put(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
}

// An OPEN with Fast Open and @p len octets of g_bulk.
static embed_u16 opening_fast(embed_u16 len)
{
    const embed_u16 pcb = opening();
    table()->opt_args = (TcpPcbOptArgs){.index = pcb, .ttl = 64u, .r2_syn = IDEMIP_TCP_R1 + 1u};
    TcpPcb.opt(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_bulk); i++)
    {
        // Explicit cast narrows a pattern that differs between two octets that are near.
        g_bulk[i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    io()->run_args.fastopen = EMBED_TRUE;
    io()->run_args.data = (len != 0u) ? g_bulk : EMBED_NULL;
    io()->run_args.len = len;
    TcpOut.connect(work);
    return pcb;
}

// The SYN,ACK of the peer, which acknowledges @p octets of the data.
static void answer(embed_u32 octets, embed_bool cookie)
{
    receive_with((TcpOutBuildArgs){.seq = IRS,
                                   .ack = g_first + octets,
                                   .flags = IDEMIP_TCP_SYN | IDEMIP_TCP_ACK,
                                   .wnd = PEER_WINDOW,
                                   .mss = 1460u,
                                   .fastopen_cookie = g_cookie,
                                   .fastopen_len = EMBED_SIZEOF(g_cookie),
                                   .opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_SACK_PERM |
                                                       (cookie ? IDEMIP_TCP_OUT_OPT_FASTOPEN : 0u))},
                 0u);
    flush();
}

// Frame @p index is a SYN with the cookie in @p cookie_len octets, and with the first @p len octets of g_bulk.
static void expect_syn(unsigned index, embed_bool option, embed_u8 cookie_len, embed_u16 len)
{
    const Sent got = sent(index);
    const TcpInOpts opts = options_of(&got);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN, got.flags & ~IDEMIP_TCP_PSH);
    TEST_ASSERT_EQUAL_UINT32(g_first - 1u, idemip_tcp_seq(got.seg));
    TEST_ASSERT_EQUAL_HEX8(option ? IDEMIP_TCP_IN_OPT_FASTOPEN : 0u, opts.present & IDEMIP_TCP_IN_OPT_FASTOPEN);
    TEST_ASSERT_EQUAL_UINT8(cookie_len, opts.fastopen_len);
    if (cookie_len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_cookie, opts.fastopen_cookie, cookie_len);
    }
    TEST_ASSERT_EQUAL_UINT16(len, got.len - got.hdr_len);
    if (len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_bulk, got.seg + got.hdr_len, len);
    }
}

// RFC 8985 sec 8 has one timer at a time, so the one of a loss probe can stand in for the retransmission timer.
static embed_bool a_timer_runs(embed_u16 pcb)
{
    const TcpPcbCtl *const ctl = loaded(pcb);
#if IDEMIP_ENABLE_TCP_RACK
    if (ctl->rack_deadline != IDEMIP_TCP_TIMER_OFF)
    {
        return EMBED_TRUE;
    }
#endif
    return (embed_bool)(ctl->rtx_deadline != IDEMIP_TCP_TIMER_OFF);
}

static void first_octet_of(embed_u16 pcb)
{
    (void)loaded(pcb);
    g_first = table()->vars.iss + 1u;
}
#endif

// RFC 7413 sec 4.2.1: "Any client attempting TFO MUST first request a cookie from the server". Its SYN has the option
// with no cookie, and the data goes after the SYN exchange. RFC 7413 sec 4.1.3: "The client MUST cache cookies from
// servers for later Fast Open connections."
void test_a_fast_open_with_no_cookie_asks_for_one(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    static const embed_u8 versions[2] = {4u, 6u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        g_ver = versions[i];
        const embed_u16 pcb = opening_fast(100u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        first_octet_of(pcb);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        expect_syn(0u, EMBED_TRUE, 0u, 0u);
        TEST_ASSERT_EQUAL_UINT32(g_first, table()->vars.snd_nxt);
        answer(0u, EMBED_TRUE);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        expect_data(1u, 0u, 100u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
        const TcpPcbFastOpenInfo *const got = cached();
        TEST_ASSERT_FALSE(got->off);
        TEST_ASSERT_EQUAL_UINT16(1460u, got->mss);
        TEST_ASSERT_EQUAL_UINT8(EMBED_SIZEOF(g_cookie), got->cookie_len);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_cookie, got->cookie, EMBED_SIZEOF(g_cookie));
        tearDown();
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// RFC 7413 sec 4.2.2: "To open a TFO connection, the client MUST have obtained a cookie from the server". The SYN has
// "any data up to the cached server MSS or default 536 bytes", and SND.NXT counts it. The octets that do not fit follow
// the SYN exchange.
void test_a_fast_open_with_a_cookie_has_its_data_in_the_syn(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    static const embed_u8 versions[2] = {4u, 6u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        g_ver = versions[i];
        cache_cookie(1460u);
        const embed_u16 pcb = opening_fast(100u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        first_octet_of(pcb);
        expect_syn(0u, EMBED_TRUE, EMBED_SIZEOF(g_cookie), 100u);
        TEST_ASSERT_EQUAL_HEX16_MESSAGE(IDEMIP_TCP_SYN | IDEMIP_TCP_PSH, sent(0u).flags, "the queue ends there");
        TEST_ASSERT_EQUAL_UINT32(g_first + 100u, table()->vars.snd_nxt);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, table()->state);
        answer(100u, EMBED_FALSE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, state_of(pcb));
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, table()->info.unsent, "the queue still has the data");
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.rtx_deadline);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        const Sent ack = sent(1u);
        expect_numbers(&ack, g_first + 100u, IRS + 1u, IDEMIP_TCP_ACK);
        TEST_ASSERT_FALSE(cached()->off);
        tearDown();
    }

    setUp();
    cache_cookie(300u);
    const embed_u16 pcb = opening_fast(500u);
    first_octet_of(pcb);
    const embed_u16 in_syn = (embed_u16)(sent(0u).len - sent(0u).hdr_len);
    expect_syn(0u, EMBED_TRUE, EMBED_SIZEOF(g_cookie), in_syn);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(300u, in_syn + sent(0u).hdr_len - IDEMIP_TCP_HDR_LEN, "RFC 6691 sec 2");
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN, sent(0u).flags);
    answer(in_syn, EMBED_FALSE);
    expect_data(1u, in_syn, (embed_u16)(500u - in_syn), IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// A SYN has its cookie where no data goes in it: the application gave none, or the options take the MSS of the server.
void test_a_fast_open_with_no_data_has_its_cookie(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    static const embed_u16 mss[2] = {1460u, 8u};
    static const embed_u16 len[2] = {0u, 50u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        cache_cookie(mss[i]);
        const embed_u16 pcb = opening_fast(len[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        first_octet_of(pcb);
        expect_syn(0u, EMBED_TRUE, EMBED_SIZEOF(g_cookie), 0u);
        TEST_ASSERT_EQUAL_UINT32(g_first, table()->vars.snd_nxt);
        answer(0u, EMBED_FALSE);
        TEST_ASSERT_FALSE_MESSAGE(cached()->off, "the server left nothing");
        tearDown();
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// RFC 7413 sec 4.1.3: "Without a cached server MSS, the amount of data in the SYN packet is limited to the default MSS
// of 536 bytes for IPv4 [RFC1122] and 1220 bytes for IPv6 [RFC2460]."
void test_a_fast_open_with_no_mss_takes_the_default(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    cache_cookie(0u);
    const embed_u16 pcb = opening_fast(2u * SEG);
    first_octet_of(pcb);
    const Sent got = sent(0u);
    const embed_u32 most = (SEG < 536u) ? SEG : 536u;
    TEST_ASSERT_EQUAL_UINT32(most, (embed_u32)got.len - IDEMIP_TCP_HDR_LEN);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// RFC 7413 sec 4.2.2: "The client SHOULD retransmit any unacknowledged data in the first ACK packet in step 2." RFC
// 7413 sec 4.1.3.1: "The client MUST cache negative responses from the server in order to avoid potential connection
// failures." So the next OPEN has a SYN with nothing of Fast Open.
void test_data_that_the_syn_ack_leaves_goes_again_with_the_ack(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    static const embed_u8 refuse[2] = {0u, IDEMIP_TCP_REFUSE_SACK};
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        cache_cookie(1460u);
        const embed_u16 pcb = opening();
        table()->opt_args = (TcpPcbOptArgs){.index = pcb, .ttl = 64u, .refuse = refuse[i]};
        TcpPcb.opt(pcb_mem);
        io()->run_args.fastopen = EMBED_TRUE;
        io()->run_args.data = g_bulk;
        io()->run_args.len = 200u;
        TcpOut.connect(work);
        first_octet_of(pcb);
        TEST_ASSERT_EQUAL_UINT32(g_first + 200u, table()->vars.snd_nxt);
        answer(0u, EMBED_TRUE);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        expect_data(1u, 0u, 200u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
        TEST_ASSERT_TRUE(a_timer_runs(pcb));
        TEST_ASSERT_EQUAL_UINT32(g_first + 200u, table()->vars.snd_nxt);
        TEST_ASSERT_GREATER_THAN_UINT32_MESSAGE(SEG, table()->ctl.cwnd, "no congestion was there");
        TEST_ASSERT_TRUE(cached()->off);
        g_now = NOW + 40u;
        acknowledge(200u, PEER_WINDOW);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, (loaded(pcb), table()->info.unsent));
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        tearDown();
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// The data of the SYN goes at a later tick where the send path has no place, and the retransmission timer runs for it.
void test_data_of_a_syn_waits_with_a_timer(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    cache_cookie(1460u);
    const embed_u16 pcb = opening_fast(200u);
    first_octet_of(pcb);
    fill_the_send_path();
    answer(0u, EMBED_FALSE);
    TEST_ASSERT_TRUE(a_timer_runs(pcb));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    empty_the_send_path();
    expect_data(1u + IDEMIP_OUTPUT_DATAGRAMS, 0u, 200u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// RFC 7413 sec 4.2.2: "when the SYN timer fires, the client SHOULD retransmit a SYN packet without data and Fast Open
// options." The SYN,ACK that comes then has no cookie and leaves the data, so the path drops such a SYN.
void test_a_syn_that_goes_again_has_nothing_of_fast_open(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        const embed_u16 len = (i == 0u) ? 100u : 0u;
        if (len != 0u)
        {
            cache_cookie(1460u);
        }
        const embed_u16 pcb = opening_fast(len);
        first_octet_of(pcb);
        tick_at(NOW + IDEMIP_TCP_RTO_INIT_MS);
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        expect_syn(0u, EMBED_TRUE, (len != 0u) ? EMBED_SIZEOF(g_cookie) : 0u, len);
        expect_syn(1u, EMBED_FALSE, 0u, 0u);
        answer(0u, EMBED_FALSE);
        TEST_ASSERT_EQUAL_UINT(3u, g_logged);
        if (len != 0u)
        {
            expect_data(2u, 0u, len, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
        }
        TEST_ASSERT_TRUE(cached()->off);
        tearDown();
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// RFC 7413 sec 4.1.3.1 has "no response (SYN-ACK) from the server at all" as the most important negative response, and
// an ICMP error as another one. The next OPEN then has an ordinary SYN, and its data goes after the SYN exchange.
void test_a_server_that_does_not_answer_gets_an_ordinary_syn(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    cache_cookie(1460u);
    const embed_u16 pcb = opening_fast(100u);
    for (unsigned i = 0u; i < 8u && state_of(pcb) != IDEMIP_TCP_STATE_CLOSED; i++)
    {
        TEST_ASSERT_FALSE(cached()->off);
        tick_at(loaded(pcb)->rtx_deadline);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_TRUE(cached()->off);
    TcpPcb.close(pcb_mem);
    g_logged = 0u;
    const embed_u16 next = opening_fast(100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    first_octet_of(next);
    expect_syn(0u, EMBED_FALSE, 0u, 0u);
    answer(0u, EMBED_FALSE);
    expect_data(1u, 0u, 100u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// RFC 7413 sec 2: "TCP implementations MUST NOT use TFO by default, but only use TFO if requested explicitly by the
// application on a per-service-port basis." The cache has a cookie here, and the OPEN does not ask.
void test_an_open_that_does_not_ask_has_no_fast_open(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    cache_cookie(1460u);
    const embed_u16 pcb = opening();
    io()->run_args.data = g_data;
    io()->run_args.len = 10u;
    TcpOut.connect(work);
    first_octet_of(pcb);
    expect_syn(0u, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, table()->info.unsent);
#else
    (void)opening();
    io()->run_args.fastopen = EMBED_TRUE;
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
#endif
}

// RFC 7413 sec 4.2.2: "If the SYN packet does not have enough option space for the Fast Open option, abort TFO and fall
// back to the regular 3WHS." The signature of RFC 5925 leaves no space, and that says nothing of the path.
void test_a_syn_with_no_space_for_the_cookie_is_an_ordinary_one(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN && IDEMIP_ENABLE_TCP_AO
    cache_cookie(1460u);
    static const embed_u8 secret[16] = {0x61u, 0x62u, 0x63u};
    TcpAoIo *const keys = IDEMIP_TCP_AO_IO(ao_mem);
    keys->key_args = (TcpAoKeyArgs){.key = secret,
                                    .remote_ip = g_peer4,
                                    .key_len = EMBED_SIZEOF(secret),
                                    .ip_version = 4u,
                                    .send_id = 61u,
                                    .recv_id = 84u};
    TcpAo.add(ao_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, keys->status);
    const embed_u16 pcb = opening();
    (void)loaded(pcb);
    table()->ctl.ao = (TcpPcbAo){.on = EMBED_TRUE, .send_id = 61u, .recv_id = 84u};
    TcpPcb.store(pcb_mem);
    io()->run_args.fastopen = EMBED_TRUE;
    io()->run_args.data = g_data;
    io()->run_args.len = 10u;
    TcpOut.connect(work);
    first_octet_of(pcb);
    expect_syn(0u, EMBED_FALSE, 0u, 0u);
    TEST_ASSERT_EQUAL_HEX16(0u, table()->ctl.flags & IDEMIP_TCP_CTL_FASTOPEN);
    TEST_ASSERT_EQUAL_UINT32(g_first, table()->vars.snd_nxt);
    TEST_ASSERT_NOT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, table()->info.unsent, "the data waits");
    TEST_ASSERT_FALSE(cached()->off);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN or IDEMIP_ENABLE_TCP_AO is 0");
#endif
}

// A SYN that finds no place in the send path goes at a later tick, with its cookie and its data.
void test_a_fast_open_that_waits_keeps_its_data(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    cache_cookie(1460u);
    fill_the_send_path();
    const embed_u16 pcb = opening_fast(100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    first_octet_of(pcb);
    TEST_ASSERT_EQUAL_UINT32(g_first, table()->vars.snd_nxt);
    empty_the_send_path();
    TEST_ASSERT_EQUAL_UINT(IDEMIP_OUTPUT_DATAGRAMS + 1u, g_logged);
    expect_syn(IDEMIP_OUTPUT_DATAGRAMS, EMBED_TRUE, EMBED_SIZEOF(g_cookie), 100u);
    TEST_ASSERT_EQUAL_UINT32(g_first + 100u, (loaded(pcb), table()->vars.snd_nxt));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// The data needs a place in the queue, and an OPEN that has none changes nothing. Octets with no address are an error.
void test_a_fast_open_needs_a_place_for_its_data(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    const embed_u16 pcb = opening();
    io()->run_args.fastopen = EMBED_TRUE;
    io()->run_args.len = 10u;
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    for (unsigned i = 0u; i < IDEMIP_TCP_SEGS; i++)
    {
        table()->segment.args = (TcpPcbSegArgs){.data = g_data, .seq = 1u, .pcb = pcb, .len = 1u};
        TcpSeg.alloc(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    }
    io()->run_args.data = g_data;
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

// --- a path that got smaller ----------------------------------------------------------------------------

// The path to the peer takes @p mtu octets, and no connection hears of it.
static void path_is(embed_u16 mtu)
{
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(route_mem);
    route->now_ms = g_now;
    // Explicit cast narrows the read to its width.
    route->pmtu_args = (Ip4RoutePmtuArgs){
        .dst = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32),
        .mtu = mtu,
        .netif = 0u};
    Ip4Route.set_pmtu(route_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, route->status);
}

// What a Datagram Too Big did to the table, and then the entry.
static IdemIpStatus path_takes(embed_u16 pcb, embed_u16 mtu)
{
    path_is(mtu);
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .now_ms = g_now};
    TcpOut.too_big(work);
    return io()->status;
}

// The octets of g_bulk from @p from to @p to are in the frames from @p index, in order, with @p most in each at most.
static void expect_rest(unsigned index, embed_u32 from, embed_u32 to, embed_u16 most)
{
    while (from < to)
    {
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(g_logged, index, "an octet did not go again");
        const Sent got = sent(index);
        const embed_u16 len = (embed_u16)(got.len - got.hdr_len);
        TEST_ASSERT_EQUAL_UINT32(g_first + from, idemip_tcp_seq(got.seg));
        TEST_ASSERT_TRUE(len != 0u && len <= most);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_bulk + from, got.seg + got.hdr_len, len);
        from += len;
        index++;
    }
    TEST_ASSERT_EQUAL_UINT32(to, from);
    TEST_ASSERT_EQUAL_UINT(index, g_logged);
}

// A message of a smaller path sends the octets again with no cut of the window, so the next ECN-Echo is the first
// congestion indication of that window, and it cuts.
//
// RFC 3168 sec 5: "the congestion control algorithms followed at the end-systems MUST be essentially the same as the
// congestion control response to a *single* dropped packet."
void test_an_ecn_echo_after_a_smaller_path_cuts_the_window(void)
{
    behind_a_gateway();
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    (void)loaded(pcb);
    table()->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    table()->ctl.cwnd = 8u * SEG;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 6u * SEG));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
    const embed_u32 before = loaded(pcb)->cwnd;
    TEST_ASSERT_TRUE_MESSAGE((table()->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u, "no octet goes again");
    g_now += 30u;
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first + 100u,
                                   .flags = (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE),
                                   .wnd = PEER_WINDOW},
                 0u);
    const embed_u32 after = loaded(pcb)->cwnd;
    TEST_ASSERT_LESS_THAN_UINT32(before, after);
    // Positive control: the second echo of the same window cuts nothing.
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first + 200u,
                                   .flags = (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE),
                                   .wnd = PEER_WINDOW},
                 0u);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32(after, loaded(pcb)->cwnd);
}

static const embed_u16 g_with_sack[2] = {0u, IDEMIP_TCP_OUT_OPT_SACK_PERM};

// RFC 5681 sec 3.2: "When [RFC3042] is in use, additional data sent in limited transmit MUST NOT be included in this
// calculation." RFC 6675 sec 5 has the same for a connection with SACK.
//
// RFC 5681 sec 3.2: "additional data sent in limited transmit MUST NOT be included in this calculation."
void test_limited_transmit_is_no_part_of_the_flight_of_a_loss(void)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        const embed_u16 pcb = established(g_with_sack[i], PEER_WINDOW);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG));
        // A round trip of 40 ms gives RFC 8985 a reordering window of 10 ms.
        g_now = NOW + 40u;
        acknowledge(SEG, PEER_WINDOW);
        (void)loaded(pcb);
        table()->ctl.cwnd = 6u * SEG;
        TcpPcb.store(pcb_mem);
        const unsigned before = g_logged;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG, 8u * SEG));
        TEST_ASSERT_EQUAL_UINT(before + 6u, g_logged);
        g_now = NOW + 80u;
        TcpPcbCtl *const theirs = &IDEMIP_TCP_OUT_IO(peer_mem)->ctl;
        for (unsigned step = 1u; step <= 3u; step++)
        {
            theirs->sack_left[0] = g_first + (2u * SEG);
            theirs->sack_right[0] = g_first + ((2u + step) * SEG);
            receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                           .ack = g_first + SEG,
                                           .flags = IDEMIP_TCP_ACK,
                                           .wnd = PEER_WINDOW,
                                           .sack_blocks = (embed_u8)i,
                                           .opts = (i != 0u) ? IDEMIP_TCP_OUT_OPT_SACK : 0u},
                         0u);
            if (step < 3u)
            {
                TEST_ASSERT_EQUAL_UINT_MESSAGE(before + 6u + step, g_logged, "each of the two sends a new segment");
            }
        }
        tick_at(NOW + 100u);
        TEST_ASSERT_TRUE((loaded(pcb)->flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_CUBIC ? ((6u * SEG * 7u) / 10u) : (3u * SEG), table()->ctl.ssthresh);
    }
}

// RFC 8201 sec 5.4: "Alternatively, the retransmission could be done in immediate response to a notification that the
// Path MTU was decreased, but only for the specific connection specified by the Packet Too Big message." RFC 1191 sec
// 6.4: "One MUST not retransmit in response to every Datagram Too Big message". sec 6.4 leaves the congestion window as
// it is, and "only one segment should be retransmitted until acknowledgements begin to arrive again".
//
// RFC 7323 sec 5.7: "any TCP implementation that implements PAWS MUST also implement Path MTU Discovery."
void test_a_smaller_path_sends_one_segment_again_at_once(void)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        behind_a_gateway();
        const embed_u16 pcb = established(g_with_sack[i], PEER_WINDOW);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 3u * SEG));
        TEST_ASSERT_EQUAL_UINT(3u, g_logged);
        const embed_u32 cwnd = loaded(pcb)->cwnd;
        const embed_u32 ssthresh = table()->ctl.ssthresh;
        g_now = NOW + 10u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
        TEST_ASSERT_EQUAL_UINT_MESSAGE(4u, g_logged, "one segment goes, and no timer had to end");
        expect_data(3u, 0u, 360u, IDEMIP_TCP_ACK);
        TEST_ASSERT_EQUAL_UINT16(400u, loaded(pcb)->eff_pmtu);
        TEST_ASSERT_EQUAL_UINT16(400u, table()->ctl.search_high);
        TEST_ASSERT_EQUAL_UINT8(0u, table()->ctl.nrtx);
        // Each segment that was too long has a message of its own.
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 500u));
        TEST_ASSERT_EQUAL_UINT(4u, g_logged);
        g_now = NOW + 60u;
        acknowledge(360u, PEER_WINDOW);
        expect_rest(4u, 360u, 3u * SEG, 360u);
        acknowledge(3u * SEG, PEER_WINDOW);
        TEST_ASSERT_GREATER_OR_EQUAL_UINT32(cwnd, loaded(pcb)->cwnd);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(ssthresh, table()->ctl.ssthresh, "the path is no congestion");
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.rtx_deadline);
    }
}

// RFC 8985 has the length of each segment, so one that the path still takes does not go again. The peer has the last
// one.
void test_a_smaller_path_leaves_the_segments_that_fit(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    behind_a_gateway();
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    nodelay(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 100u, 2u * SEG));
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    g_now = NOW + 50u;
    IDEMIP_TCP_OUT_IO(peer_mem)->ctl.sack_left[0] = g_first + 100u + SEG;
    IDEMIP_TCP_OUT_IO(peer_mem)->ctl.sack_right[0] = g_first + 100u + (2u * SEG);
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first,
                                   .flags = IDEMIP_TCP_ACK,
                                   .wnd = PEER_WINDOW,
                                   .sack_blocks = 1u,
                                   .opts = IDEMIP_TCP_OUT_OPT_SACK},
                 0u);
    TEST_ASSERT_EQUAL_UINT(3u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
    TEST_ASSERT_EQUAL_UINT(4u, g_logged);
    expect_data(3u, 100u, 360u, IDEMIP_TCP_ACK);

    // With one short segment in flight, nothing was too long.
    setUp();
    behind_a_gateway();
    const embed_u16 other = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(other, 0u, 100u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(other, 400u));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT16(400u, loaded(other)->eff_pmtu);
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_RACK is 0");
#endif
}

// RFC 4821 sec 7.6.2: "If an ICMP PTB message is received matching the probe packet, then search_high and eff_pmtu MAY
// be set from the MTU value indicated in the message."
//
// RFC 8201 sec 5.4: "A loss caused by a PMTU probe indicated by the reception of a Packet Too Big message must not be
// considered as a congestion notification". The octets of it go again at once, and the window stays.
void test_a_probe_that_is_too_big_goes_again_in_the_known_size(void)
{
    behind_a_gateway();
    const embed_u16 pcb = after_a_black_hole(300u, 576u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 1500u));
    const unsigned before = g_logged;
    expect_data(0u, 0u, 398u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
    TEST_ASSERT_EQUAL_UINT(before + 1u, g_logged);
    expect_data(before, 0u, 260u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT16(300u, loaded(pcb)->eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(400u, table()->ctl.search_high);
    TEST_ASSERT_EQUAL_UINT32(20u * SEG, table()->ctl.cwnd);
    TEST_ASSERT_EQUAL_HEX16(0u, table()->ctl.flags & IDEMIP_TCP_CTL_PROBE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
    TEST_ASSERT_EQUAL_UINT(before + 1u, g_logged);
}

// A second connection to the same peer, in the state of @p first.
static embed_u16 beside(embed_u16 first)
{
    TcpPcbIo *const tp = table();
    tp->open_args.ip_version = g_ver;
    TcpPcb.open(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const embed_u16 pcb = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.ip = local(), .port = LOCAL_PORT + 1u, .index = pcb};
    TcpPcb.bind(pcb_mem);
    tp->addr.connect = (TcpPcbAddrArgs){.ip = remote(), .port = PEER_PORT, .index = pcb};
    TcpPcb.connect(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .rcv_wnd = WINDOW, .now_ms = g_now};
    TcpOut.connect(work);
    flush();
    (void)loaded(first);
    tp->pcb_args.index = pcb;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    g_logged = 0u;
    return pcb;
}

// The octets of the IP packet in frame @p index.
static embed_u16 packet_len(unsigned index)
{
    const embed_u8 *const ip = g_log[index] + IDEMIP_ETH_HDR_LEN;
    // Explicit cast narrows the sum, which one frame bounds.
    return (g_ver == 4u) ? idemip_ip4_total_len(ip) : (embed_u16)(IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(ip));
}

// The octets of the IP packet that has the next segment of @p pcb.
static embed_u16 next_packet(embed_u16 pcb, embed_u32 offset)
{
    const unsigned before = g_logged;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, offset, 2u * SEG));
    TEST_ASSERT_TRUE(g_logged > before);
    return packet_len(before);
}

// One connection finds a black hole, and the other one to the same peer sends packets of the smaller size from then on.
// Its window has the same number of packets as before.
//
// RFC 4821 sec 4: "If PLPMTUD updates the MTU for a particular path, all Packetization Layer sessions that share the
// path representation (as described in Section 5.2) SHOULD be notified to make use of the new MTU and make the required
// congestion control adjustments."
// RFC 4821 sec 5.2: "The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU
// values reported by ICMP PTB messages."
void test_a_black_hole_is_for_each_connection_of_the_path(void)
{
    behind_a_gateway();
    const embed_u16 first = established(0u, PEER_WINDOW);
    table()->opt_args = (TcpPcbOptArgs){.index = first, .ttl = 64u}; // no R2, so the connection stays
    TcpPcb.opt(pcb_mem);
    const embed_u16 other = beside(first);
    const embed_u32 window = loaded(other)->cwnd;
    const embed_u32 whole = loaded(other)->eff_pmtu;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(first, 0u, 3u * SEG));
    for (unsigned again = 0u; again <= IDEMIP_TCP_R1; again++)
    {
        tick_at(loaded(first)->rtx_deadline);
    }
    const embed_u16 found = loaded(first)->eff_pmtu;
    TEST_ASSERT_TRUE(found < whole);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(found, next_packet(other, 0u), "the other connection has the size too");
    TEST_ASSERT_UINT32_WITHIN(1u, (embed_u32)(((embed_u64)window * found) / whole), loaded(other)->cwnd);
}

// The same with the Destination Cache of IPv6, where the smallest size is 1280.
void test_a_black_hole_is_for_each_connection_of_an_ipv6_path(void)
{
    g_ver = 6u;
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    (void)loaded(pcb);
    table()->ctl.eff_pmtu = 1400u;
    table()->ctl.search_low = 1300u;
    table()->ctl.search_high = 1400u;
    table()->ctl.pmtu_max = 1400u;
    table()->ctl.pmtu_floor = IDEMIP_IPV6_MIN_MTU;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG));
    for (unsigned again = 0u; again < IDEMIP_TCP_R1; again++)
    {
        tick_at(loaded(pcb)->rtx_deadline);
    }
    TEST_ASSERT_EQUAL_UINT16(1300u, loaded(pcb)->eff_pmtu);
    OutputIo *const send = IDEMIP_OUTPUT_IO(output_mem);
    send->now_ms = g_now;
    send->path6_args = (OutputPath6Args){.dst = remote(), .src = local(), .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path6(output_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send->status);
    TEST_ASSERT_EQUAL_UINT16(1300u, send->path.mtu);
}

// The search of one connection finds that the path takes more than its estimate. The probe goes out at that estimate or
// above it, and its ACK is the proof, so the other connection has the larger size too. Its window stays in octets.
//
// RFC 4821 sec 4: "Whenever the MTU is raised, the congestion state variables MUST be rescaled so as not to raise the
// window size in bytes"
void test_a_size_that_a_probe_finds_is_for_each_connection_of_the_path(void)
{
    behind_a_gateway();
    const embed_u16 first = established(0u, PEER_WINDOW);
    const embed_u16 other = beside(first);
    path_is(300u);
    (void)loaded(first);
    table()->ctl.eff_pmtu = 300u;
    table()->ctl.search_low = 300u;
    table()->ctl.search_high = 576u;
    table()->ctl.cwnd = 20u * SEG;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_UINT16(300u, next_packet(other, 0u));
    const embed_u32 window = loaded(other)->cwnd;
    const unsigned before = g_logged;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(first, 0u, 1500u));
    TEST_ASSERT_TRUE_MESSAGE(g_logged > before, "the estimate is no bound of a probe");
    TEST_ASSERT_EQUAL_UINT16(438u, packet_len(before));
    acknowledge(398u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT16(438u, loaded(first)->eff_pmtu);
    (void)loaded(other);
    table()->vars.snd_una = table()->vars.snd_nxt;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(438u, next_packet(other, 2u * SEG), "the other connection has the size too");
    TEST_ASSERT_EQUAL_UINT32(window, loaded(other)->cwnd);
}

// The send path has the probe as one, and each other segment as none. A probe has the MTU of the link as its only
// bound.
//
// RFC 4821 sec 9: "A third mode is REQUIRED where the datagram is sent even if it is larger than the current estimate
// of the Path MTU."
void test_the_send_path_knows_a_probe(void)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        g_ver = (i == 0u) ? 4u : 6u;
        const embed_u16 pcb = after_a_black_hole(300u, 576u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 1500u));
        TEST_ASSERT_TRUE(g_logged >= 3u);
        TEST_ASSERT_EQUAL_UINT16(438u, packet_len(0u));
        TEST_ASSERT_TRUE(g_log_probe[0]);
        TEST_ASSERT_EQUAL_UINT16(300u, packet_len(1u));
        TEST_ASSERT_FALSE(g_log_probe[1]);
        TEST_ASSERT_FALSE(g_log_probe[2]);
    }
}

// In a recovery the first segment goes again too, because the path dropped its retransmission as well.
void test_a_smaller_path_in_a_recovery(void)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        behind_a_gateway();
        const embed_u16 pcb = established(g_with_sack[i], PEER_WINDOW);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 3u * SEG));
        (void)loaded(pcb);
        table()->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVERY;
        TcpPcb.store(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
        TEST_ASSERT_EQUAL_UINT(4u, g_logged);
        expect_data(3u, 0u, 360u, IDEMIP_TCP_ACK);
        TEST_ASSERT_EQUAL_UINT16(400u, loaded(pcb)->eff_pmtu);
        TEST_ASSERT_EQUAL_UINT32(g_first + 360u, table()->ctl.high_rxt);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_RECOVERY, table()->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    }
}

// With no octet in flight there is nothing to send, and the next segment has the new size.
//
// RFC 8201 sec 5.4: "A packetization layer (e.g., TCP) must use the PMTU for the path(s) in use by a connection".
void test_a_smaller_path_with_nothing_in_flight(void)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        behind_a_gateway();
        const embed_u16 pcb = established(g_with_sack[i], PEER_WINDOW);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
        TEST_ASSERT_EQUAL_UINT(0u, g_logged);
        TEST_ASSERT_EQUAL_UINT16(400u, loaded(pcb)->eff_pmtu);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 360u));
        expect_data(0u, 0u, 360u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    }
}

// The path takes a segment of the longest size here, and the peer takes 300 octets.
//
// RFC 8201 sec 5.4: "A TCP implementation must also store the Maximum Segment Size (MSS) value received from its peer,
// which represents the EMTU_R, the largest packet that can be reassembled by the receiver, and must not send any
// segment larger than this MSS, regardless of the PMTU."
void test_no_segment_is_longer_than_the_peer_takes(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    (void)loaded(pcb);
    table()->ctl.mss = 300u;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 600u));
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
    expect_data(0u, 0u, 300u, IDEMIP_TCP_ACK);
    expect_data(1u, 300u, 300u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// The message was about a datagram of UDP, so the path is lower and nobody told the connection. It reads the path ahead
// of each segment that it makes, which the note of the section permits. The two versions have this step in common, and
// a path of IPv4 can be shorter than the longest segment of this build.
//
// RFC 8201 sec 5.2: "Any packetization layer instance (for example, a TCP connection) that is actively using the path
// must be notified if the PMTU estimate is decreased."
// RFC 8201 sec 5.2: "even if the Packet Too Big message contains an Original Packet Header that refers to a UDP packet,
// the TCP layer must be notified if any of its connections use the given path."
// RFC 8201 sec 5.2: "The packetization layers must be notified about decreases in the PMTU."
void test_a_connection_takes_the_lower_path_of_another_protocol(void)
{
    behind_a_gateway();
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG));
    expect_data(0u, 0u, SEG, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    acknowledge(SEG, PEER_WINDOW);
    const unsigned before = g_logged;
    path_is(400u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, SEG, 2u * 360u));
    TEST_ASSERT_EQUAL_UINT(before + 2u, g_logged);
    expect_data(before, SEG, 360u, IDEMIP_TCP_ACK);
    expect_data(before + 1u, SEG + 360u, 360u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
}

// The segment waits where the send path has no place, and it goes with no end of the retransmission timer.
void test_a_smaller_path_with_no_place_sends_later(void)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        behind_a_gateway();
        const embed_u16 pcb = established(g_with_sack[i], PEER_WINDOW);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 2u * SEG));
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        fill_the_send_path();
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, path_takes(pcb, 400u));
        TEST_ASSERT_EQUAL_UINT(2u, g_logged);
        empty_the_send_path();
        TEST_ASSERT_GREATER_THAN_UINT(2u + IDEMIP_OUTPUT_DATAGRAMS, g_logged);
        expect_data(2u + IDEMIP_OUTPUT_DATAGRAMS, 0u, 360u, IDEMIP_TCP_ACK);
        TEST_ASSERT_EQUAL_UINT8(0u, loaded(pcb)->nrtx);
    }
}

void test_too_big_refuses_what_is_not_there(void)
{
    TcpOut.too_big(EMBED_NULL);
    behind_a_gateway();
    const embed_u16 pcb = opening();
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, path_takes(pcb, 400u), "it has no data yet");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, path_takes(IDEMIP_TCP_PCBS, 400u));
    setUp();
    behind_a_gateway();
    const embed_u16 open = established(0u, PEER_WINDOW);
    IDEMIP_NETIF_IO(netif_mem)->if_args = (NetifIfArgs){.clear = IDEMIP_NETIF_FLAG_UP, .index = 0u};
    Netif.set_flags(netif_mem);
    io()->run_args = (TcpOutRunArgs){.pcb = open, .now_ms = g_now};
    TcpOut.too_big(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no path is there");
    TEST_ASSERT_EQUAL_UINT16(SEG + 40u, loaded(open)->eff_pmtu);
    setUp();
    behind_a_gateway();
    io()->bind_args = (TcpOutBindArgs){.tcp_pcb = pcb_mem};
    TcpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, path_takes(pcb, 400u));
    TcpOutBindArgs none = {0};
    io()->bind_args = none;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_TCP_OUT_BORROW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, path_takes(pcb, 400u));
}

// RFC 4821 sec 7.3: the search starts again some time after it ended, and not while a probe is out.
void test_the_path_mtu_search_starts_again(void)
{
    const embed_u16 pcb = after_a_black_hole(300u, 310u);
    table()->ctl.pmtu_deadline = NOW + 10u;
    table()->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_PROBE;
    TcpPcb.store(pcb_mem);
    tick_at(NOW + 10u);
    TEST_ASSERT_EQUAL_UINT16(310u, loaded(pcb)->search_high);
    table()->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_PROBE;
    TcpPcb.store(pcb_mem);
    tick_at(NOW + 11u);
    TEST_ASSERT_EQUAL_UINT16(576u, loaded(pcb)->search_high);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, table()->ctl.pmtu_deadline);
}

// A path that has no octet beside the headers and the options still gets one octet of data in each segment.
void test_a_path_that_is_too_small_gets_one_octet(void)
{
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u};
    Dispatch.if_bind(dispatch_mem);
    g_desc = 1u;
    receive(IRS + 101u, g_first, IDEMIP_TCP_ACK, 10u);
    flush();
    g_logged = 0u;
    (void)loaded(pcb);
    table()->ctl.mss = 8u; // the peer takes 8 octets, and the SACK option has 12
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 2u));
    const Sent got = sent(0u);
    expect_fields(&got, g_first, IRS + 1u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT16(1u, got.len - got.hdr_len);
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // A route of nine addresses and the headers have 80 octets, and the smallest path has 68 (RFC 791).
    Ip4SourceRoute route = {.count = IDEMIP_IP4_ROUTE_HOPS};
    for (embed_u8 i = 0u; i < IDEMIP_IP4_ROUTE_HOPS; i++)
    {
        // Explicit cast narrows the read to its width.
        route.hop[i] = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_peer4, .width = MMGR_ENDIAN_32);
    }
    table()->route_args = (TcpPcbRouteArgs){.route = &route, .index = pcb, .user = EMBED_TRUE};
    TcpPcb.route(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    (void)loaded(pcb);
    table()->ctl.eff_pmtu = 68u;
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 2u, 1u));
#endif
}

// Two interfaces have the network 169.254.0.0/16, and the pin of a connection names the one of its peer (RFC 3927 sec
// 3.2).
void test_a_link_local_peer_is_on_the_interface_of_its_pin(void)
{
    static const embed_u8 mine[IDEMIP_TCP_PCB_ADDR_BYTES] = {169u, 254u, 0u, 1u};
    static const embed_u8 theirs[IDEMIP_TCP_PCB_ADDR_BYTES] = {169u, 254u, 0u, 9u};
    const OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    two_links(mine);
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        const embed_u16 pcb = opening();
        table()->addr.bind =
            (TcpPcbAddrArgs){.ip = mine, .port = (embed_u16)(LOCAL_PORT + 1u + i), .index = pcb, .pin = idemip_pin(i)};
        TcpPcb.bind(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
        table()->addr.connect = (TcpPcbAddrArgs){.ip = theirs, .port = PEER_PORT, .index = pcb};
        TcpPcb.connect(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
        TcpOut.connect(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_EQUAL_UINT8(i, out->path4_args.netif);
        TEST_ASSERT_EQUAL_UINT8(i, out->path.netif);
    }
}

// RFC 3927 sec 2.6.2 and RFC 4007 sec 6: a link-local peer is on the interface of the connection.
void test_a_link_local_peer_is_on_its_interface(void)
{
    static const embed_u8 near4[IDEMIP_TCP_PCB_ADDR_BYTES] = {169u, 254u, 1u, 9u};
    embed_u16 pcb = opening();
    table()->addr.connect = (TcpPcbAddrArgs){.ip = near4, .port = PEER_PORT, .index = pcb};
    TcpPcb.connect(pcb_mem);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, state_of(pcb));
    g_ver = 6u;
    pcb = opening();
    table()->addr.bind = (TcpPcbAddrArgs){.ip = g_ll, .port = LOCAL_PORT, .index = pcb};
    TcpPcb.bind(pcb_mem);
    table()->addr.connect = (TcpPcbAddrArgs){.ip = g_peer_ll, .port = PEER_PORT, .index = pcb};
    TcpPcb.connect(pcb_mem);
    g_logged = 0u;
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    const Sent got = sent_between(0u, g_ll, g_peer_ll);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN, got.flags & IDEMIP_TCP_SYN);
}

// The same machine runs over IPv6 (RFC 8200 sec 8.3 has 20 octets more of header).
void test_data_goes_over_ipv6(void)
{
    g_ver = 6u;
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, SEG + 30u));
    // The packet has the fields of its connection, and no node on the way divides it.
    const OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    TEST_ASSERT_NOT_NULL(out->path6_args.src);
    TEST_ASSERT_NOT_NULL(out->send6_args.src);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(local(), out->send6_args.src, IDEMIP_IP6_ADDR_LEN);
    (void)loaded(pcb);
    TEST_ASSERT_EQUAL_UINT8(table()->info.tos, out->send6_args.traffic_class);
    TEST_ASSERT_EQUAL_UINT8(table()->info.ttl, out->send6_args.hop_limit);
    TEST_ASSERT_TRUE(out->send6_args.df);
    expect_data(0u, 0u, SEG, IDEMIP_TCP_ACK);
    acknowledge(SEG, PEER_WINDOW);
    expect_data(1u, SEG, 30u, IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    acknowledge(SEG + 30u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, (loaded(pcb), table()->info.unsent));
}

// RFC 7323 sec 4.1: an echo in the same millisecond is a round trip of one, and an echo of a time that did not come yet
// is no sample.
void test_an_echo_from_the_future_is_no_sample(void)
{
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_TS, PEER_WINDOW);
    nodelay(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 100u, 100u));
    const Sent got = sent(0u);
    TcpOutBuildArgs ack = {.seq = IRS + 1u,
                           .ack = g_first + 100u,
                           .flags = IDEMIP_TCP_ACK,
                           .wnd = PEER_WINDOW,
                           .tsval = 7u,
                           .tsecr = options_of(&got).tsval,
                           .opts = IDEMIP_TCP_OUT_OPT_TS};
    receive_with(ack, 0u);
    const embed_u32 srtt = loaded(pcb)->srtt;
    TEST_ASSERT_EQUAL_UINT32(1u, srtt);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 200u, 100u));
    g_now += 400u;
    ack.ack = g_first + 300u;
    ack.tsecr += 5000u;
    receive_with(ack, 0u);
    TEST_ASSERT_EQUAL_UINT32(g_first + 300u, (loaded(pcb), table()->vars.snd_una));
    TEST_ASSERT_EQUAL_UINT32(srtt, table()->ctl.srtt);
}

// RFC 7323 sec 3.2 has no use for an option that the SYNs did not agree on, so its echo is no sample.
void test_an_echo_that_nobody_asked_for_is_no_sample(void)
{
    const embed_u16 pcb = established(0u, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 100u));
    g_now += 40u;
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first + 100u,
                                   .flags = IDEMIP_TCP_ACK,
                                   .wnd = PEER_WINDOW,
                                   .tsval = 7u,
                                   .tsecr = 1u,
                                   .opts = IDEMIP_TCP_OUT_OPT_TS},
                 0u);
    TEST_ASSERT_EQUAL_UINT32(40u >> IDEMIP_TCP_RTO_ALPHA_SHIFT, loaded(pcb)->srtt - 1u);
}

// RFC 6675 sec 2: an ACK with new SACK information counts, although its window makes it no duplicate of RFC 5681.
void test_a_sack_block_with_a_new_window_counts(void)
{
    const embed_u16 pcb = established(IDEMIP_TCP_OUT_OPT_SACK_PERM, PEER_WINDOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, write_at(pcb, 0u, 4u * SEG));
    IDEMIP_TCP_OUT_IO(peer_mem)->ctl.sack_left[0] = g_first + SEG;
    IDEMIP_TCP_OUT_IO(peer_mem)->ctl.sack_right[0] = g_first + (2u * SEG);
    receive_with((TcpOutBuildArgs){.seq = IRS + 1u,
                                   .ack = g_first,
                                   .flags = IDEMIP_TCP_ACK,
                                   .wnd = PEER_WINDOW - 8u,
                                   .sack_blocks = 1u,
                                   .opts = IDEMIP_TCP_OUT_OPT_SACK},
                 0u);
    TEST_ASSERT_EQUAL_UINT8(1u, loaded(pcb)->sacked_count);
    acknowledge(4u * SEG, PEER_WINDOW);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, loaded(pcb)->rtx_deadline);
}

static IdemIpStatus abort_now(embed_u16 pcb)
{
    io()->run_args = (TcpOutRunArgs){.pcb = pcb, .now_ms = g_now};
    TcpOut.abort(work);
    return io()->status;
}

// RFC 9293 sec 3.10.5 has the reset in SYN-RECEIVED to CLOSE-WAIT, and none in SYN-SENT and in the states after them.
void test_an_abort_in_each_state(void)
{
    embed_u16 pcb = opening();
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, abort_now(pcb));
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
    table()->pcb_args.index = pcb;
    TcpPcb.close(pcb_mem);

    pcb = established(0u, PEER_WINDOW);
    receive_with(
        (TcpOutBuildArgs){.seq = IRS + 1u, .ack = g_first, .flags = IDEMIP_TCP_ACK | IDEMIP_TCP_FIN, .wnd = 9u}, 0u);
    flush();
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSE_WAIT, state_of(pcb));
    g_logged = 0u;
    fill_the_send_path();
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, abort_now(pcb));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_STATE_CLOSE_WAIT, state_of(pcb), "the reset did not go out yet");
    empty_the_send_path();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, abort_now(pcb));
    const Sent reset = sent(g_logged - 1u);
    expect_numbers(&reset, g_first, 0u, IDEMIP_TCP_RST);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
    table()->pcb_args.index = pcb;
    TcpPcb.close(pcb_mem);

    pcb = established(0u, PEER_WINDOW);
    receive_with(
        (TcpOutBuildArgs){.seq = IRS + 1u, .ack = g_first, .flags = IDEMIP_TCP_ACK | IDEMIP_TCP_FIN, .wnd = 9u}, 0u);
    flush();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, close_now(pcb));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_LAST_ACK, state_of(pcb));
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, abort_now(pcb));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, state_of(pcb));
    table()->pcb_args.index = pcb;
    TcpPcb.close(pcb_mem);

    table()->listen_args =
        (TcpPcbListenArgs){.ip = g_local4, .port = LOCAL_PORT, .backlog = 1u, .ip_version = 4u, .rcv_wnd = 0xFFFFu};
    TcpPcb.listen(pcb_mem);
    receive_with((TcpOutBuildArgs){.seq = IRS, .flags = IDEMIP_TCP_SYN, .wnd = 0x4000u}, 0u);
    pcb = dispatch()->pcb;
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, state_of(pcb));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, abort_now(pcb));
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
}

// Each entry refuses a null borrow, one that no clear ran on, one with no send path, and a TCB that is not there.
void test_each_entry_refuses_what_is_not_there(void)
{
    void (*const entries[])(embed_u8 *) = {TcpOut.connect, TcpOut.write,  TcpOut.taken, TcpOut.close,
                                           TcpOut.abort,   TcpOut.arrive, TcpOut.tick,  TcpOut.wait};
    const TcpOutBindArgs units = {
        .stats = stats_mem, .netif = netif_mem, .output = output_mem, .tcp_pcb = pcb_mem, .tcp_isn = isn_mem};
    const embed_u16 pcb = opening();
    const TcpOutRunArgs args = {.data = g_bulk, .len = 1u, .pcb = pcb, .rcv_wnd = WINDOW, .now_ms = NOW};
    for (unsigned i = 0u; i < EMBED_SIZEOF(entries) / EMBED_SIZEOF(entries[0]); i++)
    {
        entries[i](EMBED_NULL);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = CANARY, .bytes = WORK_BYTES);
        io()->run_args = args;
        entries[i](work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        TcpOut.clear(work);
        io()->run_args = args;
        entries[i](work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        io()->bind_args = units;
        TcpOut.bind(work);
        io()->run_args = args;
        io()->run_args.pcb = IDEMIP_TCP_PCBS;
        entries[i](work);
        // The last two take no TCB.
        const IdemIpStatus all = (entries[i] == TcpOut.wait) ? IDEMIP_OK : IDEMIP_ERR;
        TEST_ASSERT_EQUAL_INT((entries[i] == TcpOut.tick) ? IDEMIP_BUSY : all, io()->status);
    }
    io()->run_args = args;
    TcpOut.taken(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a connection that is not open has no data");
    io()->run_args = args;
    io()->run_args.data = EMBED_NULL;
    TcpOut.write(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// --- the signature -----------------------------------------------------------------------------

#if IDEMIP_ENABLE_TCP_AO
// One key of the two ends, each with its own IDs.
static void ao_keys(void)
{
    static const embed_u8 key[16] = {0x61u, 0x62u, 0x63u};
    TcpAoIo *const mine = IDEMIP_TCP_AO_IO(ao_mem);
    TcpAoIo *const theirs = IDEMIP_TCP_AO_IO(ao_peer_mem);
    mine->key_args = (TcpAoKeyArgs){.key = key,
                                    .remote_ip = g_peer4,
                                    .key_len = EMBED_SIZEOF(key),
                                    .ip_version = 4u,
                                    .send_id = 61u,
                                    .recv_id = 84u};
    TcpAo.add(ao_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, mine->status);
    theirs->key_args = (TcpAoKeyArgs){.key = key,
                                      .remote_ip = g_local4,
                                      .key_len = EMBED_SIZEOF(key),
                                      .ip_version = 4u,
                                      .send_id = 84u,
                                      .recv_id = 61u};
    TcpAo.add(ao_peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, theirs->status);
}
#endif

// RFC 5925 sec 5.2: the traffic key of a SYN has the ISN of its sender, and zero for the one of the peer.
void test_a_syn_has_the_signature_of_its_connection(void)
{
#if IDEMIP_ENABLE_TCP_AO
    ao_keys();
    TcpAoIo *const theirs = IDEMIP_TCP_AO_IO(ao_peer_mem);
    const embed_u16 pcb = opening();
    (void)loaded(pcb);
    table()->ctl.ao = (TcpPcbAo){.on = EMBED_TRUE, .send_id = 61u, .recv_id = 84u};
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    TcpOut.connect(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    static embed_u8 copy[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = got.seg, .bytes = got.len);
    TcpPcbAo state = {0};
    theirs->seg_args = (TcpAoSegArgs){
        .seg = copy, .state = &state, .local_ip = g_peer4, .remote_ip = g_local4, .len = got.len, .ip_version = 4u};
    TcpAo.check(ao_peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, theirs->verdict);
#endif
}

// RFC 5925 sec 7.4: each segment of a connection with the option has its MAC, and the peer takes it.
void test_an_ack_has_the_signature_of_its_connection(void)
{
#if IDEMIP_ENABLE_TCP_AO
    ao_keys();
    TcpAoIo *const mine = IDEMIP_TCP_AO_IO(ao_mem);
    TcpAoIo *const theirs = IDEMIP_TCP_AO_IO(ao_peer_mem);
    const embed_u16 pcb = connection(0u);
    (void)loaded(pcb);
    table()->ctl.ao = (TcpPcbAo){.on = EMBED_TRUE, .send_id = 61u, .recv_id = 84u, .snd_seq = ISS, .rcv_seq = IRS};
    TcpPcb.store(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    io()->reply_args = (TcpOutReplyArgs){
        .pcb = pcb, .seq = ISS + 1u, .ack = IRS + 1u, .flags = IDEMIP_TCP_ACK, .now_ms = NOW, .netif = 0u};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_AO_LEN, got.hdr_len);
    static embed_u8 copy[64];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = got.seg, .bytes = got.len);
    TcpPcbAo state = {.on = EMBED_TRUE, .send_id = 84u, .recv_id = 61u, .snd_seq = IRS, .rcv_seq = ISS};
    theirs->seg_args = (TcpAoSegArgs){.seg = copy,
                                      .state = &state,
                                      .local_ip = g_peer4,
                                      .remote_ip = g_local4,
                                      .len = got.len,
                                      .iss = IRS,
                                      .irs = ISS,
                                      .ip_version = 4u,
                                      .held = EMBED_TRUE,
                                      .irs_known = EMBED_TRUE};
    TcpAo.check(ao_peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, theirs->verdict);

    // The SYN,ACK of a cookie has the parameters that its SYN gave. Its ISS is its own number, and the IRS is one below
    // the acknowledgment.
    const TcpPcbAo syn = {.on = EMBED_TRUE, .send_id = 61u, .recv_id = 84u, .rcv_seq = IRS};
    const TcpOutReplyArgs for_the_connection = io()->reply_args;
    io()->reply_args = (TcpOutReplyArgs){.pcb = IDEMIP_TCP_PCB_NONE,
                                         .local_ip = g_local4,
                                         .remote_ip = g_peer4,
                                         .ao = &syn,
                                         .seq = ISS,
                                         .ack = IRS + 1u,
                                         .local_port = LOCAL_PORT,
                                         .remote_port = PEER_PORT,
                                         .flags = (embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK),
                                         .ip_version = 4u,
                                         .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    const Sent cookie = sent(1u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 4u + IDEMIP_TCP_OPT_AO_LEN, cookie.hdr_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = cookie.seg, .bytes = cookie.len);
    state = (TcpPcbAo){.on = EMBED_TRUE, .send_id = 84u, .recv_id = 61u, .snd_seq = IRS};
    theirs->seg_args.len = cookie.len;
    theirs->seg_args.irs = 0u;
    theirs->seg_args.irs_known = EMBED_FALSE;
    TcpAo.check(ao_peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, theirs->verdict);
    io()->reply_args = for_the_connection;

    // A connection whose key is gone sends nothing (sec 7.4).
    mine->index = 0u;
    TcpAo.remove(ao_mem);
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    // The same with no keys at all.
    io()->bind_args.tcp_ao = EMBED_NULL;
    TcpOut.bind(work);
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
#endif
}

// --- the refusals ---------------------------------------------------------------------------------

void test_a_reply_needs_its_units(void)
{
    TcpOut.bind(EMBED_NULL);
    TcpOut.reply(EMBED_NULL);
    io()->reply_args = (TcpOutReplyArgs){.pcb = IDEMIP_TCP_PCB_NONE,
                                         .local_ip = g_local4,
                                         .remote_ip = g_peer4,
                                         .local_port = LOCAL_PORT,
                                         .remote_port = PEER_PORT,
                                         .ip_version = 4u,
                                         .flags = IDEMIP_TCP_RST,
                                         .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->reply_args.ip_version = 5u;
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->reply_args.ip_version = 4u;
    io()->reply_args.local_ip = EMBED_NULL;
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->reply_args.pcb = 0u;
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no such connection is open");
    io()->reply_args.pcb = IDEMIP_TCP_PCB_NONE;
    io()->reply_args.local_ip = g_local4;
    const TcpOutBindArgs all = io()->bind_args;
    for (unsigned missing = 0u; missing < 3u; missing++)
    {
        io()->bind_args = all;
        embed_u8 **const units[3] = {&io()->bind_args.output, &io()->bind_args.tcp_pcb, &io()->bind_args.netif};
        *units[missing] = EMBED_NULL;
        TcpOut.bind(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        TcpOut.reply(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    mmgr_buf_zero(work, IDEMIP_TCP_OUT_BORROW);
    io()->bind_args = all;
    TcpOut.bind(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no clear ran");
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// With no TcpOut, each segment stays with the caller.
void test_with_no_send_unit_the_caller_has_the_reply(void)
{
    dispatch()->bind_args.tcp.out = EMBED_NULL;
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dispatch()->status);
    receive(300u, 900u, IDEMIP_TCP_ACK, 0u);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_RST, dispatch()->tcp_act);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}
