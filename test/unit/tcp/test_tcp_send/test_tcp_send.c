// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((size_t)(IDEMIP_TCP_OUT_BORROW + 16))
static uint8_t *work;
static uint8_t *peer_mem; // the builder of the segments that arrive
static uint8_t *output_mem;
static uint8_t *stats_mem;
static uint8_t *netif_mem;
static uint8_t *arp_mem;
static uint8_t *ip4_addr_mem;
static uint8_t *ip6_addr_mem;
static uint8_t *select_mem;
static uint8_t *flow_mem;
static uint8_t *nd_mem;
static uint8_t *dma_mem;
static uint8_t *phy_mem;
static uint8_t *dispatch_mem;
static uint8_t *tick_mem;
static uint8_t *raw_mem;
static uint8_t *vlan_mem;
static uint8_t *pcb_mem;
static uint8_t *in_mem;
static uint8_t *isn_mem;
#if IDEMIP_ENABLE_IP4_IDENT
static uint8_t *ident4_mem;
#endif
#if IDEMIP_ENABLE_IP6_IDENT
static uint8_t *ident6_mem;
#endif
#if IDEMIP_ENABLE_TCP_AO
static uint8_t *ao_mem;
static uint8_t *ao_peer_mem;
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
static const uint8_t g_local4[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 1u};
static const uint8_t g_peer4[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 9u};
static const uint8_t g_local6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 1u};
static const uint8_t g_peer6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 9u};
static const uint8_t g_ll[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, [15] = 1u};
static const uint8_t g_peer_ll[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, [15] = 9u};
static const uint8_t g_mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 0x01};
static const uint8_t g_peer_mac[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 0x09};
static const uint8_t g_data[64] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
static uint8_t g_in[IDEMIP_ETH_FRAME_MAX];
static uint8_t g_scratch[IDEMIP_ETH_FRAME_MAX];
static uint8_t g_ver; // the IP version of the case
static uint32_t g_now;
static uint8_t g_netif; // the interface that the next frame comes on
static uint16_t g_desc; // the descriptor of the next frame

// --- the engine ----------------------------------------------------------------

#define LOG_FRAMES 16u
static uint8_t g_log[LOG_FRAMES][IDEMIP_ETH_FRAME_MAX];
static size_t g_log_len[LOG_FRAMES];
static unsigned g_logged;
static unsigned g_room;
static unsigned g_claims;
static uint8_t *g_claimed;

static uint8_t *tx_claim(size_t len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_room == 0u)
    {
        return NULL;
    }
    g_room--;
    g_claimed = mmgr_pars_storage_tx_bufs + ((size_t)(g_claims & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
    g_claims++;
    return g_claimed;
}
static embed_bool tx_commit(size_t len)
{
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(LOG_FRAMES, g_logged, "the log of the engine is full");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_log[g_logged], .src = g_claimed, .bytes = len);
    g_log_len[g_logged] = len;
    g_logged++;
    return EMBED_TRUE;
}
static IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static const uint8_t *fake_mac(void)
{
    return g_mac;
}
static size_t no_rx_claim(const uint8_t **frame)
{
    (void)frame;
    return 0u;
}
static void fake_rx_open(void)
{
    // No frame is here, so a pass needs no bound.
}
static void fake_rx_release(const uint8_t *frame)
{
    (void)frame;
}
static void fake_cache(const void *at, size_t len)
{
    (void)at;
    (void)len;
}
static embed_bool fake_mdio_read(uint8_t addr, uint8_t reg, uint16_t *out)
{
    (void)addr;
    (void)reg;
    *out = 0u;
    return EMBED_TRUE;
}
static embed_bool fake_mdio_write(uint8_t addr, uint8_t reg, uint16_t val)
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
static const uint8_t *local(void)
{
    return (g_ver == 4u) ? g_local4 : g_local6;
}
static const uint8_t *remote(void)
{
    return (g_ver == 4u) ? g_peer4 : g_peer6;
}

static uint32_t ctr(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

static void add_addr6(const uint8_t *addr)
{
    IDEMIP_NETIF_IO(netif_mem)->addr6_args = (NetifAddr6Args){.addr = addr,
                                                              .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                                              .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                                              .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                                              .index = 0u};
    Netif.add_addr6(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
}

static void learn(void)
{
    static const uint8_t *const neighbors[2] = {g_peer6, g_peer_ll};
    IDEMIP_ARP_IO(arp_mem)->now_ms = NOW;
    IDEMIP_ARP_IO(arp_mem)->add_args =
        (ArpAddArgs){.spa = idemip_rd32(g_peer4), .sha = g_peer_mac, .pro = (uint16_t)IDEMIP_ARP_PRO_IPV4};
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
        Nd6.neighbor_set(nd_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    }
}

static void ip_up(void)
{
    static const uint8_t key[64] = {1u, 2u, 3u};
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
    nf->if_args.set = (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    nf->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    nf->addr4_args = (NetifAddr4Args){.addr = idemip_rd32(g_local4), .mask = 0xFFFFFF00u, .index = 0u};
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
    static const uint8_t secret[IDEMIP_TCP_ISN_SECRET_BYTES] = {9u, 8u, 7u};
    idemip_test_borrow(&pcb_mem, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&in_mem, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&isn_mem, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    idemip_test_borrow(&peer_mem, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    TcpPcb.clear(pcb_mem);
    TcpIn.clear(in_mem);
    TcpIsn.reset(isn_mem);
    IDEMIP_TCP_ISN_IO(isn_mem)->seed_args = (TcpIsnSeedArgs){.key = secret, .key_len = sizeof secret};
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
                                               .tcp_pcb = pcb_mem,
                                               .tcp_in = in_mem,
                                               .tcp_isn = isn_mem,
                                               .tcp_out = work};
#if IDEMIP_ENABLE_TCP_AO
    dispatch()->bind_args.tcp_ao = ao_mem;
#endif
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dispatch()->status);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u, .dma = dma_mem};
    Dispatch.if_bind(dispatch_mem);
    Tick.clear(tick_mem);
    TickIo *const ti = IDEMIP_TICK_IO(tick_mem);
    ti->bind_args =
        (TickBindArgs){.dispatch = dispatch_mem, .stats = stats_mem, .output = output_mem, .netif = netif_mem};
    Tick.bind(tick_mem);
    ti->if_args =
        (TickIfArgs){.dma = dma_mem, .nd6 = nd_mem, .out = g_scratch, .out_cap = sizeof g_scratch, .index = 0u};
    Tick.if_bind(tick_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

void setUp(void)
{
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
    ip_up();
    tcp_up();
    dispatch_up();
    learn();
}

void tearDown(void)
{
    for (size_t i = IDEMIP_TCP_OUT_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_TCP_OUT_BORROW");
    }
}

// --- the segments that arrive -------------------------------------------------------

// The segment of @p args in a frame from the peer. The addresses, the ports and the buffer are the usual ones.
static void receive_with(TcpOutBuildArgs args, uint8_t tos)
{
    const size_t header = (g_ver == 4u) ? IDEMIP_IPV4_HDR_LEN : IDEMIP_IPV6_HDR_LEN;
    uint8_t *const ip = g_in + IDEMIP_ETH_HDR_LEN;
    args.buf = ip + header;
    args.cap = (uint16_t)(sizeof g_in - IDEMIP_ETH_HDR_LEN - header);
    args.local_ip = (args.local_ip == NULL) ? remote() : args.local_ip;
    args.remote_ip = (args.remote_ip == NULL) ? local() : args.remote_ip;
    args.local_port = PEER_PORT;
    args.remote_port = LOCAL_PORT;
    args.ip_version = g_ver;
    args.data = (args.len != 0u) ? g_data : NULL;
    IDEMIP_TCP_OUT_IO(peer_mem)->build_args = args;
    TcpOut.build(peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_OUT_IO(peer_mem)->status);
    const uint16_t len = IDEMIP_TCP_OUT_IO(peer_mem)->res.built;
    if (g_ver == 4u)
    {
        const IdemIpIp4Fields h = {.src = idemip_rd32(args.local_ip),
                                   .dst = idemip_rd32(args.remote_ip),
                                   .total_len = (uint16_t)(IDEMIP_IPV4_HDR_LEN + len),
                                   .ttl = 64u,
                                   .proto = IDEMIP_IP4_PROTO_TCP,
                                   .tos = tos};
        idemip_eth_build(g_in, g_mac, g_peer_mac, (uint16_t)IDEMIP_ETHERTYPE_IPV4);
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
        idemip_eth_build(g_in, g_mac, g_peer_mac, (uint16_t)IDEMIP_ETHERTYPE_IPV6);
        idemip_ip6_build(ip, &h);
    }
    dispatch()->input_args = (DispatchInputArgs){.frame = g_in,
                                                 .len = IDEMIP_ETH_HDR_LEN + header + len,
                                                 .out = g_scratch,
                                                 .out_cap = sizeof g_scratch,
                                                 .now_ms = g_now,
                                                 .desc = g_desc,
                                                 .netif = g_netif};
    Dispatch.input(dispatch_mem);
}

static void receive(uint32_t seq, uint32_t ack, uint16_t flags, uint16_t len)
{
    receive_with((TcpOutBuildArgs){.seq = seq, .ack = ack, .flags = flags, .len = len, .wnd = 0x4000u}, 0u);
}

// A connection in @p state with the peer, with nothing in flight.
static uint16_t connection(uint16_t ctl_flags)
{
    static const IdemIpTcpState steps[] = {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED};
    TcpPcbIo *const tp = table();
    tp->open_args.ip_version = g_ver;
    TcpPcb.open(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const uint16_t pcb = tp->index;
    tp->bind_args = (TcpPcbAddrArgs){.ip = local(), .port = LOCAL_PORT, .index = pcb};
    TcpPcb.bind(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->connect_args = (TcpPcbAddrArgs){.ip = remote(), .port = PEER_PORT, .index = pcb};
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
    for (unsigned i = 0u; i < sizeof steps / sizeof steps[0]; i++)
    {
        tp->state = steps[i];
        TcpPcb.store(pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    }
    return pcb;
}

static const TcpPcbCtl *loaded(uint16_t pcb)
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
    for (Tick.drain(tick_mem); ti->status == IDEMIP_OK; Tick.drain(tick_mem))
    {
    }
    for (Tick.service(tick_mem); ti->status == IDEMIP_OK; Tick.service(tick_mem))
    {
    }
    for (Tick.flush(tick_mem); ti->status == IDEMIP_OK; Tick.flush(tick_mem))
    {
    }
}

// --- the segments that go out ---------------------------------------------------------

/** @brief One segment in the log, with its addresses, its ports and its checksum tested. */
typedef struct
{
    const uint8_t *ip;
    const uint8_t *seg;
    uint16_t len;
    uint16_t flags;
    uint16_t hdr_len;
} Sent;

static Sent sent_between(unsigned index, const uint8_t *src, const uint8_t *dst)
{
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(g_logged, index, "no such frame went out");
    const uint8_t *const ip = g_log[index] + IDEMIP_ETH_HDR_LEN;
    Sent out = {.ip = ip};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_peer_mac, g_log[index], IDEMIP_MAC_LEN);
    if (g_ver == 4u)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(ip, g_log_len[index] - IDEMIP_ETH_HDR_LEN));
        TEST_ASSERT_EQUAL_HEX32(idemip_rd32(src), idemip_ip4_src(ip));
        TEST_ASSERT_EQUAL_HEX32(idemip_rd32(dst), idemip_ip4_dst(ip));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_TCP, idemip_ip4_proto(ip));
        // RFC 1191 sec 3: a host that does Path MTU Discovery has DF in each datagram that it sends.
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_IP4_FLAG_DF, idemip_rd16(ip + IDEMIP_IP4_OFF_FLAGS_FRAG));
        out.seg = ip + idemip_ip4_hdr_len(ip);
        out.len = (uint16_t)(idemip_ip4_total_len(ip) - idemip_ip4_hdr_len(ip));
    }
    else
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(src, idemip_ip6_src(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(dst, idemip_ip6_dst(ip), IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_TCP, idemip_ip6_next_hdr(ip));
        out.seg = ip + IDEMIP_IPV6_HDR_LEN;
        out.len = idemip_ip6_payload_len(ip);
    }
    uint32_t sum = 0u;
    TEST_ASSERT_TRUE(idemip_pseudo_accum(&sum, g_ver, (uint8_t)IDEMIP_TCP_PROTO, src, dst, out.len));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(sum, out.seg, out.len)));
    TEST_ASSERT_EQUAL_UINT16(LOCAL_PORT, idemip_tcp_src_port(out.seg));
    TEST_ASSERT_EQUAL_UINT16(PEER_PORT, idemip_tcp_dst_port(out.seg));
    const uint16_t word = idemip_rd16(out.seg + IDEMIP_TCP_OFF_OFFS_FLAGS);
    out.flags = (uint16_t)(word & 0x01FFu);
    out.hdr_len = (uint16_t)((word >> IDEMIP_TCP_DOFF_SHIFT) << 2);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(out.hdr_len, out.len, "a segment with no data has its header alone");
    return out;
}

static Sent sent(unsigned index)
{
    return sent_between(index, local(), remote());
}

static void expect_numbers(const Sent *got, uint32_t seq, uint32_t ack, uint16_t flags)
{
    TEST_ASSERT_EQUAL_HEX16(flags, got->flags);
    TEST_ASSERT_EQUAL_UINT32(seq, idemip_rd32(got->seg + IDEMIP_TCP_OFF_SEQ));
    TEST_ASSERT_EQUAL_UINT32(ack, idemip_rd32(got->seg + IDEMIP_TCP_OFF_ACK));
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
        g_logged = 0u;
        receive(300u, 0u, IDEMIP_TCP_SYN, 0u);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        Sent got = sent(0u);
        expect_numbers(&got, 0u, 301u, (uint16_t)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK));
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN, got.len);
        TEST_ASSERT_EQUAL_UINT16(0u, idemip_rd16(got.seg + IDEMIP_TCP_OFF_WINDOW));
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
    static uint8_t *other_nd;
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    idemip_test_borrow(&other_nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    Nd6.clear(other_nd);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac, .mtu = 1500u, .index = 1u};
    Netif.bind(netif_mem);
    nf->if_args.index = 1u;
    nf->if_args.set = (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    nf->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    nf->addr6_args = (NetifAddr6Args){.addr = g_ll,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                      .index = 1u};
    Netif.add_addr6(netif_mem);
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
    Nd6.neighbor_set(other_nd);
    g_ver = 6u;
    for (g_netif = 0u; g_netif < 2u; g_netif++)
    {
        receive_with(
            (TcpOutBuildArgs){.local_ip = g_peer_ll, .remote_ip = g_ll, .seq = 5u, .ack = 77u, .flags = IDEMIP_TCP_ACK},
            0u);
        TEST_ASSERT_EQUAL_UINT(g_netif + 1u, g_logged);
        TEST_ASSERT_EQUAL_UINT8(g_netif, out->netif);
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

// The SYN,ACK of a TCB comes again until its ACK is there, so it is no answer that goes out by itself.
void test_a_syn_that_opens_a_connection_leaves_its_answer(void)
{
    table()->listen_args =
        (TcpPcbListenArgs){.ip = g_local4, .port = LOCAL_PORT, .backlog = 1u, .ip_version = 4u, .rcv_wnd = WINDOW};
    TcpPcb.listen(pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, table()->status);
    receive(300u, 0u, IDEMIP_TCP_SYN, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, dispatch()->pcb_kind);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, dispatch()->reply.flags);
    TEST_ASSERT_NOT_EQUAL_HEX32(0u, dispatch()->tcp_act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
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
    const uint32_t before = ctr(IDEMIP_STAT_TCP_OUT_SEGS);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_SYN, 0u);
    expect_nothing_asked();
    TEST_ASSERT_EQUAL_UINT32(before, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
}

// --- the acknowledgments -----------------------------------------------------------------

// RFC 9293 sec 3.10.7.4 MUST-58 and MUST-59: the segments of one batch get one ACK behind the last of them. Its window
// has the shift of RFC 7323 sec 2.3.
void test_a_batch_gets_one_ack(void)
{
    for (g_ver = 4u; g_ver <= 6u; g_ver += 2u)
    {
        g_logged = 0u;
        const uint16_t pcb = connection(0u);
        receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
        receive(IRS + 11u, ISS + 1u, IDEMIP_TCP_ACK, 20u);
        TEST_ASSERT_EQUAL_UINT(0u, g_logged);
        flush();
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const Sent got = sent(0u);
        expect_numbers(&got, ISS + 1u, IRS + 31u, IDEMIP_TCP_ACK);
        TEST_ASSERT_EQUAL_UINT16((WINDOW - 30u) >> SCALE, idemip_rd16(got.seg + IDEMIP_TCP_OFF_WINDOW));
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
    const uint16_t pcb = connection(0u);
    receive(IRS + 1u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    nf->if_args.index = 0u;
    nf->if_args.set = 0u;
    nf->if_args.clear = (uint16_t)IDEMIP_NETIF_FLAG_LINK_UP;
    Netif.set_flags(netif_mem);
    Dispatch.tcp_ack(dispatch_mem);
    Dispatch.tcp_ack(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, dispatch()->status);
    nf->if_args.set = (uint16_t)IDEMIP_NETIF_FLAG_LINK_UP;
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
    const uint16_t pcb = connection(0u);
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
void test_an_ack_has_the_timestamps(void)
{
    (void)connection((uint16_t)IDEMIP_TCP_CTL_TS_OK);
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
    const uint8_t *const option = got.seg + IDEMIP_TCP_HDR_LEN + 2u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_TS, option[0]);
    uint32_t offset = 0u;
#if IDEMIP_ENABLE_TCP_TS_OFFSET
    IDEMIP_TCP_ISN_IO(isn_mem)->gen_args = (TcpIsnGenArgs){.local_ip = local(),
                                                           .remote_ip = remote(),
                                                           .local_port = LOCAL_PORT,
                                                           .remote_port = PEER_PORT,
                                                           .ip_version = 4u};
    TcpIsn.ts_offset(isn_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(isn_mem)->status);
    offset = IDEMIP_TCP_ISN_IO(isn_mem)->ts_offset;
#endif
    TEST_ASSERT_EQUAL_UINT32(NOW + offset, idemip_rd32(option + 2));
    TEST_ASSERT_EQUAL_UINT32(0x1234u, idemip_rd32(option + 6));
}

// The SACK block @p index of a segment whose options start with the SACK option.
static void expect_block(const Sent *got, unsigned index, uint32_t left, uint32_t right)
{
    const uint8_t *const option = got->seg + IDEMIP_TCP_HDR_LEN + 2u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_SACK, option[0]);
    TEST_ASSERT_LESS_THAN_UINT((option[1] - 2u) / 8u, index);
    TEST_ASSERT_EQUAL_UINT32(left, idemip_rd32(option + 2u + (8u * index)));
    TEST_ASSERT_EQUAL_UINT32(right, idemip_rd32(option + 6u + (8u * index)));
}

// RFC 2018 sec 4: "SACK options SHOULD be included in all ACKs which do not ACK the highest sequence number in the data
// receiver's queue." The first block has the segment that came last, and the others follow, the most recent one ahead.
void test_an_ack_has_the_blocks_above_a_hole(void)
{
    static const struct
    {
        uint32_t seq;
        uint32_t left;
        uint32_t right;
        uint8_t blocks;
    } steps[] = {{301u, 301u, 311u, 1u}, {501u, 501u, 511u, 2u}, {311u, 301u, 321u, 2u}, {291u, 291u, 321u, 2u}};
    (void)connection((uint16_t)IDEMIP_TCP_CTL_SACK_OK);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u}; // the queue holds a frame of no ring
    Dispatch.if_bind(dispatch_mem);
    for (unsigned i = 0u; i < sizeof steps / sizeof steps[0]; i++)
    {
        g_desc = (uint16_t)i;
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
    }
    flush();
    TEST_ASSERT_EQUAL_UINT(5u, g_logged);
    const Sent after = sent(4u);
    expect_numbers(&after, ISS + 1u, IRS + 321u, IDEMIP_TCP_ACK);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, after.hdr_len);
    expect_block(&after, 0u, IRS + 501u, IRS + 511u);
}

// A segment inside data that is held already names the whole block still.
void test_a_block_holds_a_segment_inside_it(void)
{
    (void)connection((uint16_t)IDEMIP_TCP_CTL_SACK_OK);
    dispatch()->if_args = (DispatchIfArgs){.index = 0u};
    Dispatch.if_bind(dispatch_mem);
    g_desc = 0u;
    receive(IRS + 301u, ISS + 1u, IDEMIP_TCP_ACK, 10u);
    g_desc = 1u;
    receive(IRS + 303u, ISS + 1u, IDEMIP_TCP_ACK, 4u);
    flush();
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const Sent got = sent(0u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, got.hdr_len);
    expect_block(&got, 0u, IRS + 301u, IRS + 311u);
}

// The list has room for four blocks, and the oldest one gives way. RFC 2018 sec 3 has room for three beside the
// timestamps. With no block, the option is not there.
void test_the_newest_blocks_go_in_the_room_that_is_there(void)
{
    const uint16_t pcb = connection((uint16_t)(IDEMIP_TCP_CTL_SACK_OK | IDEMIP_TCP_CTL_TS_OK));
    io()->reply_args =
        (TcpOutReplyArgs){.pcb = pcb, .seq = ISS + 1u, .ack = IRS + 1u, .flags = IDEMIP_TCP_ACK, .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u, sent(0u).hdr_len);
    (void)loaded(pcb);
    for (uint32_t i = 1u; i <= IDEMIP_TCP_SACK_BLOCKS_MAX + 1u; i++)
    {
        tcp_sack.hold(&table()->ctl, IRS + (100u * i), IRS + (100u * i) + 50u);
    }
    TEST_ASSERT_EQUAL_UINT32(IRS + 500u, table()->ctl.sack_left[0]);
    TEST_ASSERT_EQUAL_UINT32(IRS + 200u, table()->ctl.sack_left[3]);
    TcpPcb.store(pcb_mem);
    TcpOut.reply(work);
    const Sent got = sent(1u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 12u + 4u + 24u, got.hdr_len);
    const uint8_t *const option = got.seg + IDEMIP_TCP_HDR_LEN + 14u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_SACK, option[0]);
    TEST_ASSERT_EQUAL_UINT8(26u, option[1]);
    TEST_ASSERT_EQUAL_UINT32(IRS + 500u, idemip_rd32(option + 2));
    TEST_ASSERT_EQUAL_UINT32(IRS + 300u, idemip_rd32(option + 18));
}

// A reset of a connection has no SACK block and tells no acknowledgment. RFC 7323 sec 3.2 has its timestamps as SHOULD.
void test_a_reset_of_a_connection_tells_no_ack(void)
{
    const uint16_t pcb = connection((uint16_t)(IDEMIP_TCP_CTL_SACK_OK | IDEMIP_TCP_CTL_TS_OK));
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
    const uint16_t pcb = connection((uint16_t)IDEMIP_TCP_CTL_TS_OK);
    io()->bind_args.stats = NULL;
    io()->bind_args.tcp_isn = NULL;
    TcpOut.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->reply_args =
        (TcpOutReplyArgs){.pcb = pcb, .seq = ISS + 1u, .ack = IRS + 1u, .flags = IDEMIP_TCP_ACK, .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT32(NOW, idemip_rd32(sent(0u).seg + IDEMIP_TCP_HDR_LEN + 4u));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
}

// RFC 3927 sec 2.6.2 has a link-local peer of IPv4 on the link too.
void test_a_link_local_peer_of_ip4_is_on_its_link(void)
{
    static const uint8_t mine[IDEMIP_TCP_PCB_ADDR_BYTES] = {169u, 254u, 0u, 1u};
    static const uint8_t theirs[IDEMIP_TCP_PCB_ADDR_BYTES] = {169u, 254u, 0u, 9u};
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    OutputIo *const out = IDEMIP_OUTPUT_IO(output_mem);
    nf->bind_args = (NetifBindArgs){.phy = phy_mem, .hwaddr = g_mac, .mtu = 1500u, .index = 1u};
    Netif.bind(netif_mem);
    out->if_args = (OutputIfArgs){.dma = dma_mem, .index = 1u};
    Output.if_bind(output_mem);
    for (uint8_t i = 0u; i < 2u; i++)
    {
        nf->if_args.index = i;
        nf->if_args.set = (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
        nf->if_args.clear = 0u;
        Netif.set_flags(netif_mem);
        nf->addr4_args = (NetifAddr4Args){.addr = idemip_rd32(mine), .mask = 0xFFFF0000u, .index = i};
        Netif.set_addr4(netif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    }
    for (uint8_t i = 0u; i < 2u; i++)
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
        TEST_ASSERT_EQUAL_UINT8(i, out->netif);
    }
}

// RFC 1122 sec 3.2.1.8 (c): the answer to a segment that came by a source route goes back by its return route.
void test_a_reply_takes_the_return_route(void)
{
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    static const uint8_t far[IDEMIP_TCP_PCB_ADDR_BYTES] = {203u, 0u, 113u, 5u};
    Ip4SourceRoute route = {.count = 1u};
    route.hop[0] = idemip_rd32(g_peer4);
    io()->reply_args = (TcpOutReplyArgs){.pcb = IDEMIP_TCP_PCB_NONE,
                                         .local_ip = g_local4,
                                         .remote_ip = far,
                                         .route = &route,
                                         .ip_version = 4u,
                                         .flags = IDEMIP_TCP_RST,
                                         .now_ms = NOW};
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT(1u, g_logged);
    const uint8_t *const ip = g_log[0] + IDEMIP_ETH_HDR_LEN;
    TEST_ASSERT_GREATER_THAN_UINT8(IDEMIP_IPV4_HDR_LEN, idemip_ip4_hdr_len(ip));
    TEST_ASSERT_EQUAL_HEX32(idemip_rd32(g_peer4), idemip_ip4_dst(ip));
    // The checksum is over the last destination (RFC 9293 sec 3.1).
    const uint16_t len = (uint16_t)(idemip_ip4_total_len(ip) - idemip_ip4_hdr_len(ip));
    uint32_t sum = 0u;
    TEST_ASSERT_TRUE(idemip_pseudo_accum(&sum, 4u, (uint8_t)IDEMIP_TCP_PROTO, g_local4, far, len));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(sum, ip + idemip_ip4_hdr_len(ip), len)));
#endif
}

// RFC 3168 sec 6.1.3 has the echo in each ACK until a CWR comes. Sec 6.1.4 has the ACK itself with no ECT, and the
// Differentiated Services bits of the connection stay.
void test_an_ack_has_the_echo_of_a_mark(void)
{
    const uint16_t pcb = connection((uint16_t)IDEMIP_TCP_CTL_ECN_OK);
    table()->opt_args.index = pcb;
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
    expect_numbers(&got, ISS + 1u, IRS + 11u, (uint16_t)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE));
    TEST_ASSERT_EQUAL_HEX8(0xB8u, idemip_ip4_tos(got.ip));
    TEST_ASSERT_EQUAL_UINT8(33u, idemip_ip4_ttl(got.ip));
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
        receive(300u, 0u, IDEMIP_TCP_SYN, 0u);
        TEST_ASSERT_EQUAL_UINT(1u, g_logged);
        const Sent got = sent(0u);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, got.flags);
        TEST_ASSERT_EQUAL_UINT32(301u, idemip_rd32(got.seg + IDEMIP_TCP_OFF_ACK));
        TEST_ASSERT_EQUAL_UINT16(0x3000u, idemip_rd16(got.seg + IDEMIP_TCP_OFF_WINDOW));
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 4u, got.hdr_len);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_MSS, got.seg[IDEMIP_TCP_HDR_LEN]);
        TEST_ASSERT_EQUAL_UINT16((g_ver == 4u) ? 1460u : 1440u, idemip_rd16(got.seg + IDEMIP_TCP_HDR_LEN + 2u));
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
                                  .flags = (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK),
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

// --- the signature -----------------------------------------------------------------------------

// RFC 5925 sec 7.4: each segment of a connection with the option has its MAC, and the peer takes it.
void test_an_ack_has_the_signature_of_its_connection(void)
{
#if IDEMIP_ENABLE_TCP_AO
    static const uint8_t key[16] = {0x61u, 0x62u, 0x63u};
    TcpAoIo *const mine = IDEMIP_TCP_AO_IO(ao_mem);
    TcpAoIo *const theirs = IDEMIP_TCP_AO_IO(ao_peer_mem);
    mine->key_args = (TcpAoKeyArgs){
        .key = key, .remote_ip = g_peer4, .key_len = sizeof key, .ip_version = 4u, .send_id = 61u, .recv_id = 84u};
    TcpAo.add(ao_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, mine->status);
    theirs->key_args = (TcpAoKeyArgs){
        .key = key, .remote_ip = g_local4, .key_len = sizeof key, .ip_version = 4u, .send_id = 84u, .recv_id = 61u};
    TcpAo.add(ao_peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, theirs->status);
    const uint16_t pcb = connection(0u);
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
    static uint8_t copy[64];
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
                                         .flags = (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK),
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
    io()->bind_args.tcp_ao = NULL;
    TcpOut.bind(work);
    TcpOut.reply(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT(2u, g_logged);
#endif
}

// --- the refusals ---------------------------------------------------------------------------------

void test_a_reply_needs_its_units(void)
{
    TcpOut.bind(NULL);
    TcpOut.reply(NULL);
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
    io()->reply_args.local_ip = NULL;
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
        uint8_t **const units[3] = {&io()->bind_args.output, &io()->bind_args.tcp_pcb, &io()->bind_args.netif};
        *units[missing] = NULL;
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
    dispatch()->bind_args.tcp_out = NULL;
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dispatch()->status);
    receive(300u, 900u, IDEMIP_TCP_ACK, 0u);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_RST, dispatch()->tcp_act);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_OUT_SEGS));
    TEST_ASSERT_EQUAL_UINT(0u, g_logged);
}
