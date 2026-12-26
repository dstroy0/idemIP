// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// One host on a link, with its whole receive path, send path, IPv4 configuration and tick. The suite plays a neighbor
// and a DHCP server. It moves frames and reads the clock. It takes no decision of RFC 5227, RFC 2131 or RFC 3927.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_TEST_IP4_HOST_H
#define IDEMIP_TEST_IP4_HOST_H

#include "src/netif/ip4_config.h"

#include "src/arp/arp.h"
#include "src/arp/arp_table.h"
#include "src/autoip/autoip.h"
#include "src/core/dispatch.h"
#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/core/tick.h"
#include "src/dhcp/dhcp4.h"
#include "src/dns/resolver.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmp_in.h"
#include "src/icmp/irdp_host.h"
#include "src/idemip_owners.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"
#include "src/netif/dma.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_isn.h"
#include "src/tcp/tcp_out.h"
#include "src/tcp/tcp_pcb.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_pcb.h"
#include "test/support/borrows.h"

#include "unity.h"

#define FRAME 640u
#define WIRE 16u
#define LOG 400u
#define START 5000u
#define HOST 0u
#define PEER 1u
#define SERVER 2u

// RFC 5737 has 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24 for documentation.
#define NET 0xC0000200u
#define MASK 0xFFFFFF00u
#define GATEWAY (NET + 1u)
#define SERVER_IP (NET + 2u)
#define LEASE (NET + 51u)
#define OTHER_LEASE (NET + 60u)
#define STATIC (NET + 10u)
#define SECOND 0xC6336405u
#define THIRD 0xCB007105u
#define BROADCAST 0xFFFFFFFFu
#define IS_LINK_LOCAL(a) (((a) & 0xFFFF0000u) == 0xA9FE0000u)

typedef struct
{
    uint8_t *stats;
    uint8_t *netif;
    uint8_t *loopif;
    uint8_t *vlan;
    uint8_t *arp;
    uint8_t *ip4_addr;
    uint8_t *route;
    uint8_t *icmp_in;
    uint8_t *dma;
    uint8_t *phy;
    uint8_t *output;
    uint8_t *autoip;
    uint8_t *conf;
    uint8_t *dispatch;
    uint8_t *tick;
#if IDEMIP_ENABLE_IP4_IDENT
    uint8_t *ident;
#endif
#if IDEMIP_ENABLE_UDP
    uint8_t *dhcp;
#endif
#if IDEMIP_RUNS_RESOLVER
    uint8_t *dns;
    uint8_t *resolver;
    uint8_t *udp_pcb;
#endif
#if IDEMIP_ENABLE_TCP
    uint8_t *tcp_out;
    uint8_t *tcp_pcb;
    uint8_t *tcp_in;
    uint8_t *isn;
#endif
#if IDEMIP_ENABLE_IRDP_HOST
    uint8_t *irdp;
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    uint8_t *router;
#endif
    uint8_t *igmp;
} Units;

typedef struct
{
    uint8_t bytes[FRAME];
    size_t len;
    uint32_t at;
} Packet;

static Units u;
static Packet g_wire[WIRE];
static unsigned g_wired;
static Packet g_log[LOG];
static unsigned g_logged;
static uint8_t g_scratch[IDEMIP_ETH_FRAME_MAX];
static uint8_t g_in[FRAME];
static uint32_t g_claims;
static uint32_t g_room;
static uint32_t g_now;
static uint32_t g_ticked;
static uint32_t g_random;
static uint32_t g_taken[2];    // the addresses that the neighbor has
static embed_bool g_all_taken; // each link-local address is one of the neighbor

// The DHCP server of the suite.
static embed_bool g_serves;
static embed_bool g_refuses;
static uint32_t g_offer;
static uint32_t g_router;
static uint32_t g_mask;
static uint32_t g_lease_s;
static const uint8_t *g_routes;
static size_t g_routes_len;
static uint16_t g_client_port;
static embed_bool g_loud;   // each answer is a broadcast
static embed_bool g_direct; // each answer is a unicast
static uint32_t g_v6only;   // the seconds of option 108, or 0
static uint32_t g_dns[2];   // the name servers of option 6. 0 is none

typedef void (*Station)(const Packet *p);
static Station g_station;   // what hears each frame of the host too, or null
static embed_bool g_alone;  // the host has a resolver, and its configuration does not know it
static unsigned g_tcp_news; // the steps of a tick that told the application of a connection

static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) uint8_t g_rx_bufs[(size_t)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) uint8_t g_tx_bufs[(size_t)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];

static const uint8_t g_mac[3][IDEMIP_MAC_LEN] = {
    {0x02u, 0u, 0u, 0u, 0u, 0x0Au}, {0x02u, 0u, 0u, 0u, 0u, 0x0Bu}, {0x02u, 0u, 0u, 0u, 0u, 0xA0u}};
static const uint8_t g_everyone[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
static const uint8_t g_nobody[IDEMIP_MAC_LEN] = {0u};

static inline uint32_t draw(void)
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 17;
    g_random ^= g_random << 5;
    return g_random;
}

// --- the link ----------------------------------------------------------------

static inline uint8_t *tx_buffer(uint32_t claim)
{
    return g_tx_bufs + ((size_t)(claim & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}
static inline uint8_t *tx_claim(size_t len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_room == 0u)
    {
        return NULL;
    }
    g_room--;
    g_claims++;
    return tx_buffer(g_claims - 1u);
}
static inline embed_bool tx_commit(size_t len)
{
    TEST_ASSERT_LESS_OR_EQUAL_size_t(FRAME, len);
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(WIRE, g_wired, "the link is full");
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(LOG, g_logged, "the log is full");
    Packet *const p = &g_wire[g_wired];
    g_wired++;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->bytes, .src = tx_buffer(g_claims - 1u), .bytes = len);
    p->len = len;
    p->at = g_now;
    g_log[g_logged] = *p;
    g_logged++;
    return EMBED_TRUE;
}
static inline IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static inline const uint8_t *fake_mac(void)
{
    return g_mac[HOST];
}
static inline size_t no_rx_claim(const uint8_t **frame)
{
    (void)frame;
    return 0u;
}
static inline void fake_rx_open(void)
{
    // The suite gives each frame to dispatch itself.
}
static inline void fake_rx_release(const uint8_t *frame)
{
    (void)frame;
}
static inline void fake_cache(const void *at, size_t len)
{
    (void)at;
    (void)len;
}
static inline embed_bool fake_mdio_read(uint8_t addr, uint8_t reg, uint16_t *out)
{
    (void)addr;
    (void)reg;
    *out = 0u;
    return EMBED_TRUE;
}
static inline embed_bool fake_mdio_write(uint8_t addr, uint8_t reg, uint16_t val)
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

// --- the host ----------------------------------------------------------------

static inline Ip4ConfigIo *conf(void)
{
    return IDEMIP_IP4_CONFIG_IO(u.conf);
}

static inline void borrow_all(void)
{
    idemip_test_borrow(&u.stats, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&u.netif, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&u.loopif, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&u.vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&u.arp, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&u.ip4_addr, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&u.route, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&u.icmp_in, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    idemip_test_borrow(&u.dma, IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&u.phy, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&u.output, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&u.autoip, IDEMIP_AUTOIP_BORROW, idemip_owner_autoip);
    idemip_test_borrow(&u.conf, IDEMIP_IP4_CONFIG_BORROW, idemip_owner_ip4_config);
    idemip_test_borrow(&u.dispatch, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&u.tick, IDEMIP_TICK_BORROW, idemip_owner_tick);
    idemip_test_borrow(&u.igmp, IDEMIP_IGMP_BORROW, idemip_owner_igmp);
#if IDEMIP_ENABLE_IRDP_ROUTER
    idemip_test_borrow(&u.router, IDEMIP_IRDP_ROUTER_BORROW, idemip_owner_irdp_router);
#endif
#if IDEMIP_ENABLE_IP4_IDENT
    idemip_test_borrow(&u.ident, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
#endif
#if IDEMIP_ENABLE_UDP
    idemip_test_borrow(&u.dhcp, IDEMIP_DHCP4_BORROW, idemip_owner_dhcp4);
#endif
#if IDEMIP_RUNS_RESOLVER
    idemip_test_borrow(&u.dns, IDEMIP_DNS_BORROW, idemip_owner_dns);
    idemip_test_borrow(&u.resolver, IDEMIP_RESOLVER_BORROW, idemip_owner_resolver);
    idemip_test_borrow(&u.udp_pcb, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
#endif
#if IDEMIP_ENABLE_TCP
    idemip_test_borrow(&u.tcp_out, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    idemip_test_borrow(&u.tcp_pcb, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&u.tcp_in, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&u.isn, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
#endif
#if IDEMIP_ENABLE_IRDP_HOST
    idemip_test_borrow(&u.irdp, IDEMIP_IRDP_HOST_BORROW, idemip_owner_irdp_host);
#endif
}

static inline void host_reset(void)
{
    g_now = START;
    g_ticked = START - 1u;
    g_random = 0x1234567u;
    g_wired = 0u;
    g_logged = 0u;
    g_claims = 0u;
    g_room = 100000u;
    g_taken[0] = 0u;
    g_taken[1] = 0u;
    g_all_taken = EMBED_FALSE;
    g_serves = EMBED_FALSE;
    g_refuses = EMBED_FALSE;
    g_offer = LEASE;
    g_router = GATEWAY;
    g_mask = MASK;
    g_lease_s = 1000u;
    g_routes = NULL;
    g_routes_len = 0u;
    g_v6only = 0u;
    g_dns[0] = 0u;
    g_dns[1] = 0u;
    g_station = NULL;
    g_tcp_news = 0u;
    g_alone = EMBED_FALSE;
    g_client_port = 68u;
    g_loud = EMBED_FALSE;
    g_direct = EMBED_FALSE;
    borrow_all();
}

static inline void set_flags(uint16_t set, uint16_t clear)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    nf->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = 0u};
    Netif.set_flags(u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static inline void link_goes(embed_bool up)
{
    const uint16_t both = (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    set_flags(up ? both : 0u, up ? 0u : (uint16_t)IDEMIP_NETIF_FLAG_LINK_UP);
}

static inline void paths_up(void)
{
    static const uint8_t key[64] = {4u, 5u, 6u};
    Output.clear(u.output);
    OutputIo *const out = IDEMIP_OUTPUT_IO(u.output);
    out->bind_args = (OutputBindArgs){.stats = u.stats,
                                      .netif = u.netif,
                                      .loopif = u.loopif,
                                      .arp = u.arp,
                                      .ip4_addr = u.ip4_addr,
                                      .ip4_route = u.route};
#if IDEMIP_ENABLE_IP4_IDENT
    IDEMIP_IP4_IDENT_IO(u.ident)->key = key;
    Ip4Ident.clear(u.ident);
    out->bind_args.ip4_ident = u.ident;
#else
    (void)key;
#endif
    Output.bind(u.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    out->if_args = (OutputIfArgs){.dma = u.dma, .index = 0u};
    Output.if_bind(u.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);

#if IDEMIP_RUNS_RESOLVER
    Dns.clear(u.dns);
    UdpPcb.clear(u.udp_pcb);
    Resolver.clear(u.resolver);
    IDEMIP_RESOLVER_IO(u.resolver)->bind_args =
        (ResolverBindArgs){.dns = u.dns, .output = u.output, .udp_pcb = u.udp_pcb, .retries = 2u};
#if IDEMIP_ENABLE_TCP
    IDEMIP_RESOLVER_IO(u.resolver)->bind_args.tcp_out = u.tcp_out;
    IDEMIP_RESOLVER_IO(u.resolver)->bind_args.tcp_pcb = u.tcp_pcb;
#endif
    Resolver.bind(u.resolver);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RESOLVER_IO(u.resolver)->status);
#endif

    Igmp.clear(u.igmp);
    IDEMIP_IGMP_IO(u.igmp)->bind_args.output = u.output;
    Igmp.bind(u.igmp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(u.igmp)->status);

    Dispatch.clear(u.dispatch);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u.dispatch);
    di->bind_args = (DispatchBindArgs){.stats = u.stats,
                                       .netif = u.netif,
                                       .loopif = u.loopif,
                                       .vlan = u.vlan,
                                       .arp = u.arp,
                                       .ip4_addr = u.ip4_addr,
                                       .icmp_in = u.icmp_in,
                                       .igmp = u.igmp,
                                       .output = u.output};
#if IDEMIP_RUNS_RESOLVER
    di->bind_args.resolver = u.resolver;
#endif
#if IDEMIP_ENABLE_TCP
    di->bind_args.tcp_pcb = u.tcp_pcb;
    di->bind_args.tcp_in = u.tcp_in;
    di->bind_args.tcp_isn = u.isn;
    di->bind_args.tcp_out = u.tcp_out;
#endif
    Dispatch.bind(u.dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    di->if_args = (DispatchIfArgs){.dma = u.dma, .ip4_config = u.conf, .index = 0u};
    Dispatch.if_bind(u.dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);

    Tick.clear(u.tick);
    TickIo *const ti = IDEMIP_TICK_IO(u.tick);
    ti->bind_args = (TickBindArgs){.dispatch = u.dispatch,
                                   .stats = u.stats,
                                   .arp = u.arp,
                                   .output = u.output,
                                   .igmp = u.igmp,
                                   .netif = u.netif,
                                   .loopif = u.loopif};
#if IDEMIP_RUNS_RESOLVER
    ti->bind_args.resolver = u.resolver;
#endif
#if IDEMIP_ENABLE_TCP
    ti->bind_args.tcp_out = u.tcp_out;
#endif
    Tick.bind(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    ti->if_args = (TickIfArgs){
        .dma = u.dma, .ip4_config = u.conf, .out = g_scratch, .out_cap = IDEMIP_ETH_FRAME_MAX, .index = 0u};
    Tick.if_bind(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

#if IDEMIP_ENABLE_UDP
static IdemIpDhcp4Cfg g_dhcp_cfg;
#endif

// The host with the units that the case asks for. The interface is down.
static inline void host_up(embed_bool dhcp, embed_bool local)
{
    Stats.clear(u.stats);
    Netif.clear(u.netif);
    Loopif.clear(u.loopif);
    Vlan.clear(u.vlan);
    ArpTable.clear(u.arp);
    Ip4Addr.clear(u.ip4_addr);
    Ip4Route.clear(u.route);
    IcmpIn.clear(u.icmp_in);
    AutoIp.clear(u.autoip);
    Dma.clear(u.dma);
    IDEMIP_DMA_IO(u.dma)->bind_args = (DmaBindArgs){.drv = &g_drv, .rx_base = g_rx_bufs, .tx_base = g_tx_bufs};
    Dma.bind(u.dma);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(u.dma)->status);
    IDEMIP_NETIF_IO(u.netif)->bind_args =
        (NetifBindArgs){.phy = u.phy, .hwaddr = g_mac[HOST], .mtu = 1500u, .index = 0u};
    Netif.bind(u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(u.netif)->status);
#if IDEMIP_ENABLE_TCP
    static const uint8_t secret[IDEMIP_TCP_ISN_SECRET_BYTES] = {7u, 8u, 9u};
    TcpIn.clear(u.tcp_in);
    TcpIsn.reset(u.isn);
    IDEMIP_TCP_ISN_IO(u.isn)->seed_args = (TcpIsnSeedArgs){.key = secret, .key_len = sizeof secret, .base = START};
    TcpIsn.seed(u.isn);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(u.isn)->status);
#endif
    paths_up();
    Ip4Config.clear(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    conf()->bind_args = (Ip4ConfigBindArgs){
        .netif = u.netif, .output = u.output, .ip4_route = u.route, .autoip = local ? u.autoip : NULL, .index = 0u};
#if IDEMIP_ENABLE_UDP
    // RFC 9915 sec 11.4 has this form of a DUID: its type 3, the hardware type 1, and the address.
    static const uint8_t duid[] = {0u, 3u, 0u, 1u, 0x02u, 0u, 0u, 0u, 0u, 0x0Au};
    g_dhcp_cfg = (IdemIpDhcp4Cfg){.chaddr = g_mac[HOST],
                                  .duid = duid,
                                  .duid_len = sizeof duid,
                                  .htype = 1u,
                                  .hlen = IDEMIP_MAC_LEN,
                                  .broadcast = EMBED_TRUE,
                                  .netif = 0u};
    Dhcp4.clear(u.dhcp);
    IDEMIP_DHCP4_IO(u.dhcp)->bind_args.cfg = &g_dhcp_cfg;
    Dhcp4.bind(u.dhcp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(u.dhcp)->status);
    conf()->bind_args.dhcp4 = dhcp ? u.dhcp : NULL;
#if IDEMIP_RUNS_RESOLVER
    conf()->bind_args.resolver = g_alone ? NULL : u.resolver;
#endif
#else
    (void)dhcp;
#endif
#if IDEMIP_ENABLE_TCP
    TcpPcb.clear(u.tcp_pcb);
    TcpOut.clear(u.tcp_out);
    IDEMIP_TCP_OUT_IO(u.tcp_out)->bind_args = (TcpOutBindArgs){
        .stats = u.stats, .netif = u.netif, .output = u.output, .tcp_pcb = u.tcp_pcb, .tcp_isn = u.isn};
    TcpOut.bind(u.tcp_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_OUT_IO(u.tcp_out)->status);
    conf()->bind_args.tcp_out = u.tcp_out;
    conf()->bind_args.tcp_pcb = u.tcp_pcb;
#endif
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
}

// --- the neighbor and the server ------------------------------------------------

static inline void take_frame(const uint8_t *frame, size_t len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_in, .src = frame, .bytes = len);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(u.dispatch);
    io->input_args = (DispatchInputArgs){.frame = g_in,
                                         .len = len,
                                         .out = g_scratch,
                                         .out_cap = IDEMIP_ETH_FRAME_MAX,
                                         .now_ms = g_now,
                                         .rand = draw(),
                                         .desc = IDEMIP_DISPATCH_DESC_NONE,
                                         .netif = 0u};
    Dispatch.input(u.dispatch);
}

static inline void say_arp(uint8_t who, uint16_t op, uint32_t spa, uint32_t tpa)
{
    uint8_t frame[IDEMIP_ETH_FRAME_MIN] = {0u};
    idemip_eth_build(frame, (op == IDEMIP_ARP_OP_REPLY) ? g_mac[HOST] : g_everyone, g_mac[who],
                     (uint16_t)IDEMIP_ETHERTYPE_ARP);
    idemip_arp_build(frame + IDEMIP_ETH_HDR_LEN, op, g_mac[who], spa, tpa);
    take_frame(frame, sizeof frame);
}

static inline const uint8_t *arp_of(const Packet *p)
{
    return (idemip_eth_type(p->bytes) == IDEMIP_ETHERTYPE_ARP) ? p->bytes + IDEMIP_ETH_HDR_LEN : NULL;
}

static inline embed_bool is_taken(uint32_t addr)
{
    return (embed_bool)(addr != 0u &&
                        (addr == g_taken[0] || addr == g_taken[1] || (g_all_taken && IS_LINK_LOCAL(addr))));
}

#if IDEMIP_ENABLE_UDP

static inline const uint8_t *dhcp_of(const Packet *p)
{
    const uint8_t *const ip = p->bytes + IDEMIP_ETH_HDR_LEN;
    if (idemip_eth_type(p->bytes) != IDEMIP_ETHERTYPE_IPV4 || idemip_ip4_proto(ip) != IDEMIP_IP4_PROTO_UDP ||
        idemip_udp_dst_port(ip + IDEMIP_IPV4_HDR_LEN) != 67u)
    {
        return NULL;
    }
    return ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_UDP_HDR_LEN;
}

// The value of one option of a message, or null.
static inline const uint8_t *option(const uint8_t *msg, uint8_t code)
{
    const uint8_t *at = msg + IDEMIP_DHCP4_FIXED_LEN;
    while (*at != IDEMIP_DHCP4_OPT_END)
    {
        if (*at == code)
        {
            return at + 2u;
        }
        at += (*at == IDEMIP_DHCP4_OPT_PAD) ? 1u : 2u + (size_t)at[1];
    }
    return NULL;
}

static inline size_t put_option(uint8_t *at, uint8_t code, uint32_t value)
{
    at[0] = code;
    at[1] = 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 2u, .val = value, .width = MMGR_ENDIAN_32);
    return 6u;
}

// One message of the server, to @p dst, about the client's transaction @p xid.
static inline void server_says(uint8_t type, uint32_t xid, uint32_t yiaddr, uint32_t dst)
{
    static uint8_t frame[FRAME];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame, .val = 0, .bytes = sizeof frame);
    uint8_t *const ip = frame + IDEMIP_ETH_HDR_LEN;
    uint8_t *const msg = ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_UDP_HDR_LEN;
    msg[0] = 2u;
    msg[1] = 1u;
    msg[2] = IDEMIP_MAC_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 4u, .val = xid, .width = MMGR_ENDIAN_32);
    msg[10] = 0x80u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 16u, .val = yiaddr, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 28u, .src = g_mac[HOST], .bytes = IDEMIP_MAC_LEN);
    size_t len = IDEMIP_DHCP4_FIXED_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len - 4u, .val = 0x63825363u, .width = MMGR_ENDIAN_32);
    msg[len] = IDEMIP_DHCP4_OPT_MSG_TYPE;
    msg[len + 1u] = 1u;
    msg[len + 2u] = type;
    len += 3u;
    len += put_option(msg + len, IDEMIP_DHCP4_OPT_SERVER_ID, SERVER_IP);
    if (type != (uint8_t)IDEMIP_DHCP4_NAK)
    {
        // RFC 2131 sec 4.3.5: the answer to a DHCPINFORM has no 'yiaddr' and no lease time.
        len += (yiaddr != 0u) ? put_option(msg + len, IDEMIP_DHCP4_OPT_LEASE_TIME, g_lease_s) : 0u;
        len += (g_mask != 0u) ? put_option(msg + len, IDEMIP_DHCP4_OPT_SUBNET_MASK, g_mask) : 0u;
        len += put_option(msg + len, IDEMIP_DHCP4_OPT_ROUTER, g_router);
        len += (g_v6only != 0u) ? put_option(msg + len, IDEMIP_DHCP4_OPT_V6ONLY, g_v6only) : 0u;
        if (g_dns[0] != 0u)
        {
            const uint8_t octets = (g_dns[1] != 0u) ? 8u : 4u;
            msg[len] = IDEMIP_DHCP4_OPT_DNS_SERVER;
            msg[len + 1u] = octets;
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 2u, .val = g_dns[0], .width = MMGR_ENDIAN_32);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 6u, .val = g_dns[1], .width = MMGR_ENDIAN_32);
            len += 2u + (size_t)octets;
        }
        if (g_routes != NULL)
        {
            msg[len] = IDEMIP_DHCP4_OPT_ROUTES;
            msg[len + 1u] = (uint8_t)g_routes_len;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len + 2u, .src = g_routes, .bytes = g_routes_len);
            len += 2u + g_routes_len;
        }
    }
    msg[len] = IDEMIP_DHCP4_OPT_END;
    len = (len + 1u < 300u) ? 300u : len + 1u;
    const uint16_t udp_len = (uint16_t)(len + IDEMIP_UDP_HDR_LEN);
    idemip_eth_build(frame, (dst == BROADCAST) ? g_everyone : g_mac[HOST], g_mac[SERVER],
                     (uint16_t)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (uint16_t)(udp_len + IDEMIP_IPV4_HDR_LEN),
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_UDP,
                                    .src = SERVER_IP,
                                    .dst = dst};
    idemip_ip4_build(ip, &fields);
    idemip_udp_build(ip + IDEMIP_IPV4_HDR_LEN, 67u, g_client_port, udp_len);
    idemip_udp_cksum_write(ip + IDEMIP_IPV4_HDR_LEN, udp_len, SERVER_IP, dst);
    take_frame(frame, IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + (size_t)udp_len);
}

static inline void serve(const Packet *p)
{
    const uint8_t *const msg = dhcp_of(p);
    if (msg == NULL || !g_serves)
    {
        return;
    }
    const uint8_t type = option(msg, IDEMIP_DHCP4_OPT_MSG_TYPE)[0];
    // Explicit cast narrows the read to its width.
    const uint32_t xid = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 4u, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    const uint32_t ciaddr =
        (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 12u, .width = MMGR_ENDIAN_32);
    const uint32_t start = g_direct ? g_offer : BROADCAST;
    const uint32_t to = (ciaddr != 0u && !g_loud) ? ciaddr : start;
    if (type == (uint8_t)IDEMIP_DHCP4_DISCOVER)
    {
        server_says((uint8_t)IDEMIP_DHCP4_OFFER, xid, g_offer, start);
    }
    if (type == (uint8_t)IDEMIP_DHCP4_INFORM)
    {
        server_says((uint8_t)IDEMIP_DHCP4_ACK, xid, 0u, ciaddr);
    }
    if (type == (uint8_t)IDEMIP_DHCP4_REQUEST)
    {
        server_says(g_refuses ? (uint8_t)IDEMIP_DHCP4_NAK : (uint8_t)IDEMIP_DHCP4_ACK, xid, g_refuses ? 0u : g_offer,
                    g_refuses ? BROADCAST : to);
    }
}

#endif

static inline void answer(const Packet *p)
{
    if (g_station != NULL)
    {
        g_station(p);
    }
    const uint8_t *const arp = arp_of(p);
    if (arp != NULL)
    {
        const uint32_t about = idemip_arp_tpa(arp);
        if (is_taken(about))
        {
            say_arp(PEER, IDEMIP_ARP_OP_REPLY, about, idemip_arp_spa(arp));
        }
        if (g_serves && idemip_arp_op(arp) == IDEMIP_ARP_OP_REQUEST && about == SERVER_IP)
        {
            say_arp(SERVER, IDEMIP_ARP_OP_REPLY, about, idemip_arp_spa(arp));
        }
    }
#if IDEMIP_ENABLE_UDP
    serve(p);
#endif
}

// --- the clock ------------------------------------------------------------------

// One tick. A host that sleeps for the wait misses nothing, and one whose wait ended has work.
static inline uint32_t run_tick(void)
{
    TickIo *const ti = IDEMIP_TICK_IO(u.tick);
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
    Tick.wait(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    const uint32_t until = ti->until_ms;
    const uint32_t claims = g_claims;
    unsigned steps = 0u;
    int early = -1;
    Tick.open(u.tick);
    for (Tick.drain(u.tick); ti->status == IDEMIP_OK; Tick.drain(u.tick))
    {
    }
    for (Tick.service(u.tick); ti->status == IDEMIP_OK; Tick.service(u.tick))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
#if IDEMIP_ENABLE_TCP
        g_tcp_news += (ti->tcp_pcb != IDEMIP_TCP_PCB_NONE || ti->tcp_events != 0u) ? 1u : 0u;
#endif
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(1000u, steps, "a timer runs without an end");
    }
    for (Tick.flush(u.tick); ti->status == IDEMIP_OK; Tick.flush(u.tick))
    {
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, early, "this unit had work before the wait ended");
    TEST_ASSERT_FALSE_MESSAGE(until != 0u && g_claims != claims, "a frame went before the wait ended");
    Tick.wait(u.tick);
    TEST_ASSERT_TRUE_MESSAGE(ti->until_ms != 0u || g_room == 0u, "a tick has just run");
    return (ti->until_ms != 0u) ? ti->until_ms : 1u;
}

static inline void deliver_wire(void)
{
    while (g_wired != 0u)
    {
        static Packet now[WIRE];
        const unsigned count = g_wired;
        for (unsigned i = 0u; i < count; i++)
        {
            now[i] = g_wire[i];
        }
        g_wired = 0u;
        for (unsigned i = 0u; i < count; i++)
        {
            answer(&now[i]);
        }
    }
}

// The next @p run_ms milliseconds, from one end of a wait to the next one.
static inline void run_for(uint32_t run_ms)
{
    const uint32_t end = g_now + run_ms;
    for (;;)
    {
        deliver_wire();
        // One millisecond has one tick, and what comes after that tick waits for the next one.
        uint32_t next = 1u;
        if (g_ticked != g_now)
        {
            next = run_tick();
        }
        g_ticked = g_now;
        next = (g_wired != 0u) ? 1u : next;
        if (g_now == end)
        {
            deliver_wire();
            return;
        }
        g_now = (next < end - g_now) ? g_now + next : end;
    }
}

// --- what the suite reads ----------------------------------------------------

static inline uint8_t events(void)
{
    const uint8_t seen = conf()->events;
    conf()->events = 0u;
    return seen;
}

// The first address of the interface.
static inline const NetifIo *first(void)
{
    IDEMIP_NETIF_IO(u.netif)->if_args.index = 0u;
    Netif.get(u.netif);
    return IDEMIP_NETIF_IO(u.netif);
}

static inline embed_bool has(uint32_t addr)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    nf->route_args.dst = addr;
    Netif.find4(u.netif);
    return (embed_bool)(nf->status == IDEMIP_OK);
}

// The link-local address of the interface, or 0.
static inline uint32_t local(void)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    for (uint8_t slot = 0u; slot < IDEMIP_IP4_ADDRESSES; slot++)
    {
        nf->addr4_args = (NetifAddr4Args){.index = 0u, .slot = slot};
        Netif.get_addr4(u.netif);
        if (nf->status == IDEMIP_OK && IS_LINK_LOCAL(nf->addr))
        {
            return nf->addr;
        }
    }
    return 0u;
}

// The @p nth ARP packet of the host from @p spa about @p tpa, or null. 0 for tpa is each one.
static inline const Packet *arp_sent(uint32_t spa, uint32_t tpa, unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const uint8_t *const arp = arp_of(&g_log[i]);
        if (arp == NULL || idemip_arp_spa(arp) != spa || (tpa != 0u && idemip_arp_tpa(arp) != tpa))
        {
            continue;
        }
        if (nth == 0u)
        {
            return &g_log[i];
        }
        nth--;
    }
    return NULL;
}

static inline unsigned arp_count(uint32_t spa, uint32_t tpa)
{
    unsigned found = 0u;
    while (arp_sent(spa, tpa, found) != NULL)
    {
        found++;
    }
    return found;
}

#if IDEMIP_ENABLE_UDP
static inline const Packet *dhcp_sent(uint8_t type, unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const uint8_t *const msg = dhcp_of(&g_log[i]);
        if (msg == NULL || option(msg, IDEMIP_DHCP4_OPT_MSG_TYPE)[0] != type)
        {
            continue;
        }
        if (nth == 0u)
        {
            return &g_log[i];
        }
        nth--;
    }
    return NULL;
}

static inline unsigned dhcp_count(uint8_t type)
{
    unsigned found = 0u;
    while (dhcp_sent(type, found) != NULL)
    {
        found++;
    }
    return found;
}

static inline uint32_t from(const Packet *p)
{
    return idemip_ip4_src(p->bytes + IDEMIP_ETH_HDR_LEN);
}

static inline uint32_t to(const Packet *p)
{
    return idemip_ip4_dst(p->bytes + IDEMIP_ETH_HDR_LEN);
}

static inline void lease_up(void)
{
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_HEX32(g_offer, first()->addr);
    (void)events();
}
#endif

static inline IdemIpStatus assign(uint32_t addr, uint32_t gw, embed_bool is_first)
{
    conf()->addr_args = (Ip4ConfigAddrArgs){
        .addr = addr, .mask = MASK, .gw = gw, .now_ms = g_now, .defense = IDEMIP_ACD_DEFEND_ONCE, .first = is_first};
    Ip4Config.assign(u.conf);
    return conf()->status;
}

#if IDEMIP_ENABLE_DHCP4_INFORM && IDEMIP_ENABLE_UDP
static inline IdemIpStatus inform(void)
{
    conf()->tick_args = (Ip4ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    Ip4Config.inform(u.conf);
    return conf()->status;
}
#endif

static inline IdemIpStatus take_out(uint32_t addr)
{
    conf()->addr_args = (Ip4ConfigAddrArgs){.addr = addr, .now_ms = g_now};
    Ip4Config.remove(u.conf);
    return conf()->status;
}

#endif // IDEMIP_TEST_IP4_HOST_H
