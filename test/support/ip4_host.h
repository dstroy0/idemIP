// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "test/support/idle_wake.h"
#include "test/support/phase_step.h"
#include "test/support/time_given.h"

#include "unity.h"

#define FRAME 640u
#ifndef WIRE
#define WIRE 16u // a suite whose host sends more in one tick has its own number
#endif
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

// The frames and the interface under IP.
typedef struct
{
    embed_u8 *loopif;
    embed_u8 *vlan;
    embed_u8 *dma;
    embed_u8 *phy;
} LinkUnits;

#if IDEMIP_RUNS_RESOLVER
// The resolver and its questions.
typedef struct
{
    embed_u8 *dns;
    embed_u8 *resolver;
} NameUnits;
#endif

#if IDEMIP_ENABLE_TCP
// The four units of a connection.
typedef struct
{
    embed_u8 *out;
    embed_u8 *pcb;
    embed_u8 *in;
    embed_u8 *isn;
} TcpUnits;
#endif

typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *arp;
    embed_u8 *ip4_addr;
    embed_u8 *route;
    embed_u8 *icmp_in;
    embed_u8 *output;
    embed_u8 *autoip;
    embed_u8 *conf;
    embed_u8 *dispatch;
    embed_u8 *tick;
#if IDEMIP_ENABLE_IP4_IDENT
    embed_u8 *ident;
#endif
#if IDEMIP_ENABLE_UDP
    embed_u8 *dhcp;
#endif
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *udp_pcb;
#endif
#if IDEMIP_ENABLE_IRDP_HOST
    embed_u8 *irdp;
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    embed_u8 *router;
#endif
    embed_u8 *igmp;
    LinkUnits link;
#if IDEMIP_RUNS_RESOLVER
    NameUnits names;
#endif
#if IDEMIP_ENABLE_TCP
    TcpUnits tcp;
#endif
} Units;

typedef struct
{
    embed_u8 bytes[FRAME];
    embed_word len;
    embed_u32 at;
} Packet;

static Units u;
static Packet g_wire[WIRE];
static unsigned g_wired;
static Packet g_log[LOG];
static unsigned g_logged;
static embed_u8 g_scratch[IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_in[FRAME];
static embed_u32 g_claims;
static embed_u32 g_room;
static embed_u32 g_now;
static embed_u32 g_ticked;
static embed_u32 g_random;
static embed_u32 g_taken[2];   // the addresses that the neighbor has
static embed_bool g_all_taken; // each link-local address is one of the neighbor

// The DHCP server of the suite.
static embed_bool g_serves;
static embed_bool g_refuses;
static embed_u32 g_offer;
static embed_u32 g_router;
static embed_u32 g_mask;
static embed_u32 g_lease_s;
static const embed_u8 *g_routes;
static embed_word g_routes_len;
static embed_u16 g_client_port;
static embed_bool g_loud;   // each answer is a broadcast
static embed_bool g_direct; // each answer is a unicast
static embed_u32 g_v6only;  // the seconds of option 108, or 0
static embed_u32 g_dns[2];  // the name servers of option 6. 0 is none

typedef void (*Station)(const Packet *p);
static Station g_station;   // what hears each frame of the host too, or null
static embed_bool g_alone;  // the host has a resolver, and its configuration does not know it
static unsigned g_tcp_news; // the steps of a tick that told the application of a connection

static EMBED_ALIGN(
    IDEMIP_CACHE_LINE_BYTES) embed_u8 g_rx_bufs[(embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(
    IDEMIP_CACHE_LINE_BYTES) embed_u8 g_tx_bufs[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];

static const embed_u8 g_mac[3][IDEMIP_MAC_LEN] = {
    {0x02u, 0u, 0u, 0u, 0u, 0x0Au}, {0x02u, 0u, 0u, 0u, 0u, 0x0Bu}, {0x02u, 0u, 0u, 0u, 0u, 0xA0u}};
static const embed_u8 g_everyone[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
static const embed_u8 g_nobody[IDEMIP_MAC_LEN] = {0u};

static inline embed_u32 draw(void)
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 17;
    g_random ^= g_random << 5;
    return g_random;
}

// --- the link ----------------------------------------------------------------

static inline embed_u8 *tx_buffer(embed_u32 claim)
{
    return g_tx_bufs + ((embed_word)(claim & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}
static inline embed_u8 *tx_claim(embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_room == 0u)
    {
        return EMBED_NULL;
    }
    g_room--;
    g_claims++;
    return tx_buffer(g_claims - 1u);
}
static inline embed_bool tx_commit(embed_word len)
{
    TEST_ASSERT_LESS_OR_EQUAL_UINT(FRAME, len);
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
static inline const embed_u8 *fake_mac(void)
{
    return g_mac[HOST];
}
// The next buffer of the ring that the link fills, and the frames in it that no tick took.
static embed_u32 g_ring_head;
static embed_u32 g_ring_tail;
static embed_word g_ring_len[IDEMIP_RX_DESCRIPTORS];

static inline embed_u8 *ring_at(embed_u32 slot)
{
    return g_rx_bufs + ((embed_word)(slot & (IDEMIP_RX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}
static inline embed_u8 *ring_buffer(void)
{
    TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(IDEMIP_RX_DESCRIPTORS, g_ring_head - g_ring_tail, "the ring is full");
    return ring_at(g_ring_head);
}
static inline void ring_frame(embed_word len)
{
    g_ring_len[g_ring_head & (IDEMIP_RX_DESCRIPTORS - 1u)] = len;
    g_ring_head++;
}
static inline embed_word ring_claim(const embed_u8 **frame)
{
    if (g_ring_tail == g_ring_head)
    {
        return 0u;
    }
    const embed_u32 slot = g_ring_tail;
    g_ring_tail++;
    *frame = ring_at(slot);
    return g_ring_len[slot & (IDEMIP_RX_DESCRIPTORS - 1u)];
}
static inline void fake_rx_open(void)
{
    // A suite gives each frame to dispatch itself, or puts it into the ring ahead of a tick.
}
static inline void fake_rx_release(const embed_u8 *frame)
{
    (void)frame;
}
static inline void fake_cache(const void *at, embed_word len)
{
    (void)at;
    (void)len;
}
static inline embed_bool fake_mdio_read(embed_u8 addr, embed_u8 reg, embed_u16 *out)
{
    (void)addr;
    (void)reg;
    *out = 0u;
    return EMBED_TRUE;
}
static inline embed_bool fake_mdio_write(embed_u8 addr, embed_u8 reg, embed_u16 val)
{
    (void)addr;
    (void)reg;
    (void)val;
    return EMBED_TRUE;
}
static const IdemIpPhyDriver g_drv = {.link = fake_link,
                                      .mac = fake_mac,
                                      .rx_claim = ring_claim,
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
    idemip_test_borrow(&u.link.loopif, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&u.link.vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&u.arp, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&u.ip4_addr, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&u.route, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&u.icmp_in, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    idemip_test_borrow(&u.link.dma, IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&u.link.phy, IDEMIP_PHY_BORROW, idemip_owner_phy);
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
    idemip_test_borrow(&u.names.dns, IDEMIP_DNS_BORROW, idemip_owner_dns);
    idemip_test_borrow(&u.names.resolver, IDEMIP_RESOLVER_BORROW, idemip_owner_resolver);
    idemip_test_borrow(&u.udp_pcb, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
#endif
#if IDEMIP_ENABLE_TCP
    idemip_test_borrow(&u.tcp.out, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    idemip_test_borrow(&u.tcp.pcb, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&u.tcp.in, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&u.tcp.isn, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
#endif
#if IDEMIP_ENABLE_IRDP_HOST
    idemip_test_borrow(&u.irdp, IDEMIP_IRDP_HOST_BORROW, idemip_owner_irdp_host);
#endif
}

static inline void host_reset(void)
{
    g_now = START;
    g_idle_wakes = 0u;
    g_ticked = START - 1u;
    g_random = 0x1234567u;
    g_wired = 0u;
    g_logged = 0u;
    g_claims = 0u;
    g_ring_head = 0u;
    g_ring_tail = 0u;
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
    g_routes = EMBED_NULL;
    g_routes_len = 0u;
    g_v6only = 0u;
    g_dns[0] = 0u;
    g_dns[1] = 0u;
    g_station = EMBED_NULL;
    g_tcp_news = 0u;
    g_alone = EMBED_FALSE;
    g_client_port = 68u;
    g_loud = EMBED_FALSE;
    g_direct = EMBED_FALSE;
    borrow_all();
}

static inline void set_flags(embed_u16 set, embed_u16 clear)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    nf->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = 0u};
    Netif.set_flags(u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static inline void link_goes(embed_bool up)
{
    const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    set_flags(up ? both : 0u, up ? 0u : (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
}

static inline void paths_up(void)
{
    static const embed_u8 key[64] = {4u, 5u, 6u};
    Output.clear(u.output);
    OutputIo *const out = IDEMIP_OUTPUT_IO(u.output);
    out->bind_args = (OutputBindArgs){.stats = u.stats,
                                      .netif = u.netif,
                                      .loopif = u.link.loopif,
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
    out->if_args = (OutputIfArgs){.dma = u.link.dma, .index = 0u};
    Output.if_bind(u.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);

#if IDEMIP_RUNS_RESOLVER
    Dns.clear(u.names.dns);
    UdpPcb.clear(u.udp_pcb);
    Resolver.clear(u.names.resolver);
    IDEMIP_RESOLVER_IO(u.names.resolver)->bind_args =
        (ResolverBindArgs){.dns = u.names.dns, .output = u.output, .udp_pcb = u.udp_pcb, .retries = 2u};
#if IDEMIP_ENABLE_TCP
    IDEMIP_RESOLVER_IO(u.names.resolver)->bind_args.tcp_out = u.tcp.out;
    IDEMIP_RESOLVER_IO(u.names.resolver)->bind_args.tcp_pcb = u.tcp.pcb;
#endif
    Resolver.bind(u.names.resolver);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RESOLVER_IO(u.names.resolver)->status);
#endif

    Igmp.clear(u.igmp);
    IDEMIP_IGMP_IO(u.igmp)->bind_args.output = u.output;
    Igmp.bind(u.igmp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(u.igmp)->status);

    Dispatch.clear(u.dispatch);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u.dispatch);
    di->bind_args = (DispatchBindArgs){.stats = u.stats,
                                       .netif = u.netif,
                                       .loopif = u.link.loopif,
                                       .vlan = u.link.vlan,
                                       .arp = u.arp,
                                       .ip4_addr = u.ip4_addr,
                                       .icmp_in = u.icmp_in,
                                       .igmp = u.igmp,
                                       .output = u.output};
#if IDEMIP_RUNS_RESOLVER
    di->bind_args.resolver = u.names.resolver;
#endif
#if IDEMIP_ENABLE_TCP
    di->bind_args.tcp.pcb = u.tcp.pcb;
    di->bind_args.tcp.in = u.tcp.in;
    di->bind_args.tcp.isn = u.tcp.isn;
    di->bind_args.tcp.out = u.tcp.out;
#endif
    Dispatch.bind(u.dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    di->if_args = (DispatchIfArgs){.dma = u.link.dma, .ip4_config = u.conf, .index = 0u};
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
                                   .loopif = u.link.loopif};
#if IDEMIP_RUNS_RESOLVER
    ti->bind_args.resolver = u.names.resolver;
#endif
#if IDEMIP_ENABLE_TCP
    ti->bind_args.tcp_out = u.tcp.out;
#endif
    Tick.bind(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    ti->if_args = (TickIfArgs){
        .dma = u.link.dma, .ip4_config = u.conf, .out = g_scratch, .out_cap = IDEMIP_ETH_FRAME_MAX, .index = 0u};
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
    Loopif.clear(u.link.loopif);
    Vlan.clear(u.link.vlan);
    ArpTable.clear(u.arp);
    Ip4Addr.clear(u.ip4_addr);
    Ip4Route.clear(u.route);
    IcmpIn.clear(u.icmp_in);
    AutoIp.clear(u.autoip);
    Dma.clear(u.link.dma);
    IDEMIP_DMA_IO(u.link.dma)->bind_args = (DmaBindArgs){.drv = &g_drv, .rx_base = g_rx_bufs, .tx_base = g_tx_bufs};
    Dma.bind(u.link.dma);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(u.link.dma)->status);
    IDEMIP_NETIF_IO(u.netif)->bind_args =
        (NetifBindArgs){.phy = u.link.phy, .hwaddr = g_mac[HOST], .mtu = 1500u, .index = 0u};
    Netif.bind(u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(u.netif)->status);
#if IDEMIP_ENABLE_TCP
    static const embed_u8 secret[IDEMIP_TCP_ISN_SECRET_BYTES] = {7u, 8u, 9u};
    TcpIn.clear(u.tcp.in);
    TcpIsn.reset(u.tcp.isn);
    IDEMIP_TCP_ISN_IO(u.tcp.isn)->seed_args =
        (TcpIsnSeedArgs){.key = secret, .key_len = EMBED_SIZEOF(secret), .base = START};
    TcpIsn.seed(u.tcp.isn);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(u.tcp.isn)->status);
#endif
    paths_up();
    Ip4Config.clear(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
    conf()->bind_args = (Ip4ConfigBindArgs){.netif = u.netif,
                                            .output = u.output,
                                            .ip4_route = u.route,
                                            .autoip = local ? u.autoip : EMBED_NULL,
                                            .index = 0u};
#if IDEMIP_ENABLE_UDP
    // RFC 9915 sec 11.4 has this form of a DUID: its type 3, the hardware type 1, and the address.
    static const embed_u8 duid[] = {0u, 3u, 0u, 1u, 0x02u, 0u, 0u, 0u, 0u, 0x0Au};
    g_dhcp_cfg = (IdemIpDhcp4Cfg){.chaddr = g_mac[HOST],
                                  .duid = duid,
                                  .duid_len = EMBED_SIZEOF(duid),
                                  .htype = 1u,
                                  .hlen = IDEMIP_MAC_LEN,
                                  .broadcast = EMBED_TRUE,
                                  .netif = 0u};
    Dhcp4.clear(u.dhcp);
    IDEMIP_DHCP4_IO(u.dhcp)->bind_args.cfg = &g_dhcp_cfg;
    Dhcp4.bind(u.dhcp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DHCP4_IO(u.dhcp)->status);
    conf()->bind_args.dhcp4 = dhcp ? u.dhcp : EMBED_NULL;
#if IDEMIP_RUNS_RESOLVER
    conf()->bind_args.resolver = g_alone ? EMBED_NULL : u.names.resolver;
#endif
#else
    (void)dhcp;
#endif
#if IDEMIP_ENABLE_TCP
    TcpPcb.clear(u.tcp.pcb);
    TcpOut.clear(u.tcp.out);
    IDEMIP_TCP_OUT_IO(u.tcp.out)->bind_args = (TcpOutBindArgs){
        .stats = u.stats, .netif = u.netif, .output = u.output, .tcp_pcb = u.tcp.pcb, .tcp_isn = u.tcp.isn};
    TcpOut.bind(u.tcp.out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_OUT_IO(u.tcp.out)->status);
    conf()->bind_args.tcp_out = u.tcp.out;
    conf()->bind_args.tcp_pcb = u.tcp.pcb;
#endif
    Ip4Config.bind(u.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, conf()->status);
}

// --- the neighbor and the server ------------------------------------------------

// The clock and the random word of each unit that ip4_config drives, ahead of a call and behind it.
static inline void units_clock(embed_bool look)
{
    ONE_CLOCK(IDEMIP_OUTPUT_IO(u.output)->now_ms, look);
    ONE_CLOCK(IDEMIP_IP4_ROUTE_IO(u.route)->now_ms, look);
    ONE_TIME(IDEMIP_IGMP_IO(u.igmp)->group_args, look);
    ONE_TIME(IDEMIP_AUTOIP_IO(u.autoip)->start_args, look);
    ONE_TIME(IDEMIP_AUTOIP_IO(u.autoip)->tick_args, look);
    ONE_TIME(IDEMIP_AUTOIP_IO(u.autoip)->conflict_args, look);
#if IDEMIP_ENABLE_UDP
    ONE_TIME(IDEMIP_DHCP4_IO(u.dhcp)->start_args, look);
    ONE_WORD(IDEMIP_DHCP4_IO(u.dhcp)->start_args.xid, look);
    ONE_TIME(IDEMIP_DHCP4_IO(u.dhcp)->tick_args, look);
    ONE_WORD(IDEMIP_DHCP4_IO(u.dhcp)->input_args.rand, look);
#endif
#if IDEMIP_ENABLE_IRDP_HOST
    ONE_TIME(IDEMIP_IRDP_HOST_IO(u.irdp)->time_args, look);
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    ONE_TIME(IDEMIP_IRDP_ROUTER_IO(u.router)->time_args, look);
#endif
    for (embed_word row = 0u; row < IDEMIP_IP4_CONFIG_ROWS; row++)
    {
        AcdIo *const acd = IDEMIP_ACD_IO(u.conf + IDEMIP_IP4_CONFIG_OFF_ROWS + (row * IDEMIP_IP4_CONFIG_ROW_BYTES));
        ONE_TIME(acd->start_args, look);
        ONE_TIME(acd->tick_args, look);
        ONE_TIME(acd->arp_in_args, look);
    }
}

static inline void take_frame(const embed_u8 *frame, embed_word len)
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
#if IDEMIP_ENABLE_UDP
    GIVE_NOTHING(conf()->dhcp_args);
    // Only a message of DHCP reads these two.
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    nf->route_args.dst = idemip_ip4_dst(g_in + IDEMIP_ETH_HDR_LEN);
    Netif.find4(u.netif);
    const embed_bool own = (embed_bool)(nf->status == IDEMIP_OK);
#endif
    const embed_u32 word = io->input_args.rand;
    GIVE_NOTHING(conf()->arp_args);
    units_clock(EMBED_FALSE);
    Dispatch.input(u.dispatch);
    units_clock(EMBED_TRUE);
    EXPECT_GIVEN(conf()->arp_args, g_now, word, "an ARP packet");
#if IDEMIP_ENABLE_UDP
    EXPECT_GIVEN(conf()->dhcp_args, g_now, word, "a message of DHCP");
    if (conf()->dhcp_args.now_ms != NOT_GIVEN)
    {
        const Dhcp4InputArgs *const read = &IDEMIP_DHCP4_IO(u.dhcp)->input_args;
        TEST_ASSERT_EQUAL_HEX32(idemip_ip4_src(g_in + IDEMIP_ETH_HDR_LEN), conf()->dhcp_args.src);
        TEST_ASSERT_EQUAL_MESSAGE(own, conf()->dhcp_args.unicast, "a message to an address of the host is a unicast");
        if (read->rand != NOT_GIVEN)
        {
            TEST_ASSERT_EQUAL_HEX32(conf()->dhcp_args.src, read->src);
            TEST_ASSERT_EQUAL(own, read->unicast);
        }
    }
#endif
}

static inline void say_arp(embed_u8 who, embed_u16 op, embed_u32 spa, embed_u32 tpa)
{
    embed_u8 frame[IDEMIP_ETH_FRAME_MIN] = {0u};
    idemip_eth_build(frame, (op == IDEMIP_ARP_OP_REPLY) ? g_mac[HOST] : g_everyone, g_mac[who],
                     (embed_u16)IDEMIP_ETHERTYPE_ARP);
    idemip_arp_build(frame + IDEMIP_ETH_HDR_LEN, op, g_mac[who], spa, tpa);
    take_frame(frame, EMBED_SIZEOF(frame));
}

static inline const embed_u8 *arp_of(const Packet *p)
{
    return (idemip_eth_type(p->bytes) == IDEMIP_ETHERTYPE_ARP) ? p->bytes + IDEMIP_ETH_HDR_LEN : EMBED_NULL;
}

static inline embed_bool is_taken(embed_u32 addr)
{
    return (embed_bool)(addr != 0u &&
                        (addr == g_taken[0] || addr == g_taken[1] || (g_all_taken && IS_LINK_LOCAL(addr))));
}

#if IDEMIP_ENABLE_UDP

static inline const embed_u8 *dhcp_of(const Packet *p)
{
    const embed_u8 *const ip = p->bytes + IDEMIP_ETH_HDR_LEN;
    if (idemip_eth_type(p->bytes) != IDEMIP_ETHERTYPE_IPV4 || idemip_ip4_proto(ip) != IDEMIP_IP4_PROTO_UDP ||
        idemip_udp_dst_port(ip + IDEMIP_IPV4_HDR_LEN) != 67u)
    {
        return EMBED_NULL;
    }
    return ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_UDP_HDR_LEN;
}

// The value of one option of a message, or null.
static inline const embed_u8 *option(const embed_u8 *msg, embed_u8 code)
{
    const embed_u8 *at = msg + IDEMIP_DHCP4_FIXED_LEN;
    while (*at != IDEMIP_DHCP4_OPT_END)
    {
        if (*at == code)
        {
            return at + 2u;
        }
        at += (*at == IDEMIP_DHCP4_OPT_PAD) ? 1u : 2u + (embed_word)at[1];
    }
    return EMBED_NULL;
}

static inline embed_word put_option(embed_u8 *at, embed_u8 code, embed_u32 value)
{
    at[0] = code;
    at[1] = 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 2u, .val = value, .width = MMGR_ENDIAN_32);
    return 6u;
}

// One message of the server, to @p dst, about the client's transaction @p xid.
static inline void server_says(embed_u8 type, embed_u32 xid, embed_u32 yiaddr, embed_u32 dst)
{
    static embed_u8 frame[FRAME];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame, .val = 0, .bytes = EMBED_SIZEOF(frame));
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const msg = ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_UDP_HDR_LEN;
    msg[0] = 2u;
    msg[1] = 1u;
    msg[2] = IDEMIP_MAC_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 4u, .val = xid, .width = MMGR_ENDIAN_32);
    msg[10] = 0x80u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 16u, .val = yiaddr, .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + 28u, .src = g_mac[HOST], .bytes = IDEMIP_MAC_LEN);
    embed_word len = IDEMIP_DHCP4_FIXED_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len - 4u, .val = 0x63825363u, .width = MMGR_ENDIAN_32);
    msg[len] = IDEMIP_DHCP4_OPT_MSG_TYPE;
    msg[len + 1u] = 1u;
    msg[len + 2u] = type;
    len += 3u;
    len += put_option(msg + len, IDEMIP_DHCP4_OPT_SERVER_ID, SERVER_IP);
    if (type != (embed_u8)IDEMIP_DHCP4_NAK)
    {
        // RFC 2131 sec 4.3.5: the answer to a DHCPINFORM has no 'yiaddr' and no lease time.
        len = (embed_word)(len + ((yiaddr != 0u) ? put_option(msg + len, IDEMIP_DHCP4_OPT_LEASE_TIME, g_lease_s) : 0u));
        len = (embed_word)(len + ((g_mask != 0u) ? put_option(msg + len, IDEMIP_DHCP4_OPT_SUBNET_MASK, g_mask) : 0u));
        len += put_option(msg + len, IDEMIP_DHCP4_OPT_ROUTER, g_router);
        len = (embed_word)(len + ((g_v6only != 0u) ? put_option(msg + len, IDEMIP_DHCP4_OPT_V6ONLY, g_v6only) : 0u));
        if (g_dns[0] != 0u)
        {
            const embed_u8 octets = (g_dns[1] != 0u) ? 8u : 4u;
            msg[len] = IDEMIP_DHCP4_OPT_DNS_SERVER;
            msg[len + 1u] = octets;
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 2u, .val = g_dns[0], .width = MMGR_ENDIAN_32);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 6u, .val = g_dns[1], .width = MMGR_ENDIAN_32);
            len = (embed_word)(len + (2u + (embed_word)octets));
        }
        if (g_routes != EMBED_NULL)
        {
            msg[len] = IDEMIP_DHCP4_OPT_ROUTES;
            msg[len + 1u] = (embed_u8)g_routes_len;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len + 2u, .src = g_routes, .bytes = g_routes_len);
            len = (embed_word)(len + (2u + g_routes_len));
        }
    }
    msg[len] = IDEMIP_DHCP4_OPT_END;
    len = (embed_word)((len + 1u < 300u) ? 300u : len + 1u);
    const embed_u16 udp_len = (embed_u16)(len + IDEMIP_UDP_HDR_LEN);
    idemip_eth_build(frame, (dst == BROADCAST) ? g_everyone : g_mac[HOST], g_mac[SERVER],
                     (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(udp_len + IDEMIP_IPV4_HDR_LEN),
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_UDP,
                                    .src = SERVER_IP,
                                    .dst = dst};
    idemip_ip4_build(ip, &fields);
    idemip_udp_build(ip + IDEMIP_IPV4_HDR_LEN, 67u, g_client_port, udp_len);
    idemip_udp_cksum_write(ip + IDEMIP_IPV4_HDR_LEN, udp_len, SERVER_IP, dst);
    take_frame(frame, IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + (embed_word)udp_len);
}

static inline void serve(const Packet *p)
{
    const embed_u8 *const msg = dhcp_of(p);
    if (msg == EMBED_NULL || !g_serves)
    {
        return;
    }
    const embed_u8 type = option(msg, IDEMIP_DHCP4_OPT_MSG_TYPE)[0];
    // Explicit cast narrows the read to its width.
    const embed_u32 xid =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 4u, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    const embed_u32 ciaddr =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + 12u, .width = MMGR_ENDIAN_32);
    const embed_u32 start = g_direct ? g_offer : BROADCAST;
    const embed_u32 to = (ciaddr != 0u && !g_loud) ? ciaddr : start;
    if (type == (embed_u8)IDEMIP_DHCP4_DISCOVER)
    {
        server_says((embed_u8)IDEMIP_DHCP4_OFFER, xid, g_offer, start);
    }
    if (type == (embed_u8)IDEMIP_DHCP4_INFORM)
    {
        server_says((embed_u8)IDEMIP_DHCP4_ACK, xid, 0u, ciaddr);
    }
    if (type == (embed_u8)IDEMIP_DHCP4_REQUEST)
    {
        server_says(g_refuses ? (embed_u8)IDEMIP_DHCP4_NAK : (embed_u8)IDEMIP_DHCP4_ACK, xid, g_refuses ? 0u : g_offer,
                    g_refuses ? BROADCAST : to);
    }
}

#endif

static inline void answer(const Packet *p)
{
    if (g_station != EMBED_NULL)
    {
        g_station(p);
    }
    const embed_u8 *const arp = arp_of(p);
    if (arp != EMBED_NULL)
    {
        const embed_u32 about = idemip_arp_tpa(arp);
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

// One step of a phase, and the clock and the random word that it gives to each unit.
static inline embed_bool clocked_step(void (*const phase)(embed_u8 *work))
{
    units_clock(EMBED_FALSE);
    const embed_bool took = phase_step(u.tick, phase);
    units_clock(EMBED_TRUE);
    return took;
}

// One tick. A host that sleeps for the wait misses nothing, and one whose wait ended has work.
static inline embed_u32 run_tick(void)
{
    TickIo *const ti = IDEMIP_TICK_IO(u.tick);
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
    const embed_u32 word = ti->open_args.rand;
    GIVE_NOTHING(conf()->tick_args);
#if IDEMIP_RUNS_RESOLVER
    GIVE_NOTHING(IDEMIP_RESOLVER_IO(u.names.resolver)->tick_args);
#endif
    GIVE_NOTHING(IDEMIP_IGMP_IO(u.igmp)->tick_args);
    IDEMIP_OUTPUT_IO(u.output)->now_ms = NOT_GIVEN;
    Tick.wait(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    const embed_u32 until = ti->until_ms;
    const embed_u32 claims = g_claims;
    unsigned steps = 0u;
    int early = -1;
    TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_OUTPUT_IO(u.output)->now_ms);
    Tick.open(u.tick);
    while (clocked_step(Tick.drain))
    {
        // The head of the loop has each step.
    }
    while (clocked_step(Tick.service))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
#if IDEMIP_ENABLE_TCP
        g_tcp_news += (ti->tcp_pcb != IDEMIP_TCP_PCB_NONE || ti->tcp_events != 0u) ? 1u : 0u;
#endif
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(1000u, steps, "a timer runs without an end");
    }
    EXPECT_GIVEN(conf()->tick_args, g_now, word, "the tick of ip4_config");
#if IDEMIP_RUNS_RESOLVER
    EXPECT_GIVEN(IDEMIP_RESOLVER_IO(u.names.resolver)->tick_args, g_now, word, "the tick of the resolver");
#endif
    EXPECT_GIVEN(IDEMIP_IGMP_IO(u.igmp)->tick_args, g_now, word, "the tick of igmp");
    while (clocked_step(Tick.flush))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, early, "this unit had work before the wait ended");
    TEST_ASSERT_FALSE_MESSAGE(until != 0u && g_claims != claims, "a frame went before the wait ended");
    idle_wake(g_now, (embed_bool)(until == 0u && g_room != 0u), (embed_bool)(steps != 0u || g_claims != claims));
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
static inline void run_for(embed_u32 run_ms)
{
    const embed_u32 end = g_now + run_ms;
    for (;;)
    {
        deliver_wire();
        // One millisecond has one tick, and what comes after that tick waits for the next one.
        embed_u32 next = 1u;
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

static inline embed_u8 events(void)
{
    const embed_u8 seen = conf()->events;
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

static inline embed_bool has(embed_u32 addr)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    nf->route_args.dst = addr;
    Netif.find4(u.netif);
    return (embed_bool)(nf->status == IDEMIP_OK);
}

// The link-local address of the interface, or 0.
static inline embed_u32 local(void)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(u.netif);
    for (embed_u8 slot = 0u; slot < IDEMIP_IP4_ADDRESSES; slot++)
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
static inline const Packet *arp_sent(embed_u32 spa, embed_u32 tpa, unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const arp = arp_of(&g_log[i]);
        if (arp == EMBED_NULL || idemip_arp_spa(arp) != spa || (tpa != 0u && idemip_arp_tpa(arp) != tpa))
        {
            continue;
        }
        if (nth == 0u)
        {
            return &g_log[i];
        }
        nth--;
    }
    return EMBED_NULL;
}

static inline unsigned arp_count(embed_u32 spa, embed_u32 tpa)
{
    unsigned found = 0u;
    while (arp_sent(spa, tpa, found) != EMBED_NULL)
    {
        found++;
    }
    return found;
}

#if IDEMIP_ENABLE_UDP
static inline const Packet *dhcp_sent(embed_u8 type, unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const msg = dhcp_of(&g_log[i]);
        if (msg == EMBED_NULL || option(msg, IDEMIP_DHCP4_OPT_MSG_TYPE)[0] != type)
        {
            continue;
        }
        if (nth == 0u)
        {
            return &g_log[i];
        }
        nth--;
    }
    return EMBED_NULL;
}

static inline unsigned dhcp_count(embed_u8 type)
{
    unsigned found = 0u;
    while (dhcp_sent(type, found) != EMBED_NULL)
    {
        found++;
    }
    return found;
}

static inline embed_u32 from(const Packet *p)
{
    return idemip_ip4_src(p->bytes + IDEMIP_ETH_HDR_LEN);
}

static inline embed_u32 to(const Packet *p)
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

static inline IdemIpStatus assign(embed_u32 addr, embed_u32 gw, embed_bool is_first)
{
    conf()->addr_args = (Ip4ConfigAddrArgs){
        .addr = addr, .netmask = MASK, .gw = gw, .now_ms = g_now, .defense = IDEMIP_ACD_DEFEND_ONCE, .first = is_first};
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

static inline IdemIpStatus take_out(embed_u32 addr)
{
    conf()->addr_args = (Ip4ConfigAddrArgs){.addr = addr, .now_ms = g_now};
    Ip4Config.remove(u.conf);
    return conf()->status;
}

#endif // IDEMIP_TEST_IP4_HOST_H
