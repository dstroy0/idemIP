// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Two hosts on one link, and a router that the suite plays. Each host is a whole receive path, send path, Neighbor
// Discovery and tick. A suite moves frames and reads the clock. It takes no decision of Neighbor Discovery.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_TEST_ND_HOST_H
#define IDEMIP_TEST_ND_HOST_H

#include "src/nd/ndp.h"

#include "src/arp/arp_table.h"
#include "src/core/dispatch.h"
#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/core/tick.h"
#include "src/dns/resolver.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmp6_in.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/idemip_owners.h"
#include "src/ip/flow6.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv6.h"
#include "src/mld/mld6.h"
#include "src/nd/dnssl.h"
#include "src/nd/iid.h"
#include "src/nd/nat64.h"
#include "src/nd/nd6.h"
#include "src/nd/pd_preferred.h"
#include "src/nd/ra.h"
#include "src/nd/rdnss.h"
#include "src/nd/slaac.h"
#include "src/netif/dma.h"
#include "src/netif/ip6_config.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/raw/raw_pcb.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_isn.h"
#include "src/tcp/tcp_out.h"
#include "src/tcp/tcp_pcb.h"
#include "test/support/borrows.h"

#include "unity.h"

#define FRAME 512u
#define WIRE 32u
#define LOG 96u
#define START 5000u
#define DATA 253u // RFC 3692 has this protocol number for experiments
#define ROUTER 2u // the station of the suite

typedef uint8_t Addr6[IDEMIP_IP6_ADDR_LEN];

typedef struct
{
    uint8_t *stats;
    uint8_t *netif;
    uint8_t *loopif;
    uint8_t *ip6_addr;
    uint8_t *select6;
    uint8_t *flow;
    uint8_t *mld;
    uint8_t *nd;
    uint8_t *dad;
    uint8_t *slaac;
    uint8_t *iid;
    uint8_t *rdnss;
    uint8_t *ndp;
    uint8_t *dma;
    uint8_t *phy;
    uint8_t *output;
    uint8_t *raw;
    uint8_t *vlan;
    uint8_t *icmp6_in;
    uint8_t *dispatch;
    uint8_t *tick;
#if IDEMIP_ENABLE_DNSSL
    uint8_t *dnssl;
#endif
#if IDEMIP_ENABLE_NAT64
    uint8_t *nat64;
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    uint8_t *pd;
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    uint8_t *ra;
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    uint8_t *dhcp6;
    uint8_t *conf;
#endif
#if IDEMIP_RUNS_RESOLVER
    uint8_t *dns;
    uint8_t *resolver;
#endif
#if IDEMIP_ENABLE_TCP
    uint8_t *tcp_pcb;
    uint8_t *tcp_in;
    uint8_t *tcp_out;
    uint8_t *isn;
#endif
#if IDEMIP_ENABLE_IPV4
    uint8_t *arp;
    uint8_t *ip4_addr;
#if IDEMIP_ENABLE_IP4_IDENT
    uint8_t *ident4;
#endif
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    uint8_t *ident6;
#endif
} Units;

typedef struct
{
    Units u;
    uint8_t in[FRAME];
    unsigned got; // packets of DATA
    uint8_t from[IDEMIP_IP6_ADDR_LEN];
    unsigned room; // the frames that the ring takes yet
} Host;

typedef struct
{
    uint8_t bytes[FRAME];
    size_t len;
    uint32_t at;
    uint8_t from;
    uint8_t to; // the hosts that it goes to, one bit each
} Packet;

static Host g_host[2];
static Packet g_wire[WIRE];
static unsigned g_wired;
static Packet g_log[LOG];
static unsigned g_logged;
static uint8_t g_scratch[2][IDEMIP_ETH_FRAME_MAX];
static uint32_t g_claims[2];
static uint8_t g_at;
static uint32_t g_now;
static uint32_t g_ticked;
static uint32_t g_random;
static unsigned g_hosts;
static embed_bool g_echo;       // the link gives each host its own group frames back
static NdpBindArgs g_config[2]; // what the case asks for, less the borrows
#if IDEMIP_RUNS_IP6_CONFIG
static Ip6ConfigBindArgs g_client[2]; // the same for the DHCPv6 client. A host with no cfg has none
#endif

typedef void (*Station)(const uint8_t *frame);
static Station g_station;  // what hears each frame of a host, or null
static embed_bool g_alone; // the units that hear of servers do not know the resolver

static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) uint8_t g_rx_bufs[(size_t)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) uint8_t g_tx0_bufs[(size_t)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) uint8_t g_tx1_bufs[(size_t)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];

static const uint8_t g_mac[3][IDEMIP_MAC_LEN] = {
    {0x02u, 0u, 0u, 0u, 0u, 0x0Au}, {0x02u, 0u, 0u, 0u, 0u, 0x0Bu}, {0x02u, 0u, 0u, 0u, 0u, 0xA0u}};
static const Addr6 g_unspecified = {0u};
static const Addr6 g_all_nodes = {0xFFu, 0x02u, [15] = 1u};
static const Addr6 g_all_routers = {0xFFu, 0x02u, [15] = 2u};
static const Addr6 g_router = {0xFEu, 0x80u, [15] = 0xA0u};
// RFC 3849 has 2001:db8::/32 for documentation.
static const Addr6 g_net = {0x20u, 0x01u, 0x0Du, 0xB8u};
static const Addr6 g_far = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0x77u, [15] = 9u};

static inline uint32_t draw(void)
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 17;
    g_random ^= g_random << 5;
    return g_random;
}

// --- the link ----------------------------------------------------------------

static inline void put_on_wire(uint8_t from, const uint8_t *frame, size_t len)
{
    TEST_ASSERT_LESS_OR_EQUAL_size_t(FRAME, len);
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(WIRE, g_wired, "the link is full");
    Packet *const p = &g_wire[g_wired];
    g_wired++;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->bytes, .src = frame, .bytes = len);
    p->len = len;
    p->at = g_now;
    p->from = from;
    p->to = 0u;
    for (uint8_t i = 0u; i < g_hosts; i++)
    {
        const embed_bool own = idemip_bytes_eq(frame, g_mac[i], IDEMIP_MAC_LEN);
        const embed_bool heard = (embed_bool)((frame[0] & 1u) != 0u && (i != from || g_echo));
        p->to |= (uint8_t)((own || heard) ? 1u << i : 0u);
    }
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(LOG, g_logged, "the log is full");
    g_log[g_logged] = *p;
    g_logged++;
    if (g_station != NULL && from != ROUTER)
    {
        g_station(g_log[g_logged - 1u].bytes);
    }
}

static inline uint8_t *tx_buffer(uint32_t claim)
{
    uint8_t *const base = (g_at == 0u) ? g_tx0_bufs : g_tx1_bufs;
    return base + ((size_t)(claim & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}
static inline uint8_t *tx_claim(size_t len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_host[g_at].room == 0u)
    {
        return NULL;
    }
    g_host[g_at].room--;
    uint8_t *const buffer = tx_buffer(g_claims[g_at]);
    g_claims[g_at]++;
    return buffer;
}
static inline embed_bool tx_commit(size_t len)
{
    put_on_wire(g_at, tx_buffer(g_claims[g_at] - 1u), len);
    return EMBED_TRUE;
}
static inline IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static inline const uint8_t *fake_mac(void)
{
    return g_mac[g_at];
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

// --- a host ------------------------------------------------------------------

static inline void borrow_all(Units *u)
{
    idemip_test_borrow(&u->stats, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&u->netif, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&u->loopif, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&u->ip6_addr, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&u->select6, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&u->flow, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&u->mld, IDEMIP_MLD6_BORROW, idemip_owner_mld6);
    idemip_test_borrow(&u->nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&u->dad, IDEMIP_DAD_BORROW, idemip_owner_dad);
    idemip_test_borrow(&u->slaac, IDEMIP_SLAAC_BORROW, idemip_owner_slaac);
    idemip_test_borrow(&u->iid, IDEMIP_IID_BORROW, idemip_owner_iid);
    idemip_test_borrow(&u->rdnss, IDEMIP_RDNSS_BORROW, idemip_owner_rdnss);
    idemip_test_borrow(&u->ndp, IDEMIP_NDP_BORROW, idemip_owner_ndp);
    idemip_test_borrow(&u->dma, IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&u->phy, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&u->output, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&u->raw, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    idemip_test_borrow(&u->vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&u->icmp6_in, IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    idemip_test_borrow(&u->dispatch, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&u->tick, IDEMIP_TICK_BORROW, idemip_owner_tick);
#if IDEMIP_ENABLE_DNSSL
    idemip_test_borrow(&u->dnssl, IDEMIP_DNSSL_BORROW, idemip_owner_dnssl);
#endif
#if IDEMIP_ENABLE_NAT64
    idemip_test_borrow(&u->nat64, IDEMIP_NAT64_BORROW, idemip_owner_nat64);
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    idemip_test_borrow(&u->pd, IDEMIP_PD_PREFERRED_BORROW, idemip_owner_pd_preferred);
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    idemip_test_borrow(&u->ra, IDEMIP_RA_BORROW, idemip_owner_ra);
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    idemip_test_borrow(&u->dhcp6, IDEMIP_DHCP6_BORROW, idemip_owner_dhcp6);
    idemip_test_borrow(&u->conf, IDEMIP_IP6_CONFIG_BORROW, idemip_owner_ip6_config);
#endif
#if IDEMIP_RUNS_RESOLVER
    idemip_test_borrow(&u->dns, IDEMIP_DNS_BORROW, idemip_owner_dns);
    idemip_test_borrow(&u->resolver, IDEMIP_RESOLVER_BORROW, idemip_owner_resolver);
#endif
#if IDEMIP_ENABLE_TCP
    idemip_test_borrow(&u->tcp_pcb, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&u->tcp_in, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&u->tcp_out, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    idemip_test_borrow(&u->isn, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
#endif
#if IDEMIP_ENABLE_IPV4
    idemip_test_borrow(&u->arp, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&u->ip4_addr, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
#if IDEMIP_ENABLE_IP4_IDENT
    idemip_test_borrow(&u->ident4, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
#endif
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    idemip_test_borrow(&u->ident6, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
#endif
}

static inline void set_flags(uint8_t at, uint16_t set, uint16_t clear)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(g_host[at].u.netif);
    nf->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = 0u};
    Netif.set_flags(g_host[at].u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static inline void send_path_up(const Units *u)
{
    static const uint8_t key[64] = {4u, 5u, 6u};
    Flow6.clear(u->flow);
    IDEMIP_FLOW6_IO(u->flow)->seed_args.key = key;
    Flow6.seed(u->flow);
    Output.clear(u->output);
    OutputIo *const out = IDEMIP_OUTPUT_IO(u->output);
    out->bind_args = (OutputBindArgs){.stats = u->stats,
                                      .netif = u->netif,
                                      .loopif = u->loopif,
                                      .ip6_select = u->select6,
                                      .flow6 = u->flow,
                                      .mld6 = u->mld};
#if IDEMIP_ENABLE_IPV4
    ArpTable.clear(u->arp);
    Ip4Addr.clear(u->ip4_addr);
    out->bind_args.arp = u->arp;
    out->bind_args.ip4_addr = u->ip4_addr;
#if IDEMIP_ENABLE_IP4_IDENT
    IDEMIP_IP4_IDENT_IO(u->ident4)->key = key;
    Ip4Ident.clear(u->ident4);
    out->bind_args.ip4_ident = u->ident4;
#endif
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    Ip6Ident.clear(u->ident6);
    IDEMIP_IP6_IDENT_IO(u->ident6)->key = key;
    Ip6Ident.seed(u->ident6);
    out->bind_args.ip6_ident = u->ident6;
#endif
    Output.bind(u->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    out->if_args = (OutputIfArgs){.dma = u->dma, .nd6 = u->nd, .index = 0u};
    Output.if_bind(u->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
}

#if IDEMIP_ENABLE_ND6_ROUTER
// The configuration of the router of a case.
static IdemIpRaCfg g_advertised;
#endif

static inline void discovery_up(const Units *u)
{
    static const uint8_t keys[2][2][IDEMIP_IID_SECRET_BYTES] = {{{1u}, {2u}}, {{3u}, {4u}}};
    Dad.clear(u->dad);
    Slaac.clear(u->slaac);
    Rdnss.clear(u->rdnss);
    Iid.clear(u->iid);
    IDEMIP_IID_IO(u->iid)->seed_args = (IidSeedArgs){.stable_key = keys[g_at][0], .temporary_key = keys[g_at][1]};
    Iid.seed(u->iid);
    Mld6.clear(u->mld);
    IDEMIP_MLD6_IO(u->mld)->bind_args.output = u->output;
    Mld6.bind(u->mld);
    Ndp.clear(u->ndp);
    NdpBindArgs args = g_config[g_at];
    args.netif = u->netif;
    args.nd6 = u->nd;
    args.dad = u->dad;
    args.slaac = u->slaac;
    args.output = u->output;
    args.iid = (args.iid != NULL) ? NULL : u->iid; // a case that wants the hardware address raises it
    args.mld6 = u->mld;
    args.rdnss = u->rdnss;
#if IDEMIP_RUNS_RESOLVER
    Dns.clear(u->dns);
    Resolver.clear(u->resolver);
    IDEMIP_RESOLVER_IO(u->resolver)->bind_args = (ResolverBindArgs){.dns = u->dns, .output = u->output, .retries = 2u};
#if IDEMIP_ENABLE_TCP
    static const uint8_t secret[IDEMIP_TCP_ISN_SECRET_BYTES] = {7u, 8u, 9u};
    TcpPcb.clear(u->tcp_pcb);
    TcpIn.clear(u->tcp_in);
    TcpOut.clear(u->tcp_out);
    TcpIsn.reset(u->isn);
    IDEMIP_TCP_ISN_IO(u->isn)->seed_args = (TcpIsnSeedArgs){.key = secret, .key_len = sizeof secret, .base = START};
    TcpIsn.seed(u->isn);
    IDEMIP_TCP_OUT_IO(u->tcp_out)->bind_args = (TcpOutBindArgs){
        .stats = u->stats, .netif = u->netif, .output = u->output, .tcp_pcb = u->tcp_pcb, .tcp_isn = u->isn};
    TcpOut.bind(u->tcp_out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_OUT_IO(u->tcp_out)->status);
    IDEMIP_RESOLVER_IO(u->resolver)->bind_args.tcp_out = u->tcp_out;
    IDEMIP_RESOLVER_IO(u->resolver)->bind_args.tcp_pcb = u->tcp_pcb;
#endif
    Resolver.bind(u->resolver);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RESOLVER_IO(u->resolver)->status);
    args.resolver = g_alone ? NULL : u->resolver;
#endif
#if IDEMIP_ENABLE_DNSSL
    Dnssl.clear(u->dnssl);
    args.dnssl = u->dnssl;
#endif
#if IDEMIP_ENABLE_NAT64
    Nat64.clear(u->nat64);
    args.nat64 = u->nat64;
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    PdPreferred.clear(u->pd);
    args.pd_preferred = (args.pd_preferred != NULL) ? u->pd : NULL;
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    if (args.ra != NULL)
    {
        args.ra = u->ra;
        IDEMIP_RA_IO(u->ra)->bind_args.cfg = &g_advertised;
        Ra.bind(u->ra);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RA_IO(u->ra)->status);
    }
#endif
    IDEMIP_NDP_IO(u->ndp)->events = 0u;
    IDEMIP_NDP_IO(u->ndp)->bind_args = args;
    Ndp.bind(u->ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NDP_IO(u->ndp)->status);
}

// The borrow of the DHCPv6 client of this host, or null.
#if IDEMIP_RUNS_IP6_CONFIG
static inline uint8_t *client_of(const Units *u)
{
    if (g_client[g_at].cfg == NULL)
    {
        return NULL;
    }
    Dhcp6.clear(u->dhcp6);
    Ip6Config.clear(u->conf);
    Ip6ConfigBindArgs args = g_client[g_at];
    args.ndp = u->ndp;
    args.dhcp6 = u->dhcp6;
#if IDEMIP_RUNS_RESOLVER
    args.resolver = g_alone ? NULL : u->resolver;
#endif
    IDEMIP_IP6_CONFIG_IO(u->conf)->bind_args = args;
    Ip6Config.bind(u->conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_CONFIG_IO(u->conf)->status);
    return u->conf;
}
#endif

static inline void receive_path_up(const Units *u)
{
    Dispatch.clear(u->dispatch);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    di->bind_args = (DispatchBindArgs){.stats = u->stats,
                                       .netif = u->netif,
                                       .loopif = u->loopif,
                                       .vlan = u->vlan,
                                       .ip6_addr = u->ip6_addr,
                                       .icmp6_in = u->icmp6_in,
                                       .mld6 = u->mld,
                                       .raw_pcb = u->raw,
                                       .output = u->output};
#if IDEMIP_RUNS_RESOLVER
    di->bind_args.resolver = u->resolver;
#endif
#if IDEMIP_ENABLE_TCP
    di->bind_args.tcp_pcb = u->tcp_pcb;
    di->bind_args.tcp_in = u->tcp_in;
    di->bind_args.tcp_isn = u->isn;
    di->bind_args.tcp_out = u->tcp_out;
#endif
    Dispatch.bind(u->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    di->if_args = (DispatchIfArgs){.dma = u->dma, .ndp = u->ndp, .index = 0u};
#if IDEMIP_RUNS_IP6_CONFIG
    uint8_t *const client = client_of(u);
    di->if_args.ip6_config = client;
#endif
    Dispatch.if_bind(u->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    Tick.clear(u->tick);
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->bind_args = (TickBindArgs){.dispatch = u->dispatch,
                                   .stats = u->stats,
                                   .mld6 = u->mld,
                                   .output = u->output,
                                   .netif = u->netif,
                                   .loopif = u->loopif};
#if IDEMIP_RUNS_RESOLVER
    ti->bind_args.resolver = u->resolver;
#endif
#if IDEMIP_ENABLE_TCP
    ti->bind_args.tcp_out = u->tcp_out;
#endif
    Tick.bind(u->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    ti->if_args = (TickIfArgs){.dma = u->dma,
                               .nd6 = u->nd,
                               .ndp = u->ndp,
                               .out = g_scratch[g_at],
                               .out_cap = IDEMIP_ETH_FRAME_MAX,
                               .index = 0u};
#if IDEMIP_RUNS_IP6_CONFIG
    ti->if_args.ip6_config = client;
#endif
    Tick.if_bind(u->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

static inline void host_up(uint8_t at)
{
    const Units *const u = &g_host[at].u;
    g_at = at;
    g_host[at].got = 0u;
    g_host[at].room = 1000u;
    Stats.clear(u->stats);
    Netif.clear(u->netif);
    Loopif.clear(u->loopif);
    Ip6Addr.clear(u->ip6_addr);
    Ip6Select.clear(u->select6);
    Nd6.clear(u->nd);
    RawPcb.clear(u->raw);
    Vlan.clear(u->vlan);
    Icmp6In.clear(u->icmp6_in);
    Dma.clear(u->dma);
    IDEMIP_DMA_IO(u->dma)->bind_args =
        (DmaBindArgs){.drv = &g_drv, .rx_base = g_rx_bufs, .tx_base = (at == 0u) ? g_tx0_bufs : g_tx1_bufs};
    Dma.bind(u->dma);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(u->dma)->status);
    IDEMIP_NETIF_IO(u->netif)->bind_args =
        (NetifBindArgs){.phy = u->phy, .hwaddr = g_mac[at], .mtu = 1500u, .index = 0u};
    Netif.bind(u->netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(u->netif)->status);
    send_path_up(u);
    discovery_up(u);
    receive_path_up(u);
    set_flags(at, (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_MULTICAST), 0u);
}

// The number of hosts of the case, with what each one is configured for.
static inline void hosts_up(unsigned count)
{
    g_hosts = count;
    for (uint8_t i = 0u; i < count; i++)
    {
        host_up(i);
    }
}

static inline void take_frame(uint8_t at, const Packet *p)
{
    Host *const h = &g_host[at];
    g_at = at;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h->in, .src = p->bytes, .bytes = p->len);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(h->u.dispatch);
    io->input_args = (DispatchInputArgs){.frame = h->in,
                                         .len = p->len,
                                         .out = g_scratch[at],
                                         .out_cap = IDEMIP_ETH_FRAME_MAX,
                                         .now_ms = g_now,
                                         .rand = draw(),
                                         .desc = IDEMIP_DISPATCH_DESC_NONE,
                                         .netif = 0u};
    Dispatch.input(h->u.dispatch);
    if (io->proto == DATA)
    {
        h->got++;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h->from, .src = idemip_ip6_src(h->in + IDEMIP_ETH_HDR_LEN),
                   .bytes = IDEMIP_IP6_ADDR_LEN);
    }
}

// One tick. A host that sleeps for the wait misses nothing, and one whose wait ended has work.
static inline uint32_t run_tick(uint8_t at)
{
    uint8_t *const tick = g_host[at].u.tick;
    TickIo *const ti = IDEMIP_TICK_IO(tick);
    g_at = at;
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
    Tick.wait(tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    const uint32_t until = ti->until_ms;
    const uint32_t claims = g_claims[at];
    unsigned steps = 0u;
    int early = -1;
    Tick.open(tick);
    for (Tick.drain(tick); ti->status == IDEMIP_OK; Tick.drain(tick))
    {
    }
    for (Tick.service(tick); ti->status == IDEMIP_OK; Tick.service(tick))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(1000u, steps, "a timer runs without an end");
    }
    for (Tick.flush(tick); ti->status == IDEMIP_OK; Tick.flush(tick))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, early, "this unit had work before the wait ended");
    TEST_ASSERT_FALSE_MESSAGE(until != 0u && g_claims[at] != claims, "a frame went before the wait ended");
    Tick.wait(tick);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, ti->until_ms, "a tick has just run");
    return ti->until_ms;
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
            for (uint8_t at = 0u; at < g_hosts; at++)
            {
                if ((now[i].to & (1u << at)) != 0u)
                {
                    take_frame(at, &now[i]);
                }
            }
        }
    }
}

// The next @p run_ms milliseconds. A long run goes from one end of a wait to the next one.
static inline void run_for(uint32_t run_ms)
{
    const uint32_t end = g_now + run_ms;
    for (;;)
    {
        deliver_wire();
        // One millisecond has one tick, and what comes after that tick waits for the next one.
        uint32_t next = (g_ticked == g_now) ? 1u : IDEMIP_TIMEOUT_FOREVER;
        for (uint8_t at = 0u; at < g_hosts && g_ticked != g_now; at++)
        {
            const uint32_t until = run_tick(at);
            next = (until < next) ? until : next;
        }
        g_ticked = g_now;
        if (g_now == end)
        {
            deliver_wire();
            return;
        }
        next = (run_ms <= 10000u || g_wired != 0u) ? 1u : next;
        g_now = (next < end - g_now) ? g_now + next : end;
    }
}

// --- what the suite reads ----------------------------------------------------

static inline const uint8_t *ip_of(const Packet *p)
{
    return p->bytes + IDEMIP_ETH_HDR_LEN;
}

// The ICMPv6 message of a packet, or null. A Report of MLD has a Hop-by-Hop Options header before it.
static inline const uint8_t *icmp_of(const Packet *p)
{
    const uint8_t *const ip = ip_of(p);
    const IdemIpIp6Chain chain = idemip_ip6_walk(ip, p->len - IDEMIP_ETH_HDR_LEN);
    return (chain.next_hdr == IDEMIP_IP6_NH_ICMPV6) ? ip + chain.offset : NULL;
}

// The @p nth frame with a message of @p type from a station, counted from 0, or null.
static inline const Packet *sent(uint8_t from, uint8_t type, unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const uint8_t *const msg = icmp_of(&g_log[i]);
        if (g_log[i].from != from || msg == NULL || msg[0] != type)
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

static inline unsigned count(uint8_t from, uint8_t type)
{
    unsigned found = 0u;
    while (sent(from, type, found) != NULL)
    {
        found++;
    }
    return found;
}

// The address in the @p nth used slot of a host that has the first octet @p lead, or null.
static inline const uint8_t *address(uint8_t at, uint8_t lead, IdemIpNetifAddr6State state, unsigned nth)
{
    static uint8_t out[4][IDEMIP_IP6_ADDR_LEN];
    static unsigned turn;
    NetifIo *const nf = IDEMIP_NETIF_IO(g_host[at].u.netif);
    for (uint8_t slot = 0u; slot < IDEMIP_IP6_ADDRESSES; slot++)
    {
        nf->addr6_args = (NetifAddr6Args){.index = 0u, .slot = slot};
        Netif.get_addr6(g_host[at].u.netif);
        if (nf->status != IDEMIP_OK || nf->addr6[0] != lead || nf->addr6_state != state)
        {
            continue;
        }
        if (nth == 0u)
        {
            turn = (turn + 1u) & 3u;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out[turn], .src = nf->addr6, .bytes = IDEMIP_IP6_ADDR_LEN);
            return out[turn];
        }
        nth--;
    }
    return NULL;
}

static inline const uint8_t *link_local(uint8_t at)
{
    return address(at, 0xFEu, IDEMIP_NETIF_ADDR6_PREFERRED, 0u);
}

static inline const uint8_t *global(uint8_t at)
{
    return address(at, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 0u);
}

static inline uint16_t events(uint8_t at)
{
    NdpIo *const io = IDEMIP_NDP_IO(g_host[at].u.ndp);
    const uint16_t seen = io->events;
    io->events = 0u;
    return seen;
}

static inline embed_bool has_group(uint8_t at, const uint8_t *group)
{
    IDEMIP_MLD6_IO(g_host[at].u.mld)->group_args = (Mld6GroupArgs){.group = group, .netif = 0u};
    Mld6.find(g_host[at].u.mld);
    return (embed_bool)(IDEMIP_MLD6_IO(g_host[at].u.mld)->status == IDEMIP_OK);
}

static inline embed_bool in_group(uint8_t at, const uint8_t *addr)
{
    uint8_t group[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(group, addr);
    return has_group(at, group);
}

#if IDEMIP_ENABLE_ND6_ROUTER

static inline RaIo *advertised(uint8_t at)
{
    RaIo *const io = IDEMIP_RA_IO(g_host[at].u.ra);
    io->time_args = (RaTimeArgs){.now_ms = g_now, .rand = draw()};
    return io;
}

// Host @p at is a router whose messages have the prefix of the case.
static inline void router_config(uint8_t at)
{
    static uint8_t wanted;
    g_advertised = (IdemIpRaCfg){.mac = g_mac[at], .lifetime_s = 1800u, .max_interval_s = 600u, .cur_hop = 64u};
    g_config[at] = (NdpBindArgs){.ra = &wanted, .router = EMBED_TRUE};
}

static inline void router_start(uint8_t at)
{
    uint8_t *const ra = g_host[at].u.ra;
    advertised(at)->item_args = (RaItemArgs){.prefix = g_net,
                                             .valid_s = 9000u,
                                             .preferred_s = 9000u,
                                             .kind = IDEMIP_RA_PREFIX,
                                             .len = 64u,
                                             .on_link = EMBED_TRUE,
                                             .autonomous = EMBED_TRUE};
    Ra.item_set(ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RA_IO(ra)->status);
    (void)advertised(at);
    Ra.start(ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RA_IO(ra)->status);
}

static inline void router_stop(uint8_t at)
{
    (void)advertised(at);
    Ra.stop(g_host[at].u.ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RA_IO(g_host[at].u.ra)->status);
}

#endif

static inline Nd6Io *neighbor(uint8_t at, const uint8_t *addr)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(g_host[at].u.nd);
    nd->tick_args.now_ms = g_now;
    nd->neighbor_args.addr = addr;
    Nd6.neighbor_find(g_host[at].u.nd);
    return nd;
}

static inline IdemIpStatus send_data(uint8_t at, const uint8_t *dst, const uint8_t *src)
{
    static const uint8_t payload[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_host[at].u.output);
    g_at = at;
    out->now_ms = g_now;
    out->send6_args = (OutputSend6Args){.payload = payload,
                                        .dst = dst,
                                        .src = src,
                                        .payload_len = sizeof payload,
                                        .proto = DATA,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(g_host[at].u.output);
    return out->status;
}

// An address that has to be there.
static inline void keep(uint8_t *out, const uint8_t *found)
{
    TEST_ASSERT_NOT_NULL_MESSAGE(found, "the address is not there");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = found, .bytes = IDEMIP_IP6_ADDR_LEN);
}

// --- the station of the suite ------------------------------------------------

static uint8_t g_msg[FRAME];
static size_t g_msg_len;

static inline void message(uint8_t type, size_t header)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_msg, .val = 0, .bytes = sizeof g_msg);
    g_msg[0] = type;
    g_msg_len = header;
}

static inline void option_mac(uint8_t type, const uint8_t *mac)
{
    g_msg[g_msg_len] = type;
    g_msg[g_msg_len + 1u] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &g_msg[g_msg_len + 2u], .src = mac, .bytes = IDEMIP_MAC_LEN);
    g_msg_len += 8u;
}

static inline void option_prefix(const uint8_t *prefix, uint8_t flags, uint32_t valid_s, uint32_t preferred_s)
{
    uint8_t *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_ICMP6_ND_OPT_PREFIX;
    o[1] = IDEMIP_ICMP6_ND_OPT_PREFIX_LEN;
    o[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN] = 64u;
    o[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS] = flags;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_ICMP6_ND_OPT_OFF_VALID, .val = valid_s,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED, .val = preferred_s,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = o + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX, .src = prefix,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    g_msg_len += 32u;
}

static inline void tell_from(const uint8_t *src, const uint8_t *dst, uint8_t hop_limit)
{
    uint8_t frame[FRAME];
    uint8_t mac[IDEMIP_MAC_LEN] = {0x33u, 0x33u, dst[12], dst[13], dst[14], dst[15]};
    uint8_t *const ip = frame + IDEMIP_ETH_HDR_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(g_msg, g_msg_len, src, dst), .width = MMGR_ENDIAN_16);
    const IdemIpIp6BuildArgs header = {.src = src,
                                       .dst = dst,
                                       .payload_len = (uint16_t)g_msg_len,
                                       .next_hdr = IDEMIP_IP6_NH_ICMPV6,
                                       .hop_limit = hop_limit};
    // A unicast frame goes to the first host.
    idemip_eth_build(frame, (dst[0] == 0xFFu) ? mac : g_mac[0], g_mac[ROUTER], (uint16_t)IDEMIP_ETHERTYPE_IPV6);
    idemip_ip6_build(ip, &header);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV6_HDR_LEN, .src = g_msg, .bytes = g_msg_len);
    put_on_wire(ROUTER, frame, (size_t)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + g_msg_len);
}

static inline void tell(const uint8_t *src, const uint8_t *dst)
{
    tell_from(src, dst, 255u);
}

// The start of a Router Advertisement with @p lifetime_s, with the hardware address of the router.
static inline void advertisement(uint16_t lifetime_s, uint8_t flags)
{
    message((uint8_t)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
    g_msg[IDEMIP_ICMP6_OFF_RA_CUR_HOP] = 33u;
    g_msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = flags;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = lifetime_s,
               .width = MMGR_ENDIAN_16);
    option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, g_mac[ROUTER]);
}

#define PREFIX_LA ((uint8_t)(IDEMIP_ICMP6_ND_PREFIX_FLAG_L | IDEMIP_ICMP6_ND_PREFIX_FLAG_A))

static inline void advertise_prefix(uint32_t valid_s, uint32_t preferred_s)
{
    advertisement(1800u, 0u);
    option_prefix(g_net, PREFIX_LA, valid_s, preferred_s);
    tell(g_router, g_all_nodes);
}

// A Neighbor Solicitation about @p target. A null @p mac has no option.
static inline void solicitation(const uint8_t *target, const uint8_t *mac)
{
    message((uint8_t)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, IDEMIP_ICMP6_NS_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_NS_TARGET, .src = target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    if (mac != NULL)
    {
        option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, mac);
    }
}

static inline void answer(const uint8_t *target, uint8_t flags, const uint8_t *mac)
{
    message((uint8_t)IDEMIP_ICMP6_NEIGHBOR_ADVERT, IDEMIP_ICMP6_NA_HDR_LEN);
    g_msg[IDEMIP_ICMP6_OFF_NA_FLAGS] = flags;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_NA_TARGET, .src = target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    if (mac != NULL)
    {
        option_mac(IDEMIP_ICMP6_ND_OPT_TLLA, mac);
    }
}

// Runs until host 0 sends its @p nth solicitation of a test, and gives back that solicitation.
static inline const Packet *next_test(unsigned nth)
{
    for (unsigned i = 0u; i < 6000u && sent(0u, (uint8_t)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, nth) == NULL; i++)
    {
        run_for(1u);
    }
    const Packet *const p = sent(0u, (uint8_t)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, nth);
    TEST_ASSERT_NOT_NULL_MESSAGE(p, "no solicitation came");
    return p;
}

static inline const Ip6SelectIo *path_to(uint8_t at, const uint8_t *dst)
{
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_host[at].u.output);
    out->now_ms = g_now;
    out->path6_args = (OutputPath6Args){.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path6(g_host[at].u.output);
    return IDEMIP_IP6_SELECT_IO(g_host[at].u.select6);
}

static inline IdemIpStatus assign(uint8_t at, const uint8_t *addr, uint32_t valid_s, embed_bool anycast)
{
    NdpIo *const io = IDEMIP_NDP_IO(g_host[at].u.ndp);
    g_at = at;
    io->addr_args =
        (NdpAddrArgs){.addr = addr, .preferred_s = valid_s, .valid_s = valid_s, .now_ms = g_now, .anycast = anycast};
    Ndp.assign(g_host[at].u.ndp);
    return io->status;
}

#if IDEMIP_RUNS_RESOLVER
// The servers that the resolver of the first host knows.
static inline uint8_t servers_known(void)
{
    return IDEMIP_RESOLVER_IO(g_host[0].u.resolver)->servers;
}

// A question of the first host about a name of the documentation. It reports what resolve reports.
static inline const ResolverIo *asks(const char *name)
{
    ResolverIo *const io = IDEMIP_RESOLVER_IO(g_host[0].u.resolver);
    io->name_args = (ResolverNameArgs){.name = name, .type = IDEMIP_DNS_TYPE_AAAA, .now_ms = g_now, .rand = draw()};
    Resolver.resolve(g_host[0].u.resolver);
    return io;
}
#endif

// Each case starts here: the clock, the link and the borrows of both hosts.
static inline void hosts_reset(void)
{
    static const NdpBindArgs plain;
    g_now = START;
    g_ticked = START - 1u;
    g_random = 0x1234567u;
    g_wired = 0u;
    g_logged = 0u;
    g_echo = EMBED_FALSE;
    g_station = NULL;
    g_alone = EMBED_FALSE;
    for (unsigned i = 0u; i < 2u; i++)
    {
#if IDEMIP_RUNS_IP6_CONFIG
        g_client[i] = (Ip6ConfigBindArgs){.cfg = NULL};
#endif
        g_claims[i] = 0u;
        g_config[i] = plain;
        borrow_all(&g_host[i].u);
    }
}

#endif // IDEMIP_TEST_ND_HOST_H
