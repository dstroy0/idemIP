// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
#include "test/support/idle_wake.h"
#include "test/support/phase_step.h"
#include "test/support/time_given.h"

#include "unity.h"

#define FRAME 512u
#define WIRE 32u
#define LOG 96u
#define START 5000u
#define DATA 253u // RFC 3692 has this protocol number for experiments
#define ROUTER 2u // the station of the suite

typedef embed_u8 Addr6[IDEMIP_IP6_ADDR_LEN];

// The frames and the interface under IP.
typedef struct
{
    embed_u8 *loopif;
    embed_u8 *dma;
    embed_u8 *phy;
    embed_u8 *vlan;
} LinkUnits;

#if IDEMIP_RUNS_RESOLVER
// The resolver and its questions.
typedef struct
{
    embed_u8 *dns;
    embed_u8 *resolver;
} NameUnits;
#endif

#if IDEMIP_RUNS_IP6_CONFIG
// The DHCPv6 client and what runs it.
typedef struct
{
    embed_u8 *dhcp6;
    embed_u8 *conf;
} LeaseUnits;
#endif

// Neighbor Discovery, the addresses, and what a router tells.
typedef struct
{
    embed_u8 *nd;
    embed_u8 *dad;
    embed_u8 *slaac;
    embed_u8 *iid;
    embed_u8 *rdnss;
    embed_u8 *ndp;
#if IDEMIP_ENABLE_DNSSL
    embed_u8 *dnssl;
#endif
#if IDEMIP_ENABLE_NAT64
    embed_u8 *nat64;
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    embed_u8 *pd;
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    embed_u8 *ra;
#endif
} NearUnits;

#if IDEMIP_ENABLE_TCP
// The four units of a connection.
typedef struct
{
    embed_u8 *pcb;
    embed_u8 *in;
    embed_u8 *out;
    embed_u8 *isn;
} TcpUnits;
#endif

typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *ip6_addr;
    embed_u8 *select6;
    embed_u8 *flow;
    embed_u8 *mld;
    embed_u8 *output;
    embed_u8 *raw;
    embed_u8 *icmp6_in;
    embed_u8 *dispatch;
    embed_u8 *tick;
#if IDEMIP_ENABLE_IPV4
    embed_u8 *arp;
    embed_u8 *ip4_addr;
#if IDEMIP_ENABLE_IP4_IDENT
    embed_u8 *ident4;
#endif
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    embed_u8 *ident6;
#endif
    LinkUnits link;
#if IDEMIP_RUNS_RESOLVER
    NameUnits names;
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    LeaseUnits lease;
#endif
    NearUnits near;
#if IDEMIP_ENABLE_TCP
    TcpUnits tcp;
#endif
} Units;

typedef struct
{
    Units u;
    embed_u8 in[FRAME];
    unsigned got; // packets of DATA
    embed_u8 from[IDEMIP_IP6_ADDR_LEN];
    unsigned room; // the frames that the ring takes yet
} Host;

typedef struct
{
    embed_u8 bytes[FRAME];
    embed_word len;
    embed_u32 at;
    embed_u8 from;
    embed_u8 to; // the hosts that it goes to, one bit each
} Packet;

static Host g_host[2];
static Packet g_wire[WIRE];
static unsigned g_wired;
static Packet g_log[LOG];
static unsigned g_logged;
static embed_u8 g_scratch[2][IDEMIP_ETH_FRAME_MAX];
static embed_u32 g_claims[2];
static embed_u8 g_at;
static embed_u32 g_now;
static embed_u32 g_ticked;
static embed_u32 g_random;
static unsigned g_hosts;
static embed_bool g_echo;       // the link gives each host its own group frames back
static NdpBindArgs g_config[2]; // what the case asks for, less the borrows
#if IDEMIP_RUNS_IP6_CONFIG
static Ip6ConfigBindArgs g_client[2]; // the same for the DHCPv6 client. A host with no cfg has none
#endif

typedef void (*Station)(const embed_u8 *frame);
static Station g_station;  // what hears each frame of a host, or null
static embed_bool g_alone; // the units that hear of servers do not know the resolver

static EMBED_ALIGN(
    IDEMIP_CACHE_LINE_BYTES) embed_u8 g_rx_bufs[(embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8
    g_tx0_bufs[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8
    g_tx1_bufs[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];

static const embed_u8 g_mac[3][IDEMIP_MAC_LEN] = {
    {0x02u, 0u, 0u, 0u, 0u, 0x0Au}, {0x02u, 0u, 0u, 0u, 0u, 0x0Bu}, {0x02u, 0u, 0u, 0u, 0u, 0xA0u}};
static const Addr6 g_unspecified = {0u};
static const Addr6 g_all_nodes = {0xFFu, 0x02u, [15] = 1u};
static const Addr6 g_all_routers = {0xFFu, 0x02u, [15] = 2u};
static const Addr6 g_router = {0xFEu, 0x80u, [15] = 0xA0u};
// RFC 3849 has 2001:db8::/32 for documentation.
static const Addr6 g_net = {0x20u, 0x01u, 0x0Du, 0xB8u};
static const Addr6 g_far = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0x77u, [15] = 9u};

static inline embed_u32 draw(void)
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 17;
    g_random ^= g_random << 5;
    return g_random;
}

// --- the link ----------------------------------------------------------------

static inline void put_on_wire(embed_u8 from, const embed_u8 *frame, embed_word len)
{
    TEST_ASSERT_LESS_OR_EQUAL_UINT(FRAME, len);
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(WIRE, g_wired, "the link is full");
    Packet *const p = &g_wire[g_wired];
    g_wired++;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->bytes, .src = frame, .bytes = len);
    p->len = len;
    p->at = g_now;
    p->from = from;
    p->to = 0u;
    for (embed_u8 i = 0u; i < g_hosts; i++)
    {
        const embed_bool own = idemip_bytes_eq(frame, g_mac[i], IDEMIP_MAC_LEN);
        const embed_bool heard = (embed_bool)((frame[0] & 1u) != 0u && (i != from || g_echo));
        p->to |= (embed_u8)((own || heard) ? 1u << i : 0u);
    }
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(LOG, g_logged, "the log is full");
    g_log[g_logged] = *p;
    g_logged++;
    if (g_station != EMBED_NULL && from != ROUTER)
    {
        g_station(g_log[g_logged - 1u].bytes);
    }
}

static inline embed_u8 *tx_buffer(embed_u32 claim)
{
    embed_u8 *const base = (g_at == 0u) ? g_tx0_bufs : g_tx1_bufs;
    return base + ((embed_word)(claim & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}
static inline embed_u8 *tx_claim(embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || g_host[g_at].room == 0u)
    {
        return EMBED_NULL;
    }
    g_host[g_at].room--;
    embed_u8 *const buffer = tx_buffer(g_claims[g_at]);
    g_claims[g_at]++;
    return buffer;
}
static inline embed_bool tx_commit(embed_word len)
{
    put_on_wire(g_at, tx_buffer(g_claims[g_at] - 1u), len);
    return EMBED_TRUE;
}
static inline IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static inline const embed_u8 *fake_mac(void)
{
    return g_mac[g_at];
}
static inline embed_word no_rx_claim(const embed_u8 **frame)
{
    (void)frame;
    return 0u;
}
static inline void fake_rx_open(void)
{
    // The suite gives each frame to dispatch itself.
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
    idemip_test_borrow(&u->link.loopif, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&u->ip6_addr, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&u->select6, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&u->flow, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&u->mld, IDEMIP_MLD6_BORROW, idemip_owner_mld6);
    idemip_test_borrow(&u->near.nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&u->near.dad, IDEMIP_DAD_BORROW, idemip_owner_dad);
    idemip_test_borrow(&u->near.slaac, IDEMIP_SLAAC_BORROW, idemip_owner_slaac);
    idemip_test_borrow(&u->near.iid, IDEMIP_IID_BORROW, idemip_owner_iid);
    idemip_test_borrow(&u->near.rdnss, IDEMIP_RDNSS_BORROW, idemip_owner_rdnss);
    idemip_test_borrow(&u->near.ndp, IDEMIP_NDP_BORROW, idemip_owner_ndp);
    idemip_test_borrow(&u->link.dma, IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&u->link.phy, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&u->output, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&u->raw, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    idemip_test_borrow(&u->link.vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&u->icmp6_in, IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    idemip_test_borrow(&u->dispatch, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&u->tick, IDEMIP_TICK_BORROW, idemip_owner_tick);
#if IDEMIP_ENABLE_DNSSL
    idemip_test_borrow(&u->near.dnssl, IDEMIP_DNSSL_BORROW, idemip_owner_dnssl);
#endif
#if IDEMIP_ENABLE_NAT64
    idemip_test_borrow(&u->near.nat64, IDEMIP_NAT64_BORROW, idemip_owner_nat64);
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    idemip_test_borrow(&u->near.pd, IDEMIP_PD_PREFERRED_BORROW, idemip_owner_pd_preferred);
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    idemip_test_borrow(&u->near.ra, IDEMIP_RA_BORROW, idemip_owner_ra);
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    idemip_test_borrow(&u->lease.dhcp6, IDEMIP_DHCP6_BORROW, idemip_owner_dhcp6);
    idemip_test_borrow(&u->lease.conf, IDEMIP_IP6_CONFIG_BORROW, idemip_owner_ip6_config);
#endif
#if IDEMIP_RUNS_RESOLVER
    idemip_test_borrow(&u->names.dns, IDEMIP_DNS_BORROW, idemip_owner_dns);
    idemip_test_borrow(&u->names.resolver, IDEMIP_RESOLVER_BORROW, idemip_owner_resolver);
#endif
#if IDEMIP_ENABLE_TCP
    idemip_test_borrow(&u->tcp.pcb, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&u->tcp.in, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&u->tcp.out, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    idemip_test_borrow(&u->tcp.isn, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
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

static inline void set_flags(embed_u8 at, embed_u16 set, embed_u16 clear)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(g_host[at].u.netif);
    nf->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = 0u};
    Netif.set_flags(g_host[at].u.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static inline void send_path_up(const Units *u)
{
    static const embed_u8 key[64] = {4u, 5u, 6u};
    Flow6.clear(u->flow);
    IDEMIP_FLOW6_IO(u->flow)->seed_args.key = key;
    Flow6.seed(u->flow);
    Output.clear(u->output);
    OutputIo *const out = IDEMIP_OUTPUT_IO(u->output);
    out->bind_args = (OutputBindArgs){.stats = u->stats,
                                      .netif = u->netif,
                                      .loopif = u->link.loopif,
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
    out->if_args = (OutputIfArgs){.dma = u->link.dma, .nd6 = u->near.nd, .index = 0u};
    Output.if_bind(u->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
}

#if IDEMIP_ENABLE_ND6_ROUTER
// The configuration of the router of a case.
static IdemIpRaCfg g_advertised;
#endif

static inline void discovery_up(const Units *u)
{
    static const embed_u8 keys[2][2][IDEMIP_IID_SECRET_BYTES] = {{{1u}, {2u}}, {{3u}, {4u}}};
    Dad.clear(u->near.dad);
    Slaac.clear(u->near.slaac);
    Rdnss.clear(u->near.rdnss);
    Iid.clear(u->near.iid);
    IDEMIP_IID_IO(u->near.iid)->seed_args = (IidSeedArgs){.stable_key = keys[g_at][0], .temporary_key = keys[g_at][1]};
    Iid.seed(u->near.iid);
    Mld6.clear(u->mld);
    IDEMIP_MLD6_IO(u->mld)->bind_args.output = u->output;
    Mld6.bind(u->mld);
    Ndp.clear(u->near.ndp);
    NdpBindArgs args = g_config[g_at];
    args.netif = u->netif;
    args.nd6 = u->near.nd;
    args.dad = u->near.dad;
    args.slaac = u->near.slaac;
    args.output = u->output;
    args.iid = (args.iid != EMBED_NULL) ? EMBED_NULL : u->near.iid; // a case that wants the hardware address raises it
    args.mld6 = u->mld;
    args.rdnss = u->near.rdnss;
#if IDEMIP_RUNS_RESOLVER
    Dns.clear(u->names.dns);
    Resolver.clear(u->names.resolver);
    IDEMIP_RESOLVER_IO(u->names.resolver)->bind_args =
        (ResolverBindArgs){.dns = u->names.dns, .output = u->output, .retries = 2u};
#if IDEMIP_ENABLE_TCP
    static const embed_u8 secret[IDEMIP_TCP_ISN_SECRET_BYTES] = {7u, 8u, 9u};
    TcpPcb.clear(u->tcp.pcb);
    TcpIn.clear(u->tcp.in);
    TcpOut.clear(u->tcp.out);
    TcpIsn.reset(u->tcp.isn);
    IDEMIP_TCP_ISN_IO(u->tcp.isn)->seed_args =
        (TcpIsnSeedArgs){.key = secret, .key_len = EMBED_SIZEOF(secret), .base = START};
    TcpIsn.seed(u->tcp.isn);
    IDEMIP_TCP_OUT_IO(u->tcp.out)->bind_args = (TcpOutBindArgs){
        .stats = u->stats, .netif = u->netif, .output = u->output, .tcp_pcb = u->tcp.pcb, .tcp_isn = u->tcp.isn};
    TcpOut.bind(u->tcp.out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_OUT_IO(u->tcp.out)->status);
    IDEMIP_RESOLVER_IO(u->names.resolver)->bind_args.tcp_out = u->tcp.out;
    IDEMIP_RESOLVER_IO(u->names.resolver)->bind_args.tcp_pcb = u->tcp.pcb;
#endif
    Resolver.bind(u->names.resolver);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RESOLVER_IO(u->names.resolver)->status);
    args.resolver = g_alone ? EMBED_NULL : u->names.resolver;
#endif
#if IDEMIP_ENABLE_DNSSL
    Dnssl.clear(u->near.dnssl);
    args.dnssl = u->near.dnssl;
#endif
#if IDEMIP_ENABLE_NAT64
    Nat64.clear(u->near.nat64);
    args.nat64 = u->near.nat64;
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    PdPreferred.clear(u->near.pd);
    args.pd_preferred = (args.pd_preferred != EMBED_NULL) ? u->near.pd : EMBED_NULL;
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    if (args.ra != EMBED_NULL)
    {
        args.ra = u->near.ra;
        IDEMIP_RA_IO(u->near.ra)->bind_args.cfg = &g_advertised;
        Ra.bind(u->near.ra);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RA_IO(u->near.ra)->status);
    }
#endif
    IDEMIP_NDP_IO(u->near.ndp)->events = 0u;
    IDEMIP_NDP_IO(u->near.ndp)->bind_args = args;
    Ndp.bind(u->near.ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NDP_IO(u->near.ndp)->status);
}

// The borrow of the DHCPv6 client of this host, or null.
#if IDEMIP_RUNS_IP6_CONFIG
static inline embed_u8 *client_of(const Units *u)
{
    if (g_client[g_at].cfg == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    Dhcp6.clear(u->lease.dhcp6);
    Ip6Config.clear(u->lease.conf);
    Ip6ConfigBindArgs args = g_client[g_at];
    args.ndp = u->near.ndp;
    args.dhcp6 = u->lease.dhcp6;
#if IDEMIP_RUNS_RESOLVER
    args.resolver = g_alone ? EMBED_NULL : u->names.resolver;
#endif
    IDEMIP_IP6_CONFIG_IO(u->lease.conf)->bind_args = args;
    Ip6Config.bind(u->lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_CONFIG_IO(u->lease.conf)->status);
    return u->lease.conf;
}
#endif

static inline void receive_path_up(const Units *u)
{
    Dispatch.clear(u->dispatch);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    di->bind_args = (DispatchBindArgs){.stats = u->stats,
                                       .netif = u->netif,
                                       .loopif = u->link.loopif,
                                       .vlan = u->link.vlan,
                                       .ip6_addr = u->ip6_addr,
                                       .icmp6_in = u->icmp6_in,
                                       .mld6 = u->mld,
                                       .raw_pcb = u->raw,
                                       .output = u->output};
#if IDEMIP_RUNS_RESOLVER
    di->bind_args.resolver = u->names.resolver;
#endif
#if IDEMIP_ENABLE_TCP
    di->bind_args.tcp.pcb = u->tcp.pcb;
    di->bind_args.tcp.in = u->tcp.in;
    di->bind_args.tcp.isn = u->tcp.isn;
    di->bind_args.tcp.out = u->tcp.out;
#endif
    Dispatch.bind(u->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    di->if_args = (DispatchIfArgs){.dma = u->link.dma, .ndp = u->near.ndp, .index = 0u};
#if IDEMIP_RUNS_IP6_CONFIG
    embed_u8 *const client = client_of(u);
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
                                   .loopif = u->link.loopif};
#if IDEMIP_RUNS_RESOLVER
    ti->bind_args.resolver = u->names.resolver;
#endif
#if IDEMIP_ENABLE_TCP
    ti->bind_args.tcp_out = u->tcp.out;
#endif
    Tick.bind(u->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    ti->if_args = (TickIfArgs){.dma = u->link.dma,
                               .nd6 = u->near.nd,
                               .ndp = u->near.ndp,
                               .out = g_scratch[g_at],
                               .out_cap = IDEMIP_ETH_FRAME_MAX,
                               .index = 0u};
#if IDEMIP_RUNS_IP6_CONFIG
    ti->if_args.ip6_config = client;
#endif
    Tick.if_bind(u->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

static inline void host_up(embed_u8 at)
{
    const Units *const u = &g_host[at].u;
    g_at = at;
    g_host[at].got = 0u;
    g_host[at].room = 1000u;
    Stats.clear(u->stats);
    Netif.clear(u->netif);
    Loopif.clear(u->link.loopif);
    Ip6Addr.clear(u->ip6_addr);
    Ip6Select.clear(u->select6);
    Nd6.clear(u->near.nd);
    RawPcb.clear(u->raw);
    Vlan.clear(u->link.vlan);
    Icmp6In.clear(u->icmp6_in);
    Dma.clear(u->link.dma);
    IDEMIP_DMA_IO(u->link.dma)->bind_args =
        (DmaBindArgs){.drv = &g_drv, .rx_base = g_rx_bufs, .tx_base = (at == 0u) ? g_tx0_bufs : g_tx1_bufs};
    Dma.bind(u->link.dma);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(u->link.dma)->status);
    IDEMIP_NETIF_IO(u->netif)->bind_args =
        (NetifBindArgs){.phy = u->link.phy, .hwaddr = g_mac[at], .mtu = 1500u, .index = 0u};
    Netif.bind(u->netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(u->netif)->status);
    send_path_up(u);
    discovery_up(u);
    receive_path_up(u);
    set_flags(at, (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_MULTICAST), 0u);
}

// The number of hosts of the case, with what each one is configured for.
static inline void hosts_up(unsigned count)
{
    g_hosts = count;
    for (embed_u8 i = 0u; i < count; i++)
    {
        host_up(i);
    }
}

// The last packet of the send path. A message of Neighbor Discovery is not for its sender, and a datagram over UDP has
// its source from the unit that sends it.
static inline void look_at_the_packet(const Units *u)
{
    const OutputSend6Args *const last = &IDEMIP_OUTPUT_IO(u->output)->send6_args;
    if (last->proto == IDEMIP_IP6_NH_ICMPV6 && last->hop_limit == IDEMIP_ICMP6_ND_HOP_LIMIT)
    {
        TEST_ASSERT_TRUE_MESSAGE(last->no_copy, "a node takes its own message of Neighbor Discovery");
    }
#if IDEMIP_ENABLE_UDP
    if (last->proto == IDEMIP_UDP_PROTO)
    {
        TEST_ASSERT_NOT_NULL_MESSAGE(last->src, "a message of DHCPv6 or of the resolver names no source");
        const embed_bool global = (embed_bool)((last->dst[0] & 0xE0u) == 0x20u);
        TEST_ASSERT_TRUE_MESSAGE(global || last->netif == 0u, "a link-local server is on the link of the host");
    }
#endif
}

// The clock and the random word of each unit that ndp and ip6_config drive, ahead of a call and behind it.
static inline void units_clock(const Units *u, embed_bool look)
{
    look_at_the_packet(u);
    ONE_CLOCK(IDEMIP_OUTPUT_IO(u->output)->now_ms, look);
    ONE_CLOCK(IDEMIP_NETIF_IO(u->netif)->now_ms, look);
    // A call that only finds a group has no time, and each other one has both operands.
    Mld6GroupArgs *const group = &IDEMIP_MLD6_IO(u->mld)->group_args;
    if (!look || group->now_ms != 0u || group->rand != 0u)
    {
        ONE_TIME(*group, look);
    }
    ONE_TIME(IDEMIP_ND6_IO(u->near.nd)->tick_args, look);
    ONE_TIME(IDEMIP_NDP_IO(u->near.ndp)->tick_args, look);
    ONE_WORD(IDEMIP_ND6_IO(u->near.nd)->params_args.rand, look);
    ONE_TIME(IDEMIP_DAD_IO(u->near.dad)->start_args, look);
    ONE_CLOCK(IDEMIP_DAD_IO(u->near.dad)->tick_args.now_ms, look);
    ONE_TIME(IDEMIP_SLAAC_IO(u->near.slaac)->prefix_args, look);
    ONE_CLOCK(IDEMIP_SLAAC_IO(u->near.slaac)->tick_args.now_ms, look);
    ONE_CLOCK(IDEMIP_RDNSS_IO(u->near.rdnss)->option_args.now_ms, look);
    ONE_CLOCK(IDEMIP_RDNSS_IO(u->near.rdnss)->tick_args.now_ms, look);
#if IDEMIP_ENABLE_DNSSL
    ONE_CLOCK(IDEMIP_DNSSL_IO(u->near.dnssl)->option_args.now_ms, look);
    ONE_CLOCK(IDEMIP_DNSSL_IO(u->near.dnssl)->tick_args.now_ms, look);
#endif
#if IDEMIP_ENABLE_NAT64
    ONE_CLOCK(IDEMIP_NAT64_IO(u->near.nat64)->option_args.now_ms, look);
    ONE_CLOCK(IDEMIP_NAT64_IO(u->near.nat64)->tick_args.now_ms, look);
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    ONE_CLOCK(IDEMIP_PD_PREFERRED_IO(u->near.pd)->tick_args.now_ms, look);
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    ONE_TIME(IDEMIP_RA_IO(u->near.ra)->time_args, look);
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    ONE_CLOCK(IDEMIP_NDP_IO(u->near.ndp)->addr_args.now_ms, look);
    ONE_TIME(IDEMIP_DHCP6_IO(u->lease.dhcp6)->start_args, look);
    ONE_WORD(IDEMIP_DHCP6_IO(u->lease.dhcp6)->start_args.xid, look);
    ONE_TIME(IDEMIP_DHCP6_IO(u->lease.dhcp6)->tick_args, look);
#endif
}

static inline void take_frame(embed_u8 at, const Packet *p)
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
    const embed_u32 word = io->input_args.rand;
    GIVE_NOTHING(IDEMIP_NDP_IO(h->u.near.ndp)->input_args);
#if IDEMIP_RUNS_IP6_CONFIG
    GIVE_NOTHING(IDEMIP_IP6_CONFIG_IO(h->u.lease.conf)->dhcp_args);
#endif
    units_clock(&h->u, EMBED_FALSE);
    Dispatch.input(h->u.dispatch);
    units_clock(&h->u, EMBED_TRUE);
    EXPECT_GIVEN(IDEMIP_NDP_IO(h->u.near.ndp)->input_args, g_now, word, "a message of ndp");
#if IDEMIP_RUNS_IP6_CONFIG
    EXPECT_GIVEN(IDEMIP_IP6_CONFIG_IO(h->u.lease.conf)->dhcp_args, g_now, word, "a message of DHCPv6");
#endif
    if (io->proto == DATA)
    {
        h->got++;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = h->from, .src = idemip_ip6_src(h->in + IDEMIP_ETH_HDR_LEN),
                   .bytes = IDEMIP_IP6_ADDR_LEN);
    }
}

// One step of a phase, and the clock and the random word that it gives to each unit.
static inline embed_bool clocked_step(const Units *u, void (*const phase)(embed_u8 *work))
{
    units_clock(u, EMBED_FALSE);
    const embed_bool took = phase_step(u->tick, phase);
    units_clock(u, EMBED_TRUE);
    return took;
}

// One tick. A host that sleeps for the wait misses nothing, and one whose wait ended has work.
static inline embed_u32 run_tick(embed_u8 at)
{
    embed_u8 *const tick = g_host[at].u.tick;
    TickIo *const ti = IDEMIP_TICK_IO(tick);
    g_at = at;
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
    const embed_u32 word = ti->open_args.rand;
    const Units *const u = &g_host[at].u;
    GIVE_NOTHING(IDEMIP_NDP_IO(u->near.ndp)->tick_args);
    GIVE_NOTHING(IDEMIP_MLD6_IO(u->mld)->tick_args);
#if IDEMIP_RUNS_IP6_CONFIG
    GIVE_NOTHING(IDEMIP_IP6_CONFIG_IO(u->lease.conf)->tick_args);
#endif
#if IDEMIP_RUNS_RESOLVER
    GIVE_NOTHING(IDEMIP_RESOLVER_IO(u->names.resolver)->tick_args);
#endif
    IDEMIP_OUTPUT_IO(u->output)->now_ms = NOT_GIVEN;
    Tick.wait(tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    const embed_u32 until = ti->until_ms;
    const embed_u32 claims = g_claims[at];
    unsigned steps = 0u;
    int early = -1;
    TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_OUTPUT_IO(u->output)->now_ms);
    Tick.open(tick);
    while (clocked_step(u, Tick.drain))
    {
        // The head of the loop has each step.
    }
    while (clocked_step(u, Tick.service))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(1000u, steps, "a timer runs without an end");
    }
    EXPECT_GIVEN(IDEMIP_NDP_IO(u->near.ndp)->tick_args, g_now, word, "the tick of ndp");
    EXPECT_GIVEN(IDEMIP_MLD6_IO(u->mld)->tick_args, g_now, word, "the tick of mld6");
#if IDEMIP_RUNS_IP6_CONFIG
    EXPECT_GIVEN(IDEMIP_IP6_CONFIG_IO(u->lease.conf)->tick_args, g_now, word, "the tick of ip6_config");
#endif
#if IDEMIP_RUNS_RESOLVER
    EXPECT_GIVEN(IDEMIP_RESOLVER_IO(u->names.resolver)->tick_args, g_now, word, "the tick of the resolver");
#endif
    while (clocked_step(u, Tick.flush))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, early, "this unit had work before the wait ended");
    TEST_ASSERT_FALSE_MESSAGE(until != 0u && g_claims[at] != claims, "a frame went before the wait ended");
    if (at == 0u)
    {
        idle_wake(g_now, (embed_bool)(until == 0u && g_host[at].room != 0u),
                  (embed_bool)(steps != 0u || g_claims[at] != claims));
    }
    Tick.wait(tick);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, ti->until_ms, "a tick has just run");
    return ti->until_ms;
}

// The frame @p one to each host that it is for.
static inline void deliver_one(const Packet *one)
{
    for (embed_u8 at = 0u; at < g_hosts; at++)
    {
        if ((one->to & (1u << at)) != 0u)
        {
            take_frame(at, one);
        }
    }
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
            deliver_one(&now[i]);
        }
    }
}

// The next @p run_ms milliseconds. A long run goes from one end of a wait to the next one.
static inline void run_for(embed_u32 run_ms)
{
    const embed_u32 end = g_now + run_ms;
    for (;;)
    {
        deliver_wire();
        // One millisecond has one tick, and what comes after that tick waits for the next one.
        embed_u32 next = (g_ticked == g_now) ? 1u : IDEMIP_TIMEOUT_FOREVER;
        for (embed_u8 at = 0u; at < g_hosts && g_ticked != g_now; at++)
        {
            const embed_u32 until = run_tick(at);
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

static inline const embed_u8 *ip_of(const Packet *p)
{
    return p->bytes + IDEMIP_ETH_HDR_LEN;
}

// The ICMPv6 message of a packet, or null. A Report of MLD has a Hop-by-Hop Options header before it.
static inline const embed_u8 *icmp_of(const Packet *p)
{
    const embed_u8 *const ip = ip_of(p);
    const IdemIpIp6Chain chain = idemip_ip6_walk(ip, (embed_word)(p->len - IDEMIP_ETH_HDR_LEN));
    return (chain.next_hdr == IDEMIP_IP6_NH_ICMPV6) ? ip + chain.offset : EMBED_NULL;
}

// The @p nth frame with a message of @p type from a station, counted from 0, or null.
static inline const Packet *sent(embed_u8 from, embed_u8 type, unsigned nth)
{
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const msg = icmp_of(&g_log[i]);
        if (g_log[i].from != from || msg == EMBED_NULL || msg[0] != type)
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

static inline unsigned count(embed_u8 from, embed_u8 type)
{
    unsigned found = 0u;
    while (sent(from, type, found) != EMBED_NULL)
    {
        found++;
    }
    return found;
}

// The address in the @p nth used slot of a host that has the first octet @p lead, or null.
static inline const embed_u8 *address(embed_u8 at, embed_u8 lead, IdemIpNetifAddr6State state, unsigned nth)
{
    static embed_u8 out[4][IDEMIP_IP6_ADDR_LEN];
    static unsigned turn;
    NetifIo *const nf = IDEMIP_NETIF_IO(g_host[at].u.netif);
    for (embed_u8 slot = 0u; slot < IDEMIP_IP6_ADDRESSES; slot++)
    {
        nf->addr6_args = (NetifAddr6Args){.index = 0u, .slot = slot};
        NetifAddr6.get(g_host[at].u.netif);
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
    return EMBED_NULL;
}

static inline const embed_u8 *link_local(embed_u8 at)
{
    return address(at, 0xFEu, IDEMIP_NETIF_ADDR6_PREFERRED, 0u);
}

static inline const embed_u8 *global(embed_u8 at)
{
    return address(at, 0x20u, IDEMIP_NETIF_ADDR6_PREFERRED, 0u);
}

static inline embed_u16 events(embed_u8 at)
{
    NdpIo *const io = IDEMIP_NDP_IO(g_host[at].u.near.ndp);
    const embed_u16 seen = io->events;
    io->events = 0u;
    return seen;
}

static inline embed_bool has_group(embed_u8 at, const embed_u8 *group)
{
    IDEMIP_MLD6_IO(g_host[at].u.mld)->group_args = (Mld6GroupArgs){.group = group, .netif = 0u};
    Mld6.find(g_host[at].u.mld);
    return (embed_bool)(IDEMIP_MLD6_IO(g_host[at].u.mld)->status == IDEMIP_OK);
}

static inline embed_bool in_group(embed_u8 at, const embed_u8 *addr)
{
    embed_u8 group[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(group, addr);
    return has_group(at, group);
}

#if IDEMIP_ENABLE_ND6_ROUTER

static inline RaIo *advertised(embed_u8 at)
{
    RaIo *const io = IDEMIP_RA_IO(g_host[at].u.near.ra);
    io->time_args = (RaTimeArgs){.now_ms = g_now, .rand = draw()};
    return io;
}

// Host @p at is a router whose messages have the prefix of the case.
static inline void router_config(embed_u8 at)
{
    static embed_u8 wanted;
    g_advertised = (IdemIpRaCfg){.mac = g_mac[at], .lifetime_s = 1800u, .max_interval_s = 600u, .cur_hop = 64u};
    g_config[at] = (NdpBindArgs){.ra = &wanted, .flag.router = EMBED_TRUE};
}

static inline void router_start(embed_u8 at)
{
    embed_u8 *const ra = g_host[at].u.near.ra;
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

static inline void router_stop(embed_u8 at)
{
    (void)advertised(at);
    Ra.stop(g_host[at].u.near.ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RA_IO(g_host[at].u.near.ra)->status);
}

#endif

static inline Nd6Io *neighbor(embed_u8 at, const embed_u8 *addr)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(g_host[at].u.near.nd);
    nd->tick_args.now_ms = g_now;
    nd->neighbor_args.addr = addr;
    Nd6Cache.neighbor_find(g_host[at].u.near.nd);
    return nd;
}

static inline IdemIpStatus send_data(embed_u8 at, const embed_u8 *dst, const embed_u8 *src)
{
    static const embed_u8 payload[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_host[at].u.output);
    g_at = at;
    out->now_ms = g_now;
    out->send6_args = (OutputSend6Args){.payload = payload,
                                        .dst = dst,
                                        .src = src,
                                        .payload_len = EMBED_SIZEOF(payload),
                                        .proto = DATA,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(g_host[at].u.output);
    return out->status;
}

// An address that has to be there.
static inline void keep(embed_u8 *out, const embed_u8 *found)
{
    TEST_ASSERT_NOT_NULL_MESSAGE(found, "the address is not there");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = found, .bytes = IDEMIP_IP6_ADDR_LEN);
}

// --- the station of the suite ------------------------------------------------

static embed_u8 g_msg[FRAME];
static embed_word g_msg_len;

static inline void message(embed_u8 type, embed_word header)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_msg, .val = 0, .bytes = EMBED_SIZEOF(g_msg));
    g_msg[0] = type;
    g_msg_len = header;
}

static inline void option_mac(embed_u8 type, const embed_u8 *mac)
{
    g_msg[g_msg_len] = type;
    g_msg[g_msg_len + 1u] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &g_msg[g_msg_len + 2u], .src = mac, .bytes = IDEMIP_MAC_LEN);
    g_msg_len += 8u;
}

static inline void option_prefix(const embed_u8 *prefix, embed_u8 flags, embed_u32 valid_s, embed_u32 preferred_s)
{
    embed_u8 *const o = &g_msg[g_msg_len];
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

static inline void tell_from(const embed_u8 *src, const embed_u8 *dst, embed_u8 hop_limit)
{
    embed_u8 frame[FRAME];
    embed_u8 mac[IDEMIP_MAC_LEN] = {0x33u, 0x33u, dst[12], dst[13], dst[14], dst[15]};
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(g_msg, g_msg_len, src, dst), .width = MMGR_ENDIAN_16);
    const IdemIpIp6BuildArgs header = {.src = src,
                                       .dst = dst,
                                       .payload_len = (embed_u16)g_msg_len,
                                       .next_hdr = IDEMIP_IP6_NH_ICMPV6,
                                       .hop_limit = hop_limit};
    // A unicast frame goes to the first host.
    idemip_eth_build(frame, (dst[0] == 0xFFu) ? mac : g_mac[0], g_mac[ROUTER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    idemip_ip6_build(ip, &header);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV6_HDR_LEN, .src = g_msg, .bytes = g_msg_len);
    put_on_wire(ROUTER, frame, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + g_msg_len);
}

static inline void tell(const embed_u8 *src, const embed_u8 *dst)
{
    tell_from(src, dst, 255u);
}

// The start of a Router Advertisement with @p lifetime_s, with the hardware address of the router.
static inline void advertisement(embed_u16 lifetime_s, embed_u8 flags)
{
    message((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN);
    g_msg[IDEMIP_ICMP6_OFF_RA_CUR_HOP] = 33u;
    g_msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = flags;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = lifetime_s,
               .width = MMGR_ENDIAN_16);
    option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, g_mac[ROUTER]);
}

#define PREFIX_LA ((embed_u8)(IDEMIP_ICMP6_ND_PREFIX_FLAG_L | IDEMIP_ICMP6_ND_PREFIX_FLAG_A))

static inline void advertise_prefix(embed_u32 valid_s, embed_u32 preferred_s)
{
    advertisement(1800u, 0u);
    option_prefix(g_net, PREFIX_LA, valid_s, preferred_s);
    tell(g_router, g_all_nodes);
}

// A Neighbor Solicitation about @p target. A null @p mac has no option.
static inline void solicitation(const embed_u8 *target, const embed_u8 *mac)
{
    message((embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, IDEMIP_ICMP6_NS_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_NS_TARGET, .src = target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    if (mac != EMBED_NULL)
    {
        option_mac(IDEMIP_ICMP6_ND_OPT_SLLA, mac);
    }
}

static inline void answer(const embed_u8 *target, embed_u8 flags, const embed_u8 *mac)
{
    message((embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, IDEMIP_ICMP6_NA_HDR_LEN);
    g_msg[IDEMIP_ICMP6_OFF_NA_FLAGS] = flags;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + IDEMIP_ICMP6_OFF_NA_TARGET, .src = target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    if (mac != EMBED_NULL)
    {
        option_mac(IDEMIP_ICMP6_ND_OPT_TLLA, mac);
    }
}

// Runs until host 0 sends its @p nth solicitation of a test, and gives back that solicitation.
static inline const Packet *next_test(unsigned nth)
{
    for (unsigned i = 0u; i < 6000u && sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, nth) == EMBED_NULL; i++)
    {
        run_for(1u);
    }
    const Packet *const p = sent(0u, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, nth);
    TEST_ASSERT_NOT_NULL_MESSAGE(p, "no solicitation came");
    return p;
}

static inline const Ip6SelectIo *path_to(embed_u8 at, const embed_u8 *dst)
{
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_host[at].u.output);
    out->now_ms = g_now;
    out->path6_args = (OutputPath6Args){.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path6(g_host[at].u.output);
    return IDEMIP_IP6_SELECT_IO(g_host[at].u.select6);
}

static inline IdemIpStatus assign(embed_u8 at, const embed_u8 *addr, embed_u32 valid_s, embed_bool anycast)
{
    NdpIo *const io = IDEMIP_NDP_IO(g_host[at].u.near.ndp);
    g_at = at;
    io->addr_args =
        (NdpAddrArgs){.addr = addr, .preferred_s = valid_s, .valid_s = valid_s, .now_ms = g_now, .anycast = anycast};
    Ndp.assign(g_host[at].u.near.ndp);
    return io->status;
}

#if IDEMIP_RUNS_RESOLVER
// The servers that the resolver of the first host knows.
static inline embed_u8 servers_known(void)
{
    return IDEMIP_RESOLVER_IO(g_host[0].u.names.resolver)->servers;
}

// A question of the first host about a name of the documentation. It reports what resolve reports.
static inline const ResolverIo *asks(const char *name)
{
    ResolverIo *const io = IDEMIP_RESOLVER_IO(g_host[0].u.names.resolver);
    io->name_args = (ResolverNameArgs){.name = name, .type = IDEMIP_DNS_TYPE_AAAA, .now_ms = g_now, .rand = draw()};
    Resolver.resolve(g_host[0].u.names.resolver);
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
    g_station = EMBED_NULL;
    g_alone = EMBED_FALSE;
    for (unsigned i = 0u; i < 2u; i++)
    {
#if IDEMIP_RUNS_IP6_CONFIG
        g_client[i] = (Ip6ConfigBindArgs){.cfg = EMBED_NULL};
#endif
        g_claims[i] = 0u;
        g_config[i] = plain;
        borrow_all(&g_host[i].u);
    }
}

#endif // IDEMIP_TEST_ND_HOST_H
