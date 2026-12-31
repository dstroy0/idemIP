// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A router between a provider and a link with one host. The provider is a part of the suite: a router, and a server
// that delegates prefixes. The router and the host are whole nodes of this library.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_TEST_EDGE_H
#define IDEMIP_TEST_EDGE_H

#include "src/idemip.h"
#include "src/idemip_owners.h"
#include "src/ip/pseudo.h"
#include "test/support/borrows.h"
#include "test/support/idle_wake.h"
#include "test/support/phase_step.h"
#include "test/support/time_given.h"

#include "unity.h"

#define FRAME 1514u
#define WIRE 32u
#define LOG 200u
#define START 5000u
#define DATA 253u // RFC 3692 has this protocol number for experiments
#define WAN 0u    // the port of the router to the provider
#define LAN 1u    // its port to the host
#define HOST 2u   // the port of the host
#define PROVIDER 3u
#define PORTS 3u
#define LIFE 40000u // each lifetime of the server, in seconds, where a case has no other one

typedef embed_u8 Addr6[IDEMIP_IP6_ADDR_LEN];

typedef struct
{
    embed_u8 *nd;
    embed_u8 *dad;
    embed_u8 *slaac;
    embed_u8 *iid;
    embed_u8 *ndp;
    embed_u8 *dma;
    embed_u8 *ra;
} PortUnits;

// The frames and the interface under IP.
typedef struct
{
    embed_u8 *loopif;
    embed_u8 *phy;
    embed_u8 *vlan;
} LinkUnits;

// The DHCPv6 client and what runs it.
typedef struct
{
    embed_u8 *dhcp6;
    embed_u8 *conf;
} LeaseUnits;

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
    embed_u8 *forward;
    embed_u8 *forward6;
    embed_u8 *subnets;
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
    LeaseUnits lease;
} NodeUnits;

typedef struct
{
    embed_u8 bytes[FRAME];
    embed_word len;
    embed_u32 at;
    embed_u8 from;
} Packet;

static NodeUnits g_node[2];
static PortUnits g_port[PORTS];
static embed_u8 g_scratch[PORTS][IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_in[FRAME];
static Packet g_wire[WIRE];
static unsigned g_wired;
static Packet g_log[LOG];
static unsigned g_logged;
static embed_u32 g_claims[PORTS];
static embed_u32 g_now;
static embed_u32 g_ticked;
static embed_u32 g_random;
static unsigned g_got;    // packets of DATA that a node got
static Addr6 g_got_from;  // the source of the last one
static embed_bool g_lone; // the router has no uplink, and no client
static IdemIpRaCfg g_advertised;
static IdemIpDhcp6Cfg g_client;

static const embed_u8 g_mac[4][IDEMIP_MAC_LEN] = {{0x02u, 0u, 0u, 0u, 0u, 0x0Au},
                                                  {0x02u, 0u, 0u, 0u, 0u, 0x0Bu},
                                                  {0x02u, 0u, 0u, 0u, 0u, 0x0Cu},
                                                  {0x02u, 0u, 0u, 0u, 0u, 0xA0u}};
static const Addr6 g_all_nodes = {0xFFu, 0x02u, [15] = 1u};
static const Addr6 g_provider = {0xFEu, 0x80u, [15] = 0xA0u};
// RFC 3849 has 2001:db8::/32 for documentation.
static const Addr6 g_far = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0x77u, [15] = 9u};
static const Addr6 g_first = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x66u};
static const Addr6 g_second = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x77u};
static const Addr6 g_private = {0xFDu, 0x12u, 0x34u, 0x56u, 0x78u, 0x9Au};
static const embed_u8 g_duid[] = {0u, 3u, 0u, 1u, 0x02u, 0u, 0u, 0u, 0u, 0x0Au};
static const embed_u8 g_server_duid[] = {0u, 3u, 0u, 1u, 0x02u, 0u, 0u, 0u, 0u, 0xA0u};

// What the server gives in each answer, and what it heard.
static struct
{
    Dhcp6Prefix prefix[2];
    unsigned count;
    embed_bool silent;
    embed_bool no_address; // it gives prefixes alone
    unsigned heard[IDEMIP_DHCP6_RELAY_REPL + 1u];
    embed_u8 asked_len; // the prefix-length of the last hint
    embed_u8 reply[FRAME];
    embed_word reply_len;
} g_server;

static inline embed_u32 draw(void)
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 17;
    g_random ^= g_random << 5;
    return g_random;
}

static inline void copy_addr(embed_u8 *out, const embed_u8 *addr)
{
    TEST_ASSERT_NOT_NULL_MESSAGE(addr, "the address is not there");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = addr, .bytes = IDEMIP_IP6_ADDR_LEN);
}

// --- the two links -----------------------------------------------------------

static EMBED_ALIGN(
    IDEMIP_CACHE_LINE_BYTES) embed_u8 g_rx_bufs[(embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 g_tx0[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 g_tx1[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 g_tx2[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];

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
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(LOG, g_logged, "the log is full");
    g_log[g_logged] = *p;
    g_logged++;
}

static inline embed_u8 *tx_base(embed_u8 port)
{
    return (port == WAN) ? g_tx0 : (port == LAN) ? g_tx1 : g_tx2;
}
static inline embed_u8 *tx_buffer(embed_u8 port, embed_u32 claim)
{
    return tx_base(port) + ((embed_word)(claim & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}
static embed_bool g_no_room; // each ring is full

static inline embed_u8 *claim_on(embed_u8 port, embed_word len)
{
    if (g_no_room)
    {
        return EMBED_NULL;
    }
    embed_u8 *const buffer = tx_buffer(port, g_claims[port]);
    g_claims[port] += (len <= IDEMIP_DMA_BUF_STRIDE) ? 1u : 0u;
    return (len <= IDEMIP_DMA_BUF_STRIDE) ? buffer : EMBED_NULL;
}
static inline embed_bool commit_on(embed_u8 port, embed_word len)
{
    put_on_wire(port, tx_buffer(port, g_claims[port] - 1u), len);
    return EMBED_TRUE;
}
#define PORT_CALLS(port_)                                                                                              \
    static inline embed_u8 *claim_##port_(embed_word len)                                                              \
    {                                                                                                                  \
        return claim_on(port_##u, len);                                                                                \
    }                                                                                                                  \
    static inline embed_bool commit_##port_(embed_word len)                                                            \
    {                                                                                                                  \
        return commit_on(port_##u, len);                                                                               \
    }
PORT_CALLS(0)
PORT_CALLS(1)
PORT_CALLS(2)

static inline IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static inline const embed_u8 *fake_mac(void)
{
    return g_mac[0];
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
#define PORT_DRIVER(port_)                                                                                             \
    {                                                                                                                  \
        .link = fake_link,                                                                                             \
        .mac = fake_mac,                                                                                               \
        .rx_claim = no_rx_claim,                                                                                       \
        .rx_open = fake_rx_open,                                                                                       \
        .rx_release = fake_rx_release,                                                                                 \
        .tx_claim = claim_##port_,                                                                                     \
        .tx_commit = commit_##port_,                                                                                   \
        .cache_invalidate = fake_cache,                                                                                \
        .cache_clean = fake_cache,                                                                                     \
        .mdio_read = fake_mdio_read,                                                                                   \
        .mdio_write = fake_mdio_write,                                                                                 \
    }
static const IdemIpPhyDriver g_drv[PORTS] = {PORT_DRIVER(0), PORT_DRIVER(1), PORT_DRIVER(2)};

// --- the nodes ---------------------------------------------------------------

static inline embed_u8 node_of(embed_u8 port)
{
    return (port == HOST) ? 1u : 0u;
}
static inline embed_u8 index_of(embed_u8 port)
{
    return (port == LAN) ? 1u : 0u;
}

static inline void borrow_node(NodeUnits *n)
{
    idemip_test_borrow(&n->stats, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&n->netif, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&n->link.loopif, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&n->link.phy, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&n->ip6_addr, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&n->select6, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&n->flow, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&n->mld, IDEMIP_MLD6_BORROW, idemip_owner_mld6);
    idemip_test_borrow(&n->output, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&n->raw, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    idemip_test_borrow(&n->link.vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&n->icmp6_in, IDEMIP_ICMP6_IN_BORROW, idemip_owner_icmp6_in);
    idemip_test_borrow(&n->dispatch, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&n->tick, IDEMIP_TICK_BORROW, idemip_owner_tick);
#if IDEMIP_ENABLE_IPV4
    idemip_test_borrow(&n->arp, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&n->ip4_addr, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
#if IDEMIP_ENABLE_IP4_IDENT
    idemip_test_borrow(&n->ident4, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
#endif
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    idemip_test_borrow(&n->ident6, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
#endif
    if (n == &g_node[0])
    {
        idemip_test_borrow(&n->forward, IDEMIP_FORWARD_BORROW, idemip_owner_forward);
        idemip_test_borrow(&n->forward6, IDEMIP_IP6_FORWARD_BORROW, idemip_owner_ip6_forward);
        idemip_test_borrow(&n->subnets, IDEMIP_IP6_SUBNETS_BORROW, idemip_owner_ip6_subnets);
        idemip_test_borrow(&n->lease.dhcp6, IDEMIP_DHCP6_BORROW, idemip_owner_dhcp6);
        idemip_test_borrow(&n->lease.conf, IDEMIP_IP6_CONFIG_BORROW, idemip_owner_ip6_config);
    }
}

static inline void borrow_port(PortUnits *p)
{
    idemip_test_borrow(&p->nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&p->dad, IDEMIP_DAD_BORROW, idemip_owner_dad);
    idemip_test_borrow(&p->slaac, IDEMIP_SLAAC_BORROW, idemip_owner_slaac);
    idemip_test_borrow(&p->iid, IDEMIP_IID_BORROW, idemip_owner_iid);
    idemip_test_borrow(&p->ndp, IDEMIP_NDP_BORROW, idemip_owner_ndp);
    idemip_test_borrow(&p->dma, IDEMIP_DMA_BORROW, idemip_owner_dma);
    if (p == &g_port[LAN])
    {
        idemip_test_borrow(&p->ra, IDEMIP_RA_BORROW, idemip_owner_ra);
    }
}

static inline void send_path_up(const NodeUnits *n)
{
    static const embed_u8 key[64] = {4u, 5u, 6u};
    Flow6.clear(n->flow);
    IDEMIP_FLOW6_IO(n->flow)->seed_args.key = key;
    Flow6.seed(n->flow);
    Output.clear(n->output);
    OutputIo *const out = IDEMIP_OUTPUT_IO(n->output);
    out->bind_args = (OutputBindArgs){.stats = n->stats,
                                      .netif = n->netif,
                                      .loopif = n->link.loopif,
                                      .ip6_select = n->select6,
                                      .flow6 = n->flow,
                                      .mld6 = n->mld,
                                      .ip6_subnets = n->subnets};
#if IDEMIP_ENABLE_IPV4
    ArpTable.clear(n->arp);
    Ip4Addr.clear(n->ip4_addr);
    out->bind_args.arp = n->arp;
    out->bind_args.ip4_addr = n->ip4_addr;
#if IDEMIP_ENABLE_IP4_IDENT
    IDEMIP_IP4_IDENT_IO(n->ident4)->key = key;
    Ip4Ident.clear(n->ident4);
    out->bind_args.ip4_ident = n->ident4;
#endif
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    Ip6Ident.clear(n->ident6);
    IDEMIP_IP6_IDENT_IO(n->ident6)->key = key;
    Ip6Ident.seed(n->ident6);
    out->bind_args.ip6_ident = n->ident6;
#endif
    Output.bind(n->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
}

static inline void node_up(embed_u8 at)
{
    const NodeUnits *const n = &g_node[at];
    Stats.clear(n->stats);
    Netif.clear(n->netif);
    Loopif.clear(n->link.loopif);
    Ip6Addr.clear(n->ip6_addr);
    Ip6Select.clear(n->select6);
    RawPcb.clear(n->raw);
    Vlan.clear(n->link.vlan);
    Icmp6In.clear(n->icmp6_in);
    send_path_up(n);
    Mld6.clear(n->mld);
    IDEMIP_MLD6_IO(n->mld)->bind_args.output = n->output;
    Mld6.bind(n->mld);
    Dispatch.clear(n->dispatch);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->dispatch);
    di->bind_args = (DispatchBindArgs){.stats = n->stats,
                                       .netif = n->netif,
                                       .loopif = n->link.loopif,
                                       .vlan = n->link.vlan,
                                       .ip6_addr = n->ip6_addr,
                                       .icmp6_in = n->icmp6_in,
                                       .group.mld6 = n->mld,
                                       .raw_pcb = n->raw,
                                       .output = n->output,
                                       .forward = n->forward};
    if (n->forward != EMBED_NULL)
    {
        Ip6Forward.clear(n->forward6);
        Forward.clear(n->forward);
        IDEMIP_FORWARD_IO(n->forward)->bind_args =
            (ForwardBindArgs){.stats = n->stats, .netif = n->netif, .output = n->output, .ip6_forward = n->forward6};
        Forward.bind(n->forward);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_FORWARD_IO(n->forward)->status);
    }
    Dispatch.bind(n->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    Tick.clear(n->tick);
    TickIo *const ti = IDEMIP_TICK_IO(n->tick);
    ti->bind_args = (TickBindArgs){.dispatch = n->dispatch,
                                   .stats = n->stats,
                                   .mld6 = n->mld,
                                   .output = n->output,
                                   .netif = n->netif,
                                   .loopif = n->link.loopif,
                                   .ip6_subnets = n->subnets};
    Tick.bind(n->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

static inline Ip6SubnetsIo *subnets(void)
{
    return IDEMIP_IP6_SUBNETS_IO(g_node[0].subnets);
}

static inline void ndp_up(embed_u8 port)
{
    static const embed_u8 keys[PORTS][2][IDEMIP_IID_SECRET_BYTES] = {{{1u}, {2u}}, {{3u}, {4u}}, {{5u}, {6u}}};
    const NodeUnits *const n = &g_node[node_of(port)];
    const PortUnits *const p = &g_port[port];
    Nd6.clear(p->nd);
    Dad.clear(p->dad);
    Slaac.clear(p->slaac);
    Iid.clear(p->iid);
    IDEMIP_IID_IO(p->iid)->seed_args = (IidSeedArgs){.stable_key = keys[port][0], .temporary_key = keys[port][1]};
    Iid.seed(p->iid);
    Ndp.clear(p->ndp);
    IDEMIP_NDP_IO(p->ndp)->bind_args = (NdpBindArgs){.netif = n->netif,
                                                     .nd6 = p->nd,
                                                     .dad = p->dad,
                                                     .slaac = p->slaac,
                                                     .output = n->output,
                                                     .iid = p->iid,
                                                     .mld6 = n->mld,
                                                     .ra = p->ra,
                                                     .index = index_of(port),
                                                     .flag.router = (embed_bool)(port == LAN)};
    Ndp.bind(p->ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NDP_IO(p->ndp)->status);
}

static inline void set_flags(embed_u8 port, embed_u16 set, embed_u16 clear)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[node_of(port)].netif);
    nf->if_args = (NetifIfArgs){.set = set, .clear = clear, .index = index_of(port)};
    Netif.set_flags(g_node[node_of(port)].netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
}

static inline void port_up(embed_u8 port, embed_u8 *conf)
{
    const NodeUnits *const n = &g_node[node_of(port)];
    const PortUnits *const p = &g_port[port];
    const embed_u8 index = index_of(port);
    Dma.clear(p->dma);
    IDEMIP_DMA_IO(p->dma)->bind_args =
        (DmaBindArgs){.drv = &g_drv[port], .rx_base = g_rx_bufs, .tx_base = tx_base(port)};
    Dma.bind(p->dma);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(p->dma)->status);
    OutputIo *const out = IDEMIP_OUTPUT_IO(n->output);
    out->if_args = (OutputIfArgs){.dma = p->dma, .nd6 = p->nd, .index = index};
    Output.if_bind(n->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(n->dispatch);
    di->if_args = (DispatchIfArgs){.dma = p->dma, .ndp = p->ndp, .ip6_config = conf, .index = index};
    Dispatch.if_bind(n->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    TickIo *const ti = IDEMIP_TICK_IO(n->tick);
    ti->if_args = (TickIfArgs){.dma = p->dma,
                               .nd6 = p->nd,
                               .ndp = p->ndp,
                               .ip6_config = conf,
                               .out = g_scratch[port],
                               .out_cap = IDEMIP_ETH_FRAME_MAX,
                               .index = index};
    Tick.if_bind(n->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    if (n->forward != EMBED_NULL)
    {
        ForwardIo *const io = IDEMIP_FORWARD_IO(n->forward);
        io->if_args = (ForwardIfArgs){.nd6 = p->nd, .index = index};
        Forward.if_bind(n->forward);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    }
    set_flags(port, (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_MULTICAST), 0u);
}

static inline void bind_subnets(embed_u8 port, embed_bool uplink)
{
    subnets()->if_args = (Ip6SubnetsIfArgs){.ndp = g_port[port].ndp, .uplink = uplink};
    Ip6Subnets.if_bind(g_node[0].subnets);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnets()->status);
}

static inline embed_u8 *client_up(void)
{
    const NodeUnits *const n = &g_node[0];
    Dhcp6.clear(n->lease.dhcp6);
    Ip6Config.clear(n->lease.conf);
    IDEMIP_IP6_CONFIG_IO(n->lease.conf)->bind_args =
        (Ip6ConfigBindArgs){.ndp = g_port[WAN].ndp, .dhcp6 = n->lease.dhcp6, .cfg = &g_client, .subnets = n->subnets};
    Ip6Config.bind(n->lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_CONFIG_IO(n->lease.conf)->status);
    return n->lease.conf;
}

static inline RaIo *advertised(void)
{
    RaIo *const io = IDEMIP_RA_IO(g_port[LAN].ra);
    io->time_args = (RaTimeArgs){.now_ms = g_now, .rand = draw()};
    return io;
}

// Both nodes, with the router as the one that advertises on the link of the host.
static inline void nodes_up(void)
{
    node_up(0u);
    node_up(1u);
    for (embed_u8 port = 0u; port < PORTS; port++)
    {
        const NodeUnits *const n = &g_node[node_of(port)];
        IDEMIP_NETIF_IO(n->netif)->bind_args =
            (NetifBindArgs){.phy = n->link.phy, .hwaddr = g_mac[port], .mtu = 1500u, .index = index_of(port)};
        Netif.bind(n->netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(n->netif)->status);
    }
    advertised()->bind_args.cfg = &g_advertised;
    Ra.bind(g_port[LAN].ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advertised()->status);
    for (embed_u8 port = 0u; port < PORTS; port++)
    {
        ndp_up(port);
    }
    Ip6Subnets.clear(g_node[0].subnets);
    bind_subnets(LAN, EMBED_FALSE);
    if (!g_lone)
    {
        bind_subnets(WAN, EMBED_TRUE);
    }
    port_up(WAN, g_lone ? EMBED_NULL : client_up());
    port_up(LAN, EMBED_NULL);
    port_up(HOST, EMBED_NULL);
    (void)advertised();
    Ra.start(g_port[LAN].ra);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, advertised()->status);
}

// Each case starts here.
static inline void edge_reset(void)
{
    g_no_room = EMBED_FALSE;
    g_now = START;
    g_ticked = START - 1u;
    g_random = 0x1234567u;
    g_wired = 0u;
    g_logged = 0u;
    g_got = 0u;
    g_lone = EMBED_FALSE;
    g_advertised = (IdemIpRaCfg){
        .mac = g_mac[LAN], .lifetime_s = 1800u, .max_interval_s = 600u, .cur_hop = 64u, .other = EMBED_TRUE};
    g_client = (IdemIpDhcp6Cfg){
        .duid = g_duid, .iaid = 7u, .pd_iaid = 9u, .duid_len = EMBED_SIZEOF(g_duid), .prefix_delegation = EMBED_TRUE};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_server, .val = 0, .bytes = EMBED_SIZEOF(g_server));
    g_server.prefix[0] = (Dhcp6Prefix){.preferred_s = LIFE, .valid_s = LIFE, .len = 56u};
    copy_addr(g_server.prefix[0].prefix, g_first);
    g_server.count = 1u;
    for (unsigned i = 0u; i < 2u; i++)
    {
        borrow_node(&g_node[i]);
    }
    for (unsigned i = 0u; i < PORTS; i++)
    {
        g_claims[i] = 0u;
        borrow_port(&g_port[i]);
    }
}

// --- the provider --------------------------------------------------------------

static inline const embed_u8 *option_of(const embed_u8 *msg, embed_word len, embed_u16 code)
{
    for (embed_word at = IDEMIP_DHCP6_MSG_OFF_OPTIONS; at + IDEMIP_DHCP6_OPT_HDR_LEN <= len;)
    {
        // Explicit cast narrows the read to its width.
        if ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + at, .width = MMGR_ENDIAN_16) == code)
        {
            return msg + at;
        }
        // Explicit cast narrows the read to its width.
        at = (embed_word)(at + IDEMIP_DHCP6_OPT_HDR_LEN +
                          (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + at + 2u,
                                                .width = MMGR_ENDIAN_16));
    }
    return EMBED_NULL;
}

static inline embed_u8 *put(embed_u16 code, embed_u16 len)
{
    embed_u8 *const option = g_server.reply + g_server.reply_len;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option, .val = code, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + 2u, .val = len, .width = MMGR_ENDIAN_16);
    g_server.reply_len = (embed_word)(g_server.reply_len + (IDEMIP_DHCP6_OPT_HDR_LEN + (embed_word)len));
    return option + IDEMIP_DHCP6_OPT_HDR_LEN;
}

static inline void put_octets(embed_u16 code, const embed_u8 *from, embed_u16 len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = put(code, len), .src = from, .bytes = len);
}

static inline void put_prefixes(void)
{
    const embed_word start = g_server.reply_len;
    embed_u8 *const ia = put(IDEMIP_DHCP6_OPT_IA_PD, 12u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia, .val = g_client.pd_iaid, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 4u, .val = 0u, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ia + 8u, .val = 0u, .width = MMGR_ENDIAN_32);
    for (unsigned i = 0u; i < g_server.count; i++)
    {
        const Dhcp6Prefix *const from = &g_server.prefix[i];
        const embed_word option = g_server.reply_len;
        embed_u8 *const at = put(IDEMIP_DHCP6_OPT_IAPREFIX, 25u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at, .val = from->preferred_s, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 4u, .val = from->valid_s, .width = MMGR_ENDIAN_32);
        at[8] = from->len;
        copy_addr(at + 9u, from->prefix);
#if IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
        if (from->excluded_len != 0u)
        {
            // Each case has whole octets on both sides of the subnet ID.
            const embed_u8 octets = (embed_u8)((from->excluded_len - from->len) >> 3);
            embed_u8 *const out = put(IDEMIP_DHCP6_OPT_PD_EXCLUDE, (embed_u16)(1u + octets));
            out[0] = from->excluded_len;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + 1u, .src = from->excluded + (from->len >> 3),
                       .bytes = octets);
        }
#endif
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_server.reply + option + 2u,
                   .val = (embed_u16)(g_server.reply_len - option - IDEMIP_DHCP6_OPT_HDR_LEN), .width = MMGR_ENDIAN_16);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_server.reply + start + 2u,
               .val = (embed_u16)(g_server.reply_len - start - IDEMIP_DHCP6_OPT_HDR_LEN), .width = MMGR_ENDIAN_16);
}

// A packet of the provider to the router. A null @p mac is the group of all nodes.
static inline void provider_sends(const embed_u8 *src, const embed_u8 *dst, embed_u8 proto, const embed_u8 *data,
                                  embed_word len, embed_u8 hop_limit)
{
    static embed_u8 frame[FRAME];
    static const embed_u8 group[IDEMIP_MAC_LEN] = {0x33u, 0x33u, 0u, 0u, 0u, 1u};
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    idemip_eth_build(frame, (dst[0] == 0xFFu) ? group : g_mac[WAN], g_mac[PROVIDER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const IdemIpIp6BuildArgs header = {
        .src = src, .dst = dst, .payload_len = (embed_u16)len, .next_hdr = proto, .hop_limit = hop_limit};
    idemip_ip6_build(ip, &header);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + IDEMIP_IPV6_HDR_LEN, .src = data, .bytes = len);
    put_on_wire(PROVIDER, frame, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + len);
}

// RFC 9915 sec 18.3: the server answers each message of the client with the prefixes of the case.
static inline void serve(const embed_u8 *ip)
{
    // Explicit cast narrows the read to its width.
    static embed_u8 udp[FRAME];
    const embed_u8 *const msg = ip + IDEMIP_IPV6_HDR_LEN + IDEMIP_UDP_HDR_LEN;
    const embed_word len = (embed_word)((embed_word)idemip_udp_len(ip + IDEMIP_IPV6_HDR_LEN) - IDEMIP_UDP_HDR_LEN);
    g_server.heard[msg[0]]++;
    const embed_u8 *const ia = option_of(msg, len, IDEMIP_DHCP6_OPT_IA_PD);
    if (msg[0] == IDEMIP_DHCP6_SOLICIT && ia != EMBED_NULL &&
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ia + 2u, .width = MMGR_ENDIAN_16) > 12u)
    {
        g_server.asked_len = ia[IDEMIP_DHCP6_OPT_HDR_LEN + 12u + IDEMIP_DHCP6_OPT_HDR_LEN + 8u];
    }
    if (g_server.silent)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_server.reply, .src = msg, .bytes = 4u);
    g_server.reply[0] = (embed_u8)((msg[0] == IDEMIP_DHCP6_SOLICIT) ? IDEMIP_DHCP6_ADVERTISE : IDEMIP_DHCP6_REPLY);
    g_server.reply_len = 4u;
    put_octets(IDEMIP_DHCP6_OPT_CLIENTID, g_duid, EMBED_SIZEOF(g_duid));
    put_octets(IDEMIP_DHCP6_OPT_SERVERID, g_server_duid, EMBED_SIZEOF(g_server_duid));
    if (msg[0] == IDEMIP_DHCP6_SOLICIT)
    {
        *put(IDEMIP_DHCP6_OPT_PREFERENCE, 1u) = 255u;
    }
    const embed_u8 *const na = option_of(msg, len, IDEMIP_DHCP6_OPT_IA_NA);
    if (na != EMBED_NULL && !g_server.no_address)
    {
        static const Addr6 lease = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x55u, [15] = 1u};
        embed_u8 *const at = put(IDEMIP_DHCP6_OPT_IA_NA, 40u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = at, .src = na + 4u, .bytes = 4u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 4u, .val = 0u, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 8u, .val = 0u, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 12u, .val = IDEMIP_DHCP6_OPT_IAADDR,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 14u, .val = 24u, .width = MMGR_ENDIAN_16);
        copy_addr(at + 16u, lease);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 32u, .val = LIFE, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = at + 36u, .val = LIFE, .width = MMGR_ENDIAN_32);
    }
    if (ia != EMBED_NULL)
    {
        put_prefixes();
    }
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + g_server.reply_len);
    udp_write.build(udp, IDEMIP_DHCP6_PORT_SERVER, IDEMIP_DHCP6_PORT_CLIENT, udp_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = udp + IDEMIP_UDP_HDR_LEN, .src = g_server.reply,
               .bytes = g_server.reply_len);
    embed_u32 sum = 0u;
    TEST_ASSERT_TRUE(pseudo.accum6(&sum, IDEMIP_UDP_PROTO, g_provider, idemip_ip6_src(ip), udp_len));
    idemip_udp_set_cksum(udp, idemip_cksum_final(idemip_cksum_accum(sum, udp, udp_len)));
    provider_sends(g_provider, idemip_ip6_src(ip), IDEMIP_UDP_PROTO, udp, udp_len, 64u);
}

static inline void provider_hears(const embed_u8 *frame)
{
    const embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    if (idemip_eth_type(frame) == IDEMIP_ETHERTYPE_IPV6 && idemip_ip6_next_hdr(ip) == IDEMIP_UDP_PROTO)
    {
        serve(ip);
    }
}

// A Router Advertisement of the provider, with the M flag. RFC 7084 sec 4.2 WPD-4 has the router ask for a prefix then.
static inline void provider_advertises(embed_u16 lifetime_s)
{
    embed_u8 msg[IDEMIP_ICMP6_RA_HDR_LEN + 8u] = {(embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT};
    msg[IDEMIP_ICMP6_OFF_RA_CUR_HOP] = 64u;
    msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = IDEMIP_ICMP6_RA_FLAG_M;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = lifetime_s,
               .width = MMGR_ENDIAN_16);
    msg[IDEMIP_ICMP6_RA_HDR_LEN] = IDEMIP_ICMP6_ND_OPT_SLLA;
    msg[IDEMIP_ICMP6_RA_HDR_LEN + 1u] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + IDEMIP_ICMP6_RA_HDR_LEN + 2u, .src = g_mac[PROVIDER],
               .bytes = IDEMIP_MAC_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(msg, EMBED_SIZEOF(msg), g_provider, g_all_nodes),
               .width = MMGR_ENDIAN_16);
    provider_sends(g_provider, g_all_nodes, IDEMIP_IP6_NH_ICMPV6, msg, EMBED_SIZEOF(msg), 255u);
}

// --- the time --------------------------------------------------------------------

static inline void take_frame(embed_u8 port, const Packet *p)
{
    const NodeUnits *const n = &g_node[node_of(port)];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_in, .src = p->bytes, .bytes = p->len);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(n->dispatch);
    io->input_args = (DispatchInputArgs){.frame = g_in,
                                         .len = p->len,
                                         .out = g_scratch[port],
                                         .out_cap = IDEMIP_ETH_FRAME_MAX,
                                         .now_ms = g_now,
                                         .rand = draw(),
                                         .desc = IDEMIP_DISPATCH_DESC_NONE,
                                         .netif = index_of(port)};
    subnets()->learn_args.now_ms = NOT_GIVEN;
    const Dhcp6Io *const with = IDEMIP_DHCP6_IO(g_node[0].lease.dhcp6);
    const embed_bool renews =
        (embed_bool)(with->state == IDEMIP_DHCP6_RENEWING || with->state == IDEMIP_DHCP6_REBINDING);
    const embed_u8 held = with->prefix_count;
    Dispatch.input(n->dispatch);
    if (port == WAN && subnets()->learn_args.now_ms != NOT_GIVEN)
    {
        // The Reply to a Renew names each prefix again. The prefixes of an Advertise are an offer alone.
        const embed_bool again =
            (embed_bool)(renews && with->state == IDEMIP_DHCP6_BOUND && with->prefix_count == held);
        TEST_ASSERT_TRUE(!again || subnets()->learn_args.renewed);
        TEST_ASSERT_TRUE(!subnets()->learn_args.renewed || with->configured);
        TEST_ASSERT_TRUE_MESSAGE(with->state != IDEMIP_DHCP6_REQUESTING || subnets()->learn_args.count == 0u,
                                 "an offer gives a subnet");
    }
    if (io->proto == DATA && port == HOST)
    {
        g_got++;
        copy_addr(g_got_from, idemip_ip6_src(g_in + IDEMIP_ETH_HDR_LEN));
    }
}

static inline void deliver_to(embed_u8 port, const Packet *p)
{
    if ((p->bytes[0] & 1u) != 0u || idemip_bytes_eq(p->bytes, g_mac[port], IDEMIP_MAC_LEN))
    {
        take_frame(port, p);
    }
}

static inline void deliver_wire(void)
{
    static Packet now[WIRE];
    while (g_wired != 0u)
    {
        const unsigned count = g_wired;
        for (unsigned i = 0u; i < count; i++)
        {
            now[i] = g_wire[i];
        }
        g_wired = 0u;
        for (unsigned i = 0u; i < count; i++)
        {
            if (now[i].from == WAN)
            {
                provider_hears(now[i].bytes);
            }
            else
            {
                deliver_to((now[i].from == PROVIDER) ? WAN : (now[i].from == LAN) ? HOST : LAN, &now[i]);
            }
        }
    }
}

// One tick. A node that sleeps for the wait misses nothing, and one whose wait ended has work.
static inline embed_u32 run_tick(embed_u8 at)
{
    embed_u8 *const tick = g_node[at].tick;
    TickIo *const ti = IDEMIP_TICK_IO(tick);
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
    const embed_u32 word = ti->open_args.rand;
    if (at == 0u)
    {
        GIVE_NOTHING(subnets()->tick_args);
    }
    Tick.wait(tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    const embed_u32 until = ti->until_ms;
    unsigned steps = 0u;
    int early = -1;
    Tick.open(tick);
    while (phase_step(tick, Tick.drain))
    {
        // The head of the loop has each step.
    }
    if (at == 0u)
    {
        IDEMIP_RA_IO(g_port[LAN].ra)->time_args.rand = NOT_GIVEN;
        IDEMIP_NDP_IO(g_port[LAN].ndp)->subnet_args.rand = NOT_GIVEN;
    }
    while (phase_step(tick, Tick.service))
    {
        if (at == 0u)
        {
            TEST_ASSERT_NOT_EQUAL_UINT32(0u, IDEMIP_RA_IO(g_port[LAN].ra)->time_args.rand);
            TEST_ASSERT_NOT_EQUAL_UINT32(0u, IDEMIP_NDP_IO(g_port[LAN].ndp)->subnet_args.rand);
        }
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(1000u, steps, "a timer runs without an end");
    }
    if (at == 0u)
    {
        EXPECT_GIVEN(subnets()->tick_args, g_now, word, "the tick of ip6_subnets");
    }
    while (phase_step(tick, Tick.flush))
    {
        steps++;
        early = (until != 0u && early < 0) ? (int)ti->unit : early;
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(-1, early, "this unit had work before the wait ended");
    if (at == 0u)
    {
        idle_wake(g_now, (embed_bool)(until == 0u), (embed_bool)(steps != 0u));
    }
    Tick.wait(tick);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, ti->until_ms, "a tick has just run");
    return ti->until_ms;
}

static inline void run_for(embed_u32 run_ms)
{
    const embed_u32 end = g_now + run_ms;
    for (;;)
    {
        deliver_wire();
        embed_u32 next = (g_ticked == g_now) ? 1u : IDEMIP_TIMEOUT_FOREVER;
        for (embed_u8 at = 0u; at < 2u && g_ticked != g_now; at++)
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
        next = (g_wired != 0u) ? 1u : next;
        g_now = (next < end - g_now) ? g_now + next : end;
    }
}

// A long run, with an empty log at each hour of it.
static inline void run_seconds(embed_u32 seconds)
{
    for (embed_u32 left = seconds; left != 0u;)
    {
        const embed_u32 part = (left < 3600u) ? left : 3600u;
        g_logged = 0u;
        run_for(part * 1000u);
        left -= part;
    }
}

// --- what the suite reads ----------------------------------------------------

static inline const embed_u8 *ip_of(const Packet *p)
{
    return p->bytes + IDEMIP_ETH_HDR_LEN;
}

// The last message of a type from a port, or null.
static inline const Packet *last(embed_u8 from, embed_u8 type)
{
    for (unsigned i = g_logged; i != 0u; i--)
    {
        const Packet *const p = &g_log[i - 1u];
        if (p->from == from && idemip_eth_type(p->bytes) == IDEMIP_ETHERTYPE_IPV6 &&
            idemip_ip6_next_hdr(ip_of(p)) == IDEMIP_IP6_NH_ICMPV6 && ip_of(p)[IDEMIP_IPV6_HDR_LEN] == type)
        {
            return p;
        }
    }
    return EMBED_NULL;
}

// The last Router Advertisement on the link of the host, from its Type octet.
static inline const embed_u8 *advert(void)
{
    const Packet *const p = last(LAN, (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT);
    TEST_ASSERT_NOT_NULL_MESSAGE(p, "no Router Advertisement went out");
    return ip_of(p) + IDEMIP_IPV6_HDR_LEN;
}

static inline embed_u16 router_lifetime(void)
{
    return idemip_icmp6_ra_lifetime(advert());
}

// The option of the last advertisement that has a type and a prefix, or null.
static inline const embed_u8 *offer(embed_u8 type, const embed_u8 *prefix)
{
    const embed_u8 *const msg = advert();
    const embed_word len = idemip_ip6_payload_len(msg - IDEMIP_IPV6_HDR_LEN);
    const embed_word off =
        (type == IDEMIP_ICMP6_ND_OPT_PREFIX) ? IDEMIP_ICMP6_ND_OPT_OFF_PREFIX : IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX;
    for (embed_word at = IDEMIP_ICMP6_RA_HDR_LEN; at < len; at += idemip_icmp6_nd_opt_len(msg + at))
    {
        if (msg[at] == type && idemip_bytes_eq(msg + at + off, prefix, 8u))
        {
            return msg + at;
        }
    }
    return EMBED_NULL;
}

static inline embed_u32 valid_of(const embed_u8 *prefix)
{
    const embed_u8 *const option = offer(IDEMIP_ICMP6_ND_OPT_PREFIX, prefix);
    TEST_ASSERT_NOT_NULL_MESSAGE(option, "the prefix is not in the message");
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = option + IDEMIP_ICMP6_ND_OPT_OFF_VALID,
                                 .width = MMGR_ENDIAN_32);
}

// An address of a port in the subnet of @p prefix, or null. An anycast address has no identifier.
static inline const embed_u8 *address(embed_u8 port, const embed_u8 *prefix, embed_bool anycast)
{
    static Addr6 out;
    static const embed_u8 none[8] = {0u};
    NetifIo *const nf = IDEMIP_NETIF_IO(g_node[node_of(port)].netif);
    for (embed_u8 slot = 0u; slot < IDEMIP_IP6_ADDRESSES; slot++)
    {
        nf->addr6_args = (NetifAddr6Args){.index = index_of(port), .slot = slot};
        NetifAddr6.get(g_node[node_of(port)].netif);
        if (nf->status == IDEMIP_OK && nf->addr6_state == IDEMIP_NETIF_ADDR6_PREFERRED &&
            idemip_bytes_eq(nf->addr6, prefix, 8u) && idemip_bytes_eq(nf->addr6 + 8u, none, 8u) == anycast)
        {
            copy_addr(out, nf->addr6);
            return out;
        }
    }
    return EMBED_NULL;
}

// The subnet with the number @p which of a prefix.
static inline const embed_u8 *subnet(const embed_u8 *prefix, embed_u8 which)
{
    static Addr6 out;
    copy_addr(out, prefix);
    out[7] = which;
    return out;
}

static inline embed_u8 news(void)
{
    const embed_u8 seen = subnets()->events;
    subnets()->events = 0u;
    return seen;
}

static inline const Dhcp6Io *client(void)
{
    return IDEMIP_DHCP6_IO(g_node[0].lease.dhcp6);
}

// The router with a delegated prefix, and a host that has its addresses.
static inline void delegated(void)
{
    nodes_up();
    run_for(4000u);
    provider_advertises(65000u);
    run_for(30000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
}

static inline IdemIpStatus host_sends(const embed_u8 *dst, const embed_u8 *src)
{
    static const embed_u8 payload[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[1].output);
    out->now_ms = g_now;
    out->send6_args = (OutputSend6Args){.payload = payload,
                                        .dst = dst,
                                        .src = src,
                                        .payload_len = EMBED_SIZEOF(payload),
                                        .proto = DATA,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(g_node[1].output);
    return out->status;
}

static inline void provider_data(const embed_u8 *dst)
{
    static const embed_u8 payload[8] = {8u, 7u, 6u, 5u, 4u, 3u, 2u, 1u};
    provider_sends(g_far, dst, DATA, payload, EMBED_SIZEOF(payload), 64u);
}

// Packets of DATA that the router sent to the provider.
static inline unsigned went_out(void)
{
    unsigned found = 0u;
    for (unsigned i = 0u; i < g_logged; i++)
    {
        found += (g_log[i].from == WAN && idemip_ip6_next_hdr(ip_of(&g_log[i])) == DATA) ? 1u : 0u;
    }
    return found;
}

// The Destination Unreachable of a code went to a port.
static inline void unreachable(embed_u8 port, embed_u8 code)
{
    const Packet *const p = last(port, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE);
    TEST_ASSERT_NOT_NULL_MESSAGE(p, "no error went back");
    TEST_ASSERT_EQUAL_UINT8(code, ip_of(p)[IDEMIP_IPV6_HDR_LEN + 1u]);
}

#endif // IDEMIP_TEST_EDGE_H
