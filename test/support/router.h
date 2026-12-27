// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A router with two interfaces, for the suite of the forwarding unit and for the one that sends whole frames through
// it. The engine of each ring keeps a copy of every frame that it gets.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_TEST_ROUTER_H
#define IDEMIP_TEST_ROUTER_H

#include "src/arp/arp.h"
#include "src/arp/arp_defines.h"
#include "src/arp/arp_table.h"
#include "src/core/forward.h"
#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/flow6.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_forward.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ip6_forward.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv6.h"
#include "src/mld/mld6.h"
#include "src/nd/nd6.h"
#include "src/netif/dma.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "support/borrows.h"
#include <unity.h>

#define ROUTER_NOW 5000u
// RFC 5737 sec 3 has these networks for documentation. Interface 1 has a gateway, which has the rest of the world.
#define R4_OWN0 0xC0000201u
#define R4_HOST0 0xC0000209u
#define R4_OTHER0 0xC000020Au
#define R4_OWN1 0xC6336401u
#define R4_HOST1 0xC6336409u
#define R4_GATEWAY 0xC63364FEu
#define R4_FAR 0xCB007105u
#define R4_MASK 0xFFFFFF00u
// RFC 3849 has 2001:db8::/32 for documentation.
#define R6(net_, host_) {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, (net_), 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}
#define R6_LL(host_) {0xFEu, 0x80u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, (host_)}

typedef embed_u8 RouterAddr6[IDEMIP_IP6_ADDR_LEN];

static const embed_u8 r_mac[2][IDEMIP_MAC_LEN] = {{0x02u, 0u, 0u, 0u, 0u, 1u}, {0x02u, 0u, 0u, 0u, 0u, 2u}};
static const embed_u8 r_host_mac[2][IDEMIP_MAC_LEN] = {{0x02u, 0u, 0u, 0u, 0u, 9u}, {0x02u, 0u, 0u, 0u, 0u, 0x19u}};
static const embed_u8 r_gateway_mac[IDEMIP_MAC_LEN] = {0x02u, 0u, 0u, 0u, 0u, 0xFEu};
static const embed_u8 r_broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};

typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *loopif;
    embed_u8 *phy;
    embed_u8 *dma[2];
    embed_u8 *output;
    embed_u8 *forward;
    embed_u8 *arp;
    embed_u8 *ip4_addr;
    embed_u8 *ip4_route;
    embed_u8 *ip4_forward;
    embed_u8 *ident4;
    embed_u8 *nd6[2];
    embed_u8 *ip6_forward;
    embed_u8 *select6;
    embed_u8 *flow6;
    embed_u8 *mld6;
    embed_u8 *ident6;
} RouterUnits;

static RouterUnits r;
static embed_u8 r_in[IDEMIP_ETH_FRAME_MAX];

// --- the two engines ---------------------------------------------------------

#define ROUTER_LOG 24u
static embed_u8 r_log[ROUTER_LOG][IDEMIP_ETH_FRAME_MAX];
static embed_word r_log_len[ROUTER_LOG];
static embed_u8 r_log_if[ROUTER_LOG];
static unsigned r_logged;
static unsigned r_room[2];
static unsigned r_claims[2];
static embed_u8 *r_claimed[2];
static embed_word r_rx_len[2];

static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 r_rx0[(embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 r_rx1[(embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 r_tx0[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 r_tx1[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];

static inline embed_u8 *r_rx_base(unsigned port)
{
    return (port == 0u) ? r_rx0 : r_rx1;
}
static inline embed_u8 *r_tx_base(unsigned port)
{
    return (port == 0u) ? r_tx0 : r_tx1;
}
static inline embed_u8 *r_claim(unsigned port, embed_word len)
{
    if (len > IDEMIP_DMA_BUF_STRIDE || r_room[port] == 0u)
    {
        return EMBED_NULL;
    }
    r_room[port]--;
    r_claimed[port] =
        r_tx_base(port) + ((embed_word)(r_claims[port] & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
    r_claims[port]++;
    return r_claimed[port];
}
static inline embed_bool r_commit(unsigned port, embed_word len)
{
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(ROUTER_LOG, r_logged, "the log of the engine is full");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r_log[r_logged], .src = r_claimed[port], .bytes = len);
    r_log_len[r_logged] = len;
    r_log_if[r_logged] = (embed_u8)port;
    r_logged++;
    return EMBED_TRUE;
}
static inline embed_word r_take(unsigned port, const embed_u8 **frame)
{
    const embed_word len = r_rx_len[port];
    *frame = r_rx_base(port);
    r_rx_len[port] = 0u;
    return len;
}
static inline embed_u8 *r_claim0(embed_word len)
{
    return r_claim(0u, len);
}
static inline embed_u8 *r_claim1(embed_word len)
{
    return r_claim(1u, len);
}
static inline embed_bool r_commit0(embed_word len)
{
    return r_commit(0u, len);
}
static inline embed_bool r_commit1(embed_word len)
{
    return r_commit(1u, len);
}
static inline embed_word r_take0(const embed_u8 **frame)
{
    return r_take(0u, frame);
}
static inline embed_word r_take1(const embed_u8 **frame)
{
    return r_take(1u, frame);
}
static inline IdemIpPhyLink r_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static inline const embed_u8 *r_own_mac(void)
{
    return r_mac[0];
}
static inline void r_open(void)
{
    // One frame at most is here, so a pass needs no bound.
}
static inline void r_release(const embed_u8 *frame)
{
    (void)frame;
}
static inline void r_cache(const void *at, embed_word len)
{
    (void)at;
    (void)len;
}
static inline embed_bool r_mdio_read(embed_u8 addr, embed_u8 reg, embed_u16 *out)
{
    (void)addr;
    (void)reg;
    *out = 0u;
    return EMBED_TRUE;
}
static inline embed_bool r_mdio_write(embed_u8 addr, embed_u8 reg, embed_u16 val)
{
    (void)addr;
    (void)reg;
    (void)val;
    return EMBED_TRUE;
}
#define ROUTER_DRIVER(take_, claim_, commit_)                                                                          \
    {                                                                                                                  \
        .link = r_link,                                                                                                \
        .mac = r_own_mac,                                                                                              \
        .rx_claim = (take_),                                                                                           \
        .rx_open = r_open,                                                                                             \
        .rx_release = r_release,                                                                                       \
        .tx_claim = (claim_),                                                                                          \
        .tx_commit = (commit_),                                                                                        \
        .cache_invalidate = r_cache,                                                                                   \
        .cache_clean = r_cache,                                                                                        \
        .mdio_read = r_mdio_read,                                                                                      \
        .mdio_write = r_mdio_write,                                                                                    \
    }
static const IdemIpPhyDriver r_drv[2] = {ROUTER_DRIVER(r_take0, r_claim0, r_commit0),
                                         ROUTER_DRIVER(r_take1, r_claim1, r_commit1)};

// --- the tables --------------------------------------------------------------

static inline embed_u32 r_count(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(r.stats)->ctr_args.id = id;
    Stats.read(r.stats);
    return IDEMIP_STATS_IO(r.stats)->value;
}

static inline void r_bind_netif(embed_u8 index, embed_u16 mtu)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(r.netif);
    nf->bind_args = (NetifBindArgs){.phy = r.phy, .hwaddr = r_mac[index], .mtu = mtu, .index = index};
    Netif.bind(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    nf->if_args = (NetifIfArgs){
        .set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_MULTICAST),
        .index = index};
    Netif.set_flags(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
#if IDEMIP_ENABLE_IPV4
    nf->addr4_args = (NetifAddr4Args){.addr = (index == 0u) ? R4_OWN0 : R4_OWN1,
                                      .netmask = R4_MASK,
                                      .gw = (index == 0u) ? 0u : R4_GATEWAY,
                                      .index = index};
    Netif.set_addr4(r.netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
#endif
#if IDEMIP_ENABLE_IPV6
    static const RouterAddr6 own[2][2] = {{R6_LL(1u), R6(0u, 1u)}, {R6_LL(2u), R6(1u, 1u)}};
    for (unsigned i = 0u; i < 2u; i++)
    {
        nf->addr6_args = (NetifAddr6Args){.addr = own[index][i],
                                          .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                          .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                          .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                                          .index = index};
        NetifAddr6.add(r.netif);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    }
#endif
}

static inline void r_bind_dma(embed_u8 index)
{
    r_room[index] = 100u;
    r_claims[index] = 0u;
    r_rx_len[index] = 0u;
    Dma.clear(r.dma[index]);
    IDEMIP_DMA_IO(r.dma[index])->bind_args =
        (DmaBindArgs){.drv = &r_drv[index], .rx_base = r_rx_base(index), .tx_base = r_tx_base(index)};
    Dma.bind(r.dma[index]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(r.dma[index])->status);
}

#if IDEMIP_ENABLE_IPV4
static inline void r_learn4(embed_u8 netif, embed_u32 addr, const embed_u8 *mac)
{
    IDEMIP_ARP_IO(r.arp)->now_ms = ROUTER_NOW;
    IDEMIP_ARP_IO(r.arp)->add_args =
        (ArpAddArgs){.spa = addr, .sha = mac, .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4, .netif = netif};
    ArpTable.add(r.arp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(r.arp)->status);
}

static inline void r_route4(embed_u32 dst, embed_u32 mask, embed_u32 gw, embed_u8 netif, embed_u8 tos)
{
    IDEMIP_IP4_ROUTE_IO(r.ip4_route)->add_args =
        (Ip4RouteAddArgs){.dst = dst,
                          .netmask = mask,
                          .gw = gw,
                          .netif = netif,
                          .tos = tos,
                          .flags = (gw != 0u) ? (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY : 0u};
    Ip4Route.add(r.ip4_route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_ROUTE_IO(r.ip4_route)->status);
}

// A datagram of UDP in r_in, with @p options octets of options that the caller then writes. Returns the datagram.
static inline embed_u8 *r_datagram4(embed_u32 src, embed_u32 dst, embed_word options, embed_word len)
{
    embed_u8 *const ip = r_in + IDEMIP_ETH_HDR_LEN;
    const embed_word hdr_len = IDEMIP_IPV4_HDR_LEN + options;
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(hdr_len + len),
                                    .id = 0x1234u,
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_UDP,
                                    .src = src,
                                    .dst = dst};
    idemip_ip4_build(ip, &fields);
    idemip_ip4_set_ver_ihl(ip, (embed_u8)(hdr_len >> IDEMIP_IP4_IHL_SHIFT));
    for (embed_word i = 0u; i < options; i++)
    {
        ip[IDEMIP_IPV4_HDR_LEN + i] = 1u; // No Operation
    }
    for (embed_word i = 0u; i < len; i++)
    {
        ip[hdr_len + i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    idemip_ip4_recksum(ip);
    return ip;
}
#endif

#if IDEMIP_ENABLE_IPV6
static const RouterAddr6 r6_own[2] = {R6(0u, 1u), R6(1u, 1u)};
static const RouterAddr6 r6_own_ll[2] = {R6_LL(1u), R6_LL(2u)};
static const RouterAddr6 r6_host[2] = {R6(0u, 9u), R6(1u, 9u)};
static const RouterAddr6 r6_other = R6(0u, 0x0Au);
static const RouterAddr6 r6_far = R6(0x77u, 9u);
static const RouterAddr6 r6_next = R6_LL(0xA1u);

static inline Nd6Io *r_nd6(embed_u8 netif)
{
    IDEMIP_ND6_IO(r.nd6[netif])->tick_args.now_ms = ROUTER_NOW;
    return IDEMIP_ND6_IO(r.nd6[netif]);
}

static inline void r_learn6(embed_u8 netif, const embed_u8 *addr, const embed_u8 *mac)
{
    r_nd6(netif)->neighbor_args = (Nd6NeighborArgs){
        .addr = addr, .lladdr = mac, .state = IDEMIP_ND6_REACHABLE, .solicited = EMBED_TRUE, .override = EMBED_TRUE};
    Nd6Cache.neighbor_set(r.nd6[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, r_nd6(netif)->status);
}

static inline void r_router6(embed_u8 netif, const embed_u8 *addr)
{
    r_nd6(netif)->router_args = (Nd6RouterArgs){.addr = addr, .lladdr = r_gateway_mac, .lifetime_s = 1800u};
    Nd6.router_set(r.nd6[netif]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, r_nd6(netif)->status);
}

static inline embed_u8 *r_packet6(const embed_u8 *src, const embed_u8 *dst, embed_word len)
{
    embed_u8 *const ip = r_in + IDEMIP_ETH_HDR_LEN;
    const IdemIpIp6BuildArgs fields = {
        .src = src, .dst = dst, .payload_len = (embed_u16)len, .next_hdr = IDEMIP_IP6_NH_UDP, .hop_limit = 64u};
    idemip_ip6_build(ip, &fields);
    for (embed_word i = 0u; i < len; i++)
    {
        ip[IDEMIP_IPV6_HDR_LEN + i] = (embed_u8)((i * 7u) + (i >> 8));
    }
    return ip;
}
#endif

// --- the router --------------------------------------------------------------

static inline void r_borrow(void)
{
    idemip_test_borrow(&r.stats, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&r.netif, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&r.loopif, IDEMIP_LOOPIF_BORROW, idemip_owner_loopif);
    idemip_test_borrow(&r.phy, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&r.dma[0], IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&r.dma[1], IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&r.output, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&r.forward, IDEMIP_FORWARD_BORROW, idemip_owner_forward);
#if IDEMIP_ENABLE_IPV4
    idemip_test_borrow(&r.arp, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&r.ip4_addr, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&r.ip4_route, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&r.ip4_forward, IDEMIP_IP4_FORWARD_BORROW, idemip_owner_ip4_forward);
    ArpTable.clear(r.arp);
    Ip4Addr.clear(r.ip4_addr);
    Ip4Route.clear(r.ip4_route);
    Ip4Forward.clear(r.ip4_forward);
#endif
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&r.nd6[0], IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&r.nd6[1], IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&r.ip6_forward, IDEMIP_IP6_FORWARD_BORROW, idemip_owner_ip6_forward);
    idemip_test_borrow(&r.select6, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&r.flow6, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&r.mld6, IDEMIP_MLD6_BORROW, idemip_owner_mld6);
    Ip6Forward.clear(r.ip6_forward);
    Ip6Select.clear(r.select6);
    Mld6.clear(r.mld6);
#endif
}

static inline void r_send_path_up(void)
{
    static const embed_u8 key[64] = {1u, 2u, 3u};
    Output.clear(r.output);
    OutputIo *const out = IDEMIP_OUTPUT_IO(r.output);
    out->bind_args = (OutputBindArgs){.stats = r.stats, .netif = r.netif, .loopif = r.loopif};
#if IDEMIP_ENABLE_IPV4
    out->bind_args.arp = r.arp;
    out->bind_args.ip4_addr = r.ip4_addr;
    out->bind_args.ip4_route = r.ip4_route;
#if IDEMIP_ENABLE_IP4_IDENT
    idemip_test_borrow(&r.ident4, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(r.ident4)->key = key;
    Ip4Ident.clear(r.ident4);
    out->bind_args.ip4_ident = r.ident4;
#endif
#endif
#if IDEMIP_ENABLE_IPV6
    Flow6.clear(r.flow6);
    IDEMIP_FLOW6_IO(r.flow6)->seed_args.key = key;
    Flow6.seed(r.flow6);
    out->bind_args.ip6_select = r.select6;
    out->bind_args.flow6 = r.flow6;
    out->bind_args.mld6 = r.mld6;
#if IDEMIP_ENABLE_IP6_IDENT
    idemip_test_borrow(&r.ident6, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
    Ip6Ident.clear(r.ident6);
    IDEMIP_IP6_IDENT_IO(r.ident6)->key = key;
    Ip6Ident.seed(r.ident6);
    out->bind_args.ip6_ident = r.ident6;
#endif
#endif
    Output.bind(r.output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    (void)key;
}

static inline void r_bind_forward(void)
{
    ForwardIo *const io = IDEMIP_FORWARD_IO(r.forward);
    io->bind_args = (ForwardBindArgs){.stats = r.stats, .netif = r.netif, .output = r.output};
#if IDEMIP_ENABLE_IPV4
    io->bind_args.ip4_addr = r.ip4_addr;
    io->bind_args.ip4_route = r.ip4_route;
    io->bind_args.ip4_forward = r.ip4_forward;
#endif
#if IDEMIP_ENABLE_IPV6
    io->bind_args.ip6_forward = r.ip6_forward;
#endif
    Forward.bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

static inline void r_bind_forward_if(embed_u8 index)
{
    ForwardIo *const io = IDEMIP_FORWARD_IO(r.forward);
    io->if_args = (ForwardIfArgs){.index = index};
#if IDEMIP_ENABLE_IPV6
    io->if_args.nd6 = r.nd6[index];
#endif
    Forward.if_bind(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

// The router, with the hosts and the next routers of each link in its caches.
static inline void router_up(void)
{
    r_logged = 0u;
    r_borrow();
    Stats.clear(r.stats);
    Netif.clear(r.netif);
    Loopif.clear(r.loopif);
    r_send_path_up();
    Forward.clear(r.forward);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_FORWARD_IO(r.forward)->status);
    r_bind_forward();
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        r_bind_dma(i);
        r_bind_netif(i, 1500u);
        OutputIo *const out = IDEMIP_OUTPUT_IO(r.output);
        out->now_ms = ROUTER_NOW;
        out->if_args = (OutputIfArgs){.dma = r.dma[i], .index = i};
#if IDEMIP_ENABLE_IPV6
        Nd6.clear(r.nd6[i]);
        r_nd6(i)->prefix_args = (Nd6PrefixArgs){
            .prefix = r6_own[i], .lifetime_s = IDEMIP_ND6_LIFETIME_INFINITE, .prefix_len = 64u, .on_link = EMBED_TRUE};
        Nd6.prefix_set(r.nd6[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, r_nd6(i)->status);
        r_learn6(i, r6_host[i], r_host_mac[i]);
        out->if_args.nd6 = r.nd6[i];
#endif
        Output.if_bind(r.output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        r_bind_forward_if(i);
#if IDEMIP_ENABLE_IPV4
        r_learn4(i, (i == 0u) ? R4_HOST0 : R4_HOST1, r_host_mac[i]);
#endif
    }
#if IDEMIP_ENABLE_IPV4
    r_learn4(1u, R4_GATEWAY, r_gateway_mac);
#endif
#if IDEMIP_ENABLE_IPV6
    r_router6(1u, r6_next);
#endif
}

// The datagram of a logged frame, after a check of the addresses of the link.
static inline const embed_u8 *r_sent(unsigned index, embed_u8 netif, const embed_u8 *mac)
{
    TEST_ASSERT_GREATER_THAN_UINT_MESSAGE(index, r_logged, "no such frame went out");
    TEST_ASSERT_EQUAL_UINT8(netif, r_log_if[index]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac, r_log[index], IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(r_mac[netif], r_log[index] + IDEMIP_MAC_LEN, IDEMIP_MAC_LEN);
    return r_log[index] + IDEMIP_ETH_HDR_LEN;
}

#endif // IDEMIP_TEST_ROUTER_H
