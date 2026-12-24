// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file output.c
 * @brief The send path of IPv4, over the borrows that the caller bound.
 *
 * A row is one datagram, and its state is one of three: free, in wait for a hardware address, or on its way into a
 * ring. One function, @c out_go, takes a row through them. A frame that is built belongs to its interface and no longer
 * to its row, so a driver that refuses the frame holds up that interface alone.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/output.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT

#include "src/arp/arp.h"
#include "src/arp/arp_table.h"
#include "src/core/stats.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/vlan.h"
#include "src/igmp/igmp.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_forward_options.h"
#include "src/ip/ip4_frag.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_route.h"
#include "src/netif/dma.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/pmtu/pmtu4.h"

#include "src/arp/arp_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/vlan_defines.h"
#include "src/ip/ipv4_defines.h"

EMBED_BEGIN_DECLS

typedef struct
{
    OutputBindArgs units;
    uint32_t next_order; // the order that the next datagram gets
    uint32_t ready;
#if !IDEMIP_ENABLE_IP4_IDENT
    uint16_t ident;
#endif
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    uint16_t probes; // the Sequence Number of the next probe
#endif
} OutputCtx;

IDEMIP_ASSERT_REGION(IDEMIP_OUTPUT_OFF_CTX, sizeof(OutputCtx), IDEMIP_OUTPUT_OFF_END, "output's context");

// The mark clear leaves.
#define OUTPUT_READY 0x4F555450u

// One interface. held_len is the length of a built frame that the driver has not taken, and 0 where there is none.
typedef union {
    struct
    {
        uint8_t *dma;
        uint16_t vid;
        uint16_t held_len;
        uint8_t held_index;
        embed_bool tagged;
    } f;
    uint8_t pad[1u << IDEMIP_OUTPUT_IF_ENTRY_SHIFT];
} OutIfRow;

EMBED_STATIC_ASSERT(sizeof(OutIfRow) == (1u << IDEMIP_OUTPUT_IF_ENTRY_SHIFT),
                    "an OutIfRow is not 1 << IDEMIP_OUTPUT_IF_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

EMBED_ENUM_BYTE(OutState,
                OUT_STATE_FREE = 0, // no datagram
                OUT_STATE_RESOLVE,  // it waits for the hardware address of its next hop
                OUT_STATE_SEND,     // its frames go into the ring
);

EMBED_ENUM_BYTE(OutCast,
                OUT_CAST_UNICAST = 0, // one host of a link
                OUT_CAST_GROUP,       // RFC 1112 sec 4
                OUT_CAST_BROADCAST,   // RFC 1122 sec 3.2.1.3 (c), (d) and (e)
                OUT_CAST_HOST,        // this host itself
);

// One datagram. Its octets are in the data region and its fragments in an Ip4Frag borrow, both at the index of the row.
typedef union {
    struct
    {
        uint32_t next_hop;
        uint32_t since_ms;
        uint32_t order;
        uint8_t mac[IDEMIP_MAC_LEN];
        uint8_t netif;
        uint8_t copy; // the interface whose group this host is in and has a copy for, or IDEMIP_OUTPUT_NETIF_ANY
        OutState state;
        OutCast cast;
    } f;
    uint8_t pad[1u << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT];
} OutRow;

EMBED_STATIC_ASSERT(sizeof(OutRow) == (1u << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT),
                    "an OutRow is not 1 << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

EMBED_STATIC_ASSERT(IDEMIP_OUTPUT_OFF_CTX + sizeof(OutputCtx) <= IDEMIP_OUTPUT_CTX_BYTES,
                    "IDEMIP_OUTPUT_CTX_BYTES is short of the operand block and the context - raise it in "
                    "idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_OUTPUT_OFF_END <= IDEMIP_OUTPUT_BORROW,
                    "IDEMIP_OUTPUT_BORROW is short of the borrow map - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT < IDEMIP_OUTPUT_NETIF_ANY, "IDEMIP_OUTPUT_NETIF_ANY names no interface");

// The regions, at their offsets in the caller's borrow.
#define OUT_IO(w) IDEMIP_OUTPUT_IO(w)
#define OUT_CTX(w) ((OutputCtx *)(void *)((w) + IDEMIP_OUTPUT_OFF_CTX))
#define OUT_IF_AT(w, i)                                                                                                \
    ((OutIfRow *)(void *)((w) + IDEMIP_OUTPUT_OFF_IF + ((size_t)(i) << IDEMIP_OUTPUT_IF_ENTRY_SHIFT)))
#define OUT_ROW_AT(w, i)                                                                                               \
    ((OutRow *)(void *)((w) + IDEMIP_OUTPUT_OFF_ROW + ((size_t)(i) << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT)))
#define OUT_FRAG_AT(w, i) ((w) + IDEMIP_OUTPUT_OFF_FRAG + ((size_t)(i) * IDEMIP_IP4_FRAG_BORROW))
// The Ethernet header starts two octets in, so the datagram behind it is on a 4-octet boundary.
#define OUT_FRAME_AT(w, i) ((w) + IDEMIP_OUTPUT_OFF_DATA + ((size_t)(i) * IDEMIP_OUTPUT_ROOM) + 2u)
#define OUT_DGRAM_AT(w, i) (OUT_FRAME_AT((w), (i)) + IDEMIP_ETH_HDR_LEN)

#define OUT_ROW_NONE 0xFFu
#define OUT_OPTIONS_MAX 40u
// RFC 3927 sec 2.1: 169.254/16, and sec 2.6.2 has 169.254.255.255 as its broadcast address.
#define OUT_LINK_LOCAL 0xA9FE0000u
#define OUT_LINK_LOCAL_MASK 0xFFFF0000u
#define OUT_LINK_LOCAL_BROADCAST 0xA9FEFFFFu
#define OUT_LOOPBACK 0x7F000000u
#define OUT_LOOPBACK_MASK 0xFF000000u
#define OUT_TIMESTAMP_OTHER_CLOCK 0x80000000u

static const uint8_t g_out_broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
static const uint8_t g_out_no_mac[IDEMIP_MAC_LEN] = {0u};

// What the first two steps of the path decide.
typedef struct
{
    uint32_t src;
    uint32_t next_hop;
    uint32_t probe; // the gateway that RFC 1122 sec 3.3.1.4 has a probe for, or 0
    uint16_t mtu;
    uint8_t probe_netif;
    uint8_t netif;
    OutCast cast;
    embed_bool routed; // a row of the table has it
} OutPath;

static embed_bool out_ready(uint8_t *work)
{
    return (embed_bool)(OUT_CTX(work)->ready == OUTPUT_READY);
}

static void out_reset(OutputIo *io)
{
    io->status = IDEMIP_ERR;
    io->error = IDEMIP_OUTPUT_ERR_ARGS;
    io->src = 0u;
    io->next_hop = 0u;
    io->mtu = 0u;
    io->frames = 0u;
    io->netif = IDEMIP_OUTPUT_NETIF_ANY;
}

static void out_count(uint8_t *work, IdemIpStatsCounter id, uint32_t value)
{
    uint8_t *const stats = OUT_CTX(work)->units.stats;
    if (stats == NULL)
    {
        return;
    }
    IDEMIP_STATS_IO(stats)->ctr_args = (StatsCtrArgs){.id = id, .value = value};
    Stats.bump(stats);
}

static void out_if_count(uint8_t *work, uint8_t netif, IdemIpStatsIfCounter id, uint32_t value)
{
    uint8_t *const stats = OUT_CTX(work)->units.stats;
    if (stats == NULL)
    {
        return;
    }
    IDEMIP_STATS_IO(stats)->if_args = (StatsIfArgs){.netif = netif, .id = id, .value = value};
    Stats.if_bump(stats);
}

// --- the interfaces ----------------------------------------------------------

static const NetifIo *out_netif(uint8_t *work, uint8_t index)
{
    uint8_t *const netif = OUT_CTX(work)->units.netif;
    IDEMIP_NETIF_IO(netif)->if_args.index = index;
    Netif.get(netif);
    return IDEMIP_NETIF_IO(netif);
}

static embed_bool out_usable(const NetifIo *nf)
{
    const uint16_t both = (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    return (embed_bool)(nf->status == IDEMIP_OK && (nf->flags & both) == both);
}

// The interface that has the address, or IDEMIP_OUTPUT_NETIF_ANY.
static uint8_t out_owner(uint8_t *work, uint32_t addr)
{
    uint8_t *const netif = OUT_CTX(work)->units.netif;
    IDEMIP_NETIF_IO(netif)->route_args.dst = addr;
    Netif.find4(netif);
    return (IDEMIP_NETIF_IO(netif)->status == IDEMIP_OK) ? IDEMIP_NETIF_IO(netif)->index
                                                         : (uint8_t)IDEMIP_OUTPUT_NETIF_ANY;
}

static embed_bool out_link_local(uint32_t addr)
{
    return (embed_bool)((addr & OUT_LINK_LOCAL_MASK) == OUT_LINK_LOCAL);
}

static size_t out_link_header(uint8_t *work, uint8_t netif)
{
    return OUT_IF_AT(work, netif)->f.tagged ? (size_t)IDEMIP_VLAN_OFF_PAYLOAD : (size_t)IDEMIP_ETH_HDR_LEN;
}

// --- step 1 and step 2, the next hop and the source --------------------------

// What one pass over the interfaces finds for a destination.
typedef struct
{
    uint32_t mask;       // the address mask of connected
    uint8_t connected;   // the interface on the network of the destination
    uint8_t first;       // the one for a datagram that needs no network: a group, or the limited broadcast
    uint8_t gated;       // the one with a gateway of its own, or with nothing but the link to send on
    embed_bool directed; // the destination is the broadcast address of connected
} OutScan;

// RFC 1122 sec 3.3.1.1: the destination is on a connected network where it agrees with the address of the interface in
// each bit of the mask. The longest mask decides between two, and the interface of the source between two that are
// equal.
static void out_scan(uint8_t *work, const OutputPath4Args *ask, uint8_t home, OutScan *scan)
{
    uint8_t *const ip4_addr = OUT_CTX(work)->units.ip4_addr;
    *scan = (OutScan){.connected = (uint8_t)IDEMIP_OUTPUT_NETIF_ANY,
                      .first = (uint8_t)IDEMIP_OUTPUT_NETIF_ANY,
                      .gated = (uint8_t)IDEMIP_OUTPUT_NETIF_ANY};
    for (uint8_t i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const NetifIo *const nf = out_netif(work, i);
        if ((ask->netif != IDEMIP_OUTPUT_NETIF_ANY && ask->netif != i) || !out_usable(nf))
        {
            continue;
        }
        const embed_bool at_home = (embed_bool)(i == home);
        if (scan->first == IDEMIP_OUTPUT_NETIF_ANY || at_home)
        {
            scan->first = i;
        }
        if (nf->addr == 0u)
        {
            continue;
        }
        // RFC 3927 sec 2.6.2 has a host with a link-local address alone ask the link for each destination.
        if ((nf->gw != 0u || out_link_local(nf->addr)) && (scan->gated == IDEMIP_OUTPUT_NETIF_ANY || at_home))
        {
            scan->gated = i;
        }
        Ip4AddrIo *const match = IDEMIP_IP4_ADDR_IO(ip4_addr);
        match->match_args = (Ip4AddrMatchArgs){.addr = ask->dst, .net = nf->addr, .mask = nf->mask};
        Ip4Addr.match(ip4_addr);
        if (match->on_subnet && (scan->connected == IDEMIP_OUTPUT_NETIF_ANY || nf->mask > scan->mask ||
                                 (nf->mask == scan->mask && at_home)))
        {
            scan->connected = i;
            scan->mask = nf->mask;
            scan->directed = match->is_broadcast;
        }
    }
}

// The routing table, with the state of each interface and its default gateway in it. The gateway is a row behind each
// other one, so a Redirect, a path MTU and the detection of a dead gateway hold for it too.
static Ip4RouteIo *out_table(uint8_t *work)
{
    uint8_t *const table = OUT_CTX(work)->units.ip4_route;
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(table);
    route->now_ms = OUT_IO(work)->now_ms;
    for (uint8_t i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const NetifIo *const nf = out_netif(work, i);
        const embed_bool up = out_usable(nf);
        route->link_args = (Ip4RouteLinkArgs){.netif = i, .up = up};
        Ip4Route.set_link(table);
        if (up)
        {
            route->gateway_args = (Ip4RouteGatewayArgs){.gw = (nf->addr != 0u) ? nf->gw : 0u, .netif = i};
            Ip4Route.set_gateway(table);
        }
    }
    return route;
}

// RFC 1122 sec 3.3.1.2: the gateway of a destination, with the path MTU of RFC 1191. sec 3.3.4.2 has the source address
// in the choice, which home is the interface of.
static void out_gateway(uint8_t *work, const OutputPath4Args *ask, uint8_t home, const OutScan *scan, OutPath *path)
{
    uint8_t *const table = OUT_CTX(work)->units.ip4_route;
    if (table != NULL)
    {
        Ip4RouteIo *const route = out_table(work);
        route->lookup_args = (Ip4RouteLookupArgs){.dst = ask->dst, .tos = ask->tos, .netif = home};
        if (home != IDEMIP_OUTPUT_NETIF_ANY)
        {
            route->lookup_args.scope = IDEMIP_IP4_ROUTE_SCOPE_PREFER;
        }
        if (ask->netif != IDEMIP_OUTPUT_NETIF_ANY)
        {
            route->lookup_args.netif = ask->netif;
            route->lookup_args.scope = IDEMIP_IP4_ROUTE_SCOPE_ONLY;
        }
        Ip4Route.lookup(table);
        if (route->status == IDEMIP_OK && route->netif < IDEMIP_NETIF_COUNT)
        {
            path->netif = route->netif;
            path->next_hop = route->next_hop;
            path->mtu = route->pmtu;
            path->probe = route->probe;
            path->probe_netif = route->probe_netif;
            path->routed = EMBED_TRUE;
            return;
        }
    }
    path->netif = scan->gated;
    path->next_hop = 0u;
}

// The interface and the next hop of a destination that is not this host.
static void out_link_path(uint8_t *work, const OutputPath4Args *ask, uint8_t home, OutPath *path)
{
    OutScan scan;
    out_scan(work, ask, home, &scan);
    path->next_hop = ask->dst;
    if (path->cast != OUT_CAST_UNICAST)
    {
        path->netif = scan.first;
        return;
    }
    if (scan.connected != IDEMIP_OUTPUT_NETIF_ANY)
    {
        path->netif = scan.connected;
        path->cast = scan.directed ? OUT_CAST_BROADCAST : OUT_CAST_UNICAST;
        return;
    }
    // RFC 3927 sec 2.6.2: "The host MUST NOT send a packet with an IPv4 Link-Local destination address to any router
    // for forwarding." A link-local source is one of one link, so its datagram stays there too.
    if (out_link_local(ask->dst) || out_link_local(ask->src))
    {
        path->netif = scan.first;
        return;
    }
    out_gateway(work, ask, home, &scan, path);
}

// The path of one destination. unnumbered is a datagram that can go to a group before the interface has an address.
static IdemIpOutputError out_path(uint8_t *work, const OutputPath4Args *ask, embed_bool unnumbered, OutPath *path)
{
    const OutputBindArgs *const units = &OUT_CTX(work)->units;
    Ip4AddrIo *const kind = IDEMIP_IP4_ADDR_IO(units->ip4_addr);
    *path = (OutPath){.src = ask->src, .next_hop = ask->dst, .netif = (uint8_t)IDEMIP_OUTPUT_NETIF_ANY};
    kind->classify_args.addr = ask->dst;
    Ip4Addr.classify(units->ip4_addr);
    if (kind->type == IDEMIP_IP4_TYPE_UNSPECIFIED || kind->type == IDEMIP_IP4_TYPE_THIS_NETWORK ||
        kind->type == IDEMIP_IP4_TYPE_RESERVED)
    {
        return IDEMIP_OUTPUT_ERR_DESTINATION;
    }
    const uint8_t home = (ask->src == 0u) ? (uint8_t)IDEMIP_OUTPUT_NETIF_ANY : out_owner(work, ask->src);
    const embed_bool foreign = (embed_bool)(ask->src != 0u && home == IDEMIP_OUTPUT_NETIF_ANY);
    if (kind->type == IDEMIP_IP4_TYPE_LOOPBACK || out_owner(work, ask->dst) != IDEMIP_OUTPUT_NETIF_ANY)
    {
        path->cast = OUT_CAST_HOST;
        path->src = (ask->src == 0u) ? ask->dst : ask->src;
        if (units->loopif == NULL)
        {
            return IDEMIP_OUTPUT_ERR_NO_ROUTE;
        }
        Loopif.owns4(units->loopif);
        path->mtu = IDEMIP_LOOPIF_IO(units->loopif)->mtu;
        if (path->mtu == 0u)
        {
            return IDEMIP_OUTPUT_ERR_NO_ROUTE;
        }
        // RFC 1122 sec 3.2.1.3 (g) keeps a loopback address inside a host, and this datagram stays there.
        return (foreign && (ask->src & OUT_LOOPBACK_MASK) != OUT_LOOPBACK) ? IDEMIP_OUTPUT_ERR_SOURCE
                                                                           : IDEMIP_OUTPUT_ERR_NONE;
    }
    // RFC 1122 sec 3.2.1.3: "When a host sends any datagram, the IP source address MUST be one of its own IP addresses
    // (but not a broadcast or multicast address)."
    if (foreign)
    {
        return IDEMIP_OUTPUT_ERR_SOURCE;
    }
    if (kind->type == IDEMIP_IP4_TYPE_MULTICAST)
    {
        path->cast = OUT_CAST_GROUP;
    }
    else if (kind->type == IDEMIP_IP4_TYPE_BROADCAST || ask->dst == OUT_LINK_LOCAL_BROADCAST)
    {
        path->cast = OUT_CAST_BROADCAST;
    }
    else
    {
        path->cast = OUT_CAST_UNICAST;
    }
    out_link_path(work, ask, home, path);
    if (path->netif == IDEMIP_OUTPUT_NETIF_ANY)
    {
        return IDEMIP_OUTPUT_ERR_NO_ROUTE;
    }

    const NetifIo *const nf = out_netif(work, path->netif);
    if (path->src == 0u)
    {
        path->src = nf->addr;
    }
    // RFC 1122 sec 3.2.1.3 (a) has { 0, 0 } for a host that learns its address, and RFC 9776 sec 4.2.14 for a Report.
    if (path->src == 0u && kind->type != IDEMIP_IP4_TYPE_BROADCAST && !(unnumbered && path->cast == OUT_CAST_GROUP))
    {
        return IDEMIP_OUTPUT_ERR_SOURCE;
    }
    if (path->next_hop == 0u)
    {
        path->next_hop = nf->gw;
    }
    // RFC 3927 sec 2.6.2 has the same rule for a source: the sender asks the link for the destination itself.
    if (out_link_local(path->src))
    {
        path->next_hop = ask->dst;
        path->probe = 0u;
    }
    // A buffer of the ring has the header of the link too, and the tag of IEEE 802.1Q takes four octets of it.
    // Explicit cast narrows the room of a buffer, which IDEMIP_DMA_FRAME_MAX bounds under 65536
    const uint16_t room = (uint16_t)(IDEMIP_DMA_FRAME_MAX - out_link_header(work, path->netif));
    const uint16_t link_mtu = (nf->mtu < room) ? nf->mtu : room;
    if (path->mtu == 0u || path->mtu > link_mtu)
    {
        path->mtu = link_mtu;
    }
    return IDEMIP_OUTPUT_ERR_NONE;
}

static void out_report_path(OutputIo *io, const OutPath *path)
{
    io->src = path->src;
    io->next_hop = path->next_hop;
    io->mtu = path->mtu;
    io->netif = path->netif;
}

// The advice of another layer on a gateway, RFC 1122 sec 3.3.1.4. BUSY where no row goes through that address.
static IdemIpStatus out_advise(uint8_t *work, uint32_t gw, uint8_t netif, IdemIpIp4Advice advice)
{
    uint8_t *const table = OUT_CTX(work)->units.ip4_route;
    if (table == NULL)
    {
        return IDEMIP_ERR;
    }
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(table);
    route->now_ms = OUT_IO(work)->now_ms;
    route->advise_args = (Ip4RouteAdviseArgs){.gw = gw, .netif = netif, .advice = advice};
    Ip4Route.advise(table);
    return route->status;
}

// --- the frames of one interface ---------------------------------------------

// The built frame of an interface, to its driver. True where the interface has no frame after it.
static embed_bool out_flush(uint8_t *work, uint8_t netif)
{
    OutIfRow *const row = OUT_IF_AT(work, netif);
    if (row->f.held_len == 0u)
    {
        return EMBED_TRUE;
    }
    DmaIo *const dma = IDEMIP_DMA_IO(row->f.dma);
    dma->desc_args = (DmaDescArgs){.len = row->f.held_len, .index = row->f.held_index};
    Dma.tx_post(row->f.dma);
    if (dma->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    if (dma->status == IDEMIP_OK)
    {
        OUT_IO(work)->frames++;
        out_if_count(work, netif, IDEMIP_STAT_IF_OUT_OCTETS, (uint32_t)row->f.held_len + IDEMIP_ETH_FCS_LEN);
    }
    else
    {
        // The ring does not know the buffer, as after a clear of the ring, so the frame is lost.
        out_if_count(work, netif, IDEMIP_STAT_IF_OUT_ERRORS, 1u);
    }
    row->f.held_len = 0u;
    return EMBED_TRUE;
}

// The next buffer of the ring. BUSY where the driver has none, or has not taken the frame before it.
static IdemIpStatus out_claim(uint8_t *work, uint8_t netif)
{
    uint8_t *const dma = OUT_IF_AT(work, netif)->f.dma;
    if (!out_flush(work, netif))
    {
        return IDEMIP_BUSY;
    }
    Dma.tx_reap(dma);
    Dma.tx_take(dma);
    return IDEMIP_DMA_IO(dma)->status;
}

// The header of the link before the len octets that are in the claimed buffer, the pad behind them, and the post.
static void out_emit(uint8_t *work, uint8_t netif, const uint8_t *mac, uint16_t type, size_t len, OutCast cast)
{
    OutIfRow *const row = OUT_IF_AT(work, netif);
    const DmaIo *const dma = IDEMIP_DMA_IO(row->f.dma);
    uint8_t *const frame = dma->buf;
    idemip_eth_build(frame, mac, out_netif(work, netif)->hwaddr, type);
    if (row->f.tagged)
    {
        uint8_t *const vlan = OUT_CTX(work)->units.vlan;
        IDEMIP_VLAN_IO(vlan)->build_args = (VlanBuildArgs){.frame = frame, .type = type};
        IDEMIP_VLAN_IO(vlan)->tag_args = (VlanTagArgs){.vid = row->f.vid};
        Vlan.build(vlan);
    }
    // The pad of RFC 894 counts each octet behind the Ethernet header, the tag among them.
    const size_t behind = out_link_header(work, netif) - IDEMIP_ETH_HDR_LEN + len;
    // Explicit cast narrows the frame, which IDEMIP_DMA_FRAME_MAX bounds under 65536
    row->f.held_len = (uint16_t)(IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, behind));
    row->f.held_index = dma->index;
    static const IdemIpStatsIfCounter by_cast[] = {[OUT_CAST_UNICAST] = IDEMIP_STAT_IF_OUT_UCAST_PKTS,
                                                   [OUT_CAST_GROUP] = IDEMIP_STAT_IF_OUT_MULTICAST_PKTS,
                                                   [OUT_CAST_BROADCAST] = IDEMIP_STAT_IF_OUT_BROADCAST_PKTS};
    out_if_count(work, netif, by_cast[cast], 1u);
    (void)out_flush(work, netif);
}

// --- the rows ----------------------------------------------------------------

// How many datagrams came in since this one, itself among them. The order wraps, and the difference does not.
static uint32_t out_age(uint8_t *work, uint8_t index)
{
    return OUT_CTX(work)->next_order - OUT_ROW_AT(work, index)->f.order;
}

static void out_discard(uint8_t *work, uint8_t index)
{
    out_count(work, IDEMIP_STAT_IP4_OUT_DISCARDS, 1u);
    OUT_ROW_AT(work, index)->f.state = OUT_STATE_FREE;
}

// RFC 4293 sec 5 counts each datagram, and each fragment, that goes to a lower layer.
static void out_count_datagram(uint8_t *work, uint32_t len, OutCast cast)
{
    out_count(work, IDEMIP_STAT_IP4_OUT_TRANSMITS, 1u);
    out_count(work, IDEMIP_STAT_IP4_OUT_OCTETS, len);
    if (cast == OUT_CAST_GROUP)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_MCAST_PKTS, 1u);
        out_count(work, IDEMIP_STAT_IP4_OUT_MCAST_OCTETS, len);
    }
    if (cast == OUT_CAST_BROADCAST)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_BCAST_PKTS, 1u);
    }
}

// An older datagram on the same interface waits for the ring, so this one is not next.
static embed_bool out_behind(uint8_t *work, uint8_t index)
{
    const OutRow *const row = OUT_ROW_AT(work, index);
    for (uint8_t i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        const OutRow *const other = OUT_ROW_AT(work, i);
        if (other->f.state == OUT_STATE_SEND && other->f.netif == row->f.netif &&
            out_age(work, i) > out_age(work, index))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The loopback interface has no place for the row, now or later. A copy is no discard, because the link sent the
// datagram.
static void out_end_host(uint8_t *work, uint8_t index, embed_bool copy)
{
    if (copy)
    {
        OUT_ROW_AT(work, index)->f.state = OUT_STATE_FREE;
        return;
    }
    out_discard(work, index);
}

// A datagram to this host, into a region of the loopback interface. True where the row ended.
static embed_bool out_go_host(uint8_t *work, uint8_t index)
{
    uint8_t *const loopif = OUT_CTX(work)->units.loopif;
    uint8_t *const frame = OUT_FRAME_AT(work, index);
    const uint16_t len = idemip_ip4_total_len(OUT_DGRAM_AT(work, index));
    const uint8_t on = OUT_ROW_AT(work, index)->f.copy;
    const embed_bool copy = (embed_bool)(on != IDEMIP_OUTPUT_NETIF_ANY);
    if (loopif == NULL)
    {
        out_end_host(work, index, copy);
        return EMBED_TRUE;
    }
    idemip_eth_build(frame, copy ? OUT_ROW_AT(work, index)->f.mac : g_out_no_mac,
                     copy ? out_netif(work, on)->hwaddr : g_out_no_mac, (uint16_t)IDEMIP_ETHERTYPE_IPV4);
    IDEMIP_LOOPIF_IO(loopif)->output_args =
        (LoopifOutputArgs){.frame = frame, .len = (size_t)IDEMIP_ETH_HDR_LEN + len, .netif = on, .copy = copy};
    Loopif.output(loopif);
    if (IDEMIP_LOOPIF_IO(loopif)->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    if (IDEMIP_LOOPIF_IO(loopif)->status != IDEMIP_OK)
    {
        out_end_host(work, index, copy);
        return EMBED_TRUE;
    }
    OUT_ROW_AT(work, index)->f.state = OUT_STATE_FREE;
    if (copy)
    {
        // The link has the datagram, and the counters have it from there.
        return EMBED_TRUE;
    }
    const uint8_t netif = IDEMIP_LOOPIF_IO(loopif)->index;
    out_count_datagram(work, len, OUT_CAST_HOST);
    out_if_count(work, netif, IDEMIP_STAT_IF_OUT_UCAST_PKTS, 1u);
    out_if_count(work, netif, IDEMIP_STAT_IF_OUT_OCTETS, (uint32_t)IDEMIP_ETH_HDR_LEN + len + IDEMIP_ETH_FCS_LEN);
    return EMBED_TRUE;
}

// The hardware address of the next hop, RFC 826. True where the row left the wait, with an answer or as a discard.
static embed_bool out_resolve(uint8_t *work, uint8_t index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    uint8_t *const arp = OUT_CTX(work)->units.arp;
    const uint32_t now_ms = OUT_IO(work)->now_ms;
    IDEMIP_ARP_IO(arp)->now_ms = now_ms;
    IDEMIP_ARP_IO(arp)->resolve_args = (ArpResolveArgs){.ip = row->f.next_hop, .netif = row->f.netif};
    ArpTable.resolve(arp);
    if (IDEMIP_ARP_IO(arp)->status == IDEMIP_OK)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->f.mac, .src = IDEMIP_ARP_IO(arp)->mac, .bytes = IDEMIP_MAC_LEN);
        row->f.state = OUT_STATE_SEND;
        return EMBED_TRUE;
    }
    if (now_ms - row->f.since_ms < (uint32_t)IDEMIP_ARP_MAXPENDING_S * 1000u)
    {
        return EMBED_FALSE;
    }
    // RFC 1122 sec 3.3.1.4: "Failure to ARP or to re-validate ARP mappings may be used as negative advice".
    (void)out_advise(work, row->f.next_hop, row->f.netif, IDEMIP_IP4_ADVICE_BAD);
    out_discard(work, index);
    return EMBED_TRUE;
}

// The next fragment of a row, or the whole datagram, into the claimed buffer and out.
static void out_fragment(uint8_t *work, uint8_t index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    uint8_t *const frag = OUT_FRAG_AT(work, index);
    Ip4FragIo *const part = IDEMIP_IP4_FRAG_IO(frag);
    const size_t header = out_link_header(work, row->f.netif);
    part->next_args = (Ip4FragNextArgs){.out = IDEMIP_DMA_IO(OUT_IF_AT(work, row->f.netif)->f.dma)->buf + header,
                                        .cap = (size_t)IDEMIP_DMA_FRAME_MAX - header};
    Ip4Frag.next(frag);
    out_count_datagram(work, part->len, row->f.cast);
    if (part->split)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_FRAG_CREATES, 1u);
    }
    out_emit(work, row->f.netif, row->f.mac, (uint16_t)IDEMIP_ETHERTYPE_IPV4, part->len, row->f.cast);
    if (part->more)
    {
        return;
    }
    if (part->split)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_FRAG_OKS, 1u);
    }
    if (row->f.copy == IDEMIP_OUTPUT_NETIF_ANY)
    {
        row->f.state = OUT_STATE_FREE;
        return;
    }
    // The link has it all, and the row goes on as a datagram to this host. No other one on the link waits behind it.
    row->f.cast = OUT_CAST_HOST;
    row->f.netif = IDEMIP_OUTPUT_NETIF_ANY;
}

// One row, as far as it goes now. True where a frame went into the ring or the row ended.
static embed_bool out_go(uint8_t *work, uint8_t index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    if (row->f.cast == OUT_CAST_HOST)
    {
        return out_go_host(work, index);
    }
    if (OUT_IF_AT(work, row->f.netif)->f.dma == NULL || !out_usable(out_netif(work, row->f.netif)))
    {
        out_discard(work, index);
        return EMBED_TRUE;
    }
    if (row->f.state == OUT_STATE_RESOLVE && !out_resolve(work, index))
    {
        return EMBED_FALSE;
    }
    embed_bool moved = (embed_bool)(row->f.state == OUT_STATE_FREE);
    if (out_behind(work, index))
    {
        return moved;
    }
    while (row->f.state == OUT_STATE_SEND && row->f.cast != OUT_CAST_HOST)
    {
        const IdemIpStatus room = out_claim(work, row->f.netif);
        if (room == IDEMIP_BUSY)
        {
            return moved;
        }
        moved = EMBED_TRUE;
        if (room != IDEMIP_OK)
        {
            out_discard(work, index);
            return moved;
        }
        out_fragment(work, index);
    }
    if (row->f.state == OUT_STATE_SEND)
    {
        (void)out_go_host(work, index);
    }
    return moved;
}

// The oldest datagram whose age is below the limit.
static uint8_t out_oldest(uint8_t *work, uint32_t below)
{
    uint8_t oldest = OUT_ROW_NONE;
    for (uint8_t i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        if (OUT_ROW_AT(work, i)->f.state != OUT_STATE_FREE && out_age(work, i) < below &&
            (oldest == OUT_ROW_NONE || out_age(work, i) > out_age(work, oldest)))
        {
            oldest = i;
        }
    }
    return oldest;
}

// One step of this unit: the built frame of an interface, or the oldest datagram that can go on.
static embed_bool out_turn(uint8_t *work)
{
    for (uint8_t i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        if (OUT_IF_AT(work, i)->f.held_len != 0u && out_flush(work, i))
        {
            return EMBED_TRUE;
        }
    }
    uint32_t age = 0xFFFFFFFFu;
    for (uint8_t at = out_oldest(work, age); at != OUT_ROW_NONE; at = out_oldest(work, age))
    {
        age = out_age(work, at);
        if (out_go(work, at))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Each datagram that can go on does, the oldest first. A turn sends a frame or ends a row, so the turns end.
static void out_run(uint8_t *work)
{
    embed_bool moved = EMBED_TRUE;
    while (moved)
    {
        moved = out_turn(work);
    }
}

// The row for a new datagram: the one that waits for the same hardware address, a free one, or the oldest that waits.
static uint8_t out_row(uint8_t *work, const OutPath *path)
{
    uint8_t unused = OUT_ROW_NONE;
    uint8_t oldest = OUT_ROW_NONE;
    for (uint8_t i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        const OutRow *const row = OUT_ROW_AT(work, i);
        if (row->f.state == OUT_STATE_FREE)
        {
            unused = i;
        }
        if (row->f.state != OUT_STATE_RESOLVE)
        {
            continue;
        }
        if (row->f.next_hop == path->next_hop && row->f.netif == path->netif)
        {
            return i;
        }
        if (oldest == OUT_ROW_NONE || out_age(work, i) > out_age(work, oldest))
        {
            oldest = i;
        }
    }
    return (unused != OUT_ROW_NONE) ? unused : oldest;
}

// --- step 3, the header ------------------------------------------------------

// RFC 6864 sec 4.1: an atomic datagram can have any value. sec 4.3 has each other one with a value of its own.
static IdemIpStatus out_identify(uint8_t *work, embed_bool atomic, uint16_t *ident)
{
    *ident = 0u;
    if (atomic)
    {
        return IDEMIP_OK;
    }
#if IDEMIP_ENABLE_IP4_IDENT
    uint8_t *const source = OUT_CTX(work)->units.ip4_ident;
    IDEMIP_IP4_IDENT_IO(source)->now_ms = OUT_IO(work)->now_ms;
    Ip4Ident.take(source);
    *ident = IDEMIP_IP4_IDENT_IO(source)->id;
    return IDEMIP_IP4_IDENT_IO(source)->status;
#else
    *ident = OUT_CTX(work)->ident++;
    return IDEMIP_OK;
#endif
}

static void out_build(uint8_t *work, uint8_t *dgram, const OutPath *path, const OutputSend4Args *args, uint16_t ident)
{
    const size_t hdr_len = (size_t)IDEMIP_IPV4_HDR_LEN + args->options_len;
    // RFC 1112 sec 6.1 has the default for a group at 1, "so that an explicit choice is required to multicast beyond a
    // single network".
    const uint8_t usual = (path->cast == OUT_CAST_GROUP) ? 1u : (uint8_t)IDEMIP_IP_DEFAULT_TTL;
    // Explicit cast narrows the length, which IDEMIP_OUTPUT_BYTES bounds at 65535
    const IdemIpIp4Fields fields = {.tos = args->tos,
                                    .total_len = (uint16_t)(hdr_len + args->payload_len),
                                    .id = ident,
                                    .flags_frag = args->df ? (uint16_t)IDEMIP_IP4_FLAG_DF : 0u,
                                    .ttl = (args->ttl != 0u) ? args->ttl : usual,
                                    .proto = args->proto,
                                    .src = path->src,
                                    .dst = args->dst};
    idemip_ip4_build(dgram, &fields);
    if (args->options_len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + IDEMIP_IPV4_HDR_LEN, .src = args->options,
                   .bytes = args->options_len);
        // Explicit cast narrows the count of words, which is 15 at most
        idemip_ip4_set_ver_ihl(dgram, (uint8_t)(hdr_len >> IDEMIP_IP4_IHL_SHIFT));
        idemip_ip4_recksum(dgram);
    }
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // The option has the destination, and the Destination Address the first gateway.
    if (args->route != NULL && args->route->count != 0u)
    {
        const Ip4RouteWriteArgs write = {.hdr = dgram, .route = args->route};
        (void)ip4_source_route.write(&write);
    }
#endif
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    // RFC 1122 sec 3.2.2.6. The clock of this host is one from its start, so RFC 791 sec 3.1 has the high order bit
    // set. Options that have no place behind a source route stay out, and the reply goes without them.
    if (args->request != NULL)
    {
        const Ip4OptionReplyArgs reply = {.request = args->request,
                                          .hdr = dgram,
                                          .netif = OUT_CTX(work)->units.netif,
                                          .addr = path->src,
                                          .timestamp = OUT_IO(work)->now_ms | OUT_TIMESTAMP_OTHER_CLOCK};
        (void)ip4_forward_options.reply(&reply);
    }
#else
    (void)work;
#endif
    if (args->payload_len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + idemip_ip4_hdr_len(dgram), .src = args->payload,
                   .bytes = args->payload_len);
    }
}

static embed_bool out_args_ok(const OutputSend4Args *args)
{
    const embed_bool payload_ok = (embed_bool)(args->payload != NULL || args->payload_len == 0u);
    const embed_bool options_ok =
        (embed_bool)(args->options_len == 0u || (args->options != NULL && args->options_len <= OUT_OPTIONS_MAX &&
                                                 (args->options_len & ((1u << IDEMIP_IP4_IHL_SHIFT) - 1u)) == 0u));
    const embed_bool netif_ok =
        (embed_bool)(args->netif == IDEMIP_OUTPUT_NETIF_ANY || args->netif < IDEMIP_NETIF_COUNT);
    return (embed_bool)(payload_ok && options_ok && netif_ok);
}

// A datagram that IP took and could not send. RFC 4293 sec 5 has it in the requests too.
static void out_refuse(uint8_t *work, IdemIpOutputError error, IdemIpStatsCounter id)
{
    out_count(work, IDEMIP_STAT_IP4_OUT_REQUESTS, 1u);
    out_count(work, id, 1u);
    OUT_IO(work)->error = error;
}

// RFC 1112 sec 6.2: the interface that this host has a copy of the datagram for, or IDEMIP_OUTPUT_NETIF_ANY. sec 7.2
// has each host in the all-hosts group, which the group table has no row for. RFC 9776 sec 3.2 has the source in a
// membership.
static uint8_t out_copy(uint8_t *work, const OutPath *path, embed_bool inhibited)
{
    const OutputBindArgs *const units = &OUT_CTX(work)->units;
    if (path->cast != OUT_CAST_GROUP || inhibited || units->loopif == NULL)
    {
        return IDEMIP_OUTPUT_NETIF_ANY;
    }
    if (path->next_hop == IDEMIP_IGMP_ALL_SYSTEMS)
    {
        return path->netif;
    }
    if (units->igmp == NULL)
    {
        return IDEMIP_OUTPUT_NETIF_ANY;
    }
    IgmpIo *const groups = IDEMIP_IGMP_IO(units->igmp);
    groups->group_args = (IgmpGroupArgs){.group = path->next_hop, .source = path->src, .netif = path->netif};
    Igmp.find(units->igmp);
    return (groups->status == IDEMIP_OK) ? path->netif : (uint8_t)IDEMIP_OUTPUT_NETIF_ANY;
}

// The datagram into its row, and the hardware address where no resolution is due.
static void out_place(uint8_t *work, uint8_t index, const OutPath *path, const OutputSend4Args *args, uint16_t ident)
{
    OutputCtx *const ctx = OUT_CTX(work);
    OutRow *const row = OUT_ROW_AT(work, index);
    uint8_t *const dgram = OUT_DGRAM_AT(work, index);
    if (row->f.state == OUT_STATE_RESOLVE)
    {
        out_discard(work, index);
    }
    out_build(work, dgram, path, args, ident);
    row->f.next_hop = path->next_hop;
    row->f.since_ms = OUT_IO(work)->now_ms;
    row->f.order = ctx->next_order++;
    row->f.netif = path->netif;
    row->f.copy = out_copy(work, path, args->no_copy);
    row->f.cast = path->cast;
    row->f.state = (path->cast == OUT_CAST_UNICAST) ? OUT_STATE_RESOLVE : OUT_STATE_SEND;
    const uint8_t *mac = g_out_broadcast;
    if (path->cast == OUT_CAST_GROUP)
    {
        IDEMIP_IP4_ADDR_IO(ctx->units.ip4_addr)->mcast_args.group = path->next_hop;
        Ip4Addr.mcast_mac(ctx->units.ip4_addr);
        mac = IDEMIP_IP4_ADDR_IO(ctx->units.ip4_addr)->mac;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->f.mac, .src = mac, .bytes = IDEMIP_MAC_LEN);
    // send4 refused each datagram that a begin refuses: the header is one from above, and the MTU is long enough.
    uint8_t *const frag = OUT_FRAG_AT(work, index);
    IDEMIP_IP4_FRAG_IO(frag)->begin_args =
        (Ip4FragBeginArgs){.dgram = dgram, .len = idemip_ip4_total_len(dgram), .mtu = path->mtu};
    Ip4Frag.begin(frag);
}

#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY

// The Identifier of each probe. RFC 792 has a host use it to match a reply, and the source address does that here.
#define OUT_PROBE_ID 0x4757u

static uint8_t out_free_row(uint8_t *work)
{
    uint8_t unused = OUT_ROW_NONE;
    for (uint8_t i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        unused = (OUT_ROW_AT(work, i)->f.state == OUT_STATE_FREE) ? i : unused;
    }
    return unused;
}

// RFC 1122 sec 3.3.1.4: "the IP layer would send a ping to the gateway, followed immediately by the datagram." A probe
// takes no row from a datagram, so with none free a later datagram asks for it again. A gateway with no hardware
// address gets an ARP REQUEST in place of the Echo Request, and no answer to that counts as well.
static void out_probe(uint8_t *work, uint32_t gw, uint8_t netif)
{
    OutputCtx *const ctx = OUT_CTX(work);
    const uint8_t index = out_free_row(work);
    const NetifIo *const nf = out_netif(work, netif);
    if (index == OUT_ROW_NONE || nf->status != IDEMIP_OK || nf->addr == 0u)
    {
        return;
    }
    (void)out_advise(work, gw, netif, IDEMIP_IP4_ADVICE_PROBED);
    ArpTableIo *const arp = IDEMIP_ARP_IO(ctx->units.arp);
    arp->now_ms = OUT_IO(work)->now_ms;
    arp->resolve_args = (ArpResolveArgs){.ip = gw, .netif = netif};
    ArpTable.resolve(ctx->units.arp);
    if (arp->status != IDEMIP_OK)
    {
        return;
    }
    uint8_t message[IDEMIP_ICMP_ECHO_HDR_LEN];
    idemip_icmp_build_echo(message, (uint8_t)IDEMIP_ICMP_ECHO, (uint16_t)OUT_PROBE_ID, ctx->probes++, sizeof message);
    const OutPath path = {.src = nf->addr, .next_hop = gw, .mtu = nf->mtu, .netif = netif, .cast = OUT_CAST_UNICAST};
    const OutputSend4Args echo = {
        .payload = message, .payload_len = sizeof message, .dst = gw, .proto = IDEMIP_IP4_PROTO_ICMP, .df = EMBED_TRUE};
    out_count(work, IDEMIP_STAT_IP4_OUT_REQUESTS, 1u);
    if (ctx->units.stats != NULL)
    {
        out_count(work, IDEMIP_STAT_ICMP4_OUT_MSGS, 1u);
        IDEMIP_STATS_IO(ctx->units.stats)->icmp_args = (StatsIcmpArgs){
            .value = 1u, .ip_version = IDEMIP_IP4_VERSION, .type = (uint8_t)IDEMIP_ICMP_ECHO, .out = EMBED_TRUE};
        Stats.icmp_bump(ctx->units.stats);
    }
    out_place(work, index, &path, &echo, 0u);
    out_run(work);
}

#endif // IDEMIP_ENABLE_IP4_DEAD_GATEWAY

// --- the entries -------------------------------------------------------------

void idemip_output_clear(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    mmgr_buf_zero(work + IDEMIP_OUTPUT_OFF_CTX, IDEMIP_OUTPUT_OFF_DATA - IDEMIP_OUTPUT_OFF_CTX);
    for (uint8_t i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        Ip4Frag.clear(OUT_FRAG_AT(work, i));
    }
    OUT_CTX(work)->ready = OUTPUT_READY;
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = IDEMIP_OK;
}

void idemip_output_bind(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputBindArgs *const units = &io->bind_args;
    out_reset(io);
    if (!out_ready(work) || units->netif == NULL || units->arp == NULL || units->ip4_addr == NULL)
    {
        return;
    }
#if IDEMIP_ENABLE_IP4_IDENT
    if (units->ip4_ident == NULL)
    {
        return;
    }
#endif
    OUT_CTX(work)->units = *units;
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = IDEMIP_OK;
}

void idemip_output_if_bind(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputIfArgs *const args = &io->if_args;
    out_reset(io);
    if (!out_ready(work) || args->index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    // IEEE 802.1Q has 0 as no VLAN and 0xFFF as reserved, so neither one is a membership.
    if (args->tagged && (OUT_CTX(work)->units.vlan == NULL || args->vid == 0u || args->vid >= IDEMIP_VLAN_VID_RESERVED))
    {
        return;
    }
    OUT_IF_AT(work, args->index)->f.dma = args->dma;
    OUT_IF_AT(work, args->index)->f.vid = args->vid;
    OUT_IF_AT(work, args->index)->f.tagged = args->tagged;
    OUT_IF_AT(work, args->index)->f.held_len = 0u;
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = IDEMIP_OK;
}

void idemip_output_path4(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == NULL ||
        (io->path4_args.netif != IDEMIP_OUTPUT_NETIF_ANY && io->path4_args.netif >= IDEMIP_NETIF_COUNT))
    {
        return;
    }
    OutPath path;
    io->error = out_path(work, &io->path4_args, EMBED_FALSE, &path);
    if (io->error == IDEMIP_OUTPUT_ERR_NONE)
    {
        out_report_path(io, &path);
        io->status = IDEMIP_OK;
    }
}

void idemip_output_send4(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputSend4Args *const args = &io->send4_args;
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == NULL || !out_args_ok(args))
    {
        return;
    }
    size_t options_len = args->options_len;
    OutputPath4Args ask = {.dst = args->dst, .src = args->src, .tos = args->tos, .netif = args->netif};
    embed_bool strict = EMBED_FALSE;
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // RFC 1122 sec 3.2.1.8 (c): the route of the datagram is the one to the first address of the source route.
    if (args->route != NULL && args->route->count != 0u)
    {
        if (options_len != 0u || !ip4_source_route.valid(args->route))
        {
            return;
        }
        options_len = ip4_source_route.len(args->route);
        ask.dst = args->route->hop[0];
        strict = args->route->strict;
    }
#endif
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    if (args->request != NULL)
    {
        const size_t with = options_len + ip4_forward_options.reply_len(args->request);
        options_len = (with <= OUT_OPTIONS_MAX) ? with : options_len;
    }
#endif
    // The datagrams before this one go first, so the order of the caller is the order on the link.
    out_run(work);

    OutPath path;
    io->error = out_path(work, &ask, (embed_bool)(args->proto == IDEMIP_IGMP_IP_PROTO), &path);
    // RFC 791 sec 3.1: a strict source route goes to its next address on a directly connected network alone.
    if (io->error == IDEMIP_OUTPUT_ERR_NONE && strict && path.next_hop != ask.dst)
    {
        io->error = IDEMIP_OUTPUT_ERR_NO_ROUTE;
    }
    if (io->error == IDEMIP_OUTPUT_ERR_NO_ROUTE)
    {
        out_refuse(work, IDEMIP_OUTPUT_ERR_NO_ROUTE, IDEMIP_STAT_IP4_OUT_NO_ROUTES);
    }
    if (io->error != IDEMIP_OUTPUT_ERR_NONE)
    {
        return;
    }
    out_report_path(io, &path);

    const size_t total = (size_t)IDEMIP_IPV4_HDR_LEN + options_len + args->payload_len;
    if (total > IDEMIP_OUTPUT_BYTES)
    {
        out_refuse(work, IDEMIP_OUTPUT_ERR_TOO_BIG, IDEMIP_STAT_IP4_OUT_DISCARDS);
        return;
    }
    const embed_bool divide = (embed_bool)(total > path.mtu);
    // Each term is a flag, so the bitwise form is the same truth with no branch for each one.
    const embed_bool whole = (embed_bool)((unsigned)(args->df != EMBED_FALSE) | (unsigned)(path.cast == OUT_CAST_HOST) |
                                          (unsigned)(path.mtu < IDEMIP_IP4_MIN_FORWARD_MTU));
    if (divide && whole)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_FRAG_REQDS, 1u);
        out_refuse(work, IDEMIP_OUTPUT_ERR_TOO_BIG, IDEMIP_STAT_IP4_OUT_FRAG_FAILS);
        return;
    }
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    if (path.probe != 0u)
    {
        out_probe(work, path.probe, path.probe_netif);
    }
#endif
    const uint8_t index = out_row(work, &path);
    uint16_t ident = 0u;
    if (index == OUT_ROW_NONE || out_identify(work, args->df, &ident) != IDEMIP_OK)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    out_count(work, IDEMIP_STAT_IP4_OUT_REQUESTS, 1u);
    if (divide)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_FRAG_REQDS, 1u);
    }
    out_place(work, index, &path, args, ident);
    out_run(work);
    io->status = IDEMIP_OK;
}

void idemip_output_arp(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputArpArgs *const args = &io->arp_args;
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == NULL || args->netif >= IDEMIP_NETIF_COUNT ||
        OUT_IF_AT(work, args->netif)->f.dma == NULL || !out_usable(out_netif(work, args->netif)))
    {
        return;
    }
    io->status = out_claim(work, args->netif);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    const NetifIo *const nf = out_netif(work, args->netif);
    uint8_t *const packet =
        IDEMIP_DMA_IO(OUT_IF_AT(work, args->netif)->f.dma)->buf + out_link_header(work, args->netif);
    if (args->tha == NULL)
    {
        idemip_arp_build_request(packet, nf->hwaddr, nf->addr, args->tpa);
        out_emit(work, args->netif, g_out_broadcast, (uint16_t)IDEMIP_ETHERTYPE_ARP, IDEMIP_ARP_LEN,
                 OUT_CAST_BROADCAST);
    }
    else
    {
        idemip_arp_build_reply(packet, nf->hwaddr, nf->addr, args->tha, args->tpa);
        out_emit(work, args->netif, args->tha, (uint16_t)IDEMIP_ETHERTYPE_ARP, IDEMIP_ARP_LEN, OUT_CAST_UNICAST);
    }
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->netif = args->netif;
}

// RFC 1122 sec 3.2.2.2 and sec 3.3.1.2 (c). The gateway is not this host, which has no other one to send it to.
static IdemIpStatus out_redirect(uint8_t *work, const uint8_t *quote)
{
    const OutputIcmp4Args *const args = &OUT_IO(work)->icmp4_args;
    const uint32_t gw = idemip_icmp_gateway(args->msg);
    if (out_owner(work, gw) != IDEMIP_OUTPUT_NETIF_ANY)
    {
        return IDEMIP_ERR;
    }
    Ip4RouteIo *const route = out_table(work);
    route->redirect_args = (Ip4RouteRedirectArgs){
        .dst = idemip_ip4_dst(quote), .gw = gw, .src = args->src, .netif = args->netif, .on_link = EMBED_TRUE};
    Ip4Route.redirect(OUT_CTX(work)->units.ip4_route);
    return route->status;
}

// RFC 1191 sec 6.2: the new estimate goes on the row of its path, which the source address of the quoted datagram is a
// part of. A destination on a connected network has no router before it, so no message about its path is true.
static IdemIpStatus out_too_big(uint8_t *work, const uint8_t *quote)
{
    const OutputBindArgs *const units = &OUT_CTX(work)->units;
    const OutputIcmp4Args *const args = &OUT_IO(work)->icmp4_args;
    const OutputPath4Args ask = {.dst = idemip_ip4_dst(quote),
                                 .src = idemip_ip4_src(quote),
                                 .tos = idemip_ip4_tos(quote),
                                 .netif = (uint8_t)IDEMIP_OUTPUT_NETIF_ANY};
    OutPath path;
    if (units->pmtu4 == NULL || out_path(work, &ask, EMBED_FALSE, &path) != IDEMIP_OUTPUT_ERR_NONE || !path.routed)
    {
        return IDEMIP_ERR;
    }
    Pmtu4Io *const pmtu = IDEMIP_PMTU4_IO(units->pmtu4);
    pmtu->too_big_args =
        (Pmtu4TooBigArgs){.msg = args->msg, .len = args->len, .held = path.mtu, .first_hop_mtu = path.mtu};
    Pmtu4.too_big(units->pmtu4);
    if (pmtu->status != IDEMIP_OK || !pmtu->decreased)
    {
        return pmtu->status;
    }
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(units->ip4_route);
    route->pmtu_args = (Ip4RoutePmtuArgs){
        .dst = ask.dst, .mtu = pmtu->mtu, .netif = out_owner(work, ask.src), .scope = IDEMIP_IP4_ROUTE_SCOPE_PREFER};
    Ip4Route.set_pmtu(units->ip4_route);
    return route->status;
}

// An error is about a path of this host where it quotes a datagram that this host sent.
static IdemIpStatus out_path_error(uint8_t *work)
{
    const OutputIcmp4Args *const args = &OUT_IO(work)->icmp4_args;
    const uint8_t type = idemip_icmp_type(args->msg);
    const embed_bool too_big = (embed_bool)(type == (uint8_t)IDEMIP_ICMP_DEST_UNREACHABLE &&
                                            idemip_icmp_code(args->msg) == (uint8_t)IDEMIP_ICMP_DU_FRAG_NEEDED);
    if ((!too_big && type != (uint8_t)IDEMIP_ICMP_REDIRECT) || args->len < IDEMIP_PMTU4_MSG_MIN)
    {
        return IDEMIP_ERR;
    }
    const uint8_t *const quote = idemip_icmp_quote(args->msg);
    if (out_owner(work, idemip_ip4_src(quote)) == IDEMIP_OUTPUT_NETIF_ANY)
    {
        return IDEMIP_ERR;
    }
    return too_big ? out_too_big(work, quote) : out_redirect(work, quote);
}

void idemip_output_icmp4(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputIcmp4Args *const args = &io->icmp4_args;
    out_reset(io);
    // bind has the table and the interfaces together, so a table is enough of a test.
    if (!out_ready(work) || OUT_CTX(work)->units.ip4_route == NULL || args->msg == NULL ||
        args->len < IDEMIP_ICMP_ECHO_HDR_LEN)
    {
        return;
    }
    // RFC 1122 sec 3.3.1.4: "A successful ping guarantees that the addressed interface and its associated machine are
    // up".
    io->status = (idemip_icmp_type(args->msg) == (uint8_t)IDEMIP_ICMP_ECHO_REPLY)
                     ? out_advise(work, args->src, args->netif, IDEMIP_IP4_ADVICE_GOOD)
                     : out_path_error(work);
    io->error = (io->status == IDEMIP_ERR) ? IDEMIP_OUTPUT_ERR_ARGS : IDEMIP_OUTPUT_ERR_NONE;
}

void idemip_output_tick(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == NULL)
    {
        return;
    }
    // RFC 1191 sec 6.3 has the estimates end after a time, and a "timer-driven procedure" that looks for them.
    uint8_t *const table = OUT_CTX(work)->units.ip4_route;
    if (table != NULL)
    {
        IDEMIP_IP4_ROUTE_IO(table)->now_ms = io->now_ms;
        Ip4Route.tick(table);
    }
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = out_turn(work) ? IDEMIP_OK : IDEMIP_BUSY;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT
