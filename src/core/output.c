// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file output.c
 * @brief The send path of IPv4 and IPv6, over the borrows that the caller bound.
 *
 * A row is one datagram, and its state is one of three: free, in wait for a hardware address, or on its way into a
 * ring. One function, @c out_go, takes a row of either version through them. A frame that is built belongs to its
 * interface and no longer to its row, so a driver that refuses the frame holds up that interface alone.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/output.h"

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT

#include "src/arp/arp.h"
#include "src/arp/arp_table.h"
#include "src/core/stats.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmpv6.h"
#include "src/igmp/igmp.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_forward_options.h"
#include "src/ip/ip4_frag.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_path.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_frag.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_packet.h"
#include "src/ip/ip6_path.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv6.h"
#include "src/mld/mld6.h"
#include "src/nd/nd6.h"
#include "src/netif/dma.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/pmtu/pmtu4.h"
#include "src/pmtu/pmtu6.h"

#include "src/arp/arp_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/ethip6.h"
#include "src/ethernet/vlan_defines.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/udp/udp_defines.h"

EMBED_BEGIN_DECLS

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
// A destination that asked for a label (RFC 1108 sec 2.7.3). An address of zero is a free row.
typedef struct
{
    embed_u32 dst;
    embed_u32 used_ms;
} OutLabelled;
#endif

typedef struct
{
    OutputBindArgs units;
    embed_u32 next_order; // the order that the next datagram gets
    embed_u32 ready;
#if IDEMIP_ENABLE_IPV6
    embed_u8 *nd6[IDEMIP_NETIF_COUNT];
#if IDEMIP_RUNS_DSLITE_IF
    embed_u8 *dslite[IDEMIP_NETIF_COUNT]; // the tunnel that the row is, or null
#endif
#if !IDEMIP_ENABLE_IP6_IDENT
    embed_u32 ident6;
#endif
#endif
#if !IDEMIP_ENABLE_IP4_IDENT
    embed_u16 ident;
#endif
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    embed_u16 probes; // the Sequence Number of the next probe
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    OutLabelled labelled[IDEMIP_IP4_SECURITY_DESTS];
#endif
} OutputCtx;

IDEMIP_ASSERT_REGION(IDEMIP_OUTPUT_OFF_CTX, EMBED_SIZEOF(OutputCtx), IDEMIP_OUTPUT_OFF_END, "output's context");

// The mark clear leaves.
#define OUTPUT_READY 0x4F555450u

// One interface. held_len is the length of a built frame that the driver has not taken, and 0 where there is none.
typedef union {
    struct
    {
        embed_u8 *dma;
        embed_u16 vid;
        embed_u16 held_len;
        embed_u8 held_index;
        embed_bool tagged;
    } f;
    embed_u8 pad[1u << IDEMIP_OUTPUT_IF_ENTRY_SHIFT];
} OutIfRow;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(OutIfRow) == (1u << IDEMIP_OUTPUT_IF_ENTRY_SHIFT),
                    "an OutIfRow is not 1 << IDEMIP_OUTPUT_IF_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

EMBED_ENUM_BYTE(OutState,
                OUT_STATE_FREE = 0, // no datagram
                OUT_STATE_RESOLVE,  // it waits for the hardware address of its next hop
                OUT_STATE_SEND,     // its frames go into the ring
                OUT_STATE_TUNNEL,   // each of its fragments goes into a row of its own, with an IPv4 header
                OUT_STATE_FAILED, // another host sent it, no neighbor has its next hop, and its source is to hear of it
);

// The Version is the high half of the first octet in each version of IP.
#define OUT_VERSION_SHIFT 4u

// The octets of a next hop. An address of IPv4 is in the first four, and the others are zero.
#define OUT_HOP_LEN (IDEMIP_ENABLE_IPV6 ? IDEMIP_IP6_ADDR_LEN : 4u)

// What a row takes from a path of either version.
typedef struct
{
    embed_u8 next_hop[OUT_HOP_LEN];
    embed_u8 netif;
    embed_u8 version;
    IdemIpPathCast cast;
} OutWay;

// One datagram. Its octets are in the data region and its fragments in a borrow of Ip4Frag or Ip6Frag, both at the
// index of the row.
typedef union {
    struct
    {
        embed_u8 next_hop[OUT_HOP_LEN];
        embed_u32 since_ms;
        embed_u32 order;
        embed_u8 mac[IDEMIP_MAC_LEN];
        embed_u8 netif;
        embed_u8 copy; // the interface whose group this host is in and has a copy for, or IDEMIP_OUTPUT_NETIF_ANY
        embed_u8 from; // the interface that a datagram of another host came on, or IDEMIP_OUTPUT_NETIF_ANY
        embed_u8 version;
        embed_bool asked; // the Neighbor Cache has had an entry for the next hop
        embed_bool held;  // it waits for the end of the test of its source address
        OutState state;
        IdemIpPathCast cast;
    } f;
    embed_u8 pad[1u << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT];
} OutRow;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(OutRow) == (1u << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT),
                    "an OutRow is not 1 << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

EMBED_STATIC_ASSERT(IDEMIP_OUTPUT_OFF_CTX + EMBED_SIZEOF(OutputCtx) <= IDEMIP_OUTPUT_CTX_BYTES,
                    "IDEMIP_OUTPUT_CTX_BYTES is short of the operand block and the context - raise it in "
                    "idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_OUTPUT_OFF_END <= IDEMIP_OUTPUT_BORROW,
                    "IDEMIP_OUTPUT_BORROW is short of the borrow map - raise it in idemip_config.h");
// Where there is no path, its reason is the reason of the send.
EMBED_STATIC_ASSERT((int)IDEMIP_OUTPUT_ERR_ARGS == (int)IDEMIP_PATH_ERR_ARGS &&
                        (int)IDEMIP_OUTPUT_ERR_DESTINATION == (int)IDEMIP_PATH_ERR_DESTINATION &&
                        (int)IDEMIP_OUTPUT_ERR_NO_ROUTE == (int)IDEMIP_PATH_ERR_NO_ROUTE &&
                        (int)IDEMIP_OUTPUT_ERR_SOURCE == (int)IDEMIP_PATH_ERR_SOURCE,
                    "IdemIpOutputError starts with the reasons of IdemIpPathError");
EMBED_STATIC_ASSERT(IDEMIP_OUTPUT_NETIF_ANY == IDEMIP_PATH_NETIF_ANY, "the path and the send name no interface alike");
EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT < IDEMIP_OUTPUT_NETIF_ANY, "IDEMIP_OUTPUT_NETIF_ANY names no interface");

// The regions, at their offsets in the caller's borrow.
#define OUT_IO(w) IDEMIP_OUTPUT_IO(w)
#define OUT_CTX(w) ((OutputCtx *)(void *)((w) + IDEMIP_OUTPUT_OFF_CTX))
#define OUT_IF_AT(w, i)                                                                                                \
    ((OutIfRow *)(void *)((w) + IDEMIP_OUTPUT_OFF_IF + ((embed_word)(i) << IDEMIP_OUTPUT_IF_ENTRY_SHIFT)))
#define OUT_ROW_AT(w, i)                                                                                               \
    ((OutRow *)(void *)((w) + IDEMIP_OUTPUT_OFF_ROW + ((embed_word)(i) << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT)))
#define OUT_FRAG_AT(w, i) ((w) + IDEMIP_OUTPUT_OFF_FRAG + ((embed_word)(i) * IDEMIP_OUTPUT_FRAG_BYTES))
// The Ethernet header starts two octets in, so the datagram behind it is on a 4-octet boundary.
#define OUT_FRAME_AT(w, i) ((w) + IDEMIP_OUTPUT_OFF_DATA + ((embed_word)(i) * IDEMIP_OUTPUT_ROOM) + 2u)
#define OUT_DGRAM_AT(w, i) (OUT_FRAME_AT((w), (i)) + IDEMIP_ETH_HDR_LEN)

#define OUT_ROW_NONE 0xFFu
#define OUT_OPTIONS_MAX 40u

// The label of a datagram that goes out. Zero octets is no option.
typedef struct
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
    embed_u8 len;
} OutLabel;

#define OUT_TIMESTAMP_OTHER_CLOCK 0x80000000u

// RFC 4293 sec 5 has one row of objects for each version.
typedef struct
{
    IdemIpStatsCounter requests;
    IdemIpStatsCounter forwards;
    IdemIpStatsCounter discards;
    IdemIpStatsCounter frag_reqds;
    IdemIpStatsCounter frag_fails;
    IdemIpStatsCounter frag_oks;
    IdemIpStatsCounter frag_creates;
    IdemIpStatsCounter transmits;
    IdemIpStatsCounter octets;
    IdemIpStatsCounter mcast_pkts;
    IdemIpStatsCounter mcast_octets;
    IdemIpStatsCounter icmp_msgs;
} OutCounters;

static const OutCounters g_out_counters[2] = {{.requests = IDEMIP_STAT_IP4_OUT_REQUESTS,
                                               .forwards = IDEMIP_STAT_IP4_OUT_FORW_DATAGRAMS,
                                               .discards = IDEMIP_STAT_IP4_OUT_DISCARDS,
                                               .frag_reqds = IDEMIP_STAT_IP4_OUT_FRAG_REQDS,
                                               .frag_fails = IDEMIP_STAT_IP4_OUT_FRAG_FAILS,
                                               .frag_oks = IDEMIP_STAT_IP4_OUT_FRAG_OKS,
                                               .frag_creates = IDEMIP_STAT_IP4_OUT_FRAG_CREATES,
                                               .transmits = IDEMIP_STAT_IP4_OUT_TRANSMITS,
                                               .octets = IDEMIP_STAT_IP4_OUT_OCTETS,
                                               .mcast_pkts = IDEMIP_STAT_IP4_OUT_MCAST_PKTS,
                                               .mcast_octets = IDEMIP_STAT_IP4_OUT_MCAST_OCTETS,
                                               .icmp_msgs = IDEMIP_STAT_ICMP4_OUT_MSGS},
                                              {.requests = IDEMIP_STAT_IP6_OUT_REQUESTS,
                                               .forwards = IDEMIP_STAT_IP6_OUT_FORW_DATAGRAMS,
                                               .discards = IDEMIP_STAT_IP6_OUT_DISCARDS,
                                               .frag_reqds = IDEMIP_STAT_IP6_OUT_FRAG_REQDS,
                                               .frag_fails = IDEMIP_STAT_IP6_OUT_FRAG_FAILS,
                                               .frag_oks = IDEMIP_STAT_IP6_OUT_FRAG_OKS,
                                               .frag_creates = IDEMIP_STAT_IP6_OUT_FRAG_CREATES,
                                               .transmits = IDEMIP_STAT_IP6_OUT_TRANSMITS,
                                               .octets = IDEMIP_STAT_IP6_OUT_OCTETS,
                                               .mcast_pkts = IDEMIP_STAT_IP6_OUT_MCAST_PKTS,
                                               .mcast_octets = IDEMIP_STAT_IP6_OUT_MCAST_OCTETS,
                                               .icmp_msgs = IDEMIP_STAT_ICMP6_OUT_MSGS}};
#define OUT_COUNTERS(version_) (&g_out_counters[((version_) == IDEMIP_IP6_VERSION) ? 1u : 0u])

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_FORWARD
// RFC 3927 sec 2.1, 169.254/16.
#define OUT_LINK_LOCAL 0xA9FE0000u
#define OUT_LINK_LOCAL_MASK 0xFFFF0000u

static const embed_u8 g_out_broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
#endif
static const embed_u8 g_out_no_mac[IDEMIP_MAC_LEN] = {0u};

static embed_bool out_ready(embed_u8 *work)
{
    return (embed_bool)(OUT_CTX(work)->ready == OUTPUT_READY);
}

static void out_reset(OutputIo *io)
{
    io->status = IDEMIP_ERR;
    io->error = IDEMIP_OUTPUT_ERR_ARGS;
#if IDEMIP_ENABLE_IPV4
    io->path.src = 0u;
    io->path.next_hop = 0u;
#endif
#if IDEMIP_ENABLE_IPV6
    mmgr_buf_zero(io->path.src6, IDEMIP_IP6_ADDR_LEN);
    mmgr_buf_zero(io->path.next_hop6, IDEMIP_IP6_ADDR_LEN);
    io->path.hop_limit = 0u;
#endif
    io->path.mtu = 0u;
    io->frames = 0u;
    io->path.netif = IDEMIP_OUTPUT_NETIF_ANY;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    io->path.label_len = 0u;
#endif
}

static void out_count(embed_u8 *work, IdemIpStatsCounter id, embed_u32 value)
{
    embed_u8 *const stats = OUT_CTX(work)->units.stats;
    if (stats == EMBED_NULL)
    {
        return;
    }
    IDEMIP_STATS_IO(stats)->ctr_args = (StatsCtrArgs){.id = id, .value = value};
    Stats.bump(stats);
}

static void out_if_count(embed_u8 *work, embed_u8 netif, IdemIpStatsIfCounter id, embed_u32 value)
{
    embed_u8 *const stats = OUT_CTX(work)->units.stats;
    if (stats == EMBED_NULL)
    {
        return;
    }
    IDEMIP_STATS_IO(stats)->if_args = (StatsIfArgs){.netif = netif, .id = id, .value = value};
    Stats.if_bump(stats);
}

// One ICMP message of this unit itself, which is a request to IP too.
static void out_count_message(embed_u8 *work, embed_u8 version, embed_u8 type)
{
    embed_u8 *const stats = OUT_CTX(work)->units.stats;
    out_count(work, OUT_COUNTERS(version)->icmp_msgs, 1u);
    if (stats != EMBED_NULL)
    {
        IDEMIP_STATS_IO(stats)->icmp_args =
            (StatsIcmpArgs){.value = 1u, .ip_version = version, .type = type, .out = EMBED_TRUE};
        Stats.icmp_bump(stats);
    }
}

// The same, for a message that this unit makes.
static void out_count_icmp(embed_u8 *work, embed_u8 version, embed_u8 type)
{
    out_count(work, OUT_COUNTERS(version)->requests, 1u);
    out_count_message(work, version, type);
}

// RFC 4293 sec 5: icmpStatsOutMsgs is "The total number of ICMP messages that the entity attempted to send". One that
// is BUSY comes again, and one with operands that are wrong is no message.
static void out_count_payload(embed_u8 *work, embed_u8 version, const embed_u8 *payload, embed_u16 len)
{
    const OutputIo *const io = OUT_IO(work);
    if (len != 0u && io->status != IDEMIP_BUSY && io->error != IDEMIP_OUTPUT_ERR_ARGS)
    {
        out_count_message(work, version, payload[0]);
    }
}

// RFC 4113 sec 3: udpOutDatagrams is "The total number of UDP datagrams sent from this entity." RFC 5097 has objects of
// its own for UDP-Lite.
static void out_count_udp(embed_u8 *work, embed_u8 proto)
{
    if (proto == IDEMIP_UDP_PROTO && OUT_IO(work)->status == IDEMIP_OK)
    {
        out_count(work, IDEMIP_STAT_UDP_OUT_DATAGRAMS, 1u);
    }
}

// --- the interfaces ----------------------------------------------------------

static const NetifIo *out_netif(embed_u8 *work, embed_u8 index)
{
    embed_u8 *const netif = OUT_CTX(work)->units.netif;
    IDEMIP_NETIF_IO(netif)->if_args.index = index;
    Netif.get(netif);
    return IDEMIP_NETIF_IO(netif);
}

#if IDEMIP_ENABLE_IPV4
// The same record, with the address of the interface that has @p peer on its network (RFC 1122 sec 3.3.4.3).
static const NetifIo *out_netif_near(embed_u8 *work, embed_u8 index, embed_u32 peer)
{
    embed_u8 *const netif = OUT_CTX(work)->units.netif;
    IDEMIP_NETIF_IO(netif)->route_args = (NetifRouteArgs){.dst = peer, .index = index};
    Netif.near4(netif);
    return IDEMIP_NETIF_IO(netif);
}
#endif

static embed_bool out_usable(const NetifIo *nf)
{
    const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    return (embed_bool)(nf->status == IDEMIP_OK && (nf->flags & both) == both);
}

static embed_word out_link_header(embed_u8 *work, embed_u8 netif)
{
    return OUT_IF_AT(work, netif)->f.tagged ? (embed_word)IDEMIP_VLAN_OFF_PAYLOAD : (embed_word)IDEMIP_ETH_HDR_LEN;
}

// The octets of a datagram that a buffer of the ring has room for. A buffer has the header of the link too, and the tag
// of IEEE 802.1Q takes four octets of it.
static embed_u16 out_room(embed_u8 *work, embed_u8 netif, embed_u16 mtu)
{
    // Explicit cast narrows the room of a buffer, which IDEMIP_DMA_FRAME_MAX bounds under 65536
    const embed_u16 room = (embed_u16)(IDEMIP_DMA_FRAME_MAX - out_link_header(work, netif));
    return (mtu < room) ? mtu : room;
}

// --- step 1 and step 2, the path ----------------------------------------------

#if IDEMIP_ENABLE_IPV4

static Ip4PathArgs out_path_args(embed_u8 *work)
{
    const OutputBindArgs *const units = &OUT_CTX(work)->units;
    return (Ip4PathArgs){.netif = units->netif,
                         .loopif = units->loopif,
                         .ip4_addr = units->ip4_addr,
                         .ip4_route = units->ip4_route,
                         .now_ms = OUT_IO(work)->now_ms,
                         .on = (embed_u8)IDEMIP_PATH_NETIF_ANY};
}

// The path of one destination, in datagrams that a buffer of the ring has room for. unnumbered is a datagram that can
// go to a group before the interface has an address.
static IdemIpOutputError out_path(embed_u8 *work, const OutputPath4Args *ask, embed_bool unnumbered, Ip4Path *path)
{
    Ip4PathArgs args = out_path_args(work);
    args.dst = ask->dst;
    args.src = ask->src;
    args.tos = ask->tos;
    args.on = ask->netif;
    args.unnumbered = unnumbered;
    const IdemIpPathError error = ip4_path.choose(&args, path);
    const embed_u8 netif = path->netif; // none for a path that stays in this host
    if (error == IDEMIP_PATH_ERR_NONE && netif != IDEMIP_OUTPUT_NETIF_ANY)
    {
        path->mtu = out_room(work, netif, path->mtu);
        path->link_mtu = out_room(work, netif, path->link_mtu);
    }
    // The two lists have one order, which the asserts above hold.
    return (IdemIpOutputError)error;
}

static void out_report_path(OutputIo *io, const Ip4Path *path)
{
    io->path.src = path->src;
    io->path.next_hop = path->next_hop;
    io->path.mtu = path->mtu;
    io->path.netif = path->netif;
}

// The advice of another layer on a gateway, RFC 1122 sec 3.3.1.4. BUSY where no row goes through that address.
static IdemIpStatus out_advise(embed_u8 *work, embed_u32 gw, embed_u8 netif, IdemIpIp4Advice advice)
{
    embed_u8 *const table = OUT_CTX(work)->units.ip4_route;
    if (table == EMBED_NULL)
    {
        return IDEMIP_ERR;
    }
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(table);
    route->now_ms = OUT_IO(work)->now_ms;
    route->advise_args = (Ip4RouteAdviseArgs){.gw = gw, .netif = netif, .advice = advice};
    Ip4Route.advise(table);
    return route->status;
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

static void out_report_path6(OutputIo *io, const Ip6Path *path)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io->path.src6, .src = path->src, .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io->path.next_hop6, .src = path->next_hop, .bytes = IDEMIP_IP6_ADDR_LEN);
    io->path.hop_limit = path->hop_limit;
    io->path.mtu = path->mtu;
    io->path.netif = path->netif;
}

#endif // IDEMIP_ENABLE_IPV6

// --- the frames of one interface ---------------------------------------------

// The built frame of an interface, to its driver. True where the interface has no frame after it.
static embed_bool out_flush(embed_u8 *work, embed_u8 netif)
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
        out_if_count(work, netif, IDEMIP_STAT_IF_OUT_OCTETS, (embed_u32)row->f.held_len + IDEMIP_ETH_FCS_LEN);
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
static IdemIpStatus out_claim(embed_u8 *work, embed_u8 netif)
{
    embed_u8 *const dma = OUT_IF_AT(work, netif)->f.dma;
    if (!out_flush(work, netif))
    {
        return IDEMIP_BUSY;
    }
    Dma.tx_reap(dma);
    Dma.tx_take(dma);
    return IDEMIP_DMA_IO(dma)->status;
}

// The header of the link before the len octets that are in the claimed buffer, the pad behind them, and the post.
//
// RFC 1122 sec 2.3.3: "MUST be able to send and receive packets using RFC-894 encapsulation"
// RFC 8504 sec 4: "An IPv6 node MUST include support for one or more IPv6 link-layer specifications."
// RFC 7084 sec 4.2: "If the WAN interface supports Ethernet encapsulation, then the IPv6 CE router MUST support IPv6
// over Ethernet [RFC2464]."
static void out_emit(embed_u8 *work, embed_u8 netif, const embed_u8 *mac, embed_u16 type, embed_word len,
                     IdemIpPathCast cast)
{
    OutIfRow *const row = OUT_IF_AT(work, netif);
    const DmaIo *const dma = IDEMIP_DMA_IO(row->f.dma);
    embed_u8 *const frame = dma->buf;
    idemip_eth_build(frame, mac, out_netif(work, netif)->hwaddr, type);
    if (row->f.tagged)
    {
        embed_u8 *const vlan = OUT_CTX(work)->units.vlan;
        IDEMIP_VLAN_IO(vlan)->build_args = (VlanBuildArgs){.frame = frame, .type = type};
        IDEMIP_VLAN_IO(vlan)->tag_args = (VlanTagArgs){.vid = row->f.vid};
        Vlan.build(vlan);
    }
    // The pad of RFC 894 counts each octet behind the Ethernet header, the tag among them.
    // Explicit cast narrows a frame, which IDEMIP_DMA_FRAME_MAX bounds under 65536.
    const embed_word behind = (embed_word)(out_link_header(work, netif) - IDEMIP_ETH_HDR_LEN + len);
    // Explicit cast narrows the frame, which IDEMIP_DMA_FRAME_MAX bounds under 65536
    row->f.held_len = (embed_u16)(IDEMIP_ETH_HDR_LEN + idemip_eth_pad(frame, behind));
    row->f.held_index = dma->index;
    static const IdemIpStatsIfCounter by_cast[] = {[IDEMIP_PATH_UNICAST] = IDEMIP_STAT_IF_OUT_UCAST_PKTS,
                                                   [IDEMIP_PATH_GROUP] = IDEMIP_STAT_IF_OUT_MULTICAST_PKTS,
                                                   [IDEMIP_PATH_BROADCAST] = IDEMIP_STAT_IF_OUT_BROADCAST_PKTS};
    out_if_count(work, netif, by_cast[cast], 1u);
    (void)out_flush(work, netif);
}

// --- the rows ----------------------------------------------------------------

#if IDEMIP_ENABLE_IPV4 && (IDEMIP_ENABLE_IP4_DEAD_GATEWAY || IDEMIP_RUNS_SIXRD_IF)
static embed_u8 out_free_row(embed_u8 *work)
{
    embed_u8 unused = OUT_ROW_NONE;
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        unused = (OUT_ROW_AT(work, i)->f.state == OUT_STATE_FREE) ? i : unused;
    }
    return unused;
}
#endif

// How many datagrams came in since this one, itself among them. The order wraps, and the difference does not.
static embed_u32 out_age(embed_u8 *work, embed_u8 index)
{
    return OUT_CTX(work)->next_order - OUT_ROW_AT(work, index)->f.order;
}

static void out_discard(embed_u8 *work, embed_u8 index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    out_count(work, OUT_COUNTERS(row->f.version)->discards, 1u);
    row->f.state = OUT_STATE_FREE;
}

// No neighbor has the next hop. A datagram of another host stays for the message to its source (RFC 1812 sec 4.3.3.1).
static void out_fail(embed_u8 *work, embed_u8 index)
{
    out_discard(work, index);
#if IDEMIP_ENABLE_FORWARD && IDEMIP_ENABLE_ICMP_ERRORS
    OutRow *const row = OUT_ROW_AT(work, index);
    row->f.state = (row->f.from != IDEMIP_OUTPUT_NETIF_ANY) ? OUT_STATE_FAILED : OUT_STATE_FREE;
#endif
}

// RFC 4293 sec 5 counts each datagram, and each fragment, that goes to a lower layer.
//
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsOutTransmits MUST be counted here."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsOutMcastPkts MUST be counted here."
static void out_count_datagram(embed_u8 *work, embed_u8 version, embed_u32 len, IdemIpPathCast cast)
{
    const OutCounters *const counters = OUT_COUNTERS(version);
    out_count(work, counters->transmits, 1u);
    out_count(work, counters->octets, len);
    if (cast == IDEMIP_PATH_GROUP)
    {
        out_count(work, counters->mcast_pkts, 1u);
        out_count(work, counters->mcast_octets, len);
    }
    if (cast == IDEMIP_PATH_BROADCAST)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_BCAST_PKTS, 1u);
    }
}

static embed_u16 out_type(embed_u8 version)
{
    return (version == IDEMIP_IP6_VERSION) ? (embed_u16)IDEMIP_ETHERTYPE_IPV6 : (embed_u16)IDEMIP_ETHERTYPE_IPV4;
}

// The length of the datagram of a row, its header included.
static embed_u16 out_len(embed_u8 *work, embed_u8 index)
{
    const embed_u8 version = OUT_ROW_AT(work, index)->f.version;
    const embed_u8 *const dgram = OUT_DGRAM_AT(work, index);
    embed_u16 len = 0u;
#if IDEMIP_ENABLE_IPV4
    if (version == IDEMIP_IP4_VERSION)
    {
        len = idemip_ip4_total_len(dgram);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (version == IDEMIP_IP6_VERSION)
    {
        // Explicit cast narrows the length, which IDEMIP_OUTPUT_BYTES bounds at 65535
        len = (embed_u16)(IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(dgram));
    }
#endif
    return len;
}

// An older datagram on the same interface waits for the ring, so this one is not next.
static embed_bool out_behind(embed_u8 *work, embed_u8 index)
{
    const OutRow *const row = OUT_ROW_AT(work, index);
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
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
static void out_end_host(embed_u8 *work, embed_u8 index, embed_bool copy)
{
    if (copy)
    {
        OUT_ROW_AT(work, index)->f.state = OUT_STATE_FREE;
        return;
    }
    out_discard(work, index);
}

// A datagram to this host, into a region of the loopback interface. True where the row ended.
static embed_bool out_go_host(embed_u8 *work, embed_u8 index)
{
    embed_u8 *const loopif = OUT_CTX(work)->units.loopif;
    embed_u8 *const frame = OUT_FRAME_AT(work, index);
    const embed_u8 version = OUT_ROW_AT(work, index)->f.version;
    const embed_u16 len = out_len(work, index);
    const embed_u8 on = OUT_ROW_AT(work, index)->f.copy;
    const embed_bool copy = (embed_bool)(on != IDEMIP_OUTPUT_NETIF_ANY);
    if (loopif == EMBED_NULL)
    {
        out_end_host(work, index, copy);
        return EMBED_TRUE;
    }
    idemip_eth_build(frame, copy ? OUT_ROW_AT(work, index)->f.mac : g_out_no_mac,
                     copy ? out_netif(work, on)->hwaddr : g_out_no_mac, out_type(version));
    IDEMIP_LOOPIF_IO(loopif)->output_args =
        (LoopifOutputArgs){.frame = frame, .len = (embed_word)IDEMIP_ETH_HDR_LEN + len, .netif = on, .copy = copy};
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
    const embed_u8 netif = IDEMIP_LOOPIF_IO(loopif)->index;
    out_count_datagram(work, version, len, IDEMIP_PATH_HOST);
    out_if_count(work, netif, IDEMIP_STAT_IF_OUT_UCAST_PKTS, 1u);
    out_if_count(work, netif, IDEMIP_STAT_IF_OUT_OCTETS, (embed_u32)IDEMIP_ETH_HDR_LEN + len + IDEMIP_ETH_FCS_LEN);
    return EMBED_TRUE;
}

// What the resolution of a next hop has for its row.
EMBED_ENUM_BYTE(OutAnswer,
                OUT_ANSWER_NONE = 0, // none yet
                OUT_ANSWER_MAC,      // the hardware address, which is in the row now
                OUT_ANSWER_FAILED,   // no neighbor has the next hop
                OUT_ANSWER_ASK,      // the Neighbor Cache has to ask for it
);

#if IDEMIP_ENABLE_IPV4

// RFC 826.
//
// RFC 1042 sec 0: "must be done via the dynamic discovery procedure of the Address Resolution Protocol (ARP) [2]."
// RFC 1042 sec 0: "It must also use ARP to translate Internet addresses to IEEE 802 addresses when needed."
static OutAnswer out_ask4(embed_u8 *work, OutRow *row)
{
    embed_u8 *const arp = OUT_CTX(work)->units.arp;
    const embed_u32 now_ms = OUT_IO(work)->now_ms;
    IDEMIP_ARP_IO(arp)->now_ms = now_ms;
    // Explicit cast narrows the read to its width.
    IDEMIP_ARP_IO(arp)->resolve_args = (ArpResolveArgs){
        .ip = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = row->f.next_hop, .width = MMGR_ENDIAN_32),
        .netif = row->f.netif};
    ArpTable.resolve(arp);
    if (IDEMIP_ARP_IO(arp)->status == IDEMIP_OK)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->f.mac, .src = IDEMIP_ARP_IO(arp)->mac, .bytes = IDEMIP_MAC_LEN);
        return OUT_ANSWER_MAC;
    }
    return (now_ms - row->f.since_ms < (embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u) ? OUT_ANSWER_NONE
                                                                                   : OUT_ANSWER_FAILED;
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// The time that a resolution takes at most, for a packet that the Neighbor Cache has no place for.
#define OUT_ND6_WAIT_MS ((embed_u32)IDEMIP_ND6_MAX_MULTICAST_SOLICIT * IDEMIP_ND6_RETRANS_TIMER_MS)

#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD

// The state of the source address of a row, INVALID where this host does not have it.
static IdemIpNetifAddr6State out_source6(embed_u8 *work, embed_u8 index)
{
    embed_u8 *const table = OUT_CTX(work)->units.netif;
    NetifIo *const nf = IDEMIP_NETIF_IO(table);
    nf->addr6_args = (NetifAddr6Args){.addr = idemip_ip6_src(OUT_DGRAM_AT(work, index)), .tentative = EMBED_TRUE};
    NetifAddr6.find(table);
    return (nf->status == IDEMIP_OK) ? nf->addr6_state : IDEMIP_NETIF_ADDR6_INVALID;
}

// The hardware address of a default router into a row whose neighbor is not known. The router keeps the packet alive,
// and its Redirect names the neighbor. A probe that the choice asks for goes with the next packet. RFC 4429 sec 3.2:
// "It SHOULD forward the packet to a default router on the link in the hope that the packet will be redirected."
static embed_bool out_by_router(embed_u8 *work, OutRow *row)
{
    embed_u8 *const cache = OUT_CTX(work)->nd6[row->f.netif];
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    embed_u8 router[IDEMIP_IP6_ADDR_LEN];
    nd->router_args = (Nd6RouterArgs){.dst = row->f.next_hop, .share_key = OUT_CTX(work)->units.share_key};
    Nd6.router_select(cache);
    if (nd->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = router, .src = nd->next_hop, .bytes = IDEMIP_IP6_ADDR_LEN);
    nd->neighbor_args = (Nd6NeighborArgs){.addr = router};
    Nd6Cache.neighbor_find(cache);
    if (nd->status != IDEMIP_OK || nd->state == IDEMIP_ND6_INCOMPLETE)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->f.mac, .src = nd->lladdr, .bytes = IDEMIP_MAC_LEN);
    nd->neighbor_args.index = nd->neighbor;
    Nd6Cache.neighbor_used(cache);
    return EMBED_TRUE;
}

// What a packet does whose neighbor is not known, by the state of its source address.
// RFC 4429 sec 3.2: "When a node has a unicast packet to send from an Optimistic Address to a neighbor, but does not
// know the neighbor's link-layer address, it MUST NOT perform Address Resolution." RFC 4429 sec 3.2: "Otherwise, it
// SHOULD buffer the packet until DAD is complete."
static OutAnswer out_hold6(embed_u8 *work, embed_u8 index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    const IdemIpNetifAddr6State state = out_source6(work, index);
    if (state == IDEMIP_NETIF_ADDR6_OPTIMISTIC)
    {
        row->f.held = EMBED_TRUE;
        return out_by_router(work, row) ? OUT_ANSWER_MAC : OUT_ANSWER_NONE;
    }
    // Another node has the address, so no packet has it as a source any more (RFC 4862 sec 5.4.5).
    const embed_bool lost = (embed_bool)(row->f.held && state == IDEMIP_NETIF_ADDR6_INVALID);
    row->f.held = EMBED_FALSE;
    return lost ? OUT_ANSWER_FAILED : OUT_ANSWER_ASK;
}

#endif // IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD

// RFC 4861 sec 7.2.2: with no entry for the next hop, the sender creates one that is INCOMPLETE. The tick of that cache
// sends the solicitations. It deletes the entry after the last one, and that is the failure.
//
// RFC 4861 sec 7.2.2: "While waiting for address resolution to complete, the sender MUST, for each neighbor, retain a
// small queue of packets waiting for address resolution to complete."
// RFC 4861 sec 7.2.2: "The queue MUST hold at least one packet, and MAY contain more."
static OutAnswer out_ask6(embed_u8 *work, embed_u8 index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    embed_u8 *const cache = OUT_CTX(work)->nd6[row->f.netif];
    if (cache == EMBED_NULL)
    {
        return OUT_ANSWER_FAILED;
    }
    const embed_u32 now_ms = OUT_IO(work)->now_ms;
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    nd->tick_args.now_ms = now_ms;
    nd->neighbor_args = (Nd6NeighborArgs){.addr = row->f.next_hop, .state = IDEMIP_ND6_INCOMPLETE};
    Nd6Cache.neighbor_find(cache);
    if (nd->status == IDEMIP_OK && nd->state != IDEMIP_ND6_INCOMPLETE)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->f.mac, .src = nd->lladdr, .bytes = IDEMIP_MAC_LEN);
        // RFC 4861 sec 7.3.3: the first packet to a STALE neighbor starts the DELAY state.
        nd->neighbor_args.index = nd->neighbor;
        Nd6Cache.neighbor_used(cache);
        return OUT_ANSWER_MAC;
    }
    if (nd->status != IDEMIP_OK && row->f.asked)
    {
        return OUT_ANSWER_FAILED;
    }
#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
    if (nd->status != IDEMIP_OK)
    {
        const OutAnswer hold = out_hold6(work, index);
        if (hold != OUT_ANSWER_ASK)
        {
            return hold;
        }
    }
#endif
    if (nd->status != IDEMIP_OK)
    {
        Nd6Cache.neighbor_set(cache);
    }
    row->f.asked = (embed_bool)(nd->status == IDEMIP_OK);
    return (row->f.asked || now_ms - row->f.since_ms < OUT_ND6_WAIT_MS) ? OUT_ANSWER_NONE : OUT_ANSWER_FAILED;
}

// RFC 4861 sec 7.2.2: a packet that waited for no answer has a Destination Unreachable with code 3. Where the source of
// the packet is this host, the message takes the row of the packet and goes to the loopback interface. A resolution
// takes seconds, and each row has one message at most from it, which bounds the rate as RFC 4443 sec 2.4 (f) has it.
static void out_unreachable(embed_u8 *work, embed_u8 index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    const embed_u16 len = out_len(work, index);
    const embed_bool own = (embed_bool)(row->f.from == IDEMIP_OUTPUT_NETIF_ANY);
    out_fail(work, index);
    if (own && OUT_CTX(work)->units.loopif != EMBED_NULL && ip6_packet.unreachable(OUT_DGRAM_AT(work, index), len))
    {
        out_count_icmp(work, IDEMIP_IP6_VERSION, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE);
        row->f.cast = IDEMIP_PATH_HOST;
        row->f.netif = IDEMIP_OUTPUT_NETIF_ANY;
        row->f.state = OUT_STATE_SEND;
    }
}

#endif // IDEMIP_ENABLE_IPV6

// The hardware address of the next hop. True where the row left the wait: it has an answer, or it failed. RFC 826: "To
// actually transmit the Ethernet packet a 48.bit Ethernet address must be generated." It has some lower layer that
// "must consult the Address Resolution module (perhaps implemented in the Ethernet support module) to convert the
// <protocol type, target protocol address> pair to a 48.bit Ethernet address."
//
// RFC 1122 sec 2.3.3: "Address translation from Internet addresses to link-layer addresses on Ethernet and IEEE 802
// networks MUST be managed by the Address Resolution Protocol (ARP)."
// RFC 1122 sec 2.4: "The link layer MUST NOT report a Destination Unreachable error to IP solely because there is no
// ARP cache entry for a destination."
// RFC 1812 sec 3.3.2: "The link layer MUST NOT report a Destination Unreachable error to IP solely because there is no
// ARP cache entry for a destination; it SHOULD queue up to a small number of datagrams breifly while performing the ARP
// request/reply sequence"
static embed_bool out_resolve(embed_u8 *work, embed_u8 index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    OutAnswer answer = OUT_ANSWER_NONE;
#if IDEMIP_ENABLE_IPV4
    if (row->f.version == IDEMIP_IP4_VERSION)
    {
        answer = out_ask4(work, row);
        if (answer == OUT_ANSWER_FAILED)
        {
            // RFC 1122 sec 3.3.1.4: "Failure to ARP or to re-validate ARP mappings may be used as negative advice".
            // Explicit cast narrows the read to its width.
            (void)out_advise(
                work,
                (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = row->f.next_hop, .width = MMGR_ENDIAN_32),
                row->f.netif, IDEMIP_IP4_ADVICE_BAD);
            out_fail(work, index);
        }
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (row->f.version == IDEMIP_IP6_VERSION)
    {
        answer = out_ask6(work, index);
        if (answer == OUT_ANSWER_FAILED)
        {
            out_unreachable(work, index);
        }
    }
#endif
    if (answer == OUT_ANSWER_MAC)
    {
        row->f.state = OUT_STATE_SEND;
    }
    return (embed_bool)(answer != OUT_ANSWER_NONE);
}

// One frame of octets for the link, and what is left behind it.
typedef struct
{
    embed_u16 len;
    embed_bool split;
    embed_bool more;
} OutPart;

// The next fragment of a row, or the whole datagram, at a buffer of cap octets.
static OutPart out_part(embed_u8 *work, embed_u8 index, embed_u8 *at, embed_word cap)
{
    const embed_u8 version = OUT_ROW_AT(work, index)->f.version;
    embed_u8 *const frag = OUT_FRAG_AT(work, index);
    OutPart part;
    mmgr_buf_zero(&part, EMBED_SIZEOF(part));
#if IDEMIP_ENABLE_IPV4
    if (version == IDEMIP_IP4_VERSION)
    {
        Ip4FragIo *const next = IDEMIP_IP4_FRAG_IO(frag);
        next->next_args = (Ip4FragNextArgs){.out = at, .cap = cap};
        Ip4Frag.next(frag);
        part = (OutPart){.len = next->len, .split = next->split, .more = next->more};
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (version == IDEMIP_IP6_VERSION)
    {
        Ip6FragIo *const next = IDEMIP_IP6_FRAG_IO(frag);
        next->next_args = (Ip6FragNextArgs){.out = at, .cap = cap};
        Ip6Frag.next(frag);
        part = (OutPart){.len = next->len, .split = next->split, .more = next->more};
    }
#endif
    return part;
}

// The next fragment of a row, or the whole datagram, into the claimed buffer and out.
//
// RFC 8504 sec 5.1: "Nodes MUST always be able to send, receive, and process Fragment headers."
static void out_fragment(embed_u8 *work, embed_u8 index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    const OutCounters *const counters = OUT_COUNTERS(row->f.version);
    const embed_word header = out_link_header(work, row->f.netif);
    const OutPart part = out_part(work, index, IDEMIP_DMA_IO(OUT_IF_AT(work, row->f.netif)->f.dma)->buf + header,
                                  (embed_word)IDEMIP_DMA_FRAME_MAX - header);
    out_count_datagram(work, row->f.version, part.len, row->f.cast);
    if (part.split)
    {
        out_count(work, counters->frag_creates, 1u);
    }
    out_emit(work, row->f.netif, row->f.mac, out_type(row->f.version), part.len, row->f.cast);
    if (part.more)
    {
        return;
    }
    if (part.split)
    {
        out_count(work, counters->frag_oks, 1u);
    }
    if (row->f.copy == IDEMIP_OUTPUT_NETIF_ANY)
    {
        row->f.state = OUT_STATE_FREE;
        return;
    }
    // The link has it all, and the row goes on as a datagram to this host. No other one on the link waits behind it.
    row->f.cast = IDEMIP_PATH_HOST;
    row->f.netif = IDEMIP_OUTPUT_NETIF_ANY;
}

// How far a look at the rows came.
EMBED_ENUM_BYTE(OutStep,
                OUT_STEP_NONE, // nothing can go on
                OUT_STEP_FULL, // a row went on, and then its ring was full: no other look can do more
                OUT_STEP_DONE, // a row ended or left the link for this host, so the rows behind it can go on
);

#if IDEMIP_RUNS_SIXRD_IF
// The next fragment of a packet that is too long for the tunnel, with its IPv4 header, into a row of its own.
static OutStep out_split(embed_u8 *work, embed_u8 index);
#endif

// One row, as far as it goes now.
static OutStep out_go(embed_u8 *work, embed_u8 index)
{
    const OutRow *const row = OUT_ROW_AT(work, index);
#if IDEMIP_RUNS_SIXRD_IF
    if (row->f.state == OUT_STATE_TUNNEL)
    {
        return out_split(work, index);
    }
#endif
    if (row->f.cast == IDEMIP_PATH_HOST)
    {
        return out_go_host(work, index) ? OUT_STEP_DONE : OUT_STEP_NONE;
    }
    if (OUT_IF_AT(work, row->f.netif)->f.dma == EMBED_NULL || !out_usable(out_netif(work, row->f.netif)))
    {
        out_discard(work, index);
        return OUT_STEP_DONE;
    }
    if (row->f.state == OUT_STATE_RESOLVE && !out_resolve(work, index))
    {
        return OUT_STEP_NONE;
    }
    if (row->f.cast == IDEMIP_PATH_HOST)
    {
        // The message about a next hop that no neighbor has.
        (void)out_go_host(work, index);
        return OUT_STEP_DONE;
    }
    if (row->f.state != OUT_STATE_SEND)
    {
        // The next hop has no neighbor, and the row ended.
        return OUT_STEP_DONE;
    }
    if (out_behind(work, index))
    {
        return OUT_STEP_NONE;
    }
    OutStep step = OUT_STEP_NONE;
    while (row->f.state == OUT_STATE_SEND && row->f.cast != IDEMIP_PATH_HOST)
    {
        const IdemIpStatus room = out_claim(work, row->f.netif);
        if (room == IDEMIP_BUSY)
        {
            return step;
        }
        step = OUT_STEP_FULL;
        if (room != IDEMIP_OK)
        {
            out_discard(work, index);
            return OUT_STEP_DONE;
        }
        out_fragment(work, index);
    }
    if (row->f.state == OUT_STATE_SEND)
    {
        (void)out_go_host(work, index);
    }
    return OUT_STEP_DONE;
}

// Whether the datagram of a row can still go somewhere.
static embed_bool out_live(embed_u8 *work, embed_u8 index)
{
    const OutState state = OUT_ROW_AT(work, index)->f.state;
    return (embed_bool)(state == OUT_STATE_RESOLVE || state == OUT_STATE_SEND || state == OUT_STATE_TUNNEL);
}

// The oldest datagram whose age is below the limit.
static embed_u8 out_oldest(embed_u8 *work, embed_u32 below)
{
    embed_u8 oldest = OUT_ROW_NONE;
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        if (out_live(work, i) && out_age(work, i) < below &&
            (oldest == OUT_ROW_NONE || out_age(work, i) > out_age(work, oldest)))
        {
            oldest = i;
        }
    }
    return oldest;
}

// One look: the built frame of an interface, or the oldest datagram that can go on. A datagram with a full ring holds
// up no one of another interface, so the look goes on behind it.
static OutStep out_turn(embed_u8 *work)
{
    OutStep far = OUT_STEP_NONE;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        if (OUT_IF_AT(work, i)->f.held_len != 0u && out_flush(work, i))
        {
            return OUT_STEP_DONE;
        }
    }
    embed_u32 age = 0xFFFFFFFFu;
    embed_u8 at = out_oldest(work, age);
    while (at != OUT_ROW_NONE)
    {
        age = out_age(work, at);
        const OutStep step = out_go(work, at);
        if (step == OUT_STEP_DONE)
        {
            return OUT_STEP_DONE;
        }
        far = (step == OUT_STEP_FULL) ? OUT_STEP_FULL : far;
        at = out_oldest(work, age);
    }
    return far;
}

// Each datagram that can go on does, the oldest first. Each look but the last one ends a row, moves it
// from the link to this host or sends the built frame of an interface, so the looks end.
static void out_run(embed_u8 *work)
{
    OutStep step = OUT_STEP_DONE;
    while (step == OUT_STEP_DONE)
    {
        step = out_turn(work);
    }
}

// The row for a new datagram: the one that waits for the same hardware address, a free one, one that failed, or the
// oldest that waits.
static embed_u8 out_row(embed_u8 *work, const OutWay *way)
{
    embed_u8 unused = OUT_ROW_NONE;
    embed_u8 oldest = OUT_ROW_NONE;
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        const OutRow *const row = OUT_ROW_AT(work, i);
        const embed_bool ended = (embed_bool)!out_live(work, i);
        if (ended && (row->f.state == OUT_STATE_FREE || unused == OUT_ROW_NONE))
        {
            unused = i;
        }
        if (row->f.state != OUT_STATE_RESOLVE)
        {
            continue;
        }
        if (row->f.version == way->version && row->f.netif == way->netif &&
            idemip_bytes_eq(row->f.next_hop, way->next_hop, OUT_HOP_LEN))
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

// The row for a new datagram, which waits for its next hop or for the ring from now on. mac is the hardware address
// where no resolution is due.
static void out_start(embed_u8 *work, embed_u8 index, const OutWay *way, embed_u8 copy, const embed_u8 *mac)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    if (row->f.state == OUT_STATE_RESOLVE)
    {
        out_discard(work, index);
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->f.next_hop, .src = way->next_hop, .bytes = OUT_HOP_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->f.mac, .src = mac, .bytes = IDEMIP_MAC_LEN);
    row->f.since_ms = OUT_IO(work)->now_ms;
    row->f.order = OUT_CTX(work)->next_order++;
    row->f.netif = way->netif;
    row->f.version = way->version;
    row->f.asked = EMBED_FALSE;
    row->f.held = EMBED_FALSE;
    row->f.copy = copy;
    row->f.from = IDEMIP_OUTPUT_NETIF_ANY;
    row->f.cast = way->cast;
    row->f.state = (way->cast == IDEMIP_PATH_UNICAST) ? OUT_STATE_RESOLVE : OUT_STATE_SEND;
}

#if IDEMIP_ENABLE_IPV4

static OutWay out_way4(const Ip4Path *path)
{
    OutWay way = {.netif = path->netif, .version = IDEMIP_IP4_VERSION, .cast = path->cast};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = way.next_hop, .val = path->next_hop, .width = MMGR_ENDIAN_32);
    return way;
}

// --- step 3, the header ------------------------------------------------------

// RFC 6864 sec 4.1: an atomic datagram can have any value. sec 4.3 has each other one with a value of its own.
// RFC 6864 sec 4.1: "The IPv4 ID field MUST NOT be used for purposes other than fragmentation and reassembly."
// RFC 6864 sec 4.2: "The IPv4 ID of non-atomic datagrams MUST NOT be reused when sending a copy of an earlier
// non-atomic datagram." RFC 6864 sec 4.3: "Sources emitting non-atomic datagrams MUST NOT repeat IPv4 ID values within
// one MDL for a given source address/destination address/protocol tuple."
static IdemIpStatus out_identify(embed_u8 *work, embed_bool atomic, embed_u16 *ident)
{
    *ident = 0u;
    if (atomic)
    {
        return IDEMIP_OK;
    }
#if IDEMIP_ENABLE_IP4_IDENT
    embed_u8 *const source = OUT_CTX(work)->units.ip4_ident;
    IDEMIP_IP4_IDENT_IO(source)->now_ms = OUT_IO(work)->now_ms;
    Ip4Ident.take(source);
    *ident = IDEMIP_IP4_IDENT_IO(source)->id;
    return IDEMIP_IP4_IDENT_IO(source)->status;
#else
    *ident = OUT_CTX(work)->ident++;
    return IDEMIP_OK;
#endif
}

// The Total Length is the header and the payload of the caller, and nothing more. RFC 3828 sec 3.4: "The sender IP
// module MUST NOT pad the IP payload with extra octets".
//
// RFC 791 sec 3.1: "Bit 0: reserved, must be zero"
//
// RFC 791 sec 3.2: "it must be careful to send well-formed datagrams"
// RFC 1122 sec 3.2.1.6: "The IP layer MUST provide a means for the transport layer to set the TOS field of every
// datagram that is sent; the default is all zero bits."
// RFC 1122 sec 3.2.1.7: "The IP layer MUST provide a means for the transport layer to set the TTL field of every
// datagram that is sent."
// RFC 1122 sec 3.2.1.8: "There MUST be a means for the transport layer to specify IP options to be included in
// transmitted IP datagrams (see Section 3.4)."
// RFC 1122 sec 3.2.1.8: "A host MUST support originating a source route and MUST be able to act as the final
// destination of a source route."
// RFC 1122 sec 4.1.3.2: "An application MUST be able to specify IP options to be sent in its UDP datagrams, and UDP
// MUST pass these options to the IP layer."
// RFC 1812 sec 4.2.2.3: "A router MUST NOT set either of these bits to one in datagrams originated by the router."
// RFC 1812 sec 4.2.2.9: "A router MUST NOT originate or forward a datagram with a Time-to-Live (TTL) value of zero."
// RFC 1812 sec 4.2.2.9: "the IP layer MUST provide a means for the transport layer to set the TTL field of every
// datagram that is sent."
// RFC 1812 sec 4.3.2.2: "When originating an ICMP message, the router MUST initialize the TTL."
// RFC 4821 sec 9: "If these are IPv4 packets, they MUST have the DF bit set."
// RFC 8899 sec 3: "In IPv4, a probe packet MUST be sent with the Don't Fragment (DF) bit set in the IP header and
// without network layer endpoint fragmentation."
//
// RFC 1108 sec 2: "Some security systems require this to be the first option if more than one option is carried in the
// IP header"
static void out_build(embed_u8 *work, embed_u8 *dgram, const Ip4Path *path, const OutputSend4Args *args,
                      embed_u16 ident, const OutLabel *label)
{
    const embed_word hdr_len = (embed_word)IDEMIP_IPV4_HDR_LEN + args->options_len;
    // RFC 1112 sec 6.1 has the default for a group at 1, "so that an explicit choice is required to multicast beyond a
    // single network".
    const embed_u8 usual = (path->cast == IDEMIP_PATH_GROUP) ? 1u : (embed_u8)IDEMIP_IP_DEFAULT_TTL;
    // Explicit cast narrows the length, which IDEMIP_OUTPUT_BYTES bounds at 65535
    const IdemIpIp4Fields fields = {.tos = args->tos,
                                    .total_len = (embed_u16)(hdr_len + args->payload_len),
                                    .id = ident,
                                    .flags_frag = (args->df || args->probe) ? (embed_u16)IDEMIP_IP4_FLAG_DF : 0u,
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
        idemip_ip4_set_ver_ihl(dgram, (embed_u8)(hdr_len >> IDEMIP_IP4_IHL_SHIFT));
        idemip_ip4_recksum(dgram);
    }
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // The option has the destination, and the Destination Address the first gateway.
    if (args->route != EMBED_NULL && args->route->count != 0u)
    {
        const Ip4RouteWriteArgs write = {.hdr = dgram, .route = args->route};
        (void)ip4_source_route.write(&write);
    }
#endif
#if IDEMIP_ENABLE_IP4_SECURITY
    if (label->len != 0u)
    {
        (void)ip4_security.write(dgram, &label->label);
    }
#else
    (void)label;
#endif
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    // RFC 1122 sec 3.2.2.6. The clock of this host is one from its start, so RFC 791 sec 3.1 has the high order bit
    // set. Options that have no place behind a source route stay out, and the reply goes without them.
    if (args->request != EMBED_NULL)
    {
        const Ip4OptionReplyArgs reply = {.request = args->request,
                                          .hdr = dgram,
                                          .netif = OUT_CTX(work)->units.netif,
                                          .addr = path->src,
                                          .timestamp = OUT_IO(work)->now_ms | OUT_TIMESTAMP_OTHER_CLOCK,
                                          .stamped = args->stamped};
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
    const embed_bool payload_ok = (embed_bool)(args->payload != EMBED_NULL || args->payload_len == 0u);
    const embed_bool options_ok =
        (embed_bool)(args->options_len == 0u || (args->options != EMBED_NULL && args->options_len <= OUT_OPTIONS_MAX &&
                                                 (args->options_len & ((1u << IDEMIP_IP4_IHL_SHIFT) - 1u)) == 0u));
    const embed_bool netif_ok =
        (embed_bool)(args->netif == IDEMIP_OUTPUT_NETIF_ANY || args->netif < IDEMIP_NETIF_COUNT);
    return (embed_bool)(payload_ok && options_ok && netif_ok);
}

// A datagram that IP took and could not send. RFC 4293 sec 5 has it in the requests too.
static void out_refuse(embed_u8 *work, IdemIpOutputError error, IdemIpStatsCounter id)
{
    out_count(work, IDEMIP_STAT_IP4_OUT_REQUESTS, 1u);
    out_count(work, id, 1u);
    OUT_IO(work)->error = error;
}

// RFC 1112 sec 6.2: the interface that this host has a copy of the datagram for, or IDEMIP_OUTPUT_NETIF_ANY. sec 7.2
// has each host in the all-hosts group, which the group table has no row for. RFC 9776 sec 3.2 has the source in a
// membership.
//
// RFC 1112 sec 6.2: "a copy of the outgoing datagram must be looped-back for local delivery, unless inhibited by the
// sender."
static embed_u8 out_copy(embed_u8 *work, const Ip4Path *path, embed_bool inhibited)
{
    const OutputBindArgs *const units = &OUT_CTX(work)->units;
    if (path->cast != IDEMIP_PATH_GROUP || inhibited || units->loopif == EMBED_NULL)
    {
        return IDEMIP_OUTPUT_NETIF_ANY;
    }
    if (path->next_hop == IDEMIP_IGMP_ALL_SYSTEMS)
    {
        return path->netif;
    }
    if (units->igmp == EMBED_NULL)
    {
        return IDEMIP_OUTPUT_NETIF_ANY;
    }
    IgmpIo *const groups = IDEMIP_IGMP_IO(units->igmp);
    groups->group_args = (IgmpGroupArgs){.group = path->next_hop, .source = path->src, .netif = path->netif};
    Igmp.find(units->igmp);
    return (groups->status == IDEMIP_OK) ? path->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY;
}

#if IDEMIP_ENABLE_IP4_SECURITY

// RFC 1108 sec 2.7.3 has a cache of the destinations that asked for a label, and "use of a timer and activity flag may
// be appropriate" there. Each use starts the time of a row again.
static OutLabelled *out_labelled(embed_u8 *work, embed_u32 dst)
{
    OutLabelled *const rows = OUT_CTX(work)->labelled;
    const embed_u32 now_ms = OUT_IO(work)->now_ms;
    for (embed_u8 i = 0u; i < IDEMIP_IP4_SECURITY_DESTS; i++)
    {
        if (rows[i].dst == dst && now_ms - rows[i].used_ms < IDEMIP_IP4_SECURITY_DEST_S * 1000u)
        {
            rows[i].used_ms = now_ms;
            return &rows[i];
        }
    }
    return EMBED_NULL;
}

static void out_label_dst(embed_u8 *work, embed_u32 dst)
{
    OutLabelled *const rows = OUT_CTX(work)->labelled;
    const embed_u32 now_ms = OUT_IO(work)->now_ms;
    if (out_labelled(work, dst) != EMBED_NULL)
    {
        return;
    }
    embed_u8 oldest = 0u;
    for (embed_u8 i = 1u; i < IDEMIP_IP4_SECURITY_DESTS; i++)
    {
        const embed_bool older = (embed_bool)(now_ms - rows[i].used_ms > now_ms - rows[oldest].used_ms);
        oldest = (rows[oldest].dst != 0u && (rows[i].dst == 0u || older)) ? i : oldest;
    }
    rows[oldest] = (OutLabelled){.dst = dst, .used_ms = now_ms};
}

static embed_bool out_same_label(const Ip4SecurityLabel *one, const Ip4SecurityLabel *other)
{
    return (embed_bool)(one->level == other->level && one->authority == other->authority);
}

#endif // IDEMIP_ENABLE_IP4_SECURITY

// The label of a datagram, and whether its header has the option. A header has none only where the link reads the same
// label from its absence.
//
// RFC 1108 sec 2.7: "In general, systems which process classified data must generate this option for transmitted
// datagrams."
// RFC 1108 sec 2.5: "indicates whether all datagrams transmitted via this network port must contain a Basic Security
// Option."
// RFC 1108 sec 2.7.3: "If a port is configured to allow both labelled and unlabelled datagrams
// (PORT-BSO-REQUIRED-TRANSMIT = FALSE) to be transmitted, the question arises as to whether a label should be affixed."
// RFC 1108 sec 2.7.3: "no datagram shall be transmitted with a Basic Security Option the value of which is outside of
// the range for which the system is configured."
// RFC 1108 sec 2.7.3: "this RFC recommends that the default be transmission of unlabelled datagrams."
// RFC 1108 sec 2.7.3: "the originator can respond by labelling successive packets transmitted to this destination."
static IdemIpOutputError out_label(embed_u8 *work, const Ip4Path *path, const OutputSend4Args *args, OutLabel *out)
{
    mmgr_buf_zero(out, EMBED_SIZEOF(*out));
#if IDEMIP_ENABLE_IP4_SECURITY
    const Ip4SecurityPort *const port = out_netif(work, path->netif)->security;
    const embed_bool named = (embed_bool)(args->label.level != 0u);
    if (port == EMBED_NULL)
    {
        return named ? IDEMIP_OUTPUT_ERR_SECURITY : IDEMIP_OUTPUT_ERR_NONE;
    }
    const Ip4SecurityLabel error = {.authority = port->authority_error, .level = port->level_min};
    const Ip4SecurityLabel usual = named ? args->label : port->implicit;
    out->label = args->label_error ? error : usual;
    if (!ip4_security.may_send(port, &out->label) || ip4_security.holds(args->options, args->options_len))
    {
        return IDEMIP_OUTPUT_ERR_SECURITY;
    }
    if (port->required_transmit || args->label_error || !out_same_label(&out->label, &port->implicit) ||
        out_labelled(work, args->dst) != EMBED_NULL)
    {
        // Explicit cast narrows the length, which is 8 at most
        out->len = (embed_u8)ip4_security.len(&out->label);
    }
#else
    (void)work;
    (void)path;
    (void)args;
#endif
    return IDEMIP_OUTPUT_ERR_NONE;
}

// The datagram into its row, and the hardware address where no resolution is due.
//
// RFC 1122 sec 3.3.7: "A host SHOULD support local IP multicasting on all connected networks for which a mapping from
// Class D IP addresses to link-layer addresses has been specified"
// RFC 1812 sec 4.2.3.2: "An IP router SHOULD support local IP multicasting on all connected networks."
// RFC 1812 sec 4.2.3.2: "it SHOULD use that mapping, and MAY be configurable to use the link layer broadcast instead."
// RFC 1812 sec 5.3.4: "When a router sends a packet as a Link Layer broadcast, the IP destination address MUST be a
// legal IP broadcast or IP multicast address."
// RFC 4821 sec 8: "they SHOULD be fragmented to the Path MTU in the host IP layer even if they are smaller than the MTU
// of the first link, directly attached to the host."
static void out_place(embed_u8 *work, embed_u8 index, const Ip4Path *path, const OutputSend4Args *args, embed_u16 ident,
                      const OutLabel *label)
{
    const OutputCtx *const ctx = OUT_CTX(work);
    embed_u8 *const dgram = OUT_DGRAM_AT(work, index);
    const embed_u8 *mac = g_out_broadcast;
    if (path->cast == IDEMIP_PATH_GROUP)
    {
        IDEMIP_IP4_ADDR_IO(ctx->units.ip4_addr)->mcast_args.group = path->next_hop;
        Ip4Addr.mcast_mac(ctx->units.ip4_addr);
        mac = IDEMIP_IP4_ADDR_IO(ctx->units.ip4_addr)->mac;
    }
    const OutWay way = out_way4(path);
    out_start(work, index, &way, out_copy(work, path, args->no_copy), mac);
    out_build(work, dgram, path, args, ident, label);
    // send4 refused each datagram that a begin refuses: the header is one from above, and the MTU is long enough.
    embed_u8 *const frag = OUT_FRAG_AT(work, index);
    Ip4Frag.clear(frag);
    IDEMIP_IP4_FRAG_IO(frag)->begin_args =
        (Ip4FragBeginArgs){.dgram = dgram, .len = idemip_ip4_total_len(dgram), .mtu = path->mtu};
    Ip4Frag.begin(frag);
}

#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY

// The Identifier of each probe. RFC 792 has a host use it to match a reply, and the source address does that here.
#define OUT_PROBE_ID 0x4757u

// RFC 1122 sec 3.3.1.4: "the IP layer would send a ping to the gateway, followed immediately by the datagram." A probe
// takes no row from a datagram, so with none free a later datagram asks for it again. A gateway with no hardware
// address gets an ARP REQUEST in place of the Echo Request, and no answer to that counts as well.
static void out_probe(embed_u8 *work, embed_u32 gw, embed_u8 netif)
{
    OutputCtx *const ctx = OUT_CTX(work);
    const embed_u8 index = out_free_row(work);
    const NetifIo *const nf = out_netif_near(work, netif, gw);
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
    embed_u8 message[IDEMIP_ICMP_ECHO_HDR_LEN];
    idemip_icmp_build_echo(message, (embed_u8)IDEMIP_ICMP_ECHO, (embed_u16)OUT_PROBE_ID, ctx->probes++,
                           EMBED_SIZEOF(message));
    const Ip4Path path = {.src = nf->addr, .next_hop = gw, .mtu = nf->mtu, .netif = netif, .cast = IDEMIP_PATH_UNICAST};
    const OutputSend4Args echo = {.payload = message,
                                  .payload_len = EMBED_SIZEOF(message),
                                  .dst = gw,
                                  .proto = IDEMIP_IP4_PROTO_ICMP,
                                  .df = EMBED_TRUE};
    OutLabel label;
    // It has the implicit label, which the parameters of each interface let out.
    (void)out_label(work, &path, &echo, &label);
    out_count_icmp(work, IDEMIP_IP4_VERSION, (embed_u8)IDEMIP_ICMP_ECHO);
    out_place(work, index, &path, &echo, 0u, &label);
    out_run(work);
}

#endif // IDEMIP_ENABLE_IP4_DEAD_GATEWAY

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// --- the packets of IPv6 -----------------------------------------------------

// RFC 2464 sec 7.
//
// RFC 1122 sec 3.3.7: "A host SHOULD support local IP multicasting on all connected networks"
// RFC 1812 sec 4.2.3.2: "An IP router SHOULD support local IP multicasting on all connected networks."
// RFC 1812 sec 4.2.3.2: "it SHOULD use that mapping, and MAY be configurable to use the link layer broadcast instead."
// RFC 1812 sec 5.3.4: "When a router sends a packet as a Link Layer broadcast, the IP destination address MUST be a
// legal IP broadcast or IP multicast address."
static void out_group_mac(embed_u8 *mac, const embed_u8 *group)
{
    mac[0] = IDEMIP_ETHIP6_MCAST_0;
    mac[1] = IDEMIP_ETHIP6_MCAST_1;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac + IDEMIP_ETHIP6_MCAST_PREFIX_LEN,
               .src = group + IDEMIP_IP6_ADDR_LEN - IDEMIP_ETHIP6_MCAST_TAIL_LEN,
               .bytes = IDEMIP_ETHIP6_MCAST_TAIL_LEN);
}

// The state of one place of an interface, whose address is then in the interface table's operand block.
static IdemIpNetifAddr6State out_addr6(embed_u8 *work, embed_u8 netif, embed_u8 slot)
{
    embed_u8 *const table = OUT_CTX(work)->units.netif;
    NetifIo *const nf = IDEMIP_NETIF_IO(table);
    nf->addr6_args = (NetifAddr6Args){.index = netif, .slot = slot};
    NetifAddr6.get(table);
    return (nf->status == IDEMIP_OK) ? nf->addr6_state : IDEMIP_NETIF_ADDR6_INVALID;
}

// RFC 4291 sec 2.8: each host is in the all-nodes group and in the solicited-node group of each of its addresses. The
// group table has the others, with the source in a membership (RFC 9777 sec 4.2).
static embed_bool out_member6(embed_u8 *work, const Ip6Path *path)
{
    const OutputBindArgs *const units = &OUT_CTX(work)->units;
    if (idemip_ip6_addr_is_all_nodes(path->next_hop))
    {
        return EMBED_TRUE;
    }
    for (embed_u8 slot = 0u; slot < IDEMIP_IP6_ADDRESSES; slot++)
    {
        if (out_addr6(work, path->netif, slot) != IDEMIP_NETIF_ADDR6_INVALID)
        {
            embed_u8 group[IDEMIP_IP6_ADDR_LEN];
            idemip_ip6_addr_solicited(group, IDEMIP_NETIF_IO(units->netif)->addr6);
            if (idemip_bytes_eq(group, path->next_hop, IDEMIP_IP6_ADDR_LEN))
            {
                return EMBED_TRUE;
            }
        }
    }
    if (units->mld6 == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    Mld6Io *const groups = IDEMIP_MLD6_IO(units->mld6);
    groups->group_args = (Mld6GroupArgs){.group = path->next_hop, .source = path->src, .netif = path->netif};
    Mld6.find(units->mld6);
    return (embed_bool)(groups->status == IDEMIP_OK);
}

static embed_bool out_link_message(embed_u8 type)
{
    return (embed_bool)(idemip_icmp6_is_nd(type) || idemip_icmp6_is_mld(type) || type == IDEMIP_ICMP6_MLD2_REPORT);
}

// RFC 3493 sec 5.2: the interface that this host has a copy of the packet for, or IDEMIP_OUTPUT_NETIF_ANY. A message of
// Neighbor Discovery or MLD has none, because this host is no other node of the link.
static embed_u8 out_copy6(embed_u8 *work, const Ip6Path *path, const OutputSend6Args *args)
{
    const embed_bool link_message = (embed_bool)(args->proto == IDEMIP_IP6_NH_ICMPV6 && args->payload_len != 0u &&
                                                 out_link_message(args->payload[0]));
    if (path->cast != IDEMIP_PATH_GROUP || args->no_copy || link_message || OUT_CTX(work)->units.loopif == EMBED_NULL)
    {
        return IDEMIP_OUTPUT_NETIF_ANY;
    }
    return out_member6(work, path) ? path->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY;
}

// RFC 8200 sec 4.5 has an Identification for each packet that goes in fragments. False where the unit of it has no key.
static embed_bool out_identify6(embed_u8 *work, embed_bool divide, embed_u32 *ident)
{
    *ident = 0u;
    if (!divide)
    {
        return EMBED_TRUE;
    }
#if IDEMIP_ENABLE_IP6_IDENT
    embed_u8 *const source = OUT_CTX(work)->units.ip6_ident;
    Ip6Ident.take(source);
    *ident = IDEMIP_IP6_IDENT_IO(source)->ident;
    return (embed_bool)(IDEMIP_IP6_IDENT_IO(source)->status == IDEMIP_OK);
#else
    *ident = OUT_CTX(work)->ident6++;
    return EMBED_TRUE;
#endif
}

// The source of a solicitation about the target. RFC 4861 sec 7.2.2: "If the source address of the packet prompting the
// solicitation is the same as one of the addresses assigned to the outgoing interface, that address SHOULD be placed in
// the IP Source Address of the outgoing solicitation." RFC 4429 sec 3.2 has an Optimistic Address as no source of one.
// RFC 4429 sec 3.2: "A node MUST NOT use an Optimistic Address as the source address of a Neighbor Solicitation."
static embed_bool out_solicitor(embed_u8 *work, embed_u8 netif, const embed_u8 *target, embed_u8 *src)
{
    const embed_u8 *wanted = EMBED_NULL;
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        const OutRow *const row = OUT_ROW_AT(work, i);
        if (row->f.state == OUT_STATE_RESOLVE && row->f.version == IDEMIP_IP6_VERSION && row->f.netif == netif &&
            idemip_bytes_eq(row->f.next_hop, target, IDEMIP_IP6_ADDR_LEN))
        {
            wanted = idemip_ip6_src(OUT_DGRAM_AT(work, i));
        }
    }
    embed_bool found = EMBED_FALSE;
    for (embed_u8 slot = 0u; slot < IDEMIP_IP6_ADDRESSES; slot++)
    {
        const IdemIpNetifAddr6State state = out_addr6(work, netif, slot);
        if (state != IDEMIP_NETIF_ADDR6_PREFERRED && state != IDEMIP_NETIF_ADDR6_DEPRECATED)
        {
            continue;
        }
        const embed_u8 *const own = IDEMIP_NETIF_IO(OUT_CTX(work)->units.netif)->addr6;
        if (!found || (wanted != EMBED_NULL && idemip_bytes_eq(own, wanted, IDEMIP_IP6_ADDR_LEN)))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = src, .src = own, .bytes = IDEMIP_IP6_ADDR_LEN);
            found = EMBED_TRUE;
        }
    }
    return found;
}

// One Neighbor Solicitation, straight into the ring. mac is null for one to the solicited-node group.
static IdemIpStatus out_solicit(embed_u8 *work, embed_u8 netif, const embed_u8 *target, const embed_u8 *mac)
{
    embed_u8 *const dma = OUT_IF_AT(work, netif)->f.dma;
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    if (dma == EMBED_NULL || !out_usable(out_netif(work, netif)) || !out_solicitor(work, netif, target, src))
    {
        return IDEMIP_ERR;
    }
    const IdemIpStatus room = out_claim(work, netif);
    if (room != IDEMIP_OK)
    {
        return room;
    }
    const embed_bool probe = (embed_bool)(mac != EMBED_NULL);
    embed_u8 *const packet = IDEMIP_DMA_IO(dma)->buf + out_link_header(work, netif);
    const embed_word len = ip6_packet.solicitation(packet, src, target, out_netif(work, netif)->hwaddr, probe);
    embed_u8 group_mac[IDEMIP_MAC_LEN];
    out_group_mac(group_mac, idemip_ip6_dst(packet));
    const IdemIpPathCast cast = probe ? IDEMIP_PATH_UNICAST : IDEMIP_PATH_GROUP;
    out_count_icmp(work, IDEMIP_IP6_VERSION, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT);
    // Explicit cast narrows the length of a packet of 72 octets
    out_count_datagram(work, IDEMIP_IP6_VERSION, (embed_u32)len, cast);
    out_emit(work, netif, probe ? mac : group_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6, len, cast);
    return IDEMIP_OK;
}

// The tables of an IPv6 path.
static Ip6PathArgs out_path6_args(embed_u8 *work)
{
    const OutputCtx *const ctx = OUT_CTX(work);
    return (Ip6PathArgs){.netif = ctx->units.netif,
                         .select = ctx->units.ip6_select,
                         .loopif = ctx->units.loopif,
                         .nd6 = ctx->nd6,
#if IDEMIP_RUNS_IP6_SUBNETS
                         .subnets = ctx->units.ip6_subnets,
#endif
                         .now_ms = OUT_IO(work)->now_ms,
                         .share_key = ctx->units.share_key,
                         .on = IDEMIP_OUTPUT_NETIF_ANY};
}

// The probe of a router, whose minute starts now. One that finds no room in the ring goes with a later packet.
static void out_probe6(embed_u8 *work, embed_u8 netif, const embed_u8 *router)
{
    embed_u8 *const cache = OUT_CTX(work)->nd6[netif];
    if (out_solicit(work, netif, router, EMBED_NULL) == IDEMIP_OK)
    {
        IDEMIP_ND6_IO(cache)->tick_args.now_ms = OUT_IO(work)->now_ms;
        IDEMIP_ND6_IO(cache)->router_args = (Nd6RouterArgs){.addr = router};
        Nd6.router_probed(cache);
    }
}

// RFC 4191 sec 3.5 has one solicitation for a better router that is not reachable. The path is in the Destination Cache
// from now on and has no other probe, so the solicitation goes with the choice.
// RFC 4191 sec 3.5: "A host MUST NOT probe a router's reachability in the absence of useful traffic that the host would
// have sent to the router if it were reachable."
static IdemIpOutputError out_path6(embed_u8 *work, const OutputPath6Args *ask, Ip6Path *path)
{
    Ip6PathArgs args = out_path6_args(work);
    args.dst = ask->dst;
    args.src = ask->src;
    args.on = ask->netif;
    args.neighbor = ask->neighbor;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    args.prefer = ask->prefer;
#endif
    const IdemIpPathError error = ip6_path.choose(&args, path);
    const embed_u8 netif = path->netif; // none for a path that stays in this host
    if (error == IDEMIP_PATH_ERR_NONE && netif < IDEMIP_NETIF_COUNT)
    {
        path->mtu = out_room(work, netif, path->mtu);
        path->link_mtu = out_room(work, netif, path->link_mtu);
        if (path->probed)
        {
            out_probe6(work, netif, path->probe);
        }
    }
    // The two lists have one order, which the asserts above hold.
    return (IdemIpOutputError)error;
}

static OutWay out_way6(const Ip6Path *path)
{
    OutWay way = {.netif = path->netif, .version = IDEMIP_IP6_VERSION, .cast = path->cast};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = way.next_hop, .src = path->next_hop, .bytes = IDEMIP_IP6_ADDR_LEN);
    return way;
}

// The packet of send6, and the octets of its upper-layer header.
//
// RFC 8504 sec 5.1: "All nodes SHOULD support the setting and use of the IPv6 Flow Label field as defined in the IPv6
// Flow Label specification [RFC6437]."
// RFC 8504 sec 5.12: "Nodes SHOULD support ECN [RFC3168] by implementing an interface for the upper layer to access and
// by setting the ECN bits in the IP header."
static embed_u16 out_build6(embed_u8 *work, const Ip6Path *path, embed_u32 label, embed_u8 *dgram)
{
    const OutputSend6Args *const args = &OUT_IO(work)->send6_args;
    const Ip6PacketArgs packet = {.payload = args->payload,
                                  .ext = args->ext,
                                  .src = path->src,
                                  .dst = args->dst,
                                  .flow_label = label,
                                  .payload_len = args->payload_len,
                                  .ext_len = args->ext_len,
                                  .ext_type = args->ext_type,
                                  .proto = args->proto,
                                  .traffic_class = args->traffic_class,
                                  .hop_limit = (args->hop_limit != 0u) ? args->hop_limit : path->hop_limit};
    ip6_packet.build(&packet, dgram);
    return ip6_packet.upper_len(&packet);
}

static void out_place6(embed_u8 *work, embed_u8 index, const OutWay *way, const Ip6Path *path, embed_u32 label,
                       embed_u32 ident)
{
    const OutputSend6Args *const args = &OUT_IO(work)->send6_args;
    embed_u8 mac[IDEMIP_MAC_LEN];
    out_group_mac(mac, path->next_hop);
    out_start(work, index, way, out_copy6(work, path, args), mac);
    embed_u8 *const dgram = OUT_DGRAM_AT(work, index);
    const embed_u16 upper_len = out_build6(work, path, label, dgram);
    // send6 refused each packet that a begin refuses: the headers are valid, and the MTU is 1280 at least.
    embed_u8 *const frag = OUT_FRAG_AT(work, index);
    Ip6Frag.clear(frag);
    IDEMIP_IP6_FRAG_IO(frag)->begin_args = (Ip6FragBeginArgs){
        .pkt = dgram, .len = out_len(work, index), .ident = ident, .mtu = path->mtu, .upper_hdr_len = upper_len};
    Ip6Frag.begin(frag);
}

// A packet that IP took and could not send, as out_refuse has it.
static void out_refuse6(embed_u8 *work, IdemIpOutputError error, IdemIpStatsCounter id)
{
    out_count(work, IDEMIP_STAT_IP6_OUT_REQUESTS, 1u);
    out_count(work, id, 1u);
    OUT_IO(work)->error = error;
}

#endif // IDEMIP_ENABLE_IPV6

// --- the entries -------------------------------------------------------------

void idemip_output_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    mmgr_buf_zero(work + IDEMIP_OUTPUT_OFF_CTX, IDEMIP_OUTPUT_OFF_DATA - IDEMIP_OUTPUT_OFF_CTX);
    OUT_CTX(work)->ready = OUTPUT_READY;
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = IDEMIP_OK;
}

void idemip_output_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputBindArgs *const units = &io->bind_args;
    out_reset(io);
    if (!out_ready(work) || units->netif == EMBED_NULL)
    {
        return;
    }
#if IDEMIP_ENABLE_IPV4
    if (units->arp == EMBED_NULL || units->ip4_addr == EMBED_NULL)
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_IDENT
    if (units->ip4_ident == EMBED_NULL)
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_IDENT
    if (units->ip6_select != EMBED_NULL && units->ip6_ident == EMBED_NULL)
    {
        return;
    }
#endif
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &OUT_CTX(work)->units, .src = units,
               .bytes = EMBED_SIZEOF(OUT_CTX(work)->units));
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = IDEMIP_OK;
}

void idemip_output_if_bind(embed_u8 *work)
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
    if (args->tagged &&
        (OUT_CTX(work)->units.vlan == EMBED_NULL || args->vid == 0u || args->vid >= IDEMIP_VLAN_VID_RESERVED))
    {
        return;
    }
    OUT_IF_AT(work, args->index)->f.dma = args->dma;
#if IDEMIP_ENABLE_IPV6
    OUT_CTX(work)->nd6[args->index] = args->nd6;
#endif
#if IDEMIP_RUNS_DSLITE_IF
    OUT_CTX(work)->dslite[args->index] = args->dslite;
#endif
    OUT_IF_AT(work, args->index)->f.vid = args->vid;
    OUT_IF_AT(work, args->index)->f.tagged = args->tagged;
    OUT_IF_AT(work, args->index)->f.held_len = 0u;
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_IPV4

// RFC 1122 sec 3.3.3: "A host MUST implement a mechanism to allow the transport layer to learn MMS_S"
//
// RFC 1122 sec 4.1.3.5: "There SHOULD be a way to communicate the chosen source address up to the application layer"
void idemip_output_path4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL ||
        (io->path4_args.netif != IDEMIP_OUTPUT_NETIF_ANY && io->path4_args.netif >= IDEMIP_NETIF_COUNT))
    {
        return;
    }
    Ip4Path path;
    io->error = out_path(work, &io->path4_args, EMBED_FALSE, &path);
#if IDEMIP_ENABLE_IP4_SECURITY
    if (io->error == IDEMIP_OUTPUT_ERR_NONE)
    {
        const embed_u32 last = (io->path4_args.last != 0u) ? io->path4_args.last : io->path4_args.dst;
        const OutputSend4Args each = {.dst = last, .label = io->path4_args.label};
        OutLabel label;
        io->error = out_label(work, &path, &each, &label);
        io->path.label_len = label.len;
    }
#endif
    if (io->error == IDEMIP_OUTPUT_ERR_NONE)
    {
        out_report_path(io, &path);
        io->status = IDEMIP_OK;
        // RFC 1122 sec 3.3.1.4: "the layers above and/or below the Internet layer SHOULD be able to give 'advice' on
        // the status of route cache entries". The table has no gateway for a next hop that is the destination, and the
        // advice then changes nothing.
        if (io->path4_args.advice != IDEMIP_OUTPUT_ADVICE_NONE)
        {
            const IdemIpIp4Advice advice =
                (io->path4_args.advice == IDEMIP_OUTPUT_ADVICE_GOOD) ? IDEMIP_IP4_ADVICE_GOOD : IDEMIP_IP4_ADVICE_BAD;
            (void)out_advise(work, path.next_hop, path.netif, advice);
        }
    }
}

#if IDEMIP_RUNS_DSLITE_IF

// --- the DS-Lite tunnel ----------------------------------------------------------

static Ip6PathArgs out_path6_args(embed_u8 *work);
static IdemIpOutputError out_path6(embed_u8 *work, const OutputPath6Args *ask, Ip6Path *path);
static OutWay out_way6(const Ip6Path *path);
static embed_bool out_identify6(embed_u8 *work, embed_bool divide, embed_u32 *ident);

// The tunnel that an interface is, or null. A path that stays in this host has no interface.
//
// RFC 6334 sec 5: "if the B4 system is attached to multiple networks that provide the AFTR-Name option, then the B4
// system MUST configure a tunnel for each interface separately, as each DS-Lite tunnel provides IPv4 connectivity for
// each distinct interface."
static const DsliteIfIo *out_dslite(embed_u8 *work, embed_u8 netif)
{
    embed_u8 *const unit = (netif < IDEMIP_NETIF_COUNT) ? OUT_CTX(work)->dslite[netif] : EMBED_NULL;
    return (unit != EMBED_NULL) ? IDEMIP_DSLITE_IF_IO(unit) : EMBED_NULL;
}

// The path of IPv6 to the AFTR, by the interface to the provider alone.
//
// RFC 7084 sec 4.4.2: "It is expected that DS-Lite traffic is forwarded over the CE router's native IPv6 WAN interface,
// and not encapsulated in another tunnel."
static IdemIpOutputError out_aftr_path(embed_u8 *work, const DsliteIfIo *io, Ip6Path *path)
{
    const OutputPath6Args ask = {.dst = io->aftr, .netif = io->link};
    const IdemIpOutputError error = io->live ? out_path6(work, &ask, path) : IDEMIP_OUTPUT_ERR_NO_ROUTE;
    return (error == IDEMIP_OUTPUT_ERR_NONE && path->cast != IDEMIP_PATH_UNICAST) ? IDEMIP_OUTPUT_ERR_DESTINATION
                                                                                  : error;
}

// The octets of a datagram that one packet has room for.
static embed_u16 out_aftr_mtu(const Ip6Path *path)
{
    return (embed_u16)(path->mtu - IDEMIP_IPV6_HDR_LEN);
}

// The IPv6 header in front of the datagram of @p total octets that is in the row already. The packet is one of this
// node, so its fragments are too.
//
// RFC 6333 sec 7.1: "Tunneling MUST be done in accordance to [RFC2473] and [RFC4213]."
// RFC 6333 sec 7.1: "Traffic classes ([RFC2474]) from the IPv4 headers MUST be carried over to the IPv6 headers and
// vice versa." RFC 7084 sec 4.4.2: "If DS-Lite is supported, it MUST be implemented according to [RFC6333]." RFC 6333
// sec 5.3: "the B4 element MUST perform fragmentation and reassembly if the outgoing link MTU cannot accommodate the
// extra IPv6 header." RFC 6333 sec 5.3: "Fragmentation MUST happen after the encapsulation of the IPv6 packet."
static void out_carry(embed_u8 *work, embed_u8 index, const DsliteIfIo *io, const Ip6Path *path, embed_u32 ident)
{
    embed_u8 *const packet = OUT_DGRAM_AT(work, index);
    const embed_u8 *const datagram = packet + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const frag = OUT_FRAG_AT(work, index);
    const embed_u16 total = idemip_ip4_total_len(datagram);
    // Explicit cast narrows the length, which IDEMIP_OUTPUT_BYTES bounds at 65535
    const embed_u16 len = (embed_u16)(IDEMIP_IPV6_HDR_LEN + total);
    const IdemIpIp6BuildArgs header = {.src = path->src,
                                       .dst = io->aftr,
                                       .payload_len = total,
                                       .next_hdr = IDEMIP_DSLITE_PROTO,
                                       .hop_limit = (embed_u8)IDEMIP_IP_DEFAULT_TTL,
                                       .traffic_class = idemip_ip4_tos(datagram)};
    idemip_ip6_build(packet, &header);
    Ip6Frag.clear(frag);
    IDEMIP_IP6_FRAG_IO(frag)->begin_args = (Ip6FragBeginArgs){.pkt = packet,
                                                              .len = len,
                                                              .ident = ident,
                                                              .mtu = path->mtu,
                                                              .upper_hdr_len = (embed_u16)idemip_ip4_hdr_len(datagram)};
    Ip6Frag.begin(frag);
    out_count_datagram(work, IDEMIP_IP4_VERSION, total, IDEMIP_PATH_UNICAST);
    out_if_count(work, io->index, IDEMIP_STAT_IF_OUT_UCAST_PKTS, 1u);
    out_if_count(work, io->index, IDEMIP_STAT_IF_OUT_OCTETS, len);
    out_count(work, IDEMIP_STAT_IP6_OUT_REQUESTS, 1u);
    if (len > path->mtu)
    {
        out_count(work, IDEMIP_STAT_IP6_OUT_FRAG_REQDS, 1u);
    }
}

// The row of a packet to the AFTR, or OUT_ROW_NONE with none.
static embed_u8 out_aftr_row(embed_u8 *work, const Ip6Path *path, embed_word total, embed_u32 *ident)
{
    const OutWay way = out_way6(path);
    const embed_u8 index = out_row(work, &way);
    if (index == OUT_ROW_NONE || !out_identify6(work, (embed_bool)(total > out_aftr_mtu(path)), ident))
    {
        return OUT_ROW_NONE;
    }
    out_start(work, index, &way, IDEMIP_OUTPUT_NETIF_ANY, g_out_broadcast);
    return index;
}

// A datagram of this node to the AFTR. RFC 2473 sec 7.2 (a) has one with Don't Fragment that is too long go no further.
static void out_send_dslite(embed_u8 *work, const Ip4Path *path, embed_word total, const OutLabel *label)
{
    OutputIo *const io = OUT_IO(work);
    const OutputSend4Args *const args = &io->send4_args;
    const embed_bool df = (embed_bool)(args->df || args->probe);
    const DsliteIfIo *const tunnel = out_dslite(work, path->netif);
    Ip6Path way;
    io->error = out_aftr_path(work, tunnel, &way);
    if (io->error == IDEMIP_OUTPUT_ERR_NONE && df && total > out_aftr_mtu(&way))
    {
        io->error = IDEMIP_OUTPUT_ERR_TOO_BIG;
    }
    if (io->error != IDEMIP_OUTPUT_ERR_NONE)
    {
        out_refuse(work, io->error, IDEMIP_STAT_IP4_OUT_DISCARDS);
        return;
    }
    embed_u16 ident4 = 0u;
    embed_u32 ident6 = 0u;
    const embed_u8 index =
        (out_identify(work, df, &ident4) == IDEMIP_OK) ? out_aftr_row(work, &way, total, &ident6) : OUT_ROW_NONE;
    if (index == OUT_ROW_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    out_count(work, IDEMIP_STAT_IP4_OUT_REQUESTS, 1u);
    out_build(work, OUT_DGRAM_AT(work, index) + IDEMIP_IPV6_HDR_LEN, path, args, ident4, label);
    out_carry(work, index, tunnel, &way, ident6);
    out_run(work);
    io->status = IDEMIP_OK;
}

void idemip_output_mtu_dslite(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work) || out_dslite(work, io->if_args.index) == EMBED_NULL)
    {
        return;
    }
    Ip6Path path;
    io->error = out_aftr_path(work, out_dslite(work, io->if_args.index), &path);
    if (io->error == IDEMIP_OUTPUT_ERR_NONE)
    {
        io->path.mtu = out_aftr_mtu(&path);
        io->status = IDEMIP_OK;
    }
}

#endif // IDEMIP_RUNS_DSLITE_IF

// RFC 791 sec 3.1: "the gateway or host IP must send the datagram directly to the next address in the source route
// through only the directly connected network indicated in the next address to reach the next gateway or host
// specified in the route"
//
// RFC 791 sec 3.3: "On unsuccessful returns, a reasonable report must be made as to the cause of the problem"
// RFC 1812 sec 4.2.2.11: "It MUST NOT be sent by routers except that the router MAY use this as a source address as
// part of an initialization procedure"
// RFC 1812 sec 4.3.3.6: "a router MUST also implement a user/application-layer interface for sending an Echo Request
// and receiving an Echo Reply, for diagnostic purposes."
// RFC 1112 sec 6.2: "A host group address must never be placed in the source address field or anywhere in a source
// route or record route option of an outgoing IP datagram."
// RFC 4821 sec 4: "All implementations MUST include mechanisms for applications to selectively transmit packets larger
// than the current effective Path MTU, but smaller than the first-hop link MTU."
// RFC 4821 sec 9: "There MUST be a mechanism that permits an application to send datagrams that are larger than
// eff_pmtu, the operating systems estimate of the Path MTU, without being fragmented."
// RFC 8899 sec 3: "The network interface below the PL is REQUIRED to provide a way to transmit a probe packet that is
// larger than the PLPMTU."
// RFC 8899 sec 4.5: "MUST suspend network layer processing of outgoing packets that enforces a PMTU"
static void out_send4(embed_u8 *work)
{
    OutputIo *const io = OUT_IO(work);
    const OutputSend4Args *const args = &io->send4_args;
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL || !out_args_ok(args))
    {
        return;
    }
    embed_word options_len = args->options_len;
    OutputPath4Args ask = {.dst = args->dst, .src = args->src, .tos = args->tos, .netif = args->netif};
    embed_bool strict = EMBED_FALSE;
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // RFC 1122 sec 3.2.1.8 (c): the route of the datagram is the one to the first address of the source route.
    if (args->route != EMBED_NULL && args->route->count != 0u)
    {
        // RFC 1112 sec 6.2: "A host group address must never be placed in the source address field or anywhere in a
        // source route or record route option of an outgoing IP datagram." The destination is the last address of the
        // option.
        Ip4SourceRoute last;
        mmgr_buf_zero(&last, EMBED_SIZEOF(last));
        last.hop[0] = args->dst;
        last.count = 1u;
        if (options_len != 0u || !ip4_source_route.valid(args->route) || !ip4_source_route.valid(&last))
        {
            return;
        }
        options_len = ip4_source_route.len(args->route);
        ask.dst = args->route->hop[0];
        strict = args->route->strict;
    }
#endif
    // The datagrams before this one go first, so the order of the caller is the order on the link.
    out_run(work);

    Ip4Path path;
    io->error = out_path(work, &ask, (embed_bool)(args->proto == IDEMIP_IGMP_IP_PROTO), &path);
    // RFC 2131 sec 4.1: "DHCP messages broadcast by a client prior to that client obtaining its IP address must have
    // the source address field in the IP header set to 0."
    path.src = (args->no_source && path.cast == IDEMIP_PATH_BROADCAST) ? 0u : path.src;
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

    OutLabel label;
    io->error = out_label(work, &path, args, &label);
    options_len += label.len;
    if (io->error != IDEMIP_OUTPUT_ERR_NONE || options_len > OUT_OPTIONS_MAX)
    {
        out_refuse(work, IDEMIP_OUTPUT_ERR_SECURITY, IDEMIP_STAT_IP4_OUT_DISCARDS);
        return;
    }
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    if (args->request != EMBED_NULL)
    {
        const embed_word with = options_len + ip4_forward_options.reply_len(args->request);
        options_len = (with <= OUT_OPTIONS_MAX) ? with : options_len;
    }
#endif
    // The sum can pass 65535. Explicit cast changes the width of the options, 40 octets at most.
    const embed_u32 total = IDEMIP_IPV4_HDR_LEN + (embed_u32)options_len + args->payload_len;
    if (total > IDEMIP_OUTPUT_BYTES)
    {
        out_refuse(work, IDEMIP_OUTPUT_ERR_TOO_BIG, IDEMIP_STAT_IP4_OUT_DISCARDS);
        return;
    }
#if IDEMIP_RUNS_DSLITE_IF
    if (path.cast == IDEMIP_PATH_UNICAST && out_dslite(work, path.netif) != EMBED_NULL)
    {
        // Explicit cast narrows the length, which IDEMIP_DSLITE_MTU bounds.
        out_send_dslite(work, &path, (embed_word)total, &label);
        return;
    }
#endif
    // RFC 4821 sec 9: "A third mode is REQUIRED where the datagram is sent even if it is larger than the current
    // estimate of the Path MTU."
    path.mtu = args->probe ? path.link_mtu : path.mtu;
    const embed_bool df = (embed_bool)(args->df || args->probe);
    const embed_bool divide = (embed_bool)(total > path.mtu);
    // Each term is a flag, so the bitwise form is the same truth with no branch for each one.
    const embed_bool whole = (embed_bool)((unsigned)(df != EMBED_FALSE) | (unsigned)(path.cast == IDEMIP_PATH_HOST) |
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
    const OutWay way = out_way4(&path);
    const embed_u8 index = out_row(work, &way);
    embed_u16 ident = 0u;
    if (index == OUT_ROW_NONE || out_identify(work, df, &ident) != IDEMIP_OK)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    out_count(work, IDEMIP_STAT_IP4_OUT_REQUESTS, 1u);
    if (divide)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_FRAG_REQDS, 1u);
    }
    out_place(work, index, &path, args, ident, &label);
    out_run(work);
    io->status = IDEMIP_OK;
}

void idemip_output_send4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    out_send4(work);
    const OutputSend4Args *const args = &OUT_IO(work)->send4_args;
    out_count_udp(work, args->proto);
    if (args->proto == IDEMIP_IP4_PROTO_ICMP)
    {
        out_count_payload(work, IDEMIP_IP4_VERSION, args->payload, args->payload_len);
    }
}

// RFC 5227 sec 1.1: "The 'sender hardware address' MUST contain the hardware address of the interface sending the
// packet."
//
// RFC 5227 sec 1.1: "The 'sender IP address' field MUST be set to all zeroes, to avoid polluting ARP caches in other
// hosts"
// RFC 5227 sec 1.1: "The 'target hardware address' field is ignored and SHOULD be set to all zeroes."
// RFC 5227 sec 1.1: "The 'target IP address' field MUST be set to the address being probed."
// RFC 5227 sec 2.1.1: "The client MUST fill in the 'sender hardware address' field of the ARP Request with the hardware
// address of the interface through which it is sending the packet."
// RFC 5227 sec 2.1.1: "The 'target hardware address' field is ignored and SHOULD be set to all zeroes."
// RFC 5227 sec 2.1.1: "The 'target IP address' field MUST be set to the address being probed."
// RFC 3927 sec 1.2: "The 'sender hardware address' MUST contain the hardware address of the interface sending the
// packet."
// RFC 3927 sec 1.2: "The 'target hardware address' field is ignored and SHOULD be set to all zeroes."
// RFC 3927 sec 1.2: "The 'target IP address' field MUST be set to the address being probed."
// RFC 3927 sec 2.2.1: "The client MUST fill in the 'sender hardware address' field of the ARP Request with the hardware
// address of the interface through which it is sending the packet."
// RFC 3927 sec 2.2.1: "The 'sender IP address' field MUST be set to all zeroes, to avoid polluting ARP caches in other
// hosts on the same link"
// RFC 3927 sec 2.2.1: "The 'target hardware address' field is ignored and SHOULD be set to all zeroes."
// RFC 3927 sec 2.2.1: "The 'target IP address' field MUST be set to the address being probed."
void idemip_output_arp(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputArpArgs *const args = &io->arp_args;
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL || args->netif >= IDEMIP_NETIF_COUNT ||
        OUT_IF_AT(work, args->netif)->f.dma == EMBED_NULL || !out_usable(out_netif(work, args->netif)))
    {
        return;
    }
    io->status = out_claim(work, args->netif);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    const NetifIo *const nf = out_netif_near(work, args->netif, args->tpa);
    const embed_u32 spa = (args->spa != 0u) ? args->spa : nf->addr;
    embed_u8 *const packet =
        IDEMIP_DMA_IO(OUT_IF_AT(work, args->netif)->f.dma)->buf + out_link_header(work, args->netif);
    if (args->tha == EMBED_NULL)
    {
        idemip_arp_build_request(packet, nf->hwaddr, args->probe ? 0u : spa, args->tpa);
        out_emit(work, args->netif, g_out_broadcast, (embed_u16)IDEMIP_ETHERTYPE_ARP, IDEMIP_ARP_LEN,
                 IDEMIP_PATH_BROADCAST);
    }
    else
    {
        // RFC 3927 sec 2.5: "All ARP packets (*replies* as well as requests) that contain a Link-Local 'sender IP
        // address' MUST be sent using link-layer broadcast instead of link-layer unicast."
        const embed_bool all = (embed_bool)((spa & OUT_LINK_LOCAL_MASK) == OUT_LINK_LOCAL);
        idemip_arp_build_reply(packet, nf->hwaddr, spa, args->tha, args->tpa);
        out_emit(work, args->netif, all ? g_out_broadcast : args->tha, (embed_u16)IDEMIP_ETHERTYPE_ARP, IDEMIP_ARP_LEN,
                 all ? IDEMIP_PATH_BROADCAST : IDEMIP_PATH_UNICAST);
    }
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->path.netif = args->netif;
}

// RFC 1122 sec 3.2.2.2 and sec 3.3.1.2 (c). The gateway is not this host, which has no other one to send it to.
static IdemIpStatus out_redirect(embed_u8 *work, const embed_u8 *quote)
{
    const OutputIcmp4Args *const args = &OUT_IO(work)->icmp4_args;
    const embed_u32 gw = idemip_icmp_gateway(args->msg);
    if (ip4_path.owner(OUT_CTX(work)->units.netif, gw) != IDEMIP_OUTPUT_NETIF_ANY)
    {
        return IDEMIP_ERR;
    }
    const Ip4PathArgs table = out_path_args(work);
    Ip4RouteIo *const route = ip4_path.table(&table);
    route->redirect_args = (Ip4RouteRedirectArgs){
        .dst = idemip_ip4_dst(quote), .gw = gw, .src = args->src, .netif = args->netif, .on_link = EMBED_TRUE};
    Ip4Route.redirect(OUT_CTX(work)->units.ip4_route);
    return route->status;
}

// Put the estimate @p mtu on the row of the path that @p ask found. The path with the MTU of its link and no estimate
// keeps it.
//
// RFC 1191 sec 3 counts its 5 minutes from the last message, so one that does not lower an estimate starts them again.
static IdemIpStatus out_mtu4(embed_u8 *work, const OutputPath4Args *ask, const Ip4Path *path, embed_u16 mtu,
                             embed_bool proven)
{
    if (mtu >= path->mtu && path->mtu >= out_netif(work, path->netif)->mtu)
    {
        return IDEMIP_OK;
    }
    embed_u8 *const table = OUT_CTX(work)->units.ip4_route;
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(table);
    route->pmtu_args = (Ip4RoutePmtuArgs){.dst = ask->dst,
                                          .mtu = mtu,
                                          .netif = ip4_path.owner(OUT_CTX(work)->units.netif, ask->src),
                                          .proven = proven,
                                          .scope = IDEMIP_IP4_ROUTE_SCOPE_PREFER};
    Ip4Route.set_pmtu(table);
    return route->status;
}

// RFC 1191 sec 6.2: the new estimate goes on the row of its path, which the source address of the quoted datagram is a
// part of. A destination on a connected network has no router before it, so no message about its path is true.
//
// RFC 1812 sec 4.2.3.3: "When a router is originating an IP datagram, it SHOULD use the scheme described in
// [INTERNET:14] to limit the datagram's size."
static IdemIpStatus out_too_big(embed_u8 *work, const embed_u8 *quote)
{
    const OutputBindArgs *const units = &OUT_CTX(work)->units;
    const OutputIcmp4Args *const args = &OUT_IO(work)->icmp4_args;
    const OutputPath4Args ask = {.dst = idemip_ip4_dst(quote),
                                 .src = idemip_ip4_src(quote),
                                 .tos = idemip_ip4_tos(quote),
                                 .netif = (embed_u8)IDEMIP_OUTPUT_NETIF_ANY};
    Ip4Path path;
    if (units->pmtu4 == EMBED_NULL || out_path(work, &ask, EMBED_FALSE, &path) != IDEMIP_OUTPUT_ERR_NONE ||
        !path.routed)
    {
        return IDEMIP_ERR;
    }
    Pmtu4Io *const pmtu = IDEMIP_PMTU4_IO(units->pmtu4);
    pmtu->too_big_args =
        (Pmtu4TooBigArgs){.msg = args->msg, .len = args->len, .held = path.mtu, .first_hop_mtu = path.mtu};
    Pmtu4.too_big(units->pmtu4);
    return (pmtu->status == IDEMIP_OK) ? out_mtu4(work, &ask, &path, pmtu->mtu, EMBED_FALSE) : IDEMIP_ERR;
}

// A transport found the MTU of its path with probes or with a black hole. The estimate goes where a Datagram Too Big
// has it, so each connection of the path reads it there.
//
// RFC 4821 sec 5.2: "The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU
// values reported by ICMP PTB messages."
void idemip_output_mtu4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.ip4_route == EMBED_NULL ||
        (io->path4_args.netif != IDEMIP_OUTPUT_NETIF_ANY && io->path4_args.netif >= IDEMIP_NETIF_COUNT))
    {
        return;
    }
    Ip4Path path;
    io->error = out_path(work, &io->path4_args, EMBED_FALSE, &path);
    // The routing table has no row for a destination on a connected network.
    if (io->error == IDEMIP_OUTPUT_ERR_NONE && path.routed)
    {
        io->status = out_mtu4(work, &io->path4_args, &path, io->found_mtu, EMBED_TRUE);
    }
}

#if IDEMIP_ENABLE_IP4_SECURITY
// RFC 1108 sec 2.8.1: "The Pointer field of the ICMP should be set to the value '130' to indicate the type of option
// missing."
static embed_bool out_asks_label(embed_u8 *work, const OutputIcmp4Args *args)
{
    return (embed_bool)(idemip_icmp_type(args->msg) == (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM &&
                        idemip_icmp_code(args->msg) == (embed_u8)IDEMIP_ICMP_PP_MISSING_OPTION &&
                        idemip_icmp_pointer(args->msg) == (embed_u8)IDEMIP_IP4_OPT_SEC &&
                        out_netif(work, args->netif)->security != EMBED_NULL);
}
#endif

// An error is about a path of this host where it quotes a datagram that this host sent.
static IdemIpStatus out_path_error(embed_u8 *work)
{
    const OutputIcmp4Args *const args = &OUT_IO(work)->icmp4_args;
    const embed_u8 type = idemip_icmp_type(args->msg);
    const embed_bool too_big = (embed_bool)(type == (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE &&
                                            idemip_icmp_code(args->msg) == (embed_u8)IDEMIP_ICMP_DU_FRAG_NEEDED);
#if IDEMIP_ENABLE_IP4_SECURITY
    const embed_bool label = out_asks_label(work, args);
#else
    const embed_bool label = EMBED_FALSE;
#endif
    if ((!too_big && !label && type != (embed_u8)IDEMIP_ICMP_REDIRECT) || args->len < IDEMIP_PMTU4_MSG_MIN)
    {
        return IDEMIP_ERR;
    }
    const embed_u8 *const quote = idemip_icmp_quote(args->msg);
    if (ip4_path.owner(OUT_CTX(work)->units.netif, idemip_ip4_src(quote)) == IDEMIP_OUTPUT_NETIF_ANY)
    {
        return IDEMIP_ERR;
    }
#if IDEMIP_ENABLE_IP4_SECURITY
    if (label)
    {
        // Explicit cast narrows the read to its width. A datagram with a source route has its last address here.
        out_label_dst(work, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = ip4_source_route.destination(quote), .width = MMGR_ENDIAN_32));
        return IDEMIP_OK;
    }
#endif
    return too_big ? out_too_big(work, quote) : out_redirect(work, quote);
}

// RFC 4821 sec 5.2: "The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU
// values reported by ICMP PTB messages."
//
// RFC 4821 sec 5.2: "the minimum value SHOULD be stored."
// RFC 4821 sec 5.2: "Network or subnet numbers MUST NOT be used as representations of a path,"
void idemip_output_icmp4(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputIcmp4Args *const args = &io->icmp4_args;
    out_reset(io);
    // bind has the table and the interfaces together, so a table is enough of a test.
    if (!out_ready(work) || OUT_CTX(work)->units.ip4_route == EMBED_NULL || args->msg == EMBED_NULL ||
        args->len < IDEMIP_ICMP_ECHO_HDR_LEN)
    {
        return;
    }
    // RFC 1122 sec 3.3.1.4: "A successful ping guarantees that the addressed interface and its associated machine are
    // up".
    io->status = (idemip_icmp_type(args->msg) == (embed_u8)IDEMIP_ICMP_ECHO_REPLY)
                     ? out_advise(work, args->src, args->netif, IDEMIP_IP4_ADVICE_GOOD)
                     : out_path_error(work);
    io->error = (io->status == IDEMIP_ERR) ? IDEMIP_OUTPUT_ERR_ARGS : IDEMIP_OUTPUT_ERR_NONE;
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// RFC 4861 sec 7.3.1: "'forward progress' is a confirmation that the next-hop neighbor is reachable." sec 7.3.1: "When
// available, this upper-layer information SHOULD be used."
static void out_confirm6(embed_u8 *work, const Ip6Path *path)
{
    embed_u8 *const cache = (path->cast == IDEMIP_PATH_UNICAST) ? OUT_CTX(work)->nd6[path->netif] : EMBED_NULL;
    if (cache == EMBED_NULL)
    {
        return;
    }
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    nd->tick_args.now_ms = OUT_IO(work)->now_ms;
    nd->neighbor_args = (Nd6NeighborArgs){.addr = path->next_hop};
    Nd6Cache.neighbor_find(cache);
    if (nd->status == IDEMIP_OK)
    {
        nd->neighbor_args.index = nd->neighbor;
        Nd6Cache.neighbor_confirm(cache);
    }
}

void idemip_output_path6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work))
    {
        return;
    }
    Ip6Path path;
    io->error = out_path6(work, &io->path6_args, &path);
    if (io->error == IDEMIP_OUTPUT_ERR_NONE)
    {
        out_report_path6(io, &path);
        io->status = IDEMIP_OK;
        if (io->path6_args.advice == IDEMIP_OUTPUT_ADVICE_GOOD)
        {
            out_confirm6(work, &path);
        }
    }
}

#if IDEMIP_RUNS_SIXRD_IF

// --- the 6rd tunnel ------------------------------------------------------------

static embed_bool out_is_tunnel(embed_u8 *work, embed_u8 netif)
{
    embed_u8 *const unit = OUT_CTX(work)->units.sixrd;
    return (embed_bool)(unit != EMBED_NULL && IDEMIP_SIXRD_IF_IO(unit)->index == netif);
}

// What the IPv4 header of a packet in the tunnel has.
typedef struct
{
    Ip4Path path;
    embed_u32 dst;
    embed_u8 tos;
} OutOuter;

// The IPv4 path of a packet for @p dst. An address of the domain can have the form of a group or of a broadcast in it,
// and no packet goes there. The header has no options (RFC 4213 sec 3.5), so an interface that must label each datagram
// takes no tunnel.
//
// RFC 7084 sec 4.4.1: "It is expected that such traffic is forwarded over the CE router's native IPv4 WAN interface and
// not encapsulated in another tunnel."
// RFC 5969 sec 9: "By default, the IPv6 Traffic Class field MUST be copied to the IPv4 ToS (Type of Service) field."
// RFC 3168 sec 9.1.1: "All IP tunnels MUST implement the limited-functionality option, and SHOULD support the
// full-functionality option."
// RFC 6040 sec 4.1: "In normal mode, an encapsulator compliant with this specification MUST construct the outer
// encapsulating IP header by copying the two-bit ECN field of the incoming IP header."
// RFC 6040 sec 4.3: "To comply with this specification, a tunnel ingress MUST at least implement normal mode."
// RFC 6040 sec 4.3: "an ingress MUST also implement compatibility mode for backward compatibility with tunnel egresses
// that do not propagate explicit congestion notifications"
// RFC 5969 sec 9: "The CE IPv4 address MUST be configured to send and receive packets on this interface."
// RFC 6040 sec 4.1: "Two modes of encapsulation are defined here; a REQUIRED 'normal mode' and a 'compatibility mode'"
// RFC 6040 sec 4.3: "it MUST NOT permanently disable ECN processing across the tunnel (i.e., only using compatibility
// mode)."
// RFC 6040 sec 4.3: "it SHOULD use normal mode, in order to support ECN where possible."
// RFC 6040 sec 4.3: "Note that this section started by saying an ingress "MUST implement" normal mode, while it has
// just said an ingress "SHOULD use" normal mode."
static IdemIpOutputError out_outer_path(embed_u8 *work, const embed_u8 *dst, embed_u8 traffic_class, OutOuter *outer)
{
    embed_u8 *const unit = OUT_CTX(work)->units.sixrd;
    SixrdIfIo *const io = IDEMIP_SIXRD_IF_IO(unit);
    io->peer_args.dst = dst;
    SixrdIf.peer(unit);
    if (io->status != IDEMIP_OK)
    {
        return IDEMIP_OUTPUT_ERR_NO_ROUTE;
    }
    outer->dst = io->endpoint;
    // Explicit cast narrows the octet after its mask.
    outer->tos = io->limited ? (embed_u8)(traffic_class & ~IDEMIP_ECN_MASK) : traffic_class;
    const OutputPath4Args ask = {.dst = io->endpoint, .src = io->site, .tos = outer->tos, .netif = io->link};
    const IdemIpOutputError error = out_path(work, &ask, EMBED_FALSE, &outer->path);
    if (error != IDEMIP_OUTPUT_ERR_NONE)
    {
        return error;
    }
    if (outer->path.cast != IDEMIP_PATH_UNICAST || outer->path.mtu < IDEMIP_IP4_MIN_FORWARD_MTU)
    {
        return IDEMIP_OUTPUT_ERR_DESTINATION;
    }
    const OutputSend4Args args = {.dst = io->endpoint, .proto = IDEMIP_SIXRD_PROTO};
    OutLabel label;
    const IdemIpOutputError barred = out_label(work, &outer->path, &args, &label);
    return (label.len != 0u) ? IDEMIP_OUTPUT_ERR_SECURITY : barred;
}

// The IPv4 header in front of the packet of @p len octets that is in the row already, and the row starts.
//
// RFC 4213 sec 3.2.1: "When using the static tunnel MTU, the Don't Fragment bit MUST NOT be set in the encapsulating
// IPv4 header."
// RFC 4213 sec 3.5: "Payload length from IPv6 header plus length of IPv6 and IPv4 headers (i.e., IPv6 payload length
// plus a constant 60 bytes)."
static void out_enclose(embed_u8 *work, embed_u8 index, const OutOuter *outer, embed_u16 len, embed_u16 ident)
{
    embed_u8 *const dgram = OUT_DGRAM_AT(work, index);
    embed_u8 *const frag = OUT_FRAG_AT(work, index);
    const embed_u8 tunnel = IDEMIP_SIXRD_IF_IO(OUT_CTX(work)->units.sixrd)->index;
    // Explicit cast narrows the length, which IDEMIP_OUTPUT_BYTES bounds at 65535
    const embed_u16 total = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len);
    const IdemIpIp4Fields fields = {.tos = outer->tos,
                                    .total_len = total,
                                    .id = ident,
                                    .ttl = (embed_u8)IDEMIP_IP_DEFAULT_TTL,
                                    .proto = IDEMIP_SIXRD_PROTO,
                                    .src = outer->path.src,
                                    .dst = outer->dst};
    idemip_ip4_build(dgram, &fields);
    Ip4Frag.clear(frag);
    IDEMIP_IP4_FRAG_IO(frag)->begin_args = (Ip4FragBeginArgs){.dgram = dgram, .len = total, .mtu = outer->path.mtu};
    Ip4Frag.begin(frag);
    out_count_datagram(work, IDEMIP_IP6_VERSION, len, IDEMIP_PATH_UNICAST);
    out_if_count(work, tunnel, IDEMIP_STAT_IF_OUT_UCAST_PKTS, 1u);
    out_if_count(work, tunnel, IDEMIP_STAT_IF_OUT_OCTETS, total);
    out_count(work, IDEMIP_STAT_IP4_OUT_REQUESTS, 1u);
    if (total > outer->path.mtu)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_FRAG_REQDS, 1u);
    }
}

// A packet that waits for the place of its fragments leaves a row for them.
static embed_bool out_may_split(embed_u8 *work)
{
    embed_u8 waiting = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        // Explicit cast narrows the count, which IDEMIP_OUTPUT_DATAGRAMS bounds.
        waiting = (embed_u8)(waiting + ((OUT_ROW_AT(work, i)->f.state == OUT_STATE_TUNNEL) ? 1u : 0u));
    }
    return (embed_bool)(waiting + 1u < IDEMIP_OUTPUT_DATAGRAMS);
}

static OutStep out_split(embed_u8 *work, embed_u8 index)
{
    OutRow *const row = OUT_ROW_AT(work, index);
    const embed_u8 *const packet = OUT_DGRAM_AT(work, index);
    const embed_u8 to = out_free_row(work);
    OutOuter outer;
    embed_u16 ident = 0u;
    if (to == OUT_ROW_NONE)
    {
        return OUT_STEP_NONE;
    }
    if (out_outer_path(work, idemip_ip6_dst(packet), idemip_ip6_traffic_class(packet), &outer) !=
        IDEMIP_OUTPUT_ERR_NONE)
    {
        out_discard(work, index); // the tunnel or its link went down
        return OUT_STEP_DONE;
    }
    if (out_identify(work, EMBED_FALSE, &ident) != IDEMIP_OK)
    {
        return OUT_STEP_NONE;
    }
    const OutWay way = out_way4(&outer.path);
    out_start(work, to, &way, IDEMIP_OUTPUT_NETIF_ANY, g_out_broadcast);
    const OutPart part = out_part(work, index, OUT_DGRAM_AT(work, to) + IDEMIP_IPV4_HDR_LEN,
                                  (embed_word)IDEMIP_OUTPUT_BYTES - IDEMIP_IPV4_HDR_LEN);
    out_enclose(work, to, &outer, part.len, ident);
    out_count(work, IDEMIP_STAT_IP6_OUT_FRAG_CREATES, 1u);
    if (!part.more)
    {
        out_count(work, IDEMIP_STAT_IP6_OUT_FRAG_OKS, 1u);
        row->f.state = OUT_STATE_FREE;
    }
    return OUT_STEP_DONE;
}

// A packet of this node into the tunnel. One that is longer than the tunnel takes waits in a row, and its fragments go
// one at a time.
static void out_send_tunnel(embed_u8 *work, const Ip6Path *path, embed_u32 label, embed_bool divide)
{
    OutputIo *const io = OUT_IO(work);
    const OutputSend6Args *const args = &io->send6_args;
    OutOuter outer;
    io->error = out_outer_path(work, args->dst, args->traffic_class, &outer);
    if (io->error != IDEMIP_OUTPUT_ERR_NONE)
    {
        out_refuse6(work, io->error, IDEMIP_STAT_IP6_OUT_DISCARDS);
        return;
    }
    const OutWay way = divide ? out_way6(path) : out_way4(&outer.path);
    const embed_u8 index = (divide && !out_may_split(work)) ? OUT_ROW_NONE : out_row(work, &way);
    embed_u16 ident = 0u;
    if (index == OUT_ROW_NONE || (!divide && out_identify(work, EMBED_FALSE, &ident) != IDEMIP_OK))
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    if (divide)
    {
        embed_u32 ident6 = 0u;
        if (!out_identify6(work, EMBED_TRUE, &ident6))
        {
            io->error = IDEMIP_OUTPUT_ERR_ARGS;
            return;
        }
        out_place6(work, index, &way, path, label, ident6);
        OUT_ROW_AT(work, index)->f.state = OUT_STATE_TUNNEL;
        out_count(work, IDEMIP_STAT_IP6_OUT_FRAG_REQDS, 1u);
    }
    else
    {
        embed_u8 *const packet = OUT_DGRAM_AT(work, index) + IDEMIP_IPV4_HDR_LEN;
        out_start(work, index, &way, IDEMIP_OUTPUT_NETIF_ANY, g_out_broadcast);
        (void)out_build6(work, path, label, packet);
        // Explicit cast narrows the length, which IDEMIP_OUTPUT_BYTES bounds at 65535
        out_enclose(work, index, &outer, (embed_u16)(IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(packet)), ident);
    }
    out_count(work, IDEMIP_STAT_IP6_OUT_REQUESTS, 1u);
    out_run(work);
    io->status = IDEMIP_OK;
}

#endif // IDEMIP_RUNS_SIXRD_IF

// RFC 8504 sec 5.1: "This specification MUST be supported."
//
// RFC 8504 sec 5.1: "The node MUST follow the packet transmission rules in RFC 8200."
// RFC 8504 sec 5.1: "All conformant IPv6 implementations MUST be capable of sending and receiving IPv6 packets;
// forwarding functionality MAY be supported."
// RFC 8504 sec 5.4: "nodes MUST NOT employ IPv6 fragmentation for sending any of the following Neighbor Discovery and
// SEcure Neighbor Discovery messages: Neighbor Solicitation, Neighbor Advertisement, Router Solicitation, Router
// Advertisement, Redirect, or Certification Path Solicitation."
// RFC 4821 sec 4: "All implementations MUST include mechanisms for applications to selectively transmit packets larger
// than the current effective Path MTU, but smaller than the first-hop link MTU."
// RFC 4821 sec 9: "There MUST be a mechanism that permits an application to send datagrams that are larger than
// eff_pmtu, the operating systems estimate of the Path MTU, without being fragmented."
// RFC 8899 sec 3: "The network interface below the PL is REQUIRED to provide a way to transmit a probe packet that is
// larger than the PLPMTU."
// RFC 8899 sec 4.5: "MUST suspend network layer processing of outgoing packets that enforces a PMTU"
static void out_send6(embed_u8 *work)
{
    OutputIo *const io = OUT_IO(work);
    const OutputSend6Args *const args = &io->send6_args;
    Ip6PacketArgs packet = {.payload = args->payload,
                            .ext = args->ext,
                            .flow6 = OUT_CTX(work)->units.flow6,
                            .flow_label = args->flow_label,
                            .payload_len = args->payload_len,
                            .ext_len = args->ext_len,
                            .ext_type = args->ext_type,
                            .proto = args->proto};
    out_reset(io);
    if (!out_ready(work) || !ip6_packet.valid(&packet))
    {
        return;
    }
    // The packets before this one go first, so the order of the caller is the order on the link.
    out_run(work);

    const OutputPath6Args ask = {.dst = args->dst,
                                 .src = args->src,
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
                                 .prefer = args->prefer,
#endif
                                 .netif = args->netif,
                                 .neighbor = args->neighbor};
    Ip6Path path;
    io->error = out_path6(work, &ask, &path);
    if (io->error == IDEMIP_OUTPUT_ERR_NO_ROUTE)
    {
        out_refuse6(work, IDEMIP_OUTPUT_ERR_NO_ROUTE, IDEMIP_STAT_IP6_OUT_NO_ROUTES);
    }
    if (io->error != IDEMIP_OUTPUT_ERR_NONE)
    {
        return;
    }
    out_report_path6(io, &path);

    const embed_u32 total = (embed_u32)IDEMIP_IPV6_HDR_LEN + args->ext_len + args->payload_len; // it can pass 65535
    if (total > IDEMIP_OUTPUT_BYTES)
    {
        out_refuse6(work, IDEMIP_OUTPUT_ERR_TOO_BIG, IDEMIP_STAT_IP6_OUT_DISCARDS);
        return;
    }
    // RFC 4821 sec 9: "A third mode is REQUIRED where the datagram is sent even if it is larger than the current
    // estimate of the Path MTU."
    path.mtu = args->probe ? path.link_mtu : path.mtu;
    const embed_bool divide = (embed_bool)(total > path.mtu);
    if (divide && (args->df || args->probe || args->at_once || path.cast == IDEMIP_PATH_HOST))
    {
        out_count(work, IDEMIP_STAT_IP6_OUT_FRAG_REQDS, 1u);
        out_refuse6(work, IDEMIP_OUTPUT_ERR_TOO_BIG, IDEMIP_STAT_IP6_OUT_FRAG_FAILS);
        return;
    }
    // The hash of the flow has a deep stack, so it ends ahead of the calls that build the packet.
    packet.src = path.src;
    packet.dst = args->dst;
    const embed_u32 label = ip6_packet.label(&packet);
#if IDEMIP_RUNS_SIXRD_IF
    if (path.cast == IDEMIP_PATH_UNICAST && out_is_tunnel(work, path.netif))
    {
        out_send_tunnel(work, &path, label, divide);
        return;
    }
#endif
    const OutWay way = out_way6(&path);
    const embed_u8 index = out_row(work, &way);
    if (index == OUT_ROW_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_u32 ident = 0u;
    if (!out_identify6(work, divide, &ident))
    {
        io->error = IDEMIP_OUTPUT_ERR_ARGS;
        return;
    }
    out_place6(work, index, &way, &path, label, ident);
    out_run(work);
    OutRow *const row = OUT_ROW_AT(work, index);
    if (args->at_once && row->f.state == OUT_STATE_SEND)
    {
        row->f.state = OUT_STATE_FREE;
        io->status = IDEMIP_BUSY;
        return;
    }
    out_count(work, IDEMIP_STAT_IP6_OUT_REQUESTS, 1u);
    if (divide)
    {
        out_count(work, IDEMIP_STAT_IP6_OUT_FRAG_REQDS, 1u);
    }
    io->status = IDEMIP_OK;
}

// RFC 6980 sec 5: "Nodes MUST NOT employ IPv6 fragmentation for sending any of the following Neighbor Discovery and
// SEcure Neighbor Discovery messages"
void idemip_output_send6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    out_send6(work);
    const OutputSend6Args *const args = &OUT_IO(work)->send6_args;
    out_count_udp(work, args->proto);
    if (args->proto == IDEMIP_IP6_NH_ICMPV6)
    {
        out_count_payload(work, IDEMIP_IP6_VERSION, args->payload, args->payload_len);
    }
}

// Put the estimate @p mtu in the Destination Cache, for the path that @p ask found. ERR for a path that has no cache.
//
// RFC 8201 sec 4 counts its 5 minutes from the last message, so one that does not lower an estimate starts them again.
static IdemIpStatus out_mtu6(embed_u8 *work, const OutputPath6Args *ask, const Ip6Path *path, embed_u16 mtu)
{
    // A path that stays in this host has no interface.
    embed_u8 *const cache = (path->netif < IDEMIP_NETIF_COUNT) ? OUT_CTX(work)->nd6[path->netif] : EMBED_NULL;
    if (cache == EMBED_NULL)
    {
        return IDEMIP_ERR;
    }
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    nd->tick_args.now_ms = OUT_IO(work)->now_ms;
    nd->dest_args = (Nd6DestArgs){
        .src = path->src, .dst = ask->dst, .next_hop = path->next_hop, .pmtu = mtu, .neighbor = IDEMIP_ND6_NONE};
    Nd6Cache.dest_find(cache);
    if (nd->pmtu != 0u || mtu < path->mtu)
    {
        Nd6Cache.dest_set(cache);
    }
    return IDEMIP_OK;
}

// The part of @ref OutputNs::mtu4 for IPv6.
//
// RFC 4821 sec 5.2: "The IP layer SHOULD be used to store the cached PMTU value and other shared state such as MTU
// values reported by ICMP PTB messages."
void idemip_output_mtu6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work))
    {
        return;
    }
    Ip6Path path;
    io->error = out_path6(work, &io->path6_args, &path);
    if (io->error == IDEMIP_OUTPUT_ERR_NONE)
    {
        io->status = out_mtu6(work, &io->path6_args, &path, io->found_mtu);
    }
}

// RFC 8201 sec 4: "After receiving a Packet Too Big message, a node must attempt to avoid eliciting more such messages
// in the near future."
// RFC 8201 sec 4: "The node must reduce the size of the packets it is sending along the path."
// RFC 8201 sec 4: "nodes using Path MTU Discovery must detect decreases in PMTU as fast as possible."
void idemip_output_icmp6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputIcmp6Args *const args = &io->icmp6_args;
    out_reset(io);
    if (!out_ready(work))
    {
        return;
    }
    const embed_u8 *const dst = pmtu6.destination(args->msg, args->len);
    if (dst == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *const src = idemip_ip6_src(args->msg + IDEMIP_ICMP6_ERR_HDR_LEN);
    const embed_bool zoned = (embed_bool)(idemip_ip6_addr_type(src) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    // The source is one of this host, or there is no path. RFC 4007 sec 6 has a link-local one on the link of the
    // message.
    const OutputPath6Args ask = {
        .dst = dst, .src = src, .netif = zoned ? args->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY};
    Ip6Path path;
    io->error = out_path6(work, &ask, &path);
    if (io->error != IDEMIP_OUTPUT_ERR_NONE)
    {
        return;
    }
    io->status = out_mtu6(work, &ask, &path, pmtu6.estimate(args->msg, path.mtu));
    io->error = (io->status == IDEMIP_OK) ? IDEMIP_OUTPUT_ERR_NONE : IDEMIP_OUTPUT_ERR_ARGS;
}

void idemip_output_solicit6(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputSolicit6Args *const args = &io->solicit6_args;
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL || args->target == EMBED_NULL ||
        args->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    io->status = out_solicit(work, args->netif, args->target, args->mac);
    if (io->status == IDEMIP_OK)
    {
        io->error = IDEMIP_OUTPUT_ERR_NONE;
        io->path.netif = args->netif;
    }
}

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_FORWARD

// The octets of a next hop, by the version in the header.
static embed_word out_hop_len(embed_u8 version)
{
    return (version == IDEMIP_IP6_VERSION) ? IDEMIP_IP6_ADDR_LEN : IDEMIP_ARP_PLN_IPV4;
}

// The header says the same of the datagram as the operands, so a row can have it.
static embed_bool out_forward_ok(const OutputForwardArgs *args)
{
    if (args->hdr == EMBED_NULL || args->payload == EMBED_NULL || args->next_hop == EMBED_NULL ||
        args->netif >= IDEMIP_NETIF_COUNT || args->from >= IDEMIP_NETIF_COUNT)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the four bits of the version
    const embed_u8 version = (embed_u8)(args->hdr[0] >> OUT_VERSION_SHIFT);
#if IDEMIP_ENABLE_IPV4
    if (version == IDEMIP_IP4_VERSION)
    {
        return (embed_bool)(args->cast != IDEMIP_PATH_HOST && args->mtu >= IDEMIP_IP4_MIN_FORWARD_MTU &&
                            idemip_ip4_hdr_len(args->hdr) == args->hdr_len &&
                            idemip_ip4_total_len(args->hdr) == (embed_u32)args->hdr_len + args->payload_len);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (version == IDEMIP_IP6_VERSION)
    {
        return (embed_bool)((args->cast == IDEMIP_PATH_UNICAST || args->cast == IDEMIP_PATH_GROUP) &&
                            args->mtu >= IDEMIP_IPV6_MIN_MTU && args->hdr_len == IDEMIP_IPV6_HDR_LEN &&
                            idemip_ip6_payload_len(args->hdr) == args->payload_len);
    }
#endif
    return EMBED_FALSE;
}

// RFC 791 sec 3.1 has Don't Fragment, and RFC 8200 sec 4.5 has "fragmentation in IPv6 is performed only by source
// nodes, not by routers along a packet's delivery path".
static embed_bool out_may_divide(const embed_u8 *hdr, embed_u8 version)
{
#if IDEMIP_ENABLE_IPV4
    if (version == IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        return (embed_bool)(((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                   .src = hdr + IDEMIP_IP4_OFF_FLAGS_FRAG, .width = MMGR_ENDIAN_16) &
                             IDEMIP_IP4_FLAG_DF) == 0u);
    }
#else
    (void)hdr;
    (void)version;
#endif
    return EMBED_FALSE;
}

// The datagram into its row, whose way out_row had.
// The hardware address of a datagram that needs no resolution: the one of its group, or the broadcast.
//
// RFC 1112 sec 6.4: "An IP host group address is mapped to an Ethernet multicast address by placing the low-order
// 23-bits of the IP address into the low-order 23 bits of the Ethernet multicast address 01-00-5E-00-00-00 (hex)."
static void out_forward_mac(embed_u8 *work, const OutWay *way, embed_u8 *mac)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = g_out_broadcast, .bytes = IDEMIP_MAC_LEN);
#if IDEMIP_ENABLE_IPV4
    if (way->cast == IDEMIP_PATH_GROUP && way->version == IDEMIP_IP4_VERSION)
    {
        embed_u8 *const unit = OUT_CTX(work)->units.ip4_addr;
        // Explicit cast narrows the read to its width.
        IDEMIP_IP4_ADDR_IO(unit)->mcast_args.group =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = way->next_hop, .width = MMGR_ENDIAN_32);
        Ip4Addr.mcast_mac(unit);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = mac, .src = IDEMIP_IP4_ADDR_IO(unit)->mac, .bytes = IDEMIP_MAC_LEN);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (way->cast == IDEMIP_PATH_GROUP && way->version == IDEMIP_IP6_VERSION)
    {
        out_group_mac(mac, way->next_hop);
    }
#endif
    (void)work;
    (void)way;
}

static void out_place_forward(embed_u8 *work, embed_u8 index, const OutWay *way)
{
    const OutputForwardArgs *const args = &OUT_IO(work)->forward_args;
    embed_u8 *const dgram = OUT_DGRAM_AT(work, index);
    embed_u8 *const frag = OUT_FRAG_AT(work, index);
    embed_u8 mac[IDEMIP_MAC_LEN];
    out_forward_mac(work, way, mac);
    out_start(work, index, way, IDEMIP_OUTPUT_NETIF_ANY, mac);
    OUT_ROW_AT(work, index)->f.from = args->from;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram, .src = args->hdr, .bytes = args->hdr_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dgram + args->hdr_len, .src = args->payload, .bytes = args->payload_len);
    const embed_word len = (embed_word)args->hdr_len + args->payload_len;
#if IDEMIP_ENABLE_IPV4
    if (way->version == IDEMIP_IP4_VERSION)
    {
        Ip4Frag.clear(frag);
        IDEMIP_IP4_FRAG_IO(frag)->begin_args = (Ip4FragBeginArgs){.dgram = dgram, .len = len, .mtu = args->mtu};
        Ip4Frag.begin(frag);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (way->version == IDEMIP_IP6_VERSION)
    {
        Ip6Frag.clear(frag);
        IDEMIP_IP6_FRAG_IO(frag)->begin_args = (Ip6FragBeginArgs){.pkt = dgram, .len = len, .mtu = args->mtu};
        Ip6Frag.begin(frag);
    }
#endif
}

#if IDEMIP_RUNS_DSLITE_IF
// The datagram of another host to the AFTR. It keeps its header, and the packet around it goes in fragments where it
// must.
//
// RFC 7084 sec 4.4.2: "The IPv6 CE router MUST NOT perform IPv4 Network Address Translation (NAT) on IPv4 traffic
// encapsulated using DS-Lite."
// RFC 6333 sec 4.2: "A DS-Lite CPE SHOULD NOT operate a NAT function between an internal interface and a B4 interface,"
// RFC 6333 sec 5.3: "The inner IPv4 packet MUST NOT be fragmented."
// RFC 2473 sec 7.2: "the tunnel entry-point node encapsulates the original packet, and subsequently fragments the
// resulting IPv6 tunnel packet into IPv6 fragments that do not exceed the Path MTU to the tunnel exit-point."
static void out_forward_dslite(embed_u8 *work)
{
    OutputIo *const io = OUT_IO(work);
    const OutputForwardArgs *const args = &io->forward_args;
    const embed_word total = (embed_word)args->hdr_len + args->payload_len;
    const DsliteIfIo *const tunnel = out_dslite(work, args->netif);
    Ip6Path way;
    io->error = out_aftr_path(work, tunnel, &way);
    if (io->error == IDEMIP_OUTPUT_ERR_NONE &&
        (total > IDEMIP_DSLITE_MTU || (total > out_aftr_mtu(&way) && idemip_ip4_df(args->hdr))))
    {
        io->error = IDEMIP_OUTPUT_ERR_TOO_BIG;
    }
    if (io->error != IDEMIP_OUTPUT_ERR_NONE)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_DISCARDS, 1u);
        return;
    }
    embed_u32 ident = 0u;
    const embed_u8 index = out_aftr_row(work, &way, total, &ident);
    if (index == OUT_ROW_NONE)
    {
        out_count(work, IDEMIP_STAT_IP4_OUT_DISCARDS, 1u);
        io->status = IDEMIP_BUSY;
        return;
    }
    OUT_ROW_AT(work, index)->f.from = args->from;
    embed_u8 *const datagram = OUT_DGRAM_AT(work, index) + IDEMIP_IPV6_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = datagram, .src = args->hdr, .bytes = args->hdr_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = datagram + args->hdr_len, .src = args->payload,
               .bytes = args->payload_len);
    out_carry(work, index, tunnel, &way, ident);
    out_run(work);
    io->status = IDEMIP_OK;
}
#endif

#if IDEMIP_RUNS_SIXRD_IF
// The packet of another host into the tunnel. The forwarder refused one that is longer than the tunnel takes.
static void out_forward_tunnel(embed_u8 *work)
{
    OutputIo *const io = OUT_IO(work);
    const OutputForwardArgs *const args = &io->forward_args;
    OutOuter outer;
    io->error = out_outer_path(work, idemip_ip6_dst(args->hdr), idemip_ip6_traffic_class(args->hdr), &outer);
    if (io->error != IDEMIP_OUTPUT_ERR_NONE)
    {
        out_count(work, IDEMIP_STAT_IP6_OUT_DISCARDS, 1u);
        return;
    }
    const OutWay way = out_way4(&outer.path);
    const embed_u8 index = out_row(work, &way);
    embed_u16 ident = 0u;
    if (index == OUT_ROW_NONE || out_identify(work, EMBED_FALSE, &ident) != IDEMIP_OK)
    {
        out_count(work, IDEMIP_STAT_IP6_OUT_DISCARDS, 1u);
        io->status = IDEMIP_BUSY;
        return;
    }
    out_start(work, index, &way, IDEMIP_OUTPUT_NETIF_ANY, g_out_broadcast);
    OUT_ROW_AT(work, index)->f.from = args->from;
    embed_u8 *const packet = OUT_DGRAM_AT(work, index) + IDEMIP_IPV4_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet, .src = args->hdr, .bytes = IDEMIP_IPV6_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = packet + IDEMIP_IPV6_HDR_LEN, .src = args->payload,
               .bytes = args->payload_len);
    // Explicit cast narrows the length, which IDEMIP_OUTPUT_BYTES bounds at 65535
    out_enclose(work, index, &outer, (embed_u16)(IDEMIP_IPV6_HDR_LEN + args->payload_len), ident);
    out_run(work);
    io->status = IDEMIP_OK;
}
#endif

void idemip_output_forward(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputForwardArgs *const args = &io->forward_args;
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL || !out_forward_ok(args))
    {
        return;
    }
    // The datagrams before this one go first, so the order of the arrivals is the order on the link.
    out_run(work);

    // Explicit cast narrows the four bits of the version
    OutWay way = {.netif = args->netif, .version = (embed_u8)(args->hdr[0] >> OUT_VERSION_SHIFT), .cast = args->cast};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = way.next_hop, .src = args->next_hop, .bytes = out_hop_len(way.version));
    const OutCounters *const counters = OUT_COUNTERS(way.version);
    const embed_u32 total = (embed_u32)args->hdr_len + args->payload_len;
    const embed_bool divide = (embed_bool)(total > args->mtu);
    // RFC 4293 sec 5: each datagram that "was successful in finding a path" counts, and a discard after that too.
    out_count(work, counters->forwards, 1u);
#if IDEMIP_RUNS_DSLITE_IF
    if (way.version == IDEMIP_IP4_VERSION && way.cast == IDEMIP_PATH_UNICAST &&
        out_dslite(work, args->netif) != EMBED_NULL)
    {
        out_forward_dslite(work);
        return;
    }
#endif
    if (divide)
    {
        out_count(work, counters->frag_reqds, 1u);
    }
    io->error = IDEMIP_OUTPUT_ERR_TOO_BIG;
    if (divide && !out_may_divide(args->hdr, way.version))
    {
        out_count(work, counters->frag_fails, 1u);
        return;
    }
    if (total > IDEMIP_OUTPUT_BYTES)
    {
        out_count(work, counters->discards, 1u);
        return;
    }
    io->error = IDEMIP_OUTPUT_ERR_NONE;
#if IDEMIP_RUNS_SIXRD_IF
    if (way.version == IDEMIP_IP6_VERSION && out_is_tunnel(work, args->netif))
    {
        out_forward_tunnel(work);
        return;
    }
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    if (args->probe != 0u)
    {
        out_probe(work, args->probe, args->probe_netif);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (args->probe6 != EMBED_NULL)
    {
        out_probe6(work, args->netif, args->probe6);
    }
#endif
    const embed_u8 index = out_row(work, &way);
    if (index == OUT_ROW_NONE)
    {
        out_count(work, counters->discards, 1u);
        io->status = IDEMIP_BUSY;
        return;
    }
    out_place_forward(work, index, &way);
    out_run(work);
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_ICMP_ERRORS
// The octets of the IPv4 header that this node put in front of a packet, or 0 for a row with none. A datagram of
// protocol 41 of another host has another source.
//
// RFC 4213 sec 3.4: "the originating node MAY send an ICMPv6 error of type "unreachable" with code "address
// unreachable" to the IPv6 source."
static embed_u16 out_outer_len(embed_u8 *work, embed_u8 index)
{
#if IDEMIP_RUNS_SIXRD_IF
    const embed_u8 *const dgram = OUT_DGRAM_AT(work, index);
    embed_u8 *const unit = OUT_CTX(work)->units.sixrd;
    if (unit != EMBED_NULL && OUT_ROW_AT(work, index)->f.version == IDEMIP_IP4_VERSION &&
        idemip_ip4_proto(dgram) == IDEMIP_SIXRD_PROTO && idemip_ip4_src(dgram) == IDEMIP_SIXRD_IF_IO(unit)->site)
    {
        return IDEMIP_IPV4_HDR_LEN;
    }
#endif
#if IDEMIP_RUNS_DSLITE_IF
    const embed_u8 *const packet = OUT_DGRAM_AT(work, index);
    const embed_bool holds = (embed_bool)(OUT_ROW_AT(work, index)->f.version == IDEMIP_IP6_VERSION &&
                                          idemip_ip6_next_hdr(packet) == IDEMIP_DSLITE_PROTO);
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const DsliteIfIo *const other = out_dslite(work, i);
        if (holds && other != EMBED_NULL && idemip_bytes_eq(idemip_ip6_dst(packet), other->aftr, IDEMIP_IP6_ADDR_LEN))
        {
            return IDEMIP_IPV6_HDR_LEN;
        }
    }
#endif
    (void)work;
    (void)index;
    return 0u;
}
#endif

void idemip_output_undelivered(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    io->back.frame = EMBED_NULL;
    io->back.len = 0u;
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL)
    {
        return;
    }
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = IDEMIP_BUSY;
#if IDEMIP_ENABLE_ICMP_ERRORS
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS && io->status == IDEMIP_BUSY; i++)
    {
        OutRow *const row = OUT_ROW_AT(work, i);
        if (row->f.state != OUT_STATE_FAILED)
        {
            continue;
        }
        row->f.state = OUT_STATE_FREE;
        const NetifIo *const nf = out_netif(work, row->f.from);
        if (nf->status != IDEMIP_OK)
        {
            continue; // the interface to the source went away
        }
        const embed_u16 outer = out_outer_len(work, i);
        embed_u8 *const frame = OUT_FRAME_AT(work, i) + outer;
        // Explicit cast narrows the frame, which IDEMIP_OUTPUT_ROOM bounds
        io->back.len = (embed_u16)(IDEMIP_ETH_HDR_LEN + out_len(work, i) - outer);
        idemip_eth_build(frame, nf->hwaddr, g_out_no_mac,
                         // The version of the datagram in a tunnel is the other one.
                         out_type((outer == 0u)                            ? row->f.version
                                  : (row->f.version == IDEMIP_IP6_VERSION) ? (embed_u8)IDEMIP_IP4_VERSION
                                                                           : (embed_u8)IDEMIP_IP6_VERSION));
        io->back.frame = frame;
        io->path.netif = row->f.from;
        io->status = IDEMIP_OK;
    }
#endif
}

#endif // IDEMIP_ENABLE_FORWARD

#if IDEMIP_ENABLE_IPV4
// The place of an IPv4 address: 0 on a connected network, 1 behind a gateway, and 2 with no path.
static embed_u8 out_place4(embed_u8 *work, embed_u32 dst)
{
    const OutputPath4Args ask = {.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Ip4Path path;
    if (out_path(work, &ask, EMBED_FALSE, &path) != IDEMIP_OUTPUT_ERR_NONE)
    {
        return 2u;
    }
    return (embed_u8)((path.next_hop == dst) ? 0u : 1u); // Explicit cast narrows a place, which is 0 or 1
}

// RFC 1123 sec 6.1.3.4: "When the host name-to-address function encounters a host with multiple addresses, it SHOULD
// rank or sort the addresses using knowledge of the immediately connected network number(s) and any other applicable
// performance or history information."
// Two addresses of one place keep the order of the server.
static void out_rank4(embed_u8 *work, const OutputRankArgs *args)
{
    embed_u8 place[IDEMIP_DNS_ADDRESSES];
    for (embed_u8 i = 0u; i < args->count; i++)
    {
        // Explicit cast narrows the read to its width.
        place[i] = out_place4(work, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                          .src = args->addrs + ((embed_word)i * IDEMIP_IP6_ADDR_LEN),
                                                          .width = MMGR_ENDIAN_32));
    }
    embed_u8 *out = args->out;
    for (embed_u8 now = 0u; now <= 2u; now++)
    {
        for (embed_u8 i = 0u; i < args->count; i++)
        {
            if (place[i] == now)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out,
                           .src = args->addrs + ((embed_word)i * IDEMIP_IP6_ADDR_LEN), .bytes = IDEMIP_IP6_ADDR_LEN);
                out += IDEMIP_IP6_ADDR_LEN;
            }
        }
    }
}
#endif

#if IDEMIP_ENABLE_IPV6
// RFC 6724 sec 6 over the list. Rule 1 has an address with no path as one that the host cannot reach.
//
// RFC 1123 sec 6.1.3.4: "When the host name-to-address function encounters a host with multiple addresses, it SHOULD
// rank or sort the addresses using knowledge of the immediately connected network number(s) and any other applicable
// performance or history information."
static void out_rank6(embed_u8 *work, const OutputRankArgs *args)
{
    embed_u8 *const select = OUT_CTX(work)->units.ip6_select;
    Ip6SelectIo *const io = IDEMIP_IP6_SELECT_IO(select);
    Ip6Select.dest_clear(select);
    for (embed_u8 i = 0u; i < args->count; i++)
    {
        const embed_u8 *const dst = args->addrs + ((embed_word)i * IDEMIP_IP6_ADDR_LEN);
        const OutputPath6Args ask = {.dst = dst,
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
                                     .prefer = args->prefer,
#endif
                                     .netif = IDEMIP_OUTPUT_NETIF_ANY};
        Ip6Path path;
        const IdemIpOutputError error = out_path6(work, &ask, &path);
        io->dest_args = (Ip6SelectDestArgs){
            .addr = dst, .netif = path.netif, .unreachable = (embed_bool)(error != IDEMIP_OUTPUT_ERR_NONE)};
        Ip6Select.dest_add(select);
    }
    const Ip6PathArgs tables = out_path6_args(work);
    ip6_path.candidates(&tables);
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    io->query_args.prefer = args->prefer;
#endif
    Ip6Select.dest_sort(select);
    for (embed_u8 i = 0u; i < args->count; i++)
    {
        io->query_args.index = i;
        Ip6Select.dest_at(select);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = args->out + ((embed_word)i * IDEMIP_IP6_ADDR_LEN), .src = io->dest,
                   .bytes = IDEMIP_IP6_ADDR_LEN);
    }
}
#endif

void idemip_output_rank(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    const OutputRankArgs *const args = &io->rank_args;
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL || args->addrs == EMBED_NULL ||
        args->out == EMBED_NULL || args->count > IDEMIP_DNS_ADDRESSES)
    {
        return;
    }
#if IDEMIP_ENABLE_IPV6
    if (args->ipv6 && OUT_CTX(work)->units.ip6_select != EMBED_NULL)
    {
        out_rank6(work, args);
        io->status = IDEMIP_OK;
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (!args->ipv6)
    {
        out_rank4(work, args);
        io->status = IDEMIP_OK;
    }
#endif
}

void idemip_output_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    out_reset(io);
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL)
    {
        return;
    }
#if IDEMIP_ENABLE_IPV4
    // RFC 1191 sec 6.3 has the estimates end after a time, and a "timer-driven procedure" that looks for them.
    embed_u8 *const table = OUT_CTX(work)->units.ip4_route;
    if (table != EMBED_NULL)
    {
        IDEMIP_IP4_ROUTE_IO(table)->now_ms = io->now_ms;
        Ip4Route.tick(table);
    }
#endif
    io->error = IDEMIP_OUTPUT_ERR_NONE;
    io->status = (out_turn(work) != OUT_STEP_NONE) ? IDEMIP_OK : IDEMIP_BUSY;
}

// The time to the end of the wait of one row for its hardware address. An answer that is in the table is work at once.
// Each request and each solicitation is a timer of the table.
static embed_u32 out_until(embed_u8 *work, embed_u8 index)
{
    const OutRow *const row = OUT_ROW_AT(work, index);
    const embed_u32 now = OUT_IO(work)->now_ms;
    embed_u32 until = 0u;
#if IDEMIP_ENABLE_IPV4
    if (row->f.version == IDEMIP_IP4_VERSION)
    {
        embed_u8 *const arp = OUT_CTX(work)->units.arp;
        IDEMIP_ARP_IO(arp)->find_args =
            (ArpFindArgs){// Explicit cast narrows the read to its width.
                          .spa = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = row->f.next_hop,
                                                       .width = MMGR_ENDIAN_32),
                          .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4,
                          .netif = row->f.netif};
        ArpTable.find(arp);
        if (IDEMIP_ARP_IO(arp)->status == IDEMIP_BUSY)
        {
            until =
                ms.sooner(IDEMIP_TIMEOUT_FOREVER, now, row->f.since_ms + (embed_u32)IDEMIP_ARP_MAXPENDING_S * 1000u);
        }
    }
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *const cache = OUT_CTX(work)->nd6[row->f.netif];
    if (row->f.version == IDEMIP_IP6_VERSION && cache != EMBED_NULL)
    {
        Nd6Io *const nd = IDEMIP_ND6_IO(cache);
        nd->neighbor_args = (Nd6NeighborArgs){.addr = row->f.next_hop};
        Nd6Cache.neighbor_find(cache);
        if (nd->status == IDEMIP_OK)
        {
            until = (nd->state == IDEMIP_ND6_INCOMPLETE) ? IDEMIP_TIMEOUT_FOREVER : 0u;
        }
#if IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
        else if (row->f.held)
        {
            // The end of the test wakes the tick, and the packet then asks for its neighbor.
            until = (out_source6(work, index) == IDEMIP_NETIF_ADDR6_OPTIMISTIC) ? IDEMIP_TIMEOUT_FOREVER : 0u;
        }
#endif
        else if (!row->f.asked)
        {
            until = ms.sooner(IDEMIP_TIMEOUT_FOREVER, now, row->f.since_ms + OUT_ND6_WAIT_MS); // the cache is full
        }
    }
#endif
    return until;
}

void idemip_output_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    OutputIo *const io = OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!out_ready(work) || OUT_CTX(work)->units.netif == EMBED_NULL)
    {
        return;
    }
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
#if IDEMIP_ENABLE_IPV4
    embed_u8 *const table = OUT_CTX(work)->units.ip4_route;
    if (table != EMBED_NULL)
    {
        IDEMIP_IP4_ROUTE_IO(table)->now_ms = io->now_ms;
        Ip4Route.wait(table);
        until = IDEMIP_IP4_ROUTE_IO(table)->until_ms;
    }
#endif
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        until = (OUT_IF_AT(work, i)->f.held_len != 0u) ? 0u : until;
    }
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        const OutRow *const row = OUT_ROW_AT(work, i);
        if (row->f.state == OUT_STATE_FREE)
        {
            continue;
        }
        // A datagram to this host does not resolve. An interface that went away ends its datagrams at once.
        const embed_bool asks =
            (embed_bool)(row->f.state == OUT_STATE_RESOLVE && OUT_IF_AT(work, row->f.netif)->f.dma != EMBED_NULL &&
                         out_usable(out_netif(work, row->f.netif)));
        const embed_u32 one = asks ? out_until(work, i) : 0u;
        until = (one < until) ? one : until;
    }
    io->until_ms = until;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
