// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dispatch.c
 * @brief One frame, walked the five steps of RFC 1122 sec 3.1, to the pcb that owns it.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context, the per-interface rows and the per-connection rows are all regions of that
 * borrow at compile-time offsets. The borrows this path calls into are addresses the context carries
 * and are not held past the call that uses them.
 */

#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/dispatch.h"

#if IDEMIP_ENABLE_ETHERNET

#include "src/ip/pseudo.h"

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
#include "src/core/forward.h"
#include "src/core/output.h"
#endif
#if IDEMIP_ENABLE_IPV4
#include "src/arp/arp.h"
#include "src/dhcp/dhcp4.h"
#include "src/icmp/irdp.h"
#include "src/ip/ip4_forward_options.h"
#include "src/ip/ip4_security.h"
#include "src/ip/ip4_source_route.h"
#include "src/ip/ipv4.h"
#endif
#if IDEMIP_ENABLE_IPV6
#include "src/ip/ip6_options.h"
#include "src/ip/ipv6.h"
#endif
#if IDEMIP_ENABLE_UDP
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_group.h"
#include "src/udp/udp_options.h"
#include "src/udp/udp_reass.h"
#endif
#if IDEMIP_ENABLE_TCP
#include "src/arp/arp_defines.h"
#include "src/common_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/vlan_defines.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_in.h"
#endif

EMBED_BEGIN_DECLS

#if IDEMIP_ENABLE_UDP

// Who has the datagram of a walk so far: nobody, a reassembler that waits for the rest of it, or a binding that got it.
enum
{
    D_UDP_TOLD_NOBODY = 0,
    D_UDP_TOLD_A_PART,
    D_UDP_TOLD_ALL,
};

// What the delivery of one datagram to its bindings needs. The two addresses are in the frame, or in the buffer of a
// datagram that came in fragments, and the next input ends both.
typedef struct
{
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
#if IDEMIP_ENABLE_UDP_OPTIONS
    IdemIpUdpOptionsVerdict verdict;
#endif
    embed_u16 cov;
    embed_u16 next; ///< the next binding of the group, or IDEMIP_UDP_PCB_NONE
    embed_u8 ip_version;
    embed_u8 sum_kind;
    embed_u8 told;
    embed_bool lite;
#if IDEMIP_RUNS_UDP_GROUPS
    embed_bool group;
#endif
} DispatchUdp;

#endif // IDEMIP_ENABLE_UDP

// The one definition, private to this TU. The bound borrows are copied out of the operand block, so a
// later call does not read an operand some other caller overwrote.
typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *loopif;
    embed_u8 *vlan;
#if IDEMIP_ENABLE_IPV4
    embed_u8 *arp;
    embed_u8 *ip4_addr;
    embed_u8 *ip4_reass;
    embed_u8 *icmp_in;
    embed_u8 *igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *ip6_addr;
    embed_u8 *ip6_reass;
    embed_u8 *icmp6_in;
    embed_u8 *mld6;
    embed_bool ip6_alert;   ///< the packet in hand carried an RFC 2711 Router Alert
    embed_u16 next_hdr_off; ///< the octet of the packet in hand that names its upper-layer protocol
#endif
#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
    embed_u8 *raw_pcb;
#if IDEMIP_ENABLE_ICMP_PROBE
    embed_u8 *icmp_probe;
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *output;
#if IDEMIP_ENABLE_FORWARD
    embed_u8 *forward;
#endif
#if IDEMIP_RUNS_QUERIER
    embed_u8 *querier;
#endif
#endif
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *resolver;
#endif
#if IDEMIP_RUNS_SIXRD_IF
    embed_u8 *sixrd;
#endif
#if IDEMIP_RUNS_SIXRD_IF || IDEMIP_RUNS_DSLITE_IF
    const embed_u8 *inner; ///< the packet that came out of the tunnel in this frame, or null
    embed_word inner_len;  ///< the octets from there to the end of the datagram
#endif
    embed_bool to_group; ///< the packet in hand has a broadcast or multicast destination
#if IDEMIP_ENABLE_ICMP_ERRORS
    embed_u32 owed_word; ///< the 32 bits behind the checksum of the ICMP error that the drop owes
    embed_u8 owed_type;  ///< its type
    embed_u8 owed_code;  ///< its code
    embed_bool owed;     ///< a drop of this call owes one
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    embed_bool owed_label; ///< it is an error of RFC 1108 sec 2.8, which has a label of its own
#endif
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    embed_bool forwarded; ///< the datagram in hand is one of another host, so its message is one of a router
#endif
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    embed_bool stamped; ///< the datagram in hand has the time of this router, so its reply takes the option as it is
#endif
#endif
#if IDEMIP_ENABLE_UDP
    embed_u8 *udp_pcb;
    embed_u8 *udplite;
#if IDEMIP_RUNS_UDP_GROUPS
    embed_u8 *udp_group;
#endif
    DispatchUdp udp;
#endif
#if IDEMIP_ENABLE_TCP
    embed_u8 *tcp_pcb;
    embed_u8 *tcp_in;
    embed_u8 *tcp_isn;
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *tcp_out;
#endif
#if IDEMIP_ENABLE_TCP_AO
    embed_u8 *tcp_ao;
#endif
    embed_u16 hold_desc; ///< the descriptor a re-delivery reported, unpinned on the call after
    embed_u8 hold_netif;
    embed_u8 ack_cursor;
#endif
    embed_u32 ready;
    embed_bool counted; ///< the last call for this frame counted it up to here, and reported BUSY
} DispatchCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_DISPATCH_OFF_CTX, EMBED_SIZEOF(DispatchCtx), IDEMIP_DISPATCH_OFF_END, "dispatch's context");

// RFC 3927 sec 2.1, 169.254/16.
#define D_LINK_LOCAL 0xA9FE0000u
#define D_LINK_LOCAL_MASK 0xFFFF0000u

// RFC 2131 sec 4.1: "DHCP messages from a server to a client are sent to the 'DHCP client' port (68)."
#define D_DHCP_CLIENT_PORT 68u
// RFC 9915 sec 7.2: "Clients MUST listen for DHCP messages on UDP port 546."
#define D_DHCP6_CLIENT_PORT 546u

// The mark clear leaves.
#define DISPATCH_READY 0x44535043u

// One interface's row: its ring pair, its IEEE 802.1Q membership, and the Gauge holding the last
// VLAN ID a policy drop discarded.
typedef struct
{
    embed_u8 *dma;
    embed_u8 *ndp;        // null where the caller has the messages of Neighbor Discovery
    embed_u8 *ip4_config; // null where the caller runs the addresses of IPv4
    embed_u8 *ip6_config; // null where the caller runs the DHCPv6 client
    embed_u8 *dslite;     // null where the row is no DS-Lite tunnel
    embed_u16 vid;
    embed_u16 last_vid;
    embed_u8 tagged;
    embed_u8 switches; // the D_IF_ bits
    embed_u8 pad[(1u << IDEMIP_DISPATCH_IF_ENTRY_SHIFT) - ((5u * EMBED_SIZEOF(embed_u8 *)) + (2u * 2u) + 2u)];
} DispatchIfRow;

// The switches of an interface, each one off until the caller raises it.
#define D_IF_SOURCE_ROUTING (1u << 0)   // RFC 1122 sec 3.3.5, forward a source route that goes on
#define D_IF_ECHO_OPTIONS (1u << 1)     // RFC 1122 sec 3.2.2.6, the caller puts the recorded options in an Echo Reply
#define D_IF_ROUTER_DISCOVERY (1u << 2) // RFC 1256, the caller takes the two messages
#define D_IF_IGNORE_ECHO (1u << 3)      // RFC 1812 sec 4.3.3.6, no Echo Request gets an answer
#define D_IF_DIRECTED (1u << 5)         // RFC 2644 sec 3, a router takes the directed broadcasts of this link
#define D_IF_NO_UNREACHABLE (1u << 4)   // RFC 4443 sec 3.1, no Destination Unreachable goes out
#define D_IF_NO_REDIRECT (1u << 6)      // RFC 8504 sec 5.4, no Redirect goes out

// The word of a Parameter Problem whose pointer is at the Total Length (RFC 1812 sec 5.2.2).
#define D_CUT_WORD ((embed_u32)IDEMIP_IP4_OFF_TOTAL_LEN << IDEMIP_ICMP_POINTER_SHIFT)

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
EMBED_STATIC_ASSERT(IDEMIP_ICMP4_ERR_DATAGRAM_MAX >=
                        (2u * IDEMIP_IP4_HDR_MAX) + IDEMIP_ICMP_ERR_HDR_LEN + IDEMIP_ICMP_ERR_QUOTE_DATA,
                    "IDEMIP_ICMP4_ERR_DATAGRAM_MAX must hold a source route, and the longest header with 8 octets");
#endif

EMBED_STATIC_ASSERT(EMBED_SIZEOF(DispatchIfRow) == (1u << IDEMIP_DISPATCH_IF_ENTRY_SHIFT),
                    "a DispatchIfRow is not 1 << IDEMIP_DISPATCH_IF_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

// One connection's row: the RFC 9293 sec 3.10.7.4 MUST-58 aggregation bit, and the interface the
// segments held for it were pinned on, which is what an unpin has to be routed through.
typedef struct
{
    embed_u8 ack_owed;
    embed_u8 netif;
    embed_u8 pad[(1u << IDEMIP_DISPATCH_PCB_ENTRY_SHIFT) - 2u];
} DispatchPcbRow;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(DispatchPcbRow) == (1u << IDEMIP_DISPATCH_PCB_ENTRY_SHIFT),
                    "a DispatchPcbRow is not 1 << IDEMIP_DISPATCH_PCB_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

// The caller's borrow, split: the operand block, the context, then the two tables. dispatch.h
// publishes the offsets; the asserts below prove the span covers them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_DISPATCH_OFF_CTX + EMBED_SIZEOF(DispatchCtx) <= IDEMIP_DISPATCH_CTX_BYTES,
                    "IDEMIP_DISPATCH_CTX_BYTES is short of the operand block and the context - raise it in "
                    "idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_DISPATCH_OFF_END <= IDEMIP_DISPATCH_BORROW,
                    "IDEMIP_DISPATCH_BORROW is short of the borrow map - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define D_IO(w) IDEMIP_DISPATCH_IO(w)
#define D_CTX(w) ((DispatchCtx *)(void *)((w) + IDEMIP_DISPATCH_OFF_CTX))
#define D_IF_AT(w, i)                                                                                                  \
    ((DispatchIfRow *)(void *)((w) + IDEMIP_DISPATCH_OFF_IF + ((embed_word)(i) << IDEMIP_DISPATCH_IF_ENTRY_SHIFT)))
#define D_PCB_AT(w, i)                                                                                                 \
    ((DispatchPcbRow *)(void *)((w) + IDEMIP_DISPATCH_OFF_PCB + ((embed_word)(i) << IDEMIP_DISPATCH_PCB_ENTRY_SHIFT)))

// The frame of a datagram that came in fragments. Its Ethernet header takes 14 of the 16 octets ahead of the datagram.
#define D_WHOLE(w) ((w) + IDEMIP_DISPATCH_OFF_WHOLE + (16u - IDEMIP_ETH_HDR_LEN))

static embed_bool d_ready(embed_u8 *work)
{
    return (embed_bool)(D_CTX(work)->ready == DISPATCH_READY);
}

// --- the counters ----------------------------------------------------------
// RFC 2863 sec 6 and RFC 4293 sec 5. A build with no counter set bound still dispatches; the count is
// simply not kept.

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
// Whether a count is kept: a counter set is bound, and the frame did not count before.
static embed_bool d_counts(embed_u8 *work)
{
    const DispatchCtx *ctx = D_CTX(work);
    return (embed_bool)(ctx->stats != EMBED_NULL && !ctx->counted);
}

static void d_add(embed_u8 *work, IdemIpStatsCounter id, embed_u32 value)
{
    DispatchCtx *ctx = D_CTX(work);
    if (!d_counts(work))
    {
        return;
    }
    IDEMIP_STATS_IO(ctx->stats)->ctr_args.id = id;
    IDEMIP_STATS_IO(ctx->stats)->ctr_args.value = value;
    Stats.bump(ctx->stats);
}

static void d_bump(embed_u8 *work, IdemIpStatsCounter id)
{
    d_add(work, id, 1u);
}
#endif

// The index bound is written out here, at d_pin and at d_unpin because each of the three indexes a
// table with it, and it is not measured at any of them: idemip_dispatch_input refuses an interface
// past IDEMIP_NETIF_COUNT before io->netif is set, and every one of the three reads that field.
static void d_if_bump(embed_u8 *work, embed_u8 netif, IdemIpStatsIfCounter id, embed_u32 value)
{
    DispatchCtx *ctx = D_CTX(work);
    if (ctx->stats == EMBED_NULL || ctx->counted || netif >= IDEMIP_NETIF_COUNT) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    // No link delivered the copy of a group datagram of this host.
    if (D_IO(work)->input_args.copy)
    {
        return;
    }
    IDEMIP_STATS_IO(ctx->stats)->if_args.netif = netif;
    IDEMIP_STATS_IO(ctx->stats)->if_args.id = id;
    IDEMIP_STATS_IO(ctx->stats)->if_args.value = value;
    Stats.if_bump(ctx->stats);
}

// The frame goes no further. The layer that drops it counts it in its own MIB.
//
// RFC 1122 sec 3.1: "a host SHOULD provide the capability of logging the error (see Section 1.2.3), including the
// contents of the silently-discarded datagram, and SHOULD record the event in a statistics counter"
// RFC 1812 sec 4.2.1: "a router SHOULD provide the capability of logging the error (see Section [1.3.3]), including the
// contents of the silently discarded datagram, and SHOULD count datagrams discarded."
// RFC 1812 sec 4.2.2.11: "As with any datagram a router discards, the datagram discard SHOULD be counted."
static void d_drop(embed_u8 *work, IdemIpDispatchDrop why)
{
    DispatchIo *io = D_IO(work);
    io->drop = why;
    io->act |= IDEMIP_DISPATCH_ACT_DROP;
}

#if IDEMIP_ENABLE_TCP
// Whether the resolver opened the connection of this TCB. The application then hears nothing of it.
static embed_bool d_is_resolvers(embed_u8 *work, embed_u16 pcb)
{
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *const unit = D_CTX(work)->resolver;
    if (unit == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_RESOLVER_IO(unit)->tcp_args = (ResolverTcpArgs){.pcb = pcb};
    Resolver.owns(unit);
    return (embed_bool)(IDEMIP_RESOLVER_IO(unit)->status == IDEMIP_OK);
#else
    (void)work;
    (void)pcb;
    return EMBED_FALSE;
#endif
}

// The octets of a connection of the resolver go to it, and the results have no word of that connection.
static void d_stream(embed_u8 *work)
{
    DispatchIo *const io = D_IO(work);
#if IDEMIP_ENABLE_TCP_ICMP
    const embed_bool told = (embed_bool)(io->tcp_icmp_verdict != IDEMIP_TCP_ICMP_NONE);
#else
    const embed_bool told = EMBED_FALSE;
#endif
    if ((io->pcb_kind != IDEMIP_DISPATCH_PCB_TCP && !told) || !d_is_resolvers(work, io->pcb))
    {
        return;
    }
#if IDEMIP_RUNS_RESOLVER
    if ((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u)
    {
        embed_u8 *const unit = D_CTX(work)->resolver;
        IDEMIP_RESOLVER_IO(unit)->tcp_args = (ResolverTcpArgs){
            .data = io->frame + io->text_off, .now_ms = io->input_args.now_ms, .pcb = io->pcb, .len = io->text_len};
        Resolver.tcp_in(unit);
    }
#endif
    io->act &= ~(embed_u32)(IDEMIP_DISPATCH_ACT_DELIVER | IDEMIP_DISPATCH_ACT_TCP);
    io->tcp_act = 0u;
#if IDEMIP_ENABLE_TCP_ICMP
    io->tcp_icmp_verdict = IDEMIP_TCP_ICMP_NONE;
#endif
    io->pcb_kind = IDEMIP_DISPATCH_PCB_NONE;
    io->pcb = 0u;
    io->text_len = 0u;
}
#endif

// The interface drops the frame, so no higher layer gets it.
static void d_if_drop(embed_u8 *work, IdemIpDispatchDrop why, IdemIpStatsIfCounter if_ctr)
{
    d_drop(work, why);
    d_if_bump(work, D_IO(work)->netif, if_ctr, 1u);
}

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
// RFC 4293 sec 5, icmpMsgStatsTable: "The system should track each ICMP type value, even if that ICMP type is not
// supported by the system." A message that came counts here when its checksum is good, as only then is its type known.
// A later fault, such as a bad length, does not change that.
static void d_icmp_type(embed_u8 *work, embed_u8 ip_version, embed_u8 type, embed_bool out)
{
    if (!d_counts(work))
    {
        return;
    }
    embed_u8 *const stats = D_CTX(work)->stats;
    IDEMIP_STATS_IO(stats)->icmp_args =
        (StatsIcmpArgs){.value = 1u, .ip_version = ip_version, .type = type, .out = out};
    Stats.icmp_bump(stats);
}
#endif

// --- the pin protocol ------------------------------------------------------
// A unit that holds a frame past dispatch keeps the receive buffer out of the engine's hands, so the
// descriptor is pinned before the unit is handed it and unpinned when the unit gives it back.

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
// True when the frame may be held past this call. An interface with no ring bound here has none this
// module can reach, so the descriptor is the caller's own token: it is recorded and reported and
// nothing is pinned, the caller keeping it out of whatever holds it. A frame in no descriptor at all
// cannot be held either way.
static embed_bool d_pin(embed_u8 *work, embed_u8 netif, embed_u16 desc)
{
    // The index is not measured, for the reason written at d_if_bump.
    if (netif >= IDEMIP_NETIF_COUNT || desc == IDEMIP_DISPATCH_DESC_NONE) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE;
    }
    // A datagram that came in fragments is in no descriptor, and the next one writes over it.
    if (D_IO(work)->frame != D_IO(work)->input_args.frame)
    {
        return EMBED_FALSE;
    }
    DispatchIfRow *row = D_IF_AT(work, netif);
    if (row->dma == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    IDEMIP_DMA_IO(row->dma)->desc_args.index = (embed_u8)desc;
    Dma.pin(row->dma);
    return (embed_bool)(IDEMIP_DMA_IO(row->dma)->status == IDEMIP_OK);
}
#endif

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
static void d_unpin(embed_u8 *work, embed_u8 netif, embed_u16 desc)
{
    // The index is not measured, for the reason written at d_if_bump.
    if (netif >= IDEMIP_NETIF_COUNT || desc == IDEMIP_DISPATCH_DESC_NONE) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    DispatchIfRow *row = D_IF_AT(work, netif);
    if (row->dma == EMBED_NULL)
    {
        return;
    }
    IDEMIP_DMA_IO(row->dma)->desc_args.index = (embed_u8)desc;
    Dma.unpin(row->dma);
}
#endif

// --- the interface record --------------------------------------------------

// Reads one interface's own record into the netif operand block, which stays there until the next
// netif call. False when no interface table is bound or the index names none.
static embed_bool d_netif_get(embed_u8 *work, embed_u8 index)
{
    DispatchCtx *ctx = D_CTX(work);
    if (ctx->netif == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_NETIF_IO(ctx->netif)->if_args.index = index;
    Netif.get(ctx->netif);
    return (embed_bool)(IDEMIP_NETIF_IO(ctx->netif)->status == IDEMIP_OK);
}

#if IDEMIP_ENABLE_IPV4
// The same record, with the address of the interface that has @p peer on its network (RFC 1122 sec 3.3.4.3).
static embed_bool d_netif_near(embed_u8 *work, embed_u8 index, embed_u32 peer)
{
    embed_u8 *const netif = D_CTX(work)->netif;
    if (netif == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_NETIF_IO(netif)->route_args = (NetifRouteArgs){.dst = peer, .index = index};
    Netif.near4(netif);
    return (embed_bool)(IDEMIP_NETIF_IO(netif)->status == IDEMIP_OK);
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
// The RFC 1108 parameters of the interface that the datagram came by, or EMBED_NULL where it does not process the
// option.
static const Ip4SecurityPort *d_security_port(embed_u8 *work)
{
    return d_netif_near(work, D_IO(work)->netif, 0u) ? IDEMIP_NETIF_IO(D_CTX(work)->netif)->security : EMBED_NULL;
}

#if IDEMIP_ENABLE_TCP
// The label is one that a sender named: not the one of a datagram with no option on this link.
static embed_bool d_labelled(embed_u8 *work, const Ip4SecurityLabel *label)
{
    const Ip4SecurityPort *const port = (label->level != 0u) ? d_security_port(work) : EMBED_NULL;
    return (embed_bool)(port != EMBED_NULL &&
                        (label->level != port->implicit.level || label->authority != port->implicit.authority));
}

// The label of the segment to the TCB that it opens, ahead of the connect. The listener has the same one.
static void d_tcp_label(embed_u8 *work, embed_u16 pcb)
{
    embed_u8 *const pcbs = D_CTX(work)->tcp_pcb;
    const Ip4SecurityLabel none = {.authority = 0u, .level = 0u};
    const embed_bool named = d_labelled(work, &D_IO(work)->label);
    IDEMIP_TCP_PCB_IO(pcbs)->label_args = (TcpPcbLabelArgs){.label = named ? D_IO(work)->label : none, .index = pcb};
    TcpPcb.label(pcbs);
}

#if IDEMIP_ENABLE_TCP_ICMP
// The label of a datagram that this host sent, from the quote of an ICMP error.
static Ip4SecurityLabel d_quote_label(embed_u8 *work, const embed_u8 *quoted)
{
    Ip4SecurityLabel label = {.authority = 0u, .level = 0u};
    const Ip4SecurityPort *const port = d_security_port(work);
    if (port != EMBED_NULL)
    {
        embed_u8 problem = 0u;
        const Ip4SecurityReadArgs args = {.hdr = quoted, .port = port, .label = &label, .problem = &problem};
        (void)ip4_security.read(&args);
    }
    return label;
}
#endif
#endif
#endif

// RFC 1122 sec 3.2.1.3 case (g), "{ 127, <any> } Internal host loopback address. Addresses of this
// form MUST NOT appear outside a host", and RFC 4291 sec 2.5.3 of ::1: "The loopback address must not
// be used as the source address in IPv6 packets that are sent outside of a single node ... An IPv6
// packet with a
// destination address of loopback must never be sent outside of a single node and must never be
// forwarded by an IPv6 router." RFC 6890 Table 4 records 127.0.0.0/8 with Destination False. So a
// loopback address names this host only on the interface no wire reaches.
static embed_bool d_on_loopback(embed_u8 *work)
{
    DispatchCtx *ctx = D_CTX(work);
    const DispatchIo *io = D_IO(work);
    if (!d_netif_get(work, io->netif))
    {
        return EMBED_FALSE;
    }
    return (embed_bool)((IDEMIP_NETIF_IO(ctx->netif)->flags & (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK) != 0u);
}

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
// RFC 2863 sec 6 has the three packet counters by the address "at this sub-layer", so the Destination Address of the
// frame picks one. RFC 3635 sec 3.2.6 counts "only the number of packets passed to a higher layer".
static void d_if_deliver(embed_u8 *work)
{
    const DispatchIo *io = D_IO(work);
    const embed_u8 *dst = idemip_eth_dst(io->input_args.frame);
    IdemIpStatsIfCounter id = IDEMIP_STAT_IF_IN_UCAST_PKTS;
    if (idemip_eth_is_broadcast(dst))
    {
        id = IDEMIP_STAT_IF_IN_BROADCAST_PKTS;
    }
    else if ((dst[0] & 1u) != 0u)
    {
        id = IDEMIP_STAT_IF_IN_MULTICAST_PKTS;
    }
    d_if_bump(work, io->netif, id, 1u);
}
#endif

// RFC 3635 sec 3.2.5: the octets include "the MAC header and FCS", and "do not include octets in received invalid
// frames". The loopback interface is no Ethernet, so its frame has no FCS.
// RFC 3635 sec 3.2.5: "The Interface MIB octet counters, ifInOctets, ifOutOctets, ifHCInOctets and ifHCOutOctets, MUST
// include all octets in valid frames sent or received on the interface, including the MAC header and FCS"
static void d_if_octets(embed_u8 *work)
{
    const DispatchIo *io = D_IO(work);
    if (io->drop == IDEMIP_DISPATCH_DROP_SHORT || io->drop == IDEMIP_DISPATCH_DROP_VLAN_RESERVED)
    {
        return;
    }
    const embed_u32 fcs = d_on_loopback(work) ? 0u : IDEMIP_ETH_FCS_LEN;
    // Explicit cast narrows the length, which a receive buffer holds below 2^32.
    d_if_bump(work, io->netif, IDEMIP_STAT_IF_IN_OCTETS, (embed_u32)io->input_args.len + fcs);
}

// --- the result ------------------------------------------------------------

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6

// The datagram that a reassembler wrote becomes the frame of the result. It gets an Ethernet header with the addresses
// of the frame that completed it, and no C-Tag.
static void d_whole(embed_u8 *work)
{
    DispatchIo *io = D_IO(work);
    const embed_u8 *const last = io->input_args.frame;
    idemip_eth_build(D_WHOLE(work), idemip_eth_dst(last), idemip_eth_src(last), io->type);
    io->frame = D_WHOLE(work);
    io->ip_off = IDEMIP_ETH_HDR_LEN;
    io->act |= IDEMIP_DISPATCH_ACT_REASSEMBLED;
}

#endif // IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6

static void d_reset(DispatchIo *io)
{
    io->act = 0u;
    io->drop = IDEMIP_DISPATCH_DROP_NONE;
    io->pcb_kind = IDEMIP_DISPATCH_PCB_NONE;
    io->pcb = 0u;
    io->type = 0u;
    io->vid = IDEMIP_DISPATCH_VID_NONE;
    io->last_vid = IDEMIP_DISPATCH_VID_NONE;
    io->pcp = 0u;
    io->tagged = EMBED_FALSE;
    io->frame = EMBED_NULL;
    io->ip_off = 0u;
    io->payload_off = 0u;
    io->payload_len = 0u;
    io->out_len = 0u;
    io->ip_version = 0u;
    io->proto = 0u;
    io->datagram = 0u;
    io->netif = IDEMIP_DISPATCH_NETIF_NONE;
    io->desc = IDEMIP_DISPATCH_DESC_NONE;
    io->err_ptr = 0u;
#if IDEMIP_ENABLE_UDP
    io->udp = EMBED_NULL;
#if IDEMIP_ENABLE_UDP_OPTIONS
    mmgr_buf_zero(&io->udp_datagram_options, EMBED_SIZEOF(io->udp_datagram_options));
    mmgr_buf_zero(&io->udp_fragment_options, EMBED_SIZEOF(io->udp_fragment_options));
    io->udp_tsval_min = 0u;
    io->udp_tsecr_min = 0u;
#endif
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    mmgr_buf_zero(&io->return_route, EMBED_SIZEOF(io->return_route));
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    mmgr_buf_zero(&io->label, EMBED_SIZEOF(io->label));
#endif
#if IDEMIP_ENABLE_TCP
    io->tcp_act = 0u;
    io->text_seq = 0u;
    io->acked = 0u;
    io->text_off = 0u;
    io->text_len = 0u;
    io->reply.seq = 0u;
    io->reply.ack = 0u;
    io->reply.flags = 0u;
#if IDEMIP_ENABLE_TCP_ICMP
    io->tcp_icmp_verdict = IDEMIP_TCP_ICMP_NONE;
#endif
#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
    io->reopened = IDEMIP_TCP_PCB_NONE;
#endif
#endif
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_FASTOPEN
    io->fastopen_len = 0u;
#endif
}

// ===========================================================================
// The transports, which are the same call whichever IP version carried them
// ===========================================================================

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6

// The row of a counter. RFC 4293 sec 5 has one set of objects for the two versions, and a row for each.
static IdemIpStatsCounter d_ip_ctr(embed_u8 ip_version, IdemIpStatsCounter v4, IdemIpStatsCounter v6)
{
    return (ip_version == 6u) ? v6 : v4;
}

// One ICMP message that goes out (RFC 4293 sec 5). The send path counts each one that it takes.
static void d_icmp_out(embed_u8 *work, embed_u8 ip_version, embed_u8 type)
{
#if IDEMIP_ENABLE_IP_OUTPUT
    if (D_CTX(work)->output != EMBED_NULL)
    {
        return;
    }
#endif
    d_bump(work, d_ip_ctr(ip_version, IDEMIP_STAT_ICMP4_OUT_MSGS, IDEMIP_STAT_ICMP6_OUT_MSGS));
    d_icmp_type(work, ip_version, type, EMBED_TRUE);
}

// IP gives the datagram to its protocol. RFC 4293 sec 5 ipSystemStatsInDelivers: "The total number of datagrams
// successfully delivered to IP user-protocols (including ICMP)." What the protocol then finds in it counts in the MIB
// of that protocol.
static void d_ip_deliver(embed_u8 *work, embed_u8 ip_version)
{
    d_bump(work, d_ip_ctr(ip_version, IDEMIP_STAT_IP4_IN_DELIVERS, IDEMIP_STAT_IP6_IN_DELIVERS));
}

// The drop at hand owes an ICMP error, which d_send_owed builds when the frame is done.
//
// RFC 1122 sec 3.3.8: "Wherever practical, hosts MUST return ICMP error datagrams on detection of an error"
static void d_owe(embed_u8 *work, embed_u8 type, embed_u8 code, embed_u32 word)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    DispatchCtx *const ctx = D_CTX(work);
    ctx->owed = EMBED_TRUE;
    ctx->owed_type = type;
    ctx->owed_code = code;
    ctx->owed_word = word;
#else
    (void)work;
    (void)type;
    (void)code;
    (void)word;
#endif
}

// A datagram for another host. RFC 1122 sec 3.2.1.3 has a host that is no router discard it, and RFC 4293 sec 5 has
// ipSystemStatsInAddrErrors for that. A router has the unit of forward.h, which sends the datagram on and counts it.
//
// RFC 1122 sec 3.1: "An Internet host that includes embedded gateway code MUST have a configuration switch to disable
// the gateway function, and this switch MUST default to the non-gateway mode."
// RFC 1122 sec 3.1: "The host software MUST NOT automatically move into gateway mode if the host has more than one
// interface"
// RFC 1812 sec 11: "the host MUST obey all the relevant rules for a router forwarding source-routed datagrams"
// RFC 1812 sec 5.3.12.1: "It SHOULD NOT send ICMP redirect messages."
// RFC 4861 sec 8.3: "A host MUST NOT send Redirect messages."
static void d_forward(embed_u8 *work, const embed_u8 *datagram, embed_bool source_routed)
{
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_CTX(work)->forward;
    if (unit != EMBED_NULL)
    {
        ForwardIo *const fw = IDEMIP_FORWARD_IO(unit);
        fw->input_args = (ForwardInputArgs){.datagram = datagram,
                                            .link_dst = idemip_eth_dst(io->input_args.frame),
                                            .now_ms = io->input_args.now_ms,
                                            .netif = io->netif,
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
                                            .label = io->label,
#endif
                                            .source_routed = source_routed};
        Forward.input(unit);
#if IDEMIP_ENABLE_ICMP_ERRORS
        D_CTX(work)->forwarded = EMBED_TRUE;
#endif
        if (fw->owed)
        {
            d_owe(work, fw->owed_type, fw->owed_code, fw->owed_word);
#if IDEMIP_ENABLE_ICMP_ERRORS && IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
            D_CTX(work)->owed_label = (embed_bool)(io->ip_version == IDEMIP_IP4_VERSION &&
                                                   fw->owed_type == (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE &&
                                                   fw->owed_code == (embed_u8)IDEMIP_ICMP_DU_HOST_PROHIBITED);
#endif
        }
        if (fw->status == IDEMIP_OK)
        {
            io->act |= IDEMIP_DISPATCH_ACT_FORWARD;
        }
        else
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_FORWARD);
        }
        return;
    }
#endif
    (void)datagram;
    (void)source_routed;
    d_drop(work, IDEMIP_DISPATCH_DROP_IP_ADDRESS);
    d_bump(work, d_ip_ctr(D_IO(work)->ip_version, IDEMIP_STAT_IP4_IN_ADDR_ERRORS, IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
}

// A datagram of a multicast group. A router sends a copy to each other link that has a listener. True where one went.
static embed_bool d_forward_group(embed_u8 *work, const embed_u8 *datagram)
{
#if IDEMIP_RUNS_QUERIER
    DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_CTX(work)->forward;
    if (unit == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ForwardIo *const fw = IDEMIP_FORWARD_IO(unit);
    fw->input_args = (ForwardInputArgs){.datagram = datagram,
                                        .link_dst = idemip_eth_dst(io->input_args.frame),
                                        .now_ms = io->input_args.now_ms,
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
                                        .label = io->label,
#endif
                                        .netif = io->netif};
    Forward.group(unit);
    if (fw->status == IDEMIP_OK)
    {
        io->act |= IDEMIP_DISPATCH_ACT_FORWARD;
        return EMBED_TRUE;
    }
#else
    (void)work;
    (void)datagram;
#endif
    return EMBED_FALSE;
}

// A message of IGMP or MLD, for the router part of the protocol.
// RFC 1812 sec 5.2.8: "A router SHOULD implement the multicast router part of IGMP."
static void d_querier(embed_u8 *work, const embed_u8 *msg, embed_word len, const embed_u8 *from, embed_u8 ip_version)
{
#if IDEMIP_RUNS_QUERIER
    const DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_CTX(work)->querier;
    if (unit != EMBED_NULL)
    {
        IDEMIP_QUERIER_IO(unit)->message_args = (QuerierMessageArgs){.msg = msg,
                                                                     .from = from,
                                                                     .now_ms = io->input_args.now_ms,
                                                                     .len = len,
                                                                     .netif = io->netif,
                                                                     .ip_version = ip_version};
        Querier.message(unit);
    }
#else
    (void)work;
    (void)msg;
    (void)len;
    (void)from;
    (void)ip_version;
#endif
}

// This host does not support the protocol of the datagram. RFC 1122 sec 3.2.2.1 has a Protocol Unreachable for that,
// and RFC 8200 sec 4 has a Parameter Problem of code 1 that points at the Next Header.
static void d_owe_protocol(embed_u8 *work, embed_u8 ip_version)
{
#if IDEMIP_ENABLE_IPV6
    if (ip_version == IDEMIP_IP6_VERSION)
    {
        d_owe(work, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP6_PP_UNREC_NEXT_HDR,
              D_CTX(work)->next_hdr_off);
        return;
    }
#endif
#if IDEMIP_ENABLE_IPV4
    d_owe(work, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP_DU_PROTOCOL, 0u);
#endif
    (void)ip_version;
}

#if IDEMIP_ENABLE_UDP
// RFC 1122 sec 4.1.3.1 and RFC 4443 sec 3.1: no socket has the port, and UDP has no message of its own to say so.
//
// RFC 1122 sec 3.4: "The transport layer MUST be able to send certain ICMP messages"
//
// RFC 4443 sec 3.1: "A destination node SHOULD originate a Destination Unreachable message with Code 4 in response to a
// packet for which the transport protocol (e.g., UDP) has no listener"
static void d_owe_port(embed_u8 *work, embed_u8 ip_version)
{
#if IDEMIP_ENABLE_IPV6
    if (ip_version == IDEMIP_IP6_VERSION)
    {
        d_owe(work, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP6_DU_PORT_UNREACH, 0u);
        return;
    }
#endif
#if IDEMIP_ENABLE_IPV4
    d_owe(work, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP_DU_PORT, 0u);
#endif
    (void)ip_version;
}
#endif

// The unit of the protocol is not bound, so this host does not support the protocol: RFC 4293 sec 5
// ipSystemStatsInUnknownProtos. ICMP is a part of each IP module (RFC 1122 sec 3.2.2, RFC 4443 sec 2), so a caller for
// another protocol is the one that owes a message.
static void d_ip_unbound(embed_u8 *work, embed_u8 ip_version)
{
    d_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND);
    d_bump(work, d_ip_ctr(ip_version, IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS, IDEMIP_STAT_IP6_IN_UNKNOWN_PROTOS));
}

// An ICMP message with no transmit buffer for its reply. A frame in its descriptor can come again, so it is BUSY. A
// datagram that came in fragments cannot, because its row has ended. IP delivers it, and the reply is one that RFC 4293
// sec 5 has in icmpStatsOutErrors.
static void d_no_buffer(embed_u8 *work, embed_u8 ip_version)
{
    DispatchIo *const io = D_IO(work);
    if (io->frame == io->input_args.frame)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    d_ip_deliver(work, ip_version);
    d_drop(work, IDEMIP_DISPATCH_DROP_NO_BUFFER);
    d_bump(work, d_ip_ctr(ip_version, IDEMIP_STAT_ICMP4_OUT_ERRORS, IDEMIP_STAT_ICMP6_OUT_ERRORS));
}

#if IDEMIP_ENABLE_IPV6
// RFC 3542 sec 3.1: "the application must set the new IPV6_CHECKSUM socket option to have the kernel (1) compute and
// store a checksum for output, and (2) verify the received checksum on input, discarding the packet if the checksum is
// in error", the same paragraph adding "The checksum will incorporate the IPv6 pseudo-header, defined in Section 8.1 of
// [RFC-2460]". A negative offset is the disabled state.
//
// The status of the load is not measured: the binding comes from RawPcb.find, which matches only a binding in use.
// Neither is the test of the offset, because raw_pcb refuses an offset past what a raw socket can carry. Both tests are
// here because this path reads the octets of a caller at an offset that a caller chose.
static embed_bool d_raw_cksum_good(const DispatchIo *io, const RawPcbIo *rp, const embed_u8 *local_ip,
                                   const embed_u8 *remote_ip, embed_u8 ip_version)
{
    if (rp->status != IDEMIP_OK || ip_version != IDEMIP_IP6_VERSION || rp->info.cksum_offset < 0) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_TRUE;
    }
    const embed_u8 *const body = io->frame + io->payload_off;
    embed_u32 sum = 0u;
    if ((embed_word)rp->info.cksum_offset + 2u > io->payload_len ||            // GCOVR_EXCL_BR_LINE
        !idemip_pseudo_accum(&sum, ip_version, io->proto, remote_ip, local_ip, // GCOVR_EXCL_BR_LINE
                             (embed_u32)io->payload_len))
    {
        return EMBED_FALSE; // GCOVR_EXCL_LINE
    }
    return (embed_bool)(idemip_cksum_final(idemip_cksum_accum(sum, body, io->payload_len)) == 0u);
}
#endif

// RFC 1122 sec 3.2's raw interface, which binds a protocol number rather than a port, so it is asked
// for every protocol no built-in module claimed.
//
// RFC 1122 sec 3.2.1.6: "The IP layer SHOULD pass received TOS values up to the transport layer."
// RFC 1122 sec 3.2.1.8: "All IP options (except NOP or END-OF-LIST) received in datagrams MUST be passed to the
// transport layer (or to ICMP processing when the datagram is an ICMP message)."
// RFC 1122 sec 3.4: "Since this may be a broadcast or multicast address, the SpecDest parameter (not shown in RFC-791)
// MUST be passed."
// RFC 1122 sec 3.4: "The parameter opt contains all the IP options received in the datagram; these MUST also be passed
// to the transport layer."
// RFC 1812 sec 5.2.1: "when a packet is delivered locally to the router, its IP header MUST NOT be modified in any way"
static void d_raw(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip, embed_u8 ip_version)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);

    if (ctx->raw_pcb != EMBED_NULL)
    {
        RawPcbIo *rp = IDEMIP_RAW_PCB_IO(ctx->raw_pcb);
        rp->find_args.local_ip = local_ip;
        rp->find_args.remote_ip = remote_ip;
        rp->find_args.proto = io->proto;
        rp->find_args.ip_version = ip_version;
        rp->find_args.netif = io->netif;
        RawPcb.find(ctx->raw_pcb);
        if (rp->status == IDEMIP_OK)
        {
            const embed_u16 bound = rp->index;
            rp->pcb_args.index = bound;
            RawPcb.load(ctx->raw_pcb);
#if IDEMIP_ENABLE_IPV6
            // The option is of IPv6 alone, so a build with no IPv6 has no checksum to verify here.
            if (!d_raw_cksum_good(io, rp, local_ip, remote_ip, ip_version))
            {
                d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
                d_bump(work, d_ip_ctr(ip_version, IDEMIP_STAT_IP4_IN_DISCARDS, IDEMIP_STAT_IP6_IN_DISCARDS));
                return;
            }
#endif
            io->pcb_kind = IDEMIP_DISPATCH_PCB_RAW;
            io->pcb = bound;
            io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
            d_ip_deliver(work, ip_version);
            return;
        }
    }
    d_owe_protocol(work, ip_version);
    d_drop(work, IDEMIP_DISPATCH_DROP_IP_PROTO);
    d_bump(work, d_ip_ctr(ip_version, IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS, IDEMIP_STAT_IP6_IN_UNKNOWN_PROTOS));
}

#endif // IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_UDP

// RFC 768, over the binding table, and RFC 3828 where the same header field is a Checksum Coverage
// rather than a Length. RFC 1122 sec 4.1.3.1: with no binding, "UDP SHOULD send an ICMP Port
// Unreachable message", which is the caller's to send and udpNoPorts is what counts it.
// The RFC 768 checksum over the pseudo-header and the datagram, for whichever IP version carried
// it. RFC 1122 sec 4.1.3.4: a datagram whose checksum "is non-zero and invalid" is discarded
// silently, while an all-zero field means the sender computed none and the datagram is accepted.
// RFC 8200 sec 8.1 removes that exemption over IPv6: "IPv6 receivers must discard UDP packets
// containing a zero checksum", the IPv6 header carrying no checksum of its own. RFC 6935 sec 5 keeps
// that discard as the default mode and lets a port enable "zero-checksum mode". A build with that mode
// reports the IPv6 zero Checksum apart, so the binding decides after the match.
#define D_UDP_SUM_OK 0u
#define D_UDP_SUM_BAD 1u
#define D_UDP_SUM_ZERO6 2u
#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
#define D_UDP_SUM_V6_ABSENT D_UDP_SUM_ZERO6
#else
#define D_UDP_SUM_V6_ABSENT D_UDP_SUM_BAD
#endif

// RFC 1122 sec 4.1.3.4: "A host MUST implement the facility to generate and validate UDP checksums."
//
// RFC 1122 sec 4.1.3.4: "If a UDP datagram is received with a checksum that is non- zero and invalid, UDP MUST silently
// discard the datagram."
// RFC 6936 sec 4: "IPv6 nodes supporting usage of zero UDP checksums MUST also allow reception using a calculated UDP
// checksum on all ports configured to allow zero UDP checksum usage."
// RFC 6936 sec 4: "The receiving endpoint MUST use the reception method specified in RFC2460 when the checksum field is
// not zero."
// RFC 6935 sec 5: "IPv6 receivers MUST by default discard UDP packets containing a zero checksum and SHOULD log the
// error."
static embed_u8 d_udp_cksum_kind(const embed_u8 *udp, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                                 embed_u8 ip_version)
{
    embed_word len = (embed_word)idemip_udp_len(udp);

    if (!idemip_udp_cksum_present(udp))
    {
        return (ip_version == (embed_u8)IDEMIP_IP6_VERSION) ? (embed_u8)D_UDP_SUM_V6_ABSENT : (embed_u8)D_UDP_SUM_OK;
    }
    // Not measured: d_udp is reached from d_ip4 and d_ip6 alone, each of which passes its own
    // version, so the two the pseudo-header is defined for are the only two that arrive. The test is
    // written because the sum is meaningless without one and a checksum that was never taken must not
    // read as one that held.
    embed_u32 sum = 0u;
    if (!idemip_pseudo_accum(&sum, ip_version, (embed_u8)IDEMIP_UDP_PROTO, remote_ip, // GCOVR_EXCL_BR_LINE
                             local_ip, (embed_u32)len))                               // GCOVR_EXCL_BR_LINE
    {
        return (embed_u8)D_UDP_SUM_BAD; // GCOVR_EXCL_LINE
    }
    return (idemip_cksum_final(idemip_cksum_accum(sum, udp, len)) == 0u) ? (embed_u8)D_UDP_SUM_OK
                                                                         : (embed_u8)D_UDP_SUM_BAD;
}

#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
// RFC 6936 sec 4 item 5: "The default IPv6 node receiver behavior MUST be to discard all IPv6 packets
// carrying datagrams with a zero UDP checksum." Item 6 lets the application name the ports exempt
// from it. So the datagram goes on only to a binding that enabled reception with a zero Checksum.
//
// RFC 6936 sec 4: "All implementations that support the zero UDP checksum method MUST conform to the requirements
// defined below"
// RFC 6936 sec 4: "A port for which the zero UDP checksum has been enabled MUST NOT log the datagram solely because the
// checksum value is zero."
static embed_bool d_udp_zero_rx(embed_u8 *work, embed_u16 pcb)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(D_CTX(work)->udp_pcb);
    up->pcb_args.index = pcb;
    UdpPcb.load(D_CTX(work)->udp_pcb);
    return up->info.checksum.zero_rx;
}
#endif

#if IDEMIP_RUNS_IP6_CONFIG || (IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG)
// A datagram whose UDP header is there. UDP-Lite has other ports.
static embed_bool d_dhcp_to(embed_u8 *work, embed_u16 port, embed_bool lite)
{
    const DispatchIo *const io = D_IO(work);
    return (embed_bool)(!lite && io->payload_len >= IDEMIP_UDP_HDR_LEN &&
                        idemip_udp_dst_port(io->frame + io->payload_off) == port);
}
#endif

// The unit that has the DHCPv6 client of this interface, for a datagram to its port, or null.
static embed_u8 *d_dhcp6_unit(embed_u8 *work, embed_bool lite)
{
#if IDEMIP_RUNS_IP6_CONFIG
    return d_dhcp_to(work, D_DHCP6_CLIENT_PORT, lite) ? D_IF_AT(work, D_IO(work)->netif)->ip6_config : EMBED_NULL;
#else
    (void)work;
    (void)lite;
    return EMBED_NULL;
#endif
}

// The unit that has the DHCP client of this interface, for a datagram to its port, or null.
static embed_u8 *d_dhcp_unit(embed_u8 *work, embed_u8 ip_version, embed_bool lite)
{
    if (ip_version != IDEMIP_IP4_VERSION)
    {
        return d_dhcp6_unit(work, lite);
    }
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    embed_u8 *const unit = D_IF_AT(work, D_IO(work)->netif)->ip4_config;
    if (!d_dhcp_to(work, D_DHCP_CLIENT_PORT, lite) || unit == EMBED_NULL ||
        IDEMIP_IP4_CONFIG_IO(unit)->bind_args.dhcp4 == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    return unit;
#else
    return EMBED_NULL;
#endif
}

// One message to the DHCPv6 client. RFC 6936 sec 4 has no use here for a datagram with a zero Checksum.
static void d_dhcp6(embed_u8 *work, embed_u8 *unit, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                    embed_bool summed)
{
#if IDEMIP_RUNS_IP6_CONFIG
    const DispatchIo *const io = D_IO(work);
    const embed_u8 *const udp = io->frame + io->payload_off;
    if (!summed)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
        d_bump(work, IDEMIP_STAT_UDP_IN_ERRORS);
        return;
    }
    IDEMIP_IP6_CONFIG_IO(unit)->dhcp_args =
        (Ip6ConfigDhcpArgs){.msg = udp + IDEMIP_UDP_HDR_LEN,
                            .len = (embed_word)((embed_word)idemip_udp_len(udp) - IDEMIP_UDP_HDR_LEN),
                            .src = remote_ip,
                            .now_ms = io->input_args.now_ms,
                            .rand = io->input_args.rand,
                            .multicast = (embed_bool)(idemip_ip6_addr_type(local_ip) == IDEMIP_IP6_TYPE_MULTICAST)};
    Ip6Config.dhcp_in(unit);
    if (IDEMIP_IP6_CONFIG_IO(unit)->status != IDEMIP_OK)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        d_bump(work, IDEMIP_STAT_UDP_NO_PORTS);
        return;
    }
    d_bump(work, IDEMIP_STAT_UDP_IN_DATAGRAMS);
#else
    (void)work;
    (void)unit;
    (void)local_ip;
    (void)remote_ip;
    (void)summed;
#endif
}

// One message to the DHCP client. RFC 3203 sec 2.2 has one that takes a unicast alone.
static void d_dhcp(embed_u8 *work, embed_u8 *unit, const embed_u8 *local_ip, const embed_u8 *remote_ip)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    const DispatchIo *const io = D_IO(work);
    const embed_u8 *const udp = io->frame + io->payload_off;
    NetifIo *const nf = IDEMIP_NETIF_IO(D_CTX(work)->netif);
    // Explicit cast narrows the read to its width.
    nf->route_args.dst =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = local_ip, .width = MMGR_ENDIAN_32);
    Netif.find4(D_CTX(work)->netif);
    // Explicit cast narrows the read to its width.
    IDEMIP_IP4_CONFIG_IO(unit)->dhcp_args = (Ip4ConfigDhcpArgs){
        .msg = udp + IDEMIP_UDP_HDR_LEN,
        .len = (embed_word)((embed_word)idemip_udp_len(udp) - IDEMIP_UDP_HDR_LEN),
        .src = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = remote_ip, .width = MMGR_ENDIAN_32),
        .now_ms = io->input_args.now_ms,
        .rand = io->input_args.rand,
        .unicast = (embed_bool)(nf->status == IDEMIP_OK)};
    Ip4Config.dhcp_in(unit);
    if (IDEMIP_IP4_CONFIG_IO(unit)->status != IDEMIP_OK)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        d_bump(work, IDEMIP_STAT_UDP_NO_PORTS);
        return;
    }
    d_bump(work, IDEMIP_STAT_UDP_IN_DATAGRAMS);
#else
    (void)work;
    (void)unit;
    (void)local_ip;
    (void)remote_ip;
#endif
}

// The unit that has the questions of this node, or null.
static embed_u8 *d_resolver(embed_u8 *work)
{
#if IDEMIP_RUNS_RESOLVER
    return D_CTX(work)->resolver;
#else
    (void)work;
    return EMBED_NULL;
#endif
}

// A datagram to the port of a question goes to the resolver. False for one to another port. RFC 6936 sec 4 has no
// exception for an answer with a zero Checksum over IPv6.
static embed_bool d_answer(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip, embed_u8 ip_version,
                           embed_bool summed)
{
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *const unit = D_CTX(work)->resolver;
    const DispatchIo *const io = D_IO(work);
    if (unit == EMBED_NULL || !summed)
    {
        return EMBED_FALSE;
    }
    IDEMIP_RESOLVER_IO(unit)->udp_args = (ResolverUdpArgs){.udp = io->frame + io->payload_off,
                                                           .src = remote_ip,
                                                           .dst = local_ip,
                                                           .now_ms = io->input_args.now_ms,
                                                           .ipv6 = (embed_bool)(ip_version == IDEMIP_IP6_VERSION)};
    Resolver.udp_in(unit);
    if (IDEMIP_RESOLVER_IO(unit)->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    d_bump(work, IDEMIP_STAT_UDP_IN_DATAGRAMS);
    return EMBED_TRUE;
#else
    (void)work;
    (void)local_ip;
    (void)remote_ip;
    (void)ip_version;
    (void)summed;
    return EMBED_FALSE;
#endif
}

#if IDEMIP_ENABLE_UDP_OPTIONS

// RFC 9868 sec 15: "Datagrams not containing these required options MUST be silently dropped". An APC that failed says
// nothing of the data, so it is not there for a binding that needs one.
//
// RFC 9868 sec 11.3: "Like all SAFE UDP Options, the APC MUST be silently ignored when failing, unless the receiver has
// been explicitly configured to do otherwise."
// RFC 9868 sec 15: "Datagrams not containing these required options MUST be silently dropped and SHOULD be logged."
static embed_bool d_udp_has(const UdpOptions *options, embed_u8 need)
{
    const embed_u32 there = options->apc_failed ? (options->present & ~IDEMIP_UDP_HAS_APC) : options->present;
    return (embed_bool)((need & ~there) == 0u);
}

// One UDP fragment, for the reassembler of its binding. False is a drop. The fragment that makes the datagram whole
// puts that datagram in the results, and its row is free again.
//
// RFC 9868 sec 11.4: "UDP reassembly space limits SHOULD NOT be computed as a shared resource across multiple sockets,
// to avoid cross-socket pair DoS attacks."
// RFC 9868 sec 11.4: "Individual UDP fragments MUST NOT be forwarded to the user."
// RFC 9868 sec 11.4: "Reassembly failures at the receiver result in silent discard of any per-fragment options and
// fragment contents, and such failures SHOULD NOT generate zero-length frames to the user."
// RFC 9868 sec 12: "Receivers supporting UDP Options MUST silently drop the UDP user data of the reassembled datagram
// if any fragment or the entire datagram includes an UNSAFE Option whose Kind is not supported or if an UNSAFE Option
// appears outside the context of a fragment or reassembled fragments."
// RFC 9868 sec 15: "Options and their processing status (success/fail) MUST be available to the user (i.e., application
// layer or upper layer protocol/service), both for the packet and for the fragment set, except for FRAG, NOP, and EOL"
static embed_bool d_udp_fragment(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                                 embed_u8 ip_version, embed_bool unsafe)
{
    DispatchIo *const io = D_IO(work);
    const UdpPcbInfo *const info = &IDEMIP_UDP_PCB_IO(D_CTX(work)->udp_pcb)->info;
    UdpOptions part;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &part, .src = &io->udp_datagram_options, .bytes = EMBED_SIZEOF(part));
    mmgr_buf_zero(&io->udp_datagram_options, EMBED_SIZEOF(io->udp_datagram_options));
    if (info->reass == EMBED_NULL || !d_udp_has(&part, info->need_frag))
    {
        return EMBED_FALSE;
    }
    UdpReassIo *const held = IDEMIP_UDP_REASS_IO(info->reass);
    held->hold_args = (UdpReassHoldArgs){.udp = io->frame + io->payload_off,
                                         .options = &part,
                                         .src = remote_ip,
                                         .dst = local_ip,
                                         .now_ms = io->input_args.now_ms,
                                         .ip_version = ip_version,
                                         .netif = io->netif,
                                         .unsafe = unsafe};
    UdpReass.hold(info->reass);
    if (held->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    if (held->state != IDEMIP_UDP_REASS_COMPLETE)
    {
        return EMBED_TRUE;
    }
    const UdpOptionsReadArgs whole = {.udp = held->udp, .len = held->len, .reassembled = EMBED_TRUE};
    const IdemIpUdpOptionsVerdict verdict = udp_options.read(&whole, &io->udp_datagram_options);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &io->udp_fragment_options, .src = &held->options,
               .bytes = EMBED_SIZEOF(io->udp_fragment_options));
    io->udp_tsval_min = held->tsval_min;
    io->udp_tsecr_min = held->tsecr_min;
    held->release_args.index = held->index;
    UdpReass.release(info->reass);
    // RFC 9868 sec 12 drops the datagram "if any fragment or the entire datagram includes an UNSAFE Option whose Kind
    // is not supported".
    if (verdict == IDEMIP_UDP_OPTIONS_UNSAFE || !d_udp_has(&io->udp_datagram_options, info->need))
    {
        return EMBED_FALSE;
    }
    io->udp = whole.udp;
    return EMBED_TRUE;
}

// What the binding @p pcb does with the options of a datagram. False is a drop. With no datagram in the results after
// it, the call took a fragment and there is nothing to deliver yet.
//
// RFC 9868 sec 9: "UDP user data that is validated by a correct UDP checksum MUST by default be delivered to the
// application layer, even if the OCS fails"
// RFC 9868 sec 11.1: "In this case, the UDP user data MUST be delivered to the application layer"
// RFC 9868 sec 11.3: "UDP packets with incorrect APC Option checksum fields SHOULD be passed to the application with an
// indication of APC Option checksum failure."
// RFC 9868 sec 14: "Unless configuration settings direct otherwise, all options except UNSAFE Options MUST result in
// the UDP user data being passed to the upper layer protocol or application, regardless of whether all options are
// processed, are supported, or succeed."
// RFC 9868 sec 15: "The default value for the setting to drop all packets containing UDP Options MUST be to process
// packets containing UDP Options normally (i.e., not to discard them)."
// RFC 9868 sec 15: "all options except UNSAFE Options MUST result in the UDP user data being passed to the application
// layer (unless overridden in the API), regardless of whether all options are processed, supported, or succeed."
// RFC 9868 sec 19: "All UDP Options that fail MUST result in the UDP data still being sent to the application layer by
// default to ensure equivalence with legacy devices."
static embed_bool d_udp_options(embed_u8 *work, embed_u16 pcb, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                                embed_u8 ip_version, IdemIpUdpOptionsVerdict verdict)
{
    DispatchIo *const io = D_IO(work);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(D_CTX(work)->udp_pcb);
    up->pcb_args.index = pcb;
    UdpPcb.load(D_CTX(work)->udp_pcb);
    if (up->info.refuse && verdict != IDEMIP_UDP_OPTIONS_NONE && verdict != IDEMIP_UDP_OPTIONS_IGNORED)
    {
        return EMBED_FALSE;
    }
    if (verdict == IDEMIP_UDP_OPTIONS_FRAGMENT || verdict == IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT)
    {
        return d_udp_fragment(work, local_ip, remote_ip, ip_version,
                              (embed_bool)(verdict == IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT));
    }
    io->udp = io->frame + io->payload_off;
    return d_udp_has(&io->udp_datagram_options, up->info.need);
}

// A datagram that its options drop. No ICMP error goes back for one (RFC 9868 sec 11.4). It is one error where no
// binding took it, and another binding of its group can still do so.
static void d_udp_refused(embed_u8 *work)
{
    DispatchIo *const io = D_IO(work);
    io->udp = EMBED_NULL;
    d_drop(work, IDEMIP_DISPATCH_DROP_UDP_OPTIONS);
    if ((io->act & IDEMIP_DISPATCH_ACT_MORE) == 0u && D_CTX(work)->udp.told == D_UDP_TOLD_NOBODY)
    {
        d_bump(work, IDEMIP_STAT_UDP_IN_ERRORS);
    }
}

#endif // IDEMIP_ENABLE_UDP_OPTIONS

#if IDEMIP_RUNS_UDP_GROUPS

// Whether the datagram goes to each binding of a group.
static embed_bool d_udp_is_group(embed_u8 *work)
{
    const DispatchUdp *const to = &D_CTX(work)->udp;
    if (D_CTX(work)->udp_group == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_IPV4
    if (to->ip_version == IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        return idemip_ip4_addr_is_mcast(
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = to->local_ip, .width = MMGR_ENDIAN_32));
    }
#endif
#if IDEMIP_ENABLE_IPV6
    return (embed_bool)(idemip_ip6_addr_type(to->local_ip) == IDEMIP_IP6_TYPE_MULTICAST);
#else
    return EMBED_FALSE;
#endif
}

// Whether the binding @p pcb takes the datagram to its group: its filter has the source, and it takes the checksum.
//
// RFC 9776 sec 3.2: "if a packet arrives on interface i, destined to multicast address m, with source address a, it
// will be delivered on socket s1 but not on socket s2." RFC 4607 sec 4.2: "It MUST NOT be delivered to other sockets."
// RFC 4607 sec 1: "Hosts, routers, applications, and protocols that use these addresses MUST comply with the policies
// outlined in this document."
// RFC 4607 sec 6: "the IP module MUST filter packets it receives from the link layer before delivering them to the
// socket layer."
static embed_bool d_udp_group_takes(embed_u8 *work, embed_u16 pcb)
{
    const DispatchUdp *const to = &D_CTX(work)->udp;
    embed_u8 *const unit = D_CTX(work)->udp_group;
    IDEMIP_UDP_GROUP_IO(unit)->takes_args = (UdpGroupTakesArgs){.group = to->local_ip,
                                                                .source = to->remote_ip,
                                                                .pcb = pcb,
                                                                .netif = D_IO(work)->netif,
                                                                .ip_version = to->ip_version};
    UdpGroup.takes(unit);
#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
    if (to->sum_kind == (embed_u8)D_UDP_SUM_ZERO6 && !d_udp_zero_rx(work, pcb))
    {
        return EMBED_FALSE;
    }
#endif
    return IDEMIP_UDP_GROUP_IO(unit)->taken;
}

#endif // IDEMIP_RUNS_UDP_GROUPS

// The binding that gets the datagram of the context, or IDEMIP_UDP_PCB_NONE. For a host it is the one that matches
// best. For a group it is the first one from @p from on that is in the group.
static embed_u16 d_udp_binding(embed_u8 *work, embed_u16 from)
{
    const DispatchUdp *const to = &D_CTX(work)->udp;
    const embed_u8 *const udp = D_IO(work)->frame + D_IO(work)->payload_off;
    embed_u8 *const table = D_CTX(work)->udp_pcb;
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(table);
    up->find_args = (UdpPcbFindArgs){.local_ip = to->local_ip,
                                     .remote_ip = to->remote_ip,
                                     .local_port = idemip_udp_dst_port(udp),
                                     .remote_port = idemip_udp_src_port(udp),
                                     .cksum_len = to->cov,
                                     .from = from,
                                     .ip_version = to->ip_version,
                                     .netif = D_IO(work)->netif,
                                     .lite = to->lite};
#if IDEMIP_RUNS_UDP_GROUPS
    up->find_args.each = to->group;
#endif
    UdpPcb.find(table);
    embed_u16 pcb = up->index;
#if IDEMIP_RUNS_UDP_GROUPS
    // Each turn goes past one binding.
    while (to->group && pcb != IDEMIP_UDP_PCB_NONE && !d_udp_group_takes(work, pcb))
    {
        up->find_args.from = (embed_u16)(pcb + 1u);
        UdpPcb.find(table);
        pcb = up->index;
    }
#endif
    return pcb;
}

// The datagram of the context, to the binding @p pcb. Where another one of its group takes it too, the call says so.
//
// RFC 4607 sec 4.2: "An incoming datagram destined to an SSM address MUST be delivered by the IP module to all sockets
// that have indicated (via Subscribe) a desire to receive data that matches the datagram's source address, destination
// address, and arriving interface."
// RFC 4607 sec 4.1: "Host operating systems SHOULD provide a way for a host to determine both the source and the
// destination address to which a datagram was sent."
static void d_udp_give(embed_u8 *work, embed_u16 pcb)
{
    DispatchIo *const io = D_IO(work);
    DispatchUdp *const to = &D_CTX(work)->udp;
#if IDEMIP_RUNS_UDP_GROUPS
    // Explicit cast narrows the index, which is below IDEMIP_UDP_PCBS.
    to->next = to->group ? d_udp_binding(work, (embed_u16)(pcb + 1u)) : IDEMIP_UDP_PCB_NONE;
    io->act |= (to->next != IDEMIP_UDP_PCB_NONE) ? IDEMIP_DISPATCH_ACT_MORE : 0u;
#endif
#if IDEMIP_ENABLE_UDP_OPTIONS
    if (!to->lite)
    {
        if (!d_udp_options(work, pcb, to->local_ip, to->remote_ip, to->ip_version, to->verdict))
        {
            d_udp_refused(work);
            return;
        }
        // RFC 9868 sec 11.4: "Individual UDP fragments MUST NOT be forwarded to the user."
        if (io->udp == EMBED_NULL)
        {
            to->told = (to->told == D_UDP_TOLD_NOBODY) ? D_UDP_TOLD_A_PART : to->told;
            return;
        }
    }
#else
    io->udp = to->lite ? EMBED_NULL : io->frame + io->payload_off;
#endif
    io->pcb_kind = IDEMIP_DISPATCH_PCB_UDP;
    io->pcb = pcb;
    io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
    // RFC 4113 sec 3 counts the datagrams, so one that goes to more than one binding counts one time.
    if (to->told != D_UDP_TOLD_ALL)
    {
        d_bump(work, IDEMIP_STAT_UDP_IN_DATAGRAMS);
    }
    to->told = D_UDP_TOLD_ALL;
}

// RFC 1122 sec 4.1.3.2: "UDP MUST pass any IP option that it receives from the IP layer transparently to the
// application layer."
//
// RFC 1122 sec 4.1.3.5: "When a UDP datagram is received, its specific-destination address MUST be passed up to the
// application layer."
// RFC 9868 sec 12: "Receivers supporting UDP Options MUST silently drop the UDP user data of the reassembled datagram
// if any fragment or the entire datagram includes an UNSAFE Option whose Kind is not supported or if an UNSAFE Option
// appears outside the context of a fragment or reassembled fragments."
// RFC 9868 sec 10: "The UDP Length MUST be at least as large as the UDP header (8) and no larger than the IP transport
// payload."
// RFC 9868 sec 10: "Datagrams with length values outside this range MUST be silently dropped as invalid and logged."
static void d_udp(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip, embed_u8 ip_version,
                  embed_bool lite)
{
    embed_u8 *const dhcp = d_dhcp_unit(work, ip_version, lite);
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const embed_u8 *udp = io->frame + io->payload_off;

    if ((ctx->udp_pcb == EMBED_NULL && dhcp == EMBED_NULL && d_resolver(work) == EMBED_NULL) ||
        (lite && ctx->udplite == EMBED_NULL))
    {
        d_owe_protocol(work, ip_version);
        d_ip_unbound(work, ip_version);
        return;
    }
    d_ip_deliver(work, ip_version);
    if (io->payload_len < IDEMIP_UDP_HDR_LEN)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        d_bump(work, IDEMIP_STAT_UDP_IN_ERRORS);
        return;
    }
    // RFC 768 covers the whole datagram, so its Length field is not a coverage and the binding is
    // asked with IDEMIP_UDPLITE_COV_ALL. RFC 3828 sec 3.1 puts the Checksum Coverage in the same
    // sixteen bits, and udplite reads it and checks the sum over the octets it names.
    embed_u16 cov = (embed_u16)IDEMIP_UDPLITE_COV_ALL;
    embed_u8 sum_kind = (embed_u8)D_UDP_SUM_OK;
    if (!lite)
    {
        // RFC 768: Length "is the length in octets of this user datagram including this header and
        // the data", minimum eight. A Length past the octets the IP layer delivered would take the
        // sum over bytes that are not the datagram's.
        if (!idemip_udp_len_valid(udp) || (embed_word)idemip_udp_len(udp) > io->payload_len)
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
            d_bump(work, IDEMIP_STAT_UDP_IN_ERRORS);
            return;
        }
        sum_kind = d_udp_cksum_kind(udp, local_ip, remote_ip, ip_version);
        if (sum_kind == (embed_u8)D_UDP_SUM_BAD)
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
            d_bump(work, IDEMIP_STAT_UDP_IN_ERRORS);
            return;
        }
    }
    if (lite)
    {
        UdpLiteIo *ul = IDEMIP_UDPLITE_IO(ctx->udplite);
        ul->check_args.dgram = udp;
        ul->check_args.src = remote_ip;
        ul->check_args.dst = local_ip;
        ul->check_args.ip_payload_len = (embed_u32)io->payload_len;
        ul->check_args.ip_version = ip_version;
        UdpLite.check(ctx->udplite);
        if (ul->status != IDEMIP_OK)
        {
            // RFC 3828 sec 3.1 has two refusals. A Coverage that the section bars is a fault of the length. A sum
            // that is wrong, or that is zero, is a fault of the checksum. Each one counts as udpInErrors.
            const embed_bool bad_sum =
                (ul->reason == IDEMIP_UDPLITE_REASON_CKSUM_BAD || ul->reason == IDEMIP_UDPLITE_REASON_CKSUM_ZERO)
                    ? EMBED_TRUE
                    : EMBED_FALSE;
            d_drop(work, bad_sum ? IDEMIP_DISPATCH_DROP_CKSUM : IDEMIP_DISPATCH_DROP_SHORT);
            d_bump(work, IDEMIP_STAT_UDP_IN_ERRORS);
            return;
        }
        // sec 3.1: "A Checksum Coverage of zero indicates that the entire UDP-Lite packet is covered
        // by the checksum", which a sender may also write as the packet's own length. Both are the
        // whole packet, so both reach the binding as the same value and sec 3.3's default admits them.
        cov = ul->res.covered ? (embed_u16)IDEMIP_UDPLITE_COV_ALL : ul->res.cov;
    }
#if IDEMIP_ENABLE_UDP_OPTIONS
    IdemIpUdpOptionsVerdict verdict = IDEMIP_UDP_OPTIONS_NONE;
    if (!lite)
    {
        verdict =
            udp_options.read(&(UdpOptionsReadArgs){.udp = udp, .len = io->payload_len}, &io->udp_datagram_options);
        // RFC 9868 sec 14 delivers no user data that came with an UNSAFE option that is not known. A datagram of no
        // octets has none, and it goes on as it does in a receiver with no options.
        if (verdict == IDEMIP_UDP_OPTIONS_UNSAFE && idemip_udp_len(udp) > IDEMIP_UDP_HDR_LEN)
        {
            d_udp_refused(work);
            return;
        }
    }
#endif
    if (dhcp != EMBED_NULL && ip_version == IDEMIP_IP4_VERSION)
    {
        d_dhcp(work, dhcp, local_ip, remote_ip);
        return;
    }
    if (dhcp != EMBED_NULL)
    {
        d_dhcp6(work, dhcp, local_ip, remote_ip, (embed_bool)(sum_kind == (embed_u8)D_UDP_SUM_OK));
        return;
    }
    if (d_answer(work, local_ip, remote_ip, ip_version, (embed_bool)(!lite && sum_kind == (embed_u8)D_UDP_SUM_OK)))
    {
        return;
    }
    if (ctx->udp_pcb == EMBED_NULL)
    {
        d_owe_port(work, ip_version);
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        d_bump(work, IDEMIP_STAT_UDP_NO_PORTS);
        return;
    }
    ctx->udp = (DispatchUdp){.local_ip = local_ip,
                             .remote_ip = remote_ip,
                             .cov = cov,
                             .next = IDEMIP_UDP_PCB_NONE,
                             .ip_version = ip_version,
                             .sum_kind = sum_kind,
                             .lite = lite};
#if IDEMIP_ENABLE_UDP_OPTIONS
    ctx->udp.verdict = verdict;
#endif
#if IDEMIP_RUNS_UDP_GROUPS
    ctx->udp.group = d_udp_is_group(work);
#endif
    const embed_u16 pcb = d_udp_binding(work, 0u);
#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
    // A zero Checksum over IPv6 with no binding that enabled it is the default discard of RFC 6936 sec
    // 4 item 5, the same udpInErrors as a sum that fails. The node never verified such a datagram, so
    // no Port Unreachable goes back for one that matched no binding.
    if (sum_kind == (embed_u8)D_UDP_SUM_ZERO6 && (pcb == IDEMIP_UDP_PCB_NONE || !d_udp_zero_rx(work, pcb)))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
        d_bump(work, IDEMIP_STAT_UDP_IN_ERRORS);
        return;
    }
#endif
    if (pcb == IDEMIP_UDP_PCB_NONE)
    {
        d_owe_port(work, ip_version);
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        d_bump(work, IDEMIP_STAT_UDP_NO_PORTS);
        return;
    }
    d_udp_give(work, pcb);
}

#endif // IDEMIP_ENABLE_UDP

#if IDEMIP_ENABLE_TCP

// RFC 9293 sec 3.4: "all arithmetic dealing with sequence numbers must be performed modulo 2^32",
// so a number's distance forward from an edge is that subtraction and no wrap is ambiguous.
static embed_u32 d_seq_from(embed_u32 seq, embed_u32 edge)
{
    return seq - edge;
}

// Copy the connection's state between the two operand blocks. tcp_in reads a whole TCB's worth of
// RFC 9293 sec 3.3.1 variables and hands them back changed; tcp_pcb holds them.
static void d_tcp_load_in(embed_u8 *work, embed_u16 listener, embed_u32 now_ms)
{
    DispatchCtx *ctx = D_CTX(work);
    const TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &ti->vars, .src = &tp->vars, .bytes = EMBED_SIZEOF(ti->vars));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &ti->ctl, .src = &tp->ctl, .bytes = EMBED_SIZEOF(ti->ctl));
    ti->state = tp->state;
    ti->listener = listener;
    ti->now_ms = now_ms;
    ti->held = (tp->info.ooseq != IDEMIP_TCP_PCB_NONE) ? EMBED_TRUE : EMBED_FALSE;
}

static void d_tcp_store(embed_u8 *work, embed_u16 pcb)
{
    DispatchCtx *ctx = D_CTX(work);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    const TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &tp->vars, .src = &ti->vars, .bytes = EMBED_SIZEOF(tp->vars));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &tp->ctl, .src = &ti->ctl, .bytes = EMBED_SIZEOF(tp->ctl));
    tp->state = ti->state;
    tp->pcb_args.index = pcb;
    TcpPcb.store(ctx->tcp_pcb);
}

// RFC 4022 sec 3, the connections that end early. @p from is the state ahead of the segment or the ICMP error, and
// tcp_in has the state after it. tcpAttemptFails counts SYN-SENT and SYN-RECEIVED to CLOSED, and SYN-RECEIVED to
// LISTEN. tcpEstabResets counts ESTABLISHED and CLOSE-WAIT to CLOSED.
static void d_tcp_ended(embed_u8 *work, IdemIpTcpState from)
{
    const IdemIpTcpState to = IDEMIP_TCP_IN_IO(D_CTX(work)->tcp_in)->state;
    if (to != IDEMIP_TCP_STATE_CLOSED && to != IDEMIP_TCP_STATE_LISTEN)
    {
        return;
    }
    if (from == IDEMIP_TCP_STATE_SYN_SENT || from == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        d_bump(work, IDEMIP_STAT_TCP_ATTEMPT_FAILS);
    }
    else if (from == IDEMIP_TCP_STATE_ESTABLISHED || from == IDEMIP_TCP_STATE_CLOSE_WAIT)
    {
        d_bump(work, IDEMIP_STAT_TCP_ESTAB_RESETS);
    }
}

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
// RFC 9293 sec 3.9.2.1 MUST-53: the return route of a segment goes to the TCB, which holds the rules for it.
static void d_tcp_route(embed_u8 *work, embed_u16 pcb)
{
    const DispatchIo *const io = D_IO(work);
    if (io->return_route.count == 0u)
    {
        return;
    }
    embed_u8 *const pcbs = D_CTX(work)->tcp_pcb;
    IDEMIP_TCP_PCB_IO(pcbs)->route_args =
        (TcpPcbRouteArgs){.route = &io->return_route, .index = pcb, .user = EMBED_FALSE};
    TcpPcb.route(pcbs);
}
#endif

// RFC 2883 sec 4 (4): "If the D-SACK block reports a duplicate contiguous sequence from a (possibly larger) block of
// data in the receiver's data queue above the cumulative acknowledgement, then the second SACK block in that SACK
// option should specify that (possibly larger) block of data." sec 4.2 has the first such sequence of a segment alone,
// so the octets behind RCV.NXT, which tcp_in found, come ahead of the ones that the queue holds.
//
// True where the queue holds each octet of the text, so there is nothing to hold.
static embed_bool d_tcp_duplicate(embed_u8 *work, embed_u16 pcb)
{
#if IDEMIP_ENABLE_TCP_DSACK
    embed_u8 *const pcbs = D_CTX(work)->tcp_pcb;
    TcpInIo *const ti = IDEMIP_TCP_IN_IO(D_CTX(work)->tcp_in);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(pcbs);
    if ((ti->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) == 0u || ti->res.text_len == 0u)
    {
        return EMBED_FALSE;
    }
    tp->held.args.pcb = pcb;
    tp->held.args.seq = ti->res.text_seq;
    tp->held.args.len = ti->res.text_len;
    TcpOos.overlap(pcbs);
    if (tp->held.dup_left == tp->held.dup_right)
    {
        return EMBED_FALSE;
    }
    tcp_sack.hold(&ti->ctl, tp->held.block_left, tp->held.block_right);
    if (ti->res.text_off == 0u)
    {
        ti->ctl.dup_left = tp->held.dup_left;
        ti->ctl.dup_right = tp->held.dup_right;
    }
    return (embed_bool)(tp->held.dup_right - tp->held.dup_left == ti->res.text_len);
#else
    (void)work;
    (void)pcb;
    return EMBED_FALSE;
#endif
}

// RFC 9293 sec 3.10.7.4 SHLD-31: "Segments with higher beginning sequence numbers SHOULD be held for
// later processing." Holding one is pinning the receive descriptor it lies in and linking the entry
// into the connection's out-of-order queue in sequence order.
//
// RFC 2018 sec 4: "The receiver SHOULD send an ACK for every valid segment that arrives containing new data"
// RFC 2018 sec 4: "each of these "duplicate" ACKs SHOULD bear a SACK option."
static void d_tcp_hold(embed_u8 *work, embed_u16 pcb)
{
    // The resolver takes its stream in order, and keeps no frame. The peer sends the segment again.
    if (d_is_resolvers(work, pcb))
    {
        return;
    }
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    const DispatchInputArgs *a = &io->input_args;

    // The first test is not measured: this is reached only where tcp_in raised its hold flag, and
    // sec 3.10.7.4 seventh raises it only for a segment whose text it has measured and not taken - a
    // segment with no text returns before the flag is set. It is written because retention is a pin
    // on a descriptor and there is nothing to retain in a segment carrying no octets.
    if (ti->res.text_len == 0u || a->desc == IDEMIP_DISPATCH_DESC_NONE) // GCOVR_EXCL_BR_LINE
    {
        // Retention is a pin on a descriptor. A segment carrying no text, and one that lies in no
        // descriptor, are dropped: the sender retransmits, which is what SHLD-31 leaves open.
        return;
    }
    // A segment that cannot be held is dropped, and the retransmission of the sender recovers it.
    // The ring is the one of the frame. A segment out of the tunnel has the row of the tunnel as its interface.
    if (!d_pin(work, a->netif, a->desc))
    {
        return;
    }
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    tp->held.args.pcb = pcb;
    tp->held.args.seq = ti->res.text_seq;
    tp->held.args.desc = IDEMIP_DISPATCH_DESC_HANDLE(a->netif, a->desc);
    // Explicit cast narrows the offset, which the frame length holds below IDEMIP_DMA_FRAME_MAX
    tp->held.args.offset = (embed_u16)(io->payload_off + ti->opts.hdr_len + ti->res.text_off);
    tp->held.args.len = ti->res.text_len;
    TcpOos.alloc(ctx->tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        // The queue holds IDEMIP_TCP_OOSEQ_SEGS already, so the descriptor goes back to the ring and
        // the segment is dropped. RFC 9293 sec 3.10.7.4's hold is a SHOULD, and the sender's own
        // retransmission is what recovers it.
        d_unpin(work, a->netif, a->desc);
        return;
    }
    io->act |= IDEMIP_DISPATCH_ACT_PINNED;
    D_PCB_AT(work, pcb)->netif = io->netif;
    // RFC 2018 sec 4: the ACK of this segment tells the peer the block that it is in.
    if ((ti->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u)
    {
        tcp_sack.hold(&ti->ctl, tp->held.block_left, tp->held.block_right);
    }
}

// One segment with no data, by the send unit. False where the caller has it still: no send unit is bound. The status of
// the send stays in the unit.
static embed_bool d_tcp_send(embed_u8 *work, const TcpOutReplyArgs *args)
{
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *const unit = D_CTX(work)->tcp_out;
    if (unit != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &IDEMIP_TCP_OUT_IO(unit)->reply_args, .src = args,
                   .bytes = EMBED_SIZEOF(IDEMIP_TCP_OUT_IO(unit)->reply_args));
        TcpOut.reply(unit);
        D_IO(work)->tcp_act &= ~(embed_u32)(IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_RST);
        return EMBED_TRUE;
    }
#endif
    (void)args;
    // RFC 4022 sec 3 tcpOutRsts: "The number of TCP segments sent containing the RST flag." The send unit counts its
    // own.
    if ((D_IO(work)->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u)
    {
        d_bump(work, IDEMIP_STAT_TCP_OUT_RSTS);
    }
    return EMBED_FALSE;
}

#if IDEMIP_ENABLE_TCP_ACCECN

// Whether the segment of the last d_tcp_send found no place in the send path.
static embed_bool d_tcp_no_place(embed_u8 *work)
{
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *const unit = D_CTX(work)->tcp_out;
    return (embed_bool)(unit != EMBED_NULL && IDEMIP_TCP_OUT_IO(unit)->status == IDEMIP_BUSY);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

#endif // IDEMIP_ENABLE_TCP_ACCECN

// The send unit goes on with the connection after a segment that tcp_in took. It sends the SYN,ACK of a TCB, which it
// also sends again until the ACK is there. With no send unit, the caller has all of it.
static void d_tcp_arrive(embed_u8 *work, embed_u16 pcb)
{
#if IDEMIP_ENABLE_IP_OUTPUT
    DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_CTX(work)->tcp_out;
    if (unit == EMBED_NULL)
    {
        return;
    }
    const TcpInIo *const ti = IDEMIP_TCP_IN_IO(D_CTX(work)->tcp_in);
    IDEMIP_TCP_OUT_IO(unit)->run_args =
        (TcpOutRunArgs){.act = ti->res.act,
                        .acked = ti->res.acked,
                        .tsecr = ti->opts.tsecr,
                        .dsack_left = ti->res.dsack_left,
                        .dsack_right = ti->res.dsack_right,
                        .now_ms = io->input_args.now_ms,
                        .pcb = pcb,
                        .flags = ti->reply.flags,
                        .ts = (embed_bool)((ti->opts.present & IDEMIP_TCP_IN_OPT_TS) != 0u),
                        .sack = (embed_bool)((ti->opts.present & IDEMIP_TCP_IN_OPT_SACK) != 0u)};
    TcpOut.arrive(unit);
    if ((ti->reply.flags & IDEMIP_TCP_SYN) != 0u)
    {
        io->tcp_act &= ~(embed_u32)IDEMIP_TCP_IN_ACT_ACK;
    }
    if (IDEMIP_TCP_OUT_IO(unit)->res.carried)
    {
        D_PCB_AT(work, pcb)->ack_owed = 0u;
        io->act &= ~(embed_u32)IDEMIP_DISPATCH_ACT_ACK_OWED;
    }
#else
    (void)work;
    (void)pcb;
#endif
}

// The reply in the result block to a segment of no connection. @p wnd is its window, which a SYN,ACK alone uses.
static void d_tcp_answer(embed_u8 *work, const embed_u8 *seg, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                         embed_u8 ip_version, embed_u32 wnd)
{
    const DispatchIo *const io = D_IO(work);
    if ((io->tcp_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_RST)) == 0u)
    {
        return;
    }
    const TcpInOpts *const opts = &IDEMIP_TCP_IN_IO(D_CTX(work)->tcp_in)->opts;
    const TcpOutReplyArgs args = {.local_ip = local_ip,
                                  .remote_ip = remote_ip,
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
                                  .route = &io->return_route,
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
                                  .label = io->label,
#endif
#if IDEMIP_ENABLE_TCP_AO
                                  .ao = &io->reply_ao,
#endif
                                  .seq = io->reply.seq,
                                  .ack = io->reply.ack,
                                  .wnd = wnd,
                                  .now_ms = io->input_args.now_ms,
                                  .tsecr = opts->tsval,
                                  .pcb = IDEMIP_TCP_PCB_NONE,
                                  .local_port = idemip_tcp_dst_port(seg),
                                  .remote_port = idemip_tcp_src_port(seg),
                                  .flags = io->reply.flags,
                                  .ip_version = ip_version,
                                  .netif = io->netif,
                                  .ts = (embed_bool)((opts->present & IDEMIP_TCP_IN_OPT_TS) != 0u)};
    (void)d_tcp_send(work, &args);
}

// RFC 9293 sec 3.10.7.4 (MUST-58): "the processing of received segments MUST be implemented to
// aggregate ACK segments whenever possible", and (MUST-59) "if the TCP endpoint is processing a
// series of queued segments, it MUST process them all before sending any ACK segments." So an
// ordinary acknowledgment is recorded against the connection and taken once by tcp_ack; the RFC 5961
// challenge and every reset are not aggregated, each being an answer to one specific segment. A SYN,ACK is not one of
// them either: sec 3.10.7.3 has "<SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>" answer the SYN of a simultaneous open.
//
// The CE marks of the AccECN mode do not wait for the end of the batch, because the field that counts them has three
// bits. RFC 9768 is later than RFC 9293, and it names this case.
// RFC 9768 sec 3.2.2.5.1: "If the arrivals of a number of data packets are all processed as one event, e.g., using
// large receive offload (LRO) or generic receive offload (GRO), both the above rules SHOULD be interpreted as requiring
// multiple ACKs to be emitted back to back (for each transition and for each sequence of 'n' CE marks)."
//
// RFC 9768 sec 3.2.2.5.1: "In either case, 'n' MUST be no greater than 7."
static void d_tcp_reply(embed_u8 *work, embed_u16 pcb)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);

    io->reply = ti->reply;
    io->tcp_act = ti->res.act;
    if ((ti->res.act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_RST)) == 0u ||
        (ti->reply.flags & IDEMIP_TCP_SYN) != 0u)
    {
        return;
    }
    if ((ti->res.act & (IDEMIP_TCP_IN_ACT_CHALLENGE | IDEMIP_TCP_IN_ACT_RST)) != 0u)
    {
        const TcpOutReplyArgs args = {.seq = ti->reply.seq,
                                      .ack = ti->reply.ack,
                                      .now_ms = io->input_args.now_ms,
                                      .tsecr = ti->opts.tsval,
                                      .pcb = pcb,
                                      .flags = ti->reply.flags,
                                      .netif = io->netif,
                                      .ts = (embed_bool)((ti->opts.present & IDEMIP_TCP_IN_OPT_TS) != 0u)};
        (void)d_tcp_send(work, &args);
        return;
    }
#if IDEMIP_ENABLE_TCP_ACCECN
    if (ti->ctl.accecn.ack_now)
    {
        const TcpOutReplyArgs args = {.seq = ti->reply.seq,
                                      .ack = ti->reply.ack,
                                      .now_ms = io->input_args.now_ms,
                                      .pcb = pcb,
                                      .flags = ti->reply.flags,
                                      .netif = io->netif};
        (void)d_tcp_send(work, &args);
        if (!d_tcp_no_place(work))
        {
            // The ACK has each segment before this one, so the batch owes none for them.
            D_PCB_AT(work, pcb)->ack_owed = 0u;
            return;
        }
    }
#endif
    io->tcp_act &= ~(embed_u32)IDEMIP_TCP_IN_ACT_ACK;
    io->act |= IDEMIP_DISPATCH_ACT_ACK_OWED;
    // Not measured: the only caller passes a connection index tcp_pcb handed out, which is inside the
    // table by construction. It is written because the index is what this module's own per-connection
    // row is looked up by, and a row is written through it.
    if (pcb < IDEMIP_TCP_PCBS) // GCOVR_EXCL_BR_LINE
    {
        D_PCB_AT(work, pcb)->ack_owed = 1u;
        D_PCB_AT(work, pcb)->netif = io->netif;
    }
}

#if IDEMIP_ENABLE_TCP_AO

// RFC 5925 sec 7.5: "TCP-AO MUST be the first TCP option processed on incoming segments", so this runs behind the
// checksum and ahead of each state. A held segment has its parameters in the TCB that tcp_pcb loaded, and one with no
// TCB gets new ones. @return false for a segment to discard.
//
// RFC 5925 sec 7.3: "All TCP segments MUST be checked against the set of MKTs for matching TCP connection identifiers."
// RFC 5925 sec 7.3: "TCP segments whose TCP-AO does not validate MUST be silently discarded."
// RFC 5925 sec 7.5: "TCP-AO checks MUST be performed for all incoming SYNs to avoid accepting SYNs lacking TCP-AO where
// required."
static embed_bool d_tcp_ao_check(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                                 embed_u8 ip_version, embed_bool held)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    if (ctx->tcp_ao == EMBED_NULL)
    {
        // A connection with the option cannot go on without its keys.
        return (embed_bool)(!held || !tp->ctl.ao.on);
    }
    TcpAoIo *const ao = IDEMIP_TCP_AO_IO(ctx->tcp_ao);
    // Explicit cast drops the const. A check reads the segment and does not write in it.
    ao->seg_args.seg = (embed_u8 *)(embed_address)(io->frame + io->payload_off);
    ao->seg_args.len = io->payload_len;
    ao->seg_args.local_ip = local_ip;
    ao->seg_args.remote_ip = remote_ip;
    ao->seg_args.ip_version = ip_version;
    ao->seg_args.held = held;
    ao->seg_args.irs_known = (embed_bool)(held && tp->state != IDEMIP_TCP_STATE_SYN_SENT);
    ao->seg_args.iss = held ? tp->vars.iss : 0u;
    ao->seg_args.irs = held ? tp->vars.irs : 0u;
    ao->seg_args.state = held ? &tp->ctl.ao : &io->reply_ao;
    TcpAo.check(ctx->tcp_ao);
    return (embed_bool)(ao->status == IDEMIP_OK);
}

#endif // IDEMIP_ENABLE_TCP_AO

/** @brief The listener that a segment found, and what its passive OPEN said. */
typedef struct
{
    embed_u16 index; ///< IDEMIP_TCP_PCB_NONE for none
    embed_u32 wnd;
    embed_bool ecn;
    embed_u8 refuse;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    embed_bool fastopen;
#endif
} DispatchListener;

// --- RFC 4987 sec 3.6 SYN cookies ---------------------------------------------------------------------------------

// RFC 4987 sec 3.4, "Recycling the Oldest Half-Open TCB". A passive TCB in SYN-RECEIVED goes: one of @p listener, or
// of any listener where @p listener is IDEMIP_TCP_PCB_NONE. The oldest is the TCB that sent the most SYN,ACK
// retransmissions, and of those, the one whose timer ends first. Such a TCB has no user yet. Thus nothing above the
// stack sees it go. @return true where one went.
static embed_bool d_tcp_recycle(embed_u8 *work, embed_u16 listener)
{
    DispatchCtx *ctx = D_CTX(work);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    embed_u16 oldest = IDEMIP_TCP_PCB_NONE;
    embed_u8 oldest_nrtx = 0u;
    embed_u32 oldest_deadline = 0u;
    for (embed_u16 pcb = 0u; pcb < IDEMIP_TCP_PCBS; pcb++)
    {
        tp->pcb_args.index = pcb;
        TcpPcb.load(ctx->tcp_pcb);
        if (tp->status != IDEMIP_OK || tp->state != IDEMIP_TCP_STATE_SYN_RECEIVED ||
            tp->info.listener == IDEMIP_TCP_PCB_NONE ||
            (listener != IDEMIP_TCP_PCB_NONE && tp->info.listener != listener))
        {
            continue;
        }
        if (oldest == IDEMIP_TCP_PCB_NONE || tp->ctl.nrtx > oldest_nrtx ||
            (tp->ctl.nrtx == oldest_nrtx && (embed_i32)(tp->ctl.rtx_deadline - oldest_deadline) < 0))
        {
            oldest = pcb;
            oldest_nrtx = tp->ctl.nrtx;
            oldest_deadline = tp->ctl.rtx_deadline;
        }
    }
    if (oldest == IDEMIP_TCP_PCB_NONE)
    {
        return EMBED_FALSE;
    }
    tp->pcb_args.index = oldest;
    TcpPcb.close(ctx->tcp_pcb);
    // RFC 4022 sec 3 tcpAttemptFails: SYN-RECEIVED to CLOSED. The caller cannot count a TCB that it does not see go.
    d_bump(work, IDEMIP_STAT_TCP_ATTEMPT_FAILS);
    return tp->status == IDEMIP_OK;
}

// The connection-id of the segment at @p seg, for a cookie or a cookie check.
static void d_tcp_cookie_id(embed_u8 *work, const embed_u8 *seg, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                            embed_u8 ip_version)
{
    DispatchCtx *ctx = D_CTX(work);
    const DispatchIo *io = D_IO(work);
    TcpIsnIo *isn = IDEMIP_TCP_ISN_IO(ctx->tcp_isn);
    isn->gen_args.local_ip = local_ip;
    isn->gen_args.remote_ip = remote_ip;
    isn->gen_args.local_port = idemip_tcp_dst_port(seg);
    isn->gen_args.remote_port = idemip_tcp_src_port(seg);
    isn->gen_args.ip_version = ip_version;
    isn->gen_args.now_ms = io->input_args.now_ms;
}

// RFC 4987 sec 3.6: a SYN that finds no free TCB, or a listener with its backlog full, gets a SYN,ACK whose ISS is a
// cookie. The SYN leaves no state. The ACK of the client brings the cookie back, and the TCB opens then. The SYN,ACK
// carries an MSS option alone. Thus the connection loses no option that the cookie does not hold.
//
// A listener can take part in ECN. RFC 9768 sec 5.1 has the ACK tell the server that it agreed to AccECN, so a
// SYN that asks for it gets the reflection of its ECN field. A SYN for Classic ECN gets no ECN, because its ACK would
// not tell that.
static void d_tcp_cookie_reply(embed_u8 *work, const embed_u8 *seg, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                               embed_u8 ip_version, const DispatchListener *listener)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    TcpIsnIo *isn = IDEMIP_TCP_ISN_IO(ctx->tcp_isn);
    io->pcb_kind = IDEMIP_DISPATCH_PCB_NONE;
    d_tcp_cookie_id(work, seg, local_ip, remote_ip, ip_version);
    isn->cookie_args.irs = ti->seg.seq;
    isn->cookie_args.mss = (ti->opts.present & IDEMIP_TCP_IN_OPT_MSS) != 0u ? ti->opts.mss : 0u;
    TcpIsn.cookie(ctx->tcp_isn);
    // Not measured: TcpIsn.generate took the same key and connection-id before this call, and a cookie has no other
    // condition. The test stays, so that a refused cookie sends no SYN,ACK.
    if (isn->status != IDEMIP_OK) // GCOVR_EXCL_BR_LINE
    {
        // GCOVR_EXCL_START
        io->tcp_act = 0u;
        io->act &= ~(embed_u32)IDEMIP_DISPATCH_ACT_TCP;
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        return;
        // GCOVR_EXCL_STOP
    }
    io->reply.seq = isn->cookie_args.value;
    io->reply.ack = ti->seg.seq + 1u;
    io->reply.flags = (embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK);
#if IDEMIP_ENABLE_TCP_ACCECN
    TcpPcbAccecn asked;
    mmgr_buf_zero(&asked, EMBED_SIZEOF(asked));
    (void)tcp_accecn.syn(&asked, IDEMIP_TCP_ACE_OF(ti->seg.flags), ti->seg.ecn);
    if (listener->ecn && asked.mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        io->reply.flags |= IDEMIP_TCP_ACE_FLAGS(tcp_accecn.reflect(ti->seg.ecn));
    }
#endif
    io->tcp_act = IDEMIP_TCP_IN_ACT_ACK;
    io->act |= IDEMIP_DISPATCH_ACT_TCP;
#if IDEMIP_ENABLE_TCP_AO
    io->reply_ao = ti->ctl.ao;
#endif
#if IDEMIP_ENABLE_TCP_FASTOPEN
    // The SYN leaves no state, so it takes no data, and the SYN,ACK carries no Fast Open option.
    io->fastopen_len = 0u;
#endif
    d_tcp_answer(work, seg, local_ip, remote_ip, ip_version, listener->wnd);
}

/** @brief What a cookie check of a segment to a listener found. */
typedef enum
{
    D_COOKIE_NONE = 0, ///< the segment carries no valid cookie; the LISTEN state takes it
    D_COOKIE_OPEN,     ///< the cookie is valid, and a TCB in SYN-RECEIVED holds the connection
    D_COOKIE_DROP,     ///< the cookie is valid, and no TCB or no place in the backlog is free
} DCookie;

// The pin of a connection that a peer opens. RFC 1122 sec 3.3.4.2 lets a datagram come on any interface, so a
// connection has no pin. A link-local peer is on one link alone (RFC 3927 sec 2.6.2, RFC 4007 sec 6), and its
// connection has the pin to the interface that the segment came on.
static embed_u8 d_tcp_pin(embed_u8 *work, const embed_u8 *remote_ip, embed_u8 ip_version)
{
    embed_bool link = EMBED_FALSE;
#if IDEMIP_ENABLE_IPV4
    if (ip_version == IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        link = (embed_bool)(idemip_ip4_addr_type((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = remote_ip,
                                                                       .width = MMGR_ENDIAN_32)) ==
                            IDEMIP_IP4_TYPE_LINK_LOCAL);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (ip_version == IDEMIP_IP6_VERSION)
    {
        link = (embed_bool)(idemip_ip6_addr_type(remote_ip) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    }
#endif
    return link ? idemip_pin(D_IO(work)->netif) : 0u;
}

// A segment to a listener with ACK, and with no SYN and no RST, can carry a cookie in SEG.ACK - 1, and the IRS is
// SEG.SEQ - 1. A valid cookie opens a TCB in SYN-RECEIVED, as the third check of RFC 9293 sec 3.10.7.2 would have left
// it with the cookie as the ISS. The caller then gives the segment to the SYN-RECEIVED state, which takes the ACK and
// enters ESTABLISHED. With no free TCB, the TCB of the oldest half-open connection goes (RFC 4987 sec 3.4). The ACK of
// a complete handshake is proof of a peer, and a half-open TCB is not.
static DCookie d_tcp_cookie_open(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                                 embed_u8 ip_version, const DispatchListener *listener, const TcpPcbAo *ao,
                                 embed_u16 *opened)
{
    DispatchCtx *ctx = D_CTX(work);
    const embed_u8 *const seg = D_IO(work)->frame + D_IO(work)->payload_off;
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    (void)ao; // read with IDEMIP_ENABLE_TCP_AO alone
    if (ctx->tcp_isn == EMBED_NULL ||
        (ti->seg.flags & (IDEMIP_TCP_ACK | IDEMIP_TCP_SYN | IDEMIP_TCP_RST)) != (embed_u16)IDEMIP_TCP_ACK)
    {
        return D_COOKIE_NONE;
    }
    TcpIsnIo *isn = IDEMIP_TCP_ISN_IO(ctx->tcp_isn);
    d_tcp_cookie_id(work, seg, local_ip, remote_ip, ip_version);
    isn->cookie_args.value = ti->seg.ack - 1u;
    isn->cookie_args.irs = ti->seg.seq - 1u;
    TcpIsn.cookie_check(ctx->tcp_isn);
    if (isn->status != IDEMIP_OK)
    {
        return D_COOKIE_NONE;
    }
    const embed_u32 iss = isn->cookie_args.value;
    const embed_u16 mss = isn->cookie_args.mss;

    tp->open_args.ip_version = ip_version;
    TcpPcb.open(ctx->tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        if (!d_tcp_recycle(work, IDEMIP_TCP_PCB_NONE))
        {
            return D_COOKIE_DROP;
        }
        tp->open_args.ip_version = ip_version;
        TcpPcb.open(ctx->tcp_pcb);
        // Not measured: the recycle closed a TCB a moment ago, and nothing between the two calls takes one.
        if (tp->status != IDEMIP_OK) // GCOVR_EXCL_BR_LINE
        {
            return D_COOKIE_DROP; // GCOVR_EXCL_LINE
        }
    }
    const embed_u16 pcb = tp->index;
    tp->addr.bind.index = pcb;
    tp->addr.bind.ip = local_ip;
    tp->addr.bind.port = idemip_tcp_dst_port(seg);
    tp->addr.bind.pin = d_tcp_pin(work, remote_ip, ip_version);
    TcpPcb.bind(ctx->tcp_pcb);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    d_tcp_label(work, pcb);
#endif
    tp->addr.connect.index = pcb;
    tp->addr.connect.ip = remote_ip;
    tp->addr.connect.port = idemip_tcp_src_port(seg);
    TcpPcb.connect(ctx->tcp_pcb);
    tp->accept_args.index = pcb;
    tp->accept_args.listener = listener->index;
    TcpPcb.accept(ctx->tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        // A busy accept counts a half-open TCB of this listener, so the recycle always finds one to close.
        (void)d_tcp_recycle(work, listener->index);
        tp->accept_args.index = pcb;
        tp->accept_args.listener = listener->index;
        TcpPcb.accept(ctx->tcp_pcb);
    }
    if (tp->status != IDEMIP_OK)
    {
        tp->pcb_args.index = pcb;
        TcpPcb.close(ctx->tcp_pcb);
        return D_COOKIE_DROP;
    }
    // TcpPcb.open gave the TCB its RFC 9293 sec 3.8.3 R2 thresholds, as for a SYN.
    tp->pcb_args.index = pcb;
    TcpPcb.load(ctx->tcp_pcb);
    const embed_u8 r2 = tp->ctl.r2;
    const embed_u8 r2_syn = tp->ctl.r2_syn;
    const embed_u16 delack_ms = tp->ctl.delack_ms;
    // RFC 9293 sec 3.10.7.2 third: "Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ ... SND.NXT is set to ISS+1 and
    // SND.UNA to ISS." The SYN had the sequence number IRS, and so this segment has IRS + 1.
    mmgr_buf_zero(&ti->vars, EMBED_SIZEOF(ti->vars));
    mmgr_buf_zero(&ti->ctl, EMBED_SIZEOF(ti->ctl));
#if IDEMIP_ENABLE_TCP_AO
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &ti->ctl.ao, .src = ao, .bytes = EMBED_SIZEOF(ti->ctl.ao));
#endif
    ti->ctl.r2 = r2;
    ti->ctl.r2_syn = r2_syn;
    ti->ctl.delack_ms = delack_ms;
    ti->vars.iss = iss;
    ti->vars.irs = ti->seg.seq - 1u;
    ti->vars.rcv_nxt = ti->seg.seq;
    ti->vars.rcv_up = ti->seg.seq;
    ti->vars.rcv_wnd = listener->wnd;
    ti->ctl.rcv_buff = listener->wnd;
    ti->ctl.rcv_read = ti->seg.seq;
    ti->vars.snd_una = iss;
    ti->vars.snd_nxt = iss + 1u;
    ti->vars.snd_up = iss;
    ti->vars.snd_wnd = ti->seg.wnd;
    ti->vars.snd_wl1 = ti->vars.irs;
    ti->vars.snd_wl2 = iss;
    ti->ctl.max_snd_wnd = ti->seg.wnd;
    ti->ctl.mss = mss;
    ti->ctl.last_ack_sent = ti->vars.rcv_nxt;
#if IDEMIP_ENABLE_TCP_ACCECN
    // RFC 9768 sec 5.1: with an ACE field of 2 to 7, "the TCP Client has to have requested AccECN support on the SYN".
    if (listener->ecn && IDEMIP_TCP_ACE_OF(ti->seg.flags) > 1u)
    {
        ti->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
        tcp_accecn.cookie(&ti->ctl.accecn);
    }
#endif
    ti->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    d_tcp_store(work, pcb);
    tp->pcb_args.index = pcb;
    TcpPcb.load(ctx->tcp_pcb);
    // RFC 4022 sec 3 tcpPassiveOpens: "The number of times TCP connections have made a direct transition to the
    // SYN-RCVD state from the LISTEN state". The cookie makes that transition at this segment.
    d_bump(work, IDEMIP_STAT_TCP_PASSIVE_OPENS);
    *opened = pcb;
    return D_COOKIE_OPEN;
}

#if IDEMIP_ENABLE_TCP_FASTOPEN

// RFC 7413 sec 4.2.2, the server on a SYN with the Fast Open option, steps 1 to 4. @p open is what
// TcpPcb.find_listener found: FastOpenEnabled is on, and PendingFastOpenRequests is below the limit.
// "When this flag is off, the server does not perform any TFO-related operations and MUST ignore all
// cookie options." A valid cookie sets the FastOpened flag, and TcpIn.listen then takes the data. sec
// 4.1.2: "if the incoming cookie fails the check, a valid cookie is readily available to be sent to
// the client." A cookie request gets that cookie too. TcpIsn.generate took the connection-id and the
// clock before this call, so the two cookie entries read them.
static void d_tcp_fastopen_syn(embed_u8 *work, embed_bool open)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    if (!open || (ti->opts.present & IDEMIP_TCP_IN_OPT_FASTOPEN) == 0u ||
        (ti->seg.flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_RST)) != (embed_u16)IDEMIP_TCP_SYN)
    {
        return;
    }
    TcpIsnIo *isn = IDEMIP_TCP_ISN_IO(ctx->tcp_isn);
    if (ti->opts.fastopen_len != 0u)
    {
        isn->fastopen_args.cookie_len = ti->opts.fastopen_len;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = isn->fastopen_args.cookie, .at = ti->opts.fastopen_cookie,
                   .size = (embed_word)ti->opts.fastopen_len);
        TcpIsn.fastopen_check(ctx->tcp_isn);
        if (isn->status == IDEMIP_OK)
        {
            // Step 4: "Set the FastOpened flag and increment PendingFastOpenRequests." The flag on the TCB
            // in SYN-RECEIVED is what TcpPcb.find_listener counts.
            ti->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_FASTOPEN;
            return;
        }
    }
    // Step 5: "The packet MAY include a Fast Open option." A refused cookie entry leaves a length of 0,
    // and the SYN,ACK then carries no option.
    TcpIsn.fastopen_cookie(ctx->tcp_isn);
    io->fastopen_len = isn->fastopen_args.cookie_len;
    ti->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_COOKIE;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->fastopen_cookie, .at = isn->fastopen_args.cookie,
               .size = (embed_word)isn->fastopen_args.cookie_len);
}

// RFC 7413 sec 4.2.2, the client on the SYN-ACK of a connection whose SYN carried the Fast Open option:
// "If the SYN-ACK has a Fast Open option, an MSS option, or both, update the corresponding cookie and MSS
// information in the cookie cache." sec 4.1.3.1: "Negative responses include the server not
// acknowledging the data in the SYN". sec 4.2.1: "We also RECOMMEND the client to record the set of
// servers that failed to respond to cookie requests". A negative response stops Fast Open on the path.
// RFC 7413 sec 4.2.2: "The client SHOULD perform the following steps upon receiving the SYN-ACK".
static void d_tcp_fastopen_synack(embed_u8 *work, const embed_u8 *seg, const embed_u8 *local_ip,
                                  const embed_u8 *remote_ip, embed_u8 ip_version)
{
    DispatchCtx *ctx = D_CTX(work);
    const TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    if ((ti->ctl.flags & IDEMIP_TCP_CTL_FASTOPEN) == 0u || (ti->res.act & IDEMIP_TCP_IN_ACT_ESTABLISHED) == 0u)
    {
        return;
    }
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    TcpPcbFastOpenArgs *fa = &tp->cookie.args;
    fa->local_ip = local_ip;
    fa->remote_ip = remote_ip;
    fa->now_ms = D_IO(work)->input_args.now_ms;
    fa->remote_port = idemip_tcp_src_port(seg);
    fa->ip_version = ip_version;
    TcpFastopen.get(ctx->tcp_pcb);
    fa->mss = ((ti->opts.present & IDEMIP_TCP_IN_OPT_MSS) != 0u) ? ti->opts.mss : tp->cookie.info.mss;
    fa->cookie_len = tp->cookie.info.cookie_len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = fa->cookie, .at = tp->cookie.info.cookie,
               .size = (embed_word)tp->cookie.info.cookie_len);
    if ((ti->opts.present & IDEMIP_TCP_IN_OPT_FASTOPEN) != 0u && ti->opts.fastopen_len != 0u)
    {
        fa->cookie_len = ti->opts.fastopen_len;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = fa->cookie, .at = ti->opts.fastopen_cookie,
                   .size = (embed_word)ti->opts.fastopen_len);
    }
    // A cache with no cookie for the pair sent a cookie request, so a SYN-ACK with no cookie failed it.
    embed_bool negative = (fa->cookie_len == 0u) ? EMBED_TRUE : EMBED_FALSE;
    if (!negative)
    {
        TcpFastopen.put(ctx->tcp_pcb);
    }
    if (ti->vars.snd_una != ti->vars.snd_nxt)
    {
        negative = EMBED_TRUE;
    }
    if (negative)
    {
        TcpFastopen.off(ctx->tcp_pcb);
    }
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

// The listener for the four-tuple in find_args.
static DispatchListener d_tcp_listener(embed_u8 *work)
{
    const DispatchCtx *const ctx = D_CTX(work);
    TcpPcb.find_listener(ctx->tcp_pcb);
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    return (DispatchListener){
        .index = tp->index,
        .wnd = tp->listener.wnd,
        .ecn = tp->listener.ecn,
        .refuse = tp->listener.refuse,
#if IDEMIP_ENABLE_TCP_FASTOPEN
        .fastopen = tp->listener.fastopen,
#endif
    };
}

#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

// RFC 9293 sec 3.6.1 MAY-2 and SHLD-4: a new SYN can open a connection again from TIME-WAIT. tcp_pcb has the TCB of
// @p pcb loaded, and tcp_in has the segment. The rules of RFC 6191 sec 2 judge the SYN. The listener must have room for
// one more, because a SYN cookie cannot give the ISS that sec 3.6.1 (1) asks for. A SYN that opens nothing goes on to
// the old connection, where RFC 5961 sec 4.2 gives it a challenge ACK. This changes no state but the listener that the
// old TCB names, which TIME-WAIT does not read.
//
// RFC 6191 sec 2 has "silently drop" for that SYN, which contradicts RFC 9293 sec 3.10.7.4 fourth. RFC 9293 governs.
// tcp_in.h gives the reason.
//
// A connection with TCP-AO stays, because the reset that sec 3.6.1 (2) waits for would need its old traffic keys. A
// held segment pins a receive descriptor, so a TCB with one stays too.
//
// @return the listener that takes the SYN. Its index is IDEMIP_TCP_PCB_NONE where the old connection stays.
static DispatchListener d_tcp_time_wait_reopens(embed_u8 *work, embed_u16 pcb)
{
    const DispatchCtx *const ctx = D_CTX(work);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    const TcpInIo *const ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    const DispatchListener none = {.index = IDEMIP_TCP_PCB_NONE};
    if (tp->state != IDEMIP_TCP_STATE_TIME_WAIT || tp->info.ooseq != IDEMIP_TCP_PCB_NONE ||
        (ti->seg.flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_RST | IDEMIP_TCP_FIN)) != IDEMIP_TCP_SYN)
    {
        return none;
    }
#if IDEMIP_ENABLE_TCP_AO
    if (tp->ctl.ao.on)
    {
        return none;
    }
#endif
    const DispatchListener found = d_tcp_listener(work);
    if (found.index == IDEMIP_TCP_PCB_NONE)
    {
        return none;
    }
    const TcpTimeWaitArgs args = {.seq = ti->seg.seq,
                                  .tsval = ti->opts.tsval,
                                  .rcv_nxt = tp->vars.rcv_nxt,
                                  .ts_recent = tp->ctl.ts_recent,
                                  .ts_old = (embed_bool)((tp->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u),
                                  .ts_new = (embed_bool)((found.refuse & IDEMIP_TCP_REFUSE_TS) == 0u &&
                                                         (ti->opts.present & IDEMIP_TCP_IN_OPT_TS) != 0u)};
    if (!tcp_time_wait.reopens(&args))
    {
        return none;
    }
    tp->accept_args.index = pcb;
    tp->accept_args.listener = found.index;
    TcpPcb.accept(ctx->tcp_pcb);
    return (tp->status == IDEMIP_OK) ? found : none;
}

#endif // IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

// RFC 9293 sec 3.9.2.3 MUST-63: "An incoming SYN with an invalid source address MUST be ignored". The IP layer dropped
// a broadcast, multicast or loopback source. These are left:
//
//   - RFC 1122 sec 3.2.1.3 (a) and (b), and RFC 4291 sec 2.5.2: a source that a host has only until it learns its own
//     address. No answer can reach it.
//   - The address of this host, from a wire. The answer would come back to the listener that sent it (CVE-1999-0016).
static embed_bool d_tcp_src_invalid(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip,
                                    embed_u8 ip_version)
{
    (void)ip_version; // a build with one IP version has no need to ask
#if IDEMIP_ENABLE_IPV4
    if (ip_version == (embed_u8)IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        const embed_u32 remote =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = remote_ip, .width = MMGR_ENDIAN_32);
        const IdemIpIp4AddrType type = idemip_ip4_addr_type(remote);
        if (type == IDEMIP_IP4_TYPE_UNSPECIFIED || type == IDEMIP_IP4_TYPE_THIS_NETWORK)
        {
            return EMBED_TRUE;
        }
        // Explicit cast narrows the read to its width.
        return ((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = local_ip, .width = MMGR_ENDIAN_32) ==
                    remote &&
                !d_on_loopback(work))
                   ? EMBED_TRUE
                   : EMBED_FALSE;
    }
#endif
#if IDEMIP_ENABLE_IPV6
    return (idemip_ip6_addr_type(remote_ip) == IDEMIP_IP6_TYPE_UNSPECIFIED ||
            (idemip_bytes_eq(local_ip, remote_ip, IDEMIP_IP6_ADDR_LEN) && !d_on_loopback(work)))
               ? EMBED_TRUE
               : EMBED_FALSE;
#else
    return EMBED_TRUE;
#endif
}

// RFC 9293 sec 3.10.7, over the connection an arriving segment's four-tuple names. @p tos is the IPv4
// TOS octet or the IPv6 Traffic Class octet of the datagram. RFC 3168 sec 5 puts the ECN field in its
// two low-order bits, "defined identically in both cases".
static void d_tcp(embed_u8 *work, const embed_u8 *local_ip, const embed_u8 *remote_ip, embed_u8 ip_version,
                  embed_u8 tos)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;
    const embed_u8 *seg = io->frame + io->payload_off;

    if (ctx->tcp_pcb == EMBED_NULL || ctx->tcp_in == EMBED_NULL)
    {
        d_owe_protocol(work, ip_version);
        d_ip_unbound(work, ip_version);
        return;
    }
    d_ip_deliver(work, ip_version);
    // RFC 4022 sec 3 tcpInSegs: "The total number of segments received, including those received in
    // error", so it is counted before any of the error paths.
    d_bump(work, IDEMIP_STAT_TCP_IN_SEGS);
    if (io->payload_len < IDEMIP_TCP_HDR_LEN)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        d_bump(work, IDEMIP_STAT_TCP_IN_ERRS);
        return;
    }
    // RFC 9293 sec 3.9.2.3 MUST-57: "A TCP implementation MUST silently discard an incoming SYN segment that is
    // addressed to a broadcast or multicast address". The section says that this "is applicable to all incoming
    // segments, not just SYNs". A reset is an answer too, and each host of the group would send one.
    if (ctx->to_group)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_ADDRESS);
        return;
    }
    if (d_tcp_src_invalid(work, local_ip, remote_ip, ip_version))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_SOURCE);
        return;
    }

    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    TcpInIo *ti = IDEMIP_TCP_IN_IO(ctx->tcp_in);
    tp->find_args.local_ip = local_ip;
    tp->find_args.remote_ip = remote_ip;
    tp->find_args.local_port = idemip_tcp_dst_port(seg);
    tp->find_args.remote_port = idemip_tcp_src_port(seg);
    tp->find_args.ip_version = ip_version;
    tp->find_args.netif = io->netif;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    tp->find_args.label = io->label;
    tp->find_args.labelled = d_labelled(work, &io->label);
#endif
    TcpPcb.find(ctx->tcp_pcb);

    embed_u16 pcb = IDEMIP_TCP_PCB_NONE;
    DispatchListener listener = {.index = IDEMIP_TCP_PCB_NONE};
    if (tp->status == IDEMIP_OK)
    {
        pcb = tp->index;
    }
    else
    {
        listener = d_tcp_listener(work);
    }

    // The header and the sec 3.1 pseudo-header checksum, before any state is read.
    ti->parse_args.seg = seg;
    ti->parse_args.local_ip = local_ip;
    ti->parse_args.remote_ip = remote_ip;
    ti->parse_args.len = (embed_u16)io->payload_len;
    ti->parse_args.ip_version = ip_version;
    ti->parse_args.snd_scale = 0u;
    // Explicit cast narrows the mask result, which holds two bits.
    ti->parse_args.ecn = (embed_u8)(tos & IDEMIP_ECN_MASK);
    if (pcb != IDEMIP_TCP_PCB_NONE)
    {
        tp->pcb_args.index = pcb;
        TcpPcb.load(ctx->tcp_pcb);
        // Not measured: pcb came from TcpPcb.find a moment ago, which matches only a TCB in use, and
        // nothing between the two calls touches the table. The test is written because the index is
        // carried across a second call and a load that failed would leave the operand block holding
        // whatever the last one left.
        if (tp->status != IDEMIP_OK) // GCOVR_EXCL_BR_LINE
        {
            // GCOVR_EXCL_START
            d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
            return;
            // GCOVR_EXCL_STOP
        }
        ti->parse_args.snd_scale = tp->ctl.snd_scale;
    }
    TcpIn.parse(ctx->tcp_in);
    if (ti->status != IDEMIP_OK)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        d_bump(work, IDEMIP_STAT_TCP_IN_ERRS);
        return;
    }

#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
    // A SYN that opens the connection again is a SYN to the listener from here on. The old TCB stays until the new one
    // can take its place, so a SYN that a later test refuses leaves it as it is.
    TcpPcbTimeWait old;
    mmgr_buf_zero(&old, EMBED_SIZEOF(old));
    embed_u32 old_deadline = 0u;
    embed_u16 reopened = IDEMIP_TCP_PCB_NONE;
    if (pcb != IDEMIP_TCP_PCB_NONE)
    {
        const DispatchListener taker = d_tcp_time_wait_reopens(work, pcb);
        if (taker.index != IDEMIP_TCP_PCB_NONE)
        {
            old = (TcpPcbTimeWait){.snd_nxt = tp->vars.snd_nxt,
                                   .rcv_nxt = tp->vars.rcv_nxt,
                                   .ts_recent = tp->ctl.ts_recent,
                                   .ts_recent_ms = tp->ctl.ts_recent_ms,
                                   .ts_ok = (embed_bool)((tp->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u),
                                   .on = EMBED_TRUE};
            old_deadline = tp->ctl.time_wait_deadline;
            reopened = pcb;
            pcb = IDEMIP_TCP_PCB_NONE;
            listener = taker;
        }
    }
#endif

    // The RFC 5925 parameters of a connection that this segment starts.
    TcpPcbAo ao;
    mmgr_buf_zero(&ao, EMBED_SIZEOF(ao));
#if IDEMIP_ENABLE_TCP_AO
    io->reply_ao = ao;
    if (!d_tcp_ao_check(work, local_ip, remote_ip, ip_version, (embed_bool)(pcb != IDEMIP_TCP_PCB_NONE)))
    {
        io->reply_ao = ao;
        d_drop(work, IDEMIP_DISPATCH_DROP_TCP_AO);
        d_bump(work, IDEMIP_STAT_TCP_IN_ERRS);
        return;
    }
    // A reset with no TCB goes without the option, because sec 5.2 needs an ISN pair and there is none.
    ao = io->reply_ao;
    mmgr_buf_zero(&io->reply_ao, EMBED_SIZEOF(io->reply_ao));
#endif

    if (pcb == IDEMIP_TCP_PCB_NONE && listener.index == IDEMIP_TCP_PCB_NONE)
    {
        // RFC 9293 sec 3.10.7.1 CLOSED STATE: "If the state is CLOSED (i.e., TCB does not exist)".
        ti->vars.snd_nxt = 0u;
        ti->vars.rcv_nxt = 0u;
        ti->state = IDEMIP_TCP_STATE_CLOSED;
        ti->listener = IDEMIP_TCP_PCB_NONE;
        ti->now_ms = a->now_ms;
        TcpIn.closed(ctx->tcp_in);
        io->pcb_kind = IDEMIP_DISPATCH_PCB_NONE;
        io->tcp_act = ti->res.act;
        io->reply = ti->reply;
        io->act |= IDEMIP_DISPATCH_ACT_TCP;
        d_tcp_answer(work, seg, local_ip, remote_ip, ip_version, 0u);
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        return;
    }

    if (pcb == IDEMIP_TCP_PCB_NONE &&
        d_tcp_cookie_open(work, local_ip, remote_ip, ip_version, &listener, &ao, &pcb) == D_COOKIE_DROP)
    {
        // The handshake is complete, and no TCB can hold it now. No reset goes: the peer sends again, and a TCB can be
        // free then.
        io->pcb_kind = IDEMIP_DISPATCH_PCB_NONE;
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        return;
    }
    if (pcb == IDEMIP_TCP_PCB_NONE)
    {
        // RFC 9293 sec 3.10.7.2 LISTEN STATE. Only the third check creates anything: "The connection
        // state should be changed to SYN-RECEIVED." The first says of a RST "An incoming RST should
        // be ignored. Return", the second forms a reset for an ACK-bearing segment and returns, and
        // the fourth drops anything else. So the state machine runs against a scratch image first and
        // a TCB is opened only for the segment that reached SYN-RECEIVED; a TCB opened for the other
        // three would stay in_use in LISTEN with the four-tuple, and TcpPcb.find matches on the tuple
        // with no state test, so it would shadow the listener for that peer forever.
        //
        // The scratch image is a fresh connection. Its variables start at zero, and it takes the window
        // that the passive OPEN supplied. RFC 6528 sec 3 draws its ISS for this four-tuple, and tcp_in.c
        // gives that draw to the caller of TcpIn.listen, which is this function. Without a generator, or
        // with one that has no seed, the SYN gets no SYN,ACK.
        if (ctx->tcp_isn == EMBED_NULL)
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND);
            return;
        }
        TcpIsnIo *isn = IDEMIP_TCP_ISN_IO(ctx->tcp_isn);
        isn->gen_args.local_ip = local_ip;
        isn->gen_args.remote_ip = remote_ip;
        isn->gen_args.local_port = idemip_tcp_dst_port(seg);
        isn->gen_args.remote_port = idemip_tcp_src_port(seg);
        isn->gen_args.ip_version = ip_version;
        isn->gen_args.now_ms = a->now_ms;
        TcpIsn.generate(ctx->tcp_isn);
        if (isn->status != IDEMIP_OK)
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND);
            return;
        }
        mmgr_buf_zero(&ti->vars, EMBED_SIZEOF(ti->vars));
        mmgr_buf_zero(&ti->ctl, EMBED_SIZEOF(ti->ctl));
#if IDEMIP_ENABLE_TCP_AO
        ti->ctl.ao = ao;
#endif
#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
        ti->ctl.tw = old;
        ti->ctl.time_wait_deadline = old_deadline;
#endif
        // RFC 3168 sec 6.1.1: the passive OPEN says whether this connection answers an ECN-setup SYN
        // with an ECN-setup SYN-ACK.
        if (listener.ecn)
        {
            ti->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
        }
        ti->ctl.refuse = listener.refuse;
#if IDEMIP_ENABLE_TCP_FASTOPEN
        d_tcp_fastopen_syn(work, listener.fastopen);
#endif
        ti->vars.iss = isn->isn;
#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
        if (reopened != IDEMIP_TCP_PCB_NONE)
        {
            const TcpTimeWaitArgs iss_args = {.snd_nxt = old.snd_nxt, .isn = isn->isn};
            ti->vars.iss = tcp_time_wait.iss(&iss_args);
        }
#endif
        ti->vars.rcv_wnd = listener.wnd;
        ti->listener = listener.index;
        ti->now_ms = a->now_ms;
        ti->state = IDEMIP_TCP_STATE_LISTEN;
        TcpIn.listen(ctx->tcp_in);
        io->tcp_act = ti->res.act;
        io->reply = ti->reply;
        io->act |= IDEMIP_DISPATCH_ACT_TCP;
        if (ti->state != IDEMIP_TCP_STATE_SYN_RECEIVED)
        {
            d_tcp_answer(work, seg, local_ip, remote_ip, ip_version, 0u);
            io->pcb_kind = IDEMIP_DISPATCH_PCB_NONE;
            d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
            return;
        }

        // The connection the SYN creates is a TCB of its own, which sec 3.5 (MUST-11) records the
        // listener on.
        IdemIpTcpVars vars;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &vars, .src = &ti->vars, .bytes = EMBED_SIZEOF(vars));
        TcpInReply reply = ti->reply;
        embed_u32 act = ti->res.act;
#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
        if (reopened != IDEMIP_TCP_PCB_NONE)
        {
            // The TCB of the old connection goes back, so the open below has one, and the listener has room for it.
            tp->pcb_args.index = reopened;
            TcpPcb.close(ctx->tcp_pcb);
            D_PCB_AT(work, reopened)->ack_owed = 0u;
            io->reopened = reopened;
        }
#endif
        tp->open_args.ip_version = ip_version;
        TcpPcb.open(ctx->tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            // No TCB is free. The SYN gets a SYN,ACK with a cookie (RFC 4987 sec 3.6), and leaves no state.
            // RFC 4022 sec 3 tcpAttemptFails counts only "a direct transition to the CLOSED state
            // from either the SYN-SENT state or the SYN-RCVD state, plus ... to the LISTEN state from
            // the SYN-RCVD state". No TCB exists here, so no connection transitioned anywhere.
            d_tcp_cookie_reply(work, seg, local_ip, remote_ip, ip_version, &listener);
            return;
        }
        pcb = tp->index;
        tp->addr.bind.index = pcb;
        tp->addr.bind.ip = local_ip;
        tp->addr.bind.port = idemip_tcp_dst_port(seg);
        tp->addr.bind.pin = d_tcp_pin(work, remote_ip, ip_version);
        TcpPcb.bind(ctx->tcp_pcb);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
        d_tcp_label(work, pcb);
#endif
        tp->addr.connect.index = pcb;
        tp->addr.connect.ip = remote_ip;
        tp->addr.connect.port = idemip_tcp_src_port(seg);
        TcpPcb.connect(ctx->tcp_pcb);
        tp->accept_args.index = pcb;
        tp->accept_args.listener = listener.index;
        TcpPcb.accept(ctx->tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            // The listener is already holding the connections its passive OPEN asked to hold, so
            // this SYN gets no TCB. The TCB opened for it goes back rather than becoming a connection
            // the listener never agreed to. The SYN gets a SYN,ACK with a cookie (RFC 4987 sec 3.6), and
            // no reset: sec 3.10.7.4 resets a segment that belongs to no connection, and this one belongs
            // to a listener that has no room now. The ACK of the client opens the TCB when it brings the
            // cookie back. Not tcpAttemptFails, for the reason the open path above gives: nothing
            // transitioned.
            tp->pcb_args.index = pcb;
            TcpPcb.close(ctx->tcp_pcb);
            d_tcp_cookie_reply(work, seg, local_ip, remote_ip, ip_version, &listener);
            return;
        }
        // TcpPcb.open gave the TCB its RFC 9293 sec 3.8.3 R2 thresholds and its sec 3.8.6.3 delay of the
        // acknowledgment. The scratch image starts with zero, and clause (d) reads zero as infinity. The
        // store thus carries the values of the TCB.
        tp->pcb_args.index = pcb;
        TcpPcb.load(ctx->tcp_pcb);
        ti->ctl.r2 = tp->ctl.r2;
        ti->ctl.r2_syn = tp->ctl.r2_syn;
        ti->ctl.delack_ms = tp->ctl.delack_ms;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &ti->vars, .src = &vars, .bytes = EMBED_SIZEOF(ti->vars));
        ti->reply = reply;
        ti->res.act = act;
        ti->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
        d_tcp_store(work, pcb);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
        d_tcp_route(work, pcb);
#endif
        d_tcp_arrive(work, pcb);
        io->pcb_kind = IDEMIP_DISPATCH_PCB_TCP;
        io->pcb = pcb;
        // RFC 4022 sec 3 tcpPassiveOpens: "The number of times TCP connections have made a direct
        // transition to the SYN-RCVD state from the LISTEN state", which is this segment alone.
        d_bump(work, IDEMIP_STAT_TCP_PASSIVE_OPENS);
#if IDEMIP_ENABLE_TCP_FASTOPEN
        // RFC 7413 sec 4.2.2 step 4: "Buffer the data and notify the application." TcpIn.listen took the
        // data of a SYN with a valid cookie, and the TCB now holds the connection.
        if ((act & IDEMIP_TCP_IN_ACT_TEXT) != 0u)
        {
            io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
            io->text_seq = ti->res.text_seq;
            // Explicit cast narrows the offset, which the frame length holds below IDEMIP_DMA_FRAME_MAX
            io->text_off = (embed_u16)(io->payload_off + ti->opts.hdr_len + ti->res.text_off);
            io->text_len = ti->res.text_len;
        }
#endif
        return;
    }

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const embed_u32 expected = tp->vars.rcv_nxt;
#endif
    const IdemIpTcpState from = tp->state;
    d_tcp_load_in(work, tp->info.listener, a->now_ms);
    if (ti->state == IDEMIP_TCP_STATE_SYN_SENT)
    {
        TcpIn.syn_sent(ctx->tcp_in);
#if IDEMIP_ENABLE_TCP_FASTOPEN
        d_tcp_fastopen_synack(work, seg, local_ip, remote_ip, ip_version);
#endif
    }
    else if (ti->state == IDEMIP_TCP_STATE_CLOSED)
    {
        TcpIn.closed(ctx->tcp_in);
    }
    else
    {
        TcpIn.segment(ctx->tcp_in);
    }
    io->pcb_kind = IDEMIP_DISPATCH_PCB_TCP;
    io->pcb = pcb;
    io->act |= IDEMIP_DISPATCH_ACT_TCP;
    io->acked = ti->res.acked;
    io->text_seq = ti->res.text_seq;
    // tcp_in counts its offset from the first data octet. This one counts from the frame, past the IP
    // header, the TCP header and its options.
    // Explicit cast narrows the offset, which the frame length holds below IDEMIP_DMA_FRAME_MAX
    io->text_off = (embed_u16)(io->payload_off + ti->opts.hdr_len + ti->res.text_off);
    io->text_len = ti->res.text_len;

    const embed_bool twice = d_tcp_duplicate(work, pcb);
    if ((ti->res.act & IDEMIP_TCP_IN_ACT_HOLD) != 0u && !twice)
    {
        d_tcp_hold(work, pcb);
    }
    if ((ti->res.act & IDEMIP_TCP_IN_ACT_TEXT) != 0u)
    {
        io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
    }
    d_tcp_store(work, pcb);
    d_tcp_ended(work, from);
    d_tcp_reply(work, pcb);
    d_tcp_arrive(work, pcb);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // SHLD-24: a different route in a later segment takes the place of the earlier one. A forged segment could turn the
    // connection to its sender this way. So the segment must have the exact sequence number, as RFC 5961 sec 3.2 has
    // for a reset, and an ACK that passed the test of its sec 5.2.
    if (ti->seg.seq == expected && (ti->res.act & IDEMIP_TCP_IN_ACT_ACK_VALID) != 0u)
    {
        d_tcp_route(work, pcb);
    }
#endif
}

#if IDEMIP_ENABLE_TCP_ICMP

/** @brief The part of an ICMP error that names a segment of this host. */
typedef struct
{
    const embed_u8 *local_ip;  ///< the Source Address of the quoted packet, which this host sent
    const embed_u8 *remote_ip; ///< its Destination Address
    const embed_u8 *seg;       ///< its TCP header
    embed_word len;            ///< the octets of the quote from there
    embed_u8 ip_version;
    embed_u8 type;
    embed_u8 code;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label; ///< the label that it went out with
#endif
} DispatchQuote;

// RFC 9293 sec 3.9.2.2 MUST-54: an ICMP error goes to the connection that caused it. The verdict and the TCB go to the
// caller. Only an abort changes the TCB.
//
// RFC 1122 sec 3.2.2.1: "The transport layer SHOULD use the information appropriately"
// RFC 1122 sec 3.2.2.1: "A transport protocol that has its own mechanism for notifying the sender that a port is
// unreachable (e.g., TCP, which sends RST segments) MUST nevertheless accept an ICMP Port Unreachable for the same
// purpose."
// RFC 1122 sec 3.2.2.1: "MUST therefore be interpreted as only a hint, not proof, that the specified destination is
// unreachable"
// RFC 5925 sec 7.8: "A TCP-AO implementation SHOULD allow whether such ICMPs are ignored to be configured on a
// per-connection basis."
static void d_tcp_icmp(embed_u8 *work, const DispatchQuote *quote)
{
    DispatchCtx *const ctx = D_CTX(work);
    DispatchIo *const io = D_IO(work);
    if (ctx->tcp_pcb == EMBED_NULL || ctx->tcp_in == EMBED_NULL || quote->len < IDEMIP_TCP_ICMP_QUOTE_MIN)
    {
        return;
    }
    // This host sent the quoted segment, so its source is the local half.
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    tp->find_args = (TcpPcbFindArgs){.local_ip = quote->local_ip,
                                     .remote_ip = quote->remote_ip,
                                     .local_port = idemip_tcp_src_port(quote->seg),
                                     .remote_port = idemip_tcp_dst_port(quote->seg),
                                     .ip_version = quote->ip_version,
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
                                     .label = quote->label,
                                     .labelled = d_labelled(work, &quote->label),
#endif
                                     .netif = io->netif};
    TcpPcb.find(ctx->tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        return;
    }
    const embed_u16 pcb = tp->index;
    tp->pcb_args.index = pcb;
    TcpPcb.load(ctx->tcp_pcb);
    const TcpIcmpArgs args = {.seq = idemip_tcp_seq(quote->seg),
                              .snd_una = tp->vars.snd_una,
                              .snd_nxt = tp->vars.snd_nxt,
                              .state = tp->state,
                              .ip_version = quote->ip_version,
                              .type = quote->type,
                              .code = quote->code,
#if IDEMIP_ENABLE_TCP_AO
                              .ao = (embed_bool)(tp->ctl.ao.on && !tp->ctl.ao.take_icmp),
#endif
                              .hard_aborts = (embed_bool)(IDEMIP_TCP_ICMP_HARD_ABORTS != 0)};
    io->tcp_icmp_verdict = tcp_icmp.judge(&args);
    io->pcb = pcb;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    // RFC 7413 sec 4.1.3.1 has "ICMP error messages" as negative responses to the SYN of a Fast Open. An error that the
    // judge put aside says nothing, or anyone could turn Fast Open off.
    if (io->tcp_icmp_verdict >= IDEMIP_TCP_ICMP_SOFT && args.state == IDEMIP_TCP_STATE_SYN_SENT &&
        (tp->ctl.flags & IDEMIP_TCP_CTL_FASTOPEN) != 0u)
    {
        tp->cookie.args = (TcpPcbFastOpenArgs){.local_ip = quote->local_ip,
                                               .remote_ip = quote->remote_ip,
                                               .now_ms = io->input_args.now_ms,
                                               .remote_port = tp->info.remote_port,
                                               .ip_version = quote->ip_version};
        TcpFastopen.off(ctx->tcp_pcb);
    }
#endif
    if (io->tcp_icmp_verdict == IDEMIP_TCP_ICMP_ABORT)
    {
        d_tcp_load_in(work, tp->info.listener, io->input_args.now_ms);
        TcpIn.abort(ctx->tcp_in);
        io->tcp_act = IDEMIP_TCP_IN_IO(ctx->tcp_in)->res.act;
        io->act |= IDEMIP_DISPATCH_ACT_TCP;
        d_tcp_store(work, pcb);
        d_tcp_ended(work, args.state);
        d_tcp_arrive(work, pcb);
    }
}

#endif // IDEMIP_ENABLE_TCP_ICMP

#endif // IDEMIP_ENABLE_TCP

#if IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

/** @brief An ICMP message with a good checksum, of a type that icmp_in and icmp6_in do not know. */
typedef struct
{
    const embed_u8 *msg;
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_word len;
    embed_u8 ip_version;
} DispatchProbe;

// RFC 8335 sec 4. A request goes to the proxy node, and the answer to a request of this host goes to the user. Reports
// false for a message that the caller drops as one of an unknown type, which a request that gets no reply is too.
static embed_bool d_icmp_probe(embed_u8 *work, const DispatchProbe *probe)
{
    DispatchCtx *const ctx = D_CTX(work);
    DispatchIo *const io = D_IO(work);
    const embed_bool ip4 = (embed_bool)(probe->ip_version == 4u);
    const embed_u8 ask = ip4 ? (embed_u8)IDEMIP_ICMP_EXT_ECHO : (embed_u8)IDEMIP_ICMP6_EXT_ECHO;
    const embed_u8 answer = ip4 ? (embed_u8)IDEMIP_ICMP_EXT_ECHO_REPLY : (embed_u8)IDEMIP_ICMP6_EXT_ECHO_REPLY;
    const embed_u8 type = probe->msg[0];
    if (ctx->icmp_probe == EMBED_NULL || (type != ask && type != answer))
    {
        return EMBED_FALSE;
    }
    if (probe->len < IDEMIP_ICMP_PROBE_HDR_LEN)
    {
        d_bump(work, ip4 ? IDEMIP_STAT_ICMP4_IN_ERRORS : IDEMIP_STAT_ICMP6_IN_ERRORS);
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        return EMBED_TRUE;
    }
    if (type == answer)
    {
        io->act |= IDEMIP_DISPATCH_ACT_USER | IDEMIP_DISPATCH_ACT_DELIVER;
        return EMBED_TRUE;
    }
    IcmpProbeIo *const node = IDEMIP_ICMP_PROBE_IO(ctx->icmp_probe);
    node->recv_args = (IcmpProbeRecvArgs){.msg = probe->msg,
                                          .src = probe->src,
                                          .dst = probe->dst,
                                          .out = io->input_args.out,
                                          .len = probe->len,
                                          .out_cap = io->input_args.out_cap,
                                          .now_ms = io->input_args.now_ms,
                                          .ip_version = probe->ip_version,
                                          .netif = io->netif,
                                          .group = ctx->to_group};
    IcmpProbe.recv(ctx->icmp_probe);
    if (node->out_len == 0u)
    {
        return EMBED_FALSE;
    }
    io->out_len = node->out_len;
    io->act |= IDEMIP_DISPATCH_ACT_SEND | IDEMIP_DISPATCH_ACT_PROBE | IDEMIP_DISPATCH_ACT_DELIVER;
    d_icmp_out(work, probe->ip_version, answer);
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
// The connection of the segment that was too big, after the send path has the new size of the path (RFC 8201 sec 5.4).
static void d_tcp_too_big(embed_u8 *work)
{
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP
    const DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_CTX(work)->tcp_out;
    if (unit == EMBED_NULL || io->tcp_icmp_verdict != IDEMIP_TCP_ICMP_TOO_BIG)
    {
        return;
    }
    IDEMIP_TCP_OUT_IO(unit)->run_args = (TcpOutRunArgs){.now_ms = io->input_args.now_ms, .pcb = io->pcb};
    TcpOut.too_big(unit);
#else
    (void)work;
#endif
}
#endif // (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT

// ===========================================================================
// IPv4
// ===========================================================================

// Where a Destination Address put the datagram. Both families report it, so it stands outside either
// one's guard.
typedef enum
{
    D_DEST_LOCAL = 0, // RFC 1122 sec 3.1 (2), "destined to the local host", by one address of it
    D_DEST_GROUP,     // the same, by a broadcast or multicast address, which other hosts take too
    D_DEST_FORWARD,   // another host, and a router sends it on
    D_DEST_DROP,      // an address this node makes nothing of
} DispatchDest;

#if IDEMIP_ENABLE_IPV4

// RFC 2644 sec 3: "A router MAY have a configuration option to allow it to receive directed broadcast packets, however
// this option MUST be disabled by default, and thus the router MUST NOT receive Network Directed Broadcast packets
// unless specifically configured by the end user." RFC 3021 sec 3.3 has the same words. A node with no forwarding unit
// is a host, which RFC 1122 sec 3.2.1.3 (e) has take each of them.
static embed_bool d_takes_directed(embed_u8 *work)
{
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    return (embed_bool)(D_CTX(work)->forward == EMBED_NULL ||
                        (D_IF_AT(work, D_IO(work)->netif)->switches & D_IF_DIRECTED) != 0u);
#else
    (void)work;
    return EMBED_TRUE;
#endif
}

// Whether a datagram is an answer to the DHCP client of its interface, which has no address yet. The address that the
// server gives is the destination of an answer by unicast.
//
// RFC 2131 sec 2: "The TCP/IP software SHOULD accept and forward to the IP layer any IP packets delivered to the
// client's hardware address before the IP address is configured;"
static embed_bool d_ip4_for_client(embed_u8 *work, const embed_u8 *ip4)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    const embed_u32 asks = (1u << (embed_u32)IDEMIP_DHCP4_SELECTING) | (1u << (embed_u32)IDEMIP_DHCP4_REQUESTING) |
                           (1u << (embed_u32)IDEMIP_DHCP4_REBOOTING);
    embed_u8 *const unit = D_IF_AT(work, D_IO(work)->netif)->ip4_config;
    embed_u8 *const client = (unit != EMBED_NULL) ? IDEMIP_IP4_CONFIG_IO(unit)->bind_args.dhcp4 : EMBED_NULL;
    if (client == EMBED_NULL || ((asks >> (embed_u32)IDEMIP_DHCP4_IO(client)->state) & 1u) == 0u)
    {
        return EMBED_FALSE;
    }
    const embed_word hdr_len = idemip_ip4_hdr_len(ip4);
    return (embed_bool)(idemip_ip4_proto(ip4) == IDEMIP_IP4_PROTO_UDP && !idemip_ip4_is_fragment(ip4) &&
                        (embed_word)idemip_ip4_total_len(ip4) >= hdr_len + IDEMIP_UDP_HDR_LEN &&
                        idemip_udp_dst_port(ip4 + hdr_len) == D_DHCP_CLIENT_PORT);
#else
    (void)work;
    (void)ip4;
    return EMBED_FALSE;
#endif
}

// RFC 1122 sec 3.1 (2), over the forms sec 3.2.1.3 lists: case (c) "{ -1, -1 }" limited broadcast, a
// class D group this node joined (RFC 1112 sec 4), case (g) "{ 127, <any> }" loopback, any
// interface's own address, and case (e) "{ <Network-number>, <Subnet-number>, -1 }" directed
// broadcast on the receiving interface's subnet.
//
// RFC 791 sec 3.2: "It must also be allowed for a host to have several physical interfaces and to treat the datagrams
// from several of them as if they were all addressed to a single host."
// RFC 1122 sec 3.2.1.3: "A host MUST silently discard an incoming datagram that is not destined for the host."
// RFC 1122 sec 3.3.7: "a host SHOULD still join the "all- hosts" group (224.0.0.1) when the IP layer is initialized"
// RFC 1812 sec 4.2.2.11: "A router MUST receive and process normally any packets with a broadcast destination address."
// RFC 1812 sec 4.2.2.11: "A router MUST receive and process normally any packets sent to a multicast destination
// address that the router has asked to receive."
// RFC 1812 sec 4.2.3.1: "SHOULD silently discard on receipt (i.e., do not even deliver to applications in the router)
// any packet addressed to 0.0.0.0 or { <Network-prefix>, 0 }."
// RFC 1812 sec 4.2.3.1: "This option SHOULD default to discarding them."
// RFC 1812 sec 4.2.3.1: "A router MUST receive limited broadcasts."
// RFC 1812 sec 5.2.3: "A router MUST determine which of the these three cases applies using the following rules."
// RFC 1112 sec 5: "To provide level 2 multicasting, a host must also support the reception of multicast IP datagrams."
// RFC 1112 sec 7.2: "the host shall remain a member of the all-hosts group at all times"
static DispatchDest d_ip4_dest(embed_u8 *work, const embed_u8 *ip4)
{
    DispatchCtx *ctx = D_CTX(work);
    const embed_u32 dst = idemip_ip4_dst(ip4);
    const DispatchIo *io = D_IO(work);

    // RFC 919 sec 4 of the broadcast to a local net: "The receiving IP layer must be able to recognize this address as
    // well as its own." RFC 919 sec 5: "a host must compare the destination address not only against the host's
    // addresses, but also against the possible broadcast addresses for that host."
    if (idemip_ip4_addr_type(dst) == IDEMIP_IP4_TYPE_BROADCAST)
    {
        return D_DEST_GROUP;
    }
    if (idemip_ip4_addr_is_mcast(dst))
    {
        // RFC 1112 sec 7.2: "every level 2 host must join the 'all-hosts' group (address 224.0.0.1)
        // on each network interface at initialization time and must remain a member for as long as
        // the host is active", and Appendix I starts it "in Idle Member state for that group on
        // every interface". It holds no table entry, the way igmp.c already keeps it out of every
        // Report, so the membership is read here.
        if (dst == IDEMIP_IGMP_ALL_SYSTEMS)
        {
            return D_DEST_GROUP;
        }
#if IDEMIP_RUNS_QUERIER
        // An older Report goes to the group that it names, and a router has that group from no host of its own. RFC
        // 9776 sec 6: "the router MUST enable reception of multicast address 224.0.0.22 from all sources".
        if (ctx->querier != EMBED_NULL && idemip_ip4_proto(ip4) == IDEMIP_IGMP_IP_PROTO)
        {
            return D_DEST_GROUP;
        }
#endif
        if (ctx->igmp == EMBED_NULL)
        {
            return D_DEST_DROP;
        }
        // RFC 9776 sec 3.2: an INCLUDE record takes only the sources in its list, so find tests the
        // Source Address against that list.
        IDEMIP_IGMP_IO(ctx->igmp)->group_args.group = dst;
        IDEMIP_IGMP_IO(ctx->igmp)->group_args.netif = io->netif;
        IDEMIP_IGMP_IO(ctx->igmp)->group_args.source = idemip_ip4_src(ip4);
        Igmp.find(ctx->igmp);
        return (IDEMIP_IGMP_IO(ctx->igmp)->status == IDEMIP_OK) ? D_DEST_GROUP : D_DEST_DROP;
    }
    // The reported status is not measured, here or at the IPv6 twin below. Loopif.owns4 reports ERR only for a
    // borrow no clear has marked, which Dispatch.bind would not have taken. What the call decides
    // about the address is the owned flag, which is what is read.
    if (ctx->loopif != EMBED_NULL && d_on_loopback(work))
    {
        IDEMIP_LOOPIF_IO(ctx->loopif)->match_args.addr4 = dst;
        Loopif.owns4(ctx->loopif);
        if (IDEMIP_LOOPIF_IO(ctx->loopif)->status == IDEMIP_OK && // GCOVR_EXCL_BR_LINE
            IDEMIP_LOOPIF_IO(ctx->loopif)->owned)
        {
            return D_DEST_LOCAL;
        }
    }
    // Case (g) again, from the other side: a 127/8 destination that arrived on a wire is one this
    // host must not answer, so it is discarded rather than routed.
    if (idemip_ip4_addr_type(dst) == IDEMIP_IP4_TYPE_LOOPBACK)
    {
        return D_DEST_DROP;
    }
    if (ctx->netif == EMBED_NULL)
    {
        return D_DEST_DROP;
    }
    IDEMIP_NETIF_IO(ctx->netif)->route_args.dst = dst;
    Netif.find4(ctx->netif);
    if (IDEMIP_NETIF_IO(ctx->netif)->status == IDEMIP_OK)
    {
        return D_DEST_LOCAL;
    }
    // sec 3.2.1.3 (b)'s {<Network-number>, -1} needs a network number, which is the interface's
    // address under its netmask, and something to work the broadcast out with. Two tests are not
    // measured: an interface this call could not load, which Netif.find4 above would have refused the
    // datagram for; and an Ip4Addr.match that reports ERR, which it does only
    // for a borrow no clear has marked. What the call decides is the is_broadcast flag, which is read.
    if (ctx->ip4_addr != EMBED_NULL && d_netif_near(work, io->netif, dst)) // GCOVR_EXCL_BR_LINE
    {
        embed_u32 addr = IDEMIP_NETIF_IO(ctx->netif)->addr;
        embed_u32 mask = IDEMIP_NETIF_IO(ctx->netif)->netmask;
        if (mask != 0u)
        {
            Ip4AddrIo *ia = IDEMIP_IP4_ADDR_IO(ctx->ip4_addr);
            ia->match_args.addr = dst;
            ia->match_args.net = addr;
            ia->match_args.netmask = mask;
            Ip4Addr.match(ctx->ip4_addr);
            if (ia->status == IDEMIP_OK && ia->is_broadcast) // GCOVR_EXCL_BR_LINE
            {
                return d_takes_directed(work) ? D_DEST_GROUP : D_DEST_DROP;
            }
            // RFC 3021 sec 3.1 of { <Network-number>, 0 }: "For other types of links, a packet with such a destination
            // SHOULD be silently discarded." RFC 3021 sec 3.3 has the same words for a router, and there (2) is "SHOULD
            // silently discard on receipt (i.e., do not even deliver to applications in the router) any packet
            // addressed to 0.0.0.0 or { <Network-prefix>, 0 }."
            if (ia->is_network)
            {
                return D_DEST_DROP;
            }
        }
    }
    return d_ip4_for_client(work, ip4) ? D_DEST_LOCAL : D_DEST_FORWARD;
}

#if IDEMIP_ENABLE_IP_OUTPUT
// A Redirect, a Datagram Too Big and an Echo Reply say something of a path, and the send path has the paths. A Datagram
// Too Big that quotes a TCP segment counts where the connection found that segment in flight (RFC 5927 sec 4.1).
static void d_path4(embed_u8 *work, const embed_u8 *ip4)
{
    const DispatchCtx *const ctx = D_CTX(work);
    const DispatchIo *const io = D_IO(work);
    const IcmpInIo *const ic = IDEMIP_ICMP_IN_IO(ctx->icmp_in);
    embed_bool about =
        (embed_bool)(ic->type == (embed_u8)IDEMIP_ICMP_REDIRECT || ic->type == (embed_u8)IDEMIP_ICMP_ECHO_REPLY);
    if (ic->type == (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE && ic->code == (embed_u8)IDEMIP_ICMP_DU_FRAG_NEEDED)
    {
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP
        about = (embed_bool)(ic->proto != (embed_u8)IDEMIP_IP4_PROTO_TCP ||
                             io->tcp_icmp_verdict == IDEMIP_TCP_ICMP_TOO_BIG);
#else
        about = EMBED_TRUE;
#endif
    }
#if IDEMIP_ENABLE_IP4_SECURITY
    // RFC 1108 sec 2.7.3 has the send path label what goes to a destination that asks for it.
    about = (embed_bool)(about || (ic->type == (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM &&
                                   ic->code == (embed_u8)IDEMIP_ICMP_PP_MISSING_OPTION));
#endif
    if (ctx->output == EMBED_NULL || !about)
    {
        return;
    }
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
    send->now_ms = io->input_args.now_ms;
    send->icmp4_args = (OutputIcmp4Args){
        .msg = ip4 + idemip_ip4_hdr_len(ip4), .len = io->payload_len, .src = idemip_ip4_src(ip4), .netif = io->netif};
    Output.icmp4(ctx->output);
}
#endif

// The peer that an ICMP message is about, which decides between the addresses of the interface: the gateway of a
// Redirect, the sender of a datagram to more than one host, and else the destination.
static embed_u32 d_icmp4_peer(const embed_u8 *ip4, embed_word total_len)
{
    const embed_u8 *const msg = ip4 + idemip_ip4_hdr_len(ip4);
    const embed_u32 dst = idemip_ip4_dst(ip4);
    if (total_len >= idemip_ip4_hdr_len(ip4) + IDEMIP_ICMP_ERR_HDR_LEN &&
        idemip_icmp_type(msg) == (embed_u8)IDEMIP_ICMP_REDIRECT)
    {
        return idemip_icmp_gateway(msg);
    }
    const IdemIpIp4AddrType type = idemip_ip4_addr_type(dst);
    const embed_bool all = (embed_bool)(type == IDEMIP_IP4_TYPE_BROADCAST || type == IDEMIP_IP4_TYPE_MULTICAST);
    return all ? idemip_ip4_src(ip4) : dst;
}

#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG && (IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER)
// Whether the unit has a reader for a message of @p type: a host for an advertisement, and a router for a solicitation.
static embed_bool d_irdp_reads(const Ip4ConfigBindArgs *with, embed_u8 type)
{
#if IDEMIP_ENABLE_IRDP_HOST
    if (type == IDEMIP_IRDP_ADVERTISEMENT)
    {
        return (embed_bool)(with->irdp_host != EMBED_NULL);
    }
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    if (type == IDEMIP_IRDP_SOLICITATION)
    {
        return (embed_bool)(with->irdp_router != EMBED_NULL);
    }
#endif
    (void)with;
    return EMBED_FALSE;
}
#endif

// A message of RFC 1256, to the unit that configures the interface. False where that unit has no reader for it.
static embed_bool d_irdp(embed_u8 *work, const embed_u8 *ip4)
{
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG && (IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER)
    const DispatchIo *const io = D_IO(work);
    const embed_u8 *const msg = ip4 + idemip_ip4_hdr_len(ip4);
    embed_u8 *const unit = D_IF_AT(work, io->netif)->ip4_config;
    if (unit == EMBED_NULL || !d_irdp_reads(&IDEMIP_IP4_CONFIG_IO(unit)->bind_args, msg[0]))
    {
        return EMBED_FALSE;
    }
    IDEMIP_IP4_CONFIG_IO(unit)->router_args = (Ip4ConfigRouterArgs){.msg = msg,
                                                                    .len = io->payload_len,
                                                                    .src = idemip_ip4_src(ip4),
                                                                    .dst = idemip_ip4_dst(ip4),
                                                                    .now_ms = io->input_args.now_ms};
    Ip4Config.router_in(unit);
    if (IDEMIP_IP4_CONFIG_IO(unit)->status != IDEMIP_OK)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
    }
    return EMBED_TRUE;
#else
    (void)work;
    (void)ip4;
    return EMBED_FALSE;
#endif
}

// RFC 792, over the caller's transmit buffer. It says of itself: "ICMP is actually an integral part of IP, and must be
// implemented by every IP module."
//
// RFC 1812 sec 4.3.1: "A router MUST support ICMP."
// RFC 1812 sec 4.3.3.6: "A router MUST be prepared to receive, reassemble and echo an ICMP Echo Request datagram at
// least as the maximum of 576 and the MTUs of all the connected networks."
// RFC 1812 sec 4.3.3.6: "If a Source Route option is received in an ICMP Echo Request, the return route MUST be
// reversed and used as a Source Route option for the Echo Reply message"
static void d_icmp4(embed_u8 *work, const embed_u8 *ip4, embed_word total_len)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;

    io->pcb_kind = IDEMIP_DISPATCH_PCB_ICMP;
    // RFC 4293 icmpStatsInMsgs: "The total number of ICMP messages that the entity received. Note that this counter
    // includes all those counted by icmpStatsInErrors." So it counts before the message is read.
    d_bump(work, IDEMIP_STAT_ICMP4_IN_MSGS);
    if (ctx->icmp_in == EMBED_NULL)
    {
        d_ip_unbound(work, IDEMIP_IP4_VERSION);
        return;
    }
    if (a->out == EMBED_NULL || a->out_cap < (embed_word)IDEMIP_ETH_FRAME_MIN)
    {
        // A reply with nowhere to be built is BUSY: a transmit buffer frees on a later tick, and the
        // same frame dispatched again then answers.
        d_no_buffer(work, IDEMIP_IP4_VERSION);
        return;
    }
    ctx->counted = EMBED_FALSE;
    d_ip_deliver(work, IDEMIP_IP4_VERSION);
    embed_u32 if_addr =
        d_netif_near(work, io->netif, d_icmp4_peer(ip4, total_len)) ? IDEMIP_NETIF_IO(ctx->netif)->addr : 0u;
    embed_u32 if_mask = (ctx->netif != EMBED_NULL) ? IDEMIP_NETIF_IO(ctx->netif)->netmask : 0u;

    IcmpInIo *ic = IDEMIP_ICMP_IN_IO(ctx->icmp_in);
    ic->recv_args.datagram = ip4;
    ic->recv_args.len = total_len;
    ic->recv_args.out = a->out;
    ic->recv_args.out_cap = a->out_cap;
#if IDEMIP_ENABLE_IP_OUTPUT
    // The send path has a row of IDEMIP_OUTPUT_BYTES for the header and the message together.
    if (ctx->output != EMBED_NULL && a->out_cap > IDEMIP_OUTPUT_BYTES - IDEMIP_IPV4_HDR_LEN)
    {
        ic->recv_args.out_cap = IDEMIP_OUTPUT_BYTES - IDEMIP_IPV4_HDR_LEN;
    }
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // RFC 1122 sec 3.2.2.6: "the return route MUST be reversed and used as a Source Route option for the Echo Reply
    // message." The option takes its octets from the largest message that fits.
    ic->recv_args.out_cap -= ip4_source_route.len(&io->return_route);
#endif
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    // The same section has Record Route and the Internet Timestamp in the reply. With the route, they take the 40
    // octets of an option area at most, and the test above has more room than that.
    if ((D_IF_AT(work, io->netif)->switches & D_IF_ECHO_OPTIONS) != 0u)
    {
        ic->recv_args.out_cap -= ip4_forward_options.reply_len(ip4);
    }
#endif
    ic->recv_args.if_addr = if_addr;
    ic->recv_args.if_mask = if_mask;
    ic->recv_args.link_bcast = idemip_eth_is_broadcast(idemip_eth_dst(a->frame));
    ic->recv_args.ignore_echo = (embed_bool)((D_IF_AT(work, io->netif)->switches & D_IF_IGNORE_ECHO) != 0u);
    IcmpIn.recv(ctx->icmp_in);
    // Not measured. icmp_in refuses a call outright for four things: no datagram, no output buffer,
    // an output buffer shorter than an Echo header, and a datagram sec 3.2.1 does not verify. This
    // path passes a datagram it has verified itself, and the buffer test above is the wider one - a
    // whole Ethernet frame against an eight-octet header. What icmp_in decides about the message
    // rather than the call is reported through its act field, which the arm below reads.
    if (ic->status != IDEMIP_OK) // GCOVR_EXCL_BR_LINE
    {
        // GCOVR_EXCL_START
        d_bump(work, IDEMIP_STAT_ICMP4_IN_ERRORS);
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        return;
        // GCOVR_EXCL_STOP
    }
    if (ic->cksum_ok)
    {
        d_icmp_type(work, IDEMIP_IP4_VERSION, ic->type, EMBED_FALSE);
    }
    // The unit's own decision. RFC 1122
    // sec 3.2.2: "If an ICMP message of unknown type is received, it MUST be silently discarded",
    // which icmp_in.h also raises for a message whose checksum does not hold, one shorter than its
    // type requires, and the types sec 3.2.2.7 and sec 3.2.2.8 leave unimplemented.
    // RFC 4293 icmpStatsInErrors: "The number of ICMP messages that the entity received but determined as
    // having ICMP-specific errors (bad ICMP checksums, bad length, etc.)." Those are the unit's two
    // flags. A discard with neither is the silent one, and is no error.
    if ((ic->act & IDEMIP_ICMP_IN_ACT_DISCARD) != 0u)
    {
        if (ic->bad_len)
        {
            d_bump(work, IDEMIP_STAT_ICMP4_IN_ERRORS);
            d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        }
        else if (!ic->cksum_ok)
        {
            d_bump(work, IDEMIP_STAT_ICMP4_IN_ERRORS);
            d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
        }
#if IDEMIP_ENABLE_ICMP_PROBE
        else if (d_icmp_probe(work, &(DispatchProbe){.msg = ip4 + idemip_ip4_hdr_len(ip4),
                                                     .src = ip4 + IDEMIP_IP4_OFF_SRC,
                                                     .dst = ip4 + IDEMIP_IP4_OFF_DST,
                                                     .len = io->payload_len,
                                                     .ip_version = IDEMIP_IP4_VERSION}))
        {
            return;
        }
#endif
        else if (d_irdp(work, ip4))
        {
            return;
        }
#if IDEMIP_ENABLE_IRDP_ROUTER || IDEMIP_ENABLE_IRDP_HOST
        // RFC 1256 sec 4.2 and sec 5.2 have more tests, which the node that takes the message does.
        else if ((ic->type == IDEMIP_IRDP_ADVERTISEMENT || ic->type == IDEMIP_IRDP_SOLICITATION) &&
                 (D_IF_AT(work, io->netif)->switches & D_IF_ROUTER_DISCOVERY) != 0u)
        {
            io->act |= IDEMIP_DISPATCH_ACT_USER | IDEMIP_DISPATCH_ACT_DELIVER;
            return;
        }
#endif
        else
        {
            // RFC 6633 sec 8: hosts "SHOULD log such drops as a security fault", and the row of the Source Quench type
            // has the count of them.
            d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        }
        return;
    }
    if ((ic->act & IDEMIP_ICMP_IN_ACT_REPLY) != 0u)
    {
        io->out_len = ic->out_len;
        io->act |= IDEMIP_DISPATCH_ACT_SEND;
        // The one ICMPv4 message this path builds itself, and so the one whose out counters are its
        // own rather than the caller's. RFC 4293 sec 5 icmpStatsOutMsgs is "The total number of ICMP
        // messages that the entity attempted to send", and the attempt is the message existing:
        // IcmpIn.recv is ERR with no transmit buffer to build in, which returned above, so a reply
        // counted here is a reply built.
        d_icmp_out(work, IDEMIP_IP4_VERSION, (embed_u8)IDEMIP_ICMP_ECHO_REPLY);
    }
    if ((ic->act & IDEMIP_ICMP_IN_ACT_USER) != 0u)
    {
        io->act |= IDEMIP_DISPATCH_ACT_USER;
    }
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP
    // Only the first fragment of a datagram has the TCP header. icmp_in has the quoted IP header inside the quote.
    const embed_u8 *const quoted = ip4 + idemip_ip4_hdr_len(ip4) + IDEMIP_ICMP_OFF_QUOTE;
    if ((ic->act & IDEMIP_ICMP_IN_ACT_TRANSPORT) != 0u && ic->proto == (embed_u8)IDEMIP_IP4_PROTO_TCP &&
        idemip_ip4_frag_units(quoted) == 0u)
    {
        // The Destination Address of a segment with a source route is a gateway. The connection has the last
        // destination.
        const embed_word hdr_len = idemip_ip4_hdr_len(quoted);
#if IDEMIP_ENABLE_IP4_SECURITY
        const Ip4SecurityLabel label = d_quote_label(work, quoted);
#endif
        const DispatchQuote quote = {.local_ip = quoted + IDEMIP_IP4_OFF_SRC,
                                     .remote_ip = ip4_source_route.destination(quoted),
                                     .seg = quoted + hdr_len,
                                     .len = ic->quote.len - hdr_len,
                                     .ip_version = 4u,
#if IDEMIP_ENABLE_IP4_SECURITY
                                     .label = label,
#endif
                                     .type = ic->type,
                                     .code = ic->code};
        d_tcp_icmp(work, &quote);
    }
#endif
#if IDEMIP_ENABLE_IP_OUTPUT
    d_path4(work, ip4);
    d_tcp_too_big(work);
#endif
    io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
}

// The Query fields, by RFC 9776 sec 7.1: "IGMPv1 Query: length = 8 octets AND Max Resp Code field is
// zero", "IGMPv2 Query: length = 8 octets AND Max Resp Code field is non-zero", and "IGMPv3 Query:
// length >= 12 octets". "Query messages that do not match any of the above conditions (e.g., a Query
// of length 10 octets) MUST be silently ignored", and so are the two sec 9.1 SHOULDs: "Hosts SHOULD
// ignore v2 or v3 Queries without the Router-Alert option", and "Hosts SHOULD ignore v1, v2 or v3
// General Queries sent to a multicast address other than 224.0.0.1". It returns whether the Query
// goes on. An IGMPv3 Query whose Number of Sources runs past the message drops as SHORT.
//
// RFC 9776 sec 4.1.12: "a system MUST accept and process any Query whose IP Destination Address field contains any of
// the addresses (unicast or multicast) assigned to the interface on which the Query arrives."
// RFC 9776 sec 4.1.10: "but MUST otherwise ignore those additional octets."
static embed_bool d_igmp_query(embed_u8 *work, const embed_u8 *ip4, const embed_u8 *msg, embed_u32 group)
{
    const DispatchIo *io = D_IO(work);
    IgmpQueryArgs *q = &IDEMIP_IGMP_IO(D_CTX(work)->igmp)->query_args;
    const embed_u8 max_resp = msg[IDEMIP_IGMP_OFF_MAX_RESP];
    q->v3 = (embed_bool)(io->payload_len >= IDEMIP_IGMP_V3_QUERY_LEN);
    q->v1 = (embed_bool)(!q->v3 && max_resp == 0u);
    q->general = (embed_bool)(group == 0u);
    if (io->payload_len != IDEMIP_IGMP_MSG_LEN && !q->v3)
    {
        return EMBED_FALSE;
    }
    const embed_u32 dst = idemip_ip4_dst(ip4);
    if ((!q->v1 && !idemip_ip4_router_alert(ip4)) ||
        (q->general && idemip_ip4_addr_is_mcast(dst) && dst != IDEMIP_IGMP_ALL_SYSTEMS))
    {
        return EMBED_FALSE;
    }
    q->max_resp_ms = (embed_u32)max_resp * IDEMIP_IGMP_MAX_RESP_UNIT_MS;
    q->qrv = 0u;
    q->nsrc = 0u;
    q->sources = EMBED_NULL;
    if (q->v3)
    {
        const embed_u16 nsrc = IgmpMsg.nsrc(msg);
        if ((embed_word)IDEMIP_IGMP_V3_QUERY_LEN + ((embed_word)nsrc * IDEMIP_IGMP_ADDR_LEN) > io->payload_len)
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
            return EMBED_FALSE;
        }
        q->max_resp_ms = IgmpMsg.max_resp_ms(msg);
        q->qrv = IgmpMsg.qrv(msg);
        q->nsrc = nsrc;
        q->sources = IgmpMsg.sources(msg);
    }
    q->group = group;
    return EMBED_TRUE;
}

// RFC 9776 and RFC 2236, over the group table. RFC 9776 sec 5: "Received IGMP messages of types other
// than Query are silently ignored, except as required for interoperation with earlier versions of
// IGMP", which is the RFC 2236 sec 3 suppression by a Version 1 or Version 2 Report.
//
// RFC 1812 sec 4.4: "A router SHOULD implement the host part of IGMP."
// RFC 1112 sec 7.2: "The IP module must also be extended to implement the IGMP protocol, specified in Appendix I."
// RFC 9776 sec 4.2.15: "a system MUST accept and process any v1 or v2 Report whose IP Destination Address field
// contains any of the addresses (unicast or multicast) assigned to the interface on which the Report arrives."
// RFC 9776 sec 4: "An implementation of IGMPv3 MUST also support the following three message types, for interoperation
// with previous versions of IGMP"
// RFC 9776 sec 4: "Unrecognized message types MUST be silently ignored."
// RFC 9776 sec 4.1.10: "IGMPv3 implementations MUST include those octets in the computation to verify the received IGMP
// Checksum"
// RFC 9776 sec 4.2.2: "When receiving packets, the checksum MUST be verified before processing a message."
// RFC 9776 sec 4.2.14: "Routers MUST accept a report with a source address of 0.0.0.0."
// RFC 4607 sec 7.3: "A router SHOULD verify that the source of a subscription request is a valid address for the
// interface on which it was received."
static void d_igmp(embed_u8 *work, const embed_u8 *ip4, const embed_u8 *msg)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;

    io->pcb_kind = IDEMIP_DISPATCH_PCB_GROUP;
    if (ctx->igmp == EMBED_NULL)
    {
        d_owe_protocol(work, IDEMIP_IP4_VERSION);
        d_ip_unbound(work, IDEMIP_IP4_VERSION);
        return;
    }
    d_ip_deliver(work, IDEMIP_IP4_VERSION);
    if (io->payload_len < IDEMIP_IGMP_MSG_LEN)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        return;
    }
    // RFC 2236 sec 2.3: "When receiving packets, the checksum MUST be verified before processing a
    // packet", and sec 6 repeats it for the Query and the Report. The sum covers the whole IGMP
    // message, no pseudo-header, so RFC 1071 sec 1's fold to zero is the whole test. Nothing else
    // on this path checks it: the IPv4 header checksum covers only the header.
    // RFC 2236 sec 2.5: "the IGMP checksum is always computed over the whole IP payload, not just
    // over the first 8 octets", and sec 2.3: "The checksum is the 16-bit one's complement of the
    // one's complement sum of the whole IGMP message (the entire IP payload)."
    if (!idemip_cksum_valid(msg, io->payload_len))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
        return;
    }
    // RFC 9776 sec 9.2: "Ignore the Report if you cannot identify the source address of the packet as belonging to a
    // network assigned to the interface on which the packet was received."
    // RFC 9776 sec 9.2: "Report messages with a source address of 0.0.0.0 SHOULD be accepted on any interface."
    const embed_u32 from = idemip_ip4_src(ip4);
    embed_bool near = (embed_bool)(from == 0u);
    if (ctx->netif != EMBED_NULL)
    {
        (void)d_netif_near(work, io->netif, from);
        const NetifIo *const nf = IDEMIP_NETIF_IO(ctx->netif);
        near = (embed_bool)(near || ((nf->addr ^ from) & nf->netmask) == 0u);
    }
    if (near)
    {
        d_querier(work, msg, io->payload_len, ip4 + IDEMIP_IP4_OFF_SRC, IDEMIP_IP4_VERSION);
    }
    IgmpIo *ig = IDEMIP_IGMP_IO(ctx->igmp);
    const embed_u8 type = msg[IDEMIP_IGMP_OFF_TYPE];
    // Explicit cast narrows the read to its width.
    const embed_u32 group = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_IGMP_OFF_GROUP,
                                                  .width = MMGR_ENDIAN_32);

    if (type == (embed_u8)IDEMIP_IGMP_TYPE_QUERY)
    {
        if (!d_igmp_query(work, ip4, msg, group))
        {
            return;
        }
        // The caller's random word, not the clock beside it. RFC 2236 sec 3 arms the Report timer
        // with "a different random value, using the highest clock granularity available on the
        // host, selected from the range (0, Max Response Time]", and the paragraph above it says
        // what for: a delay the members of a group draw independently is what lets the first Report
        // suppress the rest, so that the hosts do not all answer the same Query in the same instant.
        //
        // now_ms is not that word. It is monotonic, so a draw from it is a function of uptime and
        // never of chance. igmp_draw scales by the high half of the word, which in now_ms moves once
        // every 65.536 seconds.
        ig->query_args.rand = a->rand;
        ig->query_args.now_ms = a->now_ms;
        ig->query_args.netif = io->netif;
        Igmp.query_in(ctx->igmp);
    }
    else if (type == (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V1 || type == (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2)
    {
        // RFC 1112 Appendix I has a Report go to the group that it names, and RFC 9776 sec 4.2.15 takes that test away.
        ig->report_args.group = group;
        ig->report_args.netif = io->netif;
        Igmp.report_in(ctx->igmp);
    }
    else
    {
        // RFC 2236 sec 2.1: "Unrecognized message types should be silently ignored." The IP Protocol
        // field was 2, which this build supports, so RFC 4293 sec 5 ipSystemStatsInUnknownProtos names a different
        // event. Silent means no reason and no other counter.
        return;
    }
    io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
}

// The steps of a source route, which a router with the options of RFC 791 takes.
#define D_ROUTE_STEPS (IDEMIP_ENABLE_IP4_FORWARD_OPTIONS && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD)

#if D_ROUTE_STEPS || IDEMIP_RUNS_SIXRD_IF || IDEMIP_RUNS_DSLITE_IF
// The datagram in the borrow for it, where this node can write its header. Null for one that the borrow has no room
// for.
static embed_u8 *d_ip4_writable(embed_u8 *work, const embed_u8 *ip4, embed_word total_len, IdemIpDispatchDrop too_long)
{
    embed_u8 *const whole = D_WHOLE(work) + IDEMIP_ETH_HDR_LEN;
    if (total_len > IDEMIP_REASS_BYTES)
    {
        d_drop(work, too_long);
        d_bump(work, IDEMIP_STAT_IP4_IN_DISCARDS);
        return EMBED_NULL;
    }
    if (ip4 != whole)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole, .src = ip4, .bytes = total_len);
        d_whole(work);
    }
    return whole;
}
#endif

#if IDEMIP_RUNS_SIXRD_IF || IDEMIP_RUNS_DSLITE_IF

// A cell of the table below that is no codepoint alone: the packet goes no further, or no tunnel makes the pair.
#define D_ECN_DROPS 0x04u
#define D_ECN_ODD 0x08u

// Figure 4 of RFC 6040. The row is the field of the packet, and the column the one of the header in front of it. The
// codepoints are Not-ECT, ECT(1), ECT(0) and CE.
static const embed_u8 g_d_ecn[4][4] = {
    {IDEMIP_ECN_NOT_ECT, IDEMIP_ECN_NOT_ECT | D_ECN_ODD, IDEMIP_ECN_NOT_ECT | D_ECN_ODD, D_ECN_DROPS | D_ECN_ODD},
    {1u, 1u, 1u | D_ECN_ODD, IDEMIP_ECN_CE},
    {2u, 1u, 2u, IDEMIP_ECN_CE},
    {IDEMIP_ECN_CE, IDEMIP_ECN_CE | D_ECN_ODD, IDEMIP_ECN_CE, IDEMIP_ECN_CE}};

#endif

#if IDEMIP_RUNS_SIXRD_IF

// The ECN field of a packet, and where it is in the header.
#define D_ECN_OCTET 1u
#define D_ECN_SHIFT 4u

// The mark of congestion that a router of IPv4 made goes into the packet. The datagram that goes on, or null for one
// whose packet cannot have the mark. RFC 6040 updates RFC 3168, and it has one table for each mode of the other end.
//
// RFC 6040 sec 4.2: "To decapsulate the inner header at the tunnel egress, a compliant tunnel egress MUST set the
// outgoing ECN field to the codepoint at the intersection of the appropriate arriving inner header (row) and outer
// header (column) in Figure 4"
// RFC 6040 sec 4.2: "If the inner ECN field is Not-ECT, the decapsulator MUST NOT propagate any other ECN codepoint
// onwards."
// RFC 6040 sec 4.2: "If the inner ECN field is Not-ECT and the outer ECN field is CE, the decapsulator MUST drop the
// packet."
// RFC 6040 sec 4.2: "the decapsulator MUST forward the outgoing packet with the ECN field cleared to Not-ECT."
// RFC 6040 sec 4.2: "In all other cases where the inner supports ECN, the decapsulator MUST set the outgoing ECN field
// to the more severe marking of the outer and inner ECN fields"
// RFC 6040 sec 4.2: "In these cases, particularly the more dangerous ones, the decapsulator SHOULD log the event and
// MAY also raise an alarm." RFC 3168 sec 9.1.1: "An IP tunnel MUST modify the handling of the DS field octet at IP
// tunnel endpoints by implementing either the limited- functionality or the full-functionality option."
static const embed_u8 *d_sixrd_marked(embed_u8 *work, const embed_u8 *ip4, embed_word total_len)
{
    const embed_word hdr_len = idemip_ip4_hdr_len(ip4);
    const embed_u8 field = (embed_u8)(idemip_ip6_traffic_class(ip4 + hdr_len) & IDEMIP_ECN_MASK);
    const embed_u8 cell = g_d_ecn[field][idemip_ip4_tos(ip4) & IDEMIP_ECN_MASK];
    const embed_u8 next = (embed_u8)(cell & IDEMIP_ECN_MASK);
    IDEMIP_SIXRD_IF_IO(D_CTX(work)->sixrd)->odd_marks += ((cell & D_ECN_ODD) != 0u) ? 1u : 0u;
    if ((cell & D_ECN_DROPS) != 0u)
    {
        return EMBED_NULL;
    }
    if (next == field)
    {
        return ip4;
    }
    embed_u8 *const whole = d_ip4_writable(work, ip4, total_len, IDEMIP_DISPATCH_DROP_SIXRD);
    if (whole != EMBED_NULL)
    {
        embed_u8 *const octet = whole + hdr_len + D_ECN_OCTET;
        // Explicit casts narrow an octet with two bits of it changed.
        *octet = (embed_u8)((*octet & ~(IDEMIP_ECN_MASK << D_ECN_SHIFT)) | (embed_u8)(next << D_ECN_SHIFT));
    }
    return whole;
}

// A datagram of protocol 41. False where it is not one of the tunnel, and a raw binding can have it. The packet in it
// goes on as one that the row of the tunnel took.
//
// RFC 4213 sec 3.6: "Packets for which the IPv4 source address does not match MUST be discarded and an ICMP message
// SHOULD NOT be generated"
// RFC 4213 sec 3.6: "When reconstructing the IPv6 packet, the length MUST be determined from the IPv6 payload length
// since the IPv4 packet might be padded"
// RFC 4213 sec 3.6: "The decapsulator MUST be capable of having, on the tunnel interfaces, an IPv6 MRU of at least the
// maximum of 1500 bytes and the largest (IPv6) interface MTU on the decapsulator."
// RFC 4213 sec 5: "such packets MUST be discarded, and an ICMP error message SHOULD NOT be generated"
static embed_bool d_sixrd(embed_u8 *work, const embed_u8 *ip4, embed_word total_len)
{
    DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_CTX(work)->sixrd;
    const embed_word hdr_len = idemip_ip4_hdr_len(ip4);
    // A datagram that is itself in a tunnel has no second one in it.
    if (unit == EMBED_NULL || D_CTX(work)->inner != EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    SixrdIfIo *const tunnel = IDEMIP_SIXRD_IF_IO(unit);
    tunnel->take_args = (SixrdIfTakeArgs){
        .packet = ip4 + hdr_len, .len = total_len - hdr_len, .from = idemip_ip4_src(ip4), .to = idemip_ip4_dst(ip4)};
    SixrdIf.take(unit);
    if (tunnel->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    d_ip_deliver(work, IDEMIP_IP4_VERSION);
    io->netif = tunnel->index;
    d_if_bump(work, io->netif, IDEMIP_STAT_IF_IN_OCTETS, (embed_u32)total_len);
    const embed_u8 *const outer =
        (tunnel->verdict == IDEMIP_SIXRD_OK) ? d_sixrd_marked(work, ip4, total_len) : EMBED_NULL;
    if (outer == EMBED_NULL)
    {
        d_if_drop(work, IDEMIP_DISPATCH_DROP_SIXRD, IDEMIP_STAT_IF_IN_DISCARDS);
        return EMBED_TRUE;
    }
    d_if_bump(work, io->netif, IDEMIP_STAT_IF_IN_UCAST_PKTS, 1u);
    // A packet that is put together from its fragments gets the type of its version.
    io->type = (embed_u16)IDEMIP_ETHERTYPE_IPV6;
    io->ip_off += hdr_len;
    // d_frame reads it when the step of IPv4 ended, so the stack has one of the two at a time.
    D_CTX(work)->inner = outer + hdr_len;
    D_CTX(work)->inner_len = total_len - hdr_len;
    return EMBED_TRUE;
}

#endif // IDEMIP_RUNS_SIXRD_IF

// RFC 1122 sec 3.1 (5), "passes the encapsulated message to the appropriate transport-layer protocol
// module".
//
// RFC 1122 sec 3.1: "The Internet layer of host software MUST implement both IP and ICMP."
static void d_ip4_proto(embed_u8 *work, const embed_u8 *ip4, embed_word hdr_len, embed_word total_len)
{
    DispatchIo *io = D_IO(work);
    const embed_u8 *local_ip = ip4 + IDEMIP_IP4_OFF_DST;
    const embed_u8 *remote_ip = ip4 + IDEMIP_IP4_OFF_SRC;

    io->proto = idemip_ip4_proto(ip4);
    io->payload_off = io->ip_off + hdr_len;
    io->payload_len = total_len - hdr_len;

    switch (io->proto)
    {
    case IDEMIP_IP4_PROTO_ICMP:
        d_icmp4(work, ip4, total_len);
        return;
    case IDEMIP_IGMP_IP_PROTO:
        d_igmp(work, ip4, ip4 + hdr_len);
        return;
#if IDEMIP_ENABLE_UDP
    case IDEMIP_IP4_PROTO_UDP:
        d_udp(work, local_ip, remote_ip, IDEMIP_IP4_VERSION, EMBED_FALSE);
        return;
    case IDEMIP_UDPLITE_PROTO:
        d_udp(work, local_ip, remote_ip, IDEMIP_IP4_VERSION, EMBED_TRUE);
        return;
#endif
#if IDEMIP_ENABLE_TCP
    case IDEMIP_IP4_PROTO_TCP:
        d_tcp(work, local_ip, remote_ip, IDEMIP_IP4_VERSION, idemip_ip4_tos(ip4));
        return;
#endif
#if IDEMIP_RUNS_SIXRD_IF
    case IDEMIP_SIXRD_PROTO:
        if (d_sixrd(work, ip4, total_len))
        {
            return;
        }
        break;
#endif
    default:
        break;
    }
    d_raw(work, local_ip, remote_ip, IDEMIP_IP4_VERSION);
}

// RFC 1122 sec 3.1 (4), "reassembles the datagram if necessary". A held fragment stays in the buffer
// the engine wrote it to, so its descriptor is pinned before the reassembler is handed it. True where this one
// completed the datagram, which is then the frame of the result.
//
// RFC 1122 sec 3.3.2: "The IP layer MUST implement reassembly of IP datagrams."
// RFC 1812 sec 4.2.2.8: "a router MUST support reassembly of datagrams that it delivers to itself."
// RFC 4213 sec 3.6: "The decapsulator MUST be capable of reassembling an IPv4 packet that is (after the reassembly) the
// maximum of 1500 bytes and the largest (IPv4) interface MTU on the decapsulator."
// RFC 4213 sec 3.6: "An implementation MAY have a configuration knob that can be used to set a larger value of the
// tunnel reassembly buffers than the above number, but it MUST NOT be set below the above number."
// RFC 4213 sec 3.2.1: "This memo also includes requirements (see Section 3.6) for the amount of IPv4 reassembly and
// IPv6 MRU that MUST be supported by all the decapsulators."
static embed_bool d_ip4_frag(embed_u8 *work, const embed_u8 *ip4, embed_word total_len)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;

    d_bump(work, IDEMIP_STAT_IP4_REASM_REQDS);
    if (ctx->ip4_reass == EMBED_NULL)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND);
        d_bump(work, IDEMIP_STAT_IP4_REASM_FAILS);
        return EMBED_FALSE;
    }
    if (!d_pin(work, a->netif, a->desc))
    {
        // Retention is a pin on a descriptor, and a frame in none cannot be held past this call.
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_DESC);
        d_bump(work, IDEMIP_STAT_IP4_REASM_FAILS);
        return EMBED_FALSE;
    }
    Ip4ReassIo *re = IDEMIP_IP4_REASS_IO(ctx->ip4_reass);
    re->now_ms = a->now_ms;
    re->hold_args.hdr = ip4;
    re->hold_args.desc = IDEMIP_DISPATCH_DESC_HANDLE(a->netif, a->desc);
    re->hold_args.len = (embed_u16)total_len;
#if IDEMIP_ENABLE_IP4_SECURITY
    re->hold_args.label = io->label;
#endif
    re->hold_args.whole = D_WHOLE(work) + IDEMIP_ETH_HDR_LEN;
    re->hold_args.whole_cap = (embed_u16)IDEMIP_REASS_BYTES;
    Ip4Reass.hold(ctx->ip4_reass);
    if (re->status != IDEMIP_OK)
    {
        // RFC 4293 sec 5 ipSystemStatsReasmFails, "The number of failures detected by the IP re-assembly algorithm
        // (for whatever reason: timed out, errors, etc.)", which a refusal is. Not ipSystemStatsInDiscards:
        // "this counter does not include any datagrams discarded while awaiting re-assembly".
        d_unpin(work, a->netif, a->desc);
        d_drop(work, IDEMIP_DISPATCH_DROP_REASS);
        d_bump(work, IDEMIP_STAT_IP4_REASM_FAILS);
        return EMBED_FALSE;
    }
    io->act |= IDEMIP_DISPATCH_ACT_PINNED;
    io->datagram = re->index;
    if (!re->complete)
    {
        return EMBED_FALSE;
    }
    d_bump(work, IDEMIP_STAT_IP4_REASM_OKS);
    d_whole(work);
    return EMBED_TRUE;
}

// RFC 1122 sec 3.2.1.3: "A host MUST silently discard an incoming datagram containing an IP source
// address that is invalid by the rules of this section. This validation could be done in either the
// IP layer or by each protocol in the transport layer." Case (c) "{ -1, -1 } Limited broadcast. It
// MUST NOT be used as a source address", cases (d), (e) and (f) say the same of every directed
// broadcast, case (g) "{ 127, <any> } ... MUST NOT appear outside a host", and the section's sending
// rule bars the rest: "the IP source address MUST be one of its own IP addresses (but not a
// broadcast or multicast address)."
//
// Cases (a) and (b) keep { 0, 0 } and { 0, <Host-number> } valid as a source, "as part of an
// initialization procedure by which the host learns its own IP address", which is what a DHCP
// client's first datagram carries. A directed broadcast is only recognizable against the receiving
// interface's own mask, so an interface with no address bars nothing but the forms above.
//
// RFC 1812 sec 4.2.2.11: "Incoming datagrams with a source address of { 0, 0 } which are received for local delivery
// (see Section [5.2.3]), MUST be accepted if the router implements the associated protocol"
// RFC 1812 sec 4.2.2.11: "if a router knows how to deal with a given datagram having a { 0, 0 } source address, the
// router MUST accept it."
static embed_bool d_ip4_src_invalid(embed_u8 *work, embed_u32 src)
{
    DispatchCtx *ctx = D_CTX(work);
    const DispatchIo *io = D_IO(work);
    IdemIpIp4AddrType type = idemip_ip4_addr_type(src);
    if (type == IDEMIP_IP4_TYPE_BROADCAST || type == IDEMIP_IP4_TYPE_MULTICAST)
    {
        return EMBED_TRUE;
    }
    embed_bool have = d_netif_near(work, io->netif, src);
    if (type == IDEMIP_IP4_TYPE_LOOPBACK)
    {
        // Case (g) bars 127/8 from the wire and leaves it to the interface no wire reaches. The
        // no-interface reading is not measured: a datagram reaches the source test only after the
        // destination test, which refuses one this interface could not be loaded for.
        embed_u16 flags = have ? IDEMIP_NETIF_IO(ctx->netif)->flags : 0u; // GCOVR_EXCL_BR_LINE
        return ((flags & (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK) != 0u) ? EMBED_FALSE : EMBED_TRUE;
    }
    if (!have || ctx->ip4_addr == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_u32 mask = IDEMIP_NETIF_IO(ctx->netif)->netmask;
    if (mask == 0u)
    {
        return EMBED_FALSE;
    }
    Ip4AddrIo *ia = IDEMIP_IP4_ADDR_IO(ctx->ip4_addr);
    ia->match_args.addr = src;
    ia->match_args.net = IDEMIP_NETIF_IO(ctx->netif)->addr;
    ia->match_args.netmask = mask;
    Ip4Addr.match(ctx->ip4_addr);
    // The reported status is not measured: Ip4Addr.match reports ERR only for a borrow no clear has
    // marked, which Dispatch.bind would not have taken. The flag is what the call decides.
    return (ia->status == IDEMIP_OK && ia->is_broadcast) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
}

#if D_ROUTE_STEPS
// Whether each host that is left in a source route is this one. A route can name two interfaces of one router, one
// behind the other. The datagram is then for this node, and its return route goes in the result.
static embed_bool d_ip4_route_ends(embed_u8 *work, const embed_u8 *ip4)
{
    embed_u8 hdr[IDEMIP_IP4_HDR_MAX];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdr, .src = ip4, .bytes = idemip_ip4_hdr_len(ip4));
    if (ip4_forward_options.here(hdr, D_CTX(work)->netif).found)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    embed_u8 problem = 0u;
    const Ip4RouteReadArgs args = {.hdr = hdr, .return_route = &D_IO(work)->return_route, .problem = &problem};
    (void)ip4_source_route.read(&args);
#endif
    return EMBED_TRUE;
}
#endif

// A datagram for this node, as the protocol gets it. A router puts its time in the Timestamp option, and the unit of
// forward.h has the rule for that. Null for one that goes no further.
//
// RFC 1812 sec 4.2.2.1: "If the router itself receives a datagram containing a Timestamp Option, the router MUST insert
// the current time into the Timestamp Option (if there is space in the option to do so) before passing the option to
// the transport layer or to ICMP for processing."
static const embed_u8 *d_ip4_stamped(embed_u8 *work, const embed_u8 *ip4, embed_word total_len)
{
#if D_ROUTE_STEPS
    const DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_CTX(work)->forward;
    const embed_word hdr_len = idemip_ip4_hdr_len(ip4);
    if (unit == EMBED_NULL || hdr_len == IDEMIP_IPV4_HDR_LEN)
    {
        return ip4;
    }
    ForwardIo *const fw = IDEMIP_FORWARD_IO(unit);
    fw->input_args = (ForwardInputArgs){.datagram = ip4,
                                        .link_dst = idemip_eth_dst(io->input_args.frame),
                                        .now_ms = io->input_args.now_ms,
                                        .netif = io->netif};
    Forward.arrived(unit);
    if (fw->status != IDEMIP_OK)
    {
        if (fw->owed)
        {
            d_owe(work, fw->owed_type, fw->owed_code, fw->owed_word);
        }
        d_drop(work, IDEMIP_DISPATCH_DROP_IP4_OPTION);
        d_bump(work, fw->owed ? IDEMIP_STAT_IP4_IN_HDR_ERRORS : IDEMIP_STAT_IP4_IN_DISCARDS);
        return EMBED_NULL;
    }
    if (fw->arrived == EMBED_NULL)
    {
        return ip4;
    }
    embed_u8 *const whole = d_ip4_writable(work, ip4, total_len, IDEMIP_DISPATCH_DROP_IP4_OPTION);
    if (whole != EMBED_NULL)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = whole, .src = fw->arrived, .bytes = hdr_len);
        D_CTX(work)->stamped = EMBED_TRUE;
    }
    return whole;
#else
    (void)work;
    (void)total_len;
    return ip4;
#endif
}

// The datagram with its last address as the destination, for one whose source route took its last steps here. The steps
// write the header, so the datagram goes into the borrow for it. Null for one that the borrow has no room for.
static const embed_u8 *d_ip4_at_end(embed_u8 *work, const embed_u8 *ip4, embed_word total_len)
{
#if D_ROUTE_STEPS && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    if (!ip4_forward_options.next(ip4).found)
    {
        return ip4;
    }
    embed_u8 *const whole = d_ip4_writable(work, ip4, total_len, IDEMIP_DISPATCH_DROP_SOURCE_ROUTE);
    if (whole != EMBED_NULL)
    {
        (void)ip4_forward_options.here(whole, D_CTX(work)->netif);
    }
    return whole;
#else
    (void)work;
    (void)total_len;
    return ip4;
#endif
}

#if IDEMIP_ENABLE_IP4_SECURITY
// RFC 1108 sec 2.7.2, over a datagram for this host or for another one. It returns whether the datagram goes on.
//
// RFC 1812 sec 4.2.2.1: "Routers SHOULD IMPLEMENT the revised security option described in [INTERNET:5]."
// RFC 1812 sec 5.3.13.2: "Routers SHOULD IMPLEMENT the revised security option described in [INTERNET:5]."
// RFC 1108 sec 2.7: "If the local security policy permits receipt of datagrams without the option, each such datagram
// is presumed to be implicitly labelled based on the port via which the datagram is received." RFC 1108 sec 2.7.2: "if
// PORT-BSO-REQUIRED-RECEIVE = TRUE for this port, then any received datagram must contain a Basic Security Option and a
// missing BSO results in an ICMP error response as specified in Section 2.8.1." RFC 1108 sec 2.8: "if the error is
// triggered by receipt of an ICMP, the ICMP is discarded and no response is permitted" RFC 1108 sec 2.8.1: "The Pointer
// field of the ICMP should be set to the value '130' to indicate the type of option missing." RFC 1108 sec 2.8.2: "an
// ICMP Destination Unreachable Communication Administratively Prohibited (Type = 3, Code = 9 for net or Code = 10 for
// host) message is transmitted in response."
static embed_bool d_ip4_security(embed_u8 *work, const embed_u8 *ip4, embed_bool forwarded)
{
    const Ip4SecurityPort *const port = d_security_port(work);
    if (port == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    embed_u8 problem = 0u;
    const Ip4SecurityReadArgs args = {.hdr = ip4, .port = port, .label = &D_IO(work)->label, .problem = &problem};
    const IdemIpIp4SecurityKind kind = ip4_security.read(&args);
    if (kind == IDEMIP_IP4_SECURITY_OK)
    {
        return EMBED_TRUE;
    }
    d_drop(work, IDEMIP_DISPATCH_DROP_SECURITY);
    d_bump(work, (kind == IDEMIP_IP4_SECURITY_RANGE) ? IDEMIP_STAT_IP4_IN_DISCARDS : IDEMIP_STAT_IP4_IN_HDR_ERRORS);
    if (idemip_ip4_proto(ip4) == IDEMIP_IP4_PROTO_ICMP)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_ICMP_ERRORS
    D_CTX(work)->owed_label = EMBED_TRUE;
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    D_CTX(work)->forwarded = forwarded;
#endif
#endif
    (void)forwarded;
    if (kind == IDEMIP_IP4_SECURITY_RANGE)
    {
        d_owe(work, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP_DU_HOST_PROHIBITED, 0u);
        return EMBED_FALSE;
    }
    const embed_bool missing = (embed_bool)(kind == IDEMIP_IP4_SECURITY_MISSING);
    d_owe(work, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM,
          missing ? (embed_u8)IDEMIP_ICMP_PP_MISSING_OPTION : (embed_u8)IDEMIP_ICMP_PP_POINTER,
          (embed_u32)(missing ? IDEMIP_IP4_OPT_SEC : problem) << IDEMIP_ICMP_POINTER_SHIFT);
    return EMBED_FALSE;
}
#endif

// RFC 1122 sec 3.2.1.8 (c), over a datagram that came to an address of this host. A route that ended here gives the
// return route of each reply. One that did not is for another host. It goes on where the interface has the switch of
// RFC 1122 sec 3.3.5, and it is dropped where the switch is off. It returns whether the datagram goes on here.
//
// RFC 1122 sec 3.2.1.8: "The IP and transport layer MUST each interpret those IP options that they understand and
// silently ignore the others."
// RFC 1122 sec 3.2.1.8: "This option is obsolete; it SHOULD NOT be sent, and it MUST be silently ignored if received."
// RFC 1122 sec 3.2.1.8: "A host MUST support originating a source route and MUST be able to act as the final
// destination of a source route."
// RFC 1122 sec 3.2.1.8: "the option as received (the recorded route) MUST be passed up to the transport layer (or to
// ICMP message processing)"
// RFC 1122 sec 3.3.5: "in performing this gateway-like function, the host MUST obey all the relevant rules for a
// gateway forwarding source-routed datagrams"
// RFC 1122 sec 3.3.5: "A host that supports non-local source-routing MUST have a configurable switch to disable
// forwarding, and this switch MUST default to disabled."
// RFC 1122 sec 3.3.5: "If a host receives a datagram with an incomplete source route but does not forward it for some
// reason, the host SHOULD return an ICMP Destination Unreachable (code 5, Source Route Failed) message"
// RFC 1812 sec 4.2.2.1: "the IP layer MUST interpret IP options that it understands and preserve the rest unchanged for
// use by higher layer protocols."
// RFC 1812 sec 4.2.2.1: "This option MUST be ignored in datagrams received by the router."
// RFC 1812 sec 4.2.2.1: "A router MUST be able to act as the final destination of a source route."
// RFC 1812 sec 4.2.2.1: "The option as received (the recorded route) MUST be passed up to the transport layer (or to
// ICMP message processing)."
// RFC 4607 sec 7.4: "An SSM router SHOULD by default disallow source routing to an SSM destination address."
static embed_bool d_ip4_source_route(embed_u8 *work, const embed_u8 *ip4)
{
    Ip4SourceRoute return_route;
    embed_u8 problem = 0u;
    const Ip4RouteReadArgs args = {.hdr = ip4, .return_route = &return_route, .problem = &problem};
    const IdemIpIp4RouteKind kind = ip4_source_route.read(&args);
    if (kind == IDEMIP_IP4_ROUTE_NONE)
    {
        return EMBED_TRUE;
    }
#if D_ROUTE_STEPS
    // RFC 1812 sec 5.3.4 forwards no datagram that came by broadcast, so one to a group takes no step.
    if (kind == IDEMIP_IP4_ROUTE_INCOMPLETE &&
        (D_IF_AT(work, D_IO(work)->netif)->switches & D_IF_SOURCE_ROUTING) != 0u && !D_CTX(work)->to_group &&
        D_CTX(work)->forward != EMBED_NULL)
    {
        if (!d_ip4_route_ends(work, ip4))
        {
            d_forward(work, ip4, EMBED_TRUE);
            return EMBED_FALSE;
        }
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
        return EMBED_TRUE;
#endif
    }
#endif
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    if (kind == IDEMIP_IP4_ROUTE_COMPLETE)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &D_IO(work)->return_route, .src = &return_route,
                   .bytes = EMBED_SIZEOF(D_IO(work)->return_route));
        return EMBED_TRUE;
    }
    if (kind == IDEMIP_IP4_ROUTE_BAD)
    {
        // RFC 1122 sec 3.2.2.5: "A host SHOULD generate Parameter Problem messages."
        d_owe(work, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP_PP_POINTER,
              (embed_u32)problem << IDEMIP_ICMP_POINTER_SHIFT);
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_IP4_IN_HDR_ERRORS);
        return EMBED_FALSE;
    }
    // RFC 1122 sec 3.3.5 has the message for a route that this host does not go on with. RFC 6274 sec 3.13.2.3 has none
    // for a build that drops each source route.
    d_owe(work, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP_DU_SRC_ROUTE_FAILED, 0u);
#else
    (void)problem;
#endif
    d_drop(work, IDEMIP_DISPATCH_DROP_SOURCE_ROUTE);
    d_bump(work, IDEMIP_STAT_IP4_IN_DISCARDS);
    return EMBED_FALSE;
}

// RFC 4293 sec 5 ipSystemStatsInTruncatedPkts: "discarded because the datagram frame didn't carry enough data." The
// frame has no room for the header, or for the datagram that a good header describes. A header with a bad checksum
// describes nothing, so it is a header error. @p avail is the octets that the frame has for the datagram.
//
// RFC 1812 sec 5.2.2: "the router SHOULD verify that the packet length reported by the Link Layer is at least as large
// as the IP total length recorded in the packet's IP header."
static embed_bool d_ip4_truncated(const embed_u8 *ip4, embed_word avail)
{
    if (avail < IDEMIP_IPV4_HDR_LEN)
    {
        return EMBED_TRUE;
    }
    if (idemip_ip4_version(ip4) != IDEMIP_IP4_VERSION || !idemip_ip4_ihl_ok(ip4))
    {
        return EMBED_FALSE;
    }
    if (idemip_ip4_hdr_len(ip4) > avail)
    {
        return EMBED_TRUE;
    }
    return (embed_bool)(idemip_ip4_cksum_ok(ip4) && (embed_word)idemip_ip4_total_len(ip4) > avail);
}

// RFC 1812 sec 5.2.2: "If it appears that the packet has been truncated, the packet MUST be discarded, the error SHOULD
// be logged, and the router SHOULD respond with an ICMP Parameter Problem message whose pointer points at the IP total
// length field." The header is whole, so its checksum shows that the sender is the one that it names.
static void d_owe_cut(embed_u8 *work, const embed_u8 *ip4, embed_word avail)
{
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    DispatchCtx *const ctx = D_CTX(work);
    if (ctx->forward == EMBED_NULL || avail < IDEMIP_IPV4_HDR_LEN || avail < idemip_ip4_hdr_len(ip4))
    {
        return;
    }
#if IDEMIP_ENABLE_ICMP_ERRORS
    ctx->forwarded = EMBED_TRUE;
#endif
    d_owe(work, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP_PP_POINTER, D_CUT_WORD);
#else
    (void)work;
    (void)ip4;
    (void)avail;
#endif
}

// Whether a datagram is one of a multicast group that this router can send to another link.
//
// RFC 9776 sec 9.1: "Routers SHOULD NOT forward Queries." A Report is for its own link too.
static embed_bool d_ip4_group_goes(embed_u8 *work, const embed_u8 *ip4)
{
#if IDEMIP_RUNS_QUERIER
    embed_u8 *const unit = D_CTX(work)->forward;
    if (unit == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    if (IDEMIP_FORWARD_IO(unit)->bind_args.querier == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(idemip_ip4_addr_is_mcast(idemip_ip4_dst(ip4)) && idemip_ip4_proto(ip4) != IDEMIP_IGMP_IP_PROTO);
#else
    (void)work;
    (void)ip4;
    return EMBED_FALSE;
#endif
}

// RFC 1122 sec 3.1, steps (1), (2), (4) and (5) over one IPv4 datagram. RFC 792: "If the gateway or host processing a
// datagram finds a problem with the header parameters such that it cannot complete processing the datagram it must
// discard the datagram."
//
// RFC 1122 sec 2.4: "The packet receive interface between the IP layer and the link layer MUST include a flag to
// indicate whether the incoming packet was addressed to a link-layer broadcast address."
// RFC 1122 sec 3.2.1.7: "A host MUST NOT discard a datagram just because it was received with TTL less than 2."
// RFC 1812 sec 4.2.1: "Routers MUST implement the IP protocol, as defined by [INTERNET:1]."
// RFC 1812 sec 4.2.2.5: "a router MUST verify the IP checksum of any packet that is received, and MUST discard messages
// containing invalid checksums."
// RFC 1812 sec 4.2.2.5: "The router MUST NOT provide a means to disable this checksum verification."
// RFC 1812 sec 4.2.2.9: "a router MUST NOT check the TTL of a packet except when forwarding it."
// RFC 1812 sec 4.2.2.9: "A router MUST NOT discard a datagram just because it was received with TTL equal to zero or
// one; if it is to the router and otherwise valid, the router MUST attempt to receive it."
// RFC 1812 sec 5.2.2: "it MUST be silently discarded, and the error SHOULD be logged."
// RFC 1812 sec 5.2.2: "it still MUST discard the packet and still SHOULD log the error."
// RFC 1812 sec 5.2.4.1: "A router MUST use the IP Destination Address, not the Ultimate Destination Address (the last
// address in the source route option), when determining how to handle a packet."
// RFC 1812 sec 5.2.6: "A router MUST NOT reassemble any datagram before forwarding it."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInReceives MUST be counted here."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInMcastPkts MUST be counted here."
static void d_ip4(embed_u8 *work, const embed_u8 *ip4, embed_word avail)
{
    DispatchIo *io = D_IO(work);
    const embed_bool good = (embed_bool)(idemip_ip4_verify(ip4, avail) == IDEMIP_OK);
    // Explicit cast narrows the count, which the frame length holds below 2^32. RFC 894 pads a short frame, so only a
    // good header gives the octets of the datagram.
    const embed_u32 octets = good ? (embed_u32)idemip_ip4_total_len(ip4) : (embed_u32)avail;
    io->ip_version = IDEMIP_IP4_VERSION;
    d_bump(work, IDEMIP_STAT_IP4_IN_RECEIVES);
    d_add(work, IDEMIP_STAT_IP4_IN_OCTETS, octets);

    // (1) verifies that the datagram is correctly formatted
    if (d_ip4_truncated(ip4, avail))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_IP4_IN_TRUNCATED_PKTS);
        d_owe_cut(work, ip4, avail);
        return;
    }
    if (!good)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_IP4_IN_HDR_ERRORS);
        return;
    }
    // RFC 894 pads a short data field, and "This padding is not part of the IP packet and is not
    // included in the total length field", so the length comes from the header and never the frame.
    embed_word total_len = (embed_word)idemip_ip4_total_len(ip4);
    embed_word hdr_len = idemip_ip4_hdr_len(ip4);

    // RFC 4293 sec 5 ipSystemStatsInMcastPkts, "The number of IP multicast datagrams received", for a group that this
    // host did not join also.
    if (idemip_ip4_addr_is_mcast(idemip_ip4_dst(ip4)))
    {
        d_bump(work, IDEMIP_STAT_IP4_IN_MCAST_PKTS);
        d_add(work, IDEMIP_STAT_IP4_IN_MCAST_OCTETS, octets);
    }
    // sec 3.2.1.3's source-address rule, taken in the IP layer so every transport above it is covered
    // once.
    if (d_ip4_src_invalid(work, idemip_ip4_src(ip4)))
    {
        // RFC 4293 sec 5 ipSystemStatsInAddrErrors is about the destination field, which is good in the usual case. So
        // the discard is one of the "other format errors" of ipSystemStatsInHdrErrors.
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_SOURCE);
        d_bump(work, IDEMIP_STAT_IP4_IN_HDR_ERRORS);
        return;
    }

    // (2) verifies that it is destined to the local host
    DispatchDest dest = d_ip4_dest(work, ip4);
    // A group that is no multicast address is one of the two broadcast forms of sec 3.2.1.3.
    if (dest == D_DEST_GROUP && !idemip_ip4_addr_is_mcast(idemip_ip4_dst(ip4)))
    {
        d_bump(work, IDEMIP_STAT_IP4_IN_BCAST_PKTS);
    }
    const embed_bool group = d_ip4_group_goes(work, ip4);
#if IDEMIP_ENABLE_IP4_SECURITY
    // A datagram of a group can go on where this node is no member of it, so its label counts as well.
    if ((dest != D_DEST_DROP || group) && !d_ip4_security(work, ip4, (embed_bool)(dest == D_DEST_FORWARD)))
    {
        return;
    }
#endif
    if (dest == D_DEST_FORWARD)
    {
        d_forward(work, ip4, EMBED_FALSE);
        return;
    }
    if (group && d_forward_group(work, ip4) && dest == D_DEST_DROP)
    {
        return; // it went on, and this node is no member of the group
    }
    if (dest == D_DEST_DROP)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_ADDRESS);
        d_bump(work, IDEMIP_STAT_IP4_IN_ADDR_ERRORS);
        return;
    }
    // sec 3.3.6: "A host SHOULD silently discard a datagram that is received via a link-layer broadcast (see
    // Section 2.4) but does not specify an IP multicast or broadcast destination address."
    if (dest == D_DEST_LOCAL && idemip_eth_is_broadcast(idemip_eth_dst(io->input_args.frame)))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_ADDRESS);
        d_bump(work, IDEMIP_STAT_IP4_IN_DISCARDS);
        return;
    }
    D_CTX(work)->to_group = (dest == D_DEST_GROUP) ? EMBED_TRUE : EMBED_FALSE;

    // sec 3.2.1.8 (c): "the processing of IP options (including a source route) must precede reassembly", so each
    // fragment comes through here.
    if (!d_ip4_source_route(work, ip4))
    {
        return;
    }

    // (4) reassembles the datagram if necessary
    if (idemip_ip4_is_fragment(ip4))
    {
        if (d_ip4_frag(work, ip4, total_len))
        {
            const embed_u8 *const whole = io->frame + io->ip_off;
            (void)d_ip4_at_end(work, whole, idemip_ip4_total_len(whole));
            if (d_ip4_stamped(work, whole, idemip_ip4_total_len(whole)) != EMBED_NULL)
            {
                d_ip4_proto(work, whole, idemip_ip4_hdr_len(whole), idemip_ip4_total_len(whole));
            }
        }
        return;
    }

    // (5) passes the encapsulated message to the appropriate transport-layer protocol module
    const embed_u8 *ours = d_ip4_at_end(work, ip4, total_len);
    ours = (ours != EMBED_NULL) ? d_ip4_stamped(work, ours, total_len) : EMBED_NULL;
    if (ours != EMBED_NULL)
    {
        d_ip4_proto(work, ours, hdr_len, total_len);
    }
}

static const embed_u8 g_d_broadcast[IDEMIP_MAC_LEN] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};

// RFC 826 "Packet Reception", over the addresses that this interface has. A REQUEST for one owes a REPLY,
// which is built into the caller's transmit buffer.
//
// RFC 791 sec 2.3: "Care must be taken in mapping internet addresses to local net addresses"
// RFC 5227 sec 2.5: "the host MUST answer ARP Requests in the usual way required by the ARP specification [RFC826]."
// RFC 5227 sec 2.6: "broadcast ARP Replies SHOULD NOT be used universally."
// RFC 3927 sec 2.7: "a router or other host MUST NOT indiscriminately answer all ARP Requests for addresses in the
// 169.254/16 prefix."
// RFC 1042 sec 0: "Each host's implementation must know its own Internet address and respond to Address Resolution
// requests appropriately."
static void d_arp(embed_u8 *work, const embed_u8 *packet, embed_word avail)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;

    io->pcb_kind = IDEMIP_DISPATCH_PCB_ARP;
    if (ctx->arp == EMBED_NULL)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND);
        return;
    }
    if (avail < IDEMIP_ARP_LEN)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        return;
    }
    if (!d_netif_get(work, io->netif))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND);
        return;
    }
    const embed_u8 *local_ha = IDEMIP_NETIF_IO(ctx->netif)->hwaddr;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    // RFC 5227 sec 2.4: the host looks at each ARP packet for a conflict. One that takes an address from this interface
    // takes it before the reply below.
    embed_u8 *const unit = D_IF_AT(work, io->netif)->ip4_config;
    if (unit != EMBED_NULL)
    {
        IDEMIP_IP4_CONFIG_IO(unit)->arp_args =
            (Ip4ConfigArpArgs){.packet = packet, .now_ms = a->now_ms, .rand = a->rand};
        Ip4Config.arp_in(unit);
        (void)d_netif_get(work, io->netif);
    }
#endif
    embed_u32 local_pa = IDEMIP_NETIF_IO(ctx->netif)->addr;
    // RFC 826 asks if this host is the target, and an interface can have more than one address. An address of another
    // interface is no target here.
    IDEMIP_NETIF_IO(ctx->netif)->route_args.dst = idemip_arp_tpa(packet);
    Netif.find4(ctx->netif);
    if (IDEMIP_NETIF_IO(ctx->netif)->status == IDEMIP_OK && IDEMIP_NETIF_IO(ctx->netif)->index == io->netif)
    {
        local_pa = idemip_arp_tpa(packet);
    }

    ArpTableIo *ar = IDEMIP_ARP_IO(ctx->arp);
    ar->now_ms = a->now_ms;
    ar->input_args.packet = packet;
    ar->input_args.local_pa = local_pa;
    ar->input_args.netif = io->netif;
    ArpTable.input(ctx->arp);
    if (ar->status != IDEMIP_OK)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        return;
    }
    io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
    // The hardware address is not measured: it is the interface's own, read out of the same row this
    // path already loaded, and netif holds one for every interface it will load. It is written
    // because RFC 826 builds the reply out of it and a reply with no sender hardware address is not
    // one to send.
    if (!ar->reply_owed || local_ha == EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
#if IDEMIP_ENABLE_IP_OUTPUT
    if (ctx->output != EMBED_NULL)
    {
        OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
        send->now_ms = a->now_ms;
        send->arp_args = (OutputArpArgs){
            .tha = idemip_arp_sha(packet), .tpa = idemip_arp_spa(packet), .spa = local_pa, .netif = io->netif};
        Output.arp(ctx->output);
        io->status = (send->status == IDEMIP_BUSY) ? IDEMIP_BUSY : IDEMIP_OK;
        return;
    }
#endif
    embed_word tag_len = io->tagged ? (embed_word)IDEMIP_VLAN_TAG_LEN : 0u;
    embed_word need = idemip_eth_frame_len(tag_len + IDEMIP_ARP_LEN);
    // A caller with no buffer and one whose buffer is too small are the same case, and the second
    // test catches both: a null buffer is one of zero capacity. The first is written so the pointer
    // is not dereferenced on the strength of a length alone.
    if (a->out == EMBED_NULL || a->out_cap < need) // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    // RFC 3927 sec 2.5: "All ARP packets (*replies* as well as requests) that contain a Link-Local 'sender IP address'
    // MUST be sent using link-layer broadcast instead of link-layer unicast."
    const embed_bool all = (embed_bool)((local_pa & D_LINK_LOCAL_MASK) == D_LINK_LOCAL);
    idemip_eth_build(a->out, all ? g_d_broadcast : idemip_arp_sha(packet), local_ha, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    // The borrow is not measured: the tag length is nonzero only for a frame that arrived tagged, and
    // a frame is read for its tag by Vlan.parse before anything else - a build with no vlan borrow
    // refuses every frame there and none reaches ARP.
    if (tag_len != 0u && ctx->vlan != EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        VlanIo *v = IDEMIP_VLAN_IO(ctx->vlan);
        v->build_args.frame = a->out;
        v->build_args.type = (embed_u16)IDEMIP_ETHERTYPE_ARP;
        v->tag_args.vid = io->vid;
        v->tag_args.pcp = io->pcp;
        v->tag_args.dei = EMBED_FALSE;
        Vlan.build(ctx->vlan);
        // Not measured: the tag written here is the one the frame arrived carrying, and the build
        // refuses only a priority past IEEE 802.1Q's three bits or the reserved VLAN ID - which the
        // read of that same tag refused before this frame reached ARP at all. The test is written
        // because a reply half-built is not one to send.
        if (v->status != IDEMIP_OK) // GCOVR_EXCL_BR_LINE
        {
            return; // GCOVR_EXCL_LINE
        }
    }
    idemip_arp_build_reply(a->out + IDEMIP_ETH_OFF_PAYLOAD + tag_len, local_ha, local_pa, idemip_arp_sha(packet),
                           idemip_arp_spa(packet));
    io->out_len = IDEMIP_ETH_HDR_LEN + idemip_eth_pad(a->out, tag_len + IDEMIP_ARP_LEN);
    io->act |= IDEMIP_DISPATCH_ACT_SEND;
}

#endif // IDEMIP_ENABLE_IPV4

// ===========================================================================
// IPv6
// ===========================================================================

#if IDEMIP_ENABLE_IPV6

// The first preferred address of the interface that the frame came by, or null where it has none. With @p link_local it
// is the first one of that scope.
static const embed_u8 *d_ip6_first(embed_u8 *work, embed_bool link_local)
{
    DispatchCtx *const ctx = D_CTX(work);
    if (ctx->netif == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.index = D_IO(work)->netif;
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.slot = slot;
        NetifAddr6.get(ctx->netif);
        if (IDEMIP_NETIF_IO(ctx->netif)->status == IDEMIP_OK &&
            IDEMIP_NETIF_IO(ctx->netif)->addr6_state == IDEMIP_NETIF_ADDR6_PREFERRED &&
            (!link_local || idemip_ip6_addr_type(IDEMIP_NETIF_IO(ctx->netif)->addr6) == IDEMIP_IP6_TYPE_LINK_LOCAL))
        {
            return IDEMIP_NETIF_IO(ctx->netif)->addr6;
        }
    }
    return EMBED_NULL;
}

static const embed_u8 *d_ip6_own(embed_u8 *work)
{
    return d_ip6_first(work, EMBED_FALSE);
}

#if IDEMIP_ENABLE_IP_OUTPUT

// The interface that a path to an address must have. RFC 4007 sec 6 has a link-local one on the link of the packet, and
// a packet in the loopback interface has a neighbor of no link.
static embed_u8 d_zone6(embed_u8 *work, const embed_u8 *addr)
{
    const embed_bool zoned = (embed_bool)(idemip_ip6_addr_type(addr) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    return (zoned && !d_on_loopback(work)) ? D_IO(work)->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY;
}

#endif

#if IDEMIP_ENABLE_IP_OUTPUT
// The message is the error of RFC 7084 sec 4.3 L-14, for a source in a delegated prefix whose time is over. That prefix
// is on no link any more, so the message goes back by the link that the packet came by.
static embed_bool d_is_ended(embed_u8 type, embed_u8 code)
{
    return (embed_bool)(type == (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE &&
                        code == (embed_u8)IDEMIP_ICMP6_DU_SRC_POLICY);
}
#endif

// The address of this node in the answer to a packet that a group took, or null with none. RFC 4443 sec 2.2 (b) has the
// one that a packet to that host has from the source address selection, which is in the send path.
//
// RFC 4443 sec 2.2: "The address SHOULD be chosen according to the rules that would be used to select the source
// address for any other packet originated by the node, given the destination address of the packet."
static const embed_u8 *d_ip6_answer(embed_u8 *work, const embed_u8 *ip6)
{
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *const output = D_CTX(work)->output;
    if (output != EMBED_NULL)
    {
        OutputIo *const send = IDEMIP_OUTPUT_IO(output);
        send->now_ms = D_IO(work)->input_args.now_ms;
#if IDEMIP_ENABLE_ICMP_ERRORS
        const DispatchCtx *const ctx = D_CTX(work);
        const embed_bool ended = (embed_bool)(ctx->owed && d_is_ended(ctx->owed_type, ctx->owed_code));
#else
        const embed_bool ended = EMBED_FALSE;
#endif
        send->path6_args = (OutputPath6Args){.dst = idemip_ip6_src(ip6),
                                             .netif = ended ? D_IO(work)->netif : d_zone6(work, idemip_ip6_src(ip6)),
                                             .neighbor = ended};
        Output.path6(output);
        return (send->status == IDEMIP_OK) ? send->path.src6 : EMBED_NULL;
    }
#else
    (void)ip6;
#endif
    return d_ip6_own(work);
}

// Whether a packet has a Hop-by-Hop Options header of one unit with ICMPv6 behind it, as each message of MLD has.
static embed_bool d_ip6_is_mld(const embed_u8 *ip6, embed_word total_len)
{
    const embed_u8 *const ext = ip6 + IDEMIP_IPV6_HDR_LEN;
    return (embed_bool)(idemip_ip6_next_hdr(ip6) == IDEMIP_IP6_NH_HOPOPT &&
                        total_len > (embed_word)IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_UNIT &&
                        ext[0] == IDEMIP_IP6_NH_ICMPV6 && ext[1] == 0u &&
                        idemip_icmp6_is_mld(ext[IDEMIP_IP6_EXT_UNIT]));
}

// RFC 1122 sec 3.1 (2) over the RFC 4291 forms: one of the interface's own addresses, a group MLD
// joined, the sec 2.7.1 solicited-node address of one of the interface's own, or sec 2.5.3 ::1.
//
// The three outcomes d_ip4_dest reports, for the same reason. RFC 4293 ipSystemStatsInAddrErrors: "The
// number of input IP datagrams discarded because the IP address in their IP header's destination field
// was not a valid address to be received at this entity." A multicast group this node does not hold is
// that address; a unicast address of some other node is a valid address elsewhere and forwards. RFC
// 9777 sec 4.2 lets a group's record take only the sources of its INCLUDE list, so mld6 hears the
// Source Address too.
//
// RFC 4862 sec 5.4.2: "an interface MUST receive and process datagrams sent to the all-nodes multicast address or
// solicited-node multicast address of the tentative address during the delay period."
//
// RFC 4291 sec 2.5.3: "A packet received on an interface with a destination address of loopback must be dropped."
static DispatchDest d_ip6_dest(embed_u8 *work, const embed_u8 *dst, const embed_u8 *src, embed_bool alert)
{
    DispatchCtx *ctx = D_CTX(work);
    const DispatchIo *io = D_IO(work);

    if (ctx->netif != EMBED_NULL)
    {
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.addr = dst;
        // RFC 4862 sec 5.4: packets addressed to a tentative address "should be silently discarded",
        // and sec 5.4.5 bars a duplicate one from being assigned at all, so neither is this host's
        // for delivery. The sec 5.4.3 Target Address match is the one that wants a tentative address,
        // and it is not this path. An RFC 4429 Optimistic Address is "assigned to an interface and
        // available for use" (sec 1.3), so this path delivers to it.
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.tentative = EMBED_FALSE;
        NetifAddr6.find(ctx->netif);
        if (IDEMIP_NETIF_IO(ctx->netif)->status == IDEMIP_OK)
        {
            return D_DEST_LOCAL;
        }
        // The address is of this node and not of another host, so the discard is not a packet to forward.
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.tentative = EMBED_TRUE;
        NetifAddr6.find(ctx->netif);
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.tentative = EMBED_FALSE;
        if (IDEMIP_NETIF_IO(ctx->netif)->status == IDEMIP_OK)
        {
            return D_DEST_DROP;
        }
    }
    if (ctx->loopif != EMBED_NULL && d_on_loopback(work))
    {
        IDEMIP_LOOPIF_IO(ctx->loopif)->match_args.addr6 = dst;
        Loopif.owns6(ctx->loopif);
        // Not measured, for the reason written at the IPv4 twin above.
        if (IDEMIP_LOOPIF_IO(ctx->loopif)->status == IDEMIP_OK && // GCOVR_EXCL_BR_LINE
            IDEMIP_LOOPIF_IO(ctx->loopif)->owned)
        {
            return D_DEST_LOCAL;
        }
    }
    // RFC 4291 sec 2.5.3: an IPv6 packet with a destination of loopback "must never be sent outside
    // of a single node and must never be forwarded by an IPv6 router", so one off a wire is dropped.
    if (idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_LOOPBACK)
    {
        return D_DEST_DROP;
    }
    if (idemip_ip6_addr_type(dst) != IDEMIP_IP6_TYPE_MULTICAST)
    {
        return D_DEST_FORWARD;
    }
    // RFC 4291 sec 2.7 of a scop of 0: "if such a packet is received, it must be silently dropped." RFC 4291
    // erratum 3480: packets with interface-local scope from another node must be discarded. So interface-local
    // scope names this host on the loopback interface alone.
    const embed_u8 scop = (embed_u8)(dst[1] & IDEMIP_IP6_MCAST_SCOP_MASK);
    if (scop == (embed_u8)IDEMIP_IP6_SCOPE_RESERVED ||
        (scop == (embed_u8)IDEMIP_IP6_SCOPE_INTERFACE_LOCAL && !d_on_loopback(work)))
    {
        return D_DEST_DROP;
    }
    // RFC 4291 sec 2.8: "A host is required to recognize the following addresses as identifying
    // itself: ... The All-Nodes multicast addresses defined in Section 2.7.1." Both of them, and
    // without a group table entry, which is how the solicited-node addresses below are recognized.
    if (idemip_ip6_addr_is_all_nodes(dst))
    {
        return D_DEST_GROUP;
    }
#if IDEMIP_RUNS_QUERIER
    // A message of MLD, which has a Router Alert in front of it. An older Report goes to the group that it names.
    if (ctx->querier != EMBED_NULL && alert)
    {
        return D_DEST_GROUP;
    }
#endif
    (void)alert;
    if (ctx->mld6 != EMBED_NULL)
    {
        IDEMIP_MLD6_IO(ctx->mld6)->group_args.group = dst;
        IDEMIP_MLD6_IO(ctx->mld6)->group_args.source = src;
        IDEMIP_MLD6_IO(ctx->mld6)->group_args.netif = io->netif;
        Mld6.find(ctx->mld6);
        if (IDEMIP_MLD6_IO(ctx->mld6)->status == IDEMIP_OK)
        {
            return D_DEST_GROUP;
        }
    }
    // RFC 4291 sec 2.7.1: "A node is required to compute and join ... the associated Solicited-Node
    // multicast addresses for all unicast and anycast addresses that have been configured for the
    // node's interfaces (manually or automatically)."
    // The interface half is not measured: a build with no netif borrow has no address for a
    // solicited-node address to be derived from either, and the ip6_addr test above catches the pair
    // this build can be missing. Both are written because the walk below reads through both.
    if (ctx->ip6_addr == EMBED_NULL || ctx->netif == EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        return D_DEST_DROP;
    }
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.index = io->netif;
        IDEMIP_NETIF_IO(ctx->netif)->addr6_args.slot = slot;
        NetifAddr6.get(ctx->netif);
        if (IDEMIP_NETIF_IO(ctx->netif)->status != IDEMIP_OK)
        {
            continue;
        }
        Ip6AddrIo *i6 = IDEMIP_IP6_ADDR_IO(ctx->ip6_addr);
        i6->solicited_args.addr = IDEMIP_NETIF_IO(ctx->netif)->addr6;
        Ip6Addr.solicited(ctx->ip6_addr);
        // The reported status is not measured: Ip6Addr.solicited reports ERR only for a borrow no
        // clear has marked or an address it was not given, and this loop passes an address the
        // interface just handed back. The comparison is what decides the destination.
        if (i6->status == IDEMIP_OK && // GCOVR_EXCL_BR_LINE
            idemip_bytes_eq(i6->solicited, dst, IDEMIP_IP6_ADDR_LEN))
        {
            return D_DEST_GROUP;
        }
    }
    return D_DEST_DROP;
}

// A valid MLD message, over the group table. RFC 2710 sec 4 has a node set its timers from a Query and stop one for a
// Report of another node. A Done is for a router.
//
// RFC 9777 sec 5: "an implementation of MLDv2 must also support the following two message types:"
// RFC 9777 sec 5.1.12: "but MUST otherwise ignore those additional octets."
// RFC 9777 sec 5.1.15: "a node MUST accept and process any Query whose IP Destination Address field contains any of the
// addresses (unicast or multicast) assigned to the interface on which the Query arrives."
// RFC 9777 sec 5.2.15: "a node MUST accept and process any version 1 Report whose IP Destination Address field contains
// any of the IPv6 addresses (unicast or multicast) assigned to the interface on which the Report arrives."
// RFC 2710 sec 3.7: "An implementation of the version of MLD specified in this document MUST NOT send an MLD message
// longer than 24 octets and MUST ignore anything past the first 24 octets of a received MLD message."
static void d_mld(embed_u8 *work, const embed_u8 *msg, embed_word msg_len, embed_u8 type)
{
    embed_u8 *const table = D_CTX(work)->mld6;
    const DispatchIo *const io = D_IO(work);
    if (table == EMBED_NULL)
    {
        return;
    }
    Mld6Io *const ml = IDEMIP_MLD6_IO(table);
    const embed_u8 *const group = idemip_icmp6_mld_group(msg);
    if (type == (embed_u8)IDEMIP_ICMP6_MLD_REPORT)
    {
        ml->group_args = (Mld6GroupArgs){.group = group, .netif = io->netif};
        Mld6.report_in(table);
    }
    else if (type == (embed_u8)IDEMIP_ICMP6_MLD_QUERY)
    {
        // RFC 9777 sec 8.1 has the version of a Query in its length. Sec 5.1.3 has another code for the delay of a new
        // one.
        const embed_bool v2 = (embed_bool)(msg_len != (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN);
        const embed_u16 nsrc = v2 ? idemip_icmp6_mld2_nsrc(msg) : 0u;
        ml->query_args =
            (Mld6QueryArgs){.group = group,
                            .sources = (nsrc != 0u) ? idemip_icmp6_mld2_sources(msg) : EMBED_NULL,
                            .max_resp_ms = v2 ? idemip_icmp6_mld2_max_resp_ms(msg) : idemip_icmp6_mld_max_resp(msg),
                            .qqi_s = v2 ? idemip_icmp6_mld2_qqi_s(msg) : 0u,
                            .rand = io->input_args.rand,
                            .now_ms = io->input_args.now_ms,
                            .nsrc = nsrc,
                            .netif = io->netif,
                            .qrv = v2 ? idemip_icmp6_mld2_qrv(msg) : 0u,
                            .general = (embed_bool)(idemip_ip6_addr_type(group) == IDEMIP_IP6_TYPE_UNSPECIFIED),
                            .v2 = v2};
        Mld6.query_in(table);
    }
}

#if IDEMIP_RUNS_SIXRD_IF
// A Neighbor Solicitation that came out of the tunnel gets its answer here, because the tunnel has no unit of Neighbor
// Discovery. The answer has no hardware address. False for each other message.
//
// RFC 4213 sec 3.8: "Configured tunnel implementations MUST at least accept and respond to the probe packets used by
// Neighbor Unreachability Detection (NUD) [RFC2461]."
// RFC 4213 sec 3.8: "the sender of Neighbor Discovery packets SHOULD NOT include Source Link Layer Address options or
// Target Link Layer Address options on the tunnel link."
// RFC 4213 sec 3.8: "the receiver MUST, while otherwise processing the Neighbor Discovery packet, silently ignore the
// content of any Source Link Layer Address options or Target Link Layer Address options received on the tunnel link."
// RFC 4213 sec 5: "an implementation MUST treat interfaces to different links as separate, e.g., to ensure that
// Neighbor Discovery packets arriving on one link do not affect other links."
static embed_bool d_sixrd_probed(embed_u8 *work, const embed_u8 *ip6, const embed_u8 *msg, embed_u8 type)
{
    DispatchCtx *const ctx = D_CTX(work);
    const DispatchIo *const io = D_IO(work);
    if (ctx->sixrd == EMBED_NULL || io->netif != IDEMIP_SIXRD_IF_IO(ctx->sixrd)->index)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *const target = msg + IDEMIP_ICMP6_OFF_NS_TARGET;
    NetifIo *const nf = IDEMIP_NETIF_IO(ctx->netif);
    nf->addr6_args = (NetifAddr6Args){.addr = target};
    NetifAddr6.find(ctx->netif);
    if (type != (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT || nf->status != IDEMIP_OK || ctx->output == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    embed_u8 answer[IDEMIP_ICMP6_NA_HDR_LEN] = {(embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT};
    answer[IDEMIP_ICMP6_OFF_NA_FLAGS] = IDEMIP_ICMP6_NA_FLAG_R | IDEMIP_ICMP6_NA_FLAG_S;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = answer + IDEMIP_ICMP6_OFF_NA_TARGET, .src = target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = answer + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(answer, EMBED_SIZEOF(answer), target, idemip_ip6_src(ip6)),
               .width = MMGR_ENDIAN_16);
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
    send->now_ms = io->input_args.now_ms;
    send->send6_args = (OutputSend6Args){.payload = answer,
                                         .dst = idemip_ip6_src(ip6),
                                         .src = target,
                                         .payload_len = (embed_u16)EMBED_SIZEOF(answer),
                                         .proto = IDEMIP_IP6_NH_ICMPV6,
                                         .netif = io->netif,
                                         .hop_limit = IDEMIP_ICMP6_ND_HOP_LIMIT};
    Output.send6(ctx->output);
    return EMBED_TRUE;
}
#endif

// A message of Neighbor Discovery, over the unit that has the addresses of the interface. True where the caller gets
// the message too: a router reads the two messages of Router Discovery with ra.h.
static embed_bool d_ndp(embed_u8 *work, const embed_u8 *ip6, const embed_u8 *msg, embed_word msg_len, embed_u8 type)
{
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
    const DispatchIo *const io = D_IO(work);
    embed_u8 *const unit = D_IF_AT(work, io->netif)->ndp;
    if (unit == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    IDEMIP_NDP_IO(unit)->input_args = (NdpInputArgs){.src = idemip_ip6_src(ip6),
                                                     .dst = idemip_ip6_dst(ip6),
                                                     .msg = msg,
                                                     .len = msg_len,
                                                     .now_ms = io->input_args.now_ms,
                                                     .rand = io->input_args.rand};
    Ndp.input(unit);
    if (IDEMIP_NDP_IO(unit)->status != IDEMIP_OK)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        return EMBED_FALSE;
    }
    return (embed_bool)(type == (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT || type == (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT);
#else
    (void)work;
    (void)ip6;
    (void)msg;
    (void)msg_len;
    (void)type;
    return EMBED_TRUE;
#endif
}

// RFC 4443, over the caller's transmit buffer.
// The RFC 4861 sec 4 and RFC 2710 sec 3 message types, which are ICMPv6 types this library
// implements, so RFC 4443 sec 2.4 (b), "If an ICMPv6 informational message of unknown type is
// received, it MUST be silently discarded", is not theirs. An MLD message goes to the group table, and a
// message of Neighbor Discovery to ndp.
//
// RFC 4861 sec 6.1.1, sec 6.1.2, sec 7.1.1, sec 7.1.2 and sec 8.1 each open a MUST-silently-discard
// list, and five entries are on every one of the five: the Hop Limit, the checksum, the Code, a
// per-type minimum length, and every option's length being greater than zero. Those five hold
// whatever the type, so they are checked here beside the length this already held. What stays with
// the consuming module is the rest of each list, which reads fields only that module knows: the
// Target Address not being multicast, the source being link-local, the Solicited flag against a
// multicast destination, and the Redirect naming the current first-hop router. That is the division
// arp_table and d_arp already use.
//
// RFC 4861 sec 7.1.2: "A node MUST silently discard any received Neighbor Advertisement messages that do not satisfy
// all of the following validity checks".
// RFC 4861 sec 7.1.1: "A node MUST silently discard any received Neighbor Solicitation messages that do not satisfy all
// of the following validity checks".
// RFC 9777 sec 5.1.14: "it MUST silently discard the message and SHOULD log a warning."
// RFC 4890 sec 4.3.3: "Address Configuration and Router Selection messages (must be received with hop limit = 255)"
// RFC 4890 sec 4.3.3: "Link-local multicast receiver notification messages (must have link- local source address)"
// RFC 2710 sec 5: "To be valid, the Query message MUST come from a link- local IPv6 Source Address"
// RFC 2710 sec 5: "To be valid, the Report message MUST come from a link- local IPv6 Source Address"
// RFC 2710 sec 6: "To be valid, the Query message MUST come from a link-local IPv6 Source Address"
// RFC 2710 sec 6: "To be valid, the Report message MUST come from a link-local IPv6 Source Address"
// RFC 2710 sec 3.7: "In all cases, the MLD checksum MUST be computed over the entire MLD message, not just the first 24
// octets."
//
// RFC 3590 sec 4: "If a node (router or host) receives a query message with an IPv6 source address set to the
// unspecified address (::), it MUST silently discard the message and SHOULD log a warning."
static void d_icmp6_nd(embed_u8 *work, const embed_u8 *ip6, const embed_u8 *msg, embed_word msg_len, embed_u8 type)
{
    DispatchIo *io = D_IO(work);

    io->pcb_kind = idemip_icmp6_is_mld(type) ? IDEMIP_DISPATCH_PCB_GROUP : IDEMIP_DISPATCH_PCB_ND;

    // RFC 4443 sec 2.3 takes the checksum over "the entire ICMPv6 message, starting with the ICMPv6
    // message type field, and prepended with a 'pseudo-header' of IPv6 header fields", so recomputing
    // it over the same span is what says the message arrived intact. icmp6_in keeps this for the types
    // it answers; these do not go through it. The type counts after this, and before the checks below.
    if (idemip_icmp6_cksum_compute(msg, msg_len, idemip_ip6_src(ip6), idemip_ip6_dst(ip6)) != 0u)
    {
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
        return;
    }
    d_icmp_type(work, IDEMIP_IP6_VERSION, type, EMBED_FALSE);

    // RFC 4861 sec 11.2: "The protocol reduces the exposure to the above threats in the absence of
    // authentication by ignoring ND packets received from off-link senders. The Hop Limit field of
    // all received packets is verified to contain 255, the maximum legal value. Because routers
    // decrement the Hop Limit on all packets they forward, received packets containing a Hop Limit
    // of 255 must have originated from a neighbor." RFC 2710 states no such receive rule for its
    // three types, giving sec 3 only as a rule for what a node sends, so this is the five's.
    if (idemip_icmp6_is_nd(type))
    {
        if (idemip_ip6_hop_limit(ip6) != IDEMIP_ICMP6_ND_HOP_LIMIT || idemip_icmp6_code(msg) != 0u)
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
            d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
            return;
        }
    }

    // RFC 2710 sec 5 states for a Query and for a Report: "To be valid, the Query message MUST come
    // from a link-local IPv6 Source Address". RFC 3590 sec 4 adds that a node that receives a Query
    // from the unspecified address "MUST silently discard the message". Only the source field holds
    // this fact, and mld6 gets no source, so the test is here.
    if ((type == (embed_u8)IDEMIP_ICMP6_MLD_QUERY || type == (embed_u8)IDEMIP_ICMP6_MLD_REPORT) &&
        idemip_ip6_addr_type(idemip_ip6_src(ip6)) != IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_SOURCE);
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        return;
    }
    // RFC 9777 sec 6.2: "Upon reception of an MLD message that contains a Query, the node checks if
    // the source address of the message is a valid link-local address, if the Hop Limit is set to 1,
    // and if the Router Alert option is present in the Hop-by-Hop Options header of the IPv6 packet.
    // If any of these checks fail, the packet is dropped." The source is the test above.
    if (type == (embed_u8)IDEMIP_ICMP6_MLD_QUERY &&
        (idemip_ip6_hop_limit(ip6) != (embed_u8)IDEMIP_MLD6_HL || !D_CTX(work)->ip6_alert))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        return;
    }

    // RFC 2710 sec 3 ends an MLD message at its Multicast Address and gives it no options. RFC 4861
    // sec 4.1 through sec 4.5 fix one length per type, and sec 4.6 puts the options after it:
    // "Nodes MUST silently discard an ND packet that contains an option with length zero."
    // Both refusals below are the "bad length" of RFC 4293 icmpStatsInErrors, and the message was already
    // counted in icmpStatsInMsgs, which "includes all those counted by icmpStatsInErrors".
    embed_word hdr_len =
        idemip_icmp6_is_mld(type) ? (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN : idemip_icmp6_nd_hdr_len(type);
    if (msg_len < hdr_len)
    {
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        return;
    }
    if (!idemip_icmp6_is_mld(type) && !idemip_icmp6_nd_opts_ok(msg + hdr_len, msg_len - hdr_len))
    {
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        return;
    }
    // RFC 9777 sec 8.1: "MLDv1 Query: length = 24 octets", "MLDv2 Query: length >= 28 octets", and
    // "Query messages that do not match any of the above conditions (e.g., a Query of length 26
    // octets) MUST be silently ignored." An MLDv2 Query must also hold the Number of Sources it
    // names, sec 5.1.10.
    if (type == (embed_u8)IDEMIP_ICMP6_MLD_QUERY && msg_len != (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN &&
        (msg_len < (embed_word)IDEMIP_ICMP6_MLD2_QUERY_LEN ||
         msg_len <
             (embed_word)IDEMIP_ICMP6_MLD2_QUERY_LEN + ((embed_word)idemip_icmp6_mld2_nsrc(msg) * IDEMIP_IP6_ADDR_LEN)))
    {
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        return;
    }
    if (idemip_icmp6_is_mld(type))
    {
        d_querier(work, msg, msg_len, idemip_ip6_src(ip6), IDEMIP_IP6_VERSION);
        d_mld(work, msg, msg_len, type);
    }
#if IDEMIP_RUNS_SIXRD_IF
    else if (d_sixrd_probed(work, ip6, msg, type))
    {
        return;
    }
#endif
    else if (!d_ndp(work, ip6, msg, msg_len, type))
    {
        return;
    }
    io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
}

#if IDEMIP_ENABLE_IP_OUTPUT

// Whether the message is about a datagram that this node can have sent. A datagram with a zero Checksum goes from a
// binding that permits it, so the addresses and the ports of the quote have to name one. A quote with a checksum, or
// one that stops before it, does not show such a datagram.
//
// RFC 6936 sec 4: "MUST provide appropriate checks concerning the consistency of the reported packet to verify that the
// reported packet actually originated from the node, before acting upon the information"
static embed_bool d_zero_sent(embed_u8 *work, const embed_u8 *quoted)
{
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_ZERO_CKSUM
    const DispatchCtx *const ctx = D_CTX(work);
    const Icmp6InIo *const ic = IDEMIP_ICMP6_IN_IO(ctx->icmp6_in);
    // icmp6_in made the same walk to get the protocol.
    const IdemIpIp6Chain chain = idemip_ip6_walk(quoted, ic->quote_len);
    const embed_u8 *const udp = quoted + chain.offset;
    if (ic->proto != (embed_u8)IDEMIP_UDP_PROTO || ic->quote_len < chain.offset + IDEMIP_UDP_HDR_LEN ||
        idemip_udp_cksum(udp) != 0u)
    {
        return EMBED_TRUE;
    }
    if (ctx->udp_pcb == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(ctx->udp_pcb);
    up->find_args = (UdpPcbFindArgs){.local_ip = quoted + IDEMIP_IP6_OFF_SRC,
                                     .remote_ip = quoted + IDEMIP_IP6_OFF_DST,
                                     .local_port = idemip_udp_src_port(udp),
                                     .remote_port = idemip_udp_dst_port(udp),
                                     .ip_version = IDEMIP_IP6_VERSION,
                                     .netif = D_IO(work)->netif};
    UdpPcb.find(ctx->udp_pcb);
    if (up->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    up->pcb_args.index = up->index;
    UdpPcb.load(ctx->udp_pcb);
    return up->info.checksum.zero_tx;
#else
    (void)work;
    (void)quoted;
    return EMBED_TRUE;
#endif
}

// RFC 8201 sec 4. A Packet Too Big that quotes a TCP segment counts where the connection found that segment in flight
// (RFC 5927 sec 4.1).
//
// RFC 8504 sec 5.7.1: "Path MTU Discovery relies on ICMPv6 Packet Too Big (PTB) to determine the MTU of the path (and
// thus these MUST NOT be filtered, as per the recommendation in [RFC4890])."
static void d_path6(embed_u8 *work, const embed_u8 *msg)
{
    const DispatchCtx *const ctx = D_CTX(work);
    const DispatchIo *const io = D_IO(work);
    const Icmp6InIo *const ic = IDEMIP_ICMP6_IN_IO(ctx->icmp6_in);
    embed_bool about = (embed_bool)(ic->type == (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG);
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP
    about = (embed_bool)(about &&
                         (ic->proto != (embed_u8)IDEMIP_IP6_NH_TCP || io->tcp_icmp_verdict == IDEMIP_TCP_ICMP_TOO_BIG));
#endif
    if (ctx->output == EMBED_NULL || !about || !d_zero_sent(work, msg + IDEMIP_ICMP6_ERR_HDR_LEN))
    {
        return;
    }
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
    send->now_ms = io->input_args.now_ms;
    send->icmp6_args = (OutputIcmp6Args){.msg = msg, .len = io->payload_len, .netif = io->netif};
    Output.icmp6(ctx->output);
}
#endif

// RFC 9777 sec 5.1.2: "When a packet is received, the checksum MUST be verified before processing it."
//
// RFC 9777 sec 5.1.12: "MLDv2 implementations MUST include those octets in the computation to verify the received MLD
// Checksum,"
// RFC 9777 sec 5.2.2: "When a packet is received, the checksum MUST be verified before processing it."
static void d_icmp6(embed_u8 *work, const embed_u8 *ip6, embed_word total_len)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;

    io->pcb_kind = IDEMIP_DISPATCH_PCB_ICMP;
    d_bump(work, IDEMIP_STAT_ICMP6_IN_MSGS);
    const embed_u8 *msg = ip6 + io->payload_off - io->ip_off;
    embed_bool asked = EMBED_FALSE;
    if (io->payload_len >= (embed_word)IDEMIP_ICMP6_HDR_LEN)
    {
        embed_u8 type = idemip_icmp6_type(msg);
        if (idemip_icmp6_is_nd(type) || idemip_icmp6_is_mld(type))
        {
            d_ip_deliver(work, IDEMIP_IP6_VERSION);
            d_icmp6_nd(work, ip6, msg, io->payload_len, type);
            return;
        }
        asked = (embed_bool)(ctx->to_group && type == (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST);
    }
    if (ctx->icmp6_in == EMBED_NULL)
    {
        d_ip_unbound(work, IDEMIP_IP6_VERSION);
        return;
    }
    if (a->out == EMBED_NULL || a->out_cap < (embed_word)IDEMIP_ETH_FRAME_MIN)
    {
        d_no_buffer(work, IDEMIP_IP6_VERSION);
        return;
    }
    ctx->counted = EMBED_FALSE;
    d_ip_deliver(work, IDEMIP_IP6_VERSION);
    const embed_u8 *const own = asked ? d_ip6_answer(work, ip6) : d_ip6_own(work);
    // A tunnel has no address of its own. The answer to a message for one address of this node has that address.
    const embed_u8 *const if_addr = (own != EMBED_NULL || ctx->to_group) ? own : idemip_ip6_dst(ip6);
    Icmp6InIo *ic = IDEMIP_ICMP6_IN_IO(ctx->icmp6_in);
    ic->recv_args.packet = ip6;
    ic->recv_args.len = total_len;
    ic->recv_args.out = a->out;
    ic->recv_args.out_cap = a->out_cap;
    ic->recv_args.if_addr = if_addr;
    ic->recv_args.dst_anycast = EMBED_FALSE;
    Icmp6In.recv(ctx->icmp6_in);
    // Not measured, for the reason written on the RFC 792 side: what the call refuses outright is a
    // packet or an output buffer this path has already made sure of, and what it decides about the
    // message is reported through its act field, which the arm below reads.
    if (ic->status != IDEMIP_OK)
    {
        // GCOVR_EXCL_START
        d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        return;
        // GCOVR_EXCL_STOP
    }
    if (ic->cksum_ok)
    {
        d_icmp_type(work, IDEMIP_IP6_VERSION, ic->type, EMBED_FALSE);
    }
    // The same decision on the RFC 4443 side. sec 2.4 (b): "If an ICMPv6 informational message of
    // unknown type is received, it MUST be silently discarded", which icmp6_in also raises for a
    // message shorter than its own type requires and for one whose sec 2.3 checksum does not hold.
    // RFC 4293 icmpStatsInErrors has the ones "determined as having ICMP-specific errors (bad ICMP checksums, bad
    // length, etc.)".
    if ((ic->act & IDEMIP_ICMP6_IN_ACT_DISCARD) != 0u)
    {
        if (ic->bad_len)
        {
            d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
            d_drop(work, IDEMIP_DISPATCH_DROP_SHORT);
        }
        else if (!ic->cksum_ok)
        {
            d_bump(work, IDEMIP_STAT_ICMP6_IN_ERRORS);
            d_drop(work, IDEMIP_DISPATCH_DROP_CKSUM);
        }
#if IDEMIP_ENABLE_ICMP_PROBE
        else if (d_icmp_probe(work, &(DispatchProbe){.msg = msg,
                                                     .src = ip6 + IDEMIP_IP6_OFF_SRC,
                                                     .dst = ip6 + IDEMIP_IP6_OFF_DST,
                                                     .len = io->payload_len,
                                                     .ip_version = IDEMIP_IP6_VERSION}))
        {
            return;
        }
#endif
        else
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_NO_PCB);
        }
        return;
    }
    if ((ic->act & IDEMIP_ICMP6_IN_ACT_REPLY) != 0u)
    {
        io->out_len = ic->out_len;
        io->act |= IDEMIP_DISPATCH_ACT_SEND;
        // The twin of the v4 site.
        d_icmp_out(work, IDEMIP_IP6_VERSION, (embed_u8)IDEMIP_ICMP6_ECHO_REPLY);
    }
    if ((ic->act & IDEMIP_ICMP6_IN_ACT_USER) != 0u)
    {
        io->act |= IDEMIP_DISPATCH_ACT_USER;
    }
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP
    if ((ic->act & IDEMIP_ICMP6_IN_ACT_TRANSPORT) != 0u && ic->proto == (embed_u8)IDEMIP_IP6_NH_TCP)
    {
        const embed_u8 *const quoted = msg + IDEMIP_ICMP6_ERR_HDR_LEN;
        // icmp6_in made the same walk to get the protocol. The walk stops at the Fragment header of a later fragment,
        // so such a quote does not name TCP.
        const IdemIpIp6Chain chain = idemip_ip6_walk(quoted, ic->quote_len);
        const DispatchQuote quote = {.local_ip = quoted + IDEMIP_IP6_OFF_SRC,
                                     .remote_ip = quoted + IDEMIP_IP6_OFF_DST,
                                     .seg = quoted + chain.offset,
                                     .len = ic->quote_len - chain.offset,
                                     .ip_version = 6u,
                                     .type = ic->type,
                                     .code = ic->code};
        d_tcp_icmp(work, &quote);
    }
#endif
#if IDEMIP_ENABLE_IP_OUTPUT
    d_path6(work, msg);
    d_tcp_too_big(work);
#endif
    io->act |= IDEMIP_DISPATCH_ACT_DELIVER;
}

// RFC 8200 sec 4.5 has a Parameter Problem for three of the faults of a fragment, and none for the others.
//
// RFC 8504 sec 5.2: "if the first fragment does not include all headers through an upper-layer header, then that
// fragment SHOULD be discarded and an ICMP Parameter Problem, Code 3, message SHOULD be sent to the source of the
// fragment, with the Pointer field set to zero."
//
// RFC 7112 sec 5: "SHOULD discard the packet and SHOULD send an ICMPv6 error message to the source address of the
// offending packet"
//
// RFC 7112 sec 5: "then the ICMPv6 error message MUST be Type 4 ('Parameter Problem') and MUST use Code 3 ('First
// Fragment has incomplete IPv6 Header Chain')."
//
// RFC 7112 sec 5: "The Pointer field contained by the ICMPv6 Parameter Problem message MUST be set to zero."
static void d_owe_fragment(embed_u8 *work, IdemIpIp6ReassError err, embed_word frag_hdr)
{
    const embed_u8 problem = (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM;
    if (err == IDEMIP_IP6_REASS_ERR_PAYLOAD_LEN)
    {
        d_owe(work, problem, (embed_u8)IDEMIP_ICMP6_PP_ERRONEOUS_HDR, IDEMIP_IP6_OFF_PAYLOAD_LEN);
    }
    else if (err == IDEMIP_IP6_REASS_ERR_FRAG_OFFSET)
    {
        // Explicit cast narrows the offset, which is inside a packet of 16 bits of length.
        d_owe(work, problem, (embed_u8)IDEMIP_ICMP6_PP_ERRONEOUS_HDR,
              (embed_u32)(frag_hdr + IDEMIP_IP6_FRAG_OFF_OFFS_M));
    }
    else if (err == IDEMIP_IP6_REASS_ERR_HEADER_CHAIN)
    {
        d_owe(work, problem, (embed_u8)IDEMIP_ICMP6_PP_HEADER_CHAIN, 0u);
    }
}

// RFC 8200 sec 4.5, over the reassembler. A held fragment pins its receive descriptor. True where this one completed
// the packet, which is then the frame of the result.
//
// RFC 8504 sec 5.1: "Nodes MUST always be able to send, receive, and process Fragment headers."
static embed_bool d_ip6_frag(embed_u8 *work, const embed_u8 *ip6, embed_word total_len, embed_word frag_hdr)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;

    d_bump(work, IDEMIP_STAT_IP6_REASM_REQDS);
    if (ctx->ip6_reass == EMBED_NULL)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND);
        d_bump(work, IDEMIP_STAT_IP6_REASM_FAILS);
        return EMBED_FALSE;
    }
    if (!d_pin(work, a->netif, a->desc))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_NO_DESC);
        d_bump(work, IDEMIP_STAT_IP6_REASM_FAILS);
        return EMBED_FALSE;
    }
    Ip6ReassIo *re = IDEMIP_IP6_REASS_IO(ctx->ip6_reass);
    re->input_args.pkt = ip6;
    re->input_args.len = total_len;
    re->input_args.frag_hdr = frag_hdr;
    re->input_args.desc = IDEMIP_DISPATCH_DESC_HANDLE(a->netif, a->desc);
    re->input_args.now_ms = a->now_ms;
    re->input_args.whole = D_WHOLE(work) + IDEMIP_ETH_HDR_LEN;
    re->input_args.whole_cap = IDEMIP_REASS_BYTES;
    Ip6Reass.input(ctx->ip6_reass);
    if (re->status != IDEMIP_OK)
    {
        // RFC 4293 sec 5, ipSystemStatsReasmFails and not ipSystemStatsInDiscards, as on the IPv4 side.
        d_owe_fragment(work, re->err, frag_hdr);
        d_unpin(work, a->netif, a->desc);
        d_drop(work, IDEMIP_DISPATCH_DROP_REASS);
        d_bump(work, IDEMIP_STAT_IP6_REASM_FAILS);
        return EMBED_FALSE;
    }
    io->act |= IDEMIP_DISPATCH_ACT_PINNED;
    io->datagram = re->datagram;
    if (!re->complete)
    {
        return EMBED_FALSE;
    }
    d_bump(work, IDEMIP_STAT_IP6_REASM_OKS);
    d_whole(work);
    return EMBED_TRUE;
}

// RFC 4291 sec 2.7: "Multicast addresses must not be used as source addresses in IPv6 packets". sec 2.5.3: "The
// loopback address must not be used as the source address in IPv6 packets that are sent outside of a single node", so
// ::1 comes from the loopback interface alone. The unspecified address stays valid here: a host has it until it learns
// its own (sec 2.5.2).
static embed_bool d_ip6_src_invalid(embed_u8 *work, const embed_u8 *src)
{
    const IdemIpIp6Type type = idemip_ip6_addr_type(src);
    return (type == IDEMIP_IP6_TYPE_MULTICAST || (type == IDEMIP_IP6_TYPE_LOOPBACK && !d_on_loopback(work)))
               ? EMBED_TRUE
               : EMBED_FALSE;
}

// The walk stopped at a header that it could not step. RFC 8200 sec 4 has a Next Header of zero behind another header
// as one that is not recognized. sec 4.5 has code 3 for a first fragment whose headers go on past its end. RFC 4443
// sec 3.4 has code 0 for each other field that a node cannot process.
//
// RFC 4443 sec 3.4: "it MUST discard the packet and SHOULD originate an ICMPv6 Parameter Problem message to the
// packet's source, indicating the type and location of the problem."
static void d_owe_chain(embed_u8 *work, const IdemIpIp6Chain *chain)
{
    if (chain->next_hdr == IDEMIP_IP6_NH_HOPOPT && chain->hops != 0u)
    {
        // Explicit cast narrows the offset, which is inside a packet of 16 bits of length.
        D_CTX(work)->next_hdr_off = (embed_u16)chain->next_hdr_off;
        d_owe_protocol(work, IDEMIP_IP6_VERSION);
        return;
    }
    // The fault of an option is behind the two octets that each header starts with. The fault of a length is before
    // that.
    if (chain->fragmented && chain->fault <= chain->offset + IDEMIP_IP6_EXT_OFF_LEN)
    {
        d_owe_fragment(work, IDEMIP_IP6_REASS_ERR_HEADER_CHAIN, chain->frag_hdr);
        return;
    }
    // Explicit cast narrows the offset, which is inside a packet of 16 bits of length.
    d_owe(work, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP6_PP_ERRONEOUS_HDR,
          (embed_u32)chain->fault);
}

#if IDEMIP_RUNS_DSLITE_IF
// The tunnel of a packet from @p src: the one of this link with that AFTR, then another one with that AFTR, and then
// any one, which counts the packet of a stranger. Null with no tunnel.
//
// RFC 6334 sec 5: "if the B4 system is attached to multiple networks that provide the AFTR-Name option, then the B4
// system MUST configure a tunnel for each interface separately, as each DS-Lite tunnel provides IPv4 connectivity for
// each distinct interface."
static embed_u8 *d_dslite_of(embed_u8 *work, const embed_u8 *src)
{
    embed_u8 *best = EMBED_NULL;
    unsigned most = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        embed_u8 *const unit = D_IF_AT(work, i)->dslite;
        if (unit == EMBED_NULL)
        {
            continue;
        }
        const DsliteIfIo *const io = IDEMIP_DSLITE_IF_IO(unit);
        const unsigned fits = 1u + ((io->link == D_IO(work)->netif) ? 1u : 0u) +
                              (idemip_bytes_eq(io->aftr, src, IDEMIP_IP6_ADDR_LEN) ? 2u : 0u);
        best = (fits > most) ? unit : best;
        most = (fits > most) ? fits : most;
    }
    return best;
}

// A packet with a datagram of IPv4 behind its headers. False where it is not one of the tunnel, and a raw binding can
// have it. d_frame reads the datagram when the step of IPv6 ended.
//
// RFC 6333 sec 5.3: "Reassembly MUST happen before the decapsulation of the IPv4 packet."
// RFC 6333 sec 7.1: "Traffic classes ([RFC2474]) from the IPv4 headers MUST be carried over to the IPv6 headers and
// vice versa." RFC 6040 sec 4.2: "To decapsulate the inner header at the tunnel egress, a compliant tunnel egress MUST
// set the outgoing ECN field to the codepoint at the intersection of the appropriate arriving inner header (row) and
// outer header (column) in Figure 4"
static embed_bool d_dslite(embed_u8 *work, const embed_u8 *ip6, embed_word offset, embed_word total_len)
{
    DispatchIo *const io = D_IO(work);
    DispatchCtx *const ctx = D_CTX(work);
    // A datagram that is itself in a tunnel has no second one in it.
    embed_u8 *const unit = (ctx->inner == EMBED_NULL) ? d_dslite_of(work, idemip_ip6_src(ip6)) : EMBED_NULL;
    if (unit == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    DsliteIfIo *const tunnel = IDEMIP_DSLITE_IF_IO(unit);
    tunnel->take_args =
        (DsliteIfTakeArgs){.datagram = ip6 + offset, .from = idemip_ip6_src(ip6), .len = total_len - offset};
    DsliteIf.take(unit);
    if (tunnel->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    d_ip_deliver(work, IDEMIP_IP6_VERSION);
    io->netif = tunnel->index;
    d_if_bump(work, io->netif, IDEMIP_STAT_IF_IN_OCTETS, (embed_u32)total_len);
    const embed_u8 carried = idemip_ip6_traffic_class(ip6);
    const embed_u8 tos = idemip_ip4_tos(ip6 + offset);
    const embed_u8 cell = g_d_ecn[tos & IDEMIP_ECN_MASK][carried & IDEMIP_ECN_MASK];
    // Explicit cast narrows an octet that has the class of the packet and two bits of the table.
    const embed_u8 next = (embed_u8)((carried & ~IDEMIP_ECN_MASK) | (cell & IDEMIP_ECN_MASK));
    const embed_u8 *outer = ip6;
    tunnel->odd_marks += ((cell & D_ECN_ODD) != 0u) ? 1u : 0u;
    if (next != tos)
    {
        embed_u8 *const whole = d_ip4_writable(work, ip6, total_len, IDEMIP_DISPATCH_DROP_DSLITE);
        outer = whole;
        if (whole != EMBED_NULL)
        {
            whole[offset + IDEMIP_IP4_OFF_TOS] = next;
            idemip_ip4_recksum(whole + offset);
        }
    }
    if (outer == EMBED_NULL || (cell & D_ECN_DROPS) != 0u)
    {
        d_if_drop(work, IDEMIP_DISPATCH_DROP_DSLITE, IDEMIP_STAT_IF_IN_DISCARDS);
        return EMBED_TRUE;
    }
    d_if_bump(work, io->netif, IDEMIP_STAT_IF_IN_UCAST_PKTS, 1u);
    io->type = (embed_u16)IDEMIP_ETHERTYPE_IPV4;
    // Explicit cast narrows the offset, which is inside a packet of 16 bits of length.
    io->ip_off = (embed_u16)(io->ip_off + offset);
    ctx->inner = outer + offset;
    ctx->inner_len = total_len - offset;
    return EMBED_TRUE;
}
#endif

// The packet at its destination, from the extension headers to the module that owns the message. True where it was the
// last fragment of a packet that is now the frame of the result, which then takes this step itself. RFC 8200 sec 4.1
// has a node "attempt to process" a header that comes again, so the whole packet can have a Fragment header too. That
// packet is in no descriptor, so d_ip6_frag cannot hold it.
//
// RFC 8504 sec 5.2: "Any unrecognized extension headers or options MUST be processed as described in RFC 8200."
// RFC 8504 sec 5.2: "which was deprecated by [RFC5095] due to security concerns and which MUST be treated as an
// unrecognized routing type."
// RFC 8504 sec 5.4: "Nodes MUST silently ignore any of these messages on receipt if fragmented."
// RFC 7084 sec 4.2: "As a router, the IPv6 CE router MUST follow the weak host (Weak End System) model [RFC1122]."
// RFC 8200 sec 4.7: "those octets must be ignored and passed on unchanged if the packet is forwarded."
// RFC 9673 sec 5.1: "Hosts SHOULD process the Hop-by-Hop Options header in received packets."
//
// RFC 5095 sec 3: "contains an RH0 extension header MUST NOT execute the algorithm specified in the latter part of
// Section 4.4 of" RFC 5095 sec 3: "Instead, such packets MUST be processed according to the behaviour specified in
// Section 4.4 of"
static embed_bool d_ip6_local(embed_u8 *work, const embed_u8 *ip6, embed_word total_len)
{
    DispatchIo *io = D_IO(work);
    // RFC 8200 sec 4: the extension headers "are not processed, inserted, or deleted by any node along a packet's
    // delivery path". So the walk comes after the decision to forward, and a malformed header drops a packet only at
    // its destination. RFC 9673 sec 5.1 has the same for the Hop-by-Hop Options header.
    const IdemIpIp6Chain chain = idemip_ip6_walk(ip6, total_len);
    if (!chain.ok)
    {
        d_owe_chain(work, &chain);
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_IP6_IN_HDR_ERRORS);
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_IP6_OPTION_LIMITS
    // RFC 8504 sec 5.3 has a packet over a limit "silently discarded", so this comes before the two tests that can have
    // a message in answer.
    static const Ip6OptionLimits limits = {.header_max = IDEMIP_IP6_OPT_HEADER_MAX,
                                           .pad1_max = IDEMIP_IP6_OPT_PAD1_MAX,
                                           .padn_max = IDEMIP_IP6_OPT_PADN_MAX,
                                           .count_max = IDEMIP_IP6_OPT_COUNT_MAX,
                                           .known_only = IDEMIP_IP6_OPT_KNOWN_ONLY};
    if (ip6_options.over(ip6, &chain, &limits))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP6_OPTION_LIMIT);
        d_bump(work, IDEMIP_STAT_IP6_IN_DISCARDS);
        return EMBED_FALSE;
    }
#endif
    // RFC 8200 sec 4.4: "If, while processing a received packet, a node encounters a Routing header
    // with an unrecognized Routing Type value ... If Segments Left is non-zero, the node must discard
    // the packet and send an ICMP Parameter Problem, Code 0, message to the packet's Source Address,
    // pointing to the unrecognized Routing Type." A node only processes the Routing header of a packet
    // addressed to it, so this sits behind the local test. The walk records nothing for a Segments
    // Left of zero, which the same section ignores.
    if (chain.routed)
    {
        io->err_ptr = (embed_u16)(chain.routing_hdr + IDEMIP_IP6_RT_OFF_TYPE);
        d_owe(work, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP6_PP_ERRONEOUS_HDR, io->err_ptr);
        d_drop(work, IDEMIP_DISPATCH_DROP_IP6_ROUTING);
        d_bump(work, IDEMIP_STAT_IP6_IN_HDR_ERRORS);
        return EMBED_FALSE;
    }
    // RFC 8200 sec 4.2, over an option this node does not recognize whose two high-order bits are not
    // 00: "01 - discard the packet", "10 - discard the packet and, regardless of whether or not the
    // packet's Destination Address was a multicast address, send an ICMP Parameter Problem, Code 2",
    // "11 - discard the packet and, only if the packet's Destination Address was not a multicast
    // address, send an ICMP Parameter Problem, Code 2". The discard is the same in all three.
    if (chain.refused)
    {
        io->err_ptr = (embed_u16)chain.opt_hdr;
        // The unit of the message knows whether the destination is a group (RFC 4443 sec 2.4 (e.3)).
        if ((ip6[chain.opt_hdr] & IDEMIP_IP6_OPT_ACT_MASK) != IDEMIP_IP6_OPT_ACT_DISCARD)
        {
            d_owe(work, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP6_PP_UNREC_OPTION, io->err_ptr);
        }
        d_drop(work, IDEMIP_DISPATCH_DROP_IP6_OPTION);
        d_bump(work, IDEMIP_STAT_IP6_IN_HDR_ERRORS);
        return EMBED_FALSE;
    }
    if (chain.fragmented)
    {
        // RFC 6980 sec 5: "Nodes MUST silently ignore the following Neighbor Discovery and SEcure
        // Neighbor Discovery messages if the packets carrying them include an IPv6 Fragmentation
        // Header". The message type is readable on the fragment that carries the ICMPv6 header, which
        // is the one at Fragment Offset zero; dropping it leaves the rest of a multi-fragment message
        // with no first fragment to complete against, and an atomic fragment is refused outright.
        // The Next Header test is not measured on this line: the code generated for the chain reads
        // it once for the walk and again here, and gcov counts both against the same line, so one of
        // the two is never seen to go either way. Each of the four tests has a case beside it - a
        // fragment carrying UDP, one at a non-zero Fragment Offset, one with no octet after its
        // header, and one carrying an ICMPv6 type sec 5 does not name.
        if (chain.next_hdr == IDEMIP_IP6_NH_ICMPV6 && // GCOVR_EXCL_BR_LINE
            idemip_ip6_frag_offset_bytes(ip6 + chain.frag_hdr) == 0u && chain.offset < total_len &&
            idemip_icmp6_is_nd(ip6[chain.offset]))
        {
            d_drop(work, IDEMIP_DISPATCH_DROP_IP6_FRAG_ND);
            d_bump(work, IDEMIP_STAT_IP6_IN_DISCARDS);
            return EMBED_FALSE;
        }
        return d_ip6_frag(work, ip6, total_len, chain.frag_hdr);
    }
    io->proto = chain.next_hdr;
    io->payload_off = io->ip_off + chain.offset;
    io->payload_len = total_len - chain.offset;
    D_CTX(work)->ip6_alert = chain.alert;
    // Explicit cast narrows the offset, which is inside a packet of 16 bits of length.
    D_CTX(work)->next_hdr_off = (embed_u16)chain.next_hdr_off;

    switch (chain.next_hdr)
    {
    case IDEMIP_IP6_NH_ICMPV6:
        d_icmp6(work, ip6, total_len);
        return EMBED_FALSE;
#if IDEMIP_ENABLE_UDP
    case IDEMIP_IP6_NH_UDP:
        d_udp(work, ip6 + IDEMIP_IP6_OFF_DST, ip6 + IDEMIP_IP6_OFF_SRC, IDEMIP_IP6_VERSION, EMBED_FALSE);
        return EMBED_FALSE;
    case IDEMIP_UDPLITE_PROTO:
        d_udp(work, ip6 + IDEMIP_IP6_OFF_DST, ip6 + IDEMIP_IP6_OFF_SRC, IDEMIP_IP6_VERSION, EMBED_TRUE);
        return EMBED_FALSE;
#endif
#if IDEMIP_ENABLE_TCP
    case IDEMIP_IP6_NH_TCP:
        d_tcp(work, ip6 + IDEMIP_IP6_OFF_DST, ip6 + IDEMIP_IP6_OFF_SRC, IDEMIP_IP6_VERSION,
              idemip_ip6_traffic_class(ip6));
        return EMBED_FALSE;
#endif
#if IDEMIP_RUNS_DSLITE_IF
    case IDEMIP_DSLITE_PROTO:
        if (d_dslite(work, ip6, chain.offset, total_len))
        {
            return EMBED_FALSE;
        }
        break;
#endif
    case IDEMIP_IP6_NH_NONE:
        // RFC 8200 sec 4.7: "there is nothing following that header", and octets past it "must be ignored". The packet
        // has no fault, so it has no message and no reason, and it came to its end here.
        d_ip_deliver(work, IDEMIP_IP6_VERSION);
        return EMBED_FALSE;
    default:
        break;
    }
    // RFC 8200 sec 4, of a Next Header no module claims: "it should discard the packet and send an
    // ICMP Parameter Problem message to the source of the packet, with an ICMP Code value of 1
    // ('unrecognized Next Header type encountered') and the ICMP Pointer field containing the offset
    // of the unrecognized value within the original packet." The walk reports where it read the
    // value, so the pointer is filled before d_raw decides whether anything claims it.
    io->err_ptr = (embed_u16)chain.next_hdr_off;
    d_raw(work, ip6 + IDEMIP_IP6_OFF_DST, ip6 + IDEMIP_IP6_OFF_SRC, IDEMIP_IP6_VERSION);
    return EMBED_FALSE;
}

// RFC 8200 sec 4: the chain is walked to the upper-layer header, then RFC 1122 sec 3.1 (5) hands the
// message to the module that owns it.
// RFC 4862 sec 5.4.5, for an interface whose IPv6 is off: the node will "silently drop any IP packets received on the
// interface".
static embed_bool d_ip6_off(embed_u8 *work)
{
    embed_u8 *const netif = D_CTX(work)->netif;
    if (netif == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_NETIF_IO(netif)->if_args.index = D_IO(work)->netif;
    Netif.get(netif);
    return (embed_bool)(IDEMIP_NETIF_IO(netif)->status == IDEMIP_OK &&
                        (IDEMIP_NETIF_IO(netif)->flags & (embed_u16)IDEMIP_NETIF_FLAG_IP6_OFF) != 0u);
}

// RFC 8504 sec 5.2: "any forwarding node along an IPv6 packet's path, which forwards the packet for any reason, SHOULD
// do so regardless of any extension headers that are present."
//
// RFC 8200 sec 5: "the node must be able to accept packets as large as that link's MTU."
// RFC 9673 sec 5.1: "it MUST forward the packet normally based on the remaining Extension Header(s) after the Hop-by-
// Hop Options header."
// RFC 9673 sec 5.1: "A router MUST NOT drop a packet solely because it contains an Extension Header carrying Hop-by-Hop
// options."
// RFC 9673 sec 5.2: "it SHOULD behave in the same way specified for an unrecognized Option Type when the action bits
// are set to"
// RFC 9673 sec 5.2: "and it SHOULD skip the remaining options using the"
// RFC 9673 sec 5.2: "so that if a router is unable to process a specific Hop- by-Hop option (or is not configured to do
// so), it SHOULD behave in the same way"
// RFC 9673 sec 8: "Instead, it SHOULD behave in the same way specified for an unrecognized Option Type"
// RFC 9673 sec 5.2.1: "the router implementation SHOULD forward this packet subject to all normal policies and
// forwarding rules."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInReceives MUST be counted here."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInMcastPkts MUST be counted here."
//
// RFC 6085 sec 3: "An IPv6 node receiving an IPv6 packet with a multicast destination address and an Ethernet
// link-layer unicast address MUST NOT drop the packet as a result of the use of this form of address mapping."
static void d_ip6(embed_u8 *work, const embed_u8 *ip6, embed_word avail)
{
    DispatchIo *io = D_IO(work);
    io->ip_version = IDEMIP_IP6_VERSION;
    // Explicit cast narrows the count, which the frame length holds below 2^32. A frame can have padding after the
    // packet, so a header that is there to read gives the octets.
    embed_u32 octets = (embed_u32)avail;
    if (avail >= IDEMIP_IPV6_HDR_LEN)
    {
        const embed_u32 named = (embed_u32)IDEMIP_IPV6_HDR_LEN + (embed_u32)idemip_ip6_payload_len(ip6);
        octets = (named < octets) ? named : octets;
    }
    d_bump(work, IDEMIP_STAT_IP6_IN_RECEIVES);
    d_add(work, IDEMIP_STAT_IP6_IN_OCTETS, octets);
    if (d_ip6_off(work))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_ADDRESS);
        d_bump(work, IDEMIP_STAT_IP6_IN_DISCARDS);
        return;
    }

    // RFC 4293 sec 5 counts a short frame apart from a malformed header. ipSystemStatsInTruncatedPkts is "The number of
    // input IP datagrams discarded because the datagram frame didn't carry enough data", and ipSystemStatsInHdrErrors
    // has "version number mismatch, other format errors, hop count exceeded". So a frame with no room for the 40 octets
    // of the header is truncated, and a header that has another version is malformed.
    if (avail < IDEMIP_IPV6_HDR_LEN)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_IP6_IN_TRUNCATED_PKTS);
        return;
    }
    if (idemip_ip6_version(ip6) != IDEMIP_IP6_VERSION)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_IP6_IN_HDR_ERRORS);
        return;
    }
    // RFC 4293 sec 5 ipSystemStatsInMcastPkts is "The number of IP multicast datagrams received", and not the number
    // that this node keeps. So it comes before the decision about the destination.
    if (idemip_ip6_addr_type(idemip_ip6_dst(ip6)) == IDEMIP_IP6_TYPE_MULTICAST)
    {
        d_bump(work, IDEMIP_STAT_IP6_IN_MCAST_PKTS);
        d_add(work, IDEMIP_STAT_IP6_IN_MCAST_OCTETS, octets);
    }
    // The header and a Payload Length can pass 65535, so the sum has 32 bits.
    const embed_u32 whole_len = (embed_u32)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(ip6);
    // A Payload Length that names more octets than the frame delivered is the same truncation: the
    // frame "didn't carry enough data" for the datagram its own header describes.
    if (whole_len > avail)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_HEADER);
        d_bump(work, IDEMIP_STAT_IP6_IN_TRUNCATED_PKTS);
        return;
    }
    // Explicit cast narrows a length that the test above holds in the frame.
    const embed_word total_len = (embed_word)whole_len;
    if (d_ip6_src_invalid(work, idemip_ip6_src(ip6)))
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_SOURCE);
        d_bump(work, IDEMIP_STAT_IP6_IN_HDR_ERRORS);
        return;
    }
    const embed_bool mld = d_ip6_is_mld(ip6, total_len);
    DispatchDest dest = d_ip6_dest(work, idemip_ip6_dst(ip6), idemip_ip6_src(ip6), mld);
    if (dest == D_DEST_FORWARD)
    {
        d_forward(work, ip6, EMBED_FALSE);
        return;
    }
    if (idemip_ip6_addr_type(idemip_ip6_dst(ip6)) == IDEMIP_IP6_TYPE_MULTICAST && !mld && d_forward_group(work, ip6) &&
        dest == D_DEST_DROP)
    {
        return; // it went on, and this node is no listener of the group
    }
    if (dest == D_DEST_DROP)
    {
        d_drop(work, IDEMIP_DISPATCH_DROP_IP_ADDRESS);
        d_bump(work, IDEMIP_STAT_IP6_IN_ADDR_ERRORS);
        return;
    }
    D_CTX(work)->to_group = (dest == D_DEST_GROUP) ? EMBED_TRUE : EMBED_FALSE;
    if (d_ip6_local(work, ip6, total_len))
    {
        const embed_u8 *const whole = io->frame + io->ip_off;
        (void)d_ip6_local(work, whole, (embed_word)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(whole));
    }
}

#endif // IDEMIP_ENABLE_IPV6

// ===========================================================================
// The link layer, and the policy the tag decides nothing about
// ===========================================================================

// True when the frame goes on. A false answer has already bumped its counter and set the reason.
//
// RFC 1122 sec 2.3.3: "MUST be able to send and receive packets using RFC-894 encapsulation"
// RFC 1122 sec 2.3.3: "SHOULD be able to receive RFC-1042 packets, intermixed with RFC-894 packets"
// RFC 1812 sec 3.3.4: "a router SHOULD be willing to receive a packet as large as the maximum frame size even if that
// is larger than the MTU."
static embed_bool d_link(embed_u8 *work, embed_word *payload_off)
{
    DispatchCtx *ctx = D_CTX(work);
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;
    DispatchIfRow *row = D_IF_AT(work, io->netif);

    if (a->len < IDEMIP_ETH_HDR_LEN)
    {
        d_if_drop(work, IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_STAT_IF_IN_ERRORS);
        return EMBED_FALSE;
    }
    if (ctx->vlan == EMBED_NULL)
    {
        d_if_drop(work, IDEMIP_DISPATCH_DROP_UNBOUND, IDEMIP_STAT_IF_IN_DISCARDS);
        return EMBED_FALSE;
    }
    VlanIo *v = IDEMIP_VLAN_IO(ctx->vlan);
    v->parse_args.frame = a->frame;
    v->parse_args.len = a->len;
    Vlan.parse(ctx->vlan);
    if (v->status != IDEMIP_OK)
    {
        // A frame Vlan.parse refuses is one it could not decode: shorter than a header, or an 802.3
        // Length with no RFC 1042 LLC and SNAP headers behind it, which RFC 1122 sec 2.3.3 makes the
        // only 802.3 encapsulation a host has to receive.
        // Neither line is measured: len_field is read twice on the second of them and the compiler
        // arranges the pair as one test with two uses, so gcov counts arms that stand for the same
        // decision. Both readings have a case - a frame of eight octets, which has no type field at
        // all, and one whose type field is an 802.3 Length with no RFC 1042 headers behind it.
        // Explicit cast narrows the read to its width.
        const embed_bool len_field =
            (embed_bool)(a->len >= IDEMIP_ETH_HDR_LEN && // GCOVR_EXCL_BR_LINE
                         (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->frame + IDEMIP_ETH_OFF_TYPE,
                                               .width = MMGR_ENDIAN_16) <= (embed_u16)IDEMIP_ETH_MAX_PAYLOAD);
        d_if_drop(work, len_field ? IDEMIP_DISPATCH_DROP_ETHERTYPE : IDEMIP_DISPATCH_DROP_SHORT,
                  len_field ? IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS : IDEMIP_STAT_IF_IN_ERRORS);
        return EMBED_FALSE;
    }
    io->type = v->type;
    io->tagged = v->tagged;
    io->pcp = v->pcp;
    *payload_off = v->payload_off;
    if (!v->tagged)
    {
        return EMBED_TRUE;
    }
    io->vid = v->vid;
    // RFC 6325 sec 4.1.1: "The VLAN ID 0xFFF MUST NOT be used", and a receiver "MUST discard any
    // frame" carrying it. A value the standard forbids on the wire is a malformed frame, not a
    // membership this interface declined.
    if (v->vid_reserved)
    {
        d_if_drop(work, IDEMIP_DISPATCH_DROP_VLAN_RESERVED, IDEMIP_STAT_IF_IN_ERRORS);
        return EMBED_FALSE;
    }
    // An untagged interface accepts every frame and reads the payload behind whatever tag it has.
    if (!row->tagged)
    {
        return EMBED_TRUE;
    }
    if (v->vid == row->vid)
    {
        return EMBED_TRUE;
    }
    // A tagged interface discards a frame outside its own VLAN. RFC 2863 ifInDiscards: "chosen to be
    // discarded even though no errors had been detected". The VLAN ID rises and falls rather than
    // accumulating, so it is assigned (RFC 1155 sec 3.2.3.4) and never bumped.
    row->last_vid = v->vid;
    io->last_vid = v->vid;
    d_if_drop(work, IDEMIP_DISPATCH_DROP_VLAN_POLICY, IDEMIP_STAT_IF_IN_DISCARDS);
    return EMBED_FALSE;
}

// --- the entries -----------------------------------------------------------

void idemip_dispatch_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_DISPATCH_OFF_CTX, .val = 0,
               .bytes = IDEMIP_DISPATCH_OFF_END - IDEMIP_DISPATCH_OFF_CTX);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        D_IF_AT(work, i)->last_vid = IDEMIP_DISPATCH_VID_NONE;
    }
    DispatchCtx *ctx = D_CTX(work);
#if IDEMIP_ENABLE_TCP
    ctx->hold_desc = IDEMIP_DISPATCH_DESC_NONE;
    ctx->hold_netif = IDEMIP_DISPATCH_NETIF_NONE;
#endif
    ctx->ready = DISPATCH_READY;
    D_IO(work)->status = IDEMIP_OK;
}

void idemip_dispatch_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *io = D_IO(work);
    io->status = IDEMIP_ERR;
    if (!d_ready(work))
    {
        return;
    }
    DispatchCtx *ctx = D_CTX(work);
    const DispatchBindArgs *b = &io->bind_args;
    ctx->stats = b->stats;
    ctx->netif = b->netif;
    ctx->loopif = b->loopif;
    ctx->vlan = b->vlan;
#if IDEMIP_ENABLE_IPV4
    ctx->arp = b->arp;
    ctx->ip4_addr = b->ip4_addr;
    ctx->ip4_reass = b->ip4_reass;
    ctx->icmp_in = b->icmp_in;
    ctx->igmp = b->group.igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    ctx->ip6_addr = b->ip6_addr;
    ctx->ip6_reass = b->ip6_reass;
    ctx->icmp6_in = b->icmp6_in;
    ctx->mld6 = b->group.mld6;
#endif
#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
    ctx->raw_pcb = b->raw_pcb;
#if IDEMIP_ENABLE_ICMP_PROBE
    ctx->icmp_probe = b->icmp_probe;
#endif
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
    ctx->output = b->output;
#if IDEMIP_ENABLE_FORWARD
    ctx->forward = b->forward;
#endif
#if IDEMIP_RUNS_QUERIER
    ctx->querier = b->group.querier;
#endif
#endif
#if IDEMIP_RUNS_RESOLVER
    ctx->resolver = b->resolver;
#endif
#if IDEMIP_RUNS_SIXRD_IF
    ctx->sixrd = b->sixrd;
#endif
#if IDEMIP_ENABLE_UDP
    ctx->udp_pcb = b->udp.pcb;
    ctx->udplite = b->udp.lite;
#if IDEMIP_RUNS_UDP_GROUPS
    ctx->udp_group = b->udp.group;
#endif
#endif
#if IDEMIP_ENABLE_TCP
    ctx->tcp_pcb = b->tcp.pcb;
    ctx->tcp_in = b->tcp.in;
    ctx->tcp_isn = b->tcp.isn;
#if IDEMIP_ENABLE_IP_OUTPUT
    ctx->tcp_out = b->tcp.out;
#endif
#if IDEMIP_ENABLE_TCP_AO
    ctx->tcp_ao = b->tcp.ao;
#endif
#endif
    io->status = IDEMIP_OK;
}

// An interface is a member of one VLAN or of none. RFC 6325 sec 4.1.1 runs the usable range 0x001
// through 0xFFE, so a membership outside it names no VLAN and is refused.
void idemip_dispatch_if_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *io = D_IO(work);
    io->status = IDEMIP_ERR;
    if (!d_ready(work) || io->if_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    if (io->if_args.tagged && (io->if_args.vid < IDEMIP_VLAN_VID_FIRST || io->if_args.vid > IDEMIP_VLAN_VID_LAST))
    {
        return;
    }
    DispatchIfRow *row = D_IF_AT(work, io->if_args.index);
    row->dma = io->if_args.dma;
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
    row->ndp = io->if_args.ndp;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    row->ip4_config = io->if_args.ip4_config;
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    row->ip6_config = io->if_args.ip6_config;
#endif
#if IDEMIP_RUNS_DSLITE_IF
    row->dslite = io->if_args.dslite;
#endif
    row->vid = io->if_args.vid;
    row->tagged = (embed_u8)(io->if_args.tagged ? 1u : 0u);
    row->switches = (embed_u8)(io->if_args.no_unreachable ? D_IF_NO_UNREACHABLE : 0u);
    row->switches |= (embed_u8)(io->if_args.no_redirect ? D_IF_NO_REDIRECT : 0u);
#if IDEMIP_ENABLE_IPV4
    row->switches |= (embed_u8)(io->if_args.ignore_echo ? D_IF_IGNORE_ECHO : 0u);
    row->switches |= (embed_u8)(io->if_args.directed_broadcast ? D_IF_DIRECTED : 0u);
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    row->switches |= (embed_u8)(io->if_args.source_routing ? D_IF_SOURCE_ROUTING : 0u);
    row->switches |= (embed_u8)(io->if_args.echo_options ? D_IF_ECHO_OPTIONS : 0u);
#endif
#if IDEMIP_ENABLE_IPV4 && (IDEMIP_ENABLE_IRDP_ROUTER || IDEMIP_ENABLE_IRDP_HOST)
    row->switches |= (embed_u8)(io->if_args.router_discovery ? D_IF_ROUTER_DISCOVERY : 0u);
#endif
    io->status = IDEMIP_OK;
}

void idemip_dispatch_if_get(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *io = D_IO(work);
    io->status = IDEMIP_ERR;
    if (!d_ready(work) || io->if_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    const DispatchIfRow *row = D_IF_AT(work, io->if_args.index);
    io->netif = io->if_args.index;
    io->vid = row->vid;
    io->tagged = (embed_bool)(row->tagged != 0u);
    io->last_vid = row->last_vid;
    io->status = IDEMIP_OK;
}

// Walk one frame through the interface step, then give it to IP or ARP.
static void d_frame(embed_u8 *work)
{
    DispatchIo *io = D_IO(work);
    const DispatchInputArgs *a = &io->input_args;
    embed_word payload_off = IDEMIP_ETH_OFF_PAYLOAD;
    const embed_bool taken = d_link(work, &payload_off);
    d_if_octets(work);
    if (!taken)
    {
        return;
    }
    io->ip_off = payload_off;
    const embed_word avail = a->len - payload_off;
    (void)avail; // a build with no IP does not read it

    switch (io->type)
    {
#if IDEMIP_ENABLE_IPV4
    case IDEMIP_ETHERTYPE_IPV4:
        d_if_deliver(work);
#if IDEMIP_RUNS_SIXRD_IF || IDEMIP_RUNS_DSLITE_IF
        D_CTX(work)->inner = EMBED_NULL;
#endif
        d_ip4(work, a->frame + payload_off, avail);
#if IDEMIP_RUNS_SIXRD_IF
        if (D_CTX(work)->inner != EMBED_NULL)
        {
            d_ip6(work, D_CTX(work)->inner, D_CTX(work)->inner_len);
        }
#endif
        return;
    case IDEMIP_ETHERTYPE_ARP:
        d_if_deliver(work);
        d_arp(work, a->frame + payload_off, avail);
        return;
#endif
#if IDEMIP_ENABLE_IPV6
    case IDEMIP_ETHERTYPE_IPV6:
        d_if_deliver(work);
#if IDEMIP_RUNS_SIXRD_IF || IDEMIP_RUNS_DSLITE_IF
        D_CTX(work)->inner = EMBED_NULL;
#endif
        d_ip6(work, a->frame + payload_off, avail);
#if IDEMIP_RUNS_DSLITE_IF
        if (D_CTX(work)->inner != EMBED_NULL)
        {
            d_ip4(work, D_CTX(work)->inner, D_CTX(work)->inner_len);
        }
#endif
        return;
#endif
    default:
        break;
    }
    // RFC 2863 sec 6 ifInUnknownProtos: "discarded because of an unknown or unsupported protocol". The frame has no
    // fault, and no unit here takes its protocol.
    d_if_drop(work, IDEMIP_DISPATCH_DROP_ETHERTYPE, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS);
}

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT

#if IDEMIP_ENABLE_IPV4

// The ICMPv4 message that this datagram gets, to the send path. The unit that built it has its addresses and its TOS.
//
// RFC 1812 sec 4.2.2.1: "This reversed source route MUST be inserted into datagrams they originate"
// RFC 8335 sec 4: "when a node receives an ICMPv4 Extended Echo Request, it MUST format an ICMP Extended Echo Reply as
// follows:"
static void d_send4(embed_u8 *work)
{
    DispatchCtx *const ctx = D_CTX(work);
    const DispatchIo *const io = D_IO(work);
    const embed_u8 *const ip4 = io->frame + io->ip_off;
    const IcmpInIo *const ic = IDEMIP_ICMP_IN_IO(ctx->icmp_in);
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
    OutputSend4Args args = {.payload = io->input_args.out,
                            .dst = ic->dst,
                            .src = ic->src,
                            // Explicit cast narrows the length, which the 16 bits of an IPv4 Total Length bound
                            .payload_len = (embed_u16)io->out_len,
                            .proto = IDEMIP_IP4_PROTO_ICMP,
                            .tos = ic->tos,
                            .netif = (embed_u8)IDEMIP_OUTPUT_NETIF_ANY};
#if IDEMIP_ENABLE_ICMP_PROBE
    if ((io->act & IDEMIP_DISPATCH_ACT_PROBE) != 0u)
    {
        args.dst = idemip_ip4_src(ip4);
        args.src = idemip_ip4_dst(ip4);
        args.tos = 0u;
        args.ttl = 255u;
        args.df = EMBED_TRUE;
    }
#endif
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    args.route = &io->return_route;
#endif
#if IDEMIP_ENABLE_IP4_SECURITY
    // RFC 1108 sec 2.8.1: "A Basic Security Option is included in the response datagram with Clearance Level set to
    // PORT-LEVEL-MIN and Protection Authority Flags set to PORT-AUTHORITY-ERROR." Each other answer has the label of
    // the datagram that it answers.
    args.label = io->label;
#if IDEMIP_ENABLE_ICMP_ERRORS
    args.label_error = (embed_bool)(ctx->owed && ctx->owed_label);
#endif
#endif
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    // RFC 1122 sec 3.2.2.6 has the options of a request in its reply. An error is no reply.
    embed_bool reply = (embed_bool)((D_IF_AT(work, io->netif)->switches & D_IF_ECHO_OPTIONS) != 0u);
#if IDEMIP_ENABLE_ICMP_ERRORS
    reply = (embed_bool)(reply && !ctx->owed);
#endif
    args.request = reply ? ip4 : EMBED_NULL;
    args.stamped = ctx->stamped;
#endif
    // RFC 3927 sec 3.2: a link-local address is one host on each link, so its answer goes by the link of the question.
    if ((args.dst & D_LINK_LOCAL_MASK) == D_LINK_LOCAL)
    {
        args.netif = io->netif;
    }
    send->now_ms = io->input_args.now_ms;
    send->send4_args = args;
    Output.send4(ctx->output);
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// The ICMPv6 message that this packet gets, to the send path.
//
// RFC 8335 sec 4: "When a node receives an ICMPv6 Extended Echo Request, it MUST format an ICMPv6 Extended Echo Reply
// as follows:"
static void d_send6(embed_u8 *work)
{
    DispatchCtx *const ctx = D_CTX(work);
    const DispatchIo *const io = D_IO(work);
    const Icmp6InIo *const ic = IDEMIP_ICMP6_IN_IO(ctx->icmp6_in);
    embed_u8 hop_limit = 0u;
#if IDEMIP_ENABLE_ICMP_PROBE
    if ((io->act & IDEMIP_DISPATCH_ACT_PROBE) != 0u)
    {
        hop_limit = 255u;
    }
#endif
    const embed_bool ended = d_is_ended(io->input_args.out[0], io->input_args.out[1]);
    embed_u8 netif = ended ? io->netif : d_zone6(work, ic->dst);
#if IDEMIP_ENABLE_FORWARD
    // RFC 4861 sec 4.5 has a Redirect go to a neighbor from the link-local address, with a Hop Limit of 255.
    if (io->input_args.out[0] == (embed_u8)IDEMIP_ICMP6_REDIRECT)
    {
        hop_limit = 255u;
        netif = io->netif;
    }
#endif
    // The source can be a result of the send path, and the destination can be in the frame of a packet that it gave
    // back. The next call writes over both.
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = src, .src = ic->src, .bytes = EMBED_SIZEOF(src));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = ic->dst, .bytes = EMBED_SIZEOF(dst));
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
    send->now_ms = io->input_args.now_ms;
    send->send6_args = (OutputSend6Args){.payload = io->input_args.out,
                                         .dst = dst,
                                         .src = src,
                                         // Explicit cast narrows the length, which one row of the send path bounds
                                         .payload_len = (embed_u16)io->out_len,
                                         .proto = IDEMIP_IP6_NH_ICMPV6,
                                         .netif = netif,
                                         .hop_limit = hop_limit,
                                         .neighbor = ended};
    Output.send6(ctx->output);
}

#endif // IDEMIP_ENABLE_IPV6

static void d_send(embed_u8 *work)
{
    const DispatchCtx *const ctx = D_CTX(work);
    DispatchIo *const io = D_IO(work);
    if (ctx->output == EMBED_NULL || (io->act & IDEMIP_DISPATCH_ACT_SEND) == 0u)
    {
        return;
    }
#if IDEMIP_ENABLE_IPV4
    if (io->ip_version == IDEMIP_IP4_VERSION)
    {
        d_send4(work);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (io->ip_version == IDEMIP_IP6_VERSION)
    {
        d_send6(work);
    }
#endif
    // The message does not come again, so one that finds each row in use is a discard of IP. RFC 4293 sec 5 has
    // icmpStatsOutErrors without the "errors discovered outside the ICMP layer".
    if (IDEMIP_OUTPUT_IO(ctx->output)->status == IDEMIP_BUSY)
    {
        d_bump(work, d_ip_ctr(io->ip_version, IDEMIP_STAT_IP4_OUT_REQUESTS, IDEMIP_STAT_IP6_OUT_REQUESTS));
        d_bump(work, d_ip_ctr(io->ip_version, IDEMIP_STAT_IP4_OUT_DISCARDS, IDEMIP_STAT_IP6_OUT_DISCARDS));
        d_bump(work, d_ip_ctr(io->ip_version, IDEMIP_STAT_ICMP4_OUT_MSGS, IDEMIP_STAT_ICMP6_OUT_MSGS));
        d_icmp_type(work, io->ip_version, io->input_args.out[0], EMBED_TRUE);
    }
    io->act &= ~(embed_u32)(IDEMIP_DISPATCH_ACT_SEND | IDEMIP_DISPATCH_ACT_PROBE);
    io->out_len = 0u;
}

#endif // (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT

#if IDEMIP_ENABLE_ICMP_ERRORS && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

// The datagram in hand is one of another host, so the message about it is one of a router.
static embed_bool d_is_forwarded(embed_u8 *work)
{
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    return D_CTX(work)->forwarded;
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// The message was built, or the unit that builds it refused. A refusal by one of its rules is silent. One for want of
// room is a message that ICMP did not send, which RFC 4293 sec 5 has in icmpStatsOutErrors.
static void d_owed_done(embed_u8 *work, embed_u8 ip_version, embed_word out_len, embed_bool no_room)
{
    if (out_len != 0u)
    {
        D_IO(work)->out_len = out_len;
        D_IO(work)->act |= IDEMIP_DISPATCH_ACT_SEND;
        d_icmp_out(work, ip_version, D_CTX(work)->owed_type);
    }
    else if (no_room)
    {
        d_bump(work, d_ip_ctr(ip_version, IDEMIP_STAT_ICMP4_OUT_ERRORS, IDEMIP_STAT_ICMP6_OUT_ERRORS));
    }
}

#if IDEMIP_ENABLE_IPV4
#if IDEMIP_ENABLE_IP4_SECURITY
// The label of the message goes in its 576 octets too, so it takes its octets from the quote. A datagram that waited
// for its other fragments has no label in the result yet.
static embed_word d_label_room(embed_u8 *work, const embed_u8 *ip4, embed_word room)
{
    const Ip4SecurityPort *const port = d_security_port(work);
    if (port == EMBED_NULL)
    {
        return room;
    }
    Ip4SecurityLabel label = {.authority = port->authority_error, .level = port->level_min};
    if (!D_CTX(work)->owed_label)
    {
        embed_u8 problem = 0u;
        const Ip4SecurityReadArgs args = {.hdr = ip4, .port = port, .label = &label, .problem = &problem};
        (void)ip4_security.read(&args);
        D_IO(work)->label = label;
    }
    const embed_word most = IDEMIP_ICMP4_ERR_DATAGRAM_MAX - IDEMIP_IPV4_HDR_LEN;
    // The options take 40 octets at most, and the limit is 576.
    embed_word left = most - ip4_security.len(&label);
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    left -= ip4_source_route.len(&D_IO(work)->return_route);
#endif
    return (room < left) ? room : left;
}
#endif

// RFC 1812 sec 5.2.7.2: "The source address used in the ICMP Redirect MUST belong to the same logical (sub)net as the
// destination address."
static void d_send_owed4(embed_u8 *work, const embed_u8 *ip4, embed_u8 *out, embed_word out_cap)
{
    DispatchCtx *const ctx = D_CTX(work);
    const DispatchInputArgs *const a = &D_IO(work)->input_args;
    if (ctx->icmp_in == EMBED_NULL)
    {
        return;
    }
    const embed_bool problem = (embed_bool)(ctx->owed_type == (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM);
    const embed_bool cut = (embed_bool)(problem && ctx->owed_word == D_CUT_WORD);
    embed_word room = out_cap;
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // RFC 1812 sec 4.3.2.6 has the message go back by the source route. sec 4.3.2.3 has the whole of it in 576 octets,
    // so the option takes its octets from the quote. Explicit cast narrows the pointer, the top octet of the word.
    Ip4SourceRoute *const route = &D_IO(work)->return_route;
    ip4_source_route.back(ip4, problem ? (embed_u8)(ctx->owed_word >> IDEMIP_ICMP_POINTER_SHIFT) : 0u, route);
    const embed_word most = IDEMIP_ICMP4_ERR_DATAGRAM_MAX - IDEMIP_IPV4_HDR_LEN - ip4_source_route.len(route);
    room = (room < most) ? room : most;
#endif
    const embed_u32 mask =
        d_netif_near(work, D_IO(work)->netif, idemip_ip4_dst(ip4)) ? IDEMIP_NETIF_IO(ctx->netif)->netmask : 0u;
#if IDEMIP_ENABLE_IP4_SECURITY
    room = d_label_room(work, ip4, room);
#endif
    IcmpInIo *const ic = IDEMIP_ICMP_IN_IO(ctx->icmp_in);
    ic->err_args = (IcmpInErrArgs){.datagram = ip4,
                                   .len = cut ? a->len - D_IO(work)->ip_off : idemip_ip4_total_len(ip4),
                                   .out = out,
                                   .out_cap = room,
                                   .if_mask = mask,
                                   .word = ctx->owed_word,
                                   .now_ms = a->now_ms,
                                   .type = ctx->owed_type,
                                   .code = ctx->owed_code,
                                   .link_bcast = idemip_eth_is_broadcast(idemip_eth_dst(a->frame)),
                                   .forwarded = d_is_forwarded(work)};
    IcmpIn.error(ctx->icmp_in);
    d_owed_done(work, IDEMIP_IP4_VERSION, (ic->status == IDEMIP_OK) ? ic->out_len : 0u,
                (embed_bool)(ic->suppress == IDEMIP_ICMP_IN_SUPPRESS_NONE));
}
#endif

#if IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
// RFC 4861 sec 8.2: the Redirect of a router, from the link-local address of the interface that the packet came by.
//
// RFC 4861 sec 8.3: "A host MUST NOT send Redirect messages."
// RFC 8504 sec 5.4: "Routers MUST support the sending of Redirects, though not necessarily for every individual packet
// (e.g., due to rate limiting)."
static void d_send_redirect6(embed_u8 *work, const embed_u8 *ip6, embed_u8 *out, embed_word out_cap)
{
    DispatchCtx *const ctx = D_CTX(work);
    const ForwardIo *const fw = IDEMIP_FORWARD_IO(ctx->forward);
    Icmp6InIo *const ic = IDEMIP_ICMP6_IN_IO(ctx->icmp6_in);
    ic->redirect_args = (Icmp6InRedirectArgs){.packet = ip6,
                                              .len = (embed_word)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(ip6),
                                              .out = out,
                                              .out_cap = out_cap,
                                              .src = d_ip6_first(work, EMBED_TRUE),
                                              .target = fw->owed_target,
                                              .target_ll = fw->owed_target_ll,
                                              .now_ms = D_IO(work)->input_args.now_ms};
    Icmp6In.redirect(ctx->icmp6_in);
    d_owed_done(work, IDEMIP_IP6_VERSION, (ic->status == IDEMIP_OK) ? ic->out_len : 0u,
                (embed_bool)(ic->suppress == IDEMIP_ICMP6_IN_SUPPRESS_NONE));
}
#endif

static void d_send_owed6(embed_u8 *work, const embed_u8 *ip6, embed_u8 *out, embed_word out_cap)
{
    DispatchCtx *const ctx = D_CTX(work);
    const DispatchInputArgs *const a = &D_IO(work)->input_args;
    // RFC 4443 sec 2.2 (a) has the address that the packet came to as the source, and (b) one of this node for a group.
    // A node with no such address has none for (b), and no message then goes. The group bit of the link
    // address is in a broadcast address too, and sec 2.4 (e.4) and (e.5) have the same rule for the two.
    const embed_bool foreign = (embed_bool)(ctx->to_group || d_is_forwarded(work));
    const embed_u8 *const own = foreign ? d_ip6_answer(work, ip6) : d_ip6_own(work);
    const embed_u8 *const if_addr = (own != EMBED_NULL || foreign) ? own : idemip_ip6_dst(ip6);
    if (ctx->icmp6_in == EMBED_NULL)
    {
        return;
    }
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    if (ctx->owed_type == (embed_u8)IDEMIP_ICMP6_REDIRECT)
    {
        d_send_redirect6(work, ip6, out, out_cap);
        return;
    }
#endif
    if (if_addr == EMBED_NULL)
    {
        return;
    }
    Icmp6InIo *const ic = IDEMIP_ICMP6_IN_IO(ctx->icmp6_in);
    ic->err_args = (Icmp6InErrArgs){.invoking = ip6,
                                    .len = (embed_word)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(ip6),
                                    .out = out,
                                    .out_cap = out_cap,
                                    .if_addr = if_addr,
                                    .word = ctx->owed_word,
                                    .now_ms = a->now_ms,
                                    .type = ctx->owed_type,
                                    .code = ctx->owed_code,
                                    .link_mcast = (embed_bool)(idemip_eth_dst(a->frame)[0] & 1u),
                                    .dst_local_unicast = (embed_bool)!foreign};
    Icmp6In.error(ctx->icmp6_in);
    d_owed_done(work, IDEMIP_IP6_VERSION, (ic->status == IDEMIP_OK) ? ic->out_len : 0u,
                (embed_bool)(ic->suppress == IDEMIP_ICMP6_IN_SUPPRESS_NONE));
}
#endif

// The switch that holds a message of this type back, or 0. Type 3 of ICMPv4 and type 1 of ICMPv6 are the Destination
// Unreachable. RFC 8504 sec 5.4: "The sending of Redirects SHOULD be disabled by default on routers intended to be
// deployed on core networks."
//
// RFC 4443 sec 3.1: "it is recommended that implementations SHOULD allow sending of ICMP destination unreachable
// messages to be disabled, preferably on a per-interface basis."
static embed_u8 d_owed_switch(embed_u8 ip_version, embed_u8 type)
{
    const embed_bool six = (embed_bool)(ip_version == 6u);
    if (type == (six ? 1u : 3u))
    {
        return D_IF_NO_UNREACHABLE;
    }
    return (type == (six ? 137u : 5u)) ? D_IF_NO_REDIRECT : 0u;
}

// The ICMP error of the drop, about the datagram of the result.
static void d_send_owed(embed_u8 *work)
{
    const DispatchIo *const io = D_IO(work);
    if ((D_IF_AT(work, io->netif)->switches & d_owed_switch(io->ip_version, D_CTX(work)->owed_type)) != 0u)
    {
        return;
    }
    // With no buffer the unit gets one of no octets, so its rules still say whether there was a message to send.
    embed_u8 *const out = (io->input_args.out != EMBED_NULL) ? io->input_args.out : D_WHOLE(work);
    const embed_word out_cap = (io->input_args.out != EMBED_NULL) ? io->input_args.out_cap : 0u;
    const embed_u8 *const datagram = io->frame + io->ip_off;
#if IDEMIP_ENABLE_IPV6
    if (io->ip_version == IDEMIP_IP6_VERSION)
    {
        d_send_owed6(work, datagram, out, out_cap);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (io->ip_version == IDEMIP_IP4_VERSION)
    {
        d_send_owed4(work, datagram, out, out_cap);
    }
#endif
}

// Where the datagram of a retained frame starts, or the length of the frame where no whole one is in it.
static embed_word d_retained(embed_u8 *work)
{
    DispatchIo *const io = D_IO(work);
    const DispatchInputArgs *const a = &io->input_args;
    VlanIo *const link = IDEMIP_VLAN_IO(D_CTX(work)->vlan);
    link->parse_args.frame = a->frame;
    link->parse_args.len = a->len;
    Vlan.parse(D_CTX(work)->vlan);
    if (link->status != IDEMIP_OK)
    {
        return a->len;
    }
    const embed_u8 *const datagram = a->frame + link->payload_off;
    const embed_word avail = a->len - link->payload_off;
    (void)avail; // a build with no IP does not read it
    // The header and a Payload Length can pass 65535, so the length has 32 bits. A frame of no IP version has no
    // datagram.
    embed_u32 named = 0xFFFFFFFFu;
#if IDEMIP_ENABLE_IPV4
    if (link->type == IDEMIP_ETHERTYPE_IPV4 && avail >= IDEMIP_IPV4_HDR_LEN)
    {
        io->ip_version = IDEMIP_IP4_VERSION;
        named = idemip_ip4_total_len(datagram);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (link->type == IDEMIP_ETHERTYPE_IPV6 && avail >= IDEMIP_IPV6_HDR_LEN)
    {
        io->ip_version = IDEMIP_IP6_VERSION;
        named = (embed_u32)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(datagram);
    }
#endif
    return (named <= avail) ? link->payload_off : a->len;
}

// An ICMP error of each version.
typedef struct
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 type4;
    embed_u8 code4;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 type6;
    embed_u8 code6;
#endif
} DispatchError;

// The error about the datagram of a frame that came before this call.
static void d_error_about(embed_u8 *work, const DispatchError *error, embed_bool forwarded)
{
    DispatchIo *const io = D_IO(work);
    d_reset(io);
    io->status = IDEMIP_ERR;
    const DispatchInputArgs *const a = &io->input_args;
    if (!d_ready(work) || D_CTX(work)->vlan == EMBED_NULL || a->frame == EMBED_NULL || a->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    io->netif = a->netif;
    io->frame = a->frame;
    io->desc = a->desc;
    io->ip_off = d_retained(work);
    if (io->ip_off == a->len)
    {
        return;
    }
    io->status = IDEMIP_OK;
    embed_u8 type = 0u;
    embed_u8 code = 0u;
#if IDEMIP_ENABLE_IPV4
    if (io->ip_version == IDEMIP_IP4_VERSION)
    {
        type = error->type4;
        code = error->code4;
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (io->ip_version == IDEMIP_IP6_VERSION)
    {
        type = error->type6;
        code = error->code6;
        D_CTX(work)->to_group =
            (embed_bool)(idemip_ip6_addr_type(idemip_ip6_dst(io->frame + io->ip_off)) == IDEMIP_IP6_TYPE_MULTICAST);
    }
#endif
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    D_CTX(work)->forwarded = forwarded;
#else
    (void)forwarded;
#endif
    d_owe(work, type, code, 0u);
    d_send_owed(work);
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
    d_send(work);
#endif
}

// RFC 1122 sec 3.3.2 and RFC 8200 sec 4.5: the timer ended the reassembly of the datagram that this fragment is of. The
// unit of the message refuses one about a fragment that is not the first.
void idemip_dispatch_time_exceeded(embed_u8 *work)
{
    static const DispatchError error = {
#if IDEMIP_ENABLE_IPV4
        .type4 = (embed_u8)IDEMIP_ICMP_TIME_EXCEEDED,
        .code4 = (embed_u8)IDEMIP_ICMP_TE_REASSEMBLY,
#endif
#if IDEMIP_ENABLE_IPV6
        .type6 = (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED,
        .code6 = (embed_u8)IDEMIP_ICMP6_TE_REASSEMBLY,
#endif
    };
    if (!work)
    {
        return;
    }
    d_error_about(work, &error, EMBED_FALSE);
}

#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
// RFC 1812 sec 4.3.3.1 has Host Unreachable for a destination that the last router finds no hardware address of, and
// RFC 4861 sec 7.2.2 has Address Unreachable.
//
// RFC 1812 sec 5.2.7.1: "Routers MUST use Host Unreachable or Destination Host Unknown codes whenever other hosts on
// the same destination network might be reachable"
void idemip_dispatch_undelivered(embed_u8 *work)
{
    static const DispatchError error = {
#if IDEMIP_ENABLE_IPV4
        .type4 = (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE,
        .code4 = (embed_u8)IDEMIP_ICMP_DU_HOST,
#endif
#if IDEMIP_ENABLE_IPV6
        .type6 = (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE,
        .code6 = (embed_u8)IDEMIP_ICMP6_DU_ADDR_UNREACH,
#endif
    };
    if (!work)
    {
        return;
    }
    d_error_about(work, &error, EMBED_TRUE);
}
#endif

#endif // IDEMIP_ENABLE_ICMP_ERRORS

void idemip_dispatch_input(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *io = D_IO(work);
    d_reset(io);
    io->status = IDEMIP_ERR;
    if (!d_ready(work))
    {
        return;
    }
    const DispatchInputArgs *a = &io->input_args;
    if (a->frame == EMBED_NULL || a->len == 0u || a->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    io->netif = a->netif;
    io->frame = a->frame;
    io->desc = a->desc;
    io->status = IDEMIP_OK;
    D_CTX(work)->counted = a->again;
    io->input_args.again = EMBED_FALSE;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    D_CTX(work)->stamped = EMBED_FALSE;
#endif
#if IDEMIP_ENABLE_ICMP_ERRORS && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
    D_CTX(work)->owed = EMBED_FALSE;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    D_CTX(work)->owed_label = EMBED_FALSE;
#endif
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    D_CTX(work)->forwarded = EMBED_FALSE;
#endif
#endif
    d_frame(work);
#if IDEMIP_ENABLE_ICMP_ERRORS && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
    if (D_CTX(work)->owed)
    {
        d_send_owed(work);
    }
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
    d_send(work);
#endif
#if IDEMIP_ENABLE_TCP
    d_stream(work);
#endif
    D_CTX(work)->counted = EMBED_FALSE;
    io->input_args.copy = EMBED_FALSE;
}

#if IDEMIP_RUNS_UDP_GROUPS

// The datagram of the last call, to the next binding of its group. The results of the walk stay, and the ones of the
// delivery are of this binding. The options are read again, because a binding that took a fragment wrote over them.
void idemip_dispatch_udp_next(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *const io = D_IO(work);
    const embed_bool more = (embed_bool)(d_ready(work) && (io->act & IDEMIP_DISPATCH_ACT_MORE) != 0u);
    io->status = IDEMIP_ERR;
    io->act = 0u;
    if (!more)
    {
        return;
    }
    io->drop = IDEMIP_DISPATCH_DROP_NONE;
    io->pcb_kind = IDEMIP_DISPATCH_PCB_NONE;
    io->pcb = 0u;
    io->out_len = 0u;
    io->udp = EMBED_NULL;
#if IDEMIP_ENABLE_UDP_OPTIONS
    mmgr_buf_zero(&io->udp_datagram_options, EMBED_SIZEOF(io->udp_datagram_options));
    mmgr_buf_zero(&io->udp_fragment_options, EMBED_SIZEOF(io->udp_fragment_options));
    io->udp_tsval_min = 0u;
    io->udp_tsecr_min = 0u;
    if (!D_CTX(work)->udp.lite)
    {
        const UdpOptionsReadArgs again = {.udp = io->frame + io->payload_off, .len = io->payload_len};
        (void)udp_options.read(&again, &io->udp_datagram_options);
    }
#endif
    d_udp_give(work, D_CTX(work)->udp.next);
    io->status = IDEMIP_OK;
}

#endif

#if IDEMIP_ENABLE_TCP

// RFC 9293 sec 3.10.7.4: "Segments with higher beginning sequence numbers SHOULD be held for later
// processing (SHLD-31)." This is that later processing: the head of the out-of-order queue is
// delivered once RCV.NXT has reached it, RCV.NXT advances over it, and the entry is freed.
//
// The descriptor the delivery names stays pinned until the call after, so the caller reads the
// octets between the two calls.
void idemip_dispatch_tcp_deliver(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *io = D_IO(work);
    d_reset(io);
    io->status = IDEMIP_ERR;
    if (!d_ready(work))
    {
        return;
    }
    DispatchCtx *ctx = D_CTX(work);
    if (ctx->tcp_pcb == EMBED_NULL || io->tcp_args.pcb >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    d_unpin(work, ctx->hold_netif, ctx->hold_desc);
    ctx->hold_desc = IDEMIP_DISPATCH_DESC_NONE;
    ctx->hold_netif = IDEMIP_DISPATCH_NETIF_NONE;

    embed_u16 pcb = io->tcp_args.pcb;
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
    tp->pcb_args.index = pcb;
    TcpPcb.load(ctx->tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        return;
    }
    io->pcb_kind = IDEMIP_DISPATCH_PCB_TCP;
    io->pcb = pcb;
    io->netif = D_PCB_AT(work, pcb)->netif;
    if (tp->info.ooseq == IDEMIP_TCP_PCB_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_u32 rcv_nxt = tp->vars.rcv_nxt;
    embed_u16 head = tp->info.ooseq;
    tp->held.args.index = head;
    TcpOos.load(ctx->tcp_pcb);
    // Not measured: head is the TCB's own ooseq pointer, which tcp_pcb threads only through entries
    // it allocated and clears when the last one is freed. The test is written because the index came
    // out of one call and went into another.
    if (tp->status != IDEMIP_OK) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    TcpPcbOosInfo held = tp->held.info;
    if (d_seq_from(held.seq, rcv_nxt) != 0u && d_seq_from(held.seq, rcv_nxt) < 0x80000000u)
    {
        // The head begins above RCV.NXT, so the gap in front of it is not filled yet.
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_u32 skip = d_seq_from(rcv_nxt, held.seq);
    io->desc = held.desc;
    io->text_seq = rcv_nxt;
    // RFC 9293 sec 3.10.7.4 processes only the new part of a segment that straddles RCV.NXT. The hold
    // tested only the first octet against the window. The window that remains can thus end before the
    // last octet. The delivery takes what the window holds, and the sender sends the rest again.
    embed_u32 take = (skip < (embed_u32)held.len) ? (embed_u32)held.len - skip : 0u;
    if (take > tp->vars.rcv_wnd)
    {
        take = tp->vars.rcv_wnd;
    }
    if (take != 0u)
    {
        // Explicit cast narrows the offset, which the frame length holds below IDEMIP_DMA_FRAME_MAX
        io->text_off = (embed_u16)(held.offset + skip);
        // Explicit cast narrows the length, which the 16 bits of TcpPcbOosInfo::len bound
        io->text_len = (embed_u16)take;
        // RFC 9293 sec 3.10.7.4: RCV.NXT moves over the data that the delivery accepts, and RCV.WND
        // gets smaller by the same count. The sum of the two thus stays the same.
        idemip_tcp_rcv_advance(&tp->vars, take);
        tp->vars.rcv_wnd -= take;
        tp->pcb_args.index = pcb;
        TcpPcb.store(ctx->tcp_pcb);
        io->act |= IDEMIP_DISPATCH_ACT_DELIVER | IDEMIP_DISPATCH_ACT_TCP;
        D_PCB_AT(work, pcb)->ack_owed = 1u;
        io->act |= IDEMIP_DISPATCH_ACT_ACK_OWED;
    }
    tp->held.args.index = head;
    TcpOos.free(ctx->tcp_pcb);
    ctx->hold_desc = held.desc;
    ctx->hold_netif = IDEMIP_DISPATCH_DESC_NETIF(held.desc);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.10.7.4 (MUST-58, MUST-59). One acknowledgment per connection per batch, of the
// sec 3.10.7.4 seventh form "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>". RFC 3168 sec 6.1.3: the receiver
// "continues to set the ECN-Echo flag in all the ACK packets it sends ... until it receives a CWR
// packet", so this acknowledgment carries the echo that the connection owes.
void idemip_dispatch_tcp_ack(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *io = D_IO(work);
    d_reset(io);
    io->status = IDEMIP_ERR;
    if (!d_ready(work))
    {
        return;
    }
    DispatchCtx *ctx = D_CTX(work);
    if (ctx->tcp_pcb == EMBED_NULL)
    {
        return;
    }
    io->status = IDEMIP_BUSY;
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        DispatchPcbRow *row = D_PCB_AT(work, i);
        if (row->ack_owed == 0u)
        {
            continue;
        }
        row->ack_owed = 0u;
        TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(ctx->tcp_pcb);
        tp->pcb_args.index = i;
        TcpPcb.load(ctx->tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            continue; // the connection closed between the segment and the flush
        }
        io->pcb_kind = IDEMIP_DISPATCH_PCB_TCP;
        io->pcb = i;
        io->netif = row->netif;
        io->reply.seq = tp->vars.snd_nxt;
        io->reply.ack = tp->vars.rcv_nxt;
        const embed_u16 echo = (embed_u16)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_ECE_OWED);
        io->reply.flags =
            ((tp->ctl.flags & echo) == echo) ? (embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE) : (embed_u16)IDEMIP_TCP_ACK;
#if IDEMIP_ENABLE_TCP_ACCECN
        // RFC 9768 sec 3.2.2. The field is zero in each other mode.
        io->reply.flags |= IDEMIP_TCP_ACE_FLAGS(tcp_accecn.ace(&tp->ctl.accecn));
#endif
        io->tcp_act = IDEMIP_TCP_IN_ACT_ACK;
#if IDEMIP_ENABLE_IP_OUTPUT
        const TcpOutReplyArgs args = {.seq = tp->vars.snd_nxt,
                                      .ack = tp->vars.rcv_nxt,
                                      .now_ms = io->tcp_args.now_ms,
                                      .pcb = i,
                                      .flags = (embed_u16)IDEMIP_TCP_ACK,
                                      .netif = row->netif};
        if (d_tcp_send(work, &args))
        {
            if (IDEMIP_TCP_OUT_IO(ctx->tcp_out)->status == IDEMIP_BUSY)
            {
                row->ack_owed = 1u; // the send path has no place, so the acknowledgment waits
                continue;
            }
            io->act |= IDEMIP_DISPATCH_ACT_TCP;
            io->status = IDEMIP_OK;
            return;
        }
#endif
        // The acknowledgment carries RCV.NXT past each segment of the batch. RFC 7323 sec 4.3: "Last.ACK.sent
        // holds the ACK field from the last segment sent." No RFC 9293 sec 3.8.6.3 delayed acknowledgment
        // waits after it.
        tp->ctl.last_ack_sent = tp->vars.rcv_nxt;
        tp->ctl.ack_segs = 0u;
        tp->ctl.ack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
        TcpPcb.store(ctx->tcp_pcb);
        io->act |= IDEMIP_DISPATCH_ACT_TCP;
        io->status = IDEMIP_OK;
        return;
    }
}

void idemip_dispatch_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DispatchIo *const io = D_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!d_ready(work))
    {
        return;
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        io->until_ms = (D_PCB_AT(work, i)->ack_owed != 0u) ? 0u : io->until_ms;
    }
    io->status = IDEMIP_OK;
}

#endif // IDEMIP_ENABLE_TCP

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET
