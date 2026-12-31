// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file forward.c
 * @brief The way of a datagram through a router: the route, the decision, the options, and the send path.
 *
 * The frame that came stays as it was, because an ICMP message quotes the datagram of the source. So this unit has a
 * copy of the header, and the send path takes that copy with the payload of the frame.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/forward.h"

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD

#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/ethernet/ethernet.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmpv6.h"
#include "src/ip/ip4_forward.h"
#include "src/ip/ip4_path.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_forward.h"
#include "src/ip/ip6_path.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv6.h"
#include "src/nd/nd6.h"
#include "src/netif/ip6_subnets.h"
#include "src/netif/netif.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define FORWARD_READY 0x46574431u
// RFC 791 sec 3.1: the header with each option, and the octets behind it that an ICMP message has its type in.
#define FORWARD_HDR_BYTES (IDEMIP_IP4_HDR_MAX + IDEMIP_ICMP_ERR_QUOTE_DATA)
// RFC 791 sec 3.1 has the high order bit set in a timestamp that is not the time since midnight UT.
#define FORWARD_OTHER_CLOCK 0x80000000u
// The version is in the four high bits of the first octet, RFC 791 sec 3.1 and RFC 8200 sec 3.
#define FORWARD_VERSION_SHIFT 4u

typedef struct
{
    ForwardBindArgs units;
    embed_u32 ready;
    embed_bool bound;
    embed_u8 hop[IDEMIP_IP6_ADDR_LEN];    // the next hop of the datagram in hand, in the order of the wire
    embed_u8 target[IDEMIP_IP6_ADDR_LEN]; // the target of its Redirect
    embed_u8 hdr[FORWARD_HDR_BYTES];      // its header as the next link gets it
} ForwardCtx;

// The interfaces that if_bind took. The path of IPv6 reads the caches as one array.
typedef struct
{
#if IDEMIP_ENABLE_IPV6
    embed_u8 *nd6[IDEMIP_NETIF_COUNT];
#endif
    embed_bool bound[IDEMIP_NETIF_COUNT];
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_REVERSE_PATH
    embed_bool check_source[IDEMIP_NETIF_COUNT];
    IdemIpIp4ReversePath source_method[IDEMIP_NETIF_COUNT];
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_REVERSE_PATH
    embed_bool check_source6[IDEMIP_NETIF_COUNT];
#endif
} ForwardIfs;

IDEMIP_ASSERT_REGION(IDEMIP_FORWARD_OFF_CTX, EMBED_SIZEOF(ForwardCtx), IDEMIP_FORWARD_OFF_IFS, "forward's context");
IDEMIP_ASSERT_REGION(IDEMIP_FORWARD_OFF_IFS, EMBED_SIZEOF(ForwardIfs), IDEMIP_FORWARD_OFF_END, "forward's interfaces");
EMBED_STATIC_ASSERT(IDEMIP_FORWARD_OFF_END <= IDEMIP_FORWARD_BORROW,
                    "IDEMIP_FORWARD_BORROW is short of the map - raise IDEMIP_FORWARD_CTX_BYTES");

#define FORWARD_IO(w) IDEMIP_FORWARD_IO(w)
#define FORWARD_CTX(w) ((ForwardCtx *)(void *)((w) + IDEMIP_FORWARD_OFF_CTX))
#define FORWARD_IFS(w) ((ForwardIfs *)(void *)((w) + IDEMIP_FORWARD_OFF_IFS))

static void forward_count(embed_u8 *work, IdemIpStatsCounter id)
{
    embed_u8 *const stats = FORWARD_CTX(work)->units.stats;
    if (stats != EMBED_NULL)
    {
        IDEMIP_STATS_IO(stats)->ctr_args = (StatsCtrArgs){.id = id, .value = 1u};
        Stats.bump(stats);
    }
}

// The message that the source gets.
static void forward_owe(ForwardIo *io, embed_u8 type, embed_u8 code, embed_u32 word)
{
    io->owed = EMBED_TRUE;
    io->owed_type = type;
    io->owed_code = code;
    io->owed_word = word;
}

// The copy of the header and the payload of the frame, to the send path. It counts the datagram.
static IdemIpStatus forward_send(embed_u8 *work, const OutputForwardArgs *args)
{
    embed_u8 *const output = FORWARD_CTX(work)->units.output;
    IDEMIP_OUTPUT_IO(output)->now_ms = FORWARD_IO(work)->input_args.now_ms;
    IDEMIP_OUTPUT_IO(output)->forward_args = *args;
    Output.forward(output);
    return IDEMIP_OUTPUT_IO(output)->status;
}

static embed_bool forward_link_multicast(const embed_u8 *link_dst)
{
    return (embed_bool)((link_dst[0] & 1u) != 0u && !idemip_eth_is_broadcast(link_dst));
}

// ===========================================================================
// IPv4
// ===========================================================================

#if IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IP4_SECURITY
EMBED_STATIC_ASSERT(IDEMIP_DMA_FRAME_MAX + IDEMIP_IP4_HDR_MAX <= IDEMIP_IP4_TOTAL_LEN_MAX,
                    "a datagram of one frame must have room for a label in the 16 bits of its Total Length");
#endif

// RFC 4293 sec 5: the counter of each discard that has no route in its cause. The datagrams of the reasons that are not
// here went on to the search of a route, and ipSystemStatsInForwDatagrams counts them.
static const IdemIpStatsCounter g_forward_drop4[] = {
    [IDEMIP_IP4_FORWARD_R_HEADER] = IDEMIP_STAT_IP4_IN_HDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_LINK_BCAST] = IDEMIP_STAT_IP4_IN_DISCARDS,
    [IDEMIP_IP4_FORWARD_R_SRC] = IDEMIP_STAT_IP4_IN_HDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_DST] = IDEMIP_STAT_IP4_IN_ADDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_LIMITED] = IDEMIP_STAT_IP4_IN_ADDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_DIRECTED] = IDEMIP_STAT_IP4_IN_DISCARDS,
    [IDEMIP_IP4_FORWARD_R_STRICT] = IDEMIP_STAT_IP4_IN_HDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_TTL] = IDEMIP_STAT_IP4_IN_HDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_LINK_LOCAL] = IDEMIP_STAT_IP4_IN_ADDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_SRC_BCAST] = IDEMIP_STAT_IP4_IN_HDR_ERRORS,
    [IDEMIP_IP4_FORWARD_R_SRC_PATH] = IDEMIP_STAT_IP4_IN_DISCARDS,
};

// One datagram on its way through the steps of RFC 1812 sec 5.2.1.2.
typedef struct
{
    Ip4Path path;
    embed_word hdr_len;
    embed_word total;
    embed_u32 dst;        // the destination, or the next host of a source route
    embed_u32 option_ptr; // the pointer of a Parameter Problem, in its word
    embed_bool step;      // the source route has a next host
    embed_bool problem;   // an option is in error
    embed_bool dropped;   // a rule for an option drops the datagram
    embed_bool barred;    // the interface does not send the label of the datagram
    embed_u8 grown;       // the octets that the label adds to the header
} ForwardWay4;

// The address and the mask of an interface for @p peer. An interface can have more than one address.
static const NetifIo *forward_netif(embed_u8 *work, embed_u8 index, embed_u32 peer)
{
    embed_u8 *const netif = FORWARD_CTX(work)->units.netif;
    IDEMIP_NETIF_IO(netif)->route_args = (NetifRouteArgs){.dst = peer, .index = index};
    Netif.near4(netif);
    return IDEMIP_NETIF_IO(netif);
}

// RFC 1812 sec 5.3.2: "A router SHOULD consider the TOS field in a packet's IP header when deciding how to forward it."
static Ip4PathArgs forward_ask4(embed_u8 *work, embed_u32 dst)
{
    const ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardInputArgs *const args = &FORWARD_IO(work)->input_args;
    return (Ip4PathArgs){.netif = ctx->units.netif,
                         .ip4_addr = ctx->units.ip4_addr,
                         .ip4_route = ctx->units.ip4_route,
                         .now_ms = args->now_ms,
                         .dst = dst,
                         .src = idemip_ip4_src(args->datagram),
                         .tos = idemip_ip4_tos(args->datagram),
                         .on = args->netif};
}

// The MTU of a way that is the DS-Lite tunnel, which the path to the AFTR has. A datagram that came out of the tunnel
// does not go back into it, so it has no way.
//
// RFC 2473 sec 7.2: "if in the original IPv4 packet header the Don't Fragment - DF - bit flag is SET, the entry-point
// node discards the packet and returns an ICMP message."
static void forward_tunnel4(embed_u8 *work, ForwardWay4 *way)
{
#if IDEMIP_RUNS_DSLITE_IF
    if (way->path.netif == IDEMIP_PATH_NETIF_ANY ||
        (forward_netif(work, way->path.netif, way->dst)->flags & (embed_u16)IDEMIP_NETIF_FLAG_TUNNEL) == 0u)
    {
        return;
    }
    OutputIo *const out = IDEMIP_OUTPUT_IO(FORWARD_CTX(work)->units.output);
    out->now_ms = FORWARD_IO(work)->input_args.now_ms;
    out->if_args.index = way->path.netif;
    Output.mtu_dslite(FORWARD_CTX(work)->units.output);
    if (out->status != IDEMIP_OK || way->path.netif == FORWARD_IO(work)->input_args.netif)
    {
        way->path = (Ip4Path){.netif = (embed_u8)IDEMIP_PATH_NETIF_ANY};
        return;
    }
    way->path.mtu = (out->path.mtu < way->path.mtu) ? out->path.mtu : way->path.mtu;
#else
    (void)work;
    (void)way;
#endif
}

// RFC 1812 sec 5.2.4: the route of the next address of the datagram. sec 5.2.4.1 has the next host of a source route as
// that address, and a step to this router itself is one that the copy takes at once. An interface that does not forward
// is no way out, and neither is one below the 68 octets of RFC 791.
//
// RFC 1812 sec 5.3.11: "MUST NOT send packets out that interface, except for datagrams originated by the router"
static void forward_route4(embed_u8 *work, ForwardWay4 *way)
{
    way->dst = idemip_ip4_dst(FORWARD_IO(work)->input_args.datagram);
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    if (FORWARD_IO(work)->input_args.source_routed)
    {
        const Ip4RouteStep step = ip4_forward_options.here(FORWARD_CTX(work)->hdr, FORWARD_CTX(work)->units.netif);
        way->dst = step.address;
        way->step = step.found;
    }
#endif
    const Ip4PathArgs ask = forward_ask4(work, way->dst);
    const IdemIpPathError error = ip4_path.forward(&ask, &way->path);
    if (error == IDEMIP_PATH_ERR_NONE &&
        (!FORWARD_IFS(work)->bound[way->path.netif] || way->path.mtu < IDEMIP_IP4_MIN_FORWARD_MTU))
    {
        way->path = (Ip4Path){.netif = (embed_u8)IDEMIP_PATH_NETIF_ANY};
    }
    forward_tunnel4(work, way);
}

// RFC 1812 sec 5.3.8, for an interface that has the check on.
//
// RFC 1812 sec 5.3.8: "the router MUST silently discard a packet if the interface on which the packet was received is
// not the interface on which a packet would be forwarded to reach the address contained in the source address."
static embed_bool forward_source_failed(embed_u8 *work)
{
#if IDEMIP_ENABLE_IP4_REVERSE_PATH
    const ForwardIfs *const ifs = FORWARD_IFS(work);
    const embed_u8 netif = FORWARD_IO(work)->input_args.netif;
    if (ifs->check_source[netif])
    {
        const Ip4PathArgs ask = forward_ask4(work, 0u);
        return (embed_bool)!ip4_path.source_ok(&ask, ifs->source_method[netif]);
    }
#else
    (void)work;
#endif
    return EMBED_FALSE;
}

// RFC 1812 sec 5.2.1.2 step (8), over the copy: "The forwarder performs any IP option processing that could not be
// completed in step 3."
//
// RFC 1812 sec 5.3.13.5: "If provided, such an option MUST default to enabling the record-route."
// RFC 1812 sec 5.3.13.6: "If provided, such an option MUST default to off (that is, the router does not ignore the
// timestamp)."
static void forward_options4(embed_u8 *work, ForwardWay4 *way)
{
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    ForwardCtx *const ctx = FORWARD_CTX(work);
    if (way->path.netif == IDEMIP_PATH_NETIF_ANY)
    {
        return;
    }
    const ForwardInputArgs *const args = &FORWARD_IO(work)->input_args;
    const Ip4OptionUpdateArgs update = {.hdr = ctx->hdr,
                                        .netif = ctx->units.netif,
                                        .out_addr = forward_netif(work, way->path.netif, way->path.next_hop)->addr,
                                        .timestamp = args->now_ms | FORWARD_OTHER_CLOCK,
                                        .here = args->source_routed,
                                        .source_route = ctx->units.source_route,
                                        .record_route = ctx->units.record_route,
                                        .timestamps = ctx->units.timestamps};
    const Ip4OptionUpdate done = ip4_forward_options.update(&update);
    way->problem = (embed_bool)(done.result == IDEMIP_IP4_OPTIONS_PROBLEM);
    way->dropped = (embed_bool)(done.result == IDEMIP_IP4_OPTIONS_DROP);
    way->option_ptr = (embed_u32)done.pointer << IDEMIP_ICMP_POINTER_SHIFT;
#else
    (void)work;
    (void)way;
#endif
}

// RFC 1108 sec 2.7.3 over a datagram of another host. Its label is the one that the input processing found. Where it
// came with no option, it goes on with none only if the next link reads the same label from that.
//
// A datagram goes between two interfaces with parameters, or between two with none. One with parameters says nothing of
// what the other link can have.
//
// RFC 1108 sec 2.7: "Each datagram transmitted or received by the system must be processed in accordance with the
// per-port and system-wide security parameters configured for the system."
static void forward_label4(embed_u8 *work, ForwardWay4 *way)
{
#if IDEMIP_ENABLE_IP4_SECURITY
    if (way->path.netif == IDEMIP_PATH_NETIF_ANY)
    {
        return;
    }
    const embed_u8 *const hdr = FORWARD_CTX(work)->hdr;
    const Ip4SecurityLabel *const label = &FORWARD_IO(work)->input_args.label;
    const Ip4SecurityPort *const port = forward_netif(work, way->path.netif, way->path.next_hop)->security;
    if (port == EMBED_NULL)
    {
        way->barred = (embed_bool)(label->level != 0u);
        return;
    }
    way->barred = (embed_bool)!ip4_security.may_send(port, label);
    const embed_bool same =
        (embed_bool)(label->level == port->implicit.level && label->authority == port->implicit.authority);
    const embed_word held = idemip_ip4_options_len(hdr);
    if (way->barred || (same && !port->required_transmit) || ip4_security.holds(idemip_ip4_options(hdr), held))
    {
        return;
    }
    // Explicit cast narrows the length, which is 8 at most
    way->grown = (embed_u8)ip4_security.len(label);
    way->barred = (embed_bool)(held + way->grown > IDEMIP_IP4_HDR_MAX - IDEMIP_IPV4_HDR_LEN);
#else
    (void)work;
    (void)way;
#endif
}

static const Ip4ForwardIo *forward_decide4(embed_u8 *work, const ForwardWay4 *way)
{
    const ForwardInputArgs *const args = &FORWARD_IO(work)->input_args;
    embed_u8 *const unit = FORWARD_CTX(work)->units.ip4_forward;
    const embed_bool routed = (embed_bool)(way->path.netif != IDEMIP_PATH_NETIF_ANY);
    Ip4ForwardArgs ask = {.hdr = FORWARD_CTX(work)->hdr,
                          .len = way->total,
                          .next_hop = way->path.next_hop,
                          .out_mtu = way->path.mtu,
                          .in_netif = args->netif,
                          .out_netif = way->path.netif,
                          .grown = way->grown,
                          .routed = routed,
                          .direct = way->path.direct,
                          .tos_blocked = way->path.tos_blocked,
                          .source_routed = args->source_routed,
                          .source_failed = forward_source_failed(work),
                          .ll_broadcast = idemip_eth_is_broadcast(args->link_dst),
                          .ll_multicast = forward_link_multicast(args->link_dst)};
    const NetifIo *nf = forward_netif(work, args->netif, idemip_ip4_src(ask.hdr));
    ask.in_addr = nf->addr;
    ask.in_mask = nf->netmask;
    if (routed)
    {
        nf = forward_netif(work, way->path.netif, idemip_ip4_dst(ask.hdr));
        ask.out_addr = nf->addr;
        ask.out_mask = nf->netmask;
    }
    IDEMIP_IP4_FORWARD_IO(unit)->fwd_args = ask;
    Ip4Forward.decide(unit);
    return IDEMIP_IP4_FORWARD_IO(unit);
}

// A datagram that no step sends on. RFC 4293 sec 5 has InForwDatagrams for one that "this entity attempted to find a
// route" for, and InNoRoutes for one with no route.
//
// RFC 1812 sec 4.3.2.7: "an ICMP error message MUST NOT be sent in any case where this memo states that a packet is to
// be silently discarded."
// RFC 1812 sec 5.2.4.3: "the packet MUST be discarded and an appropriate ICMP error generated"
// RFC 1812 sec 5.3.12.3: "The router SHOULD send ICMP destination unreachable or ICMP redirect messages, as
// appropriate, in reply to all packets that it is unable to forward due to the interface being unavailable."
static void forward_discard4(embed_u8 *work, const Ip4ForwardIo *decision)
{
    ForwardIo *const io = FORWARD_IO(work);
    const embed_bool no_route = (embed_bool)(decision->reason == IDEMIP_IP4_FORWARD_R_NO_ROUTE ||
                                             decision->reason == IDEMIP_IP4_FORWARD_R_NO_ROUTE_TOS ||
                                             decision->reason == IDEMIP_IP4_FORWARD_R_ROUTE_FAILED);
    if (no_route)
    {
        forward_count(work, IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS);
    }
    forward_count(work, no_route ? IDEMIP_STAT_IP4_IN_NO_ROUTES : g_forward_drop4[decision->reason]);
    if (decision->icmp)
    {
        // Explicit cast widens the pointer, which has the first octet of the word
        const embed_u32 word = (decision->icmp_type == (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM)
                                   ? (embed_u32)decision->icmp_ptr << IDEMIP_ICMP_POINTER_SHIFT
                                   : 0u;
        forward_owe(io, decision->icmp_type, decision->icmp_code, word);
    }
}

// RFC 1812 sec 5.2.5: "Routers MUST ignore and MUST pass through unchanged the values of these reserved bits."
//
// RFC 1812 sec 5.2.7.1: "A router MUST use this modified form when originating Code 4 Destination Unreachable
// messages."
// RFC 1812 sec 5.2.7.2: "Routers MUST be able to generate the Redirect for Host message (Code 1)"
// RFC 1812 sec 5.2.7.2: "If a router is not able to generate Code 3 Redirects then it MUST generate Code 1 Redirects in
// situations where a Code 3 Redirect is called for."
// RFC 1812 sec 5.3.3.3: "MUST NOT change precedence settings on packets it did not originate."
// RFC 1812 sec 5.3.11: "MUST silently discard any packets which are received on that interface but are not addressed to
// the router"
// RFC 3168 sec 12: "The CE codepoint in a packet header MUST NOT be reset by a router."
// RFC 2474 sec 3: "Packets received with an unrecognized codepoint SHOULD be forwarded as if they were marked for the
// Default behavior"
// RFC 2474 sec 3: "Such packets MUST NOT cause the network node to malfunction."
// RFC 2474 sec 4.1: "A 'default' PHB MUST be available in a DS-compliant node."
// RFC 2474 sec 4.1: "The RECOMMENDED codepoint for the Default PHB is the bit pattern"
// RFC 2474 sec 4.1: "MUST map to a PHB that meets these specifications."
// RFC 2474 sec 4.1: "Where a codepoint is not mapped to a standardized or local use PHB, it SHOULD be mapped to the
// Default PHB."
// RFC 2474 sec 5: "It is RECOMMENDED that PHB implementations do not introduce any packet re-ordering within a
// microflow."
//
// RFC 6864 sec 4.1: "All devices that examine IPv4 headers MUST ignore the IPv4 ID field of atomic datagrams."
// RFC 6864 sec 4.3: "IPv4 datagram transit devices MUST NOT clear the DF bit."
//
// RFC 894: "Gateway implementations MUST be prepared to accept full-length packets and fragment them if necessary."
// RFC 1042: "Gateway implementations must be prepared to accept full-length packets and fragment them when necessary."
static void forward_ip4(embed_u8 *work)
{
    ForwardIo *const io = FORWARD_IO(work);
    ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardInputArgs *const args = &io->input_args;
    if (ctx->units.ip4_forward == EMBED_NULL || !FORWARD_IFS(work)->bound[args->netif])
    {
        forward_count(work, IDEMIP_STAT_IP4_IN_ADDR_ERRORS);
        return;
    }
    ForwardWay4 way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.hdr_len = idemip_ip4_hdr_len(args->datagram);
    way.total = idemip_ip4_total_len(args->datagram);
    const embed_word head = way.hdr_len + IDEMIP_ICMP_ERR_QUOTE_DATA;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->hdr, .src = args->datagram,
               .bytes = (way.total < head) ? way.total : head);
    forward_route4(work, &way);
    if (args->source_routed && !way.step)
    {
        forward_count(work, IDEMIP_STAT_IP4_IN_DISCARDS);
        return;
    }
    forward_options4(work, &way);
    forward_label4(work, &way);
    const Ip4ForwardIo *const decision = forward_decide4(work, &way);
    const embed_bool too_big = (embed_bool)(decision->reason == IDEMIP_IP4_FORWARD_R_DF);
    if (decision->action != IDEMIP_IP4_FORWARD_SEND && !too_big)
    {
        forward_discard4(work, decision);
        return;
    }
    if (way.dropped)
    {
        forward_count(work, IDEMIP_STAT_IP4_IN_DISCARDS);
        return;
    }
    if (way.problem)
    {
        forward_count(work, IDEMIP_STAT_IP4_IN_HDR_ERRORS);
        forward_owe(io, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP_PP_POINTER, way.option_ptr);
        return;
    }
    if (way.barred)
    {
        // RFC 1108 sec 2.9 has this answer for a datagram that is out of range for its destination, and sec 2.8 has
        // none for ICMP.
        forward_count(work, IDEMIP_STAT_IP4_IN_DISCARDS);
        if (idemip_ip4_proto(ctx->hdr) != IDEMIP_IP4_PROTO_ICMP)
        {
            forward_owe(io, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP_DU_HOST_PROHIBITED, 0u);
        }
        return;
    }
    forward_count(work, IDEMIP_STAT_IP4_IN_FORW_DATAGRAMS);
    idemip_ip4_set_ttl(ctx->hdr, decision->ttl);
    idemip_ip4_recksum(ctx->hdr);
#if IDEMIP_ENABLE_IP4_SECURITY
    if (way.grown != 0u)
    {
        (void)ip4_security.write(ctx->hdr, &args->label);
    }
#endif
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ctx->hop, .val = way.path.next_hop, .width = MMGR_ENDIAN_32);
    // The send path counts a datagram that is too long, and refuses it.
    const OutputForwardArgs send = {.hdr = ctx->hdr,
                                    .payload = args->datagram + way.hdr_len,
                                    .next_hop = ctx->hop,
                                    .probe = way.path.probe,
                                    // Explicit casts narrow the lengths, which 16 bits of the header hold
                                    .hdr_len = (embed_u16)(way.hdr_len + way.grown),
                                    .payload_len = (embed_u16)(way.total - way.hdr_len),
                                    .mtu = way.path.mtu,
                                    .netif = way.path.netif,
                                    .from = args->netif,
                                    .probe_netif = way.path.probe_netif,
                                    .cast = way.path.cast};
    io->status = forward_send(work, &send);
    if (too_big && decision->icmp)
    {
        forward_owe(io, decision->icmp_type, decision->icmp_code, decision->mtu);
    }
    else if (io->status == IDEMIP_OK && decision->redirect)
    {
        forward_owe(io, (embed_u8)IDEMIP_ICMP_REDIRECT, (embed_u8)IDEMIP_ICMP_RD_HOST, decision->redirect_gw);
    }
}

#endif // IDEMIP_ENABLE_IPV4

// ===========================================================================
// IPv6
// ===========================================================================

#if IDEMIP_ENABLE_IPV6

// RFC 4293 sec 5, as the table of IPv4.
static const IdemIpStatsCounter g_forward_drop6[] = {
    [IDEMIP_IP6_FORWARD_R_HEADER] = IDEMIP_STAT_IP6_IN_HDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_SRC_UNSPEC] = IDEMIP_STAT_IP6_IN_HDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_SRC_MCAST] = IDEMIP_STAT_IP6_IN_HDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_SRC_LOOP] = IDEMIP_STAT_IP6_IN_HDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_DST_UNSPEC] = IDEMIP_STAT_IP6_IN_ADDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_DST_LOOP] = IDEMIP_STAT_IP6_IN_ADDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_LINK_LOCAL] = IDEMIP_STAT_IP6_IN_ADDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_SCOPE] = IDEMIP_STAT_IP6_IN_ADDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_SRC_ENDED] = IDEMIP_STAT_IP6_IN_ADDR_ERRORS,
    [IDEMIP_IP6_FORWARD_R_SRC_PATH] = IDEMIP_STAT_IP6_IN_DISCARDS,
    [IDEMIP_IP6_FORWARD_R_NO_ROUTE] = IDEMIP_STAT_IP6_IN_NO_ROUTES,
    [IDEMIP_IP6_FORWARD_R_HOP_LIMIT] = IDEMIP_STAT_IP6_IN_HDR_ERRORS,
};

// The operands of a path for a packet of another host.
static Ip6PathArgs forward_ask6(embed_u8 *work, const embed_u8 *dst, const embed_u8 *src, embed_u8 on)
{
    const ForwardCtx *const ctx = FORWARD_CTX(work);
    return (Ip6PathArgs){.netif = ctx->units.netif,
                         .nd6 = FORWARD_IFS(work)->nd6,
#if IDEMIP_RUNS_IP6_SUBNETS
                         .subnets = IDEMIP_OUTPUT_IO(ctx->units.output)->bind_args.ip6_subnets,
#endif
                         .dst = dst,
                         .src = src,
                         .now_ms = FORWARD_IO(work)->input_args.now_ms,
                         .on = on,
                         .forwarding = EMBED_TRUE};
}

// The entry of an address in the cache of an interface.
static const Nd6Io *forward_neighbor(embed_u8 *work, embed_u8 netif, const embed_u8 *addr)
{
    embed_u8 *const cache = FORWARD_IFS(work)->nd6[netif];
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    nd->tick_args.now_ms = FORWARD_IO(work)->input_args.now_ms;
    nd->neighbor_args = (Nd6NeighborArgs){.addr = addr};
    Nd6Cache.neighbor_find(cache);
    return nd;
}

// RFC 4861 sec 8.2: "the Source Address field of the packet identifies a neighbor". sec 2.1 has an address as on-link
// where a prefix of the link covers it, and a message of the neighbor makes an entry in the cache too.
static embed_bool forward_is_neighbor(embed_u8 *work, embed_u8 netif, const embed_u8 *addr)
{
    if (idemip_ip6_addr_type(addr) == IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        return EMBED_TRUE;
    }
    embed_u8 *const cache = FORWARD_IFS(work)->nd6[netif];
    Nd6Io *const nd = IDEMIP_ND6_IO(cache);
    nd->tick_args.now_ms = FORWARD_IO(work)->input_args.now_ms;
    nd->prefix_args = (Nd6PrefixArgs){.prefix = addr};
    Nd6.prefix_on_link(cache);
    return (embed_bool)(nd->on_link || forward_neighbor(work, netif, addr)->status == IDEMIP_OK);
}

// RFC 4861 sec 8.2 has the hardware address of the target in the message "if known".
static void forward_redirect6(embed_u8 *work, const embed_u8 *target)
{
    ForwardIo *const io = FORWARD_IO(work);
    embed_u8 *const kept = FORWARD_CTX(work)->target;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = kept, .src = target, .bytes = IDEMIP_IP6_ADDR_LEN);
    forward_owe(io, (embed_u8)IDEMIP_ICMP6_REDIRECT, 0u, 0u);
    io->owed_target = kept;
    // The cache reports no address for a neighbor that did not answer yet, and for one that it does not have.
    io->owed_target_ll = forward_neighbor(work, io->input_args.netif, kept)->lladdr;
}

// The source has an address of a delegated prefix whose time is over.
static embed_bool forward_source_ended(const Ip6PathArgs *ask)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    if (ask->subnets != EMBED_NULL)
    {
        Ip6SubnetsIo *const io = IDEMIP_IP6_SUBNETS_IO(ask->subnets);
        io->find_args.addr = ask->src;
        Ip6Subnets.find(ask->subnets);
        return (embed_bool)(io->status == IDEMIP_OK && !io->live);
    }
#else
    (void)ask;
#endif
    return EMBED_FALSE;
}

// The check of RFC 2827, for an interface that has it on. RFC 3704 sec 2.2: "if the packet is received on the interface
// which would be used to forward the traffic to the source of the packet, it passes the check." RFC 4007 sec 6 has a
// link-local source on the link of the packet.
//
// RFC 7084 sec 4.5: "The IPv6 CE router SHOULD support ingress filtering in accordance with BCP 38 [RFC2827]."
// RFC 4213 sec 3.6: "It is RECOMMENDED that the implementations provide a single knob to make it easier to for the
// administrators to enable strict ingress filtering toward edge networks."
static embed_bool forward_source_failed6(embed_u8 *work, const Ip6PathArgs *ask)
{
#if IDEMIP_ENABLE_IP6_REVERSE_PATH
    const embed_u8 netif = FORWARD_IO(work)->input_args.netif;
    if (FORWARD_IFS(work)->check_source6[netif])
    {
        const embed_bool link_local = (embed_bool)(idemip_ip6_addr_type(ask->src) == IDEMIP_IP6_TYPE_LINK_LOCAL);
        Ip6PathArgs back;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &back, .src = ask, .bytes = EMBED_SIZEOF(back));
        back.dst = ask->src;
        back.src = ask->dst;
        back.on = link_local ? netif : (embed_u8)IDEMIP_PATH_NETIF_ANY;
        Ip6Path way;
        return (embed_bool)(ip6_path.choose(&back, &way) != IDEMIP_PATH_ERR_NONE || way.netif != netif);
    }
#else
    (void)work;
    (void)ask;
#endif
    return EMBED_FALSE;
}

// A way that the prefixes of the router do not open yet is no way (RFC 7084 sec 4.1 G-3).
static embed_bool forward_is_open(const Ip6PathArgs *ask, embed_u8 from, embed_u8 to)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    if (ask->subnets != EMBED_NULL)
    {
        Ip6SubnetsIo *const io = IDEMIP_IP6_SUBNETS_IO(ask->subnets);
        io->pass_args = (Ip6SubnetsPassArgs){.from = from, .to = to};
        Ip6Subnets.passes(ask->subnets);
        return (embed_bool)(io->status == IDEMIP_OK);
    }
#else
    (void)ask;
    (void)from;
    (void)to;
#endif
    return EMBED_TRUE;
}

// RFC 3168 sec 12: "The CE codepoint in a packet header MUST NOT be reset by a router."
//
// RFC 2474 sec 3: "Packets received with an unrecognized codepoint SHOULD be forwarded as if they were marked for the
// Default behavior"
// RFC 2474 sec 3: "Such packets MUST NOT cause the network node to malfunction."
// RFC 2474 sec 4.1: "A 'default' PHB MUST be available in a DS-compliant node."
// RFC 2474 sec 4.1: "The RECOMMENDED codepoint for the Default PHB is the bit pattern"
// RFC 2474 sec 4.1: "MUST map to a PHB that meets these specifications."
// RFC 2474 sec 4.1: "Where a codepoint is not mapped to a standardized or local use PHB, it SHOULD be mapped to the
// Default PHB."
// RFC 2474 sec 5: "It is RECOMMENDED that PHB implementations do not introduce any packet re-ordering within a
// microflow."
//
// RFC 4443 sec 3.1: "An ICMPv6 message MUST NOT be generated if a packet is dropped due to congestion."
//
// RFC 6437 sec 2: "A forwarding node MUST either leave a non-zero flow label value unchanged or change it only for
// compelling operational security reasons as described in Section 6.1."
// RFC 4291 sec 2.5.7: "The special behavior of this prefix defined in [RFC3513] must no longer be supported in new
// implementations (i.e., new implementations must treat this prefix as Global Unicast)."
//
// RFC 3879 sec 4: "The special behavior of this prefix MUST no longer be supported in new implementations."
static void forward_ip6(embed_u8 *work)
{
    ForwardIo *const io = FORWARD_IO(work);
    ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardIfs *const ifs = FORWARD_IFS(work);
    const ForwardInputArgs *const args = &io->input_args;
    embed_u8 *const unit = ctx->units.ip6_forward;
    if (unit == EMBED_NULL || ifs->nd6[args->netif] == EMBED_NULL)
    {
        forward_count(work, IDEMIP_STAT_IP6_IN_ADDR_ERRORS);
        return;
    }
    const embed_u8 *const dst = idemip_ip6_dst(args->datagram);
    const embed_bool link_local = (embed_bool)(idemip_ip6_addr_type(dst) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    // RFC 4007 sec 6 has a link-local address on the link of the packet. An interface with no cache is no way out.
    const Ip6PathArgs ask = forward_ask6(work, dst, idemip_ip6_src(args->datagram),
                                         link_local ? args->netif : (embed_u8)IDEMIP_PATH_NETIF_ANY);
    Ip6Path path;
    const embed_bool routed = (embed_bool)(ip6_path.choose(&ask, &path) == IDEMIP_PATH_ERR_NONE &&
                                           forward_is_open(&ask, args->netif, path.netif));
    const embed_u16 payload_len = idemip_ip6_payload_len(args->datagram);
    Ip6ForwardIo *const decision = IDEMIP_IP6_FORWARD_IO(unit);
    decision->fwd_args = (Ip6ForwardArgs){.hdr = args->datagram,
                                          .len = (embed_word)IDEMIP_IPV6_HDR_LEN + payload_len,
                                          .next_hop = path.next_hop,
                                          .out_mtu = path.mtu,
                                          .in_netif = args->netif,
                                          .out_netif = path.netif,
                                          .routed = routed,
                                          .src_ended = forward_source_ended(&ask),
                                          .src_failed = forward_source_failed6(work, &ask),
                                          .ll_multicast = forward_link_multicast(args->link_dst),
                                          .ll_broadcast = idemip_eth_is_broadcast(args->link_dst),
                                          .src_neighbor = forward_is_neighbor(work, args->netif, ask.src)};
    Ip6Forward.decide(unit);
    const embed_bool too_big = (embed_bool)(decision->reason == IDEMIP_IP6_FORWARD_R_TOO_BIG);
    if (decision->icmp)
    {
        forward_owe(io, decision->icmp_type, decision->icmp_code, too_big ? decision->mtu : 0u);
    }
    if (decision->reason == IDEMIP_IP6_FORWARD_R_NO_ROUTE || too_big || decision->action == IDEMIP_IP6_FORWARD_SEND)
    {
        forward_count(work, IDEMIP_STAT_IP6_IN_FORW_DATAGRAMS);
    }
    if (decision->action != IDEMIP_IP6_FORWARD_SEND && !too_big)
    {
        forward_count(work, g_forward_drop6[decision->reason]);
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->hdr, .src = args->datagram, .bytes = IDEMIP_IPV6_HDR_LEN);
    idemip_ip6_set_hop_limit(ctx->hdr, decision->hop_limit);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->hop, .src = path.next_hop, .bytes = IDEMIP_IP6_ADDR_LEN);
    // The send path counts a packet that is too long, and refuses it.
    const OutputForwardArgs send = {.hdr = ctx->hdr,
                                    .payload = args->datagram + IDEMIP_IPV6_HDR_LEN,
                                    .next_hop = ctx->hop,
                                    .probe6 = path.probed ? path.probe : EMBED_NULL,
                                    .hdr_len = IDEMIP_IPV6_HDR_LEN,
                                    .payload_len = payload_len,
                                    .mtu = path.mtu,
                                    .netif = path.netif,
                                    .from = args->netif,
                                    .cast = IDEMIP_PATH_UNICAST};
    io->status = forward_send(work, &send);
    if (io->status == IDEMIP_OK && decision->redirect)
    {
        forward_redirect6(work, decision->redirect_target);
    }
}

#endif // IDEMIP_ENABLE_IPV6

// ===========================================================================
// The entries
// ===========================================================================

void idemip_forward_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_FORWARD_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_FORWARD_OFF_END - (embed_word)IDEMIP_FORWARD_OFF_CTX);
    FORWARD_CTX(work)->ready = FORWARD_READY;
    FORWARD_IO(work)->status = IDEMIP_OK;
}

void idemip_forward_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ForwardIo *const io = FORWARD_IO(work);
    ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardBindArgs *const units = &io->bind_args;
    io->status = IDEMIP_ERR;
    if (ctx->ready != FORWARD_READY || units->netif == EMBED_NULL || units->output == EMBED_NULL)
    {
        return;
    }
#if IDEMIP_ENABLE_IPV4
    if (units->ip4_forward != EMBED_NULL && (units->ip4_addr == EMBED_NULL || units->ip4_route == EMBED_NULL))
    {
        return;
    }
#endif
    ctx->units = *units;
    ctx->bound = EMBED_TRUE;
    mmgr_buf_zero(FORWARD_IFS(work), EMBED_SIZEOF(*FORWARD_IFS(work)));
    io->status = IDEMIP_OK;
}

// RFC 1812 sec 5.3.8: "If this feature is implemented, it MUST be disabled by default."
//
// RFC 1812 sec 5.3.11: "For each physical interface, a router SHOULD have a configuration option that specifies whether
// forwarding is enabled on that interface."
void idemip_forward_if_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ForwardIo *const io = FORWARD_IO(work);
    const ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardIfArgs *const args = &io->if_args;
    io->status = IDEMIP_ERR;
    if (ctx->ready != FORWARD_READY || !ctx->bound || args->index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    ForwardIfs *const ifs = FORWARD_IFS(work);
    ifs->bound[args->index] = EMBED_TRUE;
#if IDEMIP_ENABLE_IPV6
    ifs->nd6[args->index] = args->nd6;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_REVERSE_PATH
    ifs->check_source[args->index] = args->check_source;
    ifs->source_method[args->index] = args->source_method;
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_REVERSE_PATH
    ifs->check_source6[args->index] = args->check_source6;
#endif
    io->status = IDEMIP_OK;
}

#if IDEMIP_RUNS_QUERIER
// Whether a link has a listener of the datagram in hand.
// RFC 4607 sec 5.1: "A router that receives an IP datagram with a source-specific destination address MUST silently
// drop it unless a neighboring host or router has communicated a desire to receive packets sent from the source and to
// the destination address of the received packet."
static embed_bool forward_wanted(embed_u8 *work, embed_u8 ip_version, const embed_u8 *group, const embed_u8 *source,
                                 embed_u8 netif)
{
    embed_u8 *const unit = FORWARD_CTX(work)->units.querier;
    IDEMIP_QUERIER_IO(unit)->find_args = (QuerierFindArgs){.group = group,
                                                           .source = source,
                                                           .now_ms = FORWARD_IO(work)->input_args.now_ms,
                                                           .netif = netif,
                                                           .ip_version = ip_version};
    Querier.find(unit);
    return IDEMIP_QUERIER_IO(unit)->view.forward;
}

#if IDEMIP_ENABLE_IPV4
// One datagram of a group. Its source must be behind the link that it came by, so a copy that comes back by another
// router ends here, and no datagram goes round.
//
// RFC 1812 sec 5.3.10: "An IP router SHOULD support forwarding of IP multicast packets, based either on static
// multicast routes or on routes dynamically determined by a multicast routing protocol (e.g., DVMRP [ROUTE:9])." RFC
// 1112 sec 7.2 has a datagram with a Time to Live of one stay on its network.
static void forward_group4(embed_u8 *work)
{
    ForwardIo *const io = FORWARD_IO(work);
    ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardInputArgs *const args = &io->input_args;
    const embed_u8 *const ip = args->datagram;
    const embed_u8 ttl = idemip_ip4_ttl(ip);
    const embed_u32 dst = idemip_ip4_dst(ip);
    const Ip4PathArgs ask = forward_ask4(work, 0u); // the check reads the source alone
    if (ctx->units.ip4_forward == EMBED_NULL || ttl <= 1u || !ip4_path.source_ok(&ask, IDEMIP_IP4_REVERSE_PATH_STRICT))
    {
        return;
    }
    const embed_word hdr_len = idemip_ip4_hdr_len(ip);
    const embed_word total = idemip_ip4_total_len(ip);
    for (embed_u8 out = 0u; out < IDEMIP_NETIF_COUNT; out++)
    {
        if (out == args->netif || !FORWARD_IFS(work)->bound[out] ||
            !forward_wanted(work, IDEMIP_IP4_VERSION, ip + IDEMIP_IP4_OFF_DST, ip + IDEMIP_IP4_OFF_SRC, out))
        {
            continue;
        }
        ForwardWay4 way;
        mmgr_buf_zero(&way, EMBED_SIZEOF(way));
        way.hdr_len = hdr_len;
        way.total = total;
        way.dst = dst;
        way.path = (Ip4Path){.netif = out}; // a group is in no subnet, so it has no next hop
        way.path.mtu = forward_netif(work, out, dst)->mtu;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->hdr, .src = ip, .bytes = hdr_len);
        forward_options4(work, &way);
        forward_label4(work, &way);
        if (way.problem || way.dropped || way.barred)
        {
            forward_count(work, IDEMIP_STAT_IP4_IN_DISCARDS);
            continue;
        }
        idemip_ip4_set_ttl(ctx->hdr, (embed_u8)(ttl - 1u));
        idemip_ip4_recksum(ctx->hdr);
#if IDEMIP_ENABLE_IP4_SECURITY
        if (way.grown != 0u)
        {
            (void)ip4_security.write(ctx->hdr, &args->label);
        }
#endif
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ctx->hop, .val = dst, .width = MMGR_ENDIAN_32);
        const OutputForwardArgs send = {.hdr = ctx->hdr,
                                        .payload = ip + hdr_len,
                                        .next_hop = ctx->hop,
                                        // Explicit casts narrow the lengths, which 16 bits of the header hold
                                        .hdr_len = (embed_u16)(hdr_len + way.grown),
                                        .payload_len = (embed_u16)(total - hdr_len),
                                        .mtu = way.path.mtu,
                                        .netif = out,
                                        .from = args->netif,
                                        .cast = IDEMIP_PATH_GROUP};
        io->status = (forward_send(work, &send) == IDEMIP_OK) ? IDEMIP_OK : io->status;
    }
}
#endif

#if IDEMIP_ENABLE_IPV6
// One packet of a group of IPv6, by the same rules.
//
// RFC 4291 sec 2.5.6: "Routers must not forward any packets with Link-Local source or destination addresses to other
// links."
static void forward_group6(embed_u8 *work)
{
    ForwardIo *const io = FORWARD_IO(work);
    ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardIfs *const ifs = FORWARD_IFS(work);
    const ForwardInputArgs *const args = &io->input_args;
    const embed_u8 *const ip = args->datagram;
    const embed_u8 *const src = idemip_ip6_src(ip);
    const embed_u8 *const dst = idemip_ip6_dst(ip);
    const embed_u8 hops = idemip_ip6_hop_limit(ip);
    if (ctx->units.ip6_forward == EMBED_NULL || ifs->nd6[args->netif] == EMBED_NULL || hops <= 1u ||
        idemip_ip6_addr_type(src) != IDEMIP_IP6_TYPE_GLOBAL)
    {
        return;
    }
    const Ip6PathArgs back = forward_ask6(work, src, dst, (embed_u8)IDEMIP_PATH_NETIF_ANY);
    Ip6Path way;
    (void)ip6_path.choose(&back, &way); // no path has no interface
    if (way.netif != args->netif)
    {
        return;
    }
    for (embed_u8 out = 0u; out < IDEMIP_NETIF_COUNT; out++)
    {
        if (out == args->netif || ifs->nd6[out] == EMBED_NULL ||
            !forward_wanted(work, IDEMIP_IP6_VERSION, dst, src, out))
        {
            continue;
        }
        // The path of the group on that link has its MTU, and there is none on a link that is down.
        const Ip6PathArgs ask = forward_ask6(work, dst, src, out);
        Ip6Path to;
        (void)ip6_path.choose(&ask, &to);
        if (to.netif != out)
        {
            continue;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->hdr, .src = ip, .bytes = IDEMIP_IPV6_HDR_LEN);
        idemip_ip6_set_hop_limit(ctx->hdr, (embed_u8)(hops - 1u));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->hop, .src = dst, .bytes = IDEMIP_IP6_ADDR_LEN);
        const OutputForwardArgs send = {.hdr = ctx->hdr,
                                        .payload = ip + IDEMIP_IPV6_HDR_LEN,
                                        .next_hop = ctx->hop,
                                        .hdr_len = IDEMIP_IPV6_HDR_LEN,
                                        .payload_len = idemip_ip6_payload_len(ip),
                                        .mtu = to.mtu,
                                        .netif = out,
                                        .from = args->netif,
                                        .cast = IDEMIP_PATH_GROUP};
        io->status = (forward_send(work, &send) == IDEMIP_OK) ? IDEMIP_OK : io->status;
    }
}
#endif
#endif // IDEMIP_RUNS_QUERIER

// The results start again. It returns whether the unit is bound and the operands name a datagram.
static embed_bool forward_begin(embed_u8 *work)
{
    ForwardIo *const io = FORWARD_IO(work);
    const ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardInputArgs *const args = &io->input_args;
    io->status = IDEMIP_ERR;
    io->owed = EMBED_FALSE;
    io->owed_type = 0u;
    io->owed_code = 0u;
    io->owed_word = 0u;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    io->arrived = EMBED_NULL;
#endif
#if IDEMIP_ENABLE_IPV6
    io->owed_target = EMBED_NULL;
    io->owed_target_ll = EMBED_NULL;
#endif
    return (embed_bool)(ctx->ready == FORWARD_READY && ctx->bound && args->datagram != EMBED_NULL &&
                        args->link_dst != EMBED_NULL && args->netif < IDEMIP_NETIF_COUNT);
}

#if IDEMIP_RUNS_QUERIER
void idemip_forward_group(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    if (!forward_begin(work) || FORWARD_CTX(work)->units.querier == EMBED_NULL ||
        !FORWARD_IFS(work)->bound[FORWARD_IO(work)->input_args.netif])
    {
        return;
    }
    const embed_u8 version = (embed_u8)(FORWARD_IO(work)->input_args.datagram[0] >> FORWARD_VERSION_SHIFT);
#if IDEMIP_ENABLE_IPV4
    if (version == IDEMIP_IP4_VERSION)
    {
        forward_group4(work);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (version == IDEMIP_IP6_VERSION)
    {
        forward_group6(work);
    }
#endif
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
// A datagram for this router. The other options stay for the protocol that reads them.
//
// RFC 1812 sec 4.2.2.1: "If the router itself receives a datagram containing a Timestamp Option, the router MUST insert
// the current time into the Timestamp Option (if there is space in the option to do so) before passing the option to
// the transport layer or to ICMP for processing." RFC 1812 sec 4.2.2.1: "If space is not present, the router MUST
// increment the Overflow Count in the option." RFC 1812 sec 5.2.1: "when a packet is delivered locally to the router,
// its IP header MUST NOT be modified in any way (except that a router may be required to insert a timestamp into any
// Timestamp options in the IP header)." RFC 1812 sec 4.3.3.5: "A router MUST generate a Parameter Problem message for
// any error not specifically covered by another ICMP message."
void idemip_forward_arrived(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    if (!forward_begin(work))
    {
        return;
    }
    ForwardIo *const io = FORWARD_IO(work);
    ForwardCtx *const ctx = FORWARD_CTX(work);
    const ForwardInputArgs *const args = &io->input_args;
    const embed_word len = idemip_ip4_hdr_len(args->datagram);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->hdr, .src = args->datagram, .bytes = len);
    const Ip4OptionUpdateArgs update = {.hdr = ctx->hdr,
                                        .netif = ctx->units.netif,
                                        .out_addr =
                                            forward_netif(work, args->netif, idemip_ip4_src(args->datagram))->addr,
                                        .timestamp = args->now_ms | FORWARD_OTHER_CLOCK,
                                        .source_route = IDEMIP_IP4_OPTION_PASS,
                                        .record_route = IDEMIP_IP4_OPTION_PASS,
                                        .timestamps = ctx->units.timestamps};
    const Ip4OptionUpdate done = ip4_forward_options.update(&update);
    if (done.result == IDEMIP_IP4_OPTIONS_PROBLEM)
    {
        forward_owe(io, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, (embed_u8)IDEMIP_ICMP_PP_POINTER,
                    (embed_u32)done.pointer << IDEMIP_ICMP_POINTER_SHIFT);
        return;
    }
    if (done.result == IDEMIP_IP4_OPTIONS_OK)
    {
        const embed_bool same = (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = ctx->hdr, .other = args->datagram,
                                                        .bytes = len) == 0);
        io->arrived = same ? EMBED_NULL : ctx->hdr;
        io->status = IDEMIP_OK;
    }
}
#endif

void idemip_forward_input(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    if (!forward_begin(work))
    {
        return;
    }
    const embed_u8 version = (embed_u8)(FORWARD_IO(work)->input_args.datagram[0] >> FORWARD_VERSION_SHIFT);
#if IDEMIP_ENABLE_IPV4
    if (version == IDEMIP_IP4_VERSION)
    {
        forward_ip4(work);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (version == IDEMIP_IP6_VERSION)
    {
        forward_ip6(work);
    }
#endif
}

EMBED_END_DECLS

#endif // (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
