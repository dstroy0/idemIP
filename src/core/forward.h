// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file forward.h
 * @brief The way of a datagram through a router: RFC 1812 sec 5.2.1 for IPv4, and RFC 8200 sec 3 for IPv6.
 *
 * ip4_route.h has the routes of IPv4, nd6.h those of IPv6, ip4_forward.h and ip6_forward.h the decision, and
 * ip4_forward_options.h the options. This unit runs them. It hears of each datagram for another host from dispatch, and
 * it gives the datagram to output, which finds the hardware address and puts the frames in the ring. Where a datagram
 * goes no further, the result names the ICMP error for its source, and dispatch sends it.
 *
 * RFC 1122 sec 3.3.4.2 has forwarding off in a host with more than one interface, so a dispatch with no such unit bound
 * drops the datagram. An interface that if_bind did not take is no way in and no way out.
 */

#ifndef IDEMIP_FORWARD_H
#define IDEMIP_FORWARD_H

#include "src/igmp/querier.h"
#include "src/ip/ip4_forward_options.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ip4_security.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD

EMBED_BEGIN_DECLS

/**
 * @brief What bind takes. Each borrow is one that its own clear has run on.
 *
 * @var ForwardBindArgs::stats        the counters, or null
 * @var ForwardBindArgs::netif        the interface table
 * @var ForwardBindArgs::output       the send path, which takes each datagram that goes on
 * @var ForwardBindArgs::ip4_addr     the address unit, for a node that forwards IPv4
 * @var ForwardBindArgs::ip4_route    the routes of IPv4. The connected networks and the gateway of each interface are
 * in the choice without a row
 * @var ForwardBindArgs::ip4_forward  the decision and the switches of IPv4, or null for a node that forwards no IPv4
 * @var ForwardBindArgs::source_route the rule for a source route. RFC 7126 sec 4.3.5 has the three rules
 * @var ForwardBindArgs::record_route the rule for Record Route
 * @var ForwardBindArgs::timestamps   the rule for the Internet Timestamp. This node has a clock from its start, so its
 *                                    timestamps have the high order bit set (RFC 791 sec 3.1)
 * @var ForwardBindArgs::querier      the groups that each link has listeners of (querier.h), or null for a router that
 *                                    forwards no group
 * @var ForwardBindArgs::ip6_forward  the decision of IPv6, or null for a node that forwards no IPv6. Its routes are in
 *                                    the Nd6 borrow of each interface: a prefix of the link, a router, or a route of
 * RFC 4191
 */
typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *output;
#if IDEMIP_RUNS_QUERIER
    embed_u8 *querier;
#endif
#if IDEMIP_ENABLE_IPV4
    embed_u8 *ip4_addr;
    embed_u8 *ip4_route;
    embed_u8 *ip4_forward;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *ip6_forward;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    IdemIpIp4OptionRule source_route;
    IdemIpIp4OptionRule record_route;
    IdemIpIp4OptionRule timestamps;
#endif
} ForwardBindArgs;

/**
 * @brief What if_bind takes: one interface that datagrams go through.
 *
 * @var ForwardIfArgs::nd6            its Neighbor Discovery caches, or null for one that forwards no IPv6
 * @var ForwardIfArgs::check_source   a datagram that came by this interface goes on only where its source address
 * passes
 *                                    @c source_method. RFC 1812 sec 5.3.8 has this per interface, and has it off by
 *                                    default
 * @var ForwardIfArgs::source_method  the method of RFC 3704
 * @var ForwardIfArgs::check_source6  an IPv6 packet that came by this interface goes on only where the path back to its
 *                                    source leaves by it too (RFC 3704 sec 2.2)
 * @var ForwardIfArgs::index          which interface
 */
typedef struct
{
#if IDEMIP_ENABLE_IPV6
    embed_u8 *nd6;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_REVERSE_PATH
    embed_bool check_source;
    IdemIpIp4ReversePath source_method;
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_REVERSE_PATH
    embed_bool check_source6;
#endif
    embed_u8 index;
} ForwardIfArgs;

/**
 * @brief What input takes: one datagram for another host.
 *
 * @var ForwardInputArgs::datagram      the datagram from its IP header on, which dispatch found valid
 * @var ForwardInputArgs::link_dst      the Destination Address of its frame
 * @var ForwardInputArgs::now_ms        the millisecond clock
 * @var ForwardInputArgs::netif         the interface it came on
 * @var ForwardInputArgs::source_routed it came to an address of this node, and its source route goes on
 * @var ForwardInputArgs::label         its RFC 1108 label, with a level of zero for an interface that has no parameters
 */
typedef struct
{
    const embed_u8 *datagram;
    const embed_u8 *link_dst;
    embed_u32 now_ms;
    embed_u8 netif;
    embed_bool source_routed;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
} ForwardInputArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var ForwardIo::owed_target    with a Redirect of IPv6, the better first hop, IDEMIP_IP6_ADDR_LEN octets. It stands
 *                                until the next call
 * @var ForwardIo::owed_target_ll its hardware address, or null where no cache has it
 * @var ForwardIo::arrived        with arrived, the header with the time of this router, or null where the datagram
 * stays as it is. It stands until the next call
 * @var ForwardIo::owed_word      the 32 bits behind the checksum of the message: a pointer, an MTU, or the gateway of a
 *                                Redirect of IPv4
 * @var ForwardIo::status         OK where the datagram went on, BUSY where the send path has no room and the datagram
 * is lost, and ERR where it goes no further
 * @var ForwardIo::owed_type      the type of the ICMP message
 * @var ForwardIo::owed_code      its code
 * @var ForwardIo::owed           the source gets that message. With an OK, it is a Redirect
 */
typedef struct
{
    ForwardBindArgs bind_args;
    ForwardIfArgs if_args;
    ForwardInputArgs input_args;

#if IDEMIP_ENABLE_IPV6
    const embed_u8 *owed_target;
    const embed_u8 *owed_target_ll;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    const embed_u8 *arrived;
#endif
    embed_u32 owed_word;
    IdemIpStatus status;
    embed_u8 owed_type;
    embed_u8 owed_code;
    embed_bool owed;
} ForwardIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_FORWARD_OFF_IO 0u ///< the operand and result block
#define IDEMIP_FORWARD_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_FORWARD_OFF_IO + EMBED_SIZEOF(ForwardIo), IDEMIP_ALIGN)
#define IDEMIP_FORWARD_OFF_IFS IDEMIP_FORWARD_CTX_BYTES ///< what if_bind took
#define IDEMIP_FORWARD_OFF_END                                                                                         \
    (IDEMIP_FORWARD_OFF_IFS + ((embed_word)IDEMIP_NETIF_COUNT << IDEMIP_FORWARD_IF_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_FORWARD_IO(w) ((ForwardIo *)(void *)((w) + IDEMIP_FORWARD_OFF_IO))

/**
 * @brief The forwarding path of a router.
 *
 *   Forward.clear(work);
 *   IDEMIP_FORWARD_IO(work)->bind_args = ...;
 *   Forward.bind(work);
 *   IDEMIP_FORWARD_IO(work)->if_args = ...;   // for each interface
 *   Forward.if_bind(work);
 *
 * Give the borrow to @ref DispatchBindArgs::forward, and nothing more is left to do.
 *
 * @var ForwardNs::clear   zero the context, and mark the borrow usable
 * @var ForwardNs::bind    take the units that this one runs. It takes back each interface
 * @var ForwardNs::if_bind take one interface
 * @var ForwardNs::input   route one datagram, and send it or say why not
 * @var ForwardNs::group   send one datagram of a multicast group to each other link that has a listener of it. OK where
 *                         one copy or more went. No message goes back for a group
 * @var ForwardNs::arrived take a datagram of IPv4 for this router, in the same operands. Its Timestamp option gets the
 *                         time (RFC 1812 sec 4.2.2.1). ERR for one that goes no further, with a message or with none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const if_bind)(embed_u8 *work);
    void (*const input)(embed_u8 *work);
#if IDEMIP_RUNS_QUERIER
    void (*const group)(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    void (*const arrived)(embed_u8 *work);
#endif
} ForwardNs;

void idemip_forward_clear(embed_u8 *work);
void idemip_forward_bind(embed_u8 *work);
void idemip_forward_if_bind(embed_u8 *work);
void idemip_forward_input(embed_u8 *work);
#if IDEMIP_RUNS_QUERIER
void idemip_forward_group(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
void idemip_forward_arrived(embed_u8 *work);
#endif

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE ForwardNs Forward EMBED_UNUSED = {
    .clear = idemip_forward_clear,
    .bind = idemip_forward_bind,
    .if_bind = idemip_forward_if_bind,
    .input = idemip_forward_input,
#if IDEMIP_RUNS_QUERIER
    .group = idemip_forward_group,
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    .arrived = idemip_forward_arrived,
#endif
};

EMBED_END_DECLS

#endif // (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD

#endif // IDEMIP_FORWARD_H
