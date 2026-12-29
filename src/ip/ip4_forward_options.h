// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_forward_options.h
 * @brief The options of an IPv4 datagram that a router forwards, RFC 1812 sec 5.3.13.
 *
 * Three options have slots that a router fills: the source routes (sec 5.3.13.4), Record Route (sec 5.3.13.5) and the
 * Internet Timestamp (sec 5.3.13.6). Each other option goes through unchanged (sec 5.3.13.1).
 *
 * A caller reads @ref Ip4ForwardOptionsNs::next first, because the next address of a source route is what the routing
 * table takes. It calls @ref Ip4ForwardOptionsNs::update when the route gives the interface, since each option records
 * the address of that interface.
 *
 * The end of the way fills Record Route and the Internet Timestamp too. RFC 1122 sec 3.2.2.6 has the two of an Echo
 * Request updated and put in the Echo Reply, and @ref Ip4ForwardOptionsNs::reply does that.
 *
 * Reads and writes the header that the operands name. Holds nothing.
 */

#ifndef IDEMIP_IP4_FORWARD_OPTIONS_H
#define IDEMIP_IP4_FORWARD_OPTIONS_H

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS

EMBED_BEGIN_DECLS

/** @brief What a router does with one option, the three settings of RFC 7126 sec 4.3.5. Zero obeys RFC 1812. */
EMBED_ENUM_BYTE(IdemIpIp4OptionRule,
                IDEMIP_IP4_OPTION_PROCESS = 0, ///< RFC 791 sec 3.1 as written
                IDEMIP_IP4_OPTION_PASS,        ///< the datagram goes on as if the option were not there
                IDEMIP_IP4_OPTION_DROP,        ///< the datagram goes no further
);

/** @brief What an update made of the datagram. */
EMBED_ENUM_BYTE(IdemIpIp4OptionResult,
                IDEMIP_IP4_OPTIONS_OK = 0,  ///< the datagram goes on
                IDEMIP_IP4_OPTIONS_DROP,    ///< a rule of the caller drops it, and no error goes back
                IDEMIP_IP4_OPTIONS_PROBLEM, ///< it is in error, and an ICMP Parameter Problem can go back
);

/**
 * @brief The next step of a source route.
 *
 * @var Ip4RouteStep::address the address that takes the place of the Destination Address, host order
 * @var Ip4RouteStep::found   the route goes on. The other members mean nothing without it.
 * @var Ip4RouteStep::strict  the next host must be on a network that this one is on (RFC 791 sec 3.1). RFC 1122 sec
 *                            3.3.5 (B) answers one that is not with Destination Unreachable code 5.
 */
typedef struct
{
    embed_u32 address;
    embed_bool found;
    embed_bool strict;
} Ip4RouteStep;

/**
 * @brief What an update takes.
 *
 * @var Ip4OptionUpdateArgs::hdr          a header that @ref idemip_ip4_verify passed. The update writes it.
 * @var Ip4OptionUpdateArgs::netif        the interface table, for the addresses of this router. EMBED_NULL has none.
 * @var Ip4OptionUpdateArgs::out_addr     the address of the interface that the datagram leaves by, host order. RFC 791
 *                                        sec 3.1: "as known in the environment into which this datagram is being
 *                                        forwarded".
 * @var Ip4OptionUpdateArgs::timestamp    milliseconds since midnight UT. The high order bit is set where the clock is
 *                                        another one.
 * @var Ip4OptionUpdateArgs::here         the Destination Address is an address of this router, so a source route takes
 *                                        its next step here
 * @var Ip4OptionUpdateArgs::source_route the rule for the two source routes
 * @var Ip4OptionUpdateArgs::record_route the rule for Record Route
 * @var Ip4OptionUpdateArgs::timestamps   the rule for the Internet Timestamp
 */
typedef struct
{
    embed_u8 *hdr;
    embed_u8 *netif;
    embed_u32 out_addr;
    embed_u32 timestamp;
    embed_bool here;
    IdemIpIp4OptionRule source_route;
    IdemIpIp4OptionRule record_route;
    IdemIpIp4OptionRule timestamps;
} Ip4OptionUpdateArgs;

/**
 * @brief What an update gives.
 *
 * @var Ip4OptionUpdate::result  what became of the datagram
 * @var Ip4OptionUpdate::pointer the Pointer of the Parameter Problem, octets into the header
 */
typedef struct
{
    IdemIpIp4OptionResult result;
    embed_u8 pointer;
} Ip4OptionUpdate;

/**
 * @brief What a reply takes.
 *
 * @var Ip4OptionReplyArgs::request      the header of the Echo Request, which @ref idemip_ip4_verify passed. For a
 *                                       datagram that came in fragments, it is the header of the first one.
 * @var Ip4OptionReplyArgs::hdr          the header of the Echo Reply. It can have the option that
 *                                       ip4_source_route.write put there. The payload starts
 *                                       @ref Ip4ForwardOptionsNs::reply_len octets behind it, and the reply fills the
 *                                       gap.
 * @var Ip4OptionReplyArgs::netif        the interface table, for the addresses of this host. EMBED_NULL has none.
 * @var Ip4OptionReplyArgs::addr         the Source Address of the reply, host order. The options record it.
 * @var Ip4OptionReplyArgs::timestamp    as @ref Ip4OptionUpdateArgs::timestamp, for the arrival of the request
 * @var Ip4OptionReplyArgs::stamped      the Timestamp option of the request has the time of this node already, so the
 *                                       reply takes it as it is
 * @var Ip4OptionReplyArgs::record_route the rule for Record Route. A rule that is not PROCESS leaves the option out.
 * @var Ip4OptionReplyArgs::timestamps   the rule for the Internet Timestamp, which works the same
 */
typedef struct
{
    const embed_u8 *request;
    embed_u8 *hdr;
    embed_u8 *netif;
    embed_u32 addr;
    embed_u32 timestamp;
    embed_bool stamped;
    IdemIpIp4OptionRule record_route;
    IdemIpIp4OptionRule timestamps;
} Ip4OptionReplyArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    Ip4RouteStep (*next)(const embed_u8 *hdr);
    Ip4RouteStep (*here)(embed_u8 *hdr, embed_u8 *netif);
    Ip4OptionUpdate (*update)(const Ip4OptionUpdateArgs *args);
    embed_word (*reply_len)(const embed_u8 *request);
    embed_word (*reply)(const Ip4OptionReplyArgs *args);
} Ip4ForwardOptionsNs;
EMBED_TABLE_LAYOUT(Ip4ForwardOptionsNs, next, here, update, reply_len, reply);

/**
 * @brief Read the next step of a source route, for a datagram that came to an address of this router.
 *
 * @param hdr a header that @ref idemip_ip4_verify passed
 * @return The step. RFC 1812 sec 5.2.4.1 has it as "the next IP Destination Address".
 */
Ip4RouteStep idemip_ip4_forward_options_next(const embed_u8 *hdr);

/**
 * @brief Take each step of a source route whose next host is this router again, and compute the checksum again.
 *
 * A route can name two interfaces of one router, one behind the other. The other options stay as they are, because the
 * datagram did not leave this router between the two.
 *
 * @param hdr   a header that @ref idemip_ip4_verify passed. The steps write it.
 * @param netif the interface table, for the addresses of this router
 * @return The step to the first other host. With no such step, the datagram is for this router.
 */
Ip4RouteStep idemip_ip4_forward_options_here(embed_u8 *hdr, embed_u8 *netif);

/**
 * @brief Take the step of a source route, record this router in each option, and compute the checksum again.
 *
 * @param args the header, the interface and the rules
 * @return What became of the datagram. A header that is dropped or in error stays as it was.
 */
Ip4OptionUpdate idemip_ip4_forward_options_update(const Ip4OptionUpdateArgs *args);

/**
 * @brief The octets that the recorded options of an Echo Request add to the header of its reply, with each rule
 * PROCESS.
 *
 * @param request the header of the request
 * @return A multiple of four. Zero where the request has neither option, or where its option area is in error.
 */
embed_word idemip_ip4_forward_options_reply_len(const embed_u8 *request);

/**
 * @brief Put the recorded options of an Echo Request in the header of its reply, with this host in each of them, and
 *        compute the checksum again.
 *
 * @param args the two headers, the address and the rules
 * @return The octets that the header grew by. Zero where there is nothing to put in it, where the option area of the
 *         request is in error, or where the reply has no room. The reply then stays as it was.
 */
embed_word idemip_ip4_forward_options_reply(const Ip4OptionReplyArgs *args);

EMBED_TABLE_STORAGE Ip4ForwardOptionsNs ip4_forward_options EMBED_UNUSED = {
    .next = idemip_ip4_forward_options_next,
    .here = idemip_ip4_forward_options_here,
    .update = idemip_ip4_forward_options_update,
    .reply_len = idemip_ip4_forward_options_reply_len,
    .reply = idemip_ip4_forward_options_reply,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS

#endif // IDEMIP_IP4_FORWARD_OPTIONS_H
