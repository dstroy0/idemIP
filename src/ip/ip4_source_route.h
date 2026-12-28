// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_source_route.h
 * @brief The two source route options of RFC 791 sec 3.1, as a host sends and receives them.
 *
 * RFC 1122 sec 3.2.1.8 (c): "A host MUST support originating a source route and MUST be able to act as the final
 * destination of a source route." @ref Ip4SourceRouteNs::read tells a route that ended here from one that did not, and
 * gives the return route. @ref Ip4SourceRouteNs::write puts a route in a header that goes out.
 *
 * This host does not forward a datagram along a source route. RFC 1122 sec 3.3.5 has that as a MAY.
 *
 * Reads and writes the header that the operands name. Holds nothing.
 */

#ifndef IDEMIP_IP4_SOURCE_ROUTE_H
#define IDEMIP_IP4_SOURCE_ROUTE_H

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief RFC 791 sec 3.1: "Each internet address is 32 bits or 4 octets." */
#define IDEMIP_IP4_ROUTE_HOP_BYTES 4u

/** @brief The addresses that a route can have. The 40 option octets hold three octets of option header and nine. */
#define IDEMIP_IP4_ROUTE_HOPS 9u

/** @brief The octets that a route of @p hops addresses adds to a header, with one No Operation in front of it. */
#define IDEMIP_IP4_ROUTE_BYTES(hops) (((embed_word)(hops) << 2) + 4u)

/**
 * @brief A route from this host, in the order of travel.
 *
 * @var Ip4SourceRoute::hop    the gateways in host order. The destination is not one of them.
 * @var Ip4SourceRoute::count  how many there are. Zero is no route.
 * @var Ip4SourceRoute::strict the option is Strict Source and Record Route
 */
typedef struct
{
    embed_u32 hop[IDEMIP_IP4_ROUTE_HOPS];
    embed_u8 count;
    embed_bool strict;
} Ip4SourceRoute;

/** @brief What the source route option of a received header says. */
EMBED_ENUM_BYTE(IdemIpIp4RouteKind,
                IDEMIP_IP4_ROUTE_NONE = 0,   ///< the header has no source route
                IDEMIP_IP4_ROUTE_COMPLETE,   ///< the route ended at the Destination Address
                IDEMIP_IP4_ROUTE_INCOMPLETE, ///< the route goes on to another host
                IDEMIP_IP4_ROUTE_BAD,        ///< RFC 6274 sec 3.13.2.3 has the datagram dropped
);

/**
 * @brief What a read takes.
 *
 * @var Ip4RouteReadArgs::hdr          a header that @ref idemip_ip4_verify passed
 * @var Ip4RouteReadArgs::return_route where the return route goes. Its count is zero unless the route is complete.
 * @var Ip4RouteReadArgs::problem      where the octet that a Parameter Problem points at goes, from the start of the
 *                                     header. It is written for IDEMIP_IP4_ROUTE_BAD alone
 */
typedef struct
{
    const embed_u8 *hdr;
    Ip4SourceRoute *return_route;
    embed_u8 *problem;
} Ip4RouteReadArgs;

/**
 * @brief What a write takes.
 *
 * @var Ip4RouteWriteArgs::hdr   a header of 20 octets from @ref idemip_ip4_build, with the last destination in it. The
 *                               payload starts @ref Ip4SourceRouteNs::len octets behind it, and the write fills the
 * gap.
 * @var Ip4RouteWriteArgs::route the route to put in it
 */
typedef struct
{
    embed_u8 *hdr;
    const Ip4SourceRoute *route;
} Ip4RouteWriteArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    IdemIpIp4RouteKind (*read)(const Ip4RouteReadArgs *args);
    embed_word (*write)(const Ip4RouteWriteArgs *args);
    const embed_u8 *(*destination)(const embed_u8 *hdr);
    embed_bool (*valid)(const Ip4SourceRoute *route);
    embed_word (*len)(const Ip4SourceRoute *route);
    void (*back)(const embed_u8 *hdr, embed_u8 pointer, Ip4SourceRoute *route);
} Ip4SourceRouteNs;
EMBED_TABLE_LAYOUT(Ip4SourceRouteNs, read, write, destination, valid, len, back);

/**
 * @brief Read the source route of a datagram that came to an address of this host.
 *
 * @param args the header, and where the return route goes
 * @return What the option says.
 */
IdemIpIp4RouteKind idemip_ip4_source_route_read(const Ip4RouteReadArgs *args);

/**
 * @brief Put a source route in a header, and compute its checksum again.
 *
 * The Destination Address becomes the first gateway, so the caller sends the datagram there. A TCP or UDP checksum
 * covers the last destination.
 *
 * @param args the header and the route
 * @return The octets that the header grew by. Zero where the route has no address or a bad one, where the header has
 *         options, or where the datagram would be too long. The header then stays as it was.
 */
embed_word idemip_ip4_source_route_write(const Ip4RouteWriteArgs *args);

/**
 * @brief The last destination of a header that this host sent, from the quote of an ICMP error.
 *
 * @param hdr the header, whole
 * @return The last address of a route that is not complete, and else the Destination Address. Network order.
 */
const embed_u8 *idemip_ip4_source_route_destination(const embed_u8 *hdr);

/**
 * @brief The route of an ICMP error message about a datagram: the part of its source route that it went by, in reverse.
 *
 * RFC 1812 sec 4.3.2.6 has the message go back by "the portion before the pointer of the route recorded in the source
 * route option of the original packet", UNLESS it is "an ICMP Parameter Problem complaining about a source route
 * option".
 *
 * @param hdr     the header of the datagram, which @ref idemip_ip4_verify passed
 * @param pointer the octet that a Parameter Problem names, and zero for each other message
 * @param route   takes the route. Its count is zero where the message goes straight to the source
 */
void idemip_ip4_source_route_back(const embed_u8 *hdr, embed_u8 pointer, Ip4SourceRoute *route);

/**
 * @brief Whether each address of a route names one host.
 *
 * @param route the route
 * @return False for more than IDEMIP_IP4_ROUTE_HOPS addresses, and for a broadcast, multicast, loopback, reserved or
 *         unspecified one. A route of zero addresses is valid.
 */
embed_bool idemip_ip4_source_route_valid(const Ip4SourceRoute *route);

/**
 * @brief The octets that a route adds to a header: the IPoptionsize of RFC 9293 sec 3.7.1.
 *
 * @param route the route
 * @return Zero for a route of zero addresses.
 */
embed_word idemip_ip4_source_route_len(const Ip4SourceRoute *route);

EMBED_TABLE_STORAGE Ip4SourceRouteNs ip4_source_route EMBED_UNUSED = {
    .read = idemip_ip4_source_route_read,
    .write = idemip_ip4_source_route_write,
    .destination = idemip_ip4_source_route_destination,
    .valid = idemip_ip4_source_route_valid,
    .len = idemip_ip4_source_route_len,
    .back = idemip_ip4_source_route_back,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_IP4_SOURCE_ROUTE_H
