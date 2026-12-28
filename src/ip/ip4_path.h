// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_path.h
 * @brief The path of one IPv4 datagram from this host: the interface, the next hop, the source address and the MTU.
 *
 * RFC 1122 sec 3.3.1.1 and sec 3.3.1.2 have the next hop, RFC 3927 sec 2.6.2 the one of a link-local address, and RFC
 * 1122 sec 3.3.4.3 the source address.
 *
 * This unit holds nothing. The tables are the ones that the operands name, and the one thing that it writes is the
 * routing table, which gets the state and the default gateway of each interface.
 */

#ifndef IDEMIP_IP4_PATH_H
#define IDEMIP_IP4_PATH_H

#include "src/ip/ip4_route.h"
#include "src/ip/ip_path_defines.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/**
 * @brief What a choice takes.
 *
 * @var Ip4PathArgs::netif      the interface table
 * @var Ip4PathArgs::loopif     the loopback interface, or null, and a datagram to this host then has no path
 * @var Ip4PathArgs::ip4_addr   the address unit
 * @var Ip4PathArgs::ip4_route  the routing table, or null, and the gateway of each interface is then the only one
 * @var Ip4PathArgs::now_ms     the millisecond clock the caller read before the call
 * @var Ip4PathArgs::dst        the destination, host order
 * @var Ip4PathArgs::src        the source, or 0 to have one chosen
 * @var Ip4PathArgs::tos        the Type of Service, which RFC 1122 sec 3.3.1.3 has in the choice of a route
 * @var Ip4PathArgs::on         the interface to send on, or IDEMIP_PATH_NETIF_ANY
 * @var Ip4PathArgs::unnumbered a datagram to a group can go before the interface has an address (RFC 9776 sec 4.2.14)
 */
typedef struct
{
    embed_u8 *netif;
    embed_u8 *loopif;
    embed_u8 *ip4_addr;
    embed_u8 *ip4_route;
    embed_u32 now_ms;
    embed_u32 dst;
    embed_u32 src;
    embed_u8 tos;
    embed_u8 on;
    embed_bool unnumbered;
} Ip4PathArgs;

/**
 * @brief The path.
 *
 * @var Ip4Path::src         the source address, host order
 * @var Ip4Path::next_hop    the address that ARP resolves: the destination itself, or a gateway
 * @var Ip4Path::probe       the gateway that RFC 1122 sec 3.3.1.4 has a probe for, or 0
 * @var Ip4Path::mtu         the MTU of the interface, or the path MTU of RFC 1191 where it is lower
 * @var Ip4Path::probe_netif the interface of @c probe
 * @var Ip4Path::netif       the interface, or IDEMIP_PATH_NETIF_ANY for a datagram to this host
 * @var Ip4Path::routed      a row of the routing table has it
 * @var Ip4Path::direct      forward alone: the next hop is the destination. With no route, a network of the destination
 *                           is connected, and @c tos_blocked says why it has none
 * @var Ip4Path::tos_blocked forward alone: routes have the destination, and none of them the Type of Service (RFC 1812
 *                           sec 4.3.3.1)
 */
typedef struct
{
    embed_u32 src;
    embed_u32 next_hop;
    embed_u32 probe;
    embed_u16 mtu;
    embed_u16 link_mtu; ///< the MTU of the interface, which bounds a probe of the path MTU (RFC 4821 sec 9)
    embed_u8 probe_netif;
    embed_u8 netif;
    IdemIpPathCast cast;
    embed_bool routed;
    embed_bool direct;
    embed_bool tos_blocked;
} Ip4Path;

/**
 * @brief The choice. Each entry is a function of its operands and the tables that they name.
 *
 * @var Ip4PathNs::choose the path of a destination
 * @var Ip4PathNs::forward the path of a datagram of another host. RFC 1812 sec 5.2.4.3 has the longest prefix, over the
 * connected networks and the routing table together. The operands have a routing table, and @c src and @c on mean
 * nothing. The MTU is the one of the interface. An address of this node has no such path
 * @var Ip4PathNs::source_ok whether the source address @c src can come on the interface @c on, by a method of RFC 3704.
 * The table has no row for a connected network, so it is asked together with the interfaces
 * @var Ip4PathNs::owner  the interface that has an address, or IDEMIP_PATH_NETIF_ANY
 * @var Ip4PathNs::table  the routing table, after the state and the gateway of each interface went into it. The
 * operands have one
 */
typedef struct
{
    IdemIpPathError (*const choose)(const Ip4PathArgs *ask, Ip4Path *path);
#if IDEMIP_ENABLE_FORWARD
    IdemIpPathError (*const forward)(const Ip4PathArgs *ask, Ip4Path *path);
    embed_bool (*const source_ok)(const Ip4PathArgs *ask, IdemIpIp4ReversePath method);
#endif
    embed_u8 (*const owner)(embed_u8 *netif, embed_u32 addr);
    Ip4RouteIo *(*const table)(const Ip4PathArgs *ask);
} Ip4PathNs;

IdemIpPathError idemip_ip4_path_choose(const Ip4PathArgs *ask, Ip4Path *path);
#if IDEMIP_ENABLE_FORWARD
IdemIpPathError idemip_ip4_path_forward(const Ip4PathArgs *ask, Ip4Path *path);
embed_bool idemip_ip4_path_source_ok(const Ip4PathArgs *ask, IdemIpIp4ReversePath method);
#endif
embed_u8 idemip_ip4_path_owner(embed_u8 *netif, embed_u32 addr);
Ip4RouteIo *idemip_ip4_path_table(const Ip4PathArgs *ask);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip4PathNs ip4_path EMBED_UNUSED = {
    .choose = idemip_ip4_path_choose,
#if IDEMIP_ENABLE_FORWARD
    .forward = idemip_ip4_path_forward,
    .source_ok = idemip_ip4_path_source_ok,
#endif
    .owner = idemip_ip4_path_owner,
    .table = idemip_ip4_path_table,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_IP4_PATH_H
