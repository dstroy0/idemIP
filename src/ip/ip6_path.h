// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_path.h
 * @brief The path of one IPv6 packet from this host: the interface, the next hop, the source address and the MTU.
 *
 * RFC 4861 sec 5.2 has the next-hop determination: the Destination Cache first, then the Prefix List, then the Default
 * Router List. RFC 6724 sec 4 and sec 5 have the source address, and RFC 8028 sec 3.4 the pair of the two.
 *
 * This unit holds nothing. The tables that it reads are the ones that the operands name, and the one thing that it
 * writes is the Destination Cache entry of the path.
 */

#ifndef IDEMIP_IP6_PATH_H
#define IDEMIP_IP6_PATH_H

#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/** @brief No interface: a path that names none lets the rules choose one. */
#define IDEMIP_IP6_PATH_NETIF_ANY 0xFFu

/** @brief What kind of receiver the destination is. */
EMBED_ENUM_BYTE(IdemIpIp6PathCast,
                IDEMIP_IP6_PATH_UNICAST = 0, ///< one node, whose link-layer address Neighbor Discovery has
                IDEMIP_IP6_PATH_GROUP,       ///< a multicast group, RFC 4291 sec 2.7
                IDEMIP_IP6_PATH_HOST,        ///< this host itself
);

/** @brief Why there is no path. */
EMBED_ENUM_BYTE(IdemIpIp6PathError,
                IDEMIP_IP6_PATH_ERR_NONE = 0,    ///< there is one
                IDEMIP_IP6_PATH_ERR_ARGS,        ///< an operand that no path can have
                IDEMIP_IP6_PATH_ERR_DESTINATION, ///< an address that is no destination (RFC 4291 sec 2.5.2, sec 2.7)
                IDEMIP_IP6_PATH_ERR_NO_ROUTE,    ///< no interface and no router reaches it
                IDEMIP_IP6_PATH_ERR_SOURCE,      ///< the source is not of this host, or its scope does not reach
);

/**
 * @brief What a choice takes.
 *
 * @var Ip6PathArgs::netif     the interface table
 * @var Ip6PathArgs::select    the RFC 6724 unit. Its candidates are this unit's to write, and its policies are not
 * @var Ip6PathArgs::loopif    the loopback interface, or null, and a packet to this host then has no path
 * @var Ip6PathArgs::nd6       the Neighbor Discovery state of each interface, IDEMIP_NETIF_COUNT of them, null for none
 * @var Ip6PathArgs::dst       the destination
 * @var Ip6PathArgs::src       the source, or null to have one chosen. The unspecified address goes to a group alone
 * @var Ip6PathArgs::now_ms    the millisecond clock the caller read before the call
 * @var Ip6PathArgs::share_key the word of RFC 4311 sec 2 load sharing, one draw per boot
 * @var Ip6PathArgs::on        the interface to send on, or IDEMIP_IP6_PATH_NETIF_ANY
 */
typedef struct
{
    uint8_t *netif;
    uint8_t *select;
    uint8_t *loopif;
    uint8_t *const *nd6;
    const uint8_t *dst;
    const uint8_t *src;
    uint32_t now_ms;
    uint32_t share_key;
    uint8_t on;
} Ip6PathArgs;

/**
 * @brief The path.
 *
 * @var Ip6Path::src       the source address
 * @var Ip6Path::next_hop  the address that Neighbor Discovery resolves: the destination itself, or a router
 * @var Ip6Path::probe     a router that RFC 4191 sec 3.5 has one Neighbor Solicitation for, unread without @c probed
 * @var Ip6Path::mtu       the longest packet that the path takes in one frame: the MTU of the link, or the path MTU of
 *                         RFC 8201 where it is lower
 * @var Ip6Path::hop_limit CurHopLimit of the interface (RFC 4861 sec 6.3.2), and 1 for a group (RFC 3493 sec 5.2)
 * @var Ip6Path::netif     the interface, or IDEMIP_IP6_PATH_NETIF_ANY for a packet to this host
 */
typedef struct
{
    uint8_t src[IDEMIP_IP6_ADDR_LEN];
    uint8_t next_hop[IDEMIP_IP6_ADDR_LEN];
    uint8_t probe[IDEMIP_IP6_ADDR_LEN];
    uint16_t mtu;
    uint8_t hop_limit;
    uint8_t netif;
    IdemIpIp6PathCast cast;
    embed_bool probed;
} Ip6Path;

/** @brief The choice. It is a function of its operands and the tables that they name. */
typedef struct
{
    IdemIpIp6PathError (*const choose)(const Ip6PathArgs *args, Ip6Path *path);
} Ip6PathNs;

IdemIpIp6PathError idemip_ip6_path_choose(const Ip6PathArgs *args, Ip6Path *path);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip6PathNs ip6_path EMBED_UNUSED = {.choose = idemip_ip6_path_choose};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_IP6_PATH_H
