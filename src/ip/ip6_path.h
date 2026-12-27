// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "src/ip/ip_path_defines.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/**
 * @brief What a choice takes.
 *
 * @var Ip6PathArgs::netif     the interface table
 * @var Ip6PathArgs::select    the RFC 6724 unit. Its candidates are this unit's to write, and its policies are not.
 * With
 *                             @c forwarding the packet has its source, so none is needed
 * @var Ip6PathArgs::loopif    the loopback interface, or null, and a packet to this host then has no path
 * @var Ip6PathArgs::nd6       the Neighbor Discovery state of each interface, IDEMIP_NETIF_COUNT of them, null for none
 * @var Ip6PathArgs::subnets   the delegated prefixes of the node (ip6_subnets.h), or null
 * @var Ip6PathArgs::dst       the destination
 * @var Ip6PathArgs::src       the source, or null to have one chosen. The unspecified address goes to a group alone
 * @var Ip6PathArgs::now_ms    the millisecond clock the caller read before the call
 * @var Ip6PathArgs::share_key the word of RFC 4311 sec 2 load sharing, one draw per boot
 * @var Ip6PathArgs::on        the interface to send on, or IDEMIP_PATH_NETIF_ANY
 * @var Ip6PathArgs::neighbor  the destination is a node of that link, whatever the Prefix List says, so no router is
 *                             in the path
 * @var Ip6PathArgs::prefer    which source address goes first, where @c src names none
 * @var Ip6PathArgs::forwarding the packet is one of another host, whose address is @c src. The Destination Cache has
 * the Redirects and the path MTU of this node, so the path neither reads nor writes it (RFC 4861 sec 8.2). A group has
 * no such path.
 */
typedef struct
{
    embed_u8 *netif;
    embed_u8 *select;
    embed_u8 *loopif;
    embed_u8 *const *nd6;
#if IDEMIP_RUNS_IP6_SUBNETS
    embed_u8 *subnets;
#endif
    const embed_u8 *dst;
    const embed_u8 *src;
    embed_u32 now_ms;
    embed_u32 share_key;
    embed_u8 on;
    embed_bool neighbor;
    embed_bool forwarding;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    IdemIpIp6Prefer prefer;
#endif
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
 * @var Ip6Path::netif     the interface, or IDEMIP_PATH_NETIF_ANY for a packet to this host
 */
typedef struct
{
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    embed_u8 next_hop[IDEMIP_IP6_ADDR_LEN];
    embed_u8 probe[IDEMIP_IP6_ADDR_LEN];
    embed_u16 mtu;
    embed_u16 link_mtu; ///< the MTU of the link, which bounds a probe of the path MTU (RFC 4821 sec 9)
    embed_u8 hop_limit;
    embed_u8 netif;
    IdemIpPathCast cast;
    embed_bool probed;
} Ip6Path;

/** @brief The choice. It is a function of its operands and the tables that they name. */
typedef struct
{
    IdemIpPathError (*const choose)(const Ip6PathArgs *args, Ip6Path *path);
    void (*const candidates)(const Ip6PathArgs *args); ///< each source address of each interface, for one sort
} Ip6PathNs;

IdemIpPathError idemip_ip6_path_choose(const Ip6PathArgs *args, Ip6Path *path);
void idemip_ip6_path_candidates(const Ip6PathArgs *args);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip6PathNs ip6_path EMBED_UNUSED = {.choose = idemip_ip6_path_choose,
                                                       .candidates = idemip_ip6_path_candidates};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_IP6_PATH_H
