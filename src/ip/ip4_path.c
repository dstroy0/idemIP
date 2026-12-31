// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_path.c
 * @brief The path of one IPv4 datagram from this host, over the tables that the caller names.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip4_path.h"

#if IDEMIP_ENABLE_IPV4

#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ipv4.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"

EMBED_BEGIN_DECLS

EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT < IDEMIP_PATH_NETIF_ANY, "IDEMIP_PATH_NETIF_ANY names no interface");

// RFC 3927 sec 2.1: 169.254/16, and sec 2.6.2 has 169.254.255.255 as its broadcast address.
#define PATH4_LINK_LOCAL 0xA9FE0000u
#define PATH4_LINK_LOCAL_MASK 0xFFFF0000u
#define PATH4_LINK_LOCAL_BROADCAST 0xA9FEFFFFu
#define PATH4_LIMITED_BROADCAST 0xFFFFFFFFu
#define PATH4_LOOPBACK 0x7F000000u
#define PATH4_LOOPBACK_MASK 0xFF000000u

// The interface that has the address, or IDEMIP_PATH_NETIF_ANY.
embed_u8 idemip_ip4_path_owner(embed_u8 *netif, embed_u32 addr)
{
    IDEMIP_NETIF_IO(netif)->route_args.dst = addr;
    Netif.find4(netif);
    return (IDEMIP_NETIF_IO(netif)->status == IDEMIP_OK) ? IDEMIP_NETIF_IO(netif)->index
                                                         : (embed_u8)IDEMIP_PATH_NETIF_ANY;
}

static const NetifIo *path4_netif(const Ip4PathArgs *ask, embed_u8 index)
{
    embed_u8 *const netif = ask->netif;
    IDEMIP_NETIF_IO(netif)->if_args.index = index;
    Netif.get(netif);
    return IDEMIP_NETIF_IO(netif);
}

// The same record, with the address of the interface that has @p peer on its network. An interface can have more than
// one address, and the longest mask decides between two that have the peer.
static const NetifIo *path4_near(const Ip4PathArgs *ask, embed_u8 index, embed_u32 peer)
{
    embed_u8 *const netif = ask->netif;
    IDEMIP_NETIF_IO(netif)->route_args = (NetifRouteArgs){.dst = peer, .index = index};
    Netif.near4(netif);
    return IDEMIP_NETIF_IO(netif);
}

// A link that a datagram can go out on. The record of the loopback interface is none (RFC 1122 sec 3.2.1.3 (g)), and
// the one of a tunnel with no address of IPv4 is none.
//
// RFC 1812 sec 3.3.6: "A router MUST have a mechanism to allow routing software to determine whether a physical
// interface is available to send packets or not"
static embed_bool path4_usable(const NetifIo *nf)
{
    const embed_u16 up = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    const embed_u16 bar =
        (embed_u16)(IDEMIP_NETIF_FLAG_LOOPBACK | ((nf->addr == 0u) ? (embed_u16)IDEMIP_NETIF_FLAG_TUNNEL : 0u));
    return (embed_bool)(nf->status == IDEMIP_OK && (nf->flags & (up | bar)) == up);
}

static embed_bool path4_link_local(embed_u32 addr)
{
    return (embed_bool)((addr & PATH4_LINK_LOCAL_MASK) == PATH4_LINK_LOCAL);
}

// What one pass over the interfaces finds for a destination.
typedef struct
{
    embed_u32 netmask;   // the address mask of connected
    embed_u8 connected;  // the interface on the network of the destination
    embed_u8 first;      // the one for a datagram that needs no network: a group, or the limited broadcast
    embed_u8 gated;      // the one with a gateway of its own, or with nothing but the link to send on
    embed_bool directed; // the destination is a broadcast address of connected
    embed_bool network;  // it is the obsolete one, with a host part of zero
} Path4Scan;

// RFC 1122 sec 3.3.1.1: the destination is on a connected network where it agrees with the address of the interface in
// each bit of the mask. The longest mask decides between two, and the interface of the source between two that are
// equal. RFC 950 sec 2.2 has the module "decide if a datagram can be sent directly to the destination on the local
// network or if it must be sent to a gateway", and keeps the address and the mask "on a per-interface basis; the
// expression in the conditional must then be evaluated for each interface."
//
// RFC 1122 sec 3.2.1.3: "A host MUST support the subnet extensions to IP [IP:3]."
// RFC 1122 sec 3.3.1.1: "The host IP layer MUST operate correctly in a minimal network environment, and in particular,
// when there are no gateways."
// RFC 1812 sec 4.2.1: "They MUST also implement its mandatory extensions"
static void path4_scan(const Ip4PathArgs *ask, embed_u8 home, Path4Scan *scan)
{
    embed_u8 *const ip4_addr = ask->ip4_addr;
    *scan = (Path4Scan){.connected = (embed_u8)IDEMIP_PATH_NETIF_ANY,
                        .first = (embed_u8)IDEMIP_PATH_NETIF_ANY,
                        .gated = (embed_u8)IDEMIP_PATH_NETIF_ANY};
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const NetifIo *const nf = path4_near(ask, i, ask->dst);
        if ((ask->on != IDEMIP_PATH_NETIF_ANY && ask->on != i) || !path4_usable(nf))
        {
            continue;
        }
        const embed_bool at_home = (embed_bool)(i == home);
        if (scan->first == IDEMIP_PATH_NETIF_ANY || at_home)
        {
            scan->first = i;
        }
        if (nf->addr == 0u)
        {
            continue;
        }
        // RFC 3927 sec 2.6.2 has a host with a link-local address alone ask the link for each destination.
        if ((nf->gw != 0u || path4_link_local(nf->addr)) && (scan->gated == IDEMIP_PATH_NETIF_ANY || at_home))
        {
            scan->gated = i;
        }
        Ip4AddrIo *const match = IDEMIP_IP4_ADDR_IO(ip4_addr);
        match->match_args = (Ip4AddrMatchArgs){.addr = ask->dst, .net = nf->addr, .netmask = nf->netmask};
        Ip4Addr.match(ip4_addr);
        if (match->on_subnet && (scan->connected == IDEMIP_PATH_NETIF_ANY || nf->netmask > scan->netmask ||
                                 (nf->netmask == scan->netmask && at_home)))
        {
            scan->connected = i;
            scan->netmask = nf->netmask;
            // RFC 1812 sec 5.3.5 of the obsolete form: "they MUST be treated according to the same rules that apply to
            // packets addressed to the non-obsolete forms". RFC 3021 sec 3.3: "If these packets are not silently
            // discarded, they MUST be treated as IP broadcasts."
            scan->directed = (embed_bool)(match->is_broadcast || match->is_network);
            scan->network = match->is_network;
        }
    }
}

// The routing table, with the state of each interface and its default gateway in it. The gateway is a row behind each
// other one, so a Redirect, a path MTU and the detection of a dead gateway hold for it too.
Ip4RouteIo *idemip_ip4_path_table(const Ip4PathArgs *ask)
{
    embed_u8 *const table = ask->ip4_route;
    Ip4RouteIo *const route = IDEMIP_IP4_ROUTE_IO(table);
    route->now_ms = ask->now_ms;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        const NetifIo *const nf = path4_near(ask, i, ask->dst);
        const embed_bool up = path4_usable(nf);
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
static void path4_gateway(const Ip4PathArgs *ask, embed_u8 home, const Path4Scan *scan, Ip4Path *path)
{
    embed_u8 *const table = ask->ip4_route;
    if (table != EMBED_NULL)
    {
        Ip4RouteIo *const route = idemip_ip4_path_table(ask);
        route->lookup_args = (Ip4RouteLookupArgs){.dst = ask->dst, .tos = ask->tos, .netif = home};
        if (home != IDEMIP_PATH_NETIF_ANY)
        {
            route->lookup_args.scope = IDEMIP_IP4_ROUTE_SCOPE_PREFER;
        }
        if (ask->on != IDEMIP_PATH_NETIF_ANY)
        {
            route->lookup_args.netif = ask->on;
            route->lookup_args.scope = IDEMIP_IP4_ROUTE_SCOPE_ONLY;
        }
        Ip4Route.lookup(table);
        if (route->status == IDEMIP_OK && route->netif < IDEMIP_NETIF_COUNT)
        {
            path->netif = route->netif;
            path->next_hop = route->path.next_hop;
            path->mtu = route->path.pmtu;
            path->probe = route->ask.addr;
            path->probe_netif = route->ask.netif;
            path->routed = EMBED_TRUE;
            return;
        }
    }
    path->netif = scan->gated;
    path->next_hop = 0u;
}

// The interface and the next hop of a destination that is not this host.
//
// RFC 3927 sec 2.6.2, for a link-local destination: "the sender MUST ARP for the destination address and then send its
// packet directly to the destination on the same physical link".
//
// RFC 3021 sec 3.3 (4): "SHOULD NOT originate datagrams addressed to 0.0.0.0 or { <Network-prefix>, 0 }." It goes on:
// "In a point-to-point link with a 31-bit mask, the configuration of such a mask SHOULD allow for the generation of
// datagrams addressed to { <Network-prefix>, 0 }."
// RFC 1812 sec 4.2.3.1: "This option SHOULD default to not generating them."
// RFC 3927 sec 2.6.2: "This MUST be done whether the interface is configured with a Link-Local or a routable IPv4
// address."
static IdemIpPathError path4_link_path(const Ip4PathArgs *ask, embed_u8 home, Ip4Path *path)
{
    Path4Scan scan;
    path4_scan(ask, home, &scan);
    path->next_hop = ask->dst;
    if (path->cast != IDEMIP_PATH_UNICAST)
    {
        path->netif = scan.first;
    }
    else if (scan.network)
    {
        return IDEMIP_PATH_ERR_DESTINATION;
    }
    else if (scan.connected != IDEMIP_PATH_NETIF_ANY)
    {
        path->netif = scan.connected;
        path->cast = scan.directed ? IDEMIP_PATH_BROADCAST : IDEMIP_PATH_UNICAST;
    }
    // RFC 3927 sec 2.6.2: "The host MUST NOT send a packet with an IPv4 Link-Local destination address to any router
    // for forwarding." A link-local source is one of one link, so its datagram stays there too.
    else if (path4_link_local(ask->dst) || path4_link_local(ask->src))
    {
        path->netif = scan.first;
    }
    else
    {
        path4_gateway(ask, home, &scan, path);
    }
    return (path->netif == IDEMIP_PATH_NETIF_ANY) ? IDEMIP_PATH_ERR_NO_ROUTE : IDEMIP_PATH_ERR_NONE;
}

// RFC 791 sec 3.3: "The internet module must check to see that the source address is one of the legal address for
// this host."
//
// RFC 1122 sec 3.3.4.2: "An application MUST be able to explicitly specify the source address for initiating a
// connection or a request."
// RFC 1122 sec 3.3.4.2: "In the absence of such a specification, the networking software MUST choose a source address."
// RFC 1122 sec 4.1.3.5: "An application program MUST be able to specify the IP source address to be used for sending a
// UDP datagram"
// RFC 1122 sec 4.1.3.6: "When a host sends a UDP datagram, the source address MUST be (one of) the IP address(es) of
// the host."
// RFC 1812 sec 4.2.2.11: "When a router originates any datagram, the IP source address MUST be one of its own IP
// addresses (but not a broadcast or multicast address)."
// RFC 1812 sec 5.2.7.2: "when a router is not acting as a router, it MUST comply with the behavior required of a host."
// RFC 3927 sec 2.6.2: "then it MUST ARP for the destination address and then send its packet, with an IPv4 Link-Local
// source address and a routable destination IPv4 address, directly to its destination on the same physical link."
// RFC 3927 sec 2.6.2: "The host MUST NOT send the packet to any router for forwarding."
// RFC 3927 sec 2.7: "An IPv4 packet whose source and/or destination address is in the 169.254/16 prefix MUST NOT be
// sent to any router for forwarding,"
// RFC 1112 sec 5: "a host IP implementation must support the transmission of multicast IP datagrams."
// RFC 1112 sec 6.2: "the IP module must be extended to recognize IP host group addresses when routing outgoing
// datagrams."
// RFC 1112 sec 6.2: "the routing logic must be changed to:"
// RFC 1112 sec 6.2: "The IP source address of the outgoing datagram must be one of the individual addresses
// corresponding to the outgoing interface."
IdemIpPathError idemip_ip4_path_choose(const Ip4PathArgs *ask, Ip4Path *path)
{
    if (ask == EMBED_NULL || path == EMBED_NULL)
    {
        return IDEMIP_PATH_ERR_ARGS;
    }
    *path = (Ip4Path){.src = ask->src, .next_hop = ask->dst, .netif = (embed_u8)IDEMIP_PATH_NETIF_ANY};
    if (ask->netif == EMBED_NULL || ask->ip4_addr == EMBED_NULL ||
        (ask->on != IDEMIP_PATH_NETIF_ANY && ask->on >= IDEMIP_NETIF_COUNT))
    {
        return IDEMIP_PATH_ERR_ARGS;
    }
    Ip4AddrIo *const kind = IDEMIP_IP4_ADDR_IO(ask->ip4_addr);
    kind->classify_args.addr = ask->dst;
    Ip4Addr.classify(ask->ip4_addr);
    if (kind->type == IDEMIP_IP4_TYPE_UNSPECIFIED || kind->type == IDEMIP_IP4_TYPE_THIS_NETWORK ||
        kind->type == IDEMIP_IP4_TYPE_RESERVED)
    {
        return IDEMIP_PATH_ERR_DESTINATION;
    }
    const embed_u8 home =
        (ask->src == 0u) ? (embed_u8)IDEMIP_PATH_NETIF_ANY : idemip_ip4_path_owner(ask->netif, ask->src);
    const embed_bool foreign = (embed_bool)(ask->src != 0u && home == IDEMIP_PATH_NETIF_ANY);
    if (kind->type == IDEMIP_IP4_TYPE_LOOPBACK || idemip_ip4_path_owner(ask->netif, ask->dst) != IDEMIP_PATH_NETIF_ANY)
    {
        path->cast = IDEMIP_PATH_HOST;
        path->src = (ask->src == 0u) ? ask->dst : ask->src;
        if (ask->loopif == EMBED_NULL)
        {
            return IDEMIP_PATH_ERR_NO_ROUTE;
        }
        Loopif.owns4(ask->loopif);
        path->mtu = IDEMIP_LOOPIF_IO(ask->loopif)->mtu;
        path->link_mtu = path->mtu;
        if (path->mtu == 0u)
        {
            return IDEMIP_PATH_ERR_NO_ROUTE;
        }
        // RFC 1122 sec 3.2.1.3 (g) keeps a loopback address inside a host, and this datagram stays there.
        return (foreign && (ask->src & PATH4_LOOPBACK_MASK) != PATH4_LOOPBACK) ? IDEMIP_PATH_ERR_SOURCE
                                                                               : IDEMIP_PATH_ERR_NONE;
    }
    // RFC 1122 sec 3.2.1.3: "When a host sends any datagram, the IP source address MUST be one of its own IP addresses
    // (but not a broadcast or multicast address)."
    if (foreign)
    {
        return IDEMIP_PATH_ERR_SOURCE;
    }
    if (kind->type == IDEMIP_IP4_TYPE_MULTICAST)
    {
        path->cast = IDEMIP_PATH_GROUP;
    }
    else if (kind->type == IDEMIP_IP4_TYPE_BROADCAST || ask->dst == PATH4_LINK_LOCAL_BROADCAST)
    {
        path->cast = IDEMIP_PATH_BROADCAST;
    }
    else
    {
        path->cast = IDEMIP_PATH_UNICAST;
    }
    const IdemIpPathError error = path4_link_path(ask, home, path);
    if (error != IDEMIP_PATH_ERR_NONE)
    {
        return error;
    }

    // RFC 1122 sec 3.3.4.3: "a corresponding source address may be chosen", and a gateway is on the network of one.
    const embed_u32 gateway = path4_netif(ask, path->netif)->gw;
    const embed_u32 first = path4_netif(ask, path->netif)->addr;
    const NetifIo *const nf = path4_near(ask, path->netif, (path->next_hop != 0u) ? path->next_hop : gateway);
    if (path->src == 0u)
    {
        // The limited broadcast is on no network. It is from the first address, which is 0 before DHCP has a lease
        // (RFC 2131 sec 4.1). A caller that has another address for it names that one.
        path->src = (ask->dst == PATH4_LIMITED_BROADCAST) ? first : nf->addr;
    }
    // RFC 1122 sec 3.2.1.3 (a) has { 0, 0 } for a host that learns its address, and RFC 9776 sec 4.2.14 for a Report.
    if (path->src == 0u && kind->type != IDEMIP_IP4_TYPE_BROADCAST &&
        !(ask->unnumbered && path->cast == IDEMIP_PATH_GROUP))
    {
        return IDEMIP_PATH_ERR_SOURCE;
    }
    if (path->next_hop == 0u)
    {
        path->next_hop = nf->gw;
    }
    // RFC 3927 sec 2.6.2 has the same rule for a source: the sender asks the link for the destination itself.
    if (path4_link_local(path->src))
    {
        path->next_hop = ask->dst;
        path->probe = 0u;
    }
    path->link_mtu = nf->mtu;
    if (path->mtu == 0u || path->mtu > nf->mtu)
    {
        path->mtu = nf->mtu;
    }
    return IDEMIP_PATH_ERR_NONE;
}

#if IDEMIP_ENABLE_FORWARD

// RFC 1812 sec 5.2.4.3 rule 2: the connected network has the address where the table has no longer prefix for it. The
// table has the routes of an administrator, so between two of one length the network that the interface has is first.
//
// RFC 1812 sec 5.2.4.2: "the following algorithm MUST be used to determine if the Immediate Destination is directly
// accessible"
static embed_bool path4_is_connected(const Path4Scan *scan, embed_u8 plen)
{
    return (embed_bool)(scan->connected != IDEMIP_PATH_NETIF_ANY && idemip_ip4_addr_mask_ones(scan->netmask) >= plen);
}

IdemIpPathError idemip_ip4_path_forward(const Ip4PathArgs *ask, Ip4Path *path)
{
    if (ask == EMBED_NULL || path == EMBED_NULL)
    {
        return IDEMIP_PATH_ERR_ARGS;
    }
    *path = (Ip4Path){.src = ask->src, .next_hop = ask->dst, .netif = (embed_u8)IDEMIP_PATH_NETIF_ANY};
    if (ask->netif == EMBED_NULL || ask->ip4_addr == EMBED_NULL || ask->ip4_route == EMBED_NULL)
    {
        return IDEMIP_PATH_ERR_ARGS;
    }
    path->cast = IDEMIP_PATH_UNICAST;
    if (idemip_ip4_path_owner(ask->netif, ask->dst) != IDEMIP_PATH_NETIF_ANY)
    {
        return IDEMIP_PATH_ERR_NO_ROUTE;
    }
    Ip4PathArgs each = *ask;
    each.on = (embed_u8)IDEMIP_PATH_NETIF_ANY;
    Path4Scan scan;
    path4_scan(&each, (embed_u8)IDEMIP_PATH_NETIF_ANY, &scan);
    Ip4RouteIo *const route = idemip_ip4_path_table(ask);
    route->lookup_args = (Ip4RouteLookupArgs){.dst = ask->dst, .tos = ask->tos, .forwarding = EMBED_TRUE};
    Ip4Route.lookup(ask->ip4_route);
    if (path4_is_connected(&scan, route->path.plen))
    {
        path->netif = scan.connected;
        path->cast = scan.directed ? IDEMIP_PATH_BROADCAST : IDEMIP_PATH_UNICAST;
        path->direct = EMBED_TRUE;
    }
    // RFC 1812 sec 4.2.2.2 has a router put the address of this interface into an option, so one with none is no way
    // out.
    else if (route->status == IDEMIP_OK && route->netif < IDEMIP_NETIF_COUNT &&
             path4_netif(ask, route->netif)->addr != 0u)
    {
        path->netif = route->netif;
        path->next_hop = route->path.next_hop;
        path->direct = route->path.direct;
        path->probe = route->ask.addr;
        path->probe_netif = route->ask.netif;
        path->routed = EMBED_TRUE;
    }
    else
    {
        path->direct = route->path.direct;
        path->tos_blocked = route->tos_blocked;
        return IDEMIP_PATH_ERR_NO_ROUTE;
    }
    path->mtu = path4_netif(ask, path->netif)->mtu;
    path->link_mtu = path->mtu;
    return IDEMIP_PATH_ERR_NONE;
}

embed_bool idemip_ip4_path_source_ok(const Ip4PathArgs *ask, IdemIpIp4ReversePath method)
{
    Ip4PathArgs back = *ask;
    back.dst = ask->src;
    back.on = (embed_u8)IDEMIP_PATH_NETIF_ANY;
    Path4Scan scan;
    path4_scan(&back, (embed_u8)IDEMIP_PATH_NETIF_ANY, &scan);
    Ip4RouteIo *const route = idemip_ip4_path_table(ask);
    route->reverse_path_args =
        (Ip4RouteReversePathArgs){.src = ask->src, .netif = ask->on, .tos = ask->tos, .method = method};
    Ip4Route.reverse_path(ask->ip4_route);
    if (path4_is_connected(&scan, route->path.plen))
    {
        // A connected network is a route, and no default route, so the two loose methods pass it on each interface.
        return (embed_bool)(method == IDEMIP_IP4_REVERSE_PATH_LOOSE || method == IDEMIP_IP4_REVERSE_PATH_EXPLICIT ||
                            scan.connected == ask->on);
    }
    return route->source_ok;
}

#endif // IDEMIP_ENABLE_FORWARD

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
