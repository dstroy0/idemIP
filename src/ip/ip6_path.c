// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_path.c
 * @brief The path of one IPv6 packet from this host, over the tables that the caller names.
 *
 * Each interface has its own Neighbor Discovery state (RFC 4861 sec 5.1), so each one has a next hop of its own or
 * none. The best one of them takes the packet, and the source address comes after it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip6_path.h"

#if IDEMIP_ENABLE_IPV6

#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_select.h"
#include "src/nd/nd6.h"
#include "src/netif/ip6_subnets.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"

EMBED_BEGIN_DECLS

EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT < IDEMIP_PATH_NETIF_ANY, "IDEMIP_PATH_NETIF_ANY names no interface");

#define PATH6_ANY ((embed_u8)IDEMIP_PATH_NETIF_ANY)

// How good the next hop of an interface is, the best one last. A neighbor needs no router, and RFC 4191 sec 3.2 has the
// longest prefix that matches before a default route.
EMBED_ENUM_BYTE(Path6Rank, PATH6_NONE = 0, PATH6_DEFAULT, PATH6_ROUTE, PATH6_ON_LINK, );

// What one interface has for the destination.
typedef struct
{
    embed_u8 next_hop[IDEMIP_IP6_ADDR_LEN];
    embed_u8 probe[IDEMIP_IP6_ADDR_LEN];
    embed_u8 netif;
    embed_u8 neighbor;
    Path6Rank rank;
    embed_bool probed;
    embed_bool passed_over; ///< a better router does not answer
    embed_bool cached;      ///< the Destination Cache has it
    embed_bool tunnel;      ///< the interface is a tunnel
} Path6Way;

static const embed_u8 g_path6_loopback[IDEMIP_IP6_ADDR_LEN] = {[IDEMIP_IP6_ADDR_LEN - 1u] = 1u};

static void path6_copy(embed_u8 *dst, const embed_u8 *src)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = src, .bytes = IDEMIP_IP6_ADDR_LEN);
}

static Nd6Io *path6_nd(const Ip6PathArgs *args, embed_u8 netif)
{
    Nd6Io *const io = IDEMIP_ND6_IO(args->nd6[netif]);
    io->tick_args.now_ms = args->now_ms;
    return io;
}

// --- the interfaces ------------------------------------------------------------

// The address of one place of an interface, or null. RFC 4862 sec 5.4 has a tentative address as not assigned, and sec
// 5.4.5 a duplicate one as unusable.
//
// RFC 4862 sec 5.5.4: "An invalid address MUST NOT be used as a source address in outgoing communications and MUST NOT
// be recognized as a destination on a receiving interface."
static const embed_u8 *path6_address(const Ip6PathArgs *args, embed_u8 netif, embed_u8 slot)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(args->netif);
    nf->addr6_args = (NetifAddr6Args){.index = netif, .slot = slot};
    NetifAddr6.get(args->netif);
    const embed_bool assigned =
        (embed_bool)(nf->status == IDEMIP_OK && nf->addr6_state != IDEMIP_NETIF_ADDR6_TENTATIVE &&
                     nf->addr6_state != IDEMIP_NETIF_ADDR6_DUPLICATE);
    return assigned ? nf->addr6 : EMBED_NULL;
}

// The interface that has the address, among all of them or the one of on.
static embed_u8 path6_owner(const Ip6PathArgs *args, const embed_u8 *addr, embed_u8 on)
{
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        for (embed_u8 slot = 0u; slot < IDEMIP_IP6_ADDRESSES && (on == PATH6_ANY || on == i); slot++)
        {
            const embed_u8 *const own = path6_address(args, i, slot);
            if (own != EMBED_NULL && idemip_bytes_eq(own, addr, IDEMIP_IP6_ADDR_LEN))
            {
                return i;
            }
        }
    }
    return PATH6_ANY;
}

static embed_u16 path6_lower(embed_u16 mtu, embed_u32 other)
{
    // Explicit cast narrows the other one, which is below a value of 16 bits
    return (other != 0u && other < mtu) ? (embed_u16)other : mtu;
}

// The MTU of the link, or 0 for an interface that IPv6 cannot use. RFC 8200 sec 5: "IPv6 requires that every link in
// the Internet have an MTU of 1280 octets or greater." RFC 4862 sec 5.4.5: with IPv6 off, the node will "not send any
// IP packets from the interface".
static embed_u16 path6_link_mtu(const Ip6PathArgs *args, embed_u8 netif)
{
    const embed_u16 up = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    const embed_u16 bar = (embed_u16)(IDEMIP_NETIF_FLAG_LOOPBACK | IDEMIP_NETIF_FLAG_IP6_OFF);
    NetifIo *const nf = IDEMIP_NETIF_IO(args->netif);
    nf->if_args.index = netif;
    Netif.get(args->netif);
    if (nf->status != IDEMIP_OK || (nf->flags & (up | bar)) != up)
    {
        return 0u;
    }
    embed_u16 mtu = path6_lower(nf->mtu, nf->mtu6);
    if (args->nd6[netif] != EMBED_NULL)
    {
        const Nd6Io *const nd = path6_nd(args, netif);
        Nd6.params_get(args->nd6[netif]);
        mtu = path6_lower(mtu, nd->link_mtu);
    }
    return (mtu < IDEMIP_IPV6_MIN_MTU) ? 0u : mtu;
}

// Whether the interface of the last path6_link_mtu is a tunnel.
static embed_bool path6_is_tunnel(const Ip6PathArgs *args)
{
    return (embed_bool)((IDEMIP_NETIF_IO(args->netif)->flags & (embed_u16)IDEMIP_NETIF_FLAG_TUNNEL) != 0u);
}

// The estimate of RFC 8201 sec 5.2 for one destination from one source, or 0 with none.
//
// RFC 8504 sec 5.7.1: "'Path MTU Discovery for IP version 6' [RFC8201] SHOULD be supported."
//
// RFC 8201 sec 3: "Path MTU Discovery must be performed even in cases where a node 'thinks' a destination is attached
// to the same link as itself, as it might have a PMTU lower than the link MTU."
// RFC 8201 sec 5.2: "The local representation of the 'path' to a multicast destination must represent a potentially
// large set of paths."
static embed_u16 path6_estimate(const Ip6PathArgs *args, embed_u8 netif, const embed_u8 *src)
{
    if (args->forwarding || args->nd6[netif] == EMBED_NULL)
    {
        return 0u;
    }
    Nd6Io *const nd = path6_nd(args, netif);
    nd->dest_args = (Nd6DestArgs){.src = src, .dst = args->dst};
    Nd6Cache.dest_find(args->nd6[netif]);
    return nd->pmtu;
}

// The interface of a destination that is on a link by its form. RFC 4007 sec 6 has a default zone where none is named,
// and it is the first link here. A tunnel has no such destination.
static embed_u8 path6_first(const Ip6PathArgs *args, embed_u8 on, embed_u8 home)
{
    embed_u8 first = PATH6_ANY;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        if ((on == PATH6_ANY || on == i) && (first == PATH6_ANY || i == home) && path6_link_mtu(args, i) != 0u &&
            !path6_is_tunnel(args))
        {
            first = i;
        }
    }
    return first;
}

// --- the next hop --------------------------------------------------------------

// The way that the Destination Cache has. Reports false where it has none, and where a better router did not answer a
// minute ago, so the choice runs again.
static embed_bool path6_cached(const Ip6PathArgs *args, embed_u8 netif, const embed_u8 *src, Path6Way *way)
{
    Nd6Io *const nd = path6_nd(args, netif);
    nd->dest_args = (Nd6DestArgs){.src = src, .dst = args->dst};
    Nd6Cache.dest_find(args->nd6[netif]);
    if (nd->status != IDEMIP_OK || nd->look)
    {
        return EMBED_FALSE;
    }
    path6_copy(way->next_hop, nd->next_hop);
    way->neighbor = nd->neighbor;
    way->cached = EMBED_TRUE;
    // A Redirect can have put the destination itself there (RFC 4861 sec 8.3).
    way->rank = idemip_bytes_eq(way->next_hop, args->dst, IDEMIP_IP6_ADDR_LEN) ? PATH6_ON_LINK : PATH6_ROUTE;
    return EMBED_TRUE;
}

// RFC 4861 sec 5.2 on one interface. src is null while no source is there, and the Destination Cache has such an entry
// too, so the routers that take turns do not change the source address of a destination.
//
// RFC 5942 sec 4: "The host MUST NOT perform address resolution for non-link- local addresses."
static void path6_way(const Ip6PathArgs *args, embed_u8 netif, const embed_u8 *src, Path6Way *way)
{
    embed_u8 *const work = args->nd6[netif];
    *way = (Path6Way){.netif = netif, .neighbor = IDEMIP_ND6_NONE, .rank = PATH6_NONE};
    if (work == EMBED_NULL || (!args->forwarding && path6_cached(args, netif, src, way)))
    {
        return;
    }
    Nd6Io *const nd = path6_nd(args, netif);
    nd->prefix_args = (Nd6PrefixArgs){.prefix = args->dst};
    Nd6.prefix_on_link(work);
    if (nd->on_link)
    {
        path6_copy(way->next_hop, args->dst);
        way->rank = PATH6_ON_LINK;
        return;
    }
    nd->router_args = (Nd6RouterArgs){.dst = args->dst, .src = src, .share_key = args->share_key};
    Nd6.router_select(work);
    if (nd->status != IDEMIP_OK)
    {
        return;
    }
    path6_copy(way->next_hop, nd->next_hop);
    way->neighbor = nd->neighbor;
    way->rank = (nd->route != IDEMIP_ND6_NONE) ? PATH6_ROUTE : PATH6_DEFAULT;
    way->passed_over = nd->passed_over;
    way->probed = nd->probe;
    if (nd->probe)
    {
        path6_copy(way->probe, nd->target);
    }
}

// The path through a router, into the Destination Cache. The entry has the neighbor of its next hop as soon as there is
// one, so it ends with that neighbor (RFC 4861 sec 7.3.3). A neighbor of this host has its entry from the Prefix List.
static void path6_keep(const Ip6PathArgs *args, const embed_u8 *src, const Path6Way *way)
{
    embed_u8 *const work = args->nd6[way->netif];
    Nd6Io *const nd = path6_nd(args, way->netif);
    embed_u8 neighbor = way->neighbor;
    if (neighbor == IDEMIP_ND6_NONE)
    {
        nd->neighbor_args.addr = way->next_hop;
        Nd6Cache.neighbor_find(work);
        neighbor = nd->neighbor;
    }
    nd->dest_args = (Nd6DestArgs){.src = src,
                                  .dst = args->dst,
                                  .next_hop = way->next_hop,
                                  .neighbor = neighbor,
                                  .chosen = (embed_bool)!way->cached,
                                  .passed_over = way->passed_over};
    Nd6Cache.dest_set(work);
}

// RFC 7084 sec 4.2 WPD-5: "Any packet received by the CE router with a destination address in the prefix(es) delegated
// to the CE router but not in the set of prefixes assigned by the CE router to the LAN must be dropped." So no way to a
// router beyond the link that the prefix came by is one, and no default router is one. A route that a router behind
// another interface has is a part of the LAN.
//
// RFC 9762 sec 7.2: "The client MUST NOT send or forward packets with destination addresses within a delegated prefix
// to the interface that it obtained the prefix on"
static embed_bool path6_is_null(const Ip6PathArgs *args, const Path6Way *way)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    if (args->subnets == EMBED_NULL || way->rank == PATH6_ON_LINK)
    {
        return EMBED_FALSE;
    }
    Ip6SubnetsIo *const io = IDEMIP_IP6_SUBNETS_IO(args->subnets);
    io->find_args.addr = args->dst;
    Ip6Subnets.find(args->subnets);
    if (!io->live || way->rank == PATH6_DEFAULT)
    {
        return io->live;
    }
    io->send_args = (Ip6SubnetsSendArgs){.src = args->dst, .netif = way->netif};
    Ip6Subnets.sends(args->subnets);
    return io->live;
#else
    (void)args;
    (void)way;
    return EMBED_FALSE;
#endif
}

// A way out for a source that is in a delegated prefix of another uplink. The provider of this one has filters for such
// a packet (RFC 3704 sec 4.3), so it is no way. @p src is null for a packet with no source yet.
static embed_bool path6_is_foreign(const Ip6PathArgs *args, const embed_u8 *src, const Path6Way *way)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    const embed_u8 *const from = (src != EMBED_NULL) ? src : args->src;
    if (args->subnets == EMBED_NULL || from == EMBED_NULL || way->rank == PATH6_NONE || way->rank == PATH6_ON_LINK)
    {
        return EMBED_FALSE;
    }
    Ip6SubnetsIo *const io = IDEMIP_IP6_SUBNETS_IO(args->subnets);
    io->send_args = (Ip6SubnetsSendArgs){.src = from, .netif = way->netif};
    Ip6Subnets.sends(args->subnets);
    return (embed_bool)(io->status != IDEMIP_OK);
#else
    (void)args;
    (void)src;
    (void)way;
    return EMBED_FALSE;
#endif
}

// The best way over each interface that on allows. Between two that are equal, the one of the source address goes
// first, and a tunnel goes last.
//
// RFC 7084 sec 4.4.1: "In the event that forwarding rules produce a tie between 6rd and native IPv6, by default, the
// IPv6 CE router MUST prefer native IPv6."
// RFC 7084 sec 4.4.1: "A CE router MUST allow 6rd and native IPv6 WAN interfaces to be active alone as well as
// simultaneously"
//
// A Redirect gives a destination a next hop with no neighbor. The entry gets the neighbor here, so it ends when the
// neighbor does not answer, and the packets go to a router again.
//
// RFC 7048 sec 3: "In any case, the node SHOULD NOT use an NCE created by a Redirect to send packets if that NCE is in
// the UNREACHABLE state."
static void path6_find(const Ip6PathArgs *args, embed_u8 on, const embed_u8 *src, embed_u8 home, Path6Way *best)
{
    mmgr_buf_zero(best, EMBED_SIZEOF(*best));
    best->netif = PATH6_ANY;
    best->rank = PATH6_NONE;
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        if ((on != PATH6_ANY && on != i) || path6_link_mtu(args, i) == 0u)
        {
            continue;
        }
        const embed_bool tunnel = path6_is_tunnel(args);
        Path6Way way;
        path6_way(args, i, src, &way);
        way.tunnel = tunnel;
        // A tunnel has a default route alone. The Destination Cache does not say which kind an entry is.
        way.rank = (tunnel && way.rank == PATH6_ROUTE) ? PATH6_DEFAULT : way.rank;
        way.rank = (path6_is_null(args, &way) || path6_is_foreign(args, src, &way)) ? PATH6_NONE : way.rank;
        const embed_bool nearer =
            (embed_bool)(i == home || (best->tunnel && !tunnel && best->netif != home)); // of two that are equal
        if (way.rank > best->rank || (way.rank == best->rank && way.rank != PATH6_NONE && nearer))
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = best, .src = &way, .bytes = EMBED_SIZEOF(*best));
        }
    }
    if (!args->forwarding && (best->cached || best->rank == PATH6_DEFAULT || best->rank == PATH6_ROUTE))
    {
        path6_keep(args, src, best);
    }
}

// --- the source ----------------------------------------------------------------

// The interface that an address counts for, where the packet goes out by @p out. An address of a delegated prefix
// counts for the link that the prefix came by, and for the one that has it. A node with no subnets has the candidates
// of one interface alone, so @p netif is then @p out.
//
// RFC 9762 sec 7.5: "it SHOULD treat those addresses as if they were assigned to the interface on which the prefix was
// received."
static embed_u8 path6_link_of(const Ip6PathArgs *args, embed_u8 netif, embed_u8 out, const embed_u8 *addr)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    if (netif != out)
    {
        Ip6SubnetsIo *const io = IDEMIP_IP6_SUBNETS_IO(args->subnets);
        io->send_args = (Ip6SubnetsSendArgs){.src = addr, .netif = out};
        Ip6Subnets.sends(args->subnets);
        return io->live ? out : netif;
    }
#else
    (void)args;
    (void)out;
    (void)addr;
#endif
    return netif;
}

#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
// The record @p index of what the routers of one interface advertise, or null for one that is not valid now.
static const Nd6KnownPrefix *path6_known(const Ip6PathArgs *args, embed_u8 netif, embed_u8 index)
{
    Nd6Io *const nd = path6_nd(args, netif);
    nd->known_index = index;
    Nd6.known_prefix(args->nd6[netif]);
    return (nd->status == IDEMIP_OK) ? &nd->known : EMBED_NULL;
}
#endif

// Whether a SNAC router advertises the prefix of this address. A prefix of another router with this address in it is
// known-local by itself, with its own 48 bits, so it changes nothing here.
//
// RFC 10076 sec 3.3: "if the ULA interface address was generated on the basis of a PIO that has only been seen in RAs
// in which the SNAC Router flag bit is set, this ULA prefix MUST NOT be used as described in this rule (rule 5)."
static embed_bool path6_is_snac(const Ip6PathArgs *args, embed_u8 netif, const embed_u8 *addr)
{
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
    if (addr[0] != IDEMIP_IP6_SELECT_LOCAL_TAG || args->nd6[netif] == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 i = 0u; i < IDEMIP_ND6_KNOWN_PREFIXES; i++)
    {
        const Nd6KnownPrefix *const known = path6_known(args, netif, i);
        if (known != EMBED_NULL && known->snac && !known->route &&
            idemip_ip6_addr_prefix_eq(known->prefix, addr, known->prefix_len))
        {
            return EMBED_TRUE;
        }
    }
#else
    (void)args;
    (void)netif;
    (void)addr;
#endif
    return EMBED_FALSE;
}

// An empty set of candidates, with the prefixes that the routers of each interface advertise now. ip6_select.h has the
// rules that say which of them are known-local.
//
// RFC 10076 sec 3.3: "This document thus elevates the MAY requirement above for insertion to a MUST for the specific
// case of known-local ULAs." RFC 10076 sec 3.3: "PIOs received within fd00::/8 that are not already in the node's
// known-local ULA list MUST be added to the list with an assumed prefix length of /48, regardless of how the PIO flags
// are set."
static void path6_begin(const Ip6PathArgs *args)
{
    Ip6Select.source_clear(args->select);
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
    for (embed_u8 netif = 0u; netif < IDEMIP_NETIF_COUNT; netif++)
    {
        for (embed_u8 i = 0u; i < IDEMIP_ND6_KNOWN_PREFIXES && args->nd6[netif] != EMBED_NULL; i++)
        {
            const Nd6KnownPrefix *const known = path6_known(args, netif, i);
            if (known != EMBED_NULL)
            {
                IDEMIP_IP6_SELECT_IO(args->select)->local_args = (Ip6SelectLocalArgs){.prefix = known->prefix,
                                                                                      .prefix_len = known->prefix_len,
                                                                                      .route = known->route,
                                                                                      .snac = known->snac,
                                                                                      .learned = EMBED_TRUE};
                Ip6Select.known_local_add(args->select);
            }
        }
    }
#endif
}

// The addresses of one interface as candidates, for a packet that goes out by @p out. router is null for a destination
// on the link, and for one with no interface yet. RFC 10076 sec 3.2 has rule 5.5 for each node: the source is of a
// prefix of that router.
//
// RFC 4862 sec 5.5.4: "A deprecated address SHOULD continue to be used as a source address in existing communications,
// but SHOULD NOT be used to initiate new communications if an alternate (non-deprecated) address of sufficient scope
// can easily be used instead."
static void path6_candidates(const Ip6PathArgs *args, embed_u8 netif, embed_u8 out, const embed_u8 *router)
{
    Ip6SelectIo *const select = IDEMIP_IP6_SELECT_IO(args->select);
    for (embed_u8 slot = 0u; slot < IDEMIP_IP6_ADDRESSES; slot++)
    {
        const embed_u8 *const addr = path6_address(args, netif, slot);
        if (addr == EMBED_NULL)
        {
            continue;
        }
        // RFC 4429 sec 2.1 has an Optimistic Address as a deprecated one.
        const embed_bool deprecated =
            (embed_bool)(IDEMIP_NETIF_IO(args->netif)->addr6_state != IDEMIP_NETIF_ADDR6_PREFERRED);
        const embed_bool temporary = IDEMIP_NETIF_IO(args->netif)->addr6_temporary;
        const embed_u8 link = path6_link_of(args, netif, out, addr);
        embed_bool assigned = EMBED_FALSE;
        if (router != EMBED_NULL && link == out)
        {
            Nd6Io *const nd = path6_nd(args, out);
            nd->prefix_args = (Nd6PrefixArgs){.router = router, .prefix = addr};
            Nd6.router_prefix_find(args->nd6[out]);
            assigned = nd->advertised;
        }
        select->source_args = (Ip6SelectSourceArgs){.addr = addr,
                                                    .netif = link,
                                                    .deprecated = deprecated,
                                                    .temporary = temporary,
                                                    .next_hop = assigned,
                                                    .snac = path6_is_snac(args, netif, addr)};
        Ip6Select.source_add(args->select);
    }
}

// The set of a sort of destinations, which can go out of more than one interface.
void idemip_ip6_path_candidates(const Ip6PathArgs *args)
{
    path6_begin(args);
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        path6_candidates(args, i, i, EMBED_NULL);
    }
}

// RFC 6724 sec 4: "It is RECOMMENDED that the candidate source addresses be the set of unicast addresses assigned to
// the interface that will be used to send to the destination (the 'outgoing' interface). On routers, the candidate set
// MAY include unicast addresses assigned to any interface that forwards packets". Rule 5 of sec 5 has the outgoing
// interface first, so a router takes another one where that interface has no address of the scope.
//
// RFC 7084 sec 4.2: "If the IPv6 CE router does not acquire a global IPv6 address(es) from either SLAAC or DHCPv6, then
// it MUST create a global IPv6 address(es) from its delegated prefix(es)"
static embed_bool path6_source(const Ip6PathArgs *args, embed_u8 netif, const embed_u8 *router, Ip6Path *path)
{
    Ip6SelectIo *const select = IDEMIP_IP6_SELECT_IO(args->select);
    path6_begin(args);
    path6_candidates(args, netif, netif, router);
#if IDEMIP_RUNS_IP6_SUBNETS
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT && args->subnets != EMBED_NULL; i++)
    {
        if (i != netif)
        {
            path6_candidates(args, i, netif, router);
        }
    }
#endif
    select->query_args = (Ip6SelectQueryArgs){.addr = args->dst,
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
                                              .prefer = args->prefer,
#endif
                                              .netif = netif};
    Ip6Select.source_select(args->select);
    if (!select->found)
    {
        return EMBED_FALSE;
    }
    path6_copy(path->src, select->source);
    return EMBED_TRUE;
}

// --- the choice ----------------------------------------------------------------

// A packet to this host itself, which the loopback interface has.
static IdemIpPathError path6_host(const Ip6PathArgs *args, IdemIpIp6Type type, Ip6Path *path)
{
    const embed_u8 *const usual = (type == IDEMIP_IP6_TYPE_MULTICAST) ? g_path6_loopback : args->dst;
    const embed_u8 *const src = (args->src != EMBED_NULL) ? args->src : usual;
    if (!idemip_bytes_eq(src, g_path6_loopback, IDEMIP_IP6_ADDR_LEN) && path6_owner(args, src, PATH6_ANY) == PATH6_ANY)
    {
        return IDEMIP_PATH_ERR_SOURCE;
    }
    if (args->loopif == EMBED_NULL)
    {
        return IDEMIP_PATH_ERR_NO_ROUTE;
    }
    IDEMIP_LOOPIF_IO(args->loopif)->match_args.addr6 = args->dst;
    Loopif.owns6(args->loopif);
    path->mtu = IDEMIP_LOOPIF_IO(args->loopif)->mtu;
    path->link_mtu = path->mtu;
    if (path->mtu < IDEMIP_IPV6_MIN_MTU)
    {
        return IDEMIP_PATH_ERR_NO_ROUTE;
    }
    path->cast = IDEMIP_PATH_HOST;
    path->hop_limit = (embed_u8)IDEMIP_IP_DEFAULT_TTL;
    path6_copy(path->src, src);
    path6_copy(path->next_hop, args->dst);
    return IDEMIP_PATH_ERR_NONE;
}

// The way of the packet, and the source address where the caller has none.
static IdemIpPathError path6_choose_way(const Ip6PathArgs *args, embed_u8 on, embed_u8 home, embed_bool by_form,
                                        Path6Way *way, Ip6Path *path)
{
    if (by_form)
    {
        mmgr_buf_zero(way, EMBED_SIZEOF(*way));
        way->netif = path6_first(args, on, home);
        way->rank = PATH6_ON_LINK;
        path6_copy(way->next_hop, args->dst);
    }
    else
    {
        // RFC 8028 sec 3.2 has a router for each source of a host, and the source here is none of this node.
        path6_find(args, on, args->forwarding ? EMBED_NULL : args->src, home, way);
    }
    const embed_bool dumb = (embed_bool)(way->netif != PATH6_ANY && path->cast == IDEMIP_PATH_UNICAST &&
                                         args->nd6[way->netif] == EMBED_NULL);
    if (way->netif == PATH6_ANY || dumb)
    {
        return IDEMIP_PATH_ERR_NO_ROUTE;
    }
    const embed_bool routed = (embed_bool)(way->rank != PATH6_ON_LINK);
    if (args->src != EMBED_NULL)
    {
        path6_copy(path->src, args->src);
    }
    else if (!path6_source(args, way->netif, routed ? way->next_hop : EMBED_NULL, path))
    {
        return IDEMIP_PATH_ERR_SOURCE;
    }
    else if (path6_is_foreign(args, path->src, way))
    {
        // The interface has no address of its own prefix. The one that gave the prefix of the source is the way.
        path6_find(args, on, path->src, home, way);
        if (way->netif == PATH6_ANY)
        {
            return IDEMIP_PATH_ERR_NO_ROUTE;
        }
    }
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    else if (routed)
    {
        // RFC 8028 sec 3.2 has a router for each source. The interface has a router, so there is one for this source
        // too. With this option off, a source changes no choice, and the first look has the router and its probe.
        path6_find(args, way->netif, path->src, home, way);
    }
#endif
    // RFC 4007 sec 9: a router discards a packet that would "leave the zone of the source address", so this one goes to
    // none. The decision of ip6_forward.h judges the source of another host.
    return (routed && !args->forwarding && idemip_ip6_addr_type(path->src) == IDEMIP_IP6_TYPE_LINK_LOCAL)
               ? IDEMIP_PATH_ERR_SOURCE
               : IDEMIP_PATH_ERR_NONE;
}

// The interface of a source address of this node, and the interface that the packet then goes out on. An unspecified
// source goes to a group alone.
//
// RFC 6724 sec 1: "The selection rules specified in this document MUST NOT be construed to override an application or
// upper layer's explicit choice of a legal destination or source address."
// RFC 6724 sec 4: "if the application or upper layer specifies a source address that is not in the candidate set for
// the destination, then the network layer MUST treat this as an error."
// RFC 6724 sec 4: "If the application or upper layer specifies a source address that is in the candidate set for the
// destination, then the network layer MUST respect that choice."
static IdemIpPathError path6_home(const Ip6PathArgs *args, embed_bool group, embed_u8 *on, embed_u8 *home)
{
    if (args->src == EMBED_NULL)
    {
        return IDEMIP_PATH_ERR_NONE;
    }
    if (idemip_bytes_zero(args->src, IDEMIP_IP6_ADDR_LEN))
    {
        return group ? IDEMIP_PATH_ERR_NONE : IDEMIP_PATH_ERR_SOURCE;
    }
    const embed_bool zoned = (embed_bool)(idemip_ip6_addr_type(args->src) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    *home = path6_owner(args, args->src, zoned ? *on : PATH6_ANY);
    if (*home == PATH6_ANY)
    {
        return IDEMIP_PATH_ERR_SOURCE;
    }
    // RFC 4007 sec 6: the zone of a link-local source is the link that has it.
    *on = zoned ? *home : *on;
    return IDEMIP_PATH_ERR_NONE;
}

IdemIpPathError idemip_ip6_path_choose(const Ip6PathArgs *args, Ip6Path *path)
{
    if (args == EMBED_NULL || path == EMBED_NULL)
    {
        return IDEMIP_PATH_ERR_ARGS;
    }
    mmgr_buf_zero(path, EMBED_SIZEOF(*path));
    path->netif = PATH6_ANY;
    if (args->netif == EMBED_NULL || (args->select == EMBED_NULL && !args->forwarding) || args->nd6 == EMBED_NULL ||
        args->dst == EMBED_NULL || (args->on != PATH6_ANY && args->on >= IDEMIP_NETIF_COUNT))
    {
        return IDEMIP_PATH_ERR_ARGS;
    }
    const IdemIpIp6Type type = idemip_ip6_addr_type(args->dst);
    const embed_bool group = (embed_bool)(type == IDEMIP_IP6_TYPE_MULTICAST);
    const embed_bool link_local = (embed_bool)(type == IDEMIP_IP6_TYPE_LINK_LOCAL);
    const IdemIpIp6Scope scope = idemip_ip6_addr_scope_of(args->dst, type);
    // RFC 4291 sec 2.5.2: the unspecified address "must not be used as the destination address". sec 2.7 has the scope
    // 0 as reserved. RFC 6890 sec 2.2.3 has the IPv4-mapped block as no destination.
    if (type == IDEMIP_IP6_TYPE_UNSPECIFIED || type == IDEMIP_IP6_TYPE_V4_MAPPED || scope == IDEMIP_IP6_SCOPE_RESERVED)
    {
        return IDEMIP_PATH_ERR_DESTINATION;
    }
    if (type == IDEMIP_IP6_TYPE_LOOPBACK || scope == IDEMIP_IP6_SCOPE_INTERFACE_LOCAL ||
        path6_owner(args, args->dst, link_local ? args->on : PATH6_ANY) != PATH6_ANY)
    {
        return path6_host(args, type, path);
    }

    path->cast = group ? IDEMIP_PATH_GROUP : IDEMIP_PATH_UNICAST;
    embed_u8 on = args->on;
    embed_u8 home = PATH6_ANY;
    IdemIpPathError error = IDEMIP_PATH_ERR_NONE;
    if (args->forwarding)
    {
        // The groups of a link are no route, so the caller names the link of a group.
        error = (group && on == PATH6_ANY)  ? IDEMIP_PATH_ERR_DESTINATION
                : (args->src == EMBED_NULL) ? IDEMIP_PATH_ERR_SOURCE
                                            : IDEMIP_PATH_ERR_NONE;
    }
    else
    {
        error = path6_home(args, group, &on, &home);
    }
    if (error != IDEMIP_PATH_ERR_NONE)
    {
        return error;
    }

    Path6Way way;
    error = path6_choose_way(args, on, home, (embed_bool)(group || link_local || args->neighbor), &way, path);
    if (error != IDEMIP_PATH_ERR_NONE)
    {
        return error;
    }
    path->netif = way.netif;
    path->link_mtu = path6_link_mtu(args, way.netif);
    path->mtu = path6_lower(path->link_mtu, path6_estimate(args, way.netif, path->src));
    // RFC 3493 sec 5.2 has 1 as the default for a group, and RFC 4861 sec 6.3.2 CurHopLimit for each other destination.
    path->hop_limit = 1u;
    if (!group)
    {
        Nd6.params_get(args->nd6[way.netif]);
        path->hop_limit = IDEMIP_ND6_IO(args->nd6[way.netif])->cur_hop_limit;
    }
    path->probed = way.probed;
    path6_copy(path->next_hop, way.next_hop);
    path6_copy(path->probe, way.probe);
    return IDEMIP_PATH_ERR_NONE;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
