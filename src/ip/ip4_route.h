// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_route.h
 * @brief The IPv4 routing table, RFC 1122 sec 3.3.1: the next hop for an outbound datagram.
 *
 * RFC 1122 sec 3.3.1.3 names what one row carries: "(1) Local IP address (for a multihomed host)",
 * "(2) Destination IP address", "(3) Type(s)-of-Service", "(4) Next-hop gateway IP address". Field
 * (1) is the interface index here, the address itself being the netif's. sec 3.3.1.2 adds the static
 * route and "a flag specifying whether it may be overridden by ICMP Redirects", and sec 3.3.1.3
 * calls a row "a natural place to cache data on the properties of the path. Examples of such
 * properties might be the maximum unfragmented datagram size", which is the RFC 1191 sec 6.2 path MTU
 * and the timestamp RFC 1191 sec 6.3 ages it by.
 *
 * The local/remote decision of sec 3.3.1.1 is a mask compare, so each row carries the address mask
 * "that selects the network number and subnet number fields".
 *
 * Which row a destination selects is RFC 1812 sec 5.2.4.3's pruning rules, in the order that section
 * prints them: (1) Basic Match, (2) Longest Match, (3) Weak TOS, (4) Best Metric, the lowest row
 * breaking a remaining tie.
 *
 * The rows are a cache as well. Where each one is in use, a row that the table made for a Redirect or a path MTU gives
 * its place to a new one. A row from add stays until remove.
 */

#ifndef IDEMIP_IP4_ROUTE_H
#define IDEMIP_IP4_ROUTE_H

#include "src/ip/ipv4.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief No row. Every index result reads this when the table held nothing. */
#define IDEMIP_IP4_ROUTE_INDEX_NONE 0xFFu

/**
 * @brief What a row is, RFC 1122 sec 3.3.1.
 *
 * IDEMIP_IP4_ROUTE_USED is not RFC 1122's: a row is either carrying one of the RFC's routes or it is
 * not, and clear leaves every row FREE.
 */
EMBED_ENUM_BYTE(IdemIpIp4RouteState,
                IDEMIP_IP4_ROUTE_FREE = 0, ///< no route in this row
                IDEMIP_IP4_ROUTE_USED,     ///< the row carries a route
);

/**
 * @brief The flags one row carries.
 *
 * RFC 1122 sec 3.3.1.2: "a host IP layer MAY implement a table of 'static routes'. Each such static
 * route MAY include a flag specifying whether it may be overridden by ICMP Redirects." sec 3.3.1.3
 * field (2) "MAY be the full IP address of the destination host, or only the destination network
 * number", which HOST distinguishes. GATEWAY separates sec 3.3.1.1 (b), "the datagram is to be
 * transmitted directly to the destination host", from (c), "the destination is accessible only
 * through a gateway".
 */
#define IDEMIP_IP4_ROUTE_F_GATEWAY (1u << 0)     ///< the next hop is @c gw, not the destination
#define IDEMIP_IP4_ROUTE_F_STATIC (1u << 1)      ///< a preset route, sec 3.3.1.2
#define IDEMIP_IP4_ROUTE_F_REDIRECT_OK (1u << 2) ///< an ICMP Redirect may override it, sec 3.3.1.2
#define IDEMIP_IP4_ROUTE_F_HOST (1u << 3)        ///< keyed on the full destination address, sec 3.3.1.3

// IDEMIP_IP4_ROUTE_F_HOST follows the mask that add was given: field (2) is the full destination
// address exactly when every one of its bits is significant.

/**
 * @brief What add takes.
 *
 * A default gateway is a row whose destination and mask are both zero. RFC 1122 sec 3.3.1.2: "The IP
 * layer MUST support multiple default gateways", so they are separate rows rather than one field, and
 * @c gw is part of the row key: two defaults differ in nothing else. sec 3.3.1.6 (3) configures "a list
 * of default gateways, with a preference level", which is @c metric.
 */
typedef struct
{
    embed_u32 dst;     ///< the destination, RFC 1122 sec 3.3.1.3 field (2)
    embed_u32 netmask; ///< the address mask, sec 3.3.1.1 (a)
    embed_u32 gw;      ///< the next-hop gateway, field (4)
    embed_u16 metric;  ///< which of two rows matching the same destination is preferred
    embed_u8 netif;    ///< the interface whose address is field (1)
    embed_u8 tos;      ///< the Type of Service, field (3)
    embed_u8 flags;    ///< IDEMIP_IP4_ROUTE_F_*
} Ip4RouteAddArgs;

/**
 * @brief What remove takes: the destination and mask of the row to drop.
 *
 * No type of service, so every row carrying this destination and mask goes, whatever field (3) each
 * holds.
 *
 * @var Ip4RouteRemoveArgs::dst  the destination
 * @var Ip4RouteRemoveArgs::netmask its mask
 * @var Ip4RouteRemoveArgs::gw   the gateway of the rows to drop, or 0 for each gateway. One default gateway of the list
 * of RFC 1122 sec 3.3.1.6 goes with this, and the others stay
 */
typedef struct
{
    embed_u32 dst;
    embed_u32 netmask;
    embed_u32 gw;
} Ip4RouteRemoveArgs;

/**
 * @brief The part that an interface has in the choice of a row, RFC 1122 sec 3.3.4.2.
 *
 * That section has ROUTE take the source address of a datagram as well, and a source address is one of an interface.
 */
EMBED_ENUM_BYTE(IdemIpIp4RouteScope,
                IDEMIP_IP4_ROUTE_SCOPE_ANY = 0, ///< no part
                IDEMIP_IP4_ROUTE_SCOPE_PREFER,  ///< a row of the interface is before another one with the same metric
                IDEMIP_IP4_ROUTE_SCOPE_ONLY,    ///< the rows of the interface are the only ones
);

/**
 * @brief What lookup takes.
 *
 * RFC 1122 sec 3.3.1.3: "Field (3), the TOS, SHOULD be included", so the type of service is part of
 * the key rather than of the answer. @c scope says what @c netif does.
 *
 * @var Ip4RouteLookupArgs::forwarding the datagram is one of another host. No row that the table made for a Redirect or
 *                                     a path MTU is an answer then, because RFC 1812 sec 5.2.7.2 has a router not
 *                                     consider paths from Redirects when it forwards.
 */
typedef struct
{
    embed_u32 dst;
    embed_u8 tos;
    embed_u8 netif;
    IdemIpIp4RouteScope scope;
    embed_bool forwarding;
} Ip4RouteLookupArgs;

/**
 * @brief What redirect takes.
 *
 * RFC 1122 sec 3.3.1.2 (c): "When it receives a Redirect, the host updates the next-hop gateway in
 * the appropriate route cache entry", and "a Network Redirect message SHOULD be treated identically
 * to a Host Redirect message", so both carry the destination host address.
 *
 * @var Ip4RouteRedirectArgs::dst the Destination Address of the datagram that the message quotes
 * @var Ip4RouteRedirectArgs::gw  the Gateway Internet Address of the message
 * @var Ip4RouteRedirectArgs::src the Source Address of the message, which must be the first hop of @c dst (sec 3.2.2.2)
 * @var Ip4RouteRedirectArgs::netif the interface that the message came on, with @c on_link
 * @var Ip4RouteRedirectArgs::on_link the caller found @c gw on the connected network of @c netif, as IcmpIn.recv does,
 * and the first hop of @c dst must be on @c netif too. With false, a row of the table must have @c gw on a connected
 * network
 */
typedef struct
{
    embed_u32 dst;
    embed_u32 gw;
    embed_u32 src;
    embed_u8 netif;
    embed_bool on_link;
} Ip4RouteRedirectArgs;

/** @brief The advice on a gateway, RFC 1122 sec 3.3.1.4. A caller with a neutral one makes no call. */
EMBED_ENUM_BYTE(
    IdemIpIp4Advice,
    IDEMIP_IP4_ADVICE_GOOD = 0, ///< the gateway works: an answer to a probe, or an ACK of new data through it
    IDEMIP_IP4_ADVICE_BAD,      ///< it can be dead: R1 of a TCP connection, or no answer to an ARP request
    IDEMIP_IP4_ADVICE_PROBED,   ///< the caller sent the Echo Request that a lookup asked for
);

/**
 * @brief What advise takes.
 *
 * @var Ip4RouteAdviseArgs::gw     the gateway, host order
 * @var Ip4RouteAdviseArgs::netif  the interface that it is on
 * @var Ip4RouteAdviseArgs::advice the advice
 */
typedef struct
{
    embed_u32 gw;
    embed_u8 netif;
    IdemIpIp4Advice advice;
} Ip4RouteAdviseArgs;

/**
 * @brief What set_link takes.
 *
 * @var Ip4RouteLinkArgs::netif the interface, below IDEMIP_NETIF_COUNT
 * @var Ip4RouteLinkArgs::up    it can send packets
 */
typedef struct
{
    embed_u8 netif;
    embed_bool up;
} Ip4RouteLinkArgs;

/** @brief How reverse_path compares a source address with the table, one method for each section of RFC 3704. */
EMBED_ENUM_BYTE(IdemIpIp4ReversePath,
                IDEMIP_IP4_REVERSE_PATH_STRICT = 0, ///< sec 2.2: the route back leaves by the interface it came on
                IDEMIP_IP4_REVERSE_PATH_FEASIBLE,   ///< sec 2.3: a route of the same prefix leaves by that interface
                IDEMIP_IP4_REVERSE_PATH_LOOSE,      ///< sec 2.4: there is a route, and a default route is one
                IDEMIP_IP4_REVERSE_PATH_EXPLICIT,   ///< sec 2.5: there is a route that is not a default route
);

/**
 * @brief What reverse_path takes.
 *
 * @var Ip4RouteReversePathArgs::src    the Source Address of the datagram, host order
 * @var Ip4RouteReversePathArgs::netif  the interface that it came on
 * @var Ip4RouteReversePathArgs::tos    its Type of Service. The strict method looks up the route back with it.
 * @var Ip4RouteReversePathArgs::method one of the four methods
 */
typedef struct
{
    embed_u32 src;
    embed_u8 netif;
    embed_u8 tos;
    IdemIpIp4ReversePath method;
} Ip4RouteReversePathArgs;

/**
 * @brief What set_pmtu takes.
 *
 * RFC 1191 sec 6.2 caches the path MTU on the route, and sec 6.3 stamps it: "Whenever the PMTU is
 * decreased in response to a Datagram Too Big message, the timestamp is set to the current time."
 * A call with the value that the route has sets the timestamp too, because RFC 1191 sec 3 counts from the last message.
 *
 * @var Ip4RoutePmtuArgs::proven a packet of this size arrived, so the estimate can go up to it (RFC 4821 sec 7.6.1). A
 *                               message of a router makes no estimate larger
 */
typedef struct
{
    embed_u32 dst;
    embed_u16 mtu;
    embed_u8 netif;
    embed_bool proven;
    IdemIpIp4RouteScope scope;
} Ip4RoutePmtuArgs;

/**
 * @brief What set_gateway takes.
 *
 * @var Ip4RouteGatewayArgs::gw    the default gateway of the interface, host order, or 0 where it has none
 * @var Ip4RouteGatewayArgs::netif the interface, below IDEMIP_NETIF_COUNT
 */
typedef struct
{
    embed_u32 gw;
    embed_u8 netif;
} Ip4RouteGatewayArgs;

/** @brief The way that a lookup chose. */
typedef struct
{
    embed_u32 next_hop;
    embed_u16 pmtu;
    embed_bool direct;
    embed_u8 plen;
} Ip4RoutePath;

/** @brief The gateway that wants a probe. */
typedef struct
{
    embed_u32 addr;
    embed_u8 netif;
} Ip4RouteAsk;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var Ip4RouteIo::add_args      the row add writes
 * @var Ip4RouteIo::remove_args   the row remove drops
 * @var Ip4RouteIo::lookup_args   the destination and type of service lookup routes
 * @var Ip4RouteIo::redirect_args what an ICMP Redirect said
 * @var Ip4RouteIo::pmtu_args     the path MTU set_pmtu records
 * @var Ip4RouteIo::reverse_path_args the source address and the interface reverse_path compares
 * @var Ip4RouteIo::advise_args   the advice on a gateway
 * @var Ip4RouteIo::link_args     the interface that failed or came back
 * @var Ip4RouteIo::gateway_args  the default gateway of an interface
 * @var Ip4RouteIo::now_ms        the millisecond clock the caller read before the call. Every stamp
 *                                this unit writes and every age it compares comes from it.
 * @var Ip4RouteIo::status        what the call reports: OK, BUSY, or ERR
 * @var Ip4RoutePath::next_hop      where the datagram goes: the destination itself under sec 3.3.1.1
 *                                (b), or the gateway of the matched row under (c)
 * @var Ip4RoutePath::pmtu          the RFC 1191 path MTU cached on the matched row, 0 when none is
 * @var Ip4RouteIo::index         the row the call touched, or IDEMIP_IP4_ROUTE_INDEX_NONE
 * @var Ip4RouteIo::netif         the interface that row routes through
 * @var Ip4RoutePath::direct        the destination is on a connected network, sec 3.3.1.1 (b). On the
 *                               BUSY path it says the same of the rows that matched but carried no
 *                               usable TOS, which RFC 1812 sec 4.3.3.1 reads to pick Code 12 over 11.
 * @var Ip4RouteIo::tos_blocked  a lookup found rows for the destination but none whose route.tos is
 *                               the packet's or the default, which RFC 1812 sec 4.3.3.1 answers with
 *                               Destination Unreachable Code 11 or 12 rather than Code 0
 * @var Ip4RoutePath::plen        route.length of RFC 1812 sec 5.2.4.3: the bits of the longest prefix that a lookup or
 * a reverse_path found for the address, or 0 for a default route and for none
 * @var Ip4RouteIo::source_ok   the source address passed the method. It is false after an ERR.
 * @var Ip4RouteAsk::addr       a lookup found that this gateway needs a probe, or 0 for none. The caller sends it one
 * ICMP Echo Request, tells @ref Ip4RouteNs::advise, and then sends the datagram. It can be another gateway than @ref
 * Ip4RoutePath::next_hop.
 * @var Ip4RouteAsk::netif the interface of that gateway
 */
typedef struct
{
    Ip4RouteAddArgs add_args;
    Ip4RouteRemoveArgs remove_args;
    Ip4RouteLookupArgs lookup_args;
    Ip4RouteRedirectArgs redirect_args;
    Ip4RoutePmtuArgs pmtu_args;
    Ip4RouteReversePathArgs reverse_path_args;
    Ip4RouteAdviseArgs advise_args;
    Ip4RouteLinkArgs link_args;
    Ip4RouteGatewayArgs gateway_args;

    embed_u32 now_ms;

    IdemIpStatus status;
    embed_u32 until_ms;
    embed_u8 index;
    embed_u8 netif;
    embed_bool tos_blocked;
    embed_bool source_ok;
    Ip4RoutePath path;
    Ip4RouteAsk ask;
} Ip4RouteIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. IDEMIP_IP4_ROUTE_CTX_BYTES covers
// everything outside the table, which is the operand block and this module's private context.

/** @brief The operand and result block. */
#define IDEMIP_IP4_ROUTE_OFF_IO 0u

/** @brief The private context, right behind the operand block. */
#define IDEMIP_IP4_ROUTE_OFF_CTX (IDEMIP_IP4_ROUTE_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Ip4RouteIo), IDEMIP_ALIGN))

/** @brief IDEMIP_IP4_ROUTES rows, at the end of the head region. */
#define IDEMIP_IP4_ROUTE_OFF_TAB IDEMIP_IP4_ROUTE_CTX_BYTES

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP4_ROUTE_IO(w) ((Ip4RouteIo *)(void *)((w) + IDEMIP_IP4_ROUTE_OFF_IO))

// A row index is one octet, so a count at or above the terminator is unaddressable.
EMBED_STATIC_ASSERT(IDEMIP_IP4_ROUTES < IDEMIP_IP4_ROUTE_INDEX_NONE,
                    "IDEMIP_IP4_ROUTES must stay below IDEMIP_IP4_ROUTE_INDEX_NONE: a row index is one octet");

/**
 * @brief The routing table.
 *
 *   Ip4Route.clear(work);
 *   IDEMIP_IP4_ROUTE_IO(work)->add_args.dst = 0u;   // the default route
 *   IDEMIP_IP4_ROUTE_IO(work)->add_args.netmask = 0u;
 *   IDEMIP_IP4_ROUTE_IO(work)->add_args.gw = gateway;
 *   IDEMIP_IP4_ROUTE_IO(work)->add_args.flags = IDEMIP_IP4_ROUTE_F_GATEWAY;
 *   Ip4Route.add(work);
 *
 * @c work is IDEMIP_IP4_ROUTE_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the table, so two
 * routing tables are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. An entry that cannot finish now reports IDEMIP_BUSY and returns, and the
 * caller comes back on a later tick. A borrow that clear has not run on is refused.
 *
 * @var Ip4RouteNs::clear     zero the context and the table, and mark the borrow usable
 * @var Ip4RouteNs::add       write one row, rewriting the row holding the same destination, mask, type
 *                            of service and gateway. BUSY when every row is taken, which frees when
 *                            one is removed.
 * @var Ip4RouteNs::remove    drop every row holding a destination and mask, or the ones of one gateway
 * @var Ip4RouteNs::lookup    the sec 3.3.1.1 local/remote decision, then the sec 3.3.1.2 gateway
 *                            selection, over the RFC 1812 sec 5.2.4.3 pruning rules, into @ref
 *                            Ip4RoutePath::next_hop. BUSY when the table holds no route to the
 *                            destination and no default gateway, which an added route fixes.
 * @var Ip4RouteNs::redirect  give the host a row whose next hop is the gateway an ICMP Redirect named, sec 3.3.1.2 (c).
 *                            A row from add stays as it is behind it, and add of a route to that host ends it. ERR when
 *                            the source of the message is not the first hop of the destination, sec 3.2.2.2
 * @var Ip4RouteNs::set_pmtu  record a path MTU on the host row a destination matches, creating it
 *                            from the row that routes the destination today, RFC 1191 sec 6.2
 * @var Ip4RouteNs::tick      age the path MTU estimates, RFC 1191 sec 6.3
 * @var Ip4RouteNs::reverse_path compare the source address of a datagram with the table, RFC 1812 sec 5.3.8, into
 *                            @ref Ip4RouteIo::source_ok. ERR for a method that is not one of the four, and in a build
 *                            with IDEMIP_ENABLE_IP4_REVERSE_PATH at 0.
 * @var Ip4RouteNs::set_link  say that an interface failed or came back, RFC 1812 sec 5.3.12.3 and sec 5.3.12.4. With
 * the interface down, a lookup takes none of its rows. A row from add waits for the interface, and one that the table
 * made for a Redirect or a path MTU goes. Each interface is up at first. ERR for an interface at IDEMIP_NETIF_COUNT or
 * above.
 * @var Ip4RouteNs::set_gateway say which default gateway an interface has. The table has a default route through it
 * that is behind each row from add, so RFC 1122 sec 3.3.1.4 and sec 3.3.1.5 hold for it as well. A new gateway takes
 * the place of the one before it, and the rows that the table made on that interface go. remove does not drop this row.
 * The same gateway again changes nothing. BUSY when a row from add is in each place. ERR for an interface at
 * IDEMIP_NETIF_COUNT or above.
 * @var Ip4RouteNs::advise    take the advice on one gateway, RFC 1122 sec 3.3.1.4. A lookup takes no row through a dead
 *                            gateway while another row has the destination (sec 3.3.1.5). BUSY when no row goes through
 *                            that gateway. ERR for a value that is not an advice, and in a build with
 *                            IDEMIP_ENABLE_IP4_DEAD_GATEWAY at 0.
 * @var Ip4RouteNs::wait      the milliseconds from @ref Ip4RouteIo::now_ms to the end of the next path MTU estimate,
 * into
 *                         @ref Ip4RouteIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const remove)(embed_u8 *work);
    void (*const lookup)(embed_u8 *work);
    void (*const redirect)(embed_u8 *work);
    void (*const set_pmtu)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const reverse_path)(embed_u8 *work);
    void (*const advise)(embed_u8 *work);
    void (*const set_link)(embed_u8 *work);
    void (*const set_gateway)(embed_u8 *work);
} Ip4RouteNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_ip4_route_clear(embed_u8 *work);
void idemip_ip4_route_add(embed_u8 *work);
void idemip_ip4_route_remove(embed_u8 *work);
void idemip_ip4_route_lookup(embed_u8 *work);
void idemip_ip4_route_redirect(embed_u8 *work);
void idemip_ip4_route_set_pmtu(embed_u8 *work);
void idemip_ip4_route_tick(embed_u8 *work);
void idemip_ip4_route_wait(embed_u8 *work);
void idemip_ip4_route_reverse_path(embed_u8 *work);
void idemip_ip4_route_advise(embed_u8 *work);
void idemip_ip4_route_set_link(embed_u8 *work);
void idemip_ip4_route_set_gateway(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Ip4Route.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE Ip4RouteNs Ip4Route EMBED_UNUSED = {.clear = idemip_ip4_route_clear,
                                                        .add = idemip_ip4_route_add,
                                                        .remove = idemip_ip4_route_remove,
                                                        .lookup = idemip_ip4_route_lookup,
                                                        .redirect = idemip_ip4_route_redirect,
                                                        .set_pmtu = idemip_ip4_route_set_pmtu,
                                                        .tick = idemip_ip4_route_tick,
                                                        .wait = idemip_ip4_route_wait,
                                                        .reverse_path = idemip_ip4_route_reverse_path,
                                                        .advise = idemip_ip4_route_advise,
                                                        .set_link = idemip_ip4_route_set_link,
                                                        .set_gateway = idemip_ip4_route_set_gateway};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_IP4_ROUTE_H
