// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nd6.h
 * @brief Neighbor Discovery state, RFC 4861 sec 5.1, and the five reachability states of sec 7.3.2.
 *
 * RFC 4861 sec 5.1: "Hosts will need to maintain the following pieces of information for each
 * interface", and names four: the Neighbor Cache, the Destination Cache, the Prefix List and the
 * Default Router List. All four are regions of one borrow, and the borrow is per interface. A fifth
 * table holds the frames sec 7.2.2 requires be queued while address resolution completes; each pins
 * the receive descriptor its octets lie in.
 *
 * The Neighbor Discovery message and option formats are icmpv6.h's. This unit reads two of them: the
 * Redirect, and the RFC 4191 sec 2.3 Route Information Option of the sec 3.1 Routing Table.
 */

#ifndef IDEMIP_ND6_H
#define IDEMIP_ND6_H

#include "src/common_defines.h"
#include "src/ethernet/ethernet.h" // IDEMIP_MAC_LEN, the link-layer address RFC 2464 sec 2 fixes
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/** @brief No neighbor, no destination, no prefix, no router, no queued frame. */
#define IDEMIP_ND6_NONE 0xFFu

/**
 * @brief RFC 4861 sec 4.6.2: a Valid Lifetime "of all one bits (0xffffffff) represents infinity".
 *
 * sec 5.1 gives the Prefix List "a special 'infinity' timer value" that "specifies that a prefix
 * remains valid forever".
 */
#define IDEMIP_ND6_LIFETIME_INFINITE 0xFFFFFFFFu

/**
 * @brief RFC 4191 sec 3.5: router probes "MUST be rate-limited to no more than one per minute per
 * router".
 */
#define IDEMIP_ND6_ROUTER_PROBE_MS 60000u

/**
 * @brief A neighbor's reachability state, RFC 4861 sec 5.1 and sec 7.3.2, and RFC 7048 sec 3.
 *
 * sec 5.1: "a neighbor's reachability state, which is one of five possible values", and sec 7.3.2
 * gives each its precise definition. RFC 7048 sec 3 "introduces a new UNREACHABLE state in the
 * conceptual model", which only a build with IDEMIP_ENABLE_ND6_UNREACHABLE set enters.
 */
EMBED_ENUM_BYTE(IdemIpNd6State,
                IDEMIP_ND6_INCOMPLETE = 0, ///< "Address resolution is being performed on the entry"
                IDEMIP_ND6_REACHABLE,      ///< positive confirmation within the last ReachableTime milliseconds
                IDEMIP_ND6_STALE,          ///< more than ReachableTime has elapsed since that confirmation
                IDEMIP_ND6_DELAY,          ///< a packet was sent within the last DELAY_FIRST_PROBE_TIME
                IDEMIP_ND6_PROBE,          ///< unicast solicitations sent every RetransTimer milliseconds
                IDEMIP_ND6_UNREACHABLE,    ///< RFC 7048 sec 3: the entry "retains the link-layer address",
                                           ///< and its solicitations "are multicast ... using a timeout that
                                           ///< follows an exponential backoff"
);

/**
 * @brief What a Neighbor Cache call takes (RFC 4861 sec 5.1).
 *
 * @var Nd6NeighborArgs::addr      the neighbor's on-link unicast address, IDEMIP_IP6_ADDR_LEN octets
 * @var Nd6NeighborArgs::lladdr    its link-layer address, IDEMIP_MAC_LEN octets, or null when none
 *                                 is known yet (sec 7.3.2 INCOMPLETE)
 * @var Nd6NeighborArgs::state     the reachability state a CREATED entry takes. An entry that is
 *                                 already there takes its state from sec 7.2.5 instead, so this is
 *                                 unread then.
 * @var Nd6NeighborArgs::is_router the sec 5.1 IsRouter flag, written on every call. sec 7.2.3 leaves
 *                                 an existing entry's flag alone, so a solicitation's caller passes
 *                                 back what @ref Nd6CacheNs::neighbor_find reported.
 * @var Nd6NeighborArgs::solicited a solicited advertisement, which sec 7.3.3 makes REACHABLE
 * @var Nd6NeighborArgs::override  the sec 4.4 Override flag. sec 7.2.5 rule I: with it clear and a
 *                                 different link-layer address supplied, a REACHABLE entry goes
 *                                 STALE and any other state ignores the advertisement, which
 *                                 "MUST NOT update the cache".
 * @var Nd6NeighborArgs::index     which entry a call by index names
 */
typedef struct
{
    const embed_u8 *addr;
    const embed_u8 *lladdr;
    IdemIpNd6State state;
    embed_bool is_router;
    embed_bool solicited;
    embed_bool override;
    embed_u8 index;
} Nd6NeighborArgs;

/**
 * @brief What a Destination Cache call takes (RFC 4861 sec 5.1, RFC 8201).
 *
 * sec 5.1: the cache "maps a destination IP address to the IP address of the next-hop neighbor", and
 * an implementation may store with it "the Path MTU (PMTU) and round-trip timers".
 *
 * @var Nd6DestArgs::dst      the destination, IDEMIP_IP6_ADDR_LEN octets
 * @var Nd6DestArgs::next_hop the next-hop neighbor's address, IDEMIP_IP6_ADDR_LEN octets
 * @var Nd6DestArgs::pmtu     the path MTU, or zero to leave the held one alone. It ends IDEMIP_PMTU6_PROBE_MS after
 *                            the last call that gave one (RFC 8201 sec 5.3)
 * @var Nd6DestArgs::neighbor the Neighbor Cache entry this destination shares, which sec 5.1
 *                            requires be shared by every destination using that router
 * @var Nd6DestArgs::src      the source address of the pair, IDEMIP_IP6_ADDR_LEN octets, or EMBED_NULL for
 *                            the unspecified address. With IDEMIP_ENABLE_ND6_SOURCE_ROUTER the cache
 *                            keys on the pair, as RFC 8028 sec 3.4 says: "the host's Destination Cache
 *                            might need to contain appropriate source-specific entries".
 * @var Nd6DestArgs::chosen   the next hop is one that @ref Nd6Ns::router_select or the Prefix List gave now, and not
 *                            the one that the cache already had
 * @var Nd6DestArgs::passed_over with @c chosen, the value of @ref Nd6Io::passed_over. The choice is due again after a
 *                            minute, or when a router that did not answer answers
 */
typedef struct
{
    const embed_u8 *src;
    const embed_u8 *dst;
    const embed_u8 *next_hop;
    embed_u16 pmtu;
    embed_u8 neighbor;
    embed_bool chosen;
    embed_bool passed_over;
} Nd6DestArgs;

/**
 * @brief What a Redirect call takes (RFC 4861 sec 4.5, sec 8.1).
 *
 * @var Nd6RedirectArgs::src the IP Source Address of the Redirect, IDEMIP_IP6_ADDR_LEN octets
 * @var Nd6RedirectArgs::msg the Redirect from its Type field, IDEMIP_ICMP6_RD_HDR_LEN octets at
 *                           least
 * @var Nd6RedirectArgs::len octets of the Redirect
 * @var Nd6RedirectArgs::redirected_src the Source Address of the IP header in the sec 4.6.3
 *                           Redirected Header option, IDEMIP_IP6_ADDR_LEN octets, or EMBED_NULL when the
 *                           Redirect holds no such option or the option is too short to hold it. With
 *                           IDEMIP_ENABLE_ND6_SOURCE_ROUTER an off-link Redirect needs it, since RFC
 *                           8028 sec 3.4 says: "Hosts SHOULD apply off-link redirects only for the
 *                           specific pair of source and destination addresses concerned".
 */
typedef struct
{
    const embed_u8 *src;
    const embed_u8 *msg;
    const embed_u8 *redirected_src;
    embed_word len;
} Nd6RedirectArgs;

/**
 * @brief What a Prefix List call takes (RFC 4861 sec 4.6.2, sec 5.1, sec 6.3.4).
 *
 * @var Nd6PrefixArgs::prefix     the prefix, IDEMIP_IP6_ADDR_LEN octets, its bits past @p prefix_len
 *                                reserved
 * @var Nd6PrefixArgs::lifetime_s the sec 4.6.2 Valid Lifetime in seconds, which sec 5.1 makes the
 *                                entry's invalidation timer. IDEMIP_ND6_LIFETIME_INFINITE is
 *                                infinity.
 * @var Nd6PrefixArgs::preferred_s the sec 4.6.2 Preferred Lifetime in seconds. prefix_set reads if it is 0
 * @var Nd6PrefixArgs::prefix_len leading valid bits, "from 0 to 128" (sec 4.6.2)
 * @var Nd6PrefixArgs::on_link    the sec 4.6.2 L flag
 * @var Nd6PrefixArgs::autonomous the sec 4.6.2 A flag
 * @var Nd6PrefixArgs::snac       the advertisement had the SNAC Router flag, IDEMIP_ICMP6_RA_BIT_S. @ref
 *                                Nd6Ns::router_prefix_set reads it
 * @var Nd6PrefixArgs::router     the IP Source Address of the Router Advertisement that carried the
 *                                option, IDEMIP_IP6_ADDR_LEN octets. @ref Nd6Ns::router_prefix_set and
 *                                @ref Nd6Ns::router_prefix_find read it, and prefix_set does not.
 */
typedef struct
{
    const embed_u8 *router;
    const embed_u8 *prefix;
    embed_u32 lifetime_s;
    embed_u32 preferred_s;
    embed_u8 prefix_len;
    embed_bool on_link;
    embed_bool autonomous;
    embed_bool snac;
} Nd6PrefixArgs;

/**
 * @brief What all the routers together say of a prefix, which router_prefix_set gives.
 *
 * RFC 8028 erratum 6035: a Prefix Information option is the view of the router that sent it. As long as one router has
 * a prefix as valid, on-link or usable for addresses, it is so. Each lifetime here is the longest one of a router
 * whose option has the flag. A router that Neighbor Unreachability Detection found unreachable has no say.
 *
 * @var Nd6PrefixView::on_link_s   the Valid Lifetime for @ref Nd6Ns::prefix_set, in seconds
 * @var Nd6PrefixView::valid_s     the Valid Lifetime for the addresses of the prefix, in seconds
 * @var Nd6PrefixView::preferred_s their Preferred Lifetime, in seconds
 * @var Nd6PrefixView::on_link     a router set the L flag
 * @var Nd6PrefixView::autonomous  a router set the A flag, with a Preferred Lifetime not above the valid one
 */
typedef struct
{
    embed_u32 on_link_s;
    embed_u32 valid_s;
    embed_u32 preferred_s;
    embed_bool on_link;
    embed_bool autonomous;
} Nd6PrefixView;

/**
 * @brief What a Default Router List call takes (RFC 4861 sec 4.2, sec 6.3.4).
 *
 * @var Nd6RouterArgs::addr       the advertising router's source address, IDEMIP_IP6_ADDR_LEN octets
 * @var Nd6RouterArgs::lladdr     the sec 4.6.1 Source Link-Layer Address option the advertisement
 *                                carried, IDEMIP_MAC_LEN octets, or EMBED_NULL when it carried none. sec
 *                                4.2 says that option "MAY be omitted to facilitate in-bound load
 *                                balancing over replicated interfaces", and sec 7.2 makes the
 *                                difference matter: a message without one "MUST NOT create or update
 *                                neighbor cache entries, except with respect to the IsRouter flag".
 * @var Nd6RouterArgs::dst        the destination that @ref Nd6Ns::router_select determines a next hop
 *                                for, IDEMIP_IP6_ADDR_LEN octets, or EMBED_NULL for a default router alone.
 *                                router_set does not read it.
 * @var Nd6RouterArgs::lifetime_s the sec 4.2 Router Lifetime in seconds. sec 6.3.4: a zero one
 *                                "immediately time-out the entry".
 * @var Nd6RouterArgs::prf        the RFC 4191 sec 2.2 Default Router Preference, the two bits under
 *                                IDEMIP_ICMP6_RA_PRF_MASK shifted down. "If the Reserved (10) value is
 *                                received, the receiver MUST treat the value as if it were (00)."
 * @var Nd6RouterArgs::src        the source address of the packet that router_select determines a next
 *                                hop for, IDEMIP_IP6_ADDR_LEN octets, or EMBED_NULL when it has none yet. With
 *                                IDEMIP_ENABLE_ND6_SOURCE_ROUTER, a router that advertised a prefix
 *                                which holds it goes first. router_set does not read it.
 * @var Nd6RouterArgs::share_key  a word that the caller draws at random once per boot, and gives router_select
 *                                each time. With IDEMIP_ENABLE_ND6_LOAD_SHARING it is part of the hash that
 *                                divides the destinations among equivalent routers. Zero also divides them, by
 *                                a hash that a remote node can predict.
 */
typedef struct
{
    const embed_u8 *addr;
    const embed_u8 *lladdr;
    const embed_u8 *dst;
    const embed_u8 *src;
    embed_u16 lifetime_s;
    embed_u8 prf;
    embed_u32 share_key;
} Nd6RouterArgs;

/**
 * @brief What a Routing Table call takes (RFC 4191 sec 2.3, sec 3.1).
 *
 * @var Nd6RouteArgs::router the source address of the advertisement, IDEMIP_IP6_ADDR_LEN octets, which
 *                           sec 3.1 makes the route's "next-hop router"
 * @var Nd6RouteArgs::option the Route Information Option from its Type field
 * @var Nd6RouteArgs::len    octets of the option the message holds
 * @var Nd6RouteArgs::snac   the advertisement had the SNAC Router flag, IDEMIP_ICMP6_RA_BIT_S
 */
typedef struct
{
    const embed_u8 *router;
    const embed_u8 *option;
    embed_word len;
    embed_bool snac;
} Nd6RouteArgs;

/** @brief The records that @ref Nd6Ns::known_prefix goes through: each route, then each prefix of a router. */
#define IDEMIP_ND6_KNOWN_PREFIXES (IDEMIP_ND6_NUM_ROUTES + IDEMIP_ND6_ROUTER_PREFIX_SLOTS)

/**
 * @brief One prefix that a router advertises now, which known_prefix gives.
 *
 * @var Nd6KnownPrefix::prefix     the prefix, IDEMIP_IP6_ADDR_LEN octets where it lies
 * @var Nd6KnownPrefix::prefix_len its length in bits
 * @var Nd6KnownPrefix::route      it is of a Route Information Option, and not of a Prefix Information option
 * @var Nd6KnownPrefix::snac       the last advertisement with it had the SNAC Router flag (RFC 10075 sec 3)
 */
typedef struct
{
    const embed_u8 *prefix;
    embed_u8 prefix_len;
    embed_bool route;
    embed_bool snac;
} Nd6KnownPrefix;

/**
 * @brief What a queued frame takes (RFC 4861 sec 7.2.2).
 *
 * sec 7.2.2: "the sender MUST, for each neighbor, retain a small queue of packets waiting for
 * address resolution to complete", and transmits them once resolution completes.
 *
 * @var Nd6PendingArgs::desc     the receive descriptor pinned while the frame is held
 * @var Nd6PendingArgs::len      octets of frame
 * @var Nd6PendingArgs::neighbor the neighbor whose resolution it waits on
 */
typedef struct
{
    embed_u16 desc;
    embed_u16 len;
    embed_u8 neighbor;
} Nd6PendingArgs;

/**
 * @brief What the host variables a Router Advertisement revises take (RFC 4861 sec 6.3.4).
 *
 * sec 6.3.4 sets CurHopLimit, BaseReachableTime, RetransTimer and LinkMTU from a received
 * advertisement, and "A Router Advertisement field ... may contain a value denoting that it is
 * unspecified. In such cases, the parameter should be ignored and the host should continue using
 * whatever value it is already using."
 *
 * @var Nd6ParamsArgs::reachable_time_ms sec 4.2 Reachable Time, milliseconds; zero is unspecified
 * @var Nd6ParamsArgs::retrans_timer_ms  sec 4.2 Retrans Timer, milliseconds; zero is unspecified
 * @var Nd6ParamsArgs::link_mtu          sec 4.6.4 MTU option; one below IDEMIP_IPV6_MIN_MTU or above
 *                                       IDEMIP_ETH_MAX_PAYLOAD is not copied into LinkMTU
 * @var Nd6ParamsArgs::rand              a random word the sec 6.3.2 ReachableTime draw is taken
 *                                       from, which "should be a uniformly distributed random value
 *                                       between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times
 *                                       BaseReachableTime"
 * @var Nd6ParamsArgs::cur_hop_limit     sec 4.2 Cur Hop Limit; zero is unspecified
 * @var Nd6ParamsArgs::managed           sec 4.2 M flag, "Managed address configuration"
 * @var Nd6ParamsArgs::other             sec 4.2 O flag, "Other configuration"
 */
typedef struct
{
    embed_u32 reachable_time_ms;
    embed_u32 retrans_timer_ms;
    embed_u32 link_mtu;
    embed_u32 rand;
    embed_u8 cur_hop_limit;
    embed_bool managed;
    embed_bool other;
} Nd6ParamsArgs;

/**
 * @brief What the start of the Router Solicitation schedule takes (RFC 4861 sec 6.3.7).
 *
 * @var Nd6SolicitArgs::delayed a random delay already ran since the interface became (re)enabled, so
 *                              the first solicitation goes at once. sec 6.3.7: "If a host has already
 *                              performed a random delay since the interface became (re)enabled (e.g.,
 *                              as part of Duplicate Address Detection [ADDRCONF]), there is no need to
 *                              delay again before sending the first Router Solicitation message."
 *                              Zero draws the delay "between 0 and MAX_RTR_SOLICITATION_DELAY" from
 *                              @ref Nd6TickArgs::rand.
 */
typedef struct
{
    embed_bool delayed;
} Nd6SolicitArgs;

/**
 * @brief The millisecond clock every deadline is stamped from and compared against.
 *
 * Every entry latches it, not the sweep alone, so a caller that sets it once per tick has every
 * deadline stamped from that tick and a caller that sets it per call has each stamped exactly.
 */
typedef struct
{
    embed_u32 now_ms;
    /** A random word. RFC 4861 sec 6.3.2 asks that ReachableTime be re-computed "at least every few
     *  hours even if no Router Advertisements are received", and sec 6.3.4 gives the reason: "Using a
     *  random component eliminates the possibility that Neighbor Unreachability Detection messages
     *  will synchronize with each other." The sweep draws from this when that interval comes round. */
    embed_u32 rand;
} Nd6TickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var Nd6Io::neighbor_args  the Neighbor Cache operands
 * @var Nd6Io::dest_args      the Destination Cache operands
 * @var Nd6Io::redirect_args  the Redirect operands
 * @var Nd6Io::prefix_args    the Prefix List operands
 * @var Nd6Io::router_args    the Default Router List operands
 * @var Nd6Io::route_args     the Routing Table operands
 * @var Nd6Io::known_index    the record that known_prefix gives, less than IDEMIP_ND6_KNOWN_PREFIXES
 * @var Nd6Io::pending_args   the queued frame operands
 * @var Nd6Io::params_args    the sec 6.3.4 host variables
 * @var Nd6Io::solicit_args   the sec 6.3.7 Router Solicitation operands
 * @var Nd6Io::tick_args      the clock a sweep ages against
 * @var Nd6Io::status         what the call reports: OK, BUSY, or ERR
 * @var Nd6Io::lladdr         the cached link-layer address, IDEMIP_MAC_LEN octets where it lies
 * @var Nd6Io::next_hop       the destination's next hop, IDEMIP_IP6_ADDR_LEN octets where it lies
 * @var Nd6Io::target         the address a sweep wants a Neighbor Solicitation sent to, or the router
 *                            that @ref Nd6Ns::router_select asks a probe of
 * @var Nd6Io::next_event_ms  when the entry's next Neighbor Unreachability Detection event is due
 * @var Nd6Io::reachable_ms   ReachableTime, drawn between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR
 *                            times BaseReachableTime (sec 6.3.2)
 * @var Nd6Io::retrans_ms     RetransTimer (sec 6.3.4)
 * @var Nd6Io::link_mtu       LinkMTU (sec 6.3.4)
 * @var Nd6Io::pmtu           the destination's path MTU
 * @var Nd6Io::desc           the descriptor a dequeued frame pins
 * @var Nd6Io::len            octets of that frame
 * @var Nd6Io::neighbor       the Neighbor Cache entry the call touched, or IDEMIP_ND6_NONE
 * @var Nd6Io::destination    the Destination Cache entry, or IDEMIP_ND6_NONE
 * @var Nd6Io::prefix         the Prefix List entry, or IDEMIP_ND6_NONE
 * @var Nd6Io::router         the Default Router List entry, or IDEMIP_ND6_NONE
 * @var Nd6Io::route          the Routing Table entry, or IDEMIP_ND6_NONE
 * @var Nd6Io::pending        the queued frame entry, or IDEMIP_ND6_NONE
 * @var Nd6Io::state          that neighbor's reachability state
 * @var Nd6Io::probes         unanswered solicitations on that entry (sec 5.1)
 * @var Nd6Io::cur_hop_limit  CurHopLimit (sec 6.3.4)
 * @var Nd6Io::expired        entries a sweep invalidated
 * @var Nd6Io::is_router      that neighbor's IsRouter flag
 * @var Nd6Io::on_link        the address matched a Prefix List entry with the L flag set
 * @var Nd6Io::solicit        a sweep asks for a Neighbor Solicitation to @ref Nd6Io::target
 * @var Nd6Io::multicast      that solicitation goes to the solicited-node multicast address rather
 *                            than to the cached link-layer address (sec 7.2.2, sec 7.3.3). RFC 7048
 *                            sec 3 multicasts the solicitations of an UNREACHABLE entry.
 * @var Nd6Io::probe          router_select asks for one Neighbor Solicitation to
 *                            @ref Nd6Io::target, the RFC 4191 sec 3.5 probe of a preferable router
 *                            that it skipped as not reachable. The caller that sends it calls
 *                            @ref Nd6Ns::router_probed, and one that sends no packet leaves it
 * @var Nd6Io::passed_over    router_select went past a better router that does not answer, with a probe or with none
 * @var Nd6Io::look           dest_find has a next hop that went past a better router, and it is time for another choice
 *                            (RFC 4191 sec 3.5). The entry and its path MTU stay until dest_set has the new one
 * @var Nd6Io::router_solicit a sweep asks for one Router Solicitation. RFC 4861 sec 6.3.7: "A host sends Router
 *                            Solicitations to the all-routers multicast address. The IP source address
 *                            is set to either one of the interface's unicast addresses or the
 *                            unspecified address. The Source Link-Layer Address option SHOULD be set to
 *                            the host's link-layer address, if the IP source address is not the
 *                            unspecified address."
 * @var Nd6Io::managed        the M flag last advertised
 * @var Nd6Io::other          the O flag last advertised
 * @var Nd6Io::changed        prefix_set put a prefix in the list, or one of the list has no Preferred or no Valid
 *                             Lifetime any more. RFC 9915 sec 18.2.12 has a DHCPv6 client hear of both
 * @var Nd6Io::view           what router_prefix_set found all the routers to say of the prefix
 * @var Nd6Io::known          what known_prefix found
 * @var Nd6Io::advertised     router_prefix_find found that the router advertised a prefix which holds
 *                            the address
 */
typedef struct
{
    Nd6NeighborArgs neighbor_args;
    Nd6DestArgs dest_args;
    Nd6RedirectArgs redirect_args;
    Nd6PrefixArgs prefix_args;
    Nd6RouterArgs router_args;
    Nd6RouteArgs route_args;
    Nd6PendingArgs pending_args;
    Nd6ParamsArgs params_args;
    Nd6SolicitArgs solicit_args;
    Nd6TickArgs tick_args;

    IdemIpStatus status;
    embed_u32 until_ms;
    const embed_u8 *lladdr;
    const embed_u8 *next_hop;
    const embed_u8 *target;
    embed_u32 next_event_ms;
    embed_u32 reachable_ms;
    embed_u32 retrans_ms;
    embed_u32 link_mtu;
    embed_u16 pmtu;
    embed_u16 desc;
    embed_u16 len;
    embed_u8 neighbor;
    embed_u8 destination;
    embed_u8 prefix;
    embed_u8 router;
    embed_u8 route;
    embed_u8 pending;
    IdemIpNd6State state;
    embed_u8 probes;
    embed_u8 cur_hop_limit;
    embed_u8 expired;
    embed_bool is_router;
    embed_bool on_link;
    embed_bool solicit;
    embed_bool multicast;
    embed_bool probe;
    embed_bool passed_over;
    embed_bool look;
    embed_bool router_solicit;
    embed_bool managed;
    embed_bool other;
    embed_bool advertised;
    embed_bool changed;
    embed_u8 known_index;
    Nd6PrefixView view;
    Nd6KnownPrefix known;
} Nd6Io;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The region types are this module's; only
// the map is public. dad.c and slaac.c share this borrow, and their RFC 4862 sec 5.4 state lives in
// the context region below.

// IDEMIP_ND6_CTX_BYTES spans the operand block and the context together, the way IDEMIP_PHY_BORROW
// covers both, so the tables start at a constant that no growth in either moves.

#define IDEMIP_ND6_OFF_IO 0u ///< the operand and result block
#define IDEMIP_ND6_OFF_CTX (IDEMIP_ND6_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Nd6Io), IDEMIP_ALIGN))
#define IDEMIP_ND6_OFF_NEIGHBORS (IDEMIP_ND6_OFF_IO + IDEMIP_ND6_CTX_BYTES)
#define IDEMIP_ND6_OFF_DESTINATIONS                                                                                    \
    (IDEMIP_ND6_OFF_NEIGHBORS + (IDEMIP_ND6_NUM_NEIGHBORS << IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT))
#define IDEMIP_ND6_OFF_PREFIXES                                                                                        \
    (IDEMIP_ND6_OFF_DESTINATIONS + (IDEMIP_ND6_NUM_DESTINATIONS << IDEMIP_ND6_DESTINATION_ENTRY_SHIFT))
#define IDEMIP_ND6_OFF_ROUTERS (IDEMIP_ND6_OFF_PREFIXES + (IDEMIP_ND6_NUM_PREFIXES << IDEMIP_ND6_PREFIX_ENTRY_SHIFT))
#define IDEMIP_ND6_OFF_ROUTES (IDEMIP_ND6_OFF_ROUTERS + (IDEMIP_ND6_NUM_ROUTERS << IDEMIP_ND6_ROUTER_ENTRY_SHIFT))
#define IDEMIP_ND6_OFF_PENDING (IDEMIP_ND6_OFF_ROUTES + (IDEMIP_ND6_NUM_ROUTES << IDEMIP_ND6_ROUTE_ENTRY_SHIFT))
#define IDEMIP_ND6_OFF_ROUTER_PREFIXES (IDEMIP_ND6_OFF_PENDING + (IDEMIP_ND6_PENDING << IDEMIP_ND6_PENDING_ENTRY_SHIFT))
#define IDEMIP_ND6_OFF_END                                                                                             \
    (IDEMIP_ND6_OFF_ROUTER_PREFIXES + (IDEMIP_ND6_ROUTER_PREFIX_SLOTS << IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_ND6_IO(w) ((Nd6Io *)(void *)((w) + IDEMIP_ND6_OFF_IO))

/**
 * @brief The Neighbor Cache and the Destination Cache of RFC 4861 sec 5.1, and the frames that wait for an entry.
 *
 * Each entry takes the borrow of @ref Nd6, with its operands in the same block.
 *
 * @var Nd6CacheNs::neighbor_find    the Neighbor Cache entry keyed on an on-link unicast address
 * @var Nd6CacheNs::neighbor_get     the entry at neighbor_args.index, which it does not change. ERR for a free one.
 * @var Nd6CacheNs::neighbor_set     create or update one, per sec 7.2.3, sec 7.2.5, sec 6.3.4 and sec 8.3
 * @var Nd6CacheNs::neighbor_confirm upper-layer advice that the forward path works, which sec 7.3.3 makes
 *                              REACHABLE, and which sec 7.3.3 makes a no-op on an INCOMPLETE entry
 * @var Nd6CacheNs::neighbor_used    a packet went to a STALE neighbor, which sec 7.3.3 makes DELAY. A
 *                              packet to an UNREACHABLE neighbor lets its next RFC 7048 sec 3
 *                              solicitation go: "If there is no IPv6 packet sent using the UNREACHABLE
 *                              NCE, then it is RECOMMENDED to stop the retransmits of the multicast NS
 *                              until either the NCE is garbage collected or there are IPv6 packets sent
 *                              using the NCE."
 * @var Nd6CacheNs::neighbor_remove  delete an entry, as sec 7.3.3 does when resolution fails. Reports
 *                              IDEMIP_BUSY once per frame still queued on it, handing each
 *                              descriptor back so sec 7.2.2's ICMP Destination Unreachable code 3
 *                              is answered, and IDEMIP_OK on the call that frees the entry.
 * @var Nd6CacheNs::dest_find        the next hop a destination resolves to (sec 5.2)
 * @var Nd6CacheNs::dest_set         install or revise one, as a PMTU does
 * @var Nd6CacheNs::pending_push    hold a frame awaiting resolution (sec 7.2.2). A full table with a
 *                              frame already queued on that neighbor replaces the oldest and hands
 *                              its descriptor back.
 * @var Nd6CacheNs::pending_pop      take back the next frame held for a neighbor (sec 7.2.2)
 */
typedef struct
{
    void (*const neighbor_find)(embed_u8 *work);
    void (*const neighbor_get)(embed_u8 *work);
    void (*const neighbor_set)(embed_u8 *work);
    void (*const neighbor_confirm)(embed_u8 *work);
    void (*const neighbor_used)(embed_u8 *work);
    void (*const neighbor_remove)(embed_u8 *work);
    void (*const dest_find)(embed_u8 *work);
    void (*const dest_set)(embed_u8 *work);
    void (*const pending_push)(embed_u8 *work);
    void (*const pending_pop)(embed_u8 *work);
} Nd6CacheNs;
EMBED_TABLE_LAYOUT(Nd6CacheNs, neighbor_find, neighbor_get, neighbor_set, neighbor_confirm, neighbor_used,
                   neighbor_remove, dest_find, dest_set, pending_push, pending_pop);

/**
 * @brief One interface's Neighbor Discovery state, RFC 4861 sec 5.1.
 *
 *   Nd6.clear(work);
 *   IDEMIP_ND6_IO(work)->neighbor_args.addr = idemip_ip6_src(pkt);
 *   IDEMIP_ND6_IO(work)->neighbor_args.lladdr = sllao;
 *   IDEMIP_ND6_IO(work)->neighbor_args.state = IDEMIP_ND6_STALE;
 *   Nd6Cache.neighbor_set(work);
 *   if (IDEMIP_ND6_IO(work)->status == IDEMIP_OK) { ... }
 *
 * @c work is IDEMIP_ND6_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. sec 5.1 keeps this state
 * "for each interface", so the borrow IS the interface and the caller takes IDEMIP_NETIF_COUNT of
 * them; two interfaces share not one byte.
 *
 * A borrow is refused until @ref Nd6Ns::clear has run on it: clear zeroes every region above and
 * leaves one nonzero octet in the context region, the mark that says these bytes are this module's.
 * It does not touch the operand block.
 *
 * Nothing here blocks. A full Destination Cache gives up the entry that no packet used for the longest time, and a
 * full Neighbor Cache the oldest STALE entry that no frame waits on (RFC 4861 sec 5.3). Any other table with no free
 * slot reports IDEMIP_BUSY, since a slot frees when an entry's invalidation timer fires or resolution completes. A bad
 * argument or an entry that is not there reports IDEMIP_ERR.
 *
 * A frame this module holds stays in the buffer the engine wrote it to, so what it keeps is the
 * descriptor index. Every entry that hands one back reports it in @ref Nd6Io::desc with
 * @ref Nd6Io::len nonzero, and the caller unpins it through dma.
 *
 * @var Nd6Ns::clear            zero the context and the tables, and mark the borrow cleared
 * @var Nd6Ns::redirect         the sec 8.1 checks on a Redirect that need the caches, then the sec
 *                              8.3 update of the Destination Cache. A Redirect that fails a check is
 *                              ERR, and the caller discards it. On OK, @ref Nd6Io::is_router is
 *                              the IsRouter value that sec 8.3 sets for the target, and the caller
 *                              applies a Target Link-Layer Address option with neighbor_set.
 * @var Nd6Ns::prefix_set       install a Prefix Information option's prefix (sec 6.3.4)
 * @var Nd6Ns::prefix_on_link   longest prefix match over the Prefix List (sec 5.2), which answers
 *                              IDEMIP_OK either way and puts the answer in @ref Nd6Io::on_link
 * @var Nd6Ns::router_set       install or time out a Default Router List entry (sec 6.3.4), at the
 *                              RFC 4191 sec 2.2 Default Router Preference
 * @var Nd6Ns::route_set        apply an RFC 4191 sec 2.3 Route Information Option by the sec 3.1
 *                              rules. A ::/0 one overrides the Default Router List entry's preference
 *                              and lifetime. A malformed option is ERR, and one with the Reserved
 *                              preference is OK with @ref Nd6Io::route at IDEMIP_ND6_NONE, since
 *                              sec 2.3 says it "MUST be ignored".
 * @var Nd6Ns::router_any       OK where the Default Router List has a router, and BUSY where it has none
 * @var Nd6Ns::router_select    next-hop determination for an off-link destination by RFC 4191 sec
 *                              3.2: the longest route that matches, the preference as the tie-breaker,
 *                              and a reachable router over one that is not. With an EMBED_NULL
 *                              destination only the default routers take part. With no reachable
 *                              router it falls back to sec 6.3.6's round robin over the default
 *                              routers, and with no route at all it is ERR. With
 *                              IDEMIP_ENABLE_ND6_SOURCE_ROUTER and a source address, a route through a
 *                              router that advertised a prefix which holds the source goes before every
 *                              other route, by RFC 8028 sec 3.2. With IDEMIP_ENABLE_ND6_LOAD_SHARING and a
 *                              destination, a hash of the destination divides the load among the routers that
 *                              tie, by RFC 4311 sec 2.
 * @var Nd6Ns::router_probed    the solicitation that @ref Nd6Io::probe asks for went out, to the router that
 *                              @ref Nd6RouterArgs::addr names, at @ref Nd6TickArgs::now_ms. No choice asks for
 *                              another one until a minute later (RFC 4191 sec 3.5). ERR where no row has the router.
 * @var Nd6Ns::router_prefix_set  record that a router advertised a prefix, from a Prefix Information
 *                              option of any L and A flags, at its Valid Lifetime (RFC 8028 sec 3.1).
 *                              Call it first for each option, with its flags and its two lifetimes. Then give
 *                              prefix_set and slaac the lifetimes and the flags of @ref Nd6Io::view in place
 *                              of those of the option (RFC 8028 erratum 6035). The view is there with OK and
 *                              with BUSY.
 *                              A full table is BUSY, and a build without
 *                              IDEMIP_ENABLE_ND6_SOURCE_ROUTER is ERR. The option then speaks for itself.
 * @var Nd6Ns::router_prefix_find whether the router at prefix_args.router advertised a prefix which
 *                              holds the address at prefix_args.prefix, in @ref Nd6Io::advertised.
 *                              RFC 6724 sec 5 Rule 5.5 asks this of each candidate source, and RFC
 *                              10076 sec 3.2 makes the rule "a requirement for all nodes". A build without
 *                              IDEMIP_ENABLE_ND6_SOURCE_ROUTER keeps no record, so it answers FALSE.
 * @var Nd6Ns::known_prefix     the record at @ref Nd6Io::known_index, in @ref Nd6Io::known. OK for one whose lifetime
 *                              runs, BUSY for an empty or an old one, and ERR past the last. The address selection
 *                              has its known-local prefixes from here (RFC 10076 sec 3.3). A build without
 *                              IDEMIP_ENABLE_ND6_SOURCE_ROUTER has the routes alone
 * @var Nd6Ns::params_set       copy the sec 6.3.4 host variables out of a Router Advertisement
 * @var Nd6Ns::params_get       report the same host variables, and change none
 * @var Nd6Ns::solicit_start    begin the sec 6.3.7 Router Solicitation schedule after one of its
 *                              events: "The interface is initialized at system startup time", is
 *                              "reinitialized", "The system changes from being a router to being a
 *                              host", or the host attaches or "re-attaches to a link". The schedule
 *                              runs in tick. With IDEMIP_ENABLE_ND6_RS_RETRANSMIT set, it retransmits by
 *                              RFC 7559 sec 2 until a Router Advertisement stops it, else it sends
 *                              MAX_RTR_SOLICITATIONS. sec 6.3.7: after a solicitation, a "valid Router
 *                              Advertisement with a non-zero Router Lifetime" to router_set ends it.
 * @var Nd6Ns::tick             run the sec 7.3.3 reachability machine, every invalidation timer and
 *                              the Router Solicitation schedule. Reports one event per call: a
 *                              released frame, then a due Neighbor Solicitation, then a due Router
 *                              Solicitation, and IDEMIP_BUSY when nothing was due.
 * @var Nd6Ns::wait      the milliseconds from @ref Nd6TickArgs::now_ms to the next work of tick, into
 *                         @ref Nd6Io::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const redirect)(embed_u8 *work);
    void (*const prefix_set)(embed_u8 *work);
    void (*const prefix_on_link)(embed_u8 *work);
    void (*const router_set)(embed_u8 *work);
    void (*const route_set)(embed_u8 *work);
    void (*const router_any)(embed_u8 *work);
    void (*const router_select)(embed_u8 *work);
    void (*const router_probed)(embed_u8 *work);
    void (*const router_prefix_set)(embed_u8 *work);
    void (*const router_prefix_find)(embed_u8 *work);
    void (*const known_prefix)(embed_u8 *work);
    void (*const params_set)(embed_u8 *work);
    void (*const params_get)(embed_u8 *work);
    void (*const solicit_start)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} Nd6Ns;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_nd6_clear(embed_u8 *work);
void idemip_nd6_neighbor_find(embed_u8 *work);
void idemip_nd6_neighbor_get(embed_u8 *work);
void idemip_nd6_neighbor_set(embed_u8 *work);
void idemip_nd6_neighbor_confirm(embed_u8 *work);
void idemip_nd6_neighbor_used(embed_u8 *work);
void idemip_nd6_neighbor_remove(embed_u8 *work);
void idemip_nd6_dest_find(embed_u8 *work);
void idemip_nd6_dest_set(embed_u8 *work);
void idemip_nd6_redirect(embed_u8 *work);
void idemip_nd6_prefix_set(embed_u8 *work);
void idemip_nd6_prefix_on_link(embed_u8 *work);
void idemip_nd6_router_set(embed_u8 *work);
void idemip_nd6_route_set(embed_u8 *work);
void idemip_nd6_router_any(embed_u8 *work);
void idemip_nd6_router_select(embed_u8 *work);
void idemip_nd6_router_probed(embed_u8 *work);
void idemip_nd6_router_prefix_set(embed_u8 *work);
void idemip_nd6_router_prefix_find(embed_u8 *work);
void idemip_nd6_known_prefix(embed_u8 *work);
void idemip_nd6_pending_push(embed_u8 *work);
void idemip_nd6_pending_pop(embed_u8 *work);
void idemip_nd6_params_set(embed_u8 *work);
void idemip_nd6_params_get(embed_u8 *work);
void idemip_nd6_solicit_start(embed_u8 *work);
void idemip_nd6_tick(embed_u8 *work);
void idemip_nd6_wait(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Nd6.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE Nd6Ns Nd6 EMBED_UNUSED = {.clear = idemip_nd6_clear,
                                              .redirect = idemip_nd6_redirect,
                                              .prefix_set = idemip_nd6_prefix_set,
                                              .prefix_on_link = idemip_nd6_prefix_on_link,
                                              .router_set = idemip_nd6_router_set,
                                              .route_set = idemip_nd6_route_set,
                                              .router_any = idemip_nd6_router_any,
                                              .router_select = idemip_nd6_router_select,
                                              .router_probed = idemip_nd6_router_probed,
                                              .router_prefix_set = idemip_nd6_router_prefix_set,
                                              .router_prefix_find = idemip_nd6_router_prefix_find,
                                              .known_prefix = idemip_nd6_known_prefix,
                                              .params_set = idemip_nd6_params_set,
                                              .params_get = idemip_nd6_params_get,
                                              .solicit_start = idemip_nd6_solicit_start,
                                              .tick = idemip_nd6_tick,
                                              .wait = idemip_nd6_wait};

/** @brief The Neighbor Cache and the Destination Cache of RFC 4861 sec 5.1, and the frames that wait for an entry. */
EMBED_TABLE_STORAGE Nd6CacheNs Nd6Cache EMBED_UNUSED = {.neighbor_find = idemip_nd6_neighbor_find,
                                                        .neighbor_get = idemip_nd6_neighbor_get,
                                                        .neighbor_set = idemip_nd6_neighbor_set,
                                                        .neighbor_confirm = idemip_nd6_neighbor_confirm,
                                                        .neighbor_used = idemip_nd6_neighbor_used,
                                                        .neighbor_remove = idemip_nd6_neighbor_remove,
                                                        .dest_find = idemip_nd6_dest_find,
                                                        .dest_set = idemip_nd6_dest_set,
                                                        .pending_push = idemip_nd6_pending_push,
                                                        .pending_pop = idemip_nd6_pending_pop};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_ND6_H
