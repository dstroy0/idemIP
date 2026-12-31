// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file nd6.c
 * @brief The four RFC 4861 sec 5.1 structures, the RFC 4191 sec 3.1 Routing Table and the
 * queued-frame table, in the caller's borrow.
 *
 * Every entry is a function of the one pointer it is handed: the operand block, the context and the
 * tables are all regions of that borrow, at compile-time offsets, and no entry reads or writes a
 * byte outside it. sec 5.1 keeps this state per interface, so two interfaces are two borrows and
 * share nothing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/icmp/icmpv6_defines.h" // the Redirect field map
#include "src/ip/ipv6_defines.h"
#include "src/nd/nd6.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

// RFC 4861 sec 5.1 Neighbor Cache: an entry is "keyed on the neighbor's on-link unicast IP address"
// and holds "its link-layer address, a flag indicating whether the neighbor is a router or a host
// (called IsRouter in this document), a pointer to any queued packets waiting for address resolution
// to complete", and from Neighbor Unreachability Detection "the reachability state, the number of
// unanswered probes, and the time the next Neighbor Unreachability Detection event is scheduled to
// take place". sent is RFC 7048 sec 3's "IPv6 packets sent using the NCE" since the last solicitation
// of an UNREACHABLE entry.
typedef struct
{
    embed_u32 next_event_ms;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u8 lladdr[IDEMIP_MAC_LEN];
    IdemIpNd6State state;
    embed_u8 probes;
    embed_u8 pending_head;
    embed_bool is_router;
    embed_bool used;
    embed_bool sent;
} Nd6Neighbor;

// RFC 4861 sec 5.1 Destination Cache: it "maps a destination IP address to the IP address of the
// next-hop neighbor", carries "the Path MTU (PMTU)", and shares the Neighbor
// Cache entry every destination through that router uses. RFC 8028 sec 3.4 adds the source of the
// pair: "the host's Destination Cache might need to contain appropriate source-specific entries".
//
// look_ms is the time of the next choice for a destination whose better router did not answer, and zero for one that
// has its best router. RFC 4191 sec 3.5 has a probe of the better one in each minute of the traffic.
typedef struct
{
    embed_u32 look_ms;
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    embed_u8 next_hop[IDEMIP_IP6_ADDR_LEN];
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
#endif
    embed_u16 pmtu;
    embed_u8 neighbor;
    embed_bool used;
    embed_u32 used_ms; // when a packet last asked for it, the age that sec 5.3 reclaims by
    embed_u32 pmtu_ms; // when the last message about pmtu came
#if !IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    embed_u8 pad[16];
#endif
} Nd6Destination;

// RFC 4861 sec 5.1 Prefix List: "the prefixes that define a set of addresses that are on-link", each
// with "an associated invalidation timer value (extracted from the advertisement)". The flags are the
// sec 4.6.2 L and A bits.
typedef struct
{
    embed_u32 invalidate_ms;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u8 prefix_len;
    embed_u8 netif;
    embed_bool on_link;
    embed_bool autonomous;
    embed_bool infinite;
    embed_bool used;
    embed_bool deprecated; // the last option had no Preferred or no Valid Lifetime
    embed_u8 pad[5];
} Nd6Prefix;

// RFC 4861 sec 5.1 Default Router List: "Router list entries point to entries in the Neighbor Cache",
// and each "has an associated invalidation timer value (extracted from Router Advertisements)".
//
// The address is held here rather than only in the Neighbor Cache entry, because sec 6.3.4 states
// the list in terms of addresses - "a host MUST retain at least two router addresses" - and sec 7.2
// forbids an advertisement with no Source Link-Layer Address option from creating a cache entry at
// all. sec 4.2 says that option "MAY be omitted to facilitate in-bound load balancing over
// replicated interfaces", so a router that never sends one must still be listed. neighbor is the
// sec 5.1 pointer once a cache entry exists, and IDEMIP_ND6_NONE until then.
//
// RFC 4191 sec 3.1 makes each entry the ::/0 route of its router, with "a prefix, prefix length,
// preference value, lifetime, and next-hop router". rank is the preference in order, low 0, medium 1
// and high 2. A ::/0 Route Information Option can make the lifetime infinite. probe_ms is the next
// time sec 3.5 lets a probe go to the router, once probed is set. The entry finds its Neighbor Cache
// entry by addr, since sec 6.3.6 keeps a router "for which no Neighbor Cache entry exists" on the list.
typedef struct
{
    embed_u32 invalidate_ms;
    embed_u32 probe_ms;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u8 rank;
    embed_bool used;
    embed_bool infinite;
    embed_bool probed;
    embed_u8 pad[4];
} Nd6Router;

// RFC 4191 sec 3.1 Routing Table, for a route with a prefix longer than zero: "Entries in the Routing
// Table have a prefix, prefix length, preference value, lifetime, and next-hop router". The prefix
// holds zero past its length. rank, infinite, probed and probe_ms are as in the router entry.
typedef struct
{
    embed_u32 invalidate_ms;
    embed_u32 probe_ms;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u8 router[IDEMIP_IP6_ADDR_LEN];
    embed_u8 prefix_len;
    embed_u8 rank;
    embed_bool used;
    embed_bool infinite;
    embed_bool probed;
    embed_bool snac; // the SNAC Router flag of the last advertisement with it
    embed_u8 pad[18];
} Nd6Route;

// One frame held while address resolution completes (RFC 4861 sec 7.2.2). The octets stay in the
// buffer the engine wrote them to, pinned by desc.
typedef struct
{
    embed_u32 deadline_ms;
    embed_u16 desc;
    embed_u16 len;
    embed_u8 neighbor;
    embed_u8 next;
    embed_bool used;
    embed_u8 pad[5];
} Nd6Pending;

// RFC 8028 sec 3.1: "the host's characterization of each default router SHOULD include the prefixes
// it has announced". One entry is one prefix that one router advertised in a Prefix Information
// option, whatever its L and A flags, since sec 2.1 says "A host SHOULD NOT ignore a PIO simply
// because both L and A flags are cleared". The Valid Lifetime is its invalidation timer.
typedef struct
{
    embed_u32 invalidate_ms;
    embed_u32 deprecate_ms; // when the Preferred Lifetime of the option ends
    embed_u8 router[IDEMIP_IP6_ADDR_LEN];
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u8 prefix_len;
    embed_bool infinite;
    embed_bool preferred_infinite;
    embed_bool on_link;
    embed_bool autonomous;
    embed_bool used;
    embed_bool snac; // the SNAC Router flag of the last advertisement with it
    embed_u8 pad[17];
} Nd6RouterPrefix;

// The Router Solicitations of RFC 4861 sec 6.3.7.
typedef struct
{
    embed_u32 due_ms; // when the next one is due
    embed_u32 rt_ms;  // the RFC 7559 sec 2 RT that the last one armed, zero before it
    embed_u8 sent;    // those since the schedule began, held at MAX_RTR_SOLICITATIONS
    embed_bool runs;  // the schedule runs
    embed_bool found; // a non-zero Router Lifetime came before the first one
} Nd6RtrSolicit;

// The running context: the host variables RFC 4861 sec 6.3.4 sets from a Router Advertisement, the
// sec 6.3.7 Router Solicitation count and its deadline, and the occupancy of each table. ready is the
// mark clear leaves, so a borrow no one cleared is refused. dad.c and slaac.c hold their RFC 4862
// sec 5.4 state in the rest of the IDEMIP_ND6_CTX_BYTES region this occupies the head of.
typedef struct
{
    embed_u32 now_ms;
    embed_u32 base_reachable_ms;
    embed_u32 reachable_ms;
    embed_u32 reachable_redraw_ms; // when sec 6.3.2's "at least every few hours" draw next comes round
    embed_u32 retrans_ms;
    embed_u32 link_mtu;
    Nd6RtrSolicit rtr;
    embed_u32 share_key; // the RFC 4311 sec 2 word of the last router_select
    embed_u8 cur_hop_limit;
    embed_u8 neighbors;
    embed_u8 destinations;
    embed_u8 prefixes;
    embed_u8 routers;
    embed_u8 routes;
    embed_u8 pendings;
    embed_u8 router_cursor;
    embed_bool managed;
    embed_bool other;
    embed_u32 ready;
} Nd6Ctx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_ND6_OFF_CTX, EMBED_SIZEOF(Nd6Ctx), IDEMIP_ND6_OFF_END, "nd6's context");

// An index is (i << SHIFT), so each entry is exactly its width.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nd6Neighbor) == (1u << IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT),
                    "a neighbor entry must be 1 << IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nd6Destination) == (1u << IDEMIP_ND6_DESTINATION_ENTRY_SHIFT),
                    "a destination entry must be 1 << IDEMIP_ND6_DESTINATION_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nd6Prefix) == (1u << IDEMIP_ND6_PREFIX_ENTRY_SHIFT),
                    "a prefix entry must be 1 << IDEMIP_ND6_PREFIX_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nd6Router) == (1u << IDEMIP_ND6_ROUTER_ENTRY_SHIFT),
                    "a router entry must be 1 << IDEMIP_ND6_ROUTER_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nd6Route) == (1u << IDEMIP_ND6_ROUTE_ENTRY_SHIFT),
                    "a route entry must be 1 << IDEMIP_ND6_ROUTE_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nd6Pending) == (1u << IDEMIP_ND6_PENDING_ENTRY_SHIFT),
                    "a pending entry must be 1 << IDEMIP_ND6_PENDING_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Nd6RouterPrefix) == (1u << IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT),
                    "a router prefix entry must be 1 << IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT wide");
// The caller's borrow, split: the operand block, the context, then the tables. nd6.h publishes
// the offsets; these two asserts prove the span covers them before anything runs. The first keeps the
// context inside the region ahead of the neighbor cache, the second the whole map inside the borrow.
EMBED_STATIC_ASSERT(IDEMIP_ND6_OFF_CTX + EMBED_SIZEOF(Nd6Ctx) <= IDEMIP_ND6_OFF_NEIGHBORS,
                    "IDEMIP_ND6_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_ND6_OFF_END <= IDEMIP_ND6_BORROW,
                    "IDEMIP_ND6_BORROW is short of the map - raise IDEMIP_ND6_CTX_BYTES in idemip_config.h");

// Every table index counts the entries the borrow holds, so IDEMIP_ND6_NONE names none of them.
EMBED_STATIC_ASSERT(IDEMIP_ND6_NUM_NEIGHBORS < IDEMIP_ND6_NONE && IDEMIP_ND6_NUM_DESTINATIONS < IDEMIP_ND6_NONE &&
                        IDEMIP_ND6_NUM_PREFIXES < IDEMIP_ND6_NONE && IDEMIP_ND6_NUM_ROUTERS < IDEMIP_ND6_NONE &&
                        IDEMIP_ND6_NUM_ROUTES < IDEMIP_ND6_NONE && IDEMIP_ND6_PENDING < IDEMIP_ND6_NONE &&
                        IDEMIP_ND6_ROUTER_PREFIX_SLOTS < IDEMIP_ND6_NONE,
                    "a table is wider than the index a result member carries");
// RFC 4861 sec 6.3.4: "a host MUST retain at least two router addresses and SHOULD retain more."
EMBED_STATIC_ASSERT(IDEMIP_ND6_NUM_ROUTERS >= 2u, "a host keeps two default routers at least");

// The regions, at their offsets in the caller's borrow.
#define ND6_IO(w) IDEMIP_ND6_IO(w)
#define ND6_CTX(w) ((Nd6Ctx *)(void *)((w) + IDEMIP_ND6_OFF_CTX))

// The mark that clear leaves. A borrow of other octets does not have it.
#define ND6_READY 0x4E443620u
#define ND6_NEIGHBOR_AT(w, i)                                                                                          \
    ((Nd6Neighbor *)(void *)((w) + IDEMIP_ND6_OFF_NEIGHBORS + ((embed_word)(i) << IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT)))
#define ND6_DESTINATION_AT(w, i)                                                                                       \
    ((Nd6Destination *)(void *)((w) + IDEMIP_ND6_OFF_DESTINATIONS +                                                    \
                                ((embed_word)(i) << IDEMIP_ND6_DESTINATION_ENTRY_SHIFT)))
#define ND6_PREFIX_AT(w, i)                                                                                            \
    ((Nd6Prefix *)(void *)((w) + IDEMIP_ND6_OFF_PREFIXES + ((embed_word)(i) << IDEMIP_ND6_PREFIX_ENTRY_SHIFT)))
#define ND6_ROUTER_AT(w, i)                                                                                            \
    ((Nd6Router *)(void *)((w) + IDEMIP_ND6_OFF_ROUTERS + ((embed_word)(i) << IDEMIP_ND6_ROUTER_ENTRY_SHIFT)))
#define ND6_ROUTE_AT(w, i)                                                                                             \
    ((Nd6Route *)(void *)((w) + IDEMIP_ND6_OFF_ROUTES + ((embed_word)(i) << IDEMIP_ND6_ROUTE_ENTRY_SHIFT)))
#define ND6_PENDING_AT(w, i)                                                                                           \
    ((Nd6Pending *)(void *)((w) + IDEMIP_ND6_OFF_PENDING + ((embed_word)(i) << IDEMIP_ND6_PENDING_ENTRY_SHIFT)))
#define ND6_ROUTER_PREFIX_AT(w, i)                                                                                     \
    ((Nd6RouterPrefix *)(void *)((w) + IDEMIP_ND6_OFF_ROUTER_PREFIXES +                                                \
                                 ((embed_word)(i) << IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT)))

// Octets the context and the tables span, which is what clear zeroes.
#define ND6_STATE_BYTES (IDEMIP_ND6_OFF_END - IDEMIP_ND6_OFF_CTX)

// Each count as the octet an index is compared against.
#define ND6_NEIGHBORS ((embed_u8)IDEMIP_ND6_NUM_NEIGHBORS)
#define ND6_DESTINATIONS ((embed_u8)IDEMIP_ND6_NUM_DESTINATIONS)
#define ND6_PREFIXES ((embed_u8)IDEMIP_ND6_NUM_PREFIXES)
#define ND6_ROUTERS ((embed_u8)IDEMIP_ND6_NUM_ROUTERS)
#define ND6_ROUTES ((embed_u8)IDEMIP_ND6_NUM_ROUTES)
#define ND6_PENDINGS ((embed_u8)IDEMIP_ND6_PENDING)
#define ND6_ROUTER_PREFIXES ((embed_u8)IDEMIP_ND6_ROUTER_PREFIX_SLOTS)

// A deadline is one absolute millisecond stamp compared as a signed difference, so the span it
// carries is half the clock's period. RFC 4861 sec 4.6.2 states a Valid Lifetime in seconds, and a
// finite one longer than this is held at the bound.
#define ND6_DEADLINE_MAX_MS 0x7FFFFFFFu
#define ND6_LIFETIME_S_MAX 2147483u
EMBED_STATIC_ASSERT((embed_u64)ND6_LIFETIME_S_MAX * 1000u <= (embed_u64)ND6_DEADLINE_MAX_MS,
                    "ND6_LIFETIME_S_MAX seconds must fit ND6_DEADLINE_MAX_MS milliseconds");

// RFC 4861 sec 7.2.2 arms the address-resolution deadline at RetransTimer times
// MAX_MULTICAST_SOLICIT + 1, so the interval is the deadline span shifted down by that count. A
// RetransTimer above this cannot be represented: the deadline it arms lands more than half the
// clock's period out and reads as already past, which turns sec 7.3.3's "A node MUST NOT send
// Neighbor Solicitations to the same neighbor more frequently than once every RetransTimer
// milliseconds" into a solicitation on every tick. A count that is a power of two makes the bound a
// shift.
#define ND6_RETRANS_SHIFT 2u
#define ND6_RETRANS_MAX_MS (ND6_DEADLINE_MAX_MS >> ND6_RETRANS_SHIFT)
EMBED_STATIC_ASSERT(((embed_u32)IDEMIP_ND6_MAX_MULTICAST_SOLICIT + 1u) == (1u << ND6_RETRANS_SHIFT),
                    "ND6_RETRANS_SHIFT must be the log2 of MAX_MULTICAST_SOLICIT + 1 - RFC 4861 sec 10");
EMBED_STATIC_ASSERT((embed_u64)ND6_RETRANS_MAX_MS *((embed_u64)IDEMIP_ND6_MAX_MULTICAST_SOLICIT + 1u) <=
                        (embed_u64)ND6_DEADLINE_MAX_MS,
                    "a sec 7.2.2 retransmit deadline must fit ND6_DEADLINE_MAX_MS milliseconds");
EMBED_STATIC_ASSERT((embed_u32)IDEMIP_ND6_RETRANS_TIMER_MS <= ND6_RETRANS_MAX_MS,
                    "the RETRANS_TIMER default must fit the deadline span");

// RFC 4291 sec 2.5.6 gives the link-local prefix as FE80::/10, which RFC 4861 sec 5.1 keeps on the
// Prefix List "with an infinite invalidation timer regardless of whether routers are advertising a
// prefix for it".
#define ND6_LINK_LOCAL_LEN 10u

// RFC 4191 sec 2.3, Prefix Length: "The value ranges from 0 to 128", the bits of an address.
#define ND6_PREFIX_BITS (IDEMIP_IP6_ADDR_LEN << 3)

// RFC 4291 sec 2.7: a multicast address begins with FF, and RFC 4861 sec 5.2 considers it on-link.
#define ND6_MULTICAST_TAG 0xFFu

// --- addresses -------------------------------------------------------------

// RFC 4861 sec 5.1 keys a Neighbor Cache entry on the whole unicast address.
static embed_bool nd6_addr_eq(const embed_u8 *a, const embed_u8 *b)
{
    return (idemip_bytes_eq(a, b, IDEMIP_IP6_ADDR_LEN)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 4861 sec 5.2 longest prefix match over the first len bits: (len >> 3) whole octets compare
// exactly, and the remaining (len & 7) bits compare under a mask of that many leading bits.
//
// RFC 7608 sec 2: "IPv6 implementations MUST conform to the rules specified in Section 5.1 of [RFC4632]."
// RFC 7608 sec 2: "Decision-making processes for forwarding MUST NOT restrict the length of IPv6 prefixes by design."
// RFC 7608 sec 2: "forwarding processes MUST be designed to process prefixes of any length up to /128, by increments
// of 1."
static embed_bool nd6_prefix_eq(const embed_u8 *a, const embed_u8 *b, embed_u8 len)
{
    embed_word whole = (embed_word)(len >> 3);
    embed_u8 bits = (embed_u8)(len & 7u);
    if (whole != 0u && !idemip_bytes_eq(a, b, whole))
    {
        return EMBED_FALSE;
    }
    if (bits != 0u)
    {
        embed_u8 mask = (embed_u8)(0xFFu << (8u - bits));
        if ((embed_u8)((a[whole] ^ b[whole]) & mask) != 0u)
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// RFC 4291 sec 2.5.6: the first ten bits of a link-local address are 1111111010.
static embed_bool nd6_is_link_local(const embed_u8 *addr)
{
    return (addr[0] == 0xFEu && (embed_u8)(addr[1] & 0xC0u) == 0x80u) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 4291 sec 2.7: FF00::/8.
static embed_bool nd6_is_multicast(const embed_u8 *addr)
{
    return (addr[0] == ND6_MULTICAST_TAG) ? EMBED_TRUE : EMBED_FALSE;
}

// --- the clock -------------------------------------------------------------

// True when the clock is at or past the deadline. The difference is taken signed, so the comparison
// holds across one wrap of the millisecond clock.
static embed_bool nd6_due(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return ((embed_i32)(now_ms - deadline_ms) >= 0) ? EMBED_TRUE : EMBED_FALSE;
}

// Milliseconds still to run on a deadline, and zero once it is due.
static embed_u32 nd6_remaining(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return nd6_due(now_ms, deadline_ms) ? 0u : (deadline_ms - now_ms);
}

// RFC 4861 sec 4.6.2 and sec 4.2 state a lifetime in seconds, and sec 5.1 makes it the entry's
// invalidation timer. Held to ND6_DEADLINE_MAX_MS so the multiply and the deadline both fit.
static embed_u32 nd6_lifetime_ms(embed_u32 lifetime_s)
{
    return (lifetime_s >= ND6_LIFETIME_S_MAX) ? ND6_DEADLINE_MAX_MS : (lifetime_s * 1000u);
}

// RFC 4861 sec 6.3.2: ReachableTime "should be a uniformly distributed random value between
// MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times BaseReachableTime milliseconds". sec 10 prints those
// as .5 and 1.5, so the low end is base >> 1 and the span above it is base. The offset is the top 32
// bits of rand times base, which lands uniformly in [0, base) without a divide.
// The draw reaches MAX_RANDOM_FACTOR times the base, so the base is bounded at the span divided by
// that factor rather than at the span itself: base >> 1 plus an offset below base must still land
// inside a deadline. sec 4.2 makes Reachable Time a remote party's 32-bit word, so this is what stops
// an advertised value from arming a deadline that reads as already passed.
#define ND6_REACHABLE_MAX_MS (ND6_DEADLINE_MAX_MS / 3u)

EMBED_STATIC_ASSERT((embed_u64)(ND6_REACHABLE_MAX_MS >> 1) + (embed_u64)ND6_REACHABLE_MAX_MS <=
                        (embed_u64)ND6_DEADLINE_MAX_MS,
                    "a sec 6.3.2 ReachableTime draw must fit ND6_DEADLINE_MAX_MS milliseconds");

static embed_u32 nd6_draw_reachable(embed_u32 base_ms, embed_u32 rand_word)
{
    embed_u32 base = (base_ms > ND6_REACHABLE_MAX_MS) ? (embed_u32)ND6_REACHABLE_MAX_MS : base_ms;
    embed_u32 offset = (embed_u32)(((embed_u64)rand_word * (embed_u64)base) >> 32);
    return IDEMIP_ND6_MIN_RANDOM(base) + offset;
}

// RFC 4861 sec 6.3.7: "Before a host sends an initial solicitation, it SHOULD delay the transmission
// for a random amount of time between 0 and MAX_RTR_SOLICITATION_DELAY." The top 32 bits of rand
// times the span land uniformly in [0, MAX_RTR_SOLICITATION_DELAY].
static embed_u32 nd6_draw_solicit_delay(embed_u32 rand_word)
{
    // Explicit cast narrows the product shifted down 32 bits, which is below the span and fits.
    return (embed_u32)(((embed_u64)rand_word * ((embed_u64)IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS + 1u)) >> 32);
}

#if IDEMIP_ENABLE_ND6_RS_RETRANSMIT
// RFC 7559 sec 2 retransmits by "the exponential backoff algorithm for retransmits that is described
// in Section 14 of [RFC3315]", which RFC 9915 sec 15 carries on. RAND is "a random number chosen with
// a uniform distribution between -0.1 and +0.1". One RAND term is @p base plus or minus a fraction of
// a tenth of @p span. The top 31 bits of rand give the fraction, and the low bit gives the side. Each
// call has span at most base, so the minus side stays above zero.
static embed_u32 nd6_rand_term(embed_u32 base_ms, embed_u32 span_ms, embed_u32 rand_word)
{
    // Explicit cast narrows the product shifted down 31 bits, which is below a tenth of the span.
    const embed_u32 mag = (embed_u32)(((embed_u64)(rand_word >> 1) * (embed_u64)(span_ms / 10u)) >> 31);
    return ((rand_word & 1u) != 0u) ? (base_ms + mag) : (base_ms - mag);
}

// RFC 9915 sec 15: "RT for the first message transmission is based on IRT: RT = IRT + RAND*IRT", and
// each later RT is "2*RTprev + RAND*RTprev", then "if (RT > MRT) RT = MRT + RAND*MRT". RFC 7559 sec 2
// gives IRT as 4 seconds, in line with RTR_SOLICITATION_INTERVAL, and MRT as 3600 seconds.
//
// RFC 8504 sec 5.4: "nodes MUST use a specific exponential backoff algorithm for retransmission of Router
// Solicitations."
//
// RFC 7559 sec 2: "The hosts SHOULD use the following variables as input to the retransmission algorithm"
static embed_u32 nd6_solicit_rt(embed_u32 prev_ms, embed_u32 rand_word)
{
    if (prev_ms == 0u)
    {
        return nd6_rand_term((embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS,
                             (embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS, rand_word);
    }
    const embed_u32 rt = nd6_rand_term(prev_ms << 1, prev_ms, rand_word);
    if (rt > (embed_u32)IDEMIP_ND6_RS_MAX_RT_MS)
    {
        return nd6_rand_term((embed_u32)IDEMIP_ND6_RS_MAX_RT_MS, (embed_u32)IDEMIP_ND6_RS_MAX_RT_MS, rand_word);
    }
    return rt;
}

// RTprev is at most MRT plus a tenth, so 2*RTprev plus a tenth of RTprev must fit a deadline.
EMBED_STATIC_ASSERT((embed_u64)IDEMIP_ND6_RS_MAX_RT_MS * 11u * 21u <= (embed_u64)ND6_DEADLINE_MAX_MS * 100u,
                    "IDEMIP_ND6_RS_MAX_RT_MS is too large for the RFC 9915 sec 15 RT to fit a deadline");
EMBED_STATIC_ASSERT(IDEMIP_ND6_RS_MAX_RT_MS >= IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS,
                    "IDEMIP_ND6_RS_MAX_RT_MS is below IRT, RTR_SOLICITATION_INTERVAL");
#endif

// RFC 4861 sec 6.3.2: the host variables "have default values that are overridden by information
// received in Router Advertisement messages". A zero is the value clear leaves, so it reads as the
// default.
static embed_u32 nd6_reachable_ms(const Nd6Ctx *ctx)
{
    return (ctx->reachable_ms != 0u) ? ctx->reachable_ms : IDEMIP_ND6_REACHABLE_TIME_MS;
}

// BaseReachableTime: what an advertisement set, or sec 6.3.2's default until one does.
static embed_u32 nd6_base_reachable_ms(const Nd6Ctx *ctx)
{
    return (ctx->base_reachable_ms != 0u) ? ctx->base_reachable_ms : (embed_u32)IDEMIP_ND6_REACHABLE_TIME_MS;
}

// RFC 4861 sec 6.3.4: "The RetransTimer variable SHOULD be copied from the Retrans Timer field, if
// the received value is non-zero." A value past ND6_RETRANS_MAX_MS is held at the bound, which is
// where every reader of the timer takes it, so no deadline armed from it can land outside the span.
static embed_u32 nd6_retrans_ms(const Nd6Ctx *ctx)
{
    embed_u32 retrans = (ctx->retrans_ms != 0u) ? ctx->retrans_ms : (embed_u32)IDEMIP_ND6_RETRANS_TIMER_MS;
    return (retrans > ND6_RETRANS_MAX_MS) ? ND6_RETRANS_MAX_MS : retrans;
}

// RFC 2464 sec 2: "The default MTU size for IPv6 ... packets on an Ethernet is 1500 octets."
static embed_u32 nd6_link_mtu(const Nd6Ctx *ctx)
{
    return (ctx->link_mtu != 0u) ? ctx->link_mtu : (embed_u32)IDEMIP_ETH_MAX_PAYLOAD;
}

static embed_u8 nd6_cur_hop_limit(const Nd6Ctx *ctx)
{
    return (ctx->cur_hop_limit != 0u) ? ctx->cur_hop_limit : (embed_u8)IDEMIP_IP_DEFAULT_TTL;
}

// --- the neighbor cache ----------------------------------------------------

static embed_u8 nd6_neighbor_lookup(embed_u8 *work, const embed_u8 *addr)
{
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        const Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
        if (n->used && nd6_addr_eq(n->addr, addr))
        {
            return i;
        }
    }
    return IDEMIP_ND6_NONE;
}

// The deadline the reachability machine puts on an entry as it enters a state (RFC 4861 sec 7.3.2).
// INCOMPLETE and PROBE are due at once, since each sends a solicitation on entry; REACHABLE runs for
// ReachableTime; DELAY runs for DELAY_FIRST_PROBE_TIME; STALE has no timer and waits for a packet.
static void nd6_arm(const Nd6Ctx *ctx, Nd6Neighbor *n)
{
    embed_u32 now = ctx->now_ms;
    switch (n->state)
    {
    case IDEMIP_ND6_REACHABLE:
        n->next_event_ms = now + nd6_reachable_ms(ctx);
        break;
    case IDEMIP_ND6_DELAY:
        n->next_event_ms = now + IDEMIP_ND6_DELAY_FIRST_PROBE_MS;
        break;
    case IDEMIP_ND6_INCOMPLETE:
    case IDEMIP_ND6_PROBE:
    case IDEMIP_ND6_STALE:
    default:
        n->next_event_ms = now;
        break;
    }
}

// STALE takes no deadline, so nothing schedules an event on it (RFC 4861 sec 7.3.2: "While stale, no
// action takes place until a packet is sent"). An UNREACHABLE entry takes one only while a packet has
// used it since its last solicitation (RFC 7048 sec 3).
static embed_bool nd6_has_timer(const Nd6Neighbor *n)
{
    if (n->state == IDEMIP_ND6_UNREACHABLE)
    {
        return n->sent;
    }
    return (n->state != IDEMIP_ND6_STALE) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 7048 sec 3: an UNREACHABLE entry waits a timeout "that follows an exponential backoff", which
// "SHOULD be clamped at some reasonable maximum retransmit timeout". sec 4 takes it as BACKOFF_MULTIPLE
// to the power of the retransmissions times RetransTimer. @p probes counts every solicitation, and an
// UNREACHABLE entry has sent more than MAX_UNICAST_SOLICIT, so the power is the count past it. A
// RetransTimer above MAX_RETRANS_TIMER is the ceiling itself, since RFC 4861 sec 7.3.3 sends no two
// solicitations closer than RetransTimer.
//
// RFC 8504 sec 5.4: "if a node transmits more than a certain number of packets, then it SHOULD use the exponential
// backoff of the retransmit timer, up to a certain threshold point."
//
// RFC 7048 sec 3: "If an implementation transmits more than MAX_UNICAST_SOLICIT/ MAX_MULTICAST_SOLICIT packets, then it
// SHOULD use the exponential backoff of the retransmit timer."
static embed_u32 nd6_backoff_ms(const Nd6Ctx *ctx, embed_u8 probes)
{
    const embed_u32 retrans = nd6_retrans_ms(ctx);
    const embed_u32 ceiling =
        (retrans > (embed_u32)IDEMIP_ND6_MAX_RETRANS_TIMER_MS) ? retrans : (embed_u32)IDEMIP_ND6_MAX_RETRANS_TIMER_MS;
    // Explicit cast narrows the difference, which the caller holds between 1 and 255.
    const embed_u8 power = (embed_u8)(probes - (embed_u8)IDEMIP_ND6_MAX_UNICAST_SOLICIT);
    embed_u32 timeout = retrans;
    embed_u8 step = 0u;
    while (step < power && timeout < ceiling)
    {
        timeout = (timeout > (ceiling / (embed_u32)IDEMIP_ND6_BACKOFF_MULTIPLE))
                      ? ceiling
                      : timeout * (embed_u32)IDEMIP_ND6_BACKOFF_MULTIPLE;
        step++;
    }
    return timeout;
}

static void nd6_free_neighbor(embed_u8 *work, embed_u8 ni);

// The STALE entry with no queued frame that no packet used for the longest time, or IDEMIP_ND6_NONE. next_event_ms is
// when the entry became STALE.
static embed_u8 nd6_oldest_stale(embed_u8 *work)
{
    const embed_u32 now = ND6_CTX(work)->now_ms;
    embed_u8 oldest = IDEMIP_ND6_NONE;
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        const Nd6Neighbor *const n = ND6_NEIGHBOR_AT(work, i);
        if (n->state == IDEMIP_ND6_STALE && n->pending_head >= ND6_PENDINGS &&
            (oldest == IDEMIP_ND6_NONE || now - n->next_event_ms > now - ND6_NEIGHBOR_AT(work, oldest)->next_event_ms))
        {
            oldest = i;
        }
    }
    return oldest;
}

// A free slot of the cache, or IDEMIP_ND6_NONE. RFC 7048 sec 3: "An implementation MAY prefer garbage
// collecting UNREACHABLE NCEs over other NCEs", so a full cache gives up the first UNREACHABLE entry
// that holds no queued frame. RFC 4861 sec 5.3 has the oldest STALE entry go after it. An entry of another state is
// in use, or its own timer ends it.
static embed_u8 nd6_neighbor_slot(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        if (!ND6_NEIGHBOR_AT(work, i)->used)
        {
            return i;
        }
    }
#if IDEMIP_ENABLE_ND6_UNREACHABLE
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        const Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
        if (n->state == IDEMIP_ND6_UNREACHABLE && n->pending_head >= ND6_PENDINGS)
        {
            nd6_free_neighbor(work, i);
            return i;
        }
    }
#endif
    const embed_u8 oldest = nd6_oldest_stale(work);
    if (oldest != IDEMIP_ND6_NONE)
    {
        nd6_free_neighbor(work, oldest);
    }
    return oldest;
}

// RFC 4861 sec 5.2: with no entry for the next hop "the sender creates one, sets its state to
// INCOMPLETE, initiates Address Resolution". A full cache reports IDEMIP_ND6_NONE, since sec 7.3.3
// frees a slot as solicitations go unanswered.
static embed_u8 nd6_create_neighbor(embed_u8 *work, const embed_u8 *addr, const embed_u8 *lladdr, IdemIpNd6State state,
                                    embed_bool is_router)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    const embed_u8 i = nd6_neighbor_slot(work);
    if (i == IDEMIP_ND6_NONE)
    {
        return IDEMIP_ND6_NONE;
    }
    Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
    mmgr_buf_zero(n, EMBED_SIZEOF(*n));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = n->addr, .at = addr, .size = IDEMIP_IP6_ADDR_LEN);
    n->pending_head = IDEMIP_ND6_NONE;
    n->state = state;
    n->is_router = is_router;
    n->used = EMBED_TRUE;
    if (lladdr != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = n->lladdr, .at = lladdr, .size = IDEMIP_MAC_LEN);
    }
    nd6_arm(ctx, n);
    ctx->neighbors++;
    return i;
}

static void nd6_report_neighbor(embed_u8 *work, embed_u8 i)
{
    Nd6Io *io = ND6_IO(work);
    const Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
    io->neighbor = i;
    io->state = n->state;
    io->probes = n->probes;
    io->is_router = n->is_router;
    io->next_event_ms = n->next_event_ms;
    io->lladdr = (n->state == IDEMIP_ND6_INCOMPLETE) ? EMBED_NULL : n->lladdr;
}

// --- the queued frames -----------------------------------------------------

// RFC 4861 sec 7.2.2 keeps the queue in arrival order, so a push lands at the tail.
static void nd6_pending_link(embed_u8 *work, embed_u8 ni, embed_u8 pi)
{
    Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, ni);
    ND6_PENDING_AT(work, pi)->next = IDEMIP_ND6_NONE;
    if (n->pending_head >= ND6_PENDINGS)
    {
        n->pending_head = pi;
        return;
    }
    embed_u8 t = n->pending_head;
    while (ND6_PENDING_AT(work, t)->next < ND6_PENDINGS)
    {
        t = ND6_PENDING_AT(work, t)->next;
    }
    ND6_PENDING_AT(work, t)->next = pi;
}

static void nd6_pending_unlink(embed_u8 *work, embed_u8 ni, embed_u8 pi)
{
    Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, ni);
    if (n->pending_head == pi)
    {
        n->pending_head = ND6_PENDING_AT(work, pi)->next;
        return;
    }
    embed_u8 t = n->pending_head;
    // Not measured where the walk runs out: a queue holds frames drawn from a table of ND6_PENDINGS,
    // each on one neighbor's queue at a time, so the entry being taken off is on this one and the
    // walk leaves through the return above. The bound is written because the walk is over next
    // fields a caller's borrow holds, and one that cannot end is one that hangs.
    while (t < ND6_PENDINGS) // GCOVR_EXCL_BR_LINE
    {
        Nd6Pending *q = ND6_PENDING_AT(work, t);
        if (q->next == pi)
        {
            q->next = ND6_PENDING_AT(work, pi)->next;
            return;
        }
        t = q->next;
    }
}

// Takes one frame off its neighbor's queue and reports the descriptor it pins, so the caller unpins
// it and, where address resolution failed, answers RFC 4861 sec 7.2.2's ICMP Destination Unreachable
// code 3.
static void nd6_release_pending(embed_u8 *work, embed_u8 pi)
{
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    Nd6Pending *p = ND6_PENDING_AT(work, pi);
    embed_u8 ni = p->neighbor;
    // Not measured on the empty arm: idemip_nd6_pending_push holds the neighbor against the cache
    // count before it takes a slot, and the slot carries that index until it is released here. It is
    // written because the index is what the unlink is given, and unlinking from a neighbor that is
    // not there would walk a queue that is not there.
    if (ni < ND6_NEIGHBORS) // GCOVR_EXCL_BR_LINE
    {
        nd6_pending_unlink(work, ni, pi);
    }
    io->pending = pi;
    io->desc = p->desc;
    io->len = p->len;
    io->neighbor = ni;
    p->used = EMBED_FALSE;
    p->next = IDEMIP_ND6_NONE;
    p->neighbor = IDEMIP_ND6_NONE;
    p->desc = 0u;
    p->len = 0u;
    p->deadline_ms = 0u;
    // Not measured on the empty arm: the count rises with the queued frame that is being given back
    // here, so it cannot be at zero while one is in hand. It is written because the count is what
    // the entries read to report a table as full, and a count that wrapped would report every one
    // of them full.
    if (ctx->pendings != 0u) // GCOVR_EXCL_BR_LINE
    {
        ctx->pendings--;
    }
}

// --- the destination cache and the default router list ---------------------

// RFC 4861 sec 6.3.5: on removing a router "the node MUST update the Destination Cache in such a way
// that all entries using the router perform next-hop determination again", which the entry's slot
// going free forces.
static void nd6_drop_destinations_via(embed_u8 *work, embed_u8 ni)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *d = ND6_DESTINATION_AT(work, i);
        if (d->used && d->neighbor == ni)
        {
            d->used = EMBED_FALSE;
            d->neighbor = IDEMIP_ND6_NONE;
            // Not measured on the empty arm: the count rises with the destination that is being given back
            // here, so it cannot be at zero while one is in hand. It is written because the count is what
            // the entries read to report a table as full, and a count that wrapped would report every one
            // of them full.
            if (ctx->destinations != 0u) // GCOVR_EXCL_BR_LINE
            {
                ctx->destinations--;
            }
        }
    }
}

// A router that did not answer answers again. RFC 4191 sec 3.5 has the host "start using router X at that time", so
// each destination that went past a better router has its router chosen with its next packet.
static void nd6_look_again(embed_u8 *work)
{
    const embed_u32 now_ms = ND6_CTX(work)->now_ms;
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *const d = ND6_DESTINATION_AT(work, i);
        // The lowest bit keeps the time from zero, and no time here is later than now.
        d->look_ms = (d->look_ms != 0u) ? ((now_ms - 1u) | 1u) : 0u;
    }
}

// RFC 7048 sec 3: "if the NCE for the router is in the UNREACHABLE state, it is not known to be reachable", so RFC 4861
// sec 6.3.6's "in any state other than INCOMPLETE" reads "in any state other than INCOMPLETE or UNREACHABLE".
static embed_bool nd6_suspect(IdemIpNd6State state)
{
    return (embed_bool)(state == IDEMIP_ND6_INCOMPLETE || state == IDEMIP_ND6_UNREACHABLE);
}

static void nd6_drop_router(embed_u8 *work, embed_u8 ri)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    Nd6Router *r = ND6_ROUTER_AT(work, ri);
    const embed_u8 ni = nd6_neighbor_lookup(work, r->addr);
    mmgr_buf_zero(r, EMBED_SIZEOF(*r));
    // Not measured on the empty arm: the count rises with the router that this call gives back, so
    // it cannot be at zero while one is in hand. It is written because the count is what
    // the entries read to report a table as full, and a count that wrapped would report every one
    // of them full.
    if (ctx->routers != 0u) // GCOVR_EXCL_BR_LINE
    {
        ctx->routers--;
    }
    // sec 6.3.5 asks only that the entry be discarded and the Destination Cache entries through it
    // redo next-hop determination. The neighbor's IsRouter is left alone: Appendix D says "when there
    // is no host vs. router information in the ND message, the receipt of the message MUST NOT cause a
    // change to the IsRouter state", and the only TRUE-to-FALSE transition the document gives is sec
    // 7.2.5's, off the R bit of a Neighbor Advertisement.
    if (ni < ND6_NEIGHBORS)
    {
        nd6_drop_destinations_via(work, ni);
    }
}

// RFC 4861 sec 7.2.5: when IsRouter goes from TRUE to FALSE "the node MUST remove that router from
// the Default Router List and update the Destination Cache entries for all destinations using that
// neighbor as a router".
static embed_u8 nd6_router_lookup(embed_u8 *work, const embed_u8 *addr);

// RFC 4861 sec 7.3.3: "the node MUST remove that router from the Default Router List and update the Destination Cache
// as described in Section 6.3.5."
static void nd6_drop_router_of(embed_u8 *work, embed_u8 ni)
{
    const embed_u8 ri = nd6_router_lookup(work, ND6_NEIGHBOR_AT(work, ni)->addr);
    if (ri != IDEMIP_ND6_NONE)
    {
        nd6_drop_router(work, ri);
        return;
    }
    nd6_drop_destinations_via(work, ni);
}

// --- RFC 4191, router preferences and more-specific routes -------------------

// The preference as an order: low, medium, high.
#define ND6_RANK_LOW 0u
#define ND6_RANK_MEDIUM 1u
#define ND6_RANK_HIGH 2u

// RFC 4191 sec 2.1 encodes a preference as a two-bit field, and sec 2.2: "If the Reserved (10) value
// is received, the receiver MUST treat the value as if it were (00)." The Route Information Option
// drops a Reserved value before it gets here.
static embed_u8 nd6_rank(embed_u8 prf)
{
    if (prf == (embed_u8)IDEMIP_ICMP6_PRF_HIGH)
    {
        return (embed_u8)ND6_RANK_HIGH;
    }
    if (prf == (embed_u8)IDEMIP_ICMP6_PRF_LOW)
    {
        return (embed_u8)ND6_RANK_LOW;
    }
    return (embed_u8)ND6_RANK_MEDIUM;
}

// RFC 4191 sec 3.3: "it MUST invalidate or remove Destination Cache Entries and redo next-hop
// determination for destinations affected by the Routing Table changes". An off-link destination
// under the changed prefix is one of them. An on-link destination names itself as its next hop, and
// no route reaches it. A prefix length of zero covers every destination.
static void nd6_drop_destinations_under(embed_u8 *work, const embed_u8 *prefix, embed_u8 prefix_len)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *d = ND6_DESTINATION_AT(work, i);
        if (!d->used || nd6_addr_eq(d->dst, d->next_hop) || !nd6_prefix_eq(d->dst, prefix, prefix_len))
        {
            continue;
        }
        d->used = EMBED_FALSE;
        d->neighbor = IDEMIP_ND6_NONE;
        // Not measured on the empty arm, for the reason at nd6_drop_destinations_via.
        if (ctx->destinations != 0u) // GCOVR_EXCL_BR_LINE
        {
            ctx->destinations--;
        }
    }
}

// The Default Router List entry for a router address, or IDEMIP_ND6_NONE.
static embed_u8 nd6_router_lookup(embed_u8 *work, const embed_u8 *addr)
{
    for (embed_u8 k = 0u; k < ND6_ROUTERS; k++)
    {
        const Nd6Router *r = ND6_ROUTER_AT(work, k);
        if (r->used && nd6_addr_eq(r->addr, addr))
        {
            return k;
        }
    }
    return IDEMIP_ND6_NONE;
}

// --- RFC 8028, the first hop of a source ---------------------------------------

#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
// RFC 4291 sec 2.5.2, the unspecified address, which a cleared Destination Cache entry holds as its
// source.
static const embed_u8 nd6_unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};
#endif

// The Destination Cache entry of a pair. RFC 8028 sec 3.4 adds the source to the key, and an EMBED_NULL
// source is the unspecified address. A build without the feature keys on the destination alone.
static embed_bool nd6_dest_is(const Nd6Destination *d, const embed_u8 *dst, const embed_u8 *src)
{
    if (!d->used || !nd6_addr_eq(d->dst, dst))
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    return nd6_addr_eq(d->src, (src != EMBED_NULL) ? src : nd6_unspecified);
#else
    (void)src;
    return EMBED_TRUE;
#endif
}

// RFC 8028 sec 3.2: whether a router is one of the "Routers that have advertised the prefix" which
// holds the source. An EMBED_NULL source has no prefix, and a build without the feature keeps no record.
//
// RFC 8504 sec 5.10: "Hosts that may be deployed in such multihomed environments SHOULD follow the guidance given in
// [RFC8028]."
// RFC 8028 sec 3.2: "A host SHOULD select default routers for each prefix it is assigned an address in."
// RFC 8028 sec 3.2: "when a host sends a packet using a source address in one of those prefixes and has no history
// directing it otherwise, it SHOULD send it to the indicated default router."
static embed_bool nd6_router_advertised(embed_u8 *work, const embed_u8 *router, const embed_u8 *src)
{
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    if (src == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 k = 0u; k < ND6_ROUTER_PREFIXES; k++)
    {
        const Nd6RouterPrefix *e = ND6_ROUTER_PREFIX_AT(work, k);
        if (e->used && nd6_addr_eq(e->router, router) && nd6_prefix_eq(e->prefix, src, e->prefix_len))
        {
            return EMBED_TRUE;
        }
    }
#else
    (void)work;
    (void)router;
    (void)src;
#endif
    return EMBED_FALSE;
}

#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
// A change to the record can move the first hop of every source under the prefix. RFC 4191 sec 3.3
// asks the same of a route: "invalidate or remove Destination Cache Entries and redo next-hop
// determination for destinations affected". An on-link destination names itself as its next hop, and
// no router reaches it.
static void nd6_drop_destinations_from(embed_u8 *work, const embed_u8 *prefix, embed_u8 prefix_len)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *d = ND6_DESTINATION_AT(work, i);
        if (!d->used || nd6_addr_eq(d->dst, d->next_hop) || !nd6_prefix_eq(d->src, prefix, prefix_len))
        {
            continue;
        }
        d->used = EMBED_FALSE;
        d->neighbor = IDEMIP_ND6_NONE;
        // Not measured on the empty arm, for the reason at nd6_drop_destinations_via.
        if (ctx->destinations != 0u) // GCOVR_EXCL_BR_LINE
        {
            ctx->destinations--;
        }
    }
}

// Whether a router is the next hop of a Routing Table entry.
static embed_bool nd6_router_routes(embed_u8 *work, const embed_u8 *router)
{
    for (embed_u8 k = 0u; k < ND6_ROUTES; k++)
    {
        const Nd6Route *rt = ND6_ROUTE_AT(work, k);
        if (rt->used && nd6_addr_eq(rt->router, router))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// A slot for a new record entry: a free one, else one whose router is on neither the Default Router
// List nor the Routing Table. sec 3.2 picks among those routers alone, so such an entry steers no
// packet. IDEMIP_ND6_NONE when every entry steers one.
static embed_u8 nd6_router_prefix_spare(embed_u8 *work)
{
    for (embed_u8 k = 0u; k < ND6_ROUTER_PREFIXES; k++)
    {
        if (!ND6_ROUTER_PREFIX_AT(work, k)->used)
        {
            return k;
        }
    }
    for (embed_u8 k = 0u; k < ND6_ROUTER_PREFIXES; k++)
    {
        const Nd6RouterPrefix *e = ND6_ROUTER_PREFIX_AT(work, k);
        if (nd6_router_lookup(work, e->router) == IDEMIP_ND6_NONE && !nd6_router_routes(work, e->router))
        {
            return k;
        }
    }
    return IDEMIP_ND6_NONE;
}
#endif

// A free Default Router List entry for a router address, or IDEMIP_ND6_NONE when the list is full. A
// slot frees when sec 6.3.5 times an entry out.
static embed_u8 nd6_router_take(embed_u8 *work, const embed_u8 *addr)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    for (embed_u8 k = 0u; k < ND6_ROUTERS; k++)
    {
        Nd6Router *r = ND6_ROUTER_AT(work, k);
        if (r->used)
        {
            continue;
        }
        mmgr_buf_zero(r, EMBED_SIZEOF(*r));
        r->used = EMBED_TRUE;
        r->rank = (embed_u8)ND6_RANK_MEDIUM;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = r->addr, .at = addr, .size = IDEMIP_IP6_ADDR_LEN);
        ctx->routers++;
        return k;
    }
    return IDEMIP_ND6_NONE;
}

// Sets the ::/0 route of a listed router. RFC 4191 sec 3.3 asks for next-hop determination again when
// the route is new or its preference changes, since either can move a destination to it.
static void nd6_router_refresh(embed_u8 *work, embed_u8 ri, embed_bool fresh, embed_u8 rank, embed_u32 lifetime_s)
{
    const Nd6Ctx *ctx = ND6_CTX(work);
    Nd6Router *r = ND6_ROUTER_AT(work, ri);
    const embed_bool changed = (embed_bool)(fresh || r->rank != rank);
    r->rank = rank;
    r->infinite = (embed_bool)(lifetime_s == IDEMIP_ND6_LIFETIME_INFINITE);
    r->invalidate_ms = ctx->now_ms + nd6_lifetime_ms(lifetime_s);
    if (changed)
    {
        nd6_drop_destinations_under(work, r->addr, 0u);
    }
}

// RFC 4191 sec 2.3, Length: "The Length field is 1, 2, or 3 depending on the Prefix Length. If Prefix
// Length is greater than 64, then Length must be 3. If Prefix Length is greater than 0, then Length
// must be 2 or 3." Prefix Length: "The value ranges from 0 to 128." An option the message does not
// hold whole is no option.
static embed_bool nd6_route_option_ok(const embed_u8 *option, embed_word len)
{
    const embed_word unit = (embed_word)1u << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT;
    if (len < unit || option[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] != (embed_u8)IDEMIP_ICMP6_ND_OPT_ROUTE_INFO)
    {
        return EMBED_FALSE;
    }
    const embed_u8 units = option[IDEMIP_ICMP6_ND_OPT_OFF_LEN];
    const embed_u8 prefix_len = option[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN];
    if (units == 0u || units > (embed_u8)IDEMIP_ICMP6_ND_OPT_ROUTE_LEN_MAX ||
        ((embed_word)units << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT) > len || prefix_len > (embed_u8)ND6_PREFIX_BITS)
    {
        return EMBED_FALSE;
    }
    if (prefix_len > (embed_u8)IDEMIP_ICMP6_ND_OPT_ROUTE_HALF_BITS &&
        units != (embed_u8)IDEMIP_ICMP6_ND_OPT_ROUTE_LEN_MAX)
    {
        return EMBED_FALSE;
    }
    return (embed_bool)(prefix_len == 0u || units >= 2u);
}

// RFC 4191 sec 2.3: "The bits in the prefix after the prefix length (if any) are reserved and MUST be
// initialized to zero by the sender and ignored by the receiver", so the copy holds them at zero and
// two copies of one route compare equal. nd6_route_option_ok has proved the option holds the octets.
static void nd6_route_prefix(embed_u8 *prefix, const embed_u8 *option, embed_u8 prefix_len)
{
    mmgr_buf_zero(prefix, IDEMIP_IP6_ADDR_LEN);
    const embed_word whole = (embed_word)(prefix_len >> 3);
    const embed_u8 bits = (embed_u8)(prefix_len & 7u);
    // Explicit cast narrows a count of 32 octets at most.
    const embed_word take = (embed_word)(whole + ((bits != 0u) ? 1u : 0u));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix, .at = option + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX,
               .size = take);
    if (bits != 0u)
    {
        // Explicit cast narrows the shifted mask to the octet it applies to.
        prefix[whole] = (embed_u8)(prefix[whole] & (embed_u8)(0xFFu << (8u - bits)));
    }
}

// Removes a Routing Table entry, and with it the next hops of the destinations under it.
static void nd6_drop_route(embed_u8 *work, embed_u8 k)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    Nd6Route *rt = ND6_ROUTE_AT(work, k);
    nd6_drop_destinations_under(work, rt->prefix, rt->prefix_len);
    mmgr_buf_zero(rt, EMBED_SIZEOF(*rt));
    // Not measured on the empty arm: the count rises with the route that this call gives back, so it
    // cannot be at zero while one is in hand. It is written because the count is what the
    // entries read to report a table as full, and a count that wrapped would report every one of
    // them full.
    if (ctx->routes != 0u) // GCOVR_EXCL_BR_LINE
    {
        ctx->routes--;
    }
}

// RFC 4191 sec 3.1: "The Router Preference and Lifetime values in a ::/0 Route Information Option
// override the preference and lifetime values in the Router Advertisement header", and "If the
// received route's lifetime is zero, the route is removed from the Routing Table if present." A ::/0
// route is the router's Default Router List entry.
static void nd6_default_route(embed_u8 *work, const embed_u8 *addr, embed_u32 lifetime_s, embed_u8 rank)
{
    Nd6Io *io = ND6_IO(work);
    embed_u8 ri = nd6_router_lookup(work, addr);
    if (lifetime_s == 0u)
    {
        if (ri != IDEMIP_ND6_NONE)
        {
            nd6_drop_router(work, ri);
        }
        io->status = IDEMIP_OK;
        return;
    }
    const embed_bool fresh = (embed_bool)(ri == IDEMIP_ND6_NONE);
    if (fresh)
    {
        ri = nd6_router_take(work, addr);
        if (ri == IDEMIP_ND6_NONE)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
    }
    nd6_router_refresh(work, ri, fresh, rank, lifetime_s);
    io->router = ri;
    io->status = IDEMIP_OK;
}

// What the host knows of a router's reachability, in order. RFC 4861 sec 6.3.6 rule 1 prefers a router
// "in any state other than INCOMPLETE" over one "for which no Neighbor Cache entry exists", and a
// REACHABLE one over the rest. RFC 4191 sec 3.2: "If the host has no information about the router's
// reachability, then the host assumes the router is reachable." So a router with no entry counts as
// reachable, below every one with an entry, and only an INCOMPLETE one does not.
#define ND6_LEVEL_SUSPECT 0u
#define ND6_LEVEL_UNKNOWN 1u
#define ND6_LEVEL_PROBABLE 2u
#define ND6_LEVEL_REACHABLE 3u
#define ND6_LEVEL_MASK 3u

static embed_u8 nd6_router_level(embed_u8 *work, const embed_u8 *addr)
{
    const embed_u8 ni = nd6_neighbor_lookup(work, addr);
    if (ni == IDEMIP_ND6_NONE)
    {
        return (embed_u8)ND6_LEVEL_UNKNOWN;
    }
    const IdemIpNd6State state = ND6_NEIGHBOR_AT(work, ni)->state;
    if (nd6_suspect(state))
    {
        return (embed_u8)ND6_LEVEL_SUSPECT;
    }
    return (state == IDEMIP_ND6_REACHABLE) ? (embed_u8)ND6_LEVEL_REACHABLE : (embed_u8)ND6_LEVEL_PROBABLE;
}

// The order of RFC 4191 sec 3.2: "the route with the longest prefix that matches the destination,
// using route preference values as a tie-breaker", then the level of what the host knows. RFC 8028
// sec 3.2 goes above all three: "Routers that have advertised the prefix in their Router
// Advertisement message SHOULD be preferred over routers that do not advertise the prefix,
// regardless of Default Router Preference". Its sec 3.1 puts that above a route of any length: when
// the routers of the prefix have no route to the destination and another router has, "it is
// irrelevant".
#define ND6_KEY_ADVERTISED_SHIFT 16u
// RFC 8504 sec 14.4: "Forwarding nodes MUST conform to BCP 198 [RFC7608]; thus, IPv6 implementations of nodes that may
// forward packets MUST conform to the rules specified in Section 5.1 of [RFC4632]."
static embed_u32 nd6_route_key(embed_bool advertised, embed_u8 prefix_len, embed_u8 rank, embed_u8 level)
{
    return ((embed_u32)advertised << ND6_KEY_ADVERTISED_SHIFT) | ((embed_u32)prefix_len << 8) | ((embed_u32)rank << 2) |
           (embed_u32)level;
}

// RFC 4191 sec 3.5: a skipped router takes a probe at most "one per minute per router". A router can be in the Default
// Router List and in more than one route, and the minute of each of these rows counts. This only looks, because a
// choice can be one that no packet follows. idemip_nd6_router_probed starts the minute.
static embed_bool nd6_probe_due(embed_u8 *work, const embed_u8 *addr)
{
    const embed_u32 now_ms = ND6_CTX(work)->now_ms;
    embed_bool due = EMBED_TRUE;
    for (embed_u8 i = 0u; i < ND6_ROUTERS; i++)
    {
        const Nd6Router *const r = ND6_ROUTER_AT(work, i);
        if (r->used && r->probed && !nd6_due(now_ms, r->probe_ms) && nd6_addr_eq(r->addr, addr))
        {
            due = EMBED_FALSE;
        }
    }
    for (embed_u8 i = 0u; i < ND6_ROUTES; i++)
    {
        const Nd6Route *const rt = ND6_ROUTE_AT(work, i);
        if (rt->used && rt->probed && !nd6_due(now_ms, rt->probe_ms) && nd6_addr_eq(rt->router, addr))
        {
            due = EMBED_FALSE;
        }
    }
    return due;
}

// RFC 4861 sec 7.3.3: "Neighbor Unreachability Detection signals the need for next-hop determination
// by deleting a Neighbor Cache entry", so the Destination Cache entries through it go. A router stays
// on the Default Router List: sec 6.3.5 removes one when its lifetime runs out and sec 7.2.5 when
// IsRouter goes FALSE, and sec 6.3.6 ranks one "for which no Neighbor Cache entry exists".
static void nd6_free_neighbor(embed_u8 *work, embed_u8 ni)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, ni);
    nd6_drop_destinations_via(work, ni);
    mmgr_buf_zero(n, EMBED_SIZEOF(*n));
    n->pending_head = IDEMIP_ND6_NONE;
    // Not measured on the empty arm: the count rises with the neighbor that is being given back
    // here, so it cannot be at zero while one is in hand. It is written because the count is what
    // the entries read to report a table as full, and a count that wrapped would report every one
    // of them full.
    if (ctx->neighbors != 0u) // GCOVR_EXCL_BR_LINE
    {
        ctx->neighbors--;
    }
}

// --- the entries -----------------------------------------------------------

// Zeroes the context and the tables, then marks the borrow this module's. The operand block is
// the caller's and is left alone.
void idemip_nd6_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    Nd6Io *io = ND6_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_ND6_OFF_CTX, .val = 0, .bytes = ND6_STATE_BYTES);
    ND6_CTX(work)->ready = ND6_READY;
    io->status = IDEMIP_OK;
}

void idemip_nd6_neighbor_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->neighbor = IDEMIP_ND6_NONE;
    io->lladdr = EMBED_NULL;
    if (ctx->ready != ND6_READY || io->neighbor_args.addr == EMBED_NULL)
    {
        return;
    }
    // RFC 4861 sec 5.1, whose Neighbor Cache entries are "keyed on the neighbor's on-link unicast IP
    // address". A miss is ERR: the caller creates the entry rather than repeating the lookup.
    ctx->now_ms = io->tick_args.now_ms;
    embed_u8 i = nd6_neighbor_lookup(work, io->neighbor_args.addr);
    if (i == IDEMIP_ND6_NONE)
    {
        return;
    }
    nd6_report_neighbor(work, i);
    io->status = IDEMIP_OK;
}

// One Neighbor Cache entry by its place. It changes neither the state nor a timer of the entry.
void idemip_nd6_neighbor_get(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *const io = ND6_IO(work);
    const embed_u8 index = io->neighbor_args.index;
    io->status = IDEMIP_ERR;
    io->neighbor = IDEMIP_ND6_NONE;
    io->lladdr = EMBED_NULL;
    if (ND6_CTX(work)->ready != ND6_READY || index >= ND6_NEIGHBORS || !ND6_NEIGHBOR_AT(work, index)->used)
    {
        return;
    }
    nd6_report_neighbor(work, index);
    io->status = IDEMIP_OK;
}

// RFC 4861 sec 7.2.3, sec 7.2.5, sec 6.3.4 and sec 8.3 all reach the Neighbor Cache the same way: a
// missing entry is created in the state the caller names, and an entry that is there is revised by
// sec 7.2.5's two rules. A full cache is BUSY, since sec 7.3.3 deletes an entry whose solicitations
// go unanswered.
//
// RFC 4861 sec 7.2.5: "If the link layer has addresses and no Target Link-Layer Address option is included, the
// receiving node SHOULD silently discard the received advertisement."
// RFC 4861 sec 7.2.5: "the received advertisement MUST update the Neighbor Cache entry as follows:"
// RFC 4861 sec 7.2.5: "The link-layer address in the Target Link-Layer Address option MUST be inserted in the cache (if
// one is supplied and differs from the already recorded address)."
// RFC 4861 sec 7.2.5: "If the Solicited flag is set, the state of the entry MUST be set to REACHABLE."
// RFC 4861 sec 7.2.5: "the state MUST be set to STALE."
// RFC 4861 sec 7.2.5: "The IsRouter flag in the cache entry MUST be set based on the Router flag in the received
// advertisement."
// RFC 4861 sec 7.3.1: "Receipt of other Neighbor Discovery messages, such as Router Advertisements and Neighbor
// Advertisement with the Solicited flag set to zero, MUST NOT be treated as a reachability confirmation."
// RFC 4861 sec 7.3.3: "the state SHOULD also be set to STALE to provide prompt verification that the path to the new
// link-layer address is working."
// RFC 4861 sec 7.3.3: "a node MUST compare the Router flag field in all received Neighbor Advertisement messages with
// the IsRouter flag recorded in the Neighbor Cache entry."
static void nd6_set_neighbor(embed_u8 *work)
{
    Nd6Io *io = ND6_IO(work);
    const Nd6Ctx *ctx = ND6_CTX(work);
    const Nd6NeighborArgs *a = &io->neighbor_args;
    embed_u8 i = nd6_neighbor_lookup(work, a->addr);

    if (i == IDEMIP_ND6_NONE)
    {
        i = nd6_create_neighbor(work, a->addr, a->lladdr, a->state, a->is_router);
        if (i == IDEMIP_ND6_NONE)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        nd6_report_neighbor(work, i);
        io->status = IDEMIP_OK;
        return;
    }

    Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
    embed_bool differs =
        (a->lladdr != EMBED_NULL && !idemip_bytes_eq(n->lladdr, a->lladdr, IDEMIP_MAC_LEN)) ? EMBED_TRUE : EMBED_FALSE;
    embed_bool was_router = n->is_router;
    const embed_bool was_suspect = nd6_suspect(n->state);

    if (n->state == IDEMIP_ND6_INCOMPLETE)
    {
        // sec 7.2.5 on an INCOMPLETE entry: with no link-layer address supplied the advertisement is
        // discarded, and otherwise the address is recorded, a set Solicited flag makes the entry
        // REACHABLE and a clear one STALE. "the Override flag is ignored if the entry is in the
        // INCOMPLETE state".
        if (a->lladdr != EMBED_NULL)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = n->lladdr, .at = a->lladdr, .size = IDEMIP_MAC_LEN);
            n->state = a->solicited ? IDEMIP_ND6_REACHABLE : IDEMIP_ND6_STALE;
            n->probes = 0u;
            n->is_router = a->is_router;
            nd6_arm(ctx, n);
        }
    }
    else if (differs && !a->override)
    {
        // sec 7.2.5 rule I: "If the state of the entry is REACHABLE, set it to STALE, but do not
        // update the entry in any other way", and any other state ignores the advertisement, which
        // "MUST NOT update the cache".
        if (n->state == IDEMIP_ND6_REACHABLE)
        {
            n->state = IDEMIP_ND6_STALE;
            n->probes = 0u;
            nd6_arm(ctx, n);
        }
    }
    else
    {
        // sec 7.2.5 rule II: the supplied address is inserted when it differs, a set Solicited flag
        // makes the entry REACHABLE, a clear one with a changed address makes it STALE, and otherwise
        // the state stands. sec 7.2.3 and sec 6.3.4 reach the same result for a changed address.
        if (differs)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = n->lladdr, .at = a->lladdr, .size = IDEMIP_MAC_LEN);
        }
        if (a->solicited)
        {
            n->state = IDEMIP_ND6_REACHABLE;
            n->probes = 0u;
            nd6_arm(ctx, n);
        }
        else if (differs)
        {
            n->state = IDEMIP_ND6_STALE;
            n->probes = 0u;
            nd6_arm(ctx, n);
        }
        n->is_router = a->is_router;
    }

    if (was_router && !n->is_router)
    {
        nd6_drop_router_of(work, i);
    }
    if (was_suspect && !nd6_suspect(n->state))
    {
        nd6_look_again(work);
    }
    nd6_report_neighbor(work, i);
    io->status = IDEMIP_OK;
}

void idemip_nd6_neighbor_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->neighbor = IDEMIP_ND6_NONE;
    if (ctx->ready != ND6_READY || io->neighbor_args.addr == EMBED_NULL || io->neighbor_args.state > IDEMIP_ND6_PROBE)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    nd6_set_neighbor(work);
}

void idemip_nd6_neighbor_confirm(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != ND6_READY || io->neighbor_args.index >= IDEMIP_ND6_NUM_NEIGHBORS)
    {
        return;
    }
    // RFC 4861 sec 7.3.3: "When a reachability confirmation is received (either through upper-layer
    // advice or a solicited Neighbor Advertisement), an entry's state changes to REACHABLE. The one
    // exception is that upper-layer advice has no effect on entries in the INCOMPLETE state".
    Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, io->neighbor_args.index);
    if (!n->used)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    if (n->state != IDEMIP_ND6_INCOMPLETE)
    {
        const embed_bool back = nd6_suspect(n->state);
        n->state = IDEMIP_ND6_REACHABLE;
        n->probes = 0u;
        nd6_arm(ctx, n);
        if (back)
        {
            nd6_look_again(work);
        }
    }
    nd6_report_neighbor(work, io->neighbor_args.index);
    io->status = IDEMIP_OK;
}

void idemip_nd6_neighbor_used(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != ND6_READY || io->neighbor_args.index >= IDEMIP_ND6_NUM_NEIGHBORS)
    {
        return;
    }
    // RFC 4861 sec 7.3.3: "The first time a node sends a packet to a neighbor whose entry is STALE,
    // the sender changes the state to DELAY and sets a timer to expire in DELAY_FIRST_PROBE_TIME
    // seconds." RFC 7048 sec 3 lets the next multicast solicitation of an UNREACHABLE entry go "on the
    // condition of continued use of the NCE to send IPv6 packets". Every other state sends nothing and
    // is left as it stands.
    Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, io->neighbor_args.index);
    if (!n->used)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    if (n->state == IDEMIP_ND6_STALE)
    {
        n->state = IDEMIP_ND6_DELAY;
        n->probes = 0u;
        nd6_arm(ctx, n);
    }
    else if (n->state == IDEMIP_ND6_UNREACHABLE)
    {
        n->sent = EMBED_TRUE;
    }
    nd6_report_neighbor(work, io->neighbor_args.index);
    io->status = IDEMIP_OK;
}

// RFC 4861 sec 7.2.2: "The sender MUST return ICMP destination unreachable indications with code 3 (Address
// Unreachable) for each packet queued awaiting address resolution." Each call gives one of those packets back.
void idemip_nd6_neighbor_remove(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->pending = IDEMIP_ND6_NONE;
    io->desc = 0u;
    io->len = 0u;
    if (ctx->ready != ND6_READY || io->neighbor_args.index >= IDEMIP_ND6_NUM_NEIGHBORS)
    {
        return;
    }
    // RFC 4861 sec 7.3.3 deletes an entry when address resolution fails or when the solicitations go
    // unanswered, and sec 7.2.2 answers each frame queued on it with ICMP Destination Unreachable
    // code 3. One queued frame comes back per call and reports BUSY, so its descriptor is unpinned
    // before the entry goes; the call that finds the queue empty frees the entry and reports OK.
    embed_u8 ni = io->neighbor_args.index;
    const Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, ni);
    if (!n->used)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    io->neighbor = ni;
    if (n->pending_head < ND6_PENDINGS)
    {
        nd6_release_pending(work, n->pending_head);
        io->status = IDEMIP_BUSY;
        return;
    }
    nd6_free_neighbor(work, ni);
    io->status = IDEMIP_OK;
}

void idemip_nd6_dest_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->destination = IDEMIP_ND6_NONE;
    io->next_hop = EMBED_NULL;
    io->pmtu = 0u;
    io->look = EMBED_FALSE;
    if (ctx->ready != ND6_READY || io->dest_args.dst == EMBED_NULL)
    {
        return;
    }
    // RFC 4861 sec 5.2 next-hop determination: "When the sending node has a packet to send, it first
    // examines the Destination Cache." A miss is ERR, and the caller then runs the Prefix List and
    // the Default Router List and installs the result.
    ctx->now_ms = io->tick_args.now_ms;
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *const d = ND6_DESTINATION_AT(work, i);
        if (nd6_dest_is(d, io->dest_args.dst, io->dest_args.src))
        {
            d->used_ms = ctx->now_ms;
            io->destination = i;
            io->next_hop = d->next_hop;
            io->pmtu = d->pmtu;
            io->neighbor = d->neighbor;
            io->look = (embed_bool)(d->look_ms != 0u && nd6_due(ctx->now_ms, d->look_ms));
            io->status = IDEMIP_OK;
            return;
        }
    }
}

// The place for a new destination. No timer ends an entry of this cache, so with none free the one that no packet asked
// for in the longest time goes. RFC 4861 sec 5.3 has "any Least Recently Used (LRU)-based policy" for it, and next-hop
// determination makes the entry again.
static embed_u8 nd6_destination_slot(embed_u8 *work)
{
    Nd6Ctx *const ctx = ND6_CTX(work);
    embed_u8 oldest = 0u;
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        const Nd6Destination *const d = ND6_DESTINATION_AT(work, i);
        if (!d->used)
        {
            return i;
        }
        if (ctx->now_ms - d->used_ms > ctx->now_ms - ND6_DESTINATION_AT(work, oldest)->used_ms)
        {
            oldest = i;
        }
    }
    ctx->destinations--;
    return oldest;
}

// A new entry for the pair, with no next hop yet.
static embed_u8 nd6_destination_add(embed_u8 *work, const embed_u8 *dst, const embed_u8 *src)
{
    Nd6Ctx *const ctx = ND6_CTX(work);
    const embed_u8 index = nd6_destination_slot(work);
    Nd6Destination *const d = ND6_DESTINATION_AT(work, index);
    mmgr_buf_zero(d, EMBED_SIZEOF(*d));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = d->dst, .at = dst, .size = IDEMIP_IP6_ADDR_LEN);
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    if (src != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = d->src, .at = src, .size = IDEMIP_IP6_ADDR_LEN);
    }
#else
    (void)src;
#endif
    d->neighbor = IDEMIP_ND6_NONE;
    d->used = EMBED_TRUE;
    d->used_ms = ctx->now_ms;
    ctx->destinations++;
    return index;
}

// RFC 8201 sec 5.2: "a node must associate a PMTU value with some local representation of a path."
// RFC 8028 sec 3.5: "the host SHOULD include the prefix in such history, whatever the setting of the L and A flags in
// the PIO."
void idemip_nd6_dest_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->destination = IDEMIP_ND6_NONE;
    if (ctx->ready != ND6_READY || io->dest_args.dst == EMBED_NULL)
    {
        return;
    }
    // RFC 4861 sec 5.1 keeps the Destination Cache "updated with information learned from Redirect
    // messages" (sec 8.3), and stores with it "the Path MTU (PMTU)" that RFC 8201 sec 5.2 records.
    // A full cache gives up its oldest entry (sec 5.3).
    ctx->now_ms = io->tick_args.now_ms;
    const Nd6DestArgs *a = &io->dest_args;
    embed_u8 i = IDEMIP_ND6_NONE;
    for (embed_u8 k = 0u; k < ND6_DESTINATIONS; k++)
    {
        if (nd6_dest_is(ND6_DESTINATION_AT(work, k), a->dst, a->src))
        {
            i = k;
            break;
        }
    }
    if (i == IDEMIP_ND6_NONE)
    {
        if (a->next_hop == EMBED_NULL)
        {
            return; // sec 5.1 maps a destination onto a next hop, so a new entry needs one
        }
        i = nd6_destination_add(work, a->dst, a->src);
    }
    Nd6Destination *d = ND6_DESTINATION_AT(work, i);
    if (a->next_hop != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = d->next_hop, .at = a->next_hop, .size = IDEMIP_IP6_ADDR_LEN);
    }
    if (a->chosen)
    {
        // The lowest bit keeps the time from zero.
        d->look_ms = a->passed_over ? ((ctx->now_ms + (embed_u32)IDEMIP_ND6_ROUTER_PROBE_MS) | 1u) : 0u;
    }
    if (a->pmtu != 0u)
    {
        d->pmtu = a->pmtu;
        d->pmtu_ms = ctx->now_ms;
    }
    if (a->neighbor < ND6_NEIGHBORS)
    {
        d->neighbor = a->neighbor;
    }
    d->used_ms = ctx->now_ms;
    io->destination = i;
    io->next_hop = d->next_hop;
    io->pmtu = d->pmtu;
    io->neighbor = d->neighbor;
    io->status = IDEMIP_OK;
}

// RFC 4861 sec 8.1: "A host MUST silently discard any received Redirect message that does not satisfy
// all of the following validity checks". Dispatch holds the checks on the Hop Limit, the checksum,
// the Code, the length and the option lengths. This entry holds the four that need the caches.
//
// The first-hop router of a destination is the next hop that its Destination Cache entry holds. A
// destination that lost its entry has the router that next-hop determination gives (sec 5.2), and
// sec 8.3 makes a new entry for it.
//
// On OK the entry sends the destination to the Target, as sec 8.3 says. Target and Destination the
// same make the Target on-link, and a different Target is a router. The caller applies a Target
// Link-Layer Address option with neighbor_set, at the IsRouter value reported here.
//
// RFC 8028 sec 3.4: "Hosts SHOULD apply off-link redirects only for the specific pair of source and
// destination addresses concerned". An off-link Redirect changes the entry of that pair alone, and
// one that does not name the source names no pair. An on-link Redirect changes every entry of the
// destination whose first hop sent it.
static embed_u8 nd6_redirect_entry(embed_u8 *work, const embed_u8 *dst);

// RFC 4861 sec 8.1: "A host MUST NOT consider a redirect invalid just because the Target Address of the redirect is not
// covered under one of the link's prefixes."
//
// RFC 4861 sec 8.3: "A host receiving a valid redirect SHOULD update its Destination Cache accordingly so that
// subsequent traffic goes to the specified target."
// RFC 4861 sec 8.3: "If the Target and Destination Addresses are the same, the host MUST treat the Target as on-link."
// RFC 8028 sec 3.4: "Hosts SHOULD apply off-link redirects only for the specific pair of source and destination
// addresses concerned"
void idemip_nd6_redirect(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->destination = IDEMIP_ND6_NONE;
    io->next_hop = EMBED_NULL;
    io->is_router = EMBED_FALSE;
    io->on_link = EMBED_FALSE;
    const Nd6RedirectArgs *a = &io->redirect_args;
    if (ctx->ready != ND6_READY || a->src == EMBED_NULL || a->msg == EMBED_NULL ||
        a->len < (embed_word)IDEMIP_ICMP6_RD_HDR_LEN)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    const embed_u8 *target = a->msg + IDEMIP_ICMP6_OFF_RD_TARGET;
    const embed_u8 *dst = a->msg + IDEMIP_ICMP6_OFF_RD_DEST;
    const embed_bool to_dst = nd6_addr_eq(target, dst);
    // "IP Source Address is a link-local address", "The ICMP Destination Address field in the
    // redirect message does not contain a multicast address", and "The ICMP Target Address is either
    // a link-local address (when redirected to a router) or the same as the ICMP Destination Address
    // (when redirected to the on-link destination)".
    if (!nd6_is_link_local(a->src) || nd6_is_multicast(dst) || (!nd6_is_link_local(target) && !to_dst))
    {
        return;
    }
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    if (!to_dst && a->redirected_src == EMBED_NULL)
    {
        return;
    }
#endif
    // "The IP source address of the Redirect is the same as the current first-hop router for the
    // specified ICMP Destination Address."
    const embed_u8 made = nd6_redirect_entry(work, dst);
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *d = ND6_DESTINATION_AT(work, i);
        if (i != made && (!d->used || !nd6_addr_eq(d->dst, dst) || !nd6_addr_eq(d->next_hop, a->src)))
        {
            continue;
        }
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
        if (!to_dst && !nd6_addr_eq(d->src, a->redirected_src))
        {
            continue;
        }
#endif
        EMBED_CALL(proxim.read, ProximusCfg, .dst = d->next_hop, .at = target, .size = IDEMIP_IP6_ADDR_LEN);
        d->neighbor = IDEMIP_ND6_NONE; // the next hop changed, so the old neighbor is not this one
        d->look_ms = 0u;               // the router chose this one, and not the host
        if (io->destination == IDEMIP_ND6_NONE)
        {
            io->destination = i;
            io->next_hop = d->next_hop;
            io->pmtu = d->pmtu;
            io->neighbor = d->neighbor;
        }
    }
    if (io->destination == IDEMIP_ND6_NONE)
    {
        return;
    }
    io->on_link = to_dst;
    io->is_router = (embed_bool)!to_dst;
    io->status = IDEMIP_OK;
}

// RFC 4861 sec 4.6.2: "if the L flag is not set a host MUST NOT conclude that an address derived from the prefix is
// off-link."
//
// RFC 4861 sec 4.6.2: "A router SHOULD NOT send a prefix option for the link-local prefix and a host SHOULD ignore such
// a prefix option."
// RFC 4861 sec 5.1: "Received Router Advertisements SHOULD NOT modify the invalidation timer for the link-local
// prefix."
// RFC 4861 sec 6.3.4: "a Prefix Information option with the on-link flag set to zero conveys no information concerning
// on-link determination and MUST NOT be interpreted to mean that addresses covered by the prefix are off-link."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST follow the recommendations in Section 4 of [RFC5942], and in particular
// the handling of the L flag in the Router Advertisement Prefix Information option."
void idemip_nd6_prefix_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->prefix = IDEMIP_ND6_NONE;
    io->changed = EMBED_FALSE;
    if (ctx->ready != ND6_READY || io->prefix_args.prefix == EMBED_NULL || io->prefix_args.prefix_len > 128u)
    {
        return;
    }
    // RFC 4861 sec 6.3.4, for each Prefix Information option with the on-link flag set: the
    // link-local prefix is silently ignored; a prefix that is not listed and carries a non-zero Valid
    // Lifetime creates an entry whose invalidation timer starts at that lifetime; a prefix already
    // listed has its timer reset, and a zero lifetime times it out immediately; a zero lifetime on a
    // prefix that is not listed is silently ignored.
    ctx->now_ms = io->tick_args.now_ms;
    const Nd6PrefixArgs *a = &io->prefix_args;
    if (nd6_is_link_local(a->prefix))
    {
        io->status = IDEMIP_OK;
        return;
    }
    // sec 4.6.2: "if the L flag is not set a host MUST NOT conclude that an address derived from the
    // prefix is off-link. That is, it MUST NOT update a previous indication that the address is
    // on-link." sec 6.3.4 scopes the whole Prefix List procedure to options with the flag set and
    // gives the one way to cancel an indication: "advertise that prefix with the L-bit set and the
    // Lifetime set to zero". So an option with L clear carries no on-link information: it neither
    // stores an entry, nor clears one, nor takes a slot.
    if (!a->on_link)
    {
        io->status = IDEMIP_OK;
        return;
    }
    embed_u8 i = IDEMIP_ND6_NONE;
    for (embed_u8 k = 0u; k < ND6_PREFIXES; k++)
    {
        const Nd6Prefix *p = ND6_PREFIX_AT(work, k);
        if (p->used && p->prefix_len == a->prefix_len && nd6_prefix_eq(p->prefix, a->prefix, a->prefix_len))
        {
            i = k;
            break;
        }
    }
    if (i == IDEMIP_ND6_NONE)
    {
        if (a->lifetime_s == 0u)
        {
            io->status = IDEMIP_OK;
            return;
        }
        for (embed_u8 k = 0u; k < ND6_PREFIXES; k++)
        {
            if (!ND6_PREFIX_AT(work, k)->used)
            {
                i = k;
                break;
            }
        }
        if (i == IDEMIP_ND6_NONE)
        {
            io->status = IDEMIP_BUSY; // a slot frees when sec 6.3.5 times an entry out
            return;
        }
        Nd6Prefix *p = ND6_PREFIX_AT(work, i);
        mmgr_buf_zero(p, EMBED_SIZEOF(*p));
        EMBED_CALL(proxim.read, ProximusCfg, .dst = p->prefix, .at = a->prefix, .size = IDEMIP_IP6_ADDR_LEN);
        p->prefix_len = a->prefix_len;
        p->used = EMBED_TRUE;
        ctx->prefixes++;
        io->changed = EMBED_TRUE;
    }
    Nd6Prefix *p = ND6_PREFIX_AT(work, i);
    const embed_bool deprecated = (embed_bool)(a->lifetime_s == 0u || a->preferred_s == 0u);
    io->changed = (embed_bool)(io->changed || (deprecated && !p->deprecated));
    p->deprecated = deprecated;
    p->on_link = a->on_link;
    p->autonomous = a->autonomous;
    p->infinite = (a->lifetime_s == IDEMIP_ND6_LIFETIME_INFINITE) ? EMBED_TRUE : EMBED_FALSE;
    p->invalidate_ms = ctx->now_ms + nd6_lifetime_ms(a->lifetime_s);
    io->prefix = i;
    io->status = IDEMIP_OK;
}

// RFC 5942 sec 4: "A correctly implemented IPv6 host MUST adhere to the following rules: 1."
// RFC 5942 sec 4: "Implementations compliant with [RFC4861] MUST adhere to the following rules."
// RFC 5942 sec 4: "The host MUST NOT assume that all destinations are on-link."
// RFC 5942 sec 4: "The assignment of an IPv6 address -- whether through IPv6 stateless address autoconfiguration
// [RFC4862], DHCPv6 [RFC3315], or manual configuration -- MUST NOT implicitly cause a prefix derived from that address
// to be treated as on-link and added to the Prefix List."
static embed_bool nd6_on_link(embed_u8 *work, const embed_u8 *addr, embed_u8 *index)
{
    embed_u8 best_len = 0u;
    embed_bool matched = EMBED_FALSE;
    if (nd6_is_multicast(addr) || nd6_is_link_local(addr))
    {
        best_len = (embed_u8)ND6_LINK_LOCAL_LEN;
        matched = EMBED_TRUE;
    }
    for (embed_u8 i = 0u; i < ND6_PREFIXES; i++)
    {
        const Nd6Prefix *p = ND6_PREFIX_AT(work, i);
        // Not measured on the flag: sec 6.3.4's Prefix List procedure is scoped to options with the
        // L flag set, so idemip_nd6_prefix_set stores nothing for one without it and every entry on
        // the list is on-link. It is written because the flag is what the entry carries and the list
        // is what this answers from.
        if (!p->used || !p->on_link) // GCOVR_EXCL_BR_LINE
        {
            continue;
        }
        if (matched && p->prefix_len <= best_len)
        {
            continue;
        }
        if (nd6_prefix_eq(p->prefix, addr, p->prefix_len))
        {
            best_len = p->prefix_len;
            matched = EMBED_TRUE;
            *index = i;
        }
    }
    return matched;
}

void idemip_nd6_prefix_on_link(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->prefix = IDEMIP_ND6_NONE;
    io->on_link = EMBED_FALSE;
    if (ctx->ready != ND6_READY || io->prefix_args.prefix == EMBED_NULL)
    {
        return;
    }
    // RFC 4861 sec 5.2: "The sender performs a longest prefix match against the Prefix List to
    // determine whether the packet's destination is on- or off-link." RFC 5942 sec 3 leaves the
    // Prefix List as the only source of on-link information here, with the link-local prefix
    // "effectively considered a permanent entry", and sec 5.2 treats a multicast destination as
    // on-link. RFC 5942 sec 3 point 2: a destination with no such information is off-link, which is
    // an answer rather than a failure, so this reports OK either way.
    ctx->now_ms = io->tick_args.now_ms;
    io->on_link = nd6_on_link(work, io->prefix_args.prefix, &io->prefix);
    io->status = IDEMIP_OK;
}

// The sweep of the tick takes a router out when its lifetime ends, so each entry of the list is a default router.
void idemip_nd6_router_any(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *const io = ND6_IO(work);
    io->status = (ND6_CTX(work)->ready == ND6_READY) ? IDEMIP_BUSY : IDEMIP_ERR;
    for (embed_u8 i = 0u; i < ND6_ROUTERS && io->status == IDEMIP_BUSY; i++)
    {
        io->status = ND6_ROUTER_AT(work, i)->used ? IDEMIP_OK : IDEMIP_BUSY;
    }
}

// RFC 4861 sec 4.2: "A Lifetime of 0 indicates that the router is not a default router and SHOULD NOT appear on the
// default router list."
//
// RFC 7559 sec 2.1: "the hosts following this specification SHOULD stop retransmitting the RSs when Router Discovery is
// successful"
void idemip_nd6_router_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->router = IDEMIP_ND6_NONE;
    if (ctx->ready != ND6_READY || io->router_args.addr == EMBED_NULL)
    {
        return;
    }
    // sec 6.1.2's first validity check: "IP Source Address is a link-local address. Routers must use
    // their link-local address as the source for Router Advertisement and Redirect messages so that
    // hosts can uniquely identify routers." A message failing it is not the "valid advertisement"
    // sec 6.3.4 speaks of, so it names no router.
    if (!nd6_is_link_local(io->router_args.addr))
    {
        return;
    }
    // RFC 4861 sec 6.3.4, on the source address of a valid Router Advertisement: a router that is not
    // listed and advertises a non-zero Router Lifetime creates an entry whose invalidation timer
    // starts at that lifetime; a router already listed has its timer reset; a router already listed
    // that advertises a zero lifetime is timed out at once as sec 6.3.5 specifies. The list is keyed
    // on the address, which is what sec 6.3.4 says a host retains.
    //
    // The Neighbor Cache is a separate question. sec 6.3.4: "If the advertisement contains a Source
    // Link-Layer Address option, the link-layer address SHOULD be recorded in the Neighbor Cache
    // entry for the router (creating an entry if necessary) and the IsRouter flag in the Neighbor
    // Cache entry MUST be set to TRUE. If no Source Link-Layer Address is included, but a
    // corresponding Neighbor Cache entry exists, its IsRouter flag MUST be set to TRUE... If a
    // Neighbor Cache entry is created for the router, its reachability state MUST be set to STALE."
    // sec 7.2 closes the remaining case: an advertisement without that option "MUST NOT create or
    // update neighbor cache entries, except with respect to the IsRouter flag", and "If a Neighbor
    // Cache entry does not exist for the source of such a message, Address Resolution will be
    // required before unicast communications with that address can begin."
    ctx->now_ms = io->tick_args.now_ms;
    const Nd6RouterArgs *a = &io->router_args;
    embed_u8 ni = nd6_neighbor_lookup(work, a->addr);
    embed_u8 ri = nd6_router_lookup(work, a->addr);
    // sec 4.2: "The Router Lifetime applies only to the router's usefulness as a default router; it
    // does not apply to information contained in other message fields or options." A lifetime of zero
    // therefore takes the router out of the Default Router List and nothing else; the Source
    // Link-Layer Address recording and the IsRouter write below run for every valid advertisement.
    const embed_bool default_router = (embed_bool)(a->lifetime_s != 0u);
    // RFC 4861 sec 6.3.7: "Once the host sends a Router Solicitation, and receives a valid Router
    // Advertisement with a non-zero Router Lifetime, the host MUST desist from sending additional
    // solicitations on that interface". RFC 7559 sec 2.1: with a zero Router Lifetime, "the host MUST
    // continue retransmitting the RSs". Before the first solicitation, one still goes out.
    if (default_router && ctx->rtr.runs)
    {
        ctx->rtr.found = EMBED_TRUE;
        ctx->rtr.runs = (embed_bool)(ctx->rtr.sent == 0u);
    }
    if (!default_router && ri != IDEMIP_ND6_NONE)
    {
        nd6_drop_router(work, ri);
        ri = (embed_u8)IDEMIP_ND6_NONE;
    }
    if (a->lladdr != EMBED_NULL)
    {
        if (ni == IDEMIP_ND6_NONE)
        {
            ni = nd6_create_neighbor(work, a->addr, a->lladdr, IDEMIP_ND6_STALE, EMBED_TRUE);
            if (ni == IDEMIP_ND6_NONE)
            {
                io->status = IDEMIP_BUSY; // a slot frees as sec 7.3.3 deletes an unanswered entry
                return;
            }
        }
        else
        {
            Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, ni);
            if (!idemip_bytes_eq(n->lladdr, a->lladdr, IDEMIP_MAC_LEN))
            {
                // "If a cache entry already exists and is updated with a different link-layer
                // address, the reachability state MUST also be set to STALE."
                EMBED_CALL(proxim.read, ProximusCfg, .dst = n->lladdr, .at = a->lladdr, .size = IDEMIP_MAC_LEN);
                n->state = IDEMIP_ND6_STALE;
                nd6_arm(ctx, n);
            }
        }
    }
    // RFC 4191 sec 3.1: "a type C host first updates a ::/0 route based on the Router Lifetime and
    // Default Router Preference in the Router Advertisement message header". RFC 4191 sec 2.2: "If the Router
    // Lifetime is zero, the preference value MUST be set to (00) by the sender and MUST be ignored by the receiver."
    // The drop above does that.
    if (default_router)
    {
        const embed_bool fresh = (embed_bool)(ri == IDEMIP_ND6_NONE);
        if (fresh)
        {
            ri = nd6_router_take(work, a->addr);
            if (ri == IDEMIP_ND6_NONE)
            {
                io->status = IDEMIP_BUSY;
                return;
            }
        }
        nd6_router_refresh(work, ri, fresh, nd6_rank(a->prf), (embed_u32)a->lifetime_s);
    }
    // sec 6.3.4: "If no Source Link-Layer Address is included, but a corresponding Neighbor Cache
    // entry exists, its IsRouter flag MUST be set to TRUE." An advertisement is a router saying so,
    // whatever its Router Lifetime.
    if (ni < ND6_NEIGHBORS)
    {
        ND6_NEIGHBOR_AT(work, ni)->is_router = EMBED_TRUE;
        nd6_report_neighbor(work, ni);
    }
    io->router = ri;
    io->status = IDEMIP_OK;
}

// RFC 8504 sec 5.9: "IPv6 nodes MUST implement [RFC4191] and SHOULD implement the Type C host role defined in RFC
// 4191."
// RFC 4191 sec 2.3: "They MUST be initialized to zero by the sender and MUST be ignored by the receiver."
void idemip_nd6_route_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->route = IDEMIP_ND6_NONE;
    io->router = IDEMIP_ND6_NONE;
    const Nd6RouteArgs *a = &io->route_args;
    if (ctx->ready != ND6_READY || a->router == EMBED_NULL || a->option == EMBED_NULL)
    {
        return;
    }
    // RFC 4861 sec 6.1.2 makes a link-local source the first check of a valid Router Advertisement, and
    // RFC 4191 sec 3.1 takes the route from one.
    if (!nd6_is_link_local(a->router) || !nd6_route_option_ok(a->option, a->len))
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    // Explicit cast narrows the masked and shifted field to the two bits it holds.
    const embed_u8 prf = (embed_u8)((a->option[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_FLAGS] & IDEMIP_ICMP6_ND_ROUTE_PRF_MASK) >>
                                    IDEMIP_ICMP6_ND_ROUTE_PRF_SHIFT);
    // RFC 4191 sec 2.3: "If the Reserved (10) value is received, the Route Information Option MUST be
    // ignored."
    if (prf == (embed_u8)IDEMIP_ICMP6_PRF_RESERVED)
    {
        io->status = IDEMIP_OK;
        return;
    }
    const embed_u8 rank = nd6_rank(prf);
    const embed_u8 prefix_len = a->option[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN];
    // Explicit cast narrows the read to its width.
    const embed_u32 lifetime_s =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->option + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME,
                              .width = MMGR_ENDIAN_32);
    if (prefix_len == 0u)
    {
        nd6_default_route(work, a->router, lifetime_s, rank);
        return;
    }
    // sec 3.1: "A route is located in the Routing Table based on the prefix, prefix length, and next-hop
    // router. If the received route's lifetime is zero, the route is removed from the Routing Table if
    // present. If a route's lifetime is non-zero, the route is added to the Routing Table if not
    // present and the route's lifetime and preference is updated if the route is already present."
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    nd6_route_prefix(prefix, a->option, prefix_len);
    embed_u8 k = IDEMIP_ND6_NONE;
    for (embed_u8 i = 0u; i < ND6_ROUTES; i++)
    {
        const Nd6Route *rt = ND6_ROUTE_AT(work, i);
        if (rt->used && rt->prefix_len == prefix_len && nd6_addr_eq(rt->prefix, prefix) &&
            nd6_addr_eq(rt->router, a->router))
        {
            k = i;
            break;
        }
    }
    if (lifetime_s == 0u)
    {
        if (k != IDEMIP_ND6_NONE)
        {
            nd6_drop_route(work, k);
        }
        io->status = IDEMIP_OK;
        return;
    }
    embed_bool changed = EMBED_FALSE;
    if (k == IDEMIP_ND6_NONE)
    {
        for (embed_u8 i = 0u; i < ND6_ROUTES; i++)
        {
            if (!ND6_ROUTE_AT(work, i)->used)
            {
                k = i;
                break;
            }
        }
        if (k == IDEMIP_ND6_NONE)
        {
            io->status = IDEMIP_BUSY; // a slot frees when a route's lifetime runs out
            return;
        }
        Nd6Route *fresh = ND6_ROUTE_AT(work, k);
        mmgr_buf_zero(fresh, EMBED_SIZEOF(*fresh));
        EMBED_CALL(proxim.read, ProximusCfg, .dst = fresh->prefix, .at = prefix, .size = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = fresh->router, .at = a->router, .size = IDEMIP_IP6_ADDR_LEN);
        fresh->prefix_len = prefix_len;
        fresh->used = EMBED_TRUE;
        ctx->routes++;
        changed = EMBED_TRUE;
    }
    Nd6Route *rt = ND6_ROUTE_AT(work, k);
    changed = (embed_bool)(changed || rt->rank != rank);
    rt->rank = rank;
    rt->snac = a->snac;
    rt->infinite = (embed_bool)(lifetime_s == IDEMIP_ND6_LIFETIME_INFINITE);
    rt->invalidate_ms = ctx->now_ms + nd6_lifetime_ms(lifetime_s);
    // sec 3.3: a new route or a new preference can move a destination under the prefix to it.
    if (changed)
    {
        nd6_drop_destinations_under(work, rt->prefix, prefix_len);
    }
    io->route = k;
    io->status = IDEMIP_OK;
}

// One candidate of the RFC 4191 sec 3.2 search: a Default Router List entry or a Routing Table entry.
typedef struct
{
    embed_u32 key;
    embed_u32 weight;
    embed_u8 index;
    embed_bool route;
    embed_bool found;
} Nd6Pick;

#if IDEMIP_ENABLE_ND6_LOAD_SHARING
// RFC 4311 sec 2: a host that shares the load "SHOULD use a hash-based scheme that takes (at least) the
// destination IP address into account". Each router has a weight for a destination, and the highest weight
// takes it. So a router that goes moves only its own destinations, and the order of the lists has no effect.
// sec 3 prefers a hash that is hard to predict, and share_key is what makes it so.
#define ND6_SHARE_STEP 0x9E3779B1u  // odd, near 2^32 over the golden ratio
#define ND6_SHARE_FINAL 0x85EBCA6Bu // odd, for the last mix
// RFC 4311 sec 2: "a host that does attempt to distribute load among routers SHOULD use a hash-based scheme that takes
// (at least) the destination IP address into account"
static embed_u32 nd6_share_mix(embed_u32 hash, const embed_u8 *addr)
{
    embed_u32 mixed = hash;
    for (embed_word at = 0u; at < IDEMIP_IP6_ADDR_LEN; at += 4u)
    {
        // Explicit cast narrows the read to its width.
        mixed =
            (mixed ^ (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr + at, .width = MMGR_ENDIAN_32)) *
            ND6_SHARE_STEP;
        mixed ^= mixed >> 15;
    }
    return mixed;
}
#endif

// RFC 8504 sec 5.4: "additional recommendations on how to select from a set of available routers. [RFC4311] SHOULD
// be supported."
static embed_u32 nd6_share_weight(embed_u32 share_key, const embed_u8 *dst, const embed_u8 *router)
{
#if IDEMIP_ENABLE_ND6_LOAD_SHARING
    if (dst != EMBED_NULL)
    {
        const embed_u32 mixed = nd6_share_mix(nd6_share_mix(share_key, dst), router) * ND6_SHARE_FINAL;
        return mixed ^ (mixed >> 13);
    }
#else
    (void)share_key;
    (void)dst;
    (void)router;
#endif
    return 0u;
}

// The level that orders two routers for a destination. RFC 4861 sec 6.3.6 rule 1 has one class for "Routers that
// are reachable or probably reachable". Without that, the first router in use stays REACHABLE and takes each
// new destination, and the load never spreads.
static embed_u8 nd6_share_level(embed_u8 level, const embed_u8 *dst)
{
#if IDEMIP_ENABLE_ND6_LOAD_SHARING
    if (dst != EMBED_NULL && level == ND6_LEVEL_REACHABLE)
    {
        return ND6_LEVEL_PROBABLE;
    }
#else
    (void)dst;
#endif
    return level;
}

// Takes a candidate when its key is above the one held, or the same with a higher weight. The first of two that
// are equal in both stays, so the search keeps table order.
static void nd6_pick(Nd6Pick *pick, embed_u32 key, embed_u32 weight, embed_u8 index, embed_bool route)
{
    if (pick->found && (key < pick->key || (key == pick->key && weight <= pick->weight)))
    {
        return;
    }
    pick->key = key;
    pick->weight = weight;
    pick->index = index;
    pick->route = route;
    pick->found = EMBED_TRUE;
}

// RFC 4191 sec 3.2 over the Routing Table and the Default Router List. Every candidate goes to one of
// two picks: the routes to a reachable router, and the routes to one that is not. The best reachable
// one wins. The best unreachable one is the router that sec 3.5 probes, when it ranks above the
// winner. RFC 8028 sec 3.2 ranks a router that advertised the prefix of the source above the rest.
static void nd6_route_search(embed_u8 *work, const embed_u8 *dst, const embed_u8 *src, Nd6Pick *live, Nd6Pick *dead)
{
    const embed_u32 share_key = ND6_CTX(work)->share_key;
    for (embed_u8 i = 0u; i < ND6_ROUTERS; i++)
    {
        const Nd6Router *r = ND6_ROUTER_AT(work, i);
        if (!r->used)
        {
            continue;
        }
        const embed_u8 level = nd6_share_level(nd6_router_level(work, r->addr), dst);
        const embed_bool advertised = nd6_router_advertised(work, r->addr, src);
        nd6_pick((level != ND6_LEVEL_SUSPECT) ? live : dead, nd6_route_key(advertised, 0u, r->rank, level),
                 nd6_share_weight(share_key, dst, r->addr), i, EMBED_FALSE);
    }
    if (dst == EMBED_NULL)
    {
        return;
    }
    for (embed_u8 i = 0u; i < ND6_ROUTES; i++)
    {
        const Nd6Route *rt = ND6_ROUTE_AT(work, i);
        if (!rt->used || !nd6_prefix_eq(rt->prefix, dst, rt->prefix_len))
        {
            continue;
        }
        const embed_u8 level = nd6_share_level(nd6_router_level(work, rt->router), dst);
        const embed_bool advertised = nd6_router_advertised(work, rt->router, src);
        nd6_pick((level != ND6_LEVEL_SUSPECT) ? live : dead, nd6_route_key(advertised, rt->prefix_len, rt->rank, level),
                 nd6_share_weight(share_key, dst, rt->router), i, EMBED_TRUE);
    }
}

// RFC 4861 sec 8.3: "If no Destination Cache entry exists for the destination, an implementation SHOULD create such an
// entry." The sender must be the first hop that next-hop determination gives for the pair of the packet. A packet that
// went to a router left a Neighbor Cache entry for it, so a router of unknown reachability is not the first hop. The
// result is the new entry, or none where the pair has one or the check fails.
static embed_u8 nd6_redirect_entry(embed_u8 *work, const embed_u8 *dst)
{
    const Nd6RedirectArgs *const a = &ND6_IO(work)->redirect_args;
    embed_u8 prefix = IDEMIP_ND6_NONE;
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    if (a->redirected_src == EMBED_NULL)
    {
        return IDEMIP_ND6_NONE;
    }
#endif
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        if (nd6_dest_is(ND6_DESTINATION_AT(work, i), dst, a->redirected_src))
        {
            return IDEMIP_ND6_NONE;
        }
    }
    Nd6Pick live;
    mmgr_buf_zero(&live, EMBED_SIZEOF(live));
    Nd6Pick dead;
    mmgr_buf_zero(&dead, EMBED_SIZEOF(dead));
    nd6_route_search(work, dst, a->redirected_src, &live, &dead);
    if (!live.found || (live.key & ND6_LEVEL_MASK) == ND6_LEVEL_UNKNOWN || nd6_on_link(work, dst, &prefix))
    {
        return IDEMIP_ND6_NONE;
    }
    const embed_u8 *const hop =
        live.route ? ND6_ROUTE_AT(work, live.index)->router : ND6_ROUTER_AT(work, live.index)->addr;
    return nd6_addr_eq(hop, a->src) ? nd6_destination_add(work, dst, a->redirected_src) : (embed_u8)IDEMIP_ND6_NONE;
}

// RFC 4861 sec 6.3.6 rule 2: with no router known reachable, "routers SHOULD be selected in a
// round-robin fashion, so that subsequent requests for a default router do not return the same router
// until all other routers have been selected". When the best default router is one the host knows
// nothing of, the turn goes round the routers of its preference that the host knows nothing of. When
// no router is reachable, it goes round all of them. RFC 8028 sec 3.2 keeps the turn among the routers
// that advertised the prefix of the source when the best one did.
static embed_u8 nd6_router_round_robin(embed_u8 *work, embed_bool filtered, embed_u8 rank, const embed_u8 *src,
                                       embed_bool advertised)
{
    Nd6Ctx *ctx = ND6_CTX(work);
    const embed_u8 start = ctx->router_cursor;
    for (embed_u8 k = 0u; k < ND6_ROUTERS; k++)
    {
        embed_u8 i = (embed_u8)(start + k);
        while (i >= ND6_ROUTERS)
        {
            i = (embed_u8)(i - ND6_ROUTERS);
        }
        const Nd6Router *r = ND6_ROUTER_AT(work, i);
        if (!r->used || nd6_router_advertised(work, r->addr, src) != advertised)
        {
            continue;
        }
        if (!filtered || (r->rank == rank && nd6_router_level(work, r->addr) == ND6_LEVEL_UNKNOWN))
        {
            const embed_u8 next = (embed_u8)(i + 1u);
            ctx->router_cursor = (next >= ND6_ROUTERS) ? 0u : next;
            return i;
        }
    }
    return IDEMIP_ND6_NONE;
}

void idemip_nd6_router_probed(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *const io = ND6_IO(work);
    const embed_u8 *const addr = io->router_args.addr;
    io->status = IDEMIP_ERR;
    if (ND6_CTX(work)->ready != ND6_READY || addr == EMBED_NULL)
    {
        return;
    }
    const embed_u32 next_ms = io->tick_args.now_ms + (embed_u32)IDEMIP_ND6_ROUTER_PROBE_MS;
    for (embed_u8 i = 0u; i < ND6_ROUTERS; i++)
    {
        Nd6Router *const r = ND6_ROUTER_AT(work, i);
        if (r->used && nd6_addr_eq(r->addr, addr))
        {
            r->probed = EMBED_TRUE;
            r->probe_ms = next_ms;
            io->status = IDEMIP_OK;
        }
    }
    for (embed_u8 i = 0u; i < ND6_ROUTES; i++)
    {
        Nd6Route *const rt = ND6_ROUTE_AT(work, i);
        if (rt->used && nd6_addr_eq(rt->router, addr))
        {
            rt->probed = EMBED_TRUE;
            rt->probe_ms = next_ms;
            io->status = IDEMIP_OK;
        }
    }
}

void idemip_nd6_router_select(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->router = IDEMIP_ND6_NONE;
    io->route = IDEMIP_ND6_NONE;
    io->neighbor = IDEMIP_ND6_NONE;
    io->next_hop = EMBED_NULL;
    io->target = EMBED_NULL;
    io->probe = EMBED_FALSE;
    io->passed_over = EMBED_FALSE;
    if (ctx->ready != ND6_READY)
    {
        return;
    }
    // RFC 4191 sec 3.2: "it searches its routing table to find the route with the longest prefix that
    // matches the destination, using route preference values as a tie-breaker if multiple matching
    // routes have the same prefix length. If the best route points to a non-reachable router, this
    // router is remembered for the algorithm described in Section 3.5 below, and the next best route is
    // consulted." With no reachable router a more-specific route still wins, and the default routers
    // fall back to the RFC 4861 sec 6.3.6 round robin. With no route at all it is ERR: "a type C host
    // SHOULD discard the packet and report a Destination Unreachable/No Route To Destination error".
    ctx->now_ms = io->tick_args.now_ms;
    Nd6Pick live;
    mmgr_buf_zero(&live, EMBED_SIZEOF(live));
    Nd6Pick dead;
    mmgr_buf_zero(&dead, EMBED_SIZEOF(dead));
    const embed_u8 *src = io->router_args.src;
    ctx->share_key = io->router_args.share_key;
    nd6_route_search(work, io->router_args.dst, src, &live, &dead);
    Nd6Pick pick = live;
    if (!pick.found && dead.found && dead.route)
    {
        pick = dead;
    }
    if (pick.found && !pick.route && (pick.key & ND6_LEVEL_MASK) == ND6_LEVEL_UNKNOWN)
    {
        // Explicit casts narrow the key's rank field, two bits, to the octet the router holds, and its
        // top bit, ND6_KEY_ADVERTISED_SHIFT, to the flag it packs.
        pick.index = nd6_router_round_robin(work, EMBED_TRUE, (embed_u8)((pick.key >> 2) & ND6_LEVEL_MASK), src,
                                            (embed_bool)(pick.key >> ND6_KEY_ADVERTISED_SHIFT));
    }
    if (!pick.found)
    {
        // Here every listed router is unreachable, and dead holds the best of them when there is one.
        pick.index = nd6_router_round_robin(work, EMBED_FALSE, 0u, src,
                                            (embed_bool)(dead.found && (dead.key >> ND6_KEY_ADVERTISED_SHIFT) != 0u));
        pick.found = (embed_bool)(pick.index != IDEMIP_ND6_NONE);
        pick.route = EMBED_FALSE;
    }
    if (!pick.found)
    {
        return;
    }
    const embed_u8 *hop = EMBED_NULL;
    if (pick.route)
    {
        io->route = pick.index;
        hop = ND6_ROUTE_AT(work, pick.index)->router;
    }
    else
    {
        io->router = pick.index;
        hop = ND6_ROUTER_AT(work, pick.index)->addr;
    }
    // sec 3.5: "the host SHOULD probe each such router X's reachability by sending a single Neighbor
    // Solicitation to that router's address", for a router it "would have used ... if router X were
    // reachable". The level is not part of what it would have used.
    if (live.found && dead.found && dead.key > (live.key | ND6_LEVEL_MASK))
    {
        const embed_u8 *const skipped =
            dead.route ? ND6_ROUTE_AT(work, dead.index)->router : ND6_ROUTER_AT(work, dead.index)->addr;
        io->passed_over = EMBED_TRUE;
        io->probe = nd6_probe_due(work, skipped);
        io->target = io->probe ? skipped : EMBED_NULL;
    }
    const embed_u8 ni = nd6_neighbor_lookup(work, hop);
    if (ni != IDEMIP_ND6_NONE)
    {
        io->next_hop = ND6_NEIGHBOR_AT(work, ni)->addr;
        nd6_report_neighbor(work, ni);
    }
    else
    {
        // RFC 4861 sec 7.2: with no cache entry for it, "Address Resolution will be required before
        // unicast communications with that address can begin". The next hop is the router's address
        // either way, so the caller resolves it.
        io->next_hop = hop;
    }
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
// The seconds that a lifetime of the record still runs. RFC 4861 sec 4.6.2 has all one bits as infinity.
static embed_u32 nd6_seconds_left(embed_u32 now_ms, embed_u32 deadline_ms, embed_bool infinite)
{
    return infinite ? (embed_u32)IDEMIP_ND6_LIFETIME_INFINITE : (nd6_remaining(now_ms, deadline_ms) / 1000u);
}

static embed_u32 nd6_longer(embed_u32 one_s, embed_u32 other_s)
{
    return (one_s > other_s) ? one_s : other_s;
}

// RFC 4862 sec 5.5.3 (c) has a host ignore an option whose Preferred Lifetime is above its Valid Lifetime, so such an
// option says nothing of addresses.
static embed_bool nd6_option_autonomous(const Nd6PrefixArgs *a)
{
    return (embed_bool)(a->autonomous && a->preferred_s <= a->lifetime_s);
}

// RFC 8028 erratum 6035: two routers advertise one prefix, and one of them has its lifetimes at zero. The prefix keeps
// the lifetimes of the other. The option at hand speaks for its own router, and the record for the rest. A router that
// is known to be unreachable has no say, so one that is gone keeps no prefix alive.
static void nd6_view_prefix(embed_u8 *work)
{
    Nd6Io *const io = ND6_IO(work);
    const embed_u32 now_ms = ND6_CTX(work)->now_ms;
    const Nd6PrefixArgs *const a = &io->prefix_args;
    Nd6PrefixView view;
    mmgr_buf_zero(&view, EMBED_SIZEOF(view));
    view.on_link = a->on_link;
    view.on_link_s = a->on_link ? a->lifetime_s : 0u;
    view.autonomous = nd6_option_autonomous(a);
    view.valid_s = view.autonomous ? a->lifetime_s : 0u;
    view.preferred_s = view.autonomous ? a->preferred_s : 0u;
    for (embed_u8 k = 0u; k < ND6_ROUTER_PREFIXES; k++)
    {
        const Nd6RouterPrefix *const e = ND6_ROUTER_PREFIX_AT(work, k);
        if (!e->used || e->prefix_len != a->prefix_len || !nd6_prefix_eq(e->prefix, a->prefix, a->prefix_len) ||
            nd6_addr_eq(e->router, a->router))
        {
            continue;
        }
        const embed_u32 left_s = nd6_seconds_left(now_ms, e->invalidate_ms, e->infinite);
        if (left_s == 0u || nd6_router_level(work, e->router) == ND6_LEVEL_SUSPECT)
        {
            continue;
        }
        if (e->on_link)
        {
            view.on_link = EMBED_TRUE;
            view.on_link_s = nd6_longer(view.on_link_s, left_s);
        }
        if (e->autonomous)
        {
            view.autonomous = EMBED_TRUE;
            view.valid_s = nd6_longer(view.valid_s, left_s);
            view.preferred_s =
                nd6_longer(view.preferred_s, nd6_seconds_left(now_ms, e->deprecate_ms, e->preferred_infinite));
        }
    }
    io->view = view;
}
#endif

// RFC 8028 sec 3.1: "the host's characterization of each default router SHOULD include the prefixes it has announced"
void idemip_nd6_router_prefix_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    const Nd6PrefixArgs *a = &io->prefix_args;
    if (ctx->ready != ND6_READY || a->router == EMBED_NULL || a->prefix == EMBED_NULL ||
        a->prefix_len > (embed_u8)ND6_PREFIX_BITS)
    {
        return;
    }
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    // RFC 8028 sec 3.1: "the PIO is reinterpreted to also imply that the advertising router would be a
    // reasonable first hop for any packet using a source address in any advertised prefix, regardless
    // of Default Router Preference". RFC 4861 sec 6.3.4: "If the prefix is the link-local prefix,
    // silently ignore the Prefix Information option", and a link-local source needs no router.
    ctx->now_ms = io->tick_args.now_ms;
    nd6_view_prefix(work);
    if (nd6_is_link_local(a->prefix))
    {
        io->status = IDEMIP_OK;
        return;
    }
    embed_u8 i = IDEMIP_ND6_NONE;
    for (embed_u8 k = 0u; k < ND6_ROUTER_PREFIXES; k++)
    {
        const Nd6RouterPrefix *e = ND6_ROUTER_PREFIX_AT(work, k);
        if (e->used && e->prefix_len == a->prefix_len && nd6_addr_eq(e->router, a->router) &&
            nd6_prefix_eq(e->prefix, a->prefix, a->prefix_len))
        {
            i = k;
            break;
        }
    }
    // RFC 8028 gives the record no lifetime of its own, so it takes the Valid Lifetime of the option,
    // and a zero one removes it.
    if (i == IDEMIP_ND6_NONE)
    {
        if (a->lifetime_s == 0u)
        {
            io->status = IDEMIP_OK;
            return;
        }
        i = nd6_router_prefix_spare(work);
        if (i == IDEMIP_ND6_NONE)
        {
            io->status = IDEMIP_BUSY; // a slot frees when an entry times out or its router leaves the lists
            return;
        }
        Nd6RouterPrefix *e = ND6_ROUTER_PREFIX_AT(work, i);
        mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        EMBED_CALL(proxim.read, ProximusCfg, .dst = e->router, .at = a->router, .size = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = e->prefix, .at = a->prefix, .size = IDEMIP_IP6_ADDR_LEN);
        e->prefix_len = a->prefix_len;
        e->used = EMBED_TRUE;
        nd6_drop_destinations_from(work, a->prefix, a->prefix_len);
    }
    else if (a->lifetime_s == 0u)
    {
        nd6_drop_destinations_from(work, a->prefix, a->prefix_len);
        mmgr_buf_zero(ND6_ROUTER_PREFIX_AT(work, i), EMBED_SIZEOF(*ND6_ROUTER_PREFIX_AT(work, i)));
        io->status = IDEMIP_OK;
        return;
    }
    Nd6RouterPrefix *e = ND6_ROUTER_PREFIX_AT(work, i);
    e->infinite = (embed_bool)(a->lifetime_s == IDEMIP_ND6_LIFETIME_INFINITE);
    e->invalidate_ms = ctx->now_ms + nd6_lifetime_ms(a->lifetime_s);
    e->preferred_infinite = (embed_bool)(a->preferred_s == IDEMIP_ND6_LIFETIME_INFINITE);
    e->deprecate_ms = ctx->now_ms + nd6_lifetime_ms(a->preferred_s);
    e->on_link = a->on_link;
    e->autonomous = nd6_option_autonomous(a);
    e->snac = a->snac;
    io->status = IDEMIP_OK;
#endif
}

void idemip_nd6_router_prefix_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->advertised = EMBED_FALSE;
    const Nd6PrefixArgs *a = &io->prefix_args;
    if (ctx->ready != ND6_READY || a->router == EMBED_NULL || a->prefix == EMBED_NULL)
    {
        return;
    }
    // RFC 6724 sec 5 Rule 5.5: "If SA or SA's prefix is assigned by the selected next-hop that will be
    // used to send to D and SB or SB's prefix is assigned by a different next-hop, then prefer SA." RFC
    // 8028 sec 3.3: "A host following the recommendation in the previous section will store information
    // about which next hops advertised which prefixes".
    ctx->now_ms = io->tick_args.now_ms;
    io->advertised = nd6_router_advertised(work, a->router, a->prefix);
    io->status = IDEMIP_OK;
}

// RFC 10076 sec 3.3: "Entries MUST be removed from the known-local ULA list and the Policy Table when the announced
// RIOs or PIOs become invalid, or an interface address is removed, and there is no covering RIO or PIO." So one whose
// lifetime ended is not here, with no wait for the sweep that frees it.
void idemip_nd6_known_prefix(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *const io = ND6_IO(work);
    const embed_u32 now_ms = io->tick_args.now_ms;
    const embed_u8 index = io->known_index;
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->known, EMBED_SIZEOF(io->known));
    if (ND6_CTX(work)->ready != ND6_READY || index >= (embed_u8)IDEMIP_ND6_KNOWN_PREFIXES)
    {
        return;
    }
    io->status = IDEMIP_BUSY;
    if (index < ND6_ROUTES)
    {
        const Nd6Route *const rt = ND6_ROUTE_AT(work, index);
        if (rt->used && (rt->infinite || !nd6_due(now_ms, rt->invalidate_ms)))
        {
            io->known = (Nd6KnownPrefix){
                .prefix = rt->prefix, .prefix_len = rt->prefix_len, .route = EMBED_TRUE, .snac = rt->snac};
            io->status = IDEMIP_OK;
        }
        return;
    }
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    const Nd6RouterPrefix *const e = ND6_ROUTER_PREFIX_AT(work, index - ND6_ROUTES);
    if (e->used && (e->infinite || !nd6_due(now_ms, e->invalidate_ms)))
    {
        io->known = (Nd6KnownPrefix){.prefix = e->prefix, .prefix_len = e->prefix_len, .snac = e->snac};
        io->status = IDEMIP_OK;
    }
#endif
}

// RFC 4861 sec 7.2.2: "the number of queued packets per neighbor SHOULD be limited to some small value."
void idemip_nd6_pending_push(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->pending = IDEMIP_ND6_NONE;
    io->desc = 0u;
    io->len = 0u;
    if (ctx->ready != ND6_READY || io->pending_args.neighbor >= IDEMIP_ND6_NUM_NEIGHBORS || io->pending_args.len == 0u)
    {
        return;
    }
    // RFC 4861 sec 7.2.2: "the sender MUST, for each neighbor, retain a small queue of packets waiting
    // for address resolution to complete. The queue MUST hold at least one packet... When a queue
    // overflows, the new arrival SHOULD replace the oldest entry." The oldest is the head of this
    // neighbor's queue, and its descriptor comes back in desc so the caller unpins it. A full table
    // with nothing of this neighbor's in it is BUSY, since another neighbor's resolution completes or
    // times out.
    embed_u8 ni = io->pending_args.neighbor;
    const Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, ni);
    if (!n->used)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    embed_u8 pi = IDEMIP_ND6_NONE;
    for (embed_u8 k = 0u; k < ND6_PENDINGS; k++)
    {
        if (!ND6_PENDING_AT(work, k)->used)
        {
            pi = k;
            break;
        }
    }
    if (pi == IDEMIP_ND6_NONE)
    {
        if (n->pending_head >= ND6_PENDINGS)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        pi = n->pending_head;
        nd6_release_pending(work, pi);
    }
    Nd6Pending *p = ND6_PENDING_AT(work, pi);
    p->desc = io->pending_args.desc;
    p->len = io->pending_args.len;
    p->neighbor = ni;
    p->next = IDEMIP_ND6_NONE;
    p->used = EMBED_TRUE;
    // sec 7.2.2 retransmits every RetransTimer and gives up after MAX_MULTICAST_SOLICIT
    // solicitations, so a held frame outlives address resolution by no more than that.
    p->deadline_ms = ctx->now_ms + (nd6_retrans_ms(ctx) * (embed_u32)(IDEMIP_ND6_MAX_MULTICAST_SOLICIT + 1u));
    nd6_pending_link(work, ni, pi);
    ctx->pendings++;
    io->pending = pi;
    io->neighbor = ni;
    io->status = IDEMIP_OK;
}

void idemip_nd6_pending_pop(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->pending = IDEMIP_ND6_NONE;
    io->desc = 0u;
    io->len = 0u;
    if (ctx->ready != ND6_READY || io->pending_args.neighbor >= IDEMIP_ND6_NUM_NEIGHBORS)
    {
        return;
    }
    // RFC 4861 sec 7.2.2: "Once address resolution completes, the node transmits any queued packets."
    // The queue is in arrival order, so this takes the head. An empty queue is ERR, which is what
    // ends the caller's drain.
    embed_u8 ni = io->pending_args.neighbor;
    const Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, ni);
    if (!n->used || n->pending_head >= ND6_PENDINGS)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    nd6_release_pending(work, n->pending_head);
    io->status = IDEMIP_OK;
}

// The host variables of RFC 4861 sec 6.3.2, each at its default until an advertisement sets it.
static void nd6_report_params(embed_u8 *work)
{
    Nd6Io *const io = ND6_IO(work);
    const Nd6Ctx *const ctx = ND6_CTX(work);
    io->cur_hop_limit = nd6_cur_hop_limit(ctx);
    io->reachable_ms = nd6_reachable_ms(ctx);
    io->retrans_ms = nd6_retrans_ms(ctx);
    io->link_mtu = nd6_link_mtu(ctx);
    io->managed = ctx->managed;
    io->other = ctx->other;
}

// RFC 4861 sec 6.3.4: "a host MUST NOT interpret the unspecified value as meaning change back to the default value that
// was in use before the first Router Advertisement was received."
//
// RFC 4861 sec 6.3.4: "If the received Cur Hop Limit value is non-zero, the host SHOULD set its CurHopLimit variable to
// the received value."
// RFC 4861 sec 6.3.4: "If the received Reachable Time value is non-zero, the host SHOULD set its BaseReachableTime
// variable to the received value."
// RFC 4861 sec 6.3.4: "If the new value differs from the previous value, the host SHOULD re-compute a new random
// ReachableTime value."
//
// RFC 4862 sec 5.6: "if there is no security difference, the most recently obtained values SHOULD have precedence over
// information learned earlier."
void idemip_nd6_params_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != ND6_READY)
    {
        return;
    }
    // RFC 4861 sec 6.3.4: a non-zero Cur Hop Limit sets CurHopLimit, a non-zero Reachable Time sets
    // BaseReachableTime and re-computes ReachableTime when it differs from the previous value, and
    // RetransTimer "SHOULD be copied from the Retrans Timer field, if the received value is
    // non-zero". An unspecified field "should be ignored and the host should continue using whatever
    // value it is already using". The MTU option is copied "so long as the value is greater than or
    // equal to the minimum link MTU [IPv6] and does not exceed the maximum LinkMTU value specified in
    // the link-type-specific document", which RFC 2464 sec 2 puts at 1500 octets for Ethernet.
    ctx->now_ms = io->tick_args.now_ms;
    const Nd6ParamsArgs *a = &io->params_args;
    if (a->cur_hop_limit != 0u)
    {
        ctx->cur_hop_limit = a->cur_hop_limit;
    }
    if (a->reachable_time_ms != 0u && a->reachable_time_ms != ctx->base_reachable_ms)
    {
        ctx->base_reachable_ms = a->reachable_time_ms;
        ctx->reachable_ms = nd6_draw_reachable(a->reachable_time_ms, a->rand);
    }
    if (a->retrans_timer_ms != 0u)
    {
        ctx->retrans_ms = a->retrans_timer_ms;
    }
    if (a->link_mtu >= (embed_u32)IDEMIP_IPV6_MIN_MTU && a->link_mtu <= (embed_u32)IDEMIP_ETH_MAX_PAYLOAD)
    {
        ctx->link_mtu = a->link_mtu;
    }
    ctx->managed = a->managed;
    ctx->other = a->other;
    nd6_report_params(work);
    io->status = IDEMIP_OK;
}

void idemip_nd6_params_get(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ND6_IO(work)->status = IDEMIP_ERR;
    if (ND6_CTX(work)->ready != ND6_READY)
    {
        return;
    }
    nd6_report_params(work);
    ND6_IO(work)->status = IDEMIP_OK;
}

// One Router Solicitation goes out, and the next one is armed. RFC 4861 sec 6.3.7: "a host SHOULD send
// at least one solicitation in the case where an advertisement is received prior to having sent a
// solicitation", so a Router Lifetime that came first ends the schedule here, after this one.
static void nd6_solicit_sent(embed_u8 *work)
{
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->router_solicit = EMBED_TRUE;
    if (ctx->rtr.sent < (embed_u8)IDEMIP_ND6_MAX_RTR_SOLICITATIONS)
    {
        ctx->rtr.sent++;
    }
    if (ctx->rtr.found)
    {
        ctx->rtr.runs = EMBED_FALSE;
        return;
    }
#if IDEMIP_ENABLE_ND6_RS_RETRANSMIT
    // RFC 7559 sec 2: MRC and MRD are 0, so the solicitations go on "until a Router Advertisement is
    // received". The random word turns by half its width, so this draw and the sec 6.3.2 redraw of
    // the same sweep take different bits.
    const embed_u32 rand_word = (io->tick_args.rand << 16) | (io->tick_args.rand >> 16);
    ctx->rtr.rt_ms = nd6_solicit_rt(ctx->rtr.rt_ms, rand_word);
    ctx->rtr.due_ms = ctx->now_ms + ctx->rtr.rt_ms;
#else
    // sec 6.3.7: "up to MAX_RTR_SOLICITATIONS Router Solicitation messages, each separated by at least
    // RTR_SOLICITATION_INTERVAL seconds".
    if (ctx->rtr.sent >= (embed_u8)IDEMIP_ND6_MAX_RTR_SOLICITATIONS)
    {
        ctx->rtr.runs = EMBED_FALSE;
        return;
    }
    ctx->rtr.due_ms = ctx->now_ms + (embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS;
#endif
}

// The milliseconds from @p now to the soonest deadline of a table or of the Router Solicitation schedule.
static embed_u32 nd6_soonest(embed_u8 *work, embed_u32 now)
{
    const Nd6Ctx *const ctx = ND6_CTX(work);
    embed_u32 soonest = ctx->rtr.runs ? nd6_remaining(now, ctx->rtr.due_ms) : 0xFFFFFFFFu;
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        const Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
        if (n->used && nd6_has_timer(n))
        {
            embed_u32 rem = nd6_remaining(now, n->next_event_ms);
            soonest = (rem < soonest) ? rem : soonest;
        }
    }
    for (embed_u8 i = 0u; i < ND6_PREFIXES; i++)
    {
        const Nd6Prefix *p = ND6_PREFIX_AT(work, i);
        if (p->used && !p->infinite)
        {
            embed_u32 rem = nd6_remaining(now, p->invalidate_ms);
            soonest = (rem < soonest) ? rem : soonest;
        }
    }
    for (embed_u8 i = 0u; i < ND6_ROUTERS; i++)
    {
        const Nd6Router *r = ND6_ROUTER_AT(work, i);
        if (r->used && !r->infinite)
        {
            embed_u32 rem = nd6_remaining(now, r->invalidate_ms);
            soonest = (rem < soonest) ? rem : soonest;
        }
    }
    for (embed_u8 i = 0u; i < ND6_ROUTES; i++)
    {
        const Nd6Route *rt = ND6_ROUTE_AT(work, i);
        if (rt->used && !rt->infinite)
        {
            const embed_u32 rem = nd6_remaining(now, rt->invalidate_ms);
            soonest = (rem < soonest) ? rem : soonest;
        }
    }
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    for (embed_u8 i = 0u; i < ND6_ROUTER_PREFIXES; i++)
    {
        const Nd6RouterPrefix *e = ND6_ROUTER_PREFIX_AT(work, i);
        if (e->used && !e->infinite)
        {
            const embed_u32 rem = nd6_remaining(now, e->invalidate_ms);
            soonest = (rem < soonest) ? rem : soonest;
        }
    }
#endif
    for (embed_u8 i = 0u; i < ND6_PENDINGS; i++)
    {
        const Nd6Pending *p = ND6_PENDING_AT(work, i);
        if (p->used)
        {
            embed_u32 rem = nd6_remaining(now, p->deadline_ms);
            soonest = (rem < soonest) ? rem : soonest;
        }
    }
    return soonest;
}

// RFC 4861 sec 7.2.2: "If no Neighbor Advertisement is received after MAX_MULTICAST_SOLICIT solicitations,
// address resolution has failed. The sender MUST return ICMP destination unreachable indications
// with code 3 (Address Unreachable) for each packet queued awaiting address resolution."
// sec 7.3.3: after MAX_UNICAST_SOLICIT solicitations in PROBE "retransmissions cease and the
// entry SHOULD be deleted". The state table of RFC 7048 sec 3 replaces that deletion with a move to
// UNREACHABLE, a longer timeout and a multicast solicitation, and the entry "retains the link-layer
// address". The Destination Cache entries through it go, so next-hop determination
// runs again and can "explore alternate next hops" (sec 4).
static embed_bool nd6_solicits_ended(embed_u8 *work, embed_u32 now, embed_u8 *expired)
{
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
        if (!n->used || !nd6_due(now, n->next_event_ms))
        {
            continue;
        }
        embed_u8 cap = (n->state == IDEMIP_ND6_INCOMPLETE) ? (embed_u8)IDEMIP_ND6_MAX_MULTICAST_SOLICIT
                                                           : (embed_u8)IDEMIP_ND6_MAX_UNICAST_SOLICIT;
        if ((n->state != IDEMIP_ND6_INCOMPLETE && n->state != IDEMIP_ND6_PROBE) || n->probes < cap)
        {
            continue;
        }
        if (n->pending_head < ND6_PENDINGS)
        {
            nd6_release_pending(work, n->pending_head);
            return EMBED_TRUE;
        }
#if IDEMIP_ENABLE_ND6_UNREACHABLE
        else if (n->state == IDEMIP_ND6_PROBE)
        {
            n->state = IDEMIP_ND6_UNREACHABLE;
            n->sent = EMBED_TRUE;
            nd6_drop_destinations_via(work, i);
        }
#endif
        else
        {
            nd6_free_neighbor(work, i);
            (*expired)++;
        }
    }
    return EMBED_FALSE;
}

// A frame held past its own deadline comes back so the descriptor it pins is not held forever.
static embed_bool nd6_pending_ended(embed_u8 *work, embed_u32 now)
{
    for (embed_u8 i = 0u; i < ND6_PENDINGS; i++)
    {
        const Nd6Pending *p = ND6_PENDING_AT(work, i);
        if (p->used && nd6_due(now, p->deadline_ms))
        {
            nd6_release_pending(work, i);
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 4861 sec 7.2.2 sends the solicitation for an INCOMPLETE entry "to the solicited-node multicast
// address corresponding to the target address", and sec 7.3.3 sends the PROBE one "to the
// neighbor using the cached link-layer address". Both are rate-limited to one per neighbor per
// RetransTimer, which the next deadline enforces. RFC 7048 sec 3: in UNREACHABLE "the NUD Neighbor
// Solicitations are multicast (to the solicited-node multicast address), using a timeout that
// follows an exponential backoff", and only while packets use the entry. The count holds at its
// ceiling there, since that state has no last solicitation.
//
// RFC 7048 sec 3: "it MUST switch to multicast Neighbor Solicitations within 60 seconds of the initial retransmission
// to be able to handle a link-layer address change for the target." RFC 7048 sec 4: "the implementation needs to follow
// the "SHOULD" in Section 3 to switch to multicast solutions within 60 seconds after the initial transmission."
static embed_bool nd6_solicit_due(embed_u8 *work, embed_u32 now, embed_u32 retrans)
{
    const Nd6Ctx *const ctx = ND6_CTX(work);
    Nd6Io *const io = ND6_IO(work);
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
        if (!n->used || !nd6_due(now, n->next_event_ms))
        {
            continue;
        }
        const embed_bool unreachable = (embed_bool)(n->state == IDEMIP_ND6_UNREACHABLE && n->sent);
        if (n->state != IDEMIP_ND6_INCOMPLETE && n->state != IDEMIP_ND6_PROBE && !unreachable)
        {
            continue;
        }
        if (n->probes < 0xFFu)
        {
            n->probes++;
        }
        n->next_event_ms = now + (unreachable ? nd6_backoff_ms(ctx, n->probes) : retrans);
        n->sent = EMBED_FALSE;
        io->solicit = EMBED_TRUE;
        io->multicast = (n->state == IDEMIP_ND6_INCOMPLETE || unreachable) ? EMBED_TRUE : EMBED_FALSE;
        io->target = n->addr;
        nd6_report_neighbor(work, i);
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// RFC 4861 sec 6.3.5 ages the Prefix List and the Default Router List, and sec 7.3.3 walks the
// reachability machine. One event comes back per sweep, a released frame before a due solicitation,
// since a released frame carries the descriptor the caller has to unpin.
//
// RFC 4861 sec 6.3.4: "an implementation SHOULD ensure that a new random value gets re-computed at least once every few
// hours."
// RFC 4861 sec 7.2.2: "While awaiting a response, the sender SHOULD retransmit Neighbor Solicitation messages
// approximately every RetransTimer milliseconds, even in the absence of additional traffic to the neighbor."
// RFC 4861 sec 7.2.2: "Retransmissions MUST be rate-limited to at most one solicitation per neighbor every RetransTimer
// milliseconds."
// RFC 4861 sec 7.3.3: "If address resolution fails, the entry SHOULD be deleted, so that subsequent traffic to that
// neighbor invokes the next-hop determination procedure again."
// RFC 8504 sec 5.4: "Hosts MUST also implement Neighbor Unreachability Detection (NUD) for all paths between hosts and
// neighboring nodes."
// RFC 5942 sec 4: "the host MUST then consider addresses of the prefix to be off-link"
// RFC 5942 sec 4: "the host MUST then update its Prefix List with respect to the entry."
static void nd6_sweep(embed_u8 *work)
{
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    embed_u32 now = ctx->now_ms;
    embed_u32 retrans = nd6_retrans_ms(ctx);
    embed_u8 expired = 0u;

    // sec 6.3.2: a new random ReachableTime "should be calculated when BaseReachableTime changes (due
    // to Router Advertisements) or at least every few hours even if no Router Advertisements are
    // received". A stream of identical advertisements changes nothing, so without this the first draw
    // stands forever and a rack of identically seeded nodes keeps its NUD probes synchronized.
    if (nd6_due(now, ctx->reachable_redraw_ms))
    {
        ctx->reachable_ms = nd6_draw_reachable(nd6_base_reachable_ms(ctx), io->tick_args.rand);
        ctx->reachable_redraw_ms = now + (embed_u32)IDEMIP_ND6_REACHABLE_REDRAW_MS;
    }

    // sec 6.3.5: "Whenever the invalidation timer expires for a Prefix List entry, that entry is
    // discarded." sec 5.1 exempts the entries whose timer is the "special 'infinity' timer value".
    for (embed_u8 i = 0u; i < ND6_PREFIXES; i++)
    {
        Nd6Prefix *p = ND6_PREFIX_AT(work, i);
        if (p->used && !p->infinite && nd6_due(now, p->invalidate_ms))
        {
            mmgr_buf_zero(p, EMBED_SIZEOF(*p));
            // Not measured on the empty arm: the count rises with the prefix that is being given back
            // here, so it cannot be at zero while one is in hand. It is written because the count is what
            // the entries read to report a table as full, and a count that wrapped would report every one
            // of them full.
            if (ctx->prefixes != 0u) // GCOVR_EXCL_BR_LINE
            {
                ctx->prefixes--;
            }
            expired++;
        }
    }

    // sec 6.3.5: "Whenever the Lifetime of an entry in the Default Router List expires, that entry is
    // discarded", and every Destination Cache entry through it performs next-hop determination again.
    for (embed_u8 i = 0u; i < ND6_ROUTERS; i++)
    {
        const Nd6Router *r = ND6_ROUTER_AT(work, i);
        if (r->used && !r->infinite && nd6_due(now, r->invalidate_ms))
        {
            nd6_drop_router(work, i);
            expired++;
        }
    }

    // RFC 4191 sec 2.3: the Route Lifetime is "the length of time in seconds ... that the prefix is
    // valid for route determination", and all one bits "represents infinity".
    for (embed_u8 i = 0u; i < ND6_ROUTES; i++)
    {
        const Nd6Route *rt = ND6_ROUTE_AT(work, i);
        if (rt->used && !rt->infinite && nd6_due(now, rt->invalidate_ms))
        {
            nd6_drop_route(work, i);
            expired++;
        }
    }

#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    // The RFC 8028 sec 3.1 record of a prefix ends with the Valid Lifetime it took, and the sources
    // under it redo next-hop determination.
    for (embed_u8 i = 0u; i < ND6_ROUTER_PREFIXES; i++)
    {
        Nd6RouterPrefix *e = ND6_ROUTER_PREFIX_AT(work, i);
        if (e->used && !e->infinite && nd6_due(now, e->invalidate_ms))
        {
            nd6_drop_destinations_from(work, e->prefix, e->prefix_len);
            mmgr_buf_zero(e, EMBED_SIZEOF(*e));
            expired++;
        }
    }
#endif

    // sec 7.3.3: deleting a Neighbor Cache entry "signals the need for next-hop determination", so a
    // Destination Cache entry whose next hop is gone frees its slot.
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *d = ND6_DESTINATION_AT(work, i);
        if (d->used && d->neighbor < ND6_NEIGHBORS && !ND6_NEIGHBOR_AT(work, d->neighbor)->used)
        {
            d->used = EMBED_FALSE;
            d->neighbor = IDEMIP_ND6_NONE;
            // Not measured on the empty arm: the count rises with the destination that is being given back
            // here, so it cannot be at zero while one is in hand. It is written because the count is what
            // the entries read to report a table as full, and a count that wrapped would report every one
            // of them full.
            if (ctx->destinations != 0u) // GCOVR_EXCL_BR_LINE
            {
                ctx->destinations--;
            }
            expired++;
        }
    }

    // sec 7.3.3: "When ReachableTime milliseconds have passed since receipt of the last reachability
    // confirmation for a neighbor, the Neighbor Cache entry's state changes from REACHABLE to STALE",
    // and "If the entry is still in the DELAY state when the timer expires, the entry's state changes
    // to PROBE". Entering PROBE sends a solicitation, so the entry is left due at once.
    for (embed_u8 i = 0u; i < ND6_NEIGHBORS; i++)
    {
        Nd6Neighbor *n = ND6_NEIGHBOR_AT(work, i);
        if (!n->used || !nd6_due(now, n->next_event_ms))
        {
            continue;
        }
        if (n->state == IDEMIP_ND6_REACHABLE)
        {
            n->state = IDEMIP_ND6_STALE;
            n->probes = 0u;
            n->next_event_ms = now;
        }
        else if (n->state == IDEMIP_ND6_DELAY)
        {
            n->state = IDEMIP_ND6_PROBE;
            n->probes = 0u;
            n->next_event_ms = now;
        }
    }

    embed_bool reported = (embed_bool)(nd6_solicits_ended(work, now, &expired) || nd6_pending_ended(work, now) ||
                                       nd6_solicit_due(work, now, retrans));

    if (!reported && ctx->rtr.runs && nd6_due(now, ctx->rtr.due_ms))
    {
        nd6_solicit_sent(work);
        reported = EMBED_TRUE;
    }

    const embed_u32 soonest = nd6_soonest(work, now);
    io->next_event_ms = now + ((soonest == 0xFFFFFFFFu) ? 0u : soonest);
    io->expired = expired;
    io->status = (expired != 0u || reported) ? IDEMIP_OK : IDEMIP_BUSY;
}

// RFC 8201 sec 4: "because the likelihood is that the PMTU will not have increased, this must be done at infrequent
// intervals."
// RFC 8201 sec 4: "An attempt to detect an increase (by sending a packet larger than the current estimate) must not be
// done less than 5 minutes after a Packet Too Big message has been received for the given path."
void idemip_nd6_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->expired = 0u;
    io->solicit = EMBED_FALSE;
    io->router_solicit = EMBED_FALSE;
    io->multicast = EMBED_FALSE;
    io->target = EMBED_NULL;
    io->neighbor = IDEMIP_ND6_NONE;
    io->pending = IDEMIP_ND6_NONE;
    io->desc = 0u;
    io->len = 0u;
    if (ctx->ready != ND6_READY)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    // RFC 8201 sec 5.3: "When a PMTU value has not been decreased for a while (on the order of 10 minutes), it should
    // probe to find if a larger PMTU is supported." The next packet goes at the MTU of the link, and it is the probe.
#if IDEMIP_PMTU6_PROBE_MS != 0xFFFFFFFFu
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        Nd6Destination *const d = ND6_DESTINATION_AT(work, i);
        if (d->pmtu != 0u && ctx->now_ms - d->pmtu_ms >= IDEMIP_PMTU6_PROBE_MS)
        {
            d->pmtu = 0u;
        }
    }
#endif
    nd6_sweep(work);
}

void idemip_nd6_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *const io = ND6_IO(work);
    const Nd6Ctx *const ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->ready != ND6_READY)
    {
        return;
    }
    const embed_u32 now = io->tick_args.now_ms;
    embed_u32 until = ms.sooner(nd6_soonest(work, now), now, ctx->reachable_redraw_ms);
    for (embed_u8 i = 0u; i < ND6_DESTINATIONS; i++)
    {
        const Nd6Destination *const dest = ND6_DESTINATION_AT(work, i);
#if IDEMIP_PMTU6_PROBE_MS != 0xFFFFFFFFu
        until = (dest->pmtu != 0u) ? ms.sooner(until, now, dest->pmtu_ms + IDEMIP_PMTU6_PROBE_MS) : until;
#endif
        if (dest->used && dest->neighbor < ND6_NEIGHBORS && !ND6_NEIGHBOR_AT(work, dest->neighbor)->used)
        {
            until = 0u; // the next hop is gone, and the sweep ends the destination
        }
    }
    io->until_ms = until;
    io->status = IDEMIP_OK;
}

// RFC 4861 sec 6.3.7 lists the events that start the schedule, and a new one restarts it: a host
// desists "until the next time one of the above events occurs".
void idemip_nd6_solicit_start(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Nd6Io *io = ND6_IO(work);
    Nd6Ctx *ctx = ND6_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != ND6_READY)
    {
        return;
    }
    ctx->now_ms = io->tick_args.now_ms;
    const embed_u32 delay = io->solicit_args.delayed ? 0u : nd6_draw_solicit_delay(io->tick_args.rand);
    ctx->rtr.due_ms = ctx->now_ms + delay;
    ctx->rtr.rt_ms = 0u;
    ctx->rtr.sent = 0u;
    ctx->rtr.runs = EMBED_TRUE;
    ctx->rtr.found = EMBED_FALSE;
    io->next_event_ms = ctx->rtr.due_ms;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
