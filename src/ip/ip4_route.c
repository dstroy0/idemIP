// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_route.c
 * @brief The rows of the RFC 1122 sec 3.3.1 routing table.
 *
 * The row type is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context and the table are regions of that borrow, at compile-time offsets, and no entry
 * reads or writes a byte outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip4_route.h"

#if IDEMIP_ENABLE_IPV4

#include "src/ip/ipv4_defines.h"

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads zero here and every
// entry refuses it.
#define IP4_ROUTE_READY 0x52543400u

// Every bit of the destination is significant, so RFC 1122 sec 3.3.1.3 field (2) is "the full IP
// address of the destination host".
#define IP4_ROUTE_MASK_HOST 0xFFFFFFFFu

// RFC 1812 sec 5.2.4.3 rule 3 fills route.tos from routing protocols that distribute it, and treats
// "routes from other routing protocols ... as if they have the default TOS (0000)". A Redirect and a
// Datagram Too Big carry no TOS, so the rows they build key on this.
#define IP4_ROUTE_TOS_DEFAULT 0u

// The state of the gateway of a row, RFC 1122 sec 3.3.1.4. Each row through one gateway has the same.
#define IP4_ROUTE_GW_ALIVE 0u   ///< its reroute timer started at gw_ms
#define IP4_ROUTE_GW_PROBING 1u ///< a probe went out at gw_ms, and no answer came yet
#define IP4_ROUTE_GW_DEAD 2u ///< it left each probe with no answer, and gw_ms is the last time that it was of interest

// The marks of a row.
#define IP4_ROUTE_MARK_DOWN (1u << 0) ///< its interface is down, RFC 1812 sec 5.3.12.3
#define IP4_ROUTE_MARK_MADE (1u << 1) ///< the table made it for a Redirect or a path MTU
#define IP4_ROUTE_MARK_OWN (1u << 2)  ///< the default gateway of its interface, from set_gateway
// The level of that gateway, behind each metric that add can have but this one.
#define IP4_ROUTE_METRIC_LAST 0xFFFFu

// One row: the four fields RFC 1122 sec 3.3.1.3 names, the mask sec 3.3.1.1 compares against, the
// flags and metric, and the RFC 1191 sec 6.3 path MTU with the millisecond it was stamped. Padded to
// 1 << IDEMIP_IP4_ROUTE_ENTRY_SHIFT so row i sits at (i << IDEMIP_IP4_ROUTE_ENTRY_SHIFT).
typedef struct
{
    embed_u32 dst;
    embed_u32 netmask;
    embed_u32 gw;
    embed_u32 pmtu_ms;
    embed_u16 pmtu;
    embed_u16 metric;
    embed_u8 netif;
    embed_u8 tos;
    embed_u8 flags;
    embed_u8 state;
    embed_u8 plen;      ///< RFC 1812 sec 5.2.4.3's route.length, taken from the mask when the row is written
    embed_u8 gw_state;  ///< one of IP4_ROUTE_GW_
    embed_u8 gw_probes; ///< the probes with no answer
    embed_u8 marks;     ///< IP4_ROUTE_MARK_
    embed_u32 gw_ms;
} Ip4RouteEntry;

// The context: the mark, the millisecond of the last aging sweep, one bit for each interface that is down, and the row
// from which the search for one to replace starts.
typedef struct
{
    embed_u32 ready;
    embed_u32 tick_ms;
    embed_u32 down;
    embed_u32 replace;
} Ip4RouteCtx;

EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT <= 32u, "ip4_route has one bit of 32 for the link of each interface");

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IP4_ROUTE_OFF_CTX, EMBED_SIZEOF(Ip4RouteCtx), IDEMIP_IP4_ROUTE_OFF_TAB,
                     "ip4_route's context");

// Row i is at (i << SHIFT), so the width has to be exactly the shift.
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(Ip4RouteEntry) == (1u << IDEMIP_IP4_ROUTE_ENTRY_SHIFT),
    "an Ip4RouteEntry must be exactly 1 << IDEMIP_IP4_ROUTE_ENTRY_SHIFT wide - pad it, or raise the shift");

// The head region carries the operand block and the context, both outside the table.
EMBED_STATIC_ASSERT(IDEMIP_IP4_ROUTE_OFF_CTX + EMBED_SIZEOF(Ip4RouteCtx) <= IDEMIP_IP4_ROUTE_CTX_BYTES,
                    "IDEMIP_IP4_ROUTE_CTX_BYTES is short of the operand block and the context - raise it in "
                    "idemip_config.h");

// The caller's borrow, split: the head region, then the rows. ip4_route.h publishes the offsets; the
// assert proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_IP4_ROUTE_OFF_TAB + (IDEMIP_IP4_ROUTES << IDEMIP_IP4_ROUTE_ENTRY_SHIFT) <=
                        IDEMIP_IP4_ROUTE_BORROW,
                    "IDEMIP_IP4_ROUTE_BORROW is short of the head region and the table - raise it in idemip_config.h");

// clear zeroes the table, so the empty row is the zero state.
EMBED_STATIC_ASSERT(IDEMIP_IP4_ROUTE_FREE == 0, "IDEMIP_IP4_ROUTE_FREE must be zero: clear zeroes the table");

// A pmtu of zero is RFC 1191 sec 6.3's "reserved" timestamp value, "indicating that the PMTU has
// never been changed", and every legal estimate is at or above the RFC 791 sec 3.2 minimum.
EMBED_STATIC_ASSERT(IDEMIP_IP4_MIN_FORWARD_MTU > 0u,
                    "a pmtu of zero must not be a legal estimate: it marks an unset row");

// The regions, at their offsets in the caller's borrow.
#define IP4_ROUTE_IO(w) IDEMIP_IP4_ROUTE_IO(w)
#define IP4_ROUTE_CTX(w) ((Ip4RouteCtx *)(void *)((w) + IDEMIP_IP4_ROUTE_OFF_CTX))
#define IP4_ROUTE_AT(w, i)                                                                                             \
    ((Ip4RouteEntry *)(void *)((w) + IDEMIP_IP4_ROUTE_OFF_TAB + ((embed_word)(i) << IDEMIP_IP4_ROUTE_ENTRY_SHIFT)))

// A borrow clear has not run on carries no table, so every entry but clear refuses it.
static embed_bool ip4_route_ready(embed_u8 *work)
{
    return (embed_bool)(IP4_ROUTE_CTX(work)->ready == IP4_ROUTE_READY);
}

// Whether the caller said that an interface is down. One past the count has no bit, and its link stays up.
static embed_bool ip4_route_is_down(embed_u8 *work, embed_u8 netif)
{
    return (embed_bool)(netif < IDEMIP_NETIF_COUNT && ((IP4_ROUTE_CTX(work)->down >> netif) & 1u) != 0u);
}

// --- the row helpers -------------------------------------------------------

// RFC 1122 sec 3.3.1.1 (a): the mask "selects the network number and subnet number fields", and RFC
// 1812 sec 5.2.4.3 rule 1 reads it as "the most significant route.length bits", so the set bits run
// from bit 31 down with no gap. A route whose mask has a hole has no route.length to match on and is
// refused. ipv4.h holds the test.
//
// RFC 1812 sec 4.2.3.4: "Routers MUST support variable length network prefixes in both their interface configurations
// and their routing databases."
static embed_bool ip4_route_mask_ok(embed_u32 mask)
{
    return idemip_ip4_addr_mask_contiguous(mask);
}

// route.length of RFC 1812 sec 5.2.4.3, taken once when a row is written rather than on every pass
// that reads it. The lookup makes four passes over the table and each needs this for every row it
// looks at, so the row carrying it turns 4N population counts per lookup into none.
static embed_u8 ip4_route_prefix_len(embed_u32 mask)
{
    return idemip_ip4_addr_mask_ones(mask);
}

// The row carrying exactly these four RFC 1122 sec 3.3.1.3 fields, or the terminator. Field (4) is
// part of the key because sec 3.3.1.2 states "The IP layer MUST support multiple default gateways",
// and two default gateways differ in nothing else. The gateway of an interface is not a row of add, so it is none.
static embed_u8 ip4_route_find_key(embed_u8 *work, embed_u32 dst, embed_u32 mask, embed_u8 tos, embed_u32 gw)
{
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
        if (e->state == IDEMIP_IP4_ROUTE_USED && e->netmask == mask && e->dst == (dst & mask) && e->tos == tos &&
            e->gw == gw && (e->marks & IP4_ROUTE_MARK_OWN) == 0u)
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
}

// The lowest row holding no route, or the terminator.
static embed_u8 ip4_route_find_free(embed_u8 *work)
{
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        if (IP4_ROUTE_AT(work, i)->state != IDEMIP_IP4_ROUTE_USED)
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
}

// Whether the table made the row, for a Redirect or a path MTU. It is a path for the datagrams of this node alone.
static embed_bool ip4_route_is_made(const Ip4RouteEntry *e)
{
    return (embed_bool)((e->marks & IP4_ROUTE_MARK_MADE) != 0u);
}

// The row for a new route: a free one, or one that the table made. RFC 1191 sec 6.2 has those as a cache, so each one
// gives its place in turn. A row from add does not.
static embed_u8 ip4_route_take(embed_u8 *work)
{
    const embed_u8 unused = ip4_route_find_free(work);
    if (unused != (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        return unused;
    }
    Ip4RouteCtx *const ctx = IP4_ROUTE_CTX(work);
    for (embed_u32 step = 0u; step < IDEMIP_IP4_ROUTES; step++)
    {
        const embed_u32 i = (ctx->replace + step) % IDEMIP_IP4_ROUTES;
        if (ip4_route_is_made(IP4_ROUTE_AT(work, i)))
        {
            ctx->replace = i + 1u;
            // Explicit cast narrows the row, which IDEMIP_IP4_ROUTES bounds below 255
            return (embed_u8)i;
        }
    }
    return (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
}

// RFC 1812 sec 5.2.4.3 rule 1, Basic Match: the row keeps the destination when "the most significant
// route.length bits of route.dest and ip.dest are equal", which the stored mask extracts. A row whose interface is down
// is not in the forwarding database of RFC 1812 sec 5.3.12.3.
static embed_bool ip4_route_basic_match(const Ip4RouteEntry *e, embed_u32 dst)
{
    return (embed_bool)(e->state == IDEMIP_IP4_ROUTE_USED && (dst & e->netmask) == e->dst &&
                        (e->marks & IP4_ROUTE_MARK_DOWN) == 0u);
}

// What a search is for. With live, a row through a dead gateway is no answer (RFC 1122 sec 3.3.1.5). With forwarding,
// a row that the table made is none (RFC 1812 sec 5.2.7.2).
typedef struct
{
    embed_u32 dst;
    embed_u8 tos;
    embed_u8 netif;
    IdemIpIp4RouteScope scope;
    embed_bool live;
    embed_bool forwarding;
} Ip4RouteQuery;

// Rule 1 over the rows that a lookup can take.
//
// RFC 1812 sec 5.2.7.2: "A router using a routing protocol (other than static routes) MUST NOT consider paths learned
// from ICMP Redirects when forwarding a packet."
static embed_bool ip4_route_candidate(const Ip4RouteEntry *e, const Ip4RouteQuery *query)
{
    return (embed_bool)(ip4_route_basic_match(e, query->dst) && !(query->live && e->gw_state == IP4_ROUTE_GW_DEAD) &&
                        !(query->forwarding && ip4_route_is_made(e)) &&
                        (query->scope != IDEMIP_IP4_ROUTE_SCOPE_ONLY || e->netif == query->netif));
}

// The metric of rule 4 is in the 16 bits above the lowest one, so this bit is over each metric.
#define IP4_ROUTE_RANK_GIVEN (1u << 17)

// The metric of rule 4, with the interface that the caller prefers behind it. The lower rank is the better one. The
// path of a Redirect is before the route to the same host from add, which the Redirect is about.
static embed_u32 ip4_route_rank(const Ip4RouteEntry *e, const Ip4RouteQuery *query)
{
    const embed_u32 given = ip4_route_is_made(e) ? 0u : IP4_ROUTE_RANK_GIVEN;
    const embed_u32 away = (query->scope == IDEMIP_IP4_ROUTE_SCOPE_PREFER && e->netif != query->netif) ? 1u : 0u;
    return given | ((embed_u32)e->metric << 1) | away;
}

// What rule 2 left, for RFC 1812 sec 4.3.3.1's split between Code 0 and Codes 11 and 12: whether any
// row basic-matched the destination at all, and whether any of those transmits directly.
typedef struct
{
    embed_bool matched;
    embed_bool direct;
} Ip4RouteBest;

// Rules 1 and 2 of RFC 1812 sec 5.2.4.3: the largest route.length among the rows that basic-match, in @p best_len.
// Reports false where no row matches.
//
// RFC 1812 sec 4.2.3.4: "Routers MUST support discontiguous subnetworks."
// RFC 1812 sec 4.2.3.4: "a router SHOULD NOT make assumptions about subnet architecture, but SHOULD treat each route as
// a generalized network prefix."
static embed_bool ip4_route_longest(embed_u8 *work, const Ip4RouteQuery *query, embed_u8 *best_len)
{
    embed_bool matched = EMBED_FALSE;
    *best_len = 0u;
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if (ip4_route_candidate(e, query) && (!matched || e->plen > *best_len))
        {
            *best_len = e->plen;
            matched = EMBED_TRUE;
        }
    }
    return matched;
}

// The four pruning rules of RFC 1812 sec 5.2.4.3, in the order the section prints them, over the
// whole table: rule 1 Basic Match and rule 2 Longest Match fix the prefix length, rule 3 Weak TOS
// picks the type of service inside that length, rule 4 Best Metric picks among what is left. Rule 5
// Vendor Policy is the lowest surviving row.
//
// RFC 1122 sec 3.3.1.3: "Field (3), the TOS, SHOULD be included."
// RFC 1812 sec 5.2.4.3: "a router MUST use the following Pruning Rules when selecting a next hop for a packet."
// RFC 1812 sec 5.2.4.3: "These rules MUST be (conceptually) applied to the FIB in the order that they are presented."
// RFC 1812 sec 5.3.2: "To choose a route to a destination, a router MUST use an algorithm equivalent to the following:"
// RFC 1812 sec 5.3.12.3: "the router MUST choose the best alternate, and add it to its forwarding database."
// RFC 1812 sec 5.3.12.4: "these routes MUST be evaluated along with all the other learned routes, and the router MUST
// make a decision as to which routes should be placed in the forwarding database."
// RFC 1812 sec 5.3.2: "A router SHOULD consider the TOS field in a packet's IP header when deciding how to forward it."
static embed_u8 ip4_route_prune(embed_u8 *work, const Ip4RouteQuery *query, Ip4RouteBest *out)
{
    embed_u8 best_len = 0;
    const embed_bool matched = ip4_route_longest(work, query, &best_len);
    if (out)
    {
        out->matched = matched;
        out->direct = EMBED_FALSE;
    }
    if (!matched)
    {
        return (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    }

    // Rule 3: "if it contains any routes for which route.tos = ip.tos ... all routes except those
    // for which route.tos = ip.tos are discarded. If not, all routes except those for which
    // route.tos = 0000 are discarded", applied to what rule 2 left.
    embed_bool exact = EMBED_FALSE;
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
        if (ip4_route_candidate(e, query) && e->plen == best_len && e->tos == query->tos)
        {
            exact = EMBED_TRUE;
        }
    }
    embed_u8 want = exact ? query->tos : (embed_u8)IP4_ROUTE_TOS_DEFAULT;

    // Rule 4: "if ... route.metric is strictly inferior for one when compared with the other, then
    // the one with the inferior metric is discarded", the larger metric being the inferior one. Rule 5 is the interface
    // that the caller prefers, and then the lowest row.
    embed_u8 best = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    embed_u32 best_rank = 0u;
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
        if (!ip4_route_candidate(e, query) || e->plen != best_len || e->tos != want)
        {
            continue;
        }
        const embed_u32 rank = ip4_route_rank(e, query);
        if (best == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE || rank < best_rank)
        {
            best = i;
            best_rank = rank;
        }
    }
    // sec 4.3.3.1 splits the two unreachable codes on whether the destination is "on a network that
    // is directly connected to the router", which the rows rule 2 left are what says.
    if (out)
    {
        for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
        {
            const Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
            if (ip4_route_candidate(e, query) && e->plen == best_len &&
                (e->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) == 0u)
            {
                out->direct = EMBED_TRUE;
            }
        }
    }
    return best;
}

// The row that a datagram takes. RFC 1122 sec 3.3.1.5 has the IP layer "select a different default gateway (assuming
// more than one default is known)" for a dead one, so a dead one stays in use where no other row has the destination.
static embed_u8 ip4_route_best(embed_u8 *work, const Ip4RouteQuery *query, Ip4RouteBest *out)
{
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    Ip4RouteQuery alive = *query;
    alive.live = EMBED_TRUE;
    const embed_u8 live = ip4_route_prune(work, &alive, out);
    if (live != (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        return live;
    }
#endif
    return ip4_route_prune(work, query, out);
}

// --- the gateways, RFC 1122 sec 3.3.1.4 ---------------------------------------

// What the table knows of one gateway.
typedef struct
{
    embed_u32 since_ms;
    embed_u8 state;
    embed_u8 probes;
} Ip4RouteGateway;

static embed_bool ip4_route_through(const Ip4RouteEntry *e, embed_u32 gw, embed_u8 netif)
{
    return (embed_bool)(e->state == IDEMIP_IP4_ROUTE_USED && (e->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) != 0u &&
                        e->gw == gw && e->netif == netif);
}

// The state of a gateway, from any row through it. One that no row has works, and its timer starts now.
static Ip4RouteGateway ip4_route_gateway_get(embed_u8 *work, embed_u32 gw, embed_u8 netif)
{
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if (ip4_route_through(e, gw, netif))
        {
            return (Ip4RouteGateway){.since_ms = e->gw_ms, .state = e->gw_state, .probes = e->gw_probes};
        }
    }
    return (Ip4RouteGateway){.since_ms = IP4_ROUTE_IO(work)->now_ms, .state = IP4_ROUTE_GW_ALIVE};
}

static void ip4_route_gateway_put(Ip4RouteEntry *e, const Ip4RouteGateway *gateway)
{
    e->gw_ms = gateway->since_ms;
    e->gw_state = gateway->state;
    e->gw_probes = gateway->probes;
}

#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
// Each row through the gateway gets the state. Reports whether there is one.
static embed_bool ip4_route_gateway_set(embed_u8 *work, embed_u32 gw, embed_u8 netif, const Ip4RouteGateway *gateway)
{
    embed_bool found = EMBED_FALSE;
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if (ip4_route_through(e, gw, netif))
        {
            ip4_route_gateway_put(e, gateway);
            found = EMBED_TRUE;
        }
    }
    return found;
}

// Whether the gateway of a row needs a probe at the time of this lookup. Each state has its own time.
//
// RFC 1122 sec 3.3.1.4: "hosts MUST NOT actively check the status of a first-hop gateway by simply pinging the gateway
// continuously."
// RFC 1122 sec 3.3.1.4: "pinging MUST be used only when traffic is being sent to the gateway and when there is no other
// positive indication to suggest that the gateway is functioning."
static embed_bool ip4_route_probe_due(const Ip4RouteEntry *e, embed_u32 now_ms)
{
    const embed_u32 wait = (e->gw_state == IP4_ROUTE_GW_ALIVE)     ? IDEMIP_IP4_GATEWAY_REROUTE_MS
                           : (e->gw_state == IP4_ROUTE_GW_PROBING) ? IDEMIP_IP4_GATEWAY_PROBE_MS
                                                                   : IDEMIP_IP4_GATEWAY_RECHECK_MS;
    return (embed_bool)((e->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) != 0u && (now_ms - e->gw_ms) >= wait);
}

// The algorithm of sec 3.3.1.4 at the time that a datagram takes row @p row: "If no ping reply was received in N tries,
// the gateway would be assumed to have failed". Reports the row that the datagram takes after it, and the gateway that
// needs a probe.
//
// RFC 1122 sec 3.3.1.4: "The IP layer MUST be able to detect the failure of a "next- hop" gateway that is listed in its
// route cache"
// RFC 1122 sec 3.3.1.4: "A particular gateway SHOULD NOT be used indefinitely in the absence of positive indications
// that it is functioning."
static embed_u8 ip4_route_watch(embed_u8 *work, embed_u8 row, const Ip4RouteQuery *query)
{
    Ip4RouteIo *const io = IP4_ROUTE_IO(work);
    const Ip4RouteEntry *e = IP4_ROUTE_AT(work, row);
    embed_u8 taken = row;
    if (e->gw_state == IP4_ROUTE_GW_PROBING && e->gw_probes >= IDEMIP_IP4_GATEWAY_PROBES &&
        ip4_route_probe_due(e, io->now_ms))
    {
        const Ip4RouteGateway dead = {.since_ms = io->now_ms, .state = IP4_ROUTE_GW_DEAD};
        (void)ip4_route_gateway_set(work, e->gw, e->netif, &dead);
        taken = ip4_route_best(work, query, EMBED_NULL);
        e = IP4_ROUTE_AT(work, taken);
    }
    if (!ip4_route_probe_due(e, io->now_ms))
    {
        // sec 3.3.1.5 has a slow probe for a dead gateway that is better than this one.
        e = IP4_ROUTE_AT(work, ip4_route_prune(work, query, EMBED_NULL));
    }
    if (ip4_route_probe_due(e, io->now_ms))
    {
        io->ask.addr = e->gw;
        io->ask.netif = e->netif;
    }
    return taken;
}
#endif

// A row built from the row that routes the destination today: RFC 1191 sec 6.2 creates a per-host
// route "almost as if a per-host ICMP Redirect is being processed; the new route uses the same
// first-hop router as the current route". The path is new, so it carries no MTU estimate yet.
static void ip4_route_derive_host(Ip4RouteEntry *e, const Ip4RouteEntry *from, embed_u32 dst)
{
    e->dst = dst;
    e->netmask = IP4_ROUTE_MASK_HOST;
    e->plen = ip4_route_prefix_len(IP4_ROUTE_MASK_HOST);
    e->gw = from->gw;
    e->pmtu_ms = 0;
    e->pmtu = 0;
    e->metric = from->metric;
    e->netif = from->netif;
    e->tos = (embed_u8)IP4_ROUTE_TOS_DEFAULT;
    e->flags = (embed_u8)((from->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) | (embed_u8)IDEMIP_IP4_ROUTE_F_HOST);
    e->state = (embed_u8)IDEMIP_IP4_ROUTE_USED;
    e->gw_ms = from->gw_ms;
    e->gw_state = from->gw_state;
    e->gw_probes = from->gw_probes;
    e->marks = (embed_u8)IP4_ROUTE_MARK_MADE;
}

// The row of the default gateway of an interface, or the terminator.
static embed_u8 ip4_route_find_own(embed_u8 *work, embed_u8 netif)
{
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if ((e->marks & IP4_ROUTE_MARK_OWN) != 0u && e->netif == netif)
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
}

// A route from add takes the place of what the table learned of the same host. A shorter mask has no such row.
static void ip4_route_drop_made(embed_u8 *work, embed_u32 dst, embed_u32 mask)
{
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if (ip4_route_is_made(e) && e->dst == dst && e->netmask == mask)
        {
            mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        }
    }
}

// The gateway of an interface goes, and the paths that the table learned on that interface with it.
static void ip4_route_drop_own(embed_u8 *work, embed_u8 netif)
{
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if ((e->marks & (IP4_ROUTE_MARK_OWN | IP4_ROUTE_MARK_MADE)) != 0u && e->netif == netif)
        {
            mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        }
    }
}

// --- the entries -----------------------------------------------------------

// The context and the table, zeroed, then the mark. The operand block is the caller's and is left as
// it stands.
void idemip_ip4_route_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP4_ROUTE_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_IP4_ROUTE_BORROW - IDEMIP_IP4_ROUTE_OFF_CTX);
    IP4_ROUTE_CTX(work)->ready = IP4_ROUTE_READY;
    IP4_ROUTE_IO(work)->status = IDEMIP_OK;
}

// One row of RFC 1122 sec 3.3.1.3: field (1) the interface, field (2) the destination and the sec
// 3.3.1.1 (a) mask that selects it, field (3) the type of service, field (4) the next-hop gateway,
// plus the sec 3.3.1.2 static and overridable flags. A row carrying the same destination, mask, type
// of service and gateway is rewritten in place, so the table holds one route per key. A full table is
// BUSY: a remove frees a row. A mask with a gap, or a gateway route naming no gateway, is ERR: the
// same operands can never be written.
//
// RFC 1812 sec 2.2.5.2: "Routers SHOULD always treat a route as a network prefix, and SHOULD reject configuration and
// routing information inconsistent with that model."
// RFC 1812 sec 4.2.3.4: "Routers MUST support variable length network prefixes in both their interface configurations
// and their routing databases."
// RFC 1812 sec 5.3.2: "A router MUST maintain a TOS value for each route in its routing table."
//
// RFC 4632 sec 5.1: "the degenerate route to prefix 0.0.0.0/0 is used as a default route and MUST be accepted by all
// implementations."
void idemip_ip4_route_add(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->index = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    if (!ip4_route_ready(work))
    {
        return;
    }
    embed_u32 mask = io->add_args.netmask;
    if (!ip4_route_mask_ok(mask))
    {
        return;
    }
    if ((io->add_args.flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) != 0u && io->add_args.gw == 0u)
    {
        return;
    }
    embed_u32 dst = io->add_args.dst & mask;
    // The row takes what the table knows of its gateway, so a route that comes in again does not raise a dead one.
    const Ip4RouteGateway gateway = ip4_route_gateway_get(work, io->add_args.gw, io->add_args.netif);
    ip4_route_drop_made(work, dst, mask);
    embed_u8 i = ip4_route_find_key(work, dst, mask, io->add_args.tos, io->add_args.gw);
    if (i == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        i = ip4_route_take(work);
    }
    if (i == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        io->status = IDEMIP_BUSY; // a row from add has each place, and a remove frees one
        return;
    }

    Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
    ip4_route_gateway_put(e, &gateway);
    e->marks = ip4_route_is_down(work, io->add_args.netif) ? (embed_u8)IP4_ROUTE_MARK_DOWN : 0u;
    e->dst = dst;
    e->netmask = mask;
    e->plen = ip4_route_prefix_len(mask);
    e->gw = io->add_args.gw;
    e->pmtu_ms = 0;
    e->pmtu = 0;
    e->metric = io->add_args.metric;
    e->netif = io->add_args.netif;
    e->tos = io->add_args.tos;
    // IDEMIP_IP4_ROUTE_F_HOST follows the mask: sec 3.3.1.3 field (2) is "the full IP address of the
    // destination host" exactly when every bit is significant.
    e->flags = (embed_u8)(io->add_args.flags & ~(embed_u8)IDEMIP_IP4_ROUTE_F_HOST);
    if (mask == IP4_ROUTE_MASK_HOST)
    {
        e->flags = (embed_u8)(e->flags | (embed_u8)IDEMIP_IP4_ROUTE_F_HOST);
    }
    e->state = (embed_u8)IDEMIP_IP4_ROUTE_USED;

    io->index = i;
    io->netif = e->netif;
    io->status = IDEMIP_OK;
}

// The rows holding this destination and mask go back to FREE, whatever type of service each carries,
// since RemoveArgs names no type of service. A gateway in the operands keeps the rows of each other one. RFC 1191
// sec 6.3: "PMTU estimates may disappear from the routing table if the per-host routes are removed", so the estimate
// goes with the row. A destination and mask no row holds is ERR: the table cannot grow that row on its own.
void idemip_ip4_route_remove(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->index = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    if (!ip4_route_ready(work))
    {
        return;
    }
    embed_u32 mask = io->remove_args.netmask;
    embed_u32 dst = io->remove_args.dst & mask;
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
        if (e->state != IDEMIP_IP4_ROUTE_USED || (e->marks & IP4_ROUTE_MARK_OWN) != 0u || e->netmask != mask ||
            e->dst != dst || (io->remove_args.gw != 0u && e->gw != io->remove_args.gw))
        {
            continue;
        }
        mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        if (io->index == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
        {
            io->index = i;
        }
        io->status = IDEMIP_OK;
    }
}

// RFC 1122 sec 3.3.1.1's local/remote decision, then sec 3.3.1.2's gateway selection, over the RFC
// 1812 sec 5.2.4.3 pruning rules. A row without IDEMIP_IP4_ROUTE_F_GATEWAY is case (b), "the datagram
// is to be transmitted directly to the destination host", so the next hop is the destination itself;
// with it, case (c) sends to field (4). No row matching and no default gateway is BUSY: sec 3.3.1.2
// builds rows as datagrams flow, and an added route or a Redirect makes the same lookup succeed.
//
// RFC 1122 sec 3.3.1.2: "the IP layer MUST pick a gateway from its list of "default" gateways"
void idemip_ip4_route_lookup(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->path.next_hop = 0;
    io->path.pmtu = 0;
    io->netif = 0;
    io->path.direct = EMBED_FALSE;
    io->tos_blocked = EMBED_FALSE;
    io->ask.addr = 0;
    io->ask.netif = 0;
    io->path.plen = 0;
    io->index = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    if (!ip4_route_ready(work))
    {
        return;
    }
    Ip4RouteBest best = {EMBED_FALSE, EMBED_FALSE};
    const Ip4RouteQuery query = {.dst = io->lookup_args.dst,
                                 .tos = io->lookup_args.tos,
                                 .netif = io->lookup_args.netif,
                                 .scope = io->lookup_args.scope,
                                 .forwarding = io->lookup_args.forwarding};
    embed_u8 i = ip4_route_best(work, &query, &best);
    if (i == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        // RFC 1812 sec 4.3.3.1 separates "no routes at all (including no default route)" from "the
        // router does have routes to the destination network specified in the packet but the TOS
        // specified for the routes is neither the default TOS (0000) nor the TOS of the packet".
        io->tos_blocked = best.matched;
        io->path.direct = best.direct;
        (void)ip4_route_longest(work, &query, &io->path.plen);
        io->status = IDEMIP_BUSY;
        return;
    }
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    i = ip4_route_watch(work, i, &query);
#endif

    const Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
    io->index = i;
    io->netif = e->netif;
    io->path.pmtu = e->pmtu;
    io->path.plen = e->plen;
    io->path.direct = (embed_bool)((e->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) == 0u);
    io->path.next_hop = io->path.direct ? io->lookup_args.dst : e->gw;
    io->status = IDEMIP_OK;
}

// RFC 1122 sec 3.3.1.2 (c): "the host updates the next-hop gateway in the appropriate route cache
// entry", and a Network Redirect is treated as a Host Redirect, so the row written is the one keyed on
// the full destination address, "created, if an entry for that host did not exist". The row the
// destination routes through today is the one the Redirect answers, and it is rewritten when the table made it. A row
// from add stays as it is, because forwarding takes it (RFC 1812 sec 5.2.7.2). sec 3.2.2.2 discards a Redirect "if the
// new gateway address it specifies is not on the same connected (sub-)net", which here is the gateway resolving to a
// row that transmits directly, "or if the source of the Redirect is not the current first-hop gateway for the specified
// destination". sec 3.3.1.4 has the message "used as positive advice about that gateway". RFC 1191 sec 6.3 drops the
// cached estimate with the path: "notify the packetization layer of a possible PMTU change whenever a Redirect message
// causes a route change".
//
// A gateway of zero, a gateway off every connected net, a source that is not the first hop, and a route sec 3.3.1.2
// flagged static without flagging it overridable are all ERR: the same Redirect can never be applied. A table with no
// row for the destination, or no free row to create one in, is BUSY.
//
// RFC 1122 sec 3.3.1.2: "the source host MUST keep a "route cache" of mappings to next-hop gateways"
// RFC 1812 sec 5.2.7.2: "when a router is not acting as a router, it MUST comply with the behavior required of a host."
void idemip_ip4_route_redirect(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->index = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    if (!ip4_route_ready(work))
    {
        return;
    }
    embed_u32 gw = io->redirect_args.gw;
    if (gw == 0u)
    {
        return;
    }
    const embed_bool on_link = io->redirect_args.on_link;
    if (!on_link)
    {
        const Ip4RouteQuery link = {.dst = gw};
        const embed_u8 g = ip4_route_best(work, &link, EMBED_NULL);
        if (g == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE ||
            (IP4_ROUTE_AT(work, g)->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) != 0u)
        {
            return;
        }
    }

    // RFC 1122 sec 3.2.2.2: the new gateway is on the network "through which the Redirect arrived", so the first hop
    // that the message changes is one of that interface.
    embed_u32 dst = io->redirect_args.dst;
    const Ip4RouteQuery query = {.dst = dst,
                                 .netif = io->redirect_args.netif,
                                 .scope = on_link ? IDEMIP_IP4_ROUTE_SCOPE_ONLY : IDEMIP_IP4_ROUTE_SCOPE_ANY};
    embed_u8 cur = ip4_route_best(work, &query, EMBED_NULL);
    if (cur == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        io->status = IDEMIP_BUSY; // nothing routes the destination yet, and an added route does
        return;
    }
    const Ip4RouteEntry *c = IP4_ROUTE_AT(work, cur);
    if ((c->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY) == 0u || c->gw != io->redirect_args.src)
    {
        return;
    }
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    const Ip4RouteGateway good = {.since_ms = io->now_ms, .state = IP4_ROUTE_GW_ALIVE};
    (void)ip4_route_gateway_set(work, c->gw, c->netif, &good);
#endif
    if ((c->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_STATIC) != 0u &&
        (c->flags & (embed_u8)IDEMIP_IP4_ROUTE_F_REDIRECT_OK) == 0u)
    {
        return;
    }

    embed_u8 i = cur;
    if (!ip4_route_is_made(c))
    {
        embed_u8 n = ip4_route_take(work);
        if (n == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
        {
            io->status = IDEMIP_BUSY; // a row from add has each place, and a remove frees one
            return;
        }
        ip4_route_derive_host(IP4_ROUTE_AT(work, n), c, dst);
        i = n;
    }

    Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
    const Ip4RouteGateway next = ip4_route_gateway_get(work, gw, e->netif);
    ip4_route_gateway_put(e, &next);
    e->gw = gw;
    e->flags = (embed_u8)(e->flags | (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY);
    e->pmtu = 0;
    e->pmtu_ms = 0;
    io->index = i;
    io->netif = e->netif;
    io->status = IDEMIP_OK;
}

// RFC 1191 sec 6.2: "If a per-host route for this path does not exist, then one is created ... If the
// PMTU estimate associated with the per-host route is higher than the new estimate, then the value in
// the routing entry is changed", and sec 6.3 stamps it: "Whenever the PMTU is decreased in response
// to a Datagram Too Big message, the timestamp is set to the current time". Only the per-host row is
// written, sec 6.2 holding that the estimates on per-network and default rows "must never be changed
// by the PMTU Discovery process".
//
// An estimate below the RFC 791 sec 3.2 minimum is ERR: sec 4 states the field "will never contain a
// value less than 68". No row routing the destination, and no free row to hold the per-host route,
// are BUSY.
void idemip_ip4_route_set_pmtu(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->path.pmtu = 0;
    io->index = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    if (!ip4_route_ready(work))
    {
        return;
    }
    if (io->pmtu_args.mtu < IDEMIP_IP4_MIN_FORWARD_MTU)
    {
        return;
    }

    embed_u32 dst = io->pmtu_args.dst;
    const Ip4RouteQuery query = {.dst = dst, .netif = io->pmtu_args.netif, .scope = io->pmtu_args.scope};
    embed_u8 cur = ip4_route_best(work, &query, EMBED_NULL);
    if (cur == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        io->status = IDEMIP_BUSY; // no first hop to copy, and an added route supplies one
        return;
    }
    embed_u8 i = cur;
    if (IP4_ROUTE_AT(work, cur)->netmask != IP4_ROUTE_MASK_HOST)
    {
        embed_u8 n = ip4_route_take(work);
        if (n == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
        {
            io->status = IDEMIP_BUSY; // a row from add has each place, and a remove frees one
            return;
        }
        ip4_route_derive_host(IP4_ROUTE_AT(work, n), IP4_ROUTE_AT(work, cur), dst);
        i = n;
    }

    Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
    // RFC 1191 sec 3 counts its 5 minutes from the last message, so one with the same value counts too.
    if (e->pmtu == 0u || io->pmtu_args.mtu <= e->pmtu || io->pmtu_args.proven)
    {
        e->pmtu = io->pmtu_args.mtu;
        e->pmtu_ms = io->now_ms;
    }
    io->path.pmtu = e->pmtu;
    io->index = i;
    io->netif = e->netif;
    io->status = IDEMIP_OK;
}

// RFC 1191 sec 6.3: "Once a minute, a timer-driven procedure runs through the routing table, and for
// each entry whose timestamp is not 'reserved' and is older than the timeout interval: the PMTU
// estimate is set to the MTU of the associated first hop." A row carrying no estimate reports the
// first-hop MTU to its caller, so clearing the estimate is that assignment. A sweep that is not due
// is BUSY: the next tick past the period runs it.
void idemip_ip4_route_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->index = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    if (!ip4_route_ready(work))
    {
        return;
    }
    Ip4RouteCtx *ctx = IP4_ROUTE_CTX(work);
    if ((io->now_ms - ctx->tick_ms) < (embed_u32)IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    ctx->tick_ms = io->now_ms;

    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        Ip4RouteEntry *e = IP4_ROUTE_AT(work, i);
        if (e->state != IDEMIP_IP4_ROUTE_USED || e->pmtu == 0u)
        {
            continue;
        }
        if ((io->now_ms - e->pmtu_ms) < (embed_u32)IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS)
        {
            continue;
        }
        e->pmtu = 0;
        e->pmtu_ms = 0;
        if (io->index == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
        {
            io->index = i;
        }
    }
    io->status = IDEMIP_OK;
}

void idemip_ip4_route_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *const io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!ip4_route_ready(work))
    {
        return;
    }
    const embed_u32 now = io->now_ms;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *const row = IP4_ROUTE_AT(work, i);
        if (row->state == IDEMIP_IP4_ROUTE_USED && row->pmtu != 0u)
        {
            io->until_ms = ms.sooner(io->until_ms, now, row->pmtu_ms + (embed_u32)IDEMIP_IP4_ROUTE_PMTU_TIMEOUT_MS);
        }
    }
    // The sweep of tick ends an estimate, so no estimate ends before the next sweep.
    const embed_u32 since = now - IP4_ROUTE_CTX(work)->tick_ms;
    const embed_u32 sweep =
        (since < (embed_u32)IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS) ? (embed_u32)IDEMIP_IP4_ROUTE_PMTU_SWEEP_MS - since : 0u;
    io->until_ms = (io->until_ms < sweep) ? sweep : io->until_ms;
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_IP4_REVERSE_PATH
// RFC 3704 sec 2.3: whether one of the "alternative paths" to @p dst leaves by @p netif. Each row of the longest prefix
// is one, with any metric and any Type of Service.
static embed_bool ip4_route_feasible(embed_u8 *work, embed_u32 dst, embed_u8 best_len, embed_u8 netif)
{
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        const Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if (ip4_route_basic_match(e, dst) && !ip4_route_is_made(e) && e->plen == best_len && e->netif == netif)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}
#endif

// RFC 1812 sec 5.3.8, the "comparison of the source address of a packet and the forwarding table", by one method of RFC
// 3704 sec 2.2 to sec 2.5. The strict method takes the row that lookup takes for a datagram of another host.
void idemip_ip4_route_reverse_path(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *const io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
    io->source_ok = EMBED_FALSE;
    io->path.plen = 0;
#if IDEMIP_ENABLE_IP4_REVERSE_PATH
    const Ip4RouteReversePathArgs *const args = &io->reverse_path_args;
    if (!ip4_route_ready(work) || args->method > IDEMIP_IP4_REVERSE_PATH_EXPLICIT)
    {
        return;
    }
    io->status = IDEMIP_OK;
    embed_u8 best_len = 0;
    const Ip4RouteQuery query = {.dst = args->src, .tos = args->tos, .forwarding = EMBED_TRUE};
    if (!ip4_route_longest(work, &query, &best_len))
    {
        return;
    }
    io->path.plen = best_len;
    if (args->method == IDEMIP_IP4_REVERSE_PATH_STRICT)
    {
        const embed_u8 row = ip4_route_best(work, &query, EMBED_NULL);
        io->source_ok =
            (embed_bool)(row != (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE && IP4_ROUTE_AT(work, row)->netif == args->netif);
    }
    else if (args->method == IDEMIP_IP4_REVERSE_PATH_FEASIBLE)
    {
        io->source_ok = ip4_route_feasible(work, args->src, best_len, args->netif);
    }
    else
    {
        // A default route is the only one with a length of zero.
        io->source_ok = (embed_bool)(args->method == IDEMIP_IP4_REVERSE_PATH_LOOSE || best_len != 0u);
    }
#endif
}

// RFC 1122 sec 3.3.1.4: "Positive advice would reset the reroute timer to Tr. Negative advice would reduce or zero the
// reroute timer." A probe that went out starts the time of its answer. Bad advice changes nothing while a probe is out,
// and nothing for a dead gateway. A probe of a dead gateway starts its slow time again.
//
// RFC 1122 sec 3.2.2.1: "it MUST NOT be used as proof of a dead gateway"
void idemip_ip4_route_advise(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *const io = IP4_ROUTE_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP4_DEAD_GATEWAY
    const Ip4RouteAdviseArgs *const args = &io->advise_args;
    if (!ip4_route_ready(work) || args->advice > IDEMIP_IP4_ADVICE_PROBED)
    {
        return;
    }
    Ip4RouteGateway gateway = ip4_route_gateway_get(work, args->gw, args->netif);
    if (args->advice == IDEMIP_IP4_ADVICE_GOOD)
    {
        gateway = (Ip4RouteGateway){.since_ms = io->now_ms, .state = IP4_ROUTE_GW_ALIVE};
    }
    else if (args->advice == IDEMIP_IP4_ADVICE_BAD)
    {
        gateway.since_ms =
            (gateway.state == IP4_ROUTE_GW_ALIVE) ? io->now_ms - IDEMIP_IP4_GATEWAY_REROUTE_MS : gateway.since_ms;
    }
    else
    {
        gateway.since_ms = io->now_ms;
        if (gateway.state != IP4_ROUTE_GW_DEAD)
        {
            gateway.state = IP4_ROUTE_GW_PROBING;
            // Explicit cast narrows the count, which stops at a number of one octet
            gateway.probes = (embed_u8)(gateway.probes + ((gateway.probes < IDEMIP_IP4_GATEWAY_PROBES) ? 1u : 0u));
        }
    }
    io->status = ip4_route_gateway_set(work, args->gw, args->netif, &gateway) ? IDEMIP_OK : IDEMIP_BUSY;
#endif
}

// RFC 1812 sec 5.3.12.3: a router "MUST remove and stop advertising all routes in its forwarding database that make use
// of that interface. It MUST disable all static routes that make use of that interface." The rows of the caller are the
// ones that it remembers. sec 5.3.12.4 has them enabled again with the interface, and what the table knew of their
// gateways is from the time before the failure, so each reroute timer starts again. A caller can say the same state
// again, and that changes nothing.
void idemip_ip4_route_set_gateway(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *const io = IP4_ROUTE_IO(work);
    const Ip4RouteGatewayArgs *const args = &io->gateway_args;
    io->status = IDEMIP_ERR;
    io->index = (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE;
    if (!ip4_route_ready(work) || args->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_u8 own = ip4_route_find_own(work, args->netif);
    if (own != (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        if (IP4_ROUTE_AT(work, own)->gw == args->gw)
        {
            io->index = own;
            return;
        }
        ip4_route_drop_own(work, args->netif);
    }
    if (args->gw == 0u)
    {
        return;
    }
    const embed_u8 i = ip4_route_take(work);
    if (i == (embed_u8)IDEMIP_IP4_ROUTE_INDEX_NONE)
    {
        io->status = IDEMIP_BUSY; // a row from add has each place, and a remove frees one
        return;
    }
    const Ip4RouteGateway gateway = ip4_route_gateway_get(work, args->gw, args->netif);
    Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
    const embed_u32 down = ip4_route_is_down(work, args->netif) ? IP4_ROUTE_MARK_DOWN : 0u;
    *e = (Ip4RouteEntry){.gw = args->gw,
                         .metric = (embed_u16)IP4_ROUTE_METRIC_LAST,
                         .netif = args->netif,
                         .flags = (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY,
                         .state = (embed_u8)IDEMIP_IP4_ROUTE_USED,
                         // Explicit cast narrows the marks to their octet
                         .marks = (embed_u8)(IP4_ROUTE_MARK_OWN | down)};
    ip4_route_gateway_put(e, &gateway);
    io->index = i;
}

// RFC 1812 sec 3.3.6: "A router MUST have a mechanism for informing the routing software when a physical interface
// becomes available or unavailable to send packets because of administrative action."
//
// RFC 1812 sec 3.3.6: "A router MUST have a mechanism for informing the routing software when it detects a Link level
// interface has become available or unavailable, for any reason."
// RFC 1812 sec 5.3.12.3: "If an interface fails or is disabled a router MUST remove and stop advertising all routes in
// its forwarding database that make use of that interface."
// RFC 1812 sec 5.3.12.4: "a router MUST reenable any static routes that use that interface."
// RFC 1812 sec 5.3.12.3: "It MUST disable all static routes that make use of that interface."
void idemip_ip4_route_set_link(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip4RouteIo *const io = IP4_ROUTE_IO(work);
    const Ip4RouteLinkArgs *const args = &io->link_args;
    io->status = IDEMIP_ERR;
    if (!ip4_route_ready(work) || args->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    Ip4RouteCtx *const ctx = IP4_ROUTE_CTX(work);
    const embed_u32 bit = 1u << args->netif;
    const Ip4RouteGateway fresh = {.since_ms = io->now_ms, .state = IP4_ROUTE_GW_ALIVE};
    io->status = IDEMIP_OK;
    if (((ctx->down & bit) == 0u) == (args->up != EMBED_FALSE))
    {
        return;
    }
    ctx->down ^= bit;
    for (embed_u8 i = 0; i < (embed_u8)IDEMIP_IP4_ROUTES; i++)
    {
        Ip4RouteEntry *const e = IP4_ROUTE_AT(work, i);
        if (e->state != IDEMIP_IP4_ROUTE_USED || e->netif != args->netif)
        {
            continue;
        }
        if (args->up)
        {
            // Explicit cast narrows the marks to their octet
            e->marks = (embed_u8)(e->marks & ~IP4_ROUTE_MARK_DOWN);
            ip4_route_gateway_put(e, &fresh);
        }
        else if ((e->marks & IP4_ROUTE_MARK_MADE) != 0u)
        {
            mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        }
        else
        {
            e->marks = (embed_u8)(e->marks | IP4_ROUTE_MARK_DOWN);
        }
    }
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
