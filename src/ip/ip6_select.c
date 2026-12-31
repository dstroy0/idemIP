// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_select.c
 * @brief RFC 6724 sec 5's eight source rules and sec 6's ten destination rules, over one borrow.
 *
 * Every entry is a function of the one pointer it is handed: the operand block, the context, the
 * candidate set, the destination list, the policy table and the sorted order are all regions of that
 * borrow, at compile-time offsets, and no entry reads or writes a byte outside it. Two borrows
 * therefore share nothing, and the same call on the same borrow does the same thing.
 *
 * What an address IS comes from ip6_addr.h's inline tests. This file only orders addresses.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip6_select.h"

#if IDEMIP_ENABLE_IPV6

#include "src/ip/ipv6_defines.h"

EMBED_BEGIN_DECLS

// RFC 6724 sec 4's candidate set, one entry per address the caller offered. The four flags sec 5
// cannot derive from the address itself arrive with it: RFC 4862's preferred or deprecated state,
// RFC 6275's home and care-of designation, RFC 4941's temporary or public kind, and whether the
// selected next-hop assigned this address or its prefix (Rule 5.5).
typedef struct
{
    embed_u32 zone;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u8 netif;
    embed_bool deprecated;
    embed_bool temporary;
    embed_bool home;
    embed_bool care_of;
    embed_bool next_hop;
    embed_bool snac;
    embed_bool used;
    embed_u8 pad[4];
} Ip6SelectSource;

// One destination of the list sec 6 sorts, with the candidate index sec 6 writes Source(D) as.
typedef struct
{
    embed_u32 zone;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u8 netif;
    embed_u8 source;
    embed_bool unreachable;
    embed_bool encapsulated;
    embed_bool used;
    embed_u8 pad[7];
} Ip6SelectDest;

// RFC 6724 sec 2.1: "The policy table is a longest-matching-prefix lookup table, much like a routing
// table. Given an address A, a lookup in the policy table produces two values: a precedence value
// denoted Precedence(A) and a classification or label denoted Label(A)."
typedef struct
{
    embed_u32 zone;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u8 prefix_len;
    embed_u8 precedence;
    embed_u8 label;
    embed_bool used;
    embed_bool learned; // the next source_clear drops the row
    embed_u8 pad[7];
} Ip6SelectPolicy;

// The occupancy of each region, whether the order region is current, and the mark clear leaves.
typedef struct
{
    embed_u8 sources;
    embed_u8 dests;
    embed_u8 policies;
    embed_bool sorted;
    embed_u32 ready;
} Ip6SelectCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IP6_SELECT_OFF_CTX, EMBED_SIZEOF(Ip6SelectCtx), IDEMIP_IP6_SELECT_OFF_END,
                     "ip6_select's context");

// An index is (i << SHIFT), so each entry is exactly its width.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Ip6SelectSource) == (1u << IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT),
                    "a candidate entry must be 1 << IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Ip6SelectDest) == (1u << IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT),
                    "a destination entry must be 1 << IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Ip6SelectPolicy) == (1u << IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT),
                    "a policy entry must be 1 << IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT wide");

// The caller's borrow, split: the operand block, the context, then the four regions. ip6_select.h
// publishes the offsets; these two asserts prove the span covers them before anything runs. The
// first keeps the context inside the region ahead of the candidate set, the second the whole map
// inside the borrow.
EMBED_STATIC_ASSERT(IDEMIP_IP6_SELECT_OFF_CTX + EMBED_SIZEOF(Ip6SelectCtx) <= IDEMIP_IP6_SELECT_OFF_SOURCES,
                    "IDEMIP_IP6_SELECT_CTX_BYTES is short of the operand block and the context - raise it in "
                    "idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_IP6_SELECT_OFF_END <= IDEMIP_IP6_SELECT_BORROW,
                    "IDEMIP_IP6_SELECT_BORROW is short of the map - raise IDEMIP_IP6_SELECT_CTX_BYTES in "
                    "idemip_config.h");

// Each region starts at the end of the one before it, so a context that is not a multiple of
// IDEMIP_ALIGN, or an entry narrower than it, misaligns a table.
EMBED_STATIC_ASSERT((IDEMIP_IP6_SELECT_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_IP6_SELECT_CTX_BYTES must be a multiple of IDEMIP_ALIGN: a table starts at its end");
EMBED_STATIC_ASSERT((1u << IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT) >= IDEMIP_ALIGN &&
                        (1u << IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT) >= IDEMIP_ALIGN &&
                        (1u << IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT) >= IDEMIP_ALIGN,
                    "each entry width must be IDEMIP_ALIGN or wider: entry i sits at (i << SHIFT)");

// The regions, at their offsets in the caller's borrow.
#define IP6_SELECT_IO(w) IDEMIP_IP6_SELECT_IO(w)
#define IP6_SELECT_CTX(w) ((Ip6SelectCtx *)(void *)((w) + IDEMIP_IP6_SELECT_OFF_CTX))

// The mark that clear leaves. A borrow of other octets does not have it.
#define IP6_SELECT_READY 0x53454C36u
#define IP6_SELECT_SOURCE_AT(w, i)                                                                                     \
    ((Ip6SelectSource *)(void *)((w) + IDEMIP_IP6_SELECT_OFF_SOURCES +                                                 \
                                 ((embed_word)(i) << IDEMIP_IP6_SELECT_SOURCE_ENTRY_SHIFT)))
#define IP6_SELECT_DEST_AT(w, i)                                                                                       \
    ((Ip6SelectDest *)(void *)((w) + IDEMIP_IP6_SELECT_OFF_DESTS +                                                     \
                               ((embed_word)(i) << IDEMIP_IP6_SELECT_DEST_ENTRY_SHIFT)))
#define IP6_SELECT_POLICY_AT(w, i)                                                                                     \
    ((Ip6SelectPolicy *)(void *)((w) + IDEMIP_IP6_SELECT_OFF_POLICIES +                                                \
                                 ((embed_word)(i) << IDEMIP_IP6_SELECT_POLICY_ENTRY_SHIFT)))
#define IP6_SELECT_ORDER(w) ((embed_u8 *)((w) + IDEMIP_IP6_SELECT_OFF_ORDER))

// Octets the context and the four regions span, which is what clear zeroes.
#define IP6_SELECT_STATE_BYTES (IDEMIP_IP6_SELECT_OFF_END - IDEMIP_IP6_SELECT_OFF_CTX)

// Each count as the octet an index is compared against.
#define IP6_SELECT_SOURCES ((embed_u8)IDEMIP_IP6_SELECT_SOURCES)
#define IP6_SELECT_DESTS ((embed_u8)IDEMIP_IP6_SELECT_DESTS)
#define IP6_SELECT_POLICIES ((embed_u8)IDEMIP_IP6_SELECT_POLICIES)

// RFC 6724 sec 3.2 assigns two IPv4 prefixes link-local scope: "IPv4 auto-configuration addresses
// [RFC3927], which have the prefix 169.254/16" and "IPv4 loopback addresses (Section 4.2.2.11 of
// [RFC1812]), which have the prefix 127/8".
#define IP6_SELECT_V4_LINK_LOCAL_0 169u
#define IP6_SELECT_V4_LINK_LOCAL_1 254u
#define IP6_SELECT_V4_LOOPBACK_0 127u

// The default policy table: the nine rows of RFC 6724 sec 2.1, with the values that RFC 10076 sec 3.1 gives
// them. The table is immutable, so it lives in rodata and no borrow holds a second copy of it.
typedef struct
{
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u8 prefix_len;
    embed_u8 precedence;
    embed_u8 label;
} Ip6SelectDefaultRow;

static const Ip6SelectDefaultRow ip6_select_default_policy[IDEMIP_IP6_SELECT_DEFAULT_POLICIES] = {
    {{0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u}, 128u, 50u, 0u}, // ::1/128
    {{0u}, 0u, 40u, 1u},                                                               // ::/0
    {{0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0xFFu, 0xFFu}, 96u, 20u, 4u},            // ::ffff:0:0/96
    {{0x20u, 0x02u}, 16u, 5u, 2u},                                                     // 2002::/16
    {{0x20u, 0x01u}, 32u, 5u, 5u},                                                     // 2001::/32
    {{0xFCu}, 7u, 30u, 13u},                                                           // fc00::/7
    {{0u}, 96u, 1u, 3u},                                                               // ::/96
    {{0xFEu, 0xC0u}, 10u, 1u, 11u},                                                    // fec0::/10
    {{0x3Fu, 0xFEu}, 16u, 1u, 12u},                                                    // 3ffe::/16
};

// --- the properties an ordering reads --------------------------------------

/**
 * The scope RFC 6724 sec 3 gives an address, which extends the RFC 4291 and RFC 4007 scope in one
 * place: sec 3.2 says an IPv4 address "MUST be represented as an IPv4-mapped address" and then
 * assigns 169.254/16 and 127/8 link-local scope, "Other IPv4 addresses ... global scope". sec 3.3
 * separately makes every address with an embedded IPv4 address global, IPv4-mapped named among
 * them; the two sections conflict on that one form, and sec 3.2 is the one sec 10.2's own example
 * follows, ordering 2001:db8:1::1 ahead of 198.51.100.121 by "prefer matching scope" only because
 * the candidate 169.254.13.78 is link-local rather than global.
 *
 * RFC 6724 sec 3.2: "For this purpose, IPv4 addresses MUST be represented as IPv4-mapped addresses [RFC4291]."
 * RFC 6724 sec 3.3: "For the purposes of this document, these addresses MUST be treated as having global scope."
 * RFC 6724 sec 3.4: "The loopback address MUST be treated as having link-local scope (Section 4 of [RFC4007])"
 */
static IdemIpIp6Scope ip6_select_scope(const embed_u8 *addr)
{
    IdemIpIp6Type type = idemip_ip6_addr_type(addr);
    if (type == IDEMIP_IP6_TYPE_V4_MAPPED)
    {
        const embed_u8 *v4 = addr + IDEMIP_IP6_V4_EMBED_OFF;
        if ((v4[0] == IP6_SELECT_V4_LINK_LOCAL_0 && v4[1] == IP6_SELECT_V4_LINK_LOCAL_1) ||
            v4[0] == IP6_SELECT_V4_LOOPBACK_0)
        {
            return IDEMIP_IP6_SCOPE_LINK_LOCAL;
        }
        return IDEMIP_IP6_SCOPE_GLOBAL;
    }
    return idemip_ip6_addr_scope_of(addr, type);
}

// RFC 6724 sec 6 Rule 9 compares two destinations only "When DA and DB belong to the same address
// family (both are IPv6 or both are IPv4)", and sec 3.2 makes an IPv4 address an IPv4-mapped one.
static embed_bool ip6_select_is_v4(const embed_u8 *addr)
{
    return (idemip_ip6_addr_type(addr) == IDEMIP_IP6_TYPE_V4_MAPPED) ? EMBED_TRUE : EMBED_FALSE;
}

// Whether RFC 6724 sec 3 has the address as preferred at all times. Each of these comes from no Router Advertisement,
// so it has no lifetime of RFC 4862. ::/96 has the IPv4-compatible addresses and the loopback address, 64:ff9b::/96 the
// IPv4-converted ones of RFC 6052, and 0200::/7 the NSAP ones.
static embed_bool ip6_select_is_lasting(const embed_u8 *addr)
{
    static const struct
    {
        embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
        embed_u8 len;
    } lasting[] = {
        {{0u}, 96u}, {{[10] = 0xFFu, [11] = 0xFFu}, 96u}, {{0x00u, 0x64u, 0xFFu, 0x9Bu}, 96u}, {{0x02u}, 7u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(lasting) / EMBED_SIZEOF(lasting[0]); i++)
    {
        if (idemip_ip6_addr_prefix_eq(addr, lasting[i].prefix, lasting[i].len))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

/**
 * RFC 6724 sec 2.2: "the length of the longest prefix (looking at the most significant, or leftmost,
 * bits) that the two addresses have in common, up to the length of S's prefix (i.e., the portion of
 * the address not including the interface ID). For example, CommonPrefixLen(fe80::1, fe80::2) is
 * 64." The cap is the 64-bit interface ID RFC 4291 sec 2.5.1 fixes.
 *
 * RFC 6724 erratum 6971: for two IPv4-mapped addresses the length can go to 128. They have no interface ID, so
 * the cap does not apply.
 */
static embed_u8 ip6_select_common_prefix(const embed_u8 *s, const embed_u8 *d)
{
    embed_u8 n = 0u;
    for (embed_word i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        embed_u8 x = (embed_u8)(s[i] ^ d[i]);
        if (x == 0u)
        {
            n = (embed_u8)(n + 8u);
            continue;
        }
        while ((embed_u8)(x & 0x80u) == 0u)
        {
            n = (embed_u8)(n + 1u);
            x = (embed_u8)(x << 1);
        }
        break;
    }
    if (ip6_select_is_v4(s) && ip6_select_is_v4(d))
    {
        return n;
    }
    return (n > IDEMIP_IP6_SELECT_COMMON_PREFIX_MAX) ? (embed_u8)IDEMIP_IP6_SELECT_COMMON_PREFIX_MAX : n;
}

/**
 * The longest matching row of the sec 2.1 table. sec 2.1 also qualifies a row by zone: "a prefix
 * table entry only matches against an address during a lookup if the zone index also matches the
 * address's zone index", which a row left at the default index does not ask for.
 */
static embed_u8 ip6_select_policy_find(embed_u8 *work, const embed_u8 *addr, embed_u32 zone)
{
    embed_u8 best = IDEMIP_IP6_SELECT_NONE;
    embed_u8 best_len = 0u;
    for (embed_u8 i = 0u; i < IP6_SELECT_POLICIES; i++)
    {
        const Ip6SelectPolicy *row = IP6_SELECT_POLICY_AT(work, i);
        if (!row->used)
        {
            continue;
        }
        if (row->zone != IDEMIP_IP6_ZONE_DEFAULT && row->zone != zone)
        {
            continue;
        }
        if (!idemip_ip6_addr_prefix_eq(addr, row->prefix, row->prefix_len))
        {
            continue;
        }
        if (best == IDEMIP_IP6_SELECT_NONE || row->prefix_len > best_len)
        {
            best = i;
            best_len = row->prefix_len;
        }
    }
    return best;
}

#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
// RFC 4193 sec 3.1 sets the L bit of a prefix that is locally assigned, which is fd00::/8. RFC 10076 sec 3.3 takes a
// known-local prefix from there alone.
static embed_bool ip6_select_is_ula(const embed_u8 *addr)
{
    return (addr[0] == IDEMIP_IP6_SELECT_LOCAL_TAG) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 10076 sec 3.3 rule 5: whether a candidate source makes the /48 of the address known-local.
static embed_bool ip6_select_local_source(embed_u8 *work, const embed_u8 *addr)
{
    if (IP6_SELECT_IO(work)->known_local_off || !ip6_select_is_ula(addr))
    {
        return EMBED_FALSE;
    }
    const embed_u8 count = IP6_SELECT_CTX(work)->sources;
    for (embed_u8 i = 0u; i < count; i++)
    {
        const Ip6SelectSource *src = IP6_SELECT_SOURCE_AT(work, i);
        if (!src->snac && idemip_ip6_addr_prefix_eq(addr, src->addr, IDEMIP_IP6_SELECT_LOCAL_LEN))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}
#endif

// What the sec 2.1 table gives an address: Precedence(A), Label(A), and the row and the length that they are from.
typedef struct
{
    embed_u8 row;
    embed_u8 prefix_len;
    embed_u8 precedence;
    embed_u8 label;
    embed_bool found;
} Ip6SelectRank;

// The longest match of the table and of the known-local prefixes that the candidate sources make. With no match the
// precedence is zero, and the label is one that no row has, so that no comparison finds two such labels equal.
//
// The no-row half is not measured: clear installs a ::/0 row, which matches every address, and no entry removes a row.
// It is written because sec 2.1 lets the caller configure the table.
static Ip6SelectRank ip6_select_rank(embed_u8 *work, const embed_u8 *addr, embed_u32 zone)
{
    Ip6SelectRank rank;
    mmgr_buf_zero(&rank, EMBED_SIZEOF(rank));
    rank.row = IDEMIP_IP6_SELECT_NONE;
    rank.label = IDEMIP_IP6_SELECT_NONE;
    const embed_u8 row = ip6_select_policy_find(work, addr, zone);
    if (row != IDEMIP_IP6_SELECT_NONE) // GCOVR_EXCL_BR_LINE
    {
        const Ip6SelectPolicy *p = IP6_SELECT_POLICY_AT(work, row);
        rank = (Ip6SelectRank){.row = row,
                               .prefix_len = p->prefix_len,
                               .precedence = p->precedence,
                               .label = p->label,
                               .found = EMBED_TRUE};
    }
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
    if (rank.prefix_len < IDEMIP_IP6_SELECT_LOCAL_LEN && ip6_select_local_source(work, addr))
    {
        rank = (Ip6SelectRank){.row = IDEMIP_IP6_SELECT_NONE,
                               .prefix_len = IDEMIP_IP6_SELECT_LOCAL_LEN,
                               .precedence = IDEMIP_IP6_SELECT_LOCAL_PRECEDENCE,
                               .label = IDEMIP_IP6_SELECT_LOCAL_LABEL,
                               .found = EMBED_TRUE};
    }
#endif
    return rank;
}

// Precedence(A) of sec 2.1.
static embed_u8 ip6_select_precedence(embed_u8 *work, const embed_u8 *addr, embed_u32 zone)
{
    return ip6_select_rank(work, addr, zone).precedence;
}

// Label(A) of sec 2.1.
static embed_u8 ip6_select_label(embed_u8 *work, const embed_u8 *addr, embed_u32 zone)
{
    return ip6_select_rank(work, addr, zone).label;
}

// RFC 4007 sec 5 re-uses a non-global address in different zones, so two equal addresses name the
// same interface only when their zones agree; sec 6 reserves index zero to "use the default zone",
// which matches whatever zone the other names.
static embed_bool ip6_select_same_addr(const embed_u8 *a, embed_u32 a_zone, const embed_u8 *b, embed_u32 b_zone)
{
    if (!idemip_bytes_eq(a, b, IDEMIP_IP6_ADDR_LEN))
    {
        return EMBED_FALSE;
    }
    if (ip6_select_scope(a) == IDEMIP_IP6_SCOPE_GLOBAL)
    {
        return EMBED_TRUE;
    }
    return (a_zone == b_zone || a_zone == IDEMIP_IP6_ZONE_DEFAULT || b_zone == IDEMIP_IP6_ZONE_DEFAULT) ? EMBED_TRUE
                                                                                                        : EMBED_FALSE;
}

/**
 * RFC 6724 sec 4 narrows the candidate set before sec 5 orders it: "For all multicast and link-local
 * destination addresses, the set of candidate source addresses MUST only include addresses assigned
 * to interfaces belonging to the same link as the outgoing interface", and "For site-local unicast
 * destination addresses ... belonging to the same site as the outgoing interface".
 *
 * RFC 4007 sec 6's default assignment gives each interface its own link index, so the same link is
 * the same interface index. A site zone "must be defined and configured by network administrators"
 * (RFC 4007 sec 5), so the site test compares the zones the caller supplied and admits the pair when
 * either is the default index.
 *
 * The family test is sec 5's own bound: "This algorithm only applies to IPv6 destination addresses,
 * not IPv4 addresses", and sec 6 adds "Source address selection for IPv4 addresses is not specified
 * in this document". An IPv4 destination therefore takes an IPv4 source, which is what sec 10.2's
 * first example requires when it pairs 198.51.100.121 with 169.254.13.78 while a global IPv6
 * candidate is present; sec 3.2 makes both of them IPv4-mapped addresses here.
 */
static embed_bool ip6_select_candidate_ok(const Ip6SelectSource *src, const embed_u8 *d, embed_u32 d_zone,
                                          embed_u8 d_netif)
{
    if (ip6_select_is_v4(src->addr) != ip6_select_is_v4(d))
    {
        return EMBED_FALSE;
    }
    IdemIpIp6Type dtype = idemip_ip6_addr_type(d);
    if (dtype == IDEMIP_IP6_TYPE_MULTICAST || dtype == IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        return (src->netif == d_netif) ? EMBED_TRUE : EMBED_FALSE;
    }
    if (dtype == IDEMIP_IP6_TYPE_SITE_LOCAL)
    {
        return (d_zone == IDEMIP_IP6_ZONE_DEFAULT || src->zone == IDEMIP_IP6_ZONE_DEFAULT || src->zone == d_zone)
                   ? EMBED_TRUE
                   : EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// --- RFC 6724 sec 5, the source rules --------------------------------------

// Rule 7 has a public address first. The application of the call says so, or else the administrator.
//
// RFC 6724 sec 5: "Implementations MUST provide a mechanism allowing an application to reverse the sense of this
// preference and prefer public addresses over temporary addresses"
// RFC 6724 sec 5: "Use of the mechanism MUST only affect the selection rules for the invoking application. This default
// is intended to address privacy concerns"
// RFC 6724 sec 5: "There SHOULD be an administrative option (the Privacy Preference flag) to change this preference"
static embed_bool ip6_select_public_first(embed_u8 *work)
{
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    const Ip6SelectIo *const io = IP6_SELECT_IO(work);
    const IdemIpIp6Prefer prefer = io->query_args.prefer;
    return (prefer == IDEMIP_IP6_PREFER_DEFAULT) ? io->public_first : (embed_bool)(prefer == IDEMIP_IP6_PREFER_PUBLIC);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

/**
 * One pair-wise comparison of two candidates against destination D. Positive prefers SA, negative
 * prefers SB, zero is sec 5's "equal to", which the caller breaks by keeping the incumbent.
 *
 * sec 5 opens "a list of eight pair-wise comparison rules" and then numbers nine of them, Rule 5.5
 * sitting between Rule 5 and Rule 6; every one of them is applied here, in the printed order.
 *
 * RFC 8504 sec 6.6: "The rules specified in the Default Address Selection for IPv6 document [RFC6724] MUST be
 * implemented. [RFC8028] updates Rule 5.5 from [RFC6724]; implementations SHOULD implement this rule."
 *
 * RFC 6724 sec 5: "provides an 'equal to' result for the two addresses, the remaining rules MUST be applied (in order)
 * to just those addresses that are tied to break the tie."
 */
static int ip6_select_cmp_source(embed_u8 *work, embed_u8 ia, embed_u8 ib, const embed_u8 *d, embed_u32 d_zone,
                                 embed_u8 d_netif, embed_u8 *rule)
{
    const Ip6SelectSource *sa = IP6_SELECT_SOURCE_AT(work, ia);
    const Ip6SelectSource *sb = IP6_SELECT_SOURCE_AT(work, ib);

    // Rule 1: "If SA = D, then prefer SA. Similarly, if SB = D, then prefer SB."
    *rule = 1u;
    embed_bool a_is_d = ip6_select_same_addr(sa->addr, sa->zone, d, d_zone);
    embed_bool b_is_d = ip6_select_same_addr(sb->addr, sb->zone, d, d_zone);
    if (a_is_d != b_is_d)
    {
        return a_is_d ? 1 : -1;
    }

    // Rule 2: "If Scope(SA) < Scope(SB): If Scope(SA) < Scope(D), then prefer SB and otherwise
    // prefer SA."
    *rule = 2u;
    IdemIpIp6Scope as = ip6_select_scope(sa->addr);
    IdemIpIp6Scope bs = ip6_select_scope(sb->addr);
    IdemIpIp6Scope ds = ip6_select_scope(d);
    if (as < bs)
    {
        return (as < ds) ? -1 : 1;
    }
    if (bs < as)
    {
        return (bs < ds) ? 1 : -1;
    }

    // RFC 6724 sec 5 rule 3: "If one of the two source addresses is 'preferred' and one of them is 'deprecated' (in
    // the RFC 4862 sense), then prefer the one that is 'preferred'."
    *rule = 3u;
    if (sa->deprecated != sb->deprecated)
    {
        return sa->deprecated ? -1 : 1;
    }

    // Rule 4: "If SA is simultaneously a home address and care-of address and SB is not, then prefer
    // SA ... If SA is just a home address and SB is just a care-of address, then prefer SA."
    *rule = 4u;
    embed_bool a_both = (sa->home && sa->care_of) ? EMBED_TRUE : EMBED_FALSE;
    embed_bool b_both = (sb->home && sb->care_of) ? EMBED_TRUE : EMBED_FALSE;
    if (a_both != b_both)
    {
        return a_both ? 1 : -1;
    }
    if (!a_both)
    {
        // "just a home address" and "just a care-of address" are each written as the pair the words
        // say, and the second half of each pair is not measured: this arm is reached only when
        // neither side is both, so an address that is a home address here is not also a care-of one
        // and the test cannot come out false. a_both and b_both are equal by the return above.
        embed_bool a_home = (sa->home && !sa->care_of) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
        embed_bool b_home = (sb->home && !sb->care_of) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
        embed_bool a_care = (sa->care_of && !sa->home) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
        embed_bool b_care = (sb->care_of && !sb->home) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
        if (a_home && b_care)
        {
            return 1;
        }
        if (b_home && a_care)
        {
            return -1;
        }
    }

    // Rule 5: "If SA is assigned to the interface that will be used to send to D and SB is assigned
    // to a different interface, then prefer SA."
    *rule = 5u;
    embed_bool a_out = (sa->netif == d_netif) ? EMBED_TRUE : EMBED_FALSE;
    embed_bool b_out = (sb->netif == d_netif) ? EMBED_TRUE : EMBED_FALSE;
    if (a_out != b_out)
    {
        return a_out ? 1 : -1;
    }

    // RFC 6724 sec 5 rule 5.5: "If SA or SA's prefix is assigned by the selected next-hop that will be used to send
    // to D and SB or SB's prefix is assigned by a different next-hop, then prefer SA." RFC 10076 sec 3.2
    // makes this rule "a requirement for all nodes". The flag comes with the candidate, since the table of the
    // routers and their prefixes is in nd6 (RFC 8028 sec 3.1). RFC 8028 sec 3.3: "this selection rule SHOULD be
    // implemented in a host following the recommendation in the previous section."
    *rule = IDEMIP_IP6_SELECT_RULE_5_5;
    if (sa->next_hop != sb->next_hop)
    {
        return sa->next_hop ? 1 : -1;
    }

    // Rule 6: "If Label(SA) = Label(D) and Label(SB) <> Label(D), then prefer SA."
    *rule = 6u;
    embed_u8 dl = ip6_select_label(work, d, d_zone);
    embed_bool a_label = (ip6_select_label(work, sa->addr, sa->zone) == dl) ? EMBED_TRUE : EMBED_FALSE;
    embed_bool b_label = (ip6_select_label(work, sb->addr, sb->zone) == dl) ? EMBED_TRUE : EMBED_FALSE;
    if (a_label != b_label)
    {
        return a_label ? 1 : -1;
    }

    // Rule 7: "If SA is a temporary address and SB is a public address, then prefer SA."
    *rule = 7u;
    if (sa->temporary != sb->temporary)
    {
        return (sa->temporary != ip6_select_public_first(work)) ? 1 : -1;
    }

    // Rule 8: "If CommonPrefixLen(SA, D) > CommonPrefixLen(SB, D), then prefer SA."
    *rule = 8u;
    embed_u8 ac = ip6_select_common_prefix(sa->addr, d);
    embed_u8 bc = ip6_select_common_prefix(sb->addr, d);
    if (ac != bc)
    {
        return (ac > bc) ? 1 : -1;
    }

    // sec 5: "If the eight rules fail to choose a single address, the tiebreaker is
    // implementation-specific." The incumbent keeps the place, so the order the caller added
    // candidates in decides, and the same borrow answers the same way every time.
    *rule = IDEMIP_IP6_SELECT_RULE_NONE;
    return 0;
}

// The front of the sorted candidate list, which sec 5 notes "an implementation need not actually
// sort the set; it need only identify the 'maximum' value". IDEMIP_IP6_SELECT_NONE when the
// candidate set has nothing sec 4 admits for this destination, which sec 6 calls Source(D)
// undefined.
static embed_u8 ip6_select_best_source(embed_u8 *work, const embed_u8 *d, embed_u32 d_zone, embed_u8 d_netif,
                                       embed_u8 *rule)
{
    embed_u8 best = IDEMIP_IP6_SELECT_NONE;
    *rule = IDEMIP_IP6_SELECT_RULE_NONE;
    for (embed_u8 i = 0u; i < IP6_SELECT_SOURCES; i++)
    {
        const Ip6SelectSource *src = IP6_SELECT_SOURCE_AT(work, i);
        if (!src->used || !ip6_select_candidate_ok(src, d, d_zone, d_netif))
        {
            continue;
        }
        if (best == IDEMIP_IP6_SELECT_NONE)
        {
            best = i;
            continue;
        }
        embed_u8 why = IDEMIP_IP6_SELECT_RULE_NONE;
        int order = ip6_select_cmp_source(work, i, best, d, d_zone, d_netif, &why);
        if (order != 0)
        {
            *rule = why; // the rule that decided, whether it moved the front or held it
        }
        if (order > 0)
        {
            best = i;
        }
    }
    return best;
}

// --- RFC 6724 sec 6, the destination rules ---------------------------------

/**
 * One pair-wise comparison of two destinations, DA having appeared before DB in the original list.
 * Positive prefers DA. sec 6: "The pair-wise comparison of destination addresses consists of ten
 * rules, which MUST be applied in order."
 *
 * Rules 2 through 5 and Rule 9 all read Source(D), so a pair in which either side has none skips
 * past them to Rule 8; Rule 1 has already preferred the usable one whenever exactly one is usable.
 */
static int ip6_select_cmp_dest(embed_u8 *work, embed_u8 ia, embed_u8 ib, embed_u8 *rule)
{
    const Ip6SelectDest *da = IP6_SELECT_DEST_AT(work, ia);
    const Ip6SelectDest *db = IP6_SELECT_DEST_AT(work, ib);

    // Rule 1: "If DB is known to be unreachable or if Source(DB) is undefined, then prefer DA."
    *rule = 1u;
    embed_bool a_bad = (da->unreachable || da->source == IDEMIP_IP6_SELECT_NONE) ? EMBED_TRUE : EMBED_FALSE;
    embed_bool b_bad = (db->unreachable || db->source == IDEMIP_IP6_SELECT_NONE) ? EMBED_TRUE : EMBED_FALSE;
    if (a_bad != b_bad)
    {
        return a_bad ? -1 : 1;
    }

    // Rules 2 through 5 and Rule 9 read Source(DA) and Source(DB), which sec 6 makes inapplicable
    // only when "there is no source address available for destination D". The unreachable flag is
    // Rule 1's operand alone, and a tie there is broken by Rule 2 next: "If a rule determines a
    // result, then the remaining rules are not relevant and MUST be ignored."
    // Not measured on the second half: rule 1 above returns when one of the two has a source and the
    // other does not, so by here they either both have one or neither does, and the first test
    // decides it. Both are written because the pair is what sec 6 makes the rules inapplicable for.
    embed_bool sourced = (da->source != IDEMIP_IP6_SELECT_NONE && db->source != IDEMIP_IP6_SELECT_NONE)
                             ? EMBED_TRUE
                             : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
    if (sourced)
    {
        const Ip6SelectSource *sa = IP6_SELECT_SOURCE_AT(work, da->source);
        const Ip6SelectSource *sb = IP6_SELECT_SOURCE_AT(work, db->source);

        // Rule 2: "If Scope(DA) = Scope(Source(DA)) and Scope(DB) <> Scope(Source(DB)), then prefer
        // DA."
        *rule = 2u;
        embed_bool a_match = (ip6_select_scope(da->addr) == ip6_select_scope(sa->addr)) ? EMBED_TRUE : EMBED_FALSE;
        embed_bool b_match = (ip6_select_scope(db->addr) == ip6_select_scope(sb->addr)) ? EMBED_TRUE : EMBED_FALSE;
        if (a_match != b_match)
        {
            return a_match ? 1 : -1;
        }

        // Rule 3: "If Source(DA) is deprecated and Source(DB) is not, then prefer DB."
        *rule = 3u;
        if (sa->deprecated != sb->deprecated)
        {
            return sa->deprecated ? -1 : 1;
        }

        // Rule 4: "If Source(DA) is simultaneously a home address and care-of address and Source(DB)
        // is not, then prefer DA ... If Source(DA) is just a home address and Source(DB) is just a
        // care-of address, then prefer DA."
        *rule = 4u;
        embed_bool a_both = (sa->home && sa->care_of) ? EMBED_TRUE : EMBED_FALSE;
        embed_bool b_both = (sb->home && sb->care_of) ? EMBED_TRUE : EMBED_FALSE;
        if (a_both != b_both)
        {
            return a_both ? 1 : -1;
        }
        if (!a_both)
        {
            // "just a home address" and "just a care-of address" are each written as the pair the words
            // say, and the second half of each pair is not measured: this arm is reached only when
            // neither side is both, so an address that is a home address here is not also a care-of one
            // and the test cannot come out false. a_both and b_both are equal by the return above.
            embed_bool a_home = (sa->home && !sa->care_of) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
            embed_bool b_home = (sb->home && !sb->care_of) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
            embed_bool a_care = (sa->care_of && !sa->home) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
            embed_bool b_care = (sb->care_of && !sb->home) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
            if (a_home && b_care)
            {
                return 1;
            }
            if (b_home && a_care)
            {
                return -1;
            }
        }

        // Rule 5: "If Label(Source(DA)) = Label(DA) and Label(Source(DB)) <> Label(DB), then prefer
        // DA."
        *rule = 5u;
        embed_bool a_label = (ip6_select_label(work, sa->addr, sa->zone) == ip6_select_label(work, da->addr, da->zone))
                                 ? EMBED_TRUE
                                 : EMBED_FALSE;
        embed_bool b_label = (ip6_select_label(work, sb->addr, sb->zone) == ip6_select_label(work, db->addr, db->zone))
                                 ? EMBED_TRUE
                                 : EMBED_FALSE;
        if (a_label != b_label)
        {
            return a_label ? 1 : -1;
        }
    }

    // Rule 6: "If Precedence(DA) > Precedence(DB), then prefer DA."
    *rule = 6u;
    embed_u8 ap = ip6_select_precedence(work, da->addr, da->zone);
    embed_u8 bp = ip6_select_precedence(work, db->addr, db->zone);
    if (ap != bp)
    {
        return (ap > bp) ? 1 : -1;
    }

    // Rule 7: "If DA is reached via an encapsulating transition mechanism (e.g., IPv6 in IPv4) and
    // DB is not, then prefer DB."
    *rule = 7u;
    if (da->encapsulated != db->encapsulated)
    {
        return da->encapsulated ? -1 : 1;
    }

    // Rule 8: "If Scope(DA) < Scope(DB), then prefer DA."
    *rule = 8u;
    IdemIpIp6Scope as = ip6_select_scope(da->addr);
    IdemIpIp6Scope bs = ip6_select_scope(db->addr);
    if (as != bs)
    {
        return (as < bs) ? 1 : -1;
    }

    // Rule 9: "When DA and DB belong to the same address family (both are IPv6 or both are IPv4):
    // If CommonPrefixLen(Source(DA), DA) > CommonPrefixLen(Source(DB), DB), then prefer DA."
    *rule = 9u;
    // The sourced half is not measured on its false arm from here: sec 6 states rule 9 over
    // CommonPrefixLen(Source(D), D), so it needs both, and a pair with neither has already fallen to
    // rule 10 below without anything between them deciding. It is written because the rule reads
    // Source(D) and the pair may not have one.
    if (sourced && ip6_select_is_v4(da->addr) == ip6_select_is_v4(db->addr)) // GCOVR_EXCL_BR_LINE
    {
        embed_u8 ac = ip6_select_common_prefix(IP6_SELECT_SOURCE_AT(work, da->source)->addr, da->addr);
        embed_u8 bc = ip6_select_common_prefix(IP6_SELECT_SOURCE_AT(work, db->source)->addr, db->addr);
        if (ac != bc)
        {
            return (ac > bc) ? 1 : -1;
        }
    }

    // Rule 10: "If DA preceded DB in the original list, prefer DA."
    *rule = 10u;
    return (ia < ib) ? 1 : -1;
}

// --- the entries -----------------------------------------------------------

// Loads the sec 2.1 default table, which the section makes the behavior of an unconfigured
// implementation: "If an implementation is not configurable or has not been configured, then it
// SHOULD operate according to the algorithms specified here in conjunction with the following
// default policy table".
void idemip_ip6_select_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IP6_SELECT_OFF_CTX, .val = 0,
               .bytes = IP6_SELECT_STATE_BYTES);
    Ip6SelectCtx *ctx = IP6_SELECT_CTX(work);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SELECT_DEFAULT_POLICIES; i++)
    {
        Ip6SelectPolicy *row = IP6_SELECT_POLICY_AT(work, i);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = row->prefix, .at = ip6_select_default_policy[i].prefix,
                   .size = IDEMIP_IP6_ADDR_LEN);
        row->zone = IDEMIP_IP6_ZONE_DEFAULT;
        row->prefix_len = ip6_select_default_policy[i].prefix_len;
        row->precedence = ip6_select_default_policy[i].precedence;
        row->label = ip6_select_default_policy[i].label;
        row->used = EMBED_TRUE;
    }
    ctx->policies = (embed_u8)IDEMIP_IP6_SELECT_DEFAULT_POLICIES;
    ctx->ready = IP6_SELECT_READY;
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    io->status = IDEMIP_OK;
    io->policies = ctx->policies;
    io->sources = 0u;
    io->dests = 0u;
    io->sorted = EMBED_FALSE;
}

// Puts one row in the table, over the row with the same prefix, length and zone if there is one. It returns the row, or
// IDEMIP_IP6_SELECT_NONE with no row left.
static embed_u8 ip6_select_row_put(embed_u8 *work, const Ip6SelectPolicyArgs *a)
{
    Ip6SelectCtx *ctx = IP6_SELECT_CTX(work);
    embed_u8 slot = IDEMIP_IP6_SELECT_NONE;
    for (embed_u8 i = 0u; i < IP6_SELECT_POLICIES; i++)
    {
        const Ip6SelectPolicy *row = IP6_SELECT_POLICY_AT(work, i);
        if (row->used && row->prefix_len == a->prefix_len && row->zone == a->zone &&
            idemip_bytes_eq(row->prefix, a->prefix, IDEMIP_IP6_ADDR_LEN))
        {
            slot = i;
            break;
        }
        if (!row->used && slot == IDEMIP_IP6_SELECT_NONE)
        {
            slot = i;
        }
    }
    if (slot == IDEMIP_IP6_SELECT_NONE)
    {
        return slot;
    }
    Ip6SelectPolicy *row = IP6_SELECT_POLICY_AT(work, slot);
    if (!row->used)
    {
        ctx->policies = (embed_u8)(ctx->policies + 1u);
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = row->prefix, .at = a->prefix, .size = IDEMIP_IP6_ADDR_LEN);
    row->zone = a->zone;
    row->prefix_len = a->prefix_len;
    row->precedence = a->precedence;
    row->label = a->label;
    row->used = EMBED_TRUE;
    row->learned = EMBED_FALSE;
    IP6_SELECT_IO(work)->policies = ctx->policies;
    return slot;
}

// A row whose prefix and length already sit in the table is overwritten, so a caller reconfigures
// one of sec 2.1's defaults rather than adding a second row that shadows it. A table with no free
// row is ERR: nothing frees one on a later tick, so the same call would fail the same way.
//
// RFC 6724 sec 2: "The policy override consists of the following set of state, which SHOULD be configurable"
// RFC 6724 sec 2.1: "IPv6 implementations SHOULD support configurable address selection via a mechanism at least as
// powerful as the policy tables defined here."
void idemip_ip6_select_policy_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_IP6_SELECT_NONE;
    if (IP6_SELECT_CTX(work)->ready != IP6_SELECT_READY || io->policy_args.prefix == EMBED_NULL ||
        io->policy_args.prefix_len > IDEMIP_IP6_ADDR_BITS)
    {
        return;
    }
    io->index = ip6_select_row_put(work, &io->policy_args);
    if (io->index != IDEMIP_IP6_SELECT_NONE)
    {
        io->status = IDEMIP_OK;
    }
}

#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
// Whether the table has a row of this prefix and this length, with whatever values.
static embed_bool ip6_select_is_configured(embed_u8 *work, const embed_u8 *prefix, embed_u8 len)
{
    for (embed_u8 i = 0u; i < IP6_SELECT_POLICIES; i++)
    {
        const Ip6SelectPolicy *const row = IP6_SELECT_POLICY_AT(work, i);
        if (row->used && row->prefix_len == len && idemip_ip6_addr_prefix_eq(row->prefix, prefix, len))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}
#endif

// RFC 10076 sec 3.3. Rule 1 ignores what a SNAC router advertised. Rule 3 takes a route of /40 or longer, and "RIOs for
// shorter prefixes MUST NOT be used". Rules 4 and 5 take the /48 of another prefix or of an address, when it is "not
// already in the node's known-local ULA list". The order of the calls has no effect on a lookup: two rows that cover
// one address have the same precedence and the same label. A full table is ERR, as for policy_set.
//
// RFC 6724 sec 2.1: "Any such rows automatically added by the implementation as a result of address acquisition MUST
// NOT override a row for the same prefix configured via other means."
//
// RFC 6724 sec 2.1: "An implementation SHOULD provide a means (the Automatic Row Additions flag) for an administrator
// to disable automatic row additions."
// RFC 10076 sec 3.3: "is set MUST be ignored when considering the following rules."
// RFC 10076 sec 3.3: "RIOs within fd00::/8 that are of length /40 or longer MUST be added to the known-local ULA list."
// RFC 10076 sec 3.3: "RIOs for shorter prefixes MUST NOT be used to insert known-local ULA entries in the address
// selection policy table" RFC 10076 sec 3.3: "When inserting known-local ULA entries into the policy table, they MUST
// have a label of 14 (rather than the default ULA label of 13) and a precedence of 45." RFC 10076 sec 3.3: "it MUST
// default to on, but a mechanism SHOULD be supported to administratively toggle the behavior off and on."
void idemip_ip6_select_known_local_add(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_IP6_SELECT_NONE;
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
    const Ip6SelectLocalArgs *a = &io->local_args;
    if (IP6_SELECT_CTX(work)->ready != IP6_SELECT_READY || a->prefix == EMBED_NULL ||
        a->prefix_len > IDEMIP_IP6_ADDR_BITS)
    {
        return;
    }
    const embed_u8 len = a->route ? a->prefix_len : (embed_u8)IDEMIP_IP6_SELECT_LOCAL_LEN;
    if (io->known_local_off || a->snac || !ip6_select_is_ula(a->prefix) || len < IDEMIP_IP6_SELECT_LOCAL_ROUTE_MIN)
    {
        io->status = IDEMIP_OK;
        return;
    }
    const embed_u8 held = ip6_select_policy_find(work, a->prefix, IDEMIP_IP6_ZONE_DEFAULT);
    // Not measured where no row matches, for the reason written at ip6_select_rank.
    if (held != IDEMIP_IP6_SELECT_NONE) // GCOVR_EXCL_BR_LINE
    {
        const Ip6SelectPolicy *row = IP6_SELECT_POLICY_AT(work, held);
        if (row->label == IDEMIP_IP6_SELECT_LOCAL_LABEL && row->prefix_len <= len)
        {
            io->status = IDEMIP_OK;
            return;
        }
    }
    if (ip6_select_is_configured(work, a->prefix, len))
    {
        io->status = IDEMIP_OK;
        return;
    }
    const Ip6SelectPolicyArgs row = {.prefix = a->prefix,
                                     .zone = IDEMIP_IP6_ZONE_DEFAULT,
                                     .prefix_len = len,
                                     .precedence = IDEMIP_IP6_SELECT_LOCAL_PRECEDENCE,
                                     .label = IDEMIP_IP6_SELECT_LOCAL_LABEL};
    io->index = ip6_select_row_put(work, &row);
    if (io->index != IDEMIP_IP6_SELECT_NONE)
    {
        IP6_SELECT_POLICY_AT(work, io->index)->learned = a->learned;
        io->status = IDEMIP_OK;
    }
#endif
}

// RFC 6724 sec 6: "To find the attributes of an IPv4 address in the policy table, the IPv4 address MUST be represented
// as an IPv4-mapped address."
// RFC 10076 sec 3.3: "Mechanisms and techniques used to display a node's current policy table MUST show all currently
// inserted known-local ULA prefixes."
void idemip_ip6_select_policy_lookup(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    io->status = IDEMIP_ERR;
    io->found = EMBED_FALSE;
    io->index = IDEMIP_IP6_SELECT_NONE;
    io->precedence = 0u;
    io->label = IDEMIP_IP6_SELECT_NONE;
    io->prefix_len = 0u;
    const embed_u8 *addr = io->query_args.addr;
    if (IP6_SELECT_CTX(work)->ready != IP6_SELECT_READY || addr == EMBED_NULL)
    {
        return;
    }
    const Ip6SelectRank rank = ip6_select_rank(work, addr, io->query_args.zone);
    io->found = rank.found;
    io->index = rank.row;
    io->precedence = rank.precedence;
    io->label = rank.label;
    io->prefix_len = rank.prefix_len;
    io->status = IDEMIP_OK;
}

void idemip_ip6_select_scope_of(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    io->status = IDEMIP_ERR;
    io->scope = IDEMIP_IP6_SCOPE_RESERVED;
    const embed_u8 *addr = io->query_args.addr;
    if (IP6_SELECT_CTX(work)->ready != IP6_SELECT_READY || addr == EMBED_NULL)
    {
        return;
    }
    io->scope = ip6_select_scope(addr);
    io->status = IDEMIP_OK;
}

void idemip_ip6_select_common_prefix_entry(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    io->status = IDEMIP_ERR;
    io->common = 0u;
    if (IP6_SELECT_CTX(work)->ready != IP6_SELECT_READY || io->query_args.addr == EMBED_NULL ||
        io->query_args.peer == EMBED_NULL)
    {
        return;
    }
    io->common = ip6_select_common_prefix(io->query_args.addr, io->query_args.peer);
    io->status = IDEMIP_OK;
}

// RFC 6724 sec 4 has a candidate set for each destination, so the set of the one before goes. So do the prefixes that
// the routers advertised at that time.
//
// RFC 10076 sec 3.3: "Entries MUST be removed from the known-local ULA list and the Policy Table when the announced
// RIOs or PIOs become invalid, or an interface address is removed, and there is no covering RIO or PIO."
void idemip_ip6_select_source_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *const io = IP6_SELECT_IO(work);
    Ip6SelectCtx *const ctx = IP6_SELECT_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != IP6_SELECT_READY)
    {
        return;
    }
    mmgr_buf_zero(work + IDEMIP_IP6_SELECT_OFF_SOURCES,
                  (embed_word)IDEMIP_IP6_SELECT_OFF_DESTS - IDEMIP_IP6_SELECT_OFF_SOURCES);
#if IDEMIP_ENABLE_IP6_KNOWN_LOCAL
    for (embed_u8 i = 0u; i < IP6_SELECT_POLICIES; i++)
    {
        Ip6SelectPolicy *const row = IP6_SELECT_POLICY_AT(work, i);
        if (row->learned)
        {
            mmgr_buf_zero(row, EMBED_SIZEOF(*row));
            ctx->policies = (embed_u8)(ctx->policies - 1u);
        }
    }
    io->policies = ctx->policies;
#endif
    ctx->sources = 0u;
    ctx->sorted = EMBED_FALSE;
    io->sources = 0u;
    io->sorted = EMBED_FALSE;
    io->status = IDEMIP_OK;
}

// Drop each destination.
void idemip_ip6_select_dest_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *const io = IP6_SELECT_IO(work);
    Ip6SelectCtx *const ctx = IP6_SELECT_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != IP6_SELECT_READY)
    {
        return;
    }
    mmgr_buf_zero(work + IDEMIP_IP6_SELECT_OFF_DESTS,
                  (embed_word)IDEMIP_IP6_SELECT_OFF_POLICIES - IDEMIP_IP6_SELECT_OFF_DESTS);
    ctx->dests = 0u;
    ctx->sorted = EMBED_FALSE;
    io->dests = 0u;
    io->sorted = EMBED_FALSE;
    io->status = IDEMIP_OK;
}

// RFC 6724 sec 4: "In any case, multicast addresses and the unspecified address MUST NOT be included
// in a candidate set." Both are ERR, since no later call makes either eligible. A full candidate set
// is ERR for the same reason: only clear empties it.
//
// RFC 6724 sec 3.2: "IPv4 addresses MUST be treated as having 'preferred' (in the RFC 4862 sense) configuration
// status." RFC 6724 sec 3.3: "IPv4-compatible, IPv4-mapped, and IPv4-converted addresses MUST be treated as having
// 'preferred' (in the RFC 4862 sense) configuration status." RFC 6724 sec 3.4: "The loopback address MUST be treated as
// having link-local scope (Section 4 of [RFC4007]) and 'preferred' (in the RFC 4862 sense) configuration status." RFC
// 6724 sec 3.4: "NSAP addresses and other addresses with as-yet-undefined format prefixes MUST be treated as having
// global scope and 'preferred' (in the RFC 4862) configuration status."
void idemip_ip6_select_source_add(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    Ip6SelectCtx *ctx = IP6_SELECT_CTX(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_IP6_SELECT_NONE;
    const embed_u8 *addr = io->source_args.addr;
    if (ctx->ready != IP6_SELECT_READY || addr == EMBED_NULL || ctx->sources >= IP6_SELECT_SOURCES)
    {
        return;
    }
    IdemIpIp6Type type = idemip_ip6_addr_type(addr);
    if (type == IDEMIP_IP6_TYPE_MULTICAST || type == IDEMIP_IP6_TYPE_UNSPECIFIED)
    {
        return;
    }
    Ip6SelectSource *src = IP6_SELECT_SOURCE_AT(work, ctx->sources);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = src->addr, .at = addr, .size = IDEMIP_IP6_ADDR_LEN);
    src->zone = io->source_args.zone;
    src->netif = io->source_args.netif;
    src->deprecated = (embed_bool)(io->source_args.deprecated && !ip6_select_is_lasting(addr));
    src->temporary = io->source_args.temporary;
    src->home = io->source_args.home;
    src->care_of = io->source_args.care_of;
    src->next_hop = io->source_args.next_hop;
    src->snac = io->source_args.snac;
    src->used = EMBED_TRUE;
    io->index = ctx->sources;
    ctx->sources = (embed_u8)(ctx->sources + 1u);
    ctx->sorted = EMBED_FALSE;
    io->sources = ctx->sources;
    io->sorted = EMBED_FALSE;
    io->status = IDEMIP_OK;
}

// The list keeps the order it was added in, which is the "original list" sec 6 Rule 10 falls back
// to. A full list is ERR: only clear empties it.
void idemip_ip6_select_dest_add(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    Ip6SelectCtx *ctx = IP6_SELECT_CTX(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_IP6_SELECT_NONE;
    const embed_u8 *addr = io->dest_args.addr;
    if (ctx->ready != IP6_SELECT_READY || addr == EMBED_NULL || ctx->dests >= IP6_SELECT_DESTS)
    {
        return;
    }
    Ip6SelectDest *dst = IP6_SELECT_DEST_AT(work, ctx->dests);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dst->addr, .at = addr, .size = IDEMIP_IP6_ADDR_LEN);
    dst->zone = io->dest_args.zone;
    dst->netif = io->dest_args.netif;
    dst->source = IDEMIP_IP6_SELECT_NONE;
    dst->unreachable = io->dest_args.unreachable;
    dst->encapsulated = io->dest_args.encapsulated;
    dst->used = EMBED_TRUE;
    io->index = ctx->dests;
    ctx->dests = (embed_u8)(ctx->dests + 1u);
    ctx->sorted = EMBED_FALSE;
    io->dests = ctx->dests;
    io->sorted = EMBED_FALSE;
    io->status = IDEMIP_OK;
}

// A destination with no eligible candidate is sec 6's "Source(D) is undefined", which is an answer
// rather than a fault: the call reports OK with found clear.
void idemip_ip6_select_source_select(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    io->status = IDEMIP_ERR;
    io->found = EMBED_FALSE;
    io->source = EMBED_NULL;
    io->source_zone = IDEMIP_IP6_ZONE_DEFAULT;
    io->index = IDEMIP_IP6_SELECT_NONE;
    io->rule = IDEMIP_IP6_SELECT_RULE_NONE;
    io->netif = 0u;
    const embed_u8 *d = io->query_args.addr;
    if (IP6_SELECT_CTX(work)->ready != IP6_SELECT_READY || d == EMBED_NULL)
    {
        return;
    }
    embed_u8 rule = IDEMIP_IP6_SELECT_RULE_NONE;
    embed_u8 best = ip6_select_best_source(work, d, io->query_args.zone, io->query_args.netif, &rule);
    if (best != IDEMIP_IP6_SELECT_NONE)
    {
        const Ip6SelectSource *src = IP6_SELECT_SOURCE_AT(work, best);
        io->found = EMBED_TRUE;
        io->index = best;
        io->source = src->addr;
        io->source_zone = src->zone;
        io->netif = src->netif;
        io->rule = rule;
    }
    io->status = IDEMIP_OK;
}

// sec 6 runs the source algorithm per destination first, then orders the list. A selection sort over
// the order region walks a fixed count of pairs and moves no entry, so the destinations keep the
// original positions Rule 10 compares.
void idemip_ip6_select_dest_sort(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    Ip6SelectCtx *ctx = IP6_SELECT_CTX(work);
    io->status = IDEMIP_ERR;
    io->sorted = EMBED_FALSE;
    if (ctx->ready != IP6_SELECT_READY)
    {
        return;
    }
    embed_u8 *order = IP6_SELECT_ORDER(work);
    for (embed_u8 i = 0u; i < ctx->dests; i++)
    {
        Ip6SelectDest *dst = IP6_SELECT_DEST_AT(work, i);
        embed_u8 rule = IDEMIP_IP6_SELECT_RULE_NONE;
        dst->source = ip6_select_best_source(work, dst->addr, dst->zone, dst->netif, &rule);
        order[i] = i;
    }
    for (embed_u8 i = 0u; i < ctx->dests; i++)
    {
        embed_u8 best = i;
        for (embed_u8 j = (embed_u8)(i + 1u); j < ctx->dests; j++)
        {
            embed_u8 rule = IDEMIP_IP6_SELECT_RULE_NONE;
            if (ip6_select_cmp_dest(work, order[j], order[best], &rule) > 0)
            {
                best = j;
            }
        }
        embed_u8 swap = order[i];
        order[i] = order[best];
        order[best] = swap;
    }
    ctx->sorted = EMBED_TRUE;
    io->dests = ctx->dests;
    io->sorted = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// Reads one place of the sorted list. A list no sort has run over, and a place past its end, are
// both ERR: neither becomes readable on a later tick without a call the caller makes.
void idemip_ip6_select_dest_at(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SelectIo *io = IP6_SELECT_IO(work);
    const Ip6SelectCtx *ctx = IP6_SELECT_CTX(work);
    io->status = IDEMIP_ERR;
    io->dest = EMBED_NULL;
    io->source = EMBED_NULL;
    io->dest_zone = IDEMIP_IP6_ZONE_DEFAULT;
    io->source_zone = IDEMIP_IP6_ZONE_DEFAULT;
    io->index = IDEMIP_IP6_SELECT_NONE;
    io->found = EMBED_FALSE;
    if (ctx->ready != IP6_SELECT_READY || !ctx->sorted || io->query_args.index >= ctx->dests)
    {
        return;
    }
    embed_u8 which = IP6_SELECT_ORDER(work)[io->query_args.index];
    const Ip6SelectDest *dst = IP6_SELECT_DEST_AT(work, which);
    io->index = which;
    io->dest = dst->addr;
    io->dest_zone = dst->zone;
    io->netif = dst->netif;
    if (dst->source != IDEMIP_IP6_SELECT_NONE)
    {
        const Ip6SelectSource *src = IP6_SELECT_SOURCE_AT(work, dst->source);
        io->source = src->addr;
        io->source_zone = src->zone;
        io->found = EMBED_TRUE;
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
