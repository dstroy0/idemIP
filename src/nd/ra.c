// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ra.c
 * @brief The timers of RFC 4861 sec 6.2, the messages they send, and the items that the messages carry.
 *
 * Each entry point is a function of its borrow alone: the operand block, the context and the list.
 */

#include "src/idemip_config.h"

#include "endian/endian.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6_defines.h"
#include "src/ms.h"
#include "src/nd/dnssl.h"
#include "src/nd/nat64.h"
#include "src/nd/ra.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_ND6_ROUTER

#include "src/nd/rdnss.h"

EMBED_BEGIN_DECLS

// The state of a slot.
#define RA_FREE 0u
#define RA_LIVE 1u
#define RA_STALE 2u ///< it goes out with a lifetime of 0

// One item.
typedef struct
{
    embed_stored_u64 valid_at;     ///< when its lifetime ends, for an item that counts
    embed_stored_u64 preferred_at; ///< when its preferred lifetime ends, for an item that counts
    embed_stored_u64 held_until;   ///< the latest time at which a host can still hold it
    embed_u32 valid_s;
    embed_u32 preferred_s;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN]; ///< with zeros past its length
    embed_u8 kind;
    embed_u8 len;
    embed_u8 flags; ///< the flags octet of the option
    embed_u8 state;
    embed_bool counts;
    embed_u8 pad[(1u << IDEMIP_RA_ITEM_SHIFT) - ((3u * EMBED_SIZEOF(IdemIpMs)) + (2u * EMBED_SIZEOF(embed_u32)) +
                                                 IDEMIP_IP6_ADDR_LEN + 4u + EMBED_SIZEOF(embed_bool))];
} RaItem;

typedef struct
{
    const IdemIpRaCfg *cfg; ///< EMBED_NULL in a borrow with no bind
    embed_stored_u64 now_ms;
    embed_stored_u64 next_ms; ///< when the next message is due
    embed_stored_u64 last_ms; ///< when the last one was due
    embed_u32 tick_ms;
    embed_u32 tick_hi;
    IdemIpRaState state;
    embed_u8 left;   ///< the initial or the final messages still to send
    embed_u8 cursor; ///< where the build is: 0 is the header options, and each other value is a slot and 1
    embed_u8 told;   ///< who has a message of this router, of the RA_TOLD bits
    embed_bool owed;
    embed_bool edge; ///< the rules of RFC 7084 for the Router Lifetime
    embed_bool open; ///< with them, this router has a default router
    embed_u32 ready;
} RaCtx;

#define RA_TOLD_GROUP 1u
#define RA_TOLD_HOST 2u

#if IDEMIP_ENABLE_RA_UNICAST
// The state of a unicast answer.
#define RA_ANSWER_FREE 0u
#define RA_ANSWER_WAITS 1u
#define RA_ANSWER_GOES 2u ///< the message that a build writes is this answer

// One host that has a unicast answer.
typedef struct
{
    embed_stored_u64 at; ///< when the answer is due
    embed_u8 host[IDEMIP_IP6_ADDR_LEN];
    embed_u8 state;
    embed_u8 pad[(1u << IDEMIP_RA_ANSWER_SHIFT) - (EMBED_SIZEOF(IdemIpMs) + IDEMIP_IP6_ADDR_LEN + 1u)];
} RaAnswer;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(RaAnswer) == (1u << IDEMIP_RA_ANSWER_SHIFT),
                    "an answer must be 1 << IDEMIP_RA_ANSWER_SHIFT wide");
#endif

IDEMIP_ASSERT_REGION(IDEMIP_RA_OFF_CTX, EMBED_SIZEOF(RaCtx), IDEMIP_RA_OFF_ITEMS, "ra's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(RaItem) == (1u << IDEMIP_RA_ITEM_SHIFT),
                    "an item must be 1 << IDEMIP_RA_ITEM_SHIFT wide");
EMBED_STATIC_ASSERT(IDEMIP_RA_OFF_END <= IDEMIP_RA_BORROW,
                    "IDEMIP_RA_BORROW is short of the map - raise IDEMIP_RA_CTX_BYTES in idemip_config.h");

#define RA_IO(w) IDEMIP_RA_IO(w)
#define RA_CTX(w) ((RaCtx *)(void *)((w) + IDEMIP_RA_OFF_CTX))

// The mark that bind leaves. A borrow of other octets does not have it.
#define RA_READY 0x52414456u
#define RA_AT(w, i) ((RaItem *)(void *)((w) + IDEMIP_RA_OFF_ITEMS + ((embed_word)(i) << IDEMIP_RA_ITEM_SHIFT)))
#define RA_SLOTS ((embed_u8)IDEMIP_RA_ITEMS)
#define RA_ANSWER_AT(w, i)                                                                                             \
    ((RaAnswer *)(void *)((w) + IDEMIP_RA_OFF_ANSWERS + ((embed_word)(i) << IDEMIP_RA_ANSWER_SHIFT)))
#define RA_ANSWERS ((embed_u8)IDEMIP_RA_ANSWERS)

// The octets of each option.
#define RA_SEARCH_HEAD 8u ///< the octets of a DNSSL option ahead of its names
#define RA_SLLA_BYTES 8u
#define RA_MTU_BYTES 8u
#define RA_PREFIX_BYTES 32u
#define RA_DNS_BYTES 24u

// The skew that sec 6.2.7 allows between two lifetimes that run down in real time.
#define RA_SKEW_S 60u

// A Scaled Lifetime of RFC 8781 sec 4 is 13 bits of 8 seconds.
#define RA_SCALED_MAX_S 65528u

static const embed_u8 ra_all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                           0u,    0u,    0u, 0u, 0u, 0u, 0u, 1u};

// The prefix lengths of RFC 6052 sec 2.2, in the order of the RFC 8781 sec 4 Prefix Length Code.
#define RA_CODES 6u
static const embed_u8 ra_code_len[RA_CODES] = {96u, 64u, 56u, 48u, 40u, 32u};

// --- the clock ---------------------------------------------------------------

static IdemIpMs ra_get(const embed_stored_u64 *stored)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = stored);
}

static void ra_set(embed_stored_u64 *stored, IdemIpMs count)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = stored, .count = count);
}

static IdemIpMs ra_now(embed_u8 *work)
{
    RaCtx *const ctx = RA_CTX(work);
    ra_set(&ctx->now_ms, idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, RA_IO(work)->time_args.now_ms));
    return ra_get(&ctx->now_ms);
}

// The whole seconds of a span, with no divide. 134217 / 2^24 is a little less than 1 / 125, so no step goes past the
// result, and each step takes off all but a few parts in a million of the rest.
static embed_u32 ra_seconds(IdemIpMs elapsed)
{
    IdemIpMs rest = elapsed;
    IdemIpMs seconds = 0u;
    while (rest >= 1000u)
    {
        const IdemIpMs part = ((rest >> 3u) * 134217u) >> 24u;
        const IdemIpMs step = (part != 0u) ? part : 1u;
        seconds += step;
        rest -= step * 1000u;
    }
    // Explicit cast narrows the count: a lifetime is a 32-bit number of seconds.
    return (embed_u32)seconds;
}

// A value from 0 to @p range. The product of two 32-bit numbers fits 64 bits.
static embed_u32 ra_draw(embed_u32 rand, embed_u32 range)
{
    // Explicit casts widen for the product, and narrow its high half.
    return (embed_u32)(((embed_u64)rand * ((embed_u64)range + 1u)) >> 32u);
}

// --- the configuration ---------------------------------------------------------

static embed_u32 ra_max_interval_s(const IdemIpRaCfg *cfg)
{
    return (cfg->max_interval_s != 0u) ? cfg->max_interval_s : IDEMIP_RA_MAX_INTERVAL_DEFAULT_S;
}

// RFC 4861 sec 6.2.1: the default MinRtrAdvInterval is "0.33 * MaxRtrAdvInterval If MaxRtrAdvInterval >= 9 seconds;
// otherwise, the Default is MaxRtrAdvInterval." RFC 4861 erratum 3154 makes the last 0.75 * MaxRtrAdvInterval, the most
// that the variable can be. 338 / 1024 is the first factor, and the result is 3 at least.
static embed_u32 ra_min_interval_s(const IdemIpRaCfg *cfg)
{
    const embed_u32 max_s = ra_max_interval_s(cfg);
    if (cfg->min_interval_s != 0u)
    {
        return cfg->min_interval_s;
    }
    const embed_u32 third = (max_s * 338u) >> 10u;
    if (max_s < 9u)
    {
        return (max_s * 3u) >> 2u;
    }
    return (third < IDEMIP_RA_MIN_INTERVAL_LEAST_S) ? IDEMIP_RA_MIN_INTERVAL_LEAST_S : third;
}

static embed_bool ra_link_local(const embed_u8 *addr)
{
    return (embed_bool)(addr[0] == 0xFEu && (addr[1] & 0xC0u) == 0x80u);
}

// The octets of the option of the search list, and 0 with no list. RFC 8106 sec 5.2: "the size of this field MUST be a
// multiple of 8 octets".
static embed_word ra_search_bytes(const IdemIpRaCfg *cfg)
{
    // Explicit cast narrows a length of 2040 octets at most: the option has its length in one octet.
    return (embed_word)((cfg->search_len != 0u) ? (((RA_SEARCH_HEAD + cfg->search_len + 7u) >> 3) << 3) : 0u);
}

// Whether the search list is one or more whole names. A name of no label is the padding of the option, so it is none.
//
// RFC 8106 sec 5.2: "One or more domain names of the DNSSL that MUST be encoded as described in Section 3.1 of
// [RFC1035]." RFC 8106 sec 5.2: "the domain names MUST NOT be encoded in the compressed form described in Section 4.1.4
// of [RFC1035]."
static embed_bool ra_search_ok(const IdemIpRaCfg *cfg)
{
    if (cfg->search_len == 0u)
    {
        return EMBED_TRUE;
    }
    embed_bool ok = (embed_bool)(IDEMIP_ENABLE_RA_SEARCH_LIST && cfg->search != EMBED_NULL &&
                                 cfg->search_len <= IDEMIP_RA_OPTIONS_BYTES &&
                                 cfg->options_len + ra_search_bytes(cfg) <= IDEMIP_RA_OPTIONS_BYTES);
    for (embed_word at = 0u; ok && at < cfg->search_len;)
    {
        const embed_word len = idemip_dnssl_name_len(cfg->search + at, cfg->search_len - at);
        ok = (embed_bool)(len != 0u);
        at += len;
    }
    return ok;
}

// The bounds of RFC 4861 sec 6.2.1, with those that RFC 8319 sec 4 raises to 65535. RFC 8200 sec 5 has no link with an
// MTU under 1280.
//
// RFC 4191 sec 2.1: "10 Reserved - MUST NOT be sent"
// RFC 4861 sec 6.2.1: "MUST be no less than 4 seconds and no greater than 1800 seconds."
// RFC 4861 sec 6.2.1: "MUST be no less than 3 seconds and no greater than .75 * MaxRtrAdvInterval."
// RFC 4861 sec 6.2.1: "MUST be no greater than 3,600,000 milliseconds (1 hour)."
// RFC 4861 sec 6.2.1: "MUST be either zero or between MaxRtrAdvInterval and 9000 seconds."
//
// RFC 8319 sec 3: "AdvDefaultLifetime MUST be set to a value greater than or equal to the selected MaxRtrAdvInterval."
static embed_bool ra_cfg_ok(const IdemIpRaCfg *cfg)
{
    if (cfg == EMBED_NULL || cfg->options_len > IDEMIP_RA_OPTIONS_BYTES)
    {
        return EMBED_FALSE;
    }
    const embed_u32 max_s = ra_max_interval_s(cfg);
    const embed_u32 min_s = cfg->min_interval_s;
    const embed_bool interval =
        (embed_bool)(max_s >= IDEMIP_RA_MAX_INTERVAL_LEAST_S &&
                     (min_s == 0u || (min_s >= IDEMIP_RA_MIN_INTERVAL_LEAST_S && (min_s << 2u) <= max_s * 3u)));
    const embed_bool lifetime = (embed_bool)(cfg->lifetime_s == 0u || cfg->lifetime_s >= max_s);
    const embed_bool fields =
        (embed_bool)(cfg->reachable_ms <= IDEMIP_RA_REACHABLE_MAX_MS &&
                     (cfg->mtu == 0u || cfg->mtu >= IDEMIP_IPV6_MIN_MTU) && cfg->preference <= IDEMIP_ICMP6_PRF_LOW &&
                     cfg->preference != IDEMIP_ICMP6_PRF_RESERVED);
    const embed_bool options =
        (embed_bool)(cfg->options_len == 0u ||
                     (cfg->options != EMBED_NULL && icmp6_nd_opt.ok(cfg->options, cfg->options_len)));
    return (embed_bool)(interval && lifetime && fields && options && ra_search_ok(cfg));
}

// --- the schedule --------------------------------------------------------------

// RFC 4861 sec 6.2.4: the interval is "a uniformly distributed random value between the interface's configured
// MinRtrAdvInterval and MaxRtrAdvInterval". For the initial messages, "if the randomly chosen interval is greater than
// MAX_INITIAL_RTR_ADVERT_INTERVAL, the timer SHOULD be set to MAX_INITIAL_RTR_ADVERT_INTERVAL instead."
//
// RFC 4861 sec 6.2.6: "unsolicited multicast advertisements MUST NOT be sent more frequently than indicated by
// MinRtrAdvInterval."
static embed_u32 ra_interval_ms(const RaCtx *ctx, embed_u32 rand)
{
    const embed_u32 min_ms = ra_min_interval_s(ctx->cfg) * 1000u;
    const embed_u32 max_ms = ra_max_interval_s(ctx->cfg) * 1000u;
    const embed_u32 interval = min_ms + ra_draw(rand, max_ms - min_ms);
    return (ctx->left != 0u && interval > IDEMIP_RA_INITIAL_INTERVAL_MS) ? IDEMIP_RA_INITIAL_INTERVAL_MS : interval;
}

// sec 6.2.4, after a change of what the messages say: "the router MAY transmit up to MAX_INITIAL_RTR_ADVERTISEMENTS
// unsolicited advertisements, using the same rules as when an interface becomes an advertising interface."
static void ra_hurry(RaCtx *ctx, embed_u32 rand)
{
    if (ctx->state != IDEMIP_RA_ADVERTISING)
    {
        return;
    }
    ctx->left = IDEMIP_RA_INITIAL_COUNT;
    const IdemIpMs at = ra_get(&ctx->now_ms) + ra_interval_ms(ctx, rand);
    if (at < ra_get(&ctx->next_ms))
    {
        ra_set(&ctx->next_ms, at);
    }
}

// The earliest time of the next message to the group, for one that is not on the interval timer. RFC 4861 sec 6.2.6 has
// them "MUST be rate limited to no more than one advertisement every MIN_DELAY_BETWEEN_RAS seconds."
static IdemIpMs ra_group_from(const RaCtx *ctx, IdemIpMs now)
{
    const IdemIpMs after = ra_get(&ctx->last_ms) + IDEMIP_RA_MIN_DELAY_MS;
    return ((ctx->told & RA_TOLD_GROUP) != 0u && after > now) ? after : now;
}

// --- the unicast answers -------------------------------------------------------

#if IDEMIP_ENABLE_RA_UNICAST

static void ra_answers_clear(embed_u8 *work)
{
    mmgr_buf_zero(work + IDEMIP_RA_OFF_ANSWERS, (embed_word)RA_ANSWERS << IDEMIP_RA_ANSWER_SHIFT);
}

// The first answer in a state, for one host or for each. EMBED_NULL when there is none.
static RaAnswer *ra_answer_find(embed_u8 *work, embed_u8 state, const embed_u8 *host)
{
    for (embed_u8 slot = 0u; slot < RA_ANSWERS; slot++)
    {
        RaAnswer *const answer = RA_ANSWER_AT(work, slot);
        if (answer->state == state && (host == EMBED_NULL || idemip_bytes_eq(answer->host, host, IDEMIP_IP6_ADDR_LEN)))
        {
            return answer;
        }
    }
    return EMBED_NULL;
}

// The message of the answer that goes is whole, or another message takes its place.
static void ra_answer_end(embed_u8 *work)
{
    RaAnswer *const answer = ra_answer_find(work, RA_ANSWER_GOES, EMBED_NULL);
    if (answer != EMBED_NULL)
    {
        answer->state = RA_ANSWER_FREE;
    }
}

// The answer that is due first, or EMBED_NULL.
static RaAnswer *ra_answer_first(embed_u8 *work)
{
    RaAnswer *first = EMBED_NULL;
    for (embed_u8 slot = 0u; slot < RA_ANSWERS; slot++)
    {
        RaAnswer *const answer = RA_ANSWER_AT(work, slot);
        if (answer->state == RA_ANSWER_WAITS && (first == EMBED_NULL || ra_get(&answer->at) < ra_get(&first->at)))
        {
            first = answer;
        }
    }
    return first;
}

// Whether the host has or gets a unicast answer at @p due. With each slot in use it has the answer to the group, which
// bounds what many sources can ask of the router. RFC 4861 sec 6.2.6 counts the delay from the first solicitation.
static embed_bool ra_answer_take(embed_u8 *work, const embed_u8 *host, IdemIpMs due)
{
    if (ra_answer_find(work, RA_ANSWER_WAITS, host) != EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    RaAnswer *const answer = ra_answer_find(work, RA_ANSWER_FREE, EMBED_NULL);
    if (answer == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    answer->state = RA_ANSWER_WAITS;
    ra_set(&answer->at, due);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = answer->host, .at = host, .size = IDEMIP_IP6_ADDR_LEN);
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_RA_UNICAST

// The destination of the message that is due.
static const embed_u8 *ra_dst(embed_u8 *work)
{
#if IDEMIP_ENABLE_RA_UNICAST
    const RaAnswer *const answer = ra_answer_find(work, RA_ANSWER_GOES, EMBED_NULL);
    return (answer != EMBED_NULL) ? answer->host : ra_all_nodes;
#else
    (void)work;
    return ra_all_nodes;
#endif
}

// --- the items -----------------------------------------------------------------

static void ra_mask(embed_u8 *addr, embed_u8 len)
{
    const embed_u32 whole = (embed_u32)len >> 3u;
    if (whole < IDEMIP_IP6_ADDR_LEN)
    {
        // Explicit cast narrows to the octet that the length ends in.
        addr[whole] = (embed_u8)(addr[whole] & (0xFF00u >> (len & 7u)));
        // Explicit cast narrows the rest of an address, 15 octets at most.
        mmgr_buf_zero(addr + whole + 1u, (embed_word)(IDEMIP_IP6_ADDR_LEN - whole - 1u));
    }
}

static embed_u8 ra_code(embed_u8 len)
{
    embed_u8 code = 0u;
    while (code < RA_CODES && ra_code_len[code] != len)
    {
        code++;
    }
    return code;
}

static RaItem *ra_find(embed_u8 *work, embed_u8 kind, const embed_u8 *prefix, embed_u8 len)
{
    for (embed_u8 at = 0u; at < RA_SLOTS; at++)
    {
        RaItem *const item = RA_AT(work, at);
        if (item->state != RA_FREE && item->kind == kind && item->len == len &&
            idemip_bytes_eq(item->prefix, prefix, IDEMIP_IP6_ADDR_LEN))
        {
            return item;
        }
    }
    return EMBED_NULL;
}

// The slot of a new item, or the count of the slots for a full list.
static embed_u8 ra_free_slot(embed_u8 *work)
{
    embed_u8 at = 0u;
    while (at < RA_SLOTS && RA_AT(work, at)->state != RA_FREE)
    {
        at++;
    }
    return at;
}

// What a message says of a lifetime now. RFC 9096 sec 3.3: the lifetimes "MUST NOT span past the remaining preferred
// and valid lifetimes of the corresponding DHCPv6-PD prefixes", so the seconds round down. sec 3.4 gives the limit.
//
// RFC 9096 sec 3: "CE routers MUST NOT advertise prefixes via SLAAC or assign addresses or delegate prefixes via DHCPv6
// on the LAN side using lifetimes that exceed the remaining lifetimes of the corresponding prefixes learned on the WAN
// side via DHCPv6-PD."
// RFC 9096 sec 3: "CE routers SHOULD advertise capped SLAAC option lifetimes"
// RFC 9096 sec 3.3: "advertised in PIOs by the CE router MUST be dynamically adjusted such that they never span past
// the remaining preferred and valid lifetimes of the corresponding prefixes delegated via DHCPv6-PD on the WAN side."
// RFC 9096 sec 3.4: "CE routers SHOULD override the default lifetime values of Neighbor Discovery options that depend
// in any way on changes in the prefix employed for address configuration on the LAN side"
// RFC 9096 sec 3.4: "CE routers SHOULD also set the PIO"
// RFC 9096 sec 3.4: "SHOULD be set to the lesser of the longest remaining valid lifetime of a prefix (leased via DHCPv6
// on the WAN side) and ND_VALID_LIMIT"
// RFC 9096 sec 3.4: "CE routers SHOULD use shorter values for the"
static embed_u32 ra_left_s(const RaItem *item, embed_u32 seconds, const embed_stored_u64 *ends, embed_u32 limit_s,
                           IdemIpMs now)
{
    embed_u32 value = seconds;
    if (item->state == RA_STALE)
    {
        return 0u;
    }
    if (item->counts && seconds != IDEMIP_RA_INFINITY)
    {
        const IdemIpMs end = ra_get(ends);
        value = (end > now) ? ra_seconds(end - now) : 0u;
    }
    return (limit_s != 0u && value > limit_s) ? limit_s : value;
}

static embed_u32 ra_valid_s(const RaCtx *ctx, const RaItem *item)
{
    return ra_left_s(item, item->valid_s, &item->valid_at, ctx->cfg->valid_max_s, ra_get(&ctx->now_ms));
}

// RFC 4862 sec 5.5.3 (c) has a host ignore a prefix whose preferred lifetime is greater than its valid one.
static embed_u32 ra_preferred_s(const RaCtx *ctx, const RaItem *item)
{
    const embed_u32 valid = ra_valid_s(ctx, item);
    const embed_u32 preferred =
        ra_left_s(item, item->preferred_s, &item->preferred_at, ctx->cfg->preferred_max_s, ra_get(&ctx->now_ms));
    return (preferred > valid) ? valid : preferred;
}

// Takes out each stale item that no host holds, and each item that counts whose lifetime is over.
static void ra_expire(embed_u8 *work, IdemIpMs now)
{
    for (embed_u8 at = 0u; at < RA_SLOTS; at++)
    {
        RaItem *const item = RA_AT(work, at);
        const embed_bool released = (embed_bool)(item->state == RA_STALE && now >= ra_get(&item->held_until));
        const embed_bool over = (embed_bool)(item->state == RA_LIVE && item->counts &&
                                             item->valid_s != IDEMIP_RA_INFINITY && now >= ra_get(&item->valid_at));
        if (released || over)
        {
            mmgr_buf_zero(item, EMBED_SIZEOF(*item));
        }
    }
}

// --- the message -----------------------------------------------------------------

static embed_word ra_item_bytes(const RaItem *item)
{
    switch (item->kind)
    {
    case IDEMIP_RA_PREFIX:
        return RA_PREFIX_BYTES;
    case IDEMIP_RA_ROUTE:
        // RFC 4191 sec 2.3: "The Length field is 1, 2, or 3 depending on the Prefix Length."
        // Explicit cast narrows a length of 24 octets at most.
        return (embed_word)(8u + ((item->len > 0u) ? 8u : 0u) +
                            ((item->len > IDEMIP_ICMP6_ND_OPT_ROUTE_HALF_BITS) ? 8u : 0u));
    case IDEMIP_RA_DNS:
        return RA_DNS_BYTES;
    default: // IDEMIP_RA_NAT64
        return IDEMIP_NAT64_OPT_BYTES;
    }
}

// One item as its option. The caller has cleared the octets, so each reserved field is zero. In a final message the
// lifetime is 0 (RFC 4191 sec 4).
//
// RFC 4861 sec 4.6.2: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.6.2: "The bits in the prefix after the prefix length are reserved and MUST be initialized to zero by
// the sender and ignored by the receiver."
// RFC 7084 sec 4.3: "The IPv6 CE router MUST support providing DNS information in the Router Advertisement Recursive
// DNS Server (RDNSS) and DNS Search List options."
// RFC 8781 sec 4: "The sender MUST set the length to 2."
// RFC 8781 sec 4.1: "Router vendors SHOULD allow administrators to specify nonzero lifetime values that are not
// divisible by 8."
// RFC 8781 sec 4.1: "is less than 8, then the Scaled Lifetime field SHOULD be set to 1."
// RFC 4191 sec 2.3: "They MUST be initialized to zero by the sender and MUST be ignored by the receiver."
static void ra_item_write(const RaCtx *ctx, RaItem *item, embed_u8 *opt)
{
    const embed_word bytes = ra_item_bytes(item);
    const embed_u32 valid = (ctx->state == IDEMIP_RA_ADVERTISING) ? ra_valid_s(ctx, item) : 0u;
    const IdemIpMs until =
        (valid == IDEMIP_RA_INFINITY) ? ~(IdemIpMs)0u : (ra_get(&ctx->now_ms) + idemip_ms_from_s(valid));
    if (until > ra_get(&item->held_until))
    {
        ra_set(&item->held_until, until);
    }
    // Explicit cast narrows the count of 8-octet units, 1 to 4.
    opt[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = (embed_u8)(bytes >> IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT);
    switch (item->kind)
    {
    case IDEMIP_RA_PREFIX:
        opt[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_PREFIX;
        opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN] = item->len;
        opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS] = item->flags;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + IDEMIP_ICMP6_ND_OPT_OFF_VALID, .val = valid,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED,
                   .val = ra_preferred_s(ctx, item), .width = MMGR_ENDIAN_32);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX, .at = item->prefix,
                   .size = IDEMIP_IP6_ADDR_LEN);
        return;
    case IDEMIP_RA_ROUTE:
        opt[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_ROUTE_INFO;
        opt[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = item->len;
        opt[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_FLAGS] = item->flags;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME, .val = valid,
                   .width = MMGR_ENDIAN_32);
        // Explicit cast narrows the prefix, 16 octets at most.
        EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX, .at = item->prefix,
                   .size = (embed_word)(bytes - IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX));
        return;
    case IDEMIP_RA_DNS:
        opt[IDEMIP_RDNSS_OPT_OFF_TYPE] = IDEMIP_RDNSS_OPT_TYPE;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + IDEMIP_RDNSS_OPT_OFF_LIFETIME, .val = valid,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + IDEMIP_RDNSS_OPT_OFF_ADDRS, .at = item->prefix,
                   .size = IDEMIP_IP6_ADDR_LEN);
        return;
    default: // IDEMIP_RA_NAT64
        break;
    }
    // RFC 8781 sec 4.1: "the router SHOULD round the provided value up to the nearest integer that is divisible by 8
    // and smaller than 65536". The code goes in the three bits that this leaves.
    const embed_u32 capped = (valid > RA_SCALED_MAX_S) ? RA_SCALED_MAX_S : valid;
    opt[IDEMIP_NAT64_OPT_OFF_TYPE] = IDEMIP_NAT64_OPT_TYPE;
    // Explicit cast narrows the field, 65535 at most.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + IDEMIP_NAT64_OPT_OFF_LIFETIME,
               .val = (embed_u16)(((capped + 7u) & ~7u) | ra_code(item->len)), .width = MMGR_ENDIAN_16);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + IDEMIP_NAT64_OPT_OFF_PREFIX, .at = item->prefix,
               .size = IDEMIP_NAT64_PREFIX_BYTES);
}

// The octets of the options that come once, in the first message: the link-layer address, the MTU and those of the
// caller.
static embed_word ra_head_bytes(const RaCtx *ctx)
{
    const IdemIpRaCfg *const cfg = ctx->cfg;
    const embed_bool full = (embed_bool)(ctx->state == IDEMIP_RA_ADVERTISING);
    // Explicit cast narrows a sum that the check of the configuration holds in one message.
    return (embed_word)(((cfg->mac != EMBED_NULL) ? RA_SLLA_BYTES : 0u) +
                        ((full && cfg->mtu != 0u) ? RA_MTU_BYTES : 0u) +
                        (full ? cfg->options_len + ra_search_bytes(cfg) : 0u));
}

// The option of the search list. The caller has cleared the octets, so the padding and the reserved field are zero.
//
// RFC 8106 sec 5.2: "the remaining octets other than the encoding parts of the domain name representations MUST be
// padded with zeros." RFC 8106 sec 5.2: "Lifetime SHOULD by default be at least 3 * MaxRtrAdvInterval." RFC 8106
// sec 5.2: "A value of zero means that the DNSSL domain names MUST no longer be used." RFC 7084 sec 4.3: "The IPv6 CE
// router MUST support providing DNS information in the Router Advertisement Recursive DNS Server (RDNSS) and DNS Search
// List options."
static void ra_search_write(const IdemIpRaCfg *cfg, embed_u8 *opt)
{
    const embed_u32 asked = (cfg->search_s != 0u) ? cfg->search_s : 3u * ra_max_interval_s(cfg);
    const embed_u32 most = (cfg->valid_max_s != 0u && asked > cfg->valid_max_s) ? cfg->valid_max_s : asked;
    opt[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_DNSSL_OPT_TYPE;
    // Explicit cast narrows the count of 8-octet units, which IDEMIP_RA_OPTIONS_BYTES bounds.
    opt[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = (embed_u8)(ra_search_bytes(cfg) >> IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + IDEMIP_DNSSL_OPT_OFF_LIFETIME,
               .val = cfg->search_ended ? 0u : most, .width = MMGR_ENDIAN_32);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + RA_SEARCH_HEAD, .at = cfg->search, .size = cfg->search_len);
}

// RFC 4861 sec 4.6.4: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
static void ra_head_write(const RaCtx *ctx, embed_u8 *to)
{
    const IdemIpRaCfg *const cfg = ctx->cfg;
    embed_u8 *opt = to;
    if (cfg->mac != EMBED_NULL)
    {
        opt[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_SLLA;
        opt[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 1u;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = opt + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR, .at = cfg->mac,
                   .size = IDEMIP_MAC_LEN);
        opt += RA_SLLA_BYTES;
    }
    if (ctx->state != IDEMIP_RA_ADVERTISING)
    {
        return;
    }
    if (cfg->mtu != 0u)
    {
        opt[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_MTU;
        opt[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = IDEMIP_ICMP6_ND_OPT_MTU_LEN;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + IDEMIP_ICMP6_ND_OPT_OFF_MTU, .val = cfg->mtu,
                   .width = MMGR_ENDIAN_32);
        opt += RA_MTU_BYTES;
    }
    if (cfg->options_len != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = opt, .at = cfg->options, .size = cfg->options_len);
        opt += cfg->options_len;
    }
    if (cfg->search_len != 0u)
    {
        ra_search_write(cfg, opt);
    }
}

static embed_u8 ra_flags(const IdemIpRaCfg *cfg)
{
    // Explicit cast narrows the octet of the flags and the preference.
    return (embed_u8)((cfg->managed ? IDEMIP_ICMP6_RA_FLAG_M : 0u) | (cfg->other ? IDEMIP_ICMP6_RA_FLAG_O : 0u) |
                      ((embed_u32)cfg->preference << IDEMIP_ICMP6_RA_PRF_SHIFT));
}

// The next slot from @p from that has an item for a message, and the count of the slots when none does. RFC 4191 sec 4,
// of a router that ceases: "the Router Advertisement SHOULD also set the Route Lifetime to zero in all Route
// Information Options." So a final message has the routes, and no other item.
static embed_u8 ra_next_item(embed_u8 *work, embed_u8 from)
{
    const embed_bool all = (embed_bool)(RA_CTX(work)->state == IDEMIP_RA_ADVERTISING);
    embed_u8 at = from;
    while (at < RA_SLOTS && (RA_AT(work, at)->state == RA_FREE || (!all && RA_AT(work, at)->kind != IDEMIP_RA_ROUTE)))
    {
        at++;
    }
    return at;
}

// --- the entry points --------------------------------------------------------------

static void ra_publish(embed_u8 *work, IdemIpStatus status)
{
    RaIo *const io = RA_IO(work);
    const RaCtx *const ctx = RA_CTX(work);
    embed_u8 items = 0u;
    for (embed_u8 at = 0u; at < RA_SLOTS; at++)
    {
        items = (embed_u8)(items + ((RA_AT(work, at)->state != RA_FREE) ? 1u : 0u));
    }
    io->items = items;
    io->state = ctx->state;
    io->owed = ctx->owed;
    io->status = status;
    IdemIpMs next = ra_get(&ctx->next_ms);
#if IDEMIP_ENABLE_RA_UNICAST
    const RaAnswer *const answer = ra_answer_first(work);
    next = (answer != EMBED_NULL && ra_get(&answer->at) < next) ? ra_get(&answer->at) : next;
#endif
    ra_set(&io->next_at, next);
}

// The start of each call but a bind. False when there is no borrow or no configuration.
static embed_bool ra_begin(embed_u8 *work)
{
    if (!work)
    {
        return EMBED_FALSE;
    }
    RaIo *const io = RA_IO(work);
    io->status = IDEMIP_ERR;
    io->entry = (embed_u8)IDEMIP_RA_NONE;
    io->conflict = 0u;
    io->len = 0u;
    return (embed_bool)(RA_CTX(work)->ready == RA_READY && RA_CTX(work)->cfg != EMBED_NULL);
}

// RFC 4861 sec 6.2.1: "A router MUST allow for the following conceptual variables to be configured by system
// management."
//
// RFC 4861 sec 6.2.1: "AdvSendAdvertisements MUST be FALSE by default so that a node will not accidentally start acting
// as a router unless it is explicitly configured by system management to send Router Advertisements."
void idemip_ra_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    RaIo *const io = RA_IO(work);
    const IdemIpRaCfg *const cfg = io->bind_args.cfg;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_RA_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_RA_OFF_END - (embed_word)IDEMIP_RA_OFF_CTX);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->dst, .at = ra_all_nodes, .size = IDEMIP_IP6_ADDR_LEN);
    (void)ra_begin(work);
    const embed_bool good = ra_cfg_ok(cfg);
    RA_CTX(work)->cfg = good ? cfg : EMBED_NULL;
    RA_CTX(work)->ready = RA_READY;
    ra_publish(work, good ? IDEMIP_OK : IDEMIP_ERR);
}

// The operands of an item. RFC 4861 sec 6.2.1: "This value MUST NOT be larger than AdvValidLifetime", of the preferred
// one, and "The link-local prefix SHOULD NOT be included in the list of advertised prefixes."
//
// RFC 4861 sec 4.6.2: "the value of this field MUST NOT exceed the Valid Lifetime field to avoid preferring addresses
// that are no longer valid."
// RFC 4861 sec 4.6.2: "A router SHOULD NOT send a prefix option for the link-local prefix and a host SHOULD ignore such
// a prefix option."
// RFC 4191 sec 2.1: "10 Reserved - MUST NOT be sent"
static embed_bool ra_item_ok(const RaItemArgs *args)
{
    if (args->prefix == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    switch (args->kind)
    {
    case IDEMIP_RA_PREFIX:
        return (embed_bool)(args->len <= IDEMIP_IP6_ADDR_LEN * 8u && args->preferred_s <= args->valid_s &&
                            !ra_link_local(args->prefix));
    case IDEMIP_RA_ROUTE:
        return (embed_bool)(args->len <= IDEMIP_IP6_ADDR_LEN * 8u && args->preference <= IDEMIP_ICMP6_PRF_LOW &&
                            args->preference != IDEMIP_ICMP6_PRF_RESERVED);
    case IDEMIP_RA_DNS:
        return EMBED_TRUE;
    case IDEMIP_RA_NAT64:
        return (embed_bool)(ra_code(args->len) < RA_CODES);
    default:
        return EMBED_FALSE;
    }
}

// RFC 9762 sec 6: "Routers SHOULD set the P flag to zero by default"
//
// RFC 9762 sec 6: "and SHOULD allow the operator to set the P flag value for any given prefix advertised in a PIO."
// RFC 9762 sec 6: "Routers MUST allow the P flag to be configured separately from the A flag."
// RFC 9762 sec 6: "enabling or disabling the P flag MUST NOT trigger automatic changes in the A flag value set by the
// router."
// RFC 8028 sec 2.1: "A router SHOULD be able to send such a PIO"
static embed_u8 ra_item_flags(const RaItemArgs *args)
{
    if (args->kind == IDEMIP_RA_PREFIX)
    {
#if IDEMIP_ENABLE_PD_PREFERRED
        const embed_u32 delegated = args->pd_preferred ? IDEMIP_ICMP6_ND_PREFIX_FLAG_P : 0u;
#else
        const embed_u32 delegated = 0u;
#endif
        // Explicit cast narrows the three flags.
        return (embed_u8)((args->on_link ? IDEMIP_ICMP6_ND_PREFIX_FLAG_L : 0u) |
                          (args->autonomous ? IDEMIP_ICMP6_ND_PREFIX_FLAG_A : 0u) | delegated);
    }
    // Explicit cast narrows the preference of a route. Each other kind has no flags octet.
    return (embed_u8)((args->kind == IDEMIP_RA_ROUTE) ? ((embed_u32)args->preference << IDEMIP_ICMP6_ND_ROUTE_PRF_SHIFT)
                                                      : 0u);
}

// An item goes stale. RFC 9096 sec 3.5: a stale prefix "MUST be advertised with PIOs that have the "Valid Lifetime" and
// the "Preferred Lifetime" set to 0 and the "A" and "L" bits unchanged", "for at least the "Valid Lifetime" previously
// employed for such prefixes."
//
// RFC 9096 sec 3: "CE routers MUST signal stale configuration information as specified in Section 3.5."
// RFC 9096 sec 3.5: "MUST be performed for at least the"
static void ra_go_stale(embed_u8 *work, RaItem *item, const RaItemArgs *args)
{
    const RaCtx *const ctx = RA_CTX(work);
    const embed_u32 limit = (ctx->cfg->valid_max_s != 0u) ? ctx->cfg->valid_max_s : IDEMIP_RA_VALID_DEFAULT_S;
    embed_u32 hold = args->hold_s;
    if (item->state == RA_FREE)
    {
        hold = (hold != 0u) ? hold : limit;
        item->flags = ra_item_flags(args);
    }
    const IdemIpMs until = ra_get(&ctx->now_ms) + idemip_ms_from_s(hold);
    if (until > ra_get(&item->held_until))
    {
        ra_set(&item->held_until, until);
    }
    item->state = RA_STALE;
}

// RFC 9096 sec 3.5: "The CE router MUST advertise this information with unsolicited Router Advertisement messages"
// RFC 4191 sec 2.3: "Routers MUST NOT include two Route Information Options with the same Prefix and Prefix Length in
// the same Router Advertisement."
void idemip_ra_item_set(embed_u8 *work)
{
    if (!ra_begin(work))
    {
        return;
    }
    RaIo *const io = RA_IO(work);
    RaCtx *const ctx = RA_CTX(work);
    const RaItemArgs *const args = &io->item_args;
    if (!ra_item_ok(args))
    {
        return;
    }
    const IdemIpMs now = ra_now(work);
    ra_expire(work, now);
    const embed_u8 len = (args->kind == IDEMIP_RA_DNS) ? (embed_u8)(IDEMIP_IP6_ADDR_LEN * 8u) : args->len;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix, .at = args->prefix, .size = IDEMIP_IP6_ADDR_LEN);
    ra_mask(prefix, len);
    RaItem *item = ra_find(work, args->kind, prefix, len);
    if (item == EMBED_NULL)
    {
        const embed_u8 slot = ra_free_slot(work);
        if (slot == RA_SLOTS)
        {
            ra_publish(work, IDEMIP_BUSY);
            return;
        }
        item = RA_AT(work, slot);
        item->kind = args->kind;
        item->len = len;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = item->prefix, .at = prefix, .size = IDEMIP_IP6_ADDR_LEN);
    }
    const embed_u8 before = item->state;
    const embed_u8 flags = item->flags;
    if (args->valid_s == 0u)
    {
        ra_go_stale(work, item, args);
    }
    else
    {
        item->state = RA_LIVE;
        item->flags = ra_item_flags(args);
        item->counts = args->counts;
        item->valid_s = args->valid_s;
        item->preferred_s = args->preferred_s;
        ra_set(&item->valid_at, now + idemip_ms_from_s(args->valid_s));
        ra_set(&item->preferred_at, now + idemip_ms_from_s(args->preferred_s));
    }
    // A new lifetime of the same item is no news to a host, so it waits for the next message.
    if (item->state != before || item->flags != flags)
    {
        ra_hurry(ctx, io->time_args.rand);
    }
    // Explicit casts widen the distance of two slots, and narrow the slot.
    io->entry = (embed_u8)((embed_word)((const embed_u8 *)item - (work + IDEMIP_RA_OFF_ITEMS)) >> IDEMIP_RA_ITEM_SHIFT);
    ra_publish(work, IDEMIP_OK);
}

void idemip_ra_start(embed_u8 *work)
{
    if (!ra_begin(work) || RA_CTX(work)->state != IDEMIP_RA_IDLE)
    {
        return;
    }
    RaCtx *const ctx = RA_CTX(work);
    const IdemIpMs now = ra_now(work);
    ctx->state = IDEMIP_RA_ADVERTISING;
    ctx->told = 0u;
    ctx->left = IDEMIP_RA_INITIAL_COUNT;
    ra_set(&ctx->next_ms, now + ra_interval_ms(ctx, RA_IO(work)->time_args.rand));
    ra_publish(work, IDEMIP_OK);
}

// The Router Lifetime of the messages now. RFC 7084 sec 4.3 L-4: "An IPv6 CE router MUST NOT advertise itself as a
// default router with a Router Lifetime [RFC4861] greater than zero if it has no prefixes configured or delegated to
// it." ULA-5 has the same rule "whenever all of its configured and delegated prefixes are ULA prefixes".
//
// RFC 7084 sec 4.3: "An IPv6 CE router MUST NOT advertise itself as a default router with a Router Lifetime greater
// than zero whenever all of its configured and delegated prefixes are ULA prefixes."
// RFC 7084 sec 4.3: "An IPv6 CE router MUST NOT advertise itself as a default router with a Router Lifetime [RFC4861]
// greater than zero if it has no prefixes configured or delegated to it."
static embed_u16 ra_router_s(embed_u8 *work)
{
    const RaCtx *const ctx = RA_CTX(work);
    embed_bool reaches = (embed_bool)!ctx->edge;
    for (embed_u8 at = 0u; at < RA_SLOTS && ctx->open; at++)
    {
        const RaItem *const item = RA_AT(work, at);
        const embed_bool local = (embed_bool)((item->prefix[0] & 0xFEu) == 0xFCu); // RFC 4193 sec 3.1
        reaches = (embed_bool)(reaches || (item->state == RA_LIVE && item->kind == IDEMIP_RA_PREFIX && !local));
    }
    return (reaches && ctx->state == IDEMIP_RA_ADVERTISING) ? ctx->cfg->lifetime_s : 0u;
}

// RFC 7084 sec 4.1 G-5: a router that loses its default router "MUST explicitly invalidate itself as an IPv6 default
// router on each of its advertising interfaces by immediately transmitting one or more Router Advertisement messages
// with the "Router Lifetime" field set to zero".
//
// RFC 7084 sec 4.1: "it MUST explicitly invalidate itself as an IPv6 default router on each of its advertising
// interfaces"
void idemip_ra_edge(embed_u8 *work)
{
    if (!ra_begin(work))
    {
        return;
    }
    const RaIo *const io = RA_IO(work);
    RaCtx *const ctx = RA_CTX(work);
    (void)ra_now(work);
    const embed_u16 before = ra_router_s(work);
    ctx->edge = io->edge_args.edge;
    ctx->open = io->edge_args.open;
    if (ra_router_s(work) != before)
    {
        ra_hurry(ctx, io->time_args.rand);
    }
    ra_publish(work, IDEMIP_OK);
}

void idemip_ra_announce(embed_u8 *work)
{
    if (!ra_begin(work) || RA_CTX(work)->state != IDEMIP_RA_ADVERTISING || !ra_cfg_ok(RA_CTX(work)->cfg))
    {
        return;
    }
    (void)ra_now(work);
    ra_hurry(RA_CTX(work), RA_IO(work)->time_args.rand);
    ra_publish(work, IDEMIP_OK);
}

// sec 6.2.5: "the router SHOULD transmit one or more (but not more than MAX_FINAL_RTR_ADVERTISEMENTS) final multicast
// Router Advertisements on the interface with a Router Lifetime field of zero." A router that sent none has nothing to
// take back.
void idemip_ra_stop(embed_u8 *work)
{
    if (!ra_begin(work) || RA_CTX(work)->state != IDEMIP_RA_ADVERTISING)
    {
        return;
    }
    RaCtx *const ctx = RA_CTX(work);
    const IdemIpMs now = ra_now(work);
    ctx->state = (ctx->told != 0u) ? IDEMIP_RA_CEASING : IDEMIP_RA_IDLE;
    ctx->owed = EMBED_FALSE;
    ctx->left = IDEMIP_RA_FINAL_COUNT;
    ra_set(&ctx->next_ms, ra_group_from(ctx, now));
#if IDEMIP_ENABLE_RA_UNICAST
    ra_answers_clear(work);
#endif
    ra_publish(work, IDEMIP_OK);
}

// The checks that sec 6.1.1 and sec 6.1.2 share. The Checksum is the caller's.
static embed_bool ra_msg_ok(const RaMsgArgs *args, embed_u8 type, embed_word hdr)
{
    return (embed_bool)(args->msg != EMBED_NULL && args->src != EMBED_NULL &&
                        args->hop_limit == IDEMIP_ICMP6_ND_HOP_LIMIT && args->len >= hdr &&
                        args->msg[IDEMIP_ICMP6_OFF_TYPE] == type && args->msg[IDEMIP_ICMP6_OFF_CODE] == 0u &&
                        icmp6_nd_opt.ok(args->msg + hdr, args->len - hdr));
}

// The Length of the Source Link-Layer Address option of a solicitation, or 0 when it has none.
static embed_u8 ra_slla_units(const RaMsgArgs *args)
{
    embed_word at = IDEMIP_ICMP6_RS_HDR_LEN;
    while (at < args->len && args->msg[at] != IDEMIP_ICMP6_ND_OPT_SLLA)
    {
        at += icmp6_nd_opt.len(args->msg + at);
    }
    return (at < args->len) ? args->msg[at + IDEMIP_ICMP6_ND_OPT_OFF_LEN] : 0u;
}

// RFC 4861 sec 6.2.6: the answer goes to the all-nodes group after "a random delay within the range 0 through
// MAX_RA_DELAY_TIME". Within MIN_DELAY_BETWEEN_RAS of the last message, the delay runs from the end of that time. A
// message that is due before then is the answer.
//
// A unicast answer has the same delay and not that limit, which is for the group alone. RFC 7772 sec 5.1 has two
// conditions for it: the source address is not the unspecified address, and the link-layer address option is valid. The
// option of Ethernet has a Length of 1 (RFC 2464 sec 6).
//
// RFC 4861 sec 6.2.6: "In all cases, Router Advertisements sent in response to a Router Solicitation MUST be delayed by
// a random time between 0 and MAX_RA_DELAY_TIME seconds."
void idemip_ra_solicit(embed_u8 *work)
{
    if (!ra_begin(work) || RA_CTX(work)->state != IDEMIP_RA_ADVERTISING)
    {
        return;
    }
    const RaIo *const io = RA_IO(work);
    RaCtx *const ctx = RA_CTX(work);
    const RaMsgArgs *const args = &io->msg_args;
    // sec 6.1.1: "If the IP source address is the unspecified address, there is no source link-layer address option in
    // the message."
    if (!ra_msg_ok(args, (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, IDEMIP_ICMP6_RS_HDR_LEN) ||
        (idemip_bytes_zero(args->src, IDEMIP_IP6_ADDR_LEN) && ra_slla_units(args) != 0u))
    {
        return;
    }
    const IdemIpMs now = ra_now(work);
    const embed_u32 delay = ra_draw(io->time_args.rand, IDEMIP_RA_MAX_DELAY_MS);
    const IdemIpMs at = ra_group_from(ctx, now) + delay;
    embed_bool to_group = EMBED_TRUE;
#if IDEMIP_ENABLE_RA_UNICAST
    // The unspecified address has no such option here, so the Length says both conditions.
    if (ctx->cfg->answer_unicast && ra_slla_units(args) == 1u)
    {
        const IdemIpMs due = now + delay;
        to_group = (embed_bool)(due < ra_get(&ctx->next_ms) && !ra_answer_take(work, args->src, due));
    }
#endif
    if (to_group && at < ra_get(&ctx->next_ms))
    {
        ra_set(&ctx->next_ms, at);
    }
    ra_publish(work, IDEMIP_OK);
}

// Two values that conflict: sec 6.2.7 excepts "the unspecified value of zero".
static embed_bool ra_differ(embed_u32 ours, embed_u32 theirs)
{
    return (embed_bool)(ours != 0u && theirs != 0u && ours != theirs);
}

// RFC 4861 sec 6.2.7: "Due to link propagation delays and potentially poorly synchronized clocks between the routers
// such comparison SHOULD allow some time skew."
static embed_bool ra_apart(const RaItem *item, embed_u32 ours, embed_u32 theirs)
{
    const embed_u32 gap = (ours > theirs) ? (ours - theirs) : (theirs - ours);
    return (embed_bool)(gap > (item->counts ? RA_SKEW_S : 0u));
}

// One option of the other router against our own values. RFC 8781 sec 5.2 compares the "set of PREF64s with a nonzero
// lifetime", which is for a router that has one.
//
// RFC 4861 sec 6.2.7: "The logging of errors SHOULD be restricted to conflicting information that causes hosts to
// switch from one value to another with each received advertisement."
static embed_u32 ra_check_option(embed_u8 *work, const embed_u8 *opt, embed_word bytes)
{
    const RaCtx *const ctx = RA_CTX(work);
    const embed_u8 type = opt[IDEMIP_ICMP6_ND_OPT_OFF_TYPE];
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN] = {0u};
    if (type == IDEMIP_ICMP6_ND_OPT_MTU && bytes == RA_MTU_BYTES)
    {
        // Explicit cast narrows the read to its width.
        return ra_differ(ctx->cfg->mtu,
                         (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + IDEMIP_ICMP6_ND_OPT_OFF_MTU,
                                               .width = MMGR_ENDIAN_32))
                   ? IDEMIP_RA_CONFLICT_MTU
                   : 0u;
    }
    if (type == IDEMIP_ICMP6_ND_OPT_PREFIX && bytes == RA_PREFIX_BYTES)
    {
        // Explicit cast narrows the read to its width.
        const embed_u8 len = opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix, .at = opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX,
                   .size = IDEMIP_IP6_ADDR_LEN);
        ra_mask(prefix, len);
        const RaItem *const item = ra_find(work, IDEMIP_RA_PREFIX, prefix, len);
        return (item != EMBED_NULL &&
                (ra_apart(item, ra_valid_s(ctx, item),
                          (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                .src = opt + IDEMIP_ICMP6_ND_OPT_OFF_VALID, .width = MMGR_ENDIAN_32)) ||
                 ra_apart(item, ra_preferred_s(ctx, item),
                          (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                .src = opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED,
                                                .width = MMGR_ENDIAN_32))))
                   ? IDEMIP_RA_CONFLICT_PREFIX
                   : 0u;
    }
    if (type == IDEMIP_NAT64_OPT_TYPE && bytes == IDEMIP_NAT64_OPT_BYTES)
    {
        // Explicit cast narrows the read to its width.
        const embed_u32 field = (embed_u16)EMBED_CALL(
            magna_extremitas.rd, EndianCfg, .src = opt + IDEMIP_NAT64_OPT_OFF_LIFETIME, .width = MMGR_ENDIAN_16);
        const embed_u32 code = field & IDEMIP_NAT64_OPT_PLC_MASK;
        embed_bool ours = EMBED_FALSE;
        for (embed_u8 at = 0u; at < RA_SLOTS; at++)
        {
            ours =
                (embed_bool)(ours || (RA_AT(work, at)->state == RA_LIVE && RA_AT(work, at)->kind == IDEMIP_RA_NAT64));
        }
        if (!ours || code >= RA_CODES)
        {
            return 0u;
        }
        EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix, .at = opt + IDEMIP_NAT64_OPT_OFF_PREFIX,
                   .size = IDEMIP_NAT64_PREFIX_BYTES);
        ra_mask(prefix, ra_code_len[code]);
        const RaItem *const item = ra_find(work, IDEMIP_RA_NAT64, prefix, ra_code_len[code]);
        const embed_bool live = (embed_bool)(item != EMBED_NULL && item->state == RA_LIVE);
        return (live != (embed_bool)(field != code)) ? IDEMIP_RA_CONFLICT_NAT64 : 0u;
    }
    return 0u;
}

// RFC 8781 sec 5.2: "Routers SHOULD inspect valid PREF64 options received on a given link and verify the consistency."
void idemip_ra_check(embed_u8 *work)
{
    if (!ra_begin(work))
    {
        return;
    }
    RaIo *const io = RA_IO(work);
    const IdemIpRaCfg *const cfg = RA_CTX(work)->cfg;
    const RaMsgArgs *const args = &io->msg_args;
    const embed_u8 *const msg = args->msg;
    // sec 6.1.2: "IP Source Address is a link-local address."
    if (!ra_msg_ok(args, (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, IDEMIP_ICMP6_RA_HDR_LEN) || !ra_link_local(args->src))
    {
        return;
    }
    (void)ra_now(work);
    const embed_u8 both = IDEMIP_ICMP6_RA_FLAG_M | IDEMIP_ICMP6_RA_FLAG_O;
    embed_u32 conflict = 0u;
    conflict |= ra_differ(cfg->cur_hop, icmp6_nd.ra_cur_hop(msg)) ? IDEMIP_RA_CONFLICT_HOP : 0u;
    conflict |= (((ra_flags(cfg) ^ icmp6_nd.ra_flags(msg)) & both) != 0u) ? IDEMIP_RA_CONFLICT_FLAGS : 0u;
    conflict |= ra_differ(cfg->reachable_ms, icmp6_nd.ra_reachable(msg)) ? IDEMIP_RA_CONFLICT_REACHABLE : 0u;
    conflict |= ra_differ(cfg->retrans_ms, icmp6_nd.ra_retrans(msg)) ? IDEMIP_RA_CONFLICT_RETRANS : 0u;
    embed_word at = IDEMIP_ICMP6_RA_HDR_LEN;
    while (at < args->len)
    {
        const embed_word bytes = icmp6_nd_opt.len(msg + at);
        conflict |= ra_check_option(work, msg + at, bytes);
        at += bytes;
    }
    // Explicit cast narrows the bits, which are one octet.
    io->conflict = (embed_u8)conflict;
    ra_publish(work, IDEMIP_OK);
}

#if IDEMIP_ENABLE_RA_UNICAST
// Starts the unicast answer that is due, and false when none is. It leaves the interval timer and the count of the
// initial messages, which are for the group.
static embed_bool ra_answer_begin(embed_u8 *work, IdemIpMs now)
{
    RaCtx *const ctx = RA_CTX(work);
    RaAnswer *const answer = ra_answer_first(work);
    if (answer == EMBED_NULL || now < ra_get(&answer->at))
    {
        return EMBED_FALSE;
    }
    ra_answer_end(work);
    answer->state = RA_ANSWER_GOES;
    ctx->told = (embed_u8)(ctx->told | RA_TOLD_HOST);
    ctx->owed = EMBED_TRUE;
    ctx->cursor = 0u;
    return EMBED_TRUE;
}
#endif

static void ra_publish_due(embed_u8 *work)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = RA_IO(work)->dst, .at = ra_dst(work), .size = IDEMIP_IP6_ADDR_LEN);
    ra_publish(work, IDEMIP_OK);
}

// RFC 4861 sec 6.2.2: "A router MUST NOT send Router Advertisements out any interface that is not an advertising
// interface."
void idemip_ra_tick(embed_u8 *work)
{
    if (!ra_begin(work))
    {
        return;
    }
    RaCtx *const ctx = RA_CTX(work);
    const IdemIpMs now = ra_now(work);
    ra_expire(work, now);
    if (ctx->state == IDEMIP_RA_IDLE || now < ra_get(&ctx->next_ms))
    {
#if IDEMIP_ENABLE_RA_UNICAST
        if (ra_answer_begin(work, now))
        {
            ra_publish_due(work);
            return;
        }
#endif
        ra_publish(work, IDEMIP_BUSY);
        return;
    }
    if (ctx->state == IDEMIP_RA_CEASING && ctx->left == 0u)
    {
        ctx->state = IDEMIP_RA_IDLE;
        ctx->owed = EMBED_FALSE;
        ra_publish(work, IDEMIP_BUSY);
        return;
    }
#if IDEMIP_ENABLE_RA_UNICAST
    // Each host that waits has this message as its answer.
    ra_answers_clear(work);
#endif
    ra_set(&ctx->last_ms, now);
    ctx->told = (embed_u8)(ctx->told | RA_TOLD_GROUP);
    ctx->owed = EMBED_TRUE;
    ctx->cursor = 0u;
    ctx->left = (embed_u8)(ctx->left - ((ctx->left != 0u) ? 1u : 0u));
    const embed_u32 interval =
        (ctx->state == IDEMIP_RA_CEASING) ? IDEMIP_RA_MIN_DELAY_MS : ra_interval_ms(ctx, RA_IO(work)->time_args.rand);
    ra_set(&ctx->next_ms, now + interval);
    ra_publish_due(work);
}

// sec 6.2.3: "If including all options causes the size of an advertisement to exceed the link MTU, multiple
// advertisements can be sent, each containing a subset of the options."
//
// sec 4.2 has the source: "MUST be the link-local address assigned to the interface from which this message is sent."
//
// RFC 4861 sec 4.2: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 6.2.3: "when responding to a Router Solicitation or while sending the first few initial unsolicited
// advertisements, a router SHOULD include all options so that all information (e.g., prefixes) is propagated quickly
// during system initialization."
// RFC 4861 sec 9: "When adding options to an ND packet, a node MUST NOT exceed the link MTU."
void idemip_ra_build(embed_u8 *work)
{
    if (!ra_begin(work))
    {
        return;
    }
    RaIo *const io = RA_IO(work);
    RaCtx *const ctx = RA_CTX(work);
    const IdemIpRaCfg *const cfg = ctx->cfg;
    embed_u8 *const out = io->build_args.out;
    const embed_u8 *const src = io->build_args.src;
    const embed_word cap = io->build_args.cap;
    if (!ra_cfg_ok(cfg))
    {
        ctx->owed = EMBED_FALSE;
        ra_publish(work, IDEMIP_ERR);
        return;
    }
    const embed_word head = (ctx->cursor == 0u) ? ra_head_bytes(ctx) : 0u;
    if (!ctx->owed || out == EMBED_NULL || src == EMBED_NULL || !ra_link_local(src) ||
        cap < IDEMIP_ICMP6_RA_HDR_LEN + RA_PREFIX_BYTES || cap - IDEMIP_ICMP6_RA_HDR_LEN < head)
    {
        return;
    }
    mmgr_buf_zero(out, IDEMIP_ICMP6_RA_HDR_LEN + head);
    icmp6_build.hdr(out, (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, 0u);
    out[IDEMIP_ICMP6_OFF_RA_CUR_HOP] = cfg->cur_hop;
    // RFC 4191 sec 2.2: "If the Router Lifetime is zero, the preference value MUST be set to (00) by the sender".
    const embed_u16 lifetime = ra_router_s(work);
    // Explicit cast narrows the flags with the preference cleared.
    out[IDEMIP_ICMP6_OFF_RA_FLAGS] =
        (lifetime != 0u) ? ra_flags(cfg) : (embed_u8)(ra_flags(cfg) & ~IDEMIP_ICMP6_RA_PRF_MASK);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = lifetime,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_RA_REACHABLE, .val = cfg->reachable_ms,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_RA_RETRANS, .val = cfg->retrans_ms,
               .width = MMGR_ENDIAN_32);
    embed_word len = IDEMIP_ICMP6_RA_HDR_LEN + head;
    embed_u8 slot = ctx->cursor;
    if (slot == 0u)
    {
        ra_head_write(ctx, out + IDEMIP_ICMP6_RA_HDR_LEN);
    }
    else
    {
        slot--;
    }
    slot = ra_next_item(work, slot);
    while (slot < RA_SLOTS && ra_item_bytes(RA_AT(work, slot)) <= cap - len)
    {
        RaItem *const item = RA_AT(work, slot);
        const embed_word bytes = ra_item_bytes(item);
        mmgr_buf_zero(out + len, bytes);
        ra_item_write(ctx, item, out + len);
        len += bytes;
        // Explicit cast narrows the slot.
        slot = ra_next_item(work, (embed_u8)(slot + 1u));
    }
    // Explicit cast narrows the cursor: a slot is 254 at most.
    ctx->cursor = (embed_u8)(slot + 1u);
    ctx->owed = (embed_bool)(slot < RA_SLOTS);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_CKSUM,
               .val = icmp6_build.cksum_compute(out, len, src, ra_dst(work)), .width = MMGR_ENDIAN_16);
#if IDEMIP_ENABLE_RA_UNICAST
    if (!ctx->owed)
    {
        ra_answer_end(work);
    }
#endif
    io->len = len;
    ra_publish(work, IDEMIP_OK);
}

void idemip_ra_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    RaIo *const io = RA_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!ra_begin(work))
    {
        return;
    }
    const IdemIpMs now = ra_now(work);
    ra_publish(work, IDEMIP_OK);
    if (io->owed)
    {
        io->until_ms = 0u;
    }
    else if (io->state != IDEMIP_RA_IDLE)
    {
        io->until_ms = ms.nearer(io->until_ms, now, ra_get(&io->next_at));
    }
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_ND6_ROUTER
