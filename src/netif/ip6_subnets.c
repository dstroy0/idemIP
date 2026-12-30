// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_subnets.c
 * @brief The delegated prefixes, and the subnet that each interface has out of each of them.
 *
 * A prefix has two sets of interfaces, one bit each. "due" has the interfaces that a change goes to, and "given" has
 * those that hold the subnet. The tick takes one bit of "due" at a time, and those of a prefix that ended go first.
 */

#include "src/netif/ip6_subnets.h"

#if IDEMIP_RUNS_IP6_SUBNETS

#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6.h"
#include "src/nd/nd6.h"
#include "src/nd/ndp.h"
#include "src/nd/ra.h"
#include "src/sha1.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define SUBS_READY 0x49365355u
// RFC 4291 sec 2.5.1 has 64 bits for the identifier, and so for the prefix of a link.
#define SUBS_BITS 64u
// The time of a prefix with no end, and of a retry that no table waits for.
#define SUBS_NEVER (~(IdemIpMs)0u)
#define SUBS_NONE 0xFFu
// RFC 4193 sec 3.1: the prefix FC00::/7 with the L bit set, and the octets of the Global ID.
#define SUBS_LOCAL 0xFDu
#define SUBS_GLOBAL_ID 5u

EMBED_ENUM_BYTE(SubsState, SUBS_FREE = 0,
                SUBS_LIVE, // the router uses the prefix
                SUBS_OLD,  // its time is over. It stays for as long as no other one needs the place
);

// What makes a prefix the same one. Each member is of octets, so two of them compare as octets.
typedef struct
{
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u8 excluded[IDEMIP_IP6_ADDR_LEN];
    embed_u8 len;
    embed_u8 excluded_len;
    embed_u8 netif; // where it came from
} SubsName;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(SubsName) == (2u * IDEMIP_IP6_ADDR_LEN) + 3u,
                    "two names compare as octets, so none is a pad");

typedef struct
{
    embed_stored_u64 valid_at;
    embed_stored_u64 preferred_at;
    embed_u32 due;
    embed_u32 given;
    SubsName is;
    SubsState state;
    embed_bool named; // the learn that runs has it
    embed_u8 pad[3];
} SubsPrefix;

typedef struct
{
    embed_u8 *ndp;   // for an uplink that is bare, its Neighbor Discovery cache
    embed_u8 number; // its place in the order of the subnets
    embed_u8 runs;   // NdpIo::runs at the last look
    embed_bool uplink;
    embed_bool off_link;
    embed_bool manual;
    embed_bool bare;
} SubsPort;

typedef struct
{
    embed_u32 ready;
    embed_u32 tick_ms;
    embed_u32 tick_hi;
    embed_u32 rand;
    embed_stored_u64 now_ms;
    embed_stored_u64 retry_at; // when a table that was full has its next try
    embed_u8 numbers;          // the interfaces with a number
    embed_bool told;           // each interface has "open"
    embed_bool open;           // a default router is beyond an uplink
    embed_u8 pad[5];
    SubsPort port[IDEMIP_NETIF_COUNT];
    SubsPrefix prefix[IDEMIP_IP6_SUBNETS_PREFIXES];
} SubsCtx;

IDEMIP_ASSERT_REGION(IDEMIP_IP6_SUBNETS_OFF_CTX, EMBED_SIZEOF(SubsCtx), IDEMIP_IP6_SUBNETS_BORROW,
                     "ip6_subnets' context");
EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT <= 32u, "a set of interfaces is 32 bits");

#define SUBS_IO(w) IDEMIP_IP6_SUBNETS_IO(w)
#define SUBS_CTX(w) ((SubsCtx *)(void *)((w) + IDEMIP_IP6_SUBNETS_OFF_CTX))

// --- the clock -------------------------------------------------------------------

static IdemIpMs subs_get(const embed_stored_u64 *stored)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = stored);
}

static void subs_set(embed_stored_u64 *stored, IdemIpMs count)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = stored, .count = count);
}

static embed_bool subs_begin(embed_u8 *work, embed_u32 now_ms)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    SUBS_IO(work)->status = IDEMIP_ERR;
    if (ctx->ready != SUBS_READY)
    {
        return EMBED_FALSE;
    }
    subs_set(&ctx->now_ms, idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, now_ms));
    return EMBED_TRUE;
}

static IdemIpMs subs_end_of(const SubsCtx *ctx, embed_u32 life_s)
{
    return (life_s == IDEMIP_DHCP6_INFINITY) ? SUBS_NEVER : subs_get(&ctx->now_ms) + idemip_ms_from_s(life_s);
}

// The whole seconds to @p at. RFC 9915 sec 18.2.10.1 has no lifetime longer than what is left of the delegated prefix.
//
// RFC 9915 sec 6.3: "the preferred and valid lifetimes of those addresses MUST be no longer than the remaining
// preferred and valid lifetimes, respectively, for the delegated prefix at any time."
// RFC 9915 sec 6.3: "the advertised preferred and valid lifetimes MUST NOT exceed the corresponding remaining lifetimes
// of the delegated prefix."
// RFC 9915 sec 18.2.10.1: "the preferred and valid lifetimes of those addresses MUST be no longer than the remaining
// preferred and valid lifetimes, respectively, for the delegated prefix at any time."
// RFC 9915 sec 18.2.10.1: "the advertised preferred and valid lifetimes MUST NOT exceed the corresponding remaining
// lifetimes of the delegated prefix."
// RFC 9096 sec 3.3: "the advertised preferred and valid lifetimes MUST NOT exceed the"
static embed_u32 subs_left(const SubsCtx *ctx, const embed_stored_u64 *at)
{
    const IdemIpMs now = subs_get(&ctx->now_ms);
    const IdemIpMs end = subs_get(at);
    if (end == SUBS_NEVER)
    {
        return IDEMIP_DHCP6_INFINITY;
    }
    return (end > now) ? idemip_ms_to_s(end - now) : 0u;
}

// --- the interfaces -----------------------------------------------------------------

static embed_bool subs_serves(const SubsPort *port)
{
    return (embed_bool)(port->ndp != EMBED_NULL && !port->uplink);
}

// The interfaces that a prefix is for. The link that the prefix came by gets none of it.
//
// RFC 9762 sec 7.2: "That interface MUST NOT be the interface the prefix is obtained from."
static embed_u32 subs_ports(const SubsCtx *ctx, const SubsPrefix *row)
{
    embed_u32 set = 0u;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        set |= (subs_serves(&ctx->port[i]) && i != row->is.netif) ? (embed_u32)1u << i : 0u;
    }
    return set;
}

// RFC 7084 sec 4.1 G-4: "By default, an IPv6 CE router that has no default router(s) on its WAN interface MUST NOT
// advertise itself as an IPv6 default router on its LAN interfaces." A router with no uplink has no such rule.
static embed_bool subs_open(const SubsCtx *ctx)
{
    embed_bool uplink = EMBED_FALSE;
    embed_bool found = EMBED_FALSE;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        const SubsPort *const port = &ctx->port[i];
        if (port->ndp != EMBED_NULL && port->uplink)
        {
            embed_u8 *const cache = port->bare ? port->ndp : IDEMIP_NDP_IO(port->ndp)->bind_args.nd6;
            Nd6.router_any(cache);
            uplink = EMBED_TRUE;
            // Each term is a flag, so the bitwise form is the same truth with no branch for each one.
            found = (embed_bool)((unsigned)found | (unsigned)(IDEMIP_ND6_IO(cache)->status == IDEMIP_OK));
        }
    }
    return (embed_bool)(found || !uplink);
}

static void subs_tell_open(embed_u8 *work, embed_bool open)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        embed_u8 *const ra = subs_serves(&ctx->port[i]) ? IDEMIP_NDP_IO(ctx->port[i].ndp)->bind_args.ra : EMBED_NULL;
        if (ra != EMBED_NULL)
        {
            RaIo *const io = IDEMIP_RA_IO(ra);
            io->time_args = (RaTimeArgs){.now_ms = ctx->tick_ms, .rand = ctx->rand};
            io->edge_args = (RaEdgeArgs){.edge = EMBED_TRUE, .open = open};
            Ra.edge(ra);
        }
    }
    ctx->told = EMBED_TRUE;
    ctx->open = open;
}

// An interface that began its IPv6 again has no subnet. Its messages have their own list, which stayed.
static embed_u8 subs_started(const SubsCtx *ctx)
{
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        const SubsPort *const port = &ctx->port[i];
        if (subs_serves(port) && port->runs != IDEMIP_NDP_IO(port->ndp)->runs)
        {
            return i;
        }
    }
    return SUBS_NONE;
}

static void subs_start(embed_u8 *work, embed_u8 index)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    SubsPort *const port = &ctx->port[index];
    port->runs = IDEMIP_NDP_IO(port->ndp)->runs;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        SubsPrefix *const row = &ctx->prefix[i];
        row->due |= (row->state == SUBS_LIVE) ? subs_ports(ctx, row) & ((embed_u32)1u << index) : 0u;
    }
}

// --- the subnets --------------------------------------------------------------------

static embed_u64 subs_top(const embed_u8 *addr)
{
    // Explicit cast narrows the read to its width.
    return ((embed_u64)(embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr, .width = MMGR_ENDIAN_32)
            << 32) |
           (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr + 4u, .width = MMGR_ENDIAN_32);
}

// The subnets that a prefix of @p len bits has, less one.
static embed_u64 subs_last(embed_u8 len)
{
    return (len < SUBS_BITS) ? ~(embed_u64)0u >> len : 0u;
}

// The subnet of one interface. RFC 7084 sec 4.3 L-2: "The IPv6 CE router MUST assign a separate /64 from its delegated
// prefix(es) (and ULA prefix if configured to provide ULA addressing) for each of its LAN interfaces." RFC 6603 sec
// 4.1: "The requesting router MUST NOT assign the excluded prefix to any of its downstream interfaces." So the order
// goes past each subnet that has a part of it. False where the prefix has no subnet left.
//
// RFC 7084 sec 4.2: "The IPv6 CE router MUST be prepared to accept a delegated prefix size different from what is given
// in the hint."
// RFC 9762 sec 7.2: "If the delegated prefix is too long to be used for SLAAC, the client MUST ignore it"
// RFC 9762 sec 7.2: "the client SHOULD accept it, allocate one or more longer prefixes suitable for SLAAC"
static embed_bool subs_make(const SubsPrefix *row, embed_u8 number, embed_u8 *subnet)
{
    const embed_u64 last = subs_last(row->is.len);
    embed_u64 at = number;
    if (row->is.excluded_len != 0u && at >= (subs_top(row->is.excluded) & last))
    {
        at += subs_last(row->is.excluded_len) + 1u;
    }
    if (row->is.len > SUBS_BITS || at > last)
    {
        return EMBED_FALSE;
    }
    const embed_u64 top = subs_top(row->is.prefix) | at;
    mmgr_buf_zero(subnet, IDEMIP_IP6_ADDR_LEN);
    // Explicit casts narrow the two halves of the prefix.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = subnet, .val = (embed_u32)(top >> 32), .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = subnet + 4u, .val = (embed_u32)top, .width = MMGR_ENDIAN_32);
    return EMBED_TRUE;
}

// RFC 7084 sec 4.2 WPD-3: "If the delegated prefix is too small to address all of its interfaces, the IPv6 CE router
// SHOULD log a system management error."
static void subs_check_size(embed_u8 *work, const SubsPrefix *row)
{
    const SubsCtx *const ctx = SUBS_CTX(work);
    const embed_u32 set = subs_ports(ctx, row);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        embed_u8 subnet[IDEMIP_IP6_ADDR_LEN];
        if ((set & ((embed_u32)1u << i)) != 0u && !subs_make(row, ctx->port[i].number, subnet))
        {
            SUBS_IO(work)->events |= IDEMIP_IP6_SUBNETS_EV_SMALL;
        }
    }
}

// The change of one prefix goes to one interface. The router of a prefix also has the whole of it in a Route
// Information option, RFC 7084 sec 4.3 L-3: "An IPv6 CE router MUST advertise itself as a router for the delegated
// prefix(es)". False where a table has no room.
//
// RFC 7084 sec 4.3: "An IPv6 CE router MUST advertise itself as a router for the delegated prefix(es)"
// RFC 7084 sec 4.3: "the Prefix Information option's A and L flags MUST be set to 1 by default."
static embed_bool subs_give(embed_u8 *work, SubsPrefix *row, embed_u8 index)
{
    const SubsCtx *const ctx = SUBS_CTX(work);
    const SubsPort *const port = &ctx->port[index];
    const embed_u32 bit = (embed_u32)1u << index;
    const embed_bool live = (embed_bool)(row->state == SUBS_LIVE);
    embed_u8 subnet[IDEMIP_IP6_ADDR_LEN];
    const embed_bool fits = subs_make(row, port->number, subnet);
    NdpIo *const io = IDEMIP_NDP_IO(port->ndp);
    io->subnet_args = (NdpSubnetArgs){.prefix = fits ? subnet : EMBED_NULL,
                                      .route = row->is.prefix,
                                      .valid_s = live ? subs_left(ctx, &row->valid_at) : 0u,
                                      .preferred_s = live ? subs_left(ctx, &row->preferred_at) : 0u,
                                      .now_ms = ctx->tick_ms,
                                      .rand = ctx->rand,
                                      .route_len = row->is.len,
                                      .off_link = port->off_link,
                                      .manual = port->manual};
    Ndp.subnet(port->ndp);
    row->given = live ? (row->given | bit) : (row->given & ~bit);
    if (io->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    row->due &= ~bit;
    return EMBED_TRUE;
}

// The interfaces that can take the change of a prefix now. One with no IPv6 waits until it has some, and a prefix that
// ended goes out of its messages anyway.
static embed_u32 subs_can(const SubsCtx *ctx, const SubsPrefix *row)
{
    embed_u32 set = row->due;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        set &= (row->state == SUBS_LIVE && ctx->port[i].runs == 0u) ? ~((embed_u32)1u << i) : ~(embed_u32)0u;
    }
    return set;
}

// The prefix whose change goes next, or null. Two prefixes can have the same subnet, so an old one goes first.
static SubsPrefix *subs_next(embed_u8 *work)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    SubsPrefix *next = EMBED_NULL;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        SubsPrefix *const row = &ctx->prefix[i];
        if (subs_can(ctx, row) != 0u && (next == EMBED_NULL || row->state == SUBS_OLD))
        {
            next = row;
        }
    }
    return next;
}

// --- the prefixes ---------------------------------------------------------------------

// The time of a prefix is over. Another one can have the same subnet, so each live one goes out again behind it.
//
// RFC 7084 sec 4.3: "then the IPv6 CE router MUST immediately advertise the old prefix with a Preferred Lifetime of
// zero"
static void subs_end(embed_u8 *work, SubsPrefix *row)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    row->state = SUBS_OLD;
    row->due = row->given;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        SubsPrefix *const other = &ctx->prefix[i];
        other->due |= (other->state == SUBS_LIVE) ? subs_ports(ctx, other) : 0u;
    }
    SUBS_IO(work)->events |= IDEMIP_IP6_SUBNETS_EV_CHANGED;
}

static SubsPrefix *subs_expired(embed_u8 *work)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    const IdemIpMs now = subs_get(&ctx->now_ms);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        SubsPrefix *const row = &ctx->prefix[i];
        if (row->state == SUBS_LIVE && subs_get(&row->valid_at) <= now)
        {
            return row;
        }
    }
    return EMBED_NULL;
}

// The octets of a delegated prefix, with no bit past its length.
static void subs_mask(embed_u8 *out, const embed_u8 *prefix, embed_u8 len)
{
    for (embed_u8 i = 0u; i < IDEMIP_IP6_ADDR_LEN; i++)
    {
        const embed_u32 from = (embed_u32)i << 3;
        const embed_u32 bits = (len > from) ? len - from : 0u;
        // Explicit cast narrows the octet after its mask.
        out[i] = (embed_u8)((bits < 8u) ? prefix[i] & ~(0xFFu >> bits) : prefix[i]);
    }
}

static SubsName subs_read(const Dhcp6Prefix *from, embed_u8 netif)
{
    SubsName name;
    mmgr_buf_zero(&name, EMBED_SIZEOF(name));
    name.len = from->len;
    name.netif = netif;
    subs_mask(name.prefix, from->prefix, from->len);
#if IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    if (from->excluded_len > from->len)
    {
        name.excluded_len = from->excluded_len;
        subs_mask(name.excluded, from->excluded, from->excluded_len);
    }
#endif
    return name;
}

// The place of a prefix: its own, a free one, or the one of an old prefix that each interface knows of. Null with none.
static SubsPrefix *subs_place(SubsCtx *ctx, const SubsName *name)
{
    SubsPrefix *spare = EMBED_NULL;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        SubsPrefix *const row = &ctx->prefix[i];
        if (row->state != SUBS_FREE &&
            idemip_bytes_eq((const embed_u8 *)&row->is, (const embed_u8 *)name, EMBED_SIZEOF(*name)))
        {
            return row;
        }
        if (row->state == SUBS_FREE)
        {
            spare = row;
        }
        else if (row->state == SUBS_OLD && row->due == 0u && spare == EMBED_NULL)
        {
            spare = row;
        }
        else
        {
            // The place has a prefix that an interface uses.
        }
    }
    if (spare != EMBED_NULL)
    {
        mmgr_buf_zero(spare, EMBED_SIZEOF(*spare));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &spare->is, .src = name, .bytes = EMBED_SIZEOF(spare->is));
    }
    return spare;
}

// RFC 9096 sec 3.5: "CE routers receiving DHCPv6 IA Prefix options with a 0 "valid-lifetime" MUST advertise the
// corresponding sub-prefixes (as they would be generated for the same leased prefix with a non-zero lifetime) with PIOs
// with both the "Preferred Lifetime" and the "Valid Lifetime" set to 0". A prefix that is new to this router can be one
// of its time before a restart, so it goes out too.
static void subs_take_ended(embed_u8 *work, SubsPrefix *row)
{
    if (row->state == SUBS_FREE)
    {
        row->state = SUBS_OLD;
        row->due = subs_ports(SUBS_CTX(work), row);
    }
}

static void subs_take(embed_u8 *work, const Dhcp6Prefix *from, embed_bool renewed)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    const SubsName name = subs_read(from, SUBS_IO(work)->learn_args.netif);
    SubsPrefix *const row =
        (from->len != 0u && from->len <= IDEMIP_IP6_ADDR_LEN * 8u) ? subs_place(ctx, &name) : EMBED_NULL;
    if (row == EMBED_NULL)
    {
        SUBS_IO(work)->events |= IDEMIP_IP6_SUBNETS_EV_FULL;
        return;
    }
    if (from->valid_s == 0u)
    {
        subs_take_ended(work, row);
        return;
    }
    const embed_bool fresh = (embed_bool)(row->state != SUBS_LIVE);
    row->named = EMBED_TRUE;
    row->state = SUBS_LIVE;
    if (fresh || renewed)
    {
        const embed_u32 preferred_s = (from->preferred_s < from->valid_s) ? from->preferred_s : from->valid_s;
        subs_set(&row->valid_at, subs_end_of(ctx, from->valid_s));
        subs_set(&row->preferred_at, subs_end_of(ctx, preferred_s));
        row->due = subs_ports(ctx, row);
    }
    if (fresh)
    {
        SUBS_IO(work)->events |= IDEMIP_IP6_SUBNETS_EV_CHANGED;
        subs_check_size(work, row);
    }
}

// --- the time ----------------------------------------------------------------------------

static embed_bool subs_step(embed_u8 *work)
{
    SubsCtx *const ctx = SUBS_CTX(work);
    const embed_bool open = subs_open(ctx);
    if (!ctx->told || open != ctx->open)
    {
        subs_tell_open(work, open);
        return EMBED_TRUE;
    }
    SubsPrefix *const over = subs_expired(work);
    if (over != EMBED_NULL)
    {
        subs_end(work, over);
        return EMBED_TRUE;
    }
    const embed_u8 started = subs_started(ctx);
    if (started != SUBS_NONE)
    {
        subs_start(work, started);
        return EMBED_TRUE;
    }
    SubsPrefix *const row = subs_next(work);
    const IdemIpMs now = subs_get(&ctx->now_ms);
    if (row == EMBED_NULL || subs_get(&ctx->retry_at) > now)
    {
        return EMBED_FALSE;
    }
    const embed_u32 set = subs_can(ctx, row);
    // The first interface of the set, which is not empty.
    embed_u8 index = 0u;
    for (embed_u8 i = IDEMIP_NETIF_COUNT; i > 0u; i--)
    {
        // Explicit cast narrows a place of the table.
        index = ((set & ((embed_u32)1u << (i - 1u))) != 0u) ? (embed_u8)(i - 1u) : index;
    }
    const embed_bool room = subs_give(work, row, index);
    if (!room)
    {
        SUBS_IO(work)->events |= IDEMIP_IP6_SUBNETS_EV_FULL;
        subs_set(&ctx->retry_at, now + IDEMIP_IP6_SUBNETS_RETRY_MS);
    }
    return EMBED_TRUE;
}

// --- the entries ---------------------------------------------------------------------------

void idemip_ip6_subnets_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_IP6_SUBNETS_BORROW);
    SUBS_CTX(work)->ready = SUBS_READY;
    SUBS_IO(work)->status = IDEMIP_OK;
}

// RFC 7084 sec 4.2: "it MUST ask for a prefix large enough to assign one /64 for each of its interfaces, rounded up to
// the nearest nibble"
void idemip_ip6_subnets_if_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SubnetsIo *const io = SUBS_IO(work);
    SubsCtx *const ctx = SUBS_CTX(work);
    const Ip6SubnetsIfArgs *const args = &io->if_args;
    io->status = IDEMIP_ERR;
    const embed_bool bare = (embed_bool)(args->ndp == EMBED_NULL && args->uplink);
    if (ctx->ready != SUBS_READY || (args->ndp == EMBED_NULL && !bare))
    {
        return;
    }
    const embed_u8 *const cache = bare ? args->nd6 : IDEMIP_NDP_IO(args->ndp)->bind_args.nd6;
    if (cache == EMBED_NULL)
    {
        return;
    }
    const embed_u8 index = bare ? args->index : IDEMIP_NDP_IO(args->ndp)->bind_args.index;
    if (index >= (embed_u8)IDEMIP_NETIF_COUNT)
    {
        return;
    }
    SubsPort *const port = &ctx->port[index];
    const embed_bool numbered = subs_serves(port);
    const embed_u8 number = numbered ? port->number : ctx->numbers;
    *port = (SubsPort){.ndp = bare ? args->nd6 : args->ndp,
                       .number = number,
                       .uplink = args->uplink,
                       .off_link = args->off_link,
                       .manual = args->manual,
                       .bare = bare};
    if (!numbered && !args->uplink)
    {
        ctx->numbers++;
    }
    ctx->told = EMBED_FALSE;
    embed_u32 bits = 0u;
    while (((embed_u32)1u << bits) < ctx->numbers)
    {
        bits += 4u;
    }
    // Explicit cast narrows the length, 64 at most.
    io->hint_len = (ctx->numbers != 0u) ? (embed_u8)(SUBS_BITS - bits) : 0u;
    io->status = IDEMIP_OK;
}

// RFC 7084 sec 4.3: "The value of the ULA prefix SHOULD be configurable."
void idemip_ip6_subnets_learn(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    const Ip6SubnetsLearnArgs *const args = &SUBS_IO(work)->learn_args;
    if (!subs_begin(work, args->now_ms) || (args->prefixes == EMBED_NULL && args->count != 0u))
    {
        return;
    }
    SubsCtx *const ctx = SUBS_CTX(work);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        ctx->prefix[i].named = EMBED_FALSE;
    }
    for (embed_u8 i = 0u; i < args->count; i++)
    {
        subs_take(work, &args->prefixes[i], args->renewed);
    }
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        SubsPrefix *const row = &ctx->prefix[i];
        if (row->state == SUBS_LIVE && row->is.netif == args->netif && !row->named)
        {
            subs_end(work, row);
        }
    }
    SUBS_IO(work)->status = IDEMIP_OK;
}

// The six steps of RFC 4193 sec 3.2.2. SHA-1 is the digest that step 4 names, and nothing here is a secret.
//
// RFC 4193 sec 3.2.1: "Locally assigned Global IDs MUST be generated with a pseudo-random algorithm consistent with
// [RANDOM]."
// RFC 4193 sec 3.2: "They MUST NOT be assigned sequentially or with well-known numbers."
// RFC 7084 sec 4.3: "The IPv6 CE router SHOULD be capable of generating a ULA prefix [RFC4193]."
void idemip_ip6_subnets_generate(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SubnetsIo *const io = SUBS_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP6_LOCAL_PREFIX
    const Ip6SubnetsGenerateArgs *const args = &io->generate_args;
    if (SUBS_CTX(work)->ready != SUBS_READY || args->mac == EMBED_NULL || args->scratch == EMBED_NULL ||
        args->prefix == EMBED_NULL)
    {
        return;
    }
    // RFC 4291 Appendix A has the octets FF and FE in the middle of the hardware address for its EUI-64 identifier.
    static const embed_u8 middle[2] = {0xFFu, 0xFEu};
    embed_u8 time[8];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = time, .val = args->time, .width = MMGR_ENDIAN_64);
    sha1.begin(args->scratch);
    sha1.take(args->scratch, time, EMBED_SIZEOF(time));
    sha1.take(args->scratch, args->mac, IDEMIP_MAC_LEN / 2u);
    sha1.take(args->scratch, middle, EMBED_SIZEOF(middle));
    sha1.take(args->scratch, args->mac + (IDEMIP_MAC_LEN / 2u), IDEMIP_MAC_LEN / 2u);
    const embed_u8 *const digest = sha1.finish(args->scratch);
    mmgr_buf_zero(args->prefix, IDEMIP_IP6_ADDR_LEN);
    args->prefix[0] = SUBS_LOCAL;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = args->prefix + 1u, .src = digest + IDEMIP_SHA1_LEN - SUBS_GLOBAL_ID,
               .bytes = SUBS_GLOBAL_ID);
    io->status = IDEMIP_OK;
#endif
}

void idemip_ip6_subnets_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SubnetsIo *const io = SUBS_IO(work);
    const SubsCtx *const ctx = SUBS_CTX(work);
    const embed_u8 *const addr = io->find_args.addr;
    io->status = IDEMIP_ERR;
    io->live = EMBED_FALSE;
    if (ctx->ready != SUBS_READY || addr == EMBED_NULL)
    {
        return;
    }
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        const SubsPrefix *const row = &ctx->prefix[i];
        const embed_bool in = (embed_bool)(row->state != SUBS_FREE && !io->live &&
                                           idemip_ip6_addr_prefix_eq(addr, row->is.prefix, row->is.len));
        if (in &&
            (row->is.excluded_len == 0u || !idemip_ip6_addr_prefix_eq(addr, row->is.excluded, row->is.excluded_len)))
        {
            io->status = IDEMIP_OK;
            io->netif = row->is.netif;
            io->live = (embed_bool)(row->state == SUBS_LIVE);
        }
    }
}

// RFC 7084 sec 4.4.1: "Each packet sent on a 6rd or native WAN interface MUST be directed such that its source IP
// address is derived from the delegated prefix associated with the particular interface from which the packet is being
// sent" RFC 7084 sec 4.4.1: "The CE router MUST allow different as well as identical delegated prefixes to be
// configured via each (6rd or native) WAN interface."
void idemip_ip6_subnets_sends(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SubnetsIo *const io = SUBS_IO(work);
    const SubsCtx *const ctx = SUBS_CTX(work);
    const Ip6SubnetsSendArgs *const args = &io->send_args;
    io->status = IDEMIP_ERR;
    io->live = EMBED_FALSE;
    if (ctx->ready != SUBS_READY || args->src == EMBED_NULL || args->netif >= (embed_u8)IDEMIP_NETIF_COUNT)
    {
        return;
    }
    embed_bool other = EMBED_FALSE;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        const SubsPrefix *const row = &ctx->prefix[i];
        if (row->state == SUBS_LIVE && idemip_ip6_addr_prefix_eq(args->src, row->is.prefix, row->is.len))
        {
            const embed_bool here = (embed_bool)(row->is.netif == args->netif);
            io->live = (embed_bool)(io->live || here);
            other = (embed_bool)(other || (!here && row->is.netif != IDEMIP_IP6_SUBNETS_FIXED));
        }
    }
    io->status = (ctx->port[args->netif].uplink && other && !io->live) ? IDEMIP_ERR : IDEMIP_OK;
}

// A prefix that ended keeps its row, so a router that had one time a prefix stays open. A packet from an address of an
// old prefix has the error of L-14.
//
// RFC 7084 sec 4.1: "The IPv6 CE router MUST NOT forward any IPv6 traffic between its LAN interface(s) and its WAN
// interface until the router has successfully completed the IPv6 address and the delegated prefix acquisition process."
void idemip_ip6_subnets_passes(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SubnetsIo *const io = SUBS_IO(work);
    const SubsCtx *const ctx = SUBS_CTX(work);
    const Ip6SubnetsPassArgs *const args = &io->pass_args;
    io->status = IDEMIP_ERR;
    if (ctx->ready != SUBS_READY || args->from >= (embed_u8)IDEMIP_NETIF_COUNT ||
        args->to >= (embed_u8)IDEMIP_NETIF_COUNT)
    {
        return;
    }
    embed_bool passes = (embed_bool)(ctx->port[args->from].uplink == ctx->port[args->to].uplink);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        const SubsName *const is = &ctx->prefix[i].is;
        // RFC 4193 sec 3.1 has fc00::/7 for the private prefixes.
        const embed_bool local =
            (embed_bool)(is->netif == IDEMIP_IP6_SUBNETS_FIXED && (is->prefix[0] & 0xFEu) == 0xFCu);
        passes = (embed_bool)(passes || (ctx->prefix[i].state != SUBS_FREE && !local));
    }
    io->status = passes ? IDEMIP_OK : IDEMIP_ERR;
}

void idemip_ip6_subnets_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SubnetsIo *const io = SUBS_IO(work);
    if (subs_begin(work, io->tick_args.now_ms))
    {
        SUBS_CTX(work)->rand = io->tick_args.rand;
        io->status = subs_step(work) ? IDEMIP_OK : IDEMIP_BUSY;
    }
}

void idemip_ip6_subnets_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ip6SubnetsIo *const io = SUBS_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!subs_begin(work, io->tick_args.now_ms))
    {
        return;
    }
    const SubsCtx *const ctx = SUBS_CTX(work);
    const IdemIpMs now = subs_get(&ctx->now_ms);
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        const SubsPrefix *const row = &ctx->prefix[i];
        const IdemIpMs end = subs_get(&row->valid_at);
        until = (row->state == SUBS_LIVE && end != SUBS_NEVER) ? ms.nearer(until, now, end) : until;
    }
    until = (subs_next(work) != EMBED_NULL) ? ms.nearer(until, now, subs_get(&ctx->retry_at)) : until;
    const unsigned due =
        (unsigned)!ctx->told | (unsigned)(subs_open(ctx) != ctx->open) | (unsigned)(subs_started(ctx) != SUBS_NONE);
    io->until_ms = (due != 0u) ? 0u : until;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_IP6_SUBNETS
