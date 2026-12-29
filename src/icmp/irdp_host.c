// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file irdp_host.c
 * @brief The default router list of RFC 1256 sec 5.3, and the solicitations of a host.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/icmp/irdp_host.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_HOST

#include "endian/endian.h"
#include "src/checksum.h"
#include "src/ip/ip4_addr.h"
#include "src/ms.h"

EMBED_BEGIN_DECLS

// One place in the list.
typedef struct
{
    embed_u32 addr;      // 0 for a free place
    embed_u32 told_addr; // the router of this place that the caller has a route for, or 0
    embed_i32 preference;
    embed_u32 start_ms; // when its timer started
    embed_u16 lifetime_s;
    embed_u8 told_rank; // the metric of that route
    embed_bool configured;
    embed_u8 pad[(1u << IDEMIP_IRDP_HOST_ENTRY_SHIFT) - ((4u * 4u) + 3u + EMBED_SIZEOF(embed_bool))];
} IrdpHostRow;

typedef struct
{
    const IrdpHostCfg *cfg; // EMBED_NULL in a borrow with no bind
    embed_u32 now_ms;
    embed_u32 next_ms; // when the next solicitation is due
    embed_u8 left;     // the solicitations still to send
    embed_bool on;     // PerformRouterDiscovery
    embed_bool owed;
    embed_u32 ready;
} IrdpHostCtx;

IDEMIP_ASSERT_REGION(IDEMIP_IRDP_HOST_OFF_CTX, EMBED_SIZEOF(IrdpHostCtx), IDEMIP_IRDP_HOST_OFF_LIST,
                     "irdp_host's context");
EMBED_STATIC_ASSERT((IDEMIP_IRDP_HOST_CTX_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_IRDP_HOST_CTX_BYTES must be a multiple of IDEMIP_ALIGN: the list starts at its end");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(IrdpHostRow) == (1u << IDEMIP_IRDP_HOST_ENTRY_SHIFT),
                    "an entry must be 1 << IDEMIP_IRDP_HOST_ENTRY_SHIFT wide");

#define IRDP_HOST_IO(w) IDEMIP_IRDP_HOST_IO(w)
#define IRDP_HOST_CTX(w) ((IrdpHostCtx *)(void *)((w) + IDEMIP_IRDP_HOST_OFF_CTX))

// The mark that bind leaves. A borrow of other octets does not have it.
#define IRDP_HOST_READY 0x49524448u
#define IRDP_HOST_AT(w, i)                                                                                             \
    ((IrdpHostRow *)(void *)((w) + IDEMIP_IRDP_HOST_OFF_LIST + ((embed_word)(i) << IDEMIP_IRDP_HOST_ENTRY_SHIFT)))
#define IRDP_HOST_ROWS ((embed_u8)IDEMIP_IRDP_HOST_ROUTERS)

#define IRDP_HOST_MASK_31 0xFFFFFFFEu // RFC 3021 sec 2.1: a subnet with this mask has no broadcast address
#define IRDP_HOST_HALF_CLOCK 0x80000000u

// --- the list --------------------------------------------------------------------------

// Whether the router of a place can be a default router. sec 5.1 has the lowest preference level for one that cannot.
static embed_bool irdp_host_usable(const IrdpHostRow *row)
{
    return (embed_bool)(row->addr != 0u && row->preference != IDEMIP_IRDP_NOT_DEFAULT);
}

// How many routers are better than the one at @p at. The first of two with the same preference level is the better one.
//
// RFC 1256 sec 2: "it is expected to choose from those router addresses that have the highest preference level"
static embed_u8 irdp_host_rank(embed_u8 *work, embed_u8 at)
{
    const embed_i32 preference = IRDP_HOST_AT(work, at)->preference;
    embed_u8 rank = 0u;
    for (embed_u8 i = 0u; i < IRDP_HOST_ROWS; i++)
    {
        const IrdpHostRow *const row = IRDP_HOST_AT(work, i);
        if (irdp_host_usable(row) && (row->preference > preference || (row->preference == preference && i < at)))
        {
            rank++;
        }
    }
    return rank;
}

static IrdpHostRow *irdp_host_find(embed_u8 *work, embed_u32 addr)
{
    for (embed_u8 i = 0u; i < IRDP_HOST_ROWS; i++)
    {
        IrdpHostRow *const row = IRDP_HOST_AT(work, i);
        if (row->addr == addr)
        {
            return row;
        }
    }
    return EMBED_NULL;
}

// The worst router that came by an advertisement, or EMBED_NULL when each one is configured.
static IrdpHostRow *irdp_host_worst(embed_u8 *work)
{
    IrdpHostRow *worst = EMBED_NULL;
    for (embed_u8 i = 0u; i < IRDP_HOST_ROWS; i++)
    {
        IrdpHostRow *const row = IRDP_HOST_AT(work, i);
        if (!row->configured && (worst == EMBED_NULL || row->preference <= worst->preference))
        {
            worst = row;
        }
    }
    return worst;
}

// The place that has a route which the list does not have any more.
static embed_u8 irdp_host_left_behind(embed_u8 *work)
{
    embed_u8 at = 0u;
    while (at < IRDP_HOST_ROWS && (IRDP_HOST_AT(work, at)->told_addr == 0u ||
                                   (irdp_host_usable(IRDP_HOST_AT(work, at)) &&
                                    IRDP_HOST_AT(work, at)->told_addr == IRDP_HOST_AT(work, at)->addr)))
    {
        at++;
    }
    return at;
}

// The place whose router has no route, or a route with another metric.
static embed_u8 irdp_host_untold(embed_u8 *work)
{
    embed_u8 at = 0u;
    while (at < IRDP_HOST_ROWS &&
           (!irdp_host_usable(IRDP_HOST_AT(work, at)) ||
            (IRDP_HOST_AT(work, at)->told_addr != 0u && IRDP_HOST_AT(work, at)->told_rank == irdp_host_rank(work, at))))
    {
        at++;
    }
    return at;
}

// --- the calls --------------------------------------------------------------------------

// Each call ends here, so the results are the ones of the list and the timer.
static void irdp_host_report(embed_u8 *work, IdemIpStatus status)
{
    IrdpHostIo *const io = IRDP_HOST_IO(work);
    const IrdpHostCtx *const ctx = IRDP_HOST_CTX(work);
    io->status = status;
    io->next_ms = ctx->next_ms;
    io->left = ctx->left;
    io->owed = ctx->owed;
    io->changed = (embed_bool)(irdp_host_left_behind(work) < IRDP_HOST_ROWS || irdp_host_untold(work) < IRDP_HOST_ROWS);
}

// The start of each call but bind. False where no bind gave the borrow a configuration.
static embed_bool irdp_host_begin(embed_u8 *work)
{
    IrdpHostIo *const io = IRDP_HOST_IO(work);
    io->status = IDEMIP_ERR;
    io->len = 0u;
    io->router = 0u;
    io->rank = 0u;
    io->gone = EMBED_FALSE;
    return (embed_bool)(IRDP_HOST_CTX(work)->ready == IRDP_HOST_READY && IRDP_HOST_CTX(work)->cfg != EMBED_NULL);
}

// RFC 1256 sec 5.1: "A host that implements the ICMP router discovery messages must allow for the following variables
// to be configured by system management;"
void idemip_irdp_host_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    const IrdpHostCfg *const cfg = IRDP_HOST_IO(work)->bind_args.cfg;
    const embed_bool ok = (embed_bool)(cfg != EMBED_NULL && (cfg->count == 0u || cfg->addresses != EMBED_NULL));
    mmgr_buf_zero(work + IDEMIP_IRDP_HOST_OFF_CTX, IDEMIP_IRDP_HOST_BORROW - IDEMIP_IRDP_HOST_OFF_CTX);
    IRDP_HOST_CTX(work)->cfg = ok ? cfg : EMBED_NULL;
    IRDP_HOST_CTX(work)->ready = IRDP_HOST_READY;
    (void)irdp_host_begin(work);
    irdp_host_report(work, ok ? IDEMIP_OK : IDEMIP_ERR);
}

// A value from 0 to @p range. The product of two 32-bit numbers fits 64 bits.
static embed_u32 irdp_host_draw(embed_u32 rand, embed_u32 range)
{
    // Explicit casts widen for the product, and narrow its high half.
    return (embed_u32)(((embed_u64)rand * ((embed_u64)range + 1u)) >> 32u);
}

// sec 5.3: a host "should delay that transmission for a random amount of time between 0 and MAX_SOLICITATION_DELAY."
void idemip_irdp_host_start(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IrdpHostCtx *const ctx = IRDP_HOST_CTX(work);
    const IrdpHostTimeArgs *const args = &IRDP_HOST_IO(work)->time_args;
    ctx->on = EMBED_TRUE;
    ctx->owed = EMBED_FALSE;
    ctx->left = (embed_u8)IDEMIP_IRDP_SOLICITATIONS;
    ctx->next_ms = args->now_ms + irdp_host_draw(args->rand, IDEMIP_IRDP_SOLICITATION_DELAY_MS);
    irdp_host_report(work, IDEMIP_OK);
}

// RFC 1256 sec 5.3: "the host must desist from sending any solicitations on that interface (even if none have been sent
// yet)"
static void irdp_host_desist(IrdpHostCtx *ctx)
{
    ctx->left = 0u;
    ctx->owed = EMBED_FALSE;
}

void idemip_irdp_host_stop(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IRDP_HOST_CTX(work)->on = EMBED_FALSE;
    irdp_host_desist(IRDP_HOST_CTX(work));
    irdp_host_report(work, IDEMIP_OK);
}

// An address that one node can have.
static embed_bool irdp_host_is_node(embed_u32 addr)
{
    const IdemIpIp4AddrType type = idemip_ip4_addr_type(addr);
    return (embed_bool)(type == IDEMIP_IP4_TYPE_UNICAST || type == IDEMIP_IP4_TYPE_LINK_LOCAL);
}

// Gives a place its router. The route that the caller has for this place stays known until a change reports it.
static void irdp_host_put(IrdpHostRow *row, const IrdpHostRow *next)
{
    row->addr = next->addr;
    row->preference = next->preference;
    row->start_ms = next->start_ms;
    row->lifetime_s = next->lifetime_s;
    row->configured = next->configured;
}

// RFC 1122 sec 3.3.1.6 (3): "A list of default gateways, with a preference level" that a person can enter.
//
// RFC 1256 sec 5.1: "each host implementation must support a configurable list of default router addresses."
void idemip_irdp_host_configure(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    const IrdpHostRouterArgs *const args = &IRDP_HOST_IO(work)->router_args;
    if (!irdp_host_is_node(args->addr))
    {
        irdp_host_report(work, IDEMIP_ERR);
        return;
    }
    IrdpHostRow *row = irdp_host_find(work, args->addr);
    row = (row != EMBED_NULL) ? row : irdp_host_find(work, 0u);
    row = (row != EMBED_NULL) ? row : irdp_host_worst(work);
    if (row == EMBED_NULL)
    {
        irdp_host_report(work, IDEMIP_BUSY); // each place has a configured router, and a forget frees one
        return;
    }
    irdp_host_put(row, &(IrdpHostRow){.addr = args->addr, .preference = args->preference, .configured = EMBED_TRUE});
    irdp_host_report(work, IDEMIP_OK);
}

void idemip_irdp_host_forget(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IrdpHostRow *const row = irdp_host_find(work, IRDP_HOST_IO(work)->router_args.addr);
    const embed_bool found = (embed_bool)(row != EMBED_NULL && row->configured);
    if (found)
    {
        irdp_host_put(row, &(IrdpHostRow){0});
    }
    irdp_host_report(work, found ? IDEMIP_OK : IDEMIP_ERR);
}

// --- the advertisements --------------------------------------------------------------------

// sec 5.2, each test of a Router Advertisement.
//
// RFC 1256 sec 5.2: "A host must silently discard any received Router Advertisement messages that do not satisfy the
// following validity checks:"
static embed_bool irdp_host_valid(const IrdpHostReceiveArgs *args)
{
    const embed_u8 *const msg = args->msg;
    if (msg == EMBED_NULL || args->len < IDEMIP_IRDP_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    const embed_word entry = (embed_word)msg[IDEMIP_IRDP_OFF_WORDS] << 2;
    return (embed_bool)(msg[0] == IDEMIP_IRDP_ADVERTISEMENT && msg[1] == 0u && msg[IDEMIP_IRDP_OFF_COUNT] >= 1u &&
                        msg[IDEMIP_IRDP_OFF_WORDS] >= IDEMIP_IRDP_ENTRY_WORDS &&
                        args->len >= IDEMIP_IRDP_HDR_LEN + (msg[IDEMIP_IRDP_OFF_COUNT] * entry) &&
                        idemip_cksum_valid(msg, args->len));
}

// RFC 1256 sec 5.3 has the host ignore each address that does "not match one of the host's own addresses on the arrival
// interface, under the subnet mask associated with that address". An address of this host is not another node, and nor
// are the two of the subnet itself (RFC 1122 sec 3.2.1.3).
static embed_bool irdp_host_is_neighbor(const IrdpHostCfg *cfg, embed_u32 addr)
{
    embed_bool found = EMBED_FALSE;
    for (embed_u8 i = 0u; i < cfg->count; i++)
    {
        const IrdpHostAddress *const own = &cfg->addresses[i];
        const embed_u32 host = addr & ~own->netmask;
        const embed_bool subnet =
            (embed_bool)(own->netmask < IRDP_HOST_MASK_31 && (host == 0u || host == ~own->netmask));
        if (own->addr == addr)
        {
            return EMBED_FALSE;
        }
        if (((own->addr ^ addr) & own->netmask) == 0u && !subnet)
        {
            found = EMBED_TRUE;
        }
    }
    return (embed_bool)(found && irdp_host_is_node(addr));
}

void idemip_irdp_host_renumber(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    for (embed_u8 i = 0u; i < IRDP_HOST_ROWS; i++)
    {
        IrdpHostRow *const row = IRDP_HOST_AT(work, i);
        if (!row->configured && !irdp_host_is_neighbor(IRDP_HOST_CTX(work)->cfg, row->addr))
        {
            irdp_host_put(row, &(IrdpHostRow){0});
        }
    }
    irdp_host_report(work, IDEMIP_OK);
}

// One neighbor of an advertisement, by the three rules of sec 5.3. A Lifetime of 0 is a timer that is over, and a
// router with the lowest preference level "may be omitted from the default router list".
static void irdp_host_learn(embed_u8 *work, const IrdpHostRow *next)
{
    IrdpHostRow *row = irdp_host_find(work, next->addr);
    if (row != EMBED_NULL && row->configured)
    {
        return;
    }
    if (next->lifetime_s == 0u || !irdp_host_usable(next))
    {
        if (row != EMBED_NULL)
        {
            irdp_host_put(row, &(IrdpHostRow){0});
        }
        return;
    }
    row = (row != EMBED_NULL) ? row : irdp_host_find(work, 0u);
    if (row == EMBED_NULL)
    {
        row = irdp_host_worst(work);
        if (row == EMBED_NULL || row->preference >= next->preference)
        {
            return;
        }
    }
    irdp_host_put(row, next);
}

void idemip_irdp_host_receive(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IrdpHostCtx *const ctx = IRDP_HOST_CTX(work);
    const IrdpHostReceiveArgs *const args = &IRDP_HOST_IO(work)->receive_args;
    if (!ctx->on || !irdp_host_valid(args))
    {
        irdp_host_report(work, IDEMIP_ERR);
        return;
    }
    if (ctx->cfg->count == 0u)
    {
        // "A host cannot process an advertisement until it has determined its own IP address(es)"
        irdp_host_report(work, IDEMIP_BUSY);
        return;
    }
    const embed_u8 *entry = args->msg + IDEMIP_IRDP_HDR_LEN;
    for (embed_u8 i = 0u; i < args->msg[IDEMIP_IRDP_OFF_COUNT]; i++)
    {
        // Explicit cast keeps the bits: the field is "a 32-bit, signed, twos-complement integer"
        const IrdpHostRow next = {
            .addr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = entry, .width = MMGR_ENDIAN_32),
            .preference = (embed_i32)(embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = entry + 4u,
                                                           .width = MMGR_ENDIAN_32),
            .start_ms = IRDP_HOST_IO(work)->time_args.now_ms,
            .lifetime_s = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                .src = args->msg + IDEMIP_IRDP_OFF_LIFETIME, .width = MMGR_ENDIAN_16)};
        if (irdp_host_is_neighbor(ctx->cfg, next.addr))
        {
            irdp_host_learn(work, &next);
            if (irdp_host_usable(&next))
            {
                irdp_host_desist(ctx);
            }
        }
        entry += (embed_word)args->msg[IDEMIP_IRDP_OFF_WORDS] << 2;
    }
    irdp_host_report(work, IDEMIP_OK);
}

// --- the timers -------------------------------------------------------------------------------

// RFC 1256 sec 2: "the host may retransmit the solicitation a small number of times, but then must desist from sending
// any more solicitations."
void idemip_irdp_host_tick(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IrdpHostCtx *const ctx = IRDP_HOST_CTX(work);
    ctx->now_ms = IRDP_HOST_IO(work)->time_args.now_ms;
    for (embed_u8 i = 0u; i < IRDP_HOST_ROWS; i++)
    {
        IrdpHostRow *const row = IRDP_HOST_AT(work, i);
        if (row->addr != 0u && !row->configured && (ctx->now_ms - row->start_ms) >= row->lifetime_s * 1000u)
        {
            irdp_host_put(row, &(IrdpHostRow){0});
        }
    }
    if (ctx->left != 0u && (ctx->now_ms - ctx->next_ms) < IRDP_HOST_HALF_CLOCK)
    {
        ctx->owed = EMBED_TRUE;
    }
    irdp_host_report(work, ctx->owed ? IDEMIP_OK : IDEMIP_BUSY);
}

// sec 3, the Router Solicitation: a Type, a Code, a checksum and four octets of zero.
void idemip_irdp_host_wait(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IrdpHostIo *const io = IRDP_HOST_IO(work);
    const IrdpHostCtx *const ctx = IRDP_HOST_CTX(work);
    const embed_u32 now = io->time_args.now_ms;
    irdp_host_report(work, IDEMIP_OK);
    io->until_ms = (io->changed || ctx->owed) ? 0u : IDEMIP_TIMEOUT_FOREVER;
    if (ctx->left != 0u)
    {
        io->until_ms = ms.sooner(io->until_ms, now, ctx->next_ms);
    }
    for (embed_u8 i = 0u; i < IRDP_HOST_ROWS; i++)
    {
        const IrdpHostRow *const row = IRDP_HOST_AT(work, i);
        if (row->addr != 0u && !row->configured)
        {
            io->until_ms = ms.sooner(io->until_ms, now, row->start_ms + (row->lifetime_s * 1000u));
        }
    }
}

void idemip_irdp_host_build(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IrdpHostIo *const io = IRDP_HOST_IO(work);
    IrdpHostCtx *const ctx = IRDP_HOST_CTX(work);
    embed_u8 *const out = io->build_args.out;
    if (!ctx->owed || out == EMBED_NULL || io->build_args.cap < IDEMIP_IRDP_HDR_LEN)
    {
        irdp_host_report(work, IDEMIP_ERR);
        return;
    }
    mmgr_buf_zero(out, IDEMIP_IRDP_HDR_LEN);
    out[0] = (embed_u8)IDEMIP_IRDP_SOLICITATION;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 2u, .val = idemip_cksum(out, IDEMIP_IRDP_HDR_LEN),
               .width = MMGR_ENDIAN_16);
    io->len = IDEMIP_IRDP_HDR_LEN;
    io->dst = ctx->cfg->broadcast ? IDEMIP_IRDP_BROADCAST : IDEMIP_IRDP_ALL_ROUTERS;
    ctx->owed = EMBED_FALSE;
    ctx->left--;
    ctx->next_ms = ctx->now_ms + IDEMIP_IRDP_SOLICITATION_INTERVAL_MS;
    irdp_host_report(work, IDEMIP_OK);
}

// A router that left goes first. The same address can be in another place, and its row must not go after it came.
void idemip_irdp_host_change(embed_u8 *work)
{
    if (!work || !irdp_host_begin(work))
    {
        return;
    }
    IrdpHostIo *const io = IRDP_HOST_IO(work);
    const embed_u8 behind = irdp_host_left_behind(work);
    const embed_u8 untold = irdp_host_untold(work);
    if (behind < IRDP_HOST_ROWS)
    {
        IrdpHostRow *const row = IRDP_HOST_AT(work, behind);
        io->router = row->told_addr;
        io->gone = EMBED_TRUE;
        row->told_addr = 0u;
    }
    else if (untold < IRDP_HOST_ROWS)
    {
        IrdpHostRow *const row = IRDP_HOST_AT(work, untold);
        row->told_addr = row->addr;
        row->told_rank = irdp_host_rank(work, untold);
        io->router = row->addr;
        io->rank = row->told_rank;
    }
    irdp_host_report(work, (io->router != 0u) ? IDEMIP_OK : IDEMIP_BUSY);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_HOST
