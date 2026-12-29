// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file irdp_router.c
 * @brief The timers of RFC 1256 sec 4.3 and the messages that they send.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/icmp/irdp_router.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_ROUTER

#include "endian/endian.h"
#include "src/checksum.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ipv4.h"
#include "src/ms.h"

EMBED_BEGIN_DECLS

// The message that a build writes.
EMBED_ENUM_BYTE(IrdpKind,
                IRDP_PERIODIC = 0, ///< the one of the timer, which answers a solicitation too
                IRDP_WITHDRAWAL,   ///< the addresses that the caller stopped to advertise
                IRDP_FINAL         ///< the last one of the interface
);

typedef struct
{
    const IrdpRouterCfg *cfg;           // EMBED_NULL in a borrow with no bind
    const IrdpRouterAddress *withdrawn; // EMBED_NULL for no withdrawal
    embed_u32 now_ms;
    embed_u32 rand;
    embed_u32 next_ms; // when the next message of the timer is due
    embed_u8 withdrawn_count;
    embed_u8 left;   // the initial messages still to send
    embed_u8 cursor; // the address where the build goes on
    IdemIpIrdpState state;
    IrdpKind kind;
    embed_bool owed;
    embed_bool by_broadcast; // the next message answers a solicitation that came by broadcast
    embed_bool lit;          // the last call that looked at the list found an address to advertise
    embed_u32 ready;
} IrdpCtx;

IDEMIP_ASSERT_REGION(IDEMIP_IRDP_ROUTER_OFF_CTX, EMBED_SIZEOF(IrdpCtx), IDEMIP_IRDP_ROUTER_BORROW,
                     "irdp_router's context");
EMBED_STATIC_ASSERT((IDEMIP_IRDP_ROUTER_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "IDEMIP_IRDP_ROUTER_BYTES must be a multiple of IDEMIP_ALIGN: the next borrow starts at its end");

#define IRDP_IO(w) IDEMIP_IRDP_ROUTER_IO(w)
#define IRDP_CTX(w) ((IrdpCtx *)(void *)((w) + IDEMIP_IRDP_ROUTER_OFF_CTX))

// The mark that bind leaves. A borrow of other octets does not have it.
#define IRDP_READY 0x49524452u

#define IRDP_MASK_31 0xFFFFFFFEu // RFC 3021 sec 2.1: a subnet with this mask has no broadcast address
#define IRDP_HALF_CLOCK 0x80000000u

// Each call ends here, so the results are the ones of the timers.
static void irdp_report(embed_u8 *work, IdemIpStatus status)
{
    IrdpRouterIo *const io = IRDP_IO(work);
    const IrdpCtx *const ctx = IRDP_CTX(work);
    io->status = status;
    io->next_ms = ctx->next_ms;
    io->state = ctx->state;
    io->owed = ctx->owed;
}

// The start of each call but bind. False where no bind gave the borrow a configuration.
static embed_bool irdp_begin(embed_u8 *work)
{
    IRDP_IO(work)->len = 0u;
    IRDP_IO(work)->mismatch = EMBED_FALSE;
    if (IRDP_CTX(work)->ready != IRDP_READY)
    {
        IRDP_IO(work)->status = IDEMIP_ERR;
        return EMBED_FALSE;
    }
    irdp_report(work, IDEMIP_ERR);
    return (embed_bool)(IRDP_CTX(work)->cfg != EMBED_NULL);
}

static void irdp_clock(embed_u8 *work)
{
    IRDP_CTX(work)->now_ms = IRDP_IO(work)->time_args.now_ms;
    IRDP_CTX(work)->rand = IRDP_IO(work)->time_args.rand;
}

// A value from 0 to @p range. The product of two 32-bit numbers fits 64 bits.
static embed_u32 irdp_draw(embed_u32 rand, embed_u32 range)
{
    // Explicit casts widen for the product, and narrow its high half.
    return (embed_u32)(((embed_u64)rand * ((embed_u64)range + 1u)) >> 32u);
}

// --- the configuration, sec 4.1 ----------------------------------------------------------

static embed_u32 irdp_max_s(const IrdpRouterCfg *cfg)
{
    return (cfg->max_interval_s != 0u) ? cfg->max_interval_s : IDEMIP_IRDP_MAX_INTERVAL_DEFAULT_S;
}

// "Default: 0.75 * MaxAdvertisementInterval"
static embed_u32 irdp_min_ms(const IrdpRouterCfg *cfg)
{
    return (cfg->min_interval_s != 0u) ? cfg->min_interval_s * 1000u : ((irdp_max_s(cfg) * 3000u) >> 2);
}

// "Default: 3 * MaxAdvertisementInterval"
static embed_u16 irdp_lifetime_s(const IrdpRouterCfg *cfg)
{
    // Explicit cast narrows the product, which the largest interval holds at 5400
    return (cfg->lifetime_s != 0u) ? cfg->lifetime_s : (embed_u16)(irdp_max_s(cfg) * 3u);
}

// An address that a host can send to, with a mask that selects its subnet.
static embed_bool irdp_address_ok(const IrdpRouterAddress *address)
{
    const IdemIpIp4AddrType type = idemip_ip4_addr_type(address->addr);
    return (embed_bool)((type == IDEMIP_IP4_TYPE_UNICAST || type == IDEMIP_IP4_TYPE_LINK_LOCAL) &&
                        address->netmask != 0u && idemip_ip4_addr_mask_contiguous(address->netmask));
}

// RFC 1812 sec 4.3.3.10: "The implementation MUST include all the configuration variables specified for routers, with
// the specified defaults."
//
// RFC 1256 sec 4.1: "A router that implements the ICMP router discovery messages must allow for the following variables
// to be configured by system management;"
static embed_bool irdp_cfg_ok(const IrdpRouterCfg *cfg)
{
    if (cfg == EMBED_NULL || (cfg->count != 0u && cfg->addresses == EMBED_NULL))
    {
        return EMBED_FALSE;
    }
    for (embed_u8 at = 0u; at < cfg->count; at++)
    {
        if (!irdp_address_ok(&cfg->addresses[at]))
        {
            return EMBED_FALSE;
        }
    }
    const embed_u32 max_s = irdp_max_s(cfg);
    const embed_u32 lifetime_s = irdp_lifetime_s(cfg);
    return (embed_bool)(max_s >= IDEMIP_IRDP_MAX_INTERVAL_LEAST_S && max_s <= IDEMIP_IRDP_MAX_INTERVAL_MOST_S &&
                        irdp_min_ms(cfg) >= IDEMIP_IRDP_MIN_INTERVAL_LEAST_S * 1000u &&
                        irdp_min_ms(cfg) <= max_s * 1000u && lifetime_s >= max_s &&
                        lifetime_s <= IDEMIP_IRDP_LIFETIME_MOST_S);
}

// --- the list of a message ------------------------------------------------------------------

// The first address of @p list at @p from or after it that a message of @p kind has, or @p count for none. The caller
// can change the list of the interface, so each address gets its test here again.
static embed_u8 irdp_next(const IrdpRouterAddress *list, embed_u8 count, IrdpKind kind, embed_u8 from)
{
    embed_u8 at = from;
    while (at < count && ((list[at].hidden && kind != IRDP_WITHDRAWAL) || !irdp_address_ok(&list[at])))
    {
        at++;
    }
    return at;
}

// sec 4.3: an advertising interface has "at least one IP address whose configured Advertise flag is TRUE".
static embed_bool irdp_has_address(const IrdpCtx *ctx)
{
    return (embed_bool)(irdp_next(ctx->cfg->addresses, ctx->cfg->count, IRDP_PERIODIC, 0u) < ctx->cfg->count);
}

// --- the timer, sec 4.3 ------------------------------------------------------------------------

// "a uniformly-distributed random value between the interface's configured MinAdvertisementInterval and
// MaxAdvertisementInterval". For the initial messages, it is MAX_INITIAL_ADVERT_INTERVAL at most.
static void irdp_reset_timer(IrdpCtx *ctx)
{
    const embed_u32 min_ms = irdp_min_ms(ctx->cfg);
    const embed_u32 drawn = min_ms + irdp_draw(ctx->rand, (irdp_max_s(ctx->cfg) * 1000u) - min_ms);
    const embed_bool cut = (embed_bool)(ctx->left != 0u && drawn > IDEMIP_IRDP_INITIAL_INTERVAL_MS);
    ctx->next_ms = ctx->now_ms + (cut ? IDEMIP_IRDP_INITIAL_INTERVAL_MS : drawn);
}

// sec 4.3: the interface is an advertising one from now on.
//
// RFC 1256 sec 4.3: "the router must commence transmission of periodic advertisements on the new advertising interface"
static void irdp_begin_timer(IrdpCtx *ctx)
{
    ctx->lit = EMBED_TRUE;
    ctx->left = (embed_u8)IDEMIP_IRDP_INITIAL_COUNT;
    irdp_reset_timer(ctx);
}

// Whether @p at is @p now or before it, on a clock that wraps.
static embed_bool irdp_reached(embed_u32 at, embed_u32 now)
{
    return (embed_bool)((now - at) < IRDP_HALF_CLOCK);
}

void idemip_irdp_router_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    const IrdpRouterCfg *const cfg = IRDP_IO(work)->bind_args.cfg;
    const embed_bool ok = irdp_cfg_ok(cfg);
    *IRDP_CTX(work) = (IrdpCtx){.cfg = ok ? cfg : EMBED_NULL, .ready = IRDP_READY};
    IRDP_IO(work)->len = 0u;
    IRDP_IO(work)->mismatch = EMBED_FALSE;
    irdp_report(work, ok ? IDEMIP_OK : IDEMIP_ERR);
}

void idemip_irdp_router_start(embed_u8 *work)
{
    if (!work || !irdp_begin(work))
    {
        return;
    }
    IrdpCtx *const ctx = IRDP_CTX(work);
    if (ctx->state != IDEMIP_IRDP_IDLE || !irdp_cfg_ok(ctx->cfg) || !irdp_has_address(ctx))
    {
        return;
    }
    irdp_clock(work);
    ctx->state = IDEMIP_IRDP_ADVERTISING;
    irdp_begin_timer(ctx);
    irdp_report(work, IDEMIP_OK);
}

// sec 4.3: "it is recommended (but not required) that the router transmit a final multicast advertisement on the
// interface". A message that is half out ends here, because the final one has each address of it.
void idemip_irdp_router_stop(embed_u8 *work)
{
    if (!work || !irdp_begin(work))
    {
        return;
    }
    IrdpCtx *const ctx = IRDP_CTX(work);
    if (ctx->state != IDEMIP_IRDP_ADVERTISING)
    {
        return;
    }
    ctx->owed = EMBED_FALSE;
    ctx->cursor = 0u;
    ctx->state = (irdp_has_address(ctx) || ctx->withdrawn != EMBED_NULL) ? IDEMIP_IRDP_CEASING : IDEMIP_IRDP_IDLE;
    irdp_report(work, IDEMIP_OK);
}

void idemip_irdp_router_withdraw(embed_u8 *work)
{
    if (!work || !irdp_begin(work))
    {
        return;
    }
    IrdpCtx *const ctx = IRDP_CTX(work);
    const IrdpRouterWithdrawArgs *const args = &IRDP_IO(work)->withdraw_args;
    if (ctx->state != IDEMIP_IRDP_ADVERTISING || args->addresses == EMBED_NULL ||
        irdp_next(args->addresses, args->count, IRDP_WITHDRAWAL, 0u) == args->count)
    {
        return;
    }
    if (ctx->withdrawn != EMBED_NULL)
    {
        irdp_report(work, IDEMIP_BUSY);
        return;
    }
    ctx->withdrawn = args->addresses;
    ctx->withdrawn_count = args->count;
    irdp_report(work, IDEMIP_OK);
}

// --- the solicitations, sec 4.2 -------------------------------------------------------------------

static embed_bool irdp_same_subnet(const IrdpRouterAddress *address, embed_u32 other)
{
    return (embed_bool)(((address->addr ^ other) & address->netmask) == 0u);
}

// "IP Source Address is either 0 or the address of a neighbor", under the mask of any address of the interface.
static embed_bool irdp_is_neighbor(const IrdpRouterCfg *cfg, embed_u32 src)
{
    embed_bool found = (embed_bool)(src == 0u);
    for (embed_u8 at = 0u; at < cfg->count && !found; at++)
    {
        found = irdp_same_subnet(&cfg->addresses[at], src);
    }
    return found;
}

static embed_bool irdp_is_broadcast(const IrdpRouterCfg *cfg, embed_u32 dst)
{
    embed_bool found = (embed_bool)(dst == IDEMIP_IRDP_BROADCAST);
    for (embed_u8 at = 0u; at < cfg->count && !found; at++)
    {
        const IrdpRouterAddress *const address = &cfg->addresses[at];
        found = (embed_bool)(address->netmask < IRDP_MASK_31 && irdp_same_subnet(address, dst) &&
                             (dst | address->netmask) == IDEMIP_IRDP_BROADCAST);
    }
    return found;
}

// sec 4.3 has the answer "multicast", after a random delay, and one message answers each solicitation of that time.
//
// RFC 1256 sec 4.2: "A router must silently discard any received Router Solicitation messages that do not satisfy the
// following validity checks:"
// RFC 1256 sec 4.3: "a multicast response must be delayed, for a small random interval not greater than
// MAX_RESPONSE_DELAY"
void idemip_irdp_router_solicit(embed_u8 *work)
{
    if (!work || !irdp_begin(work))
    {
        return;
    }
    IrdpRouterIo *const io = IRDP_IO(work);
    IrdpCtx *const ctx = IRDP_CTX(work);
    const IrdpRouterSolicitArgs *const args = &io->solicit_args;
    if (ctx->state != IDEMIP_IRDP_ADVERTISING || args->msg == EMBED_NULL || args->len < IDEMIP_IRDP_HDR_LEN ||
        args->msg[0] != IDEMIP_IRDP_SOLICITATION || args->msg[1] != 0u || !idemip_cksum_valid(args->msg, args->len) ||
        !irdp_is_neighbor(ctx->cfg, args->src))
    {
        return;
    }
    irdp_clock(work);
    const embed_u32 at = ctx->now_ms + irdp_draw(ctx->rand, IDEMIP_IRDP_RESPONSE_DELAY_MS);
    if (irdp_reached(at, ctx->next_ms))
    {
        ctx->next_ms = at;
    }
    if (!ctx->cfg->broadcast && irdp_is_broadcast(ctx->cfg, args->dst))
    {
        ctx->by_broadcast = EMBED_TRUE;
        io->mismatch = EMBED_TRUE;
    }
    irdp_report(work, IDEMIP_OK);
}

// --- the messages, sec 3 ------------------------------------------------------------------------------

// RFC 1812 sec 4.3.3.10: "An IP router MUST support the router part of the ICMP Router Discovery Protocol [INTERNET:13]
// on all connected networks on which the router supports either IP multicast or IP broadcast addressing."
void idemip_irdp_router_tick(embed_u8 *work)
{
    if (!work || !irdp_begin(work))
    {
        return;
    }
    IrdpCtx *const ctx = IRDP_CTX(work);
    irdp_clock(work);
    if (!ctx->owed && ctx->state != IDEMIP_IRDP_IDLE)
    {
        const embed_bool ceasing = (embed_bool)(ctx->state == IDEMIP_IRDP_CEASING);
        if (ctx->withdrawn != EMBED_NULL)
        {
            ctx->kind = IRDP_WITHDRAWAL;
            ctx->owed = EMBED_TRUE;
        }
        else if (!irdp_has_address(ctx))
        {
            ctx->state = ceasing ? IDEMIP_IRDP_IDLE : ctx->state;
            ctx->lit = EMBED_FALSE;
        }
        else
        {
            // sec 4.3: the interface becomes an advertising one again when an address comes back.
            if (!ctx->lit)
            {
                irdp_begin_timer(ctx);
            }
            ctx->kind = ceasing ? IRDP_FINAL : IRDP_PERIODIC;
            ctx->owed = (embed_bool)(ceasing || irdp_reached(ctx->next_ms, ctx->now_ms));
        }
    }
    irdp_report(work, ctx->owed ? IDEMIP_OK : IDEMIP_BUSY);
}

void idemip_irdp_router_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IrdpRouterIo *const io = IRDP_IO(work);
    const IrdpCtx *const ctx = IRDP_CTX(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!irdp_begin(work))
    {
        return;
    }
    irdp_report(work, IDEMIP_OK);
    if (ctx->state == IDEMIP_IRDP_IDLE)
    {
        return;
    }
    const embed_bool has = irdp_has_address(ctx);
    if (ctx->owed || ctx->withdrawn != EMBED_NULL || ctx->state == IDEMIP_IRDP_CEASING || has != ctx->lit)
    {
        io->until_ms = 0u;
    }
    else if (has)
    {
        io->until_ms = ms.sooner(IDEMIP_TIMEOUT_FOREVER, io->time_args.now_ms, ctx->next_ms);
    }
}

// The whole of the message went out, in one datagram or more.
static void irdp_sent(IrdpCtx *ctx)
{
    ctx->owed = EMBED_FALSE;
    ctx->cursor = 0u;
    if (ctx->kind == IRDP_WITHDRAWAL)
    {
        ctx->withdrawn = EMBED_NULL;
        return;
    }
    if (ctx->kind == IRDP_FINAL)
    {
        ctx->state = IDEMIP_IRDP_IDLE;
        return;
    }
    ctx->left = (ctx->left != 0u) ? (embed_u8)(ctx->left - 1u) : 0u;
    ctx->by_broadcast = EMBED_FALSE;
    irdp_reset_timer(ctx);
}

void idemip_irdp_router_build(embed_u8 *work)
{
    if (!work || !irdp_begin(work))
    {
        return;
    }
    IrdpRouterIo *const io = IRDP_IO(work);
    IrdpCtx *const ctx = IRDP_CTX(work);
    embed_u8 *const out = io->build_args.out;
    const embed_word cap = io->build_args.cap;
    if (!ctx->owed || out == EMBED_NULL || cap < IDEMIP_IRDP_HDR_LEN + IDEMIP_IRDP_ENTRY_BYTES)
    {
        return;
    }
    const embed_bool withdrawal = (embed_bool)(ctx->kind == IRDP_WITHDRAWAL);
    const IrdpRouterAddress *const list = withdrawal ? ctx->withdrawn : ctx->cfg->addresses;
    const embed_u8 count = withdrawal ? ctx->withdrawn_count : ctx->cfg->count;
    embed_word len = IDEMIP_IRDP_HDR_LEN;
    embed_u8 written = 0u;
    embed_u8 at = irdp_next(list, count, ctx->kind, ctx->cursor);
    while (at < count && len + IDEMIP_IRDP_ENTRY_BYTES <= cap)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + len, .val = list[at].addr, .width = MMGR_ENDIAN_32);
        // Explicit cast keeps the bits of the signed value, which goes out in two's complement
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + len + 4u, .val = (embed_u32)list[at].preference,
                   .width = MMGR_ENDIAN_32);
        len += IDEMIP_IRDP_ENTRY_BYTES;
        written++;
        // Explicit cast narrows the index, which the count of the list holds in one octet
        at = irdp_next(list, count, ctx->kind, (embed_u8)(at + 1u));
    }
    const embed_bool periodic = (embed_bool)(ctx->kind == IRDP_PERIODIC);
    const embed_bool to_broadcast = (embed_bool)(ctx->cfg->broadcast || (periodic && ctx->by_broadcast));
    io->dst = to_broadcast ? IDEMIP_IRDP_BROADCAST : IDEMIP_IRDP_ALL_SYSTEMS;
    out[0] = (embed_u8)IDEMIP_IRDP_ADVERTISEMENT;
    out[1] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
    out[IDEMIP_IRDP_OFF_COUNT] = written;
    out[IDEMIP_IRDP_OFF_WORDS] = (embed_u8)IDEMIP_IRDP_ENTRY_WORDS;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IRDP_OFF_LIFETIME,
               .val = periodic ? irdp_lifetime_s(ctx->cfg) : 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 2u, .val = idemip_cksum(out, len), .width = MMGR_ENDIAN_16);
    ctx->cursor = at;
    if (at == count)
    {
        irdp_sent(ctx);
    }
    // With no address, the caller hid each of them since the tick, so there is nothing to send.
    io->len = (written != 0u) ? len : 0u;
    irdp_report(work, (written != 0u) ? IDEMIP_OK : IDEMIP_ERR);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_ROUTER
