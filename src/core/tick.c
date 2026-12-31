// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tick.c
 * @brief The three phases, in the one order tick.h fixes, over the borrows the caller bound.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context and the per-interface rows are regions of that borrow at compile-time offsets.
 * The phase and the two cursors live in the context, so where the order has reached is a property of
 * the borrow and not of the caller's control flow.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/core/tick.h"

#if IDEMIP_ENABLE_ETHERNET

#include "src/netif/ip6_subnets.h"
#include "src/udp/udp_reass.h"

EMBED_BEGIN_DECLS

// The one definition, private to this TU. cursor is the IdemIpTickUnit the phase has reached and
// if_cursor the interface inside a per-interface step; hold_desc is the descriptor the last step
// reported, which is unpinned on the step after so the caller reads the frame between the two.
typedef struct
{
    TickBindArgs unit; // the borrows that this drives
    embed_u32 now_ms;
    // Held for the same reason now_ms is: one tick is one instant, and every frame it drains is
    // dispatched against the same pair. The clock decides when a deadline falls; this decides how a
    // deadline the path has to draw comes out, and dispatch.h says which draw needs it.
    embed_u32 rand;
    embed_u32 ready;
    embed_u16 hold_desc;
    embed_u8 hold_netif;
    embed_u8 phase;
    embed_u8 cursor;
    embed_u8 if_cursor;
    embed_u8 loop_taken; // frames of the loopback interface that this tick took
    embed_bool loop_out; // the last of them is still claimed, for the caller to read
    embed_u8 rx_desc;    // the receive buffer that the last drain step took, for the caller to read
    embed_u8 rx_netif;   // its interface, or IDEMIP_DISPATCH_NETIF_NONE
    embed_u16 more_len;  // the octets of a frame that another binding of a group gets at the next step, or 0
} TickCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TICK_OFF_CTX, EMBED_SIZEOF(TickCtx), IDEMIP_TICK_OFF_END, "tick's context");

// The mark clear leaves.
#define TICK_READY 0x54494B4Bu

// One interface's row: its rings, its neighbor machine, and the transmit buffer the receive path
// builds a reply into. The fields fill the stride exactly on a target with 8-octet pointers, so the
// row is padded by the span it overlays rather than by a trailing array, which would be zero-sized
// there and is not C11.
typedef union {
    struct
    {
        embed_u8 *dma;
#if IDEMIP_ENABLE_IPV6
        embed_u8 *nd6;
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
        embed_u8 *ndp;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
        embed_u8 *ip4_config;
#endif
#if IDEMIP_RUNS_IP6_CONFIG
        embed_u8 *ip6_config;
#endif
        embed_u8 *out;
        embed_word out_cap;
    } f;
    embed_u8 pad[1u << IDEMIP_TICK_IF_ENTRY_SHIFT];
} TickIfRow;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(TickIfRow) == (1u << IDEMIP_TICK_IF_ENTRY_SHIFT),
                    "a TickIfRow is not 1 << IDEMIP_TICK_IF_ENTRY_SHIFT octets wide - raise the shift in "
                    "idemip_config.h");

// The caller's borrow, split: the operand block, the context, then the table. tick.h publishes the
// offsets; the asserts below prove the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_TICK_OFF_CTX + EMBED_SIZEOF(TickCtx) <= IDEMIP_TICK_CTX_BYTES,
    "IDEMIP_TICK_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_TICK_OFF_END <= IDEMIP_TICK_BORROW,
                    "IDEMIP_TICK_BORROW is short of the borrow map - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define T_IO(w) IDEMIP_TICK_IO(w)
#define T_CTX(w) ((TickCtx *)(void *)((w) + IDEMIP_TICK_OFF_CTX))
#define T_IF_AT(w, i)                                                                                                  \
    ((TickIfRow *)(void *)((w) + IDEMIP_TICK_OFF_IF + ((embed_word)(i) << IDEMIP_TICK_IF_ENTRY_SHIFT)))

static embed_bool t_ready(embed_u8 *work)
{
    return (embed_bool)(T_CTX(work)->ready == TICK_READY);
}

static void t_reset(TickIo *io)
{
    io->unit = IDEMIP_TICK_UNIT_NONE;
    io->timeout_unit = IDEMIP_TIMEOUT_UNIT_NONE;
    io->timeout_arg = 0u;
    io->netif = IDEMIP_DISPATCH_NETIF_NONE;
    io->desc = IDEMIP_DISPATCH_DESC_NONE;
    io->len = 0u;
    io->ip = 0u;
    io->out_len = 0u;
    io->reasm_timeout = EMBED_FALSE;
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_IP_OUTPUT
    io->tcp_pcb = IDEMIP_TCP_PCB_NONE;
    io->tcp_events = 0u;
#endif
}

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
// The interface a descriptor a shared unit handed back belongs to, read out of the descriptor.
//
// A retaining unit stores what dispatch handed it and reads no interface out of it, so what it
// hands back must name its own ring: dispatch files
// IDEMIP_DISPATCH_DESC_HANDLE(netif, index) and this takes the two apart again. An index alone
// would be ambiguous the moment a second interface has a ring, and the descriptor would be
// returned to an engine that never owned it, or to none.
static embed_u8 t_desc_netif(embed_u16 handle)
{
    // The empty handle is written out because a caller reads this to know which ring a report names,
    // and it is not measured: every caller here has already tested the handle it holds against the
    // same sentinel before asking which interface it belongs to.
    return (handle == IDEMIP_DISPATCH_DESC_NONE) ? (embed_u8)IDEMIP_DISPATCH_NETIF_NONE // GCOVR_EXCL_BR_LINE
                                                 : IDEMIP_DISPATCH_DESC_NETIF(handle);  // GCOVR_EXCL_BR_LINE
}
#endif

// The three tests are written because this indexes a table with what a unit reported and then calls
// through a pointer a build may not have bound. None of them is measured: a report carrying a
// descriptor carries the interface it was pinned on, which is one this module bound a row for, and
// the callers that hand one back have already stepped over a report that named none.
static void t_unpin(embed_u8 *work, embed_u8 netif, embed_u16 desc)
{
    if (netif >= IDEMIP_NETIF_COUNT || desc == IDEMIP_DISPATCH_DESC_NONE) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    TickIfRow *row = T_IF_AT(work, netif);
    if (row->f.dma == EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    IDEMIP_DMA_IO(row->f.dma)->desc_args.index = IDEMIP_DISPATCH_DESC_INDEX(desc);
    Dma.unpin(row->f.dma);
}

// The descriptor the last step reported goes back now, the caller having had the call between the
// two to read it.
static void t_drop_hold(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    t_unpin(work, ctx->hold_netif, ctx->hold_desc);
    ctx->hold_desc = IDEMIP_DISPATCH_DESC_NONE;
    ctx->hold_netif = IDEMIP_DISPATCH_NETIF_NONE;
}

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
static void t_hold(embed_u8 *work, embed_u8 netif, embed_u16 desc, embed_u16 len)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    ctx->hold_desc = desc;
    ctx->hold_netif = netif;
    io->desc = desc;
    io->len = len;
    io->netif = netif;
}
#endif

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
// RFC 4293 sec 5, ipSystemStatsReasmFails: "The number of failures detected by the IP re-assembly algorithm (for
// whatever reason: timed out, errors, etc.)." Dispatch counts the refusals, and the timer ends its datagrams here. The
// first fragment of each one has the mark, so a datagram counts one time.
static void t_reasm_failed(embed_u8 *work, IdemIpStatsCounter id)
{
    embed_u8 *const stats = T_CTX(work)->unit.stats;
    if (T_IO(work)->reasm_timeout && stats != EMBED_NULL)
    {
        IDEMIP_STATS_IO(stats)->ctr_args = (StatsCtrArgs){.id = id, .value = 1u};
        Stats.bump(stats);
    }
}

// RFC 1122 sec 3.3.2 and RFC 8200 sec 4.5: the step gave back the first fragment of a datagram that the timer ended, so
// the receive path builds the Time Exceeded about it, in the transmit buffer of the interface that it came by.
static void t_time_exceeded(embed_u8 *work)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    const TickCtx *const ctx = T_CTX(work);
    TickIo *const io = T_IO(work);
    // Not measured on the interface, for the reason written at t_unpin.
    if (!io->reasm_timeout || io->netif >= IDEMIP_NETIF_COUNT) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    const TickIfRow *const row = T_IF_AT(work, io->netif);
    if (row->f.dma == EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    IDEMIP_DMA_IO(row->f.dma)->desc_args.index = IDEMIP_DISPATCH_DESC_INDEX(io->desc);
    Dma.frame(row->f.dma);
    const DmaIo *const held = IDEMIP_DMA_IO(row->f.dma);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(ctx->unit.dispatch);
    // A descriptor that the ring does not report has no buffer, and the entry refuses that.
    di->input_args = (DispatchInputArgs){.frame = held->buf,
                                         .len = held->len,
                                         .out = row->f.out,
                                         .out_cap = row->f.out_cap,
                                         .now_ms = ctx->now_ms,
                                         .rand = ctx->rand,
                                         .desc = io->desc,
                                         .netif = io->netif};
    Dispatch.time_exceeded(ctx->unit.dispatch);
    io->out_len = di->out_len;
#else
    (void)work;
#endif
}
#endif

// --- phase 1, drain --------------------------------------------------------

// Whether the next step has the same frame, for another binding of its group.
static void t_more(embed_u8 *work, embed_u16 len)
{
    TickCtx *const ctx = T_CTX(work);
    ctx->more_len = ((IDEMIP_DISPATCH_IO(ctx->unit.dispatch)->act & IDEMIP_DISPATCH_ACT_MORE) != 0u) ? len : 0u;
}

// One frame of an interface, to the receive path.
static void t_dispatch(embed_u8 *work, const embed_u8 *frame, embed_u16 len, embed_u8 netif, embed_u16 desc)
{
    const TickCtx *const ctx = T_CTX(work);
    TickIo *const io = T_IO(work);
    const TickIfRow *const row = T_IF_AT(work, netif);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(ctx->unit.dispatch);
    di->input_args.frame = frame;
    di->input_args.len = len;
    di->input_args.out = row->f.out;
    di->input_args.out_cap = row->f.out_cap;
    di->input_args.now_ms = ctx->now_ms;
    di->input_args.rand = ctx->rand;
    di->input_args.desc = desc;
    di->input_args.netif = netif;
    Dispatch.input(ctx->unit.dispatch);
    io->out_len = di->out_len;
    io->netif = netif;
    io->desc = desc;
    io->len = len;
    io->frames = (embed_u16)(io->frames + 1u);
    t_more(work, len);
}

#if IDEMIP_RUNS_UDP_GROUPS
// The datagram of the last step, to the next binding of its group. The frame stays where it is for that.
static embed_bool t_drain_more(embed_u8 *work)
{
    const TickCtx *const ctx = T_CTX(work);
    TickIo *const io = T_IO(work);
    const embed_u16 len = ctx->more_len;
    if (len == 0u)
    {
        return EMBED_FALSE;
    }
    Dispatch.udp_next(ctx->unit.dispatch);
    const DispatchIo *const di = IDEMIP_DISPATCH_IO(ctx->unit.dispatch);
    io->netif = di->netif;
    io->desc = di->desc;
    io->len = len;
    t_more(work, len);
    return EMBED_TRUE;
}
#endif

// The buffer that the last step took from a ring goes back now, the caller having had the call between
// the two to read it. A pin of a unit keeps it out of the ring past this.
static void t_drop_rx(embed_u8 *work)
{
    TickCtx *const ctx = T_CTX(work);
    const embed_u8 netif = ctx->rx_netif;
    ctx->rx_netif = IDEMIP_DISPATCH_NETIF_NONE;
    if (netif == IDEMIP_DISPATCH_NETIF_NONE)
    {
        return;
    }
    embed_u8 *const dma = T_IF_AT(work, netif)->f.dma;
    // Not measured on the ring: the step took the buffer from it. The caller can bind the interface with no ring since.
    if (dma != EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        IDEMIP_DMA_IO(dma)->desc_args.index = ctx->rx_desc;
        Dma.rx_post(dma);
    }
}

// One frame off one ring, dispatched. Its buffer stays this side's until the next step.
static embed_bool t_drain_one(embed_u8 *work, embed_u8 netif)
{
    TickCtx *const ctx = T_CTX(work);
    TickIfRow *row = T_IF_AT(work, netif);
    // An interface with no ring, and a tick with no dispatch to hand a frame to.
    if (row->f.dma == EMBED_NULL || ctx->unit.dispatch == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    Dma.rx_take(row->f.dma);
    const DmaIo *dm = IDEMIP_DMA_IO(row->f.dma);
    // Not measured on the buffer: Dma.rx_take reports OK only where it took a descriptor, and a
    // descriptor it took names the buffer the engine wrote into. The test is written because the
    // pointer is read out of one call and passed to another.
    if (dm->status != IDEMIP_OK || dm->buf == EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE;
    }
    ctx->rx_desc = dm->index;
    ctx->rx_netif = netif;
    t_dispatch(work, dm->buf, dm->len, netif, dm->index);
    return EMBED_TRUE;
}

// The frame that the last step took from the loopback interface goes back now, the caller having had the call between
// the two to read it.
static void t_drop_loop(TickCtx *ctx)
{
    if (ctx->loop_out)
    {
        Loopif.release(ctx->unit.loopif);
        ctx->loop_out = EMBED_FALSE;
    }
}

// RFC 1122 sec 3.2.1.3 (g): one frame that this host sent to itself. An answer to it is a new frame of the same
// interface, so the count of a tick has a bound.
static embed_bool t_drain_loop(embed_u8 *work)
{
    TickCtx *const ctx = T_CTX(work);
    if (ctx->unit.loopif == EMBED_NULL || ctx->unit.dispatch == EMBED_NULL || ctx->loop_taken >= IDEMIP_LOOPIF_FRAMES)
    {
        return EMBED_FALSE;
    }
    Loopif.claim(ctx->unit.loopif);
    const LoopifIo *const loop = IDEMIP_LOOPIF_IO(ctx->unit.loopif);
    if (loop->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    ctx->loop_out = EMBED_TRUE;
    ctx->loop_taken++;
    IDEMIP_DISPATCH_IO(ctx->unit.dispatch)->input_args.copy = loop->copy;
    // Explicit cast narrows the length, which the MTU of the interface bounds under 65536
    t_dispatch(work, loop->frame, (embed_u16)loop->len, loop->index, IDEMIP_DISPATCH_DESC_NONE);
    return EMBED_TRUE;
}

// --- phase 2, the services in dependency order -----------------------------

#if IDEMIP_RUNS_RESOLVER
// The questions of the node: one that waits for its server, and one whose try has its end.
static embed_bool t_service_resolver(embed_u8 *work)
{
    const TickCtx *const ctx = T_CTX(work);
    if (ctx->unit.resolver == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_RESOLVER_IO(ctx->unit.resolver)->tick_args = (ResolverTickArgs){.now_ms = ctx->now_ms, .rand = ctx->rand};
    Resolver.tick(ctx->unit.resolver);
    return (embed_bool)(IDEMIP_RESOLVER_IO(ctx->unit.resolver)->status == IDEMIP_OK);
}
#endif

#if IDEMIP_ENABLE_IPV6

// The subnets of the delegated prefixes. A Reply that the client took in this tick is in them already.
static embed_bool t_service_ip6_subnets(embed_u8 *work)
{
#if IDEMIP_RUNS_IP6_SUBNETS
    const TickCtx *const ctx = T_CTX(work);
    if (ctx->unit.ip6_subnets != EMBED_NULL)
    {
        Ip6SubnetsIo *const io = IDEMIP_IP6_SUBNETS_IO(ctx->unit.ip6_subnets);
        io->tick_args = (Ip6SubnetsTickArgs){.now_ms = ctx->now_ms, .rand = ctx->rand};
        Ip6Subnets.tick(ctx->unit.ip6_subnets);
        return (embed_bool)(io->status == IDEMIP_OK);
    }
#else
    (void)work;
#endif
    return EMBED_FALSE;
}

// The DHCPv6 client of each interface.
static embed_bool t_service_ip6_config(embed_u8 *work)
{
#if IDEMIP_RUNS_IP6_CONFIG
    TickCtx *const ctx = T_CTX(work);
    for (; ctx->if_cursor < (embed_u8)IDEMIP_NETIF_COUNT; ctx->if_cursor++)
    {
        embed_u8 *const unit = T_IF_AT(work, ctx->if_cursor)->f.ip6_config;
        if (unit == EMBED_NULL)
        {
            continue;
        }
        IDEMIP_IP6_CONFIG_IO(unit)->tick_args = (Ip6ConfigTickArgs){.now_ms = ctx->now_ms, .rand = ctx->rand};
        Ip6Config.tick(unit);
        if (IDEMIP_IP6_CONFIG_IO(unit)->status == IDEMIP_OK)
        {
            T_IO(work)->netif = ctx->if_cursor;
            return EMBED_TRUE;
        }
    }
#else
    (void)work;
#endif
    return EMBED_FALSE;
}

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_IPV4

// RFC 826 resolution ages first, because the queues that wait on it read what it releases. A tick
// report carrying a nonzero length is a held frame's descriptor; one carrying zero is an address a
// REQUEST is due for.
static embed_bool t_service_arp(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->unit.arp == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ArpTableIo *ar = IDEMIP_ARP_IO(ctx->unit.arp);
    ar->now_ms = ctx->now_ms;
    ArpTable.tick(ctx->unit.arp);
    if (ar->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->ip = ar->ip;
    if (ar->len != 0u)
    {
        t_hold(work, t_desc_netif(ar->desc), ar->desc, ar->len);
    }
#if IDEMIP_ENABLE_IP_OUTPUT
    // A REQUEST that finds no room in the ring is one that the link lost, and the table has the next one due in a
    // second.
    else if (ctx->unit.output != EMBED_NULL)
    {
        IDEMIP_OUTPUT_IO(ctx->unit.output)->now_ms = ctx->now_ms;
        IDEMIP_OUTPUT_IO(ctx->unit.output)->arp_args = (OutputArpArgs){.tpa = ar->ip, .netif = ar->netif};
        Output.arp(ctx->unit.output);
    }
#endif
    return EMBED_TRUE;
}

// The IPv4 addresses of each interface: their tests, the lease, and the messages that are due.
static embed_bool t_service_ip4_config(embed_u8 *work)
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    TickCtx *const ctx = T_CTX(work);
    for (; ctx->if_cursor < (embed_u8)IDEMIP_NETIF_COUNT; ctx->if_cursor++)
    {
        embed_u8 *const unit = T_IF_AT(work, ctx->if_cursor)->f.ip4_config;
        if (unit == EMBED_NULL)
        {
            continue;
        }
        IDEMIP_IP4_CONFIG_IO(unit)->tick_args = (Ip4ConfigTickArgs){.now_ms = ctx->now_ms, .rand = ctx->rand};
        Ip4Config.tick(unit);
        if (IDEMIP_IP4_CONFIG_IO(unit)->status == IDEMIP_OK)
        {
            T_IO(work)->netif = ctx->if_cursor;
            return EMBED_TRUE;
        }
    }
#else
    (void)work;
#endif
    return EMBED_FALSE;
}

// RFC 791 sec 3.2 step (19), "timer expires: flush all reassembly with this BUFID". RFC 1122
// sec 3.3.2 attaches a message to it: "If this timeout expires, the partially-reassembled datagram
// MUST be discarded and an ICMP Time Exceeded message sent to the source host (if fragment zero has
// been received)." The flush phase builds it, from the fragment that it gives back.
static embed_bool t_service_ip4_reass(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->unit.ip4_reass == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    Ip4ReassIo *re = IDEMIP_IP4_REASS_IO(ctx->unit.ip4_reass);
    re->now_ms = ctx->now_ms;
    Ip4Reass.tick(ctx->unit.ip4_reass);
    if (re->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->reasm_timeout = EMBED_TRUE;
    return EMBED_TRUE;
}

static embed_bool t_service_igmp(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->unit.igmp == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_IGMP_IO(ctx->unit.igmp)->tick_args.now_ms = ctx->now_ms;
    IDEMIP_IGMP_IO(ctx->unit.igmp)->tick_args.rand = ctx->rand;
    Igmp.tick(ctx->unit.igmp);
    // The reported status is not measured, here and at the three units below it: each reports ERR only
    // for a borrow no clear has marked, which Tick.bind would not have taken. What each call decides
    // is the count beside it, which is what says whether a step ran.
    return (embed_bool)(IDEMIP_IGMP_IO(ctx->unit.igmp)->status == IDEMIP_OK && // GCOVR_EXCL_BR_LINE
                        IDEMIP_IGMP_IO(ctx->unit.igmp)->expired != 0u);
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// RFC 4861 sec 7.3.3, one interface's neighbor machine. Like ARP, a report carrying a length is a
// frame it held until resolution finished.
static embed_bool t_service_nd6(embed_u8 *work, embed_u8 netif)
{
    const TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    TickIfRow *row = T_IF_AT(work, netif);
    if (row->f.nd6 == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    Nd6Io *nd = IDEMIP_ND6_IO(row->f.nd6);
    nd->tick_args.now_ms = ctx->now_ms;
    // RFC 4861 sec 6.3.2 redraws ReachableTime from it, and RFC 7559 sec 2 draws the RAND term of each
    // Router Solicitation RT from it.
    nd->tick_args.rand = ctx->rand;
    Nd6.tick(row->f.nd6);
    if (nd->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->netif = netif;
    // The sweep reports a step for a solicitation it owes as well as for a frame it hands back. A step
    // with a length is a frame.
    if (nd->len != 0u)
    {
        t_hold(work, netif, nd->desc, nd->len);
    }
#if IDEMIP_ENABLE_IP_OUTPUT
    // One that finds no room in the ring is one that the link lost, and the next one is due after RetransTimer.
    if (nd->solicit && ctx->unit.output != EMBED_NULL)
    {
        IDEMIP_OUTPUT_IO(ctx->unit.output)->now_ms = ctx->now_ms;
        IDEMIP_OUTPUT_IO(ctx->unit.output)->solicit6_args =
            (OutputSolicit6Args){.target = nd->target, .mac = nd->multicast ? EMBED_NULL : nd->lladdr, .netif = netif};
        Output.solicit6(ctx->unit.output);
    }
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
    if (nd->router_solicit && row->f.ndp != EMBED_NULL)
    {
        IDEMIP_NDP_IO(row->f.ndp)->tick_args = (NdpTickArgs){.now_ms = ctx->now_ms, .rand = ctx->rand};
        Ndp.solicit(row->f.ndp);
    }
#endif
    return EMBED_TRUE;
}

// The addresses of one interface: their tests, their lifetimes, and the messages that are due.
static embed_bool t_service_ndp(embed_u8 *work, embed_u8 netif)
{
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
    const TickCtx *const ctx = T_CTX(work);
    embed_u8 *const unit = T_IF_AT(work, netif)->f.ndp;
    if (unit == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_NDP_IO(unit)->tick_args = (NdpTickArgs){.now_ms = ctx->now_ms, .rand = ctx->rand};
    Ndp.tick(unit);
    T_IO(work)->netif = netif;
    return (embed_bool)(IDEMIP_NDP_IO(unit)->status == IDEMIP_OK);
#else
    (void)work;
    (void)netif;
    return EMBED_FALSE;
#endif
}

// Ends each packet past its bound, and reports no step. The flush phase gives their descriptors back.
static embed_bool t_service_ip6_reass(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->unit.ip6_reass == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_IP6_REASS_IO(ctx->unit.ip6_reass)->tick_args.now_ms = ctx->now_ms;
    // Each turn but the last one ends one datagram.
    for (embed_u8 turn = 0u; turn < (embed_u8)IDEMIP_IP6_REASS_DATAGRAMS; turn++)
    {
        Ip6Reass.tick(ctx->unit.ip6_reass);
        if (IDEMIP_IP6_REASS_IO(ctx->unit.ip6_reass)->status != IDEMIP_OK)
        {
            break;
        }
    }
    return EMBED_FALSE;
}

static embed_bool t_service_mld6(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->unit.mld6 == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_MLD6_IO(ctx->unit.mld6)->tick_args.now_ms = ctx->now_ms;
    IDEMIP_MLD6_IO(ctx->unit.mld6)->tick_args.rand = ctx->rand;
    Mld6.tick(ctx->unit.mld6);
    return (embed_bool)(IDEMIP_MLD6_IO(ctx->unit.mld6)->expired != 0u);
}

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS

// The reassembler of the UDP binding @p pcb, or null.
static embed_u8 *t_udp_reass(embed_u8 *work, embed_u16 pcb)
{
    embed_u8 *const table = T_CTX(work)->unit.udp_pcb;
    if (table == EMBED_NULL)
    {
        return EMBED_NULL;
    }
    IDEMIP_UDP_PCB_IO(table)->pcb_args.index = pcb;
    UdpPcb.load(table);
    return IDEMIP_UDP_PCB_IO(table)->info.reass;
}

// Ends the UDP fragments past their time in each binding. They pin no descriptor, so this is no step.
static void t_service_udp_reass(embed_u8 *work)
{
    for (embed_u16 pcb = 0u; pcb < IDEMIP_UDP_PCBS; pcb++)
    {
        embed_u8 *const reass = t_udp_reass(work, pcb);
        if (reass != EMBED_NULL)
        {
            IDEMIP_UDP_REASS_IO(reass)->tick_args.now_ms = T_CTX(work)->now_ms;
            UdpReass.tick(reass);
        }
    }
}

#endif

#if IDEMIP_RUNS_QUERIER
// One Query of the router part for each step.
static embed_bool t_service_querier(embed_u8 *work)
{
    const TickCtx *const ctx = T_CTX(work);
    if (ctx->unit.querier == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_QUERIER_IO(ctx->unit.querier)->tick_args.now_ms = ctx->now_ms;
    Querier.tick(ctx->unit.querier);
    return (embed_bool)(IDEMIP_QUERIER_IO(ctx->unit.querier)->status == IDEMIP_OK);
}
#endif

// RFC 4862 sec 5.5.4, the address lifetimes.
static embed_bool t_service_netif(embed_u8 *work)
{
#if IDEMIP_ENABLE_IPV6
    TickCtx *ctx = T_CTX(work);
    if (ctx->unit.netif == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_NETIF_IO(ctx->unit.netif)->now_ms = ctx->now_ms;
    NetifAddr6.tick(ctx->unit.netif);
    return (embed_bool)(IDEMIP_NETIF_IO(ctx->unit.netif)->aged != 0u);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// The deadline list. An expiry names a unit and an index into that unit's own table; the units this
// scheduler drives have already run above, and the pair is reported so a caller drives the rest.
static embed_bool t_service_timeouts(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->unit.timeouts == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    Timeouts.expire(ctx->unit.timeouts);
    const TimeoutsIo *to = IDEMIP_TIMEOUTS_IO(ctx->unit.timeouts);
    if (to->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->timeout_unit = to->unit;
    io->timeout_arg = to->arg;
    return EMBED_TRUE;
}

// --- phase 3, the deferred work --------------------------------------------

#if IDEMIP_ENABLE_IPV4

// A frame ARP held until the REPLY arrived. Its descriptor is handed back on the step after this
// one, so the caller sends the frame in between.
static embed_bool t_flush_arp(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->unit.arp == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ArpTableIo *ar = IDEMIP_ARP_IO(ctx->unit.arp);
    ar->now_ms = ctx->now_ms;
    ArpTable.dequeue(ctx->unit.arp);
    if (ar->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->ip = ar->ip;
    t_hold(work, ar->netif, ar->desc, ar->len);
    return EMBED_TRUE;
}

// RFC 791 sec 3.2 step (16), "free all reassembly resources for this BUFID": the descriptors a
// released or timed-out row held go back to the ring.
static embed_bool t_flush_ip4_reass(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    if (ctx->unit.ip4_reass == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    TickIo *io = T_IO(work);
    Ip4ReassIo *re = IDEMIP_IP4_REASS_IO(ctx->unit.ip4_reass);
    re->now_ms = ctx->now_ms;
    Ip4Reass.reclaim(ctx->unit.ip4_reass);
    if (re->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    // The descriptor stays pinned for this one step. A row that completed has no timeout to report.
    io->reasm_timeout = re->timed_out;
    t_reasm_failed(work, IDEMIP_STAT_IP4_REASM_FAILS);
    t_hold(work, t_desc_netif(re->desc), re->desc, re->len);
    t_time_exceeded(work);
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_IPV4

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT

// The ICMP error about a datagram of another host whose next hop did not answer, to dispatch. A tick with no dispatch
// has nobody to give it to, so the datagram ends here.
static embed_bool t_undelivered(embed_u8 *work)
{
#if IDEMIP_ENABLE_FORWARD && IDEMIP_ENABLE_ICMP_ERRORS
    const TickCtx *const ctx = T_CTX(work);
    const OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->unit.output);
    Output.undelivered(ctx->unit.output);
    if (out->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    if (ctx->unit.dispatch != EMBED_NULL)
    {
        const TickIfRow *const row = T_IF_AT(work, out->path.netif);
        IDEMIP_DISPATCH_IO(ctx->unit.dispatch)->input_args = (DispatchInputArgs){.frame = out->back.frame,
                                                                                 .len = out->back.len,
                                                                                 .out = row->f.out,
                                                                                 .out_cap = row->f.out_cap,
                                                                                 .now_ms = ctx->now_ms,
                                                                                 .rand = ctx->rand,
                                                                                 .desc = IDEMIP_DISPATCH_DESC_NONE,
                                                                                 .netif = out->path.netif};
        Dispatch.undelivered(ctx->unit.dispatch);
    }
    return EMBED_TRUE;
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// A datagram that waited for a hardware address, or for room in the ring. The answers of this tick are in the table by
// now.
static embed_bool t_flush_output(embed_u8 *work)
{
    const TickCtx *const ctx = T_CTX(work);
    if (ctx->unit.output == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_OUTPUT_IO(ctx->unit.output)->now_ms = ctx->now_ms;
    Output.tick(ctx->unit.output);
    return (embed_bool)(IDEMIP_OUTPUT_IO(ctx->unit.output)->status == IDEMIP_OK || t_undelivered(work));
}
#endif

#if IDEMIP_ENABLE_IPV6

// The descriptors of each IPv6 packet that is done go back to the ring, one for each step. RFC 8200 sec 4.5 owes a Time
// Exceeded to the source of the first fragment of a packet that timed out, so that descriptor is reported with the
// octets it holds and stays pinned for this one step.
static embed_bool t_flush_ip6_reass(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->unit.ip6_reass == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    const Ip6ReassIo *re = IDEMIP_IP6_REASS_IO(ctx->unit.ip6_reass);
    Ip6Reass.reclaim(ctx->unit.ip6_reass);
    if (re->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->reasm_timeout = re->timed_out;
    t_reasm_failed(work, IDEMIP_STAT_IP6_REASM_FAILS);
    t_hold(work, t_desc_netif(re->desc), re->desc, re->len);
    t_time_exceeded(work);
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_TCP

#if IDEMIP_ENABLE_IP_OUTPUT
// One timer of one connection.
static embed_bool t_service_tcp(embed_u8 *work)
{
    const TickCtx *const ctx = T_CTX(work);
    TickIo *const io = T_IO(work);
    if (ctx->unit.tcp_out == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    TcpOutIo *const unit = IDEMIP_TCP_OUT_IO(ctx->unit.tcp_out);
    unit->run_args.now_ms = ctx->now_ms;
    TcpOut.tick(ctx->unit.tcp_out);
    if (unit->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->tcp_pcb = unit->pcb;
    io->tcp_events = unit->events;
#if IDEMIP_RUNS_RESOLVER
    if (ctx->unit.resolver != EMBED_NULL)
    {
        // A connection of the resolver is no news for the application.
        IDEMIP_RESOLVER_IO(ctx->unit.resolver)->tcp_args = (ResolverTcpArgs){.pcb = io->tcp_pcb};
        Resolver.owns(ctx->unit.resolver);
        const embed_bool own = (embed_bool)(IDEMIP_RESOLVER_IO(ctx->unit.resolver)->status == IDEMIP_OK);
        io->tcp_pcb = own ? IDEMIP_TCP_PCB_NONE : io->tcp_pcb;
        io->tcp_events = own ? 0u : io->tcp_events;
    }
#endif
    return EMBED_TRUE;
}
#endif

// RFC 9293 sec 3.10.7.4 (MUST-59): the batch is through, so the acknowledgments it aggregated go out
// now, one per connection.
static embed_bool t_flush_tcp_ack(embed_u8 *work)
{
    TickCtx *ctx = T_CTX(work);
    TickIo *io = T_IO(work);
    if (ctx->unit.dispatch == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_DISPATCH_IO(ctx->unit.dispatch)->tcp_args.now_ms = ctx->now_ms;
    Dispatch.tcp_ack(ctx->unit.dispatch);
    if (IDEMIP_DISPATCH_IO(ctx->unit.dispatch)->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    io->netif = IDEMIP_DISPATCH_IO(ctx->unit.dispatch)->netif;
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_TCP

// --- the entries -----------------------------------------------------------

void idemip_tick_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TICK_OFF_CTX, .val = 0,
               .bytes = IDEMIP_TICK_OFF_END - IDEMIP_TICK_OFF_CTX);
    TickCtx *ctx = T_CTX(work);
    ctx->hold_desc = IDEMIP_DISPATCH_DESC_NONE;
    ctx->hold_netif = IDEMIP_DISPATCH_NETIF_NONE;
    ctx->rx_netif = IDEMIP_DISPATCH_NETIF_NONE;
    ctx->phase = (embed_u8)IDEMIP_TICK_PHASE_IDLE;
    ctx->ready = TICK_READY;
    TickIo *io = T_IO(work);
    t_reset(io);
    io->phase = IDEMIP_TICK_PHASE_IDLE;
    io->frames = 0u;
    io->steps = 0u;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    io->status = IDEMIP_OK;
}

void idemip_tick_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    // The last step can hold a frame of the units that go, so it gives the frame back ahead of the new ones.
    t_drop_loop(ctx);
    t_drop_rx(work);
    ctx->unit = io->bind_args;
    io->status = IDEMIP_OK;
}

void idemip_tick_if_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work) || io->if_args.index >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    TickIfRow *row = T_IF_AT(work, io->if_args.index);
    row->f.dma = io->if_args.dma;
#if IDEMIP_ENABLE_IPV6
    row->f.nd6 = io->if_args.nd6;
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
    row->f.ndp = io->if_args.ndp;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    row->f.ip4_config = io->if_args.ip4_config;
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    row->f.ip6_config = io->if_args.ip6_config;
#endif
    row->f.out = io->if_args.out;
    row->f.out_cap = io->if_args.out_cap;
    io->status = IDEMIP_OK;
}

// The clock arrives from the caller and every deadline this tick compares is measured from it, so
// one tick is one instant however long its phases take.
void idemip_tick_open(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    ctx->now_ms = io->open_args.now_ms;
    ctx->rand = io->open_args.rand;
    t_drop_loop(ctx);
    t_drop_rx(work);
    ctx->more_len = 0u;
    ctx->loop_taken = 0u;
    ctx->phase = (embed_u8)IDEMIP_TICK_PHASE_DRAIN;
    ctx->cursor = (embed_u8)IDEMIP_TICK_UNIT_ARP;
    ctx->if_cursor = 0u;
    t_reset(io);
    io->frames = 0u;
    io->steps = 0u;
    io->phase = IDEMIP_TICK_PHASE_DRAIN;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->unit.timeouts != EMBED_NULL)
    {
        IDEMIP_TIMEOUTS_IO(ctx->unit.timeouts)->tick_args.now_ms = ctx->now_ms;
        Timeouts.tick(ctx->unit.timeouts);
        // Not measured on the status, for the reason written at the IGMP unit above.
        if (IDEMIP_TIMEOUTS_IO(ctx->unit.timeouts)->status == IDEMIP_OK) // GCOVR_EXCL_BR_LINE
        {
            io->until_ms = IDEMIP_TIMEOUTS_IO(ctx->unit.timeouts)->until_ms;
        }
    }
    io->status = IDEMIP_OK;
}

void idemip_tick_drain(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    io->phase = (IdemIpTickPhase)ctx->phase;
    if (ctx->phase != (embed_u8)IDEMIP_TICK_PHASE_DRAIN)
    {
        return; // out of its phase, which no retry changes
    }
    t_reset(io);
#if IDEMIP_RUNS_UDP_GROUPS
    if (t_drain_more(work))
    {
        io->status = IDEMIP_OK;
        return;
    }
#endif
    t_drop_loop(ctx);
    t_drop_rx(work);
    while (ctx->if_cursor < (embed_u8)IDEMIP_NETIF_COUNT)
    {
        if (t_drain_one(work, ctx->if_cursor))
        {
            io->status = IDEMIP_OK;
            return;
        }
        ctx->if_cursor++;
    }
    if (t_drain_loop(work))
    {
        io->status = IDEMIP_OK;
        return;
    }
    ctx->phase = (embed_u8)IDEMIP_TICK_PHASE_SERVICE;
    ctx->cursor = (embed_u8)IDEMIP_TICK_UNIT_ARP;
    ctx->if_cursor = 0u;
    io->phase = IDEMIP_TICK_PHASE_SERVICE;
    io->status = IDEMIP_BUSY;
}

// One step of one service. A unit that reported work stays under the cursor, so it is asked again
// before the next unit runs; one that reported none moves the cursor on.
void idemip_tick_service(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    io->phase = (IdemIpTickPhase)ctx->phase;
    if (ctx->phase != (embed_u8)IDEMIP_TICK_PHASE_SERVICE)
    {
        return;
    }
    t_reset(io);
    t_drop_hold(work);
    // gcov counts a switch's arms on the switch line rather than at their labels, so the line is out
    // of the measurement: the default below is the units this phase does not run, which the cursor
    // walks past, and every arm that does run keeps its own line count.
    while (ctx->cursor <= (embed_u8)IDEMIP_TICK_UNIT_TIMEOUTS)
    {
        embed_bool ran = EMBED_FALSE;
        switch ((IdemIpTickUnit)ctx->cursor) // GCOVR_EXCL_BR_LINE
        {
#if IDEMIP_ENABLE_IPV4
        case IDEMIP_TICK_UNIT_ARP:
            ran = t_service_arp(work);
            break;
        case IDEMIP_TICK_UNIT_IP4_CONFIG:
            ran = t_service_ip4_config(work);
            break;
        case IDEMIP_TICK_UNIT_IP4_REASS:
            ran = t_service_ip4_reass(work);
            break;
        case IDEMIP_TICK_UNIT_IGMP:
            ran = t_service_igmp(work);
            break;
#endif
#if IDEMIP_ENABLE_IPV6
        case IDEMIP_TICK_UNIT_IP6_CONFIG:
            ran = t_service_ip6_config(work);
            break;
        case IDEMIP_TICK_UNIT_IP6_SUBNETS:
            ran = t_service_ip6_subnets(work);
            break;
        case IDEMIP_TICK_UNIT_ND6:
            while (ctx->if_cursor < (embed_u8)IDEMIP_NETIF_COUNT && !ran)
            {
                ran = (embed_bool)(t_service_nd6(work, ctx->if_cursor) || t_service_ndp(work, ctx->if_cursor));
                if (!ran)
                {
                    ctx->if_cursor++;
                }
            }
            break;
        case IDEMIP_TICK_UNIT_IP6_REASS:
            ran = t_service_ip6_reass(work);
            break;
        case IDEMIP_TICK_UNIT_MLD6:
            ran = t_service_mld6(work);
            break;
#endif
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS
        case IDEMIP_TICK_UNIT_UDP_REASS:
            t_service_udp_reass(work);
            break;
#endif
#if IDEMIP_RUNS_QUERIER
        case IDEMIP_TICK_UNIT_QUERIER:
            ran = t_service_querier(work);
            break;
#endif
        case IDEMIP_TICK_UNIT_NETIF:
            ran = t_service_netif(work);
            break;
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_IP_OUTPUT
        case IDEMIP_TICK_UNIT_TCP:
            ran = t_service_tcp(work);
            break;
#endif
#if IDEMIP_RUNS_RESOLVER
        case IDEMIP_TICK_UNIT_RESOLVER:
            ran = t_service_resolver(work);
            break;
#endif
        case IDEMIP_TICK_UNIT_TIMEOUTS:
            ran = t_service_timeouts(work);
            break;
        default:   // GCOVR_EXCL_LINE
            break; // GCOVR_EXCL_LINE
        }
        if (ran)
        {
            io->unit = (IdemIpTickUnit)ctx->cursor;
            io->steps = (embed_u16)(io->steps + 1u);
            io->status = IDEMIP_OK;
            return;
        }
        ctx->cursor++;
        ctx->if_cursor = 0u;
    }
    ctx->phase = (embed_u8)IDEMIP_TICK_PHASE_FLUSH;
    ctx->cursor = (embed_u8)IDEMIP_TICK_UNIT_ARP_HOLD;
    io->phase = IDEMIP_TICK_PHASE_FLUSH;
    io->status = IDEMIP_BUSY;
}

void idemip_tick_flush(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TickIo *io = T_IO(work);
    io->status = IDEMIP_ERR;
    if (!t_ready(work))
    {
        return;
    }
    TickCtx *ctx = T_CTX(work);
    io->phase = (IdemIpTickPhase)ctx->phase;
    if (ctx->phase != (embed_u8)IDEMIP_TICK_PHASE_FLUSH)
    {
        return;
    }
    t_reset(io);
    t_drop_hold(work);
    // Not measured on this line, for the reason written at the service phase above.
    while (ctx->cursor < (embed_u8)IDEMIP_TICK_UNIT_COUNT)
    {
        embed_bool ran = EMBED_FALSE;
        switch ((IdemIpTickUnit)ctx->cursor) // GCOVR_EXCL_BR_LINE
        {
#if IDEMIP_ENABLE_IPV4
        case IDEMIP_TICK_UNIT_ARP_HOLD:
            ran = t_flush_arp(work);
            break;
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
        case IDEMIP_TICK_UNIT_OUTPUT:
            ran = t_flush_output(work);
            break;
#endif
#if IDEMIP_ENABLE_IPV4
        case IDEMIP_TICK_UNIT_IP4_RECLAIM:
            ran = t_flush_ip4_reass(work);
            break;
#endif
#if IDEMIP_ENABLE_IPV6
        case IDEMIP_TICK_UNIT_IP6_DROP:
            ran = t_flush_ip6_reass(work);
            break;
#endif
#if IDEMIP_ENABLE_TCP
        case IDEMIP_TICK_UNIT_TCP_ACK:
            ran = t_flush_tcp_ack(work);
            break;
#endif
        default:   // GCOVR_EXCL_LINE
            break; // GCOVR_EXCL_LINE
        }
        if (ran)
        {
            io->unit = (IdemIpTickUnit)ctx->cursor;
            io->steps = (embed_u16)(io->steps + 1u);
            io->status = IDEMIP_OK;
            return;
        }
        ctx->cursor++;
    }
    ctx->phase = (embed_u8)IDEMIP_TICK_PHASE_DONE;
    io->phase = IDEMIP_TICK_PHASE_DONE;
    io->status = IDEMIP_BUSY;
}

static embed_u32 t_less(embed_u32 one, embed_u32 other)
{
    return (one < other) ? one : other;
}

#if IDEMIP_ENABLE_IPV4
// The time to the next work of the IPv4 addresses of each interface.
static embed_u32 t_until_ip4_config(embed_u8 *work, embed_u32 now)
{
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        embed_u8 *const unit = T_IF_AT(work, i)->f.ip4_config;
        if (unit != EMBED_NULL)
        {
            IDEMIP_IP4_CONFIG_IO(unit)->tick_args.now_ms = now;
            Ip4Config.wait(unit);
            until = t_less(until, IDEMIP_IP4_CONFIG_IO(unit)->until_ms);
        }
    }
#else
    (void)work;
    (void)now;
#endif
    return until;
}
#endif

#if IDEMIP_ENABLE_IPV6
// The time to the next work of the DHCPv6 client of each interface, and of the subnets that it feeds.
static embed_u32 t_until_ip6_config(embed_u8 *work, embed_u32 now)
{
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
#if IDEMIP_RUNS_IP6_CONFIG
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        embed_u8 *const unit = T_IF_AT(work, i)->f.ip6_config;
        if (unit != EMBED_NULL)
        {
            IDEMIP_IP6_CONFIG_IO(unit)->tick_args.now_ms = now;
            Ip6Config.wait(unit);
            until = t_less(until, IDEMIP_IP6_CONFIG_IO(unit)->until_ms);
        }
    }
#if IDEMIP_RUNS_IP6_SUBNETS
    embed_u8 *const subnets = T_CTX(work)->unit.ip6_subnets;
    if (subnets != EMBED_NULL)
    {
        IDEMIP_IP6_SUBNETS_IO(subnets)->tick_args.now_ms = now;
        Ip6Subnets.wait(subnets);
        until = t_less(until, IDEMIP_IP6_SUBNETS_IO(subnets)->until_ms);
    }
#endif
#else
    (void)work;
    (void)now;
#endif
    return until;
}
#endif

// The time to the next work of each unit that the service phase and the flush phase run.
static embed_u32 t_until(embed_u8 *work, embed_u32 now)
{
    const TickCtx *const ctx = T_CTX(work);
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS
    for (embed_u16 pcb = 0u; pcb < IDEMIP_UDP_PCBS; pcb++)
    {
        embed_u8 *const reass = t_udp_reass(work, pcb);
        if (reass != EMBED_NULL)
        {
            IDEMIP_UDP_REASS_IO(reass)->tick_args.now_ms = now;
            UdpReass.wait(reass);
            until = t_less(until, IDEMIP_UDP_REASS_IO(reass)->until_ms);
        }
    }
#endif
#if IDEMIP_RUNS_RESOLVER
    if (ctx->unit.resolver != EMBED_NULL)
    {
        IDEMIP_RESOLVER_IO(ctx->unit.resolver)->tick_args.now_ms = now;
        Resolver.wait(ctx->unit.resolver);
        until = IDEMIP_RESOLVER_IO(ctx->unit.resolver)->until_ms;
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (ctx->unit.arp != EMBED_NULL)
    {
        IDEMIP_ARP_IO(ctx->unit.arp)->now_ms = now;
        ArpTable.wait(ctx->unit.arp);
        until = t_less(until, IDEMIP_ARP_IO(ctx->unit.arp)->until_ms);
    }
    until = t_less(until, t_until_ip4_config(work, now));
    if (ctx->unit.ip4_reass != EMBED_NULL)
    {
        IDEMIP_IP4_REASS_IO(ctx->unit.ip4_reass)->now_ms = now;
        Ip4Reass.wait(ctx->unit.ip4_reass);
        until = t_less(until, IDEMIP_IP4_REASS_IO(ctx->unit.ip4_reass)->until_ms);
    }
    if (ctx->unit.igmp != EMBED_NULL)
    {
        IDEMIP_IGMP_IO(ctx->unit.igmp)->tick_args.now_ms = now;
        Igmp.wait(ctx->unit.igmp);
        until = t_less(until, IDEMIP_IGMP_IO(ctx->unit.igmp)->until_ms);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    until = t_less(until, t_until_ip6_config(work, now));
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        embed_u8 *const cache = T_IF_AT(work, i)->f.nd6;
        if (cache != EMBED_NULL)
        {
            IDEMIP_ND6_IO(cache)->tick_args.now_ms = now;
            Nd6.wait(cache);
            until = t_less(until, IDEMIP_ND6_IO(cache)->until_ms);
        }
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
        embed_u8 *const unit = T_IF_AT(work, i)->f.ndp;
        if (unit != EMBED_NULL)
        {
            IDEMIP_NDP_IO(unit)->tick_args.now_ms = now;
            Ndp.wait(unit);
            until = t_less(until, IDEMIP_NDP_IO(unit)->until_ms);
        }
#endif
    }
    if (ctx->unit.ip6_reass != EMBED_NULL)
    {
        IDEMIP_IP6_REASS_IO(ctx->unit.ip6_reass)->tick_args.now_ms = now;
        Ip6Reass.wait(ctx->unit.ip6_reass);
        until = t_less(until, IDEMIP_IP6_REASS_IO(ctx->unit.ip6_reass)->until_ms);
    }
    if (ctx->unit.mld6 != EMBED_NULL)
    {
        IDEMIP_MLD6_IO(ctx->unit.mld6)->tick_args.now_ms = now;
        Mld6.wait(ctx->unit.mld6);
        until = t_less(until, IDEMIP_MLD6_IO(ctx->unit.mld6)->until_ms);
    }
#if IDEMIP_RUNS_QUERIER
    if (ctx->unit.querier != EMBED_NULL)
    {
        IDEMIP_QUERIER_IO(ctx->unit.querier)->tick_args.now_ms = now;
        Querier.wait(ctx->unit.querier);
        until = t_less(until, IDEMIP_QUERIER_IO(ctx->unit.querier)->until_ms);
    }
#endif
    if (ctx->unit.netif != EMBED_NULL)
    {
        IDEMIP_NETIF_IO(ctx->unit.netif)->now_ms = now;
        NetifAddr6.wait(ctx->unit.netif);
        until = t_less(until, IDEMIP_NETIF_IO(ctx->unit.netif)->until_ms);
    }
#endif
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_IP_OUTPUT
    if (ctx->unit.tcp_out != EMBED_NULL)
    {
        IDEMIP_TCP_OUT_IO(ctx->unit.tcp_out)->run_args.now_ms = now;
        TcpOut.wait(ctx->unit.tcp_out);
        until = t_less(until, IDEMIP_TCP_OUT_IO(ctx->unit.tcp_out)->until_ms);
    }
#endif
#if IDEMIP_ENABLE_TCP
    if (ctx->unit.dispatch != EMBED_NULL)
    {
        Dispatch.wait(ctx->unit.dispatch);
        until = t_less(until, IDEMIP_DISPATCH_IO(ctx->unit.dispatch)->until_ms);
    }
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
    if (ctx->unit.output != EMBED_NULL)
    {
        IDEMIP_OUTPUT_IO(ctx->unit.output)->now_ms = now;
        Output.wait(ctx->unit.output);
        until = t_less(until, IDEMIP_OUTPUT_IO(ctx->unit.output)->until_ms);
    }
#endif
    if (ctx->unit.timeouts != EMBED_NULL)
    {
        IDEMIP_TIMEOUTS_IO(ctx->unit.timeouts)->tick_args.now_ms = now;
        Timeouts.tick(ctx->unit.timeouts);
        until = t_less(until, IDEMIP_TIMEOUTS_IO(ctx->unit.timeouts)->until_ms);
    }
    if (ctx->unit.loopif != EMBED_NULL && IDEMIP_LOOPIF_IO(ctx->unit.loopif)->held != 0u)
    {
        until = 0u; // the drain phase has a frame of this host
    }
    return until;
}

void idemip_tick_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TickIo *const io = T_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!t_ready(work))
    {
        return;
    }
    const TickCtx *const ctx = T_CTX(work);
    const embed_bool done = (embed_bool)(ctx->phase == (embed_u8)IDEMIP_TICK_PHASE_DONE);
    if (!done && ctx->phase != (embed_u8)IDEMIP_TICK_PHASE_IDLE)
    {
        return;
    }
    const embed_u32 now = io->open_args.now_ms;
    const embed_u32 until = t_until(work, now);
    // The tick of this millisecond did all the work that has a place. The rest waits for the ring of the driver, and
    // the next millisecond is soon enough to look at it again.
    io->until_ms = (until == 0u && done && ctx->now_ms == now) ? 1u : until;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET
