// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file stats.c
 * @brief The counter block, the per-interface table, and the context over them, all regions of the
 *        caller's borrow.
 *
 * Every entry is a function of the one pointer it is handed: the operand block, the counters, the
 * interface table and the context are regions of that borrow at compile-time offsets, and no entry
 * reads or writes a byte outside it. Two borrows therefore share nothing, and the same call on the
 * same borrow does the same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/stats.h"

EMBED_BEGIN_DECLS

// The pad below is the width left over, so the width has to cover the counters first.
EMBED_STATIC_ASSERT((size_t)(1u << IDEMIP_STATS_IF_ENTRY_SHIFT) >=
                        ((size_t)IDEMIP_STAT_IF_COUNT << IDEMIP_STATS_CTR_SHIFT),
                    "an interface entry is narrower than the RFC 2863 counters - raise "
                    "IDEMIP_STATS_IF_ENTRY_SHIFT in idemip_config.h");

// One counter. Two words of 32 bits and not one of 64, because a borrow starts on IDEMIP_ALIGN, which is four octets
// on a word of 32 bits.
typedef struct
{
    uint32_t low; ///< the Counter32, or the Gauge
#if IDEMIP_ENABLE_STATS_HC
    uint32_t high;
#endif
} StatsCounter;

// One interface's counters, padded to the published width so interface i sits at (i << SHIFT) and no
// index multiplies. RFC 2863 sec 6: the 15 counters and gauges, at the id's index.
typedef struct
{
    StatsCounter ctr[IDEMIP_STAT_IF_COUNT];
    uint8_t pad[(1u << IDEMIP_STATS_IF_ENTRY_SHIFT) - ((size_t)IDEMIP_STAT_IF_COUNT << IDEMIP_STATS_CTR_SHIFT)];
} StatsIfEntry;

// The running context. magic is written by clear and read by every other entry, so a borrow that was
// never cleared is refused rather than run on whatever the caller's memory held.
typedef struct
{
    uint32_t magic;
} StatsCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_STATS_OFF_CTX, sizeof(StatsCtx), IDEMIP_STATS_BORROW, "stats's context");

#define STATS_MAGIC 0x53544154u ///< what clear writes
#define STATS_CTR_BYTES ((size_t)IDEMIP_STAT_COUNT << IDEMIP_STATS_CTR_SHIFT)
#define STATS_IF_BYTES ((size_t)(IDEMIP_NETIF_COUNT) << IDEMIP_STATS_IF_ENTRY_SHIFT)

// A counter is read and written at (id << IDEMIP_STATS_CTR_SHIFT).
EMBED_STATIC_ASSERT(sizeof(StatsCounter) == (1u << IDEMIP_STATS_CTR_SHIFT),
                    "IDEMIP_STATS_CTR_SHIFT is not the width of a counter");

// Interface i sits at (i << IDEMIP_STATS_IF_ENTRY_SHIFT), so the width is a power of two.
EMBED_STATIC_ASSERT(sizeof(StatsIfEntry) == (1u << IDEMIP_STATS_IF_ENTRY_SHIFT),
                    "StatsIfEntry is not 1 << IDEMIP_STATS_IF_ENTRY_SHIFT wide - pad it, or raise the shift in "
                    "idemip_config.h");

// The six field sets, each from the MIB that defines it: 29 in RFC 4293's ipSystemStatsEntry for IPv4, with the
// ipRoutingDiscards of RFC 1213 sec 6.6, and 27 for IPv6. Its icmpStatsEntry has 4 for each version. Both versions
// share the 10 of RFC 4022 sec 3 for TCP and the 4 of RFC 4113 sec 3 for UDP.
EMBED_STATIC_ASSERT((size_t)IDEMIP_STAT_COUNT == 30u + 4u + 27u + 4u + 10u + 4u,
                    "the counter ids are not the RFC 4293, RFC 4022 and RFC 4113 group field sets");
EMBED_STATIC_ASSERT((size_t)IDEMIP_STAT_IF_COUNT == 15u, "the interface ids are not the RFC 2863 sec 6 counters");

// The caller's borrow, split: the operand block, the counters, the context, then the interface
// table. stats.h publishes the offsets; the asserts below prove the span covers them before anything
// runs.
EMBED_STATIC_ASSERT(IDEMIP_STATS_OFF_CTX + sizeof(StatsCtx) <= IDEMIP_STATS_OFF_IF,
                    "the operand block, the counters and the context overrun the interface table's offset - raise "
                    "IDEMIP_STATS_CTX_BYTES in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_STATS_OFF_ICMP + IDEMIP_STATS_ICMP_BYTES <= IDEMIP_STATS_BORROW,
                    "IDEMIP_STATS_BORROW is short of the context, the interface table and the ICMP table - raise it in "
                    "idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define STATS_IO(w) IDEMIP_STATS_IO(w)
#define STATS_CTX(w) ((StatsCtx *)(void *)((w) + IDEMIP_STATS_OFF_CTX))
#define STATS_CTR(w) ((StatsCounter *)(void *)((w) + IDEMIP_STATS_OFF_CTR))
#define STATS_IF_AT(w, i)                                                                                              \
    ((StatsIfEntry *)(void *)((w) + IDEMIP_STATS_OFF_IF + ((size_t)(i) << IDEMIP_STATS_IF_ENTRY_SHIFT)))

// The ICMP table, and the values of the type field, which is one octet.
#define STATS_ICMP(w) ((uint32_t *)(void *)((w) + IDEMIP_STATS_OFF_ICMP))
#define STATS_ICMP_TYPES 256u

// --- which objects are Gauges ----------------------------------------------

// RFC 4022 sec 3 gives tcpCurrEstab SYNTAX Gauge32. Every other object of the groups is a counter.
static embed_bool stats_group_is_gauge(IdemIpStatsCounter id)
{
    return (id == IDEMIP_STAT_TCP_CURR_ESTAB) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 2863 sec 6 gives ifSpeed and ifHighSpeed SYNTAX Gauge32. The other objects here are counters.
static embed_bool stats_if_is_gauge(IdemIpStatsIfCounter id)
{
    return (id == IDEMIP_STAT_IF_SPEED || id == IDEMIP_STAT_IF_HIGH_SPEED) ? EMBED_TRUE : EMBED_FALSE;
}

// --- the counter a call names ----------------------------------------------

// The group counter at (id << IDEMIP_STATS_CTR_SHIFT) in the counter block.
static StatsCounter *stats_group_at(uint8_t *work, IdemIpStatsCounter id)
{
    return &STATS_CTR(work)[id];
}

// The ifEntry counter the id names, in the row at (netif << IDEMIP_STATS_IF_ENTRY_SHIFT).
static StatsCounter *stats_if_at(uint8_t *work, uint8_t netif, IdemIpStatsIfCounter id)
{
    return &STATS_IF_AT(work, netif)->ctr[id];
}

// Add to a Counter. The low half wraps at 2^32-1 by RFC 2578 sec 7.1.6, and a Counter64 takes the carry.
static void stats_add(StatsCounter *ctr, uint32_t value)
{
    ctr->low += value;
#if IDEMIP_ENABLE_STATS_HC
    if (ctr->low < value)
    {
        ctr->high++;
    }
#endif
}

// Report a counter in the operand block.
//
// RFC 4293 sec 5: "For those objects, the 32-bit value MUST be the low"
static void stats_report(StatsIo *io, const StatsCounter *ctr)
{
    io->value = ctr->low;
#if IDEMIP_ENABLE_STATS_HC
    io->value_high = ctr->high;
#endif
    io->status = IDEMIP_OK;
}

// --- the entries -----------------------------------------------------------

// Zeroes the counter block, the interface table, the ICMP table behind it and the context, then marks the borrow bound.
void idemip_stats_clear(uint8_t *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_STATS_OFF_CTR, .val = 0, .bytes = STATS_CTR_BYTES);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_STATS_OFF_CTX, .val = 0, .bytes = sizeof(StatsCtx));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_STATS_OFF_IF, .val = 0,
               .bytes = STATS_IF_BYTES + IDEMIP_STATS_ICMP_BYTES);
    StatsCtx *ctx = STATS_CTX(work);
    ctx->magic = STATS_MAGIC;
    StatsIo *io = STATS_IO(work);
    io->value = 0;
    io->value_high = 0;
    io->status = IDEMIP_OK;
}

// Adds ctr_args.value to a group Counter. RFC 1155 sec 3.2.3.3: a Counter increases monotonically to
// 2^32-1, then wraps and increases again from zero. A Gauge id is refused,
// sec 3.2.3.4 letting a Gauge fall, so it is written by set instead.
//
// Every refusal is ERR and none is BUSY: an uncleared borrow, an id past the block, and a Gauge id
// all read the same on the next call, so retrying cannot succeed. Nothing here defers.
void idemip_stats_bump(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
    const StatsCtx *ctx = STATS_CTX(work);
    if (ctx->magic != STATS_MAGIC || io->ctr_args.id >= IDEMIP_STAT_COUNT || stats_group_is_gauge(io->ctr_args.id))
    {
        return;
    }
    stats_add(stats_group_at(work, io->ctr_args.id), io->ctr_args.value);
    io->status = IDEMIP_OK;
}

// Assigns ctr_args.value to a group Gauge. RFC 1155 sec 3.2.3.4: a Gauge rises and falls and latches
// at 2^32-1, which a store of 32 bits cannot pass. A Counter id is refused, sec 3.2.3.3 having it
// increase monotonically, so it is reached by bump instead.
void idemip_stats_set(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
    const StatsCtx *ctx = STATS_CTX(work);
    if (ctx->magic != STATS_MAGIC || io->ctr_args.id >= IDEMIP_STAT_COUNT || !stats_group_is_gauge(io->ctr_args.id))
    {
        return;
    }
    stats_group_at(work, io->ctr_args.id)->low = io->ctr_args.value;
    io->status = IDEMIP_OK;
}

// Reports a group counter in io->value. The MIBs give each object of the groups MAX-ACCESS read-only, a Gauge also.
void idemip_stats_read(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
    io->value = 0;
    io->value_high = 0;
    const StatsCtx *ctx = STATS_CTX(work);
    if (ctx->magic != STATS_MAGIC || io->ctr_args.id >= IDEMIP_STAT_COUNT)
    {
        return;
    }
    stats_report(io, stats_group_at(work, io->ctr_args.id));
}

// Adds if_args.value to one interface's Counter, RFC 2863 sec 6. RFC 1155 sec 3.2.3.3
// wraps it at 2^32-1. ifSpeed and ifHighSpeed are refused, being Gauges.
void idemip_stats_if_bump(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
    const StatsCtx *ctx = STATS_CTX(work);
    if (ctx->magic != STATS_MAGIC || io->if_args.netif >= IDEMIP_NETIF_COUNT ||
        io->if_args.id >= IDEMIP_STAT_IF_COUNT || stats_if_is_gauge(io->if_args.id))
    {
        return;
    }
    stats_add(stats_if_at(work, io->if_args.netif, io->if_args.id), io->if_args.value);
    io->status = IDEMIP_OK;
}

// Assigns if_args.value to one interface's ifSpeed or ifHighSpeed, the RFC 2863 sec 6 Gauges. RFC 1155
// sec 3.2.3.4 latches a Gauge at 2^32-1, which a store of 32 bits cannot pass. A Counter id is refused.
void idemip_stats_if_set(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
    const StatsCtx *ctx = STATS_CTX(work);
    if (ctx->magic != STATS_MAGIC || io->if_args.netif >= IDEMIP_NETIF_COUNT ||
        io->if_args.id >= IDEMIP_STAT_IF_COUNT || !stats_if_is_gauge(io->if_args.id))
    {
        return;
    }
    stats_if_at(work, io->if_args.netif, io->if_args.id)->low = io->if_args.value;
    io->status = IDEMIP_OK;
}

// Reports one interface's counter in io->value, RFC 2863 sec 6, Counter and Gauge alike.
void idemip_stats_if_read(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
    io->value = 0;
    io->value_high = 0;
    const StatsCtx *ctx = STATS_CTX(work);
    if (ctx->magic != STATS_MAGIC || io->if_args.netif >= IDEMIP_NETIF_COUNT || io->if_args.id >= IDEMIP_STAT_IF_COUNT)
    {
        return;
    }
    stats_report(io, stats_if_at(work, io->if_args.netif, io->if_args.id));
}

#if IDEMIP_ENABLE_ICMP_MSG_STATS
// The counter that icmp_args names, or NULL for an IP version that this build does not have. RFC 4293 sec 5 has a row
// for each value of the type field, so no type is refused. IPv4 has the first half of the table, where the build has
// it.
//
// RFC 4293 sec 3.2.10: "MUST be instantated after the first message with Type=X is received or transmitted."
// RFC 4293 sec 5: "MUST be instantiated after the first message with Type=X is received or transmitted."
static uint32_t *stats_icmp_at(uint8_t *work)
{
    const StatsIcmpArgs *const args = &STATS_IO(work)->icmp_args;
    size_t at = (args->out ? STATS_ICMP_TYPES : 0u) + (size_t)args->type;
    (void)at; // a build with no IP does not read it
#if IDEMIP_ENABLE_IPV4
    if (args->ip_version == 4u)
    {
        return &STATS_ICMP(work)[at];
    }
    at += 2u * STATS_ICMP_TYPES;
#endif
#if IDEMIP_ENABLE_IPV6
    if (args->ip_version == 6u)
    {
        return &STATS_ICMP(work)[at];
    }
#endif
    return NULL;
}
#endif

// Adds icmp_args.value to the counter of one ICMP type. It is a Counter32, which wraps (RFC 2578 sec 7.1.6).
void idemip_stats_icmp_bump(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_ICMP_MSG_STATS
    uint32_t *const ctr = (STATS_CTX(work)->magic == STATS_MAGIC) ? stats_icmp_at(work) : NULL;
    if (ctr == NULL)
    {
        return;
    }
    *ctr += io->icmp_args.value;
    io->status = IDEMIP_OK;
#endif
}

// Reports the counter of one ICMP type in io->value.
void idemip_stats_icmp_read(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    StatsIo *io = STATS_IO(work);
    io->status = IDEMIP_ERR;
    io->value = 0;
    io->value_high = 0;
#if IDEMIP_ENABLE_ICMP_MSG_STATS
    const uint32_t *const ctr = (STATS_CTX(work)->magic == STATS_MAGIC) ? stats_icmp_at(work) : NULL;
    if (ctr == NULL)
    {
        return;
    }
    io->value = *ctr;
    io->status = IDEMIP_OK;
#endif
}

EMBED_END_DECLS
