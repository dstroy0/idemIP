// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file igmp.c
 * @brief The RFC 9776 and RFC 2236 group membership table, in the caller's borrow.
 *
 * One entry per group an interface is a member of. It holds the group address, the interface, the RFC
 * 2236 sec 6 state and flag, the RFC 1112 reference count, the RFC 9776 sec 3.2 filter mode and source
 * list, the sources a sec 5.2 Query recorded, the sec 5.1 retransmission state, and the deadlines in
 * milliseconds. The context holds one row per interface: the two sec 7.2.1 Querier Present timers that
 * decide the Host Compatibility Mode, the sec 5.2 interface timer, and the Robustness Variable and
 * Query Interval the last Query gave.
 *
 * Every entry is a function of the one pointer it is handed: the operand block, the context and the
 * table are all regions of that borrow, at compile-time offsets, and no entry reads or writes a byte
 * outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/checksum.h"
#include "src/core/output.h"
#include "src/igmp/igmp.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads something else here and
// every entry but clear refuses it.
#define IGMP_READY 0x49474D50u

// The sec 5.1 retransmission state holds the sources a change adds and the sources it removes, and one
// INCLUDE list bounds each of the two.
#define IGMP_RTX_SOURCES (IDEMIP_IGMP_SOURCES * 2u)

// One group on one interface.
//
// deadline_ms is the RFC 2236 sec 3 report delay timer in the IGMPv1 and IGMPv2 modes, and the RFC
// 9776 sec 5.2 group timer in IGMPv3 mode. rtx_deadline_ms times the next sec 5.1 retransmission. qsrc
// holds the sources sec 5.2 records for a Group-and-Source-Specific Query, and qsrc_on says the
// response that pending names is one of those. rtx_src and rtx_cnt are the sources with sec 5.1
// retransmission state and their counters, and fm_rtx counts the Filter-Mode-Change records still
// owed. refs is the RFC 1112 sec 7.2 reference count of the join calls that hold the (*,G) record.
typedef struct
{
    embed_u32 group;
    embed_u32 src[IDEMIP_IGMP_SOURCES];
    embed_u32 qsrc[IDEMIP_IGMP_QUERY_SOURCES];
    embed_u32 rtx_src[IGMP_RTX_SOURCES];
    embed_u32 deadline_ms;
    embed_u32 rtx_deadline_ms;
    embed_u8 rtx_cnt[IGMP_RTX_SOURCES];
    IdemIpIgmpState state;
    embed_u8 netif;
    embed_bool last_reporter;
    embed_bool used;
    IdemIpIgmpMode mode;
    embed_u8 src_count;
    embed_u8 qsrc_count;
    embed_u8 rtx_count;
    embed_u8 fm_rtx;
    embed_u8 refs;
    embed_bool pending;
    embed_bool qsrc_on;
    embed_bool rtx_on;
} IgmpGroupFields;

// Entry i sits at (i << SHIFT), so each entry is exactly that wide.
typedef union {
    IgmpGroupFields f;
    embed_u8 raw[1u << IDEMIP_IGMP_ENTRY_SHIFT];
} IgmpGroup;

// One interface. v1_on and v2_on are the RFC 9776 sec 7.2.1 IGMPv1 and IGMPv2 Querier Present timers,
// and the deadlines beside them say when each expires. gq_on and gq_deadline_ms are the sec 5.2
// interface timer. robustness is the QRV the last IGMPv3 Query gave, zero for none.
typedef struct
{
    embed_u32 gq_deadline_ms;
    embed_u32 v1_deadline_ms;
    embed_u32 v2_deadline_ms;
    embed_u8 robustness;
    embed_bool v1_on;
    embed_bool v2_on;
    embed_bool gq_on;
} IgmpLink;

// The running context. ready is the mark clear leaves. fired names the IGMPv3 Report the last call
// owes, and write reads it: the interface, the entry, whether a State-Change Report carries a
// Filter-Mode-Change record, and the next entry of a General Query response that the last write did
// not hold.
typedef struct
{
    embed_u32 ready;
    IgmpLink link[IDEMIP_NETIF_COUNT];
    embed_u8 fired;
    embed_u8 fired_netif;
    embed_u8 fired_index;
    embed_u8 cursor;
    embed_bool fired_fm;
    embed_u8 pad[3];
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *output;    // the send path, or null
    embed_u32 held_dst;  // where the message in the report region goes
    embed_u16 held_len;  // its octets, or 0 where none waits
    embed_u8 held_netif; // the interface that it goes out on
#endif
} IgmpCtx;

// The IGMPv3 Report that fired names.
#define IGMP_FIRED_NONE 0u    // no Report is owed
#define IGMP_FIRED_GENERAL 1u // sec 5.2 item 1, a response to a General Query
#define IGMP_FIRED_GROUP 2u   // sec 5.2 items 2 and 3, a response to a Group-Specific Query
#define IGMP_FIRED_CHANGE 3u  // sec 5.1, a State-Change Report

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_IGMP_OFF_CTX, EMBED_SIZEOF(IgmpCtx), IDEMIP_IGMP_OFF_END, "igmp's context");

// An index is (i << SHIFT), so each entry is exactly its width.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(IgmpGroup) == (1u << IDEMIP_IGMP_ENTRY_SHIFT),
                    "a group entry must be 1 << IDEMIP_IGMP_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(IgmpGroupFields) <= EMBED_SIZEOF(IgmpGroup),
                    "the RFC 9776 group fields outgrew one entry - raise IDEMIP_IGMP_ENTRY_SHIFT");

// The caller's borrow, split: the operand block, the context, then the table. igmp.h publishes the
// offsets; these two asserts prove the span covers them before anything runs. The first keeps the
// context inside the region ahead of the group table, the second the whole map inside the borrow.
EMBED_STATIC_ASSERT(
    IDEMIP_IGMP_OFF_CTX + EMBED_SIZEOF(IgmpCtx) <= IDEMIP_IGMP_OFF_GROUPS,
    "IDEMIP_IGMP_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_IGMP_OFF_END <= IDEMIP_IGMP_BORROW,
                    "IDEMIP_IGMP_BORROW is short of the map - raise IDEMIP_IGMP_CTX_BYTES in idemip_config.h");

// clear zeroes the table, so the RFC 1112 sec 6 Non-Member state, which "requires no storage in the host", is
// the zero state, and the "non-existent" record of RFC 9776 sec 5.1 is INCLUDE with no source.
EMBED_STATIC_ASSERT(IDEMIP_IGMP_NON_MEMBER == 0 && IDEMIP_IGMP_INCLUDE == 0,
                    "IDEMIP_IGMP_NON_MEMBER and IDEMIP_IGMP_INCLUDE must be zero: clear zeroes the table");

// RFC 791 sec 3.1: "All hosts must be prepared to accept datagrams of up to 576 octets". The largest
// Report write builds for one entry, a State-Change Report with an ALLOW and a BLOCK record, fits
// that less the IPv4 header and the four octets of the Router Alert option.
#define IGMP_DATAGRAM_MIN 576u
EMBED_STATIC_ASSERT(IDEMIP_IGMP_V3_REPORT_HDR + (2u * IDEMIP_IGMP_REC_HDR) +
                            (IGMP_RTX_SOURCES * IDEMIP_IGMP_ADDR_LEN) <=
                        IGMP_DATAGRAM_MIN - IDEMIP_IPV4_HDR_LEN - IDEMIP_IGMP_RA_LEN,
                    "one IGMPv3 Report of one entry must fit a 576-octet datagram");

// The widest Max Resp Time an IGMPv1 or IGMPv2 Query can carry: an 8-bit field "in units of 1/10
// second".
#define IGMP_MAX_RESP_MS_MAX (255u * IDEMIP_IGMP_MAX_RESP_UNIT_MS)

// The widest Max Resp Time an IGMPv3 Query can carry: sec 4.1.1's "(mant | 0x10) << (exp + 3)" at a
// mant of 15 and an exp of 7, in units of 1/10 second.
#define IGMP_V3_MAX_RESP_MS_MAX (((0x0Fu | 0x10u) << (7u + 3u)) * IDEMIP_IGMP_MAX_RESP_UNIT_MS)

// RFC 9776 sec 7.2.1 reads an IGMPv1 Query's zero Max Resp Code as "a value of 100 (10 seconds)".
#define IGMP_V1_MAX_RESP_MS (IDEMIP_IGMP_V1_MAX_RESP * IDEMIP_IGMP_MAX_RESP_UNIT_MS)

// Redraws a masked value that landed above the bound before it falls back to a narrower mask.
#define IGMP_DRAW_TRIES 8u

// The largest reference count. A join past it is BUSY until a leave frees one.
#define IGMP_REFS_MAX 0xFFu

// Which rows of a source list a record takes, against the group's INCLUDE list.
#define IGMP_PICK_ALL 0u // every row
#define IGMP_PICK_IN 1u  // the rows the INCLUDE list holds, the sources "that must be forwarded"
#define IGMP_PICK_OUT 2u // the rows it does not hold, the sources "that must be blocked"

// The regions, at their offsets in the caller's borrow.
#define IGMP_IO(w) IDEMIP_IGMP_IO(w)
#define IGMP_CTX(w) ((IgmpCtx *)(void *)((w) + IDEMIP_IGMP_OFF_CTX))
#define IGMP_GROUP_AT(w, i)                                                                                            \
    (&((IgmpGroup *)(void *)((w) + IDEMIP_IGMP_OFF_GROUPS + ((embed_word)(i) << IDEMIP_IGMP_ENTRY_SHIFT)))->f)

// Octets the context and the table span, which is what clear zeroes.
#define IGMP_STATE_BYTES ((embed_word)IDEMIP_IGMP_OFF_END - (embed_word)IDEMIP_IGMP_OFF_CTX)

// A borrow clear has not run on holds no mark, so every entry but clear refuses it.
static embed_bool igmp_ready(embed_u8 *work)
{
    return (embed_bool)(IGMP_CTX(work)->ready == IGMP_READY);
}

// RFC 1112 sec 4: "Host groups are identified by class D IP addresses, i.e., those with '1110' as
// their high-order four bits." RFC 9776 sec 5: "No IGMP messages are ever sent regarding the
// all-systems multicast address", so no record holds it.
static embed_bool igmp_group_ok(embed_u32 group)
{
    return (embed_bool)((group & 0xF0000000u) == 0xE0000000u && group != IDEMIP_IGMP_ALL_SYSTEMS);
}

// RFC 9776 sec 4.2.10: "The Source Address [i] fields are a vector of n IP unicast addresses". Zero
// names no host, and every address from 224.0.0.0 up is class D or class E.
static embed_bool igmp_source_ok(embed_u32 source)
{
    return (embed_bool)(source != 0u && source < 0xE0000000u);
}

// --- time and the draw -----------------------------------------------------

// True when deadline_ms is at or before now_ms. The difference is taken in the unsigned width and
// tested against the half range, so a clock that wrapped past 0xFFFFFFFF still compares.
static embed_bool igmp_passed(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return (embed_bool)((now_ms - deadline_ms) < 0x80000000u);
}

// Milliseconds left on a running timer, zero once it has passed.
static embed_u32 igmp_remaining(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return igmp_passed(now_ms, deadline_ms) ? 0u : (deadline_ms - now_ms);
}

// A delay in RFC 2236 sec 6's interval (0, max_ms], "chosen uniformly": the high 16 bits of the word
// scale max_ms, the product is shifted back down, and one is added. A zero word gives 1, so the open
// zero is never drawn. Over a 16-bit bound an all-ones word gives max_ms, so the closed top is
// reachable. No divide and no modulo. An IGMPv3 Query that an older mode reads can carry a bound past
// 16 bits, so the product takes 64.
static embed_u32 igmp_draw(embed_u32 rand, embed_u32 max_ms)
{
    const embed_u64 scaled = ((embed_u64)(rand >> 16) * max_ms) >> 16;
    // Explicit cast narrows the scaled product, which is below max_ms and so fits 32 bits.
    return (embed_u32)scaled + 1u;
}

// Marsaglia, "Xorshift RNGs", Journal of Statistical Software 8(14) 2003, the (13, 17, 5) triple.
// The first timer a Query arms draws from the caller's word and each later one from a further step, so
// RFC 2236 sec 3's "Each timer is set to a different random value" holds across the memberships one
// General Query arms. Zero is the fixed point of the recurrence, so a zero word steps from the module
// mark instead.
static embed_u32 igmp_step(embed_u32 x)
{
    embed_u32 v = (x == 0u) ? IGMP_READY : x;
    v ^= (v << 13);
    v ^= (v >> 17);
    v ^= (v << 5);
    return v;
}

// A value in [0, max]. The mask is the next power of two above the bound, minus one, so a draw is an
// AND and never a divide. Each candidate advances the caller's word, so a candidate a draw rejected is
// never the next draw's first candidate. After IGMP_DRAW_TRIES candidates land above the bound the
// mask's top bit drops, whose result is at most (mask >> 1) and so at most max - 1.
static embed_u32 igmp_draw_mask(embed_u32 *state, embed_u32 max)
{
    embed_u32 mask = max;
    mask |= mask >> 1;
    mask |= mask >> 2;
    mask |= mask >> 4;
    mask |= mask >> 8;
    mask |= mask >> 16;
    for (embed_u8 i = 0u; i < IGMP_DRAW_TRIES; i++)
    {
        *state = igmp_step(*state);
        const embed_u32 d = *state & mask;
        if (d <= max)
        {
            return d;
        }
    }
    return *state & (mask >> 1);
}

// RFC 9776 sec 5.1 and sec 5.2 draw "from the range (0, ...)". Over whole milliseconds that is 1
// through max - 1. A bound under 2 holds no such value, so the bound itself stands.
static embed_u32 igmp_draw_open(embed_u32 *state, embed_u32 max)
{
    if (max < 2u)
    {
        return max;
    }
    return 1u + igmp_draw_mask(state, max - 2u);
}

// --- source lists ----------------------------------------------------------

// The row of a list that holds addr, or n when no row does.
static embed_u8 igmp_row_of(const embed_u32 *rows, embed_u8 n, embed_u32 addr)
{
    for (embed_u8 i = 0u; i < n; i++)
    {
        if (rows[i] == addr)
        {
            return i;
        }
    }
    return n;
}

static embed_bool igmp_has(const embed_u32 *rows, embed_u8 n, embed_u32 addr)
{
    return (igmp_row_of(rows, n, addr) < n) ? EMBED_TRUE : EMBED_FALSE;
}

// Whether a row passes the pick against the group's INCLUDE list.
static embed_bool igmp_picked(const IgmpGroupFields *g, embed_u32 addr, embed_u8 pick)
{
    if (pick == IGMP_PICK_ALL)
    {
        return EMBED_TRUE;
    }
    const embed_bool in = igmp_has(g->src, g->src_count, addr);
    return (pick == IGMP_PICK_IN) ? in : (embed_bool)!in;
}

// The rows of a list that pass the pick.
static embed_u8 igmp_pick_count(const IgmpGroupFields *g, const embed_u32 *rows, embed_u8 n, embed_u8 pick)
{
    embed_u8 count = 0u;
    for (embed_u8 i = 0u; i < n; i++)
    {
        if (igmp_picked(g, rows[i], pick))
        {
            count++;
        }
    }
    return count;
}

// --- the table -------------------------------------------------------------

// RFC 9776 sec 3.2: a record other than the "non-existent" INCLUDE with an empty list. An entry that
// left keeps its bytes while sec 5.1 retransmits the change, and this tells it apart.
static embed_bool igmp_listened(const IgmpGroupFields *g)
{
    return (g->used && (g->mode == IDEMIP_IGMP_EXCLUDE || g->src_count != 0u)) ? EMBED_TRUE : EMBED_FALSE;
}

// The entry a group holds on an interface, or IDEMIP_IGMP_NONE. RFC 9776 sec 3.2 keeps one record per
// multicast address per interface.
static embed_u8 igmp_index_of(embed_u8 *work, embed_u32 group, embed_u8 netif)
{
    for (embed_u8 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        const IgmpGroupFields *g = IGMP_GROUP_AT(work, i);
        if (g->used && g->group == group && g->netif == netif)
        {
            return i;
        }
    }
    return IDEMIP_IGMP_NONE;
}

// The first entry no group holds, or IDEMIP_IGMP_NONE when the table is full.
static embed_u8 igmp_free_index(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        if (!IGMP_GROUP_AT(work, i)->used)
        {
            return i;
        }
    }
    return IDEMIP_IGMP_NONE;
}

// The RFC 9776 sec 7.2.1 Host Compatibility Mode: "IGMPv1" while the IGMPv1 Querier Present timer
// runs, "IGMPv2" while only the IGMPv2 one runs, and "IGMPv3 (default)" while neither does.
//
// RFC 9776 sec 7.2.1: "In order to be compatible with older version routers, IGMPv3 hosts MUST operate in v1 and v2
// compatibility modes."
static IdemIpIgmpVersion igmp_version(const IgmpLink *l)
{
    if (l->v1_on)
    {
        return IDEMIP_IGMP_V1;
    }
    return l->v2_on ? IDEMIP_IGMP_V2 : IDEMIP_IGMP_V3;
}

// The interface's [Robustness Variable]: the QRV the last Query gave, or the sec 8.1 default.
static embed_u8 igmp_robustness(const IgmpLink *l)
{
    return (l->robustness != 0u) ? l->robustness : (embed_u8)IDEMIP_IGMP_ROBUSTNESS;
}

// Copies an entry into the result members.
static void igmp_report_entry(embed_u8 *work, embed_u8 index)
{
    IgmpIo *io = IGMP_IO(work);
    const IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    io->index = index;
    io->group = g->group;
    io->netif = g->netif;
    io->view.state = g->state;
    io->deadline_ms = g->deadline_ms;
    io->view.last_reporter = g->last_reporter;
    io->view.mode = g->mode;
    io->view.nsrc = g->src_count;
    io->view.version = igmp_version(&IGMP_CTX(work)->link[g->netif]);
}

// An entry that neither holds a record nor retransmits a change holds nothing, so it frees. Its bytes
// stay until the entry is taken again, because write reads them after the last State-Change Report.
static void igmp_release(IgmpGroupFields *g)
{
    if (!igmp_listened(g) && !g->rtx_on)
    {
        g->used = EMBED_FALSE;
    }
}

// Every member an entry reports, back to the state a call that decided nothing leaves. All the entries
// share the one operand block, so a flag or a group that an earlier call left there would be read
// alongside this call's answer: RFC 2236 sec 6 binds "send leave" to the "leave group" event and "send
// report" to the events that raise them, and a Leave Group message for a group the host has not left
// is outside the state machine.
static void igmp_result_clear(IgmpIo *io)
{
    io->index = IDEMIP_IGMP_NONE;
    io->group = 0u;
    io->netif = 0u;
    io->view.state = IDEMIP_IGMP_NON_MEMBER;
    io->view.mode = IDEMIP_IGMP_INCLUDE;
    io->view.version = IDEMIP_IGMP_V3;
    io->view.nsrc = 0u;
    io->deadline_ms = 0u;
    io->expired = 0u;
    io->view.last_reporter = EMBED_FALSE;
    io->owe.report = EMBED_FALSE;
    io->owe.leave = EMBED_FALSE;
    io->owe.v1 = EMBED_FALSE;
    io->owe.v3 = EMBED_FALSE;
    io->ssm_older = EMBED_FALSE;
}

// --- the compatibility mode ------------------------------------------------

// RFC 9776 sec 7.2.1: "Whenever a host changes its compatibility mode, it cancels all its pending
// response and retransmission timers." Each group the interface holds a record for comes out in Idle
// Member with its flag set, since the host reported it. An entry that only retransmitted a leave holds
// nothing more, so it frees.
static void igmp_cancel(embed_u8 *work, embed_u8 netif)
{
    IgmpCtx *ctx = IGMP_CTX(work);
    ctx->link[netif].gq_on = EMBED_FALSE;
    ctx->fired = IGMP_FIRED_NONE;
    for (embed_u8 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        IgmpGroupFields *g = IGMP_GROUP_AT(work, i);
        if (!g->used || g->netif != netif)
        {
            continue;
        }
        g->pending = EMBED_FALSE;
        g->qsrc_on = EMBED_FALSE;
        g->qsrc_count = 0u;
        g->rtx_on = EMBED_FALSE;
        g->rtx_count = 0u;
        g->fm_rtx = 0u;
        g->deadline_ms = 0u;
        g->state = IDEMIP_IGMP_IDLE_MEMBER;
        g->last_reporter = EMBED_TRUE;
        igmp_release(g);
    }
}

// --- the State-Change Report -----------------------------------------------

// Drops the sources whose counter reached zero, since sec 5.1 keeps retransmission state for a source
// only "until [Robustness Variable] State-Change reports have been sent". The drop waits until the
// next report, because write reads the list of the report that took each counter to zero.
static void igmp_rtx_purge(IgmpGroupFields *g)
{
    embed_u8 kept = 0u;
    for (embed_u8 k = 0u; k < g->rtx_count; k++)
    {
        if (g->rtx_cnt[k] == 0u)
        {
            continue;
        }
        g->rtx_src[kept] = g->rtx_src[k];
        g->rtx_cnt[kept] = g->rtx_cnt[k];
        kept++;
    }
    g->rtx_count = kept;
}

// Gives a source retransmission state for [Robustness Variable] reports.
static void igmp_rtx_set(IgmpGroupFields *g, embed_u32 addr, embed_u8 count)
{
    const embed_u8 k = igmp_row_of(g->rtx_src, g->rtx_count, addr);
    if (k == g->rtx_count)
    {
        g->rtx_src[k] = addr;
        g->rtx_count++;
    }
    g->rtx_cnt[k] = count;
}

// The rows a source list change adds to the retransmission state: each source of the difference
// between the old list and the new one that the state does not hold yet.
static embed_u8 igmp_rtx_need(const IgmpGroupFields *g, const embed_u32 *fresh, embed_u8 fresh_n)
{
    embed_u8 need = 0u;
    for (embed_u8 k = 0u; k < fresh_n; k++)
    {
        if (!igmp_has(g->src, g->src_count, fresh[k]) && !igmp_has(g->rtx_src, g->rtx_count, fresh[k]))
        {
            need++;
        }
    }
    for (embed_u8 k = 0u; k < g->src_count; k++)
    {
        if (!igmp_has(fresh, fresh_n, g->src[k]) && !igmp_has(g->rtx_src, g->rtx_count, g->src[k]))
        {
            need++;
        }
    }
    return need;
}

// sec 5.1: one State-Change Report goes out for entry i. With Filter-Mode-Change records still owed it
// carries one, and the count of them drops by one. Otherwise it carries the Source-List-Change
// records, and each listed source's counter drops by one. The next of the "[Robustness Variable] - 1
// more times" goes "at intervals chosen at random from the range (0, [Unsolicited Report Interval])".
// The caller has put a counter above zero.
static void igmp_change_fire(embed_u8 *work, embed_u8 i, embed_u32 now_ms, embed_u32 *mixer)
{
    IgmpCtx *ctx = IGMP_CTX(work);
    IgmpGroupFields *g = IGMP_GROUP_AT(work, i);
    igmp_rtx_purge(g);
    ctx->fired = IGMP_FIRED_CHANGE;
    ctx->fired_index = i;
    ctx->fired_netif = g->netif;
    ctx->fired_fm = (g->fm_rtx != 0u) ? EMBED_TRUE : EMBED_FALSE;
    embed_bool again = EMBED_FALSE;
    if (ctx->fired_fm)
    {
        g->fm_rtx--;
        again = (g->fm_rtx != 0u) ? EMBED_TRUE : EMBED_FALSE;
    }
    for (embed_u8 k = 0u; k < g->rtx_count; k++)
    {
        if (!ctx->fired_fm)
        {
            g->rtx_cnt[k]--;
        }
        if (g->rtx_cnt[k] != 0u)
        {
            again = EMBED_TRUE;
        }
    }
    g->rtx_on = again;
    if (again)
    {
        g->rtx_deadline_ms = now_ms + igmp_draw_open(mixer, (embed_u32)IDEMIP_IGMP_V3_UNSOLICITED_MS);
    }
    IGMP_IO(work)->owe.v3 = EMBED_TRUE;
    IGMP_IO(work)->netif = g->netif;
}

// --- listen ----------------------------------------------------------------

// Puts the new record into the entry.
static void igmp_store(IgmpGroupFields *g, IdemIpIgmpMode mode, const embed_u32 *fresh, embed_u8 fresh_n)
{
    g->mode = mode;
    for (embed_u8 k = 0u; k < fresh_n; k++)
    {
        g->src[k] = fresh[k];
    }
    g->src_count = fresh_n;
}

// RFC 2236 sec 6 in the IGMPv1 and IGMPv2 modes. "join group" runs "send report, set flag, start
// timer" into Delaying Member, the timer "chosen uniformly from the interval (0, [Unsolicited Report
// Interval] ]". "leave group" runs "send leave if flag set" into Non-Member, which "requires no
// storage in the host", so the entry frees. sec 6's send leave "SHOULD be skipped" where "the
// interface state says the Querier is running IGMPv1". A change of the source list alone sends
// nothing, since neither older version carries a source. RFC 9776 sec 7.2.1 picks the Report version:
// "using only the IGMPv1 protocol" in IGMPv1 mode.
static void igmp_listen_old(embed_u8 *work, embed_u8 index, embed_bool was, embed_bool want)
{
    IgmpIo *io = IGMP_IO(work);
    IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    const IdemIpIgmpVersion version = igmp_version(&IGMP_CTX(work)->link[g->netif]);
    if (was && !want)
    {
        io->owe.leave = (g->last_reporter && version == IDEMIP_IGMP_V2) ? EMBED_TRUE : EMBED_FALSE;
        igmp_report_entry(work, index);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (embed_u8 *)g, .val = 0, .bytes = EMBED_SIZEOF(IgmpGroupFields));
        io->view.state = IDEMIP_IGMP_NON_MEMBER;
        io->deadline_ms = 0u;
        io->view.mode = IDEMIP_IGMP_INCLUDE;
        io->view.nsrc = 0u;
        io->status = IDEMIP_OK;
        return;
    }
    if (!was)
    {
        g->state = IDEMIP_IGMP_DELAYING_MEMBER;
        g->last_reporter = EMBED_TRUE;
        g->deadline_ms = io->group_args.now_ms + igmp_draw(io->group_args.rand, IDEMIP_IGMP_UNSOLICITED_REPORT_MS);
        io->owe.report = EMBED_TRUE;
        io->owe.v1 = (version == IDEMIP_IGMP_V1) ? EMBED_TRUE : EMBED_FALSE;
    }
    igmp_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// RFC 9776 sec 5.1 in IGMPv3 mode, over the RFC 5790 sec 4.2 table:
//
//   INCLUDE (A)   INCLUDE (B)    ALLOW(B-A), BLOCK(A-B)
//   INCLUDE (A)   EXCLUDE ({})   TO_EX({})
//   EXCLUDE ({})  INCLUDE (B)    TO_IN(B)
//
// "A change of interface state causes the system to immediately transmit a State-Change Report", so
// this fires the first one. A filter mode change owes [Robustness Variable] Filter-Mode-Change
// records, and the TO_IN or TO_EX record states the whole new record, so the retransmission state
// starts empty. A source list change gives each source of the difference a counter of [Robustness
// Variable]. A state with no room for them is BUSY, and the record does not change: the room comes
// back as counters reach zero.
//
// RFC 4607 sec 4.2: "A host that supports the SSM service model MUST implement the host portion of [IGMPv3] for IPv4
// and [MLDv2] for IPv6."
static void igmp_listen_v3(embed_u8 *work, embed_u8 index, IdemIpIgmpMode mode, const embed_u32 *fresh,
                           embed_u8 fresh_n)
{
    IgmpIo *io = IGMP_IO(work);
    IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    const IgmpLink *l = &IGMP_CTX(work)->link[g->netif];
    const embed_bool want = (mode == IDEMIP_IGMP_EXCLUDE || fresh_n != 0u) ? EMBED_TRUE : EMBED_FALSE;

    igmp_rtx_purge(g);
    const embed_u8 r = igmp_robustness(l);
    if (g->mode != mode)
    {
        g->fm_rtx = r;
        g->rtx_count = 0u;
    }
    else
    {
        if ((embed_u32)g->rtx_count + igmp_rtx_need(g, fresh, fresh_n) > IGMP_RTX_SOURCES)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        for (embed_u8 k = 0u; k < fresh_n; k++)
        {
            if (!igmp_has(g->src, g->src_count, fresh[k]))
            {
                igmp_rtx_set(g, fresh[k], r);
            }
        }
        for (embed_u8 k = 0u; k < g->src_count; k++)
        {
            if (!igmp_has(fresh, fresh_n, g->src[k]))
            {
                igmp_rtx_set(g, g->src[k], r);
            }
        }
    }
    igmp_store(g, mode, fresh, fresh_n);
    g->state = want ? IDEMIP_IGMP_IDLE_MEMBER : IDEMIP_IGMP_NON_MEMBER;
    g->last_reporter = EMBED_TRUE;
    if (!want)
    {
        g->pending = EMBED_FALSE;
    }
    embed_u32 mixer = io->group_args.rand;
    igmp_change_fire(work, index, io->group_args.now_ms, &mixer);
    igmp_release(g);
    igmp_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// Two lists hold the same set: the same count, and each row of one in the other. Neither holds a row
// twice, so that is enough.
static embed_bool igmp_same(const embed_u32 *rows, embed_u8 n, const embed_u32 *other, embed_u8 other_n)
{
    if (n != other_n)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 k = 0u; k < n; k++)
    {
        if (!igmp_has(other, other_n, rows[k]))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// RFC 4607 sec 1: "IPv4 addresses in the 232/8 (232.0.0.0 to 232.255.255.255) range are currently
// designated as source-specific multicast (SSM) destination addresses". The knobs set the range.
// RFC 4604 sec 2: "The GMP module on a host or router SHOULD have a configuration option to set the SSM address
// range(s)." RFC 4604 sec 2: "If this configuration option exists, it MUST default to the IANA-allocated SSM range."
// RFC 4604 sec 2: "The mechanism for setting this configuration option MUST at least allow for manual configuration."
static embed_bool igmp_ssm(embed_u32 group)
{
#if IDEMIP_ENABLE_SSM
    return (embed_bool)((group & IDEMIP_IGMP_SSM_MASK) == IDEMIP_IGMP_SSM_GROUP);
#else
    (void)group;
    return EMBED_FALSE;
#endif
}

// RFC 9776 sec 3.2 sets the record (multicast address, filter mode, source list) of one interface.
//
// RFC 4604 sec 2.1: a request with no source for a source-specific group is an error to the application,
// so EXCLUDE is ERR for one, and no MODE_IS_EXCLUDE or CHANGE_TO_EXCLUDE_MODE record names it (sec 2.2.2).
// RFC 5790 sec 3.1 keeps EXCLUDE "for excluding null source-lists", so EXCLUDE with a source is ERR.
// RFC 9776 sec 3.2: "If system resource limits are reached when an interface state source list is
// calculated, an error MUST be returned to the application", so a list past IDEMIP_IGMP_SOURCES is
// ERR. A source that is not a unicast address is ERR. A source the list names twice counts once. A
// record that does not change sends nothing. A new record on a full table is BUSY.
// RFC 9776 sec 2: "When an operation causes the source-list size limit to be exceeded, the service interface MUST
// return an error."
// RFC 9776 sec 4.2.13: "An SSM-aware host SHOULD NOT send a MODE_IS_EXCLUDE record type for multicast addresses that
// fall within the SSM address range"
// RFC 9776 sec 4.2.13: "An SSM-aware host SHOULD NOT send a CHANGE_TO_EXCLUDE_MODE record type for multicast addresses
// that fall within the SSM address range."
// RFC 4604 sec 2.1: "it SHOULD return an error to the application"
// RFC 4604 sec 2.2.2: "An SSM-aware host SHOULD NOT send any of the following record types for an SSM address."
static void igmp_listen_to(embed_u8 *work, IdemIpIgmpMode mode, const embed_u32 *sources, embed_u8 nsrc)
{
    IgmpIo *io = IGMP_IO(work);
    const IgmpCtx *ctx = IGMP_CTX(work);
    if (mode > IDEMIP_IGMP_EXCLUDE || (mode == IDEMIP_IGMP_EXCLUDE && nsrc != 0u) || nsrc > IDEMIP_IGMP_SOURCES ||
        (nsrc != 0u && sources == EMBED_NULL))
    {
        return;
    }
    if (mode == IDEMIP_IGMP_EXCLUDE && igmp_ssm(io->group_args.group))
    {
        return;
    }
    embed_u32 fresh[IDEMIP_IGMP_SOURCES];
    embed_u8 fresh_n = 0u;
    for (embed_u8 k = 0u; k < nsrc; k++)
    {
        if (!igmp_source_ok(sources[k]))
        {
            return;
        }
        if (!igmp_has(fresh, fresh_n, sources[k]))
        {
            fresh[fresh_n] = sources[k];
            fresh_n++;
        }
    }
    const embed_bool want = (mode == IDEMIP_IGMP_EXCLUDE || fresh_n != 0u) ? EMBED_TRUE : EMBED_FALSE;

    embed_u8 index = igmp_index_of(work, io->group_args.group, io->group_args.netif);
    if (index == IDEMIP_IGMP_NONE)
    {
        if (!want)
        {
            io->status = IDEMIP_OK;
            return;
        }
        index = igmp_free_index(work);
        if (index == IDEMIP_IGMP_NONE)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        IgmpGroupFields *entry = IGMP_GROUP_AT(work, index);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (embed_u8 *)entry, .val = 0, .bytes = EMBED_SIZEOF(IgmpGroupFields));
        entry->group = io->group_args.group;
        entry->netif = io->group_args.netif;
        entry->used = EMBED_TRUE;
    }

    IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    const embed_bool was = igmp_listened(g);
    if (g->mode == mode && igmp_same(g->src, g->src_count, fresh, fresh_n))
    {
        igmp_report_entry(work, index);
        io->status = IDEMIP_OK;
        return;
    }
    if (igmp_version(&ctx->link[g->netif]) != IDEMIP_IGMP_V3)
    {
        igmp_store(g, mode, fresh, fresh_n);
        igmp_listen_old(work, index, was, want);
        return;
    }
    igmp_listen_v3(work, index, mode, fresh, fresh_n);
}

// --- query received --------------------------------------------------------

// Records the sources of an IGMPv3 Query against entry g, by sec 5.2 rules 3 and 5. In INCLUDE mode
// the response is "IS_IN (A*B)", so only the queried sources the list holds are kept. In EXCLUDE mode
// it is "IS_IN (B-A)", and RFC 5790 keeps A empty, so every queried source is kept. A list with no
// room left degrades to the Group-Specific response, whose Current-State Record holds every source the
// record wants. That is the sec 5.2 rule 4 response, and it is never short of one.
static void igmp_record(IgmpGroupFields *g, const embed_u8 *sources, embed_u16 nsrc)
{
    for (embed_u16 k = 0u; k < nsrc; k++)
    {
        // Explicit cast narrows the read to its width.
        const embed_u32 s =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                  .src = sources + ((embed_word)k * IDEMIP_IGMP_ADDR_LEN), .width = MMGR_ENDIAN_32);
        if (g->mode == IDEMIP_IGMP_INCLUDE && !igmp_has(g->src, g->src_count, s))
        {
            continue;
        }
        if (igmp_has(g->qsrc, g->qsrc_count, s))
        {
            continue;
        }
        if (g->qsrc_count == IDEMIP_IGMP_QUERY_SOURCES)
        {
            g->qsrc_on = EMBED_FALSE;
            g->qsrc_count = 0u;
            return;
        }
        g->qsrc[g->qsrc_count] = s;
        g->qsrc_count++;
    }
}

// Whether an interface holds a record that sec 5.2 has to report on.
static embed_bool igmp_any_listened(embed_u8 *work, embed_u8 netif)
{
    for (embed_u8 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        const IgmpGroupFields *g = IGMP_GROUP_AT(work, i);
        if (g->netif == netif && igmp_listened(g))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Whether a source of the Query is in the INCLUDE list of g.
static embed_bool igmp_any_queried(const IgmpGroupFields *g, const embed_u8 *sources, embed_u16 nsrc)
{
    for (embed_u16 k = 0u; k < nsrc; k++)
    {
        // Explicit cast narrows the read to its width.
        if (igmp_has(g->src, g->src_count,
                     (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                           .src = sources + ((embed_word)k * IDEMIP_IGMP_ADDR_LEN),
                                           .width = MMGR_ENDIAN_32)))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 2236 sec 3 in the IGMPv1 and IGMPv2 modes: a General Query "sets delay timers for each group
// (excluding the all-systems group) of which it is a member on the interface from which it received the
// query", a Group-Specific Query one timer "for the group being queried if it is a member on the
// interface", each "set to a different random value ... selected from the range (0, Max Response
// Time]". A running timer "is reset to the random value only if the requested Max Response Time is
// less than the remaining value of the running timer". sec 6 ignores a Query "for memberships in the
// Non-Member state", so a group the table does not hold is left alone rather than refused. The result
// names the first entry the Query armed.
static void igmp_query_old(embed_u8 *work, embed_u32 max_resp_ms)
{
    IgmpIo *io = IGMP_IO(work);
    const IgmpQueryArgs *q = &io->query_args;
    embed_u32 seed = q->rand;
    for (embed_u8 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        IgmpGroupFields *g = IGMP_GROUP_AT(work, i);
        if (!igmp_listened(g) || g->netif != q->netif || (!q->general && g->group != q->group))
        {
            continue;
        }
        if (g->state == IDEMIP_IGMP_DELAYING_MEMBER && max_resp_ms >= igmp_remaining(q->now_ms, g->deadline_ms))
        {
            continue;
        }
        g->state = IDEMIP_IGMP_DELAYING_MEMBER;
        g->deadline_ms = q->now_ms + igmp_draw(seed, max_resp_ms);
        seed = igmp_step(seed);
        if (io->index == IDEMIP_IGMP_NONE)
        {
            igmp_report_entry(work, i);
        }
    }
    io->status = IDEMIP_OK;
}

// RFC 9776 sec 5.2 in IGMPv3 mode. A delay is drawn "in the range (0, [Max Resp Time])", and "only
// the first matching rule is applied":
//
//   1. a General Query response sooner than the delay covers this Query;
//   2. a General Query moves the interface timer to the delay;
//   3. with no response pending for the group, the group timer takes the delay, and a
//      Group-and-Source-Specific Query records its sources;
//   4. a Group-Specific Query, or a pending response with no recorded source, clears the list, and
//      the timer takes "the earliest of the remaining time for the pending report and the selected
//      delay";
//   5. otherwise the list takes the new sources, and the timer the earliest.
//
// The delay applies "provided the system has state to report". A General Query with no record is OK
// with nothing scheduled. A Group-Specific Query for a group with no record is OK with no entry, as in
// the older modes, and one whose sources the INCLUDE list holds none of is OK with nothing scheduled.
static void igmp_query_v3(embed_u8 *work, embed_u32 *mixer, embed_u32 max_resp_ms)
{
    IgmpIo *io = IGMP_IO(work);
    IgmpLink *l = &IGMP_CTX(work)->link[io->query_args.netif];
    const IgmpQueryArgs *q = &io->query_args;
    const embed_u32 at = q->now_ms + igmp_draw_open(mixer, max_resp_ms);
    const embed_bool covered = (l->gq_on && !igmp_passed(l->gq_deadline_ms, at)) ? EMBED_TRUE : EMBED_FALSE;
    io->status = IDEMIP_OK;
    if (q->general)
    {
        if (igmp_any_listened(work, q->netif) && !covered)
        {
            l->gq_on = EMBED_TRUE;
            l->gq_deadline_ms = at;
        }
        return;
    }
    const embed_u8 index = igmp_index_of(work, q->group, q->netif);
    if (index == IDEMIP_IGMP_NONE || !igmp_listened(IGMP_GROUP_AT(work, index)))
    {
        return;
    }
    IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    const embed_bool none =
        (q->nsrc != 0u && g->mode == IDEMIP_IGMP_INCLUDE && !igmp_any_queried(g, q->sources, q->nsrc)) ? EMBED_TRUE
                                                                                                       : EMBED_FALSE;
    if (!none && !covered)
    {
        if (!g->pending)
        {
            g->pending = EMBED_TRUE;
            g->deadline_ms = at;
            g->qsrc_count = 0u;
            g->qsrc_on = (q->nsrc != 0u) ? EMBED_TRUE : EMBED_FALSE;
            igmp_record(g, q->sources, q->nsrc);
        }
        else
        {
            if (!igmp_passed(at, g->deadline_ms))
            {
                g->deadline_ms = at;
            }
            if (q->nsrc == 0u || !g->qsrc_on)
            {
                g->qsrc_on = EMBED_FALSE;
                g->qsrc_count = 0u;
            }
            else
            {
                igmp_record(g, q->sources, q->nsrc);
            }
        }
    }
    igmp_report_entry(work, index);
}

// --- write -----------------------------------------------------------------

// Writes one sec 4.2.5 Group Record at p, with the rows of the list that pass the pick, and returns its
// octets. sec 4.2.11: implementations "MUST set the Aux Data Len field to zero".
//
// RFC 9776 sec 4.2.11: "implementations of IGMPv3 MUST NOT include any auxiliary data (i.e., MUST set the Aux Data Len
// field to zero) in any transmitted Group Record"
static embed_word igmp_rec_put(embed_u8 *p, embed_u8 type, const IgmpGroupFields *g, const embed_u32 *rows, embed_u8 n,
                               embed_u8 pick)
{
    p[IDEMIP_IGMP_OFF_REC_TYPE] = type;
    p[IDEMIP_IGMP_OFF_REC_AUX] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_IGMP_OFF_REC_ADDR, .val = g->group,
               .width = MMGR_ENDIAN_32);
    embed_word at = IDEMIP_IGMP_REC_HDR;
    embed_u16 count = 0u;
    for (embed_u8 k = 0u; k < n; k++)
    {
        if (igmp_picked(g, rows[k], pick))
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + at, .val = rows[k], .width = MMGR_ENDIAN_32);
            at += IDEMIP_IGMP_ADDR_LEN;
            count++;
        }
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_IGMP_OFF_REC_NSRC, .val = count,
               .width = MMGR_ENDIAN_16);
    return at;
}

// The octets of one record with that many sources.
static embed_word igmp_rec_len(embed_u8 sources)
{
    // Explicit cast narrows a length of 1028 octets at most.
    return (embed_word)((embed_word)IDEMIP_IGMP_REC_HDR + ((embed_word)sources * IDEMIP_IGMP_ADDR_LEN));
}

// sec 5.2 item 1 over one entry: "The Current-State Record carries the multicast address and its
// associated filter mode (MODE_IS_INCLUDE or MODE_IS_EXCLUDE) and source list."
static embed_word igmp_current_put(embed_u8 *p, const IgmpGroupFields *g)
{
    if (g->mode == IDEMIP_IGMP_INCLUDE)
    {
        return igmp_rec_put(p, (embed_u8)IDEMIP_IGMP_IS_IN, g, g->src, g->src_count, IGMP_PICK_ALL);
    }
    return igmp_rec_put(p, (embed_u8)IDEMIP_IGMP_IS_EX, g, g->src, 0u, IGMP_PICK_ALL);
}

// sec 5.2 item 1: "one Current-State Record is sent for each multicast address for which the specified
// interface has reception state", and "Multiple Current-State Records are packed into individual Report
// messages, to the extent possible". The records that do not fit wait for the next write. The timer
// fires only when the interface has a record to report, and a mode change cancels the Report owed, so a
// response always holds one.
static void igmp_write_general(embed_u8 *work, embed_word *at, embed_u16 *nrec)
{
    IgmpIo *io = IGMP_IO(work);
    IgmpCtx *ctx = IGMP_CTX(work);
    for (embed_u8 i = ctx->cursor; i < IDEMIP_IGMP_GROUPS; i++)
    {
        const IgmpGroupFields *g = IGMP_GROUP_AT(work, i);
        if (g->netif != ctx->fired_netif || !igmp_listened(g))
        {
            continue;
        }
        const embed_word len = igmp_rec_len((g->mode == IDEMIP_IGMP_INCLUDE) ? g->src_count : 0u);
        if (*at + len > io->write_args.cap)
        {
            ctx->cursor = i;
            io->owe.more = EMBED_TRUE;
            return;
        }
        *at += igmp_current_put(io->write_args.out + *at, g);
        (*nrec)++;
    }
}

// sec 5.2 items 2 and 3 over the entry that fired. With no recorded source it is the Current-State
// Record. With them it is "IS_IN (A*B)" in INCLUDE mode and "IS_IN (B-A)" in EXCLUDE mode, where RFC
// 5790 keeps A empty. RFC 9776: "Finally, after any required Report messages have been generated, the source
// lists associated with any reported groups are cleared."
static embed_word igmp_group_put(embed_u8 *p, IgmpGroupFields *g)
{
    embed_word len;
    if (!g->qsrc_on)
    {
        len = igmp_current_put(p, g);
    }
    else
    {
        const embed_u8 pick = (g->mode == IDEMIP_IGMP_INCLUDE) ? IGMP_PICK_IN : IGMP_PICK_ALL;
        len = igmp_rec_put(p, (embed_u8)IDEMIP_IGMP_IS_IN, g, g->qsrc, g->qsrc_count, pick);
    }
    g->qsrc_on = EMBED_FALSE;
    g->qsrc_count = 0u;
    return len;
}

// The octets igmp_group_put writes.
static embed_word igmp_group_len(const IgmpGroupFields *g)
{
    if (!g->qsrc_on)
    {
        return igmp_rec_len((g->mode == IDEMIP_IGMP_INCLUDE) ? g->src_count : 0u);
    }
    const embed_u8 pick = (g->mode == IDEMIP_IGMP_INCLUDE) ? IGMP_PICK_IN : IGMP_PICK_ALL;
    return igmp_rec_len(igmp_pick_count(g, g->qsrc, g->qsrc_count, pick));
}

// RFC 9776 sec 5.1 over the entry that fired. A Filter-Mode-Change record is "TO_IN" with "All in the current
// interface state that must be forwarded" in INCLUDE mode, and "TO_EX" with "All in the current
// interface state that must be blocked" in EXCLUDE mode, which RFC 5790 keeps empty. Otherwise "an
// ALLOW and a BLOCK record are included", and "If the computed source list for either an ALLOW or a
// BLOCK record is empty, that record is omitted". It returns the records it wrote.
static embed_u16 igmp_change_put(embed_u8 *p, const IgmpGroupFields *g, embed_bool fm, embed_word *len)
{
    if (fm)
    {
        if (g->mode == IDEMIP_IGMP_INCLUDE)
        {
            *len = igmp_rec_put(p, (embed_u8)IDEMIP_IGMP_TO_IN, g, g->src, g->src_count, IGMP_PICK_ALL);
        }
        else
        {
            *len = igmp_rec_put(p, (embed_u8)IDEMIP_IGMP_TO_EX, g, g->src, 0u, IGMP_PICK_ALL);
        }
        return 1u;
    }
    embed_u16 nrec = 0u;
    *len = 0u;
    if (igmp_pick_count(g, g->rtx_src, g->rtx_count, IGMP_PICK_IN) != 0u)
    {
        *len += igmp_rec_put(p, (embed_u8)IDEMIP_IGMP_ALLOW, g, g->rtx_src, g->rtx_count, IGMP_PICK_IN);
        nrec++;
    }
    if (igmp_pick_count(g, g->rtx_src, g->rtx_count, IGMP_PICK_OUT) != 0u)
    {
        *len += igmp_rec_put(p + *len, (embed_u8)IDEMIP_IGMP_BLOCK, g, g->rtx_src, g->rtx_count, IGMP_PICK_OUT);
        nrec++;
    }
    return nrec;
}

// The octets igmp_change_put writes: one record per kind of row, and a row each.
static embed_word igmp_change_len(const IgmpGroupFields *g, embed_bool fm)
{
    if (fm)
    {
        return igmp_rec_len((g->mode == IDEMIP_IGMP_INCLUDE) ? g->src_count : 0u);
    }
    const embed_u8 in = igmp_pick_count(g, g->rtx_src, g->rtx_count, IGMP_PICK_IN);
    const embed_u8 out = igmp_pick_count(g, g->rtx_src, g->rtx_count, IGMP_PICK_OUT);
    // Explicit cast narrows a length of 2056 octets at most.
    return (embed_word)(((in != 0u) ? igmp_rec_len(in) : 0u) + ((out != 0u) ? igmp_rec_len(out) : 0u));
}

// --- the entries -----------------------------------------------------------

// Builds the RFC 9776 sec 4.2 Version 3 Membership Report that the last call owes, from its Type octet:
// "Type = 0x22", both Reserved fields zero, "Number of Group Records (M)", and the sec 4.1.2 Checksum
// over "the whole IGMP message (the entire IP payload)". sec 4.2.12: an implementation "MUST NOT
// include additional octets beyond the last Group Record". dest reports 224.0.0.22.
//
// A call that owes no Report, or a buffer short of what it owes, is ERR, and nothing changes, so a
// retry with more room writes the same Report. After a General Query response that one buffer did not
// hold, more is set and the next write carries on from where this one stopped.
//
// RFC 9776 sec 4: "An implementation of IGMPv3 MUST also support the following three message types, for interoperation
// with previous versions of IGMP"
// RFC 9776 sec 4.2.12: "When sending a Report, an IGMPv3 implementation MUST NOT include additional octets beyond the
// last Group Record."
void idemip_igmp_write(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *io = IGMP_IO(work);
    IgmpCtx *ctx = IGMP_CTX(work);
    io->status = IDEMIP_ERR;
    io->out_len = 0u;
    io->owe.more = EMBED_FALSE;
    io->dest = 0u;
    if (!igmp_ready(work) || ctx->fired == IGMP_FIRED_NONE || io->write_args.out == EMBED_NULL ||
        io->write_args.cap < (embed_word)IDEMIP_IGMP_V3_REPORT_HDR)
    {
        return;
    }
    embed_u8 *out = io->write_args.out;
    embed_word at = IDEMIP_IGMP_V3_REPORT_HDR;
    embed_u16 nrec = 0u;
    if (ctx->fired == IGMP_FIRED_GENERAL)
    {
        igmp_write_general(work, &at, &nrec);
        if (io->owe.more && nrec == 0u)
        {
            io->owe.more = EMBED_FALSE;
            return;
        }
    }
    else
    {
        IgmpGroupFields *g = IGMP_GROUP_AT(work, ctx->fired_index);
        const embed_bool group = (ctx->fired == IGMP_FIRED_GROUP) ? EMBED_TRUE : EMBED_FALSE;
        const embed_word len = group ? igmp_group_len(g) : igmp_change_len(g, ctx->fired_fm);
        if (at + len > io->write_args.cap)
        {
            return;
        }
        if (group)
        {
            at += igmp_group_put(out + at, g);
            nrec = 1u;
        }
        else
        {
            embed_word put = 0u;
            nrec = igmp_change_put(out + at, g, ctx->fired_fm, &put);
            at += put;
        }
    }
    if (!io->owe.more)
    {
        ctx->fired = IGMP_FIRED_NONE;
    }
    io->netif = ctx->fired_netif;
    io->status = IDEMIP_OK;
    out[IDEMIP_IGMP_OFF_TYPE] = (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V3;
    out[IDEMIP_IGMP_OFF_MAX_RESP] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IGMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IGMP_OFF_V3_RESERVED, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IGMP_OFF_V3_NREC, .val = nrec,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IGMP_OFF_CKSUM, .val = idemip_cksum(out, at),
               .width = MMGR_ENDIAN_16);
    io->out_len = at;
    io->dest = IDEMIP_IGMP_V3_ROUTERS;
}

#if IDEMIP_ENABLE_IP_OUTPUT

// The next message that is owed, into the report region: the IGMPv1 or IGMPv2 one that the last call decided, or the
// next part of an IGMPv3 one. False where none is.
static embed_bool igmp_hold(embed_u8 *work)
{
    IgmpIo *const io = IGMP_IO(work);
    IgmpCtx *const ctx = IGMP_CTX(work);
    embed_u8 *const out = work + IDEMIP_IGMP_OFF_REPORT;
    if (io->owe.report || io->owe.leave)
    {
        const IdemIpIgmpType report = io->owe.v1 ? IDEMIP_IGMP_TYPE_REPORT_V1 : IDEMIP_IGMP_TYPE_REPORT_V2;
        out[IDEMIP_IGMP_OFF_TYPE] = (embed_u8)(io->owe.leave ? IDEMIP_IGMP_TYPE_LEAVE : report);
        out[IDEMIP_IGMP_OFF_MAX_RESP] = 0u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IGMP_OFF_CKSUM, .val = 0u,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IGMP_OFF_GROUP, .val = io->group,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_IGMP_OFF_CKSUM,
                   .val = idemip_cksum(out, IDEMIP_IGMP_MSG_LEN), .width = MMGR_ENDIAN_16);
        ctx->held_len = (embed_u16)IDEMIP_IGMP_MSG_LEN;
        ctx->held_dst = io->owe.leave ? IDEMIP_IGMP_ALL_ROUTERS : io->group;
        ctx->held_netif = io->netif;
        io->owe.report = EMBED_FALSE;
        io->owe.leave = EMBED_FALSE;
        return EMBED_TRUE;
    }
    if (ctx->fired == IGMP_FIRED_NONE)
    {
        return EMBED_FALSE;
    }
    io->write_args = (IgmpWriteArgs){.out = out, .cap = IDEMIP_IGMP_REPORT_BYTES};
    idemip_igmp_write(work);
    // Explicit cast narrows the length, which IDEMIP_IGMP_REPORT_BYTES bounds at 552
    ctx->held_len = (embed_u16)io->out_len;
    ctx->held_dst = io->dest;
    ctx->held_netif = io->netif;
    return EMBED_TRUE;
}

// Each message that is owed, behind the header of RFC 9776 sec 4. The send path has no place for one at times, and it
// then waits for the next tick. One that has no path ends, as one that the link loses does: sec 5.1 sends a change
// again, and a router asks again. The results of the call stay, less the messages, which the caller has no part in.
//
// RFC 2113 sec 2.1: "Copied flag: 1 (all fragments must carry the option)", with the value "0 - Router shall examine
// packet".
static void igmp_send(embed_u8 *work, embed_u32 now_ms)
{
    static const embed_u8 alert[IDEMIP_IGMP_RA_LEN] = {(embed_u8)IDEMIP_IGMP_RA_TYPE, (embed_u8)IDEMIP_IGMP_RA_LEN,
                                                       (embed_u8)(IDEMIP_IGMP_RA_VALUE >> 8),
                                                       (embed_u8)IDEMIP_IGMP_RA_VALUE};
    IgmpIo *const io = IGMP_IO(work);
    IgmpCtx *const ctx = IGMP_CTX(work);
    if (ctx->output == EMBED_NULL)
    {
        return;
    }
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
    IgmpIo result;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &result, .src = io, .bytes = EMBED_SIZEOF(result));
    result.owe.report = EMBED_FALSE;
    result.owe.leave = EMBED_FALSE;
    result.owe.v3 = EMBED_FALSE;
    embed_bool held = (embed_bool)(ctx->held_len != 0u);
    while (held || igmp_hold(work))
    {
        send->now_ms = now_ms;
        send->send4_args =
            (OutputSend4Args){.payload = work + IDEMIP_IGMP_OFF_REPORT,
                              .options = alert,
                              .dst = ctx->held_dst,
                              .payload_len = ctx->held_len,
                              .options_len = EMBED_SIZEOF(alert),
                              .proto = IDEMIP_IGMP_IP_PROTO,
                              .tos = IDEMIP_IGMP_TOS,
                              .ttl = IDEMIP_IGMP_TTL,
                              .netif = ctx->held_netif,
                              // RFC 2236 sec 3 has a host take the Report of another host, and not its own.
                              .no_copy = EMBED_TRUE};
        Output.send4(ctx->output);
        if (send->status == IDEMIP_BUSY)
        {
            break;
        }
        ctx->held_len = 0u;
        held = EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io, .src = &result, .bytes = EMBED_SIZEOF(*io));
}

// The timers and each change of a membership wait for a message that waits, so none is lost and they keep their order.
// True where one waits still.
static embed_bool igmp_waits(embed_u8 *work, embed_u32 now_ms)
{
    if (IGMP_CTX(work)->held_len == 0u)
    {
        return EMBED_FALSE;
    }
    igmp_send(work, now_ms);
    return (embed_bool)(IGMP_CTX(work)->held_len != 0u);
}

#else

static void igmp_send(embed_u8 *work, embed_u32 now_ms)
{
    (void)work;
    (void)now_ms;
}

static embed_bool igmp_waits(embed_u8 *work, embed_u32 now_ms)
{
    (void)work;
    (void)now_ms;
    return EMBED_FALSE;
}

#endif // IDEMIP_ENABLE_IP_OUTPUT

// The context and the table, zeroed, then the mark. A zeroed entry is in the RFC 2236 sec 6 Non-Member state,
// which "requires no storage in the host", and a zeroed interface runs no Querier Present timer, so it
// is in the RFC 9776 sec 7.2.1 "IGMPv3 (default)" mode. The operand block is the caller's and is left
// as it stands.
void idemip_igmp_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IGMP_OFF_CTX, .val = 0, .bytes = IGMP_STATE_BYTES);
    IGMP_CTX(work)->ready = IGMP_READY;
    IGMP_IO(work)->status = IDEMIP_OK;
}

void idemip_igmp_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IGMP_IO(work)->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    if (igmp_ready(work))
    {
        IGMP_CTX(work)->output = IGMP_IO(work)->bind_args.output;
        IGMP_CTX(work)->held_len = 0u;
        IGMP_CTX(work)->fired = IGMP_FIRED_NONE;
        IGMP_IO(work)->status = IDEMIP_OK;
    }
#endif
}

// The common refusals of a membership call: an uncleared borrow, an address that is not a group a
// record can hold, and an interface this build does not carry. No later call changes any of them.
static embed_bool igmp_group_args_ok(embed_u8 *work)
{
    const IgmpGroupArgs *a = &IGMP_IO(work)->group_args;
    return (embed_bool)(igmp_ready(work) && igmp_group_ok(a->group) && a->netif < IDEMIP_NETIF_COUNT);
}

// The (*,G) join: RFC 5790 sec 3.1's EXCLUDE with a null source list, "as used by
// IGMPv2/IGMPv1/MLDv1". RFC 1112 sec 7.2: "Each membership should have an associated reference count or
// similar mechanism to handle multiple requests to join and leave the same group", so a repeat join
// takes a reference and sends nothing. A count at its ceiling is BUSY: a leave frees one.
//
// RFC 1112 sec 7.1: "an upper-layer protocol must ask the IP module to join that group."
// RFC 1112 sec 7.1: "Thus, the IP service interface must be extended to provide two new operations:"
void idemip_igmp_join(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *io = IGMP_IO(work);
    io->status = IDEMIP_ERR;
    igmp_result_clear(io);
    if (!igmp_group_args_ok(work))
    {
        return;
    }
    if (igmp_waits(work, io->group_args.now_ms))
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    const embed_u8 held = igmp_index_of(work, io->group_args.group, io->group_args.netif);
    if (held != IDEMIP_IGMP_NONE && IGMP_GROUP_AT(work, held)->refs == IGMP_REFS_MAX)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    igmp_listen_to(work, IDEMIP_IGMP_EXCLUDE, EMBED_NULL, 0u);
    if (io->status == IDEMIP_OK)
    {
        IGMP_GROUP_AT(work, io->index)->refs++;
    }
    igmp_send(work, io->group_args.now_ms);
}

// The leave. RFC 1112 sec 7.1: "LeaveHostGroup may succeed, but the membership persist, if more than
// one upper-layer protocol has requested membership in the same group", so a leave that drops one of
// several references keeps the record. The last one deletes the record, and RFC 9776 sec
// 5.1 treats the "non-existent" state as INCLUDE with an empty list. RFC 2236 sec 6 puts "leave group"
// only in Delaying Member and Idle Member, so a group with no record is ERR.
//
// RFC 1112 sec 7.1: "Thus, the IP service interface must be extended to provide two new operations:"
void idemip_igmp_leave(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *io = IGMP_IO(work);
    io->status = IDEMIP_ERR;
    igmp_result_clear(io);
    if (!igmp_group_args_ok(work))
    {
        return;
    }
    const embed_u8 index = igmp_index_of(work, io->group_args.group, io->group_args.netif);
    if (index == IDEMIP_IGMP_NONE || !igmp_listened(IGMP_GROUP_AT(work, index)))
    {
        return;
    }
    if (igmp_waits(work, io->group_args.now_ms))
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    if (g->refs > 1u)
    {
        g->refs--;
        igmp_report_entry(work, index);
        io->status = IDEMIP_OK;
        return;
    }
    g->refs = 0u;
    igmp_listen_to(work, IDEMIP_IGMP_INCLUDE, EMBED_NULL, 0u);
    igmp_send(work, io->group_args.now_ms);
}

// The record @ref IgmpGroupArgs::mode and @ref IgmpGroupArgs::sources name, by igmp_listen_to. A listen
// sets the record whole, so the reference count of earlier join calls no longer holds it.
void idemip_igmp_listen(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *io = IGMP_IO(work);
    io->status = IDEMIP_ERR;
    igmp_result_clear(io);
    if (!igmp_group_args_ok(work))
    {
        return;
    }
    if (igmp_waits(work, io->group_args.now_ms))
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    igmp_listen_to(work, io->group_args.mode, io->group_args.sources, io->group_args.nsrc);
    if (io->status == IDEMIP_OK && io->index != IDEMIP_IGMP_NONE)
    {
        IGMP_GROUP_AT(work, io->index)->refs = 0u;
    }
    igmp_send(work, io->group_args.now_ms);
}

// RFC 9776 sec 3.2 holds one record per multicast address per interface. A group with no record, or
// whose record is the INCLUDE with no source that a leave left, is not a membership, so it is ERR. A
// source the INCLUDE list does not hold is not one the interface takes, so it is ERR too.
//
// RFC 1112 sec 7.2: "the IP module must be extended to maintain a list of host group memberships associated with each
// network interface."
void idemip_igmp_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *io = IGMP_IO(work);
    io->status = IDEMIP_ERR;
    igmp_result_clear(io);
    if (!igmp_group_args_ok(work))
    {
        return;
    }
    const embed_u8 index = igmp_index_of(work, io->group_args.group, io->group_args.netif);
    if (index == IDEMIP_IGMP_NONE)
    {
        return;
    }
    const IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    if (!igmp_listened(g))
    {
        return;
    }
    if (io->group_args.source != 0u && g->mode == IDEMIP_IGMP_INCLUDE &&
        !igmp_has(g->src, g->src_count, io->group_args.source))
    {
        return;
    }
    igmp_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// The factor that RFC 9776 sec 8.12 puts on the Max Response Time of an older Query.
#define IGMP_OLDER_RESPONSES 10u

// RFC 9776 sec 7.2.1 starts the IGMPv1 Querier Present timer at an IGMPv1 Query, and the IGMPv2 one at
// an IGMPv2 General Query. "The Host Compatibility Mode variable value MUST NOT be changed by an older
// version Group Specific Query." A zero Max Resp Code with a group is one, so it starts no timer.
//
// RFC 9776 sec 8.12, which rests on erratum 4375 of RFC 3376: the timer "SHOULD be [Robustness
// Variable] times [Query Interval] plus (10 times the Max Response Time in the last received Query
// Message)". "It is RECOMMENDED to use the default values for calculating the interval value as hosts do
// not know the values configured on the querying routers." The values of an IGMPv3 Query do not count.
//
// The caller logs an older Query that ssm_older reports. With compat_off no older Query starts a timer, so
// the IGMPv3 rules answer it.
//
// A Query that changes the mode cancels first, and the mode then picks the rules: "using only the IGMPv2
// protocol" in IGMPv2 mode, and the IGMPv1 one in IGMPv1 mode. An IGMPv3 Query gives the interface its
// QRV when nonzero.
//
// A Query that claims to be both IGMPv1 and IGMPv3 is ERR. So is a Max Resp Time wider than the field
// of its version can carry, or a QRV wider than its three bits, since no arriving Query produces one.
// A Query the host holds no membership for is OK, since RFC 2236 sec 6 ignores it and does not refuse
// it.
//
// RFC 9776 sec 7.2.1 has the Max Resp Code of an IGMPv1 Query at 0: "This MUST be interpreted as a value of 100 (10
// seconds)."
// RFC 9776 sec 5.2: "any such implementation MUST avoid the "ack-implosion" problem, i.e., MUST NOT send a Report
// immediately on reception of a General Query."
// RFC 9776 sec 7.2.1: "IGMPv3 hosts MUST keep state per local interface regarding the compatibility mode of each
// attached network."
// RFC 9776 sec 7.2.1: "SHOULD log an error."
// RFC 9776 sec 7.2.1: "It is RECOMMENDED that implementations provide a configuration option to disable use of the Host
// Compatibility Mode to allow networks to operate only in SSM mode."
// RFC 9776 sec 7.2.1: "This configuration option SHOULD be disabled by default."
// RFC 9776 sec 7.2.1: "An SSM-aware host that receives an IGMPv1 Query, an IGMPv2 General Query, or an IGMPv2 Group
// Specific Query for a multicast address in the SSM address range SHOULD log an error."
// RFC 4604 sec 2.2.3: "A host SHOULD log an error if it receives an IGMPv1, IGMPv2, or MLDv1 query for an SSM address"
// RFC 4604 sec 2.2.5: "A host SHOULD log an error in this case"
void idemip_igmp_query_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *io = IGMP_IO(work);
    IgmpCtx *ctx = IGMP_CTX(work);
    const IgmpQueryArgs *q = &io->query_args;
    io->status = IDEMIP_ERR;
    igmp_result_clear(io);
    if (!igmp_ready(work) || q->netif >= IDEMIP_NETIF_COUNT || (!q->general && !igmp_group_ok(q->group)) ||
        (q->v1 && q->v3) || q->qrv > IDEMIP_IGMP_QRV_MASK)
    {
        return;
    }
    const embed_u32 ceiling = q->v3 ? IGMP_V3_MAX_RESP_MS_MAX : IGMP_MAX_RESP_MS_MAX;
    if (q->max_resp_ms > ceiling || (q->v3 && q->nsrc != 0u && q->sources == EMBED_NULL))
    {
        return;
    }
    IgmpLink *l = &ctx->link[q->netif];
    if (q->v3 && q->qrv != 0u)
    {
        l->robustness = q->qrv;
    }
    const IdemIpIgmpVersion before = igmp_version(l);
    const embed_bool v1 = (embed_bool)(q->v1 || (!q->v3 && q->max_resp_ms == 0u));
    const embed_u32 max_resp_ms = v1 ? IGMP_V1_MAX_RESP_MS : q->max_resp_ms;
    const embed_u32 older = q->now_ms + ((embed_u32)IDEMIP_IGMP_ROBUSTNESS * (embed_u32)IDEMIP_IGMP_QUERY_INTERVAL_MS) +
                            (IGMP_OLDER_RESPONSES * max_resp_ms);
#if IDEMIP_ENABLE_SSM
    const embed_bool compat = (embed_bool)!io->compat_off;
    io->ssm_older = (embed_bool)(!q->v3 && (q->general || igmp_ssm(q->group)));
#else
    const embed_bool compat = EMBED_TRUE;
#endif
    if (v1 && q->general && compat)
    {
        l->v1_on = EMBED_TRUE;
        l->v1_deadline_ms = older;
    }
    else if (!q->v3 && q->general && compat)
    {
        l->v2_on = EMBED_TRUE;
        l->v2_deadline_ms = older;
    }
    const IdemIpIgmpVersion after = igmp_version(l);
    if (after != before)
    {
        igmp_cancel(work, q->netif);
    }
    if (after != IDEMIP_IGMP_V3)
    {
        igmp_query_old(work, max_resp_ms);
    }
    else
    {
        embed_u32 mixer = q->rand;
        igmp_query_v3(work, &mixer, max_resp_ms);
    }
    io->view.version = after;
}

// RFC 2236 sec 3: on another host's Report "while it has a timer running, it stops its timer for the
// specified group and does not send a Report, in order to suppress duplicate Reports". sec 6's report
// received arc runs "stop timer, clear flag" into Idle Member and "is ignored for memberships in the
// Non-Member or Idle Member state", so both of those are a completed call that changed nothing. RFC 2236
// sec 5 requires the suppression for "either a Version 1 Membership Report or a Version 2 Membership
// Report", so no version is read here. RFC 9776 sec 7.2.2: a host "MAY allow its IGMPv3 Membership
// Record to be suppressed by either an IGMPv1 Membership Report or an IGMPv2 Membership Report".
// This one does not, since the Report carries no source.
//
// RFC 9776 sec 7.2.2: "SSM-aware hosts MUST NOT allow its IGMPv3 Membership Record to be suppressed."
// RFC 4604 sec 2.2.1: "An SSM-aware host, however, MUST NOT allow its report to be suppressed in this situation"
void idemip_igmp_report_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *io = IGMP_IO(work);
    const IgmpCtx *ctx = IGMP_CTX(work);
    io->status = IDEMIP_ERR;
    igmp_result_clear(io);
    if (!igmp_ready(work) || io->report_args.netif >= IDEMIP_NETIF_COUNT || !igmp_group_ok(io->report_args.group))
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_u8 index = igmp_index_of(work, io->report_args.group, io->report_args.netif);
    if (index == IDEMIP_IGMP_NONE || !igmp_listened(IGMP_GROUP_AT(work, index)))
    {
        return;
    }
    IgmpGroupFields *g = IGMP_GROUP_AT(work, index);
    if (igmp_version(&ctx->link[g->netif]) != IDEMIP_IGMP_V3 && g->state == IDEMIP_IGMP_DELAYING_MEMBER)
    {
        g->state = IDEMIP_IGMP_IDLE_MEMBER;
        g->deadline_ms = 0u;
        g->last_reporter = EMBED_FALSE;
    }
    igmp_report_entry(work, index);
}

// The timers a sweep fires, in the order it fires them.
#define IGMP_DUE_NONE 0u   // nothing is due
#define IGMP_DUE_OLDER 1u  // a Querier Present timer
#define IGMP_DUE_GQ 2u     // an interface timer
#define IGMP_DUE_OLD 3u    // an RFC 2236 report delay timer
#define IGMP_DUE_GROUP 4u  // a group timer
#define IGMP_DUE_CHANGE 5u // a State-Change Report retransmission

// Fires the first due timer, and counts every timer due at this clock into expired. IgmpIo names one
// group and carries one send flag, so the caller sweeps again while expired is not zero.
//
// RFC 9776 sec 7.2.1: "When the IGMPv1 Querier Present timer expires, a host switches to Host
// Compatibility mode of IGMPv2 if it has a running IGMPv2 Querier Present timer", and to IGMPv3
// otherwise. "When the IGMPv2 Querier Present timer expires, a host switches to Host Compatibility
// mode of IGMPv3." A timer that expires under a running IGMPv1 one changes no mode. A switch cancels
// "all its pending response and retransmission timers", and sends nothing.
//
// RFC 2236 sec 3 in the older modes: "When a group's timer expires, the host multicasts a Version 2
// Membership Report to the group", and sec 6's timer expired arc runs "send report, set flag" into Idle
// Member. In IGMPv1 mode the Report is a Version 1 one.
//
// RFC 9776 sec 5.2 in IGMPv3 mode. The interface timer owes item 1, the General Query response. A group
// timer owes items 2 and 3, unless the record holds none of the recorded sources: "If the resulting
// Current-State Record has an empty set of source addresses, then no response is sent." A
// retransmission timer owes the next sec 5.1 State-Change Report. Each of the three sets send_v3.
//
// Nothing here blocks, so a sweep with no timer due is OK with expired zero, not BUSY.
static void igmp_fire(embed_u8 *work)
{
    IgmpIo *io = IGMP_IO(work);
    IgmpCtx *ctx = IGMP_CTX(work);
    const embed_u32 now = io->tick_args.now_ms;

    embed_u8 kind = IGMP_DUE_NONE;
    embed_u8 which = 0u;
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_NETIF_COUNT; n++)
    {
        const IgmpLink *l = &ctx->link[n];
        const embed_bool older =
            ((l->v1_on && igmp_passed(now, l->v1_deadline_ms)) || (l->v2_on && igmp_passed(now, l->v2_deadline_ms)))
                ? EMBED_TRUE
                : EMBED_FALSE;
        const embed_bool gq = (l->gq_on && igmp_passed(now, l->gq_deadline_ms)) ? EMBED_TRUE : EMBED_FALSE;
        if (older || gq)
        {
            io->expired++;
            if (kind == IGMP_DUE_NONE)
            {
                kind = older ? IGMP_DUE_OLDER : IGMP_DUE_GQ;
                which = n;
            }
        }
    }
    for (embed_u8 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        const IgmpGroupFields *g = IGMP_GROUP_AT(work, i);
        if (!g->used)
        {
            continue;
        }
        embed_u8 due = IGMP_DUE_NONE;
        if (igmp_version(&ctx->link[g->netif]) != IDEMIP_IGMP_V3)
        {
            due = (g->state == IDEMIP_IGMP_DELAYING_MEMBER && igmp_passed(now, g->deadline_ms)) ? IGMP_DUE_OLD
                                                                                                : IGMP_DUE_NONE;
        }
        else if (g->pending && igmp_passed(now, g->deadline_ms))
        {
            due = IGMP_DUE_GROUP;
        }
        else if (g->rtx_on && igmp_passed(now, g->rtx_deadline_ms))
        {
            due = IGMP_DUE_CHANGE;
        }
        if (due != IGMP_DUE_NONE)
        {
            io->expired++;
            if (kind == IGMP_DUE_NONE)
            {
                kind = due;
                which = i;
            }
        }
    }

    io->status = IDEMIP_OK;
    if (kind == IGMP_DUE_OLDER)
    {
        IgmpLink *l = &ctx->link[which];
        const IdemIpIgmpVersion before = igmp_version(l);
        if (l->v1_on && igmp_passed(now, l->v1_deadline_ms))
        {
            l->v1_on = EMBED_FALSE;
        }
        if (l->v2_on && igmp_passed(now, l->v2_deadline_ms))
        {
            l->v2_on = EMBED_FALSE;
        }
        if (igmp_version(l) != before)
        {
            igmp_cancel(work, which);
        }
        io->netif = which;
        io->view.version = igmp_version(l);
        return;
    }
    if (kind == IGMP_DUE_GQ)
    {
        ctx->link[which].gq_on = EMBED_FALSE;
        io->netif = which;
        if (igmp_any_listened(work, which))
        {
            ctx->fired = IGMP_FIRED_GENERAL;
            ctx->fired_netif = which;
            ctx->cursor = 0u;
            io->owe.v3 = EMBED_TRUE;
        }
        return;
    }
    if (kind == IGMP_DUE_NONE)
    {
        return;
    }
    IgmpGroupFields *g = IGMP_GROUP_AT(work, which);
    if (kind == IGMP_DUE_OLD)
    {
        g->state = IDEMIP_IGMP_IDLE_MEMBER;
        g->last_reporter = EMBED_TRUE;
        g->deadline_ms = 0u;
        io->owe.report = EMBED_TRUE;
        io->owe.v1 = (igmp_version(&ctx->link[g->netif]) == IDEMIP_IGMP_V1) ? EMBED_TRUE : EMBED_FALSE;
    }
    else if (kind == IGMP_DUE_GROUP)
    {
        g->pending = EMBED_FALSE;
        const embed_bool empty = (g->qsrc_on && g->mode == IDEMIP_IGMP_INCLUDE &&
                                  igmp_pick_count(g, g->qsrc, g->qsrc_count, IGMP_PICK_IN) == 0u)
                                     ? EMBED_TRUE
                                     : EMBED_FALSE;
        if (!empty)
        {
            ctx->fired = IGMP_FIRED_GROUP;
            ctx->fired_index = which;
            ctx->fired_netif = g->netif;
            io->owe.v3 = EMBED_TRUE;
        }
    }
    else
    {
        embed_u32 mixer = io->tick_args.rand;
        igmp_change_fire(work, which, now, &mixer);
        igmp_release(g);
    }
    igmp_report_entry(work, which);
}

void idemip_igmp_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *const io = IGMP_IO(work);
    io->status = IDEMIP_ERR;
    igmp_result_clear(io);
    if (!igmp_ready(work))
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (!igmp_waits(work, io->tick_args.now_ms))
    {
        igmp_fire(work);
        igmp_send(work, io->tick_args.now_ms);
    }
}

void idemip_igmp_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IgmpIo *const io = IGMP_IO(work);
    const IgmpCtx *const ctx = IGMP_CTX(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!igmp_ready(work))
    {
        return;
    }
    const embed_u32 now = io->tick_args.now_ms;
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        const IgmpLink *const link = &ctx->link[i];
        until = link->v1_on ? ms.sooner(until, now, link->v1_deadline_ms) : until;
        until = link->v2_on ? ms.sooner(until, now, link->v2_deadline_ms) : until;
        until = link->gq_on ? ms.sooner(until, now, link->gq_deadline_ms) : until;
    }
    for (embed_u8 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        const IgmpGroupFields *const group = IGMP_GROUP_AT(work, i);
        if (!group->used)
        {
            continue;
        }
        const embed_bool newest = (embed_bool)(igmp_version(&ctx->link[group->netif]) == IDEMIP_IGMP_V3);
        const embed_bool answer = newest ? group->pending : (embed_bool)(group->state == IDEMIP_IGMP_DELAYING_MEMBER);
        until = answer ? ms.sooner(until, now, group->deadline_ms) : until;
        until = (newest && group->rtx_on) ? ms.sooner(until, now, group->rtx_deadline_ms) : until;
    }
#if IDEMIP_ENABLE_IP_OUTPUT
    until = (ctx->held_len != 0u) ? 0u : until; // a message waits for a place
#endif
    io->until_ms = until;
    io->status = IDEMIP_OK;
}

// --- the IGMPv3 Query fields -----------------------------------------------

// RFC 9776 sec 4.1.1: "If Max Resp Code < 128, Max Response Time = Max Resp Code". At or above it the code
// is "|1| exp | mant |", and "Max Response Time = (mant | 0x10) << (exp + 3)", in units of 1/10 second.
embed_u32 idemip_igmp_msg_max_resp_ms(const embed_u8 *m)
{
    const embed_u32 code = m[IDEMIP_IGMP_OFF_MAX_RESP];
    if (code < IDEMIP_IGMP_CODE_EXP)
    {
        return code * IDEMIP_IGMP_MAX_RESP_UNIT_MS;
    }
    const embed_u32 exp = (code >> 4) & 0x07u;
    const embed_u32 mant = code & 0x0Fu;
    return ((mant | 0x10u) << (exp + 3u)) * IDEMIP_IGMP_MAX_RESP_UNIT_MS;
}

// RFC 9776 sec 4.1.6: "If non-zero, the QRV field contains the [Robustness Variable] value used by the
// querier".
embed_u8 idemip_igmp_msg_qrv(const embed_u8 *m)
{
    // Explicit cast narrows the masked octet, which holds three bits.
    return (embed_u8)(m[IDEMIP_IGMP_OFF_QRV] & IDEMIP_IGMP_QRV_MASK);
}

// RFC 9776 sec 4.1.7: "If QQIC < 128, QQI = QQIC". At or above it the code is "|1| exp | mant |", and
// "QQI = (mant | 0x10) << (exp + 3)", in seconds.
embed_u32 idemip_igmp_msg_qqi_s(const embed_u8 *m)
{
    const embed_u32 code = m[IDEMIP_IGMP_OFF_QQIC];
    if (code < IDEMIP_IGMP_CODE_EXP)
    {
        return code;
    }
    const embed_u32 exp = (code >> 4) & 0x07u;
    const embed_u32 mant = code & 0x0Fu;
    return (mant | 0x10u) << (exp + 3u);
}

// RFC 9776 sec 4.1.8: "The Number of Sources (N) field specifies how many source addresses are present
// in the Query."
embed_u16 idemip_igmp_msg_nsrc(const embed_u8 *m)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = m + IDEMIP_IGMP_OFF_NSRC,
                                 .width = MMGR_ENDIAN_16);
}

// RFC 9776 sec 4.1.9: the first Source Address, with the others behind it.
const embed_u8 *idemip_igmp_msg_sources(const embed_u8 *m)
{
    return m + IDEMIP_IGMP_OFF_SOURCES;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
