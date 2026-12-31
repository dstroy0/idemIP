// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mld6.c
 * @brief The RFC 9777 and RFC 2710 group membership table, in the caller's borrow.
 *
 * One entry per group an interface listens to. It holds the group address, the interface, the RFC
 * 2710 sec 5 state and flag, the RFC 9777 sec 4.2 filter mode and source list, the sources a sec 6.2
 * Query recorded, the sec 6.1 Retransmission List, and the deadlines in milliseconds. The context
 * holds one row per interface: the sec 8.2.1 Host Compatibility Mode and its timer, the sec 6.2
 * Interface Timer, and the Robustness Variable and Query Interval the last Query gave.
 *
 * Every entry is a function of the one pointer it is handed: the operand block, the context and the
 * table are all regions of that borrow, at compile-time offsets, and no entry reads or writes a byte
 * outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/core/output.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6_defines.h"
#include "src/mld/mld6.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

// The sec 6.1 Retransmission List holds the sources a change adds and the sources it removes, and one
// INCLUDE list bounds each of the two.
#define MLD6_RTX_SOURCES (IDEMIP_MLD6_SOURCES * 2u)

// One source address. A row is a struct so that a pointer to rows converts to a pointer to const
// rows, which a pointer to arrays does not do before C2X.
typedef struct
{
    embed_u8 a[IDEMIP_IP6_ADDR_LEN];
} Mld6Row;

// One group on one interface.
//
// deadline_ms is the RFC 2710 sec 4 report delay timer in MLDv1 mode, and the RFC 9777 sec 6.2
// Multicast Address Timer in MLDv2 mode. rtx_deadline_ms is the sec 6.1 Retransmission Timer. qsrc
// holds the sources sec 6.2 records for a Multicast Address and Source Specific Query, and qsrc_on
// says the response that pending names is one of those. rtx_src and rtx_cnt are the sec 6.1
// Retransmission List and its Source Retransmission Counters, and fm_rtx is the Filter Mode
// Retransmission Counter.
typedef struct
{
    embed_u8 group[IDEMIP_IP6_ADDR_LEN];
    Mld6Row src[IDEMIP_MLD6_SOURCES];
    Mld6Row qsrc[IDEMIP_MLD6_SOURCES];
    Mld6Row rtx_src[MLD6_RTX_SOURCES];
    embed_u8 rtx_cnt[MLD6_RTX_SOURCES];
    embed_u32 deadline_ms;
    embed_u32 rtx_deadline_ms;
    IdemIpMld6State state;
    embed_u8 netif;
    embed_bool last_reporter;
    embed_bool used;
    IdemIpMld6Mode mode;
    embed_u8 src_count;
    embed_u8 qsrc_count;
    embed_u8 rtx_count;
    embed_u8 fm_rtx;
    embed_bool pending;
    embed_bool qsrc_on;
    embed_bool rtx_on;
} Mld6GroupFields;

// Entry i sits at (i << SHIFT), so each entry is exactly that wide.
typedef union {
    Mld6GroupFields f;
    embed_u8 raw[1u << IDEMIP_MLD6_ENTRY_SHIFT];
} Mld6Group;

// One interface. robustness and qi_ms are the QRV and the Query Interval the last MLDv2 Query gave,
// zero for none. v1 is the sec 8.2.1 Host Compatibility Mode, and older_deadline_ms is its Older
// Version Querier Present timer. gq_on and gq_deadline_ms are the sec 6.2 Interface Timer. nameless is a message that
// went from the unspecified address, which no router takes (sec 5.2.14).
typedef struct
{
    embed_u32 gq_deadline_ms;
    embed_u32 older_deadline_ms;
    embed_u32 qi_ms;
    embed_u8 robustness;
    embed_bool v1;
    embed_bool gq_on;
    embed_bool nameless;
} Mld6Link;

// The running context. ready is the mark clear leaves, so a borrow no one cleared is refused. fired
// names the MLDv2 Report the last call owes, and write reads it: the interface, the entry, whether a
// State Change Report carries a Filter Mode Change Record, and the next entry of a General Query
// response that the last write did not hold.
typedef struct
{
    Mld6Link link[IDEMIP_NETIF_COUNT];
    embed_u8 fired;
    embed_u8 fired_netif;
    embed_u8 fired_index;
    embed_u8 cursor;
    embed_bool fired_fm;
    embed_u32 ready;
    embed_u8 pad[2];
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *output;                       // the send path, or null
    embed_u8 held_dst[IDEMIP_IP6_ADDR_LEN]; // where the message in the report region goes
    embed_u16 held_len;                     // its octets, or 0 where none waits
    embed_u8 held_netif;                    // the interface that it goes out on
#endif
} Mld6Ctx;

// The MLDv2 Report that fired names.
#define MLD6_FIRED_NONE 0u    // no Report is owed
#define MLD6_FIRED_GENERAL 1u // sec 6.3 item 1, a response to a General Query
#define MLD6_FIRED_GROUP 2u   // sec 6.3 items 2 and 3, a response to a Multicast Address Query
#define MLD6_FIRED_CHANGE 3u  // sec 6.1 and sec 6.3 item 4, a State Change Report

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_MLD6_OFF_CTX, EMBED_SIZEOF(Mld6Ctx), IDEMIP_MLD6_OFF_END, "mld6's context");

// An index is (i << SHIFT), so each entry is exactly its width.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Mld6Group) == (1u << IDEMIP_MLD6_ENTRY_SHIFT),
                    "a group entry must be 1 << IDEMIP_MLD6_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Mld6GroupFields) <= EMBED_SIZEOF(Mld6Group),
                    "the RFC 9777 group fields outgrew one entry - raise IDEMIP_MLD6_ENTRY_SHIFT");
// The caller's borrow, split: the operand block, the context, then the table. mld6.h publishes the
// offsets; these two asserts prove the span covers them before anything runs. The first keeps the
// context inside the region ahead of the group table, the second the whole map inside the borrow.
EMBED_STATIC_ASSERT(
    IDEMIP_MLD6_OFF_CTX + EMBED_SIZEOF(Mld6Ctx) <= IDEMIP_MLD6_OFF_GROUPS,
    "IDEMIP_MLD6_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_MLD6_OFF_END <= IDEMIP_MLD6_BORROW,
                    "IDEMIP_MLD6_BORROW is short of the map - raise IDEMIP_MLD6_CTX_BYTES in idemip_config.h");

// Every table index counts the entries the borrow holds, so IDEMIP_MLD6_NONE names none of them.
EMBED_STATIC_ASSERT(IDEMIP_MLD6_GROUPS < IDEMIP_MLD6_NONE, "the table is wider than the index a result member carries");

// The largest Report write builds for one entry, a State Change Report with both of its Source List
// Change Records, fits the RFC 8200 sec 5 minimum MTU less the IPv6 header and the eight octets of
// Hop-by-Hop Options that carry the Router Alert.
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_MLD2_REPORT_HDR + (2u * IDEMIP_ICMP6_MLD2_REC_HDR) +
                            (MLD6_RTX_SOURCES * IDEMIP_IP6_ADDR_LEN) <=
                        IDEMIP_IPV6_MIN_MTU - IDEMIP_IPV6_HDR_LEN - 8u,
                    "one MLDv2 Report of one entry must fit the minimum IPv6 MTU");

// The regions, at their offsets in the caller's borrow.
#define MLD6_IO(w) IDEMIP_MLD6_IO(w)
#define MLD6_CTX(w) ((Mld6Ctx *)(void *)((w) + IDEMIP_MLD6_OFF_CTX))

// The mark that clear leaves. A borrow of other octets does not have it.
#define MLD6_READY 0x4D4C4436u
#define MLD6_GROUP_AT(w, i)                                                                                            \
    (&((Mld6Group *)(void *)((w) + IDEMIP_MLD6_OFF_GROUPS + ((embed_word)(i) << IDEMIP_MLD6_ENTRY_SHIFT)))->f)

// Octets the context and the table span, which is what clear zeroes.
#define MLD6_STATE_BYTES (IDEMIP_MLD6_OFF_END - IDEMIP_MLD6_OFF_CTX)

// RFC 4291 sec 2.7: an address whose first octet is 11111111 is multicast, and the low nibble of the
// second octet is the 4-bit scop field. Scope 1 is Interface-Local, which RFC 2710 calls node-local.
#define MLD6_MULTICAST_PREFIX 0xFFu
#define MLD6_SCOPE_MASK 0x0Fu
#define MLD6_SCOPE_INTERFACE_LOCAL 1u

// Redraws a masked value that landed above the bound before it falls back to a narrower mask.
#define MLD6_DRAW_TRIES 8u

// The constant a zero word enters the mixer as, 2^32 divided by the golden ratio.
#define MLD6_MIX_SEED 0x9E3779B9u

// Milliseconds in the second that RFC 9777 sec 5.1.9 states the Querier's Query Interval in.
#define MLD6_MS_PER_S 1000u

// RFC 9777 sec 5.2.15 sends a Report to "ff02::16, to which all MLDv2-capable multicast routers listen".
static const embed_u8 s_mld6_v2_routers[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                                0u,    0u,    0u, 0u, 0u, 0u, 0u, 0x16u};

// Which rows of a source list a record takes, against the group's INCLUDE list.
#define MLD6_PICK_ALL 0u // every row
#define MLD6_PICK_IN 1u  // the rows the INCLUDE list holds, the sources "that must be forwarded"
#define MLD6_PICK_OUT 2u // the rows it does not hold, the sources "that must be blocked"

// --- addresses -------------------------------------------------------------

// RFC 9777 sec 6: "No MLD messages are ever sent regarding neither the link-scope all-nodes multicast
// address, nor any multicast address of scope 0 (reserved) or 1 (node-local)." RFC 2710 sec 5 says
// the same. Everything else is reported. The scope test runs first, so the RFC 4291 sec 2.7.1 form
// ip6_addr.h names reaches this only at link scope.
//
// RFC 9777 sec 6: "Multicast listeners MUST send MLD messages for all multicast addresses except for the link-scope
// all-nodes multicast address and any multicast addresses of scope less than 2."
static embed_bool mld6_reportable(const embed_u8 *addr)
{
    if ((addr[1] & MLD6_SCOPE_MASK) <= MLD6_SCOPE_INTERFACE_LOCAL)
    {
        return EMBED_FALSE;
    }
    return idemip_ip6_addr_is_all_nodes(addr) ? EMBED_FALSE : EMBED_TRUE;
}

// RFC 4291 sec 2.7 marks a multicast address by 11111111 in octet 0.
static embed_bool mld6_is_multicast(const embed_u8 *addr)
{
    return (addr[0] == MLD6_MULTICAST_PREFIX) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 4607 sec 1: "the address prefix FF3x::/32 is reserved for source-specific multicast use, where 'x' is
// any valid scope identifier". The knobs set the range.
// RFC 4604 sec 2: "The GMP module on a host or router SHOULD have a configuration option to set the SSM address
// range(s)." RFC 4604 sec 2: "If this configuration option exists, it MUST default to the IANA-allocated SSM range."
// RFC 4604 sec 2: "The mechanism for setting this configuration option MUST at least allow for manual configuration."
static embed_bool mld6_ssm(const embed_u8 *addr)
{
#if IDEMIP_ENABLE_SSM
    return (embed_bool)(((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = addr, .width = MMGR_ENDIAN_32) &
                         IDEMIP_MLD6_SSM_MASK) == IDEMIP_MLD6_SSM_GROUP);
#else
    (void)addr;
    return EMBED_FALSE;
#endif
}

// --- source lists ----------------------------------------------------------

// The row of a list that holds addr, or n when no row does.
static embed_u8 mld6_row_of(const Mld6Row *rows, embed_u8 n, const embed_u8 *addr)
{
    for (embed_u8 i = 0u; i < n; i++)
    {
        if (idemip_bytes_eq(rows[i].a, addr, IDEMIP_IP6_ADDR_LEN))
        {
            return i;
        }
    }
    return n;
}

static embed_bool mld6_has(const Mld6Row *rows, embed_u8 n, const embed_u8 *addr)
{
    return (mld6_row_of(rows, n, addr) < n) ? EMBED_TRUE : EMBED_FALSE;
}

static void mld6_copy(embed_u8 *dst, const embed_u8 *src)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dst, .at = src, .size = IDEMIP_IP6_ADDR_LEN);
}

// Whether a row passes the pick against the group's INCLUDE list.
static embed_bool mld6_picked(const Mld6GroupFields *g, const embed_u8 *addr, embed_u8 pick)
{
    if (pick == MLD6_PICK_ALL)
    {
        return EMBED_TRUE;
    }
    const embed_bool in = mld6_has(g->src, g->src_count, addr);
    return (pick == MLD6_PICK_IN) ? in : (embed_bool)!in;
}

// The rows of a list that pass the pick.
static embed_u8 mld6_pick_count(const Mld6GroupFields *g, const Mld6Row *rows, embed_u8 n, embed_u8 pick)
{
    embed_u8 count = 0u;
    for (embed_u8 i = 0u; i < n; i++)
    {
        if (mld6_picked(g, rows[i].a, pick))
        {
            count++;
        }
    }
    return count;
}

// --- the table -------------------------------------------------------------

// RFC 9777 sec 4.2: a record other than the "non-existent" INCLUDE with an empty list. An entry that
// left keeps its bytes while sec 6.1 retransmits the change, and this tells it apart.
static embed_bool mld6_listened(const Mld6GroupFields *g)
{
    return (g->used && (g->mode == IDEMIP_MLD6_EXCLUDE || g->src_count != 0u)) ? EMBED_TRUE : EMBED_FALSE;
}

// The entry a group holds on an interface, or IDEMIP_MLD6_NONE. RFC 9777 sec 4.2: "At most one record
// per multicast address exists for a given interface."
static embed_u8 mld6_index_of(embed_u8 *work, const embed_u8 *group, embed_u8 netif)
{
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        const Mld6GroupFields *g = MLD6_GROUP_AT(work, i);
        if (g->used && g->netif == netif && idemip_bytes_eq(g->group, group, IDEMIP_IP6_ADDR_LEN))
        {
            return i;
        }
    }
    return IDEMIP_MLD6_NONE;
}

// The first entry no group holds, or IDEMIP_MLD6_NONE.
static embed_u8 mld6_free_index(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        if (!MLD6_GROUP_AT(work, i)->used)
        {
            return i;
        }
    }
    return IDEMIP_MLD6_NONE;
}

// Copies an entry into the result members.
static void mld6_report_entry(embed_u8 *work, embed_u8 index)
{
    Mld6Io *io = MLD6_IO(work);
    const Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
    io->index = index;
    io->group = g->group;
    io->deadline_ms = g->deadline_ms;
    io->view.state = g->state;
    io->view.mode = g->mode;
    io->view.nsrc = g->src_count;
    io->netif = g->netif;
    io->view.last_reporter = g->last_reporter;
    io->owe.v1 = MLD6_CTX(work)->link[g->netif].v1;
}

// An entry that neither listens nor retransmits a change holds nothing, so it frees. Its bytes stay
// until the entry is taken again, because write reads them after the last State Change Report.
static void mld6_release(Mld6GroupFields *g)
{
    if (!mld6_listened(g) && !g->rtx_on)
    {
        g->used = EMBED_FALSE;
    }
}

// The interface's [Robustness Variable]: the QRV the last Query gave, or the sec 9.1 default.
// RFC 2710 sec 7.1: "The Robustness Variable MUST NOT be zero, and SHOULD NOT be one."
static embed_u8 mld6_robustness(const Mld6Link *l)
{
    return (l->robustness != 0u) ? l->robustness : (embed_u8)IDEMIP_MLD6_ROBUSTNESS;
}

// --- the clock -------------------------------------------------------------

// A deadline has passed when the signed difference against the clock is not negative, which keeps the
// comparison right across the millisecond clock's wrap.
static embed_bool mld6_due(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return ((embed_i32)(now_ms - deadline_ms) >= 0) ? EMBED_TRUE : EMBED_FALSE;
}

// What is left of a running timer, zero once it is due.
static embed_u32 mld6_remaining(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return mld6_due(now_ms, deadline_ms) ? 0u : (deadline_ms - now_ms);
}

// --- the random delay ------------------------------------------------------

// xorshift32. A zero word has no successor under it, so it enters as MLD6_MIX_SEED.
static embed_u32 mld6_mix(embed_u32 x)
{
    embed_u32 v = (x == 0u) ? MLD6_MIX_SEED : x;
    v ^= v << 13;
    v ^= v >> 17;
    v ^= v << 5;
    return v;
}

// RFC 2710 sec 4: a delay "selected from the range [0, Maximum Response Delay]". The mask is the next
// power of two above the bound, minus one, so a draw is an AND and never a divide. Each candidate
// advances the caller's word, so a candidate a draw rejected is never the next draw's first candidate;
// a bound of zero masks to zero and takes the first. After MLD6_DRAW_TRIES candidates land above the
// bound the mask's top bit drops, whose result is at most (mask >> 1) and so at most max - 1.
static embed_u32 mld6_draw(embed_u32 *state, embed_u32 max)
{
    embed_u32 mask = max;
    mask |= mask >> 1;
    mask |= mask >> 2;
    mask |= mask >> 4;
    mask |= mask >> 8;
    mask |= mask >> 16;
    for (embed_u8 i = 0u; i < MLD6_DRAW_TRIES; i++)
    {
        *state = mld6_mix(*state);
        const embed_u32 d = *state & mask;
        if (d <= max)
        {
            return d;
        }
    }
    return *state & (mask >> 1);
}

// RFC 9777 sec 6.1 and sec 6.2 draw "from the range (0, ...)". Over whole milliseconds that is 1
// through max - 1. A bound under 2 holds no such value, so the bound itself stands.
static embed_u32 mld6_draw_open(embed_u32 *state, embed_u32 max)
{
    if (max < 2u)
    {
        return max;
    }
    return 1u + mld6_draw(state, max - 2u);
}

// RFC 2710 sec 4: a timer that is not running starts at the drawn delay; one that is running "is reset
// to the new random value only if the requested Maximum Response Delay is less than the remaining
// value of the running timer". The comparison is against the requested delay, not the drawn one. A
// Maximum Response Delay of zero draws zero, so the deadline lands on the clock and the sweep fires it.
static void mld6_arm(Mld6GroupFields *g, embed_u32 now_ms, embed_u32 max_resp_ms, embed_u32 draw_ms)
{
    if (g->state == IDEMIP_MLD6_DELAYING_LISTENER && max_resp_ms >= mld6_remaining(now_ms, g->deadline_ms))
    {
        return;
    }
    g->deadline_ms = now_ms + draw_ms;
    g->state = IDEMIP_MLD6_DELAYING_LISTENER;
}

// --- the compatibility mode ------------------------------------------------

// RFC 9777 sec 8.2.1: "Whenever a host changes its compatibility mode, it cancels all its pending
// responses and retransmission timers." Each group the interface listens to comes out in Idle
// Listener with its flag set, since the node reported it. An entry that only retransmitted a leave
// holds nothing more, so it frees.
static void mld6_cancel(embed_u8 *work, embed_u8 netif)
{
    Mld6Ctx *ctx = MLD6_CTX(work);
    ctx->link[netif].gq_on = EMBED_FALSE;
    ctx->fired = MLD6_FIRED_NONE;
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        Mld6GroupFields *g = MLD6_GROUP_AT(work, i);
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
        g->state = IDEMIP_MLD6_IDLE_LISTENER;
        g->last_reporter = mld6_reportable(g->group);
        mld6_release(g);
    }
}

// --- the State Change Report -----------------------------------------------

// Drops the sources whose Source Retransmission Counter reached zero. sec 6.3 item 4: "If the counter
// reaches zero, the source is deleted from the Retransmission List". The drop waits until the next
// report, because write reads the list of the report that took each counter to zero.
static void mld6_rtx_purge(Mld6GroupFields *g)
{
    embed_u8 kept = 0u;
    for (embed_u8 k = 0u; k < g->rtx_count; k++)
    {
        if (g->rtx_cnt[k] == 0u)
        {
            continue;
        }
        if (kept != k)
        {
            mld6_copy(g->rtx_src[kept].a, g->rtx_src[k].a);
            g->rtx_cnt[kept] = g->rtx_cnt[k];
        }
        kept++;
    }
    g->rtx_count = kept;
}

// sec 6.1: "When a source is included in the list, its counter is set to [Robustness Variable]."
static void mld6_rtx_set(Mld6GroupFields *g, const embed_u8 *addr, embed_u8 count)
{
    const embed_u8 k = mld6_row_of(g->rtx_src, g->rtx_count, addr);
    if (k == g->rtx_count)
    {
        mld6_copy(g->rtx_src[k].a, addr);
        g->rtx_count++;
    }
    g->rtx_cnt[k] = count;
}

// The rows a source list change adds to the Retransmission List: each source of the difference
// between the old list and the new one that the list does not hold yet.
static embed_u8 mld6_rtx_need(const Mld6GroupFields *g, const Mld6Row *fresh, embed_u8 fresh_n)
{
    embed_u8 need = 0u;
    for (embed_u8 k = 0u; k < fresh_n; k++)
    {
        if (!mld6_has(g->src, g->src_count, fresh[k].a) && !mld6_has(g->rtx_src, g->rtx_count, fresh[k].a))
        {
            need++;
        }
    }
    for (embed_u8 k = 0u; k < g->src_count; k++)
    {
        if (!mld6_has(fresh, fresh_n, g->src[k].a) && !mld6_has(g->rtx_src, g->rtx_count, g->src[k].a))
        {
            need++;
        }
    }
    return need;
}

// sec 6.1 and sec 6.3 item 4: one State Change Report goes out for entry i. With the Filter Mode
// Retransmission Counter above zero it carries a Filter Mode Change Record, and "the Filter Mode
// Retransmission Counter for that multicast address is decremented by one unit". Otherwise it carries
// the Source List Change Records, and each listed source's counter "is decreased with one unit". The
// next of the "[Robustness Variable] - 1 retransmissions" goes "at intervals chosen at random from
// the range (0, [Unsolicited Report Interval])". The caller has put a counter above zero.
static void mld6_change_fire(embed_u8 *work, embed_u8 i, embed_u32 now_ms, embed_u32 *mixer)
{
    Mld6Ctx *ctx = MLD6_CTX(work);
    Mld6GroupFields *g = MLD6_GROUP_AT(work, i);
    mld6_rtx_purge(g);
    ctx->fired = MLD6_FIRED_CHANGE;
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
        g->rtx_deadline_ms = now_ms + mld6_draw_open(mixer, (embed_u32)IDEMIP_MLD6_UNSOLICITED_MS);
    }
    MLD6_IO(work)->owe.v2 = EMBED_TRUE;
    MLD6_IO(work)->netif = g->netif;
}

// --- listen ----------------------------------------------------------------

// Puts the new record into the entry.
static void mld6_store(Mld6GroupFields *g, IdemIpMld6Mode mode, const Mld6Row *fresh, embed_u8 fresh_n)
{
    g->mode = mode;
    for (embed_u8 k = 0u; k < fresh_n; k++)
    {
        mld6_copy(g->src[k].a, fresh[k].a);
    }
    g->src_count = fresh_n;
}

// RFC 2710 sec 5 in MLDv1 mode. "start listening": "(send report, set flag, start timer)" into
// Delaying Listener, the timer "set to a delay value chosen uniformly from the interval [0,
// [Unsolicited Report Interval] ]". "stop listening": "(stop timer, send done if flag set)" into
// Non-Listener, which "requires no storage in the node", so the entry frees. sec 4: a node "SHOULD
// send a single Done message to the link-scope all-routers multicast address (FF02::2)", and "if the
// node's most recent Report message was suppressed by hearing another Report message, it MAY send
// nothing". A change of the source list alone sends nothing, since MLDv1 carries no source.
static void mld6_listen_v1(embed_u8 *work, embed_u8 index, embed_bool was, embed_bool want)
{
    Mld6Io *io = MLD6_IO(work);
    Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
    if (was && !want)
    {
        io->owe.done = io->group_args.done_always ? mld6_reportable(g->group) : g->last_reporter;
        io->view.last_reporter = g->last_reporter;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (embed_u8 *)g, .val = 0, .bytes = EMBED_SIZEOF(Mld6GroupFields));
        io->index = index;
        io->group = io->group_args.group;
        io->deadline_ms = 0u;
        io->view.state = IDEMIP_MLD6_NON_LISTENER;
        io->view.mode = IDEMIP_MLD6_INCLUDE;
        io->view.nsrc = 0u;
        io->netif = io->group_args.netif;
        io->owe.v1 = EMBED_TRUE;
        io->status = IDEMIP_OK;
        return;
    }
    if (!was)
    {
        if (mld6_reportable(g->group))
        {
            embed_u32 mixer = io->group_args.rand;
            g->state = IDEMIP_MLD6_DELAYING_LISTENER;
            g->last_reporter = EMBED_TRUE;
            g->deadline_ms = io->group_args.now_ms + mld6_draw(&mixer, (embed_u32)IDEMIP_MLD6_JOIN_DELAY_MS);
            io->owe.report = EMBED_TRUE;
        }
        else
        {
            g->state = IDEMIP_MLD6_IDLE_LISTENER;
            g->last_reporter = EMBED_FALSE;
            g->deadline_ms = 0u;
        }
    }
    mld6_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// RFC 9777 sec 6.1 in MLDv2 mode, over the RFC 5790 sec 4.2 table:
//
//   INCLUDE (A)   INCLUDE (B)    ALLOW(B-A), BLOCK(A-B)
//   INCLUDE (A)   EXCLUDE ({})   TO_EX({})
//   EXCLUDE ({})  INCLUDE (B)    TO_IN(B)
//
// "A change of per-interface state causes the node to immediately transmit a State Change Report", so
// this fires the first one. A filter mode change sets the Filter Mode Retransmission Counter, and the
// TO_IN or TO_EX record states the whole new record, so the Retransmission List starts empty. A source
// list change gives each source of the difference a counter of [Robustness Variable]. A list with no
// room for them is BUSY, and the record does not change: the room comes back as counters reach zero.
// A group RFC 9777 sec 6 sends nothing for changes its record alone.
//
// RFC 4607 sec 4.2: "A host that supports the SSM service model MUST implement the host portion of [IGMPv3] for IPv4
// and [MLDv2] for IPv6."
static void mld6_listen_v2(embed_u8 *work, embed_u8 index, IdemIpMld6Mode mode, const Mld6Row *fresh, embed_u8 fresh_n)
{
    Mld6Io *io = MLD6_IO(work);
    Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
    const Mld6Link *l = &MLD6_CTX(work)->link[g->netif];
    const embed_bool want = (mode == IDEMIP_MLD6_EXCLUDE || fresh_n != 0u) ? EMBED_TRUE : EMBED_FALSE;

    if (!mld6_reportable(g->group))
    {
        mld6_store(g, mode, fresh, fresh_n);
        g->state = want ? IDEMIP_MLD6_IDLE_LISTENER : IDEMIP_MLD6_NON_LISTENER;
        mld6_release(g);
        mld6_report_entry(work, index);
        io->status = IDEMIP_OK;
        return;
    }

    mld6_rtx_purge(g);
    const embed_u8 r = mld6_robustness(l);
    if (g->mode != mode)
    {
        g->fm_rtx = r;
        g->rtx_count = 0u;
    }
    else
    {
        if ((embed_u32)g->rtx_count + mld6_rtx_need(g, fresh, fresh_n) > MLD6_RTX_SOURCES)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        for (embed_u8 k = 0u; k < fresh_n; k++)
        {
            if (!mld6_has(g->src, g->src_count, fresh[k].a))
            {
                mld6_rtx_set(g, fresh[k].a, r);
            }
        }
        for (embed_u8 k = 0u; k < g->src_count; k++)
        {
            if (!mld6_has(fresh, fresh_n, g->src[k].a))
            {
                mld6_rtx_set(g, g->src[k].a, r);
            }
        }
    }
    mld6_store(g, mode, fresh, fresh_n);
    g->state = want ? IDEMIP_MLD6_IDLE_LISTENER : IDEMIP_MLD6_NON_LISTENER;
    g->last_reporter = EMBED_TRUE;
    if (!want)
    {
        g->pending = EMBED_FALSE;
    }
    embed_u32 mixer = io->group_args.rand;
    mld6_change_fire(work, index, io->group_args.now_ms, &mixer);
    mld6_release(g);
    mld6_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// Two lists hold the same set: the same count, and each row of one in the other. Neither holds a row
// twice, so that is enough.
static embed_bool mld6_same(const Mld6Row *rows, embed_u8 n, const Mld6Row *other, embed_u8 other_n)
{
    if (n != other_n)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 k = 0u; k < n; k++)
    {
        if (!mld6_has(other, other_n, rows[k].a))
        {
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// RFC 9777 sec 4.2 sets the record (multicast address, filter mode, source list) of one interface.
//
// RFC 5790 sec 3.1 keeps EXCLUDE "only for excluding null source-lists", so EXCLUDE with a source is
// ERR. RFC 9777 sec 4.2: "If system resource limits are reached when a per-interface state source
// list is calculated, an error MUST be returned to the application", so a list past
// IDEMIP_MLD6_SOURCES is ERR. sec 5.1.11 makes each source "unicast", so a multicast one is ERR. A
// source the list names twice counts once. A record that does not change sends nothing, since sec
// 4.2 notes "a change of the per-socket state does not necessarily result in a change of the per-
// interface state". A new record on a full table is BUSY.
// RFC 9777 sec 3: "When an operation causes the source-list size limit to be exceeded, the service interface SHOULD
// return an error."
// RFC 9777 sec 5.2.13: "An SSM-aware host SHOULD NOT send a MODE_IS_EXCLUDE record type for multicast addresses that
// fall within the SSM address range"
// RFC 9777 sec 5.2.13: "An SSM-aware host SHOULD NOT send a CHANGE_TO_EXCLUDE_MODE record type for multicast addresses
// that fall within the SSM address range."
// RFC 4604 sec 2.1: "it SHOULD return an error to the application"
// RFC 4604 sec 2.2.2: "An SSM-aware host SHOULD NOT send any of the following record types for an SSM address."
static void mld6_listen_to(embed_u8 *work, IdemIpMld6Mode mode, const embed_u8 *sources, embed_u8 nsrc)
{
    Mld6Io *io = MLD6_IO(work);
    const Mld6Ctx *ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_MLD6_NONE;
    io->owe.report = EMBED_FALSE;
    io->owe.done = EMBED_FALSE;
    io->owe.v2 = EMBED_FALSE;
    if (io->group_args.group == EMBED_NULL || io->group_args.netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    if (!mld6_is_multicast(io->group_args.group) || mode > IDEMIP_MLD6_EXCLUDE)
    {
        return;
    }
    if ((mode == IDEMIP_MLD6_EXCLUDE && nsrc != 0u) || nsrc > IDEMIP_MLD6_SOURCES ||
        (nsrc != 0u && sources == EMBED_NULL))
    {
        return;
    }
    // RFC 4604 sec 2.1: a request with no source for a source-specific group is an error to the application.
    // So no MODE_IS_EXCLUDE or CHANGE_TO_EXCLUDE_MODE record names one (sec 2.2.2).
    if (mode == IDEMIP_MLD6_EXCLUDE && mld6_ssm(io->group_args.group))
    {
        return;
    }
    Mld6Row fresh[IDEMIP_MLD6_SOURCES];
    embed_u8 fresh_n = 0u;
    for (embed_u8 k = 0u; k < nsrc; k++)
    {
        const embed_u8 *s = sources + ((embed_word)k * IDEMIP_IP6_ADDR_LEN);
        if (mld6_is_multicast(s))
        {
            return;
        }
        if (!mld6_has(fresh, fresh_n, s))
        {
            mld6_copy(fresh[fresh_n].a, s);
            fresh_n++;
        }
    }
    const embed_bool want = (mode == IDEMIP_MLD6_EXCLUDE || fresh_n != 0u) ? EMBED_TRUE : EMBED_FALSE;

    embed_u8 index = mld6_index_of(work, io->group_args.group, io->group_args.netif);
    if (index == IDEMIP_MLD6_NONE)
    {
        if (!want)
        {
            io->status = IDEMIP_OK;
            return;
        }
        index = mld6_free_index(work);
        if (index == IDEMIP_MLD6_NONE)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        Mld6GroupFields *fresh_entry = MLD6_GROUP_AT(work, index);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = (embed_u8 *)fresh_entry, .val = 0,
                   .bytes = EMBED_SIZEOF(Mld6GroupFields));
        mld6_copy(fresh_entry->group, io->group_args.group);
        fresh_entry->netif = io->group_args.netif;
        fresh_entry->used = EMBED_TRUE;
    }

    Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
    const embed_bool was = mld6_listened(g);
    if (g->mode == mode && mld6_same(g->src, g->src_count, fresh, fresh_n))
    {
        mld6_report_entry(work, index);
        io->status = IDEMIP_OK;
        return;
    }
    if (ctx->link[g->netif].v1)
    {
        mld6_store(g, mode, fresh, fresh_n);
        mld6_listen_v1(work, index, was, want);
        return;
    }
    mld6_listen_v2(work, index, mode, fresh, fresh_n);
}

// --- query received --------------------------------------------------------

// Records the sources of an MLDv2 Query against entry g, by sec 6.2 rules 3 and 5. In INCLUDE mode
// sec 6.3 item 3 reports only "A*B", so only the queried sources the list holds are kept. In EXCLUDE
// mode it reports "B-A", and RFC 5790 keeps A empty, so every queried source is kept. A list with no
// room left degrades to the Multicast Address Specific response, whose Current State Record holds
// every source the record wants. That is the sec 6.2 rule 4 response, and it is never short of one.
static void mld6_record(Mld6GroupFields *g, const embed_u8 *sources, embed_u16 nsrc)
{
    for (embed_u16 k = 0u; k < nsrc; k++)
    {
        const embed_u8 *s = sources + ((embed_word)k * IDEMIP_IP6_ADDR_LEN);
        if (g->mode == IDEMIP_MLD6_INCLUDE && !mld6_has(g->src, g->src_count, s))
        {
            continue;
        }
        if (mld6_has(g->qsrc, g->qsrc_count, s))
        {
            continue;
        }
        if (g->qsrc_count == IDEMIP_MLD6_SOURCES)
        {
            g->qsrc_on = EMBED_FALSE;
            g->qsrc_count = 0u;
            return;
        }
        mld6_copy(g->qsrc[g->qsrc_count].a, s);
        g->qsrc_count++;
    }
}

// Whether an interface holds a record sec 6.2 has to report on.
static embed_bool mld6_any_reportable(embed_u8 *work, embed_u8 netif)
{
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        const Mld6GroupFields *g = MLD6_GROUP_AT(work, i);
        if (g->netif == netif && mld6_listened(g) && mld6_reportable(g->group))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Whether a source of the Query is in the INCLUDE list of g.
static embed_bool mld6_any_queried(const Mld6GroupFields *g, const embed_u8 *sources, embed_u16 nsrc)
{
    for (embed_u16 k = 0u; k < nsrc; k++)
    {
        if (mld6_has(g->src, g->src_count, sources + ((embed_word)k * IDEMIP_IP6_ADDR_LEN)))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 2710 sec 4 in MLDv1 mode. A General Query "sets a delay timer for each multicast address to
// which it is listening on the interface from which it received the Query, EXCLUDING the link-scope
// all-nodes address and any multicast addresses of scope 0 (reserved) or 1 (node-local)", each "to a
// different random value ... selected from the range [0, Maximum Response Delay]". A Multicast-
// Address-Specific Query sets the one address's timer the same way. Each draw advances the caller's
// word, so the timers a General Query sets take different values. A Query that names a group in
// Non-Listener state, which sec 5 ignores, is ERR.
static void mld6_query_v1(embed_u8 *work, embed_u32 *mixer)
{
    Mld6Io *io = MLD6_IO(work);
    const Mld6QueryArgs *q = &io->query_args;
    if (!q->general)
    {
        const embed_u8 index = mld6_index_of(work, q->group, q->netif);
        if (index == IDEMIP_MLD6_NONE)
        {
            return;
        }
        Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
        if (mld6_reportable(g->group))
        {
            mld6_arm(g, q->now_ms, q->max_resp_ms, mld6_draw(mixer, q->max_resp_ms));
        }
        mld6_report_entry(work, index);
        io->status = IDEMIP_OK;
        return;
    }
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        Mld6GroupFields *g = MLD6_GROUP_AT(work, i);
        if (!g->used || g->netif != q->netif || !mld6_reportable(g->group))
        {
            continue;
        }
        mld6_arm(g, q->now_ms, q->max_resp_ms, mld6_draw(mixer, q->max_resp_ms));
        mld6_report_entry(work, i);
    }
    io->status = IDEMIP_OK;
}

// RFC 9777 sec 6.2 in MLDv2 mode. A delay is drawn "in the range (0, [Maximum Response Delay])", and
// "only the first matching rule is applied":
//
//   1. a General Query response sooner than the delay covers this Query;
//   2. a General Query moves the Interface Timer to the delay;
//   3. with no response pending for the address, the Multicast Address Timer takes the delay, and a
//      Source Specific Query records its sources;
//   4. a Multicast Address Specific Query, or a pending response with no recorded source, clears
//      the list, and the timer takes "the earliest of the remaining time for the pending report and
//      the selected delay";
//   5. otherwise the list takes the new sources, and the timer the earliest.
//
// A Query names a record only where "it has a per-interface listening state record that corresponds
// to the queried multicast address (and source)". A General Query with none is OK with nothing
// scheduled, a Specific Query for a group not listened to is ERR, as in MLDv1 mode, and one whose
// sources the INCLUDE list holds none of is OK with nothing scheduled.
static void mld6_query_v2(embed_u8 *work, embed_u32 *mixer)
{
    Mld6Io *io = MLD6_IO(work);
    Mld6Link *l = &MLD6_CTX(work)->link[io->query_args.netif];
    const Mld6QueryArgs *q = &io->query_args;
    const embed_u32 at = q->now_ms + mld6_draw_open(mixer, q->max_resp_ms);
    const embed_bool covered = (l->gq_on && (embed_i32)(l->gq_deadline_ms - at) < 0) ? EMBED_TRUE : EMBED_FALSE;
    if (q->general)
    {
        if (mld6_any_reportable(work, q->netif) && !covered)
        {
            l->gq_on = EMBED_TRUE;
            l->gq_deadline_ms = at;
        }
        io->status = IDEMIP_OK;
        return;
    }
    const embed_u8 index = mld6_index_of(work, q->group, q->netif);
    if (index == IDEMIP_MLD6_NONE || !mld6_listened(MLD6_GROUP_AT(work, index)))
    {
        return;
    }
    Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
    const embed_bool none =
        (q->nsrc != 0u && g->mode == IDEMIP_MLD6_INCLUDE && !mld6_any_queried(g, q->sources, q->nsrc)) ? EMBED_TRUE
                                                                                                       : EMBED_FALSE;
    if (mld6_reportable(g->group) && !none && !covered)
    {
        if (!g->pending)
        {
            g->pending = EMBED_TRUE;
            g->deadline_ms = at;
            g->qsrc_count = 0u;
            g->qsrc_on = (q->nsrc != 0u) ? EMBED_TRUE : EMBED_FALSE;
            mld6_record(g, q->sources, q->nsrc);
        }
        else
        {
            if ((embed_i32)(at - g->deadline_ms) < 0)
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
                mld6_record(g, q->sources, q->nsrc);
            }
        }
    }
    mld6_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// --- write -----------------------------------------------------------------

// Writes one sec 5.2.5 Multicast Address Record at p, with the rows of the list that pass the pick, and
// returns its octets. sec 5.2.11: implementations "MUST set the Aux Data Len field to zero".
//
// RFC 9777 sec 5.2.11: "implementations of MLDv2 MUST NOT include any auxiliary data (i.e., MUST set the Aux Data Len
// field to zero) in any transmitted Multicast Address Record"
static embed_word mld6_rec_put(embed_u8 *p, embed_u8 type, const Mld6GroupFields *g, const Mld6Row *rows, embed_u8 n,
                               embed_u8 pick)
{
    p[IDEMIP_ICMP6_OFF_MLD2_REC_TYPE] = type;
    p[IDEMIP_ICMP6_OFF_MLD2_REC_AUX] = 0u;
    mld6_copy(p + IDEMIP_ICMP6_OFF_MLD2_REC_ADDR, g->group);
    embed_word at = IDEMIP_ICMP6_MLD2_REC_HDR;
    embed_u16 count = 0u;
    for (embed_u8 k = 0u; k < n; k++)
    {
        if (mld6_picked(g, rows[k].a, pick))
        {
            mld6_copy(p + at, rows[k].a);
            at += IDEMIP_IP6_ADDR_LEN;
            count++;
        }
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_ICMP6_OFF_MLD2_REC_NSRC, .val = count,
               .width = MMGR_ENDIAN_16);
    return at;
}

// The octets of one record with that many sources.
static embed_word mld6_rec_len(embed_u8 sources)
{
    // Explicit cast narrows a length of 4100 octets at most.
    return (embed_word)((embed_word)IDEMIP_ICMP6_MLD2_REC_HDR + ((embed_word)sources * IDEMIP_IP6_ADDR_LEN));
}

// RFC 9777 sec 6.3 item 1 over one entry: "The Current State Record carries the multicast address and its
// associated filter mode (MODE_IS_INCLUDE or MODE_IS_EXCLUDE) and Source list." RFC 5790 sec 4.4
// lets a lightweight host send these types, since "the router process is, respectively, the same".
static embed_word mld6_current_put(embed_u8 *p, const Mld6GroupFields *g)
{
    if (g->mode == IDEMIP_MLD6_INCLUDE)
    {
        return mld6_rec_put(p, (embed_u8)IDEMIP_ICMP6_MLD2_IS_IN, g, g->src, g->src_count, MLD6_PICK_ALL);
    }
    return mld6_rec_put(p, (embed_u8)IDEMIP_ICMP6_MLD2_IS_EX, g, g->src, 0u, MLD6_PICK_ALL);
}

// sec 6.3 item 1: "one Current State Record is sent for each multicast address for which the
// specified interface has listening state", and "Multiple Current State Records are packed into
// individual Report messages, to the extent possible". The records that do not fit wait for the next
// write. A buffer that holds no record at all is ERR. The timer fires only when the interface has a
// record to report, and a later change of any record replaces the Report owed, so a response always
// holds one.
static void mld6_write_general(embed_u8 *work, embed_word *at, embed_u16 *nrec)
{
    Mld6Io *io = MLD6_IO(work);
    Mld6Ctx *ctx = MLD6_CTX(work);
    for (embed_u8 i = ctx->cursor; i < IDEMIP_MLD6_GROUPS; i++)
    {
        const Mld6GroupFields *g = MLD6_GROUP_AT(work, i);
        if (g->netif != ctx->fired_netif || !mld6_listened(g) || !mld6_reportable(g->group))
        {
            continue;
        }
        const embed_word len = mld6_rec_len((g->mode == IDEMIP_MLD6_INCLUDE) ? g->src_count : 0u);
        if (*at + len > io->write_args.cap)
        {
            ctx->cursor = i;
            io->owe.more = EMBED_TRUE;
            return;
        }
        *at += mld6_current_put(io->write_args.out + *at, g);
        (*nrec)++;
    }
}

// sec 6.3 items 2 and 3 over the entry that fired. With no recorded source it is the Current State
// Record. With them it is "IS_IN (A*B)" in INCLUDE mode and "IS_IN (B-A)" in EXCLUDE mode, where RFC
// 5790 keeps A empty. RFC 9777: "After the required Report messages have been generated, the source lists
// associated with any reported multicast addresses are cleared."
static embed_word mld6_group_put(embed_u8 *p, Mld6GroupFields *g)
{
    embed_word len;
    if (!g->qsrc_on)
    {
        len = mld6_current_put(p, g);
    }
    else
    {
        const embed_u8 pick = (g->mode == IDEMIP_MLD6_INCLUDE) ? MLD6_PICK_IN : MLD6_PICK_ALL;
        len = mld6_rec_put(p, (embed_u8)IDEMIP_ICMP6_MLD2_IS_IN, g, g->qsrc, g->qsrc_count, pick);
    }
    g->qsrc_on = EMBED_FALSE;
    g->qsrc_count = 0u;
    return len;
}

// The octets mld6_group_put writes.
static embed_word mld6_group_len(const Mld6GroupFields *g)
{
    if (!g->qsrc_on)
    {
        return mld6_rec_len((g->mode == IDEMIP_MLD6_INCLUDE) ? g->src_count : 0u);
    }
    const embed_u8 pick = (g->mode == IDEMIP_MLD6_INCLUDE) ? MLD6_PICK_IN : MLD6_PICK_ALL;
    return mld6_rec_len(mld6_pick_count(g, g->qsrc, g->qsrc_count, pick));
}

// RFC 9777 sec 6.3 item 4 over the entry that fired. A Filter Mode Change Record is "TO_IN" with "All in the
// current per-interface state that must be forwarded" in INCLUDE mode, and "TO_EX" with "All in the
// current per-interface state that must be blocked" in EXCLUDE mode, which RFC 5790 keeps empty.
// Otherwise "an ALLOW and a BLOCK record is included", and "If the computed source list for either an
// ALLOW or a BLOCK record is empty, that record is omitted". It returns the records it wrote.
static embed_u16 mld6_change_put(embed_u8 *p, const Mld6GroupFields *g, embed_bool fm, embed_word *len)
{
    if (fm)
    {
        if (g->mode == IDEMIP_MLD6_INCLUDE)
        {
            *len = mld6_rec_put(p, (embed_u8)IDEMIP_ICMP6_MLD2_TO_IN, g, g->src, g->src_count, MLD6_PICK_ALL);
        }
        else
        {
            *len = mld6_rec_put(p, (embed_u8)IDEMIP_ICMP6_MLD2_TO_EX, g, g->src, 0u, MLD6_PICK_ALL);
        }
        return 1u;
    }
    embed_u16 nrec = 0u;
    *len = 0u;
    if (mld6_pick_count(g, g->rtx_src, g->rtx_count, MLD6_PICK_IN) != 0u)
    {
        *len += mld6_rec_put(p, (embed_u8)IDEMIP_ICMP6_MLD2_ALLOW, g, g->rtx_src, g->rtx_count, MLD6_PICK_IN);
        nrec++;
    }
    if (mld6_pick_count(g, g->rtx_src, g->rtx_count, MLD6_PICK_OUT) != 0u)
    {
        *len += mld6_rec_put(p + *len, (embed_u8)IDEMIP_ICMP6_MLD2_BLOCK, g, g->rtx_src, g->rtx_count, MLD6_PICK_OUT);
        nrec++;
    }
    return nrec;
}

// The octets mld6_change_put writes: one record per kind of row, and a row each.
static embed_word mld6_change_len(const Mld6GroupFields *g, embed_bool fm)
{
    if (fm)
    {
        return mld6_rec_len((g->mode == IDEMIP_MLD6_INCLUDE) ? g->src_count : 0u);
    }
    const embed_u8 in = mld6_pick_count(g, g->rtx_src, g->rtx_count, MLD6_PICK_IN);
    const embed_u8 out = mld6_pick_count(g, g->rtx_src, g->rtx_count, MLD6_PICK_OUT);
    // Explicit cast narrows a length of 8200 octets at most.
    return (embed_word)(((in != 0u) ? mld6_rec_len(in) : 0u) + ((out != 0u) ? mld6_rec_len(out) : 0u));
}

// --- the entries -----------------------------------------------------------

// Each group of an interface is new to its routers, and the timers have its message due at this clock.
static void mld6_restate(embed_u8 *work, embed_u8 netif, embed_u32 now_ms)
{
    const Mld6Link *const l = &MLD6_CTX(work)->link[netif];
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        Mld6GroupFields *const g = MLD6_GROUP_AT(work, i);
        if (g->netif != netif || !mld6_listened(g) || !mld6_reportable(g->group))
        {
            continue;
        }
        if (l->v1)
        {
            g->state = IDEMIP_MLD6_DELAYING_LISTENER;
            g->deadline_ms = now_ms;
            continue;
        }
        g->rtx_count = 0u;
        g->fm_rtx = mld6_robustness(l);
        g->rtx_on = EMBED_TRUE;
        g->rtx_deadline_ms = now_ms;
    }
}

#if IDEMIP_ENABLE_IP_OUTPUT

// The next message that is owed, into the report region: the MLDv1 one that the last call decided, or the next part of
// an MLDv2 one. False where none is.
//
// RFC 2710 sec 3.7, for the MLDv1 messages: "MUST NOT send an MLD message longer than 24 octets".
// RFC 9777 sec 5: "All MLDv2 messages described in this document MUST be sent with a link-local IPv6 Source Address, an
// IPv6 Hop Limit of 1, and an IPv6 Router Alert option [RFC2711] in a Hop-by-Hop Options header."
static embed_bool mld6_hold(embed_u8 *work)
{
    // RFC 2710 sec 4: a Done goes to "the link-scope all-routers multicast address (FF02::2)".
    static const embed_u8 routers[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [IDEMIP_IP6_ADDR_LEN - 1u] = 2u};
    Mld6Io *const io = MLD6_IO(work);
    Mld6Ctx *const ctx = MLD6_CTX(work);
    embed_u8 *const out = work + IDEMIP_MLD6_OFF_REPORT;
    if (io->owe.report || io->owe.done)
    {
        idemip_icmp6_hdr_write(out, (embed_u8)(io->owe.done ? IDEMIP_ICMP6_MLD_DONE : IDEMIP_ICMP6_MLD_REPORT), 0u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_MLD_MAX_RESP, .val = 0u,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_MLD_RESERVED, .val = 0u,
                   .width = MMGR_ENDIAN_16);
        mld6_copy(out + IDEMIP_ICMP6_OFF_MLD_GROUP, io->group);
        mld6_copy(ctx->held_dst, io->owe.done ? routers : io->group);
        ctx->held_len = (embed_u16)IDEMIP_ICMP6_MLD_MSG_LEN;
        ctx->held_netif = io->netif;
        io->owe.report = EMBED_FALSE;
        io->owe.done = EMBED_FALSE;
        return EMBED_TRUE;
    }
    if (ctx->fired == MLD6_FIRED_NONE)
    {
        return EMBED_FALSE;
    }
    io->write_args = (Mld6WriteArgs){.out = out, .cap = IDEMIP_MLD6_REPORT_BYTES};
    idemip_mld6_write(work);
    // Explicit cast narrows the length, which IDEMIP_MLD6_REPORT_BYTES bounds at 1232
    ctx->held_len = (embed_u16)io->out_len;
    ctx->held_netif = io->netif;
    mld6_copy(ctx->held_dst, io->dest);
    return EMBED_TRUE;
}

// The source of a message. RFC 9777 sec 5.2.14: a Report "MUST be sent with a valid IPv6 link-local source address, or
// the unspecified address (::), if the sending interface has not acquired a valid link-local address yet". RFC 3590 sec
// 4 has the same for the MLDv1 messages. False for the unspecified address.
static embed_bool mld6_source(embed_u8 *work, embed_u8 netif, embed_u32 now_ms, embed_u8 *src)
{
    embed_u8 *const output = MLD6_CTX(work)->output;
    OutputIo *const send = IDEMIP_OUTPUT_IO(output);
    send->now_ms = now_ms;
    send->path6_args = (OutputPath6Args){.dst = s_mld6_v2_routers, .netif = netif};
    Output.path6(output);
    const embed_bool named =
        (embed_bool)(send->status == IDEMIP_OK && idemip_ip6_addr_type(send->path.src6) == IDEMIP_IP6_TYPE_LINK_LOCAL);
    mmgr_buf_zero(src, IDEMIP_IP6_ADDR_LEN);
    if (named)
    {
        mld6_copy(src, send->path.src6);
    }
    return named;
}

// Each message that is owed, with the Hop Limit and the Router Alert option of RFC 9777 sec 5. The send path has no
// place for one at times, and it then waits for the next tick. One that has no path ends, as one that the link loses
// does: RFC 9777 sec 6.1 sends a change again, and a router asks again. The results of the call stay, less the
// messages, which the caller has no part in.
//
// RFC 2711 sec 2.1: "There MUST only be one option of this type, regardless of value, per Hop-by-Hop header."
static void mld6_send(embed_u8 *work, embed_u32 now_ms)
{
    static const embed_u8 alert[IDEMIP_IP6_EXT_UNIT] = {
        IDEMIP_IP6_NH_ICMPV6, 0u, IDEMIP_IP6_OPT_ROUTER_ALERT, IDEMIP_IP6_OPT_ROUTER_ALERT_LEN, 0u, 0u,
        IDEMIP_IP6_OPT_PADN,  0u};
    Mld6Io *const io = MLD6_IO(work);
    Mld6Ctx *const ctx = MLD6_CTX(work);
    if (ctx->output == EMBED_NULL)
    {
        return;
    }
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->output);
    Mld6Io result;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &result, .src = io, .bytes = EMBED_SIZEOF(result));
    result.owe.report = EMBED_FALSE;
    result.owe.done = EMBED_FALSE;
    result.owe.v2 = EMBED_FALSE;
    embed_bool held = (embed_bool)(ctx->held_len != 0u);
    while (held || mld6_hold(work))
    {
        embed_u8 *const msg = work + IDEMIP_MLD6_OFF_REPORT;
        embed_u8 src[IDEMIP_IP6_ADDR_LEN];
        const embed_bool named = mld6_source(work, ctx->held_netif, now_ms, src);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
                   .val = idemip_icmp6_cksum_compute(msg, ctx->held_len, src, ctx->held_dst), .width = MMGR_ENDIAN_16);
        send->send6_args = (OutputSend6Args){.payload = msg,
                                             .ext = alert,
                                             .dst = ctx->held_dst,
                                             .src = src,
                                             .payload_len = ctx->held_len,
                                             .ext_len = EMBED_SIZEOF(alert),
                                             .ext_type = IDEMIP_IP6_NH_HOPOPT,
                                             .proto = IDEMIP_IP6_NH_ICMPV6,
                                             .netif = ctx->held_netif,
                                             .hop_limit = IDEMIP_MLD6_HL,
                                             // RFC 2710 sec 4 has a node take the Report of another node, not its own.
                                             .no_copy = EMBED_TRUE};
        Output.send6(ctx->output);
        if (send->status == IDEMIP_BUSY)
        {
            break;
        }
        if (!named)
        {
            ctx->link[ctx->held_netif].nameless = EMBED_TRUE;
        }
        ctx->held_len = 0u;
        held = EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io, .src = &result, .bytes = EMBED_SIZEOF(*io));
}

// The timers and each change of a group wait for a message that waits, so none is lost and they keep their order. True
// where one waits still.
static embed_bool mld6_waits(embed_u8 *work, embed_u32 now_ms)
{
    const Mld6Ctx *const ctx = MLD6_CTX(work);
    if (ctx->held_len == 0u)
    {
        return EMBED_FALSE;
    }
    mld6_send(work, now_ms);
    return (embed_bool)(ctx->held_len != 0u);
}

// RFC 9777 sec 5.2.14: "Once a valid link-local address is available, a node SHOULD generate new MLDv2 Report messages
// for all multicast addresses joined on the interface."
//
// RFC 3590 sec 4: "Once a valid link-local address is available, a node SHOULD generate new MLD Report messages for all
// multicast addresses joined on the interface."
static void mld6_rename(embed_u8 *work, embed_u32 now_ms)
{
    Mld6Ctx *const ctx = MLD6_CTX(work);
    for (embed_u8 netif = 0u; ctx->output != EMBED_NULL && netif < IDEMIP_NETIF_COUNT; netif++)
    {
        embed_u8 src[IDEMIP_IP6_ADDR_LEN];
        if (ctx->link[netif].nameless && mld6_source(work, netif, now_ms, src))
        {
            ctx->link[netif].nameless = EMBED_FALSE;
            mld6_restate(work, netif, now_ms);
        }
    }
}

#else

static void mld6_send(embed_u8 *work, embed_u32 now_ms)
{
    (void)work;
    (void)now_ms;
}

static embed_bool mld6_waits(embed_u8 *work, embed_u32 now_ms)
{
    (void)work;
    (void)now_ms;
    return EMBED_FALSE;
}

static void mld6_rename(embed_u8 *work, embed_u32 now_ms)
{
    (void)work;
    (void)now_ms;
}

#endif // IDEMIP_ENABLE_IP_OUTPUT

// A change of one group. One that can be, and has a message before it, is BUSY. True where the caller sends the message
// that the change owes: it does so after the return, so the list of the new sources has left the stack.
static embed_bool mld6_change(embed_u8 *work, IdemIpMld6Mode mode, const embed_u8 *sources, embed_u8 nsrc)
{
    Mld6Io *const io = MLD6_IO(work);
    const Mld6GroupArgs *const a = &io->group_args;
    if (MLD6_CTX(work)->ready != MLD6_READY)
    {
        io->status = IDEMIP_ERR;
        io->index = IDEMIP_MLD6_NONE;
        return EMBED_FALSE;
    }
    if (a->group != EMBED_NULL && mld6_is_multicast(a->group) && a->netif < IDEMIP_NETIF_COUNT &&
        mld6_waits(work, a->now_ms))
    {
        io->status = IDEMIP_BUSY;
        return EMBED_FALSE;
    }
    mld6_listen_to(work, mode, sources, nsrc);
    return EMBED_TRUE;
}

// Zeroes the context and the table, then marks the borrow this module's. A zeroed entry is in the RFC
// 2710 sec 5 Non-Listener state, which "requires no storage in the node", and a zeroed interface is in
// the RFC 9777 sec 8.2.1 MLDv2 Host Compatibility Mode. The operand block is the caller's and is left
// alone.
void idemip_mld6_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    Mld6Io *io = MLD6_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_MLD6_OFF_CTX, .val = 0, .bytes = MLD6_STATE_BYTES);
    MLD6_CTX(work)->ready = MLD6_READY;
    io->status = IDEMIP_OK;
}

void idemip_mld6_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    MLD6_IO(work)->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    if (MLD6_CTX(work)->ready == MLD6_READY)
    {
        MLD6_CTX(work)->output = MLD6_IO(work)->bind_args.output;
        MLD6_CTX(work)->held_len = 0u;
        MLD6_CTX(work)->fired = MLD6_FIRED_NONE;
        MLD6_IO(work)->status = IDEMIP_OK;
    }
#endif
}

// The (*,G) join: RFC 5790 sec 3.1's EXCLUDE with a null source list, "as used by IGMPv2/IGMPv1/MLDv1".
// A group already listened to with that record changes nothing and reports the entry it has.
//
// RFC 8504 sec 5.11: "Nodes that need to join multicast groups MUST support MLDv2 [RFC3810]."
// RFC 8504 sec 5.11: "the requirement to support MLDv2 on all nodes was upgraded to a MUST."
void idemip_mld6_join(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    if (mld6_change(work, IDEMIP_MLD6_EXCLUDE, EMBED_NULL, 0u))
    {
        mld6_send(work, MLD6_IO(work)->group_args.now_ms);
    }
}

// The leave: RFC 9777 sec 6.1 deletes the record, and the "non-existent" state "is considered to have
// an INCLUDE filter mode and an empty source list". RFC 2710 sec 5 puts "stop listening" only in
// Delaying Listener and Idle Listener, so a group not listened to is ERR.
//
// RFC 2710 sec 4, for the Done that a suppressed Report makes needless: "it MUST be able to be turned off but SHOULD
// default to on". The done_always of the caller turns it off.
void idemip_mld6_leave(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *io = MLD6_IO(work);
    const Mld6Ctx *ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_MLD6_NONE;
    io->owe.done = EMBED_FALSE;
    io->owe.v2 = EMBED_FALSE;
    if (ctx->ready != MLD6_READY || io->group_args.group == EMBED_NULL || io->group_args.netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    const embed_u8 index = mld6_index_of(work, io->group_args.group, io->group_args.netif);
    if (index == IDEMIP_MLD6_NONE || !mld6_listened(MLD6_GROUP_AT(work, index)))
    {
        return;
    }
    if (mld6_change(work, IDEMIP_MLD6_INCLUDE, EMBED_NULL, 0u))
    {
        mld6_send(work, io->group_args.now_ms);
    }
}

// The record @ref Mld6GroupArgs::mode and @ref Mld6GroupArgs::sources name, by mld6_listen_to.
//
// RFC 8504 sec 5.11: "Nodes that need to join multicast groups MUST support MLDv2 [RFC3810]."
// RFC 8504 sec 5.11: "the requirement to support MLDv2 on all nodes was upgraded to a MUST."
void idemip_mld6_listen(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    const Mld6GroupArgs *a = &MLD6_IO(work)->group_args;
    if (mld6_change(work, a->mode, a->sources, a->nsrc))
    {
        mld6_send(work, a->now_ms);
    }
}

// RFC 9777 sec 4.2 holds one record per multicast address per interface. A group with no record, or
// whose record is the INCLUDE with no source that a leave left, is not listened to, so it is ERR. A
// source the INCLUDE list does not hold is not one the interface takes, so it is ERR too.
void idemip_mld6_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *io = MLD6_IO(work);
    const Mld6Ctx *ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_MLD6_NONE;
    io->group = EMBED_NULL;
    io->view.state = IDEMIP_MLD6_NON_LISTENER;
    io->deadline_ms = 0u;
    if (ctx->ready != MLD6_READY || io->group_args.group == EMBED_NULL)
    {
        return;
    }
    const embed_u8 index = mld6_index_of(work, io->group_args.group, io->group_args.netif);
    if (index == IDEMIP_MLD6_NONE)
    {
        return;
    }
    const Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
    if (!mld6_listened(g))
    {
        return;
    }
    if (io->group_args.source != EMBED_NULL && g->mode == IDEMIP_MLD6_INCLUDE &&
        !mld6_has(g->src, g->src_count, io->group_args.source))
    {
        return;
    }
    mld6_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// RFC 9777 sec 8.2.1: "The Host Compatibility Mode of an interface is set to MLDv1 whenever an MLDv1
// Multicast Address Listener General Query is received on that interface." An MLDv1 Query for one
// address changes no mode, and in MLDv2 mode it runs the MLDv2 rules of a Query with no source.
// sec 9.12 makes the timer "([Robustness Variable] times [Query Interval] in the last Query received)
// plus ([Query Response Interval])". An MLDv1 Query carries no Query Interval, so the one
// the last MLDv2 Query gave stands, or the sec 9.2 default. In MLDv1 mode "a host acts in MLDv1
// compatibility mode, using only the MLDv1 protocol", so an MLDv2 Query there runs the RFC 2710 rules
// too. An MLDv2 Query in MLDv2 mode gives the interface its QRV and its Query Interval when nonzero.
//
// RFC 9777 sec 6.3: "any such implementation MUST avoid the "ack-implosion" problem, i.e., MUST NOT send a Report
// immediately upon reception of a General Query."
// RFC 9777 sec 8.2.1: "In order to be compatible with MLDv1 routers, MLDv2 hosts MUST operate in version 1
// compatibility mode."
// RFC 9777 sec 8.2.1: "MLDv2 hosts MUST keep state per local interface regarding the compatibility mode of each
// attached link."
// RFC 9777 sec 8.2.1: "An SSM-aware host that receives an MLDv1 General Query or MLDv1 Group Specific Query for a
// multicast address in the SSM address range SHOULD log an error."
// RFC 9777 sec 8.2.1: "It is RECOMMENDED that implementations provide a configuration option to disable the use of Host
// Compatibility Mode to allow networks to operate only in SSM mode."
// RFC 9777 sec 8.2.1: "This configuration option SHOULD be disabled by default."
// RFC 4604 sec 2.2.3: "A host SHOULD log an error if it receives an IGMPv1, IGMPv2, or MLDv1 query for an SSM address"
// RFC 4604 sec 2.2.5: "A host SHOULD log an error in this case"
//
// RFC 5790 sec 6.3: "LW-MLDv2 hosts and routers MUST interoperate with hosts and routers running MLDv1."
void idemip_mld6_query_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *io = MLD6_IO(work);
    Mld6Ctx *ctx = MLD6_CTX(work);
    const Mld6QueryArgs *q = &io->query_args;
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_MLD6_NONE;
    io->owe.report = EMBED_FALSE;
    io->owe.v2 = EMBED_FALSE;
    io->ssm_older = EMBED_FALSE;
    if (ctx->ready != MLD6_READY || (!q->general && q->group == EMBED_NULL) || q->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    if (q->v2 && q->nsrc != 0u && q->sources == EMBED_NULL)
    {
        return;
    }
    Mld6Link *l = &ctx->link[q->netif];
    embed_u32 mixer = q->rand;
#if IDEMIP_ENABLE_SSM
    // RFC 9777 sec 8.2.1. The caller logs the Query, and compat_off is the option that disables the mode.
    const embed_bool compat = (embed_bool)!io->compat_off;
    io->ssm_older = (embed_bool)(!q->v2 && (q->general || mld6_ssm(q->group)));
#else
    const embed_bool compat = EMBED_TRUE;
#endif
    if (!q->v2 && q->general && compat)
    {
        if (!l->v1)
        {
            mld6_cancel(work, q->netif);
            l->v1 = EMBED_TRUE;
        }
        const embed_u32 qi = (l->qi_ms != 0u) ? l->qi_ms : (embed_u32)IDEMIP_MLD6_QUERY_INTERVAL_MS;
        l->older_deadline_ms =
            q->now_ms + ((embed_u32)mld6_robustness(l) * qi) + (embed_u32)IDEMIP_MLD6_QUERY_RESPONSE_MS;
    }
    if (l->v1)
    {
        mld6_query_v1(work, &mixer);
        return;
    }
    if (q->v2 && q->qrv != 0u)
    {
        l->robustness = q->qrv;
    }
    if (q->v2 && q->qqi_s != 0u)
    {
        l->qi_ms = q->qqi_s * MLD6_MS_PER_S;
    }
    mld6_query_v2(work, &mixer);
}

// RFC 2710 sec 4: on another node's Report "for a multicast address while it has a timer running for
// that same address on that interface, it stops its timer and does not send a Report for that address,
// thus suppressing duplicate reports on the link". sec 5 draws that as "(stop timer, clear flag)" into
// Idle Listener, and "It is ignored in the Non-Listener or Idle Listener state". RFC 9777 sec 8.2.2
// says a host in MLDv2 mode "MAY allow its MLD Version 2 Multicast Listener Report to be
// suppressed by an MLDv1 Multicast Listener Report". This one does not, since the Report carries no source. A
// Report for a group this node does not listen to on that interface is ERR.
//
// RFC 4604 sec 2.2.1: "An SSM-aware host, however, MUST NOT allow its report to be suppressed in this situation"
void idemip_mld6_report_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *io = MLD6_IO(work);
    const Mld6Ctx *ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_MLD6_NONE;
    if (ctx->ready != MLD6_READY || io->group_args.group == EMBED_NULL)
    {
        return;
    }
    const embed_u8 index = mld6_index_of(work, io->group_args.group, io->group_args.netif);
    if (index == IDEMIP_MLD6_NONE || !mld6_listened(MLD6_GROUP_AT(work, index)))
    {
        return;
    }
    Mld6GroupFields *g = MLD6_GROUP_AT(work, index);
    if (ctx->link[g->netif].v1 && g->state == IDEMIP_MLD6_DELAYING_LISTENER)
    {
        g->state = IDEMIP_MLD6_IDLE_LISTENER;
        g->deadline_ms = 0u;
        g->last_reporter = EMBED_FALSE;
    }
    mld6_report_entry(work, index);
    io->status = IDEMIP_OK;
}

// The timers a sweep fires, in the order it fires them.
#define MLD6_DUE_NONE 0u   // nothing is due
#define MLD6_DUE_OLDER 1u  // an Older Version Querier Present timer
#define MLD6_DUE_GQ 2u     // an Interface Timer
#define MLD6_DUE_V1 3u     // an RFC 2710 report delay timer
#define MLD6_DUE_GROUP 4u  // a Multicast Address Timer
#define MLD6_DUE_CHANGE 5u // a Retransmission Timer

// Fires the first due timer, and counts every timer due at this clock into expired. Mld6Io names one
// group and carries one send flag, so the caller sweeps again while expired is not zero.
//
// RFC 9777 sec 8.2.1: "If the Older Version Querier Present timer expires, the host switches back to
// Host Compatibility Mode of MLDv2", and the switch "cancels all its pending responses and
// retransmission timers". It sends nothing.
//
// RFC 2710 sec 4 in MLDv1 mode: "If a node's timer for a particular multicast address on a particular
// interface expires, the node transmits a Report to that address via that interface", which sec 5
// draws as "timer expired (send report, set flag)" into Idle Listener.
//
// RFC 9777 sec 6.3 in MLDv2 mode. The Interface Timer owes item 1, the General Query response. A
// Multicast Address Timer owes items 2 and 3, unless the record holds none of the recorded sources:
// "If the resulting Current State Record has an empty set of source addresses, then no response is
// sent." A Retransmission Timer owes item 4. Each of the three sets send_v2.
//
// Nothing here blocks, so a sweep with no timer due is OK with expired zero, not BUSY.
static void mld6_fire(embed_u8 *work)
{
    Mld6Io *const io = MLD6_IO(work);
    Mld6Ctx *const ctx = MLD6_CTX(work);
    const embed_u32 now = io->tick_args.now_ms;

    embed_u8 kind = MLD6_DUE_NONE;
    embed_u8 which = 0u;
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_NETIF_COUNT; n++)
    {
        const Mld6Link *l = &ctx->link[n];
        const embed_bool older = (l->v1 && mld6_due(now, l->older_deadline_ms)) ? EMBED_TRUE : EMBED_FALSE;
        const embed_bool gq = (!l->v1 && l->gq_on && mld6_due(now, l->gq_deadline_ms)) ? EMBED_TRUE : EMBED_FALSE;
        if (older || gq)
        {
            io->expired++;
            if (kind == MLD6_DUE_NONE)
            {
                kind = older ? MLD6_DUE_OLDER : MLD6_DUE_GQ;
                which = n;
            }
        }
    }
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        const Mld6GroupFields *g = MLD6_GROUP_AT(work, i);
        if (!g->used)
        {
            continue;
        }
        embed_u8 due = MLD6_DUE_NONE;
        if (ctx->link[g->netif].v1)
        {
            due = (g->state == IDEMIP_MLD6_DELAYING_LISTENER && mld6_due(now, g->deadline_ms)) ? MLD6_DUE_V1
                                                                                               : MLD6_DUE_NONE;
        }
        else if (g->pending && mld6_due(now, g->deadline_ms))
        {
            due = MLD6_DUE_GROUP;
        }
        else if (g->rtx_on && mld6_due(now, g->rtx_deadline_ms))
        {
            due = MLD6_DUE_CHANGE;
        }
        if (due != MLD6_DUE_NONE)
        {
            io->expired++;
            if (kind == MLD6_DUE_NONE)
            {
                kind = due;
                which = i;
            }
        }
    }

    if (kind == MLD6_DUE_OLDER)
    {
        ctx->link[which].v1 = EMBED_FALSE;
        mld6_cancel(work, which);
        io->netif = which;
        io->owe.v1 = EMBED_FALSE;
        return;
    }
    if (kind == MLD6_DUE_GQ)
    {
        ctx->link[which].gq_on = EMBED_FALSE;
        io->netif = which;
        io->owe.v1 = EMBED_FALSE;
        if (mld6_any_reportable(work, which))
        {
            ctx->fired = MLD6_FIRED_GENERAL;
            ctx->fired_netif = which;
            ctx->cursor = 0u;
            io->owe.v2 = EMBED_TRUE;
        }
        return;
    }
    if (kind == MLD6_DUE_NONE)
    {
        return;
    }
    Mld6GroupFields *g = MLD6_GROUP_AT(work, which);
    if (kind == MLD6_DUE_V1)
    {
        g->state = IDEMIP_MLD6_IDLE_LISTENER;
        g->last_reporter = EMBED_TRUE;
        g->deadline_ms = 0u;
        io->owe.report = EMBED_TRUE;
    }
    else if (kind == MLD6_DUE_GROUP)
    {
        g->pending = EMBED_FALSE;
        const embed_bool empty = (g->qsrc_on && g->mode == IDEMIP_MLD6_INCLUDE &&
                                  mld6_pick_count(g, g->qsrc, g->qsrc_count, MLD6_PICK_IN) == 0u)
                                     ? EMBED_TRUE
                                     : EMBED_FALSE;
        if (!empty)
        {
            ctx->fired = MLD6_FIRED_GROUP;
            ctx->fired_index = which;
            ctx->fired_netif = g->netif;
            io->owe.v2 = EMBED_TRUE;
        }
    }
    else
    {
        embed_u32 mixer = io->tick_args.rand;
        mld6_change_fire(work, which, now, &mixer);
        mld6_release(g);
    }
    mld6_report_entry(work, which);
}

void idemip_mld6_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *io = MLD6_IO(work);
    const Mld6Ctx *ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    io->expired = 0u;
    io->owe.report = EMBED_FALSE;
    io->owe.done = EMBED_FALSE;
    io->owe.v2 = EMBED_FALSE;
    io->index = IDEMIP_MLD6_NONE;
    if (ctx->ready != MLD6_READY)
    {
        return;
    }
    io->group = EMBED_NULL;
    io->status = IDEMIP_OK;
    const embed_u32 now_ms = io->tick_args.now_ms;
    if (!mld6_waits(work, now_ms))
    {
        mld6_rename(work, now_ms);
        mld6_fire(work);
        mld6_send(work, now_ms);
    }
}

void idemip_mld6_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *const io = MLD6_IO(work);
    const Mld6Ctx *const ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->ready != MLD6_READY)
    {
        return;
    }
    const embed_u32 now = io->tick_args.now_ms;
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        const Mld6Link *const link = &ctx->link[i];
        if (link->v1 || link->gq_on)
        {
            until = ms.sooner(until, now, link->v1 ? link->older_deadline_ms : link->gq_deadline_ms);
        }
#if IDEMIP_ENABLE_IP_OUTPUT
        embed_u8 src[IDEMIP_IP6_ADDR_LEN];
        if (ctx->output != EMBED_NULL && link->nameless && mld6_source(work, i, now, src))
        {
            until = 0u; // the interface has its address, so each group has a Report due
        }
#endif
    }
    for (embed_u8 i = 0u; i < IDEMIP_MLD6_GROUPS; i++)
    {
        const Mld6GroupFields *const group = MLD6_GROUP_AT(work, i);
        if (!group->used)
        {
            continue;
        }
        const embed_bool newest = (embed_bool)!ctx->link[group->netif].v1;
        const embed_bool answer = newest ? group->pending : (embed_bool)(group->state == IDEMIP_MLD6_DELAYING_LISTENER);
        until = answer ? ms.sooner(until, now, group->deadline_ms) : until;
        until = (newest && group->rtx_on) ? ms.sooner(until, now, group->rtx_deadline_ms) : until;
    }
#if IDEMIP_ENABLE_IP_OUTPUT
    until = (ctx->held_len != 0u) ? 0u : until; // a message waits for a place
#endif
    io->until_ms = until;
    io->status = IDEMIP_OK;
}

// Builds the RFC 9777 sec 5.2 Version 2 Multicast Listener Report that the last call owes, from its
// Type octet: "Type = 143", the Reserved fields zero, the Checksum zero for the caller to fill over the
// sec 5.2.2 pseudo-header, and "Nr of Mcast Address Records (M)". sec 5.2.12: an implementation "MUST
// NOT include additional octets beyond the last Multicast Address Record". dest reports FF02::16.
//
// A call that owes no Report, or a buffer short of what it owes, is ERR, and nothing changes, so a
// retry with more room writes the same Report. After a General Query response that one buffer did not
// hold, more is set and the next write carries on from where this one stopped.
void idemip_mld6_write(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *io = MLD6_IO(work);
    Mld6Ctx *ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    io->out_len = 0u;
    io->owe.more = EMBED_FALSE;
    io->dest = EMBED_NULL;
    if (ctx->ready != MLD6_READY || ctx->fired == MLD6_FIRED_NONE || io->write_args.out == EMBED_NULL ||
        io->write_args.cap < (embed_word)IDEMIP_ICMP6_MLD2_REPORT_HDR)
    {
        return;
    }
    embed_u8 *out = io->write_args.out;
    embed_word at = IDEMIP_ICMP6_MLD2_REPORT_HDR;
    embed_u16 nrec = 0u;
    if (ctx->fired == MLD6_FIRED_GENERAL)
    {
        mld6_write_general(work, &at, &nrec);
        if (io->owe.more && nrec == 0u)
        {
            io->owe.more = EMBED_FALSE;
            return;
        }
    }
    else
    {
        Mld6GroupFields *g = MLD6_GROUP_AT(work, ctx->fired_index);
        const embed_bool group = (ctx->fired == MLD6_FIRED_GROUP) ? EMBED_TRUE : EMBED_FALSE;
        const embed_word len = group ? mld6_group_len(g) : mld6_change_len(g, ctx->fired_fm);
        if (at + len > io->write_args.cap)
        {
            return;
        }
        if (group)
        {
            at += mld6_group_put(out + at, g);
            nrec = 1u;
        }
        else
        {
            embed_word put = 0u;
            nrec = mld6_change_put(out + at, g, ctx->fired_fm, &put);
            at += put;
        }
    }
    if (!io->owe.more)
    {
        ctx->fired = MLD6_FIRED_NONE;
    }
    io->netif = ctx->fired_netif;
    io->status = IDEMIP_OK;
    out[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_MLD2_REPORT;
    out[IDEMIP_ICMP6_OFF_CODE] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_MLD2_RESERVED, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_MLD2_NREC, .val = nrec,
               .width = MMGR_ENDIAN_16);
    io->out_len = at;
    io->dest = s_mld6_v2_routers;
}

// RFC 9777 sec 5.2.14: a node that reported from the unspecified address because "the sending
// interface has not acquired a valid link-local address yet" holds state no router took. "Once a valid
// link-local address is available, a node SHOULD generate new MLDv2 Report messages for all multicast
// addresses joined on the interface." In MLDv2 mode each record gets [Robustness Variable] Filter Mode
// Change Records, which state it whole, with the first due at this clock. In MLDv1 mode each group's
// RFC 2710 report delay timer falls due at this clock. A sweep sends them.
void idemip_mld6_resend(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Mld6Io *io = MLD6_IO(work);
    const Mld6Ctx *ctx = MLD6_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != MLD6_READY || io->group_args.netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    mld6_restate(work, io->group_args.netif, io->group_args.now_ms);
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
