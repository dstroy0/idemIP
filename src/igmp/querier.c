// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file querier.c
 * @brief The state of each group on each network of a multicast router. See querier.h.
 */

#include "src/igmp/querier.h"

#include "src/checksum.h"
#include "src/core/output.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_RUNS_QUERIER

EMBED_BEGIN_DECLS

#define QUERIER_READY 0x51554552u
#define QUERIER_NONE 0xFFu
#define QUERIER_VERSIONS 2u // IGMP and MLD each have a state on an interface

// RFC 9776 sec 6.2: "(source address, Source Timer)". A record with no timer is one of the sources that are not
// forwarded.
typedef struct
{
    embed_u8 addr[IDEMIP_QUERIER_ADDR_LEN];
    embed_u32 deadline_ms;
    embed_bool on;
    embed_u8 rtx; // the queries that are left for it (sec 6.6.3.2)
} QuerierSource;

// RFC 9776 sec 6.2: "(multicast address, Group Timer, Router Filter Mode, (source records))"
typedef struct
{
    embed_u8 addr[IDEMIP_QUERIER_ADDR_LEN];
    embed_u32 group_deadline_ms;
    embed_u32 rtx_deadline_ms; // when the next queries of the group go
    embed_u32 v1_deadline_ms;  // the IGMPv1-Host-Present Timer (sec 7.3.2)
    embed_u32 v2_deadline_ms;  // the IGMPv2-Host-Present Timer, and the one of MLDv1
    embed_u8 ip_version;       // zero for a row with no group
    embed_u8 netif;
    embed_u8 nsrc;
    embed_u8 rtx;  // the Group Specific Queries that are left (sec 6.6.3.1)
    embed_u8 owed; // the QUERIER_OWED_ queries of this round
    embed_bool exclude;
    embed_bool group_on;
    embed_bool rtx_on;
    embed_bool v1_on;
    embed_bool v2_on;
    QuerierSource source[IDEMIP_QUERIER_SOURCES];
} QuerierGroupFields;

typedef union {
    QuerierGroupFields f;
    embed_u8 raw[1u << IDEMIP_QUERIER_ENTRY_SHIFT];
} QuerierGroup;

typedef struct
{
    embed_u32 general_deadline_ms;
    embed_u32 other_deadline_ms; // the Other-Querier-Present Timer
    embed_u32 interval_ms;       // the Query Interval in use
    embed_u32 own_interval_ms;   // the one of this router
    embed_u32 response_ms;       // the Query Response Interval
    embed_u8 robustness;         // the Robustness Variable in use
    embed_u8 startup;            // the queries that are left of the startup (sec 8.7)
    embed_u8 version;            // the version that a person set, or 0
    embed_u32 warned_ms;         // the last warning about a version (sec 7.3.1)
    embed_bool on;
    embed_bool other; // another router is the querier (sec 6.6.2)
    embed_bool warned;
    embed_bool compat_off;
} QuerierLink;

// The parts of one round of specific queries (sec 6.6.3).
#define QUERIER_OWED_GROUP 1u // Q(G)
#define QUERIER_OWED_LONG 2u  // Q(G,A) with the S flag, for the sources with a timer above LMQT
#define QUERIER_OWED_SHORT 4u // Q(G,A) with no S flag, for the others

// The messages, in the numbers of both protocols, so the unit builds with one of them alone.
#define QUERIER_REPORT_HDR 8u     // the octets ahead of the first record
#define QUERIER_OFF_NREC 6u       // the Number of Records
#define QUERIER_REC_TYPE 0u       // in a record: the Record Type
#define QUERIER_REC_AUX 1u        // the Aux Data Len
#define QUERIER_REC_NSRC 2u       // the Number of Sources
#define QUERIER_REC_ADDR 4u       // the Multicast Address
#define QUERIER_QRV_MASK 0x07u    // the QRV, in the octet of the flags
#define QUERIER_CODE_EXP 128u     // a code of eight bits is a float from here on
#define QUERIER_OFF_TYPE 0u       // the type of a message
#define QUERIER_OFF_CKSUM 2u      // its checksum
#define QUERIER_MSG_MIN 8u        // the shortest message of the two protocols
#define QUERIER_IGMP_OFF_CODE 1u  // IGMP alone: the Max Resp Code
#define QUERIER_IGMP_OFF_GROUP 4u // the Group Address
#define QUERIER_IGMP_UNIT_MS 100u // the unit of the Max Resp Code
#define QUERIER_IGMP_QUERY 0x11u  // RFC 9776 sec 4 and RFC 2236 sec 2.1: the types
#define QUERIER_IGMP_REPORT_V1 0x12u
#define QUERIER_IGMP_REPORT_V2 0x16u
#define QUERIER_IGMP_LEAVE 0x17u
#define QUERIER_IGMP_REPORT_V3 0x22u
#define QUERIER_MLD_QUERY 130u // RFC 9777 sec 5 and RFC 2710 sec 3.1: the types
#define QUERIER_MLD_REPORT 131u
#define QUERIER_MLD_DONE 132u
#define QUERIER_MLD_REPORT_V2 143u
#define QUERIER_MLD_MSG_MIN 24u // the shortest message of MLD but a Report of MLDv2

// The fields of a Query (RFC 9776 sec 4.1, RFC 9777 sec 5.1). The two have the same octets behind the group.
#define QUERIER_MLD_OFF_CODE 4u
#define QUERIER_MLD_OFF_GROUP 8u
#define QUERIER_OFF_FLAGS 0u // from the end of the group: the flags, the QQIC and the Number of Sources
#define QUERIER_OFF_QQIC 1u
#define QUERIER_OFF_NSRC 2u
#define QUERIER_TAIL 4u
#define QUERIER_S_FLAG 0x08u

typedef struct
{
    embed_u32 ready;
    QuerierLink link[QUERIER_VERSIONS][IDEMIP_NETIF_COUNT];
    QuerierBindArgs units;                      // the send path and the host parts, each one or null
    embed_u8 held_dst[IDEMIP_QUERIER_ADDR_LEN]; // where the Query in the message region goes
    embed_u16 held_len;                         // its octets, or 0 where none waits
    embed_u8 held_netif;
    embed_u8 held_version;
} QuerierCtx;

IDEMIP_ASSERT_REGION(IDEMIP_QUERIER_OFF_CTX, EMBED_SIZEOF(QuerierCtx), IDEMIP_QUERIER_OFF_END, "querier's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(QuerierGroup) == (1u << IDEMIP_QUERIER_ENTRY_SHIFT),
                    "the group fields outgrew one entry - raise IDEMIP_QUERIER_ENTRY_SHIFT");
EMBED_STATIC_ASSERT(IDEMIP_QUERIER_OFF_CTX + EMBED_SIZEOF(QuerierCtx) <= IDEMIP_QUERIER_OFF_GROUPS,
                    "IDEMIP_QUERIER_CTX_BYTES is short of the operand block and the context");
EMBED_STATIC_ASSERT(IDEMIP_QUERIER_OFF_END <= IDEMIP_QUERIER_BORROW, "IDEMIP_QUERIER_BORROW is short of the map");

#define QUERIER_IO(w) IDEMIP_QUERIER_IO(w)
#define QUERIER_CTX(w) ((QuerierCtx *)(void *)((w) + IDEMIP_QUERIER_OFF_CTX))
#define QUERIER_GROUP_AT(w, i)                                                                                         \
    (&((QuerierGroup *)(void *)((w) + IDEMIP_QUERIER_OFF_GROUPS + ((embed_word)(i) << IDEMIP_QUERIER_ENTRY_SHIFT)))->f)
#define QUERIER_STATE_BYTES ((embed_word)IDEMIP_QUERIER_OFF_END - (embed_word)IDEMIP_QUERIER_OFF_CTX)

static const embed_u8 g_querier_all_systems[IDEMIP_QUERIER_ADDR_LEN] = {0xE0u, 0u, 0u, 1u};
#if IDEMIP_ENABLE_IPV6
static const embed_u8 g_querier_routers6[IDEMIP_QUERIER_ADDR_LEN] = {0xFFu, 0x02u, [15] = 0x16u};
#endif
static const embed_u8 g_querier_none[IDEMIP_QUERIER_ADDR_LEN] = {0u};
static const embed_u8 g_querier_all_nodes[IDEMIP_QUERIER_ADDR_LEN] = {0xFFu, 0x02u, [15] = 1u};

static embed_word querier_width(embed_u8 ip_version)
{
    return (ip_version == 6u) ? IDEMIP_QUERIER_ADDR_LEN : 4u;
}

static QuerierLink *querier_link(embed_u8 *work, embed_u8 ip_version, embed_u8 netif)
{
    return &QUERIER_CTX(work)->link[(ip_version == 6u) ? 1u : 0u][netif];
}

// What is left of a timer, or zero for one that ended or does not run.
static embed_u32 querier_left(embed_bool on, embed_u32 deadline_ms, embed_u32 now_ms)
{
    const embed_u32 left = deadline_ms - now_ms;
    return (on && left < 0x80000000u) ? left : 0u;
}

static embed_bool querier_due(embed_bool on, embed_u32 deadline_ms, embed_u32 now_ms)
{
    return (embed_bool)(on && querier_left(on, deadline_ms, now_ms) == 0u);
}

// RFC 9776 sec 8.4: "This value MUST be ([Robustness Variable] times [Query Interval]) plus (2 * [Query Response
// Interval])."
// RFC 9777 sec 9.4: "This value MUST be ([Robustness Variable] times [Query Interval]) plus 2 times [Query Response
// Interval]."
// RFC 2710 sec 7.4: "This value MUST be ((the Robustness Variable) times (the Query Interval)) plus (one Query Response
// Interval)."
static embed_u32 querier_gmi(const QuerierLink *l)
{
    return (l->robustness * l->interval_ms) + (2u * l->response_ms);
}

// RFC 9776 sec 8.10: "[Last Member Query Interval] times [Last Member Query Count]"
static embed_u32 querier_lmqt(const QuerierLink *l)
{
    return l->robustness * IDEMIP_QUERIER_LMQI_MS;
}

static embed_bool querier_same(const embed_u8 *one, const embed_u8 *other, embed_word width)
{
    return idemip_bytes_eq(one, other, width);
}

static embed_u8 querier_group_of(embed_u8 *work, embed_u8 ip_version, embed_u8 netif, const embed_u8 *group)
{
    for (embed_u8 i = 0u; i < IDEMIP_QUERIER_GROUPS; i++)
    {
        const QuerierGroupFields *const g = QUERIER_GROUP_AT(work, i);
        if (g->ip_version == ip_version && g->netif == netif && querier_same(g->addr, group, querier_width(ip_version)))
        {
            return i;
        }
    }
    return QUERIER_NONE;
}

static embed_u8 querier_source_of(const QuerierGroupFields *g, const embed_u8 *addr)
{
    for (embed_u8 i = 0u; i < g->nsrc; i++)
    {
        if (querier_same(g->source[i].addr, addr, querier_width(g->ip_version)))
        {
            return i;
        }
    }
    return QUERIER_NONE;
}

// Whether the record names the source.
static embed_bool querier_named(const QuerierRecordArgs *a, const embed_u8 *addr)
{
    const embed_word width = querier_width(a->ip_version);
    const embed_word octets = a->nsrc * width;
    for (embed_word at = 0u; at < octets; at += width)
    {
        if (querier_same(a->sources + at, addr, width))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static void querier_source_end(QuerierGroupFields *g, embed_u8 index)
{
    g->nsrc--;
    if (index != g->nsrc)
    {
        g->source[index] = g->source[g->nsrc];
    }
}

// A timer. The queries that are left for the source stay: with a longer timer they have the S flag (RFC 9776
// sec 6.6.3.2).
static void querier_source_set(QuerierSource *s, embed_u32 now_ms, embed_u32 for_ms)
{
    s->deadline_ms = now_ms + for_ms;
    s->on = (embed_bool)(for_ms != 0u);
}

static void querier_group_set(QuerierGroupFields *g, embed_u32 now_ms, embed_u32 for_ms)
{
    g->group_deadline_ms = now_ms + for_ms;
    g->group_on = EMBED_TRUE;
}

// RFC 9776 sec 6.6.3.1: "The router must then immediately send a Group Specific Query as well as schedule [Last Member
// Query Count] - 1 query retransmission(s)". The next tick sends it. The queries that wait and the new ones go
// together.
static void querier_again(QuerierGroupFields *g, embed_u32 now_ms)
{
    g->rtx_on = EMBED_TRUE;
    g->rtx_deadline_ms = now_ms;
}

// A list that is full makes the group EXCLUDE with no source, so each source is forwarded, and no listener loses one.
static void querier_widen(QuerierGroupFields *g, const QuerierLink *l, embed_u32 now_ms)
{
    g->exclude = EMBED_TRUE;
    g->nsrc = 0u;
    querier_group_set(g, now_ms, querier_gmi(l));
}

// Each source of the record gets the timer @p for_ms where it has no record, and @p again gives it to one that has.
// In EXCLUDE a source with no record is forwarded, so a list that is full loses nothing.
static void querier_take(QuerierGroupFields *g, const QuerierLink *l, const QuerierRecordArgs *a, embed_u32 for_ms,
                         embed_bool again)
{
    const embed_word width = querier_width(a->ip_version);
    const embed_word octets = a->nsrc * width;
    for (embed_word next = 0u; next < octets; next += width)
    {
        const embed_u8 *const addr = a->sources + next;
        const embed_u8 at = querier_source_of(g, addr);
        if (at != QUERIER_NONE)
        {
            if (again)
            {
                querier_source_set(&g->source[at], a->now_ms, for_ms);
            }
            continue;
        }
        if (g->nsrc == IDEMIP_QUERIER_SOURCES)
        {
            if (!g->exclude)
            {
                querier_widen(g, l, a->now_ms);
                return;
            }
            continue;
        }
        QuerierSource *const s = &g->source[g->nsrc];
        mmgr_buf_zero(s, EMBED_SIZEOF(*s));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = s->addr, .src = addr, .bytes = width);
        querier_source_set(s, a->now_ms, for_ms);
        g->nsrc++;
    }
}

// Delete each source that the record does not name.
static void querier_keep_named(QuerierGroupFields *g, const QuerierRecordArgs *a)
{
    embed_u8 i = 0u;
    while (i < g->nsrc)
    {
        if (querier_named(a, g->source[i].addr))
        {
            i++;
        }
        else
        {
            querier_source_end(g, i);
        }
    }
}

// Send Q(G,A) for the sources with a timer that the record names, or for the ones that it does not name.
//
// RFC 9776 sec 6.6.3.2: "Set the number of retransmissions for each source to [Last Member Query Count]."
// RFC 9776 sec 6.6.3.2: "Lower the Source Timer to LMQT."
static void querier_ask(QuerierGroupFields *g, const QuerierLink *l, const QuerierRecordArgs *a, embed_bool named)
{
    for (embed_u8 i = 0u; i < g->nsrc; i++)
    {
        QuerierSource *const s = &g->source[i];
        if (querier_left(s->on, s->deadline_ms, a->now_ms) > querier_lmqt(l) && querier_named(a, s->addr) == named)
        {
            querier_source_set(s, a->now_ms, querier_lmqt(l));
            s->rtx = l->robustness;
            querier_again(g, a->now_ms);
        }
    }
}

// The rows of RFC 9776 Table 8 and Table 9 for a Router Filter Mode of INCLUDE (A). B is the list of the record.
static void querier_include(QuerierGroupFields *g, const QuerierLink *l, const QuerierRecordArgs *a, embed_bool asks)
{
    switch (a->type)
    {
    case IDEMIP_QUERIER_BLOCK:
        if (asks)
        {
            querier_ask(g, l, a, EMBED_TRUE); // Send Q(G,A*B)
        }
        break;
    case IDEMIP_QUERIER_IS_EX:
    case IDEMIP_QUERIER_TO_EX:
        g->exclude = EMBED_TRUE;
        querier_keep_named(g, a);               // Delete (A-B)
        querier_take(g, l, a, 0u, EMBED_FALSE); // (B-A)=0
        querier_group_set(g, a->now_ms, querier_gmi(l));
        if (asks && a->type == IDEMIP_QUERIER_TO_EX)
        {
            querier_ask(g, l, a, EMBED_TRUE); // Send Q(G,A*B)
        }
        break;
    default:
        if (asks && a->type == IDEMIP_QUERIER_TO_IN)
        {
            querier_ask(g, l, a, EMBED_FALSE); // Send Q(G,A-B)
        }
        querier_take(g, l, a, querier_gmi(l), EMBED_TRUE); // (B)=GMI
        break;
    }
}

// The rows for EXCLUDE (X,Y), where A is the list of the record.
static void querier_exclude(QuerierGroupFields *g, const QuerierLink *l, const QuerierRecordArgs *a, embed_bool asks)
{
    const embed_u32 group_ms = querier_left(g->group_on, g->group_deadline_ms, a->now_ms);
    switch (a->type)
    {
    case IDEMIP_QUERIER_BLOCK:
        querier_take(g, l, a, group_ms, EMBED_FALSE); // (A-X-Y)=Group Timer
        if (asks)
        {
            querier_ask(g, l, a, EMBED_TRUE); // Send Q(G,A-Y)
        }
        break;
    case IDEMIP_QUERIER_IS_EX:
    case IDEMIP_QUERIER_TO_EX:
        querier_keep_named(g, a); // Delete (X-A), Delete (Y-A)
        querier_take(g, l, a, (a->type == IDEMIP_QUERIER_IS_EX) ? querier_gmi(l) : group_ms, EMBED_FALSE);
        querier_group_set(g, a->now_ms, querier_gmi(l));
        if (asks && a->type == IDEMIP_QUERIER_TO_EX)
        {
            querier_ask(g, l, a, EMBED_TRUE); // Send Q(G,A-Y)
        }
        break;
    default:
        if (asks && a->type == IDEMIP_QUERIER_TO_IN)
        {
            querier_ask(g, l, a, EMBED_FALSE); // Send Q(G,X-A)
            // Send Q(G). RFC 9776 sec 6.6.3.1: "the Group Timer must be lowered to LMQT."
            if (group_ms > querier_lmqt(l))
            {
                querier_group_set(g, a->now_ms, querier_lmqt(l));
                g->rtx = l->robustness;
                querier_again(g, a->now_ms);
            }
        }
        querier_take(g, l, a, querier_gmi(l), EMBED_TRUE); // (A)=GMI
        break;
    }
}

static embed_bool querier_ready(embed_u8 *work, embed_u8 ip_version, embed_u8 netif)
{
    return (embed_bool)(QUERIER_CTX(work)->ready == QUERIER_READY && (ip_version == 4u || ip_version == 6u) &&
                        netif < IDEMIP_NETIF_COUNT);
}

void idemip_querier_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_QUERIER_OFF_CTX, .val = 0, .bytes = QUERIER_STATE_BYTES);
    QUERIER_CTX(work)->ready = QUERIER_READY;
    QUERIER_IO(work)->status = IDEMIP_OK;
}

void idemip_querier_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QUERIER_IO(work)->status = IDEMIP_ERR;
    if (QUERIER_CTX(work)->ready == QUERIER_READY)
    {
        QUERIER_CTX(work)->units = QUERIER_IO(work)->bind_args;
        QUERIER_CTX(work)->held_len = 0u;
        QUERIER_IO(work)->status = IDEMIP_OK;
    }
}

// A router is a member of the group that its hosts send their Reports to.
// RFC 9776 sec 6: "On each interface over which this protocol is being run, the router MUST enable reception of
// multicast address 224.0.0.22 from all sources (and MUST perform the group member part of IGMPv3 for that address on
// that interface)."
// RFC 9777 sec 7: "On each interface over which this protocol is being run, the router MUST enable reception of the
// link-scope "all MLDv2-capable routers" multicast address from all sources and MUST perform the Multicast Address
// Listener part of MLDv2 for that address on that interface."
static void querier_member(embed_u8 *work, const QuerierIfArgs *a, embed_bool was)
{
    const QuerierBindArgs *const units = &QUERIER_CTX(work)->units;
    if (was == a->on)
    {
        return;
    }
#if IDEMIP_ENABLE_IPV4
    if (a->ip_version == 4u && units->igmp != EMBED_NULL)
    {
        IDEMIP_IGMP_IO(units->igmp)->group_args =
            (IgmpGroupArgs){.group = IDEMIP_IGMP_V3_ROUTERS, .now_ms = a->now_ms, .netif = a->netif};
        if (a->on)
        {
            Igmp.join(units->igmp);
        }
        else
        {
            Igmp.leave(units->igmp);
        }
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (a->ip_version == 6u && units->mld6 != EMBED_NULL)
    {
        IDEMIP_MLD6_IO(units->mld6)->group_args =
            (Mld6GroupArgs){.group = g_querier_routers6, .now_ms = a->now_ms, .netif = a->netif};
        if (a->on)
        {
            Mld6.join(units->mld6);
        }
        else
        {
            Mld6.leave(units->mld6);
        }
    }
#endif
}

// RFC 9776 sec 6.6.2: "If a router receives an older version General Query, it MUST use the oldest version of IGMP on
// the network."
// RFC 9776 sec 7.3.1: "This must be administratively assured; routers that desire to be compatible with IGMPv1 and
// IGMPv2 MUST have a configuration option to act in IGMPv1 or IGMPv2 compatibility modes."
// RFC 9777 sec 8.3.1: "Routers that desire to be compatible with MLDv1 MUST have a configuration option to act in MLDv1
// mode; if an MLDv1 router is present on the link, the system administrator must explicitly configure all MLDv2 routers
// to act in MLDv1 mode."
// RFC 9777 sec 9.14.2: "The value of the Query Interval MUST be equal to or greater than the Maximum Response Delay
// used to calculate the Maximum Response Code inserted in General Query Messages."
// RFC 2710 sec 4: "On startup, a router SHOULD send [Startup Query Count] General Queries spaced closely together
// [Startup Query Interval] on all attached links in order to quickly and reliably discover the presence of multicast
// listeners on those links."
void idemip_querier_if_set(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QuerierIo *const io = QUERIER_IO(work);
    const QuerierIfArgs *const a = &io->if_args;
    io->status = IDEMIP_ERR;
    if (!querier_ready(work, a->ip_version, a->netif))
    {
        return;
    }
    const embed_u32 interval_ms = (a->interval_ms != 0u) ? a->interval_ms : IDEMIP_IGMP_QUERY_INTERVAL_MS;
    const embed_u32 response_ms = (a->response_ms != 0u) ? a->response_ms : IDEMIP_QUERIER_RESPONSE_MS;
    // RFC 9776 sec 8.14.2: "The Query Interval MUST be equal to or longer than the Max Response Time inserted in
    // General Query Messages."
    if (interval_ms < response_ms)
    {
        return;
    }
    QuerierLink *const link = querier_link(work, a->ip_version, a->netif);
    querier_member(work, a, link->on);
    // RFC 9776 sec 8.7: "The Startup Query Count is the number of Queries sent out on startup". The first one goes now.
    *link = (QuerierLink){.general_deadline_ms = a->now_ms,
                          .interval_ms = interval_ms,
                          .own_interval_ms = interval_ms,
                          .response_ms = response_ms,
                          .robustness = (embed_u8)IDEMIP_IGMP_ROBUSTNESS,
                          .startup = (embed_u8)IDEMIP_IGMP_ROBUSTNESS,
                          .version = a->version,
                          .compat_off = a->compat_off,
                          .on = a->on};
    for (embed_u8 i = 0u; i < IDEMIP_QUERIER_GROUPS; i++)
    {
        QuerierGroupFields *const g = QUERIER_GROUP_AT(work, i);
        if (g->ip_version == a->ip_version && g->netif == a->netif)
        {
            g->ip_version = 0u;
        }
    }
    io->status = IDEMIP_OK;
}

// RFC 9776 sec 6.4: "SSM-aware routers SHOULD ignore records that contain multicast addresses in the SSM address range
// if the record type is MODE_IS_EXCLUDE or CHANGE_TO_EXCLUDE_MODE. SSM-aware routers SHOULD ignore IGMPv1/IGMPv2 Report
// and IGMPv2 DONE messages that contain multicast addresses in the SSM address range".
// RFC 9776 sec 6.4: "SSM-aware routers SHOULD ignore IGMPv1/IGMPv2 Report and IGMPv2 DONE messages that contain
// multicast addresses in the SSM address range, SHOULD NOT use such Reports to establish IP forwarding state, and MAY
// log an error if it receives such a message."
// RFC 9777 sec 7.4: "SSM-aware routers SHOULD ignore MLDv1 Report and DONE messages that contain multicast addresses in
// the SSM address range, SHOULD NOT use such Reports to establish IP forwarding state, and MAY log an error if it
// receives such a message."
// RFC 4607 sec 2: "It is meaningless for an application or host to request reception of datagrams sent to an SSM
// destination address G, as is supported in the any-source multicast model, without also specifying a corresponding
// source address, and routers MUST ignore any such request."
// RFC 4607 sec 5.2: "An SSM router MUST also conform to the IGMPv3/MLDv2 behavior described in [GMP-SSM]."
// RFC 4607 sec 5.2: "To comply with this specification, a router MUST treat ALL IANA-allocated SSM addresses with
// source-specific semantics."
// RFC 4607 sec 8: "As stated above, a router that receives a non-source-specific (e.g., IGMPv1 or IGMPv2 or MLDv1
// [RFC2710]) host report for a source-specific multicast destination address MUST ignore these reports."
// RFC 4604 sec 3: "An SSM-aware router MAY have a configuration option to apply SSM semantics to addresses other than
// the IANA-allocated range, but if such an option exists, it MUST default to the IANA-allocated range."
// RFC 4604 sec 3.1: "A router SHOULD ignore a group record of either of the following types if it refers to an SSM
// destination address: - MODE_IS_EXCLUDE Current-State Record - CHANGE_TO_EXCLUDE_MODE Filter-Mode-Change Record A
// router MAY choose to log an error in either case."
// RFC 4604 sec 3.5: "A router SHOULD ignore all such reports and specifically SHOULD NOT use them to establish IP
// forwarding state."
// RFC 4604 sec 3.7: "A router SHOULD ignore all such messages in the source- specific address range and MAY log an
// error (MODIFICATION)."
// RFC 4607 sec 5.2: "A router that receives such a non-source-specific request for data in the SSM range MUST NOT use
// the request to establish forwarding state"
static embed_bool querier_ssm(const QuerierRecordArgs *a)
{
#if IDEMIP_ENABLE_SSM
    // Explicit cast narrows the read to its width.
    const embed_u32 head =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->group, .width = MMGR_ENDIAN_32);
    return (a->ip_version == 6u) ? (embed_bool)((head & IDEMIP_MLD6_SSM_MASK) == IDEMIP_MLD6_SSM_GROUP)
                                 : (embed_bool)((head & IDEMIP_IGMP_SSM_MASK) == IDEMIP_IGMP_SSM_GROUP);
#else
    (void)a;
    return EMBED_FALSE;
#endif
}

// The record that the message stands for, by the Group Compatibility Mode (RFC 9776 sec 7.3.2). False for a message
// that changes nothing.
//
// RFC 9776 sec 7.3.2: "IGMPv3 BLOCK messages are ignored, as are source-lists in TO_EX() messages (i.e., any TO_EX()
// message is treated as TO_EX( {} ))."
// RFC 9776 sec 7.3.2: "In addition to ignoring IGMPv3 BLOCK messages and source-lists in TO_EX() messages as in IGMPv2
// Group Compatibility Mode, IGMPv2 Leave messages and IGMPv3 TO_IN() messages are also ignored."
// RFC 9776 sec 7.3.1: "When in IGMPv1 mode, routers MUST send Periodic Queries with a Max Resp Code of 0 and truncated
// at the Group Address field (i.e., 8 bytes long) and MUST ignore Leave Group messages."
// RFC 9776 sec 7.3.2: "In order to be compatible with older version hosts, IGMPv3 routers MUST operate in v1 and v2
// compatibility modes."
// RFC 9777 sec 8.3.2: "In order to be compatible with MLDv1 hosts, MLDv2 routers MUST operate in version 1
// compatibility mode."
static embed_bool querier_translate(const QuerierGroupFields *g, const QuerierLink *l, QuerierRecordArgs *a)
{
    const embed_bool v1 = (embed_bool)(g->v1_on || (l->version == 1u && a->ip_version == 4u));
    const embed_bool older = (embed_bool)(v1 || g->v2_on);
    if (a->report == IDEMIP_QUERIER_REPORT_V1 || a->report == IDEMIP_QUERIER_REPORT_V2)
    {
        a->type = (embed_u8)IDEMIP_QUERIER_IS_EX;
        a->nsrc = 0u;
    }
    if (a->report == IDEMIP_QUERIER_LEAVE)
    {
        a->type = (embed_u8)IDEMIP_QUERIER_TO_IN;
        a->nsrc = 0u;
    }
    if (older && a->type == (embed_u8)IDEMIP_QUERIER_TO_EX)
    {
        a->nsrc = 0u;
    }
    return (embed_bool) !((older && a->type == (embed_u8)IDEMIP_QUERIER_BLOCK) ||
                          (v1 && a->type == (embed_u8)IDEMIP_QUERIER_TO_IN));
}

// RFC 9776 sec 7.3.1: "It is RECOMMENDED that implementations provide a configuration option to disable use of
// compatibility mode to allow networks to operate only in SSM mode."
// RFC 9777 sec 8.3.1: "It is RECOMMENDED that implementations provide a configuration option to disable use of
// compatibility mode to allow networks to operate only in SSM mode."
// RFC 4607 sec 5.2: "A router that supports the SSM service model MUST implement the PIM-SSM subset of the PIM-SM
// protocol from [PIM-SM] and MUST implement the router portion of [IGMPv3] for IPv4 and [MLDv2] for IPv6."
// RFC 2710 sec 4: "Routers in Non-Querier state MUST ignore Done messages."
void idemip_querier_record(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QuerierIo *const io = QUERIER_IO(work);
    const QuerierRecordArgs *const a = &io->record_args;
    io->status = IDEMIP_ERR;
    if (!querier_ready(work, a->ip_version, a->netif) || a->group == EMBED_NULL ||
        (a->nsrc != 0u && a->sources == EMBED_NULL) || a->report > IDEMIP_QUERIER_LEAVE ||
        (a->report == IDEMIP_QUERIER_REPORT_NEW && a->type < (embed_u8)IDEMIP_QUERIER_IS_IN) ||
        a->type > (embed_u8)IDEMIP_QUERIER_BLOCK || !querier_link(work, a->ip_version, a->netif)->on)
    {
        return;
    }
    const QuerierLink *const l = querier_link(work, a->ip_version, a->netif);
    QuerierRecordArgs record = *a;
    const embed_bool excludes =
        (embed_bool)(a->report != IDEMIP_QUERIER_REPORT_NEW || a->type == (embed_u8)IDEMIP_QUERIER_IS_EX ||
                     a->type == (embed_u8)IDEMIP_QUERIER_TO_EX);
    const embed_bool older = (embed_bool)(a->report != IDEMIP_QUERIER_REPORT_NEW);
    if ((excludes && querier_ssm(a)) || (older && l->compat_off))
    {
        io->status = IDEMIP_OK;
        return;
    }
    embed_u8 at = querier_group_of(work, a->ip_version, a->netif, a->group);
    if (at == QUERIER_NONE)
    {
        at = 0u;
        while (at < IDEMIP_QUERIER_GROUPS && QUERIER_GROUP_AT(work, at)->ip_version != 0u)
        {
            at++;
        }
        if (at == IDEMIP_QUERIER_GROUPS)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        // RFC 9776 sec 6.2: a group with no record is INCLUDE with no source.
        QuerierGroupFields *const fresh = QUERIER_GROUP_AT(work, at);
        mmgr_buf_zero(fresh, EMBED_SIZEOF(*fresh));
        fresh->ip_version = a->ip_version;
        fresh->netif = a->netif;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = fresh->addr, .src = a->group, .bytes = querier_width(a->ip_version));
    }
    QuerierGroupFields *const g = QUERIER_GROUP_AT(work, at);
    const embed_bool asks = (embed_bool)!l->other;
    // RFC 9776 sec 7.3.2: "it SHOULD switch compatibility modes immediately." RFC 9776 sec 8.13: "This value MUST be
    // ([Robustness Variable] times [Query Interval]) plus [Query Response Interval]."
    const embed_u32 present_ms = a->now_ms + (l->robustness * l->interval_ms) + l->response_ms;
    if (a->report == IDEMIP_QUERIER_REPORT_V1)
    {
        g->v1_on = EMBED_TRUE;
        g->v1_deadline_ms = present_ms;
    }
    if (a->report == IDEMIP_QUERIER_REPORT_V2)
    {
        g->v2_on = EMBED_TRUE;
        g->v2_deadline_ms = present_ms;
    }
    const embed_bool counts = querier_translate(g, l, &record);
    if (counts && g->exclude)
    {
        querier_exclude(g, l, &record, asks);
    }
    else if (counts)
    {
        querier_include(g, l, &record, asks);
    }
    // RFC 9776 Table 7: "If there are no more source records for the group, delete Group Record."
    if (!g->exclude && g->nsrc == 0u)
    {
        g->ip_version = 0u;
    }
    io->status = IDEMIP_OK;
}

// RFC 9776 sec 6.6.1, Table 10: the sources of a Query go down to LMQT, or the group does.
static void querier_lower(QuerierGroupFields *g, const QuerierLink *l, const QuerierQueryArgs *a)
{
    const embed_u32 lmqt = querier_lmqt(l);
    const QuerierRecordArgs names = {.sources = a->sources, .nsrc = a->nsrc, .ip_version = a->ip_version};
    for (embed_u8 i = 0u; i < g->nsrc && a->nsrc != 0u; i++)
    {
        QuerierSource *const s = &g->source[i];
        if (querier_left(s->on, s->deadline_ms, a->now_ms) > lmqt && querier_named(&names, s->addr))
        {
            s->deadline_ms = a->now_ms + lmqt;
        }
    }
    if (a->nsrc == 0u && querier_left(g->group_on, g->group_deadline_ms, a->now_ms) > lmqt)
    {
        g->group_deadline_ms = a->now_ms + lmqt;
    }
}

// Whether the address @p one is lower than @p other. memor.cmp reads whole words, and an address of IPv4 can end inside
// one. So the compare is of two copies that have the room.
static embed_bool querier_addr_below(const embed_u8 *one, const embed_u8 *other, embed_word width)
{
    embed_u8 left[IDEMIP_QUERIER_ADDR_LEN];
    embed_u8 right[IDEMIP_QUERIER_ADDR_LEN];
    mmgr_buf_zero(left, EMBED_SIZEOF(left));
    mmgr_buf_zero(right, EMBED_SIZEOF(right));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = left, .src = one, .bytes = width);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = right, .src = other, .bytes = width);
    return (embed_bool)(EMBED_CALL(memor.cmp, MemoriaCfg, .src = left, .other = right, .bytes = EMBED_SIZEOF(left)) <
                        0);
}

// RFC 9776 sec 6.6.2: "When a router receives a General Query with a lower IP address, it sets the
// Other-Querier-Present Timer to [Other Querier Present Interval] and ceases to send general queries on the network if
// it was the previously elected querier." RFC 9776 sec 8.5: "This value MUST be ([Robustness Variable] times [Query
// Interval]) plus (0.5 times [Query Response Interval])." RFC 9776 sec 4.1.6: "Routers adopt the QRV value from the
// most recently received Query as their own [Robustness Variable] value, unless that most recently received QRV was
// zero".
// RFC 2710 sec 4: "If a router hears a Query message whose IPv6 Source Address is numerically less than its own
// selected address for that link, it MUST become a Non-Querier on that link."
// RFC 2710 sec 7.5: "This value MUST be ((the Robustness Variable) times (the Query Interval)) plus (one half of one
// Query Response Interval)."
void idemip_querier_query(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QuerierIo *const io = QUERIER_IO(work);
    const QuerierQueryArgs *const a = &io->query_args;
    io->status = IDEMIP_ERR;
    if (!querier_ready(work, a->ip_version, a->netif) || a->from == EMBED_NULL || a->own == EMBED_NULL ||
        (a->nsrc != 0u && (a->sources == EMBED_NULL || a->group == EMBED_NULL)) ||
        !querier_link(work, a->ip_version, a->netif)->on)
    {
        return;
    }
    io->status = IDEMIP_OK;
    QuerierLink *const l = querier_link(work, a->ip_version, a->netif);
    if (a->group == EMBED_NULL)
    {
        if (!querier_addr_below(a->from, a->own, querier_width(a->ip_version)))
        {
            return;
        }
        l->robustness = (a->robustness != 0u) ? a->robustness : (embed_u8)IDEMIP_IGMP_ROBUSTNESS;
        l->interval_ms = (a->interval_s != 0u) ? a->interval_s * 1000u : l->own_interval_ms;
        l->other = EMBED_TRUE;
        l->other_deadline_ms = a->now_ms + (l->robustness * l->interval_ms) + (l->response_ms >> 1);
        return;
    }
    const embed_u8 at = querier_group_of(work, a->ip_version, a->netif, a->group);
    if (at != QUERIER_NONE && !a->suppress)
    {
        querier_lower(QUERIER_GROUP_AT(work, at), l, a);
    }
}

// The address of this router on a link, which its queries come from. False where there is none. The send path has a
// source of zero where it finds no path.
//
// RFC 9777 sec 5.1.14: "All MLDv2 Queries MUST be sent with a valid IPv6 link-local source address."
// RFC 9777 sec 7.6.2: "All MLDv2 queries MUST be sent with the fe80::/64 link-local source address prefix."
// RFC 3590 sec 4: "MLD Query messages MUST be sent with a valid link-local address as the IPv6 source address."
static embed_bool querier_own(embed_u8 *work, embed_u8 ip_version, embed_u8 netif, embed_u32 now_ms, embed_u8 *own)
{
    embed_u8 *const output = QUERIER_CTX(work)->units.output;
    if (output == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    OutputIo *const send = IDEMIP_OUTPUT_IO(output);
    send->now_ms = now_ms;
#if IDEMIP_ENABLE_IPV4
    if (ip_version == 4u)
    {
        send->path4_args = (OutputPath4Args){.dst = IDEMIP_IGMP_ALL_SYSTEMS, .netif = netif};
        Output.path4(output);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = own, .val = send->path.src, .width = MMGR_ENDIAN_32);
        return (embed_bool)(send->path.src != 0u);
    }
#endif
    (void)ip_version;
#if IDEMIP_ENABLE_IPV6
    send->path6_args = (OutputPath6Args){.dst = g_querier_all_nodes, .netif = netif};
    Output.path6(output);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = own, .src = send->path.src6, .bytes = IDEMIP_IP6_ADDR_LEN);
    return (embed_bool)(idemip_ip6_addr_type(own) == IDEMIP_IP6_TYPE_LINK_LOCAL);
#else
    (void)netif;
    (void)own;
    return EMBED_FALSE;
#endif
}

#if IDEMIP_ENABLE_IPV4
EMBED_STATIC_ASSERT(QUERIER_IGMP_REPORT_V3 == IDEMIP_IGMP_TYPE_REPORT_V3 &&
                        QUERIER_IGMP_QUERY == IDEMIP_IGMP_TYPE_QUERY && QUERIER_REC_ADDR == IDEMIP_IGMP_OFF_REC_ADDR &&
                        (int)IDEMIP_QUERIER_BLOCK == (int)IDEMIP_IGMP_BLOCK,
                    "the host part and the router part of IGMP have one set of numbers");
#endif
#if IDEMIP_ENABLE_IPV6
EMBED_STATIC_ASSERT(QUERIER_MLD_QUERY == IDEMIP_ICMP6_MLD_QUERY && QUERIER_MLD_REPORT_V2 == IDEMIP_ICMP6_MLD2_REPORT,
                    "the host part and the router part of MLD have one set of numbers");
#endif

// RFC 4291 sec 2.5.6: FE80::/10.
static embed_bool querier_link_local(const embed_u8 *addr)
{
    return (embed_bool)(addr[0] == 0xFEu && (addr[1] & 0xC0u) == 0x80u);
}

// A group that a router forwards. One of the link stays on the link, so it needs no row.
//
// RFC 1112 sec 4 and RFC 5771 sec 4 have 224.0.0.0/24 for one network. RFC 4291 sec 2.7 has a scope of 1 for one node
// and of 2 for one link.
static embed_bool querier_routable(embed_u8 ip_version, const embed_u8 *group)
{
    if (ip_version == 6u)
    {
        return (embed_bool)(group[0] == 0xFFu && (group[1] & 0x0Fu) > 2u);
    }
    return (embed_bool)((group[0] & 0xF0u) == 0xE0u && !(group[0] == 0xE0u && group[1] == 0u && group[2] == 0u));
}

static void querier_take_record(embed_u8 *work, const embed_u8 *group, const embed_u8 *sources, embed_u16 nsrc,
                                embed_u8 type, IdemIpQuerierReport report)
{
    QuerierIo *const io = QUERIER_IO(work);
    const QuerierMessageArgs *const a = &io->message_args;
    if (!querier_routable(a->ip_version, group))
    {
        return;
    }
    io->record_args = (QuerierRecordArgs){.group = group,
                                          .sources = sources,
                                          .now_ms = a->now_ms,
                                          .nsrc = nsrc,
                                          .netif = a->netif,
                                          .ip_version = a->ip_version,
                                          .type = type,
                                          .report = report};
    idemip_querier_record(work);
}

// The records of an IGMPv3 or an MLDv2 Report. One that the message cuts off ends the walk.
//
// RFC 9776 sec 4.2.12: "Unrecognized Record Type values MUST be silently ignored."
// RFC 9776 sec 4.2.11: "Therefore, implementations of IGMPv3 MUST NOT include any auxiliary data (i.e., MUST set the
// Aux Data Len field to zero) in any transmitted Group Record and MUST ignore any auxiliary data present in any
// received Group Record."
// RFC 9777 sec 5.2.11: "Therefore, implementations of MLDv2 MUST NOT include any auxiliary data (i.e., MUST set the Aux
// Data Len field to zero) in any transmitted Multicast Address Record and MUST ignore any such data present in any
// received Multicast Address Record."
// RFC 9777 sec 5.2.13: "Multicast Address Records with an unrecognized Record Type value MUST be silently ignored, with
// the rest of the report being processed."
// RFC 4604 sec 3.1: "It MUST process any other group records within the same report."
static void querier_records(embed_u8 *work)
{
    const QuerierMessageArgs *const a = &QUERIER_IO(work)->message_args;
    const embed_word width = querier_width(a->ip_version);
    const embed_word head = QUERIER_REC_ADDR + width;
    // Explicit cast narrows the read to its width.
    embed_u16 left = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->msg + QUERIER_OFF_NREC,
                                           .width = MMGR_ENDIAN_16);
    embed_word at = QUERIER_REPORT_HDR;
    while (left != 0u && at + head <= a->len)
    {
        const embed_u8 *const rec = a->msg + at;
        // Explicit cast narrows the read to its width.
        const embed_u16 nsrc = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = rec + QUERIER_REC_NSRC,
                                                     .width = MMGR_ENDIAN_16);
        const embed_word sources = (embed_word)nsrc * width;
        if (sources > a->len - at - head)
        {
            return;
        }
        const embed_u8 type = rec[QUERIER_REC_TYPE];
        if (type >= (embed_u8)IDEMIP_QUERIER_IS_IN && type <= (embed_u8)IDEMIP_QUERIER_BLOCK)
        {
            querier_take_record(work, rec + QUERIER_REC_ADDR, rec + head, nsrc, type, IDEMIP_QUERIER_REPORT_NEW);
        }
        // RFC 9776 sec 4.2.11: the Auxiliary Data has units of 32 bits, and nothing in it has a meaning.
        at += head;
        at += sources;
        at += (embed_word)(rec[QUERIER_REC_AUX] << 2);
        left--;
    }
}

// A Query of another router, of each version. The length has the version (RFC 9776 sec 7.1, RFC 9777 sec 8.1).
//
// RFC 9776 sec 7.3.1: "If a router is not explicitly configured to use IGMPv1 or IGMPv2 and receives an IGMPv1 Query or
// IGMPv2 General Query, it SHOULD log a warning. These warnings MUST be rate-limited."
// RFC 9776 sec 7.3.1: "They SHOULD also warn about receiving an IGMPv2 or IGMPv3 query, although such warnings MUST be
// rate-limited."
// RFC 9776 sec 7.3.1: "When in IGMPv2 mode, routers MUST send Periodic Queries truncated at the Group Address field
// (i.e., 8 bytes long) and SHOULD also warn about receiving an IGMPv3 query (such warnings MUST be rate-limited)."
// RFC 9777 sec 8.3.1: "If a router is not explicitly configured to use MLDv1 and receives an MLDv1 General Query, it
// SHOULD log a warning."
static void querier_heard(embed_u8 *work)
{
    QuerierIo *const io = QUERIER_IO(work);
    const QuerierMessageArgs *const a = &io->message_args;
    const embed_bool six = (embed_bool)(a->ip_version == 6u);
    const embed_word width = querier_width(a->ip_version);
    const embed_word group_at = six ? QUERIER_MLD_OFF_GROUP : QUERIER_IGMP_OFF_GROUP;
    const embed_word tail = group_at + width;
    const embed_bool fresh = (embed_bool)(a->len >= tail + QUERIER_TAIL);
    if (!fresh && a->len != tail)
    {
        return;
    }
    QuerierLink *const l = querier_link(work, a->ip_version, a->netif);
    const embed_u8 version = fresh ? 0u : (!six && a->msg[QUERIER_IGMP_OFF_CODE] != 0u) ? 2u : 1u;
    if (version != l->version && (!l->warned || a->now_ms - l->warned_ms >= l->interval_ms))
    {
        l->warned = EMBED_TRUE;
        l->warned_ms = a->now_ms;
        io->warn = EMBED_TRUE;
    }
    embed_u8 own[IDEMIP_QUERIER_ADDR_LEN];
    if (!querier_own(work, a->ip_version, a->netif, a->now_ms, own))
    {
        return;
    }
    const embed_u8 *const group = a->msg + group_at;
    io->query_args = (QuerierQueryArgs){.from = a->from,
                                        .own = own,
                                        .group = querier_same(group, g_querier_none, width) ? EMBED_NULL : group,
                                        .now_ms = a->now_ms,
                                        .netif = a->netif,
                                        .ip_version = a->ip_version};
    if (fresh)
    {
        const embed_u8 *const f = a->msg + tail;
        // Explicit cast narrows the read to its width.
        const embed_u16 nsrc =
            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = f + QUERIER_OFF_NSRC, .width = MMGR_ENDIAN_16);
        const embed_u32 code = f[QUERIER_OFF_QQIC];
        const embed_bool cut = (embed_bool)((embed_word)nsrc * width > a->len - tail - QUERIER_TAIL);
        if (cut || (nsrc != 0u && io->query_args.group == EMBED_NULL))
        {
            return;
        }
        io->query_args.sources = f + QUERIER_TAIL;
        io->query_args.nsrc = nsrc;
        io->query_args.robustness = (embed_u8)(f[QUERIER_OFF_FLAGS] & QUERIER_QRV_MASK);
        io->query_args.suppress = (embed_bool)((f[QUERIER_OFF_FLAGS] & QUERIER_S_FLAG) != 0u);
        io->query_args.interval_s =
            (code < QUERIER_CODE_EXP) ? code : ((code & 0x0Fu) | 0x10u) << (((code >> 4) & 0x07u) + 3u);
    }
    idemip_querier_query(work);
    io->query_args.own = EMBED_NULL; // the address was one of this call
}

// RFC 9776 sec 6: "In order to remain backward compatible with older IGMP systems, IGMPv3 multicast routers MUST also
// implement versions 1 and 2 of the protocol (see Section 7)."
// RFC 9777 sec 5.2.14: "On the other hand, routers MUST silently discard a message that is not sent with a valid
// link-local address, without taking any action on the contents of the packet."
// RFC 2710 sec 6: "To be valid, the Done message MUST come from a link-local IPv6 Source Address, be at least 24 octets
// long, and have a correct MLD checksum."
// RFC 3590 sec 4: "Routers receiving an MLD Report or Done message with the unspecified address as the IPv6 source
// address MUST silently discard the packet without taking any action on the packets contents."
void idemip_querier_message(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QuerierIo *const io = QUERIER_IO(work);
    const QuerierMessageArgs *const a = &io->message_args;
    io->status = IDEMIP_ERR;
    io->warn = EMBED_FALSE;
    if (!querier_ready(work, a->ip_version, a->netif) || a->msg == EMBED_NULL || a->from == EMBED_NULL ||
        a->len < QUERIER_MSG_MIN || !querier_link(work, a->ip_version, a->netif)->on ||
        (a->ip_version == 6u && !querier_link_local(a->from)))
    {
        return;
    }
    const embed_bool six = (embed_bool)(a->ip_version == 6u);
    const embed_u8 type = a->msg[0];
    const embed_u8 *const group = a->msg + (six ? QUERIER_MLD_OFF_GROUP : QUERIER_IGMP_OFF_GROUP);
    if (type == (six ? (embed_u8)QUERIER_MLD_REPORT_V2 : (embed_u8)QUERIER_IGMP_REPORT_V3))
    {
        querier_records(work);
    }
    else if (type == (six ? (embed_u8)QUERIER_MLD_QUERY : (embed_u8)QUERIER_IGMP_QUERY))
    {
        querier_heard(work);
    }
    else if (six && a->len < QUERIER_MLD_MSG_MIN)
    {
        return;
    }
    else if (!six && type == (embed_u8)QUERIER_IGMP_REPORT_V1)
    {
        querier_take_record(work, group, EMBED_NULL, 0u, 0u, IDEMIP_QUERIER_REPORT_V1);
    }
    else if (type == (six ? (embed_u8)QUERIER_MLD_REPORT : (embed_u8)QUERIER_IGMP_REPORT_V2))
    {
        querier_take_record(work, group, EMBED_NULL, 0u, 0u, IDEMIP_QUERIER_REPORT_V2);
    }
    else if (type == (six ? (embed_u8)QUERIER_MLD_DONE : (embed_u8)QUERIER_IGMP_LEAVE))
    {
        querier_take_record(work, group, EMBED_NULL, 0u, 0u, IDEMIP_QUERIER_LEAVE);
    }
    else
    {
        // RFC 2236 sec 2.1: "Unrecognized message types should be silently ignored."
    }
    io->status = IDEMIP_OK;
}

// Each timer of a group that is due ends.
//
// RFC 9776 sec 6.5: "When a router's filter-mode for a group is EXCLUDE and the Group Timer expires, the Router Filter
// Mode for the group transitions to INCLUDE."
// RFC 9776 sec 6.5: "Source records whose timers are zero (from the previous EXCLUDE mode) are deleted."
static void querier_age(QuerierGroupFields *g, embed_u32 now_ms)
{
    g->v1_on = (embed_bool)(g->v1_on && !querier_due(g->v1_on, g->v1_deadline_ms, now_ms));
    g->v2_on = (embed_bool)(g->v2_on && !querier_due(g->v2_on, g->v2_deadline_ms, now_ms));
    if (querier_due(g->group_on, g->group_deadline_ms, now_ms))
    {
        g->group_on = EMBED_FALSE;
        g->exclude = EMBED_FALSE;
    }
    embed_u8 i = 0u;
    while (i < g->nsrc)
    {
        QuerierSource *const s = &g->source[i];
        if (querier_due(s->on, s->deadline_ms, now_ms))
        {
            s->on = EMBED_FALSE;
            s->rtx = 0u;
        }
        if (!s->on && !g->exclude)
        {
            querier_source_end(g, i);
        }
        else
        {
            i++;
        }
    }
    if (!g->exclude && g->nsrc == 0u)
    {
        g->ip_version = 0u;
    }
}

// RFC 9776 sec 4.1.1 and sec 4.1.7, RFC 9777 sec 5.1.3 and sec 5.1.9: a value below @p top is itself. A larger one is
// "(mant | 0x10) << (exp + 3)", with a mantissa of @p bits bits. One that is not exact gets "the next lower value".
static embed_u32 querier_code(embed_u32 value, embed_u32 top, embed_u32 bits)
{
    if (value < top)
    {
        return value;
    }
    const embed_u32 most = (2u << bits) - 1u;
    embed_u32 exp = 0u;
    while (exp < 7u && (value >> (exp + 3u)) > most)
    {
        exp++;
    }
    const embed_u32 mant = value >> (exp + 3u);
    return top | (exp << bits) | (((mant > most) ? most : mant) & (most >> 1));
}

// One Query into the message region. @p owed is a part of a round for the group @p g, or 0 for a General Query.
//
// RFC 9776 sec 7.3.1: "When in IGMPv1 mode, routers MUST send Periodic Queries with a Max Resp Code of 0 and truncated
// at the Group Address field (i.e., 8 bytes long)". "When in IGMPv2 mode, routers MUST send Periodic Queries truncated
// at the Group Address field (i.e., 8 bytes long)". RFC 9776 sec 4.1.10: "When sending a Query, an IGMPv3
// implementation MUST NOT include additional octets beyond the fields described here."
// RFC 9776 sec 7.3.1: "If any older versions of IGMP are present on routers, the querier MUST use the lowest version of
// IGMP present on the network."
// RFC 9776 sec 7.3.1: "They also MUST fill in the Max Response Time in the Max Resp Code field, i.e., the exponential
// algorithm described in Section 4.1.1 is not used."
// RFC 9777 sec 5.1.12: "When sending a Query, an MLDv2 implementation MUST NOT include additional octets beyond the
// fields described above."
// RFC 9777 sec 8.3.1: "If an MLDv1 router is present on the link, the Querier MUST use the lowest version of MLD
// present on the network."
// RFC 9777 sec 8.3.1: "When in MLDv1 mode, the Querier MUST send periodic General Queries truncated at the Multicast
// Address field (i.e., 24 bytes long) and SHOULD also warn about receiving an MLDv2 Query (such warnings MUST be
// rate-limited)."
// RFC 9777 sec 8.3.1: "The Querier MUST also fill in the Maximum Response Delay in the Maximum Response Code field,
// i.e., the exponential algorithm described in Section 5.1.3 is not used."
static void querier_write(embed_u8 *work, const QuerierLink *l, QuerierGroupFields *g, embed_u8 owed, embed_u32 now_ms)
{
    QuerierQuery *const out = &QUERIER_IO(work)->query_out;
    embed_u8 *const msg = work + IDEMIP_QUERIER_OFF_MSG;
    const embed_bool six = (embed_bool)(out->ip_version == 6u);
    const embed_word width = querier_width(out->ip_version);
    const embed_u32 response = (owed != 0u) ? IDEMIP_QUERIER_LMQI_MS : l->response_ms;
    mmgr_buf_zero(msg, IDEMIP_QUERIER_MSG_BYTES);
    const embed_word group_at = six ? QUERIER_MLD_OFF_GROUP : QUERIER_IGMP_OFF_GROUP;
    embed_u8 *const tail = msg + group_at + width;
    embed_u16 count = 0u;
    embed_bool suppress = EMBED_FALSE;
    if (owed != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + group_at, .src = g->addr, .bytes = width);
        suppress = (embed_bool)(owed == QUERIER_OWED_LONG ||
                                (owed == QUERIER_OWED_GROUP &&
                                 querier_left(g->group_on, g->group_deadline_ms, now_ms) > querier_lmqt(l)));
        for (embed_u8 i = 0u; i < g->nsrc && owed != QUERIER_OWED_GROUP; i++)
        {
            QuerierSource *const s = &g->source[i];
            const embed_bool is_long = (embed_bool)(querier_left(s->on, s->deadline_ms, now_ms) > querier_lmqt(l));
            if (s->rtx != 0u && is_long == (embed_bool)(owed == QUERIER_OWED_LONG))
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tail + QUERIER_TAIL + (count * width), .src = s->addr,
                           .bytes = width);
                s->rtx--;
                count++;
            }
        }
    }
    if (six)
    {
        msg[0] = (embed_u8)QUERIER_MLD_QUERY;
        const embed_u32 code =
            (l->version != 0u) ? ((response < 0xFFFFu) ? response : 0xFFFFu) : querier_code(response, 0x8000u, 12u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + QUERIER_MLD_OFF_CODE, .val = code,
                   .width = MMGR_ENDIAN_16);
    }
    else
    {
        msg[QUERIER_OFF_TYPE] = (embed_u8)QUERIER_IGMP_QUERY;
        const embed_u32 tenths = response / QUERIER_IGMP_UNIT_MS;
        const embed_u32 code = (l->version == 1u)   ? 0u
                               : (l->version == 2u) ? ((tenths < 255u) ? tenths : 255u)
                                                    : querier_code(tenths, QUERIER_CODE_EXP, 4u);
        msg[QUERIER_IGMP_OFF_CODE] = (embed_u8)code;
    }
    // Explicit casts narrow the length, which IDEMIP_QUERIER_MSG_BYTES bounds, and a code of eight bits.
    out->len = (embed_u16)(group_at + width);
    if (l->version == 0u)
    {
        tail[QUERIER_OFF_FLAGS] = (embed_u8)((suppress ? QUERIER_S_FLAG : 0u) | l->robustness);
        tail[QUERIER_OFF_QQIC] = (embed_u8)querier_code(l->interval_ms / 1000u, QUERIER_CODE_EXP, 4u);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = tail + QUERIER_OFF_NSRC, .val = count,
                   .width = MMGR_ENDIAN_16);
        out->len = (embed_u16)(out->len + QUERIER_TAIL + (count * width));
    }
    if (!six)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + QUERIER_OFF_CKSUM, .val = idemip_cksum(msg, out->len),
                   .width = MMGR_ENDIAN_16);
    }
    out->msg = msg;
    out->group = (owed != 0u) ? g->addr : EMBED_NULL;
}

// The parts of the round that is due. An older router has the Group Specific Query of IGMPv2 and MLDv1 alone. In
// IGMPv1 no message of a host asks for a Query.
static embed_u8 querier_round(const QuerierGroupFields *g, const QuerierLink *l, embed_u32 now_ms)
{
    embed_u8 owed = (g->rtx != 0u) ? (embed_u8)QUERIER_OWED_GROUP : 0u;
    for (embed_u8 i = 0u; i < g->nsrc && l->version == 0u; i++)
    {
        const QuerierSource *const s = &g->source[i];
        if (s->rtx != 0u)
        {
            const embed_bool is_long = (embed_bool)(querier_left(s->on, s->deadline_ms, now_ms) > querier_lmqt(l));
            owed |= (embed_u8)(is_long ? QUERIER_OWED_LONG : QUERIER_OWED_SHORT);
        }
    }
    return owed;
}

// The next specific Query of a group. False where none is due.
static embed_bool querier_specific(embed_u8 *work, QuerierGroupFields *g, embed_u32 now_ms)
{
    const QuerierLink *const l = querier_link(work, g->ip_version, g->netif);
    if (l->other || !querier_due(g->rtx_on, g->rtx_deadline_ms, now_ms))
    {
        g->rtx_on = (embed_bool)(g->rtx_on && !l->other);
        return EMBED_FALSE;
    }
    if (g->owed == 0u)
    {
        g->owed = querier_round(g, l, now_ms);
        if (g->owed == 0u)
        {
            g->rtx_on = EMBED_FALSE;
            return EMBED_FALSE;
        }
    }
    const embed_u8 part = (embed_u8)(g->owed & (0u - g->owed)); // the lowest bit that is set
    g->owed = (embed_u8)(g->owed & ~part);
    QUERIER_IO(work)->query_out = (QuerierQuery){.netif = g->netif, .ip_version = g->ip_version};
    querier_write(work, l, g, part, now_ms);
    g->rtx = (embed_u8)(g->rtx - ((part == QUERIER_OWED_GROUP) ? 1u : 0u));
    if (g->owed == 0u)
    {
        g->rtx_deadline_ms = now_ms + IDEMIP_QUERIER_LMQI_MS;
    }
    return EMBED_TRUE;
}

// RFC 9776 sec 6.6.2: "After its Other-Querier-Present Timer expires, it should begin sending General Queries."
// RFC 9776 sec 8.6: "The Startup Query Interval is the interval between General Queries sent by a Querier on startup.
// Default: 1/4 times [Query Interval]."
static embed_bool querier_general(embed_u8 *work, embed_u8 ip_version, embed_u8 netif, embed_u32 now_ms)
{
    QuerierLink *const l = querier_link(work, ip_version, netif);
    if (querier_due(l->other, l->other_deadline_ms, now_ms))
    {
        l->other = EMBED_FALSE;
        l->interval_ms = l->own_interval_ms;
        l->general_deadline_ms = now_ms;
    }
    if (l->other || !querier_due(l->on, l->general_deadline_ms, now_ms))
    {
        return EMBED_FALSE;
    }
    l->startup = (embed_u8)(l->startup - ((l->startup != 0u) ? 1u : 0u));
    l->general_deadline_ms = now_ms + ((l->startup != 0u) ? (l->interval_ms >> 2) : l->interval_ms);
    QUERIER_IO(work)->query_out = (QuerierQuery){.netif = netif, .ip_version = ip_version};
    querier_write(work, l, EMBED_NULL, 0u, now_ms);
    return EMBED_TRUE;
}

// The Query that waits goes out, behind the Router Alert of its protocol. BUSY keeps it for the next tick. One with no
// path ends, and the next interval makes another.
//
// RFC 9776 sec 4: "Every IGMP message described in this document is sent with an IP Time-to-Live of 1, IP Precedence of
// Internetwork Control (e.g., Type of Service 0xc0), and carries an IP Router Alert option".
// RFC 9777 sec 5: "All MLDv2 messages described in this document MUST be sent with a link-local IPv6 Source Address, an
// IPv6 Hop Limit of 1, and an IPv6 Router Alert option".
static embed_bool querier_send(embed_u8 *work, embed_u32 now_ms)
{
    QuerierCtx *const ctx = QUERIER_CTX(work);
    embed_u8 *const msg = work + IDEMIP_QUERIER_OFF_MSG;
    embed_u8 own[IDEMIP_QUERIER_ADDR_LEN];
    if (ctx->held_len == 0u)
    {
        return EMBED_TRUE;
    }
    if (!querier_own(work, ctx->held_version, ctx->held_netif, now_ms, own))
    {
        ctx->held_len = 0u;
        return EMBED_TRUE;
    }
    OutputIo *const send = IDEMIP_OUTPUT_IO(ctx->units.output);
#if IDEMIP_ENABLE_IPV4
    static const embed_u8 alert4[IDEMIP_IGMP_RA_LEN] = {(embed_u8)IDEMIP_IGMP_RA_TYPE, (embed_u8)IDEMIP_IGMP_RA_LEN, 0u,
                                                        0u};
    if (ctx->held_version == 4u)
    {
        // Explicit casts narrow the reads to their width.
        send->send4_args = (OutputSend4Args){
            .payload = msg,
            .options = alert4,
            .dst = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ctx->held_dst, .width = MMGR_ENDIAN_32),
            .src = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = own, .width = MMGR_ENDIAN_32),
            .payload_len = ctx->held_len,
            .options_len = EMBED_SIZEOF(alert4),
            .proto = IDEMIP_IGMP_IP_PROTO,
            .tos = IDEMIP_IGMP_TOS,
            .ttl = IDEMIP_IGMP_TTL,
            .netif = ctx->held_netif};
        Output.send4(ctx->units.output);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 alert6[IDEMIP_IP6_EXT_UNIT] = {
        IDEMIP_IP6_NH_ICMPV6, 0u, IDEMIP_IP6_OPT_ROUTER_ALERT, IDEMIP_IP6_OPT_ROUTER_ALERT_LEN, 0u, 0u,
        IDEMIP_IP6_OPT_PADN,  0u};
    if (ctx->held_version == 6u)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
                   .val = idemip_icmp6_cksum_compute(msg, ctx->held_len, own, ctx->held_dst), .width = MMGR_ENDIAN_16);
        send->send6_args = (OutputSend6Args){.payload = msg,
                                             .ext = alert6,
                                             .dst = ctx->held_dst,
                                             .src = own,
                                             .payload_len = ctx->held_len,
                                             .ext_len = EMBED_SIZEOF(alert6),
                                             .ext_type = IDEMIP_IP6_NH_HOPOPT,
                                             .proto = IDEMIP_IP6_NH_ICMPV6,
                                             .netif = ctx->held_netif,
                                             .hop_limit = 1u};
        Output.send6(ctx->units.output);
    }
#endif
    if (send->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    ctx->held_len = 0u;
    return EMBED_TRUE;
}

// The Query of this tick, for the send path. A General Query goes to each node of the link, and another one to its
// group.
//
// RFC 9776 sec 4.1.12: "In IGMPv3, General Queries are sent with an IP destination address of 224.0.0.1, the
// all-systems multicast address. Group Specific and Group-and-Source Specific Queries are sent with an IP destination
// address equal to the multicast address of interest."
static void querier_hold(embed_u8 *work, embed_u32 now_ms)
{
    QuerierCtx *const ctx = QUERIER_CTX(work);
    const QuerierQuery *const out = &QUERIER_IO(work)->query_out;
    if (ctx->units.output == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *const all = (out->ip_version == 6u) ? g_querier_all_nodes : g_querier_all_systems;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->held_dst, .src = (out->group != EMBED_NULL) ? out->group : all,
               .bytes = querier_width(out->ip_version));
    ctx->held_len = out->len;
    ctx->held_netif = out->netif;
    ctx->held_version = out->ip_version;
    (void)querier_send(work, now_ms);
}

void idemip_querier_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QuerierIo *const io = QUERIER_IO(work);
    const embed_u32 now = io->tick_args.now_ms;
    io->query_out = (QuerierQuery){0};
    io->status = IDEMIP_ERR;
    if (QUERIER_CTX(work)->ready != QUERIER_READY)
    {
        return;
    }
    if (!querier_send(work, now))
    {
        io->status = IDEMIP_BUSY; // the message region has a Query that finds no place
        return;
    }
    io->status = IDEMIP_OK;
    for (embed_u8 i = 0u; i < IDEMIP_QUERIER_GROUPS; i++)
    {
        if (QUERIER_GROUP_AT(work, i)->ip_version != 0u)
        {
            querier_age(QUERIER_GROUP_AT(work, i), now);
        }
    }
    for (embed_u8 i = 0u; i < IDEMIP_NETIF_COUNT; i++)
    {
        if (querier_general(work, 4u, i, now) || querier_general(work, 6u, i, now))
        {
            querier_hold(work, now);
            return;
        }
    }
    for (embed_u8 i = 0u; i < IDEMIP_QUERIER_GROUPS; i++)
    {
        if (QUERIER_GROUP_AT(work, i)->ip_version != 0u && querier_specific(work, QUERIER_GROUP_AT(work, i), now))
        {
            querier_hold(work, now);
            return;
        }
    }
    io->status = IDEMIP_BUSY;
}

static embed_u32 querier_sooner(embed_u32 until, embed_bool on, embed_u32 deadline_ms, embed_u32 now_ms)
{
    const embed_u32 left = querier_left(on, deadline_ms, now_ms);
    return (on && left < until) ? left : until;
}

void idemip_querier_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QuerierIo *const io = QUERIER_IO(work);
    const embed_u32 now = io->tick_args.now_ms;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    io->status = IDEMIP_ERR;
    if (QUERIER_CTX(work)->ready != QUERIER_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    embed_u32 until = (QUERIER_CTX(work)->held_len != 0u) ? 0u : IDEMIP_TIMEOUT_FOREVER;
    for (embed_u8 i = 0u; i < 2u * IDEMIP_NETIF_COUNT; i++)
    {
        const QuerierLink *const l = querier_link(work, ((i & 1u) != 0u) ? 6u : 4u, (embed_u8)(i >> 1));
        until = querier_sooner(until, l->other, l->other_deadline_ms, now);
        until = querier_sooner(until, (embed_bool)(l->on && !l->other), l->general_deadline_ms, now);
    }
    for (embed_u8 i = 0u; i < IDEMIP_QUERIER_GROUPS; i++)
    {
        const QuerierGroupFields *const g = QUERIER_GROUP_AT(work, i);
        for (embed_u8 s = 0u; s < g->nsrc && g->ip_version != 0u; s++)
        {
            until = querier_sooner(until, g->source[s].on, g->source[s].deadline_ms, now);
        }
        const embed_bool used = (embed_bool)(g->ip_version != 0u);
        until = querier_sooner(until, (embed_bool)(used && g->group_on), g->group_deadline_ms, now);
        until = querier_sooner(until, (embed_bool)(used && g->rtx_on), g->rtx_deadline_ms, now);
        until = querier_sooner(until, (embed_bool)(used && g->v1_on), g->v1_deadline_ms, now);
        until = querier_sooner(until, (embed_bool)(used && g->v2_on), g->v2_deadline_ms, now);
    }
    io->until_ms = until;
}

// RFC 9776 sec 6.3, Table 7: "Suggest to forward traffic from source." In INCLUDE that is a source with a timer. In
// EXCLUDE it is each one but the records with no timer.
void idemip_querier_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    QuerierIo *const io = QUERIER_IO(work);
    const QuerierFindArgs *const a = &io->find_args;
    io->status = IDEMIP_ERR;
    io->view = (QuerierView){0};
    if (!querier_ready(work, a->ip_version, a->netif) || a->group == EMBED_NULL || a->source == EMBED_NULL)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_u8 at = querier_group_of(work, a->ip_version, a->netif, a->group);
    if (at == QUERIER_NONE)
    {
        return;
    }
    const QuerierGroupFields *const g = QUERIER_GROUP_AT(work, at);
    const embed_u8 s = querier_source_of(g, a->source);
    // A timer that ended counts from then on, and the next tick takes its record away.
    io->view.group_ms = querier_left(g->group_on, g->group_deadline_ms, a->now_ms);
    io->view.exclude = (embed_bool)(g->exclude && io->view.group_ms != 0u);
    io->view.held = (embed_bool)(s != QUERIER_NONE);
    if (io->view.held)
    {
        io->view.source_ms = querier_left(g->source[s].on, g->source[s].deadline_ms, a->now_ms);
    }
    io->view.forward = (embed_bool)(io->view.source_ms != 0u || (io->view.exclude && !io->view.held));
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_QUERIER
