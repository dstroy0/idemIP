// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ndp.c
 * @brief Neighbor Discovery and address configuration of one interface: RFC 4861 and RFC 4862.
 *
 * A row has one address from its first test to its end. The lifetimes of an address that a prefix gave are with slaac,
 * and those of an address that the caller gave are with netif. Each message goes through output.
 */

#include "src/nd/ndp.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP

#include "src/core/output.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6.h"
#include "src/mld/mld6.h"
#include "src/ms.h"
#include "src/nd/dnssl.h"
#include "src/nd/iid.h"
#include "src/nd/nat64.h"
#include "src/nd/nd6.h"
#include "src/nd/pd_preferred.h"
#include "src/nd/ra.h"
#include "src/nd/rdnss.h"
#include "src/nd/slaac.h"
#include "src/netif/netif.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define NDP_READY 0x4E445031u
// No row.
#define NDP_NONE 0xFFu
// RFC 4861 sec 4.6.2: "A value of all one bits (0xffffffff) represents infinity."
#define NDP_INFINITE 0xFFFFFFFFu
// RFC 4291 sec 2.5.1 has 64 bits for the identifier, and so for the prefix.
#define NDP_PREFIX_BITS 64u
#define NDP_PREFIX_LEN 8u
#define NDP_LLADDR_OPT_LEN 8u
#define NDP_NONCE_OPT_LEN 8u
#if IDEMIP_RUNS_NAT64_DNS
// The first query waits for the Router Advertisement, which can have the prefixes.
#define NDP_NAT64_DELAY_MS 1000u
// How often this unit looks for the answer while the question is out.
#define NDP_NAT64_LOOK_MS 100u
#define NDP_MS_PER_S 1000u
#endif

// Where an address came from.
EMBED_ENUM_BYTE(NdpKind,
                NDP_LINK_LOCAL = 0, // RFC 4862 sec 5.3
                NDP_STABLE,         // a prefix, with the identifier of RFC 7217 or of RFC 2464
                NDP_TEMPORARY,      // a prefix, with the identifier of RFC 8981
                NDP_GIVEN,          // the caller
                NDP_SUBNET,         // a subnet of this router
);

// What a row is.
EMBED_ENUM_BYTE(NdpState,
                NDP_FREE = 0,  // no address
                NDP_TENTATIVE, // the address is in its test
                NDP_ASSIGNED,  // the address is the one of this interface
                NDP_WAIT,      // the address was a duplicate, and the next identifier has its time
                NDP_FAILED,    // each identifier was a duplicate. The row stays, so the prefix gets no new try
);

#define NDP_JOINED 0x01u     // this node is in the solicited-node group of the address
#define NDP_ANYCAST 0x02u    // the address is an anycast one
#define NDP_OPTIMISTIC 0x04u // the address is in use during its test (RFC 4429)

// at_ms is the time of the two lifetimes, and in NDP_WAIT the time of the next try.
typedef struct
{
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u32 at_ms;
    embed_u32 valid_s;
    embed_u32 preferred_s;
    NdpKind kind;
    NdpState state;
    embed_u8 counter; // the DAD_Counter of RFC 7217 sec 5
    embed_u8 flags;
} NdpRow;

// One message that waits. It goes at at_ms or after it. The message of a row ends with the row.
typedef struct
{
    embed_u8 src[IDEMIP_IP6_ADDR_LEN];
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    embed_u8 msg[IDEMIP_ICMP6_NA_HDR_LEN + NDP_LLADDR_OPT_LEN];
    embed_u32 at_ms;
    embed_u8 len;
    embed_u8 row;
    embed_bool used;
    embed_u8 pad;
} NdpOwed;

typedef struct
{
    NdpBindArgs cfg;
    embed_u32 ready;
    embed_u32 now_ms;  // the clock of the call that runs
    embed_u32 pool[2]; // the state of the random words
    embed_u8 starts;   // NdpIo::runs of the last start
    embed_bool up;     // the interface has its addresses
    embed_bool linked;
    embed_bool disabled; // RFC 4862 sec 5.4.5
#if IDEMIP_ENABLE_ND6_ROUTER
    embed_bool routers;   // this node is in the group of the routers
    embed_u16 advert_len; // the octets of the Router Advertisement that waits, or 0
#endif
#if IDEMIP_RUNS_NAT64_DNS
    embed_u32 ask_ms; // the time of the next look at the query for the NAT64 prefixes
    embed_bool renew; // the query goes even with prefixes of the last one in the list
#endif
} NdpCtx;

IDEMIP_ASSERT_REGION(IDEMIP_NDP_OFF_CTX, EMBED_SIZEOF(NdpCtx), IDEMIP_NDP_OFF_ROWS, "ndp's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(NdpRow) == (1u << IDEMIP_NDP_ROW_ENTRY_SHIFT),
                    "a row of ndp must be 1 << IDEMIP_NDP_ROW_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(NdpOwed) == IDEMIP_NDP_OWED_BYTES,
                    "a message of ndp must be IDEMIP_NDP_OWED_BYTES wide");
EMBED_STATIC_ASSERT(IDEMIP_NDP_OFF_END <= IDEMIP_NDP_BORROW,
                    "IDEMIP_NDP_BORROW is short of the map - raise IDEMIP_NDP_CTX_BYTES");
EMBED_STATIC_ASSERT(IDEMIP_IP6_ADDRESSES < NDP_NONE, "a row has an index of one octet, and 255 names none");
EMBED_STATIC_ASSERT(IDEMIP_DAD_NONCE_LEN == NDP_NONCE_OPT_LEN - 2u,
                    "RFC 3971 sec 5.3.2 has the nonce fill its option, and this unit builds one of 8 octets");
EMBED_STATIC_ASSERT(IDEMIP_IID_IDGEN_DELAY_MS < 0xFFFFu && IDEMIP_ND6_MAX_ANYCAST_DELAY_MS < 0xFFFFu,
                    "a delay is drawn from 16 random bits");

#define NDP_IO(w) IDEMIP_NDP_IO(w)
#define NDP_CTX(w) ((NdpCtx *)(void *)((w) + IDEMIP_NDP_OFF_CTX))
#define NDP_ROW_AT(w, i)                                                                                               \
    ((NdpRow *)(void *)((w) + IDEMIP_NDP_OFF_ROWS + ((embed_word)(i) << IDEMIP_NDP_ROW_ENTRY_SHIFT)))
#define NDP_OWED_AT(w, i) ((NdpOwed *)(void *)((w) + IDEMIP_NDP_OFF_OWED + ((embed_word)(i) * IDEMIP_NDP_OWED_BYTES)))
#define NDP_STATE_BYTES ((embed_word)IDEMIP_NDP_OFF_END - (embed_word)IDEMIP_NDP_OFF_CTX)
#define NDP_ROWS ((embed_u8)IDEMIP_IP6_ADDRESSES)

static const embed_u8 g_ndp_unspecified[IDEMIP_IP6_ADDR_LEN] = {0u};
static const embed_u8 g_ndp_link_local[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u};
static const embed_u8 g_ndp_all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [IDEMIP_IP6_ADDR_LEN - 1u] = 1u};
static const embed_u8 g_ndp_all_routers[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [IDEMIP_IP6_ADDR_LEN - 1u] = 2u};

// --- the call ------------------------------------------------------------------

static void ndp_copy(embed_u8 *out, const embed_u8 *addr)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = addr, .bytes = IDEMIP_IP6_ADDR_LEN);
}

static embed_bool ndp_same(const embed_u8 *one, const embed_u8 *other)
{
    return idemip_bytes_eq(one, other, IDEMIP_IP6_ADDR_LEN);
}

// The next random word. Each call gives one word, and a call can need more than one, so the pool makes them from it.
static embed_u32 ndp_random(embed_u8 *work)
{
    embed_u32 *const pool = NDP_CTX(work)->pool;
    pool[0] += 0x9E3779B9u;
    embed_u32 word = pool[0] ^ pool[1];
    word = (word ^ (word >> 16)) * 0x85EBCA6Bu;
    word = (word ^ (word >> 13)) * 0xC2B2AE35u;
    word ^= word >> 16;
    pool[1] = ((pool[1] << 7) | (pool[1] >> 25)) ^ word;
    return word;
}

// A time between 0 and @p most_ms.
static embed_u32 ndp_draw(embed_u8 *work, embed_u32 most_ms)
{
    return ((ndp_random(work) & 0xFFFFu) * (most_ms + 1u)) >> 16;
}

static embed_bool ndp_begin(embed_u8 *work, embed_u32 now_ms, embed_u32 rand)
{
    NdpCtx *const ctx = NDP_CTX(work);
    NDP_IO(work)->status = IDEMIP_ERR;
    if (ctx->ready != NDP_READY || ctx->cfg.netif == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ctx->now_ms = now_ms;
    ctx->pool[1] ^= rand;
    return EMBED_TRUE;
}

static void ndp_tell(embed_u8 *work, embed_u16 event)
{
    NdpIo *const io = NDP_IO(work);
    io->events |= event;
    io->delegates = (embed_u8)(io->delegates + (((event & IDEMIP_NDP_EV_DELEGATE) != 0u) ? 1u : 0u));
}

// --- the units -----------------------------------------------------------------

static const NetifIo *ndp_interface(embed_u8 *work)
{
    embed_u8 *const netif = NDP_CTX(work)->cfg.netif;
    IDEMIP_NETIF_IO(netif)->if_args.index = NDP_CTX(work)->cfg.index;
    Netif.get(netif);
    return IDEMIP_NETIF_IO(netif);
}

static Nd6Io *ndp_cache(embed_u8 *work)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(NDP_CTX(work)->cfg.nd6);
    nd->tick_args = (Nd6TickArgs){.now_ms = NDP_CTX(work)->now_ms, .rand = ndp_random(work)};
    return nd;
}

static SlaacIo *ndp_slaac(embed_u8 *work)
{
    return IDEMIP_SLAAC_IO(NDP_CTX(work)->cfg.slaac);
}

// --- the rows --------------------------------------------------------------------

static embed_bool ndp_active(const NdpRow *row)
{
    return (embed_bool)(row->state == NDP_TENTATIVE || row->state == NDP_ASSIGNED);
}

// The row has its lifetimes itself, and slaac does not know its address.
static embed_bool ndp_timed(const NdpRow *row)
{
    return (embed_bool)(row->kind == NDP_GIVEN || row->kind == NDP_SUBNET);
}

static embed_u8 ndp_find(embed_u8 *work, const embed_u8 *addr)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (ndp_active(row) && ndp_same(row->addr, addr))
        {
            return i;
        }
    }
    return NDP_NONE;
}

// A row with no address and no group.
static embed_u8 ndp_spare(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (row->state == NDP_FREE && (row->flags & NDP_JOINED) == 0u)
        {
            return i;
        }
    }
    return NDP_NONE;
}

// The stable row of a prefix.
static embed_u8 ndp_stable(embed_u8 *work, const embed_u8 *prefix)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (row->state != NDP_FREE && row->kind == NDP_STABLE && idemip_bytes_eq(row->addr, prefix, NDP_PREFIX_LEN))
        {
            return i;
        }
    }
    return NDP_NONE;
}

// What is left of a lifetime after @p spent_ms. A part of a second counts as one.
static embed_u32 ndp_left(embed_u32 life_s, embed_u32 spent_ms)
{
    const embed_u32 spent_s = (spent_ms / 1000u) + ((spent_ms % 1000u != 0u) ? 1u : 0u);
    if (life_s == NDP_INFINITE)
    {
        return life_s;
    }
    return (life_s > spent_s) ? life_s - spent_s : 0u;
}

// The address of a row, in the interface table. RFC 4862 sec 5.4: a tentative address "is not considered 'assigned to
// an interface' in the traditional sense". One of a prefix has no end there, since slaac has its lifetimes.
// RFC 4429 sec 3.3: "The address MUST be flagged as 'Optimistic'."
static IdemIpStatus ndp_show(embed_u8 *work, embed_u8 index)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    const NdpRow *const row = NDP_ROW_AT(work, index);
    NetifIo *const nf = IDEMIP_NETIF_IO(ctx->cfg.netif);
    NetifAddr6Args args = {.addr = row->addr,
                           .preferred_s = NDP_INFINITE,
                           .valid_s = NDP_INFINITE,
                           .state = IDEMIP_NETIF_ADDR6_PREFERRED,
                           .index = ctx->cfg.index,
                           .temporary = (embed_bool)(row->kind == NDP_TEMPORARY)};
    if (ndp_timed(row))
    {
        args.valid_s = ndp_left(row->valid_s, ctx->now_ms - row->at_ms);
        args.preferred_s = ndp_left(row->preferred_s, ctx->now_ms - row->at_ms);
        args.state = (args.preferred_s != 0u) ? IDEMIP_NETIF_ADDR6_PREFERRED : IDEMIP_NETIF_ADDR6_DEPRECATED;
    }
    else if (row->state == NDP_ASSIGNED)
    {
        SlaacIo *const slaac = ndp_slaac(work);
        slaac->addr_args.addr = row->addr;
        Slaac.find(ctx->cfg.slaac);
        const embed_bool old = (embed_bool)(slaac->state == IDEMIP_SLAAC_ADDR_DEPRECATED);
        args.state = old ? IDEMIP_NETIF_ADDR6_DEPRECATED : IDEMIP_NETIF_ADDR6_PREFERRED;
    }
    if (row->state == NDP_TENTATIVE)
    {
        const embed_bool used = (embed_bool)((row->flags & NDP_OPTIMISTIC) != 0u);
        args.state = used ? IDEMIP_NETIF_ADDR6_OPTIMISTIC : IDEMIP_NETIF_ADDR6_TENTATIVE;
    }
    nf->now_ms = ctx->now_ms;
    nf->addr6_args = args;
    NetifAddr6.add(ctx->cfg.netif);
    return nf->status;
}

// The row of the link-local address, after its test.
// RFC 4429 sec 3.2: "A node MUST NOT send a Router Solicitation with a SLLAO from an Optimistic Address."
// RFC 4429 sec 3.2: "Router Solicitations SHOULD be sent from a non-Optimistic or the Unspecified Address".
static embed_u8 ndp_own(embed_u8 *work)
{
    embed_u8 own = NDP_NONE;
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        own = (row->kind == NDP_LINK_LOCAL && row->state == NDP_ASSIGNED) ? i : own;
    }
    return own;
}

// --- the groups ------------------------------------------------------------------

// Join a group, or leave it. False where its Report waits.
static embed_bool ndp_member(embed_u8 *work, const embed_u8 *group, embed_bool join)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    if (ctx->cfg.mld6 == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    Mld6Io *const ml = IDEMIP_MLD6_IO(ctx->cfg.mld6);
    ml->group_args =
        (Mld6GroupArgs){.group = group, .now_ms = ctx->now_ms, .rand = ndp_random(work), .netif = ctx->cfg.index};
    if (join)
    {
        Mld6.join(ctx->cfg.mld6);
    }
    else
    {
        Mld6.leave(ctx->cfg.mld6);
    }
    return (embed_bool)(ml->status != IDEMIP_BUSY);
}

// RFC 4862 sec 5.4.2 has the node join the solicited-node group before the first solicitation, so one whose Report
// waits for the ring waits too. A call for a group that the node is in changes nothing, and it is BUSY as long as a
// Report waits. False where that is so.
//
// RFC 4861 sec 7.2.1: "When a multicast-capable interface becomes enabled, the node MUST join the all-nodes multicast
// address on that interface, as well as the solicited-node multicast address corresponding to each of the IP addresses
// assigned to the interface."
static embed_bool ndp_join(embed_u8 *work, embed_u8 index)
{
    NdpRow *const row = NDP_ROW_AT(work, index);
    embed_u8 group[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(group, row->addr);
    if (!ndp_member(work, group, EMBED_TRUE))
    {
        return EMBED_FALSE;
    }
    row->flags |= NDP_JOINED;
    return EMBED_TRUE;
}

// A row that has no address leaves its group, if no other address has the same group. False where a message waits.
//
// RFC 4861 sec 7.2.1: "a node MUST NOT leave the solicited-node multicast group until all assigned addresses
// corresponding to that multicast address have been removed."
static embed_bool ndp_leave(embed_u8 *work, embed_u8 index)
{
    NdpRow *const row = NDP_ROW_AT(work, index);
    embed_u8 group[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(group, row->addr);
    embed_bool shared = EMBED_FALSE;
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const other = NDP_ROW_AT(work, i);
        embed_u8 theirs[IDEMIP_IP6_ADDR_LEN];
        idemip_ip6_addr_solicited(theirs, other->addr);
        shared = (embed_bool)(shared || (i != index && ndp_active(other) && (other->flags & NDP_JOINED) != 0u &&
                                         ndp_same(theirs, group)));
    }
    if (!shared && !ndp_member(work, group, EMBED_FALSE))
    {
        return EMBED_FALSE;
    }
    row->flags &= (embed_u8)~NDP_JOINED;
    return EMBED_TRUE;
}

// True where the group of a row is not what its state has: 1 for a join that is due, and 2 for a leave.
//
// RFC 4861 sec 7.2.1: "In such cases the node MUST join and leave the solicited-node multicast address corresponding to
// the new and old addresses, respectively."
static embed_u8 ndp_group_due(const NdpRow *row)
{
    const embed_bool joined = (embed_bool)((row->flags & NDP_JOINED) != 0u);
    if (row->state == NDP_ASSIGNED && !joined)
    {
        return 1u;
    }
    return (joined && !ndp_active(row)) ? 2u : 0u;
}

// RFC 4861 sec 6.2.2: "A router MUST join the all-routers multicast address on an advertising interface." True where
// that is not what the interface has.
//
// RFC 4861 sec 6.2.5: "the system SHOULD also depart from the all-routers IP multicast group on all interfaces on which
// the router supports IP multicast"
static embed_bool ndp_routers_due(embed_u8 *work)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    const NdpCtx *const ctx = NDP_CTX(work);
    const embed_bool wanted =
        (embed_bool)(ctx->cfg.ra != EMBED_NULL && ctx->up && IDEMIP_RA_IO(ctx->cfg.ra)->state != IDEMIP_RA_IDLE);
    return (embed_bool)(wanted != ctx->routers);
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// RFC 7084 sec 4.2: "The IPv6 CE router MUST generate a link-local address and finish Duplicate Address Detection
// according to [RFC4862] prior to sending any Router Solicitations on the interface."
//
// RFC 7084 sec 4.2: "The source address used in the subsequent Router Solicitation MUST be the link-local address on
// the WAN interface."
static embed_bool ndp_routers(embed_u8 *work)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    NdpCtx *const ctx = NDP_CTX(work);
    if (ndp_routers_due(work) && ndp_member(work, g_ndp_all_routers, (embed_bool)!ctx->routers))
    {
        ctx->routers = (embed_bool)!ctx->routers;
        return EMBED_TRUE;
    }
#else
    (void)work;
#endif
    return EMBED_FALSE;
}

static embed_bool ndp_groups(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const embed_u8 due = ndp_group_due(NDP_ROW_AT(work, i));
        if (due != 0u && ((due == 1u) ? ndp_join(work, i) : ndp_leave(work, i)))
        {
            return EMBED_TRUE;
        }
    }
    return ndp_routers(work);
}

// --- the messages ------------------------------------------------------------------

static void ndp_option_mac(embed_u8 *work, NdpOwed *note, embed_u8 type)
{
    embed_u8 *const option = note->msg + note->len;
    option[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = type;
    option[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = option + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR,
               .src = ndp_interface(work)->hwaddr, .bytes = IDEMIP_MAC_LEN);
    note->len += NDP_LLADDR_OPT_LEN;
}

// RFC 4861 sec 7.1.1 and each section like it: "The IP Hop Limit field has a value of 255, i.e., the packet could not
// possibly have been forwarded by a router." So the destination is a neighbor, whatever the Prefix List says.
//
// RFC 8504 sec 5.4: "nodes MUST NOT employ IPv6 fragmentation for sending any of the following Neighbor Discovery and
// SEcure Neighbor Discovery messages: Neighbor Solicitation, Neighbor Advertisement, Router Solicitation, Router
// Advertisement, Redirect, or Certification Path Solicitation."
static IdemIpStatus ndp_give(embed_u8 *work, const embed_u8 *src, const embed_u8 *dst, const embed_u8 *msg,
                             embed_u16 len)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    out->now_ms = ctx->now_ms;
    out->send6_args = (OutputSend6Args){.payload = msg,
                                        .dst = dst,
                                        .src = src,
                                        .payload_len = len,
                                        .proto = IDEMIP_IP6_NH_ICMPV6,
                                        .netif = ctx->cfg.index,
                                        .hop_limit = IDEMIP_ICMP6_ND_HOP_LIMIT,
                                        .no_copy = EMBED_TRUE,
                                        .at_once = EMBED_TRUE,
                                        .neighbor = EMBED_TRUE};
    Output.send6(ctx->cfg.output);
    return out->status;
}

static IdemIpStatus ndp_send(embed_u8 *work, NdpOwed *note)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = note->msg + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = note->msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(note->msg, note->len, note->src, note->dst), .width = MMGR_ENDIAN_16);
    return ndp_give(work, note->src, note->dst, note->msg, note->len);
}

static embed_bool ndp_keep(embed_u8 *work, const NdpOwed *note)
{
    for (embed_u8 i = 0u; i < IDEMIP_NDP_OWED; i++)
    {
        NdpOwed *const owed = NDP_OWED_AT(work, i);
        if (!owed->used)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = owed, .src = note, .bytes = EMBED_SIZEOF(*owed));
            owed->used = EMBED_TRUE;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// A message now, or later where the ring is full. One with no place to wait is one that the link lost.
static void ndp_post(embed_u8 *work, NdpOwed *note)
{
    note->at_ms = NDP_CTX(work)->now_ms;
    if (ndp_send(work, note) == IDEMIP_BUSY)
    {
        (void)ndp_keep(work, note);
    }
}

// The first message that is due and that the ring takes.
static embed_bool ndp_owed(embed_u8 *work)
{
    const embed_u32 now_ms = NDP_CTX(work)->now_ms;
    for (embed_u8 i = 0u; i < IDEMIP_NDP_OWED; i++)
    {
        NdpOwed *const owed = NDP_OWED_AT(work, i);
        // A wait of zero is a time that is here.
        if (owed->used && ms.sooner(1u, now_ms, owed->at_ms) == 0u && ndp_send(work, owed) != IDEMIP_BUSY)
        {
            owed->used = EMBED_FALSE;
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// --- the messages of this router ---------------------------------------------------

#if IDEMIP_ENABLE_ND6_ROUTER

static RaIo *ndp_ra(embed_u8 *work)
{
    RaIo *const io = IDEMIP_RA_IO(NDP_CTX(work)->cfg.ra);
    io->time_args = (RaTimeArgs){.now_ms = NDP_CTX(work)->now_ms, .rand = ndp_random(work)};
    return io;
}

// A message of another node on the link, to ra.h. It has the checks of the Hop Limit too, which dispatch did.
static const RaIo *ndp_ra_hear(embed_u8 *work, const NdpInputArgs *args, void (*entry)(embed_u8 *work))
{
    RaIo *const io = ndp_ra(work);
    io->msg_args =
        (RaMsgArgs){.msg = args->msg, .len = args->len, .src = args->src, .hop_limit = IDEMIP_ICMP6_ND_HOP_LIMIT};
    entry(NDP_CTX(work)->cfg.ra);
    return io;
}

#endif

// RFC 4861 sec 6.2.4 has the first messages soon where the interface becomes an advertising one. An interface that does
// not advertise refuses the call.
static void ndp_ra_announce(embed_u8 *work)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    if (NDP_CTX(work)->cfg.ra != EMBED_NULL)
    {
        (void)ndp_ra(work);
        Ra.announce(NDP_CTX(work)->cfg.ra);
    }
#else
    (void)work;
#endif
}

static void ndp_variables(embed_u8 *work, const NdpInputArgs *args);

// The next Router Advertisement, where one is due and the ring takes it.
//
// RFC 7084 sec 4.3: "The IPv6 CE router MUST support router behavior according to Neighbor Discovery for IPv6
// [RFC4861]."
static embed_bool ndp_advertise(embed_u8 *work)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    NdpCtx *const ctx = NDP_CTX(work);
    const embed_u8 own = ndp_own(work);
    if (ctx->cfg.ra == EMBED_NULL || own == NDP_NONE)
    {
        return EMBED_FALSE;
    }
    embed_u8 *const ra = ctx->cfg.ra;
    embed_u8 *const msg = work + IDEMIP_NDP_OFF_ADVERT;
    const embed_u8 *const src = NDP_ROW_AT(work, own)->addr;
    RaIo *const io = ndp_ra(work);
    if (ctx->advert_len == 0u)
    {
        if (!io->owed)
        {
            Ra.tick(ra);
        }
        io->build_args = (RaBuildArgs){.out = msg, .src = src, .cap = IDEMIP_NDP_ADVERT_BYTES};
        Ra.build(ra);
        // Explicit cast narrows the length, which the room bounds.
        ctx->advert_len = (embed_u16)io->len;
        if (ctx->advert_len != 0u)
        {
            ndp_variables(work, &(NdpInputArgs){.msg = msg, .len = ctx->advert_len});
        }
    }
    if (ctx->advert_len == 0u || ndp_give(work, src, io->dst, msg, ctx->advert_len) == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    ctx->advert_len = 0u;
    return EMBED_TRUE;
#else
    (void)work;
    return EMBED_FALSE;
#endif
}

// A Neighbor Advertisement for a row. RFC 4861 sec 7.2.4: "The Target Address of the advertisement is copied from the
// Target Address of the solicitation."
//
// RFC 4861 sec 4.4: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.4: "This option MUST be included on link layers that have addresses when responding to multicast
// solicitations."
// RFC 4861 sec 4.4: "When responding to a unicast Neighbor Solicitation this option SHOULD be included."
// RFC 4861 sec 4.4: "The option MUST be included for multicast solicitations in order to avoid infinite Neighbor
// Solicitation 'recursion' when the peer node does not have a cache entry to return a Neighbor Advertisements message."
// RFC 4861 sec 6.2.5: "the host MUST ensure that subsequent Neighbor Advertisement messages sent from the interface
// have the Router flag set to zero."
// RFC 4861 sec 7.2.4: "If the solicitation's IP Destination Address is a multicast address, the Target Link-Layer
// option MUST be included in the advertisement."
// RFC 4861 sec 7.2.4: "if the node is a router, it MUST set the Router flag to one; otherwise, it MUST set the flag to
// zero."
// RFC 4861 sec 7.2.6: "If the node is a router, it MUST set the Router flag to one; otherwise, it MUST set it to zero."
static void ndp_advert(embed_u8 *work, embed_u8 index, const embed_u8 *dst, embed_u8 flags, NdpOwed *note)
{
    const NdpRow *const row = NDP_ROW_AT(work, index);
    mmgr_buf_zero(note, EMBED_SIZEOF(*note));
    note->len = IDEMIP_ICMP6_NA_HDR_LEN;
    note->row = index;
    ndp_copy(note->src, row->addr);
    ndp_copy(note->dst, dst);
    note->msg[0] = (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT;
    note->msg[IDEMIP_ICMP6_OFF_NA_FLAGS] =
        (embed_u8)(flags | (NDP_CTX(work)->cfg.flag.router ? IDEMIP_ICMP6_NA_FLAG_R : 0u));
    ndp_copy(note->msg + IDEMIP_ICMP6_OFF_NA_TARGET, row->addr);
    ndp_option_mac(work, note, IDEMIP_ICMP6_ND_OPT_TLLA);
}

// RFC 4862 sec 5.4.2: "the IP source is set to the unspecified address, and the IP destination is set to the
// solicited-node multicast address of the target address." RFC 7527 sec 4.1 has the nonce. False where the message
// finds no place, and the test then has it due again.
//
// RFC 4861 sec 4.3: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.3: "MUST NOT be included when the source IP address is the unspecified address."
// RFC 3971 sec 5.3.2: "MUST be selected so that the length of the nonce option is a multiple of 8 octets."
static embed_bool ndp_probe(embed_u8 *work, embed_u8 index, const embed_u8 *nonce)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    const NdpRow *const row = NDP_ROW_AT(work, index);
    NdpOwed note;
    mmgr_buf_zero(&note, EMBED_SIZEOF(note));
    note.len = IDEMIP_ICMP6_NS_HDR_LEN;
    note.row = index;
    idemip_ip6_addr_solicited(note.dst, row->addr);
    note.msg[0] = (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT;
    ndp_copy(note.msg + IDEMIP_ICMP6_OFF_NS_TARGET, row->addr);
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    embed_u8 *const option = note.msg + note.len;
    option[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_NONCE;
    option[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = option + IDEMIP_ICMP6_ND_OPT_OFF_VALUE, .src = nonce,
               .bytes = IDEMIP_DAD_NONCE_LEN);
    note.len += NDP_NONCE_OPT_LEN;
#else
    (void)nonce;
#endif
    if (ndp_join(work, index) && ndp_send(work, &note) != IDEMIP_BUSY)
    {
        return EMBED_TRUE;
    }
    IDEMIP_DAD_IO(ctx->cfg.dad)->addr_args.addr = row->addr;
    Dad.unsent(ctx->cfg.dad);
    return EMBED_FALSE;
}

// --- the test of an address --------------------------------------------------------

// The address leaves the interface and its test, and each message that has it ends.
static void ndp_quit(embed_u8 *work, embed_u8 index)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    const NdpRow *const row = NDP_ROW_AT(work, index);
    for (embed_u8 i = 0u; i < IDEMIP_NDP_OWED; i++)
    {
        NdpOwed *const owed = NDP_OWED_AT(work, i);
        owed->used = (embed_bool)(owed->used && owed->row != index);
    }
    IDEMIP_DAD_IO(ctx->cfg.dad)->addr_args.addr = row->addr;
    Dad.stop(ctx->cfg.dad);
    IDEMIP_NETIF_IO(ctx->cfg.netif)->addr6_args = (NetifAddr6Args){.addr = row->addr, .index = ctx->cfg.index};
    NetifAddr6.remove(ctx->cfg.netif);
    ndp_slaac(work)->addr_args.addr = row->addr;
    Slaac.remove(ctx->cfg.slaac);
}

// The end of a row. One whose leave waits stays with its group until the message goes.
static void ndp_end(embed_u8 *work, embed_u8 index, NdpState state)
{
    NdpRow *const row = NDP_ROW_AT(work, index);
    ndp_quit(work, index);
    row->state = state;
    if ((row->flags & NDP_JOINED) != 0u)
    {
        (void)ndp_leave(work, index);
    }
}

// RFC 4862 sec 5.4.5: "IP operation on the interface SHOULD be disabled". The interface table has that for each unit.
static void ndp_disable(embed_u8 *work, embed_bool off)
{
    NdpCtx *const ctx = NDP_CTX(work);
    const embed_u16 flag = (embed_u16)IDEMIP_NETIF_FLAG_IP6_OFF;
    ctx->disabled = off;
    NDP_IO(work)->runs = 0u;
    IDEMIP_NETIF_IO(ctx->cfg.netif)->if_args =
        (NetifIfArgs){.set = off ? flag : 0u, .clear = off ? 0u : flag, .index = ctx->cfg.index};
    Netif.set_flags(ctx->cfg.netif);
}

static void ndp_drop_all(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        if (NDP_ROW_AT(work, i)->state != NDP_FREE)
        {
            ndp_end(work, i, NDP_FREE);
        }
    }
}

// Another node has the address. RFC 4862 sec 5.4.5: "A tentative address that is determined to be a duplicate as
// described above MUST NOT be assigned to an interface". RFC 7217 sec 6 has the next identifier after a delay between 0
// and IDGEN_DELAY, and RFC 8981 sec 3.4 has one for a temporary address. The number of tries has a limit.
//
// RFC 8981 sec 3.4: "the host is unable to generate a unique temporary address, the host MUST log a system error"
//
// RFC 4862 sec 5.4.5: "the node SHOULD log a system management error."
// RFC 7217 sec 5: "It MUST be initialized to 0, and incremented by 1 for each new tentative address that is configured
// as a result of a DAD conflict." RFC 7217 sec 6: "it SHOULD resolve the address conflict by trying a new tentative
// address". RFC 7217 sec 6: "Hosts SHOULD introduce a random delay between 0 and IDGEN_DELAY seconds (see Section 7)
// before trying a new tentative address, to avoid lockstep behavior of multiple hosts." RFC 7217 sec 6: "hosts MUST NOT
// automatically fall back to employing other algorithms for generating Interface Identifiers."
static void ndp_duplicate(embed_u8 *work, embed_u8 index, embed_bool disable)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    NdpRow *const row = NDP_ROW_AT(work, index);
    ndp_tell(work, IDEMIP_NDP_EV_DUPLICATE);
    if (disable)
    {
        ndp_disable(work, EMBED_TRUE);
        ndp_drop_all(work);
        ndp_tell(work, IDEMIP_NDP_EV_DISABLED);
        return;
    }
    if (row->kind == NDP_GIVEN)
    {
        ndp_copy(NDP_IO(work)->duplicate, row->addr);
        ndp_end(work, index, NDP_FREE);
        ndp_tell(work, IDEMIP_NDP_EV_FAILED);
        return;
    }
    const embed_u8 most =
        (row->kind == NDP_TEMPORARY) ? (embed_u8)IDEMIP_SLAAC_TEMP_IDGEN_RETRIES : (embed_u8)IDEMIP_IID_IDGEN_RETRIES;
    if (ctx->cfg.iid == EMBED_NULL || row->counter >= most)
    {
        ndp_end(work, index, NDP_FAILED);
        ndp_tell(work, IDEMIP_NDP_EV_FAILED);
        return;
    }
    ndp_end(work, index, NDP_WAIT);
    const embed_u32 spent = ctx->now_ms - row->at_ms + IDEMIP_IID_IDGEN_DELAY_MS;
    row->valid_s = ndp_left(row->valid_s, spent);
    row->preferred_s = ndp_left(row->preferred_s, spent);
    row->counter++;
    row->at_ms = ctx->now_ms + ndp_draw(work, IDEMIP_IID_IDGEN_DELAY_MS);
}

// What the last call of dad.h reported for a row. False where its solicitation waits for the ring.
//
// RFC 4861 sec 7.2.6: "The Solicited flag MUST be set to zero, in order to avoid confusing the Neighbor Unreachability
// Detection algorithm."
// RFC 9131 sec 6.1.2: "If the address is preferred, then the Override flag SHOULD NOT be set."
// RFC 9131 sec 6.1.2: "If the address is in the Optimistic state, then the Override flag MUST NOT be set."
// RFC 9131 sec 6.1.2: "The destination address SHOULD be set to the all-routers multicast address."
static embed_bool ndp_tested(embed_u8 *work, embed_u8 index)
{
    NdpRow *const row = NDP_ROW_AT(work, index);
    const DadIo *const dad = IDEMIP_DAD_IO(NDP_CTX(work)->cfg.dad);
    const embed_bool announce = dad->owe.na;
    const embed_bool unique = dad->verdict.unique;
    const embed_bool sent = (embed_bool)(!dad->owe.ns || ndp_probe(work, index, dad->nonce));
    if (unique)
    {
        row->state = NDP_ASSIGNED;
        row->flags &= (embed_u8)~NDP_OPTIMISTIC;
        (void)ndp_show(work, index);
        ndp_tell(work, IDEMIP_NDP_EV_ADDRESS);
        if (row->kind == NDP_LINK_LOCAL)
        {
            ndp_ra_announce(work);
        }
    }
    if (announce)
    {
        // RFC 9131 sec 6.1.2 has these at the routers, with the Override flag at zero.
        NdpOwed note;
        ndp_advert(work, index, g_ndp_all_routers, 0u, &note);
        ndp_post(work, &note);
    }
    return sent;
}

// The test of a row from its start. False where the interface table has no place for the address, or refuses it.
//
// RFC 8504 sec 6.3: "All nodes MUST implement Duplicate Address Detection."
// RFC 8504 sec 6.3: "Duplicate Address Detection MUST be performed on all unicast addresses prior to assigning them to
// an interface, regardless of whether they are obtained through stateless autoconfiguration, DHCPv6, or manual
// configuration"
//
// RFC 4862 sec 5.4: "Each individual unicast address SHOULD be tested for uniqueness."
// RFC 4862 sec 5.4: "this kind of 'optimization' is NOT RECOMMENDED, and new implementations MUST NOT do that
// optimization."
static embed_bool ndp_test(embed_u8 *work, embed_u8 index, embed_bool delay)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    NdpRow *const row = NDP_ROW_AT(work, index);
    row->state = NDP_TENTATIVE;
    if (ndp_show(work, index) != IDEMIP_OK)
    {
        ndp_end(work, index, NDP_FREE);
        return EMBED_FALSE;
    }
    const Nd6Io *const nd = ndp_cache(work);
    Nd6.params_get(ctx->cfg.nd6);
    DadIo *const dad = IDEMIP_DAD_IO(ctx->cfg.dad);
    dad->start_args = (DadStartArgs){.addr = row->addr,
                                     .retrans_ms = nd->retrans_ms,
                                     .rand = ndp_random(work),
                                     .now_ms = ctx->now_ms,
                                     .delay = delay,
                                     .hw_derived = (embed_bool)(ctx->cfg.iid == EMBED_NULL && row->kind != NDP_GIVEN),
                                     .optimistic = (embed_bool)((row->flags & NDP_OPTIMISTIC) != 0u)};
    // The table of dad.h has a place for each row.
    Dad.start(ctx->cfg.dad);
    (void)ndp_tested(work, index);
    return EMBED_TRUE;
}

// --- the address of a prefix ---------------------------------------------------------

typedef struct
{
    const embed_u8 *prefix;
    embed_u32 valid_s;
    embed_u32 preferred_s;
    NdpKind kind;
    embed_u8 counter;
    embed_bool delay;
    embed_bool optimistic;
} NdpMake;

// RFC 2464 sec 4: "The Interface Identifier is then formed from the EUI-64 by complementing the "Universal/Local" (U/L)
// bit". False where there is no identifier, or no next one.
//
// RFC 4861 sec 2.3: "All interfaces on routers MUST have a link-local address."
// RFC 8504 sec 6.3: "nodes follow the procedure in [RFC7217] to generate SLAAC-based addresses, rather than use
// [RFC4862]."
// RFC 7217 sec 5: "IPv6 implementations conforming to this specification MUST generate Interface Identifiers using the
// algorithm specified in this section". RFC 7217 sec 5: "The method specified in this document MUST be employed for
// generating the Interface Identifiers with SLAAC for all the stable addresses, including IPv6 global, link-local, and
// unique-local addresses." RFC 7217 sec 5: "SHOULD provide the means for a system administrator to enable or disable
// the use of this algorithm for generating Interface Identifiers."
//
// RFC 8064 sec 3: "Nodes SHOULD implement and employ [RFC7217] as the default scheme for generating stable IPv6
// addresses with SLAAC." RFC 8064 sec 3: "nodes SHOULD NOT employ IPv6 address generation schemes that embed a stable
// link-layer address in the IID."
static embed_bool ndp_identify(embed_u8 *work, const embed_u8 *prefix, NdpKind kind, embed_u8 *counter, embed_u8 *iid)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    const embed_u8 *const mac = ndp_interface(work)->hwaddr;
    if (cfg->iid == EMBED_NULL)
    {
        const embed_u8 eui[IDEMIP_IID_LEN] = {
            (embed_u8)(mac[0] ^ 0x02u), mac[1], mac[2], 0xFFu, 0xFEu, mac[3], mac[4], mac[5]};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = iid, .src = eui, .bytes = IDEMIP_IID_LEN);
        return EMBED_TRUE;
    }
    IidIo *const io = IDEMIP_IID_IO(cfg->iid);
    io->gen_args = (IidGenArgs){.prefix = prefix,
                                .net_iface = mac,
                                .network_id = cfg->network_id,
                                .now_ms = NDP_CTX(work)->now_ms,
                                .prefix_len = NDP_PREFIX_BITS,
                                .net_iface_len = IDEMIP_MAC_LEN,
                                .network_id_len = cfg->network_id_len,
                                .dad_counter = *counter};
    if (kind == NDP_TEMPORARY)
    {
        Iid.temporary(cfg->iid);
    }
    else
    {
        Iid.stable(cfg->iid);
    }
    if (io->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    *counter = io->dad_counter;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = iid, .src = io->iid, .bytes = IDEMIP_IID_LEN);
    return EMBED_TRUE;
}

// The address in the list of slaac.h. True where the list took a new one, whose octets its operand block has.
static embed_bool ndp_list(embed_u8 *work, const NdpMake *make, const embed_u8 *prefix, const embed_u8 *iid)
{
    embed_u8 *const slaac = NDP_CTX(work)->cfg.slaac;
    SlaacIo *const io = ndp_slaac(work);
    if (make->kind == NDP_LINK_LOCAL)
    {
        io->link_local_args = (SlaacLinkLocalArgs){.iid = iid, .iid_bits = NDP_PREFIX_BITS};
        Slaac.link_local(slaac);
        return io->event.created;
    }
    io->prefix_args = (SlaacPrefixArgs){.prefix = prefix,
                                        .iid = iid,
                                        .valid_s = make->valid_s,
                                        .preferred_s = make->preferred_s,
                                        .now_ms = NDP_CTX(work)->now_ms,
                                        .rand = ndp_random(work),
                                        .prefix_len = NDP_PREFIX_BITS,
                                        .iid_bits = NDP_PREFIX_BITS,
                                        .autonomous = EMBED_TRUE};
    if (make->kind == NDP_TEMPORARY)
    {
        Slaac.temporary_in(slaac);
    }
    else
    {
        Slaac.prefix_in(slaac);
    }
    return io->event.created;
}

// The address of a row in a subnet of this router. slaac is for the addresses of a host, and its two hours of RFC 4862
// sec 5.5.3 (e) can be longer than the lifetime of a delegated prefix.
static void ndp_make_subnet(embed_u8 *work, embed_u8 index, const NdpMake *make)
{
    NdpRow *const row = NDP_ROW_AT(work, index);
    row->counter = make->counter;
    if (!ndp_identify(work, row->addr, NDP_SUBNET, &row->counter, row->addr + NDP_PREFIX_LEN))
    {
        row->state = NDP_FAILED;
        ndp_tell(work, IDEMIP_NDP_EV_FAILED);
        return;
    }
    (void)ndp_test(work, index, make->delay);
}

// The address of a row that has none, and the start of its test. True where the prefix has no temporary address and can
// have one. RFC 8981 sec 3.3.1 has a new identifier for one that an address of the interface has already.
//
// RFC 8504 sec 6.3: "Nodes that are routers MUST be able to generate link-local addresses as described in [RFC4862]."
// RFC 8981 sec 3.4: "The host MUST perform DAD on the generated temporary address."
static embed_bool ndp_make(embed_u8 *work, embed_u8 index, const NdpMake *make)
{
    NdpRow *const row = NDP_ROW_AT(work, index);
    const SlaacIo *const slaac = ndp_slaac(work);
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN] = {0u};
    embed_u8 iid[IDEMIP_IID_LEN];
    embed_u8 counter = make->counter;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = prefix, .src = make->prefix, .bytes = NDP_PREFIX_LEN);
    *row = (NdpRow){.at_ms = NDP_CTX(work)->now_ms,
                    .valid_s = make->valid_s,
                    .preferred_s = make->preferred_s,
                    .kind = make->kind,
                    .flags = make->optimistic ? NDP_OPTIMISTIC : 0u};
    ndp_copy(row->addr, prefix);
    if (make->kind == NDP_SUBNET)
    {
        ndp_make_subnet(work, index, make);
        return EMBED_FALSE;
    }
    embed_bool listed = EMBED_FALSE;
    embed_bool again = EMBED_TRUE;
    while (again)
    {
        if (!ndp_identify(work, prefix, make->kind, &counter, iid))
        {
            row->state = NDP_FAILED;
            ndp_tell(work, IDEMIP_NDP_EV_FAILED);
            return EMBED_FALSE;
        }
        listed = ndp_list(work, make, prefix, iid);
        again = (embed_bool)(slaac->status == IDEMIP_ERR && slaac->entry != IDEMIP_SLAAC_NONE);
        counter = again ? (embed_u8)(counter + 1u) : counter;
    }
    if (!listed)
    {
        return EMBED_FALSE;
    }
    const embed_bool wanted = slaac->temporary_wanted;
    ndp_copy(row->addr, slaac->addr);
    row->counter = counter;
    (void)ndp_test(work, index, make->delay);
    return wanted;
}

// Whether a prefix of the link has temporary addresses.
//
// RFC 8981 sec 3.7: "MUST provide a way for the end user to explicitly enable or disable the use of temporary
// addresses."
// RFC 8981 sec 3.7: "implementations SHOULD provide a way for trusted system administrators to enable or disable the
// use of temporary addresses."
// RFC 8981 sec 3.7: "implementations SHOULD provide a way to enable and disable generation of temporary addresses for
// specific prefix subranges."
// RFC 8981 sec 3.7: "This per-prefix setting SHOULD override the global settings on the host with respect to the
// specified prefix subranges."
static embed_bool ndp_may_be_temporary(const NdpBindArgs *cfg, const embed_u8 *prefix)
{
    embed_bool allow = cfg->flag.temporary;
#if IDEMIP_ENABLE_ND6_TEMPORARY_RULES
    embed_u8 best = 0u;
    for (embed_u8 i = 0u; i < cfg->temporary_rule_count; i++)
    {
        const NdpTemporaryRule *const rule = &cfg->temporary_rules[i];
        if (rule->len >= best && idemip_ip6_addr_prefix_eq(prefix, rule->prefix, rule->len))
        {
            best = rule->len;
            allow = rule->allow;
        }
    }
#else
    (void)prefix;
#endif
    return allow;
}

// Whether each rule for a prefix is one that this unit can read.
static embed_bool ndp_rules_ok(const NdpBindArgs *cfg)
{
#if IDEMIP_ENABLE_ND6_TEMPORARY_RULES
    const NdpTemporaryRule *const rules = cfg->temporary_rules;
    if (cfg->temporary_rule_count != 0u && (rules == EMBED_NULL || cfg->iid == EMBED_NULL))
    {
        return EMBED_FALSE;
    }
    for (embed_u8 i = 0u; i < cfg->temporary_rule_count; i++)
    {
        if (rules[i].prefix == EMBED_NULL || rules[i].len > IDEMIP_IP6_ADDR_LEN * 8u)
        {
            return EMBED_FALSE;
        }
    }
#endif
    return (embed_bool)(!cfg->flag.temporary || cfg->iid != EMBED_NULL);
}

// RFC 8981 sec 3.4 step 7: after the last try the node "SHOULD NOT attempt to generate a temporary address for the
// given prefix for the duration of the host's attachment to the network via this interface." A row that waits has its
// own try.
//
// RFC 8504 sec 6.4: "RFC 4941 SHOULD be supported."
// RFC 8504 sec 6.4: "devices implementing this specification MUST provide a way for the end user to explicitly enable
// or disable the use of such temporary addresses."
// RFC 8981 sec 3.4: "the host SHOULD create a new temporary address for such prefix."
static void ndp_temporary(embed_u8 *work, const embed_u8 *prefix, embed_bool delay, embed_bool optimistic)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (row->kind == NDP_TEMPORARY && (row->state == NDP_WAIT || row->state == NDP_FAILED) &&
            idemip_bytes_eq(row->addr, prefix, NDP_PREFIX_LEN))
        {
            return;
        }
    }
    const embed_u8 index = ndp_spare(work);
    if (index != NDP_NONE && ndp_may_be_temporary(cfg, prefix))
    {
        const NdpMake make = {.prefix = prefix, .kind = NDP_TEMPORARY, .delay = delay, .optimistic = optimistic};
        (void)ndp_make(work, index, &make);
    }
}

// --- the messages of a router ----------------------------------------------------------

// The first option of a type that is @p units long, or null. dispatch and input have the length of each option as
// valid.
//
// RFC 4861 sec 4.1, sec 4.2, sec 4.3, sec 4.4 and sec 9: "Receivers MUST silently ignore any options they do not
// recognize and continue processing the message."
// RFC 4861 sec 4.6.1: "These options MUST be silently ignored for other Neighbor Discovery messages."
// RFC 4861 sec 4.6.3 and sec 4.6.4: "This option MUST be silently ignored for other Neighbor Discovery messages."
// RFC 4861 sec 6.1.1, sec 6.1.2, sec 7.1.1, sec 7.1.2 and sec 8.1: "The contents of the Reserved field, and of any
// unrecognized options, MUST be ignored."
// RFC 4861 sec 6.1.1: "The contents of any defined options that are not specified to be used with Router Solicitation
// messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 6.1.2: "The contents of any defined options that are not specified to be used with Router Advertisement
// messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 7.1.1: "The contents of any defined options that are not specified to be used with Neighbor Solicitation
// messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 7.1.2: "The contents of any defined options that are not specified to be used with Neighbor
// Advertisement messages MUST be ignored and the packet processed as normal."
// RFC 4861 sec 8.1: "The contents of any defined options that are not specified to be used with Redirect messages MUST
// be ignored and the packet processed as normal."
// RFC 4861 sec 9: "all nodes MUST silently ignore any options they do not recognize in received ND packets and continue
// processing the packet."
// RFC 4861 sec 9: "All options specified in this document MUST be recognized."
// RFC 4861 sec 9: "A node MUST NOT ignore valid options just because the ND message contains unrecognized ones."
// RFC 4861 sec 9: "receivers MUST be prepared to process them independently of their order."
static const embed_u8 *ndp_option(const NdpInputArgs *args, embed_word header, embed_u8 type, embed_u8 units)
{
    for (embed_word at = header; at < args->len; at += idemip_icmp6_nd_opt_len(args->msg + at))
    {
        if (args->msg[at] == type && args->msg[at + 1u] >= units)
        {
            return args->msg + at;
        }
    }
    return EMBED_NULL;
}

static const embed_u8 *ndp_lladdr(const NdpInputArgs *args, embed_word header, embed_u8 type)
{
    const embed_u8 *const option = ndp_option(args, header, type, 1u);
    return (option != EMBED_NULL) ? option + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR : EMBED_NULL;
}

// The addresses of each prefix, as slaac has them now.
static void ndp_refresh(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (row->state == NDP_ASSIGNED && !ndp_timed(row))
        {
            (void)ndp_show(work, i);
        }
    }
}

// RFC 4862 sec 5.5.3, for one prefix of 64 bits with the A flag.
//
// RFC 8504 sec 6.3: "Hosts MUST support IPv6 Stateless Address Autoconfiguration."
static void ndp_autonomous(embed_u8 *work, const NdpMake *make)
{
    embed_u8 index = ndp_stable(work, make->prefix);
    embed_bool wanted = EMBED_FALSE;
    if (index == NDP_NONE)
    {
        index = ndp_spare(work);
        wanted = (embed_bool)(index != NDP_NONE && ndp_make(work, index, make));
    }
    else
    {
        NdpRow *const row = NDP_ROW_AT(work, index);
        const embed_u32 ahead = (row->state == NDP_WAIT) ? IDEMIP_IID_IDGEN_DELAY_MS : 0u;
        row->valid_s = ndp_left(make->valid_s, ahead);
        row->preferred_s = ndp_left(make->preferred_s, ahead);
        if (!ndp_active(row))
        {
            return;
        }
        row->at_ms = NDP_CTX(work)->now_ms;
        // The list has an address of this prefix, so it reads no identifier.
        (void)ndp_list(work, make, make->prefix, EMBED_NULL);
        wanted = ndp_slaac(work)->temporary_wanted;
        ndp_refresh(work);
    }
    if (wanted)
    {
        ndp_temporary(work, make->prefix, make->delay, make->optimistic);
    }
}

// RFC 10075 sec 3 has the flag of a router that connects a stub network. RFC 10076 sec 3.3 has no known-local prefix of
// its messages.
static embed_bool ndp_is_snac(const NdpInputArgs *args)
{
    return (embed_bool)((idemip_icmp6_ra_flags(args->msg) & IDEMIP_ICMP6_RA_FLAG_S) != 0u);
}

// A Prefix Information option. RFC 4861 sec 6.3.4 has the prefix list, RFC 8028 erratum 6035 what all the routers say
// of the prefix, and RFC 9762 the P flag.
//
// RFC 8504 sec 5.4: "Hosts MUST support Prefix Discovery."
// RFC 4862 sec 5.5: "Creation of global addresses as described in this section SHOULD be locally configurable."
// RFC 4862 sec 5.5: "However, the processing described below MUST be enabled by default."
// RFC 9762 sec 7.1: "Clients that do not support DHCPv6 prefix delegation MUST ignore the P flag."
// RFC 9762 sec 7.1: "the client SHOULD prefer to form addresses from the delegated prefix instead of using individual
// addresses in the on-link prefix(es)."
// RFC 9762 sec 7.1: "the client SHOULD NOT use SLAAC to obtain IPv6 addresses from PIOs with the P and A bits set."
// RFC 8028 sec 2.1: "A host SHOULD NOT ignore a PIO simply because both L and A flags are cleared"
static void ndp_prefix(embed_u8 *work, const embed_u8 *option, const NdpInputArgs *args, embed_bool delay,
                       embed_bool optimistic)
{
    embed_u8 *const cache = NDP_CTX(work)->cfg.nd6;
    const embed_u8 flags = option[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS];
    Nd6Io *const nd = ndp_cache(work);
    // Explicit cast narrows the read to its width.
    const embed_u32 valid_s = (embed_u32)EMBED_CALL(
        magna_extremitas.rd, EndianCfg, .src = option + IDEMIP_ICMP6_ND_OPT_OFF_VALID, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    const embed_u32 preferred_s = (embed_u32)EMBED_CALL(
        magna_extremitas.rd, EndianCfg, .src = option + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED, .width = MMGR_ENDIAN_32);
    const embed_bool on_link = (embed_bool)((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_L) != 0u);
    const embed_bool autonomous = (embed_bool)((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_A) != 0u);
    nd->prefix_args = (Nd6PrefixArgs){.router = args->src,
                                      .prefix = option + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX,
                                      .lifetime_s = valid_s,
                                      .preferred_s = preferred_s,
                                      .prefix_len = option[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN],
                                      .on_link = on_link,
                                      .autonomous = autonomous,
                                      .snac = ndp_is_snac(args)};
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    Nd6.router_prefix_set(cache);
    if (nd->status == IDEMIP_ERR)
    {
        return;
    }
    const Nd6PrefixView view = nd->view;
#else
    const Nd6PrefixView view = {.on_link_s = valid_s,
                                .valid_s = valid_s,
                                .preferred_s = preferred_s,
                                .on_link = on_link,
                                .autonomous = autonomous};
#endif
    if (view.on_link)
    {
        nd->prefix_args.lifetime_s = view.on_link_s;
        nd->prefix_args.preferred_s = view.preferred_s;
        nd->prefix_args.on_link = EMBED_TRUE;
        Nd6.prefix_set(cache);
        NDP_IO(work)->links = (embed_u8)(NDP_IO(work)->links + (nd->changed ? 1u : 0u));
    }
#if IDEMIP_ENABLE_PD_PREFERRED
    embed_u8 *const delegated = NDP_CTX(work)->cfg.pd_preferred;
    if (delegated != EMBED_NULL)
    {
        PdPreferredIo *const pd = IDEMIP_PD_PREFERRED_IO(delegated);
        pd->option_args = (PdPreferredOptionArgs){
            .option = option, .len = idemip_icmp6_nd_opt_len(option), .now_ms = NDP_CTX(work)->now_ms};
        PdPreferred.option_in(delegated);
        ndp_tell(work, pd->changed ? IDEMIP_NDP_EV_DELEGATE : 0u);
        // RFC 9762 sec 9.2: the node "SHOULD treat the Autonomous flag as if it was unset".
        if ((flags & IDEMIP_ICMP6_ND_PREFIX_FLAG_P) != 0u)
        {
            return;
        }
    }
#endif
    // RFC 4862 sec 5.5.3 (d): "If the sum of the prefix length and interface identifier length does not equal 128 bits,
    // the Prefix Information option MUST be ignored."
    if (view.autonomous && !NDP_CTX(work)->cfg.flag.no_autoconf && nd->prefix_args.prefix_len == NDP_PREFIX_BITS)
    {
        const NdpMake make = {.prefix = option + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX,
                              .valid_s = view.valid_s,
                              .preferred_s = view.preferred_s,
                              .kind = NDP_STABLE,
                              .delay = delay,
                              .optimistic = optimistic};
        ndp_autonomous(work, &make);
    }
}

// The list of rdnss is another one now, and the resolver gets it.
//
// RFC 8504 sec 8.3: "Implementations MUST include support for the DNS RA option [RFC8106]."
static void ndp_servers(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    ndp_tell(work, IDEMIP_NDP_EV_SERVERS);
#if IDEMIP_RUNS_RESOLVER
    embed_u8 addrs[IDEMIP_RDNSS_SERVERS * IDEMIP_IP6_ADDR_LEN];
    RdnssIo *const list = IDEMIP_RDNSS_IO(ctx->cfg.rdnss);
    embed_u8 count = 0u;
    if (ctx->cfg.resolver == EMBED_NULL)
    {
        return;
    }
    for (embed_u8 i = 0u; i < IDEMIP_RDNSS_SERVERS; i++)
    {
        list->addr_args.index = i;
        Rdnss.get(ctx->cfg.rdnss);
        if (list->status == IDEMIP_OK)
        {
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = addrs + ((embed_word)count * IDEMIP_IP6_ADDR_LEN),
                       .src = list->addr, .bytes = IDEMIP_IP6_ADDR_LEN);
            count++;
        }
    }
    IDEMIP_RESOLVER_IO(ctx->cfg.resolver)->learn_args = (ResolverLearnArgs){
        .addrs = addrs, .count = count, .netif = ctx->cfg.index, .source = IDEMIP_RESOLVER_ROUTER, .ipv6 = EMBED_TRUE};
    Resolver.learn(ctx->cfg.resolver);
#else
    (void)ctx;
#endif
}

// The options that are not about a prefix.
//
// RFC 8106 sec 1.2: "Hosts conforming to this specification MUST extract DNS information from RA messages, unless
// static DNS configuration has been specified by the user."
// RFC 8781 sec 5.1: "The host SHOULD treat the PREF64 as being specific to the network interface it was received on."
static void ndp_option_in(embed_u8 *work, const embed_u8 *option, const NdpInputArgs *args)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    const embed_word len = idemip_icmp6_nd_opt_len(option);
    if (option[0] == IDEMIP_ICMP6_ND_OPT_ROUTE_INFO)
    {
        ndp_cache(work)->route_args =
            (Nd6RouteArgs){.router = args->src, .option = option, .len = len, .snac = ndp_is_snac(args)};
        Nd6.route_set(ctx->cfg.nd6);
    }
    if (option[0] == IDEMIP_RDNSS_OPT_TYPE && ctx->cfg.rdnss != EMBED_NULL)
    {
        RdnssIo *const dns = IDEMIP_RDNSS_IO(ctx->cfg.rdnss);
        dns->option_args = (RdnssOptionArgs){.option = option, .len = len, .now_ms = ctx->now_ms};
        Rdnss.option_in(ctx->cfg.rdnss);
        if ((dns->added | dns->deleted | dns->evicted) != 0u)
        {
            ndp_servers(work);
        }
    }
#if IDEMIP_ENABLE_DNSSL
    if (option[0] == IDEMIP_DNSSL_OPT_TYPE && ctx->cfg.dnssl != EMBED_NULL)
    {
        DnsslIo *const names = IDEMIP_DNSSL_IO(ctx->cfg.dnssl);
        names->option_args = (DnsslOptionArgs){.option = option, .len = len, .now_ms = ctx->now_ms};
        Dnssl.option_in(ctx->cfg.dnssl);
        ndp_tell(work, names->changed ? IDEMIP_NDP_EV_SERVERS : 0u);
    }
#endif
#if IDEMIP_ENABLE_NAT64
    if (option[0] == IDEMIP_NAT64_OPT_TYPE && ctx->cfg.nat64 != EMBED_NULL)
    {
        Nat64Io *const nat = IDEMIP_NAT64_IO(ctx->cfg.nat64);
        nat->option_args = (Nat64OptionArgs){.option = option, .len = len, .now_ms = ctx->now_ms};
        Nat64.option_in(ctx->cfg.nat64);
        ndp_tell(work, nat->changed ? IDEMIP_NDP_EV_SERVERS : 0u);
    }
#endif
}

// RFC 4861 sec 6.2.7: "Routers SHOULD inspect valid Router Advertisements sent by other routers and verify that the
// routers are advertising consistent information on a link."
//
// RFC 4861 sec 6.2.7: "Detected inconsistencies indicate that one or more routers might be misconfigured and SHOULD be
// logged to system or network management."
static void ndp_compare(embed_u8 *work, const NdpInputArgs *args)
{
#if IDEMIP_ENABLE_ND6_ROUTER
    if (NDP_CTX(work)->cfg.ra != EMBED_NULL && ndp_ra_hear(work, args, Ra.check)->conflict != 0u)
    {
        ndp_tell(work, IDEMIP_NDP_EV_CONFLICT);
    }
#else
    (void)work;
    (void)args;
#endif
}

// The variables of RFC 4861 sec 6.3.2, from an advertisement. A host takes them from the message of a router. A router
// takes them from its own message, since sec 6.2.1 has "external router behavior MUST be the same as host behavior with
// respect to these variables." The flags are for a DHCPv6 client, and a router is none for its own message.
static void ndp_variables(embed_u8 *work, const NdpInputArgs *args)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    const embed_u8 *const msg = args->msg;
    const embed_u8 flags = idemip_icmp6_ra_flags(msg);
    const embed_u8 *const link = ndp_option(args, IDEMIP_ICMP6_RA_HDR_LEN, IDEMIP_ICMP6_ND_OPT_MTU, 1u);
    Nd6Io *const nd = ndp_cache(work);
    Nd6.params_get(cfg->nd6);
    const embed_bool managed = nd->managed;
    const embed_bool other = nd->other;
    nd->params_args =
        // Explicit cast narrows the read to its width.
        (Nd6ParamsArgs){.reachable_time_ms = idemip_icmp6_ra_reachable(msg),
                        .retrans_timer_ms = idemip_icmp6_ra_retrans(msg),
                        .link_mtu = (link != EMBED_NULL)
                                        ? (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                .src = link + IDEMIP_ICMP6_ND_OPT_OFF_MTU,
                                                                .width = MMGR_ENDIAN_32)
                                        : 0u,
                        .rand = ndp_random(work),
                        .cur_hop_limit = idemip_icmp6_ra_cur_hop(msg),
                        .managed = cfg->flag.router ? managed : (embed_bool)((flags & IDEMIP_ICMP6_RA_FLAG_M) != 0u),
                        .other = cfg->flag.router ? other : (embed_bool)((flags & IDEMIP_ICMP6_RA_FLAG_O) != 0u)};
    Nd6.params_set(cfg->nd6);
    ndp_tell(work, (nd->managed != managed || nd->other != other) ? IDEMIP_NDP_EV_CONFIG : 0u);
}

// RFC 4861 sec 6.1.2 and sec 6.3.4. RFC 4862 sec 5.4.2 has the delay of a test for an advertisement to a group.
//
// RFC 4861 sec 4.6.2: "The Prefix Information option appears in Router Advertisement packets and MUST be silently
// ignored for other messages."
// RFC 4861 sec 6.3.4: "the receipt of a Router Advertisement MUST NOT invalidate all information received in a previous
// advertisement or from another source."
// RFC 4861 sec 9: "a receiver MUST NOT associate any action with the absence of an option in a particular packet."
// RFC 8504 sec 5.4: "Hosts MUST support Router Discovery functionality."
// RFC 8504 sec 5.4: "Hosts MUST support the sending of Router Solicitations and the receiving of Router Advertisements
// (RAs)."
// RFC 7084 sec 4.2: "the IPv6 CE router MUST use Router Discovery as specified in [RFC4861] to discover a default
// router(s) and install a default route(s) in its routing table with the discovered router's address as the next hop."
// RFC 4429 sec 3.1: "Optimistic DAD SHOULD only be used when the implementation is aware that the address is based on a
// most likely unique interface identifier". RFC 4429 sec 3.2: "it MUST leave the address Tentative until DAD completes
// despite being unable to send any packets to the router." RFC 4429 sec 3.3: "A router SHOULD NOT configure an
// Optimistic Address."
static embed_bool ndp_router_advert(embed_u8 *work, const NdpInputArgs *args)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    const embed_u8 *const msg = args->msg;
    if (idemip_ip6_addr_type(args->src) != IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        return EMBED_FALSE;
    }
    if (cfg->flag.router)
    {
        ndp_compare(work, args);
        return EMBED_TRUE;
    }
    const embed_u8 flags = idemip_icmp6_ra_flags(msg);
    const embed_u8 *const lladdr = ndp_lladdr(args, IDEMIP_ICMP6_RA_HDR_LEN, IDEMIP_ICMP6_ND_OPT_SLLA);
    Nd6Io *const nd = ndp_cache(work);
    ndp_variables(work, args);
    // Explicit cast narrows the preference, which the mask holds to two bits.
    nd->router_args =
        (Nd6RouterArgs){.addr = args->src,
                        .lladdr = lladdr,
                        .lifetime_s = idemip_icmp6_ra_lifetime(msg),
                        .prf = (embed_u8)((flags & IDEMIP_ICMP6_RA_PRF_MASK) >> IDEMIP_ICMP6_RA_PRF_SHIFT)};
    Nd6.router_set(cfg->nd6);
    // RFC 4429 sec 3.3: "A host that does not know the SLLAO of its router SHOULD NOT configure a new address as
    // Optimistic."
    const embed_bool optimistic = (embed_bool)(cfg->flag.optimistic && lladdr != EMBED_NULL);
    const embed_bool delay = (embed_bool)(idemip_ip6_addr_type(args->dst) == IDEMIP_IP6_TYPE_MULTICAST);
    for (embed_word at = IDEMIP_ICMP6_RA_HDR_LEN; at < args->len; at += idemip_icmp6_nd_opt_len(msg + at))
    {
        if (msg[at] == IDEMIP_ICMP6_ND_OPT_PREFIX && msg[at + 1u] == IDEMIP_ICMP6_ND_OPT_PREFIX_LEN)
        {
            ndp_prefix(work, msg + at, args, delay, optimistic);
        }
        else
        {
            ndp_option_in(work, msg + at, args);
        }
    }
    return EMBED_TRUE;
}

// What a message says of the hardware address of a neighbor. An entry that is there keeps its IsRouter flag where the
// message has no word on it.
//
// RFC 4861 sec 7.2.3: "If a Neighbor Cache entry already exists, its IsRouter flag MUST NOT be modified."
static void ndp_neighbor(embed_u8 *work, const Nd6NeighborArgs *says, embed_bool keeps)
{
    embed_u8 *const cache = NDP_CTX(work)->cfg.nd6;
    Nd6Io *const nd = ndp_cache(work);
    nd->neighbor_args = *says;
    Nd6Cache.neighbor_find(cache);
    if (nd->status != IDEMIP_OK && says->lladdr == EMBED_NULL)
    {
        return;
    }
    if (nd->status == IDEMIP_OK && keeps)
    {
        nd->neighbor_args.is_router = nd->is_router;
    }
    Nd6Cache.neighbor_set(cache);
}

// RFC 4861 sec 8.3. Sec 8.1 has the checks, and nd6.h has those that need the caches. A router "MUST NOT update its
// routing tables upon receipt of a Redirect" (sec 8.2).
//
// RFC 4861 sec 8.3: "If a Neighbor Cache entry is created for the target, its reachability state MUST be set to STALE
// as specified in Section 7.3.3."
// RFC 4861 sec 8.3: "If a cache entry already existed and it is updated with a different link-layer address, its
// reachability state MUST also be set to STALE."
// RFC 4861 sec 8.3: "If the Target Address is not the same as the Destination Address, the host MUST set IsRouter to
// TRUE for the target."
// RFC 8504 sec 5.4: "Hosts SHOULD support the processing of Redirect functionality."
// RFC 9762 sec 7.4: "hosts supporting the P flag SHOULD process redirects unless configured otherwise."
// RFC 4890 sec 4.4.4: "Conformant nodes must provide configuration controls that allow nodes to control their behavior
// with respect to Redirect messages"
static embed_bool ndp_redirect(embed_u8 *work, const NdpInputArgs *args)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    if (cfg->flag.router || cfg->flag.no_redirect)
    {
        return EMBED_TRUE;
    }
    // The option has 8 octets before the packet, whose header has 40: 6 units.
    const embed_u8 *const about = ndp_option(args, IDEMIP_ICMP6_RD_HDR_LEN, IDEMIP_ICMP6_ND_OPT_RD_HDR, 6u);
    const embed_u8 *const lladdr = ndp_lladdr(args, IDEMIP_ICMP6_RD_HDR_LEN, IDEMIP_ICMP6_ND_OPT_TLLA);
    Nd6Io *const nd = ndp_cache(work);
    nd->redirect_args = (Nd6RedirectArgs){
        .src = args->src,
        .msg = args->msg,
        .redirected_src = (about != EMBED_NULL) ? idemip_ip6_src(about + IDEMIP_ICMP6_ND_OPT_OFF_RD_DATA) : EMBED_NULL,
        .len = args->len};
    Nd6.redirect(cfg->nd6);
    if (nd->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    const embed_bool router = nd->is_router;
    ndp_neighbor(work,
                 &(Nd6NeighborArgs){.addr = args->msg + IDEMIP_ICMP6_OFF_RD_TARGET,
                                    .lladdr = lladdr,
                                    .state = IDEMIP_ND6_STALE,
                                    .is_router = router,
                                    .override = EMBED_TRUE},
                 (embed_bool)!router);
    return EMBED_TRUE;
}

// --- the messages of a neighbor ----------------------------------------------------------

// The answer to a solicitation. RFC 4861 sec 7.2.4: "If the Target Address is either an anycast address or a unicast
// address for which the node is providing proxy service, or the Target Link-Layer Address option is not included, the
// Override flag SHOULD be set to zero." RFC 4429 sec 3.3 has the same for an optimistic address. Sec 7.2.7 has the
// delay of an anycast address. An answer that finds no place is not kept, since the neighbor asks again.
//
// RFC 4861 sec 4.4: "It MUST NOT be set in multicast advertisements or in unsolicited unicast advertisements."
// RFC 4861 sec 4.4: "It SHOULD NOT be set in solicited advertisements for anycast addresses and in solicited proxy
// advertisements."
// RFC 4861 sec 7.2.4: "Otherwise, the Override flag SHOULD be set to one."
// RFC 4861 sec 7.2.4: "If the source of the solicitation is the unspecified address, the node MUST set the Solicited
// flag to zero and multicast the advertisement to the all-nodes address."
// RFC 4861 sec 7.2.4: "Otherwise, the node MUST set the Solicited flag to one and unicast the advertisement to the
// Source Address of the solicitation."
// RFC 4861 sec 7.2.4: "If the Target Address is an anycast address, the sender SHOULD delay sending a response for a
// random time between 0 and MAX_ANYCAST_DELAY_TIME seconds."
// RFC 4861 sec 7.2.7: "Neighbor Advertisements sent in response to a Neighbor Solicitation SHOULD be delayed by a
// random time between 0 and MAX_ANYCAST_DELAY_TIME to reduce the probability of network congestion."
// RFC 4861 sec 7.2.7: "the Override flag in Neighbor Advertisements SHOULD be set to 0, so that when multiple
// advertisements are received, the first received advertisement is used rather than the most recently received
// advertisement."
// RFC 4429 sec 3.3: "The node MUST reply to a Neighbor Solicitation for an Optimistic Address from a unicast address,
// but the reply MUST have the Override flag cleared (O=0)."
static void ndp_reply(embed_u8 *work, embed_u8 index, const embed_u8 *asker, embed_bool optimistic)
{
    const embed_bool anycast = (embed_bool)((NDP_ROW_AT(work, index)->flags & NDP_ANYCAST) != 0u);
    const embed_bool named = (embed_bool)!ndp_same(asker, g_ndp_unspecified);
    const embed_u8 flags =
        (embed_u8)((named ? IDEMIP_ICMP6_NA_FLAG_S : 0u) | ((anycast || optimistic) ? 0u : IDEMIP_ICMP6_NA_FLAG_O));
    NdpOwed note;
    ndp_advert(work, index, named ? asker : g_ndp_all_nodes, flags, &note);
    note.at_ms = NDP_CTX(work)->now_ms + ndp_draw(work, IDEMIP_ND6_MAX_ANYCAST_DELAY_MS);
    if (!anycast || !ndp_keep(work, &note))
    {
        (void)ndp_send(work, &note);
    }
}

// RFC 4861 sec 7.1.1 and sec 7.2.3, and RFC 4862 sec 5.4.3 for a tentative address.
//
// RFC 4861 sec 4.3: "It MUST NOT be a multicast address."
// RFC 4861 sec 7.2.3: "A valid Neighbor Solicitation that does not meet any of the following requirements MUST be
// silently discarded:"
// RFC 4861 sec 7.2.3: "the recipient SHOULD create or update the Neighbor Cache entry for the IP Source Address of the
// solicitation."
// RFC 4861 sec 7.2.3: "If an entry does not already exist, the node SHOULD create a new one and set its reachability
// state to STALE as specified in Section 7.3.3."
// RFC 4861 sec 7.2.3: "the cached address should be replaced by the received address, and the entry's reachability
// state MUST be set to STALE."
// RFC 4861 sec 7.2.3: "If a Neighbor Cache entry is created, the IsRouter flag SHOULD be set to FALSE."
// RFC 4861 sec 7.2.3: "If the Source Address is the unspecified address, the node MUST NOT create or update the
// Neighbor Cache entry."
// RFC 8504 sec 5.4: "all nodes MUST respond to unicast Neighbor Solicitation (NS) messages."
//
// RFC 4862 sec 5.4.1: "A node MUST silently discard any Neighbor Solicitation or Advertisement message that does not
// pass the validity checks specified in [RFC4861]."
// RFC 4890 sec 4.1: "Node implementations must accept these messages delivered locally on a link"
// RFC 7527 sec 4.2: "If a match is found, the node SHOULD log a system management message, SHOULD update any statistics
// counter, and MUST drop the received message."
static embed_bool ndp_solicited(embed_u8 *work, const NdpInputArgs *args)
{
    static const embed_u8 groups[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [11] = 0x01u, [12] = 0xFFu};
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    const embed_u8 *const target = args->msg + IDEMIP_ICMP6_OFF_NS_TARGET;
    const embed_u8 *const lladdr = ndp_lladdr(args, IDEMIP_ICMP6_NS_HDR_LEN, IDEMIP_ICMP6_ND_OPT_SLLA);
    const embed_bool nameless = ndp_same(args->src, g_ndp_unspecified);
    const embed_bool grouped = idemip_ip6_addr_prefix_eq(args->dst, groups, 104u);
    if (idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_MULTICAST || (nameless && (!grouped || lladdr != EMBED_NULL)))
    {
        return EMBED_FALSE;
    }
    const embed_u8 index = ndp_find(work, target);
    if (index == NDP_NONE)
    {
        return EMBED_TRUE;
    }
    const embed_u8 *const nonce = ndp_option(args, IDEMIP_ICMP6_NS_HDR_LEN, IDEMIP_ICMP6_ND_OPT_NONCE, 1u);
    DadIo *const dad = IDEMIP_DAD_IO(cfg->dad);
    dad->ns_in_args = (DadNsInArgs){.target = target, .unspecified = nameless};
    if (nonce != EMBED_NULL)
    {
        dad->ns_in_args.nonce = nonce + IDEMIP_ICMP6_ND_OPT_OFF_VALUE;
        // Explicit cast narrows the length of an option, 2040 octets at most: a nonce past 255 octets is not one of
        // this node, and its low octet cannot be 6.
        dad->ns_in_args.nonce_len = (embed_u8)(idemip_icmp6_nd_opt_len(nonce) - 2u);
    }
    Dad.ns_in(cfg->dad);
    if (dad->verdict.duplicate)
    {
        ndp_duplicate(work, index, dad->verdict.disable_ip);
        return EMBED_TRUE;
    }
    ndp_tell(work, dad->verdict.looped ? IDEMIP_NDP_EV_LOOPED : 0u);
    if (dad->tentative || dad->verdict.looped)
    {
        return EMBED_TRUE;
    }
    const embed_bool optimistic = dad->optimistic;
    if (lladdr != EMBED_NULL)
    {
        ndp_neighbor(
            work,
            &(Nd6NeighborArgs){.addr = args->src, .lladdr = lladdr, .state = IDEMIP_ND6_STALE, .override = EMBED_TRUE},
            EMBED_TRUE);
    }
    ndp_reply(work, index, args->src, optimistic);
    return EMBED_TRUE;
}

// Whether an advertisement about an address with no entry makes one. nd6.h makes it in the state STALE.
//
// RFC 9131 sec 6.1.1: "Hosts SHOULD silently discard the advertisement."
// RFC 9131 sec 6.1.1: "Routers SHOULD create a new entry for the target address with the link-layer address set to the
// Target Link-Layer Address Option (if supplied)."
// RFC 9131 sec 6.1.1: "The entry's reachability state MUST be set to STALE."
// RFC 9131 sec 6.1.1: "If the received Neighbor Advertisement does not contain the Target Link-Layer Address Option,
// the advertisement SHOULD be silently discarded."
static embed_bool ndp_makes_entry(const NdpBindArgs *cfg, const embed_u8 *lladdr)
{
#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
    return (embed_bool)(cfg->flag.router && lladdr != EMBED_NULL);
#else
    (void)cfg;
    (void)lladdr;
    return EMBED_FALSE;
#endif
}

// RFC 4861 sec 7.1.2 and sec 7.2.5, and RFC 4862 sec 5.4.4 for an address of this interface.
//
// RFC 4861 sec 4.4: "The Target Address MUST NOT be a multicast address."
// RFC 4861 sec 7.2.5: "If no entry exists, the advertisement SHOULD be silently discarded."
//
// RFC 4862 sec 5.4.1: "A node MUST silently discard any Neighbor Solicitation or Advertisement message that does not
// pass the validity checks specified in [RFC4861]."
static embed_bool ndp_advertised(embed_u8 *work, const NdpInputArgs *args)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    const embed_u8 *const target = args->msg + IDEMIP_ICMP6_OFF_NA_TARGET;
    const embed_u8 *const lladdr = ndp_lladdr(args, IDEMIP_ICMP6_NA_HDR_LEN, IDEMIP_ICMP6_ND_OPT_TLLA);
    const embed_u8 flags = idemip_icmp6_na_flags(args->msg);
    const embed_bool solicited = (embed_bool)((flags & IDEMIP_ICMP6_NA_FLAG_S) != 0u);
    if (idemip_ip6_addr_type(target) == IDEMIP_IP6_TYPE_MULTICAST ||
        (solicited && idemip_ip6_addr_type(args->dst) == IDEMIP_IP6_TYPE_MULTICAST))
    {
        return EMBED_FALSE;
    }
    const embed_u8 index = ndp_find(work, target);
    if (index == NDP_NONE)
    {
        const Nd6NeighborArgs says = {.addr = target,
                                      .lladdr = lladdr,
                                      .state = IDEMIP_ND6_STALE,
                                      .is_router = (embed_bool)((flags & IDEMIP_ICMP6_NA_FLAG_R) != 0u),
                                      .solicited = solicited,
                                      .override = (embed_bool)((flags & IDEMIP_ICMP6_NA_FLAG_O) != 0u)};
        Nd6Io *const nd = ndp_cache(work);
        nd->neighbor_args = says;
        Nd6Cache.neighbor_find(cfg->nd6);
        if (nd->status == IDEMIP_OK || ndp_makes_entry(cfg, lladdr))
        {
            Nd6Cache.neighbor_set(cfg->nd6);
        }
        return EMBED_TRUE;
    }
    DadIo *const dad = IDEMIP_DAD_IO(cfg->dad);
    dad->na_in_args.target = target;
    Dad.na_in(cfg->dad);
    if (dad->verdict.duplicate)
    {
        ndp_duplicate(work, index, dad->verdict.disable_ip);
        return EMBED_TRUE;
    }
    // One with the hardware address of this interface is its own, back from the link. An anycast address has more than
    // one node.
    const embed_bool own =
        (embed_bool)(lladdr != EMBED_NULL && idemip_bytes_eq(lladdr, ndp_interface(work)->hwaddr, IDEMIP_MAC_LEN));
    if (!own && (NDP_ROW_AT(work, index)->flags & NDP_ANYCAST) == 0u)
    {
        ndp_tell(work, IDEMIP_NDP_EV_DUPLICATE);
    }
    return EMBED_TRUE;
}

// RFC 4861 sec 6.1.1 and sec 6.2.6. A host discards a Router Solicitation. A router learns the hardware address, and an
// interface that advertises answers.
//
// RFC 4861 sec 6.1.1: "Hosts MUST silently discard any received Router Solicitation Messages."
// RFC 4861 sec 6.2.6: "A host MUST silently discard any received Router Solicitation messages."
// RFC 4861 sec 6.2.6: "Router Solicitations in which the Source Address is the unspecified address MUST NOT update the
// router's Neighbor Cache"
// RFC 4861 sec 6.2.6: "then the link-layer address SHOULD be updated in the appropriate Neighbor Cache entry, and its
// reachability state MUST also be set to STALE."
// RFC 8504 sec 14.2: "Sending Router Advertisements and processing Router Solicitations MUST be supported."
static embed_bool ndp_router_solicited(embed_u8 *work, const NdpInputArgs *args)
{
    const embed_u8 *const lladdr = ndp_lladdr(args, IDEMIP_ICMP6_RS_HDR_LEN, IDEMIP_ICMP6_ND_OPT_SLLA);
    const embed_bool nameless = ndp_same(args->src, g_ndp_unspecified);
    if (lladdr != EMBED_NULL && nameless)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_ND6_ROUTER
    if (NDP_CTX(work)->cfg.ra != EMBED_NULL)
    {
        (void)ndp_ra_hear(work, args, Ra.solicit);
    }
#endif
    // RFC 4861 sec 6.2.6: "Whether or not a Source Link-Layer Address option is provided, if a Neighbor Cache entry for
    // the solicitation's sender exists (or is created) the entry's IsRouter flag MUST be set to FALSE."
    if (!nameless && NDP_CTX(work)->cfg.flag.router)
    {
        ndp_neighbor(
            work,
            &(Nd6NeighborArgs){.addr = args->src, .lladdr = lladdr, .state = IDEMIP_ND6_STALE, .override = EMBED_TRUE},
            EMBED_FALSE);
    }
    return EMBED_TRUE;
}

// --- the interface ---------------------------------------------------------------------------

#define NDP_DOWN 0u // the interface has no IPv6
#define NDP_DARK 1u // it has its addresses, and the link is down
#define NDP_LIT 2u

// RFC 4862 sec 5: "Autoconfiguration is performed only on multicast-capable links".
static embed_u8 ndp_link(embed_u8 *work)
{
    const embed_u16 able = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_MULTICAST);
    const NetifIo *const nf = ndp_interface(work);
    if (nf->status != IDEMIP_OK || (nf->flags & able) != able)
    {
        return NDP_DOWN;
    }
    return ((nf->flags & (embed_u16)IDEMIP_NETIF_FLAG_LINK_UP) != 0u) ? NDP_LIT : NDP_DARK;
}

// The interface changed, and the unit has not acted on it. An interface that waits for its link has no address yet.
static embed_bool ndp_changed(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    const embed_u8 link = ndp_link(work);
    return (embed_bool)((link == NDP_DOWN && ctx->up) || (link == NDP_LIT && !(ctx->up && ctx->linked)));
}

// The temporary addresses of a link that went away. This unit cannot tell another link from the same one, so each link
// that comes back has new ones, which the next Router Advertisement asks for.
//
// RFC 8981 sec 3.6: "existing temporary addresses for the corresponding interface MUST be removed, and new temporary
// addresses MUST be generated for use on the new link,"
static void ndp_drop_temporaries(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (row->kind == NDP_TEMPORARY && row->state != NDP_FREE)
        {
            ndp_end(work, i, NDP_FREE);
        }
    }
}

// RFC 4862 sec 5.3: "A node forms a link-local address whenever an interface becomes enabled." RFC 4861 sec 6.3.7 has
// the solicitations for a router then, and also when "The host re-attaches to a link after being detached for some
// time." A link that was down can have lost a solicitation of a test, so each test starts again.
static embed_bool ndp_watch(embed_u8 *work)
{
    NdpCtx *const ctx = NDP_CTX(work);
    ctx->linked = (embed_bool)(ctx->linked && ndp_link(work) == NDP_LIT);
    if (!ndp_changed(work))
    {
        return EMBED_FALSE;
    }
    if (ndp_link(work) == NDP_DOWN)
    {
        ndp_drop_all(work);
        ctx->up = EMBED_FALSE;
#if IDEMIP_ENABLE_ND6_ROUTER
        ctx->advert_len = 0u;
#endif
        ndp_disable(work, EMBED_FALSE);
        return EMBED_TRUE;
    }
    const embed_bool fresh = (embed_bool)!ctx->up;
    const embed_u8 index = ndp_spare(work);
    if (fresh && index == NDP_NONE)
    {
        return EMBED_FALSE; // each row waits to leave its group, and the link-local address needs one
    }
    ctx->up = EMBED_TRUE;
    ctx->linked = EMBED_TRUE;
    ndp_drop_temporaries(work);
#if IDEMIP_RUNS_NAT64_DNS
    ctx->ask_ms = ctx->now_ms + NDP_NAT64_DELAY_MS;
    ctx->renew = EMBED_TRUE; // the link can be one of another network
#endif
    if (ctx->disabled)
    {
        return EMBED_TRUE;
    }
    if (fresh)
    {
        ctx->starts++;
        NDP_IO(work)->runs = (embed_u8)(ctx->starts | 0x80u); // the bit has each one apart from 0
        const NdpMake make = {.prefix = g_ndp_link_local,
                              .valid_s = NDP_INFINITE,
                              .preferred_s = NDP_INFINITE,
                              .kind = NDP_LINK_LOCAL,
                              .delay = EMBED_TRUE};
        (void)ndp_make(work, index, &make);
    }
    for (embed_u8 i = 0u; i < NDP_ROWS && !fresh; i++)
    {
        if (NDP_ROW_AT(work, i)->state == NDP_TENTATIVE)
        {
            IDEMIP_DAD_IO(ctx->cfg.dad)->addr_args.addr = NDP_ROW_AT(work, i)->addr;
            Dad.stop(ctx->cfg.dad);
            (void)ndp_test(work, i, EMBED_TRUE);
        }
    }
    if (ctx->cfg.flag.router)
    {
        ndp_ra_announce(work);
        return EMBED_TRUE;
    }
    ndp_cache(work)->solicit_args.delayed = EMBED_FALSE;
    Nd6.solicit_start(ctx->cfg.nd6);
    return EMBED_TRUE;
}

// --- the time --------------------------------------------------------------------------------

// RFC 4862 sec 5.5.4 for the addresses of the prefixes, and RFC 8981 sec 3.5 for the next temporary one.
//
// RFC 8981 sec 3.6: "Hosts following this specification SHOULD generate new temporary addresses over time."
// RFC 8981 sec 3.6: "When the preferred lifetime expires, a new temporary address MUST be generated using the algorithm
// specified in Section 3.4"
static embed_bool ndp_age(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    SlaacIo *const slaac = ndp_slaac(work);
    slaac->tick_args.now_ms = ctx->now_ms;
    Slaac.tick(ctx->cfg.slaac);
    if (slaac->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    if (slaac->regenerate)
    {
        ndp_temporary(work, slaac->addr, EMBED_FALSE, EMBED_FALSE);
        return EMBED_TRUE;
    }
    const embed_u8 index = ndp_find(work, slaac->addr);
    if (slaac->event.invalidated && index != NDP_NONE)
    {
        ndp_end(work, index, NDP_FREE);
        ndp_tell(work, IDEMIP_NDP_EV_REMOVED);
    }
    ndp_refresh(work);
    return EMBED_TRUE;
}

// An address of the caller, whose lifetime netif ended.
static embed_bool ndp_age_given(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    NetifIo *const nf = IDEMIP_NETIF_IO(ctx->cfg.netif);
    nf->now_ms = ctx->now_ms;
    NetifAddr6.tick(ctx->cfg.netif);
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (!ndp_active(row) || !ndp_timed(row))
        {
            continue;
        }
        nf->addr6_args = (NetifAddr6Args){.addr = row->addr, .tentative = EMBED_TRUE};
        NetifAddr6.find(ctx->cfg.netif);
        if (nf->status != IDEMIP_OK)
        {
            ndp_end(work, i, NDP_FREE);
            ndp_tell(work, IDEMIP_NDP_EV_REMOVED);
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The lists that the routers gave.
//
// RFC 8106 sec 6.1: "For DNS repository management, the following two data structures SHOULD be synchronized with the
// Resolver Repository:"
static embed_bool ndp_age_lists(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    embed_u8 event = 0u;
    embed_bool asks = EMBED_FALSE;
    if (ctx->cfg.rdnss != EMBED_NULL)
    {
        RdnssIo *const dns = IDEMIP_RDNSS_IO(ctx->cfg.rdnss);
        dns->tick_args.now_ms = ctx->now_ms;
        Rdnss.tick(ctx->cfg.rdnss);
        if (dns->status == IDEMIP_OK)
        {
            event = IDEMIP_NDP_EV_SERVERS;
            ndp_servers(work);
        }
    }
#if IDEMIP_ENABLE_DNSSL
    if (ctx->cfg.dnssl != EMBED_NULL)
    {
        DnsslIo *const names = IDEMIP_DNSSL_IO(ctx->cfg.dnssl);
        names->tick_args.now_ms = ctx->now_ms;
        Dnssl.tick(ctx->cfg.dnssl);
        event |= names->changed ? IDEMIP_NDP_EV_SERVERS : 0u;
    }
#endif
#if IDEMIP_ENABLE_NAT64
    if (ctx->cfg.nat64 != EMBED_NULL)
    {
        Nat64Io *const nat = IDEMIP_NAT64_IO(ctx->cfg.nat64);
        nat->tick_args.now_ms = ctx->now_ms;
        Nat64.tick(ctx->cfg.nat64);
        // A prefix whose question is due stays in the list, so that is a step and no news.
        event |= nat->expired ? IDEMIP_NDP_EV_SERVERS : 0u;
        asks = nat->refresh;
#if IDEMIP_RUNS_NAT64_DNS
        NDP_CTX(work)->renew = (embed_bool)(ctx->renew || asks);
#endif
    }
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    if (ctx->cfg.pd_preferred != EMBED_NULL)
    {
        PdPreferredIo *const pd = IDEMIP_PD_PREFERRED_IO(ctx->cfg.pd_preferred);
        pd->tick_args.now_ms = ctx->now_ms;
        PdPreferred.tick(ctx->cfg.pd_preferred);
        event |= (pd->status == IDEMIP_OK) ? IDEMIP_NDP_EV_DELEGATE : 0u;
    }
#endif
    ndp_tell(work, event);
    return (embed_bool)(event != 0u || asks);
}

// RFC 7217 sec 6 and RFC 8981 sec 3.4 step 7: the next identifier after a duplicate. The row left its group first.
//
// RFC 8981 sec 3.4: "the host MUST generate a new randomized IID and repeat the previous steps as appropriate (starting
// from step 4), up to TEMP_IDGEN_RETRIES times."
static embed_bool ndp_retry(embed_u8 *work)
{
    const embed_u32 now_ms = NDP_CTX(work)->now_ms;
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow row = *NDP_ROW_AT(work, i);
        if (row.state == NDP_WAIT && (row.flags & NDP_JOINED) == 0u && ms.sooner(1u, now_ms, row.at_ms) == 0u)
        {
            const NdpMake make = {.prefix = row.addr,
                                  .valid_s = row.valid_s,
                                  .preferred_s = row.preferred_s,
                                  .kind = row.kind,
                                  .counter = row.counter};
            if (ndp_make(work, i, &make))
            {
                ndp_temporary(work, row.addr, EMBED_FALSE, EMBED_FALSE);
            }
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The next step of the tests.
static embed_bool ndp_run_tests(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    DadIo *const dad = IDEMIP_DAD_IO(ctx->cfg.dad);
    embed_u8 nonce[IDEMIP_DAD_NONCE_LEN];
    for (embed_u8 i = 0u; i < IDEMIP_DAD_NONCE_LEN; i++)
    {
        // Explicit cast narrows a random word to one octet.
        nonce[i] = (embed_u8)(ndp_random(work) >> 24);
    }
    dad->tick_args = (DadTickArgs){.nonce = nonce, .now_ms = ctx->now_ms};
    Dad.tick(ctx->cfg.dad);
    if (dad->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    const embed_u8 index = ndp_find(work, dad->target);
    return (embed_bool)(index == NDP_NONE || ndp_tested(work, index));
}

#if IDEMIP_RUNS_NAT64_DNS
// Whether this host needs the query. It has one to ask, and no router gives it a prefix.
//
// RFC 7050 sec 6: "A node SHOULD implement a configuration knob for disabling the Pref64::/n discovery feature."
static embed_bool ndp_wants_nat64(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    const NdpBindArgs *const cfg = &ctx->cfg;
    if (cfg->nat64 == EMBED_NULL || cfg->resolver == EMBED_NULL || cfg->flag.no_nat64_query || cfg->flag.router ||
        IDEMIP_RESOLVER_IO(cfg->resolver)->servers == 0u)
    {
        return EMBED_FALSE;
    }
    Nat64Io *const nat = IDEMIP_NAT64_IO(cfg->nat64);
    nat->map_args.index = 0u;
    Nat64.get(cfg->nat64);
    return (embed_bool)(nat->status != IDEMIP_OK || (nat->from_dns && ctx->renew));
}

// The records of the answer in the list, in the order that the server gave. The return is the prefixes there.
//
// RFC 7050 sec 3: "A node MUST look through all of the received AAAA resource records to collect one or more
// Pref64::/n."
// RFC 7050 sec 3: "The node MUST use all learned Pref64::/n when performing local IPv6 address synthesis and use the
// prefixes in the order received from the DNS64 server."
// RFC 7050 sec 3: "IPv6 addresses MUST be synthesized by using all discovered Pref64::/n prefixes in the received
// order."
static embed_u8 ndp_take_nat64(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    const ResolverIo *const dns = IDEMIP_RESOLVER_IO(ctx->cfg.resolver);
    Nat64Io *const nat = IDEMIP_NAT64_IO(ctx->cfg.nat64);
    embed_bool changed = EMBED_FALSE;
    embed_u8 held = 0u;
    for (embed_u8 i = 0u; i < dns->count; i++)
    {
        nat->aaaa_args = (Nat64AaaaArgs){.addr = dns->addrs + ((embed_word)i * IDEMIP_DNS_ADDR_LEN),
                                         .ttl_s = dns->ttl_s,
                                         .now_ms = ctx->now_ms,
                                         .last = (embed_bool)(i + 1u == dns->count)};
        Nat64.aaaa_in(ctx->cfg.nat64);
        changed = (embed_bool)(changed || nat->changed);
        held = nat->prefixes;
    }
    ndp_tell(work, changed ? IDEMIP_NDP_EV_SERVERS : 0u);
    return held;
}

// The query for the prefixes, and its answer. The question goes past the cache, which can have the answer of another
// network.
//
// RFC 7050 sec 3: "SHALL send a DNS query for AAAA resource records of the Well-Known IPv4-only Name"
// RFC 7050 sec 3: "In the case of timeout, the node SHOULD retransmit the DNS query like any other DNS query the node
// makes [RFC1035]."
// RFC 7050 sec 3: "the node MUST obey the Time to Live (TTL) [RFC1035] of the response before resending the AAAA
// resource record query."
static embed_bool ndp_ask_nat64(embed_u8 *work)
{
    NdpCtx *const ctx = NDP_CTX(work);
    if (ms.sooner(1u, ctx->now_ms, ctx->ask_ms) != 0u)
    {
        return EMBED_FALSE;
    }
    if (!ndp_wants_nat64(work))
    {
        ctx->ask_ms = ctx->now_ms;
        return EMBED_FALSE;
    }
    ResolverIo *const dns = IDEMIP_RESOLVER_IO(ctx->cfg.resolver);
    const ResolverNameArgs other = dns->name_args; // the question of the application stays where it is
    dns->name_args = (ResolverNameArgs){.name = IDEMIP_NAT64_WKN,
                                        .type = IDEMIP_DNS_TYPE_AAAA,
                                        .fresh = EMBED_TRUE,
                                        .as_given = EMBED_TRUE,
                                        .now_ms = ctx->now_ms,
                                        .rand = ndp_random(work)};
    Resolver.resolve(ctx->cfg.resolver);
    dns->name_args = other;
    if (dns->status == IDEMIP_BUSY)
    {
        ctx->ask_ms = ctx->now_ms + NDP_NAT64_LOOK_MS;
        return EMBED_FALSE;
    }
    if (dns->failed)
    {
        // The cache of the resolver has the failure, and it says how long the question waits (RFC 9520 sec 3.2).
        ctx->ask_ms = ctx->now_ms + (IDEMIP_DNS_FAIL_TTL_S * NDP_MS_PER_S);
        return EMBED_TRUE;
    }
    ctx->renew = EMBED_FALSE;
    ctx->ask_ms = ctx->now_ms + ((ndp_take_nat64(work) != 0u) ? 0u : IDEMIP_NAT64_RETRY_S * NDP_MS_PER_S);
    return EMBED_TRUE;
}
#else
static embed_bool ndp_ask_nat64(embed_u8 *work)
{
    (void)work;
    return EMBED_FALSE;
}
#endif

static embed_bool ndp_step(embed_u8 *work)
{
    const NdpCtx *const ctx = NDP_CTX(work);
    if (ndp_watch(work) || ndp_age(work) || ndp_age_given(work) || ndp_age_lists(work) || ndp_groups(work))
    {
        return EMBED_TRUE;
    }
    return (embed_bool)(ctx->up && ctx->linked && !ctx->disabled &&
                        (ndp_owed(work) || ndp_retry(work) || ndp_run_tests(work) || ndp_advertise(work) ||
                         ndp_ask_nat64(work)));
}

// --- the entries --------------------------------------------------------------------------------

void idemip_ndp_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_NDP_OFF_CTX, .val = 0, .bytes = NDP_STATE_BYTES);
    NDP_CTX(work)->ready = NDP_READY;
    NDP_IO(work)->runs = 0u;
    NDP_IO(work)->status = IDEMIP_OK;
}

// RFC 4861 sec 6.2.4: "A host MUST NOT send Router Advertisement messages at any time."
void idemip_ndp_bind(embed_u8 *work)
{
    static const IdemIpDadCfg usual = {.transmits = IDEMIP_DAD_TRANSMITS_DEFAULT};
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    const NdpBindArgs *const args = &io->bind_args;
    io->status = IDEMIP_ERR;
    const embed_bool whole =
        (embed_bool)(args->netif != EMBED_NULL && args->nd6 != EMBED_NULL && args->dad != EMBED_NULL &&
                     args->slaac != EMBED_NULL && args->output != EMBED_NULL);
    const embed_bool named = (embed_bool)(args->network_id_len <= IDEMIP_IID_NETWORK_ID_MAX &&
                                          (args->network_id != EMBED_NULL || args->network_id_len == 0u));
    if (NDP_CTX(work)->ready != NDP_READY || !whole || !named || args->index >= IDEMIP_NETIF_COUNT ||
        !ndp_rules_ok(args))
    {
        return;
    }
#if IDEMIP_ENABLE_ND6_ROUTER
    if (args->ra != EMBED_NULL && !args->flag.router)
    {
        return;
    }
#endif
    IDEMIP_DAD_IO(args->dad)->bind_args.cfg = (args->dad_cfg != EMBED_NULL) ? args->dad_cfg : &usual;
    Dad.bind(args->dad);
    if (IDEMIP_DAD_IO(args->dad)->status != IDEMIP_OK)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &NDP_CTX(work)->cfg, .src = args,
               .bytes = EMBED_SIZEOF(NDP_CTX(work)->cfg));
    io->events = 0u;
    io->links = 0u;
    io->delegates = 0u;
    mmgr_buf_zero(io->duplicate, IDEMIP_IP6_ADDR_LEN);
    io->status = IDEMIP_OK;
}

// RFC 8504 sec 5.4: "Neighbor Discovery MUST be supported with the noted exceptions below."
//
// RFC 8504 sec 5.4: "All nodes MUST support the sending and receiving of Neighbor Solicitation (NS) and Neighbor
// Advertisement (NA) messages."
void idemip_ndp_input(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    const NdpInputArgs *const args = &io->input_args;
    if (!ndp_begin(work, args->now_ms, args->rand) || args->src == EMBED_NULL || args->dst == EMBED_NULL ||
        args->msg == EMBED_NULL || args->len < IDEMIP_ICMP6_RS_HDR_LEN || !idemip_icmp6_is_nd(args->msg[0]))
    {
        return;
    }
    const embed_u8 type = args->msg[0];
    const embed_word header = idemip_icmp6_nd_hdr_len(type);
    if (args->len < header || !idemip_icmp6_nd_opts_ok(args->msg + header, args->len - header))
    {
        return;
    }
    if (!NDP_CTX(work)->up || NDP_CTX(work)->disabled)
    {
        io->status = IDEMIP_OK; // the interface has no IPv6, so no message changes a thing
        return;
    }
    embed_bool valid = EMBED_FALSE;
    if (type == (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT)
    {
        valid = ndp_solicited(work, args);
    }
    else if (type == (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT)
    {
        valid = ndp_advertised(work, args);
    }
    else if (type == (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT)
    {
        valid = ndp_router_advert(work, args);
    }
    else if (type == (embed_u8)IDEMIP_ICMP6_REDIRECT)
    {
        valid = ndp_redirect(work, args);
    }
    else
    {
        valid = ndp_router_solicited(work, args);
    }
    io->status = valid ? IDEMIP_OK : IDEMIP_ERR;
}

// RFC 8504 sec 6.2: "A host SHOULD support assigning multiple addresses as described in [RFC7934]."
// RFC 4429 sec 3.1: "Optimistic DAD SHOULD NOT be used for manually entered addresses."
// RFC 4291 sec 2.6: "the nodes to which the address is assigned must be explicitly configured to know that it is an
// anycast address."
void idemip_ndp_assign(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    const NdpAddrArgs *const args = &io->addr_args;
    if (!ndp_begin(work, args->now_ms, 0u) || args->addr == EMBED_NULL || args->valid_s == 0u ||
        args->preferred_s > args->valid_s)
    {
        return;
    }
    if (!NDP_CTX(work)->up || NDP_CTX(work)->disabled)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_u8 index = ndp_find(work, args->addr);
    const embed_bool there = (embed_bool)(index != NDP_NONE);
    index = there ? index : ndp_spare(work);
    if (index == NDP_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    NdpRow *const row = NDP_ROW_AT(work, index);
    if (there && row->kind != NDP_GIVEN)
    {
        return;
    }
    if (!there)
    {
        *row = (NdpRow){.kind = NDP_GIVEN, .flags = args->anycast ? NDP_ANYCAST : 0u};
        ndp_copy(row->addr, args->addr);
        if (ndp_same(io->duplicate, args->addr))
        {
            mmgr_buf_zero(io->duplicate, IDEMIP_IP6_ADDR_LEN);
        }
    }
    row->at_ms = args->now_ms;
    row->valid_s = args->valid_s;
    row->preferred_s = args->preferred_s;
    if (there)
    {
        io->status = ndp_show(work, index);
        return;
    }
    if (!args->anycast)
    {
        io->status = ndp_test(work, index, EMBED_FALSE) ? IDEMIP_OK : IDEMIP_ERR;
        return;
    }
    row->state = NDP_ASSIGNED;
    io->status = ndp_show(work, index);
    if (io->status != IDEMIP_OK)
    {
        ndp_end(work, index, NDP_FREE);
        return;
    }
    (void)ndp_join(work, index);
}

#if IDEMIP_ENABLE_ND6_ROUTER

// One item of the messages of this interface. Its lifetime runs down, as the one of a delegated prefix does (RFC 9096
// sec 3.3). 0 where the list has no room, or 1.
//
// RFC 7084 sec 4.3: "The A and L flags' ([RFC4861]) settings SHOULD be user configurable."
// RFC 7084 sec 4.3: "The IPv6 CE router MUST make each LAN interface an advertising interface according to [RFC4861]."
static unsigned ndp_offer(embed_u8 *work, const NdpSubnetArgs *args, embed_u8 kind)
{
    embed_u8 *const ra = NDP_CTX(work)->cfg.ra;
    const embed_bool route = (embed_bool)(kind == IDEMIP_RA_ROUTE);
    const embed_u8 *const prefix = route ? args->route : args->prefix;
    if (ra == EMBED_NULL || prefix == EMBED_NULL)
    {
        return 1u;
    }
    RaIo *const io = ndp_ra(work);
    io->item_args = (RaItemArgs){.prefix = prefix,
                                 .valid_s = args->valid_s,
                                 .preferred_s = args->preferred_s,
                                 .kind = kind,
                                 .len = route ? args->route_len : (embed_u8)NDP_PREFIX_BITS,
                                 .on_link = (embed_bool)!args->off_link,
                                 .autonomous = (embed_bool)!args->manual,
                                 .counts = EMBED_TRUE};
    Ra.item_set(ra);
    return (unsigned)(io->status != IDEMIP_BUSY);
}

// The row of a subnet: the one of its unicast address, or of its anycast address.
static embed_u8 ndp_subnet_row(embed_u8 *work, const embed_u8 *prefix, embed_bool anycast)
{
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        if (row->state != NDP_FREE && row->kind == NDP_SUBNET && ((row->flags & NDP_ANYCAST) != 0u) == anycast &&
            idemip_bytes_eq(row->addr, prefix, NDP_PREFIX_LEN))
        {
            return i;
        }
    }
    return NDP_NONE;
}

// RFC 4291 sec 2.6.1: "All routers are required to support the Subnet-Router anycast addresses for the subnets to which
// they have interfaces." Its identifier is zero, and it has no test (RFC 4862 sec 5.4).
// RFC 5969 sec 5: "The 6rd CE and BR SHOULD support the IPv6 Subnet-Router anycast address [RFC4291] for its own 6rd
// delegated prefix."
static void ndp_make_anycast(embed_u8 *work, embed_u8 index, const NdpMake *make)
{
    NdpRow *const row = NDP_ROW_AT(work, index);
    *row = (NdpRow){.at_ms = NDP_CTX(work)->now_ms,
                    .valid_s = make->valid_s,
                    .preferred_s = make->preferred_s,
                    .kind = NDP_SUBNET,
                    .state = NDP_ASSIGNED,
                    .flags = NDP_ANYCAST};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->addr, .src = make->prefix, .bytes = NDP_PREFIX_LEN);
    if (ndp_show(work, index) != IDEMIP_OK)
    {
        ndp_end(work, index, NDP_FREE);
        return;
    }
    (void)ndp_join(work, index);
}

// One of the two addresses of the interface in a subnet. 0 where a table has no room for it, or 1.
//
// RFC 9762 sec 7.2: "it MUST act as though the addresses were assigned to that interface for the purposes of Neighbor
// Discovery and Duplicate Address Detection."
static unsigned ndp_subnet_address(embed_u8 *work, const NdpMake *make, embed_bool anycast)
{
    const embed_u8 there = ndp_subnet_row(work, make->prefix, anycast);
    const embed_u8 index = (there != NDP_NONE) ? there : ndp_spare(work);
    if (index == NDP_NONE)
    {
        return 0u;
    }
    NdpRow *const row = NDP_ROW_AT(work, index);
    if (there == NDP_NONE)
    {
        if (anycast)
        {
            ndp_make_anycast(work, index, make);
        }
        else
        {
            (void)ndp_make(work, index, make);
        }
        return (unsigned)(row->state != NDP_FREE);
    }
    const embed_u32 ahead = (row->state == NDP_WAIT) ? IDEMIP_IID_IDGEN_DELAY_MS : 0u;
    row->valid_s = ndp_left(make->valid_s, ahead);
    row->preferred_s = ndp_left(make->preferred_s, ahead);
    if (ndp_active(row))
    {
        row->at_ms = NDP_CTX(work)->now_ms;
        (void)ndp_show(work, index);
    }
    return 1u;
}

static void ndp_subnet_ends(embed_u8 *work, const embed_u8 *prefix)
{
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_u8 index = ndp_subnet_row(work, prefix, (embed_bool)(i == 1u));
        if (index != NDP_NONE)
        {
            ndp_end(work, index, NDP_FREE);
            ndp_tell(work, IDEMIP_NDP_EV_REMOVED);
        }
    }
}

void idemip_ndp_subnet(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    const NdpSubnetArgs *const args = &io->subnet_args;
    if (!ndp_begin(work, args->now_ms, args->rand) || (args->prefix == EMBED_NULL && args->route == EMBED_NULL) ||
        args->preferred_s > args->valid_s || args->route_len > IDEMIP_IP6_ADDR_LEN * 8u)
    {
        return;
    }
    if (args->valid_s != 0u && io->runs == 0u)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    unsigned room = ndp_offer(work, args, IDEMIP_RA_PREFIX) & ndp_offer(work, args, IDEMIP_RA_ROUTE);
    io->status = (room != 0u) ? IDEMIP_OK : IDEMIP_BUSY;
    if (args->prefix == EMBED_NULL)
    {
        return;
    }
    Nd6Io *const nd = ndp_cache(work);
    nd->prefix_args = (Nd6PrefixArgs){.prefix = args->prefix,
                                      .lifetime_s = args->valid_s,
                                      .preferred_s = args->preferred_s,
                                      .prefix_len = NDP_PREFIX_BITS,
                                      .on_link = EMBED_TRUE};
    Nd6.prefix_set(NDP_CTX(work)->cfg.nd6);
    room &= (unsigned)(nd->status == IDEMIP_OK);
    if (args->valid_s == 0u)
    {
        ndp_subnet_ends(work, args->prefix);
        return;
    }
    const NdpMake make = {
        .prefix = args->prefix, .valid_s = args->valid_s, .preferred_s = args->preferred_s, .kind = NDP_SUBNET};
    room &= ndp_subnet_address(work, &make, EMBED_FALSE);
    room &= ndp_subnet_address(work, &make, EMBED_TRUE);
    io->status = (room != 0u) ? IDEMIP_OK : IDEMIP_BUSY;
}

#endif

void idemip_ndp_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    io->found = EMBED_NULL;
    if (!ndp_begin(work, io->addr_args.now_ms, 0u))
    {
        return;
    }
    embed_u8 index = NDP_NONE;
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        const embed_bool wanted = (io->addr_args.addr == EMBED_NULL) ? (embed_bool)(row->kind == NDP_LINK_LOCAL)
                                                                     : ndp_same(row->addr, io->addr_args.addr);
        index = (wanted && ndp_active(row)) ? i : index;
    }
    if (index == NDP_NONE)
    {
        return;
    }
    io->found = NDP_ROW_AT(work, index)->addr;
    io->status = (NDP_ROW_AT(work, index)->state == NDP_ASSIGNED) ? IDEMIP_OK : IDEMIP_BUSY;
}

void idemip_ndp_remove(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    if (!ndp_begin(work, io->addr_args.now_ms, 0u) || io->addr_args.addr == EMBED_NULL)
    {
        return;
    }
    const embed_u8 index = ndp_find(work, io->addr_args.addr);
    if (index == NDP_NONE || NDP_ROW_AT(work, index)->kind != NDP_GIVEN)
    {
        return;
    }
    ndp_end(work, index, NDP_FREE);
    io->status = IDEMIP_OK;
}

// RFC 4861 sec 6.3.7: "The IP source address is set to either one of the interface's unicast addresses or the
// unspecified address. The Source Link-Layer Address option SHOULD be set to the host's link-layer address, if the IP
// source address is not the unspecified address."
//
// RFC 4861 sec 4.1: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.1: "MUST NOT be included if the Source Address is the unspecified address."
// RFC 4861 sec 4.1: "Otherwise, it SHOULD be included on link layers that have addresses."
void idemip_ndp_solicit(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    if (!ndp_begin(work, io->tick_args.now_ms, io->tick_args.rand))
    {
        return;
    }
    const NdpCtx *const ctx = NDP_CTX(work);
    io->status = IDEMIP_OK;
    if (!ctx->up || !ctx->linked || ctx->disabled || ctx->cfg.flag.router)
    {
        return;
    }
    NdpOwed note;
    mmgr_buf_zero(&note, EMBED_SIZEOF(note));
    note.len = IDEMIP_ICMP6_RS_HDR_LEN;
    note.row = NDP_NONE;
    note.msg[0] = (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT;
    ndp_copy(note.dst, g_ndp_all_routers);
    const embed_u8 own = ndp_own(work);
    if (own != NDP_NONE)
    {
        note.row = own;
        ndp_copy(note.src, NDP_ROW_AT(work, own)->addr);
        ndp_option_mac(work, &note, IDEMIP_ICMP6_ND_OPT_SLLA);
    }
    ndp_post(work, &note);
}

void idemip_ndp_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    if (ndp_begin(work, io->tick_args.now_ms, io->tick_args.rand))
    {
        io->status = ndp_step(work) ? IDEMIP_OK : IDEMIP_BUSY;
    }
}

static embed_u32 ndp_less(embed_u32 one, embed_u32 other)
{
    return (one < other) ? one : other;
}

// The time to the end of the first lifetime.
static embed_u32 ndp_until_age(embed_u8 *work)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    const embed_u32 now_ms = NDP_CTX(work)->now_ms;
    ndp_slaac(work)->tick_args.now_ms = now_ms;
    Slaac.wait(cfg->slaac);
    IDEMIP_NETIF_IO(cfg->netif)->now_ms = now_ms;
    NetifAddr6.wait(cfg->netif);
    embed_u32 until = ndp_less(ndp_slaac(work)->until_ms, IDEMIP_NETIF_IO(cfg->netif)->until_ms);
    if (cfg->rdnss != EMBED_NULL)
    {
        IDEMIP_RDNSS_IO(cfg->rdnss)->tick_args.now_ms = now_ms;
        Rdnss.wait(cfg->rdnss);
        until = ndp_less(until, IDEMIP_RDNSS_IO(cfg->rdnss)->until_ms);
    }
#if IDEMIP_ENABLE_DNSSL
    if (cfg->dnssl != EMBED_NULL)
    {
        IDEMIP_DNSSL_IO(cfg->dnssl)->tick_args.now_ms = now_ms;
        Dnssl.wait(cfg->dnssl);
        until = ndp_less(until, IDEMIP_DNSSL_IO(cfg->dnssl)->until_ms);
    }
#endif
#if IDEMIP_ENABLE_NAT64
    if (cfg->nat64 != EMBED_NULL)
    {
        IDEMIP_NAT64_IO(cfg->nat64)->tick_args.now_ms = now_ms;
        Nat64.wait(cfg->nat64);
        until = ndp_less(until, IDEMIP_NAT64_IO(cfg->nat64)->until_ms);
    }
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    if (cfg->pd_preferred != EMBED_NULL)
    {
        IDEMIP_PD_PREFERRED_IO(cfg->pd_preferred)->tick_args.now_ms = now_ms;
        PdPreferred.wait(cfg->pd_preferred);
        until = ndp_less(until, IDEMIP_PD_PREFERRED_IO(cfg->pd_preferred)->until_ms);
    }
#endif
    return until;
}

// The time to the next message and to the next step of a test. A link that is down has none.
static embed_u32 ndp_until_send(embed_u8 *work)
{
    const NdpBindArgs *const cfg = &NDP_CTX(work)->cfg;
    const embed_u32 now_ms = NDP_CTX(work)->now_ms;
    IDEMIP_DAD_IO(cfg->dad)->tick_args.now_ms = now_ms;
    Dad.wait(cfg->dad);
    embed_u32 until = IDEMIP_DAD_IO(cfg->dad)->until_ms;
    for (embed_u8 i = 0u; i < IDEMIP_NDP_OWED; i++)
    {
        const NdpOwed *const owed = NDP_OWED_AT(work, i);
        until = owed->used ? ms.sooner(until, now_ms, owed->at_ms) : until;
    }
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        const NdpRow *const row = NDP_ROW_AT(work, i);
        until = (row->state == NDP_WAIT) ? ms.sooner(until, now_ms, row->at_ms) : until;
    }
#if IDEMIP_RUNS_NAT64_DNS
    until = ndp_wants_nat64(work) ? ms.sooner(until, now_ms, NDP_CTX(work)->ask_ms) : until;
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    if (cfg->ra != EMBED_NULL && ndp_own(work) != NDP_NONE)
    {
        const RaIo *const io = ndp_ra(work);
        Ra.wait(cfg->ra);
        until = (NDP_CTX(work)->advert_len != 0u) ? 0u : ndp_less(until, io->until_ms);
    }
#endif
    return until;
}

void idemip_ndp_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    NdpIo *const io = NDP_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!ndp_begin(work, io->tick_args.now_ms, 0u))
    {
        return;
    }
    const NdpCtx *const ctx = NDP_CTX(work);
    io->status = IDEMIP_OK;
    embed_u32 until = ndp_until_age(work);
    if (ctx->up && ctx->linked && !ctx->disabled)
    {
        until = ndp_less(until, ndp_until_send(work));
    }
    for (embed_u8 i = 0u; i < NDP_ROWS; i++)
    {
        until = (ndp_group_due(NDP_ROW_AT(work, i)) != 0u) ? 0u : until;
    }
    io->until_ms = (ndp_changed(work) || ndp_routers_due(work)) ? 0u : until;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
