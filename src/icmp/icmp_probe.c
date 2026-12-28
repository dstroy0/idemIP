// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmp_probe.c
 * @brief The judgement of an ICMP Extended Echo Request, and its reply (RFC 8335 sec 4).
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/icmp/icmp_probe.h"

#if IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

#include "src/checksum.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/icmp/icmp_ext.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/netif/netif.h"
#if IDEMIP_ENABLE_IPV4
#include "src/arp/arp_table.h"
#include "src/ip/ip4_addr.h"
#endif
#if IDEMIP_ENABLE_IPV6
#include "src/icmp/icmpv6.h"
#include "src/ip/ip6_addr.h"
#include "src/nd/nd6.h"
#endif

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define PROBE_READY 0x50524F42u

#define PROBE_NAME_BYTES IDEMIP_ICMP_PROBE_NAME_BYTES
#define PROBE_IP4_BYTES 4u

// The payload of an object by index, and the AFI, the length and the Reserved octet of one by address.
#define PROBE_INDEX_BYTES 4u
#define PROBE_ADDR_HDR_BYTES 4u
#define PROBE_ADDR_OFF_LEN 2u

#define PROBE_ALLOW_KINDS                                                                                              \
    (IDEMIP_ICMP_PROBE_ALLOW_NAME | IDEMIP_ICMP_PROBE_ALLOW_INDEX | IDEMIP_ICMP_PROBE_ALLOW_ADDRESS)

typedef struct
{
    embed_u8 *netif;
    embed_u8 *arp;
    embed_u32 ready;
    embed_u32 refill_ms; // when the count of tokens was right
    embed_u8 tokens;
    embed_bool on;
    embed_bool local;
    embed_bool remote;
} IcmpProbeCtx;

// One interface. A name has zeros after it, and no name is all zeros.
typedef struct
{
    embed_u8 *nd6;
    embed_u8 name[PROBE_NAME_BYTES];
    embed_bool refuse;
} IcmpProbeIf;

// One prefix. Its bits past prefix_len are zero, and a free row has an ip_version of 0.
typedef struct
{
    embed_u8 prefix[IDEMIP_ICMP_PROBE_ADDR_BYTES];
    embed_u8 ip_version;
    embed_u8 prefix_len;
    embed_u8 allow;
    embed_u8 pad;
} IcmpProbePermit;

IDEMIP_ASSERT_REGION(IDEMIP_ICMP_PROBE_OFF_CTX, EMBED_SIZEOF(IcmpProbeCtx), IDEMIP_ICMP_PROBE_OFF_IFS,
                     "icmp_probe's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(IcmpProbeIf) <= IDEMIP_ICMP_PROBE_IF_BYTES,
                    "IDEMIP_ICMP_PROBE_IF_BYTES is short of the row of an interface");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(IcmpProbePermit) == IDEMIP_ICMP_PROBE_PERMIT_BYTES,
                    "IDEMIP_ICMP_PROBE_PERMIT_BYTES must be the row of a prefix");
EMBED_STATIC_ASSERT(IDEMIP_ICMP_PROBE_OFF_PERMITS + (IDEMIP_ICMP_PROBE_PERMITS * IDEMIP_ICMP_PROBE_PERMIT_BYTES) <=
                        IDEMIP_ICMP_PROBE_BORROW,
                    "IDEMIP_ICMP_PROBE_BORROW is short of the two tables");
EMBED_STATIC_ASSERT((IDEMIP_ICMP_PROBE_CTX_BYTES & 7u) == 0u,
                    "IDEMIP_ICMP_PROBE_CTX_BYTES must be a multiple of 8: a row starts with a pointer");
EMBED_STATIC_ASSERT(PROBE_NAME_BYTES >= 4u && (PROBE_NAME_BYTES & 3u) == 0u,
                    "IDEMIP_ICMP_PROBE_NAME_BYTES must be a multiple of 4");
EMBED_STATIC_ASSERT(IDEMIP_ICMP_PROBE_PERMITS >= 1u && IDEMIP_ICMP_PROBE_PERMITS <= 255u,
                    "IDEMIP_ICMP_PROBE_PERMITS must be from 1 to 255");
EMBED_STATIC_ASSERT(IDEMIP_ICMP_PROBE_BUCKET >= 1u && IDEMIP_ICMP_PROBE_BUCKET <= 255u &&
                        IDEMIP_ICMP_PROBE_TOKEN_MS >= 1u,
                    "IDEMIP_ICMP_PROBE_BUCKET must be from 1 to 255, and IDEMIP_ICMP_PROBE_TOKEN_MS at least 1");

// The regions, at their offsets in the caller's borrow.
#define PROBE_IO(w) IDEMIP_ICMP_PROBE_IO(w)
#define PROBE_CTX(w) ((IcmpProbeCtx *)(void *)((w) + IDEMIP_ICMP_PROBE_OFF_CTX))
#define PROBE_IF_AT(w, i)                                                                                              \
    ((IcmpProbeIf *)(void *)((w) + IDEMIP_ICMP_PROBE_OFF_IFS + ((embed_word)(i) * IDEMIP_ICMP_PROBE_IF_BYTES)))
#define PROBE_PERMIT_AT(w, i)                                                                                          \
    ((IcmpProbePermit *)(void *)((w) + IDEMIP_ICMP_PROBE_OFF_PERMITS +                                                 \
                                 ((embed_word)(i) * IDEMIP_ICMP_PROBE_PERMIT_BYTES)))

// What the Interface Identification Object of a request asks for.
typedef struct
{
    const embed_u8 *data; // the name with its padding, or the octets of the address
    embed_word len;       // its octets
    embed_u32 if_index;
    embed_u16 afi;
    embed_u8 kind; // the C-Type, or 0 where the request has no one object of a known kind
    embed_bool ok;
} ProbeQuery;

// The start of each call: no result, and the status at ERR. False when the borrow had no clear.
static embed_bool probe_begin(embed_u8 *work)
{
    IcmpProbeIo *const io = PROBE_IO(work);
    io->status = IDEMIP_ERR;
    io->out_len = 0u;
    io->code = (embed_u8)IDEMIP_ICMP_PROBE_OK;
    return (embed_bool)(PROBE_CTX(work)->ready == PROBE_READY);
}

static embed_bool probe_version_ok(embed_u8 ip_version)
{
    return (embed_bool)((IDEMIP_ENABLE_IPV4 && ip_version == IDEMIP_IP4_VERSION) ||
                        (IDEMIP_ENABLE_IPV6 && ip_version == IDEMIP_IP6_VERSION));
}

// --- the policy of sec 8 -------------------------------------------------------------

// The leading bits of @p addr, as the prefix of a row. The rest of the 16 octets is zero.
static void probe_prefix(embed_u8 *out, const embed_u8 *addr, embed_u8 prefix_len)
{
    const embed_word whole = (embed_word)prefix_len >> 3;
    const embed_u8 bits = (embed_u8)(prefix_len & 7u);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0u, .bytes = IDEMIP_ICMP_PROBE_ADDR_BYTES);
    if (whole != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out, .src = addr, .bytes = whole);
    }
    if (bits != 0u)
    {
        // Explicit cast narrows a mask of the leading bits of one octet.
        out[whole] = (embed_u8)(addr[whole] & (0xFFu << (8u - bits)));
    }
}

// Sec 4 has the source "explicitly authorized" for the L-bit and for the kind. One row must have both. @p kinds has
// more than one bit where the request does not say its kind.
//
// RFC 8335 sec 8: "that it is not configured to support, it MUST silently discard the message."
static embed_bool probe_allowed(embed_u8 *work, const IcmpProbeRecvArgs *args, embed_u8 kinds, embed_u8 reach)
{
    for (embed_u8 at = 0u; at < (embed_u8)IDEMIP_ICMP_PROBE_PERMITS; at++)
    {
        const IcmpProbePermit *const row = PROBE_PERMIT_AT(work, at);
        if (row->ip_version != args->ip_version || (row->allow & kinds) == 0u || (row->allow & reach) == 0u)
        {
            continue;
        }
        embed_u8 prefix[IDEMIP_ICMP_PROBE_ADDR_BYTES];
        probe_prefix(prefix, args->src, row->prefix_len);
        if (idemip_bytes_eq(prefix, row->prefix, EMBED_SIZEOF(prefix)))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Sec 4: "The Source Address of the incoming message is not a unicast address."
static embed_bool probe_source_ok(const IcmpProbeRecvArgs *args)
{
#if IDEMIP_ENABLE_IPV4
    if (args->ip_version == IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        const IdemIpIp4AddrType type = idemip_ip4_addr_type(
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = args->src, .width = MMGR_ENDIAN_32));
        return (embed_bool)(type == IDEMIP_IP4_TYPE_UNICAST || type == IDEMIP_IP4_TYPE_LINK_LOCAL);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    const IdemIpIp6Type type6 = idemip_ip6_addr_type(args->src);
    return (embed_bool)(type6 != IDEMIP_IP6_TYPE_MULTICAST && type6 != IDEMIP_IP6_TYPE_UNSPECIFIED);
#else
    return EMBED_FALSE;
#endif
}

// "implementations SHOULD rate-limit incoming ICMP Extended Echo Request messages": one token for each answer.
static embed_bool probe_token(IcmpProbeCtx *ctx, embed_u32 now_ms)
{
    const embed_u32 earned = (now_ms - ctx->refill_ms) / IDEMIP_ICMP_PROBE_TOKEN_MS;
    if (earned >= (embed_u32)IDEMIP_ICMP_PROBE_BUCKET - ctx->tokens)
    {
        ctx->tokens = (embed_u8)IDEMIP_ICMP_PROBE_BUCKET;
        ctx->refill_ms = now_ms;
    }
    else
    {
        // Explicit cast narrows a sum below the bucket, which is one octet.
        ctx->tokens = (embed_u8)(ctx->tokens + earned);
        ctx->refill_ms += earned * IDEMIP_ICMP_PROBE_TOKEN_MS;
    }
    if (ctx->tokens == 0u)
    {
        return EMBED_FALSE;
    }
    ctx->tokens--;
    return EMBED_TRUE;
}

// --- the request ----------------------------------------------------------------------

// The octets that a family has, or 0 for a family that this unit has no address of. The family 802 has more than one.
static embed_word probe_afi_bytes(embed_u16 afi)
{
    switch (afi)
    {
    case IDEMIP_ICMP_PROBE_AFI_IP4:
        return PROBE_IP4_BYTES;
    case IDEMIP_ICMP_PROBE_AFI_IP6:
        return IDEMIP_ICMP_PROBE_ADDR_BYTES;
    case IDEMIP_ICMP_PROBE_AFI_MAC48:
        return IDEMIP_MAC_LEN;
    default:
        return 0u;
    }
}

// Sec 2.1 Figure 2. The octets after the address are zero up to 32 bits, and the object ends there.
//
// RFC 8335 sec 2.1: "it MUST be padded with zeroes."
static void probe_address(ProbeQuery *query, const embed_u8 *payload, embed_word len)
{
    if (len < PROBE_ADDR_HDR_BYTES)
    {
        return;
    }
    const embed_word addr_len = payload[PROBE_ADDR_OFF_LEN];
    const embed_word padded = IDEMIP_ROUND_UP(addr_len, IDEMIP_ICMP_EXT_OBJ_UNIT);
    query->data = payload + PROBE_ADDR_HDR_BYTES;
    query->len = addr_len;
    // Explicit cast narrows the read to its width.
    query->afi = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload, .width = MMGR_ENDIAN_16);
    const embed_word want = probe_afi_bytes(query->afi);
    query->ok =
        (embed_bool)(addr_len != 0u && len == PROBE_ADDR_HDR_BYTES + padded && (want == 0u || want == addr_len) &&
                     (padded == addr_len || idemip_bytes_zero(query->data + addr_len, padded - addr_len)));
}

// Sec 4.1. A query is not ok where its Code is Malformed Query.
//
// RFC 8335 sec 4.1: "The Code field MUST be set to (1) Malformed Query if any of the following conditions apply:"
static ProbeQuery probe_parse(const embed_u8 *msg, embed_word len)
{
    ProbeQuery query;
    mmgr_buf_zero(&query, EMBED_SIZEOF(query));
    const embed_u8 *const ext = msg + IDEMIP_ICMP_PROBE_HDR_LEN;
    // Explicit cast narrows the extension: the message has its header at least.
    const embed_word ext_len = (embed_word)(len - IDEMIP_ICMP_PROBE_HDR_LEN);
    if (!icmp_ext.valid(ext, ext_len))
    {
        return query;
    }
    // Each pass reads one object, and the check above has each of them inside the structure.
    const embed_u8 *object = EMBED_NULL;
    // Explicit cast narrows the read to its width.
    for (embed_word at = IDEMIP_ICMP_EXT_HDR_LEN; at < ext_len;
         at += (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ext + at, .width = MMGR_ENDIAN_16))
    {
        if (ext[at + IDEMIP_ICMP_EXT_OBJ_OFF_CLASS] != IDEMIP_ICMP_PROBE_CLASS)
        {
            continue;
        }
        if (object != EMBED_NULL)
        {
            return query;
        }
        object = ext + at;
    }
    if (object == EMBED_NULL)
    {
        return query;
    }
    const embed_u8 *const payload = object + IDEMIP_ICMP_EXT_OBJ_HDR_LEN;
    // Explicit cast narrows the read to its width.
    // Explicit cast narrows the payload: the check of the structure has each object at its header or more.
    const embed_word payload_len =
        (embed_word)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = object, .width = MMGR_ENDIAN_16) -
                     IDEMIP_ICMP_EXT_OBJ_HDR_LEN);
    switch (object[IDEMIP_ICMP_EXT_OBJ_OFF_CTYPE])
    {
    case IDEMIP_PROBE_BY_NAME:
        query.kind = (embed_u8)IDEMIP_PROBE_BY_NAME;
        query.data = payload;
        query.len = payload_len;
        query.ok = (embed_bool)(payload_len != 0u && payload[0] != 0u);
        break;
    case IDEMIP_PROBE_BY_INDEX:
        query.kind = (embed_u8)IDEMIP_PROBE_BY_INDEX;
        query.ok = (embed_bool)(payload_len == PROBE_INDEX_BYTES);
        // Explicit cast narrows the read to its width.
        query.if_index =
            query.ok ? (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = payload, .width = MMGR_ENDIAN_32)
                     : 0u;
        break;
    case IDEMIP_PROBE_BY_ADDRESS:
        query.kind = (embed_u8)IDEMIP_PROBE_BY_ADDRESS;
        probe_address(&query, payload, payload_len);
        break;
    default:
        break;
    }
    return query;
}

static embed_bool probe_is_mac(const ProbeQuery *query)
{
    return (embed_bool)((query->afi == IDEMIP_ICMP_PROBE_AFI_802 || query->afi == IDEMIP_ICMP_PROBE_AFI_MAC48) &&
                        query->len == IDEMIP_MAC_LEN);
}

// --- an interface of this node -----------------------------------------------------------

#if IDEMIP_ENABLE_IPV6
// Whether the interface has the address @p addr, or any address for EMBED_NULL. RFC 4862 sec 2 has a tentative address
// and a duplicate one not assigned.
static embed_bool probe_if_addr6(embed_u8 *netif, embed_u8 index, const embed_u8 *addr)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif);
    for (embed_u8 slot = 0u; slot < (embed_u8)IDEMIP_IP6_ADDRESSES; slot++)
    {
        ni->addr6_args.index = index;
        ni->addr6_args.slot = slot;
        NetifAddr6.get(netif);
        if (ni->status == IDEMIP_OK &&
            (ni->addr6_state == IDEMIP_NETIF_ADDR6_PREFERRED || ni->addr6_state == IDEMIP_NETIF_ADDR6_DEPRECATED ||
             ni->addr6_state == IDEMIP_NETIF_ADDR6_OPTIMISTIC) &&
            (addr == EMBED_NULL || idemip_bytes_eq(ni->addr6, addr, IDEMIP_IP6_ADDR_LEN)))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}
#endif

// Whether the query names the interface whose record is in the operand block of the table.
//
// RFC 8335 sec 2.1: "the Object Payload MUST be the interface name as defined in"
static embed_bool probe_if_matches(embed_u8 *work, embed_u8 index, const ProbeQuery *query)
{
    embed_u8 *const netif = PROBE_CTX(work)->netif;
    if (query->kind == (embed_u8)IDEMIP_PROBE_BY_INDEX)
    {
        return (embed_bool)(query->if_index == (embed_u32)index + 1u);
    }
    if (query->kind == (embed_u8)IDEMIP_PROBE_BY_NAME)
    {
        // The row has zeros after the name, so the octets past the ones of the query are zero for the same name.
        const embed_u8 *const name = PROBE_IF_AT(work, index)->name;
        return (embed_bool)(query->len <= PROBE_NAME_BYTES && idemip_bytes_eq(name, query->data, query->len) &&
                            (query->len == PROBE_NAME_BYTES ||
                             idemip_bytes_zero(name + query->len, PROBE_NAME_BYTES - query->len)));
    }
    const NetifIo *const ni = IDEMIP_NETIF_IO(netif);
    if (probe_is_mac(query))
    {
        return idemip_bytes_eq(ni->hwaddr, query->data, IDEMIP_MAC_LEN);
    }
    if (query->afi == IDEMIP_ICMP_PROBE_AFI_IP4)
    {
        // An address is on one interface, and the record of that one is then in the operand block.
        // Explicit cast narrows the read to its width.
        IDEMIP_NETIF_IO(netif)->route_args.dst =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = query->data, .width = MMGR_ENDIAN_32);
        Netif.find4(netif);
        return (embed_bool)(ni->status == IDEMIP_OK && ni->index == index);
    }
#if IDEMIP_ENABLE_IPV6
    if (query->afi == IDEMIP_ICMP_PROBE_AFI_IP6)
    {
        return probe_if_addr6(netif, index, query->data);
    }
#endif
    return EMBED_FALSE;
}

// The three bits of sec 3 for the interface whose record is in the operand block of the table.
static embed_u8 probe_if_bits(embed_u8 *netif, embed_u8 index)
{
    const embed_u16 both = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    const NetifIo *const ni = IDEMIP_NETIF_IO(netif);
    if ((ni->flags & both) != both)
    {
        return 0u;
    }
    embed_u8 bits = (embed_u8)IDEMIP_ICMP_PROBE_ACTIVE;
    // Any address of the interface runs IPv4 on it, and near4 has 0 for an interface with none.
    IDEMIP_NETIF_IO(netif)->route_args = (NetifRouteArgs){.index = index};
    Netif.near4(netif);
    if (ni->addr != 0u)
    {
        bits |= (embed_u8)IDEMIP_ICMP_PROBE_RUNS_IP4;
    }
#if IDEMIP_ENABLE_IPV6
    if (probe_if_addr6(netif, index, EMBED_NULL))
    {
        bits |= (embed_u8)IDEMIP_ICMP_PROBE_RUNS_IP6;
    }
#endif
    return bits;
}

// Sec 4.1 with the L-bit. @return the Code, and the last octet of the reply in @p bits.
//
// RFC 8335 sec 4.1: "The Code field MUST be set to (2) No Such Interface if the L-bit is set"
// RFC 8335 sec 4.1: "The Code field MUST be set to (4) Multiple Interfaces Satisfy Query if any of the following
// conditions apply:"
static embed_u8 probe_local(embed_u8 *work, const ProbeQuery *query, embed_u8 *bits)
{
    embed_u8 *const netif = PROBE_CTX(work)->netif;
    embed_u8 found = 0u;
    if (netif == EMBED_NULL)
    {
        return (embed_u8)IDEMIP_ICMP_PROBE_NO_INTERFACE;
    }
    for (embed_u8 index = 0u; index < (embed_u8)IDEMIP_NETIF_COUNT; index++)
    {
        IDEMIP_NETIF_IO(netif)->if_args.index = index;
        Netif.get(netif);
        if (IDEMIP_NETIF_IO(netif)->status == IDEMIP_OK && probe_if_matches(work, index, query))
        {
            *bits = probe_if_bits(netif, index);
            found++;
        }
    }
    if (found == 1u)
    {
        return (embed_u8)IDEMIP_ICMP_PROBE_OK;
    }
    return (found == 0u) ? (embed_u8)IDEMIP_ICMP_PROBE_NO_INTERFACE : (embed_u8)IDEMIP_ICMP_PROBE_MULTIPLE;
}

// --- a neighbor ----------------------------------------------------------------------------

#if IDEMIP_ENABLE_IPV4
// The rows of the ARP table that the query names. A read by place leaves the age of a row, so a probe does not keep it.
static embed_u32 probe_arp(embed_u8 *arp, const ProbeQuery *query, IdemIpProbeState *state)
{
    ArpTableIo *const io = IDEMIP_ARP_IO(arp);
    const embed_bool by_mac = probe_is_mac(query);
    embed_u32 found = 0u;
    if (!by_mac && query->afi != IDEMIP_ICMP_PROBE_AFI_IP4)
    {
        return 0u;
    }
    for (embed_u8 at = 0u; at < (embed_u8)IDEMIP_ARP_ENTRIES; at++)
    {
        io->get_args.index = at;
        ArpTable.get(arp);
        if (io->status != IDEMIP_OK)
        {
            continue;
        }
        // Explicit cast narrows the read to its width.
        const embed_bool same =
            by_mac ? (embed_bool)(io->mac != EMBED_NULL && idemip_bytes_eq(io->mac, query->data, IDEMIP_MAC_LEN))
                   : (embed_bool)(io->ip == (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = query->data,
                                                                  .width = MMGR_ENDIAN_32));
        if (same)
        {
            *state =
                (io->state == IDEMIP_ARP_STATE_STABLE) ? IDEMIP_PROBE_STATE_REACHABLE : IDEMIP_PROBE_STATE_INCOMPLETE;
            found++;
        }
    }
    return found;
}
#endif

#if IDEMIP_ENABLE_IPV6
// The State of sec 3 for a state of RFC 4861 sec 7.3.2. RFC 7048 sec 3 keeps an entry that got no answer, and that one
// is Failed.
static IdemIpProbeState probe_nd6_state(IdemIpNd6State state)
{
    static const IdemIpProbeState states[] = {
        [IDEMIP_ND6_INCOMPLETE] = IDEMIP_PROBE_STATE_INCOMPLETE, [IDEMIP_ND6_REACHABLE] = IDEMIP_PROBE_STATE_REACHABLE,
        [IDEMIP_ND6_STALE] = IDEMIP_PROBE_STATE_STALE,           [IDEMIP_ND6_DELAY] = IDEMIP_PROBE_STATE_DELAY,
        [IDEMIP_ND6_PROBE] = IDEMIP_PROBE_STATE_PROBE,           [IDEMIP_ND6_UNREACHABLE] = IDEMIP_PROBE_STATE_FAILED};
    return states[state];
}

// The entries of one Neighbor Cache that the query names.
static embed_u32 probe_nd6(embed_u8 *nd6, const ProbeQuery *query, IdemIpProbeState *state)
{
    Nd6Io *const io = IDEMIP_ND6_IO(nd6);
    embed_u32 found = 0u;
    if (query->afi == IDEMIP_ICMP_PROBE_AFI_IP6)
    {
        io->neighbor_args.addr = query->data;
        Nd6Cache.neighbor_find(nd6);
        if (io->status == IDEMIP_OK)
        {
            *state = probe_nd6_state(io->state);
            found++;
        }
        return found;
    }
    if (!probe_is_mac(query))
    {
        return 0u;
    }
    for (embed_u8 at = 0u; at < (embed_u8)IDEMIP_ND6_NUM_NEIGHBORS; at++)
    {
        io->neighbor_args.index = at;
        Nd6Cache.neighbor_get(nd6);
        if (io->status == IDEMIP_OK && io->lladdr != EMBED_NULL &&
            idemip_bytes_eq(io->lladdr, query->data, IDEMIP_MAC_LEN))
        {
            *state = probe_nd6_state(io->state);
            found++;
        }
    }
    return found;
}
#endif

// Sec 4.1 without the L-bit. @return the Code, and the last octet of the reply in @p bits.
//
// RFC 8335 sec 4.1: "The Code field MUST be set to (3) No Such Table Entry if the L-bit is clear"
static embed_u8 probe_remote(embed_u8 *work, const ProbeQuery *query, embed_u8 *bits)
{
    IdemIpProbeState state = IDEMIP_PROBE_STATE_NONE;
    embed_u32 found = 0u;
#if IDEMIP_ENABLE_IPV4
    if (PROBE_CTX(work)->arp != EMBED_NULL)
    {
        found += probe_arp(PROBE_CTX(work)->arp, query, &state);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    for (embed_u8 index = 0u; index < (embed_u8)IDEMIP_NETIF_COUNT; index++)
    {
        embed_u8 *const nd6 = PROBE_IF_AT(work, index)->nd6;
        if (nd6 != EMBED_NULL)
        {
            found += probe_nd6(nd6, query, &state);
        }
    }
#endif
    if (found == 1u)
    {
        // Explicit cast narrows a State of three bits at the top of the octet.
        *bits = (embed_u8)((embed_u32)state << IDEMIP_ICMP_PROBE_STATE_SHIFT);
        return (embed_u8)IDEMIP_ICMP_PROBE_OK;
    }
    return (found == 0u) ? (embed_u8)IDEMIP_ICMP_PROBE_NO_ENTRY : (embed_u8)IDEMIP_ICMP_PROBE_MULTIPLE;
}

// --- the messages that go out -------------------------------------------------------------------

// The ICMP checksum of the version. RFC 4443 sec 2.3 has the two addresses in the one of ICMPv6.
static void probe_seal(embed_u8 *msg, embed_word len, embed_u8 ip_version, const embed_u8 *src, const embed_u8 *dst)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2, .val = 0u, .width = MMGR_ENDIAN_16);
#if IDEMIP_ENABLE_IPV6
    if (ip_version == IDEMIP_IP6_VERSION)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2,
                   .val = idemip_icmp6_cksum_compute(msg, len, src, dst), .width = MMGR_ENDIAN_16);
        return;
    }
#else
    (void)ip_version;
    (void)src;
    (void)dst;
#endif
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2, .val = idemip_cksum(msg, len), .width = MMGR_ENDIAN_16);
}

void idemip_icmp_probe_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    mmgr_buf_zero(work, IDEMIP_ICMP_PROBE_BORROW);
    IcmpProbeCtx *const ctx = PROBE_CTX(work);
    ctx->tokens = (embed_u8)IDEMIP_ICMP_PROBE_BUCKET;
    // Sec 8: "By default, the option to set the L-bit is enabled and the option to clear the L-bit is disabled."
    ctx->local = EMBED_TRUE;
    ctx->ready = PROBE_READY;
    PROBE_IO(work)->status = IDEMIP_OK;
}

void idemip_icmp_probe_bind(embed_u8 *work)
{
    if (!work || !probe_begin(work))
    {
        return;
    }
    IcmpProbeIo *const io = PROBE_IO(work);
    PROBE_CTX(work)->netif = io->bind_args.netif;
    PROBE_CTX(work)->arp = io->bind_args.arp;
    io->status = IDEMIP_OK;
}

void idemip_icmp_probe_if_set(embed_u8 *work)
{
    if (!work || !probe_begin(work))
    {
        return;
    }
    IcmpProbeIo *const io = PROBE_IO(work);
    const IcmpProbeIfArgs *const args = &io->if_args;
    embed_u8 name[PROBE_NAME_BYTES] = {0u};
    if (args->index >= (embed_u8)IDEMIP_NETIF_COUNT)
    {
        return;
    }
    if (args->name != EMBED_NULL)
    {
        if (args->name_len == 0u || args->name_len > PROBE_NAME_BYTES || args->name[0] == 0u)
        {
            return;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = name, .src = args->name, .bytes = args->name_len);
        for (embed_u8 at = 0u; at < (embed_u8)IDEMIP_NETIF_COUNT; at++)
        {
            if (at != args->index && idemip_bytes_eq(PROBE_IF_AT(work, at)->name, name, EMBED_SIZEOF(name)))
            {
                return;
            }
        }
    }
    IcmpProbeIf *const row = PROBE_IF_AT(work, args->index);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->name, .src = name, .bytes = EMBED_SIZEOF(name));
    row->nd6 = args->nd6;
    row->refuse = args->refuse;
    io->status = IDEMIP_OK;
}

// RFC 8335 sec 8: "nodes that support ICMP Extended Echo functionality MUST support the following configuration
// options:"
void idemip_icmp_probe_set(embed_u8 *work)
{
    if (!work || !probe_begin(work))
    {
        return;
    }
    IcmpProbeIo *const io = PROBE_IO(work);
    IcmpProbeCtx *const ctx = PROBE_CTX(work);
    ctx->on = io->set_args.on;
    ctx->local = io->set_args.local;
    ctx->remote = io->set_args.remote;
    io->status = IDEMIP_OK;
}

void idemip_icmp_probe_permit(embed_u8 *work)
{
    if (!work || !probe_begin(work))
    {
        return;
    }
    IcmpProbeIo *const io = PROBE_IO(work);
    const IcmpProbePermitArgs *const args = &io->permit_args;
    const embed_u8 most = (args->ip_version == IDEMIP_IP4_VERSION) ? 32u : 128u;
    if (args->prefix == EMBED_NULL || !probe_version_ok(args->ip_version) || args->prefix_len > most)
    {
        return;
    }
    embed_u8 prefix[IDEMIP_ICMP_PROBE_ADDR_BYTES];
    probe_prefix(prefix, args->prefix, args->prefix_len);
    IcmpProbePermit *row = EMBED_NULL;
    for (embed_u8 at = 0u; at < (embed_u8)IDEMIP_ICMP_PROBE_PERMITS; at++)
    {
        IcmpProbePermit *const here = PROBE_PERMIT_AT(work, at);
        if (here->ip_version == args->ip_version && here->prefix_len == args->prefix_len &&
            idemip_bytes_eq(here->prefix, prefix, EMBED_SIZEOF(prefix)))
        {
            row = here;
            break;
        }
        if (here->ip_version == 0u && row == EMBED_NULL)
        {
            row = here;
        }
    }
    if (args->allow == 0u)
    {
        // A row that is free already stays the same.
        if (row != EMBED_NULL)
        {
            mmgr_buf_zero(row, EMBED_SIZEOF(*row));
        }
        io->status = IDEMIP_OK;
        return;
    }
    if (row == EMBED_NULL)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->prefix, .src = prefix, .bytes = EMBED_SIZEOF(prefix));
    row->ip_version = args->ip_version;
    row->prefix_len = args->prefix_len;
    row->allow = args->allow;
    io->status = IDEMIP_OK;
}

// RFC 8335 sec 2: "Code: MUST be set to 0 and MUST be ignored upon receipt."
//
// RFC 8335 sec 3: "If Code is not equal to 0, this field MUST be set to 0 and ignored upon receipt."
// RFC 8335 sec 3: "if the probed interface resides upon the proxy node, this field MUST be set to 0 and ignored upon
// receipt."
// RFC 8335 sec 3: "Res: This field MUST be set to 0 and ignored upon receipt."
// RFC 8335 sec 4: "the node MUST silently discard the incoming message:"
// RFC 8335 sec 4: "In either case, the responding node MUST do the following:"
// RFC 8335 sec 4.1: "Otherwise, the Code field MUST be set to (0) No Error."
void idemip_icmp_probe_recv(embed_u8 *work)
{
    if (!work || !probe_begin(work))
    {
        return;
    }
    IcmpProbeIo *const io = PROBE_IO(work);
    IcmpProbeCtx *const ctx = PROBE_CTX(work);
    const IcmpProbeRecvArgs *const args = &io->recv_args;
    if (args->msg == EMBED_NULL || args->src == EMBED_NULL || args->dst == EMBED_NULL || args->out == EMBED_NULL ||
        args->len < IDEMIP_ICMP_PROBE_HDR_LEN || args->out_cap < IDEMIP_ICMP_PROBE_HDR_LEN ||
        !probe_version_ok(args->ip_version))
    {
        return;
    }
    io->status = IDEMIP_OK;
    // Sec 4, the requests that a node "MUST silently discard".
    const embed_bool local = (embed_bool)((args->msg[IDEMIP_ICMP_PROBE_OFF_FLAGS] & IDEMIP_ICMP_PROBE_L) != 0u);
    if (!ctx->on || !(local ? ctx->local : ctx->remote) || args->group || args->netif >= (embed_u8)IDEMIP_NETIF_COUNT ||
        PROBE_IF_AT(work, args->netif)->refuse || !probe_source_ok(args))
    {
        return;
    }
    const ProbeQuery query = probe_parse(args->msg, args->len);
    // The bits of a permit are in the order of the C-Types, which start at 1.
    const embed_u8 kinds = (query.kind != 0u) ? (embed_u8)(1u << (query.kind - 1u)) : (embed_u8)PROBE_ALLOW_KINDS;
    const embed_u8 reach = local ? (embed_u8)IDEMIP_ICMP_PROBE_ALLOW_LOCAL : (embed_u8)IDEMIP_ICMP_PROBE_ALLOW_REMOTE;
    if (!probe_allowed(work, args, kinds, reach) || !probe_token(ctx, args->now_ms))
    {
        return;
    }

    embed_u8 bits = 0u;
    if (!query.ok || (!local && query.kind != (embed_u8)IDEMIP_PROBE_BY_ADDRESS))
    {
        io->code = (embed_u8)IDEMIP_ICMP_PROBE_MALFORMED;
    }
    else
    {
        io->code = local ? probe_local(work, &query, &bits) : probe_remote(work, &query, &bits);
    }
    // Explicit cast narrows the read to its width.
    embed_u8 *const out = args->out;
    out[0] = (args->ip_version == IDEMIP_IP4_VERSION) ? (embed_u8)IDEMIP_ICMP_EXT_ECHO_REPLY
                                                      : (embed_u8)IDEMIP_ICMP6_EXT_ECHO_REPLY;
    out[1] = io->code;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP_PROBE_OFF_ID,
               .val = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = args->msg + IDEMIP_ICMP_PROBE_OFF_ID,
                                            .width = MMGR_ENDIAN_16),
               .width = MMGR_ENDIAN_16);
    out[IDEMIP_ICMP_PROBE_OFF_SEQ] = args->msg[IDEMIP_ICMP_PROBE_OFF_SEQ];
    out[IDEMIP_ICMP_PROBE_OFF_FLAGS] = (io->code == IDEMIP_ICMP_PROBE_OK) ? bits : 0u;
    probe_seal(out, IDEMIP_ICMP_PROBE_HDR_LEN, args->ip_version, args->dst, args->src);
    io->out_len = IDEMIP_ICMP_PROBE_HDR_LEN;
}

// RFC 8335 sec 2: "Code: MUST be set to 0 and MUST be ignored upon receipt."
//
// RFC 8335 sec 2: "Reserved: This field MUST be set to 0 and ignored upon receipt."
// RFC 8335 sec 2: "the ICMP Extension Structure MUST contain exactly one instance of the Interface Identification
// Object"
// RFC 8335 sec 2: "If the L-bit is clear, the Interface Identification Object MUST identify the probed interface by
// address."
// RFC 8335 sec 2.1: "it MUST be padded with ASCII NULL characters."
// RFC 8335 sec 2.1: "Reserved: This field MUST be set to 0 and ignored upon receipt."
void idemip_icmp_probe_request(embed_u8 *work)
{
    if (!work || !probe_begin(work))
    {
        return;
    }
    IcmpProbeIo *const io = PROBE_IO(work);
    const IcmpProbeRequestArgs *const args = &io->request_args;
    const embed_bool by_index = (embed_bool)(args->kind == IDEMIP_PROBE_BY_INDEX);
    const embed_bool by_address = (embed_bool)(args->kind == IDEMIP_PROBE_BY_ADDRESS);
    if (args->out == EMBED_NULL || !probe_version_ok(args->ip_version) ||
        (args->ip_version == IDEMIP_IP6_VERSION && (args->src == EMBED_NULL || args->dst == EMBED_NULL)) ||
        !(by_index || by_address || args->kind == IDEMIP_PROBE_BY_NAME) || (!args->local && !by_address) ||
        (!by_index && (args->target == EMBED_NULL || args->target_len == 0u)))
    {
        return;
    }
    const embed_word head = by_address ? PROBE_ADDR_HDR_BYTES : 0u;
    const embed_word body = by_index ? PROBE_INDEX_BYTES : IDEMIP_ROUND_UP(args->target_len, IDEMIP_ICMP_EXT_OBJ_UNIT);
    // Explicit cast narrows a length of 264 octets at most.
    const embed_word object_len = (embed_word)(IDEMIP_ICMP_EXT_OBJ_HDR_LEN + head + body);
    const embed_word ext_len = IDEMIP_ICMP_EXT_HDR_LEN + object_len;
    const embed_word len = IDEMIP_ICMP_PROBE_HDR_LEN + ext_len;
    if (args->out_cap < len)
    {
        return;
    }
    embed_u8 *const out = args->out;
    embed_u8 *const ext = out + IDEMIP_ICMP_PROBE_HDR_LEN;
    embed_u8 *const object = ext + IDEMIP_ICMP_EXT_HDR_LEN;
    embed_u8 *const payload = object + IDEMIP_ICMP_EXT_OBJ_HDR_LEN;
    // The Code, the Reserved fields and the padding are zero.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = out, .val = 0u, .bytes = len);
    out[0] =
        (args->ip_version == IDEMIP_IP4_VERSION) ? (embed_u8)IDEMIP_ICMP_EXT_ECHO : (embed_u8)IDEMIP_ICMP6_EXT_ECHO;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP_PROBE_OFF_ID, .val = args->id,
               .width = MMGR_ENDIAN_16);
    out[IDEMIP_ICMP_PROBE_OFF_SEQ] = args->seq;
    out[IDEMIP_ICMP_PROBE_OFF_FLAGS] = args->local ? (embed_u8)IDEMIP_ICMP_PROBE_L : 0u;
    ext[0] = (embed_u8)(IDEMIP_ICMP_EXT_VERSION << IDEMIP_ICMP_EXT_VERSION_SHIFT);
    // Explicit cast narrows the length of the object, which is below 300 octets.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = object, .val = (embed_u16)object_len, .width = MMGR_ENDIAN_16);
    object[IDEMIP_ICMP_EXT_OBJ_OFF_CLASS] = (embed_u8)IDEMIP_ICMP_PROBE_CLASS;
    object[IDEMIP_ICMP_EXT_OBJ_OFF_CTYPE] = (embed_u8)args->kind;
    if (by_index)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = payload, .val = args->if_index, .width = MMGR_ENDIAN_32);
    }
    else
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = payload + head, .src = args->target, .bytes = args->target_len);
    }
    if (by_address)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = payload, .val = args->afi, .width = MMGR_ENDIAN_16);
        payload[PROBE_ADDR_OFF_LEN] = args->target_len;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ext + IDEMIP_ICMP_EXT_OFF_CKSUM,
               .val = idemip_cksum(ext, ext_len), .width = MMGR_ENDIAN_16);
    probe_seal(out, len, args->ip_version, args->src, args->dst);
    io->out_len = len;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
