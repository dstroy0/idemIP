// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_group.c
 * @brief The groups of each UDP binding, and the record of an interface that they make.
 *
 * A call first makes the record of the interface as it is after the change, and gives it to the group table. The row of
 * the binding changes only when that table takes it. So a refusal leaves both as they were.
 */

#include "src/udp/udp_group.h"

#include "src/igmp/igmp.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/mld/mld6.h"

#if IDEMIP_RUNS_UDP_GROUPS

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define UDP_GROUP_READY 0x55475250u

#define UDP_GROUP_NONE 0xFFu
#define UDP_GROUP_ROWS ((embed_u8)IDEMIP_UDP_GROUP_RECORDS)
#define UDP_GROUP_ADDR_BYTES 16u
#define UDP_GROUP_IP4_BYTES 4u

// One record. Its sources come after it, one after the other.
typedef struct
{
    embed_u8 group[UDP_GROUP_ADDR_BYTES];
    embed_u16 pcb;
    embed_u8 netif;
    embed_u8 ip_version; ///< 0 for a free row
    embed_u8 mode;
    embed_u8 nsrc;
} UdpGroupRow;

typedef struct
{
    embed_u32 ready;
    embed_bool bound;
    UdpGroupBindArgs units;
} UdpGroupCtx;

IDEMIP_ASSERT_REGION(IDEMIP_UDP_GROUP_OFF_CTX, EMBED_SIZEOF(UdpGroupCtx), IDEMIP_UDP_GROUP_OFF_UNION,
                     "udp_group's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(UdpGroupRow) <= IDEMIP_UDP_GROUP_ROW_BYTES,
                    "IDEMIP_UDP_GROUP_ROW_BYTES is short of a row - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_UDP_GROUP_OFF_END <= IDEMIP_UDP_GROUP_BORROW,
                    "IDEMIP_UDP_GROUP_BORROW is short of the map - raise IDEMIP_UDP_GROUP_CTX_BYTES");

// The regions, at their offsets in the caller's borrow.
#define UDP_GROUP_IO(w) IDEMIP_UDP_GROUP_IO(w)
#define UDP_GROUP_CTX(w) ((UdpGroupCtx *)(void *)((w) + IDEMIP_UDP_GROUP_OFF_CTX))
#define UDP_GROUP_UNION(w) ((w) + IDEMIP_UDP_GROUP_OFF_UNION)
#define UDP_GROUP_BASE(w, i) ((w) + IDEMIP_UDP_GROUP_OFF_ROWS + ((embed_word)(i) * IDEMIP_UDP_GROUP_STRIDE))
#define UDP_GROUP_AT(w, i) ((UdpGroupRow *)(void *)UDP_GROUP_BASE(w, i))
#define UDP_GROUP_LIST(w, i) (UDP_GROUP_BASE(w, i) + IDEMIP_UDP_GROUP_ROW_BYTES)

// The start of each call after a bind: the status at ERR. False when the borrow had no clear or no bind.
static embed_bool udp_group_begin(embed_u8 *work)
{
    UDP_GROUP_IO(work)->status = IDEMIP_ERR;
    return (embed_bool)(UDP_GROUP_CTX(work)->ready == UDP_GROUP_READY && UDP_GROUP_CTX(work)->bound);
}

// The octets of an address of this version, or 0 for a version that the build does not have.
static embed_word udp_group_width(embed_u8 ip_version)
{
#if IDEMIP_ENABLE_IPV4
    if (ip_version == IDEMIP_IP4_VERSION)
    {
        return UDP_GROUP_IP4_BYTES;
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (ip_version == IDEMIP_IP6_VERSION)
    {
        return UDP_GROUP_ADDR_BYTES;
    }
#endif
    return 0u;
}

// Whether the list has the address. Each entry has @p width octets.
static embed_bool udp_group_has(const embed_u8 *list, embed_u8 count, const embed_u8 *addr, embed_word width)
{
    for (embed_u8 i = 0u; i < count; i++)
    {
        if (idemip_bytes_eq(list + ((embed_word)i * width), addr, width))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Put the sources into the list, each one once. False with no room for one of them.
static embed_bool udp_group_add(embed_u8 *list, embed_u8 *count, embed_word room, const embed_u8 *sources,
                                embed_u8 nsrc, embed_word width)
{
    for (embed_u8 i = 0u; i < nsrc; i++)
    {
        const embed_u8 *const one = sources + ((embed_word)i * width);
        if (udp_group_has(list, *count, one, width))
        {
            continue;
        }
        if (*count >= room)
        {
            return EMBED_FALSE;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = list + ((embed_word)*count * width), .src = one, .bytes = width);
        *count = (embed_u8)(*count + 1u);
    }
    return EMBED_TRUE;
}

// The row of a binding for one group on one interface, or UDP_GROUP_NONE.
static embed_u8 udp_group_find(embed_u8 *work, embed_u16 pcb, embed_u8 netif, embed_u8 ip_version,
                               const embed_u8 *group)
{
    for (embed_u8 i = 0u; i < UDP_GROUP_ROWS; i++)
    {
        const UdpGroupRow *const row = UDP_GROUP_AT(work, i);
        if (row->ip_version == ip_version && row->pcb == pcb && row->netif == netif &&
            idemip_bytes_eq(row->group, group, udp_group_width(ip_version)))
        {
            return i;
        }
    }
    return UDP_GROUP_NONE;
}

static embed_u8 udp_group_free(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < UDP_GROUP_ROWS; i++)
    {
        if (UDP_GROUP_AT(work, i)->ip_version == 0u)
        {
            return i;
        }
    }
    return UDP_GROUP_NONE;
}

// Give the record of the interface to its group table, and report what that table reports.
static IdemIpStatus udp_group_tell(embed_u8 *work, const UdpGroupListenArgs *args, IdemIpUdpGroupMode mode,
                                   embed_u8 count)
{
    const UdpGroupBindArgs *const units = &UDP_GROUP_CTX(work)->units;
    embed_u8 *const list = UDP_GROUP_UNION(work);
#if IDEMIP_ENABLE_IPV4
    if (args->ip_version == IDEMIP_IP4_VERSION)
    {
        if (units->igmp == EMBED_NULL)
        {
            return IDEMIP_ERR;
        }
        // The group table has its sources in host order, and each one has the room of its octets.
        embed_u32 *const hosts = (embed_u32 *)(void *)list;
        for (embed_u8 i = 0u; i < count; i++)
        {
            // Explicit cast narrows the read to its width.
            hosts[i] =
                (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                      .src = list + ((embed_word)i * UDP_GROUP_IP4_BYTES), .width = MMGR_ENDIAN_32);
        }
        const embed_bool any = (embed_bool)(mode == IDEMIP_UDP_GROUP_EXCLUDE);
        IgmpIo *const ig = IDEMIP_IGMP_IO(units->igmp);
        // Explicit cast narrows the read to its width.
        ig->group_args = (IgmpGroupArgs){
            .group = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = args->group, .width = MMGR_ENDIAN_32),
            .sources = hosts,
            .rand = args->rand,
            .now_ms = args->now_ms,
            .netif = args->netif,
            .mode = any ? IDEMIP_IGMP_EXCLUDE : IDEMIP_IGMP_INCLUDE,
            .nsrc = any ? 0u : count};
        Igmp.listen(units->igmp);
        return ig->status;
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (units->mld6 != EMBED_NULL)
    {
        const embed_bool any = (embed_bool)(mode == IDEMIP_UDP_GROUP_EXCLUDE);
        Mld6Io *const ml = IDEMIP_MLD6_IO(units->mld6);
        ml->group_args = (Mld6GroupArgs){.group = args->group,
                                         .sources = list,
                                         .now_ms = args->now_ms,
                                         .rand = args->rand,
                                         .netif = args->netif,
                                         .mode = any ? IDEMIP_MLD6_EXCLUDE : IDEMIP_MLD6_INCLUDE,
                                         .nsrc = any ? 0u : count};
        Mld6.listen(units->mld6);
        return ml->status;
    }
#endif
    return IDEMIP_ERR;
}

// Make the record of the interface from each row of the group but @p skip, and from @p args, which takes the place of
// that row. One EXCLUDE record makes it EXCLUDE, and RFC 5790 has no list there. Else it is the union of the lists. The
// union must fit in both modes, because the record in EXCLUDE mode can end at any time.
//
// RFC 9776 sec 3.2: "An implementation MUST NOT use an EXCLUDE interface record to represent a group when all sockets
// for this group are in INCLUDE state."
// RFC 9776 sec 3.2: "If system resource limits are reached when an interface state source-list is calculated, an error
// MUST be returned to the application that requested the operation."
// RFC 9777 sec 4.2: "An implementation MUST NOT use an EXCLUDE interface record for a multicast address if all sockets
// for this multicast address are in INCLUDE state."
// RFC 9777 sec 4.2: "If system resource limits are reached when a per-interface state source-list is calculated, an
// error MUST be returned to the application which requested the operation."
static IdemIpStatus udp_group_derive(embed_u8 *work, const UdpGroupListenArgs *args, embed_u8 skip)
{
    const embed_word width = udp_group_width(args->ip_version);
    const embed_word room = (args->ip_version == IDEMIP_IP4_VERSION) ? IDEMIP_IGMP_SOURCES : IDEMIP_MLD6_SOURCES;
    embed_u8 *const list = UDP_GROUP_UNION(work);
    embed_u8 count = 0u;
    embed_bool any = (embed_bool)(args->mode == IDEMIP_UDP_GROUP_EXCLUDE);
    embed_bool fits = (embed_bool)(any || udp_group_add(list, &count, room, args->sources, args->nsrc, width));
    for (embed_u8 i = 0u; i < UDP_GROUP_ROWS; i++)
    {
        const UdpGroupRow *const row = UDP_GROUP_AT(work, i);
        if (i == skip || row->ip_version != args->ip_version || row->netif != args->netif ||
            !idemip_bytes_eq(row->group, args->group, width))
        {
            continue;
        }
        if (row->mode == (embed_u8)IDEMIP_UDP_GROUP_EXCLUDE)
        {
            any = EMBED_TRUE;
        }
        else
        {
            fits = (embed_bool)(fits && udp_group_add(list, &count, room, UDP_GROUP_LIST(work, i), row->nsrc, width));
        }
    }
    return fits ? udp_group_tell(work, args, any ? IDEMIP_UDP_GROUP_EXCLUDE : IDEMIP_UDP_GROUP_INCLUDE, count)
                : IDEMIP_ERR;
}

// End the record in row @p index. The interface keeps what the other bindings ask for.
static void udp_group_end(embed_u8 *work, embed_u8 index)
{
    mmgr_buf_zero(UDP_GROUP_BASE(work, index), IDEMIP_UDP_GROUP_STRIDE);
    UDP_GROUP_IO(work)->records = (embed_u8)(UDP_GROUP_IO(work)->records - 1u);
}

void idemip_udp_group_clear(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    mmgr_buf_zero(work, IDEMIP_UDP_GROUP_BORROW);
    UDP_GROUP_CTX(work)->ready = UDP_GROUP_READY;
    UDP_GROUP_IO(work)->status = IDEMIP_OK;
}

void idemip_udp_group_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpGroupIo *const io = UDP_GROUP_IO(work);
    UdpGroupCtx *const ctx = UDP_GROUP_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != UDP_GROUP_READY)
    {
        return;
    }
    ctx->units = io->bind_args;
    ctx->bound = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// RFC 9776 sec 3.1: "If the requested filter-mode is INCLUDE and the requested source-list is empty, then the entry
// corresponding to the requested interface and multicast address is deleted if present." Any other request sets the
// entry whole.
//
// RFC 4607 sec 4.1: "the host's operating system SHOULD return an error to an application that makes a
// non-source-specific request to receive multicast sent to an SSM destination address."
// RFC 4607 sec 4.2: "It MUST also conform to the IGMPv3/MLDv2 behavior described in [GMP-SSM]."
void idemip_udp_group_listen(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpGroupIo *const io = UDP_GROUP_IO(work);
    const UdpGroupListenArgs *const args = &io->listen_args;
    const embed_word width = udp_group_width(args->ip_version);
    if (!udp_group_begin(work) || width == 0u || args->group == EMBED_NULL ||
        (args->nsrc != 0u && args->sources == EMBED_NULL) || args->netif >= IDEMIP_NETIF_COUNT ||
        args->mode > IDEMIP_UDP_GROUP_EXCLUDE || (embed_word)args->nsrc * width > IDEMIP_UDP_GROUP_SOURCE_BYTES)
    {
        return;
    }
    const embed_bool ends = (embed_bool)(args->mode == IDEMIP_UDP_GROUP_INCLUDE && args->nsrc == 0u);
    const embed_u8 held = udp_group_find(work, args->pcb, args->netif, args->ip_version, args->group);
    const embed_u8 index = (held != UDP_GROUP_NONE) ? held : udp_group_free(work);
    if (ends && held == UDP_GROUP_NONE)
    {
        io->status = IDEMIP_OK;
        return;
    }
    if (index == UDP_GROUP_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    io->status = udp_group_derive(work, args, index);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    if (ends)
    {
        udp_group_end(work, index);
        return;
    }
    UdpGroupRow *const row = UDP_GROUP_AT(work, index);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->group, .src = args->group, .bytes = width);
    row->pcb = args->pcb;
    row->netif = args->netif;
    row->ip_version = args->ip_version;
    row->mode = (embed_u8)args->mode;
    row->nsrc = 0u;
    // The list has room, because the test above has the octets of each source.
    (void)udp_group_add(UDP_GROUP_LIST(work, index), &row->nsrc, IDEMIP_UDP_GROUP_SOURCE_BYTES / width, args->sources,
                        args->nsrc, width);
    io->records = (embed_u8)(io->records + ((held == UDP_GROUP_NONE) ? 1u : 0u));
}

// Each record of the binding ends. The interface has no more sources after it than before, so no group table refuses.
void idemip_udp_group_drop(embed_u8 *work)
{
    if (!work || !udp_group_begin(work))
    {
        return;
    }
    UdpGroupIo *const io = UDP_GROUP_IO(work);
    for (embed_u8 i = 0u; i < UDP_GROUP_ROWS; i++)
    {
        const UdpGroupRow *const row = UDP_GROUP_AT(work, i);
        if (row->ip_version == 0u || row->pcb != io->drop_args.pcb)
        {
            continue;
        }
        const UdpGroupListenArgs none = {.group = row->group,
                                         .now_ms = io->drop_args.now_ms,
                                         .rand = io->drop_args.rand,
                                         .netif = row->netif,
                                         .ip_version = row->ip_version,
                                         .mode = IDEMIP_UDP_GROUP_INCLUDE};
        (void)udp_group_derive(work, &none, i);
        udp_group_end(work, i);
    }
    io->status = IDEMIP_OK;
}

// RFC 1112 sec 7.2 and RFC 4291 sec 2.8 have each system in the groups of all systems, so no record names one.
static embed_bool udp_group_is_all_systems(embed_u8 ip_version, const embed_u8 *group)
{
#if IDEMIP_ENABLE_IPV4
    if (ip_version == IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        return (embed_bool)((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = group,
                                                  .width = MMGR_ENDIAN_32) == IDEMIP_IGMP_ALL_SYSTEMS);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    (void)ip_version; // a build with IPv6 alone has one version
    return idemip_ip6_addr_is_all_nodes(group);
#else
    return EMBED_FALSE;
#endif
}

// RFC 4607 sec 4.2: "An incoming datagram destined to an SSM address MUST be delivered by the IP module to all sockets
// that have indicated (via Subscribe) a desire to receive data that matches the datagram's source address, destination
// address, and arriving interface. It MUST NOT be delivered to other sockets."
void idemip_udp_group_takes(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpGroupIo *const io = UDP_GROUP_IO(work);
    const UdpGroupTakesArgs *const args = &io->takes_args;
    const embed_word width = udp_group_width(args->ip_version);
    io->taken = EMBED_FALSE;
    if (!udp_group_begin(work) || width == 0u || args->group == EMBED_NULL || args->source == EMBED_NULL)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (udp_group_is_all_systems(args->ip_version, args->group))
    {
        io->taken = EMBED_TRUE;
        return;
    }
    const embed_u8 index = udp_group_find(work, args->pcb, args->netif, args->ip_version, args->group);
    if (index == UDP_GROUP_NONE)
    {
        return;
    }
    const UdpGroupRow *const row = UDP_GROUP_AT(work, index);
    const embed_bool listed = udp_group_has(UDP_GROUP_LIST(work, index), row->nsrc, args->source, width);
    io->taken = (embed_bool)(listed == (row->mode == (embed_u8)IDEMIP_UDP_GROUP_INCLUDE));
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_UDP_GROUPS
