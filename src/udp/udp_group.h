// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_group.h
 * @brief The groups of each UDP binding: the socket state of RFC 9776 sec 3.1 and RFC 9777 sec 4.1.
 *
 * A record is "(interface, multicast-address, filter-mode, source-list)" of one binding. The record of the interface
 * comes from all of them, and this unit gives it to @c Igmp.listen or to @c Mld6.listen after each change. So two
 * bindings can take the same group from different sources, and each one gets the datagrams of its own sources alone.
 *
 * RFC 5790 keeps the list of an EXCLUDE record of an interface empty. A binding in EXCLUDE mode can still have a list,
 * and @ref UdpGroupNs::takes tests it.
 *
 * With this unit, each membership of a group that a binding is in goes through it. An @c Igmp.join or a @c Mld6.join of
 * the same group on the same interface sets the record that this unit made.
 */

#ifndef IDEMIP_UDP_GROUP_H
#define IDEMIP_UDP_GROUP_H

#include "src/idemip_config.h"

#include "src/common.h"

#if IDEMIP_RUNS_UDP_GROUPS

EMBED_BEGIN_DECLS

/** @brief The filter mode of a record. */
EMBED_ENUM_BYTE(IdemIpUdpGroupMode,
                IDEMIP_UDP_GROUP_INCLUDE = 0, ///< the sources of the list alone. An empty list ends the record
                IDEMIP_UDP_GROUP_EXCLUDE,     ///< each source that is not in the list
);

/**
 * @brief The units that have the record of an interface.
 *
 * @var UdpGroupBindArgs::igmp the group table of IPv4, or null, and a listen to an IPv4 group is then ERR
 * @var UdpGroupBindArgs::mld6 the group table of IPv6, or null, and a listen to an IPv6 group is then ERR
 */
typedef struct
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *mld6;
#endif
} UdpGroupBindArgs;

/**
 * @brief What a listen takes: IPMulticastListen of RFC 9776 sec 2, IPv6MulticastListen of RFC 9777 sec 3.
 *
 * @var UdpGroupListenArgs::group      the group, 4 octets or 16 in network order
 * @var UdpGroupListenArgs::sources    @c nsrc source addresses of the same length, back to back
 * @var UdpGroupListenArgs::now_ms     the millisecond clock of the Report that a change sends
 * @var UdpGroupListenArgs::rand       a random word for its delay
 * @var UdpGroupListenArgs::pcb        the binding, an index of @c UdpPcb
 * @var UdpGroupListenArgs::netif      the interface
 * @var UdpGroupListenArgs::nsrc       how many sources there are
 * @var UdpGroupListenArgs::ip_version 4 or 6
 * @var UdpGroupListenArgs::mode       the filter mode
 */
typedef struct
{
    const embed_u8 *group;
    const embed_u8 *sources;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_u16 pcb;
    embed_u8 netif;
    embed_u8 nsrc;
    embed_u8 ip_version;
    IdemIpUdpGroupMode mode;
} UdpGroupListenArgs;

/** @brief What a drop takes: a binding that closes, and the clock and the random word of the Reports. */
typedef struct
{
    embed_u32 now_ms;
    embed_u32 rand;
    embed_u16 pcb;
} UdpGroupDropArgs;

/**
 * @brief What takes asks about: one datagram to a group, and one binding.
 *
 * @var UdpGroupTakesArgs::group      the destination address, 4 octets or 16 in network order
 * @var UdpGroupTakesArgs::source     the source address
 * @var UdpGroupTakesArgs::pcb        the binding
 * @var UdpGroupTakesArgs::netif      the interface that the datagram arrived on
 * @var UdpGroupTakesArgs::ip_version 4 or 6
 */
typedef struct
{
    const embed_u8 *group;
    const embed_u8 *source;
    embed_u16 pcb;
    embed_u8 netif;
    embed_u8 ip_version;
} UdpGroupTakesArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var UdpGroupIo::bind_args   the units that a bind takes
 * @var UdpGroupIo::listen_args the record that a listen sets
 * @var UdpGroupIo::drop_args   the binding that a drop is about
 * @var UdpGroupIo::takes_args  the datagram that a takes asks about
 * @var UdpGroupIo::status      what the call reports: OK, BUSY, or ERR
 * @var UdpGroupIo::records     the records that all the bindings have
 * @var UdpGroupIo::taken       the binding takes the datagram
 */
typedef struct
{
    UdpGroupBindArgs bind_args;
    UdpGroupListenArgs listen_args;
    UdpGroupDropArgs drop_args;
    UdpGroupTakesArgs takes_args;

    IdemIpStatus status;
    embed_u8 records;
    embed_bool taken;
} UdpGroupIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// IDEMIP_UDP_GROUP_CTX_BYTES spans the operand block and the context together. The list of an interface record comes
// next, which a listen makes there, and then the records.

#define IDEMIP_UDP_GROUP_OFF_IO 0u ///< the operand and result block
#define IDEMIP_UDP_GROUP_OFF_CTX (IDEMIP_UDP_GROUP_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(UdpGroupIo), IDEMIP_ALIGN))
#define IDEMIP_UDP_GROUP_OFF_UNION (IDEMIP_UDP_GROUP_OFF_IO + IDEMIP_UDP_GROUP_CTX_BYTES)
#define IDEMIP_UDP_GROUP_OFF_ROWS (IDEMIP_UDP_GROUP_OFF_UNION + IDEMIP_UDP_GROUP_UNION_BYTES)
#define IDEMIP_UDP_GROUP_OFF_END (IDEMIP_UDP_GROUP_OFF_ROWS + (IDEMIP_UDP_GROUP_RECORDS * IDEMIP_UDP_GROUP_STRIDE))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_UDP_GROUP_IO(w) ((UdpGroupIo *)(void *)((w) + IDEMIP_UDP_GROUP_OFF_IO))

/**
 * @brief The groups of the UDP bindings.
 *
 *   UdpGroup.clear(work);
 *   IDEMIP_UDP_GROUP_IO(work)->bind_args = (UdpGroupBindArgs){.igmp = igmp, .mld6 = mld6};
 *   UdpGroup.bind(work);
 *   IDEMIP_UDP_GROUP_IO(work)->listen_args = (UdpGroupListenArgs){.group = group, .sources = &source, .nsrc = 1u, ...};
 *   UdpGroup.listen(work);
 *
 * @c work is IDEMIP_UDP_GROUP_BORROW bytes that the CALLER took. @c DispatchBindArgs::udp_group gives it to the receive
 * path.
 *
 * @var UdpGroupNs::clear  end each record with no Report, and mark the borrow cleared
 * @var UdpGroupNs::bind   take the units of the interface records
 * @var UdpGroupNs::listen set the record of one binding for one group on one interface. BUSY with no row left, here or
 * in the interface table. ERR for an operand that no record can have, for a list that is too long here or in the record
 * of the interface, and for EXCLUDE mode of a source-specific group. A call that is not OK changes nothing
 * @var UdpGroupNs::drop   end each record of a binding, as its close does
 * @var UdpGroupNs::takes  report in @ref UdpGroupIo::taken whether a binding takes a datagram to a group
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const listen)(embed_u8 *work);
    void (*const drop)(embed_u8 *work);
    void (*const takes)(embed_u8 *work);
} UdpGroupNs;

void idemip_udp_group_clear(embed_u8 *work);
void idemip_udp_group_bind(embed_u8 *work);
void idemip_udp_group_listen(embed_u8 *work);
void idemip_udp_group_drop(embed_u8 *work);
void idemip_udp_group_takes(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE UdpGroupNs UdpGroup EMBED_UNUSED = {.clear = idemip_udp_group_clear,
                                                        .bind = idemip_udp_group_bind,
                                                        .listen = idemip_udp_group_listen,
                                                        .drop = idemip_udp_group_drop,
                                                        .takes = idemip_udp_group_takes};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_UDP_GROUPS

#endif // IDEMIP_UDP_GROUP_H
