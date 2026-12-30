// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sixrd_if.h
 * @brief The 6rd virtual interface of a customer edge router (RFC 5969 sec 7.1.1, RFC 7084 sec 4.4.1).
 *
 * The tunnel has a row of the interface table with no hardware. It has a Neighbor Discovery borrow for its default
 * route, and the prefix of the site goes to ip6_subnets.h as one that this interface gave. So each packet has its path
 * from the same tables as on each other link. output.h puts the IPv4 header in front of a packet that leaves by it, and
 * dispatch.h gives this unit each datagram of protocol 41.
 *
 * sixrd.h has the arithmetic of the addresses. ip4_config.h gives this unit the domain of a lease.
 */

#ifndef IDEMIP_SIXRD_IF_H
#define IDEMIP_SIXRD_IF_H

#include "src/ip/sixrd.h"

#if IDEMIP_RUNS_SIXRD_IF

EMBED_BEGIN_DECLS

/** @brief RFC 4213 sec 3.5: "41 (Assigned payload type number for IPv6)." */
#define IDEMIP_SIXRD_PROTO 41u
/** @brief No row of the interface table. */
#define IDEMIP_SIXRD_IF_NONE 0xFFu

/**
 * @brief What bind takes. Each borrow is one that its own clear has run on.
 *
 * @var SixrdIfBindArgs::netif   the interface table, whose row @c index the tunnel takes
 * @var SixrdIfBindArgs::nd6     a Neighbor Discovery borrow for the tunnel alone. Give it to @ref OutputIfArgs::nd6, to
 *                               @ref ForwardIfArgs::nd6 and to @ref TickIfArgs::nd6 of that row too
 * @var SixrdIfBindArgs::subnets the delegated prefixes, or null. The prefix of the site then is in the results alone
 * @var SixrdIfBindArgs::index   the row of the tunnel. No other interface has it
 * @var SixrdIfBindArgs::link    the interface with the IPv4 address of the site
 * @var SixrdIfBindArgs::hub     each packet goes to the relay, and none to another site
 * @var SixrdIfBindArgs::limited the compatibility mode of RFC 6040 sec 4.3, for a relay that loses the ECN field of the
 *                               IPv4 header: no header has the field of its packet. Clear, each one has it
 */
typedef struct
{
    embed_u8 *netif;
    embed_u8 *nd6;
#if IDEMIP_RUNS_IP6_SUBNETS
    embed_u8 *subnets;
#endif
    embed_u8 index;
    embed_u8 link;
    embed_bool hub;
    embed_bool limited;
} SixrdIfBindArgs;

/**
 * @brief What up takes.
 *
 * @var SixrdIfUpArgs::domain  the elements of the domain
 * @var SixrdIfUpArgs::site    the IPv4 address of the site, host order
 * @var SixrdIfUpArgs::lease_s what is left of the lease of that address, or 0 for one that is not known. The value of
 *                             all one bits has no end
 * @var SixrdIfUpArgs::now_ms  the millisecond clock
 */
typedef struct
{
    SixrdDomain domain;
    embed_u32 site;
    embed_u32 lease_s;
    embed_u32 now_ms;
} SixrdIfUpArgs;

/** @brief What down takes. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
} SixrdIfDownArgs;

/** @brief What peer takes. */
typedef struct
{
    const embed_u8 *dst; ///< the destination of an IPv6 packet, IDEMIP_IP6_ADDR_LEN octets
} SixrdIfPeerArgs;

/**
 * @brief What take takes: the data of an IPv4 datagram of protocol 41.
 *
 * @var SixrdIfTakeArgs::packet the octets behind the IPv4 header
 * @var SixrdIfTakeArgs::len    how many
 * @var SixrdIfTakeArgs::from   the Source Address of that header, host order
 * @var SixrdIfTakeArgs::to     its Destination Address, host order
 */
typedef struct
{
    const embed_u8 *packet;
    embed_word len;
    embed_u32 from;
    embed_u32 to;
} SixrdIfTakeArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var SixrdIfIo::site       the IPv4 address of the site, or 0 while the tunnel is down
 * @var SixrdIfIo::endpoint   the IPv4 address that a peer gives, host order
 * @var SixrdIfIo::spoofed    the packets whose two source addresses did not agree (RFC 5969 sec 9.2). Only clear
 *                            writes a zero there
 * @var SixrdIfIo::odd_marks  the packets with a pair of ECN fields that no tunnel makes (RFC 6040 sec 4.2). Only clear
 *                            writes a zero there
 * @var SixrdIfIo::status     what the call reports
 * @var SixrdIfIo::verdict    what take found
 * @var SixrdIfIo::index      the row of the tunnel, or IDEMIP_SIXRD_IF_NONE before a bind
 * @var SixrdIfIo::link       the interface with the IPv4 address
 * @var SixrdIfIo::limited    what bind took
 * @var SixrdIfIo::prefix_len the bits of @c prefix, or 0 while the tunnel is down
 * @var SixrdIfIo::prefix     the delegated prefix of the site
 */
typedef struct
{
    SixrdIfBindArgs bind_args;
    SixrdIfUpArgs up_args;
    SixrdIfDownArgs down_args;
    SixrdIfPeerArgs peer_args;
    SixrdIfTakeArgs take_args;

    embed_u32 site;
    embed_u32 endpoint;
    embed_u32 spoofed;
    embed_u32 odd_marks;
    IdemIpStatus status;
    SixrdVerdict verdict;
    embed_u8 index;
    embed_u8 link;
    embed_bool limited;
    embed_u8 prefix_len;
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
} SixrdIfIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_SIXRD_IF_OFF_IO 0u ///< the operand and result block
#define IDEMIP_SIXRD_IF_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_SIXRD_IF_OFF_IO + EMBED_SIZEOF(SixrdIfIo), IDEMIP_ALIGN)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_SIXRD_IF_IO(w) ((SixrdIfIo *)(void *)((w) + IDEMIP_SIXRD_IF_OFF_IO))

/**
 * @brief The tunnel of one domain.
 *
 *   SixrdIf.clear(work);
 *   IDEMIP_SIXRD_IF_IO(work)->bind_args = ...;
 *   SixrdIf.bind(work);
 *
 * Give the borrow to @ref OutputBindArgs::sixrd, to @ref DispatchBindArgs::sixrd and to @ref Ip4ConfigBindArgs::sixrd,
 * and nothing more is left to do. A node that has the domain from another place calls up and down itself.
 *
 * @c work is IDEMIP_SIXRD_IF_BORROW bytes that the CALLER took.
 *
 * @var SixrdIfNs::clear zero the context, and mark the borrow usable
 * @var SixrdIfNs::bind  take a row of the interface table for the tunnel, which is then down
 * @var SixrdIfNs::up    give the tunnel its domain. A second call takes the place of the first one, and it renews the
 *                       lifetimes. ERR for a domain that is not valid, and the tunnel is then down
 * @var SixrdIfNs::down  end the tunnel. Its prefix leaves each link
 * @var SixrdIfNs::peer  find the IPv4 address that a packet goes to. ERR while the tunnel is down
 * @var SixrdIfNs::take  test a packet that came out of the tunnel. ERR for a datagram that is not one of this tunnel.
 *                       OK has the answer in @ref SixrdIfIo::verdict
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const up)(embed_u8 *work);
    void (*const down)(embed_u8 *work);
    void (*const peer)(embed_u8 *work);
    void (*const take)(embed_u8 *work);
} SixrdIfNs;

void idemip_sixrd_if_clear(embed_u8 *work);
void idemip_sixrd_if_bind(embed_u8 *work);
void idemip_sixrd_if_up(embed_u8 *work);
void idemip_sixrd_if_down(embed_u8 *work);
void idemip_sixrd_if_peer(embed_u8 *work);
void idemip_sixrd_if_take(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE SixrdIfNs SixrdIf EMBED_UNUSED = {.clear = idemip_sixrd_if_clear,
                                                      .bind = idemip_sixrd_if_bind,
                                                      .up = idemip_sixrd_if_up,
                                                      .down = idemip_sixrd_if_down,
                                                      .peer = idemip_sixrd_if_peer,
                                                      .take = idemip_sixrd_if_take};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_SIXRD_IF

#endif // IDEMIP_SIXRD_IF_H
