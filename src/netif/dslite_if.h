// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dslite_if.h
 * @brief The B4 element of DS-Lite: IPv4 of a site through the IPv6 network of its provider (RFC 6333 sec 5).
 *
 * The tunnel has a row of the interface table with no hardware. The row has the address 192.0.0.2 of RFC 6333 sec 5.7,
 * and the AFTR of the provider is its default gateway. So each datagram has its path from the same tables as on each
 * other link. output.h puts the IPv6 header in front of a datagram that leaves by it, and dispatch.h gives this unit
 * each packet whose Next Header is 4. The AFTR has the address translation of the site, and this node has none.
 *
 * ip6_config.h gives this unit the AFTR that a DHCPv6 server names.
 */

#ifndef IDEMIP_DSLITE_IF_H
#define IDEMIP_DSLITE_IF_H

#include "src/idemip_config.h"

#include "src/ip/ipv6_defines.h"

#if IDEMIP_RUNS_DSLITE_IF

EMBED_BEGIN_DECLS

/** @brief RFC 2473 sec 5: the Next Header of a packet with a datagram of IPv4 in it. */
#define IDEMIP_DSLITE_PROTO 4u
/** @brief No row of the interface table. */
#define IDEMIP_DSLITE_IF_NONE 0xFFu
/** @brief RFC 6333 sec 5.7: "192.0.0.1 is reserved for the AFTR element, and 192.0.0.2 is reserved for the B4 element."
 */
#define IDEMIP_DSLITE_AFTR4 0xC0000001u
#define IDEMIP_DSLITE_B4 0xC0000002u
/** @brief RFC 6333 sec 5.7: "a well-known range, 192.0.0.0/29". */
#define IDEMIP_DSLITE_NETMASK 0xFFFFFFF8u

/**
 * @brief What bind takes. Each borrow is one that its own clear has run on.
 *
 * @var DsliteIfBindArgs::netif the interface table, whose row @c index the tunnel takes
 * @var DsliteIfBindArgs::resolver the stub resolver, for a tunnel that gets the name of its AFTR, or null
 * @var DsliteIfBindArgs::addr  the address of this end, or 0 for 192.0.0.2. RFC 6333 sec 5.7 has another one of the
 * range for a second B4 element
 * @var DsliteIfBindArgs::index the row of the tunnel. No other interface has it
 * @var DsliteIfBindArgs::link  the interface to the provider, which has the IPv6 address of this end
 */
typedef struct
{
    embed_u8 *netif;
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *resolver;
#endif
    embed_u32 addr;
    embed_u8 index;
    embed_u8 link;
} DsliteIfBindArgs;

/** @brief What learn takes: the name of the AFTR in the form of RFC 1035 sec 3.1, with its root. */
typedef struct
{
    const embed_u8 *name; ///< the octets, or null for no AFTR
    embed_u8 len;         ///< how many
} DsliteIfLearnArgs;

/** @brief What a tick and a wait take. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
    embed_u32 rand;   ///< a random word
} DsliteIfTickArgs;

/** @brief What up takes. */
typedef struct
{
    const embed_u8 *aftr; ///< the address of the AFTR, IDEMIP_IP6_ADDR_LEN octets
} DsliteIfUpArgs;

/**
 * @brief What take takes: the data of an IPv6 packet whose Next Header is 4.
 *
 * @var DsliteIfTakeArgs::datagram the octets behind the headers of IPv6
 * @var DsliteIfTakeArgs::from     the Source Address of the packet
 * @var DsliteIfTakeArgs::len      the octets of @c datagram
 */
typedef struct
{
    const embed_u8 *datagram;
    const embed_u8 *from;
    embed_word len;
} DsliteIfTakeArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var DsliteIfIo::until_ms what wait reports
 * @var DsliteIfIo::refused the packets of protocol 4 that did not come from the AFTR. Only clear writes a zero there
 * @var DsliteIfIo::odd_marks the datagrams with a pair of ECN fields that no tunnel makes (RFC 6040 sec 4.2)
 * @var DsliteIfIo::status  what the call reports
 * @var DsliteIfIo::index   the row of the tunnel, or IDEMIP_DSLITE_IF_NONE before a bind
 * @var DsliteIfIo::link    the interface to the provider
 * @var DsliteIfIo::live    the tunnel is up
 * @var DsliteIfIo::aftr    the address of the AFTR, while the tunnel is up
 */
typedef struct
{
    DsliteIfBindArgs bind_args;
    DsliteIfUpArgs up_args;
    DsliteIfTakeArgs take_args;
    DsliteIfLearnArgs learn_args;
    DsliteIfTickArgs tick_args;

    embed_u32 until_ms;
    embed_u32 refused;
    embed_u32 odd_marks;
    IdemIpStatus status;
    embed_u8 index;
    embed_u8 link;
    embed_bool live;
    embed_u8 aftr[IDEMIP_IP6_ADDR_LEN];
} DsliteIfIo;

#define IDEMIP_DSLITE_IF_OFF_IO 0u ///< the operand and result block
#define IDEMIP_DSLITE_IF_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_DSLITE_IF_OFF_IO + EMBED_SIZEOF(DsliteIfIo), IDEMIP_ALIGN)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_DSLITE_IF_IO(w) ((DsliteIfIo *)(void *)((w) + IDEMIP_DSLITE_IF_OFF_IO))

/**
 * @brief The tunnel to one AFTR.
 *
 *   DsliteIf.clear(work);
 *   IDEMIP_DSLITE_IF_IO(work)->bind_args = ...;
 *   DsliteIf.bind(work);
 *
 * Give the borrow to @ref OutputIfArgs::dslite, to @ref DispatchIfArgs::dslite and to @ref
 * Ip6ConfigBindArgs::dslite, and nothing more is left to do: ip6_config.h calls learn and tick. A node that has the
 * AFTR from another place calls up and down itself.
 *
 * @c work is IDEMIP_DSLITE_IF_BORROW bytes that the CALLER took.
 *
 * @var DsliteIfNs::clear zero the context, and mark the borrow usable
 * @var DsliteIfNs::bind  take a row of the interface table for the tunnel, which is then down
 * @var DsliteIfNs::up    give the tunnel its AFTR. ERR for an address that no node can have, and BUSY while the
 * interface to the provider has an IPv4 address of its own (RFC 7084 sec 4.4.2, DLW-3). The tunnel is then down
 * @var DsliteIfNs::down  end the tunnel
 * @var DsliteIfNs::learn take the name of the AFTR. The tick asks for its address. The name that is there already
 * changes nothing, and no name ends the tunnel. ERR for one that a question cannot have
 * @var DsliteIfNs::tick  do one step of what is due. OK where one ran, and BUSY where none was due
 * @var DsliteIfNs::wait  the milliseconds from @ref DsliteIfTickArgs::now_ms to the next step, into @ref
 *                        DsliteIfIo::until_ms: 0 for one that is due, and IDEMIP_TIMEOUT_FOREVER for none
 * @var DsliteIfNs::take  test a packet that came out of the tunnel. ERR for one that is not of this tunnel
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const up)(embed_u8 *work);
    void (*const down)(embed_u8 *work);
    void (*const learn)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const take)(embed_u8 *work);
} DsliteIfNs;

void idemip_dslite_if_clear(embed_u8 *work);
void idemip_dslite_if_bind(embed_u8 *work);
void idemip_dslite_if_up(embed_u8 *work);
void idemip_dslite_if_down(embed_u8 *work);
void idemip_dslite_if_learn(embed_u8 *work);
void idemip_dslite_if_tick(embed_u8 *work);
void idemip_dslite_if_wait(embed_u8 *work);
void idemip_dslite_if_take(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE DsliteIfNs DsliteIf EMBED_UNUSED = {.clear = idemip_dslite_if_clear,
                                                        .bind = idemip_dslite_if_bind,
                                                        .up = idemip_dslite_if_up,
                                                        .down = idemip_dslite_if_down,
                                                        .learn = idemip_dslite_if_learn,
                                                        .tick = idemip_dslite_if_tick,
                                                        .wait = idemip_dslite_if_wait,
                                                        .take = idemip_dslite_if_take};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_DSLITE_IF

#endif // IDEMIP_DSLITE_IF_H
