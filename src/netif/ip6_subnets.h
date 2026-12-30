// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_subnets.h
 * @brief The subnets of the prefixes that a server delegated to this router (RFC 9915 sec 6.3, RFC 7084 sec 4.3).
 *
 * Each interface with hosts gets one prefix of 64 bits out of each delegated prefix. Its order is the order of the
 * calls of if_bind, so an interface has the same subnet for as long as the server gives the same prefix. The unit puts
 * the subnet in the Router Advertisements of that interface, and it gives the interface an address there. A prefix that
 * the server no longer gives goes out of the messages as RFC 9096 sec 3.5 has it.
 *
 * ip6_config.h gives this unit the prefixes of each Reply, and the tick runs it. The path of a packet reads it: an
 * address of a delegated prefix that is on no link has no route.
 */

#ifndef IDEMIP_IP6_SUBNETS_H
#define IDEMIP_IP6_SUBNETS_H

#include "src/idemip_config.h"

#if IDEMIP_RUNS_IP6_SUBNETS

#include "src/dhcp/dhcp6.h"
#include "src/ip/ipv6_defines.h"
#include "src/ms.h"

EMBED_BEGIN_DECLS

/** @brief The prefixes of a person, which no interface got from a server. */
#define IDEMIP_IP6_SUBNETS_FIXED 0xFFu

#define IDEMIP_IP6_SUBNETS_EV_CHANGED 0x01u ///< a prefix came, or one went
#define IDEMIP_IP6_SUBNETS_EV_SMALL 0x02u   ///< a prefix has no subnet for an interface (RFC 7084 sec 4.2 WPD-3)
#define IDEMIP_IP6_SUBNETS_EV_FULL 0x04u    ///< a table has no room for a prefix, for an address or for an option

/**
 * @brief What if_bind takes: one interface of the router.
 *
 * @var Ip6SubnetsIfArgs::ndp      its IDEMIP_NDP_BORROW. An interface with hosts has a borrow of ra.h in it
 * @var Ip6SubnetsIfArgs::uplink   the interface goes to the provider. It gets no subnet. With one or more of these, the
 *                                 other interfaces advertise a default router only while an uplink has one
 * @var Ip6SubnetsIfArgs::off_link the messages of the interface have the L flag clear. RFC 7084 sec 4.3 L-7 has both
 *                                 flags for a person to set
 * @var Ip6SubnetsIfArgs::manual   they have the A flag clear
 * @var Ip6SubnetsIfArgs::nd6      the Neighbor Discovery cache of an uplink with no @c ndp, as a tunnel is
 * @var Ip6SubnetsIfArgs::index    that uplink. An interface with @c ndp has its index there
 */
typedef struct
{
    embed_u8 *ndp;
    embed_u8 *nd6;
    embed_u8 index;
    embed_bool uplink;
    embed_bool off_link;
    embed_bool manual;
} Ip6SubnetsIfArgs;

/**
 * @brief What learn takes: each prefix that one interface has from its server now.
 *
 * @var Ip6SubnetsLearnArgs::prefixes the prefixes, @c count of them. One with a Valid Lifetime of 0 has ended
 * @var Ip6SubnetsLearnArgs::now_ms   the millisecond clock
 * @var Ip6SubnetsLearnArgs::count    how many
 * @var Ip6SubnetsLearnArgs::netif    the interface that they came by, or IDEMIP_IP6_SUBNETS_FIXED
 * @var Ip6SubnetsLearnArgs::renewed  the lifetimes start now. Clear, a prefix that is there keeps its own
 */
typedef struct
{
    const Dhcp6Prefix *prefixes;
    embed_u32 now_ms;
    embed_u8 count;
    embed_u8 netif;
    embed_bool renewed;
} Ip6SubnetsLearnArgs;

/**
 * @brief What generate takes: what makes the prefix one of its own (RFC 4193 sec 3.2.2).
 *
 * @var Ip6SubnetsGenerateArgs::time    the time of day in the 64-bit form of NTP. A node with no clock gives 64 random
 *                                      bits
 * @var Ip6SubnetsGenerateArgs::mac     a hardware address of the node, IDEMIP_MAC_LEN octets
 * @var Ip6SubnetsGenerateArgs::scratch IDEMIP_SHA1_WORK_BYTES octets on IDEMIP_ALIGN, for the time of the call
 * @var Ip6SubnetsGenerateArgs::prefix  where the prefix goes, IDEMIP_IP6_ADDR_LEN octets. It has 48 bits, and the rest
 *                                      is zero
 */
typedef struct
{
    embed_u64 time;
    const embed_u8 *mac;
    embed_u8 *scratch;
    embed_u8 *prefix;
} Ip6SubnetsGenerateArgs;

/** @brief What find takes. */
typedef struct
{
    const embed_u8 *addr; ///< an address, IDEMIP_IP6_ADDR_LEN octets
} Ip6SubnetsFindArgs;

/** @brief What sends takes: the source of a packet, and the interface that it goes by. */
typedef struct
{
    const embed_u8 *src; ///< an address, IDEMIP_IP6_ADDR_LEN octets
    embed_u8 netif;      ///< the interface
} Ip6SubnetsSendArgs;

/** @brief What passes takes: the two interfaces of a packet that a router forwards. */
typedef struct
{
    embed_u8 from; ///< the interface that it came by
    embed_u8 to;   ///< the interface that it goes by
} Ip6SubnetsPassArgs;

/** @brief What a tick and a wait take. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
    embed_u32 rand;   ///< a random word
} Ip6SubnetsTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var Ip6SubnetsIo::until_ms what wait reports
 * @var Ip6SubnetsIo::status   what the call reports: OK, BUSY, or ERR
 * @var Ip6SubnetsIo::events   the IDEMIP_IP6_SUBNETS_EV_ bits
 * @var Ip6SubnetsIo::netif    the interface that the prefix of a find came by, or IDEMIP_IP6_SUBNETS_FIXED
 * @var Ip6SubnetsIo::hint_len the length of a prefix that has room for each interface, or 0 with no interface. RFC 7084
 *                             sec 4.2 WPD-2: "one /64 for each of its interfaces, rounded up to the nearest nibble"
 * @var Ip6SubnetsIo::live     the prefix of a find is a delegated one now. Clear, its time is over. After sends, the
 *                             source is in a prefix that came by that interface
 */
typedef struct
{
    Ip6SubnetsIfArgs if_args;
    Ip6SubnetsGenerateArgs generate_args;
    Ip6SubnetsLearnArgs learn_args;
    Ip6SubnetsFindArgs find_args;
    Ip6SubnetsSendArgs send_args;
    Ip6SubnetsPassArgs pass_args;
    Ip6SubnetsTickArgs tick_args;

    embed_u32 until_ms;
    IdemIpStatus status;
    embed_u8 events;
    embed_u8 netif;
    embed_u8 hint_len;
    embed_bool live;
} Ip6SubnetsIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_IP6_SUBNETS_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IP6_SUBNETS_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_IP6_SUBNETS_OFF_IO + EMBED_SIZEOF(Ip6SubnetsIo), IDEMIP_ALIGN)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP6_SUBNETS_IO(w) ((Ip6SubnetsIo *)(void *)((w) + IDEMIP_IP6_SUBNETS_OFF_IO))

/**
 * @brief The delegated prefixes of the node.
 *
 *   Ip6Subnets.clear(work);
 *   IDEMIP_IP6_SUBNETS_IO(work)->if_args = ...;
 *   Ip6Subnets.if_bind(work);   once for each interface
 *
 * Give the borrow to the bind of ip6_config.h, to the one of output.h and to @ref TickBindArgs::ip6_subnets, and
 * nothing more is left to do.
 *
 * @c work is IDEMIP_IP6_SUBNETS_BORROW bytes that the CALLER took, one for the node.
 *
 * @var Ip6SubnetsNs::clear   zero the context, and mark the borrow usable
 * @var Ip6SubnetsNs::if_bind take one interface. A second call for the same one changes its flags. ERR where Ndp.bind
 *                            did not run on its borrow
 * @var Ip6SubnetsNs::generate make a unique local prefix of 48 bits. RFC 7084 sec 4.3 ULA-2 has the same one after each
 *                            restart, so the caller stores it, and gives it to learn with IDEMIP_IP6_SUBNETS_FIXED. ERR
 *                            in a build with IDEMIP_ENABLE_IP6_LOCAL_PREFIX at 0
 * @var Ip6SubnetsNs::learn   take the prefixes of one source, in place of those that it gave before
 * @var Ip6SubnetsNs::find    look for the delegated prefix of an address. OK where there is one, and ERR where there is
 *                            none. An address of an excluded prefix (RFC 6603) is in none
 * @var Ip6SubnetsNs::sends   ask if a packet with a source can go by an interface. ERR for a source in a delegated
 *                            prefix that another uplink gave, and in none that this one gave (RFC 7084 sec 4.4.1,
 *                            6RD-5)
 * @var Ip6SubnetsNs::passes  ask if a packet can go between two interfaces. ERR between an uplink and another interface
 *                            until the router has a delegated prefix, or one of a person that is not private (RFC 7084
 *                            sec 4.1 G-3)
 * @var Ip6SubnetsNs::tick    do one step of what is due. OK where one ran, and BUSY where none was due
 * @var Ip6SubnetsNs::wait    the milliseconds from @ref Ip6SubnetsTickArgs::now_ms to the next step, into @ref
 *                            Ip6SubnetsIo::until_ms: 0 for one that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const if_bind)(embed_u8 *work);
    void (*const generate)(embed_u8 *work);
    void (*const learn)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
    void (*const sends)(embed_u8 *work);
    void (*const passes)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} Ip6SubnetsNs;

void idemip_ip6_subnets_clear(embed_u8 *work);
void idemip_ip6_subnets_if_bind(embed_u8 *work);
void idemip_ip6_subnets_generate(embed_u8 *work);
void idemip_ip6_subnets_learn(embed_u8 *work);
void idemip_ip6_subnets_find(embed_u8 *work);
void idemip_ip6_subnets_sends(embed_u8 *work);
void idemip_ip6_subnets_passes(embed_u8 *work);
void idemip_ip6_subnets_tick(embed_u8 *work);
void idemip_ip6_subnets_wait(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip6SubnetsNs Ip6Subnets EMBED_UNUSED = {.clear = idemip_ip6_subnets_clear,
                                                            .if_bind = idemip_ip6_subnets_if_bind,
                                                            .generate = idemip_ip6_subnets_generate,
                                                            .learn = idemip_ip6_subnets_learn,
                                                            .find = idemip_ip6_subnets_find,
                                                            .sends = idemip_ip6_subnets_sends,
                                                            .passes = idemip_ip6_subnets_passes,
                                                            .tick = idemip_ip6_subnets_tick,
                                                            .wait = idemip_ip6_subnets_wait};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_IP6_SUBNETS

#endif // IDEMIP_IP6_SUBNETS_H
