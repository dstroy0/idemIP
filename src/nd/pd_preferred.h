// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pd_preferred.h
 * @brief The prefixes of one interface that a router advertised with the P flag, RFC 9762 sec 7.1.
 *
 * The P flag of a Prefix Information Option is "DHCPv6-PD Preferred". It tells a client that the network gives each
 * client a prefix of its own by DHCPv6 prefix delegation. "For each interface, the client MUST keep a list of every
 * prefix that was received from a PIO with the P flag set and currently has a non-zero preferred lifetime."
 *
 * The list drives the DHCPv6 client of the interface, which the caller holds.
 */

#ifndef IDEMIP_PD_PREFERRED_H
#define IDEMIP_PD_PREFERRED_H

#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_PD_PREFERRED

EMBED_BEGIN_DECLS

/**
 * @brief What option_in takes: one Prefix Information Option, where it lies.
 *
 * @var PdPreferredOptionArgs::option the option, from its Type octet
 * @var PdPreferredOptionArgs::len    the octets that the call can read there
 * @var PdPreferredOptionArgs::now_ms the millisecond clock that the preferred lifetime starts from
 */
typedef struct
{
    const embed_u8 *option;
    embed_word len;
    embed_u32 now_ms;
} PdPreferredOptionArgs;

/** @brief What a tick takes: the clock that each deadline is compared against. */
typedef struct
{
    embed_u32 now_ms;
} PdPreferredTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var PdPreferredIo::option_args one Prefix Information Option that arrived
 * @var PdPreferredIo::tick_args   the clock of a tick
 * @var PdPreferredIo::status      what the call reports: OK, BUSY, or ERR
 * @var PdPreferredIo::until_ms    what wait reports
 * @var PdPreferredIo::prefixes    the prefixes that the list holds
 * @var PdPreferredIo::plain       a prefix with no P flag is in use, at the last option or tick. With this clear and a
 *                                 prefix in the list, "all PIOs processed by the client have the P bit set", and the
 *                                 client "SHOULD NOT request individual IPv6 addresses from DHCPv6" (RFC 9762 sec 7.1)
 * @var PdPreferredIo::ignored     the option says nothing to the list
 * @var PdPreferredIo::changed     the call added a prefix to the list or removed one. A client that holds a delegated
 *                                 prefix "MUST perform a REBIND, unless the list is now empty": that is
 *                                 @c Dhcp6.confirm, one time for the options of one advertisement
 * @var PdPreferredIo::started     the list went from no prefix to one. The client "SHOULD start requesting prefixes via
 *                                 DHCPv6 prefix delegation unless it is already doing so"
 * @var PdPreferredIo::stopped     the list went to no prefix. The client "SHOULD stop requesting or renewing prefixes
 *                                 via DHCPv6 prefix delegation if it has no other reason to do so": that is
 *                                 @c Dhcp6.hold
 */
typedef struct
{
    PdPreferredOptionArgs option_args;
    PdPreferredTickArgs tick_args;

    embed_u32 until_ms;
    IdemIpStatus status;
    embed_u8 prefixes;
    embed_bool plain;
    embed_bool ignored;
    embed_bool changed;
    embed_bool started;
    embed_bool stopped;
} PdPreferredIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// IDEMIP_PD_PREFERRED_CTX_BYTES spans the operand block and the context together, so the list starts at a constant.

#define IDEMIP_PD_PREFERRED_OFF_IO 0u ///< the operand and result block
#define IDEMIP_PD_PREFERRED_OFF_CTX                                                                                    \
    (IDEMIP_PD_PREFERRED_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(PdPreferredIo), IDEMIP_ALIGN))
#define IDEMIP_PD_PREFERRED_OFF_ENTRIES (IDEMIP_PD_PREFERRED_OFF_IO + IDEMIP_PD_PREFERRED_CTX_BYTES)
#define IDEMIP_PD_PREFERRED_OFF_END                                                                                    \
    (IDEMIP_PD_PREFERRED_OFF_ENTRIES + (IDEMIP_PD_PREFERRED_PREFIXES << IDEMIP_PD_PREFERRED_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_PD_PREFERRED_IO(w) ((PdPreferredIo *)(void *)((w) + IDEMIP_PD_PREFERRED_OFF_IO))

/**
 * @brief The prefixes of one interface that have the P flag.
 *
 *   PdPreferred.clear(work);
 *   IDEMIP_PD_PREFERRED_IO(work)->option_args.option = opt;
 *   IDEMIP_PD_PREFERRED_IO(work)->option_args.len = remaining;
 *   IDEMIP_PD_PREFERRED_IO(work)->option_args.now_ms = now;
 *   PdPreferred.option_in(work);
 *
 * @c work is IDEMIP_PD_PREFERRED_BORROW bytes that the CALLER took. The list is "for each interface", so each
 * interface has its own. Only a client that supports prefix delegation has one: one that does not "MUST ignore the P
 * flag".
 *
 * RFC 9762 sec 7.3: a list with no prefix has no meaning. A client that runs prefix delegation by its configuration or
 * by default "MUST NOT disable DHCPv6-PD on the absence of PIOs with the P bit set".
 *
 * The other rules of the section are for the caller, and src/netif/ip6_config.h, src/nd/ndp.h and
 * src/netif/ip6_subnets.h have them:
 * - @c IdemIpDhcp6Cfg::pd_hint_len is not 0, and it is short enough for the addresses of SLAAC (sec 7.1).
 * - @c SlaacPrefixArgs::pd_preferred is raised for an option with the P flag (sec 7.1 and sec 9.2).
 * - A delegated prefix that is too long for SLAAC is ignored (sec 7.2).
 * - No packet for a delegated prefix goes out of the interface that gave it (sec 7.2).
 *
 * A null borrow, a borrow with no clear and a null option report IDEMIP_ERR. A prefix that finds the list full reports
 * IDEMIP_BUSY, and it takes the place of none: the list then changes with each advertisement, and each change is a
 * Rebind.
 *
 * @var PdPreferredNs::clear     zero the context and the list, and mark the borrow cleared
 * @var PdPreferredNs::option_in one Prefix Information Option, with the P flag or without it
 * @var PdPreferredNs::wait      the milliseconds from @ref PdPreferredTickArgs::now_ms to the next work of tick, into
 *                               @ref PdPreferredIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for
 *                               none
 * @var PdPreferredNs::tick      take the expired prefixes out. BUSY when there is none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const option_in)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} PdPreferredNs;

void idemip_pd_preferred_clear(embed_u8 *work);
void idemip_pd_preferred_option_in(embed_u8 *work);
void idemip_pd_preferred_tick(embed_u8 *work);
void idemip_pd_preferred_wait(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE PdPreferredNs PdPreferred EMBED_UNUSED = {.clear = idemip_pd_preferred_clear,
                                                              .option_in = idemip_pd_preferred_option_in,
                                                              .tick = idemip_pd_preferred_tick,
                                                              .wait = idemip_pd_preferred_wait};

EMBED_STATIC_ASSERT(IDEMIP_PD_PREFERRED_PREFIXES >= 1u && IDEMIP_PD_PREFERRED_PREFIXES < 255u,
                    "IDEMIP_PD_PREFERRED_PREFIXES must be 1 to 254: a slot is one octet, and 255 names none");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_PD_PREFERRED

#endif // IDEMIP_PD_PREFERRED_H
