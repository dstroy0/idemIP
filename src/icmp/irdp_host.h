// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file irdp_host.h
 * @brief The default router list of a host on one interface, RFC 1256 sec 5.
 *
 * The list has the routers of the ICMP Router Advertisements and those that the caller configures (RFC 1122
 * sec 3.3.1.6).
 * @ref IrdpHostNs::change gives the caller each difference, which it writes to the routing table with @c Ip4Route.add
 * and
 * @c Ip4Route.remove.
 *
 * Nothing goes out and no advertisement has an effect before @ref IrdpHostNs::start. RFC 1256 sec 7 is the reason: the
 * messages have no authentication, so any node of the link can make itself the default router of a host that uses them.
 * An interface that forwards must not start it.
 */

#ifndef IDEMIP_IRDP_HOST_H
#define IDEMIP_IRDP_HOST_H

#include "src/icmp/irdp.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_HOST

EMBED_BEGIN_DECLS

/** @name The host constants of sec 6
 *  @{ */
#define IDEMIP_IRDP_SOLICITATION_DELAY_MS 1000u    ///< MAX_SOLICITATION_DELAY
#define IDEMIP_IRDP_SOLICITATION_INTERVAL_MS 3000u ///< SOLICITATION_INTERVAL
#define IDEMIP_IRDP_SOLICITATIONS 3u               ///< MAX_SOLICITATIONS
/** @} */

/** @brief One address of this host on the interface, with its subnet mask, host order. */
typedef struct
{
    embed_u32 addr;
    embed_u32 netmask;
} IrdpHostAddress;

/**
 * @brief The configuration of one interface. The caller owns it, and it must outlive the borrow's use.
 *
 * @var IrdpHostCfg::addresses each address of the interface. The caller can change the list at any time
 * @var IrdpHostCfg::count     the addresses in it, and 0 while the host has none
 * @var IrdpHostCfg::broadcast SolicitationAddress is 255.255.255.255, for a link with no IP multicast
 */
typedef struct
{
    const IrdpHostAddress *addresses;
    embed_u8 count;
    embed_bool broadcast;
} IrdpHostCfg;

/** @brief What a bind takes. */
typedef struct
{
    const IrdpHostCfg *cfg;
} IrdpHostBindArgs;

/** @brief What a start, a receive, a tick and a wait take: the clock, and a random word for a start. */
typedef struct
{
    embed_u32 now_ms;
    embed_u32 rand;
} IrdpHostTimeArgs;

/**
 * @brief What a configure and a forget take: one router of the configuration.
 *
 * @var IrdpHostRouterArgs::addr       RouterAddress, host order
 * @var IrdpHostRouterArgs::preference PreferenceLevel, 0 by default. A forget does not read it
 */
typedef struct
{
    embed_u32 addr;
    embed_i32 preference;
} IrdpHostRouterArgs;

/** @brief What a receive takes: one ICMP message from its Type octet, and its octets from the IP length. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
} IrdpHostReceiveArgs;

/** @brief What a build takes: where the ICMP message goes, and the octets there. */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
} IrdpHostBuildArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var IrdpHostIo::bind_args    the configuration
 * @var IrdpHostIo::time_args    the clock and the random word
 * @var IrdpHostIo::router_args  one router of the configuration
 * @var IrdpHostIo::receive_args one message that arrived
 * @var IrdpHostIo::build_args   the buffer
 * @var IrdpHostIo::len          the octets that a build wrote
 * @var IrdpHostIo::next_ms      when the next solicitation is due, while one is left
 * @var IrdpHostIo::until_ms     what wait reports
 * @var IrdpHostIo::dst          the destination of the built message, host order. Its Time to Live is 1 (sec 3)
 * @var IrdpHostIo::router       the router that a change reports, host order
 * @var IrdpHostIo::status       what the call reports: OK, BUSY, or ERR
 * @var IrdpHostIo::rank         its place in the list, and 0 is the best one. It is the metric of its default route
 * @var IrdpHostIo::gone         the router left the list, so its default route goes
 * @var IrdpHostIo::changed      a change waits for the caller
 * @var IrdpHostIo::owed         a solicitation waits for a build
 * @var IrdpHostIo::left         the solicitations still to send
 */
typedef struct
{
    IrdpHostBindArgs bind_args;
    IrdpHostTimeArgs time_args;
    IrdpHostRouterArgs router_args;
    IrdpHostReceiveArgs receive_args;
    IrdpHostBuildArgs build_args;

    embed_word len;
    embed_u32 next_ms;
    embed_u32 until_ms;
    embed_u32 dst;
    embed_u32 router;
    IdemIpStatus status;
    embed_u8 rank;
    embed_bool gone;
    embed_bool changed;
    embed_bool owed;
    embed_u8 left;
} IrdpHostIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_IRDP_HOST_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IRDP_HOST_OFF_CTX                                                                                       \
    (IDEMIP_IRDP_HOST_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(IrdpHostIo), IDEMIP_ALIGN)) ///< the timers
#define IDEMIP_IRDP_HOST_OFF_LIST IDEMIP_IRDP_HOST_CTX_BYTES                            ///< the default router list

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IRDP_HOST_IO(w) ((IrdpHostIo *)(void *)((w) + IDEMIP_IRDP_HOST_OFF_IO))

/**
 * @brief The default router list of one interface.
 *
 *   IDEMIP_IRDP_HOST_IO(work)->bind_args.cfg = &cfg;
 *   IrdpHost.bind(work);
 *   IrdpHost.start(work);
 *   IrdpHost.tick(work);         OK when a solicitation is due, and then IrdpHost.build
 *   IrdpHost.receive(work);      for each Router Advertisement
 *   for (IrdpHost.change(work); IDEMIP_IRDP_HOST_IO(work)->status == IDEMIP_OK; IrdpHost.change(work)) { ... }
 *
 * @c work is IDEMIP_IRDP_HOST_BORROW bytes that the CALLER took, one borrow for each interface.
 *
 * @var IrdpHostNs::bind      take a configuration, with an empty list and the discovery off
 * @var IrdpHostNs::start     perform router discovery: PerformRouterDiscovery is TRUE from here. Call it again after
 * each event of sec 5.3, as an interface that comes back
 * @var IrdpHostNs::stop      PerformRouterDiscovery is FALSE from here. The routers of the list stay for their Lifetime
 * @var IrdpHostNs::renumber  the addresses of the configuration are others now: take out each router of an
 * advertisement that is not a neighbor of one. An interface that is down has none
 * @var IrdpHostNs::configure put a router in the list with no timer. BUSY when each place has a configured one, and ERR
 *                            for an address that is not one of a node
 * @var IrdpHostNs::forget    take a configured router out. ERR when the list has it not
 * @var IrdpHostNs::receive   one Router Advertisement. ERR for one that sec 5.2 discards and while the discovery is
 * off. BUSY while the host has no address: the caller can keep the message for later
 * @var IrdpHostNs::tick      take out each router whose Lifetime is over. OK when a solicitation is due, and BUSY when
 *                            none is
 * @var IrdpHostNs::wait      the milliseconds from @ref IrdpHostTimeArgs::now_ms to the next step, into @ref
 *                            IrdpHostIo::until_ms: 0 for one that is due, and IDEMIP_TIMEOUT_FOREVER for none
 * @var IrdpHostNs::build     write the solicitation that is due. ERR when none is, or for a buffer under 8 octets
 * @var IrdpHostNs::change    report one difference between the list and what the caller knows of it, the routers that
 * left first. BUSY when there is none
 */
typedef struct
{
    void (*const bind)(embed_u8 *work);
    void (*const start)(embed_u8 *work);
    void (*const stop)(embed_u8 *work);
    void (*const renumber)(embed_u8 *work);
    void (*const configure)(embed_u8 *work);
    void (*const forget)(embed_u8 *work);
    void (*const receive)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const build)(embed_u8 *work);
    void (*const change)(embed_u8 *work);
} IrdpHostNs;

void idemip_irdp_host_bind(embed_u8 *work);
void idemip_irdp_host_start(embed_u8 *work);
void idemip_irdp_host_stop(embed_u8 *work);
void idemip_irdp_host_renumber(embed_u8 *work);
void idemip_irdp_host_configure(embed_u8 *work);
void idemip_irdp_host_forget(embed_u8 *work);
void idemip_irdp_host_receive(embed_u8 *work);
void idemip_irdp_host_tick(embed_u8 *work);
void idemip_irdp_host_wait(embed_u8 *work);
void idemip_irdp_host_build(embed_u8 *work);
void idemip_irdp_host_change(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE IrdpHostNs IrdpHost EMBED_UNUSED = {.bind = idemip_irdp_host_bind,
                                                        .start = idemip_irdp_host_start,
                                                        .stop = idemip_irdp_host_stop,
                                                        .renumber = idemip_irdp_host_renumber,
                                                        .configure = idemip_irdp_host_configure,
                                                        .forget = idemip_irdp_host_forget,
                                                        .receive = idemip_irdp_host_receive,
                                                        .tick = idemip_irdp_host_tick,
                                                        .wait = idemip_irdp_host_wait,
                                                        .build = idemip_irdp_host_build,
                                                        .change = idemip_irdp_host_change};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_HOST

#endif // IDEMIP_IRDP_HOST_H
