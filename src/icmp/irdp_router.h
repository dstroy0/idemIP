// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file irdp_router.h
 * @brief The ICMP Router Advertisements that an IPv4 router sends on one interface, RFC 1256 sec 4.
 *
 * RFC 1812 sec 4.3.3.10: a router "MUST support the router part of the ICMP Router Discovery Protocol" on each network
 * that has multicast or broadcast. A tick says when a message is due, and a build writes it.
 *
 * Nothing goes out before @ref IrdpRouterNs::start. Each host of the link takes the sender of these messages as a
 * default router, so a node that does not forward must not start it.
 *
 * The caller joins the all-routers group 224.0.0.2 on the interface (sec 4.3). It gives each Router Solicitation to
 * @ref IrdpRouterNs::solicit, and dispatch gives those to the caller with @c DispatchIfArgs::router_discovery.
 */

#ifndef IDEMIP_IRDP_ROUTER_H
#define IDEMIP_IRDP_ROUTER_H

#include "src/common.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_ROUTER

EMBED_BEGIN_DECLS

// --- the messages, RFC 1256 sec 3 ------------------------------------------------------------------

#define IDEMIP_IRDP_ADVERTISEMENT 9u ///< the Type of a Router Advertisement
#define IDEMIP_IRDP_SOLICITATION 10u ///< the Type of a Router Solicitation

#define IDEMIP_IRDP_OFF_COUNT 4u    ///< 8-bit Num Addrs
#define IDEMIP_IRDP_OFF_WORDS 5u    ///< 8-bit Addr Entry Size
#define IDEMIP_IRDP_OFF_LIFETIME 6u ///< 16-bit Lifetime, seconds
#define IDEMIP_IRDP_HDR_LEN 8u      ///< the octets in front of the first address, and a whole solicitation

#define IDEMIP_IRDP_ENTRY_WORDS 2u ///< the address and its Preference Level
#define IDEMIP_IRDP_ENTRY_BYTES 8u ///< the same in octets

/** @brief sec 4.1: the preference level of an address that hosts must not use as a default router. */
#define IDEMIP_IRDP_NOT_DEFAULT INT32_MIN

/** @name The destinations of sec 4.1, host order
 *  @{ */
#define IDEMIP_IRDP_ALL_SYSTEMS 0xE0000001u ///< 224.0.0.1
#define IDEMIP_IRDP_BROADCAST 0xFFFFFFFFu   ///< 255.255.255.255
/** @} */

/** @name The router constants of sec 6, and the bounds of sec 4.1
 *  @{ */
#define IDEMIP_IRDP_INITIAL_INTERVAL_MS 16000u ///< MAX_INITIAL_ADVERT_INTERVAL
#define IDEMIP_IRDP_INITIAL_COUNT 3u           ///< MAX_INITIAL_ADVERTISEMENTS
#define IDEMIP_IRDP_RESPONSE_DELAY_MS 2000u    ///< MAX_RESPONSE_DELAY
#define IDEMIP_IRDP_MAX_INTERVAL_DEFAULT_S 600u
#define IDEMIP_IRDP_MAX_INTERVAL_LEAST_S 4u
#define IDEMIP_IRDP_MAX_INTERVAL_MOST_S 1800u
#define IDEMIP_IRDP_MIN_INTERVAL_LEAST_S 3u
#define IDEMIP_IRDP_LIFETIME_MOST_S 9000u
/** @} */

/** @brief Where the interface is, sec 4.3. */
EMBED_ENUM_BYTE(IdemIpIrdpState,
                IDEMIP_IRDP_IDLE = 0,    ///< it sends nothing
                IDEMIP_IRDP_ADVERTISING, ///< it is an advertising interface
                IDEMIP_IRDP_CEASING      ///< it owes its final message, whose Lifetime is 0
);

/**
 * @brief One address of the interface.
 *
 * @var IrdpRouterAddress::addr       the address, host order
 * @var IrdpRouterAddress::mask       its subnet mask, host order
 * @var IrdpRouterAddress::preference PreferenceLevel, where a higher value is a better router. Its default is 0
 * @var IrdpRouterAddress::hidden     the Advertise flag at FALSE. Its default is TRUE, which is a zero here
 */
typedef struct
{
    uint32_t addr;
    uint32_t mask;
    int32_t preference;
    embed_bool hidden;
} IrdpRouterAddress;

/**
 * @brief The configuration of one interface, sec 4.1. The caller owns it, and it must outlive the borrow's use.
 *
 * The caller can change the list between two messages. A change of another member needs a new bind.
 *
 * @var IrdpRouterCfg::addresses      each address of the interface
 * @var IrdpRouterCfg::max_interval_s MaxAdvertisementInterval, 4 to 1800, or 0 for its default of 600
 * @var IrdpRouterCfg::min_interval_s MinAdvertisementInterval, 3 to MaxAdvertisementInterval, or 0 for .75 of that
 * @var IrdpRouterCfg::lifetime_s     AdvertisementLifetime, MaxAdvertisementInterval to 9000, or 0 for 3 times that
 * @var IrdpRouterCfg::count          the addresses in the list
 * @var IrdpRouterCfg::broadcast      AdvertisementAddress is 255.255.255.255, for a link with no IP multicast
 */
typedef struct
{
    const IrdpRouterAddress *addresses;
    uint16_t max_interval_s;
    uint16_t min_interval_s;
    uint16_t lifetime_s;
    uint8_t count;
    embed_bool broadcast;
} IrdpRouterCfg;

/** @brief What a bind takes. */
typedef struct
{
    const IrdpRouterCfg *cfg;
} IrdpRouterBindArgs;

/** @brief What a start, a stop, a withdraw, a solicit and a tick take: the clock, and a random word. */
typedef struct
{
    uint32_t now_ms;
    uint32_t rand;
} IrdpRouterTimeArgs;

/**
 * @brief What a withdraw takes: the addresses that the caller stopped to advertise.
 *
 * @var IrdpRouterWithdrawArgs::addresses the list, which must stay until the build of the message
 * @var IrdpRouterWithdrawArgs::count     the addresses in it
 */
typedef struct
{
    const IrdpRouterAddress *addresses;
    uint8_t count;
} IrdpRouterWithdrawArgs;

/**
 * @brief What a solicit takes: one message that arrived on the interface.
 *
 * @var IrdpRouterSolicitArgs::msg the ICMP message, from its Type octet
 * @var IrdpRouterSolicitArgs::len the octets of it, from the IP length
 * @var IrdpRouterSolicitArgs::src the Source Address of its IP header, host order
 * @var IrdpRouterSolicitArgs::dst the Destination Address, host order
 */
typedef struct
{
    const uint8_t *msg;
    size_t len;
    uint32_t src;
    uint32_t dst;
} IrdpRouterSolicitArgs;

/**
 * @brief What a build takes.
 *
 * @var IrdpRouterBuildArgs::out where the ICMP message goes
 * @var IrdpRouterBuildArgs::cap the octets there: the MTU of the link less the IP header is the most
 */
typedef struct
{
    uint8_t *out;
    size_t cap;
} IrdpRouterBuildArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var IrdpRouterIo::bind_args     the configuration
 * @var IrdpRouterIo::time_args     the clock and the random word
 * @var IrdpRouterIo::withdraw_args the addresses that go away
 * @var IrdpRouterIo::solicit_args  one message that arrived
 * @var IrdpRouterIo::build_args    the buffer
 * @var IrdpRouterIo::len           the octets that a build wrote
 * @var IrdpRouterIo::next_ms       when the next message is due, while the interface advertises
 * @var IrdpRouterIo::dst           the destination of the built message, host order. Its Time to Live is 1 (sec 3)
 * @var IrdpRouterIo::status        what the call reports: OK, BUSY, or ERR
 * @var IrdpRouterIo::state         where the interface is
 * @var IrdpRouterIo::owed          a message waits for a build. After a build, one more has the other addresses
 * @var IrdpRouterIo::mismatch      a solicitation came by broadcast to an interface that advertises by multicast. sec
 *                                  4.3 has this "logged for possible corrective action", and the answer goes by
 * broadcast
 */
typedef struct
{
    IrdpRouterBindArgs bind_args;
    IrdpRouterTimeArgs time_args;
    IrdpRouterWithdrawArgs withdraw_args;
    IrdpRouterSolicitArgs solicit_args;
    IrdpRouterBuildArgs build_args;

    size_t len;
    uint32_t next_ms;
    uint32_t dst;
    IdemIpStatus status;
    IdemIpIrdpState state;
    embed_bool owed;
    embed_bool mismatch;
} IrdpRouterIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_IRDP_ROUTER_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IRDP_ROUTER_OFF_CTX                                                                                     \
    (IDEMIP_IRDP_ROUTER_OFF_IO + IDEMIP_ROUND_UP(sizeof(IrdpRouterIo), IDEMIP_ALIGN)) ///< the timers

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IRDP_ROUTER_IO(w) ((IrdpRouterIo *)(void *)((w) + IDEMIP_IRDP_ROUTER_OFF_IO))

/**
 * @brief The Router Advertisements of one interface.
 *
 *   IDEMIP_IRDP_ROUTER_IO(work)->bind_args.cfg = &cfg;
 *   IrdpRouter.bind(work);
 *   IrdpRouter.start(work);
 *   IrdpRouter.tick(work);       OK when a message is due
 *   do { IrdpRouter.build(work); ... send ... } while (IDEMIP_IRDP_ROUTER_IO(work)->owed);
 *
 * @c work is IDEMIP_IRDP_ROUTER_BORROW bytes that the CALLER took, one borrow for each interface.
 *
 * @var IrdpRouterNs::bind     take a configuration, with the state at IDLE. ERR for a value that sec 4.1 does not allow
 * @var IrdpRouterNs::start    become an advertising interface. ERR from each state but IDLE, and for a list with no
 *                             address to advertise
 * @var IrdpRouterNs::stop     stop, with one final message whose Lifetime is 0. ERR where the interface does not
 * advertise
 * @var IrdpRouterNs::withdraw send one message with a Lifetime of 0 for addresses that the caller stopped to advertise.
 *                             BUSY while an earlier one waits
 * @var IrdpRouterNs::solicit  answer a Router Solicitation. ERR for one that sec 4.2 discards, and where the interface
 *                             does not advertise
 * @var IrdpRouterNs::tick     OK when a message is due, and BUSY when none is
 * @var IrdpRouterNs::build    write the message that is due, with its checksum. ERR when none is, or for a buffer with
 *                             no room for one address
 */
typedef struct
{
    void (*const bind)(uint8_t *work);
    void (*const start)(uint8_t *work);
    void (*const stop)(uint8_t *work);
    void (*const withdraw)(uint8_t *work);
    void (*const solicit)(uint8_t *work);
    void (*const tick)(uint8_t *work);
    void (*const build)(uint8_t *work);
} IrdpRouterNs;

void idemip_irdp_router_bind(uint8_t *work);
void idemip_irdp_router_start(uint8_t *work);
void idemip_irdp_router_stop(uint8_t *work);
void idemip_irdp_router_withdraw(uint8_t *work);
void idemip_irdp_router_solicit(uint8_t *work);
void idemip_irdp_router_tick(uint8_t *work);
void idemip_irdp_router_build(uint8_t *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE IrdpRouterNs IrdpRouter EMBED_UNUSED = {.bind = idemip_irdp_router_bind,
                                                            .start = idemip_irdp_router_start,
                                                            .stop = idemip_irdp_router_stop,
                                                            .withdraw = idemip_irdp_router_withdraw,
                                                            .solicit = idemip_irdp_router_solicit,
                                                            .tick = idemip_irdp_router_tick,
                                                            .build = idemip_irdp_router_build};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_ROUTER

#endif // IDEMIP_IRDP_ROUTER_H
