// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_config.h
 * @brief The DHCPv6 client of one interface: when it runs, its messages, and the address that it gets.
 *
 * ndp.h has the addresses of the interface and hears the routers, and dhcp6.h has the exchanges of RFC 9915. This unit
 * runs the client. A router with the M flag starts it for an address, one with the O flag for the other configuration
 * (RFC 4861 sec 4.2), and one with the P flag for a prefix (RFC 9762 sec 7.1). While each prefix of the routers has the
 * P flag, the M flag starts no request for an address. It hears each DHCPv6 message from dispatch, and each tick. It
 * sends each message that the client owes through output.
 *
 * The hint for the length of a prefix is 64 at most, because RFC 9762 sec 7.1 has the client ask for a prefix that is
 * short enough for SLAAC. Each prefix of a Reply goes to nd6.h as one of its sender, for the source address of a packet
 * (RFC 9762 sec 8).
 *
 * An address of a lease goes to ndp.h, which tests it (RFC 9915 sec 18.2.10.1). One that another node has goes back to
 * the server in a Decline (sec 18.2.8). When the interface comes up again, the client asks if the leases still suit the
 * link before one is in use (sec 18.2.12).
 *
 * The caller writes the random word and the clock of each call, and it reads @ref Ip6ConfigIo::events. The servers of a
 * Reply are octets of its frame, so the caller reads them before the next step of the tick.
 */

#ifndef IDEMIP_IP6_CONFIG_H
#define IDEMIP_IP6_CONFIG_H

#include "src/dhcp/dhcp6.h"
#include "src/ip/ipv6_defines.h"
#include "src/netif/dslite_if.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP && IDEMIP_ENABLE_IP6_CONFIG

EMBED_BEGIN_DECLS

// What happened, for the application. Each call adds bits, and the caller clears those that it read.
#define IDEMIP_IP6_CONFIG_EV_LEASE 0x01u    ///< a Reply came, and Dhcp6Io has its prefixes and its servers
#define IDEMIP_IP6_CONFIG_EV_REMOVED 0x02u  ///< the address or a prefix of a lease is not valid any more
#define IDEMIP_IP6_CONFIG_EV_CONFLICT 0x04u ///< another node has the address, which is in Ip6ConfigIo::conflict
#define IDEMIP_IP6_CONFIG_EV_FAILED 0x08u   ///< the interface has no room for the address

/**
 * @brief What bind takes. Each borrow is one that its own clear has run on.
 *
 * @var Ip6ConfigBindArgs::ndp    the addresses of the interface, after its bind. This unit takes the interface, its
 *                                caches and the send path from there
 * @var Ip6ConfigBindArgs::dhcp6  the client. This unit binds it
 * @var Ip6ConfigBindArgs::cfg    what the client is, held and not copied. The members @c stateless, @c
 * prefix_delegation and @c prefix_only say what the node takes from a server with @c always set. Without it, the flags
 * of the routers say that. A node with @c prefix_only asks for no address
 * @var Ip6ConfigBindArgs::resolver the stub resolver, or null. It gets the servers of each Reply (RFC 3646 sec 3)
 * @var Ip6ConfigBindArgs::subnets  the delegated prefixes of the node (ip6_subnets.h), or null. It gets those of each
 *                                  Reply. A @c cfg with no length for the hint then asks for one that has room
 *                                  for each interface (RFC 7084 sec 4.2 WPD-2), and without them for one of 64 bits
 * @var Ip6ConfigBindArgs::dslite the DS-Lite tunnel whose @c link this interface is, or null. A Reply with the name of
 * an AFTR brings it up. The configuration of the client has @c dslite set
 * @var Ip6ConfigBindArgs::always the client runs with no word of a router. RFC 9762 sec 7.3 has a node that asks for
 *                                prefixes by its configuration do that with no P flag too
 */
typedef struct
{
    embed_u8 *ndp;
    embed_u8 *dhcp6;
    const IdemIpDhcp6Cfg *cfg;
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *resolver;
#endif
#if IDEMIP_RUNS_IP6_SUBNETS
    embed_u8 *subnets;
#endif
#if IDEMIP_RUNS_DSLITE_IF
    embed_u8 *dslite;
#endif
    embed_bool always;
} Ip6ConfigBindArgs;

/**
 * @brief What dhcp_in takes: the data of one UDP datagram to the port of the DHCPv6 client.
 *
 * @var Ip6ConfigDhcpArgs::msg       the message
 * @var Ip6ConfigDhcpArgs::len       octets of it
 * @var Ip6ConfigDhcpArgs::src       the source address of its packet, IDEMIP_IP6_ADDR_LEN octets
 * @var Ip6ConfigDhcpArgs::now_ms    the millisecond clock
 * @var Ip6ConfigDhcpArgs::rand      a random word
 * @var Ip6ConfigDhcpArgs::multicast the destination of the packet is a group, and RFC 9915 sec 16 has the client
 *                                   discard it
 */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    const embed_u8 *src;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_bool multicast;
} Ip6ConfigDhcpArgs;

/** @brief What a tick, a wait, a release and a request take. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
    embed_u32 rand;   ///< a random word
} Ip6ConfigTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var Ip6ConfigIo::until_ms what wait reports
 * @var Ip6ConfigIo::conflict the last address of a lease that another node had
 * @var Ip6ConfigIo::status   what the call reports: OK, BUSY, or ERR
 * @var Ip6ConfigIo::events   the IDEMIP_IP6_CONFIG_EV_ bits
 */
typedef struct
{
    Ip6ConfigBindArgs bind_args;
    Ip6ConfigDhcpArgs dhcp_args;
    Ip6ConfigTickArgs tick_args;

    embed_u32 until_ms;
    embed_u8 conflict[IDEMIP_IP6_ADDR_LEN];
    IdemIpStatus status;
    embed_u8 events;
} Ip6ConfigIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_IP6_CONFIG_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IP6_CONFIG_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_IP6_CONFIG_OFF_IO + EMBED_SIZEOF(Ip6ConfigIo), IDEMIP_ALIGN)
/** @brief The message that waits for room in the send path. */
#define IDEMIP_IP6_CONFIG_OFF_MSG IDEMIP_IP6_CONFIG_CTX_BYTES
#define IDEMIP_IP6_CONFIG_OFF_END (IDEMIP_IP6_CONFIG_OFF_MSG + IDEMIP_IP6_CONFIG_MSG_BYTES)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP6_CONFIG_IO(w) ((Ip6ConfigIo *)(void *)((w) + IDEMIP_IP6_CONFIG_OFF_IO))

/**
 * @brief The DHCPv6 client of one interface.
 *
 *   Ip6Config.clear(work);
 *   IDEMIP_IP6_CONFIG_IO(work)->bind_args = ...;
 *   Ip6Config.bind(work);
 *
 * Give the borrow to @ref DispatchIfArgs::ip6_config and to @ref TickIfArgs::ip6_config, and nothing more is left to
 * do.
 *
 * @c work is IDEMIP_IP6_CONFIG_BORROW bytes that the CALLER took. The borrow IS the client of the interface.
 *
 * @var Ip6ConfigNs::clear   zero the context, and mark the borrow usable
 * @var Ip6ConfigNs::bind    take the borrows that this unit runs
 * @var Ip6ConfigNs::release give the leases up (RFC 9915 sec 18.2.7), and keep the client off until request. With no
 *                           @c subnets the caller first takes back what it gave out of a delegated prefix (sec 6.3)
 * @var Ip6ConfigNs::request start the client again after a release
 * @var Ip6ConfigNs::dhcp_in one message to the client. ERR for one that it discards
 * @var Ip6ConfigNs::tick    do one step of what is due. OK where one ran, and BUSY where none was due
 * @var Ip6ConfigNs::wait    the milliseconds from @ref Ip6ConfigTickArgs::now_ms to the next step, into @ref
 *                           Ip6ConfigIo::until_ms: 0 for one that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const release)(embed_u8 *work);
    void (*const request)(embed_u8 *work);
    void (*const dhcp_in)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} Ip6ConfigNs;

void idemip_ip6_config_clear(embed_u8 *work);
void idemip_ip6_config_bind(embed_u8 *work);
void idemip_ip6_config_release(embed_u8 *work);
void idemip_ip6_config_request(embed_u8 *work);
void idemip_ip6_config_dhcp_in(embed_u8 *work);
void idemip_ip6_config_tick(embed_u8 *work);
void idemip_ip6_config_wait(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip6ConfigNs Ip6Config EMBED_UNUSED = {.clear = idemip_ip6_config_clear,
                                                          .bind = idemip_ip6_config_bind,
                                                          .release = idemip_ip6_config_release,
                                                          .request = idemip_ip6_config_request,
                                                          .dhcp_in = idemip_ip6_config_dhcp_in,
                                                          .tick = idemip_ip6_config_tick,
                                                          .wait = idemip_ip6_config_wait};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP && ...

#endif // IDEMIP_IP6_CONFIG_H
