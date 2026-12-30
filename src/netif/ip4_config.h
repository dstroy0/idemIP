// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_config.h
 * @brief The IPv4 addresses of one interface: static, from DHCP, and link-local.
 *
 * acd.h has the test and the defense of one address (RFC 5227), dhcp4.h the lease (RFC 2131), and autoip.h the choice
 * of a link-local address (RFC 3927). This unit runs them. It hears each ARP packet and each DHCP message from
 * dispatch, and each tick. It sends each message that they owe through output.
 *
 * RFC 5227 sec 2.1 has the test for each address, "whether received from manual configuration, DHCP, or some other
 * means". So no address goes to the interface table before its test ends. The interface has a link-local address only
 * where it has no first address (RFC 3927 sec 1.9). When the interface goes down, each address goes. When it comes up,
 * each one gets a new test.
 *
 * The caller writes the random word and the clock of each call, and it reads @ref Ip4ConfigIo::events.
 */

#ifndef IDEMIP_IP4_CONFIG_H
#define IDEMIP_IP4_CONFIG_H

#include "src/acd/acd.h"
#include "src/dns/resolver.h"
#include "src/icmp/irdp_host.h"
#include "src/icmp/irdp_router.h"
#include "src/netif/sixrd_if.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG

EMBED_BEGIN_DECLS

// What happened, for the application. Each call adds bits, and the caller clears those that it read.
#define IDEMIP_IP4_CONFIG_EV_ADDRESS 0x01u  ///< an address passed its test and is in use
#define IDEMIP_IP4_CONFIG_EV_REMOVED 0x02u  ///< an address that was in use left the interface
#define IDEMIP_IP4_CONFIG_EV_CONFLICT 0x04u ///< another host has an address, which is in Ip4ConfigIo::conflict
#define IDEMIP_IP4_CONFIG_EV_FAILED 0x08u   ///< an address cannot be in use. An assign of one tries it again
#define IDEMIP_IP4_CONFIG_EV_LEASE 0x10u    ///< a DHCPACK came, and Dhcp4Io has its servers
/** @brief A Router Solicitation came by broadcast, and this router has a multicast (RFC 1256 sec 4.3). */
#define IDEMIP_IP4_CONFIG_EV_MISMATCH 0x20u
/** @brief No DHCP server answered. A client with no lease starts again, and an inform ended (RFC 2131 sec 3.1). */
#define IDEMIP_IP4_CONFIG_EV_NO_ANSWER 0x40u

/**
 * @brief What bind takes. Each borrow is one that its own clear has run on.
 *
 * @var Ip4ConfigBindArgs::netif     the interface table, which gets each address
 * @var Ip4ConfigBindArgs::output    the send path
 * @var Ip4ConfigBindArgs::ip4_route the routing table, which gets the routes of a lease (RFC 3442), or null
 * @var Ip4ConfigBindArgs::dhcp4     the DHCP client, after its bind, or null for none. Its configuration has @c
 *                                   broadcast set: an interface with no address hears no unicast (RFC 2131 sec 4.1)
 * @var Ip4ConfigBindArgs::autoip    the link-local address, or null for none
 * @var Ip4ConfigBindArgs::irdp_host the default router list of RFC 1256, or null for none. This unit binds it, and it
 *                                   writes each router to @c ip4_route, which then is there. RFC 1256 sec 7 has no
 *                                   authentication in the messages, so any node of the link can be a router there
 * @var Ip4ConfigBindArgs::irdp_router the Router Advertisements of RFC 1256, for an interface of a router, or null.
 *                                   This unit binds it and sends its messages. advertise starts them
 * @var Ip4ConfigBindArgs::irdp_cfg  the variables of RFC 1256 sec 4.1, or null for the default of each one. Its list
 * has the preference level and the flag @c hidden of an address, and an address that is not there has level 0. The
 * addresses and masks of the messages are those of the interface. The caller keeps the list
 * @var Ip4ConfigBindArgs::igmp      the group table, where a router joins 224.0.0.2, or null
 * @var Ip4ConfigBindArgs::tcp_out   the send unit of TCP, or null. With it, a conflict resets the connections of the
 *                                   address (RFC 5227 sec 2.4)
 * @var Ip4ConfigBindArgs::tcp_pcb   the TCBs of that unit. The two go together
 * @var Ip4ConfigBindArgs::resolver  the stub resolver, or null. It gets the servers of each lease
 * @var Ip4ConfigBindArgs::sixrd     the 6rd tunnel whose @c link this interface is, or null. A lease with option 212
 *                                   brings it up, for as long as its address is in use. The configuration of the
 *                                   client has @c sixrd set
 * @var Ip4ConfigBindArgs::index     the interface
 * @var Ip4ConfigBindArgs::irdp_broadcast each Router Solicitation is a broadcast, for a link with no IP multicast
 */
typedef struct
{
    embed_u8 *netif;
    embed_u8 *output;
    embed_u8 *ip4_route;
#if IDEMIP_ENABLE_UDP
    embed_u8 *dhcp4;
#endif
    embed_u8 *autoip;
#if IDEMIP_ENABLE_IRDP_HOST
    embed_u8 *irdp_host;
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    embed_u8 *irdp_router;
    const IrdpRouterCfg *irdp_cfg;
    embed_u8 *igmp;
#endif
#if IDEMIP_ENABLE_TCP
    embed_u8 *tcp_out;
    embed_u8 *tcp_pcb;
#endif
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *resolver;
#endif
#if IDEMIP_RUNS_SIXRD_IF
    embed_u8 *sixrd;
#endif
    embed_u8 index;
#if IDEMIP_ENABLE_IRDP_HOST
    embed_bool irdp_broadcast;
#endif
} Ip4ConfigBindArgs;

/**
 * @brief What assign and remove take: one address that a person gave.
 *
 * @var Ip4ConfigAddrArgs::addr    the address, host order
 * @var Ip4ConfigAddrArgs::netmask    its mask. A remove does not read this or a later member but @c now_ms
 * @var Ip4ConfigAddrArgs::gw      the default gateway, or 0. It goes with @c first
 * @var Ip4ConfigAddrArgs::now_ms  the millisecond clock
 * @var Ip4ConfigAddrArgs::defense what the address does on a conflict (RFC 5227 sec 2.4)
 * @var Ip4ConfigAddrArgs::first   the address is the first one of the interface. It has the place of the lease, and the
 *                                 DHCP client stops while it is there
 */
typedef struct
{
    embed_u32 addr;
    embed_u32 netmask;
    embed_u32 gw;
    embed_u32 now_ms;
    IdemIpAcdDefense defense;
    embed_bool first;
} Ip4ConfigAddrArgs;

/** @brief What arp_in takes: one ARP packet of this interface, IDEMIP_ARP_LEN octets. */
typedef struct
{
    const embed_u8 *packet;
    embed_u32 now_ms; ///< the millisecond clock
    embed_u32 rand;   ///< a random word
} Ip4ConfigArpArgs;

#if IDEMIP_ENABLE_UDP
/**
 * @brief What dhcp_in takes: the data of one UDP datagram to the port of the DHCP client.
 *
 * @var Ip4ConfigDhcpArgs::msg     the message
 * @var Ip4ConfigDhcpArgs::len     octets of it
 * @var Ip4ConfigDhcpArgs::src     the source address of its datagram, host order
 * @var Ip4ConfigDhcpArgs::now_ms  the millisecond clock
 * @var Ip4ConfigDhcpArgs::rand    a random word
 * @var Ip4ConfigDhcpArgs::unicast the datagram was to an address of this interface (RFC 3203 sec 2.2)
 */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    embed_u32 src;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_bool unicast;
} Ip4ConfigDhcpArgs;
#endif

#if IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER
/** @brief What router_in takes: one message of RFC 1256 from its Type octet. */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;   ///< octets of it, from the IP length
    embed_u32 src;    ///< the Source Address of its IP header, host order
    embed_u32 dst;    ///< the Destination Address, host order
    embed_u32 now_ms; ///< the millisecond clock
} Ip4ConfigRouterArgs;
#endif

/** @brief What a tick, a wait, a release, a request, an inform, an advertise and a cease take. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
    embed_u32 rand;   ///< a random word
} Ip4ConfigTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var Ip4ConfigIo::until_ms what wait reports
 * @var Ip4ConfigIo::conflict the last address that another host had, host order
 * @var Ip4ConfigIo::status   what the call reports: OK, BUSY, or ERR
 * @var Ip4ConfigIo::events   the IDEMIP_IP4_CONFIG_EV_ bits
 */
typedef struct
{
    Ip4ConfigBindArgs bind_args;
    Ip4ConfigAddrArgs addr_args;
    Ip4ConfigArpArgs arp_args;
#if IDEMIP_ENABLE_UDP
    Ip4ConfigDhcpArgs dhcp_args;
#endif
#if IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER
    Ip4ConfigRouterArgs router_args;
#endif
    Ip4ConfigTickArgs tick_args;

    embed_u32 until_ms;
    embed_u32 conflict;
    IdemIpStatus status;
    embed_u8 events;
} Ip4ConfigIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_IP4_CONFIG_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IP4_CONFIG_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_IP4_CONFIG_OFF_IO + EMBED_SIZEOF(Ip4ConfigIo), IDEMIP_ALIGN)
/** @brief One row for each address, with its RFC 5227 machine. */
#define IDEMIP_IP4_CONFIG_OFF_ROWS IDEMIP_IP4_CONFIG_CTX_BYTES
/** @brief The routes of the lease, and then the DHCP message that waits. */
#define IDEMIP_IP4_CONFIG_OFF_ROUTES                                                                                   \
    (IDEMIP_IP4_CONFIG_OFF_ROWS + (IDEMIP_IP4_CONFIG_ROWS * IDEMIP_IP4_CONFIG_ROW_BYTES))
#define IDEMIP_IP4_CONFIG_OFF_MSG (IDEMIP_IP4_CONFIG_OFF_ROUTES + IDEMIP_IP4_CONFIG_ROUTES_BYTES)
#define IDEMIP_IP4_CONFIG_OFF_END (IDEMIP_IP4_CONFIG_OFF_MSG + IDEMIP_IP4_CONFIG_MSG_BYTES)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP4_CONFIG_IO(w) ((Ip4ConfigIo *)(void *)((w) + IDEMIP_IP4_CONFIG_OFF_IO))

/**
 * @brief The IPv4 configuration of one interface.
 *
 *   Ip4Config.clear(work);
 *   IDEMIP_IP4_CONFIG_IO(work)->bind_args = ...;
 *   Ip4Config.bind(work);
 *
 * Give the borrow to @ref DispatchIfArgs::ip4_config and to @ref TickIfArgs::ip4_config, and nothing more is left to
 * do. The unit reads the flags of the interface at each tick, so it finds out itself when the interface comes up and
 * goes down.
 *
 * @c work is IDEMIP_IP4_CONFIG_BORROW bytes that the CALLER took. The borrow IS the interface.
 *
 * @var Ip4ConfigNs::clear   zero the context and the rows, and mark the borrow usable
 * @var Ip4ConfigNs::bind    take the borrows that this unit runs
 * @var Ip4ConfigNs::assign  test one address, and give it to the interface when no other host has it. A call with an
 *                           address that is there gives it the new mask and gateway. BUSY where each place has one
 * @var Ip4ConfigNs::remove  take one address of assign from the interface
 * @var Ip4ConfigNs::release give the lease up (RFC 2131 sec 4.4.6), and keep the DHCP client off until request
 * @var Ip4ConfigNs::request start the DHCP client again after a release
 * @var Ip4ConfigNs::inform  ask a DHCP server for the other values of the network of a static first address (RFC 2131
 *                           sec 3.4): its name servers and its routes. The question goes when the address is in use,
 * and again after each start of the link. IDEMIP_IP4_CONFIG_EV_LEASE has the answer, and IDEMIP_IP4_CONFIG_EV_NO_ANSWER
 * is the end with none. A release ends it
 * @var Ip4ConfigNs::arp_in  one ARP packet, before the ARP table takes it. ERR for one with other than IPv4 addresses
 * @var Ip4ConfigNs::dhcp_in one message to the DHCP client. ERR for one that it discards
 * @var Ip4ConfigNs::router_in one message of RFC 1256: a Router Advertisement to the list of a host, or a Router
 *                           Solicitation to a router. ERR for one that sec 4.2 or sec 5.2 discards
 * @var Ip4ConfigNs::advertise start the Router Advertisements of the interface. They wait for its first address, and
 * they start again after a link that went. BUSY while the final message of a cease waits
 * @var Ip4ConfigNs::cease   end them, with one final message whose Lifetime is 0 (RFC 1256 sec 4.3)
 * @var Ip4ConfigNs::tick    do one step of what is due. OK where one ran, and BUSY where none was due
 * @var Ip4ConfigNs::wait    the milliseconds from @ref Ip4ConfigTickArgs::now_ms to the next step, into @ref
 *                           Ip4ConfigIo::until_ms: 0 for one that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const assign)(embed_u8 *work);
    void (*const remove)(embed_u8 *work);
#if IDEMIP_ENABLE_UDP
    void (*const release)(embed_u8 *work);
    void (*const request)(embed_u8 *work);
    void (*const dhcp_in)(embed_u8 *work);
#if IDEMIP_ENABLE_DHCP4_INFORM
    void (*const inform)(embed_u8 *work);
#endif
#endif
#if IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER
    void (*const router_in)(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
    void (*const advertise)(embed_u8 *work);
    void (*const cease)(embed_u8 *work);
#endif
    void (*const arp_in)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} Ip4ConfigNs;

void idemip_ip4_config_clear(embed_u8 *work);
void idemip_ip4_config_bind(embed_u8 *work);
void idemip_ip4_config_assign(embed_u8 *work);
void idemip_ip4_config_remove(embed_u8 *work);
#if IDEMIP_ENABLE_UDP
void idemip_ip4_config_release(embed_u8 *work);
void idemip_ip4_config_request(embed_u8 *work);
void idemip_ip4_config_dhcp_in(embed_u8 *work);
#if IDEMIP_ENABLE_DHCP4_INFORM
void idemip_ip4_config_inform(embed_u8 *work);
#endif
#endif
#if IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER
void idemip_ip4_config_router_in(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
void idemip_ip4_config_advertise(embed_u8 *work);
void idemip_ip4_config_cease(embed_u8 *work);
#endif
void idemip_ip4_config_arp_in(embed_u8 *work);
void idemip_ip4_config_tick(embed_u8 *work);
void idemip_ip4_config_wait(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip4ConfigNs Ip4Config EMBED_UNUSED = {.clear = idemip_ip4_config_clear,
                                                          .bind = idemip_ip4_config_bind,
                                                          .assign = idemip_ip4_config_assign,
                                                          .remove = idemip_ip4_config_remove,
#if IDEMIP_ENABLE_UDP
                                                          .release = idemip_ip4_config_release,
                                                          .request = idemip_ip4_config_request,
                                                          .dhcp_in = idemip_ip4_config_dhcp_in,
#if IDEMIP_ENABLE_DHCP4_INFORM
                                                          .inform = idemip_ip4_config_inform,
#endif
#endif
#if IDEMIP_ENABLE_IRDP_HOST || IDEMIP_ENABLE_IRDP_ROUTER
                                                          .router_in = idemip_ip4_config_router_in,
#endif
#if IDEMIP_ENABLE_IRDP_ROUTER
                                                          .advertise = idemip_ip4_config_advertise,
                                                          .cease = idemip_ip4_config_cease,
#endif
                                                          .arp_in = idemip_ip4_config_arp_in,
                                                          .tick = idemip_ip4_config_tick,
                                                          .wait = idemip_ip4_config_wait};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG

#endif // IDEMIP_IP4_CONFIG_H
