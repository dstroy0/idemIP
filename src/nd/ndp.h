// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ndp.h
 * @brief Neighbor Discovery and address configuration of one interface: RFC 4861 for a host, and RFC 4862.
 *
 * nd6.h has the caches, dad.h the test of one address, slaac.h the list of addresses, iid.h the identifiers, and
 * rdnss.h, dnssl.h and nat64.h three options of a router. This unit runs them. It hears each message of Neighbor
 * Discovery from dispatch and each tick, and it sends each message that they owe through output.
 *
 * When the interface comes up, it makes the link-local address (RFC 4862 sec 5.3), tests it (sec 5.4) and asks for a
 * router (RFC 4861 sec 6.3.7). A Router Advertisement then gives it the prefixes, the routers and the parameters of
 * the link. An address that is in use on the link gets a new identifier (RFC 7217 sec 6, RFC 8981 sec 3.4). When the
 * interface goes down, each address of this unit goes.
 *
 * The caller writes the random word and the clock of each call, and it reads @ref NdpIo::events.
 */

#ifndef IDEMIP_NDP_H
#define IDEMIP_NDP_H

#include "src/dns/resolver.h"
#include "src/ip/ipv6_defines.h"
#include "src/nd/dad.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP

EMBED_BEGIN_DECLS

// What happened, for the application. Each call adds bits, and the caller clears those that it read.
#define IDEMIP_NDP_EV_ADDRESS 0x01u   ///< an address passed its test and is the one of this interface
#define IDEMIP_NDP_EV_DUPLICATE 0x02u ///< another node has an address of this interface (RFC 4862 sec 5.4.5)
#define IDEMIP_NDP_EV_FAILED 0x04u    ///< each identifier of an address was in use, and there is no next try
#define IDEMIP_NDP_EV_REMOVED 0x08u   ///< the valid lifetime of an address ended (RFC 4862 sec 5.5.4)
#define IDEMIP_NDP_EV_CONFIG 0x10u    ///< a router changed its M or its O flag, which are about DHCPv6
#define IDEMIP_NDP_EV_SERVERS 0x20u   ///< the list of rdnss.h, of dnssl.h or of nat64.h changed
#define IDEMIP_NDP_EV_DELEGATE 0x80u  ///< the list of pd_preferred.h changed, and Dhcp6 has to hear of it
#define IDEMIP_NDP_EV_DISABLED 0x40u  ///< the hardware address is not unique, and IPv6 is off here (RFC 4862 sec 5.4.5)
#define IDEMIP_NDP_EV_CONFLICT 0x100u ///< another router of the link does not agree, and RaIo::conflict has what
#define IDEMIP_NDP_EV_LOOPED 0x200u   ///< the link gave a solicitation of an address test back (RFC 7527 sec 4.2)

#if IDEMIP_ENABLE_ND6_TEMPORARY_RULES
/**
 * @brief The setting of one prefix for the temporary addresses of RFC 8981 sec 3.7.
 *
 * @var NdpTemporaryRule::prefix the prefix, IDEMIP_IP6_ADDR_LEN octets, held and not copied
 * @var NdpTemporaryRule::len    its length, 0 to 128. The longest rule that a prefix of the link is in applies to it
 * @var NdpTemporaryRule::allow  a prefix of the link has temporary addresses
 */
typedef struct
{
    const embed_u8 *prefix;
    embed_u8 len;
    embed_bool allow;
} NdpTemporaryRule;
#endif

/** @brief The switches of the interface. */
typedef struct
{
    embed_bool temporary;
    embed_bool optimistic;
    embed_bool no_autoconf;
    embed_bool no_redirect;
#if IDEMIP_RUNS_NAT64_DNS
    embed_bool no_nat64_query;
#endif
    embed_bool router;
} NdpFlags;

/**
 * @brief What bind takes. Each borrow is one that its own clear has run on.
 *
 * @var NdpBindArgs::netif      the interface table, which gets each address
 * @var NdpBindArgs::nd6        the caches of this interface
 * @var NdpBindArgs::dad        the tests of this interface
 * @var NdpBindArgs::slaac      the addresses of this interface
 * @var NdpBindArgs::output     the send path
 * @var NdpBindArgs::iid        the identifiers, after their seed (RFC 7217, RFC 8981), or null. RFC 8064 sec 3 has them
 *                              as the default. With a null, each address has the hardware address in it (RFC 2464 sec
 * 4)
 * @var NdpBindArgs::mld6       the group table, or null for a link that needs no Report
 * @var NdpBindArgs::rdnss      the DNS servers of the routers (RFC 8106), or null
 * @var NdpBindArgs::resolver   the stub resolver, or null. It gets the list of @c rdnss after each change
 * @var NdpBindArgs::dnssl      the search list of the routers (RFC 8106), or null
 * @var NdpBindArgs::nat64      the NAT64 prefixes (RFC 8781), or null. With @c resolver, a host whose routers give none
 *                              asks a DNS server for them (RFC 7050)
 * @var NdpBindArgs::pd_preferred the prefixes with the P flag, for a node that uses DHCPv6 prefix delegation, or null.
 * A node without it "MUST ignore the P flag" (RFC 9762 sec 7.1)
 * @var NdpBindArgs::ra         the Router Advertisements of this interface, after their bind, or null. It needs @c
 * router.
 *                              @c Ra.start and @c Ra.stop are the switch AdvSendAdvertisements (RFC 4861 sec 6.2.1).
 * Stop it before the interface goes down, and wait for the state IDEMIP_RA_IDLE, so that the hosts have the final
 * messages
 * @var NdpBindArgs::dad_cfg    the variables of RFC 4862 sec 5.1, held and not copied, or null for the default
 * @var NdpBindArgs::network_id the Network_ID of RFC 7217 sec 5, held and not copied, or null
 * @var NdpBindArgs::network_id_len octets of it
 * @var NdpBindArgs::index      the interface
 * @var NdpFlags::temporary  each prefix also gets a temporary address (RFC 8981). It needs @c iid
 * @var NdpBindArgs::temporary_rules the prefixes that @c temporary does not apply to, held and not copied, or null.
 * They need @c iid
 * @var NdpBindArgs::temporary_rule_count the number of them
 * @var NdpFlags::optimistic an address of a prefix is in use during its test (RFC 4429)
 * @var NdpFlags::no_autoconf the prefixes of the routers make no address (RFC 4862 sec 5.5). The link-local address
 *                              stays, and so do the prefix list and the addresses of @c assign and of DHCPv6
 * @var NdpFlags::no_redirect a host takes no Redirect on this interface, and its next hops stay. RFC 4890 sec 4.4.4
 * has such a control, and RFC 4861 sec 8.3 has the host take a valid Redirect by default
 * @var NdpFlags::no_nat64_query the interface sends no DNS query for the NAT64 prefixes (RFC 7050 sec 6). The
 * servers of the resolver are those of the node, so an interface in a network of its own has this set
 * @var NdpFlags::router     the interface advertises. Its Neighbor Advertisements have the Router flag, and it takes
 *                              no configuration from another router (RFC 4861 sec 6.2.7)
 */
typedef struct
{
    embed_u8 *netif;
    embed_u8 *nd6;
    embed_u8 *dad;
    embed_u8 *slaac;
    embed_u8 *output;
    embed_u8 *iid;
    embed_u8 *mld6;
    embed_u8 *rdnss;
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *resolver;
#endif
#if IDEMIP_ENABLE_DNSSL
    embed_u8 *dnssl;
#endif
#if IDEMIP_ENABLE_NAT64
    embed_u8 *nat64;
#endif
#if IDEMIP_ENABLE_PD_PREFERRED
    embed_u8 *pd_preferred;
#endif
#if IDEMIP_ENABLE_ND6_ROUTER
    embed_u8 *ra;
#endif
    const IdemIpDadCfg *dad_cfg;
    const embed_u8 *network_id;
#if IDEMIP_ENABLE_ND6_TEMPORARY_RULES
    const NdpTemporaryRule *temporary_rules;
    embed_u8 temporary_rule_count;
#endif
    embed_u8 network_id_len;
    embed_u8 index;
    NdpFlags flag;
} NdpBindArgs;

/**
 * @brief What input takes: one message that dispatch found valid as far as RFC 4861 has one rule for each type.
 *
 * @var NdpInputArgs::src    the Source Address of its packet
 * @var NdpInputArgs::dst    the Destination Address
 * @var NdpInputArgs::msg    the message, from its Type octet
 * @var NdpInputArgs::len    octets of it
 * @var NdpInputArgs::now_ms the millisecond clock
 * @var NdpInputArgs::rand   a random word
 */
typedef struct
{
    const embed_u8 *src;
    const embed_u8 *dst;
    const embed_u8 *msg;
    embed_word len;
    embed_u32 now_ms;
    embed_u32 rand;
} NdpInputArgs;

/**
 * @brief What assign and remove take: one address that a person or DHCPv6 gave.
 *
 * @var NdpAddrArgs::addr       the address
 * @var NdpAddrArgs::preferred_s its Preferred Lifetime in seconds
 * @var NdpAddrArgs::valid_s    its Valid Lifetime in seconds
 * @var NdpAddrArgs::now_ms     the millisecond clock
 * @var NdpAddrArgs::anycast    the address is an anycast one. RFC 4862 sec 5.4 has no test for it
 */
typedef struct
{
    const embed_u8 *addr;
    embed_u32 preferred_s;
    embed_u32 valid_s;
    embed_u32 now_ms;
    embed_bool anycast;
} NdpAddrArgs;

#if IDEMIP_ENABLE_ND6_ROUTER
/**
 * @brief What subnet takes: a prefix of 64 bits that this router gives to the link.
 *
 * @var NdpSubnetArgs::prefix      the prefix, IDEMIP_IP6_ADDR_LEN octets, or null for a route alone
 * @var NdpSubnetArgs::route       a prefix that this router is a way to (RFC 4191 sec 2.3), or null
 * @var NdpSubnetArgs::valid_s     the Valid Lifetime, in seconds. 0 takes the two back
 * @var NdpSubnetArgs::preferred_s the Preferred Lifetime, at most @c valid_s
 * @var NdpSubnetArgs::now_ms      the millisecond clock
 * @var NdpSubnetArgs::rand        a random word
 * @var NdpSubnetArgs::route_len   the length of @c route
 * @var NdpSubnetArgs::off_link    the messages have the L flag of the prefix clear
 * @var NdpSubnetArgs::manual      they have its A flag clear
 */
typedef struct
{
    const embed_u8 *prefix;
    const embed_u8 *route;
    embed_u32 valid_s;
    embed_u32 preferred_s;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_u8 route_len;
    embed_bool off_link;
    embed_bool manual;
} NdpSubnetArgs;
#endif

/** @brief What a tick and a wait take. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
    embed_u32 rand;   ///< a random word
} NdpTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var NdpIo::status   what the call reports: OK, BUSY, or ERR
 * @var NdpIo::events   the IDEMIP_NDP_EV_ bits
 * @var NdpIo::until_ms what wait reports
 * @var NdpIo::found    the address of a find, in the borrow, or null
 * @var NdpIo::duplicate the last address of assign that another node has. An assign of the same address sets it to 0
 * @var NdpIo::links    how often an on-link prefix came or was deprecated, from 0 again after 255 (RFC 9915
 * sec 18.2.12)
 * @var NdpIo::runs     0 while the interface has no IPv6, and another number after each start of it
 * @var NdpIo::delegates how often the list of pd_preferred.h changed, in the same way (RFC 9762 sec 7.1)
 */
typedef struct
{
    NdpBindArgs bind_args;
    NdpInputArgs input_args;
    NdpAddrArgs addr_args;
    NdpTickArgs tick_args;
#if IDEMIP_ENABLE_ND6_ROUTER
    NdpSubnetArgs subnet_args;
#endif

    embed_u32 until_ms;
    const embed_u8 *found;
    embed_u8 duplicate[IDEMIP_IP6_ADDR_LEN];
    IdemIpStatus status;
    embed_u16 events;
    embed_u8 links;
    embed_u8 delegates;
    embed_u8 runs;
} NdpIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_NDP_OFF_IO 0u ///< the operand and result block
#define IDEMIP_NDP_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_NDP_OFF_IO + EMBED_SIZEOF(NdpIo), IDEMIP_ALIGN)
#define IDEMIP_NDP_OFF_ROWS IDEMIP_NDP_CTX_BYTES ///< IDEMIP_IP6_ADDRESSES rows
/** @brief The messages that found no room in the send path, IDEMIP_NDP_OWED of them. */
#define IDEMIP_NDP_OFF_OWED (IDEMIP_NDP_OFF_ROWS + (IDEMIP_IP6_ADDRESSES << IDEMIP_NDP_ROW_ENTRY_SHIFT))
/** @brief The Router Advertisement that waits. */
#define IDEMIP_NDP_OFF_ADVERT (IDEMIP_NDP_OFF_OWED + (IDEMIP_NDP_OWED * IDEMIP_NDP_OWED_BYTES))
#define IDEMIP_NDP_OFF_END (IDEMIP_NDP_OFF_ADVERT + (IDEMIP_ENABLE_ND6_ROUTER * IDEMIP_NDP_ADVERT_BYTES))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_NDP_IO(w) ((NdpIo *)(void *)((w) + IDEMIP_NDP_OFF_IO))

/**
 * @brief One interface of a host or of a router.
 *
 *   Ndp.clear(work);
 *   IDEMIP_NDP_IO(work)->bind_args = ...;
 *   Ndp.bind(work);
 *
 * Give the borrow to @ref DispatchIfArgs::ndp and to @ref TickIfArgs::ndp, and nothing more is left to do. The unit
 * reads the flags of the interface at each tick, so it finds out itself when the interface comes up and goes down.
 *
 * @c work is IDEMIP_NDP_BORROW bytes that the CALLER took. The borrow IS the interface.
 *
 * @var NdpNs::clear  zero the context and the rows, and mark the borrow usable
 * @var NdpNs::bind   take the borrows that this unit runs
 * @var NdpNs::input  one message of Neighbor Discovery. ERR for one that RFC 4861 has a node discard
 * @var NdpNs::assign test one address, and give it to the interface when it is unique. A call with an address that is
 *                    there gives it new lifetimes. BUSY where each row has an address, and where the interface is down
 * @var NdpNs::remove take one address of assign from the interface
 * @var NdpNs::subnet give the link a subnet of this router: the prefix goes in its messages and in the Prefix List, and
 *                    the interface gets an address there and the anycast address of the routers of the subnet. A call
 *                    for the same one gives it new lifetimes. BUSY where a table has no room for a part of it, and for
 *                    a lifetime over 0 where the interface has no IPv6
 * @var NdpNs::find   look for @ref NdpAddrArgs::addr, or for the link-local address with a null. OK where it is in use,
 * BUSY during its test, and ERR where the interface does not have it
 * @var NdpNs::solicit send one Router Solicitation, which the tick of nd6 found due (RFC 4861 sec 6.3.7)
 * @var NdpNs::tick   do one step of what is due. OK where one ran, and BUSY where none was due
 * @var NdpNs::wait   the milliseconds from @ref NdpTickArgs::now_ms to the next step, into @ref NdpIo::until_ms: 0 for
 *                    one that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const input)(embed_u8 *work);
    void (*const assign)(embed_u8 *work);
    void (*const remove)(embed_u8 *work);
#if IDEMIP_ENABLE_ND6_ROUTER
    void (*const subnet)(embed_u8 *work);
#endif
    void (*const find)(embed_u8 *work);
    void (*const solicit)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} NdpNs;

void idemip_ndp_clear(embed_u8 *work);
void idemip_ndp_bind(embed_u8 *work);
void idemip_ndp_input(embed_u8 *work);
void idemip_ndp_assign(embed_u8 *work);
void idemip_ndp_remove(embed_u8 *work);
#if IDEMIP_ENABLE_ND6_ROUTER
void idemip_ndp_subnet(embed_u8 *work);
#endif
void idemip_ndp_find(embed_u8 *work);
void idemip_ndp_solicit(embed_u8 *work);
void idemip_ndp_tick(embed_u8 *work);
void idemip_ndp_wait(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE NdpNs Ndp EMBED_UNUSED = {.clear = idemip_ndp_clear,
                                              .bind = idemip_ndp_bind,
                                              .input = idemip_ndp_input,
                                              .assign = idemip_ndp_assign,
                                              .remove = idemip_ndp_remove,
#if IDEMIP_ENABLE_ND6_ROUTER
                                              .subnet = idemip_ndp_subnet,
#endif
                                              .find = idemip_ndp_find,
                                              .solicit = idemip_ndp_solicit,
                                              .tick = idemip_ndp_tick,
                                              .wait = idemip_ndp_wait};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP

#endif // IDEMIP_NDP_H
