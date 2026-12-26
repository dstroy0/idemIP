// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ra.h
 * @brief The Router Advertisements that a router sends on one interface, RFC 4861 sec 6.2.
 *
 * A tick says when a message is due, and a build writes it. The items are the prefixes, the routes, the DNS
 * servers and the NAT64 prefixes that the messages carry. Each item has its own lifetime.
 *
 * RFC 4861 sec 6.2.1: "AdvSendAdvertisements MUST be FALSE by default so that a node will not accidentally
 * start acting as a router". So nothing goes out before @ref RaNs::start.
 *
 * RFC 9096 sec 3.5 has a router tell its hosts of a stale prefix. An item with a lifetime of 0 goes out with that
 * lifetime until no host can hold it, and then it leaves the list.
 *
 * @ref NdpBindArgs::ra gives the borrow to ndp.h, which then runs it: it sends each message, gives it the messages of
 * the other nodes, and joins the all-routers group FF02::2. The caller has the configuration, the items, and the start
 * and the stop.
 */

#ifndef IDEMIP_RA_H
#define IDEMIP_RA_H

#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_ND6_ROUTER

EMBED_BEGIN_DECLS

/** @brief RFC 8106 sec 5.2: "8-bit identifier of the DNSSL option type as assigned by IANA: 31". */
#define IDEMIP_DNSSL_OPT_TYPE 31u
#define IDEMIP_DNSSL_OPT_OFF_LIFETIME 4u ///< 32-bit Lifetime, seconds

/** @brief No item. Each index below is a slot of the list, so this names none of them. */
#define IDEMIP_RA_NONE 0xFFu

/** @name The router constants of RFC 4861 sec 10
 *  @{ */
#define IDEMIP_RA_INITIAL_INTERVAL_MS 16000u ///< MAX_INITIAL_RTR_ADVERT_INTERVAL, 16 seconds
#define IDEMIP_RA_INITIAL_COUNT 3u           ///< MAX_INITIAL_RTR_ADVERTISEMENTS
#define IDEMIP_RA_FINAL_COUNT 3u             ///< MAX_FINAL_RTR_ADVERTISEMENTS
#define IDEMIP_RA_MIN_DELAY_MS 3000u         ///< MIN_DELAY_BETWEEN_RAS, 3 seconds
#define IDEMIP_RA_MAX_DELAY_MS 500u          ///< MAX_RA_DELAY_TIME, .5 seconds
/** @} */

#define IDEMIP_RA_MAX_INTERVAL_DEFAULT_S 600u ///< RFC 4861 sec 6.2.1, MaxRtrAdvInterval
#define IDEMIP_RA_MAX_INTERVAL_LEAST_S 4u     ///< the least value of it
#define IDEMIP_RA_MIN_INTERVAL_LEAST_S 3u     ///< the least MinRtrAdvInterval
#define IDEMIP_RA_REACHABLE_MAX_MS 3600000u   ///< the largest AdvReachableTime, 1 hour
#define IDEMIP_RA_VALID_DEFAULT_S 2592000u    ///< the default AdvValidLifetime, 30 days
#define IDEMIP_RA_PREFERRED_DEFAULT_S 604800u ///< the default AdvPreferredLifetime, 7 days
#define IDEMIP_RA_INFINITY 0xFFFFFFFFu        ///< "all 1's (0xffffffff) represents infinity"

#define IDEMIP_RA_PREFERRED_LIMIT_S 2700u ///< RFC 9096 sec 3.4, ND_PREFERRED_LIMIT
#define IDEMIP_RA_VALID_LIMIT_S 5400u     ///< RFC 9096 sec 3.4, ND_VALID_LIMIT

/** @brief What an item is, which is the option that carries it. */
typedef enum
{
    IDEMIP_RA_PREFIX = 0, ///< RFC 4861 sec 4.6.2, Prefix Information
    IDEMIP_RA_ROUTE,      ///< RFC 4191 sec 2.3, Route Information
    IDEMIP_RA_DNS,        ///< RFC 8106 sec 5.1, one Recursive DNS Server
    IDEMIP_RA_NAT64,      ///< RFC 8781 sec 4, PREF64
    IDEMIP_RA_KINDS
} IdemIpRaKind;

/** @brief Where the interface is, RFC 4861 sec 6.2.2 and sec 6.2.5. */
typedef enum
{
    IDEMIP_RA_IDLE = 0,    ///< it sends nothing
    IDEMIP_RA_ADVERTISING, ///< it is an advertising interface
    IDEMIP_RA_CEASING      ///< it sends its final messages, whose Router Lifetime is 0
} IdemIpRaState;

/** @name What a check found, RFC 4861 sec 6.2.7 and RFC 8781 sec 5.2
 *  @{ */
#define IDEMIP_RA_CONFLICT_HOP 0x01u       ///< the Cur Hop Limit
#define IDEMIP_RA_CONFLICT_FLAGS 0x02u     ///< the M or the O flag
#define IDEMIP_RA_CONFLICT_REACHABLE 0x04u ///< the Reachable Time
#define IDEMIP_RA_CONFLICT_RETRANS 0x08u   ///< the Retrans Timer
#define IDEMIP_RA_CONFLICT_MTU 0x10u       ///< the MTU option
#define IDEMIP_RA_CONFLICT_PREFIX 0x20u    ///< a lifetime of a prefix that both routers have
#define IDEMIP_RA_CONFLICT_NAT64 0x40u     ///< the set of the NAT64 prefixes
/** @} */

/**
 * @brief The configuration of one interface. The caller owns it, and it must outlive the borrow's use.
 *
 * The caller can change a member and then call @ref RaNs::announce.
 *
 * @var IdemIpRaCfg::mac             the link-layer address of the interface, or NULL to leave the option out
 * @var IdemIpRaCfg::options         more options, whole and ready to send, or NULL
 * @var IdemIpRaCfg::options_len     the octets of them, at most IDEMIP_RA_OPTIONS_BYTES
 * @var IdemIpRaCfg::search          the domain names of the DNS Search List (RFC 8106 sec 5.2), or NULL. Each name is
 * in the form of RFC 1035 sec 3.1, and one follows the other. A DHCPv6 server gives its list in the same form. Bind
 * refuses a list in a build with IDEMIP_ENABLE_RA_SEARCH_LIST at 0
 * @var IdemIpRaCfg::search_len      the octets of them. The option of the list has 8 octets more, and goes up to a
 *                                   multiple of 8. With @c options_len it is at most IDEMIP_RA_OPTIONS_BYTES
 * @var IdemIpRaCfg::search_s        the lifetime of the list, or 0 for three times MaxRtrAdvInterval
 * @var IdemIpRaCfg::search_ended    the hosts stop their use of the names: the list goes out with a lifetime of 0
 * @var IdemIpRaCfg::reachable_ms    AdvReachableTime, or 0 for unspecified
 * @var IdemIpRaCfg::retrans_ms      AdvRetransTimer, or 0 for unspecified
 * @var IdemIpRaCfg::mtu             AdvLinkMTU, or 0 for no MTU option
 * @var IdemIpRaCfg::preferred_max_s the largest preferred lifetime that a message gives, or 0 for no limit. RFC 9096
 *                                   has a customer edge router use @ref IDEMIP_RA_PREFERRED_LIMIT_S
 * @var IdemIpRaCfg::valid_max_s     the largest lifetime of any item, or 0 for no limit. RFC 9096 has that router
 *                                   use @ref IDEMIP_RA_VALID_LIMIT_S
 * @var IdemIpRaCfg::lifetime_s      AdvDefaultLifetime: 0 for a router that is no default router, or
 *                                   MaxRtrAdvInterval to 65535 (RFC 8319 sec 4)
 * @var IdemIpRaCfg::max_interval_s  MaxRtrAdvInterval, 4 to 65535, or 0 for its default
 * @var IdemIpRaCfg::min_interval_s  MinRtrAdvInterval, 3 to .75 * MaxRtrAdvInterval, or 0 for its default
 * @var IdemIpRaCfg::cur_hop         AdvCurHopLimit, or 0 for unspecified
 * @var IdemIpRaCfg::preference      the RFC 4191 sec 2.1 preference, IDEMIP_ICMP6_PRF_MEDIUM and the others
 * @var IdemIpRaCfg::managed         AdvManagedFlag, the M flag
 * @var IdemIpRaCfg::other           AdvOtherConfigFlag, the O flag
 * @var IdemIpRaCfg::answer_unicast  a host that gives its address and its link-layer address in a solicitation has a
 *                                   unicast answer (RFC 7772 sec 5.1). RFC 4861 sec 6.2.6 has the answer to the
 *                                   all-nodes group as "the usual case", so this is clear by default. Set it for a
 *                                   network with many hosts on batteries: a multicast wakes each of them
 */
typedef struct
{
    const uint8_t *mac;
    const uint8_t *options;
    size_t options_len;
    const uint8_t *search;
    size_t search_len;
    uint32_t search_s;
    uint32_t reachable_ms;
    uint32_t retrans_ms;
    uint32_t mtu;
    uint32_t preferred_max_s;
    uint32_t valid_max_s;
    uint16_t lifetime_s;
    uint16_t max_interval_s;
    uint16_t min_interval_s;
    uint8_t cur_hop;
    uint8_t preference;
    embed_bool managed;
    embed_bool other;
    embed_bool answer_unicast;
    embed_bool search_ended;
} IdemIpRaCfg;

/** @brief What a bind takes. */
typedef struct
{
    const IdemIpRaCfg *cfg;
} RaBindArgs;

/** @brief What a start, a stop, an announce and a tick take: the clock, and a random word for the next interval. */
typedef struct
{
    uint32_t now_ms;
    uint32_t rand;
} RaTimeArgs;

/**
 * @brief What an item_set takes, with the clock of @ref RaIo::time_args.
 *
 * @var RaItemArgs::prefix      the prefix, or the address of the DNS server, IDEMIP_IP6_ADDR_LEN octets
 * @var RaItemArgs::valid_s     its lifetime, seconds. 0 makes the item stale
 * @var RaItemArgs::preferred_s the preferred lifetime of a prefix, at most @ref RaItemArgs::valid_s
 * @var RaItemArgs::hold_s      for a stale item that the list does not have, as after a restart: how long a host can
 *                              still hold it. 0 takes the largest lifetime that the configuration gives
 * @var RaItemArgs::kind        an IdemIpRaKind
 * @var RaItemArgs::len         the length of the prefix. A DNS server ignores it
 * @var RaItemArgs::preference  the RFC 4191 sec 2.1 preference of a route
 * @var RaItemArgs::on_link     AdvOnLinkFlag of a prefix
 * @var RaItemArgs::autonomous  AdvAutonomousFlag of a prefix
 * @var RaItemArgs::pd_preferred the P flag of a prefix, "DHCPv6-PD Preferred" (RFC 9762 sec 6). A router sets it only
 *                              where its administrator did, and it changes no other flag. With
 *                              IDEMIP_ENABLE_PD_PREFERRED at 0 the flag stays zero
 * @var RaItemArgs::counts      the two lifetimes run down in real time, as those of a delegated prefix do. Clear, each
 *                              message gives the same ones
 */
typedef struct
{
    const uint8_t *prefix;
    uint32_t valid_s;
    uint32_t preferred_s;
    uint32_t hold_s;
    uint8_t kind;
    uint8_t len;
    uint8_t preference;
    embed_bool on_link;
    embed_bool autonomous;
    embed_bool pd_preferred;
    embed_bool counts;
} RaItemArgs;

/**
 * @brief What a solicit and a check take: one message of another node, whose ICMPv6 Checksum is good.
 *
 * @var RaMsgArgs::msg       the message, from its Type octet
 * @var RaMsgArgs::len       the octets of it
 * @var RaMsgArgs::src       the source address of its IPv6 header
 * @var RaMsgArgs::hop_limit the Hop Limit of that header
 */
typedef struct
{
    const uint8_t *msg;
    size_t len;
    const uint8_t *src;
    uint8_t hop_limit;
} RaMsgArgs;

/**
 * @brief What a build takes.
 *
 * @var RaBuildArgs::out where the message goes
 * @var RaBuildArgs::src the link-local address of the interface, which the message comes from
 * @var RaBuildArgs::cap the octets there. The link MTU less the IPv6 header is the most that one message can have
 */
typedef struct
{
    uint8_t *out;
    const uint8_t *src;
    size_t cap;
} RaBuildArgs;

/**
 * @brief What an edge takes: the rules of RFC 7084 for the Router Lifetime of a router between a site and a provider.
 *
 * @var RaEdgeArgs::edge the interface has those rules. Its Router Lifetime is 0 while each live prefix of its list is
 *                       one of RFC 4193, or while it has none (sec 4.3 L-4 and ULA-5)
 * @var RaEdgeArgs::open the router has a default router of its own. Clear, the Router Lifetime is 0 (sec 4.1 G-4)
 */
typedef struct
{
    embed_bool edge;
    embed_bool open;
} RaEdgeArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var RaIo::bind_args  the configuration
 * @var RaIo::time_args  the clock and the random word
 * @var RaIo::item_args  one item
 * @var RaIo::msg_args   one message that arrived
 * @var RaIo::build_args the buffer
 * @var RaIo::edge_args  the rules of an edge router
 * @var RaIo::next_at    when the next message is due, on the 64-bit millisecond clock
 * @var RaIo::len        the octets that a build wrote
 * @var RaIo::until_ms   what a wait reports
 * @var RaIo::dst        the destination of the message: the all-nodes group FF02::1, or the host of a unicast answer.
 *                       Its Hop Limit is 255
 * @var RaIo::status     what the call reports: OK, BUSY, or ERR
 * @var RaIo::state      where the interface is
 * @var RaIo::entry      the slot of an item_set, or IDEMIP_RA_NONE
 * @var RaIo::items      the items that the list holds, the stale ones included
 * @var RaIo::conflict   what a check found, of the IDEMIP_RA_CONFLICT bits
 * @var RaIo::owed       a message waits for a build. After a build it says that one more carries the other items
 */
typedef struct
{
    RaBindArgs bind_args;
    RaTimeArgs time_args;
    RaItemArgs item_args;
    RaMsgArgs msg_args;
    RaBuildArgs build_args;
    RaEdgeArgs edge_args;

    embed_stored_u64 next_at;
    size_t len;
    uint32_t until_ms;
    uint8_t dst[IDEMIP_IP6_ADDR_LEN];
    IdemIpStatus status;
    IdemIpRaState state;
    uint8_t entry;
    uint8_t items;
    uint8_t conflict;
    embed_bool owed;
} RaIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_RA_OFF_IO 0u ///< the operand and result block
#define IDEMIP_RA_OFF_CTX (IDEMIP_RA_OFF_IO + IDEMIP_ROUND_UP(sizeof(RaIo), IDEMIP_ALIGN))
#define IDEMIP_RA_OFF_ITEMS (IDEMIP_RA_OFF_IO + IDEMIP_RA_CTX_BYTES)
#define IDEMIP_RA_OFF_ANSWERS (IDEMIP_RA_OFF_ITEMS + (IDEMIP_RA_ITEMS << IDEMIP_RA_ITEM_SHIFT))
#define IDEMIP_RA_OFF_END                                                                                              \
    (IDEMIP_RA_OFF_ANSWERS + (IDEMIP_ENABLE_RA_UNICAST * (IDEMIP_RA_ANSWERS << IDEMIP_RA_ANSWER_SHIFT)))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_RA_IO(w) ((RaIo *)(void *)((w) + IDEMIP_RA_OFF_IO))

/**
 * @brief The Router Advertisements of one interface.
 *
 *   IDEMIP_RA_IO(work)->bind_args.cfg = &cfg;
 *   Ra.bind(work);
 *   Ra.item_set(work);   once for each item
 *   Ra.start(work);
 *   Ra.tick(work);       OK when a message is due
 *   do { Ra.build(work); ... send ... } while (IDEMIP_RA_IO(work)->owed);
 *
 * @c work is IDEMIP_RA_BORROW bytes that the CALLER took, one borrow for each interface.
 *
 * @var RaNs::bind     take a configuration, with the state at IDLE and the list empty. ERR for a value that RFC 4861
 *                     sec 6.2.1 does not allow
 * @var RaNs::item_set put an item in the list, or change the one of the same kind, prefix and length. BUSY when the
 * list is full, which can change when a stale item leaves it
 * @var RaNs::start    become an advertising interface. ERR from each state but IDLE
 * @var RaNs::announce send the new values of the configuration soon. ERR when the interface does not advertise, or
 *                     for a value that a bind refuses
 * @var RaNs::stop     stop, with final messages whose Router Lifetime is 0. They have each route with a Route Lifetime
 *                     of 0 (RFC 4191 sec 4). A tick then goes on to IDLE, and the list stays for the next start
 * @var RaNs::solicit  answer a Router Solicitation. ERR for one that RFC 4861 sec 6.1.1 discards. The caller gives the
 *                     link-layer address of the host to @c Nd6.neighbor_set, with @c is_router false (sec 6.2.6), and
 *                     a unicast answer goes out through that entry
 * @var RaNs::check    compare the Router Advertisement of another router, RFC 4861 sec 6.2.7. ERR for one that
 *                     sec 6.1.2 discards
 * @var RaNs::edge     take the rules of an edge router, or take them away. A change of the Router Lifetime goes out
 * soon. A bind has the interface without them
 * @var RaNs::tick     OK when a message is due, and BUSY when none is. It takes out each item that no host holds
 * @var RaNs::build    write the message that is due, with its checksum. ERR when none is, for a source that is not
 *                     link-local, or for a buffer that has no room for one item. A configuration that a bind refuses is
 *                     ERR too, and the message does not wait
 * @var RaNs::wait     the milliseconds from @ref RaTimeArgs::now_ms to the next message, into @ref RaIo::until_ms: 0
 *                     for one that is due, and IDEMIP_TIMEOUT_FOREVER for an interface that sends none
 */
typedef struct
{
    void (*const bind)(uint8_t *work);
    void (*const item_set)(uint8_t *work);
    void (*const start)(uint8_t *work);
    void (*const announce)(uint8_t *work);
    void (*const stop)(uint8_t *work);
    void (*const solicit)(uint8_t *work);
    void (*const check)(uint8_t *work);
    void (*const edge)(uint8_t *work);
    void (*const tick)(uint8_t *work);
    void (*const build)(uint8_t *work);
    void (*const wait)(uint8_t *work);
} RaNs;

void idemip_ra_bind(uint8_t *work);
void idemip_ra_item_set(uint8_t *work);
void idemip_ra_start(uint8_t *work);
void idemip_ra_announce(uint8_t *work);
void idemip_ra_stop(uint8_t *work);
void idemip_ra_solicit(uint8_t *work);
void idemip_ra_check(uint8_t *work);
void idemip_ra_edge(uint8_t *work);
void idemip_ra_tick(uint8_t *work);
void idemip_ra_build(uint8_t *work);
void idemip_ra_wait(uint8_t *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE RaNs Ra EMBED_UNUSED = {.bind = idemip_ra_bind,
                                            .item_set = idemip_ra_item_set,
                                            .start = idemip_ra_start,
                                            .announce = idemip_ra_announce,
                                            .stop = idemip_ra_stop,
                                            .solicit = idemip_ra_solicit,
                                            .check = idemip_ra_check,
                                            .edge = idemip_ra_edge,
                                            .tick = idemip_ra_tick,
                                            .build = idemip_ra_build,
                                            .wait = idemip_ra_wait};

EMBED_STATIC_ASSERT(IDEMIP_RA_ANSWERS >= 1u && IDEMIP_RA_ANSWERS <= 254u, "IDEMIP_RA_ANSWERS must be 1 to 254");
EMBED_STATIC_ASSERT(IDEMIP_RA_ITEMS >= 1u && IDEMIP_RA_ITEMS < IDEMIP_RA_NONE,
                    "IDEMIP_RA_ITEMS must be 1 to 254: a slot is one octet, and 255 names none");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_ND6_ROUTER

#endif // IDEMIP_RA_H
