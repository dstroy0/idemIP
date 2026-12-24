// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file output.h
 * @brief The send path of IPv4: from a payload and a destination to the frames in the transmit ring.
 *
 * RFC 1122 sec 3.4 names the two calls of a transport on IP. SEND is @ref OutputNs::send4, and GET_SRCADDR and
 * GET_MAXSIZES are @ref OutputNs::path4. Each step of the path is in this unit, in this order:
 *
 *   1. the interface and the next hop, RFC 1122 sec 3.3.1.1 and sec 3.3.1.2, and RFC 3927 sec 2.6.2 for link-local
 *   2. the source address, RFC 1122 sec 3.3.4.3
 *   3. the header, with its Identification by RFC 6864
 *   4. the hardware address, RFC 826, or the group map of RFC 1112 sec 6.4
 *   5. the fragments, RFC 791 sec 3.2, each in a frame of its own
 *
 * A datagram is in a row of this borrow from its header to its last fragment. A row waits for a hardware address or for
 * room in the ring, so the caller has its payload back when send4 returns. RFC 1122 sec 2.3.2.2 has the latest datagram
 * for an address that has no answer yet saved, so a new one takes the row of the one before it. @ref OutputNs::tick
 * goes on with a row that waits.
 *
 * The routing table is this unit's to write while it is bound. Each default gateway of the interface table is a row of
 * it, and an interface that is down has none. @ref OutputNs::icmp4 takes the messages of a router about a path. A
 * datagram through a gateway with no good news has a probe before it, and one that answers none gives its place to
 * another gateway (RFC 1122 sec 3.3.1.4 and sec 3.3.1.5). @ref OutputNs::tick ends each path MTU that is too old (RFC
 * 1191 sec 6.3).
 *
 * A datagram to a group that this host is in goes to the link, and then a copy of it to the loopback interface (RFC
 * 1112 sec 6.2). The receive path gets the copy on the interface that sent it, where the membership is.
 *
 * A frame that is built belongs to its interface. A driver that refuses it gets the same buffer again, before any
 * other.
 */

#ifndef IDEMIP_OUTPUT_H
#define IDEMIP_OUTPUT_H

#include "src/ip/ip4_source_route.h"
#include "src/ip/ipv4.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT

EMBED_BEGIN_DECLS

/** @brief No interface: a send that names none lets the routing rules choose one. */
#define IDEMIP_OUTPUT_NETIF_ANY 0xFFu

/** @brief Why a call was refused. */
EMBED_ENUM_BYTE(IdemIpOutputError,
                IDEMIP_OUTPUT_ERR_NONE = 0,    ///< nothing refused
                IDEMIP_OUTPUT_ERR_ARGS,        ///< an operand that no datagram can have, or a unit that is not bound
                IDEMIP_OUTPUT_ERR_DESTINATION, ///< an address that is no destination (RFC 1122 sec 3.2.1.3)
                IDEMIP_OUTPUT_ERR_NO_ROUTE,    ///< no interface and no gateway reaches it: ipSystemStatsOutNoRoutes
                IDEMIP_OUTPUT_ERR_SOURCE,      ///< the source is not of this host, or the interface has none
                IDEMIP_OUTPUT_ERR_TOO_BIG,     ///< longer than a row, or than the MTU with DF: OutFragFails
);

/** @brief The units that the send path calls. Each one is a borrow that its own clear marked. */
typedef struct
{
    uint8_t *stats; ///< may be null, and nothing is counted
    uint8_t *netif;
    uint8_t *loopif; ///< may be null, and a datagram to this host then has no route
    uint8_t *vlan;   ///< may be null where no interface is tagged
    uint8_t *arp;
    uint8_t *ip4_addr;
    uint8_t *ip4_route; ///< may be null, and the gateway of each interface is then the only one
    uint8_t *igmp;      ///< may be null, and the all-hosts group is then the only one that this host is in
    uint8_t *pmtu4;     ///< may be null, and the path MTU of RFC 1191 then stays the one of the link
#if IDEMIP_ENABLE_IP4_IDENT
    uint8_t *ip4_ident;
#endif
} OutputBindArgs;

/** @brief One interface: its rings, and its IEEE 802.1Q membership. */
typedef struct
{
    uint8_t *dma; ///< the IDEMIP_DMA_BORROW bytes of its rings, or null for an interface with none
    uint16_t vid; ///< the VLAN ID of each frame, unread where @c tagged is false
    embed_bool tagged;
    uint8_t index;
} OutputIfArgs;

/**
 * @brief What path4 takes.
 *
 * @var OutputPath4Args::dst   the destination, host order
 * @var OutputPath4Args::src   the source, or 0 to have one chosen
 * @var OutputPath4Args::tos   the Type of Service, which RFC 1122 sec 3.3.1.3 has in the choice of a route
 * @var OutputPath4Args::netif the interface to send on, or IDEMIP_OUTPUT_NETIF_ANY
 */
typedef struct
{
    uint32_t dst;
    uint32_t src;
    uint8_t tos;
    uint8_t netif;
} OutputPath4Args;

/**
 * @brief What send4 takes. A zero is the usual value of each member after @c payload_len.
 *
 * @var OutputSend4Args::payload     the octets behind the header, copied before the call returns
 * @var OutputSend4Args::options     the options of the header, a multiple of four octets, or null
 * @var OutputSend4Args::route       the source route, or null. It goes with no other option
 * @var OutputSend4Args::request     the header of the ICMP request that the datagram answers, or null. RFC 1122 sec
 *                                   3.2.2.6 has its Record Route and Internet Timestamp in the reply, with this host
 *                                   in them
 * @var OutputSend4Args::dst         the destination, host order
 * @var OutputSend4Args::src         the source, or 0 to have one chosen
 * @var OutputSend4Args::payload_len octets of @c payload
 * @var OutputSend4Args::options_len octets of @c options, 40 at most
 * @var OutputSend4Args::proto       the RFC 791 sec 3.1 Protocol
 * @var OutputSend4Args::tos         the Type of Service
 * @var OutputSend4Args::ttl         the Time to Live, or 0 for the default. RFC 1112 sec 6.1 has the default of a group
 *                                   at 1, and IDEMIP_IP_DEFAULT_TTL is the other one
 * @var OutputSend4Args::netif       the interface to send on, or IDEMIP_OUTPUT_NETIF_ANY
 * @var OutputSend4Args::df          Don't Fragment
 * @var OutputSend4Args::no_copy     a datagram to a group that this host is a member of has no copy for this host. RFC
 *                                   1112 sec 6.1 has the copy as the default
 */
typedef struct
{
    const uint8_t *payload;
    const uint8_t *options;
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const Ip4SourceRoute *route;
#endif
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    const uint8_t *request;
#endif
    uint32_t dst;
    uint32_t src;
    uint16_t payload_len;
    uint8_t options_len;
    uint8_t proto;
    uint8_t tos;
    uint8_t ttl;
    uint8_t netif;
    embed_bool df;
    embed_bool no_copy;
} OutputSend4Args;

/**
 * @brief What arp takes: one RFC 826 packet from this host.
 *
 * @var OutputArpArgs::tha   the hardware address that asked, for a REPLY, or null for a REQUEST to the whole link
 * @var OutputArpArgs::tpa   the protocol address that asked, or the one that a REQUEST is about
 * @var OutputArpArgs::netif the interface to send on. Its own address is the sender
 */
typedef struct
{
    const uint8_t *tha;
    uint32_t tpa;
    uint8_t netif;
} OutputArpArgs;

/**
 * @brief What icmp4 takes: an ICMP message about a path of this host.
 *
 * @c IcmpIn.recv has read the message, so its checksum holds, and the gateway of a Redirect is on the network of @c
 * netif (RFC 1122 sec 3.2.2.2).
 *
 * @var OutputIcmp4Args::msg   the message, from its Type octet
 * @var OutputIcmp4Args::len   octets of it
 * @var OutputIcmp4Args::src   the Source Address of its datagram, host order
 * @var OutputIcmp4Args::netif the interface that it came on
 */
typedef struct
{
    const uint8_t *msg;
    size_t len;
    uint32_t src;
    uint8_t netif;
} OutputIcmp4Args;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var OutputIo::now_ms   the millisecond clock the caller read before the call
 * @var OutputIo::status   what the call reports: OK, BUSY, or ERR
 * @var OutputIo::error    why an ERR
 * @var OutputIo::src      the source address of the path, host order
 * @var OutputIo::next_hop the address that ARP resolves: the destination itself, or a gateway
 * @var OutputIo::mtu      the longest datagram that the path takes in one frame: the MTU of the interface, or the path
 *                         MTU of RFC 1191 where the route has a lower one
 * @var OutputIo::netif    the interface, or IDEMIP_OUTPUT_NETIF_ANY for a datagram to this host
 * @var OutputIo::frames   frames that the call gave to a ring
 */
typedef struct
{
    OutputBindArgs bind_args;
    OutputIfArgs if_args;
    OutputPath4Args path4_args;
    OutputSend4Args send4_args;
    OutputArpArgs arp_args;
    OutputIcmp4Args icmp4_args;

    uint32_t now_ms;

    uint32_t src;
    uint32_t next_hop;
    uint16_t mtu;
    uint16_t frames;
    IdemIpStatus status;
    IdemIpOutputError error;
    uint8_t netif;
} OutputIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_OUTPUT_OFF_IO 0u ///< the operand and result block
#define IDEMIP_OUTPUT_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_OUTPUT_OFF_IO + sizeof(OutputIo), IDEMIP_ALIGN)
#define IDEMIP_OUTPUT_OFF_IF IDEMIP_OUTPUT_CTX_BYTES ///< IDEMIP_NETIF_COUNT interface rows
/** @brief IDEMIP_OUTPUT_DATAGRAMS rows, one datagram each. */
#define IDEMIP_OUTPUT_OFF_ROW (IDEMIP_OUTPUT_OFF_IF + (IDEMIP_NETIF_COUNT << IDEMIP_OUTPUT_IF_ENTRY_SHIFT))
/** @brief One Ip4Frag borrow for each row, so two datagrams can be in two rings in part at one time. */
#define IDEMIP_OUTPUT_OFF_FRAG (IDEMIP_OUTPUT_OFF_ROW + (IDEMIP_OUTPUT_DATAGRAMS << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT))
/** @brief The octets of each datagram, IDEMIP_OUTPUT_ROOM of them for each row. */
#define IDEMIP_OUTPUT_OFF_DATA (IDEMIP_OUTPUT_OFF_FRAG + (IDEMIP_OUTPUT_DATAGRAMS * IDEMIP_IP4_FRAG_BORROW))
#define IDEMIP_OUTPUT_OFF_END (IDEMIP_OUTPUT_OFF_DATA + (IDEMIP_OUTPUT_DATAGRAMS * IDEMIP_OUTPUT_ROOM))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_OUTPUT_IO(w) ((OutputIo *)(void *)((w) + IDEMIP_OUTPUT_OFF_IO))

/**
 * @brief The send path.
 *
 *   Output.clear(work);
 *   IDEMIP_OUTPUT_IO(work)->bind_args = ...;
 *   Output.bind(work);
 *   IDEMIP_OUTPUT_IO(work)->if_args = ...;
 *   Output.if_bind(work);
 *   IDEMIP_OUTPUT_IO(work)->now_ms = now;
 *   IDEMIP_OUTPUT_IO(work)->send4_args = ...;
 *   Output.send4(work);
 *
 * @c work is IDEMIP_OUTPUT_BORROW bytes that the CALLER took, at an address it knows. It is not held past the call. The
 * borrow IS the instance, so two send paths are two borrows and share not one byte.
 *
 * Nothing here blocks. BUSY is "come back and it can work": each row has a datagram that is in the ring in part, the
 * ring has no room for an ARP packet, or RFC 6864 sec 5.2 holds back the Identification.
 *
 * @var OutputNs::clear   zero the context and the tables, and mark the borrow usable
 * @var OutputNs::bind    take the borrows that the send path calls
 * @var OutputNs::if_bind take the rings and the VLAN of one interface
 * @var OutputNs::path4   the source address, the next hop, the interface and the MTU of a destination
 * @var OutputNs::send4   build one datagram and send it. OK where this unit has it, which can be before a frame goes
 * out. ERR where @ref OutputIo::error has the reason, and no octet of it goes out
 * @var OutputNs::arp     send one ARP packet
 * @var OutputNs::icmp4   take an ICMP message about a path into the routing table: a Redirect (RFC 1122 sec 3.2.2.2), a
 *                        Datagram Too Big (RFC 1191 sec 3), or an Echo Reply, which says that a gateway works (RFC
 *                        1122 sec 3.3.1.4). BUSY where no row has the path or there is no place for one. ERR for each
 *                        other message, and for one that quotes no datagram of this host
 * @var OutputNs::tick    go on with one datagram that waits. OK where a frame went out or a row ended, and the caller
 *                        calls again. BUSY where no row can go on now
 */
typedef struct
{
    void (*const clear)(uint8_t *work);
    void (*const bind)(uint8_t *work);
    void (*const if_bind)(uint8_t *work);
    void (*const path4)(uint8_t *work);
    void (*const send4)(uint8_t *work);
    void (*const arp)(uint8_t *work);
    void (*const icmp4)(uint8_t *work);
    void (*const tick)(uint8_t *work);
} OutputNs;

void idemip_output_clear(uint8_t *work);
void idemip_output_bind(uint8_t *work);
void idemip_output_if_bind(uint8_t *work);
void idemip_output_path4(uint8_t *work);
void idemip_output_send4(uint8_t *work);
void idemip_output_arp(uint8_t *work);
void idemip_output_icmp4(uint8_t *work);
void idemip_output_tick(uint8_t *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE OutputNs Output EMBED_UNUSED = {.clear = idemip_output_clear,
                                                    .bind = idemip_output_bind,
                                                    .if_bind = idemip_output_if_bind,
                                                    .path4 = idemip_output_path4,
                                                    .send4 = idemip_output_send4,
                                                    .arp = idemip_output_arp,
                                                    .icmp4 = idemip_output_icmp4,
                                                    .tick = idemip_output_tick};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT

#endif // IDEMIP_OUTPUT_H
