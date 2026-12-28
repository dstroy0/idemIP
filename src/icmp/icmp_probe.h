// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmp_probe.h
 * @brief The proxy node of RFC 8335: ICMP Extended Echo, which tells the state of an interface.
 *
 * A probing node asks this node about an interface by its name, its index or an address. With the L-bit, the interface
 * is one of this node. Without it, the interface is a neighbor, and the ARP table or the Neighbor Cache has its state.
 *
 * RFC 8335 sec 8 has the answers off by default, because they tell a stranger about the node. After clear, this unit
 * answers nothing. The caller sets it on, and permits each prefix for each kind of query.
 *
 * An interface has the ifIndex of its place in the interface table plus 1, because RFC 2863 sec 6 starts ifIndex at 1.
 *
 * The reply has the IP header of RFC 8335 sec 4: the addresses of the request the other way round, a TTL or Hop Limit
 * of 255, the codepoint CS0, and DF in IPv4. The caller writes that header.
 */

#ifndef IDEMIP_ICMP_PROBE_H
#define IDEMIP_ICMP_PROBE_H

#include "src/common.h"

#if IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

EMBED_BEGIN_DECLS

// --- the messages, RFC 8335 sec 2 and sec 3 --------------------------------------------------------

#define IDEMIP_ICMP_EXT_ECHO 42u         ///< ICMPv4 Extended Echo Request
#define IDEMIP_ICMP_EXT_ECHO_REPLY 43u   ///< ICMPv4 Extended Echo Reply
#define IDEMIP_ICMP6_EXT_ECHO 160u       ///< ICMPv6 Extended Echo Request
#define IDEMIP_ICMP6_EXT_ECHO_REPLY 161u ///< ICMPv6 Extended Echo Reply

#define IDEMIP_ICMP_PROBE_OFF_ID 4u    ///< 16-bit Identifier
#define IDEMIP_ICMP_PROBE_OFF_SEQ 6u   ///< 8-bit Sequence Number
#define IDEMIP_ICMP_PROBE_OFF_FLAGS 7u ///< the L-bit of a request, and the State and the three bits of a reply
#define IDEMIP_ICMP_PROBE_HDR_LEN 8u   ///< a reply, and a request up to its ICMP Extension Structure

#define IDEMIP_ICMP_PROBE_L 0x01u        ///< request: the probed interface is on the proxy node
#define IDEMIP_ICMP_PROBE_STATE_SHIFT 5u ///< reply: the State is the top three bits
#define IDEMIP_ICMP_PROBE_ACTIVE 0x04u   ///< reply: the A-bit
#define IDEMIP_ICMP_PROBE_RUNS_IP4 0x02u ///< reply: the 4-bit
#define IDEMIP_ICMP_PROBE_RUNS_IP6 0x01u ///< reply: the 6-bit

/** @brief RFC 8335 sec 3, the Code of a reply. */
#define IDEMIP_ICMP_PROBE_OK 0u           ///< No Error
#define IDEMIP_ICMP_PROBE_MALFORMED 1u    ///< Malformed Query
#define IDEMIP_ICMP_PROBE_NO_INTERFACE 2u ///< No Such Interface
#define IDEMIP_ICMP_PROBE_NO_ENTRY 3u     ///< No Such Table Entry
#define IDEMIP_ICMP_PROBE_MULTIPLE 4u     ///< Multiple Interfaces Satisfy Query

/** @brief RFC 8335 sec 3, the State of a neighbor. */
EMBED_ENUM_BYTE(IdemIpProbeState,
                IDEMIP_PROBE_STATE_NONE = 0, ///< "Reserved", and the value of a reply that has no state
                IDEMIP_PROBE_STATE_INCOMPLETE, IDEMIP_PROBE_STATE_REACHABLE, IDEMIP_PROBE_STATE_STALE,
                IDEMIP_PROBE_STATE_DELAY, IDEMIP_PROBE_STATE_PROBE, IDEMIP_PROBE_STATE_FAILED);

/** @brief RFC 8335 sec 2.1, the C-Type of the Interface Identification Object. */
EMBED_ENUM_BYTE(IdemIpProbeKind, IDEMIP_PROBE_BY_NAME = 1, IDEMIP_PROBE_BY_INDEX, IDEMIP_PROBE_BY_ADDRESS);

#define IDEMIP_ICMP_PROBE_CLASS 3u ///< its Class-Num

/** @brief The Address Family Numbers that this unit has an address of (RFC 8335 sec 2.1, RFC 7042 sec 5). */
#define IDEMIP_ICMP_PROBE_AFI_IP4 1u
#define IDEMIP_ICMP_PROBE_AFI_IP6 2u
#define IDEMIP_ICMP_PROBE_AFI_802 6u
#define IDEMIP_ICMP_PROBE_AFI_MAC48 16389u

/**
 * @name What a permit gives a prefix, as bits
 * @{
 */
#define IDEMIP_ICMP_PROBE_ALLOW_NAME (1u << 0)    ///< queries by name
#define IDEMIP_ICMP_PROBE_ALLOW_INDEX (1u << 1)   ///< queries by index
#define IDEMIP_ICMP_PROBE_ALLOW_ADDRESS (1u << 2) ///< queries by address
#define IDEMIP_ICMP_PROBE_ALLOW_LOCAL (1u << 3)   ///< queries with the L-bit
#define IDEMIP_ICMP_PROBE_ALLOW_REMOTE (1u << 4)  ///< queries without it
/** @} */

/** @brief The octets of an address in an operand. An IPv4 address has the first four. */
#define IDEMIP_ICMP_PROBE_ADDR_BYTES 16u

// --- the operands ----------------------------------------------------------------------------------

/**
 * @brief The tables that an answer comes from.
 *
 * @var IcmpProbeBindArgs::netif the interface table. A request with no table gets No Such Interface.
 * @var IcmpProbeBindArgs::arp   the RFC 826 table, or EMBED_NULL. Read with IDEMIP_ENABLE_IPV4 alone.
 */
typedef struct
{
    embed_u8 *netif;
    embed_u8 *arp;
} IcmpProbeBindArgs;

/**
 * @brief One interface.
 *
 * @var IcmpProbeIfArgs::nd6      its Neighbor Cache, or EMBED_NULL. Read with IDEMIP_ENABLE_IPV6 alone.
 * @var IcmpProbeIfArgs::name     its RFC 7223 name, copied in, or EMBED_NULL for none
 * @var IcmpProbeIfArgs::name_len the octets of the name, from 1 to IDEMIP_ICMP_PROBE_NAME_BYTES
 * @var IcmpProbeIfArgs::index    its place in the interface table
 * @var IcmpProbeIfArgs::refuse   RFC 8335 sec 8, "For each interface, determine whether ICMP Echo Request messages are
 *                                accepted": true refuses each one that arrives on this interface
 */
typedef struct
{
    embed_u8 *nd6;
    const embed_u8 *name;
    embed_u8 name_len;
    embed_u8 index;
    embed_bool refuse;
} IcmpProbeIfArgs;

/**
 * @brief The options of RFC 8335 sec 8 that hold for each source.
 *
 * @var IcmpProbeSetArgs::on     "By default, ICMP Extend Echo functionality is disabled."
 * @var IcmpProbeSetArgs::local  queries with the L-bit, which clear leaves on
 * @var IcmpProbeSetArgs::remote queries without it, which clear leaves off
 */
typedef struct
{
    embed_bool on;
    embed_bool local;
    embed_bool remote;
} IcmpProbeSetArgs;

/**
 * @brief The queries that one prefix may send, "For each enabled query type, define the prefixes" (RFC 8335 sec 8).
 *
 * @var IcmpProbePermitArgs::prefix     its octets in network order, 4 or 16 of them
 * @var IcmpProbePermitArgs::ip_version 4 or 6
 * @var IcmpProbePermitArgs::prefix_len its bits, at most 32 or 128
 * @var IcmpProbePermitArgs::allow      the IDEMIP_ICMP_PROBE_ALLOW_ bits. A second call for one prefix takes the place
 *                                      of the first one, and 0 removes it.
 */
typedef struct
{
    const embed_u8 *prefix;
    embed_u8 ip_version;
    embed_u8 prefix_len;
    embed_u8 allow;
} IcmpProbePermitArgs;

/**
 * @brief An Extended Echo Request whose ICMP checksum is good.
 *
 * @var IcmpProbeRecvArgs::msg        the message, from its Type on
 * @var IcmpProbeRecvArgs::src        the Source Address of its packet
 * @var IcmpProbeRecvArgs::dst        the Destination Address
 * @var IcmpProbeRecvArgs::out        where the reply goes, not in the octets of @c msg
 * @var IcmpProbeRecvArgs::len        the octets of the message
 * @var IcmpProbeRecvArgs::out_cap    the octets at @c out, at least IDEMIP_ICMP_PROBE_HDR_LEN
 * @var IcmpProbeRecvArgs::now_ms     the clock, for the rate limit
 * @var IcmpProbeRecvArgs::ip_version 4 or 6
 * @var IcmpProbeRecvArgs::netif      the interface that it arrived on
 * @var IcmpProbeRecvArgs::group      its destination is a multicast or a broadcast address
 */
typedef struct
{
    const embed_u8 *msg;
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_u8 *out;
    embed_word len;
    embed_word out_cap;
    embed_u32 now_ms;
    embed_u8 ip_version;
    embed_u8 netif;
    embed_bool group;
} IcmpProbeRecvArgs;

/**
 * @brief An Extended Echo Request that this node sends.
 *
 * @var IcmpProbeRequestArgs::out        where it goes
 * @var IcmpProbeRequestArgs::target     the name, or the octets of the address. Not read for an index.
 * @var IcmpProbeRequestArgs::src        the Source Address of its packet, for the ICMPv6 checksum
 * @var IcmpProbeRequestArgs::dst        the Destination Address, for the same
 * @var IcmpProbeRequestArgs::out_cap    the octets at @c out
 * @var IcmpProbeRequestArgs::if_index   the ifIndex, for a request by index
 * @var IcmpProbeRequestArgs::afi        the Address Family Number of the address
 * @var IcmpProbeRequestArgs::id         the Identifier
 * @var IcmpProbeRequestArgs::seq        the Sequence Number
 * @var IcmpProbeRequestArgs::target_len the octets at @c target, at least 1
 * @var IcmpProbeRequestArgs::kind       how it identifies the probed interface
 * @var IcmpProbeRequestArgs::ip_version 4 or 6
 * @var IcmpProbeRequestArgs::local      the L-bit. A request without it must be by address.
 */
typedef struct
{
    embed_u8 *out;
    const embed_u8 *target;
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_word out_cap;
    embed_u32 if_index;
    embed_u16 afi;
    embed_u16 id;
    embed_u8 seq;
    embed_u8 target_len;
    IdemIpProbeKind kind;
    embed_u8 ip_version;
    embed_bool local;
} IcmpProbeRequestArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var IcmpProbeIo::status  what the call reports: OK or ERR
 * @var IcmpProbeIo::out_len the octets of the message that the call built, and 0 where a request gets no reply
 * @var IcmpProbeIo::code    the Code of the reply
 */
typedef struct
{
    IcmpProbeBindArgs bind_args;
    IcmpProbeIfArgs if_args;
    IcmpProbeSetArgs set_args;
    IcmpProbePermitArgs permit_args;
    IcmpProbeRecvArgs recv_args;
    IcmpProbeRequestArgs request_args;

    embed_word out_len;
    IdemIpStatus status;
    embed_u8 code;
} IcmpProbeIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// IDEMIP_ICMP_PROBE_CTX_BYTES spans the operand block and the context together, so the two tables start at a constant.

#define IDEMIP_ICMP_PROBE_OFF_IO 0u ///< the operand and result block
#define IDEMIP_ICMP_PROBE_OFF_CTX (IDEMIP_ICMP_PROBE_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(IcmpProbeIo), IDEMIP_ALIGN))
#define IDEMIP_ICMP_PROBE_OFF_IFS (IDEMIP_ICMP_PROBE_OFF_IO + IDEMIP_ICMP_PROBE_CTX_BYTES)
#define IDEMIP_ICMP_PROBE_OFF_PERMITS (IDEMIP_ICMP_PROBE_OFF_IFS + (IDEMIP_NETIF_COUNT * IDEMIP_ICMP_PROBE_IF_BYTES))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_ICMP_PROBE_IO(w) ((IcmpProbeIo *)(void *)((w) + IDEMIP_ICMP_PROBE_OFF_IO))

/**
 * @brief The proxy node of RFC 8335.
 *
 * @c work is IDEMIP_ICMP_PROBE_BORROW bytes that the CALLER took. Each entry is ERR on a borrow that clear did not see.
 *
 * @var IcmpProbeNs::clear   zero the borrow, with the defaults of RFC 8335 sec 8
 * @var IcmpProbeNs::bind    take the tables
 * @var IcmpProbeNs::if_set  take the name, the Neighbor Cache and the refusal of one interface. ERR for a name that
 *                           another interface has, because RFC 7223 names are unique, and for one that is too long.
 * @var IcmpProbeNs::set     take the options that hold for each source
 * @var IcmpProbeNs::permit  take the queries of one prefix. ERR when each row has another prefix.
 * @var IcmpProbeNs::recv    judge one request, and build its reply where RFC 8335 sec 4 has one
 * @var IcmpProbeNs::request build one request
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const if_set)(embed_u8 *work);
    void (*const set)(embed_u8 *work);
    void (*const permit)(embed_u8 *work);
    void (*const recv)(embed_u8 *work);
    void (*const request)(embed_u8 *work);
} IcmpProbeNs;

void idemip_icmp_probe_clear(embed_u8 *work);
void idemip_icmp_probe_bind(embed_u8 *work);
void idemip_icmp_probe_if_set(embed_u8 *work);
void idemip_icmp_probe_set(embed_u8 *work);
void idemip_icmp_probe_permit(embed_u8 *work);
void idemip_icmp_probe_recv(embed_u8 *work);
void idemip_icmp_probe_request(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE IcmpProbeNs IcmpProbe EMBED_UNUSED = {.clear = idemip_icmp_probe_clear,
                                                          .bind = idemip_icmp_probe_bind,
                                                          .if_set = idemip_icmp_probe_if_set,
                                                          .set = idemip_icmp_probe_set,
                                                          .permit = idemip_icmp_probe_permit,
                                                          .recv = idemip_icmp_probe_recv,
                                                          .request = idemip_icmp_probe_request};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

#endif // IDEMIP_ICMP_PROBE_H
