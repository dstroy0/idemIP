// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file output.h
 * @brief The send path of IPv4 and IPv6: from a payload and a destination to the frames in the transmit ring.
 *
 * RFC 1122 sec 3.4 names the two calls of a transport on IP. SEND is @ref OutputNs::send4, and GET_SRCADDR and
 * GET_MAXSIZES are @ref OutputNs::path4. @ref OutputNs::send6 and @ref OutputNs::path6 are the same calls for IPv6.
 * Each step of the path is in this unit, in this order:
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
 * A packet of IPv6 takes the same steps over the same rows. The path is the one of ip6_path.h, the fragments are those
 * of RFC 8200 sec 4.5, and the group map is the one of RFC 2464 sec 7. The hardware address comes from the Neighbor
 * Cache of the interface, whose tick says when a Neighbor Solicitation is due. @ref OutputNs::solicit6 sends it. A
 * packet whose neighbor gives no answer gives its place to the Destination Unreachable of RFC 4861 sec 7.2.2, and the
 * loopback interface has that message.
 *
 * A frame that is built belongs to its interface. A driver that refuses it gets the same buffer again, before any
 * other.
 */

#ifndef IDEMIP_OUTPUT_H
#define IDEMIP_OUTPUT_H

#include "src/ip/ip4_security.h"
#include "src/ip/ip4_source_route.h"
#include "src/ip/ip_path_defines.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv6_defines.h"
#include "src/netif/dslite_if.h"
#include "src/netif/sixrd_if.h"

#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT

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
                IDEMIP_OUTPUT_ERR_SECURITY,    ///< the interface does not send this label (RFC 1108 sec 2.7.3)
);

/** @brief The units that the send path calls. Each one is a borrow that its own clear marked. */
typedef struct
{
    embed_u8 *stats; ///< may be null, and nothing is counted
    embed_u8 *netif;
    embed_u8 *loopif; ///< may be null, and a datagram to this host then has no route
    embed_u8 *vlan;   ///< may be null where no interface is tagged
#if IDEMIP_ENABLE_IPV4
    embed_u8 *arp;
    embed_u8 *ip4_addr;
    embed_u8 *ip4_route; ///< may be null, and the gateway of each interface is then the only one
    embed_u8 *igmp;      ///< may be null, and the all-hosts group is then the only one that this host is in
    embed_u8 *pmtu4;     ///< may be null, and the path MTU of RFC 1191 then stays the one of the link
#if IDEMIP_ENABLE_IP4_IDENT
    embed_u8 *ip4_ident;
#endif
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *ip6_select; ///< may be null, and no packet of IPv6 has a path then
    embed_u8 *flow6;      ///< may be null, and the Flow Label is then the one of the caller
    embed_u8 *mld6;       ///< may be null, and the groups of RFC 4291 sec 2.8 are then the only ones of this host
#if IDEMIP_ENABLE_IP6_IDENT
    embed_u8 *ip6_ident; ///< goes with @c ip6_select
#endif
#if IDEMIP_RUNS_IP6_SUBNETS
    embed_u8 *ip6_subnets; ///< the delegated prefixes of a router, or null. The forwarder reads it here too
#endif
    embed_u32 share_key; ///< the word of RFC 4311 sec 2 load sharing, one draw per boot
#endif
#if IDEMIP_RUNS_SIXRD_IF
    embed_u8 *sixrd; ///< the 6rd tunnel (sixrd_if.h), or null. A packet that goes by it gets an IPv4 header here
#endif
} OutputBindArgs;

/** @brief One interface: its rings, and its IEEE 802.1Q membership. */
typedef struct
{
    embed_u8 *dma; ///< the IDEMIP_DMA_BORROW bytes of its rings, or null for an interface with none
#if IDEMIP_ENABLE_IPV6
    embed_u8 *nd6; ///< its Neighbor Discovery state, or null for an interface with no IPv6
#endif
#if IDEMIP_RUNS_DSLITE_IF
    embed_u8 *dslite; ///< the DS-Lite tunnel (dslite_if.h) that this row is, or null. Its datagrams get an IPv6 header
#endif
    embed_u16 vid; ///< the VLAN ID of each frame, unread where @c tagged is false
    embed_bool tagged;
    embed_u8 index;
} OutputIfArgs;

/**
 * @brief What an upper layer knows of a path (RFC 1122 sec 3.3.1.4, RFC 4861 sec 7.3.1).
 *
 * RFC 1122 sec 3.3.1.4: "These interfaces must therefore allow a neutral value for advice". It is zero, so a caller
 * that knows nothing gives nothing.
 */
EMBED_ENUM_BYTE(
    IdemIpOutputAdvice,
    IDEMIP_OUTPUT_ADVICE_NONE = 0, ///< nothing
    IDEMIP_OUTPUT_ADVICE_GOOD, ///< the peer has octets that this host sent a short time ago, as an ACK of new data says
    IDEMIP_OUTPUT_ADVICE_BAD,  ///< the peer does not answer, as at R1 of RFC 9293 sec 3.8.3
);

#if IDEMIP_ENABLE_IPV4

/**
 * @brief What path4 takes.
 *
 * @var OutputPath4Args::dst   the destination, host order
 * @var OutputPath4Args::src   the source, or 0 to have one chosen
 * @var OutputPath4Args::tos   the Type of Service, which RFC 1122 sec 3.3.1.3 has in the choice of a route
 * @var OutputPath4Args::netif the interface to send on, or IDEMIP_OUTPUT_NETIF_ANY
 * @var OutputPath4Args::advice what the caller knows of the path. It goes to the gateway, where the path has one
 * @var OutputPath4Args::last  the last destination of a source route whose first address is @c dst, or 0 for none
 * @var OutputPath4Args::label the RFC 1108 label of the datagrams, as in @ref OutputSend4Args::label
 */
typedef struct
{
    embed_u32 dst;
    embed_u32 src;
#if IDEMIP_ENABLE_IP4_SECURITY
    embed_u32 last;
    Ip4SecurityLabel label;
#endif
    embed_u8 tos;
    embed_u8 netif;
    IdemIpOutputAdvice advice;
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
 * @var OutputSend4Args::stamped     the Timestamp option of @c request has the time of this node already
 * @var OutputSend4Args::probe       Don't Fragment, and the MTU of the link is the only bound of the length. A
 *                                   transport or an application searches the path MTU with it (RFC 4821 sec 9, RFC
 *                                   8899 sec 3)
 * @var OutputSend4Args::no_copy     a datagram to a group that this host is a member of has no copy for this host. RFC
 *                                   1112 sec 6.1 has the copy as the default
 * @var OutputSend4Args::no_source   the source of a broadcast is 0. RFC 2131 sec 4.1 has it for a DHCP client that has
 *                                   no lease, on an interface that has a link-local address too
 * @var OutputSend4Args::label       the RFC 1108 label. A level of zero names none, and the datagram then has the
 *                                   implicit label of its interface. An interface with no parameters takes no name
 * @var OutputSend4Args::label_error the datagram is an ICMP error of RFC 1108 sec 2.8, with the label that the
 *                                   interface has for them
 */
typedef struct
{
    const embed_u8 *payload;
    const embed_u8 *options;
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const Ip4SourceRoute *route;
#endif
#if IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    const embed_u8 *request;
    embed_bool stamped;
#endif
    embed_u32 dst;
    embed_u32 src;
    embed_u16 payload_len;
    embed_u8 options_len;
    embed_u8 proto;
    embed_u8 tos;
    embed_u8 ttl;
    embed_u8 netif;
    embed_bool df;
    embed_bool probe;
    embed_bool no_copy;
    embed_bool no_source;
#if IDEMIP_ENABLE_IP4_SECURITY
    embed_bool label_error;
    Ip4SecurityLabel label;
#endif
} OutputSend4Args;

/**
 * @brief What arp takes: one RFC 826 packet from this host.
 *
 * @var OutputArpArgs::tha   the hardware address that asked, for a REPLY, or null for a REQUEST to the whole link
 * @var OutputArpArgs::tpa   the protocol address that asked, or the one that a REQUEST is about
 * @var OutputArpArgs::spa   the address of this host that the packet is from, or 0 for the one of the interface that
 *                           has @c tpa on its network
 * @var OutputArpArgs::netif the interface to send on
 * @var OutputArpArgs::probe the REQUEST is an ARP Probe of @c tpa, and its sender address is 0 (RFC 5227 sec 1.1)
 */
typedef struct
{
    const embed_u8 *tha;
    embed_u32 tpa;
    embed_u32 spa;
    embed_u8 netif;
    embed_bool probe;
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
    const embed_u8 *msg;
    embed_word len;
    embed_u32 src;
    embed_u8 netif;
} OutputIcmp4Args;

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

/**
 * @brief What path6 takes.
 *
 * @var OutputPath6Args::dst   the destination
 * @var OutputPath6Args::src   the source, or null to have one chosen
 * @var OutputPath6Args::prefer which source address goes first, where @c src names none (RFC 6724 sec 5 rule 7)
 * @var OutputPath6Args::netif the interface to send on, or IDEMIP_OUTPUT_NETIF_ANY
 * @var OutputPath6Args::neighbor the destination is a node of that link, so no router is in the path
 * @var OutputPath6Args::advice what the caller knows of the path. Good advice confirms the neighbor that is the first
 * hop. RFC 4861 Appendix E.1 has negative advice as no replacement for Neighbor Unreachability Detection, so bad advice
 * changes nothing
 */
typedef struct
{
    const embed_u8 *dst;
    const embed_u8 *src;
    embed_u8 netif;
    IdemIpOutputAdvice advice;
    embed_bool neighbor;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    IdemIpIp6Prefer prefer;
#endif
} OutputPath6Args;

/**
 * @brief What send6 takes. A zero is the usual value of each member after @c proto.
 *
 * @var OutputSend6Args::payload       the octets behind the headers, copied before the call returns
 * @var OutputSend6Args::ext           the extension headers, a multiple of eight octets, or null. The last one names
 *                                     @c proto. A Fragment header is not one of them
 * @var OutputSend6Args::dst           the destination
 * @var OutputSend6Args::src           the source, or null to have one chosen. The unspecified address goes to a group
 *                                     alone
 * @var OutputSend6Args::prefer        which source address goes first, where @c src names none (RFC 6724 sec 5 rule 7)
 * @var OutputSend6Args::flow_label    the Flow Label, or 0 for the one that RFC 6437 sec 3 has for the flow
 * @var OutputSend6Args::payload_len   octets of @c payload
 * @var OutputSend6Args::ext_len       octets of @c ext
 * @var OutputSend6Args::ext_type      the type of the first extension header
 * @var OutputSend6Args::proto         the upper-layer protocol
 * @var OutputSend6Args::netif         the interface to send on, or IDEMIP_OUTPUT_NETIF_ANY
 * @var OutputSend6Args::traffic_class the Traffic Class
 * @var OutputSend6Args::hop_limit     the Hop Limit, or 0 for the default. RFC 3493 sec 5.2 has 1 for a group, and RFC
 *                                     4861 sec 6.3.2 has CurHopLimit for each other destination
 * @var OutputSend6Args::df            a packet that is longer than the path takes is an error, and no fragment goes out
 * @var OutputSend6Args::probe         no fragment goes out, and the MTU of the link is the only bound of the length
 *                                     (RFC 4821 sec 9, RFC 8899 sec 3)
 * @var OutputSend6Args::no_copy       a packet to a group that this host is in has no copy for this host. RFC 3493 sec
 *                                     5.2 has the copy as the default
 * @var OutputSend6Args::at_once       the packet goes into the ring in this call, or it is BUSY and does not wait
 *                                     here. It has one frame. A test of Duplicate Address Detection starts its timer
 *                                     from the frame. A neighbor with no hardware address yet does not count
 * @var OutputSend6Args::neighbor      the destination is a node of the link of @c netif, so no router is in the path
 */
typedef struct
{
    const embed_u8 *payload;
    const embed_u8 *ext;
    const embed_u8 *dst;
    const embed_u8 *src;
    embed_u32 flow_label;
    embed_u16 payload_len;
    embed_u8 ext_len;
    embed_u8 ext_type;
    embed_u8 proto;
    embed_u8 netif;
    embed_u8 traffic_class;
    embed_u8 hop_limit;
    embed_bool df;
    embed_bool probe;
    embed_bool no_copy;
    embed_bool at_once;
    embed_bool neighbor;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    IdemIpIp6Prefer prefer;
#endif
} OutputSend6Args;

/**
 * @brief What icmp6 takes: a Packet Too Big about a path of this host.
 *
 * @c Icmp6In.recv has read the message, so its checksum holds.
 *
 * @var OutputIcmp6Args::msg   the message, from its Type octet
 * @var OutputIcmp6Args::len   octets of it
 * @var OutputIcmp6Args::netif the interface that it came on
 */
typedef struct
{
    const embed_u8 *msg;
    embed_word len;
    embed_u8 netif;
} OutputIcmp6Args;

/**
 * @brief What solicit6 takes: one Neighbor Solicitation from this host (RFC 4861 sec 4.3).
 *
 * @var OutputSolicit6Args::target the address that it is about
 * @var OutputSolicit6Args::mac    the hardware address of the neighbor, for a probe that goes to it alone, or null for
 *                                 one to the solicited-node group of @c target
 * @var OutputSolicit6Args::netif  the interface to send on
 */
typedef struct
{
    const embed_u8 *target;
    const embed_u8 *mac;
    embed_u8 netif;
} OutputSolicit6Args;

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_FORWARD

/**
 * @brief What forward takes: one datagram of another host, whose way forward.h knows.
 *
 * @var OutputForwardArgs::hdr         its header as the next link gets it, with the lower Time to Live or Hop Limit
 * @var OutputForwardArgs::payload     the octets behind that header, copied before the call returns
 * @var OutputForwardArgs::next_hop    the address to resolve, 4 octets or 16, in the order of the wire
 * @var OutputForwardArgs::probe       a gateway of IPv4 that needs a probe (@ref Ip4RouteAsk::addr), or 0
 * @var OutputForwardArgs::probe6      a router of IPv6 on the link of @c netif that needs a probe (@ref
 * Ip6Path::probe), or null
 * @var OutputForwardArgs::hdr_len     octets of @c hdr, the options of IPv4 among them
 * @var OutputForwardArgs::payload_len octets of @c payload
 * @var OutputForwardArgs::mtu         the MTU of the next link. A longer datagram of IPv4 goes in fragments
 * @var OutputForwardArgs::netif       the interface to send on
 * @var OutputForwardArgs::from        the interface it came on
 * @var OutputForwardArgs::probe_netif the interface of @c probe
 * @var OutputForwardArgs::cast        IDEMIP_PATH_UNICAST, IDEMIP_PATH_GROUP for a multicast group, or
 *                                     IDEMIP_PATH_BROADCAST for a directed broadcast of IPv4
 */
typedef struct
{
    const embed_u8 *hdr;
    const embed_u8 *payload;
    const embed_u8 *next_hop;
    const embed_u8 *probe6;
    embed_u32 probe;
    embed_u16 hdr_len;
    embed_u16 payload_len;
    embed_u16 mtu;
    embed_u8 netif;
    embed_u8 from;
    embed_u8 probe_netif;
    IdemIpPathCast cast;
} OutputForwardArgs;

#endif // IDEMIP_ENABLE_FORWARD

/**
 * @brief What rank takes: the addresses of one name.
 *
 * @var OutputRankArgs::addrs the addresses, 16 octets apart, an IPv4 address in the first 4
 * @var OutputRankArgs::out   the same addresses in the order of their use, in room of the caller that is not @c addrs
 * @var OutputRankArgs::count how many there are, IDEMIP_DNS_ADDRESSES at most
 * @var OutputRankArgs::ipv6  the family of each one
 * @var OutputRankArgs::prefer which source address goes first for each one (RFC 6724 sec 5 rule 7)
 */
typedef struct
{
    const embed_u8 *addrs;
    embed_u8 *out;
    embed_u8 count;
    embed_bool ipv6;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    IdemIpIp6Prefer prefer;
#endif
} OutputRankArgs;

#if IDEMIP_ENABLE_FORWARD
/** @brief The datagram that undelivered gives back. */
typedef struct
{
    const embed_u8 *frame;
    embed_u16 len;
} OutputBack;
#endif

/** @brief The way of a datagram. */
typedef struct
{
#if IDEMIP_ENABLE_IPV4
    embed_u32 src;
    embed_u32 next_hop;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 src6[IDEMIP_IP6_ADDR_LEN];
    embed_u8 next_hop6[IDEMIP_IP6_ADDR_LEN];
    embed_u8 hop_limit;
#endif
    embed_u16 mtu;
    embed_u8 netif;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    embed_u8 label_len;
#endif
} OutputPath;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var OutputIo::now_ms   the millisecond clock the caller read before the call
 * @var OutputIo::status   what the call reports: OK, BUSY, or ERR
 * @var OutputIo::error    why an ERR
 * @var OutputPath::src      the source address of the path, host order
 * @var OutputPath::next_hop the address that ARP resolves: the destination itself, or a gateway
 * @var OutputPath::mtu      the longest datagram that the path takes in one frame: the MTU of the interface, or the
 * path MTU of RFC 1191 or RFC 8201 where the path has a lower one
 * @var OutputPath::netif    the interface, or IDEMIP_OUTPUT_NETIF_ANY for a datagram to this host
 * @var OutputIo::found_mtu the operand of mtu4 and mtu6: the longest packet that arrived, in octets with its IP header
 * @var OutputPath::label_len the octets that the label of path4 adds to each header, which come off @c mtu
 * @var OutputIo::frames   frames that the call gave to a ring
 * @var OutputPath::src6      the source address of an IPv6 path
 * @var OutputPath::next_hop6 the address that Neighbor Discovery resolves: the destination itself, or a router
 * @var OutputPath::hop_limit the default Hop Limit of an IPv6 path
 * @var OutputBack::frame     the datagram that undelivered gives back, behind an Ethernet header to this node. It
 * stands until the next call
 * @var OutputBack::len octets of @c frame
 */
typedef struct
{
    OutputBindArgs bind_args;
    OutputIfArgs if_args;
#if IDEMIP_ENABLE_IPV4
    OutputPath4Args path4_args;
    OutputSend4Args send4_args;
    OutputArpArgs arp_args;
    OutputIcmp4Args icmp4_args;
#endif
#if IDEMIP_ENABLE_IPV6
    OutputPath6Args path6_args;
    OutputSend6Args send6_args;
    OutputSolicit6Args solicit6_args;
    OutputIcmp6Args icmp6_args;
#endif
#if IDEMIP_ENABLE_FORWARD
    OutputForwardArgs forward_args;
#endif
    OutputRankArgs rank_args;

    embed_u32 now_ms;

    embed_u16 frames;
    embed_u16 found_mtu;
    IdemIpStatus status;
    embed_u32 until_ms;
    IdemIpOutputError error;
#if IDEMIP_ENABLE_FORWARD
    OutputBack back;
#endif
    OutputPath path;
} OutputIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_OUTPUT_OFF_IO 0u ///< the operand and result block
#define IDEMIP_OUTPUT_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_OUTPUT_OFF_IO + EMBED_SIZEOF(OutputIo), IDEMIP_ALIGN)
#define IDEMIP_OUTPUT_OFF_IF IDEMIP_OUTPUT_CTX_BYTES ///< IDEMIP_NETIF_COUNT interface rows
/** @brief IDEMIP_OUTPUT_DATAGRAMS rows, one datagram each. */
#define IDEMIP_OUTPUT_OFF_ROW (IDEMIP_OUTPUT_OFF_IF + (IDEMIP_NETIF_COUNT << IDEMIP_OUTPUT_IF_ENTRY_SHIFT))
/** @brief One Ip4Frag or Ip6Frag borrow for each row, so two datagrams can be in two rings in part at one time. */
#define IDEMIP_OUTPUT_OFF_FRAG (IDEMIP_OUTPUT_OFF_ROW + (IDEMIP_OUTPUT_DATAGRAMS << IDEMIP_OUTPUT_ROW_ENTRY_SHIFT))
/** @brief The octets of each datagram, IDEMIP_OUTPUT_ROOM of them for each row. */
#define IDEMIP_OUTPUT_OFF_DATA (IDEMIP_OUTPUT_OFF_FRAG + (IDEMIP_OUTPUT_DATAGRAMS * IDEMIP_OUTPUT_FRAG_BYTES))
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
 * @var OutputNs::mtu4    put @ref OutputIo::found_mtu on the path that @ref OutputIo::path4_args names, as the MTU that
 * a transport found (RFC 4821 sec 5.2). ERR where the path has no row of the routing table
 * @var OutputNs::mtu6    the same for @ref OutputIo::path6_args. ERR where the path has no Destination Cache
 * @var OutputNs::path6    the source address, the next hop, the interface and the MTU of an IPv6 destination. A better
 *                         router that is not reachable gets the probe of RFC 4191 sec 3.5
 * @var OutputNs::send6    build one packet of IPv6 and send it, as send4 does
 * @var OutputNs::icmp6    take a Packet Too Big into the Destination Cache of the path that it is about (RFC 8201 sec
 * 4). The estimate of the path ends IDEMIP_PMTU6_PROBE_MS after the last one. ERR for each other message, and for one
 * that quotes no packet of this host
 * @var OutputNs::solicit6 send one Neighbor Solicitation. Its source is the one of a packet that waits for the target,
 *                         and else an address of the interface (RFC 4861 sec 7.2.2). ERR where the interface has no
 *                         address that a solicitation can have, as with an Optimistic Address (RFC 4429 sec 3.2)
 * @var OutputNs::forward  send one datagram of another host. BUSY and ERR as send4 has them, and the datagram is a
 *                         discard with each. It counts in OutForwDatagrams, and not in OutRequests
 * @var OutputNs::undelivered give back one datagram of another host whose next hop gave no answer, in
 *                         @ref OutputBack::frame, with the interface it came on in @ref OutputPath::netif. Its source
 * gets a Destination Unreachable (RFC 1812 sec 4.3.3.1, RFC 4861 sec 7.2.2), and the tick of tick.h sends that. BUSY
 * for none
 * @var OutputNs::rank    put the addresses of a name in the order of their use: IPv6 by RFC 6724 sec 6, and IPv4 with a
 *                        connected network first and an address with no path last (RFC 1123 sec 6.1.3.4). ERR writes
 *                        nothing
 * @var OutputNs::wait    the milliseconds from @ref OutputIo::now_ms to the next work of tick, into
 *                        @ref OutputIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none. The
 *                        timers of a resolution are those of its table
 * @var OutputNs::mtu_dslite the longest datagram that goes into a DS-Lite tunnel in one packet, in the @c mtu of the
 *                    path. The tunnel is the one at @ref OutputIfArgs::index. ERR while there is no way to its AFTR
 * @var OutputNs::tick    go on with one datagram that waits. OK where a frame went out or a row ended, and the caller
 *                        calls again. BUSY where no row can go on now
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const if_bind)(embed_u8 *work);
#if IDEMIP_ENABLE_IPV4
    void (*const path4)(embed_u8 *work);
    void (*const send4)(embed_u8 *work);
    void (*const arp)(embed_u8 *work);
    void (*const icmp4)(embed_u8 *work);
    void (*const mtu4)(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_IPV6
    void (*const path6)(embed_u8 *work);
    void (*const send6)(embed_u8 *work);
    void (*const icmp6)(embed_u8 *work);
    void (*const mtu6)(embed_u8 *work);
    void (*const solicit6)(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_FORWARD
    void (*const forward)(embed_u8 *work);
    void (*const undelivered)(embed_u8 *work);
#endif
    void (*const rank)(embed_u8 *work);
#if IDEMIP_RUNS_DSLITE_IF
    void (*const mtu_dslite)(embed_u8 *work);
#endif
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} OutputNs;

void idemip_output_clear(embed_u8 *work);
void idemip_output_bind(embed_u8 *work);
void idemip_output_if_bind(embed_u8 *work);
#if IDEMIP_ENABLE_IPV4
void idemip_output_path4(embed_u8 *work);
void idemip_output_send4(embed_u8 *work);
void idemip_output_arp(embed_u8 *work);
void idemip_output_icmp4(embed_u8 *work);
void idemip_output_mtu4(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_IPV6
void idemip_output_path6(embed_u8 *work);
void idemip_output_send6(embed_u8 *work);
void idemip_output_icmp6(embed_u8 *work);
void idemip_output_mtu6(embed_u8 *work);
void idemip_output_solicit6(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_FORWARD
void idemip_output_forward(embed_u8 *work);
void idemip_output_undelivered(embed_u8 *work);
#endif
#if IDEMIP_RUNS_DSLITE_IF
void idemip_output_mtu_dslite(embed_u8 *work);
#endif
void idemip_output_rank(embed_u8 *work);
void idemip_output_tick(embed_u8 *work);
void idemip_output_wait(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE OutputNs Output EMBED_UNUSED = {.clear = idemip_output_clear,
                                                    .bind = idemip_output_bind,
                                                    .if_bind = idemip_output_if_bind,
#if IDEMIP_ENABLE_IPV4
                                                    .path4 = idemip_output_path4,
                                                    .send4 = idemip_output_send4,
                                                    .arp = idemip_output_arp,
                                                    .icmp4 = idemip_output_icmp4,
                                                    .mtu4 = idemip_output_mtu4,
#endif
#if IDEMIP_ENABLE_IPV6
                                                    .path6 = idemip_output_path6,
                                                    .send6 = idemip_output_send6,
                                                    .icmp6 = idemip_output_icmp6,
                                                    .mtu6 = idemip_output_mtu6,
                                                    .solicit6 = idemip_output_solicit6,
#endif
#if IDEMIP_ENABLE_FORWARD
                                                    .forward = idemip_output_forward,
                                                    .undelivered = idemip_output_undelivered,
#endif
#if IDEMIP_RUNS_DSLITE_IF
                                                    .mtu_dslite = idemip_output_mtu_dslite,
#endif
                                                    .rank = idemip_output_rank,
                                                    .tick = idemip_output_tick,
                                                    .wait = idemip_output_wait};
EMBED_END_DECLS

#endif // (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT

#endif // IDEMIP_OUTPUT_H
