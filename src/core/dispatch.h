// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dispatch.h
 * @brief The receive path: one frame, to the pcb that owns it.
 *
 * RFC 1122 sec 3.1 states the five steps this walks, in this order: "(1) verifies that the datagram
 * is correctly formatted; (2) verifies that it is destined to the local host; (3) processes options;
 * (4) reassembles the datagram if necessary; and (5) passes the encapsulated message to the
 * appropriate transport-layer protocol module."
 *
 * The frame is read where the DMA engine left it, and nothing here holds one past the call: a unit
 * that retains a frame pins its receive descriptor and the pin is reported, so the caller returns the
 * descriptor to the ring only when it was not pinned. The one copy is that of step (4): the fragments
 * of a datagram go to a buffer in this borrow, and step (5) reads the datagram there.
 *
 * POLICY LIVES HERE, NEVER IN A PARSER. vlan.h reads and writes the IEEE 802.1Q C-Tag and decides
 * nothing; the membership decision and the counter each drop bumps are this module's.
 *
 * With a send path in @ref DispatchBindArgs::output, each ARP REPLY and each ICMPv4 message goes out from here. An
 * entry reports each other thing to send in @ref DispatchIo::act and, where a unit built the octets, at the @c out the
 * caller supplied.
 */

#ifndef IDEMIP_DISPATCH_H
#define IDEMIP_DISPATCH_H

#include "src/core/stats.h"
#include "src/ethernet/vlan.h"
#include "src/ethernet/vlan_defines.h"
#include "src/icmp/icmp_probe.h"
#include "src/netif/dma.h"
#include "src/netif/dslite_if.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/netif/sixrd_if.h"

#if IDEMIP_ENABLE_IPV4
#include "src/arp/arp_table.h"
#include "src/dns/resolver.h"
#include "src/icmp/icmp_in.h"
#include "src/igmp/igmp.h"
#include "src/igmp/querier.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_reass.h"
#include "src/ip/ip4_security.h"
#include "src/ip/ip4_source_route.h"
#include "src/netif/ip4_config.h"
#endif

#if IDEMIP_ENABLE_IPV6
#include "src/icmp/icmp6_in.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_reass.h"
#include "src/mld/mld6.h"
#include "src/nd/ndp.h"
#include "src/netif/ip6_config.h"
#endif

#if IDEMIP_ENABLE_UDP
#include "src/udp/udp_options.h"
#include "src/udp/udp_pcb.h"
#include "src/udp/udplite.h"
#endif

#if IDEMIP_ENABLE_TCP
#include "src/tcp/tcp_ao.h"
#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_isn.h"
#include "src/tcp/tcp_out.h"
#include "src/tcp/tcp_pcb.h"
#endif

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
#include "src/raw/raw_pcb.h"
#endif

#if IDEMIP_ENABLE_ETHERNET

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The interface a call names, and the descriptor a frame lies in
// ---------------------------------------------------------------------------

/** @brief The interface index that names none. */
#define IDEMIP_DISPATCH_NETIF_NONE 0xFFu

/**
 * @brief The descriptor index that names none: the frame is not in a DMA buffer.
 *
 * A looped frame (RFC 1122 sec 3.2.1.3 case (g)) lies in loopif's own region and pins nothing, so a
 * unit that would retain it is refused rather than handed a descriptor that does not exist.
 */
#define IDEMIP_DISPATCH_DESC_NONE 0xFFFFu

/**
 * @brief A pinned descriptor, named together with the ring it belongs to.
 *
 * A retaining unit stores what it is handed and reads no interface out of it: ip4_reass.h and
 * ip6_reass.h key a fragment on {source, destination, protocol, identification} and tcp_pcb.h keys
 * an out-of-order segment on its sequence number, so neither carries the interface the frame
 * arrived on. A bare index is therefore ambiguous the moment two interfaces have a ring, and the
 * descriptor cannot be handed back to the right engine.
 *
 * The handle closes that: the low octet is the index into the ring, the high octet is the
 * interface. IDEMIP_DISPATCH_DESC_NONE stays distinct because its high octet is
 * IDEMIP_DISPATCH_NETIF_NONE, which no interface index reaches.
 */
#define IDEMIP_DISPATCH_DESC_HANDLE(netif, index) ((embed_u16)(((embed_u16)(netif) << 8) | (embed_u16)(index)))
#define IDEMIP_DISPATCH_DESC_NETIF(handle) ((embed_u8)((handle) >> 8))
#define IDEMIP_DISPATCH_DESC_INDEX(handle) ((embed_u8)((handle) & 0xFFu))

/**
 * @brief The VLAN ID a per-interface row holds when no policy drop has happened since clear.
 *
 * RFC 6325 sec 4.1.1: "VLAN ID zero is the null VLAN identifier and indicates that no VLAN is
 * specified while VLAN ID 0xFFF is reserved", and "The VLAN ID 0xFFF MUST NOT be used". Zero is a
 * value that reaches the wire, on a frame carrying priority and no membership, so a row reading zero
 * has to mean a priority-tagged frame was discarded and not that nothing was.
 */
#define IDEMIP_DISPATCH_VID_NONE IDEMIP_VLAN_VID_RESERVED

// ---------------------------------------------------------------------------
// What a call asks the caller to do
// ---------------------------------------------------------------------------
// One bit per action. A caller acts on the set and nothing else: no entry here signals a user or
// returns a descriptor to the ring, and what the send path took is not in the set.

#define IDEMIP_DISPATCH_ACT_SEND (1u << 0)    ///< @ref DispatchIo::out_len octets were built at @c out
#define IDEMIP_DISPATCH_ACT_DELIVER (1u << 1) ///< the payload named below goes to the pcb named below
#define IDEMIP_DISPATCH_ACT_PINNED (1u << 2)  ///< a unit retained the frame: do NOT return the descriptor
/// a datagram that came in fragments is whole at @ref DispatchIo::frame, and the rest of the result is about it. One
/// whose source route went from one address of this node to another is there too
#define IDEMIP_DISPATCH_ACT_REASSEMBLED (1u << 3)
#define IDEMIP_DISPATCH_ACT_FORWARD (1u << 4) ///< for another host, and forward.h sent it on
#define IDEMIP_DISPATCH_ACT_USER (1u << 5)    ///< signal the user, as the protocol unit asked
#define IDEMIP_DISPATCH_ACT_DROP (1u << 6)    ///< the frame goes no further; @ref DispatchIo::drop says why
#define IDEMIP_DISPATCH_ACT_TCP (1u << 7)     ///< @ref DispatchIo::tcp_act carries what tcp_in decided

/**
 * @brief The acknowledgment tcp_in asked for was recorded rather than sent.
 *
 * RFC 9293 sec 3.10.7.4 (MUST-58): "the processing of received segments MUST be implemented to
 * aggregate ACK segments whenever possible", and (MUST-59) "if the TCP endpoint is processing a
 * series of queued segments, it MUST process them all before sending any ACK segments." So
 * IDEMIP_TCP_IN_ACT_ACK is cleared out of @ref DispatchIo::tcp_act and one acknowledgment is taken
 * from @ref DispatchNs::tcp_ack once the batch is through. An RFC 5961 challenge and every reset are
 * left where they are: each answers one specific segment and aggregating it would lose it.
 */
#define IDEMIP_DISPATCH_ACT_ACK_OWED (1u << 8)

/**
 * @brief The reply of an IDEMIP_DISPATCH_ACT_SEND is an ICMP Extended Echo Reply.
 *
 * RFC 8335 sec 4 has its IP header: a TTL or Hop Limit of 255, the DiffServ codepoint CS0, and in IPv4 "Don't Fragment
 * (DF) flag is 1". Its addresses are the ones of the request, the other way round.
 */
#define IDEMIP_DISPATCH_ACT_PROBE (1u << 9)

/**
 * @brief Another binding takes this datagram to a group, and @ref DispatchNs::udp_next gives it to that one.
 *
 * It comes with a delivery, and also with a datagram that the options of this binding drop: each binding has its own
 * rules.
 */
#define IDEMIP_DISPATCH_ACT_MORE (1u << 10)

/**
 * @brief Why a frame went no further, and which counter took it.
 *
 * The four link-layer reasons count at the interface, by RFC 2863 sec 6. A frame past them is a delivery there. The
 * other reasons count in the MIB of the layer that drops the datagram, as stats.h has it.
 *
 * With IDEMIP_ENABLE_ICMP_ERRORS, a drop that has an ICMP error builds it at @ref DispatchInputArgs::out and reports
 * IDEMIP_DISPATCH_ACT_SEND with IDEMIP_DISPATCH_ACT_DROP. The rules of RFC 1122 sec 3.2.2 and RFC 4443 sec 2.4, the
 * rate limits among them, can refuse it. With no room at @c out, icmpStatsOutErrors counts it and the frame does not
 * come again.
 */
EMBED_ENUM_BYTE(
    IdemIpDispatchDrop,
    IDEMIP_DISPATCH_DROP_NONE = 0, ///< nothing was dropped

    /** Shorter than the header it claims. ifInErrors: "contained errors preventing them from being
     *  deliverable to a higher-layer protocol." */
    IDEMIP_DISPATCH_DROP_SHORT,
    /** A tag this interface is not a member of. ifInDiscards: "chosen to be discarded even though no
     *  errors had been detected". */
    IDEMIP_DISPATCH_DROP_VLAN_POLICY,
    /** A tag carrying the reserved VLAN ID 0xFFF, which RFC 6325 sec 4.1.1 says "MUST NOT be used"
     *  and MUST be discarded, so the frame is malformed: ifInErrors. */
    IDEMIP_DISPATCH_DROP_VLAN_RESERVED,
    /** A type code nothing here handles. ifInUnknownProtos: "discarded because of an unknown or
     *  unsupported protocol." */
    IDEMIP_DISPATCH_DROP_ETHERTYPE,

    /** ipSystemStatsInHdrErrors, or InTruncatedPkts for a short frame. A bad source route owes a Parameter Problem (RFC
     *  1122 sec 3.2.2.5), and so does an IPv6 extension header that this node cannot process (RFC 4443 sec 3.4). */
    IDEMIP_DISPATCH_DROP_IP_HEADER,
    /** The destination is not this host's: ipSystemStatsInAddrErrors. Also a TCP segment to a broadcast or
     *  multicast address (RFC 9293 sec 3.9.2.3 MUST-57), which IP delivered, and a link-layer broadcast of
     *  a datagram to one host (RFC 1122 sec 3.3.6): ipSystemStatsInDiscards. */
    IDEMIP_DISPATCH_DROP_IP_ADDRESS,
    /** The source is one that RFC 1122 sec 3.2.1.3, or RFC 4291 sec 2.5.3 and sec 2.7, bars:
     *  ipSystemStatsInHdrErrors. Also a TCP segment whose source names no peer (RFC 9293 MUST-63), which IP
     *  delivered. */
    IDEMIP_DISPATCH_DROP_IP_SOURCE,
    /** ipSystemStatsInDiscards: an IPv4 source route that goes on to another host, or with
     *  IDEMIP_ENABLE_IP4_SOURCE_ROUTE at 0 each source route. RFC 1122 sec 3.3.5: "If a host receives a
     *  datagram with an incomplete source route but does not forward it for some reason, the host SHOULD
     *  return an ICMP Destination Unreachable (code 5, Source Route Failed) message". RFC 6274 sec
     *  3.13.2.3 has no message for the drop with 0. */
    IDEMIP_DISPATCH_DROP_SOURCE_ROUTE,
    /** ipSystemStatsInHdrErrors for a security option that is missing or not well formed, and
     *  ipSystemStatsInDiscards for a label out of the range of the interface. RFC 1108 sec 2.8 has an ICMP error
     *  for each, and none for a datagram of ICMP. */
    IDEMIP_DISPATCH_DROP_SECURITY,
    /**
     * @brief ipSystemStatsInUnknownProtos: no pcb kind claims the Protocol or Next Header field.
     *
     * Over IPv4 it owes a Destination Unreachable of code 2 (RFC 1122 sec 3.2.2.1).
     *
     * Over IPv6 this is RFC 8200 sec 4's unrecognized Next Header, which "should discard the packet
     * and send an ICMP Parameter Problem message to the source of the packet, with an ICMP Code value
     * of 1 ('unrecognized Next Header type encountered') and the ICMP Pointer field containing the
     * offset of the unrecognized value within the original packet". @ref DispatchIo::err_ptr carries
     * that offset.
     */
    IDEMIP_DISPATCH_DROP_IP_PROTO,
    /** ipSystemStatsInHdrErrors: a RFC 8200 sec 4.4 Routing header carrying a non-zero Segments Left, whose
     *  Routing Type this library executes none of. sec 4.4: "the node must discard the packet and send
     *  an ICMP Parameter Problem, Code 0, message to the packet's Source Address, pointing to the
     *  unrecognized Routing Type." @ref DispatchIo::err_ptr has that offset. */
    IDEMIP_DISPATCH_DROP_IP6_ROUTING,
    /** ipSystemStatsInHdrErrors: an RFC 8200 sec 4.2 option this node does not recognize whose two high-order
     *  bits are 01, 10 or 11. All three discard; 10 and 11 also owe a Parameter Problem, Code 2,
     *  pointing to the Option Type, which @ref DispatchIo::err_ptr names and whose own octet says
     *  which. 11 owes it "only if the packet's Destination Address was not a multicast address". */
    IDEMIP_DISPATCH_DROP_IP6_OPTION,
    /** ipSystemStatsInDiscards. RFC 6980 sec 5: "Nodes MUST silently ignore the following Neighbor Discovery and SEcure
     *  Neighbor Discovery messages if the packets carrying them include an IPv6 Fragmentation
     *  Header". The rule is on the presence of the header, so an atomic fragment is covered too. */
    IDEMIP_DISPATCH_DROP_IP6_FRAG_ND,
    /** Nothing is bound to the port, and IP delivered the datagram. UDP owes a Port Unreachable (RFC 1122 sec 4.1.3.1,
     *  RFC 4443 sec 3.1). */
    IDEMIP_DISPATCH_DROP_NO_PCB,
    /** ipSystemStatsReasmFails: the reassembler had no room, or refused it. RFC 8200 sec 4.5 has a Parameter Problem
     * for a fragment with a bad length, a bad offset, or a first fragment without all of its headers. */
    IDEMIP_DISPATCH_DROP_REASS,
    IDEMIP_DISPATCH_DROP_NO_DESC, ///< ipSystemStatsReasmFails: retention needs a descriptor and there is none
    IDEMIP_DISPATCH_DROP_UNBOUND, ///< the borrow of the path is not bound: ipSystemStatsInUnknownProtos

    /** The transport or control checksum over the datagram did not check out. Kept apart from
     *  DROP_SHORT so a bad sum reads as a bad sum: RFC 1122 sec 4.1.3.4 requires a UDP datagram
     *  with a non-zero invalid checksum to be discarded silently, and RFC 2236 sec 2.3 requires an
     *  IGMP checksum to be "verified before processing a packet". */
    IDEMIP_DISPATCH_DROP_CKSUM,

    /** TcpAo.check refused the segment, which RFC 5925 sec 7.5 has discarded silently. TcpAo keeps
     *  the reason and the counts. */
    IDEMIP_DISPATCH_DROP_TCP_AO,
    /// An IPv6 packet has more options than RFC 8504 sec 5.3 allows. No message goes back for it.
    IDEMIP_DISPATCH_DROP_IP6_OPTION_LIMIT,
    /** icmpStatsOutErrors: an ICMP message that came in fragments, with no transmit buffer for a reply. A frame in its
     *  descriptor is BUSY in that place, and comes again. This one cannot, because its row has ended. */
    IDEMIP_DISPATCH_DROP_NO_BUFFER,
    /// The datagram is for another host, and forward.h did not send it on. That unit counted it.
    IDEMIP_DISPATCH_DROP_FORWARD,
    /** udpInErrors: the options of UDP. The binding refuses them or needs one that is not there (RFC 9868 sec 15), an
     *  UNSAFE option is one that this node does not know (sec 12), or the fragment makes no datagram (sec 11.4). */
    IDEMIP_DISPATCH_DROP_UDP_OPTIONS,
    /** ifInDiscards of the tunnel: a packet that came out of the 6rd tunnel. Its two source addresses do not agree
     *  (RFC 5969 sec 9.2), its source is one of RFC 4213 sec 3.6, its destination is not of this site, or its IPv4
     *  header has a mark of congestion that the packet cannot have (RFC 6040 sec 4.2). No message goes back. */
    IDEMIP_DISPATCH_DROP_SIXRD,
    /** ifInDiscards of the tunnel: a datagram that came out of the DS-Lite tunnel, with a mark of congestion that it
     *  cannot have (RFC 6040 sec 4.2). */
    IDEMIP_DISPATCH_DROP_DSLITE,
    /** ipSystemStatsInHdrErrors: the options of a datagram for this router are in error (RFC 1812 sec 4.3.3.5), and
     *  ipSystemStatsInDiscards: the rule of forward.h drops the Timestamp option, or the borrow is too short for the
     *  datagram with its time. */
    IDEMIP_DISPATCH_DROP_IP4_OPTION, );

/** @brief Which table the pcb index a delivery names belongs to. */
EMBED_ENUM_BYTE(IdemIpDispatchPcb,
                IDEMIP_DISPATCH_PCB_NONE = 0, ///< no pcb was reached
                IDEMIP_DISPATCH_PCB_RAW,      ///< raw_pcb, RFC 1122 sec 3.2
                IDEMIP_DISPATCH_PCB_UDP,      ///< udp_pcb, RFC 768
                IDEMIP_DISPATCH_PCB_TCP,      ///< tcp_pcb, RFC 9293 sec 3.3.1
                IDEMIP_DISPATCH_PCB_LISTEN,   ///< a tcp_pcb listener, RFC 9293 sec 3.10.7.2
                IDEMIP_DISPATCH_PCB_ICMP,     ///< the message went to icmp_in or icmp6_in
                IDEMIP_DISPATCH_PCB_GROUP,    ///< the message went to igmp or mld6
                IDEMIP_DISPATCH_PCB_ARP,      ///< the packet went to the RFC 826 table
                IDEMIP_DISPATCH_PCB_ND, ///< the message is one of RFC 4861 sec 4's five, for nd6, dad, slaac or rdnss
);

#if IDEMIP_ENABLE_UDP
/** @brief The units of UDP. */
typedef struct
{
    embed_u8 *pcb;
#if IDEMIP_RUNS_UDP_GROUPS
    embed_u8 *group;
#endif
    embed_u8 *lite;
} DispatchUdpUnits;
#endif

#if IDEMIP_ENABLE_TCP
/** @brief The units of TCP. */
typedef struct
{
    embed_u8 *pcb;
    embed_u8 *in;
    embed_u8 *isn;
#if IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *out;
#endif
#if IDEMIP_ENABLE_TCP_AO
    embed_u8 *ao;
#endif
} DispatchTcpUnits;
#endif

#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
/** @brief The units of the multicast groups, in @ref DispatchBindArgs::group. */
typedef struct
{
#if IDEMIP_ENABLE_IPV4
    embed_u8 *igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *mld6;
#endif
#if IDEMIP_RUNS_QUERIER
    embed_u8 *querier;
#endif
} DispatchGroupUnits;
#endif

/**
 * @brief The borrows the receive path calls into, each the caller's own.
 *
 * An address this module carries and never frees. A null one is not a fault at bind: a build without
 * a resolver, a group table or a transport still dispatches everything else, and the path that would
 * have needed it reports IDEMIP_DISPATCH_DROP_UNBOUND rather than calling through a null pointer.
 *
 * @var DispatchBindArgs::stats    the counters of stats.h every drop and delivery bumps
 * @var DispatchBindArgs::netif    the interface table, for the addresses a destination test reads
 * @var DispatchBindArgs::loopif   the RFC 1122 sec 3.2.1.3 case (g) interface
 * @var DispatchBindArgs::vlan     the IEEE 802.1Q tag parser
 * @var DispatchBindArgs::arp      the RFC 826 translation table
 * @var DispatchBindArgs::ip4_addr the RFC 1122 sec 3.2.1.3 address forms, which the destination test
 *                                 places a Destination Address against
 * @var DispatchBindArgs::ip4_reass the RFC 791 sec 3.2 reassembler
 * @var DispatchBindArgs::icmp_in  the RFC 792 receiver
 * @var DispatchGroupUnits::igmp     the RFC 9776 and RFC 2236 group table
 * @var DispatchBindArgs::ip6_addr the RFC 4291 sec 2.7.1 solicited-node form, which the destination
 *                                 test builds from each of the interface's own addresses
 * @var DispatchBindArgs::ip6_reass the RFC 8200 sec 4.5 reassembler
 * @var DispatchBindArgs::icmp6_in the RFC 4443 receiver
 * @var DispatchGroupUnits::mld6     the RFC 9777 and RFC 2710 group table, which gets each valid Query and each valid
 *                                  Report of another node
 * @var DispatchBindArgs::raw_pcb  the RFC 1122 sec 3.2 raw bindings
 * @var DispatchBindArgs::icmp_probe the RFC 8335 proxy node, with IDEMIP_ENABLE_ICMP_PROBE. Without it, an Extended
 *                                 Echo message is one of an unknown type.
 * @var DispatchBindArgs::output   the send path, with IDEMIP_ENABLE_IP_OUTPUT. With it, each ARP REPLY, each Echo Reply
 *                                 and each ICMP error goes out by itself, and IDEMIP_DISPATCH_ACT_SEND never has one of
 *                                 them. It gets each ICMPv4 Redirect, Datagram Too Big and Echo Reply too, for its
 *                                 routing table, and each Packet Too Big for the Destination Cache. Null leaves all of
 *                                 it to the caller
 * @var DispatchBindArgs::resolver the stub resolver, or null. It gets each datagram to a port of its questions
 * @var DispatchBindArgs::forward  the forwarding path of a router, with IDEMIP_ENABLE_FORWARD. It gets each datagram
 * for another host. Null for a host, which drops such a datagram (RFC 1122 sec 3.2.1.3)
 * @var DispatchGroupUnits::querier  the multicast router part of IGMP and MLD (querier.h), or null. It gets each
 * message of the two protocols
 * @var DispatchBindArgs::sixrd    the 6rd tunnel (sixrd_if.h), or null. It gets each datagram of protocol 41 to its
 * IPv4 address, and the packet in it then is one that the row of the tunnel took. @ref DispatchIo::netif has that row
 * @var DispatchUdpUnits::pcb  the RFC 768 bindings
 * @var DispatchUdpUnits::group the groups of each UDP binding, or null. With it, a datagram to a group goes to each
 * binding whose filter takes its source, one after the other, and to no other binding. Without it, it goes to the one
 * binding that matches best
 * @var DispatchUdpUnits::lite  the RFC 3828 partial-coverage checksum, which reads the Checksum
 *                                 Coverage a protocol 136 datagram carries where RFC 768 carries a
 *                                 Length
 * @var DispatchTcpUnits::pcb  the RFC 9293 sec 3.3.1 Transmission Control Blocks
 * @var DispatchTcpUnits::in   the RFC 9293 sec 3.10.7 SEGMENT ARRIVES machine
 * @var DispatchTcpUnits::isn  the RFC 6528 sec 3 generator of the ISS. A passive OPEN draws the
 *                                 ISS of each new connection from it. Without it, a SYN to a listener
 *                                 gets no SYN,ACK.
 * @var DispatchTcpUnits::out  the send unit of TCP, with IDEMIP_ENABLE_IP_OUTPUT. With it, each segment that an
 *                                 arrival asks for goes out by itself: the SYN,ACK, the acknowledgment, the reset, the
 *                                 data that the window lets out, and the retransmission. @ref DispatchIo::tcp_act then
 *                                 has neither IDEMIP_TCP_IN_ACT_ACK nor IDEMIP_TCP_IN_ACT_RST. Give the same unit to
 *                                 @ref TickBindArgs::tcp_out, which has the timers. Null leaves all of it to the caller
 * @var DispatchTcpUnits::ao   the RFC 5925 keys. Without it, a segment of a connection with the option is dropped,
 *                                 and no other segment is checked
 */
typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *loopif;
    embed_u8 *vlan;
#if IDEMIP_ENABLE_IPV4
    embed_u8 *arp;
    embed_u8 *ip4_addr;
    embed_u8 *ip4_reass;
    embed_u8 *icmp_in;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *ip6_addr;
    embed_u8 *ip6_reass;
    embed_u8 *icmp6_in;
#endif
#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
    DispatchGroupUnits group;
    embed_u8 *raw_pcb;
#if IDEMIP_ENABLE_ICMP_PROBE
    embed_u8 *icmp_probe;
#endif
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *output;
#if IDEMIP_ENABLE_FORWARD
    embed_u8 *forward;
#endif
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *resolver;
#endif
#if IDEMIP_RUNS_SIXRD_IF
    embed_u8 *sixrd;
#endif
#endif
#if IDEMIP_ENABLE_UDP
    DispatchUdpUnits udp;
#endif
#if IDEMIP_ENABLE_TCP
    DispatchTcpUnits tcp;
#endif
} DispatchBindArgs;

/**
 * @brief What one interface's row takes: its ring pair, and its IEEE 802.1Q membership.
 *
 * An untagged interface accepts every frame, tagged or not, and reads the payload behind whatever
 * tag it carries. A tagged interface accepts its own VLAN ID and discards the rest.
 *
 * @var DispatchIfArgs::dma    the IDEMIP_DMA_BORROW bytes this interface's rings run in, which the
 *                             pin protocol is called through. Null on an interface whose frames are
 *                             not in a DMA buffer.
 * @var DispatchIfArgs::vid    the VLAN ID this interface is a member of, 1 through 0xFFE
 * @var DispatchIfArgs::tagged the interface is a member of one VLAN, so a frame outside it is
 *                             discarded by policy
 * @var DispatchIfArgs::source_routing the forwarding unit gets a datagram whose source route goes on from an address of
 *                             this node. RFC 1122 sec 3.3.5 has it off by default, and so does a zero here. RFC 1812
 *                             sec 5.3.13.4 has a router raise it. A node with no such unit drops the datagram.
 * @var DispatchIfArgs::echo_options the Echo Reply has the Record Route and the Internet Timestamp of its Echo Request
 * (RFC 1122 sec 3.2.2.6), and the message leaves the room that they take. @ref DispatchBindArgs::output puts them
 * there. Where that is null, the caller does with ip4_forward_options.reply. RFC 6274 sec 3.13.2.7 has the Timestamp
 * ignored by default, and so does a zero here.
 * @var DispatchIfArgs::ignore_echo no Echo Request of ICMPv4 on this interface gets an answer (RFC 1812 sec 4.3.3.6).
 * RFC 4443 sec 4.2 has no such option, so ICMPv6 answers each one.
 * @var DispatchIfArgs::directed_broadcast a router takes the directed broadcasts of the network of this interface. RFC
 * 2644 sec 3 has it off by default, and so does a zero here. A node with no forwarding unit is a host, which takes each
 * of them
 * @var DispatchIfArgs::router_discovery each Router Advertisement and Router Solicitation of RFC 1256 with a good
 *                             checksum is the caller's, with IDEMIP_DISPATCH_ACT_USER. With a zero here, they are
 *                             messages of an unknown type.
 * @var DispatchIfArgs::ndp    the IDEMIP_NDP_BORROW of this interface, which takes each message of Neighbor Discovery,
 * or null, and each one is then the caller's with IDEMIP_DISPATCH_ACT_DELIVER
 * @var DispatchIfArgs::ip4_config the IDEMIP_IP4_CONFIG_BORROW of this interface, which takes each ARP packet and, with
 *                             a DHCP client, each datagram to its port. With null, the caller runs acd and dhcp4
 * @var DispatchIfArgs::ip6_config the IDEMIP_IP6_CONFIG_BORROW of this interface, which takes each IPv6 datagram to the
 *                             port of a DHCPv6 client. With null, the caller runs dhcp6
 * @var DispatchIfArgs::dslite the DS-Lite tunnel (dslite_if.h) that this interface is, or null. It gets each packet
 * from its AFTR whose Next Header is 4, and the datagram in it then is one that this interface took
 * @var DispatchIfArgs::no_unreachable no Destination Unreachable goes out on this interface. RFC 4443 sec 3.1: "it is
 *                             recommended that implementations SHOULD allow sending of ICMP destination unreachable
 *                             messages to be disabled, preferably on a per-interface basis." It holds for ICMPv4 too
 * @var DispatchIfArgs::no_redirect a router sends no Redirect on this interface, and the datagram goes on. RFC 8504 sec
 *                             5.4: "The sending of Redirects SHOULD be disabled by default on routers intended to be
 *                             deployed on core networks." Such a router sets it. It holds for ICMPv4 too
 * @var DispatchIfArgs::index  which interface
 */
typedef struct
{
    embed_u8 *dma;
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
    embed_u8 *ndp;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    embed_u8 *ip4_config;
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    embed_u8 *ip6_config;
#endif
#if IDEMIP_RUNS_DSLITE_IF
    embed_u8 *dslite;
#endif
    embed_u16 vid;
    embed_bool tagged;
    embed_bool no_unreachable;
    embed_bool no_redirect;
#if IDEMIP_ENABLE_IPV4
    embed_bool ignore_echo;
    embed_bool directed_broadcast;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    embed_bool source_routing;
    embed_bool echo_options;
#endif
#if IDEMIP_ENABLE_IPV4 && (IDEMIP_ENABLE_IRDP_ROUTER || IDEMIP_ENABLE_IRDP_HOST)
    embed_bool router_discovery;
#endif
    embed_u8 index;
} DispatchIfArgs;

/**
 * @brief What dispatching one frame takes.
 *
 * @var DispatchInputArgs::frame  the frame from its Destination address on, where the engine left it
 * @var DispatchInputArgs::len    octets readable at @c frame, without the FCS
 * @var DispatchInputArgs::out    where a unit builds a reply, @c out_cap octets, not overlapping
 *                                @c frame. Null when the caller has no transmit buffer this tick,
 *                                which makes a reply BUSY rather than lost.
 * @var DispatchInputArgs::out_cap octets available at @c out
 * @var DispatchInputArgs::now_ms the caller's monotonic millisecond count, which every deadline the
 *                                path stamps is measured from
 * @var DispatchInputArgs::rand   a random word, and the only operand here that is not a fact about
 *                                the frame. One arriving message is answered on a delay this library
 *                                draws rather than at once: RFC 2236 sec 3 sets an IGMP Report timer
 *                                "to a different random value, using the highest clock granularity
 *                                available on the host", so that every member of a queried group on
 *                                a link does not answer in the same instant. @c now_ms cannot stand
 *                                in for it - a monotonic count is the one word on this operand block
 *                                that every host and every tick can predict. A fresh word per tick
 *                                is enough; the draw steps it between memberships itself.
 * @var DispatchInputArgs::desc   the receive descriptor the frame lies in, or
 *                                IDEMIP_DISPATCH_DESC_NONE
 * @var DispatchInputArgs::netif  the interface it arrived on
 * @var DispatchInputArgs::again  true for a frame that the last call for it reported BUSY, so it counts one time. The
 *                                call sets it to false
 * @var DispatchInputArgs::copy   true for the copy of a group datagram that this host sent on @c netif (RFC 1112 sec
 *                                6.2). No link delivered it, so no counter of the interface has it. The call sets it
 *                                to false
 */
typedef struct
{
    const embed_u8 *frame;
    embed_word len;
    embed_u8 *out;
    embed_word out_cap;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_u16 desc;
    embed_u8 netif;
    embed_bool again;
    embed_bool copy;
} DispatchInputArgs;

/**
 * @brief What a TCP entry names.
 *
 * @var DispatchTcpArgs::pcb    the Transmission Control Block, as a find reported it
 * @var DispatchTcpArgs::now_ms the millisecond the call runs at
 */
typedef struct
{
    embed_u16 pcb;
    embed_u32 now_ms;
} DispatchTcpArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var DispatchIo::bind_args   the borrows the path calls into
 * @var DispatchIo::if_args     one interface's ring pair and VLAN membership
 * @var DispatchIo::input_args  the frame a dispatch reads
 * @var DispatchIo::tcp_args    the connection a TCP entry names
 * @var DispatchIo::status      what the call reports: OK, BUSY, or ERR
 * @var DispatchIo::act         the actions above, ORed
 * @var DispatchIo::drop        why the frame went no further
 * @var DispatchIo::pcb_kind    which table @ref DispatchIo::pcb indexes
 * @var DispatchIo::pcb         the pcb a delivery reached, or IDEMIP_DISPATCH_PCB_NONE's zero
 * @var DispatchIo::type        the type code behind whatever tag the frame carried
 * @var DispatchIo::vid         the VLAN ID the frame carried, IDEMIP_DISPATCH_VID_NONE when untagged
 * @var DispatchIo::pcp         its Priority (RFC 6325 sec 4.1.1)
 * @var DispatchIo::tagged      the frame carried a C-Tag
 * @var DispatchIo::last_vid    what an if_get reports: the last VLAN ID a policy drop discarded on
 *                              that interface, IDEMIP_DISPATCH_VID_NONE when none has. A Gauge, so it
 *                              is assigned and never accumulated (RFC 1155 sec 3.2.3.4).
 * @var DispatchIo::frame       the octets that each offset here counts from: the frame of the call, or, for a datagram
 *                              that came in fragments, the whole datagram in this borrow. The next input writes over it
 * @var DispatchIo::ip_off      octets from @ref DispatchIo::frame to the IP header
 * @var DispatchIo::ip_version  4, 6, or 0 when the frame carried neither
 * @var DispatchIo::proto       the RFC 791 sec 3.1 Protocol, or the RFC 8200 sec 4 upper-layer Next
 *                              Header
 * @var DispatchIo::payload_off octets from the frame to the upper-layer header a delivery names
 * @var DispatchIo::payload_len octets of it. For UDP, the ones past the UDP Length are the surplus area of RFC 9868,
 *                              which @c udp_options.read takes. They are no user data
 * @var DispatchIo::udp         with a delivery to a UDP binding that is not UDP-Lite, the datagram from its UDP header,
 * whose Length has the header and the user data. It is in the frame, or, for one that came in UDP fragments, in the
 * reassembler of the binding. The next input can write over it. Null for each other call. A fragment that waits for the
 * others has no action and no drop
 * @var DispatchIo::udp_datagram_options the options of that datagram, RFC 9868 sec 15. Its offsets count from @c udp
 * @var DispatchIo::udp_fragment_options the options of its fragments together, as UdpReassIo::options has them
 * @var DispatchIo::udp_tsval_min the lowest TSval of the fragments, RFC 9868 sec 11.8. Zero for none
 * @var DispatchIo::udp_tsecr_min the lowest TSecr of the fragments. Zero for none
 * @var DispatchIo::out_len     octets a unit built at the caller's @c out. With IDEMIP_DISPATCH_ACT_DROP they are the
 * ICMP error that the drop owes, and its addresses are in IcmpInIo or Icmp6InIo
 * @var DispatchIo::datagram    the reassembler row a completion names
 * @var DispatchIo::desc        the descriptor a retention pinned, or a re-delivery reported
 * @var DispatchIo::netif       the interface the call worked on
 * @var DispatchIo::return_route the route that each reply to this datagram takes (RFC 1122 sec 3.2.1.8 (c)): an Echo
 *                              Reply, a UDP answer, and a TCP reply that no TCB holds. ip4_source_route.write puts it
 *                              in the header. Its count is zero for none. A TCB has its own route, in
 *                              @ref TcpPcbInfo::route
 * @var DispatchIo::label       the RFC 1108 label of the datagram: the one of its option, or the implicit one of the
 *                              interface. Its level is zero on an interface with no parameters
 * @var DispatchIo::tcp_act     what tcp_in decided, the IDEMIP_TCP_IN_ACT_* set unchanged
 * @var DispatchIo::text_seq    the Sequence Number of the first octet a delivery covers
 * @var DispatchIo::text_off    octets from the frame to that octet
 * @var DispatchIo::text_len    octets of segment text the delivery covers
 * @var DispatchIo::acked       octets SND.UNA advanced by
 * @var DispatchIo::reply       the segment tcp_in asked to be sent, or the aggregate an ack flush owes
 * @var DispatchIo::reply_ao    the RFC 5925 parameters to sign @ref DispatchIo::reply with, where no TCB holds the
 *                              connection. It is on for a SYN,ACK with a SYN cookie alone, and its IRS is the
 *                              acknowledgment number less one. The TCB has the parameters of each other reply
 * @var DispatchIo::tcp_icmp_verdict    what an ICMP error does to the TCP connection that it quotes, with
 *                              @ref DispatchIo::pcb as that connection. The Type and the Code stay in the operand
 *                              block of the ICMP unit. For IDEMIP_TCP_ICMP_ABORT, the TCB is in the state that a
 *                              reset gives, and @ref DispatchIo::tcp_act has what the caller does next
 * @var DispatchIo::reopened    the TCB in TIME-WAIT that a SYN took the place of (RFC 6191), IDEMIP_TCP_PCB_NONE for
 *                              none. That connection is gone, and @ref DispatchIo::pcb is the new one. The two can have
 *                              the same index
 * @var DispatchIo::err_ptr     octets from the start of the IP header to the field a drop points at,
 *                              which is what an RFC 4443 sec 3.4 Parameter Problem carries in its
 *                              Pointer. Read only for a drop whose reason names it.
 * @var DispatchIo::fastopen_cookie the RFC 7413 sec 4.1.2 cookie that the SYN,ACK of @ref DispatchIo::reply
 *                              carries in a kind 34 option. A SYN to a listener with FastOpenEnabled
 *                              asked for it, or carried a cookie that is not valid.
 * @var DispatchIo::fastopen_len its octets, 0 where the SYN,ACK carries no Fast Open option
 */
typedef struct
{
    DispatchBindArgs bind_args;
    DispatchIfArgs if_args;
    DispatchInputArgs input_args;
    DispatchTcpArgs tcp_args;

    IdemIpStatus status;
    embed_u32 until_ms;
    embed_u32 act;
    IdemIpDispatchDrop drop;
    IdemIpDispatchPcb pcb_kind;
    embed_u16 pcb;
    embed_u16 type;
    embed_u16 vid;
    embed_u16 last_vid;
    embed_u8 pcp;
    embed_bool tagged;

    const embed_u8 *frame;
    embed_word ip_off;
    embed_word payload_off;
    embed_word payload_len;
    embed_word out_len;
    embed_u8 ip_version;
    embed_u8 proto;
    embed_u8 datagram;
    embed_u8 netif;
    embed_u16 desc;
    embed_u16 err_ptr;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    Ip4SourceRoute return_route;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif

#if IDEMIP_ENABLE_TCP
    embed_u32 tcp_act;
    embed_u32 text_seq;
    embed_u32 acked;
    embed_u16 text_off;
    embed_u16 text_len;
    TcpInReply reply;
#if IDEMIP_ENABLE_TCP_AO
    TcpPcbAo reply_ao;
#endif
#if IDEMIP_ENABLE_TCP_ICMP
    IdemIpTcpIcmpVerdict tcp_icmp_verdict;
#endif
#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
    embed_u16 reopened;
#endif
#endif
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_FASTOPEN
    embed_u8 fastopen_len;
    embed_u8 fastopen_cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
#endif
#if IDEMIP_ENABLE_UDP
    const embed_u8 *udp;
#if IDEMIP_ENABLE_UDP_OPTIONS
    UdpOptions udp_datagram_options;
    UdpOptions udp_fragment_options;
    embed_u32 udp_tsval_min;
    embed_u32 udp_tsecr_min;
#endif
#endif
} DispatchIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The operand block and the context share the
// IDEMIP_DISPATCH_CTX_BYTES ahead of the two tables, so neither table moves when either grows.

#define IDEMIP_DISPATCH_OFF_IO 0u ///< the operand and result block
#define IDEMIP_DISPATCH_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_DISPATCH_OFF_IO + EMBED_SIZEOF(DispatchIo), IDEMIP_ALIGN)
#define IDEMIP_DISPATCH_OFF_IF IDEMIP_DISPATCH_CTX_BYTES ///< IDEMIP_NETIF_COUNT interface rows

/** @brief IDEMIP_TCP_PCBS aggregation rows, one per Transmission Control Block. */
#define IDEMIP_DISPATCH_OFF_PCB (IDEMIP_DISPATCH_OFF_IF + (IDEMIP_NETIF_COUNT << IDEMIP_DISPATCH_IF_ENTRY_SHIFT))

/** @brief The buffer of a datagram that came in fragments, an Ethernet header ahead of it. */
#define IDEMIP_DISPATCH_OFF_WHOLE (IDEMIP_DISPATCH_OFF_PCB + (IDEMIP_TCP_PCBS << IDEMIP_DISPATCH_PCB_ENTRY_SHIFT))

#define IDEMIP_DISPATCH_OFF_END (IDEMIP_DISPATCH_OFF_WHOLE + IDEMIP_DISPATCH_WHOLE_BYTES)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_DISPATCH_IO(w) ((DispatchIo *)(void *)((w) + IDEMIP_DISPATCH_OFF_IO))

/**
 * @brief Frame to EtherType to protocol to pcb.
 *
 *   Dispatch.clear(work);
 *   IDEMIP_DISPATCH_IO(work)->bind_args.stats = stats_mem;
 *   Dispatch.bind(work);
 *   IDEMIP_DISPATCH_IO(work)->if_args.index = 0u;
 *   IDEMIP_DISPATCH_IO(work)->if_args.vid = 100u;
 *   IDEMIP_DISPATCH_IO(work)->if_args.tagged = EMBED_TRUE;
 *   Dispatch.if_bind(work);
 *   IDEMIP_DISPATCH_IO(work)->input_args.frame = frame;
 *   IDEMIP_DISPATCH_IO(work)->input_args.rand = my_random_word;
 *   Dispatch.input(work);
 *   if (IDEMIP_DISPATCH_IO(work)->act & IDEMIP_DISPATCH_ACT_DELIVER) { ... }
 *
 * @c work is IDEMIP_DISPATCH_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the instance, so two
 * receive paths are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. BUSY is only ever "come back and it can work": a reply with no transmit buffer
 * to build into, and an ack flush with nothing owed. A frame that is malformed, addressed elsewhere,
 * or carrying a protocol nothing claims is finished with rather than retried, so it is reported OK
 * with IDEMIP_DISPATCH_ACT_DROP and the counter already bumped; a null borrow, an unbound borrow, an
 * index past a table, and a frame with no octets are ERR.
 *
 * @var DispatchNs::clear       zero the context and both tables, set every row's last discarded VLAN
 *                              ID to IDEMIP_DISPATCH_VID_NONE, and mark the borrow usable. Every
 *                              other entry refuses a borrow this has not run on.
 * @var DispatchNs::bind        take the borrows the receive path calls into
 * @var DispatchNs::if_bind     take one interface's ring pair and its IEEE 802.1Q membership
 * @var DispatchNs::if_get      report one interface's row, its last discarded VLAN ID included
 * @var DispatchNs::input       walk one frame the five RFC 1122 sec 3.1 steps, bumping the MIB
 *                              counter that names each outcome
 * @var DispatchNs::undelivered build the ICMP Destination Unreachable about a datagram of another host whose next hop
 * did not answer: Host Unreachable of RFC 1812 sec 4.3.3.1, or Address Unreachable of RFC 4861 sec 7.2.2. The operands
 * are those of input, with the frame of @ref OutputNs::undelivered
 * @var DispatchNs::time_exceeded build the ICMP Time Exceeded of a reassembly timeout, about the first fragment at
 *                              @ref DispatchInputArgs::frame (RFC 1122 sec 3.3.2, RFC 8200 sec 4.5). It reports
 *                              IDEMIP_DISPATCH_ACT_SEND where a message goes. ERR where the frame has no whole
 *                              datagram
 * @var DispatchNs::udp_next    give the datagram of the last call to the next binding of its group. It changes the
 *                              results of the delivery alone: the action, the drop, the binding, the datagram and its
 *                              options. ERR where the last call had no IDEMIP_DISPATCH_ACT_MORE
 * @var DispatchNs::tcp_deliver take the next held out-of-order segment RCV.NXT has reached, deliver
 *                              it, advance RCV.NXT over it and unpin its descriptor. BUSY when the
 *                              queue holds nothing RCV.NXT has reached, which a later segment
 *                              changes.
 * @var DispatchNs::tcp_ack     take one connection owing the aggregate acknowledgment of RFC 9293
 *                              sec 3.10.7.4 (MUST-58, MUST-59), reported in @ref DispatchIo::reply.
 *                              BUSY when none owes one.
 * @var DispatchNs::wait        report 0 in @ref DispatchIo::until_ms where tcp_ack has work, and
 *                              IDEMIP_TIMEOUT_FOREVER where it has none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const if_bind)(embed_u8 *work);
    void (*const if_get)(embed_u8 *work);
    void (*const input)(embed_u8 *work);
#if IDEMIP_ENABLE_ICMP_ERRORS && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
    void (*const time_exceeded)(embed_u8 *work);
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    void (*const undelivered)(embed_u8 *work);
#endif
#endif
#if IDEMIP_RUNS_UDP_GROUPS
    void (*const udp_next)(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_TCP
    void (*const tcp_deliver)(embed_u8 *work);
    void (*const tcp_ack)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
#endif
} DispatchNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_dispatch_clear(embed_u8 *work);
void idemip_dispatch_bind(embed_u8 *work);
void idemip_dispatch_if_bind(embed_u8 *work);
void idemip_dispatch_if_get(embed_u8 *work);
void idemip_dispatch_input(embed_u8 *work);
#if IDEMIP_ENABLE_ICMP_ERRORS && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
void idemip_dispatch_time_exceeded(embed_u8 *work);
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
void idemip_dispatch_undelivered(embed_u8 *work);
#endif
#endif
#if IDEMIP_RUNS_UDP_GROUPS
void idemip_dispatch_udp_next(embed_u8 *work);
#endif
#if IDEMIP_ENABLE_TCP
void idemip_dispatch_tcp_deliver(embed_u8 *work);
void idemip_dispatch_tcp_ack(embed_u8 *work);
void idemip_dispatch_wait(embed_u8 *work);
#endif

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Dispatch.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE DispatchNs Dispatch EMBED_UNUSED = {
    .clear = idemip_dispatch_clear,
    .bind = idemip_dispatch_bind,
    .if_bind = idemip_dispatch_if_bind,
    .if_get = idemip_dispatch_if_get,
    .input = idemip_dispatch_input,
#if IDEMIP_ENABLE_ICMP_ERRORS && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
    .time_exceeded = idemip_dispatch_time_exceeded,
#if IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_FORWARD
    .undelivered = idemip_dispatch_undelivered,
#endif
#endif
#if IDEMIP_RUNS_UDP_GROUPS
    .udp_next = idemip_dispatch_udp_next,
#endif
#if IDEMIP_ENABLE_TCP
    .tcp_deliver = idemip_dispatch_tcp_deliver,
    .tcp_ack = idemip_dispatch_tcp_ack,
    .wait = idemip_dispatch_wait,
#endif
};
// RFC 6325 sec 4.1.1 reserves 0xFFF, so no membership can ever equal the sentinel.
EMBED_STATIC_ASSERT(IDEMIP_DISPATCH_VID_NONE > IDEMIP_VLAN_VID_LAST,
                    "the sentinel must lie above the usable VLAN ID range (RFC 6325 sec 4.1.1)");

// An interface index and a descriptor index each fit the width the row and the operand block hold.
EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT < IDEMIP_DISPATCH_NETIF_NONE,
                    "IDEMIP_NETIF_COUNT must stay below IDEMIP_DISPATCH_NETIF_NONE: an index is one octet");
EMBED_STATIC_ASSERT(IDEMIP_RX_DESCRIPTORS < IDEMIP_DISPATCH_DESC_NONE,
                    "IDEMIP_RX_DESCRIPTORS must stay below IDEMIP_DISPATCH_DESC_NONE: the sentinel names no "
                    "descriptor");
EMBED_STATIC_ASSERT(IDEMIP_RX_DESCRIPTORS <= 0x100u,
                    "IDEMIP_RX_DESCRIPTORS must fit the low octet of a descriptor handle, which carries the "
                    "ring index; the high octet carries the interface");
EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT < IDEMIP_DISPATCH_NETIF_NONE,
                    "IDEMIP_NETIF_COUNT must fit the high octet of a descriptor handle, below the value "
                    "IDEMIP_DISPATCH_DESC_NONE reserves");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET

#endif // IDEMIP_DISPATCH_H
