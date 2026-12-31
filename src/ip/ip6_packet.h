// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_packet.h
 * @brief One IPv6 packet of this host: the header, the extension headers and the payload, in that order.
 *
 * RFC 8200 sec 3 has the header and sec 4 the extension headers. RFC 6437 sec 3 has the Flow Label.
 *
 * This unit holds nothing. The caller has the source address and the hop limit from the path.
 */

#ifndef IDEMIP_IP6_PACKET_H
#define IDEMIP_IP6_PACKET_H

#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/**
 * @brief What makes a packet.
 *
 * @var Ip6PacketArgs::payload       the upper-layer header and its data
 * @var Ip6PacketArgs::ext           the extension headers, a multiple of eight octets. The last one names @c proto
 * @var Ip6PacketArgs::src           the source address, unread by valid
 * @var Ip6PacketArgs::dst           the destination address, unread by valid
 * @var Ip6PacketArgs::flow6         the RFC 6437 unit that label reads, or null
 * @var Ip6PacketArgs::flow_label    the Flow Label that build writes. label gives a value other than 0 back
 * @var Ip6PacketArgs::payload_len   octets of @c payload
 * @var Ip6PacketArgs::ext_len       octets of @c ext
 * @var Ip6PacketArgs::ext_type      the type of the first extension header, unread with no @c ext_len
 * @var Ip6PacketArgs::proto         the upper-layer protocol
 * @var Ip6PacketArgs::traffic_class the Traffic Class
 * @var Ip6PacketArgs::hop_limit     the Hop Limit
 */
typedef struct
{
    const embed_u8 *payload;
    const embed_u8 *ext;
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_u8 *flow6;
    embed_u32 flow_label;
    embed_u16 payload_len;
    embed_u8 ext_len;
    embed_u8 ext_type;
    embed_u8 proto;
    embed_u8 traffic_class;
    embed_u8 hop_limit;
} Ip6PacketArgs;

/**
 * @brief The packet. Each entry is a function of its operands.
 *
 * @var Ip6PacketNs::valid     whether the operands make a packet that a receiver can walk. A Fragment header is not one
 *                             of them, because the send path writes it
 * @var Ip6PacketNs::upper_len octets of the upper-layer header, 0 for a layer that this unit does not know. That
 *                             header is in the first fragment (RFC 7112 sec 5)
 * @var Ip6PacketNs::label     the Flow Label of the packet: the one of the caller, or the one that @c flow6 has for the
 *                             flow. It hashes the flow, so the send path calls it ahead of build
 * @var Ip6PacketNs::build     the packet of valid operands, at @c out. It is IDEMIP_IPV6_HDR_LEN octets longer than the
 *                             extension headers and the payload
 * @var Ip6PacketNs::unreachable the Destination Unreachable of a packet of this host that no neighbor took, over the
 *                             packet itself and to its source (RFC 4861 sec 7.2.2, RFC 4443 sec 3.1). The packet has
 *                             room for IDEMIP_IPV6_MIN_MTU octets. False for one that owes no message
 * @var Ip6PacketNs::solicitation a Neighbor Solicitation about @c target with @c hwaddr as its Source Link-Layer
 * Address (RFC 4861 sec 4.3), and the length of its packet. It goes to the target with @c probe, and else to the
 * solicited-node group of the target
 */
typedef struct
{
    embed_bool (*const valid)(const Ip6PacketArgs *args);
    embed_u16 (*const upper_len)(const Ip6PacketArgs *args);
    embed_u32 (*const label)(const Ip6PacketArgs *args);
    void (*const build)(const Ip6PacketArgs *args, embed_u8 *out);
    embed_bool (*const unreachable)(embed_u8 *packet, embed_word len);
    embed_word (*const solicitation)(embed_u8 *out, const embed_u8 *src, const embed_u8 *target, const embed_u8 *hwaddr,
                                     embed_bool probe);
} Ip6PacketNs;

embed_bool idemip_ip6_packet_valid(const Ip6PacketArgs *args);
embed_u16 idemip_ip6_packet_upper_len(const Ip6PacketArgs *args);
embed_u32 idemip_ip6_packet_label(const Ip6PacketArgs *args);
void idemip_ip6_packet_build(const Ip6PacketArgs *args, embed_u8 *out);
embed_bool idemip_ip6_packet_unreachable(embed_u8 *packet, embed_word len);
embed_word idemip_ip6_packet_solicitation(embed_u8 *out, const embed_u8 *src, const embed_u8 *target,
                                          const embed_u8 *hwaddr, embed_bool probe);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip6PacketNs ip6_packet EMBED_UNUSED = {.valid = idemip_ip6_packet_valid,
                                                           .upper_len = idemip_ip6_packet_upper_len,
                                                           .label = idemip_ip6_packet_label,
                                                           .build = idemip_ip6_packet_build,
                                                           .unreachable = idemip_ip6_packet_unreachable,
                                                           .solicitation = idemip_ip6_packet_solicitation};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_IP6_PACKET_H
