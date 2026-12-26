// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_packet.c
 * @brief One IPv6 packet of this host, from the operands of a send.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip6_packet.h"

#if IDEMIP_ENABLE_IPV6

#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/flow6.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv6.h"
#include "src/tcp/tcp_defines.h"
#include "src/udp/udp_defines.h"

EMBED_BEGIN_DECLS

// The two ports of TCP, UDP and UDP-Lite, which are the first four octets of each one.
#define IP6_PACKET_PORTS_LEN 4u
#define IP6_PACKET_DST_PORT 2u

// RFC 8200 sec 4: each header has the type of the next one. sec 4.1 has the Hop-by-Hop Options header first alone.
static embed_bool ip6_packet_chain(const Ip6PacketArgs *args)
{
    if (args->ext_len == 0u)
    {
        return EMBED_TRUE;
    }
    if (args->ext == NULL || (args->ext_len & (IDEMIP_IP6_EXT_UNIT - 1u)) != 0u)
    {
        return EMBED_FALSE;
    }
    uint8_t type = args->ext_type;
    size_t at = 0u;
    while (at < args->ext_len)
    {
        const embed_bool late = (embed_bool)(type == IDEMIP_IP6_NH_HOPOPT && at != 0u);
        if (!idemip_ip6_nh_is_ext(type) || type == IDEMIP_IP6_NH_FRAGMENT || late)
        {
            return EMBED_FALSE;
        }
        type = idemip_ip6_ext_next_hdr(args->ext + at);
        at += idemip_ip6_ext_len(args->ext + at);
    }
    return (embed_bool)(at == args->ext_len && type == args->proto);
}

embed_bool idemip_ip6_packet_valid(const Ip6PacketArgs *args)
{
    return (embed_bool)((args->payload != NULL || args->payload_len == 0u) &&
                        args->flow_label <= IDEMIP_IP6_FLOW_MASK && !idemip_ip6_nh_is_ext(args->proto) &&
                        ip6_packet_chain(args));
}

static embed_bool ip6_packet_has_ports(uint8_t proto)
{
    return (embed_bool)(proto == IDEMIP_IP6_NH_TCP || proto == IDEMIP_IP6_NH_UDP || proto == IDEMIP_UDPLITE_PROTO);
}

uint16_t idemip_ip6_packet_upper_len(const Ip6PacketArgs *args)
{
    uint16_t len = 0u;
    if (args->proto == IDEMIP_IP6_NH_ICMPV6)
    {
        len = (uint16_t)IDEMIP_ICMP6_ERR_HDR_LEN;
    }
    else if (args->proto == IDEMIP_IP6_NH_TCP)
    {
        // RFC 9293 sec 3.1 has the Data Offset in words of four octets, in the high half of its octet.
        // Explicit cast narrows a length that is 60 at most
        len = (args->payload_len > IDEMIP_TCP_OFF_OFFS_FLAGS)
                  ? (uint16_t)((args->payload[IDEMIP_TCP_OFF_OFFS_FLAGS] >> 4) << 2)
                  : args->payload_len;
    }
    else if (ip6_packet_has_ports(args->proto))
    {
        len = (uint16_t)IDEMIP_UDP_HDR_LEN;
    }
    return (len < args->payload_len) ? len : args->payload_len;
}

// RFC 6437 sec 3 has one label for the packets of a flow. A flow with no ports is the two addresses and the protocol.
static uint32_t ip6_packet_label(const Ip6PacketArgs *args)
{
    if (args->flow_label != 0u || args->flow6 == NULL)
    {
        return args->flow_label;
    }
    const embed_bool ports =
        (embed_bool)(ip6_packet_has_ports(args->proto) && args->payload_len >= IP6_PACKET_PORTS_LEN);
    Flow6Io *const flow = IDEMIP_FLOW6_IO(args->flow6);
    // Explicit cast narrows the read to its width.
    flow->label_args = (Flow6LabelArgs){
        .dst = args->dst,
        .src = args->src,
        .dst_port = ports ? (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                 .src = args->payload + IP6_PACKET_DST_PORT, .width = MMGR_ENDIAN_16)
                          : 0u,
        .src_port =
            ports ? (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = args->payload, .width = MMGR_ENDIAN_16)
                  : 0u,
        .protocol = args->proto};
    Flow6.label(args->flow6);
    return flow->label;
}

void idemip_ip6_packet_build(const Ip6PacketArgs *args, uint8_t *out)
{
    // Explicit cast narrows the length, which the buffer of the caller bounds under 65536
    const IdemIpIp6BuildArgs header = {.src = args->src,
                                       .dst = args->dst,
                                       .flow_label = ip6_packet_label(args),
                                       .payload_len = (uint16_t)((uint32_t)args->ext_len + args->payload_len),
                                       .traffic_class = args->traffic_class,
                                       .next_hdr = (args->ext_len != 0u) ? args->ext_type : args->proto,
                                       .hop_limit = args->hop_limit};
    idemip_ip6_build(out, &header);
    uint8_t *const behind = out + IDEMIP_IPV6_HDR_LEN;
    if (args->ext_len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = behind, .src = args->ext, .bytes = args->ext_len);
    }
    if (args->payload_len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = behind + args->ext_len, .src = args->payload,
                   .bytes = args->payload_len);
    }
}

// An ICMPv6 message that is in its packet but for the checksum, and the header of the packet before it.
static size_t ip6_packet_seal(uint8_t *packet, const uint8_t *src, const uint8_t *dst, size_t len, uint8_t hop_limit)
{
    uint8_t *const message = packet + IDEMIP_IPV6_HDR_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(message, len, src, dst), .width = MMGR_ENDIAN_16);
    // Explicit cast narrows the length of a message that is in one packet of 1280 octets
    const IdemIpIp6BuildArgs header = {
        .src = src, .dst = dst, .payload_len = (uint16_t)len, .next_hdr = IDEMIP_IP6_NH_ICMPV6, .hop_limit = hop_limit};
    idemip_ip6_build(packet, &header);
    return IDEMIP_IPV6_HDR_LEN + len;
}

// RFC 4443 sec 2.4 (e.1) and (e.2): no error message is about an ICMPv6 error message or a Redirect.
static embed_bool ip6_packet_owes(const uint8_t *packet, size_t len)
{
    const IdemIpIp6Chain chain = idemip_ip6_walk(packet, len);
    if (chain.next_hdr != IDEMIP_IP6_NH_ICMPV6 || chain.offset >= len)
    {
        return EMBED_TRUE;
    }
    const uint8_t *const message = packet + chain.offset;
    return (embed_bool)(idemip_icmp6_is_informational(message) &&
                        idemip_icmp6_type(message) != (uint8_t)IDEMIP_ICMP6_REDIRECT);
}

embed_bool idemip_ip6_packet_unreachable(uint8_t *packet, size_t len)
{
    if (!ip6_packet_owes(packet, len))
    {
        return EMBED_FALSE;
    }
    uint8_t host[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = host, .src = idemip_ip6_src(packet), .bytes = IDEMIP_IP6_ADDR_LEN);
    const size_t quoted = idemip_icmp6_err_quote_len(len);
    uint8_t *const message = packet + IDEMIP_IPV6_HDR_LEN;
    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = message + IDEMIP_ICMP6_ERR_HDR_LEN, .src = packet, .bytes = quoted);
    idemip_icmp6_hdr_write(message, (uint8_t)IDEMIP_ICMP6_DEST_UNREACHABLE, (uint8_t)IDEMIP_ICMP6_DU_ADDR_UNREACH);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + IDEMIP_ICMP6_OFF_UNUSED, .val = 0u,
               .width = MMGR_ENDIAN_32);
    (void)ip6_packet_seal(packet, host, host, IDEMIP_ICMP6_ERR_HDR_LEN + quoted, (uint8_t)IDEMIP_IP_DEFAULT_TTL);
    return EMBED_TRUE;
}

// RFC 4861 sec 4.3: "Otherwise, on link layers that have addresses this option MUST be included in multicast
// solicitations and SHOULD be included in unicast solicitations."
//
// RFC 4861 sec 7.2.2: "If the solicitation is being sent to a solicited-node multicast address, the sender MUST include
// its link-layer address (if it has one) as a Source Link-Layer Address option."
// RFC 4861 sec 7.2.2: "Otherwise, the sender SHOULD include its link-layer address (if it has one) as a Source
// Link-Layer Address option."
size_t idemip_ip6_packet_solicitation(uint8_t *out, const uint8_t *src, const uint8_t *target, const uint8_t *hwaddr,
                                      embed_bool probe)
{
    uint8_t group[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(group, target);
    const size_t len = idemip_icmp6_neighbor_solicit_build(out + IDEMIP_IPV6_HDR_LEN, target, hwaddr);
    return ip6_packet_seal(out, src, probe ? target : group, len, IDEMIP_ICMP6_ND_HOP_LIMIT);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
