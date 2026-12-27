// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pmtu6.c
 * @brief The two answers of pmtu6.h.
 */

#include "src/pmtu/pmtu6.h"

#if IDEMIP_ENABLE_IPV6

#include "src/icmp/icmpv6.h"
#include "src/ip/ipv6.h"

EMBED_BEGIN_DECLS

// RFC 8201 sec 4: "If a node receives a Packet Too Big message reporting a next-hop MTU that is less than the IPv6
// minimum link MTU, it must discard it."
// RFC 8201 sec 4: "A node must not reduce its estimate of the Path MTU below the IPv6 minimum link MTU on receipt of a
// Packet Too Big message."
const uint8_t *idemip_pmtu6_destination(const uint8_t *msg, size_t len)
{
    // RFC 8021 sec 4: "IPv6 nodes should therefore be updated to ignore ICMPv6 PTB error messages" with an MTU below
    // 1280 octets.
    if (msg == NULL || len < IDEMIP_PMTU6_MSG_MIN || idemip_icmp6_type(msg) != (uint8_t)IDEMIP_ICMP6_PACKET_TOO_BIG ||
        idemip_ip6_version(msg + IDEMIP_ICMP6_ERR_HDR_LEN) != (uint8_t)IDEMIP_IP6_VERSION ||
        idemip_icmp6_mtu(msg) < IDEMIP_IPV6_MIN_MTU)
    {
        return NULL;
    }
    const uint8_t *const quote = msg + IDEMIP_ICMP6_ERR_HDR_LEN;
    const size_t quoted = len - IDEMIP_ICMP6_ERR_HDR_LEN;
    uint8_t type = idemip_ip6_next_hdr(quote);
    size_t at = IDEMIP_IP6_OFF_PAYLOAD;
    // The quote can stop in an extension header, and the walk then stops before that header.
    while (idemip_ip6_nh_is_ext(type) && at + IDEMIP_IP6_EXT_UNIT <= quoted)
    {
        const uint8_t *const ext = quote + at;
        // RFC 8200 sec 4.5 has the Fragment header at eight octets, with no Hdr Ext Len.
        const size_t ext_len = (type == IDEMIP_IP6_NH_FRAGMENT) ? IDEMIP_IP6_FRAG_HDR_LEN : idemip_ip6_ext_len(ext);
        if (at + ext_len > quoted)
        {
            break;
        }
        // RFC 8201 sec 5.2: "If Segments Left is greater than zero, the destination address is the last address
        // (Address[n]) in the Routing header."
        if (type == IDEMIP_IP6_NH_ROUTING && ext[IDEMIP_PMTU6_RH_OFF_SEGMENTS_LEFT] != 0u &&
            ext_len >= IDEMIP_IP6_EXT_UNIT + IDEMIP_IP6_ADDR_LEN)
        {
            return ext + ext_len - IDEMIP_IP6_ADDR_LEN;
        }
        type = idemip_ip6_ext_next_hdr(ext);
        at += ext_len;
    }
    return idemip_ip6_dst(quote);
}

// RFC 8201 sec 4: "When a node receives a Packet Too Big message, it must reduce its estimate of the PMTU for the
// relevant path, based on the value of the MTU field in the message."
// RFC 8201 sec 6: "must not raise its estimate of the PMTU based on a Packet Too Big message"
uint16_t idemip_pmtu6_estimate(const uint8_t *msg, uint16_t held)
{
    // RFC 8201 sec 4: "A node must not increase its estimate of the Path MTU in response to the contents of a Packet
    // Too Big message."
    const uint32_t reported = idemip_icmp6_mtu(msg);
    // Explicit cast narrows a value that is below one of 16 bits
    return (reported < held) ? (uint16_t)reported : held;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
