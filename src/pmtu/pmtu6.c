// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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
const embed_u8 *idemip_pmtu6_destination(const embed_u8 *msg, embed_word len)
{
    // RFC 8021 sec 4: "IPv6 nodes should therefore be updated to ignore ICMPv6 PTB error messages" with an MTU below
    // 1280 octets.
    if (msg == EMBED_NULL || len < IDEMIP_PMTU6_MSG_MIN ||
        idemip_icmp6_type(msg) != (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG ||
        idemip_ip6_version(msg + IDEMIP_ICMP6_ERR_HDR_LEN) != (embed_u8)IDEMIP_IP6_VERSION ||
        idemip_icmp6_mtu(msg) < IDEMIP_IPV6_MIN_MTU)
    {
        return EMBED_NULL;
    }
    const embed_u8 *const quote = msg + IDEMIP_ICMP6_ERR_HDR_LEN;
    // Explicit cast narrows the quote: the test above has the header in the message.
    const embed_word quoted = (embed_word)(len - IDEMIP_ICMP6_ERR_HDR_LEN);
    embed_u8 type = idemip_ip6_next_hdr(quote);
    embed_word at = IDEMIP_IP6_OFF_PAYLOAD;
    // The quote can stop in an extension header, and the walk then stops before that header.
    while (idemip_ip6_nh_is_ext(type) && at + IDEMIP_IP6_EXT_UNIT <= quoted)
    {
        const embed_u8 *const ext = quote + at;
        // RFC 8200 sec 4.5 has the Fragment header at eight octets, with no Hdr Ext Len.
        const embed_word ext_len = (type == IDEMIP_IP6_NH_FRAGMENT) ? IDEMIP_IP6_FRAG_HDR_LEN : idemip_ip6_ext_len(ext);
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
embed_u16 idemip_pmtu6_estimate(const embed_u8 *msg, embed_u16 held)
{
    // RFC 8201 sec 4: "A node must not increase its estimate of the Path MTU in response to the contents of a Packet
    // Too Big message."
    const embed_u32 reported = idemip_icmp6_mtu(msg);
    // Explicit cast narrows a value that is below one of 16 bits
    return (reported < held) ? (embed_u16)reported : held;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
