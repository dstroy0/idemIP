// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pmtu6.h
 * @brief What a Packet Too Big says of a path: its destination, and the new estimate (RFC 8201 sec 4 and sec 5.2).
 *
 * This unit holds nothing. The Destination Cache of nd6 has the estimate of each path and the clock that ends it, and
 * @ref OutputNs::icmp6 puts the estimate there.
 */

#ifndef IDEMIP_PMTU6_H
#define IDEMIP_PMTU6_H

#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/**
 * @brief Segments Left of a Routing header (RFC 8200 sec 4.4), from its first octet.
 */
#define IDEMIP_PMTU6_RH_OFF_SEGMENTS_LEFT 3u

/** @brief Octets of a Packet Too Big through the IPv6 header that it quotes. */
#define IDEMIP_PMTU6_MSG_MIN (IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN)

/**
 * @brief The two answers. Each entry is a function of its operands.
 *
 * @var Pmtu6Ns::destination the destination of the path that the message is about, in the message, by the note of
 *                           RFC 8201 sec 5.2 on the Routing header. Null for a message that says nothing of a path:
 *                           one of another type, one with no whole IPv6 header, and one with an MTU below 1280
 *                           (RFC 8021 sec 4, RFC 8201 sec 4)
 * @var Pmtu6Ns::estimate    the new estimate, from @c held, the MTU of the path now. It is never above @c held
 */
typedef struct
{
    const embed_u8 *(*const destination)(const embed_u8 *msg, embed_word len);
    embed_u16 (*const estimate)(const embed_u8 *msg, embed_u16 held);
} Pmtu6Ns;

const embed_u8 *idemip_pmtu6_destination(const embed_u8 *msg, embed_word len);
embed_u16 idemip_pmtu6_estimate(const embed_u8 *msg, embed_u16 held);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE Pmtu6Ns pmtu6 EMBED_UNUSED = {.destination = idemip_pmtu6_destination,
                                                  .estimate = idemip_pmtu6_estimate};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_PMTU6_H
