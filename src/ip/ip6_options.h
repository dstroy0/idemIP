// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_options.h
 * @brief The limits of a host on the options of a packet, RFC 8504 sec 5.3.
 *
 * The section has a host "place limits on the number and sizes of extension headers and options it is willing to
 * process", because a long chain of them can be a denial of service. dispatch applies the limits of the build to each
 * IPv6 packet that this node is the destination of. A packet that goes on to another node has none.
 */

#ifndef IDEMIP_IP6_OPTIONS_H
#define IDEMIP_IP6_OPTIONS_H

#include "src/ip/ipv6.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_OPTION_LIMITS

EMBED_BEGIN_DECLS

/**
 * @brief The limits on one Hop-by-Hop Options or Destination Options header. A zero in a member is no limit.
 *
 * @var Ip6OptionLimits::header_max the octets of the header
 * @var Ip6OptionLimits::pad1_max   the Pad1 options in a row
 * @var Ip6OptionLimits::padn_max   the octets of one PadN option, with its type and its length
 * @var Ip6OptionLimits::count_max  the options that are not padding
 * @var Ip6OptionLimits::known_only an option that this node does not know is over the limit. The node knows the Router
 * Alert of RFC 2711 in a Hop-by-Hop Options header
 */
typedef struct
{
    embed_u16 header_max;
    embed_u8 pad1_max;
    embed_u8 padn_max;
    embed_u8 count_max;
    embed_bool known_only;
} Ip6OptionLimits;

/**
 * @brief The test of a packet.
 *
 * @var Ip6OptionsNs::over whether a header of the chain is over a limit. @p packet starts at the IPv6 header, and @p
 * chain is what @ref idemip_ip6_walk reported for it, with @c ok true
 */
typedef struct
{
    embed_bool (*over)(const embed_u8 *packet, const IdemIpIp6Chain *chain, const Ip6OptionLimits *limits);
} Ip6OptionsNs;
EMBED_TABLE_LAYOUT(Ip6OptionsNs, over);

embed_bool idemip_ip6_options_over(const embed_u8 *packet, const IdemIpIp6Chain *chain, const Ip6OptionLimits *limits);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE Ip6OptionsNs ip6_options EMBED_UNUSED = {.over = idemip_ip6_options_over};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_OPTION_LIMITS

#endif // IDEMIP_IP6_OPTIONS_H
