// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip6_options.c
 * @brief The limits of RFC 8504 sec 5.3, over each options header of a packet.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/ip/ip6_options.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_OPTION_LIMITS

EMBED_BEGIN_DECLS

// One options header.
typedef struct
{
    const embed_u8 *header;
    embed_word len;
    embed_bool hop_by_hop;
} Ip6OptionsHeader;

// Whether a number is over a limit, and 0 is no limit.
//
// RFC 8504 sec 5.3: "If a packet is received and the number of destination or hop-by-hop options exceeds the limit,
// then the packet SHOULD be silently discarded."
static embed_bool ip6_options_past(embed_word number, embed_word limit)
{
    return (embed_bool)(limit != 0u && number > limit);
}

// RFC 8504 sec 5.3: "If a packet with unknown options is received and the host is configured to disallow them, then the
// packet SHOULD be silently discarded."
static embed_bool ip6_options_known(const embed_u8 *option, embed_bool hop_by_hop)
{
    return (embed_bool)(hop_by_hop && option[IDEMIP_IP6_OPT_OFF_TYPE] == IDEMIP_IP6_OPT_ROUTER_ALERT &&
                        option[IDEMIP_IP6_OPT_OFF_LEN] == IDEMIP_IP6_OPT_ROUTER_ALERT_LEN);
}

// The walk of the chain tests the options up to the first one that the node refuses, so each option here gets its
// bounds again. One that runs past the header ends the test.
//
// RFC 8504 sec 5.3: "Hop Options extension header exceeds the length limit, then the packet SHOULD be silently
// discarded."
// RFC 8504 sec 5.3: "This SHOULD be configurable where the default is to accept unknown options and process them per
// [RFC8200]."
// RFC 8504 sec 5.3: "the maximum number SHOULD be configurable, and the default value SHOULD be set to 8."
// RFC 8504 sec 5.3: "This value SHOULD be configurable, and the default is to accept options of any length."
static embed_bool ip6_options_header_over(const Ip6OptionsHeader *of, const Ip6OptionLimits *limits)
{
    embed_word at = 2u;
    embed_word pad1 = 0u;
    embed_word count = 0u;
    embed_bool over = ip6_options_past(of->len, limits->header_max);
    while (at < of->len && !over)
    {
        const embed_u8 *const option = of->header + at;
        if (option[IDEMIP_IP6_OPT_OFF_TYPE] == IDEMIP_IP6_OPT_PAD1)
        {
            pad1++;
            at++;
            over = ip6_options_past(pad1, limits->pad1_max);
            continue;
        }
        const embed_word left = of->len - at;
        if (left < 2u || idemip_ip6_opt_len(option) > left)
        {
            break;
        }
        pad1 = 0u;
        if (option[IDEMIP_IP6_OPT_OFF_TYPE] == IDEMIP_IP6_OPT_PADN)
        {
            over = ip6_options_past(idemip_ip6_opt_len(option), limits->padn_max);
        }
        else
        {
            count++;
            over = (embed_bool)(ip6_options_past(count, limits->count_max) ||
                                (limits->known_only && !ip6_options_known(option, of->hop_by_hop)));
        }
        at += idemip_ip6_opt_len(option);
    }
    return over;
}

// The walk of the chain gave each header its bounds, so the steps are the same ones. They end where the walk ended, and
// the octets behind a Fragment header with an offset are not a header (RFC 8200 sec 4.5).
//
// RFC 8504 sec 5.3: "if padding of 8 or more bytes is required, then the PADN option SHOULD be used."
// RFC 8504 sec 5.3: "if a PADN option is present that has a length greater than 7, the packet SHOULD be silently
// discarded."
embed_bool idemip_ip6_options_over(const embed_u8 *packet, const IdemIpIp6Chain *chain, const Ip6OptionLimits *limits)
{
    embed_u8 type = idemip_ip6_next_hdr(packet);
    embed_word at = IDEMIP_IPV6_HDR_LEN;
    embed_bool over = EMBED_FALSE;
    while (at < chain->offset && !over)
    {
        const embed_u8 *const header = packet + at;
        const embed_word len = (type == IDEMIP_IP6_NH_FRAGMENT) ? IDEMIP_IP6_FRAG_HDR_LEN : idemip_ip6_ext_len(header);
        if (type == IDEMIP_IP6_NH_HOPOPT || type == IDEMIP_IP6_NH_DSTOPTS)
        {
            const Ip6OptionsHeader of = {
                .header = header, .len = len, .hop_by_hop = (embed_bool)(type == IDEMIP_IP6_NH_HOPOPT)};
            over = ip6_options_header_over(&of, limits);
        }
        type = idemip_ip6_ext_next_hdr(header);
        at += len;
    }
    return over;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP6_OPTION_LIMITS
