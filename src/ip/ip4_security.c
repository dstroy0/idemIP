// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_security.c
 * @brief The security options of IPv4, RFC 1108.
 *
 * Holds nothing.
 */

#include "src/ip/ip4_security.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY

#include "endian/endian.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"

EMBED_BEGIN_DECLS

// The octets of the option: the type, the length, the level, and then the authorities.
#define IP4_SECURITY_OFF_LEN 1u
#define IP4_SECURITY_OFF_LEVEL 2u
#define IP4_SECURITY_OFF_AUTHORITY 3u

// RFC 1108 sec 2.2: "The minimum length of the option is 3 octets, including the Type and Length fields"
#define IP4_SECURITY_LEN_MIN 3u

// RFC 1108 sec 2.4 (a): "The low-order bit (Bit 7) of each octet is encoded as '0' if it is the final octet in the
// field or as '1' if there are additional octets."
#define IP4_SECURITY_MORE 1u
#define IP4_SECURITY_SECOND 0x00FEu

EMBED_STATIC_ASSERT((IDEMIP_IP4_SECURITY_AUTHORITIES & ~0xFEFEu) == 0u,
                    "IDEMIP_IP4_SECURITY_AUTHORITIES has a flag in the low-order bit of an octet (RFC 1108 sec 2.4)");

// The security options of a header.
typedef struct
{
    const embed_u8 *basic; // the Basic Security Option, EMBED_NULL for none
    const embed_u8 *fault; // the option that makes the datagram an error, EMBED_NULL for none
} Ip4SecurityFound;

// The order of RFC 1108 sec 2.3 Table 1, from 1. Zero is a value that the table reserves or does not have.
static embed_u8 ip4_security_rank(embed_u8 level)
{
    switch (level)
    {
    case IDEMIP_IP4_SECURITY_TOP_SECRET:
        return 4u;
    case IDEMIP_IP4_SECURITY_SECRET:
        return 3u;
    case IDEMIP_IP4_SECURITY_CONFIDENTIAL:
        return 2u;
    case IDEMIP_IP4_SECURITY_UNCLASSIFIED:
        return 1u;
    default:
        return 0u;
    }
}

// Each octet that is no option of one octet starts a type and a length. A length that is not possible hides what comes
// behind it, and that can be a label. So the option with that length is a fault.
//
// RFC 1108 sec 2: "This option appears at most once in a datagram." sec 3.6 has an Extended Security Option as an error
// for each Format Code that no RFC defines, and none does.
static Ip4SecurityFound ip4_security_find(const embed_u8 *options, embed_word len)
{
    Ip4SecurityFound found = {.basic = EMBED_NULL, .fault = EMBED_NULL};
    embed_word at = 0u;
    while (at < len && options[at] != (embed_u8)IDEMIP_IP4_OPT_EOL && found.fault == EMBED_NULL)
    {
        const embed_u8 *const option = &options[at];
        if (option[0] == (embed_u8)IDEMIP_IP4_OPT_NOP)
        {
            at++;
            continue;
        }
        const embed_word left = len - at;
        const embed_word option_len = (left < IDEMIP_IP4_OPT_TLV_MIN) ? 0u : option[IP4_SECURITY_OFF_LEN];
        const embed_bool basic = (embed_bool)(option[0] == (embed_u8)IDEMIP_IP4_OPT_SEC);
        if (option_len < IDEMIP_IP4_OPT_TLV_MIN || option_len > left || (basic && found.basic != EMBED_NULL) ||
            option[0] == (embed_u8)IDEMIP_IP4_OPT_ESEC)
        {
            found.fault = option;
        }
        found.basic = (basic && found.basic == EMBED_NULL) ? option : found.basic;
        at += option_len;
    }
    return found;
}

// RFC 1108 sec 2.4 (a) and (b), over the octets behind the level. The first two octets have each flag that a label can
// hold, so a flag of a later one is not assigned.
static embed_bool ip4_security_formed(const embed_u8 *option, Ip4SecurityLabel *label)
{
    const embed_u8 len = option[IP4_SECURITY_OFF_LEN];
    if (len < IP4_SECURITY_LEN_MIN)
    {
        return EMBED_FALSE;
    }
    embed_u32 authority = 0u;
    embed_u32 past = 0u;
    for (embed_u8 at = IP4_SECURITY_OFF_AUTHORITY; at < len; at++)
    {
        const embed_u32 more = option[at] & IP4_SECURITY_MORE;
        const embed_u32 flags = option[at] & IP4_SECURITY_SECOND;
        if (more != ((at + 1u < len) ? IP4_SECURITY_MORE : 0u))
        {
            return EMBED_FALSE;
        }
        authority |= (at == IP4_SECURITY_OFF_AUTHORITY) ? flags << 8 : 0u;
        authority |= (at == IP4_SECURITY_OFF_AUTHORITY + 1u) ? flags : 0u;
        past |= (at > IP4_SECURITY_OFF_AUTHORITY + 1u) ? flags : 0u;
    }
    if (ip4_security_rank(option[IP4_SECURITY_OFF_LEVEL]) == 0u || past != 0u ||
        (authority & ~(embed_u32)IDEMIP_IP4_SECURITY_AUTHORITIES) != 0u)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the flags, which two octets hold
    label->authority = (embed_u16)authority;
    label->level = option[IP4_SECURITY_OFF_LEVEL];
    return EMBED_TRUE;
}

// RFC 1108 sec 2.4 (b): "the symbol '=<' refers to set inclusion when comparing a protection authority flag field to a
// set of such fields."
static embed_bool ip4_security_in_set(const Ip4SecuritySet *set, embed_u32 authority)
{
    embed_bool in = EMBED_FALSE;
    for (embed_u16 i = 0u; i < set->count && !in; i++)
    {
        const embed_u32 all = set->term[i].all;
        in = (embed_bool)((authority & all) == all && (authority & ~(all | set->term[i].any)) == 0u);
    }
    return in;
}

// Whether each authority field that is in one set is in the other. The step goes to the next larger field that has
// assigned flags alone, and from the largest one to zero.
static embed_bool ip4_security_includes(const Ip4SecuritySet *outer, const Ip4SecuritySet *inner)
{
    const embed_u32 assigned = IDEMIP_IP4_SECURITY_AUTHORITIES;
    embed_u32 authority = 0u;
    do
    {
        if (ip4_security_in_set(inner, authority) && !ip4_security_in_set(outer, authority))
        {
            return EMBED_FALSE;
        }
        authority = (authority - assigned) & assigned;
    } while (authority != 0u);
    return EMBED_TRUE;
}

static embed_bool ip4_security_set_ok(const Ip4SecuritySet *set)
{
    return (embed_bool)(set->term != EMBED_NULL || set->count == 0u);
}

// RFC 1108 sec 2.5: "SYSTEM-LEVEL-MAX >= PORT-LEVEL-MAX >= PORT-LEVEL-MIN >= SYSTEM-LEVEL-MIN"
static embed_bool ip4_security_levels_ok(const Ip4SecurityPort *port)
{
    const embed_u8 lowest = ip4_security_rank(port->system->level_min);
    const embed_u8 low = ip4_security_rank(port->level_min);
    const embed_u8 high = ip4_security_rank(port->level_max);
    return (embed_bool)(lowest != 0u && low >= lowest && high >= low &&
                        ip4_security_rank(port->system->level_max) >= high);
}

// RFC 1108 sec 2.5: "SYSTEM-AUTHORITY-IN >= PORT-AUTHORITY-IN and SYSTEM-AUTHORITY-OUT >= PORT-AUTHORITY-OUT"
//
// RFC 1108 sec 2.5: "If this parameter is set to FALSE, then PORT-BSO-REQUIRED-RECEIVE should also be set to FALSE (to
// avoid communication failures resulting from asymmetric labelling constraints)."
embed_bool idemip_ip4_security_port_ok(const Ip4SecurityPort *port)
{
    if (port->system == EMBED_NULL || !ip4_security_set_ok(&port->in) || !ip4_security_set_ok(&port->out) ||
        !ip4_security_set_ok(&port->system->in) || !ip4_security_set_ok(&port->system->out))
    {
        return EMBED_FALSE;
    }
    const Ip4SecurityLabel error = {.authority = port->authority_error, .level = port->level_min};
    if (!ip4_security_levels_ok(port) || !ip4_security_includes(&port->system->in, &port->in) ||
        !ip4_security_includes(&port->system->out, &port->out) || !idemip_ip4_security_may_send(port, &error) ||
        !idemip_ip4_security_may_send(port, &port->implicit))
    {
        return EMBED_FALSE;
    }
    if (port->required_receive)
    {
        return port->required_transmit;
    }
    return ip4_security_in_set(&port->in, port->implicit.authority);
}

// RFC 1108 sec 2.5: "This parameter is meaningful only if PORT-BSO-REQUIRED-RECEIVE = FALSE, otherwise receipt of an
// unlabelled datagram results in an error response."
// RFC 1108 sec 2.5: "indicates whether all datagrams received via this network port must contain a Basic Security
// Option."
// RFC 1108 sec 2.7.1: "the datagram shall be processed as though no Protection Authority Flags were set."
// RFC 1108 sec 2.7.2: "if PORT-BSO-REQUIRED-RECEIVE = TRUE for this port, then any received datagram must contain a
// Basic Security Option and a missing BSO results in an ICMP error response as specified in Section 2.8.1."
IdemIpIp4SecurityKind idemip_ip4_security_read(const Ip4SecurityReadArgs *args)
{
    const Ip4SecurityPort *const port = args->port;
    const Ip4SecurityFound found = ip4_security_find(idemip_ip4_options(args->hdr), idemip_ip4_options_len(args->hdr));
    Ip4SecurityLabel label = {.authority = 0u, .level = 0u};
    *args->label = label;
    if (found.fault != EMBED_NULL || (found.basic != EMBED_NULL && !ip4_security_formed(found.basic, &label)))
    {
        const embed_u8 *const option = (found.fault != EMBED_NULL) ? found.fault : found.basic;
        // Explicit cast narrows an offset that the 60 octets of a header hold
        *args->problem = (embed_u8)(option - args->hdr);
        return IDEMIP_IP4_SECURITY_MALFORMED;
    }
    if (found.basic == EMBED_NULL)
    {
        if (port->required_receive)
        {
            return IDEMIP_IP4_SECURITY_MISSING;
        }
        label = port->implicit;
    }
    *args->label = label;
    const embed_bool in_range = (embed_bool)(ip4_security_rank(port->level_max) >= ip4_security_rank(label.level) &&
                                             ip4_security_in_set(&port->in, label.authority));
    return in_range ? IDEMIP_IP4_SECURITY_OK : IDEMIP_IP4_SECURITY_RANGE;
}

// RFC 1108 sec 2.7.3: "no datagram shall be transmitted with a Basic Security Option the value of which is outside of
// the range for which the system is configured."
embed_bool idemip_ip4_security_may_send(const Ip4SecurityPort *port, const Ip4SecurityLabel *label)
{
    const embed_u8 rank = ip4_security_rank(label->level);
    return (embed_bool)(rank != 0u && ip4_security_rank(port->level_max) >= rank &&
                        rank >= ip4_security_rank(port->level_min) &&
                        (label->authority & ~(embed_u32)IDEMIP_IP4_SECURITY_AUTHORITIES) == 0u &&
                        ip4_security_in_set(&port->out, label->authority));
}

embed_bool idemip_ip4_security_holds(const embed_u8 *options, embed_word len)
{
    const Ip4SecurityFound found = ip4_security_find(options, len);
    return (embed_bool)(found.basic != EMBED_NULL || found.fault != EMBED_NULL);
}

// The octets of the option alone. RFC 1108 sec 2.4 (a): "This field must be a minimally encoded representation, i.e.,
// no trailing all-zero octets should be emitted."
static embed_u8 ip4_security_option_len(const Ip4SecurityLabel *label)
{
    if ((label->authority & IP4_SECURITY_SECOND) != 0u)
    {
        return IP4_SECURITY_LEN_MIN + 2u;
    }
    return (label->authority != 0u) ? IP4_SECURITY_LEN_MIN + 1u : IP4_SECURITY_LEN_MIN;
}

embed_word idemip_ip4_security_len(const Ip4SecurityLabel *label)
{
    return IDEMIP_ROUND_UP((embed_word)ip4_security_option_len(label), 4u);
}

// RFC 1108 sec 2: "Some security systems require this to be the first option if more than one option is carried in the
// IP header"
embed_word idemip_ip4_security_write(embed_u8 *hdr, const Ip4SecurityLabel *label)
{
    const embed_word grown = idemip_ip4_security_len(label);
    const embed_word held = idemip_ip4_options_len(hdr);
    // The sum can pass 65535. Explicit cast changes the width of the options, 40 octets at most.
    const embed_u32 total = idemip_ip4_total_len(hdr) + (embed_u32)grown;
    if (held + grown > IDEMIP_IP4_HDR_MAX - IDEMIP_IPV4_HDR_LEN || total > IDEMIP_IP4_TOTAL_LEN_MAX)
    {
        return 0u;
    }
    embed_u8 *const option = hdr + IDEMIP_IP4_OFF_OPTIONS;
    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = option + grown, .src = option, .bytes = held);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = option, .val = IDEMIP_IP4_OPT_NOP, .bytes = grown);
    const embed_u8 len = ip4_security_option_len(label);
    option[0] = (embed_u8)IDEMIP_IP4_OPT_SEC;
    option[IP4_SECURITY_OFF_LEN] = len;
    option[IP4_SECURITY_OFF_LEVEL] = label->level;
    if (len > IP4_SECURITY_LEN_MIN)
    {
        // Explicit casts narrow each half of the flags to its octet
        const embed_u8 more = (len > IP4_SECURITY_LEN_MIN + 1u) ? IP4_SECURITY_MORE : 0u;
        option[IP4_SECURITY_OFF_AUTHORITY] = (embed_u8)((label->authority >> 8) | more);
        if (more != 0u)
        {
            option[IP4_SECURITY_OFF_AUTHORITY + 1u] = (embed_u8)(label->authority & IP4_SECURITY_SECOND);
        }
    }
    // Explicit casts narrow the two lengths, which the test above holds at 15 words and at 65535 octets
    idemip_ip4_set_ver_ihl(hdr, (embed_u8)((IDEMIP_IPV4_HDR_LEN + held + grown) >> IDEMIP_IP4_IHL_SHIFT));
    idemip_ip4_set_total_len(hdr, (embed_u16)total);
    idemip_ip4_recksum(hdr);
    return grown;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
