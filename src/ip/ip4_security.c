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
    const uint8_t *basic; // the Basic Security Option, NULL for none
    const uint8_t *fault; // the option that makes the datagram an error, NULL for none
} Ip4SecurityFound;

// The order of RFC 1108 sec 2.3 Table 1, from 1. Zero is a value that the table reserves or does not have.
static uint8_t ip4_security_rank(uint8_t level)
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
static Ip4SecurityFound ip4_security_find(const uint8_t *options, size_t len)
{
    Ip4SecurityFound found = {.basic = NULL, .fault = NULL};
    size_t at = 0u;
    while (at < len && options[at] != (uint8_t)IDEMIP_IP4_OPT_EOL && found.fault == NULL)
    {
        const uint8_t *const option = &options[at];
        if (option[0] == (uint8_t)IDEMIP_IP4_OPT_NOP)
        {
            at++;
            continue;
        }
        const size_t left = len - at;
        const size_t option_len = (left < IDEMIP_IP4_OPT_TLV_MIN) ? 0u : option[IP4_SECURITY_OFF_LEN];
        const embed_bool basic = (embed_bool)(option[0] == (uint8_t)IDEMIP_IP4_OPT_SEC);
        if (option_len < IDEMIP_IP4_OPT_TLV_MIN || option_len > left || (basic && found.basic != NULL) ||
            option[0] == (uint8_t)IDEMIP_IP4_OPT_ESEC)
        {
            found.fault = option;
        }
        found.basic = (basic && found.basic == NULL) ? option : found.basic;
        at += option_len;
    }
    return found;
}

// RFC 1108 sec 2.4 (a) and (b), over the octets behind the level. The first two octets have each flag that a label can
// hold, so a flag of a later one is not assigned.
static embed_bool ip4_security_formed(const uint8_t *option, Ip4SecurityLabel *label)
{
    const uint8_t len = option[IP4_SECURITY_OFF_LEN];
    if (len < IP4_SECURITY_LEN_MIN)
    {
        return EMBED_FALSE;
    }
    uint32_t authority = 0u;
    uint32_t past = 0u;
    for (uint8_t at = IP4_SECURITY_OFF_AUTHORITY; at < len; at++)
    {
        const uint32_t more = option[at] & IP4_SECURITY_MORE;
        const uint32_t flags = option[at] & IP4_SECURITY_SECOND;
        if (more != ((at + 1u < len) ? IP4_SECURITY_MORE : 0u))
        {
            return EMBED_FALSE;
        }
        authority |= (at == IP4_SECURITY_OFF_AUTHORITY) ? flags << 8 : 0u;
        authority |= (at == IP4_SECURITY_OFF_AUTHORITY + 1u) ? flags : 0u;
        past |= (at > IP4_SECURITY_OFF_AUTHORITY + 1u) ? flags : 0u;
    }
    if (ip4_security_rank(option[IP4_SECURITY_OFF_LEVEL]) == 0u || past != 0u ||
        (authority & ~(uint32_t)IDEMIP_IP4_SECURITY_AUTHORITIES) != 0u)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the flags, which two octets hold
    label->authority = (uint16_t)authority;
    label->level = option[IP4_SECURITY_OFF_LEVEL];
    return EMBED_TRUE;
}

// RFC 1108 sec 2.4 (b): "the symbol '=<' refers to set inclusion when comparing a protection authority flag field to a
// set of such fields."
static embed_bool ip4_security_in_set(const Ip4SecuritySet *set, uint32_t authority)
{
    embed_bool in = EMBED_FALSE;
    for (uint16_t i = 0u; i < set->count && !in; i++)
    {
        const uint32_t all = set->term[i].all;
        in = (embed_bool)((authority & all) == all && (authority & ~(all | set->term[i].any)) == 0u);
    }
    return in;
}

// Whether each authority field that is in one set is in the other. The step goes to the next larger field that has
// assigned flags alone, and from the largest one to zero.
static embed_bool ip4_security_includes(const Ip4SecuritySet *outer, const Ip4SecuritySet *inner)
{
    const uint32_t assigned = IDEMIP_IP4_SECURITY_AUTHORITIES;
    uint32_t authority = 0u;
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
    return (embed_bool)(set->term != NULL || set->count == 0u);
}

// RFC 1108 sec 2.5: "SYSTEM-LEVEL-MAX >= PORT-LEVEL-MAX >= PORT-LEVEL-MIN >= SYSTEM-LEVEL-MIN"
static embed_bool ip4_security_levels_ok(const Ip4SecurityPort *port)
{
    const uint8_t lowest = ip4_security_rank(port->system->level_min);
    const uint8_t low = ip4_security_rank(port->level_min);
    const uint8_t high = ip4_security_rank(port->level_max);
    return (embed_bool)(lowest != 0u && low >= lowest && high >= low &&
                        ip4_security_rank(port->system->level_max) >= high);
}

// RFC 1108 sec 2.5: "SYSTEM-AUTHORITY-IN >= PORT-AUTHORITY-IN and SYSTEM-AUTHORITY-OUT >= PORT-AUTHORITY-OUT"
//
// RFC 1108 sec 2.5: "If this parameter is set to FALSE, then PORT-BSO-REQUIRED-RECEIVE should also be set to FALSE (to
// avoid communication failures resulting from asymmetric labelling constraints)."
embed_bool idemip_ip4_security_port_ok(const Ip4SecurityPort *port)
{
    if (port->system == NULL || !ip4_security_set_ok(&port->in) || !ip4_security_set_ok(&port->out) ||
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
    if (found.fault != NULL || (found.basic != NULL && !ip4_security_formed(found.basic, &label)))
    {
        const uint8_t *const option = (found.fault != NULL) ? found.fault : found.basic;
        // Explicit cast narrows an offset that the 60 octets of a header hold
        *args->problem = (uint8_t)(option - args->hdr);
        return IDEMIP_IP4_SECURITY_MALFORMED;
    }
    if (found.basic == NULL)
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
    const uint8_t rank = ip4_security_rank(label->level);
    return (embed_bool)(rank != 0u && ip4_security_rank(port->level_max) >= rank &&
                        rank >= ip4_security_rank(port->level_min) &&
                        (label->authority & ~(uint32_t)IDEMIP_IP4_SECURITY_AUTHORITIES) == 0u &&
                        ip4_security_in_set(&port->out, label->authority));
}

embed_bool idemip_ip4_security_holds(const uint8_t *options, size_t len)
{
    const Ip4SecurityFound found = ip4_security_find(options, len);
    return (embed_bool)(found.basic != NULL || found.fault != NULL);
}

// The octets of the option alone. RFC 1108 sec 2.4 (a): "This field must be a minimally encoded representation, i.e.,
// no trailing all-zero octets should be emitted."
static uint8_t ip4_security_option_len(const Ip4SecurityLabel *label)
{
    if ((label->authority & IP4_SECURITY_SECOND) != 0u)
    {
        return IP4_SECURITY_LEN_MIN + 2u;
    }
    return (label->authority != 0u) ? IP4_SECURITY_LEN_MIN + 1u : IP4_SECURITY_LEN_MIN;
}

size_t idemip_ip4_security_len(const Ip4SecurityLabel *label)
{
    return IDEMIP_ROUND_UP((size_t)ip4_security_option_len(label), 4u);
}

// RFC 1108 sec 2: "Some security systems require this to be the first option if more than one option is carried in the
// IP header"
size_t idemip_ip4_security_write(uint8_t *hdr, const Ip4SecurityLabel *label)
{
    const size_t grown = idemip_ip4_security_len(label);
    const size_t held = idemip_ip4_options_len(hdr);
    const size_t total = (size_t)idemip_ip4_total_len(hdr) + grown;
    if (held + grown > IDEMIP_IP4_HDR_MAX - IDEMIP_IPV4_HDR_LEN || total > IDEMIP_IP4_TOTAL_LEN_MAX)
    {
        return 0u;
    }
    uint8_t *const option = hdr + IDEMIP_IP4_OFF_OPTIONS;
    EMBED_CALL(memor.move_up, MemoriaCfg, .dst = option + grown, .src = option, .bytes = held);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = option, .val = IDEMIP_IP4_OPT_NOP, .bytes = grown);
    const uint8_t len = ip4_security_option_len(label);
    option[0] = (uint8_t)IDEMIP_IP4_OPT_SEC;
    option[IP4_SECURITY_OFF_LEN] = len;
    option[IP4_SECURITY_OFF_LEVEL] = label->level;
    if (len > IP4_SECURITY_LEN_MIN)
    {
        // Explicit casts narrow each half of the flags to its octet
        const uint8_t more = (len > IP4_SECURITY_LEN_MIN + 1u) ? IP4_SECURITY_MORE : 0u;
        option[IP4_SECURITY_OFF_AUTHORITY] = (uint8_t)((label->authority >> 8) | more);
        if (more != 0u)
        {
            option[IP4_SECURITY_OFF_AUTHORITY + 1u] = (uint8_t)(label->authority & IP4_SECURITY_SECOND);
        }
    }
    // Explicit casts narrow the two lengths, which the test above holds at 15 words and at 65535 octets
    idemip_ip4_set_ver_ihl(hdr, (uint8_t)((IDEMIP_IPV4_HDR_LEN + held + grown) >> IDEMIP_IP4_IHL_SHIFT));
    idemip_ip4_set_total_len(hdr, (uint16_t)total);
    idemip_ip4_recksum(hdr);
    return grown;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
