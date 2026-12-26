// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_source_route.c
 * @brief The source route options of RFC 791 sec 3.1, by the rules of RFC 1122 sec 3.2.1.8 (c) and the tests of RFC
 * 6274 sec 3.13.2.3.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_source_route.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

// The octets of the option: the type, the length, the pointer, and then the route data.
#define IP4_SOURCE_ROUTE_OFF_LEN 1u
#define IP4_SOURCE_ROUTE_OFF_PTR 2u
#define IP4_SOURCE_ROUTE_OFF_DATA 3u

// RFC 791 sec 3.1: "The pointer is relative to this option, and the smallest legal value for the pointer is 4."
#define IP4_SOURCE_ROUTE_PTR_MIN 4u

EMBED_STATIC_ASSERT(IDEMIP_IP4_ROUTE_BYTES(IDEMIP_IP4_ROUTE_HOPS) == IDEMIP_IP4_HDR_MAX - IDEMIP_IPV4_HDR_LEN,
                    "the longest route must fill the option area of RFC 791 sec 3.1");

// The source route options of a header.
typedef struct
{
    const uint8_t *option; // the first one, NULL for none
    const uint8_t *last;   // the last one, NULL for none
    uint8_t count;         // how many there are, of the two types together
} Ip4SourceRouteFound;

// Each option is one step, and one that has no meaning here is a step alone, as RFC 9293 MUST-50 has it for TCP. An
// option whose length is not possible ends the walk, because the next one cannot be found.
static Ip4SourceRouteFound ip4_source_route_find(const uint8_t *hdr)
{
    const uint8_t *const options = idemip_ip4_options(hdr);
    const size_t len = idemip_ip4_options_len(hdr);
    Ip4SourceRouteFound found;
    mmgr_buf_zero(&found, sizeof found);
    size_t at = 0u;
    while (at < len && options[at] != (uint8_t)IDEMIP_IP4_OPT_EOL)
    {
        if (options[at] == (uint8_t)IDEMIP_IP4_OPT_NOP)
        {
            at++;
            continue;
        }
        if (len - at < IDEMIP_IP4_OPT_TLV_MIN)
        {
            break;
        }
        const size_t option_len = options[at + IP4_SOURCE_ROUTE_OFF_LEN];
        if (option_len < IDEMIP_IP4_OPT_TLV_MIN || option_len > len - at)
        {
            break;
        }
        if (options[at] == (uint8_t)IDEMIP_IP4_OPT_LSRR || options[at] == (uint8_t)IDEMIP_IP4_OPT_SSRR)
        {
            found.option = (found.option == NULL) ? &options[at] : found.option;
            found.last = &options[at];
            found.count++;
        }
        at += option_len;
    }
    return found;
}

// RFC 6274 sec 3.13.2.3 has three tests: "LSRR.Length % 4 == 3", "LSRR.Pointer >= 4" and "LSRR.Pointer % 4 == 0". The
// first one goes first, because an option of two octets has no pointer.
static embed_bool ip4_source_route_formed(const uint8_t *option)
{
    return (embed_bool)((option[IP4_SOURCE_ROUTE_OFF_LEN] & 3u) == 3u &&
                        option[IP4_SOURCE_ROUTE_OFF_PTR] >= IP4_SOURCE_ROUTE_PTR_MIN &&
                        (option[IP4_SOURCE_ROUTE_OFF_PTR] & 3u) == 0u);
}

// RFC 791 sec 3.1: "If the pointer is greater than the length, the source route is empty". The datagram is then at its
// last destination.
static embed_bool ip4_source_route_ended(const uint8_t *option)
{
    return (embed_bool)(option[IP4_SOURCE_ROUTE_OFF_PTR] > option[IP4_SOURCE_ROUTE_OFF_LEN]);
}

// The first address of the route that names no one host, or the count where each one does. A datagram goes to each
// address in turn. RFC 1122 sec 3.2.1.3 has the forms that name no host, and one datagram to a broadcast address would
// reach each host of a network.
static uint8_t ip4_source_route_bad_hop(const Ip4SourceRoute *route)
{
    uint8_t hop = 0u;
    while (hop < route->count)
    {
        const IdemIpIp4AddrType type = idemip_ip4_addr_type(route->hop[hop]);
        if (type != IDEMIP_IP4_TYPE_UNICAST && type != IDEMIP_IP4_TYPE_LINK_LOCAL)
        {
            break;
        }
        hop++;
    }
    return hop;
}

// The first @p left addresses of the route data, in reverse. RFC 1122 sec 3.2.1.8 (c): "This recorded route will be
// reversed and used to form a return source route for reply datagrams". It "MUST be correctly formed even if the
// recorded route included the source host", which is then the first address of the record. The reply has that host as
// its destination, so the route leaves it out.
//
// RFC 1812 sec 4.2.2.1: "it MUST be correctly formed even if it is being created by reversing a recorded route that
// erroneously includes the source host"
static void ip4_source_route_reversed(const uint8_t *hdr, const uint8_t *option, uint8_t left, Ip4SourceRoute *route)
{
    // Explicit cast narrows the read to its width.
    const uint8_t *const record = option + IP4_SOURCE_ROUTE_OFF_DATA;
    const uint8_t first = (left != 0u && (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = record,
                                                              .width = MMGR_ENDIAN_32) == idemip_ip4_src(hdr))
                              ? 1u
                              : 0u;
    mmgr_buf_zero(route, sizeof *route);
    route->strict = (embed_bool)(option[0] == (uint8_t)IDEMIP_IP4_OPT_SSRR);
    while (left > first)
    {
        left--;
        // Explicit cast narrows the read to its width.
        route->hop[route->count] = (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                        .src = record + ((size_t)left << 2), .width = MMGR_ENDIAN_32);
        route->count++;
    }
}

// RFC 791 sec 3.1: "(though it is in the reverse of the order it must be in to be used as a source route)"
//
// RFC 1812 sec 4.2.2.1: "A router MUST provide a means whereby transport protocols and applications can reverse the
// source route in a received datagram."
IdemIpIp4RouteKind idemip_ip4_source_route_read(const Ip4RouteReadArgs *args)
{
    mmgr_buf_zero(args->return_route, sizeof *args->return_route);
    const Ip4SourceRouteFound found = ip4_source_route_find(args->hdr);
    if (found.count == 0u)
    {
        return IDEMIP_IP4_ROUTE_NONE;
    }
    // RFC 6274 sec 3.13.2.3: "if a packet contains more than one LSRR option, it should be dropped", and the same for
    // "a combination of LSRR and SSRR options".
    // RFC 792 has the pointer of a Parameter Problem name the octet with the fault. The explicit casts below narrow an
    // offset that the 60 octets of a header hold.
    if (found.count > 1u)
    {
        *args->problem = (uint8_t)(found.last - args->hdr);
        return IDEMIP_IP4_ROUTE_BAD;
    }
    if (!ip4_source_route_formed(found.option))
    {
        const embed_bool good_len = (embed_bool)((found.option[IP4_SOURCE_ROUTE_OFF_LEN] & 3u) == 3u);
        *args->problem = (uint8_t)((size_t)(found.option - args->hdr) +
                                   (good_len ? IP4_SOURCE_ROUTE_OFF_PTR : IP4_SOURCE_ROUTE_OFF_LEN));
        return IDEMIP_IP4_ROUTE_BAD;
    }
    if (!ip4_source_route_ended(found.option))
    {
        return IDEMIP_IP4_ROUTE_INCOMPLETE;
    }
    // Explicit cast narrows the count, which the 40 octets of the option area hold at nine
    const uint8_t last = (uint8_t)((found.option[IP4_SOURCE_ROUTE_OFF_LEN] - IP4_SOURCE_ROUTE_OFF_DATA) >> 2);
    Ip4SourceRoute route;
    ip4_source_route_reversed(args->hdr, found.option, last, &route);
    const uint8_t bad = ip4_source_route_bad_hop(&route);
    if (bad < route.count)
    {
        // The route has the record in reverse, so hop zero is the last address of it.
        const size_t slot = (size_t)last - 1u - bad;
        *args->problem = (uint8_t)((size_t)(found.option - args->hdr) + IP4_SOURCE_ROUTE_OFF_DATA + (slot << 2));
        return IDEMIP_IP4_ROUTE_BAD;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = args->return_route, .src = &route, .bytes = sizeof *args->return_route);
    return IDEMIP_IP4_ROUTE_COMPLETE;
}

// RFC 1122 sec 3.2.1.8: "An IP header containing more than one Source Route option MUST NOT be sent"
// RFC 1812 sec 4.3.2.6: "the ICMP error message SHOULD also contain a source route option of the same type (strict or
// loose), created by reversing the portion before the pointer of the route recorded in the source route option of the
// original packet". It has no route where the message complains about the route. sec 5.2.2 has the Destination Address
// as the octet of a strict route that did not name this router.
void idemip_ip4_source_route_back(const uint8_t *hdr, uint8_t pointer, Ip4SourceRoute *route)
{
    mmgr_buf_zero(route, sizeof *route);
    const Ip4SourceRouteFound found = ip4_source_route_find(hdr);
    if (found.count != 1u || !ip4_source_route_formed(found.option) || pointer == IDEMIP_IP4_OFF_DST)
    {
        return;
    }
    const uint8_t len = found.option[IP4_SOURCE_ROUTE_OFF_LEN];
    // Explicit casts narrow an offset and a count, which the 60 octets of a header hold
    const uint8_t start = (uint8_t)(found.option - hdr);
    if (pointer >= start && pointer < start + len)
    {
        return;
    }
    const uint8_t next = found.option[IP4_SOURCE_ROUTE_OFF_PTR];
    const uint8_t used = ip4_source_route_ended(found.option) ? (uint8_t)(len + 1u) : next;
    ip4_source_route_reversed(hdr, found.option, (uint8_t)((used - IP4_SOURCE_ROUTE_OFF_DATA) >> 2), route);
    if (ip4_source_route_bad_hop(route) != route->count)
    {
        mmgr_buf_zero(route, sizeof *route);
    }
}

// RFC 1812 sec 4.2.2.1: "A router MUST NOT originate a datagram containing multiple source route options."
//
// RFC 1122 sec 3.2.1.8: "An IP header containing more than one Source Route option MUST NOT be sent"
size_t idemip_ip4_source_route_write(const Ip4RouteWriteArgs *args)
{
    uint8_t *const hdr = args->hdr;
    const Ip4SourceRoute *const route = args->route;
    const size_t grown = idemip_ip4_source_route_len(route);
    const size_t total = (size_t)idemip_ip4_total_len(hdr) + grown;
    if (grown == 0u || !idemip_ip4_source_route_valid(route) || idemip_ip4_ihl(hdr) != (uint8_t)IDEMIP_IP4_IHL_MIN ||
        total > IDEMIP_IP4_TOTAL_LEN_MAX)
    {
        return 0u;
    }
    // One No Operation puts the addresses on a boundary of 32 bits and fills the header to one.
    uint8_t *const options = hdr + IDEMIP_IP4_OFF_OPTIONS;
    options[0] = (uint8_t)IDEMIP_IP4_OPT_NOP;
    uint8_t *const option = options + 1u;
    option[0] = route->strict ? (uint8_t)IDEMIP_IP4_OPT_SSRR : (uint8_t)IDEMIP_IP4_OPT_LSRR;
    // Explicit cast narrows the length, which the option area holds at 39
    option[IP4_SOURCE_ROUTE_OFF_LEN] = (uint8_t)(grown - 1u);
    option[IP4_SOURCE_ROUTE_OFF_PTR] = (uint8_t)IP4_SOURCE_ROUTE_PTR_MIN;
    // RFC 1122 sec 3.2.1.8 (c), form (A): the first gateway is the Destination Address. The option has the others in
    // order, and the destination as its last address.
    uint8_t *slot = option + IP4_SOURCE_ROUTE_OFF_DATA;
    for (uint8_t next = 1u; next < route->count; next++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = slot, .val = route->hop[next], .width = MMGR_ENDIAN_32);
        slot += IDEMIP_IP4_ROUTE_HOP_BYTES;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = slot, .val = idemip_ip4_dst(hdr), .width = MMGR_ENDIAN_32);
    idemip_ip4_set_dst(hdr, route->hop[0]);
    // Explicit casts narrow the two lengths, which the tests above hold at 15 words and at 65535 octets
    idemip_ip4_set_ver_ihl(hdr, (uint8_t)(IDEMIP_IP4_IHL_MIN + (grown >> IDEMIP_IP4_IHL_SHIFT)));
    idemip_ip4_set_total_len(hdr, (uint16_t)total);
    idemip_ip4_recksum(hdr);
    return grown;
}

const uint8_t *idemip_ip4_source_route_destination(const uint8_t *hdr)
{
    const Ip4SourceRouteFound found = ip4_source_route_find(hdr);
    if (found.count == 0u || !ip4_source_route_formed(found.option) || ip4_source_route_ended(found.option))
    {
        return hdr + IDEMIP_IP4_OFF_DST;
    }
    return found.option + found.option[IP4_SOURCE_ROUTE_OFF_LEN] - IDEMIP_IP4_ROUTE_HOP_BYTES;
}

embed_bool idemip_ip4_source_route_valid(const Ip4SourceRoute *route)
{
    return (embed_bool)(route->count <= IDEMIP_IP4_ROUTE_HOPS && ip4_source_route_bad_hop(route) == route->count);
}

size_t idemip_ip4_source_route_len(const Ip4SourceRoute *route)
{
    return (route->count == 0u) ? 0u : IDEMIP_IP4_ROUTE_BYTES(route->count);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
