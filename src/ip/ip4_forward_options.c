// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_forward_options.c
 * @brief The options of RFC 1812 sec 5.3.13, in the formats of RFC 791 sec 3.1 and with the tests of RFC 6274
 * sec 3.13.2.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_forward_options.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"
#include "src/netif/netif.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS

EMBED_BEGIN_DECLS

// The octets of each option: the type, the length and the pointer. The Internet Timestamp has the overflow count and
// the flag after them.
#define IP4_FORWARD_OPTIONS_OFF_LEN 1u
#define IP4_FORWARD_OPTIONS_OFF_PTR 2u
#define IP4_FORWARD_OPTIONS_OFF_FLAG 3u

// RFC 791 sec 3.1: "the smallest legal value for the pointer is 4", and 5 for the Internet Timestamp.
#define IP4_FORWARD_OPTIONS_ROUTE_PTR_MIN 4u
#define IP4_FORWARD_OPTIONS_STAMP_PTR_MIN 5u

// The shortest option with a pointer in it, and the shortest Internet Timestamp (RFC 6274 sec 3.13.2.7).
#define IP4_FORWARD_OPTIONS_ROUTE_LEN_MIN 3u
#define IP4_FORWARD_OPTIONS_STAMP_LEN_MIN 4u

#define IP4_FORWARD_OPTIONS_ADDRESS 4u // the octets of an address, and of a timestamp

// The flags of the Internet Timestamp, and the step of its overflow count in the high four bits.
#define IP4_FORWARD_OPTIONS_FLAG_MASK 0x0Fu
#define IP4_FORWARD_OPTIONS_FLAG_ALONE 0u
#define IP4_FORWARD_OPTIONS_FLAG_ADDRESS 1u
#define IP4_FORWARD_OPTIONS_FLAG_CHOSEN 3u
#define IP4_FORWARD_OPTIONS_OVERFLOW_ONE 0x10u
#define IP4_FORWARD_OPTIONS_OVERFLOW_MAX 0xF0u

// The octets that an option area can have.
#define IP4_FORWARD_OPTIONS_AREA (IDEMIP_IP4_HDR_MAX - IDEMIP_IPV4_HDR_LEN)

// One option of an area.
typedef struct
{
    embed_word at;  // its first octet
    embed_word len; // the octets that it has. Zero is the end of the list.
    embed_bool bad; // no option can have the length at @c at
} Ip4ForwardOption;

// The option at @p at or after it. No Operation is a gap between two options.
//
// RFC 791 sec 3.2: "each internet module must be able to parse every option"
static Ip4ForwardOption ip4_forward_options_at(const embed_u8 *area, embed_word len, embed_word at)
{
    Ip4ForwardOption option = {.at = at};
    while (option.at < len && area[option.at] == (embed_u8)IDEMIP_IP4_OPT_NOP)
    {
        option.at++;
    }
    if (option.at >= len || area[option.at] == (embed_u8)IDEMIP_IP4_OPT_EOL)
    {
        return option;
    }
    const embed_word left = len - option.at;
    option.len = (left < IDEMIP_IP4_OPT_TLV_MIN) ? 0u : area[option.at + IP4_FORWARD_OPTIONS_OFF_LEN];
    option.bad = (embed_bool)(option.len < IDEMIP_IP4_OPT_TLV_MIN || option.len > left);
    return option;
}

static embed_bool ip4_forward_options_is_route(embed_u8 type)
{
    return (embed_bool)(type == (embed_u8)IDEMIP_IP4_OPT_LSRR || type == (embed_u8)IDEMIP_IP4_OPT_SSRR);
}

// The three tests of RFC 6274 sec 3.13.2.3, which its sec 3.13.2.5 has for Record Route too. Returns the octet of the
// option that is in error, and zero for none.
//
// RFC 1812 sec 5.2.4.1: "it SHOULD discard the packet and reply with an ICMP Parameter Problem message whose pointer
// points at the beginning of the second source route option."
static embed_u8 ip4_forward_options_route_error(const embed_u8 *option)
{
    if (option[IP4_FORWARD_OPTIONS_OFF_LEN] < IP4_FORWARD_OPTIONS_ROUTE_LEN_MIN ||
        (option[IP4_FORWARD_OPTIONS_OFF_LEN] & 3u) != 3u)
    {
        return IP4_FORWARD_OPTIONS_OFF_LEN;
    }
    if (option[IP4_FORWARD_OPTIONS_OFF_PTR] < IP4_FORWARD_OPTIONS_ROUTE_PTR_MIN ||
        (option[IP4_FORWARD_OPTIONS_OFF_PTR] & 3u) != 0u)
    {
        return IP4_FORWARD_OPTIONS_OFF_PTR;
    }
    return 0u;
}

// RFC 791 sec 3.1: an option is full, and a source route is empty, "If the pointer is greater than the length".
static embed_bool ip4_forward_options_full(const embed_u8 *option)
{
    return (embed_bool)(option[IP4_FORWARD_OPTIONS_OFF_PTR] > option[IP4_FORWARD_OPTIONS_OFF_LEN]);
}

// The octets at the pointer. The pointer counts from one.
static embed_u8 *ip4_forward_options_slot(embed_u8 *option)
{
    return option + option[IP4_FORWARD_OPTIONS_OFF_PTR] - 1u;
}

static void ip4_forward_options_advance(embed_u8 *option, embed_u8 octets)
{
    // Explicit cast narrows the pointer, which the 40 octets of the area hold at 41
    option[IP4_FORWARD_OPTIONS_OFF_PTR] = (embed_u8)(option[IP4_FORWARD_OPTIONS_OFF_PTR] + octets);
}

// RFC 791 sec 3.1: "the next address in the source route replaces the address in the destination address field, and the
// recorded route address replaces the source address just used, and pointer is increased by four." Returns the octet in
// error, and zero for none.
//
// RFC 1812 sec 5.3.13.4: "A router MUST implement support for source route options in forwarded packets."
static embed_u8 ip4_forward_options_route(const Ip4OptionUpdateArgs *args, embed_u8 *option, embed_u32 *dst)
{
    const embed_u8 error = ip4_forward_options_route_error(option);
    if (error != 0u || !args->here || ip4_forward_options_full(option))
    {
        return error;
    }
    embed_u8 *const slot = ip4_forward_options_slot(option);
    // Explicit cast narrows the read to its width.
    const embed_u32 next = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = slot, .width = MMGR_ENDIAN_32);
    // One datagram to a broadcast or multicast address would go to each host of a network. RFC 1122 sec 3.2.1.3 has the
    // other forms that name no host.
    const IdemIpIp4AddrType type = idemip_ip4_addr_type(next);
    if (type != IDEMIP_IP4_TYPE_UNICAST && type != IDEMIP_IP4_TYPE_LINK_LOCAL)
    {
        // Explicit cast narrows the offset, which the pointer holds below 40
        return (embed_u8)(option[IP4_FORWARD_OPTIONS_OFF_PTR] - 1u);
    }
    *dst = next;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = slot, .val = args->out_addr, .width = MMGR_ENDIAN_32);
    ip4_forward_options_advance(option, IP4_FORWARD_OPTIONS_ADDRESS);
    return 0u;
}

// RFC 791 sec 3.1: the module "inserts its own internet address as known in the environment into which this datagram is
// being forwarded into the recorded route". A full one goes on without the address.
//
// RFC 1122 sec 3.3.5: "A host that is forwarding a source-routed datagram containing a Record Route option MUST update
// that option, if it has room."
// RFC 1812 sec 4.2.2.2: "When a router inserts its address into such an option, it MUST use the IP address of the
// logical interface on which the packet is being sent."
// RFC 1812 sec 5.2.1: "the address inserted MUST be the address of the logical interface on which the packet is sent"
// RFC 1812 sec 5.3.13.5: "Routers MUST support the Record Route option in forwarded packets."
static embed_u8 ip4_forward_options_record(const Ip4OptionUpdateArgs *args, embed_u8 *option)
{
    const embed_u8 error = ip4_forward_options_route_error(option);
    if (error == 0u && !ip4_forward_options_full(option))
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip4_forward_options_slot(option), .val = args->out_addr,
                   .width = MMGR_ENDIAN_32);
        ip4_forward_options_advance(option, IP4_FORWARD_OPTIONS_ADDRESS);
    }
    return error;
}

// Whether an address is one of this router's.
//
// RFC 1812 sec 5.3.13.6: "the router MUST add its timestamp if the next prespecified address matches any of the
// router's IP addresses."
static embed_bool ip4_forward_options_own(embed_u8 *netif, embed_u32 address)
{
    if (netif == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_NETIF_IO(netif)->route_args.dst = address;
    Netif.find4(netif);
    return (embed_bool)(IDEMIP_NETIF_IO(netif)->status == IDEMIP_OK);
}

// RFC 791 sec 3.1, the Internet Timestamp, with the tests of RFC 6274 sec 3.13.2.7. Returns the octet in error, and
// zero for none.
//
// RFC 1122 sec 3.3.5: "A host that is forwarding a source-routed datagram containing a Timestamp Option MUST add the
// current timestamp to that option"
// RFC 1812 sec 4.2.2.1: "If space is not present, the router MUST increment the Overflow Count in the option."
// RFC 1812 sec 5.3.13.6: "Routers MUST support the timestamp option in forwarded packets."
static embed_u8 ip4_forward_options_stamp(const Ip4OptionUpdateArgs *args, embed_u8 *option)
{
    if (option[IP4_FORWARD_OPTIONS_OFF_LEN] < IP4_FORWARD_OPTIONS_STAMP_LEN_MIN)
    {
        return IP4_FORWARD_OPTIONS_OFF_LEN;
    }
    const embed_u8 flag = option[IP4_FORWARD_OPTIONS_OFF_FLAG] & IP4_FORWARD_OPTIONS_FLAG_MASK;
    if (flag != IP4_FORWARD_OPTIONS_FLAG_ALONE && flag != IP4_FORWARD_OPTIONS_FLAG_ADDRESS &&
        flag != IP4_FORWARD_OPTIONS_FLAG_CHOSEN)
    {
        return IP4_FORWARD_OPTIONS_OFF_FLAG;
    }
    // A timestamp has four octets, and a pair of address and timestamp has eight.
    const embed_u8 entry = (flag == IP4_FORWARD_OPTIONS_FLAG_ALONE) ? IP4_FORWARD_OPTIONS_ADDRESS
                                                                    : (embed_u8)(IP4_FORWARD_OPTIONS_ADDRESS << 1);
    const embed_u8 pointer = option[IP4_FORWARD_OPTIONS_OFF_PTR];
    if (pointer < IP4_FORWARD_OPTIONS_STAMP_PTR_MIN ||
        ((pointer - IP4_FORWARD_OPTIONS_STAMP_PTR_MIN) & (entry - 1u)) != 0u)
    {
        return IP4_FORWARD_OPTIONS_OFF_PTR;
    }
    if (ip4_forward_options_full(option))
    {
        // "the datagram is forwarded without inserting the timestamp, but the overflow count is incremented by one."
        if (option[IP4_FORWARD_OPTIONS_OFF_FLAG] >= IP4_FORWARD_OPTIONS_OVERFLOW_MAX)
        {
            return IP4_FORWARD_OPTIONS_OFF_FLAG;
        }
        // Explicit cast narrows the sum, which the test before it holds at 0xFF
        option[IP4_FORWARD_OPTIONS_OFF_FLAG] =
            (embed_u8)(option[IP4_FORWARD_OPTIONS_OFF_FLAG] + IP4_FORWARD_OPTIONS_OVERFLOW_ONE);
        return 0u;
    }
    // "If there is some room but not enough room for a full timestamp to be inserted", the datagram is in error.
    if ((embed_u32)pointer + entry > (embed_u32)option[IP4_FORWARD_OPTIONS_OFF_LEN] + 1u)
    {
        return IP4_FORWARD_OPTIONS_OFF_LEN;
    }
    // Explicit cast narrows the read to its width.
    embed_u8 *const slot = ip4_forward_options_slot(option);
    if (flag == IP4_FORWARD_OPTIONS_FLAG_CHOSEN &&
        !ip4_forward_options_own(
            args->netif, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = slot, .width = MMGR_ENDIAN_32)))
    {
        return 0u;
    }
    if (flag == IP4_FORWARD_OPTIONS_FLAG_ADDRESS)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = slot, .val = args->out_addr, .width = MMGR_ENDIAN_32);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = slot + entry - IP4_FORWARD_OPTIONS_ADDRESS,
               .val = args->timestamp, .width = MMGR_ENDIAN_32);
    ip4_forward_options_advance(option, entry);
    return 0u;
}

Ip4RouteStep idemip_ip4_forward_options_next(const embed_u8 *hdr)
{
    const embed_u8 *const area = idemip_ip4_options(hdr);
    const embed_word len = idemip_ip4_options_len(hdr);
    Ip4ForwardOption option = ip4_forward_options_at(area, len, 0u);
    while (option.len != 0u && !option.bad)
    {
        const embed_u8 *const route = area + option.at;
        if (ip4_forward_options_is_route(route[0]))
        {
            if (ip4_forward_options_route_error(route) != 0u || ip4_forward_options_full(route))
            {
                break;
            }
            // Explicit cast narrows the read to its width.
            return (Ip4RouteStep){.address = (embed_u32)EMBED_CALL(
                                      magna_extremitas.rd, EndianCfg,
                                      .src = route + route[IP4_FORWARD_OPTIONS_OFF_PTR] - 1u, .width = MMGR_ENDIAN_32),
                                  .found = EMBED_TRUE,
                                  .strict = (embed_bool)(route[0] == (embed_u8)IDEMIP_IP4_OPT_SSRR)};
        }
        option = ip4_forward_options_at(area, len, option.at + option.len);
    }
    return (Ip4RouteStep){0};
}

// The Parameter Problem of the octet @p at of the option area.
//
// RFC 1812 sec 4.3.3.5: "A router MUST generate a Parameter Problem message for any error not specifically covered by
// another ICMP message."
static Ip4OptionUpdate ip4_forward_options_problem(embed_word at)
{
    // Explicit cast narrows the offset, which the longest header holds below 60
    return (Ip4OptionUpdate){.result = IDEMIP_IP4_OPTIONS_PROBLEM, .pointer = (embed_u8)(IDEMIP_IPV4_HDR_LEN + at)};
}

// RFC 791 sec 3.1: "They must be implemented by all IP modules (host and gateways)."
//
// RFC 1812 sec 4.2.2.6: "A router MUST ignore IP options which it does not recognize."
// RFC 1812 sec 5.3.13.1: "packets MUST be passed through unchanged."
// RFC 1812 sec 5.3.13.3: "If the Stream Identifier option is present in a packet forwarded by the router, the option
// MUST be ignored and passed through unchanged."
// RFC 7126 sec 4.1.5: "Routers, security gateways, and firewalls SHOULD NOT drop packets because they contain this
// option."
// RFC 7126 sec 4.2.5: "Routers, security gateways, and firewalls SHOULD NOT drop packets because they contain this
// option."
// RFC 7126 sec 4.3.5: "SHOULD implement an option-specific configuration knob to select whether packets with this
// option are dropped, packets with this IP option are forwarded as if they did not contain this IP option, or packets
// with this option are processed and forwarded as per [RFC0791]."
// RFC 7126 sec 4.4.5: "SHOULD implement an option-specific configuration knob to select whether packets with this
// option are dropped, packets with this IP option are forwarded as if they did not contain this IP option, or packets
// with this option are processed and forwarded as per [RFC0791]."
// RFC 7126 sec 4.5.5: "SHOULD implement an option-specific configuration knob to select whether packets with this
// option are dropped, packets with this IP option are forwarded as if they did not contain this IP option, or packets
// with this option are processed and forwarded as per [RFC0791]."
// RFC 7126 sec 4.8.5: "SHOULD, by default, ignore the Router Alert option."
// RFC 7126 sec 4.12.5: "the default configuration SHOULD NOT (a) modify or remove this IP option or (b) drop an IP
// packet"
// RFC 7126 sec 4.13.5: "the default configuration SHOULD NOT (a) modify or remove this IP option or (b) drop an IP
// packet"
// RFC 7126 sec 4.14.5: "SHOULD NOT by default modify or remove this option from IP packets"
// RFC 7126 sec 4.14.5: "SHOULD NOT by default drop packets because they contain this option."
// RFC 7126 sec 4.21.5: "SHOULD, by default, ignore the Quick-Start option."
// RFC 7126 sec 4.23.1: "A router MUST ignore IP options which it does not recognize."
// RFC 7126 sec 4.23.4: "specify that unrecognized IP options MUST be ignored."
Ip4OptionUpdate idemip_ip4_forward_options_update(const Ip4OptionUpdateArgs *args)
{
    // The work is on a copy, so a datagram in error keeps the header that its Parameter Problem quotes.
    embed_u8 area[IP4_FORWARD_OPTIONS_AREA];
    const embed_word len = idemip_ip4_options_len(args->hdr);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = area, .at = idemip_ip4_options(args->hdr), .size = len);
    embed_u32 dst = idemip_ip4_dst(args->hdr);
    embed_bool routed = EMBED_FALSE;
    embed_bool recorded = EMBED_FALSE;
    embed_bool stamped = EMBED_FALSE;
    Ip4ForwardOption at = ip4_forward_options_at(area, len, 0u);
    while (at.len != 0u && !at.bad)
    {
        embed_u8 *const option = area + at.at;
        const embed_bool is_route = ip4_forward_options_is_route(option[0]);
        const embed_bool is_record = (embed_bool)(option[0] == (embed_u8)IDEMIP_IP4_OPT_RR);
        const embed_bool is_stamp = (embed_bool)(option[0] == (embed_u8)IDEMIP_IP4_OPT_TS);
        const IdemIpIp4OptionRule rule = is_route    ? args->source_route
                                         : is_record ? args->record_route
                                         : is_stamp  ? args->timestamps
                                                     : IDEMIP_IP4_OPTION_PASS;
        if (rule == IDEMIP_IP4_OPTION_DROP)
        {
            return (Ip4OptionUpdate){.result = IDEMIP_IP4_OPTIONS_DROP};
        }
        if (rule == IDEMIP_IP4_OPTION_PROCESS)
        {
            // RFC 791 sec 3.1 has each of the three "at most once in a datagram", and RFC 1812 sec 5.2.4.1 has the
            // pointer for a second source route.
            if ((is_route && routed) || (is_record && recorded) || (is_stamp && stamped))
            {
                return ip4_forward_options_problem(at.at);
            }
            const embed_u8 error = is_route    ? ip4_forward_options_route(args, option, &dst)
                                   : is_record ? ip4_forward_options_record(args, option)
                                               : ip4_forward_options_stamp(args, option);
            if (error != 0u)
            {
                return ip4_forward_options_problem(at.at + error);
            }
            routed = (embed_bool)(routed || is_route);
            recorded = (embed_bool)(recorded || is_record);
            stamped = (embed_bool)(stamped || is_stamp);
        }
        at = ip4_forward_options_at(area, len, at.at + at.len);
    }
    if (at.bad)
    {
        // The length is the octet in error. A type in the last octet has no length, so the type is.
        return ip4_forward_options_problem((at.at + 1u < len) ? at.at + 1u : at.at);
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = args->hdr + IDEMIP_IP4_OFF_OPTIONS, .at = area, .size = len);
    idemip_ip4_set_dst(args->hdr, dst);
    idemip_ip4_recksum(args->hdr);
    return (Ip4OptionUpdate){.result = IDEMIP_IP4_OPTIONS_OK};
}

// The recorded options of a request, with this host in them, at @p out. That is IP4_FORWARD_OPTIONS_AREA octets of
// zero, so End of Option List fills the last 32 bits. Returns the octets, and zero for none or for an area in error.
//
// RFC 791 sec 3.1: "They must be implemented by all IP modules (host and gateways)."
static embed_word ip4_forward_options_collect(const Ip4OptionReplyArgs *args, embed_u8 *out)
{
    const embed_u8 *const area = idemip_ip4_options(args->request);
    const embed_word len = idemip_ip4_options_len(args->request);
    const Ip4OptionUpdateArgs here = {.netif = args->netif, .out_addr = args->addr, .timestamp = args->timestamp};
    embed_bool recorded = EMBED_FALSE;
    embed_bool stamped = EMBED_FALSE;
    embed_word used = 0u;
    Ip4ForwardOption at = ip4_forward_options_at(area, len, 0u);
    for (; at.len != 0u && !at.bad; at = ip4_forward_options_at(area, len, at.at + at.len))
    {
        const embed_u8 type = area[at.at];
        const embed_bool is_record =
            (embed_bool)(type == (embed_u8)IDEMIP_IP4_OPT_RR && args->record_route == IDEMIP_IP4_OPTION_PROCESS);
        const embed_bool is_stamp =
            (embed_bool)(type == (embed_u8)IDEMIP_IP4_OPT_TS && args->timestamps == IDEMIP_IP4_OPTION_PROCESS);
        if (!is_record && !is_stamp)
        {
            continue;
        }
        // RFC 791 sec 3.1 has each of the two "at most once in a datagram".
        if ((is_record && recorded) || (is_stamp && stamped))
        {
            return 0u;
        }
        embed_u8 *const option = out + used;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = option, .src = area + at.at, .bytes = at.len);
        const embed_u8 error = is_record       ? ip4_forward_options_record(&here, option)
                               : args->stamped ? 0u
                                               : ip4_forward_options_stamp(&here, option);
        if (error != 0u)
        {
            return 0u;
        }
        recorded = (embed_bool)(recorded || is_record);
        stamped = (embed_bool)(stamped || is_stamp);
        used += at.len;
    }
    return at.bad ? 0u : IDEMIP_ROUND_UP(used, IP4_FORWARD_OPTIONS_ADDRESS);
}

// An option in error stops the steps, and the step that it stops at is the answer.
Ip4RouteStep idemip_ip4_forward_options_here(embed_u8 *hdr, embed_u8 *netif)
{
    Ip4RouteStep step = idemip_ip4_forward_options_next(hdr);
    while (step.found && ip4_forward_options_own(netif, step.address))
    {
        const Ip4OptionUpdateArgs args = {.hdr = hdr,
                                          .out_addr = step.address,
                                          .here = EMBED_TRUE,
                                          .record_route = IDEMIP_IP4_OPTION_PASS,
                                          .timestamps = IDEMIP_IP4_OPTION_PASS};
        if (idemip_ip4_forward_options_update(&args).result != IDEMIP_IP4_OPTIONS_OK)
        {
            break;
        }
        step = idemip_ip4_forward_options_next(hdr);
    }
    return step;
}

embed_word idemip_ip4_forward_options_reply_len(const embed_u8 *request)
{
    // No address and no clock changes the length of an option.
    embed_u8 options[IP4_FORWARD_OPTIONS_AREA];
    mmgr_buf_zero(options, EMBED_SIZEOF(options));
    const Ip4OptionReplyArgs args = {.request = request};
    return ip4_forward_options_collect(&args, options);
}

// RFC 1122 sec 3.2.2.6: "If a Record Route and/or Time Stamp option is received in an ICMP Echo Request, this option
// (these options) SHOULD be updated to include the current host"
//
// RFC 1812 sec 4.3.3.6: "this option (these options) SHOULD be updated to include the current router and included in
// the IP header of the Echo Reply message, without truncation."
embed_word idemip_ip4_forward_options_reply(const Ip4OptionReplyArgs *args)
{
    embed_u8 options[IP4_FORWARD_OPTIONS_AREA];
    mmgr_buf_zero(options, EMBED_SIZEOF(options));
    embed_u8 *const hdr = args->hdr;
    const embed_word hdr_len = idemip_ip4_hdr_len(hdr);
    const embed_word area_len = idemip_ip4_options_len(hdr);
    const embed_word grown = ip4_forward_options_collect(args, options);
    // The sum can pass 65535. Explicit cast changes the width of the options, 40 octets at most.
    const embed_u32 total = idemip_ip4_total_len(hdr) + (embed_u32)grown;
    // The walk to the end of the options that the reply has. Where it stops before the end of the header, no host would
    // read an option behind them.
    Ip4ForwardOption at = ip4_forward_options_at(idemip_ip4_options(hdr), area_len, 0u);
    while (at.len != 0u && !at.bad)
    {
        at = ip4_forward_options_at(idemip_ip4_options(hdr), area_len, at.at + at.len);
    }
    if (grown == 0u || at.at < area_len || hdr_len + grown > IDEMIP_IP4_HDR_MAX || total > IDEMIP_IP4_TOTAL_LEN_MAX)
    {
        return 0u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = hdr + hdr_len, .src = options, .bytes = grown);
    // Explicit casts narrow the two lengths, which the test above holds at 15 words and at 65535 octets
    idemip_ip4_set_ver_ihl(hdr, (embed_u8)((hdr_len + grown) >> IDEMIP_IP4_IHL_SHIFT));
    idemip_ip4_set_total_len(hdr, (embed_u16)total);
    idemip_ip4_recksum(hdr);
    return grown;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
