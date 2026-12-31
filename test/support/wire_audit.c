// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The rules of wire_audit.h. The numbers are written here a second time, and not taken from src/, so a wrong number
// there does not hide a wrong frame here.

#include "test/support/wire_audit.h"

#include "src/netif/dma.h"
#include "src/netif/loopif.h"
#include <unity.h>

embed_u32 wire_audit_excused;
embed_u32 wire_audit_seen[WIRE_RULES];

static const char *const g_names[WIRE_RULES] = {
    [WIRE_IP4_TIMESTAMP] = "a frame has a Timestamp option of this node",
    [WIRE_IP4_OPTION] = "a frame has an IPv4 option with an unknown number",
    [WIRE_IP6_ROUTING] = "a frame has a Routing header",
    [WIRE_ICMP4_RETIRED] = "a frame has a retired ICMP message",
    [WIRE_TCP_EXPERIMENT] = "a segment has an experimental option",
    [WIRE_TCP_ACK_ECT] = "a segment with no data has an ECN codepoint",
    [WIRE_UDP_UNSAFE] = "a datagram has an UNSAFE option",
    [WIRE_UDP_EXPERIMENT] = "a datagram has an experimental option",
    [WIRE_DHCP4_HOST_NAME] = "a DHCPv4 message has the name of the host",
    [WIRE_DHCP6_OPTION] = "a DHCPv6 message has an option that the client does not send",
    [WIRE_DNS_EDNS_OPTION] = "a DNS query has an EDNS option",
    [WIRE_802_3_LENGTH] = "a frame has a length in place of its type",
    [WIRE_ICMP4_REDIRECT_NET] = "a Redirect is not for a host",
    [WIRE_ICMP_EXTENSION] = "an error message has an extension structure",
    [WIRE_EXPERIMENT_NUMBER] = "an ICMP message has a type of an experimental range",
    [WIRE_IP6_HOP_OPTION] = "a packet has a Hop-by-Hop option that is not the Router Alert",
    [WIRE_DHCP4_OVERLOAD] = "a DHCPv4 message has something in its sname or file field",
    [WIRE_DHCP4_ASKED] = "a DHCPv4 message asks for an option that the client does not use",
    [WIRE_DNS_QUESTION] = "a DNS query has another type, another class, or not one question",
    [WIRE_DNS_GROUP] = "a DNS query goes to a group",
};

const char *wire_audit_name(WireRule rule)
{
    return g_names[rule];
}

static embed_u32 look(WireRule rule, embed_bool broken)
{
    wire_audit_seen[rule]++;
    return broken ? (1u << (embed_u32)rule) : 0u;
}

static embed_u16 be16(const embed_u8 *at)
{
    return (embed_u16)((at[0] << 8) | at[1]);
}

// The options begin behind the OCS, which has an even place in the datagram (RFC 9868 sec 9). They end at the End of
// List or, in a fragment, where Frag. Start has the user data (sec 11.4). @p at is the header of UDP and @p i the end
// of its data.
static embed_u32 udp_options(const embed_u8 *at, embed_u32 i, embed_u32 len)
{
    embed_u32 found = look(WIRE_UDP_UNSAFE, EMBED_FALSE) | look(WIRE_UDP_EXPERIMENT, EMBED_FALSE);
    embed_u32 end = len;
    i += (i & 1u) + 2u;
    while (i < end && at[i] != 0u)
    {
        found |= (at[i] >= 192u) ? (1u << WIRE_UDP_UNSAFE) : 0u;
        found |= (at[i] == 127u) ? (1u << WIRE_UDP_EXPERIMENT) : 0u;
        if (at[i] == 1u)
        {
            i++;
            continue;
        }
        if (i + 1u >= end || at[i + 1u] < 2u)
        {
            break;
        }
        const embed_u32 start = (at[i] == 3u && i + 3u < end) ? be16(at + i + 2u) : end;
        i += (at[i + 1u] == 255u && i + 3u < end) ? be16(at + i + 2u) : at[i + 1u];
        end = (start < end) ? start : end;
    }
    return found;
}

static embed_bool idemip_test_has(const embed_u8 *list, embed_u32 count, embed_u8 code)
{
    embed_bool has = EMBED_FALSE;
    for (embed_u32 i = 0u; i < count; i++)
    {
        has = (embed_bool)(has || list[i] == code);
    }
    return has;
}

static embed_u32 dhcp4(const embed_u8 *m, embed_u32 len)
{
    // Subnet Mask, Router, Domain Name Server, NTP Servers, IPv6-Only Preferred, Classless Static Route and 6RD.
    static const embed_u8 used[] = {1u, 3u, 6u, 42u, 108u, 121u, 212u};
    embed_bool named = EMBED_FALSE;
    embed_bool more = EMBED_FALSE;
    embed_u32 found = 0u;
    for (embed_u32 at = 44u; at < 236u; at++)
    {
        more = (embed_bool)(more || m[at] != 0u);
    }
    embed_u32 i = 240u;
    while (i + 1u < len && m[i] != 255u)
    {
        named = (embed_bool)(named || m[i] == 12u || m[i] == 81u);
        more = (embed_bool)(more || m[i] == 52u);
        if (m[i] == 55u && i + 2u + m[i + 1u] <= len)
        {
            embed_bool other = EMBED_FALSE;
            for (embed_u32 k = 0u; k < m[i + 1u]; k++)
            {
                other = (embed_bool)(other || !idemip_test_has(used, EMBED_SIZEOF(used), m[i + 2u + k]));
            }
            found |= look(WIRE_DHCP4_ASKED, other);
        }
        i += (m[i] == 0u) ? 1u : 2u + m[i + 1u];
    }
    return found | look(WIRE_DHCP4_HOST_NAME, named) | look(WIRE_DHCP4_OVERLOAD, more);
}

static embed_u32 dhcp6(const embed_u8 *m, embed_u32 len)
{
    // Client Identifier, Server Identifier, IA_NA, IA_TA, ORO, Elapsed Time, Rapid Commit, Reconfigure Accept and
    // IA_PD.
    static const embed_u8 sent[] = {1u, 2u, 3u, 4u, 6u, 8u, 14u, 20u, 25u};
    embed_bool other = EMBED_FALSE;
    for (embed_u32 i = 4u; i + 4u <= len; i += 4u + be16(m + i + 2u))
    {
        embed_bool known = EMBED_FALSE;
        for (embed_u32 k = 0u; k < EMBED_SIZEOF(sent); k++)
        {
            known = (embed_bool)(known || be16(m + i) == sent[k]);
        }
        other = (embed_bool)(other || !known);
    }
    return look(WIRE_DHCP6_OPTION, other);
}

// The OPT record of a query is behind its one question. It has a root name, the type 41 and the octets of its options.
static embed_u32 dns(const embed_u8 *m, embed_u32 len)
{
    if (len < 12u || (m[2] & 0x80u) != 0u)
    {
        return 0u;
    }
    embed_u32 i = 12u;
    while (i < len && m[i] != 0u)
    {
        i += 1u + m[i];
    }
    if (i + 5u > len)
    {
        return 0u;
    }
    const embed_u16 type = be16(m + i + 1u);
    const embed_bool good =
        (embed_bool)(be16(m + 4) == 1u && be16(m + i + 3u) == 1u && (type == 1u || type == 28u || type == 12u));
    embed_u32 found = look(WIRE_DNS_QUESTION, (embed_bool)!good);
    i += 5u;
    if (be16(m + 10) != 0u && i + 11u <= len && m[i] == 0u && be16(m + i + 1u) == 41u)
    {
        found |= look(WIRE_DNS_EDNS_OPTION, (embed_bool)(be16(m + i + 9u) != 0u));
    }
    return found;
}

static embed_u32 udp(const embed_u8 *u, embed_u32 len)
{
    const embed_u32 length = (len >= 8u) ? be16(u + 4) : 0u;
    if (length < 8u || length > len)
    {
        return 0u;
    }
    embed_u32 found = (len > length + 2u) ? udp_options(u, length, len) : 0u;
    const embed_u16 to = be16(u + 2);
    found |= (to == 67u && length > 248u) ? dhcp4(u + 8, length - 8u) : 0u;
    found |= (to == 547u && length > 12u) ? dhcp6(u + 8, length - 8u) : 0u;
    found |= (to == 53u) ? dns(u + 8, length - 8u) : 0u;
    return found;
}

static embed_u32 tcp(const embed_u8 *s, embed_u32 len, embed_u8 ecn)
{
    const embed_u32 head = (len >= 20u) ? (embed_u32)(s[12] >> 4) << 2 : 0u;
    if (head < 20u || head > len)
    {
        return 0u;
    }
    embed_bool experiment = EMBED_FALSE;
    embed_u32 i = 20u;
    while (i < head && s[i] != 0u)
    {
        experiment = (embed_bool)(experiment || s[i] >= 253u);
        i += (s[i] == 1u || i + 1u >= head || s[i + 1u] < 2u) ? 1u : s[i + 1u];
    }
    const embed_bool pure = (embed_bool)(len == head && (s[13] & 0x07u) == 0u);
    return ((head > 20u) ? look(WIRE_TCP_EXPERIMENT, experiment) : 0u) |
           (pure ? look(WIRE_TCP_ACK_ECT, (embed_bool)(ecn != 0u)) : 0u);
}

// RFC 4884 sec 4.4 and sec 4.5: the length of the original datagram is in the first octet of the field that was unused.
static embed_u32 icmp6(const embed_u8 *m, embed_u32 len)
{
    if (len < 8u)
    {
        return 0u;
    }
    const embed_bool number =
        (embed_bool)(m[0] == 100u || m[0] == 101u || m[0] == 127u || m[0] == 200u || m[0] == 201u || m[0] == 255u);
    const embed_u32 found = look(WIRE_EXPERIMENT_NUMBER, number);
    return found | ((m[0] == 1u || m[0] == 3u) ? look(WIRE_ICMP_EXTENSION, (embed_bool)(m[4] != 0u)) : 0u);
}

static embed_u32 above(embed_u8 proto, const embed_u8 *at, embed_u32 len, embed_u8 ecn, embed_bool group)
{
    embed_u32 found = 0u;
    if (proto == 17u && len >= 8u && be16(at + 2) == 53u)
    {
        found |= look(WIRE_DNS_GROUP, group);
    }
    return found | ((proto == 6u)    ? tcp(at, len, ecn)
                    : (proto == 17u) ? udp(at, len)
                    : (proto == 58u) ? icmp6(at, len)
                                     : 0u);
}

static embed_u32 ip6(const embed_u8 *ip, embed_u32 len);

static embed_u32 ip4(const embed_u8 *ip, embed_u32 len)
{
    const embed_u32 head = (len >= 20u) ? (embed_u32)(ip[0] & 0x0Fu) << 2 : 0u;
    if (head < 20u || head > len || be16(ip + 2) > len || be16(ip + 2) < head)
    {
        return 0u;
    }
    const embed_u32 total = be16(ip + 2);
    const embed_u8 *const body = ip + head;
    const embed_bool echo_reply = (embed_bool)(ip[9] == 1u && total > head && body[0] == 0u);
    embed_bool unknown = EMBED_FALSE;
    embed_bool timed = EMBED_FALSE;
    embed_u32 i = 20u;
    while (i < head && ip[i] != 0u)
    {
        const embed_u8 type = ip[i];
        // No Operation, Record Route, Timestamp, Security, Loose Source Route, Extended Security, Strict Source Route
        // and Router Alert.
        unknown = (embed_bool)(unknown || (type != 1u && type != 7u && type != 68u && type != 130u && type != 131u &&
                                           type != 133u && type != 137u && type != 148u));
        timed = (embed_bool)(timed || (type == 68u && !echo_reply));
        i += (type == 1u || i + 1u >= head || ip[i + 1u] < 2u) ? 1u : ip[i + 1u];
    }
    // A datagram with no options says nothing of these two.
    embed_u32 found = (head > 20u) ? look(WIRE_IP4_OPTION, unknown) | look(WIRE_IP4_TIMESTAMP, timed) : 0u;
    if ((be16(ip + 6) & 0x1FFFu) != 0u)
    {
        return found; // a later fragment has no header of its protocol
    }
    if (ip[9] == 1u && total > head)
    {
        const embed_u8 type = body[0];
        found |= look(WIRE_ICMP4_RETIRED, (embed_bool)(type == 4u || (type >= 13u && type <= 18u)));
        found |= look(WIRE_EXPERIMENT_NUMBER, (embed_bool)(type == 253u || type == 254u));
        found |= (type == 5u) ? look(WIRE_ICMP4_REDIRECT_NET, (embed_bool)(total < head + 2u || body[1] != 1u)) : 0u;
        if ((type == 3u || type == 11u || type == 12u) && total >= head + 8u)
        {
            found |= look(WIRE_ICMP_EXTENSION, (embed_bool)(body[5] != 0u));
        }
    }
    const embed_bool whole = (embed_bool)((be16(ip + 6) & 0x2000u) == 0u);
    // A packet of IPv6 in this datagram has the same rules as one on a link.
    found |= (whole && ip[9] == 41u) ? ip6(body, total - head) : 0u;
    return found |
           (whole ? above(ip[9], body, total - head, (embed_u8)(ip[1] & 3u), (embed_bool)(ip[16] >= 224u)) : 0u);
}

// The Hop-by-Hop Options header at @p at: Pad1, PadN and the Router Alert.
static embed_u32 hop_options(const embed_u8 *at, embed_u32 len)
{
    const embed_u32 size = ((embed_u32)at[1] + 1u) << 3;
    const embed_u32 end = (size < len) ? size : len;
    embed_bool other = EMBED_FALSE;
    embed_u32 i = 2u;
    while (i < end)
    {
        other = (embed_bool)(other || (at[i] != 0u && at[i] != 1u && at[i] != 5u));
        i += (at[i] == 0u || i + 1u >= end) ? 1u : 2u + (embed_u32)at[i + 1u];
    }
    return look(WIRE_IP6_HOP_OPTION, other);
}

static embed_u32 ip6(const embed_u8 *ip, embed_u32 len)
{
    if (len < 40u || (embed_u32)40u + be16(ip + 4) > len)
    {
        return 0u;
    }
    const embed_u32 end = 40u + be16(ip + 4);
    embed_u8 next = ip[6];
    embed_u32 at = 40u;
    embed_u32 hop = 0u;
    embed_bool routing = EMBED_FALSE;
    embed_bool part = EMBED_FALSE;
    while (at + 8u <= end && (next == 0u || next == 43u || next == 44u || next == 60u))
    {
        routing = (embed_bool)(routing || next == 43u);
        if (next == 0u)
        {
            hop |= hop_options(ip + at, end - at);
        }
        part = (embed_bool)(part || (next == 44u && be16(ip + at + 2u) != 0u));
        const embed_u32 size = (next == 44u) ? 8u : ((embed_u32)ip[at + 1u] + 1u) << 3;
        next = ip[at];
        at += size;
        if (part)
        {
            break;
        }
    }
    embed_u32 found = look(WIRE_IP6_ROUTING, routing) | hop;
    // A datagram of IPv4 in this packet has the same rules as one on a link.
    found |= (next == 4u && !part && at <= end) ? ip4(ip + at, end - at) : 0u;
    return found | ((part || at > end)
                        ? 0u
                        : above(next, ip + at, end - at, (embed_u8)((ip[1] >> 4) & 3u), (embed_bool)(ip[24] == 0xFFu)));
}

embed_u32 wire_audit_find(const embed_u8 *frame, embed_word len)
{
    embed_u32 at = 12u;
    if (len >= 18u && be16(frame + at) == 0x8100u)
    {
        at += 4u;
    }
    if (len < at + 2u)
    {
        return 0u;
    }
    const embed_u16 type = be16(frame + at);
    const embed_u32 length = look(WIRE_802_3_LENGTH, (embed_bool)(type < 0x0600u));
    at += 2u;
    // Explicit casts narrow the length of a frame, which 16 bits hold.
    return length | ((type == 0x0800u)   ? ip4(frame + at, (embed_u32)len - at)
                     : (type == 0x86DDu) ? ip6(frame + at, (embed_u32)len - at)
                                         : 0u);
}

#if IDEMIP_WIRE_AUDIT_WRAP
static embed_u32 g_sent[WIRE_RULES]; // the messages of the library itself, and none of a case that calls the rules

static void judge(const embed_u8 *frame, embed_word len)
{
    embed_u32 before[WIRE_RULES];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = before, .src = wire_audit_seen, .bytes = EMBED_SIZEOF(before));
    const embed_u32 found = wire_audit_find(frame, len) & ~wire_audit_excused;
    for (embed_u32 rule = 0u; rule < WIRE_RULES; rule++)
    {
        g_sent[rule] += wire_audit_seen[rule] - before[rule];
        TEST_ASSERT_TRUE_MESSAGE((found & (1u << rule)) == 0u, g_names[rule]);
    }
}

void wire_audit_looked(WireRule rule)
{
    TEST_ASSERT_TRUE_MESSAGE(g_sent[rule] != 0u, g_names[rule]);
}

// The linker gives each call of idemip_dma_tx_post to this one.
void __real_idemip_dma_tx_post(embed_u8 *work);
void __wrap_idemip_dma_tx_post(embed_u8 *work);

void __wrap_idemip_dma_tx_post(embed_u8 *work)
{
    __real_idemip_dma_tx_post(work);
    if (work == EMBED_NULL || IDEMIP_DMA_IO(work)->status != IDEMIP_OK)
    {
        return;
    }
    judge(IDEMIP_DMA_IO(work)->buf, IDEMIP_DMA_IO(work)->len);
}

void __real_idemip_loopif_output(embed_u8 *work);
void __wrap_idemip_loopif_output(embed_u8 *work);

void __wrap_idemip_loopif_output(embed_u8 *work)
{
    __real_idemip_loopif_output(work);
    if (work == EMBED_NULL || IDEMIP_LOOPIF_IO(work)->status != IDEMIP_OK)
    {
        return;
    }
    judge(IDEMIP_LOOPIF_IO(work)->output_args.frame, IDEMIP_LOOPIF_IO(work)->output_args.len);
}
#else
void wire_audit_looked(WireRule rule)
{
    (void)rule; // no frame of this build goes through the rules
}
#endif
