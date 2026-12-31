// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The positive controls of test/support/wire_audit.h. A rule that found nothing in the frames of the suites says
// something only where it can find something. Each rule gets a frame with the thing that it looks for, and the same
// frame with none.

#include "test/support/wire_audit.h"

#include <unity.h>

static embed_u8 g_frame[600];
static embed_word g_len;

static void put(const embed_u8 *octets, embed_word len)
{
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_frame + g_len, .src = octets, .bytes = len);
    g_len += len;
}

static void put16(embed_word at, embed_word value)
{
    g_frame[at] = (embed_u8)(value >> 8);
    g_frame[at + 1u] = (embed_u8)value;
}

// The Ethernet header, and one of IPv4 with @p options octets of options and @p ecn in its last two bits.
static void start4(embed_u8 proto, const embed_u8 *options, embed_word len, embed_u8 ecn)
{
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    put16(12u, 0x0800u);
    g_frame[14] = (embed_u8)(0x45u + (len >> 2));
    g_frame[15] = ecn;
    g_frame[14 + 9] = proto;
    g_len = 34u;
    put(options, len);
}

static void end4(void)
{
    put16(16u, (embed_word)(g_len - 14u));
}

static void start6(embed_u8 next, embed_u8 ecn)
{
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    put16(12u, 0x86DDu);
    g_frame[14] = 0x60u;
    g_frame[15] = (embed_u8)(ecn << 4);
    g_frame[14 + 6] = next;
    g_len = 54u;
}

static void end6(void)
{
    put16(18u, (embed_word)(g_len - 54u));
}

// A header of UDP for @p len octets, with @p more octets of options behind them.
static void put_udp(embed_word port, const embed_u8 *data, embed_word len, const embed_u8 *more, embed_word more_len)
{
    const embed_word at = g_len;
    static const embed_u8 head[8] = {0xC0u, 0x01u};
    put(head, 8u);
    put16((embed_word)(at + 2u), port);
    put16((embed_word)(at + 4u), (embed_word)(8u + len));
    put(data, len);
    put(more, more_len);
}

// The rule names the frame, no other rule does, and it says that it looked.
static void caught(WireRule rule)
{
    const embed_u32 before = wire_audit_seen[rule];
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(1u << (embed_u32)rule, wire_audit_find(g_frame, g_len), wire_audit_name(rule));
    TEST_ASSERT_EQUAL_UINT32(before + 1u, wire_audit_seen[rule]);
}

static void clean(WireRule rule)
{
    const embed_u32 before = wire_audit_seen[rule];
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, wire_audit_find(g_frame, g_len), wire_audit_name(rule));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(before + 1u, wire_audit_seen[rule], "the rule did not look at the frame");
}

void setUp(void)
{
    g_len = 0u;
}

void tearDown(void)
{
    // The frame is one of each case.
}

void test_the_audit_catches_a_timestamp_option(void)
{
    static const embed_u8 stamp[8] = {68u, 8u, 5u};
    static const embed_u8 alert[4] = {148u, 4u};
    static const embed_u8 icmp[8] = {8u};
    start4(1u, stamp, 8u, 0u);
    put(icmp, 8u);
    end4();
    caught(WIRE_IP4_TIMESTAMP);
    g_frame[42] = 0u; // an Echo Reply has the option of its request
    clean(WIRE_IP4_TIMESTAMP);
    start4(1u, alert, 4u, 0u);
    put(icmp, 8u);
    end4();
    clean(WIRE_IP4_TIMESTAMP);
}

void test_the_audit_catches_an_unknown_ipv4_option(void)
{
    static const embed_u8 known[12] = {1u, 7u, 3u, 4u, 148u, 4u, 0u, 0u, 1u, 1u, 0u, 0u};
    embed_u8 options[12];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = options, .src = known, .bytes = 12u);
    start4(17u, options, 12u, 0u);
    end4();
    clean(WIRE_IP4_OPTION);
    options[4] = 25u; // Quick-Start, behind two options that are good
    start4(17u, options, 12u, 0u);
    end4();
    caught(WIRE_IP4_OPTION);
}

void test_the_audit_catches_a_routing_header(void)
{
    static const embed_u8 hop[8] = {43u, 0u, 5u, 2u, 0u, 0u, 1u, 0u};
    static const embed_u8 routing[8] = {59u};
    start6(0u, 0u);
    put(hop, 8u);
    put(routing, 8u);
    end6();
    caught(WIRE_IP6_ROUTING);
    g_frame[54] = 60u; // a Destination Options header in its place
    clean(WIRE_IP6_ROUTING);
}

// A packet in a tunnel of protocol 41 is read as one on a link is.
void test_the_audit_reads_the_packet_in_a_tunnel(void)
{
    static const embed_u8 header[40] = {0x60u, [5] = 8u, [6] = 43u};
    static const embed_u8 routing[8] = {59u};
    start4(41u, header, 0u, 0u);
    put(header, 40u);
    put(routing, 8u);
    end4();
    caught(WIRE_IP6_ROUTING);
    g_frame[34 + 6] = 60u; // a Destination Options header in its place
    clean(WIRE_IP6_ROUTING);
}

// A datagram in a packet of IPv6 has the same rules. One in a fragment has no whole header, so no rule reads it.
void test_the_audit_reads_the_datagram_in_a_packet_of_ipv6(void)
{
    static const embed_u8 retired[8] = {15u};
    embed_u8 inner[28];
    start4(1u, retired, 0u, 0u);
    put(retired, 8u);
    end4();
    caught(WIRE_ICMP4_RETIRED);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = inner, .src = g_frame + 14, .bytes = EMBED_SIZEOF(inner));
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    put16(12u, 0x86DDu);
    g_frame[14] = 0x60u;
    put16(18u, EMBED_SIZEOF(inner));
    g_frame[20] = 4u;
    g_len = 54u;
    put(inner, EMBED_SIZEOF(inner));
    caught(WIRE_ICMP4_RETIRED);
    g_frame[54u + 20u] = 8u;
    clean(WIRE_ICMP4_RETIRED);
}

void test_the_audit_catches_a_retired_icmp_message(void)
{
    static const embed_u8 retired[] = {4u, 13u, 14u, 15u, 16u, 17u, 18u};
    static const embed_u8 good[] = {0u, 3u, 5u, 8u, 9u, 10u, 11u, 12u, 42u, 43u};
    static const embed_u8 body[8] = {0u, 1u}; // a Redirect with this code is for a host
    for (embed_word i = 0u; i < EMBED_SIZEOF(retired) + EMBED_SIZEOF(good); i++)
    {
        const embed_bool bad = (embed_bool)(i < EMBED_SIZEOF(retired));
        start4(1u, body, 0u, 0u);
        put(body, 8u);
        end4();
        g_frame[34] = bad ? retired[i] : good[i - EMBED_SIZEOF(retired)];
        if (bad)
        {
            caught(WIRE_ICMP4_RETIRED);
        }
        else
        {
            clean(WIRE_ICMP4_RETIRED);
        }
    }
}

void test_the_audit_catches_an_experimental_tcp_option(void)
{
    embed_u8 segment[28] = {[12] = 0x70u, [13] = 0x10u, [20] = 1u, [21] = 1u, [22] = 254u, [23] = 4u};
    for (embed_u8 kind = 252u; kind >= 252u; kind++)
    {
        segment[22] = kind;
        start4(6u, segment, 0u, 0u);
        put(segment, 28u);
        end4();
        if (kind >= 253u)
        {
            caught(WIRE_TCP_EXPERIMENT);
        }
        else
        {
            clean(WIRE_TCP_EXPERIMENT);
        }
    }
}

void test_the_audit_catches_ecn_on_a_segment_with_no_data(void)
{
    static const embed_u8 segment[21] = {[12] = 0x50u, [13] = 0x10u};
    for (embed_u8 ecn = 0u; ecn < 4u; ecn++)
    {
        start4(6u, segment, 0u, ecn);
        put(segment, 20u);
        end4();
        const embed_u32 found = wire_audit_find(g_frame, g_len);
        TEST_ASSERT_EQUAL_HEX32((ecn != 0u) ? 1u << WIRE_TCP_ACK_ECT : 0u, found);
        start6(6u, ecn);
        put(segment, 20u);
        end6();
        TEST_ASSERT_EQUAL_HEX32(found, wire_audit_find(g_frame, g_len));
        // With data the codepoint is good, and the rule does not look.
        start6(6u, ecn);
        put(segment, 21u);
        end6();
        TEST_ASSERT_EQUAL_HEX32(0u, wire_audit_find(g_frame, g_len));
    }
}

void test_the_audit_catches_the_udp_options_that_are_not_sent(void)
{
    static const embed_u8 data[4] = {1u, 2u, 3u, 4u};
    embed_u8 options[10] = {0u, 0u, 1u, 5u, 4u, 5u, 0xDCu, 0u};
    for (unsigned c = 0u; c < 3u; c++)
    {
        options[3] = (c == 0u) ? 5u : (c == 1u) ? 127u : 192u;
        start6(17u, 0u);
        put_udp(9u, data, 4u, options, 10u);
        end6();
        if (c == 0u)
        {
            clean(WIRE_UDP_UNSAFE);
            clean(WIRE_UDP_EXPERIMENT);
        }
        else
        {
            caught((c == 1u) ? WIRE_UDP_EXPERIMENT : WIRE_UDP_UNSAFE);
        }
    }
}

// RFC 9868 sec 9 puts a zero ahead of the OCS where the user data has an odd length.
void test_the_audit_finds_the_udp_options_behind_an_odd_length(void)
{
    static const embed_u8 data[3] = {1u, 2u, 3u};
    // The octets are the pad, the OCS, a MDS option of four octets, and the option of the case.
    embed_u8 options[10] = {0u, 0xC0u, 0xC1u, 5u, 4u, 5u, 0xDCu, 6u, 2u, 0u};
    for (unsigned c = 0u; c < 2u; c++)
    {
        options[7] = (c == 0u) ? 6u : 192u;
        start4(17u, options, 0u, 0u);
        put_udp(9u, data, 3u, options, 10u);
        end4();
        if (c == 0u)
        {
            clean(WIRE_UDP_UNSAFE);
        }
        else
        {
            caught(WIRE_UDP_UNSAFE);
        }
    }
}

// RFC 9868 sec 11.4: "The fragment data follows the remainder of the UDP Options and continues to the end of the IP
// datagram". The data of a user has any octet, and an option ahead of it is still one of the library.
void test_the_audit_reads_the_options_of_a_udp_fragment_and_not_its_data(void)
{
    embed_u8 options[20] = {0xC0u, 0xC1u, 3u, 10u, 0u,   22u, 0u,   0u, 0u,   7u,
                            0u,    0u,    6u, 2u,  192u, 2u,  127u, 2u, 200u, 2u};
    for (unsigned c = 0u; c < 3u; c++)
    {
        options[12] = (c == 0u) ? 6u : (c == 1u) ? 192u : 127u;
        start6(17u, 0u);
        put_udp(9u, options, 0u, options, 20u);
        end6();
        if (c == 0u)
        {
            clean(WIRE_UDP_UNSAFE);
            clean(WIRE_UDP_EXPERIMENT);
        }
        else
        {
            caught((c == 1u) ? WIRE_UDP_UNSAFE : WIRE_UDP_EXPERIMENT);
        }
    }
}

void test_the_audit_catches_the_name_of_a_host_in_dhcp(void)
{
    embed_u8 message[256] = {1u, 1u, 6u};
    static const embed_u8 options[] = {99u, 130u, 83u, 99u, 53u, 1u, 1u, 0u, 12u, 3u, 'a', 'b', 'c', 255u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + 236, .src = options, .bytes = EMBED_SIZEOF(options));
    static const embed_u8 codes[3] = {12u, 81u, 61u};
    for (unsigned c = 0u; c < 3u; c++)
    {
        message[244] = codes[c];
        start4(17u, options, 0u, 0u);
        put_udp(67u, message, EMBED_SIZEOF(message), options, 0u);
        end4();
        if (c < 2u)
        {
            caught(WIRE_DHCP4_HOST_NAME);
        }
        else
        {
            clean(WIRE_DHCP4_HOST_NAME);
        }
    }
}

void test_the_audit_catches_an_option_of_dhcpv6_that_is_not_sent(void)
{
    // A Solicit with a Client Identifier, an Elapsed Time and one more.
    embed_u8 message[] = {1u, 0u, 0u, 7u, 0u, 1u, 0u, 2u, 9u, 9u, 0u, 8u, 0u, 2u, 0u, 0u, 0u, 11u, 0u, 1u, 0u};
    static const embed_u8 not_sent[] = {5u,  7u,  9u,  11u, 12u, 13u, 15u, 16u, 17u,
                                        18u, 19u, 23u, 24u, 26u, 32u, 39u, 56u};
    static const embed_u8 sent[] = {1u, 2u, 3u, 4u, 6u, 8u, 14u, 20u, 25u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(not_sent) + EMBED_SIZEOF(sent); i++)
    {
        const embed_bool bad = (embed_bool)(i < EMBED_SIZEOF(not_sent));
        message[17] = bad ? not_sent[i] : sent[i - EMBED_SIZEOF(not_sent)];
        start6(17u, 0u);
        put_udp(547u, message, EMBED_SIZEOF(message), message, 0u);
        end6();
        if (bad)
        {
            caught(WIRE_DHCP6_OPTION);
        }
        else
        {
            clean(WIRE_DHCP6_OPTION);
        }
    }
}

void test_the_audit_catches_an_edns_option(void)
{
    embed_u8 query[] = {0u, 1u, 1u, 0u, 0u,  1u, 0u,    0u, 0u, 0u, 0u, 1u, 1u, 'a', 0u,  0u, 1u,
                        0u, 1u, 0u, 0u, 41u, 4u, 0xD0u, 0u, 0u, 0u, 0u, 0u, 4u, 0u,  10u, 0u, 0u};
    start4(17u, query, 0u, 0u);
    put_udp(53u, query, EMBED_SIZEOF(query), query, 0u);
    end4();
    caught(WIRE_DNS_EDNS_OPTION);
    query[29] = 0u;
    start4(17u, query, 0u, 0u);
    put_udp(53u, query, EMBED_SIZEOF(query) - 4u, query, 0u);
    end4();
    clean(WIRE_DNS_EDNS_OPTION);
}

void test_the_audit_catches_a_frame_of_802_3(void)
{
    static const embed_u8 none[1] = {0u};
    start4(50u, none, 0u, 0u);
    end4();
    clean(WIRE_802_3_LENGTH);
    put16(12u, 0x05DCu);
    caught(WIRE_802_3_LENGTH);
}

void test_the_audit_catches_a_redirect_for_a_network(void)
{
    static const embed_u8 redirect[8] = {5u, 1u};
    for (embed_u8 code = 0u; code < 4u; code++)
    {
        start4(1u, redirect, 0u, 0u);
        put(redirect, 8u);
        end4();
        g_frame[35] = code;
        if (code == 1u)
        {
            clean(WIRE_ICMP4_REDIRECT_NET);
        }
        else
        {
            caught(WIRE_ICMP4_REDIRECT_NET);
        }
    }
}

void test_the_audit_catches_an_extension_structure(void)
{
    static const embed_u8 types[2][3] = {{3u, 11u, 12u}, {1u, 3u, 1u}};
    static const embed_u8 body[16] = {0u};
    for (unsigned c = 0u; c < 12u; c++)
    {
        const unsigned six = c & 1u;
        if (six != 0u)
        {
            start6(58u, 0u);
        }
        else
        {
            start4(1u, body, 0u, 0u);
        }
        const embed_word at = g_len;
        put(body, 16u);
        if (six != 0u)
        {
            end6();
        }
        else
        {
            end4();
        }
        g_frame[at] = types[six][c >> 2];
        g_frame[at + (six ? 4u : 5u)] = (embed_u8)((c & 2u) << 4);
        if ((c & 2u) != 0u)
        {
            caught(WIRE_ICMP_EXTENSION);
        }
        else
        {
            clean(WIRE_ICMP_EXTENSION);
        }
    }
}

void test_the_audit_catches_an_experimental_number(void)
{
    static const embed_u8 body[8] = {0u};
    static const embed_u8 six[6] = {100u, 101u, 127u, 200u, 201u, 255u};
    for (embed_u8 number = 252u; number >= 252u; number++)
    {
        const embed_bool bad = (embed_bool)(number == 253u || number == 254u);
        start4(1u, body, 0u, 0u);
        put(body, 8u);
        end4();
        g_frame[34] = number;
        TEST_ASSERT_EQUAL_HEX32(bad ? 1u << WIRE_EXPERIMENT_NUMBER : 0u, wire_audit_find(g_frame, g_len));
    }
    for (unsigned i = 0u; i < 6u; i++)
    {
        start6(58u, 0u);
        put(body, 8u);
        end6();
        TEST_ASSERT_EQUAL_HEX32(0u, wire_audit_find(g_frame, g_len));
        g_frame[54] = six[i];
        TEST_ASSERT_EQUAL_HEX32(1u << WIRE_EXPERIMENT_NUMBER, wire_audit_find(g_frame, g_len));
    }
}

void test_the_audit_catches_a_hop_by_hop_option(void)
{
    static const embed_u8 hop[8] = {59u, 0u, 5u, 2u, 0u, 0u, 1u, 0u};
    start6(0u, 0u);
    put(hop, 8u);
    end6();
    clean(WIRE_IP6_HOP_OPTION);
    g_frame[56] = 0xC2u; // the Jumbo Payload
    caught(WIRE_IP6_HOP_OPTION);
    g_frame[56] = 5u;
    g_frame[60] = 0x1Eu; // behind the Router Alert
    caught(WIRE_IP6_HOP_OPTION);
}

void test_the_audit_catches_the_other_fields_of_dhcp(void)
{
    static const embed_u8 options[] = {99u, 130u, 83u, 99u, 53u, 1u, 1u, 55u, 4u, 1u, 3u, 121u, 212u, 255u};
    embed_u8 message[256] = {1u, 1u, 6u};
    for (unsigned c = 0u; c < 5u; c++)
    {
        mmgr_buf_zero(message + 44, 192u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + 236, .src = options, .bytes = EMBED_SIZEOF(options));
        message[44] = (c == 1u) ? 12u : 0u;   // the first octet of sname
        message[235] = (c == 2u) ? 255u : 0u; // the last one of file
        message[240] = (c == 3u) ? 52u : 53u; // Option Overload
        message[246] = (c == 4u) ? 7u : 3u;   // a Log Server
        start4(17u, options, 0u, 0u);
        put_udp(67u, message, EMBED_SIZEOF(message), options, 0u);
        end4();
        if (c == 0u)
        {
            clean(WIRE_DHCP4_OVERLOAD);
            clean(WIRE_DHCP4_ASKED);
        }
        else
        {
            caught((c == 4u) ? WIRE_DHCP4_ASKED : WIRE_DHCP4_OVERLOAD);
        }
    }
}

void test_the_audit_catches_another_question(void)
{
    embed_u8 query[] = {0u, 1u, 1u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 1u, 'a', 0u, 0u, 1u, 0u, 1u};
    static const embed_u8 types[] = {1u, 28u, 12u, 11u, 255u, 3u};
    for (unsigned c = 0u; c < 9u; c++)
    {
        query[5] = (c == 7u) ? 2u : 1u;
        query[16] = (c < 6u) ? types[c] : 1u;
        query[18] = (c == 6u) ? 255u : 1u;
        start4(17u, query, 0u, 0u);
        put_udp(53u, query, EMBED_SIZEOF(query), query, 0u);
        end4();
        if (c < 3u || c == 8u)
        {
            clean(WIRE_DNS_QUESTION);
        }
        else
        {
            caught(WIRE_DNS_QUESTION);
        }
    }
}

void test_the_audit_catches_a_question_to_a_group(void)
{
    static const embed_u8 query[] = {0u, 1u, 1u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 1u, 'a', 0u, 0u, 1u, 0u, 1u};
    static const embed_u8 first[3] = {10u, 224u, 255u};
    for (unsigned c = 0u; c < 5u; c++)
    {
        if (c < 3u)
        {
            start4(17u, query, 0u, 0u);
            g_frame[30] = first[c];
        }
        else
        {
            start6(17u, 0u);
            g_frame[38] = (c == 3u) ? 0x20u : 0xFFu;
        }
        put_udp(53u, query, EMBED_SIZEOF(query), query, 0u);
        if (c < 3u)
        {
            end4();
        }
        else
        {
            end6();
        }
        if (c == 0u || c == 3u)
        {
            clean(WIRE_DNS_GROUP);
        }
        else
        {
            caught(WIRE_DNS_GROUP);
        }
    }
}

// A tag of 802.1Q moves the packet, and a later fragment has no header of its protocol.
void test_the_audit_reads_a_tagged_frame_and_no_later_fragment(void)
{
    static const embed_u8 icmp[8] = {13u};
    start4(1u, icmp, 0u, 0u);
    put(icmp, 8u);
    end4();
    TEST_ASSERT_EQUAL_HEX32(1u << WIRE_ICMP4_RETIRED, wire_audit_find(g_frame, g_len));
    embed_u8 tagged[64] = {0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = tagged + 16, .src = g_frame + 12, .bytes = (embed_word)(g_len - 12u));
    tagged[12] = 0x81u;
    TEST_ASSERT_EQUAL_HEX32(1u << WIRE_ICMP4_RETIRED, wire_audit_find(tagged, (embed_word)(g_len + 4u)));
    g_frame[21] = 1u;
    TEST_ASSERT_EQUAL_HEX32(0u, wire_audit_find(g_frame, g_len));
    // No length of a frame makes the audit read behind its end.
    g_frame[21] = 0u;
    for (embed_word len = 0u; len < g_len; len++)
    {
        TEST_ASSERT_EQUAL_HEX32(0u, wire_audit_find(g_frame, len));
    }
}
