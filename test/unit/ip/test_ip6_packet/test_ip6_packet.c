// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for one IPv6 packet of this host: which operands can make one, and the octets of it.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip6_packet.h"

#include "src/ip/flow6.h"
#include "src/ip/ipv6.h"
#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define NH_UDPLITE 136u

static const embed_u8 g_src[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 1u};
static const embed_u8 g_dst[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 9u};
static embed_u8 *flow_mem;
static embed_u8 g_out[512];
static embed_u8 g_payload[64];
static Ip6PacketArgs g_args;

// The label that Flow6 has for the two ports and the protocol.
static embed_u32 label_of(embed_u16 src_port, embed_u16 dst_port, embed_u8 protocol)
{
    Flow6Io *const flow = IDEMIP_FLOW6_IO(flow_mem);
    flow->label_args =
        (Flow6LabelArgs){.dst = g_dst, .src = g_src, .dst_port = dst_port, .src_port = src_port, .protocol = protocol};
    Flow6.label(flow_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, flow->status);
    return flow->label;
}

static void build(void)
{
    Ip6PacketArgs args = g_args;
    TEST_ASSERT_TRUE(ip6_packet.valid(&g_args));
    args.flow_label = ip6_packet.label(&g_args);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = CANARY, .bytes = EMBED_SIZEOF(g_out));
    ip6_packet.build(&args, g_out);
    TEST_ASSERT_EQUAL_HEX8(CANARY, g_out[IDEMIP_IPV6_HDR_LEN + g_args.ext_len + g_args.payload_len]);
}

void setUp(void)
{
    static const embed_u8 key[64] = {9u, 8u, 7u};
    idemip_test_borrow(&flow_mem, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    Flow6.clear(flow_mem);
    IDEMIP_FLOW6_IO(flow_mem)->seed_args.key = key;
    Flow6.seed(flow_mem);
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_payload); i++)
    {
        g_payload[i] = (embed_u8)(i + 1u);
    }
    g_args = (Ip6PacketArgs){.payload = g_payload,
                             .src = g_src,
                             .dst = g_dst,
                             .payload_len = 40u,
                             .proto = IDEMIP_IP6_NH_UDP,
                             .traffic_class = 0xB9u,
                             .hop_limit = 63u};
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// RFC 8200 sec 3, field by field.
void test_a_packet_with_no_extension_header(void)
{
    build();
    TEST_ASSERT_EQUAL_UINT8(6u, idemip_ip6_version(g_out));
    TEST_ASSERT_EQUAL_HEX8(0xB9u, idemip_ip6_traffic_class(g_out));
    TEST_ASSERT_EQUAL_HEX32(0u, idemip_ip6_flow_label(g_out));
    TEST_ASSERT_EQUAL_UINT16(40u, idemip_ip6_payload_len(g_out));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, idemip_ip6_next_hdr(g_out));
    TEST_ASSERT_EQUAL_UINT8(63u, idemip_ip6_hop_limit(g_out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_src, idemip_ip6_src(g_out), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_dst, idemip_ip6_dst(g_out), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, g_out + IDEMIP_IPV6_HDR_LEN, 40u);
    // RFC 8200 sec 4.7: No Next Header has nothing behind it.
    g_args.payload = EMBED_NULL;
    g_args.payload_len = 0u;
    g_args.proto = IDEMIP_IP6_NH_NONE;
    build();
    TEST_ASSERT_EQUAL_UINT16(0u, idemip_ip6_payload_len(g_out));
}

// RFC 8200 sec 4.1: the extension headers are between the header and the upper layer, and the last one names it.
void test_a_packet_with_extension_headers(void)
{
    static const embed_u8 ext[24] = {IDEMIP_IP6_NH_DSTOPTS, 0u, 1u, 4u, 0u, 0u, 0u, 0u, IDEMIP_IP6_NH_UDP, 1u, 1u, 12u};
    g_args.ext = ext;
    g_args.ext_len = EMBED_SIZEOF(ext);
    g_args.ext_type = IDEMIP_IP6_NH_HOPOPT;
    build();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_HOPOPT, idemip_ip6_next_hdr(g_out));
    TEST_ASSERT_EQUAL_UINT16(64u, idemip_ip6_payload_len(g_out));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(ext, g_out + IDEMIP_IPV6_HDR_LEN, EMBED_SIZEOF(ext));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_payload, g_out + IDEMIP_IPV6_HDR_LEN + EMBED_SIZEOF(ext), 40u);
    const IdemIpIp6Chain chain = idemip_ip6_walk(g_out, IDEMIP_IPV6_HDR_LEN + 64u);
    TEST_ASSERT_TRUE(chain.ok);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, chain.next_hdr);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV6_HDR_LEN + EMBED_SIZEOF(ext), chain.offset);
}

void test_operands_that_make_no_packet(void)
{
    g_args.payload = EMBED_NULL;
    TEST_ASSERT_FALSE_MESSAGE(ip6_packet.valid(&g_args), "a payload of 40 octets nowhere");
    g_args.payload = g_payload;
    g_args.flow_label = IDEMIP_IP6_FLOW_MASK + 1u;
    TEST_ASSERT_FALSE_MESSAGE(ip6_packet.valid(&g_args), "a Flow Label of 21 bits");
    g_args.flow_label = 0u;
    g_args.proto = IDEMIP_IP6_NH_ROUTING;
    TEST_ASSERT_FALSE_MESSAGE(ip6_packet.valid(&g_args), "an extension header as the upper layer");
}

// A receiver walks the headers, so each one has to end within them, and the last one has to name the upper layer.
void test_extension_headers_that_make_no_packet(void)
{
    static const struct
    {
        const char *what;
        embed_u8 type;
        embed_u8 len;
        embed_u8 ext[16];
    } bad[] = {
        {"a length that is no multiple of eight", IDEMIP_IP6_NH_DSTOPTS, 12u, {IDEMIP_IP6_NH_UDP, 0u}},
        {"a type that is no extension header", IDEMIP_IP6_NH_TCP, 8u, {IDEMIP_IP6_NH_UDP, 0u}},
        {"a Fragment header, which the send path writes", IDEMIP_IP6_NH_FRAGMENT, 8u, {IDEMIP_IP6_NH_UDP, 0u}},
        {"a header that is longer than the octets", IDEMIP_IP6_NH_DSTOPTS, 8u, {IDEMIP_IP6_NH_UDP, 1u}},
        {"a last header that names another layer", IDEMIP_IP6_NH_DSTOPTS, 8u, {IDEMIP_IP6_NH_TCP, 0u}},
        {"a Hop-by-Hop Options header in second place",
         IDEMIP_IP6_NH_DSTOPTS,
         16u,
         {IDEMIP_IP6_NH_HOPOPT, 0u, 1u, 4u, 0u, 0u, 0u, 0u, IDEMIP_IP6_NH_UDP, 0u}},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(bad) / EMBED_SIZEOF(bad[0]); i++)
    {
        g_args.ext = bad[i].ext;
        g_args.ext_len = bad[i].len;
        g_args.ext_type = bad[i].type;
        TEST_ASSERT_FALSE_MESSAGE(ip6_packet.valid(&g_args), bad[i].what);
    }
    g_args.ext = EMBED_NULL;
    g_args.ext_len = 8u;
    TEST_ASSERT_FALSE_MESSAGE(ip6_packet.valid(&g_args), "headers of eight octets nowhere");
}

// RFC 6437 sec 3 has a label for each flow, and sec 2 the ports in what makes one. A label of the caller stays.
//
// RFC 6437 sec 1: "IPv6 source nodes SHOULD be able to label known flows (e.g., TCP connections and application
// streams), even if the node itself does not require any flow-specific treatment." RFC 6437 sec 3: "A source node that
// does not otherwise set the flow label MUST set its value to zero."
void test_the_flow_label_is_the_one_of_the_flow(void)
{
    build();
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, idemip_ip6_flow_label(g_out), "a label with no unit that makes one");
    static const embed_u8 with_ports[] = {IDEMIP_IP6_NH_TCP, IDEMIP_IP6_NH_UDP, NH_UDPLITE};
    g_args.flow6 = flow_mem;
    for (embed_word i = 0u; i < EMBED_SIZEOF(with_ports); i++)
    {
        g_args.proto = with_ports[i];
        build();
        TEST_ASSERT_EQUAL_HEX32(label_of(0x0102u, 0x0304u, with_ports[i]), idemip_ip6_flow_label(g_out));
    }
    g_args.proto = IDEMIP_IP6_NH_ICMPV6;
    build();
    TEST_ASSERT_EQUAL_HEX32(label_of(0u, 0u, IDEMIP_IP6_NH_ICMPV6), idemip_ip6_flow_label(g_out));
    g_args.proto = IDEMIP_IP6_NH_UDP;
    g_args.payload_len = 3u;
    build();
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(label_of(0u, 0u, IDEMIP_IP6_NH_UDP), idemip_ip6_flow_label(g_out),
                                    "three octets have no two ports");
    g_args.flow_label = 0xABCDEu;
    build();
    TEST_ASSERT_EQUAL_HEX32(0xABCDEu, idemip_ip6_flow_label(g_out));
    // RFC 6437 sec 3: a source that has no label for a flow sends zero.
    Flow6.clear(flow_mem);
    g_args.flow_label = 0u;
    build();
    TEST_ASSERT_EQUAL_HEX32(0u, idemip_ip6_flow_label(g_out));
}

// RFC 7112 sec 5 has the whole header chain in the first fragment, so the fragmenter hears how long the last one is.
void test_the_length_of_the_upper_layer_header(void)
{
    g_payload[12] = 0x80u;
    g_args.proto = IDEMIP_IP6_NH_TCP;
    TEST_ASSERT_EQUAL_UINT16(32u, ip6_packet.upper_len(&g_args));
    g_args.payload_len = 24u;
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(24u, ip6_packet.upper_len(&g_args), "no more than there is");
    g_args.payload_len = 12u;
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(12u, ip6_packet.upper_len(&g_args), "no Data Offset is there");
    g_args.payload_len = 40u;
    static const embed_u8 eight[] = {IDEMIP_IP6_NH_UDP, NH_UDPLITE, IDEMIP_IP6_NH_ICMPV6};
    for (embed_word i = 0u; i < EMBED_SIZEOF(eight); i++)
    {
        g_args.proto = eight[i];
        TEST_ASSERT_EQUAL_UINT16(8u, ip6_packet.upper_len(&g_args));
    }
    g_args.proto = 200u;
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, ip6_packet.upper_len(&g_args), "a layer that this unit does not know");
}
