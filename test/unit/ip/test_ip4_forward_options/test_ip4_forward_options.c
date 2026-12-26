// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the options of an IPv4 datagram that a router forwards, RFC 1812 sec 5.3.13. Each case has the octets
// of an option area before and after one router.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_forward_options.h"
#include "src/ip/ip4_source_route.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"
#include "src/netif/netif.h"
#include "support/borrows.h"
#include <unity.h>

// RFC 5737 sec 3 has these addresses for documentation.
#define HERE 0xC0000201u
#define OUT 0xC6336401u
#define SRC 0xCB007109u
#define NEXT 0xC6336402u
#define LAST 0xC6336403u
#define NOW 0x01020304u

static uint8_t *netif_mem;
static uint8_t *phy_mem;
static uint8_t g_hdr[IDEMIP_IP4_HDR_MAX];
static Ip4OptionUpdateArgs g_args;

static const uint8_t g_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};

void setUp(void)
{
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    Netif.clear(netif_mem);
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->bind_args.index = 0u;
    ni->bind_args.phy = phy_mem;
    ni->bind_args.hwaddr = g_mac;
    ni->bind_args.mtu = 1500u;
    Netif.bind(netif_mem);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = HERE;
    ni->addr4_args.mask = 0xFFFFFF00u;
    ni->addr4_args.gw = 0u;
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
}

void tearDown(void)
{
}

// A header to HERE with @p len octets of options, which End of Option List fills to 32 bits.
static void header(const uint8_t *options, size_t len)
{
    mmgr_buf_zero(g_hdr, sizeof g_hdr);
    const size_t area = (len + 3u) & ~(size_t)3u;
    const IdemIpIp4Fields fields = {.total_len = (uint16_t)(20u + area),
                                    .id = 1u,
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_UDP,
                                    .src = SRC,
                                    .dst = HERE};
    idemip_ip4_build(g_hdr, &fields);
    for (size_t i = 0u; i < len; i++)
    {
        g_hdr[20u + i] = options[i];
    }
    idemip_ip4_set_ver_ihl(g_hdr, (uint8_t)(5u + (area >> 2)));
    idemip_ip4_recksum(g_hdr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(g_hdr, 20u + area));
    g_args =
        (Ip4OptionUpdateArgs){.hdr = g_hdr, .netif = netif_mem, .out_addr = OUT, .timestamp = NOW, .here = EMBED_TRUE};
}

static Ip4OptionUpdate update(void)
{
    return ip4_forward_options.update(&g_args);
}

// The datagram goes on with @p options and @p dst, and its checksum is good.
static void expect_forward(const uint8_t *options, size_t len, uint32_t dst)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_OPTIONS_OK, update().result);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(options, g_hdr + 20u, len);
    TEST_ASSERT_EQUAL_HEX32(dst, idemip_ip4_dst(g_hdr));
    TEST_ASSERT_EQUAL_HEX32(SRC, idemip_ip4_src(g_hdr));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(g_hdr, idemip_ip4_hdr_len(g_hdr)));
}

// The datagram goes no further, and its header stays as it was.
static void expect_stop(IdemIpIp4OptionResult result, uint8_t pointer)
{
    uint8_t before[sizeof g_hdr];
    for (size_t i = 0u; i < sizeof g_hdr; i++)
    {
        before[i] = g_hdr[i];
    }
    const Ip4OptionUpdate got = update();
    TEST_ASSERT_EQUAL_INT(result, got.result);
    TEST_ASSERT_EQUAL_UINT8(pointer, got.pointer);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(before, g_hdr, sizeof g_hdr);
}

static const uint8_t g_loose[] = {131u, 11u, 4u, 198u, 51u, 100u, 2u, 198u, 51u, 100u, 3u};

// RFC 1812 sec 5.2.4.1: "the next IP Destination Address is the address pointed at by the pointer in that option", and
// a pointer past the end has the datagram at its last destination.
void test_the_next_step_of_a_route_is_the_address_at_the_pointer(void)
{
    header(g_loose, sizeof g_loose);
    Ip4RouteStep step = ip4_forward_options.next(g_hdr);
    TEST_ASSERT_TRUE(step.found);
    TEST_ASSERT_FALSE(step.strict);
    TEST_ASSERT_EQUAL_HEX32(NEXT, step.address);
    g_hdr[20] = 137u;
    g_hdr[22] = 8u;
    step = ip4_forward_options.next(g_hdr);
    TEST_ASSERT_TRUE(step.found);
    TEST_ASSERT_TRUE(step.strict);
    TEST_ASSERT_EQUAL_HEX32(LAST, step.address);
    g_hdr[22] = 12u;
    TEST_ASSERT_FALSE(ip4_forward_options.next(g_hdr).found);
    g_hdr[22] = 5u;
    TEST_ASSERT_FALSE(ip4_forward_options.next(g_hdr).found);
    static const uint8_t other[] = {1u, 7u, 7u, 4u, 0u, 0u, 0u, 0u};
    header(other, sizeof other);
    TEST_ASSERT_FALSE(ip4_forward_options.next(g_hdr).found);
    // No route can be found past an option with no possible length.
    static const uint8_t bad[] = {0xDEu, 1u, 131u, 7u, 4u, 198u, 51u, 100u, 2u};
    header(bad, sizeof bad);
    TEST_ASSERT_FALSE(ip4_forward_options.next(g_hdr).found);
}

// RFC 791 sec 3.1: "the next address in the source route replaces the address in the destination address field, and the
// recorded route address replaces the source address just used, and pointer is increased by four."
void test_a_source_route_takes_its_next_step(void)
{
    static const uint8_t first[] = {131u, 11u, 8u, 198u, 51u, 100u, 1u, 198u, 51u, 100u, 3u};
    static const uint8_t second[] = {131u, 11u, 12u, 198u, 51u, 100u, 1u, 198u, 51u, 100u, 1u};
    header(g_loose, sizeof g_loose);
    expect_forward(first, sizeof first, NEXT);
    expect_forward(second, sizeof second, LAST);
    // The route is empty, so nothing changes.
    expect_forward(second, sizeof second, LAST);
}

// RFC 1812 sec 5.2.4.1 has the next step decide the route of the datagram. A step to this router is one that it takes
// at once, so the route goes by the first step to another host.
void test_a_step_to_this_router_is_one_that_it_takes_at_once(void)
{
    static const uint8_t twice[] = {131u, 11u, 4u, 198u, 51u, 100u, 1u, 198u, 51u, 100u, 3u};
    header(twice, sizeof twice);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 23, .val = HERE, .width = MMGR_ENDIAN_32);
    Ip4RouteStep step = ip4_forward_options.here(g_hdr, netif_mem);
    TEST_ASSERT_TRUE(step.found);
    TEST_ASSERT_EQUAL_HEX32(LAST, step.address);
    TEST_ASSERT_EQUAL_UINT8(8u, g_hdr[22]);

    // An option in error behind the route stops the steps, and the header stays as it was.
    static const uint8_t bad[] = {131u, 7u, 4u, 0u, 0u, 0u, 0u, 0xDEu, 1u};
    header(bad, sizeof bad);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_hdr + 23, .val = HERE, .width = MMGR_ENDIAN_32);
    step = ip4_forward_options.here(g_hdr, netif_mem);
    TEST_ASSERT_TRUE(step.found);
    TEST_ASSERT_EQUAL_HEX32(HERE, step.address);
    TEST_ASSERT_EQUAL_UINT8(4u, g_hdr[22]);
}

// A router that the route does not name leaves it alone: "the address in destination address field has been reached" is
// what starts the step.
void test_a_route_through_another_host_does_not_change(void)
{
    header(g_loose, sizeof g_loose);
    g_args.here = EMBED_FALSE;
    expect_forward(g_loose, sizeof g_loose, HERE);
}

// RFC 1812 sec 5.3.13.5: "Routers MUST support the Record Route option in forwarded packets." A full one goes on
// without an address.
//
// RFC 1122 sec 3.3.5: "A host that is forwarding a source-routed datagram containing a Record Route option MUST update
// that option, if it has room."
// RFC 1812 sec 4.2.2.2: "When a router inserts its address into such an option, it MUST use the IP address of the
// logical interface on which the packet is being sent."
// RFC 1812 sec 5.2.1: "the address inserted MUST be the address of the logical interface on which the packet is sent"
void test_record_route_takes_the_address_of_the_outgoing_interface(void)
{
    static const uint8_t before[] = {7u, 11u, 4u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const uint8_t once[] = {7u, 11u, 8u, 198u, 51u, 100u, 1u, 0u, 0u, 0u, 0u};
    static const uint8_t full[] = {7u, 11u, 12u, 198u, 51u, 100u, 1u, 198u, 51u, 100u, 1u};
    header(before, sizeof before);
    g_args.here = EMBED_FALSE;
    expect_forward(once, sizeof once, HERE);
    expect_forward(full, sizeof full, HERE);
    expect_forward(full, sizeof full, HERE);
}

// RFC 791 sec 3.1, flag 0: "time stamps only, stored in consecutive 32-bit words". A full area counts an overflow.
//
// RFC 1122 sec 3.3.5: "A host that is forwarding a source-routed datagram containing a Timestamp Option MUST add the
// current timestamp to that option"
// RFC 1812 sec 5.3.13.6: "Routers MUST support the timestamp option in forwarded packets."
void test_a_timestamp_goes_in_and_a_full_area_counts_an_overflow(void)
{
    static const uint8_t before[] = {68u, 8u, 5u, 0u, 0u, 0u, 0u, 0u};
    static const uint8_t once[] = {68u, 8u, 9u, 0u, 1u, 2u, 3u, 4u};
    static const uint8_t over[] = {68u, 8u, 9u, 0x10u, 1u, 2u, 3u, 4u};
    header(before, sizeof before);
    expect_forward(once, sizeof once, HERE);
    expect_forward(over, sizeof over, HERE);
    // "or the overflow count itself overflows, the original datagram is considered to be in error"
    g_hdr[23] = 0xF0u;
    idemip_ip4_recksum(g_hdr);
    expect_stop(IDEMIP_IP4_OPTIONS_PROBLEM, 23u);
}

// Flag 1: "each timestamp is preceded with internet address of the registering entity".
void test_a_timestamp_with_the_address_of_the_router(void)
{
    static const uint8_t before[] = {68u, 12u, 5u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const uint8_t after[] = {68u, 12u, 13u, 1u, 198u, 51u, 100u, 1u, 1u, 2u, 3u, 4u};
    header(before, sizeof before);
    expect_forward(after, sizeof after, HERE);
}

// RFC 1812 sec 5.3.13.6, flag 3: "the router MUST add its timestamp if the next prespecified address matches any of the
// router's IP addresses." HERE is not the address of the outgoing interface, and it still matches.
void test_a_timestamp_for_an_address_that_the_sender_chose(void)
{
    static const uint8_t before[] = {68u, 12u, 5u, 3u, 192u, 0u, 2u, 1u, 0u, 0u, 0u, 0u};
    static const uint8_t after[] = {68u, 12u, 13u, 3u, 192u, 0u, 2u, 1u, 1u, 2u, 3u, 4u};
    static const uint8_t other[] = {68u, 12u, 5u, 3u, 192u, 0u, 2u, 7u, 0u, 0u, 0u, 0u};
    header(before, sizeof before);
    expect_forward(after, sizeof after, HERE);
    header(other, sizeof other);
    expect_forward(other, sizeof other, HERE);
    header(before, sizeof before);
    g_args.netif = NULL;
    expect_forward(before, sizeof before, HERE);
}

// RFC 1812 sec 5.3.13.1: "Unrecognized IP options in forwarded packets MUST be passed through unchanged." Sec 5.3.13.3
// has the same for the Stream Identifier. The Record Route behind them still takes its address.
//
// RFC 791 sec 3.2: "each internet module must be able to parse every option"
// RFC 1812 sec 4.2.2.6: "A router MUST ignore IP options which it does not recognize."
// RFC 1812 sec 5.3.13.3: "If the Stream Identifier option is present in a packet forwarded by the router, the option
// MUST be ignored and passed through unchanged."
// RFC 7126 sec 4.1.5: "Routers, security gateways, and firewalls SHOULD NOT drop packets because they contain this
// option."
// RFC 7126 sec 4.2.5: "Routers, security gateways, and firewalls SHOULD NOT drop packets because they contain this
// option."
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
void test_an_option_that_the_router_does_not_know_does_not_change(void)
{
    static const uint8_t before[] = {1u, 0x88u, 4u, 0x12u, 0x34u, 0xDEu, 3u, 0x55u, 7u, 7u, 4u, 0u, 0u, 0u, 0u};
    static const uint8_t after[] = {1u, 0x88u, 4u, 0x12u, 0x34u, 0xDEu, 3u, 0x55u, 7u, 7u, 8u, 198u, 51u, 100u, 1u};
    header(before, sizeof before);
    expect_forward(after, sizeof after, HERE);
    header(before, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_OPTIONS_OK, update().result);
    TEST_ASSERT_EQUAL_HEX32(HERE, idemip_ip4_dst(g_hdr));
}

// One datagram with each of the three options, in two orders. Each one gets its own entry.
//
// RFC 791 sec 3.1: "They must be implemented by all IP modules (host and gateways)."
void test_three_options_in_one_datagram(void)
{
    static const uint8_t route_first[] = {131u, 7u, 4u, 198u, 51u, 100u, 2u, 7u, 7u, 4u, 0u,
                                          0u,   0u, 0u, 68u,  8u,  5u,   0u, 0u, 0u, 0u, 0u};
    static const uint8_t route_done[] = {131u, 7u,   8u, 198u, 51u, 100u, 1u, 7u, 7u, 8u, 198u,
                                         51u,  100u, 1u, 68u,  8u,  9u,   0u, 1u, 2u, 3u, 4u};
    static const uint8_t stamp_first[] = {68u, 8u, 5u, 0u, 0u,   0u, 0u, 0u,   7u,  7u,   4u,
                                          0u,  0u, 0u, 0u, 131u, 7u, 4u, 198u, 51u, 100u, 2u};
    static const uint8_t stamp_done[] = {68u,  8u,  9u,   0u, 1u,   2u, 3u, 4u,   7u,  7u,   8u,
                                         198u, 51u, 100u, 1u, 131u, 7u, 8u, 198u, 51u, 100u, 1u};
    header(route_first, sizeof route_first);
    expect_forward(route_done, sizeof route_done, NEXT);
    header(stamp_first, sizeof stamp_first);
    expect_forward(stamp_done, sizeof stamp_done, NEXT);
}

// The next host can have a Link-Local address (RFC 3927). Ip4Forward.decide has the rule for one that must go further.
void test_a_link_local_address_is_a_host(void)
{
    static const uint8_t before[] = {131u, 7u, 4u, 169u, 254u, 1u, 2u};
    static const uint8_t after[] = {131u, 7u, 8u, 198u, 51u, 100u, 1u};
    header(before, sizeof before);
    expect_forward(after, sizeof after, 0xA9FE0102u);
}

// The octet that each error names. RFC 1812 sec 5.2.4.1 has two source routes in one datagram as an error "whose
// pointer points at the beginning of the second source route option". RFC 791 sec 3.1 has each option at most once, and
// RFC 6274 sec 3.13.2 has the tests of the lengths and the pointers.
//
// RFC 1812 sec 4.3.3.5: "A router MUST generate a Parameter Problem message for any error not specifically covered by
// another ICMP message."
void test_each_error_names_its_octet(void)
{
    static const struct
    {
        uint8_t options[16];
        uint8_t len;
        uint8_t pointer;
    } cases[] = {
        {{131u, 7u, 4u, 198u, 51u, 100u, 2u, 137u, 7u, 4u, 198u, 51u, 100u, 3u}, 14u, 27u}, // two source routes
        {{7u, 7u, 8u, 0u, 0u, 0u, 0u, 7u, 7u, 4u, 0u, 0u, 0u, 0u}, 14u, 27u},               // two Record Routes
        {{68u, 4u, 5u, 0u, 68u, 4u, 5u, 0u}, 8u, 24u},                                      // two Timestamps
        {{131u, 8u, 4u, 198u, 51u, 100u, 2u, 0u}, 8u, 21u},                                 // half an address
        {{131u, 7u, 3u, 198u, 51u, 100u, 2u}, 7u, 22u},                                     // a pointer below 4
        {{131u, 7u, 5u, 198u, 51u, 100u, 2u}, 7u, 22u},                                     // inside an address
        {{131u, 7u, 4u, 224u, 0u, 0u, 1u}, 7u, 23u},                                        // a group as the next host
        {{131u, 7u, 4u, 255u, 255u, 255u, 255u}, 7u, 23u},                                  // each host of the link
        {{7u, 6u, 4u, 0u, 0u, 0u}, 6u, 21u},                                                // too short for an address
        {{7u, 7u, 0u, 0u, 0u, 0u, 0u}, 7u, 22u},                                            // no pointer
        {{7u, 2u}, 2u, 21u},                                                                // no room for a pointer
        {{68u, 3u, 5u}, 3u, 21u},                                                           // no overflow octet
        {{68u, 8u, 4u, 0u, 0u, 0u, 0u, 0u}, 8u, 22u},                                       // a pointer below 5
        {{68u, 8u, 6u, 0u, 0u, 0u, 0u, 0u}, 8u, 22u},                                       // inside a timestamp
        {{68u, 12u, 9u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u}, 12u, 22u},                     // inside a pair
        {{68u, 7u, 5u, 0u, 0u, 0u, 0u}, 7u, 21u},                                           // half a timestamp
        {{68u, 8u, 5u, 1u, 0u, 0u, 0u, 0u}, 8u, 21u},                                       // half a pair
        {{68u, 8u, 5u, 2u, 0u, 0u, 0u, 0u}, 8u, 23u},                                       // a flag with no meaning
        {{1u, 1u, 0xDEu, 1u}, 4u, 23u},                                                     // a length below 2
        {{0xDEu, 5u, 0u, 0u}, 4u, 21u},                                                     // past the header
        {{1u, 1u, 1u, 0xDEu}, 4u, 23u},                                                     // no length at all
    };
    for (size_t i = 0u; i < sizeof cases / sizeof cases[0]; i++)
    {
        header(cases[i].options, cases[i].len);
        expect_stop(IDEMIP_IP4_OPTIONS_PROBLEM, cases[i].pointer);
    }
}

// The three settings of RFC 7126 sec 4.3.5, for each option on its own.
//
// RFC 7126 sec 4.3.5: "SHOULD implement an option-specific configuration knob to select whether packets with this
// option are dropped, packets with this IP option are forwarded as if they did not contain this IP option, or packets
// with this option are processed and forwarded as per [RFC0791]."
// RFC 7126 sec 4.4.5: "SHOULD implement an option-specific configuration knob to select whether packets with this
// option are dropped, packets with this IP option are forwarded as if they did not contain this IP option, or packets
// with this option are processed and forwarded as per [RFC0791]."
// RFC 7126 sec 4.5.5: "SHOULD implement an option-specific configuration knob to select whether packets with this
// option are dropped, packets with this IP option are forwarded as if they did not contain this IP option, or packets
// with this option are processed and forwarded as per [RFC0791]."
void test_each_option_has_its_own_rule(void)
{
    static const uint8_t record[] = {7u, 7u, 4u, 0u, 0u, 0u, 0u};
    static const uint8_t stamp[] = {68u, 8u, 5u, 0u, 0u, 0u, 0u, 0u};
    header(g_loose, sizeof g_loose);
    g_args.source_route = IDEMIP_IP4_OPTION_PASS;
    expect_forward(g_loose, sizeof g_loose, HERE);
    g_args.source_route = IDEMIP_IP4_OPTION_DROP;
    expect_stop(IDEMIP_IP4_OPTIONS_DROP, 0u);
    // The drop is for the router that the route does not name, too.
    g_args.here = EMBED_FALSE;
    expect_stop(IDEMIP_IP4_OPTIONS_DROP, 0u);
    header(record, sizeof record);
    g_args.record_route = IDEMIP_IP4_OPTION_PASS;
    expect_forward(record, sizeof record, HERE);
    g_args.record_route = IDEMIP_IP4_OPTION_DROP;
    expect_stop(IDEMIP_IP4_OPTIONS_DROP, 0u);
    header(stamp, sizeof stamp);
    g_args.timestamps = IDEMIP_IP4_OPTION_PASS;
    expect_forward(stamp, sizeof stamp, HERE);
    g_args.timestamps = IDEMIP_IP4_OPTION_DROP;
    expect_stop(IDEMIP_IP4_OPTIONS_DROP, 0u);
}

// --- the Echo Reply of RFC 1122 sec 3.2.2.6 -----------------------------------

static uint8_t g_reply[IDEMIP_IP4_HDR_MAX];
static Ip4OptionReplyArgs g_back;

// The header of a reply to the request in g_hdr, with a message of 8 octets behind it.
static void reply_header(uint16_t total_len)
{
    const IdemIpIp4Fields fields = {
        .total_len = total_len, .id = 2u, .ttl = 64u, .proto = IDEMIP_IP4_PROTO_ICMP, .src = HERE, .dst = SRC};
    mmgr_buf_zero(g_reply, sizeof g_reply);
    idemip_ip4_build(g_reply, &fields);
    g_back = (Ip4OptionReplyArgs){.request = g_hdr, .hdr = g_reply, .netif = netif_mem, .addr = HERE, .timestamp = NOW};
}

// A request with the @p len octets at @p options gets a reply with the @p want_len octets at @p want.
static void expect_reply(const uint8_t *options, size_t len, const uint8_t *want, size_t want_len)
{
    uint8_t request[sizeof g_hdr];
    header(options, len);
    for (size_t i = 0u; i < sizeof request; i++)
    {
        request[i] = g_hdr[i];
    }
    reply_header(28u);
    TEST_ASSERT_EQUAL_size_t(want_len, ip4_forward_options.reply_len(g_hdr));
    TEST_ASSERT_EQUAL_size_t(want_len, ip4_forward_options.reply(&g_back));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(request, g_hdr, sizeof request);
    TEST_ASSERT_EQUAL_size_t(20u + want_len, idemip_ip4_hdr_len(g_reply));
    TEST_ASSERT_EQUAL_UINT16(28u + want_len, idemip_ip4_total_len(g_reply));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(g_reply, 28u + want_len));
    if (want_len != 0u)
    {
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want, g_reply + 20u, want_len);
    }
}

// The reply goes out with the header that it had.
static void expect_no_options(void)
{
    uint8_t before[sizeof g_reply];
    for (size_t i = 0u; i < sizeof g_reply; i++)
    {
        before[i] = g_reply[i];
    }
    TEST_ASSERT_EQUAL_size_t(0u, ip4_forward_options.reply(&g_back));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(before, g_reply, sizeof g_reply);
}

// RFC 1122 sec 3.2.2.6: "this option (these options) SHOULD be updated to include the current host and included in the
// IP header of the Echo Reply message". Each option keeps the room that is left, for the way back.
//
// RFC 1812 sec 4.3.3.6: "this option (these options) SHOULD be updated to include the current router and included in
// the IP header of the Echo Reply message, without truncation."
void test_a_reply_has_the_record_with_this_host_in_it(void)
{
    static const uint8_t record[] = {7u, 15u, 8u, 198u, 51u, 100u, 2u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const uint8_t recorded[] = {7u, 15u, 12u, 198u, 51u, 100u, 2u, 192u, 0u, 2u, 1u, 0u, 0u, 0u, 0u, 0u};
    expect_reply(record, sizeof record, recorded, sizeof recorded);

    static const uint8_t alone[] = {68u, 12u, 5u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const uint8_t alone_after[] = {68u, 12u, 9u, 0u, 1u, 2u, 3u, 4u, 0u, 0u, 0u, 0u};
    expect_reply(alone, sizeof alone, alone_after, sizeof alone_after);

    static const uint8_t pair[] = {68u, 12u, 5u, 1u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const uint8_t pair_after[] = {68u, 12u, 13u, 1u, 192u, 0u, 2u, 1u, 1u, 2u, 3u, 4u};
    expect_reply(pair, sizeof pair, pair_after, sizeof pair_after);
}

// Two options keep their order, and each other option of the request stays out of the reply.
void test_a_reply_has_both_options_and_no_other(void)
{
    static const uint8_t request[] = {1u, 148u, 4u, 0u, 0u, 68u, 8u, 5u, 0u, 0u,
                                      0u, 0u,   0u, 7u, 7u, 4u,  0u, 0u, 0u, 0u};
    static const uint8_t want[] = {68u, 8u, 9u, 0u, 1u, 2u, 3u, 4u, 7u, 7u, 8u, 192u, 0u, 2u, 1u, 0u};
    expect_reply(request, sizeof request, want, sizeof want);
    static const uint8_t alert[] = {148u, 4u, 0u, 0u};
    expect_reply(alert, sizeof alert, NULL, 0u);
    expect_reply(NULL, 0u, NULL, 0u);
}

// "without 'truncation'": a full option goes back whole. RFC 1812 sec 4.2.2.1 (e): "If space is not present, the
// router MUST increment the Overflow Count in the option." A pre-specified address of another host takes no timestamp.
void test_a_full_option_goes_back_whole(void)
{
    static const uint8_t record[] = {7u, 7u, 8u, 198u, 51u, 100u, 2u};
    static const uint8_t recorded[] = {7u, 7u, 8u, 198u, 51u, 100u, 2u, 0u};
    expect_reply(record, sizeof record, recorded, sizeof recorded);
    static const uint8_t stamp[] = {68u, 8u, 9u, 0x20u, 9u, 9u, 9u, 9u};
    static const uint8_t stamped[] = {68u, 8u, 9u, 0x30u, 9u, 9u, 9u, 9u};
    expect_reply(stamp, sizeof stamp, stamped, sizeof stamped);
    static const uint8_t other[] = {68u, 12u, 5u, 3u, 198u, 51u, 100u, 2u, 0u, 0u, 0u, 0u};
    expect_reply(other, sizeof other, other, sizeof other);
    static const uint8_t chosen[] = {68u, 12u, 5u, 3u, 192u, 0u, 2u, 1u, 0u, 0u, 0u, 0u};
    static const uint8_t chosen_after[] = {68u, 12u, 13u, 3u, 192u, 0u, 2u, 1u, 1u, 2u, 3u, 4u};
    expect_reply(chosen, sizeof chosen, chosen_after, sizeof chosen_after);
}

// The tests of RFC 6274 sec 3.13.2.5 and sec 3.13.2.7. The Echo is still answered, without an option.
void test_an_area_in_error_gives_the_reply_no_option(void)
{
    static const struct
    {
        uint8_t options[16];
        size_t len;
    } cases[] = {
        {{7u, 7u, 5u, 0u, 0u, 0u, 0u}, 7u},                              // the pointer of Record Route
        {{7u, 7u, 4u, 0u, 0u, 0u, 0u, 7u, 7u, 4u, 0u, 0u, 0u, 0u}, 14u}, // two of them
        {{68u, 8u, 5u, 2u, 0u, 0u, 0u, 0u}, 8u},                         // a flag that RFC 791 does not have
        {{68u, 8u, 9u, 0xF0u, 0u, 0u, 0u, 0u}, 8u},                      // an Overflow Count that is full
        {{68u, 4u, 5u, 0u, 68u, 4u, 5u, 0u}, 8u},                        // two Timestamps
        {{7u, 7u, 4u, 0u, 0u, 0u, 0u, 148u, 9u, 0u, 0u, 0u}, 12u},       // a length past the area
    };
    for (size_t i = 0u; i < sizeof cases / sizeof cases[0]; i++)
    {
        expect_reply(cases[i].options, cases[i].len, NULL, 0u);
    }
}

// The settings of RFC 7126 sec 4.7.5: a host that does not give its clock away leaves the Timestamp out.
void test_a_rule_leaves_an_option_out_of_the_reply(void)
{
    static const uint8_t request[] = {7u, 7u, 4u, 0u, 0u, 0u, 0u, 68u, 8u, 5u, 0u, 0u, 0u, 0u, 0u};
    static const uint8_t record[] = {7u, 7u, 8u, 192u, 0u, 2u, 1u, 0u};
    static const uint8_t stamp[] = {68u, 8u, 9u, 0u, 1u, 2u, 3u, 4u};
    header(request, sizeof request);
    reply_header(28u);
    g_back.timestamps = IDEMIP_IP4_OPTION_PASS;
    TEST_ASSERT_EQUAL_size_t(8u, ip4_forward_options.reply(&g_back));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(record, g_reply + 20u, sizeof record);
    reply_header(28u);
    g_back.record_route = IDEMIP_IP4_OPTION_DROP;
    TEST_ASSERT_EQUAL_size_t(8u, ip4_forward_options.reply(&g_back));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(stamp, g_reply + 20u, sizeof stamp);
}

// The return route of sec 3.2.2.6 and the two options share the 40 octets. A request that held them has a reply that
// holds them.
void test_the_options_go_behind_the_return_route(void)
{
    static const uint8_t record[] = {7u, 7u, 4u, 0u, 0u, 0u, 0u};
    static const uint8_t recorded[] = {7u, 7u, 8u, 192u, 0u, 2u, 1u, 0u};
    Ip4SourceRoute route = {.count = 7u};
    for (uint8_t hop = 0u; hop < route.count; hop++)
    {
        route.hop[hop] = NEXT + hop;
    }
    header(record, sizeof record);
    reply_header(28u);
    TEST_ASSERT_EQUAL_size_t(32u, ip4_source_route.write(&(Ip4RouteWriteArgs){.hdr = g_reply, .route = &route}));
    TEST_ASSERT_EQUAL_size_t(8u, ip4_forward_options.reply(&g_back));
    TEST_ASSERT_EQUAL_size_t(60u, idemip_ip4_hdr_len(g_reply));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(recorded, g_reply + 52u, sizeof recorded);
    TEST_ASSERT_EQUAL_HEX32(NEXT, idemip_ip4_dst(g_reply));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, idemip_ip4_verify(g_reply, 68u));

    // One more hop leaves four octets, and the option needs eight.
    route.hop[7] = LAST;
    route.count = 8u;
    reply_header(28u);
    TEST_ASSERT_EQUAL_size_t(36u, ip4_source_route.write(&(Ip4RouteWriteArgs){.hdr = g_reply, .route = &route}));
    expect_no_options();
}

// Nothing goes behind an End of Option List, where no host reads it, and a datagram has at most 65535 octets.
void test_a_reply_with_no_room_stays_as_it_was(void)
{
    static const uint8_t record[] = {7u, 7u, 4u, 0u, 0u, 0u, 0u};
    static const uint8_t bad[] = {148u, 9u, 0u, 0u};
    header(record, sizeof record);
    reply_header(65532u);
    expect_no_options();
    reply_header(32u);
    idemip_ip4_set_ver_ihl(g_reply, 6u);
    idemip_ip4_recksum(g_reply);
    expect_no_options();
    for (size_t i = 0u; i < sizeof bad; i++)
    {
        g_reply[20u + i] = bad[i];
    }
    idemip_ip4_recksum(g_reply);
    expect_no_options();
}
