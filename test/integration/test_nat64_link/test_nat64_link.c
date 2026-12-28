// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The discovery of the NAT64 prefixes with a DNS query (RFC 7050), on a link with a router that is also a DNS64 server.
// The suite plays both. The host runs from its receive path and its tick alone, and no case asks a question for it.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/nd_host.h"

#include "src/ip/pseudo.h"
#include "src/udp/udp.h"

#define RECORDS 5u
#define FOREVER_S 0xFFFFFFFFu
#define HOUR 3600000u

// RFC 7050 sec 3.4 has these three answers in its figure, with the Well-Known Prefix as the last one.
static const Addr6 g_nsp42 = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x42u, [12] = 192u, 0u, 0u, 170u};
static const Addr6 g_nsp43 = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x43u, [12] = 192u, 0u, 0u, 170u};
static const Addr6 g_wkp = {0u, 0x64u, 0xFFu, 0x9Bu, [12] = 192u, 0u, 0u, 170u};
static const Addr6 g_plain_host = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x44u, [15] = 1u};

// What the server says, and what it heard.
static struct
{
    const embed_u8 *records[RECORDS];
    unsigned count;
    embed_u32 ttl_s;
    embed_u8 rcode;
    embed_bool silent;
    unsigned asks;
    embed_u32 at; // the time of the last question
    embed_u8 question[FRAME];
    embed_word question_len;
} g_server;

static void answer_question(const embed_u8 *ip)
{
    static embed_u8 frame[FRAME];
    const embed_u8 *const asked = ip + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const out = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const udp = out + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *const msg = udp + IDEMIP_UDP_HDR_LEN;
    embed_word name = 0u;
    while (g_server.question[IDEMIP_DNS_HDR_LEN + name] != 0u)
    {
        name = (embed_word)(name + (1u + (embed_word)g_server.question[IDEMIP_DNS_HDR_LEN + name]));
    }
    embed_word len = IDEMIP_DNS_HDR_LEN + name + 1u + IDEMIP_DNS_QFIXED_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg, .src = g_server.question, .bytes = len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u, .val = (embed_u16)(0x8180u | g_server.rcode),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 6u, .val = (embed_u16)g_server.count,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 8u, .val = 0u, .width = MMGR_ENDIAN_32);
    for (unsigned i = 0u; i < g_server.count; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len, .val = 0xC00Cu, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 2u, .val = (embed_u16)IDEMIP_DNS_TYPE_AAAA,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 4u, .val = IDEMIP_DNS_CLASS_IN,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 6u, .val = g_server.ttl_s,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 10u, .val = IDEMIP_DNS_AAAA_RDLEN,
                   .width = MMGR_ENDIAN_16);
        keep(msg + len + 12u, g_server.records[i]);
        len += 12u + IDEMIP_DNS_AAAA_RDLEN;
    }
    const embed_u16 udp_len = (embed_u16)(IDEMIP_UDP_HDR_LEN + len);
    const IdemIpIp6BuildArgs header = {.src = idemip_ip6_dst(ip),
                                       .dst = idemip_ip6_src(ip),
                                       .payload_len = udp_len,
                                       .next_hdr = IDEMIP_UDP_PROTO,
                                       .hop_limit = 64u};
    idemip_eth_build(frame, g_mac[0], g_mac[ROUTER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    idemip_ip6_build(out, &header);
    udp_write.build(udp, IDEMIP_DNS_PORT, idemip_udp_src_port(asked), udp_len);
    embed_u32 sum = 0u;
    TEST_ASSERT_TRUE(pseudo.accum6(&sum, IDEMIP_UDP_PROTO, header.src, header.dst, udp_len));
    idemip_udp_set_cksum(udp, idemip_cksum_final(idemip_cksum_accum(sum, udp, udp_len)));
    put_on_wire(ROUTER, frame, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + udp_len);
}

// The router answers for its own address, and the server answers each question.
static void station(const embed_u8 *frame)
{
    const embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    const embed_u8 *const upper = ip + IDEMIP_IPV6_HDR_LEN;
    if (idemip_ip6_next_hdr(ip) == IDEMIP_IP6_NH_ICMPV6 && upper[0] == (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT &&
        idemip_bytes_eq(upper + IDEMIP_ICMP6_OFF_NS_TARGET, g_router, IDEMIP_IP6_ADDR_LEN))
    {
        answer(g_router, (embed_u8)(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O | IDEMIP_ICMP6_NA_FLAG_R),
               g_mac[ROUTER]);
        tell(g_router, idemip_ip6_src(ip));
    }
    if (idemip_ip6_next_hdr(ip) != IDEMIP_UDP_PROTO || idemip_udp_dst_port(upper) != IDEMIP_DNS_PORT)
    {
        return;
    }
    g_server.asks++;
    g_server.at = g_now;
    g_server.question_len = (embed_word)((embed_word)idemip_udp_len(upper) - IDEMIP_UDP_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_server.question, .src = upper + IDEMIP_UDP_HDR_LEN,
               .bytes = g_server.question_len);
    if (!g_server.silent)
    {
        answer_question(ip);
    }
}

void setUp(void)
{
    hosts_reset();
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_server, .val = 0, .bytes = EMBED_SIZEOF(g_server));
    g_server.records[0] = g_wkp;
    g_server.records[1] = g_nsp43;
    g_server.records[2] = g_nsp42;
    g_server.count = 3u;
    g_server.ttl_s = 3600u;
    g_station = station;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the host ------------------------------------------------------------------

// A Router Advertisement with the server, and with a prefix of its own for @p pref64_s seconds.
static void router_says(embed_u32 servers_s, embed_u16 pref64_s)
{
    advertisement(9000u, 0u);
    option_prefix(g_net, PREFIX_LA, FOREVER_S, FOREVER_S);
    embed_u8 *const o = &g_msg[g_msg_len];
    o[0] = IDEMIP_RDNSS_OPT_TYPE;
    o[1] = 3u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_RDNSS_OPT_OFF_LIFETIME, .val = servers_s,
               .width = MMGR_ENDIAN_32);
    keep(o + IDEMIP_RDNSS_OPT_OFF_ADDRS, g_router);
    g_msg_len += 24u;
    if (pref64_s != 0u)
    {
        embed_u8 *const p = &g_msg[g_msg_len];
        p[0] = IDEMIP_NAT64_OPT_TYPE;
        p[1] = IDEMIP_NAT64_OPT_LEN;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p + IDEMIP_NAT64_OPT_OFF_LIFETIME, .val = pref64_s,
                   .width = MMGR_ENDIAN_16); // a multiple of 8, so the length code is that of /96
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p + IDEMIP_NAT64_OPT_OFF_PREFIX, .src = g_nsp42,
                   .bytes = IDEMIP_NAT64_PREFIX_BYTES);
        g_msg_len += IDEMIP_NAT64_OPT_BYTES;
    }
    tell(g_router, g_all_nodes);
}

static void host_with_a_server(void)
{
    hosts_up(1u);
    run_for(3000u);
    router_says(FOREVER_S, 0u);
}

static Nat64Io *list(void)
{
    return IDEMIP_NAT64_IO(g_host[0].u.near.nat64);
}

// The prefix of a slot is the one that @p record has, and it is 96 bits long.
static void has_prefix(embed_u8 slot, const embed_u8 *record)
{
    list()->map_args.index = slot;
    Nat64.get(g_host[0].u.near.nat64);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, list()->status, "the slot has no prefix");
    TEST_ASSERT_EQUAL_UINT8(96u, list()->len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(record, list()->prefix, 12u);
}

static embed_u8 prefixes(void)
{
    list()->map_args.index = 0u;
    Nat64.get(g_host[0].u.near.nat64);
    return list()->prefixes;
}

// --- the cases -------------------------------------------------------------------

// RFC 7050 sec 3: "A node requiring information about the presence (or absence) of NAT64, and one or more Pref64::/n
// used for protocol translation SHALL send a DNS query for AAAA resource records of the Well-Known IPv4-only Name (WKN)
// "ipv4only.arpa."."
// RFC 7050 sec 3: "a node MUST set the 'Checking Disabled (CD)' bit to zero"
// RFC 7050 sec 6: "A node SHOULD implement a configuration knob for disabling the Pref64::/n discovery feature."
void test_the_host_asks_for_the_prefixes_by_itself(void)
{
    static const embed_u8 wanted[] = {8u, 'i', 'p', 'v', '4', 'o', 'n', 'l', 'y', 4u,
                                      // Explicit cast narrows the read to its width.
                                      'a', 'r', 'p', 'a', 0u, 0u, 28u, 0u, 1u};
    host_with_a_server();
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(wanted, g_server.question + IDEMIP_DNS_HDR_LEN, EMBED_SIZEOF(wanted));
    TEST_ASSERT_EQUAL_HEX16_MESSAGE(
        0u,
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_server.question + 2u, .width = MMGR_ENDIAN_16) &
            0x0010u,
        "the CD bit is set");
    TEST_ASSERT_EQUAL_UINT8(3u, prefixes());
    TEST_ASSERT_NOT_EQUAL_UINT16(0u, events(0u) & IDEMIP_NDP_EV_SERVERS);
}

// RFC 7050 sec 3: "The node MUST use all learned Pref64::/n when performing local IPv6 address synthesis and use the
// prefixes in the order received from the DNS64 server."
// RFC 7050 sec 3: "IPv6 addresses MUST be synthesized by using all discovered Pref64::/n prefixes in the received
// order."
// RFC 7050 sec 3: "A node MUST look through all of the received AAAA resource records to collect one or more
// Pref64::/n."
//
// RFC 6724 has another order for these addresses, because the host has an address in 2001:db8::/32.
void test_the_prefixes_have_the_order_of_the_server(void)
{
    hosts_up(1u);
    run_for(3000u);
    advertise_prefix(9000u, 9000u);
    run_for(3000u);
    TEST_ASSERT_NOT_NULL_MESSAGE(global(0u), "the address comes before the question");
    router_says(FOREVER_S, 0u);
    run_for(5000u);
    has_prefix(0u, g_wkp);
    has_prefix(1u, g_nsp43);
    has_prefix(2u, g_nsp42);
}

// RFC 7050 sec 3: "If only one Pref64::/n was present in the DNS response, a node SHALL use that Pref64::/n for both
// local synthesis and for detecting synthesis done by the DNS64 server on the network."
//
// RFC 7050 sec 3: "a node SHALL use that Pref64::/n for both local synthesis and for detecting synthesis done by the
// DNS64 server on the network."
void test_one_prefix_makes_an_address_and_finds_one(void)
{
    static const Addr6 made = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x43u, [12] = 198u, 51u, 100u, 7u};
    g_server.records[0] = g_nsp43;
    g_server.count = 1u;
    host_with_a_server();
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT8(1u, prefixes());
    list()->map_args = (Nat64MapArgs){.ip4 = 0xC6336407u};
    Nat64.synth(g_host[0].u.near.nat64);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, list()->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(made, list()->addr, IDEMIP_IP6_ADDR_LEN);
    list()->map_args = (Nat64MapArgs){.addr = made};
    Nat64.extract(g_host[0].u.near.nat64);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, list()->status);
    TEST_ASSERT_EQUAL_HEX32(0xC6336407u, list()->ip4);
}

// RFC 7050 sec 3: "The node SHALL cache the replies it receives during the Pref64::/n discovery procedure, and it
// SHOULD repeat the discovery process ten seconds before the TTL of the Well-Known Name's synthetic AAAA resource
// record expires."
//
// RFC 7050 sec 3: "The node SHALL cache the replies it receives during the Pref64::/n discovery procedure, and it
// SHOULD repeat the discovery process ten seconds before the TTL"
void test_the_question_goes_again_ten_seconds_before_the_end(void)
{
    g_server.ttl_s = 300u;
    host_with_a_server();
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
    const embed_u32 first = g_server.at;
    run_for(280000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
    (void)events(0u);
    run_for(10000u);
    TEST_ASSERT_EQUAL_UINT(2u, g_server.asks);
    TEST_ASSERT_UINT32_WITHIN(200u, first + 290000u, g_server.at);
    run_for(100000u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(3u, prefixes(), "a prefix ended with the first answer");
    TEST_ASSERT_EQUAL_HEX16_MESSAGE(0u, events(0u), "the same answer is no news");
}

// The next answer takes the place of the one before it. A prefix that it does not have leaves the list at once.
void test_the_next_answer_takes_the_place_of_the_last(void)
{
    g_server.ttl_s = 300u;
    host_with_a_server();
    run_for(5000u);
    g_server.count = 1u;
    g_server.records[0] = g_nsp43;
    run_for(280000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
    (void)events(0u);
    run_for(10000u);
    TEST_ASSERT_EQUAL_UINT(2u, g_server.asks);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_NDP_EV_SERVERS, events(0u));
    TEST_ASSERT_EQUAL_UINT8(1u, prefixes());
    has_prefix(0u, g_nsp43);
}

// RFC 7050 sec 3: "In the case of a negative response (NXDOMAIN, NODATA), the node MUST obey the Time to Live (TTL)
// [RFC1035] of the response before resending the AAAA resource record query."
//
// RFC 7050 sec 3: "the node MUST obey the Time to Live (TTL) [RFC1035] of the response before resending the AAAA
// resource record query."
void test_a_network_with_no_nat64_has_one_question(void)
{
    static const embed_u8 rcodes[2] = {(embed_u8)IDEMIP_DNS_RCODE_NAME_ERR, (embed_u8)IDEMIP_DNS_RCODE_NO_ERROR};
    for (unsigned i = 0u; i < 2u; i++)
    {
        g_logged = 0u;
        g_server.asks = 0u;
        g_server.count = 0u;
        g_server.rcode = rcodes[i];
        host_with_a_server();
        run_for(5000u);
        TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
        TEST_ASSERT_EQUAL_UINT8(0u, prefixes());
        run_for((IDEMIP_NAT64_RETRY_S * 1000u) - 10000u);
        TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
        run_for(20000u);
        TEST_ASSERT_EQUAL_UINT(2u, g_server.asks);
    }
}

// An address with no well-known IPv4 address in it is no prefix. RFC 7050 sec 3: "In either case, the Pref64::/n cannot
// be determined and the heuristic procedure has failed."
void test_an_answer_with_another_address_gives_no_prefix(void)
{
    g_server.records[0] = g_plain_host;
    g_server.count = 1u;
    host_with_a_server();
    run_for(HOUR);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
    TEST_ASSERT_EQUAL_UINT8(0u, prefixes());
}

// RFC 7050 sec 3: "In the case of timeout, the node SHOULD retransmit the DNS query like any other DNS query the node
// makes [RFC1035]."
void test_a_silent_server_has_the_question_again(void)
{
    g_server.silent = EMBED_TRUE;
    host_with_a_server();
    run_for(9000u);
    TEST_ASSERT_EQUAL_UINT(2u, g_server.asks);
    TEST_ASSERT_EQUAL_UINT8(0u, prefixes());
    g_server.silent = EMBED_FALSE;
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(3u, g_server.asks);
    TEST_ASSERT_EQUAL_UINT8(3u, prefixes());
}

// A router that gives a prefix needs no question. The question goes when that prefix ends.
//
// RFC 8781 sec 5.1: "The host SHOULD treat the PREF64 as being specific to the network interface it was received on."
void test_the_prefix_of_a_router_needs_no_question(void)
{
    hosts_up(1u);
    run_for(3000u);
    router_says(FOREVER_S, 600u);
    run_for(500000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_server.asks);
    has_prefix(0u, g_nsp42);
    run_for(110000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
    TEST_ASSERT_EQUAL_UINT8(3u, prefixes());
}

// A new link can be another network, so the question goes to its server, and the cache has no part in it.
static void new_link(embed_u16 flags)
{
    g_server.asks = 0u;
    g_server.records[0] = g_wkp;
    g_server.count = 3u;
    host_with_a_server();
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
    set_flags(0u, 0u, flags);
    run_for(1000u);
    g_server.records[0] = g_nsp42;
    g_server.count = 1u;
    set_flags(0u, flags, 0u);
    run_for(3000u);
    router_says(FOREVER_S, 0u);
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(2u, g_server.asks);
    TEST_ASSERT_EQUAL_UINT8(1u, prefixes());
    has_prefix(0u, g_nsp42);
}

void test_a_new_link_has_a_new_question(void)
{
    new_link((embed_u16)IDEMIP_NETIF_FLAG_LINK_UP);
    new_link((embed_u16)IDEMIP_NETIF_FLAG_UP);
    new_link((embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP));
}

// RFC 7050 sec 6: "A node SHOULD implement a configuration knob for disabling the Pref64::/n discovery feature."
void test_a_host_that_is_told_so_asks_nothing(void)
{
    g_config[0].flag.no_nat64_query = EMBED_TRUE;
    host_with_a_server();
    run_for(HOUR);
    TEST_ASSERT_EQUAL_UINT(0u, g_server.asks);
    TEST_ASSERT_EQUAL_UINT8(0u, prefixes());
}

// A host with no server has nobody to ask, and one whose units do not know the resolver does not ask.
void test_a_host_with_no_server_does_not_ask(void)
{
    hosts_up(1u);
    run_for(3000u);
    advertise_prefix(FOREVER_S, FOREVER_S);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_server.asks);
    router_says(FOREVER_S, 0u);
    run_for(1000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);

    g_alone = EMBED_TRUE;
    host_with_a_server();
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.asks);
}

// The application gives its question one time, and calls resolve until the answer is there. The question of the host
// runs between two of those calls, and it does not take the place of the other one.
void test_the_question_of_the_application_stays(void)
{
    g_server.silent = EMBED_TRUE;
    host_with_a_server();
    run_for(1u);
    const ResolverIo *const io = asks("host.example");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    run_for(5000u);
    TEST_ASSERT_GREATER_THAN_UINT(1u, g_server.asks);
    TEST_ASSERT_EQUAL_STRING("host.example", io->name_args.name);
}
