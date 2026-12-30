// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A router between a provider and a link with one host. The suite plays the provider: a router, and a server that
// delegates prefixes. The router and the host are whole nodes of this library, and they run from their receive path and
// their tick alone.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/edge.h"

void setUp(void)
{
    edge_reset();
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the subnets -----------------------------------------------------------------

// RFC 7084 sec 4.3 L-2: "The IPv6 CE router MUST assign a separate /64 from its delegated prefix(es) (and ULA prefix if
// configured to provide ULA addressing) for each of its LAN interfaces." L-6: "the Prefix Information option's A and L
// flags MUST be set to 1 by default." The host has an address then, and its packets have a way in both directions.
//
// RFC 7084 sec 4.2: "The IPv6 CE router MUST be prepared to accept a delegated prefix size different from what is given
// in the hint."
// RFC 7084 sec 4.3: "An IPv6 CE router MUST advertise itself as a router for the delegated prefix(es)"
// RFC 7084 sec 4.3: "the Prefix Information option's A and L flags MUST be set to 1 by default."
// RFC 7084 sec 4.3: "The IPv6 CE router MUST make each LAN interface an advertising interface according to [RFC4861]."
// RFC 9762 sec 7.2: "the client SHOULD accept it, allocate one or more longer prefixes suitable for SLAAC"
void test_a_delegated_prefix_gives_the_link_its_subnet(void)
{
    delegated();
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_SUBNETS_EV_CHANGED, news());
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(64u, g_server.asked_len, "WPD-2 has room for one interface");
    const embed_u8 *const option = offer(IDEMIP_ICMP6_ND_OPT_PREFIX, g_first);
    TEST_ASSERT_NOT_NULL(option);
    TEST_ASSERT_EQUAL_UINT8(64u, option[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN]);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_ND_PREFIX_FLAG_L | IDEMIP_ICMP6_ND_PREFIX_FLAG_A,
                           option[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS]);
    const embed_u8 *const route = offer(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, g_first);
    TEST_ASSERT_NOT_NULL_MESSAGE(route, "L-3 has the whole prefix in a Route Information option");
    TEST_ASSERT_EQUAL_UINT8(56u, route[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN]);
    TEST_ASSERT_NOT_NULL(address(LAN, g_first, EMBED_FALSE));
    TEST_ASSERT_NOT_NULL_MESSAGE(address(LAN, g_first, EMBED_TRUE), "RFC 4291 sec 2.6.1 has the anycast address");
    TEST_ASSERT_NULL_MESSAGE(address(WAN, g_first, EMBED_FALSE), "the link of the provider gets none");
    Addr6 host;
    copy_addr(host, address(HOST, g_first, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, host_sends(g_far, EMBED_NULL));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(1u, went_out());
    provider_data(host);
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_got);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_far, g_got_from, IDEMIP_IP6_ADDR_LEN);
}

// The link of the provider gives the router no global address. The router sends from the one that it has on the link of
// the host, and it takes the answer that comes to that address by the link of the provider.
//
// RFC 7084 sec 4.2: "If the IPv6 CE router does not acquire a global IPv6 address(es) from either SLAAC or DHCPv6, then
// it MUST create a global IPv6 address(es) from its delegated prefix(es)"
// RFC 7084 sec 4.2: "As a router, the IPv6 CE router MUST follow the weak host (Weak End System) model [RFC1122]."
//
// The server gives a prefix alone. RFC 7084 sec 4.2: "it MUST accept an IA_PD option in DHCPv6 Advertise/Reply
// messages, even if the message does not contain any addresses"
void test_the_router_uses_the_address_of_its_delegated_prefix(void)
{
    static const embed_u8 payload[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    static const Addr6 link = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x55u};
    g_server.no_address = EMBED_TRUE;
    delegated();
    TEST_ASSERT_NULL(address(WAN, link, EMBED_FALSE));
    Addr6 ours;
    copy_addr(ours, address(LAN, g_first, EMBED_FALSE));
    g_logged = 0u;
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    out->now_ms = g_now;
    out->send6_args = (OutputSend6Args){.payload = payload,
                                        .dst = g_far,
                                        .payload_len = EMBED_SIZEOF(payload),
                                        .proto = DATA,
                                        .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(g_node[0].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(1u, went_out());
    for (unsigned i = 0u; i < g_logged; i++)
    {
        if (g_log[i].from == WAN && idemip_ip6_next_hdr(ip_of(&g_log[i])) == DATA)
        {
            TEST_ASSERT_EQUAL_HEX8_ARRAY(ours, idemip_ip6_src(ip_of(&g_log[i])), IDEMIP_IP6_ADDR_LEN);
        }
    }
    // Nothing on the router takes the protocol, so the answer of the router is the error of RFC 8200 sec 4.
    g_logged = 0u;
    provider_data(ours);
    run_for(2000u);
    unsigned answers = 0u;
    for (unsigned i = 0u; i < g_logged; i++)
    {
        const embed_u8 *const ip = ip_of(&g_log[i]);
        answers += (g_log[i].from == WAN && idemip_ip6_next_hdr(ip) == IDEMIP_IP6_NH_ICMPV6 &&
                    ip[IDEMIP_IPV6_HDR_LEN] == (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM &&
                    idemip_bytes_eq(idemip_ip6_src(ip), ours, IDEMIP_IP6_ADDR_LEN) &&
                    idemip_bytes_eq(idemip_ip6_dst(ip), g_far, IDEMIP_IP6_ADDR_LEN))
                       ? 1u
                       : 0u;
    }
    TEST_ASSERT_EQUAL_UINT(1u, answers);
}

// RFC 9762 sec 7.5 and sec 8: an address of a delegated prefix counts for the link that the prefix came by, and the
// prefix is one of the router that sent the Reply. So a packet through that router has it as its source (RFC 6724 sec 5
// rule 5.5), and the address of the server for the link has no such prefix. A packet to the host keeps the address of
// its own link.
//
// RFC 9762 sec 7.5: "it SHOULD treat those addresses as if they were assigned to the interface on which the prefix was
// received."
// RFC 9762 sec 8: "it SHOULD associate each prefix with the link-local address of the DHCPv6 server or relay from which
// it received the REPLY packet."
void test_a_delegated_prefix_belongs_to_the_router_that_gave_it(void)
{
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    static const Addr6 link = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0x55u};
    delegated();
    TEST_ASSERT_NOT_NULL(address(WAN, link, EMBED_FALSE));
    Addr6 host;
    copy_addr(host, address(HOST, g_first, EMBED_FALSE));
    Addr6 ours;
    copy_addr(ours, address(LAN, g_first, EMBED_FALSE));
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    for (unsigned i = 0u; i < 2u; i++)
    {
        out->now_ms = g_now;
        out->path6_args = (OutputPath6Args){.dst = (i == 0u) ? g_far : host, .netif = IDEMIP_OUTPUT_NETIF_ANY};
        Output.path6(g_node[0].output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        TEST_ASSERT_EQUAL_UINT8((i == 0u) ? index_of(WAN) : index_of(LAN), out->path.netif);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(ours, out->path.src6, IDEMIP_IP6_ADDR_LEN);
    }
#else
    TEST_IGNORE_MESSAGE("the build keeps no prefix of a router");
#endif
}

// RFC 7084 sec 4.2 WPD-5: "the next hop for the prefix(es) delegated to the CE router should be the null destination."
// The provider and the host each get an error, and no packet goes back to where it came from.
//
// RFC 7084 sec 4.2: "The IPv6 CE router SHOULD send an ICMPv6 Destination Unreachable message in accordance with
// Section 3.1 of [RFC4443] back to the source of the packet, if the packet is to be dropped due to this rule."
// RFC 9762 sec 7.2: "The client MUST NOT send or forward packets with destination addresses within a delegated prefix
// to the interface that it obtained the prefix on"
void test_the_rest_of_a_delegated_prefix_has_no_route(void)
{
    delegated();
    Addr6 dst;
    copy_addr(dst, subnet(g_first, 5u));
    dst[15] = 1u;
    g_logged = 0u;
    provider_data(dst);
    run_for(1000u);
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
    unreachable(WAN, IDEMIP_ICMP6_DU_NO_ROUTE);
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, host_sends(dst, EMBED_NULL));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
    unreachable(LAN, IDEMIP_ICMP6_DU_NO_ROUTE);
    // The router itself has no path there, and it has one to the host and to the world.
    OutputIo *const out = IDEMIP_OUTPUT_IO(g_node[0].output);
    out->now_ms = g_now;
    out->path6_args = (OutputPath6Args){.dst = dst, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path6(g_node[0].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out->status);
    out->path6_args = (OutputPath6Args){.dst = g_far, .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.path6(g_node[0].output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    // RFC 4191 sec 2.3: a router says that it is a way there. One of the LAN is, and one of the provider is a loop.
    for (embed_u8 port = LAN + 1u; port != WAN; port--)
    {
        embed_u8 *const cache = g_port[port - 1u].nd;
        Nd6Io *const nd = IDEMIP_ND6_IO(cache);
        nd->tick_args.now_ms = g_now;
        embed_u8 option[16] = {IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, 2u};
        option[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = 64u;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = option + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME, .val = 1800u,
                   .width = MMGR_ENDIAN_32);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = option + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX,
                   .src = subnet(g_first, 5u), .bytes = 8u);
        nd->route_args = (Nd6RouteArgs){.router = g_provider, .option = option, .len = EMBED_SIZEOF(option)};
        Nd6.route_set(cache);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
        out->path6_args =
            (OutputPath6Args){.dst = dst, .src = address(LAN, g_first, EMBED_FALSE), .netif = (embed_u8)(port - 1u)};
        Output.path6(g_node[0].output);
        TEST_ASSERT_EQUAL_INT((port - 1u == LAN) ? IDEMIP_OK : IDEMIP_ERR, out->status);
    }
}

// RFC 6603 sec 4.1: "The requesting router MUST NOT assign the excluded prefix to any of its downstream interfaces."
// The excluded prefix is on the link of the provider, so a packet for it goes there.
void test_an_excluded_prefix_is_on_no_link_of_the_router(void)
{
#if IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    copy_addr(g_server.prefix[0].excluded, g_first);
    g_server.prefix[0].excluded_len = 64u;
    delegated();
    TEST_ASSERT_NULL(offer(IDEMIP_ICMP6_ND_OPT_PREFIX, g_first));
    TEST_ASSERT_NOT_NULL(offer(IDEMIP_ICMP6_ND_OPT_PREFIX, subnet(g_first, 1u)));
    TEST_ASSERT_NOT_NULL(address(HOST, subnet(g_first, 1u), EMBED_FALSE));
    Addr6 dst;
    copy_addr(dst, g_first);
    dst[15] = 7u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, host_sends(dst, EMBED_NULL));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(1u, went_out());
    // One behind the subnet of the interface changes nothing for it.
    edge_reset();
    copy_addr(g_server.prefix[0].excluded, subnet(g_first, 5u));
    g_server.prefix[0].excluded_len = 64u;
    g_client.pd_hint_len = 60u;
    delegated();
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(60u, g_server.asked_len, "a person gave the hint");
    TEST_ASSERT_NOT_NULL(offer(IDEMIP_ICMP6_ND_OPT_PREFIX, g_first));
#else
    TEST_IGNORE_MESSAGE("the build reads no excluded prefix");
#endif
}

// RFC 7084 sec 4.2 WPD-3: "If the delegated prefix is too small to address all of its interfaces, the IPv6 CE router
// SHOULD log a system management error."
//
// RFC 9762 sec 7.2: "If the delegated prefix is too long to be used for SLAAC, the client MUST ignore it"
void test_a_prefix_that_is_too_small_is_news(void)
{
    g_server.prefix[0].len = 72u;
    delegated();
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_SUBNETS_EV_CHANGED | IDEMIP_IP6_SUBNETS_EV_SMALL, news());
    TEST_ASSERT_NULL(offer(IDEMIP_ICMP6_ND_OPT_PREFIX, g_first));
    TEST_ASSERT_NOT_NULL(offer(IDEMIP_ICMP6_ND_OPT_ROUTE_INFO, g_first));
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
}

// Each of the two flags by itself. A host makes an address from a prefix with the A flag alone.
//
// RFC 7084 sec 4.3: "The A and L flags' ([RFC4861]) settings SHOULD be user configurable."
void test_a_person_can_clear_each_flag_of_the_prefix(void)
{
    for (unsigned set = 0u; set < 4u; set++)
    {
        setUp();
        const embed_bool off_link = (embed_bool)((set & 1u) != 0u);
        const embed_bool manual = (embed_bool)((set & 2u) != 0u);
        nodes_up();
        subnets()->if_args = (Ip6SubnetsIfArgs){.ndp = g_port[LAN].ndp, .off_link = off_link, .manual = manual};
        Ip6Subnets.if_bind(g_node[0].subnets);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnets()->status);
        run_for(4000u);
        provider_advertises(65000u);
        run_for(30000u);
        const embed_u8 *const option = offer(IDEMIP_ICMP6_ND_OPT_PREFIX, g_first);
        TEST_ASSERT_NOT_NULL(option);
        TEST_ASSERT_EQUAL_HEX8((off_link ? 0u : IDEMIP_ICMP6_ND_PREFIX_FLAG_L) |
                                   (manual ? 0u : IDEMIP_ICMP6_ND_PREFIX_FLAG_A),
                               option[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS]);
        TEST_ASSERT_EQUAL_INT(manual, address(HOST, g_first, EMBED_FALSE) == EMBED_NULL);
    }
}

// A prefix of 64 bits has one subnet, which is itself.
void test_a_prefix_of_64_bits_is_the_subnet(void)
{
    g_server.prefix[0].len = 64u;
    delegated();
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_SUBNETS_EV_CHANGED, news());
    TEST_ASSERT_NOT_NULL(address(HOST, g_first, EMBED_FALSE));
}

// --- the time of a prefix ------------------------------------------------------------

// RFC 9915 sec 18.2.10.1: "the advertised preferred and valid lifetimes MUST NOT exceed the corresponding remaining
// lifetimes of the delegated prefix." The prefix leaves the router when its time is over.
//
// RFC 9915 sec 6.3: "the preferred and valid lifetimes of those addresses MUST be no longer than the remaining
// preferred and valid lifetimes, respectively, for the delegated prefix at any time."
// RFC 9915 sec 18.2.10.1: "the preferred and valid lifetimes of those addresses MUST be no longer than the remaining
// preferred and valid lifetimes, respectively, for the delegated prefix at any time."
// RFC 9096 sec 3.3: "the advertised preferred and valid lifetimes MUST NOT exceed the"
void test_the_lifetimes_run_down_with_the_prefix(void)
{
    g_server.prefix[0].valid_s = 7000u;
    g_server.prefix[0].preferred_s = 6000u;
    delegated();
    const embed_u32 since = g_now;
    g_server.silent = EMBED_TRUE;
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(7000u, valid_of(g_first));
    run_seconds(3600u);
    const embed_u32 spent = (g_now - since) / 1000u;
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(7000u - spent + 600u, valid_of(g_first));
    run_seconds(3600u);
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_TRUE));
    TEST_ASSERT_NULL(address(HOST, g_first, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT8(0u, client()->prefix_count);
}

// RFC 9096 sec 3.5: prefixes that "have now become stale, MUST be advertised with PIOs that have the "Valid Lifetime"
// and the "Preferred Lifetime" set to 0 and the "A" and "L" bits unchanged." RFC 7084 sec 4.3 L-14 has the error for a
// host that still uses an old address.
//
// RFC 7084 sec 4.3: "then the IPv6 CE router MUST immediately advertise the old prefix with a Preferred Lifetime of
// zero"
// RFC 7084 sec 4.3: "The IPv6 CE router MUST send an ICMPv6 Destination Unreachable message, code 5 (Source address
// failed ingress/egress policy) for packets forwarded to it that use an address from a prefix that has been
// invalidated."
void test_a_new_prefix_takes_the_place_of_the_old_one(void)
{
    delegated();
    Addr6 old;
    copy_addr(old, address(HOST, g_first, EMBED_FALSE));
    g_server.prefix[1] = g_server.prefix[0];
    g_server.prefix[0].valid_s = 0u;
    g_server.prefix[0].preferred_s = 0u;
    copy_addr(g_server.prefix[1].prefix, g_second);
    g_server.count = 2u;
    (void)news();
    run_seconds(LIFE / 2u + 60u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.heard[IDEMIP_DHCP6_RENEW]);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_SUBNETS_EV_CHANGED, news());
    TEST_ASSERT_EQUAL_UINT32(0u, valid_of(g_first));
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_ND_PREFIX_FLAG_L | IDEMIP_ICMP6_ND_PREFIX_FLAG_A,
                           offer(IDEMIP_ICMP6_ND_OPT_PREFIX, g_first)[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS]);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, valid_of(g_second));
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
    TEST_ASSERT_NOT_NULL(address(LAN, g_second, EMBED_FALSE));
    TEST_ASSERT_NOT_NULL(address(HOST, g_second, EMBED_FALSE));
    g_logged = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, host_sends(g_far, old));
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(0u, went_out());
    unreachable(LAN, IDEMIP_ICMP6_DU_SRC_POLICY);
}

// The same section: "CE routers receiving DHCPv6 IA Prefix options with a 0 "valid-lifetime" MUST advertise the
// corresponding sub-prefixes". A router that started again does not know the prefix, and its hosts can still have it.
void test_a_prefix_that_ended_before_a_restart_goes_to_the_hosts(void)
{
    g_server.prefix[1] = g_server.prefix[0];
    copy_addr(g_server.prefix[1].prefix, g_second);
    g_server.prefix[1].valid_s = 0u;
    g_server.prefix[1].preferred_s = 0u;
    g_server.count = 2u;
    delegated();
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, valid_of(g_first));
    TEST_ASSERT_EQUAL_UINT32(0u, valid_of(g_second));
    TEST_ASSERT_NULL(address(LAN, g_second, EMBED_FALSE));
}

// A Release gives the prefix back, and the subnet leaves the link before it.
//
// RFC 9915 sec 6.3: "MUST NOT issue a DHCP Release on the relevant delegated prefix while any of the address space is
// outstanding."
// RFC 9915 sec 18.2.7: "For a delegated prefix, this means the prefix MUST have been advertised with a Preferred
// Lifetime and a Valid Lifetime of 0 in a Router Advertisement message"
void test_a_release_takes_the_subnet_back(void)
{
    delegated();
    Ip6ConfigIo *const io = IDEMIP_IP6_CONFIG_IO(g_node[0].lease.conf);
    io->tick_args = (Ip6ConfigTickArgs){.now_ms = g_now, .rand = draw()};
    Ip6Config.release(g_node[0].lease.conf);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_server.heard[IDEMIP_DHCP6_RELEASE]);
    TEST_ASSERT_EQUAL_UINT32(0u, valid_of(g_first));
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
}

// --- the default router ------------------------------------------------------------------

// RFC 7084 sec 4.1 G-4: "By default, an IPv6 CE router that has no default router(s) on its WAN interface MUST NOT
// advertise itself as an IPv6 default router on its LAN interfaces." G-5 has the messages when the router goes.
//
// RFC 7084 sec 4.1: "it MUST explicitly invalidate itself as an IPv6 default router on each of its advertising
// interfaces"
// RFC 7084 sec 4.3: "An IPv6 CE router MUST NOT advertise itself as a default router with a Router Lifetime [RFC4861]
// greater than zero if it has no prefixes configured or delegated to it."
void test_the_router_lifetime_follows_the_router_of_the_provider(void)
{
    nodes_up();
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT16(0u, router_lifetime());
    provider_advertises(1800u);
    run_for(30000u);
    TEST_ASSERT_EQUAL_UINT16(1800u, router_lifetime());
    provider_advertises(0u);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT16(0u, router_lifetime());
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, valid_of(g_first), "L-3 has the prefix with or without the provider");
}

// RFC 7084 sec 4.3 L-4 has no default router with no prefix.
//
// RFC 7084 sec 4.3: "An IPv6 CE router MUST NOT advertise itself as a default router with a Router Lifetime [RFC4861]
// greater than zero if it has no prefixes configured or delegated to it."
void test_a_router_with_no_prefix_is_no_default_router(void)
{
    g_server.silent = EMBED_TRUE;
    nodes_up();
    run_for(4000u);
    provider_advertises(1800u);
    run_for(30000u);
    TEST_ASSERT_EQUAL_UINT16(0u, router_lifetime());
}

// A person gives the router its prefixes. RFC 7084 sec 4.3 ULA-5 has no default router "whenever all of its configured
// and delegated prefixes are ULA prefixes."
static void fixed(const embed_u8 *prefix, embed_u32 valid_s, embed_bool renewed)
{
    static Dhcp6Prefix one;
    one = (Dhcp6Prefix){.preferred_s = IDEMIP_DHCP6_INFINITY, .valid_s = valid_s, .len = 48u};
    copy_addr(one.prefix, prefix);
    subnets()->learn_args = (Ip6SubnetsLearnArgs){
        .prefixes = &one, .now_ms = g_now, .count = 1u, .netif = IDEMIP_IP6_SUBNETS_FIXED, .renewed = renewed};
    Ip6Subnets.learn(g_node[0].subnets);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnets()->status);
}

// The prefixes are the SHA-1 digests of another program, by the six steps of RFC 4193 sec 3.2.2. A change of the time
// alone or of the hardware address alone gives another prefix. The subnet of the host comes out of it.
//
// RFC 4193 sec 3.2.1: "Locally assigned Global IDs MUST be generated with a pseudo-random algorithm consistent with
// [RANDOM]."
// RFC 4193 sec 3.2: "They MUST NOT be assigned sequentially or with well-known numbers."
// RFC 7084 sec 4.3: "The IPv6 CE router SHOULD be capable of generating a ULA prefix [RFC4193]."
void test_a_router_makes_its_private_prefix(void)
{
    static embed_u64 scratch[(IDEMIP_SHA1_WORK_BYTES + 7u) / 8u];
    static const embed_u8 macs[2][IDEMIP_MAC_LEN] = {{0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u},
                                                     {0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x56u}};
    static const Addr6 want[3] = {{0xFDu, 0x21u, 0x3Cu, 0x43u, 0xF3u, 0x49u},
                                  {0xFDu, 0x0Du, 0x48u, 0xD5u, 0xACu, 0x58u},
                                  {0xFDu, 0x9Eu, 0xF2u, 0x02u, 0x8Cu, 0x90u}};
    embed_u8 *const work = (embed_u8 *)(void *)scratch;
    Addr6 made;
    g_lone = EMBED_TRUE;
    nodes_up();
    for (unsigned i = 0u; i < 3u; i++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = made, .val = 0xA5, .bytes = EMBED_SIZEOF(made));
        subnets()->generate_args = (Ip6SubnetsGenerateArgs){
            .time = 0x0123456789ABCDEFULL + (i & 1u), .mac = macs[i >> 1], .scratch = work, .prefix = made};
        Ip6Subnets.generate(g_node[0].subnets);
#if IDEMIP_ENABLE_IP6_LOCAL_PREFIX
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnets()->status);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(want[i], made, EMBED_SIZEOF(made));
#else
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, subnets()->status);
        TEST_ASSERT_EACH_EQUAL_HEX8(0xA5u, made, EMBED_SIZEOF(made));
#endif
    }
    fixed(want[2], IDEMIP_DHCP6_INFINITY, EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_NOT_NULL(address(HOST, want[2], EMBED_FALSE));
    for (unsigned i = 0u; i < 3u; i++)
    {
        subnets()->generate_args = (Ip6SubnetsGenerateArgs){.mac = (i == 0u) ? EMBED_NULL : macs[0],
                                                            .scratch = (i == 1u) ? EMBED_NULL : work,
                                                            .prefix = (i == 2u) ? EMBED_NULL : made};
        Ip6Subnets.generate(g_node[0].subnets);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, subnets()->status);
    }
}

// The host has a private address of a person before the server answers, and its packets have a way in both directions.
//
// RFC 7084 sec 4.1: "The IPv6 CE router MUST NOT forward any IPv6 traffic between its LAN interface(s) and its WAN
// interface until the router has successfully completed the IPv6 address and the delegated prefix acquisition process."
void test_no_packet_goes_between_the_links_before_the_prefix(void)
{
    g_server.silent = EMBED_TRUE;
    nodes_up();
    fixed(g_private, IDEMIP_DHCP6_INFINITY, EMBED_TRUE);
    run_for(4000u);
    provider_advertises(65000u);
    run_for(30000u);
    TEST_ASSERT_NOT_NULL(address(HOST, g_private, EMBED_FALSE));
    Addr6 host;
    copy_addr(host, address(HOST, g_private, EMBED_FALSE));
    provider_data(host);
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_got);
    g_server.silent = EMBED_FALSE;
    run_seconds(400u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DHCP6_BOUND, client()->state);
    provider_data(host);
    run_for(2000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_got);
}

// A person can give the router its prefix in place of a server. The two sides of the router are the links that an
// uplink and no uplink have, and a packet between two links of one side has no such rule.
void test_a_prefix_of_a_person_opens_the_way(void)
{
    nodes_up();
    const embed_u8 sides[][3] = {{WAN, LAN, IDEMIP_ERR},
                                 {LAN, WAN, IDEMIP_ERR},
                                 {LAN, LAN, IDEMIP_OK},
                                 {WAN, WAN, IDEMIP_OK},
                                 {IDEMIP_NETIF_COUNT, LAN, IDEMIP_ERR},
                                 {LAN, IDEMIP_NETIF_COUNT, IDEMIP_ERR}};
    for (unsigned i = 0u; i < EMBED_SIZEOF(sides) / EMBED_SIZEOF(sides[0]); i++)
    {
        subnets()->pass_args = (Ip6SubnetsPassArgs){.from = sides[i][0], .to = sides[i][1]};
        Ip6Subnets.passes(g_node[0].subnets);
        TEST_ASSERT_EQUAL_INT(sides[i][2], subnets()->status);
    }
    subnets()->pass_args = (Ip6SubnetsPassArgs){.from = WAN, .to = LAN};
    fixed(g_private, IDEMIP_DHCP6_INFINITY, EMBED_TRUE);
    Ip6Subnets.passes(g_node[0].subnets);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, subnets()->status);
    fixed(g_second, IDEMIP_DHCP6_INFINITY, EMBED_TRUE);
    Ip6Subnets.passes(g_node[0].subnets);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnets()->status);
}

// RFC 7084 sec 4.3: "An IPv6 CE router MUST NOT advertise itself as a default router with a Router Lifetime greater
// than zero whenever all of its configured and delegated prefixes are ULA prefixes."
//
// RFC 7084 sec 4.3: "The value of the ULA prefix SHOULD be configurable."
void test_a_private_prefix_makes_no_default_router(void)
{
    g_lone = EMBED_TRUE;
    nodes_up();
    fixed(g_private, IDEMIP_DHCP6_INFINITY, EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DHCP6_INFINITY, valid_of(g_private));
    TEST_ASSERT_NOT_NULL(address(HOST, g_private, EMBED_FALSE));
    TEST_ASSERT_EQUAL_UINT16(0u, router_lifetime());
    // One for the documentation takes its place. It ends with no word from the person.
    fixed(g_second, 1000u, EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT16(1800u, router_lifetime());
    TEST_ASSERT_EQUAL_UINT32(0u, valid_of(g_private));
    fixed(g_second, 9000u, EMBED_FALSE);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32_MESSAGE(1000u, valid_of(g_second), "the lifetime is the one it had");
    run_seconds(1100u);
    TEST_ASSERT_NULL(address(LAN, g_second, EMBED_FALSE));
}

// --- the interface ---------------------------------------------------------------------------

// The Preferred Lifetime ends first. The interface still has the address then, and a deprecated one is not preferred.
void test_a_subnet_can_be_deprecated(void)
{
    static Dhcp6Prefix one;
    g_lone = EMBED_TRUE;
    nodes_up();
    run_for(4000u);
    one = (Dhcp6Prefix){.preferred_s = 100u, .valid_s = LIFE, .len = 56u};
    copy_addr(one.prefix, g_first);
    subnets()->learn_args =
        (Ip6SubnetsLearnArgs){.prefixes = &one, .now_ms = g_now, .count = 1u, .netif = IDEMIP_IP6_SUBNETS_FIXED};
    Ip6Subnets.learn(g_node[0].subnets);
    run_for(20000u);
    TEST_ASSERT_NOT_NULL(address(LAN, g_first, EMBED_FALSE));
    run_for(200000u);
    set_flags(LAN, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    run_for(10u);
    set_flags(LAN, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(20000u);
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, valid_of(g_first));
}

// An interface that comes up again gets its subnet again.
void test_the_subnet_comes_back_with_the_interface(void)
{
    delegated();
    set_flags(LAN, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    run_for(1000u);
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
    set_flags(LAN, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(5000u);
    TEST_ASSERT_NOT_NULL(address(LAN, g_first, EMBED_FALSE));
    TEST_ASSERT_NOT_NULL(address(LAN, g_first, EMBED_TRUE));
}

// A prefix that comes while the interface is down waits for it, and one that goes leaves the messages anyway.
void test_a_prefix_waits_for_the_interface(void)
{
    g_lone = EMBED_TRUE;
    nodes_up();
    set_flags(LAN, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    fixed(g_first, LIFE, EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
    set_flags(LAN, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(20000u);
    TEST_ASSERT_NOT_NULL(address(LAN, g_first, EMBED_FALSE));
    set_flags(LAN, 0u, (embed_u16)IDEMIP_NETIF_FLAG_UP);
    fixed(g_second, LIFE, EMBED_TRUE);
    run_for(1000u);
    g_logged = 0u;
    set_flags(LAN, (embed_u16)IDEMIP_NETIF_FLAG_UP, 0u);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT32(0u, valid_of(g_first));
    TEST_ASSERT_NOT_NULL(address(LAN, g_second, EMBED_FALSE));
}

// Another node has the address of the router in the subnet. RFC 7217 sec 6 has the next identifier for it.
//
// RFC 9762 sec 7.2: "it MUST act as though the addresses were assigned to that interface for the purposes of Neighbor
// Discovery and Duplicate Address Detection."
void test_the_address_of_the_router_has_a_test(void)
{
    g_lone = EMBED_TRUE;
    nodes_up();
    run_for(4000u);
    fixed(g_first, LIFE, EMBED_TRUE);
    run_for(5u);
    const Packet *const probe = last(LAN, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT);
    TEST_ASSERT_NOT_NULL(probe);
    Addr6 taken;
    copy_addr(taken, ip_of(probe) + IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_OFF_NS_TARGET);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_first, taken, 8u);
    NdpIo *const io = IDEMIP_NDP_IO(g_port[HOST].ndp);
    io->addr_args =
        (NdpAddrArgs){.addr = taken, .preferred_s = LIFE, .valid_s = LIFE, .now_ms = g_now, .anycast = EMBED_TRUE};
    Ndp.assign(g_port[HOST].ndp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    // The host defends the address, since it answers the test.
    run_for(1u);
    fixed(g_first, LIFE, EMBED_TRUE);
    run_for(20000u);
    const embed_u8 *const own = address(LAN, g_first, EMBED_FALSE);
    TEST_ASSERT_NOT_NULL(own);
}

// The interface has no place for one more address. The router says so, and it tries again.
void test_a_table_with_no_room_has_another_try(void)
{
    g_lone = EMBED_TRUE;
    nodes_up();
    run_for(4000u);
    NdpIo *const io = IDEMIP_NDP_IO(g_port[LAN].ndp);
    Addr6 mine;
    copy_addr(mine, g_second);
    for (embed_u8 i = 1u; i < IDEMIP_IP6_ADDRESSES; i++)
    {
        mine[15] = i;
        io->addr_args = (NdpAddrArgs){.addr = mine, .preferred_s = LIFE, .valid_s = LIFE, .now_ms = g_now};
        Ndp.assign(g_port[LAN].ndp);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    }
    fixed(g_first, LIFE, EMBED_TRUE);
    run_for(2000u);
    TEST_ASSERT_BITS_HIGH(IDEMIP_IP6_SUBNETS_EV_FULL, news());
    TEST_ASSERT_NULL(address(LAN, g_first, EMBED_FALSE));
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, valid_of(g_first), "the hosts have their prefix");
    for (embed_u8 i = 1u; i < IDEMIP_IP6_ADDRESSES; i++)
    {
        mine[15] = i;
        io->addr_args = (NdpAddrArgs){.addr = mine, .now_ms = g_now};
        Ndp.remove(g_port[LAN].ndp);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    }
    run_for(IDEMIP_IP6_SUBNETS_RETRY_MS + 5000u);
    TEST_ASSERT_NOT_NULL(address(LAN, g_first, EMBED_FALSE));
    TEST_ASSERT_NOT_NULL(address(LAN, g_first, EMBED_TRUE));
}

// --- the table ------------------------------------------------------------------------------------

static void fill(Dhcp6Prefix *many, embed_u8 which)
{
    for (embed_u8 i = 0u; i <= IDEMIP_IP6_SUBNETS_PREFIXES; i++)
    {
        many[i] = (Dhcp6Prefix){.preferred_s = LIFE, .valid_s = LIFE, .len = 56u};
        copy_addr(many[i].prefix, g_first);
        many[i].prefix[4] = which;
        many[i].prefix[5] = i;
    }
}

// The person gives the first @p count prefixes. True where the table has no place for one of them.
static embed_bool is_full(const Dhcp6Prefix *many, embed_u8 count)
{
    subnets()->learn_args = (Ip6SubnetsLearnArgs){
        .prefixes = many, .now_ms = g_now, .count = count, .netif = IDEMIP_IP6_SUBNETS_FIXED, .renewed = EMBED_TRUE};
    Ip6Subnets.learn(g_node[0].subnets);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnets()->status);
    return (embed_bool)((news() & IDEMIP_IP6_SUBNETS_EV_FULL) != 0u);
}

// An old prefix gives its place to a new one, and a live one does not.
void test_the_table_of_the_prefixes_has_a_bound(void)
{
    static Dhcp6Prefix many[IDEMIP_IP6_SUBNETS_PREFIXES + 1u];
    g_lone = EMBED_TRUE;
    nodes_up();
    run_for(4000u);
    fill(many, 1u);
    TEST_ASSERT_FALSE(is_full(many, IDEMIP_IP6_SUBNETS_PREFIXES));
    run_for(100u);
    (void)news(); // the interface has fewer places for addresses
    TEST_ASSERT_FALSE(is_full(many, 0u));
    fill(many, 2u);
    TEST_ASSERT_TRUE_MESSAGE(is_full(many, IDEMIP_IP6_SUBNETS_PREFIXES), "the hosts have not heard of the old ones");
    TEST_ASSERT_FALSE(is_full(many, 0u));
    run_for(IDEMIP_IP6_SUBNETS_RETRY_MS + 100u);
    (void)news();
    TEST_ASSERT_FALSE(is_full(many, IDEMIP_IP6_SUBNETS_PREFIXES));
    TEST_ASSERT_TRUE(is_full(many, IDEMIP_IP6_SUBNETS_PREFIXES + 1u));
    subnets()->find_args.addr = many[0].prefix;
    Ip6Subnets.find(g_node[0].subnets);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, subnets()->status);
    TEST_ASSERT_TRUE(subnets()->live);
    subnets()->find_args.addr = g_far;
    Ip6Subnets.find(g_node[0].subnets);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, subnets()->status);
}

// RFC 7084 sec 4.2 WPD-2: the hint has "one /64 for each of its interfaces, rounded up to the nearest nibble".
//
// RFC 7084 sec 4.2: "it MUST ask for a prefix large enough to assign one /64 for each of its interfaces, rounded up to
// the nearest nibble"
// RFC 9762 sec 7.2: "That interface MUST NOT be the interface the prefix is obtained from."
void test_the_hint_has_room_for_each_interface(void)
{
    nodes_up();
    TEST_ASSERT_EQUAL_UINT8(64u, subnets()->hint_len);
    bind_subnets(WAN, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8(60u, subnets()->hint_len);
    bind_subnets(WAN, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(60u, subnets()->hint_len, "it is the same interface");
    // A prefix of 64 bits has no subnet for the second one, and the link that a prefix came by gets none of it.
    static Dhcp6Prefix one;
    one = (Dhcp6Prefix){.preferred_s = LIFE, .valid_s = LIFE, .len = 64u};
    copy_addr(one.prefix, g_first);
    (void)news();
    subnets()->learn_args = (Ip6SubnetsLearnArgs){.prefixes = &one, .now_ms = g_now, .count = 1u, .netif = 0u};
    Ip6Subnets.learn(g_node[0].subnets);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_SUBNETS_EV_CHANGED, news());
    subnets()->learn_args.netif = 1u;
    Ip6Subnets.learn(g_node[0].subnets);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_IP6_SUBNETS_EV_CHANGED | IDEMIP_IP6_SUBNETS_EV_SMALL, news());
    Ip6Subnets.clear(g_node[0].subnets);
    bind_subnets(WAN, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(0u, subnets()->hint_len);
}

// The hint goes to the server where no person gave another one.
void test_the_server_gets_the_hint_of_two_interfaces(void)
{
    nodes_up();
    bind_subnets(WAN, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8(60u, subnets()->hint_len);
    run_for(4000u);
    provider_advertises(65000u);
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT8(60u, g_server.asked_len);
}

// RFC 6603 sec 4.2: the excluded prefix is one inside the delegated prefix, so its length is the larger one. Another
// one takes no subnet away.
void test_an_excluded_prefix_is_longer_than_its_prefix(void)
{
#if IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    static Dhcp6Prefix one;
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        nodes_up();
        run_for(4000u);
        one = (Dhcp6Prefix){.preferred_s = LIFE, .valid_s = LIFE, .len = 56u, .excluded_len = (i == 0u) ? 64u : 48u};
        copy_addr(one.prefix, g_first);
        copy_addr(one.excluded, g_first);
        subnets()->learn_args =
            (Ip6SubnetsLearnArgs){.prefixes = &one, .now_ms = g_now, .count = 1u, .netif = index_of(WAN)};
        Ip6Subnets.learn(g_node[0].subnets);
        run_for(4000u);
        TEST_ASSERT_EQUAL(i != 0u, offer(IDEMIP_ICMP6_ND_OPT_PREFIX, g_first) != EMBED_NULL);
    }
#endif
}

// RFC 7084 sec 4.2: "and SHOULD be configurable to ask for more."
void test_a_person_can_ask_for_a_larger_prefix(void)
{
    g_client.pd_hint_len = 48u;
    delegated();
    TEST_ASSERT_EQUAL_UINT8(48u, g_server.asked_len);
    // RFC 9762 sec 7.1: the prefix of the hint is short enough for SLAAC, whatever a person asks for.
    setUp();
    g_client.pd_hint_len = 80u;
    delegated();
    TEST_ASSERT_EQUAL_UINT8(64u, g_server.asked_len);
}

void test_a_call_with_a_missing_part_is_refused(void)
{
    embed_u8 *const unit = g_node[0].subnets;
    Ip6SubnetsIo *const io = subnets();
    void (*const each[])(embed_u8 *) = {Ip6Subnets.sends, Ip6Subnets.if_bind, Ip6Subnets.generate, Ip6Subnets.learn,
                                        Ip6Subnets.find,  Ip6Subnets.passes,  Ip6Subnets.tick,     Ip6Subnets.wait};
    Ip6Subnets.clear(EMBED_NULL);
    for (unsigned i = 0u; i < EMBED_SIZEOF(each) / EMBED_SIZEOF(each[0]); i++)
    {
        each[i](EMBED_NULL);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = unit, .val = 0, .bytes = IDEMIP_IP6_SUBNETS_BORROW);
        io->status = IDEMIP_OK;
        each[i](unit);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no clear");
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io->until_ms);
    Ip6Subnets.clear(unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    io->if_args.ndp = EMBED_NULL;
    Ip6Subnets.if_bind(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no interface");
    io->if_args = (Ip6SubnetsIfArgs){.uplink = EMBED_TRUE};
    Ip6Subnets.if_bind(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "an uplink with no caches");
    io->if_args = (Ip6SubnetsIfArgs){.nd6 = g_port[LAN].nd, .index = IDEMIP_NETIF_COUNT, .uplink = EMBED_TRUE};
    Ip6Subnets.if_bind(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no such uplink");
    io->if_args = (Ip6SubnetsIfArgs){.ndp = EMBED_NULL};
    io->send_args = (Ip6SubnetsSendArgs){.netif = 0u};
    Ip6Subnets.sends(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no source");
    io->send_args = (Ip6SubnetsSendArgs){.src = g_far, .netif = IDEMIP_NETIF_COUNT};
    Ip6Subnets.sends(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no such interface for a packet");
    NdpIo *const ndp = IDEMIP_NDP_IO(g_port[LAN].ndp);
    ndp->bind_args = (NdpBindArgs){.index = 0u};
    io->if_args.ndp = g_port[LAN].ndp;
    Ip6Subnets.if_bind(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no caches");
    ndp->bind_args = (NdpBindArgs){.nd6 = g_port[LAN].nd, .index = IDEMIP_NETIF_COUNT};
    Ip6Subnets.if_bind(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no such interface");
    io->learn_args = (Ip6SubnetsLearnArgs){.count = 1u};
    Ip6Subnets.learn(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no prefixes");
    io->learn_args = (Ip6SubnetsLearnArgs){.count = 0u};
    Ip6Subnets.learn(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "a source with none");
    io->find_args.addr = EMBED_NULL;
    Ip6Subnets.find(unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no address");
    const embed_u8 lens[2] = {0u, 129u};
    for (unsigned i = 0u; i < 2u; i++)
    {
        const Dhcp6Prefix bad = {.valid_s = 1u, .len = lens[i]};
        io->events = 0u;
        io->learn_args = (Ip6SubnetsLearnArgs){.prefixes = &bad, .count = 1u};
        Ip6Subnets.learn(unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(IDEMIP_IP6_SUBNETS_EV_FULL, io->events, "no such length");
    }
}
