// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The servers of the resolver, their order, and what each entry refuses. The send path has no interface here, so no
// question leaves. test_resolver_link has the questions on a link.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/dns/resolver.h"

#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/idemip_owners.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_route.h"
#include "src/ms.h"
#include "src/netif/loopif.h"
#include "src/netif/netif.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_pcb.h"
#include "test/support/borrows.h"

#include "unity.h"

#define WIDE 16u
#define NAME "host.example"

static embed_u8 *g_dns;
static embed_u8 *g_output;
static embed_u8 *g_pcb;
static embed_u8 *g_unit;
static embed_u32 g_seed;

static ResolverIo *io(void)
{
    return IDEMIP_RESOLVER_IO(g_unit);
}

static void unit_up(void)
{
    Dns.clear(g_dns);
    Output.clear(g_output);
    UdpPcb.clear(g_pcb);
    Resolver.clear(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->bind_args = (ResolverBindArgs){.dns = g_dns, .output = g_output, .udp_pcb = g_pcb, .retries = 3u};
    Resolver.bind(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

void setUp(void)
{
    g_seed = 77u;
    idemip_test_borrow(&g_dns, IDEMIP_DNS_BORROW, idemip_owner_dns);
    idemip_test_borrow(&g_output, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&g_pcb, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    idemip_test_borrow(&g_unit, IDEMIP_RESOLVER_BORROW, idemip_owner_resolver);
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

// Servers of 16 octets. The last octet of each one is a mark of @p marks, and the rest is 2001:db8::.
static IdemIpStatus learn(IdemIpResolverSource source, embed_u8 netif, const char *marks)
{
    static embed_u8 addrs[12][WIDE];
    embed_u8 count = 0u;
    for (; marks[count] != '\0'; count++)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = addrs[count], .val = 0, .bytes = WIDE);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = addrs[count], .val = 0x20010DB8u, .width = MMGR_ENDIAN_32);
        addrs[count][15] = (embed_u8)marks[count];
    }
    io()->learn_args =
        (ResolverLearnArgs){.addrs = addrs[0], .count = count, .netif = netif, .source = source, .ipv6 = EMBED_TRUE};
    Resolver.learn(g_unit);
    return io()->status;
}

// The marks of the servers, in the order of the questions. Each failure of a try goes to the next one.
static const char *order(void)
{
    static char marks[IDEMIP_DNS_SERVERS + 1u];
    static embed_u8 datagram[300];
    DnsIo *const dns = IDEMIP_DNS_IO(g_dns);
    unsigned count = 0u;
    dns->now_ms = 0u;
    dns->query_args = (DnsQueryArgs){.name = "order.example", .type = IDEMIP_DNS_TYPE_A, .xid = 1u, .src_port = 2000u};
    Dns.query(g_dns);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dns->status);
    const embed_u8 query = dns->query;
    for (; count < IDEMIP_DNS_SERVERS; count++)
    {
        dns->build_args = (DnsBuildArgs){.out = datagram, .cap = EMBED_SIZEOF(datagram), .query = query};
        Dns.build(g_dns);
        if (dns->status != IDEMIP_OK || (count != 0u && marks[0] == (char)dns->dst[15]))
        {
            break;
        }
        marks[count] = (char)dns->dst[15];
        dns->cancel_args.query = query;
        Dns.fail(g_dns);
    }
    marks[count] = '\0';
    dns->cancel_args.query = query;
    Dns.cancel(g_dns);
    return marks;
}

static IdemIpStatus resolve(const char *name)
{
    io()->name_args = (ResolverNameArgs){.name = name, .type = IDEMIP_DNS_TYPE_A, .now_ms = 0u, .rand = g_seed};
    Resolver.resolve(g_unit);
    return io()->status;
}

// --- the servers -------------------------------------------------------------

// RFC 8106 sec 5.3.1: "The DNS options from RAs and DHCP SHOULD be stored in the DNS Repository and Resolver Repository
// so that information from DHCP appears there first and therefore takes precedence."
//
// RFC 8106 sec 1.2: "the host MUST maintain an ordered list of this information as specified in Section 5.3.1."
//
// RFC 3646 sec 6: "Where DNS parameters such as the domain searchlist or DNS servers have been manually configured,
// these parameters SHOULD NOT be overridden by DHCP."
void test_the_servers_of_dhcp_are_in_front_of_those_of_a_router(void)
{
    unit_up();
    TEST_ASSERT_EQUAL_STRING("", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_ROUTER, 0u, "r"));
    TEST_ASSERT_EQUAL_STRING("r", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "de"));
    TEST_ASSERT_EQUAL_STRING("der", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_FIXED, 0u, "f"));
    TEST_ASSERT_EQUAL_STRING("fder", order());
    TEST_ASSERT_EQUAL_UINT8(4u, io()->servers);
}

// A set takes the place of the one before, and of no other one.
void test_a_new_set_takes_the_place_of_the_old_one(void)
{
    unit_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "de"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_ROUTER, 0u, "r"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "x"));
    TEST_ASSERT_EQUAL_STRING("xr", order());
#if IDEMIP_NETIF_COUNT > 1u
    // The other interface has its own set.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 1u, "y"));
    TEST_ASSERT_EQUAL_STRING("xyr", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 1u, ""));
#endif
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, ""));
    TEST_ASSERT_EQUAL_STRING("r", order());
    TEST_ASSERT_EQUAL_UINT8(1u, io()->servers);
}

// The two families of one source are two sets, and an IPv4 address has 4 octets.
void test_the_two_families_of_a_source_are_two_sets(void)
{
    static const embed_u8 four[] = {192u, 0u, 2u, 53u};
    unit_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "d"));
    io()->learn_args = (ResolverLearnArgs){.addrs = four, .count = 1u, .source = IDEMIP_RESOLVER_DHCP};
    Resolver.learn(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8(2u, io()->servers);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, ""));
    TEST_ASSERT_EQUAL_UINT8(1u, io()->servers);
}

// A set that is the same has no news: the server that answered last keeps its place, and each question goes on. A set
// with another order, or with one server more, is another set.
void test_a_set_with_another_order_is_another_set(void)
{
    unit_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "de"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "de"));
    TEST_ASSERT_EQUAL_STRING("de", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "ed"));
    TEST_ASSERT_EQUAL_STRING("ed", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "edx"));
    TEST_ASSERT_EQUAL_STRING("edx", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "e"));
    TEST_ASSERT_EQUAL_STRING("e", order());
}

// DHCP and a router can name one server. It has one place, and it is still there when one of the two takes it back.
void test_a_server_of_two_sources_has_one_place(void)
{
    unit_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "s"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_ROUTER, 0u, "sr"));
    TEST_ASSERT_EQUAL_STRING("sr", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, ""));
    TEST_ASSERT_EQUAL_STRING("sr", order());
}

// One source has IDEMIP_RESOLVER_SERVERS_EACH places at most, so a long list does not take the places of another one.
//
// RFC 8106 sec 5.3.1: "the IPv6 host SHOULD keep some DNS options from all sources."
void test_a_source_has_a_bound_and_the_table_has_one(void)
{
    unit_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_FIXED, 0u, "abcdefghijk"));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_RESOLVER_SERVERS_EACH, io()->servers);
#if IDEMIP_RESOLVER_SERVERS == 8u && IDEMIP_RESOLVER_SERVERS_EACH == 3u && IDEMIP_DNS_SERVERS == 4u
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_DHCP, 0u, "lmn"));
    TEST_ASSERT_EQUAL_STRING("abcl", order());
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_ROUTER, 0u, "opq"));
    TEST_ASSERT_EQUAL_UINT8(8u, io()->servers);
#endif
}

// RFC 4007 sec 6 has a link-local address belong to a zone. A server of that scope has the zone of its interface.
//
// RFC 8106 sec 5.1: "Such link-local addresses SHOULD be registered in the Resolver Repository along with the
// corresponding link zone indices of the links that receive the RDNSS option(s) for them."
// RFC 8106 sec 5.1: "When a resolver sends a DNS query message to an RDNSS identified by a link-local address, it MUST
// use the corresponding link."
void test_a_link_local_server_has_the_zone_of_its_interface(void)
{
    static const embed_u8 near[WIDE] = {0xFEu, 0x80u, [15] = 1u};
    static const embed_u8 others[2][WIDE] = {{0xFEu, 0xC0u, [15] = 1u}, {0x20u, 0x80u, [15] = 1u}};
    static embed_u8 datagram[300];
    const embed_u8 last = (embed_u8)(IDEMIP_NETIF_COUNT - 1u);
    DnsIo *const dns = IDEMIP_DNS_IO(g_dns);
    for (unsigned i = 0u; i < 3u; i++)
    {
        unit_up();
        io()->learn_args = (ResolverLearnArgs){.addrs = (i == 0u) ? near : others[i - 1u],
                                               .count = 1u,
                                               .netif = last,
                                               .source = IDEMIP_RESOLVER_ROUTER,
                                               .ipv6 = EMBED_TRUE};
        Resolver.learn(g_unit);
        dns->query_args = (DnsQueryArgs){.name = NAME, .type = IDEMIP_DNS_TYPE_A, .xid = 1u, .src_port = 2000u};
        Dns.query(g_dns);
        dns->build_args = (DnsBuildArgs){.out = datagram, .cap = EMBED_SIZEOF(datagram), .query = dns->query};
        Dns.build(g_dns);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dns->status);
        TEST_ASSERT_EQUAL_UINT32((i == 0u) ? last + 1u : 0u, dns->dst_zone);
        TEST_ASSERT_EQUAL_UINT16(53u, dns->dst_port);
    }
}

// --- the ports and the identifiers ----------------------------------------------

// The port and the ID of the one question of a unit with this seed.
static void first_question(embed_u16 *port, embed_u16 *id)
{
    static embed_u8 datagram[300];
    DnsIo *const dns = IDEMIP_DNS_IO(g_dns);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME));
    (void)learn(IDEMIP_RESOLVER_FIXED, 0u, "f");
    dns->build_args = (DnsBuildArgs){.out = datagram, .cap = EMBED_SIZEOF(datagram), .query = 0u};
    Dns.build(g_dns);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dns->status);
    *port = dns->src_port;
    *id = dns->xid;
}

// The port behind @p port in the range of a resolver.
static embed_u16 next_port(embed_u16 port)
{
    return (port == 0xFFFFu) ? 1024u : (embed_u16)(port + 1u);
}

// Bind @p count bindings to the ports from @p port on.
static void bind_ports(embed_u16 port, embed_u16 count)
{
    static const embed_u8 any[WIDE] = {0u};
    UdpPcbIo *const pcb = IDEMIP_UDP_PCB_IO(g_pcb);
    for (embed_u16 i = 0u; i < count; i++)
    {
        pcb->open_args = (UdpPcbOpenArgs){.ip_version = 6u};
        UdpPcb.open(g_pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pcb->status);
        pcb->bind_args = (UdpPcbAddrArgs){.ip = any, .index = pcb->index, .port = port};
        UdpPcb.bind(g_pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pcb->status);
        port = next_port(port);
    }
}

// A question has a port of its own. One that an application is bound to would take the datagrams of that application.
//
// RFC 5452 sec 9.2: "Resolver implementations SHOULD provide means to avoid usage of certain ports."
void test_a_question_does_not_have_the_port_of_a_binding(void)
{
    embed_u16 port = 0u;
    embed_u16 id = 0u;
    unit_up();
    first_question(&port, &id);
    const embed_u16 bound = port;
    unit_up();
    first_question(&port, &id);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(bound, port, "the same seed has the same port");
    // The search has a bound: each step goes to the next port, and a full table of bindings leaves the one behind it.
    embed_u16 behind = bound;
    for (embed_u16 count = 1u; count <= IDEMIP_UDP_PCBS; count++)
    {
        unit_up();
        bind_ports(bound, count);
        behind = next_port(behind);
        first_question(&port, &id);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(behind, port, "the port behind the ones that are bound");
    }
    // A unit that has no table of bindings has nothing to compare with.
    unit_up();
    io()->bind_args = (ResolverBindArgs){.dns = g_dns, .output = g_output, .retries = 3u};
    Resolver.bind(g_unit);
    first_question(&port, &id);
    TEST_ASSERT_EQUAL_UINT16(bound, port);
}

// The port behind the last one is the first one of the range. The search goes over the seeds up to a draw at the end.
void test_the_ports_go_round_at_the_end_of_their_range(void)
{
    embed_u16 port = 0u;
    embed_u16 id = 0u;
    g_seed = 0u;
    while (g_seed < 200000u && port <= 0xFFFFu - IDEMIP_UDP_PCBS)
    {
        unit_up();
        first_question(&port, &id);
        g_seed++;
    }
    TEST_ASSERT_GREATER_THAN_UINT16_MESSAGE(0xFFFFu - IDEMIP_UDP_PCBS, port, "no seed draws a port at the end");
    g_seed--;
    unit_up();
    bind_ports(port, IDEMIP_UDP_PCBS);
    embed_u16 behind = port;
    for (embed_u16 i = 0u; i < IDEMIP_UDP_PCBS; i++)
    {
        behind = next_port(behind);
    }
    TEST_ASSERT_LESS_THAN_UINT16_MESSAGE(1024u + IDEMIP_UDP_PCBS, behind, "the case does not go round");
    first_question(&port, &id);
    TEST_ASSERT_EQUAL_UINT16(behind, port);
}

// RFC 5452 sec 9.2: "Use an unpredictable source port for outgoing queries from the range of available ports (53, or
// 1024 and above) that is as large as possible and practicable".
void test_each_question_has_its_own_port_and_id(void)
{
    enum
    {
        QUESTIONS = 400
    };
    static embed_u16 ports[QUESTIONS];
    static embed_u16 ids[QUESTIONS];
    unsigned same_port = 0u;
    unsigned same_id = 0u;
    unsigned high = 0u;
    for (unsigned i = 0u; i < QUESTIONS; i++)
    {
        g_seed = i;
        unit_up();
        first_question(&ports[i], &ids[i]);
        TEST_ASSERT_GREATER_OR_EQUAL_UINT16(1024u, ports[i]);
        high += (ports[i] >= 0x8000u) ? 1u : 0u;
        for (unsigned k = 0u; k < i; k++)
        {
            same_port += (ports[k] == ports[i]) ? 1u : 0u;
            same_id += (ids[k] == ids[i]) ? 1u : 0u;
        }
    }
    // 400 values of 16 bits have about one pair that is the same.
    TEST_ASSERT_LESS_THAN_UINT(9u, same_port);
    TEST_ASSERT_LESS_THAN_UINT(9u, same_id);
    TEST_ASSERT_UINT_WITHIN(60u, 200u, high);
}

// --- what each entry refuses -------------------------------------------------------

void test_an_entry_with_no_borrow_does_nothing(void)
{
    Resolver.clear(EMBED_NULL);
    Resolver.bind(EMBED_NULL);
    Resolver.learn(EMBED_NULL);
    Resolver.resolve(EMBED_NULL);
    Resolver.udp_in(EMBED_NULL);
    Resolver.owns(EMBED_NULL);
    Resolver.tcp_in(EMBED_NULL);
    Resolver.tick(EMBED_NULL);
    Resolver.wait(EMBED_NULL);
    unit_up();
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, learn(IDEMIP_RESOLVER_FIXED, 0u, "f"), "a bound unit takes the call");
}

void test_an_entry_before_its_bind_is_refused(void)
{
    static const embed_u8 octets[WIDE] = {0u};
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_unit, .val = 0, .bytes = IDEMIP_RESOLVER_BORROW);
    io()->bind_args = (ResolverBindArgs){.dns = g_dns, .output = g_output};
    Resolver.bind(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no clear");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, resolve(NAME), "no clear");
    io()->tcp_args = (ResolverTcpArgs){.pcb = 0u};
    Resolver.owns(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no clear");
    Dns.clear(g_dns);
    Resolver.clear(g_unit);
    io()->bind_args = (ResolverBindArgs){.output = g_output};
    Resolver.bind(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no dns");
    io()->bind_args = (ResolverBindArgs){.dns = g_dns};
    Resolver.bind(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no send path");
    io()->bind_args = (ResolverBindArgs){.dns = g_dns, .output = g_output, .retries = 0u};
    Resolver.bind(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a question with no try");
#if IDEMIP_ENABLE_TCP
    io()->bind_args = (ResolverBindArgs){.dns = g_dns, .output = g_output, .tcp_out = g_output, .retries = 1u};
    Resolver.bind(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a send unit with no TCB");
#endif
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, learn(IDEMIP_RESOLVER_FIXED, 0u, "f"));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, resolve(NAME));
    io()->udp_args = (ResolverUdpArgs){.udp = octets, .src = octets, .dst = octets};
    Resolver.udp_in(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Resolver.tick(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    io()->until_ms = 0u;
    Resolver.wait(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TIMEOUT_FOREVER, io()->until_ms);
}

void test_a_learn_with_a_bad_operand_is_refused(void)
{
    static const embed_u8 octets[WIDE] = {0x20u};
    unit_up();
    io()->learn_args = (ResolverLearnArgs){.count = 1u, .ipv6 = EMBED_TRUE};
    Resolver.learn(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no addresses");
    io()->learn_args = (ResolverLearnArgs){
        .addrs = octets, .count = 1u, .source = (IdemIpResolverSource)(IDEMIP_RESOLVER_ROUTER + 1), .ipv6 = EMBED_TRUE};
    Resolver.learn(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no such source");
    io()->learn_args =
        (ResolverLearnArgs){.addrs = octets, .count = 1u, .netif = IDEMIP_NETIF_COUNT, .ipv6 = EMBED_TRUE};
    Resolver.learn(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no such interface");
    io()->learn_args.netif = 0u;
    Resolver.learn(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8(1u, io()->servers);
}

// A name that is no name has no question, and each question of the table can be out.
void test_a_name_that_is_no_name_is_refused(void)
{
    static const char *const names[] = {"a.example", "b.example", "c.example", "d.example", "e.example",
                                        "f.example", "g.example", "h.example", "i.example"};
    unit_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, resolve(EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, resolve("a..example"));
    TEST_ASSERT_FALSE(io()->failed);
    for (unsigned i = 0u; i < IDEMIP_DNS_QUERIES && i < 8u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(names[i]));
    }
#if IDEMIP_DNS_QUERIES < 9u
    // One more waits for a place, and the caller asks again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(names[IDEMIP_DNS_QUERIES]));
#endif
}

// A question with no server waits for one. It takes no time of the tick.
void test_a_question_with_no_server_has_no_work(void)
{
    unit_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME));
    io()->tick_args = (ResolverTickArgs){.now_ms = 0u, .rand = 1u};
    Resolver.wait(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TIMEOUT_FOREVER, io()->until_ms);
    Resolver.tick(g_unit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, learn(IDEMIP_RESOLVER_FIXED, 0u, "f"));
    Resolver.wait(g_unit);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, io()->until_ms, "the server has a question now");
}

// A unit with no connection has no TCB, and the octets of another one are not for it.
void test_a_tcb_of_another_unit_is_not_owned(void)
{
    static const embed_u8 octets[WIDE] = {0u};
    unit_up();
    const embed_u16 pcbs[] = {0u, 0xFFFFu};
    for (unsigned i = 0u; i < 2u; i++)
    {
        io()->tcp_args = (ResolverTcpArgs){.data = octets, .pcb = pcbs[i], .len = 1u};
        Resolver.owns(g_unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        Resolver.tcp_in(g_unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
}

void test_a_datagram_with_a_missing_part_is_refused(void)
{
    static const embed_u8 octets[WIDE] = {0u};
    unit_up();
    const ResolverUdpArgs bad[3] = {
        {.src = octets, .dst = octets}, {.udp = octets, .dst = octets}, {.udp = octets, .src = octets}};
    for (unsigned i = 0u; i < 3u; i++)
    {
        io()->udp_args = bad[i];
        Resolver.udp_in(g_unit);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    io()->udp_args = (ResolverUdpArgs){.udp = octets, .src = octets, .dst = octets};
    Resolver.udp_in(g_unit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "no question has the port 0");
}
