// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The stub resolver of one host, with its whole receive path, send path, DHCP client and tick. The suite plays the DHCP
// server and the name servers. The host gets its servers from the lease, and the case only calls resolve.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/ip4_host.h"

#define NAME "host.example"
#define ANSWER 0xC0000263u
#define SECOND_DNS (NET + 3u)
#define ASKED 40u

// One question that a name server got.
typedef struct
{
    uint32_t at;
    uint32_t server;
    uint32_t client;
    uint16_t port;
    uint16_t id;
    uint8_t name[64]; // the QNAME as it was on the wire
    size_t name_len;
} Question;

static Question g_asked[ASKED];
static unsigned g_asks;

// What the name servers do.
static uint32_t g_silent; // the server that does not answer. BROADCAST is each one
static uint8_t g_rcode;
static embed_bool g_empty; // the reply has no record

typedef struct
{
    uint32_t src;
    uint32_t dst;
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t id;
    uint32_t addr;
} Reply;

// One reply on the wire, with one A record of a minute.
static void give(const Question *q, const Reply *r)
{
    static uint8_t frame[FRAME];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame, .val = 0, .bytes = sizeof frame);
    uint8_t *const ip = frame + IDEMIP_ETH_HDR_LEN;
    uint8_t *const msg = ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_UDP_HDR_LEN;
    const embed_bool record = (embed_bool)(g_rcode == 0u && !g_empty);
    idemip_wr16(msg, r->id);
    idemip_wr16(msg + 2u, (uint16_t)(0x8180u | g_rcode));
    idemip_wr16(msg + 4u, 1u);
    idemip_wr16(msg + 6u, record ? 1u : 0u);
    size_t len = IDEMIP_DNS_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len, .src = q->name, .bytes = q->name_len);
    len += q->name_len;
    idemip_wr16(msg + len, IDEMIP_DNS_TYPE_A);
    idemip_wr16(msg + len + 2u, 1u);
    len += 4u;
    if (record)
    {
        idemip_wr16(msg + len, 0xC00Cu);
        idemip_wr16(msg + len + 2u, IDEMIP_DNS_TYPE_A);
        idemip_wr16(msg + len + 4u, 1u);
        idemip_wr32(msg + len + 6u, 60u);
        idemip_wr16(msg + len + 10u, 4u);
        idemip_wr32(msg + len + 12u, r->addr);
        len += 16u;
    }
    const uint16_t udp_len = (uint16_t)(len + IDEMIP_UDP_HDR_LEN);
    idemip_eth_build(frame, (r->dst == BROADCAST) ? g_everyone : g_mac[HOST], g_mac[SERVER],
                     (uint16_t)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (uint16_t)(udp_len + IDEMIP_IPV4_HDR_LEN),
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_UDP,
                                    .src = r->src,
                                    .dst = r->dst};
    idemip_ip4_build(ip, &fields);
    idemip_udp_build(ip + IDEMIP_IPV4_HDR_LEN, r->src_port, r->dst_port, udp_len);
    idemip_udp_cksum_write(ip + IDEMIP_IPV4_HDR_LEN, udp_len, r->src, r->dst);
    take_frame(frame, IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + (size_t)udp_len);
}

// The reply that belongs to the question.
static Reply right(const Question *q)
{
    return (Reply){
        .src = q->server, .dst = q->client, .src_port = 53u, .dst_port = q->port, .id = q->id, .addr = ANSWER};
}

// The name servers hear each datagram to port 53.
static void name_server(const Packet *p)
{
    const uint8_t *const ip = p->bytes + IDEMIP_ETH_HDR_LEN;
    const uint8_t *const udp = ip + IDEMIP_IPV4_HDR_LEN;
    const uint8_t *const msg = udp + IDEMIP_UDP_HDR_LEN;
    if (idemip_eth_type(p->bytes) != IDEMIP_ETHERTYPE_IPV4 || idemip_ip4_proto(ip) != IDEMIP_IP4_PROTO_UDP ||
        idemip_udp_dst_port(udp) != 53u)
    {
        return;
    }
    TEST_ASSERT_LESS_THAN_UINT(ASKED, g_asks);
    Question *const q = &g_asked[g_asks];
    g_asks++;
    *q = (Question){.at = p->at,
                    .server = idemip_ip4_dst(ip),
                    .client = idemip_ip4_src(ip),
                    .port = idemip_udp_src_port(udp),
                    .id = idemip_rd16(msg)};
    while (msg[IDEMIP_DNS_HDR_LEN + q->name_len] != 0u)
    {
        q->name_len += 1u + (size_t)msg[IDEMIP_DNS_HDR_LEN + q->name_len];
    }
    q->name_len++;
    TEST_ASSERT_LESS_OR_EQUAL_size_t(sizeof q->name, q->name_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = q->name, .src = msg + IDEMIP_DNS_HDR_LEN, .bytes = q->name_len);
    TEST_ASSERT_TRUE_MESSAGE(idemip_udp_cksum_valid(udp, idemip_udp_len(udp), q->client, q->server), "the checksum");
    if (g_silent != BROADCAST && g_silent != q->server)
    {
        const Reply r = right(q);
        give(q, &r);
    }
}

void setUp(void)
{
    host_reset();
    g_station = name_server;
    g_asks = 0u;
    g_silent = 0u;
    g_rcode = 0u;
    g_empty = EMBED_FALSE;
    g_dns[0] = SERVER_IP;
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

static const ResolverIo *resolve(const char *name)
{
    ResolverIo *const io = IDEMIP_RESOLVER_IO(u.resolver);
    io->name_args = (ResolverNameArgs){.name = name, .type = IDEMIP_DNS_TYPE_A, .now_ms = g_now, .rand = draw()};
    Resolver.resolve(u.resolver);
    return io;
}

static void has_answer(const ResolverIo *io, uint32_t addr)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_FALSE(io->ipv6);
    TEST_ASSERT_EQUAL_HEX32(addr, idemip_rd32(io->addr));
}

// --- a question and its answer -------------------------------------------------

// The lease brings the server, and the case calls resolve alone.
void test_a_name_has_the_answer_of_the_server_of_the_lease(void)
{
    static const uint8_t wire[] = {4u, 'h', 'o', 's', 't', 7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0u};
    lease_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, g_asked[0].server);
    TEST_ASSERT_EQUAL_HEX32(LEASE, g_asked[0].client);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT16(1024u, g_asked[0].port);
    TEST_ASSERT_EQUAL_size_t(sizeof wire, g_asked[0].name_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(wire, g_asked[0].name, sizeof wire);
    const ResolverIo *const io = resolve(NAME);
    has_answer(io, ANSWER);
    TEST_ASSERT_EQUAL_UINT32(60u, io->ttl_s);
    // RFC 1035 sec 3.2.1 has the TTL as the time that the record can stay in a cache.
    run_for(50000u);
    has_answer(resolve(NAME), ANSWER);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    run_for(11000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(2u, g_asks);
    TEST_ASSERT_NOT_EQUAL_UINT16(g_asked[0].port, g_asked[1].port);
    TEST_ASSERT_NOT_EQUAL_UINT16(g_asked[0].id, g_asked[1].id);
    has_answer(resolve(NAME), ANSWER);
}

// An application can ask before the interface has an address.
void test_a_question_waits_for_the_lease(void)
{
    host_up(EMBED_TRUE, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_asks);
    g_serves = EMBED_TRUE;
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    has_answer(resolve(NAME), ANSWER);
}

// The servers of a lease leave with it. A question then has no server, and it waits.
void test_the_servers_go_with_the_lease(void)
{
    g_lease_s = 100u;
    lease_up();
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_RESOLVER_IO(u.resolver)->servers);
    g_serves = EMBED_FALSE;
    run_for(110000u);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_RESOLVER_IO(u.resolver)->servers);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(100u);
    TEST_ASSERT_EQUAL_UINT(0u, g_asks);
}

// --- an answer that is none ----------------------------------------------------

// RFC 5452 sec 9.1: "A resolver implementation MUST match responses to all of the following attributes of the query:"
// the addresses, the ports, the ID, and the name with its class and type.
void test_a_reply_that_does_not_match_is_no_answer(void)
{
    enum
    {
        WRONG_SERVER,
        WRONG_CLIENT,
        WRONG_SERVER_PORT,
        WRONG_PORT,
        WRONG_ID,
        WRONG_NAME,
        FAULTS
    };
    lease_up();
    g_silent = BROADCAST;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    for (unsigned fault = 0u; fault < FAULTS; fault++)
    {
        Question q = g_asked[0];
        Reply r = right(&q);
        r.addr = ANSWER + 1u;
        r.src = (fault == WRONG_SERVER) ? SECOND_DNS : r.src;
        r.dst = (fault == WRONG_CLIENT) ? BROADCAST : r.dst;
        r.src_port = (fault == WRONG_SERVER_PORT) ? 54u : r.src_port;
        r.dst_port = (fault == WRONG_PORT) ? (uint16_t)(r.dst_port ^ 1u) : r.dst_port;
        r.id = (fault == WRONG_ID) ? (uint16_t)(r.id ^ 1u) : r.id;
        q.name[1] = (fault == WRONG_NAME) ? (uint8_t)'l' : q.name[1];
        give(&q, &r);
        run_for(5u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, resolve(NAME)->status, "a reply that does not match had an effect");
    }
    const Reply r = right(&g_asked[0]);
    give(&g_asked[0], &r);
    has_answer(resolve(NAME), ANSWER);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
}

// The port of a question belongs to it until its end. A reply after that is to a port that nothing has.
void test_a_reply_after_the_end_is_to_no_port(void)
{
    lease_up();
    (void)resolve(NAME);
    run_for(5u);
    has_answer(resolve(NAME), ANSWER);
    StatsIo *const st = IDEMIP_STATS_IO(u.stats);
    st->ctr_args.id = IDEMIP_STAT_UDP_NO_PORTS;
    Stats.read(u.stats);
    const uint32_t before = st->value;
    const Reply r = right(&g_asked[0]);
    give(&g_asked[0], &r);
    Stats.read(u.stats);
    TEST_ASSERT_EQUAL_UINT32(before + 1u, st->value);
}

// RFC 2308 sec 2.1 has the RCODE of a name that is not there, and sec 2.2 the reply with no record of the type.
void test_a_name_with_no_address_is_an_error(void)
{
    lease_up();
    g_rcode = 3u;
    (void)resolve(NAME);
    run_for(5u);
    const ResolverIo *io = resolve(NAME);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(3u, io->rcode);
    TEST_ASSERT_FALSE(io->failed);
    g_rcode = 0u;
    g_empty = EMBED_TRUE;
    (void)resolve("other.example");
    run_for(5u);
    io = resolve("other.example");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(0u, io->rcode);
    TEST_ASSERT_FALSE(io->failed);
}

// --- a server that does not answer ------------------------------------------------

// RFC 1035 sec 4.2.1 has the client try other servers. The one that answers gets the next question.
void test_the_second_server_answers_for_a_silent_one(void)
{
    g_dns[1] = SECOND_DNS;
    g_taken[0] = SECOND_DNS;
    lease_up();
    g_silent = SERVER_IP;
    (void)resolve(NAME);
    run_for(IDEMIP_DNS_RETRY_MS + 10u);
    TEST_ASSERT_EQUAL_UINT(2u, g_asks);
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, g_asked[0].server);
    TEST_ASSERT_EQUAL_HEX32(SECOND_DNS, g_asked[1].server);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_DNS_RETRY_MS, g_asked[1].at - g_asked[0].at);
    has_answer(resolve(NAME), ANSWER);
    (void)resolve("other.example");
    run_for(5u);
    TEST_ASSERT_EQUAL_HEX32(SECOND_DNS, g_asked[2].server);
    has_answer(resolve("other.example"), ANSWER);
}

// RFC 1123 sec 6.1.3.3: "After a query has been retransmitted several times without a response, an implementation MUST
// give up and return a soft error to the application."
void test_a_question_with_no_answer_ends(void)
{
    lease_up();
    g_silent = BROADCAST;
    (void)resolve(NAME);
    run_for(200000u);
    TEST_ASSERT_GREATER_THAN_UINT(1u, g_asks);
    const unsigned tries = g_asks;
    const ResolverIo *const io = resolve(NAME);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_TRUE(io->failed);
    // The error is of one question. The next call asks again.
    g_silent = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(tries + 1u, g_asks);
    has_answer(resolve(NAME), ANSWER);
}

// A server with no path to it is one that does not answer.
void test_a_server_with_no_path_is_a_silent_one(void)
{
    g_dns[0] = SECOND;
    g_dns[1] = SERVER_IP;
    g_router = 0u;
    lease_up();
    (void)resolve(NAME);
    run_for(IDEMIP_DNS_RETRY_MS + 10u);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, g_asked[0].server);
    has_answer(resolve(NAME), ANSWER);
}

// The send path has a bound. A question that finds no room there goes when there is some.
void test_a_question_waits_for_room_in_the_send_path(void)
{
    static const char *const names[] = {"a.example", "b.example", "c.example", "d.example"};
    lease_up();
    (void)resolve(NAME); // the host has the hardware address of the server from here on
    run_for(5u);
    has_answer(resolve(NAME), ANSWER);
    g_asks = 0u;
    g_room = 0u;
    for (unsigned i = 0u; i < 4u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(names[i])->status);
    }
    run_for(20u);
    TEST_ASSERT_EQUAL_UINT(0u, g_asks);
    g_room = 100000u;
    run_for(20u);
    TEST_ASSERT_EQUAL_UINT(4u, g_asks);
    for (unsigned i = 0u; i < 4u; i++)
    {
        has_answer(resolve(names[i]), ANSWER);
    }
}
