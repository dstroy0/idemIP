// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The stub resolver of one host, with its whole receive path, send path, DHCP client and tick. The suite plays the DHCP
// server and the name servers. The host gets its servers from the lease, and the case only calls resolve.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "test/support/ip4_host.h"
#include "test/support/wire_audit.h"

#define NAME "host.example"
#define ANSWER 0xC0000263u
#define BEHIND 0xCB007105u // an address behind the gateway
#define SECOND_DNS (NET + 3u)
#define ASKED 40u

// One question that a name server got.
typedef struct
{
    embed_u32 at;
    embed_u32 server;
    embed_u32 client;
    embed_u16 port;
    embed_u16 id;
    embed_u8 name[80]; // the QNAME as it was on the wire
    embed_word name_len;
} Question;

static Question g_asked[ASKED];
static unsigned g_asks;

// What the name servers do.
static embed_u32 g_silent; // the server that does not answer. BROADCAST is each one
static embed_u8 g_rcode;
static embed_bool g_empty;     // the reply has no record
static embed_bool g_truncated; // each reply over UDP has the TC bit
static unsigned g_records;     // the A records of a reply
static embed_bool g_behind;    // the first A record of a reply is BEHIND

typedef struct
{
    embed_u32 src;
    embed_u32 dst;
    embed_u16 src_port;
    embed_u16 dst_port;
    embed_u16 id;
    embed_u32 addr;
} Reply;

// The type of a question, which is behind its name.
static embed_u16 type_of(const Question *q)
{
    static const embed_u8 arpa[] = {4u, 'a', 'r', 'p', 'a', 0u};
    const embed_bool ends =
        (embed_bool)(q->name_len > EMBED_SIZEOF(arpa) &&
                     idemip_bytes_eq(q->name + q->name_len - EMBED_SIZEOF(arpa), arpa, EMBED_SIZEOF(arpa)));
    return ends ? (embed_u16)IDEMIP_DNS_TYPE_PTR : (embed_u16)IDEMIP_DNS_TYPE_A;
}

// The octets of a reply, with A records of a minute. The first one has the address of @p r. A PTR record has POINTED.
static embed_word write_reply(embed_u8 *msg, const Question *q, const Reply *r, embed_bool cut)
{
    static const embed_u8 pointed[] = {4u, 'h', 'o', 's', 't', 7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0u};
    const embed_u16 type = type_of(q);
    const unsigned records = (g_rcode == 0u && !g_empty && !cut) ? g_records : 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg, .val = r->id, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 2u,
               .val = (embed_u16)(0x8180u | g_rcode | (cut ? 0x0200u : 0u)), .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 4u, .val = 1u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 6u, .val = (embed_u16)records, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + 8u, .val = 0u, .width = MMGR_ENDIAN_32);
    embed_word len = IDEMIP_DNS_HDR_LEN;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len, .src = q->name, .bytes = q->name_len);
    len += q->name_len;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len, .val = type, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 2u, .val = 1u, .width = MMGR_ENDIAN_16);
    len += 4u;
    for (unsigned i = 0u; i < records; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len, .val = 0xC00Cu, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 2u, .val = type, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 4u, .val = 1u, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 6u, .val = 60u, .width = MMGR_ENDIAN_32);
        if (type == (embed_u16)IDEMIP_DNS_TYPE_PTR)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 10u, .val = EMBED_SIZEOF(pointed),
                       .width = MMGR_ENDIAN_16);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = msg + len + 12u, .src = pointed, .bytes = EMBED_SIZEOF(pointed));
            len += 12u + EMBED_SIZEOF(pointed);
            continue;
        }
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 10u, .val = 4u, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + len + 12u,
                   .val = (g_behind && i == 0u) ? BEHIND : r->addr + i, .width = MMGR_ENDIAN_32);
        len += 16u;
    }
    return len;
}

// One reply on the wire.
static void give(const Question *q, const Reply *r)
{
    static embed_u8 frame[FRAME];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame, .val = 0, .bytes = EMBED_SIZEOF(frame));
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const msg = ip + IDEMIP_IPV4_HDR_LEN + IDEMIP_UDP_HDR_LEN;
    const embed_word len = write_reply(msg, q, r, g_truncated);
    const embed_u16 udp_len = (embed_u16)(len + IDEMIP_UDP_HDR_LEN);
    idemip_eth_build(frame, (r->dst == BROADCAST) ? g_everyone : g_mac[HOST], g_mac[SERVER],
                     (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(udp_len + IDEMIP_IPV4_HDR_LEN),
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_UDP,
                                    .src = r->src,
                                    .dst = r->dst};
    idemip_ip4_build(ip, &fields);
    idemip_udp_build(ip + IDEMIP_IPV4_HDR_LEN, r->src_port, r->dst_port, udp_len);
    idemip_udp_cksum_write(ip + IDEMIP_IPV4_HDR_LEN, udp_len, r->src, r->dst);
    take_frame(frame, IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + (embed_word)udp_len);
}

// The reply that belongs to the question.
static Reply right(const Question *q)
{
    return (Reply){
        .src = q->server, .dst = q->client, .src_port = 53u, .dst_port = q->port, .id = q->id, .addr = ANSWER};
}

// The name and the ID of the question at @p msg.
static void read_question(Question *q, const embed_u8 *msg)
{
    // Explicit cast narrows the read to its width.
    q->id = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg, .width = MMGR_ENDIAN_16);
    q->name_len = 0u;
    while (msg[IDEMIP_DNS_HDR_LEN + q->name_len] != 0u)
    {
        q->name_len = (embed_word)(q->name_len + (1u + (embed_word)msg[IDEMIP_DNS_HDR_LEN + q->name_len]));
    }
    q->name_len++;
    TEST_ASSERT_LESS_OR_EQUAL_UINT(EMBED_SIZEOF(q->name), q->name_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = q->name, .src = msg + IDEMIP_DNS_HDR_LEN, .bytes = q->name_len);
}

#if IDEMIP_ENABLE_TCP
#define CALLS 12u
#define STREAM 1600u

// One connection of a name server.
typedef struct
{
    embed_u32 server;
    embed_u32 client;
    embed_u32 rcv_nxt;
    embed_u32 snd_nxt;
    embed_u32 end; // the end of what the host acknowledged
    embed_u16 port;
    embed_u8 in[STREAM];
    embed_word in_len;
    embed_word read; // the octets of the questions with an answer
    unsigned questions;
    unsigned resets;
    unsigned fins;
} Call;

static Call g_call[CALLS];
static unsigned g_calls;

// What the servers do over TCP.
static struct
{
    embed_u32 refuses; // the server that resets each SYN
    unsigned batch;    // the questions that it waits for before it answers. The last one is answered first
    embed_word piece;  // the octets of data in a segment
    unsigned hangs_up; // the connections that it closes with no answer
    embed_bool mute;   // it takes questions and says nothing
    embed_bool giant;  // the length of its message is 65535
    embed_bool swaps;  // the second segment comes before the first one too
    embed_bool stays;  // it does not close when the client does
    embed_bool stray;  // a message about no question is in front of the first reply
    embed_bool blames; // a router says that the host of the server is not there, and it is
} g_tcp;

static void speak(const Call *c, embed_u8 flags, embed_u32 seq, const embed_u8 *data, embed_word len)
{
    static embed_u8 frame[FRAME];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame, .val = 0, .bytes = EMBED_SIZEOF(frame));
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const seg = ip + IDEMIP_IPV4_HDR_LEN;
    const embed_u16 seg_len = (embed_u16)(IDEMIP_TCP_HDR_LEN + len);
    idemip_eth_build(frame, g_mac[HOST], g_mac[SERVER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(seg_len + IDEMIP_IPV4_HDR_LEN),
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_TCP,
                                    .src = c->server,
                                    .dst = c->client};
    idemip_ip4_build(ip, &fields);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg, .val = 53u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + 2u, .val = c->port, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + 4u, .val = seq, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + 8u, .val = c->rcv_nxt, .width = MMGR_ENDIAN_32);
    seg[12] = 0x50u;
    seg[13] = flags;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + 14u, .val = 4096u, .width = MMGR_ENDIAN_16);
    if (len != 0u)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = seg + IDEMIP_TCP_HDR_LEN, .src = data, .bytes = len);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + 16u,
               .val = idemip_tcp_cksum_compute(seg, seg_len, c->server, c->client), .width = MMGR_ENDIAN_16);
    take_frame(frame, IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + (embed_word)seg_len);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(u.dispatch);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_NONE, io->pcb_kind, "the application heard of the connection");
    TEST_ASSERT_EQUAL_HEX32(0u, io->act & IDEMIP_DISPATCH_ACT_DELIVER);
    // A segment to no connection has a reset, and that is no news of one.
    TEST_ASSERT_EQUAL_HEX32(0u, io->tcp_act & ~(embed_u32)IDEMIP_TCP_IN_ACT_RST);
}

static void send_stream(Call *c, const embed_u8 *data, embed_word len)
{
    for (embed_word at = 0u; at < len; at += g_tcp.piece)
    {
        const embed_word left = len - at;
        const embed_word now = (left < g_tcp.piece) ? left : g_tcp.piece;
        if (g_tcp.swaps && left > now)
        {
            const embed_word rest = left - now;
            const embed_word after = (rest < g_tcp.piece) ? rest : g_tcp.piece;
            speak(c, IDEMIP_TCP_ACK, c->snd_nxt + (embed_u32)now, data + at + now, after);
        }
        speak(c, IDEMIP_TCP_ACK, c->snd_nxt, data + at, now);
        c->snd_nxt += (embed_u32)now;
    }
}

// Each question of the batch has its reply, the last one first.
static void answer_call(Call *c)
{
    static embed_u8 reply[CALLS][STREAM];
    embed_word lens[CALLS] = {0u};
    unsigned found = 0u;
    for (embed_word at = c->read; at < c->in_len; found++)
    {
        Question q = {.server = c->server, .client = c->client, .port = c->port};
        read_question(&q, c->in + at + 2u);
        const Reply r = right(&q);
        const embed_word len = write_reply(reply[found] + 2u, &q, &r, EMBED_FALSE);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = reply[found], .val = g_tcp.giant ? 0xFFFFu : (embed_u16)len,
                   .width = MMGR_ENDIAN_16);
        lens[found] = len + 2u;
        // Explicit cast narrows the read to its width.
        at = (embed_word)(at + (2u + (embed_word)(embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                       .src = c->in + at, .width = MMGR_ENDIAN_16)));
    }
    c->read = c->in_len;
    if (g_tcp.stray)
    {
        static const embed_u8 message[] = {0u, 5u, 1u, 2u, 3u, 4u, 5u};
        send_stream(c, message, EMBED_SIZEOF(message));
    }
    while (found != 0u)
    {
        found--;
        send_stream(c, reply[found], lens[found]);
    }
}

static unsigned waiting(const Call *c)
{
    unsigned found = 0u;
    // Explicit cast narrows the read to its width.
    for (embed_word at = c->read;
         at + 2u <= c->in_len &&
         at + 2u + (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->in + at, .width = MMGR_ENDIAN_16) <=
             c->in_len;
         found++)
    {
        // Explicit cast narrows the read to its width.
        at = (embed_word)(at + (2u + (embed_word)(embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                       .src = c->in + at, .width = MMGR_ENDIAN_16)));
    }
    return found;
}

static void hang_up(Call *c)
{
    speak(c, IDEMIP_TCP_FIN | IDEMIP_TCP_ACK, c->snd_nxt, EMBED_NULL, 0u);
    c->snd_nxt++;
}

// RFC 1122 sec 4.2.3.9 has code 1 as a soft error, so the connection goes on. The application hears nothing of it.
static void blame(const embed_u8 *quoted)
{
    static embed_u8 frame[FRAME];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = frame, .val = 0, .bytes = EMBED_SIZEOF(frame));
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    embed_u8 *const icmp = ip + IDEMIP_IPV4_HDR_LEN;
    const embed_word quote = IDEMIP_IPV4_HDR_LEN + IDEMIP_TCP_HDR_LEN;
    idemip_eth_build(frame, g_mac[HOST], g_mac[SERVER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + 8u + quote),
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_ICMP,
                                    .src = SERVER_IP,
                                    .dst = idemip_ip4_src(quoted)};
    idemip_ip4_build(ip, &fields);
    icmp[0] = 3u;
    icmp[1] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = icmp + 8u, .src = quoted, .bytes = quote);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = icmp + 2u, .val = idemip_cksum(icmp, 8u + quote),
               .width = MMGR_ENDIAN_16);
    take_frame(frame, IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + 8u + quote);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(u.dispatch);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_NONE, io->pcb_kind, "the application heard of the connection");
#if IDEMIP_ENABLE_TCP_ICMP
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ICMP_NONE, io->tcp_icmp_verdict);
#endif
}

static void tcp_server(const embed_u8 *ip)
{
    const embed_u8 *const seg = ip + IDEMIP_IPV4_HDR_LEN;
    const embed_u16 seg_len = (embed_u16)(idemip_ip4_total_len(ip) - IDEMIP_IPV4_HDR_LEN);
    const embed_word len = seg_len - idemip_tcp_hdr_len(seg);
    const embed_u8 flags = idemip_tcp_flags(seg);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_tcp_cksum_compute(seg, seg_len, idemip_ip4_src(ip), idemip_ip4_dst(ip)));
    Call *c = EMBED_NULL;
    for (unsigned i = 0u; i < g_calls; i++)
    {
        c = (g_call[i].port == idemip_tcp_src_port(seg) && g_call[i].server == idemip_ip4_dst(ip)) ? &g_call[i] : c;
    }
    if ((flags & IDEMIP_TCP_SYN) != 0u && c == EMBED_NULL)
    {
        TEST_ASSERT_LESS_THAN_UINT(CALLS, g_calls);
        c = &g_call[g_calls];
        g_calls++;
        *c = (Call){.server = idemip_ip4_dst(ip),
                    .client = idemip_ip4_src(ip),
                    .port = idemip_tcp_src_port(seg),
                    .rcv_nxt = idemip_tcp_seq(seg) + 1u,
                    .snd_nxt = 0x1000u * g_calls};
        const embed_bool refused = (embed_bool)(g_tcp.refuses == c->server);
        if (g_tcp.blames)
        {
            blame(ip);
        }
        speak(c, (embed_u8)(refused ? IDEMIP_TCP_RST | IDEMIP_TCP_ACK : IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), c->snd_nxt,
              EMBED_NULL, 0u);
        c->snd_nxt++;
        return;
    }
    TEST_ASSERT_NOT_NULL(c);
    c->end = idemip_tcp_ack(seg);
    c->resets += ((flags & IDEMIP_TCP_RST) != 0u) ? 1u : 0u;
    if ((flags & IDEMIP_TCP_RST) != 0u || idemip_tcp_seq(seg) != c->rcv_nxt ||
        (len == 0u && (flags & IDEMIP_TCP_FIN) == 0u))
    {
        return;
    }
    TEST_ASSERT_LESS_OR_EQUAL_UINT(STREAM, c->in_len + len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = c->in + c->in_len, .src = seg + idemip_tcp_hdr_len(seg), .bytes = len);
    c->in_len += len;
    c->rcv_nxt += (embed_u32)len + (((flags & IDEMIP_TCP_FIN) != 0u) ? 1u : 0u);
    speak(c, IDEMIP_TCP_ACK, c->snd_nxt, EMBED_NULL, 0u);
    if ((flags & IDEMIP_TCP_FIN) != 0u)
    {
        c->fins++;
        if (!g_tcp.stays)
        {
            hang_up(c);
        }
        return;
    }
    if (g_tcp.hangs_up != 0u)
    {
        g_tcp.hangs_up--;
        hang_up(c);
        return;
    }
    if (!g_tcp.mute && waiting(c) >= g_tcp.batch)
    {
        c->questions += waiting(c);
        answer_call(c);
    }
}
#endif

// The name servers hear each datagram to port 53, and each segment.
static void name_server(const Packet *p)
{
    const embed_u8 *const ip = p->bytes + IDEMIP_ETH_HDR_LEN;
#if IDEMIP_ENABLE_TCP
    if (idemip_eth_type(p->bytes) == IDEMIP_ETHERTYPE_IPV4 && idemip_ip4_proto(ip) == IDEMIP_IP4_PROTO_TCP)
    {
        if (idemip_tcp_dst_port(ip + IDEMIP_IPV4_HDR_LEN) == 53u)
        {
            tcp_server(ip);
        }
        return;
    }
#endif
    const embed_u8 *const udp = ip + IDEMIP_IPV4_HDR_LEN;
    const embed_u8 *const msg = udp + IDEMIP_UDP_HDR_LEN;
    if (idemip_eth_type(p->bytes) != IDEMIP_ETHERTYPE_IPV4 || idemip_ip4_proto(ip) != IDEMIP_IP4_PROTO_UDP ||
        idemip_udp_dst_port(udp) != 53u)
    {
        return;
    }
    TEST_ASSERT_LESS_THAN_UINT(ASKED, g_asks);
    Question *const q = &g_asked[g_asks];
    g_asks++;
    *q = (Question){
        .at = p->at, .server = idemip_ip4_dst(ip), .client = idemip_ip4_src(ip), .port = idemip_udp_src_port(udp)};
    read_question(q, msg);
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
    g_truncated = EMBED_FALSE;
    g_records = 1u;
    g_behind = EMBED_FALSE;
#if IDEMIP_ENABLE_TCP
    g_calls = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &g_tcp, .val = 0, .bytes = EMBED_SIZEOF(g_tcp));
    g_tcp.batch = 1u;
    g_tcp.piece = 100u;
#endif
    g_dns[0] = SERVER_IP;
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

static const ResolverIo *resolve(const char *name)
{
    ResolverIo *const io = IDEMIP_RESOLVER_IO(u.names.resolver);
    io->name_args = (ResolverNameArgs){.name = name, .type = IDEMIP_DNS_TYPE_A, .now_ms = g_now, .rand = draw()};
    Resolver.resolve(u.names.resolver);
    return io;
}

static void has_answer(const ResolverIo *io, embed_u32 addr)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_FALSE(io->ipv6);
    TEST_ASSERT_EQUAL_HEX32(
        addr, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = io->addr, .width = MMGR_ENDIAN_32));
}

// From here on the host has the hardware address of the server. A table that waits for one keeps the latest packet of a
// destination alone (RFC 1122 sec 2.3.2.2), and a case with several questions at once would lose the others.
static void know_the_server(void)
{
    if (g_alone)
    {
        static const embed_u8 server[4] = {192u, 0u, 2u, 2u};
        IDEMIP_RESOLVER_IO(u.names.resolver)->learn_args =
            (ResolverLearnArgs){.addrs = server, .count = 1u, .source = IDEMIP_RESOLVER_FIXED};
        Resolver.learn(u.names.resolver);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RESOLVER_IO(u.names.resolver)->status);
    }
    (void)resolve("first.example");
    run_for(5u);
    has_answer(resolve("first.example"), ANSWER);
    g_asks = 0u;
}

// --- a question and its answer -------------------------------------------------

// The lease brings the server, and the case calls resolve alone.
//
// RFC 8504 sec 7: "All nodes SHOULD implement stub-resolver [RFC1034] functionality, as in Section 5.3.1 of [RFC1034],
// with support for:"
// RFC 1123 sec 6.1.1: "Every host MUST implement a resolver for the Domain Name System (DNS)"
// RFC 1123 sec 6.1.1: "it MUST implement a mechanism using this DNS resolver to convert host names to IP addresses and
// vice-versa"
// RFC 1123 sec 6.1.3.2: "DNS resolvers and recursive servers MUST support UDP, and SHOULD support TCP, for sending
// (non-zone-transfer) queries."
// RFC 1123 sec 6.1.4.2: "Hosts MUST provide an interface to the DNS for all application programs running on the host."
// RFC 7766 sec 5: "All general-purpose DNS implementations MUST support both UDP and TCP transport."
void test_a_name_has_the_answer_of_the_server_of_the_lease(void)
{
    static const embed_u8 wire[] = {4u, 'h', 'o', 's', 't', 7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0u};
    lease_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, g_asked[0].server);
    TEST_ASSERT_EQUAL_HEX32(LEASE, g_asked[0].client);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_RESOLVER_IO(u.names.resolver)->learn_args.netif);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT16(1024u, g_asked[0].port);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(wire), g_asked[0].name_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(wire, g_asked[0].name, EMBED_SIZEOF(wire));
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
    wire_audit_looked(WIRE_DNS_EDNS_OPTION);
    wire_audit_looked(WIRE_DNS_QUESTION);
    wire_audit_looked(WIRE_DNS_GROUP);
}

// RFC 1123 sec 6.1.4.2: the application gets each address of a name.
//
// RFC 1123 sec 6.1.4.2: "and it MUST return either all of the requested information, a hard error code, or a soft error
// indication."
void test_a_name_has_each_of_its_addresses(void)
{
    lease_up();
    g_records = 3u;
    (void)resolve(NAME);
    run_for(5u);
    const ResolverIo *const io = resolve(NAME);
    has_answer(io, ANSWER);
    TEST_ASSERT_EQUAL_UINT8(3u, io->count);
    TEST_ASSERT_FALSE(io->more);
    for (embed_u32 i = 0u; i < 3u; i++)
    {
        // Explicit cast narrows the read to its width.
        TEST_ASSERT_EQUAL_HEX32(ANSWER + i,
                                (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = io->addrs + ((embed_word)i * IDEMIP_DNS_ADDR_LEN),
                                                      .width = MMGR_ENDIAN_32));
    }
}

// RFC 1123 sec 6.1.3.4: "When the host name-to-address function encounters a host with multiple addresses, it SHOULD
// rank or sort the addresses using knowledge of the immediately connected network number(s) and any other applicable
// performance or history information."
void test_the_address_on_the_link_of_the_host_goes_first(void)
{
    // Explicit cast narrows the read to its width.
    lease_up();
    g_records = 2u;
    g_behind = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(5u);
    const ResolverIo *const io = resolve(NAME);
    has_answer(io, ANSWER + 1u);
    TEST_ASSERT_EQUAL_UINT8(2u, io->count);
    TEST_ASSERT_EQUAL_HEX32(BEHIND,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = io->addrs + IDEMIP_DNS_ADDR_LEN, .width = MMGR_ENDIAN_32));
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

#if IDEMIP_ENABLE_DNS_PTR
static const ResolverIo *reverse(const embed_u8 *addr, embed_bool ipv6)
{
    ResolverIo *const io = IDEMIP_RESOLVER_IO(u.names.resolver);
    io->reverse_args = (ResolverReverseArgs){.addr = addr, .now_ms = g_now, .rand = draw(), .ipv6 = ipv6};
    Resolver.reverse(u.names.resolver);
    return io;
}

// The name of the question as a dotted form, against @p want.
static void asked_for(const Question *q, const char *want)
{
    char text[IDEMIP_DNS_NAME_MAX] = {0};
    embed_word at = 0u;
    while (q->name[at] != 0u)
    {
        const embed_word count = q->name[at];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = text + at, .src = q->name + at + 1u, .bytes = count);
        text[at + count] = '.';
        at = (embed_word)(at + (count + 1u));
    }
    TEST_ASSERT_TRUE_MESSAGE(at != 0u, "the question has no name");
    text[at - 1u] = '\0';
    TEST_ASSERT_EQUAL_STRING(want, text);
}
#endif

// RFC 1035 sec 3.5: "data for Internet address 10.2.0.52 is located at domain name 52.0.2.10.IN-ADDR.ARPA." RFC 3596
// sec 2.5 has the name of 4321:0:1:2:3:4:567:89ab.
//
// RFC 8504 sec 7: "All nodes SHOULD implement stub-resolver [RFC1034] functionality, as in Section 5.3.1 of [RFC1034],
// with support for:"
// RFC 1123 sec 6.1.1: "it MUST implement a mechanism using this DNS resolver to convert host names to IP addresses and
// vice-versa"
// RFC 1123 sec 6.1.4.2: "a host MUST provide a DNS interface to facilitate translation between host addresses and host
// names."
void test_an_address_has_the_name_of_its_host(void)
{
#if IDEMIP_ENABLE_DNS_PTR
    static const embed_u8 four[] = {10u, 2u, 0u, 52u};
    static const embed_u8 wide[] = {255u, 100u, 99u, 1u};
    static const embed_u8 six[] = {0x43, 0x21, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0x05, 0x67, 0x89, 0xab};
    static const char *const names[] = {"52.0.2.10.in-addr.arpa", "1.99.100.255.in-addr.arpa",
                                        "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa"};
    lease_up();
    for (unsigned i = 0u; i < 3u; i++)
    {
        const embed_u8 *const addr = (i == 0u) ? four : ((i == 1u) ? wide : six);
        const embed_bool ipv6 = (embed_bool)(i == 2u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, reverse(addr, ipv6)->status);
        run_for(1000u);
        TEST_ASSERT_EQUAL_UINT(i + 1u, g_asks);
        asked_for(&g_asked[i], names[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, reverse(addr, ipv6)->status);
        TEST_ASSERT_EQUAL_STRING("host.example", IDEMIP_RESOLVER_IO(u.names.resolver)->text);
    }
    TEST_ASSERT_NULL(resolve(NAME)->text);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, reverse(EMBED_NULL, EMBED_FALSE)->status);
    Resolver.reverse(EMBED_NULL);
#endif
}

// RFC 3927 sec 1.4: "DNS clients MUST NOT send DNS queries for any name that falls within the "254.169.in-addr.arpa."
// domain."
void test_a_link_local_address_has_no_question(void)
{
#if IDEMIP_ENABLE_DNS_PTR
    static const embed_u8 link_local[] = {169u, 254u, 2u, 1u};
    lease_up();
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, reverse(link_local, EMBED_FALSE)->status);
    run_for(5000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_asks);
#endif
}

// The host has its address from its user, and the servers from the answer to a DHCPINFORM (RFC 2131 sec 3.4).
void test_a_static_address_gets_the_servers_of_its_network(void)
{
#if IDEMIP_ENABLE_DHCP4_INFORM
    host_up(EMBED_TRUE, EMBED_FALSE);
    g_serves = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_RESOLVER_IO(u.names.resolver)->servers);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, inform());
    run_for(1000u);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_RESOLVER_IO(u.names.resolver)->servers);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    run_for(1000u);
    has_answer(resolve(NAME), ANSWER);
#endif
}

// The servers of a lease leave with it. A question then has no server, and it waits.
void test_the_servers_go_with_the_lease(void)
{
    g_lease_s = 100u;
    lease_up();
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_RESOLVER_IO(u.names.resolver)->servers);
    g_serves = EMBED_FALSE;
    run_for(110000u);
    TEST_ASSERT_FALSE(has(LEASE));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_RESOLVER_IO(u.names.resolver)->servers);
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
        r.dst_port = (fault == WRONG_PORT) ? (embed_u16)(r.dst_port ^ 1u) : r.dst_port;
        r.id = (fault == WRONG_ID) ? (embed_u16)(r.id ^ 1u) : r.id;
        q.name[1] = (fault == WRONG_NAME) ? (embed_u8)'l' : q.name[1];
        give(&q, &r);
        run_for(5u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, resolve(NAME)->status, "a reply that does not match had an effect");
    }
    const Reply r = right(&g_asked[0]);
    give(&g_asked[0], &r);
    has_answer(resolve(NAME), ANSWER);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
}

#if IDEMIP_ENABLE_UDP
// The datagrams that came to a port of no binding.
static embed_u32 no_ports(void)
{
    StatsIo *const st = IDEMIP_STATS_IO(u.stats);
    st->ctr_args.id = IDEMIP_STAT_UDP_NO_PORTS;
    Stats.read(u.stats);
    return st->value;
}
#endif

// Two questions are out. The end of one of them leaves the port of the other one as it is. A reply that is about no
// question goes to nobody.
void test_the_end_of_a_question_leaves_the_other_one(void)
{
    lease_up();
    know_the_server();
    g_silent = BROADCAST;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve(NAME)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, resolve("other.example")->status);
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(2u, g_asks);
    const embed_u32 before = no_ports();
    Reply r = right(&g_asked[1]);
    r.id ^= 1u;
    give(&g_asked[1], &r);
    TEST_ASSERT_EQUAL_UINT32(before + 1u, no_ports());
    r = right(&g_asked[1]);
    give(&g_asked[1], &r);
    IDEMIP_OUTPUT_IO(u.output)->now_ms = NOT_GIVEN;
    has_answer(resolve("other.example"), ANSWER);
    TEST_ASSERT_EQUAL_UINT32(g_now, IDEMIP_OUTPUT_IO(u.output)->now_ms);
    r = right(&g_asked[0]);
    give(&g_asked[0], &r);
    has_answer(resolve(NAME), ANSWER);
    TEST_ASSERT_EQUAL_UINT(2u, g_asks);
    TEST_ASSERT_EQUAL_UINT32(before + 1u, no_ports());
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
    const embed_u32 before = st->value;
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
//
// RFC 1123 sec 6.1.3.1: "the stub resolver MUST be capable of directing its requests to redundant recursive name
// servers."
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
//
// RFC 9520 sec 3.2: "the resolver MUST NOT send any corresponding outgoing queries until after the cache entries
// expire."
// RFC 1123 sec 6.1.3.7: "DNS name servers and resolvers MUST continue to provide service for the reachable part of the
// name space, while giving temporary failures for the rest."
void test_a_question_with_no_answer_ends(void)
{
    lease_up();
    g_silent = BROADCAST;
    for (unsigned i = 0u; i < 2000u && resolve(NAME)->status == IDEMIP_BUSY; i++)
    {
        run_for(100u);
    }
    TEST_ASSERT_GREATER_THAN_UINT(1u, g_asks);
    const unsigned tries = g_asks;
    const ResolverIo *const io = resolve(NAME);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_TRUE(io->failed);
    // RFC 9520 sec 3.2 has no question for the name until the failure is out of the cache.
    g_silent = 0u;
    run_for(1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, resolve(NAME)->status);
    TEST_ASSERT_TRUE(io->failed);
    TEST_ASSERT_EQUAL_UINT(tries, g_asks);
    run_for(5000u);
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
    know_the_server();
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

// --- an answer that does not fit in a datagram ----------------------------------------

#if IDEMIP_ENABLE_TCP
// The TCBs that are in use.
static unsigned tcbs(void)
{
    unsigned found = 0u;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        tp->pcb_args.index = i;
        TcpPcb.load(u.tcp.pcb);
        found += (tp->status == IDEMIP_OK) ? 1u : 0u;
    }
    return found;
}

// The connections of the resolver end, and each TCB goes back. No step of them is news for the application.
static void all_end(void)
{
    run_for(400000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, tcbs(), "a TCB did not go back");
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, g_tcp_news, "the application heard of a connection of the resolver");
}
#endif

// RFC 7766 sec 5: "Stub resolver implementations (e.g., an operating system's DNS resolution library) MUST support TCP
// since to do otherwise would limit the interoperability between their own clients and upstream servers."
//
// RFC 1123 sec 6.1.3.2: "DNS resolvers and recursive servers MUST support UDP, and SHOULD support TCP, for sending
// (non-zone-transfer) queries."
// RFC 1123 sec 6.1.3.2: "a DNS resolver or server that is sending a non-zone-transfer query MUST send a UDP query
// first."
// RFC 7766 sec 1: "support for TCP is henceforth a REQUIRED part of a full DNS protocol implementation."
// RFC 7766 sec 5: "All general-purpose DNS implementations MUST support both UDP and TCP transport."
// RFC 7766 sec 8: "DNS clients and servers SHOULD pass the two-octet length field, and the message described by that
// length field, to the TCP layer at the same time"
void test_a_truncated_answer_comes_over_tcp(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_records = 40u;
    (void)resolve(NAME);
    run_for(200u);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, g_call[0].server);
    TEST_ASSERT_EQUAL_HEX32(LEASE, g_call[0].client);
    // The TCB has the address of the path from the start, and no interface.
    const TcpPcbAddrArgs *const bound = &IDEMIP_TCP_PCB_IO(u.tcp.pcb)->addr.bind;
    TEST_ASSERT_NOT_NULL(bound->ip);
    TEST_ASSERT_EQUAL_UINT16(0u, bound->index);
    TEST_ASSERT_EQUAL_UINT8(idemip_pin(IDEMIP_OUTPUT_NETIF_ANY), bound->pin);
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].questions);
    has_answer(resolve(NAME), ANSWER);
    // RFC 7766 sec 6.2.3 has the client close a session that it has no use for.
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].fins);
    TEST_ASSERT_EQUAL_UINT(0u, g_call[0].resets);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// RFC 7766 sec 6.2.1.1 has the client send each question with no wait for the reply of the one before, and sec 7 has
// the replies in each order.
//
// RFC 1123 sec 6.1.3.1: "A name resolver SHOULD be able to multiplex concurrent requests if the host supports
// concurrent processes."
// RFC 7766 sec 5: "If the resolver already has an open TCP connection to the server, it SHOULD reuse this connection."
// RFC 7766 sec 6.2.1: "both clients and servers SHOULD support connection reuse by sending multiple queries and
// responses over a single persistent TCP connection."
// RFC 7766 sec 6.2.1.1: "DNS clients SHOULD pipeline their queries."
// RFC 7766 sec 6.2.1.1: "it SHOULD NOT wait for an outstanding reply before sending the next query."
// RFC 7766 sec 6.2.1.1: "Clients SHOULD treat TCP and UDP equivalently when considering the time at which to send a
// particular query."
// RFC 7766 sec 6.2.2: "DNS clients MUST take care to minimize the number of concurrent TCP connections made to any
// individual server."
// RFC 7766 sec 6.2.2: "there SHOULD be no more than one connection for regular queries,"
// RFC 7766 sec 6.2.3: "DNS clients MUST take care to minimise the idle time of established DNS-over-TCP sessions made
// to any individual server."
// RFC 7766 sec 6.2.3: "DNS clients SHOULD close the TCP connection of an idle session,"
// RFC 7766 sec 7: "Stub and recursive resolvers MUST be able to process responses that arrive in a different order than
// that in which the requests were sent, regardless of the transport protocol in use."
// RFC 7766 sec 6.2.2: "It is RECOMMENDED that for any given client/server interaction there SHOULD be no more than one
// connection for regular queries,"
void test_two_questions_go_over_one_connection(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    know_the_server();
    g_truncated = EMBED_TRUE;
    g_tcp.batch = 2u;
    (void)resolve(NAME);
    (void)resolve("other.example");
    run_for(500u);
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_EQUAL_UINT(2u, g_call[0].questions);
    has_answer(resolve(NAME), ANSWER);
    has_answer(resolve("other.example"), ANSWER);
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].fins);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// A segment that comes before its turn has no place in the stream yet, and the server sends it again.
void test_a_stream_with_segments_in_another_order(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_records = 40u;
    g_tcp.swaps = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(500u);
    has_answer(resolve(NAME), ANSWER);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// A server with no TCP is one that does not answer, and the next one has the question.
void test_a_server_that_refuses_a_connection(void)
{
#if IDEMIP_ENABLE_TCP
    g_dns[1] = SECOND_DNS;
    g_taken[0] = SECOND_DNS;
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.refuses = SERVER_IP;
    (void)resolve(NAME);
    run_for(500u);
    TEST_ASSERT_EQUAL_UINT(2u, g_calls);
    TEST_ASSERT_EQUAL_HEX32(SECOND_DNS, g_call[1].server);
    has_answer(resolve(NAME), ANSWER);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

void test_an_error_about_a_connection_is_for_the_resolver(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.blames = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(500u);
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    has_answer(resolve(NAME), ANSWER);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// RFC 7766 sec 6.2.4: "DNS clients SHOULD retry unanswered queries if the connection closes before receiving all
// outstanding responses."
void test_a_connection_that_closes_early_has_a_successor(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.hangs_up = 1u;
    (void)resolve(NAME);
    run_for(500u);
    TEST_ASSERT_EQUAL_UINT(2u, g_calls);
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].fins);
    has_answer(resolve(NAME), ANSWER);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// RFC 1123 sec 6.1.3.3 has the soft error for a question over TCP too.
//
// RFC 7766 sec 6.2.3: "DNS clients MUST take care to minimise the idle time of established DNS-over-TCP sessions made
// to any individual server."
// RFC 7766 sec 6.2.3: "DNS clients SHOULD close the TCP connection of an idle session,"
void test_a_server_that_says_nothing_over_tcp(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.mute = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(2u, g_calls, "each try has a connection");
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].resets);
    const ResolverIo *const io = resolve(NAME);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_TRUE(io->failed);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// A message that the buffer has no room for cannot be read, and the length in front of it tells that.
void test_a_message_that_is_too_long_ends_the_connection(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.giant = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(500u);
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].resets);
    const ResolverIo *const io = resolve(NAME);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_TRUE(io->failed);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// RFC 9293 sec 3.6.1: "If such a host issues a CLOSE call while received data is still pending in the TCP connection,
// or if new data is received after CLOSE is called, its TCP implementation SHOULD send a RST to show that data was lost
// (SHLD-3)."
void test_data_after_the_close_has_a_reset(void)
{
#if IDEMIP_ENABLE_TCP
    static const embed_u8 more[] = {0u, 1u, 2u};
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.stays = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(200u);
    has_answer(resolve(NAME), ANSWER);
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].fins);
    TEST_ASSERT_EQUAL_UINT(0u, g_call[0].resets);
    send_stream(&g_call[0], more, EMBED_SIZEOF(more));
    run_for(10u);
    TEST_ASSERT_EQUAL_UINT(0u, tcbs());
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// A server that never closes its side would hold a TCB without an end.
void test_a_server_that_does_not_close_loses_the_connection(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.stays = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(200u);
    has_answer(resolve(NAME), ANSWER);
    TEST_ASSERT_EQUAL_UINT(1u, tcbs());
    run_for(IDEMIP_RESOLVER_TCP_MS);
    TEST_ASSERT_EQUAL_UINT(0u, tcbs());
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// A node with each TCB in use has none for a question. The application then has the soft error.
void test_a_question_with_no_tcb_fails(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    for (unsigned i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        tp->open_args.ip_version = 4u;
        TcpPcb.open(u.tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    }
    (void)resolve(NAME);
    run_for(500u);
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    const ResolverIo *const io = resolve(NAME);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_TRUE(io->failed);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_PCBS, tcbs());
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

#if IDEMIP_ENABLE_TCP
// A question whose reply over UDP is truncated, up to the point where the connection is due.
static void truncated(const char *name)
{
    lease_up();
    know_the_server();
    g_truncated = EMBED_TRUE;
    g_silent = BROADCAST;
    (void)resolve(name);
    run_for(5u);
    TEST_ASSERT_EQUAL_UINT(1u, g_asks);
    const Reply r = right(&g_asked[0]);
    give(&g_asked[0], &r);
}

static void ends_in_an_error(const char *name)
{
    const ResolverIo *const io = resolve(name);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_TRUE(io->failed);
}
#endif

// The path to the server can go between the datagram and the connection. A server that a person gave stays then.
void test_a_connection_with_no_path_is_a_failed_try(void)
{
#if IDEMIP_ENABLE_TCP
    g_alone = EMBED_TRUE;
    truncated(NAME);
    link_goes(EMBED_FALSE);
    run_for(60000u);
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    TEST_ASSERT_EQUAL_UINT(0u, tcbs());
    ends_in_an_error(NAME);
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// RFC 9293 sec 3.4.1 MUST-8 has a clock-driven choice of the first number. A generator with no seed has none, so the
// open is refused, and the TCB goes back.
void test_an_open_that_is_refused_gives_the_tcb_back(void)
{
#if IDEMIP_ENABLE_TCP
    truncated(NAME);
    TcpIsn.reset(u.tcp.isn);
    run_for(100u);
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
    TEST_ASSERT_EQUAL_UINT(0u, tcbs());
    ends_in_an_error(NAME);
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// The queue of the connections has a bound. A question that finds no place there goes to its next try.
void test_a_question_with_no_place_in_the_queue(void)
{
#if IDEMIP_ENABLE_TCP
    static const embed_u8 octet[1] = {0u};
    truncated(NAME);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    tp->open_args.ip_version = 4u;
    TcpPcb.open(u.tcp.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const embed_u16 own = tp->index;
    do
    {
        tp->segment.args = (TcpPcbSegArgs){.data = octet, .pcb = own, .len = 1u};
        TcpSeg.alloc(u.tcp.pcb);
    } while (tp->status == IDEMIP_OK);
    run_for(100u);
    ends_in_an_error(NAME);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, tcbs(), "the TCB of the application alone");
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// A resolver with no TCP has the next server alone.
void test_a_resolver_with_no_connections_fails_the_try(void)
{
#if IDEMIP_ENABLE_TCP
    truncated(NAME);
    IDEMIP_RESOLVER_IO(u.names.resolver)->bind_args.tcp_out = EMBED_NULL;
    IDEMIP_RESOLVER_IO(u.names.resolver)->bind_args.tcp_pcb = EMBED_NULL;
    Resolver.bind(u.names.resolver);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_RESOLVER_IO(u.names.resolver)->status);
    run_for(100u);
    TEST_ASSERT_EQUAL_UINT(0u, g_calls);
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// RFC 7766 sec 7: "Since pipelined responses can arrive out of order, clients MUST match responses to outstanding
// queries". A message that is about none has no effect, and the reply behind it counts.
void test_a_message_about_no_question_is_passed_over(void)
{
#if IDEMIP_ENABLE_TCP
    lease_up();
    g_truncated = EMBED_TRUE;
    g_tcp.stray = EMBED_TRUE;
    (void)resolve(NAME);
    run_for(200u);
    has_answer(resolve(NAME), ANSWER);
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// Each question has its server. One for the second server takes the place of the connection to the first one.
void test_a_question_for_another_server_has_another_connection(void)
{
#if IDEMIP_ENABLE_TCP
    g_dns[1] = SECOND_DNS;
    g_taken[0] = SECOND_DNS;
    lease_up();
    know_the_server();
    g_truncated = EMBED_TRUE;
    g_silent = SERVER_IP;
    (void)resolve("other.example"); // the first server says nothing, and the second one has it after two seconds
    run_for(1000u);
    g_silent = 0u;
    g_tcp.mute = EMBED_TRUE;
    (void)resolve(NAME); // the first server has this one on a connection
    run_for(900u);
    TEST_ASSERT_EQUAL_UINT(1u, g_calls);
    TEST_ASSERT_EQUAL_HEX32(SERVER_IP, g_call[0].server);
    g_tcp.mute = EMBED_FALSE;
    run_for(1000u);
    TEST_ASSERT_EQUAL_UINT(1u, g_call[0].resets);
    TEST_ASSERT_EQUAL_HEX32(SECOND_DNS, g_call[1].server);
    has_answer(resolve("other.example"), ANSWER);
    run_for(5000u);
    has_answer(resolve(NAME), ANSWER);
    all_end();
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// Octets that the window has no room for, and a call with none, are faults of the caller. The connection ends.
void test_octets_past_the_window_end_the_connection(void)
{
#if IDEMIP_ENABLE_TCP
    static embed_u8 octets[IDEMIP_RESOLVER_STREAM_BYTES + 1u];
    for (unsigned i = 0u; i < 2u; i++)
    {
        setUp();
        lease_up();
        g_truncated = EMBED_TRUE;
        g_tcp.mute = EMBED_TRUE;
        (void)resolve(NAME);
        run_for(100u);
        TEST_ASSERT_EQUAL_UINT(1u, tcbs());
        ResolverIo *const io = IDEMIP_RESOLVER_IO(u.names.resolver);
        io->tcp_args = (ResolverTcpArgs){.data = (i == 0u) ? octets : EMBED_NULL,
                                         .now_ms = g_now,
                                         .pcb = 0u,
                                         .len = (i == 0u) ? (embed_u16)EMBED_SIZEOF(octets) : 1u};
        Resolver.tcp_in(u.names.resolver);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        io->tick_args = (ResolverTickArgs){.now_ms = g_now, .rand = draw()};
        Resolver.tick(u.names.resolver);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "the reset is a step of the tick");
        TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, tcbs(), "the next connection is a step of its own");
        run_for(5u);
        TEST_ASSERT_EQUAL_UINT(1u, g_call[0].resets);
    }
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// The connections of the application are its own, and it hears of them as before.
void test_a_connection_of_the_application_is_news(void)
{
#if IDEMIP_ENABLE_TCP
    static const embed_u8 remote[4] = {192u, 0u, 2u, 2u};
    embed_u8 local[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LEASE, .width = MMGR_ENDIAN_32);
    lease_up();
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    tp->open_args.ip_version = 4u;
    TcpPcb.open(u.tcp.pcb);
    const embed_u16 own = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.ip = local, .port = 5000u, .index = own};
    TcpPcb.bind(u.tcp.pcb);
    tp->addr.connect = (TcpPcbAddrArgs){.ip = remote, .port = 80u, .index = own};
    TcpPcb.connect(u.tcp.pcb);
    TcpOutIo *const out = IDEMIP_TCP_OUT_IO(u.tcp.out);
    out->run_args = (TcpOutRunArgs){.pcb = own, .rcv_wnd = 1000u, .now_ms = g_now};
    TcpOut.connect(u.tcp.out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    run_for(5000u);
    TEST_ASSERT_NOT_EQUAL_UINT(0u, g_tcp_news);
#else
    TEST_IGNORE_MESSAGE("the build has no TCP");
#endif
}

// A caller that gives the servers itself binds the configuration with no resolver.
void test_a_configuration_with_no_resolver_tells_nobody(void)
{
    g_alone = EMBED_TRUE;
    lease_up();
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_RESOLVER_IO(u.names.resolver)->servers);
    know_the_server();
}
