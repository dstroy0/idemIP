// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file resolver.c
 * @brief The stub resolver of a node, run from the receive path and from the tick.
 *
 * The questions, their tries and the cache are in dns.c. This file has the servers of each source, the port of each
 * question, the datagram that waits for room in the send path, and the connection to a name server.
 */

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/dns/resolver.h"

#if IDEMIP_RUNS_RESOLVER

#include "src/checksum.h"
#include "src/common.h"
#include "src/core/output.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"
#include "src/ms.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_out.h"
#include "src/tcp/tcp_pcb.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_pcb.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define RSLV_READY 0x52534C56u
#define RSLV_ROWS ((embed_u8)IDEMIP_RESOLVER_SERVERS)
#define RSLV_SOURCES 3u

// One server, and where it comes from.
typedef struct
{
    embed_u8 addr[IDEMIP_DNS_ADDR_LEN];
    embed_u8 netif;
    IdemIpResolverSource source;
    embed_bool ipv6;
    embed_bool used;
} ResolverServer;

// Where a question goes. Each member is of octets, so two peers compare as octets.
typedef struct
{
    embed_u8 addr[IDEMIP_DNS_ADDR_LEN]; // the server
    embed_u8 netif;                     // the interface to it, or IDEMIP_OUTPUT_NETIF_ANY
    embed_bool ipv6;
} ResolverPeer;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(ResolverPeer) == IDEMIP_DNS_ADDR_LEN + 2u,
                    "two peers compare as octets, so none is a pad");

// One question that is out. RFC 5452 sec 9.1 has an answer come to the address and the port that it left from.
typedef struct
{
    embed_u8 local[IDEMIP_DNS_ADDR_LEN];
    embed_u16 port;
    embed_bool out;
    embed_u8 pad;
} ResolverQuestion;

// What a TCB is to this unit.
EMBED_ENUM_BYTE(ResolverHold,
                RSLV_NOT = 0, // no TCB of this unit
                RSLV_OPEN,    // the connection that has the questions
                RSLV_LEAVES,  // the FIN went, and the TCB goes back in CLOSED
                RSLV_BREAKS,  // a reset is due
);

typedef struct
{
    ResolverBindArgs cfg;
    IdemIpDnsCfg dns;
    embed_u32 ready;
    embed_u32 now_ms;  // the clock of the call that runs
    embed_u32 pool[2]; // the state of the random words
    ResolverServer servers[IDEMIP_RESOLVER_SERVERS];
    ResolverQuestion questions[IDEMIP_DNS_QUERIES];
    ResolverPeer to;    // the server of the question in hand
    embed_u16 msg_len;  // the octets of it, or 0
    embed_u8 msg_query; // its question
#if IDEMIP_ENABLE_TCP
    embed_u16 conn;                    // the TCB of the connection, or IDEMIP_TCP_PCB_NONE
    embed_u16 have;                    // the octets of the stream
    embed_u16 ask_pcb;                 // the TCB that the question over TCP is with
    embed_u32 ask_end;                 // the sequence number behind it
    embed_u32 asked;                   // the questions on the connection, one bit each
    ResolverPeer far;                  // its server
    embed_u32 end_ms[IDEMIP_TCP_PCBS]; // the time at which a connection with no news ends
    ResolverHold hold[IDEMIP_TCP_PCBS];
#endif
} ResolverCtx;

IDEMIP_ASSERT_REGION(IDEMIP_RESOLVER_OFF_CTX, EMBED_SIZEOF(ResolverCtx), IDEMIP_RESOLVER_OFF_MSG, "resolver's context");
EMBED_STATIC_ASSERT(IDEMIP_RESOLVER_OFF_END <= IDEMIP_RESOLVER_BORROW,
                    "IDEMIP_RESOLVER_BORROW is short of the map - raise IDEMIP_RESOLVER_CTX_BYTES");
EMBED_STATIC_ASSERT(IDEMIP_RESOLVER_MSG_BYTES >= IDEMIP_UDP_HDR_LEN + IDEMIP_DNS_HDR_LEN + IDEMIP_DNS_NAME_WIRE_MAX +
                                                     IDEMIP_DNS_QFIXED_LEN + IDEMIP_DNS_OPT_LEN,
                    "IDEMIP_RESOLVER_MSG_BYTES must hold the longest question and its UDP header");

#define RSLV_IO(w) IDEMIP_RESOLVER_IO(w)
#define RSLV_CTX(w) ((ResolverCtx *)(void *)((w) + IDEMIP_RESOLVER_OFF_CTX))
#define RSLV_DNS(w) IDEMIP_DNS_IO(RSLV_CTX(w)->cfg.dns)

// --- the call ------------------------------------------------------------------

// The next random word. Each call gives one word, and a call can need more than one, so the pool makes them from it.
static embed_u32 rslv_random(embed_u8 *work)
{
    embed_u32 *const pool = RSLV_CTX(work)->pool;
    pool[0] += 0x9E3779B9u;
    embed_u32 word = pool[0] ^ pool[1];
    word = (word ^ (word >> 16)) * 0x85EBCA6Bu;
    word = (word ^ (word >> 13)) * 0xC2B2AE35u;
    word ^= word >> 16;
    pool[1] = ((pool[1] << 7) | (pool[1] >> 25)) ^ word;
    return word;
}

static embed_bool rslv_begin(embed_u8 *work, embed_u32 now_ms, embed_u32 rand)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    RSLV_IO(work)->status = IDEMIP_ERR;
    if (ctx->ready != RSLV_READY || ctx->cfg.dns == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    ctx->now_ms = now_ms;
    ctx->pool[1] ^= rand;
    RSLV_DNS(work)->now_ms = now_ms;
    return EMBED_TRUE;
}

// --- the servers ---------------------------------------------------------------

static embed_word rslv_width(embed_bool ipv6)
{
    return ipv6 ? (embed_word)IDEMIP_DNS_ADDR_LEN : (embed_word)IDEMIP_DNS_A_RDLEN;
}

static embed_bool rslv_same_set(const ResolverServer *row, const ResolverLearnArgs *args)
{
    return (embed_bool)(row->used && row->source == args->source && row->netif == args->netif &&
                        row->ipv6 == args->ipv6);
}

// Whether the rows of a set are the servers of @p args already, in that order.
static embed_bool rslv_unchanged(embed_u8 *work, const ResolverLearnArgs *args, embed_u8 count)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    const embed_word width = rslv_width(args->ipv6);
    embed_u8 seen = 0u;
    for (embed_u8 i = 0u; i < RSLV_ROWS; i++)
    {
        const ResolverServer *const row = &ctx->servers[i];
        if (!rslv_same_set(row, args))
        {
            continue;
        }
        if (seen == count || !idemip_bytes_eq(row->addr, args->addrs + (seen * width), width))
        {
            return EMBED_FALSE;
        }
        seen++;
    }
    return (embed_bool)(seen == count);
}

// Two sources can name one server, and it has one place in the table of the questions.
static embed_bool rslv_is_repeated(const ResolverCtx *ctx, const embed_u8 *order, embed_u8 count, embed_u8 row)
{
    const ResolverServer *const one = &ctx->servers[row];
    for (embed_u8 i = 0u; i < count; i++)
    {
        const ResolverServer *const other = &ctx->servers[order[i]];
        if (other->ipv6 == one->ipv6 && idemip_bytes_eq(other->addr, one->addr, EMBED_SIZEOF(one->addr)))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static embed_bool rslv_is_link_local(const ResolverServer *row)
{
    return (embed_bool)(row->ipv6 && row->addr[0] == 0xFEu && (row->addr[1] & 0xC0u) == 0x80u);
}

// RFC 8106 sec 5.3.1: "The DNS options from RAs and DHCP SHOULD be stored in the DNS Repository and Resolver Repository
// so that information from DHCP appears there first and therefore takes precedence." The zone of a link-local server is
// its interface, and 0 is no zone.
//
// RFC 8106 sec 1.2: "the host MUST maintain an ordered list of this information as specified in Section 5.3.1."
// RFC 8106 sec 5.1: "When a resolver sends a DNS query message to an RDNSS identified by a link-local address, it MUST
// use the corresponding link."
static void rslv_arrange(embed_u8 *work)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    DnsIo *const dns = RSLV_DNS(work);
    embed_u8 order[IDEMIP_DNS_SERVERS];
    embed_u8 count = 0u;
    Dns.forget_servers(ctx->cfg.dns);
    for (embed_u8 place = 0u; place < RSLV_SOURCES * RSLV_ROWS; place++)
    {
        const embed_u8 source = (embed_u8)(place / RSLV_ROWS);
        const embed_u8 i = (embed_u8)(place - (source * RSLV_ROWS));
        const ResolverServer *const row = &ctx->servers[i];
        if (count == IDEMIP_DNS_SERVERS || !row->used || (embed_u8)row->source != source ||
            rslv_is_repeated(ctx, order, count, i))
        {
            continue;
        }
        dns->server_args = (DnsServerArgs){.index = count,
                                           .addr = row->addr,
                                           .zone = rslv_is_link_local(row) ? (embed_u32)row->netif + 1u : 0u,
                                           .port = IDEMIP_DNS_PORT,
                                           .ipv6 = row->ipv6};
        Dns.set_server(ctx->cfg.dns);
        order[count] = i;
        count++;
    }
}

static embed_u8 rslv_count(const ResolverCtx *ctx)
{
    embed_u8 count = 0u;
    for (embed_u8 i = 0u; i < RSLV_ROWS; i++)
    {
        count = (embed_u8)(count + (ctx->servers[i].used ? 1u : 0u));
    }
    return count;
}

// --- the questions ---------------------------------------------------------------

// The datagram that waits. One that finds no room in the send path stays.
static embed_bool rslv_send(embed_u8 *work)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    const embed_u8 *const local = ctx->questions[ctx->msg_query].local;
    out->now_ms = ctx->now_ms;
#if IDEMIP_ENABLE_IPV6
    if (ctx->to.ipv6)
    {
        out->send6_args = (OutputSend6Args){.payload = work + IDEMIP_RESOLVER_OFF_MSG,
                                            .dst = ctx->to.addr,
                                            .src = local,
                                            .payload_len = ctx->msg_len,
                                            .proto = IDEMIP_UDP_PROTO,
                                            .netif = ctx->to.netif};
        Output.send6(ctx->cfg.output);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (!ctx->to.ipv6)
    {
        // Explicit cast narrows the read to its width.
        out->send4_args = (OutputSend4Args){
            .payload = work + IDEMIP_RESOLVER_OFF_MSG,
            .dst = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ctx->to.addr, .width = MMGR_ENDIAN_32),
            .src = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = local, .width = MMGR_ENDIAN_32),
            .payload_len = ctx->msg_len,
            .proto = IDEMIP_IP4_PROTO_UDP,
            .netif = ctx->to.netif};
        Output.send4(ctx->cfg.output);
    }
#endif
    if (out->status == IDEMIP_BUSY)
    {
        return EMBED_FALSE;
    }
    ctx->msg_len = 0u;
    return EMBED_TRUE;
}

// The source address of the path to the server, which the answer comes to. False where no path is there.
static embed_bool rslv_path(embed_u8 *work, embed_u8 *local)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    out->now_ms = ctx->now_ms;
    out->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IPV6
    if (ctx->to.ipv6)
    {
        out->path6_args = (OutputPath6Args){.dst = ctx->to.addr, .netif = ctx->to.netif};
        Output.path6(ctx->cfg.output);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = local, .src = out->path.src6, .bytes = IDEMIP_IP6_ADDR_LEN);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (!ctx->to.ipv6)
    {
        // Explicit cast narrows the read to its width.
        out->path4_args = (OutputPath4Args){
            .dst = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ctx->to.addr, .width = MMGR_ENDIAN_32),
            .netif = ctx->to.netif};
        Output.path4(ctx->cfg.output);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = out->path.src, .width = MMGR_ENDIAN_32);
    }
#endif
    return (embed_bool)(out->status == IDEMIP_OK);
}

// --- the connection to a name server ----------------------------------------------------

#if IDEMIP_ENABLE_TCP

#define RSLV_STREAM(w) ((w) + IDEMIP_RESOLVER_OFF_STREAM)

EMBED_STATIC_ASSERT(IDEMIP_DNS_QUERIES <= 32u, "a connection has one bit for each question");

// The TCB as it is now.
static const TcpPcbIo *rslv_tcb(embed_u8 *work, embed_u16 pcb)
{
    embed_u8 *const table = RSLV_CTX(work)->cfg.tcp_pcb;
    IDEMIP_TCP_PCB_IO(table)->pcb_args.index = pcb;
    TcpPcb.load(table);
    return IDEMIP_TCP_PCB_IO(table);
}

static TcpOutIo *rslv_run(embed_u8 *work, embed_u16 pcb)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    TcpOutIo *const out = IDEMIP_TCP_OUT_IO(ctx->cfg.tcp_out);
    out->run_args = (TcpOutRunArgs){.now_ms = ctx->now_ms, .pcb = pcb};
    return out;
}

// Whether the peer has not acknowledged each octet of the last question. The octets must stay until then.
static embed_bool rslv_ask_waits(embed_u8 *work)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    if (ctx->ask_pcb == IDEMIP_TCP_PCB_NONE || ctx->hold[ctx->ask_pcb] == RSLV_NOT)
    {
        return EMBED_FALSE;
    }
    const TcpPcbIo *const tp = rslv_tcb(work, ctx->ask_pcb);
    // Explicit cast reads a distance in the sequence space as signed.
    return (embed_bool)(tp->state != IDEMIP_TCP_STATE_CLOSED && (embed_i32)(ctx->ask_end - tp->vars.snd_una) > 0);
}

// The connection is no more the one of the questions. Each question that has no reply yet goes on to its next try, as
// RFC 7766 sec 6.2.4 has it.
//
// RFC 7766 sec 6.2.4: "DNS clients SHOULD retry unanswered queries if the connection closes before receiving all
// outstanding responses."
static void rslv_leave(embed_u8 *work, ResolverHold hold)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    const embed_u32 asked = ctx->asked;
    ctx->hold[ctx->conn] = hold;
    ctx->end_ms[ctx->conn] = ctx->now_ms + IDEMIP_RESOLVER_TCP_MS;
    ctx->conn = IDEMIP_TCP_PCB_NONE;
    ctx->have = 0u;
    ctx->asked = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        if ((asked & (1u << i)) != 0u)
        {
            RSLV_DNS(work)->cancel_args.query = i;
            Dns.fail(ctx->cfg.dns);
        }
    }
}

// RFC 7766 sec 6.2.3 has the client close a session when no question is on it.
static void rslv_close(embed_u8 *work)
{
    const embed_u16 pcb = RSLV_CTX(work)->conn;
    (void)rslv_run(work, pcb);
    TcpOut.close(RSLV_CTX(work)->cfg.tcp_out);
    rslv_leave(work, RSLV_LEAVES);
}

// One step of a TCB of this unit. False where nothing is due.
static embed_bool rslv_connection(embed_u8 *work, embed_u16 pcb)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    const IdemIpTcpState state = rslv_tcb(work, pcb)->state;
    if (state == IDEMIP_TCP_STATE_CLOSED)
    {
        if (pcb == ctx->conn)
        {
            rslv_leave(work, RSLV_LEAVES);
        }
        ctx->hold[pcb] = RSLV_NOT;
        TcpPcb.close(ctx->cfg.tcp_pcb);
        return EMBED_TRUE;
    }
    // Explicit cast reads a distance on the clock as signed. TIME-WAIT has its own end.
    const embed_bool over =
        (embed_bool)(state != IDEMIP_TCP_STATE_TIME_WAIT && (embed_i32)(ctx->now_ms - ctx->end_ms[pcb]) >= 0);
    if (pcb == ctx->conn && over)
    {
        rslv_leave(work, RSLV_BREAKS);
    }
    else if (pcb == ctx->conn && state > IDEMIP_TCP_STATE_ESTABLISHED)
    {
        rslv_close(work); // the server closed its side, and no reply comes any more
        return EMBED_TRUE;
    }
    else if (ctx->hold[pcb] == RSLV_BREAKS || over)
    {
        const TcpOutIo *const out = rslv_run(work, pcb);
        TcpOut.abort(ctx->cfg.tcp_out);
        return (embed_bool)(out->status == IDEMIP_OK);
    }
    else
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// RFC 7766 sec 6.2.3: "DNS clients MUST take care to minimise the idle time of established DNS-over-TCP sessions made
// to any individual server."
//
// RFC 7766 sec 6.2.3: "DNS clients SHOULD close the TCP connection of an idle session,"
static embed_bool rslv_connections(embed_u8 *work)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        if (ctx->hold[i] != RSLV_NOT && rslv_connection(work, i))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The time to the next step of a connection.
static embed_u32 rslv_until(embed_u8 *work, embed_u32 until)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        if (ctx->hold[i] == RSLV_NOT)
        {
            continue;
        }
        const IdemIpTcpState state = rslv_tcb(work, i)->state;
        const embed_bool due = (embed_bool)(state == IDEMIP_TCP_STATE_CLOSED || ctx->hold[i] == RSLV_BREAKS ||
                                            (i == ctx->conn && state > IDEMIP_TCP_STATE_ESTABLISHED));
        if (due)
        {
            return 0u;
        }
        until = (state != IDEMIP_TCP_STATE_TIME_WAIT) ? ms.sooner(until, ctx->now_ms, ctx->end_ms[i]) : until;
    }
    return until;
}

// The active open to the server of the question in hand. False where the node has no TCB or no path.
static embed_bool rslv_open(embed_u8 *work, embed_u16 port)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(ctx->cfg.tcp_pcb);
    embed_u8 local[IDEMIP_DNS_ADDR_LEN] = {0u};
    if (!rslv_path(work, local))
    {
        return EMBED_FALSE;
    }
    tp->open_args.ip_version = ctx->to.ipv6 ? (embed_u8)IDEMIP_IP6_VERSION : (embed_u8)IDEMIP_IP4_VERSION;
    TcpPcb.open(ctx->cfg.tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    const embed_u16 pcb = tp->index;
    tp->addr.bind =
        (TcpPcbAddrArgs){.ip = local, .rand = rslv_random(work), .index = pcb, .pin = idemip_pin(ctx->to.netif)};
    TcpPcb.bind(ctx->cfg.tcp_pcb);
    tp->addr.connect = (TcpPcbAddrArgs){.ip = ctx->to.addr, .index = pcb, .port = port};
    TcpPcb.connect(ctx->cfg.tcp_pcb);
    TcpOutIo *const out = rslv_run(work, pcb);
    out->run_args.rcv_wnd = IDEMIP_RESOLVER_STREAM_BYTES;
    TcpOut.connect(ctx->cfg.tcp_out);
    if (out->status != IDEMIP_OK)
    {
        tp->pcb_args.index = pcb;
        TcpPcb.close(ctx->cfg.tcp_pcb);
        return EMBED_FALSE;
    }
    ctx->conn = pcb;
    ctx->hold[pcb] = RSLV_OPEN;
    ctx->far = ctx->to;
    ctx->ask_end = rslv_tcb(work, pcb)->vars.snd_nxt; // RFC 9293 sec 3.10.1: the octet behind the SYN
    return EMBED_TRUE;
}

// Whether the connection is one to the server of the question in hand. One that had this question already and gave no
// reply is as good as none.
//
// RFC 7766 sec 5: "If the resolver already has an open TCP connection to the server, it SHOULD reuse this connection."
// RFC 7766 sec 6.2.1: "both clients and servers SHOULD support connection reuse by sending multiple queries and
// responses over a single persistent TCP connection."
// RFC 7766 sec 6.2.2: "there SHOULD be no more than one connection for regular queries,"
// RFC 7766 sec 6.2.2: "It is RECOMMENDED that for any given client/server interaction there SHOULD be no more than one
// connection for regular queries,"
static embed_bool rslv_is_same(embed_u8 *work, embed_u8 query)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    return (
        embed_bool)(ctx->conn != IDEMIP_TCP_PCB_NONE && (ctx->asked & (1u << query)) == 0u &&
                    idemip_bytes_eq((const embed_u8 *)&ctx->far, (const embed_u8 *)&ctx->to, EMBED_SIZEOF(ctx->to)));
}

// The question goes over TCP. RFC 7766 sec 6.2.2: "To mitigate the risk of unintentional server overload, DNS clients
// MUST take care to minimize the number of concurrent TCP connections made to any individual server."
//
// RFC 1123 sec 6.1.3.2: "DNS resolvers and recursive servers MUST support UDP, and SHOULD support TCP, for sending
// (non-zone-transfer) queries."
// RFC 7766 sec 1: "support for TCP is henceforth a REQUIRED part of a full DNS protocol implementation."
// RFC 7766 sec 5: "MUST support TCP since to do otherwise would limit the interoperability between their own clients
// and upstream servers."
// RFC 7766 sec 6.2.1.1: "DNS clients SHOULD pipeline their queries."
// RFC 7766 sec 6.2.1.1: "it SHOULD NOT wait for an outstanding reply before sending the next query."
// RFC 7766 sec 6.2.1.1: "Clients SHOULD treat TCP and UDP equivalently when considering the time at which to send a
// particular query."
// RFC 7766 sec 8: "DNS clients and servers SHOULD pass the two-octet length field, and the message described by that
// length field, to the TCP layer at the same time"
static void rslv_ask_tcp(embed_u8 *work, embed_u8 query)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    const DnsIo *const dns = RSLV_DNS(work);
    // Explicit cast narrows the length, which IDEMIP_RESOLVER_MSG_BYTES bounds.
    const embed_u16 len = (embed_u16)dns->len;
    const embed_u16 port = dns->dst_port;
    const embed_bool same = rslv_is_same(work, query);
    if (!same && ctx->conn != IDEMIP_TCP_PCB_NONE)
    {
        rslv_leave(work, RSLV_BREAKS);
    }
    if (!same && (ctx->cfg.tcp_out == EMBED_NULL || !rslv_open(work, port)))
    {
        RSLV_DNS(work)->cancel_args.query = query;
        Dns.fail(ctx->cfg.dns);
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work + IDEMIP_RESOLVER_OFF_ASK,
               .src = work + IDEMIP_RESOLVER_OFF_MSG + IDEMIP_UDP_HDR_LEN, .bytes = len);
    TcpOutIo *const out = rslv_run(work, ctx->conn);
    out->run_args.data = work + IDEMIP_RESOLVER_OFF_ASK;
    out->run_args.len = len;
    TcpOut.write(ctx->cfg.tcp_out);
    ctx->asked |= 1u << query;
    if (out->status != IDEMIP_OK)
    {
        rslv_leave(work, RSLV_BREAKS);
        return;
    }
    ctx->ask_pcb = ctx->conn;
    ctx->ask_end += len;
    ctx->end_ms[ctx->conn] = ctx->now_ms + IDEMIP_RESOLVER_TCP_MS;
}

// Each whole message of the stream. RFC 7766 sec 8 has the two octets of the length in front of each one.
static void rslv_read(embed_u8 *work)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    DnsIo *const dns = RSLV_DNS(work);
    embed_u8 *const stream = RSLV_STREAM(work);
    const embed_u16 pcb = ctx->conn;
    embed_u16 taken = 0u;
    while (ctx->have >= IDEMIP_DNS_TCP_LEN_FIELD)
    {
        // Explicit cast narrows the read to its width.
        const embed_u32 whole =
            (embed_u32)(embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = stream, .width = MMGR_ENDIAN_16) +
            IDEMIP_DNS_TCP_LEN_FIELD;
        if (whole > IDEMIP_RESOLVER_STREAM_BYTES)
        {
            rslv_leave(work, RSLV_BREAKS);
            return;
        }
        if (whole > ctx->have)
        {
            break;
        }
        dns->input_args = (DnsInputArgs){.msg = stream,
                                         .len = (embed_word)whole,
                                         .src = ctx->far.addr,
                                         .src_port = IDEMIP_DNS_PORT,
                                         .ipv6 = ctx->far.ipv6,
                                         .tcp = EMBED_TRUE};
        Dns.input(ctx->cfg.dns);
        const embed_u8 query = dns->query;
        if (query < IDEMIP_DNS_QUERIES)
        {
            ctx->asked &= ~(1u << query);
        }
        // Explicit cast narrows the length, which IDEMIP_RESOLVER_STREAM_BYTES bounds.
        const embed_u16 used = (embed_u16)whole;
        ctx->have = (embed_u16)(ctx->have - used);
        taken = (embed_u16)(taken + used);
        EMBED_CALL(memor.move_down, MemoriaCfg, .dst = stream, .src = stream + used, .bytes = ctx->have);
    }
    if (taken != 0u)
    {
        rslv_run(work, pcb)->run_args.len = taken;
        TcpOut.taken(ctx->cfg.tcp_out);
    }
    if (ctx->asked == 0u)
    {
        rslv_close(work);
    }
}

#else

static embed_bool rslv_connections(embed_u8 *work)
{
    (void)work;
    return EMBED_FALSE;
}

static embed_bool rslv_ask_waits(embed_u8 *work)
{
    (void)work;
    return EMBED_FALSE;
}

static embed_u32 rslv_until(embed_u8 *work, embed_u32 until)
{
    (void)work;
    return until;
}

// A build with no TCP has no other way for the question than the next server.
static void rslv_ask_tcp(embed_u8 *work, embed_u8 query)
{
    RSLV_DNS(work)->cancel_args.query = query;
    Dns.fail(RSLV_CTX(work)->cfg.dns);
}

#endif // IDEMIP_ENABLE_TCP

// --- the question over UDP ----------------------------------------------------------------

static void rslv_checksum(embed_u8 *work, const embed_u8 *local)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    embed_u8 *const datagram = work + IDEMIP_RESOLVER_OFF_MSG;
#if IDEMIP_ENABLE_IPV6
    if (ctx->to.ipv6)
    {
        const embed_u32 part = idemip_ip6_pseudo_accum(0u, local, ctx->to.addr, ctx->msg_len, IDEMIP_UDP_PROTO);
        const embed_u16 sum = idemip_cksum_final(idemip_cksum_accum(part, datagram, ctx->msg_len));
        // RFC 8200 sec 8.1 has a sum of 0 go as all ones, which is 0 less 1. Explicit cast narrows to the field.
        idemip_udp_set_cksum(datagram, (embed_u16)(sum - (unsigned)(sum == 0u)));
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (!ctx->to.ipv6)
    {
        // Explicit cast narrows the read to its width.
        udp_cksum.write(
            datagram, ctx->msg_len,
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = local, .width = MMGR_ENDIAN_32),
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ctx->to.addr, .width = MMGR_ENDIAN_32));
    }
#endif
}

// One question that has to go out. A server with no path is one that does not answer, and the try has its time.
//
// RFC 1123 sec 6.1.3.2: "DNS resolvers and recursive servers MUST support UDP, and SHOULD support TCP, for sending
// (non-zone-transfer) queries."
// RFC 1123 sec 6.1.3.2: "a DNS resolver or server that is sending a non-zone-transfer query MUST send a UDP query
// first."
// RFC 7766 sec 5: "All general-purpose DNS implementations MUST support both UDP and TCP transport."
static embed_bool rslv_ask(embed_u8 *work, embed_u8 query)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    ResolverQuestion *const question = &ctx->questions[query];
    DnsIo *const dns = RSLV_DNS(work);
    embed_u8 *const datagram = work + IDEMIP_RESOLVER_OFF_MSG;
    dns->build_args = (DnsBuildArgs){.out = datagram + IDEMIP_UDP_HDR_LEN,
                                     .cap = (embed_word)IDEMIP_RESOLVER_MSG_BYTES - IDEMIP_UDP_HDR_LEN,
                                     .query = query};
    Dns.build(ctx->cfg.dns);
    if (dns->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    question->port = dns->src_port;
    question->out = EMBED_TRUE;
    ctx->to.ipv6 = dns->ipv6;
    ctx->msg_query = query;
    // Explicit cast narrows the zone, which is the number of an interface and one more.
    ctx->to.netif = (dns->dst_zone != 0u) ? (embed_u8)(dns->dst_zone - 1u) : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->to.addr, .src = dns->dst, .bytes = EMBED_SIZEOF(ctx->to.addr));
    if (dns->tcp)
    {
        rslv_ask_tcp(work, query);
        return EMBED_TRUE;
    }
    if (!rslv_path(work, question->local))
    {
        return EMBED_TRUE;
    }
    // Explicit cast narrows the length, which IDEMIP_RESOLVER_MSG_BYTES bounds.
    ctx->msg_len = (embed_u16)(dns->len + IDEMIP_UDP_HDR_LEN);
    udp_write.build(datagram, dns->src_port, dns->dst_port, ctx->msg_len);
    rslv_checksum(work, question->local);
    (void)rslv_send(work);
    return EMBED_TRUE;
}

static embed_bool rslv_step(embed_u8 *work)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    if (rslv_connections(work))
    {
        return EMBED_TRUE;
    }
    if (ctx->msg_len != 0u)
    {
        return rslv_send(work);
    }
    Dns.tick(ctx->cfg.dns);
    RSLV_DNS(work)->tcp_busy = rslv_ask_waits(work);
    for (embed_u8 i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        if (rslv_ask(work, i))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Whether a binding of an application has @p port.
static embed_bool rslv_is_bound(embed_u8 *work, embed_u16 port)
{
    embed_u8 *const table = RSLV_CTX(work)->cfg.udp_pcb;
    for (embed_u16 i = 0u; i < IDEMIP_UDP_PCBS && table != EMBED_NULL; i++)
    {
        UdpPcbIo *const io = IDEMIP_UDP_PCB_IO(table);
        io->pcb_args.index = i;
        UdpPcb.load(table);
        if (io->status == IDEMIP_OK && io->info.local_port == port)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 5452 sec 9.2: "Use an unpredictable source port for outgoing queries from the range of available ports (53, or
// 1024 and above) that is as large as possible and practicable".
//
// RFC 5452 sec 9.2: "Resolver implementations SHOULD provide means to avoid usage of certain ports."
static embed_u16 rslv_port(embed_u8 *work)
{
    // The high half of a word, times the count of the ports, is below 2^32. So one draw gives a port of the range.
    const embed_u32 ports = 0x10000u - IDEMIP_DNS_SRC_PORT_MIN;
    embed_u32 at = ((rslv_random(work) >> 16) * ports) >> 16;
    // Each step goes to the next port. The bindings have IDEMIP_UDP_PCBS ports at most, so one of the ports that the
    // steps reach is free.
    for (embed_u16 step = 0u; step < IDEMIP_UDP_PCBS; step++)
    {
        // Explicit cast narrows a port, which is below 2^16.
        at += rslv_is_bound(work, (embed_u16)(IDEMIP_DNS_SRC_PORT_MIN + at)) ? 1u : 0u;
        at = (at == ports) ? 0u : at;
    }
    return (embed_u16)(IDEMIP_DNS_SRC_PORT_MIN + at);
}

// --- the entries -------------------------------------------------------------------

void idemip_resolver_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = RSLV_CTX(work), .val = 0, .bytes = EMBED_SIZEOF(ResolverCtx));
    RSLV_CTX(work)->ready = RSLV_READY;
    RSLV_IO(work)->servers = 0u;
#if IDEMIP_ENABLE_TCP
    RSLV_CTX(work)->conn = IDEMIP_TCP_PCB_NONE;
    RSLV_CTX(work)->ask_pcb = IDEMIP_TCP_PCB_NONE;
#endif
    RSLV_IO(work)->status = IDEMIP_OK;
}

void idemip_resolver_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    ResolverCtx *const ctx = RSLV_CTX(work);
    const ResolverBindArgs *const args = &io->bind_args;
    io->status = IDEMIP_ERR;
    if (ctx->ready != RSLV_READY || args->dns == EMBED_NULL || args->output == EMBED_NULL)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP
    if ((args->tcp_out == EMBED_NULL) != (args->tcp_pcb == EMBED_NULL))
    {
        return; // the one has no use without the other
    }
#endif
    ctx->dns = (IdemIpDnsCfg){.retries = args->retries};
    IDEMIP_DNS_IO(args->dns)->bind_args.cfg = &ctx->dns;
    Dns.bind(args->dns);
    io->status = IDEMIP_DNS_IO(args->dns)->status;
    if (io->status == IDEMIP_OK)
    {
        ctx->cfg = *args;
    }
}

// RFC 8106 sec 5.1: "Such link-local addresses SHOULD be registered in the Resolver Repository along with the
// corresponding link zone indices of the links that receive the RDNSS option(s) for them."
//
// RFC 8106 sec 5.3.1: "the IPv6 host SHOULD keep some DNS options from all sources."
//
// RFC 3646 sec 6: "Where DNS parameters such as the domain searchlist or DNS servers have been manually configured,
// these parameters SHOULD NOT be overridden by DHCP."
void idemip_resolver_learn(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    ResolverCtx *const ctx = RSLV_CTX(work);
    const ResolverLearnArgs args = io->learn_args;
    if (!rslv_begin(work, ctx->now_ms, 0u) || (args.count != 0u && args.addrs == EMBED_NULL) ||
        (embed_u8)args.source >= RSLV_SOURCES || args.netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_u8 count =
        (args.count < IDEMIP_RESOLVER_SERVERS_EACH) ? args.count : (embed_u8)IDEMIP_RESOLVER_SERVERS_EACH;
    if (rslv_unchanged(work, &args, count))
    {
        return;
    }
    embed_u8 taken = 0u;
    for (embed_u8 i = 0u; i < RSLV_ROWS; i++)
    {
        if (rslv_same_set(&ctx->servers[i], &args))
        {
            mmgr_buf_zero(&ctx->servers[i], EMBED_SIZEOF(ctx->servers[i]));
        }
    }
    for (embed_u8 i = 0u; i < RSLV_ROWS; i++)
    {
        ResolverServer *const row = &ctx->servers[i];
        if (row->used || taken == count)
        {
            continue;
        }
        const embed_word width = rslv_width(args.ipv6);
        mmgr_buf_zero(row, EMBED_SIZEOF(*row));
        row->netif = args.netif;
        row->source = args.source;
        row->ipv6 = args.ipv6;
        row->used = EMBED_TRUE;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->addr, .src = args.addrs + (taken * width), .bytes = width);
        taken++;
    }
    rslv_arrange(work);
    io->servers = rslv_count(ctx);
}

// RFC 1123 sec 6.1.3.4: "When the host name-to-address function encounters a host with multiple addresses, it SHOULD
// rank or sort the addresses using knowledge of the immediately connected network number(s) and any other applicable
// performance or history information."
// A send path that cannot tell leaves the order of the server, and so does a caller that wants that order.
static void rslv_rank(embed_u8 *work, embed_bool as_given)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    const DnsIo *const dns = RSLV_DNS(work);
    ResolverIo *const io = RSLV_IO(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    embed_u8 *const rows = work + IDEMIP_RESOLVER_OFF_ADDRS;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = rows, .src = dns->addrs,
               .bytes = (embed_word)dns->count * IDEMIP_DNS_ADDR_LEN);
    if (!as_given)
    {
        out->now_ms = ctx->now_ms;
        out->rank_args = (OutputRankArgs){.addrs = dns->addrs, .out = rows, .count = dns->count, .ipv6 = dns->ipv6};
        Output.rank(ctx->cfg.output);
    }
    io->addrs = rows;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io->addr, .src = rows, .bytes = EMBED_SIZEOF(io->addr));
}

// The answer to one question from the cache or from a question that has its end. Else the question goes out.
//
// RFC 1123 sec 6.1.4.2: "and it MUST return either all of the requested information, a hard error code, or a soft error
// indication."
static void rslv_answer(embed_u8 *work, const ResolverNameArgs *question)
{
    ResolverIo *const io = RSLV_IO(work);
    const ResolverNameArgs args = *question;
    io->text = EMBED_NULL;
    mmgr_buf_zero(io->addr, EMBED_SIZEOF(io->addr));
    io->addrs = EMBED_NULL;
    io->count = 0u;
    io->more = EMBED_FALSE;
    if (!rslv_begin(work, args.now_ms, args.rand))
    {
        return;
    }
    ResolverCtx *const ctx = RSLV_CTX(work);
    DnsIo *const dns = RSLV_DNS(work);
    dns->lookup_args = (DnsLookupArgs){.name = args.name, .type = args.type, .fresh = args.fresh};
    Dns.lookup(ctx->cfg.dns);
    io->status = dns->status;
    io->rcode = dns->rcode;
    io->failed = dns->failed;
    io->ttl_s = dns->ttl_s;
    io->ipv6 = dns->ipv6;
    io->text = dns->text;
    io->count = dns->count;
    io->more = dns->more;
    if (dns->count != 0u)
    {
        rslv_rank(work, args.as_given);
    }
    const embed_u8 query = dns->query;
    if (dns->status != IDEMIP_BUSY)
    {
        if (query < IDEMIP_DNS_QUERIES)
        {
            ctx->questions[query].out = EMBED_FALSE;
        }
        return;
    }
    if (query < IDEMIP_DNS_QUERIES)
    {
        return;
    }
    // RFC 5452 sec 9.2: "Use an unpredictable query ID for outgoing queries, utilizing the full range available
    // (0-65535)". Explicit cast narrows the word to it.
    dns->query_args = (DnsQueryArgs){
        .name = args.name, .type = args.type, .xid = (embed_u16)(rslv_random(work) >> 16), .src_port = rslv_port(work)};
    Dns.query(ctx->cfg.dns);
    io->status = (dns->status == IDEMIP_ERR) ? IDEMIP_ERR : IDEMIP_BUSY;
    (void)rslv_step(work);
}

// RFC 8504 sec 7: "All nodes SHOULD implement stub-resolver [RFC1034] functionality, as in Section 5.3.1 of [RFC1034],
// with support for:"
//
// RFC 1123 sec 6.1.1: "Every host MUST implement a resolver for the Domain Name System (DNS)"
// RFC 1123 sec 6.1.1: "it MUST implement a mechanism using this DNS resolver to convert host names to IP addresses and
// vice-versa"
// RFC 1123 sec 6.1.4.2: "Hosts MUST provide an interface to the DNS for all application programs running on the host."
void idemip_resolver_resolve(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    const ResolverNameArgs question = RSLV_IO(work)->name_args;
    rslv_answer(work, &question);
}

#if IDEMIP_ENABLE_DNS_PTR

static const char rslv_suffix4[] = "in-addr.arpa";
static const char rslv_suffix6[] = "ip6.arpa";
// 32 nibbles with a separator behind each one are the longest.
#define RSLV_REVERSE_MAX ((2u * 2u * IDEMIP_DNS_ADDR_LEN) + EMBED_SIZEOF(rslv_suffix6))
EMBED_STATIC_ASSERT(RSLV_REVERSE_MAX >= (4u * IDEMIP_DNS_A_RDLEN) + EMBED_SIZEOF(rslv_suffix4),
                    "the name of an IPv4 address must fit the room of the name of an IPv6 address");

// RFC 1035 sec 3.5: "Each label represents one octet of an Internet address, and is expressed as a character string for
// a decimal value in the range 0-255 (with leading zeros omitted". The last octet comes first.
static void rslv_reverse4(char *out, const embed_u8 *addr)
{
    embed_word at = 0u;
    for (embed_word left = IDEMIP_DNS_A_RDLEN; left != 0u; left--)
    {
        const embed_u8 octet = addr[left - 1u];
        // Explicit casts narrow each digit, which is 0 to 9.
        if (octet >= 100u)
        {
            out[at] = (char)('0' + (octet / 100u));
            at++;
        }
        if (octet >= 10u)
        {
            out[at] = (char)('0' + ((octet / 10u) % 10u));
            at++;
        }
        out[at] = (char)('0' + (octet % 10u));
        out[at + 1u] = '.';
        at += 2u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at, .src = rslv_suffix4, .bytes = EMBED_SIZEOF(rslv_suffix4));
}

// RFC 3596 sec 2.5: "The sequence of nibbles is encoded in reverse order, i.e., the low-order nibble is encoded first,
// followed by the next low-order nibble and so on. Each nibble is represented by a hexadecimal digit."
static void rslv_reverse6(char *out, const embed_u8 *addr)
{
    static const char digits[] = "0123456789abcdef";
    embed_word at = 0u;
    for (embed_word left = IDEMIP_DNS_ADDR_LEN; left != 0u; left--)
    {
        const embed_u8 octet = addr[left - 1u];
        out[at] = digits[octet & 0x0Fu];
        out[at + 1u] = '.';
        out[at + 2u] = digits[octet >> 4];
        out[at + 3u] = '.';
        at += 4u;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = out + at, .src = rslv_suffix6, .bytes = EMBED_SIZEOF(rslv_suffix6));
}

// RFC 1123 sec 6.1.1: "it MUST implement a mechanism using this DNS resolver to convert host names to IP addresses and
// vice-versa"
//
// RFC 1123 sec 6.1.4.2: "a host MUST provide a DNS interface to facilitate translation between host addresses and host
// names."
void idemip_resolver_reverse(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    const ResolverReverseArgs args = RSLV_IO(work)->reverse_args;
    char name[RSLV_REVERSE_MAX];
    if (RSLV_CTX(work)->ready != RSLV_READY || args.addr == EMBED_NULL)
    {
        RSLV_IO(work)->status = IDEMIP_ERR;
        return;
    }
    if (args.ipv6)
    {
        rslv_reverse6(name, args.addr);
    }
    else
    {
        rslv_reverse4(name, args.addr);
    }
    const ResolverNameArgs question = {
        .name = name, .type = IDEMIP_DNS_TYPE_PTR, .now_ms = args.now_ms, .rand = args.rand};
    rslv_answer(work, &question);
}

#endif // IDEMIP_ENABLE_DNS_PTR

void idemip_resolver_udp_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    const ResolverUdpArgs args = io->udp_args;
    if (!rslv_begin(work, args.now_ms, 0u) || args.udp == EMBED_NULL || args.src == EMBED_NULL ||
        args.dst == EMBED_NULL)
    {
        return;
    }
    const ResolverCtx *const ctx = RSLV_CTX(work);
    DnsIo *const dns = RSLV_DNS(work);
    const embed_u16 port = idemip_udp_dst_port(args.udp);
    for (embed_u8 i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        const ResolverQuestion *const question = &ctx->questions[i];
        // RFC 5452 sec 9.1: "Destination address against query source address".
        if (!question->out || question->port != port ||
            !idemip_bytes_eq(question->local, args.dst, rslv_width(args.ipv6)))
        {
            continue;
        }
        dns->input_args = (DnsInputArgs){.msg = args.udp + IDEMIP_UDP_HDR_LEN,
                                         .len = (embed_word)((embed_word)idemip_udp_len(args.udp) - IDEMIP_UDP_HDR_LEN),
                                         .src = args.src,
                                         .src_port = idemip_udp_src_port(args.udp),
                                         .dst_port = port,
                                         .ipv6 = args.ipv6};
        Dns.input(ctx->cfg.dns);
        if (dns->query < IDEMIP_DNS_QUERIES)
        {
            io->status = IDEMIP_OK;
            return;
        }
    }
}

void idemip_resolver_owns(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP
    const ResolverCtx *const ctx = RSLV_CTX(work);
    if (ctx->ready == RSLV_READY && io->tcp_args.pcb < IDEMIP_TCP_PCBS && ctx->hold[io->tcp_args.pcb] != RSLV_NOT)
    {
        io->status = IDEMIP_OK;
    }
#endif
}

void idemip_resolver_tcp_in(embed_u8 *work)
{
    idemip_resolver_owns(work);
#if IDEMIP_ENABLE_TCP
    if (!work || RSLV_IO(work)->status != IDEMIP_OK)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    const ResolverTcpArgs args = io->tcp_args;
    ResolverCtx *const ctx = RSLV_CTX(work);
    (void)rslv_begin(work, args.now_ms, 0u);
    io->status = IDEMIP_OK;
    if (args.pcb != ctx->conn)
    {
        // RFC 9293 sec 3.6.1 SHLD-3: nobody reads the data that comes after the CLOSE, and the peer hears that.
        ctx->hold[args.pcb] = RSLV_BREAKS;
        return;
    }
    // The receive window is the room that is left, so the octets fit. The bound holds for each caller.
    if (args.data == EMBED_NULL || args.len > IDEMIP_RESOLVER_STREAM_BYTES - ctx->have)
    {
        rslv_leave(work, RSLV_BREAKS);
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = RSLV_STREAM(work) + ctx->have, .src = args.data, .bytes = args.len);
    ctx->have = (embed_u16)(ctx->have + args.len);
    ctx->end_ms[ctx->conn] = ctx->now_ms + IDEMIP_RESOLVER_TCP_MS;
    rslv_read(work);
#endif
}

void idemip_resolver_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    if (rslv_begin(work, io->tick_args.now_ms, io->tick_args.rand))
    {
        io->status = rslv_step(work) ? IDEMIP_OK : IDEMIP_BUSY;
    }
}

void idemip_resolver_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!rslv_begin(work, io->tick_args.now_ms, 0u))
    {
        return;
    }
    RSLV_DNS(work)->tcp_busy = rslv_ask_waits(work);
    Dns.wait(RSLV_CTX(work)->cfg.dns);
    io->until_ms = (RSLV_CTX(work)->msg_len != 0u) ? 0u : rslv_until(work, RSLV_DNS(work)->until_ms);
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_RESOLVER
