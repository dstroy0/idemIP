// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file resolver.c
 * @brief The stub resolver of a node, run from the receive path and from the tick.
 *
 * The questions, their tries and the cache are in dns.c. This file has the servers of each source, the port of each
 * question, and the datagram that waits for room in the send path.
 */

#include "src/dns/resolver.h"

#if IDEMIP_RUNS_RESOLVER

#include "src/checksum.h"
#include "src/common.h"
#include "src/core/output.h"
#include "src/endian.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"
#include "src/ms.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_pcb.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define RSLV_READY 0x52534C56u
#define RSLV_ROWS ((uint8_t)IDEMIP_RESOLVER_SERVERS)
#define RSLV_SOURCES 3u

// One server, and where it comes from.
typedef struct
{
    uint8_t addr[IDEMIP_DNS_ADDR_LEN];
    uint8_t netif;
    IdemIpResolverSource source;
    embed_bool ipv6;
    embed_bool used;
} ResolverServer;

// One question that is out. RFC 5452 sec 9.1 has an answer come to the address and the port that it left from.
typedef struct
{
    uint8_t local[IDEMIP_DNS_ADDR_LEN];
    uint16_t port;
    embed_bool out;
    uint8_t pad;
} ResolverQuestion;

typedef struct
{
    ResolverBindArgs cfg;
    IdemIpDnsCfg dns;
    uint32_t ready;
    uint32_t now_ms;  // the clock of the call that runs
    uint32_t pool[2]; // the state of the random words
    ResolverServer servers[IDEMIP_RESOLVER_SERVERS];
    ResolverQuestion questions[IDEMIP_DNS_QUERIES];
    uint8_t dst[IDEMIP_DNS_ADDR_LEN]; // the destination of the datagram that waits
    uint16_t msg_len;                 // the octets of it, or 0
    uint8_t msg_query;                // its question
    uint8_t msg_netif;                // the interface that it goes out on
    embed_bool msg_ipv6;
} ResolverCtx;

IDEMIP_ASSERT_REGION(IDEMIP_RESOLVER_OFF_CTX, sizeof(ResolverCtx), IDEMIP_RESOLVER_OFF_MSG, "resolver's context");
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
static uint32_t rslv_random(uint8_t *work)
{
    uint32_t *const pool = RSLV_CTX(work)->pool;
    pool[0] += 0x9E3779B9u;
    uint32_t word = pool[0] ^ pool[1];
    word = (word ^ (word >> 16)) * 0x85EBCA6Bu;
    word = (word ^ (word >> 13)) * 0xC2B2AE35u;
    word ^= word >> 16;
    pool[1] = ((pool[1] << 7) | (pool[1] >> 25)) ^ word;
    return word;
}

static embed_bool rslv_begin(uint8_t *work, uint32_t now_ms, uint32_t rand)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    RSLV_IO(work)->status = IDEMIP_ERR;
    if (ctx->ready != RSLV_READY || ctx->cfg.dns == NULL)
    {
        return EMBED_FALSE;
    }
    ctx->now_ms = now_ms;
    ctx->pool[1] ^= rand;
    RSLV_DNS(work)->now_ms = now_ms;
    return EMBED_TRUE;
}

// --- the servers ---------------------------------------------------------------

static size_t rslv_width(embed_bool ipv6)
{
    return ipv6 ? (size_t)IDEMIP_DNS_ADDR_LEN : (size_t)IDEMIP_DNS_A_RDLEN;
}

static embed_bool rslv_same_set(const ResolverServer *row, const ResolverLearnArgs *args)
{
    return (embed_bool)(row->used && row->source == args->source && row->netif == args->netif &&
                        row->ipv6 == args->ipv6);
}

// Whether the rows of a set are the servers of @p args already, in that order.
static embed_bool rslv_unchanged(uint8_t *work, const ResolverLearnArgs *args, uint8_t count)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    const size_t width = rslv_width(args->ipv6);
    uint8_t seen = 0u;
    for (uint8_t i = 0u; i < RSLV_ROWS; i++)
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
static embed_bool rslv_is_repeated(const ResolverCtx *ctx, const uint8_t *order, uint8_t count, uint8_t row)
{
    const ResolverServer *const one = &ctx->servers[row];
    for (uint8_t i = 0u; i < count; i++)
    {
        const ResolverServer *const other = &ctx->servers[order[i]];
        if (other->ipv6 == one->ipv6 && idemip_bytes_eq(other->addr, one->addr, sizeof one->addr))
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
static void rslv_arrange(uint8_t *work)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    DnsIo *const dns = RSLV_DNS(work);
    uint8_t order[IDEMIP_DNS_SERVERS];
    uint8_t count = 0u;
    Dns.forget_servers(ctx->cfg.dns);
    for (uint8_t place = 0u; place < RSLV_SOURCES * RSLV_ROWS && count < IDEMIP_DNS_SERVERS; place++)
    {
        const uint8_t source = (uint8_t)(place / RSLV_ROWS);
        const uint8_t i = (uint8_t)(place - (source * RSLV_ROWS));
        const ResolverServer *const row = &ctx->servers[i];
        if (!row->used || (uint8_t)row->source != source || rslv_is_repeated(ctx, order, count, i))
        {
            continue;
        }
        dns->server_args = (DnsServerArgs){.index = count,
                                           .addr = row->addr,
                                           .zone = rslv_is_link_local(row) ? (uint32_t)row->netif + 1u : 0u,
                                           .port = IDEMIP_DNS_PORT,
                                           .ipv6 = row->ipv6};
        Dns.set_server(ctx->cfg.dns);
        order[count] = i;
        count++;
    }
}

static uint8_t rslv_count(const ResolverCtx *ctx)
{
    uint8_t count = 0u;
    for (uint8_t i = 0u; i < RSLV_ROWS; i++)
    {
        count = (uint8_t)(count + (ctx->servers[i].used ? 1u : 0u));
    }
    return count;
}

// --- the questions ---------------------------------------------------------------

// The datagram that waits. One that finds no room in the send path stays.
static embed_bool rslv_send(uint8_t *work)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    const uint8_t *const local = ctx->questions[ctx->msg_query].local;
    if (ctx->msg_len == 0u)
    {
        return EMBED_FALSE;
    }
    out->now_ms = ctx->now_ms;
#if IDEMIP_ENABLE_IPV6
    if (ctx->msg_ipv6)
    {
        out->send6_args = (OutputSend6Args){.payload = work + IDEMIP_RESOLVER_OFF_MSG,
                                            .dst = ctx->dst,
                                            .src = local,
                                            .payload_len = ctx->msg_len,
                                            .proto = IDEMIP_UDP_PROTO,
                                            .netif = ctx->msg_netif};
        Output.send6(ctx->cfg.output);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (!ctx->msg_ipv6)
    {
        out->send4_args = (OutputSend4Args){.payload = work + IDEMIP_RESOLVER_OFF_MSG,
                                            .dst = idemip_rd32(ctx->dst),
                                            .src = idemip_rd32(local),
                                            .payload_len = ctx->msg_len,
                                            .proto = IDEMIP_IP4_PROTO_UDP,
                                            .netif = ctx->msg_netif};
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
static embed_bool rslv_path(uint8_t *work, uint8_t *local)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    OutputIo *const out = IDEMIP_OUTPUT_IO(ctx->cfg.output);
    out->now_ms = ctx->now_ms;
    out->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IPV6
    if (ctx->msg_ipv6)
    {
        out->path6_args = (OutputPath6Args){.dst = ctx->dst, .netif = ctx->msg_netif};
        Output.path6(ctx->cfg.output);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = local, .src = out->src6, .bytes = IDEMIP_IP6_ADDR_LEN);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (!ctx->msg_ipv6)
    {
        out->path4_args = (OutputPath4Args){.dst = idemip_rd32(ctx->dst), .netif = ctx->msg_netif};
        Output.path4(ctx->cfg.output);
        idemip_wr32(local, out->src);
    }
#endif
    return (embed_bool)(out->status == IDEMIP_OK);
}

static void rslv_checksum(uint8_t *work, const uint8_t *local)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    uint8_t *const datagram = work + IDEMIP_RESOLVER_OFF_MSG;
#if IDEMIP_ENABLE_IPV6
    if (ctx->msg_ipv6)
    {
        const uint32_t part = idemip_ip6_pseudo_accum(0u, local, ctx->dst, ctx->msg_len, IDEMIP_UDP_PROTO);
        const uint16_t sum = idemip_cksum_final(idemip_cksum_accum(part, datagram, ctx->msg_len));
        // RFC 8200 sec 8.1 has a sum of 0 go as all ones, which is 0 less 1. Explicit cast narrows to the field.
        idemip_udp_set_cksum(datagram, (uint16_t)(sum - (unsigned)(sum == 0u)));
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (!ctx->msg_ipv6)
    {
        udp_cksum.write(datagram, ctx->msg_len, idemip_rd32(local), idemip_rd32(ctx->dst));
    }
#endif
}

// One question that has to go out. A server with no path is one that does not answer, and the try has its time.
static embed_bool rslv_ask(uint8_t *work, uint8_t query)
{
    ResolverCtx *const ctx = RSLV_CTX(work);
    ResolverQuestion *const question = &ctx->questions[query];
    DnsIo *const dns = RSLV_DNS(work);
    uint8_t *const datagram = work + IDEMIP_RESOLVER_OFF_MSG;
    dns->build_args = (DnsBuildArgs){.out = datagram + IDEMIP_UDP_HDR_LEN,
                                     .cap = (size_t)IDEMIP_RESOLVER_MSG_BYTES - IDEMIP_UDP_HDR_LEN,
                                     .query = query};
    Dns.build(ctx->cfg.dns);
    if (dns->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    question->port = dns->src_port;
    question->out = EMBED_TRUE;
    ctx->msg_ipv6 = dns->ipv6;
    ctx->msg_query = query;
    // Explicit cast narrows the zone, which is the number of an interface and one more.
    ctx->msg_netif = (dns->dst_zone != 0u) ? (uint8_t)(dns->dst_zone - 1u) : (uint8_t)IDEMIP_OUTPUT_NETIF_ANY;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ctx->dst, .src = dns->dst, .bytes = sizeof ctx->dst);
    if (dns->tcp)
    {
        dns->cancel_args.query = query;
        Dns.fail(ctx->cfg.dns);
        return EMBED_TRUE;
    }
    if (!rslv_path(work, question->local))
    {
        return EMBED_TRUE;
    }
    // Explicit cast narrows the length, which IDEMIP_RESOLVER_MSG_BYTES bounds.
    ctx->msg_len = (uint16_t)(dns->len + IDEMIP_UDP_HDR_LEN);
    udp_write.build(datagram, dns->src_port, dns->dst_port, ctx->msg_len);
    rslv_checksum(work, question->local);
    (void)rslv_send(work);
    return EMBED_TRUE;
}

static embed_bool rslv_step(uint8_t *work)
{
    const ResolverCtx *const ctx = RSLV_CTX(work);
    if (ctx->msg_len != 0u)
    {
        return rslv_send(work);
    }
    Dns.tick(ctx->cfg.dns);
    for (uint8_t i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        if (rslv_ask(work, i))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// Whether a binding of an application has @p port.
static embed_bool rslv_is_bound(uint8_t *work, uint16_t port)
{
    uint8_t *const table = RSLV_CTX(work)->cfg.udp_pcb;
    for (uint16_t i = 0u; i < IDEMIP_UDP_PCBS && table != NULL; i++)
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
static uint16_t rslv_port(uint8_t *work)
{
    uint16_t port = 0u;
    do
    {
        // Explicit cast narrows the word to the width of a port.
        port = (uint16_t)rslv_random(work);
    } while (port < IDEMIP_DNS_SRC_PORT_MIN || rslv_is_bound(work, port));
    return port;
}

// --- the entries -------------------------------------------------------------------

void idemip_resolver_clear(uint8_t *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = RSLV_CTX(work), .val = 0, .bytes = sizeof(ResolverCtx));
    RSLV_CTX(work)->ready = RSLV_READY;
    RSLV_IO(work)->status = IDEMIP_OK;
}

void idemip_resolver_bind(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    ResolverCtx *const ctx = RSLV_CTX(work);
    const ResolverBindArgs *const args = &io->bind_args;
    io->status = IDEMIP_ERR;
    if (ctx->ready != RSLV_READY || args->dns == NULL || args->output == NULL)
    {
        return;
    }
    ctx->dns = (IdemIpDnsCfg){.retries = args->retries};
    IDEMIP_DNS_IO(args->dns)->bind_args.cfg = &ctx->dns;
    Dns.bind(args->dns);
    io->status = IDEMIP_DNS_IO(args->dns)->status;
    if (io->status == IDEMIP_OK)
    {
        ctx->cfg = *args;
    }
}

void idemip_resolver_learn(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    ResolverCtx *const ctx = RSLV_CTX(work);
    const ResolverLearnArgs args = io->learn_args;
    if (!rslv_begin(work, ctx->now_ms, 0u) || (args.count != 0u && args.addrs == NULL) ||
        (uint8_t)args.source >= RSLV_SOURCES || args.netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const uint8_t count =
        (args.count < IDEMIP_RESOLVER_SERVERS_EACH) ? args.count : (uint8_t)IDEMIP_RESOLVER_SERVERS_EACH;
    if (rslv_unchanged(work, &args, count))
    {
        return;
    }
    uint8_t taken = 0u;
    for (uint8_t i = 0u; i < RSLV_ROWS; i++)
    {
        if (rslv_same_set(&ctx->servers[i], &args))
        {
            ctx->servers[i] = (ResolverServer){0};
        }
    }
    for (uint8_t i = 0u; i < RSLV_ROWS && taken < count; i++)
    {
        ResolverServer *const row = &ctx->servers[i];
        if (row->used)
        {
            continue;
        }
        const size_t width = rslv_width(args.ipv6);
        *row = (ResolverServer){.netif = args.netif, .source = args.source, .ipv6 = args.ipv6, .used = EMBED_TRUE};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->addr, .src = args.addrs + (taken * width), .bytes = width);
        taken++;
    }
    rslv_arrange(work);
    io->servers = rslv_count(ctx);
}

void idemip_resolver_resolve(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    const ResolverNameArgs args = io->name_args;
    if (!rslv_begin(work, args.now_ms, args.rand))
    {
        return;
    }
    ResolverCtx *const ctx = RSLV_CTX(work);
    DnsIo *const dns = RSLV_DNS(work);
    dns->lookup_args = (DnsLookupArgs){.name = args.name, .type = args.type};
    Dns.lookup(ctx->cfg.dns);
    io->status = dns->status;
    io->rcode = dns->rcode;
    io->failed = dns->failed;
    io->ttl_s = dns->ttl_s;
    io->ipv6 = dns->ipv6;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io->addr, .src = dns->addr, .bytes = sizeof io->addr);
    if (dns->status != IDEMIP_BUSY)
    {
        if (dns->query < IDEMIP_DNS_QUERIES)
        {
            ctx->questions[dns->query].out = EMBED_FALSE;
        }
        return;
    }
    if (dns->query < IDEMIP_DNS_QUERIES)
    {
        return;
    }
    // RFC 5452 sec 9.2: "Use an unpredictable query ID for outgoing queries, utilizing the full range available
    // (0-65535)". Explicit cast narrows the word to it.
    dns->query_args = (DnsQueryArgs){
        .name = args.name, .type = args.type, .xid = (uint16_t)(rslv_random(work) >> 16), .src_port = rslv_port(work)};
    Dns.query(ctx->cfg.dns);
    io->status = (dns->status == IDEMIP_ERR) ? IDEMIP_ERR : IDEMIP_BUSY;
    (void)rslv_step(work);
}

void idemip_resolver_udp_in(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    ResolverIo *const io = RSLV_IO(work);
    const ResolverUdpArgs args = io->udp_args;
    if (!rslv_begin(work, args.now_ms, 0u) || args.udp == NULL || args.src == NULL || args.dst == NULL)
    {
        return;
    }
    const ResolverCtx *const ctx = RSLV_CTX(work);
    DnsIo *const dns = RSLV_DNS(work);
    const uint16_t port = idemip_udp_dst_port(args.udp);
    for (uint8_t i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        const ResolverQuestion *const question = &ctx->questions[i];
        // RFC 5452 sec 9.1: "Destination address against query source address".
        if (!question->out || question->port != port ||
            !idemip_bytes_eq(question->local, args.dst, rslv_width(args.ipv6)))
        {
            continue;
        }
        dns->input_args = (DnsInputArgs){.msg = args.udp + IDEMIP_UDP_HDR_LEN,
                                         .len = (size_t)idemip_udp_len(args.udp) - IDEMIP_UDP_HDR_LEN,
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

void idemip_resolver_tick(uint8_t *work)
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

void idemip_resolver_wait(uint8_t *work)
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
    Dns.wait(RSLV_CTX(work)->cfg.dns);
    io->until_ms = (RSLV_CTX(work)->msg_len != 0u) ? 0u : RSLV_DNS(work)->until_ms;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_RUNS_RESOLVER
