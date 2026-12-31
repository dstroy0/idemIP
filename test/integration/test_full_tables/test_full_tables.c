// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// A host whose tables are full at the same time, and then one tick with work for each of them.
//
// The other suites fill one table and look at one rule. Here the neighbors, the routes, the datagrams in parts, the
// connections with their queues, the bindings, the groups and the questions of DNS have no free place. The tick after a
// long sleep then has each timer due, and a frame that completes a stream. docs/wcet.md takes the time of the calls
// from this suite too.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#define WIRE 64u

#include "test/support/ip4_host.h"

#include "src/ip/ip4_reass.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"
#include "src/udp/udp_pcb.h"

#define FRIEND (NET + 100u) // the peer of each connection, a neighbor with an address
#define SILENT (NET + 200u) // the first neighbor that never answers
#define PEER_PORT 80u
#define OUR_PORT 5000u
#define PEER_ISS 0x7000u
#define PIECE 20u  // the octets of one segment of the peer
#define PROTO 253u // RFC 3692 has this protocol number for experiments
#define WINDOW 4000u

typedef struct
{
    embed_u16 pcb;
    embed_u32 rcv; // the next octet that the peer sends
    embed_u32 snd; // the octet behind the last one that the host sent in order
} Stream;

static embed_u8 *g_reass;
static Stream g_stream[IDEMIP_TCP_PCBS];
static embed_u8 g_data[64];
static unsigned g_open;           // the streams that have a connection
static unsigned g_taken_segments; // the held segments that the application took

void setUp(void)
{
    host_reset();
    idemip_test_borrow(&g_reass, IDEMIP_IP4_REASS_BORROW, idemip_owner_ip4_reass);
    Ip4Reass.clear(g_reass);
    g_open = 0u;
    g_taken_segments = 0u;
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

// --- the ring -------------------------------------------------------------------

// A datagram of @p src into the next buffer of the ring. The next tick drains it.
static void arrives(embed_u32 src, embed_u8 proto, embed_u16 id, embed_u16 flags_frag, const embed_u8 *data,
                    embed_u16 len)
{
    embed_u8 *const frame = ring_buffer();
    idemip_eth_build(frame, g_mac[HOST], g_mac[PEER], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    // Explicit cast narrows a length of the suite.
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + len),
                                    .id = id,
                                    .flags_frag = flags_frag,
                                    .ttl = 64u,
                                    .proto = proto,
                                    .src = src,
                                    .dst = STATIC};
    idemip_ip4_build(frame + IDEMIP_ETH_HDR_LEN, &fields);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN, .src = data,
               .bytes = len);
    ring_frame((embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN + len);
}

// A segment of the peer of one stream.
static void segment(const Stream *s, embed_u32 seq, embed_u8 flags, embed_u16 len)
{
    embed_u8 seg[IDEMIP_TCP_HDR_LEN + PIECE] = {0u};
    // Explicit cast narrows the place of a stream.
    const embed_u16 port = (embed_u16)(OUR_PORT + (embed_u16)(s - g_stream));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = PEER_PORT,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = port,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SEQ, .val = seq, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_ACK, .val = s->snd, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = ((embed_u32)IDEMIP_TCP_DOFF_MIN << IDEMIP_TCP_DOFF_SHIFT) | flags, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_WINDOW, .val = WINDOW,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, (embed_word)IDEMIP_TCP_HDR_LEN + len, FRIEND, STATIC),
               .width = MMGR_ENDIAN_16);
    // Explicit cast narrows a length of the suite.
    arrives(FRIEND, IDEMIP_IP4_PROTO_TCP, 0u, 0u, seg, (embed_u16)(IDEMIP_TCP_HDR_LEN + len));
}

// One tick at @p now, which can be long after the last one.
static void tick(embed_u32 now)
{
    g_now = now;
    TickIo *const ti = IDEMIP_TICK_IO(u.tick);
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
    Tick.open(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    while (phase_step(u.tick, Tick.drain))
    {
        // The head of the loop has each step.
    }
    // The application takes each held segment that is in order now.
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u.dispatch);
    for (unsigned i = 0u; i < g_open; i++)
    {
        di->tcp_args.pcb = g_stream[i].pcb;
        for (Dispatch.tcp_deliver(u.dispatch); di->status == IDEMIP_OK; Dispatch.tcp_deliver(u.dispatch))
        {
            g_taken_segments++;
        }
    }
    while (phase_step(u.tick, Tick.service))
    {
        // The head of the loop has each step.
    }
    while (phase_step(u.tick, Tick.flush))
    {
        // The head of the loop has each step.
    }
    g_wired = 0u; // nobody answers a frame of the host
    g_logged = 0u;
}

static embed_u16 pinned(void)
{
    Dma.pinned(u.link.dma);
    return IDEMIP_DMA_IO(u.link.dma)->pinned;
}

// --- each table -------------------------------------------------------------------

static void neighbors_fill(void)
{
    ArpTableIo *const ar = IDEMIP_ARP_IO(u.arp);
    static const embed_u32 known[3] = {GATEWAY, SERVER_IP, FRIEND};
    for (embed_u32 i = 0u; i + IDEMIP_OUTPUT_DATAGRAMS < IDEMIP_ARP_ENTRIES; i++)
    {
        ar->now_ms = g_now;
        ar->add_args = (ArpAddArgs){
            .spa = (i < 3u) ? known[i] : FRIEND + i, .sha = g_mac[PEER], .pro = IDEMIP_ETHERTYPE_IPV4, .netif = 0u};
        ArpTable.add(u.arp);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ar->status);
    }
    // A datagram for each of these waits for an answer that does not come.
    OutputIo *const out = IDEMIP_OUTPUT_IO(u.output);
    for (embed_u32 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        out->now_ms = g_now;
        out->send4_args = (OutputSend4Args){.payload = g_data,
                                            .payload_len = EMBED_SIZEOF(g_data),
                                            .dst = SILENT + i,
                                            .proto = PROTO,
                                            .netif = IDEMIP_OUTPUT_NETIF_ANY};
        Output.send4(u.output);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    }
    unsigned used = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_ARP_ENTRIES; i++)
    {
        ar->get_args.index = i;
        ArpTable.get(u.arp);
        used += (ar->status == IDEMIP_OK) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(IDEMIP_ARP_ENTRIES, used, "a neighbor has a free place");
}

static void routes_fill(void)
{
    Ip4RouteIo *const table = IDEMIP_IP4_ROUTE_IO(u.route);
    embed_u32 i = 0u;
    do
    {
        TEST_ASSERT_LESS_THAN_UINT32(1000u, i);
        table->now_ms = g_now;
        table->add_args = (Ip4RouteAddArgs){.dst = 0x0A000000u + (i << 16),
                                            .netmask = 0xFFFF0000u,
                                            .gw = GATEWAY,
                                            .netif = 0u,
                                            .flags = (embed_u8)IDEMIP_IP4_ROUTE_F_GATEWAY};
        Ip4Route.add(u.route);
        i++;
    } while (table->status == IDEMIP_OK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
}

static void groups_fill(void)
{
    IgmpIo *const table = IDEMIP_IGMP_IO(u.igmp);
    embed_u32 i = 0u;
    do
    {
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_IGMP_GROUPS, i);
        table->group_args = (IgmpGroupArgs){.group = 0xEF000001u + i, .rand = draw(), .now_ms = g_now, .netif = 0u};
        Igmp.join(u.igmp);
        i++;
    } while (table->status == IDEMIP_OK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
}

static void questions_fill(void)
{
    static const embed_u8 server[4] = {192u, 0u, 2u, 2u};
    static const char *const names[] = {"a.example", "b.example", "c.example", "d.example", "e.example"};
    ResolverIo *const io = IDEMIP_RESOLVER_IO(u.names.resolver);
    io->learn_args = (ResolverLearnArgs){.addrs = server, .count = 1u, .source = IDEMIP_RESOLVER_FIXED};
    Resolver.learn(u.names.resolver);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    for (embed_u32 i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        io->name_args =
            (ResolverNameArgs){.name = names[i % 5u], .type = IDEMIP_DNS_TYPE_A, .now_ms = g_now, .rand = draw()};
        Resolver.resolve(u.names.resolver);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "the question waits for the server");
    }
}

static void bindings_fill(void)
{
    UdpPcbIo *const table = IDEMIP_UDP_PCB_IO(u.udp_pcb);
    embed_u32 i = 0u;
    do
    {
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_UDP_PCBS, i);
        table->open_args = (UdpPcbOpenArgs){.ip_version = 4u};
        UdpPcb.open(u.udp_pcb);
        i++;
    } while (table->status == IDEMIP_OK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
}

// Each connection is open, its data has no acknowledgment, and it holds segments that came too early.
static void streams_fill(void)
{
    static const embed_u8 remote[4] = {192u, 0u, 2u, 100u};
    static const embed_u8 own[4] = {192u, 0u, 2u, 10u};
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    TcpOutIo *const out = IDEMIP_TCP_OUT_IO(u.tcp.out);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        Stream *const s = &g_stream[i];
        tp->open_args.ip_version = 4u;
        TcpPcb.open(u.tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
        *s = (Stream){.pcb = tp->index, .rcv = PEER_ISS + 1u};
        g_open++;
        tp->addr.bind = (TcpPcbAddrArgs){.ip = own, .port = (embed_u16)(OUR_PORT + i), .index = s->pcb};
        TcpPcb.bind(u.tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
        tp->addr.connect = (TcpPcbAddrArgs){.ip = remote, .port = PEER_PORT, .index = s->pcb};
        TcpPcb.connect(u.tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
        out->run_args = (TcpOutRunArgs){.pcb = s->pcb, .rcv_wnd = WINDOW, .now_ms = g_now};
        TcpOut.connect(u.tcp.out);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        tp->pcb_args.index = s->pcb;
        TcpPcb.load(u.tcp.pcb);
        s->snd = tp->vars.snd_nxt;
        segment(s, PEER_ISS, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, 0u);
        tick(g_now + 1u);
        tp->pcb_args.index = s->pcb;
        TcpPcb.load(u.tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);
        for (embed_u32 k = 0u; k < IDEMIP_TCP_OOSEQ_SEGS; k++)
        {
            segment(s, s->rcv + (((2u * k) + 1u) * PIECE), IDEMIP_TCP_ACK, PIECE);
        }
        tick(g_now + 1u);
    }
    // The queue of each connection is one table, so the writes go round until it has no place.
    embed_u32 i = 0u;
    do
    {
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_TCP_SEGS, i);
        out->run_args = (TcpOutRunArgs){
            .data = g_data, .len = EMBED_SIZEOF(g_data), .pcb = g_stream[i % IDEMIP_TCP_PCBS].pcb, .now_ms = g_now};
        TcpOut.write(u.tcp.out);
        i++;
    } while (out->status == IDEMIP_OK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, out->status);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS), pinned());
}

// A first part for each datagram, and more parts of the last one until no part has a place.
static void parts_fill(void)
{
    const embed_u16 before = pinned();
    for (embed_u32 i = 0u; i < IDEMIP_IP4_REASS_FRAGS; i++)
    {
        const embed_bool first = (embed_bool)(i < IDEMIP_IP4_REASS_DATAGRAMS);
        const embed_u32 id = first ? i : IDEMIP_IP4_REASS_DATAGRAMS - 1u;
        const embed_u32 at = first ? 0u : 2u * (i - IDEMIP_IP4_REASS_DATAGRAMS + 1u);
        // Explicit casts narrow numbers of the suite.
        arrives(FRIEND, PROTO, (embed_u16)(id + 1u), (embed_u16)(IDEMIP_IP4_FLAG_MF | at), g_data, 8u);
    }
    tick(g_now + 1u);
    TEST_ASSERT_EQUAL_UINT16(before + IDEMIP_IP4_REASS_FRAGS, pinned());
}

static void full_host_up(void)
{
    host_up(EMBED_FALSE, EMBED_FALSE);
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u.dispatch);
    di->bind_args.ip4_reass = g_reass;
    di->bind_args.udp.pcb = u.udp_pcb;
    Dispatch.bind(u.dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    TickIo *const ti = IDEMIP_TICK_IO(u.tick);
    ti->bind_args.ip4_reass = g_reass;
    Tick.bind(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, assign(STATIC, GATEWAY, EMBED_TRUE));
    link_goes(EMBED_TRUE);
    run_for(20000u);
    TEST_ASSERT_TRUE(has(STATIC));
}

static embed_u32 counted(IdemIpStatsCounter which)
{
    IDEMIP_STATS_IO(u.stats)->ctr_args.id = which;
    Stats.read(u.stats);
    return IDEMIP_STATS_IO(u.stats)->value;
}

// --- the case -----------------------------------------------------------------------

// RFC 1122 sec 3.3.2 has the timer of a datagram in parts, RFC 9293 sec 3.8.1 the one of a segment, and RFC 9293 sec
// 3.4 the order of a stream. None of them stops because another table has no place.
void test_one_tick_has_the_work_of_each_table(void)
{
    full_host_up();
    routes_fill();
    neighbors_fill();
    groups_fill();
    streams_fill();
    questions_fill();
    bindings_fill();
    parts_fill();

    const embed_u32 again = counted(IDEMIP_STAT_TCP_RETRANS_SEGS);
    const embed_u32 failed = counted(IDEMIP_STAT_IP4_REASM_FAILS);
    const Stream *const last = &g_stream[IDEMIP_TCP_PCBS - 1u];
    segment(last, last->rcv, IDEMIP_TCP_ACK, PIECE);
    tick(g_now + ((embed_u32)IDEMIP_IP_REASS_MAXAGE_S * 1000u));

    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_IP4_REASS_DATAGRAMS, counted(IDEMIP_STAT_IP4_REASM_FAILS) - failed,
                                     "a datagram in parts goes on");
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32_MESSAGE(IDEMIP_TCP_PCBS, counted(IDEMIP_STAT_TCP_RETRANS_SEGS) - again,
                                                "a connection did not send again");
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u.tcp.pcb);
    tp->pcb_args.index = last->pcb;
    TcpPcb.load(u.tcp.pcb);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(last->rcv + (2u * PIECE), tp->vars.rcv_nxt, "the segment joins the one behind it");
    TEST_ASSERT_EQUAL_UINT(1u, g_taken_segments);
    // The host sleeps and wakes again, and no table keeps it awake.
    for (unsigned i = 0u; i < 200u; i++)
    {
        tick(g_now + 1000u);
    }
    const TickIo *const ti = IDEMIP_TICK_IO(u.tick);
    Tick.wait(u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, ti->until_ms);
}
