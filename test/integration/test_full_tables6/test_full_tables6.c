// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// An IPv6 host whose tables are full at the same time, and then one tick with work for each of them.
//
// test_full_tables has the same for IPv4. Here the neighbors, the routers, the prefixes, the addresses, the servers and
// the names that routers tell, the NAT64 prefixes, the groups, the datagrams in parts and the connections have no free
// place. Each lifetime ends in the tick after a long sleep. docs/wcet.md takes the time of the calls from this suite
// too.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#define WIRE 64u

#include "test/support/nd_host.h"

#include "src/ip/ip6_reass.h"
#include "src/tcp/tcp.h"

#define SLEEP_S 60u // the time that a datagram in parts has, and more than each lifetime of a router here
#define LIFE_S 50u
#define PEER_PORT 80u
#define OUR_PORT 5000u
#define PEER_ISS 0x7000u
#define PIECE 20u
#define WINDOW 4000u

typedef struct
{
    embed_u16 pcb;
    embed_u32 rcv;
    embed_u32 snd;
} Stream;

static embed_u8 *g_reass;
static Stream g_stream[IDEMIP_TCP_PCBS];
static unsigned g_open;
static unsigned g_taken_segments;
static embed_u8 g_data[64];
static Addr6 g_own; // the link-local address of the host

// The link-local address of a station with the number @p n.
static const embed_u8 *station(embed_u8 n)
{
    static Addr6 at[4];
    static unsigned turn;
    embed_u8 *const addr = at[turn++ & 3u];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = addr, .val = 0, .bytes = IDEMIP_IP6_ADDR_LEN);
    addr[0] = 0xFEu;
    addr[1] = 0x80u;
    addr[14] = 1u;
    addr[15] = n;
    return addr;
}

#define FRIEND 1u  // the station that is the peer of each connection
#define SILENT 90u // the first station that never answers

void setUp(void)
{
    hosts_reset();
    idemip_test_borrow(&g_reass, IDEMIP_IP6_REASS_BORROW, idemip_owner_ip6_reass);
    Ip6Reass.clear(g_reass);
    g_open = 0u;
    g_taken_segments = 0u;
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

static const Units *units(void)
{
    return &g_host[0].u;
}

// --- the ring --------------------------------------------------------------------

static void arrives(const embed_u8 *src, embed_u8 next, const embed_u8 *data, embed_u16 len)
{
    embed_u8 *const frame = ring_buffer();
    idemip_eth_build(frame, g_mac[0], g_mac[ROUTER], (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const IdemIpIp6BuildArgs header = {
        .src = src, .dst = g_own, .payload_len = len, .next_hdr = next, .hop_limit = 64u};
    idemip_ip6_build(frame + IDEMIP_ETH_HDR_LEN, &header);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN, .src = data,
               .bytes = len);
    ring_frame((embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + len);
}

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
    const embed_u8 *const src = station(FRIEND);
    const embed_word bytes = (embed_word)IDEMIP_TCP_HDR_LEN + len;
    const embed_u32 sum = idemip_ip6_pseudo_accum(0u, src, g_own, (embed_u32)bytes, IDEMIP_IP6_NH_TCP);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, seg, bytes)), .width = MMGR_ENDIAN_16);
    // Explicit cast narrows a length of the suite.
    arrives(src, IDEMIP_IP6_NH_TCP, seg, (embed_u16)(IDEMIP_TCP_HDR_LEN + len));
}

// One tick at @p now, which can be long after the last one.
static void tick(embed_u32 now)
{
    const Units *const u = units();
    g_at = 0u;
    g_now = now;
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->open_args = (TickOpenArgs){.now_ms = g_now, .rand = draw()};
    Tick.open(u->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    while (phase_step(u->tick, Tick.drain))
    {
        // The head of the loop has each step.
    }
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    for (unsigned i = 0u; i < g_open; i++)
    {
        di->tcp_args.pcb = g_stream[i].pcb;
        for (Dispatch.tcp_deliver(u->dispatch); di->status == IDEMIP_OK; Dispatch.tcp_deliver(u->dispatch))
        {
            g_taken_segments++;
        }
    }
    while (phase_step(u->tick, Tick.service))
    {
        // The head of the loop has each step.
    }
    while (phase_step(u->tick, Tick.flush))
    {
        // The head of the loop has each step.
    }
    g_wired = 0u; // nobody answers a frame of the host
    g_logged = 0u;
    g_ticked = g_now;
}

static embed_u16 pinned(void)
{
    Dma.pinned(units()->link.dma);
    return IDEMIP_DMA_IO(units()->link.dma)->pinned;
}

static embed_u32 counted(IdemIpStatsCounter which)
{
    IDEMIP_STATS_IO(units()->stats)->ctr_args.id = which;
    Stats.read(units()->stats);
    return IDEMIP_STATS_IO(units()->stats)->value;
}

// --- each table ---------------------------------------------------------------------

// The octets behind the header of an option of a router: its type, its length in units of 8 octets, and its lifetime.
static embed_u8 *option(embed_u8 type, embed_u8 units8, embed_u32 lifetime_s)
{
    embed_u8 *const o = g_msg + g_msg_len;
    o[0] = type;
    o[1] = units8;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + 4u, .val = lifetime_s, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the sum, which is below the octets of one frame.
    g_msg_len = (embed_word)(g_msg_len + (units8 * 8u));
    return o + 8u;
}

// Each router has its own prefixes, server, name and NAT64 prefix.
static void routers_fill(void)
{
    const Units *const u = units();
    embed_u8 prefix_number = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_ND6_NUM_ROUTERS; i++)
    {
        advertisement(LIFE_S, 0u);
        embed_u8 put = 0u;
        while (put < 2u && prefix_number < IDEMIP_ND6_NUM_PREFIXES)
        {
            put++;
            Addr6 prefix = {0x20u, 0x01u, 0x0Du, 0xB8u};
            prefix[7] = ++prefix_number;
            option_prefix(prefix, PREFIX_LA, LIFE_S, LIFE_S);
        }
        embed_u8 *const server = option(IDEMIP_RDNSS_OPT_TYPE, 3u, LIFE_S);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = server, .src = station((embed_u8)(70u + i)),
                   .bytes = IDEMIP_IP6_ADDR_LEN);
#if IDEMIP_ENABLE_DNSSL
        embed_u8 *const name = option(IDEMIP_DNSSL_OPT_TYPE, 2u, LIFE_S);
        name[0] = 1u;
        name[1] = (embed_u8)('a' + i);
        name[2] = 2u;
        name[3] = 'e';
        name[4] = 'x';
#endif
#if IDEMIP_ENABLE_NAT64
        for (embed_u8 k = 0u; k < 2u; k++)
        {
            embed_u8 *const o = option(IDEMIP_NAT64_OPT_TYPE, IDEMIP_NAT64_OPT_LEN, 0u) - 8u;
            // RFC 8781 sec 4.1 has the lifetime in units of 8 seconds, with the code 0 for a prefix of 96 bits.
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + IDEMIP_NAT64_OPT_OFF_LIFETIME, .val = LIFE_S & ~7u,
                       .width = MMGR_ENDIAN_16);
            o[IDEMIP_NAT64_OPT_OFF_PREFIX] = 0x20u;
            o[IDEMIP_NAT64_OPT_OFF_PREFIX + 1u] = 0x01u;
            o[IDEMIP_NAT64_OPT_OFF_PREFIX + 7u] = (embed_u8)(0x64u + (2u * i) + k);
        }
#endif
        tell(station((embed_u8)(80u + i)), g_all_nodes);
        run_for(5u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(u->dispatch)->drop);
    }
    run_for(3000u); // each address has its test
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_RDNSS_SERVERS, IDEMIP_RDNSS_IO(u->near.rdnss)->servers);
#if IDEMIP_ENABLE_DNSSL
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_DNSSL_NAMES, IDEMIP_DNSSL_IO(u->near.dnssl)->names);
#endif
#if IDEMIP_ENABLE_NAT64
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_NAT64_PREFIXES, IDEMIP_NAT64_IO(u->near.nat64)->prefixes);
#endif
}

static unsigned addresses(void)
{
    NetifIo *const nf = IDEMIP_NETIF_IO(units()->netif);
    unsigned used = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_IP6_ADDRESSES; i++)
    {
        nf->addr6_args = (NetifAddr6Args){.slot = i, .index = 0u};
        NetifAddr6.get(units()->netif);
        used += (nf->status == IDEMIP_OK) ? 1u : 0u;
    }
    return used;
}

static unsigned neighbors(void)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(units()->near.nd);
    unsigned used = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_ND6_NUM_NEIGHBORS; i++)
    {
        nd->neighbor_args.index = i;
        Nd6Cache.neighbor_get(units()->near.nd);
        used += (nd->status == IDEMIP_OK) ? 1u : 0u;
    }
    return used;
}

// A question of a station makes a row for it. Then a datagram waits for each station that does not answer.
static void neighbors_fill(void)
{
    for (embed_u8 i = 0u; i < IDEMIP_ND6_NUM_NEIGHBORS; i++)
    {
        solicitation(g_own, g_mac[1]);
        tell(station((embed_u8)(FRIEND + i)), g_own);
        run_for(2u);
    }
    for (embed_u8 i = 0u; i < IDEMIP_OUTPUT_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, send_data(0u, station((embed_u8)(SILENT + i)), g_own));
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(IDEMIP_ND6_NUM_NEIGHBORS, neighbors(), "a neighbor has a free place");
}

static void groups_fill(void)
{
    Mld6Io *const table = IDEMIP_MLD6_IO(units()->mld);
    Addr6 group = {0xFFu, 0x0Eu, [14] = 7u};
    embed_u32 i = 0u;
    do
    {
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_MLD6_GROUPS, i);
        group[15] = (embed_u8)(++i);
        table->group_args = (Mld6GroupArgs){.group = group, .now_ms = g_now, .rand = draw(), .netif = 0u};
        Mld6.join(units()->mld);
    } while (table->status == IDEMIP_OK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, table->status);
}

static void streams_fill(void)
{
    const Units *const u = units();
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u->tcp.pcb);
    TcpOutIo *const out = IDEMIP_TCP_OUT_IO(u->tcp.out);
    g_at = 0u;
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        Stream *const s = &g_stream[i];
        tp->open_args.ip_version = 6u;
        TcpPcb.open(u->tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
        *s = (Stream){.pcb = tp->index, .rcv = PEER_ISS + 1u};
        g_open++;
        tp->addr.bind =
            (TcpPcbAddrArgs){.ip = g_own, .port = (embed_u16)(OUR_PORT + i), .index = s->pcb, .pin = idemip_pin(0u)};
        TcpPcb.bind(u->tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
        tp->addr.connect =
            (TcpPcbAddrArgs){.ip = station(FRIEND), .port = PEER_PORT, .index = s->pcb, .pin = idemip_pin(0u)};
        TcpPcb.connect(u->tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
        out->run_args = (TcpOutRunArgs){.pcb = s->pcb, .rcv_wnd = WINDOW, .now_ms = g_now};
        TcpOut.connect(u->tcp.out);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        tp->pcb_args.index = s->pcb;
        TcpPcb.load(u->tcp.pcb);
        s->snd = tp->vars.snd_nxt;
        segment(s, PEER_ISS, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, 0u);
        tick(g_now + 1u);
        tp->pcb_args.index = s->pcb;
        TcpPcb.load(u->tcp.pcb);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);
        for (embed_u32 k = 0u; k < IDEMIP_TCP_OOSEQ_SEGS; k++)
        {
            segment(s, s->rcv + (((2u * k) + 1u) * PIECE), IDEMIP_TCP_ACK, PIECE);
        }
        tick(g_now + 1u);
    }
    embed_u32 i = 0u;
    do
    {
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_TCP_SEGS, i);
        out->run_args = (TcpOutRunArgs){
            .data = g_data, .len = EMBED_SIZEOF(g_data), .pcb = g_stream[i % IDEMIP_TCP_PCBS].pcb, .now_ms = g_now};
        TcpOut.write(u->tcp.out);
        i++;
    } while (out->status == IDEMIP_OK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, out->status);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS), pinned());
}

// The datagrams that the table has a place for: its rows, or its parts where those are fewer.
#define DATAGRAMS                                                                                                      \
    ((IDEMIP_IP6_REASS_DATAGRAMS < IDEMIP_IP6_REASS_FRAGS) ? IDEMIP_IP6_REASS_DATAGRAMS : IDEMIP_IP6_REASS_FRAGS)

static void parts_fill(void)
{
    const embed_u16 before = pinned();
    for (embed_u32 i = 0u; i < IDEMIP_IP6_REASS_FRAGS; i++)
    {
        const embed_bool first = (embed_bool)(i < DATAGRAMS);
        const embed_u32 id = first ? i : DATAGRAMS - 1u;
        const embed_u32 at = first ? 0u : 16u * (i - DATAGRAMS + 1u);
        embed_u8 part[IDEMIP_IP6_FRAG_HDR_LEN + 8u] = {0u};
        // Explicit cast narrows an offset of the suite.
        idemip_ip6_frag_build(part, DATA, (embed_u16)at, EMBED_TRUE, id + 1u);
        arrives(station(FRIEND), IDEMIP_IP6_NH_FRAGMENT, part, EMBED_SIZEOF(part));
    }
    tick(g_now + 1u);
    TEST_ASSERT_EQUAL_UINT16(before + IDEMIP_IP6_REASS_FRAGS, pinned());
}

static void full_host_up(void)
{
    hosts_up(1u);
    const Units *const u = units();
    DispatchIo *const di = IDEMIP_DISPATCH_IO(u->dispatch);
    di->bind_args.ip6_reass = g_reass;
    Dispatch.bind(u->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->bind_args.ip6_reass = g_reass;
    Tick.bind(u->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    run_for(4000u);
    TEST_ASSERT_NOT_NULL(link_local(0u));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_own, .src = link_local(0u), .bytes = IDEMIP_IP6_ADDR_LEN);
}

// --- the case --------------------------------------------------------------------------

// RFC 8200 sec 4.5 has the timer of a datagram in parts, RFC 4861 sec 6.3.5 the one of a router and of a prefix, RFC
// 4862 sec 5.5.4 the one of an address, and RFC 8106 sec 6.2 the one of a server. None of them stops because another
// table has no place.
void test_one_tick_has_the_work_of_each_table(void)
{
    full_host_up();
    routers_fill();
    neighbors_fill();
    groups_fill();
    streams_fill();
    parts_fill();
    TEST_ASSERT_EQUAL_UINT_MESSAGE(IDEMIP_IP6_ADDRESSES, addresses(), "an address has a free place");

    const Units *const u = units();
    const embed_u32 again = counted(IDEMIP_STAT_TCP_RETRANS_SEGS);
    const embed_u32 failed = counted(IDEMIP_STAT_IP6_REASM_FAILS);
    const Stream *const last = &g_stream[IDEMIP_TCP_PCBS - 1u];
    segment(last, last->rcv, IDEMIP_TCP_ACK, PIECE);
    tick(g_now + (SLEEP_S * 1000u));

    TEST_ASSERT_EQUAL_UINT32_MESSAGE(DATAGRAMS, counted(IDEMIP_STAT_IP6_REASM_FAILS) - failed,
                                     "a datagram in parts goes on");
    TEST_ASSERT_GREATER_OR_EQUAL_UINT32_MESSAGE(IDEMIP_TCP_PCBS, counted(IDEMIP_STAT_TCP_RETRANS_SEGS) - again,
                                                "a connection did not send again");
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(u->tcp.pcb);
    tp->pcb_args.index = last->pcb;
    TcpPcb.load(u->tcp.pcb);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(last->rcv + (2u * PIECE), tp->vars.rcv_nxt, "the segment joins the one behind it");
    TEST_ASSERT_EQUAL_UINT(1u, g_taken_segments);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(1u, addresses(), "the address of a prefix that ended is there");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_RDNSS_IO(u->near.rdnss)->servers, "a server that ended is there");
#if IDEMIP_ENABLE_DNSSL
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DNSSL_IO(u->near.dnssl)->names);
#endif
#if IDEMIP_ENABLE_NAT64
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_NAT64_IO(u->near.nat64)->prefixes);
#endif
    // The host sleeps and wakes again, and no table keeps it awake.
    for (unsigned i = 0u; i < 200u; i++)
    {
        tick(g_now + 1000u);
    }
    Tick.wait(u->tick);
    TEST_ASSERT_NOT_EQUAL_UINT32(0u, IDEMIP_TICK_IO(u->tick)->until_ms);
}
