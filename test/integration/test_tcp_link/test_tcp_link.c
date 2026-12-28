/* SPDX-License-Identifier: AGPL-3.0-or-later */
/* SPDX-FileCopyrightText: 2026 Douglas Quigg (dstroy0) */

/**
 * @file test_tcp_link.c
 * @brief Two hosts and one TCP connection over a link that loses, repeats, delays and marks frames.
 *
 * Each host is a whole receive path, send path, TCP and tick. The suite moves frames, reads the clock and has the two
 * applications. It takes no decision of TCP. Each run has a seed, so a run that fails is one that comes again.
 */

#include "src/idemip_config.h"

#include "src/arp/arp.h"
#include "src/arp/arp_defines.h"
#include "src/arp/arp_table.h"
#include "src/checksum.h"
#include "src/common.h"
#include "src/core/dispatch.h"
#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/core/tick.h"
#include "src/ethernet/ethernet.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/vlan.h"
#include "src/icmp/icmp_in.h"
#include "src/idemip_owners.h"
#include "src/ip/flow6.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip4_ident.h"
#include "src/ip/ip4_route.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ip6_ident.h"
#include "src/ip/ip6_select.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"
#include "src/nd/nd6.h"
#include "src/netif/dma.h"
#include "src/netif/netif.h"
#include "src/pmtu/pmtu4.h"
#include "src/raw/raw_pcb.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_isn.h"
#include "src/tcp/tcp_out.h"
#include "src/tcp/tcp_pcb.h"
#include "test/support/borrows.h"
#include "test/support/phase_step.h"
#include "test/support/secret.h"
#include "test/support/text_fields.h"

#include "unity.h"

#define FRAME 704u
#define SLOTS 48u // the receive buffers of a host
#define WIRE 192u // the frames that the link holds
#define TOTAL 40000u
#define CLIENT 0u
#define SERVER 1u
#define CLIENT_PORT 40000u
#define SERVER_PORT 80u
#define START 5000u
#define LIMIT 900000u // the milliseconds that a run can take

// The frames under IP.
typedef struct
{
    embed_u8 *dma;
    embed_u8 *phy;
    embed_u8 *vlan;
} LinkUnits;

// The four units of a connection.
typedef struct
{
    embed_u8 *pcb;
    embed_u8 *in;
    embed_u8 *isn;
    embed_u8 *out;
} TcpUnits;

typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *arp;
    embed_u8 *ip4_addr;
    embed_u8 *ip4_route;
    embed_u8 *pmtu4;
    embed_u8 *icmp_in;
    embed_u8 *ip6_addr;
    embed_u8 *select6;
    embed_u8 *flow;
    embed_u8 *nd;
    embed_u8 *output;
    embed_u8 *raw;
    embed_u8 *dispatch;
    embed_u8 *tick;
#if IDEMIP_ENABLE_IP4_IDENT
    embed_u8 *ident4;
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    embed_u8 *ident6;
#endif
    LinkUnits link;
    TcpUnits conn;
} Units;

typedef struct
{
    Units u;
    embed_u8 slot[SLOTS][FRAME]; // two octets, then the frame
    embed_bool held[SLOTS];
    embed_u32 written; // octets that the application wrote
    embed_u32 got;     // octets that it received
    embed_u32 owed;    // octets that it did not take yet
    embed_u32 base;    // the sequence number of the first octet that comes
    embed_u32 whole;   // the millisecond at which it had each octet
    embed_u32 first;   // the millisecond at which it had the first one
    embed_u16 conn;
    embed_u8 events;
    embed_bool based; // base has its value
    embed_bool closed;
    embed_bool reset;
    embed_u32 slept; // the ticks before the end of a wait
} Host;

typedef struct
{
    embed_u8 bytes[FRAME];
    embed_word len;
    embed_u32 due;
    embed_u8 to;
    embed_bool used;
} Packet;

typedef struct
{
    embed_u32 seed;
    embed_u8 loss;    // of 100 frames
    embed_u8 repeats; // of 100 frames
    embed_u8 marks;   // of 100 frames with ECT, the ones that get CE
    embed_u8 delay;   // milliseconds
    embed_u8 jitter;  // milliseconds more at most
    embed_u8 refuse;  // the options that the client refuses
    embed_u16 hole;   // the link drops each longer IP packet, 0 for none
    embed_bool tells; // the link is a router, and it sends a Datagram Too Big for each packet that it drops
    embed_u16 window; // the receive window of each host
    embed_bool ecn;
    embed_bool nodelay;
    embed_bool slow; // the applications take their data late
    embed_bool both; // the server sends too
    embed_bool fast; // both ends use Fast Open
    embed_bool met;  // the client has a cookie of the server
    embed_bool lost; // the cookie is one that the server does not take
} Run;

static Host g_host[2];
static Packet g_wire[WIRE];
static embed_u8 g_text[TOTAL];
static embed_u32 g_claims[2]; // the transmit buffers that each host took
static embed_u8 g_scratch[IDEMIP_ETH_FRAME_MAX];
static embed_u8 g_at; // the host whose code runs now
static embed_u32 g_now;
static embed_u32 g_until; // the shorter wait of the two hosts
static embed_u32 g_random;
static const Run *g_run;

ParsMemoriaeInternae(rx_bufs, IDEMIP_RX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(client_tx, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(server_tx, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);

static const embed_u8 g_mac[2][IDEMIP_MAC_LEN] = {{0x02, 0, 0, 0, 0, 0x0A}, {0x02, 0, 0, 0, 0, 0x0B}};
// RFC 5737 has this network for documentation.
static const embed_u8 g_ip[2][IDEMIP_TCP_PCB_ADDR_BYTES] = {{192u, 0u, 2u, 1u}, {192u, 0u, 2u, 129u}};

// xorshift, with the seed of the run
static embed_u32 draw(embed_u32 below)
{
    g_random ^= g_random << 13;
    g_random ^= g_random >> 17;
    g_random ^= g_random << 5;
    return g_random % below;
}

// --- the link ----------------------------------------------------------------------

static void mark_ce(embed_u8 *frame)
{
    embed_u8 *const ip = frame + IDEMIP_ETH_HDR_LEN;
    const embed_u8 codepoint = (embed_u8)(ip[1] & IDEMIP_ECN_MASK);
    if (codepoint != IDEMIP_ECN_ECT0 && codepoint != IDEMIP_ECN_ECT1)
    {
        return;
    }
    ip[1] |= (embed_u8)IDEMIP_ECN_CE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + IDEMIP_IP4_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + IDEMIP_IP4_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(0u, ip, idemip_ip4_hdr_len(ip))), .width = MMGR_ENDIAN_16);
}

// With a mask of 25 bits each host has a network of its own, and the link is the gateway of each one.
#define HALF_NET 0xFFFFFF80u

static embed_u32 gateway_of(embed_u8 at)
{
    // Explicit cast narrows the read to its width.
    return ((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_ip[at], .width = MMGR_ENDIAN_32) &
            HALF_NET) |
           0x7Eu;
}

static void put_on_wire(const embed_u8 *frame, embed_word len);

// RFC 1191 sec 4: the Datagram Too Big of the packet in @p frame, with the MTU of the next hop in it. It has the header
// and the first eight octets of the packet (RFC 792).
static void tell_too_big(const embed_u8 *frame)
{
    embed_u8 reply[IDEMIP_ETH_HDR_LEN + 20u + 8u + 28u] = {0u};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = reply, .src = g_mac[g_at], .bytes = IDEMIP_MAC_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = reply + IDEMIP_MAC_LEN, .src = g_mac[1u - g_at], .bytes = IDEMIP_MAC_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = reply + (2u * IDEMIP_MAC_LEN),
               .val = (embed_u16)IDEMIP_ETHERTYPE_IPV4, .width = MMGR_ENDIAN_16);
    embed_u8 *const ip = reply + IDEMIP_ETH_HDR_LEN;
    ip[0] = 0x45u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + 2u, .val = 20u + 8u + 28u, .width = MMGR_ENDIAN_16);
    ip[8] = 64u;
    ip[9] = IDEMIP_IP4_PROTO_ICMP;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + 12u, .val = gateway_of(g_at), .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = ip + 16u, .src = g_ip[g_at], .bytes = 4u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + IDEMIP_IP4_OFF_CKSUM, .val = idemip_cksum(ip, 20u),
               .width = MMGR_ENDIAN_16);
    embed_u8 *const message = ip + 20u;
    message[0] = 3u;
    message[1] = 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 6u, .val = g_run->hole, .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = message + 8u, .src = frame + IDEMIP_ETH_HDR_LEN, .bytes = 28u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = message + 2u, .val = idemip_cksum(message, 8u + 28u),
               .width = MMGR_ENDIAN_16);
    g_at = (embed_u8)(1u - g_at); // it comes from the other end of the link
    put_on_wire(reply, EMBED_SIZEOF(reply));
    g_at = (embed_u8)(1u - g_at);
}

static void put_on_wire(const embed_u8 *frame, embed_word len)
{
    TEST_ASSERT_LESS_OR_EQUAL_UINT(FRAME - 2u, len);
    if (g_run->hole != 0u && len > (embed_word)IDEMIP_ETH_HDR_LEN + g_run->hole)
    {
        if (g_run->tells)
        {
            tell_too_big(frame);
        }
        return;
    }
    for (unsigned i = 0u; i < WIRE; i++)
    {
        Packet *const p = &g_wire[i];
        if (p->used)
        {
            continue;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = p->bytes, .src = frame, .bytes = len);
        p->len = len;
        p->due = g_now + g_run->delay + ((g_run->jitter != 0u) ? draw(g_run->jitter + 1u) : 0u);
        p->to = (embed_u8)(1u - g_at);
        p->used = EMBED_TRUE;
        if (draw(100u) < g_run->marks)
        {
            mark_ce(p->bytes);
        }
        return;
    }
    // The link is full, and it drops the frame.
}

// The time to the next arrival, or @p until where that is sooner.
static embed_u32 wire_until(embed_u32 until)
{
    for (unsigned i = 0u; i < WIRE; i++)
    {
        until = g_wire[i].used ? ms.sooner(until, g_now, g_wire[i].due) : until;
    }
    return until;
}

static embed_u8 *tx_region(void)
{
    return (g_at == CLIENT) ? mmgr_pars_storage_client_tx : mmgr_pars_storage_server_tx;
}
// The buffer of the ring at @p claim.
static embed_u8 *tx_buffer(embed_u32 claim)
{
    return tx_region() + ((embed_word)(claim & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}
static embed_u8 *tx_claim(embed_word len)
{
    TEST_ASSERT_LESS_OR_EQUAL_UINT(IDEMIP_DMA_BUF_STRIDE, len);
    embed_u8 *const buffer = tx_buffer(g_claims[g_at]);
    g_claims[g_at]++;
    return buffer;
}
static embed_bool tx_commit(embed_word len)
{
    const embed_u8 *const frame = tx_buffer(g_claims[g_at] - 1u);
    if (draw(100u) >= g_run->loss)
    {
        put_on_wire(frame, len);
    }
    if (draw(100u) < g_run->repeats)
    {
        put_on_wire(frame, len);
    }
    return EMBED_TRUE;
}
static IdemIpPhyLink fake_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static const embed_u8 *fake_mac(void)
{
    return g_mac[g_at];
}
static embed_word no_rx_claim(const embed_u8 **frame)
{
    (void)frame;
    return 0u;
}
static void fake_rx_open(void)
{
    // The suite gives each frame to dispatch itself.
}
static void fake_rx_release(const embed_u8 *frame)
{
    (void)frame;
}
static void fake_cache(const void *at, embed_word len)
{
    (void)at;
    (void)len;
}
static embed_bool fake_mdio_read(embed_u8 addr, embed_u8 reg, embed_u16 *out)
{
    (void)addr;
    (void)reg;
    *out = 0u;
    return EMBED_TRUE;
}
static embed_bool fake_mdio_write(embed_u8 addr, embed_u8 reg, embed_u16 val)
{
    (void)addr;
    (void)reg;
    (void)val;
    return EMBED_TRUE;
}
static const IdemIpPhyDriver g_drv = {.link = fake_link,
                                      .mac = fake_mac,
                                      .rx_claim = no_rx_claim,
                                      .rx_open = fake_rx_open,
                                      .rx_release = fake_rx_release,
                                      .tx_claim = tx_claim,
                                      .tx_commit = tx_commit,
                                      .cache_invalidate = fake_cache,
                                      .cache_clean = fake_cache,
                                      .mdio_read = fake_mdio_read,
                                      .mdio_write = fake_mdio_write};

// --- a host --------------------------------------------------------------------------

static void borrow_all(Units *u)
{
    idemip_test_borrow(&u->stats, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&u->netif, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&u->arp, IDEMIP_ARP_BORROW, idemip_owner_arp);
    idemip_test_borrow(&u->ip4_addr, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&u->ip4_route, IDEMIP_IP4_ROUTE_BORROW, idemip_owner_ip4_route);
    idemip_test_borrow(&u->pmtu4, IDEMIP_PMTU4_BORROW, idemip_owner_pmtu4);
    idemip_test_borrow(&u->icmp_in, IDEMIP_ICMP_IN_BORROW, idemip_owner_icmp_in);
    idemip_test_borrow(&u->ip6_addr, IDEMIP_IP6_ADDR_BORROW, idemip_owner_ip6_addr);
    idemip_test_borrow(&u->select6, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&u->flow, IDEMIP_FLOW6_BORROW, idemip_owner_flow6);
    idemip_test_borrow(&u->nd, IDEMIP_ND6_BORROW, idemip_owner_nd6);
    idemip_test_borrow(&u->link.dma, IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&u->link.phy, IDEMIP_PHY_BORROW, idemip_owner_phy);
    idemip_test_borrow(&u->output, IDEMIP_OUTPUT_BORROW, idemip_owner_output);
    idemip_test_borrow(&u->raw, IDEMIP_RAW_PCB_BORROW, idemip_owner_raw_pcb);
    idemip_test_borrow(&u->link.vlan, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&u->conn.pcb, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&u->conn.in, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&u->conn.isn, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    idemip_test_borrow(&u->dispatch, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&u->tick, IDEMIP_TICK_BORROW, idemip_owner_tick);
    idemip_test_borrow(&u->conn.out, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
#if IDEMIP_ENABLE_IP4_IDENT
    idemip_test_borrow(&u->ident4, IDEMIP_IP4_IDENT_BORROW, idemip_owner_ip4_ident);
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    idemip_test_borrow(&u->ident6, IDEMIP_IP6_IDENT_BORROW, idemip_owner_ip6_ident);
#endif
}

static void ip_up(const Units *u)
{
    static const embed_u8 key[64] = {4u, 5u, 6u};
    Stats.clear(u->stats);
    Netif.clear(u->netif);
    ArpTable.clear(u->arp);
    Ip4Addr.clear(u->ip4_addr);
    Ip4Route.clear(u->ip4_route);
    Pmtu4.clear(u->pmtu4);
    IcmpIn.clear(u->icmp_in);
    Ip6Addr.clear(u->ip6_addr);
    Ip6Select.clear(u->select6);
    Flow6.clear(u->flow);
    IDEMIP_FLOW6_IO(u->flow)->seed_args.key = key;
    Flow6.seed(u->flow);
    Nd6.clear(u->nd);
    Output.clear(u->output);
    OutputIo *const out = IDEMIP_OUTPUT_IO(u->output);
    out->bind_args = (OutputBindArgs){.stats = u->stats,
                                      .netif = u->netif,
                                      .arp = u->arp,
                                      .ip4_addr = u->ip4_addr,
                                      .ip4_route = u->ip4_route,
                                      .pmtu4 = u->pmtu4,
                                      .ip6_select = u->select6,
                                      .flow6 = u->flow};
#if IDEMIP_ENABLE_IP4_IDENT
    IDEMIP_IP4_IDENT_IO(u->ident4)->key = key;
    Ip4Ident.clear(u->ident4);
    out->bind_args.ip4_ident = u->ident4;
#endif
#if IDEMIP_ENABLE_IP6_IDENT
    Ip6Ident.clear(u->ident6);
    IDEMIP_IP6_IDENT_IO(u->ident6)->key = key;
    Ip6Ident.seed(u->ident6);
    out->bind_args.ip6_ident = u->ident6;
#endif
    Output.bind(u->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    Dma.clear(u->link.dma);
    IDEMIP_DMA_IO(u->link.dma)->bind_args =
        (DmaBindArgs){.drv = &g_drv, .rx_base = mmgr_pars_storage_rx_bufs, .tx_base = tx_region()};
    Dma.bind(u->link.dma);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(u->link.dma)->status);
    NetifIo *const nf = IDEMIP_NETIF_IO(u->netif);
    nf->bind_args = (NetifBindArgs){.phy = u->link.phy, .hwaddr = g_mac[g_at], .mtu = 1500u, .index = 0u};
    Netif.bind(u->netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    nf->if_args.index = 0u;
    nf->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP);
    nf->if_args.clear = 0u;
    Netif.set_flags(u->netif);
    // Explicit cast narrows the read to its width.
    nf->addr4_args = (NetifAddr4Args){
        .addr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_ip[g_at], .width = MMGR_ENDIAN_32),
        .netmask = g_run->tells ? HALF_NET : 0xFFFFFF00u,
        .gw = g_run->tells ? gateway_of(g_at) : 0u,
        .index = 0u};
    Netif.set_addr4(u->netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nf->status);
    out->if_args = (OutputIfArgs){.dma = u->link.dma, .nd6 = u->nd, .index = 0u};
    Output.if_bind(u->output);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    IDEMIP_ARP_IO(u->arp)->now_ms = g_now;
    IDEMIP_ARP_IO(u->arp)->add_args =
        // Explicit cast narrows the read to its width.
        (ArpAddArgs){.spa = g_run->tells ? gateway_of(g_at)
                                         : (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_ip[1u - g_at],
                                                                 .width = MMGR_ENDIAN_32),
                     .sha = g_mac[1u - g_at],
                     .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4};
    ArpTable.add(u->arp);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(u->arp)->status);
}

static void tcp_up(const Units *u)
{
    static const embed_u8 secret[2][IDEMIP_TCP_ISN_SECRET_BYTES] = {{1u, 2u}, {3u, 4u}};
    TcpPcb.clear(u->conn.pcb);
    TcpIn.clear(u->conn.in);
    TcpIsn.reset(u->conn.isn);
    IDEMIP_TCP_ISN_IO(u->conn.isn)->seed_args = (TcpIsnSeedArgs){
        .key = secret[g_at], .key_len = EMBED_SIZEOF(secret[0]), .base = g_random}; // the ISS can be near a wrap
    TcpIsn.seed(u->conn.isn);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_ISN_IO(u->conn.isn)->status);
    TcpOut.clear(u->conn.out);
    TcpOutIo *const out = IDEMIP_TCP_OUT_IO(u->conn.out);
    out->bind_args = (TcpOutBindArgs){
        .stats = u->stats, .netif = u->netif, .output = u->output, .tcp_pcb = u->conn.pcb, .tcp_isn = u->conn.isn};
    TcpOut.bind(u->conn.out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
    RawPcb.clear(u->raw);
    Vlan.clear(u->link.vlan);
    Dispatch.clear(u->dispatch);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(u->dispatch);
    io->bind_args = (DispatchBindArgs){.stats = u->stats,
                                       .netif = u->netif,
                                       .arp = u->arp,
                                       .ip4_addr = u->ip4_addr,
                                       .icmp_in = u->icmp_in,
                                       .ip6_addr = u->ip6_addr,
                                       .raw_pcb = u->raw,
                                       .vlan = u->link.vlan,
                                       .output = u->output,
                                       .tcp.pcb = u->conn.pcb,
                                       .tcp.in = u->conn.in,
                                       .tcp.isn = u->conn.isn,
                                       .tcp.out = u->conn.out};
    Dispatch.bind(u->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    io->if_args = (DispatchIfArgs){.index = 0u}; // the queue holds a frame of no ring
    Dispatch.if_bind(u->dispatch);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    Tick.clear(u->tick);
    TickIo *const ti = IDEMIP_TICK_IO(u->tick);
    ti->bind_args = (TickBindArgs){
        .dispatch = u->dispatch, .stats = u->stats, .output = u->output, .tcp_out = u->conn.out, .netif = u->netif};
    Tick.bind(u->tick);
    ti->if_args = (TickIfArgs){
        .dma = u->link.dma, .nd6 = u->nd, .out = g_scratch, .out_cap = EMBED_SIZEOF(g_scratch), .index = 0u};
    Tick.if_bind(u->tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
}

static TcpPcbIo *load(const Host *h)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(h->u.conn.pcb);
    tp->pcb_args.index = h->conn;
    TcpPcb.load(h->u.conn.pcb);
    return tp;
}

// --- the applications ------------------------------------------------------------------

// The octets of the stream at @p seq are the ones that the peer wrote there, each one time.
static void application_reads(Host *h, const embed_u8 *text, embed_u32 seq, embed_u16 len)
{
    const embed_u32 offset = seq - h->base;
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(h->got, offset, "an octet came twice, or one is missing");
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(TOTAL, offset + len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_text + offset, text, len, "the data changed on the way");
    h->first = (h->got == 0u) ? g_now : h->first;
    h->got += len;
    h->whole = (h->got == TOTAL) ? g_now : 0u;
    h->owed += len;
}

static void application_runs(Host *h)
{
    if (h->conn == IDEMIP_TCP_PCB_NONE)
    {
        return;
    }
    TcpOutIo *const out = IDEMIP_TCP_OUT_IO(h->u.conn.out);
    // RFC 9293 sec 3.10.3 has an error for a RECEIVE in CLOSED. The octets are with the application already.
    if (h->owed != 0u && load(h)->state != IDEMIP_TCP_STATE_CLOSED && (!g_run->slow || draw(40u) == 0u))
    {
        const embed_u32 most = (h->owed < 0xFFFFu) ? h->owed : 0xFFFFu;
        out->run_args = (TcpOutRunArgs){.pcb = h->conn, .len = (embed_u16)most, .now_ms = g_now};
        TcpOut.taken(h->u.conn.out);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        h->owed -= most;
    }
    const embed_u32 total = (g_at == CLIENT || g_run->both) ? TOTAL : 0u;
    while (h->written < total)
    {
        const embed_u32 left = total - h->written;
        const embed_u32 size = 1u + draw(2000u);
        out->run_args = (TcpOutRunArgs){.data = g_text + h->written,
                                        .len = (embed_u16)((size < left) ? size : left),
                                        .pcb = h->conn,
                                        .now_ms = g_now};
        TcpOut.write(h->u.conn.out);
        if (out->status == IDEMIP_BUSY)
        {
            break;
        }
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, out->status, "a write is refused");
        h->written += (size < left) ? size : left;
    }
    // The client closes after its last write. The server closes when the client has.
    const IdemIpTcpState state = load(h)->state;
    const embed_bool ready =
        (embed_bool)(h->written == total && !h->closed && (g_at == CLIENT || state == IDEMIP_TCP_STATE_CLOSE_WAIT));
    if (ready)
    {
        out->run_args = (TcpOutRunArgs){.pcb = h->conn, .now_ms = g_now};
        TcpOut.close(h->u.conn.out);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
        h->closed = EMBED_TRUE;
    }
}

// --- the steps of a host -----------------------------------------------------------------

static void take_frame(Host *h, const Packet *p)
{
    unsigned slot = 0u;
    while (slot < SLOTS && h->held[slot])
    {
        slot++;
    }
    TEST_ASSERT_LESS_THAN_UINT_MESSAGE(SLOTS, slot, "a receive buffer did not come back");
    embed_u8 *const frame = h->slot[slot] + 2;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame, .src = p->bytes, .bytes = p->len);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(h->u.dispatch);
    io->input_args = (DispatchInputArgs){.frame = frame,
                                         .len = p->len,
                                         .out = g_scratch,
                                         .out_cap = EMBED_SIZEOF(g_scratch),
                                         .now_ms = g_now,
                                         .desc = (embed_u16)slot,
                                         .netif = 0u};
    Dispatch.input(h->u.dispatch);
    h->held[slot] = (embed_bool)((io->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, io->tcp_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_RST),
                                    "a segment stayed with the caller");
    if (io->pcb_kind != IDEMIP_DISPATCH_PCB_TCP)
    {
        return;
    }
    // The send path has the SACK option of the segment, and the segment that it repeats (RFC 2883).
    const TcpInIo *const ti = IDEMIP_TCP_IN_IO(h->u.conn.in);
    const TcpOutRunArgs *const given = &IDEMIP_TCP_OUT_IO(h->u.conn.out)->run_args;
    TEST_ASSERT_EQUAL_HEX32(ti->res.dsack_left, given->dsack_left);
    TEST_ASSERT_EQUAL_HEX32(ti->res.dsack_right, given->dsack_right);
    TEST_ASSERT_EQUAL((ti->opts.present & IDEMIP_TCP_IN_OPT_SACK) != 0u, given->sack);
    if (h->conn == IDEMIP_TCP_PCB_NONE)
    {
        h->conn = io->pcb;
    }
    h->reset = (embed_bool)(h->reset || (io->tcp_act & (IDEMIP_TCP_IN_ACT_RESET | IDEMIP_TCP_IN_ACT_REFUSED)) != 0u);
    if (!h->based && load(h)->state >= IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        h->base = load(h)->vars.irs + 1u; // an ACK can come before the SYN of the peer, and it has no IRS
        h->based = EMBED_TRUE;
    }
    if ((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u)
    {
        application_reads(h, frame + io->text_off, io->text_seq, io->text_len);
    }
    io->tcp_args.pcb = h->conn;
    for (Dispatch.tcp_deliver(h->u.dispatch); io->status == IDEMIP_OK; Dispatch.tcp_deliver(h->u.dispatch))
    {
        if ((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u)
        {
            application_reads(h, h->slot[io->desc] + 2 + io->text_off, io->text_seq, io->text_len);
        }
        h->held[io->desc] = EMBED_FALSE;
    }
}

// The wait says when the next tick has work. So a tick before then runs no step and sends no frame, and a host that
// sleeps for the wait misses nothing. A wait of zero with no work is a host that does not sleep.
static void run_tick(Host *h)
{
    TickIo *const ti = IDEMIP_TICK_IO(h->u.tick);
    ti->open_args = (TickOpenArgs){.now_ms = g_now};
    Tick.wait(h->u.tick);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    const embed_u32 until = ti->until_ms;
    const embed_u32 claims = g_claims[g_at];
    Tick.open(h->u.tick);
    while (phase_step(h->u.tick, Tick.drain))
    {
        // The head of the loop has each step.
    }
    unsigned steps = 0u;
    while (phase_step(h->u.tick, Tick.service))
    {
        h->events |= ti->tcp_events;
        steps++;
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(1000u, steps, "a timer runs without an end");
    }
    while (phase_step(h->u.tick, Tick.flush))
    {
        steps++;
    }
    const embed_bool worked = (embed_bool)(steps != 0u || g_claims[g_at] != claims);
    TEST_ASSERT_FALSE_MESSAGE(until != 0u && worked, "the tick had work before the wait ended");
    TEST_ASSERT_FALSE_MESSAGE(until == 0u && !worked && g_now != START, "the wait ended and the tick had no work");
    h->slept += (until != 0u) ? 1u : 0u;
    Tick.wait(h->u.tick);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, ti->until_ms, "a tick has just run");
    g_until = (ti->until_ms < g_until) ? ti->until_ms : g_until;
}

static void step(embed_u8 at)
{
    Host *const h = &g_host[at];
    g_at = at;
    for (unsigned i = 0u; i < WIRE; i++)
    {
        // Explicit cast reads a distance on the clock as signed.
        if (g_wire[i].used && g_wire[i].to == at && (embed_i32)(g_now - g_wire[i].due) >= 0)
        {
            g_wire[i].used = EMBED_FALSE;
            take_frame(h, &g_wire[i]);
        }
    }
    application_runs(h);
    run_tick(h);
}

static embed_bool is_over(const Host *h)
{
    return (embed_bool)(h->conn != IDEMIP_TCP_PCB_NONE && load(h)->state == IDEMIP_TCP_STATE_CLOSED);
}

// RFC 7413 sec 4.1.3: the cookie that the client got from the server on an earlier connection.
static void meet(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(g_host[SERVER].u.conn.isn);
    isn->gen_args = (TcpIsnGenArgs){.local_ip = g_ip[SERVER],
                                    .remote_ip = g_ip[CLIENT],
                                    .now_ms = g_now,
                                    .local_port = SERVER_PORT,
                                    .remote_port = CLIENT_PORT,
                                    .ip_version = 4u};
    TcpIsn.fastopen_cookie(g_host[SERVER].u.conn.isn);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, isn->status);
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(g_host[CLIENT].u.conn.pcb);
    TcpPcbFastOpenArgs *const path = &tp->cookie.args;
    *path = (TcpPcbFastOpenArgs){.local_ip = g_ip[CLIENT],
                                 .remote_ip = g_ip[SERVER],
                                 .now_ms = g_now,
                                 .remote_port = SERVER_PORT,
                                 .mss = 1460u,
                                 .ip_version = 4u,
                                 .cookie_len = isn->fastopen_args.cookie_len};
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = path->cookie, .src = isn->fastopen_args.cookie, .bytes = path->cookie_len);
    path->cookie[0] ^= g_run->lost ? 1u : 0u;
    TcpFastopen.put(g_host[CLIENT].u.conn.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
#endif
}

static void open_both(void)
{
    Host *const server = &g_host[SERVER];
    Host *const client = &g_host[CLIENT];
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(server->u.conn.pcb);
    tp->listen_args = (TcpPcbListenArgs){.ip = g_ip[SERVER],
                                         .port = SERVER_PORT,
                                         .backlog = 1u,
                                         .ip_version = 4u,
                                         .rcv_wnd = g_run->window,
#if IDEMIP_ENABLE_TCP_FASTOPEN
                                         .fastopen = g_run->fast,
#endif
                                         .ecn = g_run->ecn};
    TcpPcb.listen(server->u.conn.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    g_at = CLIENT;
    tp = IDEMIP_TCP_PCB_IO(client->u.conn.pcb);
    tp->open_args.ip_version = 4u;
    TcpPcb.open(client->u.conn.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    client->conn = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.ip = g_ip[CLIENT], .port = CLIENT_PORT, .index = client->conn};
    TcpPcb.bind(client->u.conn.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->addr.connect = (TcpPcbAddrArgs){.ip = g_ip[SERVER], .port = SERVER_PORT, .index = client->conn};
    TcpPcb.connect(client->u.conn.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->opt_args = (TcpPcbOptArgs){
        .index = client->conn, .ttl = 64u, .refuse = g_run->refuse, .ecn = g_run->ecn, .nodelay = g_run->nodelay};
    TcpPcb.opt(client->u.conn.pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TcpOutIo *const out = IDEMIP_TCP_OUT_IO(client->u.conn.out);
    out->run_args = (TcpOutRunArgs){.pcb = client->conn, .rcv_wnd = g_run->window, .now_ms = g_now};
    if (g_run->met)
    {
        meet();
    }
    if (g_run->fast)
    {
        client->written = 1000u;
        out->run_args.fastopen = EMBED_TRUE;
        out->run_args.data = g_text;
        out->run_args.len = 1000u;
    }
    TcpOut.connect(client->u.conn.out);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OUTPUT_ERR_NONE, IDEMIP_OUTPUT_IO(client->u.output)->error, "no path");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out->status);
}

// The timer of RFC 8985, which a build with no RACK does not have.
static embed_u32 rack_timer(const TcpPcbCtl *ctl)
{
#if IDEMIP_ENABLE_TCP_RACK
    return ctl->rack_deadline;
#else
    (void)ctl;
    return IDEMIP_TCP_TIMER_OFF;
#endif
}

// Where each host is, for a run that does not end.
static void report(const Run *r)
{
    char line[320];
    for (embed_u8 at = 0u; at < 2u; at++)
    {
        const Host *const h = &g_host[at];
        const TcpPcbIo *const tp = load(h);
        const IdemIpTcpVars *const v = &tp->vars;
        (void)TEXT_BUILD(
            line,
            TEXT_SPEC(TEXT_LIT("seed "), MMGR_U32, TEXT_LIT(" host "), MMGR_U32, TEXT_LIT(" state "), MMGR_U32,
                      TEXT_LIT(" wrote "), MMGR_U32, TEXT_LIT(" got "), MMGR_U32, TEXT_LIT(" owed "), MMGR_U32,
                      TEXT_LIT(" una "), MMGR_U32, TEXT_LIT(" nxt "), MMGR_U32, TEXT_LIT(" wnd "), MMGR_U32,
                      TEXT_LIT(" rcv "), MMGR_U32, TEXT_LIT(" cwnd "), MMGR_U32, TEXT_LIT(" tx "), TEXT_HEX(1u),
                      TEXT_LIT(" flags "), TEXT_HEX(1u), TEXT_LIT(" rtx "), MMGR_U32, TEXT_LIT(" rack "), MMGR_U32,
                      TEXT_LIT(" persist "), MMGR_U32, TEXT_LIT(" ack "), MMGR_U32, TEXT_LIT(" now "), MMGR_U32),
            MMGR_VU32((embed_u32)(r->seed)), MMGR_VU32((embed_u32)(at)), MMGR_VU32((embed_u32)(tp->state)),
            MMGR_VU32((embed_u32)(h->written)), MMGR_VU32((embed_u32)(h->got)), MMGR_VU32((embed_u32)(h->owed)),
            MMGR_VU32((embed_u32)(v->snd_una - v->iss)), MMGR_VU32((embed_u32)(v->snd_nxt - v->iss)),
            MMGR_VU32((embed_u32)(v->snd_wnd)), MMGR_VU32((embed_u32)(v->rcv_wnd)),
            MMGR_VU32((embed_u32)(tp->ctl.cwnd)), MMGR_VHEX((embed_u64)(tp->ctl.tx)),
            MMGR_VHEX((embed_u64)(tp->ctl.flags)), MMGR_VU32((embed_u32)(tp->ctl.rtx_deadline)),
            MMGR_VU32((embed_u32)(rack_timer(&tp->ctl))), MMGR_VU32((embed_u32)(tp->ctl.persist_deadline)),
            MMGR_VU32((embed_u32)(tp->ctl.ack_deadline)), MMGR_VU32((embed_u32)(g_now)));
        TEST_MESSAGE(line);
    }
}

// One connection from its SYN to its two ends.
static void run(const Run *r)
{
    g_run = r;
    g_random = r->seed;
    g_now = START;
    for (unsigned i = 0u; i < WIRE; i++)
    {
        g_wire[i].used = EMBED_FALSE;
    }
    for (embed_u8 at = 0u; at < 2u; at++)
    {
        Host *const h = &g_host[at];
        g_at = at;
        g_claims[at] = 0u;
        const Units units = h->u;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = h, .val = 0, .bytes = EMBED_SIZEOF(*h));
        h->u = units;
        h->conn = IDEMIP_TCP_PCB_NONE;
        borrow_all(&h->u);
        ip_up(&h->u);
        tcp_up(&h->u);
    }
    open_both();
    // The clock goes from one event to the next one: an arrival, or the end of a wait. A wait that misses work leaves
    // the connection at a stop. A slow reader draws at each millisecond.
    while (!(is_over(&g_host[CLIENT]) && is_over(&g_host[SERVER])))
    {
        if (g_now >= START + LIMIT)
        {
            report(r);
            TEST_FAIL_MESSAGE("the connection does not end");
        }
        g_until = r->slow ? 1u : LIMIT;
        step(CLIENT);
        step(SERVER);
        const embed_u32 until = wire_until(g_until);
        g_now += (until != 0u) ? until : 1u;
    }
    for (embed_u8 at = 0u; at < 2u; at++)
    {
        const Host *const h = &g_host[at];
        const embed_u32 other = (at == SERVER || r->both) ? TOTAL : 0u;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(other, h->got, "the stream is not whole");
        TEST_ASSERT_FALSE_MESSAGE(h->reset, "a reset came");
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, h->events & IDEMIP_TCP_OUT_EV_TIMEOUT, "a timer ended the connection");
        const TcpPcbIo *const tp = load(h);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, tp->info.unsent, "the queue is not empty");
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, tp->info.ooseq, "a frame is held yet");
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, tp->ctl.rtx_deadline);
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, rack_timer(&tp->ctl));
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, tp->ctl.persist_deadline);
        TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(0u, h->slept, "the host never slept");
    }
}

void setUp(void)
{
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_text); i++)
    {
        // Explicit cast narrows a pattern that differs between two octets that are near.
        g_text[i] = (embed_u8)((i * 31u) ^ (i >> 7));
    }
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the runs ------------------------------------------------------------------------------

// MemorySanitizer makes each run many times as long, and it needs each path one time.
#if SECRET_FOLLOWED
#define SEEDS 1u
#else
#define SEEDS 12u
#endif

// The run @p r with each seed.
static void run_seeds(Run r)
{
    for (embed_u32 i = 1u; i <= SEEDS; i++)
    {
        r.seed = i * 2654435761u;
        run(&r);
    }
}

void test_a_link_with_no_fault(void)
{
    run_seeds((Run){.delay = 5u, .window = 0xFFFFu, .both = EMBED_TRUE});
}

void test_a_link_that_loses(void)
{
    run_seeds((Run){.delay = 20u, .loss = 5u, .window = 0xFFFFu, .both = EMBED_TRUE});
}

void test_a_link_that_reorders_and_repeats(void)
{
    run_seeds((Run){.delay = 5u, .jitter = 30u, .repeats = 10u, .window = 0xFFFFu, .both = EMBED_TRUE});
}

void test_a_bad_link(void)
{
    run_seeds((Run){.delay = 10u, .jitter = 40u, .repeats = 10u, .loss = 15u, .window = 0xFFFFu, .both = EMBED_TRUE});
}

// RFC 5681 and RFC 6582 alone: no SACK, no timestamps, no window scale.
void test_a_bad_link_with_no_option(void)
{
    run_seeds((Run){.delay = 10u,
                    .jitter = 10u,
                    .repeats = 5u,
                    .loss = 10u,
                    .refuse = IDEMIP_TCP_REFUSE_WS | IDEMIP_TCP_REFUSE_TS | IDEMIP_TCP_REFUSE_SACK,
                    .window = 0xFFFFu,
                    .both = EMBED_TRUE});
}

// The window shuts again and again, and probes and window updates get lost too.
void test_a_slow_reader(void)
{
    run_seeds((Run){.delay = 5u, .loss = 5u, .window = 3000u, .slow = EMBED_TRUE, .both = EMBED_TRUE});
}

void test_marks_of_congestion(void)
{
    run_seeds((Run){.delay = 10u, .marks = 10u, .loss = 2u, .window = 0xFFFFu, .ecn = EMBED_TRUE, .both = EMBED_TRUE});
}

// RFC 4821 sec 7.7: the path takes 400 octets, and no ICMP message says so. The search finds a size below that.
void test_a_black_hole(void)
{
    run_seeds((Run){.delay = 10u, .hole = 400u, .window = 0xFFFFu});
    TEST_ASSERT_LESS_OR_EQUAL_UINT16(400u, load(&g_host[CLIENT])->ctl.eff_pmtu);
    TEST_ASSERT_GREATER_THAN_UINT16(300u, load(&g_host[CLIENT])->ctl.eff_pmtu);
}

// RFC 1191 sec 6.4: a router names the size of its next hop, and the segments go again with that size at once. No
// retransmission timer ends on the way, whose first one is a second long.
void test_a_router_that_names_its_mtu(void)
{
#if IDEMIP_ENABLE_TCP_ICMP
    static const embed_u8 refuse[2] = {0u, IDEMIP_TCP_REFUSE_SACK};
    for (unsigned i = 0u; i < 2u; i++)
    {
        for (embed_u32 seed = 1u; seed <= SEEDS; seed++)
        {
            run(&(Run){.seed = seed * 2654435761u,
                       .delay = 10u,
                       .hole = 400u,
                       .tells = EMBED_TRUE,
                       .refuse = refuse[i],
                       .window = 0xFFFFu});
            TEST_ASSERT_EQUAL_UINT16(400u, load(&g_host[CLIENT])->ctl.eff_pmtu);
            TEST_ASSERT_LESS_THAN_UINT32(START + 900u, g_host[SERVER].whole);
        }
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_ICMP is 0");
#endif
}

// RFC 7413 sec 3: with a cookie, the server has the first data one round trip sooner. RFC 7413 sec 4.2.2 has the rest
// "like a regular TCP connection", so the stream is whole with a cookie that the server refuses and on a bad link too.
void test_fast_open(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    run(&(Run){.seed = 1u, .delay = 10u, .window = 0xFFFFu, .fast = EMBED_TRUE});
    const embed_u32 request = g_host[SERVER].first - START;
    run(&(Run){.seed = 1u, .delay = 10u, .window = 0xFFFFu, .fast = EMBED_TRUE, .met = EMBED_TRUE});
    const embed_u32 cookie = g_host[SERVER].first - START;
    run(&(Run){.seed = 1u, .delay = 10u, .window = 0xFFFFu, .fast = EMBED_TRUE, .met = EMBED_TRUE, .lost = EMBED_TRUE});
    const embed_u32 refused = g_host[SERVER].first - START;
    TEST_ASSERT_UINT32_WITHIN(2u, 10u, cookie);
    TEST_ASSERT_UINT32_WITHIN(4u, 30u, request);
    TEST_ASSERT_UINT32_WITHIN(4u, 30u, refused);
    static const embed_u8 refuse[2] = {0u, IDEMIP_TCP_REFUSE_SACK};
    for (unsigned i = 0u; i < 8u; i++)
    {
        run_seeds((Run){.delay = 10u,
                        .jitter = 20u,
                        .loss = 15u,
                        .repeats = 5u,
                        .refuse = refuse[i & 1u],
                        .window = 0xFFFFu,
                        .both = EMBED_TRUE,
                        .fast = EMBED_TRUE,
                        .met = (embed_bool)((i & 2u) != 0u),
                        .lost = (embed_bool)((i & 4u) != 0u)});
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 0");
#endif
}

void test_no_nagle_and_one_way(void)
{
    run_seeds((Run){.delay = 3u, .loss = 8u, .window = 9000u, .nodelay = EMBED_TRUE});
}
