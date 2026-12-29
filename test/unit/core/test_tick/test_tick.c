// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the scheduler, shaped on test/unit/ethernet/test_phy. Every case tests the CONTRACT
// and stays valid however the logic behind it is written:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two schedulers share not one byte
//   4. a canary past IDEMIP_TICK_BORROW is intact after every case
//   5. the published offsets are ordered and do not overlap
//   6. the ORDER of the three phases is enforced, not described: an entry called out of its phase is
//      refused, and the units a phase runs are reported in their dependency order
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/core/tick.h"

#include "src/arp/arp.h"
#include "src/ip/ipv4.h"
#if IDEMIP_ENABLE_IPV6
#include "src/ip/ipv6.h"
#endif

#include "src/arp/arp_defines.h"
#include "src/common_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/vlan_defines.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/tcp/tcp_defines.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_group.h"
#include "src/udp/udp_pcb.h"
#include "src/udp/udp_reass.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include "support/phase_step.h"
#include "support/time_given.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_TICK_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_TICK_BORROW + 16))
static embed_u8 *work_b;

// The borrows the scheduler drives, and the ones the receive path under it drives.
#define DISPATCH_MEM_BYTES ((embed_word)(IDEMIP_DISPATCH_BORROW))
static embed_u8 *dispatch_mem;
#define TIMEOUTS_MEM_BYTES ((embed_word)(IDEMIP_TIMEOUTS_BORROW))
static embed_u8 *timeouts_mem;
#define STATS_MEM_BYTES ((embed_word)(IDEMIP_STATS_BORROW))
static embed_u8 *stats_mem;
#define NETIF_MEM_BYTES ((embed_word)(IDEMIP_NETIF_BORROW))
static embed_u8 *netif_mem;
#define LOOPIF_MEM_BYTES ((embed_word)(IDEMIP_LOOPIF_BORROW))
static embed_u8 *loopif_mem;
#define VLAN_MEM_BYTES ((embed_word)(IDEMIP_VLAN_BORROW))
static embed_u8 *vlan_mem;
#define ARP_MEM_BYTES ((embed_word)(IDEMIP_ARP_BORROW))
static embed_u8 *arp_mem;
#define IP4_ADDR_MEM_BYTES ((embed_word)(IDEMIP_IP4_ADDR_BORROW))
static embed_u8 *ip4_addr_mem;
#define IP4_REASS_MEM_BYTES ((embed_word)(IDEMIP_IP4_REASS_BORROW))
static embed_u8 *ip4_reass_mem;
#define ICMP_IN_MEM_BYTES ((embed_word)(IDEMIP_ICMP_IN_BORROW))
static embed_u8 *icmp_in_mem;
#if IDEMIP_ENABLE_IPV6
#define ICMP6_IN_MEM_BYTES ((embed_word)(IDEMIP_ICMP6_IN_BORROW))
static embed_u8 *icmp6_in_mem;
#endif
#define IGMP_MEM_BYTES ((embed_word)(IDEMIP_IGMP_BORROW))
static embed_u8 *igmp_mem;
#if IDEMIP_ENABLE_IPV6
#define IP6_REASS_MEM_BYTES ((embed_word)(IDEMIP_IP6_REASS_BORROW))
static embed_u8 *ip6_reass_mem;
#define MLD6_MEM_BYTES ((embed_word)(IDEMIP_MLD6_BORROW))
static embed_u8 *mld6_mem;
#define ND6_MEM_BYTES ((embed_word)(IDEMIP_ND6_BORROW))
static embed_u8 *nd6_mem;
#if IDEMIP_ENABLE_TCP
#define TCP_PCB_MEM_BYTES ((embed_word)(IDEMIP_TCP_PCB_BORROW))
static embed_u8 *tcp_pcb_mem;
#define TCP_IN_MEM_BYTES ((embed_word)(IDEMIP_TCP_IN_BORROW))
static embed_u8 *tcp_in_mem;
#define TCP_ISN_MEM_BYTES ((embed_word)(IDEMIP_TCP_ISN_BORROW))
static embed_u8 *tcp_isn_mem;
// The suite seeds the generator of the ISS with this RFC 6528 sec 3 secret. Any value serves.
static const embed_u8 g_isn_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x5Au, 0xA5u, 0x3Cu, 0xC3u};
#endif
#endif
#define DMA_MEM_BYTES ((embed_word)(IDEMIP_DMA_BORROW))
static embed_u8 *dma_mem;
#define DMA1_MEM_BYTES ((embed_word)(IDEMIP_DMA_BORROW))
static embed_u8 *dma1_mem; // the second interface's ring
#define PHY_MEM_BYTES ((embed_word)(IDEMIP_PHY_BORROW))
static embed_u8 *phy_mem;
static embed_u8 out_buf[256];

// The frame buffers are the DRIVER's storage, the way a board's driver owns them.
ParsMemoriaeInternae(rx_bufs, IDEMIP_RX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(tx_bufs, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);

#define LOCAL_IP4 0xC0000201u
#define REMOTE_IP4 0xC0000209u
#define NETMASK4 0xFFFFFF00u

static const embed_u8 g_local_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 g_remote_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x09};

// --- the engine, which advances only when a case says so ---------------------

#define ENGINE_Q 8u
static unsigned g_eng_idx[ENGINE_Q];
static embed_u16 g_eng_len[ENGINE_Q];
static unsigned g_eng_head;
static unsigned g_eng_tail;
static int g_released;
static int g_committed;

static embed_u8 *rx_buf_at(unsigned i)
{
    return mmgr_pars_storage_rx_bufs + ((embed_word)i * IDEMIP_DMA_BUF_STRIDE);
}

static void engine_queue(unsigned i, embed_u16 len)
{
    g_eng_idx[g_eng_head & (ENGINE_Q - 1u)] = i;
    g_eng_len[g_eng_head & (ENGINE_Q - 1u)] = len;
    g_eng_head++;
}

static IdemIpPhyLink fake_link(void)
{
    IdemIpPhyLink l = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return l;
}
static const embed_u8 *fake_mac(void)
{
    return g_local_mac;
}
static embed_word fake_rx_claim(const embed_u8 **frame)
{
    if (g_eng_tail == g_eng_head)
    {
        return 0;
    }
    unsigned k = g_eng_tail & (ENGINE_Q - 1u);
    g_eng_tail++;
    *frame = rx_buf_at(g_eng_idx[k]);
    return g_eng_len[k];
}
static void fake_rx_open(void)
{
    // The fake engine fills no frame during a pass, so a pass needs no bound.
}
static void fake_rx_release(const embed_u8 *frame)
{
    (void)frame;
    g_released++;
}
static embed_u8 *fake_tx_claim(embed_word len)
{
    return (len > IDEMIP_DMA_BUF_STRIDE) ? EMBED_NULL : mmgr_pars_storage_tx_bufs;
}
static embed_bool fake_tx_commit(embed_word len)
{
    (void)len;
    g_committed++;
    return EMBED_TRUE;
}
static void fake_invalidate(const void *p, embed_word len)
{
    (void)p;
    (void)len;
}
static void fake_clean(const void *p, embed_word len)
{
    (void)p;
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

static const IdemIpPhyDriver g_drv = {
    .link = fake_link,
    .mac = fake_mac,
    .rx_claim = fake_rx_claim,
    .rx_open = fake_rx_open,
    .rx_release = fake_rx_release,
    .tx_claim = fake_tx_claim,
    .tx_commit = fake_tx_commit,
    .cache_invalidate = fake_invalidate,
    .cache_clean = fake_clean,
    .mdio_read = fake_mdio_read,
    .mdio_write = fake_mdio_write,
};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_TICK_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_TICK_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_TICK_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_TICK_BORROW");
    }
}

static void wire_units(void)
{
    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
    ArpTable.clear(arp_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip4Reass.clear(ip4_reass_mem);
    IcmpIn.clear(icmp_in_mem);
#if IDEMIP_ENABLE_IPV6
    Icmp6In.clear(icmp6_in_mem);
#endif
    Igmp.clear(igmp_mem);
#if IDEMIP_ENABLE_IPV6
    Ip6Reass.clear(ip6_reass_mem);
    Mld6.clear(mld6_mem);
    Nd6.clear(nd6_mem);
#if IDEMIP_ENABLE_TCP
    TcpPcb.clear(tcp_pcb_mem);
    TcpIn.clear(tcp_in_mem);
    TcpIsn.reset(tcp_isn_mem);
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.key = g_isn_key;
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.key_len = EMBED_SIZEOF(g_isn_key);
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.base = 0u;
    TcpIsn.seed(tcp_isn_mem);
#endif
#endif
    Timeouts.clear(timeouts_mem);

    Loopif.clear(loopif_mem);
    Dma.clear(dma_mem);
    IDEMIP_DMA_IO(dma_mem)->bind_args.drv = &g_drv;
    IDEMIP_DMA_IO(dma_mem)->bind_args.rx_base = mmgr_pars_storage_rx_bufs;
    IDEMIP_DMA_IO(dma_mem)->bind_args.tx_base = mmgr_pars_storage_tx_bufs;
    Dma.bind(dma_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem)->status);

    Netif.clear(netif_mem);
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->bind_args.index = 0u;
    ni->bind_args.phy = phy_mem;
    ni->bind_args.hwaddr = g_local_mac;
    ni->bind_args.mtu = 1500u;
    Netif.bind(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = LOCAL_IP4;
    ni->addr4_args.netmask = NETMASK4;
    ni->addr4_args.gw = REMOTE_IP4;
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    Dispatch.clear(dispatch_mem);
    DispatchIo *di = IDEMIP_DISPATCH_IO(dispatch_mem);
    di->bind_args.stats = stats_mem;
    di->bind_args.netif = netif_mem;
    di->bind_args.loopif = loopif_mem;
    di->bind_args.vlan = vlan_mem;
    di->bind_args.arp = arp_mem;
    di->bind_args.ip4_addr = ip4_addr_mem;
    di->bind_args.ip4_reass = ip4_reass_mem;
    di->bind_args.icmp_in = icmp_in_mem;
    di->bind_args.igmp = igmp_mem;
#if IDEMIP_ENABLE_TCP
    di->bind_args.tcp.pcb = tcp_pcb_mem;
    di->bind_args.tcp.in = tcp_in_mem;
    di->bind_args.tcp.isn = tcp_isn_mem;
#endif
#if IDEMIP_ENABLE_IPV6
    di->bind_args.ip6_reass = ip6_reass_mem;
    di->bind_args.icmp6_in = icmp6_in_mem;
#endif
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    di->if_args.index = 0u;
    di->if_args.dma = dma_mem;
    di->if_args.vid = 0u;
    di->if_args.tagged = EMBED_FALSE;
    Dispatch.if_bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
}

static void bind_tick(embed_u8 *w)
{
    TickIo *io = IDEMIP_TICK_IO(w);
    io->bind_args.dispatch = dispatch_mem;
    io->bind_args.timeouts = timeouts_mem;
    io->bind_args.stats = stats_mem;
    io->bind_args.arp = arp_mem;
    io->bind_args.ip4_reass = ip4_reass_mem;
    io->bind_args.igmp = igmp_mem;
#if IDEMIP_ENABLE_IPV6
    io->bind_args.ip6_reass = ip6_reass_mem;
    io->bind_args.mld6 = mld6_mem;
#endif
    io->bind_args.netif = netif_mem;
    Tick.bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    io->if_args.index = 0u;
    io->if_args.dma = dma_mem;
#if IDEMIP_ENABLE_IPV6
    io->if_args.nd6 = nd6_mem;
#endif
    io->if_args.out = out_buf;
    io->if_args.out_cap = EMBED_SIZEOF(out_buf);
    Tick.if_bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

// Runs one phase to exhaustion, capped. False when it kept reporting steps past any real count,
// which is a phase whose cursor never advances.
#define TICK_PHASE_STEP_MAX 64
static embed_bool run_phase(embed_u8 *w, void (*const phase)(embed_u8 *work))
{
    for (int i = 0; i < TICK_PHASE_STEP_MAX; i++)
    {
        phase(w);
        if (IDEMIP_TICK_IO(w)->status != IDEMIP_OK)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The random word a tick opens with. Deliberately not derivable from the now_ms beside it, so a
// path that reached for the clock instead reads a different value here.
static embed_u32 g_open_rand = 0xA5A5A5A5u;

static void open_tick(embed_u8 *w, embed_u32 now_ms)
{
    IDEMIP_TICK_IO(w)->open_args.now_ms = now_ms;
    IDEMIP_TICK_IO(w)->open_args.rand = g_open_rand;
    Tick.open(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(w)->status);
}

// One IPv4 datagram into receive buffer @p slot, and its length. RFC 3692: "For the purposes of
// experimentation and testing, IANA has assigned the two values 253 and 254 for this purpose", so
// nothing here claims protocol 253 and the receive path is visible
// through RFC 4293 ipSystemStatsInUnknownProtos without any transport binding.
#define TICK_TEST_PROTO 253u
#define TICK_TEST_DATA 8u
// RFC 1122 sec 3.3.2: "The reassembly timeout value SHOULD be a fixed value, not set from the
// remaining TTL. It is recommended that the value lie between 60 seconds and 120 seconds." The
// fragment's Time to Live is deliberately large here, so a timeout taken from it would not be
// IDEMIP_IP_REASS_MAXAGE_S.
#define TICK_TEST_TTL 200u

// The fixed bound the sweep runs on, in milliseconds.
#define TICK_REASS_MS ((embed_u32)IDEMIP_IP_REASS_MAXAGE_S * 1000u)

static embed_u16 fill_ip4_id(unsigned slot, embed_u32 dst, embed_u16 flags_frag, embed_u16 id)
{
    embed_u8 *f = rx_buf_at(slot);
    mmgr_buf_zero(f, IDEMIP_DMA_BUF_STRIDE);
    idemip_eth_build(f, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    IdemIpIp4Fields fields;
    fields = (IdemIpIp4Fields){0};
    fields.total_len = (embed_u16)(IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + TICK_TEST_DATA);
    fields.id = id;
    fields.flags_frag = flags_frag;
    fields.ttl = TICK_TEST_TTL;
    fields.proto = TICK_TEST_PROTO;
    fields.src = REMOTE_IP4;
    fields.dst = dst;
    idemip_ip4_build(f + IDEMIP_ETH_OFF_PAYLOAD, &fields);
    fill_bytes(f + IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN), 0x5A, TICK_TEST_DATA);
    return (embed_u16)(IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + TICK_TEST_DATA);
}

// RFC 791 sec 3.2 keys a datagram on "the source, destination, protocol, and identification fields",
// so one identification is one row.
static embed_u16 fill_ip4(unsigned slot, embed_u32 dst, embed_u16 flags_frag)
{
    return fill_ip4_id(slot, dst, flags_frag, 0x4242u);
}

#if IDEMIP_ENABLE_TCP
// One TCP segment in a receive buffer, its checksum over the RFC 9293 sec 3.1 pseudo-header.
static embed_u16 fill_tcp(unsigned slot, embed_u32 seq, embed_u32 ack, embed_u8 flags, embed_u16 data_len)
{
    embed_u8 *f = rx_buf_at(slot);
    mmgr_buf_zero(f, IDEMIP_DMA_BUF_STRIDE);
    idemip_eth_build(f, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    IdemIpIp4Fields fields;
    fields = (IdemIpIp4Fields){0};
    fields.total_len = (embed_u16)(IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + IDEMIP_TCP_HDR_LEN + data_len);
    fields.id = 0x4243u;
    fields.ttl = TICK_TEST_TTL;
    fields.proto = IDEMIP_IP4_PROTO_TCP;
    fields.src = REMOTE_IP4;
    fields.dst = LOCAL_IP4;
    embed_u8 *ip = f + IDEMIP_ETH_OFF_PAYLOAD;
    idemip_ip4_build(ip, &fields);

    embed_u8 *seg = ip + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = 5000u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = 5001u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SEQ, .val = seq, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_ACK, .val = ack, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(((embed_u16)IDEMIP_TCP_DOFF_MIN << IDEMIP_TCP_DOFF_SHIFT) | flags),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_WINDOW, .val = (embed_u16)IDEMIP_TCP_WND,
               .width = MMGR_ENDIAN_16);
    fill_bytes(seg + IDEMIP_TCP_HDR_LEN, 0x5A, data_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, (embed_word)IDEMIP_TCP_HDR_LEN + data_len, REMOTE_IP4, LOCAL_IP4),
               .width = MMGR_ENDIAN_16);
    return (embed_u16)(IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + IDEMIP_TCP_HDR_LEN +
                       data_len);
}
#endif

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_tick);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_tick);
    idemip_test_borrow(&dispatch_mem, DISPATCH_MEM_BYTES, idemip_owner_dispatch);
    idemip_test_borrow(&timeouts_mem, TIMEOUTS_MEM_BYTES, idemip_owner_timeouts);
    idemip_test_borrow(&stats_mem, STATS_MEM_BYTES, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, NETIF_MEM_BYTES, idemip_owner_netif);
    idemip_test_borrow(&loopif_mem, LOOPIF_MEM_BYTES, idemip_owner_loopif);
    idemip_test_borrow(&vlan_mem, VLAN_MEM_BYTES, idemip_owner_vlan);
    idemip_test_borrow(&arp_mem, ARP_MEM_BYTES, idemip_owner_arp);
    idemip_test_borrow(&ip4_addr_mem, IP4_ADDR_MEM_BYTES, idemip_owner_ip4_addr);
    idemip_test_borrow(&ip4_reass_mem, IP4_REASS_MEM_BYTES, idemip_owner_ip4_reass);
    idemip_test_borrow(&icmp_in_mem, ICMP_IN_MEM_BYTES, idemip_owner_icmp_in);
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&icmp6_in_mem, ICMP6_IN_MEM_BYTES, idemip_owner_icmp6_in);
#endif
    idemip_test_borrow(&igmp_mem, IGMP_MEM_BYTES, idemip_owner_igmp);
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&ip6_reass_mem, IP6_REASS_MEM_BYTES, idemip_owner_ip6_reass);
    idemip_test_borrow(&mld6_mem, MLD6_MEM_BYTES, idemip_owner_mld6);
    idemip_test_borrow(&nd6_mem, ND6_MEM_BYTES, idemip_owner_nd6);
#if IDEMIP_ENABLE_TCP
    idemip_test_borrow(&tcp_pcb_mem, TCP_PCB_MEM_BYTES, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_in_mem, TCP_IN_MEM_BYTES, idemip_owner_tcp_in);
    idemip_test_borrow(&tcp_isn_mem, TCP_ISN_MEM_BYTES, idemip_owner_tcp_isn);
#endif
#endif
    idemip_test_borrow(&dma_mem, DMA_MEM_BYTES, idemip_owner_dma);
    idemip_test_borrow(&dma1_mem, DMA1_MEM_BYTES, idemip_owner_dma);
    idemip_test_borrow(&phy_mem, PHY_MEM_BYTES, idemip_owner_phy);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = mmgr_pars_storage_rx_bufs, .val = 0,
               .bytes = EMBED_SIZEOF(mmgr_pars_storage_rx_bufs));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = mmgr_pars_storage_tx_bufs, .val = 0,
               .bytes = EMBED_SIZEOF(mmgr_pars_storage_tx_bufs));
    mmgr_buf_zero(out_buf, EMBED_SIZEOF(out_buf));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = phy_mem, .val = 0, .bytes = PHY_MEM_BYTES);
    g_eng_head = 0u;
    g_eng_tail = 0u;
    g_released = 0;
    g_committed = 0;
    wire_units();
    Tick.clear(work_a);
    Tick.clear(work_b);
    bind_tick(work_a);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// --- the borrow --------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    Tick.clear(EMBED_NULL);
    Tick.bind(EMBED_NULL);
    Tick.if_bind(EMBED_NULL);
    Tick.open(EMBED_NULL);
    Tick.drain(EMBED_NULL);
    Tick.service(EMBED_NULL);
    Tick.flush(EMBED_NULL);
    Tick.wait(EMBED_NULL);
    TEST_PASS();
}

void test_every_entry_refuses_an_uncleared_borrow(void)
{
    static _Alignas(8) embed_u8 raw[IDEMIP_TICK_BORROW];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = raw, .val = 0, .bytes = EMBED_SIZEOF(raw));
    Tick.bind(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(raw)->status);
    Tick.if_bind(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(raw)->status);
    Tick.open(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(raw)->status);
    Tick.drain(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(raw)->status);
    Tick.service(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(raw)->status);
    Tick.flush(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(raw)->status);
    Tick.wait(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(raw)->status);
}

// The borrow IS the instance, so one scheduler's phase is not the other's.
void test_two_borrows_share_no_byte(void)
{
    bind_tick(work_b);
    open_tick(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_DRAIN, IDEMIP_TICK_IO(work_a)->phase);

    // b was never opened, so its phase is still IDLE and its drain is out of phase.
    Tick.drain(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_b)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_IDLE, IDEMIP_TICK_IO(work_b)->phase);

    // And a is still where a was.
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
}

void test_the_published_offsets_are_ordered_and_fit(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_TICK_OFF_IO);
    TEST_ASSERT_TRUE(IDEMIP_TICK_OFF_CTX >= EMBED_SIZEOF(TickIo));
    TEST_ASSERT_TRUE(IDEMIP_TICK_OFF_IF >= IDEMIP_TICK_OFF_CTX);
    TEST_ASSERT_TRUE(IDEMIP_TICK_OFF_END > IDEMIP_TICK_OFF_IF);
    TEST_ASSERT_TRUE(IDEMIP_TICK_OFF_END <= IDEMIP_TICK_BORROW);
}

void test_if_bind_refuses_an_index_past_the_table(void)
{
    IDEMIP_TICK_IO(work_a)->if_args.index = (embed_u8)IDEMIP_NETIF_COUNT;
    Tick.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
}

// --- the order, which is enforced and not described --------------------------

// The order is fixed because a later phase consumes what an earlier one produced, so a
// phase entry called before its turn is refused rather than quietly running early.
void test_a_phase_entry_before_its_turn_is_refused(void)
{
    open_tick(work_a, 1000u);
    // The tick is at DRAIN, so neither of the later phases may run.
    Tick.service(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
    Tick.flush(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
}

// A phase entry called after its phase is through is refused the same way.
void test_a_phase_entry_after_its_turn_is_refused(void)
{
    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_SERVICE, IDEMIP_TICK_IO(work_a)->phase);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
}

// Nothing may run before a tick is opened: the clock every deadline is measured from arrives there.
void test_no_phase_runs_before_the_tick_is_opened(void)
{
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
    Tick.service(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
    Tick.flush(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
}

// The three phases run through to DONE, and each reports BUSY when its own work is finished. BUSY
// here is progress, not a fault: it is what moves the order on.
void test_the_three_phases_run_in_order_to_done(void)
{
    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_SERVICE, IDEMIP_TICK_IO(work_a)->phase);
    while (phase_step(work_a, Tick.service))
    {
        // The condition is the body: service runs one unit per call and reports OK while one was due, so the loop runs
        // it dry.
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_FLUSH, IDEMIP_TICK_IO(work_a)->phase);
    while (phase_step(work_a, Tick.flush))
    {
        // The condition is the body: flush posts one deferred transmit per call and reports OK while one went out, so
        // the loop runs it dry.
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_DONE, IDEMIP_TICK_IO(work_a)->phase);
}

// A second open starts another tick from the beginning.
void test_opening_again_starts_the_order_over(void)
{
    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    while (phase_step(work_a, Tick.service))
    {
        // The condition is the body: service runs one unit per call and reports OK while one was due, so the loop runs
        // it dry.
    }
    while (phase_step(work_a, Tick.flush))
    {
        // The condition is the body: flush posts one deferred transmit per call and reports OK while one went out, so
        // the loop runs it dry.
    }
    open_tick(work_a, 2000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_DRAIN, IDEMIP_TICK_IO(work_a)->phase);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
}

// The units a service phase reports come in one fixed order: the resolvers before the queues that
// wait on them, reassembly before the protocols that read a completed datagram.
void test_the_service_phase_reports_its_units_in_dependency_order(void)
{
    // A group joined and a Query heard leaves IGMP with a report due, so a later unit than ARP has
    // work and the order is visible across more than one unit.
    IgmpIo *ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->group_args.group = 0xE0000105u;
    ig->group_args.netif = 0u;
    ig->group_args.rand = 7u;
    ig->group_args.now_ms = 1000u;
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);

    open_tick(work_a, 100000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    int last = 0;
    int steps = 0;
    while (phase_step(work_a, Tick.service))
    {
        int unit = (int)IDEMIP_TICK_IO(work_a)->unit;
        TEST_ASSERT_TRUE_MESSAGE(unit >= last, "a service step ran out of the fixed dependency order");
        last = unit;
        steps++;
        if (steps > 64)
        {
            TEST_FAIL_MESSAGE("the service phase did not finish");
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(steps > 0, "no service reported work when IGMP had a report due");
}

// --- the clock and the deadline list ----------------------------------------

// An empty list has no next deadline, which is what IDEMIP_TIMEOUT_FOREVER says.
void test_an_empty_deadline_list_reports_forever(void)
{
    open_tick(work_a, 1000u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, IDEMIP_TICK_IO(work_a)->until_ms);
}

// A deadline ahead of the clock is reported as the milliseconds until it.
void test_a_deadline_ahead_is_reported_as_the_wait(void)
{
    TimeoutsIo *to = IDEMIP_TIMEOUTS_IO(timeouts_mem);
    to->arm_args.unit = IDEMIP_TIMEOUT_UNIT_DNS;
    to->arm_args.arg = 2u;
    to->arm_args.deadline_ms = 1500u;
    to->arm_args.flags = IDEMIP_TIMEOUT_FLAG_ARMED;
    Timeouts.arm(timeouts_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, to->status);

    open_tick(work_a, 1000u);
    TEST_ASSERT_EQUAL_UINT32(500u, IDEMIP_TICK_IO(work_a)->until_ms);
}

// A deadline the clock has reached is handed back in the service phase, naming the unit and the
// index into that unit's own table. The units this scheduler drives ran above it; the rest are the
// caller's to run.
void test_an_expired_deadline_is_reported_with_its_unit(void)
{
    TimeoutsIo *to = IDEMIP_TIMEOUTS_IO(timeouts_mem);
    to->arm_args.unit = IDEMIP_TIMEOUT_UNIT_DHCP4;
    to->arm_args.arg = 1u;
    to->arm_args.deadline_ms = 900u;
    to->arm_args.flags = IDEMIP_TIMEOUT_FLAG_ARMED;
    Timeouts.arm(timeouts_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, to->status);

    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    int found = 0;
    while (phase_step(work_a, Tick.service))
    {
        if (IDEMIP_TICK_IO(work_a)->unit == IDEMIP_TICK_UNIT_TIMEOUTS)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_TIMEOUT_UNIT_DHCP4, IDEMIP_TICK_IO(work_a)->timeout_unit);
            TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_TICK_IO(work_a)->timeout_arg);
            found = 1;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(found, "an expired deadline was not handed back");
}

// The millisecond count wraps at 2^32, so a deadline whose count is numerically below the clock's is
// still ahead of it. A plain less-than would fire it at once and every timer would die at the
// rollover.
void test_a_deadline_across_the_wrap_is_still_ahead(void)
{
    TimeoutsIo *to = IDEMIP_TIMEOUTS_IO(timeouts_mem);
    to->arm_args.unit = IDEMIP_TIMEOUT_UNIT_DNS;
    to->arm_args.arg = 0u;
    // The clock is 1001 ms below 2^32 and the deadline is 999 ms above the wrap, so the deadline is
    // 2000 ms ahead of the clock while its count reads far below it.
    to->arm_args.deadline_ms = 999u;
    to->arm_args.flags = IDEMIP_TIMEOUT_FLAG_ARMED;
    Timeouts.arm(timeouts_mem);

    open_tick(work_a, 0xFFFFFC17u);
    TEST_ASSERT_EQUAL_UINT32(2000u, IDEMIP_TICK_IO(work_a)->until_ms);
}

// --- the drain, and what happens to the descriptor ---------------------------

// An empty ring is BUSY, which moves the phase on rather than looking like a fault.
void test_an_empty_ring_drains_busy(void)
{
    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_TICK_IO(work_a)->frames);
}

// One frame in the ring is taken, dispatched, and its descriptor given back, nothing having retained
// it.
void test_a_frame_is_dispatched_and_its_descriptor_returned(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, 0u);
    engine_queue(0u, len);

    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_TICK_IO(work_a)->frames);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_TICK_IO(work_a)->netif);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_DISPATCH_IO(dispatch_mem)->out_len, IDEMIP_TICK_IO(work_a)->out_len);

    // The receive path saw it: nothing claims the protocol, so ipSystemStatsInUnknownProtos counts it.
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS;
    Stats.read(stats_mem);
    TEST_ASSERT_EQUAL_UINT32(1u, IDEMIP_STATS_IO(stats_mem)->value);

    // Nothing pinned it, so the descriptor goes back to the engine at the next step.
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DMA_IO(dma_mem)->pinned);

    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(1, g_released);
}

// The caller reads the frame of a step after the call returns. The engine must not have its buffer in that time, or a
// later frame goes over the one that the caller reads. A step that ends the drain gives the last buffer back, and so
// does the next tick where the caller stops ahead of that step.
void test_a_delivered_frame_stays_until_the_next_step(void)
{
    for (unsigned stops = 0u; stops < 2u; stops++)
    {
        const int before = g_released;
        const embed_u16 len = fill_ip4(0u, LOCAL_IP4, 0u);
        engine_queue(0u, len);
        engine_queue(1u, fill_ip4(1u, LOCAL_IP4, 0u));
        open_tick(work_a, 1000u);
        Tick.drain(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT_MESSAGE(before, g_released, "the engine has the buffer that the caller reads");
        IDEMIP_DMA_IO(dma_mem)->desc_args.index = 0u;
        Dma.frame(dma_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem)->status);
        TEST_ASSERT_EQUAL_PTR(IDEMIP_DISPATCH_IO(dispatch_mem)->frame, IDEMIP_DMA_IO(dma_mem)->buf);
        Tick.drain(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT_MESSAGE(before + 1, g_released, "the first buffer goes back at the second step");
        if (stops != 0u)
        {
            open_tick(work_a, 1001u);
        }
        else
        {
            Tick.drain(work_a);
            TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
        }
        TEST_ASSERT_EQUAL_INT(before + 2, g_released);
    }
}

// A tick opens with two words and hands both to every frame it drains. The clock is the one every
// deadline is measured from; the random word is the one a drawn deadline comes out of, and
// dispatch.h names the draw that needs it - RFC 2236 sec 3's Report timer, "a different random
// value ... selected from the range (0, Max Response Time]". They are not interchangeable, so a
// tick that carried only the clock would leave the receive path drawing from a monotonic counter.
void test_a_tick_hands_the_random_word_it_opened_with_to_every_frame_it_drains(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, 0u);
    engine_queue(0u, len);

    g_open_rand = 0x3C69A17Bu;
    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0x3C69A17Bu, IDEMIP_DISPATCH_IO(dispatch_mem)->input_args.rand,
                                    "the word the tick opened with did not reach the frame");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1000u, IDEMIP_DISPATCH_IO(dispatch_mem)->input_args.now_ms,
                                     "the clock beside it is still the clock");
    g_open_rand = 0xA5A5A5A5u;
}

// A fragment is held by the reassembler, which pins the buffer the engine wrote it to. The
// descriptor must NOT go back to the ring, or the engine writes a later frame over a held one.
void test_a_retained_frame_keeps_its_descriptor_out_of_the_ring(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, (embed_u16)IDEMIP_IP4_FLAG_MF);
    engine_queue(0u, len);

    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                             "a held fragment was not reported as pinned");
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_DMA_IO(dma_mem)->pinned);
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, g_released, "a pinned descriptor was handed back to the engine");
}

// RFC 791 sec 3.2 step (19): "timer expires: flush all reassembly with this BUFID; DONE." Each of
// those fragments pinned a receive descriptor, so releasing them is the only
// thing that hands the buffers back. This suite bound the ip4_reass borrow to the tick and drove it
// only through whole datagrams, so the sweep and the reclaim that follows it had never run.
void test_an_expired_datagram_returns_every_descriptor_it_pinned(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF);
    engine_queue(0u, len);
    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(dispatch_mem)->drop,
                                  "the fragment did not reach the reassembler");
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                             "a held fragment was not reported as pinned");
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_DMA_IO(dma_mem)->pinned);

    // sec 3.3.2's fixed timeout run out, with the fragment that would fill the hole never arriving.
    // The fragment's TTL is 200, so a timeout taken from it would still be far off here. Each phase
    // loop is capped: a phase that reports a step it did not take would otherwise never end.
    open_tick(work_a, 1000u + TICK_REASS_MS);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE_MESSAGE(run_phase(work_a, Tick.service),
                             "the service phase never stopped reporting steps for the expired datagram");
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "a timed-out datagram kept the descriptors its fragments pinned");
    // A pin count of zero is not a descriptor back in the ring, and this case is about the second.
    // rx_release is the driver call that returns one, so it is the only thing that says so.
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, g_released, "the descriptor was unpinned and never handed back");

    // The reassembler's own state: the row is gone, not merely unpinned. A row the sweep can still
    // find is one the service phase reports a step for on every later tick.
    IDEMIP_IP4_REASS_IO(ip4_reass_mem)->now_ms = 1000u + TICK_REASS_MS;
    Ip4Reass.tick(ip4_reass_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_IP4_REASS_IO(ip4_reass_mem)->status,
                                  "the timed-out row was never freed");
}

// The table holds IDEMIP_IP4_REASS_DATAGRAMS datagrams at once, and RFC 4293 ipSystemStatsReasmFails is "the
// number of failures detected by the IP re-assembly algorithm (for whatever reason: timed out, errors,
// etc)", which a refusal for want of a row is. The fragment that meets a full table has to give its
// descriptor back: a pin held for a row that does not exist is a buffer the ring never sees again, and
// the interface goes deaf one descriptor at a time.
void test_a_fragment_the_reassembly_table_cannot_hold_gives_its_descriptor_back(void)
{
    for (unsigned i = 0; i < (unsigned)IDEMIP_IP4_REASS_DATAGRAMS; i++)
    {
        embed_u16 len = fill_ip4_id(i, LOCAL_IP4, IDEMIP_IP4_FLAG_MF, (embed_u16)(0x100u + i));
        engine_queue(i, len);
    }
    open_tick(work_a, 1000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)IDEMIP_IP4_REASS_DATAGRAMS, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "the table did not take one row per identification");

    const int released = g_released;
    unsigned over = (unsigned)IDEMIP_IP4_REASS_DATAGRAMS;
    embed_u16 len = fill_ip4_id(over, LOCAL_IP4, IDEMIP_IP4_FLAG_MF, 0x200u);
    engine_queue(over, len);
    open_tick(work_a, 1000u);
    Tick.drain(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_REASS, IDEMIP_DISPATCH_IO(dispatch_mem)->drop,
                                  "a fragment with no row to go in was taken anyway");
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)IDEMIP_IP4_REASS_DATAGRAMS, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "the refused fragment kept a descriptor pinned");
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(released + 1, g_released,
                                  "the refused fragment's descriptor never went back to the ring");
}

// What a descriptor that never comes back costs, said in the only terms that matter: the interface
// goes deaf. The ring holds IDEMIP_RX_DESCRIPTORS of them and a retained frame takes one, so a
// release that does not return it takes it for good. rx_take refuses a descriptor the engine does
// not own and the drain steps that interface over without a word, so the frame is claimed off the
// engine, dropped, and counted nowhere.
void test_the_ring_still_receives_after_a_retained_frame_is_released(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF);
    engine_queue(0u, len);
    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                             "the fragment was not retained, so this case proves nothing");

    // The reassembly timeout frees the row, which drops the pin the fragment held.
    open_tick(work_a, 1000u + TICK_REASS_MS);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));

    // The same buffer, filled again. The engine writes it only if the descriptor is its own again.
    len = fill_ip4(0u, LOCAL_IP4, 0u);
    engine_queue(0u, len);
    open_tick(work_a, 2000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status,
                                  "the ring never got back the descriptor the released fragment took");
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_TICK_IO(work_a)->frames);
}

// The same datagram, completed instead of timed out: it is whole in the borrow of dispatch, so the flush phase of the
// same tick gives the descriptors back.
void test_a_completed_datagram_returns_its_descriptors(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF);
    engine_queue(0u, len);
    // TICK_TEST_DATA octets in, which is where the first fragment's data ended, and MF clear.
    len = fill_ip4(1u, LOCAL_IP4, (embed_u16)(TICK_TEST_DATA / 8u));
    engine_queue(1u, len);

    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u,
                             "the last fragment did not complete the datagram");
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(2u, IDEMIP_DMA_IO(dma_mem)->pinned);

    const int released = g_released;
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    while (phase_step(work_a, Tick.flush))
    {
        TEST_ASSERT_FALSE_MESSAGE(IDEMIP_TICK_IO(work_a)->reasm_timeout, "a complete datagram reported a timeout");
    }
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned, "a complete datagram kept a descriptor");
    TEST_ASSERT_EQUAL_INT(released + 2, g_released);
}

#if IDEMIP_ENABLE_IPV6

// RFC 8200 sec 4.5: "If insufficient fragments are received to complete reassembly of a packet
// within 60 seconds of the reception of the first-arriving fragment of that packet, reassembly of
// that packet must be abandoned and all the fragments that have been received for that packet must
// be discarded." Every one of those fragments pinned a receive descriptor, so that discard is the
// only thing that returns them to the ring. This suite bound the ip6_reass borrow to the tick and
// never sent an IPv6 packet, so the loop that walks the fragments and unpins each had never run.

// RFC 3849: 2001:DB8::/32 is "for use in documentation".
static const embed_u8 g_tick_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_tick_ip6_far[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0,    0,
                                                             0,    0,    0,    0,    0, 0, 0x09, 0x09};

static void give_the_interface_an_ipv6_address(void)
{
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->now_ms = 1000u; // the lifetimes start here
    ni->addr6_args.index = 0u;
    ni->addr6_args.slot = 0u;
    ni->addr6_args.addr = g_tick_ip6;
    ni->addr6_args.state = IDEMIP_NETIF_ADDR6_PREFERRED;
    ni->addr6_args.preferred_s = 3600u;
    ni->addr6_args.valid_s = 7200u;
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
}

// One IPv6 fragment into receive buffer @p slot. TICK_TEST_DATA is eight octets, so a fragment
// carrying M is the multiple of 8 sec 4.5 requires of one.
static embed_u16 fill_ip6_fragment(unsigned slot, embed_u16 frag_off, embed_bool more)
{
    embed_u8 *f = rx_buf_at(slot);
    mmgr_buf_zero(f, IDEMIP_DMA_BUF_STRIDE);
    idemip_eth_build(f, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);

    embed_u8 *ip = f + IDEMIP_ETH_OFF_PAYLOAD;
    IdemIpIp6BuildArgs a;
    a = (IdemIpIp6BuildArgs){0};
    a.src = g_tick_ip6_far;
    a.dst = g_tick_ip6;
    a.payload_len = (embed_u16)(IDEMIP_IP6_FRAG_HDR_LEN + TICK_TEST_DATA);
    a.next_hdr = IDEMIP_IP6_NH_FRAGMENT;
    a.hop_limit = 64u;
    idemip_ip6_build(ip, &a);

    embed_u8 *fh = ip + IDEMIP_IPV6_HDR_LEN;
    idemip_ip6_frag_build(fh, TICK_TEST_PROTO, frag_off, more, 0x4242u);
    fill_bytes(fh + IDEMIP_IP6_FRAG_HDR_LEN, 0x5A, TICK_TEST_DATA);
    return (embed_u16)(IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_FRAG_HDR_LEN + TICK_TEST_DATA);
}

void test_an_expired_ipv6_datagram_returns_every_descriptor_it_pinned(void)
{
    give_the_interface_an_ipv6_address();

    embed_u16 len = fill_ip6_fragment(0u, 0u, EMBED_TRUE);
    engine_queue(0u, len);
    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(dispatch_mem)->drop,
                                  "the fragment did not reach the reassembler");
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                             "a held IPv6 fragment was not reported as pinned");
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_DMA_IO(dma_mem)->pinned);

    // 60 seconds on, with the second fragment never arriving. The three phases run in order. Each
    // loop is capped: a phase that reports a step it did not take would otherwise never end, and a
    // test that hangs says less than one that fails.
    open_tick(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE_MESSAGE(run_phase(work_a, Tick.service),
                             "the service phase never stopped reporting steps for the expired datagram");
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "an abandoned datagram kept the descriptors its fragments pinned");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, g_released, "the descriptor was unpinned and never handed back");

    // The reassembler's own state: the row is freed, not merely unpinned. A row left expired is one
    // the flush phase reports again on every later tick.
    IDEMIP_IP6_REASS_IO(ip6_reass_mem)->tick_args.now_ms = 1000u + IDEMIP_IP6_REASS_MAXAGE_MS;
    Ip6Reass.tick(ip6_reass_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(ip6_reass_mem)->status,
                                  "the abandoned datagram's row was never freed");
}

// The same abandonment with the fragments in two descriptors, which is the ordinary case: a datagram
// is only fragmented because it did not fit in one. The flush phase gives one of them back in each step.
void test_an_expired_ipv6_datagram_returns_the_descriptors_of_every_fragment(void)
{
    give_the_interface_an_ipv6_address();

    embed_u16 len = fill_ip6_fragment(0u, 0u, EMBED_TRUE);
    engine_queue(0u, len);
    // Offset 2 * TICK_TEST_DATA leaves a hole the missing middle fragment would fill, so the datagram
    // is held rather than completed.
    len = fill_ip6_fragment(1u, (embed_u16)(TICK_TEST_DATA * 2u), EMBED_TRUE);
    engine_queue(1u, len);

    open_tick(work_a, 1000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(2u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "both fragments should be held, and neither completes the datagram");

    open_tick(work_a, 1000u + IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));

    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "an abandoned datagram kept a descriptor one of its fragments pinned");
    TEST_ASSERT_EQUAL_INT_MESSAGE(2, g_released, "both descriptors go back to the ring, not just the first");
}

// The same datagram, completed instead of abandoned: it is whole in the borrow of dispatch, so the flush phase of the
// same tick gives the descriptors back.
void test_a_completed_ipv6_datagram_returns_its_descriptors(void)
{
    give_the_interface_an_ipv6_address();

    embed_u16 len = fill_ip6_fragment(0u, 0u, EMBED_TRUE);
    engine_queue(0u, len);
    len = fill_ip6_fragment(1u, TICK_TEST_DATA, EMBED_FALSE);
    engine_queue(1u, len);

    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u,
                             "the last fragment did not complete the datagram");
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(2u, IDEMIP_DMA_IO(dma_mem)->pinned);

    const int released = g_released;
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    while (phase_step(work_a, Tick.flush))
    {
        TEST_ASSERT_FALSE_MESSAGE(IDEMIP_TICK_IO(work_a)->reasm_timeout, "a complete datagram reported a timeout");
    }
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned, "a complete datagram kept a descriptor");
    TEST_ASSERT_EQUAL_INT(released + 2, g_released);
}

// RFC 4862 sec 5.5.4: "A preferred address becomes deprecated when its preferred lifetime expires." No unit of this
// interface configures addresses, so the tick itself ages the one of the caller.
void test_the_service_phase_ages_an_address_of_the_caller(void)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    give_the_interface_an_ipv6_address();
    static const embed_u32 at[3] = {3600000u, 3601000u, 7201000u};
    for (unsigned i = 0u; i < 3u; i++)
    {
        open_tick(work_a, at[i]);
        TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
        embed_bool aged = EMBED_FALSE;
        for (Tick.service(work_a); IDEMIP_TICK_IO(work_a)->status == IDEMIP_OK; Tick.service(work_a))
        {
            aged = (embed_bool)(aged || IDEMIP_TICK_IO(work_a)->unit == IDEMIP_TICK_UNIT_NETIF);
        }
        TEST_ASSERT_EQUAL_INT(i != 0u, aged);
        ni->addr6_args = (NetifAddr6Args){.index = 0u, .slot = 0u};
        NetifAddr6.get(netif_mem);
        TEST_ASSERT_EQUAL_INT((i == 2u) ? IDEMIP_ERR : IDEMIP_OK, ni->status);
        if (i != 2u)
        {
            TEST_ASSERT_EQUAL_INT((i == 0u) ? IDEMIP_NETIF_ADDR6_PREFERRED : IDEMIP_NETIF_ADDR6_DEPRECATED,
                                  ni->addr6_state);
        }
    }
}

// RFC 9777 sec 6.1: a join sends a State Change Report at once, and "[Robustness Variable] - 1
// retransmissions are scheduled, through a Retransmission Timer". The service phase runs that timer
// down. With no group joined, t_service_mld6 meets only an empty table, where every path reports
// nothing, so this case joins one.
void test_the_service_phase_runs_the_mld_report_delay_down(void)
{
    static const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};

    Mld6Io *ml = IDEMIP_MLD6_IO(mld6_mem);
    ml->group_args.group = group;
    ml->group_args.netif = 0u;
    ml->group_args.now_ms = 0u;
    Mld6.join(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    TEST_ASSERT_TRUE_MESSAGE(ml->owe.v2, "a join owes a State Change Report");

    // Past the Unsolicited Report Interval from the join at zero, so the retransmission is due.
    open_tick(work_a, 100000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE_MESSAGE(run_phase(work_a, Tick.service),
                             "the service phase never stopped reporting steps for the retransmission");

    // The unit's own state: the group still listens, and a second sweep at the same clock finds
    // nothing due. A timer that still runs is one the service phase reports a step for on every tick.
    ml->group_args.group = group;
    ml->group_args.netif = 0u;
    Mld6.find(mld6_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, ml->status, "the joined group left the table");

    ml->tick_args.now_ms = 100000u;
    Mld6.tick(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, ml->expired, "a retransmission timer is still due after the sweep");
}

#endif // IDEMIP_ENABLE_IPV6

// Every ring is drained before the phase moves on, so two frames are two steps.
void test_the_drain_takes_every_waiting_frame(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, 0u);
    engine_queue(0u, len);
    len = fill_ip4(1u, LOCAL_IP4, 0u);
    engine_queue(1u, len);

    open_tick(work_a, 1000u);
    int taken = 0;
    while (phase_step(work_a, Tick.drain))
    {
        taken++;
    }
    TEST_ASSERT_EQUAL_INT(2, taken);
    TEST_ASSERT_EQUAL_UINT16(2u, IDEMIP_TICK_IO(work_a)->frames);
}

// RFC 1122 sec 3.2.1.3 case (e), the directed broadcast of the receiving interface's own subnet, is
// this host's. Every other drain case here addresses the interface's unicast address, which the
// route lookup answers on its own, so the drain had never reached the unit that knows this one.
void test_the_drain_takes_a_frame_addressed_to_our_directed_broadcast(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4 | ~NETMASK4, 0u);
    engine_queue(0u, len);

    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    // TICK_TEST_PROTO is unclaimed, so a destination this host accepted reaches the protocol
    // dispatch and stops there. What it is not is IDEMIP_DISPATCH_DROP_IP_ADDRESS.
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_PROTO, IDEMIP_DISPATCH_IO(dispatch_mem)->drop,
                                  "the subnet's directed broadcast was not taken as this host's");
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u,
                             "the subnet's directed broadcast was reported for forwarding");

    // The control: the same address one subnet over is not this host's.
    len = fill_ip4(1u, (LOCAL_IP4 + 0x100u) | ~NETMASK4, 0u);
    engine_queue(1u, len);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(dispatch_mem)->drop,
                                  "another subnet's directed broadcast was taken as this host's");

    // The rule that decision rests on, in the unit that owns it.
    Ip4AddrIo *ia = IDEMIP_IP4_ADDR_IO(ip4_addr_mem);
    ia->match_args.addr = LOCAL_IP4 | ~NETMASK4;
    ia->match_args.net = LOCAL_IP4;
    ia->match_args.netmask = NETMASK4;
    Ip4Addr.match(ip4_addr_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ia->status);
    TEST_ASSERT_TRUE_MESSAGE(ia->is_broadcast, "the all-ones host part is the subnet's directed broadcast");
}

// IEEE 802.1Q: an untagged interface accepts every frame and reads the payload behind whatever tag
// it carries. Every frame this suite queued was untagged, so the drain had never read a payload at
// the shifted offset, and the unit that finds that offset was bound and never questioned.
void test_the_drain_reads_a_tagged_frame_behind_its_tag(void)
{
    embed_u8 *f = rx_buf_at(0u);
    mmgr_buf_zero(f, IDEMIP_DMA_BUF_STRIDE);
    idemip_eth_build(f, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    VlanIo *v = IDEMIP_VLAN_IO(vlan_mem);
    v->build_args.frame = f;
    v->build_args.type = (embed_u16)IDEMIP_ETHERTYPE_IPV4;
    v->tag_args.vid = 100u;
    v->tag_args.pcp = 0u;
    v->tag_args.dei = EMBED_FALSE;
    Vlan.build(vlan_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, v->status);

    IdemIpIp4Fields fields;
    fields = (IdemIpIp4Fields){0};
    fields.total_len = (embed_u16)(IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + TICK_TEST_DATA);
    fields.id = 0x4242u;
    fields.ttl = TICK_TEST_TTL;
    fields.proto = TICK_TEST_PROTO;
    fields.src = REMOTE_IP4;
    fields.dst = LOCAL_IP4;
    idemip_ip4_build(f + IDEMIP_VLAN_OFF_PAYLOAD, &fields);
    embed_u16 len = (embed_u16)(IDEMIP_VLAN_OFF_PAYLOAD + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + TICK_TEST_DATA);
    engine_queue(0u, len);

    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    const DispatchIo *di = IDEMIP_DISPATCH_IO(dispatch_mem);
    TEST_ASSERT_TRUE_MESSAGE(di->tagged, "the tag was not seen");
    TEST_ASSERT_EQUAL_UINT16(100u, di->vid);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_ETHERTYPE_IPV4, di->type);
    // The header was found behind the tag, so the datagram reached the protocol dispatch, which is
    // where TICK_TEST_PROTO stops. A payload read at the untagged offset lands in the tag itself and
    // reports a header error instead.
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_PROTO, di->drop,
                                  "the IPv4 header was not read from behind the tag");

    // The unit's own reading of the same frame.
    v->parse_args.frame = f;
    v->parse_args.len = len;
    Vlan.parse(vlan_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, v->status);
    TEST_ASSERT_TRUE(v->tagged);
    TEST_ASSERT_EQUAL_UINT16(100u, v->vid);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_VLAN_OFF_PAYLOAD, (embed_u16)v->payload_off);
    TEST_ASSERT_FALSE(v->vid_reserved);
}

// RFC 1122 sec 3.2.1.3 case (g): "{ 127, <any> } Internal host loopback address. Addresses of this
// form MUST NOT appear outside a host." RFC 6890 Table 4 records 127.0.0.0/8 with Destination False.
// A frame off a wire carrying one is therefore not a datagram destined for this host, whatever the
// loopback interface owns, and the drain discards it rather than delivering it to a transport.
void test_the_drain_discards_a_wire_frame_addressed_to_the_loopback_range(void)
{
    embed_u16 len = fill_ip4(0u, 0x7F000001u, 0u);
    engine_queue(0u, len);

    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(dispatch_mem)->drop,
                                  "case (g) bars a loopback address from the wire");
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u,
                             "a loopback destination off a wire must reach no transport");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(dispatch_mem)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u);

    // The unit's own reading, which is what the loopback interface answers with: the whole of 127/8
    // and nothing outside it. The address is this host's; the interface it arrived on is what bars it.
    LoopifIo *lo = IDEMIP_LOOPIF_IO(loopif_mem);
    lo->match_args.addr4 = 0x7F000001u;
    Loopif.owns4(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, lo->status);
    TEST_ASSERT_TRUE(lo->owned);

    lo->match_args.addr4 = 0x7FFFFFFEu;
    Loopif.owns4(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, lo->status);
    TEST_ASSERT_TRUE_MESSAGE(lo->owned, "case (g) is { 127, <any> }, not 127.0.0.1 alone");

    lo->match_args.addr4 = LOCAL_IP4;
    Loopif.owns4(loopif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, lo->status);
    TEST_ASSERT_FALSE_MESSAGE(lo->owned, "an address outside 127/8 is not the loopback's");
}

// --- the flush, and the frames a resolver released ---------------------------

// RFC 826's pending queue holds a frame until the REPLY arrives. The flush phase hands it back, and
// its descriptor stays pinned until the step after, so the caller reads the frame in between.
void test_a_resolved_hold_is_reported_and_unpinned_one_step_later(void)
{
    // A frame in descriptor 2, pinned the way the receive path pins a retained one.
    embed_u16 len = fill_ip4(2u, LOCAL_IP4, 0u);
    engine_queue(2u, len);
    Dma.rx_take(dma_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem)->status);
    embed_u8 desc = IDEMIP_DMA_IO(dma_mem)->index;
    IDEMIP_DMA_IO(dma_mem)->desc_args.index = desc;
    Dma.pin(dma_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem)->status);

    ArpTableIo *ar = IDEMIP_ARP_IO(arp_mem);
    ar->now_ms = 1000u;
    ar->queue_args.ip = REMOTE_IP4;
    ar->queue_args.desc = desc;
    ar->queue_args.len = len;
    ArpTable.queue(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ar->status);

    // The REPLY arrives, so the row goes stable and the hold is releasable.
    ar->now_ms = 1000u;
    ar->add_args.pro = (embed_u16)IDEMIP_ARP_PRO_IPV4;
    ar->add_args.spa = REMOTE_IP4;
    ar->add_args.sha = g_remote_mac;
    ar->add_args.netif = 0u;
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ar->status);

    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    while (phase_step(work_a, Tick.service))
    {
        // The condition is the body: service runs one unit per call and reports OK while one was due, so the loop runs
        // it dry.
    }
    ar->now_ms = NOT_GIVEN;
    IDEMIP_IP4_REASS_IO(ip4_reass_mem)->now_ms = NOT_GIVEN;
    Tick.flush(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, ar->now_ms);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_UNIT_ARP_HOLD, IDEMIP_TICK_IO(work_a)->unit);
    TEST_ASSERT_EQUAL_UINT16(desc, IDEMIP_TICK_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_UINT16(len, IDEMIP_TICK_IO(work_a)->len);
    TEST_ASSERT_EQUAL_UINT32(REMOTE_IP4, IDEMIP_TICK_IO(work_a)->ip);

    // Still pinned right now, which is what lets the caller read the frame it was just handed.
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "the reported frame was unpinned before the caller could read it");

    // The next step drops that pin.
    Tick.flush(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_IP4_REASS_IO(ip4_reass_mem)->now_ms);
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "the pin outlived the step after the one that reported it");
}

// RFC 4861 sec 6.3.2 redraws ReachableTime from a random word and RFC 7559 sec 2 draws the RAND term
// of a Router Solicitation RT from one, so the ND6 step takes the word of the tick, as IGMP and MLD do.
void test_the_service_phase_hands_neighbor_discovery_the_random_word(void)
{
    give_the_interface_an_ipv6_address();
    IDEMIP_ND6_IO(nd6_mem)->tick_args.rand = 0u;
    open_tick(work_a, 5000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    for (int i = 0; i < 64; i++)
    {
        Tick.service(work_a);
        if (IDEMIP_TICK_IO(work_a)->status != IDEMIP_OK)
        {
            break;
        }
    }
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(g_open_rand, IDEMIP_ND6_IO(nd6_mem)->tick_args.rand,
                                    "the ND6 step ran without the random word of the tick");
}

// RFC 4861 sec 7.2.2 has a sender "retain a small queue of packets waiting for address resolution to
// complete", and sec 7.3.3 deletes the entry when the solicitations go unanswered - which is when the
// frames waiting behind it come back. The service phase is where that happens, and a report carrying
// a length is one of them: the descriptor it names is held one step so the caller can read the frame,
// exactly as the ARP queue's is.
void test_a_frame_waiting_on_neighbor_discovery_comes_back_from_the_service_phase(void)
{
    give_the_interface_an_ipv6_address();

    // A frame in a descriptor, pinned the way the send path pins one it is holding.
    embed_u16 len = fill_ip4(2u, LOCAL_IP4, 0u);
    engine_queue(2u, len);
    Dma.rx_take(dma_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem)->status);
    const embed_u8 desc = IDEMIP_DMA_IO(dma_mem)->index;
    IDEMIP_DMA_IO(dma_mem)->desc_args.index = desc;
    Dma.pin(dma_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma_mem)->status);

    // A neighbor whose address is still being resolved, with that frame queued behind it.
    static const embed_u8 unresolved[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0x80u, 0, 0, 0, 0, 0, 0,
                                                             0,     0,     0, 0, 0, 0, 0, 0x77u};
    Nd6Io *nd = IDEMIP_ND6_IO(nd6_mem);
    nd->tick_args.now_ms = 1000u;
    nd->neighbor_args.addr = unresolved;
    nd->neighbor_args.lladdr = EMBED_NULL;
    nd->neighbor_args.state = IDEMIP_ND6_INCOMPLETE;
    nd->neighbor_args.is_router = EMBED_FALSE;
    nd->neighbor_args.solicited = EMBED_FALSE;
    nd->neighbor_args.override = EMBED_FALSE;
    Nd6Cache.neighbor_set(nd6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
    const embed_u8 neighbor = nd->neighbor;

    nd->pending_args.neighbor = neighbor;
    nd->pending_args.desc = IDEMIP_DISPATCH_DESC_HANDLE(0u, desc);
    nd->pending_args.len = len;
    Nd6Cache.pending_push(nd6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);

    // Past every deadline the queued frame has, so the sweep hands it back.
    open_tick(work_a, 0xFFFFFu);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    embed_bool seen = EMBED_FALSE;
    for (int i = 0; i < 64; i++)
    {
        Tick.service(work_a);
        if (IDEMIP_TICK_IO(work_a)->status != IDEMIP_OK)
        {
            break;
        }
        if ((IDEMIP_TICK_IO(work_a)->unit == IDEMIP_TICK_UNIT_ND6) && (IDEMIP_TICK_IO(work_a)->len == len))
        {
            TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_DISPATCH_DESC_HANDLE(0u, desc), IDEMIP_TICK_IO(work_a)->desc,
                                             "the report named another descriptor");
            seen = EMBED_TRUE;
            break;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(seen, "the frame waiting on resolution never came back");

    // Still pinned, which is what lets the caller read it; the step after this one drops that pin.
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "the reported frame was unpinned before the caller could read it");
}

#if IDEMIP_ENABLE_TCP

// RFC 9293 sec 3.10.7.4 (MUST-58): "the processing of received segments MUST be implemented to
// aggregate ACK segments whenever possible", and (MUST-59) "if the TCP endpoint is processing a
// series of queued segments, it MUST process them all before sending any ACK segments." The batch is
// the tick: dispatch records what each segment owed while the drain phase runs, and the flush phase
// is where the one acknowledgment per connection goes out.
void test_the_flush_phase_sends_the_acknowledgment_the_batch_aggregated(void)
{
    // A listener, and the handshake that puts a connection behind it.
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    // Static, because the TCP borrow keeps this address after the call returns.
    static embed_u8 local[IDEMIP_TCP_PCB_ADDR_BYTES];
    mmgr_buf_zero(local, EMBED_SIZEOF(local));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    tp->listen_args.ip = local;
    tp->listen_args.port = 5001u;
    tp->listen_args.zone = 0u;
    tp->listen_args.pin = 0u;
    tp->listen_args.backlog = 2u;
    tp->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    tp->listen_args.ip_version = 4u;
    TcpPcb.listen(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);

    embed_u16 len = fill_tcp(0u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    engine_queue(0u, len);
    open_tick(work_a, 1000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));

    const embed_u16 pcb = IDEMIP_DISPATCH_IO(dispatch_mem)->pcb;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(dispatch_mem)->pcb_kind,
                                  "the SYN reached no listener");
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tp->state);
    const embed_u32 iss = tp->vars.iss;
    tp->vars.rcv_wnd = IDEMIP_TCP_WND;
    tp->pcb_args.index = pcb;
    TcpPcb.store(tcp_pcb_mem);

    // The handshake's acknowledgment, then two segments of four octets of text. The first waits for the
    // RFC 9293 sec 3.8.6.3 delayed ACK, and the second earns the aggregated acknowledgment the flush
    // phase takes.
    len = fill_tcp(0u, 101u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    engine_queue(0u, len);
    len = fill_tcp(1u, 101u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 4u);
    engine_queue(1u, len);
    len = fill_tcp(2u, 105u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 4u);
    engine_queue(2u, len);
    open_tick(work_a, 1001u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));

    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_STATE_ESTABLISHED, tp->state, "the handshake did not complete");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(109u, tp->vars.rcv_nxt, "the eight octets of text were not taken");

    // The phases run in order, so the service phase has to be run through before the flush is open.
    (void)run_phase(work_a, Tick.service);

    embed_bool seen = EMBED_FALSE;
    for (int i = 0; i < 32; i++)
    {
        Tick.flush(work_a);
        if (IDEMIP_TICK_IO(work_a)->status != IDEMIP_OK)
        {
            break;
        }
        if (IDEMIP_TICK_IO(work_a)->unit == IDEMIP_TICK_UNIT_TCP_ACK)
        {
            TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_TICK_IO(work_a)->netif);
            seen = EMBED_TRUE;
            break;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(seen, "the acknowledgment the batch aggregated never went out");

    // One per connection per batch: the flush has nothing left to take for it.
    for (int i = 0; i < 32; i++)
    {
        Tick.flush(work_a);
        if (IDEMIP_TICK_IO(work_a)->status != IDEMIP_OK)
        {
            break;
        }
        TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_TICK_UNIT_TCP_ACK, IDEMIP_TICK_IO(work_a)->unit,
                                          "a second acknowledgment went out for the same batch");
    }
}

#endif // IDEMIP_ENABLE_TCP

// The flush phase reports its units in the fixed order too. A tick with nothing deferred reports no
// step at all, so the order can only be seen on one that has work: a partial IPv4 datagram and a
// partial IPv6 one, both left to time out, so IDEMIP_TICK_UNIT_IP4_RECLAIM and
// IDEMIP_TICK_UNIT_IP6_DROP both have something to report in the same tick.
void test_the_flush_phase_reports_its_units_in_order(void)
{
    give_the_interface_an_ipv6_address();
    embed_u16 len4 = fill_ip4(0u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF);
    engine_queue(0u, len4);
    embed_u16 len6 = fill_ip6_fragment(1u, 0u, EMBED_TRUE);
    engine_queue(1u, len6);
    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }

    // Past both fixed bounds, so both rows are reached by one sweep.
    const embed_u32 at = 1000u + TICK_REASS_MS + (embed_u32)IDEMIP_IP6_REASS_MAXAGE_MS;
    open_tick(work_a, at);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    while (phase_step(work_a, Tick.service))
    {
        // The condition is the body: service runs one unit per call and reports OK while one was due, so the loop runs
        // it dry.
    }
    int last = 0;
    int steps = 0;
    int saw_ip4 = 0;
    int saw_ip6 = 0;
    while (phase_step(work_a, Tick.flush))
    {
        int unit = (int)IDEMIP_TICK_IO(work_a)->unit;
        TEST_ASSERT_TRUE_MESSAGE(unit >= last, "a flush step ran out of the fixed order");
        last = unit;
        steps++;
        if (unit == IDEMIP_TICK_UNIT_IP4_RECLAIM)
        {
            saw_ip4++;
        }
        if (unit == IDEMIP_TICK_UNIT_IP6_DROP)
        {
            saw_ip6++;
        }
        if (steps > 64)
        {
            TEST_FAIL_MESSAGE("the flush phase did not finish");
        }
    }
    TEST_ASSERT_GREATER_THAN_INT_MESSAGE(0, steps, "the flush phase reported no step, so no order was seen");
    TEST_ASSERT_GREATER_THAN_INT_MESSAGE(0, saw_ip4, "the IPv4 reclaim step never ran");
    TEST_ASSERT_GREATER_THAN_INT_MESSAGE(0, saw_ip6, "the IPv6 drop step never ran");
    TEST_ASSERT_TRUE_MESSAGE((int)IDEMIP_TICK_UNIT_IP4_RECLAIM < (int)IDEMIP_TICK_UNIT_IP6_DROP,
                             "the two units the case walked are in the order it asserted");
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_DONE, IDEMIP_TICK_IO(work_a)->phase);
}

// The datagrams of one fragment each that fill a table: its rows, or its places for fragments where those are fewer.
#define FILLS(rows_, fragments_) (((rows_) < (fragments_)) ? (unsigned)(rows_) : (unsigned)(fragments_))

static embed_u32 counted(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    return IDEMIP_STATS_IO(stats_mem)->value;
}

// Each datagram of a full table ends in the tick that its timer ends in, and each buffer goes back.
//
// RFC 4293 sec 5 has a datagram that timed out in ipSystemStatsReasmFails.
void test_a_full_reassembly_table_ends_in_one_tick(void)
{
    unsigned slot = 0u;
    for (unsigned i = 0u; i < FILLS(IDEMIP_IP4_REASS_DATAGRAMS, IDEMIP_IP4_REASS_FRAGS); i++)
    {
        engine_queue(slot, fill_ip4_id(slot, LOCAL_IP4, IDEMIP_IP4_FLAG_MF, (embed_u16)(0x100u + i)));
        slot++;
    }
    open_tick(work_a, 1000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(slot, IDEMIP_DMA_IO(dma_mem)->pinned);
    open_tick(work_a, 1000u + TICK_REASS_MS);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DMA_IO(dma_mem)->pinned);
    TEST_ASSERT_EQUAL_UINT32(slot, counted(IDEMIP_STAT_IP4_REASM_FAILS));
#if IDEMIP_ENABLE_IPV6
    give_the_interface_an_ipv6_address();
    const unsigned first = slot;
    for (unsigned i = 0u; i < FILLS(IDEMIP_IP6_REASS_DATAGRAMS, IDEMIP_IP6_REASS_FRAGS); i++)
    {
        const unsigned at = slot & (IDEMIP_RX_DESCRIPTORS - 1u);
        const embed_u16 len = fill_ip6_fragment(at, 0u, EMBED_TRUE);
        idemip_ip6_frag_build(rx_buf_at(at) + IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_IPV6_HDR_LEN, TICK_TEST_PROTO, 0u,
                              EMBED_TRUE, 0x100u + i);
        engine_queue(at, len);
        slot++;
    }
    open_tick(work_a, 2000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(slot - first, IDEMIP_DMA_IO(dma_mem)->pinned);
    open_tick(work_a, 2000u + (embed_u32)IDEMIP_IP6_REASS_MAXAGE_MS);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DMA_IO(dma_mem)->pinned);
    TEST_ASSERT_EQUAL_UINT32(slot - first, counted(IDEMIP_STAT_IP6_REASM_FAILS));
#endif
}

// A tick with no counters ends the datagram as before.
void test_a_timeout_with_no_counters(void)
{
    IDEMIP_TICK_IO(work_a)->bind_args.stats = EMBED_NULL;
    Tick.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    engine_queue(0u, fill_ip4_id(0u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF, 0x100u));
    open_tick(work_a, 1000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    open_tick(work_a, 1000u + TICK_REASS_MS);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DMA_IO(dma_mem)->pinned);
    TEST_ASSERT_EQUAL_UINT32(0u, counted(IDEMIP_STAT_IP4_REASM_FAILS));
}

// RFC 826: a step of the table names the address that it asks for.
void test_the_step_of_a_request_names_its_address(void)
{
    ArpTableIo *const ar = IDEMIP_ARP_IO(arp_mem);
    ar->now_ms = 1000u;
    ar->resolve_args = (ArpResolveArgs){.ip = REMOTE_IP4, .netif = 0u};
    ArpTable.resolve(arp_mem);
    open_tick(work_a, 1000u);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    embed_bool named = EMBED_FALSE;
    while (phase_step(work_a, Tick.service))
    {
        if (IDEMIP_TICK_IO(work_a)->unit == IDEMIP_TICK_UNIT_ARP)
        {
            TEST_ASSERT_EQUAL_HEX32(REMOTE_IP4, IDEMIP_TICK_IO(work_a)->ip);
            named = EMBED_TRUE;
        }
    }
    TEST_ASSERT_TRUE(named);
}

// RFC 1122 sec 3.3.2: "If this timeout expires, the partially-reassembled datagram MUST be discarded
// and an ICMP Time Exceeded message sent to the source host (if fragment zero has been received)",
// and the same section saves the first fragment's header "for inclusion in a possible ICMP Time
// Exceeded (Reassembly Timeout) message". The reclaim step names the timed-out row and reports the
// fragment with the octets it holds, still pinned, so that message can be built.
void test_an_expired_ipv4_datagram_is_reported_for_a_time_exceeded(void)
{
    embed_u16 len = fill_ip4(0u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF);
    engine_queue(0u, len);
    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }

    open_tick(work_a, 1000u + TICK_REASS_MS);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    int saw_sweep = 0;
    while (phase_step(work_a, Tick.service))
    {
        if (IDEMIP_TICK_IO(work_a)->unit == IDEMIP_TICK_UNIT_IP4_REASS)
        {
            TEST_ASSERT_TRUE_MESSAGE(IDEMIP_TICK_IO(work_a)->reasm_timeout, "the sweep reached a timed-out row");
            saw_sweep++;
        }
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, saw_sweep, "the sweep never reported the expired row");

    int saw_reclaim = 0;
    while (phase_step(work_a, Tick.flush))
    {
        if (IDEMIP_TICK_IO(work_a)->unit != IDEMIP_TICK_UNIT_IP4_RECLAIM)
        {
            continue;
        }
        if (saw_reclaim == 0)
        {
            TEST_ASSERT_TRUE_MESSAGE(IDEMIP_TICK_IO(work_a)->reasm_timeout,
                                     "the reclaim did not say the row timed out");
            TEST_ASSERT_GREATER_THAN_UINT16_MESSAGE(0u, IDEMIP_TICK_IO(work_a)->len,
                                                    "the quoted header cannot be read out of a zero length");
            TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_DISPATCH_DESC_NONE, IDEMIP_TICK_IO(work_a)->desc);
        }
        saw_reclaim++;
    }
    TEST_ASSERT_GREATER_THAN_INT_MESSAGE(0, saw_reclaim, "the reclaim step never ran");
}

// RFC 8200 sec 4.5: "If the first fragment (i.e., the one with a Fragment Offset of zero) has been
// received, an ICMP Time Exceeded -- Fragment Reassembly Time Exceeded message should be sent to the
// source of that fragment." That source is sixteen octets of the fragment's own header, so the
// offset-zero fragment stays pinned for the step that reports the abandon.
void test_an_abandoned_ipv6_datagram_is_reported_for_a_time_exceeded(void)
{
    give_the_interface_an_ipv6_address();
    embed_u16 len = fill_ip6_fragment(0u, 0u, EMBED_TRUE);
    engine_queue(0u, len);
    open_tick(work_a, 1000u);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }

    open_tick(work_a, 1000u + (embed_u32)IDEMIP_IP6_REASS_MAXAGE_MS);
    while (phase_step(work_a, Tick.drain))
    {
        // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop runs
        // it dry.
    }
    while (phase_step(work_a, Tick.service))
    {
        // The condition is the body: service runs one unit per call and reports OK while one was due, so the loop runs
        // it dry.
    }
    int saw = 0;
    while (phase_step(work_a, Tick.flush))
    {
        if (IDEMIP_TICK_IO(work_a)->unit != IDEMIP_TICK_UNIT_IP6_DROP)
        {
            continue;
        }
        if (saw == 0)
        {
            TEST_ASSERT_TRUE_MESSAGE(IDEMIP_TICK_IO(work_a)->reasm_timeout, "the abandon was a timeout");
            TEST_ASSERT_EQUAL_UINT16(TICK_TEST_DATA, IDEMIP_TICK_IO(work_a)->len);
            TEST_ASSERT_NOT_EQUAL_MESSAGE(IDEMIP_DISPATCH_DESC_NONE, IDEMIP_TICK_IO(work_a)->desc,
                                          "the source address cannot be read from a dropped descriptor");
        }
        saw++;
    }
    TEST_ASSERT_GREATER_THAN_INT_MESSAGE(0, saw, "the IPv6 drop step never ran");

    // sec 4.5's "all the fragments that have been received for that packet must be discarded" still
    // holds: the pin the report kept goes back on the step after it.
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "an abandoned datagram kept the descriptors its fragments pinned");
}

// One tick at @p now_ms, and the octets of the last message that its flush steps built. @p sent takes how many there
// were.
static embed_word whole_tick(embed_u32 now_ms, embed_u32 *sent)
{
    const TickIo *const io = IDEMIP_TICK_IO(work_a);
    embed_word out_len = 0u;
    *sent = 0u;
    open_tick(work_a, now_ms);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    for (embed_u32 step = 0u; step < TICK_PHASE_STEP_MAX; step++)
    {
        Tick.flush(work_a);
        if (io->status != IDEMIP_OK)
        {
            break;
        }
        if (io->reasm_timeout && IDEMIP_ENABLE_ICMP_ERRORS)
        {
            const DispatchInputArgs *const given = &IDEMIP_DISPATCH_IO(dispatch_mem)->input_args;
            TEST_ASSERT_EQUAL_UINT32(now_ms, given->now_ms);
            TEST_ASSERT_EQUAL_HEX32(g_open_rand, given->rand);
            TEST_ASSERT_EQUAL_UINT16(io->desc, given->desc);
            TEST_ASSERT_EQUAL_UINT8(io->netif, given->netif);
        }
        *sent += (io->out_len != 0u) ? 1u : 0u;
        out_len = (io->out_len != 0u) ? io->out_len : out_len;
    }
    return out_len;
}

// RFC 1122 sec 3.3.2 and RFC 8200 sec 4.5 have the message where fragment zero came, first or last. The caller sends
// what is in its own transmit buffer, and each descriptor goes back.
void test_a_reassembly_timeout_sends_one_time_exceeded(void)
{
    static const embed_u8 orders[][2] = {{0u, 1u}, {1u, 0u}, {1u, 1u}};
    embed_u32 now = 1000u;
    embed_u32 sent = 0u;
    unsigned slot = 0u;
#if IDEMIP_ENABLE_IPV6
    give_the_interface_an_ipv6_address();
#endif
    for (embed_word i = 0u; i < 2u * (EMBED_SIZEOF(orders) / EMBED_SIZEOF(orders[0])); i++)
    {
        const embed_bool v6 = (embed_bool)((i & 1u) != 0u);
        const embed_u8 *const order = orders[i >> 1];
        embed_u32 age = TICK_REASS_MS;
        embed_word zero_len = 0u;
        embed_u8 quoted[256];
        if (v6 && !IDEMIP_ENABLE_IPV6)
        {
            continue;
        }
        for (embed_word part = 0u; part < 2u; part++)
        {
            const embed_bool twice = (embed_bool)(part == 1u && order[0] == order[1]);
            const embed_u16 units = (embed_u16)((order[part] + (twice ? 1u : 0u)) * (TICK_TEST_DATA >> 3));
            embed_u16 len = 0u;
#if IDEMIP_ENABLE_IPV6
            if (v6)
            {
                age = (embed_u32)IDEMIP_IP6_REASS_MAXAGE_MS;
                len = fill_ip6_fragment(slot, (embed_u16)(units << 3), EMBED_TRUE);
            }
#endif
            if (!v6)
            {
                len = fill_ip4(slot, LOCAL_IP4, (embed_u16)(IDEMIP_IP4_FLAG_MF | units));
            }
            if (units == 0u)
            {
                zero_len = (embed_word)((embed_word)len - IDEMIP_ETH_OFF_PAYLOAD);
                TEST_ASSERT_TRUE(zero_len <= EMBED_SIZEOF(quoted));
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = quoted, .src = rx_buf_at(slot) + IDEMIP_ETH_OFF_PAYLOAD,
                           .bytes = zero_len);
            }
            engine_queue(slot, len);
            slot = (slot + 1u) & (IDEMIP_RX_DESCRIPTORS - 1u);
        }
        (void)whole_tick(now, &sent);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, sent, "the timer is not done");
        now += age;
        const embed_word out_len = whole_tick(now, &sent);
        if (zero_len == 0u || !IDEMIP_ENABLE_ICMP_ERRORS)
        {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, sent, "no fragment zero, no message");
        }
        else
        {
            TEST_ASSERT_EQUAL_UINT32_MESSAGE(
                1u, sent,
                v6 ? ((i > 1u) ? "RFC 8200 sec 4.5, fragment zero last" : "RFC 8200 sec 4.5, fragment zero first")
                   : ((i > 1u) ? "RFC 1122 sec 3.3.2, fragment zero last" : "RFC 1122 sec 3.3.2, fragment zero first"));
            TEST_ASSERT_EQUAL_UINT(8u + zero_len, out_len);
            TEST_ASSERT_EQUAL_UINT8(v6 ? 3u : 11u, out_buf[0]);
            TEST_ASSERT_EQUAL_UINT8(1u, out_buf[1]);
            TEST_ASSERT_EQUAL_MEMORY(quoted, out_buf + 8u, zero_len);
        }
        Dma.pinned(dma_mem);
        TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DMA_IO(dma_mem)->pinned);
        now += 1000u;
    }
}

// An interface with no ring bound is stepped over rather than faulting the drain.
void test_an_interface_with_no_ring_is_stepped_over(void)
{
    IDEMIP_TICK_IO(work_a)->if_args.index = 0u;
    IDEMIP_TICK_IO(work_a)->if_args.dma = EMBED_NULL;
#if IDEMIP_ENABLE_IPV6
    IDEMIP_TICK_IO(work_a)->if_args.nd6 = EMBED_NULL;
#endif
    IDEMIP_TICK_IO(work_a)->if_args.out = EMBED_NULL;
    IDEMIP_TICK_IO(work_a)->if_args.out_cap = 0u;
    Tick.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);

    open_tick(work_a, 1000u);
    Tick.drain(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_TICK_IO(work_a)->status);
}

// --- two interfaces ----------------------------------------------------------
// Every case above binds exactly one ring, which is why a descriptor that could not name its own
// ring went back to nothing for a whole phase. IDEMIP_NETIF_COUNT is 2 by default, so the shipped
// build is the one that was broken.

#if IDEMIP_ENABLE_IPV4

// A descriptor a shared unit hands back carries the interface it arrived on, so it returns to that
// ring and not to whichever one happens to be first. With a bare index the second interface's
// descriptors were reported and left pinned, and the ring emptied one frame at a time until
// IDEMIP_MAX_PINNED_FRAMES was reached and receive stopped.
void test_a_descriptor_from_the_second_interface_goes_back_to_it(void)
{
    // Two rings, so the case can tell "returned to the right one" from "returned to the only one".
    Dma.clear(dma1_mem);
    IDEMIP_DMA_IO(dma1_mem)->bind_args.drv = &g_drv;
    IDEMIP_DMA_IO(dma1_mem)->bind_args.rx_base = mmgr_pars_storage_rx_bufs;
    IDEMIP_DMA_IO(dma1_mem)->bind_args.tx_base = mmgr_pars_storage_tx_bufs;
    Dma.bind(dma1_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma1_mem)->status);

    TickIo *io = IDEMIP_TICK_IO(work_a);
    io->if_args.index = 1u;
    io->if_args.dma = dma1_mem;
#if IDEMIP_ENABLE_IPV6
    io->if_args.nd6 = nd6_mem;
#endif
    io->if_args.out = out_buf;
    io->if_args.out_cap = EMBED_SIZEOF(out_buf);
    Tick.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    // Claim a descriptor first: pinning one the engine still owns is refused, which is the whole
    // point of the pin protocol. Then pin it the way dispatch does before handing it to a
    // retaining unit, and post it back so only the pin keeps it out of the ring.
    engine_queue(3u, 64u);
    Dma.rx_take(dma1_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma1_mem)->status);
    embed_u8 held = IDEMIP_DMA_IO(dma1_mem)->index;
    IDEMIP_DMA_IO(dma1_mem)->desc_args.index = held;
    Dma.pin(dma1_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DMA_IO(dma1_mem)->status);
    IDEMIP_DMA_IO(dma1_mem)->desc_args.index = held;
    Dma.rx_post(dma1_mem);

    Dma.pinned(dma1_mem);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_DMA_IO(dma1_mem)->pinned);
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_DMA_IO(dma_mem)->pinned);

    // Queue it on ARP for an address nothing answers, so the pending deadline hands it back.
    ArpTableIo *ar = IDEMIP_ARP_IO(arp_mem);
    ar->queue_args.ip = REMOTE_IP4;
    ar->queue_args.desc = IDEMIP_DISPATCH_DESC_HANDLE(1u, held);
    ar->queue_args.len = 64u;
    ar->now_ms = 0u;
    ArpTable.queue(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ar->status);

    // Run whole ticks until the service phase reports the timed-out hold, then one more step so the
    // deferred unpin lands (tick.h: the descriptor stays pinned until the step after the report).
    embed_bool reported = EMBED_FALSE;
    for (embed_u32 t = 1000u; t <= 1000u + (IDEMIP_ARP_MAXPENDING_S * 2000u); t += 1000u)
    {
        if (reported) // the answer is in hand; the counter above only bounds a corrupt list
        {
            break;
        }

        open_tick(work_a, t);
        while (Tick.drain(work_a), io->status == IDEMIP_OK)
        {
            // The condition is the body: drain takes one frame per call and reports OK while it took one, so the loop
            // runs it dry.
        }
        while (Tick.service(work_a), io->status == IDEMIP_OK)
        {
            if (io->len != 0u && io->desc != IDEMIP_DISPATCH_DESC_NONE)
            {
                TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, io->netif, "the hold was reported on the wrong interface");
                reported = EMBED_TRUE;
            }
        }
        while (Tick.flush(work_a), io->status == IDEMIP_OK)
        {
            // The condition is the body: flush posts one deferred transmit per call and reports OK while one went out,
            // so the loop runs it dry.
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(reported, "the ARP hold was never reported at all");

    Dma.pinned(dma1_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma1_mem)->pinned,
                                     "the descriptor never came back to interface 1's ring");
    Dma.pinned(dma_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_DMA_IO(dma_mem)->pinned,
                                     "interface 0's ring was touched by interface 1's descriptor");
}

// The two halves of a handle come apart as they went together, over every index and interface the
// build can hold. A handle can never collide with the sentinel, which is what keeps "no descriptor"
// distinguishable from descriptor zero on the last interface.
void test_a_descriptor_handle_round_trips(void)
{
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_NETIF_COUNT; n++)
    {
        for (embed_u16 d = 0u; d < (embed_u16)IDEMIP_RX_DESCRIPTORS; d++)
        {
            embed_u16 h = IDEMIP_DISPATCH_DESC_HANDLE(n, d);
            TEST_ASSERT_EQUAL_UINT8(n, IDEMIP_DISPATCH_DESC_NETIF(h));
            TEST_ASSERT_EQUAL_UINT8((embed_u8)d, IDEMIP_DISPATCH_DESC_INDEX(h));
            TEST_ASSERT_TRUE(h != IDEMIP_DISPATCH_DESC_NONE);
        }
    }
}

#endif // IDEMIP_ENABLE_IPV4

// A build with a borrow left unbound still ticks: the step that would have driven it is skipped.
void test_an_unbound_service_is_skipped(void)
{
    Tick.clear(work_b);
    TickIo *io = IDEMIP_TICK_IO(work_b);
    io->bind_args.dispatch = EMBED_NULL;
    io->bind_args.timeouts = EMBED_NULL;
    io->bind_args.stats = EMBED_NULL;
    io->bind_args.arp = EMBED_NULL;
    io->bind_args.ip4_reass = EMBED_NULL;
    io->bind_args.igmp = EMBED_NULL;
#if IDEMIP_ENABLE_IPV6
    io->bind_args.ip6_reass = EMBED_NULL;
    io->bind_args.mld6 = EMBED_NULL;
#endif
    io->bind_args.netif = EMBED_NULL;
    Tick.bind(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    open_tick(work_b, 1000u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io->until_ms);
    Tick.drain(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    Tick.service(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    Tick.flush(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TICK_PHASE_DONE, io->phase);
    Tick.wait(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_TIMEOUT_FOREVER, io->until_ms, "no unit has work");
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    TickIo *const io = IDEMIP_TICK_IO(work_a);
    io->open_args.now_ms = now_ms;
    Tick.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    return io->until_ms;
}

static void run_tick(embed_u32 now_ms)
{
    open_tick(work_a, now_ms);
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.drain));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.service));
    TEST_ASSERT_TRUE(run_phase(work_a, Tick.flush));
}

// The wait is the one of the unit that is first, and each unit here has a nearer deadline than the ones before it. A
// host with no TCP and no traffic then sleeps for that time.
void test_the_wait_is_the_first_of_the_units(void)
{
#if IDEMIP_ENABLE_IPV6
    const embed_u32 quiet = IDEMIP_ND6_REACHABLE_REDRAW_MS;
#else
    const embed_u32 quiet = IDEMIP_TIMEOUT_FOREVER;
#endif
    run_tick(1000u);
    TEST_ASSERT_EQUAL_UINT32(quiet, wait_at(1000u));
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 own[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x44u};
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->now_ms = 1000u;
    ni->addr6_args = (NetifAddr6Args){
        .addr = own, .valid_s = 6000u, .preferred_s = 5000u, .index = 0u, .state = IDEMIP_NETIF_ADDR6_PREFERRED};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    TEST_ASSERT_EQUAL_UINT32(5000000u, wait_at(1000u));
#endif
    ArpTableIo *const ar = IDEMIP_ARP_IO(arp_mem);
    ar->now_ms = 1000u;
    ar->add_args = (ArpAddArgs){.spa = REMOTE_IP4, .sha = g_remote_mac, .pro = (embed_u16)IDEMIP_ARP_PRO_IPV4};
    ArpTable.add(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ar->status);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_ARP_MAXAGE_S * 1000u, wait_at(1000u));
    engine_queue(0u, fill_ip4(0u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF));
    run_tick(1000u);
    TEST_ASSERT_EQUAL_UINT32(TICK_REASS_MS, wait_at(1000u));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TICK_REASS_MS - 400u, wait_at(1400u), "the clock moved");
    IgmpIo *const ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->group_args = (IgmpGroupArgs){.group = 0xEFFFFFFAu, .now_ms = 1000u, .rand = 77u, .netif = 0u};
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    const embed_u32 report = wait_at(1000u);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_IGMP_V3_UNSOLICITED_MS, report);
    TEST_ASSERT_GREATER_THAN_UINT32(2u, report);
    TimeoutsIo *const to = IDEMIP_TIMEOUTS_IO(timeouts_mem);
    to->arm_args = (TimeoutArmArgs){.deadline_ms = 1002u, .unit = IDEMIP_TIMEOUT_UNIT_DHCP4};
    Timeouts.arm(timeouts_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, to->status);
    TEST_ASSERT_EQUAL_UINT32(2u, wait_at(1000u));
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(1002u));
}

// The two units of IPv6 whose deadline comes with a packet or with a group.
void test_the_wait_has_the_units_of_ipv6(void)
{
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [15] = 0x09u};
    give_the_interface_an_ipv6_address();
    run_tick(1000u);
    engine_queue(0u, fill_ip6_fragment(0u, 0u, EMBED_TRUE));
    run_tick(1000u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IP6_REASS_MAXAGE_MS, wait_at(1000u));
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld6_mem);
    ml->group_args = (Mld6GroupArgs){.group = group, .now_ms = 1000u, .rand = 77u, .netif = 0u};
    Mld6.join(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_MLD6_UNSOLICITED_MS, wait_at(1000u));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_IPV6 is 0");
#endif
}

// A tick that is open has work of its own, so there is no wait yet.
void test_an_open_tick_has_no_wait(void)
{
    open_tick(work_a, 1000u);
    Tick.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TICK_IO(work_a)->status);
    run_tick(1000u);
    Tick.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
}

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS && IDEMIP_ENABLE_IPV4
// RFC 9868 sec 11.4 has the fragments of a datagram that is not whole discarded after a time. The tick does it for the
// reassembler of each binding, and the wait has that time.
//
// RFC 9868 sec 11.4: "UDP reassembly expiration MUST NOT generate an ICMP error."
void test_a_tick_ends_the_old_udp_fragments_of_each_binding(void)
{
    static embed_u8 *udp_mem;
    static embed_u8 *reass;
    static const embed_u8 addr[4] = {192u, 0u, 2u, 1u};
    static const embed_u8 udp[IDEMIP_UDP_HDR_LEN] = {0u};
    static const UdpOptions part = {.present = IDEMIP_UDP_HAS_FRAG, .frag_len = 4u};
    idemip_test_borrow(&udp_mem, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    idemip_test_borrow(&reass, IDEMIP_UDP_REASS_BORROW, idemip_owner_udp_reass);
    UdpPcb.clear(udp_mem);
    UdpReass.clear(reass);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args = (UdpPcbOpenArgs){.ip_version = 4u};
    UdpPcb.open(udp_mem);
    UdpPcb.open(udp_mem); // the first binding has no reassembler
    up->option_args = (UdpPcbOptionArgs){.reass = reass, .index = up->index};
    UdpPcb.set_options(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    IDEMIP_UDP_REASS_IO(reass)->hold_args =
        (UdpReassHoldArgs){.udp = udp, .options = &part, .src = addr, .dst = addr, .now_ms = 1000u, .ip_version = 4u};
    UdpReass.hold(reass);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_REASS_IO(reass)->status);

    run_tick(1000u);
    TEST_ASSERT_GREATER_THAN_UINT32(IDEMIP_UDP_REASS_MAXAGE_MS, wait_at(1000u));
    IDEMIP_TICK_IO(work_a)->bind_args.udp_pcb = udp_mem;
    Tick.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TICK_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_UDP_REASS_MAXAGE_MS, wait_at(1000u));
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(1000u + IDEMIP_UDP_REASS_MAXAGE_MS));

    UdpReassIo *const held = IDEMIP_UDP_REASS_IO(reass);
    run_tick(999u + IDEMIP_UDP_REASS_MAXAGE_MS);
    held->tick_args.now_ms = 1000u;
    UdpReass.wait(reass);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_UDP_REASS_MAXAGE_MS, held->until_ms, "the row went too early");
    run_tick(1000u + IDEMIP_UDP_REASS_MAXAGE_MS);
    UdpReass.wait(reass);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_TIMEOUT_FOREVER, held->until_ms, "the row is still there");
}
#endif

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_GROUPS && IDEMIP_ENABLE_IPV4

#define TICK_GROUP 0xE8010203u
#define TICK_GROUP_PORT 5004u

// One datagram to the group in a receive buffer. A zero checksum is no checksum, RFC 768.
static embed_u16 fill_group(unsigned slot)
{
    const embed_u16 len = fill_ip4(slot, TICK_GROUP, 0u);
    embed_u8 *const ip = rx_buf_at(slot) + IDEMIP_ETH_OFF_PAYLOAD;
    ip[IDEMIP_IP4_OFF_PROTO] = IDEMIP_IP4_PROTO_UDP;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + IDEMIP_IP4_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    const embed_u16 sum = idemip_cksum(ip, IDEMIP_IPV4_HDR_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip + IDEMIP_IP4_OFF_CKSUM, .val = sum, .width = MMGR_ENDIAN_16);
    idemip_udp_build(ip + IDEMIP_IPV4_HDR_LEN, 4000u, TICK_GROUP_PORT, TICK_TEST_DATA);
    idemip_udp_set_cksum(ip + IDEMIP_IPV4_HDR_LEN, 0u);
    return len;
}

// Each binding of a group has a step of its own, and the frame stays in its buffer until the last one read it.
void test_the_frame_of_a_group_stays_for_each_binding(void)
{
    static embed_u8 *udp_mem;
    static embed_u8 *group_mem;
    static const embed_u8 any[4] = {0u};
    static const embed_u8 group[4] = {0xE8u, 1u, 2u, 3u};
    embed_u8 source[4];
    embed_u16 pcb[2];
    idemip_test_borrow(&udp_mem, IDEMIP_UDP_PCB_BORROW, idemip_owner_udp_pcb);
    idemip_test_borrow(&group_mem, IDEMIP_UDP_GROUP_BORROW, idemip_owner_udp_group);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = source, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);
    UdpPcb.clear(udp_mem);
    UdpGroup.clear(group_mem);
    IDEMIP_UDP_GROUP_IO(group_mem)->bind_args.igmp = igmp_mem;
    UdpGroup.bind(group_mem);
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    for (unsigned i = 0u; i < 2u; i++)
    {
        up->open_args = (UdpPcbOpenArgs){.ip_version = 4u};
        UdpPcb.open(udp_mem);
        pcb[i] = up->index;
        up->opt_args =
            (UdpPcbOptArgs){.index = pcb[i], .flags = IDEMIP_UDP_PCB_FLAG_SHARED, .ttl = 1u, .mcast_ttl = 1u};
        UdpPcb.set_opts(udp_mem);
        up->bind_args = (UdpPcbAddrArgs){.ip = any, .index = pcb[i], .port = TICK_GROUP_PORT};
        UdpPcb.bind(udp_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
        IDEMIP_UDP_GROUP_IO(group_mem)->listen_args = (UdpGroupListenArgs){.group = group,
                                                                           .sources = source,
                                                                           .pcb = pcb[i],
                                                                           .nsrc = 1u,
                                                                           .ip_version = 4u,
                                                                           .mode = IDEMIP_UDP_GROUP_INCLUDE,
                                                                           .rand = 1u};
        UdpGroup.listen(group_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_GROUP_IO(group_mem)->status);
    }
    DispatchIo *const di = IDEMIP_DISPATCH_IO(dispatch_mem);
    di->bind_args.udp.pcb = udp_mem;
    di->bind_args.udp.group = group_mem;
    Dispatch.bind(dispatch_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);

    const TickIo *const io = IDEMIP_TICK_IO(work_a);
    for (unsigned stops = 0u; stops < 2u; stops++)
    {
        const int before = g_released;
        const embed_u16 len = fill_group(0u);
        engine_queue(0u, len);
        open_tick(work_a, 1000u);
        for (unsigned i = 0u; i < 2u - stops; i++)
        {
            Tick.drain(work_a);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
            TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DELIVER | ((i == 0u) ? IDEMIP_DISPATCH_ACT_MORE : 0u), di->act);
            TEST_ASSERT_EQUAL_UINT16(pcb[i], di->pcb);
            TEST_ASSERT_EQUAL_UINT16_MESSAGE(1u, io->frames, "a frame counts one time");
            TEST_ASSERT_EQUAL_UINT8(0u, io->netif);
            TEST_ASSERT_EQUAL_UINT16(0u, io->desc);
            TEST_ASSERT_EQUAL_UINT16(len, io->len);
            TEST_ASSERT_EQUAL_INT_MESSAGE(before, g_released, "the engine has the buffer that a binding still reads");
        }
        if (stops == 0u)
        {
            Tick.drain(work_a);
            TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
        }
        else
        {
            // A new tick ends the turn of the bindings that did not get the datagram.
            open_tick(work_a, 1001u);
            Tick.drain(work_a);
            TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
        }
        TEST_ASSERT_EQUAL_INT(before + 1, g_released);
    }
}

#endif
