// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the receive path, shaped on test/unit/ethernet/test_phy. Every case tests the
// CONTRACT and stays valid however the logic behind it is written:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two receive paths share not one byte
//   4. a canary past IDEMIP_DISPATCH_BORROW is intact after every case
//   5. the published offsets are ordered and do not overlap
//   6. every drop bumps the one MIB counter whose own wording names that reason
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/core/dispatch.h"

#include "src/arp/arp.h"
#include "src/icmp/icmp.h"
#include "src/ip/ipv4.h"
#if IDEMIP_ENABLE_IPV6
#include "src/ip/ipv6.h"
#include "src/ip/pseudo.h" // idemip_pseudo_accum, which a case below builds a checksum with
#endif
#if IDEMIP_ENABLE_TCP
#include "src/tcp/tcp.h"
#endif
#if IDEMIP_ENABLE_UDP
#include "src/udp/udp.h"
#endif

#include "src/arp/arp_defines.h"
#include "src/common_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/vlan_defines.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/tcp/tcp_defines.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_group.h"
#include "src/udp/udp_options.h"
#include "src/udp/udp_reass.h"
#include "support/borrows.h"
#include "support/fake_phy.h"
#include "support/fill_bytes.h"
#include <unity.h>

#if IDEMIP_ENABLE_TCP
IDEMIP_FAKE_PHY_STORAGE;
IDEMIP_FAKE_PHY_DRIVER(0);
#endif

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each
// so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_DISPATCH_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_DISPATCH_BORROW + 16))
static embed_u8 *work_b;

// Every borrow the path calls into, each the caller's own.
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
#define IGMP_MEM_BYTES ((embed_word)(IDEMIP_IGMP_BORROW))
static embed_u8 *igmp_mem;
#if IDEMIP_ENABLE_IPV6
#define IP6_ADDR_MEM_BYTES ((embed_word)(IDEMIP_IP6_ADDR_BORROW))
static embed_u8 *ip6_addr_mem;
#define IP6_REASS_MEM_BYTES ((embed_word)(IDEMIP_IP6_REASS_BORROW))
static embed_u8 *ip6_reass_mem;
#define ICMP6_IN_MEM_BYTES ((embed_word)(IDEMIP_ICMP6_IN_BORROW))
static embed_u8 *icmp6_in_mem;
#define MLD6_MEM_BYTES ((embed_word)(IDEMIP_MLD6_BORROW))
static embed_u8 *mld6_mem;
#endif
#define RAW_MEM_BYTES ((embed_word)(IDEMIP_RAW_PCB_BORROW))
static embed_u8 *raw_mem;
#if IDEMIP_ENABLE_UDP
#define UDP_MEM_BYTES ((embed_word)(IDEMIP_UDP_PCB_BORROW))
static embed_u8 *udp_mem;
#if IDEMIP_ENABLE_UDP_OPTIONS
static embed_u8 *g_udp_reass;
#endif
#define UDPLITE_MEM_BYTES ((embed_word)(IDEMIP_UDPLITE_BORROW))
static embed_u8 *udplite_mem;
#endif
#if IDEMIP_ENABLE_TCP
#define TCP_PCB_MEM_BYTES ((embed_word)(IDEMIP_TCP_PCB_BORROW))
static embed_u8 *tcp_pcb_mem;
#define TCP_IN_MEM_BYTES ((embed_word)(IDEMIP_TCP_IN_BORROW))
static embed_u8 *tcp_in_mem;
#define TCP_ISN_MEM_BYTES ((embed_word)(IDEMIP_TCP_ISN_BORROW))
static embed_u8 *tcp_isn_mem;
#if IDEMIP_ENABLE_TCP_AO
#define TCP_AO_MEM_BYTES ((embed_word)(IDEMIP_TCP_AO_BORROW))
static embed_u8 *tcp_ao_mem;
static embed_u8 *tcp_ao_peer_mem;
#endif
// The suite seeds the generator of the ISS with this RFC 6528 sec 3 secret. Any value serves.
static const embed_u8 g_isn_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x5Au, 0xA5u, 0x3Cu, 0xC3u};
#endif
#define PHY_MEM_BYTES ((embed_word)(IDEMIP_PHY_BORROW))
static embed_u8 *phy_mem;

// The caller's frame and its transmit buffer.
static embed_u8 g_frame[256];
static embed_u8 g_out[256];

// RFC 5737 sec 3: 192.0.2.0/24 is "TEST-NET-1 ... for use in documentation".
#define LOCAL_IP4 0xC0000201u
#define REMOTE_IP4 0xC0000209u
#define OTHER_IP4 0xC6336409u
#define NETMASK4 0xFFFFFF00u

static const embed_u8 g_local_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 g_remote_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x09};
static const embed_u8 g_bcast_mac[IDEMIP_MAC_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};

#if IDEMIP_ENABLE_IPV6
// RFC 3849: 2001:DB8::/32 is "for use in documentation".
static const embed_u8 g_ip6_any[IDEMIP_IP6_ADDR_LEN] = {0};
static const embed_u8 g_local_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                          0,    0,    0,    0,    0, 0, 0, 0x01};
static const embed_u8 g_remote_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                           0,    0,    0,    0,    0, 0, 0, 0x09};
// The same remote at link-local scope. RFC 2710 sec 5 makes an MLD Query or Report valid only from
// a link-local source.
static const embed_u8 g_remote_ll6[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};
static const embed_u8 g_other_ip6[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                          0,    0,    0,    0,    0, 0, 0, 0x77};
static const embed_u8 g_lo6[IDEMIP_IP6_ADDR_LEN] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
#endif

#define VID_OURS 100u
#define VID_THEIRS 200u

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_DISPATCH_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_DISPATCH_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_DISPATCH_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_DISPATCH_BORROW");
    }
}

static void bind_all(embed_u8 *w)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(w);
    io->bind_args.stats = stats_mem;
    io->bind_args.netif = netif_mem;
    io->bind_args.loopif = loopif_mem;
    io->bind_args.vlan = vlan_mem;
    io->bind_args.arp = arp_mem;
    io->bind_args.ip4_addr = ip4_addr_mem;
    io->bind_args.ip4_reass = ip4_reass_mem;
    io->bind_args.icmp_in = icmp_in_mem;
    io->bind_args.group.igmp = igmp_mem;
#if IDEMIP_ENABLE_IPV6
    io->bind_args.ip6_addr = ip6_addr_mem;
    io->bind_args.ip6_reass = ip6_reass_mem;
    io->bind_args.icmp6_in = icmp6_in_mem;
    io->bind_args.group.mld6 = mld6_mem;
#endif
    io->bind_args.raw_pcb = raw_mem;
#if IDEMIP_ENABLE_UDP
    io->bind_args.udp.pcb = udp_mem;
    io->bind_args.udp.lite = udplite_mem;
#endif
#if IDEMIP_ENABLE_TCP
    io->bind_args.tcp.pcb = tcp_pcb_mem;
    io->bind_args.tcp.in = tcp_in_mem;
    io->bind_args.tcp.isn = tcp_isn_mem;
#if IDEMIP_ENABLE_TCP_AO
    io->bind_args.tcp.ao = tcp_ao_mem;
#endif
#endif
    Dispatch.bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

static void if_untagged(embed_u8 *w, embed_u8 index)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(w);
    io->if_args.index = index;
    io->if_args.dma = EMBED_NULL;
    io->if_args.vid = 0u;
    io->if_args.tagged = EMBED_FALSE;
    Dispatch.if_bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

static void if_tagged(embed_u8 *w, embed_u8 index, embed_u16 vid)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(w);
    io->if_args.index = index;
    io->if_args.dma = EMBED_NULL;
    io->if_args.vid = vid;
    io->if_args.tagged = EMBED_TRUE;
    Dispatch.if_bind(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

static embed_u32 if_ctr(embed_u8 netif, IdemIpStatsIfCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->if_args.netif = netif;
    IDEMIP_STATS_IO(stats_mem)->if_args.id = id;
    Stats.if_read(stats_mem);
    return (IDEMIP_STATS_IO(stats_mem)->status == IDEMIP_OK) ? IDEMIP_STATS_IO(stats_mem)->value : 0xFFFFFFFFu;
}

static embed_u32 ctr(IdemIpStatsCounter id)
{
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = id;
    Stats.read(stats_mem);
    return (IDEMIP_STATS_IO(stats_mem)->status == IDEMIP_OK) ? IDEMIP_STATS_IO(stats_mem)->value : 0xFFFFFFFFu;
}

// A count of messages by their type, which a build without the table does not keep.
#define TYPED(n) ((embed_u32)(n) * IDEMIP_ENABLE_ICMP_MSG_STATS)

static embed_u32 icmp_ctr(embed_u8 ip_version, embed_u8 type, embed_bool out)
{
    IDEMIP_STATS_IO(stats_mem)->icmp_args.ip_version = ip_version;
    IDEMIP_STATS_IO(stats_mem)->icmp_args.type = type;
    IDEMIP_STATS_IO(stats_mem)->icmp_args.out = out;
    Stats.icmp_count(stats_mem);
    return (IDEMIP_STATS_IO(stats_mem)->status == IDEMIP_OK || !IDEMIP_ENABLE_ICMP_MSG_STATS)
               ? IDEMIP_STATS_IO(stats_mem)->value
               : 0xFFFFFFFFu;
}

static embed_u32 icmp_in(embed_u8 ip_version, embed_u8 type)
{
    return icmp_ctr(ip_version, type, EMBED_FALSE);
}

static embed_u32 icmp_out(embed_u8 ip_version, embed_u8 type)
{
    return icmp_ctr(ip_version, type, EMBED_TRUE);
}

#if IDEMIP_ENABLE_UDP
static embed_u16 bind_udp4(embed_u16 port)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 4u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    embed_u16 pcb = up->index;
    static embed_u8 local[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    up->bind_args.index = pcb;
    up->bind_args.ip = local;
    up->bind_args.port = port;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    return pcb;
}

#if IDEMIP_ENABLE_IPV6
static embed_u16 bind_udp6(embed_u16 port)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 6u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    embed_u16 pcb = up->index;
    up->bind_args.index = pcb;
    up->bind_args.ip = g_local_ip6;
    up->bind_args.port = port;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    return pcb;
}
#endif
#endif

static void wire_units(void)
{
    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
    ArpTable.clear(arp_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip4Reass.clear(ip4_reass_mem);
    IcmpIn.clear(icmp_in_mem);
    Igmp.clear(igmp_mem);
#if IDEMIP_ENABLE_IPV6
    Ip6Addr.clear(ip6_addr_mem);
    Ip6Reass.clear(ip6_reass_mem);
    Icmp6In.clear(icmp6_in_mem);
    Mld6.clear(mld6_mem);
#endif
    RawPcb.clear(raw_mem);
#if IDEMIP_ENABLE_UDP
    UdpPcb.clear(udp_mem);
    UdpLite.clear(udplite_mem);
#endif
#if IDEMIP_ENABLE_TCP
    TcpPcb.clear(tcp_pcb_mem);
    TcpIn.clear(tcp_in_mem);
    TcpIsn.reset(tcp_isn_mem);
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.key = g_isn_key;
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.key_len = EMBED_SIZEOF(g_isn_key);
    IDEMIP_TCP_ISN_IO(tcp_isn_mem)->seed_args.base = 0u;
    TcpIsn.seed(tcp_isn_mem);
#if IDEMIP_ENABLE_TCP_AO
    TcpAo.clear(tcp_ao_mem);
    TcpAo.clear(tcp_ao_peer_mem);
#endif
#endif

    Loopif.clear(loopif_mem);
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.addr4 = 0x7F000001u;
#if IDEMIP_ENABLE_IPV6
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.addr6 = g_lo6;
#endif
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.mtu = 1500u;
    IDEMIP_LOOPIF_IO(loopif_mem)->bind_args.index = 0u;
    Loopif.bind(loopif_mem);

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
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_BROADCAST |
                                  IDEMIP_NETIF_FLAG_ETHARP);
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
#if IDEMIP_ENABLE_IPV6
    ni->addr6_args.index = 0u;
    ni->addr6_args.addr = g_local_ip6;
    ni->addr6_args.state = IDEMIP_NETIF_ADDR6_PREFERRED;
    ni->addr6_args.preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    ni->addr6_args.valid_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
#endif
}

// --- frame building ----------------------------------------------------------

static embed_word build_eth(embed_u8 *f, const embed_u8 *dst, embed_u16 type)
{
    idemip_eth_build(f, dst, g_remote_mac, type);
    return IDEMIP_ETH_OFF_PAYLOAD;
}

static embed_word build_eth_tagged(embed_u8 *f, const embed_u8 *dst, embed_u16 type, embed_u16 vid)
{
    idemip_eth_build(f, dst, g_remote_mac, type);
    IDEMIP_VLAN_IO(vlan_mem)->build_args.frame = f;
    IDEMIP_VLAN_IO(vlan_mem)->build_args.type = type;
    IDEMIP_VLAN_IO(vlan_mem)->tag_args.vid = vid;
    IDEMIP_VLAN_IO(vlan_mem)->tag_args.pcp = 0u;
    IDEMIP_VLAN_IO(vlan_mem)->tag_args.dei = EMBED_FALSE;
    Vlan.build(vlan_mem);
    return IDEMIP_VLAN_OFF_PAYLOAD;
}

// A tag the build entry refuses to write, because RFC 6325 sec 4.1.1 reserves it. A switch that is
// broken or an attacker still puts it on the wire, so the suite writes the octets by hand.
static embed_word build_eth_tagged_raw(embed_u8 *f, const embed_u8 *dst, embed_u16 type, embed_u16 tci)
{
    idemip_eth_build(f, dst, g_remote_mac, (embed_u16)IDEMIP_VLAN_TPID);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + IDEMIP_VLAN_OFF_TCI, .val = tci, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + IDEMIP_VLAN_OFF_TYPE, .val = type, .width = MMGR_ENDIAN_16);
    return IDEMIP_VLAN_OFF_PAYLOAD;
}

static embed_word build_ip4(embed_u8 *f, embed_word off, embed_u8 proto, embed_u32 src, embed_u32 dst,
                            embed_word payload_len, embed_u16 flags_frag)
{
    IdemIpIp4Fields fields;
    fields = (IdemIpIp4Fields){0};
    fields.total_len = (embed_u16)(IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + payload_len);
    fields.id = 0x1234u;
    fields.flags_frag = flags_frag;
    fields.ttl = 64u;
    fields.proto = proto;
    fields.src = src;
    fields.dst = dst;
    idemip_ip4_build(f + off, &fields);
    return off + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN);
}

#if IDEMIP_ENABLE_UDP
static embed_word build_udp(embed_u8 *f, embed_word off, embed_u16 sport, embed_u16 dport, embed_word data_len)
{
    idemip_udp_build(f + off, sport, dport, (embed_u16)(IDEMIP_UDP_HDR_LEN + data_len));
    fill_bytes(f + off + IDEMIP_UDP_HDR_LEN, 0xAB, data_len);
    return (embed_word)(off + IDEMIP_UDP_HDR_LEN + data_len);
}

// The checksum over the pseudo-header RFC 768 prefixes, written into the datagram already at off.
// Left zero, an IPv4 datagram still arrives (RFC 768's "no checksum" encoding) but an IPv6 one must
// not (RFC 8200 sec 8.1), so a frame built without this tests less than it appears to.
static void seal_udp4(embed_u8 *f, embed_word off, embed_u32 src, embed_u32 dst)
{
    embed_u8 *u = f + off;
    embed_word len = (embed_word)idemip_udp_len(u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = u + IDEMIP_UDP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = u + IDEMIP_UDP_OFF_CKSUM,
               .val = idemip_udp_cksum_compute(u, len, src, dst), .width = MMGR_ENDIAN_16);
}

static void seal_udp6(embed_u8 *f, embed_word off, const embed_u8 *src, const embed_u8 *dst)
{
    embed_u8 *u = f + off;
    embed_word len = (embed_word)idemip_udp_len(u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = u + IDEMIP_UDP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, src, dst, (embed_u32)len, IDEMIP_IP6_NH_UDP);
    embed_u16 c = idemip_cksum_final(idemip_cksum_accum(sum, u, len));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = u + IDEMIP_UDP_OFF_CKSUM,
               .val = (c == 0u) ? (embed_u16)IDEMIP_UDP_CKSUM_ZERO_AS : c, .width = MMGR_ENDIAN_16);
}
#endif

static embed_word build_icmp_echo(embed_u8 *f, embed_word off, embed_word data_len)
{
    f[off + IDEMIP_ICMP_OFF_TYPE] = IDEMIP_ICMP_ECHO;
    f[off + 1u] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 4u, .val = 0x0AAAu, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 6u, .val = 0x0001u, .width = MMGR_ENDIAN_16);
    fill_bytes(f + off + IDEMIP_ICMP_ECHO_HDR_LEN, 0x77, data_len);
    embed_word len = IDEMIP_ICMP_ECHO_HDR_LEN + data_len;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 2u, .val = idemip_cksum(f + off, len),
               .width = MMGR_ENDIAN_16);
    return off + len;
}

// One RFC 792 error message: the eight-octet header the five error types share, then the "Internet
// Header + 64 bits of Original Data Datagram" that RFC 1122 sec 3.2.2's demux reads out of it.
// @p gateway is the Redirect's own field, and is the unused word for the other four.
static embed_word build_icmp_error(embed_u8 *f, embed_word off, embed_u8 type, embed_u32 gateway)
{
    mmgr_buf_zero(f + off, IDEMIP_ICMP_ERR_HDR_LEN);
    f[off + IDEMIP_ICMP_OFF_TYPE] = type;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 4u, .val = gateway, .width = MMGR_ENDIAN_32);
    const embed_word quoted =
        build_ip4(f, off + IDEMIP_ICMP_OFF_QUOTE, IDEMIP_IP4_PROTO_UDP, LOCAL_IP4, REMOTE_IP4, 8u, 0u);
    mmgr_buf_zero(f + quoted, 8u);
    const embed_word len = (embed_word)((quoted + 8u) - off);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 2u, .val = idemip_cksum(f + off, len),
               .width = MMGR_ENDIAN_16);
    return off + len;
}

static embed_word build_ip4_echo(embed_u8 *f, embed_word off, embed_u32 src, embed_u32 dst)
{
    embed_word ip = off;
    off = build_ip4(f, off, IDEMIP_IP4_PROTO_ICMP, src, dst, IDEMIP_ICMP_ECHO_HDR_LEN + 4u, 0u);
    embed_word end = build_icmp_echo(f, off, 4u);
    idemip_ip4_set_total_len(f + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(f + ip);
    return end;
}

#if IDEMIP_ENABLE_IPV6
static embed_word build_echo6_frame(void);
#endif

static embed_word build_arp(embed_u8 *f, embed_word off, embed_u16 op, embed_u32 tpa)
{
    if (op == IDEMIP_ARP_OP_REQUEST)
    {
        idemip_arp_build_request(f + off, g_remote_mac, REMOTE_IP4, tpa);
    }
    else
    {
        idemip_arp_build_reply(f + off, g_remote_mac, REMOTE_IP4, g_local_mac, tpa);
    }
    return off + IDEMIP_ARP_LEN;
}

#if IDEMIP_ENABLE_IPV6
static embed_word build_ip6(embed_u8 *f, embed_word off, embed_u8 next_hdr, const embed_u8 *src, const embed_u8 *dst,
                            embed_word payload_len)
{
    IdemIpIp6BuildArgs a;
    a = (IdemIpIp6BuildArgs){0};
    a.src = src;
    a.dst = dst;
    a.payload_len = (embed_u16)payload_len;
    a.next_hdr = next_hdr;
    a.hop_limit = 64u;
    idemip_ip6_build(f + off, &a);
    return off + IDEMIP_IPV6_HDR_LEN;
}
#endif

// The random word every input in this file is handed. Deliberately unequal to the now_ms below it,
// and deliberately large in its high half, since that is the half a draw scales by: a path that
// reached for the clock instead would come out at the bottom of its range rather than here.
#define DISPATCH_TEST_RAND 0x5A5A0000u
static embed_u32 g_rand = DISPATCH_TEST_RAND;

// The datagrams of one IP version that reached an end in dispatch, by the ends of stats.h.
static embed_u32 ended(embed_u8 ip_version)
{
    static const IdemIpStatsCounter ends[][2] = {
        {IDEMIP_STAT_IP4_IN_HDR_ERRORS, IDEMIP_STAT_IP6_IN_HDR_ERRORS},
        {IDEMIP_STAT_IP4_IN_TRUNCATED_PKTS, IDEMIP_STAT_IP6_IN_TRUNCATED_PKTS},
        {IDEMIP_STAT_IP4_IN_ADDR_ERRORS, IDEMIP_STAT_IP6_IN_ADDR_ERRORS},
        {IDEMIP_STAT_IP4_IN_DISCARDS, IDEMIP_STAT_IP6_IN_DISCARDS},
        {IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS, IDEMIP_STAT_IP6_IN_UNKNOWN_PROTOS},
        {IDEMIP_STAT_IP4_IN_DELIVERS, IDEMIP_STAT_IP6_IN_DELIVERS},
        {IDEMIP_STAT_IP4_REASM_REQDS, IDEMIP_STAT_IP6_REASM_REQDS},
    };
    embed_u32 sum = 0u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(ends) / EMBED_SIZEOF(ends[0]); i++)
    {
        sum += ctr(ends[i][(ip_version == 6u) ? 1u : 0u]);
    }
    return sum;
}

// The frames of one interface that counted, by RFC 3635 sec 3.2.6.
static embed_u32 if_ended(embed_u8 netif)
{
    static const IdemIpStatsIfCounter ends[] = {IDEMIP_STAT_IF_IN_UCAST_PKTS,     IDEMIP_STAT_IF_IN_MULTICAST_PKTS,
                                                IDEMIP_STAT_IF_IN_BROADCAST_PKTS, IDEMIP_STAT_IF_IN_DISCARDS,
                                                IDEMIP_STAT_IF_IN_ERRORS,         IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS};
    embed_u32 sum = 0u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(ends) / EMBED_SIZEOF(ends[0]); i++)
    {
        sum += if_ctr(netif, ends[i]);
    }
    return sum;
}

// A case with no counter set bound sets it, so input reads no counts.
static embed_bool g_no_counters = EMBED_FALSE;

// Give one frame to dispatch. RFC 4293 sec 3.2.3 has a Case diagram, where each datagram leaves at one place. So each
// frame of this suite reaches one end, or goes to the caller to forward. A BUSY frame comes again. The interface counts
// each frame one time also.
static void input(embed_u8 *w, embed_word len, embed_u8 netif, embed_u16 desc)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(w);
    const embed_u32 open4 = ctr(IDEMIP_STAT_IP4_IN_RECEIVES) - ended(4u);
    const embed_u32 open6 = ctr(IDEMIP_STAT_IP6_IN_RECEIVES) - ended(6u);
    const embed_u32 frames = if_ended(netif);
    io->input_args.frame = g_frame;
    io->input_args.len = len;
    io->input_args.out = g_out;
    io->input_args.out_cap = EMBED_SIZEOF(g_out);
    io->input_args.now_ms = 1000u;
    io->input_args.rand = g_rand;
    io->input_args.desc = desc;
    io->input_args.netif = netif;
    io->input_args.again = EMBED_FALSE;
    Dispatch.input(w);
    if (io->status != IDEMIP_ERR && !g_no_counters)
    {
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(frames + 1u, if_ended(netif), "the interface did not count the frame once");
    }
    if (io->status != IDEMIP_BUSY && !g_no_counters)
    {
        const embed_u32 still4 = ctr(IDEMIP_STAT_IP4_IN_RECEIVES) - ended(4u) - open4;
        const embed_u32 still6 = ctr(IDEMIP_STAT_IP6_IN_RECEIVES) - ended(6u) - open6;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, still4, "an IPv4 datagram did not reach one end");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, still6, "an IPv6 datagram did not reach one end");
    }
}

void setUp(void)
{
    g_no_counters = EMBED_FALSE;
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_dispatch);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_dispatch);
    idemip_test_borrow(&stats_mem, STATS_MEM_BYTES, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, NETIF_MEM_BYTES, idemip_owner_netif);
    idemip_test_borrow(&loopif_mem, LOOPIF_MEM_BYTES, idemip_owner_loopif);
    idemip_test_borrow(&vlan_mem, VLAN_MEM_BYTES, idemip_owner_vlan);
    idemip_test_borrow(&arp_mem, ARP_MEM_BYTES, idemip_owner_arp);
    idemip_test_borrow(&ip4_addr_mem, IP4_ADDR_MEM_BYTES, idemip_owner_ip4_addr);
    idemip_test_borrow(&ip4_reass_mem, IP4_REASS_MEM_BYTES, idemip_owner_ip4_reass);
    idemip_test_borrow(&icmp_in_mem, ICMP_IN_MEM_BYTES, idemip_owner_icmp_in);
    idemip_test_borrow(&igmp_mem, IGMP_MEM_BYTES, idemip_owner_igmp);
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&ip6_addr_mem, IP6_ADDR_MEM_BYTES, idemip_owner_ip6_addr);
    idemip_test_borrow(&ip6_reass_mem, IP6_REASS_MEM_BYTES, idemip_owner_ip6_reass);
    idemip_test_borrow(&icmp6_in_mem, ICMP6_IN_MEM_BYTES, idemip_owner_icmp6_in);
    idemip_test_borrow(&mld6_mem, MLD6_MEM_BYTES, idemip_owner_mld6);
#endif
    idemip_test_borrow(&raw_mem, RAW_MEM_BYTES, idemip_owner_raw_pcb);
#if IDEMIP_ENABLE_UDP
    idemip_test_borrow(&udp_mem, UDP_MEM_BYTES, idemip_owner_udp_pcb);
#if IDEMIP_ENABLE_UDP_OPTIONS
    idemip_test_borrow(&g_udp_reass, IDEMIP_UDP_REASS_BORROW, idemip_owner_udp_reass);
#endif
    idemip_test_borrow(&udplite_mem, UDPLITE_MEM_BYTES, idemip_owner_udplite);
#endif
#if IDEMIP_ENABLE_TCP
    idemip_test_borrow(&tcp_pcb_mem, TCP_PCB_MEM_BYTES, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_in_mem, TCP_IN_MEM_BYTES, idemip_owner_tcp_in);
    idemip_test_borrow(&tcp_isn_mem, TCP_ISN_MEM_BYTES, idemip_owner_tcp_isn);
#if IDEMIP_ENABLE_TCP_AO
    idemip_test_borrow(&tcp_ao_mem, TCP_AO_MEM_BYTES, idemip_owner_tcp_ao);
    idemip_test_borrow(&tcp_ao_peer_mem, TCP_AO_MEM_BYTES, idemip_owner_tcp_ao);
#endif
#endif
    idemip_test_borrow(&phy_mem, PHY_MEM_BYTES, idemip_owner_phy);
    g_rand = DISPATCH_TEST_RAND;
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = phy_mem, .val = 0, .bytes = PHY_MEM_BYTES);
    wire_units();
    Dispatch.clear(work_a);
    Dispatch.clear(work_b);
    bind_all(work_a);
    if_untagged(work_a, 0u);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    Dispatch.clear(EMBED_NULL);
    Dispatch.bind(EMBED_NULL);
    Dispatch.if_bind(EMBED_NULL);
    Dispatch.if_get(EMBED_NULL);
    Dispatch.input(EMBED_NULL);
#if IDEMIP_ENABLE_TCP
    Dispatch.tcp_deliver(EMBED_NULL);
    Dispatch.tcp_ack(EMBED_NULL);
    Dispatch.wait(EMBED_NULL);
#endif
    TEST_PASS();
}

// A zeroed borrow is not this module's until clear has marked it, so every entry refuses one.
void test_every_entry_refuses_an_uncleared_borrow(void)
{
    static _Alignas(8) embed_u8 raw[IDEMIP_DISPATCH_BORROW];
    EMBED_CALL(memor.set, MemoriaCfg, .dst = raw, .val = 0, .bytes = EMBED_SIZEOF(raw));
    Dispatch.bind(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);
    Dispatch.if_bind(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);
    Dispatch.if_get(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);
    Dispatch.input(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);
#if IDEMIP_ENABLE_TCP
    Dispatch.tcp_deliver(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);
    Dispatch.tcp_ack(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);
    Dispatch.wait(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);
#endif
}

// The borrow IS the instance, and the operand block is in it, so two paths share no byte at all.
void test_two_borrows_share_no_byte(void)
{
    bind_all(work_b);
    if_tagged(work_a, 0u, VID_OURS);
    if_tagged(work_b, 0u, VID_THEIRS);

    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_UINT16(VID_OURS, IDEMIP_DISPATCH_IO(work_a)->vid);
    IDEMIP_DISPATCH_IO(work_b)->if_args.index = 0u;
    Dispatch.if_get(work_b);
    TEST_ASSERT_EQUAL_UINT16(VID_THEIRS, IDEMIP_DISPATCH_IO(work_b)->vid);

    // And a's row is still a's after b's call.
    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_UINT16(VID_OURS, IDEMIP_DISPATCH_IO(work_a)->vid);
}

// An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change
// what this one reports.
void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    bind_all(work_b);
    if_tagged(work_a, 0u, VID_OURS);
    if_tagged(work_b, 0u, VID_THEIRS);

    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    embed_u16 first = IDEMIP_DISPATCH_IO(work_a)->vid;
    IDEMIP_DISPATCH_IO(work_b)->if_args.index = 0u;
    Dispatch.if_get(work_b);
    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_UINT16(first, IDEMIP_DISPATCH_IO(work_a)->vid);
}

// The map is published, so a reader can see every region without opening the .c. The regions are in
// order, none overlaps the one before it, and the last ends inside the borrow.
void test_the_published_offsets_are_ordered_and_fit(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_DISPATCH_OFF_IO);
    TEST_ASSERT_TRUE(IDEMIP_DISPATCH_OFF_CTX >= EMBED_SIZEOF(DispatchIo));
    TEST_ASSERT_TRUE(IDEMIP_DISPATCH_OFF_IF >= IDEMIP_DISPATCH_OFF_CTX);
    TEST_ASSERT_TRUE(IDEMIP_DISPATCH_OFF_PCB > IDEMIP_DISPATCH_OFF_IF);
    TEST_ASSERT_TRUE(IDEMIP_DISPATCH_OFF_END > IDEMIP_DISPATCH_OFF_PCB);
    TEST_ASSERT_TRUE(IDEMIP_DISPATCH_OFF_END <= IDEMIP_DISPATCH_BORROW);
}

void test_input_refuses_a_null_frame_and_a_bad_interface(void)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->input_args.frame = EMBED_NULL;
    io->input_args.len = 64u;
    io->input_args.netif = 0u;
    Dispatch.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    io->input_args.frame = g_frame;
    io->input_args.len = 0u;
    Dispatch.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    io->input_args.len = 64u;
    io->input_args.netif = (embed_u8)IDEMIP_NETIF_COUNT;
    Dispatch.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// --- the link layer, and what each drop counts -------------------------------

// RFC 3635 sec 3.2.5: the octet counters "MUST include all octets in valid frames sent or received on the interface,
// including the MAC header and FCS", and a discard and an unknown protocol are valid frames. "They also do not include
// octets in received invalid frames". The loopback interface has no FCS.
void test_a_valid_frame_counts_its_octets_with_the_fcs(void)
{
    const embed_word off = build_eth(g_frame, g_local_mac, 0x9999u);
    input(work_a, off + 46u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(64u, if_ctr(0u, IDEMIP_STAT_IF_IN_OCTETS));
    input(work_a, IDEMIP_ETH_HDR_LEN - 1u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(64u, if_ctr(0u, IDEMIP_STAT_IF_IN_OCTETS), "an invalid frame counted its octets");

    if_untagged(work_a, 1u);
    input(work_a, off + 46u, 1u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 wire = if_ctr(1u, IDEMIP_STAT_IF_IN_OCTETS);
    IDEMIP_NETIF_IO(netif_mem)->if_args.index = 1u;
    Netif.get(netif_mem);
    const embed_bool loopback =
        (embed_bool)(IDEMIP_NETIF_IO(netif_mem)->status == IDEMIP_OK &&
                     (IDEMIP_NETIF_IO(netif_mem)->flags & (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK) != 0u);
    TEST_ASSERT_EQUAL_UINT32(loopback ? 60u : 64u, wire);
}

// RFC 2863 sec 6: ifInMulticastPkts and ifInBroadcastPkts count by the address "at this sub-layer", which is the MAC
// address. A frame with a fault in its IP header came through the interface, so it is a delivery there.
void test_the_mac_address_picks_the_packet_counter(void)
{
    static const embed_u8 group[IDEMIP_MAC_LEN] = {0x01, 0x00, 0x5E, 0x00, 0x00, 0x01};
    const embed_u8 *const to[] = {g_local_mac, group, g_bcast_mac};
    static const IdemIpStatsIfCounter id[] = {IDEMIP_STAT_IF_IN_UCAST_PKTS, IDEMIP_STAT_IF_IN_MULTICAST_PKTS,
                                              IDEMIP_STAT_IF_IN_BROADCAST_PKTS};
    for (embed_word i = 0u; i < 3u; i++)
    {
        const embed_word off = build_eth(g_frame, to[i], (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        const embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
        g_frame[off + 8u] ^= 0xFFu;
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, id[i]));
        TEST_ASSERT_EQUAL_UINT32((embed_u32)i + 1u, ctr(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    }
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
}

// A frame whose reply has no transmit buffer reports BUSY, and the caller gives it again. RFC 4293 sec 5 and RFC 2863
// sec 6 count datagrams and frames, and it is one of each.
void test_a_frame_that_comes_again_after_busy_counts_once(void)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    for (int kind = 0; kind < 3; kind++)
    {
        embed_word end = 0u;
        const embed_u8 version = (kind == 2) ? 6u : 4u;
        if (kind == 0)
        {
            end = build_arp(g_frame, build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP),
                            IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
        }
        else if (kind == 1)
        {
            end = build_ip4_echo(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4), REMOTE_IP4,
                                 LOCAL_IP4);
        }
        else
        {
#if IDEMIP_ENABLE_IPV6
            end = build_echo6_frame();
#else
            break;
#endif
        }
        const embed_u32 frames = if_ended(0u);
        const embed_u32 octets = if_ctr(0u, IDEMIP_STAT_IF_IN_OCTETS);
        const embed_u32 ip = ctr(IDEMIP_STAT_IP4_IN_RECEIVES) + ctr(IDEMIP_STAT_IP6_IN_RECEIVES);
        const embed_u32 done = ended(version);
        const embed_u32 icmp = ctr(IDEMIP_STAT_ICMP4_IN_MSGS) + ctr(IDEMIP_STAT_ICMP6_IN_MSGS);
        io->input_args.frame = g_frame;
        io->input_args.len = end;
        io->input_args.netif = 0u;
        io->input_args.desc = IDEMIP_DISPATCH_DESC_NONE;
        // The first call and one retry find no buffer.
        for (int turn = 0; turn < 3; turn++)
        {
            io->input_args.out = (turn < 2) ? EMBED_NULL : g_out;
            io->input_args.out_cap = (turn < 2) ? 0u : EMBED_SIZEOF(g_out);
            io->input_args.again = (turn > 0) ? EMBED_TRUE : EMBED_FALSE;
            Dispatch.input(work_a);
            TEST_ASSERT_EQUAL_INT((turn < 2) ? IDEMIP_BUSY : IDEMIP_OK, io->status);
            TEST_ASSERT_FALSE(io->input_args.again);
        }
        TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
        TEST_ASSERT_EQUAL_UINT32(frames + 1u, if_ended(0u));
        TEST_ASSERT_EQUAL_UINT32(octets + (embed_u32)end + 4u, if_ctr(0u, IDEMIP_STAT_IF_IN_OCTETS));
        const embed_u32 one = (kind == 0) ? 0u : 1u;
        TEST_ASSERT_EQUAL_UINT32(ip + one, ctr(IDEMIP_STAT_IP4_IN_RECEIVES) + ctr(IDEMIP_STAT_IP6_IN_RECEIVES));
        TEST_ASSERT_EQUAL_UINT32(done + one, ended(version));
        TEST_ASSERT_EQUAL_UINT32(icmp + one, ctr(IDEMIP_STAT_ICMP4_IN_MSGS) + ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
    }
}

// Shorter than the Ethernet II header it claims: ifInErrors, "contained errors preventing them from
// being deliverable to a higher-layer protocol".
void test_a_short_frame_is_an_error_not_a_discard(void)
{
    input(work_a, 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
}

// A frame that holds the Ethernet II header and the C-Tag TPID, but stops before the end of the tag,
// is shorter than the header it claims. It is also ifInErrors.
void test_a_frame_cut_inside_its_vlan_tag_is_short(void)
{
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_VLAN_TPID);
    input(work_a, IDEMIP_VLAN_HDR_LEN - 1u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS));
}

// A type code nothing here handles: ifInUnknownProtos, "discarded because of an unknown or
// unsupported protocol". The frame is intact, so it is neither an error nor a discard.
void test_an_unhandled_ethertype_counts_unknown_protos(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, 0x88CCu);
    input(work_a, off + 46u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_ETHERTYPE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
}

// --- the VLAN policy, which lives here and not in the parser -----------------

// An untagged interface accepts every frame.
void test_an_untagged_interface_accepts_an_untagged_frame(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_FALSE(IDEMIP_DISPATCH_IO(work_a)->tagged);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
}

// An untagged interface accepts a tagged frame too, and reads the payload behind the tag.
void test_an_untagged_interface_accepts_a_tagged_frame(void)
{
    embed_word off = build_eth_tagged(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4, VID_THEIRS);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE(IDEMIP_DISPATCH_IO(work_a)->tagged);
    TEST_ASSERT_EQUAL_UINT16(VID_THEIRS, IDEMIP_DISPATCH_IO(work_a)->vid);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_VLAN_OFF_PAYLOAD, IDEMIP_DISPATCH_IO(work_a)->ip_off);
}

// A tagged interface accepts its own VLAN ID.
void test_a_tagged_interface_accepts_its_own_vid(void)
{
    if_tagged(work_a, 0u, VID_OURS);
    embed_word off = build_eth_tagged(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4, VID_OURS);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
}

// A tagged interface discards the rest. RFC 1213 ifInDiscards: "chosen to be discarded even though no
// errors had been detected". The frame is intact, so this is not ifInErrors.
void test_a_tagged_interface_discards_another_vid(void)
{
    if_tagged(work_a, 0u, VID_OURS);
    embed_word off = build_eth_tagged(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4, VID_THEIRS);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_VLAN_POLICY, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS));
}

// The count alone cannot be acted on, so the offending VLAN ID is recorded beside it. It rises and
// falls rather than accumulating, so it is a Gauge (RFC 1155 sec 3.2.3.4): assigned, never bumped.
void test_a_policy_drop_records_the_offending_vid(void)
{
    if_tagged(work_a, 0u, VID_OURS);
    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_DISPATCH_VID_NONE, IDEMIP_DISPATCH_IO(work_a)->last_vid);

    embed_word off = build_eth_tagged(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4, VID_THEIRS);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT16(VID_THEIRS, IDEMIP_DISPATCH_IO(work_a)->last_vid);

    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_UINT16(VID_THEIRS, IDEMIP_DISPATCH_IO(work_a)->last_vid);

    // A second drop on another VLAN assigns, and does not accumulate.
    off = build_eth_tagged(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4, 300u);
    end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_UINT16(300u, IDEMIP_DISPATCH_IO(work_a)->last_vid);
}

// THE SENTINEL IS 4095 AND NOT 0. RFC 6325 sec 4.1.1: "VLAN ID zero is the null VLAN identifier and
// indicates that no VLAN is specified", which is a priority-tagged frame and a real value on the
// wire. A drop of one records 0, which must read as a drop and not as "nothing discarded".
void test_a_discarded_priority_tagged_frame_records_zero_not_the_sentinel(void)
{
    if_tagged(work_a, 0u, VID_OURS);
    embed_word off = build_eth_tagged(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4, IDEMIP_VLAN_VID_NULL);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_VLAN_POLICY, IDEMIP_DISPATCH_IO(work_a)->drop);
    IDEMIP_DISPATCH_IO(work_a)->if_args.index = 0u;
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_VLAN_VID_NULL, IDEMIP_DISPATCH_IO(work_a)->last_vid);
    TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_DISPATCH_VID_NONE, IDEMIP_DISPATCH_IO(work_a)->last_vid);
}

// RFC 6325 sec 4.1.1: "The VLAN ID 0xFFF MUST NOT be used", and a receiver "MUST discard any frame"
// carrying it. A value the standard forbids on the wire makes the frame malformed, so it is
// ifInErrors and not the deliberate ifInDiscards.
void test_the_reserved_vid_is_an_error_not_a_policy_discard(void)
{
    if_tagged(work_a, 0u, VID_OURS);
    embed_word off = build_eth_tagged_raw(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4,
                                          (embed_u16)IDEMIP_VLAN_VID_RESERVED);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_VLAN_RESERVED, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
}

// The reserved VLAN ID is refused on an untagged interface too, the frame being malformed however
// this interface is configured.
void test_the_reserved_vid_is_refused_on_an_untagged_interface(void)
{
    embed_word off = build_eth_tagged_raw(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4,
                                          (embed_u16)IDEMIP_VLAN_VID_RESERVED);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_VLAN_RESERVED, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
}

// RFC 6325 sec 4.1.1 runs the usable range 0x001 through 0xFFE, so a membership outside it names no
// VLAN and cannot be configured.
void test_if_bind_refuses_a_membership_outside_the_usable_range(void)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->if_args.index = 0u;
    io->if_args.tagged = EMBED_TRUE;
    io->if_args.vid = IDEMIP_VLAN_VID_NULL;
    Dispatch.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    io->if_args.vid = (embed_u16)IDEMIP_VLAN_VID_RESERVED;
    Dispatch.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    io->if_args.vid = (embed_u16)IDEMIP_VLAN_VID_LAST;
    Dispatch.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

void test_if_bind_and_if_get_refuse_an_index_past_the_table(void)
{
    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->if_args.index = (embed_u8)IDEMIP_NETIF_COUNT;
    io->if_args.tagged = EMBED_FALSE;
    Dispatch.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    Dispatch.if_get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// clear leaves every row saying nothing has been discarded, which is 4095 and never 0.
void test_clear_sets_every_row_to_the_sentinel(void)
{
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_NETIF_COUNT; i++)
    {
        IDEMIP_DISPATCH_IO(work_a)->if_args.index = i;
        Dispatch.if_get(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_DISPATCH_VID_NONE, IDEMIP_DISPATCH_IO(work_a)->last_vid);
    }
}

// --- IPv4, the five steps of RFC 1122 sec 3.1 --------------------------------

// (1) verifies that the datagram is correctly formatted. RFC 792: "If the gateway or host processing a datagram finds a
// problem with the header parameters such that it cannot complete processing the datagram it must discard the
// datagram."
//
// RFC 1812 sec 4.2.2.5: "a router MUST verify the IP checksum of any packet that is received, and MUST discard messages
// containing invalid checksums."
// RFC 1812 sec 4.2.2.5: "The router MUST NOT provide a means to disable this checksum verification."
// RFC 1812 sec 5.2.2: "it MUST be silently discarded, and the error SHOULD be logged."
void test_a_bad_ipv4_checksum_is_a_header_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    idemip_ip4_set_cksum(g_frame + ip, (embed_u16)(idemip_ip4_cksum(g_frame + ip) ^ 0xFFFFu));
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
}

// (2) verifies that it is destined to the local host. This dispatch has no forwarding unit, so it is the receive path
// of a host, and a datagram for another one is an address error.
//
// RFC 1122 sec 3.1: "a host SHOULD provide the capability of logging the error (see Section 1.2.3), including the
// contents of the silently-discarded datagram, and SHOULD record the event in a statistics counter"
// RFC 1122 sec 3.2.1.3: "A host MUST silently discard an incoming datagram that is not destined for the host."
// RFC 1812 sec 4.2.1: "a router SHOULD provide the capability of logging the error (see Section [1.3.3]), including the
// contents of the silently discarded datagram, and SHOULD count datagrams discarded."
void test_a_host_drops_a_datagram_for_another_one(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, OTHER_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, IDEMIP_DISPATCH_IO(work_a)->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_ADDR_ERRORS));
}

// RFC 1122 sec 3.2.1.3 case (c) "{ -1, -1 }", the limited broadcast, is this host's. RFC 919 sec 5: "With broadcasting,
// a host must compare the destination address not only against the host's addresses, but also against the possible
// broadcast addresses for that host."
//
// RFC 1812 sec 4.2.2.11: "A router MUST receive and process normally any packets with a broadcast destination address."
// RFC 1812 sec 4.2.3.1: "A router MUST receive limited broadcasts."
void test_the_limited_broadcast_is_local(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, 0xFFFFFFFFu);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u);
    // The address is one of this host, and ICMP gives no answer to an Echo Request to a broadcast address.
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 1122 sec 3.2.1.3 case (e) "{ <Network-number>, <Subnet-number>, -1 }", the directed broadcast
// of the receiving interface's own subnet, is this host's too. RFC 919 sec 4: "The receiving IP layer must be able to
// recognize this address as well as its own."
void test_the_directed_broadcast_of_our_subnet_is_local(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4 | ~NETMASK4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u);
    // The address is one of this host, and ICMP gives no answer to an Echo Request to a broadcast address.
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop);

    // Another host of the subnet is not this one, so the address check drops the datagram.
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4 ^ 0x40u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);

    // The rule that decision rests on, in the unit that owns it. Nothing else in dispatch tells a
    // directed broadcast from a host address in the same subnet.
    Ip4AddrIo *ia = IDEMIP_IP4_ADDR_IO(ip4_addr_mem);
    ia->match_args.addr = LOCAL_IP4 | ~NETMASK4;
    ia->match_args.net = LOCAL_IP4;
    ia->match_args.netmask = NETMASK4;
    Ip4Addr.match(ip4_addr_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ia->status);
    TEST_ASSERT_TRUE(ia->on_subnet);
    TEST_ASSERT_TRUE_MESSAGE(ia->is_broadcast, "the all-ones host part is the subnet's directed broadcast");

    ia->match_args.addr = REMOTE_IP4;
    ia->match_args.net = LOCAL_IP4;
    ia->match_args.netmask = NETMASK4;
    Ip4Addr.match(ip4_addr_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ia->status);
    TEST_ASSERT_TRUE(ia->on_subnet);
    TEST_ASSERT_FALSE_MESSAGE(ia->is_broadcast, "a host address on the subnet is not its broadcast");
}

// RFC 4293 sec 5: the count of IPv4 octets. The Total Length of a good header gives them, because RFC 894 pads a short
// frame and has no padding in that length. A multicast and a broadcast datagram count apart, for a group that this host
// never joined also. An IPv4 frame with too few octets for its datagram is truncated, and one with a bad header is not.
//
// RFC 1812 sec 4.2.2.11: "A router MUST receive and process normally any packets sent to a multicast destination
// address that the router has asked to receive."
// RFC 1812 sec 5.2.2: "it still MUST discard the packet and still SHOULD log the error."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInReceives MUST be counted here."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInMcastPkts MUST be counted here."
void test_ipv4_octets_groups_and_truncation_count_as_rfc_4293_has_them(void)
{
    static const struct
    {
        embed_u32 dst;
        embed_u32 mcast;
        embed_u32 bcast;
    } rows[] = {{LOCAL_IP4, 0u, 0u}, {0xE0000105u, 1u, 0u}, {0xFFFFFFFFu, 0u, 1u}, {0xC00002FFu, 0u, 1u}};
    const embed_word ip = IDEMIP_ETH_HDR_LEN;
    embed_u32 octets = 0u;
    embed_u32 mcast = 0u;
    embed_u32 bcast = 0u;
    embed_word end = 0u;
    for (embed_word row = 0u; row < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); row++)
    {
        const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        end = build_ip4_echo(g_frame, off, REMOTE_IP4, rows[row].dst);
        const embed_u32 total = idemip_ip4_total_len(g_frame + ip);
        input(work_a, end + 6u, 0u, IDEMIP_DISPATCH_DESC_NONE);
        octets += total;
        mcast += rows[row].mcast;
        bcast += rows[row].bcast;
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(octets, ctr(IDEMIP_STAT_IP4_IN_OCTETS), "the padding of the frame counted");
        TEST_ASSERT_EQUAL_UINT32(mcast, ctr(IDEMIP_STAT_IP4_IN_MCAST_PKTS));
        TEST_ASSERT_EQUAL_UINT32(mcast * total, ctr(IDEMIP_STAT_IP4_IN_MCAST_OCTETS));
        TEST_ASSERT_EQUAL_UINT32(bcast, ctr(IDEMIP_STAT_IP4_IN_BCAST_PKTS));
    }

    // The frame stops one octet before the end of the datagram, then inside the header.
    const embed_word cut[] = {(embed_u16)((embed_u16)end - 1u), ip + IDEMIP_IPV4_HDR_LEN - 1u};
    for (embed_word i = 0u; i < 2u; i++)
    {
        input(work_a, cut[i], 0u, IDEMIP_DISPATCH_DESC_NONE);
        octets += (embed_u32)(cut[i] - ip);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop);
        TEST_ASSERT_EQUAL_UINT32((embed_u32)i + 1u, ctr(IDEMIP_STAT_IP4_IN_TRUNCATED_PKTS));
        TEST_ASSERT_EQUAL_UINT32(octets, ctr(IDEMIP_STAT_IP4_IN_OCTETS));
    }
    // A header of 60 octets in a frame with 20 of them.
    g_frame[ip] = 0x4Fu;
    input(work_a, ip + IDEMIP_IPV4_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP4_IN_TRUNCATED_PKTS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_IN_HDR_ERRORS));

    // A Version of 5, an IHL of 4, a Total Length below the header, and a bad checksum on a cut datagram.
    static const embed_u8 first[] = {0x55u, 0x44u, 0x45u, 0x45u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(first); i++)
    {
        const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
        g_frame[ip] = first[i];
        if (i == 2u)
        {
            idemip_ip4_set_total_len(g_frame + ip, 10u);
        }
        if (i != 3u)
        {
            idemip_ip4_recksum(g_frame + ip);
        }
        else
        {
            g_frame[ip + 8u] ^= 0xFFu;
        }
        input(work_a, (embed_word)((i == 3u) ? (end - 1u) : end), 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_UINT32((embed_u32)i + 1u, ctr(IDEMIP_STAT_IP4_IN_HDR_ERRORS));
        TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_IP4_IN_TRUNCATED_PKTS));
    }
}

// A class D group this node never joined is not this host's, and RFC 4293 ipSystemStatsInAddrErrors counts it.
void test_a_group_we_never_joined_is_an_address_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, 0xE0000105u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_ADDR_ERRORS));
}

#if IDEMIP_ENABLE_UDP

// (5) passes the encapsulated message to the appropriate transport-layer protocol module.
void test_a_bound_udp_port_takes_the_datagram(void)
{
    embed_u16 pcb = bind_udp4(4001u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 4u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_DELIVERS));
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_UCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_MULTICAST_PKTS));
}

// RFC 1122 sec 3.2.1.3 case (g): "{ 127, <any> } Internal host loopback address. Addresses of this
// form MUST NOT appear outside a host." A 127/8 destination that arrived on a wire is discarded for
// that reason, and the interface no wire reaches is the exception - there the address is this host's
// and loopif is what owns it. The two outcomes are told apart by where the datagram stops: an address
// error at the IP layer, or the transport, which then has no binding for port 4001.
void test_a_loopback_interface_carries_the_address_loopif_owns(void)
{
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK;
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, 0x7F000001u, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, 0x7F000001u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "the address loopif owns was not this host's on the loopback interface");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP4_IN_ADDR_ERRORS),
                                     "a datagram that reached the transport was counted as an address error");
}

// The other half of case (g). loopif answers for the whole "{ 127, <any> }" block, so on a loopback
// interface every address in it is this host's - and every address outside it is not loopif's to
// answer for. The interface's own address arriving there is not the loopback address, so loopif hands
// it back and the interface table is what recognizes it.
void test_an_address_outside_the_loopback_block_is_not_loopifs_to_own(void)
{
    embed_u16 pcb = bind_udp4(4001u);
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK;
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_UDP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "the interface's own address was not recognized on a loopback interface");
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
}

#if IDEMIP_ENABLE_IPV6

// The RFC 4291 sec 2.5.3 twin: the loopback address is one address, so an address that is not it is
// not the loopback interface's either, and sec 2.5.3's "A packet received on an interface with a
// destination address of loopback must be dropped" leaves it nowhere else to go.
void test_an_ipv6_address_the_loopback_interface_does_not_own_is_not_ours(void)
{
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK;
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    // A global address the loopback interface was not bound to, arriving on it.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_other_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_other_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                              "an address the loopback interface does not own was taken as this node's");
}

#endif // IDEMIP_ENABLE_IPV6

// A frame shorter than the fourteen octets of an Ethernet header carries no type field to read, so
// the fault is the frame's length and not the encapsulation it names: RFC 2863 ifInErrors, "contained errors
// preventing them from being deliverable to a higher-layer protocol", and not ifInUnknownProtos.
void test_a_frame_shorter_than_an_ethernet_header_is_an_error_not_an_unknown_proto(void)
{
    mmgr_buf_zero(g_frame, 16u);
    input(work_a, 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a frame with no type field to read was reported as an encapsulation");
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS),
                                     "a frame too short to name a protocol was counted against one");
}

#if IDEMIP_ENABLE_IPV6

// RFC 6980 sec 5 is read off the message type, and the type is the first octet of the message. A
// fragment carrying a Fragment header and nothing behind it has no type to read: RFC 8200 sec 4.5
// puts "The fragment itself" after the header, and there is none, so the packet reaches the
// reassembler as any other fragment does rather than being matched against sec 5's list.
void test_a_fragment_with_no_octet_after_its_header_is_not_matched_against_the_type_list(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word fh = off + IDEMIP_IPV6_HDR_LEN;
    (void)build_ip6(g_frame, off, IDEMIP_IP6_NH_FRAGMENT, g_remote_ip6, g_local_ip6, IDEMIP_IP6_FRAG_HDR_LEN);
    idemip_ip6_frag_build(g_frame + fh, IDEMIP_IP6_NH_ICMPV6, 0u, EMBED_TRUE, 0x12345678u);

    input(work_a, fh + IDEMIP_IP6_FRAG_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_NOT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP6_FRAG_ND, IDEMIP_DISPATCH_IO(work_a)->drop,
                                      "a fragment with no message octet was matched against the type list");
}

#endif // IDEMIP_ENABLE_IPV6

// RFC 768: the two ports and the two addresses name a binding. The checksum of the datagram covers each octet.
void test_the_binding_of_a_datagram_is_found_by_its_two_ends(void)
{
    const UdpPcbFindArgs *const find = &IDEMIP_UDP_PCB_IO(udp_mem)->find_args;
    (void)bind_udp4(4001u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    const embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT16(4001u, find->local_port);
    TEST_ASSERT_EQUAL_UINT16(4000u, find->remote_port);
    TEST_ASSERT_EQUAL_UINT8(0u, find->netif);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDPLITE_COV_ALL, find->cksum_len);
}

// RFC 1122 sec 4.1.3.1: with no binding, "UDP SHOULD send an ICMP Port Unreachable message", and
// udpNoPorts is what counts it.
void test_an_unbound_udp_port_counts_no_ports(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_NO_PORTS));
}

// RFC 1122 sec 3.2.1.3: "A host MUST silently discard an incoming datagram containing an IP source
// address that is invalid by the rules of this section", restated for this transport by sec 4.1.3.6,
// "A UDP datagram received with an invalid IP source address (e.g., a broadcast or multicast
// address) must be discarded by UDP or by the IP layer". Case (c) bars the limited broadcast, cases
// (d), (e) and (f) bar every directed broadcast, case (g) keeps 127/8 off the wire, and the
// section's sending rule bars multicast. Each is fed to a bound port that would otherwise take it.
//
// RFC 1812 sec 4.2.2.11: "As with any datagram a router discards, the datagram discard SHOULD be counted."
void test_a_datagram_whose_source_address_is_barred_is_discarded(void)
{
    static const embed_u32 barred[] = {
        0xFFFFFFFFu, // case (c), the limited broadcast
        0xE0000001u, // 224.0.0.1, "not a broadcast or multicast address"
        0x7F000001u, // case (g), 127.0.0.1 arriving on a wire
        0xC00002FFu, // case (e), 192.0.2.255, this interface's own directed broadcast
    };
    (void)bind_udp4(4001u);
    for (embed_word i = 0u; i < (EMBED_SIZEOF(barred) / EMBED_SIZEOF(barred[0])); i++)
    {
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, barred[i], LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
        embed_word end = build_udp(g_frame, off, 4000u, 4001u, 4u);
        seal_udp4(g_frame, off, barred[i], LOCAL_IP4);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_SOURCE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                      "a source address RFC 1122 sec 3.2.1.3 bars was accepted");
        TEST_ASSERT_FALSE_MESSAGE(IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER,
                                  "a datagram with a barred source address was delivered");
    }
}

// RFC 1122 sec 3.2.1.3 (a) and (b) keep { 0, 0 } and { 0, <Host-number> } valid as a source, "as part of an
// initialization procedure by which the host learns its own IP address". That is what a DHCP
// client's first datagram carries, so barring it would break the exchange that gives the host the
// address every other rule here is written against.
//
// RFC 1812 sec 4.2.2.11: "Incoming datagrams with a source address of { 0, 0 } which are received for local delivery
// (see Section [5.2.3]), MUST be accepted if the router implements the associated protocol"
// RFC 1812 sec 4.2.2.11: "if a router knows how to deal with a given datagram having a { 0, 0 } source address, the
// router MUST accept it."
void test_the_unspecified_source_an_address_request_carries_still_arrives(void)
{
    embed_u16 pcb = bind_udp4(68u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, 0u, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    embed_word end = build_udp(g_frame, off, 67u, 68u, 4u);
    seal_udp4(g_frame, off, 0u, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "the source RFC 1122 sec 3.2.1.3 (a) permits was dropped");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
}

// --- IGMP, RFC 9776 and RFC 2236 -------------------------------------------
// These cases feed the bound IGMP borrow real messages, so each MUST on the path runs at least once.

#if IDEMIP_ENABLE_IPV4

// One RFC 2236 sec 2 message at off, checksum sealed over all eight octets (sec 2.3, no
// pseudo-header).
static embed_word build_igmp(embed_u8 *f, embed_word off, embed_u8 type, embed_u8 max_resp, embed_u32 group)
{
    embed_u8 *m = f + off;
    m[IDEMIP_IGMP_OFF_TYPE] = type;
    m[IDEMIP_IGMP_OFF_MAX_RESP] = max_resp;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_GROUP, .val = group, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM,
               .val = idemip_cksum(m, IDEMIP_IGMP_MSG_LEN), .width = MMGR_ENDIAN_16);
    return off + IDEMIP_IGMP_MSG_LEN;
}

// An IPv4 header at off with the RFC 2113 Router Alert in its one option word, which RFC 9776 sec 9.1
// has a host ask of every IGMPv2 and IGMPv3 Query.
static embed_word build_ip4_ra(embed_u8 *f, embed_word off, embed_u32 dst, embed_word payload_len)
{
    const embed_word end = build_ip4(f, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, dst, payload_len + 4u, 0u);
    embed_u8 *h = f + off;
    idemip_ip4_set_ver_ihl(h, (embed_u8)(IDEMIP_IP4_IHL_MIN + 1u));
    h[end - off] = (embed_u8)IDEMIP_IP4_OPT_RA;
    h[end - off + 1u] = (embed_u8)IDEMIP_IP4_OPT_RA_LEN;
    h[end - off + 2u] = 0u;
    h[end - off + 3u] = 0u;
    idemip_ip4_recksum(h);
    return end + 4u;
}

// An IGMPv2 General Query to 224.0.0.1, with the Router Alert, which puts interface 0 in the RFC 9776
// sec 7.2.1 IGMPv2 mode.
static void igmp_v2_general_query(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, IDEMIP_IGMP_ALL_SYSTEMS, IDEMIP_IGMP_MSG_LEN);
    const embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

static void join_group(embed_u32 group)
{
    IgmpIo *ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->group_args.group = group;
    ig->group_args.rand = 0x1234u;
    ig->group_args.now_ms = 0u;
    ig->group_args.netif = 0u;
    Igmp.join(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
}

// RFC 1812 sec 4.4: "A router SHOULD implement the host part of IGMP."
void test_an_igmp_query_with_a_good_checksum_is_processed(void)
{
    join_group(0xE0000102u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, 0xE0000102u, IDEMIP_IGMP_MSG_LEN);
    embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0xE0000102u);

    // A Query of version 2 has none of the fields of version 3, whatever the message before it left there.
    IgmpQueryArgs *const q = &IDEMIP_IGMP_IO(igmp_mem)->query_args;
    q->qrv = 7u;
    q->nsrc = 3u;
    q->sources = g_frame;
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, q->qrv);
    TEST_ASSERT_EQUAL_UINT16(0u, q->nsrc);
    TEST_ASSERT_NULL(q->sources);
    TEST_ASSERT_EQUAL_UINT32(10000u, q->max_resp_ms);
}

// RFC 9776 sec 9.1: "Hosts SHOULD ignore v2 or v3 Queries without the Router-Alert option", and "Hosts
// SHOULD ignore v1, v2 or v3 General Queries sent to a multicast address other than 224.0.0.1". An
// IGMPv1 Query carries no Router Alert, so the first rule does not reach it.
void test_an_igmp_query_the_rfc_9776_security_rules_ignore_reaches_no_table(void)
{
    join_group(0xE0000102u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, 0xE0000102u, IDEMIP_IGMP_MSG_LEN, 0u);
    embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0xE0000102u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop, "silently ignored");
    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                              "an IGMPv2 Query with no Router Alert reached the table");

    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, IDEMIP_IGMP_ALL_SYSTEMS, IDEMIP_IGMP_MSG_LEN, 0u);
    end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 0u, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                             "an IGMPv1 Query needs no Router Alert");

    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, 0xE0000102u, IDEMIP_IGMP_MSG_LEN);
    end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                              "a General Query to a group other than 224.0.0.1 reached the table");
}

// RFC 9776 sec 7.1: "Query messages that do not match any of the above conditions (e.g., a Query of
// length 10 octets) MUST be silently ignored."
void test_an_igmp_query_of_ten_octets_is_silently_ignored(void)
{
    join_group(0xE0000102u);
    const embed_word msg_len = IDEMIP_IGMP_MSG_LEN + 2u;
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, 0xE0000102u, msg_len);
    embed_u8 *m = g_frame + off;
    mmgr_buf_zero(m, msg_len);
    m[IDEMIP_IGMP_OFF_TYPE] = (embed_u8)IDEMIP_IGMP_TYPE_QUERY;
    m[IDEMIP_IGMP_OFF_MAX_RESP] = 100u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_GROUP, .val = 0xE0000102u,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM, .val = idemip_cksum(m, msg_len),
               .width = MMGR_ENDIAN_16);
    input(work_a, off + msg_len, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// The report delay a Query arms, and where it comes from. RFC 2236 sec 3: "When a host receives a
// General Query, it sets delay timers for each group ... of which it is a member on the interface
// from which it received the query. Each timer is set to a different random value, using the highest
// clock granularity available on the host, selected from the range (0, Max Response Time]", and
// RFC 1112 sec 7.2 says what the randomness is for: "In order to avoid an 'implosion' of concurrent
// Reports". A delay every member of the group draws independently is what lets the first
// Report suppress the rest, which is the whole of sec 3's suppression rule.
//
// The value comes out of DispatchInputArgs::rand and never out of now_ms. A monotonic count is not a
// random value: it is the same on every host with the same uptime, and it never decreases. igmp_draw
// scales by its high half, which moves once every 65.536 seconds.
static embed_u32 igmp_deadline(embed_u32 group)
{
    IgmpIo *ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->group_args.group = group;
    ig->group_args.netif = 0u;
    Igmp.find(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    return ig->deadline_ms;
}

// Another host's Report puts the membership in sec 6's Idle Member state, so the next Query arms a
// fresh timer rather than deciding whether to shorten a running one.
static int igmp_state(embed_u32 group)
{
    IgmpIo *ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->group_args.group = group;
    ig->group_args.netif = 0u;
    Igmp.find(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
    return (int)ig->view.state;
}

static void quiet_group(embed_u32 group)
{
    IgmpIo *ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->report_args.group = group;
    ig->report_args.netif = 0u;
    Igmp.report_in(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);
}

void test_the_igmp_report_delay_is_drawn_from_the_random_word_and_not_the_clock(void)
{
    const embed_u32 group = 0xE0000102u;
    const embed_u32 max_resp_ms = 100u * IDEMIP_IGMP_MAX_RESP_UNIT_MS; // sec 2.2, in units of 1/10 s

    join_group(group);
    igmp_v2_general_query();

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, group, IDEMIP_IGMP_MSG_LEN);
    const embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, group);

    // Two Queries, one clock, two words. input() holds now_ms at 1000 for every case in this file,
    // so anything the clock decided would be equal across the pair.
    quiet_group(group);
    g_rand = 0x20000000u;
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 low = igmp_deadline(group);

    quiet_group(group);
    g_rand = 0xC0000000u;
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 high = igmp_deadline(group);

    TEST_ASSERT_TRUE_MESSAGE(low != high, "one clock and two random words drew the same delay: the draw is not "
                                          "reading the word");

    // Both inside sec 3's range, and the second past its middle. The clock the caller supplies is
    // 1000 ms, whose high half is zero, so a path drawing from it lands one millisecond out however
    // large the Max Response Time is.
    TEST_ASSERT_TRUE_MESSAGE(low > 1000u && low <= 1000u + max_resp_ms, "outside (0, Max Response Time]");
    TEST_ASSERT_TRUE_MESSAGE(high > 1000u && high <= 1000u + max_resp_ms, "outside (0, Max Response Time]");
    TEST_ASSERT_TRUE_MESSAGE(high - 1000u > (max_resp_ms >> 1),
                             "a word in the top quarter drew a delay in the bottom half: the range is "
                             "not being spread, and every member answers at once");
}

// One RFC 9776 sec 4.1 Query at off: the Max Resp Code, the Group Address, a QRV of 2, a QQIC of 125,
// the Number of Sources, and the sources that follow it, with the checksum over the whole message.
static embed_word build_igmp_v3(embed_u8 *f, embed_word off, embed_u32 group, embed_u16 nsrc, const embed_u32 *sources,
                                embed_u8 carried)
{
    embed_u8 *m = f + off;
    const embed_word len =
        (embed_word)((embed_word)IDEMIP_IGMP_V3_QUERY_LEN + ((embed_word)carried * IDEMIP_IGMP_ADDR_LEN));
    mmgr_buf_zero(m, len);
    m[IDEMIP_IGMP_OFF_TYPE] = (embed_u8)IDEMIP_IGMP_TYPE_QUERY;
    m[IDEMIP_IGMP_OFF_MAX_RESP] = 10u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_GROUP, .val = group, .width = MMGR_ENDIAN_32);
    m[IDEMIP_IGMP_OFF_QRV] = 2u;
    m[IDEMIP_IGMP_OFF_QQIC] = 125u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_NSRC, .val = nsrc, .width = MMGR_ENDIAN_16);
    for (embed_u8 i = 0u; i < carried; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg,
                   .dst = m + IDEMIP_IGMP_OFF_SOURCES + ((embed_word)i * IDEMIP_IGMP_ADDR_LEN), .val = sources[i],
                   .width = MMGR_ENDIAN_32);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM, .val = idemip_cksum(m, len),
               .width = MMGR_ENDIAN_16);
    return off + len;
}

// RFC 9776 sec 4.1.10: the four octets that follow a Query of no source are no part of it, and the sum has them.
//
// RFC 9776 sec 4.1.10: "IGMPv3 implementations MUST include those octets in the computation to verify the received IGMP
// Checksum"
// RFC 9776 sec 4.1.10: "but MUST otherwise ignore those additional octets."
void test_octets_past_an_igmpv3_query_count_in_the_sum_alone(void)
{
    const embed_u32 group = 0xE0000102u;
    const embed_u32 extra = 0x0A000001u;
    join_group(group);
    for (embed_u8 damage = 0u; damage < 2u; damage++)
    {
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4_ra(g_frame, off, group, IDEMIP_IGMP_V3_QUERY_LEN + IDEMIP_IGMP_ADDR_LEN);
        const embed_word end = build_igmp_v3(g_frame, off, group, 0u, &extra, 1u);
        g_frame[end - 1u] ^= damage;
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT((damage != 0u) ? IDEMIP_DISPATCH_DROP_CKSUM : IDEMIP_DISPATCH_DROP_NONE,
                              IDEMIP_DISPATCH_IO(work_a)->drop);
        const embed_u32 deadline = igmp_deadline(group);
        TEST_ASSERT_TRUE_MESSAGE(deadline > 1000u && deadline <= 2000u, "outside (0, Max Resp Time]");
    }
}

// RFC 9776 sec 7.1: "IGMPv3 Query: length >= 12 octets". Its sources reach the table, and sec 5.2 arms
// the group timer inside the Max Resp Time, here 1 s. A Number of Sources past the message is a short
// message, and it drops.
void test_an_igmpv3_query_reaches_the_table_with_its_sources(void)
{
    const embed_u32 group = 0xE0000102u;
    const embed_u32 source = 0x0A000001u;
    join_group(group);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, group, IDEMIP_IGMP_V3_QUERY_LEN + IDEMIP_IGMP_ADDR_LEN);
    embed_word end = build_igmp_v3(g_frame, off, group, 1u, &source, 1u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    const embed_u32 deadline = igmp_deadline(group);
    TEST_ASSERT_TRUE_MESSAGE(deadline > 1000u && deadline <= 2000u, "outside (0, Max Resp Time]");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(igmp_mem)->view.version);
    const IgmpQueryArgs *const q = &IDEMIP_IGMP_IO(igmp_mem)->query_args;
    TEST_ASSERT_EQUAL_UINT8(2u, q->qrv);
    TEST_ASSERT_EQUAL_UINT16(1u, q->nsrc);
    TEST_ASSERT_EQUAL_PTR(g_frame + end - IDEMIP_IGMP_ADDR_LEN, q->sources);
    TEST_ASSERT_EQUAL_UINT32(1000u, q->max_resp_ms);

    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, group, IDEMIP_IGMP_V3_QUERY_LEN);
    end = build_igmp_v3(g_frame, off, group, 1u, &source, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a source the message does not carry was read");
}

#if IDEMIP_ENABLE_UDP
// RFC 9776 sec 3.2: a socket's INCLUDE list names the sources it takes from the group. The datagram's
// Source Address is what the group table tests.
void test_a_group_datagram_from_a_source_the_include_list_lacks_is_not_ours(void)
{
    const embed_u32 group = 0xE0000102u;
    const embed_u32 source = 0x0A000009u;
    IgmpIo *ig = IDEMIP_IGMP_IO(igmp_mem);
    ig->group_args.group = group;
    ig->group_args.netif = 0u;
    ig->group_args.mode = IDEMIP_IGMP_INCLUDE;
    ig->group_args.sources = &source;
    ig->group_args.nsrc = 1u;
    Igmp.listen(igmp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ig->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, group, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, group);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a source the INCLUDE list does not name was taken");

    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, source, group, IDEMIP_UDP_HDR_LEN, 0u);
    end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, source, group);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_DISPATCH_IO(work_a)->drop != IDEMIP_DISPATCH_DROP_IP_ADDRESS,
                             "the source the INCLUDE list names was refused");
}
#endif // IDEMIP_ENABLE_UDP

// RFC 2236 sec 2.5: "As long as the Type is one that is recognized, an IGMPv2 implementation MUST
// ignore anything past the first 8 octets while processing the packet. However, the IGMP checksum is
// always computed over the whole IP payload, not just over the first 8 octets", and sec 2.3: "The
// checksum is the 16-bit one's complement of the one's complement sum of the whole IGMP message (the
// entire IP payload)."
void test_an_igmp_message_longer_than_eight_octets_sums_over_the_whole_payload(void)
{
    join_group(0xE0000102u);

    // A Version 2 Report of twelve octets, the extra four sec 2.5 has a recognized Type ignore, with
    // the sum over all of them the way sec 2.3 requires. A Query of twelve octets is an IGMPv3 Query
    // by RFC 9776 sec 7.1, so a Report carries the case.
    const embed_word msg_len = IDEMIP_IGMP_MSG_LEN + 4u;
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, 0xE0000102u, msg_len, 0u);
    embed_u8 *m = g_frame + off;
    m[IDEMIP_IGMP_OFF_TYPE] = (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2;
    m[IDEMIP_IGMP_OFF_MAX_RESP] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_GROUP, .val = 0xE0000102u,
               .width = MMGR_ENDIAN_32);
    fill_bytes(m + IDEMIP_IGMP_MSG_LEN, 0xA5, 4u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM, .val = idemip_cksum(m, msg_len),
               .width = MMGR_ENDIAN_16);

    input(work_a, off + msg_len, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "the sum is over the whole IP payload, not the first 8 octets");

    // The same message with the sum over the first 8 octets alone does not hold.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_IGMP_OFF_CKSUM,
               .val = idemip_cksum(m, IDEMIP_IGMP_MSG_LEN), .width = MMGR_ENDIAN_16);
    input(work_a, off + msg_len, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 2236 sec 2.1: "Unrecognized message types should be silently ignored." The IP Protocol field
// was 2, which this build supports, so RFC 4293 ipSystemStatsInUnknownProtos, "discarded because of an unknown
// or unsupported protocol", names a different event and must not move.
//
// RFC 9776 sec 4: "Unrecognized message types MUST be silently ignored."
void test_an_unrecognized_igmp_type_is_silently_ignored(void)
{
    join_group(0xE0000102u);
    const embed_u32 unknown = ctr(IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS);

    // IGMPv2 Leave Group, which this build does not act on, and IGMPv3 Membership Report.
    const embed_u8 types[2] = {0x17u, 0x22u};
    for (int i = 0; i < 2; i++)
    {
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, 0xE0000102u, IDEMIP_IGMP_MSG_LEN, 0u);
        embed_word end = build_igmp(g_frame, off, types[i], 0u, 0xE0000102u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                      "silently ignored means no drop reason");
        TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u,
                                 "an unrecognized Type reaches no module");
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(unknown, ctr(IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS),
                                     "IP protocol 2 is supported, so ipSystemStatsInUnknownProtos must not move");
}

// RFC 9776 sec 4.2.15: "a system MUST accept and process any v1 or v2 Report whose IP Destination Address field
// contains any of the addresses (unicast or multicast) assigned to the interface on which the Report arrives."
void test_an_older_report_to_each_address_of_the_interface_counts(void)
{
    static const embed_u32 to[] = {LOCAL_IP4, IDEMIP_IGMP_ALL_SYSTEMS, 0xE0000102u};
    static const embed_u8 types[] = {(embed_u8)IDEMIP_IGMP_TYPE_REPORT_V1, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2};
    for (embed_word i = 0u; i < (EMBED_SIZEOF(to) / EMBED_SIZEOF(to[0])) * EMBED_SIZEOF(types); i++)
    {
        wire_units();
        Dispatch.clear(work_a);
        bind_all(work_a);
        if_untagged(work_a, 0u);
        join_group(0xE0000102u);

        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4_ra(g_frame, off, IDEMIP_IGMP_ALL_SYSTEMS, IDEMIP_IGMP_MSG_LEN);
        embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, igmp_state(0xE0000102u));

        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
        off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, to[i / EMBED_SIZEOF(types)],
                        IDEMIP_IGMP_MSG_LEN, 0u);
        end = build_igmp(g_frame, off, types[i % EMBED_SIZEOF(types)], 0u, 0xE0000102u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, igmp_state(0xE0000102u));
    }
}

// RFC 9776 sec 4.1.12: "a system MUST accept and process any Query whose IP Destination Address field contains any of
// the addresses (unicast or multicast) assigned to the interface on which the Query arrives."
void test_a_general_query_to_the_address_of_the_host_counts(void)
{
    // The Max Resp Code of an IGMPv1 Query is zero, and that of an IGMPv2 Query is not.
    static const embed_u8 codes[] = {0u, 100u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(codes); i++)
    {
        wire_units();
        Dispatch.clear(work_a);
        bind_all(work_a);
        if_untagged(work_a, 0u);
        join_group(0xE0000102u);

        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4_ra(g_frame, off, LOCAL_IP4, IDEMIP_IGMP_MSG_LEN);
        const embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, codes[i], 0u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, igmp_state(0xE0000102u));
    }
}

// RFC 2236 sec 3: "If the host receives another host's Report (version 1 or 2) while it has a timer
// running, it stops its timer for the specified group and does not send a Report, in order to
// suppress duplicate Reports." The Report has to reach igmp for that to happen, and only the Query
// and the two types sec 2.1 has a host ignore had ever been fed to this demux. Types 0x12 and 0x16
// are the v1 and v2 Reports.
//
// RFC 1112 sec 7.2: "The IP module must also be extended to implement the IGMP protocol, specified in Appendix I."
// RFC 9776 sec 4: "An implementation of IGMPv3 MUST also support the following three message types, for interoperation
// with previous versions of IGMP"
void test_an_igmp_report_from_another_host_reaches_the_group_table(void)
{
    static const embed_u8 reports[2] = {(embed_u8)IDEMIP_IGMP_TYPE_REPORT_V1, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2};
    for (int i = 0; i < 2; i++)
    {
        wire_units();
        Dispatch.clear(work_a);
        bind_all(work_a);
        if_untagged(work_a, 0u);
        join_group(0xE0000102u);

        // A General Query arms this host's own delayed Report for the group.
        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4_ra(g_frame, off, IDEMIP_IGMP_ALL_SYSTEMS, IDEMIP_IGMP_MSG_LEN);
        embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_DELAYING_MEMBER, igmp_state(0xE0000102u),
                                      "the General Query did not arm a delayed Report");

        // Another host's Report for the same group, which withdraws it.
        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
        off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, 0xE0000102u, IDEMIP_IGMP_MSG_LEN, 0u);
        end = build_igmp(g_frame, off, reports[i], 0u, 0xE0000102u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_IDLE_MEMBER, igmp_state(0xE0000102u),
                                      "sec 3 stops the timer when another host reports the group");
        TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                                 "a Report this build acts on is a delivery");
    }
}

// RFC 2236 sec 2: a Membership message is eight octets. An IP payload shorter than that carries no
// Group Address to read and no checksum to verify, so it is refused before either is attempted, and
// the octets arriving is what makes it an interface error as well.
void test_an_igmp_message_shorter_than_its_header_is_refused(void)
{
    join_group(0xE0000102u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, 0xE0000102u, IDEMIP_IGMP_MSG_LEN - 4u, 0u);
    mmgr_buf_zero(g_frame + off, IDEMIP_IGMP_MSG_LEN - 4u);
    input(work_a, off + (IDEMIP_IGMP_MSG_LEN - 4u), 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "four octets were read as a Membership message");
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// RFC 1122 sec 3.2.2.6 answers an Echo Request, and dispatch.h says what it does when the caller's
// transmit buffer cannot hold the answer: "A reply with nowhere to be built is BUSY: a transmit buffer
// frees on a later tick, and the same frame dispatched again then answers." Not a drop, and not an
// error - the frame is still good and the caller is being asked to come back with room. The floor is
// one minimum Ethernet frame, because that is the smallest thing that can go out.
void test_an_echo_request_with_no_room_for_the_reply_is_busy(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);

    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->input_args.frame = g_frame;
    io->input_args.len = end;
    io->input_args.out = g_out;
    io->input_args.out_cap = (embed_word)IDEMIP_ETH_FRAME_MIN - 1u;
    io->input_args.now_ms = 1000u;
    io->input_args.rand = g_rand;
    io->input_args.desc = IDEMIP_DISPATCH_DESC_NONE;
    io->input_args.netif = 0u;
    Dispatch.input(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "a buffer that frees later is BUSY, not a drop");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, io->drop, "BUSY is not a discard");
    TEST_ASSERT_FALSE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u,
                              "nothing was built, so nothing is owed to the wire");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS),
                                     "the message was not read, so it is not an ICMP-specific error");
}

// RFC 1122 sec 2.3.3, of a host on a 10Mbps Ethernet: "SHOULD be able to receive RFC-1042 packets,
// intermixed with RFC-894 packets", which its sec 2.5 table lists as "Receive RFC-1042
// encapsulation". RFC 1042 puts the DSAP and SSAP at 170, the Control at 3, a zero Organization Code,
// and the EtherType behind them.
void test_an_rfc_1042_encapsulated_datagram_is_received(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 4u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    embed_u8 local[IDEMIP_UDP_PCB_ADDR_BYTES];
    mmgr_buf_zero(local, EMBED_SIZEOF(local));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    up->bind_args.index = up->index;
    up->bind_args.ip = local;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);

    // The two octets at offset 12 hold an 802.3 Length rather than a type code, so the LLC and SNAP
    // headers follow and the EtherType is read from behind them.
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_u8 *llc = g_frame + IDEMIP_ETH_OFF_PAYLOAD;
    llc[IDEMIP_LLC_OFF_DSAP] = (embed_u8)IDEMIP_LLC_SAP_SNAP;
    llc[IDEMIP_LLC_OFF_SSAP] = (embed_u8)IDEMIP_LLC_SAP_SNAP;
    llc[IDEMIP_LLC_OFF_CONTROL] = (embed_u8)IDEMIP_LLC_CONTROL_UI;
    llc[IDEMIP_LLC_OFF_ORG] = 0u;
    llc[IDEMIP_LLC_OFF_ORG + 1u] = 0u;
    llc[IDEMIP_LLC_OFF_ORG + 2u] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = llc + IDEMIP_LLC_OFF_TYPE,
               .val = (embed_u16)IDEMIP_ETHERTYPE_IPV4, .width = MMGR_ENDIAN_16);
    embed_word off = IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_LLC_SNAP_LEN;
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    // The Length field the 802.3 frame carries, which is what separates it from an RFC 894 frame.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + IDEMIP_ETH_OFF_TYPE,
               .val = (embed_u16)(end - IDEMIP_ETH_OFF_PAYLOAD), .width = MMGR_ENDIAN_16);
    (void)ip;

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "an RFC 1042 frame was dropped as an unknown EtherType");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);

    // A Length in the type position with no SNAP header behind it is not ours.
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + IDEMIP_ETH_OFF_TYPE, .val = 0x002Eu,
               .width = MMGR_ENDIAN_16);
    fill_bytes(g_frame + IDEMIP_ETH_OFF_PAYLOAD, 0x11, 0x2Eu);
    input(work_a, IDEMIP_ETH_OFF_PAYLOAD + 0x2Eu, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_ETHERTYPE, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 2236 sec 2.3: "When receiving packets, the checksum MUST be verified before processing a
// packet." sec 6 restates it: a Query is valid only if it is "at least 8 octets long, and have a
// correct IGMP checksum". Without this an off-path forgery moved a group's timer.
//
// RFC 9776 sec 4.1.2: "When receiving packets, the checksum MUST be verified before processing a packet"
void test_an_igmp_query_with_a_bad_checksum_is_discarded(void)
{
    // Explicit cast narrows the read to its width.
    join_group(0xE0000102u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, 0xE0000102u, IDEMIP_IGMP_MSG_LEN, 0u);
    embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0xE0000102u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_IGMP_OFF_CKSUM,
               .val = (embed_u16)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                        .src = g_frame + off + IDEMIP_IGMP_OFF_CKSUM,
                                                        .width = MMGR_ENDIAN_16) ^
                                  0x5A5Au),
               .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 1112 sec 7.2: "every level 2 host must join the 'all-hosts' group (address 224.0.0.1) on each
// network interface at initialization time and must remain a member for as long as the host is
// active", and Appendix I: "The host starts in Idle Member state for that group on every interface".
// RFC 2236 sec 9 addresses a General Query to it, so a node that does not recognize it as its own
// receives no General Query at all, whatever else the IGMP path checks.
//
// RFC 1122 sec 3.3.7: "a host SHOULD still join the "all- hosts" group (224.0.0.1) when the IP layer is initialized"
// RFC 1112 sec 5: "To provide level 2 multicasting, a host must also support the reception of multicast IP datagrams."
// RFC 1112 sec 7.2: "the host shall remain a member of the all-hosts group at all times"
void test_the_all_hosts_group_is_this_node_s_whether_or_not_it_joined_one(void)
{
    join_group(0xE0000102u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, IDEMIP_IGMP_ALL_SYSTEMS, IDEMIP_IGMP_MSG_LEN);
    embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0u); // group zero: General

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a General Query is addressed to the group sec 7.2 makes every host a member of");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_GROUP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);

    // A group that this node did not join is not its own.
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4_ra(g_frame, off, 0xE0000103u, IDEMIP_IGMP_MSG_LEN);
    end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0xE0000103u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// A Report suppresses this node's own pending Report (sec 3), so a forged one is worth the same
// check as a forged Query.
//
// RFC 9776 sec 4.2.2: "When receiving packets, the checksum MUST be verified before processing a message."
void test_an_igmp_report_with_a_bad_checksum_is_discarded(void)
{
    join_group(0xE0000102u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, 0xE0000102u, IDEMIP_IGMP_MSG_LEN, 0u);
    embed_word end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2, 0u, 0xE0000102u);
    g_frame[off + IDEMIP_IGMP_OFF_CKSUM] ^= 0xFFu;

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
}

#endif // IDEMIP_ENABLE_IPV4

// RFC 1122 sec 4.1.3.4: "If a UDP datagram is received with a checksum that is non-zero and
// invalid, UDP MUST silently discard the datagram." Before this check existed dispatch read the
// ports and delivered, so every datagram on the link reached a bound service whatever its sum said.
//
// RFC 1122 sec 4.1.3.4: "A host MUST implement the facility to generate and validate UDP checksums."
void test_a_bad_udp_checksum_is_discarded(void)
{
    embed_u16 pcb = bind_udp4(4001u);
    (void)pcb;

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 4u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    // One bit of the sealed sum, so the field is non-zero and wrong.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM,
               .val = (embed_u16)(idemip_udp_cksum(g_frame + off) ^ 0x0001u), .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
}

// RFC 768 leaves the field all-zero when the sender computed none, and RFC 1122 sec 4.1.3.4 accepts
// that over IPv4. The exemption is the reason the check above tests a NON-ZERO wrong sum.
void test_a_zero_udp_checksum_is_accepted_over_ipv4(void)
{
    embed_u16 pcb = bind_udp4(4001u);
    (void)pcb;

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// The other end of the same field: RFC 768 gives the header eight octets, so an IP payload shorter
// than that carries no Length to read and no ports to demux on. RFC 4113 udpInErrors is "The number
// of received UDP datagrams that could not be delivered for reasons other than the lack of an
// application at the destination port", which is this, and it is an interface error as well because
// the octets arrived.
void test_a_udp_datagram_shorter_than_its_header_is_an_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN - 4u, 0u);
    mmgr_buf_zero(g_frame + off, IDEMIP_UDP_HDR_LEN - 4u);
    input(work_a, off + (IDEMIP_UDP_HDR_LEN - 4u), 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "four octets were read as a UDP header");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
}

// RFC 768's Length "including this header and the data", minimum eight. A Length past the octets
// the IP layer delivered would take the sum over bytes that are not the datagram's.
//
// RFC 9868 sec 10: "The UDP Length MUST be at least as large as the UDP header (8) and no larger than the IP transport
// payload."
// RFC 9868 sec 10: "Datagrams with length values outside this range MUST be silently dropped as invalid and logged."
void test_a_udp_length_past_the_ip_payload_is_an_error(void)
{
    embed_u16 pcb = bind_udp4(4001u);
    (void)pcb;

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_LEN, .val = 4000u,
               .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

#endif // IDEMIP_ENABLE_UDP

// A delivery to a link broadcast is non-unicast, which is the other half of the RFC 1213 pair. An
// Echo Reply carries it rather than an Echo Request: RFC 1122 sec 3.2.2.6 lets a request "destined to
// an IP broadcast or IP multicast address" be silently discarded, and IDEMIP_ICMP_ECHO_BROADCAST
// takes that option, so a request would be dropped before any delivery is counted.
void test_a_broadcast_delivery_counts_as_broadcast(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, 0xFFFFFFFFu, IDEMIP_ICMP_ECHO_HDR_LEN + 4u, 0u);
    embed_word end = build_icmp_echo(g_frame, off, 4u);
    g_frame[off + IDEMIP_ICMP_OFF_TYPE] = IDEMIP_ICMP_ECHO_REPLY;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u,
               .val = idemip_cksum(g_frame + off, IDEMIP_ICMP_ECHO_HDR_LEN + 4u), .width = MMGR_ENDIAN_16);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_BROADCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_UCAST_PKTS));
    TEST_ASSERT_TRUE(IDEMIP_ICMP_IN_IO(icmp_in_mem)->recv_args.link_bcast);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_USER) != 0u,
                             "a reply is for the user");
}

// RFC 4293 sec 5 icmpStatsInMsgs: "The total number of ICMP messages that the entity received. Note that this counter
// includes all those counted by icmpStatsInErrors." The icmpMsgStatsTable counts the same message by its type.
void test_an_icmp_echo_counts_itself_by_message_and_by_type(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, IDEMIP_ICMP_ECHO_HDR_LEN + 4u, 0u);
    embed_word end = build_icmp_echo(g_frame, off, 4u);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS), "icmpStatsInMsgs counted nothing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(4u, IDEMIP_ICMP_ECHO), "the row of the type took nothing");
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(0u), icmp_in(4u, IDEMIP_ICMP_ECHO_REPLY),
                                     "an Echo was counted as an Echo Reply");
}

// RFC 4293 sec 5 has a row for each type in icmpMsgStatsTable. The five types that RFC 1122 sec 3.2.2 groups as errors
// reach their rows: sec 3.2.2.1 Destination Unreachable, sec 3.2.2.3 Source Quench, sec 3.2.2.2 Redirect, sec 3.2.2.4
// Time Exceeded and sec 3.2.2.5 Parameter Problem. Each counts one time by its type, and one time in icmpStatsInMsgs.
// RFC 6633 sec 8 makes hosts "silently discard received ICMP Source Quench packets and SHOULD log such drops", so the
// Source Quench is also a discard.
//
// The Redirect names REMOTE_IP4 as its gateway because sec 3.2.2.2 discards one whose gateway is not
// "on the same connected (sub-) net through which the Redirect arrived", and that address is.
void test_each_icmp_error_type_counts_itself_by_type(void)
{
    static const struct
    {
        embed_u8 type;
        const char *name;
    } rows[] = {
        {(embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, "Destination Unreachable"},
        {(embed_u8)IDEMIP_ICMP_SOURCE_QUENCH, "Source Quench"},
        {(embed_u8)IDEMIP_ICMP_REDIRECT, "Redirect"},
        {(embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, "Time Exceeded"},
        {(embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, "Parameter Problem"},
    };

    for (embed_word r = 0; r < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); r++)
    {
        // Each row starts from the state setUp built, so the counts below are this message's alone.
        wire_units();
        Dispatch.clear(work_a);
        bind_all(work_a);
        if_untagged(work_a, 0u);
        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));

        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        const embed_word ip = off;
        off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, 0u, 0u);
        const embed_word end = build_icmp_error(g_frame, off, rows[r].type, REMOTE_IP4);
        idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
        idemip_ip4_recksum(g_frame + ip);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS), rows[r].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(4u, rows[r].type), rows[r].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP4_IN_DELIVERS), rows[r].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS), rows[r].name);
        TEST_ASSERT_EQUAL_MESSAGE((IDEMIP_ICMP_IN_IO(icmp_in_mem)->act & IDEMIP_ICMP_IN_ACT_USER) != 0u,
                                  (IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_USER) != 0u, rows[r].name);
    }
}

// RFC 1122 sec 3.2.2.8: "A host MAY implement Timestamp and Timestamp Reply", and this build does
// not, so icmp_in discards both on their type before it reads a field of either. RFC 4293 sec 5 still counts them: "The
// system should track each ICMP type value, even if that ICMP type is not supported by the system." They are no error,
// as icmpStatsInErrors is for "ICMP-specific errors (bad ICMP checksums, bad length, etc.)".
void test_a_timestamp_is_discarded_without_counting_as_an_error(void)
{
    static const struct
    {
        embed_u8 type;
        const char *name;
    } rows[] = {
        {(embed_u8)IDEMIP_ICMP_TIMESTAMP, "Timestamp"},
        {(embed_u8)IDEMIP_ICMP_TIMESTAMP_REPLY, "Timestamp Reply"},
    };

    for (embed_word r = 0; r < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); r++)
    {
        wire_units();
        Dispatch.clear(work_a);
        bind_all(work_a);
        if_untagged(work_a, 0u);
        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));

        // RFC 792's Timestamp: type, code and checksum, an Identifier and a Sequence Number, then the
        // three timestamps. Twenty octets and a checksum that holds, so neither length nor checksum is
        // what stops it - the Type is, which is the whole point of the two assertions below.
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        const embed_word ip = off;
        off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, 20u, 0u);
        mmgr_buf_zero(g_frame + off, 20u);
        g_frame[off + IDEMIP_ICMP_OFF_TYPE] = rows[r].type;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 4u, .val = 0x0AAAu, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 6u, .val = 0x0001u, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = idemip_cksum(g_frame + off, 20u),
                   .width = MMGR_ENDIAN_16);
        const embed_word end = off + 20u;
        idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
        idemip_ip4_recksum(g_frame + ip);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS), rows[r].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(4u, rows[r].type), rows[r].name);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS),
                                         "a Type this build declines to implement is not an ICMP error");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP4_IN_DELIVERS), rows[r].name);
    }
}

// RFC 4293 sec 5 icmpStatsOutMsgs is "The total number of ICMP messages that the entity attempted to send", and
// icmpMsgStatsOutPkts has the same message by its type. Dispatch builds the Echo Reply itself, so dispatch counts it.
// ACT_SEND does not tell the caller whether the octets are an ARP reply, an Echo Reply or a TCP reset.
void test_the_echo_reply_this_path_builds_takes_its_two_out_counters(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u,
                             "the request built no reply, so this case counts nothing either way");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS), "icmpStatsOutMsgs counted nothing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_out(4u, IDEMIP_ICMP_ECHO_REPLY),
                                     "icmpMsgStatsOutPkts counted nothing");

    // An Echo Reply arriving is an ICMPv4 message this path does not answer, so the two stay where
    // they are: the counters attach to what dispatch built and not to what it saw.
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, IDEMIP_ICMP_ECHO_HDR_LEN + 4u, 0u);
    end = build_icmp_echo(g_frame, off, 4u);
    g_frame[off + IDEMIP_ICMP_OFF_TYPE] = IDEMIP_ICMP_ECHO_REPLY;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u,
               .val = idemip_cksum(g_frame + off, IDEMIP_ICMP_ECHO_HDR_LEN + 4u), .width = MMGR_ENDIAN_16);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS),
                                     "a message that built no reply was counted as one sent");
    TEST_ASSERT_EQUAL_UINT32(TYPED(1u), icmp_out(4u, IDEMIP_ICMP_ECHO_REPLY));
}

// RFC 4293 sec 5 icmpStatsInErrors: "The number of ICMP messages that the entity received but determined as having
// ICMP-specific errors (bad ICMP checksums, bad length, etc.)", and icmpStatsInMsgs counts it too.
void test_an_icmp_message_with_a_bad_checksum_counts_as_an_error(void)
{
    // Explicit cast narrows the read to its width.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, IDEMIP_ICMP_ECHO_HDR_LEN + 4u, 0u);
    embed_word end = build_icmp_echo(g_frame, off, 4u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u,
               .val = (embed_u16)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_frame + off + 2u,
                                                        .width = MMGR_ENDIAN_16) ^
                                  0x5A5Au),
               .width = MMGR_ENDIAN_16);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS), "icmpStatsInErrors counted nothing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(0u), icmp_in(4u, IDEMIP_ICMP_ECHO),
                                     "a message with a bad checksum was counted by its Type");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a message whose checksum does not hold was not dropped");
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER,
                              "a message whose checksum does not hold was delivered");
}

// RFC 1122 sec 3.2.2: "If an ICMP message of unknown type is received, it MUST be silently
// discarded." icmp_in raises IDEMIP_ICMP_IN_ACT_DISCARD for that and for seven other conditions -
// a checksum that does not hold, a message shorter than its own type requires, and the types sec
// 3.2.2.7 and sec 3.2.2.8 leave unimplemented - and dispatch, its only caller, named the flag
// nowhere. Every one of them was delivered.
void test_an_icmp_message_of_unknown_type_is_discarded(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, IDEMIP_ICMP_ECHO_HDR_LEN + 4u, 0u);
    embed_word end = build_icmp_echo(g_frame, off, 4u);
    g_frame[off + IDEMIP_ICMP_OFF_TYPE] = 200u; // no type RFC 792 assigns
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u,
               .val = idemip_cksum(g_frame + off, IDEMIP_ICMP_ECHO_HDR_LEN + 4u), .width = MMGR_ENDIAN_16);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER,
                              "a message of unknown type was delivered");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS),
                                     "icmpStatsInMsgs counts every message received, this one included");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS),
                                     "an unknown type is not an ICMP-specific error");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(4u, 200u), "RFC 4293 sec 5 counts an unknown type also");
}

// RFC 4293 sec 5 icmpStatsInErrors: "The number of ICMP messages that the entity received but determined as
// having ICMP-specific errors (bad ICMP checksums, bad length, etc.)." An Echo Request that stops
// before its Sequence Number is a bad length, and its checksum holds, so nothing about the checksum
// tells it from the unknown type above, which RFC 1122 sec 3.2.2 discards SILENTLY and is no error.
void test_an_icmp_message_too_short_for_its_type_is_an_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    const embed_word len = (embed_word)IDEMIP_ICMP_ECHO_HDR_LEN - 2u; // through the Identifier, and no more
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, len, 0u);
    mmgr_buf_zero(g_frame + off, len);
    g_frame[off + IDEMIP_ICMP_OFF_TYPE] = IDEMIP_ICMP_ECHO;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = idemip_cksum(g_frame + off, len),
               .width = MMGR_ENDIAN_16);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(off + len - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, off + len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    const IcmpInIo *ic = IDEMIP_ICMP_IN_IO(icmp_in_mem);
    TEST_ASSERT_TRUE_MESSAGE(ic->cksum_ok, "this case is about a bad length, so its checksum must hold");
    TEST_ASSERT_TRUE((ic->act & IDEMIP_ICMP_IN_ACT_DISCARD) != 0u);
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS),
                                     "RFC 4293 names bad length an ICMP-specific error");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(4u, IDEMIP_ICMP_ECHO), "its checksum makes its type known");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// A protocol nothing here claims and no raw binding takes: ipSystemStatsInUnknownProtos.
void test_an_unclaimed_ip_protocol_counts_unknown_protos(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, 253u, REMOTE_IP4, LOCAL_IP4, 8u, 0u);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_PROTO, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS));
}

#if IDEMIP_ENABLE_IPV6
// RFC 8200 sec 4.7: "If the Payload Length field of the IPv6 header indicates the presence of octets past the end of a
// header whose Next Header field contains 59, those octets must be ignored".
//
// RFC 8200 sec 4.7: "those octets must be ignored and passed on unchanged if the packet is forwarded."
void test_a_packet_with_no_next_header_ends_there(void)
{
    for (embed_word len = 0u; len <= 8u; len += 8u)
    {
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        off = build_ip6(g_frame, off, (embed_u8)IDEMIP_IP6_NH_NONE, g_remote_ip6, g_local_ip6, len);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_frame + off, .val = 0xA5u, .bytes = 8u);
        input(work_a, off + len, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
        TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
        TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_IN_UNKNOWN_PROTOS));
    }
}

// The IPv6 twin, on RFC 4293 ipSystemStatsInUnknownProtos: "The number of locally-addressed datagrams
// received successfully but discarded because of an unknown or unsupported protocol." One site
// answers for both families, and only the IPv4 half was ever named, so nothing said which it reached.
void test_an_unclaimed_ipv6_next_header_counts_unknown_protos(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, 253u, g_remote_ip6, g_local_ip6, 8u); // RFC 3692 leaves 253 to testing
    mmgr_buf_zero(g_frame + off, 8u);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_PROTO, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_IP6_OFF_NEXT_HDR, IDEMIP_DISPATCH_IO(work_a)->err_ptr);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_UNKNOWN_PROTOS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP4_IN_UNKNOWN_PROTOS),
                                     "an IPv6 packet was counted against the IPv4 counter");
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS));
}
#endif

#if IDEMIP_ENABLE_IPV6
// RFC 3542 sec 3.1: "the application must set the new IPV6_CHECKSUM socket option to have the kernel
// (1) compute and store a checksum for output, and (2) verify the received checksum on input,
// discarding the packet if the checksum is in error." The same paragraph names the sum: "The checksum
// will incorporate the IPv6 pseudo-header, defined in Section 8.1 of [RFC-2460]."
void test_a_raw_ipv6_binding_with_ipv6_checksum_verifies_the_received_checksum(void)
{
    RawPcbIo *rp = IDEMIP_RAW_PCB_IO(raw_mem);
    rp->open_args.ip_version = 6u;
    rp->open_args.proto = 253u; // RFC 3692 leaves 253 to testing, so no built-in module claims it
    RawPcb.open(raw_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp->status);
    const embed_u16 pcb = rp->index;
    rp->bind_args.index = pcb;
    rp->bind_args.ip = g_local_ip6;
    rp->bind_args.pin = 0u;
    RawPcb.bind(raw_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp->status);

    rp->opt_args.index = pcb;
    rp->opt_args.ttl = 64u;
    rp->opt_args.tos = 0u;
    rp->opt_args.cksum_offset = 2; // an even offset into the user data, sec 3.1's IPV6_CHECKSUM
    RawPcb.set_opts(raw_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp->status);

    // Eight octets of payload whose 16-bit field at offset 2 holds a wrong sum.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, 253u, g_remote_ip6, g_local_ip6, 8u);
    fill_bytes(g_frame + off, 0x5A, 8u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = 0x0000u, .width = MMGR_ENDIAN_16);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a raw packet whose IPV6_CHECKSUM is in error must be discarded");
    TEST_ASSERT_BITS_LOW(IDEMIP_DISPATCH_ACT_DELIVER, IDEMIP_DISPATCH_IO(work_a)->act);

    // The same payload with the sum RFC 8200 sec 8.1's pseudo-header makes correct.
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, 253u, g_remote_ip6, g_local_ip6, 8u);
    fill_bytes(g_frame + off, 0x5A, 8u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = 0x0000u, .width = MMGR_ENDIAN_16);
    embed_u32 sum = 0u;
    TEST_ASSERT_TRUE(idemip_pseudo_accum(&sum, 6u, 253u, g_remote_ip6, g_local_ip6, 8u));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, g_frame + off, 8u)), .width = MMGR_ENDIAN_16);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_RAW, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, IDEMIP_DISPATCH_IO(work_a)->act);

    // sec 3.1's disabled state - "Setting the offset to -1 also disables the option" - takes the packet
    // either way.
    rp->opt_args.index = pcb;
    rp->opt_args.ttl = 64u;
    rp->opt_args.cksum_offset = -1;
    RawPcb.set_opts(raw_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp->status);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, 253u, g_remote_ip6, g_local_ip6, 8u);
    fill_bytes(g_frame + off, 0x5A, 8u);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_RAW, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, IDEMIP_DISPATCH_IO(work_a)->act);
}
#endif

// A raw binding of protocol 253 on the address of this host.
static void bind_raw4_for(embed_u8 proto)
{
    RawPcbIo *rp = IDEMIP_RAW_PCB_IO(raw_mem);
    rp->open_args.ip_version = 4u;
    rp->open_args.proto = proto;
    RawPcb.open(raw_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp->status);
    embed_u16 pcb = rp->index;
    embed_u8 local[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    rp->bind_args.index = pcb;
    rp->bind_args.ip = local;
    rp->bind_args.pin = 0u;
    RawPcb.bind(raw_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp->status);
}

static void bind_raw4(void)
{
    bind_raw4_for(253u);
}

// The library has no IPsec. ESP (RFC 4303) and AH (RFC 4302) reach the binding of the caller with each octet, and none
// where the caller has none.
void test_the_headers_of_ipsec_go_to_the_caller(void)
{
    static const embed_u8 protocols[2] = {50u, 51u};
    for (unsigned c = 0u; c < 4u; c++)
    {
        if (c == 2u)
        {
            bind_raw4_for(protocols[0]);
            bind_raw4_for(protocols[1]);
        }
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4(g_frame, off, protocols[c & 1u], REMOTE_IP4, LOCAL_IP4, 24u, 0u);
        fill_bytes(g_frame + off, 0x5Au, 24u);
        input(work_a, off + 24u, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL((c >= 2u), (IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
        if (c >= 2u)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_RAW, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
            TEST_ASSERT_EQUAL_UINT(24u, IDEMIP_DISPATCH_IO(work_a)->payload_len);
            TEST_ASSERT_EQUAL_PTR(g_frame + off, g_frame + IDEMIP_DISPATCH_IO(work_a)->payload_off);
        }
    }
}

// RFC 1122 sec 3.2: a raw binding takes the protocol number itself, so a protocol no built-in module
// claims still reaches a pcb.
void test_a_raw_binding_takes_an_unclaimed_protocol(void)
{
    bind_raw4();
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, 253u, REMOTE_IP4, LOCAL_IP4, 8u, 0u);
    RawPcbIo *const rp = IDEMIP_RAW_PCB_IO(raw_mem);
    rp->find_args.netif = 9u;
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_RAW, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, rp->find_args.netif);
}

// The receiver of a datagram gets the frame with the header in it: the Time to Live, the Type of Service and each
// option.
//
// RFC 1122 sec 3.2.1.6: "The IP layer SHOULD pass received TOS values up to the transport layer."
// RFC 1122 sec 3.2.1.7: "A host MUST NOT discard a datagram just because it was received with TTL less than 2."
// RFC 1122 sec 3.2.1.8: "All IP options (except NOP or END-OF-LIST) received in datagrams MUST be passed to the
// transport layer (or to ICMP processing when the datagram is an ICMP message)."
// RFC 1122 sec 3.2.1.8: "The IP and transport layer MUST each interpret those IP options that they understand and
// silently ignore the others."
// RFC 1122 sec 3.2.1.8: "This option is obsolete; it SHOULD NOT be sent, and it MUST be silently ignored if received."
// RFC 1122 sec 3.4: "Since this may be a broadcast or multicast address, the SpecDest parameter (not shown in RFC-791)
// MUST be passed."
// RFC 1122 sec 3.4: "The parameter opt contains all the IP options received in the datagram; these MUST also be passed
// to the transport layer."
// RFC 1812 sec 4.2.2.1: "the IP layer MUST interpret IP options that it understands and preserve the rest unchanged for
// use by higher layer protocols."
// RFC 1812 sec 4.2.2.1: "This option MUST be ignored in datagrams received by the router."
// RFC 1812 sec 4.2.2.9: "a router MUST NOT check the TTL of a packet except when forwarding it."
// RFC 1812 sec 4.2.2.9: "A router MUST NOT discard a datagram just because it was received with TTL equal to zero or
// one; if it is to the router and otherwise valid, the router MUST attempt to receive it."
// RFC 1812 sec 5.2.1: "when a packet is delivered locally to the router, its IP header MUST NOT be modified in any way"
void test_a_datagram_for_this_host_goes_up_with_its_header(void)
{
    static const embed_u8 ttl[3] = {0u, 1u, 255u};
    // A Stream Identifier, an option of an unknown type, and the end of the list.
    static const embed_u8 options[8] = {136u, 4u, 0x12u, 0x34u, 0x5Eu, 3u, 0x77u, 0u};
    bind_raw4();
    for (unsigned i = 0u; i < 3u; i++)
    {
        const embed_word ip = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        (void)build_ip4(g_frame, ip, 253u, REMOTE_IP4, LOCAL_IP4, EMBED_SIZEOF(options) + 8u, 0u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_frame + ip + IDEMIP_IPV4_HDR_LEN, .src = options,
                   .bytes = EMBED_SIZEOF(options));
        fill_bytes(g_frame + ip + IDEMIP_IPV4_HDR_LEN + EMBED_SIZEOF(options), 0x5A, 8u);
        idemip_ip4_set_ver_ihl(g_frame + ip, 7u);
        idemip_ip4_set_ttl(g_frame + ip, ttl[i]);
        idemip_ip4_set_tos(g_frame + ip, 0x10u);
        idemip_ip4_recksum(g_frame + ip);
        input(work_a, ip + 36u, 0u, IDEMIP_DISPATCH_DESC_NONE);
        const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_RAW, io->pcb_kind);
        TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, io->act);
        const embed_u8 *const up = io->frame + io->ip_off;
        TEST_ASSERT_EQUAL_UINT8(ttl[i], idemip_ip4_ttl(up));
        TEST_ASSERT_EQUAL_HEX8(0x10u, idemip_ip4_tos(up));
        TEST_ASSERT_EQUAL_HEX32(LOCAL_IP4, idemip_ip4_dst(up));
        TEST_ASSERT_EQUAL_UINT8(0u, io->netif);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(options, up + IDEMIP_IPV4_HDR_LEN, EMBED_SIZEOF(options));
        TEST_ASSERT_EQUAL_UINT(io->ip_off + 28u, io->payload_off);
    }
}

// The same frame goes to the socket of a UDP datagram, for the address of this host and for a broadcast address.
//
// RFC 1122 sec 4.1.3.2: "UDP MUST pass any IP option that it receives from the IP layer transparently to the
// application layer."
// RFC 1122 sec 4.1.3.5: "When a UDP datagram is received, its specific-destination address MUST be passed up to the
// application layer."
void test_a_udp_datagram_goes_up_with_its_header(void)
{
#if IDEMIP_ENABLE_UDP
    static const embed_u8 options[4] = {0x5Eu, 3u, 0x77u, 0u};
    static const embed_u32 to[2] = {LOCAL_IP4, 0xFFFFFFFFu};
    const embed_u16 pcb = bind_udp4(4001u);
    // The socket has each address of this host, and so the broadcast address too.
    static const embed_u8 any[4] = {0u};
    IDEMIP_UDP_PCB_IO(udp_mem)->bind_args.ip = any;
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(udp_mem)->status);
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_word ip =
            build_eth(g_frame, (i == 0u) ? g_local_mac : g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        const embed_word udp = (embed_word)(ip + IDEMIP_IPV4_HDR_LEN + EMBED_SIZEOF(options));
        (void)build_ip4(g_frame, ip, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, to[i],
                        EMBED_SIZEOF(options) + IDEMIP_UDP_HDR_LEN + 4u, 0u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_frame + ip + IDEMIP_IPV4_HDR_LEN, .src = options,
                   .bytes = EMBED_SIZEOF(options));
        idemip_ip4_set_ver_ihl(g_frame + ip, 6u);
        idemip_ip4_recksum(g_frame + ip);
        const embed_word end = build_udp(g_frame, udp, 4000u, 4001u, 4u);
        seal_udp4(g_frame, udp, REMOTE_IP4, to[i]);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
        TEST_ASSERT_BITS_HIGH(IDEMIP_DISPATCH_ACT_DELIVER, io->act);
        TEST_ASSERT_EQUAL_UINT16(pcb, io->pcb);
        const embed_u8 *const up = io->frame + io->ip_off;
        TEST_ASSERT_EQUAL_HEX32(to[i], idemip_ip4_dst(up));
        TEST_ASSERT_EQUAL_UINT8(0u, io->netif);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(options, up + IDEMIP_IPV4_HDR_LEN, EMBED_SIZEOF(options));
        TEST_ASSERT_EQUAL_UINT(udp, io->payload_off);
    }
#endif
}

// RFC 1122 sec 3.3.6: "A host SHOULD silently discard a datagram that is received via a link-layer broadcast (see
// Section 2.4) but does not specify an IP multicast or broadcast destination address." The same datagram in a frame to
// this host alone goes up.
//
// RFC 1122 sec 2.4: "The packet receive interface between the IP layer and the link layer MUST include a flag to
// indicate whether the incoming packet was addressed to a link-layer broadcast address."
void test_a_datagram_to_one_host_in_a_broadcast_frame_is_discarded(void)
{
    bind_raw4();
    for (unsigned i = 0u; i < 2u; i++)
    {
        embed_word off = build_eth(g_frame, (i == 0u) ? g_bcast_mac : g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4(g_frame, off, 253u, REMOTE_IP4, LOCAL_IP4, 8u, 0u);
        input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_HEX32((i == 0u) ? IDEMIP_DISPATCH_ACT_DROP : IDEMIP_DISPATCH_ACT_DELIVER,
                                IDEMIP_DISPATCH_IO(work_a)->act);
        TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_DISCARDS));
    }
}

// RFC 792 Echo, answered into the caller's transmit buffer: "ICMP is actually an integral part of IP, and must be
// implemented by every IP module."
//
// RFC 1122 sec 3.1: "The Internet layer of host software MUST implement both IP and ICMP."
// RFC 1812 sec 4.3.1: "A router MUST support ICMP."
void test_an_echo_request_builds_a_reply(void)
{
    // Explicit cast narrows the read to its width.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, IDEMIP_ICMP_ECHO_HDR_LEN + 8u, 0u);
    embed_word end = build_icmp_echo(g_frame, off, 8u);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    TEST_ASSERT_TRUE(IDEMIP_DISPATCH_IO(work_a)->out_len > 0u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, g_out[IDEMIP_ICMP_OFF_TYPE]);

    // The unit's own decision, which is what dispatch turned into ACT_SEND. RFC 792: an Echo Reply
    // carries back the Identifier and Sequence Number of the request.
    const IcmpInIo *ic = IDEMIP_ICMP_IN_IO(icmp_in_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ic->status);
    TEST_ASSERT_TRUE(ic->cksum_ok);
    TEST_ASSERT_TRUE((ic->act & IDEMIP_ICMP_IN_ACT_REPLY) != 0u);
    TEST_ASSERT_TRUE((ic->act & IDEMIP_ICMP_IN_ACT_DISCARD) == 0u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO, ic->type);
    // RFC 1122 sec 3.2.2.6: the reply's Source Address is the request's specific-destination address.
    TEST_ASSERT_EQUAL_UINT32(LOCAL_IP4, ic->src);
    TEST_ASSERT_EQUAL_UINT32(REMOTE_IP4, ic->dst);
    TEST_ASSERT_EQUAL_UINT16(ic->id, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                           .src = g_out + IDEMIP_ICMP_OFF_ID, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_UINT16(ic->seq,
                             (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + IDEMIP_ICMP_OFF_SEQ,
                                                   .width = MMGR_ENDIAN_16));
}

// A reply with nowhere to be built is BUSY, not ERR: a transmit buffer frees on a later tick and the
// same frame dispatched then answers. Reported as ERR the caller would give up on a healthy stack.
void test_a_reply_with_no_transmit_buffer_is_busy(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, IDEMIP_ICMP_ECHO_HDR_LEN + 8u, 0u);
    embed_word end = build_icmp_echo(g_frame, off, 8u);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);

    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->input_args.frame = g_frame;
    io->input_args.len = end;
    io->input_args.out = EMBED_NULL;
    io->input_args.out_cap = 0u;
    io->input_args.now_ms = 1000u;
    io->input_args.desc = IDEMIP_DISPATCH_DESC_NONE;
    io->input_args.netif = 0u;
    Dispatch.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
}

// --- ARP ---------------------------------------------------------------------

// RFC 826 "Packet Reception": a REQUEST for this end's protocol address owes a REPLY.
//
// RFC 5227 sec 2.5: "the host MUST answer ARP Requests in the usual way required by the ARP specification [RFC826]."
// RFC 5227 sec 2.6: "broadcast ARP Replies SHOULD NOT be used universally."
// RFC 1042 sec 0: "Each host's implementation must know its own Internet address and respond to Address Resolution
// requests appropriately."
void test_an_arp_request_for_us_builds_a_reply(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ETH_FRAME_MIN, IDEMIP_DISPATCH_IO(work_a)->out_len);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_ETHERTYPE_ARP, idemip_eth_type(g_out));
    TEST_ASSERT_TRUE(idemip_arp_is_reply(g_out + IDEMIP_ETH_OFF_PAYLOAD));
    TEST_ASSERT_EQUAL_UINT32(LOCAL_IP4, idemip_arp_spa(g_out + IDEMIP_ETH_OFF_PAYLOAD));
    TEST_ASSERT_EQUAL_UINT32(REMOTE_IP4, idemip_arp_tpa(g_out + IDEMIP_ETH_OFF_PAYLOAD));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_local_mac, idemip_eth_src(g_out), IDEMIP_MAC_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_remote_mac, idemip_eth_dst(g_out), IDEMIP_MAC_LEN);
}

// RFC 3927 sec 2.5: "All ARP packets (*replies* as well as requests) that contain a Link-Local 'sender IP address' MUST
// be sent using link-layer broadcast instead of link-layer unicast."
//
// RFC 5227 sec 2.6: "broadcast ARP Replies SHOULD NOT be used universally."
// RFC 3927 sec 2.7: "a router or other host MUST NOT indiscriminately answer all ARP Requests for addresses in the
// 169.254/16 prefix."
void test_an_arp_reply_from_a_link_local_address_goes_to_the_whole_link(void)
{
    const embed_u32 own = 0xA9FE0105u;
    IDEMIP_NETIF_IO(netif_mem)->addr4_args = (NetifAddr4Args){.addr = own, .netmask = 0xFFFF0000u, .index = 0u};
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_NETIF_IO(netif_mem)->status);
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, own);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_bcast_mac, idemip_eth_dst(g_out), IDEMIP_MAC_LEN);
    TEST_ASSERT_TRUE(idemip_arp_is_reply(g_out + IDEMIP_ETH_OFF_PAYLOAD));
    TEST_ASSERT_EQUAL_UINT32(own, idemip_arp_spa(g_out + IDEMIP_ETH_OFF_PAYLOAD));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_remote_mac, idemip_arp_tha(g_out + IDEMIP_ETH_OFF_PAYLOAD), IDEMIP_MAC_LEN);
}

// RFC 826 "Packet Reception" owes a REPLY only for "?Am I the target protocol address?", and adds
// the triplet only then: "If Merge_flag is false, add the triplet <protocol type, sender protocol
// address, sender hardware address> to the translation table." A REQUEST for someone else therefore
// neither answers nor populates the table.
//
// RFC 3927 sec 2.7: "a router or other host MUST NOT indiscriminately answer all ARP Requests for addresses in the
// 169.254/16 prefix."
void test_an_arp_request_for_someone_else_neither_answers_nor_is_learned(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, OTHER_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) == 0u);
    TEST_ASSERT_EQUAL_HEX32(LOCAL_IP4, IDEMIP_ARP_IO(arp_mem)->input_args.local_pa);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_ARP_IO(arp_mem)->now_ms);
    IDEMIP_ARP_IO(arp_mem)->find_args.pro = (embed_u16)IDEMIP_ARP_PRO_IPV4;
    IDEMIP_ARP_IO(arp_mem)->find_args.spa = REMOTE_IP4;
    ArpTable.find(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ARP_IO(arp_mem)->status);
}

// The same REQUEST addressed to us is answered, and the sender's triplet IS added.
void test_an_arp_request_for_us_is_learned(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    IDEMIP_ARP_IO(arp_mem)->find_args.pro = (embed_u16)IDEMIP_ARP_PRO_IPV4;
    IDEMIP_ARP_IO(arp_mem)->find_args.spa = REMOTE_IP4;
    ArpTable.find(arp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ARP_IO(arp_mem)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_remote_mac, IDEMIP_ARP_IO(arp_mem)->mac, IDEMIP_MAC_LEN);
}

// A tagged interface answers inside its own VLAN, so the REPLY carries the tag the frame arrived on.
void test_an_arp_reply_on_a_tagged_interface_carries_the_tag(void)
{
    // Explicit cast narrows the read to its width.
    if_tagged(work_a, 0u, VID_OURS);
    // The frame has a priority of 5 and is one that a switch can drop. The reply has the priority alone.
    embed_word off = build_eth_tagged_raw(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP,
                                          (embed_u16)((5u << 13) | (1u << 12) | VID_OURS));
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    TEST_ASSERT_EQUAL_HEX16((5u << 13) | VID_OURS,
                            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + IDEMIP_VLAN_OFF_TCI,
                                                  .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_VLAN_TPID,
                             (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + IDEMIP_VLAN_OFF_TPID,
                                                   .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_UINT16(
        VID_OURS, (embed_u16)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + IDEMIP_VLAN_OFF_TCI,
                                                    .width = MMGR_ENDIAN_16) &
                              IDEMIP_VLAN_VID_MASK));
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_ETHERTYPE_ARP,
                             (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + IDEMIP_VLAN_OFF_TYPE,
                                                   .width = MMGR_ENDIAN_16));
    TEST_ASSERT_TRUE(idemip_arp_is_reply(g_out + IDEMIP_VLAN_OFF_PAYLOAD));
}

// A REPLY owed with no transmit buffer is BUSY for the same reason an ICMP reply is.
void test_an_arp_reply_with_no_transmit_buffer_is_busy(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->input_args.frame = g_frame;
    io->input_args.len = end;
    io->input_args.out = EMBED_NULL;
    io->input_args.out_cap = 0u;
    io->input_args.now_ms = 1000u;
    io->input_args.desc = IDEMIP_DISPATCH_DESC_NONE;
    io->input_args.netif = 0u;
    Dispatch.input(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
}

// RFC 826 opens its algorithm with "?Do I have the hardware type in ar$hrd?" and "?Do I speak the
// protocol in ar$pro?", with the two length fields beside them, and says of all of it: "Negative
// conditionals indicate an end of processing and a discarding of the packet." A packet failing any
// of the four is over, with nothing learned from it and nothing answered.
void test_an_arp_packet_of_another_hardware_type_is_read_by_nothing(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
    // ar$hrd 6 is IEEE 802 networks, which this table does not answer for; 1 is Ethernet.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ARP_OFF_HRD, .val = 6u,
               .width = MMGR_ENDIAN_16);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a packet of another hardware type was read");
    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u,
                              "a packet the table cannot read was answered");
    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                              "a packet the table cannot read was delivered");
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_DISCARDS));
}

// An ARP payload shorter than RFC 826's twenty-eight octets is a malformed frame.
void test_a_short_arp_packet_is_an_error(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    input(work_a, off + 10u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
}

// --- reassembly, which pins the buffer the engine wrote ----------------------

// Retention is a pin on a descriptor. A frame that lies in none cannot be held past the call, so the
// fragment is discarded rather than a pointer into a buffer the engine may recycle being kept.
void test_a_fragment_with_no_descriptor_is_discarded(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, IDEMIP_IP4_FLAG_MF);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_DESC, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_REASM_REQDS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_REASM_FAILS));
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) == 0u);
}

#define IP4_FRAG_DESC 2u

// One fragment, held. RFC 815 sec 3 leaves a hole from the end of this fragment to infinity, so the
// row is HOLDING and hands on nothing, and the frame it lies in must not go back to the ring.
void test_a_fragment_the_reassembler_kept_pins_its_descriptor(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, IDEMIP_IP4_FLAG_MF);
    input(work_a, off + 8u, 0u, IP4_FRAG_DESC);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                             "a retained fragment must report the pin, or its buffer is recycled under it");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) == 0u);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_REASM_REQDS));

    // The reassembler's own state, not dispatch's report of it.
    const Ip4ReassIo *re = IDEMIP_IP4_REASS_IO(ip4_reass_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IP4_REASS_HOLDING, re->state);
    TEST_ASSERT_EQUAL_UINT16(re->index, IDEMIP_DISPATCH_IO(work_a)->datagram);
    Ip4Reass.reclaim(ip4_reass_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, re->status, "a row with a hole left gave a descriptor back");
}

// RFC 791 sec 3.2 step (10) fixes TDL from the last fragment, so a later fragment claiming to end
// past it contradicts one already held and the reassembler refuses it. RFC 4293 ipSystemStatsInDiscards: "Note
// that this counter does not include any datagrams discarded while awaiting re-assembly", and
// ipSystemStatsReasmFails is "The number of failures detected by the IP re-assembly algorithm (for whatever
// reason: timed out, errors, etc)". A refusal is that failure, and is not an ipSystemStatsInDiscards.
void test_a_fragment_the_reassembler_refuses_counts_a_reassembly_failure(void)
{
    // The last fragment first, one unit in, which fixes the datagram's end at 16.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 1u);
    input(work_a, off + 8u, 0u, IP4_FRAG_DESC);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);

    // A fragment ending at 24, past the 16 the one above fixed.
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 2u | IDEMIP_IP4_FLAG_MF);
    input(work_a, off + 8u, 0u, IP4_FRAG_DESC + 1u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_REASS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) == 0u,
                             "a fragment the reassembler refused must not leave its descriptor pinned");
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_REASM_REQDS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP4_REASM_FAILS),
                                     "a refusal is a failure the re-assembly algorithm detected");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP4_IN_DISCARDS),
                                     "ipSystemStatsInDiscards excludes datagrams discarded while awaiting re-assembly");
}

// One frame at @p frame into the receive path. A held fragment stays in its own buffer until the reassembler lets it
// go, so two fragments of one datagram never share one.
static void input_at(const embed_u8 *frame, embed_word len, embed_u16 desc)
{
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    io->input_args.frame = frame;
    io->input_args.len = len;
    io->input_args.out = g_out;
    io->input_args.out_cap = EMBED_SIZEOF(g_out);
    io->input_args.now_ms = 1000u;
    io->input_args.rand = g_rand;
    io->input_args.desc = desc;
    io->input_args.netif = 0u;
    io->input_args.again = EMBED_FALSE;
    Dispatch.input(work_a);
}

// RFC 1122 sec 3.3.2: "The IP layer MUST implement reassembly of IP datagrams." sec 3.1 has the message go to "the
// appropriate transport-layer protocol module" after it, so the datagram reaches its socket with no step of the caller.
// RFC 3168 sec 5.3: the CE of one fragment is the CE of the whole.
//
// RFC 1122 sec 3.3.2: "SHOULD be either configurable or indefinite, and SHOULD be greater than or equal to the MTU of
// the connected network(s)."
// RFC 1122 sec 3.3.2: "There MUST be a mechanism by which the transport layer can learn MMS_R, the maximum message size
// that can be received and reassembled in an IP datagram"
void test_a_datagram_in_fragments_reaches_its_socket(void)
{
#if IDEMIP_ENABLE_UDP
    static embed_u8 first[128];
    static embed_u8 last[128];
    (void)bind_udp4(4001u);
    // One UDP datagram of 8 + 16 octets, cut after 16.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 24u, 0u);
    (void)build_udp(g_frame, off, 4000u, 4001u, 16u);
    for (embed_u8 i = 0u; i < 16u; i++)
    {
        g_frame[off + IDEMIP_UDP_HDR_LEN + i] = (embed_u8)(0xA0u + i);
    }
    embed_word at = build_eth(first, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    at = build_ip4(first, at, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 16u, IDEMIP_IP4_FLAG_MF);
    idemip_ip4_set_tos(first + IDEMIP_ETH_HDR_LEN, IDEMIP_ECN_ECT0);
    idemip_ip4_recksum(first + IDEMIP_ETH_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = first + at, .src = g_frame + off, .bytes = 16u);
    (void)build_eth(last, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    (void)build_ip4(last, IDEMIP_ETH_HDR_LEN, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 2u);
    idemip_ip4_set_tos(last + IDEMIP_ETH_HDR_LEN, IDEMIP_ECN_CE);
    idemip_ip4_recksum(last + IDEMIP_ETH_HDR_LEN);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = last + at, .src = g_frame + off + 16u, .bytes = 8u);

    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    input_at(first, at + 16u, 2u);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    input_at(last, at + 8u, 3u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u, "the whole datagram reached no socket");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT(24u, io->payload_len);
    TEST_ASSERT_NOT_NULL(io->frame);
    const embed_u8 *const ip4 = io->frame + io->ip_off;
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_IPV4_HDR_LEN + 24u, idemip_ip4_total_len(ip4));
    TEST_ASSERT_FALSE(idemip_ip4_is_fragment(ip4));
    TEST_ASSERT_TRUE_MESSAGE(idemip_ip4_cksum_ok(ip4), "the header of the whole datagram has a bad checksum");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ECN_CE, idemip_ip4_tos(ip4) & IDEMIP_ECN_MASK);
    TEST_ASSERT_EQUAL_MEMORY(g_frame + off, io->frame + io->payload_off, 24u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_REASM_OKS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_IN_DELIVERS));
#endif
}

// RFC 791 sec 3.2 step (16), "free all reassembly resources for this BUFID": the row ends with the datagram, and each
// descriptor comes back. Its handle has the interface in the high octet, so the right ring takes the buffer back.
void test_the_last_fragment_completes_the_datagram(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, IDEMIP_IP4_FLAG_MF);
    input(work_a, off + 8u, 0u, IP4_FRAG_DESC);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) == 0u);

    // Offset 1 is one eight-octet unit in, which is where the first fragment's data ended.
    static embed_u8 last[64];
    (void)build_eth(last, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    (void)build_ip4(last, IDEMIP_ETH_HDR_LEN, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 1u);
    input_at(last, off + 8u, IP4_FRAG_DESC + 1u);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u,
                             "the fragment that empties the hole list completes the datagram");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP4_REASM_REQDS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP4_REASM_OKS));

    const Ip4ReassIo *re = IDEMIP_IP4_REASS_IO(ip4_reass_mem);
    for (embed_u16 i = 0u; i < 2u; i++)
    {
        Ip4Reass.reclaim(ip4_reass_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, re->status);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_DISPATCH_DESC_HANDLE(0u, IP4_FRAG_DESC + i), re->desc);
        TEST_ASSERT_EQUAL_UINT16(8u, re->len);
        TEST_ASSERT_FALSE_MESSAGE(re->timed_out, "a complete datagram reported a timeout");
    }
    Ip4Reass.reclaim(ip4_reass_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, re->status);
}

// --- IPv6 --------------------------------------------------------------------

#if IDEMIP_ENABLE_IPV6
#if IDEMIP_ENABLE_UDP

void test_an_ipv6_packet_for_our_address_is_delivered(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 6u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    up->bind_args.index = up->index;
    up->bind_args.ip = g_local_ip6;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_RECEIVES));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));
}

// A Fragment header at Fragment Offset zero with M clear, ahead of an ICMPv6 message of @p type.
// That is an atomic fragment: RFC 8200 sec 4.5 says it "does not need any further reassembly".
static embed_word build_ip6_atomic_icmp6(embed_u8 *f, embed_word off, embed_u8 type)
{
    const embed_word fh = off + IDEMIP_IPV6_HDR_LEN;
    const embed_word msg_len = 8u;
    (void)build_ip6(f, off, IDEMIP_IP6_NH_FRAGMENT, g_remote_ip6, g_local_ip6, IDEMIP_IP6_FRAG_HDR_LEN + msg_len);
    idemip_ip6_frag_build(f + fh, IDEMIP_IP6_NH_ICMPV6, 0u, EMBED_FALSE, 0x12345678u);
    const embed_word m = fh + IDEMIP_IP6_FRAG_HDR_LEN;
    for (embed_word i = 0u; i < msg_len; i++)
    {
        f[m + i] = 0u;
    }
    f[m] = type;
    return m + msg_len;
}

// RFC 6980 sec 5: "Nodes MUST silently ignore the following Neighbor Discovery and SEcure Neighbor
// Discovery messages if the packets carrying them include an IPv6 Fragmentation Header". The rule is
// on the presence of the header, so an atomic fragment carrying a Router Advertisement is covered.
//
// RFC 8504 sec 5.4: "Nodes MUST silently ignore any of these messages on receipt if fragmented."
void test_a_fragmented_neighbor_discovery_message_is_ignored(void)
{
    static const embed_u8 nd_types[] = {133u, 134u, 135u, 136u, 137u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(nd_types); i++)
    {
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        embed_word end = build_ip6_atomic_icmp6(g_frame, off, nd_types[i]);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP6_FRAG_ND, IDEMIP_DISPATCH_IO(work_a)->drop,
                                      "a fragmented Neighbor Discovery message was processed");
        TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_REASM_REQDS));
    }
}

// The same shape carrying an ICMPv6 type RFC 6980 does not name reaches the reassembler as usual.
void test_a_fragmented_echo_request_is_not_ignored(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end = build_ip6_atomic_icmp6(g_frame, off, 128u); // Echo Request
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP6_FRAG_ND, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_REQDS));
}

// RFC 8200 sec 4.1: "The Hop-by-Hop Options header, when present, must immediately follow the IPv6
// header." The same section says of the whole chain, "IPv6 nodes must accept and attempt to process
// extension headers in any order and occurring any number of times in the same packet, except for the
// Hop-by-Hop Options header, which is restricted to appear immediately after an IPv6 header only",
// and a second one is a chain no walk can step. That is a fault in the header, which RFC 4293
// ipSystemStatsInHdrErrors counts: "The number of input IP datagrams discarded due to errors in their IP
// headers".
void test_a_second_hop_by_hop_header_is_a_header_error(void)
{
    const embed_word hop1 = IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    const embed_word hop2 = hop1 + IDEMIP_IP6_EXT_UNIT;
    const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    (void)build_ip6(g_frame, off, IDEMIP_IP6_NH_HOPOPT, g_remote_ip6, g_local_ip6, IDEMIP_IP6_EXT_UNIT * 2u);

    // Two Hop-by-Hop headers of one unit each, the first naming the second, the second naming UDP.
    mmgr_buf_zero(g_frame + hop1, IDEMIP_IP6_EXT_UNIT * 2u);
    g_frame[hop1 + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_HOPOPT;
    g_frame[hop1 + IDEMIP_IP6_EXT_OFF_LEN] = 0u; // one unit, which sec 4.3 counts as the header alone
    g_frame[hop1 + 2u] = IDEMIP_IP6_OPT_PADN;
    g_frame[hop1 + 3u] = 4u;
    g_frame[hop2 + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_UDP;
    g_frame[hop2 + IDEMIP_IP6_EXT_OFF_LEN] = 0u;
    g_frame[hop2 + 2u] = IDEMIP_IP6_OPT_PADN;
    g_frame[hop2 + 3u] = 4u;

    input(work_a, hop2 + IDEMIP_IP6_EXT_UNIT, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a second Hop-by-Hop Options header was stepped over");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_HDR_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
}

// A Routing header carrying @p segs_left, ahead of an eight-octet UDP header. The Routing Type is 43,
// which no allocation names and this library executes none of either way.
static embed_word build_ip6_routing(embed_u8 *f, embed_word off, embed_u8 segs_left)
{
    const embed_word rt = off + IDEMIP_IPV6_HDR_LEN;
    (void)build_ip6(f, off, IDEMIP_IP6_NH_ROUTING, g_remote_ip6, g_local_ip6, IDEMIP_IP6_EXT_UNIT + IDEMIP_UDP_HDR_LEN);
    f[rt + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_UDP;
    f[rt + IDEMIP_IP6_EXT_OFF_LEN] = 0u; // 8 octets, the header alone
    f[rt + IDEMIP_IP6_RT_OFF_TYPE] = 43u;
    f[rt + IDEMIP_IP6_RT_OFF_SEGS_LEFT] = segs_left;
    for (embed_word i = 4u; i < IDEMIP_IP6_EXT_UNIT; i++)
    {
        f[rt + i] = 0u;
    }
    return rt + IDEMIP_IP6_EXT_UNIT;
}

// RFC 8200 sec 4.4: "If, while processing a received packet, a node encounters a Routing header with
// an unrecognized Routing Type value, the required behavior of the node depends on the value of the
// Segments Left field ... If Segments Left is non-zero, the node must discard the packet and send an
// ICMP Parameter Problem, Code 0, message to the packet's Source Address, pointing to the
// unrecognized Routing Type."
//
// This library executes no Routing Type, so every one of them is that case. The chain walk stepped
// over the header on its length alone and delivered the packet.
//
// RFC 8504 sec 5.2: "which was deprecated by [RFC5095] due to security concerns and which MUST be treated as an
// unrecognized routing type."
//
// RFC 5095 sec 3: "contains an RH0 extension header MUST NOT execute the algorithm specified in the latter part of
// Section 4.4 of"
void test_a_routing_header_with_segments_left_is_discarded(void)
{
    (void)bind_udp6(4001u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word udp_off = build_ip6_routing(g_frame, off, 1u);
    embed_word end = build_udp(g_frame, udp_off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, udp_off, g_remote_ip6, g_local_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP6_ROUTING, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a Routing header this node cannot execute was stepped over");
    TEST_ASSERT_FALSE(IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER);
    // "pointing to the unrecognized Routing Type", which is the third octet of that header
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)(IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_RT_OFF_TYPE),
                                     IDEMIP_DISPATCH_IO(work_a)->err_ptr,
                                     "the Pointer a Parameter Problem would carry is wrong");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_HDR_ERRORS));
}

// "If Segments Left is zero, the node must ignore the Routing header and proceed to process the next
// header in the packet, whose type is identified by the Next Header field in the Routing header."
//
// RFC 5095 sec 3: "Instead, such packets MUST be processed according to the behaviour specified in Section 4.4 of"
void test_a_routing_header_with_no_segments_left_is_ignored(void)
{
    embed_u16 pcb = bind_udp6(4001u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word udp_off = build_ip6_routing(g_frame, off, 0u);
    embed_word end = build_udp(g_frame, udp_off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, udp_off, g_remote_ip6, g_local_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "sec 4.4 ignores a Routing header whose Segments Left is zero");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
}

// A Destination Options header carrying one option of @p opt_type padded out to eight octets, ahead
// of an eight-octet UDP header.
static embed_word build_ip6_dstopts(embed_u8 *f, embed_word off, embed_u8 opt_type)
{
    const embed_word dh = off + IDEMIP_IPV6_HDR_LEN;
    (void)build_ip6(f, off, IDEMIP_IP6_NH_DSTOPTS, g_remote_ip6, g_local_ip6, IDEMIP_IP6_EXT_UNIT + IDEMIP_UDP_HDR_LEN);
    f[dh + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_UDP;
    f[dh + IDEMIP_IP6_EXT_OFF_LEN] = 0u; // 8 octets, the header alone
    f[dh + 2u] = opt_type;
    f[dh + 3u] = 2u; // Opt Data Len, so the option spans four octets
    f[dh + 4u] = 0u;
    f[dh + 5u] = 0u;
    f[dh + 6u] = IDEMIP_IP6_OPT_PADN; // PadN over the last two octets
    f[dh + 7u] = 0u;
    return dh + IDEMIP_IP6_EXT_UNIT;
}

// RFC 8200 sec 4.2: "The Option Type identifiers are internally encoded such that their highest-order
// 2 bits specify the action that must be taken if the processing IPv6 node does not recognize the
// Option Type: 00 - skip over this option and continue processing the header. 01 - discard the
// packet. 10 - discard the packet and, regardless of whether or not the packet's Destination Address
// was a multicast address, send an ICMP Parameter Problem, Code 2 ... 11 - discard the packet and,
// only if the packet's Destination Address was not a multicast address, send [one]."
//
// This library recognizes only the two padding options sec 4.2 says "must be recognized by all IPv6
// implementations", so every other type takes its own action bits. Nothing walked the options at all,
// so all four behaved as 00 and the packet was delivered whatever it carried.
//
// RFC 9673 sec 5.1: "Hosts SHOULD process the Hop-by-Hop Options header in received packets."
void test_an_option_the_node_refuses_discards_the_packet(void)
{
    static const embed_u8 discarding[] = {
        (embed_u8)(IDEMIP_IP6_OPT_ACT_DISCARD | 0x1Fu),      // 01
        (embed_u8)(IDEMIP_IP6_OPT_ACT_DISCARD_ICMP | 0x1Fu), // 10
        (embed_u8)(IDEMIP_IP6_OPT_ACT_DISCARD_UNI | 0x1Fu),  // 11
    };
    (void)bind_udp6(4001u);
    for (embed_word i = 0u; i < (EMBED_SIZEOF(discarding) / EMBED_SIZEOF(discarding[0])); i++)
    {
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        embed_word udp_off = build_ip6_dstopts(g_frame, off, discarding[i]);
        embed_word end = build_udp(g_frame, udp_off, 4000u, 4001u, 0u);
        seal_udp6(g_frame, udp_off, g_remote_ip6, g_local_ip6);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP6_OPTION, IDEMIP_DISPATCH_IO(work_a)->drop,
                                      "an option whose action bits discard was skipped over");
        TEST_ASSERT_FALSE(IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER);
        // "pointing to the unrecognized Option Type", which is two octets into the header
        TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_IPV6_HDR_LEN + 2u), IDEMIP_DISPATCH_IO(work_a)->err_ptr);
    }
}

// RFC 8200: "00 - skip over this option and continue processing the header." The Router Alert option RFC 2711
// gives MLD is type 5, whose high bits are 00, so this is the case that keeps a Query arriving.
//
// RFC 8504 sec 5.2: "Any unrecognized extension headers or options MUST be processed as described in RFC 8200."
void test_an_unrecognized_option_that_says_skip_is_skipped(void)
{
    embed_u16 pcb = bind_udp6(4001u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word udp_off = build_ip6_dstopts(g_frame, off, (embed_u8)(IDEMIP_IP6_OPT_ACT_SKIP | 0x05u));
    embed_word end = build_udp(g_frame, udp_off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, udp_off, g_remote_ip6, g_local_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "sec 4.2 skips an unrecognized option whose high bits are 00");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
}

// The IPv6 twin of the loopback case above. RFC 4291 sec 2.5.3: an IPv6 packet with a destination of
// loopback "must never be sent outside of a single node and must never be forwarded by an IPv6
// router", so one that arrived on a wire is dropped - and the interface no wire reaches is the
// exception, where ::1 is this host's and loopif owns it. Told apart by where the datagram stops: an
// address error at the IP layer, or the transport, which has no binding for the port.
void test_a_loopback_interface_carries_the_ipv6_address_loopif_owns(void)
{
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK;
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_lo6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_lo6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "the address loopif owns was not this host's on the loopback interface");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP6_IN_ADDR_ERRORS),
                                     "a datagram that reached the transport was counted as an address error");
}

// RFC 4443 sec 2.4 (b): "If an ICMPv6 informational message of unknown type is received, it MUST be
// silently discarded." icmp6_in raises IDEMIP_ICMP6_IN_ACT_DISCARD for that, for a message shorter
// than its own type requires, and for one whose sec 2.3 checksum does not hold, and dispatch named
// the flag nowhere.
//
// RFC 4890 sec 4.3.4: "Note that the base ICMPv6 specification requires that received informational messages with
// unknown types must be silently discarded."
// RFC 4890 sec 4.4.5: "Note that the base ICMPv6 specification requires that received informational messages with
// unknown types must be silently discarded."
void test_an_icmpv6_message_of_unknown_type_is_discarded(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_ICMPV6, g_remote_ip6, g_local_ip6, IDEMIP_ICMP6_ECHO_HDR_LEN);
    g_frame[off + IDEMIP_ICMP6_OFF_TYPE] = 200u; // informational, and no type RFC 4443 assigns
    g_frame[off + IDEMIP_ICMP6_OFF_CODE] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 4u, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 6u, .val = 0u, .width = MMGR_ENDIAN_16);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, g_remote_ip6, g_local_ip6, (embed_u32)IDEMIP_ICMP6_ECHO_HDR_LEN,
                                            IDEMIP_IP6_NH_ICMPV6);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, g_frame + off, IDEMIP_ICMP6_ECHO_HDR_LEN)),
               .width = MMGR_ENDIAN_16);
    input(work_a, off + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER,
                              "an informational message of unknown type was delivered");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS),
                                     "an unknown type is not an ICMP-specific error");

    // The unit's own decision, which is the flag dispatch read. A checksum that holds is what tells
    // sec 2.4 (b)'s unknown type from a corrupted message, and they take different drop paths.
    const Icmp6InIo *ic = IDEMIP_ICMP6_IN_IO(icmp6_in_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ic->status);
    TEST_ASSERT_TRUE_MESSAGE(ic->cksum_ok, "the sec 2.3 checksum this case built must hold");
    TEST_ASSERT_TRUE((ic->act & IDEMIP_ICMP6_IN_ACT_DISCARD) != 0u);
    TEST_ASSERT_TRUE((ic->act & IDEMIP_ICMP6_IN_ACT_REPLY) == 0u);
    TEST_ASSERT_EQUAL_UINT8(200u, ic->type);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a message whose checksum holds is not a checksum error");
    TEST_ASSERT_FALSE_MESSAGE(ic->bad_len, "an unknown type is not a bad length");
    // IP gave the message to ICMPv6, which RFC 4293 sec 5 counts as a delivery. The drop is the one of ICMPv6.
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP4_IN_DELIVERS),
                                     "an IPv6 packet was counted against the IPv4 counter");
}

// The other half of sec 2.4. (b) silently discards an informational message of unknown type, which is
// the case above; (a) says an ERROR message of unknown type "MUST be passed to the upper-layer process
// that originated the packet that caused the error", so icmp6_in hands it on rather than dropping it
// and RFC 4293 sec 5 counts it by its type. It is no error.
//
// Type 100 because RFC 4443 sec 6 leaves it to private experimentation: an error type, by being under
// 128, and one no implementation is expected to know. The same reason 253 is the next-header the IPv6
// cases above reach for.
void test_an_icmpv6_error_of_unknown_type_is_passed_up_and_counted_once(void)
{
    const embed_word msg_len = (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IP6_OFF_PAYLOAD + IDEMIP_UDP_HDR_LEN;
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_ICMPV6, g_remote_ip6, g_local_ip6, msg_len);
    mmgr_buf_zero(g_frame + off, msg_len);
    g_frame[off + IDEMIP_ICMP6_OFF_TYPE] = 100u;
    g_frame[off + IDEMIP_ICMP6_OFF_CODE] = 0u;
    // sec 2.4 (c)'s invoking packet, whole enough that sec 2.4 (d) can read a protocol out of it. A
    // body that stops short of one is a different case: icmp6_in calls that a length error.
    (void)build_ip6(g_frame, off + IDEMIP_ICMP6_ERR_HDR_LEN, IDEMIP_IP6_NH_UDP, g_local_ip6, g_remote_ip6,
                    IDEMIP_UDP_HDR_LEN);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, g_remote_ip6, g_local_ip6, (embed_u32)msg_len, IDEMIP_IP6_NH_ICMPV6);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, g_frame + off, msg_len)), .width = MMGR_ENDIAN_16);
    input(work_a, off + msg_len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    const Icmp6InIo *ic = IDEMIP_ICMP6_IN_IO(icmp6_in_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ic->status);
    TEST_ASSERT_TRUE_MESSAGE(ic->cksum_ok, "the sec 2.3 checksum this case built must hold");
    TEST_ASSERT_TRUE_MESSAGE((ic->act & IDEMIP_ICMP6_IN_ACT_DISCARD) == 0u,
                             "sec 2.4 (a) passes an error message of unknown type up, it does not discard it");
    TEST_ASSERT_EQUAL_UINT8(100u, ic->type);

    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS), "icmpStatsInMsgs is every message");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(6u, 100u), "RFC 4293 sec 5 counts an unknown type also");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS),
                                     "an unknown error type is not an ICMP-specific error");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(0u), icmp_in(6u, IDEMIP_ICMP6_DEST_UNREACHABLE), "a type it is not");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(0u), icmp_in(6u, IDEMIP_ICMP6_PACKET_TOO_BIG), "a type it is not");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(0u), icmp_in(6u, IDEMIP_ICMP6_ECHO_REQUEST), "a type it is not");
}

// An eight-octet ICMPv6 Echo message of @p type, 128 being a Request and 129 a Reply, carrying
// RFC 4443 sec 2.3's checksum over the pseudo-header. The message is the whole payload, so the IPv6
// Payload Length is its own length.
static embed_word build_ip6_echo6(embed_u8 *f, embed_word off, embed_u8 type)
{
    off = build_ip6(f, off, IDEMIP_IP6_NH_ICMPV6, g_remote_ip6, g_local_ip6, IDEMIP_ICMP6_ECHO_HDR_LEN);
    f[off + IDEMIP_ICMP6_OFF_TYPE] = type;
    f[off + IDEMIP_ICMP6_OFF_CODE] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 4u, .val = 0x0AAAu, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + 6u, .val = 0x0001u, .width = MMGR_ENDIAN_16);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, g_remote_ip6, g_local_ip6, (embed_u32)IDEMIP_ICMP6_ECHO_HDR_LEN,
                                            IDEMIP_IP6_NH_ICMPV6);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, f + off, IDEMIP_ICMP6_ECHO_HDR_LEN)),
               .width = MMGR_ENDIAN_16);
    return off + IDEMIP_ICMP6_ECHO_HDR_LEN;
}

static embed_word build_echo6_frame(void)
{
    return build_ip6_echo6(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6),
                           IDEMIP_ICMP6_ECHO_REQUEST);
}

// RFC 4293 sec 5 has a row for each IP version in both ICMP tables, so the ICMPv6 message does not count for ICMPv4.
void test_the_icmpv6_echo_reply_this_path_builds_takes_its_two_out_counters(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end = build_ip6_echo6(g_frame, off, IDEMIP_ICMP6_ECHO_REQUEST);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u,
                             "the request built no reply, so this case counts nothing either way");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS), "icmpStatsOutMsgs counted nothing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_out(6u, IDEMIP_ICMP6_ECHO_REPLY),
                                     "icmpMsgStatsOutPkts counted nothing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS), "an ICMPv6 message counted for ICMPv4");

    // An Echo Reply arriving is answered by nothing, so neither counter moves for it.
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    end = build_ip6_echo6(g_frame, off, IDEMIP_ICMP6_ECHO_REPLY);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_USER | IDEMIP_DISPATCH_ACT_DELIVER, IDEMIP_DISPATCH_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP6_OUT_MSGS),
                                     "a message that built no reply was counted as one sent");
    TEST_ASSERT_EQUAL_UINT32(TYPED(1u), icmp_out(6u, IDEMIP_ICMP6_ECHO_REPLY));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(6u, IDEMIP_ICMP6_ECHO_REPLY),
                                     "the reply that arrived is still an in count");
}

// RFC 4443 sec 2.3: "The checksum is the 16-bit one's complement of the one's complement sum of the
// entire ICMPv6 message, starting with the ICMPv6 message type field", over an IPv6 pseudo-header
// prepended to it. sec 2.4 (a) has a message with an unknown Code "silently discarded", and a
// message whose sum does not hold is not read at all. RFC 4293 icmpStatsInErrors is where it is
// counted, and the drop says the sum rather than the length, which is the pair icmp6_in reports
// separately.
//
// RFC 9777 sec 5.1.2: "When a packet is received, the checksum MUST be verified before processing it."
// RFC 9777 sec 5.2.2: "When a packet is received, the checksum MUST be verified before processing it."
void test_an_icmpv6_message_whose_checksum_does_not_hold_is_an_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end = build_ip6_echo6(g_frame, off, IDEMIP_ICMP6_ECHO_REQUEST);
    g_frame[end - 1u] ^= 0xFFu; // an octet of the message the sum covers
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u,
                              "a message that failed its checksum was answered");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(0u), icmp_out(6u, IDEMIP_ICMP6_ECHO_REPLY),
                                     "a message not read drew a reply");
}

// The same message with nothing in it. sec 2.1 gives every ICMPv6 message a Type, a Code and a
// Checksum before its body, so four octets is less than one message. The demux reads the Type to tell
// a Neighbor Discovery message from the rest, and there is no Type to read.
void test_an_icmpv6_message_shorter_than_its_own_header_is_an_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_ICMPV6, g_remote_ip6, g_local_ip6, 2u);
    mmgr_buf_zero(g_frame + off, 2u);
    input(work_a, off + 2u, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u,
                              "two octets were answered as a message");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
}

// The RFC 4443 twin of the IPv4 case above: a message with nowhere to build the answer is BUSY, and
// the same frame dispatched again once a transmit buffer frees is answered. The floor is one minimum
// Ethernet frame, because that is the smallest thing that can go out.
void test_an_icmpv6_echo_request_with_no_room_for_the_reply_is_busy(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end = build_ip6_echo6(g_frame, off, IDEMIP_ICMP6_ECHO_REQUEST);

    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->input_args.frame = g_frame;
    io->input_args.len = end;
    io->input_args.out = g_out;
    io->input_args.out_cap = (embed_word)IDEMIP_ETH_FRAME_MIN - 1u;
    io->input_args.now_ms = 1000u;
    io->input_args.rand = g_rand;
    io->input_args.desc = IDEMIP_DISPATCH_DESC_NONE;
    io->input_args.netif = 0u;
    Dispatch.input(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "a buffer that frees later is BUSY, not a drop");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, io->drop, "BUSY is not a discard");
    TEST_ASSERT_FALSE((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS),
                                     "a message nothing was wrong with was counted as an error");

    // The same frame with room answers it.
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u, "the retry built no reply");
}

// RFC 8200 sec 8.1: "IPv6 receivers must discard UDP packets containing a zero checksum". The
// IPv4 exemption does not carry over, because an IPv6 header carries no checksum of its own, so a
// zero here leaves the whole datagram unprotected.
//
// RFC 6935 sec 5: "IPv6 receivers MUST by default discard UDP packets containing a zero checksum and SHOULD log the
// error."
void test_a_zero_udp_checksum_is_discarded_over_ipv6(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 6u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    up->bind_args.index = up->index;
    up->bind_args.ip = g_local_ip6;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// The same datagram with a wrong non-zero sum, so the two IPv6 rejections are told apart.
void test_a_bad_udp_checksum_is_discarded_over_ipv6(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 6u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    up->bind_args.index = up->index;
    up->bind_args.ip = g_local_ip6;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM,
               .val = (embed_u16)(idemip_udp_cksum(g_frame + off) ^ 0x0001u), .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// An IPv6 binding on port 4001 that asks for the RFC 6936 sec 4 item 6 reception mode. A build
// without the mode refuses the set_opts, so the binding keeps the default discard.
static void bind_udp6_zero_rx(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 6u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    const embed_u16 index = up->index;
    up->bind_args.index = index;
    up->bind_args.ip = g_local_ip6;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);
    up->opt_args.index = index;
    up->opt_args.cksum_len_tx = 0u;
    up->opt_args.cksum_len_rx = 0u;
    up->opt_args.tos = 0u;
    up->opt_args.ttl = 64u;
    up->opt_args.mcast_ttl = 1u;
    up->opt_args.mcast_pin = 0u;
    up->opt_args.flags = 0u;
    up->opt_args.zero_cksum_tx = EMBED_FALSE;
    up->opt_args.zero_cksum_rx = EMBED_TRUE;
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? IDEMIP_OK : IDEMIP_ERR, up->status);
}

// RFC 6936 sec 4 item 6: a port the application enabled receives "datagrams with a zero UDP
// checksum". Item 8: such a port "MUST NOT log the datagram solely because the checksum value is
// zero", so no error counter moves.
//
// RFC 6936 sec 4: "All implementations that support the zero UDP checksum method MUST conform to the requirements
// defined below"
// RFC 6936 sec 4: "to indicate the set of ports that will be enabled to receive datagrams with a zero UDP checksum."
// RFC 6936 sec 4: "A port for which the zero UDP checksum has been enabled MUST NOT log the datagram solely because the
// checksum value is zero."
void test_a_zero_udp_checksum_reaches_an_ipv6_binding_that_enabled_it(void)
{
    bind_udp6_zero_rx();

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? IDEMIP_DISPATCH_DROP_NONE : IDEMIP_DISPATCH_DROP_CKSUM,
                          io->drop);
    TEST_ASSERT_EQUAL(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? 1 : 0, (io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? 1u : 0u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? 0u : 1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
}

// Item 7: such ports "MUST also allow reception using a calculated UDP checksum", and a nonzero
// Checksum takes the usual test. A sum that fails is still a discard on a port with the mode, and
// one that holds is still a delivery.
//
// RFC 6936 sec 4: "IPv6 nodes supporting usage of zero UDP checksums MUST also allow reception using a calculated UDP
// checksum on all ports configured to allow zero UDP checksum usage."
// RFC 6936 sec 4: "The receiving endpoint MUST use the reception method specified in RFC2460 when the checksum field is
// not zero."
void test_a_nonzero_udp_checksum_still_has_to_hold_on_a_zero_checksum_binding(void)
{
    bind_udp6_zero_rx();

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    const embed_u16 good = idemip_udp_cksum(g_frame + off);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM,
               .val = (embed_u16)(good ^ 0x0001u), .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);

    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM, .val = good,
               .width = MMGR_ENDIAN_16);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// Item 5's default discard covers a datagram that matches no binding at all. The node never verified
// it, so it counts as a checksum error and draws no RFC 1122 sec 4.1.3.1 Port Unreachable.
void test_a_zero_udp_checksum_to_no_ipv6_binding_is_a_checksum_discard(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4009u, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);

    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_NO_PORTS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
}

#endif // IDEMIP_ENABLE_UDP

void test_a_host_drops_an_ipv6_packet_for_another_one(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_other_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_other_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, IDEMIP_DISPATCH_IO(work_a)->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
}

// RFC 4862 sec 5.4: "Other packets addressed to the tentative address should be silently discarded."
void test_a_packet_for_a_tentative_address_is_dropped(void)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->addr6_args = (NetifAddr6Args){.addr = g_other_ip6,
                                      .preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                                      .state = IDEMIP_NETIF_ADDR6_TENTATIVE};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_other_ip6, IDEMIP_UDP_HDR_LEN);
    const embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_other_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, io->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
    TEST_ASSERT_FALSE_MESSAGE(ni->addr6_args.tentative, "the next look for an address takes a tentative one");
}

// RFC 4862 sec 5.4.5: a node whose IPv6 is off on an interface will "silently drop any IP packets received on the
// interface".
void test_an_interface_with_no_ipv6_drops_each_packet(void)
{
    (void)bind_udp6(4001u);
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    for (embed_u32 is_off = 0u; is_off < 2u; is_off++)
    {
        ni->if_args = (NetifIfArgs){.set = is_off ? (embed_u16)IDEMIP_NETIF_FLAG_IP6_OFF : 0u, .index = 0u};
        Netif.set_flags(netif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
        const embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
        seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_HEX32(is_off ? IDEMIP_DISPATCH_ACT_DROP : IDEMIP_DISPATCH_ACT_DELIVER,
                                IDEMIP_DISPATCH_IO(work_a)->act);
        TEST_ASSERT_EQUAL_UINT32(is_off, ctr(IDEMIP_STAT_IP6_IN_DISCARDS));
    }
}

// A header that only the destination reads is an error in a packet for this node alone.
void test_a_malformed_extension_header_is_an_error_of_a_packet_for_this_node(void)
{
    static const embed_u8 headers[] = {IDEMIP_IP6_NH_HOPOPT, IDEMIP_IP6_NH_DSTOPTS};
    for (embed_word i = 0u; i < EMBED_SIZEOF(headers); i++)
    {
        for (int local = 0; local < 2; local++)
        {
            const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
            const embed_word at = build_ip6(g_frame, off, headers[i], g_remote_ip6, local ? g_local_ip6 : g_other_ip6,
                                            IDEMIP_IP6_EXT_UNIT);
            mmgr_buf_zero(g_frame + at, IDEMIP_IP6_EXT_UNIT);
            g_frame[at + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_UDP;
            g_frame[at + 2u] = IDEMIP_IP6_OPT_PADN;
            g_frame[at + 3u] = 200u; // an option that runs past its header
            input(work_a, at + IDEMIP_IP6_EXT_UNIT, 0u, IDEMIP_DISPATCH_DESC_NONE);
            const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
            TEST_ASSERT_EQUAL_INT(local ? IDEMIP_DISPATCH_DROP_IP_HEADER : IDEMIP_DISPATCH_DROP_IP_ADDRESS, io->drop);
        }
    }
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_IN_HDR_ERRORS));
}

// RFC 6085 sec 3: "An IPv6 node receiving an IPv6 packet with a multicast destination address and an Ethernet
// link-layer unicast address MUST NOT drop the packet as a result of the use of this form of address mapping." The
// group here is all-nodes, and the frame has the address of this interface.
void test_a_multicast_packet_in_a_unicast_frame_is_not_dropped(void)
{
    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                            0u,    0u,    0u, 0u, 0u, 0u, 0u, 0x01u};
    const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word at = build_ip6(g_frame, off, 253u, g_remote_ip6, all_nodes, 8u);
    mmgr_buf_zero(g_frame + at, 8u);
    input(work_a, at + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_MCAST_PKTS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
}

// RFC 8200 sec 3's Payload Length reaching past the octets that arrived is RFC 4293's
// ipSystemStatsInTruncatedPkts, "discarded because the datagram frame didn't carry enough data", and not
// ipSystemStatsInHdrErrors, whose list is "version number mismatch, other format errors, hop count
// exceeded". The header here has no fault, and the payload that it names is missing.
void test_an_ipv6_payload_length_past_the_frame_is_a_truncated_packet(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word ip = off;
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    // With the header, the second length passes 65535.
    static const embed_u16 lens[] = {4000u, 0xFFE8u};
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        idemip_ip6_set_payload_len(g_frame + ip, lens[i]);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(i + 1u, ctr(IDEMIP_STAT_IP6_IN_TRUNCATED_PKTS),
                                         "ipSystemStatsInTruncatedPkts counted nothing");
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP6_IN_HDR_ERRORS),
                                     "a truncated frame was counted as a header error");
}

// RFC 4293 sec 5, the same octets for IPv6. A frame with too few of them counts what came.
//
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInReceives MUST be counted here."
// RFC 4293 sec 5: "Octets from datagrams counted in ipSystemStatsInMcastPkts MUST be counted here."
void test_ipv6_octets_count_as_rfc_4293_has_them(void)
{
    const embed_word ip = IDEMIP_ETH_HDR_LEN;
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end = build_ip6_echo6(g_frame, off, IDEMIP_ICMP6_ECHO_REQUEST);
    const embed_u32 total = (embed_u32)(end - ip);
    input(work_a, end + 6u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(total, ctr(IDEMIP_STAT_IP6_IN_OCTETS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_IN_MCAST_OCTETS));

    input(work_a, (embed_word)(end - 1u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32((2u * total) - 1u, ctr(IDEMIP_STAT_IP6_IN_OCTETS));
    input(work_a, ip + 5u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32((2u * total) + 4u, ctr(IDEMIP_STAT_IP6_IN_OCTETS));

    g_frame[ip + IDEMIP_IP6_OFF_DST] = 0xFFu;
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(total, ctr(IDEMIP_STAT_IP6_IN_MCAST_OCTETS));
}

// The other half of the same split. A Version that is not 6 is the first entry on
// ipSystemStatsInHdrErrors' own list, and the frame carrying it is long enough to hold the header it
// misstates, so nothing here was truncated.
void test_an_ipv6_version_that_is_not_six_is_a_header_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word ip = off;
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    g_frame[ip] = (embed_u8)((g_frame[ip] & 0x0Fu) | 0x40u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP6_IN_HDR_ERRORS),
                                     "ipSystemStatsInHdrErrors counted nothing");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP6_IN_TRUNCATED_PKTS),
                                     "a malformed header was counted as a truncated frame");
}

// A frame with no room for the 40-octet fixed header carried too little to read, so there is no
// Version to disagree with and nothing but the length to report.
void test_a_frame_too_short_for_the_ipv6_header_is_a_truncated_packet(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    (void)build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, 0u);
    input(work_a, off + (embed_word)IDEMIP_IPV6_HDR_LEN - 1u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP6_IN_TRUNCATED_PKTS),
                                     "ipSystemStatsInTruncatedPkts counted nothing");
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP6_IN_HDR_ERRORS));
}

// RFC 4293 sec 5 has ipSystemStatsInMcastPkts as "The number of IP multicast datagrams received." What it counts is
// arrival and not acceptance: a packet to a group this node never joined is still one the interface received, and it is
// counted before the destination decides anything. A unicast packet is not counted by it at all.
void test_a_multicast_destination_counts_an_ipv6_multicast_arrival(void)
{
    static const embed_u8 unjoined[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x42};

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, unjoined, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, unjoined);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP6_IN_MCAST_PKTS),
                                     "ipSystemStatsInMcastPkts counted nothing for a group not joined");

    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP6_IN_MCAST_PKTS),
                                     "a unicast destination was counted as a multicast arrival");
    // Both arrived, so ipSystemStatsInReceives took both either way.
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_IN_RECEIVES));
}

// RFC 4291 sec 2.7.1: a node joins the Solicited-Node address of every unicast address it holds, so
// a packet to one is this host's.
void test_the_solicited_node_address_of_our_own_is_local(void)
{
    // A binding to answer with, so delivery is what the case reads rather than the absence of a
    // forward, which no multicast destination ever takes.
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 6u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    up->bind_args.index = up->index;
    up->bind_args.ip = g_ip6_any;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);

    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, solicited, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, solicited);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                             "the solicited-node address of a configured address is this node's");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u);

    // The solicited-node address of an address this node does not hold is not.
    embed_u8 other[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = other, .at = g_local_ip6, .size = IDEMIP_IP6_ADDR_LEN);
    other[IDEMIP_IP6_ADDR_LEN - 1u] = (embed_u8)(other[IDEMIP_IP6_ADDR_LEN - 1u] ^ 0x5Au);
    idemip_ip6_addr_solicited(solicited, other);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, solicited, IDEMIP_UDP_HDR_LEN);
    end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, solicited);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u,
                             "a solicited-node group this node did not join is not its own");
}

// --- RFC 4861 Neighbor Discovery and RFC 2710 MLD ----------------------------
// These are ICMPv6 types this library implements, so RFC 4443 sec 2.4 (b)'s silent discard of an
// informational message "of unknown type" is not theirs. icmp6_in answers Echo and nothing else, so
// dispatch names the message and the module that owns it and the caller drives that module, which
// is what it already does for an RFC 826 packet and acd.

// The ICMPv6 header of a message with a zeroed body, at the offset the body starts.
static embed_word build_icmp6_msg(embed_u8 *f, embed_word off, embed_u8 type, const embed_u8 *src, const embed_u8 *dst,
                                  embed_word msg_len)
{
    embed_word ip = off;
    // RFC 2710 sec 3: "All MLD messages described in this document are sent with a link-local IPv6
    // Source Address, an IPv6 Hop Limit of 1, and an IPv6 Router Alert option [RTR-ALERT] in a
    // Hop-by-Hop Options header." RFC 9777 sec 5 says the same of MLDv2. The header here is eight
    // octets: the Router Alert option, then a PadN of two.
    if (idemip_icmp6_is_mld(type))
    {
        off = build_ip6(f, off, IDEMIP_IP6_NH_HOPOPT, src, dst, IDEMIP_IP6_EXT_UNIT + msg_len);
        f[off + IDEMIP_IP6_EXT_OFF_NEXT_HDR] = IDEMIP_IP6_NH_ICMPV6;
        f[off + IDEMIP_IP6_EXT_OFF_LEN] = 0u;
        f[off + 2u] = IDEMIP_IP6_OPT_ROUTER_ALERT;
        f[off + 3u] = IDEMIP_IP6_OPT_ROUTER_ALERT_LEN;
        f[off + 4u] = 0u; // RFC 2711 sec 2.1 Value 0: "Datagram contains a Multicast Listener Discovery message"
        f[off + 5u] = 0u;
        f[off + 6u] = IDEMIP_IP6_OPT_PADN;
        f[off + 7u] = 0u;
        off += IDEMIP_IP6_EXT_UNIT;
    }
    else
    {
        off = build_ip6(f, off, IDEMIP_IP6_NH_ICMPV6, src, dst, msg_len);
    }
    // RFC 4861 sec 6.1.1, sec 6.1.2, sec 7.1.1, sec 7.1.2 and sec 8.1 all require 255 of the five ND
    // types, and RFC 2710 sec 3 sends its three with 1. A frame built any other way is one a
    // neighbor never sent, so the valid cases here carry what the RFC that owns the type states.
    if (idemip_icmp6_is_nd(type))
    {
        idemip_ip6_set_hop_limit(f + ip, IDEMIP_ICMP6_ND_HOP_LIMIT);
    }
    else if (idemip_icmp6_is_mld(type))
    {
        idemip_ip6_set_hop_limit(f + ip, 1u);
    }
    mmgr_buf_zero(f + off, msg_len);
    f[off + IDEMIP_ICMP6_OFF_TYPE] = type;
    f[off + IDEMIP_ICMP6_OFF_CODE] = 0u;
    return off;
}

static void seal_icmp6(embed_u8 *f, embed_word off, embed_word msg_len, const embed_u8 *src, const embed_u8 *dst)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = f + off + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(f + off, msg_len, src, dst), .width = MMGR_ENDIAN_16);
}

// RFC 4862 sec 5.5.4: "IP and higher layers (e.g., TCP, UDP) MUST continue to accept and process datagrams destined to
// a deprecated address as normal since a deprecated address is still a valid address for the interface." RFC 4862
// sec 5.5.4: "An invalid address MUST NOT be used as a source address in outgoing communications and MUST NOT be
// recognized as a destination on a receiving interface."
void test_a_deprecated_address_takes_datagrams_and_an_invalid_one_does_not(void)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->now_ms = 0u;
    ni->addr6_args = (NetifAddr6Args){
        .addr = g_other_ip6, .preferred_s = 30u, .valid_s = 60u, .state = IDEMIP_NETIF_ADDR6_PREFERRED};
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    static const embed_u32 at_ms[3] = {1000u, 31000u, 61000u};
    for (unsigned i = 0u; i < 3u; i++)
    {
        ni->now_ms = at_ms[i];
        NetifAddr6.tick(netif_mem);
        const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        const embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, g_remote_ip6,
                                               g_other_ip6, IDEMIP_ICMP6_ECHO_HDR_LEN);
        seal_icmp6(g_frame, msg, IDEMIP_ICMP6_ECHO_HDR_LEN, g_remote_ip6, g_other_ip6);
        input(work_a, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
        const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
        if (i < 2u)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
            TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u, "the request has no reply");
        }
        else
        {
            TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
            TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, io->drop);
        }
    }
}

// RFC 4861 sec 7.2.4 answers a Neighbor Solicitation for one of this node's addresses with a
// Neighbor Advertisement, which nothing can do if the solicitation never leaves the receive path.
void test_a_neighbor_solicitation_reaches_the_neighbor_discovery_module(void)
{
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, g_remote_ip6, solicited,
                                     IDEMIP_ICMP6_NS_HDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NS_TARGET, .at = g_local_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_NS_HDR_LEN, g_remote_ip6, solicited);
    input(work_a, msg + IDEMIP_ICMP6_NS_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a Neighbor Solicitation is not an informational message of unknown type");
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                             "the solicitation must reach the module that answers it");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_ND, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    // where the caller reads the Target Address from
    TEST_ASSERT_EQUAL_UINT8_ARRAY(
        g_local_ip6, idemip_icmp6_nd_target(g_frame + IDEMIP_DISPATCH_IO(work_a)->payload_off), IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS),
                                     "a type this library implements is not an ICMP-specific error");

    // What made that destination this host's. RFC 4291 sec 2.7.1: the Solicited-Node address is
    // "formed by taking the low-order 24 bits of an address ... and appending those bits to the
    // prefix FF02:0:0:0:0:1:FF00::/104". Dispatch walks the interface's addresses and compares each
    // one's against the destination, so this unit is the whole of that decision.
    static const embed_u8 prefix[13] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0xFF};
    Ip6AddrIo *i6 = IDEMIP_IP6_ADDR_IO(ip6_addr_mem);
    i6->solicited_args.addr = g_local_ip6;
    Ip6Addr.solicited(ip6_addr_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, i6->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(solicited, i6->solicited, IDEMIP_IP6_ADDR_LEN,
                                          "the address the case addressed is not this node's solicited-node one");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(prefix, i6->solicited, EMBED_SIZEOF(prefix));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_local_ip6 + IDEMIP_IP6_ADDR_LEN - 3u, i6->solicited + EMBED_SIZEOF(prefix), 3u);
}

// RFC 4861 sec 4.4, the reply to the above, which sec 7.2.5 feeds to the Neighbor Cache.
void test_a_neighbor_advertisement_reaches_the_neighbor_discovery_module(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, g_remote_ip6, g_local_ip6,
                                     IDEMIP_ICMP6_NA_HDR_LEN);
    g_frame[msg + IDEMIP_ICMP6_OFF_NA_FLAGS] = IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NA_TARGET, .at = g_remote_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_NA_HDR_LEN, g_remote_ip6, g_local_ip6);
    input(work_a, msg + IDEMIP_ICMP6_NA_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_ND, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O,
                            idemip_icmp6_na_flags(g_frame + IDEMIP_DISPATCH_IO(work_a)->payload_off));
}

// RFC 4861 sec 4.2, which slaac, rdnss and nd6 each read a part of. Its options are what carry the
// Prefix Information sec 4.6.2 defines, so the message is built with one.
void test_a_router_advertisement_carrying_a_prefix_option_reaches_the_module(void)
{
    embed_word opt = (embed_word)IDEMIP_ICMP6_ND_OPT_PREFIX_LEN << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT;
    embed_word len = (embed_word)IDEMIP_ICMP6_RA_HDR_LEN + opt;

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, g_remote_ip6, g_local_ip6, len);
    g_frame[msg + IDEMIP_ICMP6_OFF_RA_CUR_HOP] = 64u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = 1800u,
               .width = MMGR_ENDIAN_16);
    embed_u8 *o = g_frame + msg + IDEMIP_ICMP6_RA_HDR_LEN;
    o[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_PREFIX;
    o[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = IDEMIP_ICMP6_ND_OPT_PREFIX_LEN;
    o[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN] = 64u;
    o[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS] = IDEMIP_ICMP6_ND_PREFIX_FLAG_L | IDEMIP_ICMP6_ND_PREFIX_FLAG_A;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = o + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX, .at = g_local_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    seal_icmp6(g_frame, msg, len, g_remote_ip6, g_local_ip6);
    input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_ND, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(1800u, idemip_icmp6_ra_lifetime(g_frame + IDEMIP_DISPATCH_IO(work_a)->payload_off));
}

// RFC 2710 sec 3, the IPv6 counterpart of the RFC 2236 Query d_igmp has always handled. sec 3.4
// puts the Maximum Response Delay in milliseconds, and sec 3.6 makes a zero Multicast Address a
// General Query.
void test_an_mld_query_reaches_the_group_module(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_remote_ll6, g_local_ip6,
                                     IDEMIP_ICMP6_MLD_MSG_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_MLD_MAX_RESP, .val = 10000u,
               .width = MMGR_ENDIAN_16);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, g_remote_ll6, g_local_ip6);
    input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_GROUP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "an MLD message belongs to the group table, as an IGMP one does");
    TEST_ASSERT_EQUAL_UINT16(10000u, idemip_icmp6_mld_max_resp(g_frame + IDEMIP_DISPATCH_IO(work_a)->payload_off));
}

// A Query to this node from a link-local source, msg_len octets long, sealed. Returns its end.
static embed_word build_mld_query(embed_word msg_len, embed_u16 nsrc)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_remote_ll6, g_local_ip6, msg_len);
    if (msg_len >= (embed_word)IDEMIP_ICMP6_MLD2_QUERY_LEN)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_MLD2_NSRC, .val = nsrc,
                   .width = MMGR_ENDIAN_16);
    }
    seal_icmp6(g_frame, msg, msg_len, g_remote_ll6, g_local_ip6);
    return msg + msg_len;
}

// RFC 9777 sec 6.2: "Upon reception of an MLD message that contains a Query, the node checks if the
// source address of the message is a valid link-local address, if the Hop Limit is set to 1, and if
// the Router Alert option is present in the Hop-by-Hop Options header of the IPv6 packet. If any of
// these checks fail, the packet is dropped."
void test_an_mld_query_without_hop_limit_1_or_a_router_alert_is_dropped(void)
{
    const embed_word ip = IDEMIP_ETH_HDR_LEN;
    const embed_word hbh = ip + IDEMIP_IPV6_HDR_LEN;

    embed_word end = build_mld_query(IDEMIP_ICMP6_MLD_MSG_LEN, 0u);
    idemip_ip6_set_hop_limit(g_frame + ip, 2u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a Query with a Hop Limit of 2 was taken");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(6u, IDEMIP_ICMP6_MLD_QUERY),
                                     "RFC 4293 sec 5 counts a message that a later check drops");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));

    // The Router Alert becomes a PadN of the same four octets, so the header holds no option at all.
    end = build_mld_query(IDEMIP_ICMP6_MLD_MSG_LEN, 0u);
    g_frame[hbh + 2u] = IDEMIP_IP6_OPT_PADN;
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a Query with no Router Alert was taken");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);

    // sec 6.2 puts the checks on a Query alone, so a Report with no Router Alert still reaches the table.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_REPORT, g_remote_ll6, g_local_ip6,
                                     IDEMIP_ICMP6_MLD_MSG_LEN);
    g_frame[hbh + 2u] = IDEMIP_IP6_OPT_PADN;
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, g_remote_ll6, g_local_ip6);
    input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 9777 sec 8.1: "MLDv1 Query: length = 24 octets", "MLDv2 Query: length >= 28 octets", and "Query
// messages that do not match any of the above conditions (e.g., a Query of length 26 octets) MUST be
// silently ignored." sec 5.1.10's Number of Sources (N) says how many addresses follow, so a Query
// shorter than they need is short too.
void test_an_mld_query_of_a_length_rfc_9777_does_not_define_is_ignored(void)
{
    embed_word end = build_mld_query(26u, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a Query of length 26 octets was taken");

    end = build_mld_query(IDEMIP_ICMP6_MLD2_QUERY_LEN, 1u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a Query short of the source it names was taken");
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));

    end = build_mld_query((embed_word)IDEMIP_ICMP6_MLD2_QUERY_LEN + IDEMIP_IP6_ADDR_LEN, 1u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_GROUP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(1u, idemip_icmp6_mld2_nsrc(g_frame + IDEMIP_DISPATCH_IO(work_a)->payload_off));

    end = build_mld_query(IDEMIP_ICMP6_MLD2_QUERY_LEN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "an MLDv2 General Query of 28 octets was dropped");
}

// RFC 2710 sec 5: a Query or a Report is valid only from a link-local source. RFC 3590 sec 4: a Query
// from the unspecified address "MUST silently discard the message". A global source and :: are both
// dropped before the group module, and a Done, which sec 5 gives no such rule, is not.
//
// RFC 9777 sec 5.1.14: "it MUST silently discard the message and SHOULD log a warning."
// RFC 4890 sec 4.3.3: "Link-local multicast receiver notification messages (must have link- local source address)"
// RFC 2710 sec 5: "To be valid, the Query message MUST come from a link- local IPv6 Source Address"
// RFC 2710 sec 5: "To be valid, the Report message MUST come from a link- local IPv6 Source Address"
// RFC 2710 sec 6: "To be valid, the Query message MUST come from a link-local IPv6 Source Address"
// RFC 2710 sec 6: "To be valid, the Report message MUST come from a link-local IPv6 Source Address"
void test_an_mld_query_or_report_from_a_source_that_is_not_link_local_is_dropped(void)
{
    static const embed_u8 unspecified[IDEMIP_IP6_ADDR_LEN] = {0};
    const embed_u8 *const sources[2] = {g_remote_ip6, unspecified};
    const embed_u8 types[2] = {(embed_u8)IDEMIP_ICMP6_MLD_QUERY, (embed_u8)IDEMIP_ICMP6_MLD_REPORT};

    for (embed_word s = 0u; s < 2u; s++)
    {
        for (embed_word t = 0u; t < 2u; t++)
        {
            embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
            embed_word msg = build_icmp6_msg(g_frame, off, types[t], sources[s], g_local_ip6, IDEMIP_ICMP6_MLD_MSG_LEN);
            seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, sources[s], g_local_ip6);
            input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_SOURCE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                          "an MLD message from a source that is not link-local was taken");
            TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
        }
    }

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_DONE, g_remote_ip6, g_local_ip6,
                                     IDEMIP_ICMP6_MLD_MSG_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, g_remote_ip6, g_local_ip6);
    input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 4293 sec 5 has a row for each type. The messages of Neighbor Discovery and MLD do not go through icmp6_in, so
// dispatch counts them on that path.
void test_every_neighbor_discovery_and_listener_type_counts_by_its_type(void)
{
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    static const struct
    {
        embed_u8 type;
        embed_word len;
    } table[] = {
        {(embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT, (embed_word)IDEMIP_ICMP6_RS_HDR_LEN},
        {(embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, (embed_word)IDEMIP_ICMP6_RA_HDR_LEN},
        {(embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, (embed_word)IDEMIP_ICMP6_NS_HDR_LEN},
        {(embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT, (embed_word)IDEMIP_ICMP6_NA_HDR_LEN},
        {(embed_u8)IDEMIP_ICMP6_REDIRECT, (embed_word)IDEMIP_ICMP6_RD_HDR_LEN},
        {(embed_u8)IDEMIP_ICMP6_MLD_QUERY, (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN},
        {(embed_u8)IDEMIP_ICMP6_MLD_REPORT, (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN},
        {(embed_u8)IDEMIP_ICMP6_MLD_DONE, (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN},
    };

    for (embed_word i = 0u; i < EMBED_SIZEOF(table) / EMBED_SIZEOF(table[0]); i++)
    {
        const embed_u8 *dst = (table[i].type == (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT) ? solicited : g_local_ip6;
        const embed_u8 *src = idemip_icmp6_is_mld(table[i].type) ? g_remote_ll6 : g_remote_ip6;
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        embed_word msg = build_icmp6_msg(g_frame, off, table[i].type, src, dst, table[i].len);
        if (table[i].type == (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NS_TARGET, .at = g_local_ip6,
                       .size = IDEMIP_IP6_ADDR_LEN);
        }
        seal_icmp6(g_frame, msg, table[i].len, src, dst);
        input(work_a, msg + table[i].len, 0u, IDEMIP_DISPATCH_DESC_NONE);

        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                      "a type this library carries was dropped before it could be counted");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(6u, table[i].type), "the row of the type took nothing");
    }
    // Each of the eight messages counts one time in icmpStatsInMsgs.
    TEST_ASSERT_EQUAL_UINT32(8u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
}

// RFC 4443 sec 3.2 Packet Too Big, which RFC 8201 Path MTU Discovery runs on, counts by its type (RFC 4293 sec 5).
void test_a_packet_too_big_counts_by_its_type(void)
{
    const embed_word quoted = (embed_word)IDEMIP_IPV6_HDR_LEN + (embed_word)IDEMIP_UDP_HDR_LEN;
    const embed_word msg_len = (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + quoted;

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, g_remote_ip6, g_local_ip6, msg_len);
    // sec 3.2's MTU field, and the invoking packet the error quotes: a datagram this node sent.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_MTU, .val = 1280u,
               .width = MMGR_ENDIAN_32);
    embed_word q = build_ip6(g_frame, msg + IDEMIP_ICMP6_ERR_HDR_LEN, IDEMIP_IP6_NH_UDP, g_local_ip6, g_remote_ip6,
                             IDEMIP_UDP_HDR_LEN);
    (void)build_udp(g_frame, q, 4000u, 4001u, 0u);
    seal_icmp6(g_frame, msg, msg_len, g_remote_ip6, g_local_ip6);
    input(work_a, msg + msg_len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(6u, IDEMIP_ICMP6_PACKET_TOO_BIG),
                                     "the row of the type took nothing");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
}

// The other two RFC 4443 error types, sec 3.3 Time Exceeded and sec 3.4 Parameter Problem, count by their types also.
//
// sec 2.4 (d) has the upper-layer type "extracted from the original packet", so each message quotes a whole datagram
// that this node sent.
void test_the_remaining_icmp6_error_types_count_by_their_types(void)
{
    static const struct
    {
        embed_u8 type;
        const char *name;
    } rows[] = {
        {(embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, "Time Exceeded"},
        {(embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, "Parameter Problem"},
    };

    for (embed_word r = 0; r < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); r++)
    {
        // Each row starts from the state setUp built, so the counts below are this message's alone.
        wire_units();
        Dispatch.clear(work_a);
        bind_all(work_a);
        if_untagged(work_a, 0u);
        mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));

        const embed_word quoted = (embed_word)IDEMIP_IPV6_HDR_LEN + (embed_word)IDEMIP_UDP_HDR_LEN;
        const embed_word msg_len = (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + quoted;
        const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        const embed_word msg = build_icmp6_msg(g_frame, off, rows[r].type, g_remote_ip6, g_local_ip6, msg_len);
        const embed_word q = build_ip6(g_frame, msg + IDEMIP_ICMP6_ERR_HDR_LEN, IDEMIP_IP6_NH_UDP, g_local_ip6,
                                       g_remote_ip6, IDEMIP_UDP_HDR_LEN);
        (void)build_udp(g_frame, q, 4000u, 4001u, 0u);
        seal_icmp6(g_frame, msg, msg_len, g_remote_ip6, g_local_ip6);
        input(work_a, msg + msg_len, 0u, IDEMIP_DISPATCH_DESC_NONE);

        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(6u, rows[r].type), rows[r].name);
        TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
        TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
    }
}

// RFC 4293 sec 5 counts by the type alone, so a Destination Unreachable with Code 1 of RFC 4443 sec 3.1 has no counter
// but the one of its type.
void test_a_prohibited_destination_unreachable_counts_by_its_type(void)
{
    const embed_word quoted = (embed_word)IDEMIP_IPV6_HDR_LEN + (embed_word)IDEMIP_UDP_HDR_LEN;
    const embed_word msg_len = (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + quoted;

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, g_remote_ip6, g_local_ip6, msg_len);
    g_frame[msg + IDEMIP_ICMP6_OFF_CODE] = IDEMIP_ICMP6_DU_PROHIBITED;
    embed_word q = build_ip6(g_frame, msg + IDEMIP_ICMP6_ERR_HDR_LEN, IDEMIP_IP6_NH_UDP, g_local_ip6, g_remote_ip6,
                             IDEMIP_UDP_HDR_LEN);
    (void)build_udp(g_frame, q, 4000u, 4001u, 0u);
    seal_icmp6(g_frame, msg, msg_len, g_remote_ip6, g_local_ip6);
    input(work_a, msg + msg_len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(TYPED(1u), icmp_in(6u, IDEMIP_ICMP6_DEST_UNREACHABLE),
                                     "a Code 1 is still a Destination Unreachable");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
}

// RFC 4861 sec 7.1.1 puts "ICMP Checksum is valid." on the list of checks that a received Neighbor
// Solicitation must pass. icmp6_in keeps this for the types it answers, and these do not go through it.
void test_a_neighbor_solicitation_with_a_bad_checksum_is_discarded(void)
{
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, g_remote_ip6, solicited,
                                     IDEMIP_ICMP6_NS_HDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NS_TARGET, .at = g_local_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_NS_HDR_LEN, g_remote_ip6, solicited);
    g_frame[msg + IDEMIP_ICMP6_OFF_CKSUM] = (embed_u8)(g_frame[msg + IDEMIP_ICMP6_OFF_CKSUM] ^ 0xFFu);
    input(work_a, msg + IDEMIP_ICMP6_NS_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, icmp_in(6u, IDEMIP_ICMP6_NEIGHBOR_SOLICIT),
                                     "a message with a bad checksum was counted by its type");
}

// RFC 4861 sec 4.3 ends a Neighbor Solicitation's fixed part at its Target Address, and sec 7.1.1
// refuses one shorter than that. A message cut before the field the caller reads must not be handed
// on as though the field were there.
void test_a_neighbor_solicitation_without_its_target_address_is_discarded(void)
{
    embed_word len = (embed_word)IDEMIP_ICMP6_OFF_NS_TARGET;
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, g_remote_ip6, solicited, len);
    seal_icmp6(g_frame, msg, len, g_remote_ip6, solicited);
    input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    // RFC 4293 icmpStatsInErrors: "determined as having ICMP-specific errors (bad ICMP checksums,
    // bad length, etc.)", and icmpStatsInMsgs "includes all those counted by icmpStatsInErrors".
    // This message never reaches icmp6_in, dispatch holding the per-type length itself, and is a bad
    // length either way.
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));
    TEST_ASSERT_EQUAL_UINT32(TYPED(1u), icmp_in(6u, IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
}

// The same rule on the path that does reach icmp6_in: an Echo Request stopping before its Sequence
// Number, its checksum holding, so nothing about the checksum tells it from sec 2.4 (b)'s unknown
// informational type, which is discarded silently and is no error.
void test_an_icmpv6_message_too_short_for_its_type_is_an_error(void)
{
    const embed_word len = (embed_word)IDEMIP_ICMP6_ECHO_HDR_LEN - 2u;
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, g_remote_ip6, g_local_ip6, len);
    seal_icmp6(g_frame, msg, len, g_remote_ip6, g_local_ip6);
    input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    const Icmp6InIo *ic = IDEMIP_ICMP6_IN_IO(icmp6_in_mem);
    TEST_ASSERT_TRUE_MESSAGE(ic->cksum_ok, "this case is about a bad length, so its checksum must hold");
    TEST_ASSERT_TRUE(ic->bad_len);
    TEST_ASSERT_TRUE((ic->act & IDEMIP_ICMP6_IN_ACT_DISCARD) != 0u);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP6_IN_MSGS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_ICMP6_IN_ERRORS),
                                     "RFC 4293 names bad length an ICMP-specific error");
    TEST_ASSERT_EQUAL_UINT32(TYPED(1u), icmp_in(6u, IDEMIP_ICMP6_ECHO_REQUEST));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 4861 sec 7.1.1, and the same line in sec 6.1.1, sec 6.1.2, sec 7.1.2 and sec 8.1: a node MUST
// silently discard a message whose "IP Hop Limit field has a value of 255, i.e., the packet could not
// possibly have been forwarded by a router" does not hold. sec 11.2 is why: "The protocol reduces the
// exposure to the above threats in the absence of authentication by ignoring ND packets received from
// off-link senders ... Because routers decrement the Hop Limit on all packets they forward, received
// packets containing a Hop Limit of 255 must have originated from a neighbor." It is the whole of ND's
// security model, and a forged Advertisement from off-link is what it stops.
//
// RFC 4890 sec 4.3.3: "Address Configuration and Router Selection messages (must be received with hop limit = 255)"
void test_a_neighbor_solicitation_from_off_link_is_discarded(void)
{
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word ip = off;
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, g_remote_ip6, solicited,
                                     IDEMIP_ICMP6_NS_HDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NS_TARGET, .at = g_local_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_NS_HDR_LEN, g_remote_ip6, solicited);
    // A router forwarded it, so it is not a neighbor's. The sec 2.3 checksum covers no Hop Limit, so
    // the message is otherwise exactly the one the valid case sends.
    idemip_ip6_set_hop_limit(g_frame + ip, 254u);
    input(work_a, msg + IDEMIP_ICMP6_NS_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u,
                             "an off-link Neighbor Solicitation reached the module that answers it");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop);

    // The same message from the link goes to its module.
    idemip_ip6_set_hop_limit(g_frame + ip, 255u);
    input(work_a, msg + IDEMIP_ICMP6_NS_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// The same line, on the message that would install a default router, and on the one that would
// redirect traffic. sec 6.1.2 and sec 8.1 each state it in their own list.
void test_a_router_advertisement_from_off_link_is_discarded(void)
{
    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word ip = off;
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, g_remote_ip6, all_nodes,
                                     IDEMIP_ICMP6_RA_HDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_RA_HDR_LEN, g_remote_ip6, all_nodes);
    idemip_ip6_set_hop_limit(g_frame + ip, 64u);
    input(work_a, msg + IDEMIP_ICMP6_RA_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u,
                             "an off-link Router Advertisement reached the module that installs a router");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_HEADER, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// Every one of the five lists also states "ICMP Code is 0", and every one of the five types is a
// message whose Code the RFC never assigns a meaning.
void test_a_neighbor_solicitation_with_a_nonzero_code_is_discarded(void)
{
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, g_remote_ip6, solicited,
                                     IDEMIP_ICMP6_NS_HDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NS_TARGET, .at = g_local_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    g_frame[msg + IDEMIP_ICMP6_OFF_CODE] = 1u;
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_NS_HDR_LEN, g_remote_ip6, solicited);
    input(work_a, msg + IDEMIP_ICMP6_NS_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// RFC 4861 sec 4.6: "Nodes MUST silently discard an ND packet that contains an option with length
// zero." A zero Length also never advances an option walk, so this is what stops one.
void test_an_nd_option_of_length_zero_discards_the_packet(void)
{
    embed_word len = (embed_word)IDEMIP_ICMP6_NS_HDR_LEN + 8u;
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, g_remote_ip6, solicited, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NS_TARGET, .at = g_local_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    embed_u8 *o = g_frame + msg + IDEMIP_ICMP6_NS_HDR_LEN;
    o[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_SLLA;
    o[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 0u;
    seal_icmp6(g_frame, msg, len, g_remote_ip6, solicited);
    input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// RFC 4291 sec 2.8: "A host is required to recognize the following addresses as identifying itself:
// ... The All-Nodes multicast addresses defined in Section 2.7.1." sec 2.7.1 defines two,
// FF01:0:0:0:0:0:0:1 and FF02:0:0:0:0:0:0:1. A Router Advertisement is addressed to the link-scope
// one, so a node that does not recognize it never sees a router.
void test_the_all_nodes_address_identifies_this_host(void)
{
    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT, g_remote_ip6, all_nodes,
                                     IDEMIP_ICMP6_RA_HDR_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = 1800u,
               .width = MMGR_ENDIAN_16);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_RA_HDR_LEN, g_remote_ip6, all_nodes);
    input(work_a, msg + IDEMIP_ICMP6_RA_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u,
                             "an address sec 2.8 requires this host to recognize is not someone else's");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_ND, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
}

// The interface-local one sec 2.7.1 defines beside it, which sec 2.8 names in the same line. RFC 4291 erratum 3480
// discards it from another node, so it names this host on the loopback interface alone.
void test_the_interface_local_all_nodes_address_identifies_this_host_on_loopback(void)
{
    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)IDEMIP_NETIF_FLAG_LOOPBACK;
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_remote_ll6, all_nodes,
                                     IDEMIP_ICMP6_MLD_MSG_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, g_remote_ll6, all_nodes);
    input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// RFC 4291 sec 2.7: a packet to a scop of 0 "must be silently dropped", and erratum 3480 discards one with a scop of
// 1 that another node sent. Each is the all-nodes group but for its scope.
void test_a_multicast_scope_that_no_wire_carries_is_dropped(void)
{
    for (embed_u8 scop = 0u; scop < 2u; scop++)
    {
        const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFF, scop, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_remote_ll6, group,
                                         IDEMIP_ICMP6_MLD_MSG_LEN);
        seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, g_remote_ll6, group);
        input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
        TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    }
}

// A multicast address the node did not join and sec 2.8 does not require is still not this host's.
void test_a_multicast_group_this_node_never_joined_is_not_local(void)
{
    static const embed_u8 other[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_remote_ip6, other, IDEMIP_ICMP6_MLD_MSG_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, g_remote_ip6, other);
    input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    // RFC 4293 ipSystemStatsInAddrErrors: "The number of input IP datagrams discarded because the IP
    // address in their IP header's destination field was not a valid address to be received at
    // this entity." A group the node never joined is that, and the IPv4 twin,
    // test_a_group_we_never_joined_is_an_address_error, already reads this way.
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u,
                             "a multicast group this node never joined is not a forwarding candidate");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// A unicast address of another node is an address error for a host too.
void test_a_host_drops_an_echo_request_for_another_one(void)
{
    static const embed_u8 elsewhere[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0,    0,
                                                            0,    0,    0,    0,    0, 0, 0x77, 0x77};

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, g_remote_ip6, elsewhere,
                                     IDEMIP_ICMP6_ECHO_HDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_ECHO_HDR_LEN, g_remote_ip6, elsewhere);
    input(work_a, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
}

// The positive twin, and the only thing that makes the negative one mean anything: RFC 4291 sec 2.8
// puts "Multicast addresses of all other groups to which the node belongs" on the list a host must
// recognize as its own, and belonging is what Mld6 records. The group table is the one thing that
// tells this destination from the address above it.
void test_a_multicast_group_this_node_joined_is_local(void)
{
    static const embed_u8 joined[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};

    Mld6Io *ml = IDEMIP_MLD6_IO(mld6_mem);
    ml->group_args.group = joined;
    ml->group_args.netif = 0u;
    Mld6.join(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    TEST_ASSERT_TRUE_MESSAGE(ml->owe.v2, "RFC 9777 sec 6.1: a join sends a State Change Report");

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_remote_ll6, joined, IDEMIP_ICMP6_MLD_MSG_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_MLD_MSG_LEN, g_remote_ll6, joined);
    input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                             "a group the node joined was not recognized as its own");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) == 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_GROUP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_PTR(g_frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IP6_OFF_SRC, ml->group_args.source);

    // Leaving takes it back off the list.
    ml->group_args.group = joined;
    ml->group_args.netif = 0u;
    Mld6.leave(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    ml->group_args.group = joined;
    ml->group_args.netif = 0u;
    Mld6.find(mld6_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, ml->status, "a left group is still on the list");

    // The same frame, now addressed to a group the node no longer belongs to.
    input(work_a, msg + IDEMIP_ICMP6_MLD_MSG_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_ADDR_ERRORS));
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// One MLD message of @p type about @p group, from another node to @p dst. @p more octets of zeros follow an MLDv1 one.
static void mld_message(embed_u8 type, const embed_u8 *dst, const embed_u8 *group, embed_word more, embed_u16 max_resp)
{
    const embed_word len = (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN + more;
    const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word msg = build_icmp6_msg(g_frame, off, type, g_remote_ll6, dst, len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_MLD_MAX_RESP, .val = max_resp,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_MLD_GROUP, .src = group,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    seal_icmp6(g_frame, msg, len, g_remote_ll6, dst);
    input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

static const embed_u8 g_joined6[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};
static const embed_u8 g_nodes6[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_zero6[IDEMIP_IP6_ADDR_LEN] = {0};

static const Mld6Io *joined6(void)
{
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld6_mem);
    ml->group_args = (Mld6GroupArgs){.group = g_joined6, .netif = 0u};
    Mld6.find(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ml->status);
    return ml;
}

static void join6(void)
{
    IDEMIP_MLD6_IO(mld6_mem)->group_args = (Mld6GroupArgs){.group = g_joined6, .now_ms = 1000u, .netif = 0u};
    Mld6.join(mld6_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(mld6_mem)->status);
}

// RFC 2710 sec 4: "When a node receives a General Query, it sets a delay timer for each multicast address to which it
// is listening on the interface from which it received the Query". The delay is a random one of the time that the Query
// gives.
void test_an_mld_query_sets_the_timer_of_a_group(void)
{
    static const embed_u8 other6[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0A};
    join6();
    TEST_ASSERT_FALSE(joined6()->owe.v1);
    g_rand = 0x12345678u;
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, g_zero6, 0u, 10000u);
    TEST_ASSERT_TRUE_MESSAGE(joined6()->owe.v1, "the group table did not hear of the Query");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, joined6()->view.state);
    const embed_u32 delay = joined6()->deadline_ms - 1000u;
    TEST_ASSERT_TRUE(delay <= 10000u);
    // The same Query with another random word has another delay.
    Mld6.clear(mld6_mem);
    join6();
    g_rand = 0x9ABCDEF1u;
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, g_zero6, 0u, 10000u);
    TEST_ASSERT_NOT_EQUAL_UINT32(delay, joined6()->deadline_ms - 1000u);
    TEST_ASSERT_TRUE(joined6()->deadline_ms - 1000u <= 10000u);
    // A Query about another group says nothing of this one, and a Query about the group itself has a shorter time.
    const embed_u32 before = joined6()->deadline_ms;
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, other6, 0u, 1u);
    TEST_ASSERT_EQUAL_UINT32(before, joined6()->deadline_ms);
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_joined6, g_joined6, 0u, 1u);
    TEST_ASSERT_TRUE(joined6()->deadline_ms - 1000u <= 1u);
}

// RFC 9777 sec 8.1 has the version of a Query in its length. An MLDv2 one leaves the interface in MLDv2 mode, and the
// Report that it asks for is due before its Maximum Response Delay ends.
void test_an_mldv2_query_makes_a_report_due(void)
{
    join6();
    // The Reports of the join itself go first.
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld6_mem);
    ml->tick_args = (Mld6TickArgs){.now_ms = 900000u};
    for (unsigned i = 0u; i < 8u; i++)
    {
        Mld6.tick(mld6_mem);
    }
    ml->tick_args.now_ms = 1000u;
    Mld6.wait(mld6_mem);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, ml->until_ms);
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, g_zero6,
                (embed_word)IDEMIP_ICMP6_MLD2_QUERY_LEN - IDEMIP_ICMP6_MLD_MSG_LEN, 5000u);
    TEST_ASSERT_FALSE(joined6()->owe.v1);
    ml->tick_args.now_ms = 1000u;
    Mld6.wait(mld6_mem);
    TEST_ASSERT_TRUE_MESSAGE(ml->until_ms <= 5000u, "no Report answers the Query");
}

// The fields of an MLDv2 Query reach the group table (RFC 9777 sec 5.1.8 to sec 5.1.11), and an MLDv1 Query has none of
// them.
void test_an_mldv2_query_reaches_the_table_with_its_fields(void)
{
    const embed_word len = (embed_word)IDEMIP_ICMP6_MLD2_QUERY_LEN + IDEMIP_IP6_ADDR_LEN;
    const Mld6QueryArgs *const q = &IDEMIP_MLD6_IO(mld6_mem)->query_args;
    join6();
    const embed_word end = build_mld_query(len, 1u);
    embed_u8 *const msg = g_frame + end - len;
    msg[IDEMIP_ICMP6_OFF_MLD2_FLAGS] = 5u;
    msg[IDEMIP_ICMP6_OFF_MLD2_QQIC] = 60u;
    seal_icmp6(g_frame, end - len, len, g_remote_ll6, g_local_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE(q->v2);
    TEST_ASSERT_EQUAL_UINT8(5u, q->qrv);
    TEST_ASSERT_EQUAL_UINT32(60u, q->qqi_s);
    TEST_ASSERT_EQUAL_UINT16(1u, q->nsrc);
    TEST_ASSERT_EQUAL_PTR(msg + IDEMIP_ICMP6_OFF_MLD2_SOURCES, q->sources);

    input(work_a, build_mld_query((embed_word)IDEMIP_ICMP6_MLD_MSG_LEN, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_FALSE(q->v2);
    TEST_ASSERT_EQUAL_UINT8(0u, q->qrv);
    TEST_ASSERT_EQUAL_UINT32(0u, q->qqi_s);
    TEST_ASSERT_EQUAL_UINT16(0u, q->nsrc);
    TEST_ASSERT_NULL(q->sources);
}

// RFC 9777 sec 5.1.15: "a node MUST accept and process any Query whose IP Destination Address field contains any of the
// addresses (unicast or multicast) assigned to the interface on which the Query arrives."
// RFC 9777 sec 5.2.15: "a node MUST accept and process any version 1 Report whose IP Destination Address field contains
// any of the IPv6 addresses (unicast or multicast) assigned to the interface on which the Report arrives."
void test_an_mld_message_to_the_address_of_the_host_counts(void)
{
    join6();
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_local_ip6, g_zero6, 0u, 10000u);
    TEST_ASSERT_TRUE_MESSAGE(joined6()->owe.v1, "the group table did not hear of the Query");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, joined6()->view.state);
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_REPORT, g_local_ip6, g_joined6, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, joined6()->view.state);
}

// RFC 9777 sec 5.1.12: the octets that follow a Query of no source are no part of it, and the sum has them.
//
// RFC 9777 sec 5.1.12: "MLDv2 implementations MUST include those octets in the computation to verify the received MLD
// Checksum,"
// RFC 9777 sec 5.1.12: "but MUST otherwise ignore those additional octets."
void test_octets_past_an_mldv2_query_count_in_the_sum_alone(void)
{
    const embed_word len = (embed_word)IDEMIP_ICMP6_MLD2_QUERY_LEN + 8u;
    join6();
    // The Reports of the join itself go first.
    Mld6Io *const ml = IDEMIP_MLD6_IO(mld6_mem);
    ml->tick_args = (Mld6TickArgs){.now_ms = 900000u};
    for (unsigned i = 0u; i < 8u; i++)
    {
        Mld6.tick(mld6_mem);
    }
    for (unsigned turn = 0u; turn < 2u; turn++)
    {
        const embed_u8 damage = (turn == 0u) ? 1u : 0u;
        const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        const embed_word msg =
            build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_remote_ll6, g_nodes6, len);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_MLD_MAX_RESP, .val = 5000u,
                   .width = MMGR_ENDIAN_16);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_frame + msg + len - 8u, .val = 0xA5u, .bytes = 8u);
        seal_icmp6(g_frame, msg, len, g_remote_ll6, g_nodes6);
        g_frame[msg + len - 1u] ^= damage;
        input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT((damage != 0u) ? IDEMIP_DISPATCH_DROP_CKSUM : IDEMIP_DISPATCH_DROP_NONE,
                              IDEMIP_DISPATCH_IO(work_a)->drop);
        ml->tick_args.now_ms = 1000u;
        Mld6.wait(mld6_mem);
        TEST_ASSERT_EQUAL_INT_MESSAGE(damage == 0u, ml->until_ms <= 5000u, "a Report answers the good Query alone");
    }
}

// RFC 2710 sec 4 has a node that hears the Report of another one for a group stop its timer for that group.
//
// RFC 9777 sec 5: "an implementation of MLDv2 must also support the following two message types:"
void test_an_mld_report_of_another_node_stops_the_timer(void)
{
    join6();
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, g_zero6, 0u, 10000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, joined6()->view.state);
    // A Done is for a router, and changes nothing here.
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_DONE, g_nodes6, g_joined6, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, joined6()->view.state);
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_REPORT, g_joined6, g_joined6, 0u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_IDLE_LISTENER, joined6()->view.state,
                                  "the Report did not stop the timer");
}

// RFC 2710 sec 3.7: "An implementation of the version of MLD specified in this document MUST NOT send an MLD message
// longer than 24 octets and MUST ignore anything past the first 24 octets of a received MLD message." RFC 2710 sec 3.7:
// "In all cases, the MLD checksum MUST be computed over the entire MLD message, not just the first 24 octets."
void test_octets_past_an_mld_report_count_in_the_sum_alone(void)
{
    const embed_word len = (embed_word)IDEMIP_ICMP6_MLD_MSG_LEN + 8u;
    join6();
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, g_zero6, 0u, 10000u);
    for (unsigned turn = 0u; turn < 2u; turn++)
    {
        const embed_u8 damage = (turn == 0u) ? 1u : 0u;
        const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        const embed_word msg =
            build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_MLD_REPORT, g_remote_ll6, g_joined6, len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_MLD_GROUP, .src = g_joined6,
                   .bytes = IDEMIP_IP6_ADDR_LEN);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_frame + msg + len - 8u, .val = 0xA5u, .bytes = 8u);
        seal_icmp6(g_frame, msg, len, g_remote_ll6, g_joined6);
        g_frame[msg + len - 1u] ^= damage;
        input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT((damage != 0u) ? IDEMIP_DISPATCH_DROP_CKSUM : IDEMIP_DISPATCH_DROP_NONE,
                              IDEMIP_DISPATCH_IO(work_a)->drop);
        TEST_ASSERT_EQUAL_INT_MESSAGE((damage != 0u) ? IDEMIP_MLD6_DELAYING_LISTENER : IDEMIP_MLD6_IDLE_LISTENER,
                                      joined6()->view.state, "the good Report alone stops the timer");
    }
}

// The same walk, over an option whose Length reaches past the octets the message carries.
void test_an_nd_option_running_past_the_message_discards_the_packet(void)
{
    embed_word len = (embed_word)IDEMIP_ICMP6_NS_HDR_LEN + 8u;
    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, g_local_ip6);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg =
        build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, g_remote_ip6, solicited, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_frame + msg + IDEMIP_ICMP6_OFF_NS_TARGET, .at = g_local_ip6,
               .size = IDEMIP_IP6_ADDR_LEN);
    embed_u8 *o = g_frame + msg + IDEMIP_ICMP6_NS_HDR_LEN;
    o[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_SLLA;
    o[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 2u; // 16 octets, and 8 arrived
    seal_icmp6(g_frame, msg, len, g_remote_ip6, solicited);
    input(work_a, msg + len, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// --- RFC 8200 sec 4.5 reassembly ---------------------------------------------
// test_dispatch bound the ip6_reass borrow and no case ever fed it a fragment, which is the shape
// that hid the missing IGMP checksum. Retention is a pin, so what these check is the descriptor
// contract as much as the reassembly: a fragment the reassembler keeps must leave ACT_PINNED set,
// and one it refuses must leave it clear or the caller returns a buffer that is still being read.

// One fragment: an IPv6 header whose Next Header is 44, the eight-octet Fragment header, then this
// fragment's part of the Fragmentable Part.
typedef struct
{
    embed_u8 *f;
    embed_word off;
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_u8 next_hdr;
    embed_u16 frag_off;
    embed_bool more;
    embed_u32 ident;
    embed_word data_len;
} BuildIp6FragmentArgs;

static embed_word build_ip6_fragment_ctx(const BuildIp6FragmentArgs *args)
{
    // The operand block is read-only, so where the flat form advanced its own `off` parameter this
    // walks a local from it.
    const embed_word off = build_ip6(args->f, args->off, IDEMIP_IP6_NH_FRAGMENT, args->src, args->dst,
                                     (embed_word)IDEMIP_IP6_FRAG_HDR_LEN + args->data_len);
    idemip_ip6_frag_build(args->f + off, args->next_hdr, args->frag_off, args->more, args->ident);
    fill_bytes(args->f + off + IDEMIP_IP6_FRAG_HDR_LEN, 0x5C, args->data_len);
    return (embed_word)(off + IDEMIP_IP6_FRAG_HDR_LEN + args->data_len);
}

#define build_ip6_fragment(...) EMBED_CALL(build_ip6_fragment_ctx, BuildIp6FragmentArgs, __VA_ARGS__)

#define FRAG_DESC 3u
#define FRAG_IDENT 0xA5A50001u

// A fragment the reassembler kept is a frame the caller must not hand back to the ring.
void test_an_ipv6_fragment_the_reassembler_kept_pins_its_descriptor(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end =
        build_ip6_fragment(g_frame, off, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 0u, EMBED_TRUE, FRAG_IDENT, 8u);
    input(work_a, end, 0u, FRAG_DESC);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                             "a retained fragment must report the pin, or its buffer is recycled under it");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) == 0u);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_REQDS));

    // The reassembler's own state, not just dispatch's report of it.
    const Ip6ReassIo *re = IDEMIP_IP6_REASS_IO(ip6_reass_mem);
    TEST_ASSERT_EQUAL_UINT8(1u, re->frag_count);
    TEST_ASSERT_EQUAL_UINT16(re->datagram, IDEMIP_DISPATCH_IO(work_a)->datagram);
    Ip6Reass.reclaim(ip6_reass_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, re->status, "an open packet gave a descriptor back");
}

// "0 = last fragment": the one that fixes where the datagram ends completes it, and each descriptor comes back by its
// handle, with the interface in the high octet.
void test_the_last_ipv6_fragment_completes_the_datagram(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end =
        build_ip6_fragment(g_frame, off, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 0u, EMBED_TRUE, FRAG_IDENT, 8u);
    input(work_a, end, 0u, FRAG_DESC);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) == 0u);

    static embed_u8 last[96];
    (void)build_eth(last, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    end = build_ip6_fragment(last, off, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 8u, EMBED_FALSE, FRAG_IDENT, 8u);
    input_at(last, end, FRAG_DESC + 1u);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u,
                             "the fragment carrying M clear at the end of the hole completes the datagram");
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_REASM_REQDS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_OKS));

    const Ip6ReassIo *re = IDEMIP_IP6_REASS_IO(ip6_reass_mem);
    for (embed_u16 i = 0u; i < 2u; i++)
    {
        Ip6Reass.reclaim(ip6_reass_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, re->status);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_DISPATCH_DESC_HANDLE(0u, FRAG_DESC + i), re->desc);
        TEST_ASSERT_EQUAL_UINT16(8u, re->len);
        TEST_ASSERT_FALSE_MESSAGE(re->timed_out, "a complete packet reported a timeout");
    }
    Ip6Reass.reclaim(ip6_reass_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, re->status);
}

// RFC 8200 sec 4.1: nodes "must accept and attempt to process extension headers in any order and occurring any number
// of times in the same packet". The whole of this packet has a Fragment header of its own. It is in no descriptor, so
// it cannot be held, and it ends as a fragment with no descriptor does.
void test_a_whole_packet_that_is_a_fragment_again_is_not_held(void)
{
    static embed_u8 first[160];
    static embed_u8 last[160];
    const embed_word at = build_eth(first, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word first_end = build_ip6_fragment(first, at, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_FRAGMENT, 0u,
                                                    EMBED_TRUE, FRAG_IDENT, 16u);
    idemip_ip6_frag_build(first + first_end - 16u, IDEMIP_IP6_NH_UDP, 0u, EMBED_TRUE, FRAG_IDENT + 1u);
    (void)build_eth(last, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word last_end = build_ip6_fragment(last, at, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_FRAGMENT, 16u,
                                                   EMBED_FALSE, FRAG_IDENT, 8u);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    input_at(first, first_end, FRAG_DESC);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    input_at(last, last_end, FRAG_DESC + 1u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_OKS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_DESC, io->drop);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_FAILS));

    // The two descriptors of the outer packet are the only ones that come back.
    for (embed_u16 i = 0u; i < 2u; i++)
    {
        Ip6Reass.reclaim(ip6_reass_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP6_REASS_IO(ip6_reass_mem)->status);
    }
    Ip6Reass.reclaim(ip6_reass_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(ip6_reass_mem)->status);
    IDEMIP_IP6_REASS_IO(ip6_reass_mem)->tick_args.now_ms = 1000u + IDEMIP_IP6_REASS_MAXAGE_MS;
    Ip6Reass.tick(ip6_reass_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_IP6_REASS_IO(ip6_reass_mem)->status,
                                  "the inner fragment was held");
}

// RFC 1122 sec 3.2.2.6 and RFC 4443 sec 4.2 have an Echo Reply for each request, so one that came in fragments gets it
// too. With no transmit buffer a frame reports BUSY and comes again. The row of this one has ended, so its last
// fragment must not come again: the message counts as one that ICMP did not send, and nothing stays pinned.
void test_an_echo_request_in_fragments_is_answered(void)
{
    static embed_u8 parts[2][160];
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_u32 turn = 0u; turn < 4u; turn++)
    {
        const embed_bool v6 = (embed_bool)((turn & 1u) != 0u);
        const embed_bool room = (embed_bool)(turn < 2u);
        const IdemIpStatsCounter errors = v6 ? IDEMIP_STAT_ICMP6_OUT_ERRORS : IDEMIP_STAT_ICMP4_OUT_ERRORS;
        const IdemIpStatsCounter delivers = v6 ? IDEMIP_STAT_IP6_IN_DELIVERS : IDEMIP_STAT_IP4_IN_DELIVERS;
        const embed_u32 delivered = ctr(delivers);
        embed_word end;
        embed_word message;
        if (v6)
        {
            // The request of the suite has no data, so it gets eight octets of it.
            message = IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
            end = build_echo6_frame() + 8u;
            mmgr_buf_zero(g_frame + end - 8u, 8u);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + message + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
                       .width = MMGR_ENDIAN_16);
            const embed_u32 sum = idemip_ip6_pseudo_accum(0u, g_remote_ip6, g_local_ip6, (embed_u32)(end - message),
                                                          IDEMIP_IP6_NH_ICMPV6);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + message + IDEMIP_ICMP6_OFF_CKSUM,
                       .val = idemip_cksum_final(idemip_cksum_accum(sum, g_frame + message, end - message)),
                       .width = MMGR_ENDIAN_16);
        }
        else
        {
            end = build_ip4_echo(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4), REMOTE_IP4,
                                 LOCAL_IP4);
            message = IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
        }
        const embed_word len = end - message;
        TEST_ASSERT_GREATER_THAN_UINT(8u, len);
        for (embed_u16 i = 0u; i < 2u; i++)
        {
            const embed_word from = (embed_word)i * 8u;
            const embed_word part = (embed_word)((i == 0u) ? 8u : len - 8u);
            embed_u8 *const frame = parts[i];
            embed_word at =
                build_eth(frame, g_local_mac, (embed_u16)(v6 ? IDEMIP_ETHERTYPE_IPV6 : IDEMIP_ETHERTYPE_IPV4));
            if (v6)
            {
                at = build_ip6_fragment(frame, at, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_ICMPV6, (embed_u16)from,
                                        (embed_bool)(i == 0u), FRAG_IDENT + turn, part) -
                     part;
            }
            else
            {
                at = build_ip4(frame, at, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, part,
                               (i == 0u) ? IDEMIP_IP4_FLAG_MF : 1u);
            }
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = frame + at, .src = g_frame + message + from, .bytes = part);
            io->input_args = (DispatchInputArgs){.frame = frame,
                                                 .len = at + part,
                                                 .out = room ? g_out : EMBED_NULL,
                                                 .out_cap = room ? EMBED_SIZEOF(g_out) : 0u,
                                                 .now_ms = 1000u,
                                                 .rand = g_rand,
                                                 .desc = (embed_u16)(FRAG_DESC + i)};
            Dispatch.input(work_a);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        }
        TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u);
        TEST_ASSERT_EQUAL_UINT32(delivered + 1u, ctr(delivers));
        TEST_ASSERT_EQUAL_UINT32(room ? 0u : 1u, ctr(errors));
        TEST_ASSERT_EQUAL_INT(room ? IDEMIP_DISPATCH_DROP_NONE : IDEMIP_DISPATCH_DROP_NO_BUFFER, io->drop);
        TEST_ASSERT_EQUAL(room, (io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
        if (room)
        {
            TEST_ASSERT_EQUAL_UINT(len, io->out_len);
        }
        for (embed_u32 i = 0u; i < 2u; i++)
        {
            Ip4Reass.reclaim(ip4_reass_mem);
            Ip6Reass.reclaim(ip6_reass_mem);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, v6 ? IDEMIP_IP6_REASS_IO(ip6_reass_mem)->status
                                                : IDEMIP_IP4_REASS_IO(ip4_reass_mem)->status);
        }
    }
}

// The longest packet that each node must take, and one octet of UDP more, which this buffer has no room for.
//
// RFC 8200 sec 5: "A node must be able to accept a fragmented packet that, after reassembly, is as large as 1500
// octets."
void test_a_packet_of_1500_octets_comes_whole_out_of_its_fragments(void)
{
#if IDEMIP_ENABLE_UDP
    static embed_u8 whole[IDEMIP_REASS_BYTES + 1u];
    static embed_u8 part[2][IDEMIP_ETH_HDR_LEN + 1500u];
    const embed_word first = 1232u;
    (void)bind_udp6(4001u);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_word more = 0u; more < 2u; more++)
    {
        const embed_word len = IDEMIP_REASS_BYTES - IDEMIP_IPV6_HDR_LEN + more;
        for (embed_word i = 0u; i < len; i++)
        {
            // Explicit cast narrows a pattern that differs between two octets that are near.
            whole[i] = (embed_u8)((i * 7u) + (i >> 8));
        }
        (void)build_udp(whole, 0u, 4000u, 4001u, (embed_word)(len - IDEMIP_UDP_HDR_LEN));
        seal_udp6(whole, 0u, g_remote_ip6, g_local_ip6);
        const embed_word rest = len - first;
        embed_word end[2];
        for (embed_word i = 0u; i < 2u; i++)
        {
            const embed_word at = build_eth(part[i], g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
            const embed_word octets = (i == 0u) ? first : rest;
            end[i] = build_ip6_fragment(part[i], at, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP,
                                        (i == 0u) ? 0u : (embed_u16)first, (embed_bool)(i == 0u),
                                        FRAG_IDENT + (embed_u32)more, octets);
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = part[i] + end[i] - octets, .src = whole + ((i == 0u) ? 0u : first),
                       .bytes = octets);
        }
        input_at(part[0], end[0], FRAG_DESC);
        input_at(part[1], end[1], FRAG_DESC + 1u);
        TEST_ASSERT_EQUAL_INT(more == 0u, (io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
        if (more == 0u)
        {
            TEST_ASSERT_EQUAL_UINT(len, io->payload_len);
            TEST_ASSERT_EQUAL_MEMORY(whole, io->frame + io->payload_off, len);
        }
    }
#endif
}

// RFC 8200 sec 4.5: the reassembled packet has the Per-Fragment headers of the first fragment and no Fragment header.
// "The Next Header field of the last header of the Per-Fragment headers is obtained from the Next Header field of the
// first fragment's Fragment header." The packet then goes to its socket, with no step of the caller.
//
// RFC 8504 sec 5.1: "Nodes MUST always be able to send, receive, and process Fragment headers."
// RFC 8200 sec 5: "A node must be able to accept a fragmented packet that, after reassembly, is as large as 1500
// octets."
void test_an_ipv6_packet_in_fragments_reaches_its_socket(void)
{
#if IDEMIP_ENABLE_UDP
    static embed_u8 first[160];
    static embed_u8 last[160];
    (void)bind_udp6(4001u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, 24u);
    (void)build_udp(g_frame, off, 4000u, 4001u, 16u);
    for (embed_u8 i = 0u; i < 16u; i++)
    {
        g_frame[off + IDEMIP_UDP_HDR_LEN + i] = (embed_u8)(0xB0u + i);
    }
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);

    const embed_word at = build_eth(first, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word first_end =
        build_ip6_fragment(first, at, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 0u, EMBED_TRUE, FRAG_IDENT, 16u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = first + first_end - 16u, .src = g_frame + off, .bytes = 16u);
    (void)build_eth(last, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    const embed_word last_end =
        build_ip6_fragment(last, at, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 16u, EMBED_FALSE, FRAG_IDENT, 8u);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = last + last_end - 8u, .src = g_frame + off + 16u, .bytes = 8u);

    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    input_at(first, first_end, FRAG_DESC);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    input_at(last, last_end, FRAG_DESC + 1u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u, "the whole packet reached no socket");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT(24u, io->payload_len);
    TEST_ASSERT_NOT_NULL(io->frame);
    const embed_u8 *const ip6 = io->frame + io->ip_off;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, idemip_ip6_next_hdr(ip6));
    TEST_ASSERT_EQUAL_UINT16(24u, idemip_ip6_payload_len(ip6));
    TEST_ASSERT_EQUAL_UINT(io->ip_off + IDEMIP_IPV6_HDR_LEN, io->payload_off);
    TEST_ASSERT_EQUAL_MEMORY(g_frame + off, io->frame + io->payload_off, 24u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_OKS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));
#endif
}

// The IPv6 twin of test_a_fragment_with_no_descriptor_is_discarded. A frame lying in no descriptor
// cannot be retained, so the fragment goes rather than a pointer into a recycled buffer being kept.
void test_an_ipv6_fragment_with_no_descriptor_is_discarded(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end =
        build_ip6_fragment(g_frame, off, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 0u, EMBED_TRUE, FRAG_IDENT, 8u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_DESC, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_REQDS));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_REASM_FAILS));
    // RFC 4293 ipSystemStatsInDiscards: "Note that this counter does not include any datagrams
    // discarded while awaiting re-assembly." This one was, so ipSystemStatsReasmFails holds it alone.
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP6_IN_DISCARDS),
                                     "ipSystemStatsInDiscards excludes datagrams discarded awaiting re-assembly");
}

// The IPv6 twin of test_a_fragment_the_reassembler_refuses_counts_a_reassembly_failure. RFC 8200
// sec 4.5 ends a datagram at the fragment carrying M clear, so one reaching past that end is the
// same contradiction, and RFC 4293 puts the refusal in ipSystemStatsReasmFails, not InDiscards.
void test_an_ipv6_fragment_the_reassembler_refuses_counts_a_reassembly_failure(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end =
        build_ip6_fragment(g_frame, off, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 8u, EMBED_FALSE, FRAG_IDENT, 8u);
    input(work_a, end, 0u, FRAG_DESC);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);

    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    end =
        build_ip6_fragment(g_frame, off, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 16u, EMBED_TRUE, FRAG_IDENT, 8u);
    input(work_a, end, 0u, FRAG_DESC + 1u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_REASS, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) == 0u);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_IP6_REASM_REQDS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_IP6_REASM_FAILS),
                                     "a refusal is a failure the re-assembly algorithm detected");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_IP6_IN_DISCARDS),
                                     "ipSystemStatsInDiscards excludes datagrams discarded awaiting re-assembly");
}

#endif // IDEMIP_ENABLE_IPV6

// --- TCP, the three joins ----------------------------------------------------

#if IDEMIP_ENABLE_TCP

static embed_u16 listen_with_backlog(embed_u16 port, embed_u8 backlog)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    // Static, because the TCP borrow keeps this address after the call returns.
    static embed_u8 local[IDEMIP_TCP_PCB_ADDR_BYTES];
    mmgr_buf_zero(local, EMBED_SIZEOF(local));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    tp->listen_args.ip = local;
    tp->listen_args.port = port;
    tp->listen_args.pin = 0u;
    tp->listen_args.backlog = backlog;
    tp->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    tp->listen_args.ip_version = 4u;
    TcpPcb.listen(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return tp->index;
}

static embed_u16 listen_on(embed_u16 port)
{
    return listen_with_backlog(port, 2u);
}

static embed_word build_tcp4(embed_u8 *f, embed_u16 sport, embed_u16 dport, embed_u32 seq, embed_u32 ack,
                             embed_u8 flags, embed_word data_len)
{
    embed_word off = build_eth(f, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(f, off, IDEMIP_IP4_PROTO_TCP, REMOTE_IP4, LOCAL_IP4, IDEMIP_TCP_HDR_LEN + data_len, 0u);
    embed_u8 *seg = f + off;
    mmgr_buf_zero(seg, IDEMIP_TCP_HDR_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = sport,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = dport,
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
               .val = idemip_tcp_cksum_compute(seg, IDEMIP_TCP_HDR_LEN + data_len, REMOTE_IP4, LOCAL_IP4),
               .width = MMGR_ENDIAN_16);
    idemip_ip4_set_total_len(f + ip,
                             (embed_u16)(IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + IDEMIP_TCP_HDR_LEN + data_len));
    idemip_ip4_recksum(f + ip);
    return (embed_word)(off + IDEMIP_TCP_HDR_LEN + data_len);
}

// RFC 9293 sec 3.10.7.2 LISTEN STATE, first check: "An incoming RST segment could not be valid since
// it could not have been sent in response to anything sent by this incarnation of the connection. An
// incoming RST should be ignored. Return." Nothing is created for it, so it cannot shadow the
// listener for that peer afterwards.
void test_a_bare_rst_at_a_listener_creates_no_tcb(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    listen_on(5001u);

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "a RST at a listener must not take a TCB");

    // The four-tuple is still free, so a genuine SYN from the same peer reaches SYN-RECEIVED.
    end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "the RST left a phantom TCB shadowing the listener");
    tp->pcb_args.index = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tp->state);
}

// RFC 9293 sec 3.10.7.1 CLOSED STATE, the first line of it: "If the state is CLOSED (i.e., TCB does
// not exist), then all data in the incoming segment is discarded. An incoming segment containing a
// RST is discarded." The segment that belongs to no connection is answered with a reset - which the
// case beside this one drives - and a reset is not, because answering one with another is the
// exchange sec 3.10.7.1 is written to stop. tcpOutRsts is what shows the difference.
void test_a_reset_that_belongs_to_no_connection_is_not_answered_with_another(void)
{
    const embed_u32 rsts = ctr(IDEMIP_STAT_TCP_OUT_RSTS);
    embed_word end = build_tcp4(g_frame, 5000u, 5999u, 100u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "a reset to a port nothing listens on took a connection");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_RST,
                              "a reset was answered with a reset");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(rsts, ctr(IDEMIP_STAT_TCP_OUT_RSTS), "tcpOutRsts counted a reset never sent");
}

// Every remaining entry of the table taken by something that is not a listener's, until there are none.
static void fill_the_table(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    unsigned int taken = 0u;
    for (;;)
    {
        tp->open_args.ip_version = 4u;
        TcpPcb.open(tcp_pcb_mem);
        if (tp->status != IDEMIP_OK)
        {
            break;
        }
        taken++;
        TEST_ASSERT_TRUE_MESSAGE(taken <= (unsigned int)IDEMIP_TCP_PCBS, "the table never filled");
    }
}

// The free entries of the table. Each count takes them, and the case ends after it.
static embed_u16 free_entries(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    embed_u16 free_left = 0u;
    for (;;)
    {
        tp->open_args.ip_version = 4u;
        TcpPcb.open(tcp_pcb_mem);
        if (tp->status != IDEMIP_OK)
        {
            break;
        }
        free_left++;
    }
    return free_left;
}

// The SYN that finds no room: no TCB, no tcpPassiveOpens and no reset, and a SYN,ACK with a cookie as its ISS (RFC
// 4987 sec 3.6). @return the cookie.
static embed_u32 expect_a_cookie(embed_u32 opens, embed_u32 rsts)
{
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_NONE, io->pcb_kind, "a SYN with no room took a control block");
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_TCP) != 0u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_IN_ACT_ACK, io->tcp_act);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), io->reply.flags);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(101u, io->reply.ack, "the SYN,ACK does not acknowledge the SYN");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(opens, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS),
                                     "nothing transitioned to SYN-RECEIVED, so nothing is a passive open");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(rsts, ctr(IDEMIP_STAT_TCP_OUT_RSTS), "a listener with no room sent a reset");
    return io->reply.seq;
}

// The table itself, rather than one listener's backlog. RFC 9293 sec 3.10.7.2 opens a TCB for the SYN
// that reaches SYN-RECEIVED, and a build has IDEMIP_TCP_PCBS of them for every listener, connection
// and half-open connection at once. With none left the SYN takes nothing. It gets a SYN,ACK whose ISS
// is a cookie (RFC 4987 sec 3.6), and the ACK of the peer brings the cookie back.
//
// tcpAttemptFails stays where it was. RFC 4022 sec 3 counts there "The number of times that TCP
// connections have made a direct transition to the CLOSED state from either the SYN-SENT state or the
// SYN-RCVD state, plus the number of times that TCP connections have made a direct transition to the
// LISTEN state from the SYN-RCVD state" - and no TCB existed here to transition anywhere.
void test_a_syn_with_no_control_block_left_gets_a_cookie(void)
{
    listen_on(5001u);
    fill_the_table();

    const embed_u32 fails = ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    (void)expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(fails, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS),
                                     "nothing transitioned, so nothing failed");
}

// The ACK brings a valid cookie back, and the table has no free TCB and no half-open one to recycle. The handshake
// is complete, so no reset goes. The segment drops, and the retransmission of the peer finds a TCB later.
void test_a_cookie_ack_with_no_control_block_drops_without_a_reset(void)
{
    listen_on(5001u);
    fill_the_table();
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 cookie = expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));

    const embed_u32 rsts = ctr(IDEMIP_STAT_TCP_OUT_RSTS);
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(rsts, ctr(IDEMIP_STAT_TCP_OUT_RSTS), "a complete handshake was reset");
}

// The backlog the passive OPEN named, applied where a SYN would take a connection. listen_on asks for two, so the
// third SYN from a fresh peer gets no TCB: it gets a cookie. The TCB opened before the refusal goes back. The ACK of
// that peer brings the cookie back. The backlog is still full of half-open connections, so the oldest of them goes
// (RFC 4987 sec 3.4), and the connection of the cookie enters ESTABLISHED. Five TCBs in the build: one half-open and
// one established after it, and three left.
void test_a_cookie_ack_past_a_full_backlog_recycles_the_oldest_half_open_connection(void)
{
    listen_on(5001u);
    for (embed_u16 port = 5000u; port < 5002u; port++)
    {
        embed_word end = build_tcp4(g_frame, port, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                      "a SYN within the backlog was refused");
    }

    const embed_u32 opens = ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS);
    embed_word end = build_tcp4(g_frame, 5002u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 cookie = expect_a_cookie(opens, ctr(IDEMIP_STAT_TCP_OUT_RSTS));

    end = build_tcp4(g_frame, 5002u, 5001u, 101u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "a valid cookie opened no connection");
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u,
                             "the ACK of the cookie did not complete the handshake");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(opens + 1u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS),
                                     "the connection of the cookie is one passive open");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)(IDEMIP_TCP_PCBS - 2u), free_entries(),
                                     "the recycle or the refused SYN left a TCB behind");
}

// A cookie names the SYN that it answers. An ACK that carries it from another port, or for another sequence number,
// is a bare ACK at a listener, and the second check of RFC 9293 sec 3.10.7.2 resets it.
void test_a_cookie_does_not_open_a_connection_for_another_segment(void)
{
    listen_on(5001u);
    fill_the_table();
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 cookie = expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));

    end = build_tcp4(g_frame, 5003u, 5001u, 101u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u,
                             "a cookie from another port opened a connection");
    end = build_tcp4(g_frame, 5000u, 5001u, 500u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u,
                             "a cookie for another sequence number opened a connection");
}

// A SYN to port 5001 from @p sport with an MSS option of @p mss. @return the end of the frame.
static embed_word build_syn4_with_mss(embed_u8 *f, embed_u16 sport, embed_u16 mss)
{
    const embed_word end = build_tcp4(f, sport, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, IDEMIP_TCP_OPT_MSS_LEN);
    embed_u8 *seg = f + end - IDEMIP_TCP_HDR_LEN - IDEMIP_TCP_OPT_MSS_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(((embed_u16)(IDEMIP_TCP_DOFF_MIN + 1u) << IDEMIP_TCP_DOFF_SHIFT) | IDEMIP_TCP_SYN),
               .width = MMGR_ENDIAN_16);
    seg[IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_MSS;
    seg[IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_OPT_MSS_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_OFF_DATA, .val = mss,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_MSS_LEN, REMOTE_IP4, LOCAL_IP4),
               .width = MMGR_ENDIAN_16);
    return end;
}

// The SYN finds no free TCB and gets a cookie. A TCB is free when the ACK brings the cookie back. The listener has
// room, so the first accept takes the connection. The MSS of the SYN goes in the cookie, and the TCB gets it back.
void test_a_cookie_ack_opens_a_free_control_block_with_the_mss_of_its_syn(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    listen_on(5001u);
    fill_the_table();
    const embed_u32 opens = ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS);
    embed_word end = build_syn4_with_mss(g_frame, 5000u, 1460u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 cookie = expect_a_cookie(opens, ctr(IDEMIP_STAT_TCP_OUT_RSTS));

    // A TCB that open made has the thresholds and the delay that this one must have.
    tp->pcb_args.index = 2u;
    TcpPcb.load(tcp_pcb_mem);
    const embed_u8 r2 = tp->ctl.r2;
    const embed_u8 r2_syn = tp->ctl.r2_syn;
    const embed_u16 delack_ms = tp->ctl.delack_ms;
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, r2);
    TEST_ASSERT_NOT_EQUAL_UINT8(0u, r2_syn);
    TEST_ASSERT_NOT_EQUAL_UINT16(0u, delack_ms);
    tp->pcb_args.index = 1u;
    TcpPcb.close(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "a valid cookie opened no connection");
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_DISPATCH_IO(work_a)->pcb);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u,
                             "the ACK of the cookie did not complete the handshake");
    TEST_ASSERT_EQUAL_UINT32(opens + 1u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
    tp->pcb_args.index = 1u;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1460u, tp->ctl.mss, "the TCB did not get the MSS of the cookie");
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);
    TEST_ASSERT_EQUAL_UINT8(r2, tp->ctl.r2);
    TEST_ASSERT_EQUAL_UINT8(r2_syn, tp->ctl.r2_syn);
    TEST_ASSERT_EQUAL_UINT16(delack_ms, tp->ctl.delack_ms);
    // The SYN had the sequence number 100, and the SYN,ACK had the cookie.
    TEST_ASSERT_EQUAL_UINT32(100u, tp->vars.irs);
    TEST_ASSERT_EQUAL_UINT32(101u, tp->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(101u, tp->ctl.rcv_read);
    TEST_ASSERT_EQUAL_UINT32(101u, tp->ctl.last_ack_sent);
    TEST_ASSERT_EQUAL_UINT32(cookie, tp->vars.iss);
    TEST_ASSERT_EQUAL_UINT32(cookie + 1u, tp->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32(cookie + 1u, tp->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_WND, tp->vars.snd_wnd);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_WND, tp->ctl.max_snd_wnd);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_WND, tp->vars.rcv_wnd);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_WND, tp->ctl.rcv_buff);
    static const embed_u8 local[4] = {(embed_u8)(LOCAL_IP4 >> 24), (embed_u8)(LOCAL_IP4 >> 16),
                                      (embed_u8)(LOCAL_IP4 >> 8), (embed_u8)LOCAL_IP4};
    static const embed_u8 remote[4] = {(embed_u8)(REMOTE_IP4 >> 24), (embed_u8)(REMOTE_IP4 >> 16),
                                       (embed_u8)(REMOTE_IP4 >> 8), (embed_u8)REMOTE_IP4};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(local, tp->info.local_ip, 4);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(remote, tp->info.remote_ip, 4);
    TEST_ASSERT_EQUAL_UINT16(5001u, tp->info.local_port);
    TEST_ASSERT_EQUAL_UINT16(5000u, tp->info.remote_port);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, tp->info.pin, "a peer that is not link-local has no pin");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(tp->vars.rcv_nxt, tp->vars.rcv_up, "RCV.UP did not start at RCV.NXT");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(tp->vars.iss, tp->vars.snd_up, "SND.UP did not start at ISS");
}

// RFC 9293 sec 3.10.7.1: a segment with no connection meets the CLOSED state, and not what the segment before it left
// in the unit.
void test_a_segment_with_no_connection_meets_the_closed_state(void)
{
    TcpInIo *const ti = IDEMIP_TCP_IN_IO(tcp_in_mem);
    ti->state = IDEMIP_TCP_STATE_ESTABLISHED;
    ti->listener = 0u;
    ti->now_ms = 77u;
    ti->vars.snd_nxt = 0x55555555u;
    ti->vars.rcv_nxt = 0x66666666u;
    ti->parse_args.snd_scale = 9u;
    const embed_word end = build_tcp4(g_frame, 5000u, 5009u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, ti->state);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, ti->listener);
    TEST_ASSERT_EQUAL_UINT32(1000u, ti->now_ms);
    TEST_ASSERT_EQUAL_UINT32(0u, ti->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(0u, ti->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT8(0u, ti->parse_args.snd_scale);
}

// RFC 6528 sec 3: the ISS is a function of the four numbers of the connection and of the clock, for a SYN that gets a
// TCB and for one that gets a cookie.
void test_the_iss_of_a_syn_has_its_connection_and_its_clock(void)
{
    const TcpIsnGenArgs *const gen = &IDEMIP_TCP_ISN_IO(tcp_isn_mem)->gen_args;
    (void)listen_on(5000u);
    const embed_u16 listener = listen_on(5001u);
    for (unsigned full = 0u; full < 2u; full++)
    {
        if (full != 0u)
        {
            fill_the_table();
        }
        IDEMIP_TCP_ISN_IO(tcp_isn_mem)->gen_args = (TcpIsnGenArgs){0};
        const embed_word end =
            build_tcp4(g_frame, (embed_u16)(5010u + full), 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT((full != 0u) ? IDEMIP_DISPATCH_PCB_NONE : IDEMIP_DISPATCH_PCB_TCP,
                              IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
        TEST_ASSERT_EQUAL_UINT16(5001u, gen->local_port);
        TEST_ASSERT_EQUAL_UINT16(5010u + full, gen->remote_port);
        TEST_ASSERT_EQUAL_UINT32(1000u, gen->now_ms);
        TEST_ASSERT_EQUAL_UINT8(4u, gen->ip_version);
        TEST_ASSERT_EQUAL_UINT16(listener, IDEMIP_TCP_IN_IO(tcp_in_mem)->listener);
    }
}

// Write the retransmission count and the timer deadline of the TCB at @p pcb.
static void age_tcb(embed_u16 pcb, embed_u8 nrtx, embed_u32 deadline)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->ctl.nrtx = nrtx;
    tp->ctl.rtx_deadline = deadline;
    TcpPcb.store(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
}

// The SYN that arrives on @p dport from @p sport opens a half-open TCB. @return its index.
static embed_u16 half_open(embed_u16 sport, embed_u16 dport)
{
    const embed_word end = build_tcp4(g_frame, sport, dport, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    return IDEMIP_DISPATCH_IO(work_a)->pcb;
}

// RFC 4987 sec 3.4: with no free TCB, the ACK of a cookie recycles the oldest half-open TCB of any listener. The
// oldest TCB has the most retransmissions, and of those, the first deadline. A TCB of a simultaneous open has no
// listener, so it does not go. The accept on 5001 then finds the backlog full, and the oldest TCB of 5001 goes.
void test_a_cookie_ack_with_no_free_control_block_recycles_the_oldest_of_any_listener(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    listen_on(5001u);
    listen_on(5002u);
    const embed_u16 first = half_open(5000u, 5001u);
    const embed_u16 earliest = half_open(5001u, 5001u);
    const embed_u16 retried = half_open(6000u, 5002u);
    const embed_u16 last = half_open(6001u, 5002u);
    TEST_ASSERT_TRUE_MESSAGE(first < earliest && earliest < retried && retried < last,
                             "the table did not give the lowest free entry");
    age_tcb(first, 0u, 5000u);
    age_tcb(earliest, 0u, 4990u);
    age_tcb(retried, 1u, 5000u);
    age_tcb(last, 0u, 5000u);
    tp->open_args.ip_version = 4u;
    TcpPcb.open(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    const embed_u16 simultaneous = tp->index;
    tp->pcb_args.index = simultaneous;
    TcpPcb.load(tcp_pcb_mem);
    tp->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    TcpPcb.store(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    fill_the_table();

    embed_word end = build_tcp4(g_frame, 5002u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 cookie = expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    end = build_tcp4(g_frame, 5002u, 5001u, 101u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "a valid cookie opened no connection");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(retried, IDEMIP_DISPATCH_IO(work_a)->pcb,
                                     "the TCB with the most retransmissions did not go first");

    const embed_u16 kept[] = {first, last, simultaneous};
    for (embed_word i = 0u; i < EMBED_SIZEOF(kept) / EMBED_SIZEOF(kept[0]); i++)
    {
        tp->pcb_args.index = kept[i];
        TcpPcb.load(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_STATE_SYN_RECEIVED, tp->state, "a TCB that is not the oldest went");
    }
    tp->pcb_args.index = earliest;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, tp->status, "the oldest TCB of the full backlog stayed");
    // RFC 4022 sec 3 tcpAttemptFails: the two TCBs went from SYN-RECEIVED to CLOSED, and only dispatch sees it.
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS), "a recycled TCB is a failed attempt");
}

// RFC 4987 sec 3.4: of two half-open connections with the same count of retransmissions, the one whose timer ends first
// goes, also where it has the lower index.
void test_the_recycled_connection_has_the_first_deadline(void)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    (void)listen_on(5001u);
    const embed_u16 first = half_open(5000u, 5001u);
    const embed_u16 second = half_open(5001u, 5001u);
    age_tcb(first, 0u, 4990u);
    age_tcb(second, 0u, 5000u);
    embed_word end = build_tcp4(g_frame, 5002u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 cookie = expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    end = build_tcp4(g_frame, 5002u, 5001u, 101u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    tp->pcb_args.index = first;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, tp->status);
    tp->pcb_args.index = second;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
}

// A listen again on 5001 with a backlog of 1 finds two half-open TCBs of the first listen. The ACK of a cookie
// recycles one of them, and the backlog is still full. The ACK drops with no reset, and the TCB of the cookie goes.
void test_a_cookie_ack_past_a_backlog_smaller_than_its_half_open_connections_drops(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    const embed_u16 listener = listen_on(5001u);
    (void)half_open(5000u, 5001u);
    (void)half_open(5001u, 5001u);
    tp->pcb_args.index = listener;
    TcpPcb.unlisten(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_UINT16(listener, listen_with_backlog(5001u, 1u));

    const embed_u32 opens = ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS);
    embed_word end = build_tcp4(g_frame, 5002u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u32 cookie = expect_a_cookie(opens, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    const embed_u32 rsts = ctr(IDEMIP_STAT_TCP_OUT_RSTS);
    end = build_tcp4(g_frame, 5002u, 5001u, 101u, cookie + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(rsts, ctr(IDEMIP_STAT_TCP_OUT_RSTS), "a complete handshake was reset");
    TEST_ASSERT_EQUAL_UINT32(opens, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)(IDEMIP_TCP_PCBS - 1u), free_entries(),
                                     "the TCB of the cookie or the recycled TCB stayed");
}

// The second check: an ACK-bearing segment at a listener draws "<SEQ=SEG.ACK><CTL=RST>" and returns,
// creating nothing. RFC 4022 sec 3 tcpPassiveOpens counts "the number of times TCP connections have
// made a direct transition to the SYN-RCVD state from the LISTEN state", which this is not, and
// tcpOutRsts counts "The number of TCP segments sent containing the RST flag", which this is.
void test_a_bare_ack_at_a_listener_resets_without_a_passive_open(void)
{
    listen_on(5001u);
    const embed_u32 opens = ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS);

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 200u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u,
                             "the second check forms a reset for an ACK-bearing segment");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(opens, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS),
                                     "tcpPassiveOpens counts only the LISTEN to SYN-RCVD transition");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_TCP_OUT_RSTS), "the reset it sent is counted");
}

// The SYN is the one segment the section creates a TCB for, and the one tcpPassiveOpens counts.
void test_a_syn_at_a_listener_is_the_one_passive_open(void)
{
    listen_on(5001u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
}

// RFC 4022 sec 3 tcpOutRsts: "The number of TCP segments sent containing the RST flag." RFC 9293
// sec 3.10.7.1: "An incoming segment not containing a RST causes a RST to be sent in response."
void test_a_reset_sent_for_a_segment_with_no_tcb_is_counted(void)
{
    embed_word end = build_tcp4(g_frame, 5000u, 5999u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
}

// RFC 4022 sec 3 tcpInSegs: "The total number of segments received, including those received in
// error." A payload shorter than the fixed header is one of those.
void test_tcp_in_segs_counts_a_segment_shorter_than_the_header(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_TCP, REMOTE_IP4, LOCAL_IP4, 12u, 0u);
    mmgr_buf_zero(g_frame + off, 12u);
    input(work_a, off + 12u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_IN_ERRS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_TCP_IN_SEGS),
                                     "tcpInErrs cannot exceed the segments tcpInSegs says arrived");
}

// RFC 9293 sec 3.10.7.1 CLOSED STATE: "If the state is CLOSED (i.e., TCB does not exist)", the
// segment is answered with a reset and reaches no pcb.
void test_a_segment_with_no_tcb_reaches_the_closed_state(void)
{
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_TCP) != 0u);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_IN_SEGS));

    // The segment the unit parsed, and the reset it built from it. RFC 9293 sec 3.5.2 group 2: with
    // no ACK field "the reset has sequence number zero and the ACK field is set to the sum of the
    // sequence number and segment length of the incoming segment", and sec 3.4 counts SEG.LEN
    // "counting SYN and FIN", so a bare SYN at 100 is answered at 101.
    const TcpInIo *ti = IDEMIP_TCP_IN_IO(tcp_in_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ti->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_SYN, ti->seg.flags);
    TEST_ASSERT_EQUAL_UINT32(100u, ti->seg.seq);
    TEST_ASSERT_EQUAL_UINT32(1u, ti->seg.len);
    TEST_ASSERT_EQUAL_UINT16(0u, ti->seg.data_len);
    TEST_ASSERT_TRUE((ti->res.act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, ti->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, ti->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK), ti->reply.flags);
}

// RFC 9293 sec 3.10.7.2 LISTEN STATE: a SYN to a listener creates the connection, which sec 3.5
// (MUST-11) records the listener on.
void test_a_syn_to_a_listener_creates_the_connection(void)
{
    embed_u16 listener = listen_on(5001u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    embed_u16 pcb = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, pcb);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));

    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tp->state);
    TEST_ASSERT_EQUAL_UINT16(listener, tp->info.listener);
}

// RFC 9293 sec 3.3.1 takes RCV.WND from the receive buffer that the OPEN supplied. A passive OPEN
// supplies it on the listener, and the connection that a SYN creates starts with that window.
void test_a_passive_open_takes_the_window_of_its_listener(void)
{
    (void)listen_on(5001u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_WND, tp->vars.rcv_wnd);
}

// RFC 9293 sec 3.8.3: TcpPcb.open gives each TCB its R2 thresholds. The TCB of a passive OPEN keeps them,
// and a peer that stops all answers thus ends the connection.
void test_a_passive_open_keeps_the_r2_thresholds_of_its_tcb(void)
{
    (void)listen_on(5001u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_MAXRTX, tp->ctl.r2);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_SYNMAXRTX, tp->ctl.r2_syn);
}

// RFC 6528 sec 3: the ISS of a connection comes from its four-tuple and the secret. Two SYNs from two
// source ports thus get two ISSs, and the SYN,ACK of each one carries its own.
void test_each_passive_open_draws_its_own_iss(void)
{
    (void)listen_on(5001u);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    const embed_u32 first_reply = IDEMIP_DISPATCH_IO(work_a)->reply.seq;
    tp->pcb_args.index = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TcpPcb.load(tcp_pcb_mem);
    const embed_u32 first = tp->vars.iss;
    TEST_ASSERT_EQUAL_UINT32(first, first_reply);

    end = build_tcp4(g_frame, 5002u, 5001u, 700u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    const embed_u32 second_reply = IDEMIP_DISPATCH_IO(work_a)->reply.seq;
    tp->pcb_args.index = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(tp->vars.iss, second_reply);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(first, tp->vars.iss, "two four-tuples drew one ISS");
}

// Without a generator of the ISS, a SYN to a listener opens no connection and gets no SYN,ACK.
void test_a_passive_open_without_an_iss_generator_is_dropped(void)
{
    (void)listen_on(5001u);
    IDEMIP_DISPATCH_IO(work_a)->bind_args.tcp.isn = EMBED_NULL;
    Dispatch.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_UNBOUND, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_TCP) == 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
}

// A generator with no key draws no ISS, so a SYN to a listener opens no connection and gets no
// SYN,ACK.
void test_a_passive_open_with_an_unseeded_iss_generator_is_dropped(void)
{
    (void)listen_on(5001u);
    TcpIsn.reset(tcp_isn_mem);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_UNBOUND, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_TCP) == 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
}

// The connection a listener created is the one the next segment of that four-tuple finds.
void test_the_second_segment_finds_the_connection(void)
{
    (void)listen_on(5001u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    embed_u16 pcb = IDEMIP_DISPATCH_IO(work_a)->pcb;

    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);
}

// Brings one connection to ESTABLISHED and reports it, so the joins below start from a real TCB.
//
// RFC 9293 sec 3.3.1 has RCV.WND come from the receive buffer the user's OPEN supplied. The listener
// of listen_on supplies IDEMIP_TCP_WND, and the connection starts with it.
static embed_u16 establish(void)
{
    (void)listen_on(5001u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    embed_u16 pcb = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    embed_u32 iss = tp->vars.iss;
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    return pcb;
}

// RFC 9293 sec 3.10.7 splits arriving segments three ways by the state of the TCB they land on:
// "CLOSED STATE (i.e., TCB does not exist)", "LISTEN STATE", "SYN-SENT STATE", and then everything
// else. dispatch reads the state and calls the entry for it, and only the else arm had been driven -
// every case above reaches an ESTABLISHED connection or a listener.
// An active open: a TCB of its own, bound to the local half and connected to the remote one. sec 3.3.2
// starts it in CLOSED, and tcp_pcb only accepts the transitions sec 3.3.2 draws, so CLOSED is where it
// stays until the caller moves it to SYN-SENT - which is the one legal step from there.
static embed_u16 active_open(embed_u16 local_port, embed_u16 remote_port)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    // Static, because the TCP borrow keeps this address after the call returns.
    static embed_u8 local[IDEMIP_TCP_PCB_ADDR_BYTES];
    // Static, because the TCP borrow keeps this address after the call returns.
    static embed_u8 remote[IDEMIP_TCP_PCB_ADDR_BYTES];
    mmgr_buf_zero(local, EMBED_SIZEOF(local));
    mmgr_buf_zero(remote, EMBED_SIZEOF(remote));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = remote, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);

    tp->open_args.ip_version = 4u;
    TcpPcb.open(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    embed_u16 pcb = tp->index;

    tp->addr.bind.index = pcb;
    tp->addr.bind.ip = local;
    tp->addr.bind.port = local_port;
    tp->addr.bind.pin = 0u;
    TcpPcb.bind(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);

    tp->addr.connect.index = pcb;
    tp->addr.connect.ip = remote;
    tp->addr.connect.port = remote_port;
    tp->addr.connect.pin = 0u;
    TcpPcb.connect(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return pcb;
}

static void to_syn_sent(embed_u16 pcb)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->state = IDEMIP_TCP_STATE_SYN_SENT;
    tp->pcb_args.index = pcb;
    TcpPcb.store(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, tp->status, "sec 3.3.2 allows CLOSED to SYN-SENT");
}

// RFC 9293 sec 3.10.7.3 fourth, a simultaneous open: "form a SYN,ACK segment <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK> and
// send it." The acknowledgment of a batch is no SYN,ACK, and a peer that is still in SYN-SENT drops it.
void test_a_syn_in_syn_sent_draws_a_syn_ack_at_once(void)
{
    const embed_u16 pcb = active_open(5001u, 5000u);
    to_syn_sent(pcb);
    const embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_TRUE((io->tcp_act & IDEMIP_TCP_IN_ACT_ACK) != 0u);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_ACK_OWED) == 0u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, io->reply.flags);
    TEST_ASSERT_EQUAL_UINT32(101u, io->reply.ack);
}

// sec 3.10.7.3 SYN-SENT: the segment that finishes an active open. The TCB is the one establish()
// built, put back into SYN-SENT so the arriving SYN-ACK meets the entry sec 3.10.7.3 names.
void test_a_segment_for_a_pcb_in_syn_sent_takes_the_syn_sent_entry(void)
{
    embed_u16 pcb = active_open(5001u, 5000u);
    to_syn_sent(pcb);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 300u, iss + 1u, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "the segment did not reach the TCB it names");
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
}

// RFC 9293 sec 3.10.7.1 CLOSED: "If the state is CLOSED (i.e., TCB does not exist), then ... an incoming
// segment not containing a RST causes a RST to be sent in response." RFC 4022 tcpOutRsts counts the
// reset this build emits itself, and this is the path that emits one.
void test_a_segment_for_a_pcb_in_closed_answers_with_a_reset(void)
{
    (void)active_open(5001u, 5000u); // opened, bound and connected, and still in sec 3.3.2's CLOSED
    const embed_u32 rsts = ctr(IDEMIP_STAT_TCP_OUT_RSTS);

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 400u, 900u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_UINT32_MESSAGE(rsts + 1u, ctr(IDEMIP_STAT_TCP_OUT_RSTS),
                                     "a segment to a CLOSED TCB is answered with a reset, and it is counted");
}

// --- RFC 4022 sec 3, the connections that end early ------------------------------------------------------------

// An active connection in @p state, one step of RFC 9293 sec 3.3.2 at a time, with one octet in flight. @return its
// index.
static embed_u16 connection_in(IdemIpTcpState state, embed_u16 remote_port)
{
    static const IdemIpTcpState before[] = {
        [IDEMIP_TCP_STATE_SYN_RECEIVED] = IDEMIP_TCP_STATE_SYN_SENT,
        [IDEMIP_TCP_STATE_ESTABLISHED] = IDEMIP_TCP_STATE_SYN_RECEIVED,
        [IDEMIP_TCP_STATE_FIN_WAIT_1] = IDEMIP_TCP_STATE_ESTABLISHED,
        [IDEMIP_TCP_STATE_FIN_WAIT_2] = IDEMIP_TCP_STATE_FIN_WAIT_1,
        [IDEMIP_TCP_STATE_CLOSE_WAIT] = IDEMIP_TCP_STATE_ESTABLISHED,
        [IDEMIP_TCP_STATE_CLOSING] = IDEMIP_TCP_STATE_FIN_WAIT_1,
        [IDEMIP_TCP_STATE_LAST_ACK] = IDEMIP_TCP_STATE_CLOSE_WAIT,
        [IDEMIP_TCP_STATE_TIME_WAIT] = IDEMIP_TCP_STATE_CLOSING,
    };
    IdemIpTcpState steps[IDEMIP_TCP_STATE_TIME_WAIT];
    embed_word count = 0u;
    for (IdemIpTcpState at = state; at != IDEMIP_TCP_STATE_SYN_SENT; at = before[at])
    {
        steps[count++] = at;
    }
    const embed_u16 pcb = active_open(5001u, remote_port);
    to_syn_sent(pcb);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    tp->vars.iss = 1000u;
    tp->vars.snd_una = 1000u;
    tp->vars.snd_nxt = 1001u;
    tp->vars.rcv_nxt = 300u;
    tp->vars.rcv_wnd = 4096u;
    TcpPcb.store(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    while (count != 0u)
    {
        tp->state = steps[--count];
        TcpPcb.store(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, tp->status, "sec 3.3.2 has no such step");
    }
    return pcb;
}

// RFC 4022 sec 3 tcpAttemptFails counts "a direct transition to the CLOSED state from either the SYN-SENT state or
// the SYN-RCVD state", and tcpEstabResets "a direct transition to the CLOSED state from either the ESTABLISHED state or
// the CLOSE-WAIT state". The reset of the peer makes the transition in each state, and the other states count nowhere.
void test_a_reset_counts_by_the_state_that_it_ends(void)
{
    static const struct
    {
        IdemIpTcpState state;
        embed_u32 fails;
        embed_u32 resets;
    } cases[] = {
        {IDEMIP_TCP_STATE_SYN_SENT, 1u, 0u},    {IDEMIP_TCP_STATE_SYN_RECEIVED, 1u, 0u},
        {IDEMIP_TCP_STATE_ESTABLISHED, 0u, 1u}, {IDEMIP_TCP_STATE_FIN_WAIT_1, 0u, 0u},
        {IDEMIP_TCP_STATE_FIN_WAIT_2, 0u, 0u},  {IDEMIP_TCP_STATE_CLOSE_WAIT, 0u, 1u},
        {IDEMIP_TCP_STATE_CLOSING, 0u, 0u},     {IDEMIP_TCP_STATE_LAST_ACK, 0u, 0u},
        {IDEMIP_TCP_STATE_TIME_WAIT, 0u, 0u},
    };
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const embed_u16 port = (embed_u16)(6000u + i);
        const embed_u16 pcb = connection_in(cases[i].state, port);
        const embed_u32 fails = ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS);
        const embed_u32 resets = ctr(IDEMIP_STAT_TCP_ESTAB_RESETS);
        const embed_word end = build_tcp4(g_frame, port, 5001u, 300u, 1001u, IDEMIP_TCP_RST | IDEMIP_TCP_ACK, 0u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        tp->pcb_args.index = pcb;
        TcpPcb.load(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_STATE_CLOSED, tp->state, "the reset did not end the connection");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(fails + cases[i].fails, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS), "tcpAttemptFails");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(resets + cases[i].resets, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS), "tcpEstabResets");
        tp->pcb_args.index = pcb;
        TcpPcb.close(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    }
}

// The second half of tcpAttemptFails: RFC 4022: "a direct transition to the LISTEN state from the SYN-RCVD state". A
// reset at RCV.NXT makes it, and so does a SYN in the window. A reset that draws the challenge of RFC 5961 sec 3.2 ends
// nothing.
void test_a_passive_connection_that_goes_back_to_listen_is_a_failed_attempt(void)
{
    listen_on(5001u);
    (void)half_open(5000u, 5001u);
    input(work_a, build_tcp4(g_frame, 5000u, 5001u, 102u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u), 0u,
          IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS), "a challenge ended the connection");
    input(work_a, build_tcp4(g_frame, 5000u, 5001u, 101u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u), 0u,
          IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_LISTEN) != 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
    (void)half_open(5002u, 5001u);
    input(work_a, build_tcp4(g_frame, 5002u, 5001u, 101u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u), 0u,
          IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_LISTEN) != 0u);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
}

// A connection that closes in order is no reset: the ACK of the FIN takes LAST-ACK to CLOSED.
void test_an_orderly_close_counts_no_reset(void)
{
    (void)connection_in(IDEMIP_TCP_STATE_LAST_ACK, 5000u);
    input(work_a, build_tcp4(g_frame, 5000u, 5001u, 300u, 1001u, IDEMIP_TCP_ACK, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_DELETE) != 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_ESTAB_RESETS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_TCP_ATTEMPT_FAILS));
}

// --- RFC 5925, the TCP Authentication Option ---------------------------------

#if IDEMIP_ENABLE_TCP_AO

#define AO_LOCAL_ID 0x21u
#define AO_REMOTE_ID 0x42u

// The parameters of the peer, for each segment that it signs.
static TcpPcbAo g_peer;
static embed_u32 g_peer_irs;

// One key at each end of the pair. The peer's is in a borrow of its own.
static void ao_keys(void)
{
    static const embed_u8 secret[] = {'k', 'e', 'y'};
    static embed_u8 local[4];
    static embed_u8 remote[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = remote, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);
    TcpAoIo *ao = IDEMIP_TCP_AO_IO(tcp_ao_mem);
    ao->key_args = (TcpAoKeyArgs){.key = secret,
                                  .key_len = EMBED_SIZEOF(secret),
                                  .remote_ip = remote,
                                  .remote_bits = 32u,
                                  .ip_version = 4u,
                                  .send_id = AO_LOCAL_ID,
                                  .recv_id = AO_REMOTE_ID};
    TcpAo.add(tcp_ao_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ao->status);
    ao = IDEMIP_TCP_AO_IO(tcp_ao_peer_mem);
    ao->key_args = (TcpAoKeyArgs){.key = secret,
                                  .key_len = EMBED_SIZEOF(secret),
                                  .remote_ip = local,
                                  .remote_bits = 32u,
                                  .ip_version = 4u,
                                  .send_id = AO_REMOTE_ID,
                                  .recv_id = AO_LOCAL_ID};
    TcpAo.add(tcp_ao_peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ao->status);
    g_peer = (TcpPcbAo){.on = EMBED_TRUE, .send_id = AO_REMOTE_ID, .recv_id = AO_LOCAL_ID};
    g_peer_irs = 0u;
}

// A segment of the peer with the option, signed with the ISN 100 that its SYN has.
static embed_word build_ao4(embed_u32 seq, embed_u32 ack, embed_u8 flags, embed_word data_len)
{
    static embed_u8 local[4];
    static embed_u8 remote[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = remote, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);
    const embed_word end = build_tcp4(g_frame, 5000u, 5001u, seq, ack, flags, IDEMIP_TCP_OPT_AO_LEN + data_len);
    embed_u8 *seg = g_frame + end - (IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_AO_LEN + data_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(((embed_u16)(IDEMIP_TCP_DOFF_MIN + 4u) << IDEMIP_TCP_DOFF_SHIFT) | flags),
               .width = MMGR_ENDIAN_16);
    seg[IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_AO;
    seg[IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_OPT_AO_LEN;
    TcpAoIo *ao = IDEMIP_TCP_AO_IO(tcp_ao_peer_mem);
    ao->seg_args = (TcpAoSegArgs){.seg = seg,
                                  .state = &g_peer,
                                  .local_ip = remote,
                                  .remote_ip = local,
                                  .len = IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OPT_AO_LEN + data_len,
                                  .iss = 100u,
                                  .irs = g_peer_irs,
                                  .ip_version = 4u};
    TcpAo.sign(tcp_ao_peer_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ao->status);
    return end;
}

// The segment in g_frame is dropped with nothing sent, and the TCB stays as it was.
static void expect_an_ao_drop(embed_word end)
{
    const embed_u32 errs = ctr(IDEMIP_STAT_TCP_IN_ERRS);
    const embed_u32 rsts = ctr(IDEMIP_STAT_TCP_OUT_RSTS);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_TCP_AO, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_TCP,
                                     "sec 7.5 has the segment discarded silently");
    TEST_ASSERT_EQUAL_UINT32(errs + 1u, ctr(IDEMIP_STAT_TCP_IN_ERRS));
    TEST_ASSERT_EQUAL_UINT32(rsts, ctr(IDEMIP_STAT_TCP_OUT_RSTS));
}

static void ao_load(embed_u16 pcb)
{
    IDEMIP_TCP_PCB_IO(tcp_pcb_mem)->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(tcp_pcb_mem)->status);
}

// A passive OPEN with a key: the SYN, the ACK and the data each have a MAC, and the TCB holds the parameters. A reset
// or data without a MAC does nothing, which is what the option is for.
//
// RFC 5925 sec 7.3: "All TCP segments MUST be checked against the set of MKTs for matching TCP connection identifiers."
// RFC 5925 sec 7.3: "TCP segments whose TCP-AO does not validate MUST be silently discarded."
// RFC 5925 sec 7.5: "TCP-AO MUST be the first TCP option processed on incoming segments,"
void test_a_connection_with_the_option_takes_signed_segments_alone(void)
{
    const TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    ao_keys();
    listen_on(5001u);
    input(work_a, build_ao4(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_FALSE_MESSAGE(io->reply_ao.on, "the TCB has the parameters of its SYN,ACK");
    const embed_u16 pcb = io->pcb;
    ao_load(pcb);
    TEST_ASSERT_TRUE(tp->ctl.ao.on);
    TEST_ASSERT_EQUAL_UINT8(AO_LOCAL_ID, tp->ctl.ao.send_id);
    TEST_ASSERT_EQUAL_UINT8(AO_REMOTE_ID, tp->ctl.ao.recv_id);
    TEST_ASSERT_EQUAL_UINT32(100u, tp->ctl.ao.rcv_seq);
    g_peer_irs = tp->vars.iss;

    expect_an_ao_drop(build_tcp4(g_frame, 5000u, 5001u, 101u, g_peer_irs + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u));
    ao_load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tp->state);
    input(work_a, build_ao4(101u, g_peer_irs + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    ao_load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);

    expect_an_ao_drop(build_tcp4(g_frame, 5000u, 5001u, 101u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u));
    expect_an_ao_drop(build_tcp4(g_frame, 5000u, 5001u, 101u, g_peer_irs + 1u, (embed_u8)IDEMIP_TCP_ACK, 4u));
    ao_load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);
    TEST_ASSERT_EQUAL_UINT32(101u, tp->vars.rcv_nxt);

    input(work_a, build_ao4(101u, g_peer_irs + 1u, (embed_u8)IDEMIP_TCP_ACK, 4u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT16(4u, io->text_len);
    TEST_ASSERT_EQUAL_HEX8(0x5Au, g_frame[io->text_off]);
    input(work_a, build_ao4(105u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_RESET) != 0u, "a signed reset did not reset");
}

// sec 7.5: "TCP-AO checks MUST be performed for all incoming SYNs to avoid accepting SYNs lacking TCP-AO where
// required."
void test_a_syn_without_the_option_a_key_asks_for_is_dropped(void)
{
    ao_keys();
    listen_on(5001u);
    const embed_u32 opens = ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS);
    expect_an_ao_drop(build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u));
    TEST_ASSERT_EQUAL_UINT32(opens, ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS));
}

// A SYN,ACK with a SYN cookie has no TCB for its parameters, so the dispatch gives them. The ACK opens the TCB with
// them.
void test_a_cookie_keeps_the_option_of_its_connection(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    ao_keys();
    listen_on(5001u);
    fill_the_table();
    input(work_a, build_ao4(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    g_peer_irs = expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TEST_ASSERT_TRUE(io->reply_ao.on);
    TEST_ASSERT_EQUAL_UINT8(AO_LOCAL_ID, io->reply_ao.send_id);
    TEST_ASSERT_EQUAL_UINT8(AO_REMOTE_ID, io->reply_ao.recv_id);

    tp->pcb_args.index = 0u;
    TcpPcb.close(tcp_pcb_mem);
    input(work_a, build_ao4(101u, g_peer_irs + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_FALSE(io->reply_ao.on);
    ao_load(io->pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);
    TEST_ASSERT_TRUE(tp->ctl.ao.on);
    TEST_ASSERT_EQUAL_UINT32(g_peer_irs, tp->ctl.ao.snd_seq);
    TEST_ASSERT_EQUAL_UINT32(101u, tp->ctl.ao.rcv_seq);
}

// sec 5.2: "If the ISN pair is not known, e.g., when sending a reset (RST) after a reboot, the segment should be sent
// without authentication". No socket is on the port, so the host has no ISN for the pair.
void test_a_reset_with_no_connection_goes_without_the_option(void)
{
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    ao_keys();
    input(work_a, build_ao4(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((io->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_FALSE(io->reply_ao.on);
}

// An active OPEN: the SYN,ACK brings the ISN of the peer, and its MAC has both.
void test_an_active_open_with_the_option_takes_a_signed_syn_ack(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    ao_keys();
    const embed_u16 pcb = active_open(5001u, 5000u);
    to_syn_sent(pcb);
    ao_load(pcb);
    TcpAoIo *ao = IDEMIP_TCP_AO_IO(tcp_ao_mem);
    ao->conn_args = (TcpAoConnArgs){.state = &tp->ctl.ao,
                                    .local_ip = tp->info.local_ip,
                                    .remote_ip = tp->info.remote_ip,
                                    .local_port = 5001u,
                                    .remote_port = 5000u,
                                    .ip_version = 4u};
    TcpAo.open(tcp_ao_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ao->status);
    TEST_ASSERT_TRUE(tp->ctl.ao.on);
    tp->vars.iss = 700u;
    tp->vars.snd_una = 700u;
    tp->vars.snd_nxt = 701u;
    tp->pcb_args.index = pcb;
    TcpPcb.store(tcp_pcb_mem);
    g_peer_irs = 700u;

    const embed_u8 flags = (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK);
    expect_an_ao_drop(build_tcp4(g_frame, 5000u, 5001u, 100u, 701u, flags, 0u));
    input(work_a, build_ao4(100u, 701u, flags, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    ao_load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tp->state);
    TEST_ASSERT_EQUAL_UINT32(100u, tp->ctl.ao.rcv_seq);
}

// Without the keys no segment is checked. A connection that has the option then gets nothing, signed or not.
void test_without_the_keys_a_connection_with_the_option_takes_nothing(void)
{
    ao_keys();
    listen_on(5001u);
    input(work_a, build_ao4(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u16 pcb = IDEMIP_DISPATCH_IO(work_a)->pcb;
    ao_load(pcb);
    g_peer_irs = IDEMIP_TCP_PCB_IO(tcp_pcb_mem)->vars.iss;
    IDEMIP_DISPATCH_IO(work_a)->bind_args.tcp.ao = EMBED_NULL;
    Dispatch.bind(work_a);
    expect_an_ao_drop(build_ao4(101u, g_peer_irs + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u));

    // A SYN from another port starts a connection without the option, and the rest of it comes without a check.
    embed_word end = build_tcp4(g_frame, 5002u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    ao_load(IDEMIP_DISPATCH_IO(work_a)->pcb);
    TEST_ASSERT_FALSE(IDEMIP_TCP_PCB_IO(tcp_pcb_mem)->ctl.ao.on);
    end = build_tcp4(g_frame, 5002u, 5001u, 101u, IDEMIP_TCP_PCB_IO(tcp_pcb_mem)->vars.iss + 1u,
                     (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);
}

#endif // IDEMIP_ENABLE_TCP_AO

// JOIN 3, RFC 9293 sec 3.10.7.4 (MUST-58): the acknowledgment a segment earns is recorded rather than
// reported, so a batch of segments does not put one acknowledgment each on the wire. The first segment
// of in-order data waits for the sec 3.8.6.3 delayed ACK, and the second earns the acknowledgment.
void test_an_ordinary_acknowledgment_is_aggregated_and_not_reported(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH), 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_DELACK) != 0u,
                             "the first segment did not wait for the delayed ACK");
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_ACK_OWED) == 0u);

    end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH), 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_ACK_OWED) != 0u,
                             "the second segment did not earn the acknowledgment");
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_ACK) == 0u,
                             "an ordinary acknowledgment was reported per segment rather than aggregated");
}

// (MUST-59) "it MUST process them all before sending any ACK segments": two segments earn one
// acknowledgment, and that one carries the RCV.NXT the second left behind.
void test_two_segments_earn_one_acknowledgment(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 rcv_nxt = tp->vars.rcv_nxt;
    TEST_ASSERT_EQUAL_UINT32(109u, rcv_nxt);

    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    Dispatch.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, io->until_ms, "the acknowledgment is due");
    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(pcb, io->pcb);
    TEST_ASSERT_EQUAL_UINT32(rcv_nxt, io->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_ACK, io->reply.flags);

    // One per connection per batch: the second call has nothing left to take.
    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    Dispatch.wait(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, io->until_ms);
}

// RFC 3168 sec 5: the ECN field is the two low-order bits of the IPv4 TOS octet. This writes it into
// the datagram that build_tcp4 left in g_frame, with the header checksum again.
static void set_ecn4(embed_u8 ecn)
{
    embed_u8 *const ip = g_frame + IDEMIP_ETH_OFF_PAYLOAD;
    idemip_ip4_set_tos(ip, ecn);
    idemip_ip4_recksum(ip);
}

// RFC 3168 sec 6.1.1: a listener whose passive OPEN takes part answers an ECN-setup SYN with an
// ECN-setup SYN-ACK. Sec 6.1.3: after a CE data packet, the receiver sets ECE "in all the ACK packets
// it sends", and the acknowledgment of the batch is one of them.
void test_an_ecn_listener_answers_with_ecn_and_echoes_ce_from_the_ipv4_tos_octet(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    tp->listen_args.ecn = EMBED_TRUE;
    (void)listen_on(5001u);
    tp->listen_args.ecn = EMBED_FALSE;

    embed_word end =
        build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR), 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), io->reply.flags);
    const embed_u16 pcb = io->pcb;
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_TRUE((tp->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u);
    const embed_u32 iss = tp->vars.iss;

    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 4u);
    set_ecn4((embed_u8)IDEMIP_ECN_CE);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 4u);
    set_ecn4((embed_u8)IDEMIP_ECN_ECT0);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_TRUE_MESSAGE((tp->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) != 0u, "the CE mark of the TOS octet was lost");

    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), io->reply.flags);
}

// A listener whose passive OPEN does not take part sends no ECN-setup SYN-ACK. Sec 6.1.1: "Otherwise,
// it MUST NOT send an ECN-setup SYN-ACK packet."
void test_a_listener_without_ecn_answers_an_ecn_setup_syn_with_a_plain_syn_ack(void)
{
    (void)listen_on(5001u);
    embed_word end =
        build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR), 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), IDEMIP_DISPATCH_IO(work_a)->reply.flags);
}

// The third segment waits for the sec 3.8.6.3 delayed ACK, but the acknowledgment of the batch carries
// the RCV.NXT past it. So after the flush no delayed acknowledgment waits, and Last.ACK.sent of RFC
// 7323 sec 4.3 is that RCV.NXT.
void test_the_acknowledgment_of_the_batch_carries_the_delayed_acknowledgment_too(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    for (embed_u32 seq = 101u; seq < 113u; seq += 4u)
    {
        embed_word end = build_tcp4(g_frame, 5000u, 5001u, seq, iss + 1u, IDEMIP_TCP_ACK, 4u);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    }
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_DELACK) != 0u,
                             "the third segment did not wait for the delayed ACK");
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT8(1u, tp->ctl.ack_segs);

    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(113u, IDEMIP_DISPATCH_IO(work_a)->reply.ack);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, tp->ctl.ack_segs, "a delayed acknowledgment still waits after the flush");
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, tp->ctl.ack_deadline);
    TEST_ASSERT_EQUAL_UINT32(113u, tp->ctl.last_ack_sent);
}

// MUST-59 aggregates an acknowledgment and takes it on a later call, so between the segment that
// earned one and the call that sends it the connection can go: RFC 9293 sec 3.10.4 CLOSE deletes the
// TCB, and sec 3.10.7.4 deletes it on a reset. The row is left owing an acknowledgment for a
// connection that no longer exists, and the flush passes over it rather than answering from a control
// block that has been reused. Nothing is owed after that, which is BUSY.
void test_an_acknowledgment_owed_by_a_connection_that_closed_is_not_sent(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    // Two segments of four octets. The second earns the acknowledgment MUST-58 aggregates.
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_ACK_OWED) != 0u,
                             "the segment earned no acknowledgment, so there is nothing to leave owed");

    tp->pcb_args.index = pcb;
    TcpPcb.close(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);

    Dispatch.tcp_ack(work_a);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status,
                                  "an acknowledgment was formed for a connection that no longer exists");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, io->reply.flags, "a segment was formed with nothing to form it from");

    // And the row was cleared on the way past, so a second call finds nothing either.
    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
}

// The same gap on the other join. A held segment waits for RCV.NXT to reach it, and the connection
// holding it can be deleted first - sec 3.10.7.4 of a reset in a synchronized state: "Enter the
// CLOSED state, delete the TCB, and return." A delivery asked for against a control block that is no
// longer in use reports ERR rather than reading the entry as though it were still a connection.
void test_a_delivery_asked_for_against_a_closed_connection_is_refused(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.close(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);

    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DISPATCH_IO(work_a)->status,
                                  "a held segment was delivered against a connection that was deleted");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// RFC 7323 sec 2.3: the window of a segment has the shift of its connection. The user hears of each octet that the
// segment acknowledged.
void test_a_segment_has_the_window_shift_of_its_connection(void)
{
    const embed_u16 pcb = establish();
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    const embed_u32 una = tp->vars.snd_una;
    tp->vars.snd_nxt = una + 10u;
    tp->ctl.snd_scale = 3u;
    TcpPcb.store(tcp_pcb_mem);
    const embed_word end = build_tcp4(g_frame, 5000u, 5001u, 101u, una + 10u, IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(10u, IDEMIP_DISPATCH_IO(work_a)->acked);
    TEST_ASSERT_EQUAL_UINT8(3u, IDEMIP_TCP_IN_IO(tcp_in_mem)->parse_args.snd_scale);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_WND << 3, tp->vars.snd_wnd);
}

// Nothing owed is BUSY, not ERR: a segment on a later tick makes the same call succeed.
void test_an_ack_flush_with_nothing_owed_is_busy(void)
{
    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DISPATCH_IO(work_a)->status);
}

// JOIN 1, RFC 9293 sec 3.10.7.4 (SHLD-31): "Segments with higher beginning sequence numbers SHOULD be
// held for later processing." Held is pinned and queued, so a segment ahead of RCV.NXT reaches the
// out-of-order queue instead of being dropped.
void test_a_segment_ahead_of_the_window_is_held(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    // Sequence 105 with RCV.NXT at 101 leaves a four-octet gap in front of it.
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, 3u);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_HOLD) != 0u,
                             "a segment above RCV.NXT was not reported as one to hold");

    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_NOT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, tp->info.ooseq,
                                         "nothing joined tcp_in's hold to the out-of-order queue");
    tp->held.args.index = tp->info.ooseq;
    TcpOos.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_UINT32(105u, tp->held.info.seq);
    TEST_ASSERT_EQUAL_UINT16(4u, tp->held.info.len);
    TEST_ASSERT_EQUAL_UINT16(3u, tp->held.info.desc);
}

// SHLD-31's hold is a SHOULD, and holding is pinning the descriptor the segment lies in. A caller that
// names no descriptor has handed over octets that are already its own to reuse, so there is nothing to
// pin and nothing to hold: the segment is dropped and the sender's retransmission recovers it, which
// is what a SHOULD leaves open.
void test_a_segment_ahead_of_the_window_with_no_descriptor_is_not_held(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_HOLD) != 0u,
                             "the segment is still one tcp_in asks to hold");
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_PINNED) == 0u,
                             "a descriptor that was never named cannot have been pinned");
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, tp->info.ooseq,
                                     "a segment with no descriptor was queued anyway");
}

// The same, for a segment that came in fragments. The whole of it is in the borrow of dispatch, where the next datagram
// writes over it, so the queue does not take it.
void test_a_segment_in_fragments_ahead_of_the_window_is_not_held(void)
{
    static embed_u8 parts[2][128];
    const embed_u16 pcb = establish();
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    const embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, tp->vars.iss + 1u, IDEMIP_TCP_ACK, 4u);
    const embed_word at = IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT(at + 24u, end);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_u16 i = 0u; i < 2u; i++)
    {
        const embed_word len = (i == 0u) ? 16u : 8u;
        (void)build_eth(parts[i], g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        (void)build_ip4(parts[i], IDEMIP_ETH_HDR_LEN, IDEMIP_IP4_PROTO_TCP, REMOTE_IP4, LOCAL_IP4, len,
                        (i == 0u) ? IDEMIP_IP4_FLAG_MF : 2u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = parts[i] + at, .src = g_frame + at + (embed_word)i * 16u,
                   .bytes = len);
        input_at(parts[i], at + len, (embed_u16)(3u + i));
    }
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u);
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_HOLD) != 0u, "the segment did not reach its connection");
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, tp->info.ooseq, "the queue has octets that go away");
}

// The queue is IDEMIP_TCP_OOSEQ_SEGS deep and sec 3.10.7.4's hold is a SHOULD, so the segment that
// finds it full is dropped and its descriptor goes back to the ring rather than staying pinned for a
// row that does not exist.
void test_a_segment_ahead_of_a_full_out_of_order_queue_is_dropped(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    // Four segments, each above RCV.NXT and each in its own descriptor, fill the queue.
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u + (embed_u32)(i * 8u), iss + 1u, IDEMIP_TCP_ACK, 4u);
        input(work_a, end, 0u, (embed_u16)(3u + i));
        TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                                 "a segment the queue had room for was not held");
    }

    const embed_u32 past_end = 105u + (embed_u32)(IDEMIP_TCP_OOSEQ_SEGS * 8u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, past_end, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, (embed_u16)(3u + IDEMIP_TCP_OOSEQ_SEGS));
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) == 0u,
                             "a segment the queue had no room for was left holding a descriptor");
}

// JOIN 2: nothing re-delivers a held segment until RCV.NXT reaches it, and BUSY is what says so.
void test_a_held_segment_waits_until_rcv_nxt_reaches_it(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, 3u);

    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_DISPATCH_IO(work_a)->status,
                                  "a held segment was delivered while the gap in front of it was open");
}

// JOIN 2: once the gap is filled, the held segment is delivered and RCV.NXT advances over it.
void test_a_held_segment_is_redelivered_once_the_gap_is_filled(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    // The segment at 105 is held; the one at 101 fills the gap and takes RCV.NXT to 105.
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, 3u);
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(105u, tp->vars.rcv_nxt);

    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT32(105u, io->text_seq);
    TEST_ASSERT_EQUAL_UINT16(4u, io->text_len);
    TEST_ASSERT_EQUAL_UINT16(3u, io->desc);

    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(109u, tp->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, tp->info.ooseq);

    // The queue is empty now, so the next call has nothing to re-deliver.
    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_DISPATCH_IO(work_a)->status);
}

// A re-delivery advances the window, so it owes the aggregate acknowledgment the same way an
// in-order segment does.
void test_a_redelivery_owes_the_aggregate_acknowledgment(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, 3u);
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    // Take the acknowledgment the two arriving segments owed, so what is left is the re-delivery's.
    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);

    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_ACK_OWED) != 0u);

    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(109u, IDEMIP_DISPATCH_IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT32(iss + 1u, IDEMIP_DISPATCH_IO(work_a)->reply.seq);
}

// build_tcp4 writes three headers in front of the text of a segment: Ethernet, IPv4 with no options,
// and TCP with no options.
#define TEXT_AT (IDEMIP_ETH_HDR_LEN + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + IDEMIP_TCP_HDR_LEN)

// DispatchIo::text_off counts from the frame. The text of an in-order segment starts behind the three
// headers. RFC 9293 sec 3.10.7.4 processes only the new part of a straddle. The first octet thus moves
// on past the octets that RCV.NXT passed.
void test_the_text_of_a_delivery_is_named_from_the_frame(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT16(TEXT_AT, io->text_off);
    TEST_ASSERT_EQUAL_UINT16(4u, io->text_len);

    // RCV.NXT is 105. The first two octets of a segment at 103 are thus old.
    end = build_tcp4(g_frame, 5000u, 5001u, 103u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_UINT16(TEXT_AT + 2u, io->text_off);
    TEST_ASSERT_EQUAL_UINT16(2u, io->text_len);
}

// A redelivery gives the offset of its text from the frame, as an in-order delivery does. It takes its
// octets out of RCV.WND. RFC 9293 sec 3.10.7.4 does not let the sum of RCV.NXT and RCV.WND go down, and
// the delivery does not let it go up.
void test_a_redelivery_names_its_text_from_the_frame_and_spends_the_window(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;
    const embed_u32 right_edge = tp->vars.rcv_nxt + tp->vars.rcv_wnd;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, 3u);
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(TEXT_AT, io->text_off);
    TEST_ASSERT_EQUAL_UINT16(4u, io->text_len);

    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(109u, tp->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(right_edge, tp->vars.rcv_nxt + tp->vars.rcv_wnd,
                                     "a redelivery moved the right edge of the receive window");
}

// A segment in the out-of-order queue can reach past the window that remains when RCV.NXT gets to it.
// The delivery takes only what the window holds, and the sender sends the rest again.
void test_a_redelivery_takes_no_more_than_the_window(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, 3u);
    // The window keeps six octets: four for the gap and two for the queued segment.
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    tp->vars.rcv_wnd = 6u;
    tp->pcb_args.index = pcb;
    TcpPcb.store(tcp_pcb_mem);
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(2u, io->text_len);

    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(107u, tp->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(0u, tp->vars.rcv_wnd);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, tp->info.ooseq);
}

// A buffer that the receive path has gives back the pin of its own descriptor: one that the reassembler refuses at
// once, and one of a held segment at the call after its delivery.
void test_a_buffer_gives_back_the_pin_of_its_own_descriptor(void)
{
    static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 rx[(embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
    static EMBED_ALIGN(IDEMIP_CACHE_LINE_BYTES) embed_u8 tx[(embed_word)IDEMIP_TX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
    static embed_u8 *dma;
    idemip_test_borrow(&dma, IDEMIP_DMA_BORROW, idemip_owner_dma);
    DmaIo *const di = IDEMIP_DMA_IO(dma);
    idemip_fake_phy_attach(&g_idemip_fake_phy[0], rx, tx, g_local_mac);
    Dma.clear(dma);
    di->bind_args = (DmaBindArgs){.drv = &idemip_fake_phy_drv_0, .rx_base = rx, .tx_base = tx};
    Dma.bind(dma);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
    for (embed_u8 i = 0u; i < 4u; i++)
    {
        TEST_ASSERT_TRUE(idemip_fake_phy_feed(&g_idemip_fake_phy[0], g_frame, 60u));
        idemip_fake_phy_poll(&g_idemip_fake_phy[0]);
        Dma.rx_take(dma);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, di->status);
        TEST_ASSERT_EQUAL_UINT8(i, di->index);
    }
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    io->if_args = (DispatchIfArgs){.dma = dma, .index = 0u};
    Dispatch.if_bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    // The second fragment goes past the end that the first one fixed.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 1u);
    input(work_a, off + 8u, 0u, 1u);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 2u | IDEMIP_IP4_FLAG_MF);
    input(work_a, off + 8u, 0u, 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_REASS, io->drop);
    TEST_ASSERT_EQUAL_UINT8(3u, di->desc_args.index);
    Dma.pinned(dma);
    TEST_ASSERT_EQUAL_UINT16(1u, di->pinned);

    const embed_u16 pcb = establish();
    const TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    const embed_u32 ack = tp->vars.snd_nxt;
    input(work_a, build_tcp4(g_frame, 5000u, 5001u, 105u, ack, IDEMIP_TCP_ACK, 4u), 0u, 2u);
    Dma.pinned(dma);
    TEST_ASSERT_EQUAL_UINT16(2u, di->pinned);
    input(work_a, build_tcp4(g_frame, 5000u, 5001u, 101u, ack, IDEMIP_TCP_ACK, 4u), 0u, IDEMIP_DISPATCH_DESC_NONE);
    io->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    Dma.pinned(dma);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(2u, di->pinned, "the user has the octets of the delivery until the next call");
    io->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    TEST_ASSERT_EQUAL_UINT8(2u, di->desc_args.index);
    Dma.pinned(dma);
    TEST_ASSERT_EQUAL_UINT16(1u, di->pinned);
}

void test_tcp_deliver_refuses_a_pcb_past_the_table(void)
{
    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = (embed_u16)IDEMIP_TCP_PCBS;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(work_a)->status);
}

// A segment shorter than the RFC 9293 sec 3.1 header is a malformed frame, and tcpInErrs counts it.
void test_a_short_tcp_segment_is_an_error(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_TCP, REMOTE_IP4, LOCAL_IP4, 12u, 0u);
    input(work_a, off + 12u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_IN_ERRS));
}

// RFC 5961 sec 4.2: a SYN arriving on an established connection makes the receiver "send an ACK
// (also referred to as challenge ACK)". That answer belongs to that one segment, so it is NOT the
// aggregate of RFC 9293 sec 3.10.7.4 MUST-58 and must reach the caller on the call that earned it.
void test_a_challenge_acknowledgment_is_not_aggregated(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    // Drain what the handshake owed, so what is left is this segment's own answer.
    Dispatch.tcp_ack(work_a);

    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_CHALLENGE) != 0u,
                             "RFC 5961 sec 4.2's challenge was not reported for a SYN in the window");
    TEST_ASSERT_TRUE_MESSAGE((io->tcp_act & IDEMIP_TCP_IN_ACT_ACK) != 0u,
                             "a challenge acknowledgment was aggregated away");
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_ACK_OWED) == 0u);
}

// --- RFC 7413 TCP Fast Open --------------------------------------------------

#if IDEMIP_ENABLE_TCP_FASTOPEN

// The octets of the options in each frame below, with a NOP pad to a word.
#define FO_OPTS_MAX 20u

// A segment from @p sport to port 5001 with @p opts_len octets of options and @p data_len octets of data.
// @return the end of the frame.
static embed_word build_tcp4_opts(embed_u16 sport, embed_u32 seq, embed_u32 ack, embed_u8 flags, const embed_u8 *opts,
                                  embed_u8 opts_len, embed_word data_len)
{
    const embed_word end = build_tcp4(g_frame, sport, 5001u, seq, ack, flags, (embed_word)opts_len + data_len);
    embed_u8 *seg = g_frame + end - IDEMIP_TCP_HDR_LEN - opts_len - data_len;
    // Explicit cast narrows the words of the header, at most 10 for FO_OPTS_MAX octets of options.
    const embed_u16 doff = (embed_u16)(IDEMIP_TCP_DOFF_MIN + (opts_len >> 2));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)((doff << IDEMIP_TCP_DOFF_SHIFT) | flags), .width = MMGR_ENDIAN_16);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = seg + IDEMIP_TCP_HDR_LEN, .at = opts, .size = opts_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, (embed_word)(IDEMIP_TCP_HDR_LEN + opts_len + data_len), REMOTE_IP4,
                                               LOCAL_IP4),
               .width = MMGR_ENDIAN_16);
    return end;
}

// The options of a SYN that carries a Fast Open option with @p cookie_len octets of @p cookie.
// @return the octets of the options, a whole number of words.
static embed_u8 fo_opts(embed_u8 *opts, const embed_u8 *cookie, embed_u8 cookie_len)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = opts, .val = (int)IDEMIP_TCP_OPT_NOP, .bytes = FO_OPTS_MAX);
    opts[0] = (embed_u8)IDEMIP_TCP_OPT_FASTOPEN;
    // Explicit cast narrows the length of the option, at most 18.
    opts[1] = (embed_u8)(IDEMIP_TCP_OPT_LEN_MIN + cookie_len);
    if (cookie_len != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = opts + 2u, .at = cookie, .size = cookie_len);
    }
    // Explicit cast narrows the octets of the options, at most FO_OPTS_MAX.
    return (embed_u8)((IDEMIP_TCP_OPT_LEN_MIN + cookie_len + 3u) & ~3u);
}

// A listener on 5001 with the FastOpenEnabled flag on, and room for every TCB of the build.
static embed_u16 fo_listen(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->listen_args.fastopen = EMBED_TRUE;
    const embed_u16 listener = listen_with_backlog(5001u, (embed_u8)IDEMIP_TCP_PCBS);
    tp->listen_args.fastopen = EMBED_FALSE;
    return listener;
}

// The cookie the listener gives a cookie request from @p sport, in @p cookie. The TCB of the request goes back.
// @return the length of the cookie.
static embed_u8 fo_cookie(embed_u16 sport, embed_u8 *cookie)
{
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 opts_len = fo_opts(opts, EMBED_NULL, 0u);
    const embed_word end = build_tcp4_opts(sport, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, opts, opts_len, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, io->fastopen_len, "a request got no cookie");
    EMBED_CALL(proxim.read, ProximusCfg, .dst = cookie, .at = io->fastopen_cookie, .size = io->fastopen_len);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = io->pcb;
    TcpPcb.close(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return io->fastopen_len;
}

// A SYN from @p sport with @p cookie_len octets of @p cookie and five octets of data.
static void fo_syn(embed_u16 sport, const embed_u8 *cookie, embed_u8 cookie_len)
{
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 opts_len = fo_opts(opts, cookie, cookie_len);
    const embed_word end = build_tcp4_opts(sport, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, opts, opts_len, 5u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
}

// The ctl flags of the TCB at @p pcb.
static embed_u16 fo_flags(embed_u16 pcb)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return tp->ctl.flags;
}

// RFC 7413 sec 3: "The server generates a cookie and sends it through the Fast Open option of a SYN-ACK packet", and
// sec 4.2.2 step 5 acknowledges "only the SYN sequence" of a SYN that did not fast open.
void test_a_fast_open_listener_answers_a_cookie_request_with_a_cookie(void)
{
    (void)fo_listen();
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    (void)fo_cookie(5000u, cookie);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_UINT32(101u, io->reply.ack);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
}

// RFC 7413 sec 4.2.2 steps 4 and 5: a valid cookie sets the FastOpened flag, the data goes to the application, and
// "the packet acknowledges the SYN and data sequence". No new cookie goes back for a cookie that checked.
void test_a_valid_cookie_delivers_the_data_of_the_syn_and_acknowledges_it(void)
{
    (void)fo_listen();
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    const embed_u8 len = fo_cookie(5000u, cookie);
    fo_syn(5002u, cookie, len);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(106u, io->reply.ack, "the SYN,ACK does not acknowledge the data of the SYN");
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u, "the data of the SYN never went up");
    TEST_ASSERT_EQUAL_UINT32(101u, io->text_seq);
    TEST_ASSERT_EQUAL_UINT16(5u, io->text_len);
    TEST_ASSERT_EQUAL_UINT16(
        IDEMIP_ETH_OFF_PAYLOAD + IDEMIP_IP4_HDR_BYTES(IDEMIP_IP4_IHL_MIN) + IDEMIP_TCP_HDR_LEN + 12u, io->text_off);
    TEST_ASSERT_EQUAL_HEX8(0x5Au, g_frame[io->text_off]);
    TEST_ASSERT_EQUAL_UINT8(0u, io->fastopen_len);
    const embed_u16 pcb = io->pcb;
    TEST_ASSERT_TRUE((fo_flags(pcb) & IDEMIP_TCP_CTL_FASTOPEN) != 0u);
    const TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(106u, tp->vars.rcv_nxt);
}

// RFC 7413 sec 3: "Otherwise, the server drops the data and sends a SYN-ACK acknowledging only the SYN sequence
// number." Sec 4.1.2 then gives the SYN-ACK a new cookie: "if the incoming cookie fails the check, a valid cookie is
// readily available to be sent to the client."
void test_an_invalid_cookie_gets_a_new_cookie_and_its_data_is_not_taken(void)
{
    (void)fo_listen();
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    const embed_u8 len = fo_cookie(5000u, cookie);
    embed_u8 wrong[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = wrong, .at = cookie, .size = len);
    wrong[0] = (embed_u8)(wrong[0] ^ 1u);
    fo_syn(5002u, wrong, len);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT32(101u, io->reply.ack);
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u, "the data of a bad cookie went up");
    TEST_ASSERT_EQUAL_UINT8(len, io->fastopen_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cookie, io->fastopen_cookie, len);
    TEST_ASSERT_TRUE((fo_flags(io->pcb) & IDEMIP_TCP_CTL_FASTOPEN) == 0u);
}

// RFC 7413 sec 4.2: "When this flag is off, the server does not perform any TFO-related operations and MUST ignore all
// cookie options." A SYN,ACK and a segment with no SYN are not requests either.
void test_a_listener_with_fast_open_off_ignores_the_option(void)
{
    const embed_u16 listener = listen_with_backlog(5001u, (embed_u8)IDEMIP_TCP_PCBS);
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 opts_len = fo_opts(opts, EMBED_NULL, 0u);
    const embed_word end = build_tcp4_opts(5000u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, opts, opts_len, 5u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT8(0u, io->fastopen_len);
    TEST_ASSERT_EQUAL_UINT32(101u, io->reply.ack);
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);

    // The same option gets a cookie from a listener that has the flag on.
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = listener;
    TcpPcb.unlisten(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    (void)fo_listen();
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_FASTOPEN_COOKIE_BYTES, fo_cookie(5004u, cookie));
}

// A SYN with no Fast Open option, at a listener that takes Fast Open, gets no cookie.
void test_a_syn_without_the_option_gets_no_cookie(void)
{
    (void)fo_listen();
    const embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT8(0u, io->fastopen_len);
}

// A SYN,ACK at a listener is a bare acknowledgment, which sec 3.10.7.2 resets, and its option is no request.
void test_a_syn_ack_with_the_option_at_a_listener_gets_no_cookie(void)
{
    (void)fo_listen();
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 opts_len = fo_opts(opts, EMBED_NULL, 0u);
    const embed_word end =
        build_tcp4_opts(5000u, 100u, 7u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), opts, opts_len, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_TRUE((io->tcp_act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, io->fastopen_len);
}

// RFC 7413 sec 4.2: past the limit, "the server MUST disable TFO for all new connection requests until
// PendingFastOpenRequests drops below the system limit." The SYN then gets neither Fast Open nor a cookie.
void test_a_listener_at_its_pending_limit_takes_no_fast_open(void)
{
#if IDEMIP_TCP_FASTOPEN_PENDING_MAX >= IDEMIP_TCP_PCBS
    TEST_IGNORE_MESSAGE("IDEMIP_TCP_FASTOPEN_PENDING_MAX leaves no TCB for a SYN past the limit");
#else
    (void)fo_listen();
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    const embed_u8 len = fo_cookie(5000u, cookie);
    for (embed_u16 port = 0u; port < (embed_u16)IDEMIP_TCP_FASTOPEN_PENDING_MAX; port++)
    {
        fo_syn((embed_u16)(6000u + port), cookie, len);
        TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                                 "a valid cookie below the limit did not fast open");
    }
    fo_syn(7000u, cookie, len);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io->pcb_kind);
    TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u, "a SYN past the limit fast opened");
    TEST_ASSERT_EQUAL_UINT32(101u, io->reply.ack);
    TEST_ASSERT_EQUAL_UINT8(0u, io->fastopen_len);
#endif
}

// The SYN that finds no TCB gets a SYN,ACK whose ISS is a cookie of RFC 4987 sec 3.6, and that SYN,ACK carries no
// Fast Open cookie: the connection of a SYN cookie has no state to take the data of a later SYN. A SYN with a valid
// Fast Open cookie gets the same SYN,ACK, which acknowledges only the SYN, and its data does not go up.
void test_a_syn_cookie_reply_carries_no_fast_open_cookie(void)
{
    (void)fo_listen();
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    const embed_u8 len = fo_cookie(5000u, cookie);
    fill_the_table();
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 opts_len = fo_opts(opts, EMBED_NULL, 0u);
    const embed_word end = build_tcp4_opts(5000u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, opts, opts_len, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    (void)expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DISPATCH_IO(work_a)->fastopen_len);

    fo_syn(5002u, cookie, len);
    (void)expect_a_cookie(ctr(IDEMIP_STAT_TCP_PASSIVE_OPENS), ctr(IDEMIP_STAT_TCP_OUT_RSTS));
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u,
                             "the data of a SYN with no TCB went up");
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_DISPATCH_IO(work_a)->fastopen_len);
}

// An active open in SYN-SENT whose SYN sent @p data_len octets of data, with the FastOpen flag of @p fastopen.
// @return the ISS of the connection.
static embed_u32 fo_syn_sent(embed_u16 pcb, embed_u32 data_len, embed_bool fastopen)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    tp->state = IDEMIP_TCP_STATE_SYN_SENT;
    tp->vars.iss = 9000u;
    tp->vars.snd_una = 9000u;
    tp->vars.snd_nxt = 9001u + data_len;
    tp->ctl.flags = fastopen ? (embed_u16)IDEMIP_TCP_CTL_FASTOPEN : 0u;
    tp->pcb_args.index = pcb;
    TcpPcb.store(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return 9000u;
}

// The SYN-ACK from the server at port 5001 to the active open on 5000, with @p opts_len octets of options.
static void fo_syn_ack(embed_u32 ack, const embed_u8 *opts, embed_u8 opts_len)
{
    const embed_word end =
        build_tcp4_opts(5001u, 300u, ack, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), opts, opts_len, 0u);
    // The active open is on local port 5000, so the SYN-ACK goes there.
    EMBED_CALL(magna_extremitas.wr, EndianCfg,
               .dst = g_frame + end - opts_len - IDEMIP_TCP_HDR_LEN + IDEMIP_TCP_OFF_DST_PORT, .val = 5000u,
               .width = MMGR_ENDIAN_16);
    embed_u8 *seg = g_frame + end - opts_len - IDEMIP_TCP_HDR_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, IDEMIP_TCP_HDR_LEN + opts_len, REMOTE_IP4, LOCAL_IP4),
               .width = MMGR_ENDIAN_16);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
}

// The cache entry of the path to the server at 5001, read at @p now_ms.
static const TcpPcbFastOpenInfo *fo_cache(embed_u32 now_ms)
{
    // Static, because the operand block keeps these addresses.
    static embed_u8 local[IDEMIP_TCP_PCB_ADDR_BYTES];
    // Static, because the operand block keeps these addresses.
    static embed_u8 remote[IDEMIP_TCP_PCB_ADDR_BYTES];
    mmgr_buf_zero(local, EMBED_SIZEOF(local));
    mmgr_buf_zero(remote, EMBED_SIZEOF(remote));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = remote, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->cookie.args = (TcpPcbFastOpenArgs){0};
    tp->cookie.args.local_ip = local;
    tp->cookie.args.remote_ip = remote;
    tp->cookie.args.remote_port = 5001u;
    tp->cookie.args.ip_version = 4u;
    tp->cookie.args.now_ms = now_ms;
    TcpFastopen.get(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return &tp->cookie.info;
}

// RFC 7413 sec 4.2.2: "If the SYN-ACK has a Fast Open option, an MSS option, or both, update the corresponding cookie
// and MSS information in the cookie cache." A SYN-ACK that acknowledges the data of the SYN is no negative response.
// RFC 7413 sec 4.2.2: "The client SHOULD perform the following steps upon receiving the SYN-ACK".
void test_a_syn_ack_with_a_cookie_and_an_mss_fills_the_cache(void)
{
    static const embed_u8 cookie[8] = {0xC0u, 0xC1u, 0xC2u, 0xC3u, 0xC4u, 0xC5u, 0xC6u, 0xC7u};
    const embed_u16 pcb = active_open(5000u, 5001u);
    const embed_u32 iss = fo_syn_sent(pcb, 0u, EMBED_TRUE);
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 fo_len = fo_opts(opts, cookie, 8u);
    opts[fo_len + 0u] = (embed_u8)IDEMIP_TCP_OPT_MSS;
    opts[fo_len + 1u] = (embed_u8)IDEMIP_TCP_OPT_MSS_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opts + fo_len + 2u, .val = 1400u, .width = MMGR_ENDIAN_16);
    fo_syn_ack(iss + 1u, opts, (embed_u8)(fo_len + IDEMIP_TCP_OPT_MSS_LEN));
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);

    const TcpPcbFastOpenInfo *info = fo_cache(1000u);
    TEST_ASSERT_EQUAL_UINT8(8u, info->cookie_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cookie, info->cookie, 8u);
    TEST_ASSERT_EQUAL_UINT16(1400u, info->mss);
    TEST_ASSERT_FALSE(info->off);
}

// A SYN-ACK with an MSS and no cookie keeps the cookie of the cache, and updates its MSS. A SYN-ACK with neither keeps
// both.
void test_a_syn_ack_without_a_cookie_keeps_the_cookie_of_the_cache(void)
{
    static const embed_u8 cookie[4] = {0xD0u, 0xD1u, 0xD2u, 0xD3u};
    embed_u16 pcb = active_open(5000u, 5001u);
    embed_u32 iss = fo_syn_sent(pcb, 0u, EMBED_TRUE);
    embed_u8 opts[FO_OPTS_MAX];
    embed_u8 fo_len = fo_opts(opts, cookie, 4u);
    fo_syn_ack(iss + 1u, opts, fo_len);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.close(tcp_pcb_mem);

    pcb = active_open(5000u, 5001u);
    iss = fo_syn_sent(pcb, 3u, EMBED_TRUE);
    opts[0] = (embed_u8)IDEMIP_TCP_OPT_MSS;
    opts[1] = (embed_u8)IDEMIP_TCP_OPT_MSS_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opts + 2u, .val = 1200u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = tp->cookie.args.cookie, .val = 0xEE,
               .bytes = EMBED_SIZEOF(tp->cookie.args.cookie));
    fo_syn_ack(iss + 4u, opts, IDEMIP_TCP_OPT_MSS_LEN);
    const TcpPcbFastOpenInfo *info = fo_cache(1000u);
    TEST_ASSERT_EQUAL_UINT8(4u, info->cookie_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cookie, info->cookie, 4u);
    TEST_ASSERT_EQUAL_UINT16(1200u, info->mss);
    TEST_ASSERT_FALSE(info->off);
    tp->pcb_args.index = pcb;
    TcpPcb.close(tcp_pcb_mem);

    pcb = active_open(5000u, 5001u);
    iss = fo_syn_sent(pcb, 0u, EMBED_TRUE);
    fo_syn_ack(iss + 1u, EMBED_NULL, 0u);
    info = fo_cache(1000u);
    TEST_ASSERT_EQUAL_UINT8(4u, info->cookie_len);
    TEST_ASSERT_EQUAL_UINT16(1200u, info->mss);
}

// RFC 7413 sec 4.1.3.1: "Negative responses include the server not acknowledging the data in the SYN". The path goes
// off, and the cookie of the SYN-ACK still goes in the cache.
void test_a_syn_ack_that_leaves_the_data_unacknowledged_stops_the_path(void)
{
    static const embed_u8 cookie[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    const embed_u16 pcb = active_open(5000u, 5001u);
    const embed_u32 iss = fo_syn_sent(pcb, 5u, EMBED_TRUE);
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 fo_len = fo_opts(opts, cookie, 8u);
    fo_syn_ack(iss + 1u, opts, fo_len);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);
    const TcpPcbFastOpenInfo *info = fo_cache(1000u);
    TEST_ASSERT_TRUE_MESSAGE(info->off, "a server that dropped the data left the path on");
    TEST_ASSERT_EQUAL_UINT8(8u, info->cookie_len);
}

// RFC 7413 sec 4.2.1: "We also RECOMMEND the client to record the set of servers that failed to respond to cookie
// requests". A request whose SYN-ACK has no cookie stops the path.
void test_a_cookie_request_without_an_answer_stops_the_path(void)
{
    const embed_u16 pcb = active_open(5000u, 5001u);
    const embed_u32 iss = fo_syn_sent(pcb, 0u, EMBED_TRUE);
    fo_syn_ack(iss + 1u, EMBED_NULL, 0u);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);
    const TcpPcbFastOpenInfo *info = fo_cache(1000u);
    TEST_ASSERT_TRUE(info->off);
    TEST_ASSERT_EQUAL_UINT8(0u, info->cookie_len);
}

// A SYN-ACK with a Fast Open option of Length 2 carries no cookie, so it does not answer a cookie request either.
void test_a_syn_ack_with_an_empty_fast_open_option_stops_the_path(void)
{
    const embed_u16 pcb = active_open(5000u, 5001u);
    const embed_u32 iss = fo_syn_sent(pcb, 0u, EMBED_TRUE);
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 fo_len = fo_opts(opts, EMBED_NULL, 0u);
    fo_syn_ack(iss + 1u, opts, fo_len);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);
    const TcpPcbFastOpenInfo *info = fo_cache(1000u);
    TEST_ASSERT_TRUE(info->off);
    TEST_ASSERT_EQUAL_UINT8(0u, info->cookie_len);
}

// A connection whose SYN carried no Fast Open option leaves the cache alone, and so does a SYN-ACK that does not
// complete the handshake.
void test_a_syn_ack_leaves_the_cache_alone_without_fast_open_or_without_the_handshake(void)
{
    static const embed_u8 cookie[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    embed_u8 opts[FO_OPTS_MAX];
    const embed_u8 fo_len = fo_opts(opts, cookie, 8u);
    embed_u16 pcb = active_open(5000u, 5001u);
    embed_u32 iss = fo_syn_sent(pcb, 0u, EMBED_FALSE);
    fo_syn_ack(iss + 1u, opts, fo_len);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);
    const TcpPcbFastOpenInfo *info = fo_cache(1000u);
    TEST_ASSERT_EQUAL_UINT8(0u, info->cookie_len);
    TEST_ASSERT_FALSE(info->off);
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.close(tcp_pcb_mem);

    pcb = active_open(5000u, 5001u);
    iss = fo_syn_sent(pcb, 0u, EMBED_TRUE);
    fo_syn_ack(iss + 7u, opts, fo_len);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) == 0u);
    info = fo_cache(1000u);
    TEST_ASSERT_EQUAL_UINT8(0u, info->cookie_len);
    TEST_ASSERT_FALSE(info->off);
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

#if IDEMIP_ENABLE_IPV6

// The same three joins over IPv6. RFC 9293 sec 3.1: "The checksum also covers a pseudo-header
// (Figure 2) conceptually prefixed to the TCP header. The pseudo-header is 96 bits for IPv4 and 320
// bits for IPv6." The ports and sequence numbers are read the same way at either version; only the
// octets the sum is taken over differ.
static embed_u16 listen_on6(embed_u16 port)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->listen_args.ip = g_local_ip6;
    tp->listen_args.port = port;
    tp->listen_args.pin = 0u;
    tp->listen_args.backlog = 2u;
    tp->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    tp->listen_args.ip_version = 6u;
    TcpPcb.listen(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    return tp->index;
}

static embed_word build_tcp6(embed_u8 *f, embed_u16 sport, embed_u16 dport, embed_u32 seq, embed_u32 ack,
                             embed_u8 flags, embed_word data_len)
{
    embed_word off = build_eth(f, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(f, off, IDEMIP_IP6_NH_TCP, g_remote_ip6, g_local_ip6, IDEMIP_TCP_HDR_LEN + data_len);
    embed_u8 *seg = f + off;
    const embed_word len = (embed_word)IDEMIP_TCP_HDR_LEN + data_len;
    mmgr_buf_zero(seg, IDEMIP_TCP_HDR_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = sport,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = dport,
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
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, g_remote_ip6, g_local_ip6, (embed_u32)len, IDEMIP_IP6_NH_TCP);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, seg, len)), .width = MMGR_ENDIAN_16);
    return off + len;
}

// A SYN at an IPv6 listener takes a TCB the same way its IPv4 twin does, and the segment reaches the
// connection: RFC 9293 sec 3.10.7.2 "create a new transmission control block (TCB)".
void test_a_syn_at_an_ipv6_listener_takes_a_connection(void)
{
    listen_on6(5001u);

    embed_word end = build_tcp6(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_TCP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "a SYN over IPv6 reached no listener");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));

    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = IDEMIP_DISPATCH_IO(work_a)->pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tp->state);
}

// RFC 3168 sec 5: the ECN field is the two low-order bits of the IPv6 Traffic Class octet, "defined
// identically in both cases". A CE data packet over IPv6 starts the echo.
void test_a_ce_mark_in_the_ipv6_traffic_class_starts_the_echo(void)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->listen_args.ecn = EMBED_TRUE;
    (void)listen_on6(5001u);
    tp->listen_args.ecn = EMBED_FALSE;

    embed_word end =
        build_tcp6(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR), 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    const embed_u16 pcb = IDEMIP_DISPATCH_IO(work_a)->pcb;
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    const embed_u32 iss = tp->vars.iss;
    end = build_tcp6(g_frame, 5000u, 5001u, 101u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    end = build_tcp6(g_frame, 5000u, 5001u, 101u, iss + 1u, (embed_u8)IDEMIP_TCP_ACK, 4u);
    IdemIpIp6BuildArgs a = {0};
    a.src = g_remote_ip6;
    a.dst = g_local_ip6;
    a.payload_len = (embed_u16)(IDEMIP_TCP_HDR_LEN + 4u);
    a.next_hdr = IDEMIP_IP6_NH_TCP;
    a.hop_limit = 64u;
    a.traffic_class = (embed_u8)IDEMIP_ECN_CE;
    idemip_ip6_build(g_frame + IDEMIP_ETH_OFF_PAYLOAD, &a);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_TRUE((tp->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u);
    TEST_ASSERT_TRUE_MESSAGE((tp->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) != 0u,
                             "the CE mark of the Traffic Class octet was lost");
}

// RFC 9293 sec 3.1 makes the TCP checksum mandatory at both versions, and RFC 8200 sec 8.1 removes
// even IPv4's exemption for the transports that had one. A segment whose sum does not come out is
// refused before any state is read, and no connection sees it.
//
// The report is DROP_SHORT rather than DROP_CKSUM: sec 3.1's checksum and the Data Offset are both
// read by TcpIn.parse, which refuses on either without saying which, so this path has one answer for
// a header it could not take. tcpInErrs is what separates it from a frame that reached no binding -
// RFC 4022 sec 3: "the total number of segments received in error (e.g., bad TCP checksums)".
void test_a_tcp_segment_over_ipv6_with_a_bad_checksum_reaches_no_connection(void)
{
    listen_on6(5001u);

    embed_word end = build_tcp6(g_frame, 5000u, 5001u, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u);
    g_frame[end - 1u] ^= 0xFFu; // an octet of the header the sum covers
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_NONE, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "a segment that failed its checksum took a connection");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_TCP_IN_ERRS));
    TEST_ASSERT_EQUAL_UINT32(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS));
}

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_ENABLE_TCP

#if IDEMIP_ENABLE_UDP

// RFC 3828 sec 3.1 puts a Checksum Coverage where RFC 768 puts a Length, so a protocol 136 datagram
// is checked over the octets that field names and the binding is matched on the coverage.
void test_a_udp_lite_datagram_reaches_a_lite_binding(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 4u;
    up->open_args.lite = EMBED_TRUE;
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    embed_u16 pcb = up->index;
    embed_u8 local[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    up->bind_args.index = pcb;
    up->bind_args.ip = local;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    up->opt_args.index = pcb;
    up->opt_args.cksum_len_tx = (embed_u16)IDEMIP_UDPLITE_COV_MIN;
    up->opt_args.cksum_len_rx = (embed_u16)IDEMIP_UDPLITE_COV_MIN;
    up->opt_args.tos = 0u;
    up->opt_args.ttl = 64u;
    up->opt_args.mcast_ttl = 1u;
    up->opt_args.mcast_pin = 0u;
    up->opt_args.flags = 0u;
    up->opt_args.zero_cksum_tx = EMBED_FALSE;
    up->opt_args.zero_cksum_rx = EMBED_FALSE;
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, (embed_u8)IDEMIP_UDPLITE_PROTO, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    fill_bytes(g_frame + off + IDEMIP_UDP_HDR_LEN, 0xC3, 4u);
    UdpLiteIo *ul = IDEMIP_UDPLITE_IO(udplite_mem);
    ul->build_args.dgram = g_frame + off;
    ul->build_args.src = g_frame + ip + IDEMIP_IP4_OFF_SRC;
    ul->build_args.dst = g_frame + ip + IDEMIP_IP4_OFF_DST;
    ul->build_args.ip_payload_len = (embed_u32)(IDEMIP_UDP_HDR_LEN + 4u);
    ul->build_args.src_port = 4000u;
    ul->build_args.dst_port = 4001u;
    ul->build_args.cov = (embed_u16)IDEMIP_UDPLITE_COV_MIN;
    ul->build_args.ip_version = 4u;
    UdpLite.build(udplite_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ul->status);

    input(work_a, off + IDEMIP_UDP_HDR_LEN + 4u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDPLITE_COV_MIN, up->find_args.cksum_len);
}

// RFC 768: Length "is the length in octets of this user datagram including this header and the data",
// and sec 1 of the same page fixes the header at eight octets, so a Length below that is not a
// datagram at all - a length fault, and RFC 4113 udpInErrors.
//
// RFC 9868 sec 10: "The UDP Length MUST be at least as large as the UDP header (8) and no larger than the IP transport
// payload."
// RFC 9868 sec 10: "Datagrams with length values outside this range MUST be silently dropped as invalid and logged."
void test_a_udp_length_below_its_own_header_is_refused(void)
{
    (void)bind_udp4(4001u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 4u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_UDP_OFF_LEN, .val = 7u,
               .width = MMGR_ENDIAN_16); // one short of the header
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
}

// RFC 3828 sec 3.1: "the value of the Checksum Coverage field MUST be either 0 or at least 8. A
// UDP-Lite packet with a Checksum Coverage value of 1 to 7 MUST be discarded by the receiver."
void test_a_udp_lite_datagram_with_an_illegal_coverage_is_discarded(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, (embed_u8)IDEMIP_UDPLITE_PROTO, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    idemip_udp_build(g_frame + off, 4000u, 4001u, 4u); // a coverage of 4, which sec 3.1 forbids
    fill_bytes(g_frame + off + IDEMIP_UDP_HDR_LEN, 0xC3, 4u);
    input(work_a, off + IDEMIP_UDP_HDR_LEN + 4u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
    // A Coverage sec 3.1 bars is a fault in a length field, and that is what is reported.
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_SHORT, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "an illegal Coverage was not reported as a length fault");
}

// RFC 3828 sec 3.1: "A Checksum Coverage of zero indicates that the entire UDP-Lite packet is covered
// by the checksum", which is the other way a sender writes what the packet's own length says. Both
// reach the binding as the same coverage, so a binding that admits one admits the other.
void test_a_udp_lite_coverage_of_zero_is_the_whole_packet(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 4u;
    up->open_args.lite = EMBED_TRUE;
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    const embed_u16 pcb = up->index;
    embed_u8 local[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    up->bind_args.index = pcb;
    up->bind_args.ip = local;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, (embed_u8)IDEMIP_UDPLITE_PROTO, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    fill_bytes(g_frame + off + IDEMIP_UDP_HDR_LEN, 0xC3, 4u);

    UdpLiteIo *ul = IDEMIP_UDPLITE_IO(udplite_mem);
    ul->build_args.dgram = g_frame + off;
    ul->build_args.src = g_frame + ip + IDEMIP_IP4_OFF_SRC;
    ul->build_args.dst = g_frame + ip + IDEMIP_IP4_OFF_DST;
    ul->build_args.ip_payload_len = (embed_u32)(IDEMIP_UDP_HDR_LEN + 4u);
    ul->build_args.src_port = 4000u;
    ul->build_args.dst_port = 4001u;
    ul->build_args.cov = 0u; // sec 3.1's zero, which is the whole packet
    ul->build_args.ip_version = 4u;
    UdpLite.build(udplite_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ul->status);

    input(work_a, off + IDEMIP_UDP_HDR_LEN + 4u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                             "a Coverage of zero did not reach the binding");
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDPLITE_COV_ALL, up->find_args.cksum_len);
}

// RFC 3828 sec 3.1: "the transmitted checksum MUST NOT be all zeroes". It is a fault of the checksum.
void test_a_udp_lite_datagram_with_no_checksum_is_refused_as_a_checksum_fault(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, (embed_u8)IDEMIP_UDPLITE_PROTO, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    idemip_udp_build(g_frame + off, 4000u, 4001u, IDEMIP_UDPLITE_COV_MIN);
    fill_bytes(g_frame + off + IDEMIP_UDP_HDR_LEN, 0xC3, 4u);
    input(work_a, off + IDEMIP_UDP_HDR_LEN + 4u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 3828 sec 3.1: "Irrespective of the Checksum Coverage, the computed Checksum field MUST include
// a pseudo-header". A datagram whose sum does not come out is a checksum fault, and the RFC 768 arm
// beside this one already separates the two - a Length past the delivered octets is DROP_SHORT and a
// sum that fails is DROP_CKSUM. Both are udpInErrors, so the counter alone cannot tell them apart.
void test_a_udp_lite_datagram_with_a_bad_checksum_is_refused_as_a_checksum_fault(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, (embed_u8)IDEMIP_UDPLITE_PROTO, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    fill_bytes(g_frame + off + IDEMIP_UDP_HDR_LEN, 0xC3, 4u);

    UdpLiteIo *ul = IDEMIP_UDPLITE_IO(udplite_mem);
    ul->build_args.dgram = g_frame + off;
    ul->build_args.src = g_frame + ip + IDEMIP_IP4_OFF_SRC;
    ul->build_args.dst = g_frame + ip + IDEMIP_IP4_OFF_DST;
    ul->build_args.ip_payload_len = (embed_u32)(IDEMIP_UDP_HDR_LEN + 4u);
    ul->build_args.src_port = 4000u;
    ul->build_args.dst_port = 4001u;
    ul->build_args.cov = (embed_u16)IDEMIP_UDPLITE_COV_ALL; // the whole datagram, so the payload is covered
    ul->build_args.ip_version = 4u;
    UdpLite.build(udplite_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ul->status);

    // One covered octet turned over. The Coverage field is untouched and still legal, so the only
    // thing wrong with this datagram is its sum.
    g_frame[off + IDEMIP_UDP_HDR_LEN] ^= 0xFFu;

    input(work_a, off + IDEMIP_UDP_HDR_LEN + 4u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_CKSUM, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a failed UDP-Lite sum was reported as a length fault");
}

#if IDEMIP_ENABLE_IPV6

// RFC 3828 sec 3.1 states the pseudo-header without naming a version: "Irrespective of the Checksum
// Coverage, the computed Checksum field MUST include a pseudo-header, based on the IP header (see
// below)." Protocol 136 is a Next Header like any other, and the datagram reaches its binding over
// IPv6 as it does over IPv4.
void test_a_udp_lite_datagram_over_ipv6_reaches_a_lite_binding(void)
{
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 6u;
    up->open_args.lite = EMBED_TRUE;
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    const embed_u16 pcb = up->index;
    up->bind_args.index = pcb;
    up->bind_args.ip = g_local_ip6;
    up->bind_args.port = 4001u;
    up->bind_args.pin = 0u;
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    up->opt_args.index = pcb;
    up->opt_args.cksum_len_tx = (embed_u16)IDEMIP_UDPLITE_COV_MIN;
    up->opt_args.cksum_len_rx = (embed_u16)IDEMIP_UDPLITE_COV_MIN;
    up->opt_args.tos = 0u;
    up->opt_args.ttl = 64u;
    up->opt_args.mcast_ttl = 1u;
    up->opt_args.mcast_pin = 0u;
    up->opt_args.flags = 0u;
    up->opt_args.zero_cksum_tx = EMBED_FALSE;
    up->opt_args.zero_cksum_rx = EMBED_FALSE;
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word ip = off;
    off = build_ip6(g_frame, off, (embed_u8)IDEMIP_UDPLITE_PROTO, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN + 4u);
    fill_bytes(g_frame + off + IDEMIP_UDP_HDR_LEN, 0xC3, 4u);

    UdpLiteIo *ul = IDEMIP_UDPLITE_IO(udplite_mem);
    ul->build_args.dgram = g_frame + off;
    ul->build_args.src = g_frame + ip + IDEMIP_IP6_OFF_SRC;
    ul->build_args.dst = g_frame + ip + IDEMIP_IP6_OFF_DST;
    ul->build_args.ip_payload_len = (embed_u32)(IDEMIP_UDP_HDR_LEN + 4u);
    ul->build_args.src_port = 4000u;
    ul->build_args.dst_port = 4001u;
    ul->build_args.cov = (embed_u16)IDEMIP_UDPLITE_COV_MIN;
    ul->build_args.ip_version = 6u;
    UdpLite.build(udplite_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ul->status);

    input(work_a, off + IDEMIP_UDP_HDR_LEN + 4u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_IP6_IN_DELIVERS));
}

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_ENABLE_UDP

// --- the borrows a build did not bind ----------------------------------------

// dispatch.h: a path "that would have needed it reports IDEMIP_DISPATCH_DROP_UNBOUND rather than
// calling through a null pointer". Every unit is optional, a build selecting what it carries, so
// each of these branches is what a frame meets in a build that left one out. The contract was
// written down and raised at ten sites, and no case named it, so nothing distinguished a reported
// refusal from a null dereference that happened not to fault on the host.

// Everything bound but one, which is the shape of a build that does not carry that unit.
#define BIND_WITHOUT(w, field)                                                                                         \
    do                                                                                                                 \
    {                                                                                                                  \
        bind_all(w);                                                                                                   \
        IDEMIP_DISPATCH_IO(w)->bind_args.field = EMBED_NULL;                                                           \
        Dispatch.bind(w);                                                                                              \
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(w)->status);                                               \
    } while (0)

#define ASSERT_UNBOUND(w, who)                                                                                         \
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_UNBOUND, IDEMIP_DISPATCH_IO(w)->drop,                           \
                                  "a frame reached " who " and it was never bound")

// stats is the one unit whose absence a frame cannot see. d_bump and d_if_bump return without
// writing and every path carries on, so the contract here is not DROP_UNBOUND but that the same
// datagram still reaches the same binding with nothing counted anywhere.
void test_a_frame_with_no_stats_borrow_is_still_delivered(void)
{
    g_no_counters = EMBED_TRUE;
    embed_u16 pcb = bind_udp4(4001u);
    BIND_WITHOUT(work_a, stats);
    if_untagged(work_a, 0u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 4u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                             "a build carrying no stats borrow stopped delivering");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);

    // An Echo counts by its type, and it gets its reply with no table for that.
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    end = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    TEST_ASSERT_EQUAL_UINT32(0u, icmp_in(4u, IDEMIP_ICMP_ECHO));
}

// netif is not read for a broadcast, a multicast or a loopback destination, which are answered before
// it, so the unicast case is the one that needs it: with no interface table there is no address to
// match and no route to find, and RFC 4293 ipSystemStatsInAddrErrors - "discarded because the IP address in
// their IP header's destination field was not a valid address to be received at this entity" - is
// what that is.
void test_a_unicast_destination_with_no_netif_borrow_is_an_address_error(void)
{
    BIND_WITHOUT(work_a, netif);
    if_untagged(work_a, 0u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "an address was matched with no interface table to match it against");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// RFC 1112 sec 7.2 makes the all-hosts group a membership no table holds, so it is answered without
// igmp. Every other group is a table lookup, and a build with no igmp borrow holds no memberships at
// all: the datagram is for a group this host has not joined.
void test_a_multicast_destination_with_no_igmp_borrow_is_not_ours(void)
{
    BIND_WITHOUT(work_a, group.igmp);
    if_untagged(work_a, 0u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    // 224.0.0.2, all-routers, which is a group and is not the one sec 7.2 joins for you.
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, 0xE0000002u, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, 0xE0000002u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a group this host never joined was taken as its own");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// netif is what an ARP packet is answered from: RFC 826 asks "?Am I the target protocol address?"
// against this end's own protocol address, and the reply it builds carries this end's hardware
// address, "Swap hardware and protocol fields, putting the local hardware and protocol addresses in
// the sender fields." A build with no interface table has neither of the two to read.
void test_an_arp_packet_with_no_netif_borrow_is_refused(void)
{
    BIND_WITHOUT(work_a, netif);
    if_untagged(work_a, 0u);
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "netif");
    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u,
                              "a reply was built with no address to build it from");
}

#if IDEMIP_ENABLE_IPV6

// RFC 4291 sec 2.5.3 of the loopback address: "An IPv6 packet with a destination address of loopback
// must never be sent outside of a single node and must never be forwarded by an IPv6 router. A packet
// received on an interface with a destination address of loopback must be dropped." With no loopif
// borrow there is no interface that could own it, and that last sentence is what is left.
//
// RFC 4291 sec 2.5.3: "A packet received on an interface with a destination address of loopback must be dropped."
void test_a_loopback_destination_off_a_wire_is_dropped(void)
{
    BIND_WITHOUT(work_a, loopif);
    if_untagged(work_a, 0u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_lo6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_lo6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a loopback destination off a wire was taken as this node's");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
    TEST_ASSERT_FALSE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_FORWARD) != 0u,
                              "sec 2.5.3 says it must never be forwarded");
}

// RFC 4291 sec 2.7.1 requires a node to join "the associated Solicited-Node multicast addresses for
// all unicast and anycast addresses that have been configured for the node's interfaces", and that is
// the last thing a multicast destination is tried against. Working out a solicited-node address needs
// ip6_addr, so a build without it holds none of them: the group is one this node has not joined.
void test_a_multicast_destination_with_no_ip6_addr_borrow_is_not_ours(void)
{
    BIND_WITHOUT(work_a, ip6_addr);
    if_untagged(work_a, 0u);
    // ff02::1:ff00:99, a solicited-node address, and not one of the all-nodes pair sec 2.8 joins for
    // you.
    static const embed_u8 solicited[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0, 0,  0,     0, 0, 0,
                                                            0,     0,     0, 1u, 0xFFu, 0, 0, 0x99u};
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, solicited, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, solicited);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a solicited-node group was taken with nothing to work it out from");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

#endif // IDEMIP_ENABLE_IPV6

// RFC 1122 sec 3.2.1.3 (c) makes {-1, -1} and (b) makes {<Network-number>, -1} broadcast addresses,
// and sec 3.2.1.3 bars either as a source: "A datagram whose source address does not define a single
// host ... MUST be silently discarded." Which addresses the second of the two names is the interface's
// netmask, and an interface configured with none names no directed broadcast at all - the same
// section reads {0, 0} as "this host on this network", which is not a network number. So a source
// that would be the directed broadcast under a mask is an ordinary source without one.
void test_a_source_that_would_be_a_directed_broadcast_needs_a_mask_to_be_one(void)
{
    embed_u16 pcb = bind_udp4(4001u);

    // The directed broadcast of 192.0.2.0/24, which the interface's own mask makes one.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, 0xC00002FFu, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, 0xC00002FFu, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_SOURCE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a directed broadcast source was taken");

    // The same datagram at an interface with no mask configured, which names no network to be the
    // broadcast of.
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = LOCAL_IP4;
    ni->addr4_args.netmask = 0u;
    ni->addr4_args.gw = 0u;
    Netif.set_addr4(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, 0xC00002FFu, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, 0xC00002FFu, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_UDP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "an ordinary source was refused for a broadcast it is not");
    TEST_ASSERT_EQUAL_UINT16(pcb, IDEMIP_DISPATCH_IO(work_a)->pcb);
}

// RFC 792 answers an Echo Request from "the specific-destination address", which RFC 1122 sec 3.2.1.3
// works out from the interface's own address and netmask. A build with no netif borrow has neither,
// and the reply is formed from what is left rather than from a table that is not there.
void test_an_echo_request_at_a_build_with_no_netif_borrow_is_still_answered(void)
{
    BIND_WITHOUT(work_a, netif);
    if_untagged(work_a, 0u);

    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    // A broadcast destination, which sec 3.2.1.3 makes this host's without asking the interface.
    embed_word end = build_ip4_echo(g_frame, off, REMOTE_IP4, 0xFFFFFFFFu);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_ICMP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "the message did not reach icmp_in");
}

#if IDEMIP_ENABLE_IPV6

// RFC 4291 sec 2.8 has a node recognize its own unicast addresses, and the interface table is where
// they are. A dispatch with no netif borrow has none, so no IPv6 unicast destination is this node's.
void test_an_ipv6_unicast_destination_with_no_netif_borrow_is_not_ours(void)
{
    BIND_WITHOUT(work_a, netif);
    if_untagged(work_a, 0u);

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "an address was matched with no interface table to match it against");
    TEST_ASSERT_FALSE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
}

// Without a group table in the bind, a Query goes to the caller alone.
void test_an_mld_query_with_no_group_table_goes_to_the_caller(void)
{
    join6();
    BIND_WITHOUT(work_a, group.mld6);
    if_untagged(work_a, 0u);
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, g_zero6, 0u, 10000u);
    TEST_ASSERT_FALSE(joined6()->owe.v1);
    bind_all(work_a);
    Dispatch.bind(work_a);
    if_untagged(work_a, 0u);
    mld_message((embed_u8)IDEMIP_ICMP6_MLD_QUERY, g_nodes6, g_zero6, 0u, 10000u);
    TEST_ASSERT_TRUE(joined6()->owe.v1);
}

// RFC 4291 sec 2.8 also has a host recognize "Multicast addresses of all other groups to which the
// node belongs", and mld6 is where those memberships are held. A build with no mld6 borrow holds
// none, so a group that is not one of sec 2.7.1's all-nodes pair and not a solicited-node address of
// this node's is a group it never joined.
void test_an_ipv6_multicast_destination_with_no_mld6_borrow_is_not_ours(void)
{
    BIND_WITHOUT(work_a, group.mld6);
    if_untagged(work_a, 0u);
    // ff02::2, all-routers, which is a group and is not one sec 2.7.1 joins for you.
    static const embed_u8 all_routers[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2u};

    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, all_routers, IDEMIP_UDP_HDR_LEN);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, all_routers);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_IP_ADDRESS, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "a group this node never joined was taken as its own");
}

// RFC 4443 sec 2.2 (a) answers "a message sent to one of the node's unicast addresses" from "that
// same address", and (b) leaves the source of every other answer to be picked from the interface.
// The interface table is where that address is looked for, and a build with no netif borrow has none:
// the answer is built from what icmp6_in is left with rather than from a table that is not there.
void test_an_icmpv6_echo_request_at_a_build_with_no_netif_borrow_is_still_answered(void)
{
    BIND_WITHOUT(work_a, netif);
    if_untagged(work_a, 0u);
    // The all-nodes group, which sec 2.8 makes this node's without asking the interface.
    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u};
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_ICMPV6, g_remote_ip6, all_nodes, IDEMIP_ICMP6_ECHO_HDR_LEN);
    g_frame[off + IDEMIP_ICMP6_OFF_TYPE] = IDEMIP_ICMP6_ECHO_REQUEST;
    g_frame[off + IDEMIP_ICMP6_OFF_CODE] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 4u, .val = 0x0AAAu, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 6u, .val = 0x0001u, .width = MMGR_ENDIAN_16);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, g_remote_ip6, all_nodes, (embed_u32)IDEMIP_ICMP6_ECHO_HDR_LEN,
                                            IDEMIP_IP6_NH_ICMPV6);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, g_frame + off, IDEMIP_ICMP6_ECHO_HDR_LEN)),
               .width = MMGR_ENDIAN_16);

    input(work_a, off + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_ICMP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "the message did not reach icmp6_in");
}

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_TCP

// A delivery asked for against a build that carries no connection table has no table to ask, and no
// later call gives it one, so it is ERR.
void test_a_delivery_at_a_build_with_no_tcp_pcb_borrow_is_refused(void)
{
    BIND_WITHOUT(work_a, tcp.pcb);
    if_untagged(work_a, 0u);
    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = 0u;
    Dispatch.tcp_deliver(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DISPATCH_IO(work_a)->status,
                                  "a delivery was made from a table that was never bound");

    Dispatch.tcp_ack(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DISPATCH_IO(work_a)->status,
                                  "an acknowledgment was formed from a table that was never bound");
}

#endif // IDEMIP_ENABLE_TCP

// A caller with no transmit buffer at all is the same case as one whose buffer is too small: the
// frame is good and the answer is owed, so it is BUSY and the same frame dispatched again once a
// buffer is free answers it. Both the ARP reply and the ICMPv6 reply are built into that buffer.
void test_a_reply_with_no_transmit_buffer_at_all_is_busy(void)
{
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);

    DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    io->input_args.frame = g_frame;
    io->input_args.len = end;
    io->input_args.out = EMBED_NULL;
    io->input_args.out_cap = 0u;
    io->input_args.now_ms = 1000u;
    io->input_args.rand = g_rand;
    io->input_args.desc = IDEMIP_DISPATCH_DESC_NONE;
    io->input_args.netif = 0u;
    Dispatch.input(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "an ARP reply with nowhere to go was not BUSY");
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_FALSE((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);

#if IDEMIP_ENABLE_IPV6
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    end = build_ip6_echo6(g_frame, off, IDEMIP_ICMP6_ECHO_REQUEST);
    io->input_args.frame = g_frame;
    io->input_args.len = end;
    io->input_args.out = EMBED_NULL;
    io->input_args.out_cap = 0u;
    io->input_args.desc = IDEMIP_DISPATCH_DESC_NONE;
    io->input_args.netif = 0u;
    Dispatch.input(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "an ICMPv6 reply with nowhere to go was not BUSY");
    TEST_ASSERT_FALSE((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
#endif
}

#if IDEMIP_ENABLE_IPV6

// The addresses of an interface are in more than one slot. The first preferred one answers for a group, and each of
// them has its solicited-node address (RFC 4291 sec 2.7.1).
void test_the_second_address_of_an_interface_is_of_this_node_too(void)
{
    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, [15] = 1u};
    static const embed_u8 second[IDEMIP_IP6_ADDR_LEN] = {0x20u,        0x01u,     0x0Du,    0xB8u,
                                                         [13] = 0x77u, [14] = 1u, [15] = 2u};
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->addr6_args = (NetifAddr6Args){.addr = g_local_ip6};
    NetifAddr6.remove(netif_mem);
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        ni->addr6_args =
            (NetifAddr6Args){.addr = (i == 0u) ? g_local_ip6 : second,
                             .preferred_s = (i == 0u) ? 0u : IDEMIP_NETIF_LIFETIME_INFINITE,
                             .valid_s = IDEMIP_NETIF_LIFETIME_INFINITE,
                             .state = (i == 0u) ? IDEMIP_NETIF_ADDR6_DEPRECATED : IDEMIP_NETIF_ADDR6_PREFERRED};
        NetifAddr6.add(netif_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    }
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, g_remote_ip6, all_nodes,
                                     IDEMIP_ICMP6_ECHO_HDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_ECHO_HDR_LEN, g_remote_ip6, all_nodes);
    input(work_a, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_TRUE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(second, IDEMIP_ICMP6_IN_IO(icmp6_in_mem)->src, IDEMIP_IP6_ADDR_LEN);

    embed_u8 solicited[IDEMIP_IP6_ADDR_LEN];
    idemip_ip6_addr_solicited(solicited, second);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, g_remote_ip6, solicited,
                          IDEMIP_ICMP6_ECHO_HDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_ECHO_HDR_LEN, g_remote_ip6, solicited);
    input(work_a, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, IDEMIP_DISPATCH_IO(work_a)->drop);
}

// RFC 4443 sec 2.2 (b) picks the source of a reply from "a unicast address belonging to the node",
// and RFC 4862 sec 2 bars one still being checked for duplicates: a tentative address is "an address
// whose uniqueness on a link is being verified, prior to its assignment to an interface. A tentative
// address is not considered assigned to an interface in the usual sense." An interface whose only
// address is tentative
// therefore offers none, and the answer to a message addressed to the all-nodes group - which
// RFC 4291 sec 2.8 makes this node's without asking the interface - is built from what icmp6_in is
// left with rather than from an address it may not use.
void test_an_echo_request_is_answered_with_no_preferred_address_to_take(void)
{
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->addr6_args.index = 0u;
    ni->addr6_args.addr = g_local_ip6;
    NetifAddr6.remove(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    ni->addr6_args.index = 0u;
    ni->addr6_args.addr = g_local_ip6;
    ni->addr6_args.state = IDEMIP_NETIF_ADDR6_TENTATIVE;
    ni->addr6_args.preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    ni->addr6_args.valid_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    NetifAddr6.add(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);

    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u};
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_ICMPV6, g_remote_ip6, all_nodes, IDEMIP_ICMP6_ECHO_HDR_LEN);
    g_frame[off + IDEMIP_ICMP6_OFF_TYPE] = IDEMIP_ICMP6_ECHO_REQUEST;
    g_frame[off + IDEMIP_ICMP6_OFF_CODE] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 4u, .val = 0x0AAAu, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 6u, .val = 0x0001u, .width = MMGR_ENDIAN_16);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, g_remote_ip6, all_nodes, (embed_u32)IDEMIP_ICMP6_ECHO_HDR_LEN,
                                            IDEMIP_IP6_NH_ICMPV6);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, g_frame + off, IDEMIP_ICMP6_ECHO_HDR_LEN)),
               .width = MMGR_ENDIAN_16);

    input(work_a, off + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_PCB_ICMP, IDEMIP_DISPATCH_IO(work_a)->pcb_kind,
                                  "the message did not reach icmp6_in");
}

#endif // IDEMIP_ENABLE_IPV6

// RFC 1122 sec 2.3.3: "Every Internet host connected to a 10Mbps Ethernet cable ... MUST be able to
// send and receive packets using RFC 894 encapsulation" and "SHOULD be able to receive RFC 1042
// packets". A frame whose type field is a Length rather than an EtherType is an 802.3 frame, and one
// with no RFC 1042 LLC and SNAP headers behind it is an encapsulation this host does not read - which
// is RFC 2863 ifInUnknownProtos, "discarded because of an unknown or unsupported protocol", and not the
// malformed frame a short one is.
void test_an_802_3_length_field_with_no_snap_header_counts_unknown_protos(void)
{
    // A type field of 46, which is inside 802.3's Length range, and payload that is not LLC/SNAP.
    embed_word off = build_eth(g_frame, g_local_mac, 46u);
    fill_bytes(g_frame + off, 0xEE, 46u);
    input(work_a, off + 46u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_DISPATCH_DROP_ETHERTYPE, IDEMIP_DISPATCH_IO(work_a)->drop,
                                  "an 802.3 frame was reported as a malformed one");
    TEST_ASSERT_EQUAL_UINT32(1u, if_ctr(0u, IDEMIP_STAT_IF_IN_UNKNOWN_PROTOS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, if_ctr(0u, IDEMIP_STAT_IF_IN_ERRORS),
                                     "a frame that decoded was counted as an error");
}

#if IDEMIP_ENABLE_TCP

// RFC 9293 sec 3.10.7.4: "If a segment's contents straddle the boundary between old and new, only the
// new parts are processed." A held segment is delivered once RCV.NXT reaches it, and by then RCV.NXT
// may have passed the whole of it - a retransmission filled the gap and the octets behind it at once.
// There is nothing new left to deliver, so the entry is freed and its descriptor handed back without
// a delivery.
void test_a_held_segment_rcv_nxt_has_passed_entirely_is_freed_without_a_delivery(void)
{
    embed_u16 pcb = establish();
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    embed_u32 iss = tp->vars.iss;

    // Four octets at 105, held because 101 through 104 are missing.
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 105u, iss + 1u, IDEMIP_TCP_ACK, 4u);
    input(work_a, end, 0u, 3u);
    TEST_ASSERT_TRUE_MESSAGE((IDEMIP_DISPATCH_IO(work_a)->act & IDEMIP_DISPATCH_ACT_PINNED) != 0u,
                             "the segment ahead of the window was not held");

    // Eight octets at 101, which fills the gap and covers the held segment as well.
    end = build_tcp4(g_frame, 5000u, 5001u, 101u, iss + 1u, IDEMIP_TCP_ACK, 8u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(109u, tp->vars.rcv_nxt, "the second segment did not cover the held one");

    IDEMIP_DISPATCH_IO(work_a)->tcp_args.pcb = pcb;
    Dispatch.tcp_deliver(work_a);
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "the held entry was not taken off the queue");
    TEST_ASSERT_FALSE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u,
                              "octets already taken were delivered a second time");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(3u, io->desc, "the descriptor the entry pinned did not come back");

    // And RCV.NXT is where the second segment left it: nothing moved it again.
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_UINT32(109u, tp->vars.rcv_nxt);
}

#endif // IDEMIP_ENABLE_TCP

// The tag is read before anything else, so an unbound vlan stops every frame there.
void test_a_frame_with_no_vlan_borrow_is_refused(void)
{
    BIND_WITHOUT(work_a, vlan);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, 0u);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "vlan");
}

#if IDEMIP_ENABLE_IPV4

void test_an_ipv4_frame_with_an_unbound_unit_is_refused(void)
{
    // RFC 826, which arp_table answers.
    BIND_WITHOUT(work_a, arp);
    if_untagged(work_a, 0u);
    embed_word off = build_eth(g_frame, g_bcast_mac, (embed_u16)IDEMIP_ETHERTYPE_ARP);
    embed_word end = build_arp(g_frame, off, IDEMIP_ARP_OP_REQUEST, LOCAL_IP4);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "arp");

    // RFC 792, which icmp_in answers.
    BIND_WITHOUT(work_a, icmp_in);
    if_untagged(work_a, 0u);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, IDEMIP_ICMP_ECHO_HDR_LEN + 8u, 0u);
    end = build_icmp_echo(g_frame, off, 8u);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "icmp_in");

    // RFC 2236, addressed to the all-hosts group, which needs no table entry to be this host's.
    BIND_WITHOUT(work_a, group.igmp);
    if_untagged(work_a, 0u);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IGMP_IP_PROTO, REMOTE_IP4, IDEMIP_IGMP_ALL_SYSTEMS, IDEMIP_IGMP_MSG_LEN, 0u);
    end = build_igmp(g_frame, off, (embed_u8)IDEMIP_IGMP_TYPE_QUERY, 100u, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "igmp");

    // RFC 791 sec 3.2, which ip4_reass holds. A fragment reaches it before its descriptor matters.
    BIND_WITHOUT(work_a, ip4_reass);
    if_untagged(work_a, 0u);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, 8u, IDEMIP_IP4_FLAG_MF);
    input(work_a, off + 8u, 0u, IP4_FRAG_DESC);
    ASSERT_UNBOUND(work_a, "ip4_reass");
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

void test_an_ipv6_frame_with_an_unbound_unit_is_refused(void)
{
    // RFC 4443, which icmp6_in answers.
    BIND_WITHOUT(work_a, icmp6_in);
    if_untagged(work_a, 0u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word msg = build_icmp6_msg(g_frame, off, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, g_remote_ip6, g_local_ip6,
                                     IDEMIP_ICMP6_ECHO_HDR_LEN);
    seal_icmp6(g_frame, msg, IDEMIP_ICMP6_ECHO_HDR_LEN, g_remote_ip6, g_local_ip6);
    input(work_a, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "icmp6_in");

    // RFC 8200 sec 4.5, which ip6_reass holds.
    BIND_WITHOUT(work_a, ip6_reass);
    if_untagged(work_a, 0u);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    embed_word end =
        build_ip6_fragment(g_frame, off, g_remote_ip6, g_local_ip6, IDEMIP_IP6_NH_UDP, 0u, EMBED_TRUE, FRAG_IDENT, 8u);
    input(work_a, end, 0u, FRAG_DESC);
    ASSERT_UNBOUND(work_a, "ip6_reass");
}

#endif // IDEMIP_ENABLE_IPV6

#if IDEMIP_ENABLE_UDP

void test_a_udp_datagram_with_an_unbound_unit_is_refused(void)
{
    // RFC 768, which udp_pcb holds the bindings for.
    BIND_WITHOUT(work_a, udp.pcb);
    if_untagged(work_a, 0u);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    embed_word ip = off;
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    embed_word end = build_udp(g_frame, off, 4000u, 4001u, 4u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    idemip_ip4_set_total_len(g_frame + ip, (embed_u16)(end - ip));
    idemip_ip4_recksum(g_frame + ip);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "udp_pcb");

    // RFC 3828, which udplite reads the Checksum Coverage for.
    BIND_WITHOUT(work_a, udp.lite);
    if_untagged(work_a, 0u);
    off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, (embed_u8)IDEMIP_UDPLITE_PROTO, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 4u, 0u);
    idemip_udp_build(g_frame + off, 4000u, 4001u, 0u); // coverage 0, the whole datagram
    fill_bytes(g_frame + off + IDEMIP_UDP_HDR_LEN, 0xC3, 4u);
    input(work_a, off + IDEMIP_UDP_HDR_LEN + 4u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "udplite");
}

#endif // IDEMIP_ENABLE_UDP

#if IDEMIP_ENABLE_TCP

// RFC 9293. Both borrows are one branch, a segment needing the table and the parser together.
void test_a_tcp_segment_with_an_unbound_unit_is_refused(void)
{
    BIND_WITHOUT(work_a, tcp.in);
    if_untagged(work_a, 0u);
    embed_word end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "tcp_in");

    BIND_WITHOUT(work_a, tcp.pcb);
    if_untagged(work_a, 0u);
    end = build_tcp4(g_frame, 5000u, 5001u, 100u, 0u, IDEMIP_TCP_SYN, 0u);
    input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
    ASSERT_UNBOUND(work_a, "tcp_pcb");
}

#endif // IDEMIP_ENABLE_TCP

// RFC 1256 sec 4.2 and sec 5.2 put the tests of the two messages on the node that takes them, past the ICMP checksum.
// RFC 1812 sec 4.3.2.1: a message of an unknown type "MUST be passed to the ICMP user interface (if the router has one)
// or silently discarded (if the router does not have one)."
void test_the_router_discovery_messages_go_to_the_caller(void)
{
#if IDEMIP_ENABLE_IRDP_ROUTER || IDEMIP_ENABLE_IRDP_HOST
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_u32 on = 0u; on < 2u; on++)
    {
        io->if_args = (DispatchIfArgs){.router_discovery = (embed_bool)on};
        Dispatch.if_bind(work_a);
        for (embed_u8 type = 8u; type <= 11u; type++)
        {
            embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
            off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, REMOTE_IP4, LOCAL_IP4, 8u, 0u);
            mmgr_buf_zero(g_frame + off, 8u);
            g_frame[off] = type;
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u,
                       .val = idemip_cksum(g_frame + off, 8u), .width = MMGR_ENDIAN_16);
            input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
            const embed_bool ours = (embed_bool)(type == 9u || type == 10u);
            TEST_ASSERT_EQUAL(ours && on != 0u, (io->act & IDEMIP_DISPATCH_ACT_USER) != 0u);
            if (ours && on == 0u)
            {
                TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, io->drop);
            }
            if (ours && on != 0u)
            {
                TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_USER | IDEMIP_DISPATCH_ACT_DELIVER, io->act);
                TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_ICMP, io->pcb_kind);
                TEST_ASSERT_EQUAL_UINT(off, io->payload_off);
                TEST_ASSERT_EQUAL_UINT(8u, io->payload_len);
                // The checksum comes first, and a bad one is an error of ICMP.
                g_frame[off + 7u] ^= 1u;
                input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
                TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_CKSUM, io->drop);
            }
        }
    }
    // sec 4.2 has a solicitation valid with an IP Source Address of 0, from a host that has none yet.
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_ICMP, 0u, 0xFFFFFFFFu, 8u, 0u);
    mmgr_buf_zero(g_frame + off, 8u);
    g_frame[off] = 10u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + off + 2u, .val = idemip_cksum(g_frame + off, 8u),
               .width = MMGR_ENDIAN_16);
    input(work_a, off + 8u, 0u, IDEMIP_DISPATCH_DESC_NONE);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_USER | IDEMIP_DISPATCH_ACT_DELIVER, io->act);
#else
    TEST_IGNORE_MESSAGE("this build has no router discovery");
#endif
}

// RFC 1812 sec 4.3.3.6, the option to ignore each Echo Request, "MUST default to allowing responses." The request is a
// good message, so it is no error in the counters.
void test_an_interface_can_ignore_each_echo_request(void)
{
#if IDEMIP_ENABLE_IPV4
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_u32 on = 0u; on < 2u; on++)
    {
        io->if_args = (DispatchIfArgs){.ignore_echo = (embed_bool)on};
        Dispatch.if_bind(work_a);
        embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
        off = build_ip4_echo(g_frame, off, REMOTE_IP4, LOCAL_IP4);
        const embed_u32 errors = ctr(IDEMIP_STAT_ICMP4_IN_ERRORS);
        const embed_u32 seen = ctr(IDEMIP_STAT_ICMP4_IN_MSGS);
        input(work_a, off, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL(on == 0u, (io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u);
        TEST_ASSERT_EQUAL_UINT32(errors, ctr(IDEMIP_STAT_ICMP4_IN_ERRORS));
        TEST_ASSERT_EQUAL_UINT32(seen + 1u, ctr(IDEMIP_STAT_ICMP4_IN_MSGS));
    }
#else
    TEST_IGNORE_MESSAGE("this build has no IPv4");
#endif
}

#if IDEMIP_ENABLE_ICMP_ERRORS
// One frame that this host drops, and the ICMP error that it owes for it. A type of zero is no message.
typedef struct
{
    embed_word (*build)(void);
    embed_u32 word;
    embed_u8 ip_version;
    embed_u8 type;
    embed_u8 code;
    const char *what;
} OwedCase;

#if IDEMIP_ENABLE_IPV4
static embed_word owed4(embed_u8 proto, embed_u32 dst, embed_u16 frag)
{
    const embed_word off = build_ip4(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4), proto,
                                     REMOTE_IP4, dst, 16u, frag);
    mmgr_buf_zero(g_frame + off, 16u);
    return off + 16u;
}

static embed_word owed4_protocol(void)
{
    return owed4(253u, LOCAL_IP4, 0u);
}

static embed_word owed4_group(void)
{
    return owed4(253u, 0xE0000001u, 0u);
}

// A source route, the pointer of which is @p pointer. RFC 791 sec 3.1 has 4 as the smallest one.
static embed_word owed4_route(embed_u8 pointer)
{
    const embed_word eth = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    (void)build_ip4(g_frame, eth, 253u, REMOTE_IP4, LOCAL_IP4, 16u, 0u);
    embed_u8 *const ip4 = g_frame + eth;
    mmgr_buf_zero(ip4 + IDEMIP_IPV4_HDR_LEN, 24u);
    ip4[20] = (embed_u8)IDEMIP_IP4_OPT_NOP;
    ip4[21] = (embed_u8)IDEMIP_IP4_OPT_LSRR;
    ip4[22] = 7u;
    ip4[23] = pointer;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ip4 + 24u, .val = REMOTE_IP4 + 1u, .width = MMGR_ENDIAN_32);
    idemip_ip4_set_ver_ihl(ip4, 7u);
    idemip_ip4_set_total_len(ip4, 44u);
    idemip_ip4_recksum(ip4);
    return eth + 44u;
}

static embed_word owed4_route_goes_on(void)
{
    return owed4_route(4u);
}

#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
static embed_word owed4_route_bad(void)
{
    return owed4_route(5u);
}
#endif
#endif

#if IDEMIP_ENABLE_IPV6
static embed_word owed6(embed_u8 next_hdr, const embed_u8 *dst)
{
    const embed_word off = build_ip6(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6),
                                     next_hdr, g_remote_ip6, dst, 24u);
    mmgr_buf_zero(g_frame + off, 24u);
    return off + 24u;
}

static embed_word owed6_protocol(void)
{
    return owed6(253u, g_local_ip6);
}

static embed_word owed6_group(void)
{
    static const embed_u8 all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFFu, 0x02u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1u};
    return owed6(253u, all_nodes);
}

// Destination Options of eight octets with six of padding, then a header of the type @p next_hdr.
static embed_word owed6_after_options(embed_u8 next_hdr)
{
    const embed_word end = owed6(IDEMIP_IP6_NH_DSTOPTS, g_local_ip6);
    embed_u8 *const options = g_frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN;
    options[0] = next_hdr;
    options[2] = IDEMIP_IP6_OPT_PADN;
    options[3] = 4u;
    return end;
}

static embed_word owed6_protocol_after_options(void)
{
    return owed6_after_options(253u);
}

static embed_word owed6_zero_after_options(void)
{
    return owed6_after_options(IDEMIP_IP6_NH_HOPOPT);
}

static embed_word owed6_routing(void)
{
    (void)build_ip6_routing(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6), 1u);
    return IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + (embed_word)idemip_ip6_payload_len(g_frame + IDEMIP_ETH_HDR_LEN);
}

static embed_word owed6_option(embed_u8 action)
{
    (void)build_ip6_dstopts(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6),
                            (embed_u8)(action | 0x1Fu));
    return IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + (embed_word)idemip_ip6_payload_len(g_frame + IDEMIP_ETH_HDR_LEN);
}

static embed_word owed6_option_discard(void)
{
    return owed6_option(IDEMIP_IP6_OPT_ACT_DISCARD);
}

static embed_word owed6_option_icmp(void)
{
    return owed6_option(IDEMIP_IP6_OPT_ACT_DISCARD_ICMP);
}

static embed_word owed6_option_unicast(void)
{
    return owed6_option(IDEMIP_IP6_OPT_ACT_DISCARD_UNI);
}

// The same packet to a group, which RFC 8200 sec 4.2 has a message for with the action bits 10 alone.
static embed_word owed6_group_option(embed_u8 action)
{
    const embed_word end = owed6_option(action);
    embed_u8 *const dst = g_frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IP6_OFF_DST;
    mmgr_buf_zero(dst, IDEMIP_IP6_ADDR_LEN);
    dst[0] = 0xFFu;
    dst[1] = 0x02u;
    dst[15] = 1u;
    return end;
}

static embed_word owed6_group_option_icmp(void)
{
    return owed6_group_option(IDEMIP_IP6_OPT_ACT_DISCARD_ICMP);
}

static embed_word owed6_group_option_unicast(void)
{
    return owed6_group_option(IDEMIP_IP6_OPT_ACT_DISCARD_UNI);
}

// The Opt Data Len of the one option names more octets than the header has.
static embed_word owed6_option_malformed(void)
{
    const embed_word end = owed6_option(IDEMIP_IP6_OPT_ACT_SKIP);
    g_frame[IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 3u] = 200u;
    return end;
}

// The Hdr Ext Len names more octets than the packet has.
static embed_word owed6_header_length(void)
{
    const embed_word end = owed6_option(IDEMIP_IP6_OPT_ACT_SKIP);
    g_frame[IDEMIP_ETH_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 1u] = 9u;
    return end;
}

// The packet ends inside the header that its Next Header names.
static embed_word owed6_header_cut(void)
{
    const embed_word end = owed6_option(IDEMIP_IP6_OPT_ACT_SKIP);
    const embed_u16 left = 4u;
    idemip_ip6_set_payload_len(g_frame + IDEMIP_ETH_HDR_LEN, left);
    return (embed_word)(end - (IDEMIP_IP6_EXT_UNIT + IDEMIP_UDP_HDR_LEN) + left);
}

// A fragment with a header of the type @p next_hdr behind the Fragment header.
static embed_word owed6_fragment(embed_u8 next_hdr, embed_u16 offset, embed_word data)
{
    static embed_u32 ident = 0x700u;
    ident++;
    const embed_word end =
        build_ip6_fragment(g_frame, build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6), g_remote_ip6,
                           g_local_ip6, next_hdr, offset, EMBED_TRUE, ident, data);
    mmgr_buf_zero(g_frame + end - data, data);
    return end;
}

static embed_word owed6_fragment_length(void)
{
    return owed6_fragment(IDEMIP_IP6_NH_UDP, 0u, 12u);
}

static embed_word owed6_fragment_offset(void)
{
    return owed6_fragment(IDEMIP_IP6_NH_UDP, 65528u, 8u);
}

static embed_word owed6_fragment_no_upper_layer(void)
{
    return owed6_fragment(IDEMIP_IP6_NH_UDP, 0u, 0u);
}

// A first fragment with all of its headers, and an option that runs past its own header.
static embed_word owed6_fragment_option(void)
{
    const embed_word end = owed6_fragment(IDEMIP_IP6_NH_DSTOPTS, 0u, 16u);
    g_frame[end - 16u] = IDEMIP_IP6_NH_UDP;
    g_frame[end - 14u] = IDEMIP_IP6_OPT_PADN;
    g_frame[end - 13u] = 200u;
    return end;
}

// The Destination Options of this fragment have 32 octets, and the fragment has eight of them.
static embed_word owed6_fragment_chain(void)
{
    const embed_word end = owed6_fragment(IDEMIP_IP6_NH_DSTOPTS, 0u, 8u);
    g_frame[end - 7u] = 3u;
    return end;
}
#endif

#if IDEMIP_ENABLE_UDP
static embed_word owed_port4(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN, 0u);
    const embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    return end;
}

#if IDEMIP_ENABLE_IPV6
static embed_word owed_port6(void)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, IDEMIP_IP6_NH_UDP, g_remote_ip6, g_local_ip6, IDEMIP_UDP_HDR_LEN);
    const embed_word end = build_udp(g_frame, off, 4000u, 4001u, 0u);
    seal_udp6(g_frame, off, g_remote_ip6, g_local_ip6);
    return end;
}
#endif
#endif

static const OwedCase g_owed[] = {
#if IDEMIP_ENABLE_IPV4
    {owed4_protocol, 0u, 4u, IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PROTOCOL, "RFC 1122 sec 3.2.2.1 code 2"},
    {owed4_group, 0u, 4u, 0u, 0u, "RFC 1122 sec 3.2.2 has no error for a group"},
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    {owed4_route_goes_on, 0u, 4u, IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_SRC_ROUTE_FAILED,
     "RFC 1122 sec 3.3.5 code 5"},
    {owed4_route_bad, 23u << IDEMIP_ICMP_POINTER_SHIFT, 4u, IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER,
     "RFC 1122 sec 3.2.2.5"},
#else
    {owed4_route_goes_on, 0u, 4u, 0u, 0u, "RFC 6274 sec 3.13.2.3 drops each source route in silence"},
#endif
#if IDEMIP_ENABLE_UDP
    {owed_port4, 0u, 4u, IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, "RFC 1122 sec 4.1.3.1"},
#endif
#endif
#if IDEMIP_ENABLE_IPV6
    {owed6_protocol, IDEMIP_IP6_OFF_NEXT_HDR, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_NEXT_HDR,
     "RFC 8200 sec 4"},
    {owed6_protocol_after_options, 40u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_NEXT_HDR,
     "RFC 8200 sec 4, behind an extension header"},
    {owed6_zero_after_options, 40u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_NEXT_HDR,
     "RFC 8200 sec 4, a Next Header of zero"},
    {owed6_group, 0u, 6u, 0u, 0u, "RFC 4443 sec 2.4 (e.3)"},
    {owed6_routing, 42u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_ERRONEOUS_HDR, "RFC 8200 sec 4.4"},
    {owed6_option_discard, 0u, 6u, 0u, 0u, "RFC 8200 sec 4.2, 01"},
    {owed6_option_icmp, 42u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION, "RFC 8200 sec 4.2, 10"},
    {owed6_option_unicast, 42u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION,
     "RFC 8200 sec 4.2, 11"},
    {owed6_group_option_icmp, 42u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION,
     "RFC 8200 sec 4.2, 10 to a group"},
    {owed6_group_option_unicast, 0u, 6u, 0u, 0u, "RFC 8200 sec 4.2, 11 to a group"},
    {owed6_option_malformed, 43u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_ERRONEOUS_HDR,
     "RFC 4443 sec 3.4, an option past its header"},
    {owed6_header_length, 41u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_ERRONEOUS_HDR,
     "RFC 4443 sec 3.4, a header past the packet"},
    {owed6_header_cut, IDEMIP_IP6_OFF_PAYLOAD_LEN, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_ERRONEOUS_HDR,
     "RFC 4443 sec 3.4, a packet that ends in a header"},
    {owed6_fragment_option, 51u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_ERRONEOUS_HDR,
     "RFC 4443 sec 3.4, an option of a first fragment"},
    {owed6_fragment_length, IDEMIP_IP6_OFF_PAYLOAD_LEN, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM,
     IDEMIP_ICMP6_PP_ERRONEOUS_HDR, "RFC 8200 sec 4.5, the length of a fragment"},
    {owed6_fragment_offset, 42u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_ERRONEOUS_HDR,
     "RFC 8200 sec 4.5, the offset of a fragment"},
    {owed6_fragment_no_upper_layer, 0u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_HEADER_CHAIN,
     "RFC 8200 sec 4.5, no upper-layer header"},
    {owed6_fragment_chain, 0u, 6u, IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_HEADER_CHAIN,
     "RFC 8200 sec 4.5, a chain that goes on in the next fragment"},
#if IDEMIP_ENABLE_UDP
    {owed_port6, 0u, 6u, IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH, "RFC 4443 sec 3.1 code 4"},
#endif
#endif
};
#define OWED_CASES (EMBED_SIZEOF(g_owed) / EMBED_SIZEOF(g_owed[0]))

// The buckets of RFC 1812 sec 4.3.2.8 and RFC 4443 sec 2.4 (f) are full again.
static void owed_refill(void)
{
#if IDEMIP_ENABLE_IPV4
    IcmpIn.clear(icmp_in_mem);
#endif
#if IDEMIP_ENABLE_IPV6
    Icmp6In.clear(icmp6_in_mem);
#endif
}

#endif // IDEMIP_ENABLE_ICMP_ERRORS

// RFC 1122 sec 3.2.2, RFC 4443 sec 3 and RFC 8200 sec 4 have a message for each of these drops, and this host sends it
// with no step of the caller. The message quotes the datagram, and counts as one that ICMP sent.
//
// RFC 1122 sec 3.2.2.5: "A host SHOULD generate Parameter Problem messages."
// RFC 1122 sec 3.3.5: "A host that supports non-local source-routing MUST have a configurable switch to disable
// forwarding, and this switch MUST default to disabled."
// RFC 1122 sec 3.3.8: "Wherever practical, hosts MUST return ICMP error datagrams on detection of an error"
// RFC 1122 sec 3.4: "The transport layer MUST be able to send certain ICMP messages"
//
// RFC 4443 sec 3.4: "it MUST discard the packet and SHOULD originate an ICMPv6 Parameter Problem message to the
// packet's source, indicating the type and location of the problem."
//
// RFC 4443 sec 3.1: "A destination node SHOULD originate a Destination Unreachable message with Code 4 in response to a
// packet for which the transport protocol (e.g., UDP) has no listener"
//
// RFC 7112 sec 5: "SHOULD discard the packet and SHOULD send an ICMPv6 error message to the source address of the
// offending packet"
//
// RFC 7112 sec 5: "then the ICMPv6 error message MUST be Type 4 ('Parameter Problem') and MUST use Code 3 ('First
// Fragment has incomplete IPv6 Header Chain')."
//
// RFC 7112 sec 5: "The Pointer field contained by the ICMPv6 Parameter Problem message MUST be set to zero."
void test_a_drop_sends_the_icmp_error_that_it_owes(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_word i = 0u; i < OWED_CASES; i++)
    {
        const OwedCase *const owed = &g_owed[i];
        const embed_bool v6 = (embed_bool)(owed->ip_version == 6u);
        const IdemIpStatsCounter sent = v6 ? IDEMIP_STAT_ICMP6_OUT_MSGS : IDEMIP_STAT_ICMP4_OUT_MSGS;
        const embed_u32 before = ctr(sent);
        const embed_u32 typed = icmp_out(owed->ip_version, owed->type);
        owed_refill();
        mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
        const embed_word end = owed->build();
        input(work_a, end, 0u, 5u);
        TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DROP) != 0u, owed->what);
        TEST_ASSERT_EQUAL_MESSAGE(owed->type != 0u, (io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u, owed->what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(before + ((owed->type != 0u) ? 1u : 0u), ctr(sent), owed->what);
        if (owed->type == 0u)
        {
            TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
            continue;
        }
        // Explicit cast narrows the read to its width.
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(typed + TYPED(1u), icmp_out(owed->ip_version, owed->type), owed->what);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(owed->type, g_out[0], owed->what);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(owed->code, g_out[1], owed->what);
#if IDEMIP_ENABLE_IPV4
        if (!v6)
        {
            TEST_ASSERT_EQUAL_HEX32(NETMASK4, IDEMIP_ICMP_IN_IO(icmp_in_mem)->err_args.if_mask);
            TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_ICMP_IN_IO(icmp_in_mem)->err_args.now_ms);
        }
#endif
#if IDEMIP_ENABLE_IPV6
        if (v6)
        {
            TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_ICMP6_IN_IO(icmp6_in_mem)->err_args.now_ms);
        }
#endif
        TEST_ASSERT_EQUAL_HEX32_MESSAGE(
            owed->word,
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 4u, .width = MMGR_ENDIAN_32),
            owed->what);
        TEST_ASSERT_EQUAL_UINT_MESSAGE(8u + end - IDEMIP_ETH_HDR_LEN, io->out_len, owed->what);
        TEST_ASSERT_EQUAL_MEMORY_MESSAGE(g_frame + IDEMIP_ETH_HDR_LEN, g_out + 8u, end - IDEMIP_ETH_HDR_LEN,
                                         owed->what);
    }
#endif
}

// RFC 4443 sec 3.1 lets an interface send no Destination Unreachable. A Parameter Problem still goes.
//
// RFC 4443 sec 3.1: "it is recommended that implementations SHOULD allow sending of ICMP destination unreachable
// messages to be disabled, preferably on a per-interface basis."
void test_an_interface_can_send_no_destination_unreachable(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    io->if_args = (DispatchIfArgs){.no_unreachable = EMBED_TRUE};
    Dispatch.if_bind(work_a);
    for (embed_word i = 0u; i < OWED_CASES; i++)
    {
        const OwedCase *const owed = &g_owed[i];
        const embed_u8 unreachable =
            (owed->ip_version == 6u) ? IDEMIP_ICMP6_DEST_UNREACHABLE : (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE;
        const embed_bool goes = (embed_bool)(owed->type != 0u && owed->type != unreachable);
        owed_refill();
        input(work_a, owed->build(), 0u, 5u);
        TEST_ASSERT_EQUAL_MESSAGE(goes, (io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u, owed->what);
        TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_DROP) != 0u, owed->what);
    }
#endif
}

// RFC 4293 sec 5 icmpStatsOutErrors has the messages that ICMP did not send for want of a buffer. The frame is dropped,
// and does not come again. A message that no rule allows is not one of them.
void test_an_icmp_error_with_no_transmit_buffer_counts_as_not_sent(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_word i = 0u; i < OWED_CASES * 2u; i++)
    {
        const OwedCase *const owed = &g_owed[i / 2u];
        const embed_bool small = (embed_bool)((i & 1u) != 0u);
        const IdemIpStatsCounter lost =
            (owed->ip_version == 6u) ? IDEMIP_STAT_ICMP6_OUT_ERRORS : IDEMIP_STAT_ICMP4_OUT_ERRORS;
        const embed_u32 before = ctr(lost);
        owed_refill();
        const embed_word end = owed->build();
        io->input_args = (DispatchInputArgs){.frame = g_frame,
                                             .len = end,
                                             .out = small ? g_out : EMBED_NULL,
                                             .out_cap = small ? 8u : 0u,
                                             .now_ms = 1000u,
                                             .rand = g_rand,
                                             .desc = 5u};
        Dispatch.input(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, owed->what);
        TEST_ASSERT_TRUE_MESSAGE((io->act & IDEMIP_DISPATCH_ACT_SEND) == 0u, owed->what);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(before + ((owed->type != 0u) ? 1u : 0u), ctr(lost), owed->what);
    }
#endif
}

// RFC 1812 sec 4.3.2.8 and RFC 4443 sec 2.4 (f) limit the rate of the errors. One over the limit does not go, and it is
// not a fault of ICMP.
void test_the_icmp_errors_have_a_rate_limit(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_word i = 0u; i < OWED_CASES; i++)
    {
        const OwedCase *const owed = &g_owed[i];
        if (owed->type == 0u)
        {
            continue;
        }
        owed_refill();
        embed_u32 sent = 0u;
        for (embed_u32 turn = 0u; turn < 300u; turn++)
        {
            input(work_a, owed->build(), 0u, 5u);
            sent += ((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u) ? 1u : 0u;
        }
        TEST_ASSERT_GREATER_THAN_UINT32_MESSAGE(0u, sent, owed->what);
        TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(300u, sent, owed->what);
        TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP4_OUT_ERRORS));
        TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP6_OUT_ERRORS));
    }
#endif
}

#if IDEMIP_ENABLE_ICMP_ERRORS
// One reassembly timeout about the @p len octets of g_frame.
static void expire(embed_word len)
{
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    owed_refill();
    mmgr_buf_zero(g_out, EMBED_SIZEOF(g_out));
    io->input_args = (DispatchInputArgs){
        .frame = g_frame, .len = len, .out = g_out, .out_cap = EMBED_SIZEOF(g_out), .now_ms = 1000u};
    Dispatch.time_exceeded(work_a);
}
#endif

// RFC 1122 sec 3.3.2 and RFC 8200 sec 4.5: "an ICMP Time Exceeded" of code 1 goes to the source of the first fragment,
// and quotes it. RFC 792 has none without fragment zero. No frame came in, so no counter of a receive moves.
void test_a_reassembly_timeout_has_a_time_exceeded(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
#if IDEMIP_ENABLE_IPV4
    embed_word end = owed4(253u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF);
    expire(end);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_SEND, io->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_TIME_EXCEEDED, g_out[0]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_TE_REASSEMBLY, g_out[1]);
    TEST_ASSERT_EQUAL_UINT(8u + end - IDEMIP_ETH_HDR_LEN, io->out_len);
    TEST_ASSERT_EQUAL_HEX32(REMOTE_IP4, IDEMIP_ICMP_IN_IO(icmp_in_mem)->dst);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_ICMP4_OUT_MSGS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_IP4_IN_RECEIVES));
    end = owed4(253u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF | 2u);
    expire(end);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, io->act, "RFC 1122 sec 3.2.2 has none about a later fragment");
    TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
#endif
#if IDEMIP_ENABLE_IPV6
    const embed_word end6 = owed6_fragment(253u, 0u, 16u);
    expire(end6);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_SEND, io->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_TIME_EXCEEDED, g_out[0]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_TE_REASSEMBLY, g_out[1]);
    TEST_ASSERT_EQUAL_UINT(8u + end6 - IDEMIP_ETH_HDR_LEN, io->out_len);
    TEST_ASSERT_EQUAL_MEMORY(g_remote_ip6, IDEMIP_ICMP6_IN_IO(icmp6_in_mem)->dst, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_MEMORY(g_local_ip6, IDEMIP_ICMP6_IN_IO(icmp6_in_mem)->src, IDEMIP_IP6_ADDR_LEN);
    g_frame[IDEMIP_ETH_HDR_LEN + IDEMIP_IP6_OFF_DST] = 0xFFu;
    expire(end6);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, io->act, "RFC 4443 sec 2.4 (e.3) has none about a group");
#endif
#endif
}

// A host without the unit of ICMP has no message, and no fault of ICMP to count. An interface with no address of its
// own has one still, because RFC 4443 sec 2.2 (a) has the address that the packet came to. For a group it has none.
void test_an_icmp_error_needs_its_unit_and_an_address(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
#if IDEMIP_ENABLE_IPV4
    const embed_word end = owed4_protocol();
    BIND_WITHOUT(work_a, icmp_in);
    input(work_a, end, 0u, 5u);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP4_OUT_ERRORS));
    BIND_WITHOUT(work_a, netif);
    expire(end);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_SEND, io->act);
    BIND_WITHOUT(work_a, vlan);
    expire(end);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
#endif
#if IDEMIP_ENABLE_IPV6
    const embed_word end6 = owed6_group_option_icmp();
    BIND_WITHOUT(work_a, icmp6_in);
    input(work_a, end6, 0u, 5u);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
    BIND_WITHOUT(work_a, netif);
    input(work_a, end6, 0u, 5u);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(IDEMIP_DISPATCH_ACT_DROP, io->act, "a group, and no address to send from");
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_ICMP6_OUT_ERRORS));
    const embed_word whole = owed6_fragment(253u, 0u, 16u);
    expire(whole);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_SEND, io->act);
    TEST_ASSERT_EQUAL_MEMORY(g_local_ip6, IDEMIP_ICMP6_IN_IO(icmp6_in_mem)->src, IDEMIP_IP6_ADDR_LEN);
    // RFC 4443 sec 2.4 (e.4) and (e.5): a link-layer group address, the broadcast address among them, gets none.
    g_frame[0] = 0x33u;
    expire(whole);
    TEST_ASSERT_EQUAL_HEX32(0u, io->act);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_frame, .src = g_bcast_mac, .bytes = IDEMIP_MAC_LEN);
    expire(whole);
    TEST_ASSERT_EQUAL_HEX32(0u, io->act);
#endif
#endif
}

// The quote is a whole datagram, so a frame with less than one gets no message.
void test_a_reassembly_timeout_with_no_whole_datagram_is_refused(void)
{
#if IDEMIP_ENABLE_ICMP_ERRORS
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    Dispatch.time_exceeded(EMBED_NULL);
#if IDEMIP_ENABLE_IPV4
    const embed_word end = owed4(253u, LOCAL_IP4, IDEMIP_IP4_FLAG_MF);
    for (embed_word len = 0u; len < end; len++)
    {
        expire(len);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
        TEST_ASSERT_EQUAL_HEX32(0u, io->act);
    }
    io->input_args.len = end;
    io->input_args.frame = EMBED_NULL;
    Dispatch.time_exceeded(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    io->input_args.frame = g_frame;
    io->input_args.netif = IDEMIP_NETIF_COUNT;
    Dispatch.time_exceeded(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
#endif
#if IDEMIP_ENABLE_IPV6
    const embed_word end6 = owed6_fragment(253u, 0u, 16u);
    const embed_u16 payload = idemip_ip6_payload_len(g_frame + IDEMIP_ETH_HDR_LEN);
    idemip_ip6_set_payload_len(g_frame + IDEMIP_ETH_HDR_LEN, 0xFFFFu);
    expire(end6);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "the header names 65575 octets");
    idemip_ip6_set_payload_len(g_frame + IDEMIP_ETH_HDR_LEN, payload);
    for (embed_word len = 0u; len < end6; len++)
    {
        expire(len);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_frame + IDEMIP_ETH_OFF_TYPE, .val = IDEMIP_ETHERTYPE_ARP,
               .width = MMGR_ENDIAN_16);
    expire(end6);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
#endif
    Dispatch.clear(work_a);
    expire(60u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    mmgr_buf_zero(work_a + IDEMIP_DISPATCH_OFF_CTX, IDEMIP_DISPATCH_CTX_BYTES - IDEMIP_DISPATCH_OFF_CTX);
    io->status = IDEMIP_OK;
    expire(60u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a borrow that no clear marked");
#endif
}

// RFC 8504 sec 5.3: a packet over a limit "SHOULD be silently discarded", also where its last option would have an
// answer by RFC 8200 sec 4.2. The limits are those of the destination, so a router takes the packet to the next node.
//
// RFC 8504 sec 5.3: "the maximum number SHOULD be configurable, and the default value SHOULD be set to 8."
void test_a_packet_with_too_many_options_is_silently_discarded(void)
{
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IP6_OPTION_LIMITS
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    (void)bind_udp6(4001u);
    for (embed_u32 extra = 0u; extra < 2u; extra++)
    {
        const embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
        const embed_word header = off + IDEMIP_IPV6_HDR_LEN;
        (void)build_ip6(g_frame, off, IDEMIP_IP6_NH_DSTOPTS, g_remote_ip6, g_local_ip6, 24u + IDEMIP_UDP_HDR_LEN);
        g_frame[header] = IDEMIP_IP6_NH_UDP;
        g_frame[header + 1u] = 2u;
        for (embed_word i = 2u; i < 24u; i += 2u)
        {
            g_frame[header + i] = (i < 18u) ? 0x1Eu : IDEMIP_IP6_OPT_PADN;
            g_frame[header + i + 1u] = 0u;
        }
        g_frame[header + 22u] = (extra != 0u) ? 0x9Eu : IDEMIP_IP6_OPT_PADN;
        const embed_word end = build_udp(g_frame, header + 24u, 4000u, 4001u, 0u);
        seal_udp6(g_frame, header + 24u, g_remote_ip6, g_local_ip6);
        const embed_u32 discards = ctr(IDEMIP_STAT_IP6_IN_DISCARDS);
        input(work_a, end, 0u, IDEMIP_DISPATCH_DESC_NONE);
        TEST_ASSERT_EQUAL_INT((extra != 0u) ? IDEMIP_DISPATCH_DROP_IP6_OPTION_LIMIT : IDEMIP_DISPATCH_DROP_NONE,
                              io->drop);
        TEST_ASSERT_EQUAL(extra == 0u, (io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u);
        TEST_ASSERT_EQUAL_UINT32(discards + extra, ctr(IDEMIP_STAT_IP6_IN_DISCARDS));
    }
#else
    TEST_IGNORE_MESSAGE("this build has no limits on options");
#endif
}

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS && IDEMIP_ENABLE_IPV4
// --- the options of UDP, RFC 9868 ----------------------------------------------

// What the binding does with options.
static IdemIpStatus set_options(embed_u16 pcb, embed_u8 *reass, embed_u8 need, embed_u8 need_frag, embed_bool refuse)
{
    IDEMIP_UDP_PCB_IO(udp_mem)->option_args =
        (UdpPcbOptionArgs){.reass = reass, .index = pcb, .need = need, .need_frag = need_frag, .refuse = refuse};
    UdpPcb.set_options(udp_mem);
    return IDEMIP_UDP_PCB_IO(udp_mem)->status;
}

// One datagram of @p data octets with the options of @p args behind it. The octets of its IP payload are the result.
static embed_word with_options(embed_word data, UdpOptionsBuildArgs args)
{
    const embed_word at = (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    (void)build_udp(g_frame, at, 4000u, 4001u, data);
    seal_udp4(g_frame, at, REMOTE_IP4, LOCAL_IP4);
    args.udp = g_frame + at;
    args.cap = EMBED_SIZEOF(g_frame) - at;
    const embed_word len = udp_options.build(&args);
    TEST_ASSERT_NOT_EQUAL(0u, len);
    return len;
}

// The arrival of that IP payload.
static const DispatchIo *udp_arrives(embed_word len)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, len, 0u);
    input(work_a, off + len, 0u, IDEMIP_DISPATCH_DESC_NONE);
    return IDEMIP_DISPATCH_IO(work_a);
}

static void udp_delivered(const DispatchIo *io, embed_word data)
{
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DELIVER, io->act);
    TEST_ASSERT_NOT_NULL(io->udp);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_HDR_LEN + data, idemip_udp_len(io->udp));
}

static void udp_dropped(const DispatchIo *io)
{
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_UDP_OPTIONS, io->drop);
    TEST_ASSERT_NULL(io->udp);
}

// RFC 9868 sec 15: "Options and their processing status (success/fail) MUST be available to the user"
//
// RFC 9868 sec 9: "If the receiver validation of the OCS fails, all options MUST be ignored and the surplus area
// silently discarded."
// RFC 9868 sec 9: "UDP user data that is validated by a correct UDP checksum MUST by default be delivered to the
// application layer, even if the OCS fails"
// RFC 9868 sec 11.1: "In this case, the UDP user data MUST be delivered to the application layer"
// RFC 9868 sec 14: "Unless configuration settings direct otherwise, all options except UNSAFE Options MUST result in
// the UDP user data being passed to the upper layer protocol or application, regardless of whether all options are
// processed, are supported, or succeed."
// RFC 9868 sec 15: "The default value for the setting to drop all packets containing UDP Options MUST be to process
// packets containing UDP Options normally (i.e., not to discard them)."
// RFC 9868 sec 15: "Options and their processing status (success/fail) MUST be available to the user (i.e., application
// layer or upper layer protocol/service), both for the packet and for the fragment set, except for FRAG, NOP, and EOL"
// RFC 9868 sec 15: "all options except UNSAFE Options MUST result in the UDP user data being passed to the application
// layer (unless overridden in the API), regardless of whether all options are processed, supported, or succeed."
// RFC 9868 sec 19: "All UDP Options that fail MUST result in the UDP data still being sent to the application layer by
// default to ensure equivalence with legacy devices."
void test_the_options_of_a_datagram_go_to_its_user(void)
{
    static const UdpOptions set = {
        .present = IDEMIP_UDP_HAS_APC | IDEMIP_UDP_HAS_MDS | IDEMIP_UDP_HAS_REQ, .mds = 1472u, .req = 0x01020304u};
    (void)bind_udp4(4001u);
    embed_word len = with_options(5u, (UdpOptionsBuildArgs){.set = &set});
    const DispatchIo *io = udp_arrives(len);
    udp_delivered(io, 5u);
    TEST_ASSERT_EQUAL_PTR(g_frame + io->payload_off, io->udp);
    TEST_ASSERT_EQUAL_HEX16(set.present, io->udp_datagram_options.present);
    TEST_ASSERT_EQUAL_UINT16(1472u, io->udp_datagram_options.mds);
    TEST_ASSERT_EQUAL_HEX32(0x01020304u, io->udp_datagram_options.req);
    TEST_ASSERT_FALSE(io->udp_datagram_options.apc_failed);
    TEST_ASSERT_EQUAL_HEX16(0u, io->udp_fragment_options.present);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, io->act & IDEMIP_DISPATCH_ACT_SEND,
                                    "the user answers a REQ, and not the library");

    // RFC 9868 sec 9: "If the receiver validation of the OCS fails, all options MUST be ignored". The data stays.
    g_frame[io->payload_off + len - 1u] ^= 0x55u;
    io = udp_arrives(len);
    udp_delivered(io, 5u);
    TEST_ASSERT_EQUAL_HEX16(0u, io->udp_datagram_options.present);

    // A datagram with no surplus area has no options.
    len = with_options(5u, (UdpOptionsBuildArgs){.set = &(const UdpOptions){0}});
    io = udp_arrives(len);
    udp_delivered(io, 5u);
    TEST_ASSERT_EQUAL_HEX16(0u, io->udp_datagram_options.present);
    TEST_ASSERT_EQUAL_UINT32(3u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
}

// The datagram of with_options with its first option as an UNSAFE one of six octets.
static embed_word unsafe_options(embed_word data)
{
    static const UdpOptions set = {.present = IDEMIP_UDP_HAS_REQ};
    const embed_word len = with_options(data, (UdpOptionsBuildArgs){.set = &set});
    embed_u8 *const udp = g_frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    const embed_word end = idemip_udp_len(udp);
    udp[end + 2u] = IDEMIP_UDP_OPT_UNSAFE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = udp + end, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = udp + end,
               .val = idemip_cksum_final(idemip_cksum_accum((embed_u32)(len - end), udp + end, len - end)),
               .width = MMGR_ENDIAN_16);
    return len;
}

// RFC 9868 sec 14 has the user data of an UNSAFE option that is not known dropped. A datagram of no octets has none to
// drop, and a receiver with no options delivers it.
//
// RFC 9868 sec 12: "Receivers supporting UDP Options MUST silently drop the UDP user data of the reassembled datagram
// if any fragment or the entire datagram includes an UNSAFE Option whose Kind is not supported or if an UNSAFE Option
// appears outside the context of a fragment or reassembled fragments."
void test_an_unsafe_option_drops_the_datagram(void)
{
    (void)bind_udp4(4001u);
    udp_dropped(udp_arrives(unsafe_options(4u)));
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
    const DispatchIo *const io = udp_arrives(unsafe_options(0u));
    udp_delivered(io, 0u);
    TEST_ASSERT_EQUAL_HEX16(0u, io->udp_datagram_options.present);
}

// RFC 9868 sec 15: "Datagrams not containing these required options MUST be silently dropped"
//
// RFC 9868 sec 11.3: "UDP packets with incorrect APC Option checksum fields SHOULD be passed to the application with an
// indication of APC Option checksum failure."
// RFC 9868 sec 11.3: "Like all SAFE UDP Options, the APC MUST be silently ignored when failing, unless the receiver has
// been explicitly configured to do otherwise."
// RFC 9868 sec 14: "Unless configuration settings direct otherwise, all options except UNSAFE Options MUST result in
// the UDP user data being passed to the upper layer protocol or application, regardless of whether all options are
// processed, are supported, or succeed."
// RFC 9868 sec 15: "Datagrams not containing these required options MUST be silently dropped and SHOULD be logged."
// RFC 9868 sec 19: "All UDP Options other than UNSAFE ones MUST be ignored if not supported or upon failure (e.g.,
// APC)."
// RFC 9868 sec 19: "All UDP Options that fail MUST result in the UDP data still being sent to the application layer by
// default to ensure equivalence with legacy devices."
void test_a_binding_can_need_or_refuse_options(void)
{
    static const UdpOptions both = {.present = IDEMIP_UDP_HAS_APC | IDEMIP_UDP_HAS_MDS, .mds = 1472u};
    static const UdpOptions one = {.present = IDEMIP_UDP_HAS_MDS, .mds = 1472u};
    static const UdpOptions none = {0};
    const embed_u16 pcb = bind_udp4(4001u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, EMBED_NULL, IDEMIP_UDP_HAS_APC, 0u, EMBED_FALSE));
    udp_delivered(udp_arrives(with_options(4u, (UdpOptionsBuildArgs){.set = &both})), 4u);
    udp_dropped(udp_arrives(with_options(4u, (UdpOptionsBuildArgs){.set = &one})));
    udp_dropped(udp_arrives(with_options(4u, (UdpOptionsBuildArgs){.set = &none})));
    // An APC of other data is no APC for a binding that needs one. RFC 9868 sec 11.3 has it ignored in the others.
    embed_word len = with_options(4u, (UdpOptionsBuildArgs){.set = &both});
    embed_u8 *const udp = g_frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    udp[IDEMIP_UDP_HDR_LEN] ^= 1u;
    seal_udp4(g_frame, (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN, REMOTE_IP4, LOCAL_IP4);
    udp_dropped(udp_arrives(len));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, EMBED_NULL, 0u, 0u, EMBED_FALSE));
    const DispatchIo *const io = udp_arrives(len);
    udp_delivered(io, 4u);
    TEST_ASSERT_TRUE(io->udp_datagram_options.apc_failed);
    // The other options of that area are there.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, EMBED_NULL, IDEMIP_UDP_HAS_MDS, 0u, EMBED_FALSE));
    udp_delivered(udp_arrives(len), 4u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, EMBED_NULL, 0u, 0u, EMBED_TRUE));
    udp_dropped(udp_arrives(with_options(4u, (UdpOptionsBuildArgs){.set = &one})));
    udp_delivered(udp_arrives(with_options(4u, (UdpOptionsBuildArgs){.set = &none})), 4u);
    udp_dropped(udp_arrives(unsafe_options(0u)));
    // An area whose OCS fails is no options.
    len = with_options(4u, (UdpOptionsBuildArgs){.set = &one});
    udp[len - 1u] ^= 0x55u;
    udp_delivered(udp_arrives(len), 4u);
}

// One fragment of the datagram at @p whole, which has its UDP header.
static embed_word one_fragment(const embed_u8 *whole, embed_u16 from, embed_u16 count, embed_u16 rdos, embed_u16 mds)
{
    const UdpOptions set = {.present = (embed_u16)(IDEMIP_UDP_HAS_FRAG | ((mds != 0u) ? IDEMIP_UDP_HAS_MDS : 0u)),
                            .mds = mds,
                            .frag_id = 77u,
                            .frag_offset = from,
                            .frag_last = (embed_bool)(rdos != 0u),
                            .rdos = rdos};
    return with_options(
        0u, (UdpOptionsBuildArgs){.set = &set, .frag_data = whole + IDEMIP_UDP_HDR_LEN + from, .frag_len = count});
}

// RFC 9868 sec 11.4: "Individual UDP fragments MUST NOT be forwarded to the user." The whole datagram is, with its own
// options and with the ones of its fragments.
//
// RFC 9868 sec 11.4: "Reassembly failures at the receiver result in silent discard of any per-fragment options and
// fragment contents, and such failures SHOULD NOT generate zero-length frames to the user."
// RFC 9868 sec 15: "Options and their processing status (success/fail) MUST be available to the user (i.e., application
// layer or upper layer protocol/service), both for the packet and for the fragment set, except for FRAG, NOP, and EOL"
void test_a_datagram_in_udp_fragments_reaches_its_user(void)
{
    static embed_u8 whole[256];
    static const UdpOptions set = {.present = IDEMIP_UDP_HAS_RES, .res = 0x0A0B0C0Du};
    const embed_u16 pcb = bind_udp4(4001u);
    idemip_udp_build(whole, 4000u, 4001u, IDEMIP_UDP_HDR_LEN + 40u);
    fill_bytes(whole + IDEMIP_UDP_HDR_LEN, 0x3C, 40u);
    const embed_word len = udp_options.build(
        &(UdpOptionsBuildArgs){.udp = whole, .cap = EMBED_SIZEOF(whole), .set = &set, .no_ocs = EMBED_TRUE});
    TEST_ASSERT_NOT_EQUAL(0u, len);
    // Explicit casts narrow lengths below 256.
    const embed_u16 rest = (embed_u16)(len - IDEMIP_UDP_HDR_LEN - 24u);
    const embed_u16 rdos = IDEMIP_UDP_HDR_LEN + 40u;

    // A binding with no reassembler takes no fragment.
    udp_dropped(udp_arrives(one_fragment(whole, 0u, 24u, 0u, 1400u)));

    UdpReass.clear(g_udp_reass);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, g_udp_reass, 0u, 0u, EMBED_FALSE));
    const DispatchIo *io = udp_arrives(one_fragment(whole, 0u, 24u, 0u, 1400u));
    TEST_ASSERT_EQUAL_HEX32(0u, io->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_NULL(io->udp);
    TEST_ASSERT_EQUAL_HEX16(0u, io->udp_datagram_options.present);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    udp_dropped(udp_arrives(one_fragment(whole, 0u, 24u, 0u, 1400u))); // the same one again
    io = udp_arrives(one_fragment(whole, 24u, rest, rdos, 1300u));
    udp_delivered(io, 40u);
    TEST_ASSERT_EQUAL_UINT16(pcb, io->pcb);
    TEST_ASSERT_EQUAL_MEMORY(whole + IDEMIP_UDP_HDR_LEN, io->udp + IDEMIP_UDP_HDR_LEN, 40u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_RES, io->udp_datagram_options.present);
    TEST_ASSERT_EQUAL_HEX32(0x0A0B0C0Du, io->udp_datagram_options.res);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_UDP_HAS_MDS, io->udp_fragment_options.present);
    TEST_ASSERT_EQUAL_UINT16(1300u, io->udp_fragment_options.mds);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_UDP_REASS_IO(g_udp_reass)->hold_args.now_ms);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_UDP_REASS_IO(g_udp_reass)->hold_args.netif);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));

    // The row is free again, so the same datagram comes one more time. This binding needs an MDS in each fragment and
    // an RES in the datagram.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          set_options(pcb, g_udp_reass, IDEMIP_UDP_HAS_RES, IDEMIP_UDP_HAS_MDS, EMBED_FALSE));
    udp_dropped(udp_arrives(one_fragment(whole, 0u, 24u, 0u, 0u)));
    TEST_ASSERT_EQUAL_HEX32(0u, udp_arrives(one_fragment(whole, 0u, 24u, 0u, 1400u))->act);
    udp_delivered(udp_arrives(one_fragment(whole, 24u, rest, rdos, 1300u)), 40u);

    // The whole datagram has no APC.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, g_udp_reass, IDEMIP_UDP_HAS_APC, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_HEX32(0u, udp_arrives(one_fragment(whole, 0u, 24u, 0u, 1400u))->act);
    udp_dropped(udp_arrives(one_fragment(whole, 24u, rest, rdos, 1300u)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, g_udp_reass, 0u, 0u, EMBED_FALSE));
    // The datagram has an UNSAFE option in it, and RFC 9868 sec 12 drops the whole.
    whole[IDEMIP_UDP_HDR_LEN + 40u + 2u] = IDEMIP_UDP_OPT_UNSAFE;
    TEST_ASSERT_EQUAL_HEX32(0u, udp_arrives(one_fragment(whole, 0u, 24u, 0u, 1400u))->act);
    udp_dropped(udp_arrives(one_fragment(whole, 24u, rest, rdos, 1300u)));
    // The binding refuses each fragment.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, g_udp_reass, 0u, 0u, EMBED_TRUE));
    udp_dropped(udp_arrives(one_fragment(whole, 0u, 24u, 0u, 1400u)));
}

// RFC 9868 sec 11.8 has the lowest and the highest timestamp of the fragments for the user.
void test_the_user_has_the_lowest_timestamps_of_the_fragments(void)
{
    static embed_u8 whole[64];
    const embed_u16 pcb = bind_udp4(4001u);
    UdpReass.clear(g_udp_reass);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, g_udp_reass, 0u, 0u, EMBED_FALSE));
    idemip_udp_build(whole, 4000u, 4001u, IDEMIP_UDP_HDR_LEN + 32u);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    for (embed_u16 i = 0u; i < 2u; i++)
    {
        const UdpOptions set = {.present = IDEMIP_UDP_HAS_FRAG | IDEMIP_UDP_HAS_TIME | IDEMIP_UDP_HAS_MDS,
                                .mds = (embed_u16)(1300u + (100u * i)),
                                .frag_id = 78u,
                                .frag_offset = (embed_u16)(16u * i),
                                .frag_last = (embed_bool)(i != 0u),
                                .rdos = (embed_u16)((i != 0u) ? IDEMIP_UDP_HDR_LEN + 32u : 0u),
                                .tsval = 500u - (100u * i),
                                .tsecr = 80u + (10u * i)};
        (void)udp_arrives(with_options(
            0u, (UdpOptionsBuildArgs){
                    .set = &set, .frag_data = whole + IDEMIP_UDP_HDR_LEN + (16u * (embed_word)i), .frag_len = 16u}));
    }
    udp_delivered(io, 32u);
    TEST_ASSERT_EQUAL_UINT32(400u, io->udp_tsval_min);
    TEST_ASSERT_EQUAL_UINT32(80u, io->udp_tsecr_min);
    TEST_ASSERT_EQUAL_UINT32(500u, io->udp_fragment_options.tsval);
    TEST_ASSERT_EQUAL_UINT32(90u, io->udp_fragment_options.tsecr);
    TEST_ASSERT_EQUAL_UINT16(1300u, io->udp_fragment_options.mds);
}

// RFC 9868 sec 12: the datagram is dropped "if any fragment or the entire datagram includes an UNSAFE Option whose Kind
// is not supported".
//
// RFC 9868 sec 11.4: "Reassembly failures at the receiver result in silent discard of any per-fragment options and
// fragment contents, and such failures SHOULD NOT generate zero-length frames to the user."
// RFC 9868 sec 12: "Receivers supporting UDP Options MUST silently drop the UDP user data of the reassembled datagram
// if any fragment or the entire datagram includes an UNSAFE Option whose Kind is not supported or if an UNSAFE Option
// appears outside the context of a fragment or reassembled fragments."
void test_an_unsafe_option_in_a_udp_fragment_drops_the_datagram(void)
{
    static embed_u8 whole[64];
    const embed_u16 pcb = bind_udp4(4001u);
    UdpReass.clear(g_udp_reass);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(pcb, g_udp_reass, 0u, 0u, EMBED_FALSE));
    embed_word len = one_fragment(whole, 0u, 16u, 0u, 1400u);
    embed_u8 *const udp = g_frame + IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    udp[IDEMIP_UDP_HDR_LEN + 2u + IDEMIP_UDP_OPT_LEN_FRAG] = IDEMIP_UDP_OPT_UNSAFE;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = udp + IDEMIP_UDP_HDR_LEN, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(
        magna_extremitas.wr, EndianCfg, .dst = udp + IDEMIP_UDP_HDR_LEN,
        .val = idemip_cksum_final(idemip_cksum_accum((embed_u32)(len - IDEMIP_UDP_HDR_LEN), udp + IDEMIP_UDP_HDR_LEN,
                                                     (embed_word)(len - IDEMIP_UDP_HDR_LEN))),
        .width = MMGR_ENDIAN_16);
    udp_dropped(udp_arrives(len));
    udp_dropped(udp_arrives(one_fragment(whole, 0u, 16u, 0u, 1400u)));
    udp_dropped(udp_arrives(one_fragment(whole, 16u, 16u, IDEMIP_UDP_HDR_LEN + 32u, 0u)));
}
#endif

// --- a datagram to a group, to each binding -------------------------------------------------------

#if IDEMIP_ENABLE_UDP_GROUPS

#define GROUP4 0xE8010203u
#define GROUP4_ANY 0xE1010203u // RFC 4607 sec 4.1 has EXCLUDE mode for no group of 232/8
#define GROUP_PORT 5004u

static embed_u8 *udp_group_mem;
static const embed_u8 g_group6[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x3E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0x05};

// The unit of the groups goes into the receive path, with the tables that the suite has.
static void group_unit(void)
{
    if (udp_group_mem == EMBED_NULL)
    {
        idemip_test_borrow(&udp_group_mem, IDEMIP_UDP_GROUP_BORROW, idemip_owner_udp_group);
    }
    UdpGroup.clear(udp_group_mem);
    IDEMIP_UDP_GROUP_IO(udp_group_mem)->bind_args = (UdpGroupBindArgs){.igmp = igmp_mem, .mld6 = mld6_mem};
    UdpGroup.bind(udp_group_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_GROUP_IO(udp_group_mem)->status);
    IDEMIP_DISPATCH_IO(work_a)->bind_args.udp.group = udp_group_mem;
    Dispatch.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_DISPATCH_IO(work_a)->status);
}

// A binding to each address at the port of the group. It is in no group yet.
static embed_u16 group_socket_of(embed_u8 ip_version, embed_bool lite, embed_bool zero_cksum_rx)
{
    static const embed_u8 any[IDEMIP_IP6_ADDR_LEN] = {0u};
    UdpPcbIo *const up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = ip_version;
    up->open_args.lite = lite;
    UdpPcb.open(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    const embed_u16 pcb = up->index;
    // Each binding shares the port with the others.
    up->opt_args = (UdpPcbOptArgs){.index = pcb,
                                   .flags = IDEMIP_UDP_PCB_FLAG_SHARED,
                                   .ttl = 1u,
                                   .mcast_ttl = 1u,
                                   .zero_cksum_rx = zero_cksum_rx,
                                   .cksum_len_rx = (embed_u16)(lite ? IDEMIP_UDPLITE_COV_MIN : IDEMIP_UDPLITE_COV_ALL)};
    UdpPcb.set_opts(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    up->bind_args = (UdpPcbAddrArgs){.ip = any, .index = pcb, .port = GROUP_PORT};
    UdpPcb.bind(udp_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, up->status);
    return pcb;
}

static embed_u16 group_socket(void)
{
    return group_socket_of(4u, EMBED_FALSE, EMBED_FALSE);
}

static void group_listen4_to(embed_u32 to, embed_u16 pcb, IdemIpUdpGroupMode mode, embed_u32 source)
{
    embed_u8 group[4];
    embed_u8 from[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = group, .val = to, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = from, .val = source, .width = MMGR_ENDIAN_32);
    IDEMIP_UDP_GROUP_IO(udp_group_mem)->listen_args = (UdpGroupListenArgs){
        .group = group, .sources = from, .pcb = pcb, .nsrc = 1u, .ip_version = 4u, .mode = mode, .rand = 1u};
    UdpGroup.listen(udp_group_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_GROUP_IO(udp_group_mem)->status);
}

static void group_listen4(embed_u16 pcb, IdemIpUdpGroupMode mode, embed_u32 source)
{
    group_listen4_to(GROUP4, pcb, mode, source);
}

static const DispatchIo *group_datagram4_to(embed_u32 to, embed_u32 source)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, source, to, IDEMIP_UDP_HDR_LEN + 8u, 0u);
    const embed_word end = build_udp(g_frame, off, 4000u, GROUP_PORT, 8u);
    seal_udp4(g_frame, off, source, to);
    input(work_a, end, 0u, 3u);
    return IDEMIP_DISPATCH_IO(work_a);
}

static const DispatchIo *group_datagram4(embed_u32 source)
{
    return group_datagram4_to(GROUP4, source);
}

static void group_listen6(embed_u16 pcb, const embed_u8 *source)
{
    IDEMIP_UDP_GROUP_IO(udp_group_mem)->listen_args = (UdpGroupListenArgs){.group = g_group6,
                                                                           .sources = source,
                                                                           .pcb = pcb,
                                                                           .nsrc = 1u,
                                                                           .ip_version = 6u,
                                                                           .mode = IDEMIP_UDP_GROUP_INCLUDE,
                                                                           .rand = 1u};
    UdpGroup.listen(udp_group_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_GROUP_IO(udp_group_mem)->status);
}

static void group_datagram6(embed_bool lite, embed_bool sealed)
{
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV6);
    off = build_ip6(g_frame, off, (embed_u8)(lite ? IDEMIP_UDPLITE_PROTO : IDEMIP_IP6_NH_UDP), g_remote_ip6, g_group6,
                    IDEMIP_UDP_HDR_LEN + 8u);
    const embed_word end = build_udp(g_frame, off, 4000u, GROUP_PORT, 8u);
    if (lite)
    {
        UdpLiteIo *const ul = IDEMIP_UDPLITE_IO(udplite_mem);
        ul->build_args = (UdpLiteBuildArgs){.dgram = g_frame + off,
                                            .src = g_remote_ip6,
                                            .dst = g_group6,
                                            .ip_payload_len = IDEMIP_UDP_HDR_LEN + 8u,
                                            .src_port = 4000u,
                                            .dst_port = GROUP_PORT,
                                            .ip_version = 6u};
        UdpLite.build(udplite_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ul->status);
    }
    else if (sealed)
    {
        seal_udp6(g_frame, off, g_remote_ip6, g_group6);
    }
    else
    {
        idemip_udp_set_cksum(g_frame + off, 0u);
    }
    input(work_a, end, 0u, 3u);
}

static void group_given(embed_u16 pcb, embed_bool more)
{
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DELIVER | (more ? IDEMIP_DISPATCH_ACT_MORE : 0u), io->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_UDP, io->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(pcb, io->pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NONE, io->drop);
    TEST_ASSERT_EQUAL_PTR(g_frame, io->frame);
    TEST_ASSERT_EQUAL_UINT16(3u, io->desc);
    // The application reads the source and the destination from the IP header.
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ETH_HDR_LEN, io->ip_off);
}

// RFC 9776 sec 3.2: "if a packet arrives on interface i, destined to multicast address m, with source address a, it
// will be delivered on socket s1 but not on socket s2."
//
// RFC 4607 sec 4.2: "An incoming datagram destined to an SSM address MUST be delivered by the IP module to all sockets
// that have indicated (via Subscribe) a desire to receive data that matches the datagram's source address, destination
// address, and arriving interface."
// RFC 4607 sec 4.2: "It MUST NOT be delivered to other sockets."
// RFC 4607 sec 1: "Hosts, routers, applications, and protocols that use these addresses MUST comply with the policies
// outlined in this document."
// RFC 4607 sec 4.1: "Host operating systems SHOULD provide a way for a host to determine both the source and the
// destination address to which a datagram was sent."
// RFC 4607 sec 6: "the IP module MUST filter packets it receives from the link layer before delivering them to the
// socket layer."
void test_a_group_datagram_reaches_each_binding_that_takes_its_source(void)
{
    group_unit();
    const embed_u16 first = group_socket();
    const embed_u16 other = group_socket();
    const embed_u16 third = group_socket();
    const embed_u16 none = group_socket();
    group_listen4(first, IDEMIP_UDP_GROUP_INCLUDE, REMOTE_IP4);
    group_listen4(other, IDEMIP_UDP_GROUP_INCLUDE, OTHER_IP4);
    group_listen4(third, IDEMIP_UDP_GROUP_INCLUDE, REMOTE_IP4);
    (void)none;

    (void)group_datagram4(REMOTE_IP4);
    group_given(first, EMBED_TRUE);
    Dispatch.udp_next(work_a);
    group_given(third, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS), "one datagram counts one time");
    Dispatch.udp_next(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_DISPATCH_IO(work_a)->status, "nobody else takes it");
    // No borrow, and one that no clear made ready.
    Dispatch.udp_next(EMBED_NULL);
    static embed_u8 *raw;
    if (raw == EMBED_NULL)
    {
        idemip_test_borrow(&raw, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    }
    mmgr_buf_zero(raw, IDEMIP_DISPATCH_BORROW);
    IDEMIP_DISPATCH_IO(raw)->act = IDEMIP_DISPATCH_ACT_MORE;
    Dispatch.udp_next(raw);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_DISPATCH_IO(raw)->status);

    (void)group_datagram4(OTHER_IP4);
    group_given(other, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
}

// A source that no binding takes: the interface has the group for another source, and the datagram ends with no error.
void test_a_group_datagram_that_no_binding_takes(void)
{
    group_unit();
    const embed_u16 pcb = group_socket();
    group_listen4_to(GROUP4_ANY, pcb, IDEMIP_UDP_GROUP_EXCLUDE, REMOTE_IP4);
    const DispatchIo *io = group_datagram4_to(GROUP4_ANY, REMOTE_IP4);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_NO_PCB, io->drop);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, io->out_len, "RFC 1122 sec 3.2.2 has no error about a group");
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_NO_PORTS));
    (void)group_datagram4_to(GROUP4_ANY, OTHER_IP4);
    group_given(pcb, EMBED_FALSE);
}

// The datagram of a host goes to one binding, also where two share its port. A path with no unit of the groups gives a
// datagram to a group to one binding too.
void test_one_binding_has_the_datagram_of_a_host(void)
{
    group_unit();
    const embed_u16 first = group_socket();
    (void)group_socket();
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, LOCAL_IP4, IDEMIP_UDP_HDR_LEN + 8u, 0u);
    const embed_word end = build_udp(g_frame, off, 4000u, GROUP_PORT, 8u);
    seal_udp4(g_frame, off, REMOTE_IP4, LOCAL_IP4);
    input(work_a, end, 0u, 3u);
    group_given(first, EMBED_FALSE);

    group_listen4(first, IDEMIP_UDP_GROUP_INCLUDE, REMOTE_IP4);
    IDEMIP_DISPATCH_IO(work_a)->bind_args.udp.group = EMBED_NULL;
    Dispatch.bind(work_a);
    (void)group_datagram4(REMOTE_IP4);
    group_given(first, EMBED_FALSE);
}

// RFC 6936 sec 4 item 5 lets a datagram with a zero checksum go only to a binding that asked for it, and each binding
// of a group asks for itself.
void test_each_binding_of_a_group_has_its_own_rule_for_a_zero_checksum(void)
{
    group_unit();
    const embed_u16 strict = group_socket_of(6u, EMBED_FALSE, EMBED_FALSE);
    const embed_u16 open = group_socket_of(6u, EMBED_FALSE, EMBED_TRUE);
    group_listen6(strict, g_remote_ip6);
    group_listen6(open, g_remote_ip6);
    group_datagram6(EMBED_FALSE, EMBED_TRUE);
    group_given(strict, EMBED_TRUE);
    Dispatch.udp_next(work_a);
    group_given(open, EMBED_FALSE);
#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
    group_datagram6(EMBED_FALSE, EMBED_FALSE);
    group_given(open, EMBED_FALSE);
#endif
}

// UDP-Lite has the groups too, and its ports are not the ones of UDP.
void test_a_group_datagram_of_udp_lite(void)
{
    group_unit();
    (void)group_socket_of(6u, EMBED_FALSE, EMBED_FALSE);
    const embed_u16 first = group_socket_of(6u, EMBED_TRUE, EMBED_FALSE);
    const embed_u16 second = group_socket_of(6u, EMBED_TRUE, EMBED_FALSE);
    group_listen6(first, g_remote_ip6);
    group_listen6(second, g_remote_ip6);
    group_datagram6(EMBED_TRUE, EMBED_TRUE);
    group_given(first, EMBED_TRUE);
    TEST_ASSERT_NULL(IDEMIP_DISPATCH_IO(work_a)->udp);
    Dispatch.udp_next(work_a);
    group_given(second, EMBED_FALSE);
}

#if IDEMIP_ENABLE_UDP_OPTIONS

static const DispatchIo *group_arrives(embed_word len)
{
    const embed_word at = (embed_word)IDEMIP_ETH_HDR_LEN + IDEMIP_IPV4_HDR_LEN;
    idemip_udp_build(g_frame + at, 4000u, GROUP_PORT, idemip_udp_len(g_frame + at));
    seal_udp4(g_frame, at, REMOTE_IP4, GROUP4);
    embed_word off = build_eth(g_frame, g_local_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    off = build_ip4(g_frame, off, IDEMIP_IP4_PROTO_UDP, REMOTE_IP4, GROUP4, len, 0u);
    input(work_a, off + len, 0u, 3u);
    return IDEMIP_DISPATCH_IO(work_a);
}

// Each binding has its own rules for the options of RFC 9868. A binding that refuses the datagram keeps it from no
// other one, and the datagram is in udpInErrors only where each binding refuses it.
void test_the_options_of_a_group_datagram_are_for_each_binding(void)
{
    group_unit();
    const embed_u16 first = group_socket();
    const embed_u16 second = group_socket();
    group_listen4(first, IDEMIP_UDP_GROUP_INCLUDE, REMOTE_IP4);
    group_listen4(second, IDEMIP_UDP_GROUP_INCLUDE, REMOTE_IP4);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(first, EMBED_NULL, IDEMIP_UDP_HAS_APC, 0u, EMBED_FALSE));
    static const UdpOptions set = {.present = IDEMIP_UDP_HAS_RES, .res = 7u};
    embed_word len = with_options(8u, (UdpOptionsBuildArgs){.set = &set});
    const DispatchIo *io = group_arrives(len);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP | IDEMIP_DISPATCH_ACT_MORE, io->act);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_UDP_OPTIONS, io->drop);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
    Dispatch.udp_next(work_a);
    group_given(second, EMBED_FALSE);
    TEST_ASSERT_EQUAL_HEX32(7u, io->udp_datagram_options.res);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));

    // The first one takes it now, and the second one alone refuses it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(first, EMBED_NULL, 0u, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(second, EMBED_NULL, IDEMIP_UDP_HAS_APC, 0u, EMBED_FALSE));
    (void)group_arrives(len);
    group_given(first, EMBED_TRUE);
    Dispatch.udp_next(work_a);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
    TEST_ASSERT_EQUAL_UINT32(2u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, ctr(IDEMIP_STAT_UDP_IN_ERRORS), "one binding took the datagram");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(first, EMBED_NULL, IDEMIP_UDP_HAS_APC, 0u, EMBED_FALSE));
    (void)group_arrives(len);
    Dispatch.udp_next(work_a);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_DROP, io->act);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, ctr(IDEMIP_STAT_UDP_IN_ERRORS), "a datagram that nobody took is one error");
}

// RFC 9868 sec 11.4 has a space of its own for the fragments of each binding, so each one makes the datagram whole
// itself.
void test_each_binding_of_a_group_makes_a_fragmented_datagram_whole(void)
{
    static embed_u8 whole[64];
    group_unit();
    const embed_u16 first = group_socket();
    const embed_u16 second = group_socket();
    group_listen4(first, IDEMIP_UDP_GROUP_INCLUDE, REMOTE_IP4);
    group_listen4(second, IDEMIP_UDP_GROUP_INCLUDE, REMOTE_IP4);
    static embed_u8 *other;
    if (other == EMBED_NULL)
    {
        idemip_test_borrow(&other, IDEMIP_UDP_REASS_BORROW, idemip_owner_udp_reass);
    }
    UdpReass.clear(g_udp_reass);
    UdpReass.clear(other);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(first, g_udp_reass, 0u, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(second, other, 0u, 0u, EMBED_FALSE));
    fill_bytes(whole, 0x3C, EMBED_SIZEOF(whole));
    const DispatchIo *io = group_arrives(one_fragment(whole, 0u, 16u, 0u, 0u));
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_DISPATCH_ACT_MORE, io->act);
    Dispatch.udp_next(work_a);
    TEST_ASSERT_EQUAL_HEX32(0u, io->act);
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    (void)group_arrives(one_fragment(whole, 16u, 16u, IDEMIP_UDP_HDR_LEN + 32u, 0u));
    group_given(first, EMBED_TRUE);
    TEST_ASSERT_EQUAL_MEMORY(whole + IDEMIP_UDP_HDR_LEN, io->udp + IDEMIP_UDP_HDR_LEN, 32u);
    Dispatch.udp_next(work_a);
    group_given(second, EMBED_FALSE);
    TEST_ASSERT_EQUAL_MEMORY(whole + IDEMIP_UDP_HDR_LEN, io->udp + IDEMIP_UDP_HDR_LEN, 32u);
    TEST_ASSERT_EQUAL_UINT32(1u, ctr(IDEMIP_STAT_UDP_IN_DATAGRAMS));
    TEST_ASSERT_EQUAL_UINT32(0u, ctr(IDEMIP_STAT_UDP_IN_ERRORS));
}

#endif

#endif // IDEMIP_ENABLE_UDP_GROUPS
