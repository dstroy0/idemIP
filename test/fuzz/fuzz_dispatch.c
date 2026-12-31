// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fuzz_dispatch.c
 * @brief Dispatch.input, driven by libFuzzer, from a state each input starts over from.
 *
 * The receive path is one entry over one frame, and it allocates nothing, so a fuzzer needs no
 * driver, no socket and no allocator interposition: it needs the borrows, a frame, and the four
 * numbers the caller reads for it. That is the whole harness. RFC 1122 sec 3.1 is what it walks -
 * the link layer, the internet layer, the transport layer and the address checks between them -
 * and a mutated frame is exactly the input those steps are written to survive.
 *
 * WHAT THE INPUT IS
 * -----------------
 * A sequence of frames, each a two-octet big-endian length and that many octets. A record naming
 * more octets than remain is fed as what remains, so a mutation that truncates the input still
 * produces a frame, and a truncated frame is a case the walk has to answer for. One input is one
 * sequence: the state is cleared and rebuilt before the first record and carried across the rest,
 * which is what lets a sequence reach the states a single frame cannot - RFC 791 sec 3.2 and RFC
 * 8200 sec 4.5 reassembly, RFC 826's pending queue, and the RFC 9293 sec 3.10.7 machine past the
 * first segment.
 *
 * WHY IT REPRODUCES
 * -----------------
 * Every borrow is cleared and rebound at the head of each input, and the clock and the random word
 * are functions of the record index alone, so the same file gives the same walk on every run and
 * on every machine. A crash file is the whole reproduction, and `Dispatch.input` is a function of
 * its borrow, so the state it crashed from is in the file too.
 *
 * WHAT IT ASSERTS
 * ---------------
 * A crash is not the only finding. The invariants below are the ones the interface states, and
 * each is checked after every frame, so a frame that breaks one is reported as a crash by a
 * harness that would otherwise only see a segfault.
 */

#include "fuzz/trace_out.h"
#include "src/idemip.h"
#include "src/tcp/tcp_out.h"

#include "cellularum_laboro/cellularum_laboro.h"

#include "src/udp/udp_defines.h"
#include "support/borrows.h"
#include "support/idemip_os.h"

#ifdef IDEMIP_FUZZ_STANDALONE
#include "fuzz/replay_main.h"
#endif

// The interface this node answers on. The addresses are RFC 5737 sec 3's TEST-NET-1 and RFC 3849's
// documentation prefix, so nothing here names a host that exists.
#define FUZZ_LOCAL_IP4 0xC0000201u // 192.0.2.1
#define FUZZ_NETMASK4 0xFFFFFF00u  // /24
#define FUZZ_GATEWAY4 0xC00002FEu  // 192.0.2.254
#define FUZZ_UDP_PORT 5001u
#define FUZZ_TCP_PORT 5002u
#define FUZZ_REMOTE_IP4 0xC0000209u // 192.0.2.9
#define FUZZ_ACTIVE_PORT 5003u      // the local port of the connections in SYN-SENT
#define FUZZ_PEER_PORT 40000u       // their remote port
#define FUZZ_ACTIVE_ISS 0x20000000u // their one sequence number in flight
#define FUZZ_OLD_PORT 40001u        // the remote port of the connection in TIME-WAIT
#define FUZZ_OLD_SND 0x30000000u    // its SND.NXT
#define FUZZ_OLD_RCV 0x10000000u    // its RCV.NXT
#define FUZZ_OLD_TS 0x00100000u     // its TS.Recent

#define FUZZ_FRAME_MAX 2048u
#define FUZZ_CANARY 0xA5u

static const embed_u8 fuzz_local_mac[6] = {0x02u, 0x00u, 0x5Eu, 0x10u, 0x00u, 0x01u};
#if IDEMIP_ENABLE_IPV6
// Behind the capability that reads them: a build without IPv6 has no address to give the interface
// and no ::1 for the loopback, and a constant nothing names is a warning the two-build run refuses.
static const embed_u8 fuzz_local_ip6[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                            0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x01u};
#if IDEMIP_ENABLE_TCP
static const embed_u8 fuzz_remote_ip6[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                             0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x09u};
#endif
static const embed_u8 fuzz_lo6[16] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u};
#endif

// One array per borrow, which is the whole footprint: the library holds no file-scope mutable of
// its own. The dispatch borrow carries a tail of canary octets so a write past
// IDEMIP_DISPATCH_BORROW is a finding here and not a corruption somewhere later.
#define WORK_BYTES ((embed_word)(IDEMIP_DISPATCH_BORROW + 64u))
static embed_u8 *work;
#define STATS_MEM_BYTES ((embed_word)(IDEMIP_STATS_BORROW))
static embed_u8 *stats_mem;
#define PHY_MEM_BYTES ((embed_word)(IDEMIP_PHY_BORROW))
static embed_u8 *phy_mem;
#define NETIF_MEM_BYTES ((embed_word)(IDEMIP_NETIF_BORROW))
static embed_u8 *netif_mem;
#define LOOPIF_MEM_BYTES ((embed_word)(IDEMIP_LOOPIF_BORROW))
static embed_u8 *loopif_mem;
#define VLAN_MEM_BYTES ((embed_word)(IDEMIP_VLAN_BORROW))
static embed_u8 *vlan_mem;
#if IDEMIP_ENABLE_IPV4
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
#if IDEMIP_ENABLE_IRDP_ROUTER
#define IRDP_MEM_BYTES ((embed_word)(IDEMIP_IRDP_ROUTER_BORROW) + 16u)
static embed_u8 *irdp_mem;
#endif
#if IDEMIP_ENABLE_IRDP_HOST
#define IRDP_HOST_MEM_BYTES ((embed_word)(IDEMIP_IRDP_HOST_BORROW) + 16u)
static embed_u8 *irdp_host_mem;
#endif
#endif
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
#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
#define RAW_MEM_BYTES ((embed_word)(IDEMIP_RAW_PCB_BORROW))
static embed_u8 *raw_mem;
#if IDEMIP_ENABLE_ICMP_PROBE
#define PROBE_MEM_BYTES ((embed_word)(IDEMIP_ICMP_PROBE_BORROW) + 16u)
static embed_u8 *probe_mem;
#endif
#endif
#if IDEMIP_ENABLE_UDP
#define UDP_MEM_BYTES ((embed_word)(IDEMIP_UDP_PCB_BORROW))
static embed_u8 *udp_mem;
#define UDPLITE_MEM_BYTES ((embed_word)(IDEMIP_UDPLITE_BORROW))
static embed_u8 *udplite_mem;
#if IDEMIP_ENABLE_UDP_OPTIONS
#define UDP_REASS_MEM_BYTES ((embed_word)(IDEMIP_UDP_REASS_BORROW) + 16u)
static embed_u8 *udp_reass_mem;
#endif
#endif
#if IDEMIP_ENABLE_TCP
#define TCP_PCB_MEM_BYTES ((embed_word)(IDEMIP_TCP_PCB_BORROW))
static embed_u8 *tcp_pcb_mem;
#define TCP_IN_MEM_BYTES ((embed_word)(IDEMIP_TCP_IN_BORROW))
static embed_u8 *tcp_in_mem;
#define TCP_ISN_MEM_BYTES ((embed_word)(IDEMIP_TCP_ISN_BORROW))
static embed_u8 *tcp_isn_mem;
#if IDEMIP_ENABLE_IP_OUTPUT
#define TCP_OUT_MEM_BYTES ((embed_word)(IDEMIP_TCP_OUT_BORROW) + 64u)
static embed_u8 *tcp_out_mem;
#endif
#if IDEMIP_ENABLE_TCP_AO
#define TCP_AO_MEM_BYTES ((embed_word)(IDEMIP_TCP_AO_BORROW))
static embed_u8 *tcp_ao_mem;
// The key of the peers in 192.0.2.128/25. seed_corpus.py signs with the same octets. Each other peer has no key.
static const embed_u8 g_ao_key[] = {'t', 'e', 's', 't', 'v', 'e', 'c', 't', 'o', 'r'};
#define FUZZ_AO_PREFIX 0xC0000280u
#endif
// The harness seeds the generator of the ISS with this RFC 6528 sec 3 secret. Any value serves.
static const embed_u8 g_isn_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x5Au, 0xA5u, 0x3Cu, 0xC3u};
#endif

// The frame is copied out of the fuzzer's buffer so the walk reads a span this harness owns: the
// sanitizer then reports a read past the length as a read past this array, at the octet it
// happened on.
//
// Both carry a word of slack behind the octets a frame may occupy, which is what a driver's
// receive buffer has: IDEMIP_DMA_BUF_STRIDE is wider than a frame.
static embed_u8 frame[FUZZ_FRAME_MAX + EMBED_SIZEOF(embed_word)];
static embed_u8 out[FUZZ_FRAME_MAX + EMBED_SIZEOF(embed_word)];

#ifndef IDEMIP_FUZZ_STANDALONE
// The fuzzer of clang has no output for an input. The replay has this flag from replay_main.h.
static const int fuzz_verbose = 0;
#endif

// A finding that is not a crash. The trap is what libFuzzer records, and the string is what the
// crash report carries back.
#define FUZZ_CHECK(cond, why)                                                                                          \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            (void)IDEMIP_OS_SAY(IDEMIP_OS_ERR, "idemIP fuzz invariant: " why "\n");                                    \
            idemip_os_crash();                                                                                         \
        }                                                                                                              \
    } while (0)

#if IDEMIP_ENABLE_TCP
// An active OPEN whose SYN is in flight. An ICMP error can quote it (RFC 9293 sec 3.9.2.2).
static void fuzz_active_open(embed_u8 ip_version, const embed_u8 *local, const embed_u8 *remote)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->open_args.ip_version = ip_version;
    TcpPcb.open(tcp_pcb_mem);
    FUZZ_CHECK(tp->status == IDEMIP_OK, "no TCB was free for the active OPEN");
    const embed_u16 pcb = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.index = pcb, .ip = local, .port = (embed_u16)FUZZ_ACTIVE_PORT};
    TcpPcb.bind(tcp_pcb_mem);
    tp->addr.connect = (TcpPcbAddrArgs){.index = pcb, .ip = remote, .port = (embed_u16)FUZZ_PEER_PORT};
    TcpPcb.connect(tcp_pcb_mem);
    tp->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    tp->vars.iss = FUZZ_ACTIVE_ISS;
    tp->vars.snd_una = FUZZ_ACTIVE_ISS;
    tp->vars.snd_nxt = FUZZ_ACTIVE_ISS + 1u;
    tp->vars.rcv_wnd = IDEMIP_TCP_WND;
    tp->ctl.rcv_buff = IDEMIP_TCP_WND;
    tp->state = IDEMIP_TCP_STATE_SYN_SENT;
    TcpPcb.store(tcp_pcb_mem);
    FUZZ_CHECK(tp->status == IDEMIP_OK, "the active OPEN would not enter SYN-SENT");
}

#if IDEMIP_ENABLE_IPV4
// A connection in TIME-WAIT at the port of the IPv4 listener, with timestamps. A newer SYN takes its place (RFC 6191).
static void fuzz_time_wait(const embed_u8 *local, const embed_u8 *remote)
{
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->open_args.ip_version = 4u;
    TcpPcb.open(tcp_pcb_mem);
    FUZZ_CHECK(tp->status == IDEMIP_OK, "no TCB was free for the connection in TIME-WAIT");
    const embed_u16 pcb = tp->index;
    tp->addr.bind = (TcpPcbAddrArgs){.index = pcb, .ip = local, .port = (embed_u16)FUZZ_TCP_PORT};
    TcpPcb.bind(tcp_pcb_mem);
    tp->addr.connect = (TcpPcbAddrArgs){.index = pcb, .ip = remote, .port = (embed_u16)FUZZ_OLD_PORT};
    TcpPcb.connect(tcp_pcb_mem);
    // sec 3.3.2 draws CLOSED to SYN-SENT, and that to TIME-WAIT.
    static const IdemIpTcpState path[] = {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_TIME_WAIT};
    for (embed_word i = 0u; i < EMBED_SIZEOF(path) / EMBED_SIZEOF(path[0]); i++)
    {
        tp->pcb_args.index = pcb;
        TcpPcb.load(tcp_pcb_mem);
        tp->vars.snd_una = FUZZ_OLD_SND;
        tp->vars.snd_nxt = FUZZ_OLD_SND;
        tp->vars.rcv_nxt = FUZZ_OLD_RCV;
        tp->vars.rcv_up = FUZZ_OLD_RCV;
        tp->vars.rcv_wnd = IDEMIP_TCP_WND;
        tp->ctl.rcv_buff = IDEMIP_TCP_WND;
        tp->ctl.rcv_read = FUZZ_OLD_RCV;
        tp->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_TS_OK;
        tp->ctl.ts_recent = FUZZ_OLD_TS;
        tp->state = path[i];
        TcpPcb.store(tcp_pcb_mem);
        FUZZ_CHECK(tp->status == IDEMIP_OK, "the connection would not enter TIME-WAIT");
    }
}
#endif
#endif

#if IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
// The proxy node of RFC 8335, with each query of each source permitted, so a mutation of a request reaches each lookup.
static void fuzz_probe_open(void)
{
    static const embed_u8 any[IDEMIP_ICMP_PROBE_ADDR_BYTES];
    static const embed_u8 name[] = {'e', 't', 'h', '0'};
    IcmpProbe.clear(probe_mem);
    IcmpProbeIo *const io = IDEMIP_ICMP_PROBE_IO(probe_mem);
    io->bind_args.netif = netif_mem;
#if IDEMIP_ENABLE_IPV4
    io->bind_args.arp = arp_mem;
#endif
    IcmpProbe.bind(probe_mem);
    io->if_args = (IcmpProbeIfArgs){.name = name, .name_len = EMBED_SIZEOF(name)};
    IcmpProbe.if_set(probe_mem);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the proxy node took no name");
    io->set_args = (IcmpProbeSetArgs){.on = EMBED_TRUE, .local = EMBED_TRUE, .remote = EMBED_TRUE};
    IcmpProbe.set(probe_mem);
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        io->permit_args = (IcmpProbePermitArgs){.prefix = any, .ip_version = version, .allow = 0x1Fu};
        IcmpProbe.permit(probe_mem);
    }
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_ROUTER
// The interface advertises its one address from the start of each input.
static void fuzz_irdp_open(void)
{
    static const IrdpRouterAddress address = {.addr = FUZZ_LOCAL_IP4, .netmask = FUZZ_NETMASK4};
    static const IrdpRouterCfg cfg = {.addresses = &address, .count = 1u};
    IrdpRouterIo *const io = IDEMIP_IRDP_ROUTER_IO(irdp_mem);
    io->bind_args.cfg = &cfg;
    IrdpRouter.bind(irdp_mem);
    io->time_args = (IrdpRouterTimeArgs){.now_ms = 0u, .rand = 0u};
    IrdpRouter.start(irdp_mem);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the interface would not advertise");
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_HOST
// The same interface as one of a host, which takes each advertisement.
static void fuzz_irdp_host_open(void)
{
    static const IrdpHostAddress address = {.addr = FUZZ_LOCAL_IP4, .netmask = FUZZ_NETMASK4};
    static const IrdpHostCfg cfg = {.addresses = &address, .count = 1u};
    IrdpHostIo *const io = IDEMIP_IRDP_HOST_IO(irdp_host_mem);
    io->bind_args.cfg = &cfg;
    IrdpHost.bind(irdp_host_mem);
    io->time_args = (IrdpHostTimeArgs){.now_ms = 0u, .rand = 0u};
    IrdpHost.start(irdp_host_mem);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the host would not start router discovery");
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT

// --- the send path ------------------------------------------------------------
// A ring whose driver has no buffer for one claim in five and refuses one commit in seven, so the send path stops and
// goes on at each of its steps. Each frame that it takes is one that a peer can read.

#define FUZZ_FAR_IP4 0xCB007105u // 203.0.113.5, which no seed quotes but the ones about a path
#define OUTPUT_MEM_BYTES ((embed_word)(IDEMIP_OUTPUT_BORROW) + 16u)
static embed_u8 *output_mem;
#if IDEMIP_ENABLE_FORWARD
#define FORWARD_MEM_BYTES ((embed_word)(IDEMIP_FORWARD_BORROW) + 16u)
static embed_u8 *forward_mem;
static embed_u8 *ip4_forward_mem;
#if IDEMIP_ENABLE_IPV6
static embed_u8 *ip6_forward_mem;
#endif
#endif
static embed_u8 *tx_dma_mem;
static embed_u8 *route_mem;
static embed_u8 *pmtu4_mem;
#if IDEMIP_ENABLE_IP4_IDENT
static embed_u8 *ident_mem;
#endif
#if IDEMIP_ENABLE_IPV6
static embed_u8 *select_mem;
static embed_u8 *flow6_mem;
static embed_u8 *nd6_mem;
#if IDEMIP_ENABLE_IP6_IDENT
static embed_u8 *ident6_mem;
#endif
#endif
ParsMemoriaeInternae(fuzz_rx, IDEMIP_RX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
ParsMemoriaeInternae(fuzz_tx, IDEMIP_TX_DESCRIPTORS *IDEMIP_DMA_BUF_STRIDE);
static embed_u32 fuzz_claims;
static embed_u32 fuzz_buffers;
static embed_u32 fuzz_commits;
#if IDEMIP_ENABLE_IP4_SECURITY
static embed_bool fuzz_secured; // the interface has the parameters of RFC 1108
#endif
static embed_u8 *fuzz_claimed;

static embed_u8 *fuzz_tx_claim(embed_word len)
{
    fuzz_claims++;
    if (len > IDEMIP_DMA_BUF_STRIDE || (fuzz_claims % 5u) == 0u)
    {
        return EMBED_NULL;
    }
    fuzz_claimed =
        mmgr_pars_storage_fuzz_tx + ((embed_word)(fuzz_buffers & (IDEMIP_TX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
    fuzz_buffers++;
    return fuzz_claimed;
}

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
// The link takes Confidential to Secret, and a datagram with no option is Confidential on it (RFC 1108 sec 2.5).
static const Ip4SecurityTerm fuzz_authorities[] = {{.all = 0u, .any = IDEMIP_IP4_SECURITY_AUTHORITIES}};
static const Ip4SecuritySystem fuzz_system = {.in = {fuzz_authorities, 1u},
                                              .out = {fuzz_authorities, 1u},
                                              .level_max = IDEMIP_IP4_SECURITY_TOP_SECRET,
                                              .level_min = IDEMIP_IP4_SECURITY_UNCLASSIFIED};
static const Ip4SecurityPort fuzz_port = {.system = &fuzz_system,
                                          .in = {fuzz_authorities, 1u},
                                          .out = {fuzz_authorities, 1u},
                                          .implicit = {.authority = 0u, .level = IDEMIP_IP4_SECURITY_CONFIDENTIAL},
                                          .authority_error = IDEMIP_IP4_SECURITY_GENSER,
                                          .level_max = IDEMIP_IP4_SECURITY_SECRET,
                                          .level_min = IDEMIP_IP4_SECURITY_CONFIDENTIAL};

// RFC 1108 sec 2.7.3: "PORT-LEVEL-MAX >= DG-LEVEL >= PORT-LEVEL-MIN and DG-AUTHORITY =< PORT-AUTHORITY-OUT"
static embed_bool fuzz_label_ok(const embed_u8 *hdr)
{
    Ip4SecurityLabel label;
    embed_u8 problem = 0u;
    const Ip4SecurityReadArgs args = {.hdr = hdr, .port = &fuzz_port, .label = &label, .problem = &problem};
    return (embed_bool)(ip4_security.read(&args) == IDEMIP_IP4_SECURITY_OK &&
                        ip4_security.may_send(&fuzz_port, &label));
}
#endif

static embed_bool fuzz_tx_commit(embed_word len)
{
    fuzz_commits++;
    if ((fuzz_commits % 7u) == 0u)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *const data = fuzz_claimed + IDEMIP_ETH_HDR_LEN;
    FUZZ_CHECK(len >= IDEMIP_ETH_HDR_LEN + 46u && len <= IDEMIP_DMA_FRAME_MAX, "a frame of no legal length went out");
    FUZZ_TRACE("frame", fuzz_claimed, len);
    if (idemip_eth_type(fuzz_claimed) == IDEMIP_ETHERTYPE_IPV4)
    {
        FUZZ_CHECK(idemip_ip4_verify(data, (embed_word)(len - IDEMIP_ETH_HDR_LEN)) == IDEMIP_OK,
                   "a header that no peer takes went out");
        FUZZ_CHECK(idemip_ip4_src(data) == FUZZ_LOCAL_IP4,
                   "a datagram went out from an address that is not this host's");
        FUZZ_CHECK((idemip_ip4_dst(data) & 0xFF000000u) != 0x7F000000u, "a loopback address got to the link");
        FUZZ_CHECK(idemip_ip4_ttl(data) != 0u, "a datagram went out with no time to live");
#if IDEMIP_ENABLE_IP4_SECURITY
        FUZZ_CHECK(!fuzz_secured || fuzz_label_ok(data),
                   "a datagram went out with a label that the link does not take");
#endif
    }
#if IDEMIP_ENABLE_IPV6
    else if (idemip_eth_type(fuzz_claimed) == IDEMIP_ETHERTYPE_IPV6)
    {
        const embed_word packet_len = (embed_word)IDEMIP_IPV6_HDR_LEN + idemip_ip6_payload_len(data);
        FUZZ_CHECK(idemip_ip6_version(data) == 6u && packet_len <= len - IDEMIP_ETH_HDR_LEN,
                   "a packet that is longer than its frame went out");
        FUZZ_CHECK(idemip_ip6_hop_limit(data) != 0u, "a packet went out with no hop left");
        FUZZ_CHECK(idemip_bytes_eq(idemip_ip6_src(data), fuzz_local_ip6, IDEMIP_IP6_ADDR_LEN),
                   "a packet went out from an address that is not this host's");
        FUZZ_CHECK(idemip_ip6_addr_type(idemip_ip6_dst(data)) != IDEMIP_IP6_TYPE_LOOPBACK,
                   "a loopback address of IPv6 got to the link");
    }
#endif
    else
    {
        FUZZ_CHECK(idemip_eth_type(fuzz_claimed) == IDEMIP_ETHERTYPE_ARP && idemip_arp_is_ethernet_ipv4(data),
                   "a frame of no known type went out");
    }
    return EMBED_TRUE;
}

static IdemIpPhyLink fuzz_link(void)
{
    const IdemIpPhyLink link = {IDEMIP_PHY_SPEED_100, 1u, 1u};
    return link;
}
static const embed_u8 *fuzz_mac(void)
{
    return fuzz_local_mac;
}
static embed_word fuzz_rx_claim(const embed_u8 **at)
{
    (void)at;
    return 0u;
}
static void fuzz_rx_open(void)
{
    // This ring receives nothing: each frame of the harness goes to the entry itself.
}
static void fuzz_rx_release(const embed_u8 *at)
{
    (void)at;
}
static void fuzz_cache(const void *at, embed_word len)
{
    (void)at;
    (void)len;
}
static embed_bool fuzz_mdio_read(embed_u8 addr, embed_u8 reg, embed_u16 *value)
{
    (void)addr;
    (void)reg;
    *value = 0u;
    return EMBED_TRUE;
}
static embed_bool fuzz_mdio_write(embed_u8 addr, embed_u8 reg, embed_u16 value)
{
    (void)addr;
    (void)reg;
    (void)value;
    return EMBED_TRUE;
}
static const IdemIpPhyDriver fuzz_driver = {.link = fuzz_link,
                                            .mac = fuzz_mac,
                                            .rx_claim = fuzz_rx_claim,
                                            .rx_open = fuzz_rx_open,
                                            .rx_release = fuzz_rx_release,
                                            .tx_claim = fuzz_tx_claim,
                                            .tx_commit = fuzz_tx_commit,
                                            .cache_invalidate = fuzz_cache,
                                            .cache_clean = fuzz_cache,
                                            .mdio_read = fuzz_mdio_read,
                                            .mdio_write = fuzz_mdio_write};

#if IDEMIP_ENABLE_FORWARD
// The node is a router where it has a send path, so a datagram for another host goes through the forwarding unit.
static void fuzz_forward_open(void)
{
    idemip_test_borrow(&forward_mem, FORWARD_MEM_BYTES, idemip_owner_forward);
    idemip_test_borrow(&ip4_forward_mem, (embed_word)(IDEMIP_IP4_FORWARD_BORROW), idemip_owner_ip4_forward);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = forward_mem, .val = FUZZ_CANARY, .bytes = FORWARD_MEM_BYTES);
    Ip4Forward.clear(ip4_forward_mem);
    Forward.clear(forward_mem);
    ForwardIo *const io = IDEMIP_FORWARD_IO(forward_mem);
    io->bind_args = (ForwardBindArgs){.stats = stats_mem,
                                      .netif = netif_mem,
                                      .output = output_mem,
                                      .ip4_addr = ip4_addr_mem,
                                      .ip4_route = route_mem,
                                      .ip4_forward = ip4_forward_mem};
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&ip6_forward_mem, (embed_word)(IDEMIP_IP6_FORWARD_BORROW), idemip_owner_ip6_forward);
    Ip6Forward.clear(ip6_forward_mem);
    io->bind_args.ip6_forward = ip6_forward_mem;
#endif
    Forward.bind(forward_mem);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the forwarding unit would not bind");
    io->if_args = (ForwardIfArgs){.index = 0u};
#if IDEMIP_ENABLE_IPV6
    io->if_args.nd6 = nd6_mem;
#endif
    Forward.if_bind(forward_mem);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the interface would not go to the forwarding unit");
}
#endif

#if IDEMIP_RUNS_SIXRD_IF && IDEMIP_NETIF_COUNT > 2u
// The last row of the interface table is a 6rd tunnel over the one link. The remote host is its relay, and the domain
// is the one site, so the addresses of the other seeds are good in the tunnel too.
#define FUZZ_TUNNEL ((embed_u8)(IDEMIP_NETIF_COUNT - 1u))
static embed_u8 *sixrd_mem;
static embed_u8 *tunnel_nd6_mem;

static void fuzz_tunnel_open(embed_u8 *receive)
{
    static const SixrdDomain domain = {
        .prefix = {0x20u, 0x01u, 0x0Du, 0xB8u}, .relay = FUZZ_REMOTE_IP4, .prefix_len = 32u, .mask_len = 32u};
    idemip_test_borrow(&sixrd_mem, (embed_word)(IDEMIP_SIXRD_IF_BORROW), idemip_owner_sixrd_if);
    idemip_test_borrow(&tunnel_nd6_mem, (embed_word)(IDEMIP_ND6_BORROW), idemip_owner_nd6);
    embed_u8 *const unit = sixrd_mem;
    FUZZ_CHECK(unit != EMBED_NULL, "the tunnel has no borrow");
    Nd6.clear(tunnel_nd6_mem);
    SixrdIf.clear(unit);
    SixrdIfIo *const io = IDEMIP_SIXRD_IF_IO(unit);
    io->bind_args = (SixrdIfBindArgs){.netif = netif_mem, .nd6 = tunnel_nd6_mem, .index = FUZZ_TUNNEL};
    SixrdIf.bind(unit);
    io->up_args = (SixrdIfUpArgs){.domain = domain, .site = FUZZ_LOCAL_IP4};
    SixrdIf.up(unit);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the tunnel would not come up");
    OutputIo *const send = IDEMIP_OUTPUT_IO(output_mem);
    send->bind_args.sixrd = sixrd_mem;
    Output.bind(output_mem);
    send->if_args = (OutputIfArgs){.nd6 = tunnel_nd6_mem, .index = FUZZ_TUNNEL};
    Output.if_bind(output_mem);
    FUZZ_CHECK(send->status == IDEMIP_OK, "the tunnel would not go to the send path");
#if IDEMIP_ENABLE_FORWARD
    IDEMIP_FORWARD_IO(forward_mem)->if_args = (ForwardIfArgs){.nd6 = tunnel_nd6_mem, .index = FUZZ_TUNNEL};
    Forward.if_bind(forward_mem);
#endif
    IDEMIP_DISPATCH_IO(receive)->bind_args.sixrd = sixrd_mem;
}
#endif

#if IDEMIP_RUNS_DSLITE_IF && IDEMIP_NETIF_COUNT > 2u
// The second row is a DS-Lite tunnel over the same link, and the remote host is its AFTR. The link gets its address of
// IPv4 back when the tunnel is up, so one build has both kinds of a tunnel.
#define FUZZ_B4 1u
static embed_u8 *dslite_mem;

static void fuzz_b4_open(embed_u8 *receive)
{
    static const embed_u8 aftr[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 9u};
    NetifIo *const nf = IDEMIP_NETIF_IO(netif_mem);
    idemip_test_borrow(&dslite_mem, (embed_word)(IDEMIP_DSLITE_IF_BORROW), idemip_owner_dslite_if);
    embed_u8 *const unit = dslite_mem;
    FUZZ_CHECK(unit != EMBED_NULL, "the tunnel to the AFTR has no borrow");
    DsliteIf.clear(unit);
    DsliteIfIo *const io = IDEMIP_DSLITE_IF_IO(unit);
    io->bind_args = (DsliteIfBindArgs){.netif = netif_mem, .index = FUZZ_B4};
    DsliteIf.bind(unit);
    nf->addr4_args = (NetifAddr4Args){.index = 0u};
    Netif.set_addr4(netif_mem);
    io->up_args.aftr = aftr;
    DsliteIf.up(unit);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the tunnel to the AFTR would not come up");
    nf->addr4_args =
        (NetifAddr4Args){.addr = FUZZ_LOCAL_IP4, .netmask = FUZZ_NETMASK4, .gw = FUZZ_GATEWAY4, .index = 0u};
    Netif.set_addr4(netif_mem);
    OutputIo *const send = IDEMIP_OUTPUT_IO(output_mem);
    send->if_args = (OutputIfArgs){.dslite = dslite_mem, .index = FUZZ_B4};
    Output.if_bind(output_mem);
    FUZZ_CHECK(send->status == IDEMIP_OK, "the tunnel to the AFTR would not go to the send path");
#if IDEMIP_ENABLE_FORWARD
    IDEMIP_FORWARD_IO(forward_mem)->if_args = (ForwardIfArgs){.index = FUZZ_B4};
    Forward.if_bind(forward_mem);
#endif
    IDEMIP_DISPATCH_IO(receive)->if_args = (DispatchIfArgs){.dslite = dslite_mem, .index = FUZZ_B4};
    Dispatch.if_bind(receive);
    FUZZ_CHECK(IDEMIP_DISPATCH_IO(receive)->status == IDEMIP_OK, "the receive path would not take the tunnel");
}
#endif

static void fuzz_output_open(void)
{
    fuzz_claims = 0u;
    fuzz_buffers = 0u;
    fuzz_commits = 0u;
    idemip_test_borrow(&output_mem, OUTPUT_MEM_BYTES, idemip_owner_output);
    idemip_test_borrow(&tx_dma_mem, IDEMIP_DMA_BORROW, idemip_owner_dma);
    idemip_test_borrow(&route_mem, (embed_word)(IDEMIP_IP4_ROUTE_BORROW), idemip_owner_ip4_route);
    idemip_test_borrow(&pmtu4_mem, (embed_word)(IDEMIP_PMTU4_BORROW), idemip_owner_pmtu4);
    Pmtu4.clear(pmtu4_mem);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = output_mem, .val = FUZZ_CANARY, .bytes = OUTPUT_MEM_BYTES);
    Dma.clear(tx_dma_mem);
    IDEMIP_DMA_IO(tx_dma_mem)->bind_args =
        (DmaBindArgs){.drv = &fuzz_driver, .rx_base = mmgr_pars_storage_fuzz_rx, .tx_base = mmgr_pars_storage_fuzz_tx};
    Dma.bind(tx_dma_mem);
    FUZZ_CHECK(IDEMIP_DMA_IO(tx_dma_mem)->status == IDEMIP_OK, "the ring would not bind");
    Ip4Route.clear(route_mem);
    Output.clear(output_mem);
    OutputIo *const send = IDEMIP_OUTPUT_IO(output_mem);
    send->bind_args = (OutputBindArgs){.stats = stats_mem,
                                       .netif = netif_mem,
                                       .loopif = loopif_mem,
                                       .vlan = vlan_mem,
                                       .arp = arp_mem,
                                       .ip4_addr = ip4_addr_mem,
                                       .ip4_route = route_mem,
                                       .igmp = igmp_mem,
                                       .pmtu4 = pmtu4_mem};
#if IDEMIP_ENABLE_IP4_IDENT
    static const embed_u8 ident_key[64] = {5u, 6u, 7u};
    idemip_test_borrow(&ident_mem, (embed_word)(IDEMIP_IP4_IDENT_BORROW), idemip_owner_ip4_ident);
    IDEMIP_IP4_IDENT_IO(ident_mem)->key = ident_key;
    IDEMIP_IP4_IDENT_IO(ident_mem)->start = 0u;
    Ip4Ident.clear(ident_mem);
    send->bind_args.ip4_ident = ident_mem;
#endif
#if IDEMIP_ENABLE_IPV6
    static const embed_u8 key6[64] = {8u, 9u, 10u};
    idemip_test_borrow(&select_mem, IDEMIP_IP6_SELECT_BORROW, idemip_owner_ip6_select);
    idemip_test_borrow(&flow6_mem, (embed_word)(IDEMIP_FLOW6_BORROW), idemip_owner_flow6);
    idemip_test_borrow(&nd6_mem, (embed_word)(IDEMIP_ND6_BORROW), idemip_owner_nd6);
    Ip6Select.clear(select_mem);
    Flow6.clear(flow6_mem);
    IDEMIP_FLOW6_IO(flow6_mem)->seed_args.key = key6;
    Flow6.seed(flow6_mem);
    Nd6.clear(nd6_mem);
    IDEMIP_ND6_IO(nd6_mem)->prefix_args = (Nd6PrefixArgs){
        .prefix = fuzz_local_ip6, .lifetime_s = IDEMIP_ND6_LIFETIME_INFINITE, .prefix_len = 64u, .on_link = EMBED_TRUE};
    Nd6.prefix_set(nd6_mem);
    send->bind_args.ip6_select = select_mem;
    send->bind_args.flow6 = flow6_mem;
    send->bind_args.mld6 = mld6_mem;
#if IDEMIP_ENABLE_IP6_IDENT
    idemip_test_borrow(&ident6_mem, (embed_word)(IDEMIP_IP6_IDENT_BORROW), idemip_owner_ip6_ident);
    Ip6Ident.clear(ident6_mem);
    IDEMIP_IP6_IDENT_IO(ident6_mem)->key = key6;
    Ip6Ident.seed(ident6_mem);
    send->bind_args.ip6_ident = ident6_mem;
#endif
#endif
    Output.bind(output_mem);
    FUZZ_CHECK(send->status == IDEMIP_OK, "the send path would not bind");
    send->if_args = (OutputIfArgs){.dma = tx_dma_mem};
#if IDEMIP_ENABLE_IPV6
    send->if_args.nd6 = nd6_mem;
#endif
    Output.if_bind(output_mem);
    FUZZ_CHECK(send->status == IDEMIP_OK, "the ring would not go to the send path");
    IDEMIP_IGMP_IO(igmp_mem)->bind_args.output = output_mem;
    Igmp.bind(igmp_mem);
#if IDEMIP_ENABLE_IPV6
    IDEMIP_MLD6_IO(mld6_mem)->bind_args.output = output_mem;
    Mld6.bind(mld6_mem);
#endif
}

#if IDEMIP_ENABLE_IPV6

// A packet to a group and one to a neighbor, with octets of the input as the extension headers of the second. The
// neighbor gives no answer, so the packet ends as a Destination Unreachable to this host.
static void fuzz_output6(embed_u32 now_ms)
{
    static const embed_u8 payload[1300] = {0u};
    static const embed_u8 all_nodes[16] = {0xFFu, 0x02u, [15] = 0x01u};
    static const embed_u8 neighbor[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x77u};
    OutputIo *const send = IDEMIP_OUTPUT_IO(output_mem);
    send->send6_args = (OutputSend6Args){.payload = payload,
                                         .dst = all_nodes,
                                         .payload_len = EMBED_SIZEOF(payload),
                                         .proto = IDEMIP_IP6_NH_UDP,
                                         .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send6(output_mem);
    FUZZ_CHECK(send->status != IDEMIP_ERR, "the input took the path to a group of IPv6 away");
    send->send6_args.dst = neighbor;
    send->send6_args.ext = frame;
    send->send6_args.ext_len = 24u;
    send->send6_args.ext_type = IDEMIP_IP6_NH_DSTOPTS;
    Output.send6(output_mem);
    FUZZ_CHECK(send->status != IDEMIP_ERR || send->error == IDEMIP_OUTPUT_ERR_ARGS,
               "extension headers of the input took the path to a neighbor away");
    send->send6_args.ext_len = 0u;
    Output.send6(output_mem);
    FUZZ_CHECK(send->status != IDEMIP_ERR, "the input took the path to a neighbor away");
    Nd6Io *const nd = IDEMIP_ND6_IO(nd6_mem);
    nd->tick_args = (Nd6TickArgs){.now_ms = now_ms, .rand = now_ms};
    Nd6.tick(nd6_mem);
    if (nd->status == IDEMIP_OK && nd->solicit)
    {
        send->solicit6_args =
            (OutputSolicit6Args){.target = nd->target, .mac = nd->multicast ? EMBED_NULL : nd->lladdr, .netif = 0u};
        Output.solicit6(output_mem);
        FUZZ_CHECK(send->status != IDEMIP_ERR, "the host has no address for a solicitation");
    }
}

#endif

#if IDEMIP_ENABLE_TCP
// The application writes on each connection that is open, and takes what came. It closes the ones that the peer closed.
// Then each timer that is due runs.
static void fuzz_tcp(embed_u32 now_ms)
{
    static const embed_u8 text[700] = {0x5Au};
    TcpOutIo *const unit = IDEMIP_TCP_OUT_IO(tcp_out_mem);
    TcpPcbIo *const table = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    for (embed_u16 pcb = 0u; pcb < IDEMIP_TCP_PCBS; pcb++)
    {
        table->pcb_args.index = pcb;
        TcpPcb.load(tcp_pcb_mem);
        if (table->status != IDEMIP_OK || table->state < IDEMIP_TCP_STATE_ESTABLISHED)
        {
            continue;
        }
        const IdemIpTcpState state = table->state;
        const embed_u32 waits = table->vars.rcv_nxt - table->ctl.rcv_read;
        FUZZ_CHECK(waits <= table->ctl.rcv_buff + 1u, "the application has more than the receive window ever let in");
        // Explicit cast reads a distance in the sequence space as signed.
        FUZZ_CHECK((embed_i32)(table->vars.snd_nxt - table->vars.snd_una) >= 0, "SND.UNA is past SND.NXT");
        unit->run_args =
            (TcpOutRunArgs){.pcb = pcb, .now_ms = now_ms, .len = (embed_u16)((waits < 600u) ? waits : 600u)};
        TcpOut.taken(tcp_out_mem);
        FUZZ_CHECK(unit->status == IDEMIP_OK, "the application could not take its data");
        unit->run_args = (TcpOutRunArgs){.data = text, .len = EMBED_SIZEOF(text), .pcb = pcb, .now_ms = now_ms};
        TcpOut.write(tcp_out_mem);
        const embed_bool open =
            (embed_bool)(state == IDEMIP_TCP_STATE_ESTABLISHED || state == IDEMIP_TCP_STATE_CLOSE_WAIT);
        FUZZ_CHECK(open == (embed_bool)(unit->status != IDEMIP_ERR), "a write does not follow the state");
        if (state == IDEMIP_TCP_STATE_CLOSE_WAIT)
        {
            TcpOut.close(tcp_out_mem);
            FUZZ_CHECK(unit->status == IDEMIP_OK, "a close in CLOSE-WAIT was refused");
        }
    }
    embed_u32 turns = 0u;
    do
    {
        unit->run_args.now_ms = now_ms;
        TcpOut.tick(tcp_out_mem);
        turns++;
    } while (unit->status == IDEMIP_OK && turns < 256u);
    FUZZ_CHECK(turns < 256u, "a timer of TCP runs without an end");
    for (embed_word i = IDEMIP_TCP_OUT_BORROW; i < TCP_OUT_MEM_BYTES; i++)
    {
        FUZZ_CHECK(tcp_out_mem[i] == FUZZ_CANARY, "a write landed past IDEMIP_TCP_OUT_BORROW");
    }
}
#endif

// The turns of a tick, and what the last frame left in the loopback interface.
static void fuzz_output(embed_u32 now_ms)
{
    OutputIo *const send = IDEMIP_OUTPUT_IO(output_mem);
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    FUZZ_CHECK((io->act & IDEMIP_DISPATCH_ACT_SEND) == 0u, "a message stayed with the caller");
#if IDEMIP_ENABLE_TCP
    FUZZ_CHECK((io->act & IDEMIP_DISPATCH_ACT_TCP) == 0u || (io->tcp_act & IDEMIP_TCP_IN_ACT_RST) == 0u,
               "a reset stayed with the caller");
    FUZZ_CHECK((io->act & IDEMIP_DISPATCH_ACT_TCP) == 0u || (io->tcp_act & IDEMIP_TCP_IN_ACT_ACK) == 0u,
               "an acknowledgment stayed with the caller");
#endif
#if IDEMIP_ENABLE_TCP
    // The acknowledgments of the batch. This reads the result block of the frame, so it follows each check of that.
    IDEMIP_DISPATCH_IO(work)->tcp_args.now_ms = now_ms;
    for (unsigned turn = 0u; turn <= IDEMIP_TCP_PCBS; turn++)
    {
        Dispatch.tcp_ack(work);
        FUZZ_CHECK(io->status != IDEMIP_ERR, "a flush of the acknowledgments was refused");
    }
    fuzz_tcp(now_ms);
#endif
    send->now_ms = now_ms;
    // A datagram to a host behind the gateway, by whatever path the input left in the table.
    static const embed_u8 payload[600] = {0u};
    send->send4_args = (OutputSend4Args){.payload = payload,
                                         .payload_len = EMBED_SIZEOF(payload),
                                         .dst = FUZZ_FAR_IP4,
                                         .proto = IDEMIP_IP4_PROTO_UDP,
                                         .netif = IDEMIP_OUTPUT_NETIF_ANY};
    Output.send4(output_mem);
    FUZZ_CHECK(send->status != IDEMIP_ERR, "the input took the path to a far host away");
    FUZZ_CHECK(send->path.mtu >= IDEMIP_IP4_MIN_FORWARD_MTU, "a path MTU below the minimum of RFC 791");
    FUZZ_CHECK(send->path.next_hop != FUZZ_LOCAL_IP4, "the path to a far host goes to this host");
    // One to a group that this host is in, and the Reports that a Query asked for.
    send->send4_args.dst = IDEMIP_IGMP_ALL_SYSTEMS;
    Output.send4(output_mem);
    FUZZ_CHECK(send->status != IDEMIP_ERR, "the input took the path to a group away");
    IgmpIo *const groups = IDEMIP_IGMP_IO(igmp_mem);
    groups->tick_args = (IgmpTickArgs){.now_ms = now_ms + (IDEMIP_IGMP_V3_UNSOLICITED_MS * 60u), .rand = now_ms};
    Igmp.tick(igmp_mem);
#if IDEMIP_ENABLE_IPV6
    Mld6Io *const listeners = IDEMIP_MLD6_IO(mld6_mem);
    listeners->tick_args = (Mld6TickArgs){.now_ms = now_ms, .rand = now_ms};
    Mld6.tick(mld6_mem);
    FUZZ_CHECK(listeners->status == IDEMIP_OK && !listeners->owe.report && !listeners->owe.done && !listeners->owe.v2,
               "an MLD message stayed with the caller");
#endif
    FUZZ_CHECK(!groups->owe.report && !groups->owe.leave && !groups->owe.v3, "an IGMP message stayed with the caller");
#if IDEMIP_ENABLE_IPV6
    fuzz_output6(now_ms);
#endif
    embed_u32 turns = 0u;
    do
    {
        Output.tick(output_mem);
        turns++;
    } while (send->status == IDEMIP_OK && turns < 256u);
    FUZZ_CHECK(turns < 256u, "the send path does not end its turns");
#if IDEMIP_ENABLE_FORWARD && IDEMIP_ENABLE_ICMP_ERRORS
    for (Output.undelivered(output_mem); send->status == IDEMIP_OK; Output.undelivered(output_mem))
    {
        IDEMIP_DISPATCH_IO(work)->input_args = (DispatchInputArgs){.frame = send->back.frame,
                                                                   .len = send->back.len,
                                                                   .out = out,
                                                                   .out_cap = EMBED_SIZEOF(out),
                                                                   .now_ms = now_ms,
                                                                   .desc = IDEMIP_DISPATCH_DESC_NONE};
        Dispatch.undelivered(work);
    }
#endif
#if IDEMIP_ENABLE_FORWARD
    for (embed_word i = IDEMIP_FORWARD_BORROW; i < FORWARD_MEM_BYTES; i++)
    {
        FUZZ_CHECK(forward_mem[i] == FUZZ_CANARY, "a write landed past IDEMIP_FORWARD_BORROW");
    }
#endif
    for (embed_word i = IDEMIP_OUTPUT_BORROW; i < OUTPUT_MEM_BYTES; i++)
    {
        FUZZ_CHECK(output_mem[i] == FUZZ_CANARY, "a write landed past IDEMIP_OUTPUT_BORROW");
    }
    Loopif.claim(loopif_mem);
    Loopif.release(loopif_mem);
}

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY && IDEMIP_ENABLE_IP_OUTPUT
static void fuzz_secure(void)
{
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.security = &fuzz_port;
    Netif.set_security(netif_mem);
    FUZZ_CHECK(ni->status == IDEMIP_OK, "the interface would not take its security parameters");
}
#endif

static void fuzz_wire(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_dispatch);
    idemip_test_borrow(&stats_mem, STATS_MEM_BYTES, idemip_owner_stats);
    idemip_test_borrow(&phy_mem, PHY_MEM_BYTES, idemip_owner_phy);
    idemip_test_borrow(&netif_mem, NETIF_MEM_BYTES, idemip_owner_netif);
    idemip_test_borrow(&loopif_mem, LOOPIF_MEM_BYTES, idemip_owner_loopif);
    idemip_test_borrow(&vlan_mem, VLAN_MEM_BYTES, idemip_owner_vlan);
#if IDEMIP_ENABLE_IPV4
    idemip_test_borrow(&arp_mem, ARP_MEM_BYTES, idemip_owner_arp);
    idemip_test_borrow(&ip4_addr_mem, IP4_ADDR_MEM_BYTES, idemip_owner_ip4_addr);
    idemip_test_borrow(&ip4_reass_mem, IP4_REASS_MEM_BYTES, idemip_owner_ip4_reass);
    idemip_test_borrow(&icmp_in_mem, ICMP_IN_MEM_BYTES, idemip_owner_icmp_in);
    idemip_test_borrow(&igmp_mem, IGMP_MEM_BYTES, idemip_owner_igmp);
#if IDEMIP_ENABLE_IRDP_ROUTER
    idemip_test_borrow(&irdp_mem, IRDP_MEM_BYTES, idemip_owner_irdp_router);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = irdp_mem, .val = FUZZ_CANARY, .bytes = IRDP_MEM_BYTES);
    fuzz_irdp_open();
#endif
#if IDEMIP_ENABLE_IRDP_HOST
    idemip_test_borrow(&irdp_host_mem, IRDP_HOST_MEM_BYTES, idemip_owner_irdp_host);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = irdp_host_mem, .val = FUZZ_CANARY, .bytes = IRDP_HOST_MEM_BYTES);
    fuzz_irdp_host_open();
#endif
#endif
#if IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&ip6_addr_mem, IP6_ADDR_MEM_BYTES, idemip_owner_ip6_addr);
    idemip_test_borrow(&ip6_reass_mem, IP6_REASS_MEM_BYTES, idemip_owner_ip6_reass);
    idemip_test_borrow(&icmp6_in_mem, ICMP6_IN_MEM_BYTES, idemip_owner_icmp6_in);
    idemip_test_borrow(&mld6_mem, MLD6_MEM_BYTES, idemip_owner_mld6);
#endif
#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
    idemip_test_borrow(&raw_mem, RAW_MEM_BYTES, idemip_owner_raw_pcb);
#if IDEMIP_ENABLE_ICMP_PROBE
    idemip_test_borrow(&probe_mem, PROBE_MEM_BYTES, idemip_owner_icmp_probe);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = probe_mem, .val = FUZZ_CANARY, .bytes = PROBE_MEM_BYTES);
#endif
#endif
#if IDEMIP_ENABLE_UDP
    idemip_test_borrow(&udp_mem, UDP_MEM_BYTES, idemip_owner_udp_pcb);
    idemip_test_borrow(&udplite_mem, UDPLITE_MEM_BYTES, idemip_owner_udplite);
#if IDEMIP_ENABLE_UDP_OPTIONS
    idemip_test_borrow(&udp_reass_mem, UDP_REASS_MEM_BYTES, idemip_owner_udp_reass);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = udp_reass_mem, .val = FUZZ_CANARY, .bytes = UDP_REASS_MEM_BYTES);
    UdpReass.clear(udp_reass_mem);
#endif
#endif
#if IDEMIP_ENABLE_TCP
    idemip_test_borrow(&tcp_pcb_mem, TCP_PCB_MEM_BYTES, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_in_mem, TCP_IN_MEM_BYTES, idemip_owner_tcp_in);
    idemip_test_borrow(&tcp_isn_mem, TCP_ISN_MEM_BYTES, idemip_owner_tcp_isn);
#if IDEMIP_ENABLE_IP_OUTPUT
    idemip_test_borrow(&tcp_out_mem, TCP_OUT_MEM_BYTES, idemip_owner_tcp_out);
#endif
#if IDEMIP_ENABLE_TCP_AO
    idemip_test_borrow(&tcp_ao_mem, TCP_AO_MEM_BYTES, idemip_owner_tcp_ao);
#endif
#endif
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_DISPATCH_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_DISPATCH_BORROW, .val = FUZZ_CANARY,
               .bytes = WORK_BYTES - IDEMIP_DISPATCH_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = phy_mem, .val = 0, .bytes = PHY_MEM_BYTES);
    mmgr_buf_zero(out, EMBED_SIZEOF(out));

    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
#if IDEMIP_ENABLE_IPV4
    ArpTable.clear(arp_mem);
    Ip4Addr.clear(ip4_addr_mem);
    Ip4Reass.clear(ip4_reass_mem);
    IcmpIn.clear(icmp_in_mem);
    Igmp.clear(igmp_mem);
#endif
#if IDEMIP_ENABLE_IPV6
    Ip6Addr.clear(ip6_addr_mem);
    Ip6Reass.clear(ip6_reass_mem);
    Icmp6In.clear(icmp6_in_mem);
    Mld6.clear(mld6_mem);
#endif
#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
    RawPcb.clear(raw_mem); // raw_pcb.h stands behind the same two: a raw binding names an IP version
#endif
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
    static embed_u8 ao_peers[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ao_peers, .val = FUZZ_AO_PREFIX, .width = MMGR_ENDIAN_32);
    TcpAoIo *const ao = IDEMIP_TCP_AO_IO(tcp_ao_mem);
    ao->key_args = (TcpAoKeyArgs){.key = g_ao_key,
                                  .key_len = EMBED_SIZEOF(g_ao_key),
                                  .remote_ip = ao_peers,
                                  .remote_bits = 25u,
                                  .ip_version = 4u,
                                  .send_id = 0x54u,
                                  .recv_id = 0x3Du};
    TcpAo.add(tcp_ao_mem);
    FUZZ_CHECK(ao->status == IDEMIP_OK, "the RFC 5925 key would not go in");
#endif
#endif

    Loopif.clear(loopif_mem);
    LoopifIo *lo = IDEMIP_LOOPIF_IO(loopif_mem);
    lo->bind_args.addr4 = 0x7F000001u;
#if IDEMIP_ENABLE_IPV6
    lo->bind_args.addr6 = fuzz_lo6;
#endif
    lo->bind_args.mtu = 1500u;
    lo->bind_args.index = 0u;
    Loopif.bind(loopif_mem);

    Netif.clear(netif_mem);
    NetifIo *ni = IDEMIP_NETIF_IO(netif_mem);
    ni->bind_args.index = 0u;
    ni->bind_args.phy = phy_mem;
    ni->bind_args.hwaddr = fuzz_local_mac;
    ni->bind_args.mtu = 1500u;
    Netif.bind(netif_mem);
    FUZZ_CHECK(ni->status == IDEMIP_OK, "the interface would not bind");
#if IDEMIP_ENABLE_IPV4
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = FUZZ_LOCAL_IP4;
    ni->addr4_args.netmask = FUZZ_NETMASK4;
    ni->addr4_args.gw = FUZZ_GATEWAY4;
    Netif.set_addr4(netif_mem);
    FUZZ_CHECK(ni->status == IDEMIP_OK, "the interface would not take its IPv4 address");
#endif
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_BROADCAST |
                                  IDEMIP_NETIF_FLAG_ETHARP);
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
#if IDEMIP_ENABLE_IPV6
    ni->addr6_args.index = 0u;
    ni->addr6_args.addr = fuzz_local_ip6;
    ni->addr6_args.state = IDEMIP_NETIF_ADDR6_PREFERRED;
    ni->addr6_args.preferred_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    ni->addr6_args.valid_s = IDEMIP_NETIF_LIFETIME_INFINITE;
    NetifAddr6.add(netif_mem);
    FUZZ_CHECK(ni->status == IDEMIP_OK, "the interface would not take its IPv6 address");
#endif

    // A binding on each transport, so the delivery half of the walk is reachable and not only the
    // refusal half: an unbound port is answered by RFC 1122 sec 4.1.3.1 and stops there.
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IPV4
    UdpPcbIo *up = IDEMIP_UDP_PCB_IO(udp_mem);
    up->open_args.ip_version = 4u;
    up->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    if (up->status == IDEMIP_OK)
    {
        static embed_u8 local4[4];
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = local4, .val = FUZZ_LOCAL_IP4, .width = MMGR_ENDIAN_32);
        up->bind_args.index = up->index;
        up->bind_args.ip = local4;
        up->bind_args.port = (embed_u16)FUZZ_UDP_PORT;
        up->bind_args.pin = 0u;
        UdpPcb.bind(udp_mem);
    }
#endif
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_IPV6
    UdpPcbIo *up6 = IDEMIP_UDP_PCB_IO(udp_mem);
    up6->open_args.ip_version = 6u;
    up6->open_args.lite = EMBED_FALSE;
    UdpPcb.open(udp_mem);
    if (up6->status == IDEMIP_OK)
    {
        up6->bind_args.index = up6->index;
        up6->bind_args.ip = fuzz_local_ip6;
        up6->bind_args.port = (embed_u16)FUZZ_UDP_PORT;
        up6->bind_args.pin = 0u;
        UdpPcb.bind(udp_mem);
    }
#endif
#if IDEMIP_ENABLE_TCP
    TcpPcbIo *tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
#if IDEMIP_ENABLE_IPV4
    static embed_u8 tcp_local[IDEMIP_TCP_PCB_ADDR_BYTES];
    mmgr_buf_zero(tcp_local, EMBED_SIZEOF(tcp_local));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = tcp_local, .val = FUZZ_LOCAL_IP4, .width = MMGR_ENDIAN_32);
    tp->listen_args.ip = tcp_local;
    tp->listen_args.port = (embed_u16)FUZZ_TCP_PORT;
    tp->listen_args.pin = 0u;
    tp->listen_args.backlog = 2u;
    tp->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    tp->listen_args.ip_version = 4u;
    tp->listen_args.ecn = EMBED_TRUE; // RFC 9768, and RFC 3168 for a peer without it
    TcpPcb.listen(tcp_pcb_mem);
    FUZZ_CHECK(tp->status == IDEMIP_OK, "the IPv4 listener would not open");
    static embed_u8 tcp_remote[IDEMIP_TCP_PCB_ADDR_BYTES];
    mmgr_buf_zero(tcp_remote, EMBED_SIZEOF(tcp_remote));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = tcp_remote, .val = FUZZ_REMOTE_IP4, .width = MMGR_ENDIAN_32);
    fuzz_active_open(4u, tcp_local, tcp_remote);
    fuzz_time_wait(tcp_local, tcp_remote);
#endif
#if IDEMIP_ENABLE_IPV6
    tp->listen_args.ip = fuzz_local_ip6;
    tp->listen_args.port = (embed_u16)FUZZ_TCP_PORT;
    tp->listen_args.pin = 0u;
    tp->listen_args.backlog = 2u;
    tp->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    tp->listen_args.ip_version = 6u;
    TcpPcb.listen(tcp_pcb_mem);
    FUZZ_CHECK(tp->status == IDEMIP_OK, "the IPv6 listener would not open");
    fuzz_active_open(6u, fuzz_local_ip6, fuzz_remote_ip6);
#endif
#endif

#if IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
    fuzz_probe_open();
#endif

    // clear first: it zeroes the context and both tables, and every other entry refuses a borrow it
    // has not run on. The operands are written after it, or it would take them back.
    Dispatch.clear(work);
    DispatchIo *io = IDEMIP_DISPATCH_IO(work);
    io->bind_args.stats = stats_mem;
    io->bind_args.netif = netif_mem;
    io->bind_args.loopif = loopif_mem;
    io->bind_args.vlan = vlan_mem;
#if IDEMIP_ENABLE_IPV4
    io->bind_args.arp = arp_mem;
    io->bind_args.ip4_addr = ip4_addr_mem;
    io->bind_args.ip4_reass = ip4_reass_mem;
    io->bind_args.icmp_in = icmp_in_mem;
    io->bind_args.group.igmp = igmp_mem;
#endif
#if IDEMIP_ENABLE_IPV6
    io->bind_args.ip6_addr = ip6_addr_mem;
    io->bind_args.ip6_reass = ip6_reass_mem;
    io->bind_args.icmp6_in = icmp6_in_mem;
    io->bind_args.group.mld6 = mld6_mem;
#endif
#if IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6
    io->bind_args.raw_pcb = raw_mem;
#if IDEMIP_ENABLE_ICMP_PROBE
    io->bind_args.icmp_probe = probe_mem;
#endif
#endif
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
    Dispatch.bind(work);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the dispatch borrow would not bind");

    // The interface's row, with no ring pair: a descriptor is then the caller's own token and
    // nothing is pinned, which is what lets this harness run with no driver at all.
    io->if_args.index = 0u;
    io->if_args.dma = EMBED_NULL;
    io->if_args.vid = 0u;
    io->if_args.tagged = EMBED_FALSE;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
    io->if_args.source_routing = EMBED_TRUE;
    io->if_args.echo_options = EMBED_TRUE;
#endif
#if IDEMIP_ENABLE_IPV4 && (IDEMIP_ENABLE_IRDP_ROUTER || IDEMIP_ENABLE_IRDP_HOST)
    io->if_args.router_discovery = EMBED_TRUE;
#endif
    Dispatch.if_bind(work);
    FUZZ_CHECK(io->status == IDEMIP_OK, "the interface row would not bind");
}

// The invariants the interface states, read back after each frame.
static void fuzz_check(embed_word len)
{
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work);

    for (embed_word i = IDEMIP_DISPATCH_BORROW; i < WORK_BYTES; i++)
    {
        FUZZ_CHECK(work[i] == FUZZ_CANARY, "a write landed past IDEMIP_DISPATCH_BORROW");
    }
    FUZZ_CHECK(io->status == IDEMIP_OK || io->status == IDEMIP_BUSY || io->status == IDEMIP_ERR,
               "the call reported something that is not OK, BUSY or ERR");
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP
    if (io->tcp_icmp_verdict != IDEMIP_TCP_ICMP_NONE)
    {
        FUZZ_CHECK(io->pcb < IDEMIP_TCP_PCBS, "an ICMP error named a connection past the table");
        FUZZ_CHECK(io->pcb_kind == IDEMIP_DISPATCH_PCB_ICMP, "a frame that is not ICMP had an ICMP verdict");
    }
#endif
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
    if (io->reopened != IDEMIP_TCP_PCB_NONE)
    {
        FUZZ_CHECK(io->reopened < IDEMIP_TCP_PCBS, "a SYN took the place of a connection past the table");
        FUZZ_CHECK(io->pcb_kind == IDEMIP_DISPATCH_PCB_TCP && io->pcb < IDEMIP_TCP_PCBS,
                   "a connection in TIME-WAIT is gone, and no new one took its place");
        FUZZ_CHECK((io->reply.flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_ACK)) == (IDEMIP_TCP_SYN | IDEMIP_TCP_ACK),
                   "the SYN that opened a connection again got no SYN,ACK");
    }
#endif
#if IDEMIP_ENABLE_ICMP_PROBE && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
    for (embed_word i = IDEMIP_ICMP_PROBE_BORROW; i < PROBE_MEM_BYTES; i++)
    {
        FUZZ_CHECK(probe_mem[i] == FUZZ_CANARY, "a write landed past IDEMIP_ICMP_PROBE_BORROW");
    }
    if ((io->act & IDEMIP_DISPATCH_ACT_PROBE) != 0u)
    {
        const embed_u8 bits = out[IDEMIP_ICMP_PROBE_OFF_FLAGS];
        FUZZ_CHECK((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u && io->out_len == IDEMIP_ICMP_PROBE_HDR_LEN,
                   "an Extended Echo Reply is not eight octets");
        FUZZ_CHECK(out[1] <= IDEMIP_ICMP_PROBE_MULTIPLE && (out[1] == IDEMIP_ICMP_PROBE_OK || bits == 0u),
                   "a reply with an error Code has a State or one of the three bits");
        FUZZ_CHECK((bits & IDEMIP_ICMP_PROBE_ACTIVE) != 0u ||
                       (bits & (IDEMIP_ICMP_PROBE_RUNS_IP4 | IDEMIP_ICMP_PROBE_RUNS_IP6)) == 0u,
                   "a reply has the 4-bit or the 6-bit without the A-bit");
    }
#endif
    if ((io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u)
    {
        FUZZ_CHECK(io->out_len <= (embed_word)FUZZ_FRAME_MAX, "a reply was built past the out buffer's capacity");
    }
    if ((io->act & IDEMIP_DISPATCH_ACT_REASSEMBLED) != 0u)
    {
        // A datagram that came in fragments is in the borrow, whole, behind an Ethernet header.
        FUZZ_CHECK(io->frame > work &&
                       io->frame + IDEMIP_ETH_HDR_LEN + IDEMIP_REASS_BYTES <= work + IDEMIP_DISPATCH_BORROW,
                   "a whole datagram is not in the borrow");
        // The only link has row 0. A datagram that came out of a tunnel has another row, and the outer header is ahead
        // of it.
        FUZZ_CHECK(io->ip_off == IDEMIP_ETH_HDR_LEN || (io->netif != 0u && io->ip_off > IDEMIP_ETH_HDR_LEN &&
                                                        io->ip_off < IDEMIP_ETH_HDR_LEN + IDEMIP_REASS_BYTES),
                   "a whole datagram is not behind its Ethernet header");
        len = IDEMIP_ETH_HDR_LEN + IDEMIP_REASS_BYTES;
    }
    if ((io->act & IDEMIP_DISPATCH_ACT_DELIVER) != 0u)
    {
        // The payload a delivery names is measured from the frame of the result, which is what lets the caller hand
        // those octets on without measuring them again.
        FUZZ_CHECK(io->payload_off <= len, "a delivery named a payload beginning past the frame");
        FUZZ_CHECK(io->payload_len <= len - io->payload_off, "a delivery named a payload running past the frame");
    }
}

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS
// The options of one datagram are in the octets that they came from.
static void fuzz_options_check(const UdpOptions *options, embed_word len)
{
    FUZZ_CHECK((embed_word)options->exp_off + options->exp_len <= len, "an experiment ran past its datagram");
    FUZZ_CHECK((embed_word)options->frag_start + options->frag_len <= len, "a fragment ran past its datagram");
}

// What the user of a UDP binding does with a datagram: RFC 9868 sec 14, then sec 11.4 for a fragment.
static void fuzz_udp_options(embed_u32 now_ms)
{
    static const embed_u8 addr[IDEMIP_UDP_REASS_ADDR_BYTES];
    const DispatchIo *io = IDEMIP_DISPATCH_IO(work);
    if ((io->act & IDEMIP_DISPATCH_ACT_DELIVER) == 0u || io->pcb_kind != IDEMIP_DISPATCH_PCB_UDP)
    {
        return;
    }
    UdpOptions options;
    const embed_u8 *udp = io->frame + io->payload_off;
    const IdemIpUdpOptionsVerdict verdict =
        udp_options.read(&(UdpOptionsReadArgs){.udp = udp, .len = io->payload_len}, &options);
    fuzz_options_check(&options, io->payload_len);
    if (verdict != IDEMIP_UDP_OPTIONS_FRAGMENT && verdict != IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT)
    {
        return;
    }
    UdpReassIo *reass = IDEMIP_UDP_REASS_IO(udp_reass_mem);
    reass->tick_args.now_ms = now_ms;
    UdpReass.tick(udp_reass_mem);
    reass->hold_args = (UdpReassHoldArgs){.udp = udp,
                                          .options = &options,
                                          .src = addr,
                                          .dst = addr,
                                          .now_ms = now_ms,
                                          .ip_version = 6u,
                                          .unsafe = (embed_bool)(verdict == IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT)};
    UdpReass.hold(udp_reass_mem);
    for (embed_word i = IDEMIP_UDP_REASS_BORROW; i < UDP_REASS_MEM_BYTES; i++)
    {
        FUZZ_CHECK(udp_reass_mem[i] == FUZZ_CANARY, "a write landed past IDEMIP_UDP_REASS_BORROW");
    }
    if (reass->udp != EMBED_NULL)
    {
        FUZZ_CHECK(reass->len <= IDEMIP_UDP_REASS_BYTES, "a whole datagram is larger than its row");
        FUZZ_CHECK(idemip_udp_len_valid(reass->udp) && idemip_udp_len(reass->udp) <= reass->len,
                   "a whole datagram has a UDP Length past its end");
        const IdemIpUdpOptionsVerdict whole = udp_options.read(
            &(UdpOptionsReadArgs){.udp = reass->udp, .len = reass->len, .reassembled = EMBED_TRUE}, &options);
        FUZZ_CHECK(whole != IDEMIP_UDP_OPTIONS_FRAGMENT && whole != IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT,
                   "a whole datagram was read as a fragment");
        fuzz_options_check(&options, reass->len);
        reass->release_args.index = reass->index;
        UdpReass.release(udp_reass_mem);
    }
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
// What a caller does with the options of the last frame: the step of a router, and the options of an Echo Reply.
static void fuzz_ip4_options(void)
{
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    if (io->ip_version != 4u)
    {
        return;
    }
    // A router changes the frame of the call. An Echo Request that came in fragments is in the borrow and is only read.
    embed_u8 *const datagram = (io->frame == frame) ? frame + io->ip_off : work + (io->frame - work) + io->ip_off;
    // A host drops a datagram for another one, and a router reads the options of the same datagram.
    if (io->drop == IDEMIP_DISPATCH_DROP_IP_ADDRESS)
    {
        const embed_bool here = (embed_bool)(datagram[IDEMIP_IP4_OFF_ID] & 1u);
        const Ip4RouteStep step = ip4_forward_options.next(datagram);
        const Ip4OptionUpdateArgs args = {
            .hdr = datagram, .netif = netif_mem, .out_addr = FUZZ_LOCAL_IP4, .timestamp = 1u, .here = here};
        const Ip4OptionUpdate update = ip4_forward_options.update(&args);
        FUZZ_CHECK(idemip_ip4_cksum_ok(datagram), "a router left a header with a bad checksum");
        FUZZ_CHECK(update.result != IDEMIP_IP4_OPTIONS_PROBLEM || update.pointer < idemip_ip4_hdr_len(datagram),
                   "a Parameter Problem points past the header");
        FUZZ_CHECK(!here || !step.found || update.result != IDEMIP_IP4_OPTIONS_OK ||
                       idemip_ip4_dst(datagram) == step.address,
                   "a step of a source route went to another address than the next one");
    }
    if (io->pcb_kind == IDEMIP_DISPATCH_PCB_ICMP && (io->act & IDEMIP_DISPATCH_ACT_SEND) != 0u &&
        (io->act & IDEMIP_DISPATCH_ACT_PROBE) == 0u)
    {
        embed_u8 hdr[IDEMIP_IP4_HDR_MAX] = {0u};
        const IdemIpIp4Fields fields = {.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + io->out_len),
                                        .ttl = 64u,
                                        .proto = (embed_u8)IDEMIP_IP4_PROTO_ICMP,
                                        .src = FUZZ_LOCAL_IP4,
                                        .dst = idemip_ip4_src(datagram)};
        idemip_ip4_build(hdr, &fields);
        const Ip4RouteWriteArgs route = {.hdr = hdr, .route = &io->return_route};
        const Ip4OptionReplyArgs args = {
            .request = datagram, .hdr = hdr, .netif = netif_mem, .addr = FUZZ_LOCAL_IP4, .timestamp = 1u};
        const embed_word routed = ip4_source_route.write(&route);
        const embed_word grown = ip4_forward_options.reply(&args);
        FUZZ_CHECK(grown == ip4_forward_options.reply_len(datagram),
                   "the options of a request had no room in its reply");
        FUZZ_CHECK(io->out_len + routed + grown <= (embed_word)FUZZ_FRAME_MAX,
                   "an Echo Reply left no room for the options of its header");
        FUZZ_CHECK(idemip_ip4_hdr_len(hdr) == IDEMIP_IPV4_HDR_LEN + routed + grown && idemip_ip4_cksum_ok(hdr),
                   "the header of an Echo Reply is not whole");
    }
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_ROUTER
// What a router does with a message of RFC 1256, and with the time of its advertisements.
static void fuzz_irdp(embed_u32 now_ms, embed_u32 rand)
{
    static embed_u8 msg[IDEMIP_IRDP_HDR_LEN + IDEMIP_IRDP_ENTRY_BYTES];
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    IrdpRouterIo *const irdp = IDEMIP_IRDP_ROUTER_IO(irdp_mem);
    irdp->time_args = (IrdpRouterTimeArgs){.now_ms = now_ms, .rand = rand};
    if (io->ip_version == 4u && io->pcb_kind == IDEMIP_DISPATCH_PCB_ICMP && (io->act & IDEMIP_DISPATCH_ACT_USER) != 0u)
    {
        irdp->solicit_args = (IrdpRouterSolicitArgs){.msg = io->frame + io->payload_off,
                                                     .len = io->payload_len,
                                                     .src = idemip_ip4_src(io->frame + io->ip_off),
                                                     .dst = idemip_ip4_dst(io->frame + io->ip_off)};
        IrdpRouter.solicit(irdp_mem);
        FUZZ_CHECK(irdp->status != IDEMIP_OK || irdp->next_ms - now_ms <= IDEMIP_IRDP_RESPONSE_DELAY_MS ||
                       now_ms - irdp->next_ms < 0x80000000u,
                   "the answer to a solicitation comes too late");
    }
    IrdpRouter.tick(irdp_mem);
    if (irdp->owed)
    {
        irdp->build_args = (IrdpRouterBuildArgs){.out = msg, .cap = EMBED_SIZEOF(msg)};
        IrdpRouter.build(irdp_mem);
        FUZZ_CHECK(irdp->status == IDEMIP_OK && irdp->len == EMBED_SIZEOF(msg) && idemip_cksum_valid(msg, irdp->len),
                   "a Router Advertisement is not whole");
    }
    for (embed_word i = IDEMIP_IRDP_ROUTER_BORROW; i < IRDP_MEM_BYTES; i++)
    {
        FUZZ_CHECK(irdp_mem[i] == FUZZ_CANARY, "a write landed past IDEMIP_IRDP_ROUTER_BORROW");
    }
}
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_HOST
// What a host does with a message of RFC 1256. Each router that it reports is a neighbor, and each change ends.
static void fuzz_irdp_host(embed_u32 now_ms)
{
    const DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    IrdpHostIo *const host = IDEMIP_IRDP_HOST_IO(irdp_host_mem);
    host->time_args = (IrdpHostTimeArgs){.now_ms = now_ms, .rand = 0u};
    if (io->ip_version == 4u && io->pcb_kind == IDEMIP_DISPATCH_PCB_ICMP && (io->act & IDEMIP_DISPATCH_ACT_USER) != 0u)
    {
        host->receive_args = (IrdpHostReceiveArgs){.msg = io->frame + io->payload_off, .len = io->payload_len};
        IrdpHost.receive(irdp_host_mem);
    }
    IrdpHost.tick(irdp_host_mem);
    embed_u32 changes = 0u;
    for (IrdpHost.change(irdp_host_mem); host->status == IDEMIP_OK; IrdpHost.change(irdp_host_mem))
    {
        changes++;
        FUZZ_CHECK(changes <= 2u * IDEMIP_IRDP_HOST_ROUTERS, "the changes of the router list do not end");
        FUZZ_CHECK(host->router != FUZZ_LOCAL_IP4 && ((host->router ^ FUZZ_LOCAL_IP4) & FUZZ_NETMASK4) == 0u,
                   "a default router is not a neighbor");
        FUZZ_CHECK(host->rank < IDEMIP_IRDP_HOST_ROUTERS, "a router has a place past the list");
    }
    for (embed_word i = IDEMIP_IRDP_HOST_BORROW; i < IRDP_HOST_MEM_BYTES; i++)
    {
        FUZZ_CHECK(irdp_host_mem[i] == FUZZ_CANARY, "a write landed past IDEMIP_IRDP_HOST_BORROW");
    }
}
#endif

// The fuzzer of clang gives the length in the size type of the compiler, which embed_size is.
int LLVMFuzzerTestOneInput(const embed_u8 *data, embed_size octets);

// Each frame of one input. With the send path, the receive path sends what it owes by itself.
static void fuzz_input(const embed_u8 *data, embed_word size, embed_bool with_output, embed_bool secured)
{
    fuzz_wire();
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY && IDEMIP_ENABLE_IP_OUTPUT
    fuzz_secured = secured;
    if (secured)
    {
        fuzz_secure();
    }
#else
    (void)secured;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT
    if (with_output)
    {
        fuzz_output_open();
        IDEMIP_DISPATCH_IO(work)->bind_args.output = output_mem;
#if IDEMIP_ENABLE_FORWARD
        fuzz_forward_open();
        IDEMIP_DISPATCH_IO(work)->bind_args.forward = forward_mem;
#endif
#if IDEMIP_RUNS_SIXRD_IF && IDEMIP_NETIF_COUNT > 2u
        fuzz_tunnel_open(work);
#endif
#if IDEMIP_RUNS_DSLITE_IF && IDEMIP_NETIF_COUNT > 2u
        fuzz_b4_open(work);
#endif
#if IDEMIP_ENABLE_TCP
        EMBED_CALL(memor.set, MemoriaCfg, .dst = tcp_out_mem, .val = FUZZ_CANARY, .bytes = TCP_OUT_MEM_BYTES);
        TcpOut.clear(tcp_out_mem);
        IDEMIP_TCP_OUT_IO(tcp_out_mem)->bind_args = (TcpOutBindArgs){
            .stats = stats_mem,
            .netif = netif_mem,
            .output = output_mem,
            .tcp_pcb = tcp_pcb_mem,
            .tcp_isn = tcp_isn_mem,
#if IDEMIP_ENABLE_TCP_AO
            .tcp_ao = tcp_ao_mem,
#endif
        };
        TcpOut.bind(tcp_out_mem);
        FUZZ_CHECK(IDEMIP_TCP_OUT_IO(tcp_out_mem)->status == IDEMIP_OK, "the send unit of TCP would not bind");
        IDEMIP_DISPATCH_IO(work)->bind_args.tcp.out = tcp_out_mem;
#endif
        Dispatch.bind(work);
    }
#else
    (void)with_output;
#endif

    embed_word at = 0u;
    embed_u32 step = 0u;
    while (at < size)
    {
        embed_word want;
        if (at + 2u > size)
        {
            // A record with no room for a length is the octets themselves. `at` is left where it
            // is: the copy below reads from it, and the one advance at the end of the loop is what
            // moves it. Advancing here as well read one octet past the input, which is the first
            // thing this harness found - about itself.
            want = size - at;
        }
        else
        {
            want = ((embed_word)data[at] << 8) | (embed_word)data[at + 1u];
            at += 2u;
            if (want > size - at)
            {
                want = size - at; // a length past the input is the rest of it, truncated as it stands
            }
        }
        const embed_word len = (want > FUZZ_FRAME_MAX) ? (embed_word)FUZZ_FRAME_MAX : want;
        // That @p data holds @p size octets is libFuzzer's contract with this entry, and nothing in
        // this file states it, so an analysis reading the function alone cannot see it. What the
        // function does state is at + len <= size on every path: the short branch sets len to
        // size - at, and the long one clips want to what remains after the two length octets. The
        // destination is the wider of the two either way - len is capped at FUZZ_FRAME_MAX and
        // frame carries a word past that.
        EMBED_CALL(proxim.read, ProximusCfg, .dst = frame, .at = data + at,
                   .size = len); // NOSONAR c:S3519 - the bound is the caller's, and it is above
        at += want;

        DispatchIo *io = IDEMIP_DISPATCH_IO(work);
        io->input_args.frame = frame;
        io->input_args.len = len;
        io->input_args.out = out;
        io->input_args.out_cap = (embed_word)FUZZ_FRAME_MAX;
        // Both are functions of the record's place in the input and of nothing else, so a file
        // replays exactly. The clock moves so that a sequence can cross a deadline.
        io->input_args.now_ms = 1000u + (step * 250u);
        io->input_args.rand = 0x9E3779B9u + (step * 0x85EBCA6Bu);
        // A descriptor per frame, and a different one each time, which is what a driver hands over.
        // Without one the reassemblers cannot retain a fragment at all - retention needs a
        // descriptor - and RFC 791 sec 3.2 and RFC 8200 sec 4.5 would be unreachable from here.
        io->input_args.desc = (embed_u16)(step % (embed_u32)IDEMIP_RX_DESCRIPTORS);
        io->input_args.netif = 0u;
        Dispatch.input(work);

        FUZZ_VALUE("step", step);
        FUZZ_VALUE("status", io->status);
        FUZZ_VALUE("act", io->act);
        FUZZ_VALUE("drop", io->drop);
        FUZZ_VALUE("kind", io->pcb_kind);
        FUZZ_VALUE("pcb", io->pcb);
        FUZZ_VALUE("payload", io->payload_off);
        FUZZ_VALUE("octets", io->payload_len);
        FUZZ_TRACE("answer", out, io->out_len);
#if IDEMIP_ENABLE_TCP
        FUZZ_VALUE("tcp", io->tcp_act);
        FUZZ_VALUE("seq", io->reply.seq);
        FUZZ_VALUE("ack", io->reply.ack);
        FUZZ_VALUE("flags", io->reply.flags);
        FUZZ_VALUE("acked", io->acked);
        FUZZ_VALUE("text", io->text_len);
#endif
        fuzz_check(len);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_FORWARD_OPTIONS
        fuzz_ip4_options();
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_ROUTER
        fuzz_irdp(io->input_args.now_ms, io->input_args.rand);
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IRDP_HOST
        fuzz_irdp_host(io->input_args.now_ms);
#endif
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS
        fuzz_udp_options(1000u + (step * 250u));
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT
        if (with_output)
        {
            fuzz_output(1000u + (step * 250u));
        }
#endif
        if (fuzz_verbose)
        {
            (void)IDEMIP_OS_PRINT(
                IDEMIP_OS_OUT,
                TEXT_SPEC(TEXT_LIT("   frame "), MMGR_U32, TEXT_LIT("  len="), MMGR_U32, TEXT_LIT("  status="),
                          MMGR_I64, TEXT_LIT("  act=0x"), TEXT_HEX(3u), TEXT_LIT("  drop="), MMGR_I64, TEXT_LIT("\n")),
                MMGR_VU32((embed_u32)step), MMGR_VU32((embed_u32)len), MMGR_VI64((embed_i64)io->status),
                MMGR_VHEX((embed_u64)io->act), MMGR_VI64((embed_i64)io->drop));
        }
        step++;
    }
}

int LLVMFuzzerTestOneInput(const embed_u8 *data, embed_size octets)
{
    // Explicit cast narrows the length. An input of more octets than the word can count is not a case.
    const embed_word size = (embed_word)octets;
    if (size != octets)
    {
        return 0;
    }
    fuzz_input(data, size, EMBED_FALSE, EMBED_FALSE);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT
    fuzz_input(data, size, EMBED_TRUE, EMBED_FALSE);
#if IDEMIP_ENABLE_IP4_SECURITY
    fuzz_input(data, size, EMBED_TRUE, EMBED_TRUE);
#endif
#endif
    return 0;
}
