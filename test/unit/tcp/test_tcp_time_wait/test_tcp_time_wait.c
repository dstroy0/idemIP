// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for a SYN to a connection in TIME-WAIT. The first cases give the table each rule of RFC 6191 sec 2 and the
// ISS of RFC 9293 sec 3.6.1. The others send whole frames through dispatch.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/tcp/tcp_in.h"

#include "src/checksum.h"
#include "src/core/dispatch.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ipv4.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"
#include "support/borrows.h"
#include <unity.h>

// RFC 5737 sec 3 has these addresses for documentation.
#define LOCAL_IP4 0xC0000201u
#define REMOTE_IP4 0xC0000209u
static const embed_u8 g_local_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 g_remote_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x09};
static const embed_u8 g_isn_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x5Au};

#define LOCAL_PORT 5001u
#define REMOTE_PORT 5000u

// The old connection: its own FIN was OLD_SND - 1, the FIN of the peer was OLD_RCV - 1, and its linger ends at
// OLD_DEADLINE.
#define OLD_SND 0x20000001u
#define OLD_RCV 7001u
#define OLD_TS 9000u
#define OLD_DEADLINE 55555u
#define NOW_MS 1000u

static embed_u8 *work;
static embed_u8 *stats_mem;
static embed_u8 *netif_mem;
static embed_u8 *vlan_mem;
static embed_u8 *ip4_addr_mem;
static embed_u8 *tcp_pcb_mem;
static embed_u8 *tcp_in_mem;
static embed_u8 *tcp_isn_mem;
static embed_u8 *phy_mem;
static embed_u8 g_frame[256];
static embed_u8 g_out[256];
static embed_u8 g_local4[IDEMIP_TCP_PCB_ADDR_BYTES];
static embed_u8 g_remote4[IDEMIP_TCP_PCB_ADDR_BYTES];

static DispatchIo *io(void)
{
    return IDEMIP_DISPATCH_IO(work);
}

static TcpPcbIo *tcb(void)
{
    return IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
}

static void seed(embed_u32 base)
{
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(tcp_isn_mem);
    TcpIsn.reset(tcp_isn_mem);
    isn->seed_args.key = g_isn_key;
    isn->seed_args.key_len = EMBED_SIZEOF(g_isn_key);
    isn->seed_args.base = base;
    TcpIsn.seed(tcp_isn_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, isn->status);
}

void setUp(void)
{
    idemip_test_borrow(&work, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&stats_mem, IDEMIP_STATS_BORROW, idemip_owner_stats);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&tcp_pcb_mem, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_in_mem, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&tcp_isn_mem, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_local4, .val = LOCAL_IP4, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_remote4, .val = REMOTE_IP4, .width = MMGR_ENDIAN_32);
    Stats.clear(stats_mem);
    Vlan.clear(vlan_mem);
    Ip4Addr.clear(ip4_addr_mem);
    TcpPcb.clear(tcp_pcb_mem);
    TcpIn.clear(tcp_in_mem);
    seed(0u);
    Netif.clear(netif_mem);
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->bind_args.index = 0u;
    ni->bind_args.phy = phy_mem;
    ni->bind_args.hwaddr = g_local_mac;
    ni->bind_args.mtu = 1500u;
    Netif.bind(netif_mem);
    ni->addr4_args.index = 0u;
    ni->addr4_args.addr = LOCAL_IP4;
    ni->addr4_args.netmask = 0xFFFFFF00u;
    ni->addr4_args.gw = 0u;
    Netif.set_addr4(netif_mem);
    ni->if_args.index = 0u;
    ni->if_args.set = (embed_u16)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_BROADCAST |
                                  IDEMIP_NETIF_FLAG_ETHARP);
    ni->if_args.clear = 0u;
    Netif.set_flags(netif_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, ni->status);
    Dispatch.clear(work);
    io()->bind_args = (DispatchBindArgs){.stats = stats_mem,
                                         .netif = netif_mem,
                                         .vlan = vlan_mem,
                                         .ip4_addr = ip4_addr_mem,
                                         .tcp.pcb = tcp_pcb_mem,
                                         .tcp.in = tcp_in_mem,
                                         .tcp.isn = tcp_isn_mem};
    Dispatch.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->if_args = (DispatchIfArgs){0};
    Dispatch.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// --- the table -------------------------------------------------------------------

// RFC 6191 sec 2, one row for each of its cases. "Is greater" is modular for both numbers, and the last sequence number
// is the one of the FIN, OLD_RCV - 1.
void test_each_rule_of_rfc_6191_judges_the_syn(void)
{
    static const struct
    {
        embed_bool ts_old;
        embed_bool ts_new;
        embed_u32 tsval;
        embed_u32 seq;
        embed_bool reopens;
    } cases[] = {
        // "the timestamp contained in the incoming SYN segment is greater": the sequence number is not read.
        {EMBED_TRUE, EMBED_TRUE, OLD_TS + 1u, 1u, EMBED_TRUE},
        {EMBED_TRUE, EMBED_TRUE, OLD_TS + 0x7FFFFFFFu, 1u, EMBED_TRUE},
        // It "is equal", so the sequence number decides.
        {EMBED_TRUE, EMBED_TRUE, OLD_TS, OLD_RCV, EMBED_TRUE},
        {EMBED_TRUE, EMBED_TRUE, OLD_TS, OLD_RCV - 1u, EMBED_FALSE},
        // It is less, and "Otherwise, silently drop the incoming SYN segment".
        {EMBED_TRUE, EMBED_TRUE, OLD_TS - 1u, OLD_RCV + 100u, EMBED_FALSE},
        {EMBED_TRUE, EMBED_TRUE, OLD_TS + 0x80000000u, OLD_RCV + 100u, EMBED_FALSE},
        // "TCP Timestamps would not be enabled for the new incarnation".
        {EMBED_TRUE, EMBED_FALSE, OLD_TS + 1u, OLD_RCV, EMBED_TRUE},
        {EMBED_TRUE, EMBED_FALSE, OLD_TS + 1u, OLD_RCV - 1u, EMBED_FALSE},
        {EMBED_FALSE, EMBED_FALSE, 0u, OLD_RCV, EMBED_TRUE},
        {EMBED_FALSE, EMBED_FALSE, 0u, OLD_RCV - 1u, EMBED_FALSE},
        {EMBED_FALSE, EMBED_FALSE, 0u, OLD_RCV - 1u + 0x7FFFFFFFu, EMBED_TRUE},
        {EMBED_FALSE, EMBED_FALSE, 0u, OLD_RCV - 1u + 0x80000000u, EMBED_FALSE},
        // The old connection had no timestamps and the new one would: "honor the incoming connection request".
        {EMBED_FALSE, EMBED_TRUE, 1u, 1u, EMBED_TRUE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const TcpTimeWaitArgs args = {.seq = cases[i].seq,
                                      .tsval = cases[i].tsval,
                                      .rcv_nxt = OLD_RCV,
                                      .ts_recent = OLD_TS,
                                      .ts_old = cases[i].ts_old,
                                      .ts_new = cases[i].ts_new};
        // The number of the row has a minus sign where the row does not reopen, so a failure shows the row.
        const int row = (int)i + 1;
        TEST_ASSERT_EQUAL_INT(cases[i].reopens ? row : -row, tcp_time_wait.reopens(&args) ? row : -row);
    }
}

// RFC 9293 sec 3.6.1 (1): the ISS is "larger than the largest sequence number it used on the previous connection
// incarnation", which is SND.NXT - 1. An ISN that is not larger gives its low bits alone.
void test_the_iss_is_past_each_old_sequence_number(void)
{
    static const struct
    {
        embed_u32 snd_nxt;
        embed_u32 isn;
        embed_u32 iss;
    } cases[] = {{1000u, 1000u, 1000u}, {1000u, 0x80000000u, 0x80000000u},
                 {1000u, 999u, 1999u},  {0x12345u, 0x11111u, 0x13456u},
                 {0xFFFFFFF0u, 5u, 5u}, {5u, 0xFFFFFFF0u, 0xFFF5u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const TcpTimeWaitArgs args = {.snd_nxt = cases[i].snd_nxt, .isn = cases[i].isn};
        const embed_u32 iss = tcp_time_wait.iss(&args);
        TEST_ASSERT_EQUAL_HEX32(cases[i].iss, iss);
        TEST_ASSERT_TRUE((embed_i32)(iss - (cases[i].snd_nxt - 1u)) > 0);
    }
}

// --- through dispatch ------------------------------------------------------------

static embed_u16 listen_with(embed_u8 backlog, embed_bool timestamps)
{
    tcb()->listen_args = (TcpPcbListenArgs){.ip = g_local4,
                                            .port = LOCAL_PORT,
                                            .backlog = backlog,
                                            .ip_version = 4u,
                                            .rcv_wnd = 4096u,
                                            .refuse = timestamps ? 0u : (embed_u8)IDEMIP_TCP_REFUSE_TS};
    TcpPcb.listen(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    return tcb()->index;
}

static void load(embed_u16 pcb)
{
    tcb()->pcb_args.index = pcb;
    TcpPcb.load(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
}

static void store(embed_u16 pcb)
{
    tcb()->pcb_args.index = pcb;
    TcpPcb.store(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
}

// The old connection, in @p state. sec 3.3.2 draws CLOSED to SYN-SENT, and that to TIME-WAIT and to ESTABLISHED.
static embed_u16 old_connection(IdemIpTcpState state, embed_bool timestamps)
{
    tcb()->open_args.ip_version = 4u;
    TcpPcb.open(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    const embed_u16 pcb = tcb()->index;
    tcb()->addr.bind = (TcpPcbAddrArgs){.index = pcb, .ip = g_local4, .port = LOCAL_PORT};
    TcpPcb.bind(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    tcb()->addr.connect = (TcpPcbAddrArgs){.index = pcb, .ip = g_remote4, .port = REMOTE_PORT};
    TcpPcb.connect(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    load(pcb);
    tcb()->state = IDEMIP_TCP_STATE_SYN_SENT;
    store(pcb);
    load(pcb);
    tcb()->vars.snd_una = OLD_SND;
    tcb()->vars.snd_nxt = OLD_SND;
    tcb()->vars.rcv_nxt = OLD_RCV;
    tcb()->ctl.rcv_read = OLD_RCV;
    tcb()->vars.rcv_up = OLD_RCV;
    tcb()->vars.rcv_wnd = 4096u;
    tcb()->ctl.max_snd_wnd = 4096u;
    tcb()->ctl.time_wait_deadline = OLD_DEADLINE;
    if (timestamps)
    {
        tcb()->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_TS_OK;
        tcb()->ctl.ts_recent = OLD_TS;
        tcb()->ctl.ts_recent_ms = 7u;
    }
    tcb()->state = state;
    store(pcb);
    return pcb;
}

// One segment of the peer. @p tsval of zero carries no Timestamps option.
static void segment(embed_u32 seq, embed_u32 ack, embed_u8 flags, embed_u32 tsval)
{
    const embed_word opts = (tsval != 0u) ? 12u : 0u;
    const embed_word len = IDEMIP_TCP_HDR_LEN + opts;
    mmgr_buf_zero(g_frame, EMBED_SIZEOF(g_frame));
    idemip_eth_build(g_frame, g_local_mac, g_remote_mac, (embed_u16)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(20u + len),
                                    .id = 1u,
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_TCP,
                                    .src = REMOTE_IP4,
                                    .dst = LOCAL_IP4};
    idemip_ip4_build(g_frame + IDEMIP_ETH_OFF_PAYLOAD, &fields);
    embed_u8 *const seg = g_frame + IDEMIP_ETH_OFF_PAYLOAD + 20u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SRC_PORT, .val = REMOTE_PORT,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_DST_PORT, .val = LOCAL_PORT,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_SEQ, .val = seq, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_ACK, .val = ack, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(((len >> 2) << IDEMIP_TCP_DOFF_SHIFT) | flags), .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_WINDOW, .val = 4096u,
               .width = MMGR_ENDIAN_16);
    if (tsval != 0u)
    {
        seg[20] = (embed_u8)IDEMIP_TCP_OPT_NOP;
        seg[21] = (embed_u8)IDEMIP_TCP_OPT_NOP;
        seg[22] = (embed_u8)IDEMIP_TCP_OPT_TS;
        seg[23] = (embed_u8)IDEMIP_TCP_OPT_TS_LEN;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + 24, .val = tsval, .width = MMGR_ENDIAN_32);
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = seg + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(seg, len, REMOTE_IP4, LOCAL_IP4), .width = MMGR_ENDIAN_16);
    io()->input_args = (DispatchInputArgs){.frame = g_frame,
                                           .len = IDEMIP_ETH_OFF_PAYLOAD + 20u + len,
                                           .out = g_out,
                                           .out_cap = EMBED_SIZEOF(g_out),
                                           .now_ms = NOW_MS,
                                           .desc = IDEMIP_DISPATCH_DESC_NONE};
    Dispatch.input(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

static void syn(embed_u32 seq, embed_u32 tsval)
{
    segment(seq, 0u, (embed_u8)IDEMIP_TCP_SYN, tsval);
}

// The old connection is as old_connection left it.
static void expect_old(embed_u16 pcb)
{
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, io()->reopened);
    load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_TIME_WAIT, tcb()->state);
    TEST_ASSERT_EQUAL_HEX32(OLD_SND, tcb()->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(OLD_RCV, tcb()->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(OLD_RCV, tcb()->ctl.rcv_read, "nobody has data of the old connection to take");
    TEST_ASSERT_EQUAL_UINT32(OLD_DEADLINE, tcb()->ctl.time_wait_deadline);
}

// The SYN got the challenge ACK of RFC 5961 sec 4.2, and the old connection stays.
static void expect_challenge(embed_u16 pcb)
{
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_CHALLENGE);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_ACK, io()->reply.flags);
    TEST_ASSERT_EQUAL_HEX32(OLD_SND, io()->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(OLD_RCV, io()->reply.ack);
    expect_old(pcb);
}

// The SYN opened a new connection in SYN-RECEIVED. @return its TCB, which is loaded.
static embed_u16 expect_new(embed_u16 old, embed_u16 listener, embed_u32 seq)
{
    TEST_ASSERT_EQUAL_UINT16(old, io()->reopened);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_TCP, io()->pcb_kind);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, io()->reply.flags);
    TEST_ASSERT_EQUAL_UINT32(seq + 1u, io()->reply.ack);
    TEST_ASSERT_TRUE_MESSAGE((embed_i32)(io()->reply.seq - (OLD_SND - 1u)) > 0,
                             "the ISS is not past the old connection");
    const embed_u16 pcb = io()->pcb;
    load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tcb()->state);
    TEST_ASSERT_EQUAL_UINT16(listener, tcb()->info.listener);
    TEST_ASSERT_EQUAL_HEX32(io()->reply.seq, tcb()->vars.iss);
    const TcpTimeWaitArgs drawn = {.snd_nxt = OLD_SND, .isn = IDEMIP_TCP_ISN_IO(tcp_isn_mem)->isn};
    TEST_ASSERT_EQUAL_HEX32(tcp_time_wait.iss(&drawn), tcb()->vars.iss);
    TEST_ASSERT_EQUAL_UINT32(seq + 1u, tcb()->vars.rcv_nxt);
    return pcb;
}

// RFC 9293 sec 3.6.1 MAY-2, without timestamps: a SYN past the old FIN opens the connection again, and its handshake
// completes.
void test_a_newer_syn_opens_a_new_connection_from_time_wait(void)
{
    const embed_u16 listener = listen_with(2u, EMBED_FALSE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    syn(OLD_RCV + 5000u, 0u);
    const embed_u16 pcb = expect_new(old, listener, OLD_RCV + 5000u);
    segment(OLD_RCV + 5001u, io()->reply.seq + 1u, (embed_u8)IDEMIP_TCP_ACK, 0u);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, io()->reopened);
    load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tcb()->state);
}

// sec 3.6.1 (1) for each clock of the ISN generator: the ISS is past the old connection where the clock is behind it
// too.
void test_the_iss_of_the_syn_ack_is_past_the_old_connection(void)
{
    const embed_u16 listener = listen_with(2u, EMBED_FALSE);
    for (embed_u32 step = 0u; step < 8u; step++)
    {
        const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
        seed(step << 29);
        syn(OLD_RCV, 0u);
        const embed_u16 pcb = expect_new(old, listener, OLD_RCV);
        tcb()->pcb_args.index = pcb;
        TcpPcb.close(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    }
}

// The SYN of an old duplicate is not past the FIN, so the old connection takes it. RFC 9293 sec 3.10.7.4 fourth: "For
// all other cases, RFC 5961 provides a mitigation", the challenge ACK.
//
// RFC 6191 sec 2 contradicts that with "silently drop the incoming SYN segment". This case holds the choice of RFC
// 9293.
void test_an_old_syn_draws_the_challenge(void)
{
    (void)listen_with(2u, EMBED_FALSE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    syn(OLD_RCV - 1u, 0u);
    expect_challenge(old);
}

// SHLD-4: with timestamps, a newer one is enough, although the sequence number is behind the old FIN. The new
// connection has the option from its SYN on (RFC 7323 Appendix A).
void test_a_newer_timestamp_opens_a_new_connection(void)
{
    const embed_u16 listener = listen_with(2u, EMBED_TRUE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_TRUE);
    // RFC 7323 sec 5.3 R1 comes first for an older one, and it answers with an acknowledgment too.
    syn(100u, OLD_TS - 1u);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_PAWS);
    TEST_ASSERT_TRUE(io()->act & IDEMIP_DISPATCH_ACT_ACK_OWED);
    expect_old(old);
    syn(100u, OLD_TS + 1u);
    (void)expect_new(old, listener, 100u);
    TEST_ASSERT_TRUE((tcb()->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u);
    TEST_ASSERT_EQUAL_UINT32(OLD_TS + 1u, tcb()->ctl.ts_recent);
    TEST_ASSERT_EQUAL_UINT32(NOW_MS, tcb()->ctl.ts_recent_ms);
}

// A listener without timestamps gives the new connection none, so the sequence number alone decides. A SYN with no
// option at a listener with them is the same.
void test_a_connection_without_timestamps_goes_by_its_sequence_number(void)
{
    const embed_u16 listener = listen_with(2u, EMBED_FALSE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_TRUE);
    syn(100u, OLD_TS + 1u);
    expect_old(old);
    syn(OLD_RCV, OLD_TS + 1u);
    (void)expect_new(old, listener, OLD_RCV);
    TEST_ASSERT_TRUE((tcb()->ctl.flags & IDEMIP_TCP_CTL_TS_OK) == 0u);
}

void test_a_syn_without_the_option_at_a_listener_with_timestamps(void)
{
    const embed_u16 listener = listen_with(2u, EMBED_TRUE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    syn(100u, 0u);
    expect_challenge(old);
    syn(OLD_RCV, 0u);
    (void)expect_new(old, listener, OLD_RCV);
    TEST_ASSERT_TRUE((tcb()->ctl.flags & IDEMIP_TCP_CTL_TS_OK) == 0u);
}

// RFC 9293 sec 3.6.1 (2): the connection "returns to TIME-WAIT state if the SYN turns out to be an old duplicate". The
// peer sent no SYN, so it answers the SYN,ACK with a reset. The old state is back, with the end of its linger.
void test_a_reset_of_the_new_connection_returns_it_to_time_wait(void)
{
    (void)listen_with(2u, EMBED_TRUE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_TRUE);
    syn(100u, OLD_TS + 1u);
    const embed_u16 pcb = io()->pcb;
    load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tcb()->state);
    tcb()->ctl.rtx_deadline = 1234u;
    tcb()->ctl.nrtx = 2u;
    store(pcb);

    segment(101u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_TIME_WAIT);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_FLUSH);
    TEST_ASSERT_FALSE(io()->tcp_act & (IDEMIP_TCP_IN_ACT_LISTEN | IDEMIP_TCP_IN_ACT_DELETE));
    TEST_ASSERT_EQUAL_UINT16(old, pcb);
    // RFC 4022 sec 3 tcpAttemptFails has CLOSED and LISTEN only, so SYN-RECEIVED to TIME-WAIT is not one.
    IDEMIP_STATS_IO(stats_mem)->ctr_args.id = IDEMIP_STAT_TCP_ATTEMPT_FAILS;
    Stats.read(stats_mem);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_STATS_IO(stats_mem)->value);
    expect_old(pcb);
    TEST_ASSERT_EQUAL_HEX32(OLD_SND, tcb()->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32(OLD_RCV, tcb()->vars.rcv_up);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_TIMER_OFF, tcb()->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(0u, tcb()->ctl.nrtx);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_CTL_TS_OK, tcb()->ctl.flags);
    TEST_ASSERT_EQUAL_UINT32(OLD_TS, tcb()->ctl.ts_recent);
    TEST_ASSERT_EQUAL_UINT32(7u, tcb()->ctl.ts_recent_ms);

    // It is a connection in TIME-WAIT as before: the FIN of the peer draws an acknowledgment, and starts the linger
    // again.
    segment(OLD_RCV - 1u, OLD_SND, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK), OLD_TS);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_2MSL);
    load(pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_TIME_WAIT, tcb()->state);
}

// The fourth check of RFC 9293 sec 3.10.7.4 returns a passive connection too, on a SYN in the window. The old one had
// no timestamps here.
void test_a_syn_in_the_window_of_the_new_connection_returns_it_to_time_wait(void)
{
    (void)listen_with(2u, EMBED_FALSE);
    (void)old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    syn(OLD_RCV, 0u);
    const embed_u16 pcb = io()->pcb;
    syn(OLD_RCV + 10u, 0u);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_TIME_WAIT);
    expect_old(pcb);
    TEST_ASSERT_EQUAL_UINT16(0u, tcb()->ctl.flags);
}

// Only a SYN alone asks for a connection, only TIME-WAIT gives its place, and only a listener takes one.
void test_other_segments_and_states_open_nothing(void)
{
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    syn(OLD_RCV + 5000u, 0u);
    expect_challenge(old);

    (void)listen_with(2u, EMBED_FALSE);
    segment(OLD_RCV + 5000u, OLD_SND, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 0u);
    expect_challenge(old);
    segment(OLD_RCV + 5000u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_FIN), 0u);
    expect_challenge(old);
    segment(OLD_RCV + 5000u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_RST), 0u);
    expect_old(old);

    tcb()->pcb_args.index = old;
    TcpPcb.close(tcp_pcb_mem);
    const embed_u16 open = old_connection(IDEMIP_TCP_STATE_ESTABLISHED, EMBED_FALSE);
    syn(OLD_RCV + 5000u, 0u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, io()->reopened);
    load(open);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, tcb()->state);
}

// A listener with its backlog full takes no more, and the old connection keeps its place. A cookie would not have the
// ISS of sec 3.6.1 (1).
void test_a_full_backlog_leaves_the_old_connection(void)
{
    const embed_u16 listener = listen_with(1u, EMBED_FALSE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    tcb()->open_args.ip_version = 4u;
    TcpPcb.open(tcp_pcb_mem);
    const embed_u16 half = tcb()->index;
    load(half);
    tcb()->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    store(half);
    tcb()->accept_args = (TcpPcbAcceptArgs){.index = half, .listener = listener};
    TcpPcb.accept(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    syn(OLD_RCV, 0u);
    expect_challenge(old);
}

// A held segment pins a receive descriptor, so the TCB that has one stays.
void test_a_held_segment_keeps_the_old_connection(void)
{
    (void)listen_with(2u, EMBED_FALSE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    tcb()->held.args = (TcpPcbOosArgs){.pcb = old, .seq = OLD_RCV + 9u, .desc = 1u, .offset = 0u, .len = 8u};
    TcpOos.alloc(tcp_pcb_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tcb()->status);
    syn(OLD_RCV, 0u);
    expect_challenge(old);
}

// A later test can still refuse the SYN. Here no ISS generator has a key, and the old connection stays.
void test_a_syn_that_dispatch_drops_leaves_the_old_connection(void)
{
    (void)listen_with(2u, EMBED_FALSE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    TcpIsn.reset(tcp_isn_mem);
    syn(OLD_RCV, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_UNBOUND, io()->drop);
    expect_old(old);
}

// A SYN that finds no old connection reports none.
void test_a_first_connection_took_the_place_of_none(void)
{
    (void)listen_with(2u, EMBED_FALSE);
    syn(100u, 0u);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, io()->reopened);
    load(io()->pcb);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, tcb()->state);
    segment(101u, 0u, (embed_u8)IDEMIP_TCP_RST, 0u);
    TEST_ASSERT_TRUE(io()->tcp_act & IDEMIP_TCP_IN_ACT_LISTEN);
    TEST_ASSERT_FALSE(io()->tcp_act & IDEMIP_TCP_IN_ACT_TIME_WAIT);
}

#if IDEMIP_ENABLE_TCP_AO

// The reset of sec 3.6.1 (2) would need the traffic keys of the old connection, so one with TCP-AO stays. With no key
// table bound, dispatch discards the SYN.
void test_a_connection_with_tcp_ao_stays_in_time_wait(void)
{
    (void)listen_with(2u, EMBED_FALSE);
    const embed_u16 old = old_connection(IDEMIP_TCP_STATE_TIME_WAIT, EMBED_FALSE);
    load(old);
    tcb()->ctl.ao.on = EMBED_TRUE;
    store(old);
    syn(OLD_RCV, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_DROP_TCP_AO, io()->drop);
    expect_old(old);
}

#endif // IDEMIP_ENABLE_TCP_AO
