// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the send path: the RFC 9293 sec 3.1 build, the sec 3.8.6.2.1 sender's algorithm with
// the sec 3.7.4 Nagle condition, the RFC 6298 retransmission timer, and the RFC 5681 congestion
// window with RFC 3465 byte counting.
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. a built segment is read back with tcp_in's parse, so the two halves agree on the wire form
//   5. the RFC's own numbers are the vectors, quoted where they are used
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ipv6.h"
#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_out.h"

#include "embed_clock.h" // the ticks in a microsecond
#include "src/common_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/tcp/tcp_defines.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_TCP_OUT_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_TCP_OUT_BORROW + 16))
static embed_u8 *work_b;
#define WORK_IN_BYTES ((embed_word)(IDEMIP_TCP_IN_BORROW))
static embed_u8 *work_in;

#define IO(w) IDEMIP_TCP_OUT_IO(w)

static embed_u8 g_buf[256];

static const embed_u8 g_local[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 1u};
static const embed_u8 g_remote[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 9u};
static const embed_u8 g_local6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                             0u,    0u,    0u,    0u,    0u, 0u, 0u, 1u};
static const embed_u8 g_remote6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                              0u,    0u,    0u,    0u,    0u, 0u, 0u, 2u};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_TCP_OUT_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_TCP_OUT_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_TCP_OUT_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_TCP_OUT_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_tcp_out);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_tcp_out);
    idemip_test_borrow(&work_in, WORK_IN_BYTES, idemip_owner_tcp_in);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    fill_bytes(g_buf, 0xEE, EMBED_SIZEOF(g_buf));
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

static void call_every_entry(embed_u8 *w)
{
    TcpOut.build(w);
    TcpOut.send(w);
    TcpOut.ack(w);
    TcpOut.rst(w);
    TcpTimer.rtt(w);
    TcpTimer.rtx_arm(w);
    TcpTimer.rtx_stop(w);
    TcpTimer.rtx_restart(w);
    TcpTimer.rtx_expire(w);
    TcpCc.init(w);
    TcpCc.ack(w);
    TcpCc.dupack(w);
    TcpCc.recover(w);
    TcpCc.sack_next(w);
    TcpPmtu.init(w);
    TcpPmtu.probe(w);
    TcpPmtu.acked(w);
    TcpPmtu.ptb(w);
    TcpPmtu.expire(w);
    TcpTimer.keep_arm(w);
    TcpTimer.keep_expire(w);
    TcpTimer.delack_expire(w);
    TcpTimer.persist_arm(w);
    TcpTimer.persist_expire(w);
    TcpOut.wnd_open(w);
    TcpOut.ecn(w);
    TcpOut.urgent(w);
    TcpCc.ecn(w);
    TcpOut.mss(w);
    TcpRack.sent(w);
    TcpRack.ack(w);
    TcpRack.expire(w);
}

// Every entry, with the status read between each pair. One read after the whole run would only ever
// observe the last call's, so a regression in any of the others would pass unnoticed.
#define REFUSED(call, name)                                                                                            \
    do                                                                                                                 \
    {                                                                                                                  \
        call;                                                                                                          \
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, name);                                                \
    } while (0)

static void every_entry_is_refused(embed_u8 *w)
{
    REFUSED(TcpOut.build(w), "build");
    REFUSED(TcpOut.send(w), "send");
    REFUSED(TcpOut.ack(w), "ack");
    REFUSED(TcpOut.rst(w), "rst");
    REFUSED(TcpTimer.rtt(w), "rtt");
    REFUSED(TcpTimer.rtx_arm(w), "rtx_arm");
    REFUSED(TcpTimer.rtx_stop(w), "rtx_stop");
    REFUSED(TcpTimer.rtx_restart(w), "rtx_restart");
    REFUSED(TcpTimer.rtx_expire(w), "rtx_expire");
    REFUSED(TcpCc.init(w), "cc_init");
    REFUSED(TcpCc.ack(w), "cc_ack");
    REFUSED(TcpCc.dupack(w), "cc_dupack");
    REFUSED(TcpCc.recover(w), "cc_recover");
    REFUSED(TcpCc.sack_next(w), "sack_next");
    REFUSED(TcpPmtu.init(w), "pmtu_init");
    REFUSED(TcpPmtu.probe(w), "pmtu_probe");
    REFUSED(TcpPmtu.acked(w), "pmtu_acked");
    REFUSED(TcpPmtu.ptb(w), "pmtu_ptb");
    REFUSED(TcpPmtu.expire(w), "pmtu_expire");
    REFUSED(TcpTimer.keep_arm(w), "keep_arm");
    REFUSED(TcpTimer.keep_expire(w), "keep_expire");
    REFUSED(TcpTimer.delack_expire(w), "delack_expire");
    REFUSED(TcpTimer.persist_arm(w), "persist_arm");
    REFUSED(TcpTimer.persist_expire(w), "persist_expire");
    REFUSED(TcpOut.wnd_open(w), "wnd_open");
    REFUSED(TcpOut.ecn(w), "ecn");
    REFUSED(TcpOut.urgent(w), "urgent");
    REFUSED(TcpCc.ecn(w), "cc_ecn");
    REFUSED(TcpOut.mss(w), "mss");
    REFUSED(TcpRack.sent(w), "rack_sent");
    REFUSED(TcpRack.ack(w), "rack_ack");
    REFUSED(TcpRack.expire(w), "rack_expire");
}

// A build aimed at the suite's buffer over IPv4, with nothing optional set.
static void aim_build(embed_u8 *w, embed_u32 seq, embed_u32 ack, embed_u8 flags, embed_u16 len, const embed_u8 *data)
{
    TcpOut.clear(w);
    IO(w)->build_args = (TcpOutBuildArgs){0};
    IO(w)->ctl = (TcpPcbCtl){0};
    IO(w)->build_args.buf = g_buf;
    IO(w)->build_args.cap = (embed_u16)EMBED_SIZEOF(g_buf);
    IO(w)->build_args.local_ip = g_local;
    IO(w)->build_args.remote_ip = g_remote;
    IO(w)->build_args.local_port = 40000u;
    IO(w)->build_args.remote_port = 80u;
    IO(w)->build_args.seq = seq;
    IO(w)->build_args.ack = ack;
    IO(w)->build_args.flags = flags;
    IO(w)->build_args.len = len;
    IO(w)->build_args.data = data;
    IO(w)->build_args.wnd = 4096u;
    IO(w)->build_args.ip_version = 4u;
}

// The window of a congestion event from FlightSize: half by RFC 5681 equation (4), and 0.7 by RFC 9438
// sec 4.6 with IDEMIP_ENABLE_TCP_CUBIC. CC_SSTHRESH holds it at two segments or more.
#define CC_CUT(flight_) (IDEMIP_ENABLE_TCP_CUBIC ? (((flight_) * 7u) / 10u) : ((flight_) >> 1))
#define CC_SSTHRESH(flight_, smss_) ((CC_CUT(flight_) > (2u * (smss_))) ? CC_CUT(flight_) : (2u * (smss_)))

// One connection's variables, for the send rule and the congestion entries.
static void conn(embed_u8 *w, embed_u32 una, embed_u32 nxt, embed_u32 snd_wnd)
{
    TcpOut.clear(w);
    IO(w)->vars = (IdemIpTcpVars){0};
    IO(w)->ctl = (TcpPcbCtl){0};
    IO(w)->send_args = (TcpOutSendArgs){0};
    IO(w)->timer_args = (TcpOutTimerArgs){0};
    IO(w)->vars.snd_una = una;
    IO(w)->vars.snd_nxt = nxt;
    IO(w)->vars.snd_wnd = snd_wnd;
    IO(w)->ctl.cwnd = 0xFFFFFFFFu; // out of the way unless a case sets it
    IO(w)->state = IDEMIP_TCP_STATE_ESTABLISHED;
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    TcpOut.clear(EMBED_NULL);
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The map is public, so a reader can place both regions without opening the .c.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_TCP_OUT_OFF_IO);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TcpOutIo), (embed_word)IDEMIP_TCP_OUT_OFF_CTX);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_TCP_OUT_OFF_CTX < (embed_word)IDEMIP_TCP_OUT_BORROW,
                             "the context starts past IDEMIP_TCP_OUT_BORROW");
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_TCP_OUT_OFF_IO, IO(work_a));
}

// Zeroed, never cleared: every entry must refuse rather than run on a context that was never marked.
void test_an_uncleared_borrow_is_refused(void)
{
    IO(work_a)->build_args.buf = g_buf;
    IO(work_a)->build_args.cap = (embed_u16)EMBED_SIZEOF(g_buf);
    IO(work_a)->build_args.local_ip = g_local;
    IO(work_a)->build_args.remote_ip = g_remote;
    IO(work_a)->build_args.ip_version = 4u;
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.sample_ms = 100u;
    IO(work_a)->mss_args.mms_s = 1480u;
    IO(work_a)->mss_args.emtu_r = 1500u;
    IO(work_a)->mss_args.ip_version = 4u;
    every_entry_is_refused(work_a);
}

// An entry is a function of its borrow alone, so the same call on the same bytes repeats.
void test_clear_repeats(void)
{
    TcpOut.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u8 first[IDEMIP_TCP_OUT_BORROW];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = first, .at = work_a, .size = EMBED_SIZEOF(first));
    TcpOut.clear(work_a);
    TEST_ASSERT_EQUAL_MEMORY(first, work_a, EMBED_SIZEOF(first));
}

// The borrow IS the instance, so a call on one leaves the other untouched.
void test_two_borrows_share_no_byte(void)
{
    TcpOut.clear(work_a);
    embed_u8 before[IDEMIP_TCP_OUT_BORROW];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = before, .at = work_b, .size = EMBED_SIZEOF(before));
    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY(before, work_b, EMBED_SIZEOF(before));
}

// --- the build (RFC 9293 sec 3.1, sec 3.2) ------------------------------------

// RFC 9293 sec 3.5 Figure 6 line 4: "<SEQ=101><ACK=301><CTL=ACK>". The built segment is read back
// through tcp_in's parse, so the two halves agree on the wire form and the checksum checks out.
// The parse refuses a wrong checksum, so this also proves the one that the build writes (RFC 9293 MUST-2).
void test_a_built_segment_reads_back_through_the_parse(void)
{
    static const embed_u8 data[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    aim_build(work_a, 101u, 301u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH), 8u, data);
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_HDR_LEN, IO(work_a)->res.hdr_len);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_HDR_LEN + 8u), IO(work_a)->res.built);

    TcpIn.clear(work_in);
    IDEMIP_TCP_IN_IO(work_in)->parse_args.seg = g_buf;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.local_ip = g_remote; // the receiver's local is our remote
    IDEMIP_TCP_IN_IO(work_in)->parse_args.remote_ip = g_local;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.len = IO(work_a)->res.built;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.ip_version = 4u;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.snd_scale = 0u;
    TcpIn.parse(work_in);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_IN_IO(work_in)->status);
    TEST_ASSERT_EQUAL_UINT32(101u, IDEMIP_TCP_IN_IO(work_in)->seg.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IDEMIP_TCP_IN_IO(work_in)->seg.ack);
    TEST_ASSERT_EQUAL_UINT32(8u, IDEMIP_TCP_IN_IO(work_in)->seg.len);
    TEST_ASSERT_EQUAL_UINT32(4096u, IDEMIP_TCP_IN_IO(work_in)->seg.wnd);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH), IDEMIP_TCP_IN_IO(work_in)->seg.flags);
    TEST_ASSERT_EQUAL_MEMORY(data, g_buf + IDEMIP_TCP_HDR_LEN, 8u);
    TEST_ASSERT_EQUAL_UINT16(40000u, idemip_tcp_src_port(g_buf));
    TEST_ASSERT_EQUAL_UINT16(80u, idemip_tcp_dst_port(g_buf));
}

// RFC 9293 sec 3.1: Data Offset is "The number of 32-bit words in the TCP header", and Reserved "Must
// be zero in generated segments".
void test_the_data_offset_counts_the_header_words_and_reserved_is_zero(void)
{
    // Explicit cast narrows the read to its width.
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_WS);
    IO(work_a)->build_args.mss = 1460u;
    IO(work_a)->build_args.ws = 7u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    // kind 2 is four octets, one NOP and kind 3 are four more, so the header is seven words.
    TEST_ASSERT_EQUAL_UINT16(28u, IO(work_a)->res.hdr_len);
    TEST_ASSERT_EQUAL_UINT8(7u, idemip_tcp_doff(g_buf));
    TEST_ASSERT_EQUAL_UINT16(
        0u, (embed_u16)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_buf + IDEMIP_TCP_OFF_OFFS_FLAGS,
                                              .width = MMGR_ENDIAN_16) &
                        IDEMIP_TCP_RSRVD_MASK));
}

// RFC 9293 sec 3.2's kind 2, RFC 7323 sec 2.2's kind 3 and sec 3.2's kind 8, and RFC 2018 sec 2's
// kind 4, all read back by the walk tcp.h publishes.
void test_the_options_a_syn_carries_read_back(void)
{
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_WS | IDEMIP_TCP_OUT_OPT_TS |
                                              IDEMIP_TCP_OUT_OPT_SACK_PERM);
    IO(work_a)->build_args.mss = 1460u;
    IO(work_a)->build_args.ws = 7u;
    IO(work_a)->build_args.tsval = 0x11223344u;
    IO(work_a)->build_args.tsecr = 0x55667788u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    int saw_mss = 0;
    int saw_ws = 0;
    int saw_ts = 0;
    int saw_perm = 0;
    IdemIpTcpOptWalk w;
    idemip_tcp_opt_walk(&w, g_buf);
    while (idemip_tcp_opt_next(&w))
    {
        if (w.kind == IDEMIP_TCP_OPT_MSS)
        {
            saw_mss = 1;
            TEST_ASSERT_EQUAL_UINT16(1460u, idemip_tcp_opt_mss(w.opt));
        }
        else if (w.kind == IDEMIP_TCP_OPT_WS)
        {
            saw_ws = 1;
            TEST_ASSERT_EQUAL_UINT8(7u, idemip_tcp_opt_ws(w.opt));
        }
        else if (w.kind == IDEMIP_TCP_OPT_TS)
        {
            saw_ts = 1;
            TEST_ASSERT_EQUAL_UINT32(0x11223344u, idemip_tcp_opt_tsval(w.opt));
            // RFC 7323 sec 3.2: "If the ACK bit is not set in the outgoing TCP header, the sender of
            // that segment SHOULD set the TSecr field to zero." This segment is a SYN with no ACK.
            TEST_ASSERT_EQUAL_UINT32(0u, idemip_tcp_opt_tsecr(w.opt));
        }
        else if (w.kind == IDEMIP_TCP_OPT_SACK_PERM)
        {
            saw_perm = 1;
        }
    }
    TEST_ASSERT_FALSE(w.bad);
    TEST_ASSERT_TRUE(saw_mss && saw_ws && saw_ts && saw_perm);
}

// RFC 9293 sec 3.2 (MUST-65) puts kind 2 "in segments with the SYN control bit set" and "MUST NOT be
// sent in other segments"; RFC 2018 sec 2 says kind 4 "MUST NOT be sent on non-SYN segments"; RFC
// 7323 sec 2.2 puts kind 3 in a <SYN>. A segment without SYN carries none of the three.
void test_the_syn_only_options_are_left_off_a_segment_without_syn(void)
{
    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_WS | IDEMIP_TCP_OUT_OPT_TS |
                                              IDEMIP_TCP_OUT_OPT_SACK_PERM);
    IO(work_a)->build_args.mss = 1460u;
    IO(work_a)->build_args.ws = 7u;
    IO(work_a)->build_args.tsval = 0x11223344u;
    IO(work_a)->build_args.tsecr = 0x55667788u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    int saw_ts = 0;
    IdemIpTcpOptWalk w;
    idemip_tcp_opt_walk(&w, g_buf);
    while (idemip_tcp_opt_next(&w))
    {
        TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_TCP_OPT_MSS, w.kind);
        TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_TCP_OPT_WS, w.kind);
        TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_TCP_OPT_SACK_PERM, w.kind);
        if (w.kind == IDEMIP_TCP_OPT_TS)
        {
            saw_ts = 1;
            TEST_ASSERT_EQUAL_UINT32(0x11223344u, idemip_tcp_opt_tsval(w.opt));
            // The ACK bit is set here, so RFC 7323 sec 3.2 makes TSecr valid and it carries the echo.
            TEST_ASSERT_EQUAL_UINT32(0x55667788u, idemip_tcp_opt_tsecr(w.opt));
        }
    }
    TEST_ASSERT_FALSE(w.bad);
    // sec 3.2: "Once TSopt has been successfully negotiated ... the TSopt MUST be sent in every
    // non-<RST> segment for the duration of the connection", which is the steady-state segment.
    TEST_ASSERT_TRUE_MESSAGE(saw_ts, "kind 8 is absent from a non-SYN segment that asked for it");
}

// RFC 9293 sec 3.1: "The TCP header (even one including options) is an integer multiple of 32 bits
// long", and MUST-69: "The content of the header beyond the End of Option List Option MUST be header
// padding of zeros."
void test_the_options_are_padded_to_a_word_with_zeros(void)
{
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_SACK_PERM;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    // Two octets of option in a four-octet word: the two behind them are zeros.
    TEST_ASSERT_EQUAL_UINT16(24u, IO(work_a)->res.hdr_len);
    TEST_ASSERT_EQUAL_UINT8(0u, g_buf[IDEMIP_TCP_OFF_OPTIONS + 2u]);
    TEST_ASSERT_EQUAL_UINT8(0u, g_buf[IDEMIP_TCP_OFF_OPTIONS + 3u]);
    TEST_ASSERT_EQUAL_UINT16(0u, (embed_u16)(IO(work_a)->res.hdr_len & 3u));
}

// RFC 2018 sec 3: "A SACK option that specifies n blocks will have a length of 8*n+2 bytes", each
// block "the first sequence number of this block" and "the sequence number immediately following the
// last sequence number of this block".
void test_the_sack_option_carries_the_blocks_the_control_state_holds(void)
{
    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_SACK;
    IO(work_a)->build_args.sack_blocks = 2u;
    IO(work_a)->ctl.sack_left[0] = 1000u;
    IO(work_a)->ctl.sack_right[0] = 1500u;
    IO(work_a)->ctl.sack_left[1] = 2000u;
    IO(work_a)->ctl.sack_right[1] = 2500u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    int saw = 0;
    IdemIpTcpOptWalk w;
    idemip_tcp_opt_walk(&w, g_buf);
    while (idemip_tcp_opt_next(&w))
    {
        if (w.kind == IDEMIP_TCP_OPT_SACK)
        {
            saw = 1;
            TEST_ASSERT_EQUAL_UINT8(18u, w.len); // 8*2+2
            TEST_ASSERT_EQUAL_UINT8(2u, idemip_tcp_opt_sack_blocks(w.opt));
            TEST_ASSERT_EQUAL_UINT32(1000u, idemip_tcp_opt_sack_left(w.opt, 0u));
            TEST_ASSERT_EQUAL_UINT32(1500u, idemip_tcp_opt_sack_right(w.opt, 0u));
            TEST_ASSERT_EQUAL_UINT32(2000u, idemip_tcp_opt_sack_left(w.opt, 1u));
            TEST_ASSERT_EQUAL_UINT32(2500u, idemip_tcp_opt_sack_right(w.opt, 1u));
        }
    }
    TEST_ASSERT_TRUE(saw);
    TEST_ASSERT_FALSE(w.bad);

    // RFC 2018 sec 3: "the 40 bytes available for TCP options can specify a maximum of 4 blocks."
    IO(work_a)->build_args.sack_blocks = (embed_u8)(IDEMIP_TCP_SACK_BLOCKS_MAX + 1u);
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 7323 sec 2.3: "The window field (SEG.WND) of every outgoing segment, with the exception of
// <SYN> segments, MUST be right-shifted by Rcv.Wind.Shift bits: SEG.WND = RCV.WND >> Rcv.Wind.Shift"
//
// RFC 7323 sec 2.2: "The window field in a segment where the SYN bit is set (i.e., a <SYN> or <SYN,ACK>) MUST NOT be
// scaled."
void test_the_window_field_is_shifted_on_every_segment_but_a_syn(void)
{
    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.wnd = 128000u;
    IO(work_a)->build_args.rcv_scale = 7u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(128000u >> 7), idemip_tcp_window(g_buf));

    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.wnd = 60000u;
    IO(work_a)->build_args.rcv_scale = 7u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_UINT16(60000u, idemip_tcp_window(g_buf));

    // A window past what the 16-bit field holds is written as the largest it holds.
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.wnd = 200000u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_UINT16(0xFFFFu, idemip_tcp_window(g_buf));
}

// RFC 9293 sec 3.1 defines the Acknowledgment Number as what the field holds "If the ACK control bit
// is set", and the Urgent Pointer as "only to be interpreted in segments with the URG control bit
// set", so a segment carrying neither sends zeros. With URG, the pointer goes out as the caller gave it, which is the
// octet after the urgent data (sec 3.8.5 MUST-62).
void test_the_acknowledgment_and_urgent_fields_go_out_zero_without_their_bits(void)
{
    aim_build(work_a, 100u, 999u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.up = 42u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, idemip_tcp_ack(g_buf));
    TEST_ASSERT_EQUAL_UINT16(0u, idemip_tcp_urgent(g_buf));

    aim_build(work_a, 100u, 999u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG), 0u, EMBED_NULL);
    IO(work_a)->build_args.up = 42u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_UINT32(999u, idemip_tcp_ack(g_buf));
    TEST_ASSERT_EQUAL_UINT16(42u, idemip_tcp_urgent(g_buf));
}

// RFC 8200 sec 8.1's pseudo-header, "the two 128-bit addresses, a 32-bit Upper-Layer Packet Length,
// twenty-four zero bits, and the Next Header". A span that already carries its checksum sums to all
// ones, whose complement is zero.
void test_a_built_ipv6_segment_checks_out_against_the_rfc_8200_pseudo_header(void)
{
    static const embed_u8 data[4] = {9u, 8u, 7u, 6u};
    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 4u, data);
    IO(work_a)->build_args.local_ip = g_local6;
    IO(work_a)->build_args.remote_ip = g_remote6;
    IO(work_a)->build_args.ip_version = 6u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u32 sum =
        idemip_ip6_pseudo_accum(0u, g_local6, g_remote6, (embed_u32)IO(work_a)->res.built, (embed_u8)IDEMIP_IP6_NH_TCP);
    TEST_ASSERT_EQUAL_UINT16(0u, idemip_cksum_final(idemip_cksum_accum(sum, g_buf, IO(work_a)->res.built)));
}

// A buffer that cannot hold the segment, a segment with octets that names none, and a version that
// names no pseudo-header are each ERR: no later call changes any of them.
void test_the_build_refuses_what_no_retry_fixes(void)
{
    static const embed_u8 data[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 8u, data);
    IO(work_a)->build_args.cap = (embed_u16)(IDEMIP_TCP_HDR_LEN + 7u);
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.built);

    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 8u, EMBED_NULL);
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, data);
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.ip_version = 5u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.buf = EMBED_NULL;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- the sender's algorithm (RFC 9293 sec 3.8.6.2.1, sec 3.7.4) ---------------

// RFC 9293 sec 3.8.6.2.1: "The 'usable window' is: U = SND.UNA + SND.WND - SND.NXT, i.e., the offered window less the
// amount of data sent but not acknowledged."
//
// RFC 9937 sec 3: "a connection MUST NOT send data with a sequence number higher than the sum of SND.UNA and rwnd."
// RFC 9406 sec 3: "a TCP MUST NOT send data with a sequence number higher than the sum of the highest acknowledged
// sequence number and the minimum of the cwnd and rwnd."
void test_the_usable_window_is_the_offered_window_less_what_is_in_flight(void)
{
    conn(work_a, 1000u, 1400u, 2000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 0u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(1600u, IO(work_a)->res.usable);

    // SND.NXT past the right edge of the offered window leaves none of it usable.
    conn(work_a, 1000u, 3200u, 2000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.usable);
}

// RFC 9293 sec 3.8.6 MUST-34: "a sending TCP peer MUST be robust against window shrinking", which can make the usable
// window negative. SHLD-15: "the sender SHOULD NOT send new data". The window here ends inside the flight, at
// its first octet and at its last one, and no rule of sec 3.8.6.2.1 sends, the override of rule (4) included.
//
// RFC 7323 sec 2.4: "Implementations MUST ensure that they handle a shrinking window,"
void test_a_window_that_shrinks_into_the_flight_lets_no_new_data_out(void)
{
    static const embed_u32 windows[] = {1u, 536u, 1999u, 2000u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(windows) / EMBED_SIZEOF(windows[0]); i++)
    {
        conn(work_a, 0xFFFFFC00u, 0xFFFFFC00u + 2000u, windows[i]);
        IO(work_a)->ctl.max_snd_wnd = 4000u;
        IO(work_a)->send_args.eff_snd_mss = 536u;
        IO(work_a)->send_args.queued = 4000u;
        IO(work_a)->send_args.push = EMBED_TRUE;
        IO(work_a)->send_args.nodelay = EMBED_TRUE;
        IO(work_a)->send_args.force = EMBED_TRUE;
        TcpOut.send(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.usable);
        TEST_ASSERT_FALSE(IO(work_a)->res.send_now);
        TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.send_len);
    }
    // One octet past the flight is usable again.
    IO(work_a)->vars.snd_wnd = 2001u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_UINT32(1u, IO(work_a)->res.usable);
    TEST_ASSERT_EQUAL_UINT32(1u, IO(work_a)->res.send_len);
}

// RFC 9293 sec 3.8.6 SHLD-16: the sender "SHOULD retransmit normally the old unacknowledged data" that the smaller
// window still covers. The timer thus does the same with a window that ends inside the flight and with one that covers
// it.
void test_a_window_that_shrinks_into_the_flight_does_not_stop_the_retransmission(void)
{
    static const embed_u32 windows[] = {4000u, 536u, 1u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(windows) / EMBED_SIZEOF(windows[0]); i++)
    {
        conn(work_a, 1000u, 3000u, windows[i]);
        IO(work_a)->ctl.rto = 1000u;
        IO(work_a)->ctl.rtx_deadline = 5000u;
        IO(work_a)->ctl.nrtx = 0u;
        IO(work_a)->timer_args.smss = 536u;
        IO(work_a)->timer_args.flight = 2000u;
        IO(work_a)->timer_args.now_ms = 5000u;
        TcpTimer.rtx_expire(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.nrtx);
        TEST_ASSERT_EQUAL_UINT32(536u, IO(work_a)->ctl.cwnd);
        TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->ctl.rtx_deadline);
        TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->vars.snd_una);
        TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->vars.snd_nxt);
    }
}

// RFC 9293 sec 3.1 MUST-1: "The window size MUST be treated as an unsigned number". 65535 is negative in 16 bits, and
// the shift of 14 from RFC 7323 sec 2.3 gives the largest window of all.
void test_the_largest_windows_are_not_negative(void)
{
    static const embed_u32 windows[] = {0x8000u, 0xFFFFu, (embed_u32)0xFFFFu << 14};
    for (embed_word i = 0u; i < EMBED_SIZEOF(windows) / EMBED_SIZEOF(windows[0]); i++)
    {
        conn(work_a, 0xFFFFFF00u, 0xFFFFFF00u, windows[i]);
        IO(work_a)->send_args.eff_snd_mss = 536u;
        IO(work_a)->send_args.queued = 0x7FFFFFFFu;
        TcpOut.send(work_a);
        TEST_ASSERT_EQUAL_UINT32(windows[i], IO(work_a)->res.usable);
        TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    }
}

// Rule (1): "if a maximum-sized segment can be sent, i.e., if: min(D,U) >= Eff.snd.MSS". Nagle does
// not gate this one, so it fires with data still unacknowledged.
// RFC 9293 MUST-38 has the algorithm, and SHLD-28 the full-sized segment.
void test_rule_1_sends_a_maximum_sized_segment_even_with_data_unacknowledged(void)
{
    conn(work_a, 1000u, 1400u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 2000u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(536u, IO(work_a)->res.send_len);
}

// RFC 9293 sec 3.7.4: "If there is unacknowledged data (i.e., SND.NXT > SND.UNA), then the sending TCP
// endpoint buffers all user data (regardless of the PSH bit) until the outstanding data has been
// acknowledged or until the TCP endpoint can send a full-sized segment (Eff.snd.MSS bytes)." That is
// the bracketed "[SND.NXT = SND.UNA and]" on rules (2) and (3).
// RFC 9293 SHLD-7 has this algorithm.
void test_nagle_holds_a_short_pushed_segment_while_data_is_unacknowledged(void)
{
    conn(work_a, 1000u, 1400u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 20u;
    IO(work_a)->send_args.push = EMBED_TRUE;
    IO(work_a)->ctl.max_snd_wnd = 4000u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.send_now, "Nagle buffers short data while SND.NXT > SND.UNA");

    // With nothing outstanding, rule (2) fires: "PUSHed and D <= U". So pushed data does not wait without end (RFC 9293
    // sec 3.9.1.2 MUST-60).
    conn(work_a, 1400u, 1400u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 20u;
    IO(work_a)->send_args.push = EMBED_TRUE;
    IO(work_a)->ctl.max_snd_wnd = 4000u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(20u, IO(work_a)->res.send_len);
}

// RFC 9293 sec 3.7.4 (MUST-17): "there MUST be a way for an application to disable the Nagle
// algorithm on an individual connection."
void test_nagle_can_be_disabled_on_the_connection(void)
{
    conn(work_a, 1000u, 1400u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 20u;
    IO(work_a)->send_args.push = EMBED_TRUE;
    IO(work_a)->send_args.nodelay = EMBED_TRUE;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(20u, IO(work_a)->res.send_len);
}

// Rule (3): "or if at least a fraction Fs of the maximum window can be sent, i.e., if: [SND.NXT =
// SND.UNA and] min(D,U) >= Fs * Max(SND.WND)", Fs "a fraction whose recommended value is 1/2".
void test_rule_3_sends_at_half_the_largest_window_ever_seen(void)
{
    // Below Eff.snd.MSS throughout, so rule (1) never fires and only rule (3) can.
    conn(work_a, 1000u, 1000u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->ctl.max_snd_wnd = 800u;
    IO(work_a)->send_args.queued = 399u; // one short of half of 800
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);

    IO(work_a)->send_args.queued = 400u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(400u, IO(work_a)->res.send_len);

    // The same 400 octets with data outstanding: sec 3.7.4's bracketed condition holds them.
    conn(work_a, 1000u, 1400u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->ctl.max_snd_wnd = 800u;
    IO(work_a)->send_args.queued = 400u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);
}

// Rule (4): "or if the override timeout occurs", which sec 3.8.6.2.1 says is "necessary to have ...
// to force transmission of data, overriding the SWS avoidance algorithm."
void test_rule_4_the_override_timeout_sends_what_is_there(void)
{
    conn(work_a, 1000u, 1400u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->ctl.max_snd_wnd = 4000u;
    IO(work_a)->send_args.queued = 10u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);

    IO(work_a)->send_args.force = EMBED_TRUE;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(10u, IO(work_a)->res.send_len);
}

// RFC 5681 sec 3.1: "The minimum of cwnd and rwnd governs data transmission", and RFC 9293 sec 3.7.4:
// "In all cases, sending data is also subject to the limitation imposed by the slow start algorithm".
//
// RFC 5681 sec 2: "a TCP MUST NOT send data with a sequence number higher than the sum of the highest acknowledged
// sequence number and the minimum of cwnd and rwnd."
// RFC 5681 sec 3: "a TCP MUST NOT be more aggressive than the following algorithms allow"
// RFC 5681 sec 3: "MUST NOT send data when the value of cwnd computed by the following algorithms would not allow the
// data to be sent"
void test_the_congestion_window_holds_the_usable_window_down(void)
{
    conn(work_a, 1000u, 1400u, 8000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 8000u;
    IO(work_a)->ctl.cwnd = 1000u; // 400 of it already in flight
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_UINT32(600u, IO(work_a)->res.usable);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(536u, IO(work_a)->res.send_len);

    // A congestion window already filled leaves nothing usable at all.
    IO(work_a)->ctl.cwnd = 400u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.usable);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);
}

// A zero offered window sends nothing: RFC 9293 sec 3.8.6.1's zero-window probe is a separate path.
void test_a_zero_offered_window_sends_nothing(void)
{
    conn(work_a, 1000u, 1000u, 0u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 4000u;
    IO(work_a)->send_args.push = EMBED_TRUE;
    IO(work_a)->send_args.force = EMBED_TRUE;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.usable);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.send_len);
}

// A send with no maximum segment size names no segment at all, and no retry changes that.
void test_send_refuses_a_zero_maximum_segment_size(void)
{
    conn(work_a, 1000u, 1000u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 0u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- the retransmission timer (RFC 6298) --------------------------------------

// RFC 6298 (2.2): "When the first RTT measurement R is made, the host MUST set SRTT <- R,
// RTTVAR <- R/2, RTO <- SRTT + max (G, K*RTTVAR) where K = 4."
void test_the_first_measurement_takes_rule_2_2(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->timer_args.sample_ms = 1600u;
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(1600u, IO(work_a)->ctl.srtt);
    TEST_ASSERT_EQUAL_UINT32(800u, IO(work_a)->ctl.rttvar);
    TEST_ASSERT_EQUAL_UINT32(1600u + (800u * 4u), IO(work_a)->ctl.rto);
}

// RFC 6298 (2.3): "RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'|" then "SRTT <- (1 - alpha) *
// SRTT + alpha * R'", "computed using alpha=1/8 and beta=1/4", and in that order.
// RFC 6298 sec 2: "updating RTTVAR and SRTT MUST be computed in the above order."
// RFC 6298 sec 2: "The above SHOULD be computed using alpha=1/8 and beta=1/4".
// RFC 6298 sec 2: "After the computation, a host MUST update RTO <- SRTT + max (G, K*RTTVAR)".
void test_a_later_measurement_takes_rule_2_3_in_the_stated_order(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->timer_args.sample_ms = 1600u;
    TcpTimer.rtt(work_a);
    // SRTT 1600, RTTVAR 800. A second sample of 2400: |1600-2400| = 800.
    // RTTVAR <- 800 - 200 + 200 = 800; SRTT <- 1600 - 200 + 300 = 1700.
    IO(work_a)->timer_args.sample_ms = 2400u;
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_UINT32(800u, IO(work_a)->ctl.rttvar);
    TEST_ASSERT_EQUAL_UINT32(1700u, IO(work_a)->ctl.srtt);
    TEST_ASSERT_EQUAL_UINT32(1700u + (800u * 4u), IO(work_a)->ctl.rto);
}

// RFC 6298 (2.4): "Whenever RTO is computed, if it is less than 1 second, then the RTO SHOULD be
// rounded up to 1 second", and (2.5): "A maximum value MAY be placed on RTO provided it is at least
// 60 seconds."
// RFC 6298 sec 1: "a TCP MUST NOT be more aggressive than the following algorithms allow."
void test_the_rto_is_floored_at_a_second_and_capped_at_the_maximum(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->timer_args.sample_ms = 4u;
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_RTO_MIN_MS, IO(work_a)->ctl.rto);

    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->timer_args.sample_ms = 400000u;
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_RTO_MAX_MS, IO(work_a)->ctl.rto);
}

// RFC 6298 sec 4: "if the K*RTTVAR term in the RTO calculation equals zero, the variance term MUST be
// rounded to G seconds."
void test_a_zero_variance_term_is_rounded_to_the_clock_granularity(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.srtt = 40000u;
    IO(work_a)->ctl.rttvar = 0u;
    IO(work_a)->timer_args.sample_ms = 40000u; // |SRTT - R'| is zero, so RTTVAR stays zero
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.rttvar);
    TEST_ASSERT_EQUAL_UINT32(40000u + (embed_u32)IDEMIP_TCP_RTO_G_MS, IO(work_a)->ctl.rto);
}

// RFC 6298 (5.1): "Every time a packet containing data is sent (including a retransmission), if the
// timer is not running, start it running so that it will expire after RTO seconds."
void test_rtx_arm_starts_the_timer_only_when_it_is_not_running(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 3000u;
    IO(work_a)->timer_args.now_ms = 10000u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(13000u, IO(work_a)->ctl.rtx_deadline);

    IO(work_a)->timer_args.now_ms = 11000u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(13000u, IO(work_a)->ctl.rtx_deadline,
                                     "a timer already running is not restarted by rule 5.1");
}

// RFC 6298 (2.1): "Until a round-trip time (RTT) measurement has been made for a segment sent between
// the sender and receiver, the sender SHOULD set RTO <- 1 second."
void test_an_unmeasured_connection_arms_at_the_initial_rto(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->timer_args.now_ms = 500u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rto);
    TEST_ASSERT_EQUAL_UINT32(500u + (embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rtx_deadline);
}

// RFC 6298 (5.2): "When all outstanding data has been acknowledged, turn off the retransmission
// timer." (5.3): "When an ACK is received that acknowledges new data, restart the retransmission
// timer so that it will expire after RTO seconds (for the current value of RTO)."
void test_rtx_stop_turns_the_timer_off_and_rtx_restart_restarts_it(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 2000u;
    IO(work_a)->ctl.rtx_deadline = 12000u;
    IO(work_a)->ctl.nrtx = 3u;
    IO(work_a)->ctl.backoff = 3u;
    TcpTimer.rtx_stop(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.nrtx);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.backoff);

    IO(work_a)->ctl.rtx_deadline = 12000u;
    IO(work_a)->ctl.nrtx = 2u;
    IO(work_a)->timer_args.now_ms = 20000u;
    TcpTimer.rtx_restart(work_a);
    TEST_ASSERT_EQUAL_UINT32(22000u, IO(work_a)->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.nrtx);
}

// RFC 6298 (5.5): "The host MUST set RTO <- RTO * 2 ('back off the timer')." and (5.6): "Start the
// retransmission timer, such that it expires after RTO seconds (for the value of RTO after the
// doubling operation outlined in 5.5)."
void test_the_timeout_doubles_the_rto_and_restarts_from_the_doubled_value(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 2000u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.flight = 10000u;
    IO(work_a)->timer_args.now_ms = 5000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4000u, IO(work_a)->ctl.rto, "RFC 6298 (5.5): the host MUST set RTO <- RTO * 2");
    TEST_ASSERT_EQUAL_UINT32(9000u, IO(work_a)->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.backoff);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.nrtx);

    IO(work_a)->timer_args.now_ms = 9000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(8000u, IO(work_a)->ctl.rto);
    TEST_ASSERT_EQUAL_UINT32(17000u, IO(work_a)->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.backoff);
}

// RFC 9293 sec 3.8.3 (c): "When the number of transmissions of the same segment reaches a threshold
// R2 greater than R1, close the connection." Clause (a) lets R2 be "a count of retransmissions". (b):
// "When the number of transmissions of the same segment reaches or exceeds threshold R1, pass negative
// advice ... to the IP layer". The procedure is MUST-20, and MUST-22 has it for a SYN.
// SHLD-10 has at least three retransmissions before R1.
void test_the_retransmission_count_reaching_r1_and_then_r2_asks_for_advice_and_then_to_close(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->ctl.r2 = (embed_u8)(IDEMIP_TCP_R1 + 1u);
    IO(work_a)->ctl.r2_syn = 8u;
    IO(work_a)->timer_args.smss = 536u;
    for (embed_u8 n = 1u; n <= (embed_u8)IDEMIP_TCP_R1; n++)
    {
        TcpTimer.rtx_expire(work_a);
        TEST_ASSERT_EQUAL_UINT8(n, IO(work_a)->ctl.nrtx);
        TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.r2, "R2 is not reached yet");
        TEST_ASSERT_EQUAL_MESSAGE(n == (embed_u8)IDEMIP_TCP_R1, IO(work_a)->res.r1, "R1 is the third retransmission");
    }
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.r1, "R1 holds past the threshold, as \"reaches or exceeds\"");
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.r2, "reaching R2 closes the connection");
}

// "the values of R1 and R2 may be different for SYN and data segments", so an unacknowledged SYN is
// counted against r2_syn instead.
void test_an_unacknowledged_syn_is_counted_against_the_syn_threshold(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->ctl.r2 = 3u;
    IO(work_a)->ctl.r2_syn = 5u;
    IO(work_a)->timer_args.smss = 536u;
    for (embed_u8 n = 1u; n < 5u; n++)
    {
        TcpTimer.rtx_expire(work_a);
        TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.r2, "the data threshold must not bound a SYN");
    }
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.r2);
}

// Clause (d): "For example, an interactive application might set R2 to 'infinity', giving the user
// control over when to disconnect." A threshold of zero never fires, and nrtx saturates rather than
// wrapping past it.
void test_an_r2_of_infinity_never_closes_the_connection(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->ctl.r2 = 0u;
    IO(work_a)->ctl.r2_syn = 0u;
    IO(work_a)->timer_args.smss = 536u;
    for (embed_u16 n = 0u; n < 300u; n++)
    {
        TcpTimer.rtx_expire(work_a);
        TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.r2, "an R2 of infinity must never fire");
    }
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0xFFu, IO(work_a)->ctl.nrtx, "the count saturates rather than wrapping");
}

// RFC 6298: "The maximum value discussed in (2.5) above may be used to provide an upper bound to this doubling
// operation."
// RFC 9293 MUST-19 has the exponential backoff.
void test_the_doubling_is_bounded_by_the_maximum_rto(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = (embed_u32)IDEMIP_TCP_RTO_MAX_MS;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.now_ms = 0u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_RTO_MAX_MS, IO(work_a)->ctl.rto);
}

// RFC 5681 sec 3.1: "the value of ssthresh MUST be set to no more than the value given in equation
// (4): ssthresh = max (FlightSize / 2, 2*SMSS)", and "upon a timeout ... cwnd MUST be set to no more
// than the loss window, LW, which equals 1 full-sized segment". RFC 9438 sec 4.8 "sets _ssthresh_ using
// β__cubic_" with IDEMIP_ENABLE_TCP_CUBIC.
//
// RFC 5681 sec 3.1: "but ssthresh MUST be reduced in response to congestion."
void test_the_timeout_cuts_ssthresh_and_drops_cwnd_to_one_segment(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.cwnd = 20000u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.flight = 10000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(10000u), IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(536u, IO(work_a)->ctl.cwnd);

    // "ssthresh = max (FlightSize / 2, 2*SMSS)": the floor holds when little was outstanding.
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.flight = 400u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(1072u, IO(work_a)->ctl.ssthresh);
}

// "when a TCP sender detects segment loss using the retransmission timer and the given segment has
// already been retransmitted by way of the retransmission timer at least once, the value of ssthresh
// is held constant."
void test_a_segment_already_retransmitted_holds_ssthresh_constant(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.ssthresh = 4000u;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.flight = 10000u;
    IO(work_a)->timer_args.resent = EMBED_TRUE;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(536u, IO(work_a)->ctl.cwnd);
}

// --- congestion control (RFC 5681 sec 3, RFC 3465) ----------------------------

// RFC 5681 sec 3.1 equation (2): "cwnd += min (N, SMSS)" ... "where N is the number of previously
// unacknowledged bytes acknowledged in the incoming ACK", used "when cwnd < ssthresh".
// RFC 9293 MUST-19 has slow start.
//
// RFC 5681 sec 3.1: "The slow start and congestion avoidance algorithms MUST be used by a TCP sender to control the
// amount of outstanding data being injected into the network."
//
// RFC 3465 sec 2.2: "a TCP sender SHOULD increase cwnd by the number of previously unacknowledged bytes ACKed by each
// incoming acknowledgment, provided the increase is not more than L bytes." RFC 3465 sec 2.3: "TCP stacks will see
// little performance change, ABC SHOULD be used." RFC 3465 sec 2.3: "In this situation, a TCP MUST use L=1*SMSS as" RFC
// 3465 sec 3.2: "ABC with L > 1*SMSS bytes is inappropriate for such slow start based loss recovery and MUST NOT be
// used." RFC 3465 sec 3.2: "this document mandates that L MUST NOT be > 1*SMSS bytes in any slow start-based loss
// recovery."
void test_slow_start_grows_cwnd_by_the_lesser_of_n_and_smss(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.cwnd = 1072u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.acked = 536u;
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_UINT32(1608u, IO(work_a)->ctl.cwnd);

    IO(work_a)->timer_args.acked = 2000u; // more than a segment: the increase is still one
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_UINT32(2144u, IO(work_a)->ctl.cwnd);
}

// The same equation is what sec 3.1 says "provides robustness against misbehaving receivers that may
// attempt to induce a sender to artificially inflate cwnd using a mechanism known as 'ACK Division'
// ... a receiver sending multiple ACKs for a single TCP data segment, each acknowledging only a
// portion of its data." Ten ACKs of a tenth each open cwnd by the segment, not by ten of them.
void test_slow_start_resists_the_ack_division_of_rfc_5681_section_3_1(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.cwnd = 1072u;
    IO(work_a)->ctl.ssthresh = 65535u;
    IO(work_a)->timer_args.smss = 500u;
    for (int i = 0; i < 10; i++)
    {
        IO(work_a)->timer_args.acked = 50u;
        TcpCc.ack(work_a);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1072u + 500u, IO(work_a)->ctl.cwnd,
                                     "byte counting must open cwnd by the octets acknowledged, not by the ACKs");
}

// RFC 3465 sec 2.1: "When bytes_acked becomes greater than or equal to the value of the congestion
// window, bytes_acked is reduced by the value of cwnd. Next, cwnd is incremented by a full-sized
// segment (SMSS)."
// RFC 9293 MUST-19 has congestion avoidance.
//
// RFC 5681 sec 3.1: "The slow start and congestion avoidance algorithms MUST be used by a TCP sender to control the
// amount of outstanding data being injected into the network."
// RFC 5681 sec 3.1: "SHOULD increment cwnd per equation (2) once per RTT"
// RFC 5681 sec 3.1: "MUST NOT increment cwnd by more than SMSS bytes"
// RFC 5681 sec 3.1: "The RECOMMENDED way to increase cwnd during congestion avoidance is to count the number of bytes
// that have been acknowledged by ACKs for new data."
// RFC 5681 sec 3.1: "during congestion avoidance, cwnd MUST NOT be increased by more than SMSS bytes per RTT."
// RFC 5681 sec 4.3: "congestion avoidance MUST be used to further increase cwnd."
void test_congestion_avoidance_counts_bytes_acked_per_rfc_3465(void)
{
#if IDEMIP_ENABLE_TCP_CUBIC
    TEST_IGNORE_MESSAGE("RFC 9438 sec 4.2 takes congestion avoidance with IDEMIP_ENABLE_TCP_CUBIC");
#else
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.cwnd = 4000u;
    IO(work_a)->ctl.ssthresh = 2000u; // cwnd is past ssthresh, so congestion avoidance
    IO(work_a)->timer_args.smss = 500u;
    for (int i = 0; i < 7; i++)
    {
        IO(work_a)->timer_args.acked = 500u;
        TcpCc.ack(work_a);
        TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.cwnd);
    }
    IO(work_a)->timer_args.acked = 500u; // the eighth brings bytes_acked to cwnd
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_UINT32(4500u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.bytes_acked);
#endif
}

// A connection with ISS 1000, SND.UNA 2000 and SND.NXT 10000: 8000 octets in flight, the cumulative
// acknowledgment past ISS, and recover not yet set.
static void loss_conn(embed_u8 *w)
{
    conn(w, 2000u, 10000u, 0u);
    IO(w)->vars.iss = 1000u;
    IO(w)->ctl.cwnd = 10000u;
    IO(w)->ctl.ssthresh = 65535u;
    IO(w)->timer_args.smss = 500u;
    IO(w)->timer_args.flight = 8000u;
}

// RFC 5681 sec 3.2 steps 2 and 3: "When the third duplicate ACK is received, a TCP MUST set ssthresh
// to no more than the value given in equation (4) ... The lost segment starting at SND.UNA MUST be
// retransmitted and cwnd set to ssthresh plus 3*SMSS." RFC 6582 sec 3.2 step 2 then sets recover to
// "the highest sequence number transmitted by the TCP so far".
//
// RFC 5681 sec 4.3: "when the first loss in a window of data is detected, ssthresh MUST be set to no more than the
// value given by equation (4)."
void test_the_third_duplicate_ack_sets_ssthresh_and_inflates_cwnd(void)
{
    loss_conn(work_a);
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(10000u, IO(work_a)->ctl.cwnd, "the first two duplicates must not change cwnd");
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.loss.fast_rtx, "the third duplicate did not ask for the retransmission");
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u) + 1500u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.dupacks);
    TEST_ASSERT_EQUAL_UINT32(9999u, IO(work_a)->ctl.recover);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
}

// RFC 6582 sec 3.2 step 2: "If not, the TCP does not enter fast retransmit and does not reset
// ssthresh." Step 1 starts recover at ISS, so a loss of the first segment of data is not a fast
// retransmit. After a retransmission timeout, step 4 sets recover to SND.NXT - 1, so the duplicate ACKs
// of the data sent before the timeout do not start a second fast retransmit.
void test_the_third_duplicate_ack_that_does_not_cover_recover_is_not_a_fast_retransmit(void)
{
    loss_conn(work_a);
    IO(work_a)->vars.iss = 1999u;
    for (int i = 0; i < 4; i++)
    {
        TcpCc.dupack(work_a);
        TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(65535u, IO(work_a)->ctl.ssthresh, "ssthresh was reset");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(10000u, IO(work_a)->ctl.cwnd, "a duplicate outside fast recovery opened cwnd");

    loss_conn(work_a);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(9999u, IO(work_a)->ctl.recover);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u);
    const embed_u32 ssthresh = IO(work_a)->ctl.ssthresh;
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
        TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    }
    TEST_ASSERT_EQUAL_UINT32(ssthresh, IO(work_a)->ctl.ssthresh);
}

// RFC 6582 sec 3.2 step 4: a retransmission timeout will "exit the fast recovery procedure".
void test_a_retransmission_timeout_ends_fast_recovery(void)
{
    loss_conn(work_a);
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    IO(work_a)->vars.snd_nxt = 12000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u);
    TEST_ASSERT_EQUAL_UINT32(11999u, IO(work_a)->ctl.recover);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.dupacks);
}

// Step 4: "For each additional duplicate ACK received (after the third), cwnd MUST be incremented by
// SMSS."
//
// RFC 5681 sec 3.2: "a TCP SHOULD send 1*SMSS bytes of previously unsent data."
void test_each_duplicate_ack_after_the_third_inflates_cwnd_by_one_segment(void)
{
    loss_conn(work_a);
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    embed_u32 at = IO(work_a)->ctl.cwnd;
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_UINT32(at + 500u, IO(work_a)->ctl.cwnd);
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_UINT32(at + 1000u, IO(work_a)->ctl.cwnd);
}

// RFC 6582 sec 3.2 step 2 starts fast retransmit where "the Cumulative Acknowledgment field covers more than recover".
// Sequence numbers compare within 2^31 of each other only (RFC 7323 sec 2.3), so recover moves up with SND.UNA. The
// third duplicate ACK then still starts it, past that many octets from ISS or from the last loss.
void test_fast_retransmit_still_starts_past_half_of_the_sequence_space(void)
{
    for (int lost = 0; lost < 2; lost++)
    {
        loss_conn(work_a);
        if (lost != 0)
        {
            IO(work_a)->ctl.recover = 1500u;
            IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
        }
        for (embed_u32 step = 0u; step < 5u; step++)
        {
            IO(work_a)->vars.snd_una += 0x20000000u;
            IO(work_a)->vars.snd_nxt += 0x20000000u;
            TcpCc.recover(work_a);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
            TEST_ASSERT_EQUAL_UINT32(IO(work_a)->vars.snd_una - 2u, IO(work_a)->ctl.recover);
        }
        for (int i = 0; i < 3; i++)
        {
            TcpCc.dupack(work_a);
        }
        TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.loss.fast_rtx, "an old recover held fast retransmit back");
    }
}

// An ACK that does not cover more than recover leaves it alone, so step 2 still refuses a second fast retransmit there.
void test_recover_stays_until_an_ack_covers_more_than_it(void)
{
    loss_conn(work_a);
    IO(work_a)->ctl.recover = 5000u;
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    IO(work_a)->vars.snd_una = 5001u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.recover);
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
}

// RFC 6582 sec 3.2 step 3, "Full acknowledgments": "Set cwnd to either (1) min (ssthresh,
// max(FlightSize, SMSS) + SMSS) or (2) ssthresh". This end takes (1), and "Exit the fast recovery
// procedure."
//
// RFC 5681 sec 3.2: "When the next ACK arrives that acknowledges previously unacknowledged data, a TCP MUST set cwnd to
// ssthresh"
// RFC 5681 sec 4.3: "cwnd MUST be set to no more than ssthresh"
void test_the_full_acknowledgment_deflates_cwnd_and_ends_fast_recovery(void)
{
    loss_conn(work_a);
    for (int i = 0; i < 5; i++)
    {
        TcpCc.dupack(work_a);
    }
    // The ACK covers recover with 3000 octets of new data still in flight: min(4000, 3000 + 500).
    IO(work_a)->vars.snd_una = 10000u;
    IO(work_a)->vars.snd_nxt = 13000u;
    IO(work_a)->timer_args.acked = 8000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.partial);
    TEST_ASSERT_EQUAL_UINT32(3500u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.dupacks);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u);

    // Nothing in flight: max(FlightSize, SMSS) is SMSS, so min(4000, 500 + 500).
    loss_conn(work_a);
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    IO(work_a)->vars.snd_una = 10000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.cwnd);

    // A flight past ssthresh: the window is ssthresh.
    loss_conn(work_a);
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    IO(work_a)->vars.snd_una = 10000u;
    IO(work_a)->vars.snd_nxt = 20000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.cwnd);
}

// RFC 6582 sec 3.2 step 3, "Partial acknowledgments": "retransmit the first unacknowledged segment.
// Deflate the congestion window by the amount of new data acknowledged by the Cumulative
// Acknowledgment field. If the partial ACK acknowledges at least one SMSS of new data, then add back
// SMSS bytes to the congestion window." "Do not exit the fast recovery procedure".
void test_a_partial_acknowledgment_deflates_cwnd_in_part_and_asks_for_a_retransmission(void)
{
    loss_conn(work_a);
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u) + 1500u, IO(work_a)->ctl.cwnd);
    IO(work_a)->vars.snd_una = 4000u;
    IO(work_a)->timer_args.acked = 2000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.loss.partial, "the partial acknowledgment asked for no retransmission");
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u) + 1500u - 2000u + 500u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(3u, IO(work_a)->ctl.dupacks, "a partial acknowledgment reset the duplicate count");

    // Less than one SMSS of new data adds nothing back, and cc_ack leaves the window to step 3.
    IO(work_a)->vars.snd_una = 4200u;
    IO(work_a)->timer_args.acked = 200u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u) - 200u, IO(work_a)->ctl.cwnd);
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(CC_CUT(8000u) - 200u, IO(work_a)->ctl.cwnd,
                                     "cc_ack opened the window in fast recovery");

    // A window smaller than the new data goes to zero before SMSS comes back, and does not wrap.
    IO(work_a)->ctl.cwnd = 100u;
    IO(work_a)->vars.snd_una = 6200u;
    IO(work_a)->timer_args.acked = 2000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->ctl.cwnd);

    // In fast recovery each later duplicate ACK still opens the window by SMSS.
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.cwnd);
}

// RFC 3042 sec 2, Limited Transmit: on each of "the first two consecutive duplicate ACKs" one segment
// of new data goes past cwnd, while "The amount of outstanding data would remain less than or equal to
// the congestion window plus 2 segments", and "The congestion window (cwnd) MUST NOT be changed".
//
// RFC 5681 sec 3.2: "On the first and second duplicate ACKs received at a sender, a TCP SHOULD send a segment of
// previously unsent data per [RFC3042]"
// RFC 5681 sec 3.2: "the TCP sender MUST NOT change cwnd to reflect these two segments [RFC3042]."
//
// RFC 3390 sec 6: "it is RECOMMENDED that TCPs use limited transmit [RFC3042]."
void test_limited_transmit_lets_one_segment_past_cwnd_on_each_of_the_first_two_duplicates(void)
{
    // cwnd is all in flight, so without a duplicate ACK nothing may go.
    conn(work_a, 1000u, 3000u, 20000u);
    IO(work_a)->ctl.cwnd = 2000u;
    IO(work_a)->send_args.eff_snd_mss = 500u;
    IO(work_a)->send_args.queued = 5000u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);

    IO(work_a)->ctl.dupacks = 1u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.usable);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.cwnd);

    IO(work_a)->vars.snd_nxt = 3500u;
    IO(work_a)->ctl.dupacks = 2u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.usable);

    // The third duplicate ACK is fast retransmit, and fast recovery sets its own window.
    IO(work_a)->vars.snd_nxt = 4000u;
    IO(work_a)->ctl.dupacks = 3u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);
    IO(work_a)->ctl.dupacks = 1u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_RECOVERY;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.send_now, "the allowance applied in fast recovery");

    // A window at the top of its width stays there, and the allowance does not wrap it.
    conn(work_a, 1000u, 3000u, 20000u);
    IO(work_a)->send_args.eff_snd_mss = 500u;
    IO(work_a)->send_args.queued = 500u;
    IO(work_a)->ctl.dupacks = 2u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(18000u, IO(work_a)->res.usable);
}

// Out of fast recovery, an ACK of new data ends a run of duplicate ACKs.
void test_an_acknowledgment_of_new_data_out_of_fast_recovery_ends_the_duplicate_count(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->ctl.cwnd = 10000u;
    IO(work_a)->ctl.ssthresh = 2000u;
    IO(work_a)->timer_args.smss = 500u;
    TcpCc.dupack(work_a);
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.dupacks);
}

// A congestion entry with no segment size names no window step, and no retry changes that.
void test_the_congestion_entries_refuse_a_zero_segment_size(void)
{
    conn(work_a, 0u, 0u, 0u);
    IO(work_a)->timer_args.smss = 0u;
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- the acknowledgment and the reset -----------------------------------------

// RFC 9293 sec 3.10.7.4 first: "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>", which is also the challenge ACK
// of RFC 5961 sec 3.2 and sec 4.2 that tcp_in asks for.
void test_the_acknowledgment_is_the_challenge_ack_tcp_in_asks_for(void)
{
    conn(work_a, 100u, 140u, 4096u);
    IO(work_a)->vars.rcv_nxt = 500u;
    TcpOut.ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(140u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);

    // The same fields tcp_in reports for an in-window reset that is not RCV.NXT.
    TcpIn.clear(work_in);
    IDEMIP_TCP_IN_IO(work_in)->vars = (IdemIpTcpVars){0};
    IDEMIP_TCP_IN_IO(work_in)->ctl = (TcpPcbCtl){0};
    IDEMIP_TCP_IN_IO(work_in)->vars.snd_una = 100u;
    IDEMIP_TCP_IN_IO(work_in)->vars.snd_nxt = 140u;
    IDEMIP_TCP_IN_IO(work_in)->vars.rcv_nxt = 500u;
    IDEMIP_TCP_IN_IO(work_in)->vars.rcv_wnd = 100u;
    IDEMIP_TCP_IN_IO(work_in)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IDEMIP_TCP_IN_IO(work_in)->listener = IDEMIP_TCP_PCB_NONE;
    IDEMIP_TCP_IN_IO(work_in)->seg = (TcpInSegArgs){0};
    IDEMIP_TCP_IN_IO(work_in)->seg.seq = 550u;
    IDEMIP_TCP_IN_IO(work_in)->seg.flags = (embed_u8)IDEMIP_TCP_RST;
    TcpIn.segment(work_in);
    TEST_ASSERT_TRUE(IDEMIP_TCP_IN_IO(work_in)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE);
    TEST_ASSERT_EQUAL_UINT32(IO(work_a)->reply.seq, IDEMIP_TCP_IN_IO(work_in)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(IO(work_a)->reply.ack, IDEMIP_TCP_IN_IO(work_in)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16(IO(work_a)->reply.flags, IDEMIP_TCP_IN_IO(work_in)->reply.flags);
}

// RFC 9293 sec 3.5.1 Figure 10 line 3: the segment "<SEQ=300><ACK=100><DATA=10><CTL=ACK>" is answered
// with "<SEQ=100><CTL=RST>", "the reset takes its sequence number from the ACK field of the segment".
void test_the_reset_of_figure_10_takes_its_sequence_from_the_ack_field(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->seg_args = (TcpOutSegArgs){0};
    IO(work_a)->seg_args.seq = 300u;
    IO(work_a)->seg_args.ack = 100u;
    IO(work_a)->seg_args.len = 10u;
    IO(work_a)->seg_args.flags = (embed_u8)IDEMIP_TCP_ACK;
    TcpOut.rst(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_RST, IO(work_a)->reply.flags);
}

// "otherwise, the reset has sequence number zero and the ACK field is set to the sum of the sequence
// number and segment length of the incoming segment": <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>.
void test_the_reset_for_a_segment_without_an_ack_takes_sequence_zero(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->seg_args = (TcpOutSegArgs){0};
    IO(work_a)->seg_args.seq = 100u;
    IO(work_a)->seg_args.len = 1u; // a SYN occupies one sequence number
    IO(work_a)->seg_args.flags = (embed_u8)IDEMIP_TCP_SYN;
    TcpOut.rst(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK), IO(work_a)->reply.flags);
}

// A reset built into a buffer and read back: sec 3.5.2's fields survive the wire form.
void test_a_reset_built_onto_the_wire_reads_back(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->seg_args = (TcpOutSegArgs){0};
    IO(work_a)->seg_args.seq = 300u;
    IO(work_a)->seg_args.ack = 100u;
    IO(work_a)->seg_args.flags = (embed_u8)IDEMIP_TCP_ACK;
    TcpOut.rst(work_a);
    embed_u32 seq = IO(work_a)->reply.seq;
    embed_u16 flags = IO(work_a)->reply.flags;

    aim_build(work_a, seq, 0u, (embed_u8)flags, 0u, EMBED_NULL);
    IO(work_a)->build_args.wnd = 0u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(100u, idemip_tcp_seq(g_buf));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RST, idemip_tcp_flags(g_buf));

    TcpIn.clear(work_in);
    IDEMIP_TCP_IN_IO(work_in)->parse_args.seg = g_buf;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.local_ip = g_remote;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.remote_ip = g_local;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.len = IO(work_a)->res.built;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.ip_version = 4u;
    IDEMIP_TCP_IN_IO(work_in)->parse_args.snd_scale = 0u;
    TcpIn.parse(work_in);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_IN_IO(work_in)->status);
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_TCP_IN_IO(work_in)->seg.seq);
}

// RFC 7323 sec 3.2: "The TSecr field is valid if the ACK bit is set in the TCP header." A <SYN,ACK>
// carries the echo the pure SYN above must leave at zero.
void test_a_syn_ack_carries_the_timestamp_echo(void)
{
    aim_build(work_a, 100u, 300u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_TS;
    IO(work_a)->build_args.tsval = 0x11223344u;
    IO(work_a)->build_args.tsecr = 0x55667788u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    int saw_ts = 0;
    IdemIpTcpOptWalk w;
    idemip_tcp_opt_walk(&w, g_buf);
    while (idemip_tcp_opt_next(&w))
    {
        if (w.kind == IDEMIP_TCP_OPT_TS)
        {
            saw_ts = 1;
            TEST_ASSERT_EQUAL_UINT32(0x11223344u, idemip_tcp_opt_tsval(w.opt));
            TEST_ASSERT_EQUAL_UINT32(0x55667788u, idemip_tcp_opt_tsecr(w.opt));
        }
    }
    TEST_ASSERT_FALSE(w.bad);
    TEST_ASSERT_TRUE(saw_ts);
}

// RFC 5681 sec 3.1's table: "If SMSS > 2190 bytes: IW = 2 * SMSS", "If (SMSS > 1095 bytes) and
// (SMSS <= 2190 bytes): IW = 3 * SMSS", "if SMSS <= 1095 bytes: IW = 4 * SMSS".
//
// RFC 5681 sec 3.1: "IW = 2 * SMSS bytes and MUST NOT be more than 2 segments"
// RFC 5681 sec 3.1: "IW = 3 * SMSS bytes and MUST NOT be more than 3 segments"
// RFC 5681 sec 3.1: "IW = 4 * SMSS bytes and MUST NOT be more than 4 segments"
void test_the_initial_window_takes_the_three_way_table(void)
{
    conn(work_a, 1000u, 1000u, 65535u);
    IO(work_a)->timer_args.smss = 1000u;
    TcpCc.init(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.cwnd);

    IO(work_a)->timer_args.smss = 1460u;
    TcpCc.init(work_a);
    TEST_ASSERT_EQUAL_UINT32(4380u, IO(work_a)->ctl.cwnd);

    IO(work_a)->timer_args.smss = 2500u;
    TcpCc.init(work_a);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.cwnd);

    // The boundaries the table names, which are inclusive on the low side of each band.
    IO(work_a)->timer_args.smss = 1095u;
    TcpCc.init(work_a);
    TEST_ASSERT_EQUAL_UINT32(4380u, IO(work_a)->ctl.cwnd);
    IO(work_a)->timer_args.smss = 2190u;
    TcpCc.init(work_a);
    TEST_ASSERT_EQUAL_UINT32(6570u, IO(work_a)->ctl.cwnd);
}

// RFC 5681 sec 3.1: "The initial value of ssthresh SHOULD be set arbitrarily high (e.g., to the size
// of the largest possible advertised window)", so a new connection is in slow start, not congestion
// avoidance, and a connection straight out of a zeroed control block can release data.
void test_a_new_connection_starts_in_slow_start_and_can_send(void)
{
    conn(work_a, 1000u, 1000u, 65535u);
    IO(work_a)->ctl = (TcpPcbCtl){0}; // what TcpPcb.load hands over
    IO(work_a)->timer_args.smss = 1460u;
    TcpCc.init(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->ctl.cwnd < IO(work_a)->ctl.ssthresh, "not in slow start");

    IO(work_a)->send_args.eff_snd_mss = 1460u;
    IO(work_a)->send_args.queued = 4000u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(4380u, IO(work_a)->res.usable);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.send_now, "a fresh connection sent nothing");
    TEST_ASSERT_EQUAL_UINT32(1460u, IO(work_a)->res.send_len);

    // The first ACK opens the window by a segment, which is slow start and not the byte counter.
    embed_u32 was = IO(work_a)->ctl.cwnd;
    IO(work_a)->timer_args.acked = 1460u;
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_UINT32(was + 1460u, IO(work_a)->ctl.cwnd);
}

// RFC 5681 sec 3.1: "As specified in [RFC3390], the SYN/ACK and the acknowledgment of the SYN/ACK
// MUST NOT increase the size of the congestion window."
void test_the_handshake_acknowledgment_does_not_open_the_window(void)
{
    conn(work_a, 1000u, 1000u, 65535u);
    IO(work_a)->timer_args.smss = 1460u;
    TcpCc.init(work_a);
    embed_u32 iw = IO(work_a)->ctl.cwnd;

    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    IO(work_a)->timer_args.acked = 1u;
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(iw, IO(work_a)->ctl.cwnd);

    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_UINT32(iw, IO(work_a)->ctl.cwnd);

    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->timer_args.acked = 1460u;
    TcpCc.ack(work_a);
    TEST_ASSERT_GREATER_THAN_UINT32_MESSAGE(iw, IO(work_a)->ctl.cwnd, "an acknowledgment of data opens the window");
}

// RFC 6298 (5.7): "If the timer expires awaiting the ACK of a SYN segment and the TCP implementation
// is using an RTO less than 3 seconds, the RTO MUST be re-initialized to 3 seconds when data
// transmission begins (i.e., after the three-way handshake completes)."
void test_a_syn_timeout_floors_the_rto_at_three_seconds_once_data_begins(void)
{
    conn(work_a, 1000u, 1000u, 65535u);
    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    IO(work_a)->timer_args.smss = 1460u;
    IO(work_a)->timer_args.now_ms = 1000u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.rto); // (2.1)'s initial value

    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.rto); // (5.5)'s doubling, still under 3 s

    // The handshake completes and the first data segment is armed.
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->ctl.rtx_deadline = 0u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rto);

    // The floor is applied once, not on every later arm.
    IO(work_a)->ctl.rto = 1200u;
    IO(work_a)->ctl.rtx_deadline = 0u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_UINT32(1200u, IO(work_a)->ctl.rto);
}

// RFC 6298 sec 3: "RTT samples MUST NOT be made using segments that were retransmitted (and thus for
// which it is ambiguous whether the reply was for the first instance of the packet or a later
// instance)." The estimator resumes once an ACK of new data ends the ambiguity.
// RFC 9293 MUST-18 has this rule of Karn, and RFC 6298 sec 3 has it as "TCP MUST use Karn's algorithm [KP87] for taking
// RTT samples."
void test_a_sample_taken_across_a_retransmission_is_refused(void)
{
    conn(work_a, 1000u, 1000u, 65535u);
    IO(work_a)->timer_args.smss = 1460u;
    IO(work_a)->timer_args.sample_ms = 1600u;
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_UINT32(1600u, IO(work_a)->ctl.srtt); // (2.2), the clean first sample

    IO(work_a)->timer_args.now_ms = 5000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->ctl.backoff != 0u);

    embed_u32 srtt = IO(work_a)->ctl.srtt;
    embed_u32 rttvar = IO(work_a)->ctl.rttvar;
    IO(work_a)->timer_args.sample_ms = 9000u; // the ambiguous ACK of the retransmission
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(srtt, IO(work_a)->ctl.srtt);
    TEST_ASSERT_EQUAL_UINT32(rttvar, IO(work_a)->ctl.rttvar);

    // (5.3)'s ACK of new data ends the ambiguity, and the next sample is taken again.
    TcpTimer.rtx_restart(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.backoff);
    IO(work_a)->timer_args.sample_ms = 3200u;
    TcpTimer.rtt(work_a);
    // (2.3) "SRTT <- (1 - alpha) * SRTT + alpha * R'" with alpha 1/8: 1600 - 200 + 400.
    TEST_ASSERT_EQUAL_UINT32(1800u, IO(work_a)->ctl.srtt);
}

// RFC 5681 sec 4.1: "a TCP SHOULD set cwnd to no more than RW before beginning transmission if the
// TCP has not sent data in an interval exceeding the retransmission timeout", RW being "min(IW,cwnd)".
void test_an_idle_connection_restarts_at_the_restart_window(void)
{
    conn(work_a, 1000u, 1000u, 65535u);
    IO(work_a)->timer_args.smss = 1460u;
    TcpCc.init(work_a);
    IO(work_a)->ctl.cwnd = 64000u; // grown by a bulk transfer
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->send_args.eff_snd_mss = 1460u;
    IO(work_a)->send_args.queued = 64000u;

    IO(work_a)->send_args.now_ms = 10000u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.last_send_ms);
    TEST_ASSERT_EQUAL_UINT32(64000u, IO(work_a)->res.usable); // not idle, the full window stands

    // 30 seconds of silence, far beyond the 1 s retransmission timeout.
    IO(work_a)->send_args.now_ms = 40000u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(4380u, IO(work_a)->ctl.cwnd); // min(IW, cwnd) with SMSS 1460
    TEST_ASSERT_EQUAL_UINT32(4380u, IO(work_a)->res.usable);
}

// An entry is a function of its borrow alone, so the same operands on two borrows decide alike.
void test_the_same_operands_on_two_borrows_decide_alike(void)
{
    conn(work_a, 1000u, 1400u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 2000u;
    TcpOut.send(work_a);

    conn(work_b, 1000u, 1400u, 4000u);
    IO(work_b)->send_args.eff_snd_mss = 536u;
    IO(work_b)->send_args.queued = 2000u;
    TcpOut.send(work_b);

    TEST_ASSERT_EQUAL_UINT32(IO(work_a)->res.usable, IO(work_b)->res.usable);
    TEST_ASSERT_EQUAL_UINT32(IO(work_a)->res.send_len, IO(work_b)->res.send_len);
    TEST_ASSERT_EQUAL_INT((int)IO(work_a)->res.send_now, (int)IO(work_b)->res.send_now);
}

// --- what the operands rule out ------------------------------------------------

// RFC 9293 sec 3.1 gives the segment a source and a destination, and the checksum of sec 3.1 is taken
// over a pseudo-header holding both. A call naming neither has nothing to write and nothing to sum.
void test_the_build_refuses_a_segment_with_no_address_at_either_end(void)
{
    aim_build(work_a, 1000u, 0u, IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.local_ip = EMBED_NULL;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a segment was built with no source address");

    aim_build(work_a, 1000u, 0u, IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.remote_ip = EMBED_NULL;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a segment was built with no destination address");
}

// RFC 9293 sec 3.1 gives Data Offset four bits, so the header ends inside 60 octets and the options
// have 40 of them - which RFC 2018 sec 3 counts against as well: "A SACK option that specifies n
// blocks will have a length of 8*n+2 bytes, so the 40 bytes available for TCP options" bound it.
// Every option this build knows, with the largest SACK the sender may send, does not fit in that, and
// a header that cannot be written is not written short.
void test_the_build_refuses_more_options_than_the_data_offset_can_reach(void)
{
    aim_build(work_a, 1000u, 2000u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 0u, EMBED_NULL);
    IO(work_a)->build_args.opts =
        (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_WS | IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK);
    IO(work_a)->build_args.mss = 1460u;
    IO(work_a)->build_args.ws = 7u;
    IO(work_a)->build_args.sack_blocks = (embed_u8)IDEMIP_TCP_SACK_BLOCKS_MAX;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status,
                                  "a header longer than Data Offset can reach was built");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IO(work_a)->res.built, "the refused build reported a length");
}

// RFC 2018 sec 3: the option "contains a list of some of the blocks of contiguous sequence space
// occupied by data that has been received and queued within the window", so it is written for the
// blocks there are. A caller asking for it with none is asking for a list of nothing, and what goes
// out is the segment without it.
void test_a_sack_option_with_no_blocks_is_not_written(void)
{
    aim_build(work_a, 1000u, 2000u, IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = IDEMIP_TCP_OUT_OPT_SACK;
    IO(work_a)->build_args.sack_blocks = 0u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)IDEMIP_TCP_HDR_LEN, IO(work_a)->res.hdr_len,
                                     "an empty SACK option took space in the header");

    // Beside an option the header does carry, so the writer runs and still writes no SACK: RFC 7323
    // sec 3.2's timestamp is ten octets and two NOPs, and that is the whole of the options.
    aim_build(work_a, 1000u, 2000u, IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK);
    IO(work_a)->build_args.tsval = 0x11223344u;
    IO(work_a)->build_args.tsecr = 0x55667788u;
    IO(work_a)->build_args.sack_blocks = 0u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)(IDEMIP_TCP_HDR_LEN + 12u), IO(work_a)->res.hdr_len,
                                     "an empty SACK option took space beside the timestamp");
}

// RFC 7323 sec 2.3 right-shifts SEG.WND by Rcv.Wind.Shift, and sec 2.3 bounds that count: "the shift
// count MUST be limited to 14 (which allows windows of 2^30 = 1 GiB)". A shift past it is held at it,
// so the window announced is the one the far end can still read.
void test_a_receive_scale_past_the_maximum_shifts_by_the_maximum(void)
{
    // Explicit cast narrows the read to its width.
    aim_build(work_a, 1000u, 2000u, IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.wnd = 0x40000000u; // 1 GiB, which 14 shifts down to 65535
    IO(work_a)->build_args.rcv_scale = 15u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(
        0xFFFFu, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_buf + 14, .width = MMGR_ENDIAN_16),
        "a shift past the maximum was taken as written");
}

// RFC 9293 sec 3.8.6.2.1 rule (2) sends "if the data is pushed and all queued data can be sent now",
// and a push with nothing queued is not that: there is no segment in it to send.
void test_a_push_with_nothing_queued_sends_nothing(void)
{
    conn(work_a, 1000u, 1000u, 4000u);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 0u;
    IO(work_a)->send_args.push = EMBED_TRUE;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.send_now, "a push with nothing queued put a segment on the wire");
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.send_len);
}

// RFC 5681 sec 4.1 restarts the window only after "an interval exceeding the retransmission timeout",
// and the restart is to "RW", which is "min(IW,cwnd)": a window already below IW stays where it is.
void test_a_gap_inside_the_timeout_is_not_idle_and_the_restart_never_raises_the_window(void)
{
    conn(work_a, 1000u, 1000u, 64000u);
    IO(work_a)->send_args.eff_snd_mss = 1460u;
    IO(work_a)->send_args.queued = 0u;
    IO(work_a)->ctl.cwnd = 20000u;
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.last_send_ms = 10000u;

    // One millisecond inside the timeout is not an idle interval.
    IO(work_a)->send_args.now_ms = 11000u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(20000u, IO(work_a)->ctl.cwnd, "a gap of exactly the RTO was taken as idle");

    // Past it, with a window already under IW: min(IW,cwnd) is the window that was there.
    IO(work_a)->ctl.cwnd = 2000u;
    IO(work_a)->send_args.now_ms = 40000u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2000u, IO(work_a)->ctl.cwnd, "the idle restart raised the congestion window");
}

// The clock wraps, so 0 is a time like each other one. RFC 5681 sec 4.1 has no idle interval between two sends of one
// millisecond, nor across the wrap.
void test_a_send_at_a_clock_of_zero_is_not_idle(void)
{
    static const embed_u32 clocks[] = {0xFFFFFFFFu, 0u, 0u, 1u, 1000u};
    conn(work_a, 1000u, 1000u, 64000u);
    IO(work_a)->send_args.eff_snd_mss = 1460u;
    IO(work_a)->send_args.queued = 64000u;
    IO(work_a)->ctl.cwnd = 20000u;
    IO(work_a)->ctl.rto = 1000u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(clocks) / EMBED_SIZEOF(clocks[0]); i++)
    {
        IO(work_a)->send_args.now_ms = clocks[i];
        TcpOut.send(work_a);
        TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(20000u, IO(work_a)->ctl.cwnd, "a send without a pause restarted the window");
    }
    IO(work_a)->send_args.now_ms = 3000u;
    TcpOut.send(work_a);
    TEST_ASSERT_LESS_THAN_UINT32(20000u, IO(work_a)->ctl.cwnd);
}

// RFC 6298 sec 2 takes a measurement of R, and a call carrying none has nothing to measure.
void test_the_rtt_entry_refuses_a_measurement_of_nothing(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->timer_args.sample_ms = 0u;
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a sample of zero milliseconds was taken");
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.srtt);
}

// RFC 6298 (2.3): "RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'|". The bars are the point - a
// measurement above the smoothed estimate moves the variance by the same amount one below it does.
void test_a_measurement_above_the_estimate_moves_the_variance_the_same_way_one_below_it_does(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->timer_args.sample_ms = 400u;
    TcpTimer.rtt(work_a); // (2.2): SRTT 400, RTTVAR 200
    TEST_ASSERT_EQUAL_UINT32(400u, IO(work_a)->ctl.srtt);

    IO(work_a)->timer_args.sample_ms = 800u; // R above SRTT, |SRTT - R| is 400
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_UINT32(200u - (200u >> 2) + (400u >> 2), IO(work_a)->ctl.rttvar);
    TEST_ASSERT_EQUAL_UINT32(400u - (400u >> 3) + (800u >> 3), IO(work_a)->ctl.srtt);

    // The same estimate, met from below. The distance is what the variance takes, not the direction.
    TcpOut.clear(work_a);
    IO(work_a)->ctl = (TcpPcbCtl){0};
    IO(work_a)->timer_args.sample_ms = 400u;
    TcpTimer.rtt(work_a);
    IO(work_a)->timer_args.sample_ms = 100u; // R under SRTT, |SRTT - R| is 300
    TcpTimer.rtt(work_a);
    TEST_ASSERT_EQUAL_UINT32(200u - (200u >> 2) + (300u >> 2), IO(work_a)->ctl.rttvar);
    TEST_ASSERT_EQUAL_UINT32(400u - (400u >> 3) + (100u >> 3), IO(work_a)->ctl.srtt);
}

// RFC 6298 (2.1): "Until a round-trip time (RTT) measurement has been made for a segment sent between
// the sender and receiver, the sender SHOULD set RTO <- 1 second." Both timers that start one take
// that value where no measurement has set another.
void test_a_timer_started_before_any_measurement_runs_at_one_second(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->timer_args.now_ms = 5000u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE((embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rto,
                                     "an unmeasured timer was armed at something other than one second");
    TEST_ASSERT_EQUAL_UINT32(5000u + (embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rtx_deadline);

    // (5.6) restarts it on the transmission that ends Karn's ambiguity, from the same second.
    TcpOut.clear(work_a);
    IO(work_a)->ctl = (TcpPcbCtl){0};
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->timer_args.now_ms = 5000u;
    TcpTimer.rtx_restart(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE((embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rto,
                                     "an unmeasured timer was restarted at something other than one second");
    TEST_ASSERT_EQUAL_UINT32(5000u + (embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rtx_deadline);

    // (5.5) doubles it on expiry, and the doubling starts from that same second.
    TcpOut.clear(work_a);
    IO(work_a)->ctl = (TcpPcbCtl){0};
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->timer_args.now_ms = 5000u;
    IO(work_a)->timer_args.smss = 536u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2u * (embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rto,
                                     "the backoff did not start from the unmeasured second");
}

// RFC 6298 (5.1) arms the timer "so that it will expire after RTO seconds". TCP_OUT_RTX_OFF names the
// timer that is not running, so a deadline that lands on that instant takes the next millisecond
// rather than reading as a timer nobody started.
void test_a_deadline_landing_on_the_instant_that_names_a_stopped_timer_takes_the_next_one(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->timer_args.now_ms = 0xFFFFFFFFu - 1000u + 1u; // now + RTO wraps to exactly zero
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, IO(work_a)->ctl.rtx_deadline,
                                     "an armed timer landed on the value that names a stopped one");
}

// RFC 6298 (5.7): "If the timer expires awaiting the ACK of a SYN segment and the TCP implementation
// is using an RTO less than 3 seconds, the RTO MUST be re-initialized to 3 seconds when data
// transmission begins (i.e., after the three-way handshake completes)." Before the handshake
// completes there is no data transmission to begin, so the mark stands and the RTO is left alone;
// after it, an RTO already at or above three seconds is left alone too, and the mark clears either
// way it is read.
void test_the_syn_floor_waits_for_the_handshake_and_never_lowers_an_rto_already_past_it(void)
{
    for (unsigned k = 0; k < 2u; k++)
    {
        TcpOut.clear(work_a);
        IO(work_a)->state = (k == 0u) ? IDEMIP_TCP_STATE_SYN_SENT : IDEMIP_TCP_STATE_SYN_RECEIVED;
        IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_SYN_RTX;
        IO(work_a)->ctl.rto = 1000u;
        IO(work_a)->timer_args.now_ms = 100u;
        TcpTimer.rtx_arm(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(1000u, IO(work_a)->ctl.rto,
                                         "the floor was taken before the handshake completed");
        TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_SYN_RTX) != 0u,
                                 "the mark cleared before the handshake completed");
    }

    // Past the handshake with an RTO already over the floor: the mark clears and nothing moves.
    TcpOut.clear(work_a);
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_SYN_RTX;
    IO(work_a)->ctl.rto = 4000u;
    IO(work_a)->timer_args.now_ms = 100u;
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4000u, IO(work_a)->ctl.rto, "the floor lowered an RTO that was already past it");
    TEST_ASSERT_FALSE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_SYN_RTX) != 0u, "the mark did not clear");
}

// RFC 6298 (5.7)'s precondition is the timer expiring "awaiting the ACK of a SYN segment", which is
// either end of the handshake: the side that sent the SYN and the side that answered one. RFC 9293
// sec 3.8.3 keeps its own count for those - "the values of R1 and R2 may be different for SYN and
// data segments" - so a SYN retransmission is measured against R2 for SYNs.
void test_a_timeout_on_a_syn_is_marked_and_counted_as_a_syn_at_either_end_of_the_handshake(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.now_ms = 1000u;
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.r2_syn = 2u;
    IO(work_a)->ctl.r2 = 0xFFu; // the data threshold, which this must not be measured against
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_SYN_RTX) != 0u,
                             "a timeout awaiting the ACK of our SYN|ACK was not marked");
    TEST_ASSERT_FALSE(IO(work_a)->res.r2);

    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.r2, "the second SYN timeout was not measured against R2 for SYNs");
}

// RFC 5681 sec 3.1 sets IW "using the following guidelines", every one of which is a multiple of
// SMSS, and RFC 3465 sec 2.1 counts "the number of previously unacknowledged bytes acknowledged".
// Neither has anything to say without an SMSS, and an acknowledgment of no bytes moves no window.
void test_the_congestion_entries_refuse_a_segment_size_of_nothing_and_an_acknowledgment_of_nothing(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->timer_args.smss = 0u;
    TcpCc.init(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "an initial window was set with no segment size");
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.cwnd);

    TcpOut.clear(work_a);
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->timer_args.smss = 536u;
    TcpCc.init(work_a);
    const embed_u32 iw = IO(work_a)->ctl.cwnd;
    IO(work_a)->timer_args.acked = 0u;
    TcpCc.ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(iw, IO(work_a)->ctl.cwnd, "an acknowledgment of no bytes opened the window");
}

// RFC 5681 sec 3.2 counts duplicate acknowledgments to reach the threshold of three and then to open
// the window "by SMSS" for each one past it in fast recovery. The count is what a peer can send without
// bound, so it holds at the top of its own width rather than turning over and reading as the first of
// a new run.
void test_the_duplicate_count_holds_at_the_top_of_its_width(void)
{
    TcpOut.clear(work_a);
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->timer_args.smss = 536u;
    IO(work_a)->timer_args.flight = 10000u;
    IO(work_a)->ctl.cwnd = 10000u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_RECOVERY;
    IO(work_a)->ctl.dupacks = 0xFFu;
    const embed_u32 before = IO(work_a)->ctl.cwnd;
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0xFFu, IO(work_a)->ctl.dupacks, "the duplicate count turned over");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(before + 536u, IO(work_a)->ctl.cwnd,
                                     "the count that held did not still open the window by SMSS");
}

// --- keep-alives, RFC 9293 sec 3.8.4 ----------------------------------------

// An idle connection with keep-alives on: nothing outstanding, ESTABLISHED, two hours of idle time,
// probes every 75 seconds, and a count of @p cnt.
static void idle_conn(embed_u8 *w, embed_u8 cnt)
{
    conn(w, 1000u, 1000u, 4096u);
    IO(w)->vars.rcv_nxt = 5000u;
    IO(w)->ctl.keep_idle_ms = 7200000u;
    IO(w)->ctl.keep_intvl_ms = 75000u;
    IO(w)->ctl.keep_cnt = cnt;
}

// MUST-26 counts the interval from now, and the probes with no answer start again at zero.
void test_keep_arm_starts_the_idle_interval_and_the_count_of_probes_again(void)
{
    idle_conn(work_a, 9u);
    IO(work_a)->ctl.keep_cnt_sent = 3u;
    IO(work_a)->timer_args.now_ms = 1000u;
    TcpTimer.keep_arm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(7201000u, IO(work_a)->ctl.keep_deadline);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.keep_cnt_sent);
}

// A deadline that falls on the value of a stopped timer takes the next millisecond, so the timer
// still runs.
void test_a_keep_alive_deadline_that_falls_on_the_stopped_value_takes_the_next_millisecond(void)
{
    idle_conn(work_a, 9u);
    IO(work_a)->timer_args.now_ms = 0u - 7200000u;
    TcpTimer.keep_arm(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF + 1u, IO(work_a)->ctl.keep_deadline);
}

// MUST-25: keep-alives are off until the application turns them on, and a connection with them off
// has no timer.
void test_a_connection_with_keep_alives_off_has_no_keep_alive_timer_and_sends_no_probe(void)
{
    conn(work_a, 1000u, 1000u, 4096u);
    IO(work_a)->ctl.keep_deadline = 500u;
    IO(work_a)->timer_args.now_ms = 1000u;
    TcpTimer.keep_arm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.keep_deadline);

    IO(work_a)->ctl.keep_deadline = 500u;
    TcpTimer.keep_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.keep.probe);
    TEST_ASSERT_FALSE(IO(work_a)->res.keep.dead);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.keep_deadline);
}

// sec 3.8.4: "Such a segment generally contains SEG.SEQ = SND.NXT-1", and SHLD-12 sends it with no
// data. The next probe is due one probe interval later.
void test_an_expired_keep_alive_forms_the_probe_with_the_sequence_number_before_snd_nxt(void)
{
    idle_conn(work_a, 9u);
    IO(work_a)->timer_args.now_ms = 7201000u;
    TcpTimer.keep_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->res.keep.probe);
    TEST_ASSERT_FALSE(IO(work_a)->res.keep.dead);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(999u, IO(work_a)->reply.seq, "SEG.SEQ = SND.NXT-1");
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.keep_cnt_sent);
    TEST_ASSERT_EQUAL_UINT32(7201000u + 75000u, IO(work_a)->ctl.keep_deadline);
}

// MUST-26: "Keep-alive packets MUST only be sent when no sent data is outstanding". The interval
// starts again, and the retransmission timer has the connection.
void test_no_probe_goes_while_sent_data_is_outstanding(void)
{
    idle_conn(work_a, 9u);
    IO(work_a)->vars.snd_nxt = 1100u;
    IO(work_a)->ctl.keep_cnt_sent = 2u;
    IO(work_a)->timer_args.now_ms = 50u;
    TcpTimer.keep_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.keep.probe);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.keep_cnt_sent);
    TEST_ASSERT_EQUAL_UINT32(50u + 7200000u, IO(work_a)->ctl.keep_deadline);
}

// A probe goes on a synchronized connection that is idle: ESTABLISHED, FIN-WAIT-2 and CLOSE-WAIT.
// Every other state has a handshake, a FIN in flight or no peer to ask, so the interval starts again.
void test_a_probe_goes_only_in_the_three_idle_states(void)
{
    static const IdemIpTcpState probe_states[] = {IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_STATE_FIN_WAIT_2,
                                                  IDEMIP_TCP_STATE_CLOSE_WAIT};
    static const IdemIpTcpState quiet_states[] = {
        IDEMIP_TCP_STATE_CLOSED,     IDEMIP_TCP_STATE_LISTEN,  IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_SYN_RECEIVED,
        IDEMIP_TCP_STATE_FIN_WAIT_1, IDEMIP_TCP_STATE_CLOSING, IDEMIP_TCP_STATE_LAST_ACK, IDEMIP_TCP_STATE_TIME_WAIT};
    for (embed_word i = 0u; i < EMBED_SIZEOF(probe_states) / EMBED_SIZEOF(probe_states[0]); i++)
    {
        idle_conn(work_a, 9u);
        IO(work_a)->state = probe_states[i];
        TcpTimer.keep_expire(work_a);
        TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.keep.probe, "an idle synchronized connection got no probe");
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(quiet_states) / EMBED_SIZEOF(quiet_states[0]); i++)
    {
        idle_conn(work_a, 9u);
        IO(work_a)->state = quiet_states[i];
        IO(work_a)->timer_args.now_ms = 10u;
        TcpTimer.keep_expire(work_a);
        TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.keep.probe, "a probe went in a state with no idle peer");
        TEST_ASSERT_EQUAL_UINT32(10u + 7200000u, IO(work_a)->ctl.keep_deadline);
    }
}

// MUST-29: "it MUST NOT interpret failure to respond to any specific probe as a dead connection." Two
// probes with no answer go out, and the expiry after the second is the one that reports it dead.
void test_the_connection_is_dead_only_after_the_count_of_probes_gets_no_answer(void)
{
    idle_conn(work_a, 2u);
    IO(work_a)->timer_args.now_ms = 100u;
    TcpTimer.keep_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.keep.probe);
    TEST_ASSERT_FALSE(IO(work_a)->res.keep.dead);
    TcpTimer.keep_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.keep.probe);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.keep.dead, "one probe with no answer made the connection dead");
    TcpTimer.keep_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.keep.probe);
    TEST_ASSERT_TRUE(IO(work_a)->res.keep.dead);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.keep_deadline);
}

// --- the delayed acknowledgment, RFC 9293 sec 3.8.6.3 ----------------------------

// A connection with one in-order segment that waits for its acknowledgment.
static void delack_conn(embed_u8 *w)
{
    conn(w, 1000u, 1000u, 4096u);
    IO(w)->vars.rcv_nxt = 5000u;
    IO(w)->ctl.ack_segs = 1u;
    IO(w)->ctl.ack_deadline = 3200u;
    IO(w)->ctl.last_ack_sent = 4996u;
}

// MUST-40: the delay "MUST be less than 0.5 seconds". At the deadline the acknowledgment
// "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>" goes, and the timer stops.
void test_an_expired_delayed_acknowledgment_forms_the_acknowledgment_and_stops_the_timer(void)
{
    delack_conn(work_a);
    TcpTimer.delack_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->res.delack);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.ack_segs);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.ack_deadline);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(5000u, IO(work_a)->ctl.last_ack_sent,
                                     "RFC 7323 sec 4.3 Last.ACK.sent is not the ACK field of the segment");
}

// A send or an ack took the acknowledgment first, so at the deadline nothing waits and no segment goes.
void test_a_delayed_acknowledgment_timer_with_nothing_that_waits_sends_nothing(void)
{
    delack_conn(work_a);
    IO(work_a)->ctl.ack_segs = 0u;
    TcpTimer.delack_expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.delack);
    TEST_ASSERT_EQUAL_HEX16(0u, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.ack_deadline);
}

// RFC 9293 sec 3.10.7.4 puts the acknowledgment on each segment of a synchronized connection. A segment
// of data and an acknowledgment of TcpOut.ack carry RCV.NXT, so no delayed acknowledgment waits after
// either.
void test_a_send_and_an_ack_carry_the_delayed_acknowledgment(void)
{
    delack_conn(work_a);
    IO(work_a)->send_args.eff_snd_mss = 536u;
    IO(work_a)->send_args.queued = 536u;
    TcpOut.send(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.ack_segs);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.ack_deadline);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.last_ack_sent);

    delack_conn(work_a);
    TcpOut.ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.ack_segs);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.ack_deadline);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.last_ack_sent);
}

// --- RFC 6675 SACK-based loss recovery -----------------------------------------

// The connection of loss_conn with SACK on and a segment size of 500 for sack_next.
static void sack_conn(embed_u8 *w)
{
    loss_conn(w);
    IO(w)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
    IO(w)->send_args.eff_snd_mss = 500u;
}

// Range @p at of the scoreboard, and a count that ends at it.
static void sacked(embed_u8 *w, embed_u8 at, embed_u32 left, embed_u32 right)
{
    IO(w)->ctl.sacked_left[at] = left;
    IO(w)->ctl.sacked_right[at] = right;
    IO(w)->ctl.sacked_count = (embed_u8)(at + 1u);
}

// RFC 6675 sec 5 step (2): "If DupAcks < DupThresh but IsLost (HighACK + 1) returns true -- indicating
// at least three segments have arrived above the current cumulative acknowledgment point ... go to step
// (4)." IsLost takes three discontiguous ranges, or "more than (DupThresh - 1) * SMSS bytes".
void test_with_sack_three_ranges_above_snd_una_start_loss_recovery_on_the_first_duplicate(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    sacked(work_a, 0u, 2500u, 3000u);
    sacked(work_a, 1u, 3500u, 4000u);
    sacked(work_a, 2u, 4500u, 5000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.loss.fast_rtx, "three ranges above SND.UNA did not start loss recovery");
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.dupacks);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(9999u, IO(work_a)->ctl.recover, "(4.1) RecoveryPoint = HighData");
    // RFC 9438 sec 4.6 takes the place of RFC 6675 sec 5 (4.2) "ssthresh = cwnd = (FlightSize / 2)" with
    // IDEMIP_ENABLE_TCP_CUBIC.
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(CC_CUT(8000u), IO(work_a)->ctl.ssthresh, "(4.2) ssthresh");
    // RFC 9937 sets cwnd to the pipe of 6000 and one forced SMSS in place of (4.2) "cwnd = ssthresh".
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_ENABLE_TCP_PRR ? 6500u : CC_CUT(8000u), IO(work_a)->ctl.cwnd,
                                     "the window at the start of loss recovery");
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2499u, IO(work_a)->ctl.high_rxt, "(4.3) HighRxt");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2499u, IO(work_a)->ctl.rescue_rxt, "(4.3) RescueRxt");
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_CTL_SACK_OK | IDEMIP_TCP_CTL_RECOVERY |
                                         IDEMIP_TCP_CTL_ECN_RECOVER_SET | IDEMIP_TCP_CTL_RECOVER_SET |
                                         IDEMIP_TCP_CTL_RESCUE_SET |
                                         (IDEMIP_ENABLE_TCP_PRR ? IDEMIP_TCP_CTL_PRR_SEEN : 0u)),
                             IO(work_a)->ctl.flags);

    sack_conn(work_a);
    sacked(work_a, 0u, 2500u, 3600u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.loss.fast_rtx,
                             "1100 SACKed octets above SND.UNA did not start loss recovery");

    sack_conn(work_a);
    sacked(work_a, 0u, 2500u, 3500u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.loss.fast_rtx,
                              "1000 SACKed octets are not more than (DupThresh - 1) * SMSS");
#endif
}

// Step (1): "If DupAcks >= DupThresh, go to step (4)." The retransmission of (4.3) stays inside the hole
// at SND.UNA, so it carries no SACKed octet.
void test_with_sack_the_third_duplicate_starts_loss_recovery_and_a_fourth_changes_nothing(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    sacked(work_a, 0u, 2200u, 2400u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(200u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32(2199u, IO(work_a)->ctl.high_rxt);

    // sec 5 counts DupAcks only when "the TCP is not currently in loss recovery".
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.dupacks);
    // RFC 9937: the pipe of 7800 and one forced SMSS. The fourth duplicate delivers no octet.
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_PRR ? 8300u : CC_CUT(8000u), IO(work_a)->ctl.cwnd);
#endif
}

// sec 5.1: "a new recovery phase (as described in Section 5) MUST NOT be initiated until HighACK is
// greater than or equal to the new value of RecoveryPoint."
void test_with_sack_a_new_loss_recovery_waits_until_highack_reaches_recoverypoint(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    sacked(work_a, 0u, 2500u, 3000u);
    sacked(work_a, 1u, 3500u, 4000u);
    sacked(work_a, 2u, 4500u, 5000u);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    IO(work_a)->ctl.recover = 2000u;
    IO(work_a)->ctl.dupacks = 0xFFu;
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.loss.fast_rtx, "loss recovery began with HighACK below RecoveryPoint");
    TEST_ASSERT_EQUAL_UINT8(0xFFu, IO(work_a)->ctl.dupacks);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u);

    IO(work_a)->ctl.recover = 1999u;
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.loss.fast_rtx, "HighACK at RecoveryPoint must let loss recovery begin");
#endif
}

// RFC 6675 sec 5: "If the incoming ACK is a cumulative acknowledgment, the TCP MUST reset DupAcks to zero." (A):
// "An incoming cumulative ACK for a sequence number greater than RecoveryPoint signals the end of loss
// recovery". Without RFC 9937 the window keeps the value of step (4.2) through the whole phase. RFC
// 9937 sec 6.4 sets it to ssthresh at the end.
//
// RFC 6675 sec 5: "Once a TCP is in the loss recovery phase, the following procedure MUST be used for each arriving
// ACK"
// RFC 6675 sec 5: "signals the end of loss recovery, and the loss recovery phase MUST be terminated."
// RFC 6675 sec 5: "Any information contained in the scoreboard for sequence numbers greater than the new value of
// HighACK SHOULD NOT be cleared when leaving the loss recovery phase."
void test_with_sack_a_cumulative_ack_past_recoverypoint_ends_loss_recovery_and_keeps_cwnd(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    sacked(work_a, 0u, 2500u, 3000u);
    sacked(work_a, 1u, 3500u, 4000u);
    sacked(work_a, 2u, 4500u, 5000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);

    IO(work_a)->vars.snd_una = 5000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.partial);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.dupacks);
    // RFC 9937: 1500 octets delivered, DIV_ROUND_UP (1500 * 4000, 6500) less the 500 sent, over a pipe
    // of 5000. The pipe is below the ssthresh of 5600 with IDEMIP_ENABLE_TCP_CUBIC, so the catch-up
    // step brings it to ssthresh.
    TEST_ASSERT_EQUAL_UINT32((IDEMIP_ENABLE_TCP_PRR && !IDEMIP_ENABLE_TCP_CUBIC) ? 5424u : CC_CUT(8000u),
                             IO(work_a)->ctl.cwnd);

    // A range of new data above RecoveryPoint stays.
    IO(work_a)->vars.snd_una = 10000u;
    IO(work_a)->vars.snd_nxt = 12000u;
    sacked(work_a, 0u, 11000u, 11500u);
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u,
                             "an ACK past RecoveryPoint did not end loss recovery");
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32(11000u, IO(work_a)->ctl.sacked_left[0]);
    TEST_ASSERT_EQUAL_UINT32(11500u, IO(work_a)->ctl.sacked_right[0]);
#endif
}

// sack_next reads the scoreboard, which only a connection with SACK keeps, and a segment of no octets
// is not one it can return.
void test_sack_next_refuses_a_connection_without_sack_and_a_zero_segment_size(void)
{
    loss_conn(work_a);
    IO(work_a)->send_args.eff_snd_mss = 500u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    sack_conn(work_a);
    IO(work_a)->send_args.eff_snd_mss = 0u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 6675 sec 5 step (3) out of loss recovery: "transmit up to 1 SMSS of data starting with the octet HighData+1",
// while "(cwnd - pipe) >= 1 SMSS, there exists previously unsent data, and the receiver's advertised
// window allows". (3.1) puts HighRxt at HighACK, so SetPipe () counts no octet twice.
//
// RFC 5681 sec 3.2: "a sender using SACK [RFC2018] MUST NOT send new data unless the incoming duplicate acknowledgment
// contains new SACK information."
//
// RFC 9937 sec 3: "a connection MUST NOT send data if inflight (see below) matches or exceeds cwnd."
//
// RFC 3042 sec 2: "the data sender MUST NOT send new segments in response to duplicate ACKs that contain no new SACK
// information, as a misbehaving receiver can generate such ACKs to trigger inappropriate transmission of data
// segments."
void test_sack_next_out_of_loss_recovery_sends_new_data_while_cwnd_less_pipe_allows(void)
{
    sack_conn(work_a);
    IO(work_a)->vars.snd_wnd = 20000u;
    IO(work_a)->send_args.queued = 1000u;
    sacked(work_a, 0u, 2500u, 3000u);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(7500u, IO(work_a)->res.pipe, "the SACKed 500 octets are not in the pipe");
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_TRUE(IO(work_a)->res.seg.fresh);

    IO(work_a)->send_args.queued = 300u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->res.seg.len);

    IO(work_a)->send_args.queued = 0u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.seg.len, "rule (5): no segment with nothing to send");
    TEST_ASSERT_FALSE(IO(work_a)->res.seg.fresh);

    IO(work_a)->send_args.queued = 1000u;
    IO(work_a)->vars.snd_wnd = 0u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.seg.len, "new data went past the offered window");

    IO(work_a)->vars.snd_wnd = 20000u;
    IO(work_a)->ctl.cwnd = 7999u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.seg.len, "a segment went with cwnd - pipe below SMSS");
    IO(work_a)->ctl.cwnd = 7000u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32(7500u, IO(work_a)->res.pipe);
}

// (C) in loss recovery, NextSeg () in the order of its rules. Rule (1) takes the lost hole above
// HighRxt, rule (2) new data, and rule (3) a hole that is not lost. (C.2) moves HighRxt past each
// retransmission, so SetPipe () counts it and NextSeg () goes on to the next hole.
//
// RFC 6675 sec 4: "MUST set the "pipe" variable to an estimate of the number of octets that are currently in transit
// between the TCP sender and the TCP receiver."
// RFC 6675 sec 4: "NextSeg () MUST return the sequence number range of the next segment that is to be transmitted"
// RFC 6675 sec 4: "the sequence range of one segment of up to SMSS octets starting with S2 MUST be returned."
// RFC 6675 sec 4: "the sequence range of one segment of up to SMSS octets of previously unsent data starting with
// sequence number HighData+1 MUST be returned."
// RFC 6675 sec 4: "then one segment of up to SMSS octets starting with S3 SHOULD be returned."
// RFC 6675 sec 4: "If the conditions for each of (1), (2), (3), and (4) are not met, then NextSeg () MUST indicate
// failure, and no segment is returned."
// RFC 6675 sec 5: "the sender SHOULD transmit one or more segments as follows"
// RFC 6675 sec 5: "The scoreboard MUST be queried via NextSeg () for the sequence number range of the next segment to
// transmit"
// RFC 6675 sec 5: "HighRxt MUST be set to the highest sequence number of the retransmitted segment"
// RFC 6675 sec 9: "Rule (3) of NextSeg() has been changed from MAY to SHOULD"
void test_sack_next_in_loss_recovery_takes_nextseg_rules_1_2_and_3_in_order(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    sacked(work_a, 0u, 2500u, 3000u);
    sacked(work_a, 1u, 3500u, 4000u);
    sacked(work_a, 2u, 4500u, 5000u);
    sacked(work_a, 3u, 5500u, 6000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    IO(work_a)->ctl.cwnd = 20000u;

    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(5500u, IO(work_a)->res.pipe);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3000u, IO(work_a)->res.seg.seq, "rule (1) did not take the lost hole");
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_FALSE(IO(work_a)->res.seg.fresh);
    TEST_ASSERT_EQUAL_UINT32(3499u, IO(work_a)->ctl.high_rxt);

    IO(work_a)->vars.snd_wnd = 20000u;
    IO(work_a)->send_args.queued = 500u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(6000u, IO(work_a)->res.pipe);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(10000u, IO(work_a)->res.seg.seq, "rule (2) did not take the new data");
    TEST_ASSERT_TRUE(IO(work_a)->res.seg.fresh);

    IO(work_a)->send_args.queued = 0u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4000u, IO(work_a)->res.seg.seq, "rule (3) did not take the next hole");
    TEST_ASSERT_EQUAL_UINT32(4499u, IO(work_a)->ctl.high_rxt);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(5499u, IO(work_a)->ctl.high_rxt);

    // (4.3) set RescueRxt above HighACK, so rule (4) waits, and rule (5) returns no segment.
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg.len);
#endif
}

// NextSeg () rule (4): "If HighACK is greater than RescueRxt (or RescueRxt is undefined), then one
// segment of up to SMSS octets that MUST include the highest outstanding unSACKed sequence number SHOULD
// be returned, and RescueRxt set to RecoveryPoint. HighRxt MUST NOT be updated."
void test_the_rescue_retransmission_goes_once_and_carries_the_highest_unsacked_octet(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    IO(work_a)->vars.snd_una = 3000u;
    IO(work_a)->ctl.flags |=
        (embed_u16)(IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_RESCUE_SET);
    IO(work_a)->ctl.recover = 9999u;
    IO(work_a)->ctl.rescue_rxt = 2499u;
    IO(work_a)->ctl.high_rxt = 2499u;
    IO(work_a)->ctl.cwnd = 20000u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(7000u, IO(work_a)->res.pipe, "a HighRxt below SND.UNA counted an octet twice");
    TEST_ASSERT_EQUAL_UINT32(9500u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(9999u, IO(work_a)->ctl.rescue_rxt, "RescueRxt is not RecoveryPoint");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2499u, IO(work_a)->ctl.high_rxt, "the rescue moved HighRxt");
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.seg.len, "a second rescue went in one recovery");

    // RescueRxt undefined, and a last hole shorter than SMSS.
    IO(work_a)->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RESCUE_SET;
    sacked(work_a, 0u, 3000u, 9800u);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(9800u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(200u, IO(work_a)->res.seg.len);

    // Each outstanding octet SACKed: no unSACKed octet is left to rescue.
    IO(work_a)->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RESCUE_SET;
    sacked(work_a, 0u, 3000u, 10000u);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg.len);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RESCUE_SET) == 0u);
#endif
}

// tcp_in keeps each range inside SND.UNA to SND.NXT. A range outside that, or a count past the
// scoreboard, names no octet that waits for an acknowledgment, so SetPipe () counts every octet.
void test_a_scoreboard_range_outside_the_flight_does_not_count(void)
{
    sack_conn(work_a);
    IO(work_a)->ctl.sacked_count = 200u;
    IO(work_a)->ctl.sacked_left[0] = 9000u;
    IO(work_a)->ctl.sacked_right[0] = 11000u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(8000u, IO(work_a)->res.pipe);
}

#if IDEMIP_ENABLE_TCP_PRR
// --- RFC 9937 Proportional Rate Reduction --------------------------------------

// RFC 9937 sec 6.2 runs "On every ACK starting or during fast recovery". The ACK before the loss fills
// the record. RecoverFS is then the 8000 unSACKed octets from SND.UNA to SND.NXT before the ACK that starts the
// recovery, and the 2000 octets that this ACK SACKs are its DeliveredData. inflight is 5500, above the
// ssthresh of 4000, so "out = DIV_ROUND_UP(prr_delivered * ssthresh, RecoverFS)" gives 1000.
//
// RFC 5681 sec 4.3: "the number of segments transmitted in each RTT MUST be no more than half the number of outstanding
// segments when the loss was detected."
void test_prr_paces_loss_recovery_by_the_octets_that_each_ack_delivers(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#elif IDEMIP_ENABLE_TCP_CUBIC
    TEST_IGNORE_MESSAGE("RFC 9438 sec 4.6 gives an ssthresh of 5600 with IDEMIP_ENABLE_TCP_CUBIC");
#else
    sack_conn(work_a);
    TcpCc.recover(work_a);
    sacked(work_a, 0u, 2500u, 4500u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(8000u, IO(work_a)->ctl.prr_recover_fs, "RecoverFS");
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(500u, IO(work_a)->ctl.prr_out, "the fast retransmission is not in prr_out");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(6500u, IO(work_a)->ctl.cwnd, "cwnd = inflight + SndCnt, 5500 + 1000");

    // The retransmission puts the pipe at 6000, so cwnd lets one segment of new data go, and then none.
    IO(work_a)->vars.snd_wnd = 20000u;
    IO(work_a)->send_args.queued = 1000u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1000u, IO(work_a)->ctl.prr_out, "sec 6.3: \"prr_out += (data sent)\"");
    IO(work_a)->vars.snd_nxt = 10500u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.prr_out);

    // 500 more octets SACKed: DIV_ROUND_UP (2500 * 4000, 8000) is 1250, so SndCnt is 250 over a pipe of
    // 6000. A second entry on the same ACK delivers no octet and changes nothing.
    sacked(work_a, 0u, 2500u, 5000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32(6250u, IO(work_a)->ctl.cwnd);
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32(6250u, IO(work_a)->ctl.cwnd);

    // The retransmission arrives. 500 octets delivered, DIV_ROUND_UP (3000 * 4000, 8000) is 1500, and
    // SndCnt is 500 over a pipe of 5500.
    IO(work_a)->vars.snd_una = 2500u;
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32(6000u, IO(work_a)->ctl.cwnd);

    // sec 6.4: "On the completion of a PRR episode, PRR executes the following: cwnd = ssthresh"
    IO(work_a)->vars.snd_una = 10500u;
    IO(work_a)->ctl.sacked_count = 0u;
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.cwnd);
#endif
}

#if IDEMIP_ENABLE_TCP_CUBIC
// The ssthresh of 5600 that RFC 9438 sec 4.6 gives: a recovery that starts with inflight above it. The
// ACK before the loss fills the record, and this ACK SACKs 1500 octets above SND.UNA. inflight is 6000,
// so RFC 9937 gives "out = DIV_ROUND_UP(prr_delivered * ssthresh, RecoverFS)", which is 1050.
void test_prr_paces_a_cubic_recovery_by_the_octets_that_each_ack_delivers(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    TcpCc.recover(work_a);
    sacked(work_a, 0u, 2500u, 4000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(5600u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(8000u, IO(work_a)->ctl.prr_recover_fs, "RecoverFS");
    TEST_ASSERT_EQUAL_UINT32(1500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(500u, IO(work_a)->ctl.prr_out, "the fast retransmission is not in prr_out");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(7050u, IO(work_a)->ctl.cwnd, "cwnd = inflight + SndCnt, 6000 + 1050");

    // The retransmission puts the pipe at 6500, so cwnd lets one segment of new data go, and then none.
    IO(work_a)->vars.snd_wnd = 20000u;
    IO(work_a)->send_args.queued = 1000u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->res.seg_seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg_len);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.prr_out);
    IO(work_a)->vars.snd_nxt = 10500u;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg_len);

    // 1000 more octets SACKed: DIV_ROUND_UP (2500 * 5600, 8000) is 1750, so SndCnt is 750 over a pipe of
    // 6000.
    sacked(work_a, 0u, 2500u, 5000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32(6750u, IO(work_a)->ctl.cwnd);

    // The retransmission arrives and leaves inflight at 5500, at or below ssthresh. A SafeACK takes
    // PRR-SSRB, and "SndCnt = MIN(ssthresh - inflight, SndCnt)" gives 100.
    IO(work_a)->vars.snd_una = 2500u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32(5600u, IO(work_a)->ctl.cwnd);

    // sec 6.4: "On the completion of a PRR episode, PRR executes the following: cwnd = ssthresh"
    IO(work_a)->vars.snd_una = 10500u;
    IO(work_a)->ctl.sacked_count = 0u;
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u);
    TEST_ASSERT_EQUAL_UINT32(5600u, IO(work_a)->ctl.cwnd);
#endif
}
#endif

// A loss recovery in its course: RecoverFS 8000, 4000 octets delivered, 3800 sent, ssthresh 5000, the
// highest lost hole that ends at 2500, and an ACK record of SND.UNA 2000 with 4000 octets SACKed.
#if !IDEMIP_ENABLE_TCP_RACK
static void prr_recovery(embed_u8 *w)
{
    sack_conn(w);
    IO(w)->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_RESCUE_SET |
                                    IDEMIP_TCP_CTL_PRR_SEEN);
    IO(w)->ctl.recover = 9999u;
    IO(w)->ctl.high_rxt = 2499u;
    IO(w)->ctl.rescue_rxt = 2499u;
    IO(w)->ctl.ssthresh = 5000u;
    IO(w)->ctl.prr_recover_fs = 8000u;
    IO(w)->ctl.prr_delivered = 4000u;
    IO(w)->ctl.prr_out = 3800u;
    IO(w)->ctl.prr_lost_end = 2500u;
    IO(w)->ctl.prr_prev_una = 2000u;
    IO(w)->ctl.prr_prev_sacked = 4000u;
    IO(w)->ctl.prr_cur_una = 2000u;
    IO(w)->ctl.prr_cur_sacked = 4000u;
}
#endif

// With inflight at or below ssthresh, sec 6.2 takes "SndCnt = MAX(prr_delivered - prr_out,
// DeliveredData)". PRR-SSRB adds "SndCnt += SMSS" on a SafeACK, "SND.UNA advances and no further loss
// indicated". Both stay under "SndCnt = MIN(ssthresh - inflight, SndCnt)".
void test_prr_takes_crb_below_ssthresh_and_ssrb_on_a_safe_ack(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    // 500 octets SACKed, SND.UNA still: prr_delivered - prr_out is 700, and the pipe is 3500.
    prr_recovery(work_a);
    sacked(work_a, 0u, 2500u, 7000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_UINT32(4500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4200u, IO(work_a)->ctl.cwnd, "PRR-CRB");

    // SND.UNA moves 500 and no hole becomes lost: 1200, and SMSS, over a pipe of 3000.
    IO(work_a)->vars.snd_una = 2500u;
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4700u, IO(work_a)->ctl.cwnd, "PRR-SSRB on a SafeACK");
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.prr_lost_end);

    // SND.UNA moves 500, and three ranges above it mark the hole at 3000 lost. That is a further loss,
    // so no SMSS goes on: 1700 over a pipe of 2000.
    IO(work_a)->vars.snd_una = 3000u;
    sacked(work_a, 0u, 3500u, 7000u);
    sacked(work_a, 1u, 7500u, 8000u);
    sacked(work_a, 2u, 8500u, 9000u);
    TcpCc.recover(work_a);
    TEST_ASSERT_EQUAL_UINT32(5500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3500u, IO(work_a)->ctl.prr_lost_end, "the further loss did not move");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3700u, IO(work_a)->ctl.cwnd, "a SafeACK came of a further loss");
#endif
}

// The ACK that starts the recovery SACKs 5500 octets and leaves a pipe of 2000, below the ssthresh of
// the cut. PRR-CRB brings inflight to ssthresh, so no forced segment is due.
void test_prr_lets_the_first_ack_fill_the_pipe_to_ssthresh(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    TcpCc.recover(work_a);
    sacked(work_a, 0u, 2500u, 8000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(5500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.cwnd);
#endif
}

// A record of more SACKed octets than the flight leaves gives RecoverFS no octet and DeliveredData no
// octet. The proportional part divides by RecoverFS, so PRR-CRB takes its place, and the bound of
// ssthresh - inflight is zero. sec 6.2: "Force a fast retransmit upon entering recovery".
void test_prr_with_no_recoverfs_forces_one_segment_and_divides_by_nothing(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    sack_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_PRR_SEEN;
    IO(work_a)->ctl.prr_cur_una = 2000u;
    IO(work_a)->ctl.prr_cur_sacked = 9000u;
    sacked(work_a, 0u, 2500u, 3000u);
    sacked(work_a, 1u, 3500u, 4000u);
    sacked(work_a, 2u, 4500u, 5000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.prr_recover_fs);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(6500u, IO(work_a)->ctl.cwnd, "the pipe of 6000 and one forced SMSS");
#endif
}

// The proportional part with prr_out ahead of its share sends nothing, and no segment is forced once
// one went. A RecoverFS of one octet and a large prr_delivered hold cwnd at the 32-bit window.
void test_prr_holds_back_a_sender_ahead_of_its_share_and_bounds_cwnd(void)
{
#if IDEMIP_ENABLE_TCP_RACK
    TEST_IGNORE_MESSAGE("RFC 8985 sec 9.2: RFC 6675 recovery runs without IDEMIP_ENABLE_TCP_RACK");
#else
    // DIV_ROUND_UP (4500 * 4000, 8000) is 2250, less than the 3800 sent. The pipe is 7500.
    prr_recovery(work_a);
    IO(work_a)->ctl.ssthresh = 4000u;
    IO(work_a)->ctl.prr_cur_sacked = 500u;
    IO(work_a)->ctl.prr_prev_sacked = 500u;
    sacked(work_a, 0u, 2500u, 3500u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_UINT32(4500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32(7500u, IO(work_a)->ctl.cwnd);

    prr_recovery(work_a);
    IO(work_a)->ctl.ssthresh = 4000u;
    IO(work_a)->ctl.prr_recover_fs = 1u;
    IO(work_a)->ctl.prr_delivered = 0x40000000u;
    IO(work_a)->ctl.prr_cur_sacked = 1000u;
    IO(work_a)->ctl.prr_prev_sacked = 1000u;
    sacked(work_a, 0u, 2500u, 4000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, IO(work_a)->ctl.cwnd);
#endif
}
#endif

// RFC 6675 sec 5.1: "a TCP sender SHOULD expunge the SACK information gathered from a receiver upon a
// retransmission timeout (RTO)", and "the loss recovery algorithm outlined in this document MUST be
// terminated".
//
// RFC 2018 sec 5.1: "when a retransmit timeout occurs the data sender MUST ignore prior SACK information in determining
// which data to retransmit."
// RFC 6675 sec 5.1: "Additionally, a TCP sender MUST"
// RFC 6675 sec 5.1: "RecoveryPoint MUST be set to HighData."
// RFC 6675 sec 5.1: "the new value of RecoveryPoint MUST be preserved"
void test_a_retransmission_timeout_expunges_the_scoreboard(void)
{
    sack_conn(work_a);
    sacked(work_a, 0u, 2500u, 3000u);
    IO(work_a)->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RESCUE_SET);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(9999u, IO(work_a)->ctl.recover, "RecoveryPoint is not HighData");
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT16(
        (embed_u16)(IDEMIP_TCP_CTL_SACK_OK | IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_ECN_RECOVER_SET),
        IO(work_a)->ctl.flags);
}

// RFC 6675 sec 5 step (3) governs Limited Transmit on a connection with SACK "by pipe and cwnd", so send does not
// add the RFC 3042 allowance there.
void test_send_leaves_limited_transmit_to_sack_next_on_a_connection_with_sack(void)
{
    conn(work_a, 1000u, 3000u, 20000u);
    IO(work_a)->ctl.cwnd = 2000u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
    IO(work_a)->ctl.dupacks = 1u;
    IO(work_a)->send_args.eff_snd_mss = 500u;
    IO(work_a)->send_args.queued = 5000u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.usable);
}

// --- RFC 4821 packetization layer path MTU discovery ---------------------------

// A connection over IPv4 with nothing in flight and room for a probe, after pmtu_init with an initial
// search_high of 1500. A probe of a packet carries 40 header octets, and a full segment 984 data octets.
static void pmtu_conn(embed_u8 *w)
{
    conn(w, 1000u, 1000u, 20000u);
    IO(w)->ctl.cwnd = 20000u;
    IO(w)->pmtu_args = (TcpOutPmtuArgs){.mtu = 1500u, .overhead = 40u, .ip_version = 4u};
    TcpPmtu.init(w);
    IO(w)->timer_args.smss = 500u;
    IO(w)->timer_args.now_ms = 5000u;
    IO(w)->send_args.eff_snd_mss = 984u;
    IO(w)->send_args.queued = 10000u;
}

// pmtu_conn after a black hole brought eff_pmtu down to search_low, so sec 7.1 probes upward.
static void upward_conn(embed_u8 *w)
{
    pmtu_conn(w);
    IO(w)->ctl.eff_pmtu = IO(w)->ctl.search_low;
}

// The probe entry runs and chooses no probe. The status and the result start at values that the entry
// must overwrite, so a value left from an earlier call cannot pass.
static void no_probe(embed_u8 *w, const char *why)
{
    IO(w)->status = IDEMIP_BUSY;
    IO(w)->res.probe = EMBED_TRUE;
    TcpPmtu.probe(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(w)->res.probe, why);
}

// RFC 4821 sec 7.2: search_high is "the largest possible packet that might be supported by the flow",
// search_low "1024 bytes", and eff_pmtu starts at search_high, which sec 7.2 calls conservative. An IPv6
// flow starts search_low at the RFC 8200 minimum link MTU of 1280.
//
// RFC 4821 sec 7.1: "The initial value of search_low SHOULD be conservatively low,"
// RFC 4821 sec 7.2: "It is RECOMMENDED that search_low be initially set to an MTU size that is likely to work over a
// very wide range of environments."
// RFC 4821 sec 7.2: "The initial value for search_low SHOULD be configurable."
void test_pmtu_init_starts_eff_pmtu_at_search_high_and_search_low_at_the_configured_value(void)
{
    pmtu_conn(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.pmtu_max);
    TEST_ASSERT_EQUAL_UINT16(68u, IO(work_a)->ctl.pmtu_floor);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.pmtu_deadline);

    IO(work_a)->pmtu_args.ip_version = 6u;
    TcpPmtu.init(work_a);
    TEST_ASSERT_EQUAL_UINT16(1280u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT16(1280u, IO(work_a)->ctl.pmtu_floor);

    IO(work_a)->pmtu_args = (TcpOutPmtuArgs){.mtu = 576u, .ip_version = 4u};
    TcpPmtu.init(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(576u, IO(work_a)->ctl.search_low, "search_low went above search_high");

    IO(work_a)->pmtu_args = (TcpOutPmtuArgs){.mtu = 1500u, .ip_version = 5u};
    TcpPmtu.init(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a version that names no lower bound");
    IO(work_a)->pmtu_args = (TcpOutPmtuArgs){.mtu = 1279u, .ip_version = 6u};
    TcpPmtu.init(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "an IPv6 path below 1280");
    IO(work_a)->pmtu_args = (TcpOutPmtuArgs){.mtu = 67u, .ip_version = 4u};
    TcpPmtu.init(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "an IPv4 path below 68");
}

// sec 7.1: "When such a packet is acknowledged, it is effectively an 'implicit probe' and search_low
// SHOULD be raised to the size of the acknowledged packet." sec 7.3: "When probing has converged, a
// timer SHOULD be set. When the timer expires, search_high should be reset to its initial value".
//
// RFC 4821 sec 7.3: "Each Packetization Layer MUST determine when probing has converged,"
// RFC 4821 sec 7.3: "The value for this timer MUST NOT be less than 5 minutes"
void test_an_acknowledged_full_sized_packet_is_an_implicit_probe_and_convergence_sets_the_raise_timer(void)
{
    pmtu_conn(work_a);
    no_probe(work_a, "a probe went with eff_pmtu above search_low");

    IO(work_a)->pmtu_args.mtu = 1400u;
    TcpPmtu.acked(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1400u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.pmtu_deadline);

    IO(work_a)->pmtu_args.mtu = 1300u;
    TcpPmtu.acked(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1400u, IO(work_a)->ctl.search_low, "search_low went down");
    IO(work_a)->pmtu_args.mtu = 1600u;
    TcpPmtu.acked(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1400u, IO(work_a)->ctl.search_low, "a packet above eff_pmtu moved search_low");

    IO(work_a)->pmtu_args.mtu = 1500u;
    TcpPmtu.acked(work_a);
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT32(5000u + (embed_u32)IDEMIP_TCP_PLPMTU_RAISE_MS, IO(work_a)->ctl.pmtu_deadline);

    IO(work_a)->timer_args.now_ms = 605000u;
    TcpPmtu.expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(605000u + (embed_u32)IDEMIP_TCP_PLPMTU_RAISE_MS, IO(work_a)->ctl.pmtu_deadline,
                                     "a range still converged did not set the timer again");
}

// sec 7.4's preconditions, each in turn, and sec 7.3's binary search for the size: halfway between
// search_low 1024 and search_high 1500 is 1262, which carries 1222 data octets after 40 of headers.
//
// RFC 4821 sec 7.4: "Before sending a probe, the flow MUST meet at least the following conditions:"
// RFC 4821 sec 7.4: "the timely loss detection algorithms in most protocols have pre-conditions that SHOULD be
// satisfied before sending a probe."
// RFC 4821 sec 7.4: "the sender SHOULD have enough data queued and sufficient receiver window to send the probe plus at
// least Tcprexmtthresh"
// RFC 8900 sec 6.2: "Software libraries SHOULD include provision for PLPMTUD for each supported transport protocol."
void test_a_probe_goes_only_when_each_rfc_4821_precondition_holds(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->res.probe);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(1222u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT16(1262u, IO(work_a)->ctl.probe_size);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.probe_seq);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u);
    no_probe(work_a, "\"It has no outstanding probes\"");

    upward_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVERY;
    no_probe(work_a, "a probe went during loss recovery");
    upward_conn(work_a);
    IO(work_a)->ctl.dupacks = 1u;
    no_probe(work_a, "a probe went after a duplicate ACK");
    upward_conn(work_a);
    IO(work_a)->ctl.nrtx = 1u;
    no_probe(work_a, "a probe went with a retransmission outstanding");
    upward_conn(work_a);
    IO(work_a)->ctl.pmtu_deadline = 6000u;
    no_probe(work_a, "a probe went before the probe timeout expired");
    IO(work_a)->ctl.pmtu_deadline = 4000u;
    TcpPmtu.probe(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.probe, "a probe after the timeout expired did not go");

    // The probe plus IDEMIP_TCP_DUPACK_THRESH full segments: 1222 + 3 * 984 = 4174.
    upward_conn(work_a);
    IO(work_a)->send_args.queued = 4173u;
    no_probe(work_a, "a probe went without enough data queued behind it");
    upward_conn(work_a);
    IO(work_a)->vars.snd_wnd = 4173u;
    no_probe(work_a, "a probe went without enough receive window behind it");
    upward_conn(work_a);
    IO(work_a)->ctl.cwnd = 1222u;
    no_probe(work_a, "\"The available window is greater than the probe size\"");
    upward_conn(work_a);
    IO(work_a)->vars.snd_wnd = 40000u;
    IO(work_a)->vars.snd_nxt = 21000u;
    no_probe(work_a, "a probe went with all of cwnd in flight");
    upward_conn(work_a);
    IO(work_a)->pmtu_args.overhead = 1262u;
    no_probe(work_a, "a probe went with no data octet in it");
    upward_conn(work_a);
    IO(work_a)->ctl.search_low = 1490u;
    IO(work_a)->ctl.eff_pmtu = 1490u;
    no_probe(work_a, "a probe went after probing converged");

    upward_conn(work_a);
    IO(work_a)->send_args.eff_snd_mss = 0u;
    TcpPmtu.probe(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// Ten packets for each loss: the 10% of sec 7.8.
#define VERIFY_PACKETS (10u * (embed_u32)IDEMIP_TCP_PLPMTU_VERIFY_LOSSES)

// sec 7.6.1: "Set search_low to the probe size. If the probe size is larger than the eff_pmtu, raise
// eff_pmtu to the probe size." The next probe halves the range that is left.
//
// RFC 4821 sec 4: "Whenever the MTU is raised, the congestion state variables MUST be rescaled so as not to raise the
// window size in bytes"
// RFC 4821 sec 7.1: "the Packetization Layer MUST select a probe size that is larger than search_low and smaller than
// or equal to search_high."
// RFC 4821 sec 7.6: "When a probe has completed, the result SHOULD be processed as follows,"
void test_an_acknowledged_probe_raises_search_low_and_eff_pmtu(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->vars.snd_nxt = 2222u;

    IO(work_a)->vars.snd_una = 2000u;
    IO(work_a)->pmtu_args.mtu = 0u;
    TcpPmtu.acked(work_a);
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u, "a probe in part acknowledged");

    const embed_u32 cwnd = IO(work_a)->ctl.cwnd;
    IO(work_a)->vars.snd_una = 2222u;
    TcpPmtu.acked(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(cwnd, IO(work_a)->ctl.cwnd, "a larger MTU raises no window in octets");
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE) == 0u);
    TEST_ASSERT_EQUAL_UINT16(1262u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT16(1262u, IO(work_a)->ctl.eff_pmtu);

    // The next probe waits for the verification of this size (sec 7.8).
    TcpPmtu.probe(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.probe);
    IO(work_a)->vars.snd_una += (VERIFY_PACKETS * 1262u) - 1u;
    IO(work_a)->vars.snd_nxt = IO(work_a)->vars.snd_una;
    TcpPmtu.acked(work_a);
    TcpPmtu.probe(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.probe);
    IO(work_a)->vars.snd_una++;
    IO(work_a)->vars.snd_nxt = IO(work_a)->vars.snd_una;
    TcpPmtu.acked(work_a);
    TcpPmtu.probe(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.probe);
    TEST_ASSERT_EQUAL_UINT16(1381u, IO(work_a)->ctl.probe_size);
    TEST_ASSERT_EQUAL_UINT32(IO(work_a)->vars.snd_una, IO(work_a)->res.seg.seq);
}

// A probe of 1262 octets that the peer acknowledged.
static void raised_conn(embed_u8 *w)
{
    upward_conn(w);
    TcpPmtu.probe(w);
    IO(w)->vars.snd_nxt = 2222u;
    IO(w)->vars.snd_una = 2222u;
    IO(w)->pmtu_args.mtu = 0u;
    TcpPmtu.acked(w);
    TEST_ASSERT_EQUAL_UINT16(1262u, IO(w)->ctl.eff_pmtu);
}

// One timeout of a segment that went out one time.
static void times_out(embed_u8 *w)
{
    IO(w)->ctl.nrtx = 0u;
    IO(w)->ctl.rto = 1000u;
    TcpTimer.rtx_expire(w);
}

// RFC 4821 sec 7.8: "an implementation SHOULD implement some form of MTU verification, such that if increasing eff_pmtu
// results in a sharp increase in loss rate, it will fall back to using a lower MTU."
//
// RFC 4821 sec 7.6.1: "the Packetization Layer SHOULD conduct MTU verification as described in Section 7.8."
// RFC 4821 sec 7.8: "it will fall back to using a lower MTU."
// RFC 4821 sec 7.8: "A RECOMMENDED strategy would be to save the value of eff_pmtu before raising it."
// RFC 4821 sec 7.8: "The saved value of eff_pmtu SHOULD be restored, and search_high reduced in the same manner as in a
// probe failure."
// RFC 4821 sec 7.8: "PLPMTUD implementations SHOULD implement MTU verification."
void test_losses_after_a_larger_mtu_bring_the_one_before_back(void)
{
    raised_conn(work_a);
    for (unsigned i = 1u; i < IDEMIP_TCP_PLPMTU_VERIFY_LOSSES; i++)
    {
        times_out(work_a);
        TEST_ASSERT_EQUAL_UINT16(1262u, IO(work_a)->ctl.eff_pmtu);
    }
    times_out(work_a);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT16(1261u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->ctl.pmtu_deadline != (embed_u32)IDEMIP_TCP_TIMER_OFF,
                             "the next probe waits as it does after a failure");

    // A size that is verified stays with the same losses.
    raised_conn(work_a);
    IO(work_a)->vars.snd_una += VERIFY_PACKETS * 1262u;
    IO(work_a)->vars.snd_nxt = IO(work_a)->vars.snd_una;
    TcpPmtu.acked(work_a);
    for (unsigned i = 0u; i <= IDEMIP_TCP_PLPMTU_VERIFY_LOSSES; i++)
    {
        times_out(work_a);
    }
    TEST_ASSERT_EQUAL_UINT16(1262u, IO(work_a)->ctl.eff_pmtu);

    // A router that names a lower MTU, and a black hole, end the verification.
    raised_conn(work_a);
    IO(work_a)->pmtu_args.mtu = 1100u;
    TcpPmtu.ptb(work_a);
    for (unsigned i = 0u; i < IDEMIP_TCP_PLPMTU_VERIFY_LOSSES; i++)
    {
        times_out(work_a);
    }
    TEST_ASSERT_EQUAL_UINT16(1100u, IO(work_a)->ctl.eff_pmtu);
}

// sec 7.6.2: "set search_high to the probe size minus one", and "PLPMTUD MUST NOT probe again until an
// interval that is larger than the expected interval between congestion control events", "the same
// number of round trips as the current congestion window in packets". The window stays at 20000, which is one round
// trip of 100 milliseconds for each whole packet of 500.
//
// RFC 4821 sec 7.6.2: "In this case alone, the loss SHOULD NOT be interpreted as congestion signal."
//
// RFC 4821 sec 4: "To use PLPMTUD, a Packetization Layer MUST have a loss reporting mechanism that provides the sender
// with timely and accurate indications of which packets were lost in the network."
// RFC 4821 sec 4: "Normal congestion control algorithms MUST remain in effect under all conditions except when only an
// isolated probe packet is detected as lost."
// RFC 4821 sec 4: "If any other data loss is detected, standard congestion control MUST take place."
// RFC 4821 sec 6.1: "timeouts SHOULD NOT be used as the primary mechanism for loss indication unless there are no other
// alternatives."
// RFC 4821 sec 7.6: "When a probe has completed, the result SHOULD be processed as follows,"
void test_a_probe_lost_alone_lowers_search_high_and_holds_the_next_probe_back(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->vars.snd_nxt = 5222u;
    IO(work_a)->ctl.srtt = 100u;
    IO(work_a)->timer_args.flight = 4222u;
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(20000u, IO(work_a)->ctl.cwnd, "the loss of the probe alone is no congestion");
    TEST_ASSERT_EQUAL_HEX16(0u, IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    TEST_ASSERT_EQUAL_UINT16(1261u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(0u,
                             (embed_u16)(IO(work_a)->ctl.flags & (IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN)));
    TEST_ASSERT_EQUAL_UINT32(5000u + (100u * (20000u / 500u)), IO(work_a)->ctl.pmtu_deadline);
}

// With no SACK, each ACK inside the octets of the probe brings the next segment of them, and the window stays. The
// first loss past the probe has the response of standard congestion control.
//
// RFC 4821 sec 4: "If any other data loss is detected, standard congestion control MUST take place."
// RFC 4821 sec 7.6.2: "A probe failure event is the one situation under which the Packetization Layer SHOULD ignore
// loss as a congestion signal."
void test_the_octets_of_a_lone_probe_go_again_with_no_sack(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->vars.snd_nxt = 5222u;
    IO(work_a)->timer_args.flight = 4222u;
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    IO(work_a)->vars.snd_una = 1500u;
    IO(work_a)->timer_args.acked = 500u;
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.loss.partial, "the next octets of the probe go");
    TEST_ASSERT_EQUAL_UINT32(20000u, IO(work_a)->ctl.cwnd);
    // An ECN-Echo is a sign of its own. No cut of the window covers it.
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    const TcpPcbCtl kept = IO(work_a)->ctl;
    IO(work_a)->timer_args.flight = 3722u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->ctl.cwnd < 20000u, "the ECN-Echo has its response");
    IO(work_a)->ctl = kept;
    // The probe is whole, and the segment behind it is lost.
    IO(work_a)->vars.snd_una = 2222u;
    IO(work_a)->timer_args.acked = 722u;
    TcpCc.recover(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.partial);
    IO(work_a)->timer_args.flight = 3000u;
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_RECOVERY, IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(3000u) + 1500u, IO(work_a)->ctl.cwnd);
}

// A retransmission of the probe's octets that is lost too is a loss of an ordinary segment.
void test_a_second_loss_inside_the_octets_of_a_probe_cuts_the_window(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->vars.snd_nxt = 5222u;
    IO(work_a)->timer_args.flight = 4222u;
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    IO(work_a)->vars.snd_una = 1500u;
    IO(work_a)->timer_args.acked = 500u;
    TcpCc.recover(work_a);
    IO(work_a)->timer_args.flight = 3722u;
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(3722u) + 1500u, IO(work_a)->ctl.cwnd);
}

// RFC 6675 with SACK. The octets of the probe go again by rule (1) of NextSeg (), with no cut. A hole past the probe
// that is lost starts the recovery.
//
// RFC 4821 sec 4: "In this case alone, the normal congestion (window or data rate) reduction SHOULD be suppressed."
// RFC 4821 sec 7.6.2: "A probe failure event is the one situation under which the Packetization Layer SHOULD ignore
// loss as a congestion signal."
void test_the_octets_of_a_lone_probe_go_again_by_the_scoreboard(void)
{
#if !IDEMIP_ENABLE_TCP_RACK
    for (int more = 0; more < 2; more++)
    {
        upward_conn(work_a);
        TcpPmtu.probe(work_a);
        IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
        IO(work_a)->vars.snd_nxt = 7222u;
        IO(work_a)->timer_args.flight = 6222u;
        IO(work_a)->send_args.eff_snd_mss = 500u;
        sacked(work_a, 0u, 2222u, 3722u);
        TcpCc.dupack(work_a);
        TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
        TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->res.seg.seq);
        TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
        TEST_ASSERT_EQUAL_UINT32(20000u, IO(work_a)->ctl.cwnd);
        TEST_ASSERT_EQUAL_UINT16(1261u, IO(work_a)->ctl.search_high);
        TcpCc.sack_next(work_a);
        TEST_ASSERT_EQUAL_UINT32(1500u, IO(work_a)->res.seg.seq);
        TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
        if (more != 0)
        {
            sacked(work_a, 1u, 4222u, 5722u);
        }
        TcpCc.dupack(work_a);
        TEST_ASSERT_EQUAL_INT(more, IO(work_a)->res.loss.fast_rtx);
        TEST_ASSERT_EQUAL_HEX16((more != 0) ? IDEMIP_TCP_CTL_RECOVERY : 0u,
                                IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
        TEST_ASSERT_TRUE((IO(work_a)->ctl.cwnd < 20000u) == (more != 0));
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_RACK is 1");
#endif
}

// RFC 6675 with SACK. The segment behind the probe is lost with it, so the recovery has the cut, and the size of the
// probe is not the reason.
//
// RFC 4821 sec 7.6.4: "The presence of other losses near the loss of the probe may indicate that the probe was lost due
// to congestion rather than due to an MTU limitation."
// RFC 4821 sec 4: "If any other data loss is detected, standard congestion control MUST take place."
void test_a_probe_lost_with_its_neighbor_cuts_the_window_by_the_scoreboard(void)
{
#if !IDEMIP_ENABLE_TCP_RACK
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
    IO(work_a)->vars.snd_nxt = 7222u;
    IO(work_a)->timer_args.flight = 6222u;
    sacked(work_a, 0u, 2722u, 4222u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_RECOVERY, IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    TEST_ASSERT_TRUE(IO(work_a)->ctl.cwnd < 20000u);
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_PROBE_AGAIN,
                            IO(work_a)->ctl.flags & (IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN));
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_RACK is 1");
#endif
}

// sec 7.6.3: "A time interval that is five times the non-timeout failure case (Section 7.6.2) is
// RECOMMENDED." The timeout leaves cwnd at one packet, so the wait is five round trips. A connection with
// no measurement takes IDEMIP_TCP_RTO_INIT_MS for the round trip, and a wait past 2^31 - 1 stops there.
void test_a_probe_lost_to_a_timeout_waits_five_times_as_long(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT16(1261u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_EQUAL_UINT32(5000u + (5u * (embed_u32)IDEMIP_TCP_RTO_INIT_MS), IO(work_a)->ctl.pmtu_deadline);

    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->ctl.srtt = 0x20000000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(5000u + 0x7FFFFFFFu, IO(work_a)->ctl.pmtu_deadline);
}

// sec 7.6.4: "In this case, the state variables eff_pmtu, search_low, and search_high SHOULD NOT be
// updated, and the same-sized probe SHOULD be attempted again". A loss above the start of the probe is
// not the probe's, so the probe waits for its acknowledgment.
void test_a_loss_below_the_probe_is_inconclusive_and_the_same_probe_goes_again(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->ctl.probe_seq = 3000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_CTL_PROBE_AGAIN,
                             (embed_u16)(IO(work_a)->ctl.flags & (IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN)));
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.search_high);

    IO(work_a)->ctl.nrtx = 0u;
    IO(work_a)->ctl.cwnd = 20000u;
    IO(work_a)->ctl.search_high = 1400u;
    TcpPmtu.probe(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.probe);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1262u, IO(work_a)->ctl.probe_size, "the inconclusive probe size did not go again");
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE_AGAIN) == 0u);

    upward_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_PROBE_AGAIN;
    IO(work_a)->ctl.probe_size = 1600u;
    TcpPmtu.probe(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1262u, IO(work_a)->ctl.probe_size, "a size outside the range went again");
    IO(work_a)->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_PROBE;
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_PROBE_AGAIN;
    IO(work_a)->ctl.probe_size = 1024u;
    TcpPmtu.probe(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1262u, IO(work_a)->ctl.probe_size, "a size at search_low went again");

    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->ctl.probe_seq = 500u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u, "a loss above the probe ended it");
}

// sec 7.6.2: "If eff_pmtu is larger than the probe size, eff_pmtu MUST be reduced to no larger than
// search_high, and SHOULD be reduced to search_low". A range that the failure leaves converged takes the
// sec 7.3 timer in place of the probe wait.
void test_a_failed_probe_below_eff_pmtu_brings_eff_pmtu_down_and_convergence_sets_the_raise_timer(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->ctl.eff_pmtu = 1400u;
    IO(work_a)->ctl.search_low = 1250u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT16(1250u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(1261u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_EQUAL_UINT32(5000u + (embed_u32)IDEMIP_TCP_PLPMTU_RAISE_MS, IO(work_a)->ctl.pmtu_deadline);

    // Five round trips of 150 seconds are the longer wait, so the raise timer does not cut it.
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->ctl.eff_pmtu = 1400u;
    IO(work_a)->ctl.search_low = 1250u;
    IO(work_a)->ctl.srtt = 150000u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(5000u + 750000u, IO(work_a)->ctl.pmtu_deadline);
}

// sec 7.7 at R1: "If eff_pmtu is larger than search_low, set eff_pmtu to search_low. Otherwise, set both
// eff_pmtu and search_low to the initial value for search_low. Upon additional successive timeouts,
// search_low and eff_pmtu SHOULD be halved, with a lower bound of 68 bytes for IPv4".
//
// RFC 4821 sec 7.1: "if an "implicit probe" is lost, it MUST NOT be treated as a probe failure as a true probe would
// be."
// RFC 4821 sec 7.7: "SHOULD be taken as an indication of some significantly disruptive event in the network,"
// RFC 4821 sec 7.7: "the RECOMMENDED first recovery action is to treat this as a detected ICMP black hole"
// RFC 4821 sec 7.7: "Upon additional successive timeouts, search_low and eff_pmtu SHOULD be halved, with a lower bound
// of 68 bytes for IPv4 and 1280 bytes for IPv6."
void test_a_black_hole_at_r1_drops_eff_pmtu_then_halves_it_on_each_later_timeout(void)
{
    pmtu_conn(work_a);
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.pmtu_deadline = 9000u;
    for (embed_u8 n = 1u; n < (embed_u8)IDEMIP_TCP_R1; n++)
    {
        TcpTimer.rtx_expire(work_a);
        TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.eff_pmtu);
    }
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.r1);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.pmtu_deadline,
                                     "a black hole left a timer that holds probing back");
    const embed_u16 halves[4] = {512u, 256u, 128u, 68u};
    for (int i = 0; i < 4; i++)
    {
        TcpTimer.rtx_expire(work_a);
        TEST_ASSERT_EQUAL_UINT16(halves[i], IO(work_a)->ctl.search_low);
        TEST_ASSERT_EQUAL_UINT16(halves[i], IO(work_a)->ctl.eff_pmtu);
    }

    pmtu_conn(work_a);
    IO(work_a)->ctl.search_low = 1300u;
    IO(work_a)->ctl.eff_pmtu = 1300u;
    IO(work_a)->ctl.nrtx = (embed_u8)(IDEMIP_TCP_R1 - 1u);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.eff_pmtu);

    // sec 7.7 has the initial value of search_low for both, where a black hole before this one left less.
    pmtu_conn(work_a);
    IO(work_a)->ctl.search_low = 300u;
    IO(work_a)->ctl.eff_pmtu = 300u;
    IO(work_a)->ctl.nrtx = (embed_u8)(IDEMIP_TCP_R1 - 1u);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.eff_pmtu);
}

// sec 7.2 relies "on ICMP PTB messages to set the eff_pmtu down", and sec 7.6.2: "If an ICMP PTB
// message is received matching the probe packet, then search_high and eff_pmtu MAY be set from the MTU
// value indicated in the message." A message below the lower bound takes the bound.
void test_a_packet_too_big_bounds_the_path_and_ends_a_probe_it_matches(void)
{
    upward_conn(work_a);
    TcpPmtu.probe(work_a);
    IO(work_a)->pmtu_args.mtu = 1300u;
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(1024u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(1300u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u,
                             "a message above the probe ended it");

    IO(work_a)->pmtu_args.mtu = 1200u;
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE) == 0u, "the probe outlived its message");
    TEST_ASSERT_EQUAL_UINT16(1200u, IO(work_a)->ctl.search_high);

    IO(work_a)->pmtu_args.mtu = 1000u;
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_EQUAL_UINT16(1000u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(1000u, IO(work_a)->ctl.search_low);
    TEST_ASSERT_EQUAL_UINT32(5000u + (embed_u32)IDEMIP_TCP_PLPMTU_RAISE_MS, IO(work_a)->ctl.pmtu_deadline);

    IO(work_a)->pmtu_args.mtu = 10u;
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_EQUAL_UINT16(68u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT16(68u, IO(work_a)->ctl.search_high);
}

// RFC 4821 sec 4: "Whenever the MTU is reduced (e.g., when processing ICMP PTB messages), the congestion state variable
// SHOULD be rescaled so as not to raise the window size in packets."
//
// RFC 4821 sec 4: "the congestion state variable SHOULD be rescaled so as not to raise the window size in packets."
// RFC 5681 sec 3.1: "the congestion window cwnd SHOULD be reduced to prevent large bursts of smaller segments."
// RFC 5681 sec 3.1: "cwnd SHOULD be reduced by the ratio of the old segment size to the new segment size."
//
// RFC 3390 sec 2: "the congestion window `cwnd' SHOULD be reduced to prevent large bursts of smaller segments."
// RFC 3390 sec 2: "Specifically, `cwnd' SHOULD be reduced by the ratio of the old segment size to the new segment
// size."
void test_a_lower_mtu_raises_no_window_in_packets(void)
{
    pmtu_conn(work_a);
    IO(work_a)->ctl.cwnd = 15000u;
    IO(work_a)->pmtu_args.mtu = 1500u;
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_EQUAL_UINT32(15000u, IO(work_a)->ctl.cwnd);
    IO(work_a)->pmtu_args.mtu = 1000u;
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_EQUAL_UINT16(1000u, IO(work_a)->ctl.eff_pmtu);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(10000u, IO(work_a)->ctl.cwnd, "ten packets before, and ten packets after");
    IO(work_a)->ctl.cwnd = 0xFFFFFFFFu;
    IO(work_a)->pmtu_args.mtu = 500u;
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_EQUAL_UINT32(0x7FFFFFFFu, IO(work_a)->ctl.cwnd);
}

// Before convergence the deadline only holds the next probe back, so its end changes no variable.
void test_pmtu_expire_before_convergence_only_ends_the_wait(void)
{
    upward_conn(work_a);
    IO(work_a)->ctl.pmtu_deadline = 6000u;
    IO(work_a)->ctl.search_high = 1400u;
    TcpPmtu.expire(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.pmtu_deadline);
    TEST_ASSERT_EQUAL_UINT16(1400u, IO(work_a)->ctl.search_high);
}

// A connection that pmtu_init never started has no search range to move.
void test_the_pmtu_entries_refuse_a_connection_without_plpmtud(void)
{
    conn(work_a, 1000u, 1000u, 20000u);
    IO(work_a)->send_args.eff_snd_mss = 984u;
    TcpPmtu.probe(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpPmtu.acked(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpPmtu.ptb(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpPmtu.expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- RFC 3168, Explicit Congestion Notification ---------------------------------

// A build of @p flags and @p len octets at @p seq on a connection with SND.NXT 1000, an open send
// window and the control flags @p ctl.
static void ecn_build(embed_u8 *w, embed_u32 seq, embed_u8 flags, embed_u16 len, embed_u16 ctl)
{
    static const embed_u8 data[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    aim_build(w, seq, 5000u, flags, len, (len != 0u) ? data : EMBED_NULL);
    IO(w)->vars = (IdemIpTcpVars){0};
    IO(w)->vars.snd_una = 900u;
    IO(w)->vars.snd_nxt = 1000u;
    IO(w)->vars.snd_wnd = 4096u;
    IO(w)->ctl.flags = ctl;
}

// RFC 3168 sec 6.1.1: "Before a TCP connection can use ECN, Host A sends an ECN-setup SYN packet, and
// Host B sends an ECN-setup SYN-ACK packet." "A host MUST NOT set ECT on SYN or SYN-ACK packets." The
// entry sets ECE and CWR itself, so a mark from the caller does not go out.
void test_a_syn_carries_the_ecn_setup_marks_and_no_ect(void)
{
    ecn_build(work_a, 999u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE), 0u, (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    // RFC 9768 sec 3.1.1 has the SYN set AE too.
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR |
                                (IDEMIP_ENABLE_TCP_ACCECN ? IDEMIP_TCP_AE : 0u),
                            IO(work_a)->build_args.flags);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_NOT_ECT, IO(work_a)->res.ecn);

    ecn_build(work_a, 999u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE), 0u, 0u);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE((embed_u8)IDEMIP_TCP_SYN, IO(work_a)->build_args.flags,
                                   "a SYN of a connection without ECN carried a mark");

    ecn_build(work_a, 999u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 0u, (embed_u16)IDEMIP_TCP_CTL_ECN_OK);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->build_args.flags);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_NOT_ECT, IO(work_a)->res.ecn);

    ecn_build(work_a, 999u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR), 0u,
              (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE((embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), IO(work_a)->build_args.flags,
                                   "a SYN-ACK went out as the ECN-setup form without an ECN-setup SYN");
}

// A reset takes neither mark and no ECT, whatever the connection owes.
void test_a_reset_carries_no_ecn_mark(void)
{
    ecn_build(work_a, 1000u, (embed_u8)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), 0u,
              (embed_u16)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_ECE_OWED));
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK), IO(work_a)->build_args.flags);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_NOT_ECT, IO(work_a)->res.ecn);
}

// RFC 3168 sec 6.1.4: "pure acknowledgement packets ... MUST be sent with the not-ECT codepoint." Sec
// 6.1.3: the receiver "continues to set the ECN-Echo flag in all the ACK packets it sends ... until it
// receives a CWR packet". A segment without ACK carries no echo.
void test_a_pure_acknowledgment_carries_the_echo_and_no_ect(void)
{
    const embed_u16 owed = (embed_u16)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_ECE_OWED);
    ecn_build(work_a, 1000u, (embed_u8)IDEMIP_TCP_ACK, 0u, owed);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->build_args.flags);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_NOT_ECT, IO(work_a)->res.ecn);

    ecn_build(work_a, 1000u, (embed_u8)IDEMIP_TCP_ACK, 0u, (embed_u16)IDEMIP_TCP_CTL_ECN_OK);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_TCP_ACK, IO(work_a)->build_args.flags);

    ecn_build(work_a, 1000u, (embed_u8)IDEMIP_TCP_FIN, 0u, owed);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_TCP_FIN, IO(work_a)->build_args.flags);
}

// RFC 3168 sec 6.1.2: "new data packets are transmitted with an ECT codepoint set", and "ECT(0) SHOULD
// be used". The sender sets CWR "only on the first new data packet" after a reduction.
// RFC 9293 SHLD-8 has ECN in TCP.
//
// RFC 3168 sec 5: "Protocols and senders that only require a single ECT codepoint SHOULD use ECT(0)."
// RFC 3168 sec 6.1.1: "that host MUST correctly set/clear the CWR TCP bit on all subsequent packets in the connection."
// RFC 3168 sec 6.1.2: "When only one ECT codepoint is needed by a sender for all packets sent on a TCP connection,
// ECT(0) SHOULD be used."
void test_new_data_carries_ect0_and_the_first_carries_the_owed_cwr(void)
{
    ecn_build(work_a, 1000u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH), 8u,
              (embed_u16)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_CWR_OWED));
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_ECT0, IO(work_a)->res.ecn);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH | IDEMIP_TCP_CWR), IO(work_a)->build_args.flags);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) == 0u);

    IO(work_a)->build_args.flags = (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_ECT0, IO(work_a)->res.ecn);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE((embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH), IO(work_a)->build_args.flags,
                                   "CWR went on a second packet after one reduction");
}

// Sec 6.1.5: "ECN-capable TCP implementations MUST NOT set either ECT codepoint (ECT(0) or ECT(1)) in
// the IP header for retransmitted data packets". Sec 6.1.6: "the TCP data sender MUST NOT set either an
// ECT codepoint or the CWR bit on window probe packets." The owed CWR waits for new data.
//
// RFC 3168 sec 5.2: "an ECT codepoint MUST NOT be set in a packet unless the loss of that packet in the network would
// be detected by the end nodes and interpreted as an indication of congestion."
// RFC 3168 sec 6.1.2: "the CWR bit in the TCP header SHOULD NOT be set on retransmitted packets."
// RFC 3168 sec 6.1.5: "a legitimate TCP data sender MUST NOT set an ECT codepoint on retransmitted data packets,"
void test_a_retransmission_and_a_window_probe_carry_no_ect_and_no_cwr(void)
{
    const embed_u16 owed = (embed_u16)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_CWR_OWED);
    ecn_build(work_a, 900u, (embed_u8)IDEMIP_TCP_ACK, 8u, owed);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_NOT_ECT, IO(work_a)->res.ecn);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_TCP_ACK, IO(work_a)->build_args.flags);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);

    ecn_build(work_a, 1000u, (embed_u8)IDEMIP_TCP_ACK, 1u, owed);
    IO(work_a)->vars.snd_wnd = 0u;
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_NOT_ECT, IO(work_a)->res.ecn);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_TCP_ACK, IO(work_a)->build_args.flags);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);

    // New data in an open window has both.
    ecn_build(work_a, 1000u, (embed_u8)IDEMIP_TCP_ACK, 8u, owed);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_ECT0, IO(work_a)->res.ecn);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_CWR), IO(work_a)->build_args.flags);
}

// Sec 6.1.1: a host that "has received at least one non-ECN-setup SYN or non-ECN-setup SYN-ACK packet
// ... SHOULD NOT set ECT on data packets."
//
// RFC 3168 sec 6.1.1: "A host MUST NOT set ECT on data packets unless it has sent at least one ECN-setup SYN or
// ECN-setup SYN-ACK packet,"
void test_new_data_of_a_connection_without_ecn_carries_no_ect(void)
{
    ecn_build(work_a, 1000u, (embed_u8)IDEMIP_TCP_ACK, 8u, 0u);
    TcpOut.ecn(work_a);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_NOT_ECT, IO(work_a)->res.ecn);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_TCP_ACK, IO(work_a)->build_args.flags);
}

// The connection of loss_conn with ECN in use.
static void ecn_conn(embed_u8 *w)
{
    loss_conn(w);
    IO(w)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
}

// RFC 3168 sec 6.1.2: "the TCP source halves the congestion window "cwnd" and reduces the slow start
// threshold "ssthresh"." The cut of a congestion event gives ssthresh, and the sender owes CWR on the
// next new data. "TCP should not react to congestion indications more than once every window of data", so a
// second echo inside the window changes nothing, and one past it cuts again.
//
// RFC 3168 sec 5: "the congestion control algorithms followed at the end-systems MUST be essentially the same as the
// congestion control response to a *single* dropped packet."
void test_an_ecn_echo_cuts_cwnd_once_per_window_of_data(void)
{
    ecn_conn(work_a);
    IO(work_a)->ctl.bytes_acked = 300u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.bytes_acked);
    TEST_ASSERT_EQUAL_UINT32(9999u, IO(work_a)->ctl.ecn_recover);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_RECOVER_SET) != 0u);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);

    IO(work_a)->vars.snd_una = 10000u;
    IO(work_a)->timer_args.flight = 4000u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(CC_CUT(8000u), IO(work_a)->ctl.cwnd, "a second echo in one window cut cwnd again");

    IO(work_a)->vars.snd_una = 10001u;
    IO(work_a)->vars.snd_nxt = 14000u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(4000u), IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(13999u, IO(work_a)->ctl.ecn_recover);
}

// RFC 3168 sec 6.1.2, "once every window of data", and not for ever: the mark of the last cut goes once SND.UNA is past
// it. An echo more than 2^31 octets later thus still cuts.
void test_an_ecn_echo_still_cuts_past_half_of_the_sequence_space(void)
{
    ecn_conn(work_a);
    TcpCc.ecn(work_a);
    IO(work_a)->vars.snd_una = 10000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_RECOVER_SET) != 0u);
    for (embed_u32 step = 0u; step < 5u; step++)
    {
        IO(work_a)->vars.snd_una += 0x20000000u;
        IO(work_a)->vars.snd_nxt = IO(work_a)->vars.snd_una + 8000u;
        TcpCc.recover(work_a);
        TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_RECOVER_SET) == 0u);
    }
    IO(work_a)->ctl.cwnd = 10000u;
    IO(work_a)->timer_args.flight = 8000u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->ctl.cwnd < 10000u, "an old mark held the cut back");
}

// Equation (4) keeps ssthresh at two segments or more. RFC 3168: "The sending TCP SHOULD NOT increase the
// congestion window in response to the receipt of an ECN-Echo ACK packet." RFC 9438 sec 4.6 takes
// cwnd down to the cut, and no lower than SMSS, with IDEMIP_ENABLE_TCP_CUBIC.
// RFC 9438 sec 4.6: "CUBIC MUST continue to reduce _cwnd_ in response to congestion events detected by ECN-Echo ACKs
// until it reaches a value of 1 SMSS."
void test_an_ecn_echo_never_raises_cwnd_and_keeps_ssthresh_at_two_segments(void)
{
    ecn_conn(work_a);
    IO(work_a)->timer_args.flight = 600u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_CUBIC ? 500u : 1000u, IO(work_a)->ctl.cwnd);

    ecn_conn(work_a);
    IO(work_a)->ctl.cwnd = 800u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(800u, IO(work_a)->ctl.cwnd);
}

// A loss already cut the window: fast recovery runs, or a timeout cut it and SND.UNA is not past the octets of that
// time. The echo then changes nothing. Once SND.UNA is past them, an echo cuts. A recover with no cut holds none back.
void test_an_ecn_echo_inside_a_window_that_a_loss_cut_changes_nothing(void)
{
    ecn_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVERY;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) == 0u);

    ecn_conn(work_a);
    TcpTimer.rtx_expire(work_a);
    IO(work_a)->ctl.cwnd = 6000u; // slow start had some of its acknowledgments
    IO(work_a)->vars.snd_una = IO(work_a)->vars.snd_nxt;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32(6000u, IO(work_a)->ctl.cwnd);
    IO(work_a)->vars.snd_una++;
    IO(work_a)->vars.snd_nxt += 4000u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_LESS_THAN_UINT32(6000u, IO(work_a)->ctl.cwnd);

    ecn_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    IO(work_a)->ctl.recover = 2999u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32(CC_CUT(8000u), IO(work_a)->ctl.cwnd);
}

// RFC 3168: "the sending TCP MUST reset the retransmit timer on receiving the ECN-Echo packet when the congestion
// window is one." A connection with no RTO yet takes the initial one of RFC 6298 sec 2.1.
void test_an_ecn_echo_at_a_window_of_one_segment_resets_the_retransmission_timer(void)
{
    ecn_conn(work_a);
    IO(work_a)->ctl.cwnd = 500u;
    IO(work_a)->ctl.rto = 3000u;
    IO(work_a)->timer_args.now_ms = 1000u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(500u, IO(work_a)->ctl.cwnd, "the echo raised cwnd");

    ecn_conn(work_a);
    IO(work_a)->ctl.cwnd = 500u;
    IO(work_a)->ctl.rto = 0u;
    IO(work_a)->timer_args.now_ms = 1000u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rto);
    TEST_ASSERT_EQUAL_UINT32(1000u + (embed_u32)IDEMIP_TCP_RTO_INIT_MS, IO(work_a)->ctl.rtx_deadline);
}

// A connection without ECN takes no echo, and a zero segment size has no window to cut.
void test_cc_ecn_changes_nothing_without_ecn_and_refuses_a_zero_segment_size(void)
{
    loss_conn(work_a);
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->ctl.flags);

    ecn_conn(work_a);
    IO(work_a)->timer_args.smss = 0u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
}

// RFC 3168 sec 6.1.2: "When an ECN-Capable TCP sender reduces its congestion window for any reason
// (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP
// sender sets the CWR flag in the TCP header of the first new data packet sent after the window
// reduction." A connection without ECN owes none.
void test_a_timeout_and_a_fast_retransmit_owe_cwr_on_an_ecn_connection(void)
{
    ecn_conn(work_a);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);

    loss_conn(work_a);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) == 0u);

    ecn_conn(work_a);
    for (int i = 0; i < 3; i++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);

#if !IDEMIP_ENABLE_TCP_RACK
    // With RACK, rack_ack starts the fast retransmit of a connection with SACK, and its suite checks
    // the CWR that it owes.
    sack_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    sacked(work_a, 0u, 2500u, 3000u);
    sacked(work_a, 1u, 3500u, 4000u);
    sacked(work_a, 2u, 4500u, 5000u);
    TcpCc.dupack(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);
#endif
}

// Sec 6.1.3: every ACK carries the echo that the receiver owes, so the acknowledgment, the delayed
// acknowledgment and the keep-alive probe each set ECE.
void test_every_acknowledgment_of_the_timers_carries_the_owed_echo(void)
{
    const embed_u16 owed = (embed_u16)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_ECE_OWED);
    conn(work_a, 100u, 140u, 4096u);
    IO(work_a)->vars.rcv_nxt = 500u;
    IO(work_a)->ctl.flags = owed;
    TcpOut.ack(work_a);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->reply.flags);

    delack_conn(work_a);
    IO(work_a)->ctl.flags = owed;
    TcpTimer.delack_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.delack);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->reply.flags);

    idle_conn(work_a, 9u);
    IO(work_a)->ctl.flags = owed;
    IO(work_a)->timer_args.now_ms = 7201000u;
    TcpTimer.keep_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.keep.probe);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->reply.flags);
}

// A build without IDEMIP_ENABLE_TCP_EFF_MSS refuses every mss and reports zero for both values.
#define MSS_STATUS (IDEMIP_ENABLE_TCP_EFF_MSS ? IDEMIP_OK : IDEMIP_ERR)
#define MSS_VALUE(value_) (IDEMIP_ENABLE_TCP_EFF_MSS ? (value_) : 0u)

// One mss on a cleared borrow.
static IdemIpStatus run_mss(TcpOutMssArgs args)
{
    TcpOut.clear(work_a);
    IO(work_a)->mss_args = args;
    TcpOut.mss(work_a);
    return IO(work_a)->status;
}

// RFC 9293 sec 3.7.1 MUST-16: "Eff.snd.MSS = min(SendMSS+20, MMS_S) - TCPhdrsize - IPoptionsize".
// With no option, the smaller of the two bounds sets it, less the fixed TCP header.
//
// RFC 1191 sec 3.1: "hosts SHOULD no longer lower the value they send"
void test_mss_is_the_smaller_of_send_mss_plus_twenty_and_mms_s_less_twenty(void)
{
    TEST_ASSERT_EQUAL_INT(
        MSS_STATUS, run_mss((TcpOutMssArgs){.send_mss = 1460u, .mms_s = 1480u, .emtu_r = 1500u, .ip_version = 4u}));
    TEST_ASSERT_EQUAL_UINT16(MSS_VALUE(1460u), IO(work_a)->res.eff_snd_mss);
    TEST_ASSERT_EQUAL_UINT16(MSS_VALUE(1460u), IO(work_a)->res.mss_option);

    TEST_ASSERT_EQUAL_INT(
        MSS_STATUS, run_mss((TcpOutMssArgs){.send_mss = 1460u, .mms_s = 556u, .emtu_r = 1500u, .ip_version = 4u}));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(536u), IO(work_a)->res.eff_snd_mss, "MMS_S is the smaller bound");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(1460u), IO(work_a)->res.mss_option, "a low path MTU lowered the option");

    TEST_ASSERT_EQUAL_INT(
        MSS_STATUS, run_mss((TcpOutMssArgs){.send_mss = 1000u, .mms_s = 1480u, .emtu_r = 1500u, .ip_version = 4u}));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(1000u), IO(work_a)->res.eff_snd_mss, "SendMSS is the smaller bound");
}

// MUST-15: with no MSS Option, "a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for
// IPv6". MUST-67 holds the MSS Option at MMS_R - 20, and MMS_R is EMTU_R less the fixed IP header.
void test_mss_takes_the_must15_default_when_the_syn_carried_no_mss_option(void)
{
    TEST_ASSERT_EQUAL_INT(MSS_STATUS, run_mss((TcpOutMssArgs){.mms_s = 1480u, .emtu_r = 1500u, .ip_version = 4u}));
    TEST_ASSERT_EQUAL_UINT16(MSS_VALUE((embed_u16)IDEMIP_IPV4_DEFAULT_SEND_MSS), IO(work_a)->res.eff_snd_mss);

    TEST_ASSERT_EQUAL_INT(MSS_STATUS, run_mss((TcpOutMssArgs){.mms_s = 1460u, .emtu_r = 1500u, .ip_version = 6u}));
    TEST_ASSERT_EQUAL_UINT16(MSS_VALUE((embed_u16)IDEMIP_IPV6_DEFAULT_SEND_MSS), IO(work_a)->res.eff_snd_mss);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(1440u), IO(work_a)->res.mss_option, "1500 less 40 and 20");
}

// RFC 6691 sec 2: "the sender MUST reduce the TCP data length to account for any IP or TCP options
// that it is including", while the MSS Option value "SHOULD NOT be decreased to account for any
// possible IP or TCP options". The kinds that only a SYN carries cost a data segment nothing.
void test_mss_subtracts_the_options_of_the_segment_and_the_mss_option_does_not(void)
{
    const TcpOutMssArgs base = {.send_mss = 1460u, .mms_s = 1480u, .emtu_r = 1500u, .ip_version = 4u};

    TcpOutMssArgs args = base;
    args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_TS;
    TEST_ASSERT_EQUAL_INT(MSS_STATUS, run_mss(args));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(1448u), IO(work_a)->res.eff_snd_mss, "Timestamps take 12 octets");
    TEST_ASSERT_EQUAL_UINT16(MSS_VALUE(1460u), IO(work_a)->res.mss_option);

    args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK);
    args.sack_blocks = 3u;
    TEST_ASSERT_EQUAL_INT(MSS_STATUS, run_mss(args));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(1420u), IO(work_a)->res.eff_snd_mss, "three SACK blocks take 28 more");

    args = base;
    args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_WS | IDEMIP_TCP_OUT_OPT_SACK_PERM);
    TEST_ASSERT_EQUAL_INT(MSS_STATUS, run_mss(args));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(1460u), IO(work_a)->res.eff_snd_mss, "the SYN-only kinds cost no data");

    args = base;
    args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_TS;
    args.ip_opts_len = 8u;
    TEST_ASSERT_EQUAL_INT(MSS_STATUS, run_mss(args));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(MSS_VALUE(1440u), IO(work_a)->res.eff_snd_mss, "IPoptionsize comes off too");
}

// A version with no fixed header, more SACK blocks than the option holds, options past the forty
// octets of RFC 9293 sec 3.1, and bounds that leave no data octet are all ERR with both values zero.
void test_mss_refuses_what_no_segment_fits(void)
{
    const TcpOutMssArgs base = {.send_mss = 1460u, .mms_s = 1480u, .emtu_r = 1500u, .ip_version = 4u};

    TcpOutMssArgs args = base;
    args.ip_version = 5u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, run_mss(args));

    args = base;
    args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_SACK;
    args.sack_blocks = (embed_u8)(IDEMIP_TCP_SACK_BLOCKS_MAX + 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, run_mss(args));

    args = base;
    args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK);
    args.sack_blocks = (embed_u8)IDEMIP_TCP_SACK_BLOCKS_MAX;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, run_mss(args), "Timestamps and four SACK blocks exceed forty octets");

    args = base;
    args.mms_s = (embed_u16)IDEMIP_TCP_HDR_LEN;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, run_mss(args), "an MMS_S of the bare header carries no data");

    args = base;
    args.emtu_r = (embed_u16)(IDEMIP_IPV4_HDR_LEN + IDEMIP_TCP_HDR_LEN);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, run_mss(args), "an EMTU_R of the bare headers gives no MSS Option");
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.eff_snd_mss);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.mss_option);
}

// --- RFC 8985 RACK-TLP -----------------------------------------------------------

// A connection with SACK and nothing in flight, with an SRTT of 100, an RTO of 1000 and an offered
// window of 20000.
static void rack_conn(embed_u8 *w)
{
    conn(w, 2000u, 2000u, 20000u);
    IO(w)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
    IO(w)->ctl.cwnd = 10000u;
    IO(w)->ctl.ssthresh = 65535u;
    IO(w)->ctl.srtt = 100u;
    IO(w)->ctl.rto = 1000u;
    IO(w)->timer_args.smss = 500u;
    IO(w)->send_args.eff_snd_mss = 500u;
    IO(w)->rack_args = (TcpOutRackArgs){0};
}

// rack_sent on [seq, seq + len) at now.
static void rack_send(embed_u8 *w, embed_u32 seq, embed_u32 len, embed_u32 now)
{
    IO(w)->rack_args.seq = seq;
    IO(w)->rack_args.len = len;
    IO(w)->timer_args.now_ms = now;
    TcpRack.sent(w);
}

// count new segments of 500 octets from SND.NXT, the first at now and each next one step later. Each
// moves SND.NXT, then goes to rack_sent, as a caller records a segment after it sends it.
static void rack_flight(embed_u8 *w, embed_u32 count, embed_u32 now, embed_u32 step)
{
    for (embed_u32 i = 0u; i < count; i++)
    {
        IO(w)->vars.snd_nxt += 500u;
        rack_send(w, IO(w)->vars.snd_nxt - 500u, 500u, now + (i * step));
    }
}

// An ACK that moves SND.UNA to una at now, as tcp_in leaves it, then rack_ack. FlightSize is the one
// before the ACK.
static void rack_ack_at(embed_u8 *w, embed_u32 una, embed_u32 now)
{
    IO(w)->timer_args.flight = IO(w)->vars.snd_nxt - IO(w)->vars.snd_una;
    IO(w)->timer_args.acked = una - IO(w)->vars.snd_una;
    IO(w)->vars.snd_una = una;
    IO(w)->timer_args.now_ms = now;
    TcpRack.ack(w);
}

// A build without IDEMIP_ENABLE_TCP_RACK reports ERR from each RACK entry.
void test_the_rack_entries_need_their_build_feature(void)
{
    const int want = IDEMIP_ENABLE_TCP_RACK ? IDEMIP_OK : IDEMIP_ERR;
    rack_conn(work_a);
    rack_send(work_a, 2000u, 500u, 1000u);
    TEST_ASSERT_EQUAL_INT(want, IO(work_a)->status);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_INT(want, IO(work_a)->status);
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_INT(want, IO(work_a)->status);
}

#if IDEMIP_ENABLE_TCP_RACK
// The slot of the segment at position index of the list.
static embed_u8 rack_at(embed_u8 *w, embed_u8 index)
{
    embed_u8 slot = IO(w)->ctl.rack_head;
    for (embed_u8 i = 0u; i < index; i++)
    {
        slot = IO(w)->ctl.rack_seg_next[slot];
    }
    return slot;
}

#define SEG_END(w, i) (IO(w)->ctl.rack_seg_end[rack_at((w), (i))])
#define SEG_TS(w, i) (IO(w)->ctl.rack_seg_ts[rack_at((w), (i))])
#define SEG_FLAGS(w, i) (IO(w)->ctl.rack_seg_flags[rack_at((w), (i))])
#define SEG_HAS(w, i, bit_) ((SEG_FLAGS((w), (i)) & (bit_)) != 0u)
#define RACK_HAS(w, bit_) ((IO(w)->ctl.rack_flags & (bit_)) != 0u)
#define TIMER_OFF ((embed_u32)IDEMIP_TCP_TIMER_OFF)

// RFC 8985 sec 4: "The connection MUST use selective acknowledgment (SACK) options". A connection
// without SACK keeps no table. An entry with no octets or no SMSS refuses, and a timer that does not
// run does nothing.
void test_rack_leaves_a_connection_without_sack_alone(void)
{
    rack_conn(work_a);
    IO(work_a)->ctl.flags = 0u;
    rack_send(work_a, 2000u, 500u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.rack_reo_mult);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.rack);
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_PTO, IO(work_a)->ctl.rack_timer);

    rack_conn(work_a);
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.tlp);
    rack_send(work_a, 2000u, 0u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->timer_args.smss = 0u;
    TcpRack.ack(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// sec 6.1: "Upon transmitting a new segment ... record the time in Segment.xmit_ts and set
// Segment.lost to FALSE." sec 7.2 starts the PTO after new data: 2*SRTT, and TLP.max_ack_delay of 200
// more with one segment in flight. The RTO stops. A segment past octets that went out unrecorded is ERR.
//
// RFC 8985 sec 8: "When arming a RACK reordering timer or TLP PTO timer, the sender SHOULD cancel any other pending
// timers."
void test_rack_sent_records_each_segment_and_starts_the_pto(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 1u, 1000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.rack_first_seq);
    TEST_ASSERT_EQUAL_UINT32(2500u, SEG_END(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(1000u, SEG_TS(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_SEG_USED, SEG_FLAGS(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IO(work_a)->ctl.rack_reo_mult, "RACK.reo_wnd_mult starts at 1");
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.rack_fack);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_PTO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(1400u, IO(work_a)->ctl.rack_deadline);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rtx_deadline);

    rack_flight(work_a, 1u, 1010u, 0u);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1210u, IO(work_a)->ctl.rack_deadline, "two segments take 2*SRTT");

    rack_send(work_a, 3500u, 500u, 1020u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.rack_count);
}

// With each slot in use, new data is BUSY and changes nothing, and send and sack_next offer none. A
// retransmission still records its time.
void test_a_full_table_holds_new_data_back(void)
{
    rack_conn(work_a);
    rack_flight(work_a, IDEMIP_TCP_RACK_SEGS, 1000u, 1u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_SEGS, IO(work_a)->ctl.rack_count);
    const embed_u32 nxt = IO(work_a)->vars.snd_nxt;
    rack_send(work_a, nxt, 500u, 2000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_SEGS, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(nxt, SEG_END(work_a, (embed_u8)(IDEMIP_TCP_RACK_SEGS - 1u)));

    IO(work_a)->ctl.cwnd = 30000u;
    IO(work_a)->send_args.queued = 1000u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.usable);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg.len);
    TEST_ASSERT_FALSE(IO(work_a)->res.seg.fresh);

    rack_send(work_a, 2000u, 500u, 2100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_EQUAL_UINT32(2100u, SEG_TS(work_a, 0u));
}

// sec 6.2 steps 1 to 3 on a cumulative ACK of both segments: they leave the list, RACK.segment is the
// one sent last, RACK.rtt and RACK.min_RTT are its RTT of 90, and RACK.fack is SND.UNA. Nothing is
// outstanding, so no timer runs.
void test_a_cumulative_ack_delivers_the_segments_below_it(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    rack_ack_at(work_a, 3000u, 1100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rack_first_seq);
    TEST_ASSERT_EQUAL_UINT32(90000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1010u, IO(work_a)->ctl.rack_xmit_ts);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rack_end_seq);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rack_fack);
    TEST_ASSERT_EQUAL_UINT32(90000u, IO(work_a)->ctl.rack_min_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1100u, IO(work_a)->ctl.rack_min_rtt_ms);
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_SEEN | IDEMIP_TCP_RACK_RTT_SAMPLE));
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_REORDERING));
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rack_deadline);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rtx_deadline);
}

// Four segments 10 ms apart from 1000, and an ACK at 1200 that SACKs the third.
static void hole_flight(embed_u8 *w)
{
    rack_conn(w);
    rack_flight(w, 4u, 1000u, 10u);
    sacked(w, 0u, 3000u, 3500u);
    rack_ack_at(w, 2000u, 1200u);
}

// sec 6.2. The SACK delivers the third segment, sent at 1020, so RACK.rtt and RACK.min_RTT are 180. No
// reordering was seen and one segment is SACKed, so the window is RACK.min_RTT/4, 45. The two segments
// sent before RACK.segment wait, the later one until 1010 + 180 + 45. The fourth went after it. New data
// starts no PTO while a segment is SACKed.
//
// RFC 8985 sec 3.3.2: "Otherwise, the reordering window SHOULD start from a small fraction of the round-trip time or
// zero if no round-trip time estimate is available."
// RFC 8985 sec 6.2: "For timely loss detection, it is RECOMMENDED that the sender install a reordering timer."
void test_a_sack_arms_the_reordering_timer_for_the_segments_sent_before_it(void)
{
    hole_flight(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 2u, IDEMIP_TCP_RACK_SEG_SACKED));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT32(180000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(180000u, IO(work_a)->ctl.rack_min_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1020u, IO(work_a)->ctl.rack_xmit_ts);
    TEST_ASSERT_EQUAL_UINT32(3500u, IO(work_a)->ctl.rack_end_seq);
    TEST_ASSERT_EQUAL_UINT32(3500u, IO(work_a)->ctl.rack_fack);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_REO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(1235u, IO(work_a)->ctl.rack_deadline);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rtx_deadline);

    rack_flight(work_a, 1u, 1210u, 0u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_REO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(1235u, IO(work_a)->ctl.rack_deadline);
}

// The reordering timer expires at 1235 and the first two segments are lost. sec 9.3 leaves the response
// to congestion control, so the first mark starts RFC 6675 step (4)'s recovery with the fast
// retransmit of the first segment, with the ssthresh of a congestion event. RFC 9937 sets cwnd to the
// inflight of 500 and the forced SMSS. Without RFC 9937, RFC 6675 step (4.2) sets cwnd to ssthresh. The
// RTO takes over, and CWR is owed.
//
// RFC 8985 sec 1: "it is RECOMMENDED as an alternative to that earlier approach."
void test_the_reordering_timer_marks_the_late_segments_lost_and_starts_recovery(void)
{
    hole_flight(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    IO(work_a)->timer_args.now_ms = 1235u;
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 1u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 3u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32(3999u, IO(work_a)->ctl.recover);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u);
    TEST_ASSERT_EQUAL_UINT32(CC_SSTHRESH(2000u, 500u), IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_PRR ? 1000u : CC_SSTHRESH(2000u, 500u), IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rack_deadline);
    TEST_ASSERT_EQUAL_UINT32(2235u, IO(work_a)->ctl.rtx_deadline);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);
}

// The retransmission of the first segment comes back at 1300, sooner than RACK.min_RTT after it went,
// so step 2 takes no RTT from it. sack_next gives the second lost segment once cwnd less inflight
// allows. The second retransmission comes back at 1600, and the fourth segment, sent at 1030, is lost
// too. A loss in the same recovery takes no second response.
//
// RFC 8985 sec 9.3: "A segment marked as lost by RACK-TLP MUST NOT be retransmitted until congestion control deems this
// appropriate."
void test_a_recovery_retransmits_what_rack_marked_lost_as_cwnd_allows(void)
{
    hole_flight(work_a);
    IO(work_a)->timer_args.now_ms = 1235u;
    TcpRack.expire(work_a);
    rack_send(work_a, 2000u, 500u, 1240u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT32(1240u, SEG_TS(work_a, 0u));
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->res.pipe);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg.len);

    rack_ack_at(work_a, 2500u, 1300u);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.rack_first_seq);
    TEST_ASSERT_EQUAL_UINT32(180000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1020u, IO(work_a)->ctl.rack_xmit_ts);
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_REORDERING));
    TEST_ASSERT_EQUAL_UINT32(CC_SSTHRESH(2000u, 500u), IO(work_a)->ctl.cwnd);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.pipe);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_FALSE(IO(work_a)->res.seg.fresh);

    rack_send(work_a, 2500u, 500u, 1310u);
    IO(work_a)->ctl.ssthresh = 3000u;
    rack_ack_at(work_a, 3000u, 1600u);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 1u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT32(290000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1310u, IO(work_a)->ctl.rack_xmit_ts);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3000u, IO(work_a)->ctl.ssthresh, "a loss in the recovery reduced again");
    TEST_ASSERT_EQUAL_UINT32(3999u, IO(work_a)->ctl.recover);
}

// RFC 8985 sec 9.3, without PRR: "when RACK-TLP detects a lost retransmission, the congestion control MUST
// trigger an additional congestion response". The retransmission of the second
// segment at 1250 arrives, and the one of the first, sent before it at 1240, is lost. RFC 9937 paces
// the window of a fast recovery in its place.
void test_a_lost_retransmission_in_fast_recovery_reduces_again_without_prr(void)
{
    hole_flight(work_a);
    IO(work_a)->timer_args.now_ms = 1235u;
    TcpRack.expire(work_a);
    rack_send(work_a, 2000u, 500u, 1240u);
    rack_send(work_a, 2500u, 500u, 1250u);
    IO(work_a)->ctl.ssthresh = 3000u;
    sacked(work_a, 0u, 2500u, 3500u);
    rack_ack_at(work_a, 2000u, 1600u);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 3u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT32(350000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_PRR ? 3000u : CC_SSTHRESH(2000u, 500u), IO(work_a)->ctl.ssthresh);
}

// RTO recovery runs until an ACK covers recover. A lost retransmission there takes the additional
// response with RFC 9937 too, since PRR paces fast recovery alone. cwnd does not rise to ssthresh.
//
// RFC 5681 sec 4.3: "cwnd (and ssthresh) MUST be lowered twice in this case."
void test_a_lost_retransmission_in_rto_recovery_reduces_again(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 3u, 1000u, 100u);
    IO(work_a)->timer_args.now_ms = 2500u;
    IO(work_a)->timer_args.flight = 1500u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    rack_send(work_a, 2000u, 500u, 2510u);
    rack_send(work_a, 2500u, 500u, 2520u);
    IO(work_a)->ctl.ssthresh = 5000u;
    IO(work_a)->ctl.cwnd = 3000u;
    sacked(work_a, 0u, 2500u, 3000u);
    rack_ack_at(work_a, 2000u, 2700u);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT32(CC_SSTHRESH(1500u, 500u), IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(CC_SSTHRESH(1500u, 500u), IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(3499u, IO(work_a)->ctl.recover);
}

// sec 6.3, after RFC 2018's "After a retransmit timeout the data sender SHOULD turn off all of the
// SACKed bits". The first segment is lost, and each other one where RACK.rtt and the reordering window
// have passed since it went. TLP resets, and the RTO takes the place of the RACK timer.
void test_an_rto_clears_the_sacked_marks_and_marks_the_old_segments_lost(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 3u, 1000u, 100u);
    SEG_FLAGS(work_a, 2u) |= (embed_u8)IDEMIP_TCP_RACK_SEG_SACKED;
    IO(work_a)->ctl.rack_rtt_us = 250000u;
    IO(work_a)->ctl.rack_flags |= (embed_u8)(IDEMIP_TCP_RACK_TLP | IDEMIP_TCP_RACK_TLP_RETRANS);
    IO(work_a)->timer_args.now_ms = 1400u;
    IO(work_a)->timer_args.flight = 1500u;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 1u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 2u, IDEMIP_TCP_RACK_SEG_LOST | IDEMIP_TCP_RACK_SEG_SACKED));
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP | IDEMIP_TCP_RACK_TLP_RETRANS));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rack_deadline);
}

// sec 6.2 step 3: "If a never-retransmitted segment that's below RACK.fack is (selectively or
// cumulatively) acknowledged, it has been delivered out of order." RACK.rtt is the RTT of the segment
// delivered last, and RACK.xmit_ts stays with the one sent last. The SACKed segment excludes a PTO, so
// the RTO runs.
void test_a_segment_delivered_below_rack_fack_shows_reordering(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    sacked(work_a, 0u, 2500u, 3000u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rack_fack);
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_REORDERING));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1113u, IO(work_a)->ctl.rack_deadline, "1000 + 90 + 22.5, up to a millisecond");

    rack_ack_at(work_a, 2500u, 1105u);
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_REORDERING));
    TEST_ASSERT_EQUAL_UINT32(105000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1010u, IO(work_a)->ctl.rack_xmit_ts);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(90000u, IO(work_a)->ctl.rack_min_rtt_us, "a larger RTT moved the minimum");
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(2105u, IO(work_a)->ctl.rtx_deadline);
}

// sec 6.2 step 4: "If RACK.dsack_round is None AND any DSACK option is present on latest received ACK:
// RACK.dsack_round = SND.NXT RACK.reo_wnd_mult += 1 RACK.reo_wnd_persist = 16". A second D-SACK in
// the round changes nothing, and one after SND.UNA passes the round opens the next. The multiplier
// stops at 255.
//
// RFC 8985 sec 3.3.2: "The RACK reordering window SHOULD adaptively increase"
// RFC 8985 sec 4: "RACK DSACK-based reordering window adaptation is RECOMMENDED but is not required."
void test_a_dsack_widens_the_reordering_window_once_in_each_round(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    IO(work_a)->rack_args.dsack = EMBED_TRUE;
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.rack_reo_mult);
    TEST_ASSERT_EQUAL_UINT8(16u, IO(work_a)->ctl.rack_reo_persist);
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_DSACK_ROUND));
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rack_dsack_round);
    rack_ack_at(work_a, 2500u, 1110u);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.rack_reo_mult);
    rack_ack_at(work_a, 3000u, 1120u);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.rack_reo_mult);

    IO(work_a)->ctl.rack_reo_mult = 255u;
    IO(work_a)->ctl.rack_flags &= (embed_u8)~IDEMIP_TCP_RACK_DSACK_ROUND;
    rack_ack_at(work_a, 3000u, 1130u);
    TEST_ASSERT_EQUAL_UINT8(255u, IO(work_a)->ctl.rack_reo_mult);
}

// "Else if exiting Fast or RTO recovery: RACK.reo_wnd_persist -= 1 If RACK.reo_wnd_persist <= 0:
// RACK.reo_wnd_mult = 1". Each recovery that ends with no D-SACK counts down.
void test_the_widened_window_resets_after_the_recoveries_that_it_persists_for(void)
{
    rack_conn(work_a);
    IO(work_a)->ctl.rack_reo_mult = 3u;
    IO(work_a)->ctl.rack_reo_persist = 2u;
    for (embed_u8 round = 0u; round < 3u; round++)
    {
        IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVERY;
        rack_ack_at(work_a, 2000u, 1000u);
        IO(work_a)->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RECOVERY;
        rack_ack_at(work_a, 2000u, 1010u);
        TEST_ASSERT_EQUAL_UINT8((round == 0u) ? 1u : 0u, IO(work_a)->ctl.rack_reo_persist);
        TEST_ASSERT_EQUAL_UINT8((round == 0u) ? 3u : 1u, IO(work_a)->ctl.rack_reo_mult);
    }
}

// "If RACK.reordering_seen is FALSE: ... Else if RACK.segs_sacked >= DupThresh: Return 0". Three SACKed
// segments leave no window, so the two before them are lost at once, and the fast retransmit goes with
// the ACK.
//
// RFC 8985 sec 3.3.2: "The reordering window SHOULD be set to zero if no reordering has been observed on the connection
// so far"
void test_three_sacked_segments_leave_no_reordering_window(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 5u, 1000u, 10u);
    sacked(work_a, 0u, 3000u, 4500u);
    rack_ack_at(work_a, 2000u, 1200u);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 1u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT32(4499u, IO(work_a)->ctl.recover);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(2200u, IO(work_a)->ctl.rtx_deadline);

    // With reordering seen, the window is a quarter of the minimum RTT of 160, and the second segment has 10 ms more.
    rack_conn(work_a);
    rack_flight(work_a, 5u, 1000u, 10u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_REORDERING;
    sacked(work_a, 0u, 3000u, 4500u);
    rack_ack_at(work_a, 2000u, 1200u);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 1u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_REO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(1210u, IO(work_a)->ctl.rack_deadline);
}

// RACK.reo_wnd is "min(RACK.reo_wnd_mult * RACK.min_RTT / 4, SRTT)". A measurement above RACK.min_RTT
// inside its window leaves it.
//
// RFC 8985 sec 3.3.2: "The RACK reordering window MUST be bounded"
// RFC 8985 sec 3.3.2: "this bound SHOULD be SRTT."
void test_srtt_caps_the_reordering_window(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)(IDEMIP_TCP_RACK_REORDERING | IDEMIP_TCP_RACK_MIN_RTT);
    IO(work_a)->ctl.rack_min_rtt_us = 400000u;
    IO(work_a)->ctl.rack_min_rtt_ms = 1000u;
    IO(work_a)->ctl.srtt = 50u;
    sacked(work_a, 0u, 2500u, 3000u);
    rack_ack_at(work_a, 2000u, 1500u);
    TEST_ASSERT_EQUAL_UINT32(400000u, IO(work_a)->ctl.rack_min_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(490000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1540u, IO(work_a)->ctl.rack_deadline);
}

// Step 1's "windowed min-filtered estimate": a minimum older than IDEMIP_TCP_RACK_MIN_RTT_WIN_MS gives
// way to the next measurement, and a smaller one always takes its place.
void test_an_old_minimum_rtt_gives_way(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 1u, 400000u, 0u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_MIN_RTT;
    IO(work_a)->ctl.rack_min_rtt_us = 10000u;
    IO(work_a)->ctl.rack_min_rtt_ms = 1u;
    rack_ack_at(work_a, 2500u, 400100u);
    TEST_ASSERT_EQUAL_UINT32(100000u, IO(work_a)->ctl.rack_min_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(400100u, IO(work_a)->ctl.rack_min_rtt_ms);
    rack_flight(work_a, 1u, 400200u, 0u);
    rack_ack_at(work_a, 3000u, 400250u);
    TEST_ASSERT_EQUAL_UINT32(50000u, IO(work_a)->ctl.rack_min_rtt_us);
}

// A segment stamped one millisecond ahead of the clock has an age of zero, which is a round trip below 1 ms.
void test_a_clock_that_goes_back_gives_an_age_of_zero(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 4999u, 1u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)(IDEMIP_TCP_RACK_REORDERING | IDEMIP_TCP_RACK_MIN_RTT);
    IO(work_a)->ctl.rack_min_rtt_us = 1000000u;
    IO(work_a)->ctl.rack_min_rtt_ms = 4999u;
    IO(work_a)->ctl.srtt = 1000u;
    sacked(work_a, 0u, 2500u, 3000u);
    rack_ack_at(work_a, 2000u, 4999u);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_REO, IO(work_a)->ctl.rack_timer);
}

// A program that gives the milliseconds alone. A round trip inside one of them is not zero, so a segment that is late
// has the window of the timer, and it is not lost at once.
void test_a_round_trip_inside_a_millisecond_leaves_a_window(void)
{
    rack_conn(work_a);
    IO(work_a)->ctl.srtt = 1u;
    rack_flight(work_a, 2u, 1000u, 0u);
    sacked(work_a, 0u, 2500u, 3000u);
    rack_ack_at(work_a, 2000u, 1000u);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.rack_min_rtt_us);
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT32(1002u, IO(work_a)->ctl.rack_deadline);
}

// An age and a window have 32 bits of microseconds, which is 71 minutes. A longer one stays at the most.
void test_an_age_and_a_window_hold_to_32_bits(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)(IDEMIP_TCP_RACK_REORDERING | IDEMIP_TCP_RACK_MIN_RTT);
    IO(work_a)->ctl.rack_min_rtt_us = 0xFFFFFFFFu;
    IO(work_a)->ctl.rack_min_rtt_ms = 4400000u;
    IO(work_a)->ctl.rack_reo_mult = 255u;
    IO(work_a)->ctl.srtt = 0xFFFFFFFFu;
    sacked(work_a, 0u, 2500u, 3000u);
    rack_ack_at(work_a, 2000u, 4400000u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(4400000u + 4294968u, IO(work_a)->ctl.rack_deadline);
    // The round trip of an earlier segment and the window go past 32 bits together, and the timer waits for the most.
    IO(work_a)->ctl.rack_seg_ts[rack_at(work_a, 0u)] = 4399999u;
    IO(work_a)->ctl.rack_xmit_ts = 4400000u;
    IO(work_a)->timer_args.now_ms = 4400001u;
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(4400001u + 4294968u, IO(work_a)->ctl.rack_deadline);
}

// The clock of embed_clock.h at a microsecond, and the millisecond of the same time.
static embed_u32 clock_at(embed_u8 *w, embed_u32 us)
{
    IO(w)->rack_args.now_ticks = us * (embed_u32)EMBED_CLOCK_TICKS_PER_MICRO;
    return us / 1000u;
}

// Two segments 50 us apart on a link with a round trip of 350 us, and the second one arrives first. A millisecond has
// all of it. The window is a quarter of the round trip, 87 us, so the first one is late at 437 us and not at 400.
static void fast_link(embed_u8 *w)
{
    rack_conn(w);
    IO(w)->ctl.srtt = 1u;
    IO(w)->vars.snd_nxt += 1000u;
    rack_send(w, 2000u, 500u, clock_at(w, 1000100u));
    rack_send(w, 2500u, 500u, clock_at(w, 1000150u));
    sacked(w, 0u, 2500u, 3000u);
    rack_ack_at(w, 2000u, clock_at(w, 1000500u));
}

// A probe of 980 octets at SND.UNA, and @p behind segments of 500 after it.
static void probe_flight(embed_u8 *w, embed_u32 behind)
{
    rack_conn(w);
    IO(w)->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_ECN_OK);
    IO(w)->ctl.eff_pmtu = 540u;
    IO(w)->ctl.search_low = 540u;
    IO(w)->ctl.search_high = 1500u;
    IO(w)->ctl.probe_size = 1020u;
    IO(w)->ctl.probe_len = 980u;
    IO(w)->ctl.probe_seq = 2000u;
    IO(w)->vars.snd_nxt = 2980u;
    rack_send(w, 2000u, 980u, 1000u);
    rack_flight(w, behind, 1000u, 0u);
}

// The peer has each segment but the probe. The path did not take its size, and nothing says that it is full. The octets
// of the probe go again in segments of the known size, and the window stays.
//
// RFC 4821 sec 4: "Normal congestion control algorithms MUST remain in effect under all conditions except when only an
// isolated probe packet is detected as lost."
// RFC 4821 sec 4: "In this case alone, the normal congestion (window or data rate) reduction SHOULD be suppressed."
// RFC 4821 sec 7.6.2: "In this case alone, the loss SHOULD NOT be interpreted as congestion signal."
// RFC 4821 sec 7.6.2: "A probe failure event is the one situation under which the Packetization Layer SHOULD ignore
// loss as a congestion signal."
// RFC 4821 sec 4: "Suppressed congestion control MUST be rate limited such that it occurs less frequently than the
// worst-case loss rate for TCP congestion control at a comparable data rate over the same path"
// RFC 4821 sec 4: "This SHOULD be enforced by requiring a minimum headway between a suppressed congestion adjustment
// (due to a failed probe) and the next attempted probe, which is equal to one round-trip time for each packet permitted
// by the congestion window."
// RFC 4821 sec 7.6.2: "PLPMTUD MUST NOT probe again until an interval that is larger than the expected interval between
// congestion control events."
// RFC 4821 sec 7.6.2: "it is REQUIRED that probe failure events be less frequent than the normal period for losses
// under standard congestion control."
void test_a_lone_lost_probe_leaves_the_window(void)
{
    probe_flight(work_a, 4u);
    sacked(work_a, 0u, 2980u, 4480u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(10000u, IO(work_a)->ctl.cwnd, "the loss of the probe alone is no congestion");
    TEST_ASSERT_EQUAL_UINT32(65535u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_HEX16(0u, IO(work_a)->ctl.flags & (IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_CWR_OWED |
                                                         IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN));
    TEST_ASSERT_EQUAL_UINT16(1019u, IO(work_a)->ctl.search_high);
    // Twenty packets in the window, and twenty round trips of 100 ms.
    TEST_ASSERT_EQUAL_UINT32(1100u + (100u * (10000u / 500u)), IO(work_a)->ctl.pmtu_deadline);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    rack_send(work_a, 2000u, 500u, 1100u);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(480u, IO(work_a)->res.seg.len);
    rack_send(work_a, 2500u, 480u, 1100u);

    // A segment that is lost after that is a sign of congestion.
    rack_flight(work_a, 3u, 1150u, 0u);
    sacked(work_a, 1u, 4980u, 6480u);
    rack_ack_at(work_a, 2000u, 1260u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_RECOVERY, IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->ctl.ssthresh < 10000u, "the other loss has the standard response");
}

// RFC 4821 sec 7.6.4: "The presence of other losses near the loss of the probe may indicate that the probe was lost due
// to congestion rather than due to an MTU limitation."
// RFC 4821 sec 4: "If any other data loss is detected, standard congestion control MUST take place."
void test_a_probe_lost_with_another_segment_cuts_the_window_and_goes_again(void)
{
    probe_flight(work_a, 4u);
    sacked(work_a, 0u, 3480u, 4980u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_RECOVERY, IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    TEST_ASSERT_TRUE(IO(work_a)->ctl.ssthresh < 10000u);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1500u, IO(work_a)->ctl.search_high, "the path can take the size");
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_PROBE_AGAIN,
                            IO(work_a)->ctl.flags & (IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN));
}

// The segment ahead of the probe is lost, and the peer has the probe. The loss is one of congestion, and it says
// nothing of the size of the probe.
//
// RFC 4821 sec 7.6.4: "the same-sized probe SHOULD be attempted again as soon as the probing preconditions are met"
void test_a_loss_ahead_of_a_probe_cuts_the_window(void)
{
    probe_flight(work_a, 4u);
    IO(work_a)->ctl.probe_seq = 2980u;
    IO(work_a)->ctl.probe_len = 500u;
    sacked(work_a, 0u, 2980u, 4480u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_RECOVERY, IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY);
    TEST_ASSERT_TRUE(IO(work_a)->ctl.ssthresh < 10000u);
    TEST_ASSERT_EQUAL_UINT16(1500u, IO(work_a)->ctl.search_high);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_CTL_PROBE_AGAIN,
                            IO(work_a)->ctl.flags & (IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN));
}

// SND.UNA is still in the window of an earlier timeout, which cut cwnd. The octets of the probe go again in small
// segments, and their ACK is no sign that the path takes the size of the probe.
void test_a_probe_lost_in_the_window_of_a_timeout_is_a_failure(void)
{
    probe_flight(work_a, 4u);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    IO(work_a)->ctl.recover = 2400u;
    sacked(work_a, 0u, 2980u, 4480u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_HEX16(0u, IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_PROBE);
    TEST_ASSERT_EQUAL_UINT16(1019u, IO(work_a)->ctl.search_high);
    IO(work_a)->vars.snd_una = 4980u;
    IO(work_a)->pmtu_args.mtu = 0u;
    TcpPmtu.acked(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(540u, IO(work_a)->ctl.eff_pmtu, "no segment of the size of the probe arrived");
}

// RFC 8985 sec 4: "the sender MUST store its most recent transmission time with a timestamp whose granularity is finer
// than 1/4 of the minimum RTT of the connection."
void test_a_segment_that_is_late_by_microseconds_is_not_lost(void)
{
    fast_link(work_a);
    TEST_ASSERT_FALSE_MESSAGE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST), "it is late and not lost");
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_REO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(1001u, IO(work_a)->ctl.rack_deadline);
    // It arrives 20 us later. The connection saw two segments change places, and it sends nothing again.
    rack_ack_at(work_a, 3000u, clock_at(work_a, 1000520u));
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_REORDERING));
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
    // A program that stops the reading of its clock leaves the milliseconds, and 21 ms are past the window.
    fast_link(work_a);
    IO(work_a)->rack_args.now_ticks = 0u;
    rack_ack_at(work_a, 2000u, 1021u);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    // One that never arrives is lost when the timer of the window ends.
    fast_link(work_a);
    IO(work_a)->timer_args.now_ms = clock_at(work_a, 1001000u);
    TcpRack.expire(work_a);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.fast_rtx);
}

// The reordering timer waits for the segment that went last: the first one went again at 1015, after
// the second.
void test_the_reordering_timer_waits_for_the_segment_sent_last(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 3u, 1000u, 10u);
    rack_send(work_a, 2000u, 500u, 1015u);
    sacked(work_a, 0u, 3000u, 3500u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_UINT32(80000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1115u, IO(work_a)->ctl.rack_deadline);
}

// Step 2 breaks a tie of the clock by the sequence space: "Else if t1 == t2 AND seq1 > seq2: Return
// true". Of two segments of one millisecond, the higher is RACK.segment, and a higher one of that
// millisecond did not go before it.
void test_segments_of_one_millisecond_order_by_sequence(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 3u, 1000u, 0u);
    sacked(work_a, 0u, 2000u, 3000u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.rack_xmit_ts);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rack_end_seq);
    TEST_ASSERT_EQUAL_UINT32(100000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 2u, IDEMIP_TCP_RACK_SEG_LOST));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(2100u, IO(work_a)->ctl.rtx_deadline);
}

// "If Segment.retransmitted is TRUE: If ACK.ts_option.echo_reply < Segment.xmit_ts: Continue". The ACK
// echoes the TSval of the original, so the retransmitted first segment gives no RTT.
void test_an_ack_that_echoes_the_original_takes_no_rtt_from_the_retransmission(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    rack_send(work_a, 2000u, 500u, 1100u);
    IO(work_a)->rack_args.ts = EMBED_TRUE;
    IO(work_a)->rack_args.tsecr = 1050u;
    rack_ack_at(work_a, 3000u, 1200u);
    TEST_ASSERT_EQUAL_UINT32(190000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1010u, IO(work_a)->ctl.rack_xmit_ts);
}

// A retransmission that the ACK echoes, and that went RACK.min_RTT ago or more, is RACK.segment. A
// segment that went before it and arrives later sets RACK.rtt and leaves RACK.xmit_ts.
void test_a_valid_retransmission_is_rack_segment(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 3u, 1000u, 10u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_MIN_RTT;
    IO(work_a)->ctl.rack_min_rtt_us = 50000u;
    IO(work_a)->ctl.rack_min_rtt_ms = 1000u;
    rack_send(work_a, 2000u, 500u, 1100u);
    IO(work_a)->rack_args.ts = EMBED_TRUE;
    IO(work_a)->rack_args.tsecr = 1100u;
    rack_ack_at(work_a, 3000u, 1200u);
    TEST_ASSERT_EQUAL_UINT32(100000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1100u, IO(work_a)->ctl.rack_xmit_ts);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.rack_end_seq);
    IO(work_a)->rack_args.ts = EMBED_FALSE;
    rack_ack_at(work_a, 3500u, 1300u);
    TEST_ASSERT_EQUAL_UINT32(280000u, IO(work_a)->ctl.rack_rtt_us);
    TEST_ASSERT_EQUAL_UINT32(1100u, IO(work_a)->ctl.rack_xmit_ts);
}

// sec 7.3 condition 2: "the sender has obtained an RTT measurement since the last loss probe
// transmission or the start of the connection". With none, the PTO sends no probe, and "the sender
// MUST re-arm the RTO timer, not the PTO timer, if the FlightSize is not zero". With no segment in the
// table there is no probe, and with nothing in flight no RTO.
//
// RFC 8985 sec 7.3: "the sender MUST check whether both of the following conditions are met before sending a loss
// probe"
// RFC 8985 sec 7.3: "then the sender MUST skip sending a loss probe"
// RFC 8985 sec 7.3: "MUST proceed to re-arm the RTO timer, as specified at the end of this section."
void test_a_pto_with_no_rtt_measurement_sends_no_probe(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    TEST_ASSERT_EQUAL_UINT32(1210u, IO(work_a)->ctl.rack_deadline);
    IO(work_a)->send_args.queued = 1000u;
    IO(work_a)->timer_args.now_ms = 1210u;
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.tlp);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rack_deadline);
    TEST_ASSERT_EQUAL_UINT32(2210u, IO(work_a)->ctl.rtx_deadline);

    rack_conn(work_a);
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_RTT_SAMPLE;
    IO(work_a)->send_args.queued = 1000u;
    TcpRack.expire(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.tlp);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rtx_deadline);
}

// sec 7.3: "the sender SHOULD transmit a previously unsent data segment, if one exists and the receive
// window allows". The PTO after the ACK, with one segment in flight, is 2*SRTT + TLP.max_ack_delay. The
// entry records the probe. A second probe waits for the first: "there is no other previous loss probe
// still in flight". The ACK of the probe ends the episode: "If not TLP.is_retrans: TLP.end_seq = None".
//
// RFC 8985 sec 7.3: "The sender MUST follow the RACK transmission procedures"
// RFC 8985 sec 7.3: "the sender MUST check whether both of the following conditions are met before sending a loss
// probe"
// RFC 8985 sec 7.3: "then the sender MUST skip sending a loss probe"
void test_a_pto_sends_new_data_as_the_loss_probe(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    rack_ack_at(work_a, 2500u, 1100u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_PTO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(1500u, IO(work_a)->ctl.rack_deadline);
    IO(work_a)->send_args.queued = 200u;
    IO(work_a)->timer_args.now_ms = 1500u;
    TcpRack.expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.tlp);
    TEST_ASSERT_TRUE(IO(work_a)->res.seg.fresh);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(200u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32(3200u, IO(work_a)->ctl.tlp_end_seq);
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP));
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP_RETRANS | IDEMIP_TCP_RACK_RTT_SAMPLE));
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(3200u, SEG_END(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT32(1500u, SEG_TS(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);

    IO(work_a)->vars.snd_nxt = 3200u;
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    TcpRack.expire(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.tlp);

    rack_ack_at(work_a, 3200u, 1600u);
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP));
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
}

// The ACK of the first of two segments arms the PTO, and the PTO expires with nothing new to send.
static void probe_retransmission(embed_u8 *w)
{
    rack_conn(w);
    rack_flight(w, 2u, 1000u, 10u);
    rack_ack_at(w, 2500u, 1100u);
    IO(w)->timer_args.now_ms = 1500u;
    TcpRack.expire(w);
}

// "If such an unsent segment is not available, then the sender SHOULD retransmit the highest-sequence
// segment sent so far and set TLP.is_retrans to true."
void test_a_pto_with_nothing_new_retransmits_the_last_segment(void)
{
    probe_retransmission(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.tlp);
    TEST_ASSERT_FALSE(IO(work_a)->res.seg.fresh);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.tlp_end_seq);
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP | IDEMIP_TCP_RACK_TLP_RETRANS));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_EQUAL_UINT32(1500u, SEG_TS(work_a, 0u));
}

// Case 1 of sec 7.4.2: "a receiver that uses DSACK would return an ACK that covers TLP.end_seq with a
// DSACK option". Both copies arrived, so there was no loss.
void test_a_dsack_of_the_probe_ends_the_episode_with_no_response(void)
{
    probe_retransmission(work_a);
    IO(work_a)->rack_args.dsack = EMBED_TRUE;
    IO(work_a)->rack_args.dsack_left = 2500u;
    IO(work_a)->rack_args.dsack_right = 3000u;
    rack_ack_at(work_a, 3000u, 1600u);
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP));
    TEST_ASSERT_EQUAL_UINT32(65535u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
}

// Case 2: "If the receiver does not support DSACK, it would return a DupAck without any SACK option".
// An ACK below TLP.end_seq, and one at it that is neither case, leave the episode open.
void test_a_duplicate_ack_of_the_probe_ends_the_episode_with_no_response(void)
{
    probe_retransmission(work_a);
    rack_ack_at(work_a, 2500u, 1550u);
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP));
    IO(work_a)->rack_args.dsack = EMBED_TRUE;
    IO(work_a)->rack_args.dsack_right = 2800u;
    rack_ack_at(work_a, 3000u, 1600u);
    TEST_ASSERT_TRUE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP));
    IO(work_a)->rack_args.dsack = EMBED_FALSE;
    IO(work_a)->rack_args.dupack = EMBED_TRUE;
    rack_ack_at(work_a, 3000u, 1610u);
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP));
    TEST_ASSERT_EQUAL_UINT32(65535u, IO(work_a)->ctl.ssthresh);
}

// The ACK is past the probe and has no sign of both copies, so the probe repaired a loss. The
// sender "SHOULD invoke a congestion control response equivalent to a fast recovery", and owes CWR.
//
// RFC 8985 sec 7.4.2: "it MUST assume that the original data segment, the TLP retransmission, or a corresponding ACK
// was lost for congestion control purposes."
void test_an_ack_past_the_probe_with_no_sign_of_both_copies_reduces_cwnd(void)
{
    probe_retransmission(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    rack_flight(work_a, 1u, 1510u, 0u);
    rack_ack_at(work_a, 3500u, 1700u);
    TEST_ASSERT_FALSE(RACK_HAS(work_a, IDEMIP_TCP_RACK_TLP));
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u);
}

// The probe is new data only where a segment "exists and fits the peer receive window limit", where a
// slot of the table is free, and where the table reaches SND.NXT. Else it is the last segment again, up
// to SMSS octets of it and none below SND.UNA.
void test_the_probe_falls_back_to_the_last_segment(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_RTT_SAMPLE;
    IO(work_a)->vars.snd_wnd = 500u;
    IO(work_a)->send_args.queued = 1000u;
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    IO(work_a)->timer_args.now_ms = 1500u;
    TcpRack.expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.tlp);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.seg.fresh, "new data went past the offered window");
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->res.seg.seq);

    rack_conn(work_a);
    rack_flight(work_a, IDEMIP_TCP_RACK_SEGS, 1000u, 1u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_RTT_SAMPLE;
    IO(work_a)->send_args.queued = 1000u;
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    IO(work_a)->timer_args.now_ms = 1500u;
    TcpRack.expire(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.seg.fresh, "new data went with no free slot");
    TEST_ASSERT_EQUAL_UINT32(IO(work_a)->vars.snd_nxt - 500u, IO(work_a)->res.seg.seq);

    rack_conn(work_a);
    rack_send(work_a, 2000u, 300u, 1000u);
    IO(work_a)->vars.snd_nxt = 2400u;
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_RTT_SAMPLE;
    IO(work_a)->send_args.queued = 1000u;
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    IO(work_a)->timer_args.now_ms = 1500u;
    TcpRack.expire(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.seg.fresh, "new data went past octets the table does not hold");
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT32(2400u, IO(work_a)->ctl.tlp_end_seq);

    rack_conn(work_a);
    rack_send(work_a, 2000u, 1500u, 1000u);
    IO(work_a)->vars.snd_nxt = 3500u;
    IO(work_a)->vars.snd_una = 2200u;
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_RTT_SAMPLE;
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    IO(work_a)->timer_args.now_ms = 1500u;
    TcpRack.expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(3000u, SEG_END(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(1000u, SEG_TS(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(1500u, SEG_TS(work_a, 1u));
}

// sec 7.2 starts no PTO where "it is already in fast recovery, RTO recovery, or segments have been SACKed".
// Without SRTT, "the PTO SHOULD be 1 second", and "If Now() + PTO > TCP_RTO_expiration(): PTO =
// TCP_RTO_expiration() - Now()". An RTO that is due takes the PTO with it.
void test_the_pto_follows_its_conditions_and_the_rto(void)
{
    rack_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVERY;
    rack_flight(work_a, 1u, 1000u, 0u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);

    rack_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    IO(work_a)->ctl.recover = 2000u;
    rack_flight(work_a, 1u, 1000u, 0u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer, "recover holds");
    IO(work_a)->ctl.recover = 1999u;
    rack_flight(work_a, 1u, 1010u, 0u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE((embed_u8)IDEMIP_TCP_RACK_TIMER_PTO, IO(work_a)->ctl.rack_timer,
                                    "an ACK covers recover");

    rack_conn(work_a);
    IO(work_a)->ctl.srtt = 0u;
    IO(work_a)->ctl.rto = 0u;
    rack_flight(work_a, 1u, 1000u, 0u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_PTO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.rack_deadline);

    rack_conn(work_a);
    IO(work_a)->ctl.rtx_deadline = 1100u;
    rack_flight(work_a, 1u, 1000u, 0u);
    TEST_ASSERT_EQUAL_UINT32(1100u, IO(work_a)->ctl.rack_deadline);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rtx_deadline);

    rack_conn(work_a);
    IO(work_a)->ctl.rtx_deadline = 900u;
    rack_flight(work_a, 1u, 1000u, 0u);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.rack_deadline);
}

// An ACK that acknowledges no new data leaves the PTO that runs, where its conditions still hold.
void test_a_duplicate_ack_keeps_the_pto_deadline(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    rack_ack_at(work_a, 2000u, 1100u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_PTO, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(1210u, IO(work_a)->ctl.rack_deadline);
}

// sec 8: the RACK reordering timer, the TLP PTO and the RTO "are mutually exclusive". rtx_arm leaves the
// RTO off while a RACK timer runs, and rtx_stop stops both.
void test_a_rack_timer_stands_in_for_the_rto(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 1u, 1000u, 0u);
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rtx_deadline);
    TcpTimer.rtx_stop(work_a);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_NONE, IO(work_a)->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(TIMER_OFF, IO(work_a)->ctl.rack_deadline);
    TcpTimer.rtx_arm(work_a);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.rtx_deadline);
}

// sec 6.1 on a retransmission of part of a segment: the part that went again takes the new time and
// the retransmitted mark, and the rest keeps its time. Octets below the table change nothing.
void test_a_partial_retransmission_cuts_the_segment(void)
{
    rack_conn(work_a);
    rack_send(work_a, 2000u, 1500u, 1000u);
    IO(work_a)->vars.snd_nxt = 3500u;
    rack_send(work_a, 2500u, 500u, 1100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(2500u, SEG_END(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(3000u, SEG_END(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT32(3500u, SEG_END(work_a, 2u));
    TEST_ASSERT_EQUAL_UINT32(1000u, SEG_TS(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(1100u, SEG_TS(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT32(1000u, SEG_TS(work_a, 2u));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 1u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 2u, IDEMIP_TCP_RACK_SEG_RETRANS));

    rack_send(work_a, 1500u, 300u, 1200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(1000u, SEG_TS(work_a, 0u));

    rack_send(work_a, 2000u, 200u, 1300u);
    TEST_ASSERT_EQUAL_UINT8(4u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(2200u, SEG_END(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(1300u, SEG_TS(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(2500u, SEG_END(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT32(1000u, SEG_TS(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT32(3500u, IO(work_a)->ctl.rack_seg_end[IO(work_a)->ctl.rack_tail]);
}

// With no free slot, a segment that went again in part takes the new time whole, as sec 4 lets
// "multiple segments in a TSO aggregate share the same timestamp".
void test_a_partial_retransmission_with_no_free_slot_marks_the_whole_segment(void)
{
    rack_conn(work_a);
    rack_send(work_a, 2000u, 1500u, 1000u);
    IO(work_a)->vars.snd_nxt = 3500u;
    rack_flight(work_a, IDEMIP_TCP_RACK_SEGS - 1u, 1001u, 0u);
    rack_send(work_a, 2500u, 500u, 1100u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_SEGS, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_EQUAL_UINT32(3500u, SEG_END(work_a, 0u));
    TEST_ASSERT_EQUAL_UINT32(1100u, SEG_TS(work_a, 0u));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_RETRANS));
}

// One call can carry a retransmission and new data. The retransmission spans two segments, and the new
// part starts the PTO.
void test_one_segment_can_retransmit_and_carry_new_data(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE;
    rack_send(work_a, 2000u, 1500u, 1100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.rack_count);
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 0u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_TRUE(SEG_HAS(work_a, 1u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_FALSE(SEG_HAS(work_a, 2u, IDEMIP_TCP_RACK_SEG_RETRANS));
    TEST_ASSERT_EQUAL_UINT32(1100u, SEG_TS(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT32(3500u, SEG_END(work_a, 2u));
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_RACK_TIMER_PTO, IO(work_a)->ctl.rack_timer);
}

// RFC 9937 sec 6.2's inflight: SND.NXT - SND.UNA, less the SACKed octets, less the octets marked lost. A
// segment that RACK marked SACKed counts so after its range leaves the scoreboard.
void test_inflight_takes_out_the_sacked_and_the_lost_octets(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    SEG_FLAGS(work_a, 0u) |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
    SEG_FLAGS(work_a, 1u) |= (embed_u8)IDEMIP_TCP_RACK_SEG_SACKED;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.pipe);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    TEST_ASSERT_FALSE(IO(work_a)->res.seg.fresh);
}

// The retransmission starts at the first unSACKed octet of the lowest segment marked lost, and stays
// inside its run of unSACKed octets, inside the segment and inside SMSS.
void test_the_next_retransmission_skips_what_the_scoreboard_holds(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    SEG_FLAGS(work_a, 0u) |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
    SEG_FLAGS(work_a, 1u) |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
    sacked(work_a, 0u, 2000u, 2500u);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);

    rack_conn(work_a);
    rack_send(work_a, 2000u, 1000u, 1000u);
    IO(work_a)->vars.snd_nxt = 3000u;
    SEG_FLAGS(work_a, 0u) |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.seg.len);
    sacked(work_a, 0u, 2300u, 2500u);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->res.seg.len);
    sacked(work_a, 0u, 2100u, 2200u);
    sacked(work_a, 1u, 2300u, 2400u);
    TcpCc.sack_next(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(100u, IO(work_a)->res.seg.len, "the lower range comes first in the scoreboard");
}

// A segment that the scoreboard holds whole, though not yet marked SACKed, needs no fast retransmit.
// The recovery starts, and sack_next finds nothing lost to send.
void test_a_loss_held_by_the_scoreboard_takes_no_fast_retransmit(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_SEEN;
    IO(work_a)->ctl.rack_xmit_ts = 1010u;
    IO(work_a)->ctl.rack_end_seq = 3000u;
    IO(work_a)->ctl.rack_rtt_us = 50000u;
    sacked(work_a, 0u, 2000u, 2500u);
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_REO;
    IO(work_a)->timer_args.now_ms = 1100u;
    IO(work_a)->timer_args.flight = 1000u;
    TcpRack.expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
}

// RFC 8985 sec 9.2: "the algorithm [RFC6675] MUST NOT be used with RACK-TLP". A duplicate ACK on a connection
// with SACK counts nothing and starts no recovery. cc_recover ends the recovery once an ACK covers
// recover, and RFC 9937 sec 6.4 then gives "cwnd = ssthresh".
void test_a_sack_recovery_under_rack_counts_no_duplicates_and_ends_at_recover(void)
{
    rack_conn(work_a);
    IO(work_a)->vars.snd_nxt = 6000u;
    for (embed_u8 dup = 0u; dup < 4u; dup++)
    {
        TcpCc.dupack(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_FALSE(IO(work_a)->res.loss.fast_rtx);
    }
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.dupacks);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u);

    // A connection with no SACK has no RACK, so its duplicates count.
    IO(work_a)->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_SACK_OK;
    TcpCc.dupack(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.dupacks);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_SACK_OK;

    IO(work_a)->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RECOVER_SET);
    IO(work_a)->ctl.recover = 5999u;
    IO(work_a)->ctl.ssthresh = 2000u;
    IO(work_a)->ctl.cwnd = 1500u;
    IO(work_a)->ctl.dupacks = 2u;
    IO(work_a)->vars.snd_una = 4000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.dupacks);
    TEST_ASSERT_EQUAL_UINT32(1500u, IO(work_a)->ctl.cwnd);
    IO(work_a)->vars.snd_una = 6000u;
    TcpCc.recover(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_PRR ? 2000u : 1500u, IO(work_a)->ctl.cwnd);
}
#endif

#if IDEMIP_ENABLE_TCP_RACK && IDEMIP_ENABLE_TCP_PRR
// A fast recovery under RACK with RFC 9937 at ssthresh 3000 and RecoverFS 4000. Eight segments went from
// 1000, and each cumulative ACK delivers the lowest, so it marks no loss.
static void rack_prr_recovery(embed_u8 *w)
{
    rack_conn(w);
    rack_flight(w, 8u, 1000u, 10u);
    rack_ack_at(w, 2000u, 1005u);
    IO(w)->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RECOVER_SET);
    IO(w)->ctl.recover = 5999u;
    IO(w)->ctl.ssthresh = 3000u;
    IO(w)->ctl.prr_recover_fs = 4000u;
    IO(w)->ctl.prr_delivered = 0u;
    IO(w)->ctl.prr_out = 0u;
}

// RFC 9937 sec 6.2 on each ACK of the recovery, with RACK's inflight. Above ssthresh, "out =
// DIV_ROUND_UP(prr_delivered * ssthresh, RecoverFS)" and "SndCnt = out - prr_out", or none where prr_out
// passed out. At or below it, "SndCnt = MAX(prr_delivered - prr_out, DeliveredData)", "SndCnt += SMSS"
// on a SafeACK, and "SndCnt = MIN(ssthresh - inflight, SndCnt)". A RecoverFS of 0 takes the second
// rule, and cwnd holds to 32 bits.
//
// RFC 8985 sec 9.3: "is RECOMMENDED for the specific congestion control actions taken upon the losses detected by RACK-
// TLP."
//
// RFC 9937 sec 5: "it is RECOMMENDED that PRR is implemented together with RACK-TLP loss recovery [RFC8985]."
// RFC 9937 sec 6.2: "MUST calculate inflight by starting with SND.NXT - SND.UNA, subtracting out bytes SACKed in the
// scoreboard, subtracting out bytes marked lost in the scoreboard, and adding bytes in the scoreboard that have been
// retransmitted since they were last marked lost."
void test_rack_paces_its_recovery_with_prr(void)
{
    rack_prr_recovery(work_a);
    rack_ack_at(work_a, 2500u, 1100u);
    TEST_ASSERT_FALSE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->ctl.prr_delivered);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3875u, IO(work_a)->ctl.cwnd, "inflight 3500 and SndCnt 375");

    IO(work_a)->ctl.prr_out = 600u;
    rack_ack_at(work_a, 3000u, 1110u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(3000u, IO(work_a)->ctl.cwnd, "inflight at ssthresh leaves no room");

    IO(work_a)->ctl.ssthresh = 1000u;
    IO(work_a)->ctl.prr_out = 100000u;
    rack_ack_at(work_a, 3500u, 1120u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2500u, IO(work_a)->ctl.cwnd, "prr_out passed out");

    IO(work_a)->ctl.prr_recover_fs = 0u;
    rack_ack_at(work_a, 4000u, 1130u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2000u, IO(work_a)->ctl.cwnd, "no RecoverFS");

    IO(work_a)->ctl.prr_recover_fs = 1u;
    IO(work_a)->ctl.prr_delivered = 0xFFFF0000u;
    IO(work_a)->ctl.prr_out = 0u;
    rack_ack_at(work_a, 4500u, 1140u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, IO(work_a)->ctl.cwnd);
}

// Below ssthresh, an ACK that delivers more than PRR sent gives the difference, SMSS more on a SafeACK,
// and the first SndCnt of the recovery stands as it is when it is not zero.
void test_rack_prr_below_ssthresh_takes_what_was_delivered(void)
{
    rack_prr_recovery(work_a);
    IO(work_a)->ctl.ssthresh = 5000u;
    rack_ack_at(work_a, 2500u, 1100u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4500u, IO(work_a)->ctl.cwnd, "inflight 3500 and SndCnt 1000");
}

// Where most of the flight had a SACK at the start, RecoverFS is small, and the quotient passes 32 bits. SndCnt is
// still that quotient less prr_out, and cwnd holds to 32 bits.
void test_rack_prr_holds_a_quotient_past_32_bits(void)
{
    rack_prr_recovery(work_a);
    IO(work_a)->ctl.prr_recover_fs = 1000u;
    IO(work_a)->ctl.prr_delivered = 2000000000u;
    IO(work_a)->ctl.prr_out = 1000000000u;
    rack_ack_at(work_a, 2500u, 1100u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, IO(work_a)->ctl.cwnd);
}

// RecoverFS counts the unSACKed octets from SND.UNA to SND.NXT. Where the scoreboard holds each of them,
// it is 0.
//
// RFC 9937 sec 6.1: "At the beginning of a congestion control response episode initiated by the congestion control
// algorithm, a data sender using PRR MUST initialize the PRR state."
void test_rack_recover_fs_is_zero_where_the_scoreboard_holds_the_flight(void)
{
    rack_conn(work_a);
    rack_flight(work_a, 2u, 1000u, 10u);
    IO(work_a)->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_SEEN;
    IO(work_a)->ctl.rack_xmit_ts = 1010u;
    IO(work_a)->ctl.rack_end_seq = 3000u;
    IO(work_a)->ctl.rack_rtt_us = 50000u;
    sacked(work_a, 0u, 2000u, 3000u);
    IO(work_a)->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_REO;
    IO(work_a)->timer_args.now_ms = 1100u;
    IO(work_a)->timer_args.flight = 1000u;
    IO(work_a)->ctl.prr_recover_fs = 777u; // of the recovery before
    TcpRack.expire(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.loss.rack);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.prr_recover_fs);
}
#endif

#if IDEMIP_ENABLE_TCP_CUBIC
// --- RFC 9438 CUBIC --------------------------------------------------------------

// A connection in congestion avoidance with SMSS 500, an SRTT of 100 and 10000 octets in flight, which
// cwnd 10000 does not leave room past.
static void cubic_conn(embed_u8 *w)
{
    conn(w, 2000u, 12000u, 65535u);
    IO(w)->ctl.cwnd = 10000u;
    IO(w)->ctl.ssthresh = 5000u;
    IO(w)->ctl.srtt = 100u;
    IO(w)->timer_args.smss = 500u;
    IO(w)->timer_args.flight = 10000u;
}

// cc_ack on @p acked octets at @p now.
static void cubic_ack(embed_u8 *w, embed_u32 acked, embed_u32 now)
{
    IO(w)->timer_args.acked = acked;
    IO(w)->timer_args.now_ms = now;
    TcpCc.ack(w);
}

#define CUBIC_EPOCH_ON(w) ((IO(w)->ctl.flags & IDEMIP_TCP_CTL_CUBIC_EPOCH) != 0u)

// RFC 9438 sec 4.10: "it may exit the first slow start without incurring any packet loss and thus
// _W_max_ is undefined. In this special case, CUBIC sets _cwnd_prior = cwnd_ and switches to congestion
// avoidance", with K at 0 and W_max at the cwnd of the stage. W_est starts there, and with W_est at
// cwnd_prior, α__cubic_ is 1: one SMSS of 500 at a cwnd of 10000 adds 25, as Reno does. W_cubic(0) is
// below W_est, so the Reno-friendly region gives cwnd.
// RFC 9438 sec 4.3: "_cwnd_ SHOULD be set to _W_est_ at each reception of a new ACK."
// RFC 9438 sec 4.3: "the sender SHOULD set α__cubic_ to 1".
void test_cubic_starts_congestion_avoidance_with_no_congestion_event(void)
{
    cubic_conn(work_a);
    cubic_ack(work_a, 500u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(CUBIC_EPOCH_ON(work_a));
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.cubic_epoch_ms);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.cubic_k_ms);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cubic_w_max);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cubic_cwnd_prior);
    TEST_ASSERT_EQUAL_UINT32(10025u, IO(work_a)->ctl.cubic_w_est);
    TEST_ASSERT_EQUAL_UINT32(10025u, IO(work_a)->ctl.cwnd);
}

// sec 4.6 on the third duplicate ACK: ssthresh is 0.7 of FlightSize, and W_max and cwnd_prior keep the
// cwnd of 10000. sec 4.10: "When _cwnd_ is no more than _ssthresh_, CUBIC MUST employ a slow start
// algorithm", so cwnd at ssthresh still grows by slow start. The stage then starts at 7500, with K the
// cube root of (W_max - cwnd_epoch) / C: 12.5 cubic seconds, 2320 milliseconds. α__cubic_ is 9/17 below
// cwnd_prior. At t = K, W_cubic is W_max, past W_est, so cwnd grows by (target - cwnd) / cwnd.
// RFC 9438 sec 4.4: "In this region, _cwnd_ MUST be incremented by" (target - cwnd) / cwnd.
// RFC 9438 sec 4.6: "the sender MUST reduce _cwnd_ and _ssthresh_ immediately upon entering loss recovery".
// RFC 9438 sec 4.6: "The parameter β__cubic_ SHOULD be set to 0.7".
void test_cubic_grows_toward_w_max_after_a_congestion_event(void)
{
    cubic_conn(work_a);
    IO(work_a)->vars.iss = 1000u;
    for (embed_u8 dup = 0u; dup < 3u; dup++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cubic_w_max);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cubic_cwnd_prior);
    TEST_ASSERT_FALSE(CUBIC_EPOCH_ON(work_a));
    IO(work_a)->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RECOVERY;
    IO(work_a)->ctl.cwnd = 7000u;
    IO(work_a)->timer_args.flight = 7000u;
    cubic_ack(work_a, 500u, 900u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(7500u, IO(work_a)->ctl.cwnd, "cwnd at ssthresh took no slow start");
    TEST_ASSERT_FALSE(CUBIC_EPOCH_ON(work_a));

    IO(work_a)->timer_args.flight = 7500u;
    cubic_ack(work_a, 500u, 1000u);
    TEST_ASSERT_EQUAL_UINT32(2320u, IO(work_a)->ctl.cubic_k_ms);
    TEST_ASSERT_EQUAL_UINT32(7517u, IO(work_a)->ctl.cubic_w_est);
    TEST_ASSERT_EQUAL_UINT32(4852u, IO(work_a)->ctl.cubic_est_rem);
    TEST_ASSERT_EQUAL_UINT32(7517u, IO(work_a)->ctl.cwnd);

    IO(work_a)->timer_args.flight = 7517u;
    cubic_ack(work_a, 500u, 3320u);
    TEST_ASSERT_EQUAL_UINT32(7535u, IO(work_a)->ctl.cubic_w_est);
    TEST_ASSERT_EQUAL_UINT32(7682u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(1195u, IO(work_a)->ctl.cubic_cwnd_rem);
}

// sec 4.2 holds the target at 1.5 * cwnd where W_cubic(t + RTT) is above that, and at cwnd where it is
// below cwnd. Far past K, each octet acknowledged adds half an octet. An offset from K of 2^21
// milliseconds or more takes the same bound. A target below cwnd adds nothing.
// RFC 9438 sec 4.5: "In this region, _cwnd_ MUST be incremented by" (target - cwnd) / cwnd.
void test_cubic_holds_its_target_between_cwnd_and_one_and_a_half_cwnd(void)
{
    cubic_conn(work_a);
    cubic_ack(work_a, 500u, 0u);
    IO(work_a)->ctl.cwnd = 10000u;
    cubic_ack(work_a, 500u, 100000u);
    TEST_ASSERT_EQUAL_UINT32(10250u, IO(work_a)->ctl.cwnd);
    IO(work_a)->timer_args.flight = 10250u;
    cubic_ack(work_a, 500u, 3000000u);
    TEST_ASSERT_EQUAL_UINT32(10500u, IO(work_a)->ctl.cwnd);

    cubic_conn(work_a);
    cubic_ack(work_a, 500u, 0u);
    IO(work_a)->ctl.cwnd = 12000u;
    IO(work_a)->ctl.cubic_w_est = 9000u;
    IO(work_a)->ctl.cubic_cwnd_prior = 20000u;
    IO(work_a)->timer_args.flight = 12000u;
    cubic_ack(work_a, 500u, 0u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(12000u, IO(work_a)->ctl.cwnd, "a target below cwnd moved cwnd");
}

// The Reno-friendly region sets cwnd to W_est, and a cwnd that the cubic function took past W_est
// stays.
void test_cubic_keeps_a_cwnd_above_w_est(void)
{
    cubic_conn(work_a);
    cubic_ack(work_a, 500u, 0u);
    IO(work_a)->ctl.cwnd = 12000u;
    IO(work_a)->ctl.cubic_w_est = 11000u;
    IO(work_a)->ctl.cubic_w_max = 10000u;
    IO(work_a)->timer_args.flight = 12000u;
    cubic_ack(work_a, 500u, 0u);
    TEST_ASSERT_EQUAL_UINT32(12000u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(11020u, IO(work_a)->ctl.cubic_w_est);
}

// RFC 9438 sec 4.2 Figure 2: K is the cube root of (W_max - cwnd_epoch) / C, here the most whole milliseconds that do
// not pass it. An oracle of whole numbers of any size gave each value. 25 octets at SMSS 500 are the curve at 500 ms,
// with nothing left. The last two are the longest offset that the unit has, and the largest W_max.
// RFC 9438 sec 5.1: "Therefore, _C_ SHOULD be set to 0.4."
// RFC 9438 sec 5.1: "it is NOT RECOMMENDED to set _C_ to a very low value like 0.04".
void test_cubic_k_is_the_last_millisecond_that_the_curve_does_not_pass(void)
{
    static const struct
    {
        embed_u32 below;
        embed_u32 smss;
        embed_u32 k_ms;
    } cases[] = {{24u, 500u, 493u},     {25u, 500u, 500u},           {26u, 500u, 506u},
                 {10000u, 500u, 3684u}, {4294966895u, 1u, 2000000u}, {4294966895u, 2u, 1751015u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        cubic_conn(work_a);
        IO(work_a)->ctl.cwnd = 400u;
        IO(work_a)->ctl.ssthresh = 100u;
        IO(work_a)->ctl.cubic_w_max = 400u + cases[i].below;
        IO(work_a)->ctl.cubic_cwnd_prior = 400u + cases[i].below;
        IO(work_a)->timer_args.smss = cases[i].smss;
        IO(work_a)->timer_args.flight = 400u;
        cubic_ack(work_a, 1u, 1000u);
        TEST_ASSERT_EQUAL_UINT32(cases[i].k_ms, IO(work_a)->ctl.cubic_k_ms);
    }
}

// One ACK can cover much more than cwnd: the data that was in flight when a timeout brought cwnd down to one segment.
// The gain of W_est times 17 passes 32 bits, and the gain itself does not.
void test_cubic_takes_an_ack_of_more_than_the_window(void)
{
    cubic_conn(work_a);
    IO(work_a)->ctl.cwnd = 1000u;
    IO(work_a)->ctl.ssthresh = 500u;
    IO(work_a)->timer_args.smss = 1000u;
    IO(work_a)->timer_args.flight = 1000u;
    cubic_ack(work_a, 300000001u, 1000u);
    TEST_ASSERT_EQUAL_UINT32(300001001u, IO(work_a)->ctl.cubic_w_est);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.cubic_est_rem);
    TEST_ASSERT_EQUAL_UINT32(300001001u, IO(work_a)->ctl.cwnd);
}

// sec 5.8: a cwnd below one SMSS has no room for a segment that the application did not give. So the flow is not
// application limited, and the stage starts.
void test_cubic_starts_with_a_cwnd_below_one_segment(void)
{
    cubic_conn(work_a);
    IO(work_a)->ctl.cwnd = 400u;
    IO(work_a)->ctl.ssthresh = 100u;
    IO(work_a)->timer_args.flight = 0u;
    cubic_ack(work_a, 400u, 1000u);
    TEST_ASSERT_TRUE(CUBIC_EPOCH_ON(work_a));
    TEST_ASSERT_GREATER_THAN_UINT32(400u, IO(work_a)->ctl.cwnd);
}

// W_est and cwnd hold to the 32-bit window.
void test_cubic_holds_w_est_and_cwnd_to_32_bits(void)
{
    cubic_conn(work_a);
    cubic_ack(work_a, 500u, 0u);
    IO(work_a)->ctl.cwnd = 0xFFFFFF00u;
    IO(work_a)->ctl.ssthresh = 5000u;
    IO(work_a)->ctl.cubic_w_est = 0xFFFFFFFFu;
    IO(work_a)->ctl.cubic_cwnd_prior = 10000u;
    IO(work_a)->timer_args.flight = 0xFFFFFF00u;
    cubic_ack(work_a, 0x01000000u, 1000000u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, IO(work_a)->ctl.cubic_w_est);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFFFu, IO(work_a)->ctl.cwnd);
}

// sec 5.8: "CUBIC does not increase its congestion window if a flow is application limited", and t
// leaves out "application-limited periods, such as idle periods". An ACK with SMSS or more of cwnd
// unused grows nothing, starts no stage, and moves t_epoch past the time since the last update. send
// moves it past each interval with nothing in flight.
// RFC 9438 sec 4.2: "The elapsed time _t_ in Figure 1 MUST NOT include periods during which _cwnd_ has not been updated
// due to application-limited behavior".
void test_cubic_leaves_application_limited_time_out_of_t(void)
{
    cubic_conn(work_a);
    IO(work_a)->timer_args.flight = 9500u;
    cubic_ack(work_a, 500u, 1000u);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_FALSE(CUBIC_EPOCH_ON(work_a));

    IO(work_a)->timer_args.flight = 9501u;
    cubic_ack(work_a, 500u, 1000u);
    TEST_ASSERT_TRUE(CUBIC_EPOCH_ON(work_a));
    const embed_u32 grown = IO(work_a)->ctl.cwnd;
    IO(work_a)->timer_args.flight = 1000u;
    cubic_ack(work_a, 500u, 1400u);
    TEST_ASSERT_EQUAL_UINT32(grown, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(1400u, IO(work_a)->ctl.cubic_epoch_ms);
    TEST_ASSERT_EQUAL_UINT32(1400u, IO(work_a)->ctl.cubic_last_ms);

    IO(work_a)->vars.snd_una = IO(work_a)->vars.snd_nxt;
    IO(work_a)->send_args.eff_snd_mss = 500u;
    IO(work_a)->send_args.now_ms = 1900u;
    TcpOut.send(work_a);
    TEST_ASSERT_EQUAL_UINT32(1900u, IO(work_a)->ctl.cubic_epoch_ms);
    TEST_ASSERT_EQUAL_UINT32(1900u, IO(work_a)->ctl.cubic_last_ms);
}

// RFC 5681 sec 4.1's restart window ends the congestion avoidance stage.
void test_cubic_ends_its_stage_at_the_restart_window(void)
{
    cubic_conn(work_a);
    cubic_ack(work_a, 500u, 1000u);
    TEST_ASSERT_TRUE(CUBIC_EPOCH_ON(work_a));
    IO(work_a)->ctl.rto = 1000u;
    IO(work_a)->ctl.last_send_ms = 1000u;
    IO(work_a)->send_args.eff_snd_mss = 500u;
    IO(work_a)->send_args.now_ms = 5000u;
    TcpOut.send(work_a);
    TEST_ASSERT_FALSE(CUBIC_EPOCH_ON(work_a));
}

// sec 4.7: "With fast convergence, when a congestion event occurs, _W_max_ is updated as follows,
// before the window reduction". A cwnd below W_max gives cwnd * (1 + β__cubic_) / 2.
// RFC 9438 sec 4.7: "the following fast convergence mechanism SHOULD be implemented."
void test_cubic_fast_convergence_lowers_w_max(void)
{
    cubic_conn(work_a);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    IO(work_a)->ctl.cubic_w_max = 12000u;
    TcpCc.ecn(work_a);
    TEST_ASSERT_EQUAL_UINT32((IDEMIP_TCP_CUBIC_FAST_CONVERGENCE != 0u) ? 8500u : 10000u, IO(work_a)->ctl.cubic_w_max);
    TEST_ASSERT_EQUAL_UINT32(10000u, IO(work_a)->ctl.cubic_cwnd_prior);
    TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->ctl.cwnd);
}

// sec 4.8: after a timeout, the first stage takes K at 0 and W_max at its cwnd. A timeout of a segment
// that the timer sent again holds ssthresh and cwnd_prior, and still ends the stage.
// RFC 9438 sec 4.8: "_W_est_ SHOULD be set to the congestion window size at the beginning of the current congestion
// avoidance stage."
void test_cubic_starts_again_from_the_cwnd_of_the_stage_after_a_timeout(void)
{
    cubic_conn(work_a);
    cubic_ack(work_a, 500u, 1000u);
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.cubic_w_max);
    TEST_ASSERT_FALSE(CUBIC_EPOCH_ON(work_a));
    const embed_u32 prior = IO(work_a)->ctl.cubic_cwnd_prior;

    IO(work_a)->ctl.cwnd = 8000u;
    IO(work_a)->timer_args.flight = 8000u;
    cubic_ack(work_a, 500u, 2000u);
    TEST_ASSERT_EQUAL_UINT32(8000u, IO(work_a)->ctl.cubic_w_max);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.cubic_k_ms);
    TEST_ASSERT_EQUAL_UINT32(prior, IO(work_a)->ctl.cubic_cwnd_prior);

    IO(work_a)->timer_args.resent = EMBED_TRUE;
    TcpTimer.rtx_expire(work_a);
    TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(prior, IO(work_a)->ctl.cubic_cwnd_prior);
    TEST_ASSERT_FALSE(CUBIC_EPOCH_ON(work_a));
}
#endif

#if IDEMIP_ENABLE_TCP_HYSTART
// --- RFC 9406 HyStart++ ----------------------------------------------------------

// A connection that cc_init started with SMSS 500, SND.UNA and SND.NXT at 1000.
static void hystart_conn(embed_u8 *w)
{
    conn(w, 1000u, 1000u, 65535u);
    IO(w)->timer_args.smss = 500u;
    TcpCc.init(w);
}

// An ACK that moves SND.UNA by @p acked octets, with an RTT sample of @p rtt milliseconds.
static void hystart_ack(embed_u8 *w, embed_u32 acked, embed_u32 rtt)
{
    IO(w)->vars.snd_una += acked;
    IO(w)->timer_args.acked = acked;
    IO(w)->timer_args.sample_ms = rtt;
    TcpCc.ack(w);
}

// A round of @p acks ACKs of 100 octets, each with an RTT sample of @p rtt. The first ACK covers
// windowEnd, and SND.NXT is where the first ACK of the next round leaves SND.UNA.
static void hystart_round(embed_u8 *w, embed_u8 acks, embed_u32 rtt)
{
    IO(w)->vars.snd_nxt = IO(w)->vars.snd_una + 100u + (100u * acks);
    for (embed_u8 at = 0u; at < acks; at++)
    {
        hystart_ack(w, 100u, rtt);
    }
}

// RFC 9406 sec 4.2: "lastRoundMinRTT and currentRoundMinRTT are initialized to infinity at the
// initialization time", and windowEnd is "a sequence number initialized to SND.NXT".
void test_hystart_starts_at_cc_init(void)
{
    hystart_conn(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_SLOW, IO(work_a)->ctl.hystart_phase);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.hystart_window_end);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_HYSTART_INFINITY, IO(work_a)->ctl.hystart_last_min_ms);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_HYSTART_INFINITY, IO(work_a)->ctl.hystart_cur_min_ms);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_HYSTART_INFINITY, IO(work_a)->ctl.hystart_css_base_ms);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.hystart_samples);
}

// sec 4.2: "cwnd = cwnd + min(N, L * SMSS)", with L at 8 for a sender that does not pace. An ACK with
// no RTT sample grows cwnd and counts no sample.
//
// RFC 9406 sec 4.3: "A paced TCP implementation SHOULD use L = infinity."
// RFC 9406 sec 4.3: "It is RECOMMENDED that a HyStart++ implementation use the following constants"
void test_hystart_grows_cwnd_by_up_to_l_segments_for_each_ack(void)
{
    hystart_conn(work_a);
    const embed_u32 start = IO(work_a)->ctl.cwnd;
    IO(work_a)->vars.snd_nxt = 20000u;
    hystart_ack(work_a, 5000u, 0u);
    TEST_ASSERT_EQUAL_UINT32(start + ((IDEMIP_TCP_HYSTART_L == 0u) ? 5000u : (IDEMIP_TCP_HYSTART_L * 500u)),
                             IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.hystart_samples);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_HYSTART_INFINITY, IO(work_a)->ctl.hystart_cur_min_ms);
    hystart_ack(work_a, 100u, 0u);
    TEST_ASSERT_EQUAL_UINT32(start + ((IDEMIP_TCP_HYSTART_L == 0u) ? 5100u : (IDEMIP_TCP_HYSTART_L * 500u) + 100u),
                             IO(work_a)->ctl.cwnd);
}

// sec 4.2 exits slow start to CSS on "if (currentRoundMinRTT >= (lastRoundMinRTT + RttThresh))" with
// N_RTT_SAMPLE samples. The first round has no lastRoundMinRTT. RttThresh from a minimum of 100 is 100 / 8, 12, so 111
// stays in slow start. From 111 it is 13, so 124 starts CSS. A ninth sample in a round counts no more.
//
// RFC 9406 sec 4.3: "While all TCP implementations are REQUIRED to take at least one RTT sample each round,
// implementations of HyStart++ are RECOMMENDED to take at least N_RTT_SAMPLE RTT samples."
void test_hystart_enters_css_on_a_rise_of_the_minimum_rtt(void)
{
    hystart_conn(work_a);
    const embed_u32 start = IO(work_a)->ctl.cwnd;
    hystart_round(work_a, 9u, 100u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_N_RTT_SAMPLE, IO(work_a)->ctl.hystart_samples);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->ctl.hystart_cur_min_ms);
    hystart_round(work_a, 8u, 111u);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->ctl.hystart_last_min_ms);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_SLOW, IO(work_a)->ctl.hystart_phase);
    IO(work_a)->vars.snd_nxt = IO(work_a)->vars.snd_una + 100u + 800u;
    for (embed_u8 at = 0u; at < 7u; at++)
    {
        hystart_ack(work_a, 100u, 124u);
    }
    TEST_ASSERT_EQUAL_UINT8_MESSAGE((embed_u8)IDEMIP_TCP_HYSTART_SLOW, IO(work_a)->ctl.hystart_phase,
                                    "CSS started before N_RTT_SAMPLE samples");
    hystart_ack(work_a, 100u, 124u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_CSS, IO(work_a)->ctl.hystart_phase);
    TEST_ASSERT_EQUAL_UINT32(124u, IO(work_a)->ctl.hystart_css_base_ms);
    TEST_ASSERT_EQUAL_UINT32(start + (25u * 100u), IO(work_a)->ctl.cwnd);
}

// RttThresh holds between MIN_RTT_THRESH and MAX_RTT_THRESH: 200 / 8 is 25, held at 16, and 20 / 8 is 2,
// held at 4.
void test_hystart_holds_rttthresh_between_its_bounds(void)
{
    hystart_conn(work_a);
    hystart_round(work_a, 8u, 200u);
    hystart_round(work_a, 8u, 215u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_SLOW, IO(work_a)->ctl.hystart_phase);
    hystart_round(work_a, 8u, 231u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_CSS, IO(work_a)->ctl.hystart_phase);

    hystart_conn(work_a);
    hystart_round(work_a, 8u, 20u);
    hystart_round(work_a, 8u, 23u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_SLOW, IO(work_a)->ctl.hystart_phase);
    hystart_round(work_a, 8u, 27u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_CSS, IO(work_a)->ctl.hystart_phase);
}

// A connection in CSS after three rounds: minimums of 100, 111 and 124, with the CSS baseline at 124.
static void hystart_css(embed_u8 *w)
{
    hystart_conn(w);
    hystart_round(w, 8u, 100u);
    hystart_round(w, 8u, 111u);
    hystart_round(w, 8u, 124u);
}

// RFC 9406 sec 4.2: "cwnd = cwnd + (min(N, L * SMSS) / CSS_GROWTH_DIVISOR)" in CSS, and "CSS lasts at most
// CSS_ROUNDS rounds. If the transition into CSS happens in the middle of a round, that partial round
// counts towards the limit." The ACK that ends the last round sets ssthresh to cwnd and ends HyStart++.
// RFC 5681 slow start then governs any later slow start.
void test_hystart_ends_css_after_css_rounds_with_ssthresh_at_cwnd(void)
{
    hystart_css(work_a);
    const embed_u32 entered = IO(work_a)->ctl.cwnd;
    for (embed_u8 round = 1u; round < (embed_u8)IDEMIP_TCP_HYSTART_CSS_ROUNDS; round++)
    {
        hystart_round(work_a, 8u, 124u);
        TEST_ASSERT_EQUAL_UINT8(round, IO(work_a)->ctl.hystart_css_rounds);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_CSS, IO(work_a)->ctl.hystart_phase);
    }
    const embed_u32 grown = entered + ((IDEMIP_TCP_HYSTART_CSS_ROUNDS - 1u) * 8u * (100u / 4u));
    TEST_ASSERT_EQUAL_UINT32(grown, IO(work_a)->ctl.cwnd);
    hystart_ack(work_a, 100u, 124u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_OFF, IO(work_a)->ctl.hystart_phase);
    TEST_ASSERT_EQUAL_UINT32(grown, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(grown, IO(work_a)->ctl.ssthresh);
}

// "if (currentRoundMinRTT < cssBaselineMinRtt)" after N_RTT_SAMPLE samples of a CSS round, the exit was
// spurious: "cssBaselineMinRtt = infinity" and "resume slow start including HyStart++".
void test_hystart_resumes_slow_start_when_the_rtt_falls_in_css(void)
{
    hystart_css(work_a);
    const embed_u32 entered = IO(work_a)->ctl.cwnd;
    hystart_round(work_a, 8u, 130u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_CSS, IO(work_a)->ctl.hystart_phase);
    hystart_round(work_a, 8u, 120u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_SLOW, IO(work_a)->ctl.hystart_phase);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_HYSTART_INFINITY, IO(work_a)->ctl.hystart_css_base_ms);
    TEST_ASSERT_EQUAL_UINT32(entered + (16u * 25u), IO(work_a)->ctl.cwnd);
    hystart_ack(work_a, 100u, 120u);
    TEST_ASSERT_EQUAL_UINT32(entered + (16u * 25u) + 100u, IO(work_a)->ctl.cwnd);
}

// RFC 9406 sec 4.2: "If loss or Explicit Congestion Notification (ECN) marking is observed at any time during
// standard slow start or CSS, enter congestion avoidance". The third duplicate ACK ends HyStart++, and
// the next slow start is the one of RFC 5681: one SMSS for an ACK of 2000 octets.
//
// RFC 9406 sec 4.3: "An implementation SHOULD use HyStart++ only for the initial slow start"
void test_hystart_ends_at_a_congestion_event(void)
{
    hystart_conn(work_a);
    IO(work_a)->vars.snd_nxt = 9000u;
    IO(work_a)->timer_args.flight = 8000u;
    for (embed_u8 dup = 0u; dup < 3u; dup++)
    {
        TcpCc.dupack(work_a);
    }
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_HYSTART_OFF, IO(work_a)->ctl.hystart_phase);
    IO(work_a)->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RECOVERY;
    IO(work_a)->ctl.cwnd = 1000u;
    hystart_ack(work_a, 2000u, 100u);
    TEST_ASSERT_EQUAL_UINT32(1500u, IO(work_a)->ctl.cwnd);
}
#endif

#if IDEMIP_ENABLE_TCP_HYSTART && IDEMIP_ENABLE_TCP_CUBIC
// RFC 9438 sec 4.10: "When CUBIC uses HyStart++ [RFC9406], it may exit the first slow start without
// incurring any packet loss and thus _W_max_ is undefined. In this special case, CUBIC sets
// _cwnd_prior = cwnd_ and switches to congestion avoidance." cwnd at ssthresh takes one more ACK of slow
// start, and the next ACK starts the stage with W_max at cwnd and K at 0.
// RFC 9438 sec 4.10: "CUBIC SHOULD use the HyStart++ slow start algorithm [RFC9406]".
void test_cubic_takes_w_max_from_the_cwnd_that_hystart_left(void)
{
    hystart_css(work_a);
    for (embed_u8 round = 1u; round < (embed_u8)IDEMIP_TCP_HYSTART_CSS_ROUNDS; round++)
    {
        hystart_round(work_a, 8u, 124u);
    }
    hystart_ack(work_a, 100u, 124u);
    const embed_u32 left = IO(work_a)->ctl.cwnd;
    IO(work_a)->vars.snd_nxt = IO(work_a)->vars.snd_una + 20000u;
    IO(work_a)->timer_args.flight = left;
    hystart_ack(work_a, 100u, 124u);
    TEST_ASSERT_EQUAL_UINT32(left + 100u, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.cubic_w_max);
    IO(work_a)->timer_args.flight = left + 100u;
    hystart_ack(work_a, 100u, 124u);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_CUBIC_EPOCH) != 0u);
    TEST_ASSERT_EQUAL_UINT32(left + 100u, IO(work_a)->ctl.cubic_w_max);
    TEST_ASSERT_EQUAL_UINT32(left + 100u, IO(work_a)->ctl.cubic_cwnd_prior);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.cubic_k_ms);
}
#endif

// --- RFC 7413 TCP Fast Open --------------------------------------------------

#if IDEMIP_ENABLE_TCP_FASTOPEN

// The offset of the first option of kind @p kind in g_buf, or 0 where the walk finds none.
static embed_u16 fastopen_find(embed_u8 kind)
{
    IdemIpTcpOptWalk walk;
    idemip_tcp_opt_walk(&walk, g_buf);
    while (idemip_tcp_opt_next(&walk))
    {
        if (walk.kind == kind)
        {
            // Explicit cast narrows the offset of the option in g_buf, which is below EMBED_SIZEOF(g_buf).
            return (embed_u16)(walk.opt - g_buf);
        }
    }
    TEST_ASSERT_FALSE(walk.bad);
    return 0u;
}

// RFC 7413 sec 4.1.1: "Kind 1 byte: value = 34", "Length 1 byte: range 6 to 18 (bytes); limited by remaining space in
// the options field", and the Cookie. A SYN carries the cookie it is given.
void test_a_syn_carries_the_fast_open_cookie_it_is_given(void)
{
    static const embed_u8 cookie[8] = {0xC0u, 0xC1u, 0xC2u, 0xC3u, 0xC4u, 0xC5u, 0xC6u, 0xC7u};
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_FASTOPEN);
    IO(work_a)->build_args.mss = 1460u;
    IO(work_a)->build_args.fastopen_cookie = cookie;
    IO(work_a)->build_args.fastopen_len = 8u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 16u, IO(work_a)->res.hdr_len);
    const embed_u16 at = fastopen_find((embed_u8)IDEMIP_TCP_OPT_FASTOPEN);
    TEST_ASSERT_NOT_EQUAL_UINT16_MESSAGE(0u, at, "the SYN carries no kind 34");
    TEST_ASSERT_EQUAL_UINT8(10u, g_buf[at + 1u]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cookie, g_buf + at + 2u, 8u);
    TEST_ASSERT_EQUAL_UINT8(0u, g_buf[at + 10u]);
    TEST_ASSERT_EQUAL_UINT8(0u, g_buf[at + 11u]);
}

// RFC 7413 sec 4.1.2: the client "sends a SYN with a Fast Open option with an empty cookie field to request a cookie".
// A SYN,ACK carries the cookie that a server gives back.
void test_a_cookie_request_is_a_fast_open_option_of_length_2(void)
{
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_FASTOPEN;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 4u, IO(work_a)->res.hdr_len);
    const embed_u16 at = fastopen_find((embed_u8)IDEMIP_TCP_OPT_FASTOPEN);
    TEST_ASSERT_NOT_EQUAL_UINT16(0u, at);
    TEST_ASSERT_EQUAL_UINT8(2u, g_buf[at + 1u]);

    static const embed_u8 cookie[16] = {0x00u, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u, 0x77u,
                                        0x88u, 0x99u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu};
    aim_build(work_a, 300u, 101u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_FASTOPEN;
    IO(work_a)->build_args.fastopen_cookie = cookie;
    IO(work_a)->build_args.fastopen_len = 16u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    const embed_u16 back = fastopen_find((embed_u8)IDEMIP_TCP_OPT_FASTOPEN);
    TEST_ASSERT_EQUAL_UINT8(18u, g_buf[back + 1u]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(cookie, g_buf + back + 2u, 16u);
}

// RFC 7413 sec 4.1.1: "Options with invalid Length values or without the SYN flag set MUST be ignored." A build does
// not send what a receiver must ignore: a segment with no SYN carries no kind 34.
void test_a_segment_without_a_syn_carries_no_fast_open_option(void)
{
    static const embed_u8 cookie[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_FASTOPEN;
    IO(work_a)->build_args.fastopen_cookie = cookie;
    IO(work_a)->build_args.fastopen_len = 8u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN, IO(work_a)->res.hdr_len);
    TEST_ASSERT_EQUAL_UINT16(0u, fastopen_find((embed_u8)IDEMIP_TCP_OPT_FASTOPEN));
}

// RFC 7413 sec 4.1.1: the Cookie is "0, or 4 to 16 bytes (Length - 2)", and the Length "MUST be even". A build refuses
// a cookie of another length, and a cookie with no octets to copy.
// RFC 7413 sec 4.1.1: "limited by remaining space in the options field. The number MUST be even."
void test_a_build_refuses_a_fast_open_cookie_that_sec_4_1_1_does_not_allow(void)
{
    static const embed_u8 cookie[18] = {0};
    static const embed_u8 refused[] = {2u, 5u, 15u, 18u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(refused); i++)
    {
        aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
        IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_FASTOPEN;
        IO(work_a)->build_args.fastopen_cookie = cookie;
        IO(work_a)->build_args.fastopen_len = refused[i];
        TcpOut.build(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.built);
    }
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_FASTOPEN;
    IO(work_a)->build_args.fastopen_len = 8u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a cookie with no octets was built");

    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.fastopen_cookie = cookie;
    IO(work_a)->build_args.fastopen_len = 5u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "a cookie that no option sends was checked");
}

// RFC 7413 sec 4.1.1: the Length is "limited by remaining space in the options field". Where the cookie does not fit
// beside the other options, the build is refused, and the caller sends a SYN without it.
void test_a_fast_open_cookie_past_the_option_space_is_refused(void)
{
    static const embed_u8 cookie[16] = {0};
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK |
                                              IDEMIP_TCP_OUT_OPT_FASTOPEN);
    IO(work_a)->build_args.mss = 1460u;
    IO(work_a)->build_args.sack_blocks = 1u;
    IO(work_a)->build_args.fastopen_cookie = cookie;
    IO(work_a)->build_args.fastopen_len = 16u;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.built);
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

// --- RFC 5925 ----------------------------------------------------------------

#if IDEMIP_ENABLE_TCP_AO

// sec 2.2: kind 29, the Length, the two IDs and the MAC. A build leaves the last three at zero for TcpAo.sign, and it
// puts the option last. sec 7.6 has the option with the four of a SYN, which take all of the 40 octets.
void test_a_build_leaves_room_for_the_authentication_option(void)
{
    static const embed_u8 zeros[IDEMIP_TCP_OPT_AO_LEN - 2u] = {0u};
    aim_build(work_a, 100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)(IDEMIP_TCP_OUT_OPT_MSS | IDEMIP_TCP_OUT_OPT_SACK_PERM |
                                              IDEMIP_TCP_OUT_OPT_WS | IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_AO);
    IO(work_a)->build_args.mss = 1460u;
    for (embed_word i = 0u; i < 60u; i++)
    {
        g_buf[i] = 0xEEu;
    }
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 40u, IO(work_a)->res.hdr_len);
    const embed_word at = IDEMIP_TCP_HDR_LEN + 22u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_AO, g_buf[at]);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_AO_LEN, g_buf[at + 1u]);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(zeros, g_buf + at + 2u, EMBED_SIZEOF(zeros));

    aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->build_args.opts = (embed_u16)IDEMIP_TCP_OUT_OPT_AO;
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_HDR_LEN + 16u, IO(work_a)->res.hdr_len);
}

// sec 7.6: with the timestamps and this option, 14 octets are left, which hold one SACK block and not two.
void test_the_authentication_option_leaves_room_for_one_sack_block(void)
{
    for (embed_u8 blocks = 1u; blocks < 3u; blocks++)
    {
        aim_build(work_a, 100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
        IO(work_a)->build_args.opts =
            (embed_u16)(IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK | IDEMIP_TCP_OUT_OPT_AO);
        IO(work_a)->build_args.sack_blocks = blocks;
        TcpOut.build(work_a);
        TEST_ASSERT_EQUAL_INT((blocks == 1u) ? IDEMIP_OK : IDEMIP_ERR, IO(work_a)->status);
    }
}

#endif // IDEMIP_ENABLE_TCP_AO

// --- the urgent mechanism of the sender --------------------------------------------

#if IDEMIP_ENABLE_TCP_URGENT
// One segment at @p seq with SND.UNA and SND.UP as given. True when it has the URG bit.
static int urgent_at(embed_u32 una, embed_u32 up, embed_u32 seq, embed_u8 flags)
{
    aim_build(work_a, seq, 1u, flags, 0u, EMBED_NULL);
    IO(work_a)->build_args.up = 0x5A5Au;
    IO(work_a)->vars = (IdemIpTcpVars){.snd_una = una, .snd_nxt = seq, .snd_up = up};
    TcpOut.urgent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    return (IO(work_a)->build_args.flags & IDEMIP_TCP_URG) != 0u;
}
#endif

// RFC 9293 sec 3.8.5: the urgent field "must be added to the segment sequence number to yield the urgent pointer", and
// the pointer "MUST point to the sequence number of the octet following the urgent data" (MUST-62). The field goes in
// "all segments transmitted", so a segment with no data has it, and one past the urgent data does not. The sequence
// space wraps.
// RFC 9293 MUST-30 has the urgent mechanism.
void test_each_segment_before_the_urgent_pointer_has_the_urg_bit(void)
{
#if IDEMIP_ENABLE_TCP_URGENT
    static const embed_u32 start[] = {1000u, 0xFFFFFFF0u};
    for (embed_word i = 0u; i < 2u; i++)
    {
        const embed_u32 una = start[i];
        TEST_ASSERT_TRUE(urgent_at(una, una + 40u, una, (embed_u8)IDEMIP_TCP_ACK));
        TEST_ASSERT_EQUAL_UINT16(40u, IO(work_a)->build_args.up);
        TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_ACK | IDEMIP_TCP_URG, IO(work_a)->build_args.flags);
        TEST_ASSERT_TRUE(urgent_at(una, una + 40u, una + 39u, (embed_u8)IDEMIP_TCP_ACK));
        TEST_ASSERT_EQUAL_UINT16(1u, IO(work_a)->build_args.up);

        TEST_ASSERT_FALSE(urgent_at(una, una + 40u, una + 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG)));
        TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->build_args.up);
        TEST_ASSERT_FALSE(urgent_at(una, una + 40u, una + 60u, (embed_u8)IDEMIP_TCP_ACK));
        TEST_ASSERT_EQUAL_UINT32(una + 40u, IO(work_a)->vars.snd_up);
    }

    TcpOut.urgent(work_a);
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(urgent_at(1000u, 1040u, 1010u, (embed_u8)IDEMIP_TCP_ACK));
    TcpOut.build(work_a);
    TEST_ASSERT_EQUAL_UINT16(30u, idemip_tcp_urgent(g_buf));
#else
    aim_build(work_a, 1000u, 1u, (embed_u8)IDEMIP_TCP_ACK, 0u, EMBED_NULL);
    IO(work_a)->vars = (IdemIpTcpVars){.snd_una = 1000u, .snd_nxt = 1000u, .snd_up = 1040u};
    TcpOut.urgent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_TCP_ACK, IO(work_a)->build_args.flags);
#endif
}

// RFC 9293 sec 3.8.5: "A TCP implementation MUST support a sequence of urgent data of any length (MUST-31)", and the
// field has 16 bits. A pointer past it goes out as the largest one, since each octet up to there is urgent. The pointer
// of the next segments then advances.
void test_urgent_data_longer_than_the_field_goes_out_as_the_largest_pointer(void)
{
#if IDEMIP_ENABLE_TCP_URGENT
    static const embed_u32 ahead[] = {0xFFFFu, 0x10000u, 0x10001u, 200000u};
    for (embed_word i = 0u; i < 4u; i++)
    {
        TEST_ASSERT_TRUE(urgent_at(1000u, 1000u + ahead[i], 1000u, (embed_u8)IDEMIP_TCP_ACK));
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(0xFFFFu, IO(work_a)->build_args.up, "the pointer lost its high bits");
    }
    TEST_ASSERT_TRUE(urgent_at(1000u, 201000u, 200000u, (embed_u8)IDEMIP_TCP_ACK));
    TEST_ASSERT_EQUAL_UINT16(1000u, IO(work_a)->build_args.up);
#endif
}

// With no urgent data left, SND.UP follows SND.UNA. One that stays behind comes ahead again after half of the sequence
// space, and normal data then goes out as urgent.
void test_an_old_send_urgent_pointer_does_not_come_ahead_again(void)
{
#if IDEMIP_ENABLE_TCP_URGENT
    embed_u32 up = 5000u;
    embed_u32 una = 5000u;
    for (int step = 0; step < 6; step++)
    {
        TEST_ASSERT_FALSE_MESSAGE(urgent_at(una, up, una, (embed_u8)IDEMIP_TCP_ACK), "old urgent data came back");
        up = IO(work_a)->vars.snd_up;
        TEST_ASSERT_EQUAL_UINT32(una, up);
        una += 0x40000000u;
    }
#endif
}

// RFC 9293 sec 3.10.2: the urgent bit of a SEND before the connection is open "must be sent with the data segments", so
// a SYN has none. A reset carries no data that a user takes.
void test_a_syn_and_a_reset_have_no_urgent_pointer(void)
{
#if IDEMIP_ENABLE_TCP_URGENT
    static const embed_u8 flags[] = {IDEMIP_TCP_SYN, IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, IDEMIP_TCP_RST};
    for (embed_word i = 0u; i < EMBED_SIZEOF(flags); i++)
    {
        TEST_ASSERT_FALSE(urgent_at(1000u, 1040u, 1000u, flags[i]));
        TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->build_args.up);
        TEST_ASSERT_EQUAL_UINT32(1040u, IO(work_a)->vars.snd_up);
    }
#endif
}
