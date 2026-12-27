// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the windows of a connection: the zero-window probes of RFC 9293 sec 3.8.6.1, the override timeout of
// sec 3.8.6.2.1 rule (4), and the silly window syndrome avoidance of the receiver, sec 3.8.6.2.2.
//
// The first cases give one entry one state. The last ones let tcp_out and tcp_in run one connection together, as a
// caller does.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_out.h"

#include "src/tcp/tcp_defines.h"
#include "support/borrows.h"
#include <unity.h>

#define OFF ((embed_u32)IDEMIP_TCP_TIMER_OFF)
#define MSS 1000u
#define RTO 1000u
#define UNA 5000u
#define RCV 9000u

static embed_u8 *out_mem;
static embed_u8 *in_mem;

static TcpOutIo *out(void)
{
    return IDEMIP_TCP_OUT_IO(out_mem);
}

static TcpInIo *in(void)
{
    return IDEMIP_TCP_IN_IO(in_mem);
}

// An open connection with @p flight octets in flight, @p queued octets that wait, and the window at @p wnd.
static void conn(embed_u32 flight, embed_u32 queued, embed_u32 wnd)
{
    TcpOut.clear(out_mem);
    out()->vars = (IdemIpTcpVars){0};
    out()->ctl = (TcpPcbCtl){0};
    out()->send_args = (TcpOutSendArgs){0};
    out()->timer_args = (TcpOutTimerArgs){0};
    out()->wnd_args = (TcpOutWndArgs){0};
    out()->state = IDEMIP_TCP_STATE_ESTABLISHED;
    out()->vars.snd_una = UNA;
    out()->vars.snd_nxt = UNA + flight;
    out()->vars.snd_wnd = wnd;
    out()->vars.rcv_nxt = RCV;
    out()->vars.rcv_wnd = 4000u;
    out()->ctl.max_snd_wnd = 8000u;
    out()->ctl.cwnd = 8000u;
    out()->ctl.ssthresh = 6000u;
    out()->ctl.rto = RTO;
    out()->ctl.r2 = (embed_u8)IDEMIP_TCP_MAXRTX;
    out()->send_args.queued = queued;
    out()->send_args.eff_snd_mss = MSS;
    out()->timer_args.smss = MSS;
    out()->timer_args.now_ms = 100u;
}

void setUp(void)
{
    idemip_test_borrow(&out_mem, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    idemip_test_borrow(&in_mem, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    conn(0u, 0u, 8000u);
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// An ACK of the peer goes through tcp_in: it acknowledges @p ack and offers @p wnd.
static void peer_ack(embed_u32 ack, embed_u32 wnd)
{
    TcpIn.clear(in_mem);
    in()->vars = out()->vars;
    in()->ctl = out()->ctl;
    in()->state = out()->state;
    in()->listener = IDEMIP_TCP_PCB_NONE;
    in()->now_ms = out()->timer_args.now_ms;
    in()->held = EMBED_FALSE;
    in()->seg = (TcpInSegArgs){.seq = RCV, .ack = ack, .wnd = wnd, .flags = (embed_u8)IDEMIP_TCP_ACK};
    TcpIn.segment(in_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, in()->status);
    out()->vars = in()->vars;
    out()->ctl = in()->ctl;
    out()->state = in()->state;
}

// --- tcp_in: R2 and a window at zero ----------------------------------------------

// RFC 9293 sec 3.8.6.1 MUST-37 and SHLD-17: the peer answers each retransmission with a window of zero, so R2 does not
// close the connection. A caller that has only the retransmission timer gets this too.
void test_r2_does_not_close_a_connection_whose_peer_answers_with_a_zero_window(void)
{
    conn(500u, 0u, 8000u);
    for (embed_u32 round = 0u; round < 3u * IDEMIP_TCP_MAXRTX; round++)
    {
        out()->timer_args.flight = 500u;
        out()->timer_args.now_ms += 60000u;
        TcpTimer.rtx_expire(out_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out()->status);
        TEST_ASSERT_FALSE_MESSAGE(out()->res.r2, "R2 closed a connection that the peer keeps open");
        peer_ack(UNA, 0u);
        TEST_ASSERT_EQUAL_UINT8(0u, out()->ctl.nrtx);
    }
}

// sec 3.8.3 (c) stays for each other case: a duplicate ACK with an open window does not start the count again, and
// neither does a peer that is silent.
void test_r2_closes_a_connection_with_an_open_window_or_a_silent_peer(void)
{
    for (embed_u32 answers = 0u; answers < 2u; answers++)
    {
        conn(500u, 0u, (answers != 0u) ? 8000u : 0u);
        embed_u32 expiries = 0u;
        do
        {
            out()->timer_args.now_ms += 60000u;
            TcpTimer.rtx_expire(out_mem);
            if (answers != 0u)
            {
                peer_ack(UNA, 8000u);
            }
            expiries++;
        } while (!out()->res.r2 && expiries < 100u);
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_MAXRTX, expiries);
    }
}

#if IDEMIP_ENABLE_TCP_PERSIST

// --- sec 3.8.6.1, the zero-window probes -------------------------------------------

static void persist_arm(void)
{
    TcpTimer.persist_arm(out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out()->status);
}

static void persist_expire(void)
{
    out()->timer_args.now_ms = out()->ctl.persist_deadline;
    TcpTimer.persist_expire(out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out()->status);
}

// SHLD-29: "The transmitting host SHOULD send the first zero-window probe when a zero window has existed for the
// retransmission timeout period". The first probe is "at least one octet of new data".
// RFC 9293 MUST-36 has the probe of a zero window.
void test_the_first_probe_is_one_new_octet_after_the_retransmission_timeout(void)
{
    conn(0u, 3000u, 0u);
    out()->ctl.ack_segs = 1u;
    persist_arm();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_PERSIST_PROBE, out()->ctl.persist_kind);
    TEST_ASSERT_EQUAL_UINT32(100u + RTO, out()->ctl.persist_deadline);

    persist_expire();
    TEST_ASSERT_TRUE(out()->res.persist.probe);
    TEST_ASSERT_TRUE(out()->res.seg.fresh);
    TEST_ASSERT_FALSE(out()->res.persist.override);
    TEST_ASSERT_EQUAL_UINT32(UNA, out()->res.seg.seq);
    TEST_ASSERT_EQUAL_UINT32(1u, out()->res.seg.len);
    // The probe has the ACK bit as each segment does, so the acknowledgment that waits goes with it.
    TEST_ASSERT_EQUAL_UINT8(0u, out()->ctl.ack_segs);
    TEST_ASSERT_EQUAL_UINT32(RCV, out()->ctl.last_ack_sent);
}

// A connection with no measurement waits for the first RTO of RFC 6298 (2.1).
void test_a_probe_before_any_measurement_waits_for_the_initial_timeout(void)
{
    conn(0u, 1u, 0u);
    out()->ctl.rto = 0u;
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32(100u + IDEMIP_TCP_RTO_INIT_MS, out()->ctl.persist_deadline);
}

// RFC 9293 SHLD-30: it "SHOULD increase exponentially the interval between successive probes". RFC 6298 (2.5) bounds
// it. The probe after the first sends the octet at SND.UNA again, and Karn's algorithm takes no sample from it. A
// closed window is no congestion, so cwnd and ssthresh stay.
void test_the_probes_back_off_and_send_the_same_octet_again(void)
{
    conn(0u, 3000u, 0u);
    persist_arm();
    persist_expire();
    out()->vars.snd_nxt += 1u;
    embed_u32 wait = RTO;
    for (embed_u32 probe = 0u; probe < 10u; probe++)
    {
        wait = ((wait * 2u) < IDEMIP_TCP_RTO_MAX_MS) ? (wait * 2u) : IDEMIP_TCP_RTO_MAX_MS;
        TEST_ASSERT_EQUAL_UINT32(wait, out()->ctl.persist_deadline - out()->timer_args.now_ms);
        peer_ack(UNA, 0u);
        persist_arm();
        persist_expire();
        TEST_ASSERT_TRUE(out()->res.persist.probe);
        TEST_ASSERT_FALSE(out()->res.seg.fresh);
        TEST_ASSERT_EQUAL_UINT32(UNA, out()->res.seg.seq);
        TEST_ASSERT_EQUAL_UINT32(1u, out()->res.seg.len);
    }
    TEST_ASSERT_EQUAL_UINT32(8000u, out()->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(6000u, out()->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT32(RTO, out()->ctl.rto);
    out()->timer_args.sample_ms = 40u;
    TcpTimer.rtt(out_mem);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, out()->ctl.srtt, "a retransmitted probe gave an RTT sample");
}

// MUST-37, the "printer ran out of paper": the peer answers each probe for as long as it likes, and the connection
// stays. sec 3.8.3 (c) ends a connection whose peer answers none. Zero for R2 is the "infinity" of clause (d).
void test_an_answer_keeps_the_connection_and_silence_ends_it(void)
{
    conn(0u, 3000u, 0u);
    out()->ctl.r2 = 5u;
    persist_arm();
    for (embed_u32 probe = 0u; probe < 50u; probe++)
    {
        persist_expire();
        TEST_ASSERT_TRUE(out()->res.persist.probe);
        TEST_ASSERT_FALSE(out()->res.r1);
        TEST_ASSERT_FALSE(out()->res.r2);
        out()->vars.snd_nxt = UNA + 1u;
        peer_ack(UNA, 0u);
        persist_arm();
    }
    for (embed_u32 probe = 1u; probe <= 5u; probe++)
    {
        persist_expire();
        TEST_ASSERT_TRUE(out()->res.persist.probe);
        TEST_ASSERT_EQUAL_INT(probe >= IDEMIP_TCP_R1, out()->res.r1);
        TEST_ASSERT_FALSE(out()->res.r2);
    }
    persist_expire();
    TEST_ASSERT_TRUE(out()->res.r2);
    TEST_ASSERT_FALSE(out()->res.persist.probe);
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_PERSIST_NONE, out()->ctl.persist_kind);

    conn(1u, 0u, 0u);
    out()->ctl.r2 = 0u;
    persist_arm();
    for (embed_u32 probe = 0u; probe < 300u; probe++)
    {
        persist_expire();
        TEST_ASSERT_TRUE(out()->res.persist.probe);
        TEST_ASSERT_FALSE(out()->res.r2);
    }
    TEST_ASSERT_EQUAL_UINT8(0xFFu, out()->ctl.nrtx);
}

// MUST-35: "If the window shrinks to zero, the TCP implementation MUST probe it in the standard way". The octets in
// flight are then the probes, so the retransmission timer stops. It starts again when the window opens.
void test_a_window_that_shrinks_to_zero_hands_the_flight_to_the_probes_and_back(void)
{
    conn(2000u, 0u, 8000u);
    TcpTimer.rtx_arm(out_mem);
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
    TEST_ASSERT_EQUAL_UINT32(100u + RTO, out()->ctl.rtx_deadline);

    out()->timer_args.now_ms = 300u;
    peer_ack(UNA, 0u);
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT32(300u + RTO, out()->ctl.persist_deadline);
    TcpTimer.rtx_arm(out_mem);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(OFF, out()->ctl.rtx_deadline, "two timers send the same octets again");

    persist_expire();
    TEST_ASSERT_TRUE(out()->res.persist.probe);
    TEST_ASSERT_FALSE(out()->res.seg.fresh);
    TEST_ASSERT_EQUAL_UINT32(UNA, out()->res.seg.seq);

    out()->timer_args.now_ms = 2000u;
    peer_ack(UNA, 8000u);
    persist_arm();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_PERSIST_NONE, out()->ctl.persist_kind);
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
    TEST_ASSERT_EQUAL_UINT32(2000u + RTO, out()->ctl.rtx_deadline);
}

// An ACK of new data starts the retransmission timer before persist_arm runs, and that deadline stays.
void test_a_window_that_opens_keeps_a_timer_that_runs(void)
{
    conn(2000u, 0u, 0u);
    persist_arm();
    out()->vars.snd_wnd = 8000u;
    out()->ctl.rtx_deadline = 777u;
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32(777u, out()->ctl.rtx_deadline);
}

// The timer does not start again on each answer, or a peer that answers fast would hold each probe back.
void test_an_answer_does_not_move_the_deadline_of_the_next_probe(void)
{
    conn(0u, 10u, 0u);
    persist_arm();
    const embed_u32 deadline = out()->ctl.persist_deadline;
    out()->timer_args.now_ms += 400u;
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32(deadline, out()->ctl.persist_deadline);
}

// A window has a meaning only on a synchronized connection. SYN-SENT has SND.WND at zero because no segment came yet.
void test_a_connection_that_is_not_open_probes_nothing(void)
{
    static const IdemIpTcpState states[] = {IDEMIP_TCP_STATE_CLOSED, IDEMIP_TCP_STATE_LISTEN, IDEMIP_TCP_STATE_SYN_SENT,
                                            IDEMIP_TCP_STATE_SYN_RECEIVED};
    for (embed_word i = 0u; i < EMBED_SIZEOF(states) / EMBED_SIZEOF(states[0]); i++)
    {
        conn(1u, 100u, 0u);
        out()->state = states[i];
        out()->ctl.rtx_deadline = 777u;
        persist_arm();
        TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
        TEST_ASSERT_EQUAL_UINT32(777u, out()->ctl.rtx_deadline);
    }
    conn(0u, 0u, 0u);
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(OFF, out()->ctl.persist_deadline, "a connection with nothing to send probes");
}

// The deadline can pass after the window opened, or with no timer at all. No probe goes then.
void test_an_expiry_that_the_window_overtook_sends_nothing(void)
{
    conn(0u, 3000u, 0u);
    persist_arm();
    out()->vars.snd_wnd = 8000u;
    persist_expire();
    TEST_ASSERT_FALSE(out()->res.persist.probe);
    TEST_ASSERT_FALSE(out()->res.persist.override);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_PERSIST_OVERRIDE, out()->ctl.persist_kind);

    conn(0u, 0u, 8000u);
    persist_expire();
    TEST_ASSERT_FALSE(out()->res.persist.probe);
    TEST_ASSERT_FALSE(out()->res.persist.override);
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
}

#if IDEMIP_ENABLE_TCP_RACK

// RFC 8985 sec 8 has one of its timers run at a time, and a zero window stops each of them. The octet of a probe starts
// no loss probe. With the window open, a RACK timer that runs keeps the flight.
void test_the_probes_and_the_rack_timers_do_not_run_together(void)
{
    conn(0u, 3000u, 8000u);
    out()->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
    out()->rack_args = (TcpOutRackArgs){.seq = UNA, .len = 500u};
    out()->vars.snd_nxt = UNA + 500u;
    TcpRack.sent(out_mem);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_RACK_TIMER_PTO, out()->ctl.rack_timer);
    out()->vars.snd_wnd = 0u;
    persist_arm();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_RACK_TIMER_NONE, out()->ctl.rack_timer);
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.rack_deadline);

    out()->rack_args = (TcpOutRackArgs){.seq = UNA + 500u, .len = 1u};
    out()->vars.snd_nxt = UNA + 501u;
    TcpRack.sent(out_mem);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_RACK_TIMER_NONE, out()->ctl.rack_timer);

    out()->vars.snd_wnd = 8000u;
    out()->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_REO;
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.rtx_deadline);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_RACK_TIMER_REO, out()->ctl.rack_timer);
}

#endif // IDEMIP_ENABLE_TCP_RACK

// --- sec 3.8.6.2.1 rule (4), the override timeout ----------------------------------

// The window is open, but it is below one segment and below half of the largest one. No rule sends, and with nothing in
// flight no ACK comes. "To avoid a resulting deadlock, it is necessary to have a timeout to force transmission of
// data".
void test_the_override_timeout_ends_the_deadlock_of_a_small_window(void)
{
    conn(0u, 3000u, 300u);
    TcpOut.send(out_mem);
    TEST_ASSERT_FALSE(out()->res.send_now);
    persist_arm();
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_PERSIST_OVERRIDE, out()->ctl.persist_kind);
    TEST_ASSERT_EQUAL_UINT32(100u + IDEMIP_TCP_SWS_OVERRIDE_MS, out()->ctl.persist_deadline);
    persist_expire();
    TEST_ASSERT_TRUE(out()->res.persist.override);
    TEST_ASSERT_FALSE(out()->res.persist.probe);
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_PERSIST_NONE, out()->ctl.persist_kind);
    out()->send_args.force = EMBED_TRUE;
    TcpOut.send(out_mem);
    TEST_ASSERT_TRUE(out()->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(300u, out()->res.send_len);
}

// --- the two halves of one connection ----------------------------------------------

// sec 3.8.6.1: "This retransmission is essential to guarantee that when either TCP peer has a zero window the reopening
// of the window will be reliably reported to the other." The ACK that opened the window is lost here, and the answer to
// the next probe tells of it.
void test_a_lost_window_update_does_not_hang_the_connection(void)
{
    conn(0u, 3000u, 8000u);
    peer_ack(UNA, 0u);
    TcpOut.send(out_mem);
    TEST_ASSERT_FALSE(out()->res.send_now);
    persist_arm();
    persist_expire();
    out()->vars.snd_nxt += out()->res.seg.len;
    out()->send_args.queued -= out()->res.seg.len;
    peer_ack(UNA, 0u);
    persist_arm();
    persist_expire();
    TEST_ASSERT_TRUE(out()->res.persist.probe);

    // The peer has room now, so it takes the octet of the probe.
    peer_ack(UNA + 1u, 4000u);
    TEST_ASSERT_TRUE(in()->res.act & IDEMIP_TCP_IN_ACT_ACKED);
    persist_arm();
    TcpOut.send(out_mem);
    TEST_ASSERT_TRUE(out()->res.send_now);
    TEST_ASSERT_EQUAL_UINT32(MSS, out()->res.send_len);
    out()->vars.snd_nxt += MSS;
    TcpTimer.rtx_arm(out_mem);
    persist_arm();
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
    TEST_ASSERT_TRUE(out()->ctl.rtx_deadline != OFF);
}

#endif // IDEMIP_ENABLE_TCP_PERSIST

// A build without IDEMIP_ENABLE_TCP_PERSIST refuses the two entries and asks for nothing.
void test_a_build_without_the_persist_timer_refuses_its_entries(void)
{
#if !IDEMIP_ENABLE_TCP_PERSIST
    conn(0u, 3000u, 0u);
    TcpTimer.persist_arm(out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out()->status);
    TcpTimer.persist_expire(out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out()->status);
    TEST_ASSERT_FALSE(out()->res.persist.probe);
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.persist_deadline);
#endif
}

#if IDEMIP_ENABLE_TCP_RCV_SWS

// --- sec 3.8.6.2.2, the receive window ---------------------------------------------

// The receive buffer has @p buff octets, the application has @p user of them to read, and RCV.WND is @p wnd.
static void receive(embed_u32 buff, embed_u32 user, embed_u32 wnd)
{
    out()->wnd_args = (TcpOutWndArgs){.rcv_buff = buff, .rcv_user = user, .eff_snd_mss = MSS};
    out()->vars.rcv_wnd = wnd;
    TcpOut.wnd_open(out_mem);
}

// "RCV.BUFF - RCV.USER - RCV.WND >= min( Fr * RCV.BUFF, Eff.snd.MSS )", on each side of the threshold. The buffers are
// larger and smaller than two segments, so each arm of the min decides once.
void test_the_right_edge_moves_only_by_a_segment_or_half_of_the_buffer(void)
{
    static const struct
    {
        embed_u32 buff;
        embed_u32 user;
        embed_u32 wnd;
        embed_u32 after;
        embed_bool update;
    } cases[] = {
        {8000u, 7001u, 0u, 0u, EMBED_FALSE},
        {8000u, 7000u, 0u, 1000u, EMBED_TRUE},
        {8000u, 3000u, 4001u, 4001u, EMBED_FALSE},
        {8000u, 3000u, 4000u, 5000u, EMBED_TRUE},
        {1000u, 501u, 0u, 0u, EMBED_FALSE},
        {1000u, 500u, 0u, 500u, EMBED_TRUE},
        {8000u, 0u, 8000u, 8000u, EMBED_FALSE},
        {1u, 0u, 0u, 1u, EMBED_TRUE},
        {0u, 0u, 0u, 0u, EMBED_FALSE},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        conn(0u, 0u, 8000u);
        receive(cases[i].buff, cases[i].user, cases[i].wnd);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out()->status);
        TEST_ASSERT_EQUAL_UINT32(cases[i].after, out()->vars.rcv_wnd);
        TEST_ASSERT_EQUAL_INT(cases[i].update, out()->res.wnd_update);
        TEST_ASSERT_EQUAL_UINT16(cases[i].update ? IDEMIP_TCP_ACK : 0u, out()->reply.flags);
    }
}

// The update is "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>", and it carries the acknowledgment that waits.
void test_the_window_update_is_an_acknowledgment(void)
{
    conn(200u, 0u, 8000u);
    out()->ctl.ack_segs = 1u;
    out()->ctl.ack_deadline = 5u;
    receive(8000u, 0u, 0u);
    TEST_ASSERT_TRUE(out()->res.wnd_update);
    TEST_ASSERT_EQUAL_UINT32(UNA + 200u, out()->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(RCV, out()->reply.ack);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_ACK, out()->reply.flags);
    TEST_ASSERT_EQUAL_UINT8(0u, out()->ctl.ack_segs);
    TEST_ASSERT_EQUAL_UINT32(OFF, out()->ctl.ack_deadline);
    TEST_ASSERT_EQUAL_UINT32(RCV, out()->ctl.last_ack_sent);
}

// The section "combines with the delayed ACK algorithm". A delayed acknowledgment has the new window when it goes, and
// the peer still has a segment of window to use until then.
void test_a_delayed_acknowledgment_carries_the_new_window(void)
{
    out()->ctl.ack_segs = 1u;
    receive(8000u, 0u, 4000u);
    TEST_ASSERT_EQUAL_UINT32(8000u, out()->vars.rcv_wnd);
    TEST_ASSERT_FALSE(out()->res.wnd_update);
    TEST_ASSERT_EQUAL_UINT8(1u, out()->ctl.ack_segs);
}

// SHLD-14: "A TCP receiver SHOULD NOT shrink the window, i.e., move the right window edge to the left".
void test_a_buffer_that_gets_smaller_does_not_shrink_the_window(void)
{
    receive(2000u, 1500u, 4000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out()->status);
    TEST_ASSERT_EQUAL_UINT32(4000u, out()->vars.rcv_wnd);
    TEST_ASSERT_FALSE(out()->res.wnd_update);
    receive(8000u, 0u, 4000u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(8000u, out()->vars.rcv_wnd, "the edge moves to the right");
}

// After the FIN of the peer, no more data comes, so no update goes. In SYN-RECEIVED the data came with the SYN (RFC
// 7413 sec 4.2.2).
void test_only_a_state_that_receives_data_sends_an_update(void)
{
    for (embed_u32 state = 0u; state < IDEMIP_TCP_STATES; state++)
    {
        const embed_bool data = (state == IDEMIP_TCP_STATE_SYN_RECEIVED || state == IDEMIP_TCP_STATE_ESTABLISHED ||
                                 state == IDEMIP_TCP_STATE_FIN_WAIT_1 || state == IDEMIP_TCP_STATE_FIN_WAIT_2)
                                    ? EMBED_TRUE
                                    : EMBED_FALSE;
        conn(0u, 0u, 8000u);
        out()->state = (IdemIpTcpState)state;
        receive(8000u, 0u, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, out()->status);
        TEST_ASSERT_EQUAL_INT(data, out()->res.wnd_update);
    }
}

// RFC 7323 sec 2.3 shifts the window right by Rcv.Wind.Shift into 16 bits, and sec 2.3 has 14 as the largest shift.
// RCV.WND is no more than that offers.
void test_the_window_stays_within_what_the_field_can_offer(void)
{
    receive(0xFFFFFFFFu, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFu, out()->vars.rcv_wnd);
    out()->ctl.rcv_scale = 14u;
    receive(0xFFFFFFFFu, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFu << 14, out()->vars.rcv_wnd);
    out()->ctl.rcv_scale = 200u;
    receive(0xFFFFFFFFu, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFu << 14, out()->vars.rcv_wnd);
}

// A count of unread octets above the buffer, or no segment size, is an operand that no connection has.
void test_operands_that_no_buffer_has_are_refused(void)
{
    receive(1000u, 1001u, 10u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out()->status);
    TEST_ASSERT_EQUAL_UINT32(10u, out()->vars.rcv_wnd);
    out()->wnd_args = (TcpOutWndArgs){.rcv_buff = 1000u};
    TcpOut.wnd_open(out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out()->status);
}

#endif // IDEMIP_ENABLE_TCP_RCV_SWS

// A build without IDEMIP_ENABLE_TCP_RCV_SWS refuses the entry and leaves RCV.WND to the caller.
void test_a_build_without_the_receiver_rule_refuses_its_entry(void)
{
#if !IDEMIP_ENABLE_TCP_RCV_SWS
    out()->wnd_args = (TcpOutWndArgs){.rcv_buff = 8000u, .eff_snd_mss = MSS};
    TcpOut.wnd_open(out_mem);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, out()->status);
    TEST_ASSERT_EQUAL_UINT32(4000u, out()->vars.rcv_wnd);
    TEST_ASSERT_FALSE(out()->res.wnd_update);
#endif
}
