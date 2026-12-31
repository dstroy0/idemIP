// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_in.c
 * @brief RFC 9293 sec 3.10.7 SEGMENT ARRIVES, over the connection variables in the caller's borrow.
 *
 * The operand block and the context are regions of the one pointer each entry is handed, at
 * compile-time offsets, and no entry reads or writes a byte outside it or the segment the operand
 * block names. Two borrows therefore share nothing, and the same call on the same borrow does the
 * same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/icmp/icmp.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/pseudo.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_in.h"

#if IDEMIP_ENABLE_TCP

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it.
typedef struct
{
    embed_u32 ready;
} TcpInCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TCP_IN_OFF_CTX, EMBED_SIZEOF(TcpInCtx), IDEMIP_TCP_IN_BORROW, "tcp_in's context");

// The mark clear leaves.
#define TCP_IN_READY 0x54435049u

// The caller's borrow, split: the operand block, then the context. tcp_in.h publishes the offsets;
// the assert below proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_TCP_IN_OFF_CTX + EMBED_SIZEOF(TcpInCtx) <= IDEMIP_TCP_IN_BORROW,
                    "IDEMIP_TCP_IN_BORROW is short of the operand block and the context - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define TCP_IN_CTX(w) ((TcpInCtx *)(void *)((w) + IDEMIP_TCP_IN_OFF_CTX))
#define TCP_IN_IO(w) IDEMIP_TCP_IN_IO(w)

// --- the sequence space ----------------------------------------------------

// RFC 9293 sec 3.4: "all arithmetic dealing with sequence numbers must be performed modulo 2^32. This
// unsigned arithmetic preserves the relationship of sequence numbers as they cycle from 2^32 - 1 to 0
// again." A number's distance forward from an edge is that subtraction, and those distances order the
// whole space from that edge with no wrap ambiguity.
static embed_u32 tcp_in_from(embed_u32 seq, embed_u32 edge)
{
    return seq - edge;
}

// RFC 9293 sec 3.4's "acceptable ack": "SND.UNA < SEG.ACK =< SND.NXT".
static embed_bool tcp_in_ack_new(embed_u32 ack, embed_u32 una, embed_u32 nxt)
{
    embed_u32 at = tcp_in_from(ack, una);
    return (at != 0u && at <= tcp_in_from(nxt, una)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 9293 sec 3.10.7.4 fifth's window-update guard, "SND.UNA =< SEG.ACK =< SND.NXT".
static embed_bool tcp_in_ack_within(embed_u32 ack, embed_u32 una, embed_u32 nxt)
{
    return (tcp_in_from(ack, una) <= tcp_in_from(nxt, una)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 5961 sec 5.2: "The ACK value is considered acceptable only if it is in the range of
// ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT)", MAX.SND.WND being "the largest window that the
// local sender has ever received from its peer". The left edge is that subtraction modulo 2^32, and
// every comparison is a distance from it.
// RFC 5961 sec 5.2: "TCP stacks that implement this mitigation MUST add an additional input check to any incoming
// segment."
static embed_bool tcp_in_ack_in_range(embed_u32 ack, embed_u32 una, embed_u32 nxt, embed_u32 max_snd_wnd)
{
    embed_u32 left = una - max_snd_wnd;
    return (tcp_in_from(ack, left) <= tcp_in_from(nxt, left)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 9293 sec 3.10.7.4 Table 6, all four cases of "the acceptability test for an incoming segment".
// SEG.LEN counts the SYN and FIN that occupy sequence space (sec 3.4).
//
// RFC 7323 sec 2.4: "The receiver MUST honor, as in window, any segment that would have been in window for any <ACK>
// sent by the receiver."
static embed_bool tcp_in_seg_acceptable(embed_u32 seq, embed_u32 len, embed_u32 rcv_nxt, embed_u32 rcv_wnd)
{
    if (len == 0u)
    {
        if (rcv_wnd == 0u)
        {
            return (seq == rcv_nxt) ? EMBED_TRUE : EMBED_FALSE; // SEG.SEQ = RCV.NXT
        }
        return (tcp_in_from(seq, rcv_nxt) < rcv_wnd) ? EMBED_TRUE : EMBED_FALSE;
    }
    if (rcv_wnd == 0u)
    {
        return EMBED_FALSE; // "not acceptable"
    }
    if (tcp_in_from(seq, rcv_nxt) < rcv_wnd)
    {
        return EMBED_TRUE; // RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND
    }
    // RCV.NXT =< SEG.SEQ+SEG.LEN-1 < RCV.NXT+RCV.WND
    return (tcp_in_from(seq + len - 1u, rcv_nxt) < rcv_wnd) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 7323 sec 5.2: "the 'timestamps' are 32-bit unsigned integers in a modular 32-bit space. Thus,
// 'less than' is defined the same way it is for TCP sequence numbers ... s < t if 0 < (t - s) < 2^31".
static embed_bool tcp_in_ts_lt(embed_u32 s, embed_u32 t)
{
    embed_u32 d = tcp_in_from(t, s);
    return (d != 0u && d < 0x80000000u) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 5961 sec 3.2 step 3's "within the current receive window (RCV.NXT < SEG.SEQ <
// RCV.NXT+RCV.WND)", which is the span that earns a challenge ACK rather than a reset.
//
// The open end is written out because sec 3.2's span is open at both ends, and it is not measured:
// the only caller has already refused SEG.SEQ == RCV.NXT, which is the one sequence number the
// distance can be zero for.
static embed_bool tcp_in_rst_in_window(embed_u32 seq, embed_u32 rcv_nxt, embed_u32 rcv_wnd)
{
    embed_u32 at = tcp_in_from(seq, rcv_nxt);
    return (at != 0u && at < rcv_wnd) ? EMBED_TRUE : EMBED_FALSE; // GCOVR_EXCL_BR_LINE
}

// --- the replies -----------------------------------------------------------

// RFC 9293 sec 3.10.7.4 first: "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>". The same three fields carry
// sec 3.5.2 group 3's "empty acknowledgment segment ... containing the current send sequence number
// and an acknowledgment indicating the next sequence number expected to be received", RFC 5961 sec
// 3.2's challenge ACK and RFC 5961 sec 4.2's.
// RFC 3168 sec 6.1.3: the receiver "continues to set the ECN-Echo flag in all the ACK packets it sends
// ... until it receives a CWR packet". The ECE bit that an ACK of this connection carries, or zero. In the AccECN mode,
// the ACK has the ACE field of RFC 9768 sec 3.2.2.
static embed_u16 tcp_in_echo(const TcpInIo *io)
{
    const embed_u16 both = (embed_u16)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_ECE_OWED);
#if IDEMIP_ENABLE_TCP_ACCECN
    if (io->ctl.accecn.mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return IDEMIP_TCP_ACE_FLAGS(tcp_accecn.ace(&io->ctl.accecn));
    }
#endif
    return ((io->ctl.flags & both) == both) ? (embed_u16)IDEMIP_TCP_ECE : 0u;
}

static void tcp_in_put_ack(TcpInIo *io)
{
    io->reply.seq = io->vars.snd_nxt;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (embed_u16)(IDEMIP_TCP_ACK | tcp_in_echo(io));
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK;
    // RFC 7323 sec 4.3: "Last.ACK.sent holds the ACK field from the last segment sent."
    io->ctl.last_ack_sent = io->reply.ack;
    // This acknowledgment carries RCV.NXT, so no RFC 9293 sec 3.8.6.3 delayed acknowledgment waits.
    io->ctl.ack_segs = 0u;
    io->ctl.ack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
}

// RFC 9293 sec 3.8.6.3, the acknowledgment of in-order data. RFC 5681 sec 4.2: "an ACK SHOULD be
// generated for at least every second full-sized segment, and MUST be generated within 500 ms of the
// arrival of the first unacknowledged packet." This end counts segments of each size, as sec 4.2
// prefers: "acknowledging at least every second segment, regardless of size". The first segment waits
// for TcpPcbCtl::delack_ms, and the second takes the acknowledgment at once. A segment that fills all
// or part of a gap takes it at once too.
// The second segment is SHLD-19 of RFC 9293.
//
// RFC 5681 sec 3.2: "A TCP receiver SHOULD send an immediate duplicate ACK when an out- of-order segment arrives."
// RFC 5681 sec 3.2: "a TCP receiver SHOULD send an immediate ACK when the incoming segment fills in all or part of a
// gap in the sequence space."
// RFC 5681 sec 4.2: "The delayed ACK algorithm specified in [RFC1122] SHOULD be used by a TCP receiver."
// RFC 5681 sec 4.2: "a TCP receiver MUST NOT excessively delay acknowledgments."
// RFC 5681 sec 4.2: "an ACK MUST NOT be delayed for more than 500 ms waiting on a second full-sized segment to arrive."
// RFC 5681 sec 4.2: "the receiver SHOULD send an immediate duplicate ACK when it receives a data segment above a gap in
// the sequence space."
// RFC 5681 sec 4.2: "the receiver SHOULD send an immediate ACK when it receives a data segment that fills in all or
// part of a gap in the sequence space."
// RFC 5681 sec 4.2: "A TCP receiver MUST NOT generate more than one ACK for every incoming segment,"
//
// RFC 3465 sec 3.2: "However, a receiver SHOULD send an ACK for every second full-sized segment that arrives."
// RFC 3465 sec 3.2: "Furthermore, a receiver MUST NOT withhold an ACK for more than 500 ms."
//
// RFC 6582 sec 5: "Out-of-order data segments SHOULD be acknowledged immediately, in order to accelerate loss recovery"
static void tcp_in_ack_text(TcpInIo *io)
{
    if (io->ctl.delack_ms == 0u || io->ctl.ack_segs != 0u || io->held)
    {
        tcp_in_put_ack(io);
        return;
    }
#if IDEMIP_ENABLE_TCP_DSACK
    // The report of old octets is for "the most recent packet" (RFC 2883 sec 4), so it does not wait.
    if (io->ctl.dup_left != io->ctl.dup_right)
    {
        tcp_in_put_ack(io);
        return;
    }
#endif
    const embed_u32 at = io->now_ms + (embed_u32)io->ctl.delack_ms;
    io->ctl.ack_deadline = (at == (embed_u32)IDEMIP_TCP_TIMER_OFF) ? (at + 1u) : at;
    io->ctl.ack_segs = 1u;
    io->res.act |= IDEMIP_TCP_IN_ACT_DELACK;
}

// RFC 9293 sec 3.5.2 group 2: "If the incoming segment has an ACK field, the reset takes its sequence
// number from the ACK field of the segment; otherwise, the reset has sequence number zero and the ACK
// field is set to the sum of the sequence number and segment length of the incoming segment."
static void tcp_in_put_rst(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_ACK) != 0u)
    {
        io->reply.seq = io->seg.ack;
        io->reply.ack = 0u;
        io->reply.flags = (embed_u16)IDEMIP_TCP_RST;
    }
    else
    {
        io->reply.seq = 0u;
        io->reply.ack = io->seg.seq + io->seg.len;
        io->reply.flags = (embed_u16)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK);
    }
    io->res.act |= IDEMIP_TCP_IN_ACT_RST;
}

// RFC 5961 sec 7: "in any 5 second window, no more than 10 challenge ACKs should be sent", counted
// with "a timestamp and a counter". A challenge past the limit is reported and not sent, so the
// segment is still dropped and the exchange sec 10 warns about is bounded.
//
// Two ends that each refuse the segments of the other answer each acknowledgment with one more. The
// same count bounds that exchange.
//
// The count is one connection's, as RFC 5961 erratum 4772 asks. A count of the whole host is a side channel: a node
// that uses it up on its own connection sees from what remains whether a forged segment drew a challenge on another
// connection (CVE-2016-5696).
// RFC 5961 sec 7: "An implementation SHOULD include an ACK throttling mechanism to be conservative."
static void tcp_in_put_counted(TcpInIo *io)
{
    if (tcp_in_from(io->now_ms, io->ctl.challenge_ms) >= (embed_u32)IDEMIP_TCP_CHALLENGE_WINDOW_MS)
    {
        io->ctl.challenge_ms = io->now_ms;
        io->ctl.challenges = 0u;
    }
    if (io->ctl.challenges >= (embed_u32)IDEMIP_TCP_CHALLENGE_ACKS)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_THROTTLED;
        return;
    }
    io->ctl.challenges++;
    tcp_in_put_ack(io);
}

// The challenge ACK of RFC 5961 sec 3.2 and sec 4.2.
static void tcp_in_put_challenge(TcpInIo *io)
{
    io->res.act |= IDEMIP_TCP_IN_ACT_CHALLENGE;
    tcp_in_put_counted(io);
}

// The acknowledgment that answers a refused segment: RFC 9293 sec 3.10.7.4 first, RFC 7323 sec 5.3 R1 and RFC 5961 sec
// 5.2. A segment with data or a FIN gets it each time, because its sender waits for it. An acknowledgment has neither,
// so two ends cannot start an exchange on that path.
static void tcp_in_put_refusal(TcpInIo *io)
{
    if (io->seg.data_len != 0u || (io->seg.flags & IDEMIP_TCP_FIN) != 0u)
    {
        tcp_in_put_ack(io);
        return;
    }
    tcp_in_put_counted(io);
}

// RFC 9293 sec 3.6 MUST-13: "When a connection is closed actively, it MUST linger in the TIME-WAIT
// state for a time 2xMSL (Maximum Segment Lifetime)", and Figure 5 leaves TIME-WAIT on
// "Timeout=2MSL". The instant that timeout falls at is the TCB's, so a restart moves it.
static void tcp_in_put_2msl(TcpInIo *io)
{
    io->res.act |= IDEMIP_TCP_IN_ACT_2MSL;
    io->ctl.time_wait_deadline = io->now_ms + (2u * (embed_u32)IDEMIP_TCP_MSL_MS);
}

// RFC 9293 sec 3.8.4 MUST-26 counts the keep-alive interval from the last data or acknowledgment
// that the connection received. An acceptable segment starts the interval again, and the count of
// probes with no answer goes back to zero. A connection whose keep-alives are off keeps no deadline.
static void tcp_in_keep_rearm(TcpInIo *io)
{
    if (io->ctl.keep_idle_ms == 0u)
    {
        return;
    }
    const embed_u32 at = io->now_ms + io->ctl.keep_idle_ms;
    io->ctl.keep_deadline = (at == (embed_u32)IDEMIP_TCP_TIMER_OFF) ? (at + 1u) : at;
    io->ctl.keep_cnt_sent = 0u;
}

// The operand block's result members, before a call decides anything.
static void tcp_in_result_clear(TcpInIo *io)
{
    io->reply.seq = 0u;
    io->reply.ack = 0u;
    io->reply.flags = 0u;
    io->res.act = 0u;
    io->res.acked = 0u;
    io->res.dsack_left = 0u;
    io->res.dsack_right = 0u;
    io->res.text_seq = 0u;
    io->res.text_off = 0u;
    io->res.text_len = 0u;
    io->res.acceptable = EMBED_FALSE;
}

// --- the entries -----------------------------------------------------------

// The context is the whole borrow past the operand block, so one store covers it. The operand block
// is the caller's and is left as it was found, except for the members a call reports through.
void idemip_tcp_in_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    TcpInIo *io = TCP_IN_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_IN_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_TCP_IN_BORROW - IDEMIP_TCP_IN_OFF_CTX);
    TCP_IN_CTX(work)->ready = TCP_IN_READY;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->seg, .val = 0, .bytes = EMBED_SIZEOF(io->seg));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->opts, .val = 0, .bytes = EMBED_SIZEOF(io->opts));
    tcp_in_result_clear(io);
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_TCP_FASTOPEN
// RFC 7413 sec 4.1.1: the Cookie is "0, or 4 to 16 bytes (Length - 2)", and the Length "MUST be even".
// A Length of 2 carries no cookie, which is a cookie request.
// RFC 7413 sec 4.1.1: "limited by remaining space in the options field. The number MUST be even."
// RFC 7413 sec 9: "Current and new implementations SHOULD use option (34)."
static embed_bool tcp_in_fastopen_len_ok(embed_u8 len)
{
    if (len == (embed_u8)IDEMIP_TCP_OPT_LEN_MIN)
    {
        return EMBED_TRUE;
    }
    return (len >= IDEMIP_TCP_OPT_LEN_MIN + IDEMIP_TCP_FASTOPEN_COOKIE_MIN &&
            len <= IDEMIP_TCP_OPT_LEN_MIN + IDEMIP_TCP_FASTOPEN_COOKIE_MAX && (len & 1u) == 0u)
               ? EMBED_TRUE
               : EMBED_FALSE;
}
#endif

#if IDEMIP_ENABLE_TCP_ACCECN
// RFC 9768 sec 3.2.3 has a reader take "those whole 3-octet fields that fit within the length and ignore the remainder
// of the option", for each Length. The option on a SYN "MUST be ignored" (sec 3.2.3.2.1), and the caller has that test.
//
// RFC 9768 sec 3.2.3: "All implementations of a Data Sender that read any AccECN Option MUST be able to read AccECN
// Options of any of the above lengths."
// RFC 9768 sec 3.2.3: "It is RECOMMENDED to implement both sending and receiving of AccECN Options."
// RFC 9768 sec 3.2.3.2.1: "If there is somehow an AccECN Option on a SYN, it MUST be ignored when forwarded or
// received."
static void tcp_in_accecn_option(TcpInOpts *opts, const embed_u8 *opt, embed_u8 kind, embed_u8 len)
{
    const embed_bool order1 = (embed_bool)(kind == (embed_u8)IDEMIP_TCP_OPT_ACCECN1);
    const embed_u8 *const field = opt + IDEMIP_TCP_OPT_OFF_DATA;
    const embed_u8 count = (embed_u8)((len - IDEMIP_TCP_OPT_LEN_MIN) / IDEMIP_TCP_OPT_ACCECN_FIELD);
    opts->present |= (embed_u8)IDEMIP_TCP_IN_OPT_ACCECN;
    opts->accecn_fields = 0u;
    if (count > 0u)
    {
        // Explicit cast narrows the read to its width.
        *(order1 ? &opts->accecn_e1b : &opts->accecn_e0b) =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = field, .width = MMGR_ENDIAN_24);
        opts->accecn_fields |= order1 ? (embed_u8)IDEMIP_TCP_ACCECN_E1B : (embed_u8)IDEMIP_TCP_ACCECN_E0B;
    }
    if (count > 1u)
    {
        // Explicit cast narrows the read to its width.
        opts->accecn_ceb = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                 .src = field + IDEMIP_TCP_OPT_ACCECN_FIELD, .width = MMGR_ENDIAN_24);
        opts->accecn_fields |= (embed_u8)IDEMIP_TCP_ACCECN_CEB;
    }
    if (count > 2u)
    {
        // Explicit cast narrows the read to its width.
        *(order1 ? &opts->accecn_e0b : &opts->accecn_e1b) = (embed_u32)EMBED_CALL(
            magna_extremitas.rd, EndianCfg, .src = field + (2u * IDEMIP_TCP_OPT_ACCECN_FIELD), .width = MMGR_ENDIAN_24);
        opts->accecn_fields |= order1 ? (embed_u8)IDEMIP_TCP_ACCECN_E0B : (embed_u8)IDEMIP_TCP_ACCECN_E1B;
    }
}
#endif

// RFC 9293 sec 3.1's header and sec 3.2's options, read where they lie. The checksum covers the
// pseudo-header of sec 3.1 over IPv4 and of RFC 8200 sec 8.1 over IPv6, and RFC 1071 sec 1 makes a
// span that already carries its checksum sum to all ones, so the verify is that sum against zero. RFC 9293 sec 3.1:
// "the receiver MUST check it (MUST-3)". The walk takes the options of each segment (MUST-5), and End of Option List,
// No Operation and Maximum Segment Size are the three that MUST-4 names. SEG.LEN is the data octets "counting SYN and
// FIN" (sec 3.4). RFC 7323 sec 2.3: "The window field (SEG.WND) in the header of every incoming segment, with the
// exception of <SYN> segments, MUST be left-shifted by Snd.Wind.Shift bits."
// Each option but kinds 0 and 1 has a length (RFC 9293 MUST-68). The MSS option is RFC 9293 MUST-14.
//
// RFC 7323 sec 3.2: "When the ACK bit is not set, the receiver MUST ignore the value of the TSecr field."
void idemip_tcp_in_parse(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->seg, EMBED_SIZEOF(io->seg));
    mmgr_buf_zero(&io->opts, EMBED_SIZEOF(io->opts));
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY || io->parse_args.seg == EMBED_NULL ||
        io->parse_args.local_ip == EMBED_NULL || io->parse_args.remote_ip == EMBED_NULL)
    {
        return;
    }
    if (io->parse_args.len < (embed_u16)IDEMIP_TCP_HDR_LEN)
    {
        return;
    }
    const embed_u8 *h = io->parse_args.seg;
    embed_word hdr = idemip_tcp_hdr_len(h);
    if (hdr < (embed_word)IDEMIP_TCP_HDR_LEN || hdr > (embed_word)io->parse_args.len)
    {
        return;
    }
    embed_u32 sum = 0u;
    if (!idemip_pseudo_accum(&sum, io->parse_args.ip_version, (embed_u8)IDEMIP_TCP_PROTO, io->parse_args.remote_ip,
                             io->parse_args.local_ip, (embed_u32)io->parse_args.len))
    {
        return; // a version that names no pseudo-header
    }
    if (idemip_cksum_final(idemip_cksum_accum(sum, h, (embed_word)io->parse_args.len)) != 0u)
    {
        return;
    }

    // Explicit cast narrows the read to its width.
    embed_u16 flags = idemip_tcp_flags(h);
#if IDEMIP_ENABLE_TCP_ACCECN
    flags |= (embed_u16)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = h + IDEMIP_TCP_OFF_OFFS_FLAGS,
                                               .width = MMGR_ENDIAN_16) &
                         IDEMIP_TCP_AE);
#endif
    embed_u16 data = (embed_u16)((embed_word)io->parse_args.len - hdr);
    embed_u32 len = (embed_u32)data;
    if ((flags & IDEMIP_TCP_SYN) != 0u)
    {
        len++;
    }
    if ((flags & IDEMIP_TCP_FIN) != 0u)
    {
        len++;
    }
    io->seg.seq = idemip_tcp_seq(h);
    io->seg.ack = idemip_tcp_ack(h);
    io->seg.len = len;
    io->seg.data_len = data;
    io->seg.up = idemip_tcp_urgent(h);
    io->seg.flags = flags;
    // Explicit cast narrows the mask result, which holds two bits.
    io->seg.ecn = (embed_u8)(io->parse_args.ecn & IDEMIP_ECN_MASK);
    io->seg.wnd = (embed_u32)idemip_tcp_window(h);
    if ((flags & IDEMIP_TCP_SYN) == 0u)
    {
        embed_u8 shift = io->parse_args.snd_scale;
        if (shift > (embed_u8)IDEMIP_TCP_WS_MAX)
        {
            shift = (embed_u8)IDEMIP_TCP_WS_MAX;
        }
        io->seg.wnd <<= shift;
    }
    io->opts.hdr_len = (embed_u16)hdr;

    IdemIpTcpOptWalk w;
    idemip_tcp_opt_walk(&w, h);
    while (idemip_tcp_opt_next(&w))
    {
        if (w.kind == (embed_u8)IDEMIP_TCP_OPT_MSS && w.len == (embed_u8)IDEMIP_TCP_OPT_MSS_LEN)
        {
            io->opts.mss = idemip_tcp_opt_mss(w.opt);
            io->opts.present |= (embed_u8)IDEMIP_TCP_IN_OPT_MSS;
        }
        else if (w.kind == (embed_u8)IDEMIP_TCP_OPT_WS && w.len == (embed_u8)IDEMIP_TCP_OPT_WS_LEN &&
                 (flags & IDEMIP_TCP_SYN) != 0u)
        {
            // RFC 7323 sec 2.2: "A Window Scale option in a segment without a SYN bit MUST be
            // ignored."
            io->opts.ws = idemip_tcp_opt_ws(w.opt);
            io->opts.present |= (embed_u8)IDEMIP_TCP_IN_OPT_WS;
        }
        else if (w.kind == (embed_u8)IDEMIP_TCP_OPT_TS && w.len == (embed_u8)IDEMIP_TCP_OPT_TS_LEN)
        {
            io->opts.tsval = idemip_tcp_opt_tsval(w.opt);
            // RFC 7323 sec 3.2: "When the ACK bit is not set, the receiver MUST ignore the value of the TSecr field."
            io->opts.tsecr = ((flags & IDEMIP_TCP_ACK) != 0u) ? idemip_tcp_opt_tsecr(w.opt) : 0u;
            io->opts.present |= (embed_u8)IDEMIP_TCP_IN_OPT_TS;
        }
        else if (w.kind == (embed_u8)IDEMIP_TCP_OPT_SACK_PERM && w.len == (embed_u8)IDEMIP_TCP_OPT_SACK_PERM_LEN)
        {
            io->opts.present |= (embed_u8)IDEMIP_TCP_IN_OPT_SACK_PERM;
        }
        else if (w.kind == (embed_u8)IDEMIP_TCP_OPT_SACK && w.len >= IDEMIP_TCP_SACK_BYTES(1u) &&
                 w.len <= IDEMIP_TCP_SACK_BYTES(IDEMIP_TCP_SACK_BLOCKS_MAX) &&
                 ((w.len - IDEMIP_TCP_OPT_LEN_MIN) & (IDEMIP_TCP_SACK_BLOCK_LEN - 1u)) == 0u)
        {
            // RFC 2018 sec 3: "A SACK option that specifies n blocks will have a length of 8*n+2 bytes".
            // Each block is "Left Edge of Block" and then "Right Edge of Block", 32 bits each.
            // Explicit cast narrows the count, which the length test above holds at four or less
            io->opts.sack_blocks = (embed_u8)((w.len - IDEMIP_TCP_OPT_LEN_MIN) >> IDEMIP_TCP_SACK_BLOCK_SHIFT);
            for (embed_u8 b = 0u; b < io->opts.sack_blocks; b++)
            {
                const embed_u8 *edge = w.opt + IDEMIP_TCP_OPT_OFF_DATA + ((embed_word)b << IDEMIP_TCP_SACK_BLOCK_SHIFT);
                // Explicit cast narrows the read to its width.
                io->opts.sack_left[b] =
                    (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = edge, .width = MMGR_ENDIAN_32);
                // Explicit cast narrows the read to its width.
                io->opts.sack_right[b] =
                    (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = edge + 4u, .width = MMGR_ENDIAN_32);
            }
            io->opts.present |= (embed_u8)IDEMIP_TCP_IN_OPT_SACK;
        }
#if IDEMIP_ENABLE_TCP_FASTOPEN
        else if (w.kind == (embed_u8)IDEMIP_TCP_OPT_FASTOPEN && (flags & IDEMIP_TCP_SYN) != 0u &&
                 tcp_in_fastopen_len_ok(w.len))
        {
            // RFC 7413 sec 4.1.1: "Options with invalid Length values or without the SYN flag set MUST be
            // ignored."
            // Explicit cast narrows the cookie length, which the test above holds at 16 or less
            io->opts.fastopen_len = (embed_u8)(w.len - IDEMIP_TCP_OPT_LEN_MIN);
            EMBED_CALL(proxim.read, ProximusCfg, .dst = io->opts.fastopen_cookie, .at = w.opt + IDEMIP_TCP_OPT_OFF_DATA,
                       .size = (embed_word)io->opts.fastopen_len);
            io->opts.present |= (embed_u8)IDEMIP_TCP_IN_OPT_FASTOPEN;
        }
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
        else if ((w.kind == (embed_u8)IDEMIP_TCP_OPT_ACCECN0 || w.kind == (embed_u8)IDEMIP_TCP_OPT_ACCECN1) &&
                 (flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_ACK)) != IDEMIP_TCP_SYN)
        {
            tcp_in_accecn_option(&io->opts, w.opt, w.kind, w.len);
        }
#endif
    }
    // RFC 9293 sec 3.1 MUST-7: "TCP implementations MUST be prepared to handle an illegal option
    // length (e.g., zero)". The walk stops on one and says so, and the options read before it stand.
    io->status = w.bad ? IDEMIP_ERR : IDEMIP_OK;
}

// RFC 9293 sec 3.4's "A segment is judged to occupy a portion of valid receive sequence space", in
// the four cases sec 3.10.7.4 Table 6 lays out.
void idemip_tcp_in_acceptable(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY)
    {
        return;
    }
    io->res.acceptable = tcp_in_seg_acceptable(io->seg.seq, io->seg.len, io->vars.rcv_nxt, io->vars.rcv_wnd);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.10.7.1: "If the state is CLOSED (i.e., TCB does not exist) ... An incoming segment
// containing a RST is discarded. An incoming segment not containing a RST causes a RST to be sent in
// response."
void idemip_tcp_in_closed(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
    {
        return;
    }
    tcp_in_put_rst(io);
}

// RFC 9293 sec 3.7.1 sets the send MSS from the MSS Option of the SYN. MUST-15 gives the default where
// the SYN carries none: 536 octets for IPv4 and 1220 octets for IPv6. An option value of zero names no
// segment size. The default thus applies to it too.
//
// RFC 8201 sec 5.4: "A TCP implementation must also store the Maximum Segment Size (MSS) value received from its peer,
// which represents the EMTU_R, the largest packet that can be reassembled by the receiver, and must not send any
// segment larger than this MSS, regardless of the PMTU."
static void tcp_in_take_mss(TcpInIo *io)
{
    if ((io->opts.present & IDEMIP_TCP_IN_OPT_MSS) != 0u && io->opts.mss != 0u)
    {
        io->ctl.mss = io->opts.mss;
        return;
    }
    io->ctl.mss = (io->parse_args.ip_version == 6u) ? (embed_u16)IDEMIP_TCP_MSS_DEFAULT_IP6
                                                    : (embed_u16)IDEMIP_TCP_MSS_DEFAULT_IP4;
}

// The options of a SYN or a SYN,ACK that this end uses too. The SYN,ACK has an option where its bit here is on, and the
// shift counts go to each window after the SYN exchange.
//
// RFC 7323 sec 2.3: "Upon receiving a <SYN> segment with a Window Scale option containing shift.cnt = S, a TCP MUST set
// Snd.Wind.Shift to S and MUST set Rcv.Wind.Shift to R; otherwise, it MUST set both Snd.Wind.Shift and Rcv.Wind.Shift
// to zero." The caller has R in rcv_scale. Appendix A saves SEG.TSval in TS.Recent and turns on Snd.TS.OK. RFC 2018 sec
// 2 has the option in the SYN alone.
// RFC 7323 sec 2.2: "both sides MUST send Window Scale options in their <SYN> segments to enable window scaling in
// either direction."
// RFC 7323 sec 3.2: "The TCP SHOULD remember this state by setting a flag, referred to as Snd.TS.OK, to one."
static void tcp_in_take_options(TcpInIo *io)
{
    TcpPcbCtl *const ctl = &io->ctl;
    ctl->flags &= (embed_u16) ~(IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK);
    ctl->snd_scale = 0u;
    // Explicit cast narrows the mask result, which keeps the other bits.
    ctl->tx = (embed_u16)(ctl->tx & ~IDEMIP_TCP_TX_WS_OK);
    if ((io->opts.present & IDEMIP_TCP_IN_OPT_WS) != 0u && (ctl->refuse & IDEMIP_TCP_REFUSE_WS) == 0u)
    {
        ctl->snd_scale = (io->opts.ws < (embed_u8)IDEMIP_TCP_WS_MAX) ? io->opts.ws : (embed_u8)IDEMIP_TCP_WS_MAX;
        ctl->tx |= (embed_u16)IDEMIP_TCP_TX_WS_OK;
    }
    else
    {
        ctl->rcv_scale = 0u;
    }
    if ((io->opts.present & IDEMIP_TCP_IN_OPT_TS) != 0u && (ctl->refuse & IDEMIP_TCP_REFUSE_TS) == 0u)
    {
        ctl->flags |= (embed_u16)IDEMIP_TCP_CTL_TS_OK;
        ctl->ts_recent = io->opts.tsval;
        ctl->ts_recent_ms = io->now_ms;
    }
    if ((io->opts.present & IDEMIP_TCP_IN_OPT_SACK_PERM) != 0u && (ctl->refuse & IDEMIP_TCP_REFUSE_SACK) == 0u)
    {
        ctl->flags |= (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
    }
}

#if IDEMIP_ENABLE_TCP_ACCECN

// RFC 9768 sec 3.2.3.2.4: "in either direction the initial value of the EE0B field or EE1B field in an AccECN Option
// (if one exists) ought to be non-zero." A client has this test for the SYN,ACK, and a server for the segment that
// acknowledges its SYN. A field of a later segment can wrap to zero.
//
// RFC 9768 sec 3.2.3.2.4: "Note that the Data Sender MUST NOT test whether the arriving"
static embed_bool tcp_in_ecn_zeroed(const TcpInOpts *opts)
{
    return (embed_bool)(((opts->accecn_fields & IDEMIP_TCP_ACCECN_E0B) != 0u && opts->accecn_e0b == 0u) ||
                        ((opts->accecn_fields & IDEMIP_TCP_ACCECN_E1B) != 0u && opts->accecn_e1b == 0u));
}

// RFC 9768 sec 3.1, on the first SYN or SYN,ACK of a connection that takes part in ECN. It enters the mode of Table 2
// of sec 3.1.2. The Classic mode is RFC 3168, which IDEMIP_TCP_CTL_ECN_OK holds.
//
// RFC 9768 sec 3.1.1: "The TCP Client MUST NOT enter AccECN mode (or any feedback mode) before it has received the
// first SYN/ACK."
// RFC 9768 sec 3.1.2: "If the TCP Client has set itself into Classic ECN feedback mode, it MUST comply with [RFC3168]."
// RFC 9768 sec 3.1.2: "Then it MUST comply with [RFC3168]."
// RFC 9768 sec 3.1.2: "Host A MUST then enter the same feedback mode as it would have entered had it been a responding
// host and received the same SYN."
// RFC 9768 sec 3.1.5: "If for any reason a host is not willing to provide ECN feedback on a particular TCP connection,
// it SHOULD clear the AE, CWR, and ECE flags in all SYN and/or SYN/ACK packets that it sends."
// RFC 9768 sec 3.1.5: "MUST NOT set ECT if it is in Not ECN feedback mode."
// RFC 3168 sec 6.1.1: "A host that is not willing to use ECN on a TCP connection SHOULD clear both the ECE and CWR
// flags in all non-ECN-setup SYN and/or SYN-ACK packets that it sends to indicate this unwillingness."
// RFC 3168 sec 6.1.1: "Receivers MUST correctly handle all forms of the non-ECN-setup SYN and SYN-ACK packets."
static void tcp_in_ecn_setup(TcpInIo *io)
{
    TcpPcbAccecn *const accecn = &io->ctl.accecn;
    const embed_u8 ace = IDEMIP_TCP_ACE_OF(io->seg.flags);
    io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_ECN_OK;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) == 0u)
    {
        return;
    }
    if ((io->seg.flags & IDEMIP_TCP_ACK) == 0u)
    {
        (void)tcp_accecn.syn(accecn, ace, io->seg.ecn);
    }
    else
    {
        if (tcp_accecn.syn_ack(accecn, ace, io->seg.ecn, io->seg.data_len) == IDEMIP_TCP_ACCECN_CE)
        {
            // Sec 3.2.2.2: "the TCP Client still triggers the congestion control actions necessary to respond to the
            // CE feedback."
            io->res.act |= IDEMIP_TCP_IN_ACT_ECE;
        }
        if (tcp_in_ecn_zeroed(&io->opts))
        {
            accecn->bits |= (embed_u16)IDEMIP_TCP_ACCECN_OPT_DEAF;
        }
    }
    accecn->s_tsval = io->opts.tsval;
    if (accecn->mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_CLASSIC)
    {
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    }
}

#else

// RFC 3168 sec 6.1.1, on a SYN or a SYN-ACK. An "ECN-setup SYN packet" has "the ECE and CWR flags
// set", and an "ECN-setup SYN-ACK packet" has "only the ECE flag set but the CWR flag not set". The
// connection uses ECN when this end takes part and the segment is the ECN-setup form. Any other form
// ends it: "If a host has received at least one non-ECN-setup SYN or non-ECN-setup SYN-ACK packet,
// then it SHOULD NOT set ECT on data packets."
static void tcp_in_ecn_setup(TcpInIo *io)
{
    const embed_u8 marks = (embed_u8)(io->seg.flags & (IDEMIP_TCP_ECE | IDEMIP_TCP_CWR));
    const embed_u8 setup = ((io->seg.flags & IDEMIP_TCP_ACK) != 0u) ? (embed_u8)IDEMIP_TCP_ECE
                                                                    : (embed_u8)(IDEMIP_TCP_ECE | IDEMIP_TCP_CWR);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) != 0u && marks == setup)
    {
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    }
    else
    {
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_ECN_OK;
    }
}

#endif // IDEMIP_ENABLE_TCP_ACCECN

// The SYN,ACK that answers a SYN. RFC 3168 sec 6.1.1: "If a host has received an ECN-setup SYN packet,
// then it MAY send an ECN-setup SYN-ACK packet. Otherwise, it MUST NOT send an ECN-setup SYN-ACK
// packet." "When Host B sends an ECN-setup SYN-ACK packet, it sets the ECE flag but not the CWR flag." In the AccECN
// mode, the three flags reflect the ECN field of the SYN (RFC 9768 sec 3.1.2 Table 2).
//
// RFC 9768 sec 3.1.1: "Then it MUST set the AE, CWR, and ECE TCP flags on the SYN/ACK to the combination in the top
// block of Table 2 that feeds back the IP-ECN field that arrived on the SYN."
// RFC 9768 sec 3.1.1: "The TCP Server MUST NOT set one of these four combinations of flags on the SYN/ACK unless the
// preceding SYN requested support for AccECN as above."
// RFC 9768 sec 3.1.2: "Then host A MUST send the same SYN/ACK as it would have sent had it been a responding host."
static embed_u16 tcp_in_syn_ack(const TcpInIo *io)
{
    const embed_u16 ece = ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u) ? (embed_u16)IDEMIP_TCP_ECE : 0u;
#if IDEMIP_ENABLE_TCP_ACCECN
    if (io->ctl.accecn.mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return (embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK |
                           IDEMIP_TCP_ACE_FLAGS(tcp_accecn.reflect(io->ctl.accecn.ecn)));
    }
#endif
    return (embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | ece);
}

// RFC 3168 sec 6.1.3, the receiver. A CWR packet ends the echo, and a CE data packet starts it:
// "After the receipt of the CWR packet, acknowledgments for subsequent non-CE data packets do not have
// the ECN-Echo flag set. If another CE packet is received by the data receiver, the receiver would
// once again send ACK packets with the ECN-Echo flag set." The callers pass only a segment inside the
// window, since sec 6.1.5 has the receiver "ignore the CE codepoint on out-of-window packets".
//
// RFC 3168 sec 6.1.1: "that host MUST process these packets as specified for an ECN- capable connection."
// RFC 3168 sec 6.1.5: "the TCP data receiver SHOULD ignore the ECN field on arriving data packets that are outside of
// the receiver's current window."
// RFC 3168 sec 6.1.5: "the TCP data receiver SHOULD ignore the CE codepoint on out-of-window packets."
static void tcp_in_ecn_take(TcpInIo *io)
{
#if IDEMIP_ENABLE_TCP_ACCECN
    // RFC 9768 sec 3.2 counts each acceptable packet. The data of this segment, or an acknowledgment that waits, is the
    // "unacknowledged data" of sec 3.2.2.5.1.
    tcp_accecn.received(&io->ctl.accecn, io->seg.ecn, io->seg.data_len,
                        (embed_bool)(io->seg.data_len != 0u || io->ctl.ack_segs != 0u));
#endif
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) == 0u)
    {
        return;
    }
    if ((io->seg.flags & IDEMIP_TCP_CWR) != 0u)
    {
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_ECE_OWED;
    }
    if (io->seg.ecn == (embed_u8)IDEMIP_ECN_CE && io->seg.data_len != 0u)
    {
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECE_OWED;
    }
}

#if IDEMIP_ENABLE_TCP_FASTOPEN
// RFC 7413 sec 4.2.2, the server on a SYN with a valid cookie: "Buffer the data and notify the
// application." Then "If the FastOpened flag is set, the packet acknowledges the SYN and data sequence.
// Otherwise, it acknowledges only the SYN sequence." The caller sets IDEMIP_TCP_CTL_FASTOPEN where
// IsCookieValid() held. The octets inside RCV.WND are taken, and RCV.NXT advances over them.
static void tcp_in_fastopen_text(TcpInIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_FASTOPEN) == 0u || io->seg.data_len == 0u)
    {
        return;
    }
    embed_u32 avail = (embed_u32)io->seg.data_len;
    if (avail > io->vars.rcv_wnd)
    {
        avail = io->vars.rcv_wnd;
    }
    io->res.text_seq = io->vars.rcv_nxt;
    io->res.text_off = 0u;
    // Explicit cast narrows the count, which the data length of the segment holds below 65536
    io->res.text_len = (embed_u16)avail;
    idemip_tcp_rcv_advance(&io->vars, avail);
    io->vars.rcv_wnd -= avail;
    io->res.act |= IDEMIP_TCP_IN_ACT_TEXT;
    if ((io->seg.flags & IDEMIP_TCP_PSH) != 0u)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_PUSH;
    }
}
#endif

// The start of the receive half on a SYN, in RFC 9293 sec 3.10.7.2 third and sec 3.10.7.3 fourth: "RCV.NXT is set to
// SEG.SEQ+1, IRS is set to SEG.SEQ". No urgent data waits, so RCV.UP starts at RCV.NXT.
static void tcp_in_take_irs(TcpInIo *io)
{
    io->vars.irs = io->seg.seq;
    io->vars.rcv_nxt = io->seg.seq + 1u;
    io->vars.rcv_up = io->vars.rcv_nxt;
    io->ctl.rcv_read = io->vars.rcv_nxt;
}

// RFC 9293 sec 3.10.7.2 LISTEN STATE, its four checks in order. The ISS the third needs is
// @ref IdemIpTcpVars::iss, which the caller draws through tcp_isn.h before the call.
void idemip_tcp_in_listen(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY || io->state != IDEMIP_TCP_STATE_LISTEN)
    {
        return;
    }
    io->status = IDEMIP_OK;

    // First: "An incoming RST should be ignored. Return."
    if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
    {
        return;
    }
    // Second: "Any acknowledgment is bad if it arrives on a connection still in the LISTEN state."
    if ((io->seg.flags & IDEMIP_TCP_ACK) != 0u)
    {
        io->reply.seq = io->seg.ack;
        io->reply.ack = 0u;
        io->reply.flags = (embed_u16)IDEMIP_TCP_RST;
        io->res.act |= IDEMIP_TCP_IN_ACT_RST;
        return;
    }
    // Fourth: "This should not be reached. Drop the segment and return."
    if ((io->seg.flags & IDEMIP_TCP_SYN) == 0u)
    {
        return;
    }
    // Third: "Set RCV.NXT to SEG.SEQ+1, IRS is set to SEG.SEQ ... SND.NXT is set to ISS+1 and SND.UNA
    // to ISS. The connection state should be changed to SYN-RECEIVED."
    tcp_in_take_irs(io);
    io->vars.snd_nxt = io->vars.iss + 1u;
    io->vars.snd_una = io->vars.iss;
    io->vars.snd_up = io->vars.iss;
    io->vars.snd_wnd = io->seg.wnd;
    io->vars.snd_wl1 = io->seg.seq;
    io->vars.snd_wl2 = io->vars.iss;
    // RFC 5961 sec 5.2 defines MAX.SND.WND as "the largest window that the local sender has ever
    // received from its peer", so every window this connection takes raises it.
    if (io->seg.wnd > io->ctl.max_snd_wnd)
    {
        io->ctl.max_snd_wnd = io->seg.wnd;
    }
    io->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    tcp_in_take_mss(io);
    io->ctl.rcv_scale = idemip_tcp_wnd_shift(io->vars.rcv_wnd);
    io->ctl.rcv_buff = io->vars.rcv_wnd;
    tcp_in_take_options(io);
    tcp_in_ecn_setup(io);
#if IDEMIP_ENABLE_TCP_FASTOPEN
    tcp_in_fastopen_text(io);
#endif
    io->reply.seq = io->vars.iss;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = tcp_in_syn_ack(io);
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK;
    // RFC 7323 Appendix A, the SYN,ACK of the second and fourth checks: "Last.ACK.sent is set to
    // RCV.NXT."
    io->ctl.last_ack_sent = io->reply.ack;
}

// RFC 7323 sec 5.3 rule R1: "If there is a Timestamps option in the arriving segment, SEG.TSval <
// TS.Recent, TS.Recent is valid (see later discussion), and if the RST bit is not set, then treat the
// arriving segment as not acceptable". Reports true when R1 rejects the segment, and changes nothing.
//
// RFC 7323 sec 3.2: "A TCP MUST NOT abort a TCP connection because any segment lacks an expected TSopt."
// RFC 7323 sec 3.2: "If a TSopt is received on a connection where TSopt was not negotiated in the initial three-way
// handshake, the TSopt MUST be ignored and the packet processed normally."
// RFC 7323 sec 5.3: "the following processing MUST be performed on all incoming segments for a synchronized
// connection."
// RFC 7323 sec 5.3: "the timestamp MUST be checked only when a segment first arrives at the receiver,"
static embed_bool tcp_in_paws(const TcpInIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) == 0u || (io->opts.present & IDEMIP_TCP_IN_OPT_TS) == 0u ||
        (io->seg.flags & IDEMIP_TCP_RST) != 0u)
    {
        return EMBED_FALSE;
    }
    // sec 5.5: "The validity of TS.Recent needs to be checked only if the basic PAWS timestamp
    // check fails ... If TS.Recent is found to be invalid, then the segment is accepted".
    return (tcp_in_ts_lt(io->opts.tsval, io->ctl.ts_recent) &&
            tcp_in_from(io->now_ms, io->ctl.ts_recent_ms) <= (embed_u32)IDEMIP_TCP_TS_RECENT_MAX_MS)
               ? EMBED_TRUE
               : EMBED_FALSE;
}

// RFC 7323 sec 5.3 rule R3: "If an arriving segment satisfies SEG.TSval >= TS.Recent and SEG.SEQ <=
// Last.ACK.sent (see Section 4.3), then record its timestamp in TS.Recent." R1 left only a TSval that is
// at TS.Recent or after it, and one that meets an invalid TS.Recent, which sec 5.5 has R3 record too.
//
// Rule R2, "If the segment is outside the window, reject it", comes first. The figure in RFC 7323 Appendix A saves the
// timestamp ahead of the window test. A forged segment then needs no sequence number in the window to put TS.Recent
// ahead of the peer, and R1 drops each segment of the peer after that (CVE-2005-0356). The caller thus takes R3 only
// for a segment that passed R2 and the ACK test of RFC 5961 sec 5.2. RFC 7323 sec 5.2 has a reset change nothing here,
// and no reset comes this far.
//
// RFC 7323 sec 3.2: "The exact rules on which TSval MUST be echoed are given in Section 4.3."
// RFC 7323 sec 4.3: "when delayed ACKs are in use, the receiver SHOULD reply with the TSval field from the earliest
// unacknowledged segment."
// RFC 7323 sec 4.3: "An <ACK> for an out-of-order segment SHOULD, therefore, contain the timestamp from the most recent
// segment that advanced RCV.NXT."
// RFC 7323 sec 4.3: "the timestamp from the latest segment (which filled the hole) MUST be echoed."
// RFC 7323 sec 5.2: "The choice of incoming timestamps to be saved for this comparison MUST guarantee a value that is
// monotonically non-decreasing."
static void tcp_in_take_ts(TcpInIo *io)
{
    // While Snd.TS.OK is on, a segment with no option does not come this far either. "SEG.SEQ <= Last.ACK.sent" is a
    // distance forward from SEG.SEQ.
    if ((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u && tcp_in_from(io->ctl.last_ack_sent, io->seg.seq) < 0x80000000u)
    {
        io->ctl.ts_recent = io->opts.tsval;
        io->ctl.ts_recent_ms = io->now_ms;
    }
}

// sec 3.10.7.4's sixth, seventh and eighth checks, which sec 3.10.7.3's fourth continues into.
static void tcp_in_check_urg(TcpInIo *io);
static void tcp_in_check_text(TcpInIo *io);
static void tcp_in_check_fin(TcpInIo *io);

// RFC 9293 sec 3.10.7.3 SYN-SENT STATE, its five checks in order. The third, the security and
// compartment of Appendix A.1, has nothing in a TCB here to compare and is not made.
// RFC 5961 sec 3.2: "In all other cases the receiver MUST silently discard the segment."
void idemip_tcp_in_syn_sent(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY || io->state != IDEMIP_TCP_STATE_SYN_SENT)
    {
        return;
    }
    io->status = IDEMIP_OK;

    embed_bool ack_ok = EMBED_FALSE;
    // First: "If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit is set, if so
    // drop the segment and return) ... If SND.UNA < SEG.ACK =< SND.NXT, then the ACK is acceptable."
    if ((io->seg.flags & IDEMIP_TCP_ACK) != 0u)
    {
        if (tcp_in_from(io->seg.ack, io->vars.iss) == 0u ||
            tcp_in_from(io->seg.ack, io->vars.iss) > tcp_in_from(io->vars.snd_nxt, io->vars.iss))
        {
            if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
            {
                return;
            }
            io->reply.seq = io->seg.ack;
            io->reply.ack = 0u;
            io->reply.flags = (embed_u16)IDEMIP_TCP_RST;
            io->res.act |= IDEMIP_TCP_IN_ACT_RST;
            return;
        }
        ack_ok = tcp_in_ack_new(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt);
    }
    // Second: "If the ACK was acceptable, then signal to the user 'error: connection reset', drop the
    // segment, enter CLOSED state, delete TCB, and return. Otherwise (no ACK), drop the segment and
    // return." RFC 5961 sec 3.2's exact-RCV.NXT check is the synchronized-state rule and does not
    // apply here: in SYN-SENT no IRS has been taken, so RCV.NXT names nothing to match. RFC 9293 erratum 8167 removes
    // the text of sec 3.10.7.3 that asks for the check.
    if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
    {
        if (ack_ok)
        {
            io->state = IDEMIP_TCP_STATE_CLOSED;
            io->res.act |= IDEMIP_TCP_IN_ACT_RESET | IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_DELETE;
        }
        return;
    }
    // Fifth: "if neither of the SYN or RST bits is set, then drop the segment and return."
    if ((io->seg.flags & IDEMIP_TCP_SYN) == 0u)
    {
        return;
    }
    // Fourth: "RCV.NXT is set to SEG.SEQ+1, IRS is set to SEG.SEQ. SND.UNA should be advanced to
    // equal SEG.ACK (if there is an ACK), and any segments on the retransmission queue that are
    // thereby acknowledged should be removed."
    tcp_in_take_irs(io);
    tcp_in_take_mss(io);
    tcp_in_take_options(io);
    tcp_in_ecn_setup(io);
    if (ack_ok)
    {
        io->res.acked = tcp_in_from(io->seg.ack, io->vars.snd_una);
        io->vars.snd_una = io->seg.ack;
        io->res.act |= IDEMIP_TCP_IN_ACT_ACKED;
    }
    io->vars.snd_wnd = io->seg.wnd;
    io->vars.snd_wl1 = io->seg.seq;
    io->vars.snd_wl2 = io->seg.ack;
    if (io->seg.wnd > io->ctl.max_snd_wnd)
    {
        io->ctl.max_snd_wnd = io->seg.wnd;
    }
    // "If SND.UNA > ISS (our SYN has been ACKed), change the connection state to ESTABLISHED, form an
    // ACK segment <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK> and send it."
    if (tcp_in_from(io->vars.snd_una, io->vars.iss) != 0u)
    {
        io->state = IDEMIP_TCP_STATE_ESTABLISHED;
        io->res.act |= IDEMIP_TCP_IN_ACT_ESTABLISHED;
        tcp_in_put_ack(io);
        // "If there are other controls or text in the segment, then continue processing at the sixth
        // step under Section 3.10.7.4 where the URG bit is checked; otherwise, return." sec 3.10.7.3
        // adds "it is legal to send and receive application data on SYN segments".
        if (io->seg.data_len != 0u || (io->seg.flags & (IDEMIP_TCP_FIN | IDEMIP_TCP_URG)) != 0u)
        {
            tcp_in_check_urg(io);
            tcp_in_check_text(io);
            // The seventh check holds the "Segments with higher beginning sequence numbers", and
            // one arriving here has none: RCV.NXT was set to SEG.SEQ+1 four lines above, which is
            // exactly where this segment's text begins. The guard is written because the eighth check must
            // not run on a held segment wherever it is called from, and its held arm is not measured
            // from here, because sec 3.10.7.3 leaves nothing for the seventh check to hold.
            if ((io->res.act & IDEMIP_TCP_IN_ACT_HOLD) == 0u) // GCOVR_EXCL_BR_LINE
            {
                tcp_in_check_fin(io);
            }
        }
        return;
    }
    // "Otherwise, enter SYN-RECEIVED, form a SYN,ACK segment <SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK> and
    // send it." RFC 9293 MUST-10 has this simultaneous open.
    io->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    io->reply.seq = io->vars.iss;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = tcp_in_syn_ack(io);
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK;
    // RFC 7323 Appendix A, the SYN,ACK of the second and fourth checks: "Last.ACK.sent is set to
    // RCV.NXT."
    io->ctl.last_ack_sent = io->reply.ack;
}

// RFC 9293 sec 3.10.7.4 second and fourth: a connection in SYN-RECEIVED from a passive OPEN goes back to LISTEN. One
// that a SYN opened from TIME-WAIT goes back there. RFC 9293 sec 3.6.1 (2) has that connection return to TIME-WAIT "if
// the SYN turns out to be an old duplicate", and the reset of a peer that sent no such SYN shows it. The linger ends
// when it would have ended without the SYN.
static void tcp_in_to_listen(TcpInIo *io)
{
#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
    if (io->ctl.tw.on)
    {
        io->vars.snd_una = io->ctl.tw.snd_nxt;
        io->vars.snd_nxt = io->ctl.tw.snd_nxt;
        io->vars.rcv_nxt = io->ctl.tw.rcv_nxt;
        io->vars.rcv_up = io->ctl.tw.rcv_nxt;
        io->ctl.rcv_read = io->ctl.tw.rcv_nxt; // the application of the old connection is gone
        io->ctl.last_ack_sent = io->ctl.tw.rcv_nxt;
        io->ctl.ts_recent = io->ctl.tw.ts_recent;
        io->ctl.ts_recent_ms = io->ctl.tw.ts_recent_ms;
        io->ctl.flags = io->ctl.tw.ts_ok ? (embed_u16)IDEMIP_TCP_CTL_TS_OK : 0u;
        io->ctl.tw.on = EMBED_FALSE;
#if IDEMIP_ENABLE_TCP_ACCECN
        // RFC 9768 sec 3.1.2 has a host in TIME-WAIT "ignore any previous state about the negotiation of AccECN".
        mmgr_buf_zero(&io->ctl.accecn, EMBED_SIZEOF(io->ctl.accecn));
#endif
        // The SYN,ACK has no more retransmissions.
        io->ctl.rtx_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
        io->ctl.nrtx = 0u;
#if IDEMIP_ENABLE_TCP_AO
        // Only a connection without the option opens again.
        mmgr_buf_zero(&io->ctl.ao, EMBED_SIZEOF(io->ctl.ao));
#endif
        io->state = IDEMIP_TCP_STATE_TIME_WAIT;
        io->res.act |= IDEMIP_TCP_IN_ACT_TIME_WAIT | IDEMIP_TCP_IN_ACT_FLUSH;
        return;
    }
#endif
    io->state = IDEMIP_TCP_STATE_LISTEN;
    io->res.act |= IDEMIP_TCP_IN_ACT_LISTEN;
}

// How a connection ends in each state, on a reset that is valid and on a hard ICMP error. The two callers
// refuse CLOSED and LISTEN, which have no connection to end.
// The act bits tell the application how it ended (RFC 9293 MUST-12).
static void tcp_in_end(TcpInIo *io)
{
    io->res.act |= IDEMIP_TCP_IN_ACT_FLUSH;
    if (io->state == IDEMIP_TCP_STATE_SYN_RECEIVED && io->listener != IDEMIP_TCP_PCB_NONE)
    {
        // RFC 9293 sec 3.10.7.4 second: "If this connection was initiated with a passive OPEN (i.e., came from the
        // LISTEN state), then return this connection to LISTEN state and return".
        tcp_in_to_listen(io);
        return;
    }
    if (io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        // The same check, for an active OPEN: "the connection was refused".
        io->res.act |= IDEMIP_TCP_IN_ACT_REFUSED;
    }
    else if (io->state <= IDEMIP_TCP_STATE_CLOSE_WAIT)
    {
        // SYN-SENT, ESTABLISHED, FIN-WAIT-1, FIN-WAIT-2 and CLOSE-WAIT give the user a reset signal. CLOSING, LAST-ACK
        // and TIME-WAIT give none.
        io->res.act |= IDEMIP_TCP_IN_ACT_RESET;
    }
    io->state = IDEMIP_TCP_STATE_CLOSED;
    io->res.act |= IDEMIP_TCP_IN_ACT_DELETE;
}

// RFC 9293 sec 3.10.7.4 second, in the three steps that section takes from RFC 5961 sec 3.2.
// Reports true when processing stops here.
// RFC 5961 sec 3.2: "implementations SHOULD implement the following steps in place of those specified in [RFC0793]".
// RFC 5961 sec 3.2: "If the RST bit is set and the sequence number exactly matches the next expected sequence number
// (RCV.NXT), then TCP MUST reset the connection."
// RFC 5961 sec 3.2: "TCP MUST send an acknowledgment (challenge ACK)" and "TCP MUST drop the unacceptable segment and
// stop processing the incoming packet further."  RFC 5961 sec 4.2: "Upon receipt of
// a valid RST, the local TCP endpoint MUST terminate its connection."
static embed_bool tcp_in_check_rst(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_RST) == 0u)
    {
        return EMBED_FALSE;
    }
    // Each step reads SEG.SEQ alone, because a peer can put data in a reset (RFC 9293 sec 3.5.3 SHLD-2).
    // 1) "If the RST bit is set and the sequence number is outside the current receive window,
    // silently drop the segment."
    if (io->seg.seq != io->vars.rcv_nxt && !tcp_in_rst_in_window(io->seg.seq, io->vars.rcv_nxt, io->vars.rcv_wnd))
    {
        return EMBED_TRUE;
    }
    // 3) "If the RST bit is set and the sequence number does not exactly match the next expected
    // sequence value, yet is within the current receive window, TCP endpoints MUST send an
    // acknowledgment (challenge ACK) ... After sending the challenge ACK, TCP endpoints MUST drop the
    // unacceptable segment and stop processing the incoming packet further."
    if (io->seg.seq != io->vars.rcv_nxt)
    {
        tcp_in_put_challenge(io);
        return EMBED_TRUE;
    }
    // 2) "If the RST bit is set and the sequence number exactly matches the next expected sequence
    // number (RCV.NXT), then TCP endpoints MUST reset the connection in the manner prescribed below
    // according to the connection state."
    tcp_in_end(io);
    return EMBED_TRUE;
}

#if IDEMIP_ENABLE_TCP_ACCECN

// RFC 9768 sec 3.1.5: a handshake with both kinds of ECN "MUST reset the connection with a RST packet". SEG.SEQ is the
// RCV.NXT of a peer in a synchronized state, and SEG.ACK acknowledges its SYN, which a peer in SYN-SENT needs.
static void tcp_in_ecn_reset(TcpInIo *io)
{
    io->reply.seq = io->vars.iss + 1u;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (embed_u16)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK);
    io->res.act |= IDEMIP_TCP_IN_ACT_RST;
    tcp_in_end(io);
}

// RFC 9768 sec 3.1.5, a SYN or a SYN,ACK of the peer that comes again. It is valid with the ISN of the first one, and a
// segment with ACK must acknowledge what this end sent. Thus a node that does not know both numbers cannot change the
// marks of this end. Reports true when the reply is formed.
//
// RFC 9768 sec 3.1.5: "SHOULD ignore the TCP-ECN flags in SYNs or SYN/ACKs that are received after the implementation
// reaches the ESTABLISHED state"
// RFC 9768 sec 3.1.5: "SHOULD respond to any subsequent valid SYN using a SYN/ACK with (AE,CWR,ECE) = (0,0,0), even if
// the SYN is offering to negotiate Classic ECN or AccECN feedback mode."
static embed_bool tcp_in_ecn_again(TcpInIo *io)
{
    TcpPcbAccecn *const accecn = &io->ctl.accecn;
    const embed_u8 ace = IDEMIP_TCP_ACE_OF(io->seg.flags);
    const embed_bool half_open = (embed_bool)(io->state == IDEMIP_TCP_STATE_SYN_RECEIVED);
    if (accecn->mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_NONE || io->seg.seq != io->vars.irs)
    {
        return EMBED_FALSE;
    }
    if ((io->seg.flags & IDEMIP_TCP_ACK) != 0u)
    {
        if (io->listener != IDEMIP_TCP_PCB_NONE ||
            !tcp_in_ack_in_range(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt, io->ctl.max_snd_wnd))
        {
            return EMBED_FALSE;
        }
        // The challenge ACK of the caller answers it, with the handshake encoding of sec 3.2.2.1. Its flags have no
        // other effect in a synchronized state.
        if (tcp_accecn.syn_ack(accecn, ace, io->seg.ecn, 0u) == IDEMIP_TCP_ACCECN_RESET && half_open)
        {
            tcp_in_ecn_reset(io);
            return EMBED_TRUE;
        }
        return EMBED_FALSE;
    }
    if (!half_open)
    {
        return EMBED_FALSE;
    }
    if (tcp_accecn.syn(accecn, ace, io->seg.ecn) == IDEMIP_TCP_ACCECN_RESET)
    {
        tcp_in_ecn_reset(io);
        return EMBED_TRUE;
    }
    // "SHOULD acknowledge a valid SYN arriving with (AE,CWR,ECE) = (0,0,0) by emitting an AccECN SYN/ACK". The Not ECN
    // and Classic modes send their own SYN,ACK again.
    io->reply.seq = io->vars.iss;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = tcp_in_syn_ack(io);
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK;
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_TCP_ACCECN

// RFC 9293 sec 3.10.7.4 fourth, which takes RFC 5961 sec 4.2's rule: "If the SYN bit is set,
// irrespective of the sequence number, TCP MUST send an ACK (also referred to as challenge ACK) to
// the remote peer ... After sending the acknowledgment, TCP MUST drop the unacceptable segment and
// stop processing further." Reports true when processing stops here.
// RFC 9293 sec 3.10.7.4 has it as "TCP endpoints MUST send a 'challenge ACK' to the remote peer", and "TCP
// implementations MUST drop the unacceptable segment and stop processing further".
// RFC 5961 sec 4.2: "the handling of the SYN in the synchronized state SHOULD be performed as follows".
static embed_bool tcp_in_check_syn(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_SYN) == 0u)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_TCP_ACCECN
    if (tcp_in_ecn_again(io))
    {
        return EMBED_TRUE;
    }
#endif
    // RFC 9293 sec 3.10.7.4: "SYN-RECEIVED STATE: If the connection was initiated with a passive
    // OPEN, then return this connection to the LISTEN state and return. Otherwise, handle per the
    // directions for synchronized states below."
    //
    // That bullet sits under sec 3.10.7.4 fourth, which sec 3.10.7.4 first reaches only for a segment
    // that passed Table 6: "After sending the acknowledgment, drop the unacceptable segment and
    // return." RFC 5961 sec 4.2's "irrespective of the sequence number" is written for the
    // synchronized states, and SYN-RECEIVED is not one, so an out-of-window SYN takes the challenge
    // below and leaves the connection where it is.
    if (io->state == IDEMIP_TCP_STATE_SYN_RECEIVED && io->listener != IDEMIP_TCP_PCB_NONE && io->res.acceptable)
    {
        tcp_in_to_listen(io);
        return EMBED_TRUE;
    }
    tcp_in_put_challenge(io);
    return EMBED_TRUE;
}

// RFC 9293 sec 3.10.7.4 fifth, the ACK field, with RFC 5961 sec 5.2's range check ahead of it.
// Reports true when processing stops here.
// --- RFC 6675 sec 4, the scoreboard ------------------------------------------

// The offset of @p seq above SND.UNA. RFC 7323 sec 2.3 keeps each edge within 2^31 of SND.UNA, so an
// offset of 2^31 or more is an edge below SND.UNA.
static embed_u32 tcp_in_above_una(const TcpInIo *io, embed_u32 seq)
{
    return seq - io->vars.snd_una;
}

// Range @p at goes, and the last range takes its place. The ranges are in no order.
static void tcp_in_sacked_drop(TcpInIo *io, embed_u8 at)
{
    // Explicit cast narrows the index, which the count of at least one keeps in its octet
    const embed_u8 last = (embed_u8)(io->ctl.sacked_count - 1u);
    io->ctl.sacked_left[at] = io->ctl.sacked_left[last];
    io->ctl.sacked_right[at] = io->ctl.sacked_right[last];
    io->ctl.sacked_count = last;
}

// An octet below SND.UNA is cumulatively acknowledged, so no range of the scoreboard keeps it.
static void tcp_in_sacked_trim(TcpInIo *io)
{
    embed_u8 i = 0u;
    while (i < io->ctl.sacked_count)
    {
        const embed_u32 right = tcp_in_above_una(io, io->ctl.sacked_right[i]);
        if (right == 0u || right >= 0x80000000u)
        {
            tcp_in_sacked_drop(io, i);
            continue;
        }
        if (tcp_in_above_una(io, io->ctl.sacked_left[i]) >= 0x80000000u)
        {
            io->ctl.sacked_left[i] = io->vars.snd_una;
        }
        i++;
    }
}

// One block of the ACK into the scoreboard. A block outside SND.UNA to SND.NXT names no octet that
// waits for an acknowledgment, so the scoreboard does not take it. The block joins each range that it
// overlaps or touches. @return true where the scoreboard keeps the block and the block marks an octet
// that no range marked before, RFC 6675 sec 2's "previously unacknowledged and un-SACKed octets".
static embed_bool tcp_in_sacked_add(TcpInIo *io, embed_u32 left, embed_u32 right)
{
    const embed_u32 flight = tcp_in_above_una(io, io->vars.snd_nxt);
    embed_u32 hi = tcp_in_above_una(io, right);
    if (hi == 0u || hi > flight)
    {
        return EMBED_FALSE;
    }
    embed_u32 lo = tcp_in_above_una(io, left);
    if (lo >= 0x80000000u)
    {
        lo = 0u; // a left edge below SND.UNA: only the octets above SND.UNA count
    }
    if (lo >= hi)
    {
        return EMBED_FALSE;
    }
    embed_u32 marked = 0u;
    embed_u8 i = 0u;
    while (i < io->ctl.sacked_count)
    {
        const embed_u32 l = tcp_in_above_una(io, io->ctl.sacked_left[i]);
        const embed_u32 r = tcp_in_above_una(io, io->ctl.sacked_right[i]);
        if (r < lo || l > hi)
        {
            i++;
            continue;
        }
        marked += r - l;
        lo = (l < lo) ? l : lo;
        hi = (r > hi) ? r : hi;
        tcp_in_sacked_drop(io, i);
    }
    const embed_bool fresh = ((hi - lo) > marked) ? EMBED_TRUE : EMBED_FALSE;
    embed_u8 slot = io->ctl.sacked_count;
    if (slot == (embed_u8)IDEMIP_TCP_SACK_RANGES)
    {
        // The scoreboard is full. The highest range gives way to a lower one, and a block above each
        // range is not kept.
        embed_u8 top = 0u;
        for (embed_u8 k = 1u; k < slot; k++)
        {
            if (tcp_in_above_una(io, io->ctl.sacked_left[k]) > tcp_in_above_una(io, io->ctl.sacked_left[top]))
            {
                top = k;
            }
        }
        if (tcp_in_above_una(io, io->ctl.sacked_left[top]) < lo)
        {
            return EMBED_FALSE;
        }
        slot = top;
    }
    else
    {
        io->ctl.sacked_count++;
    }
    io->ctl.sacked_left[slot] = io->vars.snd_una + lo;
    io->ctl.sacked_right[slot] = io->vars.snd_una + hi;
    return fresh;
}

#if IDEMIP_ENABLE_TCP_RACK
// RFC 2883 sec 5. "If the SACK sequence space is less than this cumulative ACK, it is an indication that
// the segment identified by the SACK block has been received more than once by the receiver." Else
// "the sender next compares the sequence space in the first SACK block with the sequence space in the
// second SACK block", which sec 4 (4) has "specify that (possibly larger) block of data". The test is
// against SEG.ACK, since an implementation "MUST NOT compare the sequence space in the SACK block to
// the TCP state variable snd.una".
//
// RFC 2883 sec 5: "An implementation MUST NOT compare the sequence space in the SACK block to the TCP state variable
// snd.una"
static void tcp_in_dsack(TcpInIo *io)
{
    const embed_u32 left = io->opts.sack_left[0];
    const embed_u32 right = io->opts.sack_right[0];
    embed_bool dup = ((embed_i32)(left - io->seg.ack) < 0) ? EMBED_TRUE : EMBED_FALSE;
    if (!dup && io->opts.sack_blocks > 1u)
    {
        dup = ((embed_i32)(left - io->opts.sack_left[1]) >= 0 && (embed_i32)(io->opts.sack_right[1] - right) >= 0)
                  ? EMBED_TRUE
                  : EMBED_FALSE;
    }
    if (dup)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_DSACK;
        io->res.dsack_left = left;
        io->res.dsack_right = right;
    }
}
#endif

// RFC 6675 sec 4 Update (): "Given the information provided in an ACK, each octet that is cumulatively
// ACKed or SACKed should be marked accordingly in the scoreboard data structure". Only a connection
// with SACK keeps the scoreboard.
//
// RFC 2018 sec 5: "the data sender SHOULD record the selective acknowledgment for future reference."
// RFC 6675 sec 5: "Upon the receipt of any ACK containing SACK information, the scoreboard MUST be updated via the
// Update () routine."
// RFC 6675 sec 5: "Upon receipt of an ACK that does not cover RecoveryPoint, the following actions MUST be taken"
// RFC 6675 sec 5.1: "Update () SHOULD continue to be used appropriately upon receipt of ACKs."
// RFC 8985 sec 4: "the sender MUST keep SACK scoreboard information on a per-connection basis"
static void tcp_in_sack_update(TcpInIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) == 0u)
    {
        return;
    }
    tcp_in_sacked_trim(io);
    if ((io->opts.present & IDEMIP_TCP_IN_OPT_SACK) == 0u)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_RACK
    tcp_in_dsack(io);
#endif
    embed_bool fresh = EMBED_FALSE;
    for (embed_u8 b = 0u; b < io->opts.sack_blocks; b++)
    {
        if (tcp_in_sacked_add(io, io->opts.sack_left[b], io->opts.sack_right[b]))
        {
            fresh = EMBED_TRUE;
        }
    }
    if (fresh)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_SACKED;
    }
}

#if IDEMIP_ENABLE_TCP_ACCECN

// The octets that the scoreboard has.
static embed_u32 tcp_in_sacked_octets(const TcpInIo *io)
{
    embed_u32 octets = 0u;
    for (embed_u8 i = 0u; i < io->ctl.sacked_count; i++)
    {
        octets += io->ctl.sacked_right[i] - io->ctl.sacked_left[i];
    }
    return octets;
}

// RFC 9768 sec 3.2.2.2, the feedback of an ACK. @p sacked is what the scoreboard had before it. Appendix A.1 has the
// cumulative and the selective acknowledgment make up newlyAckedB. A full scoreboard can drop a range, and then the ACK
// counts as no new octets.
static void tcp_in_ecn_feedback(TcpInIo *io, embed_u32 sacked)
{
    const embed_u32 fresh = io->res.acked + tcp_in_sacked_octets(io) - sacked;
    const TcpInOpts *const opts = &io->opts;
    // Only the segment that ends SYN-RECEIVED sets this bit in the fifth check.
    const embed_bool first = (embed_bool)((io->res.act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);
    const TcpAccecnAckArgs args = {
        // Explicit cast reads the difference as signed.
        .acked = ((embed_i32)fresh > 0) ? fresh : 0u,
        .tsval = opts->tsval,
        .ceb = opts->accecn_ceb,
        .mss = io->ctl.mss,
        .ace = IDEMIP_TCP_ACE_OF(io->seg.flags),
        .fields = opts->accecn_fields,
        .later = (embed_bool)(io->res.acked != 0u),
        .zeroed = (embed_bool)(first && tcp_in_ecn_zeroed(opts)),
        .option = (embed_bool)((opts->present & IDEMIP_TCP_IN_OPT_ACCECN) != 0u),
        .ts = (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u),
        .handshake = (embed_bool)(first && io->seg.data_len == 0u && (opts->present & IDEMIP_TCP_IN_OPT_SACK) == 0u)};
    if (tcp_accecn.feedback(&io->ctl.accecn, &args))
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_ECE;
    }
}

#endif // IDEMIP_ENABLE_TCP_ACCECN

static embed_bool tcp_in_check_ack(TcpInIo *io)
{
    // "if the ACK bit is off, drop the segment and return"
    if ((io->seg.flags & IDEMIP_TCP_ACK) == 0u)
    {
        return EMBED_TRUE;
    }
    // RFC 5961 sec 5.2: "The ACK value is considered acceptable only if it is in the range of
    // ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT). All incoming segments whose ACK value doesn't
    // satisfy the above condition MUST be discarded and an ACK sent back." RFC 9293 sec 3.10.7.4 has both rules again,
    // with "MUST add an input check that the ACK value is acceptable only if it is in the range".
    if (!tcp_in_ack_in_range(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt, io->ctl.max_snd_wnd))
    {
        tcp_in_put_refusal(io);
        return EMBED_TRUE;
    }
    if (io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        // "If SND.UNA < SEG.ACK =< SND.NXT, then enter ESTABLISHED state and continue processing with
        // the variables below set to: SND.WND <- SEG.WND, SND.WL1 <- SEG.SEQ, SND.WL2 <- SEG.ACK"
        if (!tcp_in_ack_new(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt))
        {
            // "If the segment acknowledgment is not acceptable, form a reset segment
            // <SEQ=SEG.ACK><CTL=RST> and send it."
            io->reply.seq = io->seg.ack;
            io->reply.ack = 0u;
            io->reply.flags = (embed_u16)IDEMIP_TCP_RST;
            io->res.act |= IDEMIP_TCP_IN_ACT_RST;
            return EMBED_TRUE;
        }
        io->state = IDEMIP_TCP_STATE_ESTABLISHED;
        io->vars.snd_wnd = io->seg.wnd;
        io->vars.snd_wl1 = io->seg.seq;
        io->vars.snd_wl2 = io->seg.ack;
        if (io->seg.wnd > io->ctl.max_snd_wnd)
        {
            io->ctl.max_snd_wnd = io->seg.wnd;
        }
        io->res.act |= IDEMIP_TCP_IN_ACT_ESTABLISHED | IDEMIP_TCP_IN_ACT_WND;
    }
    // RFC 5961 sec 5.2 discards a segment with a bad ACK, so only one that passed the test starts the keep-alive
    // interval again, moves TS.Recent, or gives its CWR and CE marks. The marks go ahead of each acknowledgment below.
    tcp_in_keep_rearm(io);
    tcp_in_take_ts(io);
    tcp_in_ecn_take(io);
    io->res.act |= IDEMIP_TCP_IN_ACT_ACK_VALID;

    // RFC 9293: "ESTABLISHED STATE: If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK. Any segments
    // on the retransmission queue that are thereby entirely acknowledged are removed ... If the ACK
    // is a duplicate (SEG.ACK =< SND.UNA), it can be ignored. If the ACK acks something not yet sent
    // (SEG.ACK > SND.NXT), then send an ACK, drop the segment, and return." The last of the three is
    // reached above: RFC 5961 sec 5.2's range ends at SND.NXT, so an ACK past it fails that check and
    // draws the same acknowledgment.
    if (tcp_in_ack_new(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt))
    {
        io->res.acked = tcp_in_from(io->seg.ack, io->vars.snd_una);
        io->vars.snd_una = io->seg.ack;
        io->res.act |= IDEMIP_TCP_IN_ACT_ACKED;
    }
    else if (io->vars.snd_nxt != io->vars.snd_una && io->seg.len == 0u && io->seg.ack == io->vars.snd_una &&
             io->seg.wnd == io->vars.snd_wnd && io->seg.wnd != 0u)
    {
        // RFC 5681 sec 2: "(a) the receiver of the ACK has outstanding data, (b) the incoming acknowledgment carries no
        // data, (c) the SYN and FIN bits are both off, (d) the acknowledgment number is equal to the greatest
        // acknowledgment received on the given connection (TCP.UNA from [RFC793]) and (e) the advertised window in the
        // incoming acknowledgment equals the advertised window in the last incoming acknowledgment." SEG.LEN counts the
        // SYN and the FIN. A window of zero answers a probe of RFC 9293 sec 3.8.6.1, and no segment is lost then.
        io->res.act |= IDEMIP_TCP_IN_ACT_DUPACK;
    }
#if IDEMIP_ENABLE_TCP_ACCECN
    const embed_u32 sacked = tcp_in_sacked_octets(io);
#endif
    tcp_in_sack_update(io);
#if IDEMIP_ENABLE_TCP_ACCECN
    tcp_in_ecn_feedback(io, sacked);
#endif
    // RFC 3168 sec 6.1.2: "If the sender receives an ECN-Echo (ECE) ACK packet (that is, an ACK packet
    // with the ECN-Echo flag set in the TCP header), then the sender knows that congestion was
    // encountered in the network on the path from the sender to the receiver."
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u && (io->seg.flags & IDEMIP_TCP_ECE) != 0u)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_ECE;
    }

    // RFC 9293: "If SND.UNA =< SEG.ACK =< SND.NXT, the send window should be updated. If (SND.WL1 < SEG.SEQ or
    // (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK)), set SND.WND <- SEG.WND, set SND.WL1 <- SEG.SEQ,
    // and set SND.WL2 <- SEG.ACK." RFC 7323 sec 2.3 puts the two ends of a connection within 2^31 of
    // each other, so "less than" over the sequence space is a distance below that half.
    if (tcp_in_ack_within(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt))
    {
        embed_u32 at = tcp_in_from(io->seg.seq, io->vars.snd_wl1);
        embed_bool newer = (at != 0u && at < 0x80000000u) ? EMBED_TRUE : EMBED_FALSE;
        embed_bool same = (io->seg.seq == io->vars.snd_wl1 && tcp_in_from(io->seg.ack, io->vars.snd_wl2) < 0x80000000u)
                              ? EMBED_TRUE
                              : EMBED_FALSE;
        if (newer || same)
        {
            io->vars.snd_wnd = io->seg.wnd;
            io->vars.snd_wl1 = io->seg.seq;
            io->vars.snd_wl2 = io->seg.ack;
            if (io->seg.wnd > io->ctl.max_snd_wnd)
            {
                io->ctl.max_snd_wnd = io->seg.wnd;
            }
            io->res.act |= IDEMIP_TCP_IN_ACT_WND;
        }
    }
    // RFC 9293 sec 3.8.6.1 MUST-37: "As long as the receiving TCP peer continues to send acknowledgments in response to
    // the probe segments, the sending TCP peer MUST allow the connection to stay open". This segment is one, so the
    // count that sec 3.8.3 holds against R2 starts again. SHLD-17 says the same of a window that shrinks to zero.
    if (io->vars.snd_wnd == 0u)
    {
        io->ctl.nrtx = 0u;
    }

    // Our FIN occupies the last sequence number this side sent, so it is acknowledged exactly when
    // SND.UNA has reached SND.NXT. A FIN that waits for the data ahead of it has no number yet.
    const embed_bool fin_acked =
        (embed_bool)(io->vars.snd_una == io->vars.snd_nxt && (io->ctl.tx & IDEMIP_TCP_TX_FIN_OWED) == 0u);
    switch (io->state)
    {
    case IDEMIP_TCP_STATE_FIN_WAIT_1:
        // "In addition to the processing for the ESTABLISHED state, if the FIN segment is now
        // acknowledged, then enter FIN-WAIT-2 and continue processing in that state."
        if (fin_acked)
        {
            io->state = IDEMIP_TCP_STATE_FIN_WAIT_2;
        }
        return EMBED_FALSE;
    case IDEMIP_TCP_STATE_CLOSING:
        // "if the ACK acknowledges our FIN, then enter the TIME-WAIT state; otherwise, ignore the
        // segment."
        if (fin_acked)
        {
            io->state = IDEMIP_TCP_STATE_TIME_WAIT;
            tcp_in_put_2msl(io);
        }
        return EMBED_TRUE;
    case IDEMIP_TCP_STATE_LAST_ACK:
        // "The only thing that can arrive in this state is an acknowledgment of our FIN. If our FIN
        // is now acknowledged, delete the TCB, enter the CLOSED state, and return."
        if (fin_acked)
        {
            io->state = IDEMIP_TCP_STATE_CLOSED;
            io->res.act |= IDEMIP_TCP_IN_ACT_DELETE;
        }
        return EMBED_TRUE;
    case IDEMIP_TCP_STATE_TIME_WAIT:
        // "The only thing that can arrive in this state is a retransmission of the remote FIN.
        // Acknowledge it, and restart the 2 MSL timeout." A segment that takes no sequence space is no
        // retransmission of a FIN. An answer to it would put two ends in TIME-WAIT into an exchange of
        // acknowledgments with no end, and each one would hold the other in this state.
        if (io->seg.len != 0u)
        {
            tcp_in_put_ack(io);
            tcp_in_put_2msl(io);
        }
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

// RFC 9293 sec 3.10.7.4 sixth, the URG bit. sec 3.1 makes the Urgent Pointer "a positive offset from
// the sequence number in this segment", so the sequence number it names is SEG.SEQ+SEG.UP and
// "RCV.UP <- max(RCV.UP,SEG.UP)" is a comparison in that space. The pointer names "the octet following the urgent data"
// (sec 3.8.5 MUST-30, MUST-62), so RCV.UP - RCV.NXT is the urgent data that is left, of any length (MUST-31).
// The application sees from it how much remains (RFC 9293 MUST-33). The act bit is one of the reports of RFC 9293 sec
// 3.9.1.8: "the conditions that are reported asynchronously to the application MUST include".
static void tcp_in_check_urg(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_URG) == 0u)
    {
        return;
    }
    if (io->state != IDEMIP_TCP_STATE_ESTABLISHED && io->state != IDEMIP_TCP_STATE_FIN_WAIT_1 &&
        io->state != IDEMIP_TCP_STATE_FIN_WAIT_2)
    {
        return; // "This should not occur since a FIN has been received from the remote side."
    }
    embed_u32 up = io->seg.seq + (embed_u32)io->seg.up;
    embed_u32 cur = tcp_in_from(io->vars.rcv_up, io->vars.rcv_nxt);
    embed_u32 at = tcp_in_from(up, io->vars.rcv_nxt);
    // RFC 9293 sec 3.8.5: "the urgent pointer cannot 'recede' in the sequence space". A pointer at or behind
    // RCV.NXT is not "in advance of the data consumed", so it neither replaces RCV.UP nor signals.
    // RFC 7323 sec 2.3 puts the two ends within 2^31 of each other, so behind is a distance above
    // that half.
    if (at == 0u || at >= 0x80000000u)
    {
        return;
    }
    // An RCV.UP behind RCV.NXT names data already consumed, so this segment's pointer takes its
    // place; otherwise "RCV.UP <- max(RCV.UP,SEG.UP)" keeps the further of the two. sec 3.8.5
    // MUST-32 signals on the pointer arriving with no pending urgent data and on it advancing, and
    // sec 3.10.7.4 sixth says "If the user has already been signaled ... do not signal the user
    // again", which is the equal case.
    if (cur >= 0x80000000u || at > cur)
    {
        io->vars.rcv_up = up;
        io->res.act |= IDEMIP_TCP_IN_ACT_URGENT;
    }
}

// RFC 9293 sec 3.4: "For sequence number purposes, the SYN is considered to occur before the first
// actual data octet of the segment in which it occurs, while the FIN is considered to occur after the
// last actual data octet in a segment in which it occurs." So on a SYN segment the first data octet
// sits at SEG.SEQ+1.
static embed_u32 tcp_in_text_seq(const TcpInIo *io)
{
    return io->seg.seq + (((io->seg.flags & IDEMIP_TCP_SYN) != 0u) ? 1u : 0u);
}

// RFC 9293 sec 3.10.7.4 seventh, the segment text. "In the following it is assumed that the segment
// is the idealized segment that begins at RCV.NXT and does not exceed the window. One could tailor
// actual segments to fit this assumption by trimming off any portions that lie outside the window
// (including SYN and FIN) and only processing further if the segment then begins at RCV.NXT. Segments
// with higher beginning sequence numbers SHOULD be held for later processing (SHLD-31)."
static void tcp_in_check_text(TcpInIo *io)
{
    if (io->seg.data_len == 0u)
    {
        return;
    }
    if (io->state != IDEMIP_TCP_STATE_ESTABLISHED && io->state != IDEMIP_TCP_STATE_FIN_WAIT_1 &&
        io->state != IDEMIP_TCP_STATE_FIN_WAIT_2)
    {
        return; // "This should not occur since a FIN has been received from the remote side."
    }
    embed_u32 seq = tcp_in_text_seq(io);
    embed_u32 off = tcp_in_from(io->vars.rcv_nxt, seq);
    if (off >= (embed_u32)io->seg.data_len)
    {
        // Every octet is older than RCV.NXT, or the segment begins past it. A segment that begins
        // past RCV.NXT is held; one entirely behind it is an old duplicate and only draws an ACK.
        //
        // Neither end of that span is measured. This entry is reached only for a segment sec 3.4
        // Table 6 accepted, and with SEG.LEN > 0 that test is "RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND"
        // -- the same two ends. A segment failing either was answered and dropped before the seventh
        // check. The test is written out because this function must hold on its own arguments.
        // GCOVR_EXCL_BR_START
        if (tcp_in_from(seq, io->vars.rcv_nxt) != 0u && tcp_in_from(seq, io->vars.rcv_nxt) < io->vars.rcv_wnd)
        {
            io->res.text_seq = seq;
            io->res.text_off = 0u;
            io->res.text_len = io->seg.data_len;
            io->res.act |= IDEMIP_TCP_IN_ACT_HOLD;
        }
        // GCOVR_EXCL_BR_STOP
        tcp_in_put_ack(io);
        return;
    }
    embed_u32 avail = (embed_u32)io->seg.data_len - off;
    if (avail > io->vars.rcv_wnd)
    {
        avail = io->vars.rcv_wnd;
    }
    io->res.text_seq = io->vars.rcv_nxt;
    io->res.text_off = (embed_u16)off;
    io->res.text_len = (embed_u16)avail;
    // "Once the TCP endpoint takes responsibility for the data, it advances RCV.NXT over the data
    // accepted, and adjusts RCV.WND as appropriate to the current buffer availability. The total of
    // RCV.NXT and RCV.WND should not be reduced."
    idemip_tcp_rcv_advance(&io->vars, avail);
    io->vars.rcv_wnd -= avail;
    io->res.act |= IDEMIP_TCP_IN_ACT_TEXT;
    if ((io->seg.flags & IDEMIP_TCP_PSH) != 0u)
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_PUSH;
    }
    // "Send an acknowledgment of the form: <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>", at once or after the
    // delay of sec 3.8.6.3.
    tcp_in_ack_text(io);
}

// RFC 9293 sec 3.10.7.4 eighth, the FIN bit. "If the FIN bit is set, signal the user 'connection
// closing' ... advance RCV.NXT over the FIN, and send an acknowledgment for the FIN."
static void tcp_in_check_fin(TcpInIo *io)
{
    if ((io->seg.flags & IDEMIP_TCP_FIN) == 0u)
    {
        return;
    }
    // The FIN occupies the sequence number after the segment's last data octet, so it is processed
    // only once every octet before it has been taken. RFC 5681 sec 4.2: "Out-of-order data segments SHOULD
    // be acknowledged immediately, in order to accelerate loss recovery." The FIN shows the same gap.
    if (io->vars.rcv_nxt != tcp_in_text_seq(io) + (embed_u32)io->seg.data_len)
    {
        tcp_in_put_ack(io);
        return;
    }
    idemip_tcp_rcv_advance(&io->vars, 1u);
    io->res.act |= IDEMIP_TCP_IN_ACT_CLOSING;
    tcp_in_put_ack(io);
    // Not measured on this line, for the reason written beside the TIME-WAIT arm below: gcov counts
    // the arms here rather than at their labels. Every arm keeps its own line count.
    switch (io->state) // GCOVR_EXCL_BR_LINE
    {
    case IDEMIP_TCP_STATE_SYN_RECEIVED:
    case IDEMIP_TCP_STATE_ESTABLISHED:
        io->state = IDEMIP_TCP_STATE_CLOSE_WAIT; // "Enter the CLOSE-WAIT state."
        return;
    case IDEMIP_TCP_STATE_FIN_WAIT_1:
        // RFC 9293 erratum 8805 leaves CLOSING as the one next state here. The fifth check moves a connection whose FIN
        // is acknowledged to FIN-WAIT-2, so the FIN of this one is not.
        io->state = IDEMIP_TCP_STATE_CLOSING;
        return;
    case IDEMIP_TCP_STATE_FIN_WAIT_2:
        // "Enter the TIME-WAIT state. Start the time-wait timer, turn off the other timers."
        io->state = IDEMIP_TCP_STATE_TIME_WAIT;
        tcp_in_put_2msl(io);
        return;
    // "Remain in the TIME-WAIT state. Restart the 2 MSL time-wait timeout." The arm is written
    // because sec 3.10.7.4 eighth writes it, and it is not measured, because sec 3.10.7.4 fifth
    // answers TIME-WAIT itself -- "the only thing that can arrive in this state is a retransmission
    // of the remote FIN. Acknowledge it, and restart the 2 MSL timeout." -- and stops processing
    // there, which is where this build's restart is measured.
    // GCOVR_EXCL_START
    case IDEMIP_TCP_STATE_TIME_WAIT:
        tcp_in_put_2msl(io);
        return;
    // GCOVR_EXCL_STOP
    default:
        return; // CLOSE-WAIT, CLOSING and LAST-ACK each "Remain in the" state they are in.
    }
}

// RFC 9293 sec 3.9.2.2 SHLD-26, on a hard ICMP error that tcp_icmp has as an abort. RFC 1122 sec 3.2.2.1 has a
// transport accept an ICMP Port Unreachable for the purpose of a reset, so each state ends as it does on one.
void idemip_tcp_in_abort(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *const io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY || io->state < IDEMIP_TCP_STATE_SYN_SENT ||
        io->state > IDEMIP_TCP_STATE_TIME_WAIT)
    {
        return;
    }
    tcp_in_end(io);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.10.7.4 first, what a segment that Table 6 refuses can still change. The caller took the
// RST and SYN bits before. Reports true when the reply is formed, or when none goes.
static embed_bool tcp_in_allowance(TcpInIo *io)
{
    // RFC 5961 sec 5.2 is an "additional input check to any incoming segment", so it comes ahead of each
    // allowance. The caller answers a segment that fails it.
    if ((io->seg.flags & IDEMIP_TCP_ACK) == 0u ||
        !tcp_in_ack_in_range(io->seg.ack, io->vars.snd_una, io->vars.snd_nxt, io->ctl.max_snd_wnd))
    {
        return EMBED_FALSE;
    }
    // "If the RCV.WND is zero, no segments will be acceptable, but special allowance should be made to
    // accept valid ACKs, URGs, and RSTs." RFC 9293 sec 3.8.6.1 has the peer probe a shut window with an octet of new
    // data, so its probe is at RCV.NXT, and its acknowledgments after that are one octet higher. A segment at another
    // sequence number is not valid. Its SEG.SEQ would go into SND.WL1, and the window updates of the peer would then
    // look old.
    const embed_u32 at = tcp_in_from(io->seg.seq, io->vars.rcv_nxt);
    const embed_bool shut = (io->vars.rcv_wnd == 0u && at <= 1u) ? EMBED_TRUE : EMBED_FALSE;
    // sec 3.4 MUST-66: "A TCP receiver MUST process the RST and URG fields of all incoming segments, even
    // when the receive window is zero". An old segment can hold an urgent pointer that is still ahead of
    // RCV.NXT. One past the window holds a pointer into data that the peer cannot send yet.
    if (shut || at >= 0x80000000u)
    {
        tcp_in_check_urg(io);
    }
    if (shut)
    {
        return tcp_in_check_ack(io);
    }
    // sec 3.10.7.4 fifth, TIME-WAIT: "a retransmission of the remote FIN. Acknowledge it, and restart the
    // 2 MSL timeout." RCV.NXT is past that FIN, so Table 6 refuses each retransmission of it, and the
    // restart must be here.
    if (io->state == IDEMIP_TCP_STATE_TIME_WAIT && (io->seg.flags & IDEMIP_TCP_FIN) != 0u &&
        io->seg.seq + io->seg.len == io->vars.rcv_nxt)
    {
        tcp_in_put_ack(io);
        tcp_in_put_2msl(io);
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

#if IDEMIP_ENABLE_TCP_DSACK
// The octets of a segment that RCV.NXT is past. RFC 2883 sec 4: "the first block of the SACK option should be a D-SACK
// block specifying the sequence numbers for the duplicate segment that triggers the acknowledgement." sec 4.3 has a
// segment that PAWS refuses too, so this comes ahead of each check. An octet from before the first one of the peer did
// not come two times: the ISN shows that until 2^31 octets came.
//
// RFC 9768 sec 3.1.1: "If SACK is implemented with AccECN, Duplicate Selective Acknowledgement (D-SACK) [RFC2883] MUST
// also be implemented."
static void tcp_in_duplicate(TcpInIo *io)
{
    const embed_u16 kind = io->seg.flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_RST | IDEMIP_TCP_ACK);
    if (io->seg.data_len == 0u || kind != IDEMIP_TCP_ACK || (io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) == 0u)
    {
        return;
    }
    const embed_u32 behind = tcp_in_from(io->vars.rcv_nxt, io->seg.seq);
    const embed_u32 came = tcp_in_from(io->vars.rcv_nxt, io->vars.irs + 1u);
    const embed_u32 most = (came < 0x80000000u) ? came : 0x7FFFFFFFu;
    if (behind == 0u || behind > most)
    {
        return;
    }
    const embed_u32 old = (behind < io->seg.data_len) ? behind : io->seg.data_len;
    io->ctl.dup_left = io->seg.seq;
    io->ctl.dup_right = io->seg.seq + old;
}
#endif

// RFC 9293 sec 3.10.7.4 Other States, its eight checks in the order that section lists them. The
// third, the security and compartment of Appendix A.1, has nothing in a TCB here to compare and is
// not made; every other check is.
// RFC 5961 sec 3.2: "In all other cases, where the SEQ-field does not match and is outside the window, the receiver
// MUST silently discard the segment."
static void tcp_in_other_states(TcpInIo *io)
{
    // RFC 7323 sec 3.2: "If a non-<RST> segment is received without a TSopt, a TCP SHOULD silently drop
    // the segment." A SYN is the exception, because RFC 5961 sec 4.2 has each SYN draw an acknowledgment: "TCP MUST
    // send an ACK". A peer that restarted needs that one to find the old connection.
    if ((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u && (io->opts.present & IDEMIP_TCP_IN_OPT_TS) == 0u &&
        (io->seg.flags & (IDEMIP_TCP_RST | IDEMIP_TCP_SYN)) == 0u)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_DSACK
    tcp_in_duplicate(io);
#endif
    // RFC 7323 sec 5.3: "PAWS processing MUST take precedence over the regular TCP acceptability
    // check", and R1's reject "Send an acknowledgment in reply ... and drop the segment."
    if (tcp_in_paws(io))
    {
        io->res.act |= IDEMIP_TCP_IN_ACT_PAWS;
        tcp_in_put_refusal(io);
        return;
    }

    // First: the sec 3.4 Table 6 acceptability test. "If an incoming segment is not acceptable, an
    // acknowledgment should be sent in reply (unless the RST bit is set, if so drop the segment and
    // return) ... After sending the acknowledgment, drop the unacceptable segment and return."
    io->res.acceptable = tcp_in_seg_acceptable(io->seg.seq, io->seg.len, io->vars.rcv_nxt, io->vars.rcv_wnd);
    if (!io->res.acceptable)
    {
        if ((io->seg.flags & IDEMIP_TCP_RST) != 0u)
        {
            (void)tcp_in_check_rst(io);
            return;
        }
        // sec 3.10.7.4 fourth takes RFC 5961 sec 4.2's rule "irrespective of the sequence number", so
        // a SYN outside the window is the challenge ACK rather than the plain one.
        if ((io->seg.flags & IDEMIP_TCP_SYN) != 0u)
        {
            (void)tcp_in_check_syn(io);
            return;
        }
        // A probe of a shut window goes through the fifth check, so its ACK advances SND.UNA, and its
        // marks count. RFC 3168 sec 6.1.6: "if a window probe arrives with the CE codepoint set, then the
        // receiver SHOULD respond to the ECN indications."
        if (!tcp_in_allowance(io))
        {
            tcp_in_put_refusal(io);
        }
        return;
    }

    // Second: the RST bit.
    if (tcp_in_check_rst(io))
    {
        return;
    }
    // Fourth: the SYN bit.
    if (tcp_in_check_syn(io))
    {
        return;
    }
    // Fifth: the ACK field.
    if (tcp_in_check_ack(io))
    {
        return;
    }
    // Sixth, seventh and eighth: the URG bit, the segment text, the FIN bit.
    tcp_in_check_urg(io);
    tcp_in_check_text(io);
    if ((io->res.act & IDEMIP_TCP_IN_ACT_HOLD) == 0u)
    {
        tcp_in_check_fin(io);
    }
}

// RFC 7323 sec 5.2: "When an <RST> segment is received, it MUST NOT be subjected to the PAWS check by verifying an
// acceptable value in SEG.TSval, and information from the Timestamps option MUST NOT be used to update connection state
// information."
void idemip_tcp_in_segment(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpInIo *io = TCP_IN_IO(work);
    io->status = IDEMIP_ERR;
    tcp_in_result_clear(io);
    if (TCP_IN_CTX(work)->ready != TCP_IN_READY)
    {
        return;
    }
    if (io->state < IDEMIP_TCP_STATE_SYN_RECEIVED || io->state > IDEMIP_TCP_STATE_TIME_WAIT)
    {
        return; // sec 3.10.7.1, sec 3.10.7.2 and sec 3.10.7.3 hold the other three states
    }
    io->status = IDEMIP_OK;
#if IDEMIP_ENABLE_TCP_ACCECN
    // An ACK that an earlier segment asked for is in the reply of that segment.
    io->ctl.accecn.ack_now = EMBED_FALSE;
    tcp_in_other_states(io);
    // RFC 9768 sec 3.2.2.5.1: the CE marks ask for an ACK at once, also for a segment with no data or one whose ACK
    // waits. A connection that this segment deleted has none.
    if (io->ctl.accecn.ack_now && (io->res.act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_DELETE)) == 0u)
    {
        tcp_in_put_ack(io);
        io->res.act &= ~(embed_u32)IDEMIP_TCP_IN_ACT_DELACK;
    }
#else
    tcp_in_other_states(io);
#endif
}

// ---------------------------------------------------------------------------
// TIME-WAIT and a new SYN: RFC 6191, RFC 9293 sec 3.6.1
// ---------------------------------------------------------------------------

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

// The low bits of the generated ISN that a raised ISS keeps, so that the peer of the old connection alone cannot tell
// the ISS from the old SND.NXT.
#define TCP_TIME_WAIT_ISN_MASK 0xFFFFu

// Whether @p left is past @p right in a modular 32-bit space, the rule of RFC 9293 sec 3.4 for sequence numbers and of
// RFC 7323 sec 5.2 for timestamps.
static embed_bool tcp_time_wait_past(embed_u32 left, embed_u32 right)
{
    const embed_u32 ahead = left - right;
    return (ahead != 0u && ahead < 0x80000000u) ? EMBED_TRUE : EMBED_FALSE;
}

embed_bool idemip_tcp_time_wait_reopens(const TcpTimeWaitArgs *args)
{
    // RFC 6191 sec 2 has the last sequence number as "the sequence number corresponding to the FIN flag of the previous
    // incarnation of the connection", which is one before RCV.NXT.
    const embed_bool newer_seq = tcp_time_wait_past(args->seq, args->rcv_nxt - 1u);
    if (!args->ts_new)
    {
        // "If TCP Timestamps would not be enabled for the new incarnation of the connection", the sequence number alone
        // decides, for an old connection of each kind.
        return newer_seq;
    }
    if (!args->ts_old)
    {
        // "If TCP Timestamps would be enabled for the new incarnation of the connection, honor the incoming connection
        // request".
        return EMBED_TRUE;
    }
    // "is greater than the last timestamp seen on the previous incarnation of the connection", or is equal to it with a
    // sequence number that is greater.
    return (embed_bool)(tcp_time_wait_past(args->tsval, args->ts_recent) ||
                        (args->tsval == args->ts_recent && newer_seq));
}

embed_u32 idemip_tcp_time_wait_iss(const TcpTimeWaitArgs *args)
{
    // RFC 9293 sec 3.6.1 (1): "assigns its initial sequence number for the new connection to be larger than the largest
    // sequence number it used on the previous connection incarnation". The largest is one before SND.NXT. The clock of
    // RFC 6528 gives such an ISN, unless the old connection sent faster than one octet in 4 microseconds.
    if (tcp_time_wait_past(args->isn, args->snd_nxt - 1u))
    {
        return args->isn;
    }
    return args->snd_nxt + (args->isn & TCP_TIME_WAIT_ISN_MASK);
}

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

// ---------------------------------------------------------------------------
// an ICMP error on the connection: RFC 9293 sec 3.9.2.2, RFC 5927
// ---------------------------------------------------------------------------

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP

// RFC 9293 sec 3.9.2.2 has two classes. RFC 5927 sec 5.2 has a Datagram Too Big as a soft error where TCP has path MTU
// discovery. It has a class of its own here, because it gives an MTU.
typedef enum
{
    TCP_ICMP_SOFT_ERROR = 0,
    TCP_ICMP_HARD_ERROR,
    TCP_ICMP_SIZE_ERROR
} TcpIcmpClass;

#if IDEMIP_ENABLE_IPV4

// RFC 9293 sec 3.9.2.2: "For ICMP these include Destination Unreachable -- codes 2-4." A code that no list names is
// soft, because a connection that goes on can still end by its timers.
//
// RFC 1812 sec 6.2: "ICMP Destination Unreachable codes 11 and 12 are additional soft error conditions. Therefore,
// these message MUST NOT cause TCP to abort a connection."
static TcpIcmpClass tcp_icmp_class4(embed_u8 type, embed_u8 code)
{
    if (type != (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE)
    {
        return TCP_ICMP_SOFT_ERROR;
    }
    if (code == (embed_u8)IDEMIP_ICMP_DU_FRAG_NEEDED)
    {
        return TCP_ICMP_SIZE_ERROR;
    }
    return (code == (embed_u8)IDEMIP_ICMP_DU_PROTOCOL || code == (embed_u8)IDEMIP_ICMP_DU_PORT) ? TCP_ICMP_HARD_ERROR
                                                                                                : TCP_ICMP_SOFT_ERROR;
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// RFC 5927 sec 5.2 has codes 1 and 4 of Type 1 as the hard errors of ICMPv6. RFC 4443 sec 3.1: "Codes 5 and 6 are more
// informative subsets of code 1", so the two are hard with it.
static TcpIcmpClass tcp_icmp_class6(embed_u8 type, embed_u8 code)
{
    if (type == (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG)
    {
        return TCP_ICMP_SIZE_ERROR;
    }
    if (type != (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE)
    {
        return TCP_ICMP_SOFT_ERROR;
    }
    return (code == (embed_u8)IDEMIP_ICMP6_DU_PROHIBITED || code == (embed_u8)IDEMIP_ICMP6_DU_PORT_UNREACH ||
            code == (embed_u8)IDEMIP_ICMP6_DU_SRC_POLICY || code == (embed_u8)IDEMIP_ICMP6_DU_REJECT_ROUTE)
               ? TCP_ICMP_HARD_ERROR
               : TCP_ICMP_SOFT_ERROR;
}

#endif // IDEMIP_ENABLE_IPV6

// A version that the build leaves out has no connection, so its answer stops nothing.
// A soft error goes to the application (RFC 9293 MUST-47, SHLD-25), and the connection goes on (RFC 9293 MUST-56).
// It is one of the reports of RFC 9293 sec 3.9.1.8: "the conditions that are reported asynchronously to the application
// MUST include".
static TcpIcmpClass tcp_icmp_class(const TcpIcmpArgs *args)
{
#if IDEMIP_ENABLE_IPV6
    if (args->ip_version == 6u)
    {
        return tcp_icmp_class6(args->type, args->code);
    }
#endif
#if IDEMIP_ENABLE_IPV4
    if (args->ip_version == 4u)
    {
        return tcp_icmp_class4(args->type, args->code);
    }
#endif
    return TCP_ICMP_SOFT_ERROR;
}

// RFC 1122 sec 3.2.2.1: "may result from a routing transient and MUST therefore be interpreted as only a hint, not
// proof, that the specified destination is unreachable"
//
// RFC 5925 sec 7.8: "A TCP-AO implementation MUST default to ignore incoming ICMPv4 messages of Type 3 (destination
// unreachable), Codes 2-4"
// RFC 5925 sec 7.8: "A TCP-AO implementation SHOULD implement measures to protect ICMP "packet too big" messages,"
// RFC 5925 sec 7.8: "An implementation SHOULD allow ignored ICMPs to be logged."
IdemIpTcpIcmpVerdict idemip_tcp_icmp_judge(const TcpIcmpArgs *args)
{
    // RFC 5927 sec 4.1: the quoted sequence number "is within the range SND.UNA =< SEG.SEQ < SND.NXT". The two
    // differences are modulo 2^32, as RFC 9293 sec 3.4 has them. A connection with nothing in flight thus takes no
    // error. CLOSED and LISTEN have no sequence numbers.
    if (args->state < IDEMIP_TCP_STATE_SYN_SENT || (args->seq - args->snd_una) >= (args->snd_nxt - args->snd_una))
    {
        return IDEMIP_TCP_ICMP_STALE;
    }
    const embed_bool synchronized = (embed_bool)(args->state > IDEMIP_TCP_STATE_SYN_RECEIVED);
    const TcpIcmpClass found = tcp_icmp_class(args);
    // RFC 5925 sec 7.8 names the hard errors and, for ICMPv4 alone, code 4. An ICMPv6 Packet Too Big stays, because an
    // IPv6 router does not fragment.
    if (args->ao && synchronized &&
        (found == TCP_ICMP_HARD_ERROR || (found == TCP_ICMP_SIZE_ERROR && args->ip_version != 6u)))
    {
        return IDEMIP_TCP_ICMP_IGNORED;
    }
    if (found == TCP_ICMP_SIZE_ERROR)
    {
        return IDEMIP_TCP_ICMP_TOO_BIG;
    }
    // RFC 9293 SHLD-26 has a hard error abort the connection. RFC 5927 sec 5.2 has it as a soft one in a synchronized
    // state, where the peer is known to be there.
    if (found == TCP_ICMP_HARD_ERROR && (!synchronized || args->hard_aborts))
    {
        return IDEMIP_TCP_ICMP_ABORT;
    }
    return IDEMIP_TCP_ICMP_SOFT;
}

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP

// ---------------------------------------------------------------------------
// Accurate ECN: RFC 9768
// ---------------------------------------------------------------------------

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN

// RFC 9768 sec 3.2.1: "it initializes its counters to r.cep = 5, r.e0b = r.e1b = 1, and r.ceb = 0", and the sender has
// the same values.
#define ACCECN_CEP_INIT 5u
#define ACCECN_BYTES_INIT 1u

// The handshake values of the three flags that have a rule of their own.
#define ACCECN_ACE_NONE 0u            // no ECN
#define ACCECN_ACE_CLASSIC_SYN 3u     // the ECN-setup SYN of RFC 3168
#define ACCECN_ACE_CLASSIC_SYN_ACK 1u // its ECN-setup SYN-ACK
#define ACCECN_ACE_NOT_ECT 2u         // the SYN or SYN,ACK came as Not-ECT
#define ACCECN_ACE_RESERVED 5u        // a SYN,ACK of a later protocol
#define ACCECN_ACE_CE 6u              // the SYN or SYN,ACK came with CE
#define ACCECN_ACE_BROKEN 7u          // a server that copies the flags of the SYN

// Sec 3.2.2.5.1: the CE marks that draw an ACK, with data that waits for one and without.
#define ACCECN_MARKS_WAITING 2u
#define ACCECN_MARKS_IDLE 3u

// Sec 3.2.3.2.2: the first SYN,ACK has the option, the second one has the flags alone, and the later ones have neither.
#define ACCECN_SYN_ACKS_WITH_FLAGS 2u

#define ACCECN_BYTES_MASK 0xFFFFFFu // a field of the option has 24 bits

#define ACCECN_FIELDS IDEMIP_TCP_OPT_ACCECN_FIELDS

// Sec 3.2.3 Figure 4: the fields of the two orders. The first index is one for AccECN1.
static const embed_u8 accecn_order[2][ACCECN_FIELDS] = {
    {IDEMIP_TCP_ACCECN_E0B, IDEMIP_TCP_ACCECN_CEB, IDEMIP_TCP_ACCECN_E1B},
    {IDEMIP_TCP_ACCECN_E1B, IDEMIP_TCP_ACCECN_CEB, IDEMIP_TCP_ACCECN_E0B},
};

static void accecn_start(TcpPcbAccecn *state)
{
    state->mode = (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON;
    state->r_cep = ACCECN_CEP_INIT;
    state->r_ceb = 0u;
    state->r_e0b = ACCECN_BYTES_INIT;
    state->r_e1b = ACCECN_BYTES_INIT;
    state->s_cep = ACCECN_CEP_INIT;
    state->s_ceb = 0u;
}

// Sec 3.1.5 has an implementation reset the connection where one handshake has a Classic ECN-setup segment and one for
// AccECN. @return true for that.
//
// RFC 9768 sec 3.1.5: "MUST reset the connection with a RST packet, if it receives 'Classic' ECN-setup SYN/ACK with
// (AE,CWR,ECE) = (0,0,1) and a SYN/ACK agreeing to use AccECN feedback during the same handshake."
static embed_bool accecn_mixed(TcpPcbAccecn *state, embed_bool classic, embed_bool accurate)
{
    const embed_u16 both = (embed_u16)(IDEMIP_TCP_ACCECN_SAW_CLASSIC | IDEMIP_TCP_ACCECN_SAW_ACCECN);
    if (classic)
    {
        state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_SAW_CLASSIC;
    }
    if (accurate)
    {
        state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_SAW_ACCECN;
    }
    return (embed_bool)((state->bits & both) == both);
}

// Payload octets by their codepoint (sec 3.2). Not-ECT has no counter.
//
// RFC 9768 sec 3.2: "A Data Receiver that supports sending of AccECN TCP Options MUST increment the r.ceb, r.e0b, or
// r.e1b byte counters by the number of TCP payload octets in Acceptable packets marked with the CE, ECT(0), and ECT(1)
// codepoint in their IP-ECN field"
// RFC 9768 sec 3.2.3.3: "the Data Receiver SHOULD feed it back in an AccECN Option on the next scheduled ACK."
// RFC 9768 sec 3.2.3.3: "the Data Receiver SHOULD include a counter that has continued to increment on the next
// scheduled ACK"
// RFC 9768 sec 3.2.3.3: "while the same counter continues to increment, it SHOULD include the counter every n ACKs as
// consistently as possible"
// RFC 9768 sec 3.2.3.3: "it SHOULD always include an AccECN Option if the r.ceb counter is incrementing"
// RFC 9768 sec 3.2.3.3: "it SHOULD include each counter at least once for every 2^22 bytes incremented"
static void accecn_count_octets(TcpPcbAccecn *state, embed_u8 ecn, embed_u16 data_len)
{
    if (data_len == 0u || ecn == (embed_u8)IDEMIP_ECN_NOT_ECT)
    {
        return;
    }
    embed_u8 field = (embed_u8)IDEMIP_TCP_ACCECN_E0B;
    if (ecn == (embed_u8)IDEMIP_ECN_CE)
    {
        state->r_ceb += data_len;
        field = (embed_u8)IDEMIP_TCP_ACCECN_CEB;
    }
    else if (ecn == (embed_u8)IDEMIP_ECN_ECT1)
    {
        state->r_e1b += data_len;
        field = (embed_u8)IDEMIP_TCP_ACCECN_E1B;
    }
    else
    {
        state->r_e0b += data_len;
    }
    state->changed |= field;
    state->owed |= field;
}

// RFC 9768 sec 3.1.1: "If a TCP Server (host B) that is AccECN-enabled receives a SYN with the above three flags set,
// it MUST set both its half-connections into AccECN mode."
//
// RFC 9768 sec 3.1.2: "When an AccECN-enabled TCP Server (B) receives a SYN with (AE,CWR,ECE) = (0,1,1), it MUST do one
// of the following:"
// RFC 9768 sec 3.1.2: "When an AccECN-enabled TCP Server (B) receives a SYN with (AE,CWR,ECE) = (0,0,0), it MUST set
// both its half-connections into the Not ECN feedback mode"
// RFC 9768 sec 3.1.3: "the Server MUST negotiate the use of AccECN as if the three flags had been set to (1,1,1)."
// RFC 9768 sec 3.1.5: "MUST NOT switch into a different feedback mode from the one it first entered according to Table
// 2, no matter whether it subsequently receives valid SYNs or Acceptable SYN/ACKs of different types;"
// RFC 9768 sec 3.1.5: "MUST feed back the IP-ECN field on the latest valid SYN or acceptable SYN/ACK to arrive."
// RFC 9768 sec 3.2.2.2: "it MUST NOT increment r.cep (it remains at its initial value of 5)."
TcpAccecnVerdict idemip_tcp_accecn_syn(TcpPcbAccecn *state, embed_u8 ace, embed_u8 ecn)
{
    const embed_bool classic = (embed_bool)(ace == ACCECN_ACE_CLASSIC_SYN);
    const embed_bool none = (embed_bool)(ace == ACCECN_ACE_NONE);
    // Sec 3.1.5: a host "MUST feed back the IP-ECN field on the latest valid SYN or acceptable SYN/ACK to arrive".
    state->ecn = ecn;
    if (accecn_mixed(state, classic, (embed_bool)(!classic && !none)))
    {
        return IDEMIP_TCP_ACCECN_RESET;
    }
    if (state->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_NONE)
    {
        // RFC 9768: a server in the AccECN mode "MUST NOT set ECT on any packet for the rest of the connection" after a
        // SYN with (0,0,0). RFC 3168 sec 6.1.1 has the same for the Classic mode, as a SHOULD.
        if (none)
        {
            state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_NO_ECT;
        }
        return IDEMIP_TCP_ACCECN_TAKEN;
    }
    if (none)
    {
        state->mode = (embed_u8)IDEMIP_TCP_ACCECN_MODE_NOT_ECN;
    }
    else if (classic)
    {
        state->mode = (embed_u8)IDEMIP_TCP_ACCECN_MODE_CLASSIC;
    }
    else
    {
        // Sec 3.1.3 has a combination with no row in Table 2 negotiate AccECN too. A CE mark on the SYN does not move
        // r.cep, because the SYN,ACK has it.
        accecn_start(state);
    }
    return IDEMIP_TCP_ACCECN_TAKEN;
}

// RFC 9768 sec 3.1.1: "the TCP Client MUST set both its half-connections into AccECN mode."
//
// RFC 9768 sec 3.1.2: "it MUST set both its half-connections into the feedback mode shown in the rightmost column."
// RFC 9768 sec 3.1.2: "it MUST fall back to Not ECN mode for both its half-connections and continue with ECN disabled."
// RFC 9768 sec 3.1.3: "the Client MUST enable AccECN mode as if the SYN/ACK confirmed that the Server supported AccECN
// and as if it fed back that the IP-ECN field on the SYN had arrived unchanged."
// RFC 9768 sec 3.1.5: "MUST NOT switch into a different feedback mode from the one it first entered according to Table
// 2, no matter whether it subsequently receives valid SYNs or Acceptable SYN/ACKs of different types;"
// RFC 9768 sec 3.1.5: "MUST feed back the IP-ECN field on the latest valid SYN or acceptable SYN/ACK to arrive."
// RFC 9768 sec 3.2.2: "A host MUST NOT interpret the three flags as a 3-bit ACE field on any segment with SYN=1
// (whether ACK is 0 or 1), or if AccECN negotiation is incomplete or has not succeeded."
// RFC 9768 sec 3.2.2.1: "The TCP Client MUST also use the handshake encoding for the pure ACK of any retransmitted
// SYN/ACK that confirms that the TCP Server supports AccECN."
// RFC 9768 sec 3.2.2.2: "it MUST NOT increment s.cep (it remains at its initial value of 5) so that it stays in step
// with r.cep on the Server."
// RFC 9768 sec 3.2.2.2: "it MUST increment r.cep, but no more than once no matter how many CE-marked SYN/ACKs it
// receives"
// RFC 9768 sec 3.2.2.3: "However, the TCP Client MUST remain in the AccECN feedback mode and it MUST continue to feed
// back any ECN markings on arriving packets (in its role as Data Receiver)."
TcpAccecnVerdict idemip_tcp_accecn_syn_ack(TcpPcbAccecn *state, embed_u8 ace, embed_u8 ecn, embed_u16 data_len)
{
    const embed_bool classic = (embed_bool)(ace == ACCECN_ACE_CLASSIC_SYN_ACK);
    const embed_bool none = (embed_bool)(ace == ACCECN_ACE_NONE || ace == ACCECN_ACE_BROKEN);
    const embed_bool first = (embed_bool)(state->mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_NONE);
    TcpAccecnVerdict verdict = IDEMIP_TCP_ACCECN_TAKEN;
    state->ecn = ecn;
    if (accecn_mixed(state, classic, (embed_bool)(!classic && !none)))
    {
        return IDEMIP_TCP_ACCECN_RESET;
    }
    if (first && none)
    {
        state->mode = (embed_u8)IDEMIP_TCP_ACCECN_MODE_NOT_ECN;
    }
    else if (first && classic)
    {
        state->mode = (embed_u8)IDEMIP_TCP_ACCECN_MODE_CLASSIC;
    }
    else if (first)
    {
        accecn_start(state);
        accecn_count_octets(state, ecn, data_len);
        // Sec 3.2.2.3: the SYN went out as Not-ECT, and "the Not-ECT codepoint changes" is an invalid transition. The
        // client then "is advised to send non-ECN-capable packets", and still answers CE.
        if (ace != ACCECN_ACE_NOT_ECT && ace != ACCECN_ACE_RESERVED)
        {
            state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_NO_ECT;
        }
        if (ace == ACCECN_ACE_CE)
        {
            verdict = IDEMIP_TCP_ACCECN_CE;
        }
    }
    if (state->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return verdict;
    }
    state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_ACK_SYN_ACK;
    if (ecn == (embed_u8)IDEMIP_ECN_CE && (state->bits & IDEMIP_TCP_ACCECN_SYN_ACK_CE) == 0u)
    {
        state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_SYN_ACK_CE;
        state->r_cep++;
    }
    return verdict;
}

void idemip_tcp_accecn_cookie(TcpPcbAccecn *state)
{
    accecn_start(state);
    state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_SAW_ACCECN;
}

// RFC 9768 sec 3.1.5: "MUST feed back the information in the IP-ECN field of incoming packets using Accurate ECN
// feedback"
//
// RFC 9768 sec 3.1.5: "MUST NOT use reception of packets with ECT set in the IP-ECN field as an implicit signal that
// the peer is ECN-capable."
// RFC 9768 sec 3.2: "The Data Receiver MUST increment the CE packet counter (r.cep), for every Acceptable packet that
// it receives with the CE code point in the IP-ECN field"
// RFC 9768 sec 3.2.2.1: "Nonetheless, as a Data Receiver, it MUST NOT disable AccECN feedback."
// RFC 9768 sec 3.2.2.3: "However, the TCP Client MUST remain in the AccECN feedback mode and it MUST continue to feed
// back any ECN markings on arriving packets (in its role as Data Receiver)."
// RFC 9768 sec 3.2.2.3: "However, the Server MUST remain in the AccECN feedback mode and it MUST continue to feed back
// any ECN markings on arriving packets (in its role as Data Receiver)."
// RFC 9768 sec 3.2.2.5.1: "Even though this rule is stated as a "SHOULD", it is important for a transition to trigger
// an ACK if at all possible."
// RFC 9768 sec 3.2.2.5.1: "An AccECN receiver of a packet MUST emit an ACK if 'n' CE marks have arrived since the
// previous ACK."
// RFC 9768 sec 3.2.2.5.1: "If there is unacknowledged data at the receiver, 'n' SHOULD be 2."
// RFC 9768 sec 3.2.2.5.1: "If there is no unacknowledged data at the receiver, 'n' SHOULD be 3 and MUST be no less than
// 3."
// RFC 9768 sec 3.2.2.5.1: "In either case, 'n' MUST be no greater than 7."
void idemip_tcp_accecn_received(TcpPcbAccecn *state, embed_u8 ecn, embed_u16 data_len, embed_bool waiting)
{
    if (state->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return;
    }
    accecn_count_octets(state, ecn, data_len);
    if (ecn != (embed_u8)IDEMIP_ECN_CE)
    {
        state->bits &= (embed_u16)~IDEMIP_TCP_ACCECN_LAST_CE;
        return;
    }
    state->r_cep++;
    // Sec 3.2.2.5.1, Increment-Triggered. The count stops at the limit, because the ACK then goes.
    const embed_u8 limit = waiting ? (embed_u8)ACCECN_MARKS_WAITING : (embed_u8)ACCECN_MARKS_IDLE;
    if (state->marks < limit)
    {
        state->marks++;
    }
    // Change-Triggered: "whenever a data packet marked CE arrives after the previous packet was not CE".
    const embed_bool change = (embed_bool)(data_len != 0u && (state->bits & IDEMIP_TCP_ACCECN_LAST_CE) == 0u);
    if (change || state->marks >= limit)
    {
        state->ack_now = EMBED_TRUE;
    }
    state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_LAST_CE;
}

// Sec 3.2.3.2.4: the option of the first segments has an EE0B and an EE1B that are not zero. A zero shows a path that
// clears the option, and this end then reads none. @return whether this end reads the option of @p args.
//
// RFC 9768 sec 3.2.3.2.4: "While a host is in the mode that ignores AccECN Options, it MUST adopt the conservative
// interpretation of the ACE field"
static embed_bool accecn_reads_option(TcpPcbAccecn *state, const TcpAccecnAckArgs *args)
{
    if (args->zeroed)
    {
        state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_OPT_DEAF;
    }
    return (embed_bool)(args->option && (state->bits & IDEMIP_TCP_ACCECN_OPT_DEAF) == 0u);
}

// Sec 3.2.2.1 Table 4, the ACK of the SYN,ACK.
//
// RFC 9768 sec 3.2.2.1: "As a result, an AccECN Server MUST set s.cep to the respective value, also shown in Table 4."
// RFC 9768 sec 3.2.2.1: "the Server MUST NOT set ECT on outgoing packets and MUST NOT respond to AccECN feedback."
// RFC 9768 sec 3.2.2.2: "it MUST increment s.cep (from 5 to 6)."
// RFC 9768 sec 3.2.2.3: "However, the Server MUST remain in the AccECN feedback mode and it MUST continue to feed back
// any ECN markings on arriving packets (in its role as Data Receiver)."
static embed_bool accecn_handshake_ack(TcpPcbAccecn *state, embed_u8 ace)
{
    if (ace == ACCECN_ACE_NONE)
    {
        // Note 1: "for the rest of the connection the Server MUST NOT set ECT on outgoing packets and MUST NOT respond
        // to AccECN feedback."
        state->bits |= (embed_u16)(IDEMIP_TCP_ACCECN_NO_ECT | IDEMIP_TCP_ACCECN_DEAF);
        return EMBED_FALSE;
    }
    if (ace > ACCECN_ACE_NOT_ECT && ace <= ACCECN_ACE_CE && ace != ACCECN_ACE_RESERVED)
    {
        // Sec 3.2.2.3: the SYN,ACK went out as Not-ECT, and it came to the client with another codepoint.
        state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_NO_ECT;
    }
    if (ace != ACCECN_ACE_CE)
    {
        return EMBED_FALSE;
    }
    state->s_cep++;
    return EMBED_TRUE;
}

// RFC 9768 sec 3.2.2: "MUST interpret the AE, CWR, and ECE flags as the 3-bit ACE counter on a segment with the SYN
// flag cleared (SYN=0)."
//
// RFC 9768 sec 3.2.2: "A host MUST NOT interpret the three flags as a 3-bit ACE field on any segment with SYN=1
// (whether ACK is 0 or 1), or if AccECN negotiation is incomplete or has not succeeded."
// RFC 9768 sec 3.2.2.4: "Therefore, it is NOT RECOMMENDED for either Data Sender to explicitly test for
// zeroing/bleaching of the ACE field after the three-way handshake."
// RFC 9768 sec 3.2.2.4: "Further, the Data Sender MUST NOT test whether the arriving counter in the initial ACE field
// has been initialized to a specific valid value."
// RFC 9768 sec 3.2.2.5.2: "it SHOULD deem whether it cycled by taking the safest likely case under the prevailing
// conditions."
// RFC 9768 sec 3.2.2.5.2: "the Data Sender SHOULD consider the ACE counter to be correct"
// RFC 9768 sec 3.2.3.2.3: "While a host is in this mode that assumes incoming AccECN Options are not available, it MUST
// adopt the conservative interpretation of the ACE field"
// RFC 9768 sec 3.2.3.2.5: "An endpoint using AccECN feedback MUST always reconcile the information provided in the ACE
// field with that in any AccECN Option"
embed_bool idemip_tcp_accecn_feedback(TcpPcbAccecn *state, const TcpAccecnAckArgs *args)
{
    if (state->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON || (state->bits & IDEMIP_TCP_ACCECN_DEAF) != 0u)
    {
        return EMBED_FALSE;
    }
    // RFC 9768 Appendix A.1: "if ((newlyAckedB > 0) || (newlyAckedT > 0))". Any other ACK can be one that a later ACK
    // superseded. Explicit cast reads a distance between two timestamps as signed (RFC 7323 sec 5.2).
    const embed_bool newer = (embed_bool)(args->ts && (embed_i32)(args->tsval - state->s_tsval) > 0);
    if (!args->handshake && !args->later && args->acked == 0u && !newer)
    {
        return EMBED_FALSE;
    }
    if (args->ts)
    {
        state->s_tsval = args->tsval;
    }
    const embed_bool reads = accecn_reads_option(state, args);
    if (args->handshake)
    {
        return accecn_handshake_ack(state, args->ace);
    }
    // Appendix A.2.1: the least increment that the three bits allow, and then the most that the packets allow with the
    // same three bits.
    // Explicit cast widens the field, so the subtraction wraps as unsigned.
    const embed_u32 least = ((embed_u32)args->ace - state->s_cep) & IDEMIP_TCP_ACE_MASK;
    const embed_u32 mss = args->mss;
    const embed_u32 packets = (mss != 0u) ? (args->acked / mss) : 0u;
    embed_u32 marks = least;
    if (packets > least)
    {
        marks = packets - ((packets - least) & IDEMIP_TCP_ACE_MASK);
    }
    // An option with no ECEB field says that the counter did not change, while no option had it (sec 3.2.3.3).
    const embed_bool has_ceb = (embed_bool)(reads && (args->fields & IDEMIP_TCP_ACCECN_CEB) != 0u);
    const embed_u32 octets = has_ceb ? ((args->ceb - state->s_ceb) & ACCECN_BYTES_MASK) : 0u;
    if (has_ceb || (reads && state->s_ceb == 0u))
    {
        // Appendix A.2.2, with SAFETY_FACTOR 2: the least increment is right where the octets fit in that many packets,
        // and would make the larger count of packets less than half of a segment each.
        if (octets <= mss * least && (2u * octets) < mss * marks)
        {
            marks = least;
        }
        // Sec 3.2.3.2.5: octets with CE and no packet with CE come from a path that changes the feedback, and the
        // sender "MUST disable sending ECN-capable packets for the remainder of the half-connection".
        if (octets != 0u && marks == 0u)
        {
            state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_NO_ECT;
        }
    }
    // Explicit cast narrows the count to its 8 bits, which wrap.
    state->s_cep = (embed_u8)(state->s_cep + marks);
    state->s_ceb += octets;
    return (embed_bool)(marks != 0u || octets != 0u);
}

// RFC 9768 sec 3.1.1: "Then it MUST set the AE, CWR, and ECE TCP flags on the SYN/ACK to the combination in the top
// block of Table 2 that feeds back the IP-ECN field that arrived on the SYN."
//
// RFC 9768 sec 3.1.3: "However, an AccECN Server implementation MUST NOT send a SYN/ACK with this combination
// (AE,CWR,ECE) = (1,0,1)."
embed_u8 idemip_tcp_accecn_reflect(embed_u8 ecn)
{
    // Not-ECT, ECT(1), ECT(0) and CE, by the values of RFC 3168 sec 5.
    static const embed_u8 ace[4] = {ACCECN_ACE_NOT_ECT, 3u, 4u, ACCECN_ACE_CE};
    return ace[ecn & IDEMIP_ECN_MASK];
}

// RFC 9768 sec 3.2: "Whenever a Data Receiver feeds back the value of any counter, it MUST report the most recent
// value"
//
// RFC 9768 sec 3.2.2: "On such a packet, a Data Receiver MUST encode the 3 least significant bits of its r.cep counter
// into the ACE field that it feeds back to the Data Sender."
// RFC 9768 sec 3.2.2.1: "it MUST use the binary encoding in Table 3 when writing the ACE field"
// RFC 9768 sec 3.2.2.2: "the Data Receiver MUST encode the least significant 3 bits of its r.cep counter into the ACE
// field"
embed_u8 idemip_tcp_accecn_ace(const TcpPcbAccecn *state)
{
    if (state->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return 0u;
    }
    if ((state->bits & IDEMIP_TCP_ACCECN_ACK_SYN_ACK) != 0u)
    {
        return idemip_tcp_accecn_reflect(state->ecn);
    }
    // Explicit cast narrows a value of three bits.
    return (embed_u8)(state->r_cep & IDEMIP_TCP_ACE_MASK);
}

// RFC 9768 sec 3.1.5: "MUST NOT send a 'Classic' ECN-setup SYN/ACK [RFC3168] with (AE,CWR,ECE) = (0,0,1) and a SYN/ACK
// agreeing to use AccECN feedback within the same connection;"
//
// RFC 9768 sec 3.2.3.2.2: "the TCP Server SHOULD retransmit the SYN/ACK with (AE,CWR,ECE) = (0,0,0) and no AccECN
// Option"
embed_u8 idemip_tcp_accecn_syn_ack_ace(TcpPcbAccecn *state)
{
    if (state->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return 0u;
    }
    if (state->syn_acks == ACCECN_SYN_ACKS_WITH_FLAGS)
    {
        // Sec 3.1.5: a server that sent (0,0,0) sets no ECT after it.
        state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_NO_ECT;
        return ACCECN_ACE_NONE;
    }
    state->syn_acks++;
    return idemip_tcp_accecn_reflect(state->ecn);
}

// Whether the option goes to test the path, by sec 3.2.3.2.1: "in the first ACK at the end of the three-way handshake"
// and "on the first data segment it sends". It then has all three counters, so that the peer can see the initial
// values.
//
// RFC 9768 sec 3.2.3: "it is RECOMMENDED to also test path traversal of the AccECN Option"
// RFC 9768 sec 3.2.3.2.1: "A TCP Client that has successfully negotiated AccECN SHOULD include an AccECN Option in the
// first ACK at the end of the three-way handshake."
// RFC 9768 sec 3.2.3.2.1: "the TCP Client SHOULD also include an AccECN Option on the first data segment it sends"
static embed_bool accecn_tests_path(const TcpPcbAccecn *state, const TcpAccecnSegArgs *seg)
{
    if (seg->syn || (state->bits & IDEMIP_TCP_ACCECN_ACK_SYN_ACK) != 0u)
    {
        return EMBED_TRUE;
    }
    return (embed_bool)(seg->len != 0u && (state->bits & IDEMIP_TCP_ACCECN_OPT_DATA) == 0u);
}

// RFC 9768 sec 3.2.3.2.1: "SHOULD include an AccECN TCP Option on the SYN/ACK."
//
// RFC 9768 sec 3.2.3.2.2: "the TCP Server SHOULD retransmit the SYN/ACK, but with no AccECN Option."
// RFC 9768 sec 3.2.3.2.2: "in which case it SHOULD disable the sending of AccECN Options for this half-connection."
// RFC 9768 sec 3.2.3.2.2: "it SHOULD fall back to no AccECN Option on the retransmission."
// RFC 9768 sec 3.2.3.2.3: "it SHOULD continue to send AccECN Options itself"
// RFC 9768 sec 3.2.3.3: "The Data Receiver SHOULD include an AccECN TCP Option on every scheduled ACK if any byte
// counter has incremented since the last ACK."
embed_bool idemip_tcp_accecn_option_owed(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg)
{
    if (state->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON || (state->bits & IDEMIP_TCP_ACCECN_OPT_MUTE) != 0u)
    {
        return EMBED_FALSE;
    }
    if (seg->syn)
    {
        return (embed_bool)(state->syn_acks == 1u);
    }
    if (!seg->fresh)
    {
        // Sec 3.2.3.2.2: "If the TCP Client detects that the first data segment it sent with an AccECN Option was
        // lost", it "SHOULD fall back to no AccECN Option on the retransmission". Explicit casts read distances in the
        // sequence space as signed.
        if ((state->bits & IDEMIP_TCP_ACCECN_OPT_DATA) != 0u && (embed_i32)(state->opt_end - seg->snd_una) > 0 &&
            (embed_i32)(state->opt_end - seg->seq) > 0)
        {
            state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_OPT_MUTE;
        }
        return EMBED_FALSE;
    }
    return (embed_bool)(state->owed != 0u || accecn_tests_path(state, seg));
}

// The fields of @p order from the first one to the last one that @p fields names.
static embed_u8 accecn_reach(const embed_u8 *order, embed_u8 fields)
{
    embed_u8 count = 0u;
    for (embed_u8 at = 0u; at < ACCECN_FIELDS; at++)
    {
        if ((order[at] & fields) != 0u)
        {
            count = (embed_u8)(at + 1u);
        }
    }
    return count;
}

// RFC 9768 sec 3.2.3: "The length field MUST indicate which fields are present as follows:"
//
// RFC 9768 sec 3.2.3.3: "Whenever possible, it SHOULD include a field for every byte counter that has changed at some
// time during the connection"
// RFC 9768 sec 3.2.3.3: "then the entire AccECN TCP Option MUST be omitted."
embed_u8 idemip_tcp_accecn_option_plan(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg)
{
    if (seg->space < IDEMIP_TCP_OPT_LEN_MIN)
    {
        return 0u;
    }
    const embed_u8 room = (embed_u8)((seg->space - IDEMIP_TCP_OPT_LEN_MIN) / IDEMIP_TCP_OPT_ACCECN_FIELD);
    const embed_u8 wanted = accecn_tests_path(state, seg)
                                ? (embed_u8)(IDEMIP_TCP_ACCECN_E0B | IDEMIP_TCP_ACCECN_CEB | IDEMIP_TCP_ACCECN_E1B)
                                : state->changed;
    // AccECN1 is the shorter one where ECT(1) came and ECT(0) did not. The other order goes only where the first one
    // cannot have each new counter.
    const embed_u8 ends = (embed_u8)(wanted & (IDEMIP_TCP_ACCECN_E0B | IDEMIP_TCP_ACCECN_E1B));
    const embed_u8 best = (ends == IDEMIP_TCP_ACCECN_E1B) ? 1u : 0u;
    for (embed_u8 turn = 0u; turn < 2u; turn++)
    {
        const embed_u8 which = best ^ turn;
        const embed_u8 *const order = accecn_order[which];
        const embed_u8 reach = accecn_reach(order, wanted);
        const embed_u8 count = (reach < room) ? reach : room;
        if (count < accecn_reach(order, state->owed))
        {
            continue;
        }
        for (embed_u8 at = 0u; at < count; at++)
        {
            state->owed &= (embed_u8)~order[at];
        }
        if (seg->len != 0u && (state->bits & IDEMIP_TCP_ACCECN_OPT_DATA) == 0u)
        {
            state->bits |= (embed_u16)IDEMIP_TCP_ACCECN_OPT_DATA;
            state->opt_end = seg->seq + seg->len;
        }
        state->kind = (which != 0u) ? (embed_u8)IDEMIP_TCP_OPT_ACCECN1 : (embed_u8)IDEMIP_TCP_OPT_ACCECN0;
        return (embed_u8)(IDEMIP_TCP_OPT_LEN_MIN + (count * IDEMIP_TCP_OPT_ACCECN_FIELD));
    }
    return 0u;
}

// RFC 9768 sec 3.2.3: "When a Data Receiver sends an AccECN Option, it MUST set the Kind field to 172 if using Order 0,
// or to 174 if using Order 1."
//
// RFC 9768 sec 3.2.3: "The length field MUST indicate which fields are present as follows:"
// RFC 9768 sec 3.2.3: "It is RECOMMENDED to implement both sending and receiving of AccECN Options."
// RFC 9768 sec 3.2.3: "Even if a developer does not implement logic to understand received AccECN Options, it is
// RECOMMENDED that they implement logic to send AccECN Options."
// RFC 9768 sec 3.2.3.1: "it MUST encode the 24 least significant bits of the current value of the associated counter
// into the field (respectively r.ceb, r.e0b, r.e1b)."
void idemip_tcp_accecn_option_put(const TcpPcbAccecn *state, embed_u8 *at, embed_u8 kind, embed_u8 len)
{
    const embed_u8 *const order = accecn_order[(kind == (embed_u8)IDEMIP_TCP_OPT_ACCECN1) ? 1u : 0u];
    const embed_u8 count = (embed_u8)((len - IDEMIP_TCP_OPT_LEN_MIN) / IDEMIP_TCP_OPT_ACCECN_FIELD);
    at[IDEMIP_TCP_OPT_OFF_KIND] = kind;
    at[IDEMIP_TCP_OPT_OFF_LEN] = len;
    embed_u8 *field = at + IDEMIP_TCP_OPT_OFF_DATA;
    for (embed_u8 index = 0u; index < count; index++)
    {
        embed_u32 value = state->r_e0b;
        if (order[index] == IDEMIP_TCP_ACCECN_CEB)
        {
            value = state->r_ceb;
        }
        else if (order[index] == IDEMIP_TCP_ACCECN_E1B)
        {
            value = state->r_e1b;
        }
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = field, .val = value, .width = MMGR_ENDIAN_24);
        field += IDEMIP_TCP_OPT_ACCECN_FIELD;
    }
}

void idemip_tcp_accecn_sent(TcpPcbAccecn *state)
{
    state->marks = 0u;
    state->ack_now = EMBED_FALSE;
    state->bits &= (embed_u16)~IDEMIP_TCP_ACCECN_ACK_SYN_ACK;
}

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN

// --- the SACK blocks that this end sends ----------------------------------------------

// RFC 2018 sec 4: the first block has "the segment which triggered this ACK", and the option repeats "the most recently
// reported SACK blocks ... that are not subsets of a SACK block already included". The new block is whole, so each
// block that it touches is part of it, and leaves the list. With each place full, the oldest block leaves it.
//
// RFC 2018 sec 4: "MUST specify the contiguous block of data containing the segment which triggered this ACK, unless
// that segment advanced the Acknowledgment Number field in the header."
// RFC 2018 sec 4: "The SACK option SHOULD be filled out by repeating the most recently reported SACK blocks"
void idemip_tcp_sack_hold(TcpPcbCtl *ctl, embed_u32 left, embed_u32 right)
{
    embed_u32 put_left = left;
    embed_u32 put_right = right;
    embed_u8 count = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_TCP_SACK_BLOCKS_MAX; i++)
    {
        const embed_u32 old_left = ctl->sack_left[i];
        const embed_u32 old_right = ctl->sack_right[i];
        ctl->sack_left[i] = 0u;
        ctl->sack_right[i] = 0u;
        if (put_left != put_right)
        {
            ctl->sack_left[count] = put_left;
            ctl->sack_right[count] = put_right;
            count++;
        }
        // Explicit casts read a distance in the sequence space as signed.
        const embed_bool inside =
            (embed_bool)((embed_i32)(old_left - left) >= 0 && (embed_i32)(right - old_right) >= 0);
        put_left = inside ? 0u : old_left;
        put_right = inside ? 0u : old_right;
    }
    if (put_left != put_right && count < IDEMIP_TCP_SACK_BLOCKS_MAX)
    {
        ctl->sack_left[count] = put_left;
        ctl->sack_right[count] = put_right;
    }
}

// RFC 9768 sec 3.2.2.5.1: "All that is necessary here is to require that these ACKs of ACKs MUST NOT contain any SACK
// blocks"
//
// RFC 2018 sec 4: "The data receiver SHOULD include as many distinct SACK blocks as possible in the SACK option."
embed_u8 idemip_tcp_sack_blocks(TcpPcbCtl *ctl, embed_u32 rcv_nxt)
{
    embed_u8 count = 0u;
    for (embed_u8 i = 0u; i < IDEMIP_TCP_SACK_BLOCKS_MAX; i++)
    {
        const embed_u32 left = ctl->sack_left[i];
        const embed_u32 right = ctl->sack_right[i];
        ctl->sack_left[i] = 0u;
        ctl->sack_right[i] = 0u;
        // Explicit cast reads a distance in the sequence space as signed.
        if (left != right && (embed_i32)(left - rcv_nxt) > 0)
        {
            ctl->sack_left[count] = left;
            ctl->sack_right[count] = right;
            count++;
        }
    }
#if IDEMIP_ENABLE_TCP_DSACK
    if (ctl->dup_left != ctl->dup_right && count < IDEMIP_TCP_SACK_BLOCKS_MAX)
    {
        count++;
    }
#endif
    return count;
}

// RFC 2883 sec 4 (2): "Each duplicate contiguous sequence of data received is reported in at most one D-SACK block."
void idemip_tcp_sack_sent(TcpPcbCtl *ctl)
{
#if IDEMIP_ENABLE_TCP_DSACK
    ctl->dup_left = 0u;
    ctl->dup_right = 0u;
#else
    (void)ctl;
#endif
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP
