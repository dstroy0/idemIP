// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_out.c
 * @brief The send path, over the connection variables in the caller's borrow.
 *
 * The operand block and the context are regions of the one pointer each entry is handed, at
 * compile-time offsets, and no entry reads or writes a byte outside it and the two buffers the
 * operand block names. Two borrows therefore share nothing, and the same call on the same borrow does
 * the same thing.
 */

#include "embed_clock.h" // EMBED_CLOCK_MICROS: the ticks of the program's clock as microseconds
#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/core/output.h"
#include "src/core/stats.h"
#include "src/ip/ip4_addr.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/ip/pseudo.h"
#include "src/netif/netif.h"
#include "src/scale.h"
#include "src/tcp/tcp_ao.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_in.h"
#include "src/tcp/tcp_isn.h"
#include "src/tcp/tcp_out.h"

#if IDEMIP_ENABLE_TCP

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it.
typedef struct
{
    embed_u32 ready;
#if IDEMIP_ENABLE_IP_OUTPUT
    TcpOutBindArgs units;
#endif
} TcpOutCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TCP_OUT_OFF_CTX, EMBED_SIZEOF(TcpOutCtx), IDEMIP_TCP_OUT_BORROW, "tcp_out's context");

// The mark clear leaves.
#define TCP_OUT_READY 0x5443504Fu

#if IDEMIP_ENABLE_TCP_ACCECN
// RFC 9768 sec 3.1.4.1: the SYNs that ask for AccECN, the first one and one retransmission.
#define TCP_OUT_ACCECN_SYNS 2u
// Sec 3.2.3.3: the SACK blocks that go before the AccECN Option.
#define TCP_OUT_ACCECN_SACK_BLOCKS 2u
#endif

// The caller's borrow, split: the operand block, then the context. tcp_out.h publishes the offsets;
// the assert below proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_TCP_OUT_OFF_CTX + EMBED_SIZEOF(TcpOutCtx) <= IDEMIP_TCP_OUT_CTX_BYTES,
    "IDEMIP_TCP_OUT_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define TCP_OUT_CTX(w) ((TcpOutCtx *)(void *)((w) + IDEMIP_TCP_OUT_OFF_CTX))
#define TCP_OUT_IO(w) IDEMIP_TCP_OUT_IO(w)

// A retransmission timer that is not running. RFC 6298 (5.2) turns it off and (5.1) asks whether it
// is, so one deadline value has to mean off; an arm that lands exactly there takes the next
// millisecond instead.
#define TCP_OUT_RTX_OFF IDEMIP_TCP_TIMER_OFF

// --- the sequence space ----------------------------------------------------

// RFC 9293 sec 3.4: "all arithmetic dealing with sequence numbers must be performed modulo 2^32."
static embed_u32 tcp_out_from(embed_u32 seq, embed_u32 edge)
{
    return seq - edge;
}

// RFC 6298 (2.4) "if it is less than 1 second, then the RTO SHOULD be rounded up to 1 second" and
// (2.5) "A maximum value MAY be placed on RTO provided it is at least 60 seconds."
static embed_u32 tcp_out_rto_bound(embed_u32 rto)
{
    if (rto < (embed_u32)IDEMIP_TCP_RTO_MIN_MS)
    {
        return (embed_u32)IDEMIP_TCP_RTO_MIN_MS;
    }
    if (rto > (embed_u32)IDEMIP_TCP_RTO_MAX_MS)
    {
        return (embed_u32)IDEMIP_TCP_RTO_MAX_MS;
    }
    return rto;
}

// RFC 6298 (5.1) and (5.6), a deadline RTO milliseconds out. TCP_OUT_RTX_OFF names the timer that is
// not running, so a deadline that lands on it takes the next millisecond.
static embed_u32 tcp_out_deadline(embed_u32 now, embed_u32 rto)
{
    embed_u32 at = now + rto;
    return (at == TCP_OUT_RTX_OFF) ? (at + 1u) : at;
}

// A segment with the acknowledgment "<ACK=RCV.NXT>" goes out. RFC 7323 sec 4.3: "Last.ACK.sent holds
// the ACK field from the last segment sent." The segment also carries the RFC 9293 sec 3.8.6.3
// delayed acknowledgment, so none waits after it.
static void tcp_out_ack_sent(TcpOutIo *io)
{
    io->ctl.last_ack_sent = io->vars.rcv_nxt;
    io->ctl.ack_segs = 0u;
    io->ctl.ack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
}

// RFC 3168 sec 6.1.3: the receiver "continues to set the ECN-Echo flag in all the ACK packets it sends
// ... until it receives a CWR packet". The ECE bit that an ACK of this connection carries, or zero. In the AccECN mode,
// the ACK has the ACE field of RFC 9768 sec 3.2.2.
static embed_u16 tcp_out_echo(const TcpOutIo *io)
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

// RFC 3168 sec 6.1.2: "When an ECN-Capable TCP sender reduces its congestion window for any reason
// (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP
// sender sets the CWR flag in the TCP header of the first new data packet sent after the window
// reduction."
//
// Each reduction comes here, so ecn_recover has the highest octet sent at that time. An ECN-Echo that comes before its
// acknowledgment is of the window that the reduction answered.
static void tcp_out_cwr_owed(TcpOutIo *io)
{
    io->ctl.ecn_recover = io->vars.snd_nxt - 1u;
    io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_RECOVER_SET;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u)
    {
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_CWR_OWED;
    }
}

// Whether the persist timer probes a zero window. It then sends each octet again, so neither the retransmission timer
// nor the timer of RFC 8985 runs beside it.
static embed_bool tcp_out_probing(const TcpOutIo *io)
{
    return (io->ctl.persist_kind == (embed_u8)IDEMIP_TCP_PERSIST_PROBE) ? EMBED_TRUE : EMBED_FALSE;
}

#if IDEMIP_ENABLE_TCP_RACK
// --- RFC 8985, the per-segment table ----------------------------------------

// The slots of the table. IDEMIP_TCP_RACK_SEGS is at most 255, so an index fits one octet.
#define TCP_OUT_RACK_SLOTS ((embed_u8)IDEMIP_TCP_RACK_SEGS)

// The bits of a detection's result: a segment took the loss mark, and a retransmission took it.
#define TCP_OUT_RACK_MARKED 1u
#define TCP_OUT_RACK_MARKED_RESENT 2u

// RFC 8985 sec 4: "The connection MUST use selective acknowledgment (SACK) options". A connection
// without SACK keeps RFC 5681 and RFC 6582, and the RACK entries leave it as it is.
static embed_bool tcp_out_rack_on(const TcpOutIo *io)
{
    return ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 8985 sec 4: "For each data segment sent, the sender MUST store its most recent transmission
// time". A connection with each slot in use has no place for the time of a new segment, so it sends
// none.
static embed_bool tcp_out_rack_full(const TcpOutIo *io)
{
    return (tcp_out_rack_on(io) && io->ctl.rack_count >= TCP_OUT_RACK_SLOTS) ? EMBED_TRUE : EMBED_FALSE;
}

// The state of the first RACK call on a connection. A TCB opens zeroed, so a zero multiplier marks a
// connection that RACK has not seen. RFC 8985 sec 6.2 step 4: "RACK.reo_wnd_mult, which is initialized
// to 1". RACK.fack starts at SND.UNA, below each segment that the connection sends later.
static void tcp_out_rack_begin(TcpOutIo *io)
{
    if (io->ctl.rack_reo_mult == 0u)
    {
        io->ctl.rack_reo_mult = 1u;
        io->ctl.rack_fack = io->vars.snd_una;
    }
}

#define TCP_OUT_US_PER_MS 1000u

// The microseconds since a time that has a millisecond and a reading of the clock of embed_clock.h. The reading wraps,
// and the milliseconds tell how often: two readings of the same two times differ by less than one millisecond. Where
// they do not agree, or a program gives no reading, the milliseconds are what there is.
//
// RFC 8985 sec 4: "the sender MUST store its most recent transmission time with a timestamp whose granularity is finer
// than 1/4 of the minimum RTT of the connection."
static embed_u32 tcp_out_rack_age(const TcpOutIo *io, embed_u32 now, embed_u32 at_ms, embed_u32 ticks)
{
    if ((embed_i32)(now - at_ms) < 0)
    {
        return 0u; // the clock of the program went back
    }
    const embed_u64 coarse = (embed_u64)(now - at_ms) * TCP_OUT_US_PER_MS;
    const embed_u32 fine = EMBED_CLOCK_MICROS((embed_u32)(io->rack_args.now_ticks - ticks));
    const embed_u64 apart = (coarse > fine) ? coarse - fine : fine - coarse;
    if (apart < TCP_OUT_US_PER_MS)
    {
        return fine;
    }
    // Explicit cast narrows the age, which the test holds in 32 bits.
    return (coarse > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (embed_u32)coarse;
}

// An age as a round trip. One that has no microsecond is of the milliseconds alone, and it is below one of them, as the
// round trips of RFC 6298 have it here.
static embed_u32 tcp_out_rack_trip(embed_u32 age)
{
    return (age != 0u) ? age : TCP_OUT_US_PER_MS;
}

// RFC 8985 sec 6.2 step 2: "RACK_sent_after(t1, seq1, t2, seq2): If t1 > t2: Return true Else if t1 ==
// t2 AND seq1 > seq2: Return true Else: Return false". The later of two times has the smaller age. The sequence
// space wraps, so its comparison is on the signed difference.
static embed_bool tcp_out_rack_after(embed_u32 age1, embed_u32 seq1, embed_u32 age2, embed_u32 seq2)
{
    return (age1 < age2 || (age1 == age2 && (embed_i32)(seq1 - seq2) > 0)) ? EMBED_TRUE : EMBED_FALSE;
}

// A free slot, or TCP_OUT_RACK_SLOTS with none. A free slot holds no flag bit.
static embed_u8 tcp_out_rack_free(const TcpOutIo *io)
{
    const embed_u8 *const at = (const embed_u8 *)EMBED_CALL(memor.chr, MemoriaCfg, .src = io->ctl.rack_seg_flags,
                                                            .bytes = EMBED_SIZEOF(io->ctl.rack_seg_flags), .val = 0u);
    // Explicit cast narrows the index, which the table bound of 255 holds in one octet.
    return (at != EMBED_NULL) ? (embed_u8)(at - io->ctl.rack_seg_flags) : TCP_OUT_RACK_SLOTS;
}

// Put [seq, end) at the tail of the list in the free slot @p slot, sent at @p now. RFC 8985 sec 6.1:
// "RACK_transmit_new_data(Segment): Segment.xmit_ts = Now() Segment.lost = FALSE".
static void tcp_out_rack_append(TcpOutIo *io, embed_u8 slot, embed_u32 seq, embed_u32 end, embed_u32 now)
{
    if (io->ctl.rack_count == 0u)
    {
        io->ctl.rack_first_seq = seq;
        io->ctl.rack_head = slot;
    }
    else
    {
        io->ctl.rack_seg_next[io->ctl.rack_tail] = slot;
    }
    io->ctl.rack_tail = slot;
    io->ctl.rack_seg_end[slot] = end;
    io->ctl.rack_seg_ts[slot] = now;
    io->ctl.rack_seg_ticks[slot] = io->rack_args.now_ticks;
    io->ctl.rack_seg_flags[slot] = (embed_u8)IDEMIP_TCP_RACK_SEG_USED;
    io->ctl.rack_count++;
}

// Cut the segment in @p slot at @p at. The part from @p at takes a free slot after it, with the same
// time and marks. With no free slot, the segment stays whole and the return is false.
static embed_bool tcp_out_rack_split(TcpOutIo *io, embed_u8 slot, embed_u32 at)
{
    const embed_u8 part = tcp_out_rack_free(io);
    if (part == TCP_OUT_RACK_SLOTS)
    {
        return EMBED_FALSE;
    }
    io->ctl.rack_seg_end[part] = io->ctl.rack_seg_end[slot];
    io->ctl.rack_seg_ts[part] = io->ctl.rack_seg_ts[slot];
    io->ctl.rack_seg_ticks[part] = io->ctl.rack_seg_ticks[slot];
    io->ctl.rack_seg_flags[part] = io->ctl.rack_seg_flags[slot];
    io->ctl.rack_seg_next[part] = io->ctl.rack_seg_next[slot];
    io->ctl.rack_seg_end[slot] = at;
    io->ctl.rack_seg_next[slot] = part;
    if (io->ctl.rack_tail == slot)
    {
        io->ctl.rack_tail = part;
    }
    io->ctl.rack_count++;
    return EMBED_TRUE;
}

// RFC 8985 sec 6.1: "RACK_retransmit_data(Segment): Segment.retransmitted = TRUE Segment.xmit_ts =
// Now() Segment.lost = FALSE", on each segment that [seq, end) overlaps. A segment that the
// retransmission covers in part is cut at the edges of the retransmission first, so the part that did
// not go again keeps its time and its mark. With no free slot, the whole segment takes the new time,
// as sec 4 lets "multiple segments in a TSO aggregate share the same timestamp".
static void tcp_out_rack_resent(TcpOutIo *io, embed_u32 seq, embed_u32 end, embed_u32 now)
{
    embed_u8 slot = io->ctl.rack_head;
    embed_u32 start = io->ctl.rack_first_seq;
    embed_bool more = (io->ctl.rack_count != 0u) ? EMBED_TRUE : EMBED_FALSE;
    while (more)
    {
        // The acknowledged octets of a segment need no retransmission, so its part from SND.UNA counts.
        const embed_u32 from = ((embed_i32)(io->vars.snd_una - start) > 0) ? io->vars.snd_una : start;
        if ((embed_i32)(io->ctl.rack_seg_end[slot] - seq) > 0 && (embed_i32)(end - start) > 0 &&
            !((embed_i32)(seq - from) > 0 && tcp_out_rack_split(io, slot, seq)))
        {
            if ((embed_i32)(io->ctl.rack_seg_end[slot] - end) > 0)
            {
                (void)tcp_out_rack_split(io, slot, end);
            }
            io->ctl.rack_seg_flags[slot] =
                (embed_u8)((io->ctl.rack_seg_flags[slot] | IDEMIP_TCP_RACK_SEG_RETRANS) & ~IDEMIP_TCP_RACK_SEG_LOST);
            io->ctl.rack_seg_ts[slot] = now;
            io->ctl.rack_seg_ticks[slot] = io->rack_args.now_ticks;
        }
        more =
            (slot != io->ctl.rack_tail && (embed_i32)(end - io->ctl.rack_seg_end[slot]) > 0) ? EMBED_TRUE : EMBED_FALSE;
        start = io->ctl.rack_seg_end[slot];
        slot = io->ctl.rack_seg_next[slot];
    }
}

// RFC 8985 sec 5.3 RACK.segs_sacked, "the total number of segments selectively acknowledged in the
// SACK scoreboard".
static embed_u8 tcp_out_rack_segs_sacked(const TcpOutIo *io)
{
    embed_u8 sacked = 0u;
    embed_u8 slot = io->ctl.rack_head;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        if ((io->ctl.rack_seg_flags[slot] & IDEMIP_TCP_RACK_SEG_SACKED) != 0u)
        {
            sacked++;
        }
        slot = io->ctl.rack_seg_next[slot];
    }
    return sacked;
}

// RFC 8985 sec 6.2 step 4 and sec 7.2 ask whether the sender is "in Fast or RTO recovery". Each sets
// recover to the highest octet sent, and each lasts until an ACK covers it. RFC 6675 sec 5.1 has the
// same bound: "a new recovery phase ... MUST NOT be initiated until HighACK is greater than or equal to
// the new value of RecoveryPoint."
static embed_bool tcp_out_rack_recovering(const TcpOutIo *io)
{
    return ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u ||
            ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u &&
             (embed_i32)(io->vars.snd_una - 1u - io->ctl.recover) < 0))
               ? EMBED_TRUE
               : EMBED_FALSE;
}

// RFC 8985 sec 6.2 step 4, RACK_update_reo_wnd (). @p dsack tells whether the latest ACK carried a
// D-SACK block. The window is "min(RACK.reo_wnd_mult * RACK.min_RTT / 4, SRTT)" in microseconds, and zero without a
// measurement of either.
//
// RFC 8985 sec 3.3.2: "The reordering window SHOULD be set to zero if no reordering has been observed on the connection
// so far"
// RFC 8985 sec 3.3.2: "Otherwise, the reordering window SHOULD start from a small fraction of the round-trip time or
// zero if no round-trip time estimate is available."
// RFC 8985 sec 3.3.2: "The RACK reordering window SHOULD adaptively increase"
// RFC 8985 sec 3.3.2: "The RACK reordering window MUST be bounded"
// RFC 8985 sec 3.3.2: "this bound SHOULD be SRTT."
// RFC 8985 sec 4: "RACK DSACK-based reordering window adaptation is RECOMMENDED but is not required."
static embed_u32 tcp_out_rack_reo_wnd(TcpOutIo *io, embed_bool dsack)
{
    // The round of the last DSACK ends where SND.UNA gets to its end.
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_DSACK_ROUND) != 0u &&
        (embed_i32)(io->vars.snd_una - io->ctl.rack_dsack_round) >= 0)
    {
        io->ctl.rack_flags &= (embed_u8)~IDEMIP_TCP_RACK_DSACK_ROUND;
    }
    const embed_bool recovering = tcp_out_rack_recovering(io);
    const embed_bool exiting =
        ((io->ctl.rack_flags & IDEMIP_TCP_RACK_RECOVERY) != 0u && !recovering) ? EMBED_TRUE : EMBED_FALSE;
    io->ctl.rack_flags = (embed_u8)(recovering ? (io->ctl.rack_flags | IDEMIP_TCP_RACK_RECOVERY)
                                               : (io->ctl.rack_flags & ~IDEMIP_TCP_RACK_RECOVERY));
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_DSACK_ROUND) == 0u && dsack)
    {
        // A new round starts and goes to SND.NXT. The window has one more quarter of min_RTT, for 16 recoveries.
        io->ctl.rack_dsack_round = io->vars.snd_nxt;
        io->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_DSACK_ROUND;
        if (io->ctl.rack_reo_mult < 0xFFu)
        {
            io->ctl.rack_reo_mult++;
        }
        io->ctl.rack_reo_persist = (embed_u8)IDEMIP_TCP_RACK_REO_PERSIST;
    }
    else if (exiting)
    {
        // The end of a recovery counts, and after the last one the window has its first width again.
        if (io->ctl.rack_reo_persist != 0u)
        {
            io->ctl.rack_reo_persist--;
        }
        if (io->ctl.rack_reo_persist == 0u)
        {
            io->ctl.rack_reo_mult = 1u;
        }
    }
    // "If RACK.reordering_seen is FALSE: If in Fast or RTO recovery: Return 0 Else if RACK.segs_sacked >=
    // DupThresh: Return 0"
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_REORDERING) == 0u &&
        (recovering || tcp_out_rack_segs_sacked(io) >= (embed_u8)IDEMIP_TCP_DUPACK_THRESH))
    {
        return 0u;
    }
    const embed_u32 min_rtt = ((io->ctl.rack_flags & IDEMIP_TCP_RACK_MIN_RTT) != 0u) ? io->ctl.rack_min_rtt_us : 0u;
    const embed_u64 wnd = ((embed_u64)io->ctl.rack_reo_mult * (embed_u64)min_rtt) >> 2;
    const embed_u64 srtt = (embed_u64)io->ctl.srtt * TCP_OUT_US_PER_MS;
    const embed_u64 held = (wnd < srtt) ? wnd : srtt;
    // Explicit cast narrows the window, which the test holds in 32 bits.
    return (held > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (embed_u32)held;
}

// RFC 6298 (5.1) and (5.6): the RTO, as rtx_arm and rtx_expire set it, from @p now.
static embed_u32 tcp_out_rto_at(const TcpOutIo *io, embed_u32 now)
{
    return tcp_out_deadline(now, (io->ctl.rto != 0u) ? io->ctl.rto : (embed_u32)IDEMIP_TCP_RTO_INIT_MS);
}

// RFC 8985 sec 7.2. "The sender SHOULD start or restart a loss probe PTO timer after transmitting new
// data (that was not itself a loss probe) or upon receiving an ACK that cumulatively acknowledges new
// data unless it is already in fast recovery, RTO recovery, or segments have been SACKed". The interval
// is TLP_calc_PTO (). sec 8: "When arming a RACK reordering timer or TLP PTO timer, the sender SHOULD
// cancel any other pending timers." The return tells whether the PTO runs. The octet of a zero-window probe starts
// none.
static embed_bool tcp_out_tlp_arm(TcpOutIo *io)
{
    if (io->vars.snd_nxt == io->vars.snd_una || tcp_out_rack_recovering(io) || tcp_out_rack_segs_sacked(io) != 0u ||
        tcp_out_probing(io))
    {
        return EMBED_FALSE;
    }
    const embed_u32 now = io->timer_args.now_ms;
    // "If SRTT is available: PTO = 2 * SRTT If FlightSize is one segment: PTO += TLP.max_ack_delay Else:
    // PTO = 1 sec"
    embed_u64 pto = (embed_u64)IDEMIP_TCP_TLP_PTO_INIT_MS;
    if (io->ctl.srtt != 0u)
    {
        pto = (embed_u64)io->ctl.srtt << 1;
        if (io->ctl.rack_count == 1u)
        {
            pto += (embed_u64)IDEMIP_TCP_TLP_MAX_ACK_DELAY_MS;
        }
    }
    // The probe does not come after the retransmission timer.
    const embed_u32 rto_at = (io->ctl.rtx_deadline != TCP_OUT_RTX_OFF) ? io->ctl.rtx_deadline : tcp_out_rto_at(io, now);
    const embed_i32 until = (embed_i32)(rto_at - now);
    embed_u32 wait = 0u; // an RTO that is due already takes the PTO with it
    if (until > 0)
    {
        // Explicit cast widens the positive interval to its unsigned width.
        const embed_u64 cap = (embed_u64)until;
        // Explicit cast narrows the interval, which the test holds at or below the RTO's.
        wait = (embed_u32)((pto < cap) ? pto : cap);
    }
    io->ctl.rack_deadline = tcp_out_deadline(now, wait);
    io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO;
    io->ctl.rtx_deadline = TCP_OUT_RTX_OFF;
    return EMBED_TRUE;
}

// RFC 8985 sec 6.3, RACK_mark_losses_on_RTO (). RFC 2018 comes first: "After a retransmit timeout the
// data sender SHOULD turn off all of the SACKed bits". sec 7.1 resets TLP at "RTO recovery", and the
// RTO takes the place of the RACK timer. rtx_expire sets recover before this, so the window is the one
// RTO recovery takes.
static void tcp_out_rack_rto(TcpOutIo *io)
{
    if (!tcp_out_rack_on(io))
    {
        return;
    }
    tcp_out_rack_begin(io);
    io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE;
    io->ctl.rack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    io->ctl.rack_flags &= (embed_u8) ~(IDEMIP_TCP_RACK_TLP | IDEMIP_TCP_RACK_TLP_RETRANS);
    embed_u8 slot = io->ctl.rack_head;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        io->ctl.rack_seg_flags[slot] &= (embed_u8)~IDEMIP_TCP_RACK_SEG_SACKED;
        slot = io->ctl.rack_seg_next[slot];
    }
    const embed_u32 now = io->timer_args.now_ms;
    const embed_u64 wait = (embed_u64)io->ctl.rack_rtt_us + (embed_u64)tcp_out_rack_reo_wnd(io, EMBED_FALSE);
    slot = io->ctl.rack_head;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        // The first segment is lost, and so is each one whose time and reordering window are over.
        if (slot == io->ctl.rack_head ||
            (embed_u64)tcp_out_rack_age(io, now, io->ctl.rack_seg_ts[slot], io->ctl.rack_seg_ticks[slot]) >= wait)
        {
            io->ctl.rack_seg_flags[slot] |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
            io->res.loss.rack = EMBED_TRUE;
        }
        slot = io->ctl.rack_seg_next[slot];
    }
}
#endif

// RFC 5681 sec 3.1's three-way table for IW: "If SMSS > 2190 bytes: IW = 2 * SMSS bytes and MUST NOT
// be more than 2 segments. If (SMSS > 1095 bytes) and (SMSS <= 2190 bytes): IW = 3 * SMSS bytes and
// MUST NOT be more than 3 segments. if SMSS <= 1095 bytes: IW = 4 * SMSS bytes and MUST NOT be more
// than 4 segments."
static embed_u32 tcp_out_iw(embed_u32 smss)
{
    if (smss > (embed_u32)IDEMIP_TCP_IW_SMSS_HI)
    {
        return smss << 1;
    }
    if (smss > (embed_u32)IDEMIP_TCP_IW_SMSS_LO)
    {
        return smss + (smss << 1);
    }
    return smss << 2;
}

// --- the options -----------------------------------------------------------

// Octets the requested options occupy, the NOPs that word-align them included. RFC 9293 sec 3.2 puts
// kind 2 in a SYN only ("MUST NOT be sent in other segments"), RFC 7323 sec 2.2 puts kind 3 in a
// <SYN>, and RFC 2018 sec 2 says kind 4 "MUST NOT be sent on non-SYN segments", so the three are
// dropped from a segment without SYN rather than refused.
static embed_u16 tcp_out_opts_octets(const TcpOutBuildArgs *a)
{
    embed_bool syn = ((a->flags & IDEMIP_TCP_SYN) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    embed_u16 n = 0u;
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_MSS) != 0u)
    {
        n = (embed_u16)(n + IDEMIP_TCP_OPT_MSS_LEN);
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_SACK_PERM) != 0u)
    {
        n = (embed_u16)(n + IDEMIP_TCP_OPT_SACK_PERM_LEN);
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_WS) != 0u)
    {
        n = (embed_u16)(n + IDEMIP_TCP_OPT_WS_LEN + 1u); // one NOP aligns the three-octet option
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_TS) != 0u)
    {
        n = (embed_u16)(n + IDEMIP_TCP_OPT_TS_LEN + 2u); // two NOPs align the ten-octet option
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_SACK) != 0u && a->sack_blocks != 0u)
    {
        n = (embed_u16)(n + IDEMIP_TCP_SACK_BYTES(a->sack_blocks) + 2u);
    }
#if IDEMIP_ENABLE_TCP_FASTOPEN
    // RFC 7413 sec 4.1.1: "Options with invalid Length values or without the SYN flag set MUST be
    // ignored", so kind 34 goes only on a SYN. "alignment is not required", so no NOP aligns it.
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_FASTOPEN) != 0u)
    {
        n = (embed_u16)(n + IDEMIP_TCP_OPT_LEN_MIN + a->fastopen_len);
    }
#endif
#if IDEMIP_ENABLE_TCP_AO
    if ((a->opts & IDEMIP_TCP_OUT_OPT_AO) != 0u)
    {
        n = (embed_u16)(n + IDEMIP_TCP_OPT_AO_LEN);
    }
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
    // RFC 9768 sec 3.2.3. The option is the last one, so the padding of the header aligns it.
    if ((a->opts & IDEMIP_TCP_OUT_OPT_ACCECN) != 0u)
    {
        n = (embed_u16)(n + a->accecn_len);
    }
#endif
    return n;
}

// RFC 9293 sec 3.1: "The TCP header (even one including options) is an integer multiple of 32 bits long", and MUST-69
// makes the rest of the header padding of zeros.
static embed_u16 tcp_out_opts_len(const TcpOutBuildArgs *a)
{
    return (embed_u16)((tcp_out_opts_octets(a) + 3u) & ~3u);
}

#if IDEMIP_ENABLE_TCP_ACCECN
// RFC 9768 sec 3.2.3 Table 5 has the Lengths 2, 5, 8 and 11, and the two Kinds. A Length of 0 is no option.
static embed_bool tcp_out_accecn_ok(const TcpOutBuildArgs *a)
{
    if (a->accecn_len == 0u)
    {
        return EMBED_TRUE;
    }
    return (embed_bool)((a->accecn_kind == IDEMIP_TCP_OPT_ACCECN0 || a->accecn_kind == IDEMIP_TCP_OPT_ACCECN1) &&
                        a->accecn_len <= IDEMIP_TCP_OPT_ACCECN_LEN &&
                        (a->accecn_len % IDEMIP_TCP_OPT_ACCECN_FIELD) == IDEMIP_TCP_OPT_LEN_MIN);
}
#endif

#if IDEMIP_ENABLE_TCP_FASTOPEN
// RFC 7413 sec 4.1.1: the Cookie is "0, or 4 to 16 bytes (Length - 2)", and the Length "MUST be even".
// A Cookie of octets must name them.
// RFC 7413 sec 4.1.1: "limited by remaining space in the options field. The number MUST be even."
static embed_bool tcp_out_fastopen_ok(const TcpOutBuildArgs *a)
{
    if (a->fastopen_len == 0u)
    {
        return EMBED_TRUE;
    }
    return (a->fastopen_cookie != EMBED_NULL && a->fastopen_len >= (embed_u8)IDEMIP_TCP_FASTOPEN_COOKIE_MIN &&
            a->fastopen_len <= (embed_u8)IDEMIP_TCP_FASTOPEN_COOKIE_MAX && (a->fastopen_len & 1u) == 0u)
               ? EMBED_TRUE
               : EMBED_FALSE;
}
#endif

// The options, written where the fixed fields end. Every write goes through tcp.h's builders, so the
// kinds and lengths are the ones its RFC-verified constants name. The MSS option is RFC 9293 MUST-14.
//
// RFC 7323 sec 2.2: "a TCP that is prepared to scale windows SHOULD send the option, even if its own scale factor is 1
// and the exponent 0."
// RFC 7323 sec 2.3: "it SHOULD send its own Window Scale option in the <SYN,ACK> segment."
// RFC 7323 sec 2.3: "The Window Scale option MUST be sent with shift.cnt = R,"
static embed_u16 tcp_out_put_opts(embed_u8 *o, const TcpOutBuildArgs *a, const TcpPcbCtl *ctl, embed_u16 room)
{
    embed_bool syn = ((a->flags & IDEMIP_TCP_SYN) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    embed_u16 n = 0u;
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_MSS) != 0u)
    {
        n = (embed_u16)(n + idemip_tcp_opt_put_mss(o + n, a->mss));
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_SACK_PERM) != 0u)
    {
        n = (embed_u16)(n + idemip_tcp_opt_put_sack_perm(o + n));
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_WS) != 0u)
    {
        n = (embed_u16)(n + idemip_tcp_opt_put_nop(o + n));
        n = (embed_u16)(n + idemip_tcp_opt_put_ws(o + n, a->ws));
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_TS) != 0u)
    {
        // RFC 7323 sec 3.2: "If the ACK bit is not set in the outgoing TCP header, the sender of that
        // segment SHOULD set the TSecr field to zero." Sec 5.2 has a value in a reset, with the bit or with none.
        embed_u32 tsecr = ((a->flags & (IDEMIP_TCP_ACK | IDEMIP_TCP_RST)) != 0u) ? a->tsecr : 0u;
        n = (embed_u16)(n + idemip_tcp_opt_put_nop(o + n));
        n = (embed_u16)(n + idemip_tcp_opt_put_nop(o + n));
        n = (embed_u16)(n + idemip_tcp_opt_put_ts(o + n, a->tsval, tsecr));
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_SACK) != 0u && a->sack_blocks != 0u)
    {
        n = (embed_u16)(n + idemip_tcp_opt_put_nop(o + n));
        n = (embed_u16)(n + idemip_tcp_opt_put_nop(o + n));
        o[n + IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_SACK;
        o[n + IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_SACK_BYTES(a->sack_blocks);
        embed_u16 at = (embed_u16)(n + IDEMIP_TCP_OPT_OFF_DATA);
        embed_u8 blocks = a->sack_blocks;
#if IDEMIP_ENABLE_TCP_DSACK
        // RFC 2883 sec 4: "the first block of the SACK option should be a D-SACK block".
        if (ctl->dup_left != ctl->dup_right)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + at, .val = ctl->dup_left, .width = MMGR_ENDIAN_32);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + at + 4u, .val = ctl->dup_right,
                       .width = MMGR_ENDIAN_32);
            at = (embed_u16)(at + IDEMIP_TCP_SACK_BLOCK_LEN);
            blocks--;
        }
#endif
        for (embed_u8 i = 0u; i < blocks; i++)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + at, .val = ctl->sack_left[i],
                       .width = MMGR_ENDIAN_32);
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = o + at + 4u, .val = ctl->sack_right[i],
                       .width = MMGR_ENDIAN_32);
            at = (embed_u16)(at + IDEMIP_TCP_SACK_BLOCK_LEN);
        }
        n = at;
    }
#if IDEMIP_ENABLE_TCP_FASTOPEN
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_FASTOPEN) != 0u)
    {
        // RFC 7413 sec 4.1.1: "Kind 1 byte: value = 34", and the Cookie is "(Length - 2)" octets.
        o[n + IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_FASTOPEN;
        o[n + IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)(IDEMIP_TCP_OPT_LEN_MIN + a->fastopen_len);
        if (a->fastopen_len != 0u)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = o + n + IDEMIP_TCP_OPT_OFF_DATA, .at = a->fastopen_cookie,
                       .size = (embed_word)a->fastopen_len);
        }
        n = (embed_u16)(n + IDEMIP_TCP_OPT_LEN_MIN + a->fastopen_len);
    }
#endif
#if IDEMIP_ENABLE_TCP_AO
    if ((a->opts & IDEMIP_TCP_OUT_OPT_AO) != 0u)
    {
        mmgr_buf_zero(o + n, (embed_word)IDEMIP_TCP_OPT_AO_LEN);
        o[n + IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_AO;
        o[n + IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_OPT_AO_LEN;
        n = (embed_u16)(n + IDEMIP_TCP_OPT_AO_LEN);
    }
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
    if ((a->opts & IDEMIP_TCP_OUT_OPT_ACCECN) != 0u && a->accecn_len != 0u)
    {
        tcp_accecn.option_put(&ctl->accecn, o + n, a->accecn_kind, a->accecn_len);
        n = (embed_u16)(n + a->accecn_len);
    }
#endif
    // RFC 9293 sec 3.1 MUST-69: "The content of the header beyond the End of Option List Option MUST
    // be header padding of zeros."
    if (n < room)
    {
        mmgr_buf_zero(o + n, (embed_word)room - n);
    }
    return room;
}

// --- RFC 4821, packetization layer path MTU discovery ---------------------------

// sec 7.7's "initial value for search_low": IDEMIP_TCP_PLPMTU_LOW, not below the lower bound of the IP
// version and not above the initial search_high.
//
// RFC 4821 sec 7.1: "The initial value of search_low SHOULD be conservatively low,"
// RFC 4821 sec 7.2: "It is RECOMMENDED that search_low be initially set to an MTU size that is likely to work over a
// very wide range of environments."
// RFC 4821 sec 7.2: "The initial value for search_low SHOULD be configurable."
static embed_u16 tcp_out_pmtu_low(const TcpPcbCtl *ctl)
{
    embed_u16 low = (embed_u16)IDEMIP_TCP_PLPMTU_LOW;
    low = (low < ctl->pmtu_floor) ? ctl->pmtu_floor : low;
    return (low < ctl->pmtu_max) ? low : ctl->pmtu_max;
}

// sec 7.3: probing "has converged ... when the probe size range is small enough that further probing
// is no longer worth its cost".
//
// RFC 4821 sec 7.3: "Each Packetization Layer MUST determine when probing has converged,"
static embed_bool tcp_out_pmtu_converged(const TcpPcbCtl *ctl)
{
    const embed_u32 range = (ctl->search_high > ctl->search_low) ? (embed_u32)(ctl->search_high - ctl->search_low) : 0u;
    return (range <= (embed_u32)IDEMIP_TCP_PLPMTU_CONVERGED) ? EMBED_TRUE : EMBED_FALSE;
}

// sec 7.3: "When probing has converged, a timer SHOULD be set. When the timer expires, search_high
// should be reset to its initial value". @p was tells whether probing had converged before the call.
//
// The wait after a failed probe can be the longer one, and it stays then.
//
// RFC 4821 sec 7.3: "The value for this timer MUST NOT be less than 5 minutes"
static void tcp_out_pmtu_raise_arm(TcpOutIo *io, embed_bool was)
{
    if (was || !tcp_out_pmtu_converged(&io->ctl))
    {
        return;
    }
    const embed_u32 raise = tcp_out_deadline(io->timer_args.now_ms, (embed_u32)IDEMIP_TCP_PLPMTU_RAISE_MS);
    // Explicit cast reads a distance on the clock as signed.
    if (io->ctl.pmtu_deadline == (embed_u32)IDEMIP_TCP_TIMER_OFF || (embed_i32)(raise - io->ctl.pmtu_deadline) > 0)
    {
        io->ctl.pmtu_deadline = raise;
    }
}

// The packets of one verification: ten for each loss, which is the 10% of RFC 4821 sec 7.8.
#define TCP_OUT_VERIFY_PACKETS (10u * (embed_u32)IDEMIP_TCP_PLPMTU_VERIFY_LOSSES)

// RFC 4821 sec 7.6.2 and sec 7.6.3: the time to the next probe after one that failed. It is one round trip for each
// packet of the window, and five times that after a timeout.
//
// RFC 4821 sec 7.6.2: "it is REQUIRED that probe failure events be less frequent than the normal period for losses
// under standard congestion control."
static void tcp_out_pmtu_hold(TcpOutIo *io, embed_bool timeout)
{
    // A window that tcp_out_pmtu_lower made less than one packet has one round trip too.
    const embed_u32 packets = io->ctl.cwnd / io->timer_args.smss;
    const embed_u32 rounds = (packets != 0u) ? packets : 1u;
    const embed_u32 rtt = (io->ctl.srtt != 0u) ? io->ctl.srtt : (embed_u32)IDEMIP_TCP_RTO_INIT_MS;
    embed_u64 wait = (embed_u64)rounds * (embed_u64)rtt;
    wait = timeout ? (wait * 5u) : wait;
    // Explicit cast narrows the wait, which the test before it holds below 2^31 for the sequence test
    // of pmtu_probe
    io->ctl.pmtu_deadline =
        tcp_out_deadline(io->timer_args.now_ms, (wait < 0x7FFFFFFFULL) ? (embed_u32)wait : 0x7FFFFFFFu);
}

// The longest packet of the connection: the smaller one of its own size and the one of the path. Zero for none yet.
static embed_u16 tcp_out_pmtu_now(const TcpPcbCtl *ctl)
{
    const embed_bool own = (embed_bool)(ctl->eff_pmtu != 0u && (ctl->path_mtu == 0u || ctl->eff_pmtu < ctl->path_mtu));
    return own ? ctl->eff_pmtu : ctl->path_mtu;
}

// The packets got shorter, from @p old octets to @p mtu. A longer one leaves cwnd in octets, as sec 4 has it.
//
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
static void tcp_out_pmtu_scale(TcpOutIo *io, embed_u32 old, embed_u16 mtu)
{
    if (mtu < old)
    {
        // Each MTU has 16 bits, so the product of the remainder fits
        io->ctl.cwnd = ((io->ctl.cwnd / old) * mtu) + (((io->ctl.cwnd % old) * mtu) / old);
    }
}

// eff_pmtu goes down to @p mtu. The scale of cwnd counts from the size in use, which the path can have below eff_pmtu.
static void tcp_out_pmtu_lower(TcpOutIo *io, embed_u16 mtu)
{
    if (mtu < io->ctl.eff_pmtu)
    {
        tcp_out_pmtu_scale(io, tcp_out_pmtu_now(&io->ctl), mtu);
        io->ctl.eff_pmtu = mtu;
        io->ctl.saved_pmtu = 0u;
    }
}

// The size that the search found last. The path gets it at the next look or the next push of the connection.
static void tcp_out_pmtu_found(TcpOutIo *io, embed_u16 before)
{
    if (io->ctl.eff_pmtu != before)
    {
        io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_FOUND;
    }
}

// RFC 4821 sec 7.8: "an implementation SHOULD implement some form of MTU verification, such that if increasing eff_pmtu
// results in a sharp increase in loss rate, it will fall back to using a lower MTU."
// RFC 4821 sec 7.8: "The saved value of eff_pmtu SHOULD be restored, and search_high reduced in the same manner as in a
// probe failure."
//
// RFC 4821 sec 7.6.1: "the Packetization Layer SHOULD conduct MTU verification as described in Section 7.8."
// RFC 4821 sec 7.8: "it will fall back to using a lower MTU."
// RFC 4821 sec 7.8: "PLPMTUD implementations SHOULD implement MTU verification."
static void tcp_out_pmtu_verify(TcpOutIo *io, embed_bool timeout)
{
    if (io->ctl.saved_pmtu == 0u)
    {
        return;
    }
    io->ctl.verify_lost++;
    if (io->ctl.verify_lost < IDEMIP_TCP_PLPMTU_VERIFY_LOSSES)
    {
        return;
    }
    const embed_bool was = tcp_out_pmtu_converged(&io->ctl);
    const embed_u16 before = io->ctl.eff_pmtu;
    // Explicit cast narrows the size, which is larger than the saved one
    io->ctl.search_high = (embed_u16)(io->ctl.eff_pmtu - 1u);
    io->ctl.search_low = io->ctl.saved_pmtu;
    tcp_out_pmtu_lower(io, io->ctl.saved_pmtu);
    tcp_out_pmtu_found(io, before);
    tcp_out_pmtu_hold(io, timeout);
    tcp_out_pmtu_raise_arm(io, was);
}

// TCP has detected the loss of the octet at SND.UNA. RFC 4821 sec 7.5 sorts the outstanding probe by where the
// loss falls. A loss below the probe is "Inconclusive: The probe was lost in addition to other packets
// in the leading or trailing windows." A loss at the probe is "Failure", or "Timeout failure" where a
// retransmission timeout found it, @p timeout. A loss above the probe start leaves it to pmtu_acked.
//
// sec 7.6.2: "set search_high to the probe size minus one. ... If eff_pmtu is larger than the probe
// size, eff_pmtu MUST be reduced to no larger than search_high, and SHOULD be reduced to search_low".
// "PLPMTUD MUST NOT probe again until an interval that is larger than the expected interval between
// congestion control events. ... The simplest estimate of the interval to the next congestion event is
// the same number of round trips as the current congestion window in packets." sec 7.6.3: "A time
// interval that is five times the non-timeout failure case (Section 7.6.2) is RECOMMENDED."
//
// @p alone tells that the loss detection has no other segment as lost. The caller then leaves the congestion window as
// it is, and the wait of tcp_out_pmtu_hold bounds how frequently that occurs.
//
// RFC 4821 sec 4: "Suppressed congestion control MUST be rate limited such that it occurs less frequently than the
// worst-case loss rate for TCP congestion control at a comparable data rate over the same path"
// RFC 4821 sec 4: "This SHOULD be enforced by requiring a minimum headway between a suppressed congestion adjustment
// (due to a failed probe) and the next attempted probe, which is equal to one round-trip time for each packet permitted
// by the congestion window."
// RFC 4821 sec 4: "To use PLPMTUD, a Packetization Layer MUST have a loss reporting mechanism that provides the sender
// with timely and accurate indications of which packets were lost in the network."
// RFC 4821 sec 6.1: "timeouts SHOULD NOT be used as the primary mechanism for loss indication unless there are no other
// alternatives."
// RFC 4821 sec 7.6: "When a probe has completed, the result SHOULD be processed as follows,"
// RFC 4821 sec 7.6.4: "the state variables eff_pmtu, search_low, and search_high SHOULD NOT be updated, and the
// same-sized probe SHOULD be attempted again as soon as the probing preconditions are met"
static void tcp_out_pmtu_lost(TcpOutIo *io, embed_bool timeout, embed_bool alone)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) == 0u)
    {
        // No probe goes out before the verification ends, so each loss of that time comes here.
        tcp_out_pmtu_verify(io, timeout);
        return;
    }
    const embed_i32 at = (embed_i32)(io->vars.snd_una - io->ctl.probe_seq);
    if (at > 0)
    {
        return;
    }
    io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_PROBE;
    if (at < 0 || !alone)
    {
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_PROBE_AGAIN;
        return;
    }
    const embed_bool was = tcp_out_pmtu_converged(&io->ctl);
    // Explicit cast narrows the size, which a probe above search_low holds at one or more
    io->ctl.search_high = (embed_u16)(io->ctl.probe_size - 1u);
    if (io->ctl.eff_pmtu > io->ctl.probe_size)
    {
        const embed_u16 before = io->ctl.eff_pmtu;
        tcp_out_pmtu_lower(io, io->ctl.search_low);
        tcp_out_pmtu_found(io, before);
    }
    tcp_out_pmtu_hold(io, timeout);
    tcp_out_pmtu_raise_arm(io, was);
}

// True where the first octet that waits for an ACK is the first one of a probe in flight.
static embed_bool tcp_out_pmtu_first(const TcpOutIo *io)
{
    return (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u && io->vars.snd_una == io->ctl.probe_seq);
}

// The octets of a probe that is lost alone go again, and the congestion window stays. recover is the last one of them.
//
// RFC 4821 sec 7.6.2: "In this case alone, the loss SHOULD NOT be interpreted as congestion signal."
// RFC 4821 sec 7.6.2: "A probe failure event is the one situation under which the Packetization Layer SHOULD ignore
// loss as a congestion signal."
static void tcp_out_pmtu_keep(TcpOutIo *io)
{
    io->ctl.recover = io->ctl.probe_seq + io->ctl.probe_len - 1u;
    io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_KEPT;
}

// sec 7.7, a full-stop timeout at R1: "If eff_pmtu is larger than search_low, set eff_pmtu to
// search_low. Otherwise, set both eff_pmtu and search_low to the initial value for search_low. Upon
// additional successive timeouts, search_low and eff_pmtu SHOULD be halved, with a lower bound of 68
// bytes for IPv4 and 1280 bytes for IPv6." The probe range is open again, so no sec 7.3 timer waits,
// and probing upward starts once the losses are repaired.
//
// RFC 4821 sec 7.7: "SHOULD be taken as an indication of some significantly disruptive event in the network,"
// RFC 4821 sec 7.7: "the RECOMMENDED first recovery action is to treat this as a detected ICMP black hole"
static void tcp_out_pmtu_black_hole(TcpOutIo *io)
{
    io->ctl.pmtu_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    io->ctl.saved_pmtu = 0u;
    if (io->ctl.nrtx > (embed_u8)IDEMIP_TCP_R1)
    {
        const embed_u16 half = (embed_u16)(io->ctl.search_low >> 1);
        io->ctl.search_low = (half > io->ctl.pmtu_floor) ? half : io->ctl.pmtu_floor;
        tcp_out_pmtu_lower(io, io->ctl.search_low);
        return;
    }
    if (io->ctl.eff_pmtu > io->ctl.search_low)
    {
        tcp_out_pmtu_lower(io, io->ctl.search_low);
        return;
    }
    io->ctl.search_low = tcp_out_pmtu_low(&io->ctl);
    tcp_out_pmtu_lower(io, io->ctl.search_low);
    io->ctl.eff_pmtu = io->ctl.search_low; // a black hole before this one can leave a smaller size
}

// --- the entries -----------------------------------------------------------

// The context is the whole borrow past the operand block, so one store covers it. The operand block
// is the caller's and is left as it was found, except for the members a call reports through.
void idemip_tcp_out_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_OUT_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_TCP_OUT_BORROW - IDEMIP_TCP_OUT_OFF_CTX);
    TCP_OUT_CTX(work)->ready = TCP_OUT_READY;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->reply, .val = 0, .bytes = EMBED_SIZEOF(io->reply));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->res, .val = 0, .bytes = EMBED_SIZEOF(io->res));
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.1's header, its options and the data, written into the caller's buffer, then the
// checksum over the pseudo-header of sec 3.1 over IPv4 or of RFC 8200 sec 8.1 over IPv6. The Checksum
// field goes out zeroed because sec 3.1 says "While computing the checksum, the checksum field itself
// is replaced with zeros."
// The Checksum is MUST-2 of RFC 9293.
//
// RFC 7323 sec 2.2: "The window field in a segment where the SYN bit is set (i.e., a <SYN> or <SYN,ACK>) MUST NOT be
// scaled."
void idemip_tcp_out_build(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.built = 0u;
    io->res.hdr_len = 0u;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    TcpOutBuildArgs *a = &io->build_args;
    if (a->buf == EMBED_NULL || a->local_ip == EMBED_NULL || a->remote_ip == EMBED_NULL)
    {
        return;
    }
    // RFC 9293 sec 3.3.1 Table 4 SEG.LEN counts data octets, and a segment with octets must name them.
    if ((a->len != 0u) != (a->data != EMBED_NULL))
    {
        return;
    }
    if (a->sack_blocks > (embed_u8)IDEMIP_TCP_SACK_BLOCKS_MAX)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_FASTOPEN
    if ((a->opts & IDEMIP_TCP_OUT_OPT_FASTOPEN) != 0u && !tcp_out_fastopen_ok(a))
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
    if ((a->opts & IDEMIP_TCP_OUT_OPT_ACCECN) != 0u && !tcp_out_accecn_ok(a))
    {
        return;
    }
#endif
    embed_u16 opts = tcp_out_opts_len(a);
    if (opts > (embed_u16)IDEMIP_TCP_OPTS_MAX)
    {
        return;
    }
    embed_u16 hdr = (embed_u16)(IDEMIP_TCP_HDR_LEN + opts);
    embed_u32 total = (embed_u32)hdr + (embed_u32)a->len;
    if (total > (embed_u32)a->cap)
    {
        return;
    }

    embed_u8 *h = a->buf;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_SRC_PORT, .val = a->local_port,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_DST_PORT, .val = a->remote_port,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_SEQ, .val = a->seq, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_ACK,
               .val = ((a->flags & IDEMIP_TCP_ACK) != 0u) ? a->ack : 0u, .width = MMGR_ENDIAN_32);
    // RFC 9293 sec 3.1: Data Offset is "The number of 32-bit words in the TCP header", and Reserved
    // "Must be zero in generated segments".
    embed_u16 doff = (embed_u16)((embed_u16)IDEMIP_TCP_DOFF_FROM_BYTES(hdr) << IDEMIP_TCP_DOFF_SHIFT);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(doff | a->flags), .width = MMGR_ENDIAN_16);
    // RFC 7323 sec 2.3: "The window field (SEG.WND) of every outgoing segment, with the exception of
    // <SYN> segments, MUST be right-shifted by Rcv.Wind.Shift bits."
    embed_u32 wnd = a->wnd;
    if ((a->flags & IDEMIP_TCP_SYN) == 0u)
    {
        embed_u8 shift = a->rcv_scale;
        if (shift > (embed_u8)IDEMIP_TCP_WS_MAX)
        {
            shift = (embed_u8)IDEMIP_TCP_WS_MAX;
        }
        wnd >>= shift;
    }
    if (wnd > 0xFFFFu)
    {
        wnd = 0xFFFFu;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_WINDOW, .val = (embed_u16)wnd,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_URGENT,
               .val = ((a->flags & IDEMIP_TCP_URG) != 0u) ? a->up : 0u, .width = MMGR_ENDIAN_16);
    if (opts != 0u)
    {
        (void)tcp_out_put_opts(h + IDEMIP_TCP_OFF_OPTIONS, a, &io->ctl, opts);
    }
    // The send machine gathers its data in place.
    if (a->len != 0u && a->data != h + hdr)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = h + hdr, .at = a->data, .size = (embed_word)a->len);
    }

    embed_u32 sum = 0u;
    if (!idemip_pseudo_accum(&sum, a->ip_version, (embed_u8)IDEMIP_TCP_PROTO, a->local_ip, a->remote_ip, total))
    {
        return; // a version that names no pseudo-header
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = h + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_cksum_final(idemip_cksum_accum(sum, h, (embed_word)total)), .width = MMGR_ENDIAN_16);
    io->res.hdr_len = hdr;
    io->res.built = (embed_u16)total;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.8.6.2.1's four rules, with the sec 3.7.4 Nagle condition on rules (2) and (3).
//
// "The 'usable window' is: U = SND.UNA + SND.WND - SND.NXT, i.e., the offered window less the amount
// of data sent but not acknowledged." sec 3.7.4: "In all cases, sending data is also subject to the
// limitation imposed by the slow start algorithm", and RFC 5681 sec 3.1: "The minimum of cwnd and
// rwnd governs data transmission", so U is held down to what cwnd leaves outstanding.
//
// The four rules are the "SWS avoidance algorithm in the sender" of RFC 9293 sec 3.8.6.2.1 MUST-38. A peer that shrinks
// its window can make U negative (sec 3.8.6 MUST-34). U is then zero, and no new data goes (SHLD-15).
// The windows are unsigned numbers of 32 bits (RFC 9293 MUST-1). The rule of a short segment is the Nagle algorithm
// (RFC 9293 SHLD-7).
//
// RFC 5681 sec 2: "a TCP MUST NOT send data with a sequence number higher than the sum of the highest acknowledged
// sequence number and the minimum of cwnd and rwnd."
// RFC 5681 sec 3: "a TCP MUST NOT be more aggressive than the following algorithms allow"
// RFC 5681 sec 3: "MUST NOT send data when the value of cwnd computed by the following algorithms would not allow the
// data to be sent"
// RFC 5681 sec 3.2: "On the first and second duplicate ACKs received at a sender, a TCP SHOULD send a segment of
// previously unsent data per [RFC3042]"
// RFC 5681 sec 3.2: "the TCP sender MUST NOT change cwnd to reflect these two segments [RFC3042]."
// RFC 7323 sec 2.4: "Implementations MUST ensure that they handle a shrinking window,"
// RFC 7323 sec 2.4: "The initial transmission MUST be within the window announced by the most recent <ACK>."
//
// RFC 9937 sec 3: "a connection MUST NOT send data with a sequence number higher than the sum of SND.UNA and rwnd."
// RFC 9406 sec 3: "a TCP MUST NOT send data with a sequence number higher than the sum of the highest acknowledged
// sequence number and the minimum of the cwnd and rwnd."
//
// RFC 3390 sec 6: "it is RECOMMENDED that TCPs use limited transmit [RFC3042]."
void idemip_tcp_out_send(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.usable = 0u;
    io->res.send_len = 0u;
    io->res.send_now = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->send_args.eff_snd_mss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;

    // RFC 5681 sec 4.1: "a TCP SHOULD set cwnd to no more than RW before beginning transmission if
    // the TCP has not sent data in an interval exceeding the retransmission timeout", RW being
    // "min(IW,cwnd)". A connection that has never sent carries a zero stamp and is not idle, so a clock of 0 has the
    // stamp of the next millisecond on both sides of the difference.
    const embed_u32 stamp = (io->send_args.now_ms == 0u) ? 1u : io->send_args.now_ms;
    if (io->ctl.last_send_ms != 0u && io->ctl.rto != 0u && (stamp - io->ctl.last_send_ms) > io->ctl.rto)
    {
        embed_u32 rw = tcp_out_iw(io->send_args.eff_snd_mss);
        if (io->ctl.cwnd < rw)
        {
            rw = io->ctl.cwnd;
        }
        io->ctl.cwnd = rw;
#if IDEMIP_ENABLE_TCP_CUBIC
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_CUBIC_EPOCH; // the restart ends the stage
#endif
    }
#if IDEMIP_ENABLE_TCP_CUBIC
    // RFC 9438 sec 5.8 counts "idle periods" as application-limited periods that _t_ does not include. A
    // connection with nothing in flight is idle, so t_epoch moves forward with the clock.
    if (io->vars.snd_nxt == io->vars.snd_una && (io->ctl.flags & IDEMIP_TCP_CTL_CUBIC_EPOCH) != 0u)
    {
        io->ctl.cubic_epoch_ms += io->send_args.now_ms - io->ctl.cubic_last_ms;
        io->ctl.cubic_last_ms = io->send_args.now_ms;
    }
#endif

    // RFC 3042 sec 2, Limited Transmit, on "the first two consecutive duplicate ACKs": "The amount of
    // outstanding data would remain less than or equal to the congestion window plus 2 segments." Each
    // duplicate ACK lets one more segment out, and "The congestion window (cwnd) MUST NOT be changed".
    // Fast recovery sets its own window, so the allowance applies only outside it. RFC 6675 sec 5 step
    // (3) governs Limited Transmit "by pipe and cwnd" on a connection with SACK, so sack_next applies it
    // there.
    embed_u32 cwnd = io->ctl.cwnd;
    if ((io->ctl.flags & (IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_SACK_OK)) == 0u &&
        io->ctl.dupacks < (embed_u8)IDEMIP_TCP_DUPACK_THRESH)
    {
        const embed_u64 limit = (embed_u64)cwnd + ((embed_u64)io->ctl.dupacks * (embed_u64)io->send_args.eff_snd_mss);
        // Explicit cast narrows the limit, which the test before it holds at or below 0xFFFFFFFF
        cwnd = (limit > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (embed_u32)limit;
    }

    embed_u32 flight = tcp_out_from(io->vars.snd_nxt, io->vars.snd_una);
    embed_u32 edge = tcp_out_from(io->vars.snd_una + io->vars.snd_wnd, io->vars.snd_nxt);
    embed_u32 u = (edge < 0x80000000u) ? edge : 0u; // SND.NXT past the offered window leaves none
    if (cwnd > flight)
    {
        embed_u32 room = cwnd - flight;
        if (room < u)
        {
            u = room;
        }
    }
    else
    {
        u = 0u;
    }
#if IDEMIP_ENABLE_TCP_RACK
    if (tcp_out_rack_full(io))
    {
        u = 0u; // no slot of the RFC 8985 table can hold the time of a new segment
    }
#endif
    io->res.usable = u;

    embed_u32 d = io->send_args.queued;
    embed_u32 m = (d < u) ? d : u; // min(D,U)
    // The bracketed condition of rules (2) and (3), which RFC 9293 sec 3.8.6.2.1 says "is imposed by the Nagle
    // algorithm". sec 3.7.4 (MUST-17) requires a way to turn that algorithm off.
    embed_bool nagle_ok = (io->send_args.nodelay || flight == 0u) ? EMBED_TRUE : EMBED_FALSE;

    // (1) "if a maximum-sized segment can be sent, i.e., if: min(D,U) >= Eff.snd.MSS". RFC 9293 sec 3.9.1.2 has the
    // same as SHLD-28. D counts the octets of each SEND, so the pushes between them make no short segment (SHLD-27).
    if (m >= io->send_args.eff_snd_mss)
    {
        io->res.send_now = EMBED_TRUE;
    }
    // (2) "or if the data is pushed and all queued data can be sent now, i.e., if:
    // [SND.NXT = SND.UNA and] PUSHed and D <= U"
    else if (nagle_ok && io->send_args.push && d != 0u && d <= u)
    {
        io->res.send_now = EMBED_TRUE;
    }
    // (3) "or if at least a fraction Fs of the maximum window can be sent, i.e., if:
    // [SND.NXT = SND.UNA and] min(D,U) >= Fs * Max(SND.WND)", Fs being "a fraction whose recommended
    // value is 1/2".
    else if (nagle_ok && m != 0u && m >= (io->ctl.max_snd_wnd >> IDEMIP_TCP_SWS_FS_SHIFT))
    {
        io->res.send_now = EMBED_TRUE;
    }
    // (4) "or if the override timeout occurs."
    else if (io->send_args.force && m != 0u)
    {
        io->res.send_now = EMBED_TRUE;
    }

    if (io->res.send_now)
    {
        io->res.send_len = (m > io->send_args.eff_snd_mss) ? io->send_args.eff_snd_mss : m;
        // Not measured: min(D,U) is nonzero on every rule that set the decision above. (1) needs it
        // at Eff.snd.MSS, which the entry refuses at zero; (3) and (4) test it against zero
        // themselves; and (2) needs D nonzero with D <= U, which puts U there too. The test is
        // written because sec 3.8.6.2.1 decides whether to send before it decides how much, and a
        // decision to send nothing is not one the caller should be handed.
        if (io->res.send_len == 0u) // GCOVR_EXCL_BR_LINE
        {
            io->res.send_now = EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        else
        {
            // The stamp sec 4.1's idle interval is measured from. Zero names the connection that has
            // never sent, so a now_ms of zero takes the next millisecond.
            io->ctl.last_send_ms = stamp;
            // RFC 9293 sec 3.10.7.4 puts ACK on each segment of a synchronized connection, so the data
            // carries the acknowledgment.
            tcp_out_ack_sent(io);
        }
    }
}

// RFC 9293 sec 3.10.7.4 first: "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>". The same three fields are RFC
// 5961 sec 3.2's and sec 4.2's challenge ACK, which tcp_in asks for.
void idemip_tcp_out_ack(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->reply, EMBED_SIZEOF(io->reply));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->reply.seq = io->vars.snd_nxt;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (embed_u16)(IDEMIP_TCP_ACK | tcp_out_echo(io));
    tcp_out_ack_sent(io);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.5.2: "If the incoming segment has the ACK bit set, the reset takes its sequence
// number from the ACK field of the segment; otherwise, the reset has sequence number zero and the ACK
// field is set to the sum of the sequence number and segment length of the incoming segment."
void idemip_tcp_out_rst(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->reply, EMBED_SIZEOF(io->reply));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    if ((io->seg_args.flags & IDEMIP_TCP_ACK) != 0u)
    {
        io->reply.seq = io->seg_args.ack;
        io->reply.flags = (embed_u16)IDEMIP_TCP_RST;
    }
    else
    {
        io->reply.seq = 0u;
        io->reply.ack = io->seg_args.seq + io->seg_args.len;
        io->reply.flags = (embed_u16)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK);
    }
    io->status = IDEMIP_OK;
}

// RFC 6298 sec 2. The first measurement takes (2.2), every later one (2.3), and both end with
// "RTO <- SRTT + max (G, K*RTTVAR)". alpha is 1/8, beta is 1/4 and K is 4, so each is a shift.
// A connection that has taken no measurement carries SRTT of zero, which (2.1) leaves at RTO of one
// second.
// RFC 6298 sec 1: "a TCP MUST NOT be more aggressive than the following algorithms allow."
// RFC 6298 sec 2: "updating RTTVAR and SRTT MUST be computed in the above order."
// RFC 6298 sec 2: "The above SHOULD be computed using alpha=1/8 and beta=1/4".
// RFC 6298 sec 2: "After the computation, a host MUST update RTO <- SRTT + max (G, K*RTTVAR)".
void idemip_tcp_out_rtt(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.sample_ms == 0u)
    {
        return;
    }
    // RFC 6298 sec 3: "TCP MUST use Karn's algorithm [KP87] for taking RTT samples." It says that "RTT samples MUST NOT
    // be made using segments that were retransmitted". A nonzero backoff is the retransmission
    // that made this ACK ambiguous; rtx_stop and rtx_restart clear it, so the next sample is taken. RFC 9293 sec 3.8.1
    // has the algorithm as MUST-18. The Timestamps option "removes the ambiguity", so its sample is always good.
    if (io->ctl.backoff != 0u && !io->timer_args.stamped)
    {
        io->status = IDEMIP_OK;
        return;
    }
    embed_u32 r = io->timer_args.sample_ms;
    if (io->ctl.srtt == 0u)
    {
        // (2.2) "SRTT <- R, RTTVAR <- R/2"
        io->ctl.srtt = r;
        io->ctl.rttvar = r >> 1;
    }
    else
    {
        // (2.3) "RTTVAR <- (1 - beta) * RTTVAR + beta * |SRTT - R'|" then
        // "SRTT <- (1 - alpha) * SRTT + alpha * R'", in that order.
        embed_u32 diff = (io->ctl.srtt > r) ? (io->ctl.srtt - r) : (r - io->ctl.srtt);
        io->ctl.rttvar =
            io->ctl.rttvar - (io->ctl.rttvar >> IDEMIP_TCP_RTO_BETA_SHIFT) + (diff >> IDEMIP_TCP_RTO_BETA_SHIFT);
        io->ctl.srtt = io->ctl.srtt - (io->ctl.srtt >> IDEMIP_TCP_RTO_ALPHA_SHIFT) + (r >> IDEMIP_TCP_RTO_ALPHA_SHIFT);
    }
    embed_u32 k = io->ctl.rttvar << IDEMIP_TCP_RTO_K_SHIFT;
    if (k < (embed_u32)IDEMIP_TCP_RTO_G_MS)
    {
        k = (embed_u32)IDEMIP_TCP_RTO_G_MS; // sec 4: "the variance term MUST be rounded to G seconds"
    }
    io->ctl.rto = tcp_out_rto_bound(io->ctl.srtt + k);
    io->status = IDEMIP_OK;
}

// RFC 6298 (5.1): "Every time a packet containing data is sent (including a retransmission), if the
// timer is not running, start it running so that it will expire after RTO seconds."
// RFC 6298 sec 5: "An implementation MUST manage the retransmission timer(s) in such a way that a segment is never
// retransmitted too early, i.e., less than one RTO after the previous transmission of that segment."
void idemip_tcp_out_rtx_arm(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    if (io->ctl.rto == 0u)
    {
        io->ctl.rto = (embed_u32)IDEMIP_TCP_RTO_INIT_MS; // (2.1) until a measurement has been made
    }
    // (5.7) "If the timer expires awaiting the ACK of a SYN segment and the TCP implementation is
    // using an RTO less than 3 seconds, the RTO MUST be re-initialized to 3 seconds when data
    // transmission begins (i.e., after the three-way handshake completes)." rtx_expire marks the SYN
    // timeout; this is the first arm past the handshake, so the floor lands here and the mark clears.
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SYN_RTX) != 0u && io->state != IDEMIP_TCP_STATE_SYN_SENT &&
        io->state != IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        if (io->ctl.rto < (embed_u32)IDEMIP_TCP_RTO_SYN_FLOOR_MS)
        {
            io->ctl.rto = (embed_u32)IDEMIP_TCP_RTO_SYN_FLOOR_MS;
        }
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_SYN_RTX;
    }
    // The persist timer sends the octet of a zero-window probe again, so that octet does not start this timer.
    embed_bool idle = (io->ctl.rtx_deadline == TCP_OUT_RTX_OFF && !tcp_out_probing(io)) ? EMBED_TRUE : EMBED_FALSE;
#if IDEMIP_ENABLE_TCP_RACK
    // RFC 8985 sec 8: the RACK reordering timer, the TLP PTO and the RTO "are mutually exclusive". A
    // pending RACK timer stands in for the RTO, and each path that stops it sets the RTO.
    idle = (idle && io->ctl.rack_timer == (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE) ? EMBED_TRUE : EMBED_FALSE;
#endif
    if (idle)
    {
        io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
    }
    io->status = IDEMIP_OK;
}

// RFC 6298 (5.2): "When all outstanding data has been acknowledged, turn off the retransmission
// timer."
void idemip_tcp_out_rtx_stop(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->ctl.rtx_deadline = TCP_OUT_RTX_OFF;
    // Explicit cast narrows the mask result, which keeps the other bits.
    io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_ECN_HOLD);
    io->ctl.nrtx = 0u;
    io->ctl.backoff = 0u;
#if IDEMIP_ENABLE_TCP_RACK
    // With no data outstanding, no segment waits for the RACK reordering timer or a loss probe.
    io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE;
    io->ctl.rack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
#endif
    io->status = IDEMIP_OK;
}

// RFC 6298 (5.3): "When an ACK is received that acknowledges new data, restart the retransmission
// timer so that it will expire after RTO seconds (for the current value of RTO)." The segment at the
// front of the queue is a different one now, so the retransmissions counted against it start over.
void idemip_tcp_out_rtx_restart(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    if (io->ctl.rto == 0u)
    {
        io->ctl.rto = (embed_u32)IDEMIP_TCP_RTO_INIT_MS;
    }
    io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
    io->ctl.nrtx = 0u;
    io->ctl.backoff = 0u; // sec 3, the transmission that ends the ambiguity Karn's algorithm names
    io->status = IDEMIP_OK;
}

// RFC 9438 sec 4.6: "The parameter β__cubic_ SHOULD be set to 0.7", as 7 tenths. sec 4.3 gives
// α__cubic_ as 3 * (1 - β__cubic_) / (1 + β__cubic_), 9/17 at that β, and "the sender SHOULD set
// α__cubic_ to 1" once W_est reaches cwnd_prior. sec 5.1: "_C_ SHOULD be set to 0.4", so K^3 is the
// octets below W_max times 10^9 / (0.4 * SMSS) in cubic milliseconds.
#if IDEMIP_ENABLE_TCP_CUBIC
#define TCP_OUT_CUBIC_BETA 7u
#define TCP_OUT_CUBIC_TENTHS 10u
#define TCP_OUT_CUBIC_ALPHA 9u
#define TCP_OUT_CUBIC_ALPHA_ONE 17u
#define TCP_OUT_CUBIC_K_CUBE 2500000000u
#define TCP_OUT_CUBIC_OFFSET_MAX 2000000u
#endif

// RFC 5681 sec 3.1 equation (4), "ssthresh = max (FlightSize / 2, 2*SMSS)", at each congestion event.
// With IDEMIP_ENABLE_TCP_CUBIC, RFC 9438 sec 4.6 takes its place: ssthresh is FlightSize times
// β__cubic_, with "ssthresh >= 2 SMSS". It keeps cwnd as cwnd_prior and as W_max, which sec 4.7's fast
// convergence lowers to cwnd * (1 + β__cubic_) / 2 where cwnd is below W_max, and it ends the
// congestion avoidance stage. The return is the reduced window before the floor of 2*SMSS.
//
// RFC 5681 sec 3.1: "but ssthresh MUST be reduced in response to congestion."
// RFC 9438 sec 4.6: "the sender MUST reduce _cwnd_ and _ssthresh_ immediately upon entering loss recovery".
static embed_u32 tcp_out_cc_cut(TcpOutIo *io)
{
    const embed_u32 flight = io->timer_args.flight;
#if IDEMIP_ENABLE_TCP_CUBIC
    // The whole tenths first, and then the tenths of the remainder, so no product passes 32 bits.
    const embed_u32 cut = ((flight / TCP_OUT_CUBIC_TENTHS) * TCP_OUT_CUBIC_BETA) +
                          (((flight % TCP_OUT_CUBIC_TENTHS) * TCP_OUT_CUBIC_BETA) / TCP_OUT_CUBIC_TENTHS);
    const embed_u32 cwnd = io->ctl.cwnd;
    embed_u32 w_max = cwnd;
    if (IDEMIP_TCP_CUBIC_FAST_CONVERGENCE != 0u && cwnd < io->ctl.cubic_w_max)
    {
        const embed_u32 twentieths = 2u * TCP_OUT_CUBIC_TENTHS;
        const embed_u32 kept = TCP_OUT_CUBIC_TENTHS + TCP_OUT_CUBIC_BETA;
        w_max = ((cwnd / twentieths) * kept) + (((cwnd % twentieths) * kept) / twentieths);
    }
    io->ctl.cubic_w_max = w_max;
    io->ctl.cubic_cwnd_prior = cwnd;
    io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_CUBIC_EPOCH;
#else
    const embed_u32 cut = flight >> 1;
#endif
#if IDEMIP_ENABLE_TCP_HYSTART
    // RFC 9406 sec 4.2: "If loss or Explicit Congestion Notification (ECN) marking is observed at any
    // time during standard slow start or CSS, enter congestion avoidance by setting the ssthresh to the
    // current cwnd." The response of the event then sets ssthresh in place of that cwnd.
    io->ctl.hystart_phase = (embed_u8)IDEMIP_TCP_HYSTART_OFF;
#endif
    const embed_u32 two_segments = io->timer_args.smss << 1;
    io->ctl.ssthresh = (cut > two_segments) ? cut : two_segments;
    return cut;
}

// The start of a recovery that an ACK or the reordering timer found.
//
// RFC 5681 sec 3.2: "When [RFC3042] is in use, additional data sent in limited transmit MUST NOT be included in this
// calculation."
static void tcp_out_cc_lost(TcpOutIo *io)
{
    const embed_u32 flight = io->timer_args.flight;
    if ((io->ctl.tx & IDEMIP_TCP_TX_SIGN) != 0u)
    {
        io->timer_args.flight = flight - (io->vars.snd_nxt - io->ctl.sign_nxt);
    }
    (void)tcp_out_cc_cut(io);
    io->timer_args.flight = flight;
}

#if IDEMIP_ENABLE_TCP_CUBIC
// The cube of a time of @p time_ms milliseconds, TCP_OUT_CUBIC_OFFSET_MAX at most. The return is the cube over
// TCP_OUT_CUBIC_K_CUBE, and @p rest is the remainder. The cube is at most 8 * 10^18, so the two have 32 bits.
static embed_u32 tcp_out_cube(embed_u32 time_ms, embed_u32 *rest)
{
    embed_u32 odd = 0u;
    const embed_u32 square =
        idemip_scale(time_ms, time_ms, 1000u, &odd); // the square over 1000, and what is left of it
    embed_u32 left = (odd * time_ms) / 1000u;
    const embed_u32 whole = idemip_scale(square, time_ms, TCP_OUT_CUBIC_K_CUBE / 1000u, &left);
    *rest = (left * 1000u) + ((odd * time_ms) % 1000u);
    return whole;
}

// The most milliseconds t with C * SMSS * t^3 at @p below or less, one bit at a time from the top. C is 0.4, so that is
// t^3 * SMSS over TCP_OUT_CUBIC_K_CUBE, rounded up.
// RFC 9438 sec 5.1: "Therefore, _C_ SHOULD be set to 0.4."
// RFC 9438 sec 5.1: "it is NOT RECOMMENDED to set _C_ to a very low value like 0.04".
static embed_u32 tcp_out_cubic_k(embed_u32 below, embed_u32 smss)
{
    embed_u32 root = 0u;
    for (embed_u32 bit = 1u << 20; bit != 0u; bit >>= 1)
    {
        const embed_u32 next = root | bit;
        if (next > TCP_OUT_CUBIC_OFFSET_MAX)
        {
            continue;
        }
        embed_u32 rest = 0u;
        const embed_u32 whole = tcp_out_cube(next, &rest);
        embed_u32 part = 0u;
        const embed_u32 more = idemip_scale(rest, smss, TCP_OUT_CUBIC_K_CUBE, &part);
        embed_u32 none = 0u;
        const embed_u32 term =
            idemip_sum(idemip_scale(whole, smss, 1u, &none), idemip_sum(more, (part != 0u) ? 1u : 0u));
        root = (term <= below) ? next : root;
    }
    return root;
}

// How far W_cubic(t) is above @p base at @p elapsed milliseconds, in octets, and 0 where it is not above it.
//
// RFC 9438 sec 4.2 Figure 1 has W_cubic(t) = C * (t - K)^3 + W_max. The cube in milliseconds over 10^6, times 4 * SMSS
// over 10^4, is the term. An offset from K past TCP_OUT_CUBIC_OFFSET_MAX gives a term past any window. The sum of W_max
// and the term can pass 32 bits, so no value here is that sum.
static embed_u32 tcp_out_cubic_past(const TcpOutIo *io, embed_u32 elapsed, embed_u32 base)
{
    const embed_u32 k_ms = io->ctl.cubic_k_ms;
    const embed_u32 w_max = io->ctl.cubic_w_max;
    const embed_u32 offset = (elapsed > k_ms) ? (elapsed - k_ms) : (k_ms - elapsed);
    embed_u32 term = 0xFFFFFFFFu;
    if (offset < TCP_OUT_CUBIC_OFFSET_MAX)
    {
        embed_u32 rest = 0u;
        embed_u32 none = 0u;
        const embed_u32 whole = idemip_scale(tcp_out_cube(offset, &rest), io->timer_args.smss, 1u, &none);
        // The remainder over 10^6 is below 2500, and SMSS has 16 bits.
        term = idemip_sum(whole, ((rest / 1000000u) * io->timer_args.smss) / 2500u);
    }
    if (elapsed < k_ms)
    {
        // K is the cube root of (W_max - cwnd_epoch) / C rounded down, so below K the term stays at or below
        // W_max - cwnd_epoch, and the difference is cwnd_epoch or more.
        const embed_u32 w_cubic = w_max - term;
        return (w_cubic > base) ? (w_cubic - base) : 0u;
    }
    if (term == 0xFFFFFFFFu)
    {
        return term; // the term does not fit, so it is past any window
    }
    if (w_max >= base)
    {
        return idemip_sum(w_max - base, term);
    }
    return (term > (base - w_max)) ? (term - (base - w_max)) : 0u;
}

// The start of a congestion avoidance stage at @p now. sec 4.3: "_W_est_ is set equal to _cwnd_epoch_ at
// the start of the congestion avoidance stage." sec 4.8 and sec 4.10 take W_max as that cwnd, with K
// at 0, where no congestion event set it, and sec 4.10 sets cwnd_prior too where none did. Else Figure
// 2 gives K as the cube root of (W_max - cwnd_epoch) / C.
// RFC 9438 sec 4.8: "_W_est_ SHOULD be set to the congestion window size at the beginning of the current congestion
// avoidance stage."
static void tcp_out_cubic_epoch(TcpOutIo *io, embed_u32 now)
{
    const embed_u32 cwnd = io->ctl.cwnd;
    io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_CUBIC_EPOCH;
    io->ctl.cubic_epoch_ms = now;
    io->ctl.cubic_w_est = cwnd;
    io->ctl.cubic_est_rem = 0u;
    io->ctl.cubic_cwnd_rem = 0u;
    if (io->ctl.cubic_cwnd_prior == 0u)
    {
        io->ctl.cubic_cwnd_prior = cwnd;
    }
    if (io->ctl.cubic_w_max == 0u)
    {
        io->ctl.cubic_w_max = cwnd;
    }
    io->ctl.cubic_k_ms = 0u;
    if (io->ctl.cubic_w_max > cwnd)
    {
        io->ctl.cubic_k_ms = tcp_out_cubic_k(io->ctl.cubic_w_max - cwnd, io->timer_args.smss);
    }
}

// RFC 9438 congestion avoidance on an ACK of @p acked new octets. sec 5.8: "CUBIC does not increase its
// congestion window if a flow is application limited", and sec 4.2: "The elapsed time _t_ in Figure 1
// MUST NOT include periods during which _cwnd_ has not been updated due to application-limited
// behavior". A flow that left SMSS or more of cwnd unused before the ACK is application limited, and
// t_epoch moves forward past the time since the last update.
//
// sec 4.3 grows W_est by Figure 4, α__cubic_ times segments_acked over cwnd, in octets: α times the
// octets acknowledged times SMSS over cwnd. "If so, CUBIC is in the Reno-friendly region and
// _cwnd_ SHOULD be set to _W_est_ at each reception of a new ACK." Else sec 4.4 and sec 4.5 add (target
// - cwnd) / cwnd for each segment acknowledged, where target is W_cubic(t + RTT) held between cwnd and
// 1.5 * cwnd. cc_ack calls this only with cwnd above ssthresh, so cwnd is not zero. SMSS fits the 16
// bits of the MSS Option.
// RFC 9438 sec 4.4: "In this region, _cwnd_ MUST be incremented by" (target - cwnd) / cwnd.
// RFC 9438 sec 4.5: "In this region, _cwnd_ MUST be incremented by" (target - cwnd) / cwnd.
// RFC 9438 sec 4.3: "the sender SHOULD set α__cubic_ to 1".
static void tcp_out_cubic_ack(TcpOutIo *io, embed_u32 acked)
{
    const embed_u32 now = io->timer_args.now_ms;
    const embed_u32 smss = io->timer_args.smss;
    const embed_u32 cwnd = io->ctl.cwnd;
    const embed_bool limited = (embed_bool)(smss <= cwnd && io->timer_args.flight <= (cwnd - smss));
    if ((io->ctl.flags & IDEMIP_TCP_CTL_CUBIC_EPOCH) == 0u)
    {
        if (limited)
        {
            return;
        }
        tcp_out_cubic_epoch(io, now);
    }
    else if (limited)
    {
        io->ctl.cubic_epoch_ms += now - io->ctl.cubic_last_ms;
        io->ctl.cubic_last_ms = now;
        return;
    }
    io->ctl.cubic_last_ms = now;
    // The gain is alpha * SMSS * acked / cwnd, and alpha is 9 or 17 of 17. The product over cwnd comes first, as a
    // quotient and a remainder. Each of them then takes alpha, and what one division leaves goes into the next.
    const embed_u32 alpha =
        (io->ctl.cubic_w_est >= io->ctl.cubic_cwnd_prior) ? TCP_OUT_CUBIC_ALPHA_ONE : TCP_OUT_CUBIC_ALPHA;
    embed_u32 rest = 0u;
    const embed_u32 gain = idemip_scale(smss, acked, cwnd, &rest);
    embed_u32 left = 0u;
    embed_u32 w_est = idemip_sum(io->ctl.cubic_w_est, idemip_scale(gain, alpha, TCP_OUT_CUBIC_ALPHA_ONE, &left));
    embed_u32 carried = 0u;
    const embed_u32 of_quotient = idemip_scale(left, cwnd, TCP_OUT_CUBIC_ALPHA_ONE, &carried);
    const embed_u32 of_rest = idemip_scale(rest, alpha, TCP_OUT_CUBIC_ALPHA_ONE, &carried);
    // The two parts go over cwnd with the remainder of W_est, which can be past cwnd where the MTU came down.
    w_est = idemip_sum(w_est, idemip_scale(of_quotient, 1u, cwnd, &io->ctl.cubic_est_rem));
    w_est = idemip_sum(w_est, idemip_scale(of_rest, 1u, cwnd, &io->ctl.cubic_est_rem));
    io->ctl.cubic_w_est = w_est;
    const embed_u32 elapsed = now - io->ctl.cubic_epoch_ms;
    // W_est starts at a cwnd that is not zero, and it never falls.
    if (tcp_out_cubic_past(io, elapsed, io->ctl.cubic_w_est - 1u) == 0u)
    {
        if (io->ctl.cubic_w_est > cwnd)
        {
            io->ctl.cwnd = io->ctl.cubic_w_est;
        }
        io->ctl.cubic_cwnd_rem = 0u;
        return;
    }
    // The target less cwnd, which the two bounds of the target hold from 0 to half of cwnd.
    const embed_u32 half = cwnd >> 1;
    const embed_u32 past = tcp_out_cubic_past(io, idemip_sum(elapsed, io->ctl.srtt), cwnd);
    const embed_u32 step = idemip_scale((past < half) ? past : half, acked, cwnd, &io->ctl.cubic_cwnd_rem);
    io->ctl.cwnd = idemip_sum(cwnd, step);
}
#endif

// RFC 6298 (5.5) "The host MUST set RTO <- RTO * 2 ('back off the timer'). The maximum value
// discussed in (2.5) above may be used to provide an upper bound to this doubling operation." and
// (5.6) "Start the retransmission timer, such that it expires after RTO seconds (for the value of RTO
// after the doubling operation outlined in 5.5)."
//
// RFC 5681 sec 3.1 answers the same timeout: "ssthresh = max (FlightSize / 2, 2*SMSS)" unless "the
// given segment has already been retransmitted by way of the retransmission timer at least once", in
// which case "the value of ssthresh is held constant"; and "upon a timeout ... cwnd MUST be set to no
// more than the loss window, LW, which equals 1 full-sized segment".
// The doubling of the RTO is the exponential backoff of RFC 9293 MUST-19.
// RFC 2018 sec 5.1: "when a retransmit timeout occurs the data sender MUST ignore prior SACK information in determining
// which data to retransmit."
// RFC 4821 sec 7.1: "if an "implicit probe" is lost, it MUST NOT be treated as a probe failure as a true probe would
// be."
// RFC 6675 sec 5.1: "Additionally, a TCP sender MUST"
// RFC 6675 sec 5.1: "the new value of RecoveryPoint MUST be preserved"
// RFC 6675 sec 5.1: "the loss recovery algorithm outlined in this document MUST be terminated."
void idemip_tcp_out_rtx_expire(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.r1 = EMBED_FALSE;
    io->res.r2 = EMBED_FALSE;
    io->res.loss.rack = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    if (!io->timer_args.resent)
    {
        (void)tcp_out_cc_cut(io);
    }
#if IDEMIP_ENABLE_TCP_CUBIC
    // RFC 9438 sec 4.8: "During the first congestion avoidance stage after a timeout, CUBIC increases its
    // congestion window size using Figure 1, where _t_ is the elapsed time since the beginning of the
    // current congestion avoidance stage, _K_ is set to 0, and _W_max_ is set to the congestion window
    // size at the beginning of the current congestion avoidance stage."
    io->ctl.cubic_w_max = 0u;
    io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_CUBIC_EPOCH;
#endif
    io->ctl.cwnd = io->timer_args.smss;
    io->ctl.bytes_acked = 0u;
    io->ctl.dupacks = 0u;
    // RFC 6582 sec 3.2 step 4: "After a retransmit timeout, record the highest sequence number
    // transmitted in the variable recover, and exit the fast recovery procedure if applicable."
    // RFC 6675 sec 5.1 sets the same RecoveryPoint: "If an RTO occurs during loss recovery as specified
    // in this document, RecoveryPoint MUST be set to HighData." Its "a TCP sender SHOULD expunge the SACK
    // information gathered from a receiver upon a retransmission timeout (RTO)" empties the scoreboard.
    io->ctl.recover = io->vars.snd_nxt - 1u;
    io->ctl.flags = (embed_u16)((io->ctl.flags | IDEMIP_TCP_CTL_RECOVER_SET) &
                                ~(IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RESCUE_SET));
    io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_KEPT);
    io->ctl.sacked_count = 0u;
#if IDEMIP_ENABLE_TCP_RACK
    tcp_out_rack_rto(io);
#endif
    tcp_out_cwr_owed(io);
    if (io->ctl.rto == 0u)
    {
        io->ctl.rto = (embed_u32)IDEMIP_TCP_RTO_INIT_MS;
    }
    io->ctl.rto = tcp_out_rto_bound(io->ctl.rto << 1);
    io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
    // The precondition of RFC 6298 (5.7), "the timer expires awaiting the ACK of a SYN segment", which rtx_arm
    // reads once the handshake has completed.
    if (io->state == IDEMIP_TCP_STATE_SYN_SENT || io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_SYN_RTX;
    }
    if (io->ctl.nrtx < 0xFFu)
    {
        io->ctl.nrtx++;
    }
    if (io->ctl.backoff < 0xFFu)
    {
        io->ctl.backoff++;
    }
    tcp_out_pmtu_lost(io, EMBED_TRUE, EMBED_TRUE);
    // SND.WND has no part in this entry: a sender "SHOULD retransmit normally the old unacknowledged data" of a window
    // that shrinks (RFC 9293 sec 3.8.6 SHLD-16).
    //
    // RFC 9293 sec 3.8.3 (b), with R1 as a count of retransmissions. The procedure "MUST be used to handle excessive
    // retransmissions of data segments (MUST-20)", and a SYN comes through here too (MUST-22). RFC 4821 sec 7.7 takes
    // the same threshold: "For TCP, this occurs when the R1 timeout threshold described by [RFC1122] expires."
    if (io->ctl.nrtx >= (embed_u8)IDEMIP_TCP_R1)
    {
        io->res.r1 = EMBED_TRUE;
        if (io->ctl.eff_pmtu != 0u)
        {
            const embed_u16 before = io->ctl.eff_pmtu;
            tcp_out_pmtu_black_hole(io);
            tcp_out_pmtu_found(io, before);
        }
    }
    // RFC 9293 sec 3.8.3 (c): "When the number of transmissions of the same segment reaches a
    // threshold R2 greater than R1, close the connection." Clause (a) lets R2 be "a count of
    // retransmissions", which nrtx is, and clause (d)'s "infinity" is a threshold of zero. sec 3.8.3
    // separates the two: "the values of R1 and R2 may be different for SYN and data segments".
    embed_u8 r2 = (io->state == IDEMIP_TCP_STATE_SYN_SENT || io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
                      ? io->ctl.r2_syn
                      : io->ctl.r2;
    if (r2 != 0u && io->ctl.nrtx >= r2)
    {
        io->res.r2 = EMBED_TRUE;
    }
    io->status = IDEMIP_OK;
}

#if IDEMIP_ENABLE_TCP_HYSTART
// RFC 9406 sec 4.2: "HyStart++ measures rounds using sequence numbers", and "At the start of each round
// during standard slow start [RFC5681] and CSS, initialize the variables used to compute the last
// round's and current round's minimum RTT".
static void tcp_out_hystart_round(TcpOutIo *io)
{
    io->ctl.hystart_window_end = io->vars.snd_nxt;
    io->ctl.hystart_last_min_ms = io->ctl.hystart_cur_min_ms;
    io->ctl.hystart_cur_min_ms = IDEMIP_TCP_HYSTART_INFINITY;
    io->ctl.hystart_samples = 0u;
}

// RFC 9406 sec 4.2 on an ACK of @p acked new octets in the first slow start. The ACK that acknowledges
// windowEnd starts the next round, and after CSS_ROUNDS rounds of CSS "enter congestion avoidance by
// setting the ssthresh to the current cwnd". Else "cwnd = cwnd + min(N, L * SMSS)" in standard slow
// start, and that increase divided by CSS_GROWTH_DIVISOR in CSS.
//
// currRTT is the RTT of @ref TcpOutTimerArgs::sample_ms, and an ACK with no sample counts none. Once
// the round has N_RTT_SAMPLE samples, a currentRoundMinRTT of lastRoundMinRTT + RttThresh or more
// starts CSS, and in CSS "if (currentRoundMinRTT < cssBaselineMinRtt)" slow start resumes. A sample
// sets currentRoundMinRTT below infinity, so only lastRoundMinRTT needs the infinity check.
//
// RFC 9406 sec 4.3: "While all TCP implementations are REQUIRED to take at least one RTT sample each round,
// implementations of HyStart++ are RECOMMENDED to take at least N_RTT_SAMPLE RTT samples."
static void tcp_out_hystart_ack(TcpOutIo *io, embed_u32 acked)
{
    if ((embed_i32)(io->vars.snd_una - io->ctl.hystart_window_end) >= 0)
    {
        if (io->ctl.hystart_phase == (embed_u8)IDEMIP_TCP_HYSTART_CSS)
        {
            io->ctl.hystart_css_rounds++;
            if (io->ctl.hystart_css_rounds >= (embed_u8)IDEMIP_TCP_HYSTART_CSS_ROUNDS)
            {
                io->ctl.ssthresh = io->ctl.cwnd;
                io->ctl.hystart_phase = (embed_u8)IDEMIP_TCP_HYSTART_OFF;
                return;
            }
        }
        tcp_out_hystart_round(io);
    }
    // RFC 9406 sec 4.3: "A paced TCP implementation SHOULD use L = infinity." Zero is that infinity, with no limit.
#if IDEMIP_TCP_HYSTART_L == 0u
    embed_u32 step = acked;
#else
    const embed_u64 limit = (embed_u64)IDEMIP_TCP_HYSTART_L * (embed_u64)io->timer_args.smss;
    // Explicit cast narrows the smaller of N and L * SMSS, which N bounds to 32 bits.
    embed_u32 step = ((embed_u64)acked < limit) ? acked : (embed_u32)limit;
#endif
    if (io->ctl.hystart_phase == (embed_u8)IDEMIP_TCP_HYSTART_CSS)
    {
        step /= (embed_u32)IDEMIP_TCP_HYSTART_CSS_GROWTH_DIVISOR;
    }
    io->ctl.cwnd += step;
    const embed_u32 rtt = io->timer_args.sample_ms;
    if (rtt == 0u)
    {
        return;
    }
    io->ctl.hystart_cur_min_ms = (rtt < io->ctl.hystart_cur_min_ms) ? rtt : io->ctl.hystart_cur_min_ms;
    if (io->ctl.hystart_samples < (embed_u8)IDEMIP_TCP_HYSTART_N_RTT_SAMPLE)
    {
        io->ctl.hystart_samples++;
    }
    if (io->ctl.hystart_samples < (embed_u8)IDEMIP_TCP_HYSTART_N_RTT_SAMPLE)
    {
        return;
    }
    const embed_u32 current = io->ctl.hystart_cur_min_ms;
    if (io->ctl.hystart_phase == (embed_u8)IDEMIP_TCP_HYSTART_CSS)
    {
        if (current < io->ctl.hystart_css_base_ms)
        {
            io->ctl.hystart_css_base_ms = IDEMIP_TCP_HYSTART_INFINITY;
            io->ctl.hystart_phase = (embed_u8)IDEMIP_TCP_HYSTART_SLOW;
        }
        return;
    }
    const embed_u32 last = io->ctl.hystart_last_min_ms;
    if (last == IDEMIP_TCP_HYSTART_INFINITY)
    {
        return;
    }
    // RFC 9406 sec 4.2: a part of the smallest round-trip time of the last round, between the two bounds.
    embed_u32 thresh = last / (embed_u32)IDEMIP_TCP_HYSTART_MIN_RTT_DIVISOR;
    thresh = (thresh > (embed_u32)IDEMIP_TCP_HYSTART_MAX_RTT_THRESH_MS)
                 ? (embed_u32)IDEMIP_TCP_HYSTART_MAX_RTT_THRESH_MS
                 : thresh;
    thresh = (thresh < (embed_u32)IDEMIP_TCP_HYSTART_MIN_RTT_THRESH_MS)
                 ? (embed_u32)IDEMIP_TCP_HYSTART_MIN_RTT_THRESH_MS
                 : thresh;
    if ((embed_u64)current >= ((embed_u64)last + (embed_u64)thresh))
    {
        io->ctl.hystart_css_base_ms = current;
        io->ctl.hystart_css_rounds = 0u;
        io->ctl.hystart_phase = (embed_u8)IDEMIP_TCP_HYSTART_CSS;
    }
}
#endif

// RFC 5681 sec 3.1, the congestion state a transfer starts in. "IW, the initial value of cwnd, MUST
// be set using the following guidelines as an upper bound", which tcp_out_iw applies, and "The
// initial value of ssthresh SHOULD be set arbitrarily high (e.g., to the size of the largest possible
// advertised window)", which puts the connection in slow start until the first loss.
//
// With IDEMIP_ENABLE_TCP_HYSTART, RFC 9406 sec 4.2 starts here: "lastRoundMinRTT and
// currentRoundMinRTT are initialized to infinity at the initialization time", and windowEnd is "a
// sequence number initialized to SND.NXT".
void idemip_tcp_out_cc_init(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    io->ctl.cwnd = tcp_out_iw(io->timer_args.smss);
    io->ctl.ssthresh = (embed_u32)IDEMIP_TCP_SSTHRESH_INIT;
    io->ctl.bytes_acked = 0u;
    io->ctl.dupacks = 0u;
    io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RECOVERY;
    io->ctl.last_send_ms = 0u;
#if IDEMIP_ENABLE_TCP_HYSTART
    io->ctl.hystart_phase = (embed_u8)IDEMIP_TCP_HYSTART_SLOW;
    io->ctl.hystart_cur_min_ms = IDEMIP_TCP_HYSTART_INFINITY;
    io->ctl.hystart_css_base_ms = IDEMIP_TCP_HYSTART_INFINITY;
    tcp_out_hystart_round(io);
#endif
    io->status = IDEMIP_OK;
}

// RFC 5681 sec 3.1. "The slow start algorithm is used when cwnd < ssthresh, while the congestion
// avoidance algorithm is used when cwnd > ssthresh. When cwnd and ssthresh are equal, the sender may
// use either slow start or congestion avoidance."
//
// Slow start takes equation (2), "cwnd += min (N, SMSS)", which sec 3.1 says "is part of Appropriate
// Byte Counting [RFC3465] and provides robustness against misbehaving receivers that may attempt to
// induce a sender to artificially inflate cwnd using a mechanism known as 'ACK Division'".
//
// Congestion avoidance takes RFC 3465 sec 2.1: "store the number of bytes that have been ACKed in a
// 'bytes_acked' variable in the TCP control block. When bytes_acked becomes greater than or equal to
// the value of the congestion window, bytes_acked is reduced by the value of cwnd. Next, cwnd is
// incremented by a full-sized segment (SMSS)."
//
// With IDEMIP_ENABLE_TCP_CUBIC, RFC 9438 sec 4.10 takes the equal case: "When _cwnd_ is no more than
// _ssthresh_, CUBIC MUST employ a slow start algorithm." Congestion avoidance is tcp_out_cubic_ack.
// With IDEMIP_ENABLE_TCP_HYSTART, slow start is tcp_out_hystart_ack until HyStart++ ends.
// Slow start and congestion avoidance are RFC 9293 MUST-19.
//
// RFC 5681 sec 3.1: "The slow start and congestion avoidance algorithms MUST be used by a TCP sender to control the
// amount of outstanding data being injected into the network."
// RFC 5681 sec 3.1: "SHOULD increment cwnd per equation (2) once per RTT"
// RFC 5681 sec 3.1: "MUST NOT increment cwnd by more than SMSS bytes"
// RFC 5681 sec 3.1: "The RECOMMENDED way to increase cwnd during congestion avoidance is to count the number of bytes
// that have been acknowledged by ACKs for new data."
// RFC 5681 sec 3.1: "during congestion avoidance, cwnd MUST NOT be increased by more than SMSS bytes per RTT."
// RFC 5681 sec 4.3: "congestion avoidance MUST be used to further increase cwnd."
//
// RFC 3465 sec 2.2: "a TCP sender SHOULD increase cwnd by the number of previously unacknowledged bytes ACKed by each
// incoming acknowledgment, provided the increase is not more than L bytes." RFC 3465 sec 2.3: "TCP stacks will see
// little performance change, ABC SHOULD be used." RFC 3465 sec 2.3: "In this situation, a TCP MUST use L=1*SMSS as" RFC
// 3465 sec 3.2: "ABC with L > 1*SMSS bytes is inappropriate for such slow start based loss recovery and MUST NOT be
// used." RFC 3465 sec 3.2: "this document mandates that L MUST NOT be > 1*SMSS bytes in any slow start-based loss
// recovery."
void idemip_tcp_out_cc_ack(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    // RFC 5681 sec 3.1: "As specified in [RFC3390], the SYN/ACK and the acknowledgment of the SYN/ACK
    // MUST NOT increase the size of the congestion window."
    if (io->state == IDEMIP_TCP_STATE_SYN_SENT || io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        return;
    }
    // RFC 6582 sec 3.2 step 3 sets cwnd on each ACK of new data in fast recovery, so the window does not
    // also grow by the octets of the ACK.
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        return;
    }
    embed_u32 n = io->timer_args.acked;
    if (n == 0u)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_CUBIC
    const embed_bool slow = (io->ctl.cwnd <= io->ctl.ssthresh) ? EMBED_TRUE : EMBED_FALSE;
#else
    const embed_bool slow = (io->ctl.cwnd < io->ctl.ssthresh) ? EMBED_TRUE : EMBED_FALSE;
#endif
    if (slow)
    {
#if IDEMIP_ENABLE_TCP_HYSTART
        if (io->ctl.hystart_phase != (embed_u8)IDEMIP_TCP_HYSTART_OFF)
        {
            tcp_out_hystart_ack(io, n);
            return;
        }
#endif
        embed_u32 step = (n < io->timer_args.smss) ? n : io->timer_args.smss;
        io->ctl.cwnd += step;
        return;
    }
#if IDEMIP_ENABLE_TCP_CUBIC
    tcp_out_cubic_ack(io, n);
#else
    io->ctl.bytes_acked += n;
    if (io->ctl.bytes_acked >= io->ctl.cwnd)
    {
        io->ctl.bytes_acked -= io->ctl.cwnd;
        io->ctl.cwnd += io->timer_args.smss;
    }
#endif
}

// --- RFC 6675 sec 4, the scoreboard functions -------------------------------

// The scoreboard as offsets above SND.UNA, in a copy on the stack. tcp_in keeps each range inside
// SND.UNA to SND.NXT. A range outside that names no octet that waits for an acknowledgment, so it does
// not count.
typedef struct
{
    embed_u32 lo[IDEMIP_TCP_SACK_RANGES];
    embed_u32 hi[IDEMIP_TCP_SACK_RANGES];
    embed_u32 flight; // SND.NXT - SND.UNA, the end of the space the scoreboard covers
    embed_u32 top;    // the octet after the highest SACKed octet, or zero with no range
    embed_u8 count;
} TcpOutBoard;

static void tcp_out_board_load(const TcpOutIo *io, TcpOutBoard *board)
{
    board->flight = io->vars.snd_nxt - io->vars.snd_una;
    board->top = 0u;
    board->count = 0u;
    const embed_u8 ranges = (io->ctl.sacked_count < (embed_u8)IDEMIP_TCP_SACK_RANGES)
                                ? io->ctl.sacked_count
                                : (embed_u8)IDEMIP_TCP_SACK_RANGES;
    for (embed_u8 i = 0u; i < ranges; i++)
    {
        const embed_u32 lo = io->ctl.sacked_left[i] - io->vars.snd_una;
        const embed_u32 hi = io->ctl.sacked_right[i] - io->vars.snd_una;
        if (lo < hi && hi <= board->flight)
        {
            board->lo[board->count] = lo;
            board->hi[board->count] = hi;
            board->count++;
            board->top = (hi > board->top) ? hi : board->top;
        }
    }
}

// The hole of unSACKed octets that starts at @p at. It ends at the lowest range at or above @p at, or
// at SND.NXT. *next is where the next hole starts: the end of that range, or SND.NXT.
static embed_u32 tcp_out_hole_end(const TcpOutBoard *board, embed_u32 at, embed_u32 *next)
{
    embed_u32 end = board->flight;
    *next = board->flight;
    for (embed_u8 i = 0u; i < board->count; i++)
    {
        if (board->lo[i] >= at && board->lo[i] < end)
        {
            end = board->lo[i];
            *next = board->hi[i];
        }
    }
    return end;
}

#if IDEMIP_ENABLE_TCP_PRR || IDEMIP_ENABLE_TCP_RACK
// The SACKed octets of the scoreboard. tcp_in keeps the ranges disjoint.
static embed_u32 tcp_out_board_sacked(const TcpOutBoard *board)
{
    embed_u32 sacked = 0u;
    for (embed_u8 i = 0u; i < board->count; i++)
    {
        sacked += board->hi[i] - board->lo[i];
    }
    return sacked;
}
#endif

// IsLost (), SetPipe (), NextSeg () and the rescue exist only without IDEMIP_ENABLE_TCP_RACK, because RACK takes their
// place.
#if !IDEMIP_ENABLE_TCP_RACK
// IsLost (SeqNum) for the unSACKed octet at offset @p at: "The routine returns true when either
// DupThresh discontiguous SACKed sequences have arrived above 'SeqNum' or more than (DupThresh - 1) *
// SMSS bytes with sequence numbers greater than 'SeqNum' have been SACKed." Each octet of one hole has
// the same ranges above it, so the answer holds for the whole hole.
static embed_bool tcp_out_lost(const TcpOutBoard *board, embed_u32 at, embed_u32 smss)
{
    embed_u32 ranges = 0u;
    embed_u32 octets = 0u;
    for (embed_u8 i = 0u; i < board->count; i++)
    {
        if (board->lo[i] > at)
        {
            ranges++;
            octets += board->hi[i] - board->lo[i];
        }
    }
    const embed_u64 limit = (embed_u64)(IDEMIP_TCP_DUPACK_THRESH - 1u) * (embed_u64)smss;
    return (ranges >= (embed_u32)IDEMIP_TCP_DUPACK_THRESH || (embed_u64)octets > limit) ? EMBED_TRUE : EMBED_FALSE;
}

// The offset of the octet after HighRxt. HighRxt has a value only in loss recovery. Step (3.1) sets it
// to HighACK outside loss recovery, and that offset is zero.
static embed_u32 tcp_out_rxt_end(const TcpOutIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u && (io->ctl.tx & IDEMIP_TCP_TX_KEPT) == 0u)
    {
        return 0u;
    }
    const embed_u32 end = io->ctl.high_rxt + 1u - io->vars.snd_una;
    return (end < 0x80000000u) ? end : 0u;
}

// SetPipe (): "After initializing pipe to zero, the following steps are taken for each octet 'S1' in
// the sequence space between HighACK and HighData that has not been SACKed: (a) If IsLost (S1) returns
// false: Pipe is incremented by 1 octet. ... (b) If S1 <= HighRxt: Pipe is incremented by 1 octet."
//
// RFC 6675 sec 4: "MUST set the "pipe" variable to an estimate of the number of octets that are currently in transit
// between the TCP sender and the TCP receiver."
static embed_u32 tcp_out_pipe(const TcpOutBoard *board, embed_u32 rxt_end, embed_u32 smss)
{
    embed_u32 pipe = 0u;
    embed_u32 at = 0u;
    while (at < board->flight)
    {
        embed_u32 next = 0u;
        const embed_u32 end = tcp_out_hole_end(board, at, &next);
        if (!tcp_out_lost(board, at, smss))
        {
            pipe += end - at;
        }
        if (rxt_end > at)
        {
            pipe += ((rxt_end < end) ? rxt_end : end) - at;
        }
        at = next;
    }
    return pipe;
}

// NextSeg () rules (1) and (3): the lowest unSACKed octet above HighRxt and below the highest SACKed
// octet, IsLost under rule (1) only. The segment stays inside its hole, so it carries no SACKed octet.
// (C.2): "HighRxt MUST be set to the highest sequence number of the retransmitted segment".
//
// RFC 6675 sec 4: "the sequence range of one segment of up to SMSS octets starting with S2 MUST be returned."
// RFC 6675 sec 4: "then one segment of up to SMSS octets starting with S3 SHOULD be returned."
// RFC 6675 sec 9: "Rule (3) of NextSeg() has been changed from MAY to SHOULD"
static embed_bool tcp_out_sack_hole(TcpOutIo *io, const TcpOutBoard *board, embed_u32 smss, embed_bool lost_only)
{
    const embed_u32 rxt_end = tcp_out_rxt_end(io);
    embed_u32 at = 0u;
    while (at < board->top)
    {
        embed_u32 next = 0u;
        const embed_u32 end = tcp_out_hole_end(board, at, &next);
        const embed_u32 from = (rxt_end > at) ? rxt_end : at;
        if (from < end && (!lost_only || tcp_out_lost(board, at, smss)))
        {
            const embed_u32 len = ((end - from) < smss) ? (end - from) : smss;
            io->res.seg.seq = io->vars.snd_una + from;
            io->res.seg.len = len;
            io->ctl.high_rxt = io->res.seg.seq + len - 1u;
            return EMBED_TRUE;
        }
        at = next;
    }
    return EMBED_FALSE;
}
#endif

// NextSeg () rule (2): "If no sequence number 'S2' per rule (1) exists but there exists available
// unsent data and the receiver's advertised window allows, the sequence range of one segment of up to
// SMSS octets of previously unsent data starting with sequence number HighData+1 MUST be returned."
static embed_bool tcp_out_sack_unsent(TcpOutIo *io, embed_u32 smss)
{
    const embed_u32 edge = tcp_out_from(io->vars.snd_una + io->vars.snd_wnd, io->vars.snd_nxt);
    embed_u32 len = (edge < 0x80000000u) ? edge : 0u; // SND.NXT past the offered window leaves none
    len = (io->send_args.queued < len) ? io->send_args.queued : len;
    len = (smss < len) ? smss : len;
#if IDEMIP_ENABLE_TCP_RACK
    if (tcp_out_rack_full(io))
    {
        len = 0u; // no slot of the RFC 8985 table can hold the time of a new segment
    }
#endif
    if (len == 0u)
    {
        return EMBED_FALSE;
    }
    io->res.seg.seq = io->vars.snd_nxt;
    io->res.seg.len = len;
    io->res.seg.fresh = EMBED_TRUE;
    return EMBED_TRUE;
}

#if !IDEMIP_ENABLE_TCP_RACK
// NextSeg () rule (4), the rescue: "If HighACK is greater than RescueRxt (or RescueRxt is undefined),
// then one segment of up to SMSS octets that MUST include the highest outstanding unSACKed sequence
// number SHOULD be returned, and RescueRxt set to RecoveryPoint. HighRxt MUST NOT be updated."
static void tcp_out_sack_rescue(TcpOutIo *io, const TcpOutBoard *board, embed_u32 smss)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RESCUE_SET) != 0u &&
        (embed_i32)(io->vars.snd_una - 1u - io->ctl.rescue_rxt) <= 0)
    {
        return;
    }
    embed_u32 from = 0u;
    embed_u32 last = 0u;
    embed_u32 at = 0u;
    while (at < board->flight)
    {
        embed_u32 next = 0u;
        const embed_u32 end = tcp_out_hole_end(board, at, &next);
        if (end > at)
        {
            from = at;
            last = end;
        }
        at = next;
    }
    if (last == 0u)
    {
        return; // no unSACKed octet is outstanding
    }
    const embed_u32 len = ((last - from) < smss) ? (last - from) : smss;
    io->res.seg.seq = io->vars.snd_una + last - len;
    io->res.seg.len = len;
    io->ctl.rescue_rxt = io->ctl.recover;
    io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RESCUE_SET;
}
#endif

#if !IDEMIP_ENABLE_TCP_RACK
// The offset of the octet after the highest hole that IsLost () marks, or 0 when it marks none. IsLost
// () counts the ranges above an octet, so a hole that it marks has each lower hole marked too.
static embed_u32 tcp_out_lost_end(const TcpOutBoard *board, embed_u32 smss)
{
    embed_u32 lost_end = 0u;
    embed_u32 at = 0u;
    while (at < board->top)
    {
        embed_u32 next = 0u;
        const embed_u32 end = tcp_out_hole_end(board, at, &next);
        if (end > at && tcp_out_lost(board, at, smss))
        {
            lost_end = end;
        }
        at = next;
    }
    return lost_end;
}
#endif

#if IDEMIP_ENABLE_TCP_PRR
// --- RFC 9937, Proportional Rate Reduction ----------------------------------

// RFC 9937 sec 6.2: "With SACK, DeliveredData can be computed precisely as the change in SND.UNA, plus
// the signed change in quantity of data marked SACKed in the scoreboard." This is that sum between the
// two states of the ACK record, floored at zero.
static embed_u32 tcp_out_prr_delta(const TcpOutIo *io)
{
    const embed_u64 gain = (embed_u64)(io->ctl.prr_cur_una - io->ctl.prr_prev_una) + (embed_u64)io->ctl.prr_cur_sacked;
    // Explicit cast narrows the difference: SND.UNA moves less than 2^31 octets, and the SACKed octets
    // fit the flight.
    return (gain > (embed_u64)io->ctl.prr_prev_sacked) ? (embed_u32)(gain - (embed_u64)io->ctl.prr_prev_sacked) : 0u;
}

// The ACK record. Each congestion entry calls this, so the first one on an ACK moves the record, and a
// later one on the same ACK finds no change. The return is DeliveredData for the first one, else 0.
static embed_u32 tcp_out_prr_track(TcpOutIo *io, const TcpOutBoard *board)
{
    const embed_u32 sacked = tcp_out_board_sacked(board);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PRR_SEEN) == 0u)
    {
        io->ctl.prr_prev_una = io->vars.snd_una;
        io->ctl.prr_prev_sacked = sacked;
        io->ctl.prr_cur_una = io->vars.snd_una;
        io->ctl.prr_cur_sacked = sacked;
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_PRR_SEEN;
        return 0u;
    }
    if (io->vars.snd_una == io->ctl.prr_cur_una && sacked == io->ctl.prr_cur_sacked)
    {
        return 0u;
    }
    io->ctl.prr_prev_una = io->ctl.prr_cur_una;
    io->ctl.prr_prev_sacked = io->ctl.prr_cur_sacked;
    io->ctl.prr_cur_una = io->vars.snd_una;
    io->ctl.prr_cur_sacked = sacked;
    return tcp_out_prr_delta(io);
}

// RFC 9937 sec 6.2, SndCnt and cwnd for one ACK. "if (inflight > ssthresh) { // Proportional Rate
// Reduction", and "} else { // PRR-CRB by default", with PRR-SSRB "when recovery is making good
// progress". The first ACK forces one segment: "Force a fast retransmit upon entering recovery".
//
// RFC 5681 sec 4.3: "the number of segments transmitted in each RTT MUST be no more than half the number of outstanding
// segments when the loss was detected."
// RFC 8985 sec 9.3: "is RECOMMENDED for the specific congestion control actions taken upon the losses detected by RACK-
// TLP."
static void tcp_out_prr_step(TcpOutIo *io, embed_u32 delivered, embed_u32 inflight, embed_bool safe)
{
    const embed_u64 smss = (embed_u64)io->timer_args.smss;
    const embed_u64 ssthresh = (embed_u64)io->ctl.ssthresh;
    const embed_u64 prr_out = (embed_u64)io->ctl.prr_out;
    io->ctl.prr_delivered += delivered;
    const embed_u64 prr_delivered = (embed_u64)io->ctl.prr_delivered;
    embed_u64 snd_cnt = 0u;
    if ((embed_u64)inflight > ssthresh && io->ctl.prr_recover_fs != 0u)
    {
        // "out = DIV_ROUND_UP(prr_delivered * ssthresh, RecoverFS)", and "SndCnt = out - prr_out"
        // The whole multiples of RecoverFS come first. So the quotient of the rest is at most ssthresh, and it fits.
        const embed_u32 recover_fs = io->ctl.prr_recover_fs;
        embed_u32 rest = recover_fs - 1u;
        const embed_u64 out = ((embed_u64)(io->ctl.prr_delivered / recover_fs) * ssthresh) +
                              idemip_scale(io->ctl.prr_delivered % recover_fs, io->ctl.ssthresh, recover_fs, &rest);
        snd_cnt = (out > prr_out) ? (out - prr_out) : 0u;
    }
    else
    {
        // "SndCnt = MAX(prr_delivered - prr_out, DeliveredData)"
        const embed_u64 ahead = (prr_delivered > prr_out) ? (prr_delivered - prr_out) : 0u;
        snd_cnt = (ahead > (embed_u64)delivered) ? ahead : (embed_u64)delivered;
        if (safe)
        {
            snd_cnt += smss; // "SndCnt += SMSS"
        }
        // "SndCnt = MIN(ssthresh - inflight, SndCnt)"
        const embed_u64 room = (ssthresh > (embed_u64)inflight) ? (ssthresh - (embed_u64)inflight) : 0u;
        snd_cnt = (room < snd_cnt) ? room : snd_cnt;
    }
    if (prr_out == 0u && snd_cnt == 0u)
    {
        snd_cnt = smss;
    }
    // "cwnd = inflight + SndCnt", held to the 32-bit window.
    const embed_u64 cwnd = (embed_u64)inflight + snd_cnt;
    // Explicit cast narrows the window, which the test before it holds at or below 0xFFFFFFFF.
    io->ctl.cwnd = (cwnd > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (embed_u32)cwnd;
}

// RFC 9937 sec 6.1 at the start of a recovery, then sec 6.2 on the ACK that starts it. RecoverFS is
// "inflight, the bytes cumulatively acknowledged in the ACK triggering recovery, the bytes SACKed in the
// ACK triggering recovery, and the bytes between SND.UNA and SND.NXT that have been marked lost". That
// sum is the unSACKed octets from SND.UNA to SND.NXT before the ACK, which the record holds. The ACK
// shows a loss, so it is not a SafeACK. @p inflight is the estimate of the loss detection in use.
//
// RFC 9937 sec 6.1: "At the beginning of a congestion control response episode initiated by the congestion control
// algorithm, a data sender using PRR MUST initialize the PRR state."
static void tcp_out_prr_begin(TcpOutIo *io, embed_u32 inflight)
{
    io->ctl.prr_delivered = 0u;
    io->ctl.prr_out = 0u;
    const embed_u32 before = io->vars.snd_nxt - io->ctl.prr_prev_una;
    io->ctl.prr_recover_fs = (before > io->ctl.prr_prev_sacked) ? (before - io->ctl.prr_prev_sacked) : 0u;
    tcp_out_prr_step(io, tcp_out_prr_delta(io), inflight, EMBED_FALSE);
}

#if !IDEMIP_ENABLE_TCP_RACK
// RFC 9937 sec 6.2 on each later ACK: "if (DeliveredData is 0) Return". inflight is the RFC 6675 pipe,
// which the section permits. SafeACK holds when "SND.UNA advances and no further loss indicated", and
// a further loss is a rise of the highest octet that IsLost () marks. Out of a recovery, and on a
// connection without SACK, this moves the record alone.
static void tcp_out_prr_ack(TcpOutIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) == 0u)
    {
        return;
    }
    const embed_u32 smss = io->timer_args.smss;
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
    const embed_u32 delivered = tcp_out_prr_track(io, &board);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u || delivered == 0u)
    {
        return;
    }
    const embed_u32 lost = tcp_out_lost_end(&board, smss);
    const embed_bool further =
        (lost != 0u && (embed_i32)(io->vars.snd_una + lost - io->ctl.prr_lost_end) > 0) ? EMBED_TRUE : EMBED_FALSE;
    if (further)
    {
        io->ctl.prr_lost_end = io->vars.snd_una + lost;
    }
    const embed_bool advanced = (io->ctl.prr_cur_una != io->ctl.prr_prev_una) ? EMBED_TRUE : EMBED_FALSE;
    tcp_out_prr_step(io, delivered, tcp_out_pipe(&board, tcp_out_rxt_end(io), smss),
                     (advanced && !further) ? EMBED_TRUE : EMBED_FALSE);
}
#endif
#endif

#if !IDEMIP_ENABLE_TCP_RACK
// RFC 6675 sec 5, an ACK that is a duplicate acknowledgment by sec 2. "If the incoming ACK is a
// duplicate acknowledgment per the definition in Section 2 (regardless of its status as a cumulative
// acknowledgment), and the TCP is not currently in loss recovery, the TCP MUST increase DupAcks by one".
// Step (3) is sack_next. Step (4.2) takes RFC 5681 equation (4), "ssthresh = max (FlightSize / 2,
// 2*SMSS)", for both ssthresh and cwnd. With IDEMIP_ENABLE_TCP_PRR, RFC 9937 sets cwnd in its place.
static void tcp_out_sack_dupack(TcpOutIo *io)
{
#if IDEMIP_ENABLE_TCP_PRR
    // RFC 9937 sec 6.2 runs "On every ACK starting or during fast recovery".
    tcp_out_prr_ack(io);
#endif
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        return;
    }
    if (io->ctl.dupacks < 0xFFu)
    {
        io->ctl.dupacks++;
    }
    const embed_u32 smss = io->timer_args.smss;
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
    // (1) "If DupAcks >= DupThresh, go to step (4)." (2) "If DupAcks < DupThresh but IsLost (HighACK +
    // 1) returns true ... go to step (4)."
    if (io->ctl.dupacks < (embed_u8)IDEMIP_TCP_DUPACK_THRESH && !tcp_out_lost(&board, 0u, smss))
    {
        return;
    }
    // sec 5.1: "a new recovery phase (as described in Section 5) MUST NOT be initiated until HighACK is
    // greater than or equal to the new value of RecoveryPoint." While the octets of a lone probe go again, a hole past
    // them is another loss.
    const embed_u32 lost_end = tcp_out_lost_end(&board, smss);
    const embed_bool further =
        (embed_bool)((io->ctl.tx & IDEMIP_TCP_TX_KEPT) != 0u && lost_end > io->ctl.recover + 1u - io->vars.snd_una);
    if (!further && (io->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u &&
        (embed_i32)(io->vars.snd_una - 1u - io->ctl.recover) < 0)
    {
        return;
    }
    const embed_bool alone = (embed_bool)(tcp_out_pmtu_first(io) && lost_end <= io->ctl.probe_len);
    if (alone)
    {
        tcp_out_pmtu_keep(io);
    }
    else
    {
        // (4.1) "RecoveryPoint = HighData"
        io->ctl.recover = io->vars.snd_nxt - 1u;
        io->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RESCUE_SET);
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_KEPT);
        tcp_out_cc_lost(io);
#if IDEMIP_ENABLE_TCP_PRR
        io->ctl.prr_lost_end = io->vars.snd_una + lost_end;
        tcp_out_prr_begin(io, tcp_out_pipe(&board, 0u, smss));
#else
        io->ctl.cwnd = io->ctl.ssthresh;
#endif
        tcp_out_cwr_owed(io);
    }
    // (4.3) "Retransmit the first data segment presumed dropped -- the segment starting with sequence
    // number HighACK + 1. To prevent repeated retransmission of the same data or a premature rescue
    // retransmission, set both HighRxt and RescueRxt to the highest sequence number in the retransmitted
    // segment."
    embed_u32 next = 0u;
    const embed_u32 end = tcp_out_hole_end(&board, 0u, &next);
    const embed_u32 len = (end < smss) ? end : smss;
    io->res.seg.seq = io->vars.snd_una;
    io->res.seg.len = len;
    io->ctl.high_rxt = io->vars.snd_una + len - 1u;
    io->ctl.rescue_rxt = io->ctl.high_rxt;
    io->res.loss.fast_rtx = EMBED_TRUE;
#if IDEMIP_ENABLE_TCP_PRR
    io->ctl.prr_out += len; // RFC 9937 sec 6.3: "prr_out += (data sent)"
#endif
    tcp_out_pmtu_lost(io, EMBED_FALSE, alone);
}
#endif

#if IDEMIP_ENABLE_TCP_RACK
// --- RFC 8985, RACK-TLP on the scoreboard -----------------------------------

// The offset above SND.UNA of the sequence number @p seq, or zero for one at or below it.
static embed_u32 tcp_out_rack_off(const TcpOutIo *io, embed_u32 seq)
{
    return ((embed_i32)(seq - io->vars.snd_una) > 0) ? (seq - io->vars.snd_una) : 0u;
}

// The SACKed octets of [lo, hi), offsets above SND.UNA.
static embed_u32 tcp_out_rack_sacked_in(const TcpOutBoard *board, embed_u32 lo, embed_u32 hi)
{
    embed_u32 sacked = 0u;
    for (embed_u8 i = 0u; i < board->count; i++)
    {
        const embed_u32 from = (board->lo[i] > lo) ? board->lo[i] : lo;
        const embed_u32 to = (board->hi[i] < hi) ? board->hi[i] : hi;
        if (to > from)
        {
            sacked += to - from;
        }
    }
    return sacked;
}

// The first octet of [lo, hi) that no range holds, or @p hi. tcp_in joins the ranges that touch, so the
// right edge of a range is in no other range, and one pass finds it.
static embed_u32 tcp_out_rack_unsacked(const TcpOutBoard *board, embed_u32 lo, embed_u32 hi)
{
    embed_u32 at = lo;
    for (embed_u8 i = 0u; i < board->count; i++)
    {
        if (board->lo[i] <= at && at < board->hi[i])
        {
            at = board->hi[i];
        }
    }
    return (at < hi) ? at : hi;
}

// RFC 9937 sec 6.2: "SACK-enabled connections using RACK-TLP loss detection [RFC8985] or other loss
// detection algorithms MUST calculate inflight by starting with SND.NXT - SND.UNA, subtracting out
// bytes SACKed in the scoreboard, subtracting out bytes marked lost in the scoreboard, and adding bytes
// in the scoreboard that have been retransmitted since they were last marked lost." A retransmission
// clears the loss mark of its segment, so the sum counts it once. A segment that RACK marked SACKed
// counts as SACKed, with a range or without.
static embed_u32 tcp_out_rack_inflight(const TcpOutIo *io, const TcpOutBoard *board)
{
    embed_u32 out = board->flight - tcp_out_board_sacked(board);
    embed_u8 slot = io->ctl.rack_head;
    embed_u32 start = io->ctl.rack_first_seq;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        if ((io->ctl.rack_seg_flags[slot] & (IDEMIP_TCP_RACK_SEG_LOST | IDEMIP_TCP_RACK_SEG_SACKED)) != 0u)
        {
            const embed_u32 lo = tcp_out_rack_off(io, start);
            const embed_u32 hi = tcp_out_rack_off(io, io->ctl.rack_seg_end[slot]);
            const embed_u32 gone = (hi - lo) - tcp_out_rack_sacked_in(board, lo, hi);
            out = (out > gone) ? (out - gone) : 0u;
        }
        start = io->ctl.rack_seg_end[slot];
        slot = io->ctl.rack_seg_next[slot];
    }
    return out;
}

// The next retransmission: the lowest segment that RACK marked lost, from its first unSACKed octet, up
// to @p smss octets and inside the unSACKed run. The return is false with no such segment.
static embed_bool tcp_out_rack_next(TcpOutIo *io, const TcpOutBoard *board, embed_u32 smss)
{
    embed_u8 slot = io->ctl.rack_head;
    embed_u32 start = io->ctl.rack_first_seq;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        const embed_u32 lo = tcp_out_rack_off(io, start);
        const embed_u32 hi = tcp_out_rack_off(io, io->ctl.rack_seg_end[slot]);
        const embed_u32 at = tcp_out_rack_unsacked(board, lo, hi);
        if ((io->ctl.rack_seg_flags[slot] & IDEMIP_TCP_RACK_SEG_LOST) != 0u && at < hi)
        {
            embed_u32 next = 0u;
            embed_u32 end = tcp_out_hole_end(board, at, &next);
            end = (end < hi) ? end : hi;
            io->res.seg.seq = io->vars.snd_una + at;
            io->res.seg.len = ((end - at) < smss) ? (end - at) : smss;
            return EMBED_TRUE;
        }
        start = io->ctl.rack_seg_end[slot];
        slot = io->ctl.rack_seg_next[slot];
    }
    return EMBED_FALSE;
}

// A segment that the ACK delivers: at or below SND.UNA, or held whole by a range of the scoreboard, and
// not delivered by an earlier ACK. @p start is its first octet.
static embed_bool tcp_out_rack_newly(const TcpOutIo *io, const TcpOutBoard *board, embed_u8 slot, embed_u32 start)
{
    if ((io->ctl.rack_seg_flags[slot] & IDEMIP_TCP_RACK_SEG_SACKED) != 0u)
    {
        return EMBED_FALSE;
    }
    const embed_u32 lo = tcp_out_rack_off(io, start);
    const embed_u32 hi = tcp_out_rack_off(io, io->ctl.rack_seg_end[slot]);
    return (tcp_out_rack_sacked_in(board, lo, hi) == hi - lo) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 8985 sec 6.2 step 1: "Use the RTT measurements obtained via [RFC6298] or [RFC7323] to update the
// estimated minimum RTT in RACK.min_RTT. The sender SHOULD track a windowed min-filtered estimate of
// recent RTT measurements". The measurement is that of the latest segment that the ACK delivers and that
// never went again, which RFC 6298 sec 3's Karn's algorithm permits. A minimum older than
// IDEMIP_TCP_RACK_MIN_RTT_WIN_MS gives way to the next measurement.
static void tcp_out_rack_min_rtt(TcpOutIo *io, const TcpOutBoard *board, embed_u32 now)
{
    embed_bool have = EMBED_FALSE;
    embed_u32 sample = 0u;
    embed_u8 slot = io->ctl.rack_head;
    embed_u32 start = io->ctl.rack_first_seq;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        const embed_u32 age = tcp_out_rack_age(io, now, io->ctl.rack_seg_ts[slot], io->ctl.rack_seg_ticks[slot]);
        if ((io->ctl.rack_seg_flags[slot] & IDEMIP_TCP_RACK_SEG_RETRANS) == 0u &&
            tcp_out_rack_newly(io, board, slot, start) && (!have || age < sample))
        {
            sample = age;
            have = EMBED_TRUE;
        }
        start = io->ctl.rack_seg_end[slot];
        slot = io->ctl.rack_seg_next[slot];
    }
    if (!have)
    {
        return;
    }
    sample = tcp_out_rack_trip(sample);
    io->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_RTT_SAMPLE;
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_MIN_RTT) == 0u || sample <= io->ctl.rack_min_rtt_us ||
        (now - io->ctl.rack_min_rtt_ms) > (embed_u32)IDEMIP_TCP_RACK_MIN_RTT_WIN_MS)
    {
        io->ctl.rack_min_rtt_us = sample;
        io->ctl.rack_min_rtt_ms = now;
        io->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_MIN_RTT;
    }
}

// RFC 8985 sec 6.2 steps 2 and 3 on each segment that the ACK delivers, in ascending order of
// Segment.end_seq. Step 2 processes them "in ascending order of Segment.xmit_ts", so RACK.rtt takes the
// sample of the latest one sent that passes its checks. The segments at or below SND.UNA leave the list.
static void tcp_out_rack_deliver(TcpOutIo *io, const TcpOutBoard *board, embed_u32 now)
{
    embed_u8 best = TCP_OUT_RACK_SLOTS;
    embed_u32 best_age = 0u;
    embed_u8 slot = io->ctl.rack_head;
    embed_u32 start = io->ctl.rack_first_seq;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        const embed_u32 end = io->ctl.rack_seg_end[slot];
        const embed_u32 ts = io->ctl.rack_seg_ts[slot];
        const embed_u32 age = tcp_out_rack_age(io, now, ts, io->ctl.rack_seg_ticks[slot]);
        const embed_u8 marks = io->ctl.rack_seg_flags[slot];
        if (tcp_out_rack_newly(io, board, slot, start))
        {
            io->ctl.rack_seg_flags[slot] |= (embed_u8)IDEMIP_TCP_RACK_SEG_SACKED;
            // Step 3: "If Segment.end_seq > RACK.fack: RACK.fack = Segment.end_seq Else if Segment.end_seq <
            // RACK.fack AND Segment.retransmitted is FALSE: RACK.reordering_seen = TRUE". The segment that
            // ends at RACK.fack is delivered already, so a newly delivered one not above it is below it.
            if ((embed_i32)(end - io->ctl.rack_fack) > 0)
            {
                io->ctl.rack_fack = end;
            }
            else if ((marks & IDEMIP_TCP_RACK_SEG_RETRANS) == 0u)
            {
                io->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_REORDERING;
            }
            // Step 2: a retransmitted segment gives no time where the ACK can be for the first copy. The echo of the
            // timestamp is then before the retransmission, or the time is less than the smallest one.
            const embed_bool resent = ((marks & IDEMIP_TCP_RACK_SEG_RETRANS) != 0u) ? EMBED_TRUE : EMBED_FALSE;
            const embed_bool stale =
                (io->rack_args.ts && (embed_i32)(io->rack_args.tsecr - ts) < 0) ||
                ((io->ctl.rack_flags & IDEMIP_TCP_RACK_MIN_RTT) != 0u && age < io->ctl.rack_min_rtt_us);
            if ((!resent || !stale) &&
                (best == TCP_OUT_RACK_SLOTS || tcp_out_rack_after(age, end, best_age, io->ctl.rack_seg_end[best])))
            {
                best = slot;
                best_age = age;
            }
        }
        start = end;
        slot = io->ctl.rack_seg_next[slot];
    }
    while (io->ctl.rack_count != 0u && (embed_i32)(io->vars.snd_una - io->ctl.rack_seg_end[io->ctl.rack_head]) >= 0)
    {
        const embed_u8 gone = io->ctl.rack_head;
        io->ctl.rack_first_seq = io->ctl.rack_seg_end[gone];
        io->ctl.rack_head = io->ctl.rack_seg_next[gone];
        io->ctl.rack_seg_flags[gone] = 0u;
        io->ctl.rack_count--;
    }
    if (best == TCP_OUT_RACK_SLOTS)
    {
        return;
    }
    // The round-trip time is the one of the latest segment, and that segment becomes the reference. A slot that left
    // the list keeps its end and its time until a new segment takes it.
    io->ctl.rack_rtt_us = tcp_out_rack_trip(best_age);
    const embed_u32 reference = tcp_out_rack_age(io, now, io->ctl.rack_xmit_ts, io->ctl.rack_xmit_ticks);
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_SEEN) == 0u ||
        tcp_out_rack_after(best_age, io->ctl.rack_seg_end[best], reference, io->ctl.rack_end_seq))
    {
        io->ctl.rack_xmit_ts = io->ctl.rack_seg_ts[best];
        io->ctl.rack_xmit_ticks = io->ctl.rack_seg_ticks[best];
        io->ctl.rack_end_seq = io->ctl.rack_seg_end[best];
        io->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_SEEN;
    }
}

// RFC 8985 sec 6.2 step 5, RACK_detect_loss (), with step 4 first. The return is the timeout of the
// reordering timer in milliseconds, zero for none, and the TCP_OUT_RACK_MARKED bits tell what took the loss mark. The
// timers count milliseconds, so the timeout rounds up.
static embed_u32 tcp_out_rack_detect(TcpOutIo *io, embed_bool dsack, embed_u8 *marked)
{
    const embed_u32 reo_wnd = tcp_out_rack_reo_wnd(io, dsack);
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_SEEN) == 0u)
    {
        return 0u;
    }
    const embed_u32 now = io->timer_args.now_ms;
    const embed_u64 wait = (embed_u64)io->ctl.rack_rtt_us + (embed_u64)reo_wnd;
    const embed_u32 reference = tcp_out_rack_age(io, now, io->ctl.rack_xmit_ts, io->ctl.rack_xmit_ticks);
    embed_u64 timeout = 0u;
    embed_u8 slot = io->ctl.rack_head;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        const embed_u8 marks = io->ctl.rack_seg_flags[slot];
        const embed_u32 age = tcp_out_rack_age(io, now, io->ctl.rack_seg_ts[slot], io->ctl.rack_seg_ticks[slot]);
        // "For each segment, Segment, not acknowledged yet: If RACK_sent_after(RACK.xmit_ts, RACK.end_seq,
        // Segment.xmit_ts, Segment.end_seq): remaining = Segment.xmit_ts + RACK.rtt + RACK.reo_wnd -
        // Now() If remaining <= 0: Segment.lost = TRUE ... Else: timeout = max(remaining, timeout)". A
        // segment marked lost has the INFINITE_TS of sec 5.2, so no later segment is sent after it.
        if ((marks & (IDEMIP_TCP_RACK_SEG_SACKED | IDEMIP_TCP_RACK_SEG_LOST)) == 0u &&
            tcp_out_rack_after(reference, io->ctl.rack_end_seq, age, io->ctl.rack_seg_end[slot]))
        {
            const embed_u64 elapsed = (embed_u64)age;
            if (elapsed >= wait)
            {
                io->ctl.rack_seg_flags[slot] |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
                *marked |= (embed_u8)(((marks & IDEMIP_TCP_RACK_SEG_RETRANS) != 0u)
                                          ? (TCP_OUT_RACK_MARKED | TCP_OUT_RACK_MARKED_RESENT)
                                          : TCP_OUT_RACK_MARKED);
            }
            else if ((wait - elapsed) > timeout)
            {
                timeout = wait - elapsed;
            }
        }
        slot = io->ctl.rack_seg_next[slot];
    }
    // Explicit cast narrows the timeout, which the test holds in 32 bits.
    const embed_u32 us = (timeout > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (embed_u32)timeout;
    return (us / TCP_OUT_US_PER_MS) + (((us % TCP_OUT_US_PER_MS) != 0u) ? 1u : 0u);
}

// RFC 8985 sec 7.4.2, TLP_process_ack (ACK), on SND.UNA after the ACK.
//
// RFC 8985 sec 7.4.2: "it MUST assume that the original data segment, the TLP retransmission, or a corresponding ACK
// was lost for congestion control purposes."
static void tcp_out_tlp_ack(TcpOutIo *io)
{
    // "If TLP.end_seq is not None AND ACK's ack. number >= TLP.end_seq:"
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_TLP) == 0u || (embed_i32)(io->vars.snd_una - io->ctl.tlp_end_seq) < 0)
    {
        return;
    }
    embed_bool done = EMBED_TRUE;
    // A probe of new data repairs no loss, and a DSACK of the probe says that both copies came. Each one ends the
    // episode.
    const embed_bool both = (embed_bool)((io->ctl.rack_flags & IDEMIP_TCP_RACK_TLP_RETRANS) == 0u ||
                                         (io->rack_args.dsack && io->rack_args.dsack_right == io->ctl.tlp_end_seq));
    if (!both && (embed_i32)(io->vars.snd_una - io->ctl.tlp_end_seq) > 0)
    {
        // The probe repaired a loss: "Invoke congestion control to react to the loss event the probe has repaired". The
        // sender "SHOULD invoke a congestion control response equivalent to a fast recovery": the ssthresh of a
        // congestion event, and cwnd no larger than ssthresh, where that recovery ends.
        (void)tcp_out_cc_cut(io);
        io->ctl.cwnd = (io->ctl.cwnd < io->ctl.ssthresh) ? io->ctl.cwnd : io->ctl.ssthresh;
        tcp_out_cwr_owed(io);
    }
    else if (!both)
    {
        // A duplicate ACK with no SACK option says that both copies came.
        done = io->rack_args.dupack;
    }
    if (done)
    {
        io->ctl.rack_flags &= (embed_u8) ~(IDEMIP_TCP_RACK_TLP | IDEMIP_TCP_RACK_TLP_RETRANS);
    }
}

// The end of the last segment that has the loss mark, as an offset above SND.UNA.
static embed_u32 tcp_out_rack_lost_end(const TcpOutIo *io)
{
    embed_u32 end = 0u;
    embed_u8 slot = io->ctl.rack_head;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        if ((io->ctl.rack_seg_flags[slot] & IDEMIP_TCP_RACK_SEG_LOST) != 0u)
        {
            end = tcp_out_rack_off(io, io->ctl.rack_seg_end[slot]);
        }
        slot = io->ctl.rack_seg_next[slot];
    }
    return end;
}

// The congestion response to the marks of one detection. RFC 8985 sec 9.3: RACK-TLP "only detects
// losses; it does not modify the congestion control algorithm". Out of a recovery, the first mark starts
// RFC 6675 sec 5 step (4)'s, with the fast retransmit of (4.3) on the lowest segment marked lost. sec
// 7.1 resets TLP "when initiating a connection, fast recovery, or RTO recovery". In a recovery without
// PRR, "when RACK-TLP detects a lost retransmission, the congestion control MUST trigger an additional
// congestion response". RFC 9937 paces the window of a fast recovery, so only RTO
// recovery takes that response with IDEMIP_ENABLE_TCP_PRR.
//
// An MTU probe that is lost alone starts no recovery. sack_next has the rest of its octets by their marks, and the mark
// of another segment later has the response in full.
//
// RFC 4821 sec 4: "In this case alone, the normal congestion (window or data rate) reduction SHOULD be suppressed."
// RFC 5681 sec 4.3: "cwnd (and ssthresh) MUST be lowered twice in this case."
static void tcp_out_rack_respond(TcpOutIo *io, const TcpOutBoard *board, embed_u8 marked)
{
    if (marked == 0u)
    {
        return;
    }
    io->res.loss.rack = EMBED_TRUE;
    const embed_u32 smss = io->timer_args.smss;
    const embed_bool alone = (embed_bool)(tcp_out_pmtu_first(io) && tcp_out_rack_lost_end(io) <= io->ctl.probe_len);
    if (tcp_out_rack_recovering(io))
    {
#if IDEMIP_ENABLE_TCP_PRR
        const embed_bool paced = ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u) ? EMBED_TRUE : EMBED_FALSE;
#else
        const embed_bool paced = EMBED_FALSE;
#endif
        if ((marked & TCP_OUT_RACK_MARKED_RESENT) != 0u && !paced)
        {
            (void)tcp_out_cc_cut(io);
            io->ctl.cwnd = (io->ctl.cwnd < io->ctl.ssthresh) ? io->ctl.cwnd : io->ctl.ssthresh;
            io->ctl.recover = io->vars.snd_nxt - 1u;
            tcp_out_cwr_owed(io);
        }
        if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u)
        {
            tcp_out_pmtu_lost(io, EMBED_FALSE, alone);
        }
        return;
    }
    if (alone)
    {
        // The probe has the mark, so its first octets are what goes.
        io->res.loss.fast_rtx = tcp_out_rack_next(io, board, smss);
        tcp_out_pmtu_lost(io, EMBED_FALSE, EMBED_TRUE);
        return;
    }
    // (4.1) "RecoveryPoint = HighData"
    io->ctl.recover = io->vars.snd_nxt - 1u;
    io->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_RECOVERY);
    tcp_out_cc_lost(io);
    io->ctl.rack_flags &= (embed_u8) ~(IDEMIP_TCP_RACK_TLP | IDEMIP_TCP_RACK_TLP_RETRANS);
#if IDEMIP_ENABLE_TCP_PRR
    tcp_out_prr_begin(io, tcp_out_rack_inflight(io, board));
#else
    io->ctl.cwnd = io->ctl.ssthresh;
#endif
    if (tcp_out_rack_next(io, board, smss))
    {
        io->res.loss.fast_rtx = EMBED_TRUE;
#if IDEMIP_ENABLE_TCP_PRR
        io->ctl.prr_out += io->res.seg.len; // RFC 9937 sec 6.3: "prr_out += (data sent)"
#endif
    }
    tcp_out_cwr_owed(io);
    tcp_out_pmtu_lost(io, EMBED_FALSE, EMBED_FALSE);
}

// The timers after a detection. RFC 8985 sec 6.2 step 5: "If timeout != 0 Arm the RACK timer to call
// RACK_detect_loss_and_arm_timer() after timeout". Else sec 7.2's PTO, where @p acked names an ACK that
// "cumulatively acknowledges new data", or a PTO that runs already. Else the RTO, while data is
// outstanding. sec 8: "When arming a RACK reordering timer or TLP PTO timer, the sender SHOULD cancel
// any other pending timers."
//
// RFC 8985 sec 6.2: "For timely loss detection, it is RECOMMENDED that the sender install a reordering timer."
static void tcp_out_rack_arm(TcpOutIo *io, embed_u32 timeout, embed_bool acked)
{
    const embed_u32 now = io->timer_args.now_ms;
    if (timeout != 0u)
    {
        io->ctl.rack_deadline = tcp_out_deadline(now, timeout);
        io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_REO;
        io->ctl.rtx_deadline = TCP_OUT_RTX_OFF;
        return;
    }
    const embed_bool probe = (io->ctl.rack_timer == (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO) ? EMBED_TRUE : EMBED_FALSE;
    const embed_u32 deadline = io->ctl.rack_deadline;
    io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE;
    io->ctl.rack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    const embed_bool armed = (embed_bool)((acked || probe) && tcp_out_tlp_arm(io));
    if (armed && !acked)
    {
        io->ctl.rack_deadline = deadline; // the PTO that runs keeps its deadline
    }
    if (io->ctl.rack_timer == (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE && io->vars.snd_nxt != io->vars.snd_una &&
        io->ctl.rtx_deadline == TCP_OUT_RTX_OFF)
    {
        io->ctl.rtx_deadline = tcp_out_rto_at(io, now);
    }
}

// RFC 8985 sec 7.3, TLP_send_probe (). "If TLP.end_seq is None and Sender has taken a new RTT sample
// since last probe or the start of connection". The probe is "the lowest-sequence unsent Segment" where
// one "exists and fits the peer receive window limit" and a slot of the table is free, else "the
// highest-sequence Segment sent". The entry records the probe: the sender "MUST follow the RACK
// transmission procedures" of sec 6.1 "upon sending either a retransmission or a new data loss probe."
//
// RFC 8985 sec 7.3: "the sender MUST check whether both of the following conditions are met before sending a loss
// probe"
// RFC 8985 sec 7.3: "then the sender MUST skip sending a loss probe"
// RFC 8985 sec 7.3: "the sender SHOULD transmit a previously unsent data segment, if one exists and the receive window
// allows"
static void tcp_out_tlp_probe(TcpOutIo *io)
{
    if ((io->ctl.rack_flags & IDEMIP_TCP_RACK_TLP) != 0u || (io->ctl.rack_flags & IDEMIP_TCP_RACK_RTT_SAMPLE) == 0u ||
        io->ctl.rack_count == 0u)
    {
        return;
    }
    const embed_u32 now = io->timer_args.now_ms;
    const embed_u32 smss = io->timer_args.smss;
    const embed_u32 tail_end = io->ctl.rack_seg_end[io->ctl.rack_tail];
    const embed_u32 edge = tcp_out_from(io->vars.snd_una + io->vars.snd_wnd, io->vars.snd_nxt);
    const embed_u32 room = (edge < 0x80000000u) ? edge : 0u;
    const embed_u32 len = (io->send_args.queued < smss) ? io->send_args.queued : smss;
    const embed_u8 slot = tcp_out_rack_free(io);
    io->ctl.rack_flags &= (embed_u8)~IDEMIP_TCP_RACK_TLP_RETRANS;
    if (len != 0u && len <= room && slot != TCP_OUT_RACK_SLOTS && tail_end == io->vars.snd_nxt)
    {
        tcp_out_rack_append(io, slot, io->vars.snd_nxt, io->vars.snd_nxt + len, now);
        io->res.seg.seq = io->vars.snd_nxt;
        io->res.seg.len = len;
        io->res.seg.fresh = EMBED_TRUE;
        io->ctl.tlp_end_seq = io->vars.snd_nxt + len;
    }
    else
    {
        // "Segment = send buffer segment ending at SND.NXT". The segment is the last one of the list, up
        // to SMSS octets of it, and not below SND.UNA.
        embed_u32 start = io->ctl.rack_first_seq;
        embed_u8 walk = io->ctl.rack_head;
        while (walk != io->ctl.rack_tail)
        {
            start = io->ctl.rack_seg_end[walk];
            walk = io->ctl.rack_seg_next[walk];
        }
        const embed_u32 from = ((embed_i32)(io->vars.snd_una - start) > 0) ? io->vars.snd_una : start;
        const embed_u32 unacked = tail_end - from;
        const embed_u32 sent = (unacked < smss) ? unacked : smss;
        tcp_out_rack_resent(io, tail_end - sent, tail_end, now);
        io->res.seg.seq = tail_end - sent;
        io->res.seg.len = sent;
        io->ctl.tlp_end_seq = io->vars.snd_nxt;
        io->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_TLP_RETRANS;
    }
    io->ctl.rack_flags = (embed_u8)((io->ctl.rack_flags | IDEMIP_TCP_RACK_TLP) & ~IDEMIP_TCP_RACK_RTT_SAMPLE);
    io->res.loss.tlp = EMBED_TRUE;
}
#endif

// RFC 8985 sec 6.1 on a data segment that went out: [rack_args.seq, rack_args.seq + rack_args.len) at
// timer_args.now_ms. "Upon transmitting a new segment or retransmitting an old segment, record the time
// in Segment.xmit_ts and set Segment.lost to FALSE. Upon retransmitting a segment, set
// Segment.retransmitted to TRUE." The octets above the last segment recorded are new data, and those at
// or below it a retransmission. sec 7.2 starts the PTO "after transmitting new data (that was not itself
// a loss probe)". New data with no free slot is BUSY and changes nothing. send and sack_next give no new
// data while each slot is in use.
void idemip_tcp_out_rack_sent(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_RACK
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->rack_args.len == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (!tcp_out_rack_on(io))
    {
        return;
    }
    tcp_out_rack_begin(io);
    const embed_u32 now = io->timer_args.now_ms;
    const embed_u32 seq = io->rack_args.seq;
    const embed_u32 end = seq + io->rack_args.len;
    embed_u32 last = seq;
    if (io->ctl.rack_count != 0u)
    {
        last = io->ctl.rack_seg_end[io->ctl.rack_tail];
        if ((embed_i32)(seq - last) > 0)
        {
            io->status = IDEMIP_ERR; // octets between the list and the segment went out unrecorded
            return;
        }
    }
    const embed_bool fresh = ((embed_i32)(end - last) > 0) ? EMBED_TRUE : EMBED_FALSE;
    const embed_u8 slot = tcp_out_rack_free(io);
    if (fresh && slot == TCP_OUT_RACK_SLOTS)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    // The new part takes its slot first, so a cut of the retransmitted part cannot take it.
    if (fresh)
    {
        tcp_out_rack_append(io, slot, last, end, now);
    }
    if ((embed_i32)(last - seq) > 0)
    {
        tcp_out_rack_resent(io, seq, fresh ? last : end, now);
    }
    if (fresh)
    {
        (void)tcp_out_tlp_arm(io);
    }
#endif
}

// RFC 8985 sec 6.2 on an ACK that tcp_in took: steps 1 to 5, then sec 7.4.2's TLP_process_ack (), then
// the congestion response and the timers. timer_args gives the time, SMSS, FlightSize before the ACK,
// and the octets that it acknowledged; rack_args gives the timestamp, the D-SACK block and the kind of
// duplicate. With IDEMIP_ENABLE_TCP_PRR, RFC 9937 sec 6.2 runs here on each ACK of a fast recovery.
//
// RFC 9937 sec 5: "it is RECOMMENDED that PRR is implemented together with RACK-TLP loss recovery [RFC8985]."
void idemip_tcp_out_rack_ack(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.loss.rack = EMBED_FALSE;
    io->res.loss.fast_rtx = EMBED_FALSE;
    io->res.seg.seq = 0u;
    io->res.seg.len = 0u;
#if IDEMIP_ENABLE_TCP_RACK
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (!tcp_out_rack_on(io))
    {
        return;
    }
    tcp_out_rack_begin(io);
    const embed_u32 now = io->timer_args.now_ms;
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
    tcp_out_rack_min_rtt(io, &board, now);
    tcp_out_rack_deliver(io, &board, now);
    embed_u8 marked = 0u;
    const embed_u32 timeout = tcp_out_rack_detect(io, io->rack_args.dsack, &marked);
    tcp_out_tlp_ack(io);
#if IDEMIP_ENABLE_TCP_PRR
    // RFC 9937 sec 6.2: "if (DeliveredData is 0) Return", and SafeACK holds when "SND.UNA advances and no
    // further loss indicated". A further loss is a mark of this ACK.
    const embed_u32 delivered = tcp_out_prr_track(io, &board);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u && delivered != 0u)
    {
        const embed_bool safe =
            (io->ctl.prr_cur_una != io->ctl.prr_prev_una && marked == 0u) ? EMBED_TRUE : EMBED_FALSE;
        tcp_out_prr_step(io, delivered, tcp_out_rack_inflight(io, &board), safe);
    }
#endif
    tcp_out_rack_respond(io, &board, marked);
    tcp_out_rack_arm(io, timeout, (io->timer_args.acked != 0u) ? EMBED_TRUE : EMBED_FALSE);
#endif
}

// RFC 8985 sec 8 on @ref TcpPcbCtl::rack_deadline: "one timer with an additional state variable
// indicating the type of the timer". The reordering timer runs RACK_detect_loss_and_arm_timer (), and a
// PTO runs TLP_send_probe (). sec 7.3: "After attempting to send a loss probe, regardless of whether a
// loss probe was sent, the sender MUST re-arm the RTO timer, not the PTO timer, if the FlightSize is not
// zero."
//
// RFC 8985 sec 7.3: "MUST proceed to re-arm the RTO timer, as specified at the end of this section."
void idemip_tcp_out_rack_expire(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.loss.rack = EMBED_FALSE;
    io->res.loss.tlp = EMBED_FALSE;
    io->res.loss.fast_rtx = EMBED_FALSE;
    io->res.seg.seq = 0u;
    io->res.seg.len = 0u;
    io->res.seg.fresh = EMBED_FALSE;
#if IDEMIP_ENABLE_TCP_RACK
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_u8 kind = io->ctl.rack_timer;
    if (!tcp_out_rack_on(io) || kind == (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE)
    {
        return;
    }
    io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE;
    io->ctl.rack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    const embed_u32 now = io->timer_args.now_ms;
    if (kind == (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO)
    {
        tcp_out_tlp_probe(io);
        // A probe needs a segment in the table, so SND.NXT is past SND.UNA after each probe.
        if (io->vars.snd_nxt != io->vars.snd_una)
        {
            io->ctl.rtx_deadline = tcp_out_rto_at(io, now); // "Rearm RTO timer to fire at timeout = now + RTO"
        }
        return;
    }
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
#if IDEMIP_ENABLE_TCP_PRR
    // A timer is not an ACK, so the record shows no delivery, and RecoverFS counts from now.
    (void)tcp_out_prr_track(io, &board);
    io->ctl.prr_prev_una = io->ctl.prr_cur_una;
    io->ctl.prr_prev_sacked = io->ctl.prr_cur_sacked;
#endif
    embed_u8 marked = 0u;
    const embed_u32 timeout = tcp_out_rack_detect(io, EMBED_FALSE, &marked);
    tcp_out_rack_respond(io, &board, marked);
    tcp_out_rack_arm(io, timeout, EMBED_FALSE);
#endif
}

// RFC 5681 sec 3.2 steps 2, 3 and 4, with the check of RFC 6582 sec 3.2 step 2. "When the third
// duplicate ACK is received, the TCP sender first checks the value of recover to see if the Cumulative
// Acknowledgment field covers more than recover. If so, the value of recover is incremented to the
// value of the highest sequence number transmitted by the TCP so far. The TCP then enters fast
// retransmit". "If not, the TCP does not enter fast retransmit and does not reset ssthresh."
//
// Fast retransmit sets "ssthresh = max (FlightSize / 2, 2*SMSS)", and "The lost segment starting at
// SND.UNA MUST be retransmitted and cwnd set to ssthresh plus 3*SMSS". In fast recovery, "For each
// additional duplicate ACK received (after the third), cwnd MUST be incremented by SMSS."
//
// A duplicate ACK carries SEG.ACK = SND.UNA, so SND.UNA is the ack_number of the check.
//
// RFC 8985 sec 9.2: "the algorithm [RFC6675] MUST NOT be used with RACK-TLP".
// RFC 4821 sec 4: "Normal congestion control algorithms MUST remain in effect under all conditions except when only an
// isolated probe packet is detected as lost."
// RFC 4821 sec 4: "If any other data loss is detected, standard congestion control MUST take place."
// RFC 5681 sec 3.2: "The TCP sender SHOULD use the "fast retransmit" algorithm to detect and repair loss, based on
// incoming duplicate ACKs."
// RFC 5681 sec 3.2: "When the third duplicate ACK is received, a TCP MUST set ssthresh to no more than the value given
// in equation (4)."
// RFC 5681 sec 3.2: "a TCP SHOULD send 1*SMSS bytes of previously unsent data."
// RFC 5681 sec 4.3: "when the first loss in a window of data is detected, ssthresh MUST be set to no more than the
// value given by equation (4)."
void idemip_tcp_out_cc_dupack(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.loss.fast_rtx = EMBED_FALSE;
    io->res.seg.seq = 0u;
    io->res.seg.len = 0u;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    // With IDEMIP_ENABLE_TCP_RACK, a connection with SACK leaves loss detection to rack_ack, and RFC
    // 8985 sec 6.2 step 4 has "RACK does not trigger fast recovery based on DupThresh" once it sees
    // reordering.
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u)
    {
#if !IDEMIP_ENABLE_TCP_RACK
        tcp_out_sack_dupack(io);
#endif
        return;
    }
    if (io->ctl.dupacks < 0xFFu)
    {
        io->ctl.dupacks++;
    }
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        io->ctl.cwnd += io->timer_args.smss;
        return;
    }
    if (io->ctl.dupacks != (embed_u8)IDEMIP_TCP_DUPACK_THRESH)
    {
        return;
    }
    const embed_u32 recover = ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u) ? io->ctl.recover : io->vars.iss;
    // "the acknowledgment 'ack_number' covers more than recover when ack_number - 1 > recover". While the octets of a
    // lone probe go again, no recovery covers the ACK.
    if ((io->ctl.tx & IDEMIP_TCP_TX_KEPT) == 0u && (embed_i32)(io->vars.snd_una - 1u - recover) <= 0)
    {
        return;
    }
    if (tcp_out_pmtu_first(io))
    {
        // RFC 4821 sec 6.1: "implicit mechanisms such as TCP Reno style duplicate acknowledgments counting are
        // sufficient." The three ACKs name the probe, and no other segment.
        tcp_out_pmtu_keep(io);
        io->res.loss.fast_rtx = EMBED_TRUE;
        tcp_out_pmtu_lost(io, EMBED_FALSE, EMBED_TRUE);
        return;
    }
    io->ctl.recover = io->vars.snd_nxt - 1u;
    io->ctl.flags |= (embed_u16)(IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_RECOVERY);
    io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_KEPT);
    tcp_out_cc_lost(io);
    io->ctl.cwnd = io->ctl.ssthresh + (io->timer_args.smss << 1) + io->timer_args.smss;
    io->res.loss.fast_rtx = EMBED_TRUE;
    tcp_out_cwr_owed(io);
    tcp_out_pmtu_lost(io, EMBED_FALSE, EMBED_FALSE);
}

// The check of RFC 6582 sec 3.2 step 2 and the once-a-window rule of RFC 3168 sec 6.1.2 compare SND.UNA with a sequence
// number that an earlier loss or echo left. RFC 7323 sec 2.3 makes that comparison valid within 2^31 octets only. An
// ACK that covers more than recover thus moves recover up, to a value that this ACK and each later one covers. A
// covered ecn_recover has no more use.
static void tcp_out_recover_follow(TcpOutIo *io)
{
    const embed_u32 recover = ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u) ? io->ctl.recover : io->vars.iss;
    // Explicit casts read a modular distance with its sign
    if ((embed_i32)(io->vars.snd_una - 1u - recover) > 0)
    {
        io->ctl.recover = io->vars.snd_una - 2u;
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    }
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_RECOVER_SET) != 0u &&
        (embed_i32)(io->vars.snd_una - 1u - io->ctl.ecn_recover) > 0)
    {
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_ECN_RECOVER_SET;
    }
}

// RFC 6582 sec 3.2 step 3, the response to an ACK of new data in fast recovery. Out of fast recovery,
// the count of duplicate ACKs goes back to zero, and recover follows SND.UNA.
//
// "Full acknowledgments: If this ACK acknowledges all of the data up to and including recover ... Set
// cwnd to either (1) min (ssthresh, max(FlightSize, SMSS) + SMSS) or (2) ssthresh". This end takes
// (1), which sends no burst. "Exit the fast recovery procedure."
//
// "Partial acknowledgments: ... retransmit the first unacknowledged segment. Deflate the congestion
// window by the amount of new data acknowledged by the Cumulative Acknowledgment field. If the partial
// ACK acknowledges at least one SMSS of new data, then add back SMSS bytes to the congestion window."
// "Do not exit the fast recovery procedure". The count of duplicate ACKs stays, so only the third
// duplicate ACK of a new loss reaches step 2 again.
//
// RFC 5681 sec 3.2: "When the next ACK arrives that acknowledges previously unacknowledged data, a TCP MUST set cwnd to
// ssthresh"
// RFC 5681 sec 4.3: "cwnd MUST be set to no more than ssthresh"
// RFC 6675 sec 5: "Once a TCP is in the loss recovery phase, the following procedure MUST be used for each arriving
// ACK"
// RFC 6675 sec 5: "signals the end of loss recovery, and the loss recovery phase MUST be terminated."
// RFC 6675 sec 5: "Any information contained in the scoreboard for sequence numbers greater than the new value of
// HighACK SHOULD NOT be cleared when leaving the loss recovery phase."
void idemip_tcp_out_cc_recover(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.loss.partial = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
#if IDEMIP_ENABLE_TCP_PRR && !IDEMIP_ENABLE_TCP_RACK
    // RFC 9937 sec 6.2 on a partial ACK. On the ACK that ends the recovery, sec 6.4 sets cwnd below.
    // With IDEMIP_ENABLE_TCP_RACK, rack_ack takes this step after its loss detection.
    tcp_out_prr_ack(io);
#endif
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u)
    {
        io->ctl.dupacks = 0u;
        if ((io->ctl.tx & IDEMIP_TCP_TX_KEPT) != 0u)
        {
            // Explicit cast reads a modular distance with its sign.
            if ((embed_i32)(io->vars.snd_una - 1u - io->ctl.recover) < 0)
            {
                // The next octets of the probe. With SACK, sack_next has them.
                io->res.loss.partial = (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) == 0u);
                return;
            }
            io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_KEPT);
            io->ctl.recover = io->vars.snd_una - 2u; // this ACK covers it, as tcp_out_recover_follow has it
        }
        tcp_out_recover_follow(io);
        return;
    }
    const embed_bool full = ((embed_i32)(io->vars.snd_una - 1u - io->ctl.recover) >= 0) ? EMBED_TRUE : EMBED_FALSE;
    // RFC 6675 sec 5: "If the incoming ACK is a cumulative acknowledgment, the TCP MUST reset DupAcks
    // to zero." (A): "An incoming cumulative ACK for a sequence number greater than RecoveryPoint
    // signals the end of loss recovery". cwnd keeps the value of step (4.2), and sack_next carries (B).
    // RFC 9937 sec 6.4 replaces that value: "On the completion of a PRR episode, PRR executes the
    // following: cwnd = ssthresh".
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u)
    {
        io->ctl.dupacks = 0u;
        if (full)
        {
            io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RECOVERY;
#if IDEMIP_ENABLE_TCP_PRR
            io->ctl.cwnd = io->ctl.ssthresh;
#endif
        }
        return;
    }
    const embed_u32 smss = io->timer_args.smss;
    if (full)
    {
        const embed_u32 flight = io->vars.snd_nxt - io->vars.snd_una;
        const embed_u32 window = ((flight > smss) ? flight : smss) + smss;
        io->ctl.cwnd = (io->ctl.ssthresh < window) ? io->ctl.ssthresh : window;
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_RECOVERY;
        io->ctl.dupacks = 0u;
        return;
    }
    const embed_u32 acked = io->timer_args.acked;
    io->ctl.cwnd = (io->ctl.cwnd > acked) ? (io->ctl.cwnd - acked) : 0u;
    if (acked >= smss)
    {
        io->ctl.cwnd += smss;
    }
    io->res.loss.partial = EMBED_TRUE;
}

// RFC 6675 sec 5 (C) in loss recovery, and step (3) out of it on a duplicate acknowledgment. "(C) If
// cwnd - pipe >= 1 SMSS, the sender SHOULD transmit one or more segments as follows: (C.1) The
// scoreboard MUST be queried via NextSeg () for the sequence number range of the next segment to
// transmit (if any), and the given segment sent."
//
// Step (3) sends only "previously unsent data segments", so out of loss recovery NextSeg () takes
// rule (2) alone, with HighRxt at HighACK by (3.1). The caller sends the segment, moves SND.NXT past
// new data, and calls again while the entry returns a segment: SetPipe () runs on each call, so
// (C.4) and (C.5) hold.
//
// RFC 5681 sec 3.2: "a sender using SACK [RFC2018] MUST NOT send new data unless the incoming duplicate acknowledgment
// contains new SACK information."
// RFC 6675 sec 4: "NextSeg () MUST return the sequence number range of the next segment that is to be transmitted"
// RFC 6675 sec 4: "If the conditions for each of (1), (2), (3), and (4) are not met, then NextSeg () MUST indicate
// failure, and no segment is returned."
//
// RFC 9937 sec 3: "a connection MUST NOT send data if inflight (see below) matches or exceeds cwnd."
//
// RFC 3042 sec 2: "the data sender MUST NOT send new segments in response to duplicate ACKs that contain no new SACK
// information, as a misbehaving receiver can generate such ACKs to trigger inappropriate transmission of data
// segments."
void idemip_tcp_out_sack_next(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.seg.seq = 0u;
    io->res.seg.len = 0u;
    io->res.seg.fresh = EMBED_FALSE;
    io->res.pipe = 0u;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->send_args.eff_snd_mss == 0u ||
        (io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_u32 smss = io->send_args.eff_snd_mss;
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
#if IDEMIP_ENABLE_TCP_RACK
    const embed_u32 pipe = tcp_out_rack_inflight(io, &board);
#else
    const embed_u32 pipe = tcp_out_pipe(&board, tcp_out_rxt_end(io), smss);
#endif
    io->res.pipe = pipe;
    if (io->ctl.cwnd < pipe || (io->ctl.cwnd - pipe) < smss)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_RACK
    // RFC 8985 sec 9.3: "A segment marked as lost by RACK-TLP MUST NOT be retransmitted until congestion
    // control deems this appropriate." cwnd less inflight is that appropriate room. The segments that
    // RACK marked lost go first, then new data.
    if (!tcp_out_rack_next(io, &board, smss))
    {
        (void)tcp_out_sack_unsent(io, smss);
    }
#else
    const embed_bool recovery = ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    const embed_bool kept = ((io->ctl.tx & IDEMIP_TCP_TX_KEPT) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    if ((recovery || kept) && tcp_out_sack_hole(io, &board, smss, EMBED_TRUE))
    {
        // NextSeg () rule (1) found a lost hole.
    }
    else if (tcp_out_sack_unsent(io, smss) || !recovery)
    {
        // Rule (2) found new data, or step (3) out of loss recovery takes rule (2) alone.
    }
    else if (!tcp_out_sack_hole(io, &board, smss, EMBED_FALSE))
    {
        tcp_out_sack_rescue(io, &board, smss);
    }
#endif
#if IDEMIP_ENABLE_TCP_PRR
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        io->ctl.prr_out += io->res.seg.len; // RFC 9937 sec 6.3: "prr_out += (data sent)"
    }
#endif
}

// RFC 4821 sec 7.2. "The initial value for search_high SHOULD be the largest possible packet that might
// be supported by the flow." This end takes the configuration sec 7.2 calls conservative: "set
// eff_pmtu to search_high, and rely on ICMP PTB messages to set the eff_pmtu down as appropriate. In
// this configuration, classical PMTUD is fully functional and PLPMTUD is only invoked to recover from
// ICMP black holes". Each full-sized packet that the peer acknowledges then raises search_low.
void idemip_tcp_out_pmtu_init(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    embed_u16 floor = 0u;
    if (io->pmtu_args.ip_version == 4u)
    {
        floor = (embed_u16)IDEMIP_IP4_MIN_FORWARD_MTU;
    }
    else if (io->pmtu_args.ip_version == 6u)
    {
        floor = (embed_u16)IDEMIP_IPV6_MIN_MTU;
    }
    if (floor == 0u || io->pmtu_args.mtu < floor)
    {
        return;
    }
    io->ctl.pmtu_floor = floor;
    io->ctl.pmtu_max = io->pmtu_args.mtu;
    io->ctl.search_high = io->pmtu_args.mtu;
    io->ctl.search_low = tcp_out_pmtu_low(&io->ctl);
    io->ctl.eff_pmtu = io->pmtu_args.mtu;
    io->ctl.probe_size = 0u;
    io->ctl.probe_len = 0u;
    io->ctl.probe_seq = 0u;
    io->ctl.saved_pmtu = 0u;
    io->ctl.pmtu_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    io->ctl.flags &= (embed_u16) ~(IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN);
    io->status = IDEMIP_OK;
}

// RFC 4821 sec 7.4: "Before sending a probe, the flow MUST meet at least the following conditions: It
// has no outstanding probes or losses. If the last probe failed or was inconclusive, then the probe
// timeout has expired ... The available window is greater than the probe size. For a protocol using
// in-band data for probing, enough data is available to send the probe." And "the sender SHOULD have
// enough data queued and sufficient receiver window to send the probe plus at least Tcprexmtthresh
// [RFC2760] additional segments", which is IDEMIP_TCP_DUPACK_THRESH here.
//
// sec 7.3: "A simple strategy might be to do a binary search halving the probe size range with each
// probe." sec 7.1: "the Packetization Layer MUST select a probe size that is larger than search_low and
// smaller than or equal to search_high."
//
// RFC 4821 sec 5.1: "When conducting a probe, the Packetization Layer MUST determine the probe packet's final size
// including IP headers."
// RFC 4821 sec 7.4: "the timely loss detection algorithms in most protocols have pre-conditions that SHOULD be
// satisfied before sending a probe."
// RFC 8900 sec 6.2: "Software libraries SHOULD include provision for PLPMTUD for each supported transport protocol."
void idemip_tcp_out_pmtu_probe(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.probe = EMBED_FALSE;
    io->res.seg.seq = 0u;
    io->res.seg.len = 0u;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->ctl.eff_pmtu == 0u || io->send_args.eff_snd_mss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    // A size that sec 7.8 has not verified yet is no base for a larger one.
    if ((io->ctl.flags & (IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_RECOVERY)) != 0u || io->ctl.dupacks != 0u ||
        io->ctl.nrtx != 0u || io->ctl.saved_pmtu != 0u)
    {
        return;
    }
    if (io->ctl.pmtu_deadline != (embed_u32)IDEMIP_TCP_TIMER_OFF &&
        (embed_i32)(io->timer_args.now_ms - io->ctl.pmtu_deadline) < 0)
    {
        return;
    }
    // sec 7.1: "When probing upward, eff_pmtu always equals search_low." A larger eff_pmtu waits for an
    // implicit probe or for a black hole to bring it down.
    if (io->ctl.eff_pmtu > io->ctl.search_low || tcp_out_pmtu_converged(&io->ctl))
    {
        return;
    }
    // sec 7.6.4: "the same-sized probe SHOULD be attempted again", while it is still in the range.
    embed_u32 size = (embed_u32)io->ctl.search_low + (((embed_u32)io->ctl.search_high - io->ctl.search_low + 1u) >> 1);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE_AGAIN) != 0u && io->ctl.probe_size > io->ctl.search_low &&
        io->ctl.probe_size <= io->ctl.search_high)
    {
        size = io->ctl.probe_size;
    }
    if (size <= io->pmtu_args.overhead)
    {
        return; // the headers leave no data octet for the probe to carry
    }
    const embed_u32 len = size - io->pmtu_args.overhead;
    const embed_u64 need = (embed_u64)len + ((embed_u64)IDEMIP_TCP_DUPACK_THRESH * io->send_args.eff_snd_mss);
    const embed_u32 edge = tcp_out_from(io->vars.snd_una + io->vars.snd_wnd, io->vars.snd_nxt);
    const embed_u32 window = (edge < 0x80000000u) ? edge : 0u;
    const embed_u32 flight = tcp_out_from(io->vars.snd_nxt, io->vars.snd_una);
    const embed_u32 room = (io->ctl.cwnd > flight) ? (io->ctl.cwnd - flight) : 0u;
    const embed_u32 avail = (window < room) ? window : room;
    if (avail <= len || (embed_u64)avail < need || (embed_u64)io->send_args.queued < need)
    {
        return;
    }
    // Explicit cast narrows the size and the length, which the range of search_high holds in 16 bits
    io->ctl.probe_size = (embed_u16)size;
    io->ctl.probe_len = (embed_u16)len;
    io->ctl.probe_seq = io->vars.snd_nxt;
    io->ctl.flags = (embed_u16)((io->ctl.flags | IDEMIP_TCP_CTL_PROBE) & ~IDEMIP_TCP_CTL_PROBE_AGAIN);
    io->res.seg.seq = io->vars.snd_nxt;
    io->res.seg.len = len;
    io->res.probe = EMBED_TRUE;
}

// RFC 4821 sec 7.6.1: "When the probe is delivered, it is an indication that the Path MTU is at least
// as large as the probe size. Set search_low to the probe size. If the probe size is larger than the
// eff_pmtu, raise eff_pmtu to the probe size." sec 7.1: "If eff_pmtu is larger than search_low, it is
// explicitly permitted to send non-probe packets larger than search_low. When such a packet is
// acknowledged, it is effectively an 'implicit probe' and search_low SHOULD be raised to the size of
// the acknowledged packet."
//
// RFC 4821 sec 4: "Whenever the MTU is raised, the congestion state variables MUST be rescaled so as not to raise the
// window size in bytes"
// RFC 4821 sec 7.6: "When a probe has completed, the result SHOULD be processed as follows,"
// RFC 4821 sec 7.8: "A RECOMMENDED strategy would be to save the value of eff_pmtu before raising it."
void idemip_tcp_out_pmtu_acked(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->ctl.eff_pmtu == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_bool was = tcp_out_pmtu_converged(&io->ctl);
    const embed_u32 probe_end = io->ctl.probe_seq + io->ctl.probe_len;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u && (embed_i32)(io->vars.snd_una - probe_end) >= 0)
    {
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_PROBE;
        io->ctl.search_low = io->ctl.probe_size;
        // sec 7.8: "A RECOMMENDED strategy would be to save the value of eff_pmtu before raising it." A probe goes
        // out only where eff_pmtu is search_low, so its size is the larger one.
        io->ctl.saved_pmtu = io->ctl.eff_pmtu;
        io->ctl.verify_seq = io->vars.snd_una;
        io->ctl.verify_lost = 0u;
        io->ctl.eff_pmtu = io->ctl.probe_size;
        tcp_out_pmtu_found(io, io->ctl.saved_pmtu);
    }
    else if (io->pmtu_args.mtu > io->ctl.search_low && io->pmtu_args.mtu <= io->ctl.eff_pmtu)
    {
        io->ctl.search_low = io->pmtu_args.mtu;
    }
    if (io->vars.snd_una - io->ctl.verify_seq >= TCP_OUT_VERIFY_PACKETS * io->ctl.eff_pmtu)
    {
        io->ctl.saved_pmtu = 0u;
    }
    tcp_out_pmtu_raise_arm(io, was);
}

// RFC 4821 sec 7.2 relies "on ICMP PTB messages to set the eff_pmtu down as appropriate", and sec 7.6.2:
// "If an ICMP PTB message is received matching the probe packet, then search_high and eff_pmtu MAY be
// set from the MTU value indicated in the message." The MTU bounds the probe range as well, and a value
// below the sec 7.7 lower bound takes the bound.
//
// RFC 7323 sec 5.7: "any TCP implementation that implements PAWS MUST also implement Path MTU Discovery."
void idemip_tcp_out_pmtu_ptb(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->ctl.eff_pmtu == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_bool was = tcp_out_pmtu_converged(&io->ctl);
    const embed_u16 mtu = (io->pmtu_args.mtu > io->ctl.pmtu_floor) ? io->pmtu_args.mtu : io->ctl.pmtu_floor;
    tcp_out_pmtu_lower(io, mtu);
    io->ctl.search_high = (mtu < io->ctl.search_high) ? mtu : io->ctl.search_high;
    io->ctl.search_low = (mtu < io->ctl.search_low) ? mtu : io->ctl.search_low;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u && io->ctl.probe_size > mtu)
    {
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_PROBE; // the message matches the probe, so it failed
    }
    tcp_out_pmtu_raise_arm(io, was);
}

// RFC 4821 sec 7.3: "When the timer expires, search_high should be reset to its initial value
// (described above) so that probing can resume. Thus, if the path changes, increasing the Path MTU, then
// the flow will eventually take advantage of it." Before convergence the deadline only holds the next
// probe back, and its end needs nothing more. A range that the reset leaves converged sets the timer
// again.
void idemip_tcp_out_pmtu_expire(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->ctl.eff_pmtu == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (tcp_out_pmtu_converged(&io->ctl))
    {
        io->ctl.search_high = io->ctl.pmtu_max;
    }
    io->ctl.pmtu_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    tcp_out_pmtu_raise_arm(io, EMBED_FALSE);
}

// RFC 9293 sec 3.8.4: "Keep-alive packets MUST only be sent when no sent data is outstanding, and no
// data or acknowledgment packets have been received for the connection within an interval (MUST-26)."
// The interval starts here, and the count of probes with no answer goes back to zero. A connection
// whose keep-alives are off has an idle interval of zero, and its timer stops.
// An open leaves the interval at zero, so keep-alives are off (RFC 9293 MUST-25).
void idemip_tcp_out_keep_arm(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->ctl.keep_cnt_sent = 0u;
    io->ctl.keep_deadline = (io->ctl.keep_idle_ms == 0u)
                                ? (embed_u32)IDEMIP_TCP_TIMER_OFF
                                : tcp_out_deadline(io->timer_args.now_ms, io->ctl.keep_idle_ms);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.8.4: "To confirm that an idle connection is still active, these implementations send
// a probe segment designed to elicit a response from the TCP peer. Such a segment generally contains
// SEG.SEQ = SND.NXT-1 and may or may not contain one garbage octet of data." SHLD-12 sends no data
// octet, so the probe is an ACK alone.
//
// A probe goes only on a synchronized connection with no sent data outstanding, as MUST-26 says. On
// any other connection the interval starts again. After keep_cnt probes with no answer the connection
// is dead, which MUST-29 permits because the count is two or more.
void idemip_tcp_out_keep_expire(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->reply, EMBED_SIZEOF(io->reply));
    io->res.keep.probe = EMBED_FALSE;
    io->res.keep.dead = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (io->ctl.keep_idle_ms == 0u)
    {
        io->ctl.keep_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
        return;
    }
    const embed_bool idle_state = (io->state == IDEMIP_TCP_STATE_ESTABLISHED ||
                                   io->state == IDEMIP_TCP_STATE_FIN_WAIT_2 || io->state == IDEMIP_TCP_STATE_CLOSE_WAIT)
                                      ? EMBED_TRUE
                                      : EMBED_FALSE;
    if (!idle_state || io->vars.snd_nxt != io->vars.snd_una)
    {
        io->ctl.keep_cnt_sent = 0u;
        io->ctl.keep_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.keep_idle_ms);
        return;
    }
    if (io->ctl.keep_cnt_sent >= io->ctl.keep_cnt)
    {
        io->ctl.keep_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
        io->res.keep.dead = EMBED_TRUE;
        return;
    }
    io->reply.seq = io->vars.snd_nxt - 1u;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (embed_u16)(IDEMIP_TCP_ACK | tcp_out_echo(io));
    io->res.keep.probe = EMBED_TRUE;
    io->ctl.keep_cnt_sent++;
    io->ctl.keep_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.keep_intvl_ms);
}

// RFC 9293 sec 3.8.6.3 MUST-40: the delay "MUST be less than 0.5 seconds". The deadline of the
// delayed acknowledgment has passed, so the acknowledgment "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>" of
// sec 3.10.7.4 goes now. A connection with no acknowledgment that waits gets no segment.
void idemip_tcp_out_delack_expire(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->reply, EMBED_SIZEOF(io->reply));
    io->res.delack = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (io->ctl.ack_segs == 0u)
    {
        io->ctl.ack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
        return;
    }
    io->reply.seq = io->vars.snd_nxt;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (embed_u16)(IDEMIP_TCP_ACK | tcp_out_echo(io));
    io->res.delack = EMBED_TRUE;
    tcp_out_ack_sent(io);
}

// --- RFC 9293 sec 3.8.6.1, zero-window probes, and the override timeout ------

#if IDEMIP_ENABLE_TCP_PERSIST

// What the persist timer times now. RFC 9293 MUST-35 has the probes for a window that shrinks to zero. A zero window
// with an octet to send or in flight asks for probes. "To avoid a resulting deadlock, it is necessary to have a timeout
// to force transmission of data, overriding the SWS avoidance algorithm" (sec 3.8.6.2.1). That deadlock needs data that
// waits with nothing in flight, because each octet in flight draws an acknowledgment. A connection that is not
// synchronized has no window yet.
static embed_u8 tcp_out_persist_want(const TcpOutIo *io)
{
    const embed_bool flight = (io->vars.snd_nxt != io->vars.snd_una) ? EMBED_TRUE : EMBED_FALSE;
    if (io->state < IDEMIP_TCP_STATE_ESTABLISHED || (!flight && io->send_args.queued == 0u))
    {
        return (embed_u8)IDEMIP_TCP_PERSIST_NONE;
    }
    if (io->vars.snd_wnd == 0u)
    {
        return (embed_u8)IDEMIP_TCP_PERSIST_PROBE;
    }
    // Data that waits for the timer of an ECN-Echo is not in that deadlock.
    return (flight || (io->ctl.tx & IDEMIP_TCP_TX_ECN_HOLD) != 0u) ? (embed_u8)IDEMIP_TCP_PERSIST_NONE
                                                                   : (embed_u8)IDEMIP_TCP_PERSIST_OVERRIDE;
}

// Bring the persist timer in line with the window. SHLD-29: "The transmitting host SHOULD send the first zero-window
// probe when a zero window has existed for the retransmission timeout period". The return tells whether the timer keeps
// what it timed before.
static embed_bool tcp_out_persist_set(TcpOutIo *io)
{
    const embed_u32 now = io->timer_args.now_ms;
    const embed_u8 want = tcp_out_persist_want(io);
    const embed_u32 rto = (io->ctl.rto != 0u) ? io->ctl.rto : (embed_u32)IDEMIP_TCP_RTO_INIT_MS;
    if (want == (embed_u8)IDEMIP_TCP_PERSIST_PROBE)
    {
        io->ctl.rtx_deadline = TCP_OUT_RTX_OFF;
        // Explicit cast narrows the mask result, which keeps the other bits.
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_ECN_HOLD);
#if IDEMIP_ENABLE_TCP_RACK
        io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE;
        io->ctl.rack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
#endif
    }
    if (want == io->ctl.persist_kind)
    {
        return EMBED_TRUE;
    }
    // The window has opened with octets in flight, so they go back to the retransmission timer of RFC 6298 (5.1). An
    // entry that ran before this one can have a timer on them already.
    embed_bool bare = (io->vars.snd_nxt != io->vars.snd_una && want == (embed_u8)IDEMIP_TCP_PERSIST_NONE &&
                       io->ctl.rtx_deadline == TCP_OUT_RTX_OFF)
                          ? EMBED_TRUE
                          : EMBED_FALSE;
#if IDEMIP_ENABLE_TCP_RACK
    bare = (bare && io->ctl.rack_timer == (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE) ? EMBED_TRUE : EMBED_FALSE;
#endif
    if (bare)
    {
        io->ctl.rtx_deadline = tcp_out_deadline(now, rto);
    }
    io->ctl.persist_kind = want;
    io->ctl.persist_ms = rto;
    io->ctl.nrtx = 0u;
    io->ctl.persist_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    if (want != (embed_u8)IDEMIP_TCP_PERSIST_NONE)
    {
        io->ctl.persist_deadline =
            tcp_out_deadline(now, (want == (embed_u8)IDEMIP_TCP_PERSIST_PROBE) ? rto : IDEMIP_TCP_SWS_OVERRIDE_MS);
    }
    return EMBED_FALSE;
}

#endif

// RFC 9293 sec 3.8.6.1 MUST-36 and sec 3.8.6.2.1 rule (4): start, keep or stop the persist timer. The window, the
// octets in flight and @ref TcpOutSendArgs::queued decide. A window that stays at zero keeps the deadline that it has.
void idemip_tcp_out_persist_arm(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_PERSIST
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    (void)tcp_out_persist_set(io);
    io->status = IDEMIP_OK;
#endif
}

// The persist deadline has passed. RFC 9293 sec 3.8.6.1: "The sending TCP peer must regularly transmit at least one
// octet of new data (if available), or retransmit to the receiving TCP peer even if the send window is zero". The first
// probe is thus the octet at SND.NXT, and the ones after it send SND.UNA again. SHLD-30: it "SHOULD increase
// exponentially the interval between successive probes".
//
// A probe is no sign of congestion, so cwnd and ssthresh stay as they are.
//
// MUST-37 keeps the connection open while the peer answers, and tcp_in sets nrtx to zero on each answer. A peer that
// answers none of R2 probes is gone by sec 3.8.3 (c).
void idemip_tcp_out_persist_expire(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.persist.probe = EMBED_FALSE;
    io->res.persist.override = EMBED_FALSE;
    io->res.r1 = EMBED_FALSE;
    io->res.r2 = EMBED_FALSE;
    io->res.seg.seq = 0u;
    io->res.seg.len = 0u;
    io->res.seg.fresh = EMBED_FALSE;
#if IDEMIP_ENABLE_TCP_PERSIST
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (!tcp_out_persist_set(io) || io->ctl.persist_kind == (embed_u8)IDEMIP_TCP_PERSIST_NONE)
    {
        return;
    }
    if (io->ctl.persist_kind == (embed_u8)IDEMIP_TCP_PERSIST_OVERRIDE)
    {
        io->ctl.persist_kind = (embed_u8)IDEMIP_TCP_PERSIST_NONE;
        io->ctl.persist_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
        io->res.persist.override = EMBED_TRUE;
        return;
    }
    if (io->ctl.r2 != 0u && io->ctl.nrtx >= io->ctl.r2)
    {
        io->ctl.persist_kind = (embed_u8)IDEMIP_TCP_PERSIST_NONE;
        io->ctl.persist_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
        io->res.r2 = EMBED_TRUE;
        return;
    }
    if (io->ctl.nrtx < 0xFFu)
    {
        io->ctl.nrtx++;
    }
    io->res.r1 = (io->ctl.nrtx >= (embed_u8)IDEMIP_TCP_R1) ? EMBED_TRUE : EMBED_FALSE;
    io->res.persist.probe = EMBED_TRUE;
    io->res.seg.len = 1u;
    if (io->vars.snd_nxt == io->vars.snd_una)
    {
        io->res.seg.seq = io->vars.snd_nxt;
        io->res.seg.fresh = EMBED_TRUE;
    }
    else
    {
        io->res.seg.seq = io->vars.snd_una;
        // RFC 6298 sec 3: "RTT samples MUST NOT be made using segments that were retransmitted", which rtt reads here.
        io->ctl.backoff = 1u;
    }
    io->ctl.persist_ms = tcp_out_rto_bound(io->ctl.persist_ms << 1);
    io->ctl.persist_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.persist_ms);
    tcp_out_ack_sent(io);
#endif
}

// RFC 9293 sec 3.8.6.2.2 MUST-39: "The solution to receiver SWS is to avoid advancing the right window edge
// RCV.NXT+RCV.WND in small increments". The edge stays until "RCV.BUFF - RCV.USER - RCV.WND >= min( Fr * RCV.BUFF,
// Eff.snd.MSS )", and then "RCV.WND is set to RCV.BUFF-RCV.USER". It never moves to the left (SHLD-14), so a buffer
// that got smaller leaves it where it is.
//
// The section "combines with the delayed ACK algorithm": an acknowledgment that waits carries the new window. But the
// peer can have stopped at a window below the threshold, and then the update goes at once.
//
// RFC 7323 sec 2.4: "the receiver SHOULD track the actual maximum window sequence number"
void idemip_tcp_out_wnd_open(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->reply, EMBED_SIZEOF(io->reply));
    io->res.wnd_update = EMBED_FALSE;
#if IDEMIP_ENABLE_TCP_RCV_SWS
    const TcpOutWndArgs *const args = &io->wnd_args;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || args->eff_snd_mss == 0u || args->rcv_user > args->rcv_buff)
    {
        return;
    }
    io->status = IDEMIP_OK;
    // RFC 7323 sec 2.3: the Window field has 16 bits before the shift, so this is the most that a segment offers.
    const embed_u8 shift = (io->ctl.rcv_scale < (embed_u8)IDEMIP_TCP_WS_MAX) ? io->ctl.rcv_scale : IDEMIP_TCP_WS_MAX;
    const embed_u32 most = 0xFFFFu << shift;
    const embed_u32 free_space = args->rcv_buff - args->rcv_user;
    const embed_u32 space = (free_space < most) ? free_space : most;
    const embed_u32 half = args->rcv_buff >> IDEMIP_TCP_SWS_FR_SHIFT;
    const embed_u32 least = (half < args->eff_snd_mss) ? half : args->eff_snd_mss;
    if (space <= io->vars.rcv_wnd || (space - io->vars.rcv_wnd) < least)
    {
        return;
    }
    const embed_bool stopped = (io->vars.rcv_wnd < least) ? EMBED_TRUE : EMBED_FALSE;
    io->vars.rcv_wnd = space;
    // The peer sends data in these four states alone, and in SYN-RECEIVED with its SYN (RFC 7413 sec 4.2.2). In each
    // later one, its FIN has come.
    const embed_bool open = (io->state == IDEMIP_TCP_STATE_SYN_RECEIVED || io->state == IDEMIP_TCP_STATE_ESTABLISHED ||
                             io->state == IDEMIP_TCP_STATE_FIN_WAIT_1 || io->state == IDEMIP_TCP_STATE_FIN_WAIT_2)
                                ? EMBED_TRUE
                                : EMBED_FALSE;
    if (!open || (io->ctl.ack_segs != 0u && !stopped))
    {
        return;
    }
    io->reply.seq = io->vars.snd_nxt;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (embed_u16)(IDEMIP_TCP_ACK | tcp_out_echo(io));
    io->res.wnd_update = EMBED_TRUE;
    tcp_out_ack_sent(io);
#endif
}

// --- RFC 3168, Explicit Congestion Notification ----------------------------

#if IDEMIP_ENABLE_TCP_ACCECN

// RFC 9768 sec 3.2.3.3, the option of one segment. "implementations SHOULD generally prioritize" it over other options,
// and two SACK blocks go before it, so a third one gives way.
//
// RFC 9768 sec 3.2.3.3: "AccECN is for congestion control, which implementations SHOULD generally prioritize over other
// TCP Options when there is insufficient space for all the options in use."
// RFC 9768 sec 3.2.3.3: "the Data Receiver MUST give precedence to the SACK option (total 18 octets), because loss
// feedback is more critical."
static void tcp_out_accecn_option(TcpOutIo *io, embed_bool fresh)
{
    TcpOutBuildArgs *const a = &io->build_args;
    TcpAccecnSegArgs seg = {.seq = a->seq,
                            .snd_una = io->vars.snd_una,
                            .len = a->len,
                            .syn = (embed_bool)((a->flags & IDEMIP_TCP_SYN) != 0u),
                            .fresh = fresh};
    if ((a->opts & IDEMIP_TCP_OUT_OPT_ACCECN) == 0u || !tcp_accecn.option_owed(&io->ctl.accecn, &seg))
    {
        return;
    }
    const embed_u8 blocks = a->sack_blocks;
    const embed_u8 least = (blocks < TCP_OUT_ACCECN_SACK_BLOCKS) ? blocks : (embed_u8)TCP_OUT_ACCECN_SACK_BLOCKS;
    for (embed_u8 left = blocks;; left--)
    {
        a->sack_blocks = left;
        const embed_u16 used = tcp_out_opts_octets(a);
        // Explicit cast narrows the free octets, of which there are at most 40.
        seg.space = (used < IDEMIP_TCP_OPTS_MAX) ? (embed_u8)(IDEMIP_TCP_OPTS_MAX - used) : 0u;
        a->accecn_len = tcp_accecn.option_plan(&io->ctl.accecn, &seg);
        if (a->accecn_len != 0u)
        {
            a->accecn_kind = io->ctl.accecn.kind;
            return;
        }
        if (left == least)
        {
            break;
        }
    }
    a->sack_blocks = blocks;
}

// RFC 9768 sec 3.1 and 3.2, the marks of one segment of a connection that takes part in ECN. @p flags has none yet, and
// @p fresh is new data in an open window. Reports false for a segment that RFC 3168 has the marks of.
//
// RFC 9768 sec 3.1.1: "to request more Accurate ECN feedback the TCP Client (host A) MUST set the TCP flags
// (AE,CWR,ECE) = (1,1,1) in the initial SYN segment."
// RFC 9768 sec 3.1.3: "However, an AccECN Client implementation MUST NOT send a SYN with any combination other than the
// three listed."
// RFC 9768 sec 3.1.4.1: "it SHOULD attempt to negotiate the use of AccECN at least one more time by continuing to set
// all three TCP-ECN flags (AE,CWR,ECE) = (1,1,1) on the first retransmitted SYN"
// RFC 9768 sec 3.1.4.1: "the TCP Client SHOULD send subsequent retransmissions of the SYN with the three TCP-ECN flags
// cleared (AE,CWR,ECE) = (0,0,0)."
// RFC 9768 sec 3.1.5: "MUST NOT send a 'Classic' ECN-setup SYN [RFC3168] with (AE,CWR,ECE) = (0,1,1) and a SYN with
// (AE,CWR,ECE) = (1,1,1) requesting AccECN feedback within the same connection;"
// RFC 9768 sec 3.1.5: "SHOULD set an ECT codepoint in the IP header of packets to indicate to the network that the
// transport is capable and willing to participate in ECN for this packet;"
// RFC 9768 sec 3.2.2.2: "the Data Receiver MUST encode the least significant 3 bits of its r.cep counter into the ACE
// field"
// RFC 9768 sec 3.2.3.2.1: "The TCP Client MUST NOT include an AccECN TCP Option on the SYN."
static embed_bool tcp_out_accecn(TcpOutIo *io, embed_u16 flags, embed_bool fresh)
{
    TcpOutBuildArgs *const a = &io->build_args;
    TcpPcbAccecn *const accecn = &io->ctl.accecn;
    const embed_bool syn = (embed_bool)((flags & IDEMIP_TCP_SYN) != 0u);
    const embed_bool ack = (embed_bool)((flags & IDEMIP_TCP_ACK) != 0u);
    a->accecn_len = 0u;
    if (syn && !ack)
    {
        // Sec 3.1.1: "the TCP Client (host A) MUST set the TCP flags (AE,CWR,ECE) = (1,1,1) in the initial SYN
        // segment." Sec 3.1.4.1 has the first retransmission ask again, and the later ones have (0,0,0).
        const embed_bool asks =
            (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) != 0u && io->ctl.nrtx < TCP_OUT_ACCECN_SYNS);
        a->flags = asks ? (embed_u16)(flags | IDEMIP_TCP_ACE_FLAGS(IDEMIP_TCP_ACE_MASK)) : flags;
        return EMBED_TRUE;
    }
    if (accecn->mode != (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return EMBED_FALSE;
    }
    a->flags = flags;
    if (syn)
    {
        a->flags |= IDEMIP_TCP_ACE_FLAGS(tcp_accecn.syn_ack_ace(accecn));
        tcp_out_accecn_option(io, EMBED_TRUE);
        return EMBED_TRUE;
    }
    if (a->len != 0u || (a->opts & IDEMIP_TCP_OUT_OPT_SACK) != 0u || (flags & IDEMIP_TCP_RST) != 0u)
    {
        // Sec 3.2.2.1 has the handshake encoding on "a pure ACK with no SACK blocks" alone.
        accecn->bits &= (embed_u16)~IDEMIP_TCP_ACCECN_ACK_SYN_ACK;
    }
    a->flags |= IDEMIP_TCP_ACE_FLAGS(tcp_accecn.ace(accecn));
    tcp_out_accecn_option(io, (embed_bool)(a->len == 0u || a->seq == io->vars.snd_nxt));
    if (fresh && (accecn->bits & IDEMIP_TCP_ACCECN_NO_ECT) == 0u)
    {
        // Sec 3.1.5: a sender "SHOULD set an ECT codepoint". RFC 3168 sec 6.1.4 to 6.1.6 still keep it off the other
        // segments, and RFC 9768 sec 3.1.5 has no CWR.
        io->res.ecn = (embed_u8)IDEMIP_ECN_ECT0;
    }
    if (ack)
    {
        tcp_accecn.sent(accecn);
    }
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_TCP_ACCECN

// RFC 3168 sec 6.1, the marks of one outgoing segment. The entry sets ECE and CWR itself, whatever the
// caller put there, and chooses the codepoint of the IP header.
//
// A SYN takes no ECT: "A host MUST NOT set ECT on SYN or SYN-ACK packets." An ECN-setup SYN carries ECE
// and CWR, and an ECN-setup SYN-ACK carries ECE alone, under the rules of tcp_in_ecn_setup. A RST takes
// neither mark.
//
// On a synchronized connection an ACK carries the echo that the receiver owes. Sec 6.1.2: "new data
// packets are transmitted with an ECT codepoint set", and "When only one ECT codepoint is needed by a
// sender for all packets sent on a TCP connection, ECT(0) SHOULD be used." Sec 6.1.4: "pure
// acknowledgement packets ... MUST be sent with the not-ECT codepoint." Sec 6.1.5: "ECN-capable TCP
// implementations MUST NOT set either ECT codepoint (ECT(0) or ECT(1)) in the IP header for
// retransmitted data packets". Sec 6.1.6: "the TCP data sender MUST NOT set either an ECT codepoint or
// the CWR bit on window probe packets." New data starts at SND.NXT, and a probe goes into a shut send
// window. CWR goes "only on the first new data packet" after a reduction.
//
// RFC 3168 sec 5: "Protocols and senders that only require a single ECT codepoint SHOULD use ECT(0)."
// RFC 3168 sec 5.2: "an ECT codepoint MUST NOT be set in a packet unless the loss of that packet in the network would
// be detected by the end nodes and interpreted as an indication of congestion."
// RFC 3168 sec 5.2: ""pure" ACK packets MUST NOT indicate ECN-Capability."
// RFC 3168 sec 6.1.1: "that host MUST correctly set/clear the CWR TCP bit on all subsequent packets in the connection."
// RFC 3168 sec 6.1.2: "the CWR bit in the TCP header SHOULD NOT be set on retransmitted packets."
// RFC 3168 sec 6.1.5: "a legitimate TCP data sender MUST NOT set an ECT codepoint on retransmitted data packets,"
void idemip_tcp_out_ecn(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.ecn = (embed_u8)IDEMIP_ECN_NOT_ECT;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    TcpOutBuildArgs *a = &io->build_args;
    const embed_bool ecn_ok = ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    // Explicit cast narrows the mask result, which keeps the other bits of the flags.
    embed_u16 flags = (embed_u16)(a->flags & ~(IDEMIP_TCP_AE | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR));
    const embed_bool fresh = (embed_bool)(a->len != 0u && a->seq == io->vars.snd_nxt && io->vars.snd_wnd != 0u);
#if IDEMIP_ENABLE_TCP_ACCECN
    if (tcp_out_accecn(io, flags, fresh))
    {
        return;
    }
#endif
    if ((flags & IDEMIP_TCP_RST) != 0u)
    {
        a->flags = flags;
        return;
    }
    if ((flags & IDEMIP_TCP_SYN) != 0u)
    {
#if IDEMIP_ENABLE_TCP_ACCECN
        // tcp_out_accecn has the SYN.
        flags |= ecn_ok ? (embed_u16)IDEMIP_TCP_ECE : 0u;
#else
        if ((flags & IDEMIP_TCP_ACK) == 0u && (io->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) != 0u)
        {
            flags |= (embed_u16)(IDEMIP_TCP_ECE | IDEMIP_TCP_CWR);
        }
        else if ((flags & IDEMIP_TCP_ACK) != 0u && ecn_ok)
        {
            flags |= (embed_u16)IDEMIP_TCP_ECE;
        }
#endif
        a->flags = flags;
        return;
    }
    if ((flags & IDEMIP_TCP_ACK) != 0u)
    {
        flags |= tcp_out_echo(io);
    }
    if (ecn_ok && fresh)
    {
#if IDEMIP_ENABLE_TCP_ACCECN
        // RFC 3168 sec 6.1.1: "If a host has received at least one non-ECN-setup SYN or non-ECN-setup SYN-ACK packet,
        // then it SHOULD NOT set ECT on data packets."
        const embed_bool ect = (embed_bool)((io->ctl.accecn.bits & IDEMIP_TCP_ACCECN_NO_ECT) == 0u);
        io->res.ecn = ect ? (embed_u8)IDEMIP_ECN_ECT0 : (embed_u8)IDEMIP_ECN_NOT_ECT;
#else
        io->res.ecn = (embed_u8)IDEMIP_ECN_ECT0;
#endif
        if ((io->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u)
        {
            flags |= (embed_u16)IDEMIP_TCP_CWR;
            io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_CWR_OWED;
        }
    }
    a->flags = flags;
}

// RFC 9293 sec 3.8.5. "The method employs an urgent field that is carried in all segments transmitted", and "The
// absence of this flag indicates that there is no urgent data outstanding." So each segment before SND.UP has the URG
// bit, with the octets from its first one to "the octet following the urgent data" (MUST-62).
//
// Urgent data can have any length (MUST-31), and the field has 16 bits. A distance past the field goes out as the
// largest one: each octet up to there is urgent, and the next segments move the pointer on. The low 16 bits of the
// distance are the pointer of other data.
//
// With no urgent data left, SND.UP follows SND.UNA. One that stays behind comes ahead again after half of the sequence
// space. A SYN has no urgent bit, because sec 3.10.2 sends it "with the data segments", and a RST has none.
void idemip_tcp_out_urgent(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_URGENT
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    TcpOutBuildArgs *a = &io->build_args;
    // Explicit cast narrows the mask result, which keeps the other bits of the flags.
    a->flags = (embed_u16)(a->flags & ~IDEMIP_TCP_URG);
    a->up = 0u;
    // Explicit casts read a distance in the sequence space as signed: at or below zero is behind.
    if ((embed_i32)(io->vars.snd_up - io->vars.snd_una) <= 0)
    {
        io->vars.snd_up = io->vars.snd_una;
        return;
    }
    const embed_u32 ahead = io->vars.snd_up - a->seq;
    if ((embed_i32)ahead <= 0 || (a->flags & (IDEMIP_TCP_SYN | IDEMIP_TCP_RST)) != 0u)
    {
        return;
    }
    a->flags |= (embed_u16)IDEMIP_TCP_URG;
    // Explicit cast narrows a distance that the test holds at 16 bits.
    a->up = (ahead > 0xFFFFu) ? (embed_u16)0xFFFFu : (embed_u16)ahead;
#endif
}

// RFC 3168 sec 6.1.2: "TCP should not react to congestion indications more than once every window of
// data". True when a reduction already covers the window that SND.UNA is in: fast recovery, or the
// octets that ecn_recover has from the last reduction. The test is the one RFC 6582 sec 3.2 step 2
// makes, "the acknowledgment 'ack_number' covers more than recover when ack_number - 1 > recover". The
// recover of RFC 6582 is no sign of a reduction: a lone probe and a smaller path set it with none.
static embed_bool tcp_out_window_cut(const TcpOutIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        return EMBED_TRUE;
    }
    return (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_ECN_RECOVER_SET) != 0u &&
                        (embed_i32)(io->vars.snd_una - 1u - io->ctl.ecn_recover) <= 0);
}

// RFC 3168 sec 6.1.2, the sender's response to an ECN-Echo ACK. "The indication of congestion should
// be treated just as a congestion loss in non-ECN-Capable TCP. That is, the TCP source halves the
// congestion window "cwnd" and reduces the slow start threshold "ssthresh"." RFC 5681 sec 3.1 gives the
// threshold for a loss, equation (4), "ssthresh = max (FlightSize / 2, 2*SMSS)". cwnd comes down to it
// and never goes up: "The sending TCP SHOULD NOT increase the congestion window in response to the
// receipt of an ECN-Echo ACK packet."
//
// With cwnd at one segment, "the sending TCP MUST reset the retransmit timer on receiving the ECN-Echo
// packet when the congestion window is one", and "will then be able to send a new packet only when the retransmit timer
// expires." A connection that did not negotiate ECN changes nothing.
//
// RFC 9438 sec 4.6: "If congestion events indicated by ECN-Echo ACKs persist, a sender with a _cwnd_ of 1 SMSS MUST
// reduce its sending rate even further." That timer is the way that the section gives.
//
// RFC 9768 sec 4 has a CE mark in the AccECN feedback take the place of the ECN-Echo, and "the requirements to set the
// CWR flag no longer apply".
// RFC 9768 sec 3.1.5: "MUST NOT set CWR to indicate that it has received and responded to indications of congestion."
// RFC 3168 sec 5: "the congestion control algorithms followed at the end-systems MUST be essentially the same as the
// congestion control response to a *single* dropped packet."
void idemip_tcp_out_cc_ecn(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
#if IDEMIP_ENABLE_TCP_ACCECN
    const embed_bool accurate = (embed_bool)(io->ctl.accecn.mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON);
#else
    const embed_bool accurate = EMBED_FALSE;
#endif
    if (!accurate && (io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) == 0u)
    {
        return;
    }
    const embed_u32 smss = io->timer_args.smss;
    if (io->ctl.cwnd <= smss)
    {
        if (io->ctl.rto == 0u)
        {
            io->ctl.rto = (embed_u32)IDEMIP_TCP_RTO_INIT_MS;
        }
        io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
        io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_ECN_HOLD;
#if IDEMIP_ENABLE_TCP_RACK
        // The loss probe of RFC 8985 sec 7.3 can have new data, so the retransmission timer takes its place.
        io->ctl.rack_timer = (embed_u8)IDEMIP_TCP_RACK_TIMER_NONE;
        io->ctl.rack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
#endif
    }
    if (tcp_out_window_cut(io))
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_CUBIC
    // RFC 9438 sec 4.6: "CUBIC MUST continue to reduce _cwnd_ in response to congestion events detected
    // by ECN-Echo ACKs until it reaches a value of 1 SMSS."
    const embed_u32 cut = tcp_out_cc_cut(io);
    const embed_u32 lowest = (cut > smss) ? cut : smss;
#else
    (void)tcp_out_cc_cut(io);
    const embed_u32 lowest = io->ctl.ssthresh;
#endif
    if (io->ctl.cwnd > lowest)
    {
        io->ctl.cwnd = lowest;
    }
    io->ctl.bytes_acked = 0u;
    tcp_out_cwr_owed(io);
}

// RFC 9293 sec 3.7.1 MUST-16: "Eff.snd.MSS = min(SendMSS+20, MMS_S) - TCPhdrsize - IPoptionsize",
// where "TCPhdrsize is the size of the fixed TCP header and any options". RFC 6691 sec 2 states the
// same rule: "the sender MUST reduce the TCP data length to account for any IP or TCP options that it
// is including in the packets that it sends". The option length comes from the encoder that build
// writes with, so this entry subtracts what build puts on the wire.
//
// The MSS Option value takes the other half of RFC 6691 sec 2: "the MTU value SHOULD be decreased by
// only the size of the fixed IP and TCP headers". MUST-67 holds it at "MMS_R - 20", and MMS_R is
// EMTU_R less the fixed IP header. A bound that leaves no data octet is ERR, since no segment fits it.
//
// RFC 1191 sec 3.1: "hosts SHOULD no longer lower the value they send"
void idemip_tcp_out_mss(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.eff_snd_mss = 0u;
    io->res.mss_option = 0u;
#if IDEMIP_ENABLE_TCP_EFF_MSS
    const TcpOutMssArgs *m = &io->mss_args;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || m->sack_blocks > (embed_u8)IDEMIP_TCP_SACK_BLOCKS_MAX ||
        (m->ip_version != 4u && m->ip_version != 6u))
    {
        return;
    }
    const embed_bool v6 = (m->ip_version == 6u) ? EMBED_TRUE : EMBED_FALSE;
    const embed_u32 ip_hdr = v6 ? (embed_u32)IDEMIP_IPV6_HDR_LEN : (embed_u32)IDEMIP_IPV4_HDR_LEN;
    // MUST-15: "If an MSS Option is not received at connection setup, TCP implementations MUST assume
    // a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for IPv6".
    const embed_u32 fallback = v6 ? (embed_u32)IDEMIP_IPV6_DEFAULT_SEND_MSS : (embed_u32)IDEMIP_IPV4_DEFAULT_SEND_MSS;
    const embed_u32 send_mss = (m->send_mss != 0u) ? (embed_u32)m->send_mss : fallback;
    // A data segment carries no SYN, so the encoder leaves out the kinds that only a SYN carries.
    TcpOutBuildArgs seg;
    mmgr_buf_zero(&seg, EMBED_SIZEOF(seg));
    seg.flags = (embed_u16)IDEMIP_TCP_ACK;
    seg.opts = m->opts;
#if IDEMIP_ENABLE_TCP_ACCECN
    // The counters can change before the segment goes, so the longest option keeps its place.
    seg.accecn_len = IDEMIP_TCP_OPT_ACCECN_LEN;
#endif
    seg.sack_blocks = m->sack_blocks;
    const embed_u16 opts_len = tcp_out_opts_len(&seg);
    if (opts_len > (embed_u16)IDEMIP_TCP_OPTS_MAX)
    {
        return;
    }
    // Explicit casts widen the sixteen-bit operands to the thirty-two bits of the sums below
    const embed_u32 top = (send_mss + (embed_u32)IDEMIP_TCP_HDR_LEN < (embed_u32)m->mms_s)
                              ? send_mss + (embed_u32)IDEMIP_TCP_HDR_LEN
                              : (embed_u32)m->mms_s;
    const embed_u32 cost = (embed_u32)IDEMIP_TCP_HDR_LEN + (embed_u32)opts_len + (embed_u32)m->ip_opts_len;
    if (top <= cost || (embed_u32)m->emtu_r <= ip_hdr + (embed_u32)IDEMIP_TCP_HDR_LEN)
    {
        return;
    }
    // Explicit cast narrows both, which MMS_S and EMTU_R hold below 65536 as sixteen-bit operands
    io->res.eff_snd_mss = (embed_u16)(top - cost);
    io->res.mss_option = (embed_u16)((embed_u32)m->emtu_r - ip_hdr - (embed_u32)IDEMIP_TCP_HDR_LEN);
    io->status = IDEMIP_OK;
#endif
}

// --- the segments that go out ----------------------------------------------------------

void idemip_tcp_out_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    const TcpOutBindArgs *const units = &io->bind_args;
    const embed_bool whole =
        (embed_bool)(units->output != EMBED_NULL && units->tcp_pcb != EMBED_NULL && units->netif != EMBED_NULL);
    mmgr_buf_zero(&TCP_OUT_CTX(work)->units, EMBED_SIZEOF(TCP_OUT_CTX(work)->units));
    if (whole)
    {
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &TCP_OUT_CTX(work)->units, .src = units,
                   .bytes = EMBED_SIZEOF(TCP_OUT_CTX(work)->units));
    }
    io->status = whole ? IDEMIP_OK : IDEMIP_ERR;
#endif
}

#if IDEMIP_ENABLE_IP_OUTPUT

/** @brief How the segment in build_args goes out: the IP header that it gets, and its signature. */
typedef struct
{
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const Ip4SourceRoute *route;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
    embed_u8 label_len; // the octets that it adds to a header, after tcp_out_path
#endif
#if IDEMIP_ENABLE_TCP_AO
    TcpPcbAo *ao; // null for no signature
    embed_u32 iss;
    embed_u32 irs;
#endif
    embed_u32 now_ms;
    embed_u32 tsecr;           // with echo, the TSval of the segment that a reset answers
    embed_u16 mtu;             // the MTU of the path, after tcp_out_path
    embed_u32 smss;            // Eff.snd.MSS of a segment with no SACK block, after tcp_out_path
    embed_u32 room;            // the octets of TCP that one packet of the path has, its options included
    embed_bool again;          // each octet of the segment went out before
    embed_bool noted;          // RFC 8985 has the segment in its table already
    embed_bool probe;          // the segment is a probe, so the MTU of the path is no bound of it (RFC 4821 sec 9)
    embed_bool echo;           // a reset has the timestamps of RFC 7323 sec 5.2
    IdemIpOutputAdvice advice; // what the connection knows of its path, for the next tcp_out_path alone
    embed_u8 tos;
    embed_u8 ttl;
    embed_u8 netif;
} TcpOutWay;

static void tcp_out_bump(embed_u8 *work, IdemIpStatsCounter id)
{
    embed_u8 *const counters = TCP_OUT_CTX(work)->units.stats;
    if (counters == EMBED_NULL)
    {
        return;
    }
    IDEMIP_STATS_IO(counters)->ctr_args.id = id;
    IDEMIP_STATS_IO(counters)->ctr_args.value = 1u;
    Stats.bump(counters);
}

#if IDEMIP_ENABLE_TCP_AO

// RFC 5925 sec 7.4. False where the segment must not go: no key signs it.
static embed_bool tcp_out_sign(embed_u8 *work, const TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    embed_u8 *const keys = TCP_OUT_CTX(work)->units.tcp_ao;
    if (way->ao == EMBED_NULL || !way->ao->on)
    {
        return EMBED_TRUE;
    }
    if (keys == EMBED_NULL)
    {
        return EMBED_FALSE;
    }
    IDEMIP_TCP_AO_IO(keys)->seg_args = (TcpAoSegArgs){.seg = io->build_args.buf,
                                                      .state = way->ao,
                                                      .local_ip = io->build_args.local_ip,
                                                      .remote_ip = io->build_args.remote_ip,
                                                      .len = io->res.built,
                                                      .iss = way->iss,
                                                      .irs = way->irs,
                                                      .ip_version = io->build_args.ip_version};
    TcpAo.sign(keys);
    return (embed_bool)(IDEMIP_TCP_AO_IO(keys)->status == IDEMIP_OK);
}

#endif

// Build the segment in build_args, sign it and send it. RFC 1191 sec 3 has DF in each datagram of a host that does Path
// MTU Discovery. RFC 4007 sec 6 has a link-local peer on the link of the interface alone, and each other peer has the
// path that the routing rules give.
// The TTL is the one of the TCB (RFC 9293 MUST-49), and the Differentiated Services field of the TCB goes to IP with no
// change (RFC 9293 SHLD-22).
static void tcp_out_emit(embed_u8 *work, const TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const TcpOutBindArgs *const units = &TCP_OUT_CTX(work)->units;
    OutputIo *const send = IDEMIP_OUTPUT_IO(units->output);
    TcpOutBuildArgs *const a = &io->build_args;
    a->buf = work + IDEMIP_TCP_OUT_OFF_SEG;
    a->cap = (embed_u16)IDEMIP_TCP_OUT_SEG_BYTES;
    idemip_tcp_out_build(work);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_AO
    if (!tcp_out_sign(work, way))
    {
        io->status = IDEMIP_ERR;
        return;
    }
#endif
    send->now_ms = way->now_ms;
#if IDEMIP_ENABLE_IPV4
    if (a->ip_version == (embed_u8)IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        const embed_u32 dst =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->remote_ip, .width = MMGR_ENDIAN_32);
        const embed_bool link = (embed_bool)(idemip_ip4_addr_type(dst) == IDEMIP_IP4_TYPE_LINK_LOCAL);
        // Explicit cast narrows the read to its width.
        send->send4_args = (OutputSend4Args){
            .payload = a->buf,
            .dst = dst,
            .src = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->local_ip, .width = MMGR_ENDIAN_32),
            .payload_len = io->res.built,
            .proto = IDEMIP_IP4_PROTO_TCP,
            .tos = way->tos,
            .ttl = way->ttl,
            .netif = link ? way->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY,
            .probe = way->probe,
            .df = EMBED_TRUE};
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
        send->send4_args.route = (way->route != EMBED_NULL && way->route->count != 0u) ? way->route : EMBED_NULL;
#endif
#if IDEMIP_ENABLE_IP4_SECURITY
        send->send4_args.label = way->label;
#endif
        Output.send4(units->output);
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (a->ip_version == (embed_u8)IDEMIP_IP6_VERSION)
    {
        const embed_bool link = (embed_bool)(idemip_ip6_addr_type(a->remote_ip) == IDEMIP_IP6_TYPE_LINK_LOCAL);
        send->send6_args = (OutputSend6Args){.payload = a->buf,
                                             .dst = a->remote_ip,
                                             .src = a->local_ip,
                                             .payload_len = io->res.built,
                                             .proto = IDEMIP_IP6_NH_TCP,
                                             .netif = link ? way->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY,
                                             .traffic_class = way->tos,
                                             .hop_limit = way->ttl,
                                             .probe = way->probe,
                                             .df = EMBED_TRUE};
        Output.send6(units->output);
    }
#endif
    io->status = send->status;
    if (io->status == IDEMIP_OK)
    {
        // RFC 4022 sec 3: tcpOutSegs has each segment, "excluding those containing only retransmitted octets", which
        // tcpRetransSegs has. tcpOutRsts has the ones with the RST flag.
        tcp_out_bump(work, way->again ? IDEMIP_STAT_TCP_RETRANS_SEGS : IDEMIP_STAT_TCP_OUT_SEGS);
        tcp_sack.sent(&io->ctl);
        if ((a->flags & IDEMIP_TCP_RST) != 0u)
        {
            tcp_out_bump(work, IDEMIP_STAT_TCP_OUT_RSTS);
        }
    }
}

// The TCB into the operands, and its identity into the segment and the IP header. False where no such TCB is open.
static embed_bool tcp_out_load(embed_u8 *work, embed_u16 pcb, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    embed_u8 *const pcbs = TCP_OUT_CTX(work)->units.tcp_pcb;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(pcbs);
    tp->pcb_args.index = pcb;
    TcpPcb.load(pcbs);
    if (tp->status != IDEMIP_OK)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &io->vars, .src = &tp->vars, .bytes = EMBED_SIZEOF(io->vars));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &io->ctl, .src = &tp->ctl, .bytes = EMBED_SIZEOF(io->ctl));
    io->state = tp->state;
    TcpOutBuildArgs *const a = &io->build_args;
    a->local_ip = tp->info.local_ip;
    a->remote_ip = tp->info.remote_ip;
    a->local_port = tp->info.local_port;
    a->remote_port = tp->info.remote_port;
    a->ip_version = tp->info.ip_version;
    a->ack = tp->vars.rcv_nxt;
    a->wnd = tp->vars.rcv_wnd;
    a->rcv_scale = tp->ctl.rcv_scale;
    way->netif = idemip_pin_netif(tp->info.pin);
    way->tos = tp->info.tos;
    way->ttl = tp->info.ttl;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    way->route = tp->info.route;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    way->label = tp->info.label;
#endif
#if IDEMIP_ENABLE_TCP_AO
    way->ao = &io->ctl.ao;
    way->iss = tp->vars.iss;
    way->irs = tp->vars.irs;
#endif
    return EMBED_TRUE;
}

static void tcp_out_store(embed_u8 *work, embed_u16 pcb)
{
    const TcpOutIo *const io = TCP_OUT_IO(work);
    embed_u8 *const pcbs = TCP_OUT_CTX(work)->units.tcp_pcb;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(pcbs);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &tp->vars, .src = &io->vars, .bytes = EMBED_SIZEOF(tp->vars));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &tp->ctl, .src = &io->ctl, .bytes = EMBED_SIZEOF(tp->ctl));
    tp->state = io->state;
    tp->pcb_args.index = pcb;
    TcpPcb.store(pcbs);
}

// The two sockets of the segment in @p a, which the generator takes.
static void tcp_out_isn_pair(TcpIsnIo *isn, const TcpOutBuildArgs *a, embed_u32 now_ms)
{
    isn->gen_args = (TcpIsnGenArgs){.local_ip = a->local_ip,
                                    .remote_ip = a->remote_ip,
                                    .now_ms = now_ms,
                                    .local_port = a->local_port,
                                    .remote_port = a->remote_port,
                                    .ip_version = a->ip_version};
}

// RFC 7323 sec 5.4: the clock of the timestamps has an offset for each connection. It is zero with no generator.
static embed_u32 tcp_out_ts_offset(embed_u8 *work)
{
    const TcpOutBuildArgs *const a = &TCP_OUT_IO(work)->build_args;
    embed_u8 *const generator = TCP_OUT_CTX(work)->units.tcp_isn;
    if (generator == EMBED_NULL)
    {
        return 0u;
    }
    tcp_out_isn_pair(IDEMIP_TCP_ISN_IO(generator), a, 0u);
    TcpIsn.ts_offset(generator);
    return IDEMIP_TCP_ISN_IO(generator)->ts_offset;
}

// The options of a segment with no SYN. RFC 7323 sec 3.2 has the timestamps in each one. RFC 5925 sec 7.6 has the
// signature before the SACK blocks, and those take the place that stays: "SACK options SHOULD be included in all ACKs
// which do not ACK the highest sequence number in the data receiver's queue" (RFC 2018 sec 4).
//
// RFC 2018 sec 4: "If the data receiver generates SACK options under any circumstance, it SHOULD generate them under
// all permitted circumstances."
// RFC 2018 sec 4: "If the data receiver has not received a SACK-Permitted option for a given connection, it MUST NOT
// send SACK options on that connection."
// RFC 7323 sec 3.2: "the TSopt MUST be sent in every non-<RST> segment for the duration of the connection,"
// RFC 7323 sec 5.2: "a Timestamps option SHOULD be included in the <RST>."
static void tcp_out_kinds(TcpOutIo *io)
{
    TcpOutBuildArgs *const a = &io->build_args;
    a->opts |= ((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u) ? (embed_u16)IDEMIP_TCP_OUT_OPT_TS : 0u;
#if IDEMIP_ENABLE_TCP_AO
    a->opts |= io->ctl.ao.on ? (embed_u16)IDEMIP_TCP_OUT_OPT_AO : 0u;
#endif
    if ((a->flags & IDEMIP_TCP_RST) == 0u && (io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u)
    {
        const embed_u8 blocks = tcp_sack.blocks(&io->ctl, io->vars.rcv_nxt);
        // The Kind, the Length and two NOPs go with the blocks. The options before them take 28 octets at most.
        const embed_u32 room = (embed_u32)IDEMIP_TCP_OPTS_MAX - tcp_out_opts_octets(a) - IDEMIP_TCP_OPT_LEN_MIN - 2u;
        const embed_u32 most = room >> IDEMIP_TCP_SACK_BLOCK_SHIFT;
        // Explicit cast narrows a count that is 4 at most.
        a->sack_blocks = (blocks < most) ? blocks : (embed_u8)most;
        a->opts |= (a->sack_blocks != 0u) ? (embed_u16)IDEMIP_TCP_OUT_OPT_SACK : 0u;
    }
#if IDEMIP_ENABLE_TCP_ACCECN
    // An ecn finds the room that the option has.
    a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_ACCECN;
#endif
}
// RFC 7323 sec 3.2: "the sender MUST echo a recently received TSval sent by the remote TCP in the TSval field of a
// Timestamps option."
static void tcp_out_options(embed_u8 *work, embed_u32 now_ms)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutBuildArgs *const a = &io->build_args;
    tcp_out_kinds(io);
    if ((a->opts & IDEMIP_TCP_OUT_OPT_TS) != 0u)
    {
        a->tsval = now_ms + tcp_out_ts_offset(work);
        a->tsecr = io->ctl.ts_recent;
    }
}

// RFC 9293 sec 3.7.1: the MSS option is "MMS_R - 20". An interface that the table does not have gives no option, and
// the peer then has the default of MUST-15.
// Each SYN has it (RFC 9293 SHLD-5), from the MTU of the interface (RFC 9293 SHLD-6).
//
// RFC 8200 sec 8.3: "an upper-layer protocol must take into account the larger size of the IPv6 header relative to the
// IPv4 header."
// RFC 8200 sec 8.3: "the MSS must be computed as the maximum packet size minus 60 octets,"
static void tcp_out_mss_option(embed_u8 *work, embed_u8 netif)
{
    TcpOutBuildArgs *const a = &TCP_OUT_IO(work)->build_args;
    embed_u8 *const interfaces = TCP_OUT_CTX(work)->units.netif;
    const embed_u16 headers = (embed_u16)(IDEMIP_TCP_HDR_LEN + ((a->ip_version == (embed_u8)IDEMIP_IP4_VERSION)
                                                                    ? (embed_u32)IDEMIP_IPV4_HDR_LEN
                                                                    : (embed_u32)IDEMIP_IPV6_HDR_LEN));
    NetifIo *const nf = IDEMIP_NETIF_IO(interfaces);
    nf->if_args.index = netif;
    Netif.get(interfaces);
    if (nf->status == IDEMIP_OK && nf->mtu > headers)
    {
        a->mss = (embed_u16)(nf->mtu - headers);
        a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_MSS;
    }
}

// The octets of IP and TCP headers in each packet of the connection, with no TCP option.
static embed_u32 tcp_out_headers(const TcpOutBuildArgs *a, const TcpOutWay *way)
{
    embed_u32 headers = (a->ip_version == (embed_u8)IDEMIP_IP4_VERSION) ? IDEMIP_IPV4_HDR_LEN : IDEMIP_IPV6_HDR_LEN;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    // Explicit cast narrows the octets of an option, which are 40 at most.
    headers += (way->route->count != 0u) ? (embed_u32)IDEMIP_IP4_ROUTE_BYTES(way->route->count) : 0u;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    headers += way->label_len;
#endif
    (void)way;
    return headers + IDEMIP_TCP_HDR_LEN;
}

// RFC 9293 sec 3.7.1 MUST-16, Eff.snd.MSS of the segments of this connection:
//
//   "Eff.snd.MSS = min(SendMSS+20, MMS_S) - TCPhdrsize - IPoptionsize"
//
// RFC 6691 sec 3 has the options come off it. The timestamps and the authentication option are in each segment. The
// SACK blocks and the AccECN Option come and go, so a segment with one of them has fewer octets of data. RFC 4821
// sec 7.1 has eff_pmtu hold the packet too, after a black hole. A path too small for one octet gives one, because a
// segment with no data makes no progress.
//
// RFC 8201 sec 5.4: "A packetization layer (e.g., TCP) must use the PMTU for the path(s) in use by a connection".
// RFC 4821 sec 7.1: "the Packetization Layer SHOULD create packets of a size less than or equal to eff_pmtu."
// RFC 4821 sec 8: "Packetization Layers SHOULD avoid sending messages that will require fragmentation"
//
// RFC 8201 sec 5.4: "it should not send segments that would result in packets larger than the PMTU, except to probe
// during PMTU Discovery (this probe packet must not be fragmented to the PMTU)."
//
// RFC 8201 sec 5.4: "A TCP implementation must also store the Maximum Segment Size (MSS) value received from its peer,
// which represents the EMTU_R, the largest packet that can be reassembled by the receiver, and must not send any
// segment larger than this MSS, regardless of the PMTU."
static void tcp_out_sizes(embed_u8 *work, TcpOutWay *way)
{
    const TcpOutIo *const io = TCP_OUT_IO(work);
    const TcpOutBuildArgs *const a = &io->build_args;
    TcpOutBuildArgs seg = {.flags = (embed_u16)IDEMIP_TCP_ACK};
    seg.opts = ((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u) ? (embed_u16)IDEMIP_TCP_OUT_OPT_TS : 0u;
#if IDEMIP_ENABLE_TCP_AO
    seg.opts |= io->ctl.ao.on ? (embed_u16)IDEMIP_TCP_OUT_OPT_AO : 0u;
#endif
    const embed_u32 headers = tcp_out_headers(a, way);
    const embed_u32 known = (io->ctl.eff_pmtu != 0u && io->ctl.eff_pmtu < way->mtu) ? io->ctl.eff_pmtu : way->mtu;
    const embed_u32 path = (known > headers) ? known - headers : 0u;
    embed_u32 most = (io->ctl.mss < path) ? io->ctl.mss : path;
    most = (most < IDEMIP_TCP_OUT_SEG_BYTES - 60u) ? most : IDEMIP_TCP_OUT_SEG_BYTES - 60u;
    const embed_u32 options = tcp_out_opts_len(&seg);
    way->smss = (most > options) ? most - options : 1u;
    way->room = way->smss + options;
    way->probe = EMBED_FALSE;
}

// The path of the connection that is loaded. RFC 1122 sec 3.2.1.8 (c): with a source route, the segment goes to the
// first hop. A size that the search of the connection found goes on the path first, and each connection of the path
// reads it at its next look.
//
// RFC 4821 sec 4: "If PLPMTUD updates the MTU for a particular path, all Packetization Layer sessions that share the
// path representation (as described in Section 5.2) SHOULD be notified to make use of the new MTU and make the required
// congestion control adjustments."
// RFC 8201 sec 5.2: "The packetization layers must be notified about decreases in the PMTU."
// RFC 8201 sec 5.2: "Any packetization layer instance (for example, a TCP connection) that is actively using the path
// must be notified if the PMTU estimate is decreased."
// RFC 8201 sec 5.2: "even if the Packet Too Big message contains an Original Packet Header that refers to a UDP packet,
// the TCP layer must be notified if any of its connections use the given path."
static embed_bool tcp_out_path(embed_u8 *work, TcpOutWay *way)
{
    embed_u8 *const output = TCP_OUT_CTX(work)->units.output;
    OutputIo *const send = IDEMIP_OUTPUT_IO(output);
    TcpPcbCtl *const ctl = &TCP_OUT_IO(work)->ctl;
    const TcpOutBuildArgs *const a = &TCP_OUT_IO(work)->build_args;
    const embed_bool share = (embed_bool)((ctl->tx & IDEMIP_TCP_TX_FOUND) != 0u);
    ctl->tx = (embed_u16)(ctl->tx & ~IDEMIP_TCP_TX_FOUND);
    send->found_mtu = ctl->eff_pmtu;
    const IdemIpOutputAdvice advice = way->advice;
    way->advice = IDEMIP_OUTPUT_ADVICE_NONE;
    send->now_ms = way->now_ms;
    send->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IPV4
    if (a->ip_version == (embed_u8)IDEMIP_IP4_VERSION)
    {
        // Explicit cast narrows the read to its width.
        embed_u32 dst =
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->remote_ip, .width = MMGR_ENDIAN_32);
#if IDEMIP_ENABLE_IP4_SOURCE_ROUTE
        dst = (way->route->count != 0u) ? way->route->hop[0] : dst;
#endif
        const embed_bool link = (embed_bool)(idemip_ip4_addr_type(dst) == IDEMIP_IP4_TYPE_LINK_LOCAL);
        // Explicit cast narrows the read to its width.
        send->path4_args = (OutputPath4Args){
            .dst = dst,
            .src = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->local_ip, .width = MMGR_ENDIAN_32),
            .tos = way->tos,
            .netif = link ? way->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY,
#if IDEMIP_ENABLE_IP4_SECURITY
            .last = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = a->remote_ip, .width = MMGR_ENDIAN_32),
            .label = way->label,
#endif
            .advice = advice};
        if (share)
        {
            Output.mtu4(output);
        }
        Output.path4(output);
#if IDEMIP_ENABLE_IP4_SECURITY
        way->label_len = send->path.label_len;
#endif
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (a->ip_version == (embed_u8)IDEMIP_IP6_VERSION)
    {
        const embed_bool link = (embed_bool)(idemip_ip6_addr_type(a->remote_ip) == IDEMIP_IP6_TYPE_LINK_LOCAL);
        const embed_bool any = (embed_bool)(idemip_ip6_addr_type(a->local_ip) == IDEMIP_IP6_TYPE_UNSPECIFIED);
        send->path6_args = (OutputPath6Args){.dst = a->remote_ip,
                                             .src = any ? EMBED_NULL : a->local_ip,
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
                                             .prefer = TCP_OUT_IO(work)->run_args.prefer,
#endif
                                             .netif = link ? way->netif : (embed_u8)IDEMIP_OUTPUT_NETIF_ANY,
                                             .advice = advice};
        if (share)
        {
            Output.mtu6(output);
        }
        Output.path6(output);
    }
#endif
    // With no path, the segments keep the size that each path takes, until one is there or the timers end the
    // connection.
    const embed_bool found = (embed_bool)(send->status == IDEMIP_OK);
    const embed_u16 least = (a->ip_version == (embed_u8)IDEMIP_IP4_VERSION) ? (embed_u16)IDEMIP_IPV4_MIN_MTU
                                                                            : (embed_u16)IDEMIP_IPV6_MIN_MTU;
    way->mtu = found ? send->path.mtu : least;
    way->netif = found ? send->path.netif : way->netif;
    if (found)
    {
        const embed_u16 old = tcp_out_pmtu_now(ctl);
        ctl->path_mtu = way->mtu;
        tcp_out_pmtu_scale(TCP_OUT_IO(work), old, tcp_out_pmtu_now(ctl));
    }
    tcp_out_sizes(work, way);
    return found;
}

// RFC 7323 sec 5.2: "if the segment causing the <RST> to be generated contains a Timestamps option, the <RST> should
// also contain a Timestamps option." RFC 7323 sec 5.2: "In the <RST> segment, SEG.TSecr SHOULD be set to SEG.TSval from
// the incoming segment and SEG.TSval SHOULD be set to zero."
//
// RFC 7323 sec 3.2: "and SHOULD be sent in an <RST> segment"
static void tcp_out_reset_stamp(embed_u8 *work, const TcpOutWay *way)
{
    TcpOutBuildArgs *const a = &TCP_OUT_IO(work)->build_args;
    if (way->echo)
    {
        a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_TS;
        a->tsval = 0u;
        a->tsecr = way->tsecr;
    }
}

// One segment of the connection that is loaded, with no data.
static void tcp_out_bare(embed_u8 *work, const TcpOutWay *way, embed_u32 seq, embed_u16 flags)
{
    TcpOutBuildArgs *const a = &TCP_OUT_IO(work)->build_args;
    a->seq = seq;
    a->flags = flags;
    a->opts = 0u;
    a->data = EMBED_NULL;
    a->len = 0u;
    tcp_out_options(work, way->now_ms);
    tcp_out_reset_stamp(work, way);
    idemip_tcp_out_ecn(work);
#if IDEMIP_ENABLE_TCP_URGENT
    idemip_tcp_out_urgent(work);
#endif
    tcp_out_emit(work, way);
}

// --- the SYN exchange --------------------------------------------------------------------------------

#if IDEMIP_ENABLE_TCP_FASTOPEN

static embed_u32 tcp_out_data_end(embed_u8 *work);
static void tcp_out_gather(embed_u8 *work, embed_u8 *to, embed_u32 seq, embed_u32 len);
static void tcp_out_release(embed_u8 *work, embed_bool every);

// The path of the connection that is loaded, for the cookie cache.
static TcpPcbIo *tcp_out_fastopen_path(embed_u8 *work, embed_u32 now_ms)
{
    const TcpOutBuildArgs *const a = &TCP_OUT_IO(work)->build_args;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(TCP_OUT_CTX(work)->units.tcp_pcb);
    tp->cookie.args = (TcpPcbFastOpenArgs){.local_ip = a->local_ip,
                                           .remote_ip = a->remote_ip,
                                           .now_ms = now_ms,
                                           .remote_port = a->remote_port,
                                           .ip_version = a->ip_version};
    return tp;
}

// The Fast Open option of a SYN. RFC 7413 sec 4.2.1: "Any client attempting TFO MUST first request a cookie from the
// server", which is the option with no cookie. True where the SYN has a cookie, and the data can then go in it.
//
// RFC 7413 sec 4.2.2: "when the SYN timer fires, the client SHOULD retransmit a SYN packet without data and Fast Open
// options." sec 4.2.2 too: "If the SYN packet does not have enough option space for the Fast Open option, abort TFO and
// fall back to the regular 3WHS."
static embed_bool tcp_out_fastopen_option(embed_u8 *work, embed_u32 now_ms)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutBuildArgs *const a = &io->build_args;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_FASTOPEN) == 0u || io->ctl.nrtx != 0u)
    {
        return EMBED_FALSE;
    }
    const TcpPcbIo *const tp = tcp_out_fastopen_path(work, now_ms);
    TcpFastopen.get(TCP_OUT_CTX(work)->units.tcp_pcb);
    const TcpPcbFastOpenInfo *const known = &tp->cookie.info;
    a->fastopen_cookie = known->cookie;
    a->fastopen_len = known->cookie_len;
    a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_FASTOPEN;
    if (known->off || tcp_out_opts_octets(a) > IDEMIP_TCP_OPTS_MAX)
    {
        // Explicit casts narrow the mask results, which keep the other bits.
        a->opts &= (embed_u16)~IDEMIP_TCP_OUT_OPT_FASTOPEN;
        io->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_FASTOPEN;
        return EMBED_FALSE;
    }
    // The SYN,ACK has the MSS of the connection. This one bounds the data of the SYN alone.
    const embed_u16 least =
        (a->ip_version == 6u) ? (embed_u16)IDEMIP_TCP_MSS_DEFAULT_IP6 : (embed_u16)IDEMIP_TCP_MSS_DEFAULT_IP4;
    io->ctl.mss = (known->mss != 0u) ? known->mss : least;
    return (embed_bool)(known->cookie_len != 0u);
}

// The data of a SYN with a cookie. RFC 7413 sec 4.2.2: "Include any data up to the cached server MSS or default 536
// bytes." The options come off that size (RFC 6691 sec 2). The octets that do not fit follow the SYN exchange.
static void tcp_out_fastopen_data(embed_u8 *work, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutBuildArgs *const a = &io->build_args;
    const embed_u32 first = io->vars.iss + 1u;
    const embed_u32 queued = tcp_out_data_end(work) - first;
    const embed_u32 options = tcp_out_opts_len(a);
    tcp_out_sizes(work, way);
    const embed_u32 most = (way->room > options) ? way->room - options : 0u;
    const embed_u32 len = (queued < most) ? queued : most;
    if (len == 0u)
    {
        return;
    }
    embed_u8 *const to = work + IDEMIP_TCP_OUT_OFF_SEG + IDEMIP_TCP_HDR_LEN + options;
    tcp_out_gather(work, to, first, len);
    a->data = to;
    // Explicit cast narrows the octets, which the segment region bounds.
    a->len = (embed_u16)len;
    a->flags |= (len == queued) ? (embed_u16)IDEMIP_TCP_PSH : 0u; // RFC 9293 sec 3.9.1.2 MUST-61
}

// RFC 7413 sec 4.1.3.1: "The client MUST cache negative responses from the server in order to avoid potential
// connection failures." This one is "no response (SYN-ACK) from the server at all, i.e., connection timeout."
static void tcp_out_fastopen_dead(embed_u8 *work, embed_u32 now_ms)
{
    const TcpOutIo *const io = TCP_OUT_IO(work);
    if (io->state == IDEMIP_TCP_STATE_SYN_SENT && (io->ctl.flags & IDEMIP_TCP_CTL_FASTOPEN) != 0u)
    {
        (void)tcp_out_fastopen_path(work, now_ms);
        TcpFastopen.off(TCP_OUT_CTX(work)->units.tcp_pcb);
    }
}

// The SYN,ACK left data of the SYN. RFC 7413 sec 4.2.2: "The client SHOULD retransmit any unacknowledged data in the
// first ACK packet in step 2." The server did not take the data, which says nothing of congestion, so the window stays.
static void tcp_out_fastopen_left(embed_u8 *work, embed_u32 now_ms)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_u32 una = io->vars.snd_una;
    io->timer_args.now_ms = now_ms;
    idemip_tcp_out_rtx_arm(work); // the data waits for a window or for a place
#if IDEMIP_ENABLE_TCP_RACK
    if (tcp_out_rack_on(io))
    {
        io->rack_args.seq = una;
        io->rack_args.len = io->vars.snd_nxt - una;
        idemip_tcp_out_rack_sent(work);
        io->ctl.rack_seg_flags[io->ctl.rack_tail] |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
        return;
    }
#endif
    io->ctl.high_rxt = una;
    io->ctl.recover = io->vars.snd_nxt - 1u;
    io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
    io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_GO_BACK;
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

// The SYN of the connection that is loaded, or its SYN,ACK. RFC 9293 sec 3.10.1 has "<SEQ=ISS><CTL=SYN>", and sec
// 3.10.7.2 "<SEQ=ISS><ACK=RCV.NXT><CTL=SYN,ACK>". A SYN offers each option that this end uses. A SYN,ACK has the ones
// that the SYN had too (RFC 7323 sec 2.2 and sec 3.2, RFC 2018 sec 2).
static void tcp_out_syn(embed_u8 *work, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutBuildArgs *const a = &io->build_args;
    const embed_bool answer = (embed_bool)(io->state == IDEMIP_TCP_STATE_SYN_RECEIVED);
    a->seq = io->vars.iss;
    a->ack = io->vars.rcv_nxt;
    a->flags = answer ? (embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK) : (embed_u16)IDEMIP_TCP_SYN;
    tcp_out_mss_option(work, way->netif);
    const embed_bool scale = answer ? (embed_bool)((io->ctl.tx & IDEMIP_TCP_TX_WS_OK) != 0u)
                                    : (embed_bool)((io->ctl.refuse & IDEMIP_TCP_REFUSE_WS) == 0u);
    const embed_bool stamps = answer ? (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u)
                                     : (embed_bool)((io->ctl.refuse & IDEMIP_TCP_REFUSE_TS) == 0u);
    const embed_bool sack = answer ? (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u)
                                   : (embed_bool)((io->ctl.refuse & IDEMIP_TCP_REFUSE_SACK) == 0u);
    if (scale)
    {
        a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_WS;
        a->ws = io->ctl.rcv_scale;
    }
    if (stamps)
    {
        a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_TS;
        a->tsval = way->now_ms + tcp_out_ts_offset(work);
        a->tsecr = answer ? io->ctl.ts_recent : 0u;
    }
    a->opts |= sack ? (embed_u16)IDEMIP_TCP_OUT_OPT_SACK_PERM : 0u;
#if IDEMIP_ENABLE_TCP_AO
    a->opts |= io->ctl.ao.on ? (embed_u16)IDEMIP_TCP_OUT_OPT_AO : 0u;
#endif
#if IDEMIP_ENABLE_TCP_FASTOPEN
    // RFC 7413 sec 4.2.2 has the cookie in the SYN,ACK. "If the SYN-ACK timer fires, the server SHOULD retransmit a
    // SYN-ACK segment with neither data nor Fast Open options for compatibility reasons." The 40 octets of the options
    // do not hold a cookie beside a signature.
    embed_u8 *const generator = TCP_OUT_CTX(work)->units.tcp_isn;
    if (answer && io->ctl.nrtx == 0u && (io->ctl.tx & IDEMIP_TCP_TX_COOKIE) != 0u && generator != EMBED_NULL)
    {
        TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(generator);
        tcp_out_isn_pair(isn, a, way->now_ms);
        TcpIsn.fastopen_cookie(generator);
        a->fastopen_cookie = isn->fastopen_args.cookie;
        a->fastopen_len = isn->fastopen_args.cookie_len;
        a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_FASTOPEN;
        if (isn->status != IDEMIP_OK || tcp_out_opts_octets(a) > IDEMIP_TCP_OPTS_MAX)
        {
            a->opts &= (embed_u16)~IDEMIP_TCP_OUT_OPT_FASTOPEN;
        }
    }
    const embed_bool cookie = (embed_bool)(!answer && tcp_out_fastopen_option(work, way->now_ms));
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
    a->opts |= (embed_u16)IDEMIP_TCP_OUT_OPT_ACCECN;
#endif
    idemip_tcp_out_ecn(work);
#if IDEMIP_ENABLE_TCP_FASTOPEN
    if (cookie)
    {
        tcp_out_fastopen_data(work, way);
    }
#endif
    tcp_out_emit(work, way);
}

// Send the SYN or the SYN,ACK, start its timer, and store the TCB. The first one gives the sample of the round trip.
// One that finds no place in the send path goes at the next tick with no backoff. One that the send path refuses counts
// as lost, so the timer sends it again.
static void tcp_out_syn_send(embed_u8 *work, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    way->again = (embed_bool)(io->ctl.nrtx != 0u);
    tcp_out_syn(work, way);
    if (io->status == IDEMIP_BUSY)
    {
        io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_SYN_OWED;
        io->ctl.rtx_deadline = tcp_out_deadline(way->now_ms, 0u);
    }
    else
    {
        // Explicit cast narrows the mask result, which keeps the other bits.
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~(IDEMIP_TCP_TX_SYN_OWED | IDEMIP_TCP_TX_TIMING));
        if (io->ctl.nrtx == 0u)
        {
            // RFC 7413 sec 4.2.2: "Advance to SYN-SENT state and update SND.NXT to include the data accordingly."
            io->vars.snd_nxt = io->vars.iss + 1u + io->build_args.len;
            io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_TIMING;
            io->ctl.rt_ms = way->now_ms;
            io->ctl.rtseq = io->vars.iss + 1u;
            io->ctl.rto = (embed_u32)IDEMIP_TCP_RTO_INIT_MS; // RFC 6298 (2.1)
            io->ctl.rtx_deadline = tcp_out_deadline(way->now_ms, io->ctl.rto);
        }
    }
}

// The connection is ESTABLISHED. RFC 6298 (2.2) takes the first sample from the SYN, unless it went again (sec 3), and
// RFC 5681 sec 3.1 gives the first congestion window: "if the SYN or SYN/ACK is lost, the initial window used by a
// sender after a correctly transmitted SYN MUST be one segment consisting of at most SMSS bytes."
// RFC 7413 sec 4.2.2: "If the FastOpened flag is set, the server MUST follow [RFC5681] (based on [RFC3390]) to set the
// initial congestion window for sending more data packets."
//
// RFC 3390 sec 1: "If the SYN or SYN/ACK is lost, the initial window used by a sender after a correctly transmitted SYN
// MUST be one segment consisting of MSS bytes."
static void tcp_out_start(embed_u8 *work, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_u32 trip = way->now_ms - io->ctl.rt_ms;
    io->timer_args = (TcpOutTimerArgs){.now_ms = way->now_ms, .sample_ms = (trip != 0u) ? trip : 1u};
    if ((io->ctl.tx & IDEMIP_TCP_TX_TIMING) != 0u)
    {
        idemip_tcp_out_rtt(work);
#if IDEMIP_ENABLE_TCP_RACK
        // RFC 8985 sec 7.3 (2) has a loss probe need a sample since "the start of the connection". This is one.
        io->ctl.rack_flags |= (embed_u8)IDEMIP_TCP_RACK_RTT_SAMPLE;
#endif
    }
    (void)tcp_out_path(work, way);
    io->timer_args.smss = way->smss;
    idemip_tcp_out_cc_init(work);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SYN_RTX) != 0u)
    {
        io->ctl.cwnd = io->timer_args.smss;
    }
    idemip_tcp_out_rtx_stop(work);
    // Explicit cast narrows the mask result, which keeps the other bits.
    io->ctl.tx = (embed_u16)(io->ctl.tx & ~(IDEMIP_TCP_TX_SYN_OWED | IDEMIP_TCP_TX_TIMING));
    idemip_tcp_out_keep_arm(work);
    // RFC 4821 sec 7.2: the search starts at the largest packet that this connection can send. A path that has no black
    // hole keeps it there.
    const embed_u32 largest = tcp_out_headers(&io->build_args, way) + way->room;
    io->pmtu_args = (TcpOutPmtuArgs){.mtu = (embed_u16)largest, .ip_version = io->build_args.ip_version};
    idemip_tcp_out_pmtu_init(work);
#if IDEMIP_ENABLE_TCP_FASTOPEN
    tcp_out_release(work, EMBED_FALSE); // the SYN,ACK can acknowledge the data of the SYN
    if (io->vars.snd_una != io->vars.snd_nxt)
    {
        tcp_out_fastopen_left(work, way->now_ms);
    }
#endif
}

// --- the queue ---------------------------------------------------------------------------------------

// The queue has the buffers of the application in sequence order. A segment is a range of octets out of it, so a
// retransmission can have another size than the segment that was lost. SND.NXT says what went out. The FIN is one more
// octet at the end.

// The sequence number after the last data octet.
static embed_u32 tcp_out_data_end(embed_u8 *work)
{
    const TcpOutIo *const io = TCP_OUT_IO(work);
    embed_u8 *const pcbs = TCP_OUT_CTX(work)->units.tcp_pcb;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(pcbs);
    embed_u32 end = io->vars.snd_nxt - (((io->ctl.tx & IDEMIP_TCP_TX_FIN_SENT) != 0u) ? 1u : 0u);
    embed_u16 at = tp->info.unsent;
    embed_u16 turn = 0u;
    while (turn < IDEMIP_TCP_SEGS && at != IDEMIP_TCP_PCB_NONE)
    {
        turn++;
        tp->segment.args.index = at;
        TcpSeg.load(pcbs);
        end = tp->segment.info.seq + tp->segment.info.len;
        at = tp->segment.info.next;
    }
    return end;
}

// Copy the octets from @p seq to @p to. The range is in the queue, because an entry stays until SND.UNA is past it.
static void tcp_out_gather(embed_u8 *work, embed_u8 *to, embed_u32 seq, embed_u32 len)
{
    embed_u8 *const pcbs = TCP_OUT_CTX(work)->units.tcp_pcb;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(pcbs);
    embed_u32 done = 0u;
    embed_u16 at = tp->info.unsent;
    while (at != IDEMIP_TCP_PCB_NONE && done < len)
    {
        tp->segment.args.index = at;
        TcpSeg.load(pcbs);
        const embed_u32 skip = seq + done - tp->segment.info.seq;
        if (skip < tp->segment.info.len)
        {
            const embed_u32 here = tp->segment.info.len - skip;
            const embed_u32 take = (here < len - done) ? here : len - done;
            // Explicit cast narrows a part of one segment.
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = to + done, .src = tp->segment.info.data + skip,
                       .bytes = (embed_word)take);
            done += take;
        }
        at = tp->segment.info.next;
    }
}

// RFC 9293 sec 3.10.7.4 fifth: "Any segments on the retransmission queue that are thereby entirely acknowledged are
// removed." With @p every, all of them go (sec 3.10.5).
//
// RFC 2018 sec 8: "the sender MUST NOT discard data before it is acknowledged by the Acknowledgment Number field in the
// TCP header."
// RFC 6675 sec 4: "SACKed data MUST NOT be removed from the TCP's retransmission buffer until the data is cumulatively
// acknowledged"
static void tcp_out_release(embed_u8 *work, embed_bool every)
{
    const embed_u32 una = TCP_OUT_IO(work)->vars.snd_una;
    embed_u8 *const pcbs = TCP_OUT_CTX(work)->units.tcp_pcb;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(pcbs);
    while (tp->info.unsent != IDEMIP_TCP_PCB_NONE)
    {
        tp->segment.args.index = tp->info.unsent;
        TcpSeg.load(pcbs);
        const embed_u16 next = tp->segment.info.next;
        // Explicit cast reads a distance in the sequence space as signed.
        if (!every && (embed_i32)(tp->segment.info.seq + tp->segment.info.len - una) > 0)
        {
            return;
        }
        TcpSeg.free(pcbs);
        tp->info.unsent = next;
    }
}

// No timer runs, and no octet waits.
static void tcp_out_quiet(embed_u8 *work)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    tcp_out_release(work, EMBED_TRUE);
    idemip_tcp_out_rtx_stop(work);
    // Explicit cast narrows the mask result, which keeps the bit of the application.
    io->ctl.tx = (embed_u16)(io->ctl.tx & IDEMIP_TCP_TX_NODELAY);
    io->ctl.persist_kind = (embed_u8)IDEMIP_TCP_PERSIST_NONE;
    io->ctl.persist_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    io->ctl.keep_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    io->ctl.pmtu_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
    io->ctl.ack_deadline = (embed_u32)IDEMIP_TCP_TIMER_OFF;
}

// The end of the connection that is loaded, with no segment. RFC 4022 sec 3 counts the change of state.
static void tcp_out_end(embed_u8 *work, embed_u8 event)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    if (io->state == IDEMIP_TCP_STATE_SYN_SENT || io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        tcp_out_bump(work, IDEMIP_STAT_TCP_ATTEMPT_FAILS);
    }
    else if (io->state == IDEMIP_TCP_STATE_ESTABLISHED || io->state == IDEMIP_TCP_STATE_CLOSE_WAIT)
    {
        tcp_out_bump(work, IDEMIP_STAT_TCP_ESTAB_RESETS);
    }
    io->state = IDEMIP_TCP_STATE_CLOSED;
    tcp_out_quiet(work);
    io->events |= event;
}

// --- the data ----------------------------------------------------------------------------------------

#if IDEMIP_ENABLE_TCP_PACING

// The octets that a paced connection sends in one round trip, from cwnd and the gain of its phase. The one more octet
// keeps the rate above zero, because it divides.
static embed_u32 tcp_out_pace_rate(const TcpOutIo *io)
{
    const embed_u32 gain =
        (io->ctl.cwnd < io->ctl.ssthresh) ? IDEMIP_TCP_PACING_SLOW_START : IDEMIP_TCP_PACING_AVOIDANCE;
    embed_u32 rest = 0u;
    return idemip_sum(idemip_scale(io->ctl.cwnd, gain, 100u, &rest), 1u);
}

// The time until a segment of @p len octets can go. Zero lets it go now. A connection with no round-trip time has no
// rate, so it has no wait.
//
// RFC 9937 sec 6.4: "It is RECOMMENDED that implementations use pacing to reduce the burstiness of data traffic."
static embed_u32 tcp_out_pace_wait(const TcpOutIo *io, const TcpOutWay *way, embed_u32 len)
{
    if (io->ctl.srtt == 0u || io->ctl.pace_credit >= len)
    {
        return 0u;
    }
    embed_u32 rest = 0u;
    const embed_u32 whole = idemip_scale(len - io->ctl.pace_credit, io->ctl.srtt, tcp_out_pace_rate(io), &rest);
    const embed_u32 time = idemip_sum(whole, (rest != 0u) ? 1u : 0u);
    const embed_u32 since = way->now_ms - io->ctl.pace_ms;
    return (since < time) ? time - since : 0u;
}

// A segment of @p len octets went, so the credit has the octets that grew since the last one, less these. The credit is
// one burst at the most. The clock counts milliseconds, so a burst is not less than the octets of one millisecond. A
// connection with no round-trip time keeps a full burst.
static void tcp_out_pace_went(TcpOutIo *io, const TcpOutWay *way, embed_u32 len)
{
    const embed_u32 segments = (embed_u32)IDEMIP_TCP_PACING_BURST * way->smss;
    const embed_u32 srtt = (io->ctl.srtt != 0u) ? io->ctl.srtt : 1u;
    const embed_u32 rate = tcp_out_pace_rate(io);
    const embed_u32 tick = rate / srtt;
    const embed_u32 burst = (tick > segments) ? tick : segments;
    embed_u32 rest = 0u;
    const embed_u32 grown =
        (io->ctl.srtt != 0u) ? idemip_scale(rate, way->now_ms - io->ctl.pace_ms, srtt, &rest) : burst;
    const embed_u32 sum = idemip_sum(io->ctl.pace_credit, grown);
    const embed_u32 credit = (sum < burst) ? sum : burst;
    io->ctl.pace_credit = (credit > len) ? credit - len : 0u;
    io->ctl.pace_ms = way->now_ms;
}

#endif

// The octets from @p seq go out or went out. A FIN is the last one of them where @p len is past the data.
//
// RFC 6298 sec 3: "A TCP implementation MUST take at least one RTT measurement per RTT".
static void tcp_out_went(embed_u8 *work, const TcpOutWay *way, embed_u32 seq, embed_u32 len)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_u32 end = seq + len;
    // Explicit casts read a distance in the sequence space as signed.
    const embed_bool stamps = (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u);
    const embed_bool timing = (embed_bool)((io->ctl.tx & IDEMIP_TCP_TX_TIMING) != 0u);
    if ((seq == io->vars.snd_nxt || stamps) && (!timing || (stamps && (embed_i32)(io->ctl.rtseq - end) > 0)))
    {
        // One segment in each round trip has the sample. With timestamps it can be a retransmission, and the earliest
        // one that waits is the one that the next ACK covers.
        io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_TIMING;
        io->ctl.rtseq = end;
        io->ctl.rt_ms = way->now_ms;
    }
    else if (!stamps && seq != io->vars.snd_nxt && (embed_i32)(io->ctl.rtseq - seq) > 0)
    {
        // RFC 6298 sec 3: "RTT samples MUST NOT be made using segments that were retransmitted".
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_TIMING);
    }
    if ((embed_i32)(end - io->vars.snd_nxt) > 0)
    {
        io->vars.snd_nxt = end;
    }
    if ((io->build_args.flags & IDEMIP_TCP_FIN) != 0u)
    {
        io->ctl.tx = (embed_u16)((io->ctl.tx & ~IDEMIP_TCP_TX_FIN_OWED) | IDEMIP_TCP_TX_FIN_SENT);
    }
    tcp_out_ack_sent(io);
    io->res.carried = EMBED_TRUE;
#if IDEMIP_ENABLE_TCP_PACING
    tcp_out_pace_went(io, way, len);
#endif
    io->timer_args.now_ms = way->now_ms;
    idemip_tcp_out_rtx_arm(work);
#if IDEMIP_ENABLE_TCP_RACK
    if (!way->noted)
    {
        io->rack_args.seq = seq;
        io->rack_args.len = len;
        idemip_tcp_out_rack_sent(work);
    }
#endif
}

// Send up to @p len octets from @p seq, and store the TCB. @return the octets that went, or zero where the send path
// has no place. The TCB is then as the table has it, so the same octets go next time. A segment that the send path
// refuses counts as lost, and the timers send it again or end the connection.
static embed_u32 tcp_out_range(embed_u8 *work, embed_u16 pcb, TcpOutWay *way, embed_u32 seq, embed_u32 len)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutBuildArgs *const a = &io->build_args;
    const embed_u32 data_end = tcp_out_data_end(work);
    const embed_u32 left = data_end - seq;
    embed_u32 data = (len < left) ? len : left;
    a->seq = seq;
    a->flags = (embed_u16)IDEMIP_TCP_ACK;
    a->opts = 0u;
    // The marks and the options need to know that data is there. The octets of it depend on the options.
    a->data = (data != 0u) ? work + IDEMIP_TCP_OUT_OFF_SEG : EMBED_NULL;
    a->len = (data != 0u) ? 1u : 0u;
    tcp_out_options(work, way->now_ms);
    idemip_tcp_out_ecn(work);
    const embed_u32 options = tcp_out_opts_len(a);
    const embed_u32 most = (way->room > options) ? way->room - options : 1u;
    data = (data < most) ? data : most;
    // RFC 9293 sec 3.9.1.2 MUST-61: PSH is in the last segment of the queue. The FIN follows the last octet.
    if (data == left)
    {
        a->flags |= (data != 0u) ? (embed_u16)IDEMIP_TCP_PSH : 0u;
        a->flags |= (len > left) ? (embed_u16)IDEMIP_TCP_FIN : 0u;
    }
#if IDEMIP_ENABLE_TCP_URGENT
    idemip_tcp_out_urgent(work);
#endif
    if (data != 0u)
    {
        embed_u8 *const to = work + IDEMIP_TCP_OUT_OFF_SEG + IDEMIP_TCP_HDR_LEN + options;
        tcp_out_gather(work, to, seq, data);
        a->data = to;
    }
    // Explicit cast narrows the octets, which the segment region bounds.
    a->len = (embed_u16)data;
    const embed_u32 went = data + (((a->flags & IDEMIP_TCP_FIN) != 0u) ? 1u : 0u);
    way->again = (embed_bool)((embed_i32)(seq + went - io->vars.snd_nxt) <= 0);
    way->tos = (embed_u8)((way->tos & ~IDEMIP_ECN_MASK) | io->res.ecn);
    tcp_out_emit(work, way);
    if (io->status == IDEMIP_BUSY)
    {
        (void)tcp_out_load(work, pcb, way);
        return 0u;
    }
    tcp_out_went(work, way, seq, went);
    tcp_out_store(work, pcb);
    return went;
}

// The octets of data that fit in a segment now. RFC 9293 sec 3.7.1: "for each segment sent, the sender should adjust
// the data length accordingly, within the Eff.snd.MSS." The AccECN Option can be in new data and not in a
// retransmission, so this is the smaller one of the two.
static embed_u32 tcp_out_fit(embed_u8 *work, const TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutBuildArgs *const a = &io->build_args;
    const embed_u32 starts[2] = {io->vars.snd_nxt, io->vars.snd_una};
    embed_u32 options = 0u;
    for (embed_u8 i = 0u; i < 2u; i++)
    {
        a->seq = starts[i];
        a->flags = (embed_u16)IDEMIP_TCP_ACK;
        a->opts = 0u;
        a->sack_blocks = 0u;
        a->len = 1u;
        tcp_out_kinds(io);
#if IDEMIP_ENABLE_TCP_ACCECN
        a->accecn_len = 0u;
        if (io->ctl.accecn.mode == (embed_u8)IDEMIP_TCP_ACCECN_MODE_ON)
        {
            TcpPcbAccecn kept;
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &kept, .src = &io->ctl.accecn, .bytes = EMBED_SIZEOF(kept));
            tcp_out_accecn_option(io, (embed_bool)(starts[i] == io->vars.snd_nxt));
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &io->ctl.accecn, .src = &kept,
                       .bytes = EMBED_SIZEOF(io->ctl.accecn));
        }
#endif
        const embed_u32 here = tcp_out_opts_len(a);
        options = (here > options) ? here : options;
    }
    return (way->room > options) ? way->room - options : 1u;
}

// Send the range in the result block, which a loss detection chose for now. RFC 9937 sec 6.3 counts "data sent" in
// prr_out, and the detection counted the range before its options, so the octets that did not go come off it.
static void tcp_out_send_lost(embed_u8 *work, embed_u16 pcb, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_u32 chosen = io->res.seg.len;
    const embed_u32 went = tcp_out_range(work, pcb, way, io->res.seg.seq, chosen);
#if IDEMIP_ENABLE_TCP_PRR
    const embed_u32 less = chosen - went;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u && less != 0u)
    {
        io->ctl.prr_out -= (less < io->ctl.prr_out) ? less : io->ctl.prr_out;
        tcp_out_store(work, pcb);
    }
#else
    (void)chosen;
    (void)went;
    (void)io;
#endif
}

// The octets that wait for their first transmission, the FIN included.
static embed_u32 tcp_out_queued(embed_u8 *work)
{
    const TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_u32 fin = ((io->ctl.tx & (IDEMIP_TCP_TX_FIN_OWED | IDEMIP_TCP_TX_FIN_SENT)) != 0u) ? 1u : 0u;
    return tcp_out_data_end(work) + fin - io->vars.snd_nxt;
}

// RFC 5681 sec 3.1 after a retransmission timeout: the lost octets go again in slow start, "to increase the window from
// 1 full-sized segment to the new value of ssthresh". The next range is in the result block. False where the window
// holds it back, or where no octet is left, and the bit is then off.
//
// RFC 6675 sec 5.1: "a SACK TCP sender SHOULD utilize all SACK information made available during the loss recovery
// following an RTO."
// RFC 6675 sec 5.1: "a TCP sender SHOULD use this SACK information when determining what data should be sent in each
// segment following an RTO."
static embed_bool tcp_out_go_back(TcpOutIo *io, embed_u32 smss)
{
    const embed_u32 end = io->ctl.recover + 1u;
    // Explicit casts read a distance in the sequence space as signed.
    if ((embed_i32)(io->vars.snd_una - io->ctl.high_rxt) > 0)
    {
        io->ctl.high_rxt = io->vars.snd_una;
    }
#if !IDEMIP_ENABLE_TCP_RACK
    // The peer has these octets. RFC 8985 marks its own segments, so this step then runs with no SACK alone.
    for (embed_u8 i = 0u; i < io->ctl.sacked_count; i++)
    {
        const embed_u32 into = io->ctl.high_rxt - io->ctl.sacked_left[i];
        if (into < io->ctl.sacked_right[i] - io->ctl.sacked_left[i])
        {
            io->ctl.high_rxt = io->ctl.sacked_right[i];
        }
    }
#endif
    if ((embed_i32)(end - io->ctl.high_rxt) <= 0)
    {
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_GO_BACK);
        return EMBED_FALSE;
    }
    const embed_u32 left = end - io->ctl.high_rxt;
    const embed_u32 out = io->ctl.high_rxt - io->vars.snd_una;
    io->res.seg.seq = io->ctl.high_rxt;
    io->res.seg.len = (left < smss) ? left : smss;
    return (embed_bool)(out + io->res.seg.len <= io->ctl.cwnd && io->vars.snd_wnd != 0u);
}

#if IDEMIP_ENABLE_TCP_RACK
static embed_bool tcp_out_rack_any_lost(const TcpOutIo *io)
{
    embed_u8 at = io->ctl.rack_head;
    for (embed_u8 i = 0u; i < io->ctl.rack_count; i++)
    {
        if ((io->ctl.rack_seg_flags[at] & IDEMIP_TCP_RACK_SEG_LOST) != 0u)
        {
            return EMBED_TRUE;
        }
        at = io->ctl.rack_seg_next[at];
    }
    return EMBED_FALSE;
}
#endif

// The next range that can go, in the result block. RFC 6675 sec 5 and RFC 8985 sec 6.2 choose it while the peer has a
// hole, and the sender's algorithm of RFC 9293 sec 3.8.6.2.1 out of that.
static embed_bool tcp_out_next(embed_u8 *work, TcpOutWay *way, embed_bool force)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    // Explicit cast reads a distance in the sequence space as signed.
    if ((io->ctl.tx & IDEMIP_TCP_TX_ONE) != 0u && (embed_i32)(io->ctl.high_rxt - io->vars.snd_una) > 0)
    {
        return EMBED_FALSE;
    }
    if ((io->ctl.tx & IDEMIP_TCP_TX_ECN_HOLD) != 0u)
    {
        return EMBED_FALSE;
    }
    const embed_bool fin = (embed_bool)((io->ctl.tx & IDEMIP_TCP_TX_FIN_OWED) != 0u);
    const embed_u32 fit = tcp_out_fit(work, way);
    io->send_args = (TcpOutSendArgs){.queued = tcp_out_queued(work),
                                     .eff_snd_mss = fit,
                                     .now_ms = way->now_ms,
                                     .push = EMBED_TRUE,
                                     .nodelay = (embed_bool)(fin || (io->ctl.tx & IDEMIP_TCP_TX_NODELAY) != 0u),
                                     .force = force};
    if ((io->ctl.tx & IDEMIP_TCP_TX_GO_BACK) != 0u)
    {
        if (tcp_out_go_back(io, fit))
        {
            return EMBED_TRUE;
        }
        if ((io->ctl.tx & IDEMIP_TCP_TX_GO_BACK) != 0u)
        {
            return EMBED_FALSE;
        }
    }
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u)
    {
        embed_bool hole = (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u || io->ctl.sacked_count != 0u);
#if IDEMIP_ENABLE_TCP_RACK
        hole = (embed_bool)(hole || tcp_out_rack_any_lost(io));
#endif
        if (hole)
        {
            idemip_tcp_out_sack_next(work);
            // New data that is less than a segment and less than the queue is a silly segment (sec 3.8.6.2.1).
            return (embed_bool)(io->res.seg.len != 0u && (!io->res.seg.fresh || io->res.seg.len == fit ||
                                                          io->res.seg.len == io->send_args.queued));
        }
    }
    if (io->ctl.eff_pmtu != 0u)
    {
        const embed_u32 headers = tcp_out_headers(&io->build_args, way);
        io->pmtu_args.overhead = (embed_u16)(headers + way->room - fit);
        io->timer_args.now_ms = way->now_ms;
        idemip_tcp_out_pmtu_probe(work);
        if (io->res.probe)
        {
            // Explicit cast widens the size of the probe, which has its own bound for this one segment.
            way->room = (embed_u32)io->ctl.probe_size - headers;
            way->probe = EMBED_TRUE;
            return EMBED_TRUE;
        }
    }
    idemip_tcp_out_send(work);
    io->res.seg.seq = io->vars.snd_nxt;
    io->res.seg.len = io->res.send_len;
    return io->res.send_now;
}

// The states that send data or a FIN.
static embed_bool tcp_out_sends(IdemIpTcpState state)
{
    return (embed_bool)(state >= IDEMIP_TCP_STATE_ESTABLISHED && state <= IDEMIP_TCP_STATE_LAST_ACK &&
                        state != IDEMIP_TCP_STATE_FIN_WAIT_2);
}

// The ACK of the SYN,ACK ahead of the first data, where the connection has the AccECN mode. The ACE field of a pure ACK
// has the ECN field of the SYN,ACK, and the one of a segment with data has a counter. False where the send path has no
// place, and the TCB is then as the table has it.
//
// RFC 9768 sec 3.2.2.1: "If an AccECN TCP Client intends to acknowledge the SYN/ACK with a packet that does not satisfy
// these conditions (e.g., it has data to include on the ACK), it SHOULD first send a pure ACK that does satisfy these
// conditions".
// RFC 9768 sec 3.2.2.1: "it SHOULD first send a pure ACK that does satisfy these conditions (see Section 5.2), so that
// it can feed back which of the four values of the IP-ECN field arrived on the SYN/ ACK."
static embed_bool tcp_out_first_ack(embed_u8 *work, embed_u16 pcb, TcpOutWay *way)
{
#if IDEMIP_ENABLE_TCP_ACCECN
    TcpOutIo *const io = TCP_OUT_IO(work);
    if ((io->ctl.accecn.bits & IDEMIP_TCP_ACCECN_ACK_SYN_ACK) == 0u)
    {
        return EMBED_TRUE;
    }
    tcp_out_bare(work, way, io->vars.snd_nxt, (embed_u16)IDEMIP_TCP_ACK);
    if (io->status == IDEMIP_BUSY)
    {
        (void)tcp_out_load(work, pcb, way);
        return EMBED_FALSE;
    }
    tcp_out_ack_sent(io);
    tcp_out_store(work, pcb);
#else
    (void)work;
    (void)pcb;
    (void)way;
#endif
    return EMBED_TRUE;
}

// Send what can go now, IDEMIP_TCP_BURST_SEGS segments at most. A peer can offer an MSS of one octet, so its window
// puts no useful limit on them. What is left goes at the next step of the tick. @return true where a segment went.
static embed_bool tcp_out_push(embed_u8 *work, embed_u16 pcb, TcpOutWay *way, embed_bool force)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    embed_bool any = EMBED_FALSE;
    const embed_bool open = tcp_out_sends(io->state);
    if ((io->ctl.tx & IDEMIP_TCP_TX_FOUND) != 0u)
    {
        // The other connections of the path get the size now, with no wait for the next segment of this one.
        (void)tcp_out_path(work, way);
        tcp_out_store(work, pcb);
    }
    embed_u8 sent = 0u;
    while (sent < IDEMIP_TCP_BURST_SEGS && open && tcp_out_next(work, way, (embed_bool)(force && !any)))
    {
        sent++;
        const embed_u32 seq = io->res.seg.seq;
        const embed_u32 len = io->res.seg.len;
#if IDEMIP_ENABLE_TCP_PACING
        if ((any || !force) && tcp_out_pace_wait(io, way, len) != 0u)
        {
            break; // the tick sends it when its time comes
        }
#endif
        const embed_bool back = (embed_bool)((io->ctl.tx & (IDEMIP_TCP_TX_GO_BACK | IDEMIP_TCP_TX_ONE)) != 0u);
        const embed_u32 went = tcp_out_first_ack(work, pcb, way) ? tcp_out_range(work, pcb, way, seq, len) : 0u;
        if (went == 0u)
        {
            return any;
        }
        if (back)
        {
            io->ctl.high_rxt = seq + went;
            tcp_out_store(work, pcb);
        }
        any = EMBED_TRUE;
        tcp_out_sizes(work, way); // a probe had a size of its own
    }
    // The last look at the queue changed the operand block alone.
    (void)tcp_out_load(work, pcb, way);
    return any;
}

// The persist timer after each change of the queue or the window. It is the last step (sec 3.8.6.1).
static void tcp_out_persist(embed_u8 *work, embed_u16 pcb, const TcpOutWay *way)
{
#if IDEMIP_ENABLE_TCP_PERSIST
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->send_args.queued = tcp_out_queued(work);
    io->timer_args.now_ms = way->now_ms;
    idemip_tcp_out_persist_arm(work);
    tcp_out_store(work, pcb);
#else
    (void)work;
    (void)pcb;
    (void)way;
#endif
}

// RFC 9293 sec 3.10.4: the FIN is in the queue, behind each octet of the application.
static void tcp_out_fin(TcpOutIo *io)
{
    io->state = (io->state == IDEMIP_TCP_STATE_CLOSE_WAIT) ? IDEMIP_TCP_STATE_LAST_ACK : IDEMIP_TCP_STATE_FIN_WAIT_1;
    // Explicit cast narrows the mask result, which keeps the other bits.
    io->ctl.tx = (embed_u16)((io->ctl.tx & ~IDEMIP_TCP_TX_CLOSE_OWED) | IDEMIP_TCP_TX_FIN_OWED);
}

// The first sign of a loss marks the end of the flight. New data that goes out from there to the recovery is of limited
// transmit (RFC 3042, RFC 6675 sec 5). An ACK that leaves no sign, and a recovery, end the mark.
//
// RFC 5681 sec 3.2: "additional data sent in limited transmit MUST NOT be included in this calculation."
static void tcp_out_mark(TcpOutIo *io)
{
    const embed_bool sign = (embed_bool)(io->ctl.dupacks != 0u || io->ctl.sacked_count != 0u);
    if (!sign || (io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        // Explicit cast narrows the mask result, which keeps the other bits.
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_SIGN);
        return;
    }
    // Explicit cast reads a distance in the sequence space as signed.
    if ((io->ctl.tx & IDEMIP_TCP_TX_SIGN) == 0u || (embed_i32)(io->vars.snd_una - io->ctl.sign_nxt) > 0)
    {
        io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_SIGN;
        io->ctl.sign_nxt = io->vars.snd_nxt;
    }
}

// What an ACK does to the queue, the round trip, the loss detection and the congestion window, in the order that each
// of them reads the ones before it. @return true where the range in the result block goes again now, whatever the
// window has (RFC 5681 sec 3.2, RFC 6582 sec 3.2, RFC 6675 sec 5 step (4.3)).
//
// RFC 7323 sec 4.2: "an implementation SHOULD try to adhere to the spirit of the history specified in [RFC6298]."
static embed_bool tcp_out_acked(embed_u8 *work, const TcpOutWay *way, const TcpOutRunArgs *args)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_bool sack = (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u);
    const embed_bool dup = (embed_bool)((args->act & IDEMIP_TCP_IN_ACT_DUPACK) != 0u);
    const embed_bool marked = (embed_bool)((args->act & IDEMIP_TCP_IN_ACT_SACKED) != 0u);
    embed_bool again = EMBED_FALSE;
    embed_bool lost = EMBED_FALSE;
    if (args->acked != 0u || dup || marked)
    {
        // Explicit cast narrows the mask result, which keeps the other bits.
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_ONE);
    }
    embed_u32 lost_seq = 0u;
    embed_u32 lost_len = 0u;
    // RFC 7323 sec 4.1 has a sample in each ACK of new data. RFC 9406 reads more than one in a round trip, and RFC 6298
    // reads one.
    const embed_u32 echo = args->ts ? args->tsecr - tcp_out_ts_offset(work) : 0u;
    const embed_u32 since = way->now_ms - echo;
    const embed_bool stamps = (embed_bool)((io->ctl.flags & IDEMIP_TCP_CTL_TS_OK) != 0u);
    const embed_bool stamped = (embed_bool)(args->ts && stamps && since < 0x80000000u);
    io->timer_args = (TcpOutTimerArgs){.now_ms = way->now_ms,
                                       .flight = io->vars.snd_nxt - io->vars.snd_una + args->acked,
                                       .acked = args->acked,
                                       .smss = way->smss};
    if (args->acked != 0u)
    {
        const embed_u32 trip = stamped ? since : way->now_ms - io->ctl.rt_ms;
        // Explicit cast reads a distance in the sequence space as signed.
        if ((io->ctl.tx & IDEMIP_TCP_TX_TIMING) != 0u && (embed_i32)(io->vars.snd_una - io->ctl.rtseq) >= 0)
        {
            io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_TIMING);
            // With timestamps, the segment can be a retransmission, so an ACK with none gives no sample.
            io->timer_args.sample_ms = (stamps && !stamped) ? 0u : (trip != 0u) ? trip : 1u;
            io->timer_args.stamped = stamped;
            idemip_tcp_out_rtt(work);
        }
        tcp_out_release(work, EMBED_FALSE);
        if (io->vars.snd_una == io->vars.snd_nxt)
        {
            idemip_tcp_out_rtx_stop(work); // RFC 6298 (5.2)
        }
        else
        {
            idemip_tcp_out_rtx_restart(work); // (5.3)
        }
    }
    if (stamped)
    {
        io->timer_args.sample_ms = (since != 0u) ? since : 1u;
    }
#if IDEMIP_ENABLE_TCP_RACK
    // A new block of the scoreboard can come in an ACK whose window changed, which is no duplicate.
    if (args->acked != 0u || dup || marked)
    {
        io->rack_args = (TcpOutRackArgs){.now_ticks = io->rack_args.now_ticks,
                                         .tsecr = echo,
                                         .dsack_left = args->dsack_left,
                                         .dsack_right = args->dsack_right,
                                         .ts = stamped,
                                         .dsack = (embed_bool)((args->act & IDEMIP_TCP_IN_ACT_DSACK) != 0u),
                                         .dupack = (embed_bool)(dup && !args->sack)};
        io->send_args.queued = tcp_out_queued(work);
        idemip_tcp_out_rack_ack(work);
        // The steps below have a choice of their own in the same members.
        lost = io->res.loss.fast_rtx;
        lost_seq = io->res.seg.seq;
        lost_len = io->res.seg.len;
    }
#endif
    if (args->acked != 0u)
    {
        idemip_tcp_out_cc_recover(work);
        again = io->res.loss.partial;
        if ((args->act & IDEMIP_TCP_IN_ACT_ECE) == 0u)
        {
            idemip_tcp_out_cc_ack(work);
        }
        if (io->ctl.eff_pmtu != 0u)
        {
            io->pmtu_args.mtu = 0u;
            idemip_tcp_out_pmtu_acked(work);
        }
    }
    if ((args->act & IDEMIP_TCP_IN_ACT_ECE) != 0u)
    {
        idemip_tcp_out_cc_ecn(work);
    }
    if (!sack && dup)
    {
        idemip_tcp_out_cc_dupack(work);
        again = io->res.loss.fast_rtx;
    }
#if !IDEMIP_ENABLE_TCP_RACK
    if (sack && marked)
    {
        idemip_tcp_out_cc_dupack(work);
        lost = io->res.loss.fast_rtx;
        lost_seq = io->res.seg.seq;
        lost_len = io->res.seg.len;
    }
#endif
    tcp_out_mark(io);
    const embed_u32 flight = io->vars.snd_nxt - io->vars.snd_una;
    io->res.seg.seq = sack ? lost_seq : io->vars.snd_una;
    io->res.seg.len = sack ? lost_len : (flight < way->smss) ? flight : way->smss;
    return sack ? lost : again;
}

static embed_bool tcp_out_due(embed_u32 deadline, embed_u32 now)
{
    // Explicit cast reads a distance on the clock as signed.
    return (embed_bool)(deadline != (embed_u32)IDEMIP_TCP_TIMER_OFF && (embed_i32)(now - deadline) >= 0);
}

// The end of a timer that found the connection dead, or its next step stored.
// RFC 9293 sec 3.9.1.8: "the conditions that are reported asynchronously to the application MUST include" excessive
// retransmissions. The events are the report.
static embed_bool tcp_out_timed_out(embed_u8 *work, embed_u16 pcb, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    if (io->res.r1)
    {
        // RFC 9293 sec 3.8.3 (b): "When the number of transmissions of the same segment reaches or exceeds threshold
        // R1, pass negative advice" to the IP layer, "to trigger dead-gateway diagnosis."
        way->advice = IDEMIP_OUTPUT_ADVICE_BAD;
        (void)tcp_out_path(work, way);
    }
    // RFC 9293 sec 3.8.3: "SYN retransmissions MUST be handled in the general way just described for data
    // retransmissions, including notification of the application layer."
    io->events |= io->res.r1 ? (embed_u8)IDEMIP_TCP_OUT_EV_R1 : 0u;
    if (io->res.r2)
    {
#if IDEMIP_ENABLE_TCP_FASTOPEN
        tcp_out_fastopen_dead(work, way->now_ms);
#endif
        tcp_out_end(work, (embed_u8)IDEMIP_TCP_OUT_EV_TIMEOUT);
        tcp_out_store(work, pcb);
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// The timers of a connection with data, one at a time, and then the data that waits. True where a step ran. A segment
// that finds no place leaves its timer due.
//
// RFC 2018 sec 5: "The data sender MUST retransmit the segment at the left edge of the window after a retransmit
// timeout, whether or not the SACKed bit is on for that segment."
static embed_bool tcp_out_timers(embed_u8 *work, embed_u16 pcb, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_u32 now = way->now_ms;
    (void)tcp_out_path(work, way);
    io->timer_args = (TcpOutTimerArgs){.now_ms = now,
                                       .flight = io->vars.snd_nxt - io->vars.snd_una,
                                       .smss = way->smss,
                                       .resent = (embed_bool)(io->ctl.nrtx != 0u)};
    io->send_args.queued = tcp_out_queued(work);
    io->send_args.eff_snd_mss = way->smss;
    // RFC 6298 sec 5.2 turns the timer off with the last acknowledgment, so a timer that is on has a flight, or it
    // holds the next segment after an ECN-Echo. That one ends with no loss, so the RTO does not double.
    if (tcp_out_due(io->ctl.rtx_deadline, now) && io->timer_args.flight == 0u)
    {
        idemip_tcp_out_rtx_stop(work);
        tcp_out_store(work, pcb);
        (void)tcp_out_push(work, pcb, way, EMBED_FALSE);
        tcp_out_persist(work, pcb, way);
        return EMBED_TRUE;
    }
    if (tcp_out_due(io->ctl.rtx_deadline, now))
    {
        // Explicit cast narrows the mask result, which keeps the other bits.
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_ECN_HOLD);
        idemip_tcp_out_rtx_expire(work);
        if (tcp_out_timed_out(work, pcb, way))
        {
            return EMBED_TRUE;
        }
#if IDEMIP_ENABLE_TCP_RACK
        const embed_bool marks = tcp_out_rack_on(io);
#else
        const embed_bool marks = EMBED_FALSE;
#endif
        // RFC 6298 (5.4): "Retransmit the earliest segment that has not been acknowledged by the TCP receiver."
        (void)tcp_out_path(work, way); // a black hole of RFC 4821 sec 7.7 makes the segment shorter
        const embed_u32 una = io->vars.snd_una;
        const embed_u32 flight = io->vars.snd_nxt - una;
        io->ctl.high_rxt = una;
        // Explicit cast narrows the mask result, which keeps the other bits.
        io->ctl.tx = (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_ONE);
        io->ctl.tx = marks ? io->ctl.tx : (embed_u16)(io->ctl.tx | IDEMIP_TCP_TX_GO_BACK);
        const embed_u32 went = tcp_out_range(work, pcb, way, una, (flight < way->smss) ? flight : way->smss);
        if (went == 0u)
        {
            io->events = 0u;
            return EMBED_FALSE;
        }
        io->ctl.high_rxt = una + went;
        tcp_out_store(work, pcb);
        return EMBED_TRUE;
    }
#if IDEMIP_ENABLE_TCP_RACK
    if (tcp_out_due(io->ctl.rack_deadline, now))
    {
        if (io->ctl.rack_timer == (embed_u8)IDEMIP_TCP_RACK_TIMER_PTO)
        {
            io->timer_args.smss = tcp_out_fit(work, way); // the probe is one segment, and it ends at the last octet
        }
        idemip_tcp_out_rack_expire(work);
        const embed_bool probe = io->res.loss.tlp;
        const embed_bool lost = io->res.loss.fast_rtx;
        const embed_u32 seq = io->res.seg.seq;
        const embed_u32 len = io->res.seg.len;
        if (probe)
        {
            way->noted = EMBED_TRUE;
            return (embed_bool)(tcp_out_range(work, pcb, way, seq, len) != 0u);
        }
        tcp_out_store(work, pcb);
        if (lost)
        {
            tcp_out_send_lost(work, pcb, way);
        }
        (void)tcp_out_push(work, pcb, way, EMBED_FALSE);
        return EMBED_TRUE;
    }
#endif
#if IDEMIP_ENABLE_TCP_PERSIST
    if (tcp_out_due(io->ctl.persist_deadline, now))
    {
        idemip_tcp_out_persist_expire(work);
        if (tcp_out_timed_out(work, pcb, way))
        {
            return EMBED_TRUE;
        }
        if (io->res.persist.probe)
        {
            const embed_bool went = (embed_bool)(tcp_out_range(work, pcb, way, io->res.seg.seq, io->res.seg.len) != 0u);
            io->events = went ? io->events : 0u;
            if (went)
            {
                tcp_out_persist(work, pcb, way);
            }
            return went;
        }
        // The other kind is the override timeout of sec 3.8.6.2.1 rule (4).
        tcp_out_store(work, pcb);
        (void)tcp_out_push(work, pcb, way, EMBED_TRUE);
        tcp_out_persist(work, pcb, way);
        return EMBED_TRUE;
    }
#endif
    if (tcp_out_due(io->ctl.pmtu_deadline, now) && (io->ctl.flags & IDEMIP_TCP_CTL_PROBE) == 0u)
    {
        idemip_tcp_out_pmtu_expire(work);
        tcp_out_store(work, pcb);
        return EMBED_TRUE;
    }
    if (tcp_out_push(work, pcb, way, EMBED_FALSE))
    {
        tcp_out_persist(work, pcb, way);
        return EMBED_TRUE;
    }
    io->timer_args.now_ms = now;
    if (tcp_out_due(io->ctl.ack_deadline, now))
    {
        idemip_tcp_out_delack_expire(work);
        tcp_out_bare(work, way, io->vars.snd_nxt, (embed_u16)IDEMIP_TCP_ACK);
        if (io->status == IDEMIP_BUSY)
        {
            return EMBED_FALSE;
        }
        tcp_out_store(work, pcb);
        return EMBED_TRUE;
    }
    if (tcp_out_due(io->ctl.keep_deadline, now))
    {
        idemip_tcp_out_keep_expire(work);
        if (io->res.keep.dead)
        {
            tcp_out_end(work, (embed_u8)IDEMIP_TCP_OUT_EV_TIMEOUT);
        }
        else if (io->res.keep.probe)
        {
            tcp_out_bare(work, way, io->vars.snd_nxt - 1u, (embed_u16)IDEMIP_TCP_ACK);
            if (io->status == IDEMIP_BUSY)
            {
                return EMBED_FALSE;
            }
        }
        tcp_out_store(work, pcb);
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// One timer of a TCB. True where it ran. Where the send path has no place, the TCB stays as it is, so the timer is due
// again at the next tick.
static embed_bool tcp_out_run(embed_u8 *work, embed_u16 pcb, embed_u32 now_ms)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (!tcp_out_load(work, pcb, &way))
    {
        return EMBED_FALSE;
    }
    if (io->state == IDEMIP_TCP_STATE_TIME_WAIT)
    {
        if (!tcp_out_due(io->ctl.time_wait_deadline, now_ms))
        {
            return EMBED_FALSE;
        }
        // RFC 9293 sec 3.10.8: "If the time-wait timeout expires on a connection, delete the TCB, enter the CLOSED
        // state, and return."
        tcp_out_end(work, (embed_u8)IDEMIP_TCP_OUT_EV_CLOSED);
        tcp_out_store(work, pcb);
        return EMBED_TRUE;
    }
    if (io->state >= IDEMIP_TCP_STATE_ESTABLISHED)
    {
        return tcp_out_timers(work, pcb, &way);
    }
    // The timer runs in SYN-SENT and SYN-RECEIVED alone, of the states before ESTABLISHED.
    if (!tcp_out_due(io->ctl.rtx_deadline, now_ms))
    {
        return EMBED_FALSE;
    }
    (void)tcp_out_path(work, &way);
    if ((io->ctl.tx & IDEMIP_TCP_TX_SYN_OWED) == 0u)
    {
        io->timer_args = (TcpOutTimerArgs){.now_ms = now_ms, .smss = way.smss};
        idemip_tcp_out_rtx_expire(work);
        if (tcp_out_timed_out(work, pcb, &way))
        {
            return EMBED_TRUE;
        }
    }
    tcp_out_syn_send(work, &way);
    if (io->status == IDEMIP_BUSY)
    {
        io->events = 0u;
        return EMBED_FALSE;
    }
    tcp_out_store(work, pcb);
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_IP_OUTPUT

void idemip_tcp_out_reply(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL)
    {
        return;
    }
    const TcpOutReplyArgs *const args = &io->reply_args;
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = args->now_ms;
    way.netif = args->netif;
    const embed_bool echo = (embed_bool)(args->ts && (args->flags & IDEMIP_TCP_RST) != 0u);
    io->build_args = (TcpOutBuildArgs){.seq = args->seq, .ack = args->ack, .flags = args->flags};
    TcpOutBuildArgs *const a = &io->build_args;
    if (args->pcb == IDEMIP_TCP_PCB_NONE)
    {
        // The segment has no connection, so it has no option but the two that a SYN cookie gives.
        a->local_ip = args->local_ip;
        a->remote_ip = args->remote_ip;
        a->local_port = args->local_port;
        a->remote_port = args->remote_port;
        a->ip_version = args->ip_version;
        a->wnd = args->wnd;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
        way.route = args->route;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
        way.label = args->label;
#endif
        if ((args->flags & IDEMIP_TCP_SYN) != 0u)
        {
            tcp_out_mss_option(work, args->netif);
        }
#if IDEMIP_ENABLE_TCP_AO
        if (args->ao != EMBED_NULL)
        {
            io->ctl.ao = *args->ao;
            way.ao = &io->ctl.ao;
            way.iss = args->seq;
            way.irs = args->ack - 1u;
            a->opts |= args->ao->on ? (embed_u16)IDEMIP_TCP_OUT_OPT_AO : 0u;
        }
#endif
        way.echo = echo;
        way.tsecr = args->tsecr;
        tcp_out_reset_stamp(work, &way);
        tcp_out_emit(work, &way);
        return;
    }
    if (!tcp_out_load(work, args->pcb, &way))
    {
        return;
    }
    way.echo = echo;
    way.tsecr = args->tsecr;
    way.netif = args->netif;
    a->ack = args->ack;
    tcp_out_bare(work, &way, args->seq, args->flags);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    if ((args->flags & IDEMIP_TCP_ACK) != 0u)
    {
        tcp_out_ack_sent(io);
    }
    tcp_out_store(work, args->pcb);
#endif
}

#if IDEMIP_ENABLE_IP_OUTPUT

// The operands that named the addresses in the frame of tcp_out_local, which ends.
static void tcp_out_local_ends(const TcpOutBindArgs *units, TcpOutBuildArgs *a)
{
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(units->tcp_pcb);
    a->local_ip = EMBED_NULL;
    IDEMIP_TCP_ISN_IO(units->tcp_isn)->gen_args.local_ip = EMBED_NULL;
    tp->addr.bind.ip = EMBED_NULL;
    tp->addr.connect.ip = EMBED_NULL;
}

// RFC 9293 sec 3.9.1.1 MUST-44: "If an application on a multihomed host does not specify the local IP address when
// actively opening a TCP connection, then the TCP implementation MUST ask the IP layer to select a local IP address
// before sending the (first) SYN". The path has that address. An open with no port gets one from the keyed function of
// the ISN, which RFC 6056 sec 3.3.3 has for this, over the pair with a port of zero. OK with the pair in the operands
// of the build, or BUSY with no change where the address makes the pair of another connection.
static IdemIpStatus tcp_out_local(embed_u8 *work, TcpOutWay *way)
{
    // Explicit cast narrows the read to its width.
    const TcpOutBindArgs *const units = &TCP_OUT_CTX(work)->units;
    const embed_u16 pcb = TCP_OUT_IO(work)->run_args.pcb;
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(units->tcp_pcb);
    const TcpPcbInfo *const info = &tp->info;
    const embed_u8 *chosen = EMBED_NULL;
#if IDEMIP_ENABLE_IPV4
    embed_u8 address[EMBED_SIZEOF(embed_u32)];
    if (info->ip_version == (embed_u8)IDEMIP_IP4_VERSION &&
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = info->local_ip, .width = MMGR_ENDIAN_32) == 0u)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = address, .val = IDEMIP_OUTPUT_IO(units->output)->path.src,
                   .width = MMGR_ENDIAN_32);
        chosen = address;
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (info->ip_version == (embed_u8)IDEMIP_IP6_VERSION &&
        idemip_ip6_addr_type(info->local_ip) == IDEMIP_IP6_TYPE_UNSPECIFIED)
    {
        chosen = IDEMIP_OUTPUT_IO(units->output)->path.src6;
    }
#endif
    if (chosen == EMBED_NULL)
    {
        return IDEMIP_OK;
    }
    const embed_u16 named = info->local_port;
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(units->tcp_isn);
    TcpOutBuildArgs *const a = &TCP_OUT_IO(work)->build_args;
    a->local_ip = chosen;
    tcp_out_isn_pair(isn, a, way->now_ms);
    TcpIsn.generate(units->tcp_isn);
    if (isn->status != IDEMIP_OK)
    {
        tcp_out_local_ends(units, a);
        return IDEMIP_ERR;
    }
    tp->addr.bind = (TcpPcbAddrArgs){.ip = chosen, .port = named, .index = pcb, .pin = info->pin, .rand = isn->isn};
    TcpPcb.bind(units->tcp_pcb);
    // The operand cannot be the storage of the TCB, which the call writes.
    embed_u8 peer[IDEMIP_TCP_PCB_ADDR_BYTES];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = peer, .src = info->remote_ip, .bytes = EMBED_SIZEOF(peer));
    tp->addr.connect = (TcpPcbAddrArgs){.ip = peer, .port = info->remote_port, .index = pcb};
    TcpPcb.connect(units->tcp_pcb);
    const IdemIpStatus status = tp->status;
    if (status != IDEMIP_OK)
    {
        static const embed_u8 none[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
        tp->addr.bind.ip = none;
        TcpPcb.bind(units->tcp_pcb);
    }
    tcp_out_local_ends(units, a);
    if (status != IDEMIP_OK)
    {
        return status;
    }
    (void)tcp_out_load(work, pcb, way);
    return IDEMIP_OK;
}

#endif // IDEMIP_ENABLE_IP_OUTPUT

void idemip_tcp_out_connect(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    const TcpOutBindArgs *const units = &TCP_OUT_CTX(work)->units;
    const TcpOutRunArgs *const args = &io->run_args;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    // RFC 7413 sec 2: "TCP implementations MUST NOT use TFO by default, but only use TFO if requested explicitly by the
    // application on a per-service-port basis."
    const embed_bool fast = args->fastopen;
    if (units->output == EMBED_NULL || units->tcp_isn == EMBED_NULL || args->rcv_wnd == 0u ||
        (fast && (!IDEMIP_ENABLE_TCP_FASTOPEN || (args->len != 0u) != (args->data != EMBED_NULL))))
    {
        return;
    }
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = args->now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    // RFC 9293 sec 3.10.1 has "error: connection already exists" for each state after LISTEN.
    if (!tcp_out_load(work, args->pcb, &way) || io->state != IDEMIP_TCP_STATE_CLOSED || !tcp_out_path(work, &way))
    {
        return;
    }
    const embed_u8 netif = way.netif;
    io->status = tcp_out_local(work, &way);
    if (io->status != IDEMIP_OK)
    {
        return;
    }
    io->status = IDEMIP_ERR;
    way.netif = netif; // a load puts back the interface that the application named
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(units->tcp_isn);
    tcp_out_isn_pair(isn, &io->build_args, args->now_ms);
    TcpIsn.generate(units->tcp_isn);
    if (isn->status != IDEMIP_OK)
    {
        return;
    }
#if IDEMIP_ENABLE_TCP_FASTOPEN
    if (fast && args->len != 0u)
    {
        TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(units->tcp_pcb);
        tp->segment.args =
            (TcpPcbSegArgs){.data = args->data, .seq = isn->isn + 1u, .pcb = args->pcb, .len = args->len};
        TcpSeg.alloc(units->tcp_pcb);
        if (tp->status != IDEMIP_OK)
        {
            io->status = tp->status;
            return;
        }
        (void)tcp_out_load(work, args->pcb, &way);
        way.netif = netif;
    }
    io->ctl.flags |= fast ? (embed_u16)IDEMIP_TCP_CTL_FASTOPEN : 0u;
#endif
    // Sec 3.10.1: "Set SND.UNA to ISS, SND.NXT to ISS+1, enter SYN-SENT state, and return."
    io->vars = (IdemIpTcpVars){
        .iss = isn->isn, .snd_una = isn->isn, .snd_nxt = isn->isn + 1u, .snd_up = isn->isn, .rcv_wnd = args->rcv_wnd};
    io->state = IDEMIP_TCP_STATE_SYN_SENT;
    io->ctl.rcv_buff = args->rcv_wnd;
    io->ctl.rcv_scale = ((io->ctl.refuse & IDEMIP_TCP_REFUSE_WS) == 0u) ? idemip_tcp_wnd_shift(args->rcv_wnd) : 0u;
    io->build_args.wnd = args->rcv_wnd;
#if IDEMIP_ENABLE_TCP_AO
    way.irs =
        0u; // the peer has given no ISN yet, and the signature of a SYN takes the one of this end from the segment
#endif
    tcp_out_bump(work, IDEMIP_STAT_TCP_ACTIVE_OPENS);
    tcp_out_syn_send(work, &way);
    tcp_out_store(work, args->pcb);
    io->status = IDEMIP_OK;
#endif
}

void idemip_tcp_out_write(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    const TcpOutBindArgs *const units = &TCP_OUT_CTX(work)->units;
    const TcpOutRunArgs *const args = &io->run_args;
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = args->now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || units->output == EMBED_NULL || args->data == EMBED_NULL ||
        args->len == 0u || !tcp_out_load(work, args->pcb, &way))
    {
        return;
    }
    // RFC 9293 sec 3.10.2: SYN-SENT and SYN-RECEIVED "Queue the data for transmission after entering ESTABLISHED
    // state", and the states after a CLOSE have "error: connection closing".
    const embed_bool open =
        (embed_bool)(io->state == IDEMIP_TCP_STATE_SYN_SENT || io->state == IDEMIP_TCP_STATE_SYN_RECEIVED ||
                     io->state == IDEMIP_TCP_STATE_ESTABLISHED || io->state == IDEMIP_TCP_STATE_CLOSE_WAIT);
    if (!open || (io->ctl.tx & IDEMIP_TCP_TX_CLOSE_OWED) != 0u || (args->urgent && !IDEMIP_ENABLE_TCP_URGENT))
    {
        return;
    }
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(units->tcp_pcb);
    tp->segment.args =
        (TcpPcbSegArgs){.data = args->data, .seq = tcp_out_data_end(work), .pcb = args->pcb, .len = args->len};
    TcpSeg.alloc(units->tcp_pcb);
    if (tp->status != IDEMIP_OK)
    {
        io->status = tp->status;
        return;
    }
    (void)tcp_out_load(work, args->pcb, &way);
#if IDEMIP_ENABLE_TCP_URGENT
    if (args->urgent)
    {
        // RFC 9293 sec 3.10.2: "If the URGENT flag is set, then SND.UP <- SND.NXT and set the urgent pointer in the
        // outgoing segments." The queue can hold data that did not go, so its end is the octet of MUST-62.
        io->vars.snd_up = tcp_out_data_end(work);
        tcp_out_store(work, args->pcb);
    }
#endif
    (void)tcp_out_path(work, &way);
    (void)tcp_out_push(work, args->pcb, &way, EMBED_FALSE);
    tcp_out_persist(work, args->pcb, &way);
    io->status = IDEMIP_OK;
#endif
}

void idemip_tcp_out_taken(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    const TcpOutRunArgs *const args = &io->run_args;
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = args->now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL ||
        !tcp_out_load(work, args->pcb, &way) || io->state < IDEMIP_TCP_STATE_SYN_RECEIVED ||
        args->len > io->vars.rcv_nxt - io->ctl.rcv_read)
    {
        return;
    }
    (void)tcp_out_path(work, &way);
    io->ctl.rcv_read += args->len;
    const embed_u32 user = io->vars.rcv_nxt - io->ctl.rcv_read;
    // After the FIN of the peer, RCV.NXT counts it too, and no more data comes.
    io->wnd_args = (TcpOutWndArgs){.rcv_buff = io->ctl.rcv_buff,
                                   .rcv_user = (user < io->ctl.rcv_buff) ? user : io->ctl.rcv_buff,
                                   .eff_snd_mss = way.smss};
#if IDEMIP_ENABLE_TCP_RCV_SWS
    idemip_tcp_out_wnd_open(work);
#else
    io->vars.rcv_wnd = io->wnd_args.rcv_buff - io->wnd_args.rcv_user;
    io->res.wnd_update = EMBED_TRUE;
#endif
    if (io->res.wnd_update)
    {
        io->build_args.wnd = io->vars.rcv_wnd;
        // The data of a SYN comes in SYN-RECEIVED (RFC 7413 sec 4.2.2), where the peer can have no connection yet.
        io->status = IDEMIP_BUSY;
        if (io->state >= IDEMIP_TCP_STATE_ESTABLISHED)
        {
            tcp_out_bare(work, &way, io->vars.snd_nxt, (embed_u16)IDEMIP_TCP_ACK);
        }
        if (io->status == IDEMIP_BUSY)
        {
            // The delayed acknowledgment takes the window with it at the next tick.
            io->ctl.ack_segs = 1u;
            io->ctl.ack_deadline = tcp_out_deadline(args->now_ms, 0u);
        }
    }
    tcp_out_store(work, args->pcb);
    io->status = IDEMIP_OK;
#endif
}

void idemip_tcp_out_close(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    const TcpOutRunArgs *const args = &io->run_args;
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = args->now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL ||
        !tcp_out_load(work, args->pcb, &way))
    {
        return;
    }
    switch (io->state)
    {
    case IDEMIP_TCP_STATE_SYN_SENT:
        // RFC 9293 sec 3.10.4: "Delete the TCB and return 'error: closing' responses to any queued SENDs, or RECEIVEs."
        tcp_out_end(work, 0u);
        tcp_out_store(work, args->pcb);
        io->status = IDEMIP_OK;
        return;
    case IDEMIP_TCP_STATE_SYN_RECEIVED:
        // The FIN goes with the connection in ESTABLISHED: "queue for processing after entering ESTABLISHED state."
        io->status = ((io->ctl.tx & IDEMIP_TCP_TX_CLOSE_OWED) == 0u) ? IDEMIP_OK : IDEMIP_ERR;
        io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_CLOSE_OWED;
        tcp_out_store(work, args->pcb);
        return;
    case IDEMIP_TCP_STATE_ESTABLISHED:
    case IDEMIP_TCP_STATE_CLOSE_WAIT:
        tcp_out_fin(io);
        tcp_out_store(work, args->pcb);
        (void)tcp_out_path(work, &way);
        (void)tcp_out_push(work, args->pcb, &way, EMBED_FALSE);
        tcp_out_persist(work, args->pcb, &way);
        io->status = IDEMIP_OK;
        return;
    default:
        return; // "error: connection does not exist", or "error: connection closing"
    }
#endif
}

void idemip_tcp_out_abort(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    const TcpOutRunArgs *const args = &io->run_args;
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = args->now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL ||
        !tcp_out_load(work, args->pcb, &way) || io->state < IDEMIP_TCP_STATE_SYN_SENT)
    {
        return;
    }
    // RFC 9293 sec 3.10.5 has the reset in these states. The peer has nothing to end in the others.
    if (io->state >= IDEMIP_TCP_STATE_SYN_RECEIVED && io->state <= IDEMIP_TCP_STATE_CLOSE_WAIT)
    {
        tcp_out_bare(work, &way, io->vars.snd_nxt, (embed_u16)IDEMIP_TCP_RST);
        if (io->status == IDEMIP_BUSY)
        {
            return;
        }
    }
    tcp_out_end(work, 0u);
    tcp_out_store(work, args->pcb);
    io->status = IDEMIP_OK;
#endif
}

void idemip_tcp_out_arrive(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.carried = EMBED_FALSE;
#if IDEMIP_ENABLE_IP_OUTPUT
    const TcpOutRunArgs *const args = &io->run_args;
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = args->now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL ||
        !tcp_out_load(work, args->pcb, &way))
    {
        return;
    }
    if ((args->act & IDEMIP_TCP_IN_ACT_ACK) != 0u && (args->flags & IDEMIP_TCP_SYN) != 0u)
    {
        // The SYN of a simultaneous open went out before this SYN,ACK, so the ACK of the two gives no sample.
        const embed_bool crossed = (embed_bool)(io->ctl.rtx_deadline != TCP_OUT_RTX_OFF);
        (void)tcp_out_path(work, &way);
        tcp_out_syn_send(work, &way);
        // Explicit cast narrows the mask result, which keeps the other bits.
        io->ctl.tx = crossed ? (embed_u16)(io->ctl.tx & ~IDEMIP_TCP_TX_TIMING) : io->ctl.tx;
    }
    else if ((args->act & (IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_DELETE | IDEMIP_TCP_IN_ACT_LISTEN)) != 0u ||
             io->state == IDEMIP_TCP_STATE_CLOSED)
    {
        tcp_out_quiet(work);
    }
    else if (io->state >= IDEMIP_TCP_STATE_ESTABLISHED)
    {
        embed_bool again = EMBED_FALSE;
        // RFC 1122 sec 3.3.1.4: "TCP may give positive advice when (new) data is acknowledged." RFC 4861 Appendix E.1
        // has the end of the handshake as the same thing, and its ACK is the one of the SYN. Data that arrives can
        // answer a window of long ago, so it says nothing.
        way.advice = (args->acked != 0u) ? IDEMIP_OUTPUT_ADVICE_GOOD : IDEMIP_OUTPUT_ADVICE_NONE;
        if ((args->act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u)
        {
            tcp_out_start(work, &way);
        }
        else
        {
            (void)tcp_out_path(work, &way);
            again = tcp_out_acked(work, &way, args);
        }
        if ((io->ctl.tx & IDEMIP_TCP_TX_CLOSE_OWED) != 0u)
        {
            tcp_out_fin(io);
        }
        tcp_out_store(work, args->pcb);
        if (again)
        {
            tcp_out_send_lost(work, args->pcb, &way);
        }
        (void)tcp_out_push(work, args->pcb, &way, EMBED_FALSE);
        tcp_out_persist(work, args->pcb, &way);
        io->status = IDEMIP_OK;
        return;
    }
    tcp_out_store(work, args->pcb);
    io->status = IDEMIP_OK;
#endif
}

#if IDEMIP_ENABLE_IP_OUTPUT

#if IDEMIP_ENABLE_TCP_RACK
// Mark each segment with more than @p fit octets as lost, where the peer does not have it. True where one has the mark.
static embed_bool tcp_out_rack_too_long(TcpOutIo *io, embed_u32 fit)
{
    embed_bool any = EMBED_FALSE;
    embed_u8 slot = io->ctl.rack_head;
    embed_u32 start = io->ctl.rack_first_seq;
    for (embed_u8 left = io->ctl.rack_count; left != 0u; left--)
    {
        if (io->ctl.rack_seg_end[slot] - start > fit &&
            (io->ctl.rack_seg_flags[slot] & IDEMIP_TCP_RACK_SEG_SACKED) == 0u)
        {
            io->ctl.rack_seg_flags[slot] |= (embed_u8)IDEMIP_TCP_RACK_SEG_LOST;
            any = EMBED_TRUE;
        }
        start = io->ctl.rack_seg_end[slot];
        slot = io->ctl.rack_seg_next[slot];
    }
    return any;
}
#endif

// The segments in flight are too long for the path. RFC 1191 sec 6.4 has the retransmission leave the congestion
// window, and "only one segment should be retransmitted until acknowledgements begin to arrive again".
//
// RFC 8201 sec 5.4: "A loss caused by a PMTU probe indicated by the reception of a Packet Too Big message must not be
// considered as a congestion notification, and hence the congestion window may not change."
static void tcp_out_shrunk(embed_u8 *work, embed_u16 pcb, TcpOutWay *way)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    const embed_u32 una = io->vars.snd_una;
    const embed_u32 fit = tcp_out_fit(work, way);
    embed_bool whole = EMBED_TRUE; // each octet goes again, because nothing has the size of a segment
#if IDEMIP_ENABLE_TCP_RACK
    whole = (embed_bool)!tcp_out_rack_on(io);
    if (!whole && !tcp_out_rack_too_long(io, fit))
    {
        return;
    }
#endif
    io->ctl.high_rxt = una;
    if (whole && (io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        // The recovery has the rest: each partial ACK brings the next one (RFC 6582 sec 3.2, RFC 6675 sec 5).
        const embed_u32 flight = io->vars.snd_nxt - una;
        io->ctl.high_rxt = una + tcp_out_range(work, pcb, way, una, (flight < fit) ? flight : fit);
        return;
    }
    if (whole)
    {
        io->ctl.recover = io->vars.snd_nxt - 1u;
        io->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_RECOVER_SET;
        io->ctl.tx = (embed_u16)((io->ctl.tx & ~IDEMIP_TCP_TX_KEPT) | IDEMIP_TCP_TX_GO_BACK);
    }
    io->ctl.tx |= (embed_u16)IDEMIP_TCP_TX_ONE;
    tcp_out_store(work, pcb);
    (void)tcp_out_push(work, pcb, way, EMBED_FALSE);
}

#endif // IDEMIP_ENABLE_IP_OUTPUT

// RFC 1191 sec 6.4: "One MUST not retransmit in response to every Datagram Too Big message, since a burst of several
// oversized segments will give rise to several such messages". A connection has the size that its segments went out
// with, so a message counts where the size of the path is below that one.
void idemip_tcp_out_too_big(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IP_OUTPUT
    const embed_u16 pcb = io->run_args.pcb;
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = io->run_args.now_ms;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL ||
        !tcp_out_load(work, pcb, &way) || io->state < IDEMIP_TCP_STATE_ESTABLISHED || !tcp_out_path(work, &way))
    {
        return;
    }
    const embed_u16 before = io->ctl.eff_pmtu;
    const embed_u16 probe = (embed_u16)(io->ctl.flags & IDEMIP_TCP_CTL_PROBE);
    io->timer_args.now_ms = way.now_ms;
    io->pmtu_args.mtu = way.mtu;
    idemip_tcp_out_pmtu_ptb(work);
    const embed_bool less = (embed_bool)(io->ctl.eff_pmtu < before || (io->ctl.flags & IDEMIP_TCP_CTL_PROBE) != probe);
    tcp_out_sizes(work, &way);
    tcp_out_store(work, pcb);
    if (less && io->vars.snd_nxt != io->vars.snd_una)
    {
        tcp_out_shrunk(work, pcb, &way);
        tcp_out_store(work, pcb);
        tcp_out_persist(work, pcb, &way);
    }
    io->status = IDEMIP_OK;
#endif
}

void idemip_tcp_out_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->pcb = IDEMIP_TCP_PCB_NONE;
    io->events = 0u;
#if IDEMIP_ENABLE_IP_OUTPUT
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL)
    {
        return;
    }
    const embed_u32 now_ms = io->run_args.now_ms;
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        if (tcp_out_run(work, i, now_ms))
        {
            io->pcb = i;
            io->status = IDEMIP_OK;
            return;
        }
    }
    io->status = IDEMIP_BUSY;
#endif
}

#if IDEMIP_ENABLE_IP_OUTPUT

// The smaller of @p until and the wait for a timer, which can be off.
static embed_u32 tcp_out_sooner(embed_u32 until, embed_u32 now, embed_u32 deadline)
{
    return (deadline == (embed_u32)IDEMIP_TCP_TIMER_OFF) ? until : ms.sooner(until, now, deadline);
}

// The time to the next work of tcp_out_run for one TCB, from the same timers and the same look at the queue.
static embed_u32 tcp_out_until(embed_u8 *work, embed_u16 pcb, embed_u32 now)
{
    TcpOutIo *const io = TCP_OUT_IO(work);
    TcpOutWay way;
    mmgr_buf_zero(&way, EMBED_SIZEOF(way));
    way.now_ms = now;
    mmgr_buf_zero(&io->build_args, EMBED_SIZEOF(io->build_args));
    if (!tcp_out_load(work, pcb, &way))
    {
        return IDEMIP_TIMEOUT_FOREVER;
    }
    if (io->state == IDEMIP_TCP_STATE_TIME_WAIT)
    {
        return tcp_out_sooner(IDEMIP_TIMEOUT_FOREVER, now, io->ctl.time_wait_deadline);
    }
    embed_u32 until = tcp_out_sooner(IDEMIP_TIMEOUT_FOREVER, now, io->ctl.rtx_deadline);
    if (io->state < IDEMIP_TCP_STATE_ESTABLISHED)
    {
        return until;
    }
    until = tcp_out_sooner(until, now, io->ctl.ack_deadline);
    until = tcp_out_sooner(until, now, io->ctl.keep_deadline);
#if IDEMIP_ENABLE_TCP_RACK
    until = tcp_out_sooner(until, now, io->ctl.rack_deadline);
#endif
#if IDEMIP_ENABLE_TCP_PERSIST
    until = tcp_out_sooner(until, now, io->ctl.persist_deadline);
#endif
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) == 0u)
    {
        until = tcp_out_sooner(until, now, io->ctl.pmtu_deadline);
    }
    if (until != 0u && tcp_out_sends(io->state))
    {
        // A segment that found no place has no timer, so the queue says whether one can go.
        (void)tcp_out_path(work, &way);
        if (tcp_out_next(work, &way, EMBED_FALSE))
        {
#if IDEMIP_ENABLE_TCP_PACING
            const embed_u32 pace = tcp_out_pace_wait(io, &way, io->res.seg.len);
            until = (pace < until) ? pace : until;
#else
            until = 0u;
#endif
        }
    }
    return until;
}

#endif // IDEMIP_ENABLE_IP_OUTPUT

void idemip_tcp_out_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *const io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
#if IDEMIP_ENABLE_IP_OUTPUT
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || TCP_OUT_CTX(work)->units.output == EMBED_NULL)
    {
        return;
    }
    const embed_u32 now = io->run_args.now_ms;
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        const embed_u32 one = tcp_out_until(work, i, now);
        until = (one < until) ? one : until;
    }
    io->until_ms = until;
    io->status = IDEMIP_OK;
#endif
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP
