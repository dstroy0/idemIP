// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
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

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/pseudo.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_out.h"

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it.
typedef struct
{
    uint32_t ready;
} TcpOutCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TCP_OUT_OFF_CTX, sizeof(TcpOutCtx), IDEMIP_TCP_OUT_BORROW, "tcp_out's context");

// The mark clear leaves.
#define TCP_OUT_READY 0x5443504Fu

// The caller's borrow, split: the operand block, then the context. tcp_out.h publishes the offsets;
// the assert below proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_TCP_OUT_OFF_CTX + sizeof(TcpOutCtx) <= IDEMIP_TCP_OUT_BORROW,
    "IDEMIP_TCP_OUT_BORROW is short of the operand block and the context - raise it in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define TCP_OUT_CTX(w) ((TcpOutCtx *)(void *)((w) + IDEMIP_TCP_OUT_OFF_CTX))
#define TCP_OUT_IO(w) IDEMIP_TCP_OUT_IO(w)

// A retransmission timer that is not running. RFC 6298 (5.2) turns it off and (5.1) asks whether it
// is, so one deadline value has to mean off; an arm that lands exactly there takes the next
// millisecond instead.
#define TCP_OUT_RTX_OFF IDEMIP_TCP_TIMER_OFF

// --- the sequence space ----------------------------------------------------

// RFC 9293 sec 3.4: "all arithmetic dealing with sequence numbers must be performed modulo 2^32."
static uint32_t tcp_out_from(uint32_t seq, uint32_t edge)
{
    return seq - edge;
}

// RFC 6298 (2.4) "if it is less than 1 second, then the RTO SHOULD be rounded up to 1 second" and
// (2.5) "A maximum value MAY be placed on RTO provided it is at least 60 seconds."
static uint32_t tcp_out_rto_bound(uint32_t rto)
{
    if (rto < (uint32_t)IDEMIP_TCP_RTO_MIN_MS)
    {
        return (uint32_t)IDEMIP_TCP_RTO_MIN_MS;
    }
    if (rto > (uint32_t)IDEMIP_TCP_RTO_MAX_MS)
    {
        return (uint32_t)IDEMIP_TCP_RTO_MAX_MS;
    }
    return rto;
}

// RFC 6298 (5.1) and (5.6), a deadline RTO milliseconds out. TCP_OUT_RTX_OFF names the timer that is
// not running, so a deadline that lands on it takes the next millisecond.
static uint32_t tcp_out_deadline(uint32_t now, uint32_t rto)
{
    uint32_t at = now + rto;
    return (at == TCP_OUT_RTX_OFF) ? (at + 1u) : at;
}

// A segment with the acknowledgment "<ACK=RCV.NXT>" goes out. RFC 7323 sec 4.3: "Last.ACK.sent holds
// the ACK field from the last segment sent." The segment also carries the RFC 9293 sec 3.8.6.3
// delayed acknowledgment, so none waits after it.
static void tcp_out_ack_sent(TcpOutIo *io)
{
    io->ctl.last_ack_sent = io->vars.rcv_nxt;
    io->ctl.ack_segs = 0u;
    io->ctl.ack_deadline = (uint32_t)IDEMIP_TCP_TIMER_OFF;
}

// RFC 3168 sec 6.1.3: the receiver "continues to set the ECN-Echo flag in all the ACK packets it sends
// ... until it receives a CWR packet". The ECE bit that an ACK of this connection carries, or zero.
static uint8_t tcp_out_echo(const TcpOutIo *io)
{
    const uint16_t both = (uint16_t)(IDEMIP_TCP_CTL_ECN_OK | IDEMIP_TCP_CTL_ECE_OWED);
    return ((io->ctl.flags & both) == both) ? (uint8_t)IDEMIP_TCP_ECE : 0u;
}

// RFC 3168 sec 6.1.2: "When an ECN-Capable TCP sender reduces its congestion window for any reason
// (because of a retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP
// sender sets the CWR flag in the TCP header of the first new data packet sent after the window
// reduction."
static void tcp_out_cwr_owed(TcpOutIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u)
    {
        io->ctl.flags |= (uint16_t)IDEMIP_TCP_CTL_CWR_OWED;
    }
}

// RFC 5681 sec 3.1's three-way table for IW: "If SMSS > 2190 bytes: IW = 2 * SMSS bytes and MUST NOT
// be more than 2 segments. If (SMSS > 1095 bytes) and (SMSS <= 2190 bytes): IW = 3 * SMSS bytes and
// MUST NOT be more than 3 segments. if SMSS <= 1095 bytes: IW = 4 * SMSS bytes and MUST NOT be more
// than 4 segments."
static uint32_t tcp_out_iw(uint32_t smss)
{
    if (smss > (uint32_t)IDEMIP_TCP_IW_SMSS_HI)
    {
        return smss << 1;
    }
    if (smss > (uint32_t)IDEMIP_TCP_IW_SMSS_LO)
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
static uint16_t tcp_out_opts_len(const TcpOutBuildArgs *a)
{
    embed_bool syn = ((a->flags & IDEMIP_TCP_SYN) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    uint16_t n = 0u;
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_MSS) != 0u)
    {
        n = (uint16_t)(n + IDEMIP_TCP_OPT_MSS_LEN);
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_SACK_PERM) != 0u)
    {
        n = (uint16_t)(n + IDEMIP_TCP_OPT_SACK_PERM_LEN);
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_WS) != 0u)
    {
        n = (uint16_t)(n + IDEMIP_TCP_OPT_WS_LEN + 1u); // one NOP aligns the three-octet option
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_TS) != 0u)
    {
        n = (uint16_t)(n + IDEMIP_TCP_OPT_TS_LEN + 2u); // two NOPs align the ten-octet option
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_SACK) != 0u && a->sack_blocks != 0u)
    {
        n = (uint16_t)(n + IDEMIP_TCP_SACK_BYTES(a->sack_blocks) + 2u);
    }
    // RFC 9293 sec 3.1: "The TCP header (even one including options) is an integer multiple of 32
    // bits long", and MUST-69 makes the rest of the header padding of zeros.
    return (uint16_t)((n + 3u) & ~3u);
}

// The options, written where the fixed fields end. Every write goes through tcp.h's builders, so the
// kinds and lengths are the ones its RFC-verified constants name.
static uint16_t tcp_out_put_opts(uint8_t *o, const TcpOutBuildArgs *a, const TcpPcbCtl *ctl, uint16_t room)
{
    embed_bool syn = ((a->flags & IDEMIP_TCP_SYN) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    uint16_t n = 0u;
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_MSS) != 0u)
    {
        n = (uint16_t)(n + idemip_tcp_opt_put_mss(o + n, a->mss));
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_SACK_PERM) != 0u)
    {
        n = (uint16_t)(n + idemip_tcp_opt_put_sack_perm(o + n));
    }
    if (syn && (a->opts & IDEMIP_TCP_OUT_OPT_WS) != 0u)
    {
        n = (uint16_t)(n + idemip_tcp_opt_put_nop(o + n));
        n = (uint16_t)(n + idemip_tcp_opt_put_ws(o + n, a->ws));
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_TS) != 0u)
    {
        // RFC 7323 sec 3.2: "If the ACK bit is not set in the outgoing TCP header, the sender of that
        // segment SHOULD set the TSecr field to zero."
        uint32_t tsecr = ((a->flags & IDEMIP_TCP_ACK) != 0u) ? a->tsecr : 0u;
        n = (uint16_t)(n + idemip_tcp_opt_put_nop(o + n));
        n = (uint16_t)(n + idemip_tcp_opt_put_nop(o + n));
        n = (uint16_t)(n + idemip_tcp_opt_put_ts(o + n, a->tsval, tsecr));
    }
    if ((a->opts & IDEMIP_TCP_OUT_OPT_SACK) != 0u && a->sack_blocks != 0u)
    {
        n = (uint16_t)(n + idemip_tcp_opt_put_nop(o + n));
        n = (uint16_t)(n + idemip_tcp_opt_put_nop(o + n));
        o[n + IDEMIP_TCP_OPT_OFF_KIND] = (uint8_t)IDEMIP_TCP_OPT_SACK;
        o[n + IDEMIP_TCP_OPT_OFF_LEN] = (uint8_t)IDEMIP_TCP_SACK_BYTES(a->sack_blocks);
        uint16_t at = (uint16_t)(n + IDEMIP_TCP_OPT_OFF_DATA);
        for (uint8_t i = 0u; i < a->sack_blocks; i++)
        {
            idemip_wr32(o + at, ctl->sack_left[i]);
            idemip_wr32(o + at + 4u, ctl->sack_right[i]);
            at = (uint16_t)(at + IDEMIP_TCP_SACK_BLOCK_LEN);
        }
        n = at;
    }
    // RFC 9293 sec 3.1 MUST-69: "The content of the header beyond the End of Option List Option MUST
    // be header padding of zeros."
    if (n < room)
    {
        mmgr_buf_zero(o + n, (size_t)room - n);
    }
    return room;
}

// --- RFC 4821, packetization layer path MTU discovery ---------------------------

// sec 7.7's "initial value for search_low": IDEMIP_TCP_PLPMTU_LOW, not below the lower bound of the IP
// version and not above the initial search_high.
static uint16_t tcp_out_pmtu_low(const TcpPcbCtl *ctl)
{
    uint16_t low = (uint16_t)IDEMIP_TCP_PLPMTU_LOW;
    low = (low < ctl->pmtu_floor) ? ctl->pmtu_floor : low;
    return (low < ctl->pmtu_max) ? low : ctl->pmtu_max;
}

// sec 7.3: probing "has converged ... when the probe size range is small enough that further probing
// is no longer worth its cost".
static embed_bool tcp_out_pmtu_converged(const TcpPcbCtl *ctl)
{
    const uint32_t range = (ctl->search_high > ctl->search_low) ? (uint32_t)(ctl->search_high - ctl->search_low) : 0u;
    return (range <= (uint32_t)IDEMIP_TCP_PLPMTU_CONVERGED) ? EMBED_TRUE : EMBED_FALSE;
}

// sec 7.3: "When probing has converged, a timer SHOULD be set. When the timer expires, search_high
// should be reset to its initial value". @p was tells whether probing had converged before the call.
static void tcp_out_pmtu_raise_arm(TcpOutIo *io, embed_bool was)
{
    if (!was && tcp_out_pmtu_converged(&io->ctl))
    {
        io->ctl.pmtu_deadline = tcp_out_deadline(io->timer_args.now_ms, (uint32_t)IDEMIP_TCP_PLPMTU_RAISE_MS);
    }
}

// TCP has detected the loss of the octet at SND.UNA. sec 7.5 sorts the outstanding probe by where the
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
// The loss takes the full congestion response of RFC 5681. sec 7.6.2 says it "SHOULD NOT be
// interpreted as congestion signal" only "When only the probe is lost", and this end cannot know that
// at the loss. So it takes the response that is safe for the path.
static void tcp_out_pmtu_lost(TcpOutIo *io, embed_bool timeout)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) == 0u)
    {
        return;
    }
    const int32_t at = (int32_t)(io->vars.snd_una - io->ctl.probe_seq);
    if (at > 0)
    {
        return;
    }
    io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_PROBE;
    if (at < 0)
    {
        io->ctl.flags |= (uint16_t)IDEMIP_TCP_CTL_PROBE_AGAIN;
        return;
    }
    const embed_bool was = tcp_out_pmtu_converged(&io->ctl);
    // Explicit cast narrows the size, which a probe above search_low holds at one or more
    io->ctl.search_high = (uint16_t)(io->ctl.probe_size - 1u);
    if (io->ctl.eff_pmtu > io->ctl.probe_size)
    {
        io->ctl.eff_pmtu = io->ctl.search_low;
    }
    // Each caller sets cwnd to one SMSS or more first, so the window holds one packet or more.
    const uint32_t rounds = io->ctl.cwnd / io->timer_args.smss;
    const uint32_t rtt = (io->ctl.srtt != 0u) ? io->ctl.srtt : (uint32_t)IDEMIP_TCP_RTO_INIT_MS;
    uint64_t wait = (uint64_t)rounds * (uint64_t)rtt;
    wait = timeout ? (wait * 5u) : wait;
    // Explicit cast narrows the wait, which the test before it holds below 2^31 for the sequence test
    // of pmtu_probe
    io->ctl.pmtu_deadline =
        tcp_out_deadline(io->timer_args.now_ms, (wait < 0x7FFFFFFFull) ? (uint32_t)wait : 0x7FFFFFFFu);
    tcp_out_pmtu_raise_arm(io, was);
}

// sec 7.7, a full-stop timeout at R1: "If eff_pmtu is larger than search_low, set eff_pmtu to
// search_low. Otherwise, set both eff_pmtu and search_low to the initial value for search_low. Upon
// additional successive timeouts, search_low and eff_pmtu SHOULD be halved, with a lower bound of 68
// bytes for IPv4 and 1280 bytes for IPv6." The probe range is open again, so no sec 7.3 timer waits,
// and probing upward starts once the losses are repaired.
static void tcp_out_pmtu_black_hole(TcpOutIo *io)
{
    io->ctl.pmtu_deadline = (uint32_t)IDEMIP_TCP_TIMER_OFF;
    if (io->ctl.nrtx > (uint8_t)IDEMIP_TCP_R1)
    {
        const uint16_t half = (uint16_t)(io->ctl.search_low >> 1);
        io->ctl.search_low = (half > io->ctl.pmtu_floor) ? half : io->ctl.pmtu_floor;
        io->ctl.eff_pmtu = io->ctl.search_low;
        return;
    }
    if (io->ctl.eff_pmtu > io->ctl.search_low)
    {
        io->ctl.eff_pmtu = io->ctl.search_low;
        return;
    }
    io->ctl.search_low = tcp_out_pmtu_low(&io->ctl);
    io->ctl.eff_pmtu = io->ctl.search_low;
}

// --- the entries -----------------------------------------------------------

// The context is the whole borrow past the operand block, so one store covers it. The operand block
// is the caller's and is left as it was found, except for the members a call reports through.
void idemip_tcp_out_clear(uint8_t *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_OUT_OFF_CTX, .val = 0,
               .bytes = (size_t)IDEMIP_TCP_OUT_BORROW - IDEMIP_TCP_OUT_OFF_CTX);
    TCP_OUT_CTX(work)->ready = TCP_OUT_READY;
    io->reply = (TcpOutReply){0};
    io->res = (TcpOutResult){0};
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.1's header, its options and the data, written into the caller's buffer, then the
// checksum over the pseudo-header of sec 3.1 over IPv4 or of RFC 8200 sec 8.1 over IPv6. The Checksum
// field goes out zeroed because sec 3.1 says "While computing the checksum, the checksum field itself
// is replaced with zeros."
void idemip_tcp_out_build(uint8_t *work)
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
    if (a->buf == NULL || a->local_ip == NULL || a->remote_ip == NULL)
    {
        return;
    }
    // RFC 9293 sec 3.3.1 Table 4 SEG.LEN counts data octets, and a segment with octets must name them.
    if ((a->len != 0u) != (a->data != NULL))
    {
        return;
    }
    if (a->sack_blocks > (uint8_t)IDEMIP_TCP_SACK_BLOCKS_MAX)
    {
        return;
    }
    uint16_t opts = tcp_out_opts_len(a);
    if (opts > (uint16_t)IDEMIP_TCP_OPTS_MAX)
    {
        return;
    }
    uint16_t hdr = (uint16_t)(IDEMIP_TCP_HDR_LEN + opts);
    uint32_t total = (uint32_t)hdr + (uint32_t)a->len;
    if (total > (uint32_t)a->cap)
    {
        return;
    }

    uint8_t *h = a->buf;
    idemip_wr16(h + IDEMIP_TCP_OFF_SRC_PORT, a->local_port);
    idemip_wr16(h + IDEMIP_TCP_OFF_DST_PORT, a->remote_port);
    idemip_wr32(h + IDEMIP_TCP_OFF_SEQ, a->seq);
    idemip_wr32(h + IDEMIP_TCP_OFF_ACK, ((a->flags & IDEMIP_TCP_ACK) != 0u) ? a->ack : 0u);
    // RFC 9293 sec 3.1: Data Offset is "The number of 32-bit words in the TCP header", and Reserved
    // "Must be zero in generated segments".
    uint16_t doff = (uint16_t)((uint16_t)IDEMIP_TCP_DOFF_FROM_BYTES(hdr) << IDEMIP_TCP_DOFF_SHIFT);
    idemip_wr16(h + IDEMIP_TCP_OFF_OFFS_FLAGS, (uint16_t)(doff | (uint16_t)a->flags));
    // RFC 7323 sec 2.3: "The window field (SEG.WND) of every outgoing segment, with the exception of
    // <SYN> segments, MUST be right-shifted by Rcv.Wind.Shift bits."
    uint32_t wnd = a->wnd;
    if ((a->flags & IDEMIP_TCP_SYN) == 0u)
    {
        uint8_t shift = a->rcv_scale;
        if (shift > (uint8_t)IDEMIP_TCP_WS_MAX)
        {
            shift = (uint8_t)IDEMIP_TCP_WS_MAX;
        }
        wnd >>= shift;
    }
    if (wnd > 0xFFFFu)
    {
        wnd = 0xFFFFu;
    }
    idemip_wr16(h + IDEMIP_TCP_OFF_WINDOW, (uint16_t)wnd);
    idemip_wr16(h + IDEMIP_TCP_OFF_CKSUM, 0u);
    idemip_wr16(h + IDEMIP_TCP_OFF_URGENT, ((a->flags & IDEMIP_TCP_URG) != 0u) ? a->up : 0u);
    if (opts != 0u)
    {
        (void)tcp_out_put_opts(h + IDEMIP_TCP_OFF_OPTIONS, a, &io->ctl, opts);
    }
    if (a->len != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = h + hdr, .at = a->data, .size = (size_t)a->len);
    }

    uint32_t sum = 0u;
    if (!idemip_pseudo_accum(&sum, a->ip_version, (uint8_t)IDEMIP_TCP_PROTO, a->local_ip, a->remote_ip, total))
    {
        return; // a version that names no pseudo-header
    }
    idemip_wr16(h + IDEMIP_TCP_OFF_CKSUM, idemip_cksum_final(idemip_cksum_accum(sum, h, (size_t)total)));
    io->res.hdr_len = hdr;
    io->res.built = (uint16_t)total;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.8.6.2.1's four rules, with the sec 3.7.4 Nagle condition on rules (2) and (3).
//
// "The 'usable window' is: U = SND.UNA + SND.WND - SND.NXT, i.e., the offered window less the amount
// of data sent but not acknowledged." sec 3.7.4: "In all cases, sending data is also subject to the
// limitation imposed by the slow start algorithm", and RFC 5681 sec 3.1: "The minimum of cwnd and
// rwnd governs data transmission", so U is held down to what cwnd leaves outstanding.
void idemip_tcp_out_send(uint8_t *work)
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
    // "min(IW,cwnd)". A connection that has never sent carries a zero stamp and is not idle.
    if (io->ctl.last_send_ms != 0u && io->ctl.rto != 0u &&
        (io->send_args.now_ms - io->ctl.last_send_ms) > io->ctl.rto)
    {
        uint32_t rw = tcp_out_iw(io->send_args.eff_snd_mss);
        if (io->ctl.cwnd < rw)
        {
            rw = io->ctl.cwnd;
        }
        io->ctl.cwnd = rw;
    }

    // RFC 3042 sec 2, Limited Transmit, on "the first two consecutive duplicate ACKs": "The amount of
    // outstanding data would remain less than or equal to the congestion window plus 2 segments." Each
    // duplicate ACK lets one more segment out, and "The congestion window (cwnd) MUST NOT be changed".
    // Fast recovery sets its own window, so the allowance applies only outside it. RFC 6675 sec 5 step
    // (3) governs Limited Transmit "by pipe and cwnd" on a connection with SACK, so sack_next applies it
    // there.
    uint32_t cwnd = io->ctl.cwnd;
    if ((io->ctl.flags & (IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_SACK_OK)) == 0u &&
        io->ctl.dupacks < (uint8_t)IDEMIP_TCP_DUPACK_THRESH)
    {
        const uint64_t limit = (uint64_t)cwnd + ((uint64_t)io->ctl.dupacks * (uint64_t)io->send_args.eff_snd_mss);
        // Explicit cast narrows the limit, which the test before it holds at or below 0xFFFFFFFF
        cwnd = (limit > 0xFFFFFFFFull) ? 0xFFFFFFFFu : (uint32_t)limit;
    }

    uint32_t flight = tcp_out_from(io->vars.snd_nxt, io->vars.snd_una);
    uint32_t edge = tcp_out_from(io->vars.snd_una + io->vars.snd_wnd, io->vars.snd_nxt);
    uint32_t u = (edge < 0x80000000u) ? edge : 0u; // SND.NXT past the offered window leaves none
    if (cwnd > flight)
    {
        uint32_t room = cwnd - flight;
        if (room < u)
        {
            u = room;
        }
    }
    else
    {
        u = 0u;
    }
    io->res.usable = u;

    uint32_t d = io->send_args.queued;
    uint32_t m = (d < u) ? d : u; // min(D,U)
    // The bracketed condition of rules (2) and (3), which sec 3.8.6.2.1 says "is imposed by the Nagle
    // algorithm". sec 3.7.4 (MUST-17) requires a way to turn that algorithm off.
    embed_bool nagle_ok = (io->send_args.nodelay || flight == 0u) ? EMBED_TRUE : EMBED_FALSE;

    // (1) "if a maximum-sized segment can be sent, i.e., if: min(D,U) >= Eff.snd.MSS"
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
            io->ctl.last_send_ms = (io->send_args.now_ms == 0u) ? 1u : io->send_args.now_ms;
            // RFC 9293 sec 3.10.7.4 puts ACK on each segment of a synchronized connection, so the data
            // carries the acknowledgment.
            tcp_out_ack_sent(io);
        }
    }
}

// RFC 9293 sec 3.10.7.4 first: "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>". The same three fields are RFC
// 5961 sec 3.2's and sec 4.2's challenge ACK, which tcp_in asks for.
void idemip_tcp_out_ack(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->reply = (TcpOutReply){0};
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->reply.seq = io->vars.snd_nxt;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (uint16_t)(IDEMIP_TCP_ACK | tcp_out_echo(io));
    tcp_out_ack_sent(io);
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.5.2: "If the incoming segment has the ACK bit set, the reset takes its sequence
// number from the ACK field of the segment; otherwise, the reset has sequence number zero and the ACK
// field is set to the sum of the sequence number and segment length of the incoming segment."
void idemip_tcp_out_rst(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->reply = (TcpOutReply){0};
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    if ((io->seg_args.flags & IDEMIP_TCP_ACK) != 0u)
    {
        io->reply.seq = io->seg_args.ack;
        io->reply.flags = (uint16_t)IDEMIP_TCP_RST;
    }
    else
    {
        io->reply.seq = 0u;
        io->reply.ack = io->seg_args.seq + io->seg_args.len;
        io->reply.flags = (uint16_t)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK);
    }
    io->status = IDEMIP_OK;
}

// RFC 6298 sec 2. The first measurement takes (2.2), every later one (2.3), and both end with
// "RTO <- SRTT + max (G, K*RTTVAR)". alpha is 1/8, beta is 1/4 and K is 4, so each is a shift.
// A connection that has taken no measurement carries SRTT of zero, which (2.1) leaves at RTO of one
// second.
void idemip_tcp_out_rtt(uint8_t *work)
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
    // sec 3: "TCP MUST use Karn's algorithm [KP87] for taking RTT samples. That is, RTT samples MUST
    // NOT be made using segments that were retransmitted." A nonzero backoff is the retransmission
    // that made this ACK ambiguous; rtx_stop and rtx_restart clear it, so the next sample is taken.
    if (io->ctl.backoff != 0u)
    {
        io->status = IDEMIP_OK;
        return;
    }
    uint32_t r = io->timer_args.sample_ms;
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
        uint32_t diff = (io->ctl.srtt > r) ? (io->ctl.srtt - r) : (r - io->ctl.srtt);
        io->ctl.rttvar = io->ctl.rttvar - (io->ctl.rttvar >> IDEMIP_TCP_RTO_BETA_SHIFT) +
                         (diff >> IDEMIP_TCP_RTO_BETA_SHIFT);
        io->ctl.srtt = io->ctl.srtt - (io->ctl.srtt >> IDEMIP_TCP_RTO_ALPHA_SHIFT) +
                       (r >> IDEMIP_TCP_RTO_ALPHA_SHIFT);
    }
    uint32_t k = io->ctl.rttvar << IDEMIP_TCP_RTO_K_SHIFT;
    if (k < (uint32_t)IDEMIP_TCP_RTO_G_MS)
    {
        k = (uint32_t)IDEMIP_TCP_RTO_G_MS; // sec 4: "the variance term MUST be rounded to G seconds"
    }
    io->ctl.rto = tcp_out_rto_bound(io->ctl.srtt + k);
    io->status = IDEMIP_OK;
}

// RFC 6298 (5.1): "Every time a packet containing data is sent (including a retransmission), if the
// timer is not running, start it running so that it will expire after RTO seconds."
void idemip_tcp_out_rtx_arm(uint8_t *work)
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
        io->ctl.rto = (uint32_t)IDEMIP_TCP_RTO_INIT_MS; // (2.1) until a measurement has been made
    }
    // (5.7) "If the timer expires awaiting the ACK of a SYN segment and the TCP implementation is
    // using an RTO less than 3 seconds, the RTO MUST be re-initialized to 3 seconds when data
    // transmission begins (i.e., after the three-way handshake completes)." rtx_expire marks the SYN
    // timeout; this is the first arm past the handshake, so the floor lands here and the mark clears.
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SYN_RTX) != 0u && io->state != IDEMIP_TCP_STATE_SYN_SENT &&
        io->state != IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        if (io->ctl.rto < (uint32_t)IDEMIP_TCP_RTO_SYN_FLOOR_MS)
        {
            io->ctl.rto = (uint32_t)IDEMIP_TCP_RTO_SYN_FLOOR_MS;
        }
        io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_SYN_RTX;
    }
    if (io->ctl.rtx_deadline == TCP_OUT_RTX_OFF)
    {
        io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
    }
    io->status = IDEMIP_OK;
}

// RFC 6298 (5.2): "When all outstanding data has been acknowledged, turn off the retransmission
// timer."
void idemip_tcp_out_rtx_stop(uint8_t *work)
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
    io->ctl.nrtx = 0u;
    io->ctl.backoff = 0u;
    io->status = IDEMIP_OK;
}

// RFC 6298 (5.3): "When an ACK is received that acknowledges new data, restart the retransmission
// timer so that it will expire after RTO seconds (for the current value of RTO)." The segment at the
// front of the queue is a different one now, so the retransmissions counted against it start over.
void idemip_tcp_out_rtx_restart(uint8_t *work)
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
        io->ctl.rto = (uint32_t)IDEMIP_TCP_RTO_INIT_MS;
    }
    io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
    io->ctl.nrtx = 0u;
    io->ctl.backoff = 0u; // sec 3, the transmission that ends the ambiguity Karn's algorithm names
    io->status = IDEMIP_OK;
}

// RFC 6298 (5.5) "The host MUST set RTO <- RTO * 2 ('back off the timer'). The maximum value
// discussed in (2.5) above may be used to provide an upper bound to this doubling operation." and
// (5.6) "Start the retransmission timer, such that it expires after RTO seconds (for the value of RTO
// after the doubling operation outlined in 5.5)."
//
// RFC 5681 sec 3.1 answers the same timeout: "ssthresh = max (FlightSize / 2, 2*SMSS)" unless "the
// given segment has already been retransmitted by way of the retransmission timer at least once", in
// which case "the value of ssthresh is held constant"; and "upon a timeout ... cwnd MUST be set to no
// more than the loss window, LW, which equals 1 full-sized segment".
void idemip_tcp_out_rtx_expire(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.r1 = EMBED_FALSE;
    io->res.r2 = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    if (!io->timer_args.resent)
    {
        uint32_t half = io->timer_args.flight >> 1;
        uint32_t floor2 = io->timer_args.smss << 1;
        io->ctl.ssthresh = (half > floor2) ? half : floor2;
    }
    io->ctl.cwnd = io->timer_args.smss;
    io->ctl.bytes_acked = 0u;
    io->ctl.dupacks = 0u;
    // RFC 6582 sec 3.2 step 4: "After a retransmit timeout, record the highest sequence number
    // transmitted in the variable recover, and exit the fast recovery procedure if applicable."
    // RFC 6675 sec 5.1 sets the same RecoveryPoint: "If an RTO occurs during loss recovery as specified
    // in this document, RecoveryPoint MUST be set to HighData." Its "a TCP sender SHOULD expunge the SACK
    // information gathered from a receiver upon a retransmission timeout (RTO)" empties the scoreboard.
    io->ctl.recover = io->vars.snd_nxt - 1u;
    io->ctl.flags = (uint16_t)((io->ctl.flags | IDEMIP_TCP_CTL_RECOVER_SET) &
                               ~(IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RESCUE_SET));
    io->ctl.sacked_count = 0u;
    tcp_out_cwr_owed(io);
    if (io->ctl.rto == 0u)
    {
        io->ctl.rto = (uint32_t)IDEMIP_TCP_RTO_INIT_MS;
    }
    io->ctl.rto = tcp_out_rto_bound(io->ctl.rto << 1);
    io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
    // (5.7)'s precondition, "the timer expires awaiting the ACK of a SYN segment", which rtx_arm
    // reads once the handshake has completed.
    if (io->state == IDEMIP_TCP_STATE_SYN_SENT || io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
    {
        io->ctl.flags |= (uint16_t)IDEMIP_TCP_CTL_SYN_RTX;
    }
    if (io->ctl.nrtx < 0xFFu)
    {
        io->ctl.nrtx++;
    }
    if (io->ctl.backoff < 0xFFu)
    {
        io->ctl.backoff++;
    }
    tcp_out_pmtu_lost(io, EMBED_TRUE);
    // RFC 9293 sec 3.8.3 (b), with R1 as a count of retransmissions. RFC 4821 sec 7.7 takes the same
    // threshold: "For TCP, this occurs when the R1 timeout threshold described by [RFC1122] expires."
    if (io->ctl.nrtx >= (uint8_t)IDEMIP_TCP_R1)
    {
        io->res.r1 = EMBED_TRUE;
        if (io->ctl.eff_pmtu != 0u)
        {
            tcp_out_pmtu_black_hole(io);
        }
    }
    // RFC 9293 sec 3.8.3 (c): "When the number of transmissions of the same segment reaches a
    // threshold R2 greater than R1, close the connection." Clause (a) lets R2 be "a count of
    // retransmissions", which nrtx is, and clause (d)'s "infinity" is a threshold of zero. sec 3.8.3
    // separates the two: "the values of R1 and R2 may be different for SYN and data segments".
    uint8_t r2 = (io->state == IDEMIP_TCP_STATE_SYN_SENT || io->state == IDEMIP_TCP_STATE_SYN_RECEIVED)
                     ? io->ctl.r2_syn
                     : io->ctl.r2;
    if (r2 != 0u && io->ctl.nrtx >= r2)
    {
        io->res.r2 = EMBED_TRUE;
    }
    io->status = IDEMIP_OK;
}

// RFC 5681 sec 3.1, the congestion state a transfer starts in. "IW, the initial value of cwnd, MUST
// be set using the following guidelines as an upper bound", which tcp_out_iw applies, and "The
// initial value of ssthresh SHOULD be set arbitrarily high (e.g., to the size of the largest possible
// advertised window)", which puts the connection in slow start until the first loss.
void idemip_tcp_out_cc_init(uint8_t *work)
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
    io->ctl.ssthresh = (uint32_t)IDEMIP_TCP_SSTHRESH_INIT;
    io->ctl.bytes_acked = 0u;
    io->ctl.dupacks = 0u;
    io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_RECOVERY;
    io->ctl.last_send_ms = 0u;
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
void idemip_tcp_out_cc_ack(uint8_t *work)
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
    uint32_t n = io->timer_args.acked;
    if (n == 0u)
    {
        return;
    }
    if (io->ctl.cwnd < io->ctl.ssthresh)
    {
        uint32_t step = (n < io->timer_args.smss) ? n : io->timer_args.smss;
        io->ctl.cwnd += step;
        return;
    }
    io->ctl.bytes_acked += n;
    if (io->ctl.bytes_acked >= io->ctl.cwnd)
    {
        io->ctl.bytes_acked -= io->ctl.cwnd;
        io->ctl.cwnd += io->timer_args.smss;
    }
}

// --- RFC 6675 sec 4, the scoreboard functions -------------------------------

// The scoreboard as offsets above SND.UNA, in a copy on the stack. tcp_in keeps each range inside
// SND.UNA to SND.NXT. A range outside that names no octet that waits for an acknowledgment, so it does
// not count.
typedef struct
{
    uint32_t lo[IDEMIP_TCP_SACK_RANGES];
    uint32_t hi[IDEMIP_TCP_SACK_RANGES];
    uint32_t flight; // SND.NXT - SND.UNA, the end of the space the scoreboard covers
    uint32_t top;    // the octet after the highest SACKed octet, or zero with no range
    uint8_t count;
} TcpOutBoard;

static void tcp_out_board_load(const TcpOutIo *io, TcpOutBoard *board)
{
    board->flight = io->vars.snd_nxt - io->vars.snd_una;
    board->top = 0u;
    board->count = 0u;
    const uint8_t ranges = (io->ctl.sacked_count < (uint8_t)IDEMIP_TCP_SACK_RANGES) ? io->ctl.sacked_count
                                                                                    : (uint8_t)IDEMIP_TCP_SACK_RANGES;
    for (uint8_t i = 0u; i < ranges; i++)
    {
        const uint32_t lo = io->ctl.sacked_left[i] - io->vars.snd_una;
        const uint32_t hi = io->ctl.sacked_right[i] - io->vars.snd_una;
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
static uint32_t tcp_out_hole_end(const TcpOutBoard *board, uint32_t at, uint32_t *next)
{
    uint32_t end = board->flight;
    *next = board->flight;
    for (uint8_t i = 0u; i < board->count; i++)
    {
        if (board->lo[i] >= at && board->lo[i] < end)
        {
            end = board->lo[i];
            *next = board->hi[i];
        }
    }
    return end;
}

// IsLost (SeqNum) for the unSACKed octet at offset @p at: "The routine returns true when either
// DupThresh discontiguous SACKed sequences have arrived above 'SeqNum' or more than (DupThresh - 1) *
// SMSS bytes with sequence numbers greater than 'SeqNum' have been SACKed." Each octet of one hole has
// the same ranges above it, so the answer holds for the whole hole.
static embed_bool tcp_out_lost(const TcpOutBoard *board, uint32_t at, uint32_t smss)
{
    uint32_t ranges = 0u;
    uint32_t octets = 0u;
    for (uint8_t i = 0u; i < board->count; i++)
    {
        if (board->lo[i] > at)
        {
            ranges++;
            octets += board->hi[i] - board->lo[i];
        }
    }
    const uint64_t limit = (uint64_t)(IDEMIP_TCP_DUPACK_THRESH - 1u) * (uint64_t)smss;
    return (ranges >= (uint32_t)IDEMIP_TCP_DUPACK_THRESH || (uint64_t)octets > limit) ? EMBED_TRUE : EMBED_FALSE;
}

// The offset of the octet after HighRxt. HighRxt has a value only in loss recovery. Step (3.1) sets it
// to HighACK outside loss recovery, and that offset is zero.
static uint32_t tcp_out_rxt_end(const TcpOutIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u)
    {
        return 0u;
    }
    const uint32_t end = io->ctl.high_rxt + 1u - io->vars.snd_una;
    return (end < 0x80000000u) ? end : 0u;
}

// SetPipe (): "After initializing pipe to zero, the following steps are taken for each octet 'S1' in
// the sequence space between HighACK and HighData that has not been SACKed: (a) If IsLost (S1) returns
// false: Pipe is incremented by 1 octet. ... (b) If S1 <= HighRxt: Pipe is incremented by 1 octet."
static uint32_t tcp_out_pipe(const TcpOutBoard *board, uint32_t rxt_end, uint32_t smss)
{
    uint32_t pipe = 0u;
    uint32_t at = 0u;
    while (at < board->flight)
    {
        uint32_t next = 0u;
        const uint32_t end = tcp_out_hole_end(board, at, &next);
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
static embed_bool tcp_out_sack_hole(TcpOutIo *io, const TcpOutBoard *board, uint32_t smss, embed_bool lost_only)
{
    const uint32_t rxt_end = tcp_out_rxt_end(io);
    uint32_t at = 0u;
    while (at < board->top)
    {
        uint32_t next = 0u;
        const uint32_t end = tcp_out_hole_end(board, at, &next);
        const uint32_t from = (rxt_end > at) ? rxt_end : at;
        if (from < end && (!lost_only || tcp_out_lost(board, at, smss)))
        {
            const uint32_t len = ((end - from) < smss) ? (end - from) : smss;
            io->res.seg_seq = io->vars.snd_una + from;
            io->res.seg_len = len;
            io->ctl.high_rxt = io->res.seg_seq + len - 1u;
            return EMBED_TRUE;
        }
        at = next;
    }
    return EMBED_FALSE;
}

// NextSeg () rule (2): "If no sequence number 'S2' per rule (1) exists but there exists available
// unsent data and the receiver's advertised window allows, the sequence range of one segment of up to
// SMSS octets of previously unsent data starting with sequence number HighData+1 MUST be returned."
static embed_bool tcp_out_sack_unsent(TcpOutIo *io, uint32_t smss)
{
    const uint32_t edge = tcp_out_from(io->vars.snd_una + io->vars.snd_wnd, io->vars.snd_nxt);
    uint32_t len = (edge < 0x80000000u) ? edge : 0u; // SND.NXT past the offered window leaves none
    len = (io->send_args.queued < len) ? io->send_args.queued : len;
    len = (smss < len) ? smss : len;
    if (len == 0u)
    {
        return EMBED_FALSE;
    }
    io->res.seg_seq = io->vars.snd_nxt;
    io->res.seg_len = len;
    io->res.seg_new = EMBED_TRUE;
    return EMBED_TRUE;
}

// NextSeg () rule (4), the rescue: "If HighACK is greater than RescueRxt (or RescueRxt is undefined),
// then one segment of up to SMSS octets that MUST include the highest outstanding unSACKed sequence
// number SHOULD be returned, and RescueRxt set to RecoveryPoint. HighRxt MUST NOT be updated."
static void tcp_out_sack_rescue(TcpOutIo *io, const TcpOutBoard *board, uint32_t smss)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RESCUE_SET) != 0u && (int32_t)(io->vars.snd_una - 1u - io->ctl.rescue_rxt) <= 0)
    {
        return;
    }
    uint32_t from = 0u;
    uint32_t last = 0u;
    uint32_t at = 0u;
    while (at < board->flight)
    {
        uint32_t next = 0u;
        const uint32_t end = tcp_out_hole_end(board, at, &next);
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
    const uint32_t len = ((last - from) < smss) ? (last - from) : smss;
    io->res.seg_seq = io->vars.snd_una + last - len;
    io->res.seg_len = len;
    io->ctl.rescue_rxt = io->ctl.recover;
    io->ctl.flags |= (uint16_t)IDEMIP_TCP_CTL_RESCUE_SET;
}

#if IDEMIP_ENABLE_TCP_PRR
// --- RFC 9937, Proportional Rate Reduction ----------------------------------

// The SACKed octets of the scoreboard. tcp_in keeps the ranges disjoint.
static uint32_t tcp_out_board_sacked(const TcpOutBoard *board)
{
    uint32_t sacked = 0u;
    for (uint8_t i = 0u; i < board->count; i++)
    {
        sacked += board->hi[i] - board->lo[i];
    }
    return sacked;
}

// The offset of the octet after the highest hole that IsLost () marks, or 0 when it marks none. IsLost
// () counts the ranges above an octet, so a hole that it marks has each lower hole marked too.
static uint32_t tcp_out_lost_end(const TcpOutBoard *board, uint32_t smss)
{
    uint32_t lost_end = 0u;
    uint32_t at = 0u;
    while (at < board->top)
    {
        uint32_t next = 0u;
        const uint32_t end = tcp_out_hole_end(board, at, &next);
        if (end > at && tcp_out_lost(board, at, smss))
        {
            lost_end = end;
        }
        at = next;
    }
    return lost_end;
}

// RFC 9937 sec 6.2: "With SACK, DeliveredData can be computed precisely as the change in SND.UNA, plus
// the signed change in quantity of data marked SACKed in the scoreboard." This is that sum between the
// two states of the ACK record, floored at zero.
static uint32_t tcp_out_prr_delta(const TcpOutIo *io)
{
    const uint64_t gain = (uint64_t)(io->ctl.prr_cur_una - io->ctl.prr_prev_una) + (uint64_t)io->ctl.prr_cur_sacked;
    // Explicit cast narrows the difference: SND.UNA moves less than 2^31 octets, and the SACKed octets
    // fit the flight.
    return (gain > (uint64_t)io->ctl.prr_prev_sacked) ? (uint32_t)(gain - (uint64_t)io->ctl.prr_prev_sacked) : 0u;
}

// The ACK record. Each congestion entry calls this, so the first one on an ACK moves the record, and a
// later one on the same ACK finds no change. The return is DeliveredData for the first one, else 0.
static uint32_t tcp_out_prr_track(TcpOutIo *io, const TcpOutBoard *board)
{
    const uint32_t sacked = tcp_out_board_sacked(board);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PRR_SEEN) == 0u)
    {
        io->ctl.prr_prev_una = io->vars.snd_una;
        io->ctl.prr_prev_sacked = sacked;
        io->ctl.prr_cur_una = io->vars.snd_una;
        io->ctl.prr_cur_sacked = sacked;
        io->ctl.flags |= (uint16_t)IDEMIP_TCP_CTL_PRR_SEEN;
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
static void tcp_out_prr_step(TcpOutIo *io, uint32_t delivered, uint32_t inflight, embed_bool safe)
{
    const uint64_t smss = (uint64_t)io->timer_args.smss;
    const uint64_t ssthresh = (uint64_t)io->ctl.ssthresh;
    const uint64_t prr_out = (uint64_t)io->ctl.prr_out;
    io->ctl.prr_delivered += delivered;
    const uint64_t prr_delivered = (uint64_t)io->ctl.prr_delivered;
    uint64_t snd_cnt = 0u;
    if ((uint64_t)inflight > ssthresh && io->ctl.prr_recover_fs != 0u)
    {
        // "out = DIV_ROUND_UP(prr_delivered * ssthresh, RecoverFS)", and "SndCnt = out - prr_out"
        const uint64_t fs = (uint64_t)io->ctl.prr_recover_fs;
        const uint64_t out = ((prr_delivered * ssthresh) + fs - 1u) / fs;
        snd_cnt = (out > prr_out) ? (out - prr_out) : 0u;
    }
    else
    {
        // "SndCnt = MAX(prr_delivered - prr_out, DeliveredData)"
        const uint64_t ahead = (prr_delivered > prr_out) ? (prr_delivered - prr_out) : 0u;
        snd_cnt = (ahead > (uint64_t)delivered) ? ahead : (uint64_t)delivered;
        if (safe)
        {
            snd_cnt += smss; // "SndCnt += SMSS"
        }
        // "SndCnt = MIN(ssthresh - inflight, SndCnt)"
        const uint64_t room = (ssthresh > (uint64_t)inflight) ? (ssthresh - (uint64_t)inflight) : 0u;
        snd_cnt = (room < snd_cnt) ? room : snd_cnt;
    }
    if (prr_out == 0u && snd_cnt == 0u)
    {
        snd_cnt = smss;
    }
    // "cwnd = inflight + SndCnt", held to the 32-bit window.
    const uint64_t cwnd = (uint64_t)inflight + snd_cnt;
    // Explicit cast narrows the window, which the test before it holds at or below 0xFFFFFFFF.
    io->ctl.cwnd = (cwnd > 0xFFFFFFFFull) ? 0xFFFFFFFFu : (uint32_t)cwnd;
}

// RFC 9937 sec 6.1 at the start of a recovery, then sec 6.2 on the ACK that starts it. RecoverFS is
// "inflight, the bytes cumulatively acknowledged in the ACK triggering recovery, the bytes SACKed in the
// ACK triggering recovery, and the bytes between SND.UNA and SND.NXT that have been marked lost". That
// sum is the unSACKed octets from SND.UNA to SND.NXT before the ACK, which the record holds. The ACK
// shows a loss, so it is not a SafeACK.
static void tcp_out_prr_begin(TcpOutIo *io, const TcpOutBoard *board)
{
    const uint32_t smss = io->timer_args.smss;
    io->ctl.prr_delivered = 0u;
    io->ctl.prr_out = 0u;
    const uint32_t before = io->vars.snd_nxt - io->ctl.prr_prev_una;
    io->ctl.prr_recover_fs = (before > io->ctl.prr_prev_sacked) ? (before - io->ctl.prr_prev_sacked) : 0u;
    io->ctl.prr_lost_end = io->vars.snd_una + tcp_out_lost_end(board, smss);
    tcp_out_prr_step(io, tcp_out_prr_delta(io), tcp_out_pipe(board, 0u, smss), EMBED_FALSE);
}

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
    const uint32_t smss = io->timer_args.smss;
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
    const uint32_t delivered = tcp_out_prr_track(io, &board);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u || delivered == 0u)
    {
        return;
    }
    const uint32_t lost = tcp_out_lost_end(&board, smss);
    const embed_bool further =
        (lost != 0u && (int32_t)(io->vars.snd_una + lost - io->ctl.prr_lost_end) > 0) ? EMBED_TRUE : EMBED_FALSE;
    if (further)
    {
        io->ctl.prr_lost_end = io->vars.snd_una + lost;
    }
    const embed_bool advanced = (io->ctl.prr_cur_una != io->ctl.prr_prev_una) ? EMBED_TRUE : EMBED_FALSE;
    tcp_out_prr_step(io, delivered, tcp_out_pipe(&board, tcp_out_rxt_end(io), smss),
                     (advanced && !further) ? EMBED_TRUE : EMBED_FALSE);
}
#endif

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
    const uint32_t smss = io->timer_args.smss;
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
    // (1) "If DupAcks >= DupThresh, go to step (4)." (2) "If DupAcks < DupThresh but IsLost (HighACK +
    // 1) returns true ... go to step (4)."
    if (io->ctl.dupacks < (uint8_t)IDEMIP_TCP_DUPACK_THRESH && !tcp_out_lost(&board, 0u, smss))
    {
        return;
    }
    // sec 5.1: "a new recovery phase (as described in Section 5) MUST NOT be initiated until HighACK is
    // greater than or equal to the new value of RecoveryPoint."
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u && (int32_t)(io->vars.snd_una - 1u - io->ctl.recover) < 0)
    {
        return;
    }
    // (4.1) "RecoveryPoint = HighData"
    io->ctl.recover = io->vars.snd_nxt - 1u;
    io->ctl.flags |= (uint16_t)(IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_RECOVERY | IDEMIP_TCP_CTL_RESCUE_SET);
    const uint32_t half = io->timer_args.flight >> 1;
    const uint32_t floor2 = smss << 1;
    io->ctl.ssthresh = (half > floor2) ? half : floor2;
#if IDEMIP_ENABLE_TCP_PRR
    tcp_out_prr_begin(io, &board);
#else
    io->ctl.cwnd = io->ctl.ssthresh;
#endif
    // (4.3) "Retransmit the first data segment presumed dropped -- the segment starting with sequence
    // number HighACK + 1. To prevent repeated retransmission of the same data or a premature rescue
    // retransmission, set both HighRxt and RescueRxt to the highest sequence number in the retransmitted
    // segment."
    uint32_t next = 0u;
    const uint32_t end = tcp_out_hole_end(&board, 0u, &next);
    const uint32_t len = (end < smss) ? end : smss;
    io->res.seg_seq = io->vars.snd_una;
    io->res.seg_len = len;
    io->ctl.high_rxt = io->vars.snd_una + len - 1u;
    io->ctl.rescue_rxt = io->ctl.high_rxt;
    io->res.fast_rtx = EMBED_TRUE;
#if IDEMIP_ENABLE_TCP_PRR
    io->ctl.prr_out += len; // RFC 9937 sec 6.3: "prr_out += (data sent)"
#endif
    tcp_out_cwr_owed(io);
    tcp_out_pmtu_lost(io, EMBED_FALSE);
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
void idemip_tcp_out_cc_dupack(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.fast_rtx = EMBED_FALSE;
    io->res.seg_seq = 0u;
    io->res.seg_len = 0u;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->timer_args.smss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) != 0u)
    {
        tcp_out_sack_dupack(io);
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
    if (io->ctl.dupacks != (uint8_t)IDEMIP_TCP_DUPACK_THRESH)
    {
        return;
    }
    const uint32_t recover = ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u) ? io->ctl.recover : io->vars.iss;
    // "the acknowledgment 'ack_number' covers more than recover when ack_number - 1 > recover"
    if ((int32_t)(io->vars.snd_una - 1u - recover) <= 0)
    {
        return;
    }
    io->ctl.recover = io->vars.snd_nxt - 1u;
    io->ctl.flags |= (uint16_t)(IDEMIP_TCP_CTL_RECOVER_SET | IDEMIP_TCP_CTL_RECOVERY);
    const uint32_t half = io->timer_args.flight >> 1;
    const uint32_t floor2 = io->timer_args.smss << 1;
    io->ctl.ssthresh = (half > floor2) ? half : floor2;
    io->ctl.cwnd = io->ctl.ssthresh + (io->timer_args.smss << 1) + io->timer_args.smss;
    io->res.fast_rtx = EMBED_TRUE;
    tcp_out_cwr_owed(io);
    tcp_out_pmtu_lost(io, EMBED_FALSE);
}

// RFC 6582 sec 3.2 step 3, the response to an ACK of new data in fast recovery. Out of fast recovery,
// the count of duplicate ACKs goes back to zero and nothing else changes.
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
void idemip_tcp_out_cc_recover(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.partial = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
#if IDEMIP_ENABLE_TCP_PRR
    // RFC 9937 sec 6.2 on a partial ACK. On the ACK that ends the recovery, sec 6.4 sets cwnd below.
    tcp_out_prr_ack(io);
#endif
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) == 0u)
    {
        io->ctl.dupacks = 0u;
        return;
    }
    const embed_bool full = ((int32_t)(io->vars.snd_una - 1u - io->ctl.recover) >= 0) ? EMBED_TRUE : EMBED_FALSE;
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
            io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_RECOVERY;
#if IDEMIP_ENABLE_TCP_PRR
            io->ctl.cwnd = io->ctl.ssthresh;
#endif
        }
        return;
    }
    const uint32_t smss = io->timer_args.smss;
    if (full)
    {
        const uint32_t flight = io->vars.snd_nxt - io->vars.snd_una;
        const uint32_t window = ((flight > smss) ? flight : smss) + smss;
        io->ctl.cwnd = (io->ctl.ssthresh < window) ? io->ctl.ssthresh : window;
        io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_RECOVERY;
        io->ctl.dupacks = 0u;
        return;
    }
    const uint32_t acked = io->timer_args.acked;
    io->ctl.cwnd = (io->ctl.cwnd > acked) ? (io->ctl.cwnd - acked) : 0u;
    if (acked >= smss)
    {
        io->ctl.cwnd += smss;
    }
    io->res.partial = EMBED_TRUE;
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
void idemip_tcp_out_sack_next(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.seg_seq = 0u;
    io->res.seg_len = 0u;
    io->res.seg_new = EMBED_FALSE;
    io->res.pipe = 0u;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->send_args.eff_snd_mss == 0u ||
        (io->ctl.flags & IDEMIP_TCP_CTL_SACK_OK) == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const uint32_t smss = io->send_args.eff_snd_mss;
    TcpOutBoard board;
    tcp_out_board_load(io, &board);
    const uint32_t pipe = tcp_out_pipe(&board, tcp_out_rxt_end(io), smss);
    io->res.pipe = pipe;
    if (io->ctl.cwnd < pipe || (io->ctl.cwnd - pipe) < smss)
    {
        return;
    }
    const embed_bool recovery = ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    if (recovery && tcp_out_sack_hole(io, &board, smss, EMBED_TRUE))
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
#if IDEMIP_ENABLE_TCP_PRR
    if (recovery)
    {
        io->ctl.prr_out += io->res.seg_len; // RFC 9937 sec 6.3: "prr_out += (data sent)"
    }
#endif
}

// RFC 4821 sec 7.2. "The initial value for search_high SHOULD be the largest possible packet that might
// be supported by the flow." This end takes the configuration sec 7.2 calls conservative: "set
// eff_pmtu to search_high, and rely on ICMP PTB messages to set the eff_pmtu down as appropriate. In
// this configuration, classical PMTUD is fully functional and PLPMTUD is only invoked to recover from
// ICMP black holes". Each full-sized packet that the peer acknowledges then raises search_low.
void idemip_tcp_out_pmtu_init(uint8_t *work)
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
    uint16_t floor = 0u;
    if (io->pmtu_args.ip_version == 4u)
    {
        floor = (uint16_t)IDEMIP_IP4_MIN_FORWARD_MTU;
    }
    else if (io->pmtu_args.ip_version == 6u)
    {
        floor = (uint16_t)IDEMIP_IPV6_MIN_MTU;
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
    io->ctl.pmtu_deadline = (uint32_t)IDEMIP_TCP_TIMER_OFF;
    io->ctl.flags &= (uint16_t)~(IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_PROBE_AGAIN);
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
void idemip_tcp_out_pmtu_probe(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.probe = EMBED_FALSE;
    io->res.seg_seq = 0u;
    io->res.seg_len = 0u;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || io->ctl.eff_pmtu == 0u || io->send_args.eff_snd_mss == 0u)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if ((io->ctl.flags & (IDEMIP_TCP_CTL_PROBE | IDEMIP_TCP_CTL_RECOVERY)) != 0u || io->ctl.dupacks != 0u ||
        io->ctl.nrtx != 0u)
    {
        return;
    }
    if (io->ctl.pmtu_deadline != (uint32_t)IDEMIP_TCP_TIMER_OFF &&
        (int32_t)(io->timer_args.now_ms - io->ctl.pmtu_deadline) < 0)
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
    uint32_t size = (uint32_t)io->ctl.search_low + (((uint32_t)io->ctl.search_high - io->ctl.search_low + 1u) >> 1);
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE_AGAIN) != 0u && io->ctl.probe_size > io->ctl.search_low &&
        io->ctl.probe_size <= io->ctl.search_high)
    {
        size = io->ctl.probe_size;
    }
    if (size <= io->pmtu_args.overhead)
    {
        return; // the headers leave no data octet for the probe to carry
    }
    const uint32_t len = size - io->pmtu_args.overhead;
    const uint64_t need = (uint64_t)len + ((uint64_t)IDEMIP_TCP_DUPACK_THRESH * io->send_args.eff_snd_mss);
    const uint32_t edge = tcp_out_from(io->vars.snd_una + io->vars.snd_wnd, io->vars.snd_nxt);
    const uint32_t window = (edge < 0x80000000u) ? edge : 0u;
    const uint32_t flight = tcp_out_from(io->vars.snd_nxt, io->vars.snd_una);
    const uint32_t room = (io->ctl.cwnd > flight) ? (io->ctl.cwnd - flight) : 0u;
    const uint32_t avail = (window < room) ? window : room;
    if (avail <= len || (uint64_t)avail < need || (uint64_t)io->send_args.queued < need)
    {
        return;
    }
    // Explicit cast narrows the size and the length, which the range of search_high holds in 16 bits
    io->ctl.probe_size = (uint16_t)size;
    io->ctl.probe_len = (uint16_t)len;
    io->ctl.probe_seq = io->vars.snd_nxt;
    io->ctl.flags = (uint16_t)((io->ctl.flags | IDEMIP_TCP_CTL_PROBE) & ~IDEMIP_TCP_CTL_PROBE_AGAIN);
    io->res.seg_seq = io->vars.snd_nxt;
    io->res.seg_len = len;
    io->res.probe = EMBED_TRUE;
}

// RFC 4821 sec 7.6.1: "When the probe is delivered, it is an indication that the Path MTU is at least
// as large as the probe size. Set search_low to the probe size. If the probe size is larger than the
// eff_pmtu, raise eff_pmtu to the probe size." sec 7.1: "If eff_pmtu is larger than search_low, it is
// explicitly permitted to send non-probe packets larger than search_low. When such a packet is
// acknowledged, it is effectively an 'implicit probe' and search_low SHOULD be raised to the size of
// the acknowledged packet."
void idemip_tcp_out_pmtu_acked(uint8_t *work)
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
    const uint32_t probe_end = io->ctl.probe_seq + io->ctl.probe_len;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u && (int32_t)(io->vars.snd_una - probe_end) >= 0)
    {
        io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_PROBE;
        io->ctl.search_low = io->ctl.probe_size;
        io->ctl.eff_pmtu = (io->ctl.probe_size > io->ctl.eff_pmtu) ? io->ctl.probe_size : io->ctl.eff_pmtu;
    }
    else if (io->pmtu_args.mtu > io->ctl.search_low && io->pmtu_args.mtu <= io->ctl.eff_pmtu)
    {
        io->ctl.search_low = io->pmtu_args.mtu;
    }
    tcp_out_pmtu_raise_arm(io, was);
}

// RFC 4821 sec 7.2 relies "on ICMP PTB messages to set the eff_pmtu down as appropriate", and sec 7.6.2:
// "If an ICMP PTB message is received matching the probe packet, then search_high and eff_pmtu MAY be
// set from the MTU value indicated in the message." The MTU bounds the probe range as well, and a value
// below the sec 7.7 lower bound takes the bound.
void idemip_tcp_out_pmtu_ptb(uint8_t *work)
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
    const uint16_t mtu = (io->pmtu_args.mtu > io->ctl.pmtu_floor) ? io->pmtu_args.mtu : io->ctl.pmtu_floor;
    io->ctl.eff_pmtu = (mtu < io->ctl.eff_pmtu) ? mtu : io->ctl.eff_pmtu;
    io->ctl.search_high = (mtu < io->ctl.search_high) ? mtu : io->ctl.search_high;
    io->ctl.search_low = (mtu < io->ctl.search_low) ? mtu : io->ctl.search_low;
    if ((io->ctl.flags & IDEMIP_TCP_CTL_PROBE) != 0u && io->ctl.probe_size > mtu)
    {
        io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_PROBE; // the message matches the probe, so it failed
    }
    tcp_out_pmtu_raise_arm(io, was);
}

// RFC 4821 sec 7.3: "When the timer expires, search_high should be reset to its initial value
// (described above) so that probing can resume. Thus, if the path changes, increasing the Path MTU, then
// the flow will eventually take advantage of it." Before convergence the deadline only holds the next
// probe back, and its end needs nothing more. A range that the reset leaves converged sets the timer
// again.
void idemip_tcp_out_pmtu_expire(uint8_t *work)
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
    io->ctl.pmtu_deadline = (uint32_t)IDEMIP_TCP_TIMER_OFF;
    tcp_out_pmtu_raise_arm(io, EMBED_FALSE);
}

// RFC 9293 sec 3.8.4: "Keep-alive packets MUST only be sent when no sent data is outstanding, and no
// data or acknowledgment packets have been received for the connection within an interval (MUST-26)."
// The interval starts here, and the count of probes with no answer goes back to zero. A connection
// whose keep-alives are off has an idle interval of zero, and its timer stops.
void idemip_tcp_out_keep_arm(uint8_t *work)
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
                                ? (uint32_t)IDEMIP_TCP_TIMER_OFF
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
void idemip_tcp_out_keep_expire(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->reply = (TcpOutReply){0};
    io->res.keep_probe = EMBED_FALSE;
    io->res.keep_dead = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (io->ctl.keep_idle_ms == 0u)
    {
        io->ctl.keep_deadline = (uint32_t)IDEMIP_TCP_TIMER_OFF;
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
        io->ctl.keep_deadline = (uint32_t)IDEMIP_TCP_TIMER_OFF;
        io->res.keep_dead = EMBED_TRUE;
        return;
    }
    io->reply.seq = io->vars.snd_nxt - 1u;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (uint16_t)(IDEMIP_TCP_ACK | tcp_out_echo(io));
    io->res.keep_probe = EMBED_TRUE;
    io->ctl.keep_cnt_sent++;
    io->ctl.keep_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.keep_intvl_ms);
}

// RFC 9293 sec 3.8.6.3 MUST-40: the delay "MUST be less than 0.5 seconds". The deadline of the
// delayed acknowledgment has passed, so the acknowledgment "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>" of
// sec 3.10.7.4 goes now. A connection with no acknowledgment that waits gets no segment.
void idemip_tcp_out_delack_expire(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->reply = (TcpOutReply){0};
    io->res.delack = EMBED_FALSE;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (io->ctl.ack_segs == 0u)
    {
        io->ctl.ack_deadline = (uint32_t)IDEMIP_TCP_TIMER_OFF;
        return;
    }
    io->reply.seq = io->vars.snd_nxt;
    io->reply.ack = io->vars.rcv_nxt;
    io->reply.flags = (uint16_t)(IDEMIP_TCP_ACK | tcp_out_echo(io));
    io->res.delack = EMBED_TRUE;
    tcp_out_ack_sent(io);
}

// --- RFC 3168, Explicit Congestion Notification ----------------------------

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
void idemip_tcp_out_ecn(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    TcpOutIo *io = TCP_OUT_IO(work);
    io->status = IDEMIP_ERR;
    io->res.ecn = (uint8_t)IDEMIP_ECN_NOT_ECT;
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY)
    {
        return;
    }
    io->status = IDEMIP_OK;
    TcpOutBuildArgs *a = &io->build_args;
    const embed_bool ecn_ok = ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u) ? EMBED_TRUE : EMBED_FALSE;
    // Explicit cast narrows the mask result, which keeps the eight bits of the flags.
    uint8_t flags = (uint8_t)(a->flags & ~(IDEMIP_TCP_ECE | IDEMIP_TCP_CWR));
    if ((flags & IDEMIP_TCP_RST) != 0u)
    {
        a->flags = flags;
        return;
    }
    if ((flags & IDEMIP_TCP_SYN) != 0u)
    {
        if ((flags & IDEMIP_TCP_ACK) == 0u && (io->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) != 0u)
        {
            flags |= (uint8_t)(IDEMIP_TCP_ECE | IDEMIP_TCP_CWR);
        }
        else if ((flags & IDEMIP_TCP_ACK) != 0u && ecn_ok)
        {
            flags |= (uint8_t)IDEMIP_TCP_ECE;
        }
        a->flags = flags;
        return;
    }
    if ((flags & IDEMIP_TCP_ACK) != 0u)
    {
        flags |= tcp_out_echo(io);
    }
    if (ecn_ok && a->len != 0u && a->seq == io->vars.snd_nxt && io->vars.snd_wnd != 0u)
    {
        io->res.ecn = (uint8_t)IDEMIP_ECN_ECT0;
        if ((io->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) != 0u)
        {
            flags |= (uint8_t)IDEMIP_TCP_CWR;
            io->ctl.flags &= (uint16_t)~IDEMIP_TCP_CTL_CWR_OWED;
        }
    }
    a->flags = flags;
}

// RFC 3168 sec 6.1.2: "TCP should not react to congestion indications more than once every window of
// data". True when a reduction already covers the window that SND.UNA is in: fast recovery, a fast
// retransmit or a timeout under RFC 6582 recover, or an earlier echo under ecn_recover. The test is the
// one RFC 6582 sec 3.2 step 2 makes, "the acknowledgment 'ack_number' covers more than recover when
// ack_number - 1 > recover".
static embed_bool tcp_out_window_cut(const TcpOutIo *io)
{
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVERY) != 0u)
    {
        return EMBED_TRUE;
    }
    if ((io->ctl.flags & IDEMIP_TCP_CTL_RECOVER_SET) != 0u && (int32_t)(io->vars.snd_una - 1u - io->ctl.recover) <= 0)
    {
        return EMBED_TRUE;
    }
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_RECOVER_SET) != 0u &&
        (int32_t)(io->vars.snd_una - 1u - io->ctl.ecn_recover) <= 0)
    {
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// RFC 3168 sec 6.1.2, the sender's response to an ECN-Echo ACK. "The indication of congestion should
// be treated just as a congestion loss in non-ECN-Capable TCP. That is, the TCP source halves the
// congestion window "cwnd" and reduces the slow start threshold "ssthresh"." RFC 5681 sec 3.1 gives the
// threshold for a loss, equation (4), "ssthresh = max (FlightSize / 2, 2*SMSS)". cwnd comes down to it
// and never goes up: "The sending TCP SHOULD NOT increase the congestion window in response to the
// receipt of an ECN-Echo ACK packet."
//
// With cwnd at one segment, "the sending TCP MUST reset the retransmit timer on receiving the ECN-Echo
// packet when the congestion window is one." A connection that did not negotiate ECN changes nothing.
void idemip_tcp_out_cc_ecn(uint8_t *work)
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
    if ((io->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) == 0u)
    {
        return;
    }
    const uint32_t smss = io->timer_args.smss;
    if (io->ctl.cwnd <= smss)
    {
        if (io->ctl.rto == 0u)
        {
            io->ctl.rto = (uint32_t)IDEMIP_TCP_RTO_INIT_MS;
        }
        io->ctl.rtx_deadline = tcp_out_deadline(io->timer_args.now_ms, io->ctl.rto);
    }
    if (tcp_out_window_cut(io))
    {
        return;
    }
    const uint32_t half = io->timer_args.flight >> 1;
    const uint32_t floor2 = smss << 1;
    io->ctl.ssthresh = (half > floor2) ? half : floor2;
    if (io->ctl.cwnd > io->ctl.ssthresh)
    {
        io->ctl.cwnd = io->ctl.ssthresh;
    }
    io->ctl.bytes_acked = 0u;
    io->ctl.ecn_recover = io->vars.snd_nxt - 1u;
    io->ctl.flags |= (uint16_t)(IDEMIP_TCP_CTL_ECN_RECOVER_SET | IDEMIP_TCP_CTL_CWR_OWED);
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
void idemip_tcp_out_mss(uint8_t *work)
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
    if (TCP_OUT_CTX(work)->ready != TCP_OUT_READY || m->sack_blocks > (uint8_t)IDEMIP_TCP_SACK_BLOCKS_MAX ||
        (m->ip_version != 4u && m->ip_version != 6u))
    {
        return;
    }
    const embed_bool v6 = (m->ip_version == 6u) ? EMBED_TRUE : EMBED_FALSE;
    const uint32_t ip_hdr = v6 ? (uint32_t)IDEMIP_IPV6_HDR_LEN : (uint32_t)IDEMIP_IPV4_HDR_LEN;
    // MUST-15: "If an MSS Option is not received at connection setup, TCP implementations MUST assume
    // a default send MSS of 536 (576 - 40) for IPv4 or 1220 (1280 - 60) for IPv6".
    const uint32_t fallback = v6 ? (uint32_t)IDEMIP_IPV6_DEFAULT_SEND_MSS : (uint32_t)IDEMIP_IPV4_DEFAULT_SEND_MSS;
    const uint32_t send_mss = (m->send_mss != 0u) ? (uint32_t)m->send_mss : fallback;
    // A data segment carries no SYN, so the encoder leaves out the kinds that only a SYN carries.
    TcpOutBuildArgs seg = {0};
    seg.flags = (uint8_t)IDEMIP_TCP_ACK;
    seg.opts = m->opts;
    seg.sack_blocks = m->sack_blocks;
    const uint16_t opts_len = tcp_out_opts_len(&seg);
    if (opts_len > (uint16_t)IDEMIP_TCP_OPTS_MAX)
    {
        return;
    }
    // Explicit casts widen the sixteen-bit operands to the thirty-two bits of the sums below
    const uint32_t top = (send_mss + (uint32_t)IDEMIP_TCP_HDR_LEN < (uint32_t)m->mms_s)
                             ? send_mss + (uint32_t)IDEMIP_TCP_HDR_LEN
                             : (uint32_t)m->mms_s;
    const uint32_t cost = (uint32_t)IDEMIP_TCP_HDR_LEN + (uint32_t)opts_len + (uint32_t)m->ip_opts_len;
    if (top <= cost || (uint32_t)m->emtu_r <= ip_hdr + (uint32_t)IDEMIP_TCP_HDR_LEN)
    {
        return;
    }
    // Explicit cast narrows both, which MMS_S and EMTU_R hold below 65536 as sixteen-bit operands
    io->res.eff_snd_mss = (uint16_t)(top - cost);
    io->res.mss_option = (uint16_t)((uint32_t)m->emtu_r - ip_hdr - (uint32_t)IDEMIP_TCP_HDR_LEN);
    io->status = IDEMIP_OK;
#endif
}

EMBED_END_DECLS
