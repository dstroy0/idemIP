// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_in.h
 * @brief SEGMENT ARRIVES, RFC 9293 sec 3.10.7.
 *
 * One arriving segment is read into the operand block as the RFC 9293 sec 3.3.1 Table 4 current
 * segment variables plus the sec 3.1 control bits, the connection's sec 3.3.1 variables and sec 3.3.2
 * state arrive with it, and the call reports the variables it changed, the state it moved to, and
 * what the caller must send and signal. Nothing here holds a segment's octets, reaches a TCB table,
 * or sends anything: a caller loads the TCB through @ref TcpPcbNs::load, calls one entry, and stores
 * what came back.
 *
 * The security and compartment of RFC 9293 Appendix A.1 are not carried by a TCB here, so the third
 * check of sec 3.10.7.4 and the third of sec 3.10.7.3 have nothing to compare and are not made.
 *
 * RFC 7323 sec 5.3's PAWS rule R1 runs ahead of the sec 3.10.7.4 first check, over
 * @ref TcpPcbCtl::ts_recent and @ref TcpPcbCtl::last_ack_sent, while @ref IDEMIP_TCP_CTL_TS_OK is
 * set. Rule R3 saves the timestamp only of a segment that passes the window test of rule R2 and the
 * ACK test of RFC 5961 sec 5.2. The caller sets that flag when the SYN exchange carried a Timestamps
 * option both ways. A segment with no option is then dropped, by RFC 7323 sec 3.2, unless it has the RST
 * or the SYN bit.
 */

#ifndef IDEMIP_TCP_IN_H
#define IDEMIP_TCP_IN_H

#include "src/tcp/tcp_pcb.h"

#if IDEMIP_ENABLE_TCP

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// What a call asks the caller to do
// ---------------------------------------------------------------------------
// One bit per action RFC 9293 sec 3.10.7 names. A caller acts on the set and nothing else: the
// entries here send no segment, signal no user, and free no queue.
//
// CLOSING is a FIN and RESET is a reset, so the application can hear "whether it closed normally or was aborted" (RFC
// 9293 sec 3.6 MUST-12).

#define IDEMIP_TCP_IN_ACT_ACK (1u << 0)         ///< send @ref TcpInReply, an acknowledgment
#define IDEMIP_TCP_IN_ACT_RST (1u << 1)         ///< send @ref TcpInReply, a reset (sec 3.5.2)
#define IDEMIP_TCP_IN_ACT_TEXT (1u << 2)        ///< deliver @ref TcpInResult::text_len octets to the user
#define IDEMIP_TCP_IN_ACT_PUSH (1u << 3)        ///< "carries a PUSH flag, then the user is informed"
#define IDEMIP_TCP_IN_ACT_URGENT (1u << 4)      ///< "signal the user that the remote side has urgent data"
#define IDEMIP_TCP_IN_ACT_ESTABLISHED (1u << 5) ///< the connection reached ESTABLISHED on this segment
#define IDEMIP_TCP_IN_ACT_CLOSING (1u << 6)     ///< signal the user "connection closing"
#define IDEMIP_TCP_IN_ACT_RESET (1u << 7)       ///< signal the user "connection reset"
#define IDEMIP_TCP_IN_ACT_REFUSED (1u << 8)     ///< signal the user "connection refused"
#define IDEMIP_TCP_IN_ACT_LISTEN (1u << 9)      ///< "return this connection to LISTEN state"
#define IDEMIP_TCP_IN_ACT_DELETE (1u << 10)     ///< "delete the TCB"
#define IDEMIP_TCP_IN_ACT_FLUSH (1u << 11)      ///< "the retransmission queue should be flushed"
#define IDEMIP_TCP_IN_ACT_ACKED (1u << 12)      ///< SND.UNA advanced by @ref TcpInResult::acked
#define IDEMIP_TCP_IN_ACT_HOLD (1u << 13)       ///< hold for later processing (sec 3.10.7.4, SHLD-31)
#define IDEMIP_TCP_IN_ACT_2MSL (1u << 14)       ///< "restart the 2 MSL time-wait timeout"
#define IDEMIP_TCP_IN_ACT_DUPACK (1u << 15)     ///< a duplicate ACK of RFC 5681 sec 2, with a window that is open
#define IDEMIP_TCP_IN_ACT_WND (1u << 16)        ///< "the send window should be updated"

/**
 * @brief RFC 5961 sec 3.2 and sec 4.2's challenge ACK, which @ref IDEMIP_TCP_IN_ACT_ACK carries.
 */
#define IDEMIP_TCP_IN_ACT_CHALLENGE (1u << 17)

/**
 * @brief RFC 5961 sec 7's throttle suppressed the acknowledgment, so no segment goes out.
 *
 * "The system administrator can configure the number of challenge ACKs that can be sent out in a
 * given interval." The same count limits the acknowledgment of a refused segment that has no data and no
 * FIN. Set with @ref IDEMIP_TCP_IN_ACT_CHALLENGE for a challenge, and without
 * @ref IDEMIP_TCP_IN_ACT_ACK in each case.
 */
#define IDEMIP_TCP_IN_ACT_THROTTLED (1u << 18)

/**
 * @brief RFC 7323 sec 5.3 rule R1 rejected the segment: it carried a Timestamps option whose
 * SEG.TSval is behind TS.Recent while TS.Recent is valid.
 *
 * Set with @ref IDEMIP_TCP_IN_ACT_ACK, which R1's "Send an acknowledgment in reply ... and drop the
 * segment" forms. @ref TcpInResult::acceptable stays false, the Table 6 test never having run.
 */
#define IDEMIP_TCP_IN_ACT_PAWS (1u << 19)

/**
 * @brief The acknowledgment of in-order data waits for the RFC 9293 sec 3.8.6.3 delayed ACK, and
 * @ref TcpPcbCtl::ack_deadline holds the millisecond it is due at.
 *
 * Set without @ref IDEMIP_TCP_IN_ACT_ACK. TcpOut.delack_expire forms the acknowledgment at the
 * deadline, unless a later segment or a send carries it first.
 */
#define IDEMIP_TCP_IN_ACT_DELACK (1u << 20)

/**
 * @brief The segment is an RFC 6675 sec 2 duplicate acknowledgment: it carries "a SACK block that
 * identifies previously unacknowledged and un-SACKed octets between HighACK and HighData".
 *
 * Set only while @ref IDEMIP_TCP_CTL_SACK_OK is set, after the scoreboard took the blocks. On a
 * connection with SACK, the caller calls TcpOut.cc_dupack on this bit and not on
 * @ref IDEMIP_TCP_IN_ACT_DUPACK.
 */
#define IDEMIP_TCP_IN_ACT_SACKED (1u << 21)

/**
 * @brief The segment is an RFC 3168 sec 6.1.2 ECN-Echo ACK: "an ACK packet with the ECN-Echo flag set
 * in the TCP header".
 *
 * Set only while @ref IDEMIP_TCP_CTL_ECN_OK is set, on an ACK that the fifth check takes. The caller
 * calls TcpOut.cc_ecn on this bit and not TcpOut.cc_ack, since "The sending TCP SHOULD NOT increase the
 * congestion window in response to the receipt of an ECN-Echo ACK packet."
 *
 * In the AccECN mode it says that the counters of the peer show new CE marks (RFC 9768 sec 4).
 */
#define IDEMIP_TCP_IN_ACT_ECE (1u << 22)

/**
 * @brief The first SACK block of the segment is an RFC 2883 D-SACK block, "specifying the sequence
 * numbers for the duplicate segment that triggers the acknowledgement".
 *
 * RFC 2883 sec 5: "the sender should compare the sequence space in the first SACK block to the
 * cumulative ACK which is carried IN THE SAME PACKET", and next "compares the sequence space in the
 * first SACK block with the sequence space in the second SACK block". The block is in
 * @ref TcpInResult::dsack_left and @ref TcpInResult::dsack_right. Set only while
 * @ref IDEMIP_TCP_CTL_SACK_OK is set and IDEMIP_ENABLE_TCP_RACK is 1, for TcpOut.rack_ack.
 */
#define IDEMIP_TCP_IN_ACT_DSACK (1u << 23)

/**
 * @brief The SYN that opened this connection from TIME-WAIT was an old duplicate, and the connection is in TIME-WAIT
 * again, as RFC 9293 sec 3.6.1 (2) asks.
 *
 * It takes the place of @ref IDEMIP_TCP_IN_ACT_LISTEN, with @ref IDEMIP_TCP_IN_ACT_FLUSH. The caller forgets the new
 * connection and keeps the TCB until @ref TcpPcbCtl::time_wait_deadline. Set only with
 * IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE.
 */
#define IDEMIP_TCP_IN_ACT_TIME_WAIT (1u << 24)

/** @brief The ACK of the segment passed the test of RFC 5961 sec 5.2, so a blind attacker did not send it. */
#define IDEMIP_TCP_IN_ACT_ACK_VALID (1u << 25)

// ---------------------------------------------------------------------------
// Options a parse found (RFC 9293 sec 3.2, RFC 7323, RFC 2018)
// ---------------------------------------------------------------------------

#define IDEMIP_TCP_IN_OPT_MSS (1u << 0)       ///< kind 2 was present
#define IDEMIP_TCP_IN_OPT_WS (1u << 1)        ///< kind 3 was present
#define IDEMIP_TCP_IN_OPT_TS (1u << 2)        ///< kind 8 was present
#define IDEMIP_TCP_IN_OPT_SACK_PERM (1u << 3) ///< kind 4 was present
#define IDEMIP_TCP_IN_OPT_SACK (1u << 4)      ///< kind 5 was present, with one to four blocks
#define IDEMIP_TCP_IN_OPT_FASTOPEN (1u << 5)  ///< kind 34 was present on a SYN, with a valid Length
#define IDEMIP_TCP_IN_OPT_ACCECN (1u << 6)    ///< kind 172 or 174 was present, and not on a SYN without ACK

/**
 * @brief What a parse takes: one segment as it lies, and the addresses its checksum covers.
 *
 * @var TcpInParseArgs::seg       the segment, its RFC 9293 sec 3.1 header first, in the caller's
 *                                storage
 * @var TcpInParseArgs::local_ip  the pseudo-header Destination Address, IDEMIP_TCP_PCB_ADDR_BYTES
 *                                octets
 * @var TcpInParseArgs::remote_ip its Source Address, the same width
 * @var TcpInParseArgs::len       the segment's octets, header and data
 * @var TcpInParseArgs::ip_version 4 for the RFC 9293 sec 3.1 pseudo-header, 6 for RFC 8200 sec 8.1's
 * @var TcpInParseArgs::snd_scale RFC 7323 sec 2.2 Snd.Wind.Shift, left-shifted onto every Window
 *                                field but a SYN's
 * @var TcpInParseArgs::ecn       the RFC 3168 sec 5 ECN field of the IP header that carried the
 *                                segment, the two low-order bits of its TOS or Traffic Class octet
 */
typedef struct
{
    const embed_u8 *seg;
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
    embed_u16 len;
    embed_u8 ip_version;
    embed_u8 snd_scale;
    embed_u8 ecn;
} TcpInParseArgs;

/**
 * @brief The RFC 9293 sec 3.3.1 Table 4 current segment variables, and the sec 3.1 control bits.
 *
 * @var TcpInSegArgs::seq   SEG.SEQ, "segment sequence number"
 * @var TcpInSegArgs::ack   SEG.ACK, "segment acknowledgment number", significant only with ACK
 * @var TcpInSegArgs::wnd   SEG.WND, "segment window", already left-shifted by RFC 7323 sec 2.3's
 *                          Snd.Wind.Shift unless the segment carries SYN
 * @var TcpInSegArgs::len   SEG.LEN, "segment length", which sec 3.4 counts "counting SYN and FIN"
 * @var TcpInSegArgs::data_len the data octets alone, SEG.LEN less the SYN and FIN
 * @var TcpInSegArgs::up    SEG.UP, "segment urgent pointer", the sec 3.1 Urgent Pointer field, "a
 *                          positive offset from the sequence number in this segment"
 * @var TcpInSegArgs::flags the eight sec 3.1 control bits as carried, and AE with IDEMIP_ENABLE_TCP_ACCECN
 * @var TcpInSegArgs::ecn   the RFC 3168 sec 5 ECN codepoint of the datagram, which a parse takes from
 *                          @ref TcpInParseArgs::ecn
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 ack;
    embed_u32 wnd;
    embed_u32 len;
    embed_u16 data_len;
    embed_u16 up;
    embed_u16 flags;
    embed_u8 ecn;
} TcpInSegArgs;

/**
 * @brief What a parse read out of the options (RFC 9293 sec 3.2, RFC 7323 sec 2 and sec 3, RFC 2018, RFC 7413).
 *
 * @var TcpInOpts::tsval   RFC 7323 sec 3.2 TSval, valid when IDEMIP_TCP_IN_OPT_TS is set
 * @var TcpInOpts::tsecr   RFC 7323 sec 3.2 TSecr, valid with TS and the ACK bit both set
 * @var TcpInOpts::mss     RFC 9293 sec 3.2 Maximum Segment Size, valid with IDEMIP_TCP_IN_OPT_MSS
 * @var TcpInOpts::hdr_len the header octets the Data Offset named
 * @var TcpInOpts::present which options were there
 * @var TcpInOpts::ws      RFC 7323 sec 2.2 shift.cnt, clamped to fourteen, read only from a segment
 *                         with the SYN bit: "A Window Scale option in a segment without a SYN bit
 *                         MUST be ignored"
 * @var TcpInOpts::sack_left   RFC 2018 sec 3 "Left Edge of Block" of each block of kind 5, valid with
 *                             IDEMIP_TCP_IN_OPT_SACK
 * @var TcpInOpts::sack_right  its "Right Edge of Block"
 * @var TcpInOpts::sack_blocks the blocks kind 5 carried
 * @var TcpInOpts::fastopen_len    the octets of the RFC 7413 sec 4.1.1 Cookie, valid with
 *                                 IDEMIP_TCP_IN_OPT_FASTOPEN. 0 is a cookie request.
 * @var TcpInOpts::fastopen_cookie the Cookie
 * @var TcpInOpts::accecn_e0b    the EE0B field of RFC 9768 sec 3.2.3, valid with IDEMIP_TCP_ACCECN_E0B in accecn_fields
 * @var TcpInOpts::accecn_ceb    its ECEB field, with IDEMIP_TCP_ACCECN_CEB
 * @var TcpInOpts::accecn_e1b    its EE1B field, with IDEMIP_TCP_ACCECN_E1B
 * @var TcpInOpts::accecn_fields the fields that its Length has room for
 */
typedef struct
{
    embed_u32 tsval;
    embed_u32 tsecr;
    embed_u32 sack_left[IDEMIP_TCP_SACK_BLOCKS_MAX];
    embed_u32 sack_right[IDEMIP_TCP_SACK_BLOCKS_MAX];
    embed_u16 mss;
    embed_u16 hdr_len;
    embed_u8 present;
    embed_u8 ws;
    embed_u8 sack_blocks;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    embed_u8 fastopen_len;
    embed_u8 fastopen_cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
    embed_u32 accecn_e0b;
    embed_u32 accecn_ceb;
    embed_u32 accecn_e1b;
    embed_u8 accecn_fields;
#endif
} TcpInOpts;

/**
 * @brief The segment a call asks the caller to send.
 *
 * Every form RFC 9293 sec 3.10.7 emits is three fields: the acknowledgment
 * "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>", the two resets of sec 3.5.2, and the "<SEQ=ISS><ACK=RCV.NXT>
 * <CTL=SYN,ACK>" of sec 3.10.7.2.
 *
 * @var TcpInReply::seq   its Sequence Number
 * @var TcpInReply::ack   its Acknowledgment Number
 * @var TcpInReply::flags its control bits
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 ack;
    embed_u16 flags;
} TcpInReply;

/**
 * @brief What a call decided.
 *
 * @var TcpInResult::act        the actions above, ORed
 * @var TcpInResult::acked      octets SND.UNA advanced by, when IDEMIP_TCP_IN_ACT_ACKED is set
 * @var TcpInResult::text_seq   the Sequence Number of the first octet text_len covers
 * @var TcpInResult::text_off   octets from the segment's first data octet to that one, which is what
 *                              sec 3.10.7.4 trims: "If a segment's contents straddle the boundary
 *                              between old and new, only the new parts are processed."
 * @var TcpInResult::text_len   octets of that data inside the receive window
 * @var TcpInResult::acceptable the sec 3.4 Table 6 test's answer for this segment
 * @var TcpInResult::dsack_left  the left edge of the D-SACK block, with IDEMIP_TCP_IN_ACT_DSACK
 * @var TcpInResult::dsack_right its right edge
 */
typedef struct
{
    embed_u32 act;
    embed_u32 acked;
    embed_u32 dsack_left;
    embed_u32 dsack_right;
    embed_u32 text_seq;
    embed_u16 text_off;
    embed_u16 text_len;
    embed_bool acceptable;
} TcpInResult;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var TcpInIo::parse_args the segment a parse reads
 * @var TcpInIo::seg        that segment's Table 4 variables and control bits, which a parse writes
 *                          and every other entry reads
 * @var TcpInIo::vars       the connection's RFC 9293 sec 3.3.1 variables, in and out
 * @var TcpInIo::ctl        its estimator, congestion and option state, in and out
 * @var TcpInIo::state      its RFC 9293 sec 3.3.2 state, in and out
 * @var TcpInIo::now_ms     the caller's monotonic millisecond count, which RFC 5961 sec 7's window is
 *                          measured on
 * @var TcpInIo::listener   the listener the connection was accepted through, IDEMIP_TCP_PCB_NONE for
 *                          an active OPEN. sec 3.5 (MUST-11).
 * @var TcpInIo::held       the connection holds a segment above RCV.NXT. An in-order segment then
 *                          fills all or part of a gap, and RFC 5681 sec 4.2 says "the receiver SHOULD
 *                          send an immediate ACK" for it.
 * @var TcpInIo::status    what the call reports: OK, BUSY, or ERR
 * @var TcpInIo::opts       what a parse read out of the options
 * @var TcpInIo::reply      the segment to send, when the actions ask for one
 * @var TcpInIo::res        what the call decided
 */
typedef struct
{
    TcpInParseArgs parse_args;
    TcpInSegArgs seg;

    IdemIpTcpVars vars;
    TcpPcbCtl ctl;
    IdemIpTcpState state;
    embed_u16 listener;
    embed_u32 now_ms;
    embed_bool held;

    IdemIpStatus status;
    TcpInOpts opts;
    TcpInReply reply;
    TcpInResult res;
} TcpInIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime.

#define IDEMIP_TCP_IN_OFF_IO 0u ///< the operand and result block
#define IDEMIP_TCP_IN_OFF_CTX                                                                                          \
    (IDEMIP_TCP_IN_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(TcpInIo), IDEMIP_ALIGN)) ///< the running context

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_TCP_IN_IO(w) ((TcpInIo *)(void *)((w) + IDEMIP_TCP_IN_OFF_IO))

/**
 * @brief RFC 9293 sec 3.10.7 SEGMENT ARRIVES, over one connection's variables.
 *
 *   TcpIn.clear(work);
 *   IDEMIP_TCP_IN_IO(work)->parse_args.seg = frame + off;
 *   TcpIn.parse(work);
 *   IDEMIP_TCP_IN_IO(work)->vars = pcb_vars;
 *   TcpIn.segment(work);
 *   if (IDEMIP_TCP_IN_IO(work)->res.act & IDEMIP_TCP_IN_ACT_ACK) { ... }
 *
 * @c work is IDEMIP_TCP_IN_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the instance, so two
 * segment paths are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. A borrow that was never cleared, a state sec 3.3.2 does not name, a version
 * that names no address family, and a segment shorter than its own Data Offset are ERR: none of them
 * changes on a later tick. No entry reports BUSY, because none of them holds a resource that a later
 * call frees.
 *
 * @var TcpInNs::clear      zero the context and mark the borrow usable
 * @var TcpInNs::parse      read one segment's sec 3.1 header and sec 3.2 options into
 *                          @ref TcpInIo::seg and @ref TcpInIo::opts, after checking the Data Offset
 *                          and the checksum over the sec 3.1 pseudo-header
 * @var TcpInNs::acceptable the sec 3.4 Table 6 test alone, reported in
 *                          @ref TcpInResult::acceptable
 * @var TcpInNs::closed     sec 3.10.7.1 CLOSED STATE
 * @var TcpInNs::listen     sec 3.10.7.2 LISTEN STATE. With @ref IDEMIP_TCP_CTL_FASTOPEN set, it takes the
 *                          data of the SYN by RFC 7413 sec 4.2.2 and acknowledges it in the SYN,ACK.
 * @var TcpInNs::syn_sent   sec 3.10.7.3 SYN-SENT STATE
 * @var TcpInNs::segment    sec 3.10.7.4 Other States, all eight checks in the order it lists them,
 *                          with RFC 5961 sec 3.2's RST rule, sec 4.2's SYN rule, sec 5.2's ACK range
 *                          and RFC 1337's fix F1
 * @var TcpInNs::abort      end the connection of @ref TcpInIo::state as a reset does, on the hard ICMP error of
 *                          RFC 9293 sec 3.9.2.2. It sends nothing. CLOSED and LISTEN are ERR
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const parse)(embed_u8 *work);
    void (*const acceptable)(embed_u8 *work);
    void (*const closed)(embed_u8 *work);
    void (*const listen)(embed_u8 *work);
    void (*const syn_sent)(embed_u8 *work);
    void (*const segment)(embed_u8 *work);
    void (*const abort)(embed_u8 *work);
} TcpInNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_tcp_in_clear(embed_u8 *work);
void idemip_tcp_in_parse(embed_u8 *work);
void idemip_tcp_in_acceptable(embed_u8 *work);
void idemip_tcp_in_closed(embed_u8 *work);
void idemip_tcp_in_listen(embed_u8 *work);
void idemip_tcp_in_syn_sent(embed_u8 *work);
void idemip_tcp_in_segment(embed_u8 *work);
void idemip_tcp_in_abort(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `TcpIn.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE TcpInNs TcpIn EMBED_UNUSED = {.clear = idemip_tcp_in_clear,
                                                  .parse = idemip_tcp_in_parse,
                                                  .acceptable = idemip_tcp_in_acceptable,
                                                  .closed = idemip_tcp_in_closed,
                                                  .listen = idemip_tcp_in_listen,
                                                  .syn_sent = idemip_tcp_in_syn_sent,
                                                  .segment = idemip_tcp_in_segment,
                                                  .abort = idemip_tcp_in_abort};
// ---------------------------------------------------------------------------
// TIME-WAIT and a new SYN: RFC 6191, RFC 9293 sec 3.6.1
// ---------------------------------------------------------------------------
// Whether a SYN opens a connection again from TIME-WAIT (RFC 6191, RFC 9293 sec 3.6.1).
//
// RFC 9293 sec 3.6.1 has a connection stay in TIME-WAIT for two segment lifetimes, and it can take a new SYN of the
// peer before that (MAY-2). RFC 6191 sec 2 tells a new SYN from an old duplicate by its timestamp and its sequence
// number (SHLD-4).
//
// Dispatch calls this table for a SYN to a connection in TIME-WAIT that a listener also matches.
//
// The RFCs contradict each other about a SYN that opens nothing. RFC 6191 sec 2 says "silently drop the incoming SYN
// segment", under a SHOULD. RFC 9293 sec 3.10.7.4 fourth cites RFC 6191 for the new connection alone. For all other
// cases it takes the rule of RFC 5961 sec 4.2: "irrespective of the sequence number, TCP endpoints MUST send" a
// challenge ACK. No erratum of RFC 6191 settles this.
//
// idemIP obeys RFC 9293: it is the later document, it is STD 7, and its rule is a MUST. Thus a false result here means
// a challenge ACK and not silence. The two RFCs agree that the old connection stays in TIME-WAIT.

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

/**
 * @brief One SYN and the connection in TIME-WAIT that has its four-tuple.
 *
 * @var TcpTimeWaitArgs::seq       SEG.SEQ of the SYN
 * @var TcpTimeWaitArgs::tsval     its TSval, read with @ref TcpTimeWaitArgs::ts_new
 * @var TcpTimeWaitArgs::rcv_nxt   RCV.NXT of the old connection, one past the FIN of the peer
 * @var TcpTimeWaitArgs::ts_recent its TS.Recent, read with @ref TcpTimeWaitArgs::ts_old
 * @var TcpTimeWaitArgs::snd_nxt   its SND.NXT, one past its own FIN, for @ref TcpTimeWaitNs::iss
 * @var TcpTimeWaitArgs::isn       the RFC 6528 initial sequence number of the new connection, for the same entry
 * @var TcpTimeWaitArgs::ts_old    the old connection used timestamps
 * @var TcpTimeWaitArgs::ts_new    the new one would use them: the SYN has the option, and the SYN,ACK would too
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 tsval;
    embed_u32 rcv_nxt;
    embed_u32 ts_recent;
    embed_u32 snd_nxt;
    embed_u32 isn;
    embed_bool ts_old;
    embed_bool ts_new;
} TcpTimeWaitArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    embed_bool (*reopens)(const TcpTimeWaitArgs *args);
    embed_u32 (*iss)(const TcpTimeWaitArgs *args);
} TcpTimeWaitNs;
EMBED_TABLE_LAYOUT(TcpTimeWaitNs, reopens, iss);

/**
 * @brief Judge a SYN by the rules of RFC 6191 sec 2.
 *
 * @param args the SYN and the old connection
 * @return True where the SYN opens a new connection. False where the old one stays in TIME-WAIT.
 */
embed_bool idemip_tcp_time_wait_reopens(const TcpTimeWaitArgs *args);

/**
 * @brief The ISS of the connection that takes the place of the old one.
 *
 * @param args the old SND.NXT and the ISN of the generator
 * @return The ISN where it is past each sequence number that the old connection used, and else one that is.
 */
embed_u32 idemip_tcp_time_wait_iss(const TcpTimeWaitArgs *args);

EMBED_TABLE_STORAGE TcpTimeWaitNs tcp_time_wait EMBED_UNUSED = {
    .reopens = idemip_tcp_time_wait_reopens,
    .iss = idemip_tcp_time_wait_iss,
};

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

// ---------------------------------------------------------------------------
// an ICMP error on the connection: RFC 9293 sec 3.9.2.2, RFC 5927
// ---------------------------------------------------------------------------
// What one ICMP error does to the TCP connection that it names (RFC 9293 sec 3.9.2.2, RFC 5927).
//
// RFC 9293 sec 3.9.2.2 has a TCP act on an ICMP error, "directing it to the connection that created the error
// (MUST-54)". No ICMP message has a proof of its sender, so RFC 5927 sec 4.1 tests the quoted sequence number first.
// An error that names no octet in flight does nothing.
//
// Dispatch finds the connection from the quote and calls this table.

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP

/** @brief Octets of a TCP header that a quote must have: the ports and the Sequence Number, the 64 bits of RFC 792. */
#define IDEMIP_TCP_ICMP_QUOTE_MIN 8u

/** @brief What an ICMP error does to a connection. */
typedef enum
{
    IDEMIP_TCP_ICMP_NONE = 0, ///< the message names no connection of this host
    IDEMIP_TCP_ICMP_STALE,    ///< the quoted sequence number is not in flight, so nothing happens (RFC 5927 sec 4.1)
    IDEMIP_TCP_ICMP_IGNORED,  ///< RFC 5925 sec 7.8 has a connection with TCP-AO ignore it. A log can have it
    IDEMIP_TCP_ICMP_SOFT,     ///< tell the application (RFC 9293 MUST-47). The connection goes on (MUST-56, SHLD-25)
    IDEMIP_TCP_ICMP_TOO_BIG,  ///< a smaller path MTU, for Pmtu4 or pmtu6. The connection goes on
    IDEMIP_TCP_ICMP_ABORT     ///< a hard error that ends the connection (RFC 9293 SHLD-26)
} IdemIpTcpIcmpVerdict;

/**
 * @brief One ICMP error and the connection that it names.
 *
 * @var TcpIcmpArgs::seq         the Sequence Number of the quoted segment
 * @var TcpIcmpArgs::snd_una     SND.UNA of the connection
 * @var TcpIcmpArgs::snd_nxt     its SND.NXT
 * @var TcpIcmpArgs::state       its state
 * @var TcpIcmpArgs::ip_version  4 for an ICMPv4 message, 6 for an ICMPv6 one
 * @var TcpIcmpArgs::type        the Type of the message
 * @var TcpIcmpArgs::code        its Code
 * @var TcpIcmpArgs::ao          the connection has TCP-AO, and it does not ask for these messages
 * @var TcpIcmpArgs::hard_aborts a hard error ends a connection in a synchronized state too
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 snd_una;
    embed_u32 snd_nxt;
    IdemIpTcpState state;
    embed_u8 ip_version;
    embed_u8 type;
    embed_u8 code;
    embed_bool ao;
    embed_bool hard_aborts;
} TcpIcmpArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    IdemIpTcpIcmpVerdict (*judge)(const TcpIcmpArgs *args);
} TcpIcmpNs;
EMBED_TABLE_LAYOUT(TcpIcmpNs, judge);

/**
 * @brief Judge one ICMP error against the connection that it names.
 *
 * @param args the error and the connection
 * @return What the error does. It is never IDEMIP_TCP_ICMP_NONE, which is for a message with no connection.
 */
IdemIpTcpIcmpVerdict idemip_tcp_icmp_judge(const TcpIcmpArgs *args);

EMBED_TABLE_STORAGE TcpIcmpNs tcp_icmp EMBED_UNUSED = {
    .judge = idemip_tcp_icmp_judge,
};

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP

// ---------------------------------------------------------------------------
// Accurate ECN: RFC 9768
// ---------------------------------------------------------------------------
// Accurate ECN feedback for TCP (RFC 9768), which updates RFC 3168.
//
// RFC 3168 gives a sender one congestion signal in a round trip. AccECN counts each CE packet, and sends the low three
// bits of the count in the AE, CWR and ECE flags of each segment (sec 3.2.2). The AccECN Option can add the counts of
// payload octets (sec 3.2.3).
//
// A connection asks for it with TcpPcbOptArgs::ecn, and a listener takes it with TcpPcbListenArgs::ecn. A
// peer that has RFC 3168 alone gets RFC 3168, by Table 2 of sec 3.1.2. TcpIn, TcpOut and Dispatch call this table. Each
// segment of such a connection goes through TcpOut.ecn before TcpOut.build.
//
// These parts are for the caller:
//   - Sec 3.1.4.1 has an initiator remember a path on which the SYN with the three flags had no answer. The caller
//     knows it from TcpPcbCtl::nrtx, and can open the next connection with ecn off.
//   - Sec 3.2.2.3 suggests a check for CE marks on all packets of the first round trips, and gives no rule for it.
//     TcpPcbAccecn::s_cep has the count for one.
//
// The state is a TcpPcbAccecn, in the control block of the connection. The table holds nothing.

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN

/**
 * @name The three flags as one field
 *
 * RFC 9768 sec 3.2.2 has the "ACE" field at the bits of AE, CWR and ECE, with ECE as the least significant one.
 * @{
 */
#define IDEMIP_TCP_ACE_SHIFT 6u
#define IDEMIP_TCP_ACE_MASK 7u
/** @brief The three flags of a control-bit word, as a number from 0 to 7. */
#define IDEMIP_TCP_ACE_OF(flags_) ((embed_u8)(((flags_) >> IDEMIP_TCP_ACE_SHIFT) & IDEMIP_TCP_ACE_MASK))
/** @brief The control bits of a number from 0 to 7. */
#define IDEMIP_TCP_ACE_FLAGS(ace_) ((embed_u16)(((embed_u32)(ace_) & IDEMIP_TCP_ACE_MASK) << IDEMIP_TCP_ACE_SHIFT))
/** @} */

/** @brief What a SYN or a SYN,ACK asks of the connection. */
typedef enum
{
    IDEMIP_TCP_ACCECN_TAKEN = 0, ///< nothing more
    IDEMIP_TCP_ACCECN_CE,        ///< the peer got the SYN with a CE mark, which is congestion
    IDEMIP_TCP_ACCECN_RESET,     ///< sec 3.1.5: the handshake has both kinds of ECN, so the connection ends
} TcpAccecnVerdict;

/**
 * @brief The feedback of one acknowledgment.
 *
 * @var TcpAccecnAckArgs::acked     octets that it acknowledges for the first time, the ones of SACK included
 * @var TcpAccecnAckArgs::tsval     its TSval, read with @ref TcpAccecnAckArgs::ts
 * @var TcpAccecnAckArgs::ceb       the ECEB field of its AccECN Option
 * @var TcpAccecnAckArgs::mss       the segment size of the sender, for the estimate of sec 3.2.2.5.2
 * @var TcpAccecnAckArgs::ace       its ACE field
 * @var TcpAccecnAckArgs::fields    the IDEMIP_TCP_ACCECN_ fields that its option has
 * @var TcpAccecnAckArgs::later     SND.UNA went up, so no later ACK came before this one
 * @var TcpAccecnAckArgs::zeroed    it ends SYN-RECEIVED, and an EE0B or EE1B field of its option is zero
 * @var TcpAccecnAckArgs::option    it has an AccECN Option
 * @var TcpAccecnAckArgs::ts        it has a timestamp, and the connection uses them
 * @var TcpAccecnAckArgs::handshake it is a pure ACK with no SACK block that ends SYN-RECEIVED, so sec 3.2.2.1 has Table
 * 4 for its ACE field
 */
typedef struct
{
    embed_u32 acked;
    embed_u32 tsval;
    embed_u32 ceb;
    embed_u16 mss;
    embed_u8 ace;
    embed_u8 fields;
    embed_bool later;
    embed_bool zeroed;
    embed_bool option;
    embed_bool ts;
    embed_bool handshake;
} TcpAccecnAckArgs;

/**
 * @brief What a segment that goes out has.
 *
 * @var TcpAccecnSegArgs::seq     its sequence number
 * @var TcpAccecnSegArgs::snd_una SND.UNA
 * @var TcpAccecnSegArgs::len     its data octets
 * @var TcpAccecnSegArgs::space   the option octets that are free in it
 * @var TcpAccecnSegArgs::syn     it is a SYN,ACK
 * @var TcpAccecnSegArgs::fresh   its data was not sent before. A segment with no data counts as fresh.
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 snd_una;
    embed_u16 len;
    embed_u8 space;
    embed_bool syn;
    embed_bool fresh;
} TcpAccecnSegArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    TcpAccecnVerdict (*syn)(TcpPcbAccecn *state, embed_u8 ace, embed_u8 ecn);
    TcpAccecnVerdict (*syn_ack)(TcpPcbAccecn *state, embed_u8 ace, embed_u8 ecn, embed_u16 data_len);
    void (*cookie)(TcpPcbAccecn *state);
    void (*received)(TcpPcbAccecn *state, embed_u8 ecn, embed_u16 data_len, embed_bool waiting);
    embed_bool (*feedback)(TcpPcbAccecn *state, const TcpAccecnAckArgs *args);
    embed_u8 (*reflect)(embed_u8 ecn);
    embed_u8 (*ace)(const TcpPcbAccecn *state);
    embed_u8 (*syn_ack_ace)(TcpPcbAccecn *state);
    embed_bool (*option_owed)(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);
    embed_u8 (*option_plan)(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);
    void (*option_put)(const TcpPcbAccecn *state, embed_u8 *at, embed_u8 kind, embed_u8 len);
    void (*sent)(TcpPcbAccecn *state);
} TcpAccecnNs;
EMBED_TABLE_LAYOUT(TcpAccecnNs, syn, syn_ack, cookie, received, feedback, reflect, ace, syn_ack_ace, option_owed,
                   option_plan, option_put, sent);

/**
 * @brief Take a SYN. The first one sets the mode by Table 2 of sec 3.1.2, and a later one of the same handshake does
 * not change it (sec 3.1.5).
 *
 * @param state the state of the connection
 * @param ace   the three flags of the SYN
 * @param ecn   the ECN field of its IP header, which the SYN,ACK reflects
 */
TcpAccecnVerdict idemip_tcp_accecn_syn(TcpPcbAccecn *state, embed_u8 ace, embed_u8 ecn);

/** @brief Take a SYN,ACK, by the same two rules. @p data_len is its payload, which sec 3.2 has the counters include. */
TcpAccecnVerdict idemip_tcp_accecn_syn_ack(TcpPcbAccecn *state, embed_u8 ace, embed_u8 ecn, embed_u16 data_len);

/** @brief Enter the AccECN mode at the ACK of a SYN cookie, whose ACE field is 2 to 7 (sec 5.1). */
void idemip_tcp_accecn_cookie(TcpPcbAccecn *state);

/**
 * @brief Count one acceptable packet that is no SYN (sec 3.2), and find whether it must have an ACK now
 * (sec 3.2.2.5.1), which @ref TcpPcbAccecn::ack_now then says.
 *
 * @param state    the state of the connection
 * @param ecn      the ECN field of its IP header
 * @param data_len its payload octets
 * @param waiting  received data still waits for an acknowledgment, that of this packet included
 */
void idemip_tcp_accecn_received(TcpPcbAccecn *state, embed_u8 ecn, embed_u16 data_len, embed_bool waiting);

/**
 * @brief Read the feedback of an ACK into the counters of the sender.
 *
 * @return True where it has a CE mark that the sender must answer as RFC 3168 sec 6.1.2 answers an ECN-Echo.
 */
embed_bool idemip_tcp_accecn_feedback(TcpPcbAccecn *state, const TcpAccecnAckArgs *args);

/** @brief The ACE value that reflects an ECN field in the handshake, from Tables 2 and 3. */
embed_u8 idemip_tcp_accecn_reflect(embed_u8 ecn);

/** @brief The ACE value of a pure ACK that goes out now. */
embed_u8 idemip_tcp_accecn_ace(const TcpPcbAccecn *state);

/** @brief The ACE value of a SYN,ACK that goes out now, with the fallback of sec 3.2.3.2.2. */
embed_u8 idemip_tcp_accecn_syn_ack_ace(TcpPcbAccecn *state);

/** @brief Whether this segment has a reason for the option, for which a third SACK block gives way (sec 3.2.3.3). */
embed_bool idemip_tcp_accecn_option_owed(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);

/**
 * @brief Choose the option of a segment, once option_owed is true.
 *
 * @return Its Length, 2, 5, 8 or 11, with the Kind in @ref TcpPcbAccecn::kind. Zero where the fields that must be in it
 *         do not fit.
 */
embed_u8 idemip_tcp_accecn_option_plan(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);

/** @brief Write an option of @p kind and @p len at @p at, with the counters as they are now. */
void idemip_tcp_accecn_option_put(const TcpPcbAccecn *state, embed_u8 *at, embed_u8 kind, embed_u8 len);

/** @brief A segment with ACK went out, so no CE mark waits for one, and the handshake encoding ends. */
void idemip_tcp_accecn_sent(TcpPcbAccecn *state);

EMBED_TABLE_STORAGE TcpAccecnNs tcp_accecn EMBED_UNUSED = {
    .syn = idemip_tcp_accecn_syn,
    .syn_ack = idemip_tcp_accecn_syn_ack,
    .cookie = idemip_tcp_accecn_cookie,
    .received = idemip_tcp_accecn_received,
    .feedback = idemip_tcp_accecn_feedback,
    .reflect = idemip_tcp_accecn_reflect,
    .ace = idemip_tcp_accecn_ace,
    .syn_ack_ace = idemip_tcp_accecn_syn_ack_ace,
    .option_owed = idemip_tcp_accecn_option_owed,
    .option_plan = idemip_tcp_accecn_option_plan,
    .option_put = idemip_tcp_accecn_option_put,
    .sent = idemip_tcp_accecn_sent,
};

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN

/**
 * @brief The SACK blocks that this end sends, RFC 2018 sec 4, in @ref TcpPcbCtl::sack_left and @ref
 * TcpPcbCtl::sack_right.
 *
 * @var TcpSackNs::hold   put the block with the newest held segment first. The blocks that it does not cover stay
 * behind it, the most recent one ahead
 * @var TcpSackNs::blocks take out each block that RCV.NXT reached, and return how many stay. The RFC 2883 report of
 * @ref TcpPcbCtl::dup_left counts as one more, and it goes first
 * @var TcpSackNs::sent   a segment with the blocks has gone, so the report of RFC 2883 is not due again
 */
typedef struct
{
    void (*const hold)(TcpPcbCtl *ctl, embed_u32 left, embed_u32 right);
    embed_u8 (*const blocks)(TcpPcbCtl *ctl, embed_u32 rcv_nxt);
    void (*const sent)(TcpPcbCtl *ctl);
} TcpSackNs;

void idemip_tcp_sack_hold(TcpPcbCtl *ctl, embed_u32 left, embed_u32 right);
embed_u8 idemip_tcp_sack_blocks(TcpPcbCtl *ctl, embed_u32 rcv_nxt);
void idemip_tcp_sack_sent(TcpPcbCtl *ctl);

EMBED_TABLE_STORAGE TcpSackNs tcp_sack EMBED_UNUSED = {
    .hold = idemip_tcp_sack_hold, .blocks = idemip_tcp_sack_blocks, .sent = idemip_tcp_sack_sent};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP

#endif // IDEMIP_TCP_IN_H
