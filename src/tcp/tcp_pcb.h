// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_pcb.h
 * @brief The Transmission Control Blocks, the listeners, the send queue and the out-of-order queue.
 *
 * RFC 9293 sec 3.3.1: "We conceive of these variables being stored in a connection record called a
 * Transmission Control Block or TCB. Among the variables stored in the TCB are the local and remote
 * IP addresses and port numbers... In addition, several variables relating to the send and receive
 * sequence numbers are stored in the TCB." One table entry is one TCB, holding the address pair, the
 * port pair, the sec 3.3.1 Table 2 send variables, the sec 3.3.1 Table 3 receive variables, and the
 * sec 3.3.2 state.
 *
 * The TCB type is this module's. Every field a connection needs from outside reaches it through
 * @ref TcpPcbNs::load and @ref TcpPcbNs::store, which copy the sec 3.3.1 variables, the sec 3.3.2
 * state and the estimator and congestion state between one entry and the operand block. Nothing here
 * holds a segment's octets: a queued segment names the caller's data, and a held out-of-order
 * segment names the receive descriptor it is pinned in.
 */

#ifndef IDEMIP_TCP_PCB_H
#define IDEMIP_TCP_PCB_H

#include "src/ip/ip4_security.h"
#include "src/ip/ip4_source_route.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"

#if IDEMIP_ENABLE_TCP

EMBED_BEGIN_DECLS

/**
 * @brief Octets an address operand and an address in an entry span.
 *
 * RFC 4291 sec 2: "IPv6 addresses are 128-bit identifiers for interfaces and sets of interfaces".
 * An RFC 791 sec 3.1 address is the first four of them.
 */
#define IDEMIP_TCP_PCB_ADDR_BYTES 16u

/** @brief The index that names no entry. Reported when nothing matched and nothing was free. */
#define IDEMIP_TCP_PCB_NONE 0xFFFFu

/**
 * @brief RFC 9293 sec 3.1: a port of zero, which is the request for an unused one rather than a bind
 * of port zero.
 */
#define IDEMIP_TCP_PCB_PORT_ANY 0u

/**
 * @brief The first port a bind of IDEMIP_TCP_PCB_PORT_ANY draws from.
 *
 * RFC 6056 sec 3.2: "the dynamic ports consist of the range 49152-65535. However, ephemeral port
 * selection algorithms should use the whole range 1024-65535", and "Ephemeral port selection
 * algorithms SHOULD use the largest possible port range, since this reduces the chances of an
 * off-path attacker of guessing the selected port numbers." The pool wraps with a mask so no divide
 * runs, which makes it a power of two, and 32768-65535 is the largest such window inside 1024-65535:
 * 32768 ports against the 16384 of RFC 6335 sec 6's Dynamic Ports alone. RFC 6056 sec 3.1's
 * exclusion of the ports a listener holds is what keeps the wider pool off the host's own services.
 */
#define IDEMIP_TCP_PCB_PORT_EPH_FIRST 32768u

/** @brief The last ephemeral port, the last port there is. */
#define IDEMIP_TCP_PCB_PORT_EPH_LAST 65535u

/** @brief The ephemeral ports, 32768 of them, a power of two so the walk wraps with a mask. */
#define IDEMIP_TCP_PCB_PORT_EPH_COUNT (IDEMIP_TCP_PCB_PORT_EPH_LAST - IDEMIP_TCP_PCB_PORT_EPH_FIRST + 1u)

/** @brief The mask that wraps an ephemeral port walk, IDEMIP_TCP_PCB_PORT_EPH_COUNT - 1. */
#define IDEMIP_TCP_PCB_PORT_EPH_MASK (IDEMIP_TCP_PCB_PORT_EPH_COUNT - 1u)

EMBED_STATIC_ASSERT((IDEMIP_TCP_PCB_PORT_EPH_COUNT & IDEMIP_TCP_PCB_PORT_EPH_MASK) == 0u,
                    "the ephemeral ports must number a power of two so the walk wraps with a mask");
EMBED_STATIC_ASSERT((IDEMIP_TCP_PCB_PORT_EPH_FIRST & IDEMIP_TCP_PCB_PORT_EPH_MASK) == 0u,
                    "the first ephemeral port must be a multiple of their count so an OR rebuilds the port");
EMBED_STATIC_ASSERT(IDEMIP_TCP_PCB_PORT_EPH_FIRST >= 1024u,
                    "RFC 6056 sec 3.2 bounds an ephemeral pool below at 1024, the first non-System Port");

/**
 * @brief The eleven states of RFC 9293 sec 3.3.2.
 *
 * "The states are: LISTEN, SYN-SENT, SYN-RECEIVED, ESTABLISHED, FIN-WAIT-1, FIN-WAIT-2, CLOSE-WAIT,
 * CLOSING, LAST-ACK, TIME-WAIT, and the fictional state CLOSED. CLOSED is fictional because it
 * represents the state when there is no TCB, and therefore, no connection." CLOSED is zero, so a
 * zeroed entry reads as the state that has no TCB.
 */
EMBED_ENUM_BYTE(
    IdemIpTcpState,
    IDEMIP_TCP_STATE_CLOSED = 0,   ///< "represents no connection state at all"
    IDEMIP_TCP_STATE_LISTEN,       ///< "waiting for a connection request from any remote TCP peer and port"
    IDEMIP_TCP_STATE_SYN_SENT,     ///< "waiting for a matching connection request after having sent a
                                   ///< connection request"
    IDEMIP_TCP_STATE_SYN_RECEIVED, ///< "waiting for a confirming connection request acknowledgment after
                                   ///< having both received and sent a connection request"
    IDEMIP_TCP_STATE_ESTABLISHED,  ///< "an open connection, data received can be delivered to the user"
    IDEMIP_TCP_STATE_FIN_WAIT_1,   ///< "waiting for a connection termination request from the remote TCP
                                   ///< peer, or an acknowledgment of the connection termination request
                                   ///< previously sent"
    IDEMIP_TCP_STATE_FIN_WAIT_2,   ///< "waiting for a connection termination request from the remote TCP peer"
    IDEMIP_TCP_STATE_CLOSE_WAIT,   ///< "waiting for a connection termination request from the local user"
    IDEMIP_TCP_STATE_CLOSING,      ///< "waiting for a connection termination request acknowledgment from the
                                   ///< remote TCP peer"
    IDEMIP_TCP_STATE_LAST_ACK,     ///< "waiting for an acknowledgment of the connection termination request
                                   ///< previously sent to the remote TCP peer"
    IDEMIP_TCP_STATE_TIME_WAIT,    ///< "waiting for enough time to pass to be sure the remote TCP peer
                                   ///< received the acknowledgment of its connection termination request"
);

/** @brief The eleven states, so a walk over them is bounded by a constant. */
#define IDEMIP_TCP_STATES 11u

/**
 * @brief The RFC 9293 sec 3.3.1 send and receive sequence variables of one TCB.
 *
 * Table 2, the send sequence variables, then Table 3, the receive sequence variables, at the widths
 * sec 3.4 fixes: "This space ranges from 0 to 2^32 - 1." A window is 32 bits wide because RFC 7323
 * sec 2.2 shifts the 16-bit Window field left by Snd.Wind.Shift.
 *
 * @var IdemIpTcpVars::snd_una SND.UNA, "send unacknowledged"
 * @var IdemIpTcpVars::snd_nxt SND.NXT, "send next"
 * @var IdemIpTcpVars::snd_wnd SND.WND, "send window". RFC 9293 sec 3.1: "The window size MUST be treated as an unsigned
 *                             number" (MUST-1), in 32 bits here and in RCV.WND (REC-1)
 * @var IdemIpTcpVars::snd_up  SND.UP, "send urgent pointer". A connection starts with it at ISS. When the application
 *                             sends urgent data, the caller sets it to the sequence number of the octet after the last
 *                             one of that data, sent or still queued. @c TcpOut.urgent reads it
 * @var IdemIpTcpVars::snd_wl1 SND.WL1, "segment sequence number used for last window update"
 * @var IdemIpTcpVars::snd_wl2 SND.WL2, "segment acknowledgment number used for last window update"
 * @var IdemIpTcpVars::iss     ISS, "initial send sequence number"
 * @var IdemIpTcpVars::rcv_nxt RCV.NXT, "receive next"
 * @var IdemIpTcpVars::rcv_wnd RCV.WND, "receive window"
 * @var IdemIpTcpVars::rcv_up  RCV.UP, "receive urgent pointer". A connection starts with it at RCV.NXT. While it is
 *                             ahead of RCV.NXT, the distance is the urgent octets that still have to come, for RFC
 *                             9293 sec 3.8.5 MUST-33. At RCV.NXT or behind it, each urgent octet is here.
 * @var IdemIpTcpVars::irs     IRS, "initial receive sequence number"
 */
typedef struct
{
    uint32_t snd_una;
    uint32_t snd_nxt;
    uint32_t snd_wnd;
    uint32_t snd_up;
    uint32_t snd_wl1;
    uint32_t snd_wl2;
    uint32_t iss;
    uint32_t rcv_nxt;
    uint32_t rcv_wnd;
    uint32_t rcv_up;
    uint32_t irs;
} IdemIpTcpVars;

/**
 * @brief The most that RCV.UP stays behind RCV.NXT.
 *
 * A window is below 2^30 octets (RFC 7323 sec 2.3), so one advance from here keeps the two within 2^31.
 */
#define IDEMIP_TCP_UP_BEHIND_MAX 0x40000000u

/**
 * @brief Move RCV.NXT over octets that the connection takes.
 *
 * Two sequence numbers compare only within 2^31 of each other. An RCV.UP that stays where it is would look ahead again
 * after that many octets, and new urgent data would then give no signal. RCV.UP thus follows at a fixed distance.
 *
 * @param vars  the sequence variables of the connection
 * @param count the octets taken, with a FIN counted as one
 */
static inline void idemip_tcp_rcv_advance(IdemIpTcpVars *vars, uint32_t count)
{
    vars->rcv_nxt += count;
    const uint32_t behind = vars->rcv_nxt - vars->rcv_up;
    if (behind > IDEMIP_TCP_UP_BEHIND_MAX && behind < 0x80000000u)
    {
        vars->rcv_up = vars->rcv_nxt - IDEMIP_TCP_UP_BEHIND_MAX;
    }
}

/**
 * @brief The deadline of a timer that does not run.
 *
 * A deadline that falls on this value takes the next millisecond, so a timer that runs never reads
 * as off.
 */
#define IDEMIP_TCP_TIMER_OFF 0u

// ---------------------------------------------------------------------------
// The bits of TcpPcbCtl::flags
// ---------------------------------------------------------------------------

/** @brief RFC 6298 (5.7), the retransmission timer expired awaiting the ACK of a SYN. */
#define IDEMIP_TCP_CTL_SYN_RTX (1u << 0)

/**
 * @brief RFC 7323 sec 3.2 Snd.TS.OK, set "Once TSopt has been successfully negotiated, that is both
 * <SYN> and <SYN,ACK> contain TSopt".
 *
 * sec 5.3's PAWS check runs on a synchronized connection only while this is set. sec 3.2 has the peer send the option
 * in each segment from then on, so a segment with no option is dropped.
 */
#define IDEMIP_TCP_CTL_TS_OK (1u << 1)

/**
 * @brief RFC 6582 sec 3.2, the connection is in fast recovery.
 *
 * The third duplicate ACK sets it when the cumulative acknowledgment covers more than recover. A full
 * acknowledgment or a retransmission timeout clears it.
 */
#define IDEMIP_TCP_CTL_RECOVERY (1u << 2)

/**
 * @brief @ref TcpPcbCtl::recover holds a sequence number.
 *
 * RFC 6582 sec 3.2 step 1: "When the TCP protocol control block is initialized, recover is set to the
 * initial send sequence number." While this bit is clear, recover is ISS. TcpOut.cc_recover sets it on the first ACK
 * that covers more than recover, and moves recover up with SND.UNA from then on.
 */
#define IDEMIP_TCP_CTL_RECOVER_SET (1u << 3)

/**
 * @brief RFC 2018 sec 2: both SYNs carried SACK-permitted, so the connection uses SACK.
 *
 * tcp_in sets it, as for @ref IDEMIP_TCP_CTL_TS_OK. While it is set, tcp_in keeps the RFC 6675
 * sec 4 scoreboard, and the congestion entries of tcp_out follow RFC 6675 sec 5 in place of RFC 6582.
 */
#define IDEMIP_TCP_CTL_SACK_OK (1u << 4)

/**
 * @brief RFC 6675 RescueRxt holds a sequence number. While this bit is clear, RescueRxt is
 * "undefined".
 */
#define IDEMIP_TCP_CTL_RESCUE_SET (1u << 5)

/** @brief An RFC 4821 sec 7.5 probe is outstanding, at @ref TcpPcbCtl::probe_seq. */
#define IDEMIP_TCP_CTL_PROBE (1u << 6)

/**
 * @brief The last probe was RFC 4821 sec 7.6.4 inconclusive: "the same-sized probe SHOULD be attempted
 * again as soon as the probing preconditions are met".
 */
#define IDEMIP_TCP_CTL_PROBE_AGAIN (1u << 7)

/**
 * @brief This end takes part in ECN, RFC 3168 sec 6.1.1. An active OPEN sends an "ECN-setup SYN
 * packet", and a passive OPEN answers an ECN-setup SYN with an "ECN-setup SYN-ACK packet".
 *
 * TcpPcb.opt sets it on a TCB, and dispatch copies it from the listener onto a connection that the
 * listener accepts. It does not commit the connection to ECN: @ref IDEMIP_TCP_CTL_ECN_OK does that, or
 * @ref TcpPcbAccecn::mode for the feedback of RFC 9768.
 */
#define IDEMIP_TCP_CTL_ECN_SETUP (1u << 8)

/**
 * @brief The SYN exchange negotiated ECN. RFC 3168 sec 6.1.1: "Before a TCP connection can use ECN,
 * Host A sends an ECN-setup SYN packet, and Host B sends an ECN-setup SYN-ACK packet."
 *
 * tcp_in sets it in LISTEN and SYN-SENT, and only on a connection with
 * @ref IDEMIP_TCP_CTL_ECN_SETUP. While it is set, new data goes out with ECT(0), a CE mark on
 * arriving data starts the echo, and an ECN-Echo ACK reduces the congestion window.
 */
#define IDEMIP_TCP_CTL_ECN_OK (1u << 9)

/**
 * @brief RFC 3168 sec 6.1.3: this end received a CE data packet, so each ACK it sends carries ECE.
 * The receiver "continues to set the ECN-Echo flag in all the ACK packets it sends ... until it
 * receives a CWR packet".
 */
#define IDEMIP_TCP_CTL_ECE_OWED (1u << 10)

/**
 * @brief RFC 3168 sec 6.1.2: the congestion window went down, so the first new data packet carries
 * CWR. "When an ECN-Capable TCP sender reduces its congestion window for any reason (because of a
 * retransmit timeout, a Fast Retransmit, or in response to an ECN Notification), the TCP sender sets
 * the CWR flag in the TCP header of the first new data packet sent after the window reduction."
 */
#define IDEMIP_TCP_CTL_CWR_OWED (1u << 11)

/** @brief @ref TcpPcbCtl::ecn_recover holds a sequence number. */
#define IDEMIP_TCP_CTL_ECN_RECOVER_SET (1u << 12)

/**
 * @brief The RFC 9937 ACK record, @ref TcpPcbCtl::prr_cur_una and @ref TcpPcbCtl::prr_cur_sacked,
 * holds the state that an ACK left.
 */
#define IDEMIP_TCP_CTL_PRR_SEEN (1u << 13)

/**
 * @brief An RFC 9438 congestion avoidance stage runs, so @ref TcpPcbCtl::cubic_epoch_ms holds
 * t_epoch, "The time in seconds at which the current congestion avoidance stage started".
 */
#define IDEMIP_TCP_CTL_CUBIC_EPOCH (1u << 14)

/**
 * @brief The connection takes part in RFC 7413 TCP Fast Open.
 *
 * On a passive connection it is sec 4.2's FastOpened flag, "to mark if a connection has successfully
 * performed a TFO": dispatch sets it when the cookie of the SYN is valid, and TcpIn.listen then takes
 * the data of the SYN. On an active connection TcpOut.connect sets it where the application asks for Fast
 * Open, and dispatch then updates the cookie cache from the SYN-ACK.
 */
#define IDEMIP_TCP_CTL_FASTOPEN (1u << 15)

// ---------------------------------------------------------------------------
// The bits of TcpPcbCtl::refuse
// ---------------------------------------------------------------------------
// Each SYN of this end offers the three options, and each SYN of a peer that has one turns it on. A set bit takes this
// end out of one, so a zeroed member takes part in all of them.

#define IDEMIP_TCP_REFUSE_WS (1u << 0)   ///< the Window Scale option (RFC 7323 sec 2.2)
#define IDEMIP_TCP_REFUSE_TS (1u << 1)   ///< the Timestamps option (RFC 7323 sec 3.2)
#define IDEMIP_TCP_REFUSE_SACK (1u << 2) ///< the SACK-permitted option (RFC 2018 sec 2)

// ---------------------------------------------------------------------------
// The bits of TcpPcbCtl::tx, the send machine of tcp_out
// ---------------------------------------------------------------------------

/** @brief The SYN exchange turned on window scaling, so a SYN,ACK has the option, with a shift of zero also. */
#define IDEMIP_TCP_TX_WS_OK (1u << 0)

/** @brief The SYN or the SYN,ACK found no place in the send path, and did not go out. */
#define IDEMIP_TCP_TX_SYN_OWED (1u << 1)

/**
 * @brief The segment that ends at @ref TcpPcbCtl::rtseq went out one time, at @ref TcpPcbCtl::rt_ms. Its ACK gives the
 * sample of RFC 6298 sec 3, and a retransmission turns the bit off.
 */
#define IDEMIP_TCP_TX_TIMING (1u << 2)

/** @brief The SYN of the peer had the Fast Open option, and the SYN,ACK gives it a cookie (RFC 7413 sec 4.2.2). */
#define IDEMIP_TCP_TX_COOKIE (1u << 3)

/** @brief The Nagle algorithm is off (RFC 9293 sec 3.7.4 MUST-17). TcpPcb.opt sets it. */
#define IDEMIP_TCP_TX_NODELAY (1u << 4)

/** @brief The application closed the connection, and the FIN waits for the data ahead of it (RFC 9293 sec 3.10.4). */
#define IDEMIP_TCP_TX_FIN_OWED (1u << 5)

/** @brief The FIN went out, so it is the last sequence number below SND.NXT. */
#define IDEMIP_TCP_TX_FIN_SENT (1u << 6)

/**
 * @brief A retransmission timeout came, and the octets from @ref TcpPcbCtl::high_rxt to @ref TcpPcbCtl::recover go out
 * again in slow start (RFC 5681 sec 3.1). With RFC 8985, the marks of its segments say this.
 */
#define IDEMIP_TCP_TX_GO_BACK (1u << 7)

/** @brief A CLOSE in SYN-RECEIVED waits for ESTABLISHED (RFC 9293 sec 3.10.4). */
#define IDEMIP_TCP_TX_CLOSE_OWED (1u << 8)

/**
 * @brief The path got smaller, and one segment alone goes until an ACK comes (RFC 1191 sec 6.4).
 * @ref TcpPcbCtl::high_rxt is past SND.UNA when that segment went.
 */
#define IDEMIP_TCP_TX_ONE (1u << 9)

/** @brief A duplicate ACK or a SACK block shows a hole and no recovery runs, and @ref TcpPcbCtl::sign_nxt has a value.
 */
#define IDEMIP_TCP_TX_SIGN (1u << 10)

/**
 * @brief The values of @ref TcpPcbCtl::hystart_phase, where RFC 9406 HyStart++ stands.
 *
 * @var IDEMIP_TCP_HYSTART_OFF  HyStart++ does not run: cc_init has not started it, or a congestion
 *                              event or the end of CSS ended it, so slow start is the one of RFC 5681
 * @var IDEMIP_TCP_HYSTART_SLOW the standard slow start of RFC 9406 sec 4.2
 * @var IDEMIP_TCP_HYSTART_CSS  sec 4.2 Conservative Slow Start
 */
#define IDEMIP_TCP_HYSTART_OFF 0u
#define IDEMIP_TCP_HYSTART_SLOW 1u
#define IDEMIP_TCP_HYSTART_CSS 2u

/** @brief The infinity of an RFC 9406 minimum RTT that no sample has set. */
#define IDEMIP_TCP_HYSTART_INFINITY 0xFFFFFFFFu

/**
 * @brief The bits of @ref TcpPcbCtl::rack_seg_flags, RFC 8985 sec 5.2's per-segment variables.
 *
 * @var IDEMIP_TCP_RACK_SEG_USED    the slot holds a segment of the list
 * @var IDEMIP_TCP_RACK_SEG_LOST    Segment.lost, "True if the most recent (re)transmission of the
 *                                  segment has been marked as lost and needs to be retransmitted"
 * @var IDEMIP_TCP_RACK_SEG_RETRANS Segment.retransmitted, "True if the segment has ever been
 *                                  retransmitted"
 * @var IDEMIP_TCP_RACK_SEG_SACKED  the scoreboard marks each octet of the segment SACKed
 */
#define IDEMIP_TCP_RACK_SEG_USED (1u << 0)
#define IDEMIP_TCP_RACK_SEG_LOST (1u << 1)
#define IDEMIP_TCP_RACK_SEG_RETRANS (1u << 2)
#define IDEMIP_TCP_RACK_SEG_SACKED (1u << 3)

/**
 * @brief The bits of @ref TcpPcbCtl::rack_flags, the RFC 8985 sec 5.3 variables that hold a truth or
 * the "None" of another variable.
 *
 * @var IDEMIP_TCP_RACK_SEEN        RACK.segment exists, so RACK.xmit_ts, RACK.end_seq and RACK.rtt hold
 *                                  values
 * @var IDEMIP_TCP_RACK_REORDERING  RACK.reordering_seen
 * @var IDEMIP_TCP_RACK_DSACK_ROUND RACK.dsack_round holds a sequence number, and is not None
 * @var IDEMIP_TCP_RACK_TLP         TLP.end_seq holds a sequence number, and is not None
 * @var IDEMIP_TCP_RACK_TLP_RETRANS TLP.is_retrans
 * @var IDEMIP_TCP_RACK_RTT_SAMPLE  sec 7.3 condition 2: "the sender has obtained an RTT measurement
 *                                  since the last loss probe transmission or the start of the
 *                                  connection"
 * @var IDEMIP_TCP_RACK_RECOVERY    the last RACK call found the connection in fast or RTO recovery,
 *                                  so the next one can tell when it exits
 * @var IDEMIP_TCP_RACK_MIN_RTT     RACK.min_RTT holds a measurement
 */
#define IDEMIP_TCP_RACK_SEEN (1u << 0)
#define IDEMIP_TCP_RACK_REORDERING (1u << 1)
#define IDEMIP_TCP_RACK_DSACK_ROUND (1u << 2)
#define IDEMIP_TCP_RACK_TLP (1u << 3)
#define IDEMIP_TCP_RACK_TLP_RETRANS (1u << 4)
#define IDEMIP_TCP_RACK_RTT_SAMPLE (1u << 5)
#define IDEMIP_TCP_RACK_RECOVERY (1u << 6)
#define IDEMIP_TCP_RACK_MIN_RTT (1u << 7)

/**
 * @brief What @ref TcpPcbCtl::rack_deadline times. RFC 8985 sec 8: "An implementation is expected to
 * have one timer with an additional state variable indicating the type of the timer."
 *
 * @var IDEMIP_TCP_RACK_TIMER_NONE neither timer runs, and the deadline is IDEMIP_TCP_TIMER_OFF
 * @var IDEMIP_TCP_RACK_TIMER_REO  sec 5.4's "RACK reordering timer"
 * @var IDEMIP_TCP_RACK_TIMER_PTO  sec 5.4's "TLP PTO"
 */
#define IDEMIP_TCP_RACK_TIMER_NONE 0u
#define IDEMIP_TCP_RACK_TIMER_REO 1u
#define IDEMIP_TCP_RACK_TIMER_PTO 2u

/**
 * @brief What @ref TcpPcbCtl::persist_deadline times. RFC 9293 sec 3.8.6.2.1 has one timer for the two: "It may be
 * convenient to combine this timer with the timer used to probe zero windows".
 *
 * @var IDEMIP_TCP_PERSIST_NONE     neither timeout runs
 * @var IDEMIP_TCP_PERSIST_PROBE    the next zero-window probe of sec 3.8.6.1. The retransmission timer and the RACK
 *                                  timer are off, because each probe is new data or a retransmission.
 * @var IDEMIP_TCP_PERSIST_OVERRIDE the override timeout of sec 3.8.6.2.1 rule (4)
 */
#define IDEMIP_TCP_PERSIST_NONE 0u
#define IDEMIP_TCP_PERSIST_PROBE 1u
#define IDEMIP_TCP_PERSIST_OVERRIDE 2u

/**
 * @brief The RFC 5925 parameters of one connection (sec 4). TcpAo makes them, and moves them.
 *
 * Each of the two Sequence Number Extensions of sec 6.2 goes with the highest sequence number of its direction.
 *
 * @var TcpPcbAo::snd_sne      SND.SNE at @ref TcpPcbAo::snd_seq
 * @var TcpPcbAo::snd_seq      the highest sequence number signed
 * @var TcpPcbAo::rcv_sne      RCV.SNE at @ref TcpPcbAo::rcv_seq
 * @var TcpPcbAo::rcv_seq      the highest sequence number of a valid segment
 * @var TcpPcbAo::send_id      the SendID of the current_key, which signs. The peer moves it, and a select does
 * @var TcpPcbAo::recv_id      the RecvID of the rnext_key, which goes out as the RNextKeyID. Only a select moves it
 * @var TcpPcbAo::peer_key_id  the KeyID of the last valid segment
 * @var TcpPcbAo::peer_next_id its RNextKeyID
 * @var TcpPcbAo::on           each segment of the connection has the option
 * @var TcpPcbAo::take_icmp    the connection takes the ICMP errors that sec 7.8 has it ignore by default. The
 *                             application sets it, once the connection is there
 */
typedef struct
{
    uint32_t snd_sne;
    uint32_t snd_seq;
    uint32_t rcv_sne;
    uint32_t rcv_seq;
    uint8_t send_id;
    uint8_t recv_id;
    uint8_t peer_key_id;
    uint8_t peer_next_id;
    embed_bool on;
    embed_bool take_icmp;
} TcpPcbAo;

#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

/**
 * @brief The connection in TIME-WAIT that a SYN took the place of.
 *
 * RFC 9293 sec 3.6.1 (2) has the new connection return to TIME-WAIT if the SYN turns out to be an old duplicate, so
 * SYN-RECEIVED keeps what that state needs. Its linger still ends at @ref TcpPcbCtl::time_wait_deadline.
 *
 * @var TcpPcbTimeWait::snd_nxt      SND.NXT of the old connection
 * @var TcpPcbTimeWait::rcv_nxt      its RCV.NXT
 * @var TcpPcbTimeWait::ts_recent    its TS.Recent
 * @var TcpPcbTimeWait::ts_recent_ms the millisecond of that TS.Recent
 * @var TcpPcbTimeWait::ts_ok        it used timestamps
 * @var TcpPcbTimeWait::on           the connection took the place of another one
 */
typedef struct
{
    uint32_t snd_nxt;
    uint32_t rcv_nxt;
    uint32_t ts_recent;
    uint32_t ts_recent_ms;
    embed_bool ts_ok;
    embed_bool on;
} TcpPcbTimeWait;

#endif // IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

#if IDEMIP_ENABLE_TCP_ACCECN

/** @brief The ECN feedback mode of a connection, which its first SYN or SYN,ACK sets (RFC 9768 sec 3.1.2 Table 2). */
typedef enum
{
    IDEMIP_TCP_ACCECN_MODE_NONE = 0, ///< no SYN came yet, or the connection does not take part in ECN
    IDEMIP_TCP_ACCECN_MODE_NOT_ECN,  ///< "Not ECN"
    IDEMIP_TCP_ACCECN_MODE_CLASSIC,  ///< "Classic ECN", RFC 3168
    IDEMIP_TCP_ACCECN_MODE_ON,       ///< "AccECN"
} IdemIpTcpAccecnMode;

/**
 * @name The byte counters, as bits
 * @{
 */
#define IDEMIP_TCP_ACCECN_E0B (1u << 0) ///< payload octets with ECT(0)
#define IDEMIP_TCP_ACCECN_CEB (1u << 1) ///< payload octets with CE
#define IDEMIP_TCP_ACCECN_E1B (1u << 2) ///< payload octets with ECT(1)
/** @} */

/**
 * @name TcpPcbAccecn::bits
 * @{
 */
#define IDEMIP_TCP_ACCECN_SAW_CLASSIC (1u << 0) ///< the handshake had a Classic ECN-setup SYN or SYN,ACK
#define IDEMIP_TCP_ACCECN_SAW_ACCECN (1u << 1)  ///< the handshake had one for AccECN
#define IDEMIP_TCP_ACCECN_NO_ECT (1u << 2)      ///< no packet of this end has ECT any more
#define IDEMIP_TCP_ACCECN_DEAF (1u << 3)        ///< sec 3.2.2.1 Note 1: this end "MUST NOT respond to AccECN feedback"
#define IDEMIP_TCP_ACCECN_ACK_SYN_ACK (1u << 4) ///< the next pure ACK has the handshake encoding of sec 3.2.2.1
#define IDEMIP_TCP_ACCECN_SYN_ACK_CE (1u << 5)  ///< r_cep has the CE mark of a SYN,ACK, which counts one time
#define IDEMIP_TCP_ACCECN_LAST_CE (1u << 6)     ///< the packet before had CE
#define IDEMIP_TCP_ACCECN_OPT_DEAF (1u << 7) ///< a zeroed field came on the first segments, so this end reads no option
#define IDEMIP_TCP_ACCECN_OPT_MUTE (1u << 8) ///< data with the option was lost, so this end sends none
#define IDEMIP_TCP_ACCECN_OPT_DATA (1u << 9) ///< the first data with the option went out, up to opt_end
/** @} */

/**
 * @brief The Accurate ECN state of a connection (RFC 9768 sec 3.2). tcp_in.h has the rules.
 *
 * The r_ counters are those of the data receiver, and the s_ ones track them at the data sender. A sender needs no
 * count of ECT(0) and ECT(1) octets to answer congestion, so it keeps none.
 *
 * The two packet counters wrap at 256. The ACE field has the low three bits of them, and 256 is a multiple of 8, so the
 * wrap does not show in the field.
 *
 * @var TcpPcbAccecn::r_cep    acceptable packets that came with CE, from 5
 * @var TcpPcbAccecn::r_ceb    their payload octets
 * @var TcpPcbAccecn::r_e0b    payload octets that came with ECT(0), from 1
 * @var TcpPcbAccecn::r_e1b    payload octets that came with ECT(1), from 1
 * @var TcpPcbAccecn::s_cep    packets of this end that the peer got with CE, from 5
 * @var TcpPcbAccecn::s_ceb    their payload octets, while the peer sends the option
 * @var TcpPcbAccecn::s_tsval  the TSval of the last ACK whose feedback counted
 * @var TcpPcbAccecn::opt_end  the sequence number after the first data that carried the option
 * @var TcpPcbAccecn::bits     the IDEMIP_TCP_ACCECN_ bits above
 * @var TcpPcbAccecn::mode     an @ref IdemIpTcpAccecnMode
 * @var TcpPcbAccecn::ecn      the ECN field of the last SYN or SYN,ACK
 * @var TcpPcbAccecn::kind     the Kind of the option that the last plan chose
 * @var TcpPcbAccecn::marks    CE marks since the last ACK went out
 * @var TcpPcbAccecn::syn_acks SYN,ACKs that went out
 * @var TcpPcbAccecn::changed  the byte counters that changed in this connection
 * @var TcpPcbAccecn::owed     the ones that changed after the last option with them
 * @var TcpPcbAccecn::ack_now  the last packet must have an ACK at once
 */
typedef struct
{
    uint32_t r_ceb;
    uint32_t r_e0b;
    uint32_t r_e1b;
    uint32_t s_ceb;
    uint32_t s_tsval;
    uint32_t opt_end;
    uint16_t bits;
    uint8_t r_cep;
    uint8_t s_cep;
    uint8_t mode;
    uint8_t ecn;
    uint8_t kind;
    uint8_t marks;
    uint8_t syn_acks;
    uint8_t changed;
    uint8_t owed;
    embed_bool ack_now;
} TcpPcbAccecn;

#endif // IDEMIP_ENABLE_TCP_ACCECN

/**
 * @brief The estimator, congestion, option and keepalive state of one TCB.
 *
 * Everything a connection carries that RFC 9293 sec 3.3.1 does not name, each field from the RFC that
 * defines it. Held in one struct so load and store move a whole TCB in one call.
 *
 * @var TcpPcbCtl::srtt          RFC 6298 sec 2 SRTT, "smoothed round-trip time", in milliseconds
 * @var TcpPcbCtl::rttvar        RFC 6298 sec 2 RTTVAR, "round-trip time variation", in milliseconds
 * @var TcpPcbCtl::rto           RFC 6298 sec 2 RTO, "RTO <- SRTT + max (G, K*RTTVAR)", in
 *                               milliseconds
 * @var TcpPcbCtl::rtseq         the sequence number the round-trip sample is being timed on
 * @var TcpPcbCtl::rt_ms         the millisecond that this segment went out at
 * @var TcpPcbCtl::rcv_buff      RCV.BUFF of RFC 9293 sec 3.8.6.2.2, the receive window of the OPEN
 * @var TcpPcbCtl::rcv_read      the sequence number of the first octet that the application did not take yet, so
 *                               RCV.USER is RCV.NXT less this
 * @var TcpPcbCtl::rtx_deadline  the millisecond the RFC 6298 sec 5 retransmission timer expires at
 * @var TcpPcbCtl::persist_deadline the millisecond that @ref TcpPcbCtl::persist_kind times, or
 *                               IDEMIP_TCP_TIMER_OFF
 * @var TcpPcbCtl::persist_ms    the interval before the next zero-window probe, which doubles with each
 *                               probe (RFC 9293 sec 3.8.6.1 SHLD-30)
 * @var TcpPcbCtl::persist_kind  an IDEMIP_TCP_PERSIST_ value
 * @var TcpPcbCtl::cwnd          RFC 5681 sec 2 cwnd, the congestion window
 * @var TcpPcbCtl::ssthresh      RFC 5681 sec 2 ssthresh, the slow start threshold
 * @var TcpPcbCtl::bytes_acked   RFC 3465 sec 2.1 bytes_acked, the byte counter Appropriate Byte
 *                               Counting keeps "in the TCP control block"
 * @var TcpPcbCtl::recover       RFC 6582 sec 3.2 recover, "the highest sequence number transmitted"
 *                               when fast retransmit or a retransmission timeout last ran. ISS while
 *                               IDEMIP_TCP_CTL_RECOVER_SET is clear.
 * @var TcpPcbCtl::max_snd_wnd   RFC 5961 sec 5.2 MAX.SND.WND, "the largest window that the local
 *                               sender has ever received from its peer", which RFC 9293 sec 3.10.7.4
 *                               fifth checks SEG.ACK against and RFC 9293 sec 3.8.6.2.1 calls
 *                               Max(SND.WND)
 * @var TcpPcbCtl::ts_recent     RFC 7323 sec 3.2 TS.Recent, which "holds a timestamp to be echoed in
 *                               TSecr whenever a segment is sent"
 * @var TcpPcbCtl::last_ack_sent RFC 7323 sec 3.2 Last.ACK.sent, which "holds the ACK field from the
 *                               last segment sent"
 * @var TcpPcbCtl::ts_recent_ms  the millisecond TS.Recent was last saved, which RFC 7323 sec 5.5's
 *                               24-day idle test measures from
 * @var TcpPcbCtl::last_send_ms  the millisecond data was last sent, which RFC 5681 sec 4.1 measures
 *                               the idle interval from, zero until the first send
 * @var TcpPcbCtl::keep_idle_ms  RFC 1122 sec 4.2.3.6: keep-alives "MUST only be sent when no data or
 *                               acknowledgement packets have been received for the connection within
 *                               an interval", and that interval "MUST default to no less than two
 *                               hours"
 * @var TcpPcbCtl::keep_intvl_ms milliseconds between two keep-alive probes
 * @var TcpPcbCtl::challenge_ms  the millisecond at which the RFC 5961 sec 7 window of this connection opened
 * @var TcpPcbCtl::challenges    the challenge ACKs in that window. RFC 5961 erratum 4772 has the count be one
 *                               connection's
 * @var TcpPcbCtl::keep_deadline the millisecond the next RFC 9293 sec 3.8.4 keep-alive probe is due
 *                               at, IDEMIP_TCP_TIMER_OFF while keep-alives are off
 * @var TcpPcbCtl::keep_cnt      probes sent before the connection is dropped
 * @var TcpPcbCtl::ack_deadline  the millisecond the RFC 9293 sec 3.8.6.3 delayed acknowledgment is due
 *                               at, IDEMIP_TCP_TIMER_OFF while no acknowledgment waits
 * @var TcpPcbCtl::delack_ms     the delay of that acknowledgment, which MUST-40 keeps below 500
 *                               milliseconds. Zero acknowledges each data segment at once.
 * @var TcpPcbCtl::ack_segs      in-order data segments that wait for an acknowledgment. SHLD-19: "An
 *                               ACK SHOULD be generated for at least every second full-sized
 *                               segment", so the second segment takes it at once.
 * @var TcpPcbCtl::sacked_left   the first octet of each range the RFC 6675 sec 4 scoreboard marks as
 *                               SACKed, above SND.UNA. The ranges are disjoint, and in no order.
 * @var TcpPcbCtl::sacked_right  the octet after the last of each range, as RFC 2018 sec 3 "Right Edge
 *                               of Block"
 * @var TcpPcbCtl::high_rxt      RFC 6675 sec 2 HighRxt, "the highest sequence number which has been
 *                               retransmitted during the current loss recovery phase"
 * @var TcpPcbCtl::rescue_rxt    RFC 6675 sec 2 RescueRxt, while IDEMIP_TCP_CTL_RESCUE_SET is set
 * @var TcpPcbCtl::sacked_count  the ranges of the scoreboard that hold a value
 * @var TcpPcbCtl::probe_seq     the first octet of the outstanding RFC 4821 sec 7.5 probe
 * @var TcpPcbCtl::pmtu_deadline the millisecond of the next RFC 4821 event, or IDEMIP_TCP_TIMER_OFF.
 *                               Before probing converges, no probe goes until it. After, it is the
 *                               sec 7.3 timer that resets search_high.
 * @var TcpPcbCtl::search_low    RFC 4821 sec 7.1 search_low, in octets of the whole IP packet:
 *                               "The network is expected to be able to deliver packets of size
 *                               search_low."
 * @var TcpPcbCtl::search_high   sec 7.1 search_high: "Packets of size search_high are expected to be
 *                               too large for the network to deliver."
 * @var TcpPcbCtl::eff_pmtu      sec 7.1 eff_pmtu, "the largest non-probe packet permitted by PLPMTUD
 *                               for the path". Zero while the connection does not use PLPMTUD.
 * @var TcpPcbCtl::pmtu_max      the sec 7.2 initial search_high, which sec 7.3's timer restores
 * @var TcpPcbCtl::pmtu_floor    the sec 7.7 lower bound, "68 bytes for IPv4 and 1280 bytes for IPv6"
 * @var TcpPcbCtl::probe_size    the size of the outstanding or last probe, IP headers included
 * @var TcpPcbCtl::probe_len     the data octets of that probe
 * @var TcpPcbCtl::saved_pmtu    the eff_pmtu before a probe raised it, while sec 7.8 verifies the larger one, or 0
 * @var TcpPcbCtl::verify_seq    SND.UNA at that raise
 * @var TcpPcbCtl::verify_lost   the losses since then
 * @var TcpPcbCtl::sign_nxt      SND.NXT at the first sign of a loss, while IDEMIP_TCP_TX_SIGN is set. The data behind
 * it is of limited transmit, which RFC 5681 sec 3.2 has in no FlightSize
 * @var TcpPcbCtl::ecn_recover   the highest sequence number sent when an ECN-Echo ACK last reduced
 *                               the window, while IDEMIP_TCP_CTL_ECN_RECOVER_SET is set. RFC 3168
 *                               sec 6.1.2: "TCP should not react to congestion indications more than
 *                               once every window of data", so the next reduction waits until SND.UNA
 *                               passes it. TcpOut.cc_recover then clears the bit.
 * @var TcpPcbCtl::sack_left   RFC 2018 sec 3 "Left Edge of Block", one per block. The block of the newest held
 *                               segment is first (sec 4). A place with two equal edges has no block
 * @var TcpPcbCtl::sack_right    RFC 2018 sec 3 "Right Edge of Block", one per block
 * @var TcpPcbCtl::dup_left      the left edge of the octets that came two times and that no segment reported yet (RFC
 *                               2883 sec 4), with IDEMIP_ENABLE_TCP_DSACK. Two equal edges are no such octets
 * @var TcpPcbCtl::dup_right     their right edge
 * @var TcpPcbCtl::mss           the RFC 9293 sec 3.7.1 send MSS this connection settled on
 * @var TcpPcbCtl::prr_recover_fs RFC 9937 sec 3 RecoverFS, "The number of bytes the sender estimates
 *                               might possibly be delivered over the course of the current PRR
 *                               episode"
 * @var TcpPcbCtl::prr_delivered RFC 9937 sec 6.1 prr_delivered, "Total bytes delivered in recovery"
 * @var TcpPcbCtl::prr_out       RFC 9937 sec 6.1 prr_out, "Total bytes sent in recovery"
 * @var TcpPcbCtl::prr_lost_end  the octet after the highest octet that RFC 6675 IsLost () marked, as
 *                               of the last ACK of the recovery. A rise is a further loss.
 * @var TcpPcbCtl::prr_prev_una  SND.UNA after the ACK before the one in @ref TcpPcbCtl::prr_cur_una
 * @var TcpPcbCtl::prr_prev_sacked the SACKed octets above @ref TcpPcbCtl::prr_prev_una then
 * @var TcpPcbCtl::prr_cur_una   SND.UNA after the last ACK that a congestion entry saw
 * @var TcpPcbCtl::prr_cur_sacked the SACKed octets above @ref TcpPcbCtl::prr_cur_una then
 * @var TcpPcbCtl::rack_seg_end  RFC 8985 sec 5.2 Segment.end_seq of each slot, "The next sequence
 *                               number after the last sequence number of the data segment". A
 *                               segment starts where the one before it in the list ends, and the
 *                               first one at @ref TcpPcbCtl::rack_first_seq.
 * @var TcpPcbCtl::rack_seg_ts   Segment.xmit_ts of each slot, "The time of the last transmission of a
 *                               data segment, including retransmissions", in milliseconds
 * @var TcpPcbCtl::rack_first_seq the first octet of the first segment of the list
 * @var TcpPcbCtl::rack_xmit_ts  sec 5.3 RACK.xmit_ts, "The latest transmission timestamp of
 *                               RACK.segment"
 * @var TcpPcbCtl::rack_end_seq  RACK.end_seq, "The Segment.end_seq of RACK.segment"
 * @var TcpPcbCtl::rack_rtt      RACK.rtt, "The RTT of the most recently delivered segment on the
 *                               connection ... that was not marked as invalid as a possible spurious
 *                               retransmission"
 * @var TcpPcbCtl::rack_min_rtt  RACK.min_RTT, "The estimated minimum round-trip time (RTT) of the
 *                               connection"
 * @var TcpPcbCtl::rack_min_rtt_ms the millisecond that minimum was taken at
 * @var TcpPcbCtl::rack_fack     RACK.fack, "The highest selectively or cumulatively acknowledged
 *                               sequence"
 * @var TcpPcbCtl::rack_dsack_round RACK.dsack_round, while IDEMIP_TCP_RACK_DSACK_ROUND is set
 * @var TcpPcbCtl::rack_deadline the millisecond the timer of @ref TcpPcbCtl::rack_timer expires at,
 *                               IDEMIP_TCP_TIMER_OFF while neither runs
 * @var TcpPcbCtl::tlp_end_seq   TLP.end_seq, "The value of SND.NXT at the time of sending a TLP
 *                               probe", while IDEMIP_TCP_RACK_TLP is set
 * @var TcpPcbCtl::rack_seg_next the slot of the next segment in sequence order, read for each slot
 *                               but the last
 * @var TcpPcbCtl::rack_seg_flags the IDEMIP_TCP_RACK_SEG_ bits of each slot
 * @var TcpPcbCtl::rack_head     the slot of the first segment of the list
 * @var TcpPcbCtl::rack_tail     the slot of the last segment of the list
 * @var TcpPcbCtl::rack_count    the segments of the list
 * @var TcpPcbCtl::rack_reo_mult RACK.reo_wnd_mult, "The multiplier applied to adjust RACK.reo_wnd",
 *                               zero until the first RACK call takes it to 1
 * @var TcpPcbCtl::rack_reo_persist RACK.reo_wnd_persist, "The number of loss recoveries before
 *                               resetting RACK.reo_wnd"
 * @var TcpPcbCtl::rack_flags    the IDEMIP_TCP_RACK_ bits
 * @var TcpPcbCtl::rack_timer    the IDEMIP_TCP_RACK_TIMER_ value that names what
 *                               @ref TcpPcbCtl::rack_deadline times
 * @var TcpPcbCtl::cubic_w_max   RFC 9438 sec 4.1.2 W_max in octets, "Size of _cwnd_ in segments just
 *                               before _cwnd_ was reduced in the last congestion event", or 0 where
 *                               the next congestion avoidance stage takes its cwnd
 * @var TcpPcbCtl::cubic_cwnd_prior cwnd_prior in octets, "Size of _cwnd_ in segments at the time of
 *                               setting _ssthresh_ most recently", or 0 before the first congestion
 *                               event
 * @var TcpPcbCtl::cubic_k_ms    K in milliseconds, "The time period in seconds it takes to increase
 *                               the congestion window size at the beginning of the current
 *                               congestion avoidance stage to _W_max_"
 * @var TcpPcbCtl::cubic_epoch_ms t_epoch in milliseconds, moved forward past each application-limited
 *                               period
 * @var TcpPcbCtl::cubic_last_ms the millisecond up to which t counts
 * @var TcpPcbCtl::cubic_w_est   W_est in octets, "An estimate for the congestion window in segments
 *                               in the Reno-friendly region"
 * @var TcpPcbCtl::cubic_est_rem what the last increase of W_est left, in 1/(17 * cwnd) of an octet,
 *                               divided by 17
 * @var TcpPcbCtl::cubic_cwnd_rem what the last increase of cwnd left, in 1/cwnd of an octet
 * @var TcpPcbCtl::hystart_window_end RFC 9406 sec 4.2 windowEnd: "When windowEnd is ACKed, the
 *                               current round ends and windowEnd is set to SND.NXT."
 * @var TcpPcbCtl::hystart_last_min_ms lastRoundMinRTT in milliseconds, or
 *                               @ref IDEMIP_TCP_HYSTART_INFINITY
 * @var TcpPcbCtl::hystart_cur_min_ms currentRoundMinRTT in milliseconds, or
 *                               @ref IDEMIP_TCP_HYSTART_INFINITY
 * @var TcpPcbCtl::hystart_css_base_ms cssBaselineMinRtt in milliseconds, the currentRoundMinRTT that
 *                               started CSS
 * @var TcpPcbCtl::hystart_phase an IDEMIP_TCP_HYSTART_ value
 * @var TcpPcbCtl::hystart_samples rttSampleCount, the RTT samples of the round, which stops at
 *                               IDEMIP_TCP_HYSTART_N_RTT_SAMPLE
 * @var TcpPcbCtl::hystart_css_rounds the rounds of CSS that ended, the round that CSS started in
 *                               included
 * @var TcpPcbCtl::ao            the RFC 5925 parameters, for TcpAo.sign, TcpAo.check and TcpAo.select
 * @var TcpPcbCtl::flags         the connection's option bits
 * @var TcpPcbCtl::snd_scale     RFC 7323 sec 2.2 Snd.Wind.Shift, applied to an incoming Window field
 * @var TcpPcbCtl::rcv_scale     RFC 7323 sec 2.2 Rcv.Wind.Shift, applied to an outgoing one
 * @var TcpPcbCtl::time_wait_deadline the millisecond RFC 9293 sec 3.6 MUST-13's linger expires at,
 *                               "a time 2xMSL (Maximum Segment Lifetime)"
 *                               and in SYN-RECEIVED the one of @ref TcpPcbCtl::tw
 * @var TcpPcbCtl::accecn        the RFC 9768 state, with IDEMIP_ENABLE_TCP_ACCECN
 * @var TcpPcbCtl::tw            the TIME-WAIT state that this connection took the place of, with
 *                               IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
 * @var TcpPcbCtl::nrtx          retransmissions of the oldest unacknowledged segment, compared
 *                               against r2 and r2_syn. With SND.WND at zero, the zero-window probes that got no
 *                               answer: each acknowledgment of the peer sets it to zero (RFC 9293 sec 3.8.6.1
 *                               MUST-37).
 * @var TcpPcbCtl::r2            RFC 1122 sec 4.2.3.5 and RFC 9293 sec 3.8.3 R2, counted as
 *                               retransmissions, which clause (a) allows: "R1 and R2 might be
 *                               measured in time units or as a count of retransmissions". Reaching
 *                               it closes the connection, clause (c). Zero is the "infinity"
 *                               clause (d) names.
 * @var TcpPcbCtl::r2_syn        the same threshold while the SYN is unacknowledged, which sec 3.8.3
 *                               MUST-23 bounds below: "R2 for a SYN segment MUST be set large enough
 *                               to provide retransmission of the segment for at least 3 minutes"
 * @var TcpPcbCtl::backoff       RFC 6298 sec 5.5 doublings of RTO, "The host MUST set RTO <- RTO * 2
 *                               ('back off the timer')", bounded above by sec 2.5's maximum
 * @var TcpPcbCtl::dupacks       duplicate acknowledgments counted toward RFC 5681 sec 3.2's
 *                               threshold
 * @var TcpPcbCtl::keep_cnt_sent keep-alive probes sent since the last segment from the peer
 * @var TcpPcbCtl::refuse        the IDEMIP_TCP_REFUSE_ bits, the options of a SYN that this end does not use
 * @var TcpPcbCtl::tx            the IDEMIP_TCP_TX_ bits
 */
typedef struct
{
    uint32_t srtt;
    uint32_t rttvar;
    uint32_t rto;
    uint32_t rtseq;
    uint32_t rt_ms;
    uint32_t rcv_buff;
    uint32_t rcv_read;
    uint32_t rtx_deadline;
    uint32_t persist_deadline;
    uint32_t persist_ms;
    uint32_t cwnd;
    uint32_t ssthresh;
    uint32_t bytes_acked;
    uint32_t recover;
    uint32_t max_snd_wnd;
    uint32_t ts_recent;
    uint32_t last_ack_sent;
    uint32_t ts_recent_ms;
    uint32_t last_send_ms;
    uint32_t keep_idle_ms;
    uint32_t keep_intvl_ms;
    uint32_t keep_deadline;
    uint32_t challenge_ms;
    uint32_t challenges;
    uint32_t ack_deadline;
    uint32_t time_wait_deadline;
    uint32_t sacked_left[IDEMIP_TCP_SACK_RANGES];
    uint32_t sacked_right[IDEMIP_TCP_SACK_RANGES];
    uint32_t high_rxt;
    uint32_t rescue_rxt;
    uint32_t probe_seq;
    uint32_t pmtu_deadline;
    uint32_t verify_seq;
    uint32_t sign_nxt;
    uint32_t ecn_recover;
    uint32_t sack_left[IDEMIP_TCP_SACK_BLOCKS_MAX];
    uint32_t sack_right[IDEMIP_TCP_SACK_BLOCKS_MAX];
#if IDEMIP_ENABLE_TCP_DSACK
    uint32_t dup_left;
    uint32_t dup_right;
#endif
#if IDEMIP_ENABLE_TCP_AO
    TcpPcbAo ao;
#endif
#if IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
    TcpPcbTimeWait tw;
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
    TcpPcbAccecn accecn;
#endif
#if IDEMIP_ENABLE_TCP_PRR
    uint32_t prr_recover_fs;
    uint32_t prr_delivered;
    uint32_t prr_out;
    uint32_t prr_lost_end;
    uint32_t prr_prev_una;
    uint32_t prr_prev_sacked;
    uint32_t prr_cur_una;
    uint32_t prr_cur_sacked;
#endif
#if IDEMIP_ENABLE_TCP_RACK
    uint32_t rack_seg_end[IDEMIP_TCP_RACK_SEGS];
    uint32_t rack_seg_ts[IDEMIP_TCP_RACK_SEGS];
    uint32_t rack_first_seq;
    uint32_t rack_xmit_ts;
    uint32_t rack_end_seq;
    uint32_t rack_rtt;
    uint32_t rack_min_rtt;
    uint32_t rack_min_rtt_ms;
    uint32_t rack_fack;
    uint32_t rack_dsack_round;
    uint32_t rack_deadline;
    uint32_t tlp_end_seq;
    uint8_t rack_seg_next[IDEMIP_TCP_RACK_SEGS];
    uint8_t rack_seg_flags[IDEMIP_TCP_RACK_SEGS];
    uint8_t rack_head;
    uint8_t rack_tail;
    uint8_t rack_count;
    uint8_t rack_reo_mult;
    uint8_t rack_reo_persist;
    uint8_t rack_flags;
    uint8_t rack_timer;
#endif
#if IDEMIP_ENABLE_TCP_CUBIC
    uint32_t cubic_w_max;
    uint32_t cubic_cwnd_prior;
    uint32_t cubic_k_ms;
    uint32_t cubic_epoch_ms;
    uint32_t cubic_last_ms;
    uint32_t cubic_w_est;
    uint32_t cubic_est_rem;
    uint32_t cubic_cwnd_rem;
#endif
#if IDEMIP_ENABLE_TCP_HYSTART
    uint32_t hystart_window_end;
    uint32_t hystart_last_min_ms;
    uint32_t hystart_cur_min_ms;
    uint32_t hystart_css_base_ms;
#endif
    uint16_t mss;
    uint16_t flags;
    uint16_t tx;
    uint16_t delack_ms;
    uint16_t search_low;
    uint16_t search_high;
    uint16_t eff_pmtu;
    uint16_t pmtu_max;
    uint16_t pmtu_floor;
    uint16_t probe_size;
    uint16_t probe_len;
    uint16_t saved_pmtu;
    uint8_t verify_lost;
    uint8_t keep_cnt;
    uint8_t snd_scale;
    uint8_t rcv_scale;
    uint8_t nrtx;
    uint8_t r2;
    uint8_t r2_syn;
    uint8_t backoff;
    uint8_t dupacks;
    uint8_t keep_cnt_sent;
    uint8_t ack_segs;
    uint8_t sacked_count;
    uint8_t persist_kind;
    uint8_t refuse;
#if IDEMIP_ENABLE_TCP_HYSTART
    uint8_t hystart_phase;
    uint8_t hystart_samples;
    uint8_t hystart_css_rounds;
#endif
} TcpPcbCtl;

/**
 * @brief What an open takes.
 *
 * @var TcpPcbOpenArgs::ip_version 4 for an RFC 791 sec 3.1 Version 4 connection, 6 for an RFC 8200
 *                                 sec 3 Version 6 one
 */
typedef struct
{
    uint8_t ip_version;
} TcpPcbOpenArgs;

/**
 * @brief What an opt takes: the per-connection parameters RFC 9293 sec 3.10.1's OPEN names, which
 * says to "Fill in local socket identifier, remote socket, Diffserv field, security/compartment, and
 * user timeout information".
 *
 * @var TcpPcbOptArgs::index  the entry an open reported
 * @var TcpPcbOptArgs::tos    RFC 9293 sec 3.9.1.9 MUST-48: "The application layer MUST be able to
 *                            specify the Differentiated Services field for segments that are sent on
 *                            a connection". The RFC 791 sec 3.1 Type of Service octet, the RFC 8200
 *                            sec 3 Traffic Class over IPv6. An opt changes it in each state (SHLD-21), and the
 *                            caller gives it to IP without a change (SHLD-22). An application does not change it
 *                            in the middle of a connection as a rule (SHLD-23).
 * @var TcpPcbOptArgs::ttl    RFC 791 sec 3.1 Time to Live, the RFC 8200 sec 3 Hop Limit over IPv6. RFC
 *                            9293 sec 3.9.2: it "MUST be configurable (MUST-49)"
 * @var TcpPcbOptArgs::r2     RFC 9293 sec 3.8.3 MUST-21: "An application MUST be able to set the
 *                            value for R2 for a particular connection." Zero is clause (d)'s
 *                            "infinity". Clause (c) puts R2 above R1, so 1 to IDEMIP_TCP_R1 is ERR.
 * @var TcpPcbOptArgs::r2_syn the same threshold while the SYN is unacknowledged, with the same bound
 * @var TcpPcbOptArgs::keepalive     RFC 9293 sec 3.8.4: "the application MUST be able to turn them on
 *                                   or off for each TCP connection (MUST-24), and they MUST default to
 *                                   off (MUST-25)". A zeroed member is off.
 * @var TcpPcbOptArgs::keep_idle_ms  the idle interval before the first probe, which MUST-27 makes
 *                                   configurable. Zero takes IDEMIP_TCP_KEEP_IDLE_MS, the two hours of
 *                                   MUST-28.
 * @var TcpPcbOptArgs::keep_intvl_ms the interval between two probes that get no answer. Zero takes
 *                                   IDEMIP_TCP_KEEP_INTVL_MS.
 * @var TcpPcbOptArgs::keep_cnt      the probes that get no answer before the connection is dead. Zero
 *                                   takes IDEMIP_TCP_KEEP_CNT. One is ERR, because MUST-29 forbids a
 *                                   dead connection on one probe.
 * @var TcpPcbOptArgs::ack_now       each data segment gets its acknowledgment at once, which turns the
 *                                   RFC 9293 sec 3.8.6.3 delayed ACK off on the connection. A zeroed
 *                                   member keeps the delay of IDEMIP_TCP_DELACK_MS.
 * @var TcpPcbOptArgs::ecn           the connection takes part in RFC 3168 ECN, which sets
 *                                   @ref IDEMIP_TCP_CTL_ECN_SETUP. Its SYN asks for ECN. A zeroed
 *                                   member is off, since sec 6.1.1.1 names middleboxes that drop an
 *                                   ECN-setup SYN. With IDEMIP_ENABLE_TCP_ACCECN the SYN asks for the
 *                                   feedback of RFC 9768, and a peer without it gives that of RFC 3168.
 * @var TcpPcbOptArgs::nodelay       turn the Nagle algorithm off (RFC 9293 sec 3.7.4 MUST-17). A zeroed member has it
 * on (SHLD-7)
 * @var TcpPcbOptArgs::refuse        @ref TcpPcbCtl::refuse. The SYN exchange reads it
 */
typedef struct
{
    uint32_t keep_idle_ms;
    uint32_t keep_intvl_ms;
    uint16_t index;
    uint8_t tos;
    uint8_t ttl;
    uint8_t r2;
    uint8_t r2_syn;
    uint8_t keep_cnt;
    embed_bool keepalive;
    uint8_t refuse;
    embed_bool ack_now;
    embed_bool ecn;
    embed_bool nodelay;
} TcpPcbOptArgs;

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
/**
 * @brief What a route takes: the IPv4 source route of a connection, RFC 9293 sec 3.9.2.1.
 *
 * @var TcpPcbRouteArgs::route the route, which the call copies. A count of zero takes the route of the application
 * away.
 * @var TcpPcbRouteArgs::index the entry an open reported
 * @var TcpPcbRouteArgs::user  the application gives the route (MUST-51). Without it, the route is the return route of a
 *                             segment. Such a route counts only on a connection that a listener accepted (MUST-53) and
 *                             that has none from the application (MUST-52). Else the call changes nothing, and is OK.
 */
typedef struct
{
    const Ip4SourceRoute *route;
    uint16_t index;
    embed_bool user;
} TcpPcbRouteArgs;
#endif

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
/**
 * @brief What a label takes: the security/compartment of a connection, RFC 9293 sec 3.9.1.1.
 *
 * @var TcpPcbLabelArgs::label the RFC 1108 label, or a level of zero for the implicit one of the interface. Two
 *                             connections can differ in it alone, so it goes before the connect
 * @var TcpPcbLabelArgs::index the entry an open reported, with no connect yet
 */
typedef struct
{
    Ip4SecurityLabel label;
    uint16_t index;
} TcpPcbLabelArgs;
#endif

/**
 * @brief What a bind and a connect take: one end of the RFC 9293 sec 3.3.1 address and port pair.
 *
 * @var TcpPcbAddrArgs::ip    IDEMIP_TCP_PCB_ADDR_BYTES octets in the caller's storage, the first
 *                            four read when the connection's version is 4
 * @var TcpPcbAddrArgs::index the TCB an open reported
 * @var TcpPcbAddrArgs::port  the local port on a bind, IDEMIP_TCP_PCB_PORT_ANY to be assigned one;
 *                            the remote port on a connect
 * @var TcpPcbAddrArgs::zone  the RFC 4007 sec 6 zone index qualifying a non-global IPv6 address
 * @var TcpPcbAddrArgs::pin   the pin to an interface, which idemip_pin gives, or 0 for none. A bind reads it
 * @var TcpPcbAddrArgs::rand  an unpredictable 32-bit word, read only by a bind of
 *                            IDEMIP_TCP_PCB_PORT_ANY. RFC 6056 sec 3.3: "Ephemeral port selection
 *                            algorithms SHOULD obfuscate the selection of their ephemeral ports,
 *                            since this helps to mitigate a number of attacks that depend on the
 *                            attacker's ability to guess or know the five-tuple". sec 3.3.1 notes
 *                            "the output needs to be unpredictable", so a counter will not do.
 */
typedef struct
{
    const uint8_t *ip;
    uint32_t rand;
    uint16_t index;
    uint16_t port;
    uint8_t zone;
    uint8_t pin;
} TcpPcbAddrArgs;

/**
 * @brief What a close, a load, a store and an unlisten take.
 *
 * @var TcpPcbPcbArgs::index the TCB an open reported, or the listener a listen reported
 */
typedef struct
{
    uint16_t index;
} TcpPcbPcbArgs;

/**
 * @brief What an accept takes: the connection a listener's SYN created, and that listener.
 *
 * RFC 9293 sec 3.10.7.2 creates the connection in SYN-RECEIVED out of the LISTEN state, and sec 3.5
 * (MUST-11) requires that "a TCP implementation MUST keep track of whether a connection has reached
 * SYN-RECEIVED state as the result of a passive OPEN or an active OPEN", which sec 3.10.7.4 second
 * and fourth then read to decide whether a RST or a SYN returns the connection to LISTEN.
 *
 * @var TcpPcbAcceptArgs::index    the TCB an open reported
 * @var TcpPcbAcceptArgs::listener the listener a listen reported, IDEMIP_TCP_PCB_NONE for an active
 *                                 OPEN
 */
typedef struct
{
    uint16_t index;
    uint16_t listener;
} TcpPcbAcceptArgs;

/**
 * @brief What a listen takes: the passive OPEN of RFC 9293 sec 3.3.2.
 *
 * "A passive OPEN request means that the process wants to accept incoming connection requests, in
 * contrast to an active OPEN attempting to initiate a connection."
 *
 * @var TcpPcbListenArgs::ip         the local address to accept on, IDEMIP_TCP_PCB_ADDR_BYTES octets
 *                                   in the caller's storage
 * @var TcpPcbListenArgs::port       the local port to accept on
 * @var TcpPcbListenArgs::zone       the RFC 4007 sec 6 zone index of that address
 * @var TcpPcbListenArgs::pin        the pin to an interface, which idemip_pin gives, or 0 for none. Each connection of
 * it has the same pin
 * @var TcpPcbListenArgs::backlog    connections held in SYN-RECEIVED before a further request is
 *                                   refused, which @ref TcpPcbNs::accept applies. Zero holds none
 *                                   and is refused here, since a listener that can accept nothing
 *                                   is not one.
 * @var TcpPcbListenArgs::ip_version 4 or 6
 * @var TcpPcbListenArgs::rcv_wnd    the receive window of each connection that the listener accepts. RFC
 *                                   9293 sec 3.3.1 takes RCV.WND from the receive buffer that the OPEN
 *                                   supplies. This call refuses zero, because a connection with no window
 *                                   can accept no octet.
 * @var TcpPcbListenArgs::ecn        each connection that the listener accepts takes part in RFC 3168
 *                                   ECN. Sec 6.1.1: "If a host has received an ECN-setup SYN packet,
 *                                   then it MAY send an ECN-setup SYN-ACK packet." A zeroed member is
 *                                   off. With IDEMIP_ENABLE_TCP_ACCECN a SYN for AccECN gets AccECN
 *                                   (RFC 9768 sec 3.1.1).
 * @var TcpPcbListenArgs::refuse     @ref TcpPcbCtl::refuse of each connection that the listener accepts
 * @var TcpPcbListenArgs::fastopen   RFC 7413 sec 4.2 FastOpenEnabled, with IDEMIP_ENABLE_TCP_FASTOPEN:
 *                                   "default is off. It MUST be turned on explicitly by the
 *                                   application." A zeroed member is off.
 * @var TcpPcbListenArgs::label      the RFC 1108 label of the connections, or a level of zero for the implicit one of
 *                                   the interface. One port can have a listener for each label
 */
typedef struct
{
    const uint8_t *ip;
    uint16_t port;
    uint8_t zone;
    uint8_t pin;
    uint8_t backlog;
    uint8_t ip_version;
    uint32_t rcv_wnd;
    uint8_t refuse;
    embed_bool ecn;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    embed_bool fastopen;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
} TcpPcbListenArgs;

/**
 * @brief What a find and a find_listener take: the four-tuple of one arriving segment.
 *
 * RFC 9293 sec 3.3.1 keys a TCB on "the local and remote IP addresses and port numbers", so a
 * segment's own pair is swapped against it: its Destination Port is the local port.
 *
 * @var TcpPcbFindArgs::local_ip    the segment's destination address
 * @var TcpPcbFindArgs::remote_ip   its source address
 * @var TcpPcbFindArgs::local_port  its RFC 9293 sec 3.1 Destination Port
 * @var TcpPcbFindArgs::remote_port its RFC 9293 sec 3.1 Source Port
 * @var TcpPcbFindArgs::ip_version  4 or 6
 * @var TcpPcbFindArgs::local_zone  the RFC 4007 sec 6 zone index of the destination
 * @var TcpPcbFindArgs::remote_zone the zone index of the source
 * @var TcpPcbFindArgs::netif       the interface it arrived on
 * @var TcpPcbFindArgs::label       its RFC 1108 label
 * @var TcpPcbFindArgs::labelled    that label is not the implicit one of the interface
 */
typedef struct
{
    const uint8_t *local_ip;
    const uint8_t *remote_ip;
    uint16_t local_port;
    uint16_t remote_port;
    uint8_t ip_version;
    uint8_t local_zone;
    uint8_t remote_zone;
    uint8_t netif;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
    embed_bool labelled;
#endif
} TcpPcbFindArgs;

/**
 * @brief What a seg_alloc writes, and which segment a seg_load and a seg_free name.
 *
 * A send-queue entry names the caller's octets rather than holding them, so nothing is copied onto
 * the queue.
 *
 * @var TcpPcbSegArgs::data  the segment's data, in the caller's storage, null for a segment that
 *                           carries only control bits
 * @var TcpPcbSegArgs::seq   the RFC 9293 sec 3.1 Sequence Number of its first octet
 * @var TcpPcbSegArgs::pcb   the TCB whose queue it belongs on
 * @var TcpPcbSegArgs::index the segment a seg_load or a seg_free names
 * @var TcpPcbSegArgs::len   its data octets, SEG.LEN of RFC 9293 sec 3.3.1 Table 4
 * @var TcpPcbSegArgs::flags the RFC 9293 sec 3.1 control bits it carries
 * @var TcpPcbSegArgs::opts  which options it must carry, one bit each for RFC 9293 sec 3.2 MSS and
 *                           RFC 7323 window scale and timestamps
 */
typedef struct
{
    const uint8_t *data;
    uint32_t seq;
    uint16_t pcb;
    uint16_t index;
    uint16_t len;
    uint16_t flags;
    uint16_t opts;
} TcpPcbSegArgs;

/**
 * @brief What an oos_alloc writes, and which held segment an oos_load and an oos_free name.
 *
 * A held out-of-order segment stays in the receive buffer the DMA engine wrote it to, so the entry
 * names the pinned descriptor rather than the octets.
 *
 * @var TcpPcbOosArgs::seq    the RFC 9293 sec 3.1 Sequence Number of its first data octet
 * @var TcpPcbOosArgs::pcb    the TCB it was received on
 * @var TcpPcbOosArgs::index  the held segment an oos_load or an oos_free names
 * @var TcpPcbOosArgs::desc   the pinned receive descriptor holding the frame
 * @var TcpPcbOosArgs::offset octets from the start of that frame to the segment's first data octet
 * @var TcpPcbOosArgs::len    its data octets
 */
typedef struct
{
    uint32_t seq;
    uint16_t pcb;
    uint16_t index;
    uint16_t desc;
    uint16_t offset;
    uint16_t len;
} TcpPcbOosArgs;

/**
 * @brief What a load reports of the connection's identity: the RFC 9293 sec 3.3.1 four-tuple.
 *
 * The two addresses point into the entry, which is the caller's own borrow, and stay valid until the
 * next call that writes that entry.
 *
 * @var TcpPcbInfo::local_ip    "the local... IP address"
 * @var TcpPcbInfo::remote_ip   "the... remote IP address"
 * @var TcpPcbInfo::local_port  the local port number
 * @var TcpPcbInfo::remote_port the remote port number
 * @var TcpPcbInfo::local_zone  the RFC 4007 sec 6 zone index of the local address
 * @var TcpPcbInfo::remote_zone the zone index of the remote address
 * @var TcpPcbInfo::pin         the pin to an interface, which idemip_pin gives, or 0 for none
 * @var TcpPcbInfo::tos         RFC 791 sec 3.1 Type of Service
 * @var TcpPcbInfo::ttl         RFC 791 sec 3.1 Time to Live, the RFC 8200 sec 3 Hop Limit over IPv6
 * @var TcpPcbInfo::ip_version  4 or 6
 * @var TcpPcbInfo::listener    the listener this connection was accepted through, or
 *                              IDEMIP_TCP_PCB_NONE
 * @var TcpPcbInfo::unsent      the first segment queued but not yet sent, or IDEMIP_TCP_PCB_NONE
 * @var TcpPcbInfo::unacked     the first segment sent but not acknowledged, or IDEMIP_TCP_PCB_NONE
 * @var TcpPcbInfo::ooseq       the first held out-of-order segment, or IDEMIP_TCP_PCB_NONE
 * @var TcpPcbInfo::route       the source route of each segment that goes out, which ip4_source_route.write puts in its
 *                              header. Its count is zero for none. It points into the entry as the addresses do.
 * @var TcpPcbInfo::label       the RFC 1108 label of the connection, with a level of zero for the implicit one
 */
typedef struct
{
    const uint8_t *local_ip;
    const uint8_t *remote_ip;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const Ip4SourceRoute *route;
#endif
    uint16_t local_port;
    uint16_t remote_port;
    uint16_t listener;
    uint16_t unsent;
    uint16_t unacked;
    uint16_t ooseq;
    uint8_t local_zone;
    uint8_t remote_zone;
    uint8_t pin;
    uint8_t tos;
    uint8_t ttl;
    uint8_t ip_version;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
} TcpPcbInfo;

/**
 * @brief What a seg_load reports of one send-queue entry.
 *
 * @var TcpPcbSegInfo::data  the segment's data, in the caller's storage
 * @var TcpPcbSegInfo::seq   the Sequence Number of its first octet
 * @var TcpPcbSegInfo::next  the next segment on the same queue, or IDEMIP_TCP_PCB_NONE
 * @var TcpPcbSegInfo::pcb   the TCB whose queue it is on
 * @var TcpPcbSegInfo::len   its data octets
 * @var TcpPcbSegInfo::flags the control bits it carries
 * @var TcpPcbSegInfo::opts  which options it must carry
 */
typedef struct
{
    const uint8_t *data;
    uint32_t seq;
    uint16_t next;
    uint16_t pcb;
    uint16_t len;
    uint16_t flags;
    uint16_t opts;
} TcpPcbSegInfo;

/**
 * @brief What an oos_load reports of one held out-of-order segment.
 *
 * @var TcpPcbOosInfo::seq    the Sequence Number of its first data octet
 * @var TcpPcbOosInfo::next   the next held segment on the same queue, or IDEMIP_TCP_PCB_NONE
 * @var TcpPcbOosInfo::pcb    the TCB it was received on
 * @var TcpPcbOosInfo::desc   the pinned receive descriptor holding the frame
 * @var TcpPcbOosInfo::offset octets from the start of that frame to the first data octet
 * @var TcpPcbOosInfo::len    its data octets
 */
typedef struct
{
    uint32_t seq;
    uint16_t next;
    uint16_t pcb;
    uint16_t desc;
    uint16_t offset;
    uint16_t len;
} TcpPcbOosInfo;

#if IDEMIP_ENABLE_TCP_FASTOPEN

/**
 * @brief What a fastopen_put, a fastopen_off and a fastopen_get take: one path of RFC 7413 sec 4.1.3.
 *
 * "the cookies are dependent on the client and server IP addresses", and sec 4.1.3.1: "the client's
 * cache should include remote port numbers, too". A cookie is kept for the address pair, and a negative
 * response for the pair and the remote port.
 *
 * @var TcpPcbFastOpenArgs::local_ip    the address of the client, IDEMIP_TCP_PCB_ADDR_BYTES octets in the
 *                                      caller's storage
 * @var TcpPcbFastOpenArgs::remote_ip   the address of the server, the same width
 * @var TcpPcbFastOpenArgs::now_ms      the caller's monotonic millisecond count
 * @var TcpPcbFastOpenArgs::remote_port the port of the server. A fastopen_put does not read it.
 * @var TcpPcbFastOpenArgs::mss         the MSS that the server sent, 0 for none. Only a fastopen_put
 *                                      reads it.
 * @var TcpPcbFastOpenArgs::ip_version  4 or 6
 * @var TcpPcbFastOpenArgs::cookie_len  the octets of @c cookie. Only a fastopen_put reads it.
 * @var TcpPcbFastOpenArgs::cookie      the cookie that the server sent. Only a fastopen_put reads it.
 */
typedef struct
{
    const uint8_t *local_ip;
    const uint8_t *remote_ip;
    uint32_t now_ms;
    uint16_t remote_port;
    uint16_t mss;
    uint8_t ip_version;
    uint8_t cookie_len;
    uint8_t cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
} TcpPcbFastOpenArgs;

/**
 * @brief What a fastopen_get reports of one path.
 *
 * @var TcpPcbFastOpenInfo::cookie     the cookie of the address pair
 * @var TcpPcbFastOpenInfo::mss        the MSS that the server sent with it, 0 for none. With 0 the data of the SYN is
 *                                     IDEMIP_TCP_MSS_DEFAULT_IP4 octets at the most, or
 *                                     IDEMIP_TCP_MSS_DEFAULT_IP6 (RFC 7413 erratum 8015)
 * @var TcpPcbFastOpenInfo::cookie_len the octets of @c cookie, 0 where the cache holds no cookie. A SYN
 *                                     then carries the option with no cookie, which is sec 4.2.1's
 *                                     cookie request, and no data.
 * @var TcpPcbFastOpenInfo::off        a negative response stops Fast Open on the path, so the SYN
 *                                     carries neither the option nor data
 */
typedef struct
{
    uint8_t cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    uint16_t mss;
    uint8_t cookie_len;
    embed_bool off;
} TcpPcbFastOpenInfo;

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns. Two workers on two borrows share no byte
 * of this.
 *
 * @var TcpPcbIo::open_args     the version an open opens a TCB for
 * @var TcpPcbIo::bind_args     the local address and port a bind sets
 * @var TcpPcbIo::connect_args  the remote address and port a connect sets
 * @var TcpPcbIo::pcb_args      the entry a close, a load, a store and an unlisten name
 * @var TcpPcbIo::accept_args   the connection an accept records a listener on
 * @var TcpPcbIo::listen_args   the passive OPEN a listen takes
 * @var TcpPcbIo::find_args     the arriving segment a find and a find_listener match
 * @var TcpPcbIo::opt_args      the per-connection parameters an opt writes
 * @var TcpPcbIo::route_args    the source route a route writes
 * @var TcpPcbIo::label_args    the security label a label writes
 * @var TcpPcbIo::seg_args      the send-queue segment a seg_alloc writes, and the one a seg_load or
 *                              a seg_free names
 * @var TcpPcbIo::oos_args      the held segment an oos_alloc writes, and the one an oos_load or an
 *                              oos_free names
 * @var TcpPcbIo::vars          the RFC 9293 sec 3.3.1 variables: a load's result and a store's
 *                              operand, so a caller loads, adjusts and stores
 * @var TcpPcbIo::ctl           the estimator, congestion, option and keepalive state, the same way
 * @var TcpPcbIo::state         the RFC 9293 sec 3.3.2 state, the same way
 * @var TcpPcbIo::status        what the call reports: OK, BUSY, or ERR
 * @var TcpPcbIo::index         the entry an open, a listen, a seg_alloc, an oos_alloc, a find or a
 *                              find_listener settled on, IDEMIP_TCP_PCB_NONE for none
 * @var TcpPcbIo::port          the local port a bind settled on, which is the one it was given unless
 *                              that was IDEMIP_TCP_PCB_PORT_ANY
 * @var TcpPcbIo::listen_wnd    the receive window of the listener that a find_listener matched
 * @var TcpPcbIo::listen_ecn    that listener's @ref TcpPcbListenArgs::ecn
 * @var TcpPcbIo::listen_refuse that listener's @ref TcpPcbListenArgs::refuse
 * @var TcpPcbIo::listen_fastopen that listener takes an RFC 7413 Fast Open request now: its
 *                              @ref TcpPcbListenArgs::fastopen is on, and it holds fewer than
 *                              IDEMIP_TCP_FASTOPEN_PENDING_MAX Fast Open connections in SYN-RECEIVED
 * @var TcpPcbIo::info          the four-tuple a load read
 * @var TcpPcbIo::seg           what a seg_load read
 * @var TcpPcbIo::oos           what an oos_load read
 * @var TcpPcbIo::block_left the left edge of the block that an oos_alloc made or extended (RFC 2018 sec 4), or that an
 *                              oos_overlap found
 * @var TcpPcbIo::block_right its right edge
 * @var TcpPcbIo::dup_left     the left edge of the octets that an oos_overlap found, with IDEMIP_ENABLE_TCP_DSACK
 * @var TcpPcbIo::dup_right    their right edge. The two are equal where no octet is held
 * @var TcpPcbIo::fastopen_args the path a fastopen_put, a fastopen_off and a fastopen_get take
 * @var TcpPcbIo::fastopen      what a fastopen_get read
 */
typedef struct
{
    TcpPcbOpenArgs open_args;
    TcpPcbOptArgs opt_args;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    TcpPcbRouteArgs route_args;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    TcpPcbLabelArgs label_args;
#endif
    TcpPcbAddrArgs bind_args;
    TcpPcbAddrArgs connect_args;
    TcpPcbPcbArgs pcb_args;
    TcpPcbAcceptArgs accept_args;
    TcpPcbListenArgs listen_args;
    TcpPcbFindArgs find_args;
    TcpPcbSegArgs seg_args;
    TcpPcbOosArgs oos_args;

    IdemIpTcpVars vars;
    TcpPcbCtl ctl;
    IdemIpTcpState state;

    IdemIpStatus status;
    uint16_t index;
    uint16_t port;
    uint32_t listen_wnd;
    embed_bool listen_ecn;
    uint8_t listen_refuse;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    embed_bool listen_fastopen;
#endif
    TcpPcbInfo info;
    TcpPcbSegInfo seg;
    TcpPcbOosInfo oos;
    uint32_t block_left;
    uint32_t block_right;
#if IDEMIP_ENABLE_TCP_DSACK
    uint32_t dup_left;
    uint32_t dup_right;
#endif
#if IDEMIP_ENABLE_TCP_FASTOPEN
    TcpPcbFastOpenArgs fastopen_args;
    TcpPcbFastOpenInfo fastopen;
#endif
} TcpPcbIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The five tables start at
// IDEMIP_TCP_PCB_CTX_BYTES, which idemip_config.h asserts is a multiple of IDEMIP_ALIGN, so the
// operand block and the context growing does not move an entry.

#define IDEMIP_TCP_PCB_OFF_IO 0u ///< the operand and result block
#define IDEMIP_TCP_PCB_OFF_CTX                                                                                         \
    (IDEMIP_TCP_PCB_OFF_IO + IDEMIP_ROUND_UP(sizeof(TcpPcbIo), IDEMIP_ALIGN)) ///< the running context
#define IDEMIP_TCP_PCB_OFF_TCB IDEMIP_TCP_PCB_CTX_BYTES ///< IDEMIP_TCP_PCBS Transmission Control Blocks

/** @brief IDEMIP_TCP_LISTEN_PCBS listeners, one per passive OPEN. */
#define IDEMIP_TCP_PCB_OFF_LISTEN (IDEMIP_TCP_PCB_OFF_TCB + (IDEMIP_TCP_PCBS << IDEMIP_TCP_PCB_ENTRY_SHIFT))

/** @brief IDEMIP_TCP_SEGS send-queue segments, shared by every TCB. */
#define IDEMIP_TCP_PCB_OFF_SEG (IDEMIP_TCP_PCB_OFF_LISTEN + (IDEMIP_TCP_LISTEN_PCBS << IDEMIP_TCP_LISTEN_ENTRY_SHIFT))

/** @brief IDEMIP_TCP_PCBS times IDEMIP_TCP_OOSEQ_SEGS held out-of-order segments. */
#define IDEMIP_TCP_PCB_OFF_OOSEQ (IDEMIP_TCP_PCB_OFF_SEG + (IDEMIP_TCP_SEGS << IDEMIP_TCP_SEG_ENTRY_SHIFT))

/** @brief IDEMIP_TCP_FASTOPEN_ENTRIES entries of the RFC 7413 sec 4.1.3 client cookie cache. */
#define IDEMIP_TCP_PCB_OFF_FASTOPEN                                                                                    \
    (IDEMIP_TCP_PCB_OFF_OOSEQ + ((IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS) << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_TCP_PCB_IO(w) ((TcpPcbIo *)(void *)((w) + IDEMIP_TCP_PCB_OFF_IO))

/**
 * @brief The RFC 9293 sec 3.3.1 Transmission Control Blocks and the three queues they draw on.
 *
 *   TcpPcb.clear(work);
 *   IDEMIP_TCP_PCB_IO(work)->open_args.ip_version = 4u;
 *   TcpPcb.open(work);
 *   if (IDEMIP_TCP_PCB_IO(work)->status == IDEMIP_OK) { ... }
 *
 * @c work is IDEMIP_TCP_PCB_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the instance, so two
 * tables are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. An entry that cannot finish now reports IDEMIP_BUSY and returns, and the
 * caller comes back on a later tick. A table with no free entry and a bind with no free port are
 * BUSY, since a close frees both, and a close of a TCB still holding an out-of-order segment is BUSY,
 * since an oos_free frees one. A borrow that was never cleared, an index past a table, an entry that
 * is not open, and a state that forbids the call are ERR.
 *
 * @var TcpPcbNs::clear         zero the context and the five tables, and mark the borrow usable
 * @var TcpPcbNs::open          take a free TCB, reporting it in @ref TcpPcbIo::index. BUSY when every
 *                              TCB is open.
 * @var TcpPcbNs::opt           set the per-connection parameters RFC 9293 sec 3.10.1's OPEN names:
 *                              the sec 3.9.1.9 Diffserv field, the Time to Live, and the sec 3.8.3 R2
 *                              thresholds. ERR when the index names no open TCB.
 * @var TcpPcbNs::label         set the RFC 1108 label of a connection. ERR when the index names no open TCB of IPv4,
 *                              and after the connect
 * @var TcpPcbNs::route         set the IPv4 source route of a connection. ERR when the index names no open TCB of
 *                              IPv4, for a route with an address that names no host, and with
 *                              IDEMIP_ENABLE_IP4_SOURCE_ROUTE at 0.
 * @var TcpPcbNs::close         release the TCB @ref TcpPcbPcbArgs::index names, with every segment on
 *                              its two send queues. BUSY while its out-of-order queue still holds a
 *                              segment, since each names a pinned receive descriptor that only an
 *                              oos_free reports back; drain the hold from @ref TcpPcbInfo::ooseq and
 *                              the call succeeds.
 * @var TcpPcbNs::bind          set that TCB's local address and port, reporting the port it settled
 *                              on in @ref TcpPcbIo::port. IDEMIP_TCP_PCB_PORT_ANY draws from RFC
 *                              6335 sec 6's Dynamic Ports. sec 3.9.1.1 (MUST-45) fixes the local
 *                              socket once a segment has passed, so a TCB past CLOSED is ERR. The
 *                              address can come from the application (sec 3.9.1.1 MUST-43). Without
 *                              one, TcpOut.connect takes the source address of the path before the
 *                              SYN (MUST-44), and an unspecified address here keeps the port alone.
 * @var TcpPcbNs::connect       set that TCB's remote address and port, completing the four-tuple.
 *                              A remote port of IDEMIP_TCP_PCB_PORT_ANY is sec 3.10.1's "error:
 *                              remote socket unspecified" and is ERR; a pair another open TCB
 *                              already holds is BUSY.
 * @var TcpPcbNs::load          read the four-tuple, the sec 3.3.1 variables, the sec 3.3.2 state and
 *                              the control state of that TCB into the operand block
 * @var TcpPcbNs::store         write the sec 3.3.1 variables, the sec 3.3.2 state and the control
 *                              state back to that TCB. A sec 3.3.2 state RFC 9293 does not reach
 *                              from the state the TCB is in is ERR, and nothing is written.
 * @var TcpPcbNs::accept        record on the TCB @ref TcpPcbAcceptArgs::index the listener its SYN
 *                              arrived on, which sec 3.5 (MUST-11) requires be kept. A listener that
 *                              is not taken is ERR; IDEMIP_TCP_PCB_NONE clears it, which is an
 *                              active OPEN. BUSY when that listener already holds
 *                              @ref TcpPcbListenArgs::backlog connections in SYN-RECEIVED, which is
 *                              where the passive OPEN's backlog is applied and the only place it is.
 * @var TcpPcbNs::listen        take a free listener for a passive OPEN, reporting it in
 *                              @ref TcpPcbIo::index. An all-zero address is sec 3.9.1.1's
 *                              unspecified "local IP address" parameter, which "will await an
 *                              incoming connection request to any local IP address". A port of
 *                              IDEMIP_TCP_PCB_PORT_ANY names no socket and is ERR, and so is a
 *                              backlog of zero. BUSY when every listener is taken, and when another
 *                              listener holds the same socket.
 * @var TcpPcbNs::unlisten      release the listener @ref TcpPcbPcbArgs::index names
 * @var TcpPcbNs::find          match an arriving segment's four-tuple to a TCB, reporting it in
 *                              @ref TcpPcbIo::index. No TCB is ERR, which is the RFC 9293 sec 3.10.7.1
 *                              CLOSED case.
 * @var TcpPcbNs::find_listener match it to a listener instead
 * @var TcpPcbNs::seg_alloc     take a free send-queue segment and link it behind a TCB's queue. BUSY
 *                              when every segment is queued.
 * @var TcpPcbNs::seg_load      read the segment @ref TcpPcbSegArgs::index names into
 *                              @ref TcpPcbIo::seg
 * @var TcpPcbNs::seg_sent      move the segment @ref TcpPcbSegArgs::index names off the head of its
 *                              TCB's unsent queue onto the tail of the retransmission queue sec
 *                              3.3.1 names, which is where sec 3.10.7.4 fifth removes it from once
 *                              it is entirely acknowledged. A segment that is not that head is a
 *                              broken link and is ERR.
 * @var TcpPcbNs::seg_free      unlink and release that segment
 * @var TcpPcbNs::oos_alloc     take a free out-of-order entry and link it into a TCB's queue in
 *                              sequence order. BUSY when that TCB holds IDEMIP_TCP_OOSEQ_SEGS
 *                              already. @ref TcpPcbIo::block_left and @ref TcpPcbIo::block_right are then
 *                              the edges of the contiguous data that the new segment is part of.
 * @var TcpPcbNs::oos_overlap   find the first contiguous octets of @ref TcpPcbOosArgs::seq and
 *                              @ref TcpPcbOosArgs::len that the queue of a TCB holds already, for the report of
 *                              RFC 2883 sec 4. ERR with IDEMIP_ENABLE_TCP_DSACK at 0
 * @var TcpPcbNs::oos_load      read the held segment @ref TcpPcbOosArgs::index names into
 *                              @ref TcpPcbIo::oos
 * @var TcpPcbNs::oos_free      unlink and release that held segment, so its receive descriptor is
 *                              unpinned
 * @var TcpPcbNs::fastopen_put  keep the RFC 7413 sec 4.1.3 cookie and MSS that a server sent, as the one
 *                              cookie of the address pair: "the client should cache at most one (most
 *                              recently received) cookie per client and server IP address pair". A
 *                              cookie length that sec 4.1.1 does not allow is ERR. A full cache gives up
 *                              its oldest entry. ERR with IDEMIP_ENABLE_TCP_FASTOPEN at 0.
 * @var TcpPcbNs::fastopen_off  keep a sec 4.1.3.1 negative response of the path, which stops Fast Open
 *                              on it for IDEMIP_TCP_FASTOPEN_OFF_MS. ERR with IDEMIP_ENABLE_TCP_FASTOPEN
 *                              at 0.
 * @var TcpPcbNs::fastopen_get  read what the cache holds of the path into @ref TcpPcbIo::fastopen. ERR
 *                              with IDEMIP_ENABLE_TCP_FASTOPEN at 0.
 */
typedef struct
{
    void (*const clear)(uint8_t *work);
    void (*const open)(uint8_t *work);
    void (*const opt)(uint8_t *work);
    void (*const route)(uint8_t *work);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    void (*const label)(uint8_t *work);
#endif
    void (*const close)(uint8_t *work);
    void (*const bind)(uint8_t *work);
    void (*const connect)(uint8_t *work);
    void (*const load)(uint8_t *work);
    void (*const store)(uint8_t *work);
    void (*const accept)(uint8_t *work);
    void (*const listen)(uint8_t *work);
    void (*const unlisten)(uint8_t *work);
    void (*const find)(uint8_t *work);
    void (*const find_listener)(uint8_t *work);
    void (*const seg_alloc)(uint8_t *work);
    void (*const seg_load)(uint8_t *work);
    void (*const seg_sent)(uint8_t *work);
    void (*const seg_free)(uint8_t *work);
    void (*const oos_alloc)(uint8_t *work);
    void (*const oos_overlap)(uint8_t *work);
    void (*const oos_load)(uint8_t *work);
    void (*const oos_free)(uint8_t *work);
    void (*const fastopen_put)(uint8_t *work);
    void (*const fastopen_off)(uint8_t *work);
    void (*const fastopen_get)(uint8_t *work);
} TcpPcbNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_tcp_pcb_clear(uint8_t *work);
void idemip_tcp_pcb_open(uint8_t *work);
void idemip_tcp_pcb_opt(uint8_t *work);
void idemip_tcp_pcb_route(uint8_t *work);
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
void idemip_tcp_pcb_label(uint8_t *work);
#endif
void idemip_tcp_pcb_close(uint8_t *work);
void idemip_tcp_pcb_bind(uint8_t *work);
void idemip_tcp_pcb_connect(uint8_t *work);
void idemip_tcp_pcb_load(uint8_t *work);
void idemip_tcp_pcb_store(uint8_t *work);
void idemip_tcp_pcb_accept(uint8_t *work);
void idemip_tcp_pcb_listen(uint8_t *work);
void idemip_tcp_pcb_unlisten(uint8_t *work);
void idemip_tcp_pcb_find(uint8_t *work);
void idemip_tcp_pcb_find_listener(uint8_t *work);
void idemip_tcp_pcb_seg_alloc(uint8_t *work);
void idemip_tcp_pcb_seg_load(uint8_t *work);
void idemip_tcp_pcb_seg_sent(uint8_t *work);
void idemip_tcp_pcb_seg_free(uint8_t *work);
void idemip_tcp_pcb_oos_alloc(uint8_t *work);
void idemip_tcp_pcb_oos_overlap(uint8_t *work);
void idemip_tcp_pcb_oos_load(uint8_t *work);
void idemip_tcp_pcb_oos_free(uint8_t *work);
void idemip_tcp_pcb_fastopen_put(uint8_t *work);
void idemip_tcp_pcb_fastopen_off(uint8_t *work);
void idemip_tcp_pcb_fastopen_get(uint8_t *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `TcpPcb.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE TcpPcbNs TcpPcb EMBED_UNUSED = {.clear = idemip_tcp_pcb_clear,
                                                    .open = idemip_tcp_pcb_open,
                                                    .opt = idemip_tcp_pcb_opt,
                                                    .route = idemip_tcp_pcb_route,
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
                                                    .label = idemip_tcp_pcb_label,
#endif
                                                    .close = idemip_tcp_pcb_close,
                                                    .bind = idemip_tcp_pcb_bind,
                                                    .connect = idemip_tcp_pcb_connect,
                                                    .load = idemip_tcp_pcb_load,
                                                    .store = idemip_tcp_pcb_store,
                                                    .accept = idemip_tcp_pcb_accept,
                                                    .listen = idemip_tcp_pcb_listen,
                                                    .unlisten = idemip_tcp_pcb_unlisten,
                                                    .find = idemip_tcp_pcb_find,
                                                    .find_listener = idemip_tcp_pcb_find_listener,
                                                    .seg_alloc = idemip_tcp_pcb_seg_alloc,
                                                    .seg_load = idemip_tcp_pcb_seg_load,
                                                    .seg_sent = idemip_tcp_pcb_seg_sent,
                                                    .seg_free = idemip_tcp_pcb_seg_free,
                                                    .oos_alloc = idemip_tcp_pcb_oos_alloc,
                                                    .oos_overlap = idemip_tcp_pcb_oos_overlap,
                                                    .oos_load = idemip_tcp_pcb_oos_load,
                                                    .oos_free = idemip_tcp_pcb_oos_free,
                                                    .fastopen_put = idemip_tcp_pcb_fastopen_put,
                                                    .fastopen_off = idemip_tcp_pcb_fastopen_off,
                                                    .fastopen_get = idemip_tcp_pcb_fastopen_get};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP

#endif // IDEMIP_TCP_PCB_H
