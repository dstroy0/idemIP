// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_out.h
 * @brief The send path: building a segment, deciding when to send it, and the timers and windows
 *        that govern that.
 *
 * A build writes one RFC 9293 sec 3.1 header, its sec 3.2 options and the caller's data octets into
 * the caller's own buffer and checksums the result over the sec 3.1 pseudo-header. The rest is
 * arithmetic on one connection's RFC 9293 sec 3.3.1 variables and control state, which arrive in the
 * operand block and go back out of it: the sec 3.8.6.2.1 sender's algorithm with the sec 3.7.4 Nagle
 * condition, the RFC 6298 retransmission timer, and the RFC 5681 congestion window with RFC 3465
 * byte counting. RFC 9293 sec 3.1 has the checksum as MUST-2, and its sec 3.8.2 has slow start, congestion
 * avoidance and the backoff of the RTO as MUST-19.
 *
 * With the units that @ref TcpOutNs::bind takes, these entries run a connection whole: @ref TcpOutNs::connect,
 * @ref TcpOutNs::write, @ref TcpOutNs::taken, @ref TcpOutNs::close and @ref TcpOutNs::abort for the application,
 * @ref TcpOutNs::arrive and @ref TcpOutNs::reply for dispatch, and @ref TcpOutNs::tick for the timers. Each one loads
 * the TCB, sends the segments with each option of the connection, and stores the TCB. The other entries are the steps
 * that these take, and they reach no TCB table.
 */

#ifndef IDEMIP_TCP_OUT_H
#define IDEMIP_TCP_OUT_H

#include "src/ip/ip4_source_route.h"
#include "src/ip/ip_path_defines.h"
#include "src/tcp/tcp_pcb.h"

#if IDEMIP_ENABLE_TCP

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// Which options a build carries (RFC 9293 sec 3.2, RFC 7323, RFC 2018, RFC 7413)
// ---------------------------------------------------------------------------

#define IDEMIP_TCP_OUT_OPT_MSS (1u << 0)       ///< kind 2, RFC 9293 sec 3.2, SYN segments only
#define IDEMIP_TCP_OUT_OPT_WS (1u << 1)        ///< kind 3, RFC 7323 sec 2.2, SYN segments only
#define IDEMIP_TCP_OUT_OPT_TS (1u << 2)        ///< kind 8, RFC 7323 sec 3.2
#define IDEMIP_TCP_OUT_OPT_SACK_PERM (1u << 3) ///< kind 4, RFC 2018 sec 2, SYN segments only
#define IDEMIP_TCP_OUT_OPT_SACK (1u << 4)      ///< kind 5, RFC 2018 sec 3
#define IDEMIP_TCP_OUT_OPT_FASTOPEN (1u << 5)  ///< kind 34, RFC 7413 sec 4.1.1, SYN segments only
/** Kind 29, RFC 5925 sec 2.2, with zeros for the IDs and the MAC. TcpAo.sign fills it, then the checksum. It has 16 of
 * the 40 octets of options, so a segment with the timestamps has room for one SACK block (sec 7.6). */
#define IDEMIP_TCP_OUT_OPT_AO (1u << 6)
/**
 * @brief Kind 172 or 174, RFC 9768 sec 3.2.3. The caller sets it on a segment with room for 12 octets more, and
 * TcpOut.ecn then finds whether the segment needs the option. An mss with the bit keeps the 12 octets free.
 */
#define IDEMIP_TCP_OUT_OPT_ACCECN (1u << 7)

/**
 * @brief What a build takes: one segment, and the buffer to write it into.
 *
 * @var TcpOutBuildArgs::buf         the caller's bytes, which the segment is written into
 * @var TcpOutBuildArgs::data        the data octets, in the caller's storage, null for a segment
 *                                   carrying only control bits
 * @var TcpOutBuildArgs::local_ip    the pseudo-header Source Address, IDEMIP_TCP_PCB_ADDR_BYTES
 *                                   octets
 * @var TcpOutBuildArgs::remote_ip   its Destination Address, the same width
 * @var TcpOutBuildArgs::seq         the RFC 9293 sec 3.1 Sequence Number
 * @var TcpOutBuildArgs::ack         its Acknowledgment Number
 * @var TcpOutBuildArgs::wnd         RCV.WND, which RFC 7323 sec 2.3 right-shifts by Rcv.Wind.Shift
 *                                   onto the Window field of every segment but a SYN
 * @var TcpOutBuildArgs::tsval       RFC 7323 sec 3.2 TSval: the millisecond clock and @ref TcpIsnIo::ts_offset
 * @var TcpOutBuildArgs::tsecr       RFC 7323 sec 3.2 TSecr
 * @var TcpOutBuildArgs::cap         octets @ref TcpOutBuildArgs::buf holds
 * @var TcpOutBuildArgs::len         data octets
 * @var TcpOutBuildArgs::up          the Urgent Pointer field, significant only with URG. RFC 9293 sec 3.8.5 MUST-62:
 *                                   it "MUST point to the sequence number of the octet following the urgent data",
 *                                   so it is the octets from SEG.SEQ to that one. A new application does not set
 *                                   URG (SHLD-13).
 * @var TcpOutBuildArgs::mss         the kind 2 option's value. A SYN carries it where it is not the default of
 *                                   RFC 9293 sec 3.7.1 (SHLD-5), and can carry it always (MAY-3)
 * @var TcpOutBuildArgs::local_port  the Source Port
 * @var TcpOutBuildArgs::remote_port the Destination Port
 * @var TcpOutBuildArgs::opts        which options to carry
 * @var TcpOutBuildArgs::flags       the eight sec 3.1 control bits, and AE, which an ecn sets
 * @var TcpOutBuildArgs::ws          the kind 3 option's shift.cnt, clamped to fourteen
 * @var TcpOutBuildArgs::rcv_scale   RFC 7323 sec 2.2 Rcv.Wind.Shift
 * @var TcpOutBuildArgs::sack_blocks blocks of @ref TcpPcbCtl::sack_left and
 *                                   @ref TcpPcbCtl::sack_right the kind 5 option carries
 * @var TcpOutBuildArgs::ip_version  4 for the RFC 9293 sec 3.1 pseudo-header, 6 for RFC 8200 sec
 *                                   8.1's
 * @var TcpOutBuildArgs::fastopen_cookie the kind 34 option's Cookie, in the caller's storage, read only
 *                                   with IDEMIP_ENABLE_TCP_FASTOPEN
 * @var TcpOutBuildArgs::fastopen_len its octets: 0 for sec 4.2.1's cookie request, or an even count
 *                                   from 4 to 16. Any other count is ERR.
 * @var TcpOutBuildArgs::accecn_kind the Kind of the AccECN Option, which an ecn sets
 * @var TcpOutBuildArgs::accecn_len  its Length, which an ecn sets, with 0 for no option
 */
typedef struct
{
    embed_u8 *buf;
    const embed_u8 *data;
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    const embed_u8 *fastopen_cookie;
#endif
    embed_u32 seq;
    embed_u32 ack;
    embed_u32 wnd;
    embed_u32 tsval;
    embed_u32 tsecr;
    embed_u16 cap;
    embed_u16 len;
    embed_u16 up;
    embed_u16 mss;
    embed_u16 local_port;
    embed_u16 remote_port;
    embed_u16 opts;
    embed_u16 flags;
    embed_u8 ws;
    embed_u8 rcv_scale;
    embed_u8 sack_blocks;
    embed_u8 ip_version;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    embed_u8 fastopen_len;
#endif
#if IDEMIP_ENABLE_TCP_ACCECN
    embed_u8 accecn_kind;
    embed_u8 accecn_len;
#endif
} TcpOutBuildArgs;

/**
 * @brief What the RFC 9293 sec 3.8.6.2.1 sender's algorithm takes.
 *
 * @var TcpOutSendArgs::queued      D, "the amount of data queued in the sending TCP endpoint but not
 *                                  yet sent"
 * @var TcpOutSendArgs::eff_snd_mss Eff.snd.MSS, the largest segment this connection may send
 * @var TcpOutSendArgs::push        "the data is pushed". A caller that gives its users no PUSH flag sets this for all
 *                                  data, so that none waits for more (RFC 9293 sec 3.9.1.2 MUST-60), and sets PSH in
 *                                  the last segment of the queue (MUST-61)
 * @var TcpOutSendArgs::nodelay     the Nagle algorithm is off on this connection, which sec 3.7.4
 *                                  (MUST-17) requires be possible. Zero has it on (SHLD-7).
 * @var TcpOutSendArgs::force       "or if the override timeout occurs", rule (4). The caller sets it after a
 *                                  persist_expire that reports @ref TcpOutPersist::override.
 * @var TcpOutSendArgs::now_ms      the caller's monotonic millisecond count, which RFC 5681 sec 4.1
 *                                  measures the idle interval against
 */
typedef struct
{
    embed_u32 queued;
    embed_u32 eff_snd_mss;
    embed_u32 now_ms;
    embed_bool push;
    embed_bool nodelay;
    embed_bool force;
} TcpOutSendArgs;

/**
 * @brief What the RFC 6298 sec 5 timer entries and the RFC 5681 congestion entries take.
 *
 * @var TcpOutTimerArgs::now_ms    the caller's monotonic millisecond count
 * @var TcpOutTimerArgs::sample_ms R, one round-trip time measurement, in milliseconds, or 0 for none.
 *                                 With IDEMIP_ENABLE_TCP_HYSTART, cc_ack reads it as the RFC 9406 sec
 *                                 4.2 currRTT of the ACK, so the caller sets it before cc_ack.
 * @var TcpOutTimerArgs::stamped   rtt: the sample is from the Timestamps option, so a retransmission does not make it
 *                                 ambiguous (RFC 6298 sec 3)
 * @var TcpOutTimerArgs::flight    FlightSize, "the amount of outstanding data in the network"
 * @var TcpOutTimerArgs::acked     N, "the number of previously unacknowledged bytes acknowledged in
 *                                 the incoming ACK"
 * @var TcpOutTimerArgs::smss      SMSS, the sender maximum segment size
 * @var TcpOutTimerArgs::resent    the segment at the front of the retransmission queue "has already
 *                                 been retransmitted by way of the retransmission timer at least
 *                                 once", which holds ssthresh constant
 */
typedef struct
{
    embed_u32 now_ms;
    embed_u32 sample_ms;
    embed_u32 flight;
    embed_u32 acked;
    embed_u32 smss;
    embed_bool resent;
    embed_bool stamped;
} TcpOutTimerArgs;

/**
 * @brief What the RFC 4821 entries take. Each size is in octets of the whole IP packet.
 *
 * @var TcpOutPmtuArgs::mtu        pmtu_init: the sec 7.2 initial search_high, "the largest possible
 *                                 packet that might be supported by the flow". pmtu_acked: the largest
 *                                 packet the ACK acknowledged, or zero. pmtu_ptb: the MTU that an ICMP
 *                                 Packet Too Big or Fragmentation Needed message carried.
 * @var TcpOutPmtuArgs::overhead   pmtu_probe: the IP and TCP header octets of the probe, options
 *                                 included, so the data of the probe is its size less these
 * @var TcpOutPmtuArgs::ip_version pmtu_init: 4 or 6, which sets the sec 7.7 lower bound
 */
typedef struct
{
    embed_u16 mtu;
    embed_u16 overhead;
    embed_u8 ip_version;
} TcpOutPmtuArgs;

/**
 * @brief What an mss takes: the RFC 9293 sec 3.7.1 quantities of one connection and one segment.
 *
 * @var TcpOutMssArgs::send_mss    SendMSS, "the MSS value received from the remote host". Zero when
 *                                 the SYN carried no MSS Option, which MUST-15 replaces with 536 for
 *                                 IPv4 and 1220 for IPv6.
 * @var TcpOutMssArgs::mms_s       MMS_S, "the maximum size for a transport-layer message that TCP may
 *                                 send"
 * @var TcpOutMssArgs::emtu_r      EMTU_R of the interface, the largest IP datagram it can receive.
 *                                 SHLD-6 asks for "the smallest effective MTU of the interface" where
 *                                 that MTU varies.
 * @var TcpOutMssArgs::opts        the IDEMIP_TCP_OUT_OPT_ bits of the segment. Kinds 2, 3 and 4 add
 *                                 nothing, because build puts them only on a SYN.
 * @var TcpOutMssArgs::ip_opts_len IPoptionsize, "the size of any IPv4 options or IPv6 extension headers
 *                                 associated with a TCP connection"
 * @var TcpOutMssArgs::sack_blocks the SACK blocks the kind 5 option of the segment carries
 * @var TcpOutMssArgs::ip_version  4 or 6, which sets the fixed IP header and the MUST-15 default
 */
typedef struct
{
    embed_u16 send_mss;
    embed_u16 mms_s;
    embed_u16 emtu_r;
    embed_u16 opts;
    embed_u16 ip_opts_len;
    embed_u8 sack_blocks;
    embed_u8 ip_version;
} TcpOutMssArgs;

/**
 * @brief What a wnd_open takes: the receive buffer of RFC 9293 sec 3.8.6.2.2.
 *
 * @var TcpOutWndArgs::rcv_buff    RCV.BUFF, "the total receive buffer space"
 * @var TcpOutWndArgs::rcv_user    RCV.USER, the octets of it "that has been received and acknowledged but that the user
 *                                 process has not yet consumed"
 * @var TcpOutWndArgs::eff_snd_mss Eff.snd.MSS: "the receiver must use its own Eff.snd.MSS, making the assumption that
 * it is the same as the sender's"
 */
typedef struct
{
    embed_u32 rcv_buff;
    embed_u32 rcv_user;
    embed_u32 eff_snd_mss;
} TcpOutWndArgs;

/**
 * @brief What the RFC 8985 entries take. Each reads its clock from @ref TcpOutTimerArgs::now_ms.
 *
 * @var TcpOutRackArgs::seq         rack_sent: the first octet of the data segment that goes out
 * @var TcpOutRackArgs::len         rack_sent: its octets, a FIN included
 * @var TcpOutRackArgs::tsecr       rack_ack: the TSecr of the ACK less @ref TcpIsnIo::ts_offset, read with ts set
 * @var TcpOutRackArgs::dsack_left  rack_ack: @ref TcpInResult::dsack_left, read with dsack set
 * @var TcpOutRackArgs::dsack_right rack_ack: @ref TcpInResult::dsack_right
 * @var TcpOutRackArgs::ts          rack_ack: the ACK carried an RFC 7323 timestamp option, and this end
 *                                  takes TSval from the clock of now_ms. Sec 6.2 step 2 then reads
 *                                  TSecr: "If ACK.ts_option.echo_reply < Segment.xmit_ts: Continue".
 * @var TcpOutRackArgs::dsack       rack_ack: tcp_in reported IDEMIP_TCP_IN_ACT_DSACK
 * @var TcpOutRackArgs::dupack      rack_ack: the ACK is a duplicate acknowledgment that carries no SACK
 *                                  option, sec 7.4.2's "DupAck without any SACK option"
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 len;
    embed_u32 tsecr;
    embed_u32 dsack_left;
    embed_u32 dsack_right;
    embed_bool ts;
    embed_bool dsack;
    embed_bool dupack;
} TcpOutRackArgs;

/**
 * @brief What a reset takes: the fields of the segment it answers (RFC 9293 sec 3.5.2).
 *
 * @var TcpOutSegArgs::seq   that segment's SEG.SEQ
 * @var TcpOutSegArgs::ack   its SEG.ACK
 * @var TcpOutSegArgs::len   its SEG.LEN, counting the SYN and FIN
 * @var TcpOutSegArgs::flags its control bits
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 ack;
    embed_u32 len;
    embed_u8 flags;
} TcpOutSegArgs;

/**
 * @brief What bind takes: the units that a send calls. Each one is a borrow that its own clear marked.
 *
 * @var TcpOutBindArgs::stats   may be null, and nothing is counted
 * @var TcpOutBindArgs::netif   the interface table, whose MTU gives the MSS option
 * @var TcpOutBindArgs::output  the send path of IP
 * @var TcpOutBindArgs::tcp_pcb the TCBs
 * @var TcpOutBindArgs::tcp_isn the generator, whose key gives the offset of the timestamps, or null for no offset
 * @var TcpOutBindArgs::tcp_ao  the RFC 5925 keys, or null, and a connection with the option then sends nothing
 */
typedef struct
{
    embed_u8 *stats;
    embed_u8 *netif;
    embed_u8 *output;
    embed_u8 *tcp_pcb;
    embed_u8 *tcp_isn;
#if IDEMIP_ENABLE_TCP_AO
    embed_u8 *tcp_ao;
#endif
} TcpOutBindArgs;

/**
 * @brief What a reply takes: one segment with no data that answers one that arrived.
 *
 * @var TcpOutReplyArgs::local_ip    with no TCB, the local address, IDEMIP_TCP_PCB_ADDR_BYTES octets
 * @var TcpOutReplyArgs::remote_ip   with no TCB, the remote one
 * @var TcpOutReplyArgs::route       with no TCB, the source route of the answer, or null
 * @var TcpOutReplyArgs::ao          with no TCB, the parameters to sign with, or null
 * @var TcpOutReplyArgs::label       with no TCB, the RFC 1108 label of the segment that it answers
 * @var TcpOutReplyArgs::seq         its Sequence Number
 * @var TcpOutReplyArgs::ack         its Acknowledgment Number
 * @var TcpOutReplyArgs::wnd         with no TCB, its window
 * @var TcpOutReplyArgs::now_ms      the millisecond clock
 * @var TcpOutReplyArgs::tsecr       the TSval of the segment that a reset answers, read with @c ts set
 * @var TcpOutReplyArgs::pcb         the TCB, whose addresses, window and options the segment has, or
 * IDEMIP_TCP_PCB_NONE
 * @var TcpOutReplyArgs::local_port  with no TCB, the local port
 * @var TcpOutReplyArgs::remote_port with no TCB, the remote one
 * @var TcpOutReplyArgs::flags       its control bits
 * @var TcpOutReplyArgs::ip_version  with no TCB, 4 or 6
 * @var TcpOutReplyArgs::netif       the interface that the answered segment came on. A link-local peer is on that link
 * @var TcpOutReplyArgs::ts          a reset has a Timestamps option with a TSval of zero (RFC 7323 sec 5.2)
 */
typedef struct
{
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const Ip4SourceRoute *route;
#endif
#if IDEMIP_ENABLE_TCP_AO
    const TcpPcbAo *ao;
#endif
    embed_u32 seq;
    embed_u32 ack;
    embed_u32 wnd;
    embed_u32 now_ms;
    embed_u32 tsecr;
    embed_u16 pcb;
    embed_u16 local_port;
    embed_u16 remote_port;
    embed_u16 flags;
    embed_u8 ip_version;
    embed_u8 netif;
    embed_bool ts;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
} TcpOutReplyArgs;

/**
 * @brief What the entries that run a connection take.
 *
 * @var TcpOutRunArgs::data    write: the octets. They stay in the caller's storage until each one is acknowledged.
 *                             connect with @c fastopen: the first octets of the stream, or null for none yet
 * @var TcpOutRunArgs::act     arrive: the IDEMIP_TCP_IN_ACT_ bits that tcp_in gave for the segment
 * @var TcpOutRunArgs::acked   arrive: @ref TcpInResult::acked
 * @var TcpOutRunArgs::tsecr   arrive: the TSecr of the segment, read with @c ts set
 * @var TcpOutRunArgs::dsack_left  arrive: @ref TcpInResult::dsack_left
 * @var TcpOutRunArgs::dsack_right arrive: @ref TcpInResult::dsack_right
 * @var TcpOutRunArgs::rcv_wnd connect: the receive window, which RFC 9293 sec 3.3.1 takes from the receive buffer
 * @var TcpOutRunArgs::now_ms  the millisecond clock
 * @var TcpOutRunArgs::pcb     the TCB
 * @var TcpOutRunArgs::len     write: the octets of @c data, no fewer than one. taken: the octets that the application
 *                             took. connect with @c fastopen: the octets of @c data
 * @var TcpOutRunArgs::flags   arrive: the control bits of the reply that tcp_in formed
 * @var TcpOutRunArgs::ts      arrive: the segment had the Timestamps option
 * @var TcpOutRunArgs::sack    arrive: the segment had the SACK option
 * @var TcpOutRunArgs::urgent  write: the URGENT flag of a SEND (RFC 9293 sec 3.10.2). The urgent data ends with these
 *                             octets. It is ERR in a build with IDEMIP_ENABLE_TCP_URGENT off
 * @var TcpOutRunArgs::fastopen connect: use TCP Fast Open to this server (RFC 7413). The SYN has the octets of @c data
 *                             that fit where the cache has a cookie of the server, and the others follow the SYN
 *                             exchange. The server can get the octets of a SYN twice (sec 6.1), so an application asks
 *                             for this alone where that does no harm. It is ERR in a build with
 *                             IDEMIP_ENABLE_TCP_FASTOPEN off
 * @var TcpOutRunArgs::prefer  connect: which IPv6 source address goes first, where the TCB has no local address (RFC
 *                             6724 sec 5 rule 7). The connection keeps the address that it gets
 */
typedef struct
{
    const embed_u8 *data;
    embed_u32 act;
    embed_u32 acked;
    embed_u32 tsecr;
    embed_u32 dsack_left;
    embed_u32 dsack_right;
    embed_u32 rcv_wnd;
    embed_u32 now_ms;
    embed_u16 pcb;
    embed_u16 len;
    embed_u16 flags;
    embed_bool ts;
    embed_bool sack;
    embed_bool urgent;
    embed_bool fastopen;
#if IDEMIP_ENABLE_IP6_SOURCE_PREFERENCE
    IdemIpIp6Prefer prefer;
#endif
} TcpOutRunArgs;

/** @brief RFC 9293 sec 3.10.8: "error: connection aborted due to user timeout". The TCB is in CLOSED. */
#define IDEMIP_TCP_OUT_EV_TIMEOUT (1u << 0)

/** @brief RFC 9293 sec 3.8.3 (e): R1 retransmissions had no answer, which the application can hear (SHLD-9). */
#define IDEMIP_TCP_OUT_EV_R1 (1u << 1)

/** @brief TIME-WAIT ended (RFC 9293 sec 3.10.8). The TCB is in CLOSED, and the application closes it. */
#define IDEMIP_TCP_OUT_EV_CLOSED (1u << 2)

/**
 * @brief The segment an ack or a rst asks the caller to send.
 *
 * @var TcpOutReply::seq   its Sequence Number
 * @var TcpOutReply::ack   its Acknowledgment Number
 * @var TcpOutReply::flags its control bits
 */
typedef struct
{
    embed_u32 seq;
    embed_u32 ack;
    embed_u16 flags;
} TcpOutReply;

/** @brief The segment that goes next. */
typedef struct
{
    embed_u32 seq;
    embed_u32 len;
    embed_bool fresh;
} TcpOutSeg;

/** @brief The keep-alive of RFC 9293 sec 3.8.4. */
typedef struct
{
    embed_bool probe;
    embed_bool dead;
} TcpOutKeep;

/** @brief What the loss detection asks for. */
typedef struct
{
    embed_bool fast_rtx;
    embed_bool partial;
    embed_bool rack;
    embed_bool tlp;
} TcpOutLoss;

/** @brief The persist timer of RFC 9293 sec 3.8.6.1. */
typedef struct
{
    embed_bool probe;
    embed_bool override;
} TcpOutPersist;

/**
 * @brief What a call decided.
 *
 * @var TcpOutResult::built    octets a build wrote, header, options and data
 * @var TcpOutResult::hdr_len  the header octets of those, options included
 * @var TcpOutResult::eff_snd_mss an mss: RFC 9293 sec 3.7.1 Eff.snd.MSS, the most data octets that the
 *                             segment of @ref TcpOutMssArgs may carry
 * @var TcpOutResult::mss_option  an mss: the value of the MSS Option to send, "MMS_R - 20"
 * @var TcpOutResult::usable   U, "SND.UNA + SND.WND - SND.NXT", already held down to what the RFC
 *                             5681 congestion window leaves
 * @var TcpOutResult::send_len octets the sec 3.8.6.2.1 rules say to send now
 * @var TcpOutResult::send_now whether any of those rules fired
 * @var TcpOutResult::r2       RFC 9293 sec 3.8.3 clause (c): "When the number of transmissions of the
 *                             same segment reaches a threshold R2 greater than R1, close the
 *                             connection." Set by rtx_expire when @ref TcpPcbCtl::nrtx reached the
 *                             threshold for the state, so the caller closes the TCB.
 * @var TcpOutKeep::probe a keep_expire formed the RFC 9293 sec 3.8.4 probe in
 *                             @ref TcpOutIo::reply, and the caller sends it
 * @var TcpOutKeep::dead  a keep_expire found that @ref TcpPcbCtl::keep_cnt probes got no
 *                             answer, so the caller closes the TCB
 * @var TcpOutResult::delack   a delack_expire formed the RFC 9293 sec 3.8.6.3 delayed acknowledgment
 *                             in @ref TcpOutIo::reply, and the caller sends it
 * @var TcpOutLoss::fast_rtx a cc_dupack entered RFC 5681 sec 3.2 fast retransmit, which RFC 6582
 *                             sec 3.2 step 2 permits. The caller sends the segment at SND.UNA again.
 * @var TcpOutLoss::partial  a cc_recover took an RFC 6582 sec 3.2 partial acknowledgment: "retransmit
 *                             the first unacknowledged segment". The connection stays in fast recovery.
 * @var TcpOutSeg::seq  the first octet of the segment sack_next chose, or of the fast
 *                             retransmission a cc_dupack with SACK chose
 * @var TcpOutSeg::len  its octets. Zero is RFC 6675 NextSeg () rule (5): "no segment is
 *                             returned".
 * @var TcpOutResult::pipe     RFC 6675 sec 4 "pipe", from SetPipe () at the start of a sack_next
 * @var TcpOutSeg::fresh  the segment is RFC 6675 NextSeg () rule (2), previously unsent data at
 *                             SND.NXT. Otherwise the caller sends the octets again.
 * @var TcpOutResult::probe    a pmtu_probe chose an RFC 4821 sec 7.5 probe of seg_len data octets at
 *                             seg_seq, which is SND.NXT. The caller sends it as one segment.
 * @var TcpOutResult::r1       RFC 9293 sec 3.8.3 (b): "When the number of transmissions of the same
 *                             segment reaches or exceeds threshold R1, pass negative advice ... to the
 *                             IP layer". Set by rtx_expire, so the caller does that, and tells the
 *                             application by (e) (SHLD-9), unless the application turned the reports off (sec
 *                             3.9.1.8 SHLD-20).
 * @var TcpOutResult::ecn      the RFC 3168 sec 5 codepoint that an ecn chose for the segment. The
 *                             caller puts it in the low two bits of the TOS or Traffic Class octet,
 *                             with the Differentiated Services bits of @ref TcpPcbInfo::tos above it.
 * @var TcpOutLoss::rack a rack_ack, a rack_expire or an rtx_expire marked a segment lost by RFC
 *                             8985. The caller calls sack_next, which returns the lost octets first,
 *                             as congestion control allows: "A segment marked as lost by RACK-TLP MUST
 *                             NOT be retransmitted until congestion control deems this appropriate."
 * @var TcpOutLoss::tlp      a rack_expire chose the RFC 8985 sec 7.3 loss probe in seg_seq and
 *                             seg_len, new data when seg_new is set. The caller sends it at once, and
 *                             does not call rack_sent for it: the entry recorded the transmission.
 * @var TcpOutPersist::probe a persist_expire asks for the zero-window probe of RFC 9293 sec 3.8.6.1. The caller
 *                             sends seg_len octets at seg_seq. With seg_new they are new data, so the caller queues
 *                             them and moves SND.NXT. Else it sends the segment at SND.UNA again, whole or its first
 *                             octet.
 * @var TcpOutPersist::override a persist_expire found the override timeout of RFC 9293 sec 3.8.6.2.1 rule (4). The
 *                             caller calls send with @ref TcpOutSendArgs::force.
 * @var TcpOutResult::carried  an arrive sent data, which carries the acknowledgment that the segment owed
 * @var TcpOutResult::wnd_update a wnd_open formed the ACK that opens the window in @ref TcpOutIo::reply, and the caller
 *                             sends it
 */
typedef struct
{
    embed_u16 built;
    embed_u16 hdr_len;
    embed_u16 eff_snd_mss;
    embed_u16 mss_option;
    embed_u32 usable;
    embed_u32 send_len;
    embed_u32 pipe;
    embed_bool probe;
    embed_bool r1;
    embed_bool send_now;
    embed_bool r2;
    embed_bool delack;
    embed_bool wnd_update;
    embed_bool carried;
    embed_u8 ecn;
    TcpOutSeg seg;
    TcpOutKeep keep;
    TcpOutLoss loss;
    TcpOutPersist persist;
} TcpOutResult;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var TcpOutIo::build_args the segment a build writes, and the buffer it writes into
 * @var TcpOutIo::send_args  what the sec 3.8.6.2.1 sender's algorithm takes
 * @var TcpOutIo::timer_args what the RFC 6298 and RFC 5681 entries take
 * @var TcpOutIo::seg_args   the segment a rst answers
 * @var TcpOutIo::pmtu_args  what the RFC 4821 entries take
 * @var TcpOutIo::mss_args   what an mss takes
 * @var TcpOutIo::rack_args  what the RFC 8985 entries take
 * @var TcpOutIo::wnd_args   what a wnd_open takes
 * @var TcpOutIo::bind_args  the units that a send calls
 * @var TcpOutIo::reply_args the segment that a reply sends
 * @var TcpOutIo::run_args  what the entries that run a connection take
 * @var TcpOutIo::vars      the connection's RFC 9293 sec 3.3.1 variables, in and out
 * @var TcpOutIo::ctl        its estimator, congestion and option state, in and out
 * @var TcpOutIo::state      its RFC 9293 sec 3.3.2 state
 * @var TcpOutIo::status     what the call reports: OK, BUSY, or ERR
 * @var TcpOutIo::reply      what an ack or a rst asks the caller to send
 * @var TcpOutIo::res        what the call decided
 * @var TcpOutIo::now_ticks  the reading of the clock that embed_clock.h selects, in its ticks, at the time of the
 *                           millisecond count that a call takes. No call writes it. RFC 8985 sec 4 needs a time that is
 *                           finer than a quarter of the round trip, and the two readings together give it. A program
 *                           that leaves it at zero has the milliseconds alone.
 * @var TcpOutIo::pcb        tick: the TCB that it worked on
 * @var TcpOutIo::events     tick: the IDEMIP_TCP_OUT_EV_ bits, what the application hears of that TCB
 */
typedef struct
{
    TcpOutBuildArgs build_args;
    TcpOutSendArgs send_args;
    TcpOutTimerArgs timer_args;
    TcpOutSegArgs seg_args;
    TcpOutPmtuArgs pmtu_args;
    TcpOutMssArgs mss_args;
    TcpOutRackArgs rack_args;
    TcpOutWndArgs wnd_args;
#if IDEMIP_ENABLE_IP_OUTPUT
    TcpOutBindArgs bind_args;
    TcpOutReplyArgs reply_args;
    TcpOutRunArgs run_args;
#endif

    IdemIpTcpVars vars;
    TcpPcbCtl ctl;
    IdemIpTcpState state;

    IdemIpStatus status;
    embed_u32 until_ms;
    embed_u32 now_ticks;
    TcpOutReply reply;
    TcpOutResult res;
    embed_u16 pcb;
    embed_u8 events;
} TcpOutIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime.

#define IDEMIP_TCP_OUT_OFF_IO 0u ///< the operand and result block
#define IDEMIP_TCP_OUT_OFF_CTX                                                                                         \
    (IDEMIP_TCP_OUT_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(TcpOutIo), IDEMIP_ALIGN)) ///< the running context
#define IDEMIP_TCP_OUT_OFF_SEG IDEMIP_TCP_OUT_CTX_BYTES                             ///< the segment that a send builds

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_TCP_OUT_IO(w) ((TcpOutIo *)(void *)((w) + IDEMIP_TCP_OUT_OFF_IO))

/**
 * @brief The timers of a connection: the round trip and the retransmission of RFC 6298, the keep-alive, the delayed
 * acknowledgment and the persist timer of RFC 9293 sec 3.8.
 *
 * Each entry takes the borrow of @ref TcpOut, with its operands in the same block.
 *
 * @var TcpTimerNs::rtt         RFC 6298 (2.2) and (2.3), the SRTT, RTTVAR and RTO update from one
 *                            measurement, with (2.4)'s floor and (2.5)'s ceiling, and sec 3's Karn
 *                            algorithm refusing a sample taken across a retransmission
 * @var TcpTimerNs::rtx_arm     RFC 6298 (5.1), start the timer if it is not running
 * @var TcpTimerNs::rtx_stop    RFC 6298 (5.2), turn it off, all outstanding data being acknowledged
 * @var TcpTimerNs::rtx_restart RFC 6298 (5.3), restart it, an ACK having acknowledged new data
 * @var TcpTimerNs::rtx_expire  RFC 6298 (5.5) "the host MUST set RTO <- RTO * 2" and (5.6), with RFC
 *                            5681 sec 3.1's ssthresh and loss window
 * @var TcpTimerNs::keep_arm    RFC 9293 sec 3.8.4 MUST-26, start the idle interval of a connection
 *                            whose keep-alives are on, and stop the timer of one whose keep-alives
 *                            are off. tcp_in starts the interval again on each acceptable segment.
 * @var TcpTimerNs::keep_expire the keep-alive deadline has passed. Form the probe of sec 3.8.4, or
 *                            report the connection dead after @ref TcpPcbCtl::keep_cnt probes with
 *                            no answer, and set the next deadline.
 * @var TcpTimerNs::delack_expire the deadline of the RFC 9293 sec 3.8.6.3 delayed acknowledgment has
 *                            passed. Form the acknowledgment that waits, and stop the timer. A send
 *                            and an ack carry the acknowledgment too, and stop the timer.
 * @var TcpTimerNs::persist_arm RFC 9293 sec 3.8.6.1 MUST-36 and sec 3.8.6.2.1 rule (4), start, keep or stop the persist
 *                            timer. The caller calls it last, after each ACK, after it queues data, and after a send
 * that lets nothing out. It reads @ref TcpOutSendArgs::queued. With a zero window it turns the retransmission timer and
 * the RACK timer off, and it starts one of them when the window opens. ERR when IDEMIP_ENABLE_TCP_PERSIST is 0.
 * @var TcpTimerNs::persist_expire @ref TcpPcbCtl::persist_deadline has passed. Ask for a zero-window probe in
 *                            @ref TcpOutPersist::probe, or for a forced send in @ref TcpOutPersist::override.
 *                            @ref TcpOutResult::r2 tells that the peer answered none of @ref TcpPcbCtl::r2 probes. ERR
 *                            when IDEMIP_ENABLE_TCP_PERSIST is 0.
 */
typedef struct
{
    void (*const rtt)(embed_u8 *work);
    void (*const rtx_arm)(embed_u8 *work);
    void (*const rtx_stop)(embed_u8 *work);
    void (*const rtx_restart)(embed_u8 *work);
    void (*const rtx_expire)(embed_u8 *work);
    void (*const keep_arm)(embed_u8 *work);
    void (*const keep_expire)(embed_u8 *work);
    void (*const delack_expire)(embed_u8 *work);
    void (*const persist_arm)(embed_u8 *work);
    void (*const persist_expire)(embed_u8 *work);
} TcpTimerNs;
EMBED_TABLE_LAYOUT(TcpTimerNs, rtt, rtx_arm, rtx_stop, rtx_restart, rtx_expire, keep_arm, keep_expire, delack_expire,
                   persist_arm, persist_expire);

/**
 * @brief The congestion window: RFC 5681, RFC 6582, RFC 6675 and RFC 3168.
 *
 * Each entry takes the borrow of @ref TcpOut, with its operands in the same block.
 *
 * @var TcpCcNs::init     RFC 5681 sec 3.1's initial window IW from SMSS, and the ssthresh a
 *                            transfer starts at. With IDEMIP_ENABLE_TCP_HYSTART, the start of RFC 9406
 *                            HyStart++ at SND.NXT.
 * @var TcpCcNs::ack      RFC 5681 sec 3.1 slow start and congestion avoidance, by RFC 3465 sec
 *                            2.1 and sec 2.2 byte counting. With IDEMIP_ENABLE_TCP_HYSTART, the first
 *                            slow start is RFC 9406 sec 4.2, which reads SND.UNA, SND.NXT and the RTT
 *                            sample of the ACK. With IDEMIP_ENABLE_TCP_CUBIC, congestion
 *                            avoidance is RFC 9438 sec 4.2 to sec 4.5, which reads the clock and
 *                            the FlightSize before the ACK from @ref TcpOutIo::timer_args, and each
 *                            congestion event takes the ssthresh of sec 4.6.
 * @var TcpCcNs::dupack   RFC 5681 sec 3.2 steps 2, 3 and 4, fast retransmit and fast recovery,
 *                            with the recover check of RFC 6582 sec 3.2 step 2. send applies the RFC
 *                            3042 Limited Transmit allowance of the first two duplicate ACKs. With
 *                            @ref IDEMIP_TCP_CTL_SACK_OK, RFC 6675 sec 5 steps (1) to (4.3) in their
 *                            place, on @ref IDEMIP_TCP_IN_ACT_SACKED.
 * @var TcpCcNs::recover  RFC 6582 sec 3.2 step 3 on an ACK of new data in fast recovery: a full
 *                            acknowledgment deflates cwnd and ends fast recovery, and a partial one
 *                            deflates it in part and asks for a retransmission. With
 *                            @ref IDEMIP_TCP_CTL_SACK_OK, RFC 6675 sec 5 (A) in its place. The caller
 *                            calls it on each ACK of new data. Out of fast recovery it moves recover up
 *                            with SND.UNA, so that the check of step 2 holds past 2^31 octets.
 * @var TcpCcNs::ecn      RFC 3168 sec 6.1.2, the response to an ECN-Echo ACK, on
 *                            @ref IDEMIP_TCP_IN_ACT_ECE and in place of cc_ack: the congestion window
 *                            goes down once in each window of data
 * @var TcpCcNs::sack_next   RFC 6675 SetPipe () and NextSeg (), steps (C) and (3.3) of sec 5: the
 *                            next segment that cwnd - pipe lets out, in @ref TcpOutSeg::seq
 */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const ack)(embed_u8 *work);
    void (*const dupack)(embed_u8 *work);
    void (*const recover)(embed_u8 *work);
    void (*const ecn)(embed_u8 *work);
    void (*const sack_next)(embed_u8 *work);
} TcpCcNs;
EMBED_TABLE_LAYOUT(TcpCcNs, init, ack, dupack, recover, ecn, sack_next);

/**
 * @brief The search for the path MTU of RFC 4821.
 *
 * Each entry takes the borrow of @ref TcpOut, with its operands in the same block.
 *
 * @var TcpPmtuNs::init   RFC 4821 sec 7.2, start packetization layer path MTU discovery on the
 *                            connection, with eff_pmtu at search_high
 * @var TcpPmtuNs::probe  sec 7.3 and sec 7.4: where each precondition holds, choose the next probe
 * @var TcpPmtuNs::acked  sec 7.6.1 on an ACK of new data: a probe that the ACK covers succeeded, and
 *                            sec 7.1's "implicit probe" raises search_low
 * @var TcpPmtuNs::ptb    sec 7.6.2 and sec 7.2: an ICMP message gives the MTU of the path
 * @var TcpPmtuNs::expire @ref TcpPcbCtl::pmtu_deadline has passed. After convergence, sec 7.3
 *                            resets search_high so that probing can resume.
 */
typedef struct
{
    void (*const init)(embed_u8 *work);
    void (*const probe)(embed_u8 *work);
    void (*const acked)(embed_u8 *work);
    void (*const ptb)(embed_u8 *work);
    void (*const expire)(embed_u8 *work);
} TcpPmtuNs;
EMBED_TABLE_LAYOUT(TcpPmtuNs, init, probe, acked, ptb, expire);

/**
 * @brief The loss detection of RFC 8985.
 *
 * Each entry takes the borrow of @ref TcpOut, with its operands in the same block.
 *
 * @var TcpRackNs::sent   RFC 8985 sec 6.1 on the data segment in @ref TcpOutIo::rack_args that
 *                            went out, new or again, and sec 7.2's PTO after new data. ERR when
 *                            IDEMIP_ENABLE_TCP_RACK is 0.
 * @var TcpRackNs::ack    RFC 8985 sec 6.2 steps 1 to 5 and sec 7.4.2 on an ACK that tcp_in took,
 *                            then the congestion response to the losses it marks, and the timers of
 *                            sec 8. On a connection with @ref IDEMIP_TCP_CTL_SACK_OK this takes the
 *                            place of RFC 6675's loss detection. ERR when IDEMIP_ENABLE_TCP_RACK is 0.
 * @var TcpRackNs::expire @ref TcpPcbCtl::rack_deadline has passed: the reordering timer of sec 6.2
 *                            step 5, or the PTO of sec 7.3 with its loss probe. ERR when
 *                            IDEMIP_ENABLE_TCP_RACK is 0.
 */
typedef struct
{
    void (*const sent)(embed_u8 *work);
    void (*const ack)(embed_u8 *work);
    void (*const expire)(embed_u8 *work);
} TcpRackNs;
EMBED_TABLE_LAYOUT(TcpRackNs, sent, ack, expire);

/**
 * @brief The send path of RFC 9293 sec 3.7 and sec 3.8, over one connection's variables.
 *
 *   TcpOut.clear(work);
 *   IDEMIP_TCP_OUT_IO(work)->build_args.buf = tx;
 *   TcpOut.build(work);
 *   if (IDEMIP_TCP_OUT_IO(work)->status == IDEMIP_OK) { ... res.built octets ... }
 *
 * @c work is IDEMIP_TCP_OUT_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the instance, so two
 * send paths are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. A borrow that was never cleared, a null buffer, a version that names no
 * address family, and a buffer shorter than the segment asked for are ERR: none of them changes on a
 * later tick. Only rack_sent reports BUSY, for new data with each slot of the RFC 8985 table in use,
 * which an ACK frees. A transmit ring with no room is phy's BUSY, on the buffer this builds into.
 *
 * @var TcpOutNs::clear       zero the context and mark the borrow usable
 * @var TcpOutNs::bind        take the units of @ref TcpOutIo::bind_args. ERR where the interfaces, the send path or the
 *                            TCBs are missing, for a borrow that clear has not run on, and in a build with
 *                            IDEMIP_ENABLE_IP_OUTPUT at 0
 * @var TcpOutNs::reply       send the segment of @ref TcpOutIo::reply_args: an ACK, a challenge ACK, a reset, or the
 *                            SYN,ACK of a SYN cookie. One of a TCB has the timestamps, the SACK blocks, the ECN marks
 *                            and the signature of the connection, and the TCB then holds what the ACK told. BUSY where
 *                            the send path has no place, with nothing changed, and ERR where no path is there
 * @var TcpOutNs::connect     RFC 9293 sec 3.10.1, the active OPEN of a TCB in CLOSED that has its two sockets: draw the
 *                            ISS, go to SYN-SENT and send the SYN. A tick sends it again. ERR for each other state, for
 *                            a window of zero, with no seed in the generator, and where no path is there
 * @var TcpOutNs::write       RFC 9293 sec 3.10.2 SEND: queue the octets and send what the windows let out. They are not
 *                            copied, so the caller keeps them until SND.UNA is past them. BUSY where the queue has no
 *                            entry, and ERR before the OPEN and after the CLOSE. Each octet is pushed (MUST-60)
 * @var TcpOutNs::taken       RFC 9293 sec 3.10.3 RECEIVE: the application took @c len octets of its data, and the
 * receive window opens by them (sec 3.8.6.2.2 MUST-39). ERR for more than it has
 * @var TcpOutNs::close       RFC 9293 sec 3.10.4 CLOSE: the FIN goes after the data that waits. ERR where the
 * connection does not exist or is closed already
 * @var TcpOutNs::abort       RFC 9293 sec 3.10.5 ABORT: send the reset, drop the queue, and go to CLOSED. BUSY where
 * the send path has no place, with nothing changed
 * @var TcpOutNs::arrive      run the connection on after a segment that tcp_in took: the SYN,ACK, the start of the
 *                            connection, the round trip, the queue, the loss detection, the congestion window, the
 *                            timers, and the data that can go now
 * @var TcpOutNs::too_big     the path of @c run_args.pcb takes less than before, as an ICMP message about a segment of
 * it said. The size goes down, and the first segment that the path does not take goes again at once (RFC 1191 sec 6.4,
 * RFC 8201 sec 5.4). OK for a message that says nothing new, which changes nothing. ERR for a connection with no data
 * yet
 * @var TcpOutNs::wait        the milliseconds from @ref TcpOutRunArgs::now_ms to the next work of tick, into
 *                            @ref TcpOutIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none. It
 *                            changes no connection, but the TCB in the operand blocks is another one after it
 * @var TcpOutNs::tick        run one timer that is due. OK where one ran, and the caller calls again. BUSY where none
 * is due, or the send path has no place
 * @var TcpOutNs::build       write one sec 3.1 header, its sec 3.2 options and the data into
 *                            @ref TcpOutBuildArgs::buf, and checksum it over the sec 3.1
 *                            pseudo-header
 * @var TcpOutNs::send        the sec 3.8.6.2.1 sender's algorithm with the sec 3.7.4 Nagle
 *                            condition, reporting U and how much to send now
 * @var TcpOutNs::ack         form "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>", which is both the sec
 *                            3.10.7.4 acknowledgment and RFC 5961's challenge ACK
 * @var TcpOutNs::rst         form the reset sec 3.5.2 sends for the segment in
 *                            @ref TcpOutIo::seg_args. RFC 9293 sec 3.6.1 SHLD-3: a caller whose application closed
 *                            the connection sends one for data that nobody reads.
 * @var TcpOutNs::wnd_open    RFC 9293 sec 3.8.6.2.2 MUST-39, open RCV.WND after the application took data, where the
 *                            space it gains is worth a segment. The caller does not raise RCV.WND itself. ERR when
 *                            IDEMIP_ENABLE_TCP_RCV_SWS is 0.
 * @var TcpOutNs::ecn         RFC 9293 Appendix B SHLD-8: the RFC 3168 sec 6.1 marks of the segment in
 *                            @ref TcpOutIo::build_args,
 *                            before its build: ECE and CWR in its flags, and the IP codepoint in
 *                            @ref TcpOutResult::ecn. It reads SND.NXT and SND.WND to tell new data
 *                            from a retransmission and a window probe.
 *                            With IDEMIP_ENABLE_TCP_ACCECN it has the marks of RFC 9768 too, and it chooses the
 *                            AccECN Option where @ref IDEMIP_TCP_OUT_OPT_ACCECN is set. A third SACK block can
 *                            give way to that option, and @ref TcpOutBuildArgs::sack_blocks then goes down. Call it
 *                            for each segment, one with no data also, and store the control block again after it.
 * @var TcpOutNs::urgent      RFC 9293 sec 3.8.5 MUST-30: the URG bit and the Urgent Pointer of the segment in
 *                            @ref TcpOutIo::build_args, before its build, from SND.UP. Call it for each
 *                            segment, one with no data also, and store the variables again after it. ERR
 *                            when IDEMIP_ENABLE_TCP_URGENT is 0.
 * @var TcpOutNs::mss         RFC 9293 sec 3.7.1 MUST-16, Eff.snd.MSS for the segment in
 *                            @ref TcpOutIo::mss_args with its TCP and IP options, and the MSS Option
 *                            value RFC 6691 sec 2 gives from the fixed headers alone. ERR when
 *                            IDEMIP_ENABLE_TCP_EFF_MSS is 0.
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const reply)(embed_u8 *work);
    void (*const connect)(embed_u8 *work);
    void (*const write)(embed_u8 *work);
    void (*const taken)(embed_u8 *work);
    void (*const close)(embed_u8 *work);
    void (*const abort)(embed_u8 *work);
    void (*const arrive)(embed_u8 *work);
    void (*const too_big)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const build)(embed_u8 *work);
    void (*const send)(embed_u8 *work);
    void (*const ack)(embed_u8 *work);
    void (*const rst)(embed_u8 *work);
    void (*const wnd_open)(embed_u8 *work);
    void (*const ecn)(embed_u8 *work);
    void (*const urgent)(embed_u8 *work);
    void (*const mss)(embed_u8 *work);
} TcpOutNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_tcp_out_clear(embed_u8 *work);
void idemip_tcp_out_bind(embed_u8 *work);
void idemip_tcp_out_reply(embed_u8 *work);
void idemip_tcp_out_connect(embed_u8 *work);
void idemip_tcp_out_write(embed_u8 *work);
void idemip_tcp_out_taken(embed_u8 *work);
void idemip_tcp_out_close(embed_u8 *work);
void idemip_tcp_out_abort(embed_u8 *work);
void idemip_tcp_out_arrive(embed_u8 *work);
void idemip_tcp_out_too_big(embed_u8 *work);
void idemip_tcp_out_tick(embed_u8 *work);
void idemip_tcp_out_wait(embed_u8 *work);
void idemip_tcp_out_build(embed_u8 *work);
void idemip_tcp_out_send(embed_u8 *work);
void idemip_tcp_out_ack(embed_u8 *work);
void idemip_tcp_out_rst(embed_u8 *work);
void idemip_tcp_out_rtt(embed_u8 *work);
void idemip_tcp_out_rtx_arm(embed_u8 *work);
void idemip_tcp_out_rtx_stop(embed_u8 *work);
void idemip_tcp_out_rtx_restart(embed_u8 *work);
void idemip_tcp_out_rtx_expire(embed_u8 *work);
void idemip_tcp_out_cc_init(embed_u8 *work);
void idemip_tcp_out_cc_ack(embed_u8 *work);
void idemip_tcp_out_cc_dupack(embed_u8 *work);
void idemip_tcp_out_cc_recover(embed_u8 *work);
void idemip_tcp_out_sack_next(embed_u8 *work);
void idemip_tcp_out_pmtu_init(embed_u8 *work);
void idemip_tcp_out_pmtu_probe(embed_u8 *work);
void idemip_tcp_out_pmtu_acked(embed_u8 *work);
void idemip_tcp_out_pmtu_ptb(embed_u8 *work);
void idemip_tcp_out_pmtu_expire(embed_u8 *work);
void idemip_tcp_out_keep_arm(embed_u8 *work);
void idemip_tcp_out_keep_expire(embed_u8 *work);
void idemip_tcp_out_delack_expire(embed_u8 *work);
void idemip_tcp_out_persist_arm(embed_u8 *work);
void idemip_tcp_out_persist_expire(embed_u8 *work);
void idemip_tcp_out_wnd_open(embed_u8 *work);
void idemip_tcp_out_ecn(embed_u8 *work);
void idemip_tcp_out_urgent(embed_u8 *work);
void idemip_tcp_out_cc_ecn(embed_u8 *work);
void idemip_tcp_out_mss(embed_u8 *work);
void idemip_tcp_out_rack_sent(embed_u8 *work);
void idemip_tcp_out_rack_ack(embed_u8 *work);
void idemip_tcp_out_rack_expire(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `TcpOut.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE TcpOutNs TcpOut EMBED_UNUSED = {.clear = idemip_tcp_out_clear,
                                                    .bind = idemip_tcp_out_bind,
                                                    .reply = idemip_tcp_out_reply,
                                                    .connect = idemip_tcp_out_connect,
                                                    .write = idemip_tcp_out_write,
                                                    .taken = idemip_tcp_out_taken,
                                                    .close = idemip_tcp_out_close,
                                                    .abort = idemip_tcp_out_abort,
                                                    .arrive = idemip_tcp_out_arrive,
                                                    .too_big = idemip_tcp_out_too_big,
                                                    .tick = idemip_tcp_out_tick,
                                                    .wait = idemip_tcp_out_wait,
                                                    .build = idemip_tcp_out_build,
                                                    .send = idemip_tcp_out_send,
                                                    .ack = idemip_tcp_out_ack,
                                                    .rst = idemip_tcp_out_rst,
                                                    .wnd_open = idemip_tcp_out_wnd_open,
                                                    .ecn = idemip_tcp_out_ecn,
                                                    .urgent = idemip_tcp_out_urgent,
                                                    .mss = idemip_tcp_out_mss};

/** @brief The timers of a connection: the round trip and the retransmission of RFC 6298, the keep-alive, the delayed
 * acknowledgment and the persist timer of RFC 9293 sec 3.8. */
EMBED_TABLE_STORAGE TcpTimerNs TcpTimer EMBED_UNUSED = {.rtt = idemip_tcp_out_rtt,
                                                        .rtx_arm = idemip_tcp_out_rtx_arm,
                                                        .rtx_stop = idemip_tcp_out_rtx_stop,
                                                        .rtx_restart = idemip_tcp_out_rtx_restart,
                                                        .rtx_expire = idemip_tcp_out_rtx_expire,
                                                        .keep_arm = idemip_tcp_out_keep_arm,
                                                        .keep_expire = idemip_tcp_out_keep_expire,
                                                        .delack_expire = idemip_tcp_out_delack_expire,
                                                        .persist_arm = idemip_tcp_out_persist_arm,
                                                        .persist_expire = idemip_tcp_out_persist_expire};

/** @brief The congestion window: RFC 5681, RFC 6582, RFC 6675 and RFC 3168. */
EMBED_TABLE_STORAGE TcpCcNs TcpCc EMBED_UNUSED = {.init = idemip_tcp_out_cc_init,
                                                  .ack = idemip_tcp_out_cc_ack,
                                                  .dupack = idemip_tcp_out_cc_dupack,
                                                  .recover = idemip_tcp_out_cc_recover,
                                                  .ecn = idemip_tcp_out_cc_ecn,
                                                  .sack_next = idemip_tcp_out_sack_next};

/** @brief The search for the path MTU of RFC 4821. */
EMBED_TABLE_STORAGE TcpPmtuNs TcpPmtu EMBED_UNUSED = {.init = idemip_tcp_out_pmtu_init,
                                                      .probe = idemip_tcp_out_pmtu_probe,
                                                      .acked = idemip_tcp_out_pmtu_acked,
                                                      .ptb = idemip_tcp_out_pmtu_ptb,
                                                      .expire = idemip_tcp_out_pmtu_expire};

/** @brief The loss detection of RFC 8985. */
EMBED_TABLE_STORAGE TcpRackNs TcpRack EMBED_UNUSED = {
    .sent = idemip_tcp_out_rack_sent, .ack = idemip_tcp_out_rack_ack, .expire = idemip_tcp_out_rack_expire};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP

#endif // IDEMIP_TCP_OUT_H
