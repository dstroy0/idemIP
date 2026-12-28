// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_pcb.c
 * @brief The RFC 9293 sec 3.3.1 Transmission Control Blocks and their three queues, in the caller's
 *        borrow.
 *
 * The context and the five tables are regions of the one pointer each entry is handed, at
 * compile-time offsets, and no entry reads or writes a byte outside it. Two borrows therefore share
 * nothing, and the same call on the same borrow does the same thing.
 */

#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ip4_addr.h"
#include "src/ip/ip6_addr.h"
#include "src/ip/ipv4_defines.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_pcb.h"

EMBED_BEGIN_DECLS

// The heads of the three queues of one TCB, each an index or IDEMIP_TCP_PCB_NONE.
typedef struct
{
    embed_u16 unsent;
    embed_u16 unacked;
    embed_u16 ooseq;
} TcpPcbQueues;

// One TCB: RFC 9293 sec 3.3.1's "local and remote IP addresses and port numbers", the Table 2 send
// variables and Table 3 receive variables, the sec 3.3.2 state, the estimator and congestion state,
// and the heads of the three queues this connection draws on.
typedef struct
{
    embed_u8 local_ip[IDEMIP_TCP_PCB_ADDR_BYTES];
    embed_u8 remote_ip[IDEMIP_TCP_PCB_ADDR_BYTES];
    IdemIpTcpVars vars;
    TcpPcbCtl ctl;
    embed_u16 local_port;
    embed_u16 remote_port;
    embed_u16 listener;
    TcpPcbQueues queue;
    embed_u8 local_zone;
    embed_u8 remote_zone;
    embed_u8 pin;
    embed_u8 tos;
    embed_u8 ttl;
    embed_u8 ip_version;
    IdemIpTcpState state;
    embed_bool in_use;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    embed_bool passive;    // a listener accepted the connection
    embed_bool route_user; // the application gave the route
    Ip4SourceRoute route;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label; // a level of zero is the implicit label of the interface
#endif
} TcpPcbTcbFields;

// One listener: the RFC 9293 sec 3.3.2 passive OPEN's address and port, and the connections it holds
// in SYN-RECEIVED.
typedef struct
{
    embed_u8 local_ip[IDEMIP_TCP_PCB_ADDR_BYTES];
    embed_u16 local_port;
    embed_u8 local_zone;
    embed_u8 pin;
    embed_u8 backlog;
    embed_u8 ip_version;
    IdemIpTcpState state;
    embed_bool in_use;
    embed_bool ecn;
    embed_u8 refuse;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    embed_bool fastopen;
#endif
    embed_u32 rcv_wnd;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    Ip4SecurityLabel label;
#endif
} TcpPcbListenFields;

// One send-queue segment: the caller's data octets, their RFC 9293 sec 3.1 Sequence Number, the
// control bits and options the segment carries, and the next segment on the same queue.
typedef struct
{
    const embed_u8 *data;
    embed_u32 seq;
    embed_u16 next;
    embed_u16 pcb;
    embed_u16 len;
    embed_u16 flags;
    embed_u16 opts;
    embed_bool in_use;
} TcpPcbSegFields;

// One held out-of-order segment: the pinned receive descriptor, where in that frame the data starts,
// its Sequence Number and length, and the next held segment on the same queue.
typedef struct
{
    embed_u32 seq;
    embed_u16 next;
    embed_u16 pcb;
    embed_u16 desc;
    embed_u16 offset;
    embed_u16 len;
    embed_bool in_use;
} TcpPcbOosFields;

#if IDEMIP_ENABLE_TCP_FASTOPEN

// One entry of the RFC 7413 sec 4.1.3 client cookie cache: the cookie and MSS of an address pair, or
// with @c off the negative response of a path, which is the pair and the remote port. @c ms is the
// millisecond the entry was written, which ages it.
typedef struct
{
    embed_u8 local_ip[IDEMIP_TCP_PCB_ADDR_BYTES];
    embed_u8 remote_ip[IDEMIP_TCP_PCB_ADDR_BYTES];
    embed_u8 cookie[IDEMIP_TCP_FASTOPEN_COOKIE_MAX];
    embed_u32 since_ms;
    embed_u16 mss;
    embed_u16 remote_port;
    embed_u8 cookie_len;
    embed_u8 ip_version;
    embed_bool off;
    embed_bool in_use;
} TcpPcbFastOpenFields;

typedef union {
    TcpPcbFastOpenFields f;
    embed_u8 raw[1u << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT];
} TcpPcbFastOpenEntry;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbFastOpenEntry) == (1u << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT),
                    "a cookie cache entry must be 1 << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT wide - raise the shift in "
                    "idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_TCP_FASTOPEN_ENTRIES < IDEMIP_TCP_PCB_NONE,
                    "the cookie cache outgrew the 16-bit index that the entries use");

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

// Entry i of each table sits at (i << SHIFT), so each entry is exactly that wide.
typedef union {
    TcpPcbTcbFields f;
    embed_u8 raw[1u << IDEMIP_TCP_PCB_ENTRY_SHIFT];
} TcpPcbTcbEntry;

typedef union {
    TcpPcbListenFields f;
    embed_u8 raw[1u << IDEMIP_TCP_LISTEN_ENTRY_SHIFT];
} TcpPcbListenEntry;

typedef union {
    TcpPcbSegFields f;
    embed_u8 raw[1u << IDEMIP_TCP_SEG_ENTRY_SHIFT];
} TcpPcbSegEntry;

typedef union {
    TcpPcbOosFields f;
    embed_u8 raw[1u << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT];
} TcpPcbOosEntry;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbTcbEntry) == (1u << IDEMIP_TCP_PCB_ENTRY_SHIFT),
                    "a TCB must be 1 << IDEMIP_TCP_PCB_ENTRY_SHIFT wide - raise the shift in idemip_config.h");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbTcbFields) <= EMBED_SIZEOF(TcpPcbTcbEntry),
                    "the RFC 9293 sec 3.3.1 field set outgrew one TCB - raise IDEMIP_TCP_PCB_ENTRY_SHIFT");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbListenEntry) == (1u << IDEMIP_TCP_LISTEN_ENTRY_SHIFT),
                    "a listener must be 1 << IDEMIP_TCP_LISTEN_ENTRY_SHIFT wide - raise the shift in idemip_config.h");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbListenFields) <= EMBED_SIZEOF(TcpPcbListenEntry),
                    "the passive OPEN field set outgrew one listener - raise IDEMIP_TCP_LISTEN_ENTRY_SHIFT");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbSegEntry) == (1u << IDEMIP_TCP_SEG_ENTRY_SHIFT),
                    "a send-queue segment must be 1 << IDEMIP_TCP_SEG_ENTRY_SHIFT wide - raise the shift in "
                    "idemip_config.h");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbSegFields) <= EMBED_SIZEOF(TcpPcbSegEntry),
                    "the send-queue field set outgrew one segment - raise IDEMIP_TCP_SEG_ENTRY_SHIFT");
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(TcpPcbOosEntry) == (1u << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT),
    "a held segment must be 1 << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT wide - raise the shift in idemip_config.h");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(TcpPcbOosFields) <= EMBED_SIZEOF(TcpPcbOosEntry),
                    "the out-of-order field set outgrew one entry - raise IDEMIP_TCP_OOSEQ_ENTRY_SHIFT");

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it rather than reading tables that were never zeroed. A bind of
// IDEMIP_TCP_PCB_PORT_ANY starts looking where the caller's random word points, so no cursor is kept
// here: RFC 6056 sec 3.3.1 draws each port independently.
typedef struct
{
    embed_u32 ready;
} TcpPcbCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_TCP_PCB_OFF_CTX, EMBED_SIZEOF(TcpPcbCtx), IDEMIP_TCP_PCB_BORROW, "tcp_pcb's context");

// The mark clear leaves.
#define TCP_PCB_READY 0x54435042u

// Held out-of-order segments across every TCB, which is what IDEMIP_MAX_PINNED_FRAMES counts.
#define TCP_PCB_OOSEQ_ENTRIES (IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS)

// The caller's borrow, split: the operand block, the context, then the five tables. tcp_pcb.h
// publishes the offsets; the asserts below prove the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_TCP_PCB_OFF_CTX + EMBED_SIZEOF(TcpPcbCtx) <= IDEMIP_TCP_PCB_CTX_BYTES,
    "IDEMIP_TCP_PCB_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_TCP_PCB_OFF_FASTOPEN + (IDEMIP_TCP_FASTOPEN_ENTRIES << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT) <=
                        IDEMIP_TCP_PCB_BORROW,
                    "IDEMIP_TCP_PCB_BORROW is short of the context and the five tables - raise it in idemip_config.h");

// Every index reported through the operand block is 16 bits, so no table may hold more entries than
// that, and IDEMIP_TCP_PCB_NONE must name none of them.
EMBED_STATIC_ASSERT(IDEMIP_TCP_PCBS < IDEMIP_TCP_PCB_NONE && IDEMIP_TCP_LISTEN_PCBS < IDEMIP_TCP_PCB_NONE &&
                        IDEMIP_TCP_SEGS < IDEMIP_TCP_PCB_NONE && TCP_PCB_OOSEQ_ENTRIES < IDEMIP_TCP_PCB_NONE,
                    "a table outgrew the 16-bit index the operand block reports");

// The regions, at their offsets in the caller's borrow.
#define TCP_PCB_CTX(w) ((TcpPcbCtx *)(void *)((w) + IDEMIP_TCP_PCB_OFF_CTX))
#define TCP_PCB_IO(w) IDEMIP_TCP_PCB_IO(w)
#define TCP_PCB_TCB_AT(w, i)                                                                                           \
    ((TcpPcbTcbEntry *)(void *)((w) + IDEMIP_TCP_PCB_OFF_TCB + ((embed_word)(i) << IDEMIP_TCP_PCB_ENTRY_SHIFT)))
#define TCP_PCB_LISTEN_AT(w, i)                                                                                        \
    ((TcpPcbListenEntry *)(void *)((w) + IDEMIP_TCP_PCB_OFF_LISTEN +                                                   \
                                   ((embed_word)(i) << IDEMIP_TCP_LISTEN_ENTRY_SHIFT)))
#define TCP_PCB_SEG_AT(w, i)                                                                                           \
    ((TcpPcbSegEntry *)(void *)((w) + IDEMIP_TCP_PCB_OFF_SEG + ((embed_word)(i) << IDEMIP_TCP_SEG_ENTRY_SHIFT)))
#define TCP_PCB_OOS_AT(w, i)                                                                                           \
    ((TcpPcbOosEntry *)(void *)((w) + IDEMIP_TCP_PCB_OFF_OOSEQ + ((embed_word)(i) << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT)))
#define TCP_PCB_FASTOPEN_AT(w, i)                                                                                      \
    ((TcpPcbFastOpenEntry *)(void *)((w) + IDEMIP_TCP_PCB_OFF_FASTOPEN +                                               \
                                     ((embed_word)(i) << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT)))

// --- the sequence space ----------------------------------------------------

// RFC 9293 sec 3.4: "all arithmetic dealing with sequence numbers must be performed modulo 2^32.
// This unsigned arithmetic preserves the relationship of sequence numbers as they cycle from
// 2^32 - 1 to 0 again." A sequence number's distance forward from the left window edge, which sec
// 3.3.1 Figure 4 names RCV.NXT, is that subtraction, and those distances order the whole 2^32 space
// from that edge with no wrap ambiguity.
static embed_u32 tcp_pcb_seq_from(embed_u32 seq, embed_u32 edge)
{
    return seq - edge;
}

// --- the address pair ------------------------------------------------------

// RFC 791 sec 3.1 addresses are four octets, RFC 8200 sec 3 addresses are sixteen. Any other version
// number names neither, and reports zero so the caller refuses the call.
//
// A version this build does not carry is one of those. The capability decides what the library can
// address, so a TCB opened on a family with no IP layer under it would hold an address nothing can
// route: the table refuses it here, at the one place both open and listen ask how wide the pair is,
// rather than accepting it and failing at the send.
static embed_u8 tcp_pcb_addr_bytes(embed_u8 ip_version)
{
#if IDEMIP_ENABLE_IPV4
    if (ip_version == 4u)
    {
        return 4u;
    }
#endif
#if IDEMIP_ENABLE_IPV6
    if (ip_version == 6u)
    {
        return 16u;
    }
#endif
    (void)ip_version;
    return 0u;
}

static embed_bool tcp_pcb_addr_eq(const embed_u8 *a, const embed_u8 *b, embed_u8 n)
{
    return (idemip_bytes_eq(a, b, (embed_word)n)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 9293 sec 3.9.1.1: a passive OPEN whose "local IP address" parameter is unspecified "will await
// an incoming connection request to any local IP address". An all-zero address is that parameter
// left unspecified.
static embed_bool tcp_pcb_addr_unspecified(const embed_u8 *a, embed_u8 n)
{
    return idemip_bytes_zero(a, (embed_word)n);
}

// The address operand is IDEMIP_TCP_PCB_ADDR_BYTES wide in the caller's storage and the entry holds
// that many, so the octets past the version's width are zeroed rather than left as they were found.
static void tcp_pcb_addr_set(embed_u8 *dst, const embed_u8 *src, embed_u8 n)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dst, .at = src, .size = (embed_word)n);
    mmgr_buf_zero(dst + n, (embed_word)IDEMIP_TCP_PCB_ADDR_BYTES - n);
}

// --- the RFC 9293 sec 3.3.2 state machine ----------------------------------

#define TCP_PCB_S(x) (1u << (unsigned)(IDEMIP_TCP_STATE_##x))

/*
 * The transitions RFC 9293 permits out of one state, as a bit per destination. The set is the union
 * of every transition the document states, and each edge below names the section that states it.
 * Figure 5 is a summary and "must not be taken as the total specification", so sec 3.5.2, sec 3.5.3
 * and sec 3.10 carry edges the figure omits.
 *
 * CLOSED       sec 3.10.1 passive OPEN "enter the LISTEN state", active OPEN "enter SYN-SENT state";
 *              sec 3.10.7.2 "The connection state should be changed to SYN-RECEIVED", which is where
 *              a connection accepted through a listener enters the machine
 * LISTEN       sec 3.10.1 OPEN active from LISTEN "Enter SYN-SENT state"; sec 3.10.7.2 SYN-RECEIVED;
 *              sec 3.10.4 and sec 3.10.5 "Delete TCB, enter CLOSED state"
 * SYN-SENT     sec 3.10.7.3 fourth "change the connection state to ESTABLISHED" and "Otherwise,
 *              enter SYN-RECEIVED"; sec 3.10.7.3 second RST "enter CLOSED state"; sec 3.5.2 "The
 *              side of a connection issuing a reset should enter the TIME-WAIT state"
 * SYN-RECEIVED sec 3.10.7.4 second and fourth "return this connection to LISTEN state";
 *              sec 3.10.7.4 fifth "enter ESTABLISHED state"; sec 3.10.4 CLOSE "enter FIN-WAIT-1
 *              state"; sec 3.10.7.4 eighth FIN "Enter the CLOSE-WAIT state"; sec 3.10.5 ABORT
 *              CLOSED; sec 3.5.2 TIME-WAIT
 * ESTABLISHED  Figure 5 CLOSE "snd FIN" FIN-WAIT-1 and "rcv FIN" CLOSE-WAIT; sec 3.10.5 CLOSED;
 *              sec 3.5.2 TIME-WAIT
 * FIN-WAIT-1   Figure 5 "rcv ACK of FIN" FIN-WAIT-2 and "rcv FIN" CLOSING; sec 3.10.7.4 eighth "If
 *              our FIN has been ACKed (perhaps in this segment), then enter TIME-WAIT", which is
 *              Figure 5 note 2; sec 3.10.5 CLOSED
 * FIN-WAIT-2   Figure 5 "rcv FIN" TIME-WAIT; sec 3.10.5 CLOSED
 * CLOSE-WAIT   Figure 5 CLOSE "snd FIN" LAST-ACK; sec 3.10.5 CLOSED; sec 3.5.2 TIME-WAIT
 * CLOSING      Figure 5 "rcv ACK of FIN" TIME-WAIT; sec 3.10.5 CLOSED
 * LAST-ACK     Figure 5 "rcv ACK of FIN" CLOSED; sec 3.5.2 TIME-WAIT
 * TIME-WAIT    Figure 5 "Timeout=2MSL delete TCB" CLOSED, the one way out
 *
 * LISTEN is a destination only from CLOSED and from SYN-RECEIVED: sec 3.5.3 narrows Figure 5 note 3
 * to "If the receiver was in SYN-RECEIVED state and had previously been in the LISTEN state, then
 * the receiver returns to the LISTEN state; otherwise, the receiver aborts the connection and goes
 * to the CLOSED state."
 */
static embed_u16 tcp_pcb_transitions(IdemIpTcpState from)
{
    // gcov counts a switch's arms on the switch line, so the line is out of the measurement: the
    // default below is a state that is not one of sec 3.3.2's eleven, and the only writer of the
    // field is idemip_tcp_pcb_store, which takes the state through this same table. Every arm that
    // does run keeps its own line count. The default is written because the field is read out of a
    // TCB the caller can reach, and a table indexed by it must say what it does with a stranger.
    switch (from) // GCOVR_EXCL_BR_LINE
    {
    case IDEMIP_TCP_STATE_CLOSED:
        return (embed_u16)(TCP_PCB_S(CLOSED) | TCP_PCB_S(LISTEN) | TCP_PCB_S(SYN_SENT) | TCP_PCB_S(SYN_RECEIVED));
    case IDEMIP_TCP_STATE_LISTEN:
        return (embed_u16)(TCP_PCB_S(LISTEN) | TCP_PCB_S(CLOSED) | TCP_PCB_S(SYN_SENT) | TCP_PCB_S(SYN_RECEIVED));
    case IDEMIP_TCP_STATE_SYN_SENT:
        return (embed_u16)(TCP_PCB_S(SYN_SENT) | TCP_PCB_S(CLOSED) | TCP_PCB_S(SYN_RECEIVED) | TCP_PCB_S(ESTABLISHED) |
                           TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_SYN_RECEIVED:
        return (embed_u16)(TCP_PCB_S(SYN_RECEIVED) | TCP_PCB_S(CLOSED) | TCP_PCB_S(LISTEN) | TCP_PCB_S(ESTABLISHED) |
                           TCP_PCB_S(FIN_WAIT_1) | TCP_PCB_S(CLOSE_WAIT) | TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_ESTABLISHED:
        return (embed_u16)(TCP_PCB_S(ESTABLISHED) | TCP_PCB_S(CLOSED) | TCP_PCB_S(FIN_WAIT_1) | TCP_PCB_S(CLOSE_WAIT) |
                           TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_FIN_WAIT_1:
        return (embed_u16)(TCP_PCB_S(FIN_WAIT_1) | TCP_PCB_S(CLOSED) | TCP_PCB_S(FIN_WAIT_2) | TCP_PCB_S(CLOSING) |
                           TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_FIN_WAIT_2:
        return (embed_u16)(TCP_PCB_S(FIN_WAIT_2) | TCP_PCB_S(CLOSED) | TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_CLOSE_WAIT:
        return (embed_u16)(TCP_PCB_S(CLOSE_WAIT) | TCP_PCB_S(CLOSED) | TCP_PCB_S(LAST_ACK) | TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_CLOSING:
        return (embed_u16)(TCP_PCB_S(CLOSING) | TCP_PCB_S(CLOSED) | TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_LAST_ACK:
        return (embed_u16)(TCP_PCB_S(LAST_ACK) | TCP_PCB_S(CLOSED) | TCP_PCB_S(TIME_WAIT));
    case IDEMIP_TCP_STATE_TIME_WAIT:
        return (embed_u16)(TCP_PCB_S(TIME_WAIT) | TCP_PCB_S(CLOSED));
    // sec 3.3.2 Figure 5 draws eleven states, and the eleven arms above are all of them. The arm is
    // written so a state added later reads as reaching nothing rather than falling out of the
    // switch, and it is not measured: the guard below refuses anything past TIME-WAIT before the
    // table is indexed, and idemip_tcp_pcb_store makes the same test on the caller's state first.
    default:       // GCOVR_EXCL_LINE
        return 0u; // GCOVR_EXCL_LINE
    }
}

static embed_bool tcp_pcb_transition_ok(IdemIpTcpState from, IdemIpTcpState to)
{
    // Not measured, from the other side of the same argument: the bound is written out here so a
    // reader sees it beside the shift that needs it, and idemip_tcp_pcb_store has already refused a
    // state past TIME-WAIT. A TCB's own state is one this module wrote, and it writes no other.
    if (from > IDEMIP_TCP_STATE_TIME_WAIT || to > IDEMIP_TCP_STATE_TIME_WAIT) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE; // GCOVR_EXCL_LINE
    }
    return ((tcp_pcb_transitions(from) >> (unsigned)to) & 1u) != 0u ? EMBED_TRUE : EMBED_FALSE;
}

// --- the three queues ------------------------------------------------------

// Every segment on one TCB's two send queues, released. Each walk is bounded by the table's count,
// so a link cycle cannot spin it. A send-queue segment names the caller's octets through a pointer
// and pins nothing, so dropping it releases no descriptor. The out-of-order queue is left alone:
// each entry there names a pinned receive descriptor, and only idemip_tcp_pcb_oos_free reports one back.
static void tcp_pcb_send_queues_free(embed_u8 *work, embed_u16 pcb)
{
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, pcb)->f;
    for (embed_u8 which = 0u; which < 2u; which++)
    {
        embed_u16 at = (which == 0u) ? t->queue.unsent : t->queue.unacked;
        for (embed_u16 n = 0u; n < (embed_u16)IDEMIP_TCP_SEGS; n++)
        {
            if (at >= (embed_u16)IDEMIP_TCP_SEGS)
            {
                break;
            }
            embed_u16 next = TCP_PCB_SEG_AT(work, at)->f.next;
            EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_SEG_AT(work, at)->raw, .val = 0,
                       .bytes = EMBED_SIZEOF(TcpPcbSegEntry));
            at = next;
        }
    }
    t->queue.unsent = IDEMIP_TCP_PCB_NONE;
    t->queue.unacked = IDEMIP_TCP_PCB_NONE;
}

// RFC 9293 sec 3.4 case (b), "all sequence numbers occupied by a segment have been acknowledged
// (e.g., to remove the segment from a retransmission queue)". The segment is on exactly one of the
// TCB's two send queues, so both heads are tried.
static embed_bool tcp_pcb_seg_unlink(embed_u8 *work, embed_u16 pcb, embed_u16 seg)
{
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, pcb)->f;
    // Not measured where the pair runs out, for the reason written at the report below: a segment in
    // use and naming this TCB is on one of the two, so this leaves through a return.
    for (embed_u8 which = 0u; which < 2u; which++) // GCOVR_EXCL_BR_LINE
    {
        embed_u16 *head = (which == 0u) ? &t->queue.unsent : &t->queue.unacked;
        if (*head == seg)
        {
            *head = TCP_PCB_SEG_AT(work, seg)->f.next;
            return EMBED_TRUE;
        }
        embed_u16 at = *head;
        // Not measured where the count runs out: a queue holds segments drawn from a table of
        // IDEMIP_TCP_SEGS, each on one queue at a time, so a walk of that many steps has been over
        // every segment there is and the links it followed ended first. The count is written because
        // the walk is over next fields a caller's borrow holds, and a walk over those that cannot
        // end is a walk that hangs. Every walk below carries the same bound for the same reason.
        for (embed_u16 n = 0u; n < (embed_u16)IDEMIP_TCP_SEGS; n++) // GCOVR_EXCL_BR_LINE
        {
            if (at >= (embed_u16)IDEMIP_TCP_SEGS)
            {
                break;
            }
            TcpPcbSegFields *s = &TCP_PCB_SEG_AT(work, at)->f;
            if (s->next == seg)
            {
                s->next = TCP_PCB_SEG_AT(work, seg)->f.next;
                return EMBED_TRUE;
            }
            at = s->next;
        }
    }
    // Not measured: a segment is put on this TCB's unsent queue when it is allocated and moved to the
    // unacked queue by idemip_tcp_pcb_seg_sent, so one in use and naming this TCB is on one of the
    // two. The report is here because a walk that can fail must say so rather than leave the caller
    // to assume, and idemip_tcp_pcb_seg_free reads it.
    return EMBED_FALSE; // GCOVR_EXCL_LINE
}

// RFC 9293 sec 3.10.7.4, releasing a held segment once RCV.NXT has passed it. The receive descriptor
// the entry names is unpinned by the caller that pinned it, through netif/dma.h.
static embed_bool tcp_pcb_oos_unlink(embed_u8 *work, embed_u16 pcb, embed_u16 oos)
{
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, pcb)->f;
    if (t->queue.ooseq == oos)
    {
        t->queue.ooseq = TCP_PCB_OOS_AT(work, oos)->f.next;
        return EMBED_TRUE;
    }
    embed_u16 at = t->queue.ooseq;
    // Not measured, for the reason written at tcp_pcb_seg_unlink.
    for (embed_u16 n = 0u; n < (embed_u16)TCP_PCB_OOSEQ_ENTRIES; n++) // GCOVR_EXCL_BR_LINE
    {
        if (at >= (embed_u16)TCP_PCB_OOSEQ_ENTRIES) // GCOVR_EXCL_BR_LINE
        {
            break; // GCOVR_EXCL_LINE
        }
        TcpPcbOosFields *o = &TCP_PCB_OOS_AT(work, at)->f;
        if (o->next == oos)
        {
            o->next = TCP_PCB_OOS_AT(work, oos)->f.next;
            return EMBED_TRUE;
        }
        at = o->next;
    }
    // Not measured, for the same reason as the send queue above: a hold is threaded into this TCB's
    // ooseq list when it is allocated and comes off it only here.
    return EMBED_FALSE; // GCOVR_EXCL_LINE
}

// --- the local port --------------------------------------------------------

// Whether any open TCB already holds this local port. This is RFC 6056 sec 3.3.1's
// check_suitable_port, which the ephemeral draw uses to pass over a port in use; it is not a rule
// about what may be bound. RFC 9293 sec 3.4.1 makes a connection "defined by a pair of sockets", so
// two peers reaching one local socket are two connections and idemip_tcp_pcb_connect is what keeps the pair
// unique.
//
// sec 3.9.1.1 (MUST-42) requires that a LISTEN on a port be possible "while a connection block with
// the same local port is in SYN-SENT or SYN-RECEIVED state", so a listener's port does not make one
// taken here and a TCB's does not make one taken for a listen.
static embed_bool tcp_pcb_port_taken(embed_u8 *work, embed_u16 port, embed_u16 except)
{
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        const TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, i)->f;
        if (t->in_use && i != except && t->local_port == port)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// RFC 6056 sec 3.1: "Port numbers that are currently in use by a TCP in the LISTEN state should not
// be allowed for use as ephemeral ports. If this rule is not complied with, an attacker could
// potentially 'steal' an incoming connection to a local server application". Only the ephemeral draw
// walks past a listening port; idemip_tcp_pcb_bind's named-port path is what MUST-42 protects.
static embed_bool tcp_pcb_port_listening(embed_u8 *work, embed_u16 port)
{
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        const TcpPcbListenFields *l = &TCP_PCB_LISTEN_AT(work, i)->f;
        if (l->in_use && l->local_port == port)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The ephemeral pool, drawn by RFC 6056 sec 3.3.1 Algorithm 1:
//
//   next_ephemeral = min_ephemeral + (random() % num_ephemeral);
//   count = num_ephemeral;
//   do { if (check_suitable_port(port)) return next_ephemeral;
//        if (next_ephemeral == max_ephemeral) next_ephemeral = min_ephemeral; else next_ephemeral++;
//        count--; } while (count > 0);
//
// They number a power of two, so the modulo is an AND and the wrap is an AND and an OR: no divide
// runs. sec 3.3 makes the obfuscation a SHOULD, "since this helps to mitigate a number of attacks
// that depend on the attacker's ability to guess or know the five-tuple", and a walk from where the
// last draw left off is guessable from one observed port.
//
// The walk is bounded by the pool because sec 3.3.1 bounds it - "count = num_ephemeral" - and coming
// out the far end of it is not measured: the pool is 32768 ports and the two things that make one
// unsuitable are the IDEMIP_TCP_PCBS connections and the IDEMIP_TCP_LISTEN_PCBS listeners, which
// together are a handful. The bound is written because an unbounded walk over a table that can be
// full does not end, and the report is written because a caller must be able to read a pool with
// nothing left in it.
static embed_u16 tcp_pcb_port_draw(embed_u8 *work, embed_u16 except, embed_u32 rand)
{
    embed_u16 at = (embed_u16)(IDEMIP_TCP_PCB_PORT_EPH_FIRST | (embed_u16)(rand & IDEMIP_TCP_PCB_PORT_EPH_MASK));
    for (embed_u32 n = 0u; n < (embed_u32)IDEMIP_TCP_PCB_PORT_EPH_COUNT; n++) // GCOVR_EXCL_BR_LINE
    {
        embed_u16 port = at;
        at = (embed_u16)(IDEMIP_TCP_PCB_PORT_EPH_FIRST | (embed_u16)((port + 1u) & IDEMIP_TCP_PCB_PORT_EPH_MASK));
        if (!tcp_pcb_port_taken(work, port, except) && !tcp_pcb_port_listening(work, port))
        {
            return port;
        }
    }
    return IDEMIP_TCP_PCB_PORT_ANY; // GCOVR_EXCL_LINE
}

// --- matching an arriving segment ------------------------------------------

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
static embed_bool tcp_pcb_label_eq(const Ip4SecurityLabel *one, const Ip4SecurityLabel *other)
{
    return (embed_bool)(one->level == other->level && one->authority == other->authority);
}

#define TCP_PCB_SAME_LABEL(one_, other_) tcp_pcb_label_eq(&(one_), &(other_))

// The label is a part of the name of a connection, so a segment with another label is not of that connection. It finds
// none, and gets the reset of the CLOSED state. RFC 9293 sec 3.10.7.4 has that reset, and it has the connection end
// too. Its Appendix A.1.2 sends a node with labels to RFC 5570 sec 7.3.1 for this case, which keeps the connection.
//
// RFC 9293 sec 3.9.1.1: "TCP will accept incoming requests as matching only if the security/compartment information is
// exactly the same as that requested in the OPEN call."
// RFC 5570 sec 7.3.1: "TCP connections are identified by source and destination port, source and destination address,
// and an internal Sensitivity Label"
static embed_bool tcp_pcb_label_matches(const Ip4SecurityLabel *own, const TcpPcbFindArgs *a)
{
    return (own->level == 0u) ? (embed_bool)!a->labelled : tcp_pcb_label_eq(own, &a->label);
}
#else
#define TCP_PCB_SAME_LABEL(one_, other_) EMBED_TRUE
#endif

// RFC 9293 sec 3.3.1 keys a TCB on "the local and remote IP addresses and port numbers". The
// segment's own pair is swapped against it: its Destination Port is the local port. RFC 4007 sec 6
// zone indices qualify a non-global IPv6 address, so they are compared only over IPv6.
static embed_bool tcp_pcb_tcb_matches(const TcpPcbTcbFields *t, const TcpPcbFindArgs *a, embed_u8 n)
{
    if (!t->in_use || t->ip_version != a->ip_version)
    {
        return EMBED_FALSE;
    }
    if (t->local_port != a->local_port || t->remote_port != a->remote_port)
    {
        return EMBED_FALSE;
    }
    if (!idemip_pin_takes(t->pin, a->netif))
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    if (!tcp_pcb_label_matches(&t->label, a))
    {
        return EMBED_FALSE;
    }
#endif
    if (!tcp_pcb_addr_eq(t->local_ip, a->local_ip, n) || !tcp_pcb_addr_eq(t->remote_ip, a->remote_ip, n))
    {
        return EMBED_FALSE;
    }
    if (a->ip_version == 6u && (t->local_zone != a->local_zone || t->remote_zone != a->remote_zone))
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// A listener matches on the local half alone. RFC 9293 sec 3.9.1.1: "If the parameter is
// unspecified, a passive OPEN will await an incoming connection request to any local IP address", so
// an all-zero local address matches every destination. A listener bound to the destination is
// preferred over one that is not.
static embed_bool tcp_pcb_listener_matches(const TcpPcbListenFields *l, const TcpPcbFindArgs *a, embed_u8 n,
                                           embed_bool wildcard)
{
    if (!l->in_use || l->ip_version != a->ip_version || l->local_port != a->local_port)
    {
        return EMBED_FALSE;
    }
    if (!idemip_pin_takes(l->pin, a->netif))
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    if (!tcp_pcb_label_matches(&l->label, a))
    {
        return EMBED_FALSE;
    }
#endif
    if (wildcard)
    {
        return tcp_pcb_addr_unspecified(l->local_ip, n);
    }
    if (tcp_pcb_addr_unspecified(l->local_ip, n) || !tcp_pcb_addr_eq(l->local_ip, a->local_ip, n))
    {
        return EMBED_FALSE;
    }
    if (a->ip_version == 6u && l->local_zone != a->local_zone)
    {
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// --- the entries -----------------------------------------------------------

// The context and the five tables are contiguous from IDEMIP_TCP_PCB_OFF_CTX to the end of the
// borrow, so one store covers them all. The operand block is the caller's and is left as it was
// found, except for the members a call reports through.
void idemip_tcp_pcb_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_TCP_PCB_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_TCP_PCB_BORROW - IDEMIP_TCP_PCB_OFF_CTX);
    TCP_PCB_CTX(work)->ready = TCP_PCB_READY;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->vars, .val = 0, .bytes = EMBED_SIZEOF(io->vars));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->ctl, .val = 0, .bytes = EMBED_SIZEOF(io->ctl));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->info, .val = 0, .bytes = EMBED_SIZEOF(io->info));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->segment.info, .val = 0, .bytes = EMBED_SIZEOF(io->segment.info));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->held.info, .val = 0, .bytes = EMBED_SIZEOF(io->held.info));
#if IDEMIP_ENABLE_TCP_FASTOPEN
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->cookie.info, .val = 0, .bytes = EMBED_SIZEOF(io->cookie.info));
#endif
    io->state = IDEMIP_TCP_STATE_CLOSED;
    io->index = IDEMIP_TCP_PCB_NONE;
    io->port = IDEMIP_TCP_PCB_PORT_ANY;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.10.1: "Create a new transmission control block (TCB) to hold connection state
// information." The TCB is taken in sec 3.3.2's CLOSED, which "represents the state when there is no
// TCB", and enters the machine when a store moves it to LISTEN, SYN-SENT or SYN-RECEIVED. A table
// with every TCB open is BUSY, since sec 3.10.4's "Delete TCB" frees one; a version that names
// neither RFC 791 sec 3.1 nor RFC 8200 sec 3 is ERR, since no later call makes 5 an address family.
// The defaults of R2 are RFC 9293 SHLD-11, and MUST-23 for a SYN.
void idemip_tcp_pcb_open(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_TCP_PCB_NONE;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY)
    {
        return;
    }
    if (tcp_pcb_addr_bytes(io->open_args.ip_version) == 0u)
    {
        return;
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, i)->f;
        if (t->in_use)
        {
            continue;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_TCB_AT(work, i)->raw, .val = 0,
                   .bytes = EMBED_SIZEOF(TcpPcbTcbEntry));
        t->listener = IDEMIP_TCP_PCB_NONE;
        t->queue.unsent = IDEMIP_TCP_PCB_NONE;
        t->queue.unacked = IDEMIP_TCP_PCB_NONE;
        t->queue.ooseq = IDEMIP_TCP_PCB_NONE;
        t->ttl = (embed_u8)IDEMIP_IP_DEFAULT_TTL;
        // RFC 9293 sec 3.8.3's R2, which sec 3.10.1's OPEN fills in and TcpPcb.opt resets.
        t->ctl.r2 = (embed_u8)IDEMIP_TCP_MAXRTX;
        t->ctl.r2_syn = (embed_u8)IDEMIP_TCP_SYNMAXRTX;
        // RFC 9293 sec 3.8.6.3 SHLD-18, the delayed ACK. TcpPcb.opt turns it off.
        t->ctl.delack_ms = (embed_u16)IDEMIP_TCP_DELACK_MS;
        t->ip_version = io->open_args.ip_version;
        t->state = IDEMIP_TCP_STATE_CLOSED;
        t->in_use = EMBED_TRUE;
        io->index = i;
        io->status = IDEMIP_OK;
        return;
    }
    io->status = IDEMIP_BUSY; // every TCB open, and sec 3.10.4's "Delete TCB" frees one
}

// RFC 9293 sec 3.10.1's OPEN fills in "local socket identifier, remote socket, Diffserv field,
// security/compartment, and user timeout information". The sockets are bind and connect; the rest a
// TCB can hold are here. sec 3.9.1.9 MUST-48: "The application layer MUST be able to specify the
// Differentiated Services field for segments that are sent on a connection." sec 3.8.3 MUST-21: "An
// application MUST be able to set the value for R2 for a particular connection."
// The keep-alives go on and off here (RFC 9293 MUST-24), and the Differentiated Services field changes in each state
// (RFC 9293 SHLD-21).
void idemip_tcp_pcb_opt(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->opt_args.index >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->opt_args.index)->f;
    if (!t->in_use)
    {
        return;
    }
    // RFC 9293 sec 3.8.4: "it MUST NOT interpret failure to respond to any specific probe as a dead
    // connection (MUST-29)." A count of one does that, so the call changes nothing and refuses it.
    if (io->opt_args.keepalive && io->opt_args.keep_cnt == 1u)
    {
        return;
    }
    // sec 3.8.3 (c): "When the number of transmissions of the same segment reaches a threshold R2
    // greater than R1, close the connection." An R2 from 1 to R1 is not greater, so the call refuses
    // it. Zero is clause (d)'s "infinity".
    if ((io->opt_args.r2 != 0u && io->opt_args.r2 <= (embed_u8)IDEMIP_TCP_R1) ||
        (io->opt_args.r2_syn != 0u && io->opt_args.r2_syn <= (embed_u8)IDEMIP_TCP_R1))
    {
        return;
    }
    t->tos = io->opt_args.tos;
    t->ttl = io->opt_args.ttl;
    t->ctl.r2 = io->opt_args.r2;
    t->ctl.r2_syn = io->opt_args.r2_syn;
    // A nonzero idle interval is the mark of keep-alives that are on. A zero member takes the default
    // of idemip_config.h.
    if (io->opt_args.keepalive)
    {
        t->ctl.keep_idle_ms =
            (io->opt_args.keep_idle_ms != 0u) ? io->opt_args.keep_idle_ms : (embed_u32)IDEMIP_TCP_KEEP_IDLE_MS;
        t->ctl.keep_intvl_ms =
            (io->opt_args.keep_intvl_ms != 0u) ? io->opt_args.keep_intvl_ms : (embed_u32)IDEMIP_TCP_KEEP_INTVL_MS;
        t->ctl.keep_cnt = (io->opt_args.keep_cnt != 0u) ? io->opt_args.keep_cnt : (embed_u8)IDEMIP_TCP_KEEP_CNT;
    }
    else
    {
        t->ctl.keep_idle_ms = 0u;
        t->ctl.keep_intvl_ms = 0u;
        t->ctl.keep_cnt = 0u;
        t->ctl.keep_deadline = IDEMIP_TCP_TIMER_OFF;
    }
    t->ctl.keep_cnt_sent = 0u;
    // An acknowledgment that already waits keeps its deadline, so it still goes out.
    // Explicit cast narrows the delay, which the static assert of idemip_config.h holds below 500
    t->ctl.delack_ms = (embed_u16)(io->opt_args.ack_now ? 0u : IDEMIP_TCP_DELACK_MS);
    t->ctl.refuse = io->opt_args.refuse;
    // Explicit casts narrow the mask results, which keep the other bits.
    t->ctl.tx = io->opt_args.nodelay ? (embed_u16)(t->ctl.tx | IDEMIP_TCP_TX_NODELAY)
                                     : (embed_u16)(t->ctl.tx & ~IDEMIP_TCP_TX_NODELAY);
    // RFC 3168 sec 6.1.1. The SYN exchange reads the bit, so a change after it alters nothing.
    if (io->opt_args.ecn)
    {
        t->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    }
    else
    {
        t->ctl.flags &= (embed_u16)~IDEMIP_TCP_CTL_ECN_SETUP;
    }
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.3.2's "delete TCB", which sec 3.10.4 CLOSE reaches from LISTEN and SYN-SENT, sec
// 3.10.5 ABORT reaches from every state, Figure 5 reaches from LAST-ACK on "rcv ACK of FIN", and
// Figure 5 reaches from TIME-WAIT on "Timeout=2MSL". Every segment on the TCB's two send queues goes
// with it. A TCB still holding an out-of-order segment is BUSY: each of those names a pinned receive
// descriptor, and an oos_free is what reports one back, so draining the hold makes this call succeed.
// A TCB that is not open is sec 3.10.4's CLOSED case, "error: connection does not exist", which no
// retry changes.
void idemip_tcp_pcb_close(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->pcb_args.index >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    const TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->pcb_args.index)->f;
    if (!t->in_use)
    {
        return;
    }
    if (t->queue.ooseq != IDEMIP_TCP_PCB_NONE)
    {
        io->status = IDEMIP_BUSY; // held segments pin receive descriptors, and an oos_free returns each
        return;
    }
    tcp_pcb_send_queues_free(work, io->pcb_args.index);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_TCB_AT(work, io->pcb_args.index)->raw, .val = 0,
               .bytes = EMBED_SIZEOF(TcpPcbTcbEntry));
    io->status = IDEMIP_OK;
}

// The local half of RFC 9293 sec 3.3.1's "local and remote IP addresses and port numbers", which sec
// 3.10.1's OPEN fills in from its "local port" and "local IP address" parameters. Those are OPEN
// parameters, so a TCB past sec 3.3.2's CLOSED refuses the call: sec 3.9.1.1 (MUST-45) fixes the
// local address once "a previous segment has either been sent or received on this connection".
// A port already held by another open TCB is BUSY, since sec 3.10.4's "Delete TCB" frees it, and
// IDEMIP_TCP_PCB_PORT_ANY with none of RFC 6335 sec 6's Dynamic Ports free is BUSY for the same
// reason.
void idemip_tcp_pcb_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->port = IDEMIP_TCP_PCB_PORT_ANY;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->addr.bind.index >= IDEMIP_TCP_PCBS ||
        io->addr.bind.ip == EMBED_NULL)
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->addr.bind.index)->f;
    embed_u8 n = tcp_pcb_addr_bytes(t->ip_version);
    // Not measured on the width: idemip_tcp_pcb_open refuses a version this build has no address
    // width for, so a TCB in use carries one of the two. It is written because the width is what the
    // address compare and the address store below are handed, and a width of zero is neither.
    if (!t->in_use || n == 0u || t->state != IDEMIP_TCP_STATE_CLOSED) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    // A named port is taken as given. RFC 9293 sec 3.4.1: "A connection is defined by a pair of
    // sockets", so another TCB holding this local port is another connection, not a collision - a
    // listener serving many peers on one port is every one of them. idemip_tcp_pcb_connect is where the pair
    // is made unique.
    embed_u16 port = io->addr.bind.port;
    if (port == IDEMIP_TCP_PCB_PORT_ANY)
    {
        port = tcp_pcb_port_draw(work, io->addr.bind.index, io->addr.bind.rand);
        // BUSY rather than ERR, because a connection closing frees a port and the same call then
        // works. Not measured, for the reason written at tcp_pcb_port_draw: the pool is far larger
        // than the tables that can take ports out of it.
        if (port == IDEMIP_TCP_PCB_PORT_ANY) // GCOVR_EXCL_BR_LINE
        {
            // GCOVR_EXCL_START
            io->status = IDEMIP_BUSY;
            return;
            // GCOVR_EXCL_STOP
        }
    }
    tcp_pcb_addr_set(t->local_ip, io->addr.bind.ip, n);
    t->local_port = port;
    t->local_zone = io->addr.bind.zone;
    t->pin = io->addr.bind.pin;
    io->port = port;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.9.1.1 (MUST-46): "A TCP implementation MUST reject as an error a local OPEN call for
// an invalid remote IP address (e.g., a broadcast or multicast address)". RFC 1122 sec 3.2.1.3 adds
// the unspecified address, case (a), which "MUST NOT be sent, except as a source address as part of an
// initialization procedure by which the host learns its own IP address". A directed broadcast is
// the network's own prefix with a host part of all ones, which is not derivable from the address
// alone, so it is not among these.
static embed_bool tcp_pcb_remote_invalid(embed_u8 ip_version, const embed_u8 *ip)
{
#if IDEMIP_ENABLE_IPV4
    if (ip_version == 4u)
    {
        // Explicit cast narrows the read to its width.
        IdemIpIp4AddrType type = idemip_ip4_addr_type(
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ip, .width = MMGR_ENDIAN_32));
        return (type == IDEMIP_IP4_TYPE_MULTICAST || type == IDEMIP_IP4_TYPE_BROADCAST ||
                type == IDEMIP_IP4_TYPE_UNSPECIFIED)
                   ? EMBED_TRUE
                   : EMBED_FALSE;
    }
#else
    (void)ip_version;
#endif
#if IDEMIP_ENABLE_IPV6
    // RFC 4291 sec 2.7: "Multicast addresses must not be used as source addresses in IPv6 packets or
    // appear in any Routing header", and sec 2.5.2 makes :: unusable as a destination.
    IdemIpIp6Type type = idemip_ip6_addr_type(ip);
    return (type == IDEMIP_IP6_TYPE_MULTICAST || type == IDEMIP_IP6_TYPE_UNSPECIFIED) ? EMBED_TRUE : EMBED_FALSE;
#else
    // A build without IPv6 has no address type to read here and nothing that opens a v6 connection,
    // so the arm is unreachable rather than permissive: an address this module cannot judge is
    // refused, not admitted.
    (void)ip;
    return EMBED_TRUE;
#endif
}

// The remote half of what RFC 9293 sec 3.3.1 lists in the TCB, "the local and remote IP addresses and
// port numbers". sec 3.10.1: "if
// active and the remote socket is unspecified, return 'error: remote socket unspecified'", so a
// remote port of zero is ERR. The pair completed here is what sec 3.4.1 calls a connection, "defined
// by a pair of sockets", so a pair another open TCB already holds is BUSY: closing that one frees it.
void idemip_tcp_pcb_connect(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->addr.connect.index >= IDEMIP_TCP_PCBS ||
        io->addr.connect.ip == EMBED_NULL)
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->addr.connect.index)->f;
    embed_u8 n = tcp_pcb_addr_bytes(t->ip_version);
    // Not measured on the width: idemip_tcp_pcb_open refuses a version this build has no address
    // width for, so a TCB in use carries one of the two. It is written because the width is what the
    // address compare and the address store below are handed, and a width of zero is neither.
    if (!t->in_use || n == 0u || t->state != IDEMIP_TCP_STATE_CLOSED) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    if (io->addr.connect.port == IDEMIP_TCP_PCB_PORT_ANY)
    {
        return;
    }
    if (tcp_pcb_remote_invalid(t->ip_version, io->addr.connect.ip))
    {
        return; // sec 3.9.1.1 MUST-46, "an invalid remote IP address"
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        const TcpPcbTcbFields *o = &TCP_PCB_TCB_AT(work, i)->f;
        if (!o->in_use || i == io->addr.connect.index || o->ip_version != t->ip_version)
        {
            continue;
        }
        if (o->local_port == t->local_port && o->remote_port == io->addr.connect.port &&
            tcp_pcb_addr_eq(o->local_ip, t->local_ip, n) && tcp_pcb_addr_eq(o->remote_ip, io->addr.connect.ip, n) &&
            TCP_PCB_SAME_LABEL(o->label, t->label))
        {
            io->status = IDEMIP_BUSY;
            return;
        }
    }
    tcp_pcb_addr_set(t->remote_ip, io->addr.connect.ip, n);
    t->remote_port = io->addr.connect.port;
    t->remote_zone = io->addr.connect.zone;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.3.1, reporting one TCB's four-tuple, Table 2 and Table 3 variables and sec 3.3.2
// state. The two addresses point into the entry, which is the caller's own borrow.
void idemip_tcp_pcb_load(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->vars, EMBED_SIZEOF(io->vars));
    mmgr_buf_zero(&io->ctl, EMBED_SIZEOF(io->ctl));
    mmgr_buf_zero(&io->info, EMBED_SIZEOF(io->info));
    io->state = IDEMIP_TCP_STATE_CLOSED;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->pcb_args.index >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    const TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->pcb_args.index)->f;
    if (!t->in_use)
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &io->vars, .src = &t->vars, .bytes = EMBED_SIZEOF(io->vars));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &io->ctl, .src = &t->ctl, .bytes = EMBED_SIZEOF(io->ctl));
    io->state = t->state;
    io->info.local_ip = t->local_ip;
    io->info.remote_ip = t->remote_ip;
    io->info.local_port = t->local_port;
    io->info.remote_port = t->remote_port;
    io->info.listener = t->listener;
    io->info.unsent = t->queue.unsent;
    io->info.unacked = t->queue.unacked;
    io->info.ooseq = t->queue.ooseq;
    io->info.local_zone = t->local_zone;
    io->info.remote_zone = t->remote_zone;
    io->info.pin = t->pin;
    io->info.tos = t->tos;
    io->info.ttl = t->ttl;
    io->info.ip_version = t->ip_version;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    io->info.route = &t->route;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
    io->info.label = t->label;
#endif
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.9.2.1: "An application MUST be able to specify a source route when it actively opens a TCP connection
// (MUST-51), and this MUST take precedence over a source route received in a datagram (MUST-52)." For a passive OPEN,
// "TCP implementations MUST save the return route and use it for all segments sent on this connection (MUST-53)", and a
// different route in a later segment "SHOULD override the earlier one (SHLD-24)".
void idemip_tcp_pcb_route(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *const io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
    const TcpPcbRouteArgs *const given = &io->route_args;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || given->index >= IDEMIP_TCP_PCBS || given->route == EMBED_NULL)
    {
        return;
    }
    TcpPcbTcbFields *const tcb = &TCP_PCB_TCB_AT(work, given->index)->f;
    if (!tcb->in_use || tcb->ip_version != (embed_u8)IDEMIP_IP4_VERSION || !ip4_source_route.valid(given->route))
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (!given->user && (!tcb->passive || tcb->route_user))
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &tcb->route, .src = given->route, .bytes = EMBED_SIZEOF(tcb->route));
    tcb->route_user = (embed_bool)(given->user && given->route->count != 0u);
#endif
}

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
// RFC 9293 sec 3.9.1.1 has "[, security/compartment]" in the OPEN call, and "The absence of a Diffserv field value or
// security/compartment specification in the OPEN call indicates the default values must be used."
void idemip_tcp_pcb_label(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *const io = TCP_PCB_IO(work);
    const TcpPcbLabelArgs *const given = &io->label_args;
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || given->index >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    TcpPcbTcbFields *const tcb = &TCP_PCB_TCB_AT(work, given->index)->f;
    if (!tcb->in_use || tcb->ip_version != (embed_u8)IDEMIP_IP4_VERSION || tcb->remote_port != 0u)
    {
        return;
    }
    tcb->label = given->label;
    io->status = IDEMIP_OK;
}
#endif

// RFC 9293 sec 3.3.1, writing one TCB's Table 2 and Table 3 variables and sec 3.3.2 state back. The
// state is the one place the eleven-state machine is written, so the transition is checked against
// tcp_pcb_transitions: a state sec 3.3.2 does not name, and a transition no section of RFC 9293
// permits out of the state the TCB is in, are both ERR, since the same call on the same TCB can
// never succeed later.
// The windows have 32 bits (RFC 9293 REC-1).
void idemip_tcp_pcb_store(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->pcb_args.index >= IDEMIP_TCP_PCBS ||
        io->state > IDEMIP_TCP_STATE_TIME_WAIT)
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->pcb_args.index)->f;
    if (!t->in_use || !tcp_pcb_transition_ok(t->state, io->state))
    {
        return;
    }
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &t->vars, .src = &io->vars, .bytes = EMBED_SIZEOF(t->vars));
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &t->ctl, .src = &io->ctl, .bytes = EMBED_SIZEOF(t->ctl));
    t->state = io->state;
    io->status = IDEMIP_OK;
}

// How many connections a listener is already holding in SYN-RECEIVED, which is what its backlog
// bounds. Counted over the table rather than tallied in the listener: a TCB names the listener its
// SYN arrived on and carries its own sec 3.3.2 state, so the number is a property of the table and
// not a running total some close path could fail to decrement. IDEMIP_TCP_PCBS TCBs is the whole
// scan, and the count cannot exceed it. @p except is left out so accepting one TCB twice counts the
// same as once. A TCB is counted only where its control flags hold each bit of @p flags, so 0 counts
// each one.
static embed_u8 tcp_pcb_syn_received_on(embed_u8 *work, embed_u16 listener, embed_u16 except, embed_u16 flags)
{
    embed_u8 n = 0u;
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        const TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, i)->f;
        if (i != except && t->in_use && t->listener == listener && t->state == IDEMIP_TCP_STATE_SYN_RECEIVED &&
            (t->ctl.flags & flags) == flags)
        {
            n = (embed_u8)(n + 1u);
        }
    }
    return n;
}

EMBED_STATIC_ASSERT(IDEMIP_TCP_PCBS <= 255u, "tcp_pcb_syn_received_on counts TCBs in a uint8_t");

// RFC 9293 sec 3.5 (MUST-11): "a TCP implementation MUST keep track of whether a connection has
// reached SYN-RECEIVED state as the result of a passive OPEN or an active OPEN". sec 3.10.7.2 creates
// the connection out of the LISTEN state, so the listener it came through is recorded here and read
// by sec 3.10.7.4's second and fourth checks, which return a passive connection to LISTEN.
// IDEMIP_TCP_PCB_NONE is the active OPEN; any other index must name a taken listener.
//
// This is also the one place a connection is bound to a passive OPEN, so it is where that OPEN's
// backlog is applied. A listener already holding its backlog in SYN-RECEIVED reports BUSY: the SYN
// gets no connection, and the caller returns the TCB rather than making one the listener never
// agreed to hold. Without it the field was written at listen and read nowhere, and one listener
// could take every one of the IDEMIP_TCP_PCBS connections the whole build has.
void idemip_tcp_pcb_accept(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->accept_args.index >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->accept_args.index)->f;
    if (!t->in_use)
    {
        return;
    }
    if (io->accept_args.listener != IDEMIP_TCP_PCB_NONE)
    {
        if (io->accept_args.listener >= IDEMIP_TCP_LISTEN_PCBS ||
            !TCP_PCB_LISTEN_AT(work, io->accept_args.listener)->f.in_use)
        {
            return;
        }
        const TcpPcbListenFields *l = &TCP_PCB_LISTEN_AT(work, io->accept_args.listener)->f;
        if (tcp_pcb_syn_received_on(work, io->accept_args.listener, io->accept_args.index, 0u) >= l->backlog)
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        t->pin = (l->pin != 0u) ? l->pin : t->pin;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SOURCE_ROUTE
        // A later accept can take the listener away, so the passive OPEN has a mark of its own.
        t->passive = EMBED_TRUE;
#endif
    }
    t->listener = io->accept_args.listener;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.3.2's passive OPEN, which "means that the process wants to accept incoming
// connection requests". sec 3.9.1.1: "Every passive OPEN call either creates a new connection record
// in LISTEN state, or it returns an error", so the listener is taken in LISTEN. A port of zero names
// no socket for a segment to arrive on and is ERR; a port another listener holds is BUSY, since an
// unlisten frees it, and a table with every listener taken is BUSY for the same reason.
void idemip_tcp_pcb_listen(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_TCP_PCB_NONE;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->listen_args.ip == EMBED_NULL)
    {
        return;
    }
    embed_u8 n = tcp_pcb_addr_bytes(io->listen_args.ip_version);
    // A backlog of zero holds no connection in SYN-RECEIVED, so it is a passive OPEN that can never
    // accept one. Refused here rather than taken and left useless, the way a port of
    // IDEMIP_TCP_PCB_PORT_ANY is: both name a listener that cannot do the one thing a listener does.
    // A receive window of zero is the same: each connection that the listener accepts takes no octet.
    if (n == 0u || io->listen_args.port == IDEMIP_TCP_PCB_PORT_ANY || io->listen_args.backlog == 0u ||
        io->listen_args.rcv_wnd == 0u)
    {
        return;
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        const TcpPcbListenFields *l = &TCP_PCB_LISTEN_AT(work, i)->f;
        if (l->in_use && l->local_port == io->listen_args.port && l->ip_version == io->listen_args.ip_version &&
            tcp_pcb_addr_eq(l->local_ip, io->listen_args.ip, n) && TCP_PCB_SAME_LABEL(l->label, io->listen_args.label))
        {
            io->status = IDEMIP_BUSY;
            return;
        }
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        TcpPcbListenFields *l = &TCP_PCB_LISTEN_AT(work, i)->f;
        if (l->in_use)
        {
            continue;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_LISTEN_AT(work, i)->raw, .val = 0,
                   .bytes = EMBED_SIZEOF(TcpPcbListenEntry));
        tcp_pcb_addr_set(l->local_ip, io->listen_args.ip, n);
        l->local_port = io->listen_args.port;
        l->local_zone = io->listen_args.zone;
        l->pin = io->listen_args.pin;
        l->backlog = io->listen_args.backlog;
        l->ip_version = io->listen_args.ip_version;
        l->rcv_wnd = io->listen_args.rcv_wnd;
        l->ecn = io->listen_args.ecn;
        l->refuse = io->listen_args.refuse;
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY
        l->label = io->listen_args.label;
#endif
#if IDEMIP_ENABLE_TCP_FASTOPEN
        l->fastopen = io->listen_args.fastopen;
#endif
        l->state = IDEMIP_TCP_STATE_LISTEN;
        l->in_use = EMBED_TRUE;
        io->index = i;
        io->status = IDEMIP_OK;
        return;
    }
    io->status = IDEMIP_BUSY; // every listener taken, and an unlisten frees one
}

// RFC 9293 sec 3.10.4's CLOSE from LISTEN, "Delete TCB, enter CLOSED state". A listener that is not
// taken is "error: connection does not exist", which no retry changes.
void idemip_tcp_pcb_unlisten(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->pcb_args.index >= IDEMIP_TCP_LISTEN_PCBS)
    {
        return;
    }
    const TcpPcbListenFields *l = &TCP_PCB_LISTEN_AT(work, io->pcb_args.index)->f;
    if (!l->in_use)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_LISTEN_AT(work, io->pcb_args.index)->raw, .val = 0,
               .bytes = EMBED_SIZEOF(TcpPcbListenEntry));
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.10.7, matching a segment to the TCB its four-tuple names. No TCB is sec 3.10.7.1's
// CLOSED case, "i.e., TCB does not exist", and is ERR: the same segment matches no better later.
void idemip_tcp_pcb_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_TCP_PCB_NONE;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->find_args.local_ip == EMBED_NULL ||
        io->find_args.remote_ip == EMBED_NULL)
    {
        return;
    }
    embed_u8 n = tcp_pcb_addr_bytes(io->find_args.ip_version);
    if (n == 0u)
    {
        return;
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_PCBS; i++)
    {
        if (tcp_pcb_tcb_matches(&TCP_PCB_TCB_AT(work, i)->f, &io->find_args, n))
        {
            io->index = i;
            io->status = IDEMIP_OK;
            return;
        }
    }
}

// RFC 7413 sec 4.2: PendingFastOpenRequests "tracks the number of TFO connections in SYN-RCVD state.
// If this variable goes over a preset system limit, the server MUST disable TFO for all new connection
// requests until PendingFastOpenRequests drops below the system limit." The count is a property of the
// table, as the backlog is. Thus no close path can fail to decrement it. A listener takes a Fast Open
// request while the count is below the limit, so the count never goes over it.
#if IDEMIP_ENABLE_TCP_FASTOPEN
static embed_bool tcp_pcb_fastopen_open_on(embed_u8 *work, embed_u16 listener, const TcpPcbListenFields *l)
{
    if (!l->fastopen)
    {
        return EMBED_FALSE;
    }
    const embed_u8 pending =
        tcp_pcb_syn_received_on(work, listener, IDEMIP_TCP_PCB_NONE, (embed_u16)IDEMIP_TCP_CTL_FASTOPEN);
    return (pending < (embed_u8)IDEMIP_TCP_FASTOPEN_PENDING_MAX) ? EMBED_TRUE : EMBED_FALSE;
}
#endif

// RFC 9293 sec 3.10.7.2, the LISTEN state's answer to an arriving segment. A listener bound to the
// segment's destination is matched before one left unspecified, which sec 3.9.1.1 says "will await an
// incoming connection request to any local IP address".
void idemip_tcp_pcb_find_listener(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_TCP_PCB_NONE;
    io->listener.wnd = 0u;
    io->listener.ecn = EMBED_FALSE;
    io->listener.refuse = 0u;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    io->listener.fastopen = EMBED_FALSE;
#endif
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->find_args.local_ip == EMBED_NULL)
    {
        return;
    }
    embed_u8 n = tcp_pcb_addr_bytes(io->find_args.ip_version);
    if (n == 0u)
    {
        return;
    }
    for (embed_u8 pass = 0u; pass < 2u; pass++)
    {
        embed_bool wildcard = (pass == 1u) ? EMBED_TRUE : EMBED_FALSE;
        for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_LISTEN_PCBS; i++)
        {
            const TcpPcbListenFields *l = &TCP_PCB_LISTEN_AT(work, i)->f;
            if (tcp_pcb_listener_matches(l, &io->find_args, n, wildcard))
            {
                io->index = i;
                io->listener.wnd = l->rcv_wnd;
                io->listener.ecn = l->ecn;
                io->listener.refuse = l->refuse;
#if IDEMIP_ENABLE_TCP_FASTOPEN
                io->listener.fastopen = tcp_pcb_fastopen_open_on(work, i, l);
#endif
                io->status = IDEMIP_OK;
                return;
            }
        }
    }
}

// The segment @p seg goes on the tail of the unsent queue of one TCB.
static void tcp_pcb_seg_append(embed_u8 *work, TcpPcbTcbFields *t, embed_u16 seg)
{
    if (t->queue.unsent >= (embed_u16)IDEMIP_TCP_SEGS)
    {
        t->queue.unsent = seg;
        return;
    }
    embed_u16 at = t->queue.unsent;
    // Not measured, for the reason written at tcp_pcb_seg_unlink.
    for (embed_u16 n = 0u; n < (embed_u16)IDEMIP_TCP_SEGS; n++) // GCOVR_EXCL_BR_LINE
    {
        TcpPcbSegFields *const tail = &TCP_PCB_SEG_AT(work, at)->f;
        if (tail->next >= (embed_u16)IDEMIP_TCP_SEGS)
        {
            tail->next = seg;
            return;
        }
        at = tail->next;
    }
}

// RFC 9293 sec 3.3.1's "pointers to the retransmit queue and to the current segment". The segment
// names the caller's octets rather than holding them, and goes on the tail of the TCB's unsent
// queue, so sec 3.10.7.4's "further processing is done in SEG.SEQ order" holds on a queue built in
// send order. A table with every segment queued is BUSY, since a seg_free returns one.
void idemip_tcp_pcb_seg_alloc(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_TCP_PCB_NONE;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->segment.args.pcb >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->segment.args.pcb)->f;
    if (!t->in_use)
    {
        return;
    }
    // RFC 9293 sec 3.3.1 Table 4 SEG.LEN counts data octets, and a segment with octets must name
    // them; a segment carrying only sec 3.1 control bits carries none.
    if ((io->segment.args.len != 0u) != (io->segment.args.data != EMBED_NULL))
    {
        return;
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_SEGS; i++)
    {
        TcpPcbSegFields *s = &TCP_PCB_SEG_AT(work, i)->f;
        if (s->in_use)
        {
            continue;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_SEG_AT(work, i)->raw, .val = 0,
                   .bytes = EMBED_SIZEOF(TcpPcbSegEntry));
        s->data = io->segment.args.data;
        s->seq = io->segment.args.seq;
        s->next = IDEMIP_TCP_PCB_NONE;
        s->pcb = io->segment.args.pcb;
        s->len = io->segment.args.len;
        s->flags = io->segment.args.flags;
        s->opts = io->segment.args.opts;
        s->in_use = EMBED_TRUE;
        tcp_pcb_seg_append(work, t, i);
        io->index = i;
        io->status = IDEMIP_OK;
        return;
    }
    io->status = IDEMIP_BUSY; // every segment queued, and a seg_free returns one
}

// RFC 9293 sec 3.3.1, reporting one queued segment's SEG.SEQ and SEG.LEN.
void idemip_tcp_pcb_seg_load(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->segment.info, EMBED_SIZEOF(io->segment.info));
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->segment.args.index >= IDEMIP_TCP_SEGS)
    {
        return;
    }
    const TcpPcbSegFields *s = &TCP_PCB_SEG_AT(work, io->segment.args.index)->f;
    if (!s->in_use)
    {
        return;
    }
    io->segment.info.data = s->data;
    io->segment.info.seq = s->seq;
    io->segment.info.next = s->next;
    io->segment.info.pcb = s->pcb;
    io->segment.info.len = s->len;
    io->segment.info.flags = s->flags;
    io->segment.info.opts = s->opts;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.3.1's "pointers to the retransmit queue", which sec 3.10.7.4 fifth removes a segment
// from once it is "entirely acknowledged". The segment leaves the head of the unsent queue and goes
// on the tail of that queue, so both stay in the sec 3.10.7.4 SEG.SEQ order they were built in. A
// segment that is not that head is a broken link rather than a busy resource, so it is ERR.
void idemip_tcp_pcb_seg_sent(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->segment.args.index >= IDEMIP_TCP_SEGS)
    {
        return;
    }
    TcpPcbSegFields *s = &TCP_PCB_SEG_AT(work, io->segment.args.index)->f;
    // Not measured on the index: seg_alloc is the only writer of the field and it takes the TCB from
    // an operand it held against IDEMIP_TCP_PCBS first. It is written because the field is read out
    // of the record and used to reach a TCB, and an index is not a statement that one is there.
    if (!s->in_use || s->pcb >= (embed_u16)IDEMIP_TCP_PCBS) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, s->pcb)->f;
    if (t->queue.unsent != io->segment.args.index)
    {
        return;
    }
    t->queue.unsent = s->next;
    s->next = IDEMIP_TCP_PCB_NONE;
    if (t->queue.unacked >= (embed_u16)IDEMIP_TCP_SEGS)
    {
        t->queue.unacked = io->segment.args.index;
        io->status = IDEMIP_OK;
        return;
    }
    embed_u16 at = t->queue.unacked;
    // Not measured, for the reason written at tcp_pcb_seg_unlink.
    for (embed_u16 n = 0u; n < (embed_u16)IDEMIP_TCP_SEGS; n++) // GCOVR_EXCL_BR_LINE
    {
        TcpPcbSegFields *tail = &TCP_PCB_SEG_AT(work, at)->f;
        if (tail->next >= (embed_u16)IDEMIP_TCP_SEGS)
        {
            tail->next = io->segment.args.index;
            io->status = IDEMIP_OK;
            return;
        }
        at = tail->next;
    }
}

// RFC 9293 sec 3.4 case (b), "all sequence numbers occupied by a segment have been acknowledged
// (e.g., to remove the segment from a retransmission queue)". A segment not on the queue its own pcb
// field names is a broken link rather than a busy resource, so it is ERR.
void idemip_tcp_pcb_seg_free(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->segment.args.index >= IDEMIP_TCP_SEGS)
    {
        return;
    }
    const TcpPcbSegFields *s = &TCP_PCB_SEG_AT(work, io->segment.args.index)->f;
    // Not measured on the index: seg_alloc is the only writer of the field and it takes the TCB from
    // an operand it held against IDEMIP_TCP_PCBS first. It is written because the field is read out
    // of the record and used to reach a TCB, and an index is not a statement that one is there.
    if (!s->in_use || s->pcb >= (embed_u16)IDEMIP_TCP_PCBS) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    // Not measured, for the reason written at tcp_pcb_seg_unlink: a segment in use and naming a TCB
    // is on one of that TCB's two queues. The test is here because the walk reports whether it found
    // the segment, and a free that did not take it off a queue must not zero the entry.
    if (!tcp_pcb_seg_unlink(work, s->pcb, io->segment.args.index)) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_SEG_AT(work, io->segment.args.index)->raw, .val = 0,
               .bytes = EMBED_SIZEOF(TcpPcbSegEntry));
    io->status = IDEMIP_OK;
}

// Whether the block in the results has an octet of @p left up to @p right.
static embed_bool tcp_pcb_block_meets(const TcpPcbIo *io, embed_u32 left, embed_u32 right)
{
    // Explicit casts read a distance in the sequence space as signed.
    return (embed_bool)((embed_i32)(right - io->held.block_left) > 0 && (embed_i32)(io->held.block_right - left) > 0);
}

// RFC 2018 sec 4: a SACK block is "the contiguous block of data containing the segment which triggered this ACK". The
// queue is in sequence order, so one walk finds the first run with an octet of @p left up to @p right. With no such
// run, the last one is in the results.
static void tcp_pcb_oos_block(embed_u8 *work, embed_u16 first, embed_u32 left, embed_u32 right)
{
    TcpPcbIo *const io = TCP_PCB_IO(work);
    embed_u16 cur = first;
    io->held.block_left = TCP_PCB_OOS_AT(work, first)->f.seq;
    io->held.block_right = io->held.block_left;
    while (cur != IDEMIP_TCP_PCB_NONE)
    {
        const TcpPcbOosFields *const o = &TCP_PCB_OOS_AT(work, cur)->f;
        const embed_u32 end = o->seq + (embed_u32)o->len;
        // Explicit casts read a distance in the sequence space as signed.
        if ((embed_i32)(o->seq - io->held.block_right) > 0)
        {
            if (tcp_pcb_block_meets(io, left, right))
            {
                return;
            }
            io->held.block_left = o->seq;
            io->held.block_right = end;
        }
        else if ((embed_i32)(end - io->held.block_right) > 0)
        {
            io->held.block_right = end;
        }
        cur = o->next;
    }
}

void idemip_tcp_pcb_oos_overlap(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *const io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_DSACK
    io->held.dup_left = 0u;
    io->held.dup_right = 0u;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->held.args.pcb >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    const TcpPcbTcbFields *const t = &TCP_PCB_TCB_AT(work, io->held.args.pcb)->f;
    if (!t->in_use)
    {
        return;
    }
    io->status = IDEMIP_OK;
    if (t->queue.ooseq == IDEMIP_TCP_PCB_NONE)
    {
        return;
    }
    const embed_u32 left = io->held.args.seq;
    const embed_u32 right = left + (embed_u32)io->held.args.len;
    tcp_pcb_oos_block(work, t->queue.ooseq, left, right);
    if (tcp_pcb_block_meets(io, left, right))
    {
        // Explicit casts read a distance in the sequence space as signed.
        io->held.dup_left = ((embed_i32)(io->held.block_left - left) > 0) ? io->held.block_left : left;
        io->held.dup_right = ((embed_i32)(right - io->held.block_right) > 0) ? io->held.block_right : right;
    }
#endif
}

// The held segment of one TCB that comes just ahead of @p seq in the order from RCV.NXT, or IDEMIP_TCP_PCB_NONE where
// the queue has none.
static embed_u16 tcp_pcb_oos_before(embed_u8 *work, const TcpPcbTcbFields *t, embed_u32 seq)
{
    embed_u16 before = IDEMIP_TCP_PCB_NONE;
    embed_u16 at = t->queue.ooseq;
    // Not measured, for the reason written at tcp_pcb_seg_unlink.
    for (embed_u16 n = 0u; n < (embed_u16)TCP_PCB_OOSEQ_ENTRIES; n++) // GCOVR_EXCL_BR_LINE
    {
        if (at >= (embed_u16)TCP_PCB_OOSEQ_ENTRIES)
        {
            return before;
        }
        const TcpPcbOosFields *const held = &TCP_PCB_OOS_AT(work, at)->f;
        if (tcp_pcb_seq_from(seq, t->vars.rcv_nxt) < tcp_pcb_seq_from(held->seq, t->vars.rcv_nxt))
        {
            return before;
        }
        before = at;
        at = held->next;
    }
    return before; // GCOVR_EXCL_LINE
}

// RFC 9293 sec 3.10.7.4, where "Segments are processed in sequence. Initial tests on arrival are used
// to discard old duplicates, but further processing is done in SEG.SEQ order." The queue is kept in
// that order, measured from RCV.NXT, which sec 3.3.1 Figure 4 calls "the left or lower edge of the
// receive window", so the whole 2^32 space orders without a wrap ambiguity. A TCB already holding
// IDEMIP_TCP_OOSEQ_SEGS is BUSY, since delivery or an oos_free frees one; so is a full table.
void idemip_tcp_pcb_oos_alloc(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_TCP_PCB_NONE;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->held.args.pcb >= IDEMIP_TCP_PCBS)
    {
        return;
    }
    TcpPcbTcbFields *t = &TCP_PCB_TCB_AT(work, io->held.args.pcb)->f;
    if (!t->in_use || io->held.args.len == 0u)
    {
        return;
    }
    embed_u16 held = 0u;
    embed_u16 at = t->queue.ooseq;
    // Not measured, for the reason written at tcp_pcb_seg_unlink.
    for (embed_u16 n = 0u; n < (embed_u16)TCP_PCB_OOSEQ_ENTRIES; n++) // GCOVR_EXCL_BR_LINE
    {
        if (at >= (embed_u16)TCP_PCB_OOSEQ_ENTRIES)
        {
            break;
        }
        held++;
        at = TCP_PCB_OOS_AT(work, at)->f.next;
    }
    if (held >= (embed_u16)IDEMIP_TCP_OOSEQ_SEGS)
    {
        io->status = IDEMIP_BUSY; // this TCB's hold is full, and delivery or an oos_free frees one
        return;
    }
    // Not measured where the table runs out: TCP_PCB_OOSEQ_ENTRIES is IDEMIP_TCP_PCBS holds of
    // IDEMIP_TCP_OOSEQ_SEGS, every TCB is held to its own share by the count above, and a hold is
    // freed with the TCB it belongs to - so a call that got past that count has an entry waiting.
    // The walk is written because the entry it takes must be one nobody else is on.
    for (embed_u16 i = 0u; i < (embed_u16)TCP_PCB_OOSEQ_ENTRIES; i++) // GCOVR_EXCL_BR_LINE
    {
        TcpPcbOosFields *o = &TCP_PCB_OOS_AT(work, i)->f;
        if (o->in_use)
        {
            continue;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_OOS_AT(work, i)->raw, .val = 0,
                   .bytes = EMBED_SIZEOF(TcpPcbOosEntry));
        o->seq = io->held.args.seq;
        o->next = IDEMIP_TCP_PCB_NONE;
        o->pcb = io->held.args.pcb;
        o->desc = io->held.args.desc;
        o->offset = io->held.args.offset;
        o->len = io->held.args.len;
        o->in_use = EMBED_TRUE;
        const embed_u16 before = tcp_pcb_oos_before(work, t, o->seq);
        embed_u16 *const link =
            (before >= (embed_u16)TCP_PCB_OOSEQ_ENTRIES) ? &t->queue.ooseq : &TCP_PCB_OOS_AT(work, before)->f.next;
        o->next = *link;
        *link = i;
        tcp_pcb_oos_block(work, t->queue.ooseq, o->seq, o->seq + (embed_u32)o->len);
        io->index = i;
        io->status = IDEMIP_OK;
        return;
    }
    // Unreachable while the table is sized as it is, and it is sized this way on purpose:
    // TCP_PCB_OOSEQ_ENTRIES is IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS, so for this search to come up
    // empty every TCB would have to be holding its own maximum - and then the calling TCB is one of
    // them and returned at the held >= IDEMIP_TCP_OOSEQ_SEGS check above. The per-TCB bound always
    // binds first. The arm stays because the search is written to be able to fail and a reader should
    // see what it would report; it is not measured, because no frame can produce it.
    io->status = IDEMIP_BUSY; // GCOVR_EXCL_LINE
}

// RFC 9293 sec 3.10.7.4, reporting one held segment's SEG.SEQ and SEG.LEN.
void idemip_tcp_pcb_oos_load(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->held.info, EMBED_SIZEOF(io->held.info));
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->held.args.index >= TCP_PCB_OOSEQ_ENTRIES)
    {
        return;
    }
    const TcpPcbOosFields *o = &TCP_PCB_OOS_AT(work, io->held.args.index)->f;
    if (!o->in_use)
    {
        return;
    }
    io->held.info.seq = o->seq;
    io->held.info.next = o->next;
    io->held.info.pcb = o->pcb;
    io->held.info.desc = o->desc;
    io->held.info.offset = o->offset;
    io->held.info.len = o->len;
    io->status = IDEMIP_OK;
}

// RFC 9293 sec 3.10.7.4, releasing a held segment once RCV.NXT has passed it. The entry names the
// receive descriptor rather than the octets, so the caller that pinned it through netif/dma.h drops
// the pin once this reports OK.
void idemip_tcp_pcb_oos_free(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->held.args.index >= TCP_PCB_OOSEQ_ENTRIES)
    {
        return;
    }
    const TcpPcbOosFields *o = &TCP_PCB_OOS_AT(work, io->held.args.index)->f;
    // Not measured on the index, for the reason written at idemip_tcp_pcb_seg_load.
    if (!o->in_use || o->pcb >= (embed_u16)IDEMIP_TCP_PCBS) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    // Not measured, for the same reason, over tcp_pcb_oos_unlink.
    if (!tcp_pcb_oos_unlink(work, o->pcb, io->held.args.index)) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_OOS_AT(work, io->held.args.index)->raw, .val = 0,
               .bytes = EMBED_SIZEOF(TcpPcbOosEntry));
    io->status = IDEMIP_OK;
}

// --- RFC 7413 sec 4.1.3, the client cookie cache -------------------------------

#if IDEMIP_ENABLE_TCP_FASTOPEN

// The width of the address pair of a cache call, or 0 where the table cannot take the call.
static embed_u8 tcp_pcb_fastopen_ready(embed_u8 *work)
{
    const TcpPcbIo *io = TCP_PCB_IO(work);
    if (TCP_PCB_CTX(work)->ready != TCP_PCB_READY || io->cookie.args.local_ip == EMBED_NULL ||
        io->cookie.args.remote_ip == EMBED_NULL)
    {
        return 0u;
    }
    return tcp_pcb_addr_bytes(io->cookie.args.ip_version);
}

// The entry that holds the cookie of the address pair, or with @p off the negative response of the
// path. IDEMIP_TCP_PCB_NONE where the cache holds none.
static embed_u16 tcp_pcb_fastopen_find(embed_u8 *work, embed_u8 n, embed_bool off)
{
    const TcpPcbFastOpenArgs *a = &TCP_PCB_IO(work)->cookie.args;
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_FASTOPEN_ENTRIES; i++)
    {
        const TcpPcbFastOpenFields *e = &TCP_PCB_FASTOPEN_AT(work, i)->f;
        if (e->in_use && e->off == off && e->ip_version == a->ip_version &&
            (!off || e->remote_port == a->remote_port) && tcp_pcb_addr_eq(e->local_ip, a->local_ip, n) &&
            tcp_pcb_addr_eq(e->remote_ip, a->remote_ip, n))
        {
            return i;
        }
    }
    return IDEMIP_TCP_PCB_NONE;
}

// The entry that a write takes: the one that holds the path already, then a free one, then the oldest,
// which a full cache gives up.
static embed_u16 tcp_pcb_fastopen_slot(embed_u8 *work, embed_u8 n, embed_bool off)
{
    const embed_u16 held = tcp_pcb_fastopen_find(work, n, off);
    if (held != IDEMIP_TCP_PCB_NONE)
    {
        return held;
    }
    const embed_u32 now_ms = TCP_PCB_IO(work)->cookie.args.now_ms;
    embed_u16 oldest = 0u;
    embed_u32 oldest_age = 0u;
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_TCP_FASTOPEN_ENTRIES; i++)
    {
        const TcpPcbFastOpenFields *e = &TCP_PCB_FASTOPEN_AT(work, i)->f;
        if (!e->in_use)
        {
            return i;
        }
        const embed_u32 age = now_ms - e->since_ms;
        if (age > oldest_age)
        {
            oldest = i;
            oldest_age = age;
        }
    }
    return oldest;
}

// Write the path of the operands into entry @p i, with the millisecond of the write.
static TcpPcbFastOpenFields *tcp_pcb_fastopen_write(embed_u8 *work, embed_u16 i, embed_u8 n, embed_bool off)
{
    const TcpPcbFastOpenArgs *a = &TCP_PCB_IO(work)->cookie.args;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_FASTOPEN_AT(work, i)->raw, .val = 0,
               .bytes = EMBED_SIZEOF(TcpPcbFastOpenEntry));
    TcpPcbFastOpenFields *e = &TCP_PCB_FASTOPEN_AT(work, i)->f;
    tcp_pcb_addr_set(e->local_ip, a->local_ip, n);
    tcp_pcb_addr_set(e->remote_ip, a->remote_ip, n);
    e->ip_version = a->ip_version;
    e->since_ms = a->now_ms;
    e->off = off;
    e->in_use = EMBED_TRUE;
    return e;
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN

// RFC 7413 sec 4.1.3: "The client MUST cache cookies from servers for later Fast Open connections",
// and "we recommend that the client also cache the Maximum Segment Size (MSS) advertised by the
// server". sec 4.1.1 gives the Cookie as "0, or 4 to 16 bytes", with a Length that "MUST be even". A
// put keeps a cookie, so a length of 0 is ERR too.
void idemip_tcp_pcb_fastopen_put(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    const embed_u8 n = tcp_pcb_fastopen_ready(work);
    const embed_u8 len = io->cookie.args.cookie_len;
    if (n == 0u || len < (embed_u8)IDEMIP_TCP_FASTOPEN_COOKIE_MIN || len > (embed_u8)IDEMIP_TCP_FASTOPEN_COOKIE_MAX ||
        (len & 1u) != 0u)
    {
        return;
    }
    TcpPcbFastOpenFields *e = tcp_pcb_fastopen_write(work, tcp_pcb_fastopen_slot(work, n, EMBED_FALSE), n, EMBED_FALSE);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = e->cookie, .at = io->cookie.args.cookie, .size = (embed_word)len);
    e->cookie_len = len;
    e->mss = io->cookie.args.mss;
    io->status = IDEMIP_OK;
#endif
}

// RFC 7413 sec 4.1.3.1: "The client MUST cache negative responses from the server in order to avoid
// potential connection failures." A remote port of IDEMIP_TCP_PCB_PORT_ANY names no path, and is ERR.
void idemip_tcp_pcb_fastopen_off(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    const embed_u8 n = tcp_pcb_fastopen_ready(work);
    if (n == 0u || io->cookie.args.remote_port == IDEMIP_TCP_PCB_PORT_ANY)
    {
        return;
    }
    TcpPcbFastOpenFields *e = tcp_pcb_fastopen_write(work, tcp_pcb_fastopen_slot(work, n, EMBED_TRUE), n, EMBED_TRUE);
    e->remote_port = io->cookie.args.remote_port;
    io->status = IDEMIP_OK;
#endif
}

// RFC 7413 sec 4.2.1: "Any client attempting TFO MUST first request a cookie from the server", and sec
// 4.2.2: "To open a TFO connection, the client MUST have obtained a cookie from the server". A negative
// response older than IDEMIP_TCP_FASTOPEN_OFF_MS no longer stops the path. Its entry goes, so the wrap
// of the clock cannot bring it back.
void idemip_tcp_pcb_fastopen_get(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    TcpPcbIo *io = TCP_PCB_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_TCP_FASTOPEN
    mmgr_buf_zero(&io->cookie.info, EMBED_SIZEOF(io->cookie.info));
    const embed_u8 n = tcp_pcb_fastopen_ready(work);
    if (n == 0u)
    {
        return;
    }
    const embed_u16 off = tcp_pcb_fastopen_find(work, n, EMBED_TRUE);
    if (off != IDEMIP_TCP_PCB_NONE)
    {
        if (io->cookie.args.now_ms - TCP_PCB_FASTOPEN_AT(work, off)->f.since_ms < (embed_u32)IDEMIP_TCP_FASTOPEN_OFF_MS)
        {
            io->cookie.info.off = EMBED_TRUE;
        }
        else
        {
            EMBED_CALL(memor.set, MemoriaCfg, .dst = TCP_PCB_FASTOPEN_AT(work, off)->raw, .val = 0,
                       .bytes = EMBED_SIZEOF(TcpPcbFastOpenEntry));
        }
    }
    const embed_u16 held = tcp_pcb_fastopen_find(work, n, EMBED_FALSE);
    if (held != IDEMIP_TCP_PCB_NONE)
    {
        const TcpPcbFastOpenFields *e = &TCP_PCB_FASTOPEN_AT(work, held)->f;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = io->cookie.info.cookie, .at = e->cookie,
                   .size = (embed_word)e->cookie_len);
        io->cookie.info.cookie_len = e->cookie_len;
        io->cookie.info.mss = e->mss;
    }
    io->status = IDEMIP_OK;
#endif
}

EMBED_END_DECLS
