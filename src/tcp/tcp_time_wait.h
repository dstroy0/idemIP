// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_time_wait.h
 * @brief Whether a SYN opens a connection again from TIME-WAIT (RFC 6191, RFC 9293 sec 3.6.1).
 *
 * RFC 9293 sec 3.6.1 has a connection stay in TIME-WAIT for two segment lifetimes, and it can take a new SYN of the
 * peer before that (MAY-2). RFC 6191 sec 2 tells a new SYN from an old duplicate by its timestamp and its sequence
 * number (SHLD-4).
 *
 * Dispatch calls this table for a SYN to a connection in TIME-WAIT that a listener also matches. A caller with its own
 * demux can call it too.
 *
 * The RFCs contradict each other about a SYN that opens nothing. RFC 6191 sec 2 says "silently drop the incoming SYN
 * segment", under a SHOULD. RFC 9293 sec 3.10.7.4 fourth cites RFC 6191 for the new connection alone. For all other
 * cases it takes the rule of RFC 5961 sec 4.2: "irrespective of the sequence number, TCP endpoints MUST send" a
 * challenge ACK. No erratum of RFC 6191 settles this.
 *
 * idemIP obeys RFC 9293: it is the later document, it is STD 7, and its rule is a MUST. Thus a false result here means
 * a challenge ACK and not silence. The two RFCs agree that the old connection stays in TIME-WAIT.
 *
 * Reads the operands and returns a result. Holds nothing.
 */

#ifndef IDEMIP_TCP_TIME_WAIT_H
#define IDEMIP_TCP_TIME_WAIT_H

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

EMBED_BEGIN_DECLS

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
    uint32_t seq;
    uint32_t tsval;
    uint32_t rcv_nxt;
    uint32_t ts_recent;
    uint32_t snd_nxt;
    uint32_t isn;
    embed_bool ts_old;
    embed_bool ts_new;
} TcpTimeWaitArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    embed_bool (*reopens)(const TcpTimeWaitArgs *args);
    uint32_t (*iss)(const TcpTimeWaitArgs *args);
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
uint32_t idemip_tcp_time_wait_iss(const TcpTimeWaitArgs *args);

EMBED_TABLE_STORAGE TcpTimeWaitNs tcp_time_wait EMBED_UNUSED = {
    .reopens = idemip_tcp_time_wait_reopens,
    .iss = idemip_tcp_time_wait_iss,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

#endif // IDEMIP_TCP_TIME_WAIT_H
