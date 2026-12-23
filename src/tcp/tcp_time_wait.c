// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_time_wait.c
 * @brief The rules of RFC 6191 sec 2 for a SYN to a connection in TIME-WAIT, and the ISS of RFC 9293 sec 3.6.1.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/tcp/tcp_time_wait.h"

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE

EMBED_BEGIN_DECLS

// The low bits of the generated ISN that a raised ISS keeps, so that the peer of the old connection alone cannot tell
// the ISS from the old SND.NXT.
#define TCP_TIME_WAIT_ISN_MASK 0xFFFFu

// Whether @p left is past @p right in a modular 32-bit space, the rule of RFC 9293 sec 3.4 for sequence numbers and of
// RFC 7323 sec 5.2 for timestamps.
static embed_bool tcp_time_wait_past(uint32_t left, uint32_t right)
{
    const uint32_t ahead = left - right;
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

uint32_t idemip_tcp_time_wait_iss(const TcpTimeWaitArgs *args)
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

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_TIME_WAIT_REUSE
