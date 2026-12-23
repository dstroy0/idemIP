// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_icmp.h
 * @brief What one ICMP error does to the TCP connection that it names (RFC 9293 sec 3.9.2.2, RFC 5927).
 *
 * RFC 9293 sec 3.9.2.2 has a TCP act on an ICMP error, "directing it to the connection that created the error
 * (MUST-54)". No ICMP message has a proof of its sender, so RFC 5927 sec 4.1 tests the quoted sequence number first.
 * An error that names no octet in flight does nothing.
 *
 * Dispatch finds the connection from the quote and calls this table. A caller with its own demux can call it too.
 *
 * Reads the operands and returns a result. Holds nothing.
 */

#ifndef IDEMIP_TCP_ICMP_H
#define IDEMIP_TCP_ICMP_H

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP

#include "src/tcp/tcp_pcb.h"

EMBED_BEGIN_DECLS

/** @brief Octets of a TCP header that a quote must have: the ports and the Sequence Number, the 64 bits of RFC 792. */
#define IDEMIP_TCP_ICMP_QUOTE_MIN 8u

/** @brief What an ICMP error does to a connection. */
typedef enum
{
    IDEMIP_TCP_ICMP_NONE = 0, ///< the message names no connection of this host
    IDEMIP_TCP_ICMP_STALE,    ///< the quoted sequence number is not in flight, so nothing happens (RFC 5927 sec 4.1)
    IDEMIP_TCP_ICMP_IGNORED,  ///< RFC 5925 sec 7.8 has a connection with TCP-AO ignore it. A log can have it
    IDEMIP_TCP_ICMP_SOFT,     ///< tell the application (RFC 9293 MUST-47). The connection goes on (MUST-56, SHLD-25)
    IDEMIP_TCP_ICMP_TOO_BIG,  ///< a smaller path MTU, for Pmtu4 or Pmtu6. The connection goes on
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
    uint32_t seq;
    uint32_t snd_una;
    uint32_t snd_nxt;
    IdemIpTcpState state;
    uint8_t ip_version;
    uint8_t type;
    uint8_t code;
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

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP

#endif // IDEMIP_TCP_ICMP_H
