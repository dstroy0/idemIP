// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_icmp.c
 * @brief The classes of ICMP errors of RFC 9293 sec 3.9.2.2, and the tests of RFC 5927 and RFC 5925 sec 7.8.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/tcp/tcp_icmp.h"

#include "src/icmp/icmp.h"
#include "src/icmp/icmp_defines.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP

EMBED_BEGIN_DECLS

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
static TcpIcmpClass tcp_icmp_class4(uint8_t type, uint8_t code)
{
    if (type != (uint8_t)IDEMIP_ICMP_DEST_UNREACHABLE)
    {
        return TCP_ICMP_SOFT_ERROR;
    }
    if (code == (uint8_t)IDEMIP_ICMP_DU_FRAG_NEEDED)
    {
        return TCP_ICMP_SIZE_ERROR;
    }
    return (code == (uint8_t)IDEMIP_ICMP_DU_PROTOCOL || code == (uint8_t)IDEMIP_ICMP_DU_PORT) ? TCP_ICMP_HARD_ERROR
                                                                                              : TCP_ICMP_SOFT_ERROR;
}

#endif // IDEMIP_ENABLE_IPV4

#if IDEMIP_ENABLE_IPV6

// RFC 5927 sec 5.2 has codes 1 and 4 of Type 1 as the hard errors of ICMPv6. RFC 4443 sec 3.1: "Codes 5 and 6 are more
// informative subsets of code 1", so the two are hard with it.
static TcpIcmpClass tcp_icmp_class6(uint8_t type, uint8_t code)
{
    if (type == (uint8_t)IDEMIP_ICMP6_PACKET_TOO_BIG)
    {
        return TCP_ICMP_SIZE_ERROR;
    }
    if (type != (uint8_t)IDEMIP_ICMP6_DEST_UNREACHABLE)
    {
        return TCP_ICMP_SOFT_ERROR;
    }
    return (code == (uint8_t)IDEMIP_ICMP6_DU_PROHIBITED || code == (uint8_t)IDEMIP_ICMP6_DU_PORT_UNREACH ||
            code == (uint8_t)IDEMIP_ICMP6_DU_SRC_POLICY || code == (uint8_t)IDEMIP_ICMP6_DU_REJECT_ROUTE)
               ? TCP_ICMP_HARD_ERROR
               : TCP_ICMP_SOFT_ERROR;
}

#endif // IDEMIP_ENABLE_IPV6

// A version that the build leaves out has no connection, so its answer stops nothing.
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

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ICMP
