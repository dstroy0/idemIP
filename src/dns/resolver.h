// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file resolver.h
 * @brief The stub resolver of a node, run from the receive path and from the tick.
 *
 * src/dns/dns.h has the questions, the cache and the messages. This unit gives it the servers, a port and an ID for
 * each question, and the way in and out. The servers come from a person, from DHCP and from the routers, and RFC 8106
 * sec 5.3.1 has those of DHCP in front of those of the routers.
 *
 * An application calls resolve until the answer is there. It does nothing else. An answer that a datagram has no room
 * for comes over TCP (RFC 7766), on a connection that this unit opens, reads and closes.
 */

#ifndef IDEMIP_RESOLVER_H
#define IDEMIP_RESOLVER_H

#include "src/dns/dns.h"

#if IDEMIP_RUNS_RESOLVER

EMBED_BEGIN_DECLS

/** @brief Where a server comes from. The order is the one of the questions. */
EMBED_ENUM_BYTE(IdemIpResolverSource,
                IDEMIP_RESOLVER_FIXED = 0, ///< a person gave it
                IDEMIP_RESOLVER_DHCP,      ///< a lease of DHCPv4 or a Reply of DHCPv6
                IDEMIP_RESOLVER_ROUTER,    ///< the RDNSS option of a Router Advertisement (RFC 8106)
);

/**
 * @brief What bind takes. Each borrow is one that its own clear has run on.
 *
 * @var ResolverBindArgs::dns     the questions and the cache, a cleared IDEMIP_DNS_BORROW. This unit binds it
 * @var ResolverBindArgs::output  the send path
 * @var ResolverBindArgs::udp_pcb the UDP bindings, or null. A question never has the port of one
 * @var ResolverBindArgs::tcp_out the send unit of TCP, or null, and a truncated answer is then no answer
 * @var ResolverBindArgs::tcp_pcb its TCBs. A connection has one until it is in CLOSED again
 * @var ResolverBindArgs::retries tries at each server before the question fails, 1 to IDEMIP_DNS_TRIES_MAX
 */
typedef struct
{
    embed_u8 *dns;
    embed_u8 *output;
    embed_u8 *udp_pcb;
#if IDEMIP_ENABLE_TCP
    embed_u8 *tcp_out;
    embed_u8 *tcp_pcb;
#endif
    embed_u8 retries;
} ResolverBindArgs;

/**
 * @brief What learn takes: each server that one source has on one interface now. They take the place of those before.
 *
 * @var ResolverLearnArgs::addrs  the addresses, one after the other: 16 octets each with @c ipv6, and 4 without
 * @var ResolverLearnArgs::count  how many, or 0 for none
 * @var ResolverLearnArgs::netif  the interface
 * @var ResolverLearnArgs::source where they come from
 * @var ResolverLearnArgs::ipv6   the family. The two families of one source are two sets
 */
typedef struct
{
    const embed_u8 *addrs;
    embed_u8 count;
    embed_u8 netif;
    IdemIpResolverSource source;
    embed_bool ipv6;
} ResolverLearnArgs;

/**
 * @brief What resolve takes.
 *
 * @var ResolverNameArgs::name   the name, NUL terminated, under IDEMIP_DNS_NAME_MAX octets
 * @var ResolverNameArgs::type   IDEMIP_DNS_TYPE_A or IDEMIP_DNS_TYPE_AAAA
 * @var ResolverNameArgs::now_ms the millisecond clock
 * @var ResolverNameArgs::rand   a random word. RFC 5452 sec 9.2 has the ID and the port unpredictable
 * @var ResolverNameArgs::fresh  an address in the cache is no answer, and a question goes out (@ref
 * DnsLookupArgs::fresh)
 * @var ResolverNameArgs::as_given the addresses keep the order of the server, and not that of @ref OutputNs::rank
 */
typedef struct
{
    const char *name;
    embed_u16 type;
    embed_bool fresh;
    embed_bool as_given;
    embed_u32 now_ms;
    embed_u32 rand;
} ResolverNameArgs;

#if IDEMIP_ENABLE_DNS_PTR
/**
 * @brief What reverse takes: the address whose host name the caller wants.
 *
 * @var ResolverReverseArgs::addr   16 octets with @c ipv6, and 4 without
 * @var ResolverReverseArgs::now_ms the millisecond clock
 * @var ResolverReverseArgs::rand   a random word
 * @var ResolverReverseArgs::ipv6   the family of the address
 */
typedef struct
{
    const embed_u8 *addr;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_bool ipv6;
} ResolverReverseArgs;
#endif

/**
 * @brief What udp_in takes: one UDP datagram whose Length and Checksum are good.
 *
 * @var ResolverUdpArgs::udp    the datagram, from its header
 * @var ResolverUdpArgs::src    its source address, 4 octets or 16
 * @var ResolverUdpArgs::dst    its destination address
 * @var ResolverUdpArgs::now_ms the millisecond clock
 * @var ResolverUdpArgs::ipv6   the family of the two addresses
 */
typedef struct
{
    const embed_u8 *udp;
    const embed_u8 *src;
    const embed_u8 *dst;
    embed_u32 now_ms;
    embed_bool ipv6;
} ResolverUdpArgs;

/**
 * @brief What owns and tcp_in take.
 *
 * @var ResolverTcpArgs::data   tcp_in: the next octets of the stream
 * @var ResolverTcpArgs::now_ms the millisecond clock
 * @var ResolverTcpArgs::pcb    the TCB
 * @var ResolverTcpArgs::len    the octets of @c data
 */
typedef struct
{
    const embed_u8 *data;
    embed_u32 now_ms;
    embed_u16 pcb;
    embed_u16 len;
} ResolverTcpArgs;

/** @brief What a tick and a wait take. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
    embed_u32 rand;   ///< a random word
} ResolverTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var ResolverIo::until_ms what wait reports
 * @var ResolverIo::ttl_s    the TTL of the answer
 * @var ResolverIo::addr     the first address of the answer: 16 octets with @c ipv6, and 4 without
 * @var ResolverIo::addrs    each address of the answer, IDEMIP_DNS_ADDR_LEN octets apart, or null. They have the order
 *                           of @ref OutputNs::rank or of the server, and they stay until the next call
 * @var ResolverIo::count    the addresses at @ref ResolverIo::addrs
 * @var ResolverIo::more     the name has more addresses than IDEMIP_DNS_ADDRESSES
 * @var ResolverIo::text     the host name that reverse found, NUL terminated. It stays until the next question of
 *                           reverse. Else null
 * @var ResolverIo::rcode    the RCODE of an ERR, or 0 where the name has no record of the type
 * @var ResolverIo::servers  the servers that this unit knows, after each learn
 * @var ResolverIo::status   what the call reports: OK, BUSY, or ERR
 * @var ResolverIo::ipv6     the family of the answer
 * @var ResolverIo::failed   no server answered. RFC 1123 sec 6.1.3.3 has this "soft error" for the application. A call
 *                           asks again when the failure is out of the cache (RFC 9520 sec 3.2)
 */
typedef struct
{
    ResolverBindArgs bind_args;
    ResolverLearnArgs learn_args;
    ResolverNameArgs name_args;
#if IDEMIP_ENABLE_DNS_PTR
    ResolverReverseArgs reverse_args;
#endif
    ResolverUdpArgs udp_args;
    ResolverTcpArgs tcp_args;
    ResolverTickArgs tick_args;

    const char *text;
    const embed_u8 *addrs;
    embed_u32 until_ms;
    embed_u32 ttl_s;
    embed_u8 addr[IDEMIP_DNS_ADDR_LEN];
    embed_u16 rcode;
    embed_u8 servers;
    IdemIpStatus status;
    embed_bool ipv6;
    embed_bool failed;
    embed_u8 count;
    embed_bool more;
} ResolverIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_RESOLVER_OFF_IO 0u ///< the operand and result block
#define IDEMIP_RESOLVER_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_RESOLVER_OFF_IO + EMBED_SIZEOF(ResolverIo), IDEMIP_ALIGN)
#define IDEMIP_RESOLVER_OFF_MSG IDEMIP_RESOLVER_CTX_BYTES ///< the UDP header, and the question behind it
#define IDEMIP_RESOLVER_OFF_ASK (IDEMIP_RESOLVER_OFF_MSG + IDEMIP_RESOLVER_MSG_BYTES)    ///< the question over TCP
#define IDEMIP_RESOLVER_OFF_STREAM (IDEMIP_RESOLVER_OFF_ASK + IDEMIP_RESOLVER_MSG_BYTES) ///< what came over TCP
#define IDEMIP_RESOLVER_OFF_ADDRS (IDEMIP_RESOLVER_OFF_ASK + IDEMIP_RESOLVER_TCP_BYTES)  ///< the answer in its order
#define IDEMIP_RESOLVER_OFF_END (IDEMIP_RESOLVER_OFF_ADDRS + (IDEMIP_DNS_ADDRESSES * IDEMIP_DNS_ADDR_LEN))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_RESOLVER_IO(w) ((ResolverIo *)(void *)((w) + IDEMIP_RESOLVER_OFF_IO))

/**
 * @brief The stub resolver of a node.
 *
 *   Resolver.clear(work);
 *   IDEMIP_RESOLVER_IO(work)->bind_args = ...;
 *   Resolver.bind(work);
 *
 * Give the borrow to @ref DispatchBindArgs::resolver and to @ref TickBindArgs::resolver, and to the bind of each
 * Ip4Config, Ip6Config and Ndp, which then tell it their servers.
 *
 * @c work is IDEMIP_RESOLVER_BORROW bytes that the CALLER took. The borrow IS the resolver.
 *
 * @var ResolverNs::clear   zero the context, and mark the borrow usable
 * @var ResolverNs::bind    take the borrows that this unit runs
 * @var ResolverNs::learn   the servers of one source on one interface. A set that is the same changes nothing
 * @var ResolverNs::resolve the address of a name. OK with it, BUSY while a question is out or waits for a server, and
 *                          ERR where the name has no such address, or @ref ResolverIo::failed is set
 * @var ResolverNs::reverse the host name of an address, into @ref ResolverIo::text (RFC 3596 sec 2.5, RFC 1035
 * sec 3.5). It has the results of resolve. The name is what the owner of the address says, and it proves nothing: a
 * resolve of that name shows whether the two agree. BUSY also while another address has the last one of IDEMIP_DNS_PTRS
 * @var ResolverNs::udp_in  one datagram. OK where it matches a question by RFC 5452 sec 9.1. ERR where it does not, and
 *                          it is then for a binding of an application, or for no port
 * @var ResolverNs::owns    whether the TCB of @ref ResolverTcpArgs::pcb is a connection of this unit: OK, or ERR
 * @var ResolverNs::tcp_in  the next octets of such a connection, in the order of the stream. ERR for another TCB
 * @var ResolverNs::tick    do one step of what is due. OK where one ran, and BUSY where none was due
 * @var ResolverNs::wait    the milliseconds from @ref ResolverTickArgs::now_ms to the next step, into @ref
 *                          ResolverIo::until_ms: 0 for one that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const learn)(embed_u8 *work);
    void (*const resolve)(embed_u8 *work);
#if IDEMIP_ENABLE_DNS_PTR
    void (*const reverse)(embed_u8 *work);
#endif
    void (*const udp_in)(embed_u8 *work);
    void (*const owns)(embed_u8 *work);
    void (*const tcp_in)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} ResolverNs;

void idemip_resolver_clear(embed_u8 *work);
void idemip_resolver_bind(embed_u8 *work);
void idemip_resolver_learn(embed_u8 *work);
void idemip_resolver_resolve(embed_u8 *work);
#if IDEMIP_ENABLE_DNS_PTR
void idemip_resolver_reverse(embed_u8 *work);
#endif
void idemip_resolver_udp_in(embed_u8 *work);
void idemip_resolver_owns(embed_u8 *work);
void idemip_resolver_tcp_in(embed_u8 *work);
void idemip_resolver_tick(embed_u8 *work);
void idemip_resolver_wait(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE ResolverNs Resolver EMBED_UNUSED = {.clear = idemip_resolver_clear,
                                                        .bind = idemip_resolver_bind,
                                                        .learn = idemip_resolver_learn,
                                                        .resolve = idemip_resolver_resolve,
#if IDEMIP_ENABLE_DNS_PTR
                                                        .reverse = idemip_resolver_reverse,
#endif
                                                        .udp_in = idemip_resolver_udp_in,
                                                        .owns = idemip_resolver_owns,
                                                        .tcp_in = idemip_resolver_tcp_in,
                                                        .tick = idemip_resolver_tick,
                                                        .wait = idemip_resolver_wait};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_RESOLVER

#endif // IDEMIP_RESOLVER_H
