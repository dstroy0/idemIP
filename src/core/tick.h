// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tick.h
 * @brief The scheduler: the only thing in this tree that decides what runs when.
 *
 * Nothing here blocks, so something has to drive progress, and this is it. The order below is fixed
 * and it is not a preference: a later phase consumes what an earlier one produced.
 *
 *   1. DRAIN   take frames off the receive rings while one reports OK, dispatching each and either
 *              releasing its descriptor or leaving it where a unit pinned it, then the frames that
 *              this host sent to itself
 *   2. SERVICE run each service's own tick, in dependency order: the resolvers (ARP, ND) before the
 *              queues that wait on resolution, reassembly before the protocols that read a completed
 *              datagram
 *   3. FLUSH   hand back what the services released, and send what an earlier tick deferred
 *
 * The order is enforced rather than described. The context holds the phase, @ref TickNs::open puts it
 * at DRAIN, and each phase entry advances it when it reports IDEMIP_BUSY. An entry called out of its
 * phase is IDEMIP_ERR, so a caller cannot silently run the services before the ring is drained.
 *
 * Deadlines are absolute milliseconds and the count wraps at 2^32, so every comparison here and in
 * the units this drives is the difference of two counts and never a plain less-than.
 *
 * A descriptor a flush step reports stays pinned until the step after it, so the caller reads the
 * frame between the two calls. The last call of the phase, the one reporting BUSY, drops the last
 * pin.
 */

#ifndef IDEMIP_TICK_H
#define IDEMIP_TICK_H

#include "src/core/dispatch.h"
#include "src/core/timeouts.h"
#include "src/tcp/tcp_out.h"

#if IDEMIP_ENABLE_IPV6
#include "src/igmp/querier.h"
#include "src/nd/nd6.h"
#include "src/nd/ndp.h"
#endif

#if IDEMIP_ENABLE_ETHERNET

EMBED_BEGIN_DECLS

/**
 * @brief Which phase of the fixed order the tick has reached.
 *
 * @var IDEMIP_TICK_PHASE_IDLE    no tick is open; only @ref TickNs::open is accepted
 * @var IDEMIP_TICK_PHASE_DRAIN   receive, until the rings report nothing waiting
 * @var IDEMIP_TICK_PHASE_SERVICE each service's own tick, in dependency order
 * @var IDEMIP_TICK_PHASE_FLUSH   the deferred work the services released
 * @var IDEMIP_TICK_PHASE_DONE    the tick is through; the next @ref TickNs::open starts another
 */
EMBED_ENUM_BYTE(IdemIpTickPhase, IDEMIP_TICK_PHASE_IDLE = 0, IDEMIP_TICK_PHASE_DRAIN, IDEMIP_TICK_PHASE_SERVICE,
                IDEMIP_TICK_PHASE_FLUSH, IDEMIP_TICK_PHASE_DONE, );

/**
 * @brief Which unit a service or flush step ran, so a caller can see the order it ran them in.
 *
 * The order of the constants IS the order of the phase, which is what makes the dependency claim
 * readable: a resolver runs before the queue that waits on it, and a reassembler before whatever
 * reads a completed datagram.
 */
EMBED_ENUM_BYTE(IdemIpTickUnit, IDEMIP_TICK_UNIT_NONE = 0,
                IDEMIP_TICK_UNIT_ARP,         ///< RFC 826 resolution, before the queues that wait on it
                IDEMIP_TICK_UNIT_ND6,         ///< RFC 4861 sec 7.3 resolution, per interface, for the same reason
                IDEMIP_TICK_UNIT_IP4_CONFIG,  ///< RFC 5227, RFC 2131 and RFC 3927, the addresses of each interface
                IDEMIP_TICK_UNIT_IP6_CONFIG,  ///< RFC 9915, the DHCPv6 client of each interface
                IDEMIP_TICK_UNIT_IP6_SUBNETS, ///< RFC 7084, the subnets of the delegated prefixes
                IDEMIP_TICK_UNIT_IP4_REASS,   ///< RFC 791 sec 3.2, before the protocols that read a datagram
                IDEMIP_TICK_UNIT_IP6_REASS,   ///< RFC 8200 sec 4.5
                IDEMIP_TICK_UNIT_UDP_REASS,   ///< RFC 9868 sec 11.4, the UDP fragments of each binding
                IDEMIP_TICK_UNIT_IGMP,        ///< RFC 9776 and RFC 2236 report delays
                IDEMIP_TICK_UNIT_MLD6,        ///< RFC 2710 report delays
                IDEMIP_TICK_UNIT_QUERIER,     ///< RFC 9776 sec 6 and RFC 9777 sec 7, the queries of a multicast router
                IDEMIP_TICK_UNIT_NETIF,       ///< RFC 4862 sec 5.5.4 address lifetimes
                IDEMIP_TICK_UNIT_TCP,         ///< the timers of each TCP connection
                IDEMIP_TICK_UNIT_RESOLVER,    ///< the questions of the stub resolver
                IDEMIP_TICK_UNIT_TIMEOUTS,    ///< the deadline list, whose expiries name the units above and below
                IDEMIP_TICK_UNIT_ARP_HOLD,    ///< a frame ARP held until resolution finished
                IDEMIP_TICK_UNIT_OUTPUT,      ///< a datagram that waited for a hardware address or for the ring
                IDEMIP_TICK_UNIT_IP4_RECLAIM, ///< a descriptor IPv4 reassembly is done with
                IDEMIP_TICK_UNIT_IP6_DROP,    ///< a datagram IPv6 reassembly gave up, and the descriptors it held
                IDEMIP_TICK_UNIT_TCP_ACK,     ///< the aggregate acknowledgment of RFC 9293 sec 3.10.7.4 MUST-58
                IDEMIP_TICK_UNIT_COUNT,       ///< one past the last, so a cursor is bounded by a constant
);

/**
 * @brief The borrows the scheduler drives, each the caller's own.
 *
 * A null one is not a fault: the step that would have run it is skipped, so a build without a
 * resolver or a group table still ticks everything else.
 *
 * @var TickBindArgs::dispatch  the receive path, which the drain phase hands each frame to
 * @var TickBindArgs::timeouts  the deadline list, which the caller arms and this drives: open advances
 *                              it and the service phase reports each expiry. Nothing under src/ arms
 *                              one - timeouts.h says so.
 * @var TickBindArgs::stats     the counters of stats.h, for each datagram that the reassembly timer ends, or null
 * @var TickBindArgs::arp       the RFC 826 table, whose tick ages rows and whose dequeue releases
 *                              the frames held for resolution
 * @var TickBindArgs::ip4_reass the RFC 791 sec 3.2 reassembler
 * @var TickBindArgs::querier   the multicast router part of IGMP and MLD, or null
 * @var TickBindArgs::igmp      the RFC 9776 and RFC 2236 group table. With a send path from Igmp.bind it sends its own
 *                              messages
 * @var TickBindArgs::output    the send path, with IDEMIP_ENABLE_IP_OUTPUT. With it, the ARP step sends the REQUEST
 *                              that it reports and the ND6 step the Neighbor Solicitation, and the flush phase goes
 *                              on with each datagram that waits
 * @var TickBindArgs::ip6_reass the RFC 8200 sec 4.5 reassembler
 * @var TickBindArgs::mld6      the RFC 9777 and RFC 2710 group table. With a send path from Mld6.bind it sends its
 *                              own messages
 * @var TickBindArgs::udp_pcb   the UDP bindings, or null. A tick ends the old fragments of each one (RFC 9868 sec 11.4)
 * @var TickBindArgs::netif     the interface table, whose tick ages the RFC 4862 sec 5.5.4 lifetimes
 * @var TickBindArgs::loopif    the RFC 1122 sec 3.2.1.3 (g) interface, whose frames the drain phase takes after the
 *                              rings, IDEMIP_LOOPIF_FRAMES of them at most in one tick
 */
typedef struct
{
    embed_u8 *dispatch;
    embed_u8 *timeouts;
    embed_u8 *stats;
#if IDEMIP_RUNS_QUERIER
    embed_u8 *querier;
#endif
#if IDEMIP_ENABLE_IPV4
    embed_u8 *arp;
    embed_u8 *ip4_reass;
    embed_u8 *igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *ip6_reass;
    embed_u8 *mld6;
#endif
#if (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6) && IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *output;
#endif
    embed_u8 *netif;
    embed_u8 *loopif;
#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS
    embed_u8 *udp_pcb;
#endif
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_IP_OUTPUT
    embed_u8 *tcp_out; ///< the send unit of TCP, or null, and no timer of TCP then runs
#endif
#if IDEMIP_RUNS_RESOLVER
    embed_u8 *resolver; ///< the stub resolver, or null
#endif
#if IDEMIP_RUNS_IP6_SUBNETS
    embed_u8 *ip6_subnets; ///< the delegated prefixes of a router, or null
#endif
} TickBindArgs;

/**
 * @brief What one interface's row takes.
 *
 * @var TickIfArgs::dma   the IDEMIP_DMA_BORROW bytes this interface's rings run in, which the drain
 *                        phase takes frames from. Null on an interface with no rings.
 * @var TickIfArgs::nd6   the IDEMIP_ND6_BORROW bytes this interface's neighbor machine runs in,
 *                        RFC 4861 sec 5.1 keeping those structures per interface
 * @var TickIfArgs::ndp   the IDEMIP_NDP_BORROW bytes of this interface, or null. It then sends the Router Solicitation
 *                        that the neighbor machine reports, and runs the addresses of the interface
 * @var TickIfArgs::ip4_config the IDEMIP_IP4_CONFIG_BORROW bytes of this interface, or null. It runs the IPv4 addresses
 *                        of the interface
 * @var TickIfArgs::ip6_config the IDEMIP_IP6_CONFIG_BORROW bytes of this interface, or null. It runs the DHCPv6 client
 * of the interface, and it needs @c ndp
 * @var TickIfArgs::out   a transmit buffer the receive path builds replies into, @c out_cap octets
 * @var TickIfArgs::out_cap octets available at @c out
 * @var TickIfArgs::index which interface
 */
typedef struct
{
    embed_u8 *dma;
#if IDEMIP_ENABLE_IPV6
    embed_u8 *nd6;
#endif
#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_NDP
    embed_u8 *ndp;
#endif
#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP_OUTPUT && IDEMIP_ENABLE_IP4_CONFIG
    embed_u8 *ip4_config;
#endif
#if IDEMIP_RUNS_IP6_CONFIG
    embed_u8 *ip6_config;
#endif
    embed_u8 *out;
    embed_word out_cap;
    embed_u8 index;
} TickIfArgs;

/**
 * @brief What opening a tick takes.
 *
 * Two words, and they are not interchangeable. The clock says when this tick is; the random word
 * says how a delay this tick has to draw comes out. @ref DispatchInputArgs::rand is where it goes
 * and says what needs it - one word per tick is enough, and a caller with no entropy source at all
 * still has to pick something other than the clock it just read.
 */
typedef struct
{
    embed_u32 now_ms; ///< the caller's monotonic millisecond count
    embed_u32 rand;   ///< a random word, handed to every frame this tick drains
} TickOpenArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var TickIo::bind_args  the borrows the scheduler drives
 * @var TickIo::if_args    one interface's rings, neighbor machine and transmit buffer
 * @var TickIo::open_args  the millisecond a tick is opened at, and the random word it draws with
 * @var TickIo::status     what the call reports: OK, BUSY, or ERR
 * @var TickIo::phase      the phase the fixed order has reached
 * @var TickIo::unit       which unit the step just run belongs to
 * @var TickIo::netif      the interface it worked on, IDEMIP_DISPATCH_NETIF_NONE for a shared unit
 * @var TickIo::desc       the receive descriptor a flush step handed back, which stays pinned until
 *                         the step after this one. A DRAIN step writes it too, and there it names
 *                         the frame it dispatched rather than lending it: that descriptor was
 *                         posted back inside the step, and is the engine's again unless a unit
 *                         retained the frame and pinned it.
 * @var TickIo::len        octets of frame in it
 * @var TickIo::out_len    octets of the message that the step built at @ref TickIfArgs::out of @ref TickIo::netif, 0
 *                         for none. The caller sends it before the next step. Its addresses are in the ICMP unit
 * @var TickIo::ip         the protocol address a released hold was waiting on. An ARP step of no octets has the address
 *                         that a REQUEST is due for: @ref TickBindArgs::output sent it, or the caller does where that
 * is null
 * @var TickIo::until_ms   what @ref TickNs::wait reports: the milliseconds to the next work of a unit that this drives,
 * 0 for work that is due and IDEMIP_TIMEOUT_FOREVER for none. After @ref TickNs::open it has the deadline list alone
 * @var TickIo::timeout_unit the unit an expired deadline named, for the services this does not drive
 * @var TickIo::timeout_arg  the index into that unit's own table
 * @var TickIo::tcp_pcb    the TCB of a TCP step, or IDEMIP_TCP_PCB_NONE
 * @var TickIo::tcp_events the IDEMIP_TCP_OUT_EV_ bits of that step, which the application hears
 * @var TickIo::frames     frames the drain phase dispatched this tick
 * @var TickIo::steps      steps the service phase ran this tick
 * @var TickIo::reasm_timeout the step reports a reassembly row the clock reached, not one a caller
 *                         released. RFC 1122 sec 3.3.2: "If this timeout expires, the
 *                         partially-reassembled datagram MUST be discarded and an ICMP Time Exceeded
 *                         message sent to the source host (if fragment zero has been received)", and
 *                         RFC 8200 sec 4.5: "If the first fragment (i.e., the one with a Fragment
 *                         Offset of zero) has been received, an ICMP Time Exceeded -- Fragment
 *                         Reassembly Time Exceeded message should be sent to the source of that
 *                         fragment." The flush step that gives the first fragment back builds the
 *                         message, and @ref TickIo::out_len has its octets.
 */
typedef struct
{
    TickBindArgs bind_args;
    TickIfArgs if_args;
    TickOpenArgs open_args;

    IdemIpStatus status;
    IdemIpTickPhase phase;
    IdemIpTickUnit unit;
    IdemIpTimeoutUnit timeout_unit;
    embed_u8 timeout_arg;
    embed_u8 netif;
    embed_u16 desc;
    embed_u16 len;
    embed_word out_len;
    embed_u32 ip;
    embed_u32 until_ms;
    embed_u16 frames;
    embed_u16 steps;
#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_IP_OUTPUT
    embed_u16 tcp_pcb;
    embed_u8 tcp_events;
#endif
    embed_bool reasm_timeout;
} TickIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The operand block and the context share the
// IDEMIP_TICK_CTX_BYTES ahead of the table, so the table does not move when either grows.

#define IDEMIP_TICK_OFF_IO 0u ///< the operand and result block
#define IDEMIP_TICK_OFF_CTX IDEMIP_ROUND_UP(IDEMIP_TICK_OFF_IO + EMBED_SIZEOF(TickIo), IDEMIP_ALIGN)
#define IDEMIP_TICK_OFF_IF IDEMIP_TICK_CTX_BYTES ///< IDEMIP_NETIF_COUNT interface rows
#define IDEMIP_TICK_OFF_END (IDEMIP_TICK_OFF_IF + (IDEMIP_NETIF_COUNT << IDEMIP_TICK_IF_ENTRY_SHIFT))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_TICK_IO(w) ((TickIo *)(void *)((w) + IDEMIP_TICK_OFF_IO))

/**
 * @brief The tick, and the fixed order it runs.
 *
 *   Tick.clear(work);
 *   IDEMIP_TICK_IO(work)->bind_args.dispatch = dispatch_mem;
 *   Tick.bind(work);
 *   IDEMIP_TICK_IO(work)->open_args.now_ms = now;
 *   IDEMIP_TICK_IO(work)->open_args.rand = my_random_word;
 *   Tick.open(work);
 *   while (Tick.drain(work), IDEMIP_TICK_IO(work)->status == IDEMIP_OK) { ... read the dispatch io }
 *   while (Tick.service(work), IDEMIP_TICK_IO(work)->status == IDEMIP_OK) { }
 *   while (Tick.flush(work), IDEMIP_TICK_IO(work)->status == IDEMIP_OK) { ... send it }
 *   Tick.wait(work);
 *   my_sleep_or_frame(IDEMIP_TICK_IO(work)->until_ms);
 *
 * @c work is IDEMIP_TICK_BORROW bytes the CALLER took, at an address it knows. It is
 * not held past the call, so nothing here aliases it. How those bytes are carved
 * is this module's and is never named here beyond the map above. The borrow IS the instance, so two
 * schedulers are two borrows and share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. BUSY means the phase is through and the next one may start, which is progress
 * and not a fault; ERR is a null borrow, a borrow no clear has run on, an index past the table, and
 * an entry called out of its phase, none of which a retry changes.
 *
 * @var TickNs::clear   zero the context and the table, and mark the borrow usable. Every other entry
 *                      refuses a borrow this has not run on.
 * @var TickNs::bind    take the borrows the scheduler drives
 * @var TickNs::if_bind take one interface's rings, neighbor machine and transmit buffer
 * @var TickNs::open    open a tick at @ref TickOpenArgs::now_ms, advance the deadline list to it, and
 *                      report the milliseconds to the earliest deadline of that list
 * @var TickNs::drain   take one frame off a receive ring, or off the loopback interface, and dispatch it. A frame of
 * the loopback interface has no descriptor. The frame of a step is the caller's to read until the next drain or open,
 * and its buffer goes back to the engine then. Where a datagram to a group has more than one binding, each binding has
 * a step of its own with the same frame, and @ref TickIo::frames counts it at the first one alone. BUSY once every ring
 * is empty, which moves the phase on.
 * @var TickNs::service run one step of one service's tick, in the dependency order above. BUSY once
 *                      the order is through.
 * @var TickNs::flush   take one piece of deferred work: a frame a resolver released, a descriptor a
 *                      reassembler is done with, or the aggregate acknowledgment a connection owes.
 *                      BUSY once nothing is left.
 * @var TickNs::wait    the milliseconds from @ref TickOpenArgs::now_ms to the next tick that has work, into
 *                      @ref TickIo::until_ms. The caller calls it before it sleeps, after each call that it made to
 *                      another unit. A tick is due when that time ends or when the driver has a frame, whichever is
 *                      first. ERR while a tick is open
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const if_bind)(embed_u8 *work);
    void (*const open)(embed_u8 *work);
    void (*const drain)(embed_u8 *work);
    void (*const service)(embed_u8 *work);
    void (*const flush)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} TickNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_tick_clear(embed_u8 *work);
void idemip_tick_bind(embed_u8 *work);
void idemip_tick_if_bind(embed_u8 *work);
void idemip_tick_open(embed_u8 *work);
void idemip_tick_drain(embed_u8 *work);
void idemip_tick_service(embed_u8 *work);
void idemip_tick_flush(embed_u8 *work);
void idemip_tick_wait(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Tick.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE TickNs Tick EMBED_UNUSED = {.clear = idemip_tick_clear,
                                                .bind = idemip_tick_bind,
                                                .if_bind = idemip_tick_if_bind,
                                                .open = idemip_tick_open,
                                                .drain = idemip_tick_drain,
                                                .service = idemip_tick_service,
                                                .flush = idemip_tick_flush,
                                                .wait = idemip_tick_wait};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET

#endif // IDEMIP_TICK_H
