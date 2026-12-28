// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file mld6.h
 * @brief Multicast Listener Discovery, RFC 9777 with the RFC 2710 compatibility mode: which groups
 *        this node listens to, from which sources, and when it reports them.
 *
 * RFC 8504 sec 5.11: "Nodes that need to join multicast groups MUST support MLDv2 [RFC3810]." The
 * listener part is the lightweight one of RFC 5790 sec 3.1, which "inherits the service interface
 * model": INCLUDE (S,G) joins, and EXCLUDE only "for excluding null source-lists, which denotes a
 * (*,G) join as used by IGMPv2/IGMPv1/MLDv1".
 *
 * One table across interfaces, an entry per group an interface listens to. Each interface has an
 * RFC 9777 sec 8.2.1 Host Compatibility Mode. In MLDv1 mode an entry runs the three RFC 2710 sec 5
 * states and the sec 4 report delay timer. In MLDv2 mode an entry runs the sec 6.1 Retransmission
 * Timer and the sec 6.2 Multicast Address Timer, and the interface runs the sec 6.2 Interface Timer.
 *
 * Every deadline here is a millisecond, because RFC 2710 sec 3.4 and RFC 9777 sec 5.1.3 both state
 * the Maximum Response Delay in milliseconds and the clock this compares against is a millisecond
 * clock.
 *
 * With the send path that @ref Mld6Ns::bind takes, this unit builds and sends each message itself: the MLDv1 Report and
 * Done, and the MLDv2 Report. Without one, the caller builds the MLDv1 messages, whose 24 octets need nothing this
 * table holds but the group, and @ref Mld6Ns::write builds the body of an MLDv2 Report.
 */

#ifndef IDEMIP_MLD6_H
#define IDEMIP_MLD6_H

#include "src/ip/ipv6.h"
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/** @brief No group. Every index in this contract reads this when it names none. */
#define IDEMIP_MLD6_NONE 0xFFu

/**
 * @brief RFC 2710 sec 3.7: "MUST NOT send an MLD message longer than 24 octets and MUST ignore
 * anything past the first 24 octets of a received MLD message."
 */
#define IDEMIP_MLD6_MSG_LEN 24u

/**
 * @brief What a group is doing on an interface, RFC 2710 sec 5.
 *
 * "A node may be in one of three possible states with respect to any single IPv6 multicast address on
 * any single interface". Non-Listener "requires no storage in the node", so a cleared entry is in it.
 * In MLDv2 mode a listened group reads Idle Listener, since no RFC 2710 timer runs there.
 */
EMBED_ENUM_BYTE(IdemIpMld6State,
                IDEMIP_MLD6_NON_LISTENER = 0,  ///< not listening to the address on the interface
                IDEMIP_MLD6_DELAYING_LISTENER, ///< listening, with a report delay timer running
                IDEMIP_MLD6_IDLE_LISTENER,     ///< listening, with no report delay timer running
);

/**
 * @brief The filter mode of an interface record, RFC 9777 sec 4.2.
 *
 * sec 6.1: the "non-existent" state "is considered to have an INCLUDE filter mode and an empty source
 * list", so INCLUDE is zero and a cleared entry holds it.
 */
EMBED_ENUM_BYTE(IdemIpMld6Mode,
                IDEMIP_MLD6_INCLUDE = 0, ///< only the sources in the list
                IDEMIP_MLD6_EXCLUDE,     ///< every source, since RFC 5790 keeps the list empty
);

/**
 * @brief What a membership call takes.
 *
 * @var Mld6GroupArgs::group   the Multicast Address, IDEMIP_IP6_ADDR_LEN octets
 * @var Mld6GroupArgs::sources @c nsrc source addresses of IDEMIP_IP6_ADDR_LEN octets each, back to
 *                             back, for an INCLUDE listen
 * @var Mld6GroupArgs::source  the Source Address of an arriving packet, which find tests against an
 *                             INCLUDE list. Null tests nothing.
 * @var Mld6GroupArgs::now_ms  the caller's monotonic millisecond count
 * @var Mld6GroupArgs::rand    a random word, which a join or a listen draws its delay out of
 * @var Mld6GroupArgs::netif   the interface the node listens on
 * @var Mld6GroupArgs::mode    the filter mode a listen asks for
 * @var Mld6GroupArgs::nsrc    sources at @c sources
 * @var Mld6GroupArgs::done_always RFC 2710 sec 4's Done optimization turned off. "If the node's most
 *                             recent Report message was suppressed by hearing another Report message,
 *                             it MAY send nothing ... If this optimization is implemented, it MUST be
 *                             able to be turned off but SHOULD default to on." Clear is that default,
 *                             so a leave after a suppressed Report sends nothing; set, the Done goes
 *                             out for every group sec 5 reports at all.
 */
typedef struct
{
    const embed_u8 *group;
    const embed_u8 *sources;
    const embed_u8 *source;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_u8 netif;
    IdemIpMld6Mode mode;
    embed_u8 nsrc;
    embed_bool done_always;
} Mld6GroupArgs;

/**
 * @brief What an arriving Query takes (RFC 2710 sec 4, RFC 9777 sec 6.2).
 *
 * The Multicast Address field "is set to zero when sending a General Query". RFC 9777 sec 8.1 tells
 * the versions apart by length: "MLDv1 Query: length = 24 octets", "MLDv2 Query: length >= 28 octets".
 *
 * @var Mld6QueryArgs::group       the queried group, unread when @p general
 * @var Mld6QueryArgs::sources     @c nsrc source addresses an MLDv2 Query names, back to back
 * @var Mld6QueryArgs::max_resp_ms the Maximum Response Delay in milliseconds. For an MLDv2 Query this
 *                                 is the sec 5.1.3 delay that icmp6_mld.max_resp_ms decodes.
 * @var Mld6QueryArgs::qqi_s       the sec 5.1.9 Querier's Query Interval in seconds, zero for none
 * @var Mld6QueryArgs::rand        a random word the caller supplies, from which each delay is drawn
 * @var Mld6QueryArgs::now_ms      the millisecond clock the drawn delay is added to
 * @var Mld6QueryArgs::nsrc        the sec 5.1.10 Number of Sources
 * @var Mld6QueryArgs::netif       the interface the Query arrived on
 * @var Mld6QueryArgs::qrv         the sec 5.1.8 QRV, zero for none
 * @var Mld6QueryArgs::general     the Multicast Address field was zero
 * @var Mld6QueryArgs::v2          the Query was at least 28 octets, an MLDv2 Query
 */
typedef struct
{
    const embed_u8 *group;
    const embed_u8 *sources;
    embed_u32 max_resp_ms;
    embed_u32 qqi_s;
    embed_u32 rand;
    embed_u32 now_ms;
    embed_u16 nsrc;
    embed_u8 netif;
    embed_u8 qrv;
    embed_bool general;
    embed_bool v2;
} Mld6QueryArgs;

/**
 * @brief What a sweep takes.
 *
 * @var Mld6TickArgs::now_ms the millisecond clock every deadline is compared against
 * @var Mld6TickArgs::rand   a random word, which a sec 6.1 retransmission draws its next delay out of
 */
typedef struct
{
    embed_u32 now_ms;
    embed_u32 rand;
} Mld6TickArgs;

/**
 * @brief Where @ref Mld6Ns::write puts the Report.
 *
 * @var Mld6WriteArgs::out the ICMPv6 message, from its Type octet
 * @var Mld6WriteArgs::cap octets at @c out. RFC 9777 sec 5.2.16 sizes a Report by "the MTU of the
 *                         link on which it will be sent", less the IPv6 header and the Hop-by-Hop
 *                         Options header that carries the Router Alert.
 */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
} Mld6WriteArgs;

/**
 * @brief What bind takes.
 *
 * @var Mld6BindArgs::output the send path, an IDEMIP_OUTPUT_BORROW that @c Output.bind took the units of IPv6 into, or
 *                           null for a caller that sends each message itself
 */
typedef struct
{
    embed_u8 *output;
} Mld6BindArgs;

/** @brief What the host has to send now. */
typedef struct
{
    embed_bool v1;
    embed_bool report;
    embed_bool done;
    embed_bool v2;
    embed_bool more;
} Mld6Owed;

/** @brief The state of the group and of its interface. */
typedef struct
{
    IdemIpMld6State state;
    IdemIpMld6Mode mode;
    embed_u8 nsrc;
    embed_bool last_reporter;
} Mld6View;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var Mld6Io::group_args    the group a membership call names
 * @var Mld6Io::query_args    the arriving Query
 * @var Mld6Io::tick_args     the clock a sweep ages against
 * @var Mld6Io::write_args    where a write puts the Report
 * @var Mld6Io::bind_args     the send path
 * @var Mld6Io::status        what the call reports: OK, BUSY, or ERR
 * @var Mld6Io::group         the group address, IDEMIP_IP6_ADDR_LEN octets where it lies
 * @var Mld6Io::dest          the Destination Address of the Report a write built, FF02::16 by RFC 9777
 *                            sec 5.2.15
 * @var Mld6Io::out_len       octets a write put at @ref Mld6WriteArgs::out
 * @var Mld6Io::deadline_ms   when that group's report delay timer fires
 * @var Mld6Io::index         the entry the call touched, or IDEMIP_MLD6_NONE
 * @var Mld6View::state         that group's RFC 2710 sec 5 state
 * @var Mld6View::mode          that group's RFC 9777 sec 4.2 filter mode
 * @var Mld6View::nsrc          sources in that group's INCLUDE list
 * @var Mld6Io::netif         the interface that entry belongs to
 * @var Mld6Io::expired       timers a sweep found due
 * @var Mld6View::last_reporter this node sent the last Report for that group
 * @var Mld6Owed::v1            that interface's Host Compatibility Mode is MLDv1
 * @var Mld6Owed::report   an MLDv1 Report goes out for @ref Mld6Io::group, to the group itself
 * @var Mld6Owed::done     an MLDv1 Done goes out for @ref Mld6Io::group, to the all-routers address
 * @var Mld6Owed::v2       an MLDv2 Report is owed on @ref Mld6Io::netif: call write before the next
 *                            call into this table
 * @var Mld6Owed::more          the Report a write built holds part of a General Query response, and the
 *                            next write holds more of it
 * @var Mld6Io::ssm_older     the last query_in took an MLDv1 General Query, or an MLDv1 one for a group
 *                            in the source-specific range. RFC 9777 sec 8.2.1: the host "SHOULD log an
 *                            error". The caller holds the log and its rate.
 * @var Mld6Io::compat_off    an operand that each query_in reads and no call changes: it disables the
 *                            Host Compatibility Mode, "to allow networks to operate only in SSM mode"
 *                            (RFC 9777 sec 8.2.1). Its default, zero, leaves the mode on. A mode that
 *                            an earlier Query set stays until its timer expires.
 */
typedef struct
{
    Mld6GroupArgs group_args;
    Mld6QueryArgs query_args;
    Mld6TickArgs tick_args;
    Mld6WriteArgs write_args;
    Mld6BindArgs bind_args;

    IdemIpStatus status;
    embed_u32 until_ms;
    const embed_u8 *group;
    const embed_u8 *dest;
    embed_word out_len;
    embed_u32 deadline_ms;
    embed_u8 index;
    embed_u8 netif;
    embed_u8 expired;
    embed_bool ssm_older;
    embed_bool compat_off;
    Mld6Owed owe;
    Mld6View view;
} Mld6Io;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The region types are this module's; only
// the map is public.

// IDEMIP_MLD6_CTX_BYTES spans the operand block and the context together, the way IDEMIP_PHY_BORROW
// covers both, so the table starts at a constant that no growth in either moves.

#define IDEMIP_MLD6_OFF_IO 0u ///< the operand and result block
#define IDEMIP_MLD6_OFF_CTX (IDEMIP_MLD6_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Mld6Io), IDEMIP_ALIGN))
#define IDEMIP_MLD6_OFF_GROUPS (IDEMIP_MLD6_OFF_IO + IDEMIP_MLD6_CTX_BYTES)
#define IDEMIP_MLD6_OFF_REPORT (IDEMIP_MLD6_OFF_GROUPS + (IDEMIP_MLD6_GROUPS << IDEMIP_MLD6_ENTRY_SHIFT))
#define IDEMIP_MLD6_OFF_END (IDEMIP_MLD6_OFF_REPORT + IDEMIP_MLD6_REPORT_ROOM)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_MLD6_IO(w) ((Mld6Io *)(void *)((w) + IDEMIP_MLD6_OFF_IO))

/**
 * @brief The group membership table, RFC 9777 and RFC 2710.
 *
 *   Mld6.clear(work);
 *   IDEMIP_MLD6_IO(work)->group_args.group = solicited_node;
 *   IDEMIP_MLD6_IO(work)->group_args.netif = 0u;
 *   Mld6.join(work);
 *   if (IDEMIP_MLD6_IO(work)->send_v2) { Mld6.write(work); ... }
 *   if (IDEMIP_MLD6_IO(work)->send_report) { ... }
 *
 * @c work is IDEMIP_MLD6_BORROW bytes the CALLER took, at an address it knows. It is not held past the
 * call, so nothing here aliases it. The borrow IS the instance, so two tables are two borrows and
 * share not one byte.
 *
 * A borrow is refused until @ref Mld6Ns::clear has run on it: clear zeroes every region above and
 * leaves one nonzero octet in the context region, the mark that says these bytes are this module's.
 * It does not touch the operand block. A cleared interface is in MLDv2 mode, as RFC 9777 sec 8.2.1
 * leaves it until an MLDv1 Query arrives.
 *
 * Nothing here blocks. A table with no free entry, or a source change that the sec 6.1 Retransmission
 * List has no room for, reports IDEMIP_BUSY, since both free with time. A bad argument or a group that
 * is not listened to reports IDEMIP_ERR.
 *
 * The interface record is the caller's to derive from its sockets, by the RFC 9777 sec 4.2 rules: the
 * union of every INCLUDE list, or EXCLUDE when any socket holds EXCLUDE. RFC 5790 sec 3.1 keeps that
 * EXCLUDE list empty.
 *
 * @var Mld6Ns::clear     zero the context and the group table, and mark the borrow cleared
 * @var Mld6Ns::bind      take the send path. join, leave, listen and tick then send what they owe, and the three send
 *                        flags stay clear. A change is BUSY while a message waits for the send path. A
 *                        bind ends the message that waits, and a Report that write did not take. A Report from the
 *                        unspecified address goes again as soon as the interface has a valid link-local one. ERR for a
 *                        borrow that clear has not run on, and in a build with IDEMIP_ENABLE_IP_OUTPUT at 0
 * @var Mld6Ns::join      listen with EXCLUDE and no sources, the (*,G) join
 * @var Mld6Ns::leave     delete the record of a group that the interface listens to
 * @var Mld6Ns::listen    set the RFC 9777 sec 4.2 interface record a group holds
 * @var Mld6Ns::find      the entry for a group on an interface, and whether it takes a source
 * @var Mld6Ns::query_in  a Query arrived: set the timers it applies to
 * @var Mld6Ns::report_in another node's MLDv1 Report arrived, which RFC 2710 sec 4 suppresses ours with
 * @var Mld6Ns::tick      fire one due timer, and count every timer due
 * @var Mld6Ns::write     build the MLDv2 Report the last call owes
 * @var Mld6Ns::resend    report every group of an interface again, as RFC 9777 sec 5.2.14 asks once a
 *                        valid link-local address is available
 * @var Mld6Ns::wait      the milliseconds from @ref Mld6TickArgs::now_ms to the next timer of tick, into
 *                         @ref Mld6Io::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const join)(embed_u8 *work);
    void (*const leave)(embed_u8 *work);
    void (*const listen)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
    void (*const query_in)(embed_u8 *work);
    void (*const report_in)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const write)(embed_u8 *work);
    void (*const resend)(embed_u8 *work);
} Mld6Ns;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_mld6_clear(embed_u8 *work);
void idemip_mld6_bind(embed_u8 *work);
void idemip_mld6_join(embed_u8 *work);
void idemip_mld6_leave(embed_u8 *work);
void idemip_mld6_listen(embed_u8 *work);
void idemip_mld6_find(embed_u8 *work);
void idemip_mld6_query_in(embed_u8 *work);
void idemip_mld6_report_in(embed_u8 *work);
void idemip_mld6_tick(embed_u8 *work);
void idemip_mld6_wait(embed_u8 *work);
void idemip_mld6_write(embed_u8 *work);
void idemip_mld6_resend(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Mld6.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE Mld6Ns Mld6 EMBED_UNUSED = {.clear = idemip_mld6_clear,
                                                .bind = idemip_mld6_bind,
                                                .join = idemip_mld6_join,
                                                .leave = idemip_mld6_leave,
                                                .listen = idemip_mld6_listen,
                                                .find = idemip_mld6_find,
                                                .query_in = idemip_mld6_query_in,
                                                .report_in = idemip_mld6_report_in,
                                                .tick = idemip_mld6_tick,
                                                .wait = idemip_mld6_wait,
                                                .write = idemip_mld6_write,
                                                .resend = idemip_mld6_resend};
// RFC 2710 sec 3 draws Type, Code, Checksum, Maximum Response Delay and Reserved above the 16-octet
// Multicast Address, which is the 24 octets sec 3.7 bounds a message at.
EMBED_STATIC_ASSERT(IDEMIP_MLD6_MSG_LEN == 8u + IDEMIP_IP6_ADDR_LEN,
                    "the RFC 2710 sec 3 fields must sum to the 24 octets sec 3.7 bounds a message at");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_MLD6_H
