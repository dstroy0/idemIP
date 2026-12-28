// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file igmp.h
 * @brief Internet Group Management Protocol, RFC 9776 with the RFC 2236 and RFC 1112 compatibility
 *        modes: which multicast groups this node belongs to, from which sources, and when it reports
 *        them.
 *
 * The group member part is the lightweight one of RFC 5790 sec 3.1, which "inherits the service
 * interface model": INCLUDE (S,G) joins, and EXCLUDE only "for excluding null source-lists, which
 * denotes a (*,G) join as used by IGMPv2/IGMPv1/MLDv1".
 *
 * One table across interfaces, an entry per group an interface is a member of. Each interface has an
 * RFC 9776 sec 7.2.1 Host Compatibility Mode of IGMPv1, IGMPv2 or IGMPv3. In the IGMPv1 and IGMPv2
 * modes an entry runs the three RFC 2236 sec 6 states and the sec 3 report delay timer. In IGMPv3
 * mode an entry runs the RFC 9776 sec 5.1 retransmissions and the sec 5.2 group timer, and the
 * interface runs the sec 5.2 interface timer.
 *
 * Every deadline here is a millisecond. RFC 9776 sec 4.1.1 states Max Resp Time "in units of 1/10
 * second", so a field value times IDEMIP_IGMP_MAX_RESP_UNIT_MS gives milliseconds.
 *
 * With a send path from @ref IgmpNs::bind, this unit builds each message and sends it, behind the header of RFC 9776
 * sec 4: a Time to Live of 1, the Type of Service 0xC0 and the Router Alert option of RFC 2113. A message that finds no
 * place waits here, and @ref IgmpNs::tick sends it before the timers run. Until it goes, join, leave and listen are
 * BUSY and change nothing.
 *
 * Without one, the caller builds the IGMPv1 and IGMPv2 messages, whose 8 octets need nothing this table holds but the
 * group, and @ref IgmpNs::write builds an IGMPv3 Report, which has the source lists. The caller sends each one.
 */

#ifndef IDEMIP_IGMP_H
#define IDEMIP_IGMP_H

#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief No entry. Every index in this contract reads this when it names none. */
#define IDEMIP_IGMP_NONE 0xFFu

/**
 * @brief The IP protocol number a message rides on.
 *
 * RFC 9776 sec 4: "IGMP messages are encapsulated in IPv4 datagrams, with an IP protocol number of 2."
 */
#define IDEMIP_IGMP_IP_PROTO 2u

/**
 * @brief The IPv4 Time to Live every message carries.
 *
 * RFC 9776 sec 4: "Every IGMP message described in this document is sent with an IP Time-to-Live of 1".
 */
#define IDEMIP_IGMP_TTL 1u

/**
 * @brief The IPv4 Type of Service every message carries.
 *
 * RFC 9776 sec 4: "IP Precedence of Internetwork Control (e.g., Type of Service 0xc0)".
 */
#define IDEMIP_IGMP_TOS 0xC0u

// ---------------------------------------------------------------------------
// Field offsets (RFC 2236 sec 2, RFC 9776 sec 4.1 and sec 4.2)
// ---------------------------------------------------------------------------
// RFC 2236 sec 2 draws Type, Max Resp Time and Checksum above the 32-bit Group Address. RFC 9776 sec
// 4.1 keeps those four fields in a Query and adds "Resv |S| QRV", QQIC and Number of Sources, then
// the Source Addresses.

#define IDEMIP_IGMP_OFF_TYPE 0u     ///< 8-bit Type
#define IDEMIP_IGMP_OFF_MAX_RESP 1u ///< 8-bit Max Resp Time, or the RFC 9776 Max Resp Code
#define IDEMIP_IGMP_OFF_CKSUM 2u    ///< 16-bit Checksum
#define IDEMIP_IGMP_OFF_GROUP 4u    ///< 32-bit Group Address
#define IDEMIP_IGMP_OFF_QRV 8u      ///< 4-bit Flags, the S flag, and the 3-bit QRV
#define IDEMIP_IGMP_OFF_QQIC 9u     ///< 8-bit QQIC
#define IDEMIP_IGMP_OFF_NSRC 10u    ///< 16-bit Number of Sources (N)
#define IDEMIP_IGMP_OFF_SOURCES 12u ///< the first 32-bit Source Address

/** @brief RFC 9776 sec 4.1.6: the QRV is the low three bits of its octet. */
#define IDEMIP_IGMP_QRV_MASK 0x07u

/** @brief Octets of one IPv4 address in a Query or a Report. */
#define IDEMIP_IGMP_ADDR_LEN 4u

/**
 * @brief Octets of an IGMPv1 or IGMPv2 message.
 *
 * RFC 9776 sec 7.1: "IGMPv1 Query: length = 8 octets AND Max Resp Code field is zero", "IGMPv2 Query:
 * length = 8 octets AND Max Resp Code field is non-zero". RFC 2236 sec 2.5: "the IGMP checksum is
 * always computed over the whole IP payload, not just over the first 8 octets."
 */
#define IDEMIP_IGMP_MSG_LEN 8u

/** @brief RFC 9776 sec 7.1: "IGMPv3 Query: length >= 12 octets". */
#define IDEMIP_IGMP_V3_QUERY_LEN 12u

// RFC 9776 sec 4.2 draws a Report as "Type = 0x22", Reserved, Checksum, Reserved, and "Number of Group
// Records (M)", then the Group Records. Each record is "Record Type", "Aux Data Len", "Number of
// Sources (N)", "Multicast Address", then the Source Addresses.

#define IDEMIP_IGMP_OFF_V3_RESERVED 4u ///< 16-bit Flags of a Report, no bit of it allocated (sec 4.2.3)
#define IDEMIP_IGMP_OFF_V3_NREC 6u     ///< 16-bit Number of Group Records (M)
#define IDEMIP_IGMP_V3_REPORT_HDR 8u   ///< octets ahead of the first Group Record
#define IDEMIP_IGMP_OFF_REC_TYPE 0u    ///< 8-bit Record Type
#define IDEMIP_IGMP_OFF_REC_AUX 1u     ///< 8-bit Aux Data Len
#define IDEMIP_IGMP_OFF_REC_NSRC 2u    ///< 16-bit Number of Sources (N)
#define IDEMIP_IGMP_OFF_REC_ADDR 4u    ///< 32-bit Multicast Address
#define IDEMIP_IGMP_REC_HDR 8u         ///< octets ahead of the first Source Address of a record

/**
 * @brief The code at or above which RFC 9776 sec 4.1.1 and sec 4.1.7 read a field as "|1| exp | mant |".
 *
 * "If Max Resp Code >= 128, Max Resp Code represents a floating-point value", and the same for QQIC.
 */
#define IDEMIP_IGMP_CODE_EXP 128u

/**
 * @brief What a message is (RFC 2236 sec 2.1, RFC 9776 sec 4).
 *
 * RFC 2236 sec 2.1 names three types "of concern to the host-router interaction" and one more "for
 * backwards-compatibility with IGMPv1". RFC 9776 sec 4 adds the IGMPv3 Membership Report. RFC 2236
 * sec 2.1: "Unrecognized message types should be silently ignored."
 */
EMBED_ENUM_BYTE(IdemIpIgmpType,
                IDEMIP_IGMP_TYPE_QUERY = 0x11u,     ///< Membership Query, of any version
                IDEMIP_IGMP_TYPE_REPORT_V1 = 0x12u, ///< Version 1 Membership Report (RFC 1112 Appendix I type 2)
                IDEMIP_IGMP_TYPE_REPORT_V2 = 0x16u, ///< Version 2 Membership Report
                IDEMIP_IGMP_TYPE_LEAVE = 0x17u,     ///< Leave Group
                IDEMIP_IGMP_TYPE_REPORT_V3 = 0x22u, ///< Version 3 Membership Report
);

/**
 * @brief The type of a Group Record (RFC 9776 sec 4.2.13).
 *
 * A "Current-State Record" is MODE_IS_INCLUDE or MODE_IS_EXCLUDE, a "Filter-Mode-Change Record" is
 * CHANGE_TO_INCLUDE_MODE or CHANGE_TO_EXCLUDE_MODE, and a "Source-List-Change Record" is
 * ALLOW_NEW_SOURCES or BLOCK_OLD_SOURCES.
 */
EMBED_ENUM_BYTE(IdemIpIgmpRecord,
                IDEMIP_IGMP_IS_IN = 1u, ///< MODE_IS_INCLUDE
                IDEMIP_IGMP_IS_EX = 2u, ///< MODE_IS_EXCLUDE
                IDEMIP_IGMP_TO_IN = 3u, ///< CHANGE_TO_INCLUDE_MODE
                IDEMIP_IGMP_TO_EX = 4u, ///< CHANGE_TO_EXCLUDE_MODE
                IDEMIP_IGMP_ALLOW = 5u, ///< ALLOW_NEW_SOURCES
                IDEMIP_IGMP_BLOCK = 6u, ///< BLOCK_OLD_SOURCES
);

/**
 * @brief Where a message goes (RFC 2236 sec 9, RFC 9776 sec 4.2.15).
 *
 * RFC 2236 sec 9: a General Query to ALL-SYSTEMS (224.0.0.1), a Group-Specific Query and a Membership
 * Report to the group itself, and a Leave Message to ALL-ROUTERS (224.0.0.2). RFC 9776 sec 4.2.15:
 * "Version 3 Reports are sent with an IP destination address of 224.0.0.22, to which all IGMPv3-capable
 * multicast routers listen."
 */
#define IDEMIP_IGMP_ALL_SYSTEMS 0xE0000001u
#define IDEMIP_IGMP_ALL_ROUTERS 0xE0000002u
#define IDEMIP_IGMP_V3_ROUTERS 0xE0000016u

/**
 * @brief Milliseconds one unit of the Max Resp Time field stands for.
 *
 * RFC 9776 sec 4.1.1: the Max Resp Time "is represented in units of 1/10 second". A field value
 * reaches milliseconds by a multiply, so no divide exists.
 */
#define IDEMIP_IGMP_MAX_RESP_UNIT_MS 100u

/**
 * @brief What an IGMPv1 Query's zero Max Response Time stands for.
 *
 * RFC 9776 sec 7.2.1: "An IGMPv1 router will send General Queries with the Max Resp Code set to 0.
 * This MUST be interpreted as a value of 100 (10 seconds)."
 */
#define IDEMIP_IGMP_V1_MAX_RESP 100u

// ---------------------------------------------------------------------------
// The Router Alert option (RFC 2113 sec 2.1)
// ---------------------------------------------------------------------------
// RFC 2113 sec 2.1 draws the option as |10010100|00000100| 2 octet value |, with "Copied flag: 1 (all
// fragments must carry the option), Option class: 0 (control), Option number: 20 (decimal)",
// "Length: 4", and value "0 - Router shall examine packet".

#define IDEMIP_IGMP_RA_TYPE IDEMIP_IP4_OPT_RA    ///< the option type octet: copied flag set, class 0, number 20
#define IDEMIP_IGMP_RA_LEN IDEMIP_IP4_OPT_RA_LEN ///< the whole option, type and length octets included
#define IDEMIP_IGMP_RA_VALUE 0x0000u             ///< "0 - Router shall examine packet"

/**
 * @brief What a group is doing on an interface (RFC 2236 sec 6).
 *
 * sec 6: "A host may be in one of three possible states with respect to any single IP multicast group
 * on any single network interface". Non-Member "is the initial state for all memberships on all
 * network interfaces; it requires no storage in the host", so a cleared entry is in it. In IGMPv3 mode
 * a member group reads Idle Member, since no RFC 2236 timer runs there.
 */
EMBED_ENUM_BYTE(IdemIpIgmpState,
                IDEMIP_IGMP_NON_MEMBER = 0,  ///< not a member of the group on the interface
                IDEMIP_IGMP_DELAYING_MEMBER, ///< a member, with a report delay timer running
                IDEMIP_IGMP_IDLE_MEMBER,     ///< a member, with no report delay timer running
);

/**
 * @brief The filter mode of an interface record, RFC 9776 sec 3.2.
 *
 * sec 5.1: the "non-existent" state "is considered to have a filter mode of INCLUDE and an empty
 * source list", so INCLUDE is zero and a cleared entry holds it.
 */
EMBED_ENUM_BYTE(IdemIpIgmpMode,
                IDEMIP_IGMP_INCLUDE = 0, ///< only the sources in the list
                IDEMIP_IGMP_EXCLUDE,     ///< every source, since RFC 5790 keeps the list empty
);

/**
 * @brief The Host Compatibility Mode of an interface (RFC 9776 sec 7.2.1).
 *
 * "This variable is kept per interface and is dependent on the version of General Queries received
 * on that interface as well as the Older-Version-Querier-Present Timer for the interface."
 */
EMBED_ENUM_BYTE(IdemIpIgmpVersion,
                IDEMIP_IGMP_V1 = 1u, ///< the IGMPv1 Querier Present timer runs
                IDEMIP_IGMP_V2 = 2u, ///< the IGMPv2 Querier Present timer runs and the IGMPv1 one does not
                IDEMIP_IGMP_V3 = 3u, ///< "IGMPv3 (default)", and neither timer runs
);

/**
 * @brief What a membership call takes.
 *
 * @var IgmpGroupArgs::group   the Group Address, in host order
 * @var IgmpGroupArgs::sources @c nsrc source addresses in host order, for an INCLUDE listen
 * @var IgmpGroupArgs::source  the Source Address of an arriving datagram in host order, which find
 *                             tests against an INCLUDE list. Zero tests nothing.
 * @var IgmpGroupArgs::rand    a random word the unsolicited report delay is drawn from
 * @var IgmpGroupArgs::now_ms  the millisecond clock that delay is added to
 * @var IgmpGroupArgs::netif   the interface the membership is on
 * @var IgmpGroupArgs::mode    the filter mode a listen asks for
 * @var IgmpGroupArgs::nsrc    sources at @c sources
 */
typedef struct
{
    embed_u32 group;
    const embed_u32 *sources;
    embed_u32 source;
    embed_u32 rand;
    embed_u32 now_ms;
    embed_u8 netif;
    IdemIpIgmpMode mode;
    embed_u8 nsrc;
} IgmpGroupArgs;

/**
 * @brief What an arriving Query takes (RFC 2236 sec 3, RFC 9776 sec 5.2).
 *
 * RFC 9776 sec 4.1.3: the Group Address field "is set to zero when sending a General Query". sec 7.1
 * tells the versions apart by length and by the Max Resp Code.
 *
 * @var IgmpQueryArgs::group       the queried group, unread when @p general
 * @var IgmpQueryArgs::sources     @c nsrc Source Addresses of an IGMPv3 Query, where they lie, four
 *                                 octets each in network order
 * @var IgmpQueryArgs::max_resp_ms the Max Resp Time in milliseconds. For an IGMPv3 Query it is the sec
 *                                 4.1.1 time that IgmpMsg.max_resp_ms decodes.
 * @var IgmpQueryArgs::rand        a random word the delay is drawn from
 * @var IgmpQueryArgs::now_ms      the millisecond clock the drawn delay is added to
 * @var IgmpQueryArgs::nsrc        the sec 4.1.8 Number of Sources
 * @var IgmpQueryArgs::netif       the interface the Query arrived on
 * @var IgmpQueryArgs::qrv         the sec 4.1.6 QRV, zero for none
 * @var IgmpQueryArgs::general     the Group Address field was zero
 * @var IgmpQueryArgs::v1          the Query was an IGMPv1 one: 8 octets with a zero Max Resp Code
 * @var IgmpQueryArgs::v3          the Query was at least 12 octets, an IGMPv3 Query
 */
typedef struct
{
    embed_u32 group;
    const embed_u8 *sources;
    embed_u32 max_resp_ms;
    embed_u32 rand;
    embed_u32 now_ms;
    embed_u16 nsrc;
    embed_u8 netif;
    embed_u8 qrv;
    embed_bool general;
    embed_bool v1;
    embed_bool v3;
} IgmpQueryArgs;

/**
 * @brief What another host's arriving Report takes (RFC 2236 sec 3).
 *
 * sec 3: "If the host receives another host's Report (version 1 or 2) while it has a timer running, it
 * stops its timer for the specified group and does not send a Report, in order to suppress duplicate
 * Reports".
 *
 * @var IgmpReportArgs::group the group the Report named
 * @var IgmpReportArgs::netif the interface it arrived on
 */
typedef struct
{
    embed_u32 group;
    embed_u8 netif;
} IgmpReportArgs;

/**
 * @brief What a sweep takes.
 *
 * @var IgmpTickArgs::now_ms the millisecond clock every deadline is compared against
 * @var IgmpTickArgs::rand   a random word, which an RFC 9776 sec 5.1 retransmission draws its next
 *                           delay out of
 */
typedef struct
{
    embed_u32 now_ms;
    embed_u32 rand;
} IgmpTickArgs;

/**
 * @brief Where @ref IgmpNs::write puts the Report.
 *
 * @var IgmpWriteArgs::out the IGMP message, from its Type octet
 * @var IgmpWriteArgs::cap octets at @c out. RFC 9776 sec 4.2.17 sizes a Report by "the MTU of the
 *                         network on which it will be sent", less the IPv4 header with its Router
 *                         Alert option.
 */
typedef struct
{
    embed_u8 *out;
    embed_word cap;
} IgmpWriteArgs;

/**
 * @brief What bind takes.
 *
 * @var IgmpBindArgs::output the send path of IPv4, an IDEMIP_OUTPUT_BORROW that @c Output.bind took units into, or null
 *                           for a caller that sends each message itself
 */
typedef struct
{
    embed_u8 *output;
} IgmpBindArgs;

/** @brief What the host has to send now. */
typedef struct
{
    embed_bool report;
    embed_bool leave;
    embed_bool v1;
    embed_bool v3;
    embed_bool more;
} IgmpOwed;

/** @brief The state of the group and of its interface. */
typedef struct
{
    IdemIpIgmpState state;
    IdemIpIgmpMode mode;
    IdemIpIgmpVersion version;
    embed_u8 nsrc;
    embed_bool last_reporter;
} IgmpView;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var IgmpIo::group_args    the group a membership call names
 * @var IgmpIo::query_args    the arriving Query
 * @var IgmpIo::report_args   another host's arriving Report
 * @var IgmpIo::tick_args     the clock a sweep ages against
 * @var IgmpIo::write_args    where a write puts the Report
 * @var IgmpIo::bind_args     the send path
 * @var IgmpIo::status        what the call reports: OK, BUSY, or ERR
 * @var IgmpIo::group         the group address the call touched
 * @var IgmpIo::dest          the Destination Address of the Report a write built, 224.0.0.22 by RFC
 *                            9776 sec 4.2.15
 * @var IgmpIo::out_len       octets a write put at @ref IgmpWriteArgs::out
 * @var IgmpIo::deadline_ms   when that group's report delay timer fires
 * @var IgmpIo::index         the entry the call touched, or IDEMIP_IGMP_NONE
 * @var IgmpView::state         that group's RFC 2236 sec 6 state
 * @var IgmpView::mode          that group's RFC 9776 sec 3.2 filter mode
 * @var IgmpView::version       that interface's RFC 9776 sec 7.2.1 Host Compatibility Mode
 * @var IgmpView::nsrc          sources in that group's INCLUDE list
 * @var IgmpIo::netif         the interface that entry belongs to
 * @var IgmpIo::expired       timers a sweep found due. The first of them is the one the sweep fires,
 *                            so a caller ticks again while this is non-zero.
 * @var IgmpView::last_reporter RFC 2236 sec 6's "set flag that we were the last host to send a report
 *                            for this group"
 * @var IgmpOwed::report   with no send path, an IGMPv1 or IGMPv2 Report goes out for @ref IgmpIo::group, to the
 * group itself
 * @var IgmpOwed::leave    with no send path, an IGMPv2 Leave Group goes out for @ref IgmpIo::group, to ALL-ROUTERS
 * @var IgmpOwed::v1     the Report to send is a Version 1 one, which the IGMPv1 Host
 *                            Compatibility Mode decides
 * @var IgmpOwed::v3       with no send path, an IGMPv3 Report is owed on @ref IgmpIo::netif: call write before the
 *                            next call into this table
 * @var IgmpOwed::more          the Report a write built holds part of a General Query response, and the
 *                            next write holds more of it
 * @var IgmpIo::ssm_older     the Query was an IGMPv1 one, an IGMPv2 General Query, or an IGMPv2 one for
 *                            a group in the source-specific range. RFC 9776 sec 7.2.1: the host
 *                            "SHOULD log an error". The caller holds the log and its rate.
 * @var IgmpIo::compat_off    an operand that each query_in reads and no call changes: it disables the
 *                            Host Compatibility Mode, "to allow networks to operate only in SSM mode"
 *                            (RFC 9776 sec 7.2.1). Its default, zero, leaves the mode on. A mode that
 *                            an earlier Query set stays until its timer expires.
 */
typedef struct
{
    IgmpGroupArgs group_args;
    IgmpQueryArgs query_args;
    IgmpReportArgs report_args;
    IgmpTickArgs tick_args;
    IgmpWriteArgs write_args;
    IgmpBindArgs bind_args;

    embed_word out_len;
    embed_u32 group;
    embed_u32 dest;
    embed_u32 deadline_ms;
    IdemIpStatus status;
    embed_u32 until_ms;
    embed_u8 index;
    embed_u8 netif;
    embed_u8 expired;
    embed_bool ssm_older;
    embed_bool compat_off;
    IgmpOwed owe;
    IgmpView view;
} IgmpIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. The region types are this module's; only the
// map is public.
//
// IDEMIP_IGMP_CTX_BYTES spans the operand block and the context together, the way IDEMIP_PHY_BORROW
// covers both, so the table starts at a constant that no growth in either moves.

#define IDEMIP_IGMP_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IGMP_OFF_CTX (IDEMIP_IGMP_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(IgmpIo), IDEMIP_ALIGN))
#define IDEMIP_IGMP_OFF_GROUPS (IDEMIP_IGMP_OFF_IO + IDEMIP_IGMP_CTX_BYTES)
/** @brief The octets of the message that this unit builds to send. */
#define IDEMIP_IGMP_OFF_REPORT (IDEMIP_IGMP_OFF_GROUPS + (IDEMIP_IGMP_GROUPS << IDEMIP_IGMP_ENTRY_SHIFT))
#define IDEMIP_IGMP_OFF_END (IDEMIP_IGMP_OFF_REPORT + IDEMIP_IGMP_REPORT_ROOM)

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IGMP_IO(w) ((IgmpIo *)(void *)((w) + IDEMIP_IGMP_OFF_IO))

/**
 * @brief The group membership table, RFC 9776 with RFC 2236 and RFC 1112.
 *
 *   Igmp.clear(work);
 *   IDEMIP_IGMP_IO(work)->group_args.group = 0xE0000009u;
 *   IDEMIP_IGMP_IO(work)->group_args.netif = 0u;
 *   Igmp.join(work);
 *   if (IDEMIP_IGMP_IO(work)->send_v3) { Igmp.write(work); ... }
 *   if (IDEMIP_IGMP_IO(work)->send_report) { ... }
 *
 * @c work is IDEMIP_IGMP_BORROW bytes the CALLER took, at an address it knows. It is not held past the
 * call, so nothing here aliases it. The borrow IS the instance, so two tables are two borrows and
 * share not one byte.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * A borrow is refused until @ref IgmpNs::clear has run on it: clear zeroes the context and the table
 * and leaves the mark that says these bytes are this module's. It does not touch the operand block. A
 * cleared interface is in IGMPv3 mode, the RFC 9776 sec 7.2.1 default.
 *
 * Nothing here blocks. A table with no free entry, or a source change that the RFC 9776 sec 5.1
 * retransmission state has no room for, reports IDEMIP_BUSY, since both free with time. A bad
 * argument, an uncleared borrow or a group that is not joined reports IDEMIP_ERR.
 *
 * An arriving Query or Report the host holds no membership for reports IDEMIP_OK with
 * @ref IgmpIo::index at IDEMIP_IGMP_NONE. RFC 2236 sec 6 ignores both "for memberships in the
 * Non-Member state" and does not refuse them, so the call completed and changed nothing.
 *
 * The interface record is the caller's to derive from its sockets, by the RFC 9776 sec 3.2 rules: the
 * union of every INCLUDE list, or EXCLUDE when any socket holds EXCLUDE. RFC 5790 sec 3.1 keeps that
 * EXCLUDE list empty.
 *
 * @var IgmpNs::clear     zero the context and the group table, and mark the borrow cleared
 * @var IgmpNs::bind      take the send path. join, leave, listen and tick then send what they owe. A bind ends the
 *                        message that waits, and a Report that write did not take. ERR for a borrow
 * that clear has not run on, and in a build with IDEMIP_ENABLE_IP_OUTPUT at 0
 * @var IgmpNs::join      one more holder of the (*,G) join, EXCLUDE with no source
 * @var IgmpNs::leave     one less holder of it, and with none left, delete the record
 * @var IgmpNs::listen    set the RFC 9776 sec 3.2 interface record a group holds
 * @var IgmpNs::find      the entry for a group on an interface, and whether it takes a source
 * @var IgmpNs::query_in  a Query arrived: set the timers it applies to
 * @var IgmpNs::report_in another host's IGMPv1 or IGMPv2 Report arrived, which suppresses this node's
 * @var IgmpNs::tick      fire one due timer, and count every timer due
 * @var IgmpNs::write     build the IGMPv3 Report the last call owes
 * @var IgmpNs::wait      the milliseconds from @ref IgmpTickArgs::now_ms to the next timer of tick, into
 *                         @ref IgmpIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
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
} IgmpNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_igmp_clear(embed_u8 *work);
void idemip_igmp_bind(embed_u8 *work);
void idemip_igmp_join(embed_u8 *work);
void idemip_igmp_leave(embed_u8 *work);
void idemip_igmp_listen(embed_u8 *work);
void idemip_igmp_find(embed_u8 *work);
void idemip_igmp_query_in(embed_u8 *work);
void idemip_igmp_report_in(embed_u8 *work);
void idemip_igmp_tick(embed_u8 *work);
void idemip_igmp_wait(embed_u8 *work);
void idemip_igmp_write(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Igmp.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE IgmpNs Igmp EMBED_UNUSED = {.clear = idemip_igmp_clear,
                                                .bind = idemip_igmp_bind,
                                                .join = idemip_igmp_join,
                                                .leave = idemip_igmp_leave,
                                                .listen = idemip_igmp_listen,
                                                .find = idemip_igmp_find,
                                                .query_in = idemip_igmp_query_in,
                                                .report_in = idemip_igmp_report_in,
                                                .tick = idemip_igmp_tick,
                                                .wait = idemip_igmp_wait,
                                                .write = idemip_igmp_write};

/**
 * @brief The fields RFC 9776 sec 4.1 adds to a Query.
 *
 * Each read is valid only over a Query of at least IDEMIP_IGMP_V3_QUERY_LEN octets, and @c sources only
 * over the Number of Sources it carries.
 */
typedef struct
{
    embed_u32 (*max_resp_ms)(const embed_u8 *m);
    embed_u8 (*qrv)(const embed_u8 *m);
    embed_u32 (*qqi_s)(const embed_u8 *m);
    embed_u16 (*nsrc)(const embed_u8 *m);
    const embed_u8 *(*sources)(const embed_u8 *m);
} IgmpMsgNs;
EMBED_TABLE_LAYOUT(IgmpMsgNs, max_resp_ms, qrv, qqi_s, nsrc, sources);

embed_u32 idemip_igmp_msg_max_resp_ms(const embed_u8 *m);
embed_u8 idemip_igmp_msg_qrv(const embed_u8 *m);
embed_u32 idemip_igmp_msg_qqi_s(const embed_u8 *m);
embed_u16 idemip_igmp_msg_nsrc(const embed_u8 *m);
const embed_u8 *idemip_igmp_msg_sources(const embed_u8 *m);

/** @brief The IGMPv3 Query reads. static const, like every other module's namespace. */
EMBED_TABLE_STORAGE IgmpMsgNs IgmpMsg EMBED_UNUSED = {
    .max_resp_ms = idemip_igmp_msg_max_resp_ms,
    .qrv = idemip_igmp_msg_qrv,
    .qqi_s = idemip_igmp_msg_qqi_s,
    .nsrc = idemip_igmp_msg_nsrc,
    .sources = idemip_igmp_msg_sources,
};

// RFC 2236 sec 2 draws Type, Max Resp Time and Checksum above the 32-bit Group Address, which is the 8
// octets sec 2.5 bounds the processed part of a message at.
EMBED_STATIC_ASSERT(IDEMIP_IGMP_OFF_GROUP + 4u == IDEMIP_IGMP_MSG_LEN,
                    "the RFC 2236 sec 2 fields must sum to the 8 octets sec 2.5 processes");

// RFC 9776 sec 4.1: "the IGMP fields up to and including the Number of Sources (N) field consume 12 octets".
EMBED_STATIC_ASSERT(IDEMIP_IGMP_OFF_NSRC + 2u == IDEMIP_IGMP_V3_QUERY_LEN &&
                        IDEMIP_IGMP_OFF_SOURCES == IDEMIP_IGMP_V3_QUERY_LEN,
                    "the RFC 9776 sec 4.1 fields must sum to 12 octets ahead of the sources");

// RFC 2113 sec 2.1: the type octet is the copied flag over class 0 and option number 20.
EMBED_STATIC_ASSERT(IDEMIP_IGMP_RA_TYPE == (0x80u | 20u),
                    "RFC 2113 sec 2.1: Router Alert is copied flag 1, option class 0, option number 20");

// RFC 9776 sec 7.2.1 reads a zero Max Resp Code as 100 units, which is the 10 seconds it names.
EMBED_STATIC_ASSERT(IDEMIP_IGMP_V1_MAX_RESP *IDEMIP_IGMP_MAX_RESP_UNIT_MS == 10000u,
                    "RFC 9776 sec 7.2.1: a zero Max Resp Code is \"a value of 100 (10 seconds)\"");

// RFC 2236 sec 9 and RFC 9776 sec 4.2.15 send to ALL-SYSTEMS, ALL-ROUTERS and 224.0.0.22, all in 224/4.
EMBED_STATIC_ASSERT((IDEMIP_IGMP_ALL_SYSTEMS & 0xF0000000u) == 0xE0000000u &&
                        (IDEMIP_IGMP_ALL_ROUTERS & 0xF0000000u) == 0xE0000000u &&
                        (IDEMIP_IGMP_V3_ROUTERS & 0xF0000000u) == 0xE0000000u,
                    "RFC 1112 sec 4: a host group address is class D, the high four bits 1110");

// An entry index and the result member that carries it are one octet, so a count at or above the
// value that means "no entry" is unaddressable.
EMBED_STATIC_ASSERT(IDEMIP_IGMP_GROUPS < IDEMIP_IGMP_NONE,
                    "IDEMIP_IGMP_GROUPS must stay below IDEMIP_IGMP_NONE: an entry index is one octet");

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_IGMP_H
