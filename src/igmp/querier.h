// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file querier.h
 * @brief The multicast router part of IGMP (RFC 9776 sec 6 and sec 7.3) and of MLD (RFC 9777 sec 7 and sec 8.3).
 *
 * RFC 9776 sec 6: "The purpose of IGMP is to enable each multicast router to learn, for each of its directly attached
 * networks, which multicast addresses are of interest to the systems attached to those networks."
 *
 * RFC 9777 has the same tables, timers and election for IPv6, so one state machine has both. An address is 16 octets
 * here. One of IPv4 is in the first four, in network order, and the others are zero.
 *
 * igmp.h and mld6.h are the host part of the two protocols. A router runs that part as well.
 */

#ifndef IDEMIP_QUERIER_H
#define IDEMIP_QUERIER_H

#include "src/common_defines.h"
#include "src/igmp/igmp.h"
#include "src/mld/mld6.h"

#if IDEMIP_RUNS_QUERIER

EMBED_BEGIN_DECLS

/** @brief Octets of an address in the table. */
#define IDEMIP_QUERIER_ADDR_LEN 16u

/** @brief RFC 9776 sec 8.10: Last Member Query Interval times Last Member Query Count, which is the robustness. */
#define IDEMIP_QUERIER_LMQT_MS (IDEMIP_QUERIER_LMQI_MS * IDEMIP_IGMP_ROBUSTNESS)

/** @brief The longest query: the fields of MLDv2 and each source record of a group. */
#define IDEMIP_QUERIER_MSG_BYTES (28u + (IDEMIP_QUERIER_SOURCES * IDEMIP_QUERIER_ADDR_LEN))

/** @brief The Record Types, which RFC 9776 sec 4.2.13 and RFC 9777 sec 5.2.13 have with the same values. */
EMBED_ENUM_BYTE(IdemIpQuerierRecord,
                IDEMIP_QUERIER_IS_IN = 1u, ///< MODE_IS_INCLUDE
                IDEMIP_QUERIER_IS_EX = 2u, ///< MODE_IS_EXCLUDE
                IDEMIP_QUERIER_TO_IN = 3u, ///< CHANGE_TO_INCLUDE_MODE
                IDEMIP_QUERIER_TO_EX = 4u, ///< CHANGE_TO_EXCLUDE_MODE
                IDEMIP_QUERIER_ALLOW = 5u, ///< ALLOW_NEW_SOURCES
                IDEMIP_QUERIER_BLOCK = 6u, ///< BLOCK_OLD_SOURCES
);

/** @brief The message that a record comes from. RFC 9776 sec 7.3.2 translates each older one to a record. */
EMBED_ENUM_BYTE(IdemIpQuerierReport,
                IDEMIP_QUERIER_REPORT_NEW = 0, ///< a record of an IGMPv3 or MLDv2 Report
                IDEMIP_QUERIER_REPORT_V1,      ///< a Report of IGMPv1
                IDEMIP_QUERIER_REPORT_V2,      ///< a Report of IGMPv2 or of MLDv1
                IDEMIP_QUERIER_LEAVE,          ///< a Leave Group of IGMPv2, or a Done of MLDv1
);

/**
 * @brief What if_set takes: one interface, for one version of IP.
 *
 * @var QuerierIfArgs::now_ms     the millisecond clock
 * @var QuerierIfArgs::netif      the interface
 * @var QuerierIfArgs::ip_version 4 for IGMP, and 6 for MLD
 * @var QuerierIfArgs::version    the oldest router of the network: 1 or 2 for IGMP, 1 for MLD, and 0 for none that is
 *                                older. RFC 9776 sec 7.3.1 has a person set it
 * @var QuerierIfArgs::interval_ms the Query Interval of this router, or 0 for IDEMIP_IGMP_QUERY_INTERVAL_MS
 * @var QuerierIfArgs::response_ms the Query Response Interval, or 0 for IDEMIP_QUERIER_RESPONSE_MS. It is not longer
 * than the Query Interval
 * @var QuerierIfArgs::compat_off no older Report counts, for a network of SSM alone. False is the default
 * @var QuerierIfArgs::on         the router part runs there. Off forgets each group of it
 */
typedef struct
{
    embed_u32 now_ms;
    embed_u32 interval_ms;
    embed_u32 response_ms;
    embed_u8 netif;
    embed_u8 ip_version;
    embed_u8 version;
    embed_bool compat_off;
    embed_bool on;
} QuerierIfArgs;

/**
 * @brief What record takes: one Group Record of a Report.
 *
 * @var QuerierRecordArgs::group      the Multicast Address, 4 or 16 octets in network order
 * @var QuerierRecordArgs::sources    @c nsrc Source Addresses, one behind the other, as the message has them
 * @var QuerierRecordArgs::now_ms     the millisecond clock
 * @var QuerierRecordArgs::nsrc       the Number of Sources
 * @var QuerierRecordArgs::netif      the interface it came on
 * @var QuerierRecordArgs::ip_version 4 for IGMP, and 6 for MLD
 * @var QuerierRecordArgs::type       the Record Type, an @c IdemIpQuerierRecord. Only a new Report has one
 * @var QuerierRecordArgs::report     the message that it comes from
 */
typedef struct
{
    const embed_u8 *group;
    const embed_u8 *sources;
    embed_u32 now_ms;
    embed_u16 nsrc;
    embed_u8 netif;
    embed_u8 ip_version;
    embed_u8 type;
    IdemIpQuerierReport report;
} QuerierRecordArgs;

/**
 * @brief What query takes: a Query of another router.
 *
 * @var QuerierQueryArgs::group      the Multicast Address, or null for a General Query
 * @var QuerierQueryArgs::sources    @c nsrc Source Addresses
 * @var QuerierQueryArgs::from       the Source Address of the packet
 * @var QuerierQueryArgs::own        the address of this router on the interface
 * @var QuerierQueryArgs::interval_s the Querier's Query Interval, or 0 for an older Query, which has none
 * @var QuerierQueryArgs::now_ms     the millisecond clock
 * @var QuerierQueryArgs::nsrc       the Number of Sources
 * @var QuerierQueryArgs::netif      the interface it came on
 * @var QuerierQueryArgs::ip_version 4 for IGMP, and 6 for MLD
 * @var QuerierQueryArgs::robustness the QRV, or 0
 * @var QuerierQueryArgs::suppress   the S flag
 */
typedef struct
{
    const embed_u8 *group;
    const embed_u8 *sources;
    const embed_u8 *from;
    const embed_u8 *own;
    embed_u32 interval_s;
    embed_u32 now_ms;
    embed_u16 nsrc;
    embed_u8 netif;
    embed_u8 ip_version;
    embed_u8 robustness;
    embed_bool suppress;
} QuerierQueryArgs;

/**
 * @brief What message takes: one message of IGMP or MLD, whose checksum is good.
 *
 * @var QuerierMessageArgs::msg        the message, from its Type octet
 * @var QuerierMessageArgs::from       the Source Address of its packet, 4 or 16 octets
 * @var QuerierMessageArgs::now_ms     the millisecond clock
 * @var QuerierMessageArgs::len        octets of @c msg
 * @var QuerierMessageArgs::netif      the interface it came on
 * @var QuerierMessageArgs::ip_version 4 for IGMP, and 6 for MLD
 */
typedef struct
{
    const embed_u8 *msg;
    const embed_u8 *from;
    embed_u32 now_ms;
    embed_word len;
    embed_u8 netif;
    embed_u8 ip_version;
} QuerierMessageArgs;

/**
 * @brief What bind takes.
 *
 * @var QuerierBindArgs::output the send path, or null for a caller that sends each Query itself
 * @var QuerierBindArgs::igmp   the host part of IGMP, in which a router is a member of 224.0.0.22, or null
 * @var QuerierBindArgs::mld6   the host part of MLD, in which a router listens to ff02::16, or null
 */
typedef struct
{
    embed_u8 *output;
#if IDEMIP_ENABLE_IPV4
    embed_u8 *igmp;
#endif
#if IDEMIP_ENABLE_IPV6
    embed_u8 *mld6;
#endif
} QuerierBindArgs;

/** @brief What tick and wait take. */
typedef struct
{
    embed_u32 now_ms;
} QuerierTickArgs;

/**
 * @brief A Query that tick made.
 *
 * @var QuerierQuery::msg        the message, with a checksum for IGMP. The one of MLD needs the addresses of the packet
 * @var QuerierQuery::group      the group, or null for a General Query, which goes to each node of the link
 * @var QuerierQuery::len        octets of @c msg
 * @var QuerierQuery::netif      the interface
 * @var QuerierQuery::ip_version 4 for IGMP, and 6 for MLD
 */
typedef struct
{
    const embed_u8 *msg;
    const embed_u8 *group;
    embed_u16 len;
    embed_u8 netif;
    embed_u8 ip_version;
} QuerierQuery;

/**
 * @brief What find takes.
 *
 * @var QuerierFindArgs::group      the Multicast Address
 * @var QuerierFindArgs::source     the Source Address of a datagram to it
 * @var QuerierFindArgs::now_ms     the millisecond clock
 * @var QuerierFindArgs::netif      the interface that the datagram can go to
 * @var QuerierFindArgs::ip_version 4 for IGMP, and 6 for MLD
 */
typedef struct
{
    const embed_u8 *group;
    const embed_u8 *source;
    embed_u32 now_ms;
    embed_u8 netif;
    embed_u8 ip_version;
} QuerierFindArgs;

/**
 * @brief The state of a group on an interface, for one source.
 *
 * @var QuerierView::group_ms  what is left of the Group Timer, or 0
 * @var QuerierView::source_ms what is left of the Source Timer, or 0
 * @var QuerierView::exclude   the Router Filter Mode is EXCLUDE
 * @var QuerierView::held      the source has a record
 * @var QuerierView::forward   Table 7: a datagram of the source goes to the interface
 */
typedef struct
{
    embed_u32 group_ms;
    embed_u32 source_ms;
    embed_bool exclude;
    embed_bool held;
    embed_bool forward;
} QuerierView;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var QuerierIo::query_out the Query of a tick
 * @var QuerierIo::warn      after message: a Query of another version than the one that a person set. RFC 9776
 * sec 7.3.1 has the caller log it. It is true one time in each Query Interval, which is the rate limit
 * @var QuerierIo::view      the state that find has
 * @var QuerierIo::until_ms  the milliseconds to the next work of tick, or IDEMIP_TIMEOUT_FOREVER
 * @var QuerierIo::status    OK, BUSY where no row is free for a group or tick has no Query now, or ERR
 */
typedef struct
{
    QuerierIfArgs if_args;
    QuerierRecordArgs record_args;
    QuerierFindArgs find_args;
    QuerierQueryArgs query_args;
    QuerierMessageArgs message_args;
    QuerierBindArgs bind_args;
    QuerierTickArgs tick_args;

    QuerierQuery query_out;
    QuerierView view;
    embed_u32 until_ms;
    IdemIpStatus status;
    embed_bool warn;
} QuerierIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------

#define IDEMIP_QUERIER_OFF_IO 0u ///< the operand and result block
#define IDEMIP_QUERIER_OFF_CTX (IDEMIP_QUERIER_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(QuerierIo), IDEMIP_ALIGN))
#define IDEMIP_QUERIER_OFF_GROUPS (IDEMIP_QUERIER_OFF_IO + IDEMIP_QUERIER_CTX_BYTES)
/** @brief The octets of the Query that tick makes. */
#define IDEMIP_QUERIER_OFF_MSG                                                                                         \
    (IDEMIP_QUERIER_OFF_GROUPS + ((embed_word)IDEMIP_QUERIER_GROUPS << IDEMIP_QUERIER_ENTRY_SHIFT))
#define IDEMIP_QUERIER_OFF_END (IDEMIP_QUERIER_OFF_MSG + IDEMIP_ROUND_UP(IDEMIP_QUERIER_MSG_BYTES, IDEMIP_ALIGN))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_QUERIER_IO(w) ((QuerierIo *)(void *)((w) + IDEMIP_QUERIER_OFF_IO))

/**
 * @brief The router part of the group protocols.
 *
 * @c work is IDEMIP_QUERIER_BORROW bytes that the CALLER took, at an address it knows. It is not held past the call.
 *
 * @var QuerierNs::clear  zero the context and the table, and mark the borrow usable
 * @var QuerierNs::bind   take the send path. Each Query then goes out from the tick
 * @var QuerierNs::message take one message of a host or of another router
 * @var QuerierNs::if_set start or stop the router part on an interface
 * @var QuerierNs::record take one Group Record (RFC 9776 sec 6.4)
 * @var QuerierNs::query  take a Query of another router: the election and the timers (RFC 9776 sec 6.6)
 * @var QuerierNs::tick   end each timer that is due, and make one Query. OK where @ref QuerierIo::query_out has it, and
 *                        the caller calls again. BUSY where there is no more
 * @var QuerierNs::wait   the milliseconds to the next work of tick
 * @var QuerierNs::find   the state of a group for one source, and whether a datagram of it goes to the interface
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const bind)(embed_u8 *work);
    void (*const if_set)(embed_u8 *work);
    void (*const message)(embed_u8 *work);
    void (*const record)(embed_u8 *work);
    void (*const query)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
    void (*const find)(embed_u8 *work);
} QuerierNs;

void idemip_querier_clear(embed_u8 *work);
void idemip_querier_bind(embed_u8 *work);
void idemip_querier_if_set(embed_u8 *work);
void idemip_querier_message(embed_u8 *work);
void idemip_querier_record(embed_u8 *work);
void idemip_querier_query(embed_u8 *work);
void idemip_querier_tick(embed_u8 *work);
void idemip_querier_wait(embed_u8 *work);
void idemip_querier_find(embed_u8 *work);

/** @brief The one symbol of this unit. */
EMBED_TABLE_STORAGE QuerierNs Querier EMBED_UNUSED = {.clear = idemip_querier_clear,
                                                      .bind = idemip_querier_bind,
                                                      .if_set = idemip_querier_if_set,
                                                      .message = idemip_querier_message,
                                                      .record = idemip_querier_record,
                                                      .query = idemip_querier_query,
                                                      .tick = idemip_querier_tick,
                                                      .wait = idemip_querier_wait,
                                                      .find = idemip_querier_find};

EMBED_END_DECLS

#endif // IDEMIP_RUNS_QUERIER

#endif // IDEMIP_QUERIER_H
