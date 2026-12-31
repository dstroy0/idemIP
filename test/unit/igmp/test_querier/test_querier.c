// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The state tables of RFC 9776 sec 6.4 (Table 8 and Table 9), which RFC 9777 sec 7.4 has for IPv6 too. Each state of
// four sources gets each record with each set of them. The sets are masks, so an expected state is the formula of its
// row.

#include "src/igmp/querier.h"

#include "src/checksum.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h"
#include "support/borrows.h"
#include <unity.h>

#define NOW 1000u
#define SOURCES 4u
#define ALL_SETS (1u << SOURCES)

static embed_u8 *work;
static embed_u8 g_group[2][16] = {{232u - 1u, 1u, 2u, 3u}, {0xFFu, 0x0Eu, [15] = 0x77u}};

static QuerierIo *io(void)
{
    return IDEMIP_QUERIER_IO(work);
}

// The addresses of a set, in the order of its bits.
static embed_u16 list(embed_u8 *out, embed_u8 version, unsigned set)
{
    const embed_word width = (version == 4u) ? 4u : 16u;
    embed_u16 count = 0u;
    for (unsigned i = 0u; i < SOURCES; i++)
    {
        if ((set & (1u << i)) != 0u)
        {
            embed_u8 *const at = out + (count * width);
            mmgr_buf_zero(at, width);
            at[0] = (version == 4u) ? 192u : 0x20u;
            at[width - 1u] = (embed_u8)(i + 1u);
            count++;
        }
    }
    return count;
}

static void record(embed_u8 version, embed_u8 type, unsigned set)
{
    embed_u8 sources[SOURCES * 16u];
    io()->record_args = (QuerierRecordArgs){.group = g_group[version == 6u],
                                            .sources = sources,
                                            .nsrc = list(sources, version, set),
                                            .now_ms = NOW,
                                            .ip_version = version,
                                            .type = type};
    Querier.record(work);
}

// What the router has of the group: its mode, the sources that it forwards, and the ones that it does not.
typedef struct
{
    embed_bool exclude;
    unsigned on;
    unsigned off;
    unsigned at_lmqt; // the sources whose timer went down to the Last Member Query Time
    embed_bool group_at_lmqt;
} State;

static State state(embed_u8 version)
{
    State out = {0};
    embed_u8 address[16];
    for (unsigned i = 0u; i < SOURCES; i++)
    {
        (void)list(address, version, 1u << i);
        io()->find_args =
            (QuerierFindArgs){.group = g_group[version == 6u], .source = address, .now_ms = NOW, .ip_version = version};
        Querier.find(work);
        out.exclude = io()->view.exclude;
        out.on |= (io()->view.held && io()->view.source_ms != 0u) ? (1u << i) : 0u;
        out.off |= (io()->view.held && io()->view.source_ms == 0u) ? (1u << i) : 0u;
        out.at_lmqt |= (io()->view.held && io()->view.source_ms == IDEMIP_QUERIER_LMQT_MS) ? (1u << i) : 0u;
        out.group_at_lmqt = (embed_bool)(io()->view.group_ms == IDEMIP_QUERIER_LMQT_MS);
    }
    return out;
}

static void start(embed_u8 version, embed_bool exclude, unsigned on, unsigned off)
{
    Querier.clear(work);
    io()->if_args = (QuerierIfArgs){.now_ms = NOW, .ip_version = version, .on = EMBED_TRUE};
    Querier.if_set(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    record(version, IDEMIP_IGMP_IS_IN, on);
    if (exclude)
    {
        record(version, IDEMIP_IGMP_IS_EX, on | off);
    }
    const State now = state(version);
    TEST_ASSERT_EQUAL_HEX(on, now.on);
    TEST_ASSERT_EQUAL_HEX(exclude ? off : 0u, now.off);
}

// The row of the tables for one start and one record.
typedef struct
{
    embed_bool exclude;
    unsigned on;
    unsigned off;
    unsigned ask; // the sources of Send Q(G,A)
    embed_bool ask_group;
} Row;

static Row row_of(embed_bool exclude, unsigned x, unsigned y, embed_u8 type, unsigned a)
{
    if (!exclude)
    {
        switch (type)
        {
        case IDEMIP_IGMP_IS_IN:
        case IDEMIP_IGMP_ALLOW:
            return (Row){.on = x | a};
        case IDEMIP_IGMP_BLOCK:
            return (Row){.on = x, .ask = x & a};
        case IDEMIP_IGMP_TO_IN:
            return (Row){.on = x | a, .ask = x & ~a};
        case IDEMIP_IGMP_IS_EX:
            return (Row){.exclude = EMBED_TRUE, .on = x & a, .off = a & ~x};
        default: // TO_EX
            return (Row){.exclude = EMBED_TRUE, .on = x & a, .off = a & ~x, .ask = x & a};
        }
    }
    switch (type)
    {
    case IDEMIP_IGMP_IS_IN:
    case IDEMIP_IGMP_ALLOW:
        return (Row){.exclude = EMBED_TRUE, .on = x | a, .off = y & ~a};
    case IDEMIP_IGMP_TO_IN:
        return (Row){.exclude = EMBED_TRUE, .on = x | a, .off = y & ~a, .ask = x & ~a, .ask_group = EMBED_TRUE};
    case IDEMIP_IGMP_BLOCK:
        return (Row){.exclude = EMBED_TRUE, .on = x | (a & ~y), .off = y, .ask = a & ~y};
    case IDEMIP_IGMP_IS_EX:
        return (Row){.exclude = EMBED_TRUE, .on = a & ~y, .off = y & a};
    default: // TO_EX
        return (Row){.exclude = EMBED_TRUE, .on = a & ~y, .off = y & a, .ask = a & ~y};
    }
}

void setUp(void)
{
    idemip_test_borrow(&work, IDEMIP_QUERIER_BORROW, idemip_owner_querier);
}

void tearDown(void)
{
    // The borrow goes back with the pool of the case.
}

// Each record at the one state that has the sources @p x and @p y.
static void each_record_at(embed_u8 version, embed_bool exclude, unsigned x, unsigned y)
{
    for (embed_u8 type = IDEMIP_IGMP_IS_IN; type <= IDEMIP_IGMP_BLOCK; type++)
    {
        for (unsigned a = 0u; a < ALL_SETS; a++)
        {
            start(version, exclude, x, y);
            record(version, type, a);
            const Row want = row_of(exclude, x, y, type, a);
            const State got = state(version);
            if (want.exclude || want.on != 0u)
            {
                TEST_ASSERT_EQUAL(want.exclude, got.exclude);
            }
            TEST_ASSERT_EQUAL_HEX(want.on, got.on);
            TEST_ASSERT_EQUAL_HEX(want.off, got.off);
            TEST_ASSERT_EQUAL_HEX(want.ask, got.at_lmqt);
            TEST_ASSERT_EQUAL(want.ask_group, got.group_at_lmqt);
        }
    }
}

// RFC 9776 sec 6.4.1: "When receiving Current-State Records, a router updates both its group and source timers."
// RFC 9776 sec 6.6.3.2: "Lower the Source Timer to LMQT."
// RFC 9776 sec 6.6.3.1: "the Group Timer must be lowered to LMQT."
// RFC 4607 sec 5.2: "A router that supports the SSM service model MUST implement the PIM-SSM subset of the PIM-SM
// protocol from [PIM-SM] and MUST implement the router portion of [IGMPv3] for IPv4 and [MLDv2] for IPv6."
void test_each_record_makes_the_state_of_its_row(void)
{
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        for (unsigned both = 0u; both < 2u * ALL_SETS * ALL_SETS; both++)
        {
            const embed_bool exclude = (embed_bool)(both >= ALL_SETS * ALL_SETS);
            const unsigned x = both % ALL_SETS;
            const unsigned y = (both / ALL_SETS) % ALL_SETS;
            if ((x & y) != 0u || (!exclude && y != 0u))
            {
                continue; // the two sets of a state share no source, and INCLUDE has one set
            }
            each_record_at(version, exclude, x, y);
        }
    }
}

// --- the queries, the timers and the election ----------------------------------------------------------------------

#define QI IDEMIP_IGMP_QUERY_INTERVAL_MS
#define QRI IDEMIP_QUERIER_RESPONSE_MS
#define RV IDEMIP_IGMP_ROBUSTNESS
#define GMI ((RV * QI) + (2u * QRI))
#define LMQI IDEMIP_QUERIER_LMQI_MS
#define LMQT IDEMIP_QUERIER_LMQT_MS

// One step of the tick. True where it made a Query.
static embed_bool asked(embed_u32 now)
{
    io()->tick_args.now_ms = now;
    Querier.tick(work);
    TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_ERR, io()->status);
    return (embed_bool)(io()->status == IDEMIP_OK);
}

static embed_u32 waits(embed_u32 now)
{
    io()->tick_args.now_ms = now;
    Querier.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    return io()->until_ms;
}

static void is_message(const embed_u8 *bytes, embed_u16 len)
{
    TEST_ASSERT_EQUAL_UINT16(len, io()->query_out.len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(bytes, io()->query_out.msg, len);
}

static void on(embed_u8 ip_version, embed_u8 version)
{
    Querier.clear(work);
    io()->if_args = (QuerierIfArgs){.now_ms = NOW, .ip_version = ip_version, .version = version, .on = EMBED_TRUE};
    Querier.if_set(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

// The queries of the startup are gone.
static void settled(embed_u8 ip_version, embed_u8 version)
{
    on(ip_version, version);
    for (unsigned i = 0u; i < RV; i++)
    {
        TEST_ASSERT_TRUE(asked(NOW + (i * (QI / 4u))));
    }
}
#define SETTLED (NOW + ((RV - 1u) * (QI / 4u)))

static void record_at(embed_u8 version, embed_u8 type, unsigned set, embed_u32 now, IdemIpQuerierReport report)
{
    embed_u8 sources[SOURCES * 16u];
    io()->record_args = (QuerierRecordArgs){.group = g_group[version == 6u],
                                            .sources = sources,
                                            .nsrc = list(sources, version, set),
                                            .now_ms = now,
                                            .ip_version = version,
                                            .type = type,
                                            .report = report};
    Querier.record(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

static embed_bool forwards(embed_u8 version, unsigned source, embed_u32 now)
{
    embed_u8 address[16];
    (void)list(address, version, 1u << source);
    io()->find_args =
        (QuerierFindArgs){.group = g_group[version == 6u], .source = address, .now_ms = now, .ip_version = version};
    Querier.find(work);
    return io()->view.forward;
}

static void hears(const embed_u8 *group, embed_u8 last, unsigned set, embed_bool suppress, embed_u32 now)
{
    static const embed_u8 own[4] = {10u, 0u, 0u, 5u};
    const embed_u8 from[4] = {10u, 0u, 0u, last};
    embed_u8 sources[SOURCES * 16u];
    io()->query_args = (QuerierQueryArgs){.group = group,
                                          .sources = sources,
                                          .from = from,
                                          .own = own,
                                          .interval_s = 60u,
                                          .now_ms = now,
                                          .nsrc = list(sources, 4u, set),
                                          .ip_version = 4u,
                                          .robustness = 3u,
                                          .suppress = suppress};
    Querier.query(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
}

// RFC 9776 sec 8.6: "The Startup Query Interval is the interval between General Queries sent by a Querier on startup.
// Default: 1/4 times [Query Interval]."
// RFC 9776 sec 4.1.10: "When sending a Query, an IGMPv3 implementation MUST NOT include additional octets beyond the
// fields described here."
// RFC 9777 sec 5.1.12: "When sending a Query, an MLDv2 implementation MUST NOT include additional octets beyond the
// fields described above."
// RFC 2710 sec 4: "On startup, a router SHOULD send [Startup Query Count] General Queries spaced closely together
// [Startup Query Interval] on all attached links in order to quickly and reliably discover the presence of multicast
// listeners on those links."
void test_a_querier_asks_each_node_at_its_intervals(void)
{
    // The Max Resp Code is 100 tenths of a second, the QRV is 2, and the QQIC is 125.
    static const embed_u8 general4[12] = {0x11u, 100u, 0xECu, 0x1Eu, 0u, 0u, 0u, 0u, 2u, 125u, 0u, 0u};
    static const embed_u8 general6[28] = {130u, 0u, 0u, 0u, 0x27u, 0x10u, [24] = 2u, [25] = 125u};
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        on(version, 0u);
        TEST_ASSERT_EQUAL_UINT32(0u, waits(NOW));
        embed_u32 now = NOW;
        for (unsigned i = 0u; i < RV + 2u; i++)
        {
            TEST_ASSERT_TRUE(asked(now));
            is_message((version == 4u) ? general4 : general6, (version == 4u) ? 12u : 28u);
            TEST_ASSERT_NULL(io()->query_out.group);
            TEST_ASSERT_EQUAL_UINT8(version, io()->query_out.ip_version);
            TEST_ASSERT_FALSE(asked(now));
            const embed_u32 next = ((i + 1u) < RV) ? (QI / 4u) : QI;
            TEST_ASSERT_EQUAL_UINT32(next, waits(now));
            TEST_ASSERT_FALSE(asked(now + next - 1u));
            now += next;
        }
    }
}

// A host leaves. The router asks about the group and its sources, two times each, and then the traffic stops.
//
// RFC 9776 sec 6.6.3.1: "The router must then immediately send a Group Specific Query as well as schedule [Last Member
// Query Count] - 1 query retransmission(s) to be sent every [Last Member Query Interval] over [Last Member Query
// Time]."
void test_a_leave_asks_and_then_the_traffic_stops(void)
{
    settled(4u, 0u);
    embed_u32 now = SETTLED + 1u;
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(forwards(4u, 0u, now));
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_EQUAL_UINT32(0u, waits(now));
    for (unsigned i = 0u; i < RV; i++)
    {
        TEST_ASSERT_TRUE(asked(now + (i * LMQI)));
        const embed_u8 *const m = io()->query_out.msg;
        TEST_ASSERT_EQUAL_UINT16(12u, io()->query_out.len);
        TEST_ASSERT_EQUAL_UINT8(10u, m[1]);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_group[0], m + 4, 4u);
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(RV, m[8], "the timer is at LMQT, so the S flag is clear");
        TEST_ASSERT_EQUAL_PTR_MESSAGE(EMBED_NULL, (io()->query_out.group == EMBED_NULL) ? m : EMBED_NULL,
                                      "the Query goes to the group");
        TEST_ASSERT_TRUE(idemip_cksum_valid(m, 12u));
        TEST_ASSERT_FALSE(asked(now + (i * LMQI)));
        TEST_ASSERT_TRUE_MESSAGE(forwards(4u, 0u, now + (i * LMQI)), "the traffic goes on while the router asks");
    }
    TEST_ASSERT_FALSE(asked(now + LMQT));
    TEST_ASSERT_FALSE(forwards(4u, 0u, now + LMQT));
}

// A host stays, and its answer to the Query keeps the group. The next Query has the S flag, so no other router lowers
// its timer.
//
// RFC 9776 sec 6.6.3.1: "When transmitting a Group Specific Query, if the Group Timer is larger than LMQT, the
// "Suppress Router-Side Processing" bit is set in the Query Message."
void test_an_answer_keeps_the_group(void)
{
    settled(4u, 0u);
    const embed_u32 now = SETTLED + 1u;
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(asked(now));
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now + 300u, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(asked(now + LMQI));
    TEST_ASSERT_EQUAL_HEX8(0x08u | RV, io()->query_out.msg[8]);
    TEST_ASSERT_TRUE(forwards(4u, 0u, now + LMQT));
    TEST_ASSERT_TRUE(forwards(4u, 0u, now + 300u + GMI - 1u));
}

// RFC 9776 sec 6.6.3.2: "two separate Query Messages are sent for the group. The first one has the "Suppress
// Router-Side Processing" bit set and contains all the sources with retransmission state and timers greater than LMQT.
// The second has the "Suppress Router-Side Processing" bit clear".
void test_the_sources_go_in_two_queries(void)
{
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        settled(version, 0u);
        const embed_u32 now = SETTLED + 1u;
        const embed_word group_at = (version == 4u) ? 4u : 8u;
        const embed_word width = (version == 4u) ? 4u : 16u;
        embed_u8 sources[SOURCES * 16u];
        record_at(version, IDEMIP_IGMP_IS_IN, 7u, now, IDEMIP_QUERIER_REPORT_NEW);
        record_at(version, IDEMIP_IGMP_BLOCK, 7u, now, IDEMIP_QUERIER_REPORT_NEW);
        TEST_ASSERT_TRUE(asked(now));
        TEST_ASSERT_EQUAL_UINT16(group_at + width + 4u + (3u * width), io()->query_out.len);
        TEST_ASSERT_FALSE(asked(now));
        // One host wants the first source still. The other routers must not lower its timer, so its Query has the S
        // flag.
        record_at(version, IDEMIP_IGMP_IS_IN, 1u, now + 10u, IDEMIP_QUERIER_REPORT_NEW);
        TEST_ASSERT_TRUE(asked(now + LMQI));
        const embed_u8 *const f = work + IDEMIP_QUERIER_OFF_MSG + group_at + width;
        TEST_ASSERT_EQUAL_HEX8(0x08u | RV, f[0]);
        TEST_ASSERT_EQUAL_UINT8(1u, f[3]);
        (void)list(sources, version, 1u);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(sources, f + 4, width);
        TEST_ASSERT_TRUE(asked(now + LMQI));
        TEST_ASSERT_EQUAL_HEX8(RV, f[0]);
        TEST_ASSERT_EQUAL_UINT8(2u, f[3]);
        (void)list(sources, version, 6u);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(sources, f + 4, 2u * width);
        TEST_ASSERT_FALSE(asked(now + LMQI));
        TEST_ASSERT_FALSE(asked(now + LMQT));
        TEST_ASSERT_TRUE(forwards(version, 0u, now + LMQT));
        TEST_ASSERT_FALSE(forwards(version, 1u, now + LMQT));
    }
}

// RFC 9776 sec 6.5: "if a router's state for a group is EXCLUDE(X,Y) and the Group Timer expires for that group, the
// router switches to filter-mode of INCLUDE with state INCLUDE(X)."
// RFC 9776 sec 8.4: "This value MUST be ([Robustness Variable] times [Query Interval]) plus (2 * [Query Response
// Interval])."
// RFC 9777 sec 9.4: "This value MUST be ([Robustness Variable] times [Query Interval]) plus 2 times [Query Response
// Interval]."
// RFC 2710 sec 7.4: "This value MUST be ((the Robustness Variable) times (the Query Interval)) plus (one Query Response
// Interval)."
void test_the_end_of_the_group_timer_leaves_the_sources_that_run(void)
{
    settled(4u, 0u);
    const embed_u32 now = SETTLED + 1u;
    record_at(4u, IDEMIP_IGMP_IS_IN, 1u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_IS_EX, 3u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(forwards(4u, 0u, now));
    TEST_ASSERT_FALSE(forwards(4u, 1u, now));
    TEST_ASSERT_TRUE(forwards(4u, 2u, now));
    record_at(4u, IDEMIP_IGMP_IS_IN, 1u, now + 5000u, IDEMIP_QUERIER_REPORT_NEW);
    while (asked(now + GMI - 1u))
    {
        // The General Queries that were due.
    }
    TEST_ASSERT_TRUE(forwards(4u, 2u, now + GMI - 1u));
    (void)asked(now + GMI);
    TEST_ASSERT_TRUE(forwards(4u, 0u, now + GMI));
    TEST_ASSERT_FALSE(io()->view.exclude);
    TEST_ASSERT_FALSE(forwards(4u, 2u, now + GMI));
    (void)asked(now + 5000u + GMI);
    TEST_ASSERT_FALSE(forwards(4u, 0u, now + 5000u + GMI));
}

// RFC 9776 sec 6.6.2: "When a router receives a General Query with a lower IP address, it sets the
// Other-Querier-Present Timer to [Other Querier Present Interval] and ceases to send general queries on the network".
// RFC 9776 sec 8.5: "This value MUST be ([Robustness Variable] times [Query Interval]) plus (0.5 times [Query Response
// Interval])."
// RFC 2710 sec 4: "If a router hears a Query message whose IPv6 Source Address is numerically less than its own
// selected address for that link, it MUST become a Non-Querier on that link."
// RFC 2710 sec 7.5: "This value MUST be ((the Robustness Variable) times (the Query Interval)) plus (one half of one
// Query Response Interval)."
void test_the_router_with_the_lowest_address_is_the_querier(void)
{
    settled(4u, 0u);
    const embed_u32 now = SETTLED + 1u;
    hears(EMBED_NULL, 9u, 0u, EMBED_FALSE, now);
    TEST_ASSERT_TRUE_MESSAGE(asked(SETTLED + QI), "a higher address changes nothing");
    hears(EMBED_NULL, 1u, 0u, EMBED_FALSE, now);
    // The Query says a robustness of 3 and an interval of 60 seconds.
    const embed_u32 other = (3u * 60000u) + (QRI / 2u);
    TEST_ASSERT_EQUAL_UINT32(other, waits(now));
    // It asks nothing about a group, and the Query of the other router lowers the timers.
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_FALSE(asked(now));
    TEST_ASSERT_TRUE(forwards(4u, 0u, now + 10000u));
    hears(g_group[0], 1u, 0u, EMBED_TRUE, now);
    TEST_ASSERT_TRUE_MESSAGE(forwards(4u, 0u, now + 10000u), "the S flag leaves the timers");
    hears(g_group[0], 1u, 0u, EMBED_FALSE, now);
    TEST_ASSERT_FALSE(forwards(4u, 1u, now + (3u * LMQI)) && !io()->view.exclude);
    (void)asked(now + (3u * LMQI));
    TEST_ASSERT_FALSE(forwards(4u, 0u, now + (3u * LMQI)));
    // The sources of a Query go down too, and the others stay.
    record_at(4u, IDEMIP_IGMP_IS_IN, 3u, now + 9000u, IDEMIP_QUERIER_REPORT_NEW);
    hears(g_group[0], 1u, 2u, EMBED_FALSE, now + 9000u);
    (void)asked(now + 9000u + (3u * LMQI));
    TEST_ASSERT_TRUE(forwards(4u, 0u, now + 9000u + (3u * LMQI)));
    TEST_ASSERT_FALSE(forwards(4u, 1u, now + 9000u + (3u * LMQI)));
    // "After its Other-Querier-Present Timer expires, it should begin sending General Queries."
    TEST_ASSERT_FALSE(asked(now + other - 1u));
    TEST_ASSERT_TRUE(asked(now + other));
    TEST_ASSERT_NULL(io()->query_out.group);
}

// RFC 9776 sec 7.3.1: "When in IGMPv1 mode, routers MUST send Periodic Queries with a Max Resp Code of 0 and truncated
// at the Group Address field (i.e., 8 bytes long) and MUST ignore Leave Group messages." RFC 9776 sec 7.3.1: "When in
// IGMPv2 mode, routers MUST send Periodic Queries truncated at the Group Address field (i.e., 8 bytes long)". RFC 9776
// sec 7.3.1: "They also MUST fill in the Max Response Time in the Max Resp Code field".
// RFC 9776 sec 6.6.2: "If a router receives an older version General Query, it MUST use the oldest version of IGMP on
// the network."
// RFC 9776 sec 7.3.1: "If any older versions of IGMP are present on routers, the querier MUST use the lowest version of
// IGMP present on the network."
// RFC 9776 sec 7.3.1: "This must be administratively assured; routers that desire to be compatible with IGMPv1 and
// IGMPv2 MUST have a configuration option to act in IGMPv1 or IGMPv2 compatibility modes."
// RFC 9777 sec 8.3.1: "If an MLDv1 router is present on the link, the Querier MUST use the lowest version of MLD
// present on the network."
// RFC 9777 sec 8.3.1: "Routers that desire to be compatible with MLDv1 MUST have a configuration option to act in MLDv1
// mode; if an MLDv1 router is present on the link, the system administrator must explicitly configure all MLDv2 routers
// to act in MLDv1 mode."
// RFC 9777 sec 8.3.1: "When in MLDv1 mode, the Querier MUST send periodic General Queries truncated at the Multicast
// Address field (i.e., 24 bytes long) and SHOULD also warn about receiving an MLDv2 Query (such warnings MUST be
// rate-limited)."
void test_an_older_router_on_the_network(void)
{
    static const embed_u8 v1[8] = {0x11u, 0u, 0xEEu, 0xFFu};
    static const embed_u8 v2[8] = {0x11u, 100u, 0xEEu, 0x9Bu};
    static const embed_u8 mld1[24] = {130u, 0u, 0u, 0u, 0x27u, 0x10u};
    on(4u, 1u);
    TEST_ASSERT_TRUE(asked(NOW));
    is_message(v1, 8u);
    on(4u, 2u);
    TEST_ASSERT_TRUE(asked(NOW));
    is_message(v2, 8u);
    on(6u, 1u);
    TEST_ASSERT_TRUE(asked(NOW));
    is_message(mld1, 24u);

    for (embed_u8 version = 1u; version <= 2u; version++)
    {
        settled(4u, version);
        const embed_u32 now = SETTLED + 1u;
        record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_REPORT_V2);
        record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_LEAVE);
        TEST_ASSERT_EQUAL(version == 2u, asked(now));
        TEST_ASSERT_EQUAL(version == 1u, forwards(4u, 0u, now + LMQT));
        if (version == 2u)
        {
            TEST_ASSERT_EQUAL_UINT16(8u, io()->query_out.len);
            TEST_ASSERT_EQUAL_UINT8(10u, io()->query_out.msg[1]);
        }
    }
}

// RFC 9776 sec 7.3.2: "In order to be compatible with older version hosts, IGMPv3 routers MUST operate in v1 and v2
// compatibility modes."
// RFC 9776 sec 7.3.2: "IGMPv3 BLOCK messages are ignored, as are source-lists in TO_EX() messages".
// RFC 9776 sec 8.13: "This value MUST be ([Robustness Variable] times [Query Interval]) plus [Query Response
// Interval]."
// RFC 9776 sec 7.3.2: "it SHOULD switch compatibility modes immediately."
void test_an_older_host_in_the_group(void)
{
    settled(4u, 0u);
    embed_u32 now = SETTLED + 1u;
    record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_REPORT_V2);
    record_at(4u, IDEMIP_IGMP_BLOCK, 1u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_TO_EX, 2u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(forwards(4u, 0u, now) && forwards(4u, 1u, now));
    TEST_ASSERT_FALSE(asked(now));
    record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_LEAVE);
    TEST_ASSERT_TRUE_MESSAGE(asked(now), "a Leave of IGMPv2 asks");

    // With a host of IGMPv1, which sends no Leave, no Leave counts.
    settled(4u, 0u);
    record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_REPORT_V1);
    record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_LEAVE);
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_FALSE(asked(now));
    // After the interval a BLOCK counts again.
    const embed_u32 present = (RV * QI) + QRI;
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now + present - 1u, IDEMIP_QUERIER_REPORT_NEW);
    while (asked(now + present))
    {
        // The General Queries that were due.
    }
    record_at(4u, IDEMIP_IGMP_BLOCK, 1u, now + present, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(asked(now + present));
    TEST_ASSERT_EQUAL_UINT8(1u, io()->query_out.msg[11]);
}

// RFC 9776 sec 6.4: "SSM-aware routers SHOULD ignore records that contain multicast addresses in the SSM address range
// if the record type is MODE_IS_EXCLUDE or CHANGE_TO_EXCLUDE_MODE. SSM-aware routers SHOULD ignore IGMPv1/IGMPv2 Report
// and IGMPv2 DONE messages that contain multicast addresses in the SSM address range, SHOULD NOT use such Reports to
// establish IP forwarding state". RFC 9777 sec 7.4: "SSM-aware routers SHOULD ignore records that contain multicast
// addresses in the SSM address range if the record type is MODE_IS_EXCLUDE or CHANGE_TO_EXCLUDE_MODE."
// RFC 9776 sec 6.4: "SSM-aware routers SHOULD ignore IGMPv1/IGMPv2 Report and IGMPv2 DONE messages that contain
// multicast addresses in the SSM address range, SHOULD NOT use such Reports to establish IP forwarding state, and MAY
// log an error if it receives such a message."
// RFC 9777 sec 7.4: "SSM-aware routers SHOULD ignore MLDv1 Report and DONE messages that contain multicast addresses in
// the SSM address range, SHOULD NOT use such Reports to establish IP forwarding state, and MAY log an error if it
// receives such a message."
// RFC 4607 sec 2: "It is meaningless for an application or host to request reception of datagrams sent to an SSM
// destination address G, as is supported in the any-source multicast model, without also specifying a corresponding
// source address, and routers MUST ignore any such request."
// RFC 4607 sec 5.2: "An SSM router MUST also conform to the IGMPv3/MLDv2 behavior described in [GMP-SSM]."
// RFC 4607 sec 5.2: "To comply with this specification, a router MUST treat ALL IANA-allocated SSM addresses with
// source-specific semantics."
// RFC 4607 sec 8: "As stated above, a router that receives a non-source-specific (e.g., IGMPv1 or IGMPv2 or MLDv1
// [RFC2710]) host report for a source-specific multicast destination address MUST ignore these reports."
// RFC 4604 sec 3: "An SSM-aware router MAY have a configuration option to apply SSM semantics to addresses other than
// the IANA-allocated range, but if such an option exists, it MUST default to the IANA-allocated range."
// RFC 4604 sec 3.1: "A router SHOULD ignore a group record of either of the following types if it refers to an SSM
// destination address: - MODE_IS_EXCLUDE Current-State Record - CHANGE_TO_EXCLUDE_MODE Filter-Mode-Change Record A
// router MAY choose to log an error in either case."
// RFC 4604 sec 3.5: "A router SHOULD ignore all such reports and specifically SHOULD NOT use them to establish IP
// forwarding state."
// RFC 4604 sec 3.7: "A router SHOULD ignore all such messages in the source- specific address range and MAY log an
// error (MODIFICATION)."
// RFC 4607 sec 5.2: "A router that receives such a non-source-specific request for data in the SSM range MUST NOT use
// the request to establish forwarding state"
void test_a_group_of_ssm_has_named_sources_alone(void)
{
#if IDEMIP_ENABLE_SSM
    static const embed_u8 ssm[2][16] = {{232u, 1u, 2u, 3u}, {0xFFu, 0x3Eu, [15] = 0x77u}};
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        settled(version, 0u);
        const embed_u32 now = SETTLED + 1u;
        embed_u8 kept[16];
        embed_u8 *const group = g_group[version == 6u];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = kept, .src = group, .bytes = 16u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = group, .src = ssm[version == 6u], .bytes = 16u);
        record_at(version, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
        record_at(version, IDEMIP_IGMP_TO_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
        record_at(version, 0u, 0u, now, IDEMIP_QUERIER_REPORT_V2);
        const embed_bool before = forwards(version, 0u, now);
        record_at(version, IDEMIP_IGMP_ALLOW, 1u, now, IDEMIP_QUERIER_REPORT_NEW);
        const embed_bool after = forwards(version, 0u, now);
        const embed_bool other = forwards(version, 1u, now);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = group, .src = kept, .bytes = 16u);
        TEST_ASSERT_FALSE(before);
        TEST_ASSERT_TRUE(after);
        TEST_ASSERT_FALSE(other);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_SSM is 0");
#endif
}

// The wait is the time to the first of the timers, of each kind.
void test_the_wait_has_each_timer(void)
{
    const embed_u32 now = SETTLED + 1u;
    settled(4u, 0u);
    // The General Query is the first one, and then the Source Timer or the Group Timer of a group with no other.
    TEST_ASSERT_EQUAL_UINT32(QI - 1u, waits(now));
    record_at(4u, IDEMIP_IGMP_IS_IN, 1u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_BLOCK, 1u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_EQUAL_UINT32(0u, waits(now));
    TEST_ASSERT_TRUE(asked(now));
    TEST_ASSERT_EQUAL_UINT32(LMQI, waits(now));
    TEST_ASSERT_TRUE(asked(now + LMQI));
    TEST_ASSERT_FALSE(asked(now + LMQI));
    TEST_ASSERT_EQUAL_UINT32(LMQT - LMQI, waits(now + LMQI));

    // With another querier the timers of the groups are all that is left.
    settled(4u, 0u);
    hears(EMBED_NULL, 1u, 0u, EMBED_FALSE, now);
    const embed_u32 other = (3u * 60000u) + (QRI / 2u);
    record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_REPORT_V1);
    record_at(4u, 0u, 0u, now, IDEMIP_QUERIER_REPORT_V2);
    TEST_ASSERT_EQUAL_UINT32(other, waits(now));
    hears(EMBED_NULL, 1u, 0u, EMBED_FALSE, now + 100000u);
    // The Older Host Present Interval ends in front of the Group Timer.
    TEST_ASSERT_EQUAL_UINT32((3u * 60000u) + QRI - 100000u, waits(now + 100000u));
    TEST_ASSERT_FALSE(asked(now + (3u * 60000u) + QRI));
    TEST_ASSERT_EQUAL_UINT32(QRI, waits(now + (3u * 60000u) + QRI));
    hears(g_group[0], 1u, 0u, EMBED_FALSE, now + (3u * 60000u) + QRI);
    TEST_ASSERT_EQUAL_UINT32(3u * LMQI, waits(now + (3u * 60000u) + QRI));
}

// A group that asks while another router takes over sends no more queries of its own.
void test_a_new_querier_ends_the_queries_of_this_one(void)
{
    settled(4u, 0u);
    const embed_u32 now = SETTLED + 1u;
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(asked(now));
    hears(EMBED_NULL, 1u, 0u, EMBED_FALSE, now + 1u);
    TEST_ASSERT_FALSE(asked(now + LMQI));
    TEST_ASSERT_FALSE(asked(now + LMQI));
}

// With a router of IGMPv1 on the network nobody reads a specific Query, and with one of IGMPv2 nobody reads its
// sources.
void test_an_older_router_gets_no_query_that_it_does_not_know(void)
{
    for (embed_u8 version = 1u; version <= 2u; version++)
    {
        settled(4u, version);
        const embed_u32 now = SETTLED + 1u;
        record_at(4u, IDEMIP_IGMP_IS_IN, 3u, now, IDEMIP_QUERIER_REPORT_NEW);
        record_at(4u, IDEMIP_IGMP_BLOCK, 3u, now, IDEMIP_QUERIER_REPORT_NEW);
        TEST_ASSERT_FALSE(asked(now));
        TEST_ASSERT_TRUE(waits(now) != 0u);
    }
}

// Operands that name nothing, and a borrow that nobody cleared.
void test_the_querier_refuses_what_it_cannot_read(void)
{
    on(4u, 0u);
    embed_u8 address[16] = {0u};
    const QuerierRecordArgs good = {
        .group = g_group[0], .sources = address, .now_ms = NOW, .ip_version = 4u, .type = 1u};
    QuerierRecordArgs bad[8] = {good, good, good, good, good, good, good, good};
    bad[0].group = EMBED_NULL;
    bad[1].sources = EMBED_NULL;
    bad[1].nsrc = 1u;
    bad[2].type = 0u;
    bad[3].type = 7u;
    bad[4].netif = IDEMIP_NETIF_COUNT;
    bad[5].ip_version = 5u;
    bad[6].ip_version = 6u; // that part does not run there
    bad[7].report = (IdemIpQuerierReport)9;
    for (unsigned i = 0u; i < 8u; i++)
    {
        io()->record_args = bad[i];
        Querier.record(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    const QuerierFindArgs find = {.group = g_group[0], .source = address, .ip_version = 4u};
    QuerierFindArgs lost[3] = {find, find, find};
    lost[0].group = EMBED_NULL;
    lost[1].source = EMBED_NULL;
    lost[2].ip_version = 0u;
    for (unsigned i = 0u; i < 3u; i++)
    {
        io()->find_args = lost[i];
        Querier.find(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        TEST_ASSERT_FALSE(io()->view.forward);
    }
    // Each row has a group, so one more has no place. A group that ends frees its row.
    for (embed_u8 i = 0u; i <= IDEMIP_QUERIER_GROUPS; i++)
    {
        embed_u8 group[16] = {231u, 9u, 9u, i};
        io()->record_args = good;
        io()->record_args.group = group;
        io()->record_args.type = (embed_u8)IDEMIP_IGMP_IS_EX;
        Querier.record(work);
        TEST_ASSERT_EQUAL_INT((i < IDEMIP_QUERIER_GROUPS) ? IDEMIP_OK : IDEMIP_BUSY, io()->status);
    }
    io()->if_args = (QuerierIfArgs){.now_ms = NOW, .ip_version = 4u};
    Querier.if_set(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    io()->record_args = good;
    Querier.record(work);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "the router part is off");
    mmgr_buf_zero(work, IDEMIP_QUERIER_BORROW);
    Querier.tick(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Querier.wait(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Querier.bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Querier.if_set(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Querier.message(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    Querier.query(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// --- the messages of the hosts ---------------------------------------------------------------------------------------

static embed_u8 g_msg[256];
static const embed_u8 g_from[2][16] = {{10u, 0u, 0u, 9u}, {0xFEu, 0x80u, [15] = 9u}};

static void hears_message(embed_u8 version, embed_word len, const embed_u8 *from, embed_u32 now)
{
    io()->message_args =
        (QuerierMessageArgs){.msg = g_msg, .from = from, .now_ms = now, .len = len, .ip_version = version};
    Querier.message(work);
}

// One record at @p at, with @p words of auxiliary data. Returns the end of it.
static embed_word put_record(embed_word at, embed_u8 version, embed_u8 type, unsigned set, embed_u8 words)
{
    const embed_word width = (version == 4u) ? 4u : 16u;
    embed_u8 *const r = g_msg + at;
    r[0] = type;
    r[1] = words;
    r[2] = 0u;
    r[3] = (embed_u8)list(r + 4u + width, version, set);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = r + 4, .src = g_group[version == 6u], .bytes = width);
    return (embed_word)(at + 4u + width + (r[3] * width) + (words * 4u));
}

static embed_word report(embed_u8 version, embed_u8 records)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_msg, .val = 0xFF, .bytes = EMBED_SIZEOF(g_msg));
    mmgr_buf_zero(g_msg, 8u);
    g_msg[0] = (version == 4u) ? (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V3 : (embed_u8)IDEMIP_ICMP6_MLD2_REPORT;
    g_msg[7] = records;
    return 8u;
}

// RFC 9776 sec 4.2.11: "implementations of IGMPv3 MUST NOT include any auxiliary data (i.e., MUST set the Aux Data Len
// field to zero) in any transmitted Group Record and MUST ignore any auxiliary data present in any received Group
// Record." RFC 9776 sec 4.2.13: "Unrecognized Record Type values MUST be silently ignored." RFC 9777 sec 5.2.13:
// "Multicast Address Records with an unrecognized Record Type value MUST be silently ignored, with the rest of the
// report being processed."
// RFC 9777 sec 5.2.11: "Therefore, implementations of MLDv2 MUST NOT include any auxiliary data (i.e., MUST set the Aux
// Data Len field to zero) in any transmitted Multicast Address Record and MUST ignore any such data present in any
// received Multicast Address Record."
void test_a_report_with_more_than_the_router_reads(void)
{
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        const embed_u32 now = SETTLED + 1u;
        settled(version, 0u);
        embed_word end = report(version, 4u);
        end = put_record(end, version, IDEMIP_IGMP_ALLOW, 1u, 2u);
        end = put_record(end, version, 7u, 2u, 0u);
        end = put_record(end, version, 0u, 2u, 0u);
        end = put_record(end, version, IDEMIP_IGMP_ALLOW, 4u, 0u);
        hears_message(version, end + 12u, g_from[version == 6u], now); // and octets behind the last record
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_TRUE(forwards(version, 0u, now));
        TEST_ASSERT_FALSE(forwards(version, 1u, now));
        TEST_ASSERT_TRUE(forwards(version, 2u, now));
        TEST_ASSERT_FALSE(forwards(version, 3u, now));

        // A record that the message cuts off changes nothing, at its fields and at its sources.
        const embed_word width = (version == 4u) ? 4u : 16u;
        for (embed_word cut = 1u; cut <= 2u * width; cut += width)
        {
            settled(version, 0u);
            end = put_record(report(version, 2u), version, IDEMIP_IGMP_ALLOW, 1u, 0u);
            const embed_word last = put_record(end, version, IDEMIP_IGMP_ALLOW, 2u, 0u);
            hears_message(version, last - cut, g_from[version == 6u], now);
            TEST_ASSERT_TRUE(forwards(version, 0u, now));
            TEST_ASSERT_FALSE(forwards(version, 1u, now));
        }
    }
}

// A record that the rules of SSM refuse, ahead of one of another group.
// RFC 4604 sec 3.1: "It MUST process any other group records within the same report."
void test_a_record_that_ssm_refuses_leaves_the_rest_of_its_report(void)
{
#if IDEMIP_ENABLE_SSM
    static const embed_u8 ssm[2][16] = {{232u, 1u, 2u, 3u}, {0xFFu, 0x3Eu, [15] = 0x77u}};
    static const embed_u8 refused[2] = {IDEMIP_IGMP_IS_EX, IDEMIP_IGMP_TO_EX};
    const embed_u32 now = SETTLED + 1u;
    for (unsigned c = 0u; c < 4u; c++)
    {
        const embed_u8 version = (c < 2u) ? 4u : 6u;
        const embed_word width = (version == 4u) ? 4u : 16u;
        settled(version, 0u);
        const embed_word first = report(version, 2u);
        const embed_word second = put_record(first, version, refused[c & 1u], 0u, 0u);
        const embed_word end = put_record(second, version, refused[c & 1u], 0u, 0u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + first + 4, .src = ssm[version == 6u], .bytes = width);
        hears_message(version, end, g_from[version == 6u], now);
        TEST_ASSERT_TRUE(forwards(version, 0u, now));
        embed_u8 source[16];
        (void)list(source, version, 1u);
        io()->find_args =
            (QuerierFindArgs){.group = ssm[version == 6u], .source = source, .now_ms = now, .ip_version = version};
        Querier.find(work);
        TEST_ASSERT_FALSE(io()->view.forward);
    }
#else
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_SSM is 0");
#endif
}

// RFC 9777 sec 5.2.14: "routers MUST silently discard a message that is not sent with a valid link-local address,
// without taking any action on the contents of the packet."
// RFC 3590 sec 4: "Routers receiving an MLD Report or Done message with the unspecified address as the IPv6 source
// address MUST silently discard the packet without taking any action on the packets contents."
void test_a_report_of_mld_needs_a_link_local_source(void)
{
    // The last one has the first octet of a link-local address, and is a site-local one (RFC 4291 sec 2.5.7).
    static const embed_u8 other[3][16] = {{0u}, {0x20u, 1u, 0x0Du, 0xB8u, [15] = 9u}, {0xFEu, 0xC0u, [15] = 9u}};
    const embed_u32 now = SETTLED + 1u;
    settled(6u, 0u);
    const embed_word end = put_record(report(6u, 1u), 6u, IDEMIP_IGMP_IS_EX, 0u, 0u);
    for (unsigned i = 0u; i < 3u; i++)
    {
        hears_message(6u, end, other[i], now);
        TEST_ASSERT_FALSE(forwards(6u, 0u, now));
    }
    hears_message(6u, end, g_from[1], now);
    TEST_ASSERT_TRUE(forwards(6u, 0u, now));
}

// The older messages of the two protocols, a type that no version has, and one that is too short.
//
// RFC 9776 sec 6: "In order to remain backward compatible with older IGMP systems, IGMPv3 multicast routers MUST also
// implement versions 1 and 2 of the protocol (see Section 7)."
// RFC 9777 sec 8.3.2: "In order to be compatible with MLDv1 hosts, MLDv2 routers MUST operate in version 1
// compatibility mode." RFC 9776 sec 7.3.1: "It is RECOMMENDED that implementations provide a configuration option to
// disable use of compatibility mode to allow networks to operate only in SSM mode." RFC 9776 sec 7.3.1: "This
// configuration option SHOULD be disabled by default." RFC 9777 sec 8.3.1: "It is RECOMMENDED that implementations
// provide a configuration option to disable use of compatibility mode to allow networks to operate only in SSM mode."
// RFC 9777 sec 8.3.1: "This configuration option SHOULD be disabled by default."
// RFC 2710 sec 6: "To be valid, the Done message MUST come from a link-local IPv6 Source Address, be at least 24 octets
// long, and have a correct MLD checksum."
void test_the_older_messages_of_a_host(void)
{
    const embed_u32 now = SETTLED + 1u;
    static const embed_u8 joins[3] = {(embed_u8)IDEMIP_IGMP_TYPE_REPORT_V1, (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2,
                                      (embed_u8)IDEMIP_ICMP6_MLD_REPORT};
    for (unsigned i = 0u; i < 3u; i++)
    {
        const embed_u8 version = (i < 2u) ? 4u : 6u;
        const embed_word group_at = (version == 4u) ? 4u : 8u;
        const embed_word width = (version == 4u) ? 4u : 16u;
        for (unsigned off = 0u; off < 2u; off++)
        {
            settled(version, 0u);
            io()->if_args.compat_off = (embed_bool)(off != 0u);
            io()->if_args.now_ms = now;
            Querier.if_set(work);
            while (asked(now))
            {
                // The first General Query.
            }
            mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + group_at, .src = g_group[version == 6u], .bytes = width);
            g_msg[0] = 0x99u;
            hears_message(version, group_at + width, g_from[version == 6u], now);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
            TEST_ASSERT_FALSE(forwards(version, 0u, now));
            g_msg[0] = joins[i];
            hears_message(version, (embed_word)(group_at + width - 1u), g_from[version == 6u], now);
            TEST_ASSERT_FALSE(forwards(version, 0u, now));
            hears_message(version, group_at + width, g_from[version == 6u], now);
            TEST_ASSERT_EQUAL(off == 0u, forwards(version, 0u, now));
            g_msg[0] = (version == 4u) ? (embed_u8)IDEMIP_IGMP_TYPE_LEAVE : (embed_u8)IDEMIP_ICMP6_MLD_DONE;
            hears_message(version, group_at + width, g_from[version == 6u], now);
            TEST_ASSERT_EQUAL(off == 0u && i != 0u, asked(now));
        }
    }
    // A group of the link alone has no row, because no router forwards it.
    settled(4u, 0u);
    embed_u8 link[16] = {224u, 0u, 0u, 251u};
    mmgr_buf_zero(g_msg, 8u);
    g_msg[0] = (embed_u8)IDEMIP_IGMP_TYPE_REPORT_V2;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + 4, .src = link, .bytes = 4u);
    hears_message(4u, 8u, g_from[0], now);
    io()->find_args = (QuerierFindArgs){.group = link, .source = g_from[0], .now_ms = now, .ip_version = 4u};
    Querier.find(work);
    TEST_ASSERT_FALSE(io()->view.forward);
}

// The intervals of a person, in the codes of the two protocols. A code that is too short for the value has the most.
//
// RFC 9776 sec 8.14.2: "The Query Interval MUST be equal to or longer than the Max Response Time inserted in General
// Query Messages." RFC 9777 sec 9.14.2: "The value of the Query Interval MUST be equal to or greater than the Maximum
// Response Delay used to calculate the Maximum Response Code inserted in General Query Messages." RFC 9777 sec 8.3.1:
// "The Querier MUST also fill in the Maximum Response Delay in the Maximum Response Code field, i.e., the exponential
// algorithm described in Section 5.1.3 is not used."
void test_the_intervals_of_a_person_in_their_codes(void)
{
    typedef struct
    {
        embed_u32 interval_ms;
        embed_u32 response_ms;
        embed_u8 ip_version;
        embed_u8 version;
        embed_u16 code;
        embed_u8 qqic;
    } Case;
    static const Case cases[] = {
        {200000u, 20000u, 4u, 0u, 0x89u, 0x89u},   {200000u, 40000u, 4u, 0u, 0x99u, 0x89u},
        {40000000u, 20000u, 4u, 0u, 0x89u, 0xFFu}, {200000u, 40000u, 6u, 0u, 0x8388u, 0x89u},
        {200000u, 20000u, 6u, 0u, 20000u, 0x89u},  {200000u, 40000u, 4u, 2u, 255u, 0u},
        {200000u, 90000u, 6u, 1u, 0xFFFFu, 0u},    {20000u, 20000u, 4u, 0u, 0x89u, 20u},
    };
    for (unsigned i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const Case *const c = &cases[i];
        Querier.clear(work);
        io()->if_args = (QuerierIfArgs){.now_ms = NOW,
                                        .interval_ms = c->interval_ms,
                                        .response_ms = c->response_ms,
                                        .ip_version = c->ip_version,
                                        .version = c->version,
                                        .on = EMBED_TRUE};
        Querier.if_set(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        TEST_ASSERT_TRUE(asked(NOW));
        const embed_u8 *const m = io()->query_out.msg;
        // Explicit cast narrows the read to its width.
        const embed_u16 code = (c->ip_version == 4u) ? m[1]
                                                     : (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                             .src = m + 4, .width = MMGR_ENDIAN_16);
        TEST_ASSERT_EQUAL_HEX16(c->code, code);
        if (c->version == 0u)
        {
            TEST_ASSERT_EQUAL_HEX8(c->qqic, m[(c->ip_version == 4u) ? 9u : 25u]);
        }
    }
    io()->if_args.interval_ms = 20000u;
    io()->if_args.response_ms = 20001u;
    Querier.if_set(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// A router keeps no row for a group that never leaves its link, and one for each other group.
void test_a_group_of_one_link_has_no_row(void)
{
    static const struct
    {
        embed_u8 ip_version;
        embed_u8 group[4];
        embed_bool kept;
    } cases[] = {
        {4u, {224u, 0u, 0u, 251u}, EMBED_FALSE}, {4u, {224u, 0u, 1u, 1u}, EMBED_TRUE},
        {4u, {224u, 1u, 0u, 1u}, EMBED_TRUE},    {4u, {239u, 0u, 0u, 1u}, EMBED_TRUE},
        {4u, {192u, 0u, 2u, 1u}, EMBED_FALSE},   {6u, {0xFFu, 1u}, EMBED_FALSE},
        {6u, {0xFFu, 2u}, EMBED_FALSE},          {6u, {0xFFu, 5u}, EMBED_TRUE},
        {6u, {0x20u, 0x0Eu}, EMBED_FALSE},
    };
    const embed_u32 now = SETTLED + 1u;
    for (unsigned i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const embed_u8 version = cases[i].ip_version;
        const embed_word width = (version == 4u) ? 4u : 16u;
        settled(version, 0u);
        const embed_word end = put_record(report(version, 1u), version, IDEMIP_IGMP_IS_EX, 0u, 0u);
        embed_u8 group[16] = {0u};
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = group, .src = cases[i].group, .bytes = 4u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_msg + 12, .src = group, .bytes = width);
        hears_message(version, end, g_from[version == 6u], now);
        io()->find_args =
            (QuerierFindArgs){.group = group, .source = g_from[version == 6u], .now_ms = now, .ip_version = version};
        Querier.find(work);
        TEST_ASSERT_EQUAL(cases[i].kept, io()->view.forward);
    }
}

// A group in EXCLUDE with a source that a host named. A TO_IN of nothing asks about the group, and about the source.
//
// RFC 9776 sec 6.6.3.2: "The first one has the "Suppress Router-Side Processing" bit set and contains all the sources
// with retransmission state and timers greater than LMQT."
void test_a_leave_asks_about_the_group_and_its_sources(void)
{
    const embed_u32 now = SETTLED + 1u;
    settled(4u, 0u);
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_ALLOW, 1u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(asked(now));
    TEST_ASSERT_EQUAL_UINT16(12u, io()->query_out.len);
    TEST_ASSERT_TRUE(asked(now));
    TEST_ASSERT_EQUAL_UINT16(16u, io()->query_out.len);
    TEST_ASSERT_FALSE(asked(now));
    // The part stops, and its rows have no timer any more.
    io()->if_args = (QuerierIfArgs){.now_ms = now, .ip_version = 4u};
    Querier.if_set(work);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, waits(now));
}

// Operands of a Query and of a message that name nothing.
void test_a_query_or_a_message_that_names_nothing(void)
{
    settled(4u, 0u);
    embed_u8 octets[16] = {10u, 0u, 0u, 1u};
    const QuerierQueryArgs good = {.group = g_group[0], .from = octets, .own = octets, .ip_version = 4u};
    QuerierQueryArgs bad[7] = {good, good, good, good, good, good, good};
    bad[0].from = EMBED_NULL;
    bad[1].own = EMBED_NULL;
    bad[2].nsrc = 1u;
    bad[3].nsrc = 1u;
    bad[3].sources = octets;
    bad[3].group = EMBED_NULL;
    bad[4].ip_version = 6u;
    bad[5].netif = IDEMIP_NETIF_COUNT;
    bad[6].ip_version = 0u;
    for (unsigned i = 0u; i < 7u; i++)
    {
        io()->query_args = bad[i];
        Querier.query(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    const QuerierMessageArgs message = {.msg = g_msg, .from = octets, .len = 12u, .ip_version = 4u};
    QuerierMessageArgs lost[5] = {message, message, message, message, message};
    lost[0].msg = EMBED_NULL;
    lost[1].from = EMBED_NULL;
    lost[2].len = 7u;
    lost[3].ip_version = 6u;
    lost[4].netif = IDEMIP_NETIF_COUNT;
    for (unsigned i = 0u; i < 5u; i++)
    {
        io()->message_args = lost[i];
        Querier.message(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    // With no send path this router has no address, so no Query of another router counts.
    mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
    g_msg[0] = (embed_u8)IDEMIP_IGMP_TYPE_QUERY;
    io()->message_args = message;
    io()->message_args.now_ms = SETTLED + 1u;
    Querier.message(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_TRUE(asked(SETTLED + QI));
}

// A group with more sources than a row has. In INCLUDE it becomes a group of each source, so no listener loses one. In
// EXCLUDE a source with no record is forwarded.
void test_a_group_with_more_sources_than_a_row(void)
{
    const embed_u32 now = SETTLED + 1u;
    for (unsigned start_exclude = 0u; start_exclude < 2u; start_exclude++)
    {
        settled(4u, 0u);
        if (start_exclude != 0u)
        {
            record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
        }
        embed_u8 sources[(IDEMIP_QUERIER_SOURCES + 1u) * 4u];
        for (embed_u8 i = 0u; i <= IDEMIP_QUERIER_SOURCES; i++)
        {
            const embed_u8 one[4] = {198u, 51u, 100u, i};
            EMBED_CALL(memor.cpy, MemoriaCfg, .dst = sources + (i * 4u), .src = one, .bytes = 4u);
        }
        io()->record_args = (QuerierRecordArgs){.group = g_group[0],
                                                .sources = sources,
                                                .now_ms = now,
                                                .nsrc = IDEMIP_QUERIER_SOURCES,
                                                .ip_version = 4u,
                                                .type = (embed_u8)IDEMIP_IGMP_ALLOW};
        Querier.record(work);
        TEST_ASSERT_EQUAL(start_exclude != 0u, forwards(4u, 0u, now));
        io()->record_args.nsrc = IDEMIP_QUERIER_SOURCES + 1u;
        Querier.record(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
        for (embed_u8 i = 0u; i <= IDEMIP_QUERIER_SOURCES; i++)
        {
            io()->find_args =
                (QuerierFindArgs){.group = g_group[0], .source = sources + (i * 4u), .now_ms = now, .ip_version = 4u};
            Querier.find(work);
            TEST_ASSERT_TRUE(io()->view.forward);
        }
        TEST_ASSERT_TRUE(forwards(4u, 0u, now));
        TEST_ASSERT_TRUE(forwards(4u, 0u, now + GMI - 1u));
        TEST_ASSERT_FALSE(forwards(4u, 0u, now + GMI));
    }
}

// A router that is not the querier changes the state by the same rows, and it asks nothing.
// RFC 2710 sec 4: "Routers in Non-Querier state MUST ignore Done messages."
void test_a_router_that_is_not_the_querier_asks_nothing(void)
{
    const embed_u32 now = SETTLED + 1u;
    static const embed_u8 types[] = {IDEMIP_IGMP_BLOCK, IDEMIP_IGMP_TO_IN, IDEMIP_IGMP_TO_EX};
    for (unsigned i = 0u; i < 2u * EMBED_SIZEOF(types); i++)
    {
        settled(4u, 0u);
        hears(EMBED_NULL, 1u, 0u, EMBED_FALSE, now);
        record_at(4u, (i < EMBED_SIZEOF(types)) ? IDEMIP_IGMP_IS_IN : IDEMIP_IGMP_IS_EX, 3u, now,
                  IDEMIP_QUERIER_REPORT_NEW);
        record_at(4u, IDEMIP_IGMP_ALLOW, 3u, now, IDEMIP_QUERIER_REPORT_NEW);
        record_at(4u, types[i % EMBED_SIZEOF(types)], 1u, now, IDEMIP_QUERIER_REPORT_NEW);
        TEST_ASSERT_FALSE(asked(now));
        TEST_ASSERT_TRUE(forwards(4u, 0u, now + 10000u));
    }
}

// A second Leave while the router asks. The Group Timer is at LMQT already, so the queries do not start again.
//
// RFC 9776 sec 6.6.1: "When a router sends or receives a query with a clear Suppress Router-Side Processing flag, it
// must update its timers to reflect the correct timeout values for the group or sources being queried."
void test_a_second_leave_does_not_make_the_time_longer(void)
{
    const embed_u32 now = SETTLED + 1u;
    settled(4u, 0u);
    record_at(4u, IDEMIP_IGMP_IS_EX, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now, IDEMIP_QUERIER_REPORT_NEW);
    record_at(4u, IDEMIP_IGMP_TO_IN, 0u, now + 500u, IDEMIP_QUERIER_REPORT_NEW);
    TEST_ASSERT_TRUE(forwards(4u, 0u, now + LMQT - 1u));
    TEST_ASSERT_FALSE(forwards(4u, 0u, now + LMQT));

    // The Query of another router lowers what it names, and a timer that is lower stays.
    settled(4u, 0u);
    hears(EMBED_NULL, 1u, 0u, EMBED_FALSE, now);
    record_at(4u, IDEMIP_IGMP_IS_IN, 3u, now, IDEMIP_QUERIER_REPORT_NEW);
    hears(g_group[0], 1u, 1u, EMBED_FALSE, now);
    hears(g_group[0], 1u, 1u, EMBED_FALSE, now + 1000u);
    TEST_ASSERT_FALSE(forwards(4u, 0u, now + (3u * LMQI)));
    TEST_ASSERT_TRUE(forwards(4u, 1u, now + (3u * LMQI)));
    // A Query of the group finds a group with no Group Timer.
    hears(g_group[0], 1u, 0u, EMBED_FALSE, now + 1000u);
    TEST_ASSERT_TRUE(forwards(4u, 1u, now + 100000u));
}

// The part of one interface stops, and the groups of the other parts stay.
void test_a_part_that_stops_takes_its_own_groups(void)
{
    const embed_u32 now = NOW + 1u;
    Querier.clear(work);
    for (unsigned part = 0u; part < 4u; part++)
    {
        const embed_u8 version = ((part & 1u) != 0u) ? 6u : 4u;
        io()->if_args =
            (QuerierIfArgs){.now_ms = NOW, .netif = (embed_u8)(part >> 1), .ip_version = version, .on = EMBED_TRUE};
        Querier.if_set(work);
        io()->record_args = (QuerierRecordArgs){.group = g_group[version == 6u],
                                                .now_ms = now,
                                                .netif = (embed_u8)(part >> 1),
                                                .ip_version = version,
                                                .type = (embed_u8)IDEMIP_IGMP_IS_EX};
        Querier.record(work);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    }
    io()->if_args = (QuerierIfArgs){.now_ms = now, .netif = 0u, .ip_version = 4u};
    Querier.if_set(work);
    for (unsigned part = 0u; part < 4u; part++)
    {
        const embed_u8 version = ((part & 1u) != 0u) ? 6u : 4u;
        io()->find_args = (QuerierFindArgs){.group = g_group[version == 6u],
                                            .source = g_from[version == 6u],
                                            .now_ms = now,
                                            .netif = (embed_u8)(part >> 1),
                                            .ip_version = version};
        Querier.find(work);
        TEST_ASSERT_EQUAL(part != 0u, io()->view.forward);
    }
    // The first version of MLD is one that has a Done, so the version 1 of a person means another thing there.
    settled(6u, 1u);
    record_at(6u, 0u, 0u, SETTLED + 1u, IDEMIP_QUERIER_REPORT_V2);
    record_at(6u, 0u, 0u, SETTLED + 1u, IDEMIP_QUERIER_LEAVE);
    TEST_ASSERT_TRUE(asked(SETTLED + 1u));
    TEST_ASSERT_EQUAL_UINT16(24u, io()->query_out.len);
}

// A Query of another version than the one that a person set is told one time in each Query Interval.
// RFC 9776 sec 7.3.1: "They SHOULD also warn about receiving an IGMPv2 or IGMPv3 query, although such warnings MUST be
// rate-limited."
// RFC 9776 sec 7.3.1: "When in IGMPv2 mode, routers MUST send Periodic Queries truncated at the Group Address field
// (i.e., 8 bytes long) and SHOULD also warn about receiving an IGMPv3 query (such warnings MUST be rate-limited)."
// RFC 9777 sec 8.3.1: "If a router is not explicitly configured to use MLDv1 and receives an MLDv1 General Query, it
// SHOULD log a warning."
void test_a_query_of_another_version_is_told(void)
{
    for (embed_u8 version = 4u; version <= 6u; version += 2u)
    {
        const embed_u8 most = (version == 4u) ? 2u : 1u;
        const embed_word tail = (version == 4u) ? 8u : 24u;
        for (embed_u8 set = 0u; set <= most; set++)
        {
            for (embed_u8 heard = 0u; heard <= most; heard++)
            {
                settled(version, set);
                mmgr_buf_zero(g_msg, EMBED_SIZEOF(g_msg));
                g_msg[0] = (version == 4u) ? (embed_u8)IDEMIP_IGMP_TYPE_QUERY : (embed_u8)IDEMIP_ICMP6_MLD_QUERY;
                g_msg[1] = (version == 4u && heard != 1u) ? 100u : 0u;
                const embed_word len = (embed_word)(tail + ((heard == 0u) ? 4u : 0u));
                const embed_u32 now = SETTLED + 1u;
                hears_message(version, len, g_from[version == 6u], now);
                TEST_ASSERT_EQUAL(heard != set, io()->warn);
                hears_message(version, len, g_from[version == 6u], now + QI - 1u);
                TEST_ASSERT_FALSE(io()->warn);
                hears_message(version, len, g_from[version == 6u], now + QI);
                TEST_ASSERT_EQUAL(heard != set, io()->warn);
            }
        }
    }
}
