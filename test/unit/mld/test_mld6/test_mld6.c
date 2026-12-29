// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for mld6. The first section tests the storage contract, on the model of test_phy:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. a canary past IDEMIP_MLD6_BORROW is intact after every case
//   5. the published offset map is ordered, aligned, and does not overlap
//   6. clear zeroes the regions, and a borrow no one cleared is refused
//
// The second section holds the RFC 2710 machine of the MLDv1 Host Compatibility Mode, and the third
// the RFC 9777 listener in its RFC 5790 lightweight form.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/mld/mld6.h"

#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each so
// a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_MLD6_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_MLD6_BORROW + 16))
static embed_u8 *work_b;

// The span clear owns: the context and the group table.
#define STATE_OFF ((embed_word)IDEMIP_MLD6_OFF_CTX)
#define TABLE_OFF ((embed_word)IDEMIP_MLD6_OFF_GROUPS)
#define STATE_END ((embed_word)IDEMIP_MLD6_OFF_END)

// RFC 4291 sec 2.7.1: the link-local scope all-nodes address, which RFC 2710 sec 4 excludes from the
// delay timers a General Query sets, and one solicited-node address a node does listen to.
static const embed_u8 g_all_nodes[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_group[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xFF, 0x00, 0x00, 0x01};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_MLD6_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_MLD6_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_MLD6_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_MLD6_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_mld6);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_mld6);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// Every entry, in namespace order, so a new one added to Mld6Ns is added here too.
static void call_every_entry(embed_u8 *w)
{
    Mld6.clear(w);
    Mld6.join(w);
    Mld6.leave(w);
    Mld6.listen(w);
    Mld6.find(w);
    Mld6.query_in(w);
    Mld6.report_in(w);
    Mld6.tick(w);
    Mld6.write(w);
    Mld6.resend(w);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The borrow IS the instance, and the operand block is in it, so two tables share no byte at all.
// This is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    Mld6.clear(work_a);
    Mld6.clear(work_b);

    IDEMIP_MLD6_IO(work_a)->group_args.group = g_group;
    IDEMIP_MLD6_IO(work_a)->query_args.max_resp_ms = 10000u;
    IDEMIP_MLD6_IO(work_b)->group_args.group = g_all_nodes;
    IDEMIP_MLD6_IO(work_b)->query_args.max_resp_ms = 1u;

    TEST_ASSERT_EQUAL_PTR(g_group, IDEMIP_MLD6_IO(work_a)->group_args.group);
    TEST_ASSERT_EQUAL_UINT32(10000u, IDEMIP_MLD6_IO(work_a)->query_args.max_resp_ms);
    TEST_ASSERT_EQUAL_PTR(g_all_nodes, IDEMIP_MLD6_IO(work_b)->group_args.group);
    TEST_ASSERT_EQUAL_UINT32(1u, IDEMIP_MLD6_IO(work_b)->query_args.max_resp_ms);
}

// A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry
// this module has.
void test_clear_on_one_borrow_leaves_the_other_untouched(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + STATE_OFF, .val = 0xC3, .bytes = STATE_END - STATE_OFF);
    IDEMIP_MLD6_IO(work_b)->group_args.netif = 1u;

    Mld6.clear(work_a);

    for (embed_word i = STATE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[i], "clear on one borrow wrote into another");
    }
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_b)->group_args.netif);
}

// --- the published map -------------------------------------------------------

// The map is public so a reader can place every region without opening the .c. The table starts where
// the context region ends, so nothing overlaps and nothing is unreachable.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_MLD6_OFF_IO);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_MLD6_OFF_CTX >= EMBED_SIZEOF(Mld6Io),
                             "the context starts inside the operand block");
    TEST_ASSERT_TRUE_MESSAGE(TABLE_OFF >= (embed_word)IDEMIP_MLD6_OFF_CTX, "the group table starts before the context");
    TEST_ASSERT_EQUAL_UINT(TABLE_OFF + ((embed_word)IDEMIP_MLD6_GROUPS << IDEMIP_MLD6_ENTRY_SHIFT),
                           (embed_word)IDEMIP_MLD6_OFF_REPORT);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_MLD6_OFF_REPORT + IDEMIP_MLD6_REPORT_ROOM, STATE_END);
    TEST_ASSERT_TRUE_MESSAGE(STATE_END <= (embed_word)IDEMIP_MLD6_BORROW, "the map runs past IDEMIP_MLD6_BORROW");
}

// The table starts at the end of the context region, so a misaligned offset would misalign every
// entry behind it.
void test_every_published_offset_is_aligned(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_MLD6_OFF_CTX & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, TABLE_OFF & (IDEMIP_ALIGN - 1u));
}

// The operand block is reached at its published offset and nowhere else.
void test_the_io_macro_reaches_the_operand_block(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_MLD6_OFF_IO, (embed_u8 *)IDEMIP_MLD6_IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_MLD6_OFF_IO, (embed_u8 *)IDEMIP_MLD6_IO(work_b));
}

// --- clear -------------------------------------------------------------------

void test_clear_reports_ok(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
}

// The table comes out of clear zeroed whatever was in it, which puts every group in the RFC 2710
// sec 5 Non-Listener state that "requires no storage in the node".
void test_clear_zeroes_the_table(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_MLD6_BORROW);
    Mld6.clear(work_a);
    for (embed_word i = TABLE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, work_a[i], "clear left a table byte set");
    }
}

// The context comes out zeroed too, apart from the one octet mld6.h says clear leaves as the mark that
// these bytes were cleared.
void test_clear_zeroes_the_context_apart_from_the_cleared_mark(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_MLD6_BORROW);
    Mld6.clear(work_a);
    embed_word set = 0;
    for (embed_word i = STATE_OFF; i < TABLE_OFF; i++)
    {
        if (work_a[i] != 0x00u)
        {
            set++;
        }
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(EMBED_SIZEOF(embed_u32), set,
                                   "clear must zero the context apart from the cleared mark");
}

// The operand block is the caller's, so clear does not touch what the caller put there.
void test_clear_leaves_the_operand_block_alone(void)
{
    Mld6.clear(work_a);
    IDEMIP_MLD6_IO(work_a)->group_args.group = g_group;
    IDEMIP_MLD6_IO(work_a)->query_args.max_resp_ms = 1234u;
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_PTR(g_group, IDEMIP_MLD6_IO(work_a)->group_args.group);
    TEST_ASSERT_EQUAL_UINT32(1234u, IDEMIP_MLD6_IO(work_a)->query_args.max_resp_ms);
}

// An entry is a function of its borrow alone, so clearing twice leaves the same bytes as clearing
// once.
void test_clear_is_idempotent(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_MLD6_BORROW);
    Mld6.clear(work_a);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work_b, .src = work_a, .bytes = IDEMIP_MLD6_BORROW);
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(work_b + STATE_OFF, work_a + STATE_OFF, STATE_END - STATE_OFF);
}

// A borrow no one cleared is not this module's, so every entry that reads the table refuses it rather
// than reading whatever the caller's memory held.
void test_an_uncleared_borrow_is_refused(void)
{
    IDEMIP_MLD6_IO(work_a)->group_args.group = g_group;
    IDEMIP_MLD6_IO(work_a)->query_args.group = g_group;

    Mld6.join(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.leave(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.query_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.report_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.write(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    Mld6.resend(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
}

// Clearing one borrow does not make another one cleared: the mark is in the borrow, not in the module.
void test_clearing_one_borrow_does_not_ready_the_other(void)
{
    Mld6.clear(work_a);
    Mld6.tick(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_b)->status);
}

// --- the contract's own constants --------------------------------------------

// The index a result member carries is one octet, so the table may not be as wide as the value that
// means "no group".
void test_none_is_outside_the_table(void)
{
    TEST_ASSERT_TRUE(IDEMIP_MLD6_GROUPS < IDEMIP_MLD6_NONE);
}

// RFC 2710 sec 5 gives a group on an interface one of three states, and they fit one octet so an entry
// can hold one.
void test_the_three_node_states_are_distinct_and_one_octet(void)
{
    TEST_ASSERT_EQUAL_INT(0, IDEMIP_MLD6_NON_LISTENER);
    TEST_ASSERT_EQUAL_INT(1, IDEMIP_MLD6_DELAYING_LISTENER);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_MLD6_IDLE_LISTENER);
    TEST_ASSERT_EQUAL_UINT(1u, EMBED_SIZEOF(IdemIpMld6State));
}

// RFC 2710 sec 3.7: an implementation "MUST NOT send an MLD message longer than 24 octets", which is
// the Type, Code, Checksum, Maximum Response Delay and Reserved fields of sec 3 plus the 16-octet
// Multicast Address.
void test_the_message_is_twenty_four_octets(void)
{
    TEST_ASSERT_EQUAL_UINT32(24u, IDEMIP_MLD6_MSG_LEN);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_MLD6_MSG_LEN, 8u + IDEMIP_IP6_ADDR_LEN);
}

// RFC 2710 sec 3 puts every MLD message at "an IPv6 Hop Limit of 1".
void test_the_hop_limit_is_one(void)
{
    TEST_ASSERT_EQUAL_UINT32(1u, IDEMIP_MLD6_HL);
}

// sec 3.4 states Maximum Response Delay "in units of milliseconds", and every deadline here is a
// millisecond, so the tick period divides nothing.
void test_the_delays_are_milliseconds(void)
{
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_MLD6_TMR_INTERVAL_MS);
    TEST_ASSERT_EQUAL_UINT32(500u, IDEMIP_MLD6_JOIN_DELAY_MS);
}

// =============================================================================
// The RFC 2710 membership machine
// =============================================================================
//
// RFC 2710 prints no byte vector and no worked numeric example for the node machine: sec 3 draws the
// message format, sec 4 and sec 5 state the behavior in prose and in a state diagram, and sec 7 prints
// the timer defaults. So the vectors below are (a) the addresses RFC 4291 sec 2.7.1 pre-defines and the
// scope encoding of RFC 4291 sec 2.7, and (b) the Maximum Response Delay values RFC 2710 sec 7 prints
// as defaults. Everything else is asserted as the property the text states, cited at the case.

// RFC 2710 sec 7.3 Query Response Interval, "the Maximum Response Delay inserted into the periodic
// General Queries. Default: 10000 (10 seconds)".
#define QUERY_RESPONSE_INTERVAL_MS 10000u

// RFC 2710 sec 7.8 Last Listener Query Interval, the Maximum Response Delay of the Multicast-Address-
// Specific Queries a Querier sends after a Done. "Default: 1000 (1 second)".
#define LAST_LISTENER_QUERY_INTERVAL_MS 1000u

// RFC 4291 sec 2.7.1 Solicited-Node Address FF02:0:0:0:0:1:FFXX:XXXX, two of them, and the All Routers
// Address FF02:0:0:0:0:0:0:2 that RFC 2710 sec 4 sends a Done to.
static const embed_u8 g_group2[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0,    0,    0,    0,
                                                       0,    0,    0, 1, 0xFF, 0x00, 0x00, 0x02};
static const embed_u8 g_group3[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0,    0,    0,    0,
                                                       0,    0,    0, 1, 0xFF, 0x0A, 0x0B, 0x0C};
static const embed_u8 g_all_routers[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};

// RFC 4291 sec 2.7: the low nibble of octet 1 is the 4-bit scop field. 0 is reserved and 1 is
// Interface-Local, which RFC 2710 sec 5 sends no MLD message for; E is Global scope, which it does.
static const embed_u8 g_scope0[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
static const embed_u8 g_scope1[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};
static const embed_u8 g_global[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x0E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34};

// A non-multicast address, which RFC 4291 sec 2.7 marks by the absence of 11111111 in octet 0.
static const embed_u8 g_unicast[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};

// RFC 9777 sec 8.2.1: "The Host Compatibility Mode of an interface is set to MLDv1 whenever an MLDv1
// Multicast Address Listener General Query is received on that interface." A cleared table is in MLDv2 mode,
// so each RFC 2710 case below starts with an MLDv1 General Query on every interface. Nothing is
// listened to yet, so the Query arms nothing, and its Older Version Querier Present timer of
// 260 seconds outlasts every clock these cases sweep at.
static void clear_v1(embed_u8 *w)
{
    Mld6.clear(w);
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_NETIF_COUNT; n++)
    {
        IDEMIP_MLD6_IO(w)->query_args = (Mld6QueryArgs){.general = 1u, .netif = n};
        Mld6.query_in(w);
        TEST_ASSERT_TRUE(IDEMIP_MLD6_IO(w)->status == IDEMIP_OK);
    }
}

// RFC 2710 sec 5's start timer draws over [0, Unsolicited Report Interval], so a join takes the clock
// it runs from and the word it draws out of. A rand of all ones lands the draw at the top of the
// interval, which is the fixed delay every case below was written against.
static IdemIpStatus do_join_at(embed_u8 *w, const embed_u8 *grp, embed_u8 netif, embed_u32 now_ms, embed_u32 rand)
{
    IDEMIP_MLD6_IO(w)->group_args.group = grp;
    IDEMIP_MLD6_IO(w)->group_args.netif = netif;
    IDEMIP_MLD6_IO(w)->group_args.now_ms = now_ms;
    IDEMIP_MLD6_IO(w)->group_args.rand = rand;
    IDEMIP_MLD6_IO(w)->group_args.done_always = EMBED_FALSE;
    Mld6.join(w);
    return IDEMIP_MLD6_IO(w)->status;
}

static IdemIpStatus do_join(embed_u8 *w, const embed_u8 *grp, embed_u8 netif)
{
    return do_join_at(w, grp, netif, 0u, 0xFFFFFFFFu);
}

static IdemIpStatus do_leave(embed_u8 *w, const embed_u8 *grp, embed_u8 netif)
{
    IDEMIP_MLD6_IO(w)->group_args.group = grp;
    IDEMIP_MLD6_IO(w)->group_args.netif = netif;
    Mld6.leave(w);
    return IDEMIP_MLD6_IO(w)->status;
}

static IdemIpStatus do_find(embed_u8 *w, const embed_u8 *grp, embed_u8 netif)
{
    IDEMIP_MLD6_IO(w)->group_args.group = grp;
    IDEMIP_MLD6_IO(w)->group_args.netif = netif;
    Mld6.find(w);
    return IDEMIP_MLD6_IO(w)->status;
}

static IdemIpStatus do_report_in(embed_u8 *w, const embed_u8 *grp, embed_u8 netif)
{
    IDEMIP_MLD6_IO(w)->group_args.group = grp;
    IDEMIP_MLD6_IO(w)->group_args.netif = netif;
    Mld6.report_in(w);
    return IDEMIP_MLD6_IO(w)->status;
}

static IdemIpStatus do_general_query(embed_u8 *w, embed_u8 netif, embed_u32 max_resp, embed_u32 now, embed_u32 rand)
{
    IDEMIP_MLD6_IO(w)->query_args.group = EMBED_NULL;
    IDEMIP_MLD6_IO(w)->query_args.general = 1u;
    IDEMIP_MLD6_IO(w)->query_args.netif = netif;
    IDEMIP_MLD6_IO(w)->query_args.max_resp_ms = max_resp;
    IDEMIP_MLD6_IO(w)->query_args.now_ms = now;
    IDEMIP_MLD6_IO(w)->query_args.rand = rand;
    Mld6.query_in(w);
    return IDEMIP_MLD6_IO(w)->status;
}

static IdemIpStatus do_specific_query(embed_u8 *w, const embed_u8 *grp, embed_u8 netif, embed_u32 max_resp,
                                      embed_u32 now, embed_u32 rand)
{
    IDEMIP_MLD6_IO(w)->query_args.group = grp;
    IDEMIP_MLD6_IO(w)->query_args.general = 0u;
    IDEMIP_MLD6_IO(w)->query_args.netif = netif;
    IDEMIP_MLD6_IO(w)->query_args.max_resp_ms = max_resp;
    IDEMIP_MLD6_IO(w)->query_args.now_ms = now;
    IDEMIP_MLD6_IO(w)->query_args.rand = rand;
    Mld6.query_in(w);
    return IDEMIP_MLD6_IO(w)->status;
}

// One sweep at that clock. Returns nonzero when it fired a timer and asked for a Report.
static int sweep(embed_u8 *w, embed_u32 now)
{
    IDEMIP_MLD6_IO(w)->tick_args.now_ms = now;
    Mld6.tick(w);
    return IDEMIP_MLD6_IO(w)->owe.report ? 1 : 0;
}

// Sweeps until nothing is due, the way core/tick.h drives it. Returns how many Reports it asked for.
static int drain(embed_u8 *w, embed_u32 now)
{
    int n = 0;
    while (sweep(w, now))
    {
        n++;
    }
    return n;
}

// The deadline a group holds, read back through find.
static embed_u32 deadline_of(embed_u8 *w, const embed_u8 *grp, embed_u8 netif)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(w, grp, netif));
    return IDEMIP_MLD6_IO(w)->deadline_ms;
}

static IdemIpMld6State state_of(embed_u8 *w, const embed_u8 *grp, embed_u8 netif)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(w, grp, netif));
    return IDEMIP_MLD6_IO(w)->view.state;
}

// --- start listening ---------------------------------------------------------

// RFC 2710 sec 4: "When a node starts listening to a multicast address on an interface, it should
// immediately transmit an unsolicited Report for that address on that interface". sec 5 draws the same
// transition as start listening "(send report, set flag, start timer)" into Delaying Listener.
void test_join_sends_a_report_sets_the_flag_and_starts_the_timer(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "sec 5 start listening sends a report");
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->view.last_reporter, "sec 5 start listening sets the flag");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_group, IDEMIP_MLD6_IO(work_a)->group, IDEMIP_IP6_ADDR_LEN);
}

// sec 5 start listening: "If this is an unsolicited Report, the timer is set to a delay value chosen
// uniformly from the interval [0, [Unsolicited Report Interval] ]", and sec 4 gives the purpose, "To
// cover the possibility of the initial Report being lost or damaged, it is recommended that it be
// repeated once or twice after short delays [Unsolicited Report Interval]." The delay is measured from
// the clock the join was handed.
void test_the_join_timer_is_drawn_over_the_unsolicited_report_interval(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 40000u, 0x12345678u));
    const embed_u32 at = IDEMIP_MLD6_IO(work_a)->deadline_ms;
    TEST_ASSERT_TRUE_MESSAGE(at >= 40000u, "the delay runs forward from the clock the join was handed");
    TEST_ASSERT_TRUE_MESSAGE(at <= 40000u + IDEMIP_MLD6_JOIN_DELAY_MS,
                             "the delay is inside [0, Unsolicited Report Interval]");
}

// The draw is what spreads two nodes that joined at the same instant, so two different words on the
// same clock place the repeat differently, and the same word places it the same way.
void test_the_join_timer_follows_the_callers_random_word(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 0u, 0x0F0F0F0Fu));
    const embed_u32 first = IDEMIP_MLD6_IO(work_a)->deadline_ms;

    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 0u, 0xF0F0F0F0u));
    const embed_u32 second = IDEMIP_MLD6_IO(work_a)->deadline_ms;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(first, second, "a fixed delay would put every node on the same repeat");

    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 0u, 0x0F0F0F0Fu));
    TEST_ASSERT_EQUAL_UINT32(first, IDEMIP_MLD6_IO(work_a)->deadline_ms);
}

// sec 4: "If the node's most recent Report message was suppressed by hearing another Report message,
// it MAY send nothing ... If this optimization is implemented, it MUST be able to be turned off but
// SHOULD default to on."
void test_the_done_optimization_can_be_turned_off(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u)); // another node's Report

    IDEMIP_MLD6_IO(work_a)->group_args.group = g_group;
    IDEMIP_MLD6_IO(work_a)->group_args.netif = 0u;
    IDEMIP_MLD6_IO(work_a)->group_args.done_always = EMBED_TRUE;
    Mld6.leave(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.done,
                             "turned off, the optimization must not withhold the Done");

    // The default is on, so the same leave with a zeroed operand sends nothing.
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.done);

    // Turned off, the Done still goes to none of the addresses sec 5 withholds MLD messages from. They
    // "are never sent for multicast addresses whose scope is 0 (reserved) or 1 (node-local)", and they
    // ARE sent for scope 2 "except for the link-scope, all-nodes address (FF02::1)".
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_all_nodes, 0u));
    IDEMIP_MLD6_IO(work_a)->group_args.group = g_all_nodes;
    IDEMIP_MLD6_IO(work_a)->group_args.netif = 0u;
    IDEMIP_MLD6_IO(work_a)->group_args.done_always = EMBED_TRUE;
    Mld6.leave(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.done,
                              "sec 5 sends no MLD message for the link-scope all-nodes address");
}

// sec 5: "start listening ... may occur only in the Non-Listener state", so a group already listened to
// transitions nothing and sends no second unsolicited Report.
void test_joining_a_group_twice_transitions_nothing(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    embed_u32 first = IDEMIP_MLD6_IO(work_a)->deadline_ms;
    embed_u8 index = IDEMIP_MLD6_IO(work_a)->index;

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "a second join reported again");
    TEST_ASSERT_EQUAL_UINT8(index, IDEMIP_MLD6_IO(work_a)->index);
    TEST_ASSERT_EQUAL_UINT32(first, IDEMIP_MLD6_IO(work_a)->deadline_ms);
}

// sec 5 keeps one state "with respect to any single IPv6 multicast address on any single interface", so
// the same address on two interfaces is two entries with two timers.
void test_the_same_group_on_two_interfaces_is_two_entries(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    embed_u8 first = IDEMIP_MLD6_IO(work_a)->index;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 1u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "the second interface did not report");
    TEST_ASSERT_NOT_EQUAL_UINT8(first, IDEMIP_MLD6_IO(work_a)->index);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_group, 1u));
}

// A full table is BUSY, since an entry frees when the node stops listening, and the retry after a leave
// succeeds. Reported as ERR the caller would abandon a healthy table.
void test_a_full_table_is_busy_and_the_retry_after_a_leave_succeeds(void)
{
    clear_v1(work_a);
    for (embed_u8 i = 0; i < IDEMIP_MLD6_GROUPS; i++)
    {
        embed_u8 grp[IDEMIP_IP6_ADDR_LEN];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = grp, .at = g_group, .size = EMBED_SIZEOF(grp));
        grp[IDEMIP_IP6_ADDR_LEN - 1u] = (embed_u8)(0x10u + i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, grp, 0u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, do_join(work_a, g_group3, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);

    embed_u8 freed[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = freed, .at = g_group, .size = EMBED_SIZEOF(freed));
    freed[IDEMIP_IP6_ADDR_LEN - 1u] = 0x10u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, freed, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group3, 0u));
}

// RFC 4291 sec 2.7 marks a multicast address by 11111111 in octet 0, and RFC 2710 sec 3.6 carries only a
// multicast address in the Multicast Address field. A unicast address can never become one, so it is ERR
// and not BUSY.
void test_join_refuses_a_non_multicast_address(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_join(work_a, g_unicast, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.report);
}

// An interface that does not exist can never come into range, so it is ERR and not BUSY.
void test_join_and_leave_refuse_an_interface_out_of_range(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_join(work_a, g_group, (embed_u8)IDEMIP_NETIF_COUNT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_leave(work_a, g_group, (embed_u8)IDEMIP_NETIF_COUNT));
}

// RFC 2710 sec 5: "The link-scope all-nodes address (FF02::1) is handled as a special case. The node
// starts in Idle Listener state for that address on every interface, never transitions to another state,
// and never sends a Report or Done for that address."
//
// RFC 9777 sec 6: "Multicast listeners MUST send MLD messages for all multicast addresses except for the link-scope
// all-nodes multicast address and any multicast addresses of scope less than 2."
void test_the_all_nodes_address_starts_idle_and_never_reports(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_all_nodes, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "sec 5 never sends a Report for FF02::1");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->view.last_reporter);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_all_nodes, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.done, "sec 5 never sends a Done for FF02::1");
}

// RFC 2710 sec 5: "MLD messages are never sent for multicast addresses whose scope is 0 (reserved) or 1
// (node-local)." RFC 4291 sec 2.7 puts the scop nibble in the low half of octet 1.
//
// RFC 9777 sec 6: "Multicast listeners MUST send MLD messages for all multicast addresses except for the link-scope
// all-nodes multicast address and any multicast addresses of scope less than 2."
void test_scope_zero_and_node_local_groups_never_report(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope0, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "sec 5 sends nothing for scope 0");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope1, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "sec 5 sends nothing for scope 1");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
}

// RFC 2710 sec 5: "MLD messages ARE sent for multicast addresses whose scope is 2 (link-local), including
// Solicited-Node multicast addresses [ADDR-ARCH], except for the link-scope, all-nodes address."
// Everything above scope 1 reports, the RFC 4291 sec 2.7 Global scope included.
//
// RFC 9777 sec 6: "Multicast listeners MUST send MLD messages for all multicast addresses except for the link-scope
// all-nodes multicast address and any multicast addresses of scope less than 2."
void test_link_local_and_global_groups_do_report(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "a solicited-node address must report");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_global, 0u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "a global-scope group must report");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_all_routers, 0u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "FF02::2 is not the FF02::1 special case");
}

// --- stop listening ----------------------------------------------------------

// RFC 2710 sec 4: a node ceasing to listen "SHOULD send a single Done message to the link-scope
// all-routers multicast address (FF02::2)". sec 5 draws it as stop listening "(send done if flag set)"
// into Non-Listener, which "requires no storage in the node", so the entry frees.
void test_leave_sends_a_done_when_the_flag_is_set_and_frees_the_entry(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.done, "sec 5 sends done when the flag is set");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_NON_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_group, IDEMIP_MLD6_IO(work_a)->group, IDEMIP_IP6_ADDR_LEN);

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_group, 0u));
}

// sec 4: "If the node's most recent Report message was suppressed by hearing another Report message, it
// MAY send nothing, as it is highly likely that there is another listener for that address still present
// on the same link." sec 5 makes that "send done if flag set" over a flag report received cleared.
void test_leave_after_a_suppressed_report_sends_no_done(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->view.last_reporter, "sec 5 report received clears the flag");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.done, "a suppressed report must send no done");
}

// sec 5 puts stop listening "only in the Delaying Listener and Idle Listener states", so a group in
// Non-Listener state holds nothing to stop. No retry brings the entry into being, so it is ERR.
void test_leaving_a_group_that_is_not_listened_to_is_refused(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.done);

    // Listened to on interface 0 only, so interface 1 is still Non-Listener for it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_leave(work_a, g_group, 1u));
}

// RFC 2710 sec 5, Non-Listener: "This is the initial state for all multicast addresses on all
// interfaces; it requires no storage in the node." An entry the module zeroed reports it, which is
// what lets clear be a memset.
void test_the_zeroed_state_is_non_listener(void)
{
    // A table left holding a membership, then cleared.
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));

    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_find(work_a, g_group, 0u), "a cleared table stores nothing");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_NON_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state,
                                  "the state a zeroed entry reports is Non-Listener");

    // And a leave puts an entry back to it, which is the same zero.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_NON_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_group, 0u));
}

// --- find --------------------------------------------------------------------

// sec 5 holds one state per address per interface, and find reports it with the running timer.
void test_find_reports_the_state_and_the_deadline(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 1000u, 0x2468ACE0u));
    const embed_u32 armed = IDEMIP_MLD6_IO(work_a)->deadline_ms;

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(armed, IDEMIP_MLD6_IO(work_a)->deadline_ms,
                                     "find reports the timer the join started");
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->netif);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_group, IDEMIP_MLD6_IO(work_a)->group, IDEMIP_IP6_ADDR_LEN);
}

// A group in the sec 5 Non-Listener state holds nothing, so find reports ERR and names no entry.
void test_find_on_a_group_that_is_not_listened_to_is_refused(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);
    TEST_ASSERT_NULL(IDEMIP_MLD6_IO(work_a)->group);
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_NON_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
}

// --- query received ----------------------------------------------------------

// RFC 2710 sec 4: on a General Query a node "sets a delay timer for each multicast address to which it is
// listening on the interface from which it received the Query", each within [0, Maximum Response Delay].
void test_a_general_query_arms_every_listened_group_on_that_interface(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(2, drain(work_a, 5000u)); // one Report per join, so both fall due at once

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group3, 0u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 6000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group3, 0u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 6000u, 0xC0FFEEu));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group3, 0u));
}

// sec 4 sets the timers only for the addresses listened to "on the interface from which it received the
// Query", so another interface's groups keep the state they had.
void test_a_general_query_does_not_reach_another_interface(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 1u));
    TEST_ASSERT_EQUAL_INT(2, drain(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x1234u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group, 1u),
                                  "a General Query armed a group on another interface");
}

// sec 4 sets a timer for each listened address "EXCLUDING the link-scope all-nodes address and any
// multicast addresses of scope 0 (reserved) or 1 (node-local)".
void test_a_general_query_excludes_all_nodes_and_scope_zero_and_one(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_all_nodes, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope0, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope1, 0u));
    TEST_ASSERT_EQUAL_INT(0, drain(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0xABCDEFu));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_all_nodes, 0u),
                                  "sec 4 excludes the link-scope all-nodes address");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_scope0, 0u), "sec 4 excludes scope 0");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_scope1, 0u), "sec 4 excludes scope 1");
    TEST_ASSERT_EQUAL_INT(0, drain(work_a, 20000u));
}

// sec 4: "Each timer is set to a different random value, using the highest clock granularity available on
// the node, selected from the range [0, Maximum Response Delay]". Three groups, three distinct deadlines.
void test_a_general_query_sets_a_different_value_per_group(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group3, 0u));
    TEST_ASSERT_EQUAL_INT(3, drain(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x5EEDu));
    embed_u32 d1 = deadline_of(work_a, g_group, 0u);
    embed_u32 d2 = deadline_of(work_a, g_group2, 0u);
    embed_u32 d3 = deadline_of(work_a, g_group3, 0u);
    TEST_ASSERT_TRUE_MESSAGE(d1 != d2 && d2 != d3 && d1 != d3, "sec 4 sets each timer to a different value");
}

// "A different random value" per group has to hold for every random word, not one lucky one. Three draws
// from [0, 10000] collide about three times in ten thousand if they are independent, so a run of 512
// words that collides more than 16 times means the draws are sharing a value rather than drawing one.
void test_the_per_group_draws_do_not_share_a_value(void)
{
    int collided = 0;
    for (embed_u32 r = 1u; r <= 512u; r++)
    {
        clear_v1(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 0u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group3, 0u));
        TEST_ASSERT_EQUAL_INT(3, drain(work_a, 5000u));

        TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                              do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, r * 2654435761u));
        embed_u32 d1 = deadline_of(work_a, g_group, 0u);
        embed_u32 d2 = deadline_of(work_a, g_group2, 0u);
        embed_u32 d3 = deadline_of(work_a, g_group3, 0u);
        if (d1 == d2 || d2 == d3 || d1 == d3)
        {
            collided++;
        }
    }
    TEST_ASSERT_LESS_OR_EQUAL_INT_MESSAGE(16, collided, "sec 4 needs a different random value per group");
}

// sec 4 selects each delay "from the range [0, Maximum Response Delay]", so the deadline never lands
// before the clock and never past it by more than the sec 7.3 default the Query carried. Swept over many
// random words, since the RFC prints no draw to reproduce.
void test_every_drawn_delay_lies_within_the_maximum_response_delay(void)
{
    for (embed_u32 r = 0u; r < 4000u; r += 37u)
    {
        clear_v1(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
        TEST_ASSERT_EQUAL_INT(1, drain(work_a, 5000u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, r));
        embed_u32 delay = deadline_of(work_a, g_group, 0u) - 5000u;
        TEST_ASSERT_TRUE_MESSAGE(delay <= QUERY_RESPONSE_INTERVAL_MS, "a drawn delay ran past Maximum Response Delay");
    }
}

// The same sweep over the sec 7.8 Last Listener Query Interval default, and over the range's own edges:
// a bound of 0 draws only 0, and a bound of 1 draws 0 or 1.
void test_the_drawn_delay_holds_at_the_range_edges(void)
{
    for (embed_u32 r = 0u; r < 2000u; r += 13u)
    {
        clear_v1(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
        TEST_ASSERT_EQUAL_INT(1, drain(work_a, 8000u));

        TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                              do_specific_query(work_a, g_group, 0u, LAST_LISTENER_QUERY_INTERVAL_MS, 8000u, r));
        TEST_ASSERT_TRUE(deadline_of(work_a, g_group, 0u) - 8000u <= LAST_LISTENER_QUERY_INTERVAL_MS);

        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_specific_query(work_a, g_group, 0u, 1u, 8000u, r));
        TEST_ASSERT_TRUE(deadline_of(work_a, g_group, 0u) - 8000u <= 1u);

        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_specific_query(work_a, g_group, 0u, 0u, 8000u, r));
        TEST_ASSERT_EQUAL_UINT32(8000u, deadline_of(work_a, g_group, 0u));
    }
}

// sec 4: "If a timer for any address is already running, it is reset to the new random value only if the
// requested Maximum Response Delay is less than the remaining value of the running timer." A larger
// requested delay therefore leaves the running timer exactly where it was.
void test_a_larger_requested_delay_does_not_reset_a_running_timer(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 5000u));

    // A short Query starts the timer, 1000 ms of headroom at most.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_specific_query(work_a, g_group, 0u, LAST_LISTENER_QUERY_INTERVAL_MS, 5000u, 0x99u));
    embed_u32 running = deadline_of(work_a, g_group, 0u);

    // A Query asking for 10000 ms cannot be less than what remains of a 1000 ms timer.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_specific_query(work_a, g_group, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x7777u));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(running, deadline_of(work_a, g_group, 0u),
                                     "sec 4 resets only when the requested delay is less than the remaining value");
}

// The other half of the same sentence: a requested delay less than what remains does reset the timer, and
// the new deadline is inside the shorter range.
void test_a_smaller_requested_delay_resets_a_running_timer(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_specific_query(work_a, g_group, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x3333u));
    embed_u32 before = deadline_of(work_a, g_group, 0u);
    TEST_ASSERT_TRUE_MESSAGE(before - 5000u > LAST_LISTENER_QUERY_INTERVAL_MS,
                             "pick a random word whose 10000 ms draw exceeds 1000 ms");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_specific_query(work_a, g_group, 0u, LAST_LISTENER_QUERY_INTERVAL_MS, 5000u, 0x4444u));
    embed_u32 after = deadline_of(work_a, g_group, 0u);
    TEST_ASSERT_TRUE_MESSAGE(after != before, "sec 4 must reset a timer a shorter delay undercuts");
    TEST_ASSERT_TRUE(after - 5000u <= LAST_LISTENER_QUERY_INTERVAL_MS);
}

// sec 4: "If the Query packet specifies a Maximum Response Delay of zero, the timer is effectively set to
// zero, and the action specified below for timer expiration is performed immediately." The deadline lands
// on the clock the Query carried, so the sweep that follows in the same tick pass fires it.
void test_a_maximum_response_delay_of_zero_is_due_at_once(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_specific_query(work_a, g_group, 0u, 0u, 5000u, 0xDEADBEEFu));
    TEST_ASSERT_EQUAL_UINT32(5000u, deadline_of(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));

    TEST_ASSERT_EQUAL_INT_MESSAGE(1, drain(work_a, 5000u), "a zero Maximum Response Delay must fire at that clock");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group, 0u));
}

// A zero Maximum Response Delay overrides the reset rule too: nothing running can have less than zero
// remaining, so every applicable timer collapses onto the clock.
void test_a_zero_maximum_response_delay_overrides_a_running_timer(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(2, drain(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x2468u));
    TEST_ASSERT_EQUAL_INT(0, drain(work_a, 5000u)); // both timers are still running

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, 0u, 5000u, 0x2468u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(2, drain(work_a, 5000u), "a zero Maximum Response Delay must collapse both timers");
}

// sec 4 on a Multicast-Address-Specific Query: "if it is listening to the queried Multicast Address on
// the interface from which the Query was received, it sets a delay timer for that address". Only that one.
void test_a_specific_query_arms_only_the_queried_group(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(2, drain(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_specific_query(work_a, g_group, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x8181u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group2, 0u),
                                  "a Multicast-Address-Specific Query armed a group it did not name");
}

// sec 5: "Queries are ignored for addresses in the Non-Listener state." No retry brings the address into
// a listening state, so it is ERR and not BUSY.
void test_a_specific_query_for_a_group_not_listened_to_is_refused(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_specific_query(work_a, g_group, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x11u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);

    // Listened to on interface 0, queried on interface 1: sec 4 keys the timer to the interface the Query
    // arrived on, so interface 1 is Non-Listener for it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_specific_query(work_a, g_group, 1u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x11u));
}

// A General Query is valid on an interface with nothing listened to: sec 5 ignores it per address, which
// leaves nothing to do rather than a fault.
void test_a_general_query_with_nothing_listened_to_is_ok(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x1u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);
    TEST_ASSERT_EQUAL_INT(0, drain(work_a, 60000u));
}

// A Multicast-Address-Specific Query names a group, so a null one is a bad argument. An interface out of
// range is one too.
void test_query_in_refuses_a_bad_argument(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR,
                          do_specific_query(work_a, EMBED_NULL, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x1u));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_ERR, do_general_query(work_a, (embed_u8)IDEMIP_NETIF_COUNT, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x1u));
}

// sec 5's FF02::1 special case holds against a Query naming it directly, not only against a General Query.
void test_a_specific_query_for_all_nodes_arms_nothing(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_all_nodes, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_specific_query(work_a, g_all_nodes, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0x22u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_all_nodes, 0u),
                                  "sec 5 never transitions FF02::1 to another state");
    TEST_ASSERT_EQUAL_INT(0, drain(work_a, 60000u));
}

// --- report received ---------------------------------------------------------

// sec 4: "If a node receives another node's Report from an interface for a multicast address while it has
// a timer running for that same address on that interface, it stops its timer and does not send a Report
// for that address, thus suppressing duplicate reports on the link." sec 5: "(stop timer, clear flag)".
void test_a_report_stops_the_timer_and_clears_the_flag(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_MLD6_IO(work_a)->deadline_ms);
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->view.last_reporter);

    TEST_ASSERT_EQUAL_INT_MESSAGE(0, drain(work_a, 60000u), "a suppressed timer must never fire");
}

// sec 5: a Report "is ignored in the Non-Listener or Idle Listener state", so one arriving with no timer
// running changes nothing, the flag included.
void test_a_report_in_idle_listener_changes_nothing(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 5000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group, 0u));
    TEST_ASSERT_TRUE(IDEMIP_MLD6_IO(work_a)->view.last_reporter);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->view.last_reporter,
                             "sec 5 ignores a report in Idle Listener, so the flag stands");
}

// sec 5: a Report "applies only to the address identified in the Multicast Address field of the Report, on
// the interface from which the Report is received", so it suppresses nothing on another interface.
void test_a_report_on_another_interface_suppresses_nothing(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_report_in(work_a, g_group, 1u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u),
                                  "a Report on interface 1 suppressed interface 0's timer");
}

// A Report for an address in the sec 5 Non-Listener state holds no entry to suppress, and no retry
// creates one.
void test_a_report_for_a_group_not_listened_to_is_refused(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_report_in(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);
}

// --- timer expired -----------------------------------------------------------

// sec 4: "If a node's timer for a particular multicast address on a particular interface expires, the node
// transmits a Report to that address via that interface". sec 5: timer expired "(send report, set flag)"
// into Idle Listener.
void test_an_expiring_timer_sends_a_report_and_sets_the_flag(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(0, drain(work_a, 1000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u)); // clears the flag the join set
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_specific_query(work_a, g_group, 0u, LAST_LISTENER_QUERY_INTERVAL_MS, 1000u, 0x55u));

    TEST_ASSERT_EQUAL_INT(1, sweep(work_a, 1000u + LAST_LISTENER_QUERY_INTERVAL_MS));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_group, IDEMIP_MLD6_IO(work_a)->group, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->netif);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->view.last_reporter, "sec 5 timer expired sets the flag");
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_a)->expired);
}

// sec 5 puts timer expired "only in the Delaying Listener state", and only once the deadline has passed.
void test_a_sweep_before_the_deadline_fires_nothing(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 1000u, 0x13579BDFu));
    const embed_u32 at = IDEMIP_MLD6_IO(work_a)->deadline_ms;
    TEST_ASSERT_TRUE_MESSAGE(at > 1000u, "the draw landed on the clock, so there is nothing to be early for");

    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, at - 1u));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));

    TEST_ASSERT_EQUAL_INT(1, sweep(work_a, at));
}

// Mld6Io names one group and carries one send_report, so a sweep fires the first due timer and counts every
// timer due at that clock into expired. The caller sweeps again while send_report is set.
void test_a_sweep_counts_every_due_timer_and_fires_one_per_call(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group3, 0u));

    TEST_ASSERT_EQUAL_INT(1, sweep(work_a, IDEMIP_MLD6_JOIN_DELAY_MS));
    TEST_ASSERT_EQUAL_UINT8(3u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(1, sweep(work_a, IDEMIP_MLD6_JOIN_DELAY_MS));
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(1, sweep(work_a, IDEMIP_MLD6_JOIN_DELAY_MS));
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, IDEMIP_MLD6_JOIN_DELAY_MS));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->expired);
}

// Nothing here blocks and nothing here waits: a sweep with no timer due is OK with nothing to send, not
// BUSY, since there is no resource to come back for.
void test_a_sweep_with_nothing_due_is_ok_and_not_busy(void)
{
    clear_v1(work_a);
    Mld6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.report);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);
    TEST_ASSERT_NULL(IDEMIP_MLD6_IO(work_a)->group);
}

// sec 3.4 states the delay in milliseconds and the clock compared against is a 32-bit millisecond clock,
// which wraps. A deadline the wrap carries past zero is still due at the right moment and not before.
void test_a_deadline_survives_the_millisecond_clocks_wrap(void)
{
    clear_v1(work_a);
    // A clock 16 milliseconds short of the wrap, and a draw the whole interval past it.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 0xFFFFFFF0u, 0x2468ACE0u));
    const embed_u32 at = IDEMIP_MLD6_IO(work_a)->deadline_ms;
    TEST_ASSERT_TRUE_MESSAGE(at < 0xFFFFFFF0u, "the deadline is meant to sit past the wrap");

    TEST_ASSERT_EQUAL_INT_MESSAGE(0, sweep(work_a, 0xFFFFFFF8u), "a wrapped deadline fired before its time");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, sweep(work_a, at), "a wrapped deadline never came due");
}

// --- the whole sec 5 walk ----------------------------------------------------

// Non-Listener to Delaying Listener to Idle Listener and back, over the five events sec 5 names.
void test_the_state_diagram_walks_end_to_end(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(0, drain(work_a, 1000u));

    // start listening (send report, set flag, start timer)
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));

    // timer expired (send report, set flag) into Idle Listener
    TEST_ASSERT_EQUAL_INT(1, sweep(work_a, 1000u + IDEMIP_MLD6_JOIN_DELAY_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group, 0u));

    // query received (start timer) back into Delaying Listener
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 2000u, 0xFACEu));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_group, 0u));

    // report received (stop timer, clear flag) into Idle Listener
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group, 0u));

    // stop listening (send done if flag set) into Non-Listener, with the flag cleared
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.done);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_group, 0u));
}

// An entry is a function of its borrow alone, so the same membership machine driven on two borrows keeps
// two answers. This is the determinism the design is named for.
void test_the_machine_on_two_borrows_stays_independent(void)
{
    clear_v1(work_a);
    clear_v1(work_b);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_b, g_group2, 0u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_b, g_group, 0u));

    // Draining a leaves b's timer exactly where it was.
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, IDEMIP_MLD6_JOIN_DELAY_MS));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_b, g_group2, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_group, 0u));
}

// The same call on the same bytes repeats: two borrows given the same Query and the same random word draw
// the same deadline.
void test_the_same_query_on_two_identical_borrows_draws_the_same_delay(void)
{
    clear_v1(work_a);
    clear_v1(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_b, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 5000u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_b, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_a, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0xBEEFu));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_general_query(work_b, 0u, QUERY_RESPONSE_INTERVAL_MS, 5000u, 0xBEEFu));
    TEST_ASSERT_EQUAL_UINT32(deadline_of(work_a, g_group, 0u), deadline_of(work_b, g_group, 0u));
}

// Each entry that names a group works over an address the caller holds and an interface it reads out
// of the operand block, so a call naming neither has nothing to work over.
void test_the_group_entries_refuse_a_call_that_names_no_group(void)
{
    clear_v1(work_a);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_leave(work_a, EMBED_NULL, 0u), "a leave of no group was made");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_find(work_a, EMBED_NULL, 0u), "a lookup for no group was answered");

    IDEMIP_MLD6_IO(work_a)->group_args.group = EMBED_NULL;
    IDEMIP_MLD6_IO(work_a)->group_args.netif = 0u;
    Mld6.report_in(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status, "a report about no group was taken");

    // The interface is read against the table the same way.
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_leave(work_a, g_all_nodes, (embed_u8)IDEMIP_NETIF_COUNT),
                                  "a leave took an interface past the table");
}

// A join works over an address the caller holds, so one naming none has nothing to join.
void test_a_join_that_names_no_group_is_refused(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_join(work_a, EMBED_NULL, 0u), "a join of no group was made");
}

// RFC 2710 sec 4: "If a timer for the address is already running, it is reset to the new random
// value only if the requested Maximum Response Delay is less than the remaining value of the running
// timer." A query asking for a longer delay leaves the timer that is already running.
void test_a_query_asking_for_longer_than_the_running_timer_leaves_it(void)
{
    clear_v1(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 1000u, 0u));

    // A query with a short delay, which arms the report.
    IDEMIP_MLD6_IO(work_a)->query_args.group = g_group;
    IDEMIP_MLD6_IO(work_a)->query_args.netif = 0u;
    IDEMIP_MLD6_IO(work_a)->query_args.max_resp_ms = 1000u;
    IDEMIP_MLD6_IO(work_a)->query_args.now_ms = 1000u;
    IDEMIP_MLD6_IO(work_a)->query_args.rand = 0xFFFFFFFFu;
    Mld6.query_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_group, 0u));
    const embed_u32 armed = IDEMIP_MLD6_IO(work_a)->deadline_ms;

    // A second query asking for far longer: the timer that is running is the sooner one.
    IDEMIP_MLD6_IO(work_a)->query_args.group = g_group;
    IDEMIP_MLD6_IO(work_a)->query_args.netif = 0u;
    IDEMIP_MLD6_IO(work_a)->query_args.max_resp_ms = 100000u;
    IDEMIP_MLD6_IO(work_a)->query_args.now_ms = 1000u;
    IDEMIP_MLD6_IO(work_a)->query_args.rand = 0xFFFFFFFFu;
    Mld6.query_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(armed, IDEMIP_MLD6_IO(work_a)->deadline_ms,
                                     "a query asking for longer than the running timer reset it");

    // sec 4's General Query is over every group the interface listens to, and the same rule holds
    // for each of them: one asking for longer than the timer already running leaves it.
    (void)do_general_query(work_a, 0u, 100000u, 1000u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(armed, IDEMIP_MLD6_IO(work_a)->deadline_ms,
                                     "a General Query asking for longer than the running timer reset it");
}

// =============================================================================
// The RFC 9777 listener, in its RFC 5790 lightweight form
// =============================================================================
//
// RFC 9777 prints the message formats in sec 5, the record types in sec 5.2.13, and the change table
// in sec 6.1; RFC 5790 sec 4.2 and sec 4.4 narrow them. The vectors below are those record types and
// the RFC 3849 documentation prefix 2001:DB8::/32 for the sources. Each case cites the sentence it
// holds the module to.

// RFC 3849 documentation addresses, as the unicast sources sec 5.1.11 asks for.
static const embed_u8 g_s1[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_s2[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
static const embed_u8 g_s3[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03};
static const embed_u8 g_s4[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04};
static const embed_u8 g_s5[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05};

// Group i of a full table, a solicited-node address apart from g_group.
static void group_at(embed_u8 *grp, embed_u8 i)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = grp, .at = g_group, .size = IDEMIP_IP6_ADDR_LEN);
    grp[IDEMIP_IP6_ADDR_LEN - 1u] = (embed_u8)(0x40u + i);
}

// RFC 9777 sec 5.2.15: "FF02:0:0:0:0:0:0:16".
static const embed_u8 g_v2_routers[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x16};

// sec 5.2.13, the Record Types.
#define IS_IN 1u
#define IS_EX 2u
#define TO_IN 3u
#define TO_EX 4u
#define ALLOW 5u
#define BLOCK 6u

// The Report a write builds, large enough for any.
static embed_u8 g_out[1232];

// Back-to-back source lists, as a listen and a Query hand them over.
static embed_u8 g_list[4 * IDEMIP_IP6_ADDR_LEN];

static const embed_u8 *list_of(const embed_u8 *a, const embed_u8 *b, const embed_u8 *c, const embed_u8 *d)
{
    const embed_u8 *in[4] = {a, b, c, d};
    for (embed_word i = 0; i < 4; i++)
    {
        if (in[i] != EMBED_NULL)
        {
            EMBED_CALL(proxim.read, ProximusCfg, .dst = g_list + (i * IDEMIP_IP6_ADDR_LEN), .at = in[i],
                       .size = IDEMIP_IP6_ADDR_LEN);
        }
    }
    return g_list;
}

static IdemIpStatus do_listen(embed_u8 *w, const embed_u8 *grp, embed_u8 netif, IdemIpMld6Mode mode,
                              const embed_u8 *sources, embed_u8 nsrc, embed_u32 now)
{
    IDEMIP_MLD6_IO(w)->group_args = (Mld6GroupArgs){.group = grp,
                                                    .sources = sources,
                                                    .now_ms = now,
                                                    .rand = 0x13579BDFu,
                                                    .netif = netif,
                                                    .mode = mode,
                                                    .nsrc = nsrc};
    Mld6.listen(w);
    return IDEMIP_MLD6_IO(w)->status;
}

static IdemIpStatus do_query2(embed_u8 *w, const embed_u8 *grp, const embed_u8 *sources, embed_u16 nsrc,
                              embed_u32 max_resp, embed_u32 now)
{
    IDEMIP_MLD6_IO(w)->query_args = (Mld6QueryArgs){.group = grp,
                                                    .sources = sources,
                                                    .max_resp_ms = max_resp,
                                                    .rand = 0x2468ACE1u,
                                                    .now_ms = now,
                                                    .nsrc = nsrc,
                                                    .general = (grp == EMBED_NULL) ? 1u : 0u,
                                                    .v2 = 1u};
    Mld6.query_in(w);
    return IDEMIP_MLD6_IO(w)->status;
}

// A Query with no source, and with the Querier's Robustness Variable and Query Interval of RFC 9777 sec 5.1.8
// and 5.1.9.
static IdemIpStatus do_query2_with(embed_u8 *w, const embed_u8 *grp, embed_u32 max_resp, embed_u32 now, embed_u8 qrv,
                                   embed_u32 qqi_s)
{
    IDEMIP_MLD6_IO(w)->query_args = (Mld6QueryArgs){.group = grp,
                                                    .max_resp_ms = max_resp,
                                                    .qqi_s = qqi_s,
                                                    .rand = 0x2468ACE1u,
                                                    .now_ms = now,
                                                    .qrv = qrv,
                                                    .general = (grp == EMBED_NULL) ? 1u : 0u,
                                                    .v2 = 1u};
    Mld6.query_in(w);
    return IDEMIP_MLD6_IO(w)->status;
}

static IdemIpStatus do_query1(embed_u8 *w, const embed_u8 *grp, embed_u32 max_resp, embed_u32 now)
{
    IDEMIP_MLD6_IO(w)->query_args = (Mld6QueryArgs){
        .group = grp, .max_resp_ms = max_resp, .rand = 0x5u, .now_ms = now, .general = grp == EMBED_NULL};
    Mld6.query_in(w);
    return IDEMIP_MLD6_IO(w)->status;
}

// One sweep. Returns nonzero when it owes an MLDv2 Report.
static int sweep2(embed_u8 *w, embed_u32 now)
{
    IDEMIP_MLD6_IO(w)->tick_args = (Mld6TickArgs){.now_ms = now, .rand = 0x0BADF00Du};
    Mld6.tick(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(w)->status);
    return IDEMIP_MLD6_IO(w)->owe.v2 ? 1 : 0;
}

// Builds the Report owed into g_out, and returns its octets, or 0 when write refused.
static embed_word do_write(embed_u8 *w, embed_word cap)
{
    IDEMIP_MLD6_IO(w)->write_args = (Mld6WriteArgs){.out = g_out, .cap = cap};
    Mld6.write(w);
    return (IDEMIP_MLD6_IO(w)->status == IDEMIP_OK) ? IDEMIP_MLD6_IO(w)->out_len : 0u;
}

// Record k of the Report in g_out, walked from the first by each record's Number of Sources.
static const embed_u8 *rec(embed_word k)
{
    const embed_u8 *p = g_out + 8;
    for (embed_word i = 0; i < k; i++)
    {
        // Explicit cast narrows the read to its width.
        p += 20u + (16u * (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p + 2, .width = MMGR_ENDIAN_16));
    }
    return p;
}

static embed_u16 nrec(void)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 6, .width = MMGR_ENDIAN_16);
}

// Asserts record k has this type, group and source count.
static void expect_rec(embed_word k, embed_u8 type, const embed_u8 *grp, embed_u16 n)
{
    // Explicit cast narrows the read to its width.
    const embed_u8 *r = rec(k);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(type, r[0], "Record Type");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, r[1], "sec 5.2.11: Aux Data Len MUST be zero");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(
        n, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = r + 2, .width = MMGR_ENDIAN_16),
        "Number of Sources");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(grp, r + 4, IDEMIP_IP6_ADDR_LEN);
}

// Whether record k names this source.
static int rec_has(embed_word k, const embed_u8 *src)
{
    const embed_u8 *r = rec(k);
    // Explicit cast narrows the read to its width.
    for (embed_u16 i = 0;
         i < (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = r + 2, .width = MMGR_ENDIAN_16); i++)
    {
        if (idemip_bytes_eq(r + 20 + (16u * i), src, IDEMIP_IP6_ADDR_LEN))
        {
            return 1;
        }
    }
    return 0;
}

// Sweeps and writes every Report due by that clock, and returns how many it wrote.
static int drain2(embed_u8 *w, embed_u32 now)
{
    int n = 0;
    for (int guard = 0; guard < 64; guard++)
    {
        IDEMIP_MLD6_IO(w)->tick_args = (Mld6TickArgs){.now_ms = now, .rand = 0x0BADF00Du};
        Mld6.tick(w);
        if (IDEMIP_MLD6_IO(w)->expired == 0u)
        {
            break;
        }
        if (IDEMIP_MLD6_IO(w)->owe.v2)
        {
            TEST_ASSERT_NOT_EQUAL(0u, do_write(w, EMBED_SIZEOF(g_out)));
            n++;
        }
    }
    return n;
}

// --- the Report a write builds -----------------------------------------------

// RFC 9777 sec 8.2.1 runs an interface in MLDv2 mode until an MLDv1 Query arrives, and sec 6.1: "A
// change of per-interface state causes the node to immediately transmit a State Change Report". A
// (*,G) join is RFC 5790 sec 4.4's "TO_EX({})".
//
// RFC 8504 sec 5.11: "Nodes that need to join multicast groups MUST support MLDv2 [RFC3810]."
// RFC 8504 sec 5.11: "the requirement to support MLDv2 on all nodes was upgraded to a MUST."
// RFC 9777 sec 5.2.11: "implementations of MLDv2 MUST NOT include any auxiliary data (i.e., MUST set the Aux Data Len
// field to zero) in any transmitted Multicast Address Record"
// RFC 9777 sec 5.2.12: "When sending a Report, an MLDv2 implementation MUST NOT include additional octets beyond the
// last Multicast Address Record."
void test_a_join_on_a_cleared_table_owes_a_to_ex_report(void)
{
    // Explicit cast narrows the read to its width.
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 1000u, 0x1u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.v2, "sec 6.1 sends a State Change Report at once");
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report, "an MLDv2 interface sends no MLDv1 Report");
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v1);

    const embed_word len = do_write(work_a, EMBED_SIZEOF(g_out));
    TEST_ASSERT_EQUAL_UINT(8u + 20u, len);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(143u, g_out[0], "sec 5.2: Type = 143");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, g_out[1], "sec 5.2.1: Reserved is zero");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(
        0u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 2, .width = MMGR_ENDIAN_16),
        "the caller fills the Checksum");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(
        0u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_out + 4, .width = MMGR_ENDIAN_16),
        "sec 5.2.1: Reserved is zero");
    TEST_ASSERT_EQUAL_UINT16(1u, nrec());
    expect_rec(0, TO_EX, g_group, 0u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(g_v2_routers, IDEMIP_MLD6_IO(work_a)->dest, IDEMIP_IP6_ADDR_LEN,
                                          "sec 5.2.15 sends a Version 2 Report to FF02::16");
}

// sec 6.1: "[Robustness Variable] - 1 retransmissions are scheduled, through a Retransmission Timer, at
// intervals chosen at random from the range (0, [Unsolicited Report Interval])". With the sec 9.1
// default of 2 that is one more, inside a second and never at the clock of the change.
//
// RFC 9777 sec 9.1: "The value of the Robustness Variable MUST NOT be zero and SHOULD NOT be one."
// RFC 2710 sec 7.1: "The Robustness Variable MUST NOT be zero, and SHOULD NOT be one."
void test_a_state_change_report_goes_robustness_times(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 1000u, 0x1u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));

    TEST_ASSERT_EQUAL_INT_MESSAGE(0, sweep2(work_a, 1000u), "the range (0, URI) excludes zero");
    TEST_ASSERT_EQUAL_INT(1, sweep2(work_a, 1000u + IDEMIP_MLD6_UNSOLICITED_MS - 1u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, TO_EX, g_group, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, drain2(work_a, 100000u), "a third State Change Report went out");
}

// RFC 9777 sec 6.1 deletes the record, and the "non-existent" state "is considered to have an INCLUDE
// filter mode and an empty source list", so a (*,G) leave is RFC 5790 sec 4.4's "TO_IN({})". The group
// is no longer listened to while the change retransmits, and the entry frees after the last one.
void test_a_leave_owes_to_in_with_no_source_and_frees_after_the_retransmissions(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_TRUE(IDEMIP_MLD6_IO(work_a)->owe.v2);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.done, "an MLDv2 interface sends no Done");
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, TO_IN, g_group, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_find(work_a, g_group, 0u), "a left group was still found");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_leave(work_a, g_group, 0u), "a group was left twice");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, do_report_in(work_a, g_group, 0u), "a left group heard a Report");

    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 10000u));
    expect_rec(0, TO_IN, g_group, 0u);
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 20000u));

    // Every entry is free again: the table takes GROUPS new joins.
    for (embed_u8 i = 0; i < IDEMIP_MLD6_GROUPS; i++)
    {
        embed_u8 grp[IDEMIP_IP6_ADDR_LEN];
        group_at(grp, i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, grp, 0u));
        TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, do_join(work_a, g_group2, 0u), "a full MLDv2 table must be BUSY");
}

// RFC 5790 sec 4.2: "INCLUDE (A) INCLUDE (B) ALLOW(B-A), BLOCK(A-B)", with the non-existent record as
// INCLUDE({}), so the first INCLUDE join is ALLOW(B). RFC 9777 sec 6.1 merges a change that comes while an
// earlier one retransmits: "ALLOW All with retransmission state (i.e., all sources from the
// Retransmission List) that must be forwarded" and "BLOCK All with retransmission state that must be
// blocked".
void test_include_changes_send_allow_and_block_over_the_retransmission_list(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, g_s2, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_MLD6_IO(work_a)->view.nsrc);
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT16(1u, nrec());
    expect_rec(0, ALLOW, g_global, 2u);
    TEST_ASSERT_TRUE(rec_has(0, g_s1) && rec_has(0, g_s2));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s2, g_s3, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT16(2u, nrec());
    expect_rec(0, ALLOW, g_global, 2u);
    TEST_ASSERT_TRUE_MESSAGE(rec_has(0, g_s2) && rec_has(0, g_s3), "ALLOW holds s2, still retransmitted, and s3");
    expect_rec(1, BLOCK, g_global, 1u);
    TEST_ASSERT_TRUE(rec_has(1, g_s1));

    // The retransmission: s1 and s3 were set to 2 and are at 1, s2 is at 0 and drops out.
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));
    TEST_ASSERT_EQUAL_UINT16(2u, nrec());
    expect_rec(0, ALLOW, g_global, 1u);
    TEST_ASSERT_TRUE(rec_has(0, g_s3));
    expect_rec(1, BLOCK, g_global, 1u);
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 10000u));
}

// The list compacts as counters reach zero: a source that reached zero ahead of one that did not
// leaves the second at the front, and it still goes out.
void test_a_source_behind_a_spent_one_still_retransmits(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, g_s2, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, ALLOW, g_global, 2u);

    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));
    TEST_ASSERT_EQUAL_UINT16(1u, nrec());
    expect_rec(0, ALLOW, g_global, 1u);
    TEST_ASSERT_TRUE_MESSAGE(rec_has(0, g_s2), "the source behind the spent one did not go out");
}

// RFC 5790 sec 4.2: "INCLUDE (A) EXCLUDE ({}) TO_EX({})" and "EXCLUDE ({}) INCLUDE (B) TO_IN(B)". RFC 9777 sec 6.1:
// "If the per-interface listening change that triggers the new report is a filter mode change, then
// the next [Robustness Variable] State Change Reports will include a Filter Mode Change Record."
void test_a_filter_mode_change_sends_to_ex_and_to_in(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_global, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_EXCLUDE, IDEMIP_MLD6_IO(work_a)->view.mode);
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_UINT16(1u, nrec());
    expect_rec(0, TO_EX, g_global, 0u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, TO_IN, g_global, 1u);
    TEST_ASSERT_TRUE(rec_has(0, g_s1));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));
    expect_rec(0, TO_IN, g_global, 1u);
}

// sec 6.1: while the Filter Mode Retransmission Counter is above zero each report holds the Filter
// Mode Change Record, "even if any number of source list changes occur in that period". Once it
// reaches zero, "if source list changes have resulted in additional reports being scheduled, then the
// next State Change Report will include Source List Change Records".
void test_a_source_change_under_a_filter_mode_change_follows_it(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_global, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 6000u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, TO_IN, g_global, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, g_s2, EMBED_NULL, EMBED_NULL), 2u, 6000u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, TO_IN, g_global, 2u);

    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 8000u));
    expect_rec(0, ALLOW, g_global, 1u);
    TEST_ASSERT_TRUE(rec_has(0, g_s2));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 10000u));
    expect_rec(0, ALLOW, g_global, 1u);
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 20000u));
}

// RFC 9777 sec 4.2: "a change of the per-socket state does not necessarily result in a change of the
// per-interface state". The same record again changes nothing and owes nothing, and a source named
// twice counts once.
void test_a_listen_that_changes_nothing_owes_nothing(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, g_s1, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IDEMIP_MLD6_IO(work_a)->view.nsrc, "a source named twice counted twice");
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v2);

    // INCLUDE with no source for a group with no record is the non-existent record already.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_group, 0u, IDEMIP_MLD6_INCLUDE, EMBED_NULL, 0u, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v2);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_MLD6_NONE, IDEMIP_MLD6_IO(work_a)->index);
}

// RFC 5790 sec 3.1 keeps EXCLUDE "only for excluding null source-lists". RFC 9777 sec 4.2: "If system
// resource limits are reached when a per-interface state source list is calculated, an error MUST be
// returned". sec 5.1.11 makes each source unicast.
//
// RFC 9777 sec 3: "When an operation causes the source-list size limit to be exceeded, the service interface SHOULD
// return an error."
void test_listen_refuses_what_rfc_5790_and_rfc_9777_bar(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_EXCLUDE,
                                                list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                                list_of(g_s1, g_s2, g_s3, EMBED_NULL), IDEMIP_MLD6_SOURCES + 1u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE, EMBED_NULL, 1u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                                list_of(g_s1, g_group, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_listen(work_a, g_global, 0u, (IdemIpMld6Mode)2, EMBED_NULL, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_listen(work_a, g_unicast, 0u, IDEMIP_MLD6_EXCLUDE, EMBED_NULL, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_listen(work_a, EMBED_NULL, 0u, IDEMIP_MLD6_EXCLUDE, EMBED_NULL, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_ERR, do_listen(work_a, g_global, (embed_u8)IDEMIP_NETIF_COUNT, IDEMIP_MLD6_EXCLUDE, EMBED_NULL, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_global, 0u));
}

// The sec 6.1 Retransmission List holds twice IDEMIP_MLD6_SOURCES. A change whose difference has no room
// left is BUSY and leaves the record, and the same change goes through once the counters drain. A
// change whose difference the list holds already needs no room.
void test_a_full_retransmission_list_is_busy_until_it_drains(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, g_s2, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s3, g_s4, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, ALLOW, g_global, 2u);
    expect_rec(1, BLOCK, g_global, 2u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                                 list_of(g_s3, g_s5, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v2);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_global, 0u));
    IDEMIP_MLD6_IO(work_a)->group_args.source = g_s3;
    Mld6.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status, "a BUSY change altered the record");

    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s3, g_s5, EMBED_NULL, EMBED_NULL), 2u, 6000u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, ALLOW, g_global, 1u);
    TEST_ASSERT_TRUE(rec_has(0, g_s5));
    expect_rec(1, BLOCK, g_global, 1u);
    TEST_ASSERT_TRUE(rec_has(1, g_s4));

    // Every source of this difference is on the list already, so it takes no new row.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s4, g_s3, EMBED_NULL, EMBED_NULL), 2u, 6000u));
}

// RFC 9777 sec 6: "No MLD messages are ever sent regarding neither the link-scope all-nodes multicast
// address, nor any multicast address of scope 0 (reserved) or 1 (node-local)." The record still holds,
// and a leave frees it at once, with nothing to retransmit.
void test_an_unreported_group_changes_its_record_and_sends_nothing(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope1, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v2);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_scope1, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_scope1, EMBED_NULL, 0u, 1u, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, drain2(work_a, 60000u), "a Query for a scope-1 group scheduled a response");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_scope1, 0u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v2);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_find(work_a, g_scope1, 0u));
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 60000u));
}

// RFC 9777 sec 4.2: a packet goes to a socket by its source when the record is INCLUDE. find hears the
// source, and an EXCLUDE record with RFC 5790's empty list takes any.
void test_find_takes_only_a_source_the_include_list_holds(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    IDEMIP_MLD6_IO(work_a)->group_args.source = g_s1;
    Mld6.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_INCLUDE, IDEMIP_MLD6_IO(work_a)->view.mode);
    IDEMIP_MLD6_IO(work_a)->group_args.source = g_s2;
    Mld6.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status, "an INCLUDE record took another source");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    IDEMIP_MLD6_IO(work_a)->group_args.group = g_group;
    IDEMIP_MLD6_IO(work_a)->group_args.source = g_s2;
    Mld6.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
}

// --- write -------------------------------------------------------------------

// A call that owes no Report, or a buffer short of the Report it owes, is ERR, and nothing changes: a
// retry with room writes the same Report.
void test_write_refuses_and_a_retry_with_room_writes_the_same_report(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_UINT(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    IDEMIP_MLD6_IO(work_a)->write_args = (Mld6WriteArgs){.out = EMBED_NULL, .cap = EMBED_SIZEOF(g_out)};
    Mld6.write(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, do_write(work_a, 7u));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, do_write(work_a, 8u + 20u + 15u), "a short buffer took the record");
    TEST_ASSERT_EQUAL_UINT(8u + 20u + 16u, do_write(work_a, 8u + 20u + 16u));
    expect_rec(0, ALLOW, g_global, 1u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, do_write(work_a, EMBED_SIZEOF(g_out)), "one Report was written twice");
}

// sec 6.3 item 1: "Multiple Current State Records are packed into individual Report messages, to the
// extent possible." A buffer that holds two of four sets more, the next write holds the other two, and
// a buffer that holds none is ERR.
void test_a_general_response_that_does_not_fit_goes_on_in_the_next_write(void)
{
    Mld6.clear(work_a);
    embed_u8 grp[IDEMIP_IP6_ADDR_LEN];
    for (embed_u8 i = 0; i < IDEMIP_MLD6_GROUPS; i++)
    {
        group_at(grp, i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, grp, 0u));
        TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    }
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_MLD6_GROUPS, drain2(work_a, 5000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 10000u, 6000u));
    TEST_ASSERT_EQUAL_INT(1, sweep2(work_a, 16000u));

    TEST_ASSERT_EQUAL_UINT(0u, do_write(work_a, 8u + 19u));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.more);

    // Two records to a buffer, in table order, until the last write sets no more.
    embed_u8 seen = 0u;
    for (int guard = 0; guard < (int)IDEMIP_MLD6_GROUPS; guard++)
    {
        const embed_word len = do_write(work_a, 8u + 40u + 19u);
        TEST_ASSERT_NOT_EQUAL(0u, len);
        for (embed_u16 k = 0u; k < nrec(); k++)
        {
            group_at(grp, seen);
            expect_rec(k, IS_EX, grp, 0u);
            seen++;
        }
        if (!IDEMIP_MLD6_IO(work_a)->owe.more)
        {
            break;
        }
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(2u, nrec(), "a write that left records out did not fill its buffer");
    }
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_MLD6_GROUPS, seen, "the response did not report every group once");
    TEST_ASSERT_EQUAL_UINT(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
}

// --- query received ----------------------------------------------------------

// RFC 9777 sec 6.3 item 1: the Interface Timer sends "one Current State Record ... for each multicast address for
// which the specified interface has listening state". RFC 5790 sec 4.4 lets IS_EX({}) and IS_IN(x) go.
// sec 6.2 draws the delay "in the range (0, [Maximum Response Delay])", and sec 6.3 bars a Report
// "immediately upon reception of a General Query".
void test_a_general_query_owes_one_current_state_report(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope1, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 1u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(3, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 10000u, 6000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, sweep2(work_a, 6000u), "sec 6.3 bars a Report upon the Query");
    TEST_ASSERT_EQUAL_INT(1, sweep2(work_a, 16000u - 1u));
    TEST_ASSERT_EQUAL_UINT(8u + 20u + 36u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.more);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(2u, nrec(), "sec 6 reports nothing for a scope-1 group");
    expect_rec(0, IS_EX, g_group, 0u);
    expect_rec(1, IS_IN, g_global, 1u);
    TEST_ASSERT_TRUE(rec_has(1, g_s1));
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 60000u));
}

// sec 6.2 rule 1: "If there is a pending response to a previous General Query scheduled sooner than the
// selected delay, no additional response needs to be scheduled." Rule 2: a General Query that draws
// sooner replaces the pending one, "Any previously pending response to a General Query is canceled."
//
// RFC 9777 sec 6.3: "any such implementation MUST avoid the "ack-implosion" problem, i.e., MUST NOT send a Report
// immediately upon reception of a General Query."
void test_rules_1_and_2_over_the_interface_timer(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 1u, 6000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_group, EMBED_NULL, 0u, 10000u, 6000u));
    TEST_ASSERT_EQUAL_INT(1, sweep2(work_a, 6001u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, IS_EX, g_group, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, drain2(work_a, 60000u), "rule 1 must not schedule the specific response");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 10000u, 70000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 1u, 70000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, sweep2(work_a, 70001u), "rule 2 must move the Interface Timer sooner");
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 90000u));

    // Rule 1 holds for a second General Query too: the sooner response stands.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 1u, 100000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 10000u, 100000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, sweep2(work_a, 100001u), "a later General Query pushed the response back");
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));

    // sec 6.3 item 1 reports "each multicast address for which the specified interface has listening
    // state". Once the group leaves before the timer, the interface has none, so nothing goes out.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 1u, 120000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, sweep2(work_a, 120001u), "a response with no record went out");
    TEST_ASSERT_NOT_EQUAL(0u, IDEMIP_MLD6_IO(work_a)->expired);

    // A General Query with nothing to report schedules nothing: no group, a group on the other
    // interface, and a group sec 6 sends nothing for.
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 1u, 0u));
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 60000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 1u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope1, 0u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 60000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 1u, 70000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, drain2(work_a, 80000u), "interface 0 answered for interface 1's group");
}

// sec 6.2 rule 3, then sec 6.3 item 2: a Multicast Address Specific Query owes "a single Current State
// Record", and item 3: a Source Specific Query owes "IS_IN (A*B)" for INCLUDE (A) and "IS_IN (B-A)" for
// EXCLUDE (A).
void test_rule_3_and_the_records_a_specific_query_owes(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, g_s2, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(2, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_group, EMBED_NULL, 0u, 1000u, 6000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 7000u));
    expect_rec(0, IS_EX, g_group, 0u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_query2(work_a, g_group, list_of(g_s1, g_s2, EMBED_NULL, EMBED_NULL), 2u, 1000u, 8000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 9000u));
    expect_rec(0, IS_IN, g_group, 2u);
    TEST_ASSERT_TRUE(rec_has(0, g_s1) && rec_has(0, g_s2));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_global, EMBED_NULL, 0u, 1000u, 10000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 11000u));
    expect_rec(0, IS_IN, g_global, 2u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_query2(work_a, g_global, list_of(g_s2, g_s3, EMBED_NULL, EMBED_NULL), 2u, 1000u, 12000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 13000u));
    expect_rec(0, IS_IN, g_global, 1u);
    TEST_ASSERT_TRUE_MESSAGE(rec_has(0, g_s2), "IS_IN (A*B) must hold only the source in both");

    // sec 6.2: no record "corresponds to the queried multicast address (and source)", so nothing goes.
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, do_query2(work_a, g_global, list_of(g_s3, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 1000u, 14000u));
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 15000u));
}

// sec 6.2 rule 4: a Multicast Address Specific Query over a pending Source Specific response clears the
// list, and "The new response is scheduled to be sent at the earliest of the remaining time for the
// pending report and the selected delay." Rule 5 adds the sources of a second Source Specific Query.
void test_rules_4_and_5_merge_a_pending_response(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, do_query2(work_a, g_group, list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 10000u, 6000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          do_query2(work_a, g_group, list_of(g_s2, g_s1, EMBED_NULL, EMBED_NULL), 2u, 10000u, 6000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 20000u));
    expect_rec(0, IS_IN, g_group, 2u);
    TEST_ASSERT_TRUE_MESSAGE(rec_has(0, g_s1) && rec_has(0, g_s2), "rule 5 must merge the two source lists");

    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, do_query2(work_a, g_group, list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 10000u, 30000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_group, EMBED_NULL, 0u, 1u, 30000u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, sweep2(work_a, 30001u), "rule 4 must take the earliest of the two");
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, IS_EX, g_group, 0u);

    // With the list cleared, a Source Specific Query keeps the response a Multicast Address one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_group, EMBED_NULL, 0u, 10000u, 40000u));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, do_query2(work_a, g_group, list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 20000u, 40000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 60000u));
    expect_rec(0, IS_EX, g_group, 0u);
}

// More queried sources than the list holds fall back to the Multicast Address Specific response, whose
// IS_EX({}) wants every source the Query named and more.
void test_queried_sources_past_the_bound_fall_back_to_the_current_state(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_group, list_of(g_s1, g_s2, g_s3, g_s1), 4u, 1000u, 6000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 8000u));
    expect_rec(0, IS_EX, g_group, 0u);
}

// sec 6.3 item 3: "If the resulting Current State Record has an empty set of source addresses, then no
// response is sent." An INCLUDE record that drops the one queried source before the timer owes nothing
// for it.
void test_a_source_response_left_empty_sends_nothing(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, g_s2, EMBED_NULL, EMBED_NULL), 2u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, do_query2(work_a, g_global, list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 10000u, 6000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s2, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 6000u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    for (embed_u32 t = 6000u; t <= 17000u; t += 1000u)
    {
        while (sweep2(work_a, t) || IDEMIP_MLD6_IO(work_a)->expired != 0u)
        {
            if (IDEMIP_MLD6_IO(work_a)->owe.v2)
            {
                TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
                TEST_ASSERT_NOT_EQUAL_MESSAGE(IS_IN, rec(0)[0], "an empty IS_IN response went out");
            }
        }
    }
}

// A Specific Query names a record. One for a group with none, or a group that left and only
// retransmits the change, is ERR, as in MLDv1 mode. A Source Specific Query must hand its sources over.
void test_a_v2_query_for_a_group_not_listened_to_is_refused(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_query2(work_a, g_group, EMBED_NULL, 0u, 1000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_query2(work_a, g_group, EMBED_NULL, 3u, 1000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_group, EMBED_NULL, 0u, 10000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, do_query2(work_a, g_group, EMBED_NULL, 0u, 1000u, 0u));

    // The leave cancelled the response the Query had scheduled.
    for (embed_u32 t = 0u; t <= 20000u; t += 1000u)
    {
        while (sweep2(work_a, t) || IDEMIP_MLD6_IO(work_a)->expired != 0u)
        {
            if (IDEMIP_MLD6_IO(work_a)->owe.v2)
            {
                TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
                TEST_ASSERT_EQUAL_UINT8_MESSAGE(TO_IN, rec(0)[0], "a left group answered a Query");
            }
        }
    }
}

// sec 5.1.8: "Routers adopt the QRV value from the most recently received Query as their own
// [Robustness Variable] value". sec 9 asks every node on a link for the same value, so the interface
// takes it too: a QRV of 3 sends a State Change Report three times.
void test_the_qrv_of_a_query_sets_the_robustness_variable(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2_with(work_a, EMBED_NULL, 1000u, 0u, 3u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 2000u));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 4000u));
    TEST_ASSERT_EQUAL_INT(0, drain2(work_a, 60000u));
}

// --- the MLDv1 compatibility mode --------------------------------------------

// RFC 9777 sec 8.2.1: an MLDv1 General Query sets MLDv1 mode. sec 9.12 sets its timer to "([Robustness
// Variable] times [Query Interval] in the last Query received) plus ([Query Response Interval])".
// "Whenever a host changes its compatibility mode, it cancels all its pending responses and
// retransmission timers." The host goes back to MLDv2 mode when the timer expires.
//
// RFC 9777 sec 8.2.1: "In order to be compatible with MLDv1 routers, MLDv2 hosts MUST operate in version 1
// compatibility mode."
// RFC 9777 sec 8.2.1: "This configuration option SHOULD be disabled by default."
//
// RFC 5790 sec 6.3: "LW-MLDv2 hosts and routers MUST interoperate with hosts and routers running MLDv1."
void test_an_mldv1_query_runs_mldv1_until_the_older_querier_timer_expires(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, EMBED_NULL, EMBED_NULL, 0u, 10000u, 0u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 0u, 100u));
    TEST_ASSERT_TRUE(IDEMIP_MLD6_IO(work_a)->owe.v1);
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, sweep(work_a, 100u), "the MLDv1 Query owes an MLDv1 Report");
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v2);
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, drain2(work_a, 20000u), "the switch must cancel the MLDv2 timers");

    // A join in MLDv1 mode is the RFC 2710 one, and a leave sends the Done.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 30000u));
    TEST_ASSERT_TRUE(IDEMIP_MLD6_IO(work_a)->owe.report);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s2, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 30000u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.report || IDEMIP_MLD6_IO(work_a)->owe.v2,
                              "MLDv1 carries no source, so a source change sends nothing");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, drain(work_a, 40000u), "the RFC 2710 join timer repeats the Report");

    // 2 x 125 s + 10 s from the Query at 100.
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 100u + 260000u - 1u));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 100u + 260000u));
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->owe.v1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_group, 0u));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.v1, "the interface did not switch back to MLDv2");
}

// The timeout takes the Robustness Variable and the Query Interval the last MLDv2 Query gave: QRV 3 and
// a QQI of 20 s make it 3 x 20 s + 10 s.
void test_the_older_querier_timeout_takes_the_last_qrv_and_qqi(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2_with(work_a, EMBED_NULL, 1000u, 0u, 3u, 20u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 1000u, 0u));
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 70000u - 1u));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 70000u));
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 70000u, 0x1u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.v2, "MLDv2 mode came back");
}

// The Older Version Querier Present timer is per interface. Two that expire at one clock are two
// timers due, and each sweep switches one interface back to MLDv2.
//
// RFC 9777 sec 8.2.1: "MLDv2 hosts MUST keep state per local interface regarding the compatibility mode of each
// attached link."
void test_two_older_querier_timers_due_at_once_switch_one_per_sweep(void)
{
    Mld6.clear(work_a);
    for (embed_u8 n = 0u; n < 2u; n++)
    {
        IDEMIP_MLD6_IO(work_a)->query_args = (Mld6QueryArgs){.general = 1u, .netif = n};
        Mld6.query_in(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    }
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 260000u));
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->netif);
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 260000u));
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_a)->netif);
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 260000u));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->expired);
}

// In the MLDv1 mode of RFC 9777 "a host acts in MLDv1 compatibility mode, using only the MLDv1 protocol", so an MLDv2
// Query runs the RFC 2710 rules and does not restart the Older Version Querier Present timer. In MLDv2
// mode, sec 8.2.2 lets an MLDv1 Report suppress an MLDv2 Report, and this host does not.
void test_an_mldv2_query_in_mldv1_mode_runs_the_rfc_2710_rules(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_group, 0u));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_MLD6_IO(work_a)->view.last_reporter, "an MLDv1 Report suppressed an MLDv2 one");
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 1000u, 10000u));
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 11000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2(work_a, g_group, EMBED_NULL, 0u, 1000u, 20000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, IDEMIP_MLD6_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_INT(1, drain(work_a, 21000u));
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 10000u + 260000u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IDEMIP_MLD6_IO(work_a)->expired, "the MLDv2 Query restarted the timer");
}

// RFC 9777 sec 8.2.1 gives MLDv1 mode to a General Query alone: "whenever an MLDv1 Multicast Address
// Listener General Query is received on that interface". An MLDv1 Query for one address does not change
// the mode, so the source filters stay on the link and the answer is an MLDv2 Report. Its QRV and its
// Query Interval are no fields of MLDv1, so the interface does not take them.
void test_an_mldv1_specific_query_does_not_change_the_mode(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(1, drain2(work_a, 5000u));
    IDEMIP_MLD6_IO(work_a)->query_args =
        (Mld6QueryArgs){.group = g_group, .max_resp_ms = 1000u, .rand = 0x5u, .now_ms = 10000u, .qrv = 5u, .qqi_s = 1u};
    Mld6.query_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->owe.v1, "a Query for one address changed the mode");
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, drain2(work_a, 11000u), "the answer is one MLDv2 Report");

    // A later MLDv1 General Query runs its timer for the defaults, 2 x 125 s + 10 s.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 1000u, 20000u));
    TEST_ASSERT_TRUE(IDEMIP_MLD6_IO(work_a)->owe.v1);
    (void)drain(work_a, 21000u);
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 20000u + 260000u - 1u));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_MLD6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(0, sweep(work_a, 20000u + 260000u));
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_MLD6_IO(work_a)->expired);
}

// --- resend ------------------------------------------------------------------

// RFC 9777 sec 5.2.14: "Once a valid link-local address is available, a node SHOULD generate new MLDv2
// Report messages for all multicast addresses joined on the interface." Each record restates itself
// [Robustness Variable] times, from this clock. In MLDv1 mode each group's RFC 2710 timer falls due.
void test_resend_restates_every_group_of_the_interface(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_global, 0u, IDEMIP_MLD6_INCLUDE,
                                               list_of(g_s1, EMBED_NULL, EMBED_NULL, EMBED_NULL), 1u, 0u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope1, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_group2, 1u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    TEST_ASSERT_EQUAL_INT(3, drain2(work_a, 5000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_leave(work_a, g_scope1, 0u));

    IDEMIP_MLD6_IO(work_a)->group_args = (Mld6GroupArgs){.now_ms = 6000u, .netif = 0u};
    Mld6.resend(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(1, sweep2(work_a, 6000u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, TO_EX, g_group, 0u);
    TEST_ASSERT_EQUAL_INT(1, sweep2(work_a, 6000u));
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, TO_IN, g_global, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(2, drain2(work_a, 10000u), "each record goes out [Robustness Variable] times");

    IDEMIP_MLD6_IO(work_a)->group_args = (Mld6GroupArgs){.netif = (embed_u8)IDEMIP_NETIF_COUNT};
    Mld6.resend(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 10000u, 20000u));
    TEST_ASSERT_EQUAL_INT(2, drain(work_a, 40000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, g_scope1, 0u));
    IDEMIP_MLD6_IO(work_a)->group_args = (Mld6GroupArgs){.now_ms = 50000u, .netif = 0u};
    Mld6.resend(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(2, drain(work_a, 50000u), "MLDv1 mode must report each group again");
}

// --- source-specific multicast ---------------------------------------------------

// FF3E::8000:1, in the FF3x::/32 of RFC 4607 sec 1.
static const embed_u8 g_ssm[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x3E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0x01};

// RFC 4604 sec 2.1: a host that gets "a non-source-specific request to receive multicast traffic sent to an SSM
// destination address" gives the application an error. RFC 4607 sec 1: "a system should treat all of FF3x::/32 as SSM
// addresses", with each scope. A group with a network prefix length (RFC 3306), or without the P flag, is not in it.
//
// RFC 9777 sec 5.2.13: "An SSM-aware host SHOULD NOT send a MODE_IS_EXCLUDE record type for multicast addresses that
// fall within the SSM address range"
// RFC 9777 sec 5.2.13: "An SSM-aware host SHOULD NOT send a CHANGE_TO_EXCLUDE_MODE record type for multicast addresses
// that fall within the SSM address range."
// RFC 4604 sec 2: "The GMP module on a host or router SHOULD have a configuration option to set the SSM address
// range(s)." RFC 4604 sec 2: "If this configuration option exists, it MUST default to the IANA-allocated SSM range."
// RFC 4604 sec 2: "The mechanism for setting this configuration option MUST at least allow for manual configuration."
// RFC 4604 sec 2.1: "it SHOULD return an error to the application"
// RFC 4604 sec 2.2.2: "An SSM-aware host SHOULD NOT send any of the following record types for an SSM address."
void test_rfc4604_a_listen_with_no_source_is_refused_in_the_ssm_range(void)
{
    static const embed_u8 in_range[][IDEMIP_IP6_ADDR_LEN] = {
        {0xFF, 0x32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0x01},
        {0xFF, 0x3E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0x01},
        {0xFF, 0x35, 0, 0, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0x80, 0, 0, 0x01},
    };
    static const embed_u8 outside[][IDEMIP_IP6_ADDR_LEN] = {
        {0xFF, 0x3E, 0, 0x40, 0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0x80, 0, 0, 0x01},
        {0xFF, 0x1E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0x01},
        {0xFF, 0x7E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0x01},
    };
    const IdemIpStatus want = IDEMIP_ENABLE_SSM ? IDEMIP_ERR : IDEMIP_OK;
    for (embed_word i = 0u; i < EMBED_SIZEOF(in_range) / EMBED_SIZEOF(in_range[0]); i++)
    {
        Mld6.clear(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, do_join(work_a, in_range[i], 0u), "a join with no source");
        Mld6.clear(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, do_listen(work_a, in_range[i], 0u, IDEMIP_MLD6_EXCLUDE, EMBED_NULL, 0u, 0u),
                                      "a listen in EXCLUDE mode");
        TEST_ASSERT_EQUAL_INT(!IDEMIP_ENABLE_SSM, IDEMIP_MLD6_IO(work_a)->index != IDEMIP_MLD6_NONE);
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(outside) / EMBED_SIZEOF(outside[0]); i++)
    {
        Mld6.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join(work_a, outside[i], 0u));
    }

    // A refused request leaves the record of the channel as it was.
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_ssm, 0u, IDEMIP_MLD6_INCLUDE, g_s1, 1u, 0u));
    TEST_ASSERT_EQUAL_INT(want, do_join(work_a, g_ssm, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_find(work_a, g_ssm, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_SSM ? IDEMIP_MLD6_INCLUDE : IDEMIP_MLD6_EXCLUDE,
                          IDEMIP_MLD6_IO(work_a)->view.mode);
}

// RFC 9777 sec 8.2.1: "An SSM-aware host that receives an MLDv1 General Query or MLDv1 Group Specific Query for a
// multicast address in the SSM address range SHOULD log an error."
// RFC 4604 sec 2.2.3: "A host SHOULD log an error if it receives an IGMPv1, IGMPv2, or MLDv1 query for an SSM address"
// RFC 4604 sec 2.2.5: "A host SHOULD log an error in this case"
void test_rfc9777_an_older_query_is_reported_for_the_log(void)
{
    const int on = IDEMIP_ENABLE_SSM;
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_ssm, 0u, IDEMIP_MLD6_INCLUDE, g_s1, 1u, 0u));
    (void)do_query1(work_a, g_ssm, 1000u, 20000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(on, IDEMIP_MLD6_IO(work_a)->ssm_older, "an MLDv1 Query for the group");
    (void)do_query2_with(work_a, g_ssm, 1000u, 20000u, 2u, 125u);
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->ssm_older);
    (void)do_query1(work_a, g_group, 1000u, 20000u);
    TEST_ASSERT_FALSE(IDEMIP_MLD6_IO(work_a)->ssm_older);
    (void)do_query1(work_a, EMBED_NULL, 1000u, 20000u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(on, IDEMIP_MLD6_IO(work_a)->ssm_older, "an MLDv1 General Query");
    (void)do_query2_with(work_a, EMBED_NULL, 1000u, 20000u, 2u, 125u);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_MLD6_IO(work_a)->ssm_older, "the next Query kept it");
}

// RFC 9777 sec 8.2.1: "It is RECOMMENDED that implementations provide a configuration option to disable the use of Host
// Compatibility Mode". The MLDv1 General Query then takes the MLDv2 rules, and the response keeps the source. A clear
// keeps the option.
void test_rfc9777_the_host_compatibility_mode_can_be_disabled(void)
{
    IDEMIP_MLD6_IO(work_a)->compat_off = EMBED_TRUE;
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_ssm, 0u, IDEMIP_MLD6_INCLUDE, g_s1, 1u, 0u));
    (void)drain2(work_a, 5000u);
    (void)drain2(work_a, 10000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 10000u, 20000u));
#if IDEMIP_ENABLE_SSM
    TEST_ASSERT_TRUE(IDEMIP_MLD6_IO(work_a)->ssm_older);
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, sweep2(work_a, 30000u), "no MLDv2 response");
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, IS_IN, g_ssm, 1u);
    TEST_ASSERT_TRUE(rec_has(0, g_s1));
#else
    TEST_ASSERT_EQUAL_INT_MESSAGE(0, sweep2(work_a, 30000u), "the MLDv1 rules hold");
#endif
}

// RFC 4604 sec 2.2.1: an SSM-aware host "MUST NOT allow its report to be suppressed in this situation", since an
// attacker could deny the channel to the other hosts of the link.
//
// RFC 4604 sec 2.2.1: "An SSM-aware host, however, MUST NOT allow its report to be suppressed in this situation"
void test_rfc4604_an_older_report_does_not_suppress_the_record_of_a_channel(void)
{
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_listen(work_a, g_ssm, 0u, IDEMIP_MLD6_INCLUDE, g_s1, 1u, 0u));
    (void)drain2(work_a, 5000u);
    (void)drain2(work_a, 10000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, g_ssm, 1000u, 20000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_ssm, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(1, sweep2(work_a, 21000u), "the MLDv1 Report suppressed the record");
    TEST_ASSERT_NOT_EQUAL(0u, do_write(work_a, EMBED_SIZEOF(g_out)));
    expect_rec(0, IS_IN, g_ssm, 1u);
    // In MLDv1 mode, RFC 2710 sec 4 has the same Report stop the timer.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 10000u, 30000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_DELAYING_LISTENER, state_of(work_a, g_ssm, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_report_in(work_a, g_ssm, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_MLD6_IDLE_LISTENER, state_of(work_a, g_ssm, 0u));
}

static void sweep_once(embed_u8 *w, embed_u32 now_ms)
{
    IDEMIP_MLD6_IO(w)->tick_args.now_ms = now_ms;
    Mld6.tick(w);
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    IDEMIP_MLD6_IO(work_a)->tick_args.now_ms = now_ms;
    Mld6.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_MLD6_IO(work_a)->status);
    return IDEMIP_MLD6_IO(work_a)->until_ms;
}

// Go from wait to wait until no timer runs. A tick one millisecond before the end of a wait finds nothing, and the tick
// at its end does. @return the timers that fired
static unsigned from_wait_to_wait(embed_u32 now_ms)
{
    unsigned fired = 0u;
    embed_u32 until = wait_at(now_ms);
    while (until != IDEMIP_TIMEOUT_FOREVER)
    {
        TEST_ASSERT_LESS_THAN_UINT_MESSAGE(40u, fired, "the timers do not end");
        if (until != 0u)
        {
            sweep_once(work_a, now_ms + until - 1u);
            TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_MLD6_IO(work_a)->expired,
                                            "a timer was due before the wait ended");
            now_ms += until;
        }
        sweep_once(work_a, now_ms);
        TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_MLD6_IO(work_a)->expired, "the wait ended and no timer was due");
        fired++;
        until = wait_at(now_ms);
    }
    return fired;
}

// The timers of RFC 9777 sec 6.1, sec 6.2 and sec 8.2.1, and the delay of RFC 2710 sec 4: the wait names each one.
void test_the_wait_reaches_each_timer(void)
{
    Mld6.wait(EMBED_NULL);
    Mld6.wait(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_MLD6_IO(work_a)->status, "no clear ran");
    Mld6.clear(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(1000u));
    // The State Change Report goes again (sec 6.1).
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_join_at(work_a, g_group, 0u, 1000u, 0x1234567u));
    TEST_ASSERT_NOT_EQUAL_UINT(0u, from_wait_to_wait(1000u));
    // A General Query has the interface timer, and a query for the address has the one of the address (sec 6.2).
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2_with(work_a, EMBED_NULL, 10000u, 100000u, 2u, 125u));
    TEST_ASSERT_EQUAL_UINT(1u, from_wait_to_wait(100000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query2_with(work_a, g_group, 10000u, 200000u, 2u, 125u));
    TEST_ASSERT_EQUAL_UINT(1u, from_wait_to_wait(200000u));
    // An MLDv1 query has the delay of the address and then the end of its mode (sec 8.2.1).
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, do_query1(work_a, EMBED_NULL, 10000u, 300000u));
    TEST_ASSERT_EQUAL_UINT(2u, from_wait_to_wait(300000u));
}
