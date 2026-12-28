// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for igmp, modeled on test_phy. It tests the CONTRACT and nothing else:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. a canary past IDEMIP_IGMP_BORROW is intact after every case
//   5. the published offset map is ordered, aligned, and does not overlap
//   6. clear zeroes the context and the table, and a borrow no one cleared is refused
//
// Behind the contract come the RFC 2236 cases, run in the IGMPv2 Host Compatibility Mode, and then the
// RFC 9776 cases.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/igmp/igmp.h"

#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each so a
// write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_IGMP_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_IGMP_BORROW + 16))
static embed_u8 *work_b;

// The span clear owns: the context and the group table.
#define STATE_OFF ((embed_word)IDEMIP_IGMP_OFF_CTX)
#define TABLE_OFF ((embed_word)IDEMIP_IGMP_OFF_GROUPS)
#define STATE_END ((embed_word)IDEMIP_IGMP_OFF_END)

// Two class D addresses (RFC 1112 sec 4), and the all-systems group RFC 2236 sec 3 excludes from the
// memberships a host reports.
#define GROUP_A 0xE0000009u
#define GROUP_B 0xEFFFFFFAu

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_IGMP_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_IGMP_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_IGMP_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_IGMP_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_igmp);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_igmp);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// Every entry, in namespace order, so a new one added to IgmpNs is added here too.
static void call_every_entry(embed_u8 *w)
{
    Igmp.clear(w);
    Igmp.join(w);
    Igmp.leave(w);
    Igmp.listen(w);
    Igmp.find(w);
    Igmp.query_in(w);
    Igmp.report_in(w);
    Igmp.tick(w);
    Igmp.write(w);
}

static void arm_group(embed_u8 *w, embed_u32 group, embed_u8 netif)
{
    IDEMIP_IGMP_IO(w)->group_args.group = group;
    IDEMIP_IGMP_IO(w)->group_args.netif = netif;
    IDEMIP_IGMP_IO(w)->group_args.rand = 0x1234u;
    IDEMIP_IGMP_IO(w)->group_args.now_ms = 1000u;
}

// --- the borrow --------------------------------------------------------------

static void join_at(embed_u8 *w, embed_u32 group, embed_u8 netif, embed_u32 now_ms, embed_u32 rand)
{
    IDEMIP_IGMP_IO(w)->group_args.group = group;
    IDEMIP_IGMP_IO(w)->group_args.netif = netif;
    IDEMIP_IGMP_IO(w)->group_args.now_ms = now_ms;
    IDEMIP_IGMP_IO(w)->group_args.rand = rand;
    Igmp.join(w);
}

static void join_ok(embed_u8 *w, embed_u32 group, embed_u8 netif, embed_u32 now_ms, embed_u32 rand)
{
    join_at(w, group, netif, now_ms, rand);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IGMP_IO(w)->status, "a join of a free group was refused");
}

static void leave_at(embed_u8 *w, embed_u32 group, embed_u8 netif)
{
    IDEMIP_IGMP_IO(w)->group_args.group = group;
    IDEMIP_IGMP_IO(w)->group_args.netif = netif;
    Igmp.leave(w);
}

typedef struct
{
    embed_u8 *w;
    embed_u8 netif;
    embed_bool general;
    embed_u32 group;
    embed_u32 max_resp_ms;
    embed_u32 now_ms;
    embed_u32 rand;
    embed_bool v1;
    embed_bool v3;
    embed_u8 qrv;
    embed_u16 nsrc;
    const embed_u8 *sources;
} QueryAtArgs;

static void query_at_ctx(const QueryAtArgs *args)
{
    IDEMIP_IGMP_IO(args->w)->query_args.netif = args->netif;
    IDEMIP_IGMP_IO(args->w)->query_args.general = args->general;
    IDEMIP_IGMP_IO(args->w)->query_args.group = args->group;
    IDEMIP_IGMP_IO(args->w)->query_args.max_resp_ms = args->max_resp_ms;
    IDEMIP_IGMP_IO(args->w)->query_args.now_ms = args->now_ms;
    IDEMIP_IGMP_IO(args->w)->query_args.rand = args->rand;
    IDEMIP_IGMP_IO(args->w)->query_args.v1 = args->v1;
    IDEMIP_IGMP_IO(args->w)->query_args.v3 = args->v3;
    IDEMIP_IGMP_IO(args->w)->query_args.qrv = args->qrv;
    IDEMIP_IGMP_IO(args->w)->query_args.nsrc = args->nsrc;
    IDEMIP_IGMP_IO(args->w)->query_args.sources = args->sources;
    Igmp.query_in(args->w);
}

#define query_at(...) EMBED_CALL(query_at_ctx, QueryAtArgs, __VA_ARGS__)

// Clear, then put both interfaces in the RFC 9776 sec 7.2.1 IGMPv2 Host Compatibility Mode, which an
// IGMPv2 General Query sets. The table holds no group yet, so the Query arms nothing. The timer runs to
// IDEMIP_IGMP_ROBUSTNESS times the Query Interval plus ten times the Max Response Time, 350 seconds at the
// defaults, which outlasts every clock the RFC 2236 cases tick to.
static void clear_v2(embed_u8 *w)
{
    Igmp.clear(w);
    for (embed_u8 n = 0u; n < 2u; n++)
    {
        query_at(.w = w, .netif = n, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 10000u, .now_ms = 0u,
                 .rand = 0u, .v1 = EMBED_FALSE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(w)->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(w)->view.version);
    }
}

static void report_at(embed_u8 *w, embed_u32 group, embed_u8 netif)
{
    IDEMIP_IGMP_IO(w)->report_args.group = group;
    IDEMIP_IGMP_IO(w)->report_args.netif = netif;
    Igmp.report_in(w);
}

static void tick_at(embed_u8 *w, embed_u32 now_ms)
{
    IDEMIP_IGMP_IO(w)->tick_args.now_ms = now_ms;
    Igmp.tick(w);
}

// find, with the entry it reported left in the operand block for the caller to read.
static void find_at(embed_u8 *w, embed_u32 group, embed_u8 netif)
{
    IDEMIP_IGMP_IO(w)->group_args.group = group;
    IDEMIP_IGMP_IO(w)->group_args.netif = netif;
    IDEMIP_IGMP_IO(w)->group_args.source = 0u;
    Igmp.find(w);
}

static embed_u32 deadline_of(embed_u8 *w, embed_u32 group, embed_u8 netif)
{
    find_at(w, group, netif);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IGMP_IO(w)->status, "find could not reach a joined group");
    return IDEMIP_IGMP_IO(w)->deadline_ms;
}

static IdemIpIgmpState state_of(embed_u8 *w, embed_u32 group, embed_u8 netif)
{
    find_at(w, group, netif);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IGMP_IO(w)->status, "find could not reach a joined group");
    return IDEMIP_IGMP_IO(w)->view.state;
}

// Drive a Delaying Member to Idle Member by letting its report delay timer fire.
static void run_timer_out(embed_u8 *w, embed_u32 now_ms)
{
    tick_at(w, now_ms);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(w)->status);
}

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The borrow IS the instance, and the group table is in it, so two tables share no byte at all. This
// is the property the whole storage model rests on: RFC 2236 sec 6 holds a state "with respect to any
// single IP multicast group on any single network interface", and each borrow holds its own.
void test_two_borrows_share_no_byte(void)
{
    Igmp.clear(work_a);
    Igmp.clear(work_b);

    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_b, GROUP_B, 1u, 0u, 0u);

    // Each borrow holds only its own membership.
    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    find_at(work_a, GROUP_B, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "b's membership reached a's table");
    find_at(work_b, GROUP_B, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_b)->status);
    find_at(work_b, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_b)->status, "a's membership reached b's table");

    // And a leave on one leaves the other where it was.
    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    find_at(work_b, GROUP_B, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_b)->status);
}

// A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry
// this module has.
void test_clear_on_one_borrow_leaves_the_other_untouched(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + STATE_OFF, .val = 0xC3, .bytes = STATE_END - STATE_OFF);
    IDEMIP_IGMP_IO(work_b)->group_args.group = GROUP_B;

    Igmp.clear(work_a);

    for (embed_word i = STATE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[i], "clear on one borrow wrote into another");
    }
    TEST_ASSERT_EQUAL_HEX32(GROUP_B, IDEMIP_IGMP_IO(work_b)->group_args.group);
}

// Every entry reads the context, so a call on one borrow cannot make another one's calls answer
// differently.
void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    Igmp.clear(work_a);
    Igmp.clear(work_b);
    join_ok(work_a, GROUP_A, 0u, 1000u, 0x40000000u);

    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    const embed_u8 index = IDEMIP_IGMP_IO(work_a)->index;
    const embed_u32 group = IDEMIP_IGMP_IO(work_a)->group;
    const embed_u32 deadline = IDEMIP_IGMP_IO(work_a)->deadline_ms;
    const IdemIpIgmpState state = IDEMIP_IGMP_IO(work_a)->view.state;

    // A whole join and a whole tick on the other borrow, both of which write its table and context.
    join_ok(work_b, GROUP_B, 1u, 0u, 0u);
    tick_at(work_b, 100000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_b)->status);

    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(index, IDEMIP_IGMP_IO(work_a)->index);
    TEST_ASSERT_EQUAL_HEX32(group, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(deadline, IDEMIP_IGMP_IO(work_a)->deadline_ms,
                                     "a tick on another borrow moved this one's timer");
    TEST_ASSERT_EQUAL_INT(state, IDEMIP_IGMP_IO(work_a)->view.state);
}

// RFC 2236 sec 6 binds "send leave" to the "leave group" event, which "may occur only in the Delaying
// Member and Idle Member states", and sec 3 makes the Leave Group message the report of an actual
// departure: "When a Querier receives a Leave Group message for a group that has group members on the
// reception interface, it sends [Last Member Query Count] Group-Specific Queries". All seven entries
// share one operand block, so a flag that an earlier leave left there would be read alongside a
// later call's group.
void test_no_entry_leaves_a_stale_send_leave_behind(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);

    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.leave);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group);

    // A find on the surviving group rewrites io->group; the flag must not still name it.
    find_at(work_a, GROUP_B, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(GROUP_B, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave,
                              "a find must not carry an earlier leave's flag onto its own group");

    // The same through a tick that reports the surviving group's unsolicited report.
    leave_at(work_a, GROUP_B, 0u);
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.leave);
    tick_at(work_a, 100000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.report, "the surviving group's timer expired");
    TEST_ASSERT_EQUAL_HEX32(GROUP_B, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave,
                              "a tick must not carry an earlier leave's flag onto its own group");

    // And a query does not either.
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    leave_at(work_a, GROUP_A, 0u);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 10000u, .now_ms = 0u,
             .rand = 0u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.leave);
}

// --- the published map -------------------------------------------------------

// The map is public so a reader can place every region without opening the .c. The table starts where
// the context region ends, so nothing overlaps and nothing is unreachable.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_IGMP_OFF_IO);
    TEST_ASSERT_TRUE_MESSAGE(STATE_OFF >= EMBED_SIZEOF(IgmpIo), "the context starts inside the operand block");
    TEST_ASSERT_TRUE_MESSAGE(TABLE_OFF >= STATE_OFF, "the group table starts before the context");
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_IGMP_CTX_BYTES, TABLE_OFF);
    TEST_ASSERT_EQUAL_UINT(TABLE_OFF + ((embed_word)IDEMIP_IGMP_GROUPS << IDEMIP_IGMP_ENTRY_SHIFT),
                           (embed_word)IDEMIP_IGMP_OFF_REPORT);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_IGMP_OFF_REPORT + IDEMIP_IGMP_REPORT_ROOM, STATE_END);
    TEST_ASSERT_TRUE_MESSAGE(STATE_END <= (embed_word)IDEMIP_IGMP_BORROW, "the map runs past IDEMIP_IGMP_BORROW");
}

// The table starts at the end of the context region, so a misaligned offset would misalign every entry
// behind it.
void test_every_published_offset_is_aligned(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, STATE_OFF & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, TABLE_OFF & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_TRUE_MESSAGE((1u << IDEMIP_IGMP_ENTRY_SHIFT) >= IDEMIP_ALIGN,
                             "an entry narrower than IDEMIP_ALIGN misaligns the entry behind it");
}

// The operand block is reached at its published offset and nowhere else.
void test_the_io_macro_reaches_the_operand_block(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_IGMP_OFF_IO, (embed_u8 *)IDEMIP_IGMP_IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_IGMP_OFF_IO, (embed_u8 *)IDEMIP_IGMP_IO(work_b));
}

// --- clear -------------------------------------------------------------------

void test_clear_reports_ok(void)
{
    Igmp.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
}

// The table comes out of clear zeroed whatever was in it, which puts every group in the RFC 2236 sec 6
// Non-Member state that "requires no storage in the host".
void test_clear_zeroes_the_table(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_IGMP_BORROW);
    Igmp.clear(work_a);
    for (embed_word i = TABLE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, work_a[i], "clear left a table byte set");
    }
}

// The context comes out zeroed too, apart from the mark igmp.h says clear leaves as what tells a
// cleared borrow from one no one cleared.
void test_clear_zeroes_the_context_apart_from_the_mark(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_IGMP_BORROW);
    Igmp.clear(work_a);
    embed_word set = 0;
    for (embed_word i = STATE_OFF; i < TABLE_OFF; i++)
    {
        if (work_a[i] != 0x00u)
        {
            set++;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(set >= 1u, "clear left no mark, so an uncleared borrow cannot be told apart");
    TEST_ASSERT_TRUE_MESSAGE(set <= IDEMIP_ALIGN, "clear must zero the context apart from the mark");
}

// Whatever the region held, clear takes it to one state, so no stale membership survives.
void test_clear_takes_the_regions_to_one_state(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0x00, .bytes = IDEMIP_IGMP_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b, .val = 0xFF, .bytes = IDEMIP_IGMP_BORROW);
    Igmp.clear(work_a);
    Igmp.clear(work_b);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(work_a + STATE_OFF, work_b + STATE_OFF, STATE_END - STATE_OFF);
}

// The operand block is the caller's, so clear does not touch what the caller put there.
void test_clear_leaves_the_operand_block_alone(void)
{
    Igmp.clear(work_a);
    arm_group(work_a, GROUP_A, 0u);
    Igmp.clear(work_a);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group_args.group);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_IGMP_IO(work_a)->group_args.now_ms);
}

// An entry is a function of its borrow alone, so clearing twice leaves the same bytes as clearing once.
void test_clear_is_idempotent(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_IGMP_BORROW);
    Igmp.clear(work_a);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work_b, .src = work_a, .bytes = IDEMIP_IGMP_BORROW);
    Igmp.clear(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(work_b + STATE_OFF, work_a + STATE_OFF, STATE_END - STATE_OFF);
}

// A borrow no one cleared is not this module's, so every entry that reads the table refuses it rather
// than reading whatever the caller's memory held.
void test_an_uncleared_borrow_is_refused(void)
{
    arm_group(work_a, GROUP_A, 0u);
    IDEMIP_IGMP_IO(work_a)->query_args.group = GROUP_A;
    IDEMIP_IGMP_IO(work_a)->report_args.group = GROUP_A;

    Igmp.join(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    Igmp.leave(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    Igmp.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    Igmp.query_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    Igmp.report_in(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    Igmp.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    Igmp.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    Igmp.write(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// Clearing one borrow does not make another one cleared: the mark is in the borrow, not in the module.
void test_clearing_one_borrow_does_not_ready_the_other(void)
{
    Igmp.clear(work_a);
    Igmp.tick(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_b)->status);
}

// A call that found nothing says so with the published value that names no entry, not with entry zero.
void test_a_refused_call_reports_no_entry(void)
{
    Igmp.clear(work_a);
    arm_group(work_a, 0u, 0u); // not a class D address, so no entry can hold it
    Igmp.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);
}

// RFC 1112 sec 4: "Host groups are identified by class D IP addresses, i.e., those with '1110' as their
// high-order four bits", so nothing else can be joined.
void test_a_membership_needs_a_class_d_address(void)
{
    Igmp.clear(work_a);
    arm_group(work_a, 0x0A000001u, 0u); // 10.0.0.1, a unicast address
    Igmp.join(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// RFC 2236 sec 3 sets delay timers "for each group (excluding the all-systems group) of which it is a
// member", and RFC 1112 Appendix I is stronger still: "a report delay timer is never set for a host's
// membership in the all-hosts group (224.0.0.1), and that membership is never reported."
void test_the_all_systems_group_is_never_a_membership(void)
{
    Igmp.clear(work_a);
    arm_group(work_a, IDEMIP_IGMP_ALL_SYSTEMS, 0u);
    Igmp.join(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// A membership is a group on an interface, so an interface this build does not carry has no membership
// to hold.
void test_a_membership_needs_an_interface_this_build_carries(void)
{
    Igmp.clear(work_a);
    arm_group(work_a, GROUP_A, (embed_u8)IDEMIP_NETIF_COUNT);
    Igmp.join(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// --- the contract's own constants --------------------------------------------

// RFC 2236 sec 2.1 names the three types "of concern to the host-router interaction" plus the one "for
// backwards-compatibility with IGMPv1", RFC 1112 Appendix I's type 2 Host Membership Report. RFC 9776
// sec 4.2 adds the IGMPv3 Membership Report at "Type = 0x22".
void test_the_message_types_are_the_ones_rfc_2236_prints(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x11u, IDEMIP_IGMP_TYPE_QUERY);
    TEST_ASSERT_EQUAL_HEX8(0x12u, IDEMIP_IGMP_TYPE_REPORT_V1);
    TEST_ASSERT_EQUAL_HEX8(0x16u, IDEMIP_IGMP_TYPE_REPORT_V2);
    TEST_ASSERT_EQUAL_HEX8(0x17u, IDEMIP_IGMP_TYPE_LEAVE);
    TEST_ASSERT_EQUAL_HEX8(0x22u, IDEMIP_IGMP_TYPE_REPORT_V3);
}

// RFC 9776 sec 4.2.13 numbers the six Group Record types one through six.
void test_the_group_record_types_are_the_ones_rfc_9776_prints(void)
{
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IS_IN);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_IGMP_IS_EX);
    TEST_ASSERT_EQUAL_UINT8(3u, IDEMIP_IGMP_TO_IN);
    TEST_ASSERT_EQUAL_UINT8(4u, IDEMIP_IGMP_TO_EX);
    TEST_ASSERT_EQUAL_UINT8(5u, IDEMIP_IGMP_ALLOW);
    TEST_ASSERT_EQUAL_UINT8(6u, IDEMIP_IGMP_BLOCK);
}

// RFC 9776 sec 4.1 draws "Resv |S| QRV", QQIC and "Number of Sources (N)" behind the Group Address, and
// sec 4.2 draws a Report's Reserved, "Number of Group Records (M)" and each record's fields.
void test_the_rfc_9776_fields_sit_where_sec_4_draws_them(void)
{
    TEST_ASSERT_EQUAL_UINT32(8u, IDEMIP_IGMP_OFF_QRV);
    TEST_ASSERT_EQUAL_UINT32(9u, IDEMIP_IGMP_OFF_QQIC);
    TEST_ASSERT_EQUAL_UINT32(10u, IDEMIP_IGMP_OFF_NSRC);
    TEST_ASSERT_EQUAL_UINT32(12u, IDEMIP_IGMP_OFF_SOURCES);
    TEST_ASSERT_EQUAL_UINT32(12u, IDEMIP_IGMP_V3_QUERY_LEN);
    TEST_ASSERT_EQUAL_UINT32(6u, IDEMIP_IGMP_OFF_V3_NREC);
    TEST_ASSERT_EQUAL_UINT32(8u, IDEMIP_IGMP_V3_REPORT_HDR);
    TEST_ASSERT_EQUAL_UINT32(2u, IDEMIP_IGMP_OFF_REC_NSRC);
    TEST_ASSERT_EQUAL_UINT32(4u, IDEMIP_IGMP_OFF_REC_ADDR);
    TEST_ASSERT_EQUAL_UINT32(8u, IDEMIP_IGMP_REC_HDR);
}

// sec 2 draws Type, Max Resp Time and Checksum above the 32-bit Group Address, and sec 2.5 bounds what
// this version processes at "the first 8 octets".
void test_the_message_is_eight_octets_at_the_offsets_rfc_2236_draws(void)
{
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_IGMP_OFF_TYPE);
    TEST_ASSERT_EQUAL_UINT32(1u, IDEMIP_IGMP_OFF_MAX_RESP);
    TEST_ASSERT_EQUAL_UINT32(2u, IDEMIP_IGMP_OFF_CKSUM);
    TEST_ASSERT_EQUAL_UINT32(4u, IDEMIP_IGMP_OFF_GROUP);
    TEST_ASSERT_EQUAL_UINT32(8u, IDEMIP_IGMP_MSG_LEN);
}

// sec 2: "IGMP messages are encapsulated in IP datagrams, with an IP protocol number of 2", and "All
// IGMP messages described in this document are sent with IP TTL 1".
void test_the_datagram_carries_protocol_two_at_ttl_one(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u, IDEMIP_IGMP_IP_PROTO);
    TEST_ASSERT_EQUAL_UINT32(1u, IDEMIP_IGMP_TTL);
}

// sec 9: a General Query to ALL-SYSTEMS (224.0.0.1), a Leave Message to ALL-ROUTERS (224.0.0.2). RFC
// 9776 sec 4.2.15: "Version 3 Reports are sent with an IP destination address of 224.0.0.22".
void test_the_well_known_groups_are_the_ones_rfc_2236_prints(void)
{
    TEST_ASSERT_EQUAL_HEX32(0xE0000001u, IDEMIP_IGMP_ALL_SYSTEMS);
    TEST_ASSERT_EQUAL_HEX32(0xE0000002u, IDEMIP_IGMP_ALL_ROUTERS);
    TEST_ASSERT_EQUAL_HEX32(0xE0000016u, IDEMIP_IGMP_V3_ROUTERS);
}

// sec 2.2: the Max Response Time field "specifies the maximum allowed time before sending a responding
// report in units of 1/10 second". A field value reaches milliseconds by a multiply, so nothing
// divides, and sec 4's reading of a zero field as "a value of 100 (10 seconds)" comes out at 10000.
void test_max_response_time_is_tenths_of_a_second(void)
{
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_IGMP_MAX_RESP_UNIT_MS);
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_IGMP_V1_MAX_RESP);
    TEST_ASSERT_EQUAL_UINT32(10000u, IDEMIP_IGMP_V1_MAX_RESP * IDEMIP_IGMP_MAX_RESP_UNIT_MS);
}

// RFC 2113 sec 2.1 draws the option as |10010100|00000100| 2 octet value |, with "Copied flag: 1",
// "Option class: 0 (control)", "Option number: 20 (decimal)", "Length: 4" and value "0 - Router shall
// examine packet". RFC 2236 sec 2 puts it in the IP header of every IGMP message.
void test_the_router_alert_option_is_the_one_rfc_2113_prints(void)
{
    TEST_ASSERT_EQUAL_HEX8(0x94u, IDEMIP_IGMP_RA_TYPE);
    TEST_ASSERT_EQUAL_HEX8(0x80u, IDEMIP_IGMP_RA_TYPE & 0x80u); // copied flag set
    TEST_ASSERT_EQUAL_HEX8(0x00u, IDEMIP_IGMP_RA_TYPE & 0x60u); // option class 0
    TEST_ASSERT_EQUAL_HEX8(20u, IDEMIP_IGMP_RA_TYPE & 0x1Fu);   // option number 20
    TEST_ASSERT_EQUAL_UINT32(4u, IDEMIP_IGMP_RA_LEN);
    TEST_ASSERT_EQUAL_HEX16(0x0000u, IDEMIP_IGMP_RA_VALUE);
}

// RFC 2236 sec 6 gives a group on an interface one of three states, and they fit one octet so an entry
// can hold one. Non-Member is zero because clear zeroes the table.
void test_the_three_host_states_are_distinct_and_one_octet(void)
{
    TEST_ASSERT_EQUAL_INT(0, IDEMIP_IGMP_NON_MEMBER);
    TEST_ASSERT_EQUAL_INT(1, IDEMIP_IGMP_DELAYING_MEMBER);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_IGMP_IDLE_MEMBER);
    TEST_ASSERT_EQUAL_UINT(1u, EMBED_SIZEOF(IdemIpIgmpState));
}

// The index a result member carries is one octet, so the table may not be as wide as the value that
// means "no entry".
void test_none_is_outside_the_table(void)
{
    TEST_ASSERT_TRUE(IDEMIP_IGMP_GROUPS < IDEMIP_IGMP_NONE);
}

// The host-side defaults as printed: RFC 9776 sec 8.1 Robustness Variable "Default: 2", sec 8.2 Query
// Interval "Default: 125 seconds", sec
// 8.11 Unsolicited Report Interval "Default: 1 second", and RFC 2236 sec 8.10 Unsolicited Report
// Interval "Default: 10 seconds". Every one is held in milliseconds, so the tick period scales nothing.
//
// RFC 9776 sec 8.1: "The Robustness Variable MUST NOT be zero and SHOULD NOT be one."
void test_the_host_timers_are_the_ones_the_rfcs_print(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u, IDEMIP_IGMP_ROBUSTNESS);
    TEST_ASSERT_EQUAL_UINT32(125u * 1000u, IDEMIP_IGMP_QUERY_INTERVAL_MS);
    TEST_ASSERT_EQUAL_UINT32(1u * 1000u, IDEMIP_IGMP_V3_UNSOLICITED_MS);
    TEST_ASSERT_EQUAL_UINT32(10u * 1000u, IDEMIP_IGMP_UNSOLICITED_REPORT_MS);
    TEST_ASSERT_EQUAL_UINT32(100u, IDEMIP_IGMP_TMR_INTERVAL_MS);
}

// =============================================================================
// The RFC 2236 behavior cases.
//
// RFC 2236 prints no numbered packet vectors for the host state machine, so every case below asserts
// a property its text or its sec 6 diagram states, using the field values the RFC itself prints: the
// sec 8.3 Query Response Interval "Default: 100 (10 seconds)", the sec 8.8 Last Member Query Interval
// "Default: 10 (1 second)", the sec 8.10 Unsolicited Report Interval "Default: 10 seconds", the
// sec 8.11 Version 1 Router Present Timeout "Value: 400 seconds", and sec 4's reading of a zero Max
// Response Time "as a value of 100 (10 seconds)".
// =============================================================================

// A second interface has to be a second interface for the sec 4 and sec 6 per-interface cases below.
EMBED_STATIC_ASSERT(IDEMIP_NETIF_COUNT >= 2u, "test_igmp's per-interface cases need IDEMIP_NETIF_COUNT >= 2");

// The RFC 2236 sec 2.2 field values the RFC prints, in milliseconds.
#define MAXRESP_10S (100u * IDEMIP_IGMP_MAX_RESP_UNIT_MS)    // sec 8.3 Query Response Interval
#define MAXRESP_1S (10u * IDEMIP_IGMP_MAX_RESP_UNIT_MS)      // sec 8.8 Last Member Query Interval
#define MAXRESP_WIDEST (255u * IDEMIP_IGMP_MAX_RESP_UNIT_MS) // the widest an 8-bit field carries

// Four more class D groups, so the table can be filled.
#define GROUP_C 0xE0000010u
#define GROUP_D 0xE0000011u
#define GROUP_E 0xE0000012u

// --- sec 6 join group --------------------------------------------------------

// RFC 2236 sec 6's join group arc out of Non-Member runs "send report, set flag, start timer", and sec 3 says a
// joining host "should immediately transmit an unsolicited Version 2 Membership Report for that group".
//
// RFC 1112 sec 7.1: "an upper-layer protocol must ask the IP module to join that group."
// RFC 1112 sec 7.1: "Thus, the IP service interface must be extended to provide two new operations:"
void test_join_sends_a_report_sets_the_flag_and_starts_a_timer(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 5000u, 0xFFFFFFFFu);

    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.report, "sec 6 join group must send a report");
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->view.last_reporter, "sec 6 join group must set the flag");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->netif);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);
}

// sec 6's start timer: "If this is an unsolicited Report, the timer is set to a delay value chosen
// uniformly from the interval (0, [Unsolicited Report Interval] ]", which sec 8.10 defaults to 10 s.
void test_join_arms_the_timer_inside_the_unsolicited_report_interval(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 5000u, 0x8000000u);
    embed_u32 deadline = IDEMIP_IGMP_IO(work_a)->deadline_ms;
    TEST_ASSERT_GREATER_THAN_UINT32(5000u, deadline);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(5000u + IDEMIP_IGMP_UNSOLICITED_REPORT_MS, deadline);
}

// RFC 1112 sec 7.1: "It is also permissible for more than one upper-layer protocol to request
// membership in the same group", and "LeaveHostGroup may succeed, but the membership persist, if more
// than one upper-layer protocol has requested membership in the same group". sec 7.2 requires "an
// associated reference count or similar mechanism to handle multiple requests to join and leave the
// same group", and notifies the network module only "On the first request to join and the last
// request to leave a group on a given interface", so RFC 2236 sec 6's "join group" event, which "may
// occur only in the Non-Member state", fires on the first join alone.
void test_a_second_join_of_the_same_group_takes_a_reference(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    embed_u8 index = IDEMIP_IGMP_IO(work_a)->index;
    embed_u32 deadline = IDEMIP_IGMP_IO(work_a)->deadline_ms;
    IdemIpIgmpState state = IDEMIP_IGMP_IO(work_a)->view.state;

    join_at(work_a, GROUP_A, 0u, 5000u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(index, IDEMIP_IGMP_IO(work_a)->index, "the second request joins the same entry");
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.report,
                              "only the first request to join notifies the network module");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(deadline, IDEMIP_IGMP_IO(work_a)->deadline_ms,
                                     "the sec 6 timer is not restarted by a second reference");
    TEST_ASSERT_EQUAL_INT(state, IDEMIP_IGMP_IO(work_a)->view.state);

    // The first leave drops a reference and the membership stands, so a datagram for the group is
    // still delivered.
    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave,
                              "only the last request to leave notifies the network module");
    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(index, IDEMIP_IGMP_IO(work_a)->index);

    // The last leave runs the sec 6 leave-group arc.
    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.leave);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_NON_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "the membership is gone");
}

// RFC 2236 sec 6 holds a state "with respect to any single IP multicast group on any single network interface",
// so the same group on two interfaces is two memberships with two timers.
//
// RFC 1112 sec 7.2: "the IP module must be extended to maintain a list of host group memberships associated with each
// network interface."
void test_the_same_group_on_two_interfaces_is_two_memberships(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    embed_u8 first = IDEMIP_IGMP_IO(work_a)->index;
    join_ok(work_a, GROUP_A, 1u, 0u, 0u);
    embed_u8 second = IDEMIP_IGMP_IO(work_a)->index;

    TEST_ASSERT_NOT_EQUAL_UINT8(first, second);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, deadline_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_UINT32(1u, deadline_of(work_a, GROUP_A, 1u));
}

// A table with no free entry is BUSY, not ERR: leave frees an entry, so the retry succeeds. Reported
// as ERR a caller would abandon a healthy table.
void test_a_full_table_is_busy_and_a_leave_makes_the_retry_succeed(void)
{
    clear_v2(work_a);
    for (embed_u32 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        join_ok(work_a, GROUP_C + i, 0u, 0u, 0u);
    }
    join_at(work_a, GROUP_A, 0u, 0u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_IGMP_IO(work_a)->status, "a full table must be BUSY");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);

    leave_at(work_a, GROUP_C, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    join_at(work_a, GROUP_A, 0u, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
}

// --- sec 6 start timer, the draw over (0, Max Response Time] -----------------

// sec 6's start timer draws "a delay value chosen uniformly from the interval (0, Max Response Time]".
// The interval is closed at the top, so the top value must be producible. A draw of rand % max_time cannot ever
// produce max_time.
void test_the_delay_draw_reaches_the_top_of_the_interval(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, IDEMIP_IGMP_IO(work_a)->deadline_ms,
                                     "the top of (0, Max Response Time] must be reachable");
}

// The interval is open at zero, so no draw may be zero: a zero delay would fire the report inside the
// same tick the timer started.
void test_the_delay_draw_never_yields_zero(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, IDEMIP_IGMP_IO(work_a)->deadline_ms, "zero is outside (0, Max Response Time]");
}

// Every draw lands inside (0, [Unsolicited Report Interval] ], and both ends of the closed-open
// interval are actually produced. This walks the whole 16-bit word the draw reads.
void test_the_delay_draw_covers_the_interval_and_leaves_it_at_neither_end(void)
{
    embed_u32 low = 0xFFFFFFFFu;
    embed_u32 high = 0u;
    clear_v2(work_a);
    for (embed_u32 hi = 0u; hi <= 0xFFFFu; hi++)
    {
        join_ok(work_a, GROUP_A, 0u, 0u, hi << 16);
        embed_u32 drawn = IDEMIP_IGMP_IO(work_a)->deadline_ms;
        TEST_ASSERT_GREATER_THAN_UINT32(0u, drawn);
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, drawn);
        low = (drawn < low) ? drawn : low;
        high = (drawn > high) ? drawn : high;
        leave_at(work_a, GROUP_A, 0u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, low, "the smallest draw must be one, not zero");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, high, "the top must be reachable");
}

// --- sec 3 and sec 6 query received ------------------------------------------

// sec 3: on a General Query a host "sets delay timers for each group (excluding the all-systems group)
// of which it is a member on the interface from which it received the query". A membership on another
// interface is not one of them.
void test_a_general_query_arms_every_membership_on_its_own_interface_only(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    join_ok(work_a, GROUP_C, 1u, 0u, 0u);
    run_timer_out(work_a, 100u); // A
    run_timer_out(work_a, 100u); // B
    run_timer_out(work_a, 100u); // C
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_B, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_C, 1u));

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S, .now_ms = 1000u,
             .rand = 0xA5A5A5A5u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_B, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_C, 1u),
                                  "a General Query armed a membership on another interface");
}

// sec 3: on a Group-Specific Query a host "sets a delay timer ... for the group being queried if it is
// a member on the interface from which it received the query", and no other membership.
void test_a_group_specific_query_arms_only_the_group_it_names(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    run_timer_out(work_a, 100u);
    run_timer_out(work_a, 100u);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_FALSE, .group = GROUP_B, .max_resp_ms = MAXRESP_1S,
             .now_ms = 1000u, .rand = 0xFFFFFFFFu, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(GROUP_B, IDEMIP_IGMP_IO(work_a)->group);

    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_B, 0u));
    TEST_ASSERT_EQUAL_UINT32(1000u + MAXRESP_1S, deadline_of(work_a, GROUP_B, 0u));
}

// sec 3 draws a Query's timer "from the range (0, Max Response Time] with Max Response Time as
// specified in the Query packet", so the Query path covers the same closed-top interval the join path
// does. This walks the whole word the first armed timer reads, at the sec 8.3 default of 10 seconds.
void test_a_query_draws_over_the_whole_max_response_time(void)
{
    embed_u32 low = 0xFFFFFFFFu;
    embed_u32 high = 0u;
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    for (embed_u32 hi = 0u; hi <= 0xFFFFu; hi++)
    {
        report_at(work_a, GROUP_A, 0u); // another host's Report returns it to Idle Member
        TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
        query_at(.w = work_a, .netif = 0u, .general = EMBED_FALSE, .group = GROUP_A, .max_resp_ms = MAXRESP_10S,
                 .now_ms = 4000u, .rand = hi << 16, .v1 = EMBED_FALSE);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
        embed_u32 drawn = deadline_of(work_a, GROUP_A, 0u) - 4000u;
        TEST_ASSERT_GREATER_THAN_UINT32(0u, drawn);
        TEST_ASSERT_LESS_OR_EQUAL_UINT32(MAXRESP_10S, drawn);
        low = (drawn < low) ? drawn : low;
        high = (drawn > high) ? drawn : high;
    }
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, low, "the smallest draw must be one, not zero");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(MAXRESP_10S, high, "the top of (0, Max Response Time] must be reachable");
}

// sec 3: "Each timer is set to a different random value, using the highest clock granularity available
// on the host". One General Query over two memberships must not arm both to the same millisecond.
void test_a_general_query_gives_each_timer_a_different_value(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    run_timer_out(work_a, 100u);
    run_timer_out(work_a, 100u);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S, .now_ms = 1000u,
             .rand = 0x12345678u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(deadline_of(work_a, GROUP_A, 0u), deadline_of(work_a, GROUP_B, 0u),
                                         "sec 3 sets each timer to a different random value");
}

// sec 3: "If a timer for the group is already running, it is reset to the random value only if the
// requested Max Response Time is less than the remaining value of the running timer."
void test_a_running_timer_is_reset_only_by_a_shorter_max_response_time(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, deadline_of(work_a, GROUP_A, 0u));

    // 10 s requested against 10 s remaining is not less, so the running timer stands.
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S, .now_ms = 0u,
             .rand = 0x1u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, deadline_of(work_a, GROUP_A, 0u),
                                     "a timer was reset by a Max Response Time that was not shorter");

    // 1 s requested against 10 s remaining is less, so it is reset inside the shorter interval.
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_1S, .now_ms = 0u,
             .rand = 0xFFFFFFFFu, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(MAXRESP_1S, deadline_of(work_a, GROUP_A, 0u));
}

// sec 6's query received arc has one action, "start timer". No Report leaves the host on the Query
// itself; the timer firing is what sends it.
//
// RFC 9776 sec 5.2: "any such implementation MUST avoid the "ack-implosion" problem, i.e., MUST NOT send a Report
// immediately on reception of a General Query."
void test_a_query_never_sends_a_report_itself(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    run_timer_out(work_a, 100u);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S, .now_ms = 1000u,
             .rand = 0xFFFFFFFFu, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.report, "sec 6 query received only starts a timer");
}

// sec 6: "Queries are ignored for memberships in the Non-Member state." Ignoring is a call that
// completed and changed nothing, not a refusal, so it is OK with no entry named.
void test_a_query_for_a_group_the_host_has_not_joined_changes_nothing(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_FALSE, .group = GROUP_B, .max_resp_ms = MAXRESP_1S,
             .now_ms = 0u, .rand = 0xFFFFFFFFu, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);

    find_at(work_a, GROUP_B, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, deadline_of(work_a, GROUP_A, 0u));
}

// sec 2.2 gives Max Response Time 8 bits "in units of 1/10 second", so 255 units is the widest a Query
// can carry and anything past it never arrived on the wire: ERR, since no retry makes it legal.
void test_a_max_response_time_wider_than_the_field_can_carry_is_refused(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    run_timer_out(work_a, 100u);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_WIDEST,
             .now_ms = 1000u, .rand = 0xFFFFFFFFu, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(1000u + MAXRESP_WIDEST, deadline_of(work_a, GROUP_A, 0u));

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_WIDEST + 1u,
             .now_ms = 1000u, .rand = 0xFFFFFFFFu, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// A Query is received on an interface, so an interface this build does not carry has no membership for
// it to apply to.
void test_a_query_needs_an_interface_this_build_carries(void)
{
    clear_v2(work_a);
    query_at(.w = work_a, .netif = (embed_u8)IDEMIP_NETIF_COUNT, .general = EMBED_TRUE, .group = 0u,
             .max_resp_ms = MAXRESP_10S, .now_ms = 0u, .rand = 1u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// sec 2.4: a Group-Specific Query carries "the group address being queried", so a Query that is not
// general and names something that is not a group address is refused.
void test_a_group_specific_query_needs_a_class_d_group(void)
{
    clear_v2(work_a);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_FALSE, .group = 0x0A000001u, .max_resp_ms = MAXRESP_10S,
             .now_ms = 0u, .rand = 1u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// --- sec 4 and sec 6, the IGMPv1 Router Present state ------------------------

// RFC 2236 sec 4: "The IGMPv1 router will send General Queries with the Max Response Time set to 0. This MUST
// be interpreted as a value of 100 (10 seconds)." RFC 9776 sec 7.2.1: "This MUST be interpreted as a value of 100 (10
// seconds)."
void test_a_v1_query_arms_the_ten_second_interval_sec_4_prints(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    run_timer_out(work_a, 100u);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 0u, .now_ms = 1000u,
             .rand = 0xFFFFFFFFu, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1000u + (IDEMIP_IGMP_V1_MAX_RESP * IDEMIP_IGMP_MAX_RESP_UNIT_MS),
                                     deadline_of(work_a, GROUP_A, 0u),
                                     "sec 4 reads a zero Max Response Time as 100 units, 10 seconds");
}

// RFC 2236 sec 4: "a state variable MUST be kept for each interface, describing whether the multicast Querier on
// that interface is running IGMPv1 or IGMPv2 ... This state variable MUST be used to decide what type
// of Membership Reports to send for unsolicited Membership Reports as well as Membership Reports in
// response to Queries."
//
// RFC 9776 sec 7.2.1: "In order to be compatible with older version routers, IGMPv3 hosts MUST operate in v1 and v2
// compatibility modes."
void test_a_v1_query_makes_the_reports_version_one_reports(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v1, "no IGMPv1 Query was heard yet");

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 0u, .now_ms = 0u, .rand = 1u,
             .v1 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);

    // an unsolicited Report, and a Report a timer fired, are both Version 1 now
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v1, "sec 4 decides the report type from the variable");
    tick_at(work_a, 100u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v1);
}

// The Older Version Querier Present Interval of RFC 9776 sec 8.12 after a Query of ten seconds: "This
// value SHOULD be [Robustness Variable] times [Query Interval] plus (10 times the Max Response Time in
// the last received Query Message)."
#define OLDER_MS ((IDEMIP_IGMP_ROBUSTNESS * IDEMIP_IGMP_QUERY_INTERVAL_MS) + (10u * MAXRESP_10S))

// RFC 9776 sec 7.2.1: "When the IGMPv1 Querier Present timer expires, a host switches to Host
// Compatibility mode of IGMPv2 if it has a running IGMPv2 Querier Present timer", and "When the IGMPv2
// Querier Present timer expires, a host switches to Host Compatibility mode of IGMPv3". Each timer runs
// for the sec 8.12 timeout from the Query that set it.
//
// RFC 9776 sec 8.12: "This value SHOULD be [Robustness Variable] times [Query Interval] plus (10 times the Max Response
// Time in the last received Query Message)."
void test_the_querier_present_timers_age_out_one_version_at_a_time(void)
{
    Igmp.clear(work_a);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 0u, .now_ms = 0u, .rand = 1u,
             .v1 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V1, IDEMIP_IGMP_IO(work_a)->view.version);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S,
             .now_ms = 100000u, .rand = 1u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_V1, IDEMIP_IGMP_IO(work_a)->view.version,
                                  "an IGMPv1 Querier Present timer outranks an IGMPv2 one");

    tick_at(work_a, OLDER_MS - 1u);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);
    join_ok(work_a, GROUP_A, 0u, OLDER_MS - 1u, 0u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v1, "the IGMPv1 timer expired one millisecond early");

    tick_at(work_a, OLDER_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(work_a)->view.version);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_A, 0u),
                                  "a mode change cancels every pending response");
    join_ok(work_a, GROUP_B, 0u, OLDER_MS, 0u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v1, "the IGMPv1 timer outlived the sec 8.12 timeout");

    tick_at(work_a, 100000u + OLDER_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version);
    join_ok(work_a, GROUP_C, 0u, 100000u + OLDER_MS, 0u);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "IGMPv3 mode sends a State-Change Report");
}

// sec 7.2.1: an IGMPv2 Querier Present timer that expires under a running IGMPv1 one changes no mode,
// so the host cancels nothing. When both expire together, the mode goes straight to IGMPv3.
void test_an_igmpv2_timer_under_an_igmpv1_one_changes_no_mode(void)
{
    Igmp.clear(work_a);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S, .now_ms = 0u,
             .rand = 1u, .v1 = EMBED_FALSE);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 0u, .now_ms = 100000u,
             .rand = 1u, .v1 = EMBED_TRUE);
    join_ok(work_a, GROUP_A, 0u, OLDER_MS - 1u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);

    tick_at(work_a, OLDER_MS);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V1, IDEMIP_IGMP_IO(work_a)->view.version);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u),
                                  "a timer that changed no mode cancelled a pending Report");

    Igmp.clear(work_b);
    query_at(.w = work_b, .netif = 1u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S, .now_ms = 0u,
             .rand = 1u, .v1 = EMBED_FALSE);
    query_at(.w = work_b, .netif = 1u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 0u, .now_ms = 0u, .rand = 1u,
             .v1 = EMBED_TRUE);
    tick_at(work_b, OLDER_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_b)->view.version);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_b)->netif);
}

// sec 4 keeps the variable "for each interface", so an IGMPv1 Querier on one interface says nothing
// about the other.
void test_the_v1_router_record_is_per_interface(void)
{
    clear_v2(work_a);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 0u, .now_ms = 0u, .rand = 1u,
             .v1 = EMBED_TRUE);

    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v1);
    join_ok(work_a, GROUP_A, 1u, 0u, 0u);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v1, "an IGMPv1 Querier leaked to another interface");
}

// sec 6's send leave: "If the interface state says the Querier is running IGMPv1, this action SHOULD be
// skipped." sec 4 grants the same: "An IGMPv2 host MAY suppress Leave Group messages on a network
// where the Querier is using IGMPv1."
void test_a_v1_querier_suppresses_the_leave_message(void)
{
    clear_v2(work_a);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = 0u, .now_ms = 0u, .rand = 1u,
             .v1 = EMBED_TRUE);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u); // last reporter flag set
    join_ok(work_a, GROUP_A, 1u, 0u, 0u); // the interface with no IGMPv1 Querier

    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave, "sec 6 skips send leave under an IGMPv1 Querier");

    leave_at(work_a, GROUP_A, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave, "an IGMPv2 Querier must not suppress the Leave");
}

// --- sec 3, sec 5 and sec 6 report received ----------------------------------

// RFC 2236 sec 3: "If the host receives another host's Report (version 1 or 2) while it has a timer running, it
// stops its timer for the specified group and does not send a Report". sec 6's arc runs "stop timer,
// clear flag" into Idle Member.
//
// RFC 9776 sec 7.2.2: "SSM-aware hosts MUST NOT allow its IGMPv3 Membership Record to be suppressed."
void test_another_hosts_report_stops_the_timer_and_clears_the_flag(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->view.last_reporter);

    report_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->view.last_reporter, "sec 6 report received clears the flag");
    TEST_ASSERT_EQUAL_UINT32(0u, deadline_of(work_a, GROUP_A, 0u));

    // the timer was stopped, so no Report leaves the host however far the clock runs
    tick_at(work_a, 0xFFFFu);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.report, "a suppressed Report was still sent");
}

// sec 6: a report received "is ignored for memberships in the Non-Member or Idle Member state".
void test_a_report_is_ignored_in_the_idle_member_state(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    run_timer_out(work_a, 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_A, 0u));
    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->view.last_reporter, "the fired timer must set the flag");

    report_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->view.last_reporter,
                             "a Report in the Idle Member state cleared the flag");
}

// sec 6: a Report "applies only to the membership in the group identified by the Membership Report, on
// the interface from which the Membership Report is received".
void test_a_report_on_another_interface_does_not_suppress_this_one(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);

    report_at(work_a, GROUP_A, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);

    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, deadline_of(work_a, GROUP_A, 0u));
}

// A Report for a group the host is not a member of is the Non-Member case sec 6 ignores, so it is OK
// with no entry named rather than a refusal.
void test_a_report_for_a_group_the_host_has_not_joined_is_ignored(void)
{
    clear_v2(work_a);
    report_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);
}

// --- sec 3 and sec 6 timer expired -------------------------------------------

// sec 3: "When a group's timer expires, the host multicasts a Version 2 Membership Report to the
// group, with IP TTL of 1." sec 6's arc runs "send report, set flag" into Idle Member.
void test_an_expired_timer_sends_a_report_and_sets_the_flag(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u); // deadline 1
    report_at(work_a, GROUP_A, 0u);       // clears the flag, so the tick has to set it again
    query_at(.w = work_a, .netif = 0u, .general = EMBED_FALSE, .group = GROUP_A, .max_resp_ms = MAXRESP_1S,
             .now_ms = 0u, .rand = 0u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));

    tick_at(work_a, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->view.last_reporter, "sec 6 timer expired sets the flag");
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v1, "no IGMPv1 Querier was heard");
}

// sec 6's timer expired event "may occur only in the Delaying Member state", and only once the deadline
// is reached. A millisecond short of it, nothing fires.
void test_a_timer_that_has_not_expired_is_left_running(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    tick_at(work_a, IDEMIP_IGMP_UNSOLICITED_REPORT_MS - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));

    tick_at(work_a, IDEMIP_IGMP_UNSOLICITED_REPORT_MS);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
}

// Every timer that came due is counted, and one Report per call is handed out, so a caller ticks again
// while expired is non-zero and sends exactly one Report each time. A group never fires twice.
void test_a_sweep_counts_every_due_timer_and_hands_out_one_report_per_call(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    join_ok(work_a, GROUP_C, 0u, 0u, 0u);

    embed_u32 seen[3] = {0u, 0u, 0u};
    for (embed_u32 n = 0u; n < 3u; n++)
    {
        tick_at(work_a, 10u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE((embed_u8)(3u - n), IDEMIP_IGMP_IO(work_a)->expired,
                                        "expired must count every timer this sweep found due");
        TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
        seen[n] = IDEMIP_IGMP_IO(work_a)->group;
    }
    tick_at(work_a, 10u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "a timer fired twice");
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.report);

    TEST_ASSERT_TRUE_MESSAGE(seen[0] != seen[1] && seen[1] != seen[2] && seen[0] != seen[2],
                             "one group was reported twice while another was never reported");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_B, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_C, 0u));
}

// Deadlines are milliseconds in 32 bits, so the clock wraps. A deadline the wrap carried past zero is
// still in the future before the wrap and due after it.
void test_a_deadline_the_clock_wrapped_past_still_fires_once(void)
{
    const embed_u32 start = 0xFFFFF000u;
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, start, 0xFFFFFFFFu);
    const embed_u32 deadline = deadline_of(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE((embed_u32)(start + IDEMIP_IGMP_UNSOLICITED_REPORT_MS), deadline,
                                     "the deadline must be the wrapped sum");
    TEST_ASSERT_TRUE_MESSAGE(deadline < start, "this case needs a deadline the wrap carried past zero");

    tick_at(work_a, 0xFFFFFFFFu); // still before the wrap, so nothing is due
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "a wrapped deadline fired early");

    tick_at(work_a, deadline); // the wrapped deadline, reached
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
}

// --- sec 6 leave group -------------------------------------------------------

// sec 6's leave group arc out of Idle Member runs "send leave if flag set" and lands in Non-Member,
// which "requires no storage in the host", so the entry is gone afterward.
//
// RFC 1112 sec 7.1: "Thus, the IP service interface must be extended to provide two new operations:"
void test_leave_from_idle_member_sends_a_leave_and_frees_the_entry(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    run_timer_out(work_a, 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, GROUP_A, 0u));

    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave, "sec 3 sends a Leave when we were the last to report");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_NON_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);

    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "leave left the entry behind");
}

// sec 6's leave group arc out of Delaying Member runs "stop timer, send leave if flag set", so the
// stopped timer never fires afterward.
void test_leave_from_delaying_member_stops_the_timer(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));

    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.leave);

    tick_at(work_a, IDEMIP_IGMP_UNSOLICITED_REPORT_MS);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "a stopped timer still fired");
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.report);
}

// sec 3: "If it was not the last host to reply to a Query, it MAY send nothing as there must be another
// member on the subnet", which sec 6 states as "If the flag saying we were the last host to report is
// cleared, this action MAY be skipped".
void test_leave_sends_nothing_when_the_last_reporter_flag_is_clear(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    report_at(work_a, GROUP_A, 0u); // another host reported, so the flag is cleared
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->view.last_reporter);

    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave, "a Leave was sent with the flag cleared");
}

// sec 6: leave group "may occur only in the Delaying Member and Idle Member states". A group the table
// does not hold is in Non-Member, so the event cannot occur and no retry changes that.
void test_leave_of_a_group_that_was_never_joined_is_refused(void)
{
    clear_v2(work_a);
    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.leave);
}

// A membership is a group on an interface, so leaving it on the other interface leaves nothing.
void test_leave_on_the_wrong_interface_is_refused(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    leave_at(work_a, GROUP_A, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));
}

// --- find --------------------------------------------------------------------

// sec 6 holds one state per group per interface, and find reports that state with its running timer.
void test_find_reports_the_state_the_deadline_and_the_flag(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 1u, 2000u, 0xFFFFFFFFu);

    find_at(work_a, GROUP_A, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->netif);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    TEST_ASSERT_EQUAL_UINT32(2000u + IDEMIP_IGMP_UNSOLICITED_REPORT_MS, IDEMIP_IGMP_IO(work_a)->deadline_ms);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->view.last_reporter);

    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status,
                                  "a membership was found on an interface it is not on");
}

// The borrow IS the instance, so two tables run the same state machine over disjoint memberships.
void test_two_borrows_run_independent_state_machines(void)
{
    clear_v2(work_a);
    clear_v2(work_b);
    join_ok(work_a, GROUP_A, 0u, 0u, 0xFFFFFFFFu);
    join_ok(work_b, GROUP_A, 0u, 0u, 0u);

    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IGMP_UNSOLICITED_REPORT_MS, deadline_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_UINT32(1u, deadline_of(work_b, GROUP_A, 0u));

    tick_at(work_b, 1u);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_b)->expired);
    tick_at(work_a, 1u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired,
                                    "a tick on one borrow fired the other's timer");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_b, GROUP_A, 0u));
}

// Each entry that names a group reads the interface out of the operand block and uses it to reach
// one, so each holds it against IDEMIP_NETIF_COUNT first - and RFC 1112 sec 4 gives a group "a class
// D IP address", so an address outside that is not one to join, leave, look up or report on.
void test_the_group_entries_refuse_an_interface_past_the_table(void)
{
    clear_v2(work_a);

    arm_group(work_a, GROUP_A, (embed_u8)IDEMIP_NETIF_COUNT);
    Igmp.leave(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status,
                                  "a leave took an interface past the table");
    Igmp.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status,
                                  "a lookup took an interface past the table");

    IDEMIP_IGMP_IO(work_a)->report_args.group = GROUP_A;
    IDEMIP_IGMP_IO(work_a)->report_args.netif = (embed_u8)IDEMIP_NETIF_COUNT;
    Igmp.report_in(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status,
                                  "a report took an interface past the table");

    // And a group address that is not one: the leave and the lookup read it too.
    arm_group(work_a, 0xC0000201u, 0u);
    Igmp.leave(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status,
                                  "a leave took an address that is no group");
    Igmp.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status,
                                  "a lookup took an address that is no group");
}

// RFC 1112 sec 7.2 has a host join a group once for each interface whatever asks for it, so the
// count of what asked is a count the application can raise. It holds at the top of its own width,
// and a join past that is BUSY: a leave gives one back.
void test_the_count_of_what_joined_a_group_holds_at_the_top_of_its_width(void)
{
    clear_v2(work_a);

    for (embed_u32 k = 0; k < 255u; k++)
    {
        join_at(work_a, GROUP_A, 0u, 1000u, 0x1234u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status, "a join of a held group was refused");
    }

    join_at(work_a, GROUP_A, 0u, 1000u, 0x1234u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_IGMP_IO(work_a)->status, "the count of what joined turned over");
}

// RFC 2236 sec 3: a Membership Report is about a group, so a report naming an address that is not
// one is not a report this host suppresses anything for.
void test_a_report_about_an_address_that_is_no_group_is_refused(void)
{
    clear_v2(work_a);
    IDEMIP_IGMP_IO(work_a)->report_args.group = 0xC0000201u;
    IDEMIP_IGMP_IO(work_a)->report_args.netif = 0u;
    Igmp.report_in(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status,
                                  "a report about an address that is no group was taken");
}

// =============================================================================
// The RFC 9776 behavior cases, on a cleared borrow, whose interfaces are in the sec 7.2.1 "IGMPv3
// (default)" Host Compatibility Mode.
// =============================================================================

// Five unicast sources (RFC 9776 sec 4.2.10: "a vector of n IP unicast addresses").
#define SRC_1 0x0A000001u
#define SRC_2 0x0A000002u
#define SRC_3 0x0A000003u
#define SRC_4 0x0A000004u
#define SRC_5 0x0A000005u

// A list of @p count sources that follow @p first.
static void sources_from(embed_u32 *list, embed_u32 first, embed_word count)
{
    for (embed_word i = 0u; i < count; i++)
    {
        // Explicit cast narrows the index, which the count of a list bounds.
        list[i] = first + (embed_u32)i;
    }
}

// The widest Max Resp Time an IGMPv3 Query can carry, sec 4.1.1's "(mant | 0x10) << (exp + 3)" at a
// mant of 15 and an exp of 7, in milliseconds.
#define MAXRESP_V3_WIDEST (((0x0Fu | 0x10u) << 10u) * IDEMIP_IGMP_MAX_RESP_UNIT_MS)

static void listen_at(embed_u8 *w, embed_u32 group, embed_u8 netif, IdemIpIgmpMode mode, const embed_u32 *sources,
                      embed_u8 nsrc)
{
    IDEMIP_IGMP_IO(w)->group_args.group = group;
    IDEMIP_IGMP_IO(w)->group_args.netif = netif;
    IDEMIP_IGMP_IO(w)->group_args.mode = mode;
    IDEMIP_IGMP_IO(w)->group_args.sources = sources;
    IDEMIP_IGMP_IO(w)->group_args.nsrc = nsrc;
    IDEMIP_IGMP_IO(w)->group_args.now_ms = 0u;
    IDEMIP_IGMP_IO(w)->group_args.rand = 0u;
    Igmp.listen(w);
}

static void write_into(embed_u8 *w, embed_u8 *out, embed_word cap)
{
    IDEMIP_IGMP_IO(w)->write_args.out = out;
    IDEMIP_IGMP_IO(w)->write_args.cap = cap;
    Igmp.write(w);
}

static void find_from(embed_u8 *w, embed_u32 group, embed_u8 netif, embed_u32 source)
{
    IDEMIP_IGMP_IO(w)->group_args.group = group;
    IDEMIP_IGMP_IO(w)->group_args.netif = netif;
    IDEMIP_IGMP_IO(w)->group_args.source = source;
    Igmp.find(w);
}

// One sec 4.2.5 Group Record at p: its type, its Number of Sources, and its Multicast Address.
static void check_record(const embed_u8 *p, IdemIpIgmpRecord type, embed_u16 nsrc, embed_u32 group)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_UINT8((embed_u8)type, p[IDEMIP_IGMP_OFF_REC_TYPE]);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, p[IDEMIP_IGMP_OFF_REC_AUX], "sec 4.2.7 sets Aux Data Len to zero");
    TEST_ASSERT_EQUAL_UINT16(nsrc, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                         .src = p + IDEMIP_IGMP_OFF_REC_NSRC, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX32(group, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                         .src = p + IDEMIP_IGMP_OFF_REC_ADDR, .width = MMGR_ENDIAN_32));
}

// The Report header write puts down: "Type = 0x22", the Reserved octets zero, the Number of Group
// Records, and a Checksum over the whole message.
static void check_report(const embed_u8 *out, embed_word len, embed_u16 nrec)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_HEX8(0x22u, out[IDEMIP_IGMP_OFF_TYPE]);
    TEST_ASSERT_EQUAL_HEX8(0u, out[IDEMIP_IGMP_OFF_MAX_RESP]);
    TEST_ASSERT_EQUAL_HEX16(0u,
                            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = out + IDEMIP_IGMP_OFF_V3_RESERVED, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_UINT16(nrec,
                             (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + IDEMIP_IGMP_OFF_V3_NREC,
                                                   .width = MMGR_ENDIAN_16));
    TEST_ASSERT_TRUE_MESSAGE(idemip_cksum_valid(out, len), "sec 4.2.2: the checksum covers the whole message");
}

// --- sec 5.1, the State-Change Report --------------------------------------

// sec 5.1: "A change of interface state causes the system to immediately transmit a State-Change
// Report". The (*,G) join is INCLUDE {} to EXCLUDE {}, which the table prints as "TO_EX (B)". sec
// 4.2.14 sends it to 224.0.0.22.
//
// RFC 9776 sec 4.2.11: "implementations of IGMPv3 MUST NOT include any auxiliary data (i.e., MUST set the Aux Data Len
// field to zero) in any transmitted Group Record"
void test_a_v3_join_sends_a_to_ex_state_change_report(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 1000u, 0u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_EXCLUDE, IDEMIP_IGMP_IO(work_a)->view.mode);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);

    embed_u8 out[64];
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(16u, IDEMIP_IGMP_IO(work_a)->out_len);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_IGMP_V3_ROUTERS, IDEMIP_IGMP_IO(work_a)->dest);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->netif);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.more);
    check_report(out, 16u, 1u);
    check_record(out + 8, IDEMIP_IGMP_TO_EX, 0u, GROUP_A);

    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "the Report was owed once");
}

// sec 5.1: "it is retransmitted [Robustness Variable] - 1 more times, at intervals chosen at random
// from the range (0, [Unsolicited Report Interval])". At the default of 2, that is one more.
//
// RFC 9776 sec 8.1: "The Robustness Variable MUST NOT be zero and SHOULD NOT be one."
void test_a_state_change_report_goes_robustness_times(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 1000u, 0u);

    tick_at(work_a, 1000u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "the range (0, ...) is open at zero");
    tick_at(work_a, 1000u + IDEMIP_IGMP_V3_UNSOLICITED_MS);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);

    embed_u8 out[64];
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    check_record(out + 8, IDEMIP_IGMP_TO_EX, 0u, GROUP_A);

    tick_at(work_a, 100000u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "a third report went out");
}

// sec 5.1: a deleted record has "a filter mode of INCLUDE and an empty source list", so a leave sends
// "TO_IN (B)" with B empty. The entry keeps its bytes until the retransmission goes, and then it frees.
void test_a_v3_leave_sends_to_in_and_frees_the_entry_after_its_retransmission(void)
{
    embed_u8 out[64];
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 5000u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);

    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave, "IGMPv3 mode sends no Leave Group");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_NON_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    check_report(out, IDEMIP_IGMP_IO(work_a)->out_len, 1u);
    check_record(out + 8, IDEMIP_IGMP_TO_IN, 0u, GROUP_A);

    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a left group is no membership");
    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a left group left twice");

    join_ok(work_a, GROUP_C, 0u, 5000u, 0u);
    join_ok(work_a, GROUP_D, 0u, 5000u, 0u);
    join_ok(work_a, GROUP_E, 0u, 5000u, 0u);
    join_at(work_a, GROUP_B, 0u, 5000u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_IGMP_IO(work_a)->status, "the leave's entry was freed early");

    tick_at(work_a, 10000u);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    join_at(work_a, GROUP_B, 0u, 10000u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
}

// sec 5.1's table: "INCLUDE (A)  INCLUDE (B)  ALLOW (B-A), BLOCK (A-B)". From the "non-existent" INCLUDE
// {} to INCLUDE {S1, S2} is ALLOW {S1, S2}, with no BLOCK record, since "If the computed source list for
// either an ALLOW or a BLOCK State-Change Record is empty, that record is omitted".
void test_an_include_listen_sends_allow_for_its_sources(void)
{
    // Explicit cast narrows the read to its width.
    const embed_u32 both[2] = {SRC_1, SRC_2};
    embed_u8 out[64];
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, both, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_IGMP_IO(work_a)->view.nsrc);

    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(24u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_report(out, 24u, 1u);
    check_record(out + 8, IDEMIP_IGMP_ALLOW, 2u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_1, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 16, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_HEX32(
        SRC_2, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 20, .width = MMGR_ENDIAN_32));
}

// INCLUDE {S1} to INCLUDE {S2} is "ALLOW (B-A), BLOCK (A-B)": ALLOW {S2} and BLOCK {S1}. A source with
// retransmission state stays in the next report, as sec 5.1 asks, "until [Robustness Variable]
// State-Change reports have been sent".
void test_a_source_list_change_sends_allow_and_block(void)
{
    const embed_u32 one[1] = {SRC_1};
    // Explicit cast narrows the read to its width.
    const embed_u32 two[1] = {SRC_2};
    embed_u8 out[64];
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, two, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);

    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(32u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_report(out, 32u, 2u);
    check_record(out + 8, IDEMIP_IGMP_ALLOW, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_2, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 16, .width = MMGR_ENDIAN_32));
    check_record(out + 20, IDEMIP_IGMP_BLOCK, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_1, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 28, .width = MMGR_ENDIAN_32));

    // The retransmission carries both again, and then the state is spent.
    tick_at(work_a, IDEMIP_IGMP_V3_UNSOLICITED_MS);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(32u, IDEMIP_IGMP_IO(work_a)->out_len);
    tick_at(work_a, 100000u);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);
}

// A change the retransmission state has no room for is BUSY, and the record does not change. The room
// comes back as the counters reach zero.
void test_a_change_with_no_retransmission_room_is_busy_until_the_state_is_spent(void)
{
    embed_u32 first[IDEMIP_IGMP_SOURCES];
    embed_u32 second[IDEMIP_IGMP_SOURCES];
    const embed_u32 third[1] = {SRC_5};
    sources_from(first, 0x0A000100u, IDEMIP_IGMP_SOURCES);
    sources_from(second, 0x0A000200u, IDEMIP_IGMP_SOURCES);
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, first, IDEMIP_IGMP_SOURCES);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, second, IDEMIP_IGMP_SOURCES);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);

    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, third, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IGMP_IO(work_a)->status);
    find_from(work_a, GROUP_A, 0u, second[0]);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status, "a BUSY change altered the record");

    tick_at(work_a, IDEMIP_IGMP_V3_UNSOLICITED_MS);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, third, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    find_from(work_a, GROUP_A, 0u, SRC_5);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
}

// RFC 9776 sec 2: "An implementation MAY impose a limit on the size of source-lists, but that limit MUST NOT be less
// than 64 addresses per list." A change of the whole list has a record of 64 sources for each side, in one Report.
//
// RFC 9776 sec 4.2.12: "When sending a Report, an IGMPv3 implementation MUST NOT include additional octets beyond the
// last Group Record."
void test_a_list_has_room_for_64_sources(void)
{
    // Explicit cast narrows the read to its width.
    embed_u32 list[64];
    embed_u8 out[552];
    Igmp.clear(work_a);
    sources_from(list, 0x0A000100u, 64u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, list, 64u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(8u + 8u + 256u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_record(out + 8, IDEMIP_IGMP_ALLOW, 64u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(0x0A00013Fu, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                               .src = out + 8u + 8u + 252u, .width = MMGR_ENDIAN_32));
    find_from(work_a, GROUP_A, 0u, 0x0A00013Fu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);

    tick_at(work_a, IDEMIP_IGMP_V3_UNSOLICITED_MS);
    tick_at(work_a, 2u * IDEMIP_IGMP_V3_UNSOLICITED_MS);
    sources_from(list, 0x0A000200u, 64u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, list, 64u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(8u + (2u * (8u + 256u)), IDEMIP_IGMP_IO(work_a)->out_len);
}

// RFC 5790 sec 3.1 keeps EXCLUDE "for excluding null source-lists". RFC 9776 sec 3.2: "If system
// resource limits are reached when an interface state source list is calculated, an error MUST be
// returned to the application". sec 4.2.10 makes each source a unicast address.
//
// RFC 9776 sec 2: "When an operation causes the source-list size limit to be exceeded, the service interface MUST
// return an error."
void test_a_listen_the_rfcs_do_not_allow_is_refused(void)
{
    const embed_u32 one[1] = {SRC_1};
    embed_u32 past[IDEMIP_IGMP_SOURCES + 1u];
    const embed_u32 group[1] = {GROUP_B};
    const embed_u32 zero[1] = {0u};
    sources_from(past, SRC_1, IDEMIP_IGMP_SOURCES + 1u);
    Igmp.clear(work_a);

    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_EXCLUDE, one, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "EXCLUDE with a source");
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, past, IDEMIP_IGMP_SOURCES + 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a list past IDEMIP_IGMP_SOURCES");
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, EMBED_NULL, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a count with no list");
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, group, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a multicast source");
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, zero, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a zero source");
    listen_at(work_a, GROUP_A, 0u, (IdemIpIgmpMode)2, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a mode past EXCLUDE");
    listen_at(work_a, IDEMIP_IGMP_ALL_SYSTEMS, 0u, IDEMIP_IGMP_EXCLUDE, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "the all-systems group");

    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a refused listen left a record");
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status, "a list that fits was refused");
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, past, IDEMIP_IGMP_SOURCES + 1u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a list past IDEMIP_IGMP_SOURCES");
}

// A source the list names twice counts once. A listen that leaves the record as it was sends nothing,
// since the interface state did not change. INCLUDE {} for a group with no record is the
// "non-existent" state already, so it is OK with no entry.
void test_a_listen_that_changes_nothing_sends_nothing(void)
{
    const embed_u32 twice[2] = {SRC_1, SRC_1};
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, twice, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->view.nsrc);

    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, twice, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "an unchanged record sent a report");

    listen_at(work_a, GROUP_B, 0u, IDEMIP_IGMP_INCLUDE, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.v3);
}

// A new record on a full table is BUSY, as a join is.
void test_a_listen_on_a_full_table_is_busy(void)
{
    const embed_u32 one[1] = {SRC_1};
    Igmp.clear(work_a);
    for (embed_u32 i = 0u; i < IDEMIP_IGMP_GROUPS; i++)
    {
        join_ok(work_a, GROUP_C + i, 0u, 0u, 0u);
    }
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_IGMP_IO(work_a)->status);
}

// sec 3.2: an INCLUDE record takes the sources in its list and no other, and an EXCLUDE {} record
// takes every source. A zero source tests nothing.
void test_find_tests_a_source_against_the_include_list(void)
{
    const embed_u32 one[1] = {SRC_1};
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);

    find_from(work_a, GROUP_A, 0u, SRC_1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    find_from(work_a, GROUP_A, 0u, SRC_2);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "INCLUDE took a source not listed");
    find_from(work_a, GROUP_A, 0u, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    find_from(work_a, GROUP_B, 0u, SRC_2);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status, "EXCLUDE {} refused a source");
}

// RFC 1112 sec 7.2's count holds the (*,G) join. A join over an INCLUDE record turns it to EXCLUDE {},
// "TO_EX (B)". A listen sets the record whole, so a leave after it deletes the record at once.
void test_a_join_over_an_include_record_and_a_listen_over_a_join(void)
{
    const embed_u32 one[1] = {SRC_1};
    embed_u8 out[64];
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    write_into(work_a, out, EMBED_SIZEOF(out));
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_EXCLUDE, IDEMIP_IGMP_IO(work_a)->view.mode);
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_TO_EX, 0u, GROUP_A);

    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_EXCLUDE, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    leave_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_NON_MEMBER, IDEMIP_IGMP_IO(work_a)->view.state,
                                  "a listen left the count of two joins standing");
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_TO_IN, 0u, GROUP_A);
}

// EXCLUDE {} to INCLUDE {S1} is "TO_IN (B)", which carries the new list whole.
void test_exclude_to_include_sends_to_in_with_the_list(void)
{
    // Explicit cast narrows the read to its width.
    const embed_u32 one[1] = {SRC_1};
    embed_u8 out[64];
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(20u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_record(out + 8, IDEMIP_IGMP_TO_IN, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_1, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 16, .width = MMGR_ENDIAN_32));
}

// --- sec 5.2, reception of a Query -----------------------------------------

// sec 5.2 rule 2: "If the received Query is a General Query, the interface timer is used to schedule a
// response to the General Query after the selected delay." Item 1 of the expiry: "one Current-State
// Record is sent for each multicast address for which the specified interface has reception state",
// "MODE_IS_INCLUDE or MODE_IS_EXCLUDE". A group on the other interface is not one of them.
void test_a_v3_general_query_reports_every_record_of_its_interface(void)
{
    // Explicit cast narrows the read to its width.
    const embed_u32 one[1] = {SRC_1};
    embed_u8 out[64];
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    listen_at(work_a, GROUP_B, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    join_ok(work_a, GROUP_C, 1u, 0u, 0u);
    tick_at(work_a, 50000u);
    tick_at(work_a, 50000u);
    tick_at(work_a, 50000u);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 60000u, .rand = 1u,
             .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "sec 5.2: MUST NOT send a Report immediately");

    tick_at(work_a, 60000u + MAXRESP_10S);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(8u + 8u + 12u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_report(out, 28u, 2u);
    check_record(out + 8, IDEMIP_IGMP_IS_EX, 0u, GROUP_A);
    check_record(out + 16, IDEMIP_IGMP_IS_IN, 1u, GROUP_B);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_1, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 24, .width = MMGR_ENDIAN_32));
}

// sec 5.2 item 1: "Multiple Current-State Records are packed into individual Report messages, to the
// extent possible". A buffer that holds one record takes one, more says another follows, and the next
// write carries on. A buffer that holds none is ERR.
void test_a_general_query_response_spans_reports_that_one_buffer_does_not_hold(void)
{
    embed_u8 out[64];
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = 0u, .now_ms = 60000u, .v3 = EMBED_TRUE);
    tick_at(work_a, 60000u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "a zero Max Resp Time arms the timer at the clock");

    write_into(work_a, out, 12u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "no record fits twelve octets");
    write_into(work_a, out, 16u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.more);
    check_record(out + 8, IDEMIP_IGMP_IS_EX, 0u, GROUP_A);
    write_into(work_a, out, 16u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.more);
    check_record(out + 8, IDEMIP_IGMP_IS_EX, 0u, GROUP_B);
}

// sec 5.2 schedules a response only "provided the system has state to report", so a General Query on
// an interface with no record arms nothing. A Group-Specific Query for a group with no record is OK with
// no entry, as in the older modes.
void test_a_v3_query_with_nothing_to_report_arms_nothing(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 1u, 0u, 0u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    query_at(.w = work_a, .group = GROUP_B, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);
    tick_at(work_a, 100000u);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);
}

// sec 5.2 rule 1: "If there is a pending response to a previous General Query scheduled sooner than the
// selected delay, no additional response needs to be scheduled." Rule 2 otherwise moves the timer: "Any
// previously pending response to a General Query is canceled."
void test_a_sooner_general_query_response_covers_a_later_query(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = 0u, .now_ms = 60000u, .v3 = EMBED_TRUE);

    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_10S, .now_ms = 60000u, .rand = 7u, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 60000u, .rand = 7u,
             .v3 = EMBED_TRUE);

    tick_at(work_a, 60000u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IDEMIP_IGMP_IO(work_a)->expired, "a covered Query armed a timer");
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    tick_at(work_a, 60000u + MAXRESP_10S);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);

    // With no response pending, a later General Query moves the timer; a sooner one moves it again.
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 80000u, .rand = 7u,
             .v3 = EMBED_TRUE);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = 0u, .now_ms = 80000u, .v3 = EMBED_TRUE);
    tick_at(work_a, 80000u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "rule 2 did not move the interface timer");
}

// sec 5.2 rule 3 and item 2: a Group-Specific Query schedules one response on the group timer, and the
// expiry sends "a single Current-State Record", the group's filter mode and source list.
void test_a_v3_group_specific_query_reports_the_one_record(void)
{
    embed_u8 out[64];
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    tick_at(work_a, 50000u);

    query_at(.w = work_a, .group = GROUP_B, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(GROUP_B, IDEMIP_IGMP_IO(work_a)->group);
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    TEST_ASSERT_EQUAL_HEX32(GROUP_B, IDEMIP_IGMP_IO(work_a)->group);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(16u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_record(out + 8, IDEMIP_IGMP_IS_EX, 0u, GROUP_B);
}

// sec 5.2 item 3: "INCLUDE (A)  B  IS_IN (A*B)", and "If the resulting Current-State Record has an empty
// set of source addresses, then no response is sent". A Query whose sources the list holds none of
// schedules nothing.
void test_a_source_specific_query_on_include_reports_the_intersection(void)
{
    // Explicit cast narrows the read to its width.
    const embed_u32 both[2] = {SRC_1, SRC_2};
    embed_u8 queried[8];
    embed_u8 out[64];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = queried, .val = SRC_2, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = queried + 4, .val = SRC_5, .width = MMGR_ENDIAN_32);
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, both, 2u);
    tick_at(work_a, 50000u);

    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE, .nsrc = 2u,
             .sources = queried);
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(20u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_record(out + 8, IDEMIP_IGMP_IS_IN, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_2, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 16, .width = MMGR_ENDIAN_32));

    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 70000u, .v3 = EMBED_TRUE, .nsrc = 1u,
             .sources = queried + 4);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    tick_at(work_a, 70000u + MAXRESP_1S);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "a Query for no listed source armed");
}

// RFC 9776 sec 5.2 item 3: "EXCLUDE (A)  B  IS_IN (B-A)", and RFC 5790 keeps A empty, so every queried source
// goes in the record.
void test_a_source_specific_query_on_exclude_reports_every_queried_source(void)
{
    embed_u8 queried[8];
    embed_u8 out[64];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = queried, .val = SRC_3, .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = queried + 4, .val = SRC_4, .width = MMGR_ENDIAN_32);
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);

    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE, .nsrc = 2u,
             .sources = queried);
    tick_at(work_a, 60000u + MAXRESP_1S);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(24u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_record(out + 8, IDEMIP_IGMP_IS_IN, 2u, GROUP_A);
}

// sec 5.2 rule 5: a second Group-and-Source-Specific Query on a pending one with sources "augmented to
// contain the list of sources in the new Query", at "the earliest of the remaining time for the pending
// report and the selected delay". Rule 4: a Group-Specific Query clears the list, and so the response is
// the whole record.
void test_pending_source_queries_merge_and_a_group_query_clears_the_list(void)
{
    embed_u8 queried[4u * (IDEMIP_IGMP_QUERY_SOURCES + 1u)];
    embed_u8 out[64];
    for (embed_u32 i = 0u; i <= IDEMIP_IGMP_QUERY_SOURCES; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = queried + (4u * i), .val = SRC_3 + i,
                   .width = MMGR_ENDIAN_32);
    }
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);

    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_10S, .now_ms = 60000u, .rand = 0xFFFFFFFFu,
             .v3 = EMBED_TRUE, .nsrc = 1u, .sources = queried);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE, .nsrc = 1u,
             .sources = queried + 4);
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "the earlier delay did not win");
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_IS_IN, 2u, GROUP_A);

    // A source queried twice is recorded once. A second Query that arrives after the pending deadline
    // and before the tick finds no time left, so the response is due at once.
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 64000u, .v3 = EMBED_TRUE, .nsrc = 1u,
             .sources = queried);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 66000u, .v3 = EMBED_TRUE, .nsrc = 1u,
             .sources = queried);
    tick_at(work_a, 66000u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "a passed deadline was moved later");
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_IS_IN, 1u, GROUP_A);

    // One queried source past the bound overflows the recorded list, which then reports the whole record.
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 70000u, .v3 = EMBED_TRUE,
             .nsrc = IDEMIP_IGMP_QUERY_SOURCES + 1u, .sources = queried);
    tick_at(work_a, 70000u + MAXRESP_1S);
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_IS_EX, 0u, GROUP_A);

    // A source query, then a Group-Specific Query, then another source query: the cleared list stays
    // clear, so the response is the whole record.
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 80000u, .v3 = EMBED_TRUE, .nsrc = 1u,
             .sources = queried);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_10S, .now_ms = 80000u, .rand = 0xFFFFFFFFu,
             .v3 = EMBED_TRUE);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 80000u, .v3 = EMBED_TRUE, .nsrc = 1u,
             .sources = queried + 4);
    tick_at(work_a, 80000u + MAXRESP_1S);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_IS_EX, 0u, GROUP_A);
}

// sec 5.2 item 3 reads the record when the timer expires. A record that lost the queried source before
// then has an empty IS_IN, and "no response is sent".
void test_a_source_response_that_comes_out_empty_sends_nothing(void)
{
    const embed_u32 one[1] = {SRC_1};
    const embed_u32 two[1] = {SRC_2};
    embed_u8 queried[4];
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = queried, .val = SRC_1, .width = MMGR_ENDIAN_32);
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE, .nsrc = 1u,
             .sources = queried);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, two, 1u);

    // The group timer and the retransmission are both due, and the group timer goes first.
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "an empty IS_IN was sent");
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "the State-Change retransmission still goes");
}

// sec 4.1.6: "If non-zero, the QRV field contains the [Robustness Variable] value used by the querier",
// which a host adopts for its reports. The timer of sec 8.12 does not take it. RFC 9776 sec 8.12: "It is
// RECOMMENDED to use the default values for calculating the interval value as hosts do not know the
// values configured on the querying routers."
void test_a_v3_query_gives_the_interface_its_robustness_for_reports_alone(void)
{
    Igmp.clear(work_a);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_1S, .v3 = EMBED_TRUE, .qrv = 3u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);

    // Three State-Change Reports at a QRV of 3.
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 2000u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    tick_at(work_a, 4000u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "the third report did not go");
    tick_at(work_a, 6000u);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);

    // An IGMPv2 General Query of one second runs its timer for 2 x 125 s + 10 x 1 s.
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_1S, .now_ms = 10000u,
             .rand = 1u, .v1 = EMBED_FALSE);
    tick_at(work_a, 10000u + 260000u - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
    tick_at(work_a, 10000u + 260000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version);
}

// RFC 9776 sec 7.2.1: "The Host Compatibility Mode variable value MUST NOT be changed by an older version
// Group Specific Query." A zero Max Resp Code with a group is such a Query, and one that no host asked
// for must not take the source filters from the link. The host answers in IGMPv3, in the ten seconds
// that the zero code stands for.
void test_an_older_group_specific_query_does_not_change_the_mode(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .group = GROUP_A, .now_ms = 60000u, .rand = 0xFFFFFFFFu, .v1 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version, "a zero code changed the mode");
    tick_at(work_a, 60000u);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "the zero code was read as no delay");
    tick_at(work_a, 60000u + MAXRESP_10S);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);

    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 80000u, .rand = 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version);

    // In IGMPv2 mode the same Query leaves the mode at IGMPv2.
    clear_v2(work_b);
    query_at(.w = work_b, .group = GROUP_A, .now_ms = 1000u, .v1 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(work_b)->view.version);
}

// A Query no wire carries is refused: one that is both IGMPv1 and IGMPv3, a QRV past three bits, a Max
// Resp Time past what the field of its version holds, or a count of sources with none behind it. The
// widest IGMPv3 Max Resp Time is legal.
void test_a_v3_query_no_wire_carries_is_refused(void)
{
    Igmp.clear(work_a);
    query_at(.w = work_a, .general = EMBED_TRUE, .v1 = EMBED_TRUE, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_1S, .v3 = EMBED_TRUE, .qrv = 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_V3_WIDEST + 1u, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .v3 = EMBED_TRUE, .nsrc = 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_V3_WIDEST, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
}

// sec 5.2 draws "in the range (0, [Max Resp Time])". This word lands above the bound on eight draws in a
// row, so the draw falls back to the narrower mask, and the delay still lands inside the range.
void test_the_v3_draw_falls_back_inside_the_range(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_V3_WIDEST, .now_ms = 60000u, .rand = 0x329DAu,
             .v3 = EMBED_TRUE);
    tick_at(work_a, 60000u + 1464470u - 1u);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);
    tick_at(work_a, 60000u + 1464470u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
}

// --- sec 7.2, the compatibility modes ----------------------------------------

// sec 7.2.1: "Whenever a host changes its compatibility mode, it cancels all its pending response and
// retransmission timers." An entry that only retransmitted a leave holds nothing more, so it frees.
// The Host Compatibility Mode is "per-interface", so a mode change on one interface cancels nothing on
// another.
//
// RFC 9776 sec 7.2.1: "IGMPv3 hosts MUST keep state per local interface regarding the compatibility mode of each
// attached network."
void test_a_mode_change_on_one_interface_leaves_the_other_alone(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 1u, 0u, 0u);
    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(work_a)->view.version);
    tick_at(work_a, IDEMIP_IGMP_V3_UNSOLICITED_MS);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "interface 1 lost its retransmission");
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->netif);
}

void test_a_mode_change_cancels_every_pending_response(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 0u, 0u, 0u);
    leave_at(work_a, GROUP_B, 0u);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_1S, .v3 = EMBED_TRUE);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .v3 = EMBED_TRUE);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .group = 0u, .max_resp_ms = MAXRESP_10S, .now_ms = 0u,
             .rand = 1u, .v1 = EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(work_a)->view.version);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, GROUP_A, 0u));

    embed_u8 out[64];
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "a cancelled Report was still owed");
    for (embed_u32 i = 0u; i < IDEMIP_IGMP_GROUPS - 1u; i++)
    {
        join_ok(work_a, GROUP_C + i, 0u, 0u, 0u);
    }
    tick_at(work_a, 1000u);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "a cancelled retransmission fired");
}

// In the IGMPv2 mode of RFC 9776 a host acts "using only the IGMPv2 protocol", so an IGMPv3 Query runs the RFC 2236
// rules, at the Max Resp Time it carries. A source change sends nothing, since IGMPv2 carries no
// source, and INCLUDE {} after INCLUDE {S1} is the leave.
//
// RFC 9776 sec 4: "An implementation of IGMPv3 MUST also support the following three message types, for interoperation
// with previous versions of IGMP"
// RFC 9776 sec 7.2.1: "In order to be compatible with older version routers, IGMPv3 hosts MUST operate in v1 and v2
// compatibility modes."
// RFC 9776 sec 7.2.1: "This configuration option SHOULD be disabled by default."
void test_the_igmpv2_mode_runs_igmpv2_over_every_query_and_listen(void)
{
    const embed_u32 one[1] = {SRC_1};
    const embed_u32 two[1] = {SRC_2};
    clear_v2(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, two, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.report);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->owe.v3);

    report_at(work_a, GROUP_A, 0u);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_V3_WIDEST, .now_ms = 1000u, .rand = 0xFFFFFFFFu,
             .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(work_a)->view.version,
                                  "an IGMPv3 Query sets no Querier Present timer");
    const embed_u32 deadline = deadline_of(work_a, GROUP_A, 0u);
    TEST_ASSERT_GREATER_THAN_UINT32(1000u + MAXRESP_WIDEST, deadline);
    TEST_ASSERT_LESS_OR_EQUAL_UINT32(1000u + MAXRESP_V3_WIDEST, deadline);

    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.leave, "the flag was clear, so no Leave");
    find_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
}

// RFC 9776 sec 7.2.2: a host "MAY allow its IGMPv3 Membership Record to be suppressed by either an
// IGMPv1 Membership Report or an IGMPv2 Membership Report". This one does not, since an older
// Report carries no source.
void test_an_older_report_does_not_suppress_an_igmpv3_response(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE);
    report_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(GROUP_A, IDEMIP_IGMP_IO(work_a)->group);
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);

    leave_at(work_a, GROUP_A, 0u);
    report_at(work_a, GROUP_A, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index, "a left group took a Report");
}

// A source list change counts only the sources that the retransmission state does not hold yet, and
// a source both lists hold owes nothing. {S1} to {S2} and back to {S1} holds S1 and S2 already, and
// {S1} to {S1, S2} owes only S2.
void test_a_source_the_retransmission_state_holds_needs_no_more_room(void)
{
    const embed_u32 one[1] = {SRC_1};
    const embed_u32 two[1] = {SRC_2};
    const embed_u32 both[2] = {SRC_1, SRC_2};
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, two, 1u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, both, 2u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
}

// INCLUDE {S1, S2} to INCLUDE {S1} is "ALLOW (B-A), BLOCK (A-B)" with B-A empty, so only the BLOCK
// record goes, since "If the computed source list for either an ALLOW or a BLOCK State-Change Record is
// empty, that record is omitted".
void test_a_change_that_only_drops_sources_sends_only_block(void)
{
    const embed_u32 both[2] = {SRC_1, SRC_2};
    // Explicit cast narrows the read to its width.
    const embed_u32 one[1] = {SRC_1};
    embed_u8 out[64];
    Igmp.clear(work_a);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, both, 2u);
    tick_at(work_a, 50000u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    write_into(work_a, out, 16u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "the BLOCK record did not fit 16");
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_UINT(20u, IDEMIP_IGMP_IO(work_a)->out_len);
    check_report(out, 20u, 1u);
    check_record(out + 8, IDEMIP_IGMP_BLOCK, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_2, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 16, .width = MMGR_ENDIAN_32));
}

// sec 5.1: a filter mode change owes Filter-Mode-Change records, and while it does, each report states
// the whole record. A source change in the new mode adds its counters, which wait while the
// Filter-Mode-Change records go.
void test_a_source_change_during_a_filter_mode_change_waits_for_it(void)
{
    const embed_u32 one[1] = {SRC_1};
    // Explicit cast narrows the read to its width.
    const embed_u32 two[1] = {SRC_2};
    embed_u8 out[64];
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, one, 1u);
    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, two, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_TO_IN, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_2, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 16, .width = MMGR_ENDIAN_32));

    // The Filter-Mode-Change records are spent, so the source counters run their full count of two.
    tick_at(work_a, 60000u);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_ALLOW, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_2, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 16, .width = MMGR_ENDIAN_32));
    check_record(out + 20, IDEMIP_IGMP_BLOCK, 1u, GROUP_A);
    TEST_ASSERT_EQUAL_HEX32(
        SRC_1, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = out + 28, .width = MMGR_ENDIAN_32));
    tick_at(work_a, 70000u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "the source counters did not wait");
    tick_at(work_a, 80000u);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->expired);
}

// sec 5.2: an interface timer and a group timer each wait for their deadline. Two interfaces whose
// interface timers fall due on one tick both fire, and the first goes out first.
void test_timers_wait_for_their_deadlines_and_two_interfaces_fire_together(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    join_ok(work_a, GROUP_B, 1u, 0u, 0u);
    tick_at(work_a, 50000u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .rand = 0xFFFFFFFFu,
             .v3 = EMBED_TRUE);
    tick_at(work_a, 60000u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "a group timer fired early");
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->owe.v3);

    query_at(.w = work_a, .netif = 0u, .general = EMBED_TRUE, .now_ms = 70000u, .v3 = EMBED_TRUE);
    query_at(.w = work_a, .netif = 1u, .general = EMBED_TRUE, .now_ms = 70000u, .v3 = EMBED_TRUE);
    tick_at(work_a, 70000u);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_IGMP_IO(work_a)->netif);
    tick_at(work_a, 70000u);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->netif);
}

// A General Query response whose interface lost every record before the timer expired has nothing to
// say: item 1 reports only "each multicast address for which the specified interface has reception
// state". A group-specific Query for a group that only retransmits a leave is no membership either.
void test_a_query_response_with_no_record_left_sends_nothing(void)
{
    Igmp.clear(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 60000u, .rand = 0xFFFFFFFFu,
             .v3 = EMBED_TRUE);
    IDEMIP_IGMP_IO(work_a)->group_args.now_ms = 60000u;
    leave_at(work_a, GROUP_A, 0u);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IGMP_NONE, IDEMIP_IGMP_IO(work_a)->index);

    tick_at(work_a, 62000u);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "the leave's retransmission did not go");
    tick_at(work_a, 60000u + MAXRESP_10S);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_IGMP_IO(work_a)->expired);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "a response for no record went out");
}

// sec 7.2.1: the mode is IGMPv1 while the IGMPv1 timer runs, then IGMPv2 while the IGMPv2 timer runs.
// An IGMPv1 timer that expires before the IGMPv2 one moves the mode to IGMPv2 and no further.
void test_an_igmpv1_timer_that_expires_first_leaves_the_igmpv2_mode(void)
{
    Igmp.clear(work_a);
    query_at(.w = work_a, .general = EMBED_TRUE, .v1 = EMBED_TRUE);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 100000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V1, IDEMIP_IGMP_IO(work_a)->view.version);
    tick_at(work_a, OLDER_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(work_a)->view.version);
    tick_at(work_a, 100000u + OLDER_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version);

    // An IGMPv1 timer alone goes straight back to IGMPv3.
    Igmp.clear(work_a);
    query_at(.w = work_a, .general = EMBED_TRUE, .v1 = EMBED_TRUE);
    tick_at(work_a, OLDER_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version);
}

// RFC 2236 sec 3 resets a timer only "if the requested Max Response Time is less than the remaining
// value of the running timer". A timer past its deadline that no tick has fired yet has no time left,
// so a Query keeps it.
void test_a_passed_igmpv2_timer_is_kept_by_a_later_query(void)
{
    clear_v2(work_a);
    join_ok(work_a, GROUP_A, 0u, 0u, 0u);
    const embed_u32 deadline = deadline_of(work_a, GROUP_A, 0u);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_1S, .now_ms = 20000u, .rand = 7u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(deadline, deadline_of(work_a, GROUP_A, 0u));
}

// --- write ---------------------------------------------------------------------

// A write with no Report owed, no buffer, or a buffer short of the header or of the Report is ERR, and
// nothing changes, so a retry with room writes the same Report.
void test_a_write_without_room_is_refused_and_the_retry_writes_it(void)
{
    const embed_u32 both[2] = {SRC_1, SRC_2};
    embed_u8 out[64];
    Igmp.clear(work_a);
    write_into(work_a, out, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);

    listen_at(work_a, GROUP_A, 0u, IDEMIP_IGMP_INCLUDE, both, 2u);
    write_into(work_a, EMBED_NULL, EMBED_SIZEOF(out));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, 7u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, 23u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, 24u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    check_record(out + 8, IDEMIP_IGMP_ALLOW, 2u, GROUP_A);

    // A group response the buffer is short of waits the same way.
    tick_at(work_a, 50000u);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = 0u, .now_ms = 60000u, .v3 = EMBED_TRUE);
    tick_at(work_a, 60000u);
    write_into(work_a, out, 16u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status);
    write_into(work_a, out, 24u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    check_record(out + 8, IDEMIP_IGMP_IS_IN, 2u, GROUP_A);
}

// --- source-specific multicast ---------------------------------------------------

#define SSM_GROUP 0xE8010203u // 232.1.2.3, in the 232/8 of RFC 4607 sec 1

// RFC 4604 sec 2.1: a host that gets "a non-source-specific request to receive multicast traffic sent to an SSM
// destination address" gives the application an error. RFC 9776 sec 4.2.13 has no MODE_IS_EXCLUDE and no
// CHANGE_TO_EXCLUDE_MODE for such a group, and a refused EXCLUDE sends none. The groups on each side of 232/8 are not
// in the range.
//
// RFC 9776 sec 4.2.13: "An SSM-aware host SHOULD NOT send a MODE_IS_EXCLUDE record type for multicast addresses that
// fall within the SSM address range"
// RFC 9776 sec 4.2.13: "An SSM-aware host SHOULD NOT send a CHANGE_TO_EXCLUDE_MODE record type for multicast addresses
// that fall within the SSM address range."
// RFC 4604 sec 2: "The GMP module on a host or router SHOULD have a configuration option to set the SSM address
// range(s)." RFC 4604 sec 2: "If this configuration option exists, it MUST default to the IANA-allocated SSM range."
// RFC 4604 sec 2: "The mechanism for setting this configuration option MUST at least allow for manual configuration."
// RFC 4604 sec 2.1: "it SHOULD return an error to the application"
// RFC 4604 sec 2.2.2: "An SSM-aware host SHOULD NOT send any of the following record types for an SSM address."
void test_rfc4604_a_listen_with_no_source_is_refused_in_the_ssm_range(void)
{
    static const embed_u32 in_range[] = {0xE8000001u, SSM_GROUP, 0xE8FFFFFFu};
    static const embed_u32 outside[] = {0xE7FFFFFFu, 0xE9000000u};
    static const embed_u32 sources[] = {SRC_1};
    const IdemIpStatus want = IDEMIP_ENABLE_SSM ? IDEMIP_ERR : IDEMIP_OK;
    for (embed_word i = 0u; i < EMBED_SIZEOF(in_range) / EMBED_SIZEOF(in_range[0]); i++)
    {
        Igmp.clear(work_a);
        join_at(work_a, in_range[i], 0u, 0u, 1u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, IDEMIP_IGMP_IO(work_a)->status, "a join with no source");
        TEST_ASSERT_EQUAL_INT(!IDEMIP_ENABLE_SSM, IDEMIP_IGMP_IO(work_a)->owe.v3);
        Igmp.clear(work_a);
        listen_at(work_a, in_range[i], 0u, IDEMIP_IGMP_EXCLUDE, EMBED_NULL, 0u);
        TEST_ASSERT_EQUAL_INT_MESSAGE(want, IDEMIP_IGMP_IO(work_a)->status, "a listen in EXCLUDE mode");
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(outside) / EMBED_SIZEOF(outside[0]); i++)
    {
        Igmp.clear(work_a);
        join_ok(work_a, outside[i], 0u, 0u, 1u);
    }

    // A refused request leaves the record of the channel as it was.
    Igmp.clear(work_a);
    listen_at(work_a, SSM_GROUP, 0u, IDEMIP_IGMP_INCLUDE, sources, 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    join_at(work_a, SSM_GROUP, 0u, 0u, 1u);
    TEST_ASSERT_EQUAL_INT(want, IDEMIP_IGMP_IO(work_a)->status);
    find_from(work_a, SSM_GROUP, 0u, SRC_1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    find_from(work_a, SSM_GROUP, 0u, SRC_2);
    TEST_ASSERT_EQUAL_INT(want, IDEMIP_IGMP_IO(work_a)->status);
}

// RFC 9776 sec 7.2.1: "An SSM-aware host that receives an IGMPv1 Query, an IGMPv2 General Query, or an IGMPv2 Group
// Specific Query for a multicast address in the SSM address range SHOULD log an error."
// RFC 4604 sec 2.2.3: "A host SHOULD log an error if it receives an IGMPv1, IGMPv2, or MLDv1 query for an SSM address"
// RFC 4604 sec 2.2.5: "A host SHOULD log an error in this case"
void test_rfc9776_an_older_query_is_reported_for_the_log(void)
{
    const embed_bool on = (embed_bool)IDEMIP_ENABLE_SSM;
    Igmp.clear(work_a);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .v3 = EMBED_TRUE);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->ssm_older);
    query_at(.w = work_a, .group = SSM_GROUP, .max_resp_ms = MAXRESP_1S, .v3 = EMBED_TRUE);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->ssm_older);
    query_at(.w = work_a, .group = GROUP_A, .max_resp_ms = MAXRESP_1S);
    TEST_ASSERT_FALSE(IDEMIP_IGMP_IO(work_a)->ssm_older);

    query_at(.w = work_a, .group = SSM_GROUP, .max_resp_ms = MAXRESP_1S);
    TEST_ASSERT_EQUAL_INT_MESSAGE(on, IDEMIP_IGMP_IO(work_a)->ssm_older, "an IGMPv2 Query for the group");
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version);
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S);
    TEST_ASSERT_EQUAL_INT_MESSAGE(on, IDEMIP_IGMP_IO(work_a)->ssm_older, "an IGMPv2 General Query");
    query_at(.w = work_a, .general = EMBED_TRUE, .v1 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(on, IDEMIP_IGMP_IO(work_a)->ssm_older, "an IGMPv1 Query");
    tick_at(work_a, 0u);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_IGMP_IO(work_a)->ssm_older, "the next call kept it");
}

// RFC 9776 sec 7.2.1: "It is RECOMMENDED that implementations provide a configuration option to disable use of the Host
// Compatibility Mode". The older General Query then takes the IGMPv3 rules, and the response keeps the source. A clear
// keeps the option.
void test_rfc9776_the_host_compatibility_mode_can_be_disabled(void)
{
    static const embed_u32 sources[] = {SRC_1};
    embed_u8 out[64];
    IDEMIP_IGMP_IO(work_a)->compat_off = EMBED_TRUE;
    Igmp.clear(work_a);
    listen_at(work_a, SSM_GROUP, 0u, IDEMIP_IGMP_INCLUDE, sources, 1u);
    for (embed_u32 now_ms = 0u; now_ms < 50000u; now_ms += 10000u)
    {
        tick_at(work_a, now_ms);
    }
    for (int v1 = 0; v1 < 2; v1++)
    {
        const embed_u32 now_ms = 60000u + ((embed_u32)v1 * 60000u);
        query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = v1 ? 0u : MAXRESP_10S, .now_ms = now_ms,
                 .rand = 0x1234567u, .v1 = (embed_bool)v1);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
#if IDEMIP_ENABLE_SSM
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_IGMP_V3, IDEMIP_IGMP_IO(work_a)->view.version, "the mode changed");
        TEST_ASSERT_TRUE(IDEMIP_IGMP_IO(work_a)->ssm_older);
        tick_at(work_a, now_ms + MAXRESP_10S);
        TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "no IGMPv3 response");
        write_into(work_a, out, EMBED_SIZEOF(out));
        check_report(out, IDEMIP_IGMP_IO(work_a)->out_len, 1u);
        check_record(out + 8, IDEMIP_IGMP_IS_IN, 1u, SSM_GROUP);
#else
        (void)out;
        TEST_ASSERT_EQUAL_INT(v1 ? IDEMIP_IGMP_V1 : IDEMIP_IGMP_V2, IDEMIP_IGMP_IO(work_a)->view.version);
#endif
    }
}

// RFC 9776 sec 7.2.2: "SSM-aware hosts MUST NOT allow its IGMPv3 Membership Record to be suppressed." RFC 4604
// sec 2.2.1 gives the reason: an attacker could deny the channel to the other hosts of the link. RFC 4604 sec 2.2.5 has
// the host answer the older Query for the group.
//
// RFC 4604 sec 2.2.1: "An SSM-aware host, however, MUST NOT allow its report to be suppressed in this situation"
void test_rfc4604_an_older_report_does_not_suppress_the_record_of_a_channel(void)
{
    static const embed_u32 sources[] = {SRC_1};
    embed_u8 out[64];
    Igmp.clear(work_a);
    listen_at(work_a, SSM_GROUP, 0u, IDEMIP_IGMP_INCLUDE, sources, 1u);
    for (embed_u32 now_ms = 0u; now_ms < 50000u; now_ms += 10000u)
    {
        tick_at(work_a, now_ms);
    }
    query_at(.w = work_a, .group = SSM_GROUP, .max_resp_ms = MAXRESP_1S, .now_ms = 60000u, .rand = 5u);
    report_at(work_a, SSM_GROUP, 0u);
    tick_at(work_a, 60000u + MAXRESP_1S);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_IGMP_IO(work_a)->owe.v3, "the older Report suppressed the record");
    write_into(work_a, out, EMBED_SIZEOF(out));
    check_record(out + 8, IDEMIP_IGMP_IS_IN, 1u, SSM_GROUP);
    // In IGMPv2 mode, RFC 2236 sec 3 has the same Report stop the timer.
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 70000u, .rand = 5u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_DELAYING_MEMBER, state_of(work_a, SSM_GROUP, 0u));
    report_at(work_a, SSM_GROUP, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_IGMP_IDLE_MEMBER, state_of(work_a, SSM_GROUP, 0u));
}

// --- the IGMPv3 Query fields ---------------------------------------------------

// RFC 9776 sec 4.1.1: "If Max Resp Code < 128, Max Response Time = Max Resp Code", and above it "(mant | 0x10) <<
// (exp + 3)", in tenths. sec 4.1.7 reads QQIC the same way in seconds. sec 4.1.6 keeps the QRV in the
// low three bits.
void test_the_query_fields_decode_as_sec_4_1_prints(void)
{
    embed_u8 m[16] = {0x11u, 100u, 0u, 0u, 0u, 0u, 0u, 0u, 0xFAu, 125u, 0x00u, 0x01u, 10u, 0u, 0u, 1u};
    TEST_ASSERT_EQUAL_UINT32(10000u, IgmpMsg.max_resp_ms(m));
    TEST_ASSERT_EQUAL_UINT8(2u, IgmpMsg.qrv(m));
    TEST_ASSERT_EQUAL_UINT32(125u, IgmpMsg.qqi_s(m));
    TEST_ASSERT_EQUAL_UINT16(1u, IgmpMsg.nsrc(m));
    TEST_ASSERT_EQUAL_PTR(m + 12, IgmpMsg.sources(m));

    m[IDEMIP_IGMP_OFF_MAX_RESP] = 0xFFu;
    m[IDEMIP_IGMP_OFF_QQIC] = 0x80u;
    TEST_ASSERT_EQUAL_UINT32(MAXRESP_V3_WIDEST, IgmpMsg.max_resp_ms(m));
    TEST_ASSERT_EQUAL_UINT32(0x10u << 3, IgmpMsg.qqi_s(m));
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    IDEMIP_IGMP_IO(work_a)->tick_args.now_ms = now_ms;
    Igmp.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IGMP_IO(work_a)->status);
    return IDEMIP_IGMP_IO(work_a)->until_ms;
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
            tick_at(work_a, now_ms + until - 1u);
            TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired,
                                            "a timer was due before the wait ended");
            now_ms += until;
        }
        tick_at(work_a, now_ms);
        TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_IGMP_IO(work_a)->expired, "the wait ended and no timer was due");
        fired++;
        until = wait_at(now_ms);
    }
    return fired;
}

// The timers of RFC 9776 sec 5.1, sec 5.2 and sec 7.2.1, and the delay of RFC 2236 sec 3: the wait names each one.
void test_the_wait_reaches_each_timer(void)
{
    Igmp.wait(EMBED_NULL);
    Igmp.wait(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_IGMP_IO(work_a)->status, "no clear ran");
    Igmp.clear(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, wait_at(1000u));
    // The State-Change Report goes again (sec 5.1).
    join_ok(work_a, GROUP_B, 0u, 1000u, 0x1234567u);
    TEST_ASSERT_NOT_EQUAL_UINT(0u, from_wait_to_wait(1000u));
    // A General Query has the interface timer, and a query for the group has the one of the group (sec 5.2).
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 100000u, .rand = 0x1234567u,
             .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(1u, from_wait_to_wait(100000u));
    query_at(.w = work_a, .group = GROUP_B, .max_resp_ms = MAXRESP_10S, .now_ms = 200000u, .rand = 0x1234567u,
             .v3 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(1u, from_wait_to_wait(200000u));
    // A query of an older version has the delay of the group and then the end of its mode (sec 7.2.1).
    query_at(.w = work_a, .general = EMBED_TRUE, .max_resp_ms = MAXRESP_10S, .now_ms = 300000u, .rand = 0x1234567u);
    TEST_ASSERT_EQUAL_UINT(2u, from_wait_to_wait(300000u));
    query_at(.w = work_a, .general = EMBED_TRUE, .now_ms = 1000000u, .rand = 0x1234567u, .v1 = EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT(2u, from_wait_to_wait(1000000u));
}
