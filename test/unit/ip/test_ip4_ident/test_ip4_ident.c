// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 6864 states what a source of non-atomic datagrams owes, and this suite asserts it:
//
//   sec 4.3: "Sources emitting non-atomic datagrams MUST NOT repeat IPv4 ID values within one MDL for
//   a given source address/destination address/protocol tuple."
//   sec 5.2: "Sources of non-atomic IPv4 datagrams MUST rate-limit their output to comply with the ID
//   uniqueness requirements."
//
// Plus the things every unit's suite checks: the borrow is the caller's, every entry refuses a null
// borrow, and two borrows share not one byte.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_ident.h"
#include "src/permute.h"

#include "support/borrows.h"
#include <unity.h>

// --- the borrow, the caller's ------------------------------------------------

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_IP4_IDENT_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_IP4_IDENT_BORROW + 16))
static embed_u8 *work_b;

#define MDL ((embed_u32)IDEMIP_IP4_IDENT_MDL_MS)
#define BLOCK ((embed_u32)IDEMIP_IP4_IDENT_BLOCK_VALUES)
#define BLOCK_OF(value_) ((embed_u16)((embed_u32)(value_) / BLOCK))

#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
static const embed_u8 g_key[IDEMIP_PERMUTE_KEY_BYTES] = {0x40u, 0x41u, 0x42u, 0x43u, 0x44u, 0x45u, 0x46u, 0x47u,
                                                         0x48u, 0x49u, 0x4Au, 0x4Bu, 0x4Cu, 0x4Du, 0x4Eu, 0x4Fu};
#endif

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_IP4_IDENT_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_IP4_IDENT_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_IP4_IDENT_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_IP4_IDENT_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_ip4_ident);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_ip4_ident);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// A counter that starts at @p start.
static void start_at(embed_u8 *w, embed_u16 start)
{
#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
    IDEMIP_IP4_IDENT_IO(w)->key = g_key;
#endif
    IDEMIP_IP4_IDENT_IO(w)->start = start;
    Ip4Ident.clear(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_IP4_IDENT_IO(w)->status);
}

// One take at @p now. The status is the return, and the value goes to @p id.
static IdemIpStatus take(embed_u8 *w, embed_u32 now, embed_u16 *id)
{
    IDEMIP_IP4_IDENT_IO(w)->now_ms = now;
    Ip4Ident.take(w);
    *id = IDEMIP_IP4_IDENT_IO(w)->id;
    return IDEMIP_IP4_IDENT_IO(w)->status;
}

// The passes in which each value went last, so one pass that gives a value twice shows it.
static embed_u8 g_seen[65536u / 8u];

// @p count takes at @p now, each OK, for the counter from @p first on. Each value is in the block of its count, and no
// value goes twice in the run. Without the permutation the value is the count.
static void take_run(embed_u8 *w, embed_u32 now, embed_u32 count, embed_u16 first)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_seen, .val = 0, .bytes = EMBED_SIZEOF(g_seen));
    for (embed_u32 i = 0u; i < count; i++)
    {
        embed_u16 id = 0u;
        const embed_u16 counter = (embed_u16)(first + i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(w, now, &id));
        TEST_ASSERT_EQUAL_UINT16(BLOCK_OF(counter), BLOCK_OF(id));
        const embed_u8 bit = (embed_u8)(1u << (id & 7u));
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, g_seen[id >> 3] & bit, "a value went twice");
        g_seen[id >> 3] = (embed_u8)(g_seen[id >> 3] | bit);
#if !IDEMIP_ENABLE_IP4_IDENT_PERMUTE
        TEST_ASSERT_EQUAL_UINT16(counter, id);
#endif
    }
}

// --- the borrow --------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    Ip4Ident.clear(EMBED_NULL);
    Ip4Ident.take(EMBED_NULL);
    TEST_PASS();
}

// A borrow that clear never marked gives no value: a counter it never started could repeat one.
void test_take_refuses_a_borrow_that_clear_never_marked(void)
{
    embed_u16 id = 0xFFFFu;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, take(work_a, 0u, &id));
    TEST_ASSERT_EQUAL_UINT16(0u, id);
}

// Two counters are two borrows, and a take on one leaves the other where it was.
void test_two_borrows_share_no_counter(void)
{
    start_at(work_a, 10u);
    start_at(work_b, 500u);
    take_run(work_a, 0u, 3u, 10u);
    take_run(work_b, 0u, 1u, 500u);
    take_run(work_a, 0u, 1u, 13u);
}

// --- RFC 6864 sec 4.3 --------------------------------------------------------

// The counter goes in order from its start, and wraps from 65535 to 0. A first pass that
// starts on a block boundary waits on no block, so every one of the 65536 values goes at one
// millisecond.
void test_the_first_pass_gives_every_value_once_in_order(void)
{
    start_at(work_a, (embed_u16)(65536u - BLOCK));
    take_run(work_a, 1000u, BLOCK, (embed_u16)(65536u - BLOCK));
    take_run(work_a, 1000u, 65536u - BLOCK, 0u);
}

// sec 4.3 and sec 5.2: a value comes back no earlier than one MDL after it went. Until then the take
// is BUSY and the counter stays, so the take that the rate limit held back gives that value later.
//
// RFC 791 sec 2.3: "The originating protocol module of an internet datagram sets the identification field to a value
// that must be unique for that source-destination pair and protocol for the time the datagram will be active in the
// internet system."
//
// RFC 791 sec 3.2: "the sender must choose the Identifier to be unique for this source, destination pair and
// protocol for the time the datagram (or any fragment of it) could be alive in the internet"
// RFC 6864 sec 5.2: "Sources of non-atomic IPv4 datagrams MUST rate-limit their output to comply with the ID uniqueness
// requirements."
void test_a_value_comes_back_only_one_mdl_after_it_went(void)
{
    start_at(work_a, 0u);
    take_run(work_a, 1000u, 65536u, 0u);

    embed_u16 id = 0xFFFFu;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, take(work_a, 1000u, &id));
    TEST_ASSERT_EQUAL_UINT16(0u, id);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, take(work_a, 1000u + MDL - 1u, &id), "value 0 came back inside one MDL");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 1000u + MDL, &id));
    TEST_ASSERT_EQUAL_UINT16(0u, BLOCK_OF(id));
    take_run(work_a, 1000u + MDL, BLOCK - 1u, 1u);
}

// The first value of a block waits on the last value of that block, so a block that went later
// comes back later. The values inside a block wait on nothing.
void test_each_block_waits_on_its_own_last_value(void)
{
    start_at(work_a, 0u);
    take_run(work_a, 1000u, BLOCK, 0u);
    take_run(work_a, 6000u, 65536u - BLOCK, (embed_u16)BLOCK);

    take_run(work_a, 1000u + MDL, BLOCK, 0u);
    embed_u16 id = 0u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, take(work_a, 1000u + MDL, &id),
                                  "the second block came back one MDL after the first block went");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, take(work_a, 6000u + MDL - 1u, &id));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 6000u + MDL, &id));
    TEST_ASSERT_EQUAL_UINT16(1u, BLOCK_OF(id));
}

// A start inside a block leaves the values below it unused in the first pass. The block waits as a
// whole, so the counter reaches those values only one MDL after the block went.
void test_a_block_that_the_first_pass_began_inside_waits_as_a_whole(void)
{
    start_at(work_a, 100u);
    take_run(work_a, 1000u, 65536u - 100u, 100u);
    embed_u16 id = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, take(work_a, 1001u, &id));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 1000u + MDL, &id));
    TEST_ASSERT_EQUAL_UINT16(0u, BLOCK_OF(id));
}

// The age of a block is the 32-bit difference of two readings, so a clock that wraps past zero still
// reads the age right.
void test_the_age_of_a_block_holds_across_a_clock_wrap(void)
{
    const embed_u32 went = 0xFFFFF000u;
    start_at(work_a, 0u);
    take_run(work_a, went, 65536u, 0u);
    embed_u16 id = 0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, take(work_a, went + MDL - 1u, &id));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, went + MDL, &id));
    TEST_ASSERT_EQUAL_UINT16(0u, BLOCK_OF(id));
}

// A clear starts the counter again at its start, and no block waits.
void test_clear_starts_again_and_forgets_every_block(void)
{
    start_at(work_a, 0u);
    take_run(work_a, 1000u, 65536u, 0u);
    start_at(work_a, 0u);
    take_run(work_a, 1001u, 1u, 0u);
}

#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
// Without a key the values are predictable, so clear refuses, and no take runs.
void test_clear_needs_a_key(void)
{
    embed_u16 id = 1u;
    start_at(work_a, 0u);
    IDEMIP_IP4_IDENT_IO(work_a)->key = EMBED_NULL;
    Ip4Ident.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_IP4_IDENT_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, take(work_a, 0u, &id));
    TEST_ASSERT_EQUAL_UINT16(0u, id);
}

// The values against the independent model of permute.c that test_permute uses: two of the first block, the first of
// the second block, and the first of the second pass.
void test_the_values_match_the_independent_model(void)
{
#if IDEMIP_IP4_IDENT_BLOCK_SHIFT != 4u
    TEST_IGNORE_MESSAGE("the values are those of IDEMIP_IP4_IDENT_BLOCK_SHIFT at 4");
#else
    embed_u16 id = 0u;
    start_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 0u, &id));
    TEST_ASSERT_EQUAL_HEX16(0x0A17u, id);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 0u, &id));
    TEST_ASSERT_EQUAL_HEX16(0x0E7Au, id);
    start_at(work_a, 0x1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 0u, &id));
    TEST_ASSERT_EQUAL_HEX16(0x1D5Fu, id);
    start_at(work_a, 0xFFFFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 0u, &id));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 0u, &id));
    TEST_ASSERT_EQUAL_HEX16(0x0DF7u, id);
#endif
}

// RFC 9416 sec 4: a node that samples a value must not have the next one from it. The step from one value to the next
// is one at most by chance.
void test_the_next_value_does_not_follow_from_the_last(void)
{
    embed_u16 last = 0u;
    embed_u16 id = 0u;
    embed_u32 steps = 0u;
    start_at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 0u, &last));
    for (embed_u32 i = 0u; i < 1000u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, take(work_a, 0u, &id));
        steps += ((embed_u16)(id - last) == 1u) ? 1u : 0u;
        last = id;
    }
    TEST_ASSERT_LESS_THAN_UINT32(8u, steps);
}
#endif
