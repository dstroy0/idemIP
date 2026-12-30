// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for nd6, modeled on test_phy. It tests the CONTRACT and nothing else:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the interface, so two interfaces share not one byte
//   4. a canary past IDEMIP_ND6_BORROW is intact after every case
//   5. the published offset map is ordered, aligned, and does not overlap
//   6. clear zeroes the regions, and a borrow no one cleared is refused
//
// No case here asserts what an entry reports once its RFC 4861 logic exists, so none of them has to
// be inverted when it does.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/nd/nd6.h"

#include "src/common_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/icmp/icmpv6.h"         // the Redirect type
#include "src/icmp/icmpv6_defines.h" // the Redirect field map
#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because RFC 4861 sec 5.1 keeps this state "for each
// interface". A canary follows each so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_ND6_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_ND6_BORROW + 16))
static embed_u8 *work_b;

// The span clear owns: the context and the six tables.
#define STATE_OFF ((embed_word)IDEMIP_ND6_OFF_CTX)
#define TABLE_OFF ((embed_word)IDEMIP_ND6_OFF_NEIGHBORS)
#define STATE_END ((embed_word)IDEMIP_ND6_OFF_END)

static const embed_u8 g_addr_a[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_addr_b[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
static const embed_u8 g_lladdr[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const embed_u8 g_lladdr_2[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_ND6_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_ND6_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_ND6_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_ND6_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_nd6);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_nd6);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// Every entry, in namespace order, so a new one added to Nd6Ns is added here too.
static void call_every_entry(embed_u8 *w)
{
    Nd6.clear(w);
    Nd6Cache.neighbor_find(w);
    Nd6Cache.neighbor_set(w);
    Nd6Cache.neighbor_confirm(w);
    Nd6Cache.neighbor_used(w);
    Nd6Cache.neighbor_remove(w);
    Nd6Cache.dest_find(w);
    Nd6Cache.dest_set(w);
    Nd6.redirect(w);
    Nd6.prefix_set(w);
    Nd6.prefix_on_link(w);
    Nd6.router_set(w);
    Nd6.route_set(w);
    Nd6.router_any(w);
    Nd6.router_select(w);
    Nd6.router_prefix_set(w);
    Nd6.router_prefix_find(w);
    Nd6.known_prefix(w);
    Nd6Cache.pending_push(w);
    Nd6Cache.pending_pop(w);
    Nd6.params_set(w);
    Nd6.params_get(w);
    Nd6.solicit_start(w);
    Nd6.tick(w);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The borrow IS the interface, and the operand block is in it, so two interfaces share no byte at
// all. This is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    Nd6.clear(work_a);
    Nd6.clear(work_b);

    IDEMIP_ND6_IO(work_a)->neighbor_args.addr = g_addr_a;
    IDEMIP_ND6_IO(work_a)->neighbor_args.lladdr = g_lladdr;
    IDEMIP_ND6_IO(work_a)->neighbor_args.state = IDEMIP_ND6_STALE;
    IDEMIP_ND6_IO(work_b)->neighbor_args.addr = g_addr_b;
    IDEMIP_ND6_IO(work_b)->neighbor_args.lladdr = EMBED_NULL;
    IDEMIP_ND6_IO(work_b)->neighbor_args.state = IDEMIP_ND6_INCOMPLETE;

    TEST_ASSERT_EQUAL_PTR(g_addr_a, IDEMIP_ND6_IO(work_a)->neighbor_args.addr);
    TEST_ASSERT_EQUAL_PTR(g_lladdr, IDEMIP_ND6_IO(work_a)->neighbor_args.lladdr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, IDEMIP_ND6_IO(work_a)->neighbor_args.state);
    TEST_ASSERT_EQUAL_PTR(g_addr_b, IDEMIP_ND6_IO(work_b)->neighbor_args.addr);
    TEST_ASSERT_NULL(IDEMIP_ND6_IO(work_b)->neighbor_args.lladdr);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, IDEMIP_ND6_IO(work_b)->neighbor_args.state);
}

// A call on one borrow reaches no byte of another, clear included, which is the widest-reaching entry
// this module has.
void test_clear_on_one_borrow_leaves_the_other_untouched(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + STATE_OFF, .val = 0xC3, .bytes = STATE_END - STATE_OFF);
    IDEMIP_ND6_IO(work_b)->pending_args.desc = 0x7777u;

    Nd6.clear(work_a);

    for (embed_word i = STATE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[i], "clear on one borrow wrote into another");
    }
    TEST_ASSERT_EQUAL_HEX16(0x7777u, IDEMIP_ND6_IO(work_b)->pending_args.desc);
}

// --- the published map -------------------------------------------------------

// The map is public so a reader can place every region from the header alone. Each of the six
// tables starts where the one before it ends, so nothing overlaps and nothing is unreachable.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_IO);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_ND6_OFF_CTX >= EMBED_SIZEOF(Nd6Io),
                             "the context starts inside the operand block");
    TEST_ASSERT_TRUE_MESSAGE(TABLE_OFF >= (embed_word)IDEMIP_ND6_OFF_CTX,
                             "the neighbor cache starts before the context");
    TEST_ASSERT_EQUAL_UINT(TABLE_OFF + ((embed_word)IDEMIP_ND6_NUM_NEIGHBORS << IDEMIP_ND6_NEIGHBOR_ENTRY_SHIFT),
                           (embed_word)IDEMIP_ND6_OFF_DESTINATIONS);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ND6_OFF_DESTINATIONS +
                               ((embed_word)IDEMIP_ND6_NUM_DESTINATIONS << IDEMIP_ND6_DESTINATION_ENTRY_SHIFT),
                           (embed_word)IDEMIP_ND6_OFF_PREFIXES);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ND6_OFF_PREFIXES +
                               ((embed_word)IDEMIP_ND6_NUM_PREFIXES << IDEMIP_ND6_PREFIX_ENTRY_SHIFT),
                           (embed_word)IDEMIP_ND6_OFF_ROUTERS);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ND6_OFF_ROUTERS +
                               ((embed_word)IDEMIP_ND6_NUM_ROUTERS << IDEMIP_ND6_ROUTER_ENTRY_SHIFT),
                           (embed_word)IDEMIP_ND6_OFF_ROUTES);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ND6_OFF_ROUTES +
                               ((embed_word)IDEMIP_ND6_NUM_ROUTES << IDEMIP_ND6_ROUTE_ENTRY_SHIFT),
                           (embed_word)IDEMIP_ND6_OFF_PENDING);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ND6_OFF_PENDING +
                               ((embed_word)IDEMIP_ND6_PENDING << IDEMIP_ND6_PENDING_ENTRY_SHIFT),
                           (embed_word)IDEMIP_ND6_OFF_ROUTER_PREFIXES);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_ND6_OFF_ROUTER_PREFIXES +
                               ((embed_word)IDEMIP_ND6_ROUTER_PREFIX_SLOTS << IDEMIP_ND6_ROUTER_PREFIX_ENTRY_SHIFT),
                           STATE_END);
    TEST_ASSERT_TRUE_MESSAGE(STATE_END <= (embed_word)IDEMIP_ND6_BORROW, "the map runs past IDEMIP_ND6_BORROW");
}

// Every table starts at the end of the region before it, so a misaligned offset would misalign the
// whole table behind it.
void test_every_published_offset_is_aligned(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_CTX & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, TABLE_OFF & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_DESTINATIONS & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_PREFIXES & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_ROUTERS & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_ROUTES & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_PENDING & (IDEMIP_ALIGN - 1u));
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_ND6_OFF_ROUTER_PREFIXES & (IDEMIP_ALIGN - 1u));
}

// The operand block is reached at its published offset and nowhere else.
void test_the_io_macro_reaches_the_operand_block(void)
{
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_ND6_OFF_IO, (embed_u8 *)IDEMIP_ND6_IO(work_a));
    TEST_ASSERT_EQUAL_PTR(work_b + IDEMIP_ND6_OFF_IO, (embed_u8 *)IDEMIP_ND6_IO(work_b));
}

// --- clear -------------------------------------------------------------------

void test_clear_reports_ok(void)
{
    Nd6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
}

// The six tables come out of clear zeroed whatever was in them, so no stale neighbor, destination,
// prefix, router, route or queued frame survives into the next use of the borrow.
void test_clear_zeroes_the_tables(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_ND6_BORROW);
    Nd6.clear(work_a);
    for (embed_word i = TABLE_OFF; i < STATE_END; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, work_a[i], "clear left a table byte set");
    }
}

// The context comes out zeroed too, apart from the one octet nd6.h says clear leaves as the mark that
// these bytes were cleared. The RFC 4862 sec 5.4 state dad.c and slaac.c keep in this region is
// zeroed with it.
void test_clear_zeroes_the_context_apart_from_the_cleared_mark(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_ND6_BORROW);
    Nd6.clear(work_a);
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
    Nd6.clear(work_a);
    IDEMIP_ND6_IO(work_a)->neighbor_args.addr = g_addr_a;
    IDEMIP_ND6_IO(work_a)->prefix_args.prefix_len = 64u;
    Nd6.clear(work_a);
    TEST_ASSERT_EQUAL_PTR(g_addr_a, IDEMIP_ND6_IO(work_a)->neighbor_args.addr);
    TEST_ASSERT_EQUAL_UINT8(64u, IDEMIP_ND6_IO(work_a)->prefix_args.prefix_len);
}

// An entry is a function of its borrow alone, so clearing twice leaves the same bytes as clearing
// once.
void test_clear_is_idempotent(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0xFF, .bytes = IDEMIP_ND6_BORROW);
    Nd6.clear(work_a);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = work_b, .src = work_a, .bytes = IDEMIP_ND6_BORROW);
    Nd6.clear(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(work_b + STATE_OFF, work_a + STATE_OFF, STATE_END - STATE_OFF);
}

// A borrow no one cleared is not this module's, so every entry that reads the tables refuses it
// rather than reading whatever the caller's memory held.
void test_an_uncleared_borrow_is_refused(void)
{
    IDEMIP_ND6_IO(work_a)->neighbor_args.addr = g_addr_a;
    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_addr_a;
    IDEMIP_ND6_IO(work_a)->prefix_args.prefix = g_addr_a;
    IDEMIP_ND6_IO(work_a)->router_args.addr = g_addr_a;

    IDEMIP_ND6_IO(work_a)->status = IDEMIP_OK;
    Nd6.router_any(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.neighbor_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.neighbor_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.neighbor_confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.neighbor_used(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.redirect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.prefix_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.prefix_on_link(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.router_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    IDEMIP_ND6_IO(work_a)->status = IDEMIP_OK;
    Nd6.router_probed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.pending_push(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6Cache.pending_pop(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.solicit_start(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
}

// Clearing one borrow does not make another one cleared: the mark is in the borrow, not in the
// module.
void test_clearing_one_borrow_does_not_ready_the_other(void)
{
    Nd6.clear(work_a);
    Nd6.tick(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_b)->status);
}

// --- the contract's own constants --------------------------------------------

// Every index a result member carries is one octet, so no table may be as wide as the value that
// means "none of them".
void test_none_is_outside_every_table(void)
{
    TEST_ASSERT_TRUE(IDEMIP_ND6_NUM_NEIGHBORS < IDEMIP_ND6_NONE);
    TEST_ASSERT_TRUE(IDEMIP_ND6_NUM_DESTINATIONS < IDEMIP_ND6_NONE);
    TEST_ASSERT_TRUE(IDEMIP_ND6_NUM_PREFIXES < IDEMIP_ND6_NONE);
    TEST_ASSERT_TRUE(IDEMIP_ND6_NUM_ROUTERS < IDEMIP_ND6_NONE);
    TEST_ASSERT_TRUE(IDEMIP_ND6_PENDING < IDEMIP_ND6_NONE);
}

// RFC 4861 sec 5.1 names five reachability states and sec 7.3.2 defines each. They are distinct, and
// they fit one octet so a cache entry can hold one.
void test_the_five_reachability_states_are_distinct_and_one_octet(void)
{
    TEST_ASSERT_EQUAL_INT(0, IDEMIP_ND6_INCOMPLETE);
    TEST_ASSERT_EQUAL_INT(1, IDEMIP_ND6_REACHABLE);
    TEST_ASSERT_EQUAL_INT(2, IDEMIP_ND6_STALE);
    TEST_ASSERT_EQUAL_INT(3, IDEMIP_ND6_DELAY);
    TEST_ASSERT_EQUAL_INT(4, IDEMIP_ND6_PROBE);
    TEST_ASSERT_EQUAL_UINT(1u, EMBED_SIZEOF(IdemIpNd6State));
}

// RFC 4861 sec 4.6.2: a Valid Lifetime "of all one bits (0xffffffff) represents infinity".
void test_the_infinite_lifetime_is_all_one_bits(void)
{
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFFu, IDEMIP_ND6_LIFETIME_INFINITE);
}

// RFC 4861 sec 6.3.2 draws ReachableTime between MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times
// BaseReachableTime. sec 10 prints those as .5 and 1.5, which are a shift and an add.
void test_the_random_factors_are_shifts_of_base_reachable_time(void)
{
    TEST_ASSERT_EQUAL_UINT32(15000u, IDEMIP_ND6_MIN_RANDOM(IDEMIP_ND6_REACHABLE_TIME_MS));
    TEST_ASSERT_EQUAL_UINT32(45000u, IDEMIP_ND6_MAX_RANDOM(IDEMIP_ND6_REACHABLE_TIME_MS));
}

// =============================================================================
// The behavior cases.
//
// RFC 4861 prints message and option layouts but no worked example of a Neighbor Cache transition, a
// prefix list, or a router list, so nothing below is a byte vector out of a figure. Each case asserts
// a property the text states, quoted at the case, and the constants come from sec 10 read in full.
// =============================================================================

// RFC 3849 reserves 2001:DB8::/32 for documentation, so the prefixes and destinations below are drawn
// from it. The two prefix lengths differ so a longest prefix match has something to choose between.
static const embed_u8 g_pfx32[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
static const embed_u8 g_pfx64[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0};
static const embed_u8 g_in64[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x05};
static const embed_u8 g_in32[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0x05};
static const embed_u8 g_off[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05};
static const embed_u8 g_mcast[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 g_lladdr2[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
static embed_u8 g_scratch_addr[IDEMIP_IP6_ADDR_LEN];

#define T EMBED_TRUE
#define F EMBED_FALSE

static void at(embed_u8 *w, embed_u32 tick_ms)
{
    IDEMIP_ND6_IO(w)->tick_args.now_ms = tick_ms;
}

static embed_u8 nb_set(embed_u8 *w, const embed_u8 *addr, const embed_u8 *ll, IdemIpNd6State st, embed_bool router,
                       embed_bool solicited, embed_bool override)
{
    Nd6Io *io = IDEMIP_ND6_IO(w);
    io->neighbor_args.addr = addr;
    io->neighbor_args.lladdr = ll;
    io->neighbor_args.state = st;
    io->neighbor_args.is_router = router;
    io->neighbor_args.solicited = solicited;
    io->neighbor_args.override = override;
    Nd6Cache.neighbor_set(w);
    return io->neighbor;
}

static IdemIpStatus nb_find(embed_u8 *w, const embed_u8 *addr)
{
    IDEMIP_ND6_IO(w)->neighbor_args.addr = addr;
    Nd6Cache.neighbor_find(w);
    return IDEMIP_ND6_IO(w)->status;
}

static IdemIpNd6State nb_state(embed_u8 *w, const embed_u8 *addr)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(w, addr));
    return IDEMIP_ND6_IO(w)->state;
}

static void nb_index(embed_u8 *w, embed_u8 i)
{
    IDEMIP_ND6_IO(w)->neighbor_args.index = i;
}

static void pfx_set(embed_u8 *w, const embed_u8 *prefix, embed_u8 len, embed_u32 life_s, embed_bool on_link)
{
    Nd6Io *io = IDEMIP_ND6_IO(w);
    io->prefix_args.prefix = prefix;
    io->prefix_args.prefix_len = len;
    io->prefix_args.lifetime_s = life_s;
    io->prefix_args.on_link = on_link;
    io->prefix_args.autonomous = F;
    Nd6.prefix_set(w);
}

static embed_bool on_link_of(embed_u8 *w, const embed_u8 *addr)
{
    IDEMIP_ND6_IO(w)->prefix_args.prefix = addr;
    Nd6.prefix_on_link(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(w)->status);
    return IDEMIP_ND6_IO(w)->on_link;
}

// An advertisement carrying a Source Link-Layer Address option, which RFC 4861 sec 6.3.4 needs
// before it may touch the Neighbor Cache.
static void rtr_set_ll(embed_u8 *w, const embed_u8 *addr, const embed_u8 *ll, embed_u16 life_s)
{
    IDEMIP_ND6_IO(w)->router_args.addr = addr;
    IDEMIP_ND6_IO(w)->router_args.lladdr = ll;
    IDEMIP_ND6_IO(w)->router_args.lifetime_s = life_s;
    Nd6.router_set(w);
}

// One without it, which sec 4.2 permits "to facilitate in-bound load balancing over replicated
// interfaces".
static void rtr_set(embed_u8 *w, const embed_u8 *addr, embed_u16 life_s)
{
    rtr_set_ll(w, addr, EMBED_NULL, life_s);
}

// --- RFC 4861 sec 5.1, the tables are finite ---------------------------------

// sec 5.1 gives a host a Neighbor Cache, a Destination Cache, a Prefix List and a Default Router List.
// This build gives each of them a fixed number of entries, and what a call does when they are all
// taken is BUSY rather than ERR: sec 6.3.5 times a neighbor out, sec 7.3.3 deletes one that never
// answered, and a prefix or a router leaves when its lifetime runs down, so the room the caller asked
// for arrives on a later tick and asking again is the right thing to do.
static embed_u8 g_many[24][IDEMIP_IP6_ADDR_LEN];

// 2001:DB8::n, out of the range RFC 3849 reserves for documentation.
static const embed_u8 *nth(unsigned n)
{
    embed_u8 *a = g_many[n];
    mmgr_buf_zero(a, IDEMIP_IP6_ADDR_LEN);
    a[0] = 0x20u;
    a[1] = 0x01u;
    a[2] = 0x0Du;
    a[3] = 0xB8u;
    a[7] = (embed_u8)(n + 1u);  // inside the /64, so two of these are two prefixes
    a[15] = (embed_u8)(n + 1u); // and inside the interface identifier, so two addresses
    return a;
}

// sec 5.3 has a node "garbage-collect old entries" by a "Least Recently Used (LRU)-based policy". No timer ends a
// destination, so a full cache gives the place of the oldest one to the new one. A lookup is a use.
void test_a_full_destination_cache_gives_up_the_one_that_is_oldest(void)
{
    Nd6.clear(work_a);
    Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    // The clock wraps between the entries, and their order does not.
    const embed_u32 start = 0xFFFFFFFFu - 3u;
    at(work_a, start);
    const embed_u8 nb = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, T, T, T);
    io->dest_args = (Nd6DestArgs){.next_hop = g_addr_a, .neighbor = nb};
    for (unsigned i = 0; i < IDEMIP_ND6_NUM_DESTINATIONS; i++)
    {
        at(work_a, start + i);
        io->dest_args.dst = nth(i);
        Nd6Cache.dest_set(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    }
    at(work_a, start + 100u);
    io->dest_args.dst = nth(0u);
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    io->dest_args.dst = nth(IDEMIP_ND6_NUM_DESTINATIONS);
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, io->pmtu, "the new entry has nothing of the old one");
    for (unsigned i = 0; i <= IDEMIP_ND6_NUM_DESTINATIONS; i++)
    {
        io->dest_args.dst = nth(i);
        Nd6Cache.dest_find(work_a);
        TEST_ASSERT_EQUAL_INT((i == 1u) ? IDEMIP_ERR : IDEMIP_OK, io->status);
    }
}

// sec 5.1's Destination Cache "maps a destination IP address to the IP address of the next-hop
// neighbor", so an entry that names no next hop is not one this cache can hold. Nothing is written and
// the call reports nothing, which is what tells it from the full case above.
void test_a_destination_with_no_next_hop_is_not_recorded(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = EMBED_NULL;
    io->dest_args.pmtu = 0u;
    io->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(work_a);

    io->dest_args.dst = g_in64;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a destination with no next hop was recorded");
}

void test_a_full_prefix_list_is_busy(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    for (unsigned i = 0; i < (unsigned)IDEMIP_ND6_NUM_PREFIXES; i++)
    {
        pfx_set(work_a, nth(i), 64u, 1800u, T);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }
    pfx_set(work_a, nth((unsigned)IDEMIP_ND6_NUM_PREFIXES), 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status,
                                  "a full Prefix List is BUSY: a prefix leaves when its lifetime runs down");
}

// sec 6.1.2's first validity check: "IP Source Address is a link-local address. Routers must use their
// link-local address as the source for Router Advertisement and Redirect messages so that hosts can
// uniquely identify routers." So a router is named by an fe80:: address and nothing else.
// Storage of its own, apart from nth's. A call that passes nth(i) and nth_ll(i) as two arguments then
// gets two addresses, whichever argument the compiler evaluates first.
static embed_u8 g_many_ll[24][IDEMIP_IP6_ADDR_LEN];

static const embed_u8 *nth_ll(unsigned n)
{
    embed_u8 *a = g_many_ll[n];
    mmgr_buf_zero(a, IDEMIP_IP6_ADDR_LEN);
    a[0] = 0xFEu;
    a[1] = 0x80u;
    a[15] = (embed_u8)(n + 1u);
    return a;
}

// RFC 4861 sec 6.3.4: "a host MUST retain at least two router addresses and SHOULD retain more."
void test_a_full_default_router_list_is_busy(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    for (unsigned i = 0; i < (unsigned)IDEMIP_ND6_NUM_ROUTERS; i++)
    {
        rtr_set_ll(work_a, nth_ll(i), g_lladdr, 1800u); // sec 6.3.4 records the router as a neighbor
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }
    rtr_set_ll(work_a, nth_ll((unsigned)IDEMIP_ND6_NUM_ROUTERS), g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status,
                                  "a full Default Router List is BUSY, not ERR");
}

// RFC 4861 sec 4.6.2: "if the L flag is not set a host MUST NOT conclude that an address derived from
// the prefix is off-link. That is, it MUST NOT update a previous indication that the address is
// on-link." sec 6.3.4 gives the one way to cancel it: "advertise that prefix with the L-bit set and
// the Lifetime set to zero."
//
// RFC 4861 sec 4.6.2: "if the L flag is not set a host MUST NOT conclude that an address derived from the prefix is
// off-link."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST follow the recommendations in Section 4 of [RFC5942], and in particular
// the handling of the L flag in the Router Advertisement Prefix Information option."
void test_an_l_clear_option_does_not_cancel_an_on_link_indication(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_TRUE(on_link_of(work_a, g_in64));

    // The same prefix with L clear, which sec 6.3.4 calls a normal configuration.
    pfx_set(work_a, g_pfx64, 64u, 1800u, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(on_link_of(work_a, g_in64), "an L=0 option cancelled a previous on-link indication");

    // The way that is cancelled: L set with the Lifetime zero, which sets the entry's invalidation
    // timer to now and the sec 6.3.5 sweep then discards it.
    pfx_set(work_a, g_pfx64, 64u, 0u, T);
    at(work_a, 1u);
    Nd6.tick(work_a);
    TEST_ASSERT_FALSE(on_link_of(work_a, g_in64));
}

// The same option must not take a Prefix List slot either, or a later L=1 option finds the list full.
void test_an_l_clear_option_takes_no_prefix_list_slot(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    for (embed_u8 i = 0u; i < IDEMIP_ND6_NUM_PREFIXES + 1u; i++)
    {
        embed_u8 p[IDEMIP_IP6_ADDR_LEN];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = p, .at = g_pfx64, .size = IDEMIP_IP6_ADDR_LEN);
        p[7] = (embed_u8)(0x10u + i);
        pfx_set(work_a, p, 64u, 1800u, F);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status, "an L=0 option was refused");
    }
    // The list is still empty, so an L=1 option lands.
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status, "L=0 options filled the Prefix List");
    TEST_ASSERT_TRUE(on_link_of(work_a, g_in64));
}

// RFC 4861 sec 4.2: "The Router Lifetime applies only to the router's usefulness as a default router;
// it does not apply to information contained in other message fields or options." sec 6.3.4: the
// Source Link-Layer Address "SHOULD be recorded in the Neighbor Cache entry for the router (creating
// an entry if necessary) and the IsRouter flag in the Neighbor Cache entry MUST be set to TRUE."
void test_a_zero_router_lifetime_still_records_the_link_layer_address(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    IDEMIP_ND6_IO(work_a)->neighbor_args.addr = g_addr_a;
    Nd6Cache.neighbor_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status,
                                  "a zero Router Lifetime created no Neighbor Cache entry");
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_ND6_IO(work_a)->is_router, "IsRouter was not set by a valid advertisement");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, IDEMIP_ND6_IO(work_a)->state);
}

// Appendix D: "when there is no host vs. router information in the ND message, the receipt of the
// message MUST NOT cause a change to the IsRouter state." Timing a router out of the Default Router
// List is sec 6.3.5, which asks only that the entry go and the Destination Cache be updated.
void test_dropping_a_default_router_leaves_is_router_alone(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // The router steps down as a default router but stays a router on the link.
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    IDEMIP_ND6_IO(work_a)->neighbor_args.addr = g_addr_a;
    Nd6Cache.neighbor_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_ND6_IO(work_a)->is_router, "leaving the Default Router List cleared IsRouter");
    IDEMIP_ND6_IO(work_a)->router_args.dst = EMBED_NULL;
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status, "the router is in the list yet");
}

static void push(embed_u8 *w, embed_u8 neighbor, embed_u16 desc, embed_u16 len)
{
    IDEMIP_ND6_IO(w)->pending_args.neighbor = neighbor;
    IDEMIP_ND6_IO(w)->pending_args.desc = desc;
    IDEMIP_ND6_IO(w)->pending_args.len = len;
    Nd6Cache.pending_push(w);
}

static IdemIpStatus pop(embed_u8 *w, embed_u8 neighbor)
{
    IDEMIP_ND6_IO(w)->pending_args.neighbor = neighbor;
    Nd6Cache.pending_pop(w);
    return IDEMIP_ND6_IO(w)->status;
}

// The Neighbor Cache has the same rule. A STALE entry has no timer (sec 7.3.2), so the one that no packet used for the
// longest time gives up its place. One that a packet uses, or that a frame waits on, does not.
void test_a_full_neighbor_cache_gives_up_the_stale_one_that_is_oldest(void)
{
    Nd6.clear(work_a);
    const Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    // When each STALE entry became so. The place of an entry says nothing about its age.
    static const embed_u32 since[5] = {995u, 990u, 980u, 970u, 999u};
    for (unsigned i = 0; i < IDEMIP_ND6_NUM_NEIGHBORS; i++)
    {
        at(work_a, (i < 5u) ? since[i] : 1000u);
        (void)nb_set(work_a, nth(i), g_lladdr, (i < 5u) ? IDEMIP_ND6_STALE : IDEMIP_ND6_REACHABLE, F, F, T);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    }
    at(work_a, 1001u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, nth(3u)));
    nb_index(work_a, io->neighbor);
    Nd6Cache.neighbor_used(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, io->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, nth(2u)));
    const embed_u8 holder = io->neighbor;
    push(work_a, holder, 7u, 100u);

    static const unsigned gone[3] = {1u, 0u, 4u};
    for (unsigned turn = 0; turn < 3u; turn++)
    {
        (void)nb_set(work_a, nth(20u + turn), EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nb_find(work_a, nth(gone[turn])));
    }
    (void)nb_set(work_a, nth(23u), EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "an entry in use gave up its place");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, holder));
    (void)nb_set(work_a, nth(23u), EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

// --- sec 4.6.2, a Prefix Length that is not a whole number of octets --------

// RFC 4861 sec 4.6.2's Prefix Length is "The number of leading bits in the Prefix that are valid",
// and it is a number of bits: any of 0 through 128, not just the multiples of eight. sec 5.2's
// longest prefix match over one of them compares the whole octets exactly and the leftover bits under
// a mask, and the two halves have to agree for the address to be on-link.
void test_a_prefix_length_that_is_not_a_whole_number_of_octets_matches_on_its_bits(void)
{
    // 2001:DB8::3000:0:0:0:0/60. Sixty bits is seven whole octets and four bits, so the high nibble
    // of octet seven is the last valid one and the seven octets before it compare exactly.
    static const embed_u8 pfx[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0, 0, 0, 0x30u,
                                                      0,     0,     0,     0,     0, 0, 0, 0};
    static const embed_u8 inside[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0, 0, 0, 0x3Fu,
                                                         0,     0,     0,     0,     0, 0, 0, 0x01u};
    static const embed_u8 outside[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0, 0, 0, 0x40u,
                                                          0,     0,     0,     0,     0, 0, 0, 0x01u};
    // The same four bits, with an octet inside the whole part turned over.
    static const embed_u8 elsewhere[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0x01u, 0x0Du, 0xB9u, 0, 0, 0, 0x30u,
                                                            0,     0,     0,     0,     0, 0, 0, 0x01u};
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, pfx, 60u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    TEST_ASSERT_TRUE_MESSAGE(on_link_of(work_a, inside), "the bits inside the sixtieth were not compared");
    TEST_ASSERT_FALSE_MESSAGE(on_link_of(work_a, outside), "a nibble past the prefix was taken as on-link");
    TEST_ASSERT_FALSE_MESSAGE(on_link_of(work_a, elsewhere), "the whole octets were not compared");
}

// The other end of the same field: a Prefix Length of zero has no valid bits, so every address is
// on-link under it. RFC 4861 sec 2.1 defines longest prefix match as "the process of determining
// which prefix (if any) in a set of prefixes covers a target address ... When multiple prefixes cover
// an address, the longest prefix is the one that matches." A shorter prefix listed after a longer one
// that already matched does not displace it, and it is still there for what the longer does not cover.
void test_a_shorter_prefix_matching_the_same_address_does_not_displace_the_longer(void)
{
    static const embed_u8 any[IDEMIP_IP6_ADDR_LEN] = {0};
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_in64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    pfx_set(work_a, any, 0u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    TEST_ASSERT_TRUE_MESSAGE(on_link_of(work_a, g_in64), "the /64 that matched first was displaced");
    TEST_ASSERT_TRUE_MESSAGE(on_link_of(work_a, g_addr_a), "a prefix of no valid bits covered nothing");
}

// --- sec 6.3.4, what a Router Advertisement does to the Neighbor Cache -------

// RFC 4861 sec 6.3.4: "If the advertisement contains a Source Link-Layer Address option, the
// link-layer address SHOULD be recorded in the Neighbor Cache entry for the router (creating an entry
// if necessary) and the IsRouter flag in the Neighbor Cache entry MUST be set to TRUE." The same
// paragraph ends "If a Neighbor Cache entry is created for the router, its reachability state MUST be
// set to STALE". Creating one takes a Neighbor Cache slot, and with every slot taken there is none:
// BUSY, because sec 7.3.3 deletes an entry whose solicitations go unanswered and the room arrives on
// a later tick.
void test_a_router_advertisement_with_no_neighbor_slot_left_is_busy(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    for (unsigned int i = 0u; i < (unsigned int)IDEMIP_ND6_NUM_NEIGHBORS; i++)
    {
        (void)nb_set(work_a, nth(i), nth_ll(i), IDEMIP_ND6_REACHABLE, F, T, T);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }
    // A router this cache has no entry for, advertising a link-layer address that would need one.
    rtr_set_ll(work_a, g_addr_b, g_lladdr_2, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status,
                                  "a full Neighbor Cache is BUSY: sec 7.3.3 frees one on a later tick");
}

// The other half of sec 6.3.4, over an entry that already exists: "If a cache entry already exists
// and is updated with a different link-layer address, the reachability state MUST also be set to
// STALE." The router moved to another interface, and everything this host knew about reaching it is
// no longer known.
void test_a_router_advertising_a_new_link_layer_address_takes_the_entry_to_stale(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    // Reachability confirmed, so the state is not STALE when the second advertisement arrives.
    (void)nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, T, T, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, (int)nb_state(work_a, g_addr_a));

    rtr_set_ll(work_a, g_addr_a, g_lladdr_2, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_STALE, (int)nb_state(work_a, g_addr_a),
                                  "a different link-layer address left the entry reachable");

    // The same advertisement again names the address already recorded, so nothing is disturbed.
    (void)nb_set(work_a, g_addr_a, g_lladdr_2, IDEMIP_ND6_REACHABLE, T, T, T);
    rtr_set_ll(work_a, g_addr_a, g_lladdr_2, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_REACHABLE, (int)nb_state(work_a, g_addr_a),
                                  "the same link-layer address moved the entry anyway");
}

// RFC 4861 sec 6.3.4: "If no Source Link-Layer Address is included, but a corresponding Neighbor Cache entry exists,
// its IsRouter flag MUST be set to TRUE."
//
// RFC 4861 sec 6.3.4: "its IsRouter flag MUST be set to TRUE."
void test_an_advertisement_with_no_address_marks_its_router(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    (void)nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, T, T);
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->is_router);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, g_addr_a));
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->is_router);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, IDEMIP_ND6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);
}

// --- sec 7.2.1, the queue in front of an unresolved neighbor ----------------

// RFC 4861 sec 7.2.2: "While waiting for address resolution to complete, the sender MUST, for each
// neighbor, retain a small queue of packets waiting for address resolution to complete. ... When a
// queue overflows, the new arrival SHOULD replace the oldest entry." That is per neighbor, and the
// entries come out of one table: with every entry held by other neighbors, this one's queue is empty
// and there is no oldest of its own to replace. BUSY, because another neighbor's resolution
// completing or timing out hands one back.
void test_a_push_with_every_queue_entry_held_elsewhere_is_busy(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u8 holder = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    const embed_u8 empty = nb_set(work_a, g_addr_b, g_lladdr_2, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // One neighbor holding every entry the table has.
    for (unsigned int i = 0u; i < (unsigned int)IDEMIP_ND6_PENDING; i++)
    {
        push(work_a, holder, (embed_u16)(10u + i), 100u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }

    push(work_a, empty, 99u, 100u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status,
                                  "a neighbor with nothing queued took another neighbor's entry");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pop(work_a, empty), "a frame was queued after the refusal");

    // The holder's own queue still overflows onto its oldest, which is the sentence above.
    push(work_a, holder, 77u, 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(10u, IDEMIP_ND6_IO(work_a)->desc,
                                     "the oldest entry's descriptor did not come back to be unpinned");
}

// --- sec 7.3.3, deleting an entry and everything that pointed at it ---------

// RFC 4861 sec 7.3.3: "Neighbor Unreachability Detection signals the need for next-hop determination
// by deleting a Neighbor Cache entry". The entry, the Destination Cache entries reached through it and
// the frames queued in front of it all go together - a queued frame first, so its descriptor comes
// back to be unpinned, which is what sec 7.2.2 answers a failed resolution with: "The sender MUST
// return ICMP destination unreachable indications with code 3 (Address Unreachable) for each packet
// queued awaiting address resolution." The Default Router List row stays: sec 6.3.5 removes it when
// its lifetime runs out, and sec 6.3.6 ranks a router "for which no Neighbor Cache entry exists".
void test_deleting_a_neighbor_takes_its_destinations_and_its_queue_and_leaves_its_router(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    const embed_u8 ni = IDEMIP_ND6_IO(work_a)->neighbor;
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, ni);

    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = g_addr_a;
    io->dest_args.pmtu = 0u;
    io->dest_args.neighbor = ni;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    push(work_a, ni, 21u, 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    // The queued frame comes back first, and the entry is still there to be asked again.
    nb_index(work_a, ni);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, io->status, "the queued frame did not come back before the entry");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(21u, io->desc, "the descriptor the frame pins was not reported");

    nb_index(work_a, ni);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "the empty queue did not free the entry");

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, nb_find(work_a, g_addr_a), "the Neighbor Cache entry is still there");
    io->dest_args.dst = g_in64;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a destination through the deleted entry survived it");
    io->router_args.dst = EMBED_NULL;
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "the Default Router List row left with its neighbor");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, io->next_hop, IDEMIP_IP6_ADDR_LEN);

    // And the Neighbor Cache is empty again: the count lets a full set be taken.
    for (unsigned int i = 0u; i < (unsigned int)IDEMIP_ND6_NUM_NEIGHBORS; i++)
    {
        (void)nb_set(work_a, nth(i), nth_ll(i), IDEMIP_ND6_REACHABLE, F, T, T);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "a slot the deletion should have freed was still held");
    }
}

// RFC 4861 sec 7.2.5: when IsRouter goes from TRUE to FALSE the node MUST "update the Destination
// Cache entries for all destinations using that neighbor as a router". A neighbor that is not on the
// Default Router List still takes its destinations with it.
void test_a_neighbor_that_stops_being_a_router_off_the_list_drops_its_destinations(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u8 ni = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, T, F, T);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = g_addr_a;
    io->dest_args.pmtu = 0u;
    io->dest_args.neighbor = ni;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, T, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    io->dest_args.dst = g_in64;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a destination kept a neighbor that is no longer a router");
}

// The same deletion reached the other way: sec 7.3.3 has the tick delete an entry whose solicitations
// go unanswered, and a Destination Cache entry naming it is freed by the sweep rather than by the
// call. Nothing else in the cache is disturbed.
void test_the_sweep_frees_a_destination_whose_next_hop_was_deleted(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u8 gone = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, T, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    const embed_u8 kept = nb_set(work_a, g_addr_b, g_lladdr_2, IDEMIP_ND6_REACHABLE, F, T, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = g_addr_a;
    io->dest_args.pmtu = 0u;
    io->dest_args.neighbor = gone;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    io->dest_args.dst = g_addr_b;
    io->dest_args.next_hop = g_addr_b;
    io->dest_args.pmtu = 0u;
    io->dest_args.neighbor = kept;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    nb_index(work_a, gone);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    at(work_a, 1u);
    Nd6.tick(work_a);

    io->dest_args.dst = g_in64;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a destination whose next hop is gone was kept");
    io->dest_args.dst = g_addr_b;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "the sweep took a destination whose next hop is still there");
}

// A queue entry that is not the head of its neighbor's list. Entries come off one table and are
// handed out lowest free first, so a pop followed by a push puts the freed entry back at the tail:
// the neighbor's list runs high index to low, and the sweep, which walks the table in index order,
// meets the tail first. The list has to be re-threaded around it rather than truncated at it.
void test_a_queued_frame_released_from_the_middle_of_its_list_leaves_the_rest_threaded(void)
{
    if (IDEMIP_ND6_PENDING < 4u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer frames than the case needs");
    }
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u8 ni = nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    push(work_a, ni, 31u, 100u); // entry 0
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    push(work_a, ni, 32u, 100u); // entry 1
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    push(work_a, ni, 33u, 100u); // entry 2
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // The head comes off, freeing entry 0, and the next push takes it back as the tail: the list is
    // now 1, 2, 0 and the sweep will reach 0 before either of the others.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, ni));
    TEST_ASSERT_EQUAL_UINT16(31u, IDEMIP_ND6_IO(work_a)->desc);
    push(work_a, ni, 34u, 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // Past every deadline, so the sweep hands one frame back per call. The tail goes first, and the
    // two in front of it are still reachable afterwards, in order.
    at(work_a, 0xFFFFFu);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(34u, IDEMIP_ND6_IO(work_a)->desc, "the sweep did not reach the tail first");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, ni));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(32u, IDEMIP_ND6_IO(work_a)->desc, "the list was cut at the released entry");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, ni));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(33u, IDEMIP_ND6_IO(work_a)->desc, "the entry behind the released one was lost");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pop(work_a, ni), "the released entry was still on the list");
}

// RFC 4861 sec 5.1's Destination Cache entry names a next hop, and the caller says which: the index
// comes in through the operand block, so it can name a Neighbor Cache entry that sec 7.3.3 has since
// deleted. The sweep is what catches that - "Neighbor Unreachability Detection signals the need for
// next-hop determination by deleting a Neighbor Cache entry" - and the destination goes with it
// however it came to name a row that is gone.
void test_the_sweep_frees_a_destination_naming_a_neighbor_row_that_is_gone(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u8 ni = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, T, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    nb_index(work_a, ni);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // The caller still holds the index it was given, and records a destination through it.
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = g_addr_a;
    io->dest_args.pmtu = 1280u;
    io->dest_args.neighbor = ni;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    at(work_a, 1u);
    Nd6.tick(work_a);

    io->dest_args.dst = g_in64;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a destination naming a deleted row was kept");
}

// RFC 4861 sec 6.3.2: "BaseReachableTime ... Default: REACHABLE_TIME milliseconds", and sec 10 puts
// REACHABLE_TIME at 30,000 milliseconds. A host that has heard no Router Advertisement has never been
// told another value, so the draw sec 6.3.2 asks for - "a uniformly distributed random value between
// MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times BaseReachableTime" - is taken over the default.
void test_the_reachable_time_is_drawn_over_the_default_base_until_a_router_names_one(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    IDEMIP_ND6_IO(work_a)->tick_args.rand = 0x5A5A5A5Au;
    Nd6.tick(work_a);

    // params_set is what reports ReachableTime, and one naming no value of its own leaves the draw
    // the tick above made.
    IDEMIP_ND6_IO(work_a)->params_args = (Nd6ParamsArgs){0};
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    const embed_u32 drawn = IDEMIP_ND6_IO(work_a)->reachable_ms;
    const embed_u32 base = (embed_u32)IDEMIP_ND6_REACHABLE_TIME_MS;
    TEST_ASSERT_TRUE_MESSAGE(drawn >= (base / 2u), "the draw fell below MIN_RANDOM_FACTOR of the default base");
    TEST_ASSERT_TRUE_MESSAGE(drawn <= (base * 3u / 2u), "the draw rose above MAX_RANDOM_FACTOR of the default base");
}

// RFC 4291 sec 2.5.6 gives a link-local address the prefix FE80::/10: the first ten bits are
// 1111111010, so the first octet is 0xFE and the top two bits of the second are 10. RFC 4861
// sec 6.1.2 requires a Router Advertisement's source to be one, and an address matching the first
// octet but not the two bits - a site-local FEC0::/10, which RFC 3879 deprecated - is not one.
void test_an_address_matching_only_the_first_octet_is_not_link_local(void)
{
    static const embed_u8 site_local[IDEMIP_IP6_ADDR_LEN] = {0xFEu, 0xC0u, 0, 0, 0, 0, 0, 0,
                                                             0,     0,     0, 0, 0, 0, 0, 0x01u};
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, site_local, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "a site-local address was taken as link-local");
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status, "it reached the Default Router List");
}

// A Prefix Length below eight has no whole octets at all, so sec 5.2's match is the masked bits
// alone. 2000::/3 is the range RFC 4291 sec 2.4 gives to global unicast.
void test_a_prefix_length_below_one_octet_matches_on_its_bits_alone(void)
{
    static const embed_u8 global[IDEMIP_IP6_ADDR_LEN] = {0x20u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    static const embed_u8 under[IDEMIP_IP6_ADDR_LEN] = {0x3Fu, 0xFFu, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u};
    static const embed_u8 over[IDEMIP_IP6_ADDR_LEN] = {0x40u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u};

    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, global, 3u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(on_link_of(work_a, under), "the three bits were not compared");
    TEST_ASSERT_FALSE_MESSAGE(on_link_of(work_a, over), "an address outside the three bits was taken as on-link");
}

// sec 4.6.2's L bit: "When set, indicates that this prefix can be used for on-link determination." A
// prefix whose L bit is clear is not on the list an address is matched against, so an address it
// covers is on-link only if some other prefix says so.
void test_a_prefix_without_the_on_link_bit_is_not_matched_against(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_in64, 64u, 1800u, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(on_link_of(work_a, g_in64), "a prefix with the L bit clear decided on-link");

    pfx_set(work_a, g_in64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(on_link_of(work_a, g_in64), "the same prefix with the L bit set decided nothing");
}

// sec 5.1's Destination Cache entry holds a next hop, a path MTU and a Neighbor Cache index, and a
// caller updating one of them leaves the others as they stand: a Packet Too Big carries a MTU and no
// next hop, and next-hop determination carries a next hop and no MTU.
void test_a_destination_update_naming_no_next_hop_leaves_the_one_it_has(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u8 ni = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, T, T, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = g_addr_a;
    io->dest_args.pmtu = 1500u;
    io->dest_args.neighbor = ni;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    // The same destination again, carrying only a smaller path MTU.
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = EMBED_NULL;
    io->dest_args.pmtu = 1280u;
    io->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1280u, io->pmtu, "the path MTU the update carried was not taken");

    io->dest_args.dst = g_in64;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(ni, io->neighbor, "the next hop was forgotten by an update that named none");
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(g_addr_a, io->next_hop, IDEMIP_IP6_ADDR_LEN,
                                     "the next-hop address was overwritten with nothing");
}

// --- what the entries refuse -------------------------------------------------

// Every entry that names an address takes it as a pointer, and the caller can have none to give: a
// Neighbor Solicitation with no Target Address, a Router Advertisement read out of a message that
// stopped short. RFC 4861 sec 5.1 keys every table on an address, so an entry given none has no key
// to look under and refuses rather than reading the sixteen octets that are not there.
void test_every_entry_that_takes_an_address_refuses_a_null_one(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);

    io->neighbor_args.addr = EMBED_NULL;
    Nd6Cache.neighbor_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "neighbor_find looked under no address");

    (void)nb_set(work_a, EMBED_NULL, g_lladdr, IDEMIP_ND6_REACHABLE, F, T, T);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "neighbor_set keyed an entry on no address");

    io->dest_args.dst = EMBED_NULL;
    io->dest_args.next_hop = g_addr_a;
    io->dest_args.pmtu = 0u;
    io->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "dest_set keyed an entry on no destination");

    io->dest_args.dst = EMBED_NULL;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "dest_find looked under no destination");

    pfx_set(work_a, EMBED_NULL, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "prefix_set keyed an entry on no prefix");

    io->prefix_args.prefix = EMBED_NULL;
    Nd6.prefix_on_link(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "prefix_on_link matched against no address");

    rtr_set(work_a, EMBED_NULL, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "router_set keyed an entry on no address");
}

// The other half of the same contract: an index inside a table naming a row nobody opened. A caller
// reaches one by holding an index across the deletion sec 7.3.3 makes, and every entry that reads a
// row by index has to refuse it rather than read a free row's fields. A cleared borrow has no row in
// use, so index zero is inside every table and open in none of them.
void test_every_entry_that_names_a_row_refuses_one_that_is_not_in_use(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const Nd6Io *io = IDEMIP_ND6_IO(work_a);

    nb_index(work_a, 0u);
    Nd6Cache.neighbor_confirm(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "neighbor_confirm took a row nobody opened");

    nb_index(work_a, 0u);
    Nd6Cache.neighbor_used(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "neighbor_used took a row nobody opened");

    nb_index(work_a, 0u);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "neighbor_remove took a row nobody opened");

    push(work_a, 0u, 7u, 100u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "pending_push queued a frame on a row nobody opened");

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pop(work_a, 0u), "pending_pop read a row nobody opened");
}

// --- sec 10, the protocol constants ------------------------------------------

// RFC 4861 sec 10, page 78, read from the downloaded text: the node constants this unit's machine is
// built on.
void test_the_node_constants_are_the_ones_section_10_prints(void)
{
    TEST_ASSERT_EQUAL_UINT32(3u, IDEMIP_ND6_MAX_MULTICAST_SOLICIT);
    TEST_ASSERT_EQUAL_UINT32(3u, IDEMIP_ND6_MAX_UNICAST_SOLICIT);
    TEST_ASSERT_EQUAL_UINT32(30000u, IDEMIP_ND6_REACHABLE_TIME_MS);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_ND6_RETRANS_TIMER_MS);
    TEST_ASSERT_EQUAL_UINT32(5000u, IDEMIP_ND6_DELAY_FIRST_PROBE_MS);
}

// --- the neighbor cache, sec 5.1 and sec 7.2 ---------------------------------

// RFC 4861 sec 5.1 keys an entry "on the neighbor's on-link unicast IP address", so a lookup on that
// address finds it and a lookup on another does not.
void test_an_entry_is_keyed_on_the_neighbors_address(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    TEST_ASSERT_EQUAL_UINT8(0u, nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->neighbor);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nb_find(work_a, g_addr_b));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->neighbor);
}

// RFC 4861 sec 7.3.3: an entry "enters the STALE state when created as a result of receiving packets
// other than solicited Neighbor Advertisements", and sec 5.2 creates one INCOMPLETE when address
// resolution starts. The created state is the caller's, so both arrive as asked.
void test_a_created_entry_takes_the_state_the_caller_names(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nb_state(work_a, g_addr_a));

    nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, nb_state(work_a, g_addr_b));
    TEST_ASSERT_NULL_MESSAGE(IDEMIP_ND6_IO(work_a)->lladdr, "sec 7.3.2 INCOMPLETE has no link-layer address to report");
}

// RFC 4861 sec 7.2.5 on an INCOMPLETE entry: "If the advertisement's Solicited flag is set, the state
// of the entry is set to REACHABLE; otherwise, it is set to STALE."
void test_an_advertisement_resolving_an_incomplete_entry_uses_the_solicited_flag(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_INCOMPLETE, F, T, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);

    nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    nb_set(work_a, g_addr_b, g_lladdr2, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nb_state(work_a, g_addr_b));
}

// RFC 4861 sec 7.2.5: on an INCOMPLETE entry, "If the link layer has addresses and no Target
// Link-Layer Address option is included, the receiving node SHOULD silently discard the received
// advertisement."
void test_an_advertisement_with_no_link_layer_address_leaves_an_incomplete_entry_alone(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, T, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, nb_state(work_a, g_addr_a));
}

// RFC 4861 sec 7.2.5 rule I.a: with the Override flag clear and a differing link-layer address, "If
// the state of the entry is REACHABLE, set it to STALE, but do not update the entry in any other
// way."
void test_an_override_clear_advertisement_makes_a_reachable_entry_stale_and_keeps_the_address(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, F, T);
    nb_set(work_a, g_addr_a, g_lladdr2, IDEMIP_ND6_REACHABLE, F, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN,
                                         "sec 7.2.5 I.a must not update the entry in any other way");
}

// RFC 4861 sec 7.2.5 rule I.b: with the Override flag clear, a differing link-layer address and any
// state other than REACHABLE, "the received advertisement should be ignored and MUST NOT update the
// cache."
void test_an_override_clear_advertisement_is_ignored_outside_reachable(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    nb_set(work_a, g_addr_a, g_lladdr2, IDEMIP_ND6_STALE, F, T, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);
}

// RFC 4861 sec 7.2.5 rule II: with the Override flag set "The link-layer address in the Target
// Link-Layer Address option MUST be inserted in the cache", and "If the Solicited flag is set, the
// state of the entry MUST be set to REACHABLE."
//
// RFC 4861 sec 7.2.5: "the received advertisement MUST update the Neighbor Cache entry as follows:"
void test_an_override_set_solicited_advertisement_replaces_the_address_and_makes_it_reachable(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    nb_set(work_a, g_addr_a, g_lladdr2, IDEMIP_ND6_STALE, F, T, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr2, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);
}

// RFC 4861 sec 7.2.5 rule II: "If the Solicited flag is zero and the link-layer address was updated
// with a different address, the state MUST be set to STALE. Otherwise, the entry's state remains
// unchanged."
//
// RFC 4861 sec 7.3.1: "Receipt of other Neighbor Discovery messages, such as Router Advertisements and Neighbor
// Advertisement with the Solicited flag set to zero, MUST NOT be treated as a reachability confirmation."
// RFC 4861 sec 7.3.3: "the state SHOULD also be set to STALE to provide prompt verification that the path to the new
// link-layer address is working."
void test_an_unsolicited_advertisement_changes_the_state_only_when_the_address_changes(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, F, T);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, F, T);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a),
                                  "the same address leaves the state unchanged");

    nb_set(work_a, g_addr_a, g_lladdr2, IDEMIP_ND6_REACHABLE, F, F, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr2, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);
}

// RFC 4861 sec 7.2.5: "The IsRouter flag in the cache entry MUST be set based on the Router flag in
// the received advertisement. In those cases where the IsRouter flag changes from TRUE to FALSE as a
// result of this update, the node MUST remove that router from the Default Router List".
//
// RFC 4861 sec 7.2.5: "The IsRouter flag in the cache entry MUST be set based on the Router flag in the received
// advertisement."
// RFC 4861 sec 7.3.3: "a node MUST compare the Router flag field in all received Neighbor Advertisement messages with
// the IsRouter flag recorded in the Neighbor Cache entry."
// RFC 4861 sec 7.3.3: "the node MUST remove that router from the Default Router List and update the Destination Cache
// as described in Section 6.3.5."
void test_the_router_flag_going_false_removes_the_router_from_the_default_router_list(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, T, F, T);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->router);
}

// A cache with no STALE entry reports BUSY, since RFC 4861 sec 7.3.3 deletes an entry whose
// solicitations go unanswered and frees a slot.
void test_a_full_neighbor_cache_is_busy(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_scratch_addr, .at = g_addr_a, .size = IDEMIP_IP6_ADDR_LEN);
    for (unsigned k = 0; k < IDEMIP_ND6_NUM_NEIGHBORS; k++)
    {
        g_scratch_addr[15] = (embed_u8)(0x10u + k);
        nb_set(work_a, g_scratch_addr, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }
    g_scratch_addr[15] = 0x7Fu;
    nb_set(work_a, g_scratch_addr, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status);
}

// --- neighbor unreachability detection, sec 7.3 ------------------------------

// RFC 4861 sec 7.3.3: "When a reachability confirmation is received (either through upper-layer
// advice or a solicited Neighbor Advertisement), an entry's state changes to REACHABLE. The one
// exception is that upper-layer advice has no effect on entries in the INCOMPLETE state".
void test_confirm_makes_an_entry_reachable_but_not_an_incomplete_one(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u8 stale = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    embed_u8 incomplete = nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);

    nb_index(work_a, stale);
    Nd6Cache.neighbor_confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a));

    nb_index(work_a, incomplete);
    Nd6Cache.neighbor_confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_INCOMPLETE, nb_state(work_a, g_addr_b));
}

// RFC 4861 sec 7.3.3: "The first time a node sends a packet to a neighbor whose entry is STALE, the
// sender changes the state to DELAY and sets a timer to expire in DELAY_FIRST_PROBE_TIME seconds."
// sec 7.3.2 REACHABLE: "While REACHABLE, no special action takes place as packets are sent."
void test_a_packet_to_a_stale_neighbor_makes_it_delay_and_leaves_reachable_alone(void)
{
    Nd6.clear(work_a);
    at(work_a, 4000u);
    embed_u8 stale = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    embed_u8 reachable = nb_set(work_a, g_addr_b, g_lladdr2, IDEMIP_ND6_REACHABLE, F, F, T);

    nb_index(work_a, stale);
    Nd6Cache.neighbor_used(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, IDEMIP_ND6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(4000u + IDEMIP_ND6_DELAY_FIRST_PROBE_MS, IDEMIP_ND6_IO(work_a)->next_event_ms);

    nb_index(work_a, reachable);
    Nd6Cache.neighbor_used(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, IDEMIP_ND6_IO(work_a)->state);
}

// RFC 4861 sec 7.3.3: "When ReachableTime milliseconds have passed since receipt of the last
// reachability confirmation for a neighbor, the Neighbor Cache entry's state changes from REACHABLE
// to STALE."
void test_reachable_becomes_stale_after_reachable_time(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, F, T);

    at(work_a, 1000u + IDEMIP_ND6_REACHABLE_TIME_MS - 1u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a));

    at(work_a, 1000u + IDEMIP_ND6_REACHABLE_TIME_MS);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, nb_state(work_a, g_addr_a));
}

// RFC 4861 sec 7.3.3: "If the entry is still in the DELAY state when the timer expires, the entry's
// state changes to PROBE", and "Upon entering the PROBE state, a node sends a unicast Neighbor
// Solicitation message to the neighbor using the cached link-layer address."
//
// RFC 8504 sec 5.4: "Hosts MUST also implement Neighbor Unreachability Detection (NUD) for all paths between hosts and
// neighboring nodes."
void test_delay_becomes_probe_and_sends_a_unicast_solicitation(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u8 i = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    nb_index(work_a, i);
    Nd6Cache.neighbor_used(work_a);

    at(work_a, IDEMIP_ND6_DELAY_FIRST_PROBE_MS - 1u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(F, IDEMIP_ND6_IO(work_a)->solicit);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_DELAY, nb_state(work_a, g_addr_a));

    at(work_a, IDEMIP_ND6_DELAY_FIRST_PROBE_MS);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->solicit);
    TEST_ASSERT_EQUAL_INT_MESSAGE(F, IDEMIP_ND6_IO(work_a)->multicast,
                                  "a PROBE solicitation goes to the cached link-layer address");
    TEST_ASSERT_NOT_NULL(IDEMIP_ND6_IO(work_a)->lladdr);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_PROBE, IDEMIP_ND6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->probes);
}

// RFC 4861 sec 7.2.2: address resolution "entails creating a Neighbor Cache entry in the INCOMPLETE
// state and transmitting a Neighbor Solicitation message... sent to the solicited-node multicast
// address corresponding to the target address", retransmitted "approximately every RetransTimer
// milliseconds". sec 7.3.3: "A node MUST NOT send Neighbor Solicitations to the same neighbor more
// frequently than once every RetransTimer milliseconds."
//
// RFC 4861 sec 7.2.2: "Retransmissions MUST be rate-limited to at most one solicitation per neighbor every RetransTimer
// milliseconds."
void test_an_incomplete_entry_multicasts_a_solicitation_once_per_retrans_timer(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);

    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->solicit);
    TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->multicast);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->probes);

    at(work_a, IDEMIP_ND6_RETRANS_TIMER_MS - 1u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(F, IDEMIP_ND6_IO(work_a)->solicit, "sec 7.3.3 rate-limits to one per RetransTimer");

    at(work_a, IDEMIP_ND6_RETRANS_TIMER_MS);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->solicit);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_ND6_IO(work_a)->probes);
}

// RFC 4861 sec 7.2.2: "If no Neighbor Advertisement is received after MAX_MULTICAST_SOLICIT
// solicitations, address resolution has failed", and sec 7.3.3 then deletes the entry so that
// "subsequent traffic to that neighbor invokes the next-hop determination procedure again".
void test_an_unanswered_incomplete_entry_is_deleted_after_max_multicast_solicit(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);

    for (unsigned k = 0; k < IDEMIP_ND6_MAX_MULTICAST_SOLICIT; k++)
    {
        at(work_a, (embed_u32)k * IDEMIP_ND6_RETRANS_TIMER_MS);
        Nd6.tick(work_a);
        TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->solicit);
        TEST_ASSERT_EQUAL_UINT8((embed_u8)(k + 1u), IDEMIP_ND6_IO(work_a)->probes);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, g_addr_a));

    at(work_a, (embed_u32)IDEMIP_ND6_MAX_MULTICAST_SOLICIT * IDEMIP_ND6_RETRANS_TIMER_MS);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, nb_find(work_a, g_addr_a), "sec 7.3.3 deletes the entry");
}

// RFC 4861 sec 7.3.3: "Note that all Neighbor Solicitations are rate-limited on a per-neighbor
// basis. A node MUST NOT send Neighbor Solicitations to the same neighbor more frequently than once
// every RetransTimer milliseconds." sec 6.3.4 lets a Router Advertisement set that timer, so the
// value is a remote party's. A deadline is one absolute stamp read as a span below half the clock's
// range, so a RetransTimer past that bound arms a deadline that is already past and the rate limit
// inverts into a solicitation on every tick - one Router Advertisement turning the node into a
// solicitation source.
void test_a_retrans_timer_past_the_deadline_span_still_rate_limits(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    IDEMIP_ND6_IO(work_a)->params_args = (Nd6ParamsArgs){0};
    IDEMIP_ND6_IO(work_a)->params_args.retrans_timer_ms = 0xFFFFFFFFu;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);

    unsigned sent = 0u;
    for (embed_u32 t = 0u; t < 16u; t++)
    {
        at(work_a, t);
        Nd6.tick(work_a);
        if (IDEMIP_ND6_IO(work_a)->solicit)
        {
            sent++;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(sent <= 1u, "a RetransTimer past the deadline span solicited on every tick");
}

// RFC 4861 sec 7.3.3: "If no response is received after waiting RetransTimer milliseconds after
// sending the MAX_UNICAST_SOLICIT solicitations, retransmissions cease and the entry SHOULD be
// deleted." A probe is answered by a confirmation, which returns the entry to REACHABLE.
void test_a_probe_stops_after_max_unicast_solicit_and_a_confirmation_returns_it_to_reachable(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u8 i = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, F, T);
    nb_index(work_a, i);
    Nd6Cache.neighbor_used(work_a);

    embed_u32 base = IDEMIP_ND6_DELAY_FIRST_PROBE_MS;
    for (unsigned k = 0; k < IDEMIP_ND6_MAX_UNICAST_SOLICIT; k++)
    {
        at(work_a, base + (embed_u32)k * IDEMIP_ND6_RETRANS_TIMER_MS);
        Nd6.tick(work_a);
        TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->solicit);
        TEST_ASSERT_EQUAL_INT(F, IDEMIP_ND6_IO(work_a)->multicast);
    }
    nb_index(work_a, i);
    Nd6Cache.neighbor_confirm(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_ND6_IO(work_a)->probes, "a confirmation clears the unanswered probes");
}

// A STALE entry, a packet that makes it DELAY, then the MAX_UNICAST_SOLICIT unicast probes of PROBE,
// @p retrans_ms apart. Returns the millisecond the last probe's RetransTimer runs out.
static embed_u32 probe_out(embed_u8 *w, const embed_u8 *addr, embed_bool router, embed_u32 retrans_ms)
{
    const embed_u8 i = nb_set(w, addr, g_lladdr, IDEMIP_ND6_STALE, router, F, T);
    nb_index(w, i);
    Nd6Cache.neighbor_used(w);
    const embed_u32 base = IDEMIP_ND6_DELAY_FIRST_PROBE_MS;
    for (unsigned k = 0; k < IDEMIP_ND6_MAX_UNICAST_SOLICIT; k++)
    {
        at(w, base + (embed_u32)k * retrans_ms);
        Nd6.tick(w);
        TEST_ASSERT_TRUE(IDEMIP_ND6_IO(w)->solicit);
        TEST_ASSERT_FALSE(IDEMIP_ND6_IO(w)->multicast);
    }
    return base + (embed_u32)IDEMIP_ND6_MAX_UNICAST_SOLICIT * retrans_ms;
}

// RFC 4861 sec 7.3.3: the entry "SHOULD be deleted" once the probes go unanswered. RFC 7048 sec 3
// replaces the deletion with "a transition to the UNREACHABLE state", in which the entry "retains the
// link-layer address".
void test_an_unanswered_probe_deletes_the_entry_or_marks_it_unreachable(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    at(work_a, probe_out(work_a, g_addr_a, F, IDEMIP_ND6_RETRANS_TIMER_MS));
    Nd6.tick(work_a);
    if (IDEMIP_ENABLE_ND6_UNREACHABLE)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_UNREACHABLE, nb_state(work_a, g_addr_a));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);
    }
    else
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nb_find(work_a, g_addr_a));
    }
}

#if IDEMIP_ENABLE_ND6_UNREACHABLE
// --- RFC 7048, the UNREACHABLE state -------------------------------------------

// The entry that probe_out left UNREACHABLE, with its first multicast solicitation sent at @p now.
static embed_u8 to_unreachable(embed_u8 *w, const embed_u8 *addr, embed_bool router, embed_u32 retrans_ms,
                               embed_u32 *now)
{
    *now = probe_out(w, addr, router, retrans_ms);
    at(w, *now);
    Nd6.tick(w);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_ND6_IO(w)->solicit, "PROBE went to UNREACHABLE without a solicitation");
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_ND6_IO(w)->multicast, "an UNREACHABLE solicitation went unicast");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(addr, IDEMIP_ND6_IO(w)->target, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_UNREACHABLE, IDEMIP_ND6_IO(w)->state);
    return IDEMIP_ND6_IO(w)->neighbor;
}

// A packet through entry @p i at @p now.
static void used_at(embed_u8 *w, embed_u8 i, embed_u32 now)
{
    at(w, now);
    nb_index(w, i);
    Nd6Cache.neighbor_used(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(w)->status);
}

// The state table of RFC 7048 sec 3 moves PROBE to UNREACHABLE on a retransmit timeout, and each later timeout
// increases the timeout and sends a multicast solicitation. "The exponential backoff SHOULD be clamped at some
// reasonable maximum retransmit timeout, such as 60 seconds".
//
// RFC 8504 sec 5.4: "if a node transmits more than a certain number of packets, then it SHOULD use the exponential
// backoff of the retransmit timer, up to a certain threshold point."
//
// RFC 7048 sec 3: "it MUST switch to multicast Neighbor Solicitations within 60 seconds of the initial retransmission
// to be able to handle a link-layer address change for the target." RFC 7048 sec 4: "the implementation needs to follow
// the "SHOULD" in Section 3 to switch to multicast solutions within 60 seconds after the initial transmission." RFC
// 7048 sec 3: "If an implementation transmits more than MAX_UNICAST_SOLICIT/ MAX_MULTICAST_SOLICIT packets, then it
// SHOULD use the exponential backoff of the retransmit timer."
void test_an_unreachable_entry_multicasts_with_a_backoff_to_the_max_retrans_timer(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u32 now = 0u;
    const embed_u8 i = to_unreachable(work_a, g_addr_a, F, IDEMIP_ND6_RETRANS_TIMER_MS, &now);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_MAX_UNICAST_SOLICIT + 1u, IDEMIP_ND6_IO(work_a)->probes);

    embed_u32 timeout = IDEMIP_ND6_RETRANS_TIMER_MS;
    for (unsigned k = 0; k < 6u; k++)
    {
        timeout *= IDEMIP_ND6_BACKOFF_MULTIPLE;
        timeout = (timeout > IDEMIP_ND6_MAX_RETRANS_TIMER_MS) ? IDEMIP_ND6_MAX_RETRANS_TIMER_MS : timeout;
        used_at(work_a, i, now);
        at(work_a, now + timeout - 1u);
        Nd6.tick(work_a);
        TEST_ASSERT_FALSE_MESSAGE(IDEMIP_ND6_IO(work_a)->solicit, "a solicitation came inside the backoff");
        at(work_a, now + timeout);
        Nd6.tick(work_a);
        TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->solicit);
        TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->multicast);
        now += timeout;
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ND6_MAX_RETRANS_TIMER_MS, timeout);
}

// sec 3: "If there is no IPv6 packet sent using the UNREACHABLE NCE, then it is RECOMMENDED to stop the
// retransmits of the multicast NS until either the NCE is garbage collected or there are IPv6 packets
// sent using the NCE."
void test_an_unused_unreachable_entry_stops_soliciting_until_a_packet_uses_it(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u32 now = 0u;
    const embed_u8 i = to_unreachable(work_a, g_addr_a, F, IDEMIP_ND6_RETRANS_TIMER_MS, &now);
    now += 3600000u;
    at(work_a, now);
    Nd6.tick(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_ND6_IO(work_a)->solicit, "an entry no packet used kept soliciting");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_UNREACHABLE, nb_state(work_a, g_addr_a));

    used_at(work_a, i, now);
    Nd6.tick(work_a);
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->solicit);
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->multicast);
}

// The count of solicitations holds at the octet's ceiling, since an UNREACHABLE entry has no last one.
void test_the_unreachable_solicitation_count_holds_at_its_ceiling(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u32 now = 0u;
    const embed_u8 i = to_unreachable(work_a, g_addr_a, F, IDEMIP_ND6_RETRANS_TIMER_MS, &now);
    for (unsigned k = 0; k < 260u; k++)
    {
        used_at(work_a, i, now);
        now += IDEMIP_ND6_MAX_RETRANS_TIMER_MS;
        at(work_a, now);
        Nd6.tick(work_a);
        TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->solicit);
    }
    TEST_ASSERT_EQUAL_UINT8(0xFFu, IDEMIP_ND6_IO(work_a)->probes);
}

// RFC 4861 sec 7.3.3: "A node MUST NOT send Neighbor Solicitations to the same neighbor more frequently
// than once every RetransTimer milliseconds", so a RetransTimer above MAX_RETRANS_TIMER is the ceiling.
void test_a_retrans_timer_above_the_max_retrans_timer_is_the_backoff_ceiling(void)
{
    const embed_u32 retrans = IDEMIP_ND6_MAX_RETRANS_TIMER_MS + 40000u;
    Nd6.clear(work_a);
    at(work_a, 0u);
    IDEMIP_ND6_IO(work_a)->params_args = (Nd6ParamsArgs){0};
    IDEMIP_ND6_IO(work_a)->params_args.retrans_timer_ms = retrans;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    embed_u32 now = 0u;
    const embed_u8 i = to_unreachable(work_a, g_addr_a, F, retrans, &now);
    used_at(work_a, i, now);
    at(work_a, now + retrans - 1u);
    Nd6.tick(work_a);
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->solicit);
    at(work_a, now + retrans);
    Nd6.tick(work_a);
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->solicit);
}

// A router in the UNREACHABLE state answers, or a transport says that it works. A destination that went past it is
// looked at again with its next packet.
void test_an_unreachable_router_that_answers_gets_its_destinations_back(void)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(work_a);
    for (unsigned c = 0u; c < 2u; c++)
    {
        Nd6.clear(work_a);
        at(work_a, 0u);
        embed_u32 now = 0u;
        const embed_u8 i = to_unreachable(work_a, g_addr_b, T, IDEMIP_ND6_RETRANS_TIMER_MS, &now);
        nd->dest_args = (Nd6DestArgs){.dst = g_off,
                                      .next_hop = g_addr_a,
                                      .neighbor = IDEMIP_ND6_NONE,
                                      .chosen = EMBED_TRUE,
                                      .passed_over = EMBED_TRUE};
        Nd6Cache.dest_set(work_a);
        Nd6Cache.dest_find(work_a);
        TEST_ASSERT_FALSE(nd->look);
        if (c == 0u)
        {
            nb_set(work_a, g_addr_b, g_lladdr, IDEMIP_ND6_REACHABLE, T, T, T);
        }
        else
        {
            nb_index(work_a, i);
            Nd6Cache.neighbor_confirm(work_a);
        }
        TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_b));
        Nd6Cache.dest_find(work_a);
        TEST_ASSERT_TRUE(nd->look);
    }
}

// sec 3: "if the NCE for the router is in the UNREACHABLE state, it is not known to be reachable", so
// a router the host knows nothing of goes ahead of it.
void test_an_unreachable_router_is_not_known_to_be_reachable(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_b, 1800u); // no link-layer address advertised, so no cache entry exists
    const embed_u32 now = probe_out(work_a, g_addr_a, T, IDEMIP_ND6_RETRANS_TIMER_MS);
    rtr_set(work_a, g_addr_a, 1800u);
    IDEMIP_ND6_IO(work_a)->router_args.dst = EMBED_NULL;
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "a router in PROBE is probably reachable");

    at(work_a, now);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_UNREACHABLE, nb_state(work_a, g_addr_a));
    IDEMIP_ND6_IO(work_a)->router_args.dst = EMBED_NULL;
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "an UNREACHABLE router went ahead of one of unknown reachability");
}

// sec 4: the entry goes UNREACHABLE "and as a result explore alternate next hops", so the Destination
// Cache entries through it go and next-hop determination runs again.
void test_an_entry_that_goes_unreachable_drops_the_destinations_through_it(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u32 now = probe_out(work_a, g_addr_a, F, IDEMIP_ND6_RETRANS_TIMER_MS);
    const embed_u8 *dst = nth(0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = dst;
    io->dest_args.next_hop = g_addr_a;
    io->dest_args.pmtu = 1500u;
    io->dest_args.neighbor = io->neighbor;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    io->dest_args.dst = dst;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    at(work_a, now);
    Nd6.tick(work_a);
    io->dest_args.dst = dst;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a destination kept its UNREACHABLE next hop");
}

// sec 3: "An implementation MAY prefer garbage collecting UNREACHABLE NCEs over other NCEs." One that
// holds a queued frame keeps it, so a full cache with only that one is BUSY.
void test_a_full_cache_reclaims_an_unreachable_entry_that_holds_no_frame(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u32 now = 0u;
    const embed_u8 i = to_unreachable(work_a, g_addr_a, F, IDEMIP_ND6_RETRANS_TIMER_MS, &now);
    push(work_a, i, 7u, 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    for (unsigned k = 0; k + 1u < IDEMIP_ND6_NUM_NEIGHBORS; k++)
    {
        nb_set(work_a, nth(k), g_lladdr2, (k == 0u) ? IDEMIP_ND6_STALE : IDEMIP_ND6_REACHABLE, F, F, T);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, nth(0u)));
    const embed_u8 stale = IDEMIP_ND6_IO(work_a)->neighbor;
    nb_index(work_a, stale);
    Nd6Cache.neighbor_used(work_a);
    nb_set(work_a, nth(20u), g_lladdr2, IDEMIP_ND6_STALE, F, F, T);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status,
                                  "an entry with a queued frame was reclaimed");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, i));
    nb_set(work_a, nth(20u), g_lladdr2, IDEMIP_ND6_STALE, F, F, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, nb_find(work_a, g_addr_a),
                                  "the UNREACHABLE entry was not the one reclaimed");
}

// sec 3: "Apart from the use of multicast NS instead of unicast NS, and the exponential backoff of the
// timer, the UNREACHABLE state works the same as the current PROBE state." For "NA, Solicited=1,
// Override=0. Different link-layer address than cached" "the NCE would be unchanged", and a solicited
// advertisement makes it REACHABLE.
void test_an_unreachable_entry_takes_advertisements_as_probe_does(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u32 now = 0u;
    (void)to_unreachable(work_a, g_addr_a, F, IDEMIP_ND6_RETRANS_TIMER_MS, &now);
    nb_set(work_a, g_addr_a, g_lladdr2, IDEMIP_ND6_STALE, F, T, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_UNREACHABLE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_lladdr, IDEMIP_ND6_IO(work_a)->lladdr, IDEMIP_MAC_LEN);

    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, F, T, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->probes);
}
#endif

// --- the queued frames, sec 7.2.2 --------------------------------------------

// RFC 4861 sec 7.2.2: "the sender MUST, for each neighbor, retain a small queue of packets waiting
// for address resolution to complete... Once address resolution completes, the node transmits any
// queued packets." The queue is in arrival order, and an empty one ends the drain.
void test_queued_frames_come_back_in_arrival_order(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u8 i = nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);

    push(work_a, i, 7u, 100u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IDEMIP_ND6_IO(work_a)->len, "nothing was evicted, so no descriptor came back");
    push(work_a, i, 8u, 200u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, i));
    TEST_ASSERT_EQUAL_UINT16(7u, IDEMIP_ND6_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_UINT16(100u, IDEMIP_ND6_IO(work_a)->len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, i));
    TEST_ASSERT_EQUAL_UINT16(8u, IDEMIP_ND6_IO(work_a)->desc);
    TEST_ASSERT_EQUAL_UINT16(200u, IDEMIP_ND6_IO(work_a)->len);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pop(work_a, i));
}

// RFC 4861 sec 7.2.2: "When a queue overflows, the new arrival SHOULD replace the oldest entry." The
// replaced descriptor comes back so the caller unpins it.
//
// RFC 4861 sec 7.2.2: "the number of queued packets per neighbor SHOULD be limited to some small value."
void test_a_full_queue_replaces_the_oldest_and_hands_its_descriptor_back(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u8 i = nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);

    for (unsigned k = 0; k < IDEMIP_ND6_PENDING; k++)
    {
        push(work_a, i, (embed_u16)(10u + k), (embed_u16)(100u + k));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }
    push(work_a, i, 99u, 999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(10u, IDEMIP_ND6_IO(work_a)->desc, "the oldest descriptor is handed back");
    TEST_ASSERT_EQUAL_UINT16(100u, IDEMIP_ND6_IO(work_a)->len);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pop(work_a, i));
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(11u, IDEMIP_ND6_IO(work_a)->desc, "the second arrival is now the oldest");
}

// RFC 4861 sec 7.2.2: on failed resolution the sender "MUST return ICMP destination unreachable
// indications with code 3 (Address Unreachable) for each packet queued awaiting address resolution",
// so every queued descriptor comes back before the entry goes.
void test_removing_a_neighbor_hands_back_every_queued_descriptor_first(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u8 i = nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    push(work_a, i, 21u, 300u);
    push(work_a, i, 22u, 400u);

    nb_index(work_a, i);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(21u, IDEMIP_ND6_IO(work_a)->desc);

    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(22u, IDEMIP_ND6_IO(work_a)->desc);

    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nb_find(work_a, g_addr_a));
}

// A sweep that fails address resolution hands back each queued descriptor before it deletes the
// entry, so no pinned descriptor is lost (RFC 4861 sec 7.2.2, PLAN sec 3.5).
void test_a_failed_resolution_releases_its_queued_descriptor_before_deleting_the_entry(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    embed_u8 i = nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    push(work_a, i, 31u, 500u);

    for (unsigned k = 0; k < IDEMIP_ND6_MAX_MULTICAST_SOLICIT; k++)
    {
        at(work_a, (embed_u32)k * IDEMIP_ND6_RETRANS_TIMER_MS);
        Nd6.tick(work_a);
    }
    at(work_a, (embed_u32)IDEMIP_ND6_MAX_MULTICAST_SOLICIT * IDEMIP_ND6_RETRANS_TIMER_MS);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(31u, IDEMIP_ND6_IO(work_a)->desc, "the pinned descriptor comes back");
    TEST_ASSERT_EQUAL_UINT16(500u, IDEMIP_ND6_IO(work_a)->len);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, nb_find(work_a, g_addr_a), "the entry outlives its queue by one sweep");

    at(work_a, (embed_u32)(IDEMIP_ND6_MAX_MULTICAST_SOLICIT + 1u) * IDEMIP_ND6_RETRANS_TIMER_MS);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nb_find(work_a, g_addr_a));
}

// --- the prefix list, sec 6.3.4 and RFC 5942 ---------------------------------

// RFC 4861 sec 6.3.4: "If the prefix is not already present in the Prefix List, and the Prefix
// Information option's Valid Lifetime field is non-zero, create a new entry for the prefix and
// initialize its invalidation timer to the Valid Lifetime value".
void test_a_prefix_with_a_non_zero_lifetime_is_installed_and_makes_its_addresses_on_link(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->prefix);
    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_in64));
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->prefix);
}

// RFC 4861 sec 6.3.4: "If the Prefix Information option's Valid Lifetime field is zero, and the
// prefix is not present in the host's Prefix List, silently ignore the option."
void test_a_zero_lifetime_on_an_unlisted_prefix_is_silently_ignored(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 0u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->prefix);
    TEST_ASSERT_EQUAL_INT(F, on_link_of(work_a, g_in64));
}

// RFC 4861 sec 6.3.4: a prefix already listed has its timer reset, and "If the new Lifetime value is
// zero, time-out the prefix immediately (see Section 6.3.5)."
void test_a_zero_lifetime_times_out_a_listed_prefix(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_in64));

    pfx_set(work_a, g_pfx64, 64u, 0u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(F, on_link_of(work_a, g_in64));
}

// RFC 4861 sec 6.3.4: "If the prefix is already present in the host's Prefix List as the result of a
// previously received advertisement, reset its invalidation timer to the Valid Lifetime value".
void test_a_second_advertisement_resets_the_invalidation_timer(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 10u, T);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->prefix);

    at(work_a, 9000u);
    pfx_set(work_a, g_pfx64, 64u, 10u, T);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_ND6_IO(work_a)->prefix, "the same prefix reuses its entry");

    at(work_a, 10000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(T, on_link_of(work_a, g_in64), "the reset timer has not expired yet");
    at(work_a, 19000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(F, on_link_of(work_a, g_in64));
}

// RFC 5942 sec 4 rule 2: "if the RA advertises a prefix with the on-link (L) bit set and later the
// Valid Lifetime expires, the host MUST then consider addresses of the prefix to be off-link".
//
// RFC 5942 sec 4: "the host MUST then consider addresses of the prefix to be off-link"
// RFC 5942 sec 4: "the host MUST then update its Prefix List with respect to the entry."
void test_an_expired_prefix_makes_its_addresses_off_link_again(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 2u, T);
    at(work_a, 1999u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_in64));
    at(work_a, 2000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(F, on_link_of(work_a, g_in64));
}

// RFC 9915 sec 18.2.12: "A change is considered significant when one or more on-link prefixes are added and/or one or
// more existing on-link prefixes are deprecated."
void test_the_prefix_list_tells_of_a_change(void)
{
    static const struct
    {
        embed_u32 valid_s;
        embed_u32 preferred_s;
        embed_bool changed;
    } rows[] = {{0u, 0u, EMBED_FALSE},  {100u, 50u, EMBED_TRUE}, {100u, 60u, EMBED_FALSE},
                {100u, 0u, EMBED_TRUE}, {100u, 0u, EMBED_FALSE}, {100u, 9u, EMBED_FALSE},
                {0u, 0u, EMBED_TRUE},   {100u, 0u, EMBED_TRUE},  {100u, 100u, EMBED_FALSE}};
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    for (embed_word i = 0u; i < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); i++)
    {
        if (i == 7u)
        {
            io->tick_args.now_ms = 1u;
            Nd6.tick(work_a); // the prefix with a Valid Lifetime of 0 goes
        }
        io->prefix_args = (Nd6PrefixArgs){.prefix = g_pfx64,
                                          .prefix_len = 64u,
                                          .lifetime_s = rows[i].valid_s,
                                          .preferred_s = rows[i].preferred_s,
                                          .on_link = EMBED_TRUE};
        Nd6.prefix_set(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        TEST_ASSERT_EQUAL(rows[i].changed, io->changed);
    }
}

// RFC 4861 sec 5.1: the Prefix List has "a special 'infinity' timer value" that "specifies that a
// prefix remains valid forever", and sec 4.6.2 spells it as all one bits.
void test_an_infinite_lifetime_prefix_never_expires(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, IDEMIP_ND6_LIFETIME_INFINITE, T);
    at(work_a, 0xF0000000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_in64));
}

// RFC 4861 sec 6.3.4: "If the prefix is the link-local prefix, silently ignore the Prefix Information
// option." sec 5.1 keeps it on the list anyway: "The link-local prefix is considered to be on the
// prefix list with an infinite invalidation timer regardless of whether routers are advertising a
// prefix for it."
//
// RFC 4861 sec 4.6.2: "A router SHOULD NOT send a prefix option for the link-local prefix and a host SHOULD ignore such
// a prefix option."
// RFC 4861 sec 5.1: "Received Router Advertisements SHOULD NOT modify the invalidation timer for the link-local
// prefix."
void test_the_link_local_prefix_is_ignored_as_an_option_and_on_link_regardless(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_addr_a, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->prefix,
                                    "sec 6.3.4 silently ignores the link-local prefix option");
    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_addr_b));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->prefix,
                                    "sec 5.1's permanent entry is not one of the table's");
}

// RFC 4861 sec 5.2: "The sender performs a longest prefix match against the Prefix List to determine
// whether the packet's destination is on- or off-link."
void test_the_longest_matching_prefix_wins(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx32, 32u, 1800u, T);
    embed_u8 shorter = IDEMIP_ND6_IO(work_a)->prefix;
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    embed_u8 longer = IDEMIP_ND6_IO(work_a)->prefix;
    TEST_ASSERT_NOT_EQUAL_UINT8(shorter, longer);

    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_in64));
    TEST_ASSERT_EQUAL_UINT8(longer, IDEMIP_ND6_IO(work_a)->prefix);

    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_in32));
    TEST_ASSERT_EQUAL_UINT8(shorter, IDEMIP_ND6_IO(work_a)->prefix);
}

// RFC 5942 sec 3 point 2: "a destination is assumed to be off-link, unless there is explicit
// information indicating that it is on-link", and sec 4 rule 1 forbids inventing one.
//
// RFC 5942 sec 4: "A correctly implemented IPv6 host MUST adhere to the following rules: 1."
// RFC 5942 sec 4: "Implementations compliant with [RFC4861] MUST adhere to the following rules."
// RFC 5942 sec 4: "The host MUST NOT assume that all destinations are on-link."
void test_an_address_with_no_on_link_information_is_off_link(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(F, on_link_of(work_a, g_off));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->prefix);
}

// RFC 4861 sec 6.3.4: "a Prefix Information option with the on-link flag set to zero conveys no
// information concerning on-link determination and MUST NOT be interpreted to mean that addresses
// covered by the prefix are off-link."
//
// RFC 7084 sec 4.2: "The IPv6 CE router MUST follow the recommendations in Section 4 of [RFC5942], and in particular
// the handling of the L flag in the Router Advertisement Prefix Information option."
void test_a_prefix_without_the_l_flag_conveys_no_on_link_information(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 64u, 1800u, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(F, on_link_of(work_a, g_in64));
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_in64));
    pfx_set(work_a, g_pfx64, 64u, 1800u, F);
    TEST_ASSERT_EQUAL_INT_MESSAGE(T, on_link_of(work_a, g_in64), "an option with no L flag made the prefix off-link");
}

// RFC 4861 sec 5.2: "For multicast packets, the next-hop is always the (multicast) destination
// address and is considered to be on-link."
void test_a_multicast_destination_is_on_link(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(T, on_link_of(work_a, g_mcast));
}

// RFC 4861 sec 4.6.2: the Prefix Length "value ranges from 0 to 128". A wider one is a bad argument.
void test_a_prefix_length_past_128_is_refused(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pfx_set(work_a, g_pfx64, 129u, 1800u, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
}

// --- the default router list, sec 6.3.4 and sec 6.3.6 ------------------------

// RFC 4861 sec 6.3.4: "If the address is not already present in the host's Default Router List, and
// the advertisement's Router Lifetime is non-zero, create a new entry in the list." With a Source
// Link-Layer Address option the same section reaches the Neighbor Cache too: "the link-layer address
// SHOULD be recorded in the Neighbor Cache entry for the router (creating an entry if necessary) and
// the IsRouter flag in the Neighbor Cache entry MUST be set to TRUE... If a Neighbor Cache entry is
// created for the router, its reachability state MUST be set to STALE."
void test_a_router_advertising_its_link_layer_address_is_listed_and_cached_stale(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->router);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_INT_MESSAGE(T, IDEMIP_ND6_IO(work_a)->is_router, "sec 6.3.4 sets IsRouter TRUE");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_STALE, IDEMIP_ND6_IO(work_a)->state,
                                  "a cache entry created for a router MUST be set to STALE");
}

// RFC 4861 sec 7.2: "It is possible that a host may receive a solicitation, a router advertisement,
// or a Redirect message without a link-layer address option included. These messages MUST NOT create
// or update neighbor cache entries, except with respect to the IsRouter flag as specified in Sections
// 6.3.4 and 7.2.5. If a Neighbor Cache entry does not exist for the source of such a message, Address
// Resolution will be required before unicast communications with that address can begin."
//
// sec 4.2 permits the omission "to facilitate in-bound load balancing over replicated interfaces", so
// the router is still listed - sec 6.3.4 keeps the Default Router List in terms of addresses, and
// requires a host to "retain at least two router addresses". Without this, one advertisement per
// source fills the Neighbor Cache with entries that hold no link-layer address.
void test_a_router_advertising_no_link_layer_address_is_listed_without_a_cache_entry(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_ND6_IO(work_a)->router,
                                    "sec 6.3.4 lists the router whether or not it advertised an address");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, nb_find(work_a, g_addr_a),
                                  "sec 7.2 forbids an advertisement with no link-layer address option "
                                  "from creating a neighbor cache entry");

    // It is still the router the selection returns, and the next hop is its address, which is what
    // address resolution then runs on.
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->router);
    TEST_ASSERT_NOT_NULL_MESSAGE(IDEMIP_ND6_IO(work_a)->next_hop, "the selected router named no next hop");
    TEST_ASSERT_EQUAL_MEMORY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// A later advertisement that does carry the option fills in the cache entry sec 7.2 held back.
void test_a_later_advertisement_with_a_link_layer_address_fills_the_cache_entry(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nb_find(work_a, g_addr_a));

    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_ND6_IO(work_a)->router, "the router was listed twice");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, g_addr_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ND6_STALE, IDEMIP_ND6_IO(work_a)->state);
    TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->is_router);
}

// RFC 4861 sec 6.3.4 conditions creation on a non-zero Router Lifetime, so a zero one on a router
// that is not listed creates nothing at all.
//
// RFC 4861 sec 4.2: "A Lifetime of 0 indicates that the router is not a default router and SHOULD NOT appear on the
// default router list."
void test_a_zero_lifetime_on_an_unlisted_router_creates_nothing(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->router);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, nb_find(work_a, g_addr_a), "no Neighbor Cache entry is created either");
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
}

// RFC 4861 sec 6.3.4: "If the address is already present in the host's Default Router List and the
// received Router Lifetime value is zero, immediately time-out the entry as specified in Section
// 6.3.5."
void test_a_zero_lifetime_times_out_a_listed_router(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 1800u);
    rtr_set(work_a, g_addr_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
}

// RFC 4861 sec 6.3.5: "Whenever the Lifetime of an entry in the Default Router List expires, that
// entry is discarded."
void test_a_router_lifetime_expires_the_entry(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 2u);
    at(work_a, 1999u);
    Nd6.tick(work_a);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    at(work_a, 2000u);
    Nd6.tick(work_a);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
}

// RFC 4861 sec 6.3.5: "When removing a router from the Default Router list, the node MUST update the
// Destination Cache in such a way that all entries using the router perform next-hop determination
// again rather than continue sending traffic to the (deleted) router."
void test_removing_a_router_makes_its_destinations_redo_next_hop_determination(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, g_addr_a));
    embed_u8 ni = IDEMIP_ND6_IO(work_a)->neighbor;

    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    IDEMIP_ND6_IO(work_a)->dest_args.next_hop = g_addr_a;
    IDEMIP_ND6_IO(work_a)->dest_args.pmtu = 1500u;
    IDEMIP_ND6_IO(work_a)->dest_args.neighbor = ni;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    rtr_set(work_a, g_addr_a, 0u);
    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "the destination must redo next-hop determination");
}

// RFC 4861 sec 6.3.6 rule 1: "Routers that are reachable or probably reachable (i.e., in any state
// other than INCOMPLETE) SHOULD be preferred over routers whose reachability is unknown or suspect
// (i.e., in the INCOMPLETE state, or for which no Neighbor Cache entry exists)."
void test_select_prefers_a_router_that_is_not_incomplete(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 1800u); // no link-layer address advertised, so no cache entry exists
    nb_set(work_a, g_addr_b, g_lladdr2, IDEMIP_ND6_STALE, T, F, T);
    rtr_set(work_a, g_addr_b, 1800u);

    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "the STALE router is preferred over the INCOMPLETE one");
}

// RFC 4861 sec 6.3.6 rule 1 also prefers the one known reachable, since REACHABLE is the only state
// that means "Positive confirmation was received within the last ReachableTime milliseconds"
// (sec 7.3.2).
void test_select_prefers_a_reachable_router_over_a_stale_one(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_STALE, T, F, T);
    rtr_set(work_a, g_addr_a, 1800u);
    nb_set(work_a, g_addr_b, g_lladdr2, IDEMIP_ND6_REACHABLE, T, F, T);
    rtr_set(work_a, g_addr_b, 1800u);

    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4861 sec 6.3.6 rule 2: "When no routers on the list are known to be reachable or probably
// reachable, routers SHOULD be selected in a round-robin fashion, so that subsequent requests for a
// default router do not return the same router until all other routers have been selected."
void test_select_round_robins_among_routers_of_unknown_reachability(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 1800u);
    rtr_set(work_a, g_addr_b, 1800u);

    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    embed_u8 first = IDEMIP_ND6_IO(work_a)->router;
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    embed_u8 second = IDEMIP_ND6_IO(work_a)->router;
    TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(first, second, "a second request must not return the same router");
}

#if IDEMIP_ENABLE_ND6_LOAD_SHARING
// The router that a destination takes. The last octets of the destination are the number.
static embed_u8 share_of(embed_u16 number, embed_u32 share_key)
{
    embed_u8 dst[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = dst, .src = g_off, .bytes = EMBED_SIZEOF(dst));
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = dst + 14u, .val = number, .width = MMGR_ENDIAN_16);
    IDEMIP_ND6_IO(work_a)->router_args.dst = dst;
    IDEMIP_ND6_IO(work_a)->router_args.src = EMBED_NULL;
    IDEMIP_ND6_IO(work_a)->router_args.share_key = share_key;
    Nd6.router_select(work_a);
    IDEMIP_ND6_IO(work_a)->router_args.dst = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    return IDEMIP_ND6_IO(work_a)->router;
}

static void two_routers(IdemIpNd6State state_a, IdemIpNd6State state_b)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, state_a, T, F, T);
    rtr_set(work_a, g_addr_a, 1800u);
    nb_set(work_a, g_addr_b, g_lladdr2, state_b, T, F, T);
    rtr_set(work_a, g_addr_b, 1800u);
}

// RFC 4311 sec 2: a host "SHOULD support choosing using some method that distributes load for different
// destinations among the equivalent routers", and "traffic for a given destination address will use the same
// router over time". A REACHABLE router and a STALE one are equivalent, as RFC 4861 sec 6.3.6 rule 1 has them.
//
// RFC 8504 sec 5.4: "additional recommendations on how to select from a set of available routers. [RFC4311] SHOULD
// be supported."
//
// RFC 4311 sec 2: "a host that does attempt to distribute load among routers SHOULD use a hash-based scheme that takes
// (at least) the destination IP address into account"
void test_the_load_goes_to_each_of_two_equivalent_routers(void)
{
    static const IdemIpNd6State states[2] = {IDEMIP_ND6_REACHABLE, IDEMIP_ND6_STALE};
    for (embed_word s = 0u; s < 2u; s++)
    {
        two_routers(IDEMIP_ND6_REACHABLE, states[s]);
        embed_u16 took[2] = {0u, 0u};
        for (embed_u16 n = 0u; n < 256u; n++)
        {
            const embed_u8 router = share_of(n, 0x5EED1234u);
            TEST_ASSERT_LESS_THAN_UINT8(2u, router);
            took[router]++;
            TEST_ASSERT_EQUAL_UINT8_MESSAGE(router, share_of(n, 0x5EED1234u), "a destination changed its router");
        }
        TEST_ASSERT_GREATER_THAN_UINT16(96u, took[0]);
        TEST_ASSERT_GREATER_THAN_UINT16(96u, took[1]);
    }
}

// sec 3: "the more unpredictable the hash is, the harder it becomes" to load one router. Another key divides the
// destinations another way.
void test_the_share_key_moves_the_destinations(void)
{
    two_routers(IDEMIP_ND6_REACHABLE, IDEMIP_ND6_REACHABLE);
    embed_u16 moved = 0u;
    for (embed_u16 n = 0u; n < 256u; n++)
    {
        moved = (embed_u16)(moved + ((share_of(n, 1u) != share_of(n, 2u)) ? 1u : 0u));
    }
    TEST_ASSERT_GREATER_THAN_UINT16(64u, moved);
    TEST_ASSERT_LESS_THAN_UINT16(192u, moved);
}

// Only routers that tie share the load: a router of a higher preference, or the one that is not suspect, takes
// each destination.
void test_routers_that_do_not_tie_share_nothing(void)
{
    two_routers(IDEMIP_ND6_REACHABLE, IDEMIP_ND6_STALE);
    IDEMIP_ND6_IO(work_a)->router_args.prf = 1u;
    rtr_set(work_a, g_addr_b, 1800u);
    IDEMIP_ND6_IO(work_a)->router_args.prf = 0u;
    for (embed_u16 n = 0u; n < 64u; n++)
    {
        TEST_ASSERT_EQUAL_UINT8(1u, share_of(n, 0u));
    }
    two_routers(IDEMIP_ND6_STALE, IDEMIP_ND6_INCOMPLETE);
    for (embed_u16 n = 0u; n < 64u; n++)
    {
        TEST_ASSERT_EQUAL_UINT8(0u, share_of(n, 0u));
    }
}
#endif

// RFC 5942 sec 4 rule 4c: with an empty Default Router List and no other on-link information "the
// host should send an ICMPv6 Destination Unreachable indication", which is an answer rather than a
// condition to retry.
void test_select_on_an_empty_default_router_list_is_an_error(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->router);
    TEST_ASSERT_NULL(IDEMIP_ND6_IO(work_a)->next_hop);
}

// --- the destination cache, sec 5.1, sec 5.2 and sec 8.3 ---------------------

// RFC 4861 sec 5.1: "the Destination Cache maps a destination IP address to the IP address of the
// next-hop neighbor", and stores with it "the Path MTU (PMTU)".
void test_a_destination_maps_to_its_next_hop_and_path_mtu(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    IDEMIP_ND6_IO(work_a)->dest_args.next_hop = g_addr_a;
    IDEMIP_ND6_IO(work_a)->dest_args.pmtu = 1400u;
    IDEMIP_ND6_IO(work_a)->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT16(1400u, IDEMIP_ND6_IO(work_a)->pmtu);
}

// RFC 4861 sec 8.3: "A host receiving a valid redirect SHOULD update its Destination Cache
// accordingly so that subsequent traffic goes to the specified target." sec 5.2 keeps the rest of the
// entry: "it is generally beneficial to retain such cached information as the PMTU".
void test_a_redirect_revises_the_next_hop_and_keeps_the_path_mtu(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    IDEMIP_ND6_IO(work_a)->dest_args.next_hop = g_addr_a;
    IDEMIP_ND6_IO(work_a)->dest_args.pmtu = 1400u;
    IDEMIP_ND6_IO(work_a)->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(work_a);
    embed_u8 first = IDEMIP_ND6_IO(work_a)->destination;

    IDEMIP_ND6_IO(work_a)->dest_args.next_hop = g_addr_b;
    IDEMIP_ND6_IO(work_a)->dest_args.pmtu = 0u;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(first, IDEMIP_ND6_IO(work_a)->destination, "the same destination reuses its entry");
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1400u, IDEMIP_ND6_IO(work_a)->pmtu, "a zero PMTU leaves the held one alone");
}

// --- the Redirect, sec 8.1 and sec 8.3 ----------------------------------------

// A Redirect from @p src that sends @p dst to @p target, in g_redirect. Its Redirected Header names
// g_in64 as the source of the packet, the source that route_off_link_through_a pairs g_off with.
static embed_u8 g_redirect[IDEMIP_ICMP6_RD_HDR_LEN];

static IdemIpStatus redirect_pair(embed_u8 *w, const embed_u8 *src, const embed_u8 *target, const embed_u8 *dst,
                                  const embed_u8 *pair_src)
{
    mmgr_buf_zero(g_redirect, EMBED_SIZEOF(g_redirect));
    g_redirect[0] = (embed_u8)IDEMIP_ICMP6_REDIRECT;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_redirect + IDEMIP_ICMP6_OFF_RD_TARGET, .at = target,
               .size = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = g_redirect + IDEMIP_ICMP6_OFF_RD_DEST, .at = dst,
               .size = IDEMIP_IP6_ADDR_LEN);
    IDEMIP_ND6_IO(w)->redirect_args.src = src;
    IDEMIP_ND6_IO(w)->redirect_args.msg = g_redirect;
    IDEMIP_ND6_IO(w)->redirect_args.redirected_src = pair_src;
    IDEMIP_ND6_IO(w)->redirect_args.len = EMBED_SIZEOF(g_redirect);
    Nd6.redirect(w);
    return IDEMIP_ND6_IO(w)->status;
}

static IdemIpStatus redirect(embed_u8 *w, const embed_u8 *src, const embed_u8 *target, const embed_u8 *dst)
{
    return redirect_pair(w, src, target, dst, g_in64);
}

// g_off goes through the router at g_addr_a, with a PMTU of 1400, from the source g_in64.
static void route_off_link_through_a(embed_u8 *w)
{
    Nd6.clear(w);
    at(w, 0u);
    IDEMIP_ND6_IO(w)->dest_args.src = g_in64;
    IDEMIP_ND6_IO(w)->dest_args.dst = g_off;
    IDEMIP_ND6_IO(w)->dest_args.next_hop = g_addr_a;
    IDEMIP_ND6_IO(w)->dest_args.pmtu = 1400u;
    IDEMIP_ND6_IO(w)->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(w)->status);
}

// sec 8.3: a valid Redirect to a router sends the destination to that router, and sets IsRouter for
// it. The PMTU stays.
//
// RFC 4861 sec 8.3: "A host receiving a valid redirect SHOULD update its Destination Cache accordingly so that
// subsequent traffic goes to the specified target."
void test_a_valid_redirect_to_a_router_revises_the_next_hop(void)
{
    route_off_link_through_a(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect(work_a, g_addr_a, g_addr_b, g_off));
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->is_router);
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->on_link);

    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT16(1400u, IDEMIP_ND6_IO(work_a)->pmtu);
}

// sec 8.3: "If the Target and Destination Addresses are the same, the host MUST treat the Target as
// on-link." The Target is then no router that the Redirect can name.
//
// RFC 4861 sec 8.1: "A host MUST NOT consider a redirect invalid just because the Target Address of the redirect is not
// covered under one of the link's prefixes."
void test_a_redirect_to_the_destination_itself_makes_it_on_link(void)
{
    route_off_link_through_a(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect(work_a, g_addr_a, g_off, g_off));
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->on_link);
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->is_router);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_off, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// sec 8.1: "A host MUST silently discard any received Redirect message that does not satisfy all of
// the following validity checks". Each case below fails one check, and the cache keeps its next hop.
void test_a_redirect_that_fails_a_validity_check_changes_nothing(void)
{
    static const embed_u8 global_router[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0,
                                                                0,    0,    0,    0,    0, 0, 0, 0x01};
    static const embed_u8 group[IDEMIP_IP6_ADDR_LEN] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};

    // "IP Source Address is a link-local address."
    route_off_link_through_a(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect(work_a, global_router, g_addr_b, g_off));
    // "The IP source address of the Redirect is the same as the current first-hop router".
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect(work_a, g_addr_b, g_addr_b, g_off));
    // "The ICMP Destination Address field in the redirect message does not contain a multicast address."
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect(work_a, g_addr_a, g_addr_b, group));
    // "The ICMP Target Address is either a link-local address ... or the same as the ICMP Destination
    // Address".
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect(work_a, g_addr_a, global_router, g_off));

    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "an invalid Redirect moved the next hop");
}

// A destination with no Destination Cache entry and no router has no first hop, so a Redirect for
// it fails the first-hop check. A short Redirect fails before any field is read.
void test_a_redirect_for_an_unrouted_destination_or_a_short_one_is_refused(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect(work_a, g_addr_a, g_addr_b, g_off));

    route_off_link_through_a(work_a);
    IDEMIP_ND6_IO(work_a)->redirect_args.len = (embed_word)IDEMIP_ICMP6_RD_HDR_LEN - 1u;
    Nd6.redirect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
}

// A Redirect with no source address or no message gives the entry nothing to check, so it is
// refused.
void test_a_redirect_with_no_source_or_no_message_is_refused(void)
{
    route_off_link_through_a(work_a);
    IDEMIP_ND6_IO(work_a)->redirect_args.src = EMBED_NULL;
    IDEMIP_ND6_IO(work_a)->redirect_args.msg = g_redirect;
    IDEMIP_ND6_IO(work_a)->redirect_args.len = EMBED_SIZEOF(g_redirect);
    Nd6.redirect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);

    IDEMIP_ND6_IO(work_a)->redirect_args.src = g_addr_a;
    IDEMIP_ND6_IO(work_a)->redirect_args.msg = EMBED_NULL;
    Nd6.redirect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
}

// A Redirect for one destination changes the Destination Cache entry of that destination, and no
// entry for another destination ahead of it in the cache.
void test_a_redirect_passes_over_the_entry_of_another_destination(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    const embed_u8 *other = nth(0u);
    IDEMIP_ND6_IO(work_a)->dest_args.src = g_in64;
    IDEMIP_ND6_IO(work_a)->dest_args.dst = other;
    IDEMIP_ND6_IO(work_a)->dest_args.next_hop = g_addr_a;
    IDEMIP_ND6_IO(work_a)->dest_args.pmtu = 1280u;
    IDEMIP_ND6_IO(work_a)->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(work_a);
    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    IDEMIP_ND6_IO(work_a)->dest_args.next_hop = g_addr_a;
    IDEMIP_ND6_IO(work_a)->dest_args.pmtu = 1400u;
    Nd6Cache.dest_set(work_a);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect(work_a, g_addr_a, g_addr_b, g_off));
    TEST_ASSERT_EQUAL_UINT16(1400u, IDEMIP_ND6_IO(work_a)->pmtu);
    IDEMIP_ND6_IO(work_a)->dest_args.dst = other;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "a Redirect for one destination moved the next hop of another");
}

// RFC 4861 sec 5.2: "When the sending node has a packet to send, it first examines the Destination
// Cache. If no entry exists for the destination, next-hop determination is invoked".
void test_finding_an_unknown_destination_is_an_error(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    IDEMIP_ND6_IO(work_a)->dest_args.dst = g_off;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->destination);
    TEST_ASSERT_NULL(IDEMIP_ND6_IO(work_a)->next_hop);
}

// --- the host variables, sec 6.3.2 and sec 6.3.4 -----------------------------

// RFC 4861 sec 6.3.4: "If the received Cur Hop Limit value is non-zero, the host SHOULD set its
// CurHopLimit variable to the received value", the same for Reachable Time and Retrans Timer, and an
// unspecified field "should be ignored and the host should continue using whatever value it is
// already using".
//
// RFC 4862 sec 5.6: "if there is no security difference, the most recently obtained values SHOULD have precedence over
// information learned earlier."
void test_an_unspecified_field_leaves_the_host_variable_alone(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->params_args.cur_hop_limit = 60u;
    io->params_args.retrans_timer_ms = 2000u;
    io->params_args.reachable_time_ms = 20000u;
    io->params_args.link_mtu = 1400u;
    io->params_args.rand = 0u;
    io->params_args.managed = T;
    io->params_args.other = F;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8(60u, io->cur_hop_limit);
    TEST_ASSERT_EQUAL_UINT32(2000u, io->retrans_ms);
    TEST_ASSERT_EQUAL_UINT32(1400u, io->link_mtu);
    TEST_ASSERT_EQUAL_INT(T, io->managed);

    io->params_args.cur_hop_limit = 0u;
    io->params_args.retrans_timer_ms = 0u;
    io->params_args.reachable_time_ms = 0u;
    io->params_args.link_mtu = 0u;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT8(60u, io->cur_hop_limit);
    TEST_ASSERT_EQUAL_UINT32(2000u, io->retrans_ms);
    TEST_ASSERT_EQUAL_UINT32(1400u, io->link_mtu);

    // A later value takes the place of the one before it.
    io->params_args.cur_hop_limit = 50u;
    io->params_args.retrans_timer_ms = 3000u;
    io->params_args.link_mtu = 1450u;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT8(50u, io->cur_hop_limit);
    TEST_ASSERT_EQUAL_UINT32(3000u, io->retrans_ms);
    TEST_ASSERT_EQUAL_UINT32(1450u, io->link_mtu);
}

// RFC 4861 sec 6.3.2: ReachableTime "should be a uniformly distributed random value between
// MIN_RANDOM_FACTOR and MAX_RANDOM_FACTOR times BaseReachableTime milliseconds". sec 10 prints those
// as .5 and 1.5, so the low end of the draw is the base halved and the high end is one base above it.
void test_reachable_time_is_drawn_between_the_two_random_factors(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->params_args.cur_hop_limit = 0u;
    io->params_args.retrans_timer_ms = 0u;
    io->params_args.link_mtu = 0u;

    io->params_args.reachable_time_ms = 30000u;
    io->params_args.rand = 0u;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(IDEMIP_ND6_MIN_RANDOM(30000u), io->reachable_ms,
                                     "the smallest word draws MIN_RANDOM_FACTOR times the base");

    Nd6.clear(work_a);
    io->params_args.reachable_time_ms = 30000u;
    io->params_args.rand = 0x80000000u;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(30000u, io->reachable_ms, "the midpoint word draws the base itself");

    Nd6.clear(work_a);
    io->params_args.reachable_time_ms = 30000u;
    io->params_args.rand = 0xFFFFFFFFu;
    Nd6.params_set(work_a);
    TEST_ASSERT_TRUE(io->reachable_ms >= IDEMIP_ND6_MIN_RANDOM(30000u));
    TEST_ASSERT_TRUE_MESSAGE(io->reachable_ms < IDEMIP_ND6_MAX_RANDOM(30000u),
                             "the draw stays under MAX_RANDOM_FACTOR times the base");
}

// RFC 4861 sec 6.3.4: "If the new value differs from the previous value, the host SHOULD re-compute a
// new random ReachableTime value." An unchanged BaseReachableTime is not a new value.
void test_a_repeated_reachable_time_does_not_redraw(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->params_args.cur_hop_limit = 0u;
    io->params_args.retrans_timer_ms = 0u;
    io->params_args.link_mtu = 0u;

    io->params_args.reachable_time_ms = 30000u;
    io->params_args.rand = 0u;
    Nd6.params_set(work_a);
    embed_u32 drawn = io->reachable_ms;

    io->params_args.rand = 0xFFFFFFFFu;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT32(drawn, io->reachable_ms);

    io->params_args.reachable_time_ms = 20000u;
    Nd6.params_set(work_a);
    TEST_ASSERT_NOT_EQUAL_UINT32_MESSAGE(drawn, io->reachable_ms, "a changed base re-computes the draw");
}

// RFC 4861 sec 6.3.4: the MTU option is copied "so long as the value is greater than or equal to the
// minimum link MTU [IPv6] and does not exceed the maximum LinkMTU value specified in the link-type-
// specific document". RFC 8200 sec 5 fixes the minimum at 1280, and RFC 2464 sec 2 fixes the Ethernet
// maximum at 1500: an option "specifying an MTU larger than 1500... must be otherwise ignored".
void test_an_mtu_option_outside_the_link_bounds_is_not_copied(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->params_args.cur_hop_limit = 0u;
    io->params_args.retrans_timer_ms = 0u;
    io->params_args.reachable_time_ms = 0u;
    io->params_args.rand = 0u;

    io->params_args.link_mtu = IDEMIP_IPV6_MIN_MTU - 1u;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ETH_MAX_PAYLOAD, io->link_mtu);

    io->params_args.link_mtu = IDEMIP_ETH_MAX_PAYLOAD + 1u;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ETH_MAX_PAYLOAD, io->link_mtu);

    io->params_args.link_mtu = IDEMIP_IPV6_MIN_MTU;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_IPV6_MIN_MTU, io->link_mtu);
}

// RFC 4861 sec 6.3.4: "The RetransTimer variable SHOULD be copied from the Retrans Timer field", and
// sec 7.2.2 retransmits "approximately every RetransTimer milliseconds", so an advertised value
// governs the interval the sweep uses.
void test_the_advertised_retrans_timer_governs_the_solicitation_interval(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->params_args.cur_hop_limit = 0u;
    io->params_args.reachable_time_ms = 0u;
    io->params_args.link_mtu = 0u;
    io->params_args.rand = 0u;
    io->params_args.retrans_timer_ms = 4000u;
    Nd6.params_set(work_a);

    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->solicit);

    at(work_a, 3999u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(F, IDEMIP_ND6_IO(work_a)->solicit);
    at(work_a, 4000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(T, IDEMIP_ND6_IO(work_a)->solicit);
}

// --- the sweep ----------------------------------------------------------------

// A sweep with nothing due reports BUSY, since the caller comes back on a later tick rather than
// treating an idle table as a failure (PLAN sec 3.4a).
void test_a_sweep_with_nothing_due_is_busy(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(F, IDEMIP_ND6_IO(work_a)->solicit);
}

// The sweep reports when the next Neighbor Unreachability Detection event is due (RFC 4861 sec 5.1,
// "the time the next Neighbor Unreachability Detection event is scheduled to take place").
void test_a_sweep_reports_the_soonest_deadline(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, F, T);
    pfx_set(work_a, g_pfx64, 64u, 2u, T);

    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1000u + 2000u, IDEMIP_ND6_IO(work_a)->next_event_ms,
                                     "the prefix expires before the neighbor goes stale");
}

// Two interfaces are two borrows, so a neighbor learned on one is unknown on the other even after
// both have run the whole machine (RFC 4861 sec 5.1 keeps this state "for each interface").
void test_the_machine_on_one_borrow_reaches_no_byte_of_another(void)
{
    Nd6.clear(work_a);
    Nd6.clear(work_b);
    at(work_a, 0u);
    at(work_b, 0u);
    nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, F, T);
    pfx_set(work_a, g_pfx64, 64u, 1800u, T);
    rtr_set(work_a, g_addr_b, 1800u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, nb_find(work_b, g_addr_a));
    TEST_ASSERT_EQUAL_INT(F, on_link_of(work_b, g_in64));
    Nd6.router_select(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_b)->status);
}

// RFC 4861 sec 6.1.2 opens a MUST-silently-discard list for Router Advertisements, and its first
// entry is "IP Source Address is a link-local address. Routers must use their link-local address as
// the source for Router Advertisement and Redirect messages so that hosts can uniquely identify
// routers." A message failing it is not a "valid advertisement", which is the term sec 6.3.4 uses
// for what reaches the Default Router List, so an address outside FE80::/10 names no router. Every
// other case here offers one that is link-local, so nothing asked.
void test_a_router_advertised_from_a_global_address_names_no_router(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_pfx64, 1800u); // 2001:DB8:0:1::, a global address and no router's source

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "a Router Advertisement from a global source is not a valid one");
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "an invalid advertisement installed a default router");
}

// The same source on the entry that would otherwise be identical, so the pair says which half of the
// rule refused it.
void test_a_router_advertised_from_a_link_local_address_names_one(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set(work_a, g_addr_a, 1800u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
}

// --- the operands the tables cannot take ---------------------------------------

// Every entry that names a row by index reads that index out of the operand block and uses it to
// reach one, so each holds it against its own table's count first. RFC 4861 sec 7.3.2 gives a
// neighbor one of five states and no more, and a frame of no octets is not a frame to queue.
void test_the_entries_refuse_an_index_past_a_table_and_a_state_with_no_name(void)
{
    Nd6.clear(work_a);

    IDEMIP_ND6_IO(work_a)->neighbor_args.addr = g_addr_a;
    IDEMIP_ND6_IO(work_a)->neighbor_args.lladdr = g_lladdr;
    IDEMIP_ND6_IO(work_a)->neighbor_args.state = (embed_u8)(IDEMIP_ND6_PROBE + 1u);
    IDEMIP_ND6_IO(work_a)->neighbor_args.is_router = EMBED_FALSE;
    Nd6Cache.neighbor_set(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "a neighbor took a state sec 7.3.2 does not name");

    IDEMIP_ND6_IO(work_a)->neighbor_args.index = (embed_u8)IDEMIP_ND6_NUM_NEIGHBORS;
    Nd6Cache.neighbor_confirm(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "neighbor_confirm took an index past the cache");
    Nd6Cache.neighbor_used(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "neighbor_used took an index past the cache");
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "neighbor_remove took an index past the cache");

    IDEMIP_ND6_IO(work_a)->pending_args.neighbor = (embed_u8)IDEMIP_ND6_NUM_NEIGHBORS;
    IDEMIP_ND6_IO(work_a)->pending_args.desc = 7u;
    IDEMIP_ND6_IO(work_a)->pending_args.len = 64u;
    Nd6Cache.pending_push(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "a frame was queued on a neighbor past the cache");
    Nd6Cache.pending_pop(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status,
                                  "a frame was taken off a neighbor past the cache");

    // And a frame of no octets is not a frame: sec 7.2.2 queues "the packet" while resolution runs,
    // and there is no packet here to send when it finishes.
    const embed_u8 ni = nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, ni);
    IDEMIP_ND6_IO(work_a)->pending_args.neighbor = ni;
    IDEMIP_ND6_IO(work_a)->pending_args.desc = 7u;
    IDEMIP_ND6_IO(work_a)->pending_args.len = 0u;
    Nd6Cache.pending_push(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status, "a frame of no octets was queued");
}

// RFC 4861 sec 6.3.4: "The RetransTimer variable SHOULD be copied from the Retrans Timer field, if
// the received value is non-zero", and ReachableTime is drawn from the Reachable Time the router
// advertised where that is non-zero too. The default of sec 10 stands until a router names one.
void test_a_router_advertised_reachable_time_replaces_the_default(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);

    IDEMIP_ND6_IO(work_a)->params_args.reachable_time_ms = 200000u;
    IDEMIP_ND6_IO(work_a)->params_args.retrans_timer_ms = 0u;
    IDEMIP_ND6_IO(work_a)->params_args.link_mtu = 0u;
    IDEMIP_ND6_IO(work_a)->params_args.cur_hop_limit = 0u;
    IDEMIP_ND6_IO(work_a)->params_args.rand = 0u;
    IDEMIP_ND6_IO(work_a)->params_args.managed = EMBED_FALSE;
    IDEMIP_ND6_IO(work_a)->params_args.other = EMBED_FALSE;
    Nd6.params_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // The neighbor is stamped with the time in force when it became reachable.
    const embed_u8 ni = nb_set(work_a, g_addr_a, g_lladdr, IDEMIP_ND6_REACHABLE, F, T, T);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, ni);

    // sec 7.3.3: a REACHABLE neighbor goes STALE once ReachableTime has passed since the last
    // confirmation. sec 6.3.2 draws that time as a factor of the base, "MIN_RANDOM_FACTOR" to
    // "MAX_RANDOM_FACTOR", so half of the base is the soonest it can come - and half of this base is
    // still well past the default the neighbor would otherwise have gone STALE at.
    at(work_a, 1000u + (embed_u32)IDEMIP_ND6_REACHABLE_TIME_MS + 1u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_REACHABLE, nb_state(work_a, g_addr_a),
                                  "the advertised base did not replace the default");

    // Past the base at its largest factor, it has gone.
    at(work_a, 1000u + (3u * 200000u));
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ND6_STALE, nb_state(work_a, g_addr_a),
                                  "the advertised base was not applied at all");
}

// RFC 4861 sec 4.6.2 on the L flag: "When not set the advertisement makes no statement about on-link
// or off-link properties of the prefix." So a Prefix Information option without it neither puts an
// address on-link nor takes it off, and the one with it is what the on-link test answers from.
void test_a_prefix_advertised_without_the_on_link_flag_puts_nothing_on_link(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);

    pfx_set(work_a, g_pfx64, 64u, 3600u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(on_link_of(work_a, g_in64),
                              "a prefix advertised with the on-link flag clear put an address on-link");

    // The same prefix advertised with the flag does.
    pfx_set(work_a, g_pfx64, 64u, 3600u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_TRUE(on_link_of(work_a, g_in64));
}

// RFC 4861 sec 6.3.6 (1): "Routers that are reachable or probably reachable (i.e., in any state
// other than INCOMPLETE) SHOULD be preferred over routers whose reachability is unknown or suspect",
// and (2): where none of them is known to be either, "routers SHOULD be selected in a round-robin
// fashion, so that subsequent requests for a default router do not return the same router until all
// other routers have been selected". The walk keeps the first probable router it meets rather than
// the last, and the round-robin starts where the last selection left off.
void test_the_selection_keeps_the_first_probable_router_and_the_round_robin_wraps(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);

    // Two routers, neither reachable and neither incomplete: both are probable, and the walk keeps
    // the one it met first.
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    rtr_set_ll(work_a, g_addr_b, g_lladdr2, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    const embed_u8 first = IDEMIP_ND6_IO(work_a)->router;
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(first, IDEMIP_ND6_IO(work_a)->router,
                                    "the walk did not keep the first probable router it met");

    // With neither of them probable, the round-robin takes them in turn and comes back round to the
    // start. sec 4.2 lets an advertisement leave the Source Link-Layer Address out, and a router
    // with no Neighbor Cache entry behind it is a router nothing is known about.
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    rtr_set(work_a, g_addr_b, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    embed_u8 seen[2] = {IDEMIP_ND6_NONE, IDEMIP_ND6_NONE};
    for (unsigned k = 0; k < 2u; k++)
    {
        Nd6.router_select(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
        seen[k] = IDEMIP_ND6_IO(work_a)->router;
    }
    TEST_ASSERT_NOT_EQUAL_UINT8_MESSAGE(seen[0], seen[1], "the round-robin handed back the same router twice");

    // A third turn is the first one again: the cursor wrapped rather than running off the list.
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(seen[0], IDEMIP_ND6_IO(work_a)->router,
                                    "the round-robin did not come back round to where it started");
}

// RFC 4861 sec 6.3.6 (2) has a request for a default router not "return the same router until all
// other routers have been selected", so the cursor the last selection left off at comes back round
// to the start once it reaches the end of the list rather than running past it.
void test_the_round_robin_comes_back_round_from_the_last_router_in_the_list(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);

    // As many routers as the list holds, none of them with a Neighbor Cache entry behind it.
    embed_u8 addr[IDEMIP_ND6_NUM_ROUTERS][IDEMIP_IP6_ADDR_LEN];
    for (embed_u8 k = 0u; k < (embed_u8)IDEMIP_ND6_NUM_ROUTERS; k++)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = addr[k], .at = g_addr_a, .size = IDEMIP_IP6_ADDR_LEN);
        addr[k][IDEMIP_IP6_ADDR_LEN - 1u] = (embed_u8)(0x10u + k);
        rtr_set(work_a, addr[k], 1800u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    }

    // One turn each, and the turn after the last is the first again.
    embed_u8 first = IDEMIP_ND6_NONE;
    for (embed_u8 k = 0u; k < (embed_u8)IDEMIP_ND6_NUM_ROUTERS; k++)
    {
        Nd6.router_select(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
        if (k == 0u)
        {
            first = IDEMIP_ND6_IO(work_a)->router;
        }
    }
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(first, IDEMIP_ND6_IO(work_a)->router,
                                    "the cursor did not come back round from the end of the list");
}

// RFC 4861 sec 6.3.6 (1) counts a router as probably reachable when its neighbor is "in any state
// other than INCOMPLETE", so a router whose address resolution is still running is one whose
// "reachability is unknown or suspect" - the round-robin is what reaches it.
void test_a_router_whose_neighbor_is_incomplete_is_not_a_probable_one(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);

    // The address resolution for this router is still running.
    const embed_u8 ni = nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, ni);
    rtr_set(work_a, g_addr_b, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // It is still selected - it is the only default router there is - but through the round-robin,
    // not because anything is known about it.
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->router);
}

// RFC 4861 sec 5.1: a Destination Cache entry names "the next-hop neighbor", and sec 5.2 says the
// next hop for an on-link destination is the destination itself - which nothing has resolved yet. An
// entry with no neighbor behind it is left alone by the sweep that clears entries whose neighbor has
// gone: there is none to have gone.
void test_a_destination_with_no_neighbor_behind_it_survives_the_sweep(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);

    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->dest_args.dst = g_in64;
    io->dest_args.next_hop = g_in64;
    io->dest_args.pmtu = 0u;
    io->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    at(work_a, 2000u);
    Nd6.tick(work_a);

    io->dest_args.dst = g_in64;
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "a destination with no neighbor behind it was swept away");
}

// A neighbor that goes takes the default router that named it, and only that one: RFC 4861 sec 7.3.3
// deletes the cache entry, and sec 6.3.4's Default Router List entry is the one whose next hop it
// was. The walk that finds it passes over the routers that named somebody else.
void test_dropping_a_neighbor_takes_only_the_router_that_named_it(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);

    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    rtr_set_ll(work_a, g_addr_b, g_lladdr2, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // The second neighbor goes. The walk over the router list meets the first router, which named
    // the other neighbor, before it meets the one that named this one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nb_find(work_a, g_addr_b));
    nb_index(work_a, IDEMIP_ND6_IO(work_a)->neighbor);
    Nd6Cache.neighbor_remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    // The first router and its neighbor are still there.
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, nb_find(work_a, g_addr_a), "the neighbor of another router went with it");
    Nd6.router_select(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status,
                                  "the default router list lost the router that named nobody");
}

// --- RFC 4191, router preferences and more-specific routes -------------------

static const embed_u8 g_addr_c[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03};
static const embed_u8 g_addr_d[IDEMIP_IP6_ADDR_LEN] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x04};
static const embed_u8 g_in64_b[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x06};

// The widest Route Information Option, three units of eight octets.
#define RIO_BYTES 24u
static embed_u8 g_rio[RIO_BYTES];

// RFC 4191 sec 2.3 lays out a Route Information Option. The Length is the one the Prefix Length asks
// for: 1 for ::/0, 2 up to /64 and 3 past it. Returns the octets of the option.
static embed_word rio_build(const embed_u8 *prefix, embed_u8 prefix_len, embed_u8 prf, embed_u32 life_s)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_rio, .val = 0, .bytes = RIO_BYTES);
    const embed_u8 units = (prefix_len == 0u) ? 1u : ((prefix_len > 64u) ? 3u : 2u);
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ND_OPT_ROUTE_INFO;
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = units;
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = prefix_len;
    // Explicit casts narrow the shifted preference and each octet of the lifetime to one octet.
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_FLAGS] = (embed_u8)(prf << IDEMIP_ICMP6_ND_ROUTE_PRF_SHIFT);
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME] = (embed_u8)(life_s >> 24);
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME + 1u] = (embed_u8)(life_s >> 16);
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME + 2u] = (embed_u8)(life_s >> 8);
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_LIFETIME + 3u] = (embed_u8)life_s;
    if (units > 1u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = g_rio + IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX, .at = prefix,
                   .size = (embed_word)(((embed_word)units - 1u) << 3));
    }
    return (embed_word)units << 3;
}

// Hands g_rio as it stands to route_set, at the length given.
static IdemIpStatus rio_raw(embed_u8 *w, const embed_u8 *router, embed_word len)
{
    Nd6Io *io = IDEMIP_ND6_IO(w);
    io->route_args.router = router;
    io->route_args.option = g_rio;
    io->route_args.len = len;
    Nd6.route_set(w);
    return io->status;
}

static IdemIpStatus rio_set(embed_u8 *w, const embed_u8 *router, const embed_u8 *prefix, embed_u8 prefix_len,
                            embed_u8 prf, embed_u32 life_s)
{
    return rio_raw(w, router, rio_build(prefix, prefix_len, prf, life_s));
}

static void rtr_set_prf(embed_u8 *w, const embed_u8 *addr, embed_u8 prf)
{
    IDEMIP_ND6_IO(w)->router_args.prf = prf;
    rtr_set(w, addr, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(w)->status);
    IDEMIP_ND6_IO(w)->router_args.prf = (embed_u8)IDEMIP_ICMP6_PRF_MEDIUM;
}

static IdemIpStatus select_for(embed_u8 *w, const embed_u8 *dst)
{
    IDEMIP_ND6_IO(w)->router_args.dst = dst;
    Nd6.router_select(w);
    return IDEMIP_ND6_IO(w)->status;
}

static void dst_put(embed_u8 *w, const embed_u8 *dst, const embed_u8 *next_hop)
{
    Nd6Io *io = IDEMIP_ND6_IO(w);
    io->dest_args.dst = dst;
    io->dest_args.next_hop = next_hop;
    io->dest_args.pmtu = 1500u;
    io->dest_args.neighbor = IDEMIP_ND6_NONE;
    Nd6Cache.dest_set(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

static IdemIpStatus dst_find(embed_u8 *w, const embed_u8 *dst)
{
    IDEMIP_ND6_IO(w)->dest_args.dst = dst;
    Nd6Cache.dest_find(w);
    return IDEMIP_ND6_IO(w)->status;
}

// RFC 4191 sec 3.1 takes a route from a Router Advertisement, and RFC 4861 sec 6.1.2 makes a
// link-local source the first check of a valid one. route_set needs a cleared borrow, a router and an
// option.
void test_a_route_needs_a_cleared_borrow_a_link_local_router_and_an_option(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, rio_set(work_a, g_addr_a, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));

    Nd6.clear(work_a);
    at(work_a, 1000u);
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->route_args.router = EMBED_NULL;
    io->route_args.option = g_rio;
    io->route_args.len = rio_build(g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u);
    Nd6.route_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    io->route_args.router = g_addr_a;
    io->route_args.option = EMBED_NULL;
    Nd6.route_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_set(work_a, g_off, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u),
                                  "a route from a global source was taken");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, io->route);
}

// RFC 4191 sec 2.3, Length: "If Prefix Length is greater than 64, then Length must be 3. If Prefix
// Length is greater than 0, then Length must be 2 or 3." Prefix Length: "The value ranges from 0 to
// 128." An option that breaks one of them, or that the message does not hold whole, is no option.
void test_a_malformed_route_information_option_is_refused(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    const embed_word len = rio_build(g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u);

    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, 7u), "an option shorter than a unit");
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = 3u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, len), "an option of another type");
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ND_OPT_ROUTE_INFO;
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 0u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, len), "a Length of zero");
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 4u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, RIO_BYTES), "a Length of four");
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 3u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, 16u), "a Length past the message");
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = 129u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, RIO_BYTES), "a Prefix Length past 128");
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = 65u;
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 2u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, 16u), "a Prefix Length past 64 in two units");
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_PREFIX_LEN] = 1u;
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 1u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, rio_raw(work_a, g_addr_a, 8u), "a Prefix Length past 0 in one unit");
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);

    // The two that sec 2.3 allows at the edges: /128 in three units and /1 in two.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_in64, 128u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_in64, 1u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);
}

// A route of each length takes the destinations of its prefix, and one that differs in the last bit of the prefix goes
// to the default router.
//
// RFC 7608 sec 2: "IPv6 implementations MUST conform to the rules specified in Section 5.1 of [RFC4632]."
// RFC 7608 sec 2: "Decision-making processes for forwarding MUST NOT restrict the length of IPv6 prefixes by design."
// RFC 7608 sec 2: "forwarding processes MUST be designed to process prefixes of any length up to /128, by increments
// of 1."
void test_a_route_of_each_length_has_its_own_destinations(void)
{
    for (embed_u8 bits = 1u; bits <= 128u; bits++)
    {
        Nd6.clear(work_a);
        at(work_a, 1000u);
        rtr_set(work_a, g_addr_b, 1800u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_in64, bits, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
        embed_u8 other[IDEMIP_IP6_ADDR_LEN];
        EMBED_CALL(proxim.read, ProximusCfg, .dst = other, .at = g_in64, .size = IDEMIP_IP6_ADDR_LEN);
        other[(bits - 1u) >> 3] ^= (embed_u8)(0x80u >> ((bits - 1u) & 7u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, other));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    }
}

// RFC 4191 sec 2.3: "If the Reserved (10) value is received, the Route Information Option MUST be
// ignored."
void test_a_reserved_route_preference_drops_the_option(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 64u, IDEMIP_ICMP6_PRF_RESERVED, 600u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, select_for(work_a, g_in64), "an ignored option left a route");
}

// RFC 4191 sec 3.1: "The Router Preference and Lifetime values in a ::/0 Route Information Option
// override the preference and lifetime values in the Router Advertisement header." The ::/0 route is
// the router's Default Router List entry.
void test_a_route_to_the_default_prefix_is_the_default_router_entry(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_set(work_a, g_addr_b, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 0u, IDEMIP_ICMP6_PRF_HIGH, 600u));
    const embed_u8 ri = IDEMIP_ND6_IO(work_a)->router;
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, ri);

    // The high preference router wins every time, since the round robin keeps to the best preference.
    for (unsigned k = 0u; k < 2u; k++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
        TEST_ASSERT_EQUAL_UINT8(ri, IDEMIP_ND6_IO(work_a)->router);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    }

    // The same route again with a low preference updates the entry it made.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 0u, IDEMIP_ICMP6_PRF_LOW, 600u));
    TEST_ASSERT_EQUAL_UINT8(ri, IDEMIP_ND6_IO(work_a)->router);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);

    // sec 3.1: "If the received route's lifetime is zero, the route is removed from the Routing Table if
    // present." A zero lifetime for a router not in the list makes nothing.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 0u, IDEMIP_ICMP6_PRF_LOW, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_c, g_pfx64, 0u, IDEMIP_ICMP6_PRF_LOW, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 0u, IDEMIP_ICMP6_PRF_LOW, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, select_for(work_a, EMBED_NULL), "a zero lifetime left a default router");
}

// The ::/0 route of a router the full Default Router List has no slot for is BUSY, as router_set is.
void test_a_default_prefix_route_on_a_full_router_list_is_busy(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_set(work_a, g_addr_a, 1800u);
    rtr_set(work_a, g_addr_b, 1800u);
    rtr_set(work_a, g_addr_c, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, rio_set(work_a, g_addr_d, g_pfx64, 0u, IDEMIP_ICMP6_PRF_HIGH, 600u));
}

// RFC 4191 sec 2.2 carries a Default Router Preference in the advertisement header, and sec 3.2 ranks
// the default routers by it. "If the Reserved (10) value is received, the receiver MUST treat the
// value as if it were (00)."
//
// RFC 4191 sec 2.2: "If the Router Lifetime is zero, the preference value MUST be set to (00) by the sender and MUST be
// ignored by the receiver."
void test_a_router_advertisement_carries_its_preference(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_LOW);
    rtr_set_prf(work_a, g_addr_b, IDEMIP_ICMP6_PRF_HIGH);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);

    // A Reserved preference reads as medium, which is above the low one.
    rtr_set_prf(work_a, g_addr_b, IDEMIP_ICMP6_PRF_RESERVED);
    rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_LOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);

    rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_HIGH);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);

    // The high preference has no effect with a Router Lifetime of zero.
    IDEMIP_ND6_IO(work_a)->router_args.prf = (embed_u8)IDEMIP_ICMP6_PRF_HIGH;
    rtr_set(work_a, g_addr_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4191 sec 2.3: "They MUST be initialized to zero by the sender and MUST be ignored by the receiver."
void test_the_reserved_bits_of_a_route_option_change_nothing(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    const embed_word len = rio_build(g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 600u);
    // Explicit casts narrow the complement of the mask to the reserved bits of one octet.
    g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_FLAGS] =
        (embed_u8)(g_rio[IDEMIP_ICMP6_ND_OPT_OFF_ROUTE_FLAGS] | (embed_u8)~IDEMIP_ICMP6_ND_ROUTE_PRF_MASK);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_raw(work_a, g_addr_a, len));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4191 sec 3.2: "it searches its routing table to find the route with the longest prefix that
// matches the destination". A route under the destination is longer than ::/0, so it wins over the
// default router whatever their preferences.
//
// RFC 8504 sec 5.9: "IPv6 nodes MUST implement [RFC4191] and SHOULD implement the Type C host role defined in RFC
// 4191."
void test_a_more_specific_route_wins_over_the_default_router(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_HIGH);
    const embed_u8 ri = IDEMIP_ND6_IO(work_a)->router;
    const embed_u8 ni = nb_set(work_a, g_addr_b, g_lladdr2, IDEMIP_ND6_REACHABLE, T, F, T);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_LOW, 600u));
    const embed_u8 k = IDEMIP_ND6_IO(work_a)->route;
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, k);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->router);

    // The route's router is in the Neighbor Cache, so the next hop is its entry and the entry reports.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_EQUAL_UINT8(k, IDEMIP_ND6_IO(work_a)->route);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->router);
    TEST_ASSERT_EQUAL_UINT8(ni, IDEMIP_ND6_IO(work_a)->neighbor);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->probe);

    // A destination outside the prefix, and a search with no destination, take the default router.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in32));
    TEST_ASSERT_EQUAL_UINT8(ri, IDEMIP_ND6_IO(work_a)->router);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_EQUAL_UINT8(ri, IDEMIP_ND6_IO(work_a)->router);
}

// RFC 4191 sec 3.2 uses "route preference values as a tie-breaker if multiple matching routes have the same prefix
// length". The prefix length comes first.
//
// RFC 8504 sec 14.4: "Forwarding nodes MUST conform to BCP 198 [RFC7608]; thus, IPv6 implementations of nodes that may
// forward packets MUST conform to the rules specified in Section 5.1 of [RFC4632]."
void test_the_longest_prefix_wins_and_the_preference_breaks_a_tie(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx32, 32u, IDEMIP_ICMP6_PRF_HIGH, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_LOW, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in32));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_c, g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_c, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "the preference did not break the tie");
}

// sec 3.1: "A route is located in the Routing Table based on the prefix, prefix length, and next-hop
// router." A full table is BUSY, since a slot frees when a route's lifetime runs out.
void test_a_route_is_found_by_prefix_prefix_length_and_router(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    const embed_u8 first = IDEMIP_ND6_IO(work_a)->route;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 48u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_NOT_EQUAL_UINT8(first, IDEMIP_ND6_IO(work_a)->route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx32, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_NOT_EQUAL_UINT8(first, IDEMIP_ND6_IO(work_a)->route);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_NOT_EQUAL_UINT8(first, IDEMIP_ND6_IO(work_a)->route);

    // The same three keys find the first entry again.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 600u));
    TEST_ASSERT_EQUAL_UINT8(first, IDEMIP_ND6_IO(work_a)->route);

    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, rio_set(work_a, g_addr_c, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_c, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, rio_set(work_a, g_addr_c, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u),
                                  "a zero lifetime did not free the slot");
}

// sec 2.3: "The bits in the prefix after the prefix length (if any) are reserved and MUST be
// initialized to zero by the sender and ignored by the receiver."
void test_the_bits_past_the_prefix_length_are_ignored(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = prefix, .at = g_pfx64, .size = IDEMIP_IP6_ADDR_LEN);
    prefix[7] = 0x07u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, prefix, 61u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    const embed_u8 k = IDEMIP_ND6_IO(work_a)->route;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx32, 61u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(k, IDEMIP_ND6_IO(work_a)->route, "the reserved bits made a second route");

    // The masked /61 holds 2001:db8::/61, which covers g_in32's 2001:db8:0:2::.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in32));
    TEST_ASSERT_EQUAL_UINT8(k, IDEMIP_ND6_IO(work_a)->route);
}

// sec 3.3: "it MUST invalidate or remove Destination Cache Entries and redo next-hop determination for
// destinations affected by the Routing Table changes". A new route, a new preference and a removal
// each change the routes to the destinations under the prefix. An on-link destination and one outside
// the prefix stay.
void test_a_route_change_sends_its_destinations_back_to_next_hop_determination(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    dst_put(work_a, g_in64, g_addr_b);
    dst_put(work_a, g_in64_b, g_in64_b);
    dst_put(work_a, g_off, g_addr_a);

    // The same preference again changes no route.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dst_find(work_a, g_in64));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 600u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, dst_find(work_a, g_in64), "a new preference kept the destination");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, dst_find(work_a, g_in64_b), "an on-link destination went");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, dst_find(work_a, g_off), "a destination outside the prefix went");

    dst_put(work_a, g_in64, g_addr_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, dst_find(work_a, g_in64), "a removed route kept the destination");

    dst_put(work_a, g_in64, g_addr_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_c, g_pfx64, 64u, IDEMIP_ICMP6_PRF_LOW, 600u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, dst_find(work_a, g_in64), "a new route kept the destination");

    // A new default router covers every off-link destination, and a new preference on it does too.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dst_find(work_a, g_off));
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, dst_find(work_a, g_off), "a new default router kept the destination");
    dst_put(work_a, g_off, g_addr_a);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dst_find(work_a, g_off));
    rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_HIGH);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, dst_find(work_a, g_off), "a new router preference kept the destination");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, dst_find(work_a, g_in64_b));
}

// sec 2.3: the Route Lifetime is "the length of time in seconds ... that the prefix is valid for route
// determination", and all one bits "represents infinity". The sweep expires a finite route and keeps
// an infinite route or router, and only the finite one sets the next deadline.
void test_a_route_lifetime_expires_and_an_infinite_one_stays(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 10u));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx32, 32u, IDEMIP_ICMP6_PRF_MEDIUM, IDEMIP_ND6_LIFETIME_INFINITE));
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, rio_set(work_a, g_addr_c, g_pfx64, 0u, IDEMIP_ICMP6_PRF_MEDIUM, IDEMIP_ND6_LIFETIME_INFINITE));

    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT32(11000u, IDEMIP_ND6_IO(work_a)->next_event_ms);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->expired);

    at(work_a, 11000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(11000u, IDEMIP_ND6_IO(work_a)->next_event_ms, "an infinite entry set a deadline");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "the expired /64 still routes");

    at(work_a, 0x7FFFFFFFu);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_c, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// The probe of the router that the last choice asked for went out at @p now.
static void probe_goes(embed_u8 *w, const embed_u8 *router)
{
    IDEMIP_ND6_IO(w)->router_args = (Nd6RouterArgs){.addr = router};
    Nd6.router_probed(w);
}

// sec 3.2: "If the best route points to a non-reachable router, this router is remembered for the
// algorithm described in Section 3.5 below, and the next best route is consulted." sec 3.5 probes it,
// at most "one per minute per router".
void test_an_unreachable_preferable_route_is_skipped_and_its_router_probed(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 600u));
    rtr_set(work_a, g_addr_a, 1800u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->probe);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);

    // A choice with no packet leaves the probe to the next one.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->probe);

    probe_goes(work_a, g_addr_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    at(work_a, 60999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_ND6_IO(work_a)->probe, "a second probe inside the minute");
    TEST_ASSERT_NULL(IDEMIP_ND6_IO(work_a)->target);

    at(work_a, 61000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_ND6_IO(work_a)->probe, "no probe after the minute");
}

// sec 3.5 probes a default router too: here the high preference one, which is INCOMPLETE, while the
// low preference one carries the traffic. A suspect router of no higher preference is no probe.
void test_an_unreachable_preferable_default_router_is_probed(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
    rtr_set_prf(work_a, g_addr_b, IDEMIP_ICMP6_PRF_HIGH);
    rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_LOW);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->probe);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
    probe_goes(work_a, g_addr_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->probe);

    rtr_set_prf(work_a, g_addr_b, IDEMIP_ICMP6_PRF_LOW);
    at(work_a, 120000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
    TEST_ASSERT_FALSE_MESSAGE(IDEMIP_ND6_IO(work_a)->probe, "a router of no higher preference was probed");
}

// A router can be a default router and the router of routes. Its probe is one for all of them, and the row that comes
// inside the minute has no probe of its own.
//
// RFC 4191 sec 3.5: "In any case, these probes MUST be rate-limited to no more than one per minute per router."
void test_the_minute_of_a_probe_is_one_for_each_row_of_a_router(void)
{
    for (unsigned first = 0u; first < 2u; first++)
    {
        Nd6.clear(work_a);
        at(work_a, 1000u);
        nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
        rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_LOW);
        for (unsigned row = 0u; row < 2u; row++)
        {
            if (row == first)
            {
                rtr_set_prf(work_a, g_addr_b, IDEMIP_ICMP6_PRF_HIGH);
            }
            else
            {
                TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 600u));
            }
            for (unsigned dst = 0u; dst < 2u; dst++)
            {
                TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, (dst == 0u) ? g_in64 : g_off));
                TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
                TEST_ASSERT_EQUAL(row == 0u && (first == 0u || dst == 0u), IDEMIP_ND6_IO(work_a)->probe);
            }
            probe_goes(work_a, g_addr_b);
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
        }
    }
    // A router that no row has, no address, and no borrow.
    probe_goes(work_a, g_addr_c);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    probe_goes(work_a, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    Nd6.router_probed(EMBED_NULL);
}

// The minute of one router is not the one of another router, in the Default Router List and in a route.
void test_the_minute_of_a_probe_is_of_one_router(void)
{
    for (unsigned c = 0u; c < 2u; c++)
    {
        Nd6.clear(work_a);
        at(work_a, 1000u);
        nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
        nb_set(work_a, g_addr_c, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
        rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_LOW);
        const embed_u8 *const listed = (c == 0u) ? g_addr_b : g_addr_c;
        const embed_u8 *const routed = (c == 0u) ? g_addr_c : g_addr_b;
        for (unsigned step = 0u; step < 2u; step++)
        {
            const embed_bool list = (embed_bool)(step == c);
            if (list)
            {
                rtr_set_prf(work_a, listed, IDEMIP_ICMP6_PRF_HIGH);
            }
            else
            {
                TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, routed, g_pfx64, 64u, IDEMIP_ICMP6_PRF_HIGH, 600u));
            }
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, list ? g_off : g_in64));
            TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->probe);
            TEST_ASSERT_EQUAL_HEX8_ARRAY(list ? listed : routed, IDEMIP_ND6_IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
            probe_goes(work_a, list ? listed : routed);
        }
    }
}

// A destination that went past a better router asks for another choice after a minute, and at once when a router that
// did not answer answers. The path MTU of the entry stays. A choice with nothing better, and a Redirect, ask for none.
void test_a_destination_past_a_better_router_is_looked_at_again(void)
{
    Nd6Io *const nd = IDEMIP_ND6_IO(work_a);
    for (unsigned c = 0u; c < 3u; c++)
    {
        Nd6.clear(work_a);
        at(work_a, 1000u);
        nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
        nd->dest_args = (Nd6DestArgs){.dst = g_off,
                                      .next_hop = g_addr_a,
                                      .pmtu = 1400u,
                                      .neighbor = IDEMIP_ND6_NONE,
                                      .chosen = EMBED_TRUE,
                                      .passed_over = (embed_bool)(c != 0u)};
        Nd6Cache.dest_set(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
        if (c == 1u)
        {
            // The cache gives its next hop back, which is no new choice.
            nd->dest_args.chosen = EMBED_FALSE;
            nd->dest_args.passed_over = EMBED_FALSE;
            Nd6Cache.dest_set(work_a);
        }
        if (c == 2u)
        {
            nb_set(work_a, g_addr_b, g_lladdr, IDEMIP_ND6_REACHABLE, T, T, F);
        }
        nd->dest_args = (Nd6DestArgs){.dst = g_off};
        Nd6Cache.dest_find(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, nd->status);
        TEST_ASSERT_EQUAL(c == 2u, nd->look);
        at(work_a, 1000u + IDEMIP_ND6_ROUTER_PROBE_MS + 1u);
        Nd6Cache.dest_find(work_a);
        TEST_ASSERT_EQUAL(c != 0u, nd->look);
        TEST_ASSERT_EQUAL_UINT16(1400u, nd->pmtu);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, nd->next_hop, IDEMIP_IP6_ADDR_LEN);
    }
}

// With no reachable router at all, a route under the destination still names its router. It is a
// longer match than any default router, and the address resolution on its neighbor entry runs on.
void test_with_no_reachable_router_a_matching_route_still_wins(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    const embed_u8 ni = nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ICMP6_PRF_LOW, 600u));
    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
    rtr_set(work_a, g_addr_a, 1800u);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, g_in64));
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);
    TEST_ASSERT_EQUAL_UINT8(ni, IDEMIP_ND6_IO(work_a)->neighbor);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->probe);
}

// RFC 4861 sec 6.3.6 rule 2 turns the round robin over the routers that the host knows nothing of.
// Here it keeps to the ones of the best preference, and passes over a suspect one of the same
// preference.
void test_the_round_robin_keeps_to_the_best_routers_of_unknown_reachability(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    nb_set(work_a, g_addr_c, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
    rtr_set_prf(work_a, g_addr_c, IDEMIP_ICMP6_PRF_HIGH);
    rtr_set_prf(work_a, g_addr_b, IDEMIP_ICMP6_PRF_MEDIUM);
    rtr_set_prf(work_a, g_addr_a, IDEMIP_ICMP6_PRF_HIGH);
    for (unsigned k = 0u; k < 3u; k++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_for(work_a, EMBED_NULL));
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                             "the round robin left the best router of unknown reachability");
    }
}

// --- RFC 4861 sec 6.3.7 and RFC 7559, Router Solicitations ---------------------

static void rs_start(embed_u8 *w, embed_u32 now_ms, embed_u32 rand_word, embed_bool delayed)
{
    at(w, now_ms);
    IDEMIP_ND6_IO(w)->tick_args.rand = rand_word;
    IDEMIP_ND6_IO(w)->solicit_args.delayed = delayed;
    Nd6.solicit_start(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(w)->status);
}

// One tick at @p now_ms. It reports whether a Router Solicitation is due.
static embed_bool rs_tick(embed_u8 *w, embed_u32 now_ms, embed_u32 rand_word)
{
    at(w, now_ms);
    IDEMIP_ND6_IO(w)->tick_args.rand = rand_word;
    Nd6.tick(w);
    return IDEMIP_ND6_IO(w)->router_solicit;
}

// sec 6.3.7: "Before a host sends an initial solicitation, it SHOULD delay the transmission for a
// random amount of time between 0 and MAX_RTR_SOLICITATION_DELAY." A delay that already ran, as DAD's
// does, means "there is no need to delay again".
void test_the_first_router_solicitation_waits_a_random_delay(void)
{
    Nd6.clear(work_a);
    rs_start(work_a, 1000u, 0u, F);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_ND6_IO(work_a)->next_event_ms);
    TEST_ASSERT_TRUE(rs_tick(work_a, 1000u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);

    rs_start(work_a, 1000u, 0xFFFFFFFFu, F);
    const embed_u32 due = 1000u + IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS;
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(due, IDEMIP_ND6_IO(work_a)->next_event_ms, "the delay passed the maximum");
    TEST_ASSERT_FALSE(rs_tick(work_a, due - 1u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(due, IDEMIP_ND6_IO(work_a)->next_event_ms);
    TEST_ASSERT_TRUE(rs_tick(work_a, due, 0u));

    rs_start(work_a, 1000u, 0xFFFFFFFFu, T);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_ND6_IO(work_a)->next_event_ms);
    TEST_ASSERT_TRUE(rs_tick(work_a, 1000u, 0u));
}

// RFC 4861 sec 6.3.7: "a host SHOULD transmit up to MAX_RTR_SOLICITATIONS Router Solicitation messages, each
// separated by at least RTR_SOLICITATION_INTERVAL seconds." With IDEMIP_ENABLE_ND6_RS_RETRANSMIT off,
// that is all. With it on, RFC 7559 sec 2 doubles the interval with RAND at zero, and the
// solicitations go on past MAX_RTR_SOLICITATIONS.
void test_router_solicitations_go_past_max_rtr_solicitations_only_by_rfc_7559(void)
{
    Nd6.clear(work_a);
    rs_start(work_a, 0u, 0u, T);
    embed_u32 now = 0u;
    for (unsigned k = 0u; k < IDEMIP_ND6_MAX_RTR_SOLICITATIONS; k++)
    {
        if (k != 0u)
        {
            TEST_ASSERT_FALSE_MESSAGE(rs_tick(work_a, now - 1u, 0u), "two solicitations came too close");
        }
        TEST_ASSERT_TRUE(rs_tick(work_a, now, 0u));
        now += (embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS << (k * (unsigned)IDEMIP_ENABLE_ND6_RS_RETRANSMIT);
    }
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ENABLE_ND6_RS_RETRANSMIT, rs_tick(work_a, now, 0u),
                                  "the solicitations past MAX_RTR_SOLICITATIONS do not follow the build");
}

#if IDEMIP_ENABLE_ND6_RS_RETRANSMIT
// RFC 7559 sec 2: "MUST use the exponential backoff algorithm for retransmits that is described in
// Section 14 of [RFC3315] in order to continuously retransmit the Router Solicitations until a Router
// Advertisement is received", with IRT 4 seconds, MRT 3600 seconds, and MRC and MRD 0. With RAND at
// zero, RT doubles from IRT and then holds at MRT, and it never stops.
//
// RFC 8504 sec 5.4: "nodes MUST use a specific exponential backoff algorithm for retransmission of Router
// Solicitations."
//
// RFC 7559 sec 2: "The hosts SHOULD use the following variables as input to the retransmission algorithm"
// RFC 7559 sec 3: "If a configuration option is provided, it MUST enable RS retransmissions by default."
void test_router_solicitations_back_off_to_the_mrt_and_go_on(void)
{
    Nd6.clear(work_a);
    rs_start(work_a, 0u, 0u, T);
    embed_u32 now = 0u;
    embed_u32 rt = (embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS;
    for (unsigned k = 0u; k < 16u; k++)
    {
        TEST_ASSERT_TRUE_MESSAGE(rs_tick(work_a, now, 0u), "a retransmission did not go out");
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(now + rt, IDEMIP_ND6_IO(work_a)->next_event_ms, "RT is not the backoff");
        TEST_ASSERT_FALSE(rs_tick(work_a, now + rt - 1u, 0u));
        now += rt;
        rt = ((rt << 1) > (embed_u32)IDEMIP_ND6_RS_MAX_RT_MS) ? (embed_u32)IDEMIP_ND6_RS_MAX_RT_MS : (rt << 1);
    }
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ND6_RS_MAX_RT_MS, rt);
}

// RFC 9915 sec 15: RAND is "a random number chosen with a uniform distribution between -0.1 and +0.1".
// The tick's random word, turned by half its width, gives the side in its low bit and the fraction
// in the rest.
void test_the_router_solicitation_rt_takes_a_rand_term_either_side(void)
{
    const embed_u32 irt = (embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS;
    const embed_u32 most = (embed_u32)(((embed_u64)0x7FFFFFFFu * (embed_u64)(irt / 10u)) >> 31);

    Nd6.clear(work_a);
    rs_start(work_a, 0u, 0u, T);
    TEST_ASSERT_TRUE(rs_tick(work_a, 0u, 0xFFFFFFFFu));
    TEST_ASSERT_EQUAL_UINT32(irt + most, IDEMIP_ND6_IO(work_a)->next_event_ms);

    rs_start(work_a, 0u, 0u, T);
    TEST_ASSERT_TRUE(rs_tick(work_a, 0u, 0xFFFEFFFFu));
    TEST_ASSERT_EQUAL_UINT32(irt - most, IDEMIP_ND6_IO(work_a)->next_event_ms);
}
#endif

// RFC 4861 sec 6.3.7: "Once the host sends a Router Solicitation, and receives a valid Router Advertisement with a
// non-zero Router Lifetime, the host MUST desist from sending additional solicitations on that
// interface, until the next time one of the above events occurs." RFC 7559 sec 2.1: with a zero
// Router Lifetime, "the host MUST continue retransmitting the RSs".
//
// RFC 7559 sec 2.1: "the hosts following this specification SHOULD stop retransmitting the RSs when Router Discovery is
// successful"
void test_a_router_lifetime_ends_the_router_solicitations(void)
{
    const embed_u32 irt = (embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS;
    Nd6.clear(work_a);
    rs_start(work_a, 0u, 0u, T);
    TEST_ASSERT_TRUE(rs_tick(work_a, 0u, 0u));
    rtr_set(work_a, g_addr_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(rs_tick(work_a, irt, 0u), "a zero Router Lifetime ended the solicitations");

    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(rs_tick(work_a, irt * 3u, 0u), "a solicitation went out after a default router");
    TEST_ASSERT_FALSE(rs_tick(work_a, (embed_u32)IDEMIP_ND6_RS_MAX_RT_MS * 2u, 0u));

    // One of the sec 6.3.7 events starts the schedule again.
    rs_start(work_a, (embed_u32)IDEMIP_ND6_RS_MAX_RT_MS * 2u, 0u, T);
    TEST_ASSERT_TRUE(rs_tick(work_a, (embed_u32)IDEMIP_ND6_RS_MAX_RT_MS * 2u, 0u));
}

// sec 6.3.7: "a host SHOULD send at least one solicitation in the case where an advertisement is
// received prior to having sent a solicitation. Responses to solicited advertisements may contain more
// information than unsolicited advertisements." One goes out, and the schedule then ends.
//
// RFC 4861 sec 6.3.7: "a host SHOULD send at least one solicitation in the case where an advertisement is received
// prior to having sent a solicitation."
void test_an_advertisement_before_the_first_solicitation_lets_one_go_out(void)
{
    Nd6.clear(work_a);
    rs_start(work_a, 0u, 0xFFFFFFFFu, F);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    const embed_u32 due = (embed_u32)IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS;
    TEST_ASSERT_TRUE_MESSAGE(rs_tick(work_a, due, 0u), "no solicitation went out after an early advertisement");
    TEST_ASSERT_FALSE(rs_tick(work_a, due + (embed_u32)IDEMIP_ND6_RTR_SOLICITATION_INTERVAL_MS * 2u, 0u));
}

// A tick reports one event. A Neighbor Solicitation due in the same tick goes first, and the Router
// Solicitation goes on the next tick.
void test_a_router_solicitation_waits_for_a_neighbor_solicitation_of_the_same_tick(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_b, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    rs_start(work_a, 0u, 0u, T);
    TEST_ASSERT_FALSE(rs_tick(work_a, 0u, 0u));
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->solicit);
    TEST_ASSERT_TRUE(rs_tick(work_a, 0u, 0u));
    TEST_ASSERT_FALSE(IDEMIP_ND6_IO(work_a)->solicit);
}

// --- RFC 8028, the first hop of a source --------------------------------------

// The record that @p router advertised @p prefix, at a Valid Lifetime of @p life_s.
static IdemIpStatus rp_set(embed_u8 *w, const embed_u8 *router, const embed_u8 *prefix, embed_u8 len, embed_u32 life_s)
{
    Nd6Io *io = IDEMIP_ND6_IO(w);
    io->prefix_args.router = router;
    io->prefix_args.prefix = prefix;
    io->prefix_args.prefix_len = len;
    io->prefix_args.lifetime_s = life_s;
    Nd6.router_prefix_set(w);
    return io->status;
}

static IdemIpStatus known_at(embed_u8 *w, embed_u8 index)
{
    IDEMIP_ND6_IO(w)->known_index = index;
    Nd6.known_prefix(w);
    return IDEMIP_ND6_IO(w)->status;
}

// Each record while its lifetime runs: the routes come first, and the prefixes of the routers come behind them. No
// sweep runs here.
//
// RFC 10076 sec 3.3: "Entries MUST be removed from the known-local ULA list and the Policy Table when the announced
// RIOs or PIOs become invalid, or an interface address is removed, and there is no covering RIO or PIO."
void test_the_records_of_the_routers_while_they_are_valid(void)
{
    const Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, known_at(work_a, 0u), "no clear came first");
    Nd6.clear(work_a);
    at(work_a, 1000u);
    for (embed_u8 i = 0u; i < IDEMIP_ND6_KNOWN_PREFIXES; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, known_at(work_a, i));
        TEST_ASSERT_NULL(io->known.prefix);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, known_at(work_a, IDEMIP_ND6_KNOWN_PREFIXES));

    IDEMIP_ND6_IO(work_a)->route_args.snac = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_pfx64, 64u, IDEMIP_ICMP6_PRF_MEDIUM, 60u));
    IDEMIP_ND6_IO(work_a)->route_args.snac = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx64, 56u, IDEMIP_ICMP6_PRF_MEDIUM, IDEMIP_ND6_LIFETIME_INFINITE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, known_at(work_a, 0u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx64, io->known.prefix, 8u);
    TEST_ASSERT_EQUAL_UINT8(64u, io->known.prefix_len);
    TEST_ASSERT_TRUE(io->known.route);
    TEST_ASSERT_TRUE(io->known.snac);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, known_at(work_a, 1u));
    TEST_ASSERT_EQUAL_UINT8(56u, io->known.prefix_len);
    TEST_ASSERT_FALSE(io->known.snac);
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    IDEMIP_ND6_IO(work_a)->prefix_args.snac = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_pfx64, 64u, 30u));
    IDEMIP_ND6_IO(work_a)->prefix_args.snac = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, IDEMIP_ND6_LIFETIME_INFINITE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, known_at(work_a, IDEMIP_ND6_NUM_ROUTES));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_pfx64, io->known.prefix, 8u);
    TEST_ASSERT_EQUAL_UINT8(64u, io->known.prefix_len);
    TEST_ASSERT_FALSE(io->known.route);
    TEST_ASSERT_TRUE(io->known.snac);
    at(work_a, 30999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, known_at(work_a, IDEMIP_ND6_NUM_ROUTES));
    at(work_a, 31000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, known_at(work_a, IDEMIP_ND6_NUM_ROUTES));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, known_at(work_a, IDEMIP_ND6_NUM_ROUTES + 1u));
#endif
    at(work_a, 60999u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, known_at(work_a, 0u));
    at(work_a, 61000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, known_at(work_a, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, known_at(work_a, 1u));
}

// Whether the record says @p router advertised a prefix that holds @p addr.
static embed_bool rp_find(embed_u8 *w, const embed_u8 *router, const embed_u8 *addr)
{
    Nd6Io *io = IDEMIP_ND6_IO(w);
    io->prefix_args.router = router;
    io->prefix_args.prefix = addr;
    Nd6.router_prefix_find(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    return io->advertised;
}

// The record needs a cleared borrow, a router, a prefix and a Prefix Length "from 0 to 128" (RFC 4861
// sec 4.6.2). A build without the feature keeps no record: router_prefix_set is ERR on a request it
// would take, and router_prefix_find answers that no router advertised the address.
void test_the_router_prefix_record_needs_a_cleared_borrow_a_router_and_a_prefix(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, rp_set(work_a, g_addr_a, g_pfx64, 64u, 600u));
    IDEMIP_ND6_IO(work_a)->prefix_args.prefix = g_in64;
    Nd6.router_prefix_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);

    Nd6.clear(work_a);
    at(work_a, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, rp_set(work_a, EMBED_NULL, g_pfx64, 64u, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, rp_set(work_a, g_addr_a, EMBED_NULL, 64u, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, rp_set(work_a, g_addr_a, g_pfx64, 129u, 600u));
    IDEMIP_ND6_IO(work_a)->prefix_args.router = EMBED_NULL;
    IDEMIP_ND6_IO(work_a)->prefix_args.prefix = g_in64;
    Nd6.router_prefix_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);
    IDEMIP_ND6_IO(work_a)->prefix_args.router = g_addr_a;
    IDEMIP_ND6_IO(work_a)->prefix_args.prefix = EMBED_NULL;
    Nd6.router_prefix_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status);

    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_ND6_SOURCE_ROUTER ? IDEMIP_OK : IDEMIP_ERR,
                          rp_set(work_a, g_addr_a, g_pfx64, 64u, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_ND6_SOURCE_ROUTER ? EMBED_TRUE : EMBED_FALSE,
                          rp_find(work_a, g_addr_a, g_in64));
}

#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
// 2001:DB8:0:2::/64, the prefix g_in32 lies in.
static const embed_u8 g_pfx_b[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0};

static IdemIpStatus select_from(embed_u8 *w, const embed_u8 *src, const embed_u8 *dst)
{
    IDEMIP_ND6_IO(w)->router_args.src = src;
    return select_for(w, dst);
}

static void pair_put(embed_u8 *w, const embed_u8 *src, const embed_u8 *dst, const embed_u8 *next_hop)
{
    IDEMIP_ND6_IO(w)->dest_args.src = src;
    dst_put(w, dst, next_hop);
}

static IdemIpStatus pair_find(embed_u8 *w, const embed_u8 *src, const embed_u8 *dst)
{
    IDEMIP_ND6_IO(w)->dest_args.src = src;
    return dst_find(w, dst);
}

// A router on the list that the host has confirmed reachable, at a preference.
static void rtr_reachable(embed_u8 *w, const embed_u8 *addr, embed_u8 prf)
{
    nb_set(w, addr, g_lladdr, IDEMIP_ND6_REACHABLE, T, F, T);
    rtr_set_prf(w, addr, prf);
}

// A router on the list whose address resolution has not completed, which RFC 4861 sec 6.3.6 calls
// suspect.
static void rtr_incomplete(embed_u8 *w, const embed_u8 *addr)
{
    nb_set(w, addr, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, T, F, F);
    rtr_set(w, addr, 1800u);
}

// RFC 8028 sec 3.2: "Routers that have advertised the prefix in their Router Advertisement message
// SHOULD be preferred over routers that do not advertise the prefix, regardless of Default Router
// Preference." A source in no advertised prefix, and no source at all, leave the preference to rule.
//
// RFC 8504 sec 5.10: "Hosts that may be deployed in such multihomed environments SHOULD follow the guidance given in
// [RFC8028]."
// RFC 8028 sec 3.1: "the host's characterization of each default router SHOULD include the prefixes it has announced"
// RFC 8028 sec 3.2: "A host SHOULD select default routers for each prefix it is assigned an address in."
// RFC 8028 sec 3.2: "when a host sends a packet using a source address in one of those prefixes and has no history
// directing it otherwise, it SHOULD send it to the indicated default router."
void test_a_router_that_advertised_the_prefix_of_the_source_goes_first(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_reachable(work_a, g_addr_a, IDEMIP_ICMP6_PRF_HIGH);
    rtr_reachable(work_a, g_addr_b, IDEMIP_ICMP6_PRF_LOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in64, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "the router of the source prefix lost to the preference");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in32, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, EMBED_NULL, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// RFC 8028 sec 3.1: when the routers of the source prefix have no route that includes the
// destination "but router Bob-B has, it is irrelevant". The route of another router is longer, and
// the router of the source prefix still goes first.
void test_the_router_of_the_source_prefix_goes_before_a_longer_route(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_reachable(work_a, g_addr_a, IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_a, g_off, 32u, IDEMIP_ICMP6_PRF_HIGH, 600u));
    rtr_reachable(work_a, g_addr_b, IDEMIP_ICMP6_PRF_MEDIUM);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in64, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in32, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);

    // A route through the router of the source prefix goes before its default route.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_off, 32u, IDEMIP_ICMP6_PRF_LOW, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in64, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_NOT_EQUAL_UINT8(IDEMIP_ND6_NONE, IDEMIP_ND6_IO(work_a)->route);
}

// RFC 4191 sec 3.2 still skips a router that is not reachable, and sec 3.5 probes it: the router of
// the source prefix is the router X of "the host would have used router X if router X were reachable".
void test_an_unreachable_router_of_the_source_prefix_is_probed(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_reachable(work_a, g_addr_a, IDEMIP_ICMP6_PRF_MEDIUM);
    rtr_incomplete(work_a, g_addr_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in64, EMBED_NULL));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->probe);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->target, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4861 sec 6.3.6 rule 2's round robin over the routers the host knows nothing of keeps to the
// routers of the source prefix when the best one is one of them.
void test_the_round_robin_keeps_to_the_routers_of_the_source_prefix(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_set(work_a, g_addr_a, 1800u);
    rtr_set(work_a, g_addr_b, 1800u);
    rtr_set(work_a, g_addr_c, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_c, g_pfx64, 64u, 600u));

    embed_u8 last = IDEMIP_ND6_NONE;
    for (unsigned k = 0u; k < 4u; k++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in64, EMBED_NULL));
        TEST_ASSERT_FALSE_MESSAGE(idemip_bytes_eq(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN),
                                  "the round robin left the routers of the source prefix");
        TEST_ASSERT_NOT_EQUAL_UINT8(last, IDEMIP_ND6_IO(work_a)->router);
        last = IDEMIP_ND6_IO(work_a)->router;
    }
}

// With no router reachable, sec 6.3.6 rule 2 goes round every router, and RFC 8028 sec 3.2 keeps the
// turn among the routers of the source prefix. For a source in no advertised prefix, "normal routing
// metrics will apply", so the turn goes round all of them.
void test_with_no_router_reachable_the_round_robin_keeps_to_the_routers_of_the_source_prefix(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_incomplete(work_a, g_addr_a);
    rtr_incomplete(work_a, g_addr_b);
    rtr_incomplete(work_a, g_addr_c);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));

    for (unsigned k = 0u; k < 3u; k++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in64, EMBED_NULL));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    }
    unsigned seen = 0u;
    for (unsigned k = 0u; k < 3u; k++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in32, EMBED_NULL));
        seen |= 1u << IDEMIP_ND6_IO(work_a)->router;
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(7u, seen, "the turn left out a router for a source in no advertised prefix");
}

// The record takes the Valid Lifetime of the option, and a zero one removes it. A prefix of another
// length from the same router is another entry, an infinite one stays, and RFC 4861 sec 6.3.4 says to
// "silently ignore" a link-local prefix.
void test_a_router_prefix_takes_the_valid_lifetime_and_a_zero_one_removes_it(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_pfx64, 64u, 600u));
    TEST_ASSERT_TRUE(rp_find(work_a, g_addr_a, g_in64));
    TEST_ASSERT_FALSE_MESSAGE(rp_find(work_a, g_addr_b, g_in64), "another router took the prefix");
    TEST_ASSERT_FALSE_MESSAGE(rp_find(work_a, g_addr_a, g_in32), "an address outside the prefix matched");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_pfx64, 64u, 0u));
    TEST_ASSERT_FALSE(rp_find(work_a, g_addr_a, g_in64));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_pfx64, 64u, 0u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_addr_b, 64u, 600u));
    TEST_ASSERT_FALSE_MESSAGE(rp_find(work_a, g_addr_a, g_addr_b), "a link-local prefix was taken");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_pfx_b, 64u, IDEMIP_ND6_LIFETIME_INFINITE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 48u, 600u));
    TEST_ASSERT_TRUE(rp_find(work_a, g_addr_b, g_in32));
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT32(600000u, IDEMIP_ND6_IO(work_a)->next_event_ms);

    at(work_a, 500000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));
    at(work_a, 601000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_FALSE_MESSAGE(rp_find(work_a, g_addr_b, g_in32), "the expired /48 still holds");
    TEST_ASSERT_TRUE_MESSAGE(rp_find(work_a, g_addr_b, g_in64), "the refreshed /64 expired");

    at(work_a, 1101000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ND6_IO(work_a)->expired);
    TEST_ASSERT_FALSE(rp_find(work_a, g_addr_b, g_in64));
    TEST_ASSERT_TRUE_MESSAGE(rp_find(work_a, g_addr_a, g_in32), "the infinite entry expired");
}

// A full record gives up an entry whose router is on neither the Default Router List nor the Routing
// Table, since such an entry steers no packet. With every entry from a listed router or a routed one,
// it is BUSY.
void test_a_full_router_prefix_record_gives_up_an_entry_of_a_router_on_no_list(void)
{
    Nd6.clear(work_a);
    at(work_a, 1000u);
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_c, g_off, 32u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_d, g_pfx32, 32u, IDEMIP_ICMP6_PRF_MEDIUM, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_c, nth(0u), 64u, 600u));
    for (unsigned k = 1u; k < IDEMIP_ND6_NUM_ROUTER_PREFIXES; k++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, nth(k), 64u, 600u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, rp_set(work_a, g_addr_b, g_pfx_b, 64u, 600u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_c, g_off, 32u, IDEMIP_ICMP6_PRF_MEDIUM, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx_b, 64u, 600u));
    TEST_ASSERT_TRUE(rp_find(work_a, g_addr_b, g_in32));
    TEST_ASSERT_FALSE_MESSAGE(rp_find(work_a, g_addr_c, nth(0u)), "the entry of the router on no list stayed");
    TEST_ASSERT_TRUE(rp_find(work_a, g_addr_a, nth(1u)));
}

// RFC 8028 sec 3.4: "the host's Destination Cache might need to contain appropriate source-specific
// entries". Two sources to one destination hold two entries, each with its own next hop.
//
// RFC 8028 sec 3.5: "the host SHOULD include the prefix in such history, whatever the setting of the L and A flags in
// the PIO."
void test_the_destination_cache_keys_on_the_source_and_the_destination(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pair_put(work_a, g_in64, g_off, g_addr_a);
    const embed_u8 first = IDEMIP_ND6_IO(work_a)->destination;
    pair_put(work_a, g_in32, g_off, g_addr_b);
    TEST_ASSERT_NOT_EQUAL_UINT8(first, IDEMIP_ND6_IO(work_a)->destination);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in64, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in32, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pair_find(work_a, EMBED_NULL, g_off), "a pair with no source matched");
}

// RFC 8028 sec 3.4: "Hosts SHOULD apply off-link redirects only for the specific pair of source and
// destination addresses concerned". A Redirect that names no source names no pair.
void test_an_off_link_redirect_moves_only_its_pair(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pair_put(work_a, g_in32, g_off, g_addr_a);
    pair_put(work_a, g_in64, g_off, g_addr_a);

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect_pair(work_a, g_addr_a, g_addr_b, g_off, EMBED_NULL));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect_pair(work_a, g_addr_a, g_addr_b, g_off, g_in64));
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->is_router);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in64, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in32, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(g_addr_a, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN,
                                         "an off-link Redirect moved the next hop of another source");
}

// An on-link Redirect is no off-link one: RFC 4861 sec 8.3 makes the destination on-link, whatever
// the source. Every pair of the destination through the router that sent it moves, and a pair
// through another router does not.
void test_an_on_link_redirect_moves_every_pair_of_the_destination_through_its_router(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pair_put(work_a, g_in64, g_off, g_addr_a);
    const embed_u8 first = IDEMIP_ND6_IO(work_a)->destination;
    pair_put(work_a, g_in32, g_off, g_addr_a);
    pair_put(work_a, g_in64_b, g_off, g_addr_b);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect_pair(work_a, g_addr_a, g_off, g_off, EMBED_NULL));
    TEST_ASSERT_TRUE(IDEMIP_ND6_IO(work_a)->on_link);
    TEST_ASSERT_EQUAL_UINT8(first, IDEMIP_ND6_IO(work_a)->destination);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in64, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_off, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in32, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_off, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in64_b, g_off));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_addr_b, IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4861 sec 8.3: "If no Destination Cache entry exists for the destination, an implementation SHOULD create such an
// entry." The first hop of such a destination is the router that next-hop determination gives.
void test_a_redirect_makes_the_entry_that_the_cache_does_not_have(void)
{
    const embed_u8 *const target[2] = {g_addr_b, g_off};
    for (unsigned i = 0u; i < 2u; i++)
    {
        Nd6.clear(work_a);
        at(work_a, 0u);
        rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pair_find(work_a, g_in64, g_off));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect_pair(work_a, g_addr_a, target[i], g_off, g_in64));
        TEST_ASSERT_EQUAL_INT(i == 0u, IDEMIP_ND6_IO(work_a)->is_router);
        TEST_ASSERT_EQUAL_INT(i == 1u, IDEMIP_ND6_IO(work_a)->on_link);
        TEST_ASSERT_EQUAL_HEX8_ARRAY(target[i], IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in64, g_off));
        TEST_ASSERT_EQUAL_HEX8_ARRAY(target[i], IDEMIP_ND6_IO(work_a)->next_hop, IDEMIP_IP6_ADDR_LEN);
        TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_ND6_IO(work_a)->pmtu);
    }
}

// The route of RFC 4191 sec 2.3 gives the first hop of the destinations in its prefix.
void test_a_redirect_of_a_more_specific_route_makes_an_entry(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    rtr_set_ll(work_a, g_addr_b, g_lladdr2, 1800u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_off, 64u, 0u, 1800u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect(work_a, g_addr_a, g_addr_c, g_off));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect(work_a, g_addr_b, g_addr_c, g_off));
}

// RFC 4861 sec 8.1: "The IP source address of the Redirect is the same as the current first-hop router for the
// specified ICMP Destination Address." No entry comes from a node that is not that router.
void test_a_redirect_from_a_node_that_is_not_the_first_hop_makes_no_entry(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(work_a, g_addr_a, g_addr_b, g_off), "with no router");
    rtr_set(work_a, g_addr_a, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(work_a, g_addr_a, g_addr_b, g_off),
                                  "a router that no packet went to");
    rtr_set_ll(work_a, g_addr_a, g_lladdr, 1800u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(work_a, g_addr_b, g_addr_c, g_off), "another node");
#if IDEMIP_ENABLE_ND6_SOURCE_ROUTER
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect_pair(work_a, g_addr_a, g_off, g_off, EMBED_NULL),
                                  "with no pair");
#endif
    pfx_set(work_a, g_off, 64u, 1800u, T);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(work_a, g_addr_a, g_addr_b, g_off), "on the link");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, pair_find(work_a, g_in64, g_off));
    // The entry of the pair names its first hop, whatever next-hop determination gives.
    pfx_set(work_a, g_off, 64u, 0u, T);
    pair_put(work_a, g_in64, g_off, g_addr_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(work_a, g_addr_a, g_addr_c, g_off), "the entry has another");
}

// RFC 4311 sec 3 has a hash give the router of a destination. A Redirect from the other router is not from its first
// hop.
void test_a_redirect_comes_from_the_router_that_the_load_sharing_gives(void)
{
    static const embed_u32 keys[4] = {0x5EED1234u, 0x0BADF00Du, 0x13579BDFu, 0x2468ACE0u};
    for (unsigned i = 0u; i < 4u; i++)
    {
        two_routers(IDEMIP_ND6_REACHABLE, IDEMIP_ND6_REACHABLE);
        IDEMIP_ND6_IO(work_a)->router_args.share_key = keys[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, select_from(work_a, g_in64, g_off));
        const embed_bool first = (embed_bool)(IDEMIP_ND6_IO(work_a)->router == 0u);
        IDEMIP_ND6_IO(work_a)->router_args.share_key = 0u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect(work_a, first ? g_addr_b : g_addr_a, g_addr_c, g_off));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect(work_a, first ? g_addr_a : g_addr_b, g_addr_c, g_off));
    }
}

// One option of @p router for g_pfx64, with its flags and both lifetimes. The result is the view of all the routers.
static const Nd6PrefixView *view_of(const embed_u8 *router, embed_bool on_link, embed_bool autonomous,
                                    embed_u32 valid_s, embed_u32 preferred_s)
{
    Nd6Io *io = IDEMIP_ND6_IO(work_a);
    io->prefix_args.on_link = on_link;
    io->prefix_args.autonomous = autonomous;
    io->prefix_args.preferred_s = preferred_s;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, router, g_pfx64, 64u, valid_s));
    return &io->view;
}

static void check_view(const Nd6PrefixView *view, embed_bool on_link, embed_u32 on_link_s, embed_bool autonomous,
                       embed_u32 valid_s, embed_u32 preferred_s)
{
    TEST_ASSERT_EQUAL_INT(on_link, view->on_link);
    TEST_ASSERT_EQUAL_UINT32(on_link_s, view->on_link_s);
    TEST_ASSERT_EQUAL_INT(autonomous, view->autonomous);
    TEST_ASSERT_EQUAL_UINT32(valid_s, view->valid_s);
    TEST_ASSERT_EQUAL_UINT32(preferred_s, view->preferred_s);
}

// The example of RFC 8028 erratum 6035: router A withdraws the prefix, and router B has it with lifetimes of X and Z.
// The prefix has X and Z, in either order of the options. When B withdraws it too, nothing remains.
void test_a_prefix_keeps_the_lifetimes_of_the_router_that_still_has_it(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    check_view(view_of(g_addr_a, T, T, 1800u, 900u), T, 1800u, T, 1800u, 900u);
    check_view(view_of(g_addr_b, T, T, 600u, 300u), T, 1800u, T, 1800u, 900u);
    at(work_a, 100000u);
    check_view(view_of(g_addr_a, T, T, 0u, 0u), T, 500u, T, 500u, 200u);
    check_view(view_of(g_addr_b, T, T, 600u, 300u), T, 600u, T, 600u, 300u);
    check_view(view_of(g_addr_b, T, T, 0u, 0u), T, 0u, T, 0u, 0u);
}

// The L flag and the A flag each have their own routers, and a lifetime of all one bits is the longest.
void test_each_flag_takes_the_lifetimes_of_the_routers_that_set_it(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    check_view(view_of(g_addr_a, T, F, 1800u, 900u), T, 1800u, F, 0u, 0u);
    check_view(view_of(g_addr_b, F, T, 600u, 300u), T, 1800u, T, 600u, 300u);
    check_view(view_of(g_addr_a, F, F, 1800u, 900u), F, 0u, T, 600u, 300u);
    check_view(view_of(g_addr_b, T, T, IDEMIP_ND6_LIFETIME_INFINITE, IDEMIP_ND6_LIFETIME_INFINITE), T,
               IDEMIP_ND6_LIFETIME_INFINITE, T, IDEMIP_ND6_LIFETIME_INFINITE, IDEMIP_ND6_LIFETIME_INFINITE);
    check_view(view_of(g_addr_a, T, T, 1800u, 900u), T, IDEMIP_ND6_LIFETIME_INFINITE, T, IDEMIP_ND6_LIFETIME_INFINITE,
               IDEMIP_ND6_LIFETIME_INFINITE);
}

// RFC 4862 sec 5.5.3 (c) ignores an option whose Preferred Lifetime is above its Valid Lifetime, so it gives no
// lifetime to an address, now or from the record.
void test_an_option_with_its_lifetimes_the_wrong_way_round_says_nothing_of_addresses(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    check_view(view_of(g_addr_a, T, T, 600u, 601u), T, 600u, F, 0u, 0u);
    check_view(view_of(g_addr_b, F, F, 600u, 300u), T, 600u, F, 0u, 0u);
}

// A router that is known to be unreachable, a lapsed record, and another prefix each have no say.
void test_only_a_live_record_of_the_same_prefix_has_a_say(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    nb_set(work_a, g_addr_a, EMBED_NULL, IDEMIP_ND6_INCOMPLETE, F, F, F);
    (void)view_of(g_addr_a, T, T, 1800u, 900u);
    check_view(view_of(g_addr_b, T, T, 0u, 0u), T, 0u, T, 0u, 0u);

    Nd6.clear(work_a);
    at(work_a, 0u);
    (void)view_of(g_addr_a, T, T, 10u, 5u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_pfx_b, 64u, 1800u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_a, g_pfx64, 48u, 1800u));
    at(work_a, 10000u);
    check_view(view_of(g_addr_b, T, T, 0u, 0u), T, 0u, T, 0u, 0u);
}

// A new record, a removed one and an expired one each change which router goes first for the sources
// under the prefix, so those pairs redo next-hop determination. An on-link pair and a pair from a
// source outside the prefix stay.
void test_a_change_to_the_record_sends_the_sources_under_the_prefix_back_to_next_hop_determination(void)
{
    Nd6.clear(work_a);
    at(work_a, 0u);
    pair_put(work_a, g_in64, g_off, g_addr_a);
    pair_put(work_a, g_in32, g_off, g_addr_a);
    pair_put(work_a, g_in64, g_in64_b, g_in64_b);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pair_find(work_a, g_in64, g_off), "a new record kept the pair");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, pair_find(work_a, g_in32, g_off), "a source outside the prefix went");
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, pair_find(work_a, g_in64, g_in64_b), "an on-link pair went");

    // A refresh changes no first hop.
    pair_put(work_a, g_in64, g_off, g_addr_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 600u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in64, g_off));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 0u));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pair_find(work_a, g_in64, g_off), "a removed record kept the pair");

    pair_put(work_a, g_in64, g_off, g_addr_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rp_set(work_a, g_addr_b, g_pfx64, 64u, 10u));
    pair_put(work_a, g_in64, g_off, g_addr_b);
    at(work_a, 10000u);
    Nd6.tick(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, pair_find(work_a, g_in64, g_off), "an expired record kept the pair");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, pair_find(work_a, g_in32, g_off));
}
#endif

// RFC 4861 sec 6.3.2 gives each host variable a default, and sec 6.3.4 has an advertisement change it. A read changes
// none.
void test_a_read_of_the_host_variables_changes_none(void)
{
    Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    Nd6.params_get(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "no clear ran on the borrow");
    Nd6.clear(work_a);
    Nd6.params_get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP_DEFAULT_TTL, io->cur_hop_limit);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ETH_MAX_PAYLOAD, io->link_mtu);
    io->params_args = (Nd6ParamsArgs){.link_mtu = 1400u, .retrans_timer_ms = 2000u, .cur_hop_limit = 9u};
    Nd6.params_set(work_a);
    io->params_args = (Nd6ParamsArgs){0};
    io->link_mtu = 0u;
    Nd6.params_get(work_a);
    TEST_ASSERT_EQUAL_UINT8(9u, io->cur_hop_limit);
    TEST_ASSERT_EQUAL_UINT32(1400u, io->link_mtu);
    TEST_ASSERT_EQUAL_UINT32(2000u, io->retrans_ms);
}

// RFC 8201 sec 4: an attempt to detect an increase "must not be done less than 5 minutes after a Packet Too Big message
// has been received for the given path", and sec 5.3 has the estimate end after 10 minutes. The next hop stays.
//
// RFC 8201 sec 4: "because the likelihood is that the PMTU will not have increased, this must be done at infrequent
// intervals."
void test_an_estimate_ends_after_its_time(void)
{
    static const embed_u8 dst[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 0x31u};
    static const embed_u8 hop[16] = {0xFEu, 0x80u, [15] = 0x32u};
    const embed_u32 start = 0xFFFFFFFFu - 1000u; // the clock goes through zero
    const embed_u32 again = start + 5000u;
    Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    Nd6.clear(work_a);
    io->tick_args = (Nd6TickArgs){.now_ms = start};
    io->dest_args = (Nd6DestArgs){.dst = dst, .next_hop = hop, .pmtu = 1300u, .neighbor = IDEMIP_ND6_NONE};
    Nd6Cache.dest_set(work_a);
    io->tick_args.now_ms = again;
    Nd6Cache.dest_set(work_a);
    // One with no estimate in it is no message.
    io->tick_args.now_ms = again + 1000u;
    io->dest_args.pmtu = 0u;
    Nd6Cache.dest_set(work_a);
    io->tick_args.now_ms = again + IDEMIP_PMTU6_PROBE_MS - 1u;
    Nd6.tick(work_a);
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_UINT16(1300u, io->pmtu);
    io->tick_args.now_ms++;
    Nd6.tick(work_a);
    Nd6Cache.dest_find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(0u, io->pmtu);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(hop, io->next_hop, 16u);
}

static embed_u32 wait_at(embed_u32 now_ms)
{
    at(work_a, now_ms);
    Nd6.wait(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ND6_IO(work_a)->status);
    return IDEMIP_ND6_IO(work_a)->until_ms;
}

static IdemIpStatus tick_at(embed_u32 now_ms)
{
    at(work_a, now_ms);
    Nd6.tick(work_a);
    return IDEMIP_ND6_IO(work_a)->status;
}

// RFC 4861 sec 6.3.2 has a new ReachableTime "at least every few hours", so that is the wait of a host with no other
// work. The solicitations go RetransTimer apart, and the neighbor that does not answer ends after the last of them. A
// destination through a neighbor that is gone has next-hop determination at once (sec 7.3.3).
//
// RFC 4861 sec 6.3.4: "an implementation SHOULD ensure that a new random value gets re-computed at least once every few
// hours."
void test_the_wait_reaches_each_solicitation(void)
{
    Nd6.wait(EMBED_NULL);
    Nd6.wait(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ND6_IO(work_a)->status, "no clear ran");
    Nd6.clear(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, wait_at(1000u), "the first ReachableTime is due");
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(1000u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ND6_REACHABLE_REDRAW_MS, wait_at(1000u));

    Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    io->neighbor_args = (Nd6NeighborArgs){.addr = g_addr_a, .state = IDEMIP_ND6_INCOMPLETE};
    Nd6Cache.neighbor_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    io->dest_args = (Nd6DestArgs){.dst = g_in64, .next_hop = g_addr_a, .neighbor = io->neighbor};
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    embed_u32 now = 1000u;
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(now));
    for (unsigned i = 0u; i < IDEMIP_ND6_MAX_MULTICAST_SOLICIT; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(now));
        TEST_ASSERT_TRUE(io->solicit);
        TEST_ASSERT_EQUAL_UINT32(IDEMIP_ND6_RETRANS_TIMER_MS, wait_at(now));
        now += IDEMIP_ND6_RETRANS_TIMER_MS;
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(now - 1u));
        TEST_ASSERT_EQUAL_UINT32(1u, wait_at(now - 1u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(now));
    TEST_ASSERT_FALSE(io->solicit);
    TEST_ASSERT_EQUAL_UINT32(1000u + IDEMIP_ND6_REACHABLE_REDRAW_MS - now, wait_at(now));
    // The caller has the index of a neighbor that is gone, and gives it with a destination.
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT32(0u, wait_at(now));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(now));
    TEST_ASSERT_EQUAL_UINT32(1000u + IDEMIP_ND6_REACHABLE_REDRAW_MS - now, wait_at(now));
}

// The estimate of a path MTU ends after IDEMIP_PMTU6_PROBE_MS (RFC 8201 sec 5.3), and each lifetime at its second.
void test_the_wait_reaches_each_lifetime(void)
{
    Nd6Io *const io = IDEMIP_ND6_IO(work_a);
    Nd6.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(1000u));
    io->dest_args = (Nd6DestArgs){.dst = g_in64, .next_hop = g_addr_a, .pmtu = 1300u, .neighbor = IDEMIP_ND6_NONE};
    Nd6Cache.dest_set(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_PMTU6_PROBE_MS, wait_at(1000u));
    pfx_set(work_a, g_pfx64, 64u, 50u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(50000u, wait_at(1000u));
    rtr_set(work_a, g_addr_a, 40u);
    TEST_ASSERT_EQUAL_UINT32(40000u, wait_at(1000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, rio_set(work_a, g_addr_b, g_pfx32, 32u, IDEMIP_ICMP6_PRF_MEDIUM, 30u));
    TEST_ASSERT_EQUAL_UINT32(30000u, wait_at(1000u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, tick_at(30999u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tick_at(31000u));
}
