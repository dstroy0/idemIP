#include "locus_carcerum/locus_carcerum.h"
#include "spatium/spatium.h"

#include "unity.h"

#define A_BYTES 1024u
#define B_BYTES 1024u

ParsMemoriaeInternae(a, A_BYTES);
ParsMemoriaeInternae(b, B_BYTES);

LocusCarcerum(ram, MMGR_MINIMUM_SECURITY(a), MMGR_MAXIMUM_SECURITY(b));

#define QUAD_BYTES 256u

ParsMemoriaeInternae(q0, QUAD_BYTES);
ParsMemoriaeInternae(q1, QUAD_BYTES);
ParsMemoriaeInternae(q2, QUAD_BYTES);
ParsMemoriaeInternae(q3, QUAD_BYTES);

LocusCarcerum(quad, MMGR_MINIMUM_SECURITY(q0), MMGR_MINIMUM_SECURITY(q1), MMGR_MINIMUM_SECURITY(q2),
              MMGR_MINIMUM_SECURITY(q3));

#define OCTO_BYTES 128u

ParsMemoriaeInternae(o0, OCTO_BYTES);
ParsMemoriaeInternae(o1, OCTO_BYTES);
ParsMemoriaeInternae(o2, OCTO_BYTES);
ParsMemoriaeInternae(o3, OCTO_BYTES);
ParsMemoriaeInternae(o4, OCTO_BYTES);
ParsMemoriaeInternae(o5, OCTO_BYTES);
ParsMemoriaeInternae(o6, OCTO_BYTES);
ParsMemoriaeInternae(o7, OCTO_BYTES);

LocusCarcerum(octo, MMGR_MINIMUM_SECURITY(o0), MMGR_MINIMUM_SECURITY(o1), MMGR_MINIMUM_SECURITY(o2),
              MMGR_MINIMUM_SECURITY(o3), MMGR_MINIMUM_SECURITY(o4), MMGR_MINIMUM_SECURITY(o5),
              MMGR_MINIMUM_SECURITY(o6), MMGR_MINIMUM_SECURITY(o7));

// The owners the cases take for, which the queue passes out to the first setUp. The owner queue lives as long
// as the program does
// The owners every case takes for, declared with the cellblocks as the program's table
#define RAM_OWNERS(owner_) owner_(cells, "cells") owner_(grower, "grower")
MMGR_OWNERS(RAM_OWNERS)

void setUp(void)
{
    mmgr_owner_bytes_given(grower, mmgr_owner_in_use(grower));
    mmgr_series_cellularum_emptied(&ram_a_ctx);
    mmgr_series_cellularum_emptied(&ram_b_ctx);
}

void tearDown(void)
{
}

void test_locus_carcerum_header_is_self_contained(void)
{
    TEST_PASS_MESSAGE("locus_carcerum.h compiled with no header before it");
}

void test_the_namespace_is_wired(void)
{
    TEST_ASSERT_EQUAL_size_t_MESSAGE(sizeof(MinimumSecurityGuard), sizeof ram.a,
                                     "a minimum security cellblock is not its own type");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(sizeof(MaxSecurityGuard), sizeof ram.b,
                                     "a max security cellblock is not its own type");
}

void test_the_machinery_sits_below_the_arena(void)
{
    TEST_ASSERT_EQUAL_PTR_MESSAGE(mmgr_pars_storage_a, ram_a_ctx.base, "a cellblock starts at the pool it was given");
    TEST_ASSERT_EQUAL_PTR_MESSAGE(mmgr_pars_storage_b, ram_b_ctx.base, "and so does its neighbor");
}

void test_a_site_does_not_pay_for_the_ceiling(void)
{
    TEST_ASSERT_EQUAL_size_t_MESSAGE(A_BYTES, ram_a_ctx.size, "a cellblock is the size its declaration gave it");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(OCTO_BYTES, octo_o0_ctx.size,
                                     "and another site's cellblocks cost this one nothing");
}

void test_a_four_series_cellularum_site_builds_all_four(void)
{
    TEST_ASSERT_EQUAL_size_t_MESSAGE(QUAD_BYTES, quad_q0_ctx.size, "the count is not capped at two");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(QUAD_BYTES, quad_q3_ctx.size, "and the fourth is a whole cellblock");
}

void test_a_four_series_cellularum_site_positions_them_end_to_end(void)
{
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_q0, quad_q0_ctx.base);
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_q1, quad_q1_ctx.base);
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_q2, quad_q2_ctx.base);
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_q3, quad_q3_ctx.base);
}

void test_every_series_cellularum_of_a_four_series_cellularum_site_allocates_from_its_own_bytes(void)
{
    void *const g0 = quad.q0.persistent_buf_alloc(32u, cells);
    void *const g1 = quad.q1.persistent_buf_alloc(32u, cells);
    void *const g2 = quad.q2.persistent_buf_alloc(32u, cells);
    void *const g3 = quad.q3.persistent_buf_alloc(32u, cells);

    TEST_ASSERT_NOT_NULL_MESSAGE(g0, "an allocation from a declared cellblock must succeed");
    TEST_ASSERT_TRUE_MESSAGE(quad.q0.buf_inside(g0), "and must land inside that cellblock");
    TEST_ASSERT_TRUE_MESSAGE(quad.q1.buf_inside(g1), "and must land inside that cellblock");
    TEST_ASSERT_TRUE_MESSAGE(quad.q2.buf_inside(g2), "and must land inside that cellblock");
    TEST_ASSERT_TRUE_MESSAGE(quad.q3.buf_inside(g3), "and must land inside that cellblock");
    TEST_ASSERT_FALSE_MESSAGE(quad.q0.buf_inside(g3), "a neighbor's bytes are not ours");
}

void test_an_eight_series_cellularum_site_builds_and_allocates(void)
{
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_o0, octo_o0_ctx.base);
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_o7, octo_o7_ctx.base);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(OCTO_BYTES, octo_o7_ctx.size, "eight cellblocks is a legal count");

    void *const first = octo.o0.persistent_buf_alloc(16u, cells);
    void *const last = octo.o7.persistent_buf_alloc(16u, cells);

    TEST_ASSERT_NOT_NULL(first);
    TEST_ASSERT_NOT_NULL(last);
    TEST_ASSERT_TRUE_MESSAGE(octo.o0.buf_inside(first), "the first cellblock passes out storage inside itself");
    TEST_ASSERT_TRUE_MESSAGE(octo.o7.buf_inside(last), "and so does the eighth");
    TEST_ASSERT_FALSE_MESSAGE(octo.o0.buf_inside(last), "which is not the first cellblock's");
}

void test_two_sites_hold_separate_pools(void)
{
    TEST_ASSERT_TRUE_MESSAGE((uintptr_t)mmgr_pars_storage_a != (uintptr_t)mmgr_pars_storage_q0,
                             "two sites' pools are separate objects");
}

void test_init_records_the_site_it_was_given(void)
{
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_a, ram_a_ctx.base);
    TEST_ASSERT_EQUAL_size_t(A_BYTES, ram_a_ctx.size);
    TEST_ASSERT_EQUAL_size_t(B_BYTES, ram_b_ctx.size);
}

void test_the_build_positions_the_series_cellularum_end_to_end(void)
{
    TEST_ASSERT_EQUAL_PTR(mmgr_pars_storage_a, ram_a_ctx.base);
    TEST_ASSERT_EQUAL_size_t(A_BYTES, ram_a_ctx.size);
    TEST_ASSERT_EQUAL_PTR_MESSAGE(mmgr_pars_storage_b, ram_b_ctx.base, "and the second on its own");
    TEST_ASSERT_EQUAL_size_t(B_BYTES, ram_b_ctx.size);
}

void test_a_fresh_series_cellularum_is_empty_and_whole(void)
{
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(&ram_a_ctx));
    TEST_ASSERT_EQUAL_size_t(A_BYTES, ram.a.buf_available());
    TEST_ASSERT_EQUAL_size_t(A_BYTES, mmgr_series_cellularum_temporary_top(&ram_a_ctx));
}

void test_the_owner_readers_answer_what_an_owner_counts(void)
{
    static CellOwner s_unlisted = {"unlisted", 0u, EMBED_ATOMIC_INIT(0u), EMBED_ATOMIC_INIT(0u)};
    const size_t before = mmgr_owner_in_use(cells);

    TEST_ASSERT_FALSE_MESSAGE(mmgr_owner_listed(NULL), "no owner is in no queue");
    TEST_ASSERT_FALSE_MESSAGE(mmgr_owner_listed(&s_unlisted), "a record of the caller's own is none the queue holds");
    TEST_ASSERT_TRUE(mmgr_owner_listed(cells));
    void *const cell = ram.a.persistent_buf_alloc(128u, cells);

    TEST_ASSERT_EQUAL_size_t(before + 128u, mmgr_owner_in_use(cells));
    TEST_ASSERT_TRUE(mmgr_owner_high_water(cells) >= (before + 128u));
    ram.a.buf_release(cell, cells);
    TEST_ASSERT_EQUAL_size_t(before, mmgr_owner_in_use(cells));
    TEST_ASSERT_TRUE_MESSAGE(mmgr_owner_high_water(cells) >= (before + 128u), "the peak is");
}

void test_the_series_cellularum_readers_answer_what_its_tiers_hold(void)
{
    mmgr_series_cellularum_emptied(&ram_a_ctx);
    TEST_ASSERT_TRUE(mmgr_series_cellularum_idle(&ram_a_ctx));
    void *const low = ram.a.persistent_buf_alloc(64u, cells);

    TEST_ASSERT_FALSE_MESSAGE(mmgr_series_cellularum_idle(&ram_a_ctx), "a persistent cell is taken");
    ram.a.buf_release(low, cells);
    TEST_ASSERT_TRUE(mmgr_series_cellularum_idle(&ram_a_ctx));
    void *const high = ram.a.temporary_buf_alloc(64u, cells);

    TEST_ASSERT_FALSE_MESSAGE(mmgr_series_cellularum_idle(&ram_a_ctx), "a temporary cell is taken");
    ram.a.buf_release(high, cells);
#if MMGR_ENABLE_HW_MEM_CAPACITY_CB
    TEST_ASSERT_TRUE(mmgr_series_cellularum_persistent_high_water(&ram_a_ctx) >= 64u);
    TEST_ASSERT_TRUE(mmgr_series_cellularum_temporary_high_water(&ram_a_ctx) >= 64u);
#else
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_high_water(&ram_a_ctx));
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_temporary_high_water(&ram_a_ctx));
#endif
}

void test_align_up_rounds_to_a_whole_word(void)
{
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_buf_align_up(0u));
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_ALIGN, mmgr_buf_align_up(1u));
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_ALIGN, mmgr_buf_align_up(MMGR_CARCER_ALIGN));
    TEST_ASSERT_EQUAL_size_t(2u * MMGR_CARCER_ALIGN, mmgr_buf_align_up(MMGR_CARCER_ALIGN + 1u));
}

void test_both_tiers_hand_out_aligned_addresses(void)
{
    for (size_t n = 1u; n <= 40u; n++)
    {

        setUp();

        void *const p = ram.a.persistent_buf_alloc(n, cells);
        void *const q = ram.a.temporary_buf_alloc(n, cells);

        TEST_ASSERT_NOT_NULL(p);
        TEST_ASSERT_NOT_NULL(q);
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, (uintptr_t)p % MMGR_CARCER_ALIGN, "a persistent cell is misaligned");
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, (uintptr_t)q % MMGR_CARCER_ALIGN, "a temporary cell is misaligned");
    }
}

void test_the_persistent_tier_passes_out_the_bottom_and_walks_up(void)
{
    uint8_t *p = (uint8_t *)ram.a.persistent_buf_alloc(64u, cells);
    uint8_t *q = (uint8_t *)ram.a.persistent_buf_alloc(64u, cells);

    TEST_ASSERT_TRUE_MESSAGE(p < q, "the next cell sits above the first");
    TEST_ASSERT_TRUE(ram.a.buf_inside(p));
}

void test_the_temporary_tier_passes_out_the_top_and_walks_down(void)
{
    uint8_t *p = (uint8_t *)ram.a.temporary_buf_alloc(64u, cells);
    uint8_t *q = (uint8_t *)ram.a.temporary_buf_alloc(64u, cells);

    TEST_ASSERT_TRUE_MESSAGE(q < p, "the next cell sits below the first");
    TEST_ASSERT_TRUE(ram.a.buf_inside(p));
}

void test_the_two_tiers_allocate_from_the_same_gap(void)
{
    const size_t room = ram.a.buf_available();

    (void)ram.a.persistent_buf_alloc(64u, cells);
    (void)ram.a.temporary_buf_alloc(64u, cells);

    TEST_ASSERT_TRUE_MESSAGE(ram.a.buf_available() < room, "both tiers allocate from the same gap");
}

void test_both_tiers_fail_closed(void)
{
    TEST_ASSERT_NULL(ram.a.persistent_buf_alloc(A_BYTES * 4u, cells));
    TEST_ASSERT_NULL(ram.a.temporary_buf_alloc(A_BYTES * 4u, cells));
    TEST_ASSERT_EQUAL_size_t_MESSAGE(A_BYTES, ram.a.buf_available(),
                                     "a refused request must not have moved a boundary");
}

void test_a_cell_given_back_below_the_end_waits_for_the_cells_above_it(void)
{
    void *const p = ram.a.persistent_buf_alloc(64u, cells);
    void *const q = ram.a.persistent_buf_alloc(64u, cells);
    const size_t end_with_both = mmgr_series_cellularum_persistent_end(&ram_a_ctx);

    ram.a.buf_release(p, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(end_with_both, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                     "a cell below a held one stays in the tier");

    void *const r = ram.a.persistent_buf_alloc(64u, cells);

    TEST_ASSERT_TRUE_MESSAGE(r > q, "a take with room in the gap bumps the end past the held cell");
    TEST_ASSERT_TRUE_MESSAGE(mmgr_series_cellularum_persistent_end(&ram_a_ctx) > end_with_both, "and the end moves");
    ram.a.buf_release(r, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(end_with_both, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                     "the cell at the end given back trims the end to the held cell");
    ram.a.buf_release(q, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                     "the held cell given back trims every free cell below it");
    TEST_ASSERT_EQUAL_PTR_MESSAGE(p, ram.a.persistent_buf_alloc(64u, cells), "the next take lands where the first did");
}

void test_the_persistent_tier_releases_out_of_order(void)
{
    void *const p = ram.a.persistent_buf_alloc(32u, cells);
    void *const q = ram.a.persistent_buf_alloc(32u, cells);
    void *const r = ram.a.persistent_buf_alloc(32u, cells);

    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_NOT_NULL(q);
    TEST_ASSERT_NOT_NULL(r);

    ram.a.buf_release(q, cells);
    ram.a.buf_release(p, cells);
    ram.a.buf_release(r, cells);

    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                     "every cell released, so the tier must have wound back to base");
}

void test_cells_given_back_below_a_held_cell_come_off_with_it(void)
{
    void *const p = ram.a.persistent_buf_alloc(32u, cells);
    void *const q = ram.a.persistent_buf_alloc(32u, cells);
    void *const retain = ram.a.persistent_buf_alloc(32u, cells);
    const size_t end_with_three = mmgr_series_cellularum_persistent_end(&ram_a_ctx);

    TEST_ASSERT_NOT_NULL(retain);
    ram.a.buf_release(p, cells);
    ram.a.buf_release(q, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(end_with_three, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                     "two free cells under a held one stay in the tier");
    ram.a.buf_release(retain, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                     "the give at the end trims every free cell below it in turn");

    void *const big = ram.a.persistent_buf_alloc(72u, cells);

    TEST_ASSERT_EQUAL_PTR_MESSAGE(p, big, "the bytes of all three are the gap's again");
}

void test_a_minimum_security_release_leaves_the_bytes_alone(void)
{
    uint8_t *const p = (uint8_t *)ram.a.persistent_buf_alloc(64u, cells);

    for (size_t i = 0; i < 64u; i++)
    {
        p[i] = 0xA5u;
    }
    ram.a.buf_release(p, cells);

    for (size_t i = 0; i < 64u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xA5u, p[i], "an unzeroed release must not touch the bytes");
    }
}

void test_a_max_security_release_zeroes_the_bytes_first(void)
{
    uint8_t *const p = (uint8_t *)ram.b.persistent_buf_alloc(64u, cells);

    for (size_t i = 0; i < 64u; i++)
    {
        p[i] = 0xA5u;
    }
    ram.b.buf_release(p, cells);

    for (size_t i = 0; i < 64u; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, p[i], "a zeroing release must clear every byte");
    }
}

void test_a_max_security_release_zeroes_the_whole_cell(void)
{
    uint8_t *const p = (uint8_t *)ram.b.persistent_buf_alloc(33u, cells);
    const size_t held = mmgr_buf_align_up(33u);
    // The take's alloc_size bounds p at the 33 bytes asked for. The slack past them comes
    // through the cellblock's storage, which holds it: the same address, derived from the base
    uint8_t *const cell = ram_b_ctx.base + (size_t)(p - ram_b_ctx.base);

    for (size_t i = 0; i < held; i++)
    {
        cell[i] = 0xA5u;
    }
    ram.b.buf_release(p, cells);

    for (size_t i = 0; i < held; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, cell[i], "the rounded slack was left holding key material");
    }
}

void test_the_zeroing_clears_exactly_what_it_was_given(void)
{
    static uint8_t probe[128];

    for (size_t n = 1u; n <= 64u; n++)
    {
        for (size_t i = 0; i < sizeof probe; i++)
        {
            probe[i] = 0xA5u;
        }
        mmgr_buf_zero(probe, n);

        for (size_t i = 0; i < n; i++)
        {
            TEST_ASSERT_EQUAL_HEX8_MESSAGE(0x00u, probe[i], "a byte inside the request survived the zeroing");
        }
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xA5u, probe[n], "the zeroing cleared past what it was given");
    }
}

void test_temporary_cells_given_back_in_order_return_the_top_to_where_it_was(void)
{
    const size_t before = mmgr_series_cellularum_temporary_top(&ram_a_ctx);
    void *const first = ram.a.temporary_buf_alloc(64u, cells);
    void *const second = ram.a.temporary_buf_alloc(128u, cells);

    TEST_ASSERT_TRUE(mmgr_series_cellularum_temporary_top(&ram_a_ctx) < before);
    ram.a.buf_release(second, cells);
    ram.a.buf_release(first, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(before, mmgr_series_cellularum_temporary_top(&ram_a_ctx),
                                     "the top must come back to where it was");
}

void test_a_temporary_cell_given_back_under_the_top_waits_for_the_cell_above_it(void)
{
    void *const outer = ram.a.temporary_buf_alloc(64u, cells);
    const size_t between = mmgr_series_cellularum_temporary_top(&ram_a_ctx);
    void *const inner = ram.a.temporary_buf_alloc(32u, cells);

    ram.a.buf_release(inner, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(between, mmgr_series_cellularum_temporary_top(&ram_a_ctx),
                                     "the top comes back over the cell at it");
    ram.a.buf_release(outer, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(ram_a_ctx.size, mmgr_series_cellularum_temporary_top(&ram_a_ctx),
                                     "and over the one under it once that goes");
}

void test_buf_inside_tells_a_series_cellularum_from_its_neighbor(void)
{
    void *p = ram.a.persistent_buf_alloc(32u, cells);
    void *q = ram.b.persistent_buf_alloc(32u, cells);

    TEST_ASSERT_TRUE(ram.a.buf_inside(p));
    TEST_ASSERT_TRUE(ram.b.buf_inside(q));
    TEST_ASSERT_FALSE_MESSAGE(ram.a.buf_inside(q), "a neighbor's bytes are not ours");
    TEST_ASSERT_FALSE_MESSAGE(ram.b.buf_inside(p), "and ours are not the neighbor's");
}

void test_buf_inside_refuses_the_edges(void)
{
    const uint8_t *const base = ram_a_ctx.base;
    const size_t size = ram_a_ctx.size;

    TEST_ASSERT_TRUE(ram.a.buf_inside(base));
    TEST_ASSERT_TRUE(ram.a.buf_inside(base + size - 1u));
    TEST_ASSERT_FALSE_MESSAGE(ram.a.buf_inside(base + size), "one past the end is outside");
    TEST_ASSERT_FALSE_MESSAGE(ram.a.buf_inside(base - 1), "one below the base is outside");
    TEST_ASSERT_FALSE(ram.a.buf_inside(NULL));
}

void test_the_series_cellularum_do_not_share_a_fill_point(void)
{
    (void)ram.a.persistent_buf_alloc(64u, cells);

    TEST_ASSERT_TRUE(mmgr_series_cellularum_persistent_end(&ram_a_ctx) > 0u);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_series_cellularum_persistent_end(&ram_b_ctx),
                                     "one cellblock filling must not move the other");
}

void test_a_span_over_series_cellularum_bytes_carries_the_series_cellularum_address(void)
{
    uint8_t *const p = (uint8_t *)ram.a.persistent_buf_alloc(64u, cells);
    const mmgr_span s = EMBED_CALL(spat.from, SpatiumCfg, .buf = p, .cap = 64u);

    TEST_ASSERT_TRUE_MESSAGE(ram.a.buf_inside(s.buf), "the cellblock the span was allocated from still owns its bytes");
}

void test_the_newest_persistent_cell_grows_in_place(void)
{
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const cell = (uint8_t *)ram.b.persistent_buf_alloc(32u, grower);
    const size_t end_before = mmgr_series_cellularum_persistent_end(&ram_b_ctx);

    TEST_ASSERT_NOT_NULL(cell);
    for (size_t at = 0u; at < 32u; at += 1u)
    {
        cell[at] = 0xA5u;
    }
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const grown = (uint8_t *)ram.b.buf_grow(cell, 96u, grower);

    TEST_ASSERT_EQUAL_PTR_MESSAGE(cell, grown, "a persistent cell retains its address as it grows");
    TEST_ASSERT_EQUAL_size_t(end_before + mmgr_buf_align_up(96u) - mmgr_buf_align_up(32u),
                             mmgr_series_cellularum_persistent_end(&ram_b_ctx));
    for (size_t at = 0u; at < 32u; at += 1u)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0xA5u, grown[at], "the payload retains its bytes");
    }
    for (size_t at = 32u; at < 96u; at += 1u)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, grown[at], "the bytes the growth uncovers are zero");
    }
    TEST_ASSERT_EQUAL_size_t(mmgr_buf_align_up(96u), mmgr_owner_in_use(grower));
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const next = (uint8_t *)ram.b.persistent_buf_alloc(8u, cells);

    TEST_ASSERT_TRUE_MESSAGE(next >= grown + mmgr_buf_align_up(96u), "the next take lands past the grown cell");
    ram.b.buf_release(next, cells);
    ram.b.buf_release(grown, grower);
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_owner_in_use(grower));
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(&ram_b_ctx));
}

void test_a_persistent_cell_with_another_above_it_does_not_grow(void)
{
    void *const first = ram.a.persistent_buf_alloc(32u, cells);
    void *const second = ram.a.persistent_buf_alloc(32u, cells);
    const size_t end_before = mmgr_series_cellularum_persistent_end(&ram_a_ctx);

    TEST_ASSERT_NULL_MESSAGE(ram.a.buf_grow(first, 96u, cells), "a cell under another is not the newest");
    TEST_ASSERT_EQUAL_size_t(end_before, mmgr_series_cellularum_persistent_end(&ram_a_ctx));
    ram.a.buf_release(second, cells);
    ram.a.buf_release(first, cells);
}

// the gap spent on the persistent tier, every cell of it counted to the grower
static void gap_spent(void)
{
    while (ram.a.persistent_buf_alloc(64u, grower) != NULL)
    {
    }
}

void test_a_take_the_gap_cannot_meet_reuses_a_free_cell(void)
{
    void *const first = ram.a.persistent_buf_alloc(64u, grower);
    void *const held = ram.a.persistent_buf_alloc(64u, grower);

    gap_spent();
    TEST_ASSERT_NULL_MESSAGE(ram.a.persistent_buf_alloc(64u, grower), "the gap is spent and no cell is free");
    ram.a.buf_release(first, grower);
    TEST_ASSERT_TRUE_MESSAGE(ram.a.persistent_buf_alloc(64u, grower) == first, "the free cell is reused");
    TEST_ASSERT_NOT_NULL(held);
}

void test_a_reused_cell_splits_what_it_does_not_need(void)
{
    void *const large = ram.a.persistent_buf_alloc(256u, grower);
    void *const held = ram.a.persistent_buf_alloc(64u, grower);

    gap_spent();
    ram.a.buf_release(large, grower);

    void *const first = ram.a.persistent_buf_alloc(64u, grower);
    void *const second = ram.a.persistent_buf_alloc(64u, grower);

    TEST_ASSERT_TRUE_MESSAGE(first == large, "the first take lands on the free cell");
    TEST_ASSERT_TRUE_MESSAGE((char *)second > (char *)first, "the second lands on what the split left");
    TEST_ASSERT_TRUE_MESSAGE((char *)second < (char *)held, "inside the free cell");
}

void test_a_cell_given_back_merges_with_the_free_cell_above_it(void)
{
    void *const one = ram.a.persistent_buf_alloc(64u, grower);
    void *const two = ram.a.persistent_buf_alloc(64u, grower);
    void *const held = ram.a.persistent_buf_alloc(64u, grower);

    gap_spent();
    ram.a.buf_release(two, grower);
    ram.a.buf_release(one, grower);
    TEST_ASSERT_TRUE_MESSAGE(ram.a.persistent_buf_alloc(128u, grower) == one, "two neighbors carry what neither does");
    TEST_ASSERT_NOT_NULL(held);
}

void test_a_cell_given_back_merges_with_the_free_cell_below_it(void)
{
    void *const one = ram.a.persistent_buf_alloc(64u, grower);
    void *const two = ram.a.persistent_buf_alloc(64u, grower);
    void *const held = ram.a.persistent_buf_alloc(64u, grower);

    gap_spent();
    ram.a.buf_release(one, grower);
    ram.a.buf_release(two, grower);
    TEST_ASSERT_TRUE_MESSAGE(ram.a.persistent_buf_alloc(128u, grower) == one, "two neighbors carry what neither does");
    TEST_ASSERT_NOT_NULL(held);
}

void test_temporary_cells_given_back_in_any_order_return_to_the_gap(void)
{
    void *const first = ram.a.temporary_buf_alloc(64u, grower);
    void *const second = ram.a.temporary_buf_alloc(64u, grower);
    void *const third = ram.a.temporary_buf_alloc(64u, grower);

    ram.a.buf_release(second, grower);
    ram.a.buf_release(first, grower);
    TEST_ASSERT_TRUE_MESSAGE(ram.a.buf_available() < A_BYTES, "the cell at the top still holds the tier");
    ram.a.buf_release(third, grower);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(A_BYTES, ram.a.buf_available(),
                                     "the last give trims the top over every free cell above it");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_owner_in_use(grower), "and each came off its owner once");
}

// the gap spent on the temporary tier, every cell of it counted to the grower
static void temporary_gap_spent(void)
{
    while (ram.a.temporary_buf_alloc(64u, grower) != NULL)
    {
    }
}

void test_a_temporary_take_the_gap_cannot_meet_reuses_a_free_cell_of_its_tier(void)
{
    void *const above = ram.a.temporary_buf_alloc(64u, grower);
    void *const freed = ram.a.temporary_buf_alloc(64u, grower);
    void *const below = ram.a.temporary_buf_alloc(64u, grower);

    temporary_gap_spent();
    TEST_ASSERT_NULL_MESSAGE(ram.a.temporary_buf_alloc(64u, grower), "the gap is spent and no cell is free");
    ram.a.buf_release(freed, grower);
    const size_t counted = mmgr_owner_in_use(grower);

    TEST_ASSERT_TRUE_MESSAGE(ram.a.temporary_buf_alloc(64u, grower) == freed, "the free cell is reused");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(counted + 64u, mmgr_owner_in_use(grower), "and counted to its owner");
    TEST_ASSERT_NOT_NULL(above);
    TEST_ASSERT_NOT_NULL(below);
}

void test_a_reused_temporary_cell_splits_what_it_does_not_need_toward_the_gap(void)
{
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const large = (uint8_t *)ram.a.temporary_buf_alloc(256u, grower);
    void *const held = ram.a.temporary_buf_alloc(64u, grower);

    temporary_gap_spent();
    ram.a.buf_release(large, grower);

    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const first = (uint8_t *)ram.a.temporary_buf_alloc(64u, grower);
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const second = (uint8_t *)ram.a.temporary_buf_alloc(64u, grower);

    TEST_ASSERT_TRUE_MESSAGE(first == large + 192u, "the first take lands at the free cell's end away from the gap");
    TEST_ASSERT_TRUE_MESSAGE(second < first, "the second lands below it, on what the split left");
    TEST_ASSERT_TRUE_MESSAGE(second >= large, "inside the free cell");
    TEST_ASSERT_NOT_NULL(held);
}

void test_a_temporary_cell_given_back_merges_with_its_free_neighbors(void)
{
    void *const one = ram.a.temporary_buf_alloc(64u, grower);
    void *const two = ram.a.temporary_buf_alloc(64u, grower);
    void *const held = ram.a.temporary_buf_alloc(64u, grower);

    temporary_gap_spent();
    ram.a.buf_release(one, grower);
    ram.a.buf_release(two, grower);
    TEST_ASSERT_TRUE_MESSAGE(ram.a.temporary_buf_alloc(128u, grower) == two, "two neighbors carry what neither does");
    TEST_ASSERT_NOT_NULL(held);
}

void test_the_temporary_tier_takes_the_fitting_cell_nearest_its_base(void)
{
    void *const high = ram.a.temporary_buf_alloc(64u, grower);
    void *const middle = ram.a.temporary_buf_alloc(64u, grower);
    void *const low = ram.a.temporary_buf_alloc(64u, grower);
    void *const held = ram.a.temporary_buf_alloc(64u, grower);

    temporary_gap_spent();
    ram.a.buf_release(high, grower);
    ram.a.buf_release(low, grower);
    TEST_ASSERT_TRUE_MESSAGE(ram.a.temporary_buf_alloc(64u, grower) == high,
                             "of two free cells the one nearest the cellblock's size is taken");
    TEST_ASSERT_TRUE_MESSAGE(ram.a.temporary_buf_alloc(64u, grower) == low, "then the other");
    TEST_ASSERT_NOT_NULL(middle);
    TEST_ASSERT_NOT_NULL(held);
}

void test_each_take_stays_on_its_own_tier_when_the_gap_is_spent(void)
{
    void *const persistent = ram.a.persistent_buf_alloc(64u, grower);
    void *const persistent_held = ram.a.persistent_buf_alloc(64u, grower);
    void *const temporary_held = ram.a.temporary_buf_alloc(64u, grower);
    void *const temporary = ram.a.temporary_buf_alloc(64u, grower);
    void *const temporary_below = ram.a.temporary_buf_alloc(64u, grower);

    temporary_gap_spent();
    ram.a.buf_release(temporary, grower);
    TEST_ASSERT_NULL_MESSAGE(ram.a.persistent_buf_alloc(64u, grower), "a persistent take leaves a temporary cell");
    TEST_ASSERT_TRUE_MESSAGE(ram.a.temporary_buf_alloc(64u, grower) == temporary,
                             "the temporary tier's own take reuses its free cell");
    ram.a.buf_release(persistent, grower);
    TEST_ASSERT_NULL_MESSAGE(ram.a.temporary_buf_alloc(64u, grower), "a temporary take leaves a persistent cell");
    TEST_ASSERT_TRUE_MESSAGE(ram.a.persistent_buf_alloc(64u, grower) == persistent,
                             "the persistent tier's own take reuses its free cell");
    TEST_ASSERT_NOT_NULL(persistent_held);
    TEST_ASSERT_NOT_NULL(temporary_held);
    TEST_ASSERT_NOT_NULL(temporary_below);
}

void test_a_temporary_cell_given_back_under_the_top_returns_to_the_gap_as_the_cells_above_it_go(void)
{
    void *const above = ram.a.temporary_buf_alloc(64u, grower);
    void *const freed = ram.a.temporary_buf_alloc(64u, grower);
    void *const below = ram.a.temporary_buf_alloc(64u, grower);
    const size_t held = ram.a.buf_available();

    ram.a.buf_release(freed, grower);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(128u, mmgr_owner_in_use(grower), "the give takes its bytes off");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(held, ram.a.buf_available(), "the cell at the top still holds the tier");
    ram.a.buf_release(below, grower);
    TEST_ASSERT_TRUE_MESSAGE(ram.a.buf_available() > held, "the top comes back over the free cells at it");
    ram.a.buf_release(above, grower);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(A_BYTES, ram.a.buf_available(), "and the whole tier returns to the gap");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_owner_in_use(grower), "each cell counted off once");
}

void test_the_top_temporary_cell_grows_by_moving_down(void)
{
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const cell = (uint8_t *)ram.b.temporary_buf_alloc(32u, grower);
    const size_t top_before = mmgr_series_cellularum_temporary_top(&ram_b_ctx);

    TEST_ASSERT_NOT_NULL(cell);
    for (size_t at = 0u; at < 32u; at += 1u)
    {
        cell[at] = 0x5Au;
    }
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const grown = (uint8_t *)ram.b.buf_grow(cell, 96u, grower);
    const size_t growth = mmgr_buf_align_up(96u) - mmgr_buf_align_up(32u);

    TEST_ASSERT_NOT_NULL(grown);
    TEST_ASSERT_EQUAL_PTR_MESSAGE(cell - growth, grown, "a temporary cell moves down by its growth");
    TEST_ASSERT_EQUAL_size_t(top_before - growth, mmgr_series_cellularum_temporary_top(&ram_b_ctx));
    for (size_t at = 0u; at < 32u; at += 1u)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0x5Au, grown[at], "the payload retains its bytes, moved");
    }
    for (size_t at = 32u; at < 96u; at += 1u)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, grown[at], "the bytes the growth uncovers are zero");
    }
    TEST_ASSERT_EQUAL_size_t_MESSAGE(mmgr_buf_align_up(96u), mmgr_owner_in_use(grower),
                                     "the growth counts to the owner the cell names");
    ram.b.buf_release(grown, grower);
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_owner_in_use(grower));
}

void test_a_temporary_cell_below_the_top_does_not_grow(void)
{
    void *const first = ram.a.temporary_buf_alloc(32u, cells);
    void *const second = ram.a.temporary_buf_alloc(32u, cells);
    const size_t top_before = mmgr_series_cellularum_temporary_top(&ram_a_ctx);

    TEST_ASSERT_NOT_NULL(second);
    TEST_ASSERT_NULL_MESSAGE(ram.a.buf_grow(first, 96u, cells), "a cell under the top is not the newest");
    TEST_ASSERT_EQUAL_size_t(top_before, mmgr_series_cellularum_temporary_top(&ram_a_ctx));
    ram.a.buf_release(second, cells);
    ram.a.buf_release(first, cells);
}

void test_a_growth_the_gap_cannot_meet_is_refused(void)
{
    void *const cell = ram.a.persistent_buf_alloc(32u, cells);
    const size_t end_before = mmgr_series_cellularum_persistent_end(&ram_a_ctx);

    TEST_ASSERT_NULL(ram.a.buf_grow(cell, A_BYTES, cells));
    TEST_ASSERT_EQUAL_size_t(end_before, mmgr_series_cellularum_persistent_end(&ram_a_ctx));
    ram.a.buf_release(cell, cells);
}

void test_a_cell_carrying_the_size_asked_is_answered_as_it_is(void)
{
    void *const cell = ram.a.persistent_buf_alloc(64u, cells);
    const size_t end_before = mmgr_series_cellularum_persistent_end(&ram_a_ctx);

    TEST_ASSERT_EQUAL_PTR(cell, ram.a.buf_grow(cell, 16u, cells));
    TEST_ASSERT_EQUAL_size_t(end_before, mmgr_series_cellularum_persistent_end(&ram_a_ctx));
    TEST_ASSERT_NULL(ram.a.buf_grow(NULL, 16u, cells));
    ram.a.buf_release(cell, cells);
}

// the requests over the cellblock: one that rounds past SIZE_MAX to 0, one whose header added to it wraps, and the
// first byte past the cellblock
static const size_t s_over[4] = {SIZE_MAX, SIZE_MAX - 7u, SIZE_MAX - 20u, A_BYTES + 1u};

void test_a_request_over_the_cellblock_is_refused_on_both_tiers(void)
{
    const size_t in_use_before = mmgr_owner_in_use(cells);

    for (unsigned int at = 0u; at < 4u; at += 1u)
    {
        TEST_ASSERT_NULL_MESSAGE(ram.a.persistent_buf_alloc(s_over[at], cells), "a persistent take over the cellblock");
        TEST_ASSERT_NULL_MESSAGE(ram.a.temporary_buf_alloc(s_over[at], cells), "a temporary take over the cellblock");
        TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                         "a refused take leaves the end where it was");
        TEST_ASSERT_EQUAL_size_t_MESSAGE(A_BYTES, mmgr_series_cellularum_temporary_top(&ram_a_ctx),
                                         "a refused take leaves the top where it was");
        TEST_ASSERT_EQUAL_size_t_MESSAGE(in_use_before, mmgr_owner_in_use(cells), "a refused take counts nothing");
    }
    void *const low = ram.a.persistent_buf_alloc(8u, cells);
    void *const high = ram.a.temporary_buf_alloc(8u, cells);

    TEST_ASSERT_NOT_NULL_MESSAGE(low, "a take after the refusals is met");
    TEST_ASSERT_NOT_NULL_MESSAGE(high, "and so is one of the other tier");
    TEST_ASSERT_TRUE_MESSAGE((uint8_t *)low + mmgr_buf_align_up(8u) <= (uint8_t *)high, "the two cells do not overlap");
    ram.a.buf_release(low, cells);
}

void test_a_growth_over_the_cellblock_is_refused_and_leaves_the_cell(void)
{
    // Explicit cast takes the address of the cell as its bytes
    uint8_t *const cell = (uint8_t *)ram.b.persistent_buf_alloc(32u, grower);
    const size_t end_before = mmgr_series_cellularum_persistent_end(&ram_b_ctx);

    TEST_ASSERT_NOT_NULL(cell);
    for (unsigned int at = 0u; at < 4u; at += 1u)
    {
        TEST_ASSERT_NULL_MESSAGE(ram.b.buf_grow(cell, s_over[at], grower), "a growth over the cellblock");
        TEST_ASSERT_EQUAL_size_t_MESSAGE(end_before, mmgr_series_cellularum_persistent_end(&ram_b_ctx),
                                         "a refused growth leaves the end where it was");
        TEST_ASSERT_EQUAL_size_t_MESSAGE(mmgr_buf_align_up(32u), mmgr_owner_in_use(grower),
                                         "a refused growth leaves the cell its size");
    }
    ram.b.buf_release(cell, grower);
}

// This suite defines no mmgr_carcer_owner_misnamed, and so the report goes to the library's weak default
void test_a_release_that_names_another_owner_changes_nothing_and_the_default_report_does_nothing(void)
{
    void *const cell = ram.a.persistent_buf_alloc(64u, cells);
    const size_t cells_before = mmgr_owner_in_use(cells);
    const size_t grower_before = mmgr_owner_in_use(grower);
    const size_t end_before = mmgr_series_cellularum_persistent_end(&ram_a_ctx);

    TEST_ASSERT_NOT_NULL(cell);
    ram.a.buf_release(cell, grower);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(cells_before, mmgr_owner_in_use(cells), "the cell still counts to its owner");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(grower_before, mmgr_owner_in_use(grower), "the owner it named counts nothing off");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(end_before, mmgr_series_cellularum_persistent_end(&ram_a_ctx),
                                     "the cell stays in its tier");
    TEST_ASSERT_EQUAL_PTR(cells, mmgr_owner_of_buf(&ram_a_ctx, cell));
    ram.a.buf_release(cell, cells);
    TEST_ASSERT_EQUAL_size_t(cells_before - 64u, mmgr_owner_in_use(cells));
}

/** @brief The cells a fill holds: one tier's takes of 64 bytes, or both tiers in turn, until the pool refuses. */
#define FILL_MAX (A_BYTES / 64u)

/**
 * @brief Takes 64-byte cells until the pool refuses one: from the persistent tier, the temporary tier, or both in
 *        turn. Each cell lies in the pool, and no two of them meet.
 */
static size_t fill_a(void **held, int persistent, int temporary)
{
    size_t count = 0u;
    void *cell = (void *)1;

    while ((cell != NULL) && (count < FILL_MAX))
    {
        const int up = (persistent != 0) && ((temporary == 0) || ((count & 1u) == 0u));

        cell = up ? ram.a.persistent_buf_alloc(64u, cells) : ram.a.temporary_buf_alloc(64u, cells);
        if (cell != NULL)
        {
            TEST_ASSERT_TRUE_MESSAGE(ram.a.buf_inside(cell), "a cell of a fill lies in the pool");
            for (size_t other = 0u; other < count; other++)
            {
                const uintptr_t at = (uintptr_t)cell;
                const uintptr_t there = (uintptr_t)held[other];

                TEST_ASSERT_TRUE_MESSAGE((at + 64u <= there) || (there + 64u <= at), "two cells of a fill meet");
            }
            held[count] = cell;
            count += 1u;
        }
    }
    return count;
}

void test_the_closed_word_counts_the_banks_of_each_cellblock(void)
{
    TEST_ASSERT_EQUAL_size_t((A_BYTES + MMGR_CARCER_BANK_BYTES - 1u) / MMGR_CARCER_BANK_BYTES,
                             mmgr_series_cellularum_banks(&ram_a_ctx));
    TEST_ASSERT_EQUAL_size_t((OCTO_BYTES + MMGR_CARCER_BANK_BYTES - 1u) / MMGR_CARCER_BANK_BYTES,
                             mmgr_series_cellularum_banks(&octo_o0_ctx));
}

void test_each_tier_fills_the_pool_across_its_banks_and_gives_it_all_back(void)
{
    void *held[FILL_MAX];

    for (int tier = 0; tier < 2; tier++)
    {
        setUp();
        const size_t count = fill_a(held, tier == 0, tier != 0);

        TEST_ASSERT_TRUE_MESSAGE(count >= ((A_BYTES / (64u + (4u * sizeof(embed_atomic_usize)))) - 1u),
                                 "a fill of one tier stops short of the pool");
        TEST_ASSERT_TRUE_MESSAGE(ram.a.buf_available() < (64u + (4u * sizeof(embed_atomic_usize))),
                                 "a fill leaves room for one more cell");
        for (size_t at = count; at > 0u; at--)
        {
            ram.a.buf_release(held[at - 1u], cells);
        }
        TEST_ASSERT_TRUE_MESSAGE(mmgr_series_cellularum_idle(&ram_a_ctx), "a fill given back leaves the pool idle");
        TEST_ASSERT_EQUAL_size_t(A_BYTES, ram.a.buf_available());
    }
}

void test_both_tiers_meet_across_the_banks_and_give_it_all_back_oldest_first(void)
{
    void *held[FILL_MAX];
    const size_t count = fill_a(held, 1, 1);

    TEST_ASSERT_TRUE_MESSAGE(count >= ((A_BYTES / (64u + (4u * sizeof(embed_atomic_usize)))) - 1u),
                             "the tiers meet short of the pool");
    TEST_ASSERT_TRUE(mmgr_series_cellularum_persistent_end(&ram_a_ctx) <=
                     mmgr_series_cellularum_temporary_top(&ram_a_ctx));
    for (size_t at = 0u; at < count; at++)
    {
        ram.a.buf_release(held[at], cells);
    }
    TEST_ASSERT_TRUE_MESSAGE(mmgr_series_cellularum_idle(&ram_a_ctx), "both tiers given back leave the pool idle");
    TEST_ASSERT_EQUAL_size_t(A_BYTES, ram.a.buf_available());
    TEST_ASSERT_NOT_NULL_MESSAGE(ram.a.persistent_buf_alloc(A_BYTES / 2u, cells),
                                 "the pool takes half its bytes after the tiers went back");
}
