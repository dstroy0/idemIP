/*
 * MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file test_locus_carcerum_banks.c
 * @brief The frames of a cellblock of many banks: the closed word at rest, the frame a writer stores for each
 *        boundary, and the read outside a pass that waits out an odd epoch.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-03
 *
 * @note Compiles the translation unit in, with a bank that each width of the closed word holds many of. A field of 9
 *       bits or more takes banks of 64 bytes, and a field of 4 bits takes banks of 1024 bytes. So the pool spans more
 *       than two banks in every environment, and its writers move the frames.
 * @note The suite reads the closed word and the epoch through its own copy of the word table. One case replaces the
 *       load of that copy, and so it sets the epoch that a read outside a pass sees.
 */
#define MMGR_CARCER_BANK_SHIFT ((MMGR_CARCER_BANK_FIELD_BITS >= 9u) ? 6u : 10u)
#include "locus_carcerum/locus_carcerum.h"

#include "embed_atomic.h"
#include "unity.h"

#include <string.h>

// The word table that the unit below calls, a copy of the library's table that one case changes
static EmbedAtomicWordNs s_word_table;

// The load of the library's table, which the changed load calls
static embed_atomic_word_value (*s_word_load)(const EmbedAtomicWordLoadCfg *args);

// Copies the library's table, before the name below takes the unit to the copy
static void word_table_copied(void)
{
    s_word_table = embed_atomic_word_table;
    s_word_load = s_word_table.load;
}

#undef embed_atomic_word_table
#define embed_atomic_word_table s_word_table

// the owners and the misnamed hook have their definitions in this unit, below: the source leaves its table of none and
// its weak hook out
#define MMGR_OWNERS_IN_THIS_UNIT 1
#define MMGR_MISNAMED_IN_THIS_UNIT 1
#include "locus_carcerum/locus_carcerum.c"

#define BANKED_BYTES 4096u
#define PAYLOAD 64u
#define CELLS 4u

ParsMemoriaeInternae(banked, BANKED_BYTES);
LocusCarcerum(cells, MMGR_MINIMUM_SECURITY(banked));

#define BLOCK (&cells_banked_ctx)

// The owner every case takes for, declared with the cellblock as the program's table
#define BANKED_OWNERS(owner_) owner_(s_one, "one")
MMGR_OWNERS(BANKED_OWNERS)

void mmgr_carcer_owner_misnamed(const CellOwner *named, const CellOwner *cell_owner, size_t bytes)
{
    (void)named;
    (void)cell_owner;
    (void)bytes;
}

// The loads of the epoch since the case changed the load
static size_t s_epoch_loads;

// The load of the changed table: the second load of the epoch stores the epoch one higher, which makes an odd epoch
// even
static embed_atomic_word_value epoch_load(const EmbedAtomicWordLoadCfg *args)
{
    const embed_atomic_word_value value = s_word_load(args);

    if (args->word == &BLOCK->epoch)
    {
        s_epoch_loads += 1u;
        if (s_epoch_loads == 2u)
        {
            s_word_table.store(&(EmbedAtomicWordStoreCfg){.word = &BLOCK->epoch, .value = value + 1u});
        }
    }
    return value;
}

void setUp(void)
{
    word_table_copied();
    s_epoch_loads = 0u;
    mmgr_owner_bytes_given(s_one, mmgr_owner_in_use(s_one));
    mmgr_series_cellularum_emptied(BLOCK);
    memset(mmgr_pars_storage_banked, 0, BANKED_BYTES);
}

void tearDown(void)
{
}

// One field of the closed word, at the bit it starts at
static size_t field_of(size_t at)
{
    const embed_atomic_word_value closed = s_word_load(&(EmbedAtomicWordLoadCfg){.word = &BLOCK->closed});

    // Explicit cast reads the field as the bank it names
    return (size_t)((closed >> at) & MMGR_CARCER_BANK_FIELD_MASK);
}

void test_a_cellblock_at_rest_holds_its_bank_count_and_the_frame_of_each_boundary(void)
{
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_BANK_COUNT(BANKED_BYTES), field_of(MMGR_CARCER_BANK_COUNT_AT));
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_END_FRAME(0u, BANKED_BYTES), field_of(MMGR_CARCER_BANK_END_AT));
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_TOP_FRAME(BANKED_BYTES, BANKED_BYTES), field_of(MMGR_CARCER_BANK_TOP_AT));
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(BLOCK));
    TEST_ASSERT_EQUAL_size_t(BANKED_BYTES, mmgr_series_cellularum_temporary_top(BLOCK));
}

void test_a_trim_of_the_persistent_tier_stores_the_frame_of_the_new_end(void)
{
    void *cell[CELLS];
    size_t end_before = 0u;

    for (size_t each = 0u; each < CELLS; each += 1u)
    {
        end_before = mmgr_series_cellularum_persistent_end(BLOCK);
        cell[each] = mmgr_persistent_buf_alloc(BLOCK, PAYLOAD, s_one);
        TEST_ASSERT_NOT_NULL(cell[each]);
    }
    mmgr_buf_release(BLOCK, cell[CELLS - 1u], s_one);
    // the read of the gap runs the trim that the release left owed
    (void)mmgr_buf_available(BLOCK);

    const size_t end = mmgr_series_cellularum_persistent_end(BLOCK);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(end_before, end, "the trim takes the end back to the cell below");
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_END_FRAME(end, BANKED_BYTES), field_of(MMGR_CARCER_BANK_END_AT));
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_BANK_COUNT(BANKED_BYTES), field_of(MMGR_CARCER_BANK_COUNT_AT));
}

void test_a_trim_of_the_temporary_tier_stores_the_frame_of_the_new_top(void)
{
    void *cell[CELLS];
    size_t top_before = BANKED_BYTES;

    for (size_t each = 0u; each < CELLS; each += 1u)
    {
        top_before = mmgr_series_cellularum_temporary_top(BLOCK);
        cell[each] = mmgr_temporary_buf_alloc(BLOCK, PAYLOAD, s_one);
        TEST_ASSERT_NOT_NULL(cell[each]);
    }
    mmgr_buf_release(BLOCK, cell[CELLS - 1u], s_one);
    // the read of the gap runs the trim that the release left owed
    (void)mmgr_buf_available(BLOCK);

    const size_t top = mmgr_series_cellularum_temporary_top(BLOCK);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(top_before, top, "the trim takes the top back to the cell above");
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_TOP_FRAME(top, BANKED_BYTES), field_of(MMGR_CARCER_BANK_TOP_AT));
}

void test_a_read_outside_a_pass_waits_out_an_odd_epoch(void)
{
    s_word_table.store(&(EmbedAtomicWordStoreCfg){.word = &BLOCK->epoch, .value = 1u});
    s_word_table.load = epoch_load;

    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(BLOCK));
    if (MMGR_CARCER_FRAME_CAP(BANKED_BYTES) != 0u)
    {
        // the first two loads read the odd epoch, and the next two read the even epoch that the second load stored
        TEST_ASSERT_EQUAL_size_t(4u, s_epoch_loads);
    }
    else
    {
        // a cellblock whose frames stay at bank 0 reads the boundary word alone
        TEST_ASSERT_EQUAL_size_t(0u, s_epoch_loads);
    }
}
