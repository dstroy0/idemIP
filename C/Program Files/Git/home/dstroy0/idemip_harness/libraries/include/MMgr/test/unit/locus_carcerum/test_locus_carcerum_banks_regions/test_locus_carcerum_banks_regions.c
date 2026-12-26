/*
 * MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file test_locus_carcerum_banks_regions.c
 * @brief The closed word at rest of a cellblock of many banks with regions: the top at rest below the cap and at it.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-03
 *
 * @note Compiles the translation unit in, with regions of 256 bytes in all and banks of 1024 bytes. Each pool has
 *       five banks, and a field of 4 bits holds that count. So the frames move in every environment.
 * @note The regions take less than one bank. In one pool they pass the start of the last bank, and the top at rest
 *       takes the bank below its own. In the other pool the top at rest stays in the last bank, and its frame is the
 *       cap.
 */
#define MMGR_CARCER_REGIONS 2u
#define MMGR_CARCER_REGION_BYTES 64u
#define MMGR_CARCER_LARGE_REGION_BYTES 128u
#define MMGR_CARCER_BANK_SHIFT 10u
#include "locus_carcerum/locus_carcerum.h"

#include "embed_atomic.h"
#include "unity.h"

// the owners and the misnamed hook have their definitions in this unit, below: the source leaves its table of none and
// its weak hook out
#define MMGR_OWNERS_IN_THIS_UNIT 1
#define MMGR_MISNAMED_IN_THIS_UNIT 1
#include "locus_carcerum/locus_carcerum.c"

// Five banks with an end 128 bytes into the last, which the regions pass
#define BELOW_BYTES 4224u
// Five banks with an end 512 bytes into the last, which the regions do not pass
#define LEVEL_BYTES 4608u

ParsMemoriaeInternae(below, BELOW_BYTES);
ParsMemoriaeInternae(level, LEVEL_BYTES);
LocusCarcerum(cells, MMGR_MINIMUM_SECURITY(below), MMGR_MINIMUM_SECURITY(level));

#define BELOW_BLOCK (&cells_below_ctx)
#define LEVEL_BLOCK (&cells_level_ctx)

// The owner of the table, which no case takes for
#define BANKED_OWNERS(owner_) owner_(s_one, "one")
MMGR_OWNERS(BANKED_OWNERS)

void mmgr_carcer_owner_misnamed(const CellOwner *named, const CellOwner *cell_owner, size_t bytes)
{
    (void)named;
    (void)cell_owner;
    (void)bytes;
}

void setUp(void)
{
    mmgr_series_cellularum_emptied(BELOW_BLOCK);
    mmgr_series_cellularum_emptied(LEVEL_BLOCK);
}

void tearDown(void)
{
}

// One field of the closed word of a cellblock, at the bit it starts at
static size_t field_of(SeriesCellularum *series, size_t at)
{
    const embed_atomic_word_value closed =
        EMBED_CALL(embed_atomic_word_table.load, EmbedAtomicWordLoadCfg, .word = &series->closed);

    // Explicit cast reads the field as the bank it names
    return (size_t)((closed >> at) & MMGR_CARCER_BANK_FIELD_MASK);
}

void test_a_top_at_rest_below_the_bank_of_the_end_takes_the_bank_below_its_own(void)
{
    const size_t top = BELOW_BYTES - MMGR_CARCER_REGION_AREA;

    TEST_ASSERT_EQUAL_size_t_MESSAGE(5u, MMGR_CARCER_BANK_COUNT(BELOW_BYTES), "the pool spans five banks");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(2u, MMGR_CARCER_BANK_BELOW(top), "the top is in bank 3");
    TEST_ASSERT_EQUAL_size_t(5u, field_of(BELOW_BLOCK, MMGR_CARCER_BANK_COUNT_AT));
    TEST_ASSERT_EQUAL_size_t(0u, field_of(BELOW_BLOCK, MMGR_CARCER_BANK_END_AT));
    TEST_ASSERT_EQUAL_size_t(2u, field_of(BELOW_BLOCK, MMGR_CARCER_BANK_TOP_AT));
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(BELOW_BLOCK));
    TEST_ASSERT_EQUAL_size_t(top, mmgr_series_cellularum_temporary_top(BELOW_BLOCK));
}

void test_a_top_at_rest_in_the_bank_of_the_end_takes_the_cap(void)
{
    const size_t top = LEVEL_BYTES - MMGR_CARCER_REGION_AREA;

    TEST_ASSERT_EQUAL_size_t_MESSAGE(5u, MMGR_CARCER_BANK_COUNT(LEVEL_BYTES), "the pool spans five banks");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(3u, MMGR_CARCER_BANK_BELOW(top), "the top is in bank 4");
    TEST_ASSERT_EQUAL_size_t(5u, field_of(LEVEL_BLOCK, MMGR_CARCER_BANK_COUNT_AT));
    TEST_ASSERT_EQUAL_size_t(0u, field_of(LEVEL_BLOCK, MMGR_CARCER_BANK_END_AT));
    TEST_ASSERT_EQUAL_size_t(MMGR_CARCER_FRAME_CAP(LEVEL_BYTES), field_of(LEVEL_BLOCK, MMGR_CARCER_BANK_TOP_AT));
    TEST_ASSERT_EQUAL_size_t(3u, field_of(LEVEL_BLOCK, MMGR_CARCER_BANK_TOP_AT));
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(LEVEL_BLOCK));
    TEST_ASSERT_EQUAL_size_t(top, mmgr_series_cellularum_temporary_top(LEVEL_BLOCK));
}
