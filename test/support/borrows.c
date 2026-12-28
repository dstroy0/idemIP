// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file borrows.c
 * @brief The memory of one suite's program: the pool, the site over it, and the owner table.
 */

#include "support/borrows.h"

/**
 * @brief Bytes in the pool every suite takes its borrows from.
 *
 * @note Large enough for the most borrows a suite takes, two instances of each unit with their canary
 *       bytes, and the two words each cell costs.
 */
#ifndef IDEMIP_TEST_POOL_BYTES
#if EMBED_WORD_BITS > 16
#define IDEMIP_TEST_POOL_BYTES (512u * 1024u)
#else
#define IDEMIP_TEST_POOL_BYTES (56u * 1024u)
#endif
#endif

// A pool has no more octets than the word can count. Thus a word of 16 bits has four pools, and a cell comes from the
// first one that has room.
ParsMemoriaeInternae(idemip_test_pool, IDEMIP_TEST_POOL_BYTES);
#if EMBED_WORD_BITS > 16
#define TEST_POOLS(macro_) macro_(idemip_test_pool)
LocusCarcerum(idemip_test_site, MMGR_MAXIMUM_SECURITY(idemip_test_pool));
#else
#define TEST_POOLS(macro_)                                                                                             \
    macro_(idemip_test_pool) macro_(idemip_test_pool_2) macro_(idemip_test_pool_3) macro_(idemip_test_pool_4)
ParsMemoriaeInternae(idemip_test_pool_2, IDEMIP_TEST_POOL_BYTES);
ParsMemoriaeInternae(idemip_test_pool_3, IDEMIP_TEST_POOL_BYTES);
ParsMemoriaeInternae(idemip_test_pool_4, IDEMIP_TEST_POOL_BYTES);
LocusCarcerum(idemip_test_site, MMGR_MAXIMUM_SECURITY(idemip_test_pool), MMGR_MAXIMUM_SECURITY(idemip_test_pool_2),
              MMGR_MAXIMUM_SECURITY(idemip_test_pool_3), MMGR_MAXIMUM_SECURITY(idemip_test_pool_4));
#endif
MMGR_OWNERS(IDEMIP_TEST_OWNERS)

#define TAKE_PERSISTENT(pool_)                                                                                         \
    if (cell == EMBED_NULL)                                                                                            \
    {                                                                                                                  \
        cell = idemip_test_site.pool_.persistent_buf_alloc(bytes, owner);                                              \
    }
#define TAKE_TEMPORARY(pool_)                                                                                          \
    if (cell == EMBED_NULL)                                                                                            \
    {                                                                                                                  \
        cell = idemip_test_site.pool_.temporary_buf_alloc(bytes, owner);                                               \
    }
// The pool of a cell is the one whose storage has its address.
#define GIVE(pool_)                                                                                                    \
    if ((embed_address)cell - (embed_address)mmgr_pars_storage_##pool_ < EMBED_SIZEOF(mmgr_pars_storage_##pool_))      \
    {                                                                                                                  \
        idemip_test_site.pool_.buf_release(cell, owner);                                                               \
    }

void *idemip_test_take(embed_word bytes, const CellOwner *owner)
{
    void *cell = EMBED_NULL;
    TEST_POOLS(TAKE_PERSISTENT)
    if (cell == EMBED_NULL)
    {
        MMGR_FATAL("the suite pool cannot meet a borrow: raise IDEMIP_TEST_POOL_BYTES");
    }
    return cell;
}

void idemip_test_borrow(embed_u8 **slot, embed_word bytes, const CellOwner *owner)
{
    if (*slot != EMBED_NULL)
    {
        return;
    }
    *slot = idemip_test_take(bytes, owner);
}

void idemip_test_give(void *cell, const CellOwner *owner)
{
    TEST_POOLS(GIVE)
}

void *idemip_test_take_work(embed_word bytes, const CellOwner *owner)
{
    void *cell = EMBED_NULL;
    TEST_POOLS(TAKE_TEMPORARY)
    if (cell == EMBED_NULL)
    {
        MMGR_FATAL("the suite pool cannot meet a working set: raise IDEMIP_TEST_POOL_BYTES");
    }
    return cell;
}
