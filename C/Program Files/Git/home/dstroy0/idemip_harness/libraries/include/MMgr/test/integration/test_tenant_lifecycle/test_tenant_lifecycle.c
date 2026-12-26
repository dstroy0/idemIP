#include "unity.h"

#include "locus_carcerum/locus_carcerum.h"
#include "memoria_operor/memoria_operor.h"

#define SERIES_CELLULARUM_BYTES 2048u

ParsMemoriaeInternae(secret, SERIES_CELLULARUM_BYTES);
ParsMemoriaeInternae(plain, SERIES_CELLULARUM_BYTES);

LocusCarcerum(ram, MMGR_MAXIMUM_SECURITY(secret), MMGR_MINIMUM_SECURITY(plain));

// The owners every case takes for, declared with the cellblocks as the program's table
#define TENANT_OWNERS(owner_) owner_(cells, "cells")
MMGR_OWNERS(TENANT_OWNERS)

void setUp(void)
{
    mmgr_series_cellularum_emptied(&ram_secret_ctx);
    mmgr_series_cellularum_emptied(&ram_plain_ctx);
}

void tearDown(void)
{
}

void test_the_two_series_cellularum_are_separate(void)
{
    void *s = ram.secret.persistent_buf_alloc((size_t)32, cells);
    void *p = ram.plain.persistent_buf_alloc((size_t)32, cells);

    TEST_ASSERT_NOT_NULL(s);
    TEST_ASSERT_NOT_NULL(p);
    TEST_ASSERT_NOT_EQUAL(s, p);
    TEST_ASSERT_TRUE_MESSAGE(ram.secret.buf_inside(s), "the secure cellblock must claim what it passed out");
    TEST_ASSERT_TRUE_MESSAGE(ram.plain.buf_inside(p), "the plaintext cellblock must claim what it passed out");
    TEST_ASSERT_FALSE_MESSAGE(ram.secret.buf_inside(p), "the secure cellblock must not claim plaintext bytes");
    TEST_ASSERT_FALSE_MESSAGE(ram.plain.buf_inside(s), "the plaintext cellblock must not claim secure bytes");
}

void test_the_allocation_puts_them_back_to_back(void)
{
    TEST_ASSERT_EQUAL_size_t(SERIES_CELLULARUM_BYTES, ram_secret_ctx.size);
    TEST_ASSERT_EQUAL_size_t(SERIES_CELLULARUM_BYTES, ram_plain_ctx.size);

    TEST_ASSERT_FALSE_MESSAGE(ram.secret.buf_inside(ram_plain_ctx.base),
                              "a cellblock must not hold its neighbor's bytes");
    TEST_ASSERT_FALSE_MESSAGE(ram.plain.buf_inside(ram_secret_ctx.base), "in either direction");
}

void test_max_security_release_zeroes_the_cell(void)
{
    unsigned char *p = (unsigned char *)ram.secret.persistent_buf_alloc((size_t)32, cells);

    TEST_ASSERT_NOT_NULL(p);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = p, .bytes = (size_t)32u, .val = (uint8_t)0xA5u);
    TEST_ASSERT_EQUAL_UINT8(0xA5u, p[0]);
    TEST_ASSERT_EQUAL_UINT8(0xA5u, p[31]);

    ram.secret.buf_release(p, cells);
    for (unsigned i = 0; i < 32u; i++)
    {
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, p[i], "released max security bytes must be zeroed");
    }
}

void test_minimum_security_release_does_not_zero(void)
{
    unsigned char *p = (unsigned char *)ram.plain.persistent_buf_alloc((size_t)32, cells);

    TEST_ASSERT_NOT_NULL(p);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = p, .bytes = (size_t)32u, .val = (uint8_t)0xA5u);

    ram.plain.buf_release(p, cells);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0xA5u, p[0], "the minimum security guard does not clear, that is its whole point");
    TEST_ASSERT_EQUAL_UINT8(0xA5u, p[31]);
}

void test_each_series_cellularum_tracks_its_own_fill(void)
{

    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(&ram_secret_ctx));
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(&ram_plain_ctx));

    (void)ram.secret.persistent_buf_alloc((size_t)64, cells);
    TEST_ASSERT_TRUE(mmgr_series_cellularum_persistent_end(&ram_secret_ctx) >= 64u);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_series_cellularum_persistent_end(&ram_plain_ctx),
                                     "one cellblock filling must not move the other");

    const size_t secret_was = mmgr_series_cellularum_persistent_end(&ram_secret_ctx);

    (void)ram.plain.persistent_buf_alloc((size_t)128, cells);
    TEST_ASSERT_EQUAL_size_t(secret_was, mmgr_series_cellularum_persistent_end(&ram_secret_ctx));
    TEST_ASSERT_TRUE(mmgr_series_cellularum_persistent_end(&ram_plain_ctx) >= 128u);
}

void test_release_gives_the_bytes_back_to_the_right_series_cellularum(void)
{
    void *s = ram.secret.persistent_buf_alloc((size_t)64, cells);
    void *p = ram.plain.persistent_buf_alloc((size_t)64, cells);

    TEST_ASSERT_NOT_NULL(s);
    TEST_ASSERT_NOT_NULL(p);

    const size_t plain_held = mmgr_series_cellularum_persistent_end(&ram_plain_ctx);

    ram.secret.buf_release(s, cells);
    TEST_ASSERT_EQUAL_size_t_MESSAGE(0u, mmgr_series_cellularum_persistent_end(&ram_secret_ctx),
                                     "the only cell released, so the tier winds back");
    TEST_ASSERT_EQUAL_size_t_MESSAGE(plain_held, mmgr_series_cellularum_persistent_end(&ram_plain_ctx),
                                     "releasing one cellblock must not touch the other");

    ram.plain.buf_release(p, cells);
    TEST_ASSERT_EQUAL_size_t(0u, mmgr_series_cellularum_persistent_end(&ram_plain_ctx));
}
