// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Each public entry of each unit with a borrow that is not good. The table comes from the headers of src/, by way of
// test/refusals.py, so an entry that is new is in it.
//
//   1. an entry with a null borrow comes back
//   2. an entry whose borrow had no clear reports ERR, and it writes its operand block alone. The operands are not good
//      either, so an entry that reads one ahead of the check stops this program
//   3. an entry whose borrow is good and whose operands are all zero, each pointer among them, comes back, and it
//   writes
//      no octet behind the borrow
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"
#include "support/borrows.h"
#include "unity.h"

typedef struct
{
    void (*entry)(embed_u8 *work);
    const char *name;
    IdemIpStatus (*status_of)(embed_u8 *work);
    embed_u32 borrow;              // the octets of the borrow
    embed_u32 block;               // where its operand block is
    embed_u32 bytes;               // the octets of that block
    void (*start)(embed_u8 *work); // the entry that makes the borrow good, so it takes one that is not
} Refusal;

#include "refusals.inc"

#define ROWS (EMBED_SIZEOF(g_refusals) / EMBED_SIZEOF(g_refusals[0]))
#define BEHIND 64u // the octets behind a borrow that no entry writes

static embed_u8 *g_work;
static embed_u32 g_most;

void setUp(void)
{
    for (embed_word i = 0u; i < ROWS; i++)
    {
        g_most = (g_refusals[i].borrow > g_most) ? g_refusals[i].borrow : g_most;
    }
    // Explicit cast narrows the octets of the largest borrow, which each build has a word for.
    idemip_test_borrow(&g_work, (embed_word)(g_most + BEHIND), idemip_test_owner_node);
}

void tearDown(void)
{
    // Each borrow goes back with the pool of the case.
}

static unsigned says(unsigned wrong, const char *name, const char *what)
{
    UnityPrint(name);
    UnityPrint(what);
    UNITY_PRINT_EOL();
    return wrong + 1u;
}

void test_each_entry_takes_a_null_borrow(void)
{
    TEST_ASSERT_GREATER_THAN_UINT(0u, ROWS);
    for (embed_word i = 0u; i < ROWS; i++)
    {
        g_refusals[i].entry(EMBED_NULL);
    }
}

// What an entry does wrong with a borrow that has @p fill in each octet, or null.
static const char *fault_of(const Refusal *row, embed_u8 fill)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_work, .val = fill, .bytes = (embed_word)(g_most + BEHIND));
    row->entry(g_work);
    if (row->status_of(g_work) != IDEMIP_ERR)
    {
        return ": it does not report ERR";
    }
    const embed_u32 end = row->block + row->bytes;
    embed_u32 at = 0u;
    while (at < row->borrow + BEHIND && (g_work[at] == fill || (at >= row->block && at < end)))
    {
        at++;
    }
    return (at < row->borrow + BEHIND) ? ": it writes outside its operand block" : EMBED_NULL;
}

void test_each_entry_refuses_a_borrow_with_no_clear(void)
{
    static const embed_u8 fills[] = {0x00u, 0xFFu, 0xA5u};
    unsigned wrong = 0u;
    for (embed_word i = 0u; i < ROWS; i++)
    {
        const Refusal *const row = &g_refusals[i];
        if (row->entry == row->start)
        {
            continue;
        }
        const char *fault = EMBED_NULL;
        for (embed_word k = 0u; k < EMBED_SIZEOF(fills); k++)
        {
            fault = (fault == EMBED_NULL) ? fault_of(row, fills[k]) : fault;
        }
        wrong = (fault != EMBED_NULL) ? says(wrong, row->name, fault) : wrong;
    }
    TEST_ASSERT_EQUAL_UINT(0u, wrong);
}

void test_each_entry_takes_operands_of_zero(void)
{
    unsigned wrong = 0u;
    for (embed_word i = 0u; i < ROWS; i++)
    {
        const Refusal *const row = &g_refusals[i];
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_work, .val = 0, .bytes = (embed_word)(g_most + BEHIND));
        row->start(g_work);
        EMBED_CALL(memor.set, MemoriaCfg, .dst = g_work + row->block, .val = 0, .bytes = (embed_word)row->bytes);
        row->entry(g_work);
        embed_u32 at = row->borrow;
        while (at < row->borrow + BEHIND && g_work[at] == 0u)
        {
            at++;
        }
        wrong = (at < row->borrow + BEHIND) ? says(wrong, row->name, ": it writes behind its borrow") : wrong;
    }
    TEST_ASSERT_EQUAL_UINT(0u, wrong);
}
