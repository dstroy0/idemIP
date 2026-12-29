// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
/**
 * @file defects.c
 * @brief One defect for each query of CodeQL that can find a fault in code of this kind.
 *
 * No build of the library has this file. test/analyzers/codeql.py gives it to the analyzer with the queries of the
 * library, and the analyzer must report each line with a `finds:` mark, by the name of its query, and no other line.
 * Each defect has the right form of the same code next to it, so a query that reports each line of a kind fails too.
 *
 * A `silent:` mark has a defect that the query does not see, which is a known limit of the analyzer. A version that
 * sees it fails the check, and then the mark becomes a `finds:` mark.
 */
#include "embed_types.h"

#define ROWS 8u

typedef struct
{
    embed_u32 row[ROWS];
    embed_u32 count;
} Table;

embed_u8 past_the_end(embed_u8 value);
embed_u8 past_the_end(embed_u8 value)
{
    embed_u8 text[ROWS];
    for (embed_u32 i = 0u; i <= ROWS; i++)
    {
        text[i] = value; // silent: cpp/static-buffer-overflow does not see an octet behind the name of a type
    }
    return text[0];
}

embed_u8 to_the_end(embed_u8 value);
embed_u8 to_the_end(embed_u8 value)
{
    embed_u8 text[ROWS];
    for (embed_u32 i = 0u; i < ROWS; i++)
    {
        text[i] = value;
    }
    return text[0];
}

embed_u32 narrow_counter(const embed_u8 *text, embed_u32 len);
embed_u32 narrow_counter(const embed_u8 *text, embed_u32 len)
{
    embed_u32 sum = 0u;
    for (embed_u8 i = 0u; i < len; i++) // finds: cpp/comparison-with-wider-type
    {
        sum += text[i];
    }
    return sum;
}

embed_u32 wide_counter(const embed_u8 *text, embed_u32 len);
embed_u32 wide_counter(const embed_u8 *text, embed_u32 len)
{
    embed_u32 sum = 0u;
    for (embed_u32 i = 0u; i < len; i++)
    {
        sum += text[i];
    }
    return sum;
}

embed_bool room_left(embed_u32 cap, embed_u32 used);
embed_bool room_left(embed_u32 cap, embed_u32 used)
{
    return (embed_bool)(cap - used > 0u); // finds: cpp/unsigned-difference-expression-compared-zero
}

embed_bool room_left_right(embed_u32 cap, embed_u32 used);
embed_bool room_left_right(embed_u32 cap, embed_u32 used)
{
    return (embed_bool)(cap > used);
}

embed_u32 *next_row(embed_u32 *row);
embed_u32 *next_row(embed_u32 *row)
{
    return row + EMBED_SIZEOF(embed_u32); // finds: cpp/suspicious-add-sizeof
}

embed_u32 *next_row_right(embed_u32 *row);
embed_u32 *next_row_right(embed_u32 *row)
{
    return row + 1u;
}

embed_u64 octets(embed_u32 rows, embed_u32 each);
embed_u64 octets(embed_u32 rows, embed_u32 each)
{
    return rows * each; // finds: cpp/integer-multiplication-cast-to-long
}

embed_u64 octets_right(embed_u32 rows, embed_u32 each);
embed_u64 octets_right(embed_u32 rows, embed_u32 each)
{
    return (embed_u64)rows * each;
}

embed_bool fits(const embed_u8 *at, const embed_u8 *end, embed_u32 len);
embed_bool fits(const embed_u8 *at, const embed_u8 *end, embed_u32 len)
{
    return (embed_bool)(at + len >= at && at + len <= end); // finds: cpp/pointer-overflow-check
}

embed_bool fits_right(const embed_u8 *at, const embed_u8 *end, embed_u32 len);
embed_bool fits_right(const embed_u8 *at, const embed_u8 *end, embed_u32 len)
{
    return (embed_bool)(len <= (embed_u32)(end - at));
}

embed_bool sum_wraps(embed_u16 one, embed_u16 other);
embed_bool sum_wraps(embed_u16 one, embed_u16 other)
{
    return (embed_bool)(one + other < one); // finds: cpp/bad-addition-overflow-check
}

embed_bool sum_wraps_right(embed_u16 one, embed_u16 other);
embed_bool sum_wraps_right(embed_u16 one, embed_u16 other)
{
    return (embed_bool)((embed_u16)(one + other) < one);
}

embed_bool signed_wraps(embed_i32 one, embed_u16 other);
embed_bool signed_wraps(embed_i32 one, embed_u16 other)
{
    return (embed_bool)(one + other < one); // finds: cpp/signed-overflow-check
}

embed_bool signed_wraps_right(embed_i32 one, embed_u16 other);
embed_bool signed_wraps_right(embed_i32 one, embed_u16 other)
{
    return (embed_bool)(one > (embed_i32)0x7FFFFFFF - (embed_i32)other);
}

const embed_u32 *newest(embed_u32 value);
const embed_u32 *newest(embed_u32 value)
{
    embed_u32 row[ROWS];
    row[0] = value;
    return row; // finds: cpp/return-stack-allocated-memory
}

const embed_u32 *newest_right(Table *table, embed_u32 value);
const embed_u32 *newest_right(Table *table, embed_u32 value)
{
    table->row[0] = value;
    return table->row;
}

static const embed_u32 *g_kept;

static void keep(void)
{
    embed_u32 here = 1u;
    g_kept = &here;
}

embed_u32 kept(void);
embed_u32 kept(void)
{
    keep();
    return *g_kept; // finds: cpp/using-expired-stack-address
}

static embed_u32 g_row = 1u;

static void keep_right(void)
{
    g_kept = &g_row;
}

embed_u32 kept_right(void);
embed_u32 kept_right(void)
{
    keep_right();
    return *g_kept;
}

embed_u32 late_check(const embed_u32 *row);
embed_u32 late_check(const embed_u32 *row)
{
    const embed_u32 value = *row;
    return !row ? 0u : value; // finds: cpp/redundant-null-check-simple
}

embed_u32 late_check_of_a_member(const Table *table);
embed_u32 late_check_of_a_member(const Table *table)
{
    const embed_u32 count = table->count;
    return !table ? 0u : count; // silent: cpp/redundant-null-check-simple does not see a read through a member
}

embed_u32 early_check(const embed_u32 *row);
embed_u32 early_check(const embed_u32 *row)
{
    return !row ? 0u : *row;
}
