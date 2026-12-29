// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The counter that tools/dev_env/wcet_count.py puts into each loop of a copy of src/.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_TEST_WCET_WCET_TURNS_H
#define IDEMIP_TEST_WCET_WCET_TURNS_H

#include "src/idemip_config.h"

// Loop @p loop is in its turn @p turns, and its ceiling is @p top.
void wcet_turn(embed_u32 loop, embed_u64 turns, embed_u64 top);

// The size @p size of a span, whose ceiling is @p top. It has its number in the same row as a loop. The return is the
// size.
embed_word wcet_size(embed_u32 loop, embed_u64 top, embed_word size);

// One of the sizes that together have @p top octets at most. @p sum has the ones ahead of it.
embed_word wcet_part(embed_u32 loop, embed_u64 top, embed_word size, embed_u64 *sum);

// A call whose loops below it share their turns, from its start to each of its returns, and one turn of such a loop. A
// turn with no such call around it has no count. The turns of one call are @p top at most.
#define WCET_SHARE(loop_) const embed_u32 wcet_open __attribute__((cleanup(wcet_share_end))) = wcet_share(loop_)
embed_u32 wcet_share(embed_u32 loop);
void wcet_share_end(const embed_u32 *loop);
void wcet_shared(embed_u32 loop, embed_u64 top);

// A call that reaches another function @p top_ times at most, from its start to each of its returns, and one call of
// that function.
#define WCET_MOST(loop_, top_)                                                                                         \
    const embed_u32 wcet_most_##loop_ __attribute__((cleanup(wcet_share_end))) = wcet_most_begin(loop_, top_)
embed_u32 wcet_most_begin(embed_u32 loop, embed_u64 top);
void wcet_most(embed_u32 loop);

// A part of a message inside such a call. The parts of one call have the octets of the message together.
embed_word wcet_octets(embed_u32 loop, embed_word size);

// A call of a public entry. Its turns are the ones of each loop that runs until it returns, and its bound has them all.
// The bound of the stack is for one message of IDEMIP_MESSAGE_BYTES. So a call that has a longer one in it has no test,
// but for an entry that takes a text of any length.
typedef struct
{
    embed_u32 loop;
    embed_u64 begin;
    embed_u64 top;
    embed_u64 longer; // the lengths of more than one message ahead of this call
    embed_bool any;   // the entry takes a text of any length
} WcetEntry;
#define WCET_ENTRY(loop_, top_, any_)                                                                                  \
    const WcetEntry wcet_entry __attribute__((cleanup(wcet_entry_end))) = wcet_entry_begin(loop_, top_, any_)
WcetEntry wcet_entry_begin(embed_u32 loop, embed_u64 top, embed_bool any);
void wcet_entry_end(const WcetEntry *entry);

// The bound of a stream: the turns with no octet, and the turns of each chunk that the octets need.
embed_u64 wcet_stream(embed_u64 fixed, embed_u64 each, embed_u64 chunk, embed_u64 octets);

#endif // IDEMIP_TEST_WCET_WCET_TURNS_H
