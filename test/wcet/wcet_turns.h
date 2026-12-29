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

#endif // IDEMIP_TEST_WCET_WCET_TURNS_H
