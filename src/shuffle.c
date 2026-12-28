// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file shuffle.c
 * @brief The random order of shuffle.h.
 */

#include "src/shuffle.h"

EMBED_BEGIN_DECLS

// A linear congruential generator over 2^32: an odd addend and a factor of 1 modulo 4 give it the full period.
#define SHUFFLE_FACTOR 1664525u
#define SHUFFLE_ADDEND 1013904223u

// The Fisher-Yates order: each place from the last one down takes one of the codes that have no place yet. The high
// half of the word picks it, because the low bits of such a generator have short periods.
void idemip_shuffle_run(const IdemIpShuffleArgs *args)
{
    embed_u32 word = *args->word;
    for (embed_u32 left = args->count; left > 1u; left--)
    {
        word = (word * SHUFFLE_FACTOR) + SHUFFLE_ADDEND;
        const embed_u32 pick = ((word >> 16) * left) >> 16;
        const embed_u8 code = args->list[pick];
        args->list[pick] = args->list[left - 1u];
        args->list[left - 1u] = code;
    }
    *args->word = word;
}

EMBED_END_DECLS
