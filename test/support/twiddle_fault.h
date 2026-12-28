// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file twiddle_fault.h
 * @brief Faults of the twiddle constants, for a suite that includes the module with the transform.
 *
 * Each load of a twiddle goes through fault_load. A fault of one load is what a glitch does to a register. A fault of a
 * place gives the same wrong number at each use of it, which is the model of Gupta, arXiv 2610.30383 sec 2.3.
 */

#ifndef IDEMIP_TEST_TWIDDLE_FAULT_H
#define IDEMIP_TEST_TWIDDLE_FAULT_H

#include "src/common.h"

/** @brief The changes of a number: to zero, to the next number, and to its negative. */
#define FAULT_CHANGES 3u

/** @brief The faults of a run. */
typedef struct
{
    const volatile void *table; ///< the first root, and EMBED_NULL for no fault of a place
    embed_u32 octets;           ///< the octets of a root
    embed_u32 places;           ///< the roots of the table
    embed_u32 q;                ///< the modulus
    embed_u32 loads;            ///< the loads up to here
    embed_u32 at;               ///< the load that has a fault, from 1, and 0 for none
    embed_u32 change;           ///< the change of that load
    embed_bool wrong[256];      ///< the places that have a wrong number
    embed_u32 value[256];       ///< that number
} Fault;
static Fault g_fault;

/** @brief The number that a change gives. */
static embed_u32 fault_changed(embed_u32 value, embed_u32 change)
{
    if (change == 0u)
    {
        return 0u;
    }
    return (change == 1u) ? ((value + 1u) % g_fault.q) : ((g_fault.q - value) % g_fault.q);
}

/** @brief The number that a module gets for the one at @p at. */
EMBED_UNUSED static embed_u32 fault_load(const volatile void *at, embed_u32 value)
{
    g_fault.loads++;
    if (g_fault.loads == g_fault.at)
    {
        return fault_changed(value, g_fault.change);
    }
    // Explicit casts take the distance of two addresses. The witness is not in the table, so its distance is too long.
    const embed_address place = ((embed_address)at - (embed_address)g_fault.table) / g_fault.octets;
    return (place < g_fault.places && g_fault.wrong[place]) ? g_fault.value[place] : value;
}

/** @brief No fault, and the count of the loads starts again. */
static void fault_none(void)
{
    g_fault.loads = 0u;
    g_fault.at = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_fault.wrong, .val = 0, .bytes = EMBED_SIZEOF(g_fault.wrong));
}

/** @brief The load number @p at has the change @p change, and no other load has a fault. */
EMBED_UNUSED static void fault_once(embed_u32 at, embed_u32 change)
{
    fault_none();
    g_fault.at = at;
    g_fault.change = change;
}

/** @brief Each use of the root at @p place gives @p value. */
EMBED_UNUSED static void fault_place(embed_u32 place, embed_u32 value)
{
    g_fault.wrong[place] = EMBED_TRUE;
    g_fault.value[place] = value;
}

/** @brief Whether each of the @p len octets at @p at is zero. */
EMBED_UNUSED static embed_bool fault_cleared(const embed_u8 *at, embed_word len)
{
    embed_u8 any = 0u;
    for (embed_word i = 0u; i < len; i++)
    {
        any |= at[i];
    }
    return (embed_bool)(any == 0u);
}

// Each load of the module that comes behind this header.
#define IDEMIP_TWIDDLE_LOAD(at_) fault_load((at_), *(at_))

#endif // IDEMIP_TEST_TWIDDLE_FAULT_H
