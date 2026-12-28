// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The fault that tools/dev_env/coupling.py puts on each value that goes from one unit to another, in a copy of src/.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#ifndef IDEMIP_TEST_COUPLING_COUPLING_FAULT_H
#define IDEMIP_TEST_COUPLING_COUPLING_FAULT_H

#include "src/idemip_config.h"

// Value @p place goes through. True where this run has its fault there.
embed_bool coupling_here(embed_u32 place);

// The fault on the @p size octets at @p value: zero in each octet, the lowest bit turned over, or each bit turned over.
// One octet has no fault of the last kind, because an embed_bool has two values. A pointer gets the zero, and a null
// one gets the address of octets that nobody gave. Each other fault of a pointer stops the program and shows nothing.
void coupling_spoil(void *value, embed_word size, embed_bool pointer);

// The value of the expression, with its fault where the run asks for one. __auto_type has the type that the expression
// has as a value, so a structure and an enumeration go through too.
#define COUPLING(place_, ...)                                                                                          \
    __extension__({                                                                                                    \
        __auto_type coupling_value = (__VA_ARGS__);                                                                    \
        if (coupling_here(place_))                                                                                     \
        {                                                                                                              \
            coupling_spoil(                                                                                            \
                &coupling_value, EMBED_SIZEOF(coupling_value),                                                         \
                (embed_bool)(__builtin_classify_type(coupling_value) == __builtin_classify_type((void *)0)));          \
        }                                                                                                              \
        coupling_value;                                                                                                \
    })

#endif // IDEMIP_TEST_COUPLING_COUPLING_FAULT_H
