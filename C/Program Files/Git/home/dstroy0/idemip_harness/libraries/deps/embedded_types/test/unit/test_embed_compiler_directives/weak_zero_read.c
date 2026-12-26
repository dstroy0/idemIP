/* embedded_types - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file weak_zero_read.c
 * @brief Two objects of EMBED_WEAK_ZERO and their readers, for test_embed_compiler_directives.c.
 *
 * The suite defines weak_zero_replaced, and leaves weak_zero_alone at its default. This unit
 * compiles at -O2, as its CMakeLists.txt sets. At -O2 GCC folds a weak const default into each read
 * that comes after the definition in its unit. Each reader here comes after its definition.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-12-03
 */
#include "embed_compiler_directives.h"
#include <stdint.h>

EMBED_WEAK_ZERO(const uint64_t, weak_zero_replaced)
EMBED_WEAK_ZERO(const uint64_t, weak_zero_alone)

/**
 * @brief Reads weak_zero_replaced.
 *
 * @return The value of the definition that the suite gives.
 */
uint64_t weak_zero_replaced_read(void);

/**
 * @brief Reads weak_zero_alone.
 *
 * @return 0, the default, as no unit defines it.
 */
uint64_t weak_zero_alone_read(void);

uint64_t weak_zero_replaced_read(void)
{
    return weak_zero_replaced;
}

uint64_t weak_zero_alone_read(void)
{
    return weak_zero_alone;
}
