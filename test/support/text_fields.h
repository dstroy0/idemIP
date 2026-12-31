// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file text_fields.h
 * @brief The fields of a line that a suite or a tool builds with numer of MMgr.
 *
 * A field for a string loads the last word of its text whole, so that text needs room after its end. The text of a
 * program has no such room. TEXT_LIT gives the count of its octets, and numer then reads no more than those.
 */

#ifndef IDEMIP_TEST_SUPPORT_TEXT_FIELDS_H
#define IDEMIP_TEST_SUPPORT_TEXT_FIELDS_H

#include "src/idemip_config.h"

#include "numeros_scribo/numeros_scribo.h"

/** @brief The text of a string literal, which takes no value. */
#define TEXT_LIT(text_) {MMGR_FK_LIT, 0u, (embed_u16)(EMBED_SIZEOF((text_)) - 1u), (text_)}

/** @brief A number of 64 bits in base 16, with @p digits_ digits or more. */
#define TEXT_HEX(digits_) {MMGR_FK_HEX, (digits_), 0u, EMBED_NULL}

/** @brief A number of 32 bits in base 10, with @p digits_ digits or more. */
#define TEXT_DIGITS(digits_) {MMGR_FK_DEC, (digits_), 0u, EMBED_NULL}

/** @brief The fields of one line, with the field that ends them. */
#define TEXT_SPEC(...) ((const mmgr_field[]){__VA_ARGS__, MMGR_END})

/** @brief Build a line in the array @p line_ from TEXT_SPEC fields and their MMGR_V values. */
#define TEXT_BUILD(line_, spec_, ...)                                                                                  \
    (embed_word) EMBED_CALL(numer.build, NumerosCfg, .out = (line_), .cap = EMBED_SIZEOF(line_), .spec = (spec_),      \
                            .vals = (const mmgr_fval[]){__VA_ARGS__},                                                  \
                            .nvals = EMBED_SIZEOF(((const mmgr_fval[]){__VA_ARGS__})) / EMBED_SIZEOF(mmgr_fval))

#endif // IDEMIP_TEST_SUPPORT_TEXT_FIELDS_H
