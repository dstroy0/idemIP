// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file shuffle.h
 * @brief A random order for a short list of codes.
 *
 * RFC 7844 sec 3.1 and sec 4.1: a client that protects its privacy "SHOULD randomize the ordering of options". The
 * order hides which software sent the message. It is no secret, so the generator is a plain one and needs no key.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_SHUFFLE_H
#define IDEMIP_SHUFFLE_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/**
 * @brief What a shuffle takes.
 *
 * @var IdemIpShuffleArgs::list  the codes, which the call puts in their new order
 * @var IdemIpShuffleArgs::word  the state of the generator. The call moves it, so the next order is another one.
 * @var IdemIpShuffleArgs::count the codes in the list
 */
typedef struct
{
    embed_u8 *list;
    embed_u32 *word;
    embed_u8 count;
} IdemIpShuffleArgs;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var IdemIpShuffleNs::run put the list in a random order
 */
typedef struct
{
    void (*run)(const IdemIpShuffleArgs *args);
} IdemIpShuffleNs;
EMBED_TABLE_LAYOUT(IdemIpShuffleNs, run);

/** @name The entry the table points at.
 *  @brief Nameable so a static const table can name it, and for no other reason. The table is the surface.
 *  @{ */
void idemip_shuffle_run(const IdemIpShuffleArgs *args);
/** @} */

EMBED_TABLE_STORAGE IdemIpShuffleNs shuffle EMBED_UNUSED = {.run = idemip_shuffle_run};

EMBED_END_DECLS

#endif // IDEMIP_SHUFFLE_H
