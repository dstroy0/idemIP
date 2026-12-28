// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fill_bytes.h
 * @brief A fill of a suite's bytes at any address, one byte at a time.
 *
 * memor.set stores whole words, and so it takes memory on the grain of a word. A suite also writes
 * patterns into frames at the offsets the wire puts its fields at, and those addresses are off the
 * grain. MMgr has no fill for an address off the grain, and so a suite takes this one.
 */

#ifndef IDEMIP_TEST_FILL_BYTES_H
#define IDEMIP_TEST_FILL_BYTES_H

#include "src/idemip_config.h"

/**
 * @brief Writes val into bytes bytes at dst.
 * @param dst   The first byte to write, of any byte type [BORROWS].
 * @param val   The byte to write into each of them.
 * @param bytes The count.
 */
EMBED_INLINE void fill_bytes(void *dst, embed_u8 val, embed_word bytes)
{
    embed_u8 *const first = dst;
    for (embed_word at = 0u; at < bytes; at++)
    {
        first[at] = val;
    }
}

/** @brief Sets @p octets octets at @p dst to @p val. The array can be longer than an embed_word can count. */
EMBED_INLINE void fill_long(embed_u8 *dst, embed_u8 val, embed_u32 octets)
{
    while (octets != 0u)
    {
        const embed_u32 now = (octets < 32768u) ? octets : 32768u;
        EMBED_CALL(memor.set, MemoriaCfg, .dst = dst, .val = val, .bytes = (embed_word)now);
        dst += now;
        octets -= now;
    }
}

#endif // IDEMIP_TEST_FILL_BYTES_H
