// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_ident.h
 * @brief The Identification of each non-atomic IPv4 datagram a source sends, by RFC 6864.
 *
 * RFC 6864 sec 4: "Atomic datagrams: (DF==1)&&(MF==0)&&(frag_offset==0)", and "Non-atomic datagrams:
 * (DF==0)||(MF==1)||(frag_offset>0)". sec 4.1: "Originating sources MAY set the IPv4 ID field of atomic
 * datagrams to any value." A non-atomic datagram takes its Identification here.
 *
 * sec 4.3: "Sources emitting non-atomic datagrams MUST NOT repeat IPv4 ID values within one MDL for a
 * given source address/destination address/protocol tuple." One counter serves every tuple, and a value
 * comes back only after one MDL, so no tuple sees a value twice within one MDL. sec 4.2: "The IPv4 ID of
 * non-atomic datagrams MUST NOT be reused when sending a copy of an earlier non-atomic datagram." A
 * copy takes a new value here, as any datagram does.
 *
 * sec 5.2: "Sources of non-atomic IPv4 datagrams MUST rate-limit their output to comply with the ID
 * uniqueness requirements." The counter steps through the 65536 values in order, and the value space
 * is IDEMIP_IP4_IDENT_BLOCKS blocks. The context keeps the millisecond of the last value each block
 * gave. The first value of a block goes only when that millisecond is one MDL in the past, so a value
 * comes back no earlier than one MDL after it went. Until then a take is BUSY, and that is the rate
 * limit.
 *
 * sec 1 states the MDL "is typically interpreted as two minutes", which is the default of
 * IDEMIP_IP4_IDENT_MDL_MS.
 *
 * With IDEMIP_ENABLE_IP4_IDENT_PERMUTE, the value is not the counter. The blocks go in order, and in a block the
 * keyed permutation of permute.h places the values. Each value of the block still goes once, so the rule above
 * holds. The block and the count of passes are the tweak (NIST SP 800-38G Appendix C), so no pass has the order of
 * an earlier one. A node that sees a value learns the block, and not the count or the next value (RFC 9416 sec 4).
 */

#ifndef IDEMIP_IP4_IDENT_H
#define IDEMIP_IP4_IDENT_H

#include "src/idemip_config.h"

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_IDENT

EMBED_BEGIN_DECLS

/** @brief The bits of a value inside its block. */
#define IDEMIP_IP4_IDENT_BLOCK_BITS (16u - IDEMIP_IP4_IDENT_BLOCK_SHIFT)

/** @brief The values one block of the 16-bit Identification space holds. */
#define IDEMIP_IP4_IDENT_BLOCK_VALUES (65536u >> IDEMIP_IP4_IDENT_BLOCK_SHIFT)

EMBED_STATIC_ASSERT(IDEMIP_IP4_IDENT_BLOCK_SHIFT >= 1u && IDEMIP_IP4_IDENT_BLOCK_SHIFT <= 5u,
                    "IDEMIP_IP4_IDENT_BLOCK_SHIFT must be 1 to 5: the context keeps one bit per block in 32 bits");
EMBED_STATIC_ASSERT(IDEMIP_IP4_IDENT_MDL_MS > 0u && IDEMIP_IP4_IDENT_MDL_MS < 0x80000000u,
                    "IDEMIP_IP4_IDENT_MDL_MS must be above zero and below 2^31: the age of a block is a 32-bit "
                    "difference of two clock readings");

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var Ip4IdentIo::key    what a clear reads: IDEMIP_PERMUTE_KEY_BYTES unpredictable octets (RFC 4086), which it
 *                         copies. Draw them once per boot.
 * @var Ip4IdentIo::now_ms what a take reads: the caller's monotonic millisecond count
 * @var Ip4IdentIo::start  what a clear reads: the first value the counter gives
 * @var Ip4IdentIo::status what the call reports: OK, BUSY, or ERR
 * @var Ip4IdentIo::id     what a take gave: the Identification of the next non-atomic datagram
 */
typedef struct
{
#if IDEMIP_ENABLE_IP4_IDENT_PERMUTE
    const embed_u8 *key;
#endif
    embed_u32 now_ms;
    embed_u16 start;

    IdemIpStatus status;
    embed_u16 id;
} Ip4IdentIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. An entry computes each region as the one pointer it was handed plus a
// compile-time offset, so nothing is derived at runtime. This unit holds no table, so the operand
// block and the context are the whole borrow.

#define IDEMIP_IP4_IDENT_OFF_IO 0u ///< the operand and result block
#define IDEMIP_IP4_IDENT_OFF_CTX (IDEMIP_IP4_IDENT_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(Ip4IdentIo), IDEMIP_ALIGN))

#define IDEMIP_IP4_IDENT_OFF_PERMUTE IDEMIP_IP4_IDENT_CTX_BYTES ///< the work region of permute.h

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IP4_IDENT_IO(w) ((Ip4IdentIo *)(void *)((w) + IDEMIP_IP4_IDENT_OFF_IO))

/**
 * @brief The Identification source of RFC 6864.
 *
 *   IDEMIP_IP4_IDENT_IO(work)->key = boot_key;
 *   IDEMIP_IP4_IDENT_IO(work)->start = random_start;
 *   Ip4Ident.clear(work);
 *   IDEMIP_IP4_IDENT_IO(work)->now_ms = now;
 *   Ip4Ident.take(work);
 *   if (IDEMIP_IP4_IDENT_IO(work)->status == IDEMIP_OK) { fields.id = IDEMIP_IP4_IDENT_IO(work)->id; }
 *
 * @c work is IDEMIP_IP4_IDENT_BORROW bytes the CALLER took, at an address it knows. It is not held
 * past the call, so nothing here aliases it. The borrow IS the counter, and one counter serves every
 * datagram a source sends without DF.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. A take that the rate limit holds back is BUSY, and the same take succeeds when
 * the block it waits on is one MDL old. A datagram that cannot wait can go with DF set instead, as an
 * atomic datagram that takes no value here. A borrow that was never cleared is ERR.
 *
 * @var Ip4IdentNs::clear zero the context, mark the borrow usable, and start the counter at
 *                        @ref Ip4IdentIo::start. With IDEMIP_ENABLE_IP4_IDENT_PERMUTE, no key is ERR, and the
 *                        borrow stays without its mark
 * @var Ip4IdentNs::take  give the next value in @ref Ip4IdentIo::id, or BUSY while that value went
 *                        out less than one MDL before @ref Ip4IdentIo::now_ms
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const take)(embed_u8 *work);
} Ip4IdentNs;

// What the table binds. Each takes the one borrow and nothing else: everything an
// entry reads is an operand in the block at offset zero, or a region of the borrow
// at a fixed offset.
void idemip_ip4_ident_clear(embed_u8 *work);
void idemip_ip4_ident_take(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE rather than declared `extern` against a definition in the .c. A
 * `const` object whose initializer every translation unit can see is a compile-time fact, so
 * `Ip4Ident.entry(w)` resolves to a named function and becomes a direct call, and the table itself is
 * read by nothing at run time and is not emitted. An `extern` table leaves the call indirect: the
 * caller loads the pointer and branches through it, because nothing at the call site says what it
 * holds.
 */
EMBED_TABLE_STORAGE Ip4IdentNs Ip4Ident EMBED_UNUSED = {.clear = idemip_ip4_ident_clear, .take = idemip_ip4_ident_take};
EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_IDENT

#endif // IDEMIP_IP4_IDENT_H
