// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file permute.c
 * @brief The keyed permutation of permute.h, in the work region of the caller.
 */

#include "src/permute.h"

EMBED_BEGIN_DECLS

// The rounds of FF1, NIST SP 800-38G sec 5.1 step 6.
#define PERMUTE_ROUNDS 10u

// The input of one round. It has one length, so no input is the start of another.
#define PERMUTE_OFF_WIDTH 1u
#define PERMUTE_OFF_HALF 2u
#define PERMUTE_OFF_TWEAK 4u
#define PERMUTE_OFF_KEY 8u

EMBED_STATIC_ASSERT(PERMUTE_OFF_KEY + IDEMIP_PERMUTE_KEY_BYTES == IDEMIP_PERMUTE_BLOCK_BYTES,
                    "IDEMIP_PERMUTE_BLOCK_BYTES must be the octets of the input of a round");
EMBED_STATIC_ASSERT((IDEMIP_PERMUTE_BLOCK_BYTES & (IDEMIP_ALIGN - 1u)) == 0u,
                    "the hash must start on IDEMIP_ALIGN: it reads its region as words");

// NIST SP 800-38G sec 4.5 has the structure: each round takes one half through the keyed function and combines the
// result with the other half, then the halves change places. A round can be undone for any function, so the whole is a
// permutation. sec 5.1 steps 1 and 6 split an odd width into halves that differ by one bit, and each round keeps the
// width of the half that it changes. An even number of rounds puts each half back in its place.
embed_u32 idemip_permute_forward(const IdemIpPermuteArgs *args)
{
    embed_u8 *const block = args->work;
    embed_u8 *const hash = args->work + IDEMIP_PERMUTE_BLOCK_BYTES;
    const embed_u32 left_bits = (embed_u32)args->width >> 1u;
    const embed_u32 right_bits = (embed_u32)args->width - left_bits;
    const embed_u32 masks[2] = {(1u << left_bits) - 1u, (1u << right_bits) - 1u};
    embed_u32 left = args->value >> right_bits;
    embed_u32 right = args->value & masks[1];

    block[PERMUTE_OFF_WIDTH] = args->width;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + PERMUTE_OFF_TWEAK, .val = args->tweak,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + PERMUTE_OFF_KEY, .at = args->key,
               .size = (embed_word)IDEMIP_PERMUTE_KEY_BYTES);
    for (embed_u8 step = 0u; step < PERMUTE_ROUNDS; step++)
    {
        block[0] = step;
        // Explicit cast narrows a half, which is 16 bits at the most.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = block + PERMUTE_OFF_HALF, .val = (embed_u16)right,
                   .width = MMGR_ENDIAN_16);
        sha256.digest(hash, block, (embed_word)IDEMIP_PERMUTE_BLOCK_BYTES);
        const embed_u32 mixed = left ^ (sha256.word(hash, 7u) & masks[step & 1u]);
        left = right;
        right = mixed;
    }
    return (left << right_bits) | right;
}

EMBED_END_DECLS
