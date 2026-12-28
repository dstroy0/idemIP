// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file fe25519.c
 * @brief The field of integers modulo 2^255 - 19, on words of 32 bits with products of 64 bits.
 *
 * 2^256 is 38 modulo p, and 2^255 is 19. Thus the high half of a product goes into the low half with a factor of 38.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/fe25519.h"

#if IDEMIP_ENABLE_X25519 || IDEMIP_ENABLE_ED25519

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define FE_WORDS IDEMIP_FE25519_WORDS
#define FE_LOW 0xFFFFFFFFu     ///< the low word of a sum of 64 bits
#define FE_TOP 0x7FFFFFFFu     ///< the bits 224 to 254 of an element, in its last word
#define FE_P_WORD0 0xFFFFFFEDu ///< the first word of p. The six behind it are FE_LOW, and the last is FE_TOP

// The word @p at of p.
static embed_u32 fe_prime(embed_u32 at)
{
    return (at == 0u) ? FE_P_WORD0 : ((at == (FE_WORDS - 1u)) ? FE_TOP : FE_LOW);
}

// The element of the number in the low half of @p wide, with @p carry in front of it. The number is less than 2^263.
static void fe_close(Fe25519 *out, embed_u32 *wide, embed_u32 carry)
{
    // The bits from 255 up go into the low word with a factor of 19. The number is then less than 2^255 + 2^12.
    embed_u64 sum = (embed_u64)((carry << 1) | (wide[FE_WORDS - 1u] >> 31)) * 19u;
    wide[FE_WORDS - 1u] &= FE_TOP;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        sum += wide[at];
        // Explicit cast keeps the low word. The rest is the carry into the next one.
        wide[at] = (embed_u32)(sum & FE_LOW);
        sum >>= 32;
    }
    // The number plus 19 has the bit 255 where the number is p or more. Without the bit it is then the number less p.
    sum = 19u;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        sum += wide[at];
        wide[FE_WORDS + at] = (embed_u32)(sum & FE_LOW);
        sum >>= 32;
    }
    const embed_u32 less = 0u - (wide[(2u * FE_WORDS) - 1u] >> 31);
    wide[(2u * FE_WORDS) - 1u] &= FE_TOP;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        out->word[at] = (wide[FE_WORDS + at] & less) | (wide[at] & ~less);
    }
}

// The element of the product in @p wide.
static void fe_fold(Fe25519 *out, embed_u32 *wide)
{
    embed_u64 sum = 0u;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        sum += wide[at] + ((embed_u64)wide[FE_WORDS + at] * 38u);
        wide[at] = (embed_u32)(sum & FE_LOW);
        sum >>= 32;
    }
    // Explicit cast narrows the carry, which is 38 at most.
    fe_close(out, wide, (embed_u32)sum);
}

void idemip_fe25519_set(Fe25519 *out, embed_u32 value)
{
    out->word[0] = value;
    for (embed_u32 at = 1u; at < FE_WORDS; at++)
    {
        out->word[at] = 0u;
    }
}

void idemip_fe25519_add(Fe25519 *out, const Fe25519 *left, const Fe25519 *right, embed_u32 *wide)
{
    embed_u64 sum = 0u;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        sum += (embed_u64)left->word[at] + right->word[at];
        wide[at] = (embed_u32)(sum & FE_LOW);
        sum >>= 32;
    }
    // Two elements are less than 2^256 together, so no carry goes out of the last word.
    fe_close(out, wide, 0u);
}

void idemip_fe25519_sub(Fe25519 *out, const Fe25519 *left, const Fe25519 *right, embed_u32 *wide)
{
    embed_u64 borrow = 0u;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        // The difference of 64 bits has all ones in its high word where it is negative.
        const embed_u64 part = (embed_u64)left->word[at] - right->word[at] - borrow;
        wide[at] = (embed_u32)(part & FE_LOW);
        borrow = part >> 63;
    }
    // Where the difference is negative, p goes on it, and the carry out of the last word takes the borrow away.
    const embed_u32 less = 0u - (embed_u32)borrow;
    embed_u64 sum = 0u;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        sum += (embed_u64)wide[at] + (fe_prime(at) & less);
        out->word[at] = (embed_u32)(sum & FE_LOW);
        sum >>= 32;
    }
}

void idemip_fe25519_mul(Fe25519 *out, const Fe25519 *left, const Fe25519 *right, embed_u32 *wide)
{
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        wide[at] = 0u;
    }
    for (embed_u32 row = 0u; row < FE_WORDS; row++)
    {
        const embed_u32 factor = left->word[row];
        embed_u64 sum = 0u;
        for (embed_u32 at = 0u; at < FE_WORDS; at++)
        {
            // A product of two words, a word and a carry of one word are 2^64 - 1 at most together.
            sum += ((embed_u64)factor * right->word[at]) + wide[row + at];
            wide[row + at] = (embed_u32)(sum & FE_LOW);
            sum >>= 32;
        }
        wide[row + FE_WORDS] = (embed_u32)sum;
    }
    fe_fold(out, wide);
}

void idemip_fe25519_scale(Fe25519 *out, const Fe25519 *in, embed_u32 factor, embed_u32 *wide)
{
    embed_u64 sum = 0u;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        sum += (embed_u64)in->word[at] * factor;
        wide[at] = (embed_u32)(sum & FE_LOW);
        wide[FE_WORDS + at] = 0u;
        sum >>= 32;
    }
    wide[FE_WORDS] = (embed_u32)sum;
    fe_fold(out, wide);
}

// The square of an element. Each product of two different words comes two times, so the module makes it one time and
// doubles the sum of all of them.
static void fe_square(Fe25519 *out, const Fe25519 *in, embed_u32 *wide)
{
    for (embed_u32 at = 0u; at < (2u * FE_WORDS); at++)
    {
        wide[at] = 0u;
    }
    for (embed_u32 row = 0u; row < (FE_WORDS - 1u); row++)
    {
        const embed_u32 factor = in->word[row];
        embed_u64 sum = 0u;
        for (embed_u32 at = row + 1u; at < FE_WORDS; at++)
        {
            sum += ((embed_u64)factor * in->word[at]) + wide[row + at];
            wide[row + at] = (embed_u32)(sum & FE_LOW);
            sum >>= 32;
        }
        wide[row + FE_WORDS] = (embed_u32)sum;
    }
    embed_u64 sum = 0u;
    embed_u32 shifted = 0u;
    for (embed_u32 row = 0u; row < FE_WORDS; row++)
    {
        const embed_u64 square = (embed_u64)in->word[row] * in->word[row];
        const embed_u32 low = wide[2u * row];
        const embed_u32 high = wide[(2u * row) + 1u];
        sum += (square & FE_LOW) + ((low << 1) | shifted);
        wide[2u * row] = (embed_u32)(sum & FE_LOW);
        sum >>= 32;
        sum += (square >> 32) + ((high << 1) | (low >> 31));
        wide[(2u * row) + 1u] = (embed_u32)(sum & FE_LOW);
        sum >>= 32;
        shifted = high >> 31;
    }
    fe_fold(out, wide);
}

void idemip_fe25519_square(Fe25519 *out, const Fe25519 *in, embed_u32 count, embed_u32 *wide)
{
    fe_square(out, in, wide);
    for (embed_u32 turn = 1u; turn < count; turn++)
    {
        fe_square(out, out, wide);
    }
}

// out = in to the power 2^250 - 1, and spare[1] = in to the power 11. A power of 2^n - 1 squared m times and multiplied
// by the power of 2^m - 1 is the power of 2^(n + m) - 1.
static void fe_chain(Fe25519 *out, const Fe25519 *in, Fe25519 *spare, embed_u32 *wide)
{
    Fe25519 *const other = &spare[0];
    Fe25519 *const eleven = &spare[1];
    idemip_fe25519_square(eleven, in, 1u, wide);     // 2
    idemip_fe25519_square(other, eleven, 2u, wide);  // 8
    idemip_fe25519_mul(other, other, in, wide);      // 9
    idemip_fe25519_mul(eleven, eleven, other, wide); // 11
    idemip_fe25519_square(out, eleven, 1u, wide);    // 22
    idemip_fe25519_mul(out, out, other, wide);       // 31 = 2^5 - 1
    idemip_fe25519_square(other, out, 5u, wide);
    idemip_fe25519_mul(out, out, other, wide); // 2^10 - 1
    // Each length grows by 10 up to 50, and then by 50.
    idemip_fe25519_square(other, out, 10u, wide);
    idemip_fe25519_mul(other, other, out, wide); // 2^20 - 1
    idemip_fe25519_square(other, other, 10u, wide);
    idemip_fe25519_mul(other, other, out, wide); // 2^30 - 1
    idemip_fe25519_square(other, other, 10u, wide);
    idemip_fe25519_mul(other, other, out, wide); // 2^40 - 1
    idemip_fe25519_square(other, other, 10u, wide);
    idemip_fe25519_mul(out, other, out, wide); // 2^50 - 1
    idemip_fe25519_square(other, out, 50u, wide);
    idemip_fe25519_mul(other, other, out, wide); // 2^100 - 1
    idemip_fe25519_square(other, other, 50u, wide);
    idemip_fe25519_mul(other, other, out, wide); // 2^150 - 1
    idemip_fe25519_square(other, other, 50u, wide);
    idemip_fe25519_mul(other, other, out, wide); // 2^200 - 1
    idemip_fe25519_square(other, other, 50u, wide);
    idemip_fe25519_mul(out, other, out, wide); // 2^250 - 1
}

// The power p - 2 = 2^255 - 21, which is (2^250 - 1) * 2^5 + 11.
void idemip_fe25519_invert(Fe25519 *out, const Fe25519 *in, Fe25519 *spare, embed_u32 *wide)
{
    fe_chain(out, in, spare, wide);
    idemip_fe25519_square(out, out, 5u, wide);
    idemip_fe25519_mul(out, out, &spare[1], wide);
}

// The power (p - 5) / 8 = 2^252 - 3, which is (2^250 - 1) * 2^2 + 1.
void idemip_fe25519_root(Fe25519 *out, const Fe25519 *in, Fe25519 *spare, embed_u32 *wide)
{
    fe_chain(out, in, spare, wide);
    idemip_fe25519_square(out, out, 2u, wide);
    idemip_fe25519_mul(out, out, in, wide);
}

// RFC 7748 sec 5: "The cswap function SHOULD be implemented in constant time (i.e., independent of the swap argument)."
void idemip_fe25519_swap(Fe25519 *left, Fe25519 *right, embed_u32 swap)
{
    const embed_u32 mask = 0u - swap;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        const embed_u32 difference = (left->word[at] ^ right->word[at]) & mask;
        left->word[at] ^= difference;
        right->word[at] ^= difference;
    }
}

void idemip_fe25519_take(Fe25519 *out, const Fe25519 *in, embed_u32 take)
{
    const embed_u32 mask = 0u - take;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        out->word[at] ^= (out->word[at] ^ in->word[at]) & mask;
    }
}

embed_bool idemip_fe25519_read(Fe25519 *out, const embed_u8 *in, embed_u32 *wide)
{
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        // Explicit cast narrows the read to the 32 bits that MMGR_ENDIAN_32 reads.
        wide[at] =
            (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = in + (at << 2), .width = MMGR_ENDIAN_32);
    }
    wide[FE_WORDS - 1u] &= FE_TOP;
    const embed_u32 first = wide[0];
    fe_close(out, wide, 0u);
    // The number less p has another first word, because the first word of p is not 0.
    return (embed_bool)(out->word[0] == first);
}

void idemip_fe25519_write(embed_u8 *out, const Fe25519 *in)
{
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = out + (at << 2), .val = in->word[at],
                   .width = MMGR_ENDIAN_32);
    }
}

embed_bool idemip_fe25519_same(const Fe25519 *left, const Fe25519 *right)
{
    embed_u32 difference = 0u;
    for (embed_u32 at = 0u; at < FE_WORDS; at++)
    {
        difference |= left->word[at] ^ right->word[at];
    }
    return (embed_bool)(difference == 0u);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_X25519 || IDEMIP_ENABLE_ED25519
