// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes.c
 * @brief FIPS 197 AES-128 and AES-256 on planes of bits, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/aes_engine.h" // the cipher of an accelerator
#include "src/crypto/cipher/aes.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define AES_PLANES 8u ///< the bits of an octet: plane 0 has the high bit of each octet of the state

// The working set. No array here has automatic storage duration, so all of it is the caller's. The round keys are last,
// because their number depends on the length of the key.
typedef struct
{
    embed_u32 plane[AES_PLANES];       ///< the state of two blocks. Bit n of a plane is of octet n
    embed_u32 rounds;                  ///< FIPS 197 sec 5, Nr
    embed_u32 pad;                     ///< the round keys start on eight octets
    embed_u16 round_key[][AES_PLANES]; ///< the key schedule, as planes of one block
} AesWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(AesWork) == IDEMIP_AES_HEAD_BYTES,
                    "IDEMIP_AES_HEAD_BYTES must span the planes and the count of the rounds");

#define AES_WORK(w) ((AesWork *)(void *)(w))

#if IDEMIP_AES_ENGINE

// The accelerator takes the octets of the key with each call. The place of the round keys has them.
#define AES_KEY(set) ((embed_u8 *)(void *)(set)->round_key)

embed_bool idemip_aes_key(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    AesWork *const set = AES_WORK(work);
    if (len != IDEMIP_AES128_KEY_LEN && len != IDEMIP_AES256_KEY_LEN)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = AES_KEY(set), .at = key, .size = len);
    // Explicit cast narrows the count, which is 10 or 14.
    set->rounds = (embed_u32)(len >> 2) + 6u;
    return EMBED_TRUE;
}

void idemip_aes_encrypt(embed_u8 *work, const embed_u8 *in, embed_u8 *out, embed_word blocks)
{
    AesWork *const set = AES_WORK(work);
    idemip_aes_engine.encrypt(AES_KEY(set), (embed_word)(set->rounds - 6u) << 2, in, out, blocks);
}

#else // the software cipher

// --- the planes ------------------------------------------------------------

// Turn a square of eight octets by its diagonal: bit b of octet n goes to bit n of octet b. @p low has the octets 0 to
// 3 and @p high the octets 4 to 7, each with its first octet in the low bits.
static void aes_turn(embed_u32 *low, embed_u32 *high)
{
    embed_u32 first = *low;
    embed_u32 second = *high;
    embed_u32 swap = (first ^ (first >> 7)) & 0x00AA00AAu;
    first ^= swap ^ (swap << 7);
    swap = (second ^ (second >> 7)) & 0x00AA00AAu;
    second ^= swap ^ (swap << 7);
    swap = (first ^ (first >> 14)) & 0x0000CCCCu;
    first ^= swap ^ (swap << 14);
    swap = (second ^ (second >> 14)) & 0x0000CCCCu;
    second ^= swap ^ (swap << 14);
    swap = (first ^ (second << 4)) & 0xF0F0F0F0u;
    *low = first ^ swap;
    *high = second ^ (swap >> 4);
}

// A word of four octets with the first one in the low bits.
static embed_u32 aes_rd(const embed_u8 *from)
{
    // Explicit cast narrows the read to the 32 bits that MMGR_ENDIAN_32 reads.
    return (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = from, .width = MMGR_ENDIAN_32);
}

static void aes_wr(embed_u8 *to, embed_u32 word)
{
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = to, .val = word, .width = MMGR_ENDIAN_32);
}

// @p count octets to planes, 16 or 32. The octets are in the order of the state of FIPS 197 sec 3.4. A second block
// takes the high half of each plane.
static void aes_split(embed_u32 *plane, const embed_u8 *octets, embed_u32 count)
{
    for (embed_u32 bit = 0u; bit < AES_PLANES; bit++)
    {
        plane[bit] = 0u;
    }
    for (embed_u32 at = 0u; at < count; at += 8u)
    {
        embed_u32 low = aes_rd(octets + at);
        embed_u32 high = aes_rd(octets + at + 4u);
        aes_turn(&low, &high);
        for (embed_u32 bit = 0u; bit < 4u; bit++)
        {
            plane[7u - bit] |= ((low >> (bit << 3)) & 0xFFu) << at;
            plane[3u - bit] |= ((high >> (bit << 3)) & 0xFFu) << at;
        }
    }
}

// Planes to @p count octets, 16 or 32.
static void aes_join(embed_u8 *octets, const embed_u32 *plane, embed_u32 count)
{
    for (embed_u32 at = 0u; at < count; at += 8u)
    {
        embed_u32 low = 0u;
        embed_u32 high = 0u;
        for (embed_u32 bit = 0u; bit < 4u; bit++)
        {
            low |= ((plane[7u - bit] >> at) & 0xFFu) << (bit << 3);
            high |= ((plane[3u - bit] >> at) & 0xFFu) << (bit << 3);
        }
        aes_turn(&low, &high);
        aes_wr(octets + at, low);
        aes_wr(octets + at + 4u, high);
    }
}

// FIPS 197 sec 5.1.1 steps 1 and 2, SubBytes on every octet at once: the circuit of Boyar and Peralta with 115 gates.
// It has the inverse of FIPS 197 sec 4.4 and the affine transformation. The names are those of its publication. A plane
// with one block carries 16 octets in its low bits, and nothing reads the high bits.
// FIPS 197 sec 6.4: "Protecting implementations of the AES algorithm against implementation attacks where applicable
// should be considered." Each substitution is logic on planes of bits, with no table and no branch, so its time does
// not depend on the key or on the text.
static void aes_sub(embed_u32 *plane)
{
    const embed_u32 y14 = plane[3] ^ plane[5];
    const embed_u32 y13 = plane[0] ^ plane[6];
    const embed_u32 y9 = plane[0] ^ plane[3];
    const embed_u32 y8 = plane[0] ^ plane[5];
    const embed_u32 t0 = plane[1] ^ plane[2];
    const embed_u32 y1 = t0 ^ plane[7];
    const embed_u32 y4 = y1 ^ plane[3];
    const embed_u32 y12 = y13 ^ y14;
    const embed_u32 y2 = y1 ^ plane[0];
    const embed_u32 y5 = y1 ^ plane[6];
    const embed_u32 y3 = y5 ^ y8;
    const embed_u32 t1 = plane[4] ^ y12;
    const embed_u32 y15 = t1 ^ plane[5];
    const embed_u32 y20 = t1 ^ plane[1];
    const embed_u32 y6 = y15 ^ plane[7];
    const embed_u32 y10 = y15 ^ t0;
    const embed_u32 y11 = y20 ^ y9;
    const embed_u32 y7 = plane[7] ^ y11;
    const embed_u32 y17 = y10 ^ y11;
    const embed_u32 y19 = y10 ^ y8;
    const embed_u32 y16 = t0 ^ y11;
    const embed_u32 y21 = y13 ^ y16;
    const embed_u32 y18 = plane[0] ^ y16;
    const embed_u32 t2 = y12 & y15;
    const embed_u32 t3 = y3 & y6;
    const embed_u32 t4 = t3 ^ t2;
    const embed_u32 t5 = y4 & plane[7];
    const embed_u32 t6 = t5 ^ t2;
    const embed_u32 t7 = y13 & y16;
    const embed_u32 t8 = y5 & y1;
    const embed_u32 t9 = t8 ^ t7;
    const embed_u32 t10 = y2 & y7;
    const embed_u32 t11 = t10 ^ t7;
    const embed_u32 t12 = y9 & y11;
    const embed_u32 t13 = y14 & y17;
    const embed_u32 t14 = t13 ^ t12;
    const embed_u32 t15 = y8 & y10;
    const embed_u32 t16 = t15 ^ t12;
    const embed_u32 t17 = t4 ^ t14;
    const embed_u32 t18 = t6 ^ t16;
    const embed_u32 t19 = t9 ^ t14;
    const embed_u32 t20 = t11 ^ t16;
    const embed_u32 t21 = t17 ^ y20;
    const embed_u32 t22 = t18 ^ y19;
    const embed_u32 t23 = t19 ^ y21;
    const embed_u32 t24 = t20 ^ y18;
    const embed_u32 t25 = t21 ^ t22;
    const embed_u32 t26 = t21 & t23;
    const embed_u32 t27 = t24 ^ t26;
    const embed_u32 t28 = t25 & t27;
    const embed_u32 t29 = t28 ^ t22;
    const embed_u32 t30 = t23 ^ t24;
    const embed_u32 t31 = t22 ^ t26;
    const embed_u32 t32 = t31 & t30;
    const embed_u32 t33 = t32 ^ t24;
    const embed_u32 t34 = t23 ^ t33;
    const embed_u32 t35 = t27 ^ t33;
    const embed_u32 t36 = t24 & t35;
    const embed_u32 t37 = t36 ^ t34;
    const embed_u32 t38 = t27 ^ t36;
    const embed_u32 t39 = t29 & t38;
    const embed_u32 t40 = t25 ^ t39;
    const embed_u32 t41 = t40 ^ t37;
    const embed_u32 t42 = t29 ^ t33;
    const embed_u32 t43 = t29 ^ t40;
    const embed_u32 t44 = t33 ^ t37;
    const embed_u32 t45 = t42 ^ t41;
    const embed_u32 z0 = t44 & y15;
    const embed_u32 z1 = t37 & y6;
    const embed_u32 z2 = t33 & plane[7];
    const embed_u32 z3 = t43 & y16;
    const embed_u32 z4 = t40 & y1;
    const embed_u32 z5 = t29 & y7;
    const embed_u32 z6 = t42 & y11;
    const embed_u32 z7 = t45 & y17;
    const embed_u32 z8 = t41 & y10;
    const embed_u32 z9 = t44 & y12;
    const embed_u32 z10 = t37 & y3;
    const embed_u32 z11 = t33 & y4;
    const embed_u32 z12 = t43 & y13;
    const embed_u32 z13 = t40 & y5;
    const embed_u32 z14 = t29 & y2;
    const embed_u32 z15 = t42 & y9;
    const embed_u32 z16 = t45 & y14;
    const embed_u32 z17 = t41 & y8;
    const embed_u32 t46 = z15 ^ z16;
    const embed_u32 t47 = z10 ^ z11;
    const embed_u32 t48 = z5 ^ z13;
    const embed_u32 t49 = z9 ^ z10;
    const embed_u32 t50 = z2 ^ z12;
    const embed_u32 t51 = z2 ^ z5;
    const embed_u32 t52 = z7 ^ z8;
    const embed_u32 t53 = z0 ^ z3;
    const embed_u32 t54 = z6 ^ z7;
    const embed_u32 t55 = z16 ^ z17;
    const embed_u32 t56 = z12 ^ t48;
    const embed_u32 t57 = t50 ^ t53;
    const embed_u32 t58 = z4 ^ t46;
    const embed_u32 t59 = z3 ^ t54;
    const embed_u32 t60 = t46 ^ t57;
    const embed_u32 t61 = z14 ^ t57;
    const embed_u32 t62 = t52 ^ t58;
    const embed_u32 t63 = t49 ^ t58;
    const embed_u32 t64 = z4 ^ t59;
    const embed_u32 t65 = t61 ^ t62;
    const embed_u32 t66 = z1 ^ t63;
    const embed_u32 s0 = t59 ^ t63;
    const embed_u32 s6 = ~t56 ^ t62;
    const embed_u32 s7 = ~t48 ^ t60;
    const embed_u32 t67 = t64 ^ t65;
    const embed_u32 s3 = t53 ^ t66;
    const embed_u32 s4 = t51 ^ t66;
    const embed_u32 s5 = t47 ^ t65;
    const embed_u32 s1 = ~t64 ^ s3;
    const embed_u32 s2 = ~t55 ^ t67;
    plane[0] = s0;
    plane[1] = s1;
    plane[2] = s2;
    plane[3] = s3;
    plane[4] = s4;
    plane[5] = s5;
    plane[6] = s6;
    plane[7] = s7;
}

// FIPS 197 sec 5.1.2, ShiftRows: octet n is in row n modulo 4, and each row turns by its own number.
static embed_u32 aes_shift(embed_u32 plane)
{
    const embed_u32 row1 = plane & 0x22222222u;
    const embed_u32 row2 = plane & 0x44444444u;
    const embed_u32 row3 = plane & 0x88888888u;
    return (plane & 0x11111111u) | ((row1 >> 4) & 0x02220222u) | ((row1 << 12) & 0x20002000u) |
           ((row2 >> 8) & 0x00440044u) | ((row2 << 8) & 0x44004400u) | ((row3 >> 12) & 0x00080008u) |
           ((row3 << 4) & 0x88808880u);
}

// Each octet takes the place of the one above it in its column.
static embed_u32 aes_up(embed_u32 plane)
{
    return ((plane >> 1) & 0x77777777u) | ((plane << 3) & 0x88888888u);
}

// Each octet takes the place of the one two above it in its column.
static embed_u32 aes_up_two(embed_u32 plane)
{
    return ((plane >> 2) & 0x33333333u) | ((plane << 2) & 0xCCCCCCCCu);
}

// FIPS 197 sec 5.1.3, MixColumns: each octet becomes 2(a + b) + b + c + d. The octets b, c and d are the three below a
// in its column. The product with 2 of FIPS 197 sec 4.2 moves each plane up by one, and the high plane folds back into
// the planes of 0x1B.
static void aes_mix(embed_u32 *plane)
{
    const embed_u32 high = plane[0] ^ aes_up(plane[0]);
    embed_u32 sum = high;
    for (embed_u32 bit = 0u; bit < AES_PLANES; bit++)
    {
        const embed_u32 next = (bit < 7u) ? (plane[bit + 1u] ^ aes_up(plane[bit + 1u])) : 0u;
        const embed_u32 fold = (((0x1Bu >> (7u - bit)) & 1u) != 0u) ? high : 0u;
        plane[bit] = next ^ fold ^ aes_up(plane[bit]) ^ aes_up_two(sum);
        sum = next;
    }
}

// FIPS 197 sec 5.1.4, AddRoundKey: the sum of two octets is their XOR (FIPS 197 sec 4.1). The two blocks take the same
// round key.
static void aes_add_key(embed_u32 *plane, const embed_u16 *round_key)
{
    for (embed_u32 bit = 0u; bit < AES_PLANES; bit++)
    {
        plane[bit] ^= (embed_u32)round_key[bit] * 0x00010001u;
    }
}

// FIPS 197 sec 5.1 Algorithm 1 steps 1 to 14, the cipher over the planes. The last round has no MixColumns.
// FIPS 197 sec B has an example of it. FIPS 197 sec C has the place of more examples.
static void aes_cipher(AesWork *set)
{
    aes_add_key(set->plane, set->round_key[0]);
    for (embed_u32 round = 1u; round <= set->rounds; round++)
    {
        aes_sub(set->plane);
        for (embed_u32 bit = 0u; bit < AES_PLANES; bit++)
        {
            set->plane[bit] = aes_shift(set->plane[bit]);
        }
        if (round != set->rounds)
        {
            aes_mix(set->plane);
        }
        aes_add_key(set->plane, set->round_key[round]);
    }
}

// FIPS 197 sec 5.2 Algorithm 2 steps 1 to 18, the key expansion, on planes. FIPS 197 sec A.1 has an example of it. A
// column of the state is four bits of a plane, and the last column is the high four. The first column of a round key
// takes the S-box of the last column of the round key before it. Each other column takes the column in front of it. The
// two shifts at the end do this for all four.
//
// A key of 256 bits has two round keys. Thus each new round key adds the one two before it, and each second one has no
// RotWord and no round constant.
//
// FIPS 197 sec A.3 has an example with a key of 256 bits.
//
// FIPS 197 sec 6.1: "An implementation of the AES algorithm shall support at least one of the three key lengths". This
// one takes 128 bits and 256 bits.
embed_bool idemip_aes_key(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    AesWork *const set = AES_WORK(work);
    if (len != IDEMIP_AES128_KEY_LEN && len != IDEMIP_AES256_KEY_LEN)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the count, which is 16 or 32.
    const embed_u32 octets = (embed_u32)len;
    const embed_u32 back = octets / IDEMIP_AES_BLOCK;
    embed_u32 constant = 1u;
    set->rounds = (octets >> 2) + 6u;
    aes_split(set->plane, key, octets);
    for (embed_u32 bit = 0u; bit < AES_PLANES; bit++)
    {
        // Explicit casts narrow each half of a plane to the sixteen octets of its block. A short key has one half, and
        // the next loop then writes round key 1.
        set->round_key[1][bit] = (embed_u16)(set->plane[bit] >> 16);
        set->round_key[0][bit] = (embed_u16)(set->plane[bit] & 0xFFFFu);
    }
    for (embed_u32 round = back; round <= set->rounds; round++)
    {
        const embed_bool turn = (embed_bool)((round & (back - 1u)) == 0u); // back is 1 or 2
        for (embed_u32 bit = 0u; bit < AES_PLANES; bit++)
        {
            set->plane[bit] = set->round_key[round - 1u][bit];
        }
        aes_sub(set->plane);
        for (embed_u32 bit = 0u; bit < AES_PLANES; bit++)
        {
            embed_u32 column = (set->plane[bit] >> 12) & 0xFu;
            if (turn)
            {
                column = (((column >> 1) | (column << 3)) & 0xFu) ^ ((constant >> (7u - bit)) & 1u);
            }
            column ^= set->round_key[round - back][bit];
            column ^= column << 4;
            column ^= column << 8;
            // Explicit cast narrows a plane to its sixteen octets.
            set->round_key[round][bit] = (embed_u16)(column & 0xFFFFu);
        }
        if (turn)
        {
            constant = (constant << 1) ^ ((constant >> 7) * 0x11Bu);
        }
    }
    return EMBED_TRUE;
}

void idemip_aes_encrypt(embed_u8 *work, const embed_u8 *in, embed_u8 *out, embed_word blocks)
{
    AesWork *const set = AES_WORK(work);
    const embed_u8 *from = in;
    embed_u8 *to = out;
    embed_word left = blocks;
    while (left != 0u)
    {
        const embed_u32 now = (left == 1u) ? 1u : 2u;
        const embed_u32 octets = now * IDEMIP_AES_BLOCK;
        aes_split(set->plane, from, octets);
        aes_cipher(set);
        aes_join(to, set->plane, octets);
        from += octets;
        to += octets;
        // Explicit cast narrows the rest: a round takes no more than is left.
        left = (embed_word)(left - now);
    }
}

#endif // IDEMIP_AES_ENGINE

EMBED_END_DECLS
