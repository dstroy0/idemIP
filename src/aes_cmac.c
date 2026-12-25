// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_cmac.c
 * @brief FIPS 197 AES-128 on planes of bits, and the SP 800-38B CMAC over it, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/aes_cmac.h"

EMBED_BEGIN_DECLS

#define AES_PLANES 8u  ///< the bits of an octet: plane 0 has the high bit of each octet of the state
#define AES_ROUNDS 10u ///< FIPS 197 sec 5, Nr of AES-128

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t plane[AES_PLANES];                      ///< the state. Bit n of a plane is of octet n
    uint16_t round_key[AES_ROUNDS + 1u][AES_PLANES]; ///< the key schedule, as planes
    uint8_t chain[IDEMIP_AES_CMAC_LEN];              ///< the chain value of SP 800-38B sec 6.2
    uint8_t block[IDEMIP_AES_CMAC_LEN];              ///< the block in progress
    uint32_t held;                                   ///< its octets
    uint32_t pad;
} AesCmacWork;
EMBED_STATIC_ASSERT(sizeof(AesCmacWork) == IDEMIP_AES_CMAC_WORK_BYTES,
                    "IDEMIP_AES_CMAC_WORK_BYTES must span the planes, the round keys, the two blocks and the count");

#define AES_WORK(w) ((AesCmacWork *)(void *)(w))

// --- the planes ------------------------------------------------------------

// Sixteen octets to planes. The octets are in the order of the state of FIPS 197 sec 3.4.
static void aes_split(uint32_t *plane, const uint8_t *octets)
{
    for (uint32_t bit = 0u; bit < AES_PLANES; bit++)
    {
        uint32_t row = 0u;
        for (uint32_t at = 0u; at < IDEMIP_AES_CMAC_LEN; at++)
        {
            row |= (((uint32_t)octets[at] >> (7u - bit)) & 1u) << at;
        }
        plane[bit] = row;
    }
}

// Planes to sixteen octets.
static void aes_join(uint8_t *octets, const uint32_t *plane)
{
    for (uint32_t at = 0u; at < IDEMIP_AES_CMAC_LEN; at++)
    {
        uint32_t octet = 0u;
        for (uint32_t bit = 0u; bit < AES_PLANES; bit++)
        {
            octet = (octet << 1) | ((plane[bit] >> at) & 1u);
        }
        // Explicit cast narrows eight bits to their octet.
        octets[at] = (uint8_t)octet;
    }
}

// FIPS 197 sec 5.1.1 steps 1 and 2, SubBytes on every octet at once: the circuit of Boyar and Peralta with 115 gates.
// It has the inverse of FIPS 197 sec 4.4 and the affine transformation. The names are those of its publication. The
// planes carry 16 octets in their low bits, and the high bits have no meaning.
//
// FIPS 197 sec 6.4: "Protecting implementations of the AES algorithm against implementation attacks where applicable
// should be considered." The circuit has no table and no branch, so its time does not depend on the key.
static void aes_sub(uint32_t *plane)
{
    const uint32_t y14 = plane[3] ^ plane[5];
    const uint32_t y13 = plane[0] ^ plane[6];
    const uint32_t y9 = plane[0] ^ plane[3];
    const uint32_t y8 = plane[0] ^ plane[5];
    const uint32_t t0 = plane[1] ^ plane[2];
    const uint32_t y1 = t0 ^ plane[7];
    const uint32_t y4 = y1 ^ plane[3];
    const uint32_t y12 = y13 ^ y14;
    const uint32_t y2 = y1 ^ plane[0];
    const uint32_t y5 = y1 ^ plane[6];
    const uint32_t y3 = y5 ^ y8;
    const uint32_t t1 = plane[4] ^ y12;
    const uint32_t y15 = t1 ^ plane[5];
    const uint32_t y20 = t1 ^ plane[1];
    const uint32_t y6 = y15 ^ plane[7];
    const uint32_t y10 = y15 ^ t0;
    const uint32_t y11 = y20 ^ y9;
    const uint32_t y7 = plane[7] ^ y11;
    const uint32_t y17 = y10 ^ y11;
    const uint32_t y19 = y10 ^ y8;
    const uint32_t y16 = t0 ^ y11;
    const uint32_t y21 = y13 ^ y16;
    const uint32_t y18 = plane[0] ^ y16;
    const uint32_t t2 = y12 & y15;
    const uint32_t t3 = y3 & y6;
    const uint32_t t4 = t3 ^ t2;
    const uint32_t t5 = y4 & plane[7];
    const uint32_t t6 = t5 ^ t2;
    const uint32_t t7 = y13 & y16;
    const uint32_t t8 = y5 & y1;
    const uint32_t t9 = t8 ^ t7;
    const uint32_t t10 = y2 & y7;
    const uint32_t t11 = t10 ^ t7;
    const uint32_t t12 = y9 & y11;
    const uint32_t t13 = y14 & y17;
    const uint32_t t14 = t13 ^ t12;
    const uint32_t t15 = y8 & y10;
    const uint32_t t16 = t15 ^ t12;
    const uint32_t t17 = t4 ^ t14;
    const uint32_t t18 = t6 ^ t16;
    const uint32_t t19 = t9 ^ t14;
    const uint32_t t20 = t11 ^ t16;
    const uint32_t t21 = t17 ^ y20;
    const uint32_t t22 = t18 ^ y19;
    const uint32_t t23 = t19 ^ y21;
    const uint32_t t24 = t20 ^ y18;
    const uint32_t t25 = t21 ^ t22;
    const uint32_t t26 = t21 & t23;
    const uint32_t t27 = t24 ^ t26;
    const uint32_t t28 = t25 & t27;
    const uint32_t t29 = t28 ^ t22;
    const uint32_t t30 = t23 ^ t24;
    const uint32_t t31 = t22 ^ t26;
    const uint32_t t32 = t31 & t30;
    const uint32_t t33 = t32 ^ t24;
    const uint32_t t34 = t23 ^ t33;
    const uint32_t t35 = t27 ^ t33;
    const uint32_t t36 = t24 & t35;
    const uint32_t t37 = t36 ^ t34;
    const uint32_t t38 = t27 ^ t36;
    const uint32_t t39 = t29 & t38;
    const uint32_t t40 = t25 ^ t39;
    const uint32_t t41 = t40 ^ t37;
    const uint32_t t42 = t29 ^ t33;
    const uint32_t t43 = t29 ^ t40;
    const uint32_t t44 = t33 ^ t37;
    const uint32_t t45 = t42 ^ t41;
    const uint32_t z0 = t44 & y15;
    const uint32_t z1 = t37 & y6;
    const uint32_t z2 = t33 & plane[7];
    const uint32_t z3 = t43 & y16;
    const uint32_t z4 = t40 & y1;
    const uint32_t z5 = t29 & y7;
    const uint32_t z6 = t42 & y11;
    const uint32_t z7 = t45 & y17;
    const uint32_t z8 = t41 & y10;
    const uint32_t z9 = t44 & y12;
    const uint32_t z10 = t37 & y3;
    const uint32_t z11 = t33 & y4;
    const uint32_t z12 = t43 & y13;
    const uint32_t z13 = t40 & y5;
    const uint32_t z14 = t29 & y2;
    const uint32_t z15 = t42 & y9;
    const uint32_t z16 = t45 & y14;
    const uint32_t z17 = t41 & y8;
    const uint32_t t46 = z15 ^ z16;
    const uint32_t t47 = z10 ^ z11;
    const uint32_t t48 = z5 ^ z13;
    const uint32_t t49 = z9 ^ z10;
    const uint32_t t50 = z2 ^ z12;
    const uint32_t t51 = z2 ^ z5;
    const uint32_t t52 = z7 ^ z8;
    const uint32_t t53 = z0 ^ z3;
    const uint32_t t54 = z6 ^ z7;
    const uint32_t t55 = z16 ^ z17;
    const uint32_t t56 = z12 ^ t48;
    const uint32_t t57 = t50 ^ t53;
    const uint32_t t58 = z4 ^ t46;
    const uint32_t t59 = z3 ^ t54;
    const uint32_t t60 = t46 ^ t57;
    const uint32_t t61 = z14 ^ t57;
    const uint32_t t62 = t52 ^ t58;
    const uint32_t t63 = t49 ^ t58;
    const uint32_t t64 = z4 ^ t59;
    const uint32_t t65 = t61 ^ t62;
    const uint32_t t66 = z1 ^ t63;
    const uint32_t s0 = t59 ^ t63;
    const uint32_t s6 = ~t56 ^ t62;
    const uint32_t s7 = ~t48 ^ t60;
    const uint32_t t67 = t64 ^ t65;
    const uint32_t s3 = t53 ^ t66;
    const uint32_t s4 = t51 ^ t66;
    const uint32_t s5 = t47 ^ t65;
    const uint32_t s1 = ~t64 ^ s3;
    const uint32_t s2 = ~t55 ^ t67;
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
static uint32_t aes_shift(uint32_t plane)
{
    const uint32_t row1 = plane & 0x2222u;
    const uint32_t row2 = plane & 0x4444u;
    const uint32_t row3 = plane & 0x8888u;
    return (plane & 0x1111u) | (((row1 >> 4) | (row1 << 12)) & 0x2222u) | (((row2 >> 8) | (row2 << 8)) & 0x4444u) |
           (((row3 >> 12) | (row3 << 4)) & 0x8888u);
}

// Each octet takes the place of the one above it in its column.
static uint32_t aes_up(uint32_t plane)
{
    return ((plane >> 1) & 0x7777u) | ((plane << 3) & 0x8888u);
}

// Each octet takes the place of the one two above it in its column.
static uint32_t aes_up_two(uint32_t plane)
{
    return ((plane >> 2) & 0x3333u) | ((plane << 2) & 0xCCCCu);
}

// FIPS 197 sec 5.1.3, MixColumns: each octet becomes 2(a + b) + b + c + d. The octets b, c and d are the three below a
// in its column. The product with 2 of FIPS 197 sec 4.2 moves each plane up by one, and the high plane folds back into
// the planes of 0x1B.
static void aes_mix(uint32_t *plane)
{
    const uint32_t high = plane[0] ^ aes_up(plane[0]);
    uint32_t sum = high;
    for (uint32_t bit = 0u; bit < AES_PLANES; bit++)
    {
        const uint32_t next = (bit < 7u) ? (plane[bit + 1u] ^ aes_up(plane[bit + 1u])) : 0u;
        const uint32_t fold = (((0x1Bu >> (7u - bit)) & 1u) != 0u) ? high : 0u;
        plane[bit] = next ^ fold ^ aes_up(plane[bit]) ^ aes_up_two(sum);
        sum = next;
    }
}

// FIPS 197 sec 5.1.4, AddRoundKey: the sum of two octets is their XOR (FIPS 197 sec 4.1).
static void aes_add_key(uint32_t *plane, const uint16_t *round_key)
{
    for (uint32_t bit = 0u; bit < AES_PLANES; bit++)
    {
        plane[bit] ^= round_key[bit];
    }
}

static void aes_keep_key(uint16_t *round_key, const uint32_t *plane)
{
    for (uint32_t bit = 0u; bit < AES_PLANES; bit++)
    {
        // Explicit cast narrows a plane to its sixteen octets.
        round_key[bit] = (uint16_t)(plane[bit] & 0xFFFFu);
    }
}

// FIPS 197 sec 5.1 Algorithm 1 steps 1 to 14, the cipher over the chain value, in place. The last round has no
// MixColumns.
static void aes_cipher(AesCmacWork *set)
{
    aes_split(set->plane, set->chain);
    aes_add_key(set->plane, set->round_key[0]);
    for (uint32_t round = 1u; round <= AES_ROUNDS; round++)
    {
        aes_sub(set->plane);
        for (uint32_t bit = 0u; bit < AES_PLANES; bit++)
        {
            set->plane[bit] = aes_shift(set->plane[bit]);
        }
        if (round != AES_ROUNDS)
        {
            aes_mix(set->plane);
        }
        aes_add_key(set->plane, set->round_key[round]);
    }
    aes_join(set->chain, set->plane);
}

// FIPS 197 sec 5.2 Algorithm 2 steps 1 to 10 and 13 to 18 and sec A.1, the key expansion for 128 bits. The block
// holds the round key, and the chain value the S-box of it.
static void aes_expand(AesCmacWork *set)
{
    uint32_t rcon = 1u;
    aes_split(set->plane, set->block);
    aes_keep_key(set->round_key[0], set->plane);
    for (uint32_t round = 1u; round <= AES_ROUNDS; round++)
    {
        aes_sub(set->plane);
        aes_join(set->chain, set->plane);
        for (uint32_t at = 0u; at < 4u; at++)
        {
            // Explicit cast narrows the promoted result back to its octet. The index is RotWord of the last word.
            set->block[at] = (uint8_t)(set->block[at] ^ set->chain[12u + ((at + 1u) & 3u)] ^ ((at == 0u) ? rcon : 0u));
        }
        for (uint32_t at = 4u; at < IDEMIP_AES_CMAC_LEN; at++)
        {
            // Explicit cast narrows the promoted result back to its octet.
            set->block[at] = (uint8_t)(set->block[at] ^ set->block[at - 4u]);
        }
        rcon = (rcon << 1) ^ ((rcon >> 7) * 0x11Bu);
        aes_split(set->plane, set->block);
        aes_keep_key(set->round_key[round], set->plane);
    }
}

// --- the MAC ---------------------------------------------------------------

static void aes_cmac_fold(AesCmacWork *set)
{
    for (uint32_t at = 0u; at < IDEMIP_AES_CMAC_LEN; at++)
    {
        // Explicit cast narrows the promoted result back to its octet.
        set->chain[at] = (uint8_t)(set->chain[at] ^ set->block[at]);
    }
}

// SP 800-38B sec 6.1 steps 2 and 3: a shift by one bit to the left, with 0x87 folded in where a bit goes out. The mask
// is all ones or all zeros, so no branch depends on the key.
static void aes_cmac_double(uint8_t *value)
{
    const uint32_t mask = 0u - ((uint32_t)value[0] >> 7);
    for (uint32_t at = 0u; at + 1u < IDEMIP_AES_CMAC_LEN; at++)
    {
        // Explicit cast narrows the shifted pair back to its octet.
        value[at] = (uint8_t)(((uint32_t)value[at] << 1) | ((uint32_t)value[at + 1u] >> 7));
    }
    // Explicit cast narrows the shifted octet, whose high bit the mask has.
    value[IDEMIP_AES_CMAC_LEN - 1u] = (uint8_t)(((uint32_t)value[IDEMIP_AES_CMAC_LEN - 1u] << 1) ^ (mask & 0x87u));
}

// SP 800-38B sec 6.2 step 5, the chain value of zeros. FIPS 197 sec 6.1: "An implementation of the AES algorithm shall
// support at least one of the three key lengths". This one takes 128 bits. SP 800-38B sec 5.2: "The underlying block
// cipher shall be approved".
void idemip_aes_cmac_begin(uint8_t *work, const uint8_t *key)
{
    AesCmacWork *const set = AES_WORK(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block, .at = key, .size = (size_t)IDEMIP_AES_CMAC_LEN);
    aes_expand(set);
    mmgr_buf_zero(set->chain, IDEMIP_AES_CMAC_LEN);
    set->held = 0u;
}

// SP 800-38B sec 6.2 steps 2, 3 and 6. A full block waits until another octet comes, because the last block takes a
// subkey first.
void idemip_aes_cmac_take(uint8_t *work, const uint8_t *msg, size_t len)
{
    AesCmacWork *const set = AES_WORK(work);
    const uint8_t *at = msg;
    size_t left = len;
    while (left != 0u)
    {
        if (set->held == IDEMIP_AES_CMAC_LEN)
        {
            aes_cmac_fold(set);
            aes_cipher(set);
            set->held = 0u;
        }
        const size_t room = (size_t)(IDEMIP_AES_CMAC_LEN - set->held);
        const size_t part = (left < room) ? left : room;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block + set->held, .at = at, .size = part);
        at += part;
        left -= part;
        // Explicit cast narrows the count, which is sixteen at most.
        set->held += (uint32_t)part;
    }
}

// SP 800-38B sec 6.2 steps 1, 4, 7 and 8: a full last block takes K1. A short one takes the bit 1, zeros and K2. The
// subkeys come from the cipher of the zero block, SP 800-38B sec 6.1 steps 1 and 4, so the last block folds into the
// chain value and waits. A shorter tag is the first octets of the value.
const uint8_t *idemip_aes_cmac_finish(uint8_t *work)
{
    AesCmacWork *const set = AES_WORK(work);
    const embed_bool full = (embed_bool)(set->held == IDEMIP_AES_CMAC_LEN);
    if (!full)
    {
        set->block[set->held] = 0x80u;
        set->held++;
        mmgr_buf_zero(set->block + set->held, (size_t)(IDEMIP_AES_CMAC_LEN - set->held));
    }
    aes_cmac_fold(set);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block, .at = set->chain, .size = (size_t)IDEMIP_AES_CMAC_LEN);
    mmgr_buf_zero(set->chain, IDEMIP_AES_CMAC_LEN);
    aes_cipher(set);
    aes_cmac_double(set->chain);
    if (!full)
    {
        aes_cmac_double(set->chain);
    }
    aes_cmac_fold(set);
    aes_cipher(set);
    return set->chain;
}

// SP 800-38B sec 5.3: "Any intermediate value in the computation of the subkey, in particular, CIPHK(0b), shall also be
// secret." Sec 6.1 has the rule again: "any intermediate value in the computation of the subkey, in particular,
// CIPHK(0b), shall be secret". The working set is the one place that holds them.
void idemip_aes_cmac_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_AES_CMAC_WORK_BYTES);
}

EMBED_END_DECLS
