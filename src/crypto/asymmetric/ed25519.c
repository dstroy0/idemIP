// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ed25519.c
 * @brief The signature Ed25519 of RFC 8032 sec 5.1, in the caller's working set.
 *
 * A product with the base point B takes the number in four parts of 64 bits. The bit n of each part selects one of
 * sixteen points of a table, so 64 steps of one double and one addition give the product.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/asymmetric/ed25519.h"

#if IDEMIP_ENABLE_ED25519

#include "src/crypto/asymmetric/fe25519.h"
#include "src/crypto/same_octet.h"

EMBED_BEGIN_DECLS

#define ED_COLUMNS 64u    ///< the steps of a product with B
#define ED_ENTRIES 16u    ///< the points of the table
#define ED_ORDER_TOP 252u ///< RFC 8032 sec 5.1, the high bit of L
#define ED_WIDE 64u       ///< the digits of a number of 512 bits

// A point in the coordinates X, Y, Z and T of RFC 8032 sec 5.1.4.
typedef struct
{
    Fe25519 x;
    Fe25519 y;
    Fe25519 z;
    Fe25519 t;
} EdPoint;

// The second operand of an addition: the three numbers that RFC 8032 sec 5.1.4 makes from x2, y2 and T2, for a Z2 of 1.
typedef struct
{
    Fe25519 sum;        ///< Y2 + X2
    Fe25519 difference; ///< Y2 - X2
    Fe25519 product;    ///< 2 * d * T2
} EdAddend;

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u64 hash[IDEMIP_SHA512_WORK_BYTES / 8u]; ///< the SHA-512
    embed_i64 digit[ED_WIDE];                      ///< a number in digits of 8 bits, for a reduction modulo L
    embed_u8 secret[64];                           ///< h of RFC 8032 sec 5.1.5: the number s, and the prefix behind it
    embed_u8 nonce[64];                            ///< r of RFC 8032 sec 5.1.6
    embed_u8 challenge[64];                        ///< k of RFC 8032 sec 5.1.6
    embed_u8 key[IDEMIP_ED25519_KEY_LEN];          ///< the public key, or the point that a verify computes
    EdPoint point;                                 ///< the point in progress
    EdAddend addend;                               ///< the operand of one addition
    EdAddend minus[3];                             ///< 1, 2 and 3 times -A, for a verify
    Fe25519 factor_e;                              ///< E, F, G and H of RFC 8032 sec 5.1.4
    Fe25519 factor_f;
    Fe25519 factor_g;
    Fe25519 factor_h;
    Fe25519 part;  ///< A, B, C and D of RFC 8032 sec 5.1.4, one at a time
    Fe25519 first; ///< the elements of a decode and of an encode
    Fe25519 second;
    Fe25519 third;
    Fe25519 zero; ///< 0, for a number with the other sign
    Fe25519 spare[IDEMIP_FE25519_SPARE];
    embed_u32 wide[IDEMIP_FE25519_WIDE]; ///< for a product
} EdWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(EdWork) == IDEMIP_ED25519_WORK_BYTES,
                    "IDEMIP_ED25519_WORK_BYTES must span the hash, the numbers, the elements and the scratch");

#define ED_WORK(w) ((EdWork *)(void *)(w))
#define ED_HASH(set) ((embed_u8 *)(void *)(set)->hash)

// RFC 8032 sec 5.1, the group order L in octets, with the low one first.
static const embed_i64 ed_order[32] = {
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
};

// RFC 8032 sec 5.1, the constant d of the curve, and two times d.
static const Fe25519 ed_d = {
    {0x135978a3u, 0x75eb4dcau, 0x4141d8abu, 0x00700a4du, 0x7779e898u, 0x8cc74079u, 0x2b6ffe73u, 0x52036ceeu}};
static const Fe25519 ed_2d = {
    {0x26b2f159u, 0xebd69b94u, 0x8283b156u, 0x00e0149au, 0xeef3d130u, 0x198e80f2u, 0x56dffce7u, 0x2406d9dcu}};

// RFC 8032 sec 5.1.3 step 3, 2^((p - 1) / 4), which is a square root of -1.
static const Fe25519 ed_root = {
    {0x4a0ea0b0u, 0xc4ee1b27u, 0xad2fe478u, 0x2f431806u, 0x3dfbd7a7u, 0x2b4d0099u, 0x4fc1df0bu, 0x2b832480u}};

// The sums of the points B, 2^64 * B, 2^128 * B and 2^192 * B that the four bits of the index select. The entry 0 is
// the neutral point.
static const EdAddend ed_table[ED_ENTRIES] = {
    {{{0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u}},
     {{0x00000001u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u}},
     {{0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u, 0x00000000u}}},
    {{{0xf58c3b85u, 0x2fbc93c6u, 0xfb8c0e19u, 0xcf932dc6u, 0x643d42c2u, 0x270b4898u, 0x33d4ba65u, 0x07cf9d3au}},
     {{0xd740913eu, 0x9d103905u, 0xd140beb3u, 0xfd399f05u, 0x688f8a09u, 0xa5c18434u, 0x98f81267u, 0x44fd2f92u}},
     {{0x877aaa68u, 0xabc91205u, 0xccaac49eu, 0x26d9e823u, 0xdd43598cu, 0x5a1b7dcbu, 0x9f0c65a8u, 0x6f117b68u}}},
    {{{0x77d1f515u, 0xcd2a65e7u, 0x8faa60f1u, 0x54899187u, 0xdabc06e5u, 0xb1b73bbcu, 0xa97cc9fbu, 0x654878cbu}},
     {{0x8df6b0feu, 0x51138ec7u, 0xe575f51bu, 0x5397da89u, 0x717af1b9u, 0x09207a1du, 0x2b20d650u, 0x2102fdbau}},
     {{0x055ce6a1u, 0x969ee405u, 0x1251ad29u, 0x36bca768u, 0xaa7da415u, 0x3a1af517u, 0x29ecb2bau, 0x0ad725dbu}}},
    {{{0x601e59e8u, 0x0055c585u, 0x66480e60u, 0x8793342bu, 0xfe45e44cu, 0x3e14aad0u, 0x4813cf2bu, 0x26ead8e6u}},
     {{0x9c8462a4u, 0xcb75b8b6u, 0x67d31cd7u, 0x2dd86fc5u, 0x881342f6u, 0xcd1972ecu, 0x0fc12f2fu, 0x0975b597u}},
     {{0xda5ba743u, 0x63cf2303u, 0x52f1ba6eu, 0x04bf9d81u, 0xaa7367dau, 0x333790d0u, 0x9df6c5eau, 0x53467047u}}},
    {{{0xacad8ea2u, 0x583b04bfu, 0x148be884u, 0x29b743e8u, 0x0810c5dbu, 0x2b1e583bu, 0x8eb3bbaau, 0x2b5449e5u}},
     {{0xeb3dbe47u, 0x5f3a7562u, 0x8ebda0b8u, 0xf7ea3854u, 0x45747299u, 0x00c3e531u, 0x1627d551u, 0x1304e9e7u}},
     {{0x6adc9cfeu, 0x789814d2u, 0x8b48dd0bu, 0x3c1bab3fu, 0xf979c60au, 0xda0fe1ffu, 0x7c2dd693u, 0x4468de2du}}},
    {{{0xe3bc6748u, 0x2118278du, 0xd0b20ef7u, 0xe71ffd60u, 0xc67bb198u, 0xf551be51u, 0xd0543d4du, 0x26a13664u}},
     {{0x13a339eeu, 0x29522d3bu, 0x6cd89529u, 0x85522550u, 0xacf4f0f1u, 0xdfea3ad4u, 0x7942742eu, 0x49d76bbau}},
     {{0x8d56e61du, 0x14fa4233u, 0xc351299au, 0x191d3946u, 0xa7adb185u, 0x247d576du, 0xa8fcedc2u, 0x4e1fafe3u}}},
    {{{0x236a044cu, 0x15e7053du, 0x3b8d87e3u, 0x3cddbcb1u, 0xd321a828u, 0x519960d2u, 0x0fc5bba4u, 0x4e559a0fu}},
     {{0x9c12701cu, 0xfe00e876u, 0x039c3b5fu, 0x95dcdc0au, 0x0c02eb1bu, 0xc169454bu, 0x5f87530cu, 0x727021d3u}},
     {{0x27df241eu, 0xa5710407u, 0xb2900d36u, 0xdf45efaau, 0x60a69adeu, 0xfe6edb5cu, 0x07bbc01du, 0x64fcb730u}}},
    {{{0x6fd390cau, 0x38ef58ccu, 0x171a98fcu, 0xef786575u, 0xc442d65fu, 0x8850b78fu, 0x6fd086efu, 0x6f34c66du}},
     {{0x3898dc04u, 0x93f3cbb4u, 0x4307b727u, 0x0791ffb2u, 0xce34981du, 0xd7bd8096u, 0x8b849f6du, 0x0b598b8eu}},
     {{0x0cc2f689u, 0x11cfc18au, 0xb529ce2au, 0x81114607u, 0xc00b5940u, 0x0a9bc046u, 0xb1ac66c8u, 0x412128b0u}}},
    {{{0xc80c1ac0u, 0xa66dcc9du, 0x1b38a436u, 0x97a05cf4u, 0x95dbd7c6u, 0xa7ebf3beu, 0x8d7e7dabu, 0x7da0b8f6u}},
     {{0x385675a6u, 0xef782014u, 0xaafda9e8u, 0xa2649f30u, 0x5cdfa8cbu, 0x4cd1eb50u, 0x1d4dc0b3u, 0x46115abau}},
     {{0xc3b5da76u, 0xd40f1953u, 0x21119e9bu, 0x1dac6f73u, 0xfeb25960u, 0x03cc6021u, 0x83674b4bu, 0x5a5f887eu}}},
    {{{0x0ca2c1f4u, 0x0a8d6018u, 0xcc68df40u, 0x815eb0dbu, 0xb82f4e99u, 0xd7e67a47u, 0x607f15c0u, 0x45a02890u}},
     {{0xfd41f184u, 0xfef366d1u, 0x01cfe11eu, 0x8b694a11u, 0x0150a74du, 0x4b39e15eu, 0x6ad351bau, 0x4013f03du}},
     {{0x6ee065ccu, 0xbd0282dcu, 0x224ae646u, 0x36b994fdu, 0xfebce874u, 0x534e9ad8u, 0xd9f06e4fu, 0x482255c1u}}},
    {{{0x71cef800u, 0x3c03eacfu, 0xca8afebbu, 0x90367544u, 0x6a29c477u, 0x383fea28u, 0xbc655462u, 0x4e8593b0u}},
     {{0xa3e5638cu, 0x12de114au, 0x29c4f20du, 0xba2a4aa9u, 0x7b8b13a3u, 0x56b0d29du, 0x7b9b7944u, 0x6bb91a49u}},
     {{0xc5e7d206u, 0x2a49e646u, 0x9263c445u, 0xb13ef9cdu, 0xedab529eu, 0x50ab6ce8u, 0xb0ebe39bu, 0x20cf7d79u}}},
    {{{0x8ae75c48u, 0xcbd28f4eu, 0x44000b60u, 0x3cde0291u, 0x98bc2170u, 0x373bb9c8u, 0x9f570886u, 0x7c118853u}},
     {{0xf0fe7dcau, 0x7db4939du, 0xcba951ceu, 0xf50eb90fu, 0x357e1d1du, 0x098be61cu, 0x8899469du, 0x02356237u}},
     {{0xe15a4c03u, 0x20f6effau, 0x3c778e05u, 0x2f470a94u, 0xfc99de67u, 0x79f50a03u, 0xd1061483u, 0x38d20188u}}},
    {{{0x0e6315dfu, 0x23e811adu, 0xe2aeb290u, 0x0b650d05u, 0xa75d586cu, 0xb7ba0f59u, 0x5e1f4deeu, 0x043eedd4u}},
     {{0xc7073217u, 0xf6c147f2u, 0xf3afd20cu, 0xc651b919u, 0x7041f802u, 0x258fdbfdu, 0x4f45073eu, 0x173c4fa9u}},
     {{0x928df9c4u, 0x3d71ea60u, 0x3373562du, 0x5b7e7806u, 0xa29552b2u, 0xd9b0514cu, 0x993cc472u, 0x1e2a7024u}}},
    {{{0xd45c811fu, 0x601a0fbcu, 0x92ec0803u, 0x24b7bc7du, 0x17d2407fu, 0xa0cae62bu, 0x06225b26u, 0x5fcb43eeu}},
     {{0x3509fba4u, 0x310509b9u, 0x05631b75u, 0x0d8db376u, 0x52401c87u, 0x97deccbau, 0x11b2e773u, 0x044649f4u}},
     {{0x9598215fu, 0x0c0d24adu, 0xcc36628cu, 0x1b7f9026u, 0x7016dceau, 0x338e2f55u, 0x5cc0e58fu, 0x0c8a1bfau}}},
    {{{0x681d104cu, 0x8de703b5u, 0x1263cb45u, 0x3d2f7a59u, 0x1ce56c63u, 0xae710c17u, 0xfcc3e6cau, 0x6b857c7eu}},
     {{0x8b2801c0u, 0x79d256b4u, 0x3c400fc4u, 0x7e9fbeacu, 0x4733ba41u, 0xa751ab1du, 0xdd418acau, 0x09de2bf5u}},
     {{0xeff0687fu, 0x3bf10ff3u, 0xf1e37ba2u, 0x5ebaea34u, 0x1d66034du, 0xe49e6126u, 0xc3b242cau, 0x5b466e2au}}},
    {{{0x47fbb842u, 0x137eeb67u, 0x60811a8bu, 0x79df5c75u, 0x71f8c89au, 0x5a2ba76fu, 0x3bc8ffc2u, 0x09952a56u}},
     {{0xdc7ef83cu, 0xa2a8cb4bu, 0x5f93c226u, 0x96b5c6fau, 0x0664e3a5u, 0xd4ebeb1bu, 0xe5c6cf2fu, 0x409b4adcu}},
     {{0x834350c4u, 0x44d53db9u, 0xa5f505b4u, 0x89299305u, 0x5949ff2fu, 0xfb22faa2u, 0x04657d64u, 0x69b968a7u}}},
};

// --- numbers modulo L -------------------------------------------------------

// Write the number in @p digit modulo L at @p out. Each digit has 8 bits, with a sign and more bits where a product
// left them. The reduction takes a multiple of L from each digit above 2^256, and then from the bits above 2^252.
static void ed_reduce(embed_i64 *digit, embed_u8 *out)
{
    for (embed_u32 top = ED_WIDE - 1u; top >= 32u; top--)
    {
        // 2^256 is 16 times 2^252, and L is 2^252 and the low half of ed_order.
        const embed_u32 base = top - 32u;
        embed_i64 carry = 0;
        for (embed_u32 at = 0u; at < 20u; at++)
        {
            const embed_i64 order = (at < 16u) ? ed_order[at] : 0;
            digit[base + at] += carry - (16 * digit[top] * order);
            carry = (digit[base + at] + 128) >> 8;
            digit[base + at] -= carry * 256;
        }
        digit[base + 20u] += carry;
        digit[top] = 0;
    }
    embed_i64 carry = 0;
    const embed_i64 above = digit[31] >> 4;
    for (embed_u32 at = 0u; at < 32u; at++)
    {
        digit[at] += carry - (above * ed_order[at]);
        carry = digit[at] >> 8;
        digit[at] &= 255;
    }
    // A carry of -1 says that the last multiple was one too many.
    embed_i64 next = 0;
    for (embed_u32 at = 0u; at < 32u; at++)
    {
        const embed_i64 value = (digit[at] - (carry * ed_order[at])) + next;
        next = value >> 8;
        // Explicit cast narrows the digit, which the mask keeps in 8 bits.
        out[at] = (embed_u8)(value & 255);
    }
}

// The digest of 64 octets at @p value modulo L, in its first 32 octets.
static void ed_reduce_digest(EdWork *set, embed_u8 *value)
{
    for (embed_u32 at = 0u; at < ED_WIDE; at++)
    {
        set->digit[at] = value[at];
    }
    ed_reduce(set->digit, value);
}

// RFC 8032 sec 5.1.7 step 1: whether the number S is less than L.
static embed_bool ed_in_order(const embed_u8 *number)
{
    embed_u32 borrow = 0u;
    for (embed_u32 at = 0u; at < 32u; at++)
    {
        // Explicit cast gives the octet of L as a number with no sign.
        borrow = (((embed_u32)number[at] - (embed_u32)ed_order[at]) - borrow) >> 31;
    }
    return (embed_bool)(borrow == 1u);
}

// --- points ----------------------------------------------------------------

// The four products at the end of an addition and of a double, RFC 8032 sec 5.1.4: X3 = E*F, Y3 = G*H, T3 = E*H and Z3
// = F*G.
static void ed_close(EdWork *set)
{
    idemip_fe25519_mul(&set->point.x, &set->factor_e, &set->factor_f, set->wide);
    idemip_fe25519_mul(&set->point.y, &set->factor_g, &set->factor_h, set->wide);
    idemip_fe25519_mul(&set->point.t, &set->factor_e, &set->factor_h, set->wide);
    idemip_fe25519_mul(&set->point.z, &set->factor_f, &set->factor_g, set->wide);
}

// The point plus @p addend, RFC 8032 sec 5.1.4. The formulas have a right result for each pair of points.
static void ed_add(EdWork *set, const EdAddend *addend)
{
    embed_u32 *const wide = set->wide;
    idemip_fe25519_sub(&set->part, &set->point.y, &set->point.x, wide);
    idemip_fe25519_mul(&set->part, &set->part, &addend->difference, wide); // A
    idemip_fe25519_add(&set->factor_h, &set->point.y, &set->point.x, wide);
    idemip_fe25519_mul(&set->factor_h, &set->factor_h, &addend->sum, wide); // B
    idemip_fe25519_sub(&set->factor_e, &set->factor_h, &set->part, wide);
    idemip_fe25519_add(&set->factor_h, &set->factor_h, &set->part, wide);
    idemip_fe25519_mul(&set->part, &set->point.t, &addend->product, wide);  // C
    idemip_fe25519_add(&set->factor_g, &set->point.z, &set->point.z, wide); // D
    idemip_fe25519_sub(&set->factor_f, &set->factor_g, &set->part, wide);
    idemip_fe25519_add(&set->factor_g, &set->factor_g, &set->part, wide);
    ed_close(set);
}

// The double of the point, RFC 8032 sec 5.1.4.
static void ed_double(EdWork *set)
{
    embed_u32 *const wide = set->wide;
    idemip_fe25519_square(&set->part, &set->point.x, 1u, wide);     // A
    idemip_fe25519_square(&set->factor_g, &set->point.y, 1u, wide); // B
    idemip_fe25519_add(&set->factor_h, &set->part, &set->factor_g, wide);
    idemip_fe25519_sub(&set->factor_g, &set->part, &set->factor_g, wide);
    idemip_fe25519_add(&set->factor_e, &set->point.x, &set->point.y, wide);
    idemip_fe25519_square(&set->factor_e, &set->factor_e, 1u, wide);
    idemip_fe25519_sub(&set->factor_e, &set->factor_h, &set->factor_e, wide);
    idemip_fe25519_square(&set->factor_f, &set->point.z, 1u, wide);
    idemip_fe25519_add(&set->factor_f, &set->factor_f, &set->factor_f, wide); // C
    idemip_fe25519_add(&set->factor_f, &set->factor_f, &set->factor_g, wide);
    ed_close(set);
}

// The neutral point of RFC 8032 sec 5.1.4, (0, 1, 1, 0).
static void ed_neutral(EdWork *set)
{
    idemip_fe25519_set(&set->point.x, 0u);
    idemip_fe25519_set(&set->point.y, 1u);
    idemip_fe25519_set(&set->point.z, 1u);
    idemip_fe25519_set(&set->point.t, 0u);
}

// The entry of the table for the step @p column of the number @p scalar: its bits at the column in each part of 64
// bits.
static embed_u32 ed_column(const embed_u8 *scalar, embed_u32 column)
{
    embed_u32 entry = 0u;
    for (embed_u32 part = 0u; part < 4u; part++)
    {
        const embed_u32 octet = scalar[(part << 3) + (column >> 3)];
        entry |= ((octet >> (column & 7u)) & 1u) << part;
    }
    return entry;
}

// The point is the product of the number @p scalar and B. The step reads each entry of the table, so no address shows
// the number.
//
// FIPS 186-5 sec 7.1: "Care must be taken to protect implementations against attacks, such as side-channel attacks and
// fault attacks".
static void ed_base(EdWork *set, const embed_u8 *scalar)
{
    ed_neutral(set);
    for (embed_u32 left = ED_COLUMNS; left > 0u; left--)
    {
        const embed_u32 wanted = ed_column(scalar, left - 1u);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &set->addend, .src = &ed_table[0], .bytes = EMBED_SIZEOF(set->addend));
        for (embed_u32 entry = 1u; entry < ED_ENTRIES; entry++)
        {
            const embed_u32 take = idemip_same_octet(wanted, entry);
            idemip_fe25519_take(&set->addend.sum, &ed_table[entry].sum, take);
            idemip_fe25519_take(&set->addend.difference, &ed_table[entry].difference, take);
            idemip_fe25519_take(&set->addend.product, &ed_table[entry].product, take);
        }
        ed_double(set);
        ed_add(set, &set->addend);
    }
}

// The coordinates x and y of the point, in the elements first and second.
static void ed_affine(EdWork *set)
{
    idemip_fe25519_invert(&set->third, &set->point.z, set->spare, set->wide);
    idemip_fe25519_mul(&set->first, &set->point.x, &set->third, set->wide);
    idemip_fe25519_mul(&set->second, &set->point.y, &set->third, set->wide);
}

// RFC 8032 sec 5.1.2: the octets of the point are y, and the low bit of x in the high bit. FIPS 186-5 sec 7.2 has the
// same.
static void ed_encode(EdWork *set, embed_u8 *out)
{
    ed_affine(set);
    idemip_fe25519_write(out, &set->second);
    // Explicit cast narrows the promoted result back to its octet.
    out[31] = (embed_u8)(out[31] | ((set->first.word[0] & 1u) << 7));
}

// FIPS 186-5 sec 7.3 steps 1 to 3.
//
// RFC 8032 sec 5.1.3 steps 1 to 4: the point of 32 octets, with a Z of 1. The return is EMBED_FALSE where the octets
// are no point.
static embed_bool ed_decode(EdWork *set, const embed_u8 *in)
{
    embed_u32 *const wide = set->wide;
    const embed_u32 sign = (embed_u32)in[31] >> 7;
    if (!idemip_fe25519_read(&set->point.y, in, wide))
    {
        return EMBED_FALSE;
    }
    idemip_fe25519_set(&set->point.z, 1u);
    idemip_fe25519_square(&set->first, &set->point.y, 1u, wide);
    idemip_fe25519_mul(&set->second, &set->first, &ed_d, wide);
    idemip_fe25519_sub(&set->first, &set->first, &set->point.z, wide);   // u = y^2 - 1
    idemip_fe25519_add(&set->second, &set->second, &set->point.z, wide); // v = d y^2 + 1
    idemip_fe25519_square(&set->third, &set->second, 1u, wide);
    idemip_fe25519_mul(&set->third, &set->third, &set->second, wide); // v^3
    idemip_fe25519_square(&set->part, &set->third, 1u, wide);
    idemip_fe25519_mul(&set->part, &set->part, &set->second, wide); // v^7
    idemip_fe25519_mul(&set->part, &set->part, &set->first, wide);
    idemip_fe25519_root(&set->point.x, &set->part, set->spare, wide); // (u v^7)^((p - 5) / 8)
    idemip_fe25519_mul(&set->point.x, &set->point.x, &set->third, wide);
    idemip_fe25519_mul(&set->point.x, &set->point.x, &set->first, wide); // x = u v^3 (u v^7)^((p - 5) / 8)
    idemip_fe25519_square(&set->part, &set->point.x, 1u, wide);
    idemip_fe25519_mul(&set->part, &set->part, &set->second, wide); // v x^2
    idemip_fe25519_set(&set->zero, 0u);
    if (!idemip_fe25519_same(&set->part, &set->first))
    {
        idemip_fe25519_sub(&set->first, &set->zero, &set->first, wide);
        if (!idemip_fe25519_same(&set->part, &set->first))
        {
            return EMBED_FALSE;
        }
        idemip_fe25519_mul(&set->point.x, &set->point.x, &ed_root, wide);
    }
    if (idemip_fe25519_same(&set->point.x, &set->zero) && sign == 1u)
    {
        return EMBED_FALSE;
    }
    if ((set->point.x.word[0] & 1u) != sign)
    {
        idemip_fe25519_sub(&set->point.x, &set->zero, &set->point.x, wide);
    }
    return EMBED_TRUE;
}

// The operand of an addition from the coordinates x and y in the elements first and second.
static void ed_addend(EdWork *set, EdAddend *out)
{
    idemip_fe25519_add(&out->sum, &set->second, &set->first, set->wide);
    idemip_fe25519_sub(&out->difference, &set->second, &set->first, set->wide);
    idemip_fe25519_mul(&out->product, &set->first, &set->second, set->wide);
    idemip_fe25519_mul(&out->product, &out->product, &ed_2d, set->wide);
}

// --- the hashes ------------------------------------------------------------

// FIPS 186-5 sec 7.1: "For Ed25519, SHA-512 shall be used."
//
// RFC 8032 sec 5.1.5 steps 1 to 3: the number s in the first half of the digest of the private key, and the prefix in
// the second half.
//
// FIPS 186-5 sec 7.1: "H shall be one of the following".
static void ed_expand(EdWork *set, const embed_u8 *seed)
{
    embed_u8 *const hash = ED_HASH(set);
    sha512.begin(hash);
    sha512.take(hash, seed, IDEMIP_ED25519_KEY_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->secret, .at = sha512.finish(hash),
               .size = EMBED_SIZEOF(set->secret));
    set->secret[0] &= 248u;
    // Explicit cast narrows the promoted result back to its octet.
    set->secret[31] = (embed_u8)((set->secret[31] & 127u) | 64u);
}

// The digest of the three parts modulo L, at @p out. It is r of RFC 8032 sec 5.1.6 step 2, or k of its step 4.
static void ed_digest(EdWork *set, const embed_u8 *first, const embed_u8 *key, const embed_u8 *msg, embed_word len,
                      embed_u8 *out)
{
    embed_u8 *const hash = ED_HASH(set);
    sha512.begin(hash);
    sha512.take(hash, first, 32u);
    sha512.take(hash, key, (key != EMBED_NULL) ? IDEMIP_ED25519_KEY_LEN : 0u);
    sha512.take(hash, msg, len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha512.finish(hash), .size = (embed_word)IDEMIP_SHA512_LEN);
    ed_reduce_digest(set, out);
}

// --- the entries -----------------------------------------------------------

// RFC 8032 sec 5.1.5 steps 1 to 4. FIPS 186-5 sec A.2.3 steps 2b to 5b. The caller does step 1b.
//
// FIPS 186-5 sec A.2: "Generation of the public-private key pair (d, Q) for EdDSA shall be done as described by the
// method in A.2.3." FIPS 186-5 sec A.2.3 step 1. FIPS 186-5 sec A.2.3 step 3.
void idemip_ed25519_public_key(embed_u8 *work, const embed_u8 *seed, embed_u8 *out)
{
    EdWork *const set = ED_WORK(work);
    ed_expand(set, seed);
    ed_base(set, set->secret);
    ed_encode(set, out);
}

// RFC 8032 sec 5.1.6 steps 1 to 6. FIPS 186-5 sec 7.6 steps 1b to 6b. FIPS 186-5 sec 7.4 has the lengths.
//
// RFC 8032 sec 5.1: "The context (if present at all) MUST be empty." The entry takes no context.
//
// FIPS 186-5 sec 7.6 steps 1 to 3.
void idemip_ed25519_sign(embed_u8 *work, const embed_u8 *seed, const embed_u8 *msg, embed_word len, embed_u8 *sig)
{
    EdWork *const set = ED_WORK(work);
    idemip_ed25519_public_key(work, seed, set->key);
    ed_digest(set, set->secret + 32, EMBED_NULL, msg, len, set->nonce);
    ed_base(set, set->nonce);
    ed_encode(set, sig);
    ed_digest(set, sig, set->key, msg, len, set->challenge);
    // S = (r + k * s) modulo L. A digit of the product is 32 products of two octets at most.
    for (embed_u32 at = 0u; at < ED_WIDE; at++)
    {
        set->digit[at] = (at < 32u) ? set->nonce[at] : 0;
    }
    for (embed_u32 row = 0u; row < 32u; row++)
    {
        for (embed_u32 at = 0u; at < 32u; at++)
        {
            // Explicit cast makes the product in 32 bits with no sign, which has room for two octets.
            set->digit[row + at] += (embed_u32)set->challenge[row] * set->secret[at];
        }
    }
    ed_reduce(set->digit, sig + 32);
}

// FIPS 186-5 sec 7.7 steps 1b to 3b.
//
// RFC 8032 sec 5.1.7 steps 1 to 3. The point S*B - k*A is R where the signature is right, so the entry compares the
// octets of the two. The doubles of the two products are the same ones: the number k takes two bits for each two of
// them, and S takes its columns in the last 64.
//
// FIPS 186-5 sec 7.7 steps 1 to 3.
embed_bool idemip_ed25519_verify(embed_u8 *work, const embed_u8 *key, const embed_u8 *msg, embed_word len,
                                 const embed_u8 *sig)
{
    EdWork *const set = ED_WORK(work);
    if (!ed_in_order(sig + 32) || !ed_decode(set, key))
    {
        return EMBED_FALSE;
    }
    // The point -A has the other sign of x.
    set->second = set->point.y;
    idemip_fe25519_sub(&set->first, &set->zero, &set->point.x, set->wide);
    ed_addend(set, &set->minus[0]);
    ed_neutral(set);
    ed_add(set, &set->minus[0]);
    for (embed_u32 times = 1u; times < 3u; times++)
    {
        ed_add(set, &set->minus[0]);
        // The next sum starts from the same point, because the two coordinates do not change it.
        ed_affine(set);
        ed_addend(set, &set->minus[times]);
    }
    ed_digest(set, sig, key, msg, len, set->challenge);
    ed_neutral(set);
    for (embed_u32 left = ED_ORDER_TOP + 1u; left > 0u; left--)
    {
        const embed_u32 at = left - 1u;
        ed_double(set);
        const embed_u32 times = ((embed_u32)set->challenge[at >> 3] >> (at & 6u)) & 3u;
        if ((at & 1u) == 0u && times != 0u)
        {
            ed_add(set, &set->minus[times - 1u]);
        }
        if (at < ED_COLUMNS)
        {
            ed_add(set, &ed_table[ed_column(sig + 32, at)]);
        }
    }
    ed_encode(set, set->key);
    return span.eq(set->key, sig, 32u);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ED25519
