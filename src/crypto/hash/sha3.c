// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha3.c
 * @brief The Keccak sponge of FIPS 202 in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths and the feature gate

#include "src/crypto/hash/sha3.h"

#if IDEMIP_ENABLE_SHA3

#include "endian/endian.h"

EMBED_BEGIN_DECLS

#define SHA3_LANES 25u  ///< the 64-bit lanes of the state, sec 3.1
#define SHA3_ROUNDS 24u ///< the rounds of Keccak-f[1600], sec 3.4
#define SHA3_LANE 8u    ///< the octets of a lane

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_stored_u64 lanes[SHA3_LANES]; ///< the state: lane x of plane y is at x + 5y
    embed_u32 rate;                     ///< octets of a block
    embed_u32 domain;                   ///< the suffix bits and the first bit of the padding
    embed_u32 place;                    ///< the next octet of the block to take or to give
    embed_u32 closed;                   ///< 1 after the padding, when the sponge gives output
} Sha3Work;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(Sha3Work) == IDEMIP_SHA3_WORK_BYTES,
                    "IDEMIP_SHA3_WORK_BYTES must span the state, the rate, the domain, the place and the phase");

#define SHA3_WORK(w) ((Sha3Work *)(void *)(w))

// The 64-bit number in a stored form. A cell of 32-bit words starts on four octets, and the stored form takes that
// alignment.
static embed_u64 sha3_get(const embed_stored_u64 *stored)
{
    return EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = stored);
}

static void sha3_set(embed_stored_u64 *stored, embed_u64 number)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = stored, .count = number);
}

// The iota round constants of Keccak-f[1600]: the lanes RC of FIPS 202 sec 3.2.5 steps 1 to 4 for the 24 rounds.
static const embed_u64 sha3_iota[SHA3_ROUNDS] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL, 0x8000000080008000ULL, 0x000000000000808bULL,
    0x0000000080000001ULL, 0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL, 0x0000000000000088ULL,
    0x0000000080008009ULL, 0x000000008000000aULL, 0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL, 0x000000000000800aULL, 0x800000008000000aULL,
    0x8000000080008081ULL, 0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

// A left rotation of a lane by 1 to 63 bits.
#define SHA3_ROL(lane_, bits_) (((lane_) << (bits_)) | ((lane_) >> (64u - (bits_))))

// One plane of chi (FIPS 202 sec 3.2.4) on the five lanes b_a .. b_u, to the plane plane_ of the state to_.
#define SHA3_CHI(to_, plane_)                                                                                          \
    to_##plane_##a = b_a ^ ((~b_e) & b_i);                                                                             \
    to_##plane_##e = b_e ^ ((~b_i) & b_o);                                                                             \
    to_##plane_##i = b_i ^ ((~b_o) & b_u);                                                                             \
    to_##plane_##o = b_o ^ ((~b_u) & b_a);                                                                             \
    to_##plane_##u = b_u ^ ((~b_a) & b_e)

// One round of Keccak-f[1600] from the lanes of from_ to the lanes of to_, with the round constant rc_. Theta, rho and
// pi go lane by lane, and chi goes plane by plane. Lane xy is lane x of plane y. The planes are b, g, k, m and s. The
// lanes in a plane are a, e, i, o and u. The rotations are the rho offsets of FIPS 202 Table 2.
#define SHA3_ROUND(from_, to_, rc_)                                                                                    \
    c_a = from_##ba ^ from_##ga ^ from_##ka ^ from_##ma ^ from_##sa;                                                   \
    c_e = from_##be ^ from_##ge ^ from_##ke ^ from_##me ^ from_##se;                                                   \
    c_i = from_##bi ^ from_##gi ^ from_##ki ^ from_##mi ^ from_##si;                                                   \
    c_o = from_##bo ^ from_##go ^ from_##ko ^ from_##mo ^ from_##so;                                                   \
    c_u = from_##bu ^ from_##gu ^ from_##ku ^ from_##mu ^ from_##su;                                                   \
    d_a = c_u ^ SHA3_ROL(c_e, 1u);                                                                                     \
    d_e = c_a ^ SHA3_ROL(c_i, 1u);                                                                                     \
    d_i = c_e ^ SHA3_ROL(c_o, 1u);                                                                                     \
    d_o = c_i ^ SHA3_ROL(c_u, 1u);                                                                                     \
    d_u = c_o ^ SHA3_ROL(c_a, 1u);                                                                                     \
    b_a = from_##ba ^ d_a;                                                                                             \
    b_e = SHA3_ROL(from_##ge ^ d_e, 44u);                                                                              \
    b_i = SHA3_ROL(from_##ki ^ d_i, 43u);                                                                              \
    b_o = SHA3_ROL(from_##mo ^ d_o, 21u);                                                                              \
    b_u = SHA3_ROL(from_##su ^ d_u, 14u);                                                                              \
    SHA3_CHI(to_, b);                                                                                                  \
    to_##ba ^= (rc_);                                                                                                  \
    b_a = SHA3_ROL(from_##bo ^ d_o, 28u);                                                                              \
    b_e = SHA3_ROL(from_##gu ^ d_u, 20u);                                                                              \
    b_i = SHA3_ROL(from_##ka ^ d_a, 3u);                                                                               \
    b_o = SHA3_ROL(from_##me ^ d_e, 45u);                                                                              \
    b_u = SHA3_ROL(from_##si ^ d_i, 61u);                                                                              \
    SHA3_CHI(to_, g);                                                                                                  \
    b_a = SHA3_ROL(from_##be ^ d_e, 1u);                                                                               \
    b_e = SHA3_ROL(from_##gi ^ d_i, 6u);                                                                               \
    b_i = SHA3_ROL(from_##ko ^ d_o, 25u);                                                                              \
    b_o = SHA3_ROL(from_##mu ^ d_u, 8u);                                                                               \
    b_u = SHA3_ROL(from_##sa ^ d_a, 18u);                                                                              \
    SHA3_CHI(to_, k);                                                                                                  \
    b_a = SHA3_ROL(from_##bu ^ d_u, 27u);                                                                              \
    b_e = SHA3_ROL(from_##ga ^ d_a, 36u);                                                                              \
    b_i = SHA3_ROL(from_##ke ^ d_e, 10u);                                                                              \
    b_o = SHA3_ROL(from_##mi ^ d_i, 15u);                                                                              \
    b_u = SHA3_ROL(from_##so ^ d_o, 56u);                                                                              \
    SHA3_CHI(to_, m);                                                                                                  \
    b_a = SHA3_ROL(from_##bi ^ d_i, 62u);                                                                              \
    b_e = SHA3_ROL(from_##go ^ d_o, 55u);                                                                              \
    b_i = SHA3_ROL(from_##ku ^ d_u, 39u);                                                                              \
    b_o = SHA3_ROL(from_##ma ^ d_a, 41u);                                                                              \
    b_u = SHA3_ROL(from_##se ^ d_e, 2u);                                                                               \
    SHA3_CHI(to_, s)

// The lanes of plane plane_ of the state to_, from the sponge.
#define SHA3_LOAD(to_, plane_, first_)                                                                                 \
    embed_u64 to_##plane_##a = sha3_get(&st[(first_)]);                                                                \
    embed_u64 to_##plane_##e = sha3_get(&st[(first_) + 1u]);                                                           \
    embed_u64 to_##plane_##i = sha3_get(&st[(first_) + 2u]);                                                           \
    embed_u64 to_##plane_##o = sha3_get(&st[(first_) + 3u]);                                                           \
    embed_u64 to_##plane_##u = sha3_get(&st[(first_) + 4u])

// The five lanes row_##a .. row_##u, one declaration for each lane.
#define SHA3_DECLARE(row_)                                                                                             \
    embed_u64 row_##a;                                                                                                 \
    embed_u64 row_##e;                                                                                                 \
    embed_u64 row_##i;                                                                                                 \
    embed_u64 row_##o;                                                                                                 \
    embed_u64 row_##u

// The lanes of plane plane_ of the state from_, to the sponge.
#define SHA3_STORE(from_, plane_, first_)                                                                              \
    sha3_set(&st[(first_)], from_##plane_##a);                                                                         \
    sha3_set(&st[(first_) + 1u], from_##plane_##e);                                                                    \
    sha3_set(&st[(first_) + 2u], from_##plane_##i);                                                                    \
    sha3_set(&st[(first_) + 3u], from_##plane_##o);                                                                    \
    sha3_set(&st[(first_) + 4u], from_##plane_##u)

// Keccak-f[1600] on the 25 lanes of @p st, FIPS 202 sec 3.3 steps 1 to 4 and sec 3.4. Lane x of plane y is at x + 5y.
// The lanes stay in locals for the 24 rounds. Each pass of the loop does two rounds: one from state a to state e, and
// one back. A round is theta, rho, pi, chi and iota: FIPS 202 sec 3.2.1 steps 1 to 3, sec 3.2.2 steps 1 to 4, sec 3.2.3
// steps 1 and 2, sec 3.2.4 steps 1 and 2 and sec 3.2.5 steps 1b to 5b.
static void sha3_permute(embed_stored_u64 *st)
{
    SHA3_LOAD(a, b, 0u);
    SHA3_LOAD(a, g, 5u);
    SHA3_LOAD(a, k, 10u);
    SHA3_LOAD(a, m, 15u);
    SHA3_LOAD(a, s, 20u);
    SHA3_DECLARE(eb);
    SHA3_DECLARE(eg);
    SHA3_DECLARE(ek);
    SHA3_DECLARE(em);
    SHA3_DECLARE(es);
    SHA3_DECLARE(b_);
    SHA3_DECLARE(c_);
    SHA3_DECLARE(d_);
    for (embed_u32 round = 0u; round < SHA3_ROUNDS; round += 2u)
    {
        SHA3_ROUND(a, e, sha3_iota[round]);
        SHA3_ROUND(e, a, sha3_iota[round + 1u]);
    }
    SHA3_STORE(a, b, 0u);
    SHA3_STORE(a, g, 5u);
    SHA3_STORE(a, k, 10u);
    SHA3_STORE(a, m, 15u);
    SHA3_STORE(a, s, 20u);
}

// Add octets to the block with exclusive or. Octet p of the state is octet p mod 8 of lane p / 8, with the low-order
// octet first (FIPS 202 sec 3.1.2 and sec B.1). A whole lane goes in one step.
static void sha3_mix(Sha3Work *set, const embed_u8 *from, embed_u32 len)
{
    embed_u32 done = 0u;
    while (done < len)
    {
        const embed_u32 at = set->place + done;
        embed_stored_u64 *const lane = &set->lanes[at / SHA3_LANE];
        const embed_u32 shift = at % SHA3_LANE;
        if (shift == 0u && len - done >= SHA3_LANE)
        {
            const embed_u64 part =
                EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = from + done, .width = MMGR_ENDIAN_64);
            sha3_set(lane, sha3_get(lane) ^ part);
            done += SHA3_LANE;
        }
        else
        {
            // Explicit cast widens the octet to the lane before it moves to its place there.
            sha3_set(lane, sha3_get(lane) ^ ((embed_u64)from[done] << (8u * shift)));
            done++;
        }
    }
}

// Give octets of the block, in the order of FIPS 202 sec 3.1.3. A whole lane goes in one step.
static void sha3_give(const Sha3Work *set, embed_u8 *to, embed_u32 len)
{
    embed_u32 done = 0u;
    while (done < len)
    {
        const embed_u32 at = set->place + done;
        const embed_u64 lane = sha3_get(&set->lanes[at / SHA3_LANE]);
        const embed_u32 shift = at % SHA3_LANE;
        if (shift == 0u && len - done >= SHA3_LANE)
        {
            EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = to + done, .val = lane, .width = MMGR_ENDIAN_64);
            done += SHA3_LANE;
        }
        else
        {
            // Explicit cast keeps the low-order octet of the lane after the shift.
            to[done] = (embed_u8)(lane >> (8u * shift));
            done++;
        }
    }
}

// The octets of a call that the block still has room for.
static embed_u32 sha3_part(const Sha3Work *set, embed_word left)
{
    const embed_u32 room = set->rate - set->place;
    // Explicit cast narrows the count: it is below the room, which is below 200.
    return (left < room) ? (embed_u32)left : room;
}

// FIPS 202 sec 4 steps 3 and 5, the start of SPONGE: the state is zero, and the capacity is the rest of its 200 octets.
// FIPS 202 sec 5.2 gives this sponge for each capacity.
embed_bool idemip_sha3_begin(embed_u8 *work, embed_u32 rate, embed_u8 domain)
{
    Sha3Work *const set = SHA3_WORK(work);
    if (rate == 0u || rate >= IDEMIP_SHA3_STATE_BYTES || (rate % SHA3_LANE) != 0u)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = set, .val = 0, .bytes = EMBED_SIZEOF(Sha3Work));
    set->rate = rate;
    set->domain = domain;
    return EMBED_TRUE;
}

// FIPS 202 sec 4 steps 2, 4 and 6: each block goes into the state, and the permutation runs. A rate of 0 says that the
// working set has no begin.
embed_bool idemip_sha3_take(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    Sha3Work *const set = SHA3_WORK(work);
    const embed_u8 *at = msg;
    embed_word left = len;
    if (set->closed != 0u || set->rate == 0u)
    {
        return EMBED_FALSE;
    }
    while (left != 0u)
    {
        const embed_u32 part = sha3_part(set, left);
        sha3_mix(set, at, part);
        set->place += part;
        at += part;
        // Explicit cast narrows the rest: a part is no longer than it.
        left = (embed_word)(left - part);
        if (set->place == set->rate)
        {
            sha3_permute(set->lanes);
            set->place = 0u;
        }
    }
    return EMBED_TRUE;
}

// FIPS 202 sec 4 step 1, sec 5.1 steps 1 and 2, and sec B.2: the domain with the first bit of the padding, zeros, and
// the last bit of the padding in the last octet of the block. The two can go into the same octet.
embed_bool idemip_sha3_close(embed_u8 *work)
{
    Sha3Work *const set = SHA3_WORK(work);
    // Explicit cast narrows the domain, which begin took as an octet.
    const embed_u8 domain = (embed_u8)set->domain;
    const embed_u8 last = 0x80u;
    if (set->closed != 0u || set->rate == 0u)
    {
        return EMBED_FALSE;
    }
    sha3_mix(set, &domain, 1u);
    set->place = set->rate - 1u;
    sha3_mix(set, &last, 1u);
    // The place at the end of the block makes the first squeeze run the permutation.
    set->place = set->rate;
    set->closed = 1u;
    return EMBED_TRUE;
}

// FIPS 202 sec 4 steps 7 to 10.
embed_bool idemip_sha3_squeeze(embed_u8 *work, embed_u8 *out, embed_word len)
{
    Sha3Work *const set = SHA3_WORK(work);
    embed_u8 *to = out;
    embed_word left = len;
    if (set->closed == 0u)
    {
        return EMBED_FALSE;
    }
    while (left != 0u)
    {
        if (set->place == set->rate)
        {
            sha3_permute(set->lanes);
            set->place = 0u;
        }
        const embed_u32 part = sha3_part(set, left);
        sha3_give(set, to, part);
        set->place += part;
        to += part;
        // Explicit cast narrows the rest: a part is no longer than it.
        left = (embed_word)(left - part);
    }
    return EMBED_TRUE;
}

// A message in one part. The caller gives a rate that begin takes, so no step here refuses.
static void sha3_one(embed_u8 *work, embed_u32 rate, embed_u8 domain, const embed_u8 *msg, embed_word len)
{
    (void)idemip_sha3_begin(work, rate, domain);
    (void)idemip_sha3_take(work, msg, len);
    (void)idemip_sha3_close(work);
}

// FIPS 202 sec 6.1.
embed_bool idemip_sha3_digest(embed_u8 *work, const embed_u8 *msg, embed_word len, embed_u8 *out, embed_word digest_len)
{
    if (digest_len != IDEMIP_SHA3_224_LEN && digest_len != IDEMIP_SHA3_256_LEN && digest_len != IDEMIP_SHA3_384_LEN &&
        digest_len != IDEMIP_SHA3_512_LEN)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the length, which is one of the four of sec 6.1.
    sha3_one(work, IDEMIP_SHA3_RATE((embed_u32)digest_len), IDEMIP_SHA3_DOMAIN, msg, len);
    return idemip_sha3_squeeze(work, out, digest_len);
}

// FIPS 202 sec 6.2.
embed_bool idemip_sha3_xof(embed_u8 *work, embed_u32 rate, const embed_u8 *msg, embed_word len, embed_u8 *out,
                           embed_word out_len)
{
    if (rate != IDEMIP_SHAKE128_RATE && rate != IDEMIP_SHAKE256_RATE)
    {
        return EMBED_FALSE;
    }
    sha3_one(work, rate, IDEMIP_SHAKE_DOMAIN, msg, len);
    return idemip_sha3_squeeze(work, out, out_len);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_SHA3
