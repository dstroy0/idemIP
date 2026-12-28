// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file prehash.c
 * @brief The identifier and the digest that HashML-DSA and HashSLH-DSA sign, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/pqc/prehash.h"

#if IDEMIP_ENABLE_ML_DSA || IDEMIP_ENABLE_SLH_DSA

EMBED_BEGIN_DECLS

#define PREHASH_COUNT 13u ///< the numbers of the hashes, with 0 for none
#define PREHASH_HEAD 10u  ///< the octets of an identifier in front of its last arc

typedef struct
{
    embed_u8 len;       ///< the octets of the digest
    embed_u16 strength; ///< the bits against a collision, which is the lower one of the two strengths
} PrehashRow;

// The strengths of FIPS 202 Appendix A.1, and the same ones for the hashes of FIPS 180-4 with the same digests.
static const PrehashRow PREHASH_ROWS[PREHASH_COUNT] = {
    {0u, 0u},    {32u, 128u}, {48u, 192u}, {64u, 256u}, {28u, 112u}, {28u, 112u}, {32u, 128u},
    {28u, 112u}, {32u, 128u}, {48u, 192u}, {64u, 256u}, {32u, 128u}, {64u, 256u},
};

// The tag, the length and the octets of 2.16.840.1.101.3.4.2 in the distinguished encoding rules.
static const embed_u8 PREHASH_IDENTIFIER[PREHASH_HEAD] = {0x06u, 0x09u, 0x60u, 0x86u, 0x48u,
                                                          0x01u, 0x65u, 0x03u, 0x04u, 0x02u};

embed_u32 idemip_prehash_strength(embed_u32 hash)
{
    return (hash < PREHASH_COUNT) ? PREHASH_ROWS[hash].strength : 0u;
}

static void prehash_copy(embed_u8 *out, const embed_u8 *in, embed_word len)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = in, .size = len);
}

// A digest of SHA-256 or SHA-224.
static void prehash_short(embed_u8 *work, embed_u32 hash, const embed_u8 *msg, embed_word len, embed_u8 *digest)
{
    if (hash == IDEMIP_PREHASH_SHA256)
    {
        sha256.begin(work);
    }
    else
    {
        sha256.begin224(work);
    }
    sha256.take(work, msg, len);
    prehash_copy(digest, sha256.finish(work), PREHASH_ROWS[hash].len);
}

// A digest of SHA-512 or of one of its three short forms.
static void prehash_long(embed_u8 *work, embed_u32 hash, const embed_u8 *msg, embed_word len, embed_u8 *digest)
{
    switch (hash)
    {
    case IDEMIP_PREHASH_SHA384:
        sha512.begin384(work);
        break;
    case IDEMIP_PREHASH_SHA512_224:
        sha512.begin512_224(work);
        break;
    case IDEMIP_PREHASH_SHA512_256:
        sha512.begin512_256(work);
        break;
    default:
        sha512.begin(work);
        break;
    }
    sha512.take(work, msg, len);
    prehash_copy(digest, sha512.finish(work), PREHASH_ROWS[hash].len);
}

// A digest of SHA-3, or the first octets of SHAKE128 or SHAKE256.
static void prehash_sponge(embed_u8 *work, embed_u32 hash, const embed_u8 *msg, embed_word len, embed_u8 *digest)
{
    if (hash < IDEMIP_PREHASH_SHAKE128)
    {
        (void)sha3.digest(work, msg, len, digest, PREHASH_ROWS[hash].len);
    }
    else
    {
        const embed_u32 rate = (hash == IDEMIP_PREHASH_SHAKE128) ? IDEMIP_SHAKE128_RATE : IDEMIP_SHAKE256_RATE;
        (void)sha3.xof(work, rate, msg, len, digest, PREHASH_ROWS[hash].len);
    }
}

// FIPS 204 sec 5.4.1: "The DER encoding of the OID includes the tag and length."
embed_word idemip_prehash_make(embed_u8 *work, embed_u32 hash, const embed_u8 *msg, embed_word len, embed_u8 *out)
{
    if (hash == 0u || hash >= PREHASH_COUNT)
    {
        return 0u;
    }
    prehash_copy(out, PREHASH_IDENTIFIER, PREHASH_HEAD);
    // Explicit cast narrows a number that is 12 at most.
    out[PREHASH_HEAD] = (embed_u8)hash;
    embed_u8 *const digest = out + PREHASH_HEAD + 1u;
    if (hash >= IDEMIP_PREHASH_SHA3_224)
    {
        prehash_sponge(work, hash, msg, len, digest);
    }
    else if (hash == IDEMIP_PREHASH_SHA256 || hash == IDEMIP_PREHASH_SHA224)
    {
        prehash_short(work, hash, msg, len, digest);
    }
    else
    {
        prehash_long(work, hash, msg, len, digest);
    }
    return (embed_word)PREHASH_HEAD + 1u + PREHASH_ROWS[hash].len;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ML_DSA || IDEMIP_ENABLE_SLH_DSA
