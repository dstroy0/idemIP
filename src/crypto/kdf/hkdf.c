// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hkdf.c
 * @brief RFC 5869 HKDF over HMAC-SHA-256 and HMAC-SHA-384, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/kdf/hkdf.h"

#if IDEMIP_ENABLE_HKDF

#include "endian/endian.h"

#include "cellularum_laboro/cellularum_laboro.h" // the length of a text

EMBED_BEGIN_DECLS

#define HKDF_BLOCKS_MAX 255u ///< RFC 5869 sec 2.3, the most blocks: the counter is one octet
#define HKDF_TEXT_MAX 255u   ///< RFC 8446 sec 7.1, the most octets of a label with its prefix, and of a context

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 hmac[IDEMIP_HKDF_HMAC_BYTES / 4u]; ///< the HMAC of the hash that the call has
    embed_u8 block[IDEMIP_HKDF_DIGEST_MAX];      ///< T(i) of RFC 5869 sec 2.3
    embed_u8 field[8];                           ///< the lengths of an HkdfLabel, and the counter
} HkdfWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(HkdfWork) == IDEMIP_HKDF_WORK_BYTES,
                    "IDEMIP_HKDF_WORK_BYTES must span the HMAC, the block and the fields");

#define HKDF_WORK(w) ((HkdfWork *)(void *)(w))
#define HKDF_HMAC(set) ((embed_u8 *)(void *)(set)->hmac)

// --- the hash of the call --------------------------------------------------

#if IDEMIP_ENABLE_SHA512

static embed_bool hkdf_has(embed_word digest)
{
    return (embed_bool)(digest == IDEMIP_SHA256_LEN || digest == IDEMIP_SHA384_LEN);
}

static void hkdf_begin(HkdfWork *set, embed_word digest, const embed_u8 *key, embed_word len)
{
    if (digest == IDEMIP_SHA384_LEN)
    {
        sha512.hmac_begin384(HKDF_HMAC(set), key, len);
        return;
    }
    sha256.hmac_begin(HKDF_HMAC(set), key, len);
}

static void hkdf_take(HkdfWork *set, embed_word digest, const embed_u8 *text, embed_word len)
{
    if (digest == IDEMIP_SHA384_LEN)
    {
        sha512.take(HKDF_HMAC(set), text, len);
        return;
    }
    sha256.take(HKDF_HMAC(set), text, len);
}

static const embed_u8 *hkdf_finish(HkdfWork *set, embed_word digest)
{
    return (digest == IDEMIP_SHA384_LEN) ? sha512.hmac_finish(HKDF_HMAC(set)) : sha256.hmac_finish(HKDF_HMAC(set));
}

#else // SHA-256 alone

static embed_bool hkdf_has(embed_word digest)
{
    return (embed_bool)(digest == IDEMIP_SHA256_LEN);
}

static void hkdf_begin(HkdfWork *set, embed_word digest, const embed_u8 *key, embed_word len)
{
    (void)digest;
    sha256.hmac_begin(HKDF_HMAC(set), key, len);
}

static void hkdf_take(HkdfWork *set, embed_word digest, const embed_u8 *text, embed_word len)
{
    (void)digest;
    sha256.take(HKDF_HMAC(set), text, len);
}

static const embed_u8 *hkdf_finish(HkdfWork *set, embed_word digest)
{
    (void)digest;
    return sha256.hmac_finish(HKDF_HMAC(set));
}

#endif // IDEMIP_ENABLE_SHA512

// --- the derivations -------------------------------------------------------

// RFC 5869 sec 2.2: "PRK = HMAC-Hash(salt, IKM)". A salt of no octets is a key of zeros in the HMAC, which is the salt
// that sec 2.2 has where the caller gives none.
embed_bool idemip_hkdf_extract(embed_u8 *work, embed_word digest, const embed_u8 *salt, embed_word salt_len,
                               const embed_u8 *ikm, embed_word ikm_len, embed_u8 *prk)
{
    HkdfWork *const set = HKDF_WORK(work);
    if (!hkdf_has(digest))
    {
        return EMBED_FALSE;
    }
    hkdf_begin(set, digest, salt, salt_len);
    hkdf_take(set, digest, ikm, ikm_len);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = prk, .at = hkdf_finish(set, digest), .size = digest);
    return EMBED_TRUE;
}

// One field of octets with its length in front, as RFC 8446 sec 3.4 has a vector whose length goes in one octet. The
// prefix
// @p first is part of the field.
static void hkdf_vector(HkdfWork *set, embed_word digest, const embed_u8 *first, embed_word first_len,
                        const embed_u8 *rest, embed_word rest_len)
{
    // Explicit cast narrows the sum, which is 255 at most.
    set->field[2] = (embed_u8)(first_len + rest_len);
    hkdf_take(set, digest, set->field + 2, 1u);
    hkdf_take(set, digest, first, first_len);
    hkdf_take(set, digest, rest, rest_len);
}

// The octets of a text, HKDF_TEXT_MAX + 1 at most.
static embed_word hkdf_text(const char *text)
{
    return EMBED_CALL(cellul.len, CatenaFinitaCfg, .src = text, .cap = HKDF_TEXT_MAX + 1u);
}

// RFC 5869 sec 2.3: "T(1) = HMAC-Hash(PRK, T(0) | info | 0x01)", and T(0) is empty. The secret of @p label is the PRK.
// The info is the HkdfLabel, or the context alone where @p label has no text.
static embed_bool hkdf_blocks(HkdfWork *set, embed_word digest, const HkdfLabel *label, embed_u8 *out,
                              embed_word out_len)
{
    if (!hkdf_has(digest) || out_len > (HKDF_BLOCKS_MAX * digest))
    {
        return EMBED_FALSE;
    }
    embed_word done = 0u;
    embed_u32 count = 1u;
    while (done < out_len)
    {
        const embed_word left = out_len - done;
        const embed_word now = (left < digest) ? left : digest;
        hkdf_begin(set, digest, label->secret, digest);
        hkdf_take(set, digest, set->block, (count == 1u) ? 0u : digest);
        if (label->label != EMBED_NULL)
        {
            // Explicit cast narrows the length, which is 255 digests at most.
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->field, .val = (embed_u16)out_len,
                       .width = MMGR_ENDIAN_16);
            hkdf_take(set, digest, set->field, 2u);
            hkdf_vector(set, digest, (const embed_u8 *)label->prefix, hkdf_text(label->prefix),
                        (const embed_u8 *)label->label, hkdf_text(label->label));
            hkdf_vector(set, digest, EMBED_NULL, 0u, label->context, label->context_len);
        }
        else
        {
            hkdf_take(set, digest, label->context, label->context_len);
        }
        // Explicit cast narrows the counter, which is 255 at most.
        set->field[3] = (embed_u8)count;
        hkdf_take(set, digest, set->field + 3, 1u);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = set->block, .at = hkdf_finish(set, digest), .size = digest);
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + done, .at = set->block, .size = now);
        done += now;
        count++;
    }
    return EMBED_TRUE;
}

embed_bool idemip_hkdf_expand(embed_u8 *work, embed_word digest, const embed_u8 *prk, const embed_u8 *info,
                              embed_word info_len, embed_u8 *out, embed_word out_len)
{
    const HkdfLabel plain = {.secret = prk, .context = info, .context_len = info_len};
    return hkdf_blocks(HKDF_WORK(work), digest, &plain, out, out_len);
}

// RFC 8446 sec 7.1: the info of HKDF-Expand is the HkdfLabel. The label with its prefix and the context have 255 octets
// at most.
embed_bool idemip_hkdf_expand_label(embed_u8 *work, embed_word digest, const HkdfLabel *label, embed_u8 *out,
                                    embed_word out_len)
{
    if ((hkdf_text(label->prefix) + hkdf_text(label->label)) > HKDF_TEXT_MAX || label->context_len > HKDF_TEXT_MAX)
    {
        return EMBED_FALSE;
    }
    return hkdf_blocks(HKDF_WORK(work), digest, label, out, out_len);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_HKDF
