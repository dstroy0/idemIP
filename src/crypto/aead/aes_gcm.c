// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_gcm.c
 * @brief The authenticated encryption and decryption of SP 800-38D sec 7, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/aead/aes_gcm.h"

#if IDEMIP_ENABLE_AES_GCM

#include "endian/endian.h"
#include "src/crypto/reveal.h"

EMBED_BEGIN_DECLS

#define GCM_COUNTER 4u ///< SP 800-38D sec 6.2, inc32: the octets of the counter in its block

// SP 800-38D sec 5.2.1, the longest plaintext: 2^39 - 256 bits, in octets.
#define GCM_TEXT_MAX 0xFFFFFFFE0u

// SP 800-38D sec 5.2.1, the longest associated data: 2^64 - 1 bits, in whole octets.
#define GCM_AAD_MAX (~0ULL >> 3)

// The length of the text of a record that is over. It is past each length that a record can have.
#define GCM_OVER (~0ULL)

// The length of the associated data of a record whose tag is right. It is past GCM_AAD_MAX.
#define GCM_RIGHT (~0ULL)

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    embed_u32 mode[IDEMIP_AES_CTR_WORK_BYTES / 4u]; ///< the counter mode, with the expanded key
    embed_u32 hash[IDEMIP_GHASH_WORK_BYTES / 4u];   ///< the hash, with the subkey H
    embed_u8 counter[IDEMIP_AES_BLOCK];             ///< the counter block
    embed_u8 tag[IDEMIP_AEAD_TAG_LEN];              ///< the length block, and then the tag
    embed_u8 aad_len[8];                            ///< in parts: the octets of the associated data, or GCM_RIGHT
    embed_u8 len[8]; ///< in parts: the octets that take had, less those that part gave, or GCM_OVER
} GcmWork;
EMBED_STATIC_ASSERT(EMBED_SIZEOF(GcmWork) == IDEMIP_AES_GCM_WORK_BYTES,
                    "IDEMIP_AES_GCM_WORK_BYTES must span the counter mode, the hash and the three blocks");

#define GCM_WORK(w) ((GcmWork *)(void *)(w))
#define GCM_MODE(set) ((embed_u8 *)(void *)(set)->mode)
#define GCM_HASH(set) ((embed_u8 *)(void *)(set)->hash)

// End a record in parts. Only begin starts one more.
static void gcm_over(GcmWork *set)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->aad_len, .val = 0u, .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->len, .val = GCM_OVER, .width = MMGR_ENDIAN_64);
}

// SP 800-38D sec 5.1: "The underlying block cipher shall be approved, the block size shall be 128 bits, and the key
// size shall be at least 128 bits." RFC 5116 sec 2.1: "For each AEAD algorithm, the length of K MUST be fixed." SP
// 800-38D sec 7.1 step 1 and SP 800-38D sec 7.2 step 2: the hash subkey is the cipher of the zero block. RFC 5116 sec
// 4: "Each AEAD algorithm MUST only accept keys with a fixed key length K_LEN, and MUST NOT require any particular data
// format for the keys provided as input." The length of the key names one of the two algorithms.
embed_bool idemip_aes_gcm_key(embed_u8 *work, const embed_u8 *key, embed_word len)
{
    GcmWork *const set = GCM_WORK(work);
    if (!aes_ctr.key(GCM_MODE(set), key, len))
    {
        return EMBED_FALSE;
    }
    mmgr_buf_zero(set->tag, IDEMIP_AEAD_TAG_LEN);
    aes_ctr.encrypt(GCM_MODE(set), set->tag, set->tag);
    ghash.key(GCM_HASH(set), set->tag);
    gcm_over(set);
    return EMBED_TRUE;
}

// Whether GCM has the record: SP 800-38D sec 7.2 step 1. The nonce has 96 bits, as RFC 5116 sec 5.1 has it.
// SP 800-38D sec 5.2.1: "The bit lengths of the input strings to the authenticated encryption function shall meet the
// following requirements", "the bit lengths of the plaintext, the AAD, and the IV shall all be multiples of 8", and "A
// single set of supported bit lengths for each of the three inputs should be established for the entire
// implementation". SP 800-38D sec 7: "The prerequisites and the other inputs shall meet the requirements in Sec. 5."
// RFC 5116 sec 2.1: "Otherwise, the number of octets in the nonce SHOULD be twelve (12)." RFC 5116 sec 4: "The value of
// P_MAX MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4: "The value of A_MAX
// MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4: "Each AEAD algorithm MUST
// accept any nonce with a length between N_MIN and N_MAX octets", and "Each algorithm SHOULD accept a nonce with a
// length of twelve (12) octets."
static embed_bool gcm_has(const AeadRecord *record)
{
#if EMBED_WORD_BITS > 32
    // A shorter word has no length past these limits.
    if (record->len > GCM_TEXT_MAX || record->aad_len > GCM_AAD_MAX)
    {
        return EMBED_FALSE;
    }
#endif
    return (embed_bool)(record->nonce_len == IDEMIP_AEAD_NONCE_LEN);
}

// SP 800-38D sec 7.1 step 2 and SP 800-38D sec 7.2 step 3, the counter block of a nonce of 96 bits, with @p count in
// its counter.
static void gcm_counter(GcmWork *set, const AeadRecord *record, embed_u32 count)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->counter, .at = record->nonce,
               .size = (embed_word)IDEMIP_AEAD_NONCE_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->counter + IDEMIP_AEAD_NONCE_LEN, .val = count,
               .width = MMGR_ENDIAN_32);
}

// SP 800-38D sec 7.1 steps 5 and 6 and SP 800-38D sec 7.2 steps 6 and 7: the tag of the text that is in the hash, in
// the working set. The hash gets the lengths of the associated data and of the text in bits. The counter block has the
// nonce, and it then has the value 2, which is the first one of the text.
static void gcm_tag_end(GcmWork *set, embed_u64 aad_len, embed_u64 len)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->tag, .val = aad_len << 3, .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->tag + 8, .val = len << 3, .width = MMGR_ENDIAN_64);
    ghash.take(GCM_HASH(set), set->tag, IDEMIP_AEAD_TAG_LEN);
    ghash.value(GCM_HASH(set), set->tag);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->counter + IDEMIP_AEAD_NONCE_LEN, .val = 1u,
               .width = MMGR_ENDIAN_32);
    (void)aes_ctr.crypt(GCM_MODE(set), set->counter, GCM_COUNTER, set->tag, set->tag, IDEMIP_AEAD_TAG_LEN);
}

// SP 800-38D sec 5.2.1: "An implementation shall not support values for t that are different", and
// "A single, fixed value for t from among the supported choices shall be associated with each key."
// SP 800-38D sec 7.1 steps 4 to 6 and SP 800-38D sec 7.2 steps 5 to 7: the tag of @p text under the nonce, in the
// working set. The hash has the associated data, the ciphertext, and the lengths of the two in bits.
static void gcm_tag(GcmWork *set, const AeadRecord *record, const embed_u8 *text)
{
    ghash.begin(GCM_HASH(set));
    ghash.take(GCM_HASH(set), record->aad, record->aad_len);
    ghash.take(GCM_HASH(set), text, record->len);
    gcm_counter(set, record, 1u);
    gcm_tag_end(set, record->aad_len, record->len);
}

// SP 800-38D sec 7.1 steps 1 to 7, the algorithm GCM-AE. Step 3 encrypts the text from the counter 2.
//
// RFC 5116 sec 2.1: for a length out of its range, "it MUST return an error code and it MUST NOT output any other
// information". Sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", and
// "MUST accept any associated data with a length between zero and A_MAX octets".
embed_bool idemip_aes_gcm_seal(embed_u8 *work, const AeadRecord *record, embed_u8 *tag)
{
    GcmWork *const set = GCM_WORK(work);
    gcm_over(set);
    if (!gcm_has(record))
    {
        return EMBED_FALSE;
    }
    gcm_counter(set, record, 2u);
    // GCM_TEXT_MAX has fewer blocks than the counter has values.
    (void)aes_ctr.crypt(GCM_MODE(set), set->counter, GCM_COUNTER, record->in, record->out, record->len);
    gcm_tag(set, record, record->out);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = tag, .at = set->tag, .size = (embed_word)IDEMIP_AEAD_TAG_LEN);
    return EMBED_TRUE;
}

// SP 800-38D sec 5.2.2: "The values for len(C), len (A), and len(IV) that an implementation supports for the
// authenticated decryption function shall be the same".
// SP 800-38D sec 7.2 steps 1 to 8, the algorithm GCM-AD. Steps 1 and 8 are the two refusals. Step 4, the decryption,
// comes after them. RFC 5116 sec 2.1: "partially encrypted or partially decrypted data MUST NOT be returned".
embed_bool idemip_aes_gcm_open(embed_u8 *work, const AeadRecord *record, const embed_u8 *tag)
{
    GcmWork *const set = GCM_WORK(work);
    gcm_over(set);
    if (!gcm_has(record))
    {
        return EMBED_FALSE;
    }
    gcm_tag(set, record, record->in);
    const embed_bool same = span.eq(set->tag, tag, IDEMIP_AEAD_TAG_LEN);
    idemip_reveal(&same, EMBED_SIZEOF(same));
    if (!same)
    {
        return EMBED_FALSE;
    }
    // GCM_TEXT_MAX has fewer blocks than the counter has values.
    (void)aes_ctr.crypt(GCM_MODE(set), set->counter, GCM_COUNTER, record->in, record->out, record->len);
    return EMBED_TRUE;
}

// SP 800-38D sec 7.2 steps 1 to 3 of a record in parts, and the associated data of its step 5. A record that GCM does
// not have is over.
embed_bool idemip_aes_gcm_begin(embed_u8 *work, const AeadRecord *record)
{
    GcmWork *const set = GCM_WORK(work);
    const AeadRecord head = {.nonce = record->nonce, .nonce_len = record->nonce_len, .aad_len = record->aad_len};
    gcm_over(set);
    if (!gcm_has(&head))
    {
        return EMBED_FALSE;
    }
    gcm_counter(set, record, 1u);
    ghash.begin(GCM_HASH(set));
    ghash.take(GCM_HASH(set), record->aad, record->aad_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->aad_len, .val = record->aad_len, .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->len, .val = 0u, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

// SP 800-38D sec 7.2 step 5 for the next octets of the ciphertext. The hash fills the last block of each call with
// zeros. Thus octets behind a block that is not whole have no place in the record.
embed_bool idemip_aes_gcm_take(embed_u8 *work, const embed_u8 *in, embed_word len)
{
    GcmWork *const set = GCM_WORK(work);
    const embed_u64 before = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->len, .width = MMGR_ENDIAN_64);
    if (EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->aad_len, .width = MMGR_ENDIAN_64) == GCM_RIGHT ||
        (before % IDEMIP_AES_BLOCK) != 0u)
    {
        gcm_over(set);
        return EMBED_FALSE;
    }
    // Not measured: with a word of 32 bits, the calls have to give 64 GiB to get here. The suite takes this branch in
    // the build whose word has 64 bits.
    if ((embed_u64)len > GCM_TEXT_MAX - before) // GCOVR_EXCL_BR_LINE
    {
        gcm_over(set);      // GCOVR_EXCL_LINE
        return EMBED_FALSE; // GCOVR_EXCL_LINE
    }
    ghash.take(GCM_HASH(set), in, len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->len, .val = before + len, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

// SP 800-38D sec 7.2 steps 6 to 8 of a record in parts. The counter block then has the first counter of the text.
embed_bool idemip_aes_gcm_check(embed_u8 *work, const embed_u8 *tag)
{
    GcmWork *const set = GCM_WORK(work);
    const embed_u64 aad_len = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->aad_len, .width = MMGR_ENDIAN_64);
    const embed_u64 len = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->len, .width = MMGR_ENDIAN_64);
    gcm_over(set);
    if (aad_len == GCM_RIGHT || len == GCM_OVER)
    {
        return EMBED_FALSE;
    }
    gcm_tag_end(set, aad_len, len);
    const embed_bool same = span.eq(set->tag, tag, IDEMIP_AEAD_TAG_LEN);
    idemip_reveal(&same, EMBED_SIZEOF(same));
    if (!same)
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->aad_len, .val = GCM_RIGHT, .width = MMGR_ENDIAN_64);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->len, .val = len, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

// SP 800-38D sec 7.2 step 4 for the next octets of the ciphertext, behind a right tag only. The counter goes on at a
// whole block. Thus each part has whole blocks, or it is the last one.
embed_bool idemip_aes_gcm_part(embed_u8 *work, const embed_u8 *in, embed_u8 *out, embed_word len)
{
    GcmWork *const set = GCM_WORK(work);
    const embed_u64 left = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->len, .width = MMGR_ENDIAN_64);
    if (EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = set->aad_len, .width = MMGR_ENDIAN_64) != GCM_RIGHT ||
        (embed_u64)len > left || ((len % IDEMIP_AES_BLOCK) != 0u && (embed_u64)len != left))
    {
        gcm_over(set);
        return EMBED_FALSE;
    }
    // GCM_TEXT_MAX has fewer blocks than the counter has values.
    (void)aes_ctr.crypt(GCM_MODE(set), set->counter, GCM_COUNTER, in, out, len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = set->len, .val = left - len, .width = MMGR_ENDIAN_64);
    return EMBED_TRUE;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_GCM
