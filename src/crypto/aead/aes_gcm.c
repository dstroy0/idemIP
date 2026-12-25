// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_gcm.c
 * @brief The authenticated encryption and decryption of SP 800-38D sec 7, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/aead/aes_gcm.h"

#if IDEMIP_ENABLE_AES_GCM

#include "src/crypto/same.h"
#include "src/endian.h"

EMBED_BEGIN_DECLS

#define GCM_COUNTER 4u ///< SP 800-38D sec 6.2, inc32: the octets of the counter in its block

// SP 800-38D sec 5.2.1.1, the longest plaintext: 2^39 - 256 bits, in octets.
#define GCM_TEXT_MAX 0xFFFFFFFE0u

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t mode[IDEMIP_AES_CTR_WORK_BYTES / 4u]; ///< the counter mode, with the expanded key
    uint32_t hash[IDEMIP_GHASH_WORK_BYTES / 4u];   ///< the hash, with the subkey H
    uint8_t counter[IDEMIP_AES_BLOCK];             ///< the counter block
    uint8_t tag[IDEMIP_AEAD_TAG_LEN];              ///< the length block, and then the tag
} GcmWork;
EMBED_STATIC_ASSERT(sizeof(GcmWork) == IDEMIP_AES_GCM_WORK_BYTES,
                    "IDEMIP_AES_GCM_WORK_BYTES must span the counter mode, the hash and the two blocks");

#define GCM_WORK(w) ((GcmWork *)(void *)(w))
#define GCM_MODE(set) ((uint8_t *)(void *)(set)->mode)
#define GCM_HASH(set) ((uint8_t *)(void *)(set)->hash)

// SP 800-38D sec 7.1 step 1 and sec 7.2 step 2: the hash subkey is the cipher of the zero block. RFC 5116 sec 4:
// "Each AEAD algorithm MUST only accept keys with a fixed key length K_LEN, and MUST NOT require any
// particular data format for the keys provided as input." The length of the key names
// one of the two algorithms.
embed_bool idemip_aes_gcm_key(uint8_t *work, const uint8_t *key, size_t len)
{
    GcmWork *const set = GCM_WORK(work);
    if (!aes_ctr.key(GCM_MODE(set), key, len))
    {
        return EMBED_FALSE;
    }
    mmgr_buf_zero(set->tag, IDEMIP_AEAD_TAG_LEN);
    aes_ctr.encrypt(GCM_MODE(set), set->tag, set->tag);
    ghash.key(GCM_HASH(set), set->tag);
    return EMBED_TRUE;
}

// Whether GCM has the record. The nonce has 96 bits, SP 800-38D sec 8.2 and RFC 5116 sec 5.1.
static embed_bool gcm_has(const AeadRecord *record)
{
    return (embed_bool)(record->nonce_len == IDEMIP_AEAD_NONCE_LEN && (uint64_t)record->len <= GCM_TEXT_MAX);
}

// SP 800-38D sec 7.1 step 2 and sec 7.2 step 3, the counter block of a nonce of 96 bits, with @p count in its counter.
static void gcm_counter(GcmWork *set, const AeadRecord *record, uint32_t count)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = set->counter, .at = record->nonce,
               .size = (size_t)IDEMIP_AEAD_NONCE_LEN);
    idemip_wr32(set->counter + IDEMIP_AEAD_NONCE_LEN, count);
}

// SP 800-38D sec 7.1 steps 4 to 6 and sec 7.2 steps 5 to 7: the tag of @p text under the nonce, in the working set. The
// hash has the associated data, the ciphertext, and the lengths of the two in bits. The counter block then has the
// value 2, which is the first one of the text.
static void gcm_tag(GcmWork *set, const AeadRecord *record, const uint8_t *text)
{
    ghash.begin(GCM_HASH(set));
    ghash.take(GCM_HASH(set), record->aad, record->aad_len);
    ghash.take(GCM_HASH(set), text, record->len);
    idemip_wr64(set->tag, (uint64_t)record->aad_len << 3);
    idemip_wr64(set->tag + 8, (uint64_t)record->len << 3);
    ghash.take(GCM_HASH(set), set->tag, IDEMIP_AEAD_TAG_LEN);
    ghash.value(GCM_HASH(set), set->tag);
    gcm_counter(set, record, 1u);
    aes_ctr.crypt(GCM_MODE(set), set->counter, GCM_COUNTER, set->tag, set->tag, IDEMIP_AEAD_TAG_LEN);
}

// SP 800-38D sec 7.1, the algorithm GCM-AE. Step 3 encrypts the text from the counter 2.
//
// RFC 5116 sec 2.1: for a length out of its range, "it MUST return an error code and it MUST NOT output any other
// information". Sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", and
// "MUST accept any associated data with a length between zero and A_MAX octets".
embed_bool idemip_aes_gcm_seal(uint8_t *work, const AeadRecord *record, uint8_t *tag)
{
    GcmWork *const set = GCM_WORK(work);
    if (!gcm_has(record))
    {
        return EMBED_FALSE;
    }
    gcm_counter(set, record, 2u);
    aes_ctr.crypt(GCM_MODE(set), set->counter, GCM_COUNTER, record->in, record->out, record->len);
    gcm_tag(set, record, record->out);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = tag, .at = set->tag, .size = (size_t)IDEMIP_AEAD_TAG_LEN);
    return EMBED_TRUE;
}

// SP 800-38D sec 7.2, the algorithm GCM-AD. Steps 1 and 8 are the two refusals. Step 4, the decryption, comes after
// them. RFC 5116 sec 2.1: "partially encrypted or partially decrypted data MUST NOT be returned".
embed_bool idemip_aes_gcm_open(uint8_t *work, const AeadRecord *record, const uint8_t *tag)
{
    GcmWork *const set = GCM_WORK(work);
    if (!gcm_has(record))
    {
        return EMBED_FALSE;
    }
    gcm_tag(set, record, record->in);
    if (!idemip_same(set->tag, tag, IDEMIP_AEAD_TAG_LEN))
    {
        return EMBED_FALSE;
    }
    aes_ctr.crypt(GCM_MODE(set), set->counter, GCM_COUNTER, record->in, record->out, record->len);
    return EMBED_TRUE;
}

void idemip_aes_gcm_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_AES_GCM_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_GCM
