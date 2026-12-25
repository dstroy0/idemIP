// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_ccm.c
 * @brief The generation-encryption and the decryption-verification of SP 800-38C sec 6, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/aead/aes_ccm.h"

#if IDEMIP_ENABLE_AES_CCM

#include "src/crypto/same.h"
#include "src/endian.h"

EMBED_BEGIN_DECLS

#define CCM_FLAG_AAD 0x40u      ///< SP 800-38C sec A.2.1, the bit Adata of the flags octet
#define CCM_AAD_SHORT 0xFF00u   ///< SP 800-38C sec A.2.2, the first length that does not go in two octets
#define CCM_AAD_MARK 0xFFFEu    ///< SP 800-38C sec A.2.2, the two octets in front of a length of four
#define CCM_AAD_MAX 0xFFFFFFFFu ///< the most associated data that this module takes

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint32_t mode[IDEMIP_AES_CTR_WORK_BYTES / 4u]; ///< the counter mode, with the expanded key
    uint8_t counter[IDEMIP_AES_BLOCK];             ///< the counter block
    uint8_t chain[IDEMIP_AES_BLOCK];               ///< the chain value Y of SP 800-38C sec 6.1
    uint8_t tag[IDEMIP_AEAD_TAG_LEN];              ///< the tag
    uint32_t held;                                 ///< the octets that the chain value took since its last cipher
    uint32_t pad;
} CcmWork;
EMBED_STATIC_ASSERT(sizeof(CcmWork) == IDEMIP_AES_CCM_WORK_BYTES,
                    "IDEMIP_AES_CCM_WORK_BYTES must span the counter mode, the three blocks and the count");

#define CCM_WORK(w) ((CcmWork *)(void *)(w))
#define CCM_MODE(set) ((uint8_t *)(void *)(set)->mode)

// RFC 5116 sec 4: "Each AEAD algorithm MUST only accept keys with a fixed key length K_LEN, and MUST NOT require any
// particular data format for the keys provided as input."
// The length of the key names one of the two algorithms.
embed_bool idemip_aes_ccm_key(uint8_t *work, const uint8_t *key, size_t len)
{
    return aes_ctr.key(CCM_MODE(CCM_WORK(work)), key, len);
}

// The octets of the length field, the number q of SP 800-38C sec A.1.
static uint32_t ccm_width(const AeadRecord *record)
{
    // Explicit cast narrows the length of a nonce, which is 13 at most.
    return (IDEMIP_AES_BLOCK - 1u) - (uint32_t)record->nonce_len;
}

// Whether CCM has the record: SP 800-38C sec A.1, the length of the nonce, and a text whose length goes in its field.
static embed_bool ccm_has(const AeadRecord *record)
{
    if (record->nonce_len < IDEMIP_AES_CCM_NONCE_MIN || record->nonce_len > IDEMIP_AES_CCM_NONCE_MAX ||
        (uint64_t)record->aad_len > CCM_AAD_MAX)
    {
        return EMBED_FALSE;
    }
    const uint32_t bits = ccm_width(record) << 3;
    return (embed_bool)(bits >= 64u || ((uint64_t)record->len >> bits) == 0u);
}

// SP 800-38C sec 6.1 step 3, the CBC-MAC: the octets go into the chain value, and the cipher follows each full block.
static void ccm_take(CcmWork *set, const uint8_t *data, size_t len)
{
    for (size_t at = 0u; at < len; at++)
    {
        // Explicit cast narrows the promoted result back to its octet.
        set->chain[set->held] = (uint8_t)(set->chain[set->held] ^ data[at]);
        set->held++;
        if (set->held == IDEMIP_AES_BLOCK)
        {
            aes_ctr.encrypt(CCM_MODE(set), set->chain, set->chain);
            set->held = 0u;
        }
    }
}

// SP 800-38C sec A.2.2 and sec A.2.3: zeros fill the last block, and they do not change the chain value.
static void ccm_fill(CcmWork *set)
{
    if (set->held != 0u)
    {
        aes_ctr.encrypt(CCM_MODE(set), set->chain, set->chain);
        set->held = 0u;
    }
}

// A block with a flags octet, the nonce, and @p number in the octets behind it: the block B0 of SP 800-38C sec A.2.1 or
// a counter block of sec A.3.
static void ccm_block(uint8_t *block, uint32_t flags, const AeadRecord *record, uint64_t number)
{
    uint64_t left = number;
    // Explicit cast narrows the flags to their octet.
    block[0] = (uint8_t)flags;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + 1, .at = record->nonce, .size = record->nonce_len);
    for (uint32_t at = IDEMIP_AES_BLOCK - 1u; at > record->nonce_len; at--)
    {
        // Explicit cast narrows the number to its low octet. The shift gives the next one.
        block[at] = (uint8_t)(left & 0xFFu);
        left >>= 8;
    }
}

// SP 800-38C sec 6.1 steps 1 to 4 and step 8, and sec 6.2 steps 7 to 9: the tag of @p text, in the working set. The
// counter block then has the value 1, which is the first one of the text.
static void ccm_tag(CcmWork *set, const AeadRecord *record, const uint8_t *text)
{
    const uint32_t width = ccm_width(record);
    const uint32_t flags =
        ((record->aad_len != 0u) ? CCM_FLAG_AAD : 0u) | (((IDEMIP_AEAD_TAG_LEN - 2u) >> 1) << 3) | (width - 1u);
    ccm_block(set->chain, flags, record, record->len);
    aes_ctr.encrypt(CCM_MODE(set), set->chain, set->chain);
    set->held = 0u;
    if (record->aad_len != 0u)
    {
        // SP 800-38C sec A.2.2, the length of the associated data in two octets or in six.
        if (record->aad_len < CCM_AAD_SHORT)
        {
            // Explicit cast narrows the length, which goes in sixteen bits here.
            idemip_wr16(set->tag, (uint16_t)record->aad_len);
            ccm_take(set, set->tag, 2u);
        }
        else
        {
            idemip_wr16(set->tag, CCM_AAD_MARK);
            // Explicit cast narrows the length, which goes in 32 bits here.
            idemip_wr32(set->tag + 2, (uint32_t)record->aad_len);
            ccm_take(set, set->tag, 6u);
        }
        ccm_take(set, record->aad, record->aad_len);
        ccm_fill(set);
    }
    ccm_take(set, text, record->len);
    ccm_fill(set);
    ccm_block(set->counter, width - 1u, record, 0u);
    aes_ctr.crypt(CCM_MODE(set), set->counter, width, set->chain, set->tag, IDEMIP_AEAD_TAG_LEN);
}

// The text with the key stream from the counter 1, SP 800-38C sec 6.1 steps 5 to 8 and sec 6.2 steps 2 to 5.
static void ccm_crypt(CcmWork *set, const AeadRecord *record)
{
    const uint32_t width = ccm_width(record);
    ccm_block(set->counter, width - 1u, record, 1u);
    aes_ctr.crypt(CCM_MODE(set), set->counter, width, record->in, record->out, record->len);
}

// SP 800-38C sec 6.1, the generation-encryption process.
//
// RFC 5116 sec 2.1: for a length out of its range, "it MUST return an error code and it MUST NOT output any other
// information". Sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", and
// "MUST accept any associated data with a length between zero and A_MAX octets".
embed_bool idemip_aes_ccm_seal(uint8_t *work, const AeadRecord *record, uint8_t *tag)
{
    CcmWork *const set = CCM_WORK(work);
    if (!ccm_has(record))
    {
        return EMBED_FALSE;
    }
    ccm_tag(set, record, record->in);
    ccm_crypt(set, record);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = tag, .at = set->tag, .size = (size_t)IDEMIP_AEAD_TAG_LEN);
    return EMBED_TRUE;
}

// SP 800-38C sec 6.2, the decryption-verification process. Its step 10 gives no part of the payload where the tag is
// not right, so zeros replace what step 5 wrote. RFC 5116 sec 2.1: "partially encrypted or partially decrypted data
// MUST NOT be returned".
embed_bool idemip_aes_ccm_open(uint8_t *work, const AeadRecord *record, const uint8_t *tag)
{
    CcmWork *const set = CCM_WORK(work);
    if (!ccm_has(record))
    {
        return EMBED_FALSE;
    }
    ccm_crypt(set, record);
    ccm_tag(set, record, record->out);
    if (!idemip_same(set->tag, tag, IDEMIP_AEAD_TAG_LEN))
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = record->out, .val = 0, .bytes = record->len);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

void idemip_aes_ccm_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_AES_CCM_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_CCM
