// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_ccm.c
 * @brief The generation-encryption and the decryption-verification of SP 800-38C sec 6, in the caller's working set.
 */

#include "src/idemip_config.h" // the entry point: the widths

#include "src/crypto/aead/aes_ccm.h"

#if IDEMIP_ENABLE_AES_CCM

#include "src/crypto/mix.h"
#include "src/crypto/reveal.h"
#include "src/endian.h"

EMBED_BEGIN_DECLS

#define CCM_FLAG_AAD 0x40u ///< SP 800-38C sec A.2.1, the bit Adata of the flags octet

// The working set. No array here has automatic storage duration, so all of it is the caller's.
typedef struct
{
    uint64_t calls;                                ///< the calls of the cipher with this key
    uint32_t mode[IDEMIP_AES_CTR_WORK_BYTES / 4u]; ///< the counter mode, with the expanded key
    uint8_t counter[IDEMIP_AES_BLOCK];             ///< the counter block
    uint8_t chain[IDEMIP_AES_BLOCK];               ///< the chain value Y of SP 800-38C sec 6.1
    uint8_t tag[IDEMIP_AEAD_TAG_LEN];              ///< the tag
    uint32_t held;                                 ///< the octets that the chain value took since its last cipher
    uint32_t pad;
} CcmWork;
EMBED_STATIC_ASSERT(sizeof(CcmWork) == IDEMIP_AES_CCM_WORK_BYTES,
                    "IDEMIP_AES_CCM_WORK_BYTES must span the counter mode, the three blocks and the two counts");

#define CCM_WORK(w) ((CcmWork *)(void *)(w))
#define CCM_MODE(set) ((uint8_t *)(void *)(set)->mode)

// SP 800-38C sec 5.1: "The underlying block cipher algorithm shall be approved", and "the block size of the block
// cipher algorithm shall be 128 bits". RFC 5116 sec 2.1: "For each AEAD algorithm, the length of K MUST be fixed." RFC
// 5116 sec 4: "Each AEAD algorithm MUST only accept keys with a fixed key length K_LEN, and MUST NOT require any
// particular data format for the keys provided as input."
// The length of the key names one of the two algorithms.
embed_bool idemip_aes_ccm_key(uint8_t *work, const uint8_t *key, size_t len)
{
    CCM_WORK(work)->calls = 0u;
    return aes_ctr.key(CCM_MODE(CCM_WORK(work)), key, len);
}

// The octets of the length field, the number q of SP 800-38C sec A.1.
static uint32_t ccm_width(const AeadRecord *record)
{
    // Explicit cast narrows the length of a nonce, which is 13 at most.
    return (IDEMIP_AES_BLOCK - 1u) - (uint32_t)record->nonce_len;
}

// SP 800-38C sec 6: "The prerequisites and inputs shall meet the requirements in Section 5." SP 800-38C sec A.1: "The
// bit length of each input string, i.e., N, A, and P, shall be a multiple of 8 bits", and "each input string shall be
// an octet string". RFC 5116 sec 2.1: "Otherwise, the number of octets in the nonce SHOULD be twelve (12)." RFC 5116
// sec 4: "The value of P_MAX MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4:
// "The value of A_MAX MUST be larger than zero, and SHOULD be at least 65,536 (2^16) octets." RFC 5116 sec 4: "Each
// AEAD algorithm MUST accept any nonce with a length between N_MIN and N_MAX octets", and "Each algorithm SHOULD accept
// a nonce with a length of twelve (12) octets." Whether CCM has the record: SP 800-38C sec A.1, the length of the
// nonce, and a text whose length goes in its field.
static embed_bool ccm_has(const AeadRecord *record)
{
    if (record->nonce_len < IDEMIP_AES_CCM_NONCE_MIN || record->nonce_len > IDEMIP_AES_CCM_NONCE_MAX)
    {
        return EMBED_FALSE;
    }
    const uint32_t bits = ccm_width(record) << 3;
    return (embed_bool)(bits >= 64u || ((uint64_t)record->len >> bits) == 0u);
}

// SP 800-38C sec 5.1: "The total number of invocations of the block cipher algorithm during the lifetime of the key
// shall be limited to 261."
// It counts the calls that @p record needs: one for each formatted block, one for each counter block.
static embed_bool ccm_count(CcmWork *set, const AeadRecord *record)
{
    // The length in front of the associated data has ten octets at most, so one more block is enough for it.
    const uint64_t aad = (record->aad_len == 0u) ? 0u : (((uint64_t)record->aad_len >> 4) + 2u);
    const uint64_t text = ((uint64_t)record->len >> 4) + (((record->len & 15u) != 0u) ? 1u : 0u);
    const uint64_t calls = 2u + aad + (2u * text);
    if (calls > IDEMIP_AES_CCM_CALLS_MAX - set->calls)
    {
        return EMBED_FALSE;
    }
    set->calls += calls;
    return EMBED_TRUE;
}

// SP 800-38C sec 6.1 step 3, the CBC-MAC: the octets go into the chain value, and the cipher follows each full block.
static void ccm_take(CcmWork *set, const uint8_t *data, size_t len)
{
    size_t at = 0u;
    while (at < len)
    {
        const size_t room = (size_t)IDEMIP_AES_BLOCK - set->held;
        const size_t now = ((len - at) < room) ? (len - at) : room;
        idemip_mix(set->chain + set->held, set->chain + set->held, data + at, now);
        at += now;
        // Explicit cast narrows the count, which is a block at most.
        set->held += (uint32_t)now;
        if (set->held == IDEMIP_AES_BLOCK)
        {
            aes_ctr.encrypt(CCM_MODE(set), set->chain, set->chain);
            set->held = 0u;
        }
    }
}

// SP 800-38C sec A.2.2 and SP 800-38C sec A.2.3: zeros fill the last block, and they do not change the chain value.
static void ccm_fill(CcmWork *set)
{
    if (set->held != 0u)
    {
        aes_ctr.encrypt(CCM_MODE(set), set->chain, set->chain);
        set->held = 0u;
    }
}

// SP 800-38C sec 5.4: "The CCM data elements N, P, and A shall be formatted into a non-empty sequence of complete data
// blocks", and "the following three properties shall hold for the formatting function". They are SP 800-38C sec 5.4
// steps 1 to 3.
// SP 800-38C sec A.3: "The Reserved bits are reserved for future expansions and shall be set to 0", and "Bits 3, 4, and
// 5 shall also be set to 0".
// A block with a flags octet, the nonce, and @p number in the octets behind it: the block B0 of SP 800-38C sec A.2.1 or
// a counter block of sec A.3.
static void ccm_block(uint8_t *block, uint32_t flags, const AeadRecord *record, uint64_t number)
{
    // The nonce goes over the high octets of the number, which are zeros: ccm_has takes no number that needs them.
    idemip_wr64(block + 8, number);
    // Explicit cast narrows the flags to their octet.
    block[0] = (uint8_t)flags;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = block + 1, .at = record->nonce, .size = record->nonce_len);
}

// SP 800-38C sec B.2: "a value of Tlen smaller than 64 should not be used", and "Tlen should be at least 64".
// SP 800-38C sec 5.3: "The bit length of T, denoted Tlen, is a parameter of the mode that shall be fixed". SP 800-38C
// sec 5.4: "No value of Tlen smaller than 32 shall be valid." SP 800-38C sec B.2: "a value of Tlen that is less than 64
// shall not be used".
// SP 800-38C sec A.2.1: "The Reserved bit is reserved to enable future extensions of the formatting; it shall be set".
// SP 800-38C sec 6.1 steps 1 to 4 and SP 800-38C sec 6.2 steps 6 to 9: the tag of @p text, in the working set. The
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
        ccm_take(set, set->tag, idemip_aes_ccm_aad_head(set->tag, record->aad_len));
        ccm_take(set, record->aad, record->aad_len);
        ccm_fill(set);
    }
    ccm_take(set, text, record->len);
    ccm_fill(set);
    ccm_block(set->counter, width - 1u, record, 0u);
    // One block goes in each counter.
    (void)aes_ctr.crypt(CCM_MODE(set), set->counter, width, set->chain, set->tag, IDEMIP_AEAD_TAG_LEN);
}

// The text with the key stream from the counter 1, SP 800-38C sec 6.1 steps 5 to 8 and SP 800-38C sec 6.2 steps
// 2 to 5.
static void ccm_crypt(CcmWork *set, const AeadRecord *record)
{
    const uint32_t width = ccm_width(record);
    ccm_block(set->counter, width - 1u, record, 1u);
    // The length of the text goes in the octets of the counter, so its blocks do too.
    (void)aes_ctr.crypt(CCM_MODE(set), set->counter, width, record->in, record->out, record->len);
}

// SP 800-38C sec 6.1 steps 1 to 8, the generation-encryption process.
//
// RFC 5116 sec 2.1: for a length out of its range, "it MUST return an error code and it MUST NOT output any other
// information". Sec 4: "Each AEAD algorithm MUST accept any plaintext with a length between zero and P_MAX octets", and
// "MUST accept any associated data with a length between zero and A_MAX octets".
embed_bool idemip_aes_ccm_seal(uint8_t *work, const AeadRecord *record, uint8_t *tag)
{
    CcmWork *const set = CCM_WORK(work);
    if (!ccm_has(record) || !ccm_count(set, record))
    {
        return EMBED_FALSE;
    }
    ccm_tag(set, record, record->in);
    ccm_crypt(set, record);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = tag, .at = set->tag, .size = (size_t)IDEMIP_AEAD_TAG_LEN);
    return EMBED_TRUE;
}

// SP 800-38C sec 6.2: "When the error message INVALID is returned, the payload P and the MAC T shall not be revealed",
// and "the implementation shall ensure that an unauthorized party cannot distinguish whether the error message results
// from Step 7 or from Step 10". The operands alone decide the refusal of step 7, and the compare of step 10 takes the
// same time for each tag. SP 800-38C sec 6.2 steps 1 to 10, the decryption-verification process. Step 1 refuses a
// ciphertext that is a tag alone, so a record with no text does not open. Its step 10 gives no
// part of the payload where the tag is not right, so zeros replace what step 5 wrote. RFC 5116 sec 2.1: "partially
// encrypted or partially decrypted data MUST NOT be returned".
embed_bool idemip_aes_ccm_open(uint8_t *work, const AeadRecord *record, const uint8_t *tag)
{
    CcmWork *const set = CCM_WORK(work);
    if (record->len == 0u || !ccm_has(record) || !ccm_count(set, record))
    {
        return EMBED_FALSE;
    }
    ccm_crypt(set, record);
    ccm_tag(set, record, record->out);
    const embed_bool same = span.eq(set->tag, tag, IDEMIP_AEAD_TAG_LEN);
    idemip_reveal(&same, sizeof same);
    if (!same)
    {
        EMBED_CALL(memor.set, MemoriaCfg, .dst = record->out, .val = 0, .bytes = record->len);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// SP 800-38C sec 5.1: "The key shall be kept secret and shall only be used for the CCM mode."
// The working set has the expanded key, and this call clears it.
void idemip_aes_ccm_wipe(uint8_t *work)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = (size_t)IDEMIP_AES_CCM_WORK_BYTES);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_CCM
