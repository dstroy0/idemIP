// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_ccm.h
 * @brief AES-128-CCM and AES-256-CCM (SP 800-38C, RFC 5116 sec 5.3 and sec 5.4).
 *
 * The nonce has 7 to 13 octets, and the tag has 16. The text has a length field of 15 octets less the nonce. Thus a
 * nonce of 13 octets has records of 65535 octets at most.
 *
 * CCM has its tag over the plaintext. Thus the open entry decrypts first, and it fills the output with zeros where the
 * tag is not right. It refuses a ciphertext that is a tag alone (SP 800-38C sec 6.2 step 1).
 */

#ifndef IDEMIP_CRYPTO_AEAD_AES_CCM_H
#define IDEMIP_CRYPTO_AEAD_AES_CCM_H

#include "src/common.h"

#if IDEMIP_ENABLE_AES_CCM

#include "src/crypto/aead/aead.h"      // the record, and the shape of the table
#include "src/crypto/cipher/aes_ctr.h" // the size of the working set of the counter mode

EMBED_BEGIN_DECLS

/** @brief SP 800-38C sec A.1, the least length of a nonce, in octets. */
#define IDEMIP_AES_CCM_NONCE_MIN 7u

/** @brief SP 800-38C sec A.1, the most length of a nonce, in octets. */
#define IDEMIP_AES_CCM_NONCE_MAX 13u

/** @brief Octets of the working set: the counter mode, the counter block, the chain value, the tag, a count and a pad.
 * It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_AES_CCM_WORK_BYTES (IDEMIP_AES_CTR_WORK_BYTES + (3u * IDEMIP_AES_BLOCK) + 16u)

/** @brief SP 800-38C sec 5.1, the most calls of the block cipher with one key. The count of them is in the first eight
 * octets of the working set. */
#define IDEMIP_AES_CCM_CALLS_MAX (1ULL << 61)

/** @brief SP 800-38C sec A.2.2, the length in front of the associated data: two octets, 0xFFFE and four, or 0xFFFF and
 * eight. @p aad_len is not zero.
 *
 * @param out     ten octets
 * @param aad_len the octets of the associated data
 * @return the octets that the length has at @p out */
EMBED_INLINE embed_u32 idemip_aes_ccm_aad_head(embed_u8 *out, embed_u64 aad_len)
{
    if (aad_len < 0xFF00u)
    {
        // Explicit cast narrows the length, which goes in sixteen bits here.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out, .val = (embed_u16)aad_len, .width = MMGR_ENDIAN_16);
        return 2u;
    }
    if ((aad_len >> 32) == 0u)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out, .val = 0xFFFEu, .width = MMGR_ENDIAN_16);
        // Explicit cast narrows the length, which goes in 32 bits here.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 2, .val = (embed_u32)aad_len, .width = MMGR_ENDIAN_32);
        return 6u;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out, .val = 0xFFFFu, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + 2, .val = aad_len, .width = MMGR_ENDIAN_64);
    return 10u;
}

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_aes_ccm_key(embed_u8 *work, const embed_u8 *key, embed_word len);
embed_bool idemip_aes_ccm_seal(embed_u8 *work, const AeadRecord *record, embed_u8 *tag);
embed_bool idemip_aes_ccm_open(embed_u8 *work, const AeadRecord *record, const embed_u8 *tag);
/** @} */

EMBED_TABLE_STORAGE AeadNs aes_ccm EMBED_UNUSED = {
    .key = idemip_aes_ccm_key,
    .seal = idemip_aes_ccm_seal,
    .open = idemip_aes_ccm_open,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_AES_CCM

#endif // IDEMIP_CRYPTO_AEAD_AES_CCM_H
