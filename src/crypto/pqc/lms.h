// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file lms.h
 * @brief The verifier of the hash-based signatures LMS and HSS, RFC 8554, RFC 9858 and NIST SP 800-208 sec 4.
 *
 * LMS has one tree of keys, and each key signs one time. HSS has a tree of such trees, with 1 to 8 levels.
 *
 * The module has each type of the two documents: SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192, a Winternitz
 * parameter of 1, 2, 4 or 8, and a tree height of 5, 10, 15, 20 or 25.
 *
 * It makes no signature. A signer must never use a key two times, thus NIST SP 800-208 sec 8.1 wants the signer in a
 * hardware cryptographic module.
 *
 * All that the module reads is public.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_PQC_LMS_H
#define IDEMIP_CRYPTO_PQC_LMS_H

#include "src/common.h"

#if IDEMIP_ENABLE_LMS

#include "src/crypto/pqc/tree_hash.h" // the size of its working set

EMBED_BEGIN_DECLS

#define IDEMIP_LMS_PUBLIC_MAX 56u ///< the octets of the longest LMS public key
#define IDEMIP_HSS_PUBLIC_MAX 60u ///< the octets of the longest HSS public key
#define IDEMIP_HSS_LEVELS_MAX 8u  ///< the levels of the highest HSS tree

/** @brief Octets of the working set: two hashes, the input of a chain step, the digest and a node. It must start on
 * IDEMIP_ALIGN, because it has words. */
#define IDEMIP_LMS_WORK_BYTES ((2u * IDEMIP_TREE_HASH_WORK_BYTES) + 128u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var LmsNs::verify     EMBED_TRUE where @p signature is an LMS signature of @p message under the LMS public key
 *                        @p key
 * @var LmsNs::verify_hss EMBED_TRUE where @p signature is an HSS signature of @p message under the HSS public key
 *                        @p key
 *
 * The two return EMBED_FALSE for an unknown type, for a length that is not the one of the types, and for a key that
 * mixes two hash functions.
 */
typedef struct
{
    embed_bool (*verify)(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *message,
                         embed_word message_len, const embed_u8 *signature, embed_word signature_len);
    embed_bool (*verify_hss)(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *message,
                             embed_word message_len, const embed_u8 *signature, embed_word signature_len);
} LmsNs;
EMBED_TABLE_LAYOUT(LmsNs, verify, verify_hss);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_lms_verify(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *message,
                             embed_word message_len, const embed_u8 *signature, embed_word signature_len);
embed_bool idemip_lms_verify_hss(embed_u8 *work, const embed_u8 *key, embed_word key_len, const embed_u8 *message,
                                 embed_word message_len, const embed_u8 *signature, embed_word signature_len);
/** @} */

EMBED_TABLE_STORAGE LmsNs lms EMBED_UNUSED = {
    .verify = idemip_lms_verify,
    .verify_hss = idemip_lms_verify_hss,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_LMS

#endif // IDEMIP_CRYPTO_PQC_LMS_H
