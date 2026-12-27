// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aead.h
 * @brief One record of an AEAD algorithm (RFC 5116), and the table that each algorithm here has.
 *
 * The algorithms have the same operands. Thus a protocol that negotiates one of them keeps a pointer to its table.
 */

#ifndef IDEMIP_CRYPTO_AEAD_H
#define IDEMIP_CRYPTO_AEAD_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/** @brief RFC 5116 sec 5.1 and sec 5.3, the length of the tag, in octets. */
#define IDEMIP_AEAD_TAG_LEN 16u

/** @brief RFC 5116 sec 5.1 and sec 5.3, N_MIN and N_MAX, in octets. */
#define IDEMIP_AEAD_NONCE_LEN 12u

/**
 * @brief The operands of one record.
 *
 * @var AeadRecord::nonce     the nonce. RFC 5116 sec 3.1 has the rules for it: a key takes each nonce one time.
 * @var AeadRecord::nonce_len its octets
 * @var AeadRecord::aad       the associated data, which the tag covers and which stays in the clear
 * @var AeadRecord::aad_len   its octets
 * @var AeadRecord::in        the plaintext to seal, or the ciphertext to open
 * @var AeadRecord::len       its octets
 * @var AeadRecord::out       where the other one goes, @c len octets. It can be the address @c in.
 */
typedef struct
{
    const embed_u8 *nonce;
    embed_word nonce_len;
    const embed_u8 *aad;
    embed_word aad_len;
    const embed_u8 *in;
    embed_word len;
    embed_u8 *out;
} AeadRecord;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var AeadNs::key  expand the key of @p len octets at @p key, 16 or 32, into @p work. It returns EMBED_FALSE for
 *                   another length.
 * @var AeadNs::seal encrypt the record and write its tag, IDEMIP_AEAD_TAG_LEN octets, at @p tag. It returns EMBED_FALSE
 *                   for a record that the algorithm does not have, and it then writes nothing.
 * @var AeadNs::open decrypt the record where @p tag is its tag. It returns EMBED_FALSE where it is not, and @c out then
 *                   has no octet of the plaintext.
 */
typedef struct
{
    embed_bool (*key)(embed_u8 *work, const embed_u8 *key, embed_word len);
    embed_bool (*seal)(embed_u8 *work, const AeadRecord *record, embed_u8 *tag);
    embed_bool (*open)(embed_u8 *work, const AeadRecord *record, const embed_u8 *tag);
} AeadNs;
EMBED_TABLE_LAYOUT(AeadNs, key, seal, open);

EMBED_END_DECLS

#endif // IDEMIP_CRYPTO_AEAD_H
