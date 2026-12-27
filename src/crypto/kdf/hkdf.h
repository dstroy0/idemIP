// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file hkdf.h
 * @brief The key derivation HKDF of RFC 5869 with SHA-256 and SHA-384, and the HKDF-Expand-Label of TLS 1.3.
 *
 * The length of the digest names the hash: IDEMIP_SHA256_LEN or IDEMIP_SHA384_LEN. SHA-384 needs a build with
 * IDEMIP_ENABLE_SHA512. An entry returns EMBED_FALSE for a length that the build does not have.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CRYPTO_KDF_HKDF_H
#define IDEMIP_CRYPTO_KDF_HKDF_H

#include "src/common.h"

#if IDEMIP_ENABLE_HKDF

#include "src/crypto/hash/sha512.h" // the size of the working set of HMAC-SHA-384
#include "src/sha256.h"             // the size of the working set of HMAC-SHA-256

EMBED_BEGIN_DECLS

/** @brief Octets of the longest digest: SHA-384 where the build has it, and SHA-256 where it does not. */
#if IDEMIP_ENABLE_SHA512
#define IDEMIP_HKDF_DIGEST_MAX IDEMIP_SHA384_LEN
#define IDEMIP_HKDF_HMAC_BYTES IDEMIP_SHA512_WORK_BYTES
#else
#define IDEMIP_HKDF_DIGEST_MAX IDEMIP_SHA256_LEN
#define IDEMIP_HKDF_HMAC_BYTES IDEMIP_SHA256_STREAM_BYTES
#endif

/** @brief Octets of the working set: the HMAC, the block T of RFC 5869 sec 2.3 and the short fields between the parts.
 * It must start on IDEMIP_ALIGN, because the HMAC has words. */
#define IDEMIP_HKDF_WORK_BYTES (IDEMIP_HKDF_HMAC_BYTES + IDEMIP_HKDF_DIGEST_MAX + 8u)

/**
 * @brief The operands of HKDF-Expand-Label, RFC 8446 sec 7.1.
 *
 * @var HkdfLabel::secret      the secret, of the length of the digest
 * @var HkdfLabel::prefix      the text in front of the label: "tls13 " in TLS 1.3 and QUIC, and "dtls13" in DTLS 1.3
 * (RFC 9147 sec 5.9)
 * @var HkdfLabel::label       the label, a text of 249 octets at most
 * @var HkdfLabel::context     the context, 255 octets at most
 * @var HkdfLabel::context_len its octets
 */
typedef struct
{
    const embed_u8 *secret;
    const char *prefix;
    const char *label;
    const embed_u8 *context;
    embed_word context_len;
} HkdfLabel;

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var HkdfNs::extract      RFC 5869 sec 2.2: write the pseudorandom key, @p digest octets, at @p prk
 * @var HkdfNs::expand       RFC 5869 sec 2.3: write @p out_len octets at @p out from the pseudorandom key @p prk, which
 * has
 *                           @p digest octets, and @p info
 * @var HkdfNs::expand_label RFC 8446 sec 7.1: write @p out_len octets at @p out from the operands
 *
 * An entry that returns EMBED_FALSE writes nothing at its output.
 */
typedef struct
{
    embed_bool (*extract)(embed_u8 *work, embed_word digest, const embed_u8 *salt, embed_word salt_len,
                          const embed_u8 *ikm, embed_word ikm_len, embed_u8 *prk);
    embed_bool (*expand)(embed_u8 *work, embed_word digest, const embed_u8 *prk, const embed_u8 *info,
                         embed_word info_len, embed_u8 *out, embed_word out_len);
    embed_bool (*expand_label)(embed_u8 *work, embed_word digest, const HkdfLabel *label, embed_u8 *out,
                               embed_word out_len);
} HkdfNs;
EMBED_TABLE_LAYOUT(HkdfNs, extract, expand, expand_label);

/** @name The entries the table points at.
 *  @{ */
embed_bool idemip_hkdf_extract(embed_u8 *work, embed_word digest, const embed_u8 *salt, embed_word salt_len,
                               const embed_u8 *ikm, embed_word ikm_len, embed_u8 *prk);
embed_bool idemip_hkdf_expand(embed_u8 *work, embed_word digest, const embed_u8 *prk, const embed_u8 *info,
                              embed_word info_len, embed_u8 *out, embed_word out_len);
embed_bool idemip_hkdf_expand_label(embed_u8 *work, embed_word digest, const HkdfLabel *label, embed_u8 *out,
                                    embed_word out_len);
/** @} */

EMBED_TABLE_STORAGE HkdfNs hkdf EMBED_UNUSED = {
    .extract = idemip_hkdf_extract,
    .expand = idemip_hkdf_expand,
    .expand_label = idemip_hkdf_expand_label,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_HKDF

#endif // IDEMIP_CRYPTO_KDF_HKDF_H
