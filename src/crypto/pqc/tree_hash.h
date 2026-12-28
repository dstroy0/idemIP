// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tree_hash.h
 * @brief The four hash functions of NIST SP 800-208 sec 2.3, for the signatures LMS and XMSS.
 *
 * They are SHA-256, SHA-256/192, SHAKE256/256 and SHAKE256/192. The ones with 192 bits give the first 24 octets of the
 * longer output.
 */

#ifndef IDEMIP_CRYPTO_PQC_TREE_HASH_H
#define IDEMIP_CRYPTO_PQC_TREE_HASH_H

#include "src/common.h"

#if IDEMIP_ENABLE_LMS || IDEMIP_ENABLE_XMSS

#include "src/crypto/hash/sha3.h"
#include "src/sha256.h"

EMBED_BEGIN_DECLS

#define IDEMIP_TREE_HASH_MAX 32u ///< the octets of the longest output

/** @brief Octets of the working set of a hash. It must start on IDEMIP_ALIGN, because it has words. */
#define IDEMIP_TREE_HASH_WORK_BYTES IDEMIP_SHA256_STREAM_BYTES
EMBED_STATIC_ASSERT(IDEMIP_SHA3_WORK_BYTES <= IDEMIP_TREE_HASH_WORK_BYTES,
                    "IDEMIP_TREE_HASH_WORK_BYTES must hold the working set of each function");
EMBED_STATIC_ASSERT(IDEMIP_TREE_HASH_WORK_BYTES % 8u == 0u, "what follows a hash must start on 8 octets");

/** @brief One of the functions. */
typedef struct
{
    embed_bool shake; ///< EMBED_TRUE for SHAKE256, EMBED_FALSE for SHA-256
    embed_u8 len;     ///< n: the octets of its output
} TreeHash;

/** @brief Start a hash. */
EMBED_INLINE void idemip_tree_hash_begin(embed_u8 *work, const TreeHash *hash)
{
    if (hash->shake)
    {
        (void)sha3.begin(work, IDEMIP_SHAKE256_RATE, IDEMIP_SHAKE_DOMAIN);
        return;
    }
    sha256.begin(work);
}

/** @brief Add @p len octets to a hash. */
EMBED_INLINE void idemip_tree_hash_take(embed_u8 *work, const TreeHash *hash, const embed_u8 *msg, embed_word len)
{
    if (hash->shake)
    {
        (void)sha3.take(work, msg, len);
        return;
    }
    sha256.take(work, msg, len);
}

/** @brief End a hash, and write its output at @p out. NIST SP 800-208 sec 2.3 has the four functions. */
EMBED_INLINE void idemip_tree_hash_end(embed_u8 *work, const TreeHash *hash, embed_u8 *out)
{
    if (hash->shake)
    {
        (void)sha3.close(work);
        (void)sha3.squeeze(work, out, hash->len);
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = sha256.finish(work), .size = hash->len);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_LMS || IDEMIP_ENABLE_XMSS

#endif // IDEMIP_CRYPTO_PQC_TREE_HASH_H
