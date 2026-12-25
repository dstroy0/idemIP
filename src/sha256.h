// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file sha256.h
 * @brief FIPS 180-4 SHA-256, the PRF every keyed generator in the stack takes its output from.
 *
 * RFC 6528 sec 3 gives the TCP ISN "a cryptographic hash of the concatenation of the connection-id and
 * some secret data". RFC 7217 sec 5 names "SHA-1 [FIPS-SHS] and SHA-256" as "two possible options for
 * F()". RFC 6437 sec 6 asks a flow label hash to "include a step that makes the flow label value
 * significantly difficult to predict". One digest serves all three.
 *
 * The caller hands a working set of IDEMIP_SHA256_WORK_BYTES and the message. The digest goes into
 * the first eight words of the working set, and @ref Sha256Ns::word reads them. Nothing is held
 * between calls.
 *
 * A message in parts takes a working set of IDEMIP_SHA256_STREAM_BYTES. The begin entry starts a digest, the take
 * entry adds octets to it, and the finish entry gives the digest of the octets so far. The finish entry does not
 * change the running hash. Thus the caller can add more octets and call finish again. SHA-224 is the same stream
 * with the begin224 entry.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_SHA256_H
#define IDEMIP_SHA256_H

#include "src/common.h"
#include "src/endian.h"

EMBED_BEGIN_DECLS

/** @brief H(0) through H(7), the eight words of FIPS 180-4 sec 5.3.3 and of the digest. */
#define IDEMIP_SHA256_WORDS 8u

/** @brief The 512-bit block of FIPS 180-4 sec 5.1.1, in octets. */
#define IDEMIP_SHA256_BLOCK 64u

/**
 * @brief Octets of the working set: the eight hash words and the padded last block.
 *
 * The working set must start on IDEMIP_ALIGN, because the hash words are words.
 */
#define IDEMIP_SHA256_WORK_BYTES ((IDEMIP_SHA256_WORDS * 4u) + IDEMIP_SHA256_BLOCK)

/** @brief FIPS 180-4 sec 1, Figure 1: the 256-bit message digest of SHA-256, in octets. */
#define IDEMIP_SHA256_LEN 32u

/** @brief FIPS 180-4 sec 1, Figure 1: the 224-bit message digest of SHA-224, in octets. */
#define IDEMIP_SHA224_LEN 28u

/**
 * @brief Octets of the working set of a message in parts. It has the working set of the digest entry, the count
 *        of octets, the running hash words, those behind the outer key of an HMAC, and the block in progress.
 *
 * The working set must start on IDEMIP_ALIGN, because it has words.
 */
#define IDEMIP_SHA256_STREAM_BYTES (IDEMIP_SHA256_WORK_BYTES + 8u + (2u * IDEMIP_SHA256_LEN) + IDEMIP_SHA256_BLOCK)

/**
 * @brief Dispatch table. Addressed by offset, so the layout is asserted below.
 *
 * @var Sha256Ns::digest the digest of @p len octets at @p msg, into the words of @p work
 * @var Sha256Ns::word   word @p index of the digest the last digest left in @p work, H(index) of FIPS
 *                       180-4 sec 6.2.2. The digest is the eight words in order, big-endian.
 * @var Sha256Ns::wipe   zero the working set, so nothing of a key the message held is left in it
 * @var Sha256Ns::begin       start a SHA-256 digest in the IDEMIP_SHA256_STREAM_BYTES at @p work
 * @var Sha256Ns::begin224    start a SHA-224 digest there
 * @var Sha256Ns::take        add @p len octets at @p msg to the digest
 * @var Sha256Ns::finish      the digest of the octets so far, in the order of the wire. The return is
 *                            IDEMIP_SHA256_LEN octets in @p work, until the next call. For SHA-224 the digest is
 *                            the first IDEMIP_SHA224_LEN of them. The running hash stays as it is.
 * @var Sha256Ns::hmac_begin  start an RFC 2104 HMAC-SHA-256 under @p key, of any length. The take entry adds the text
 * @var Sha256Ns::hmac_finish the HMAC of the octets so far, with the return of finish
 * @var Sha256Ns::stream_wipe zero the IDEMIP_SHA256_STREAM_BYTES at @p work
 */
typedef struct
{
    void (*digest)(uint8_t *work, const uint8_t *msg, size_t len);
    uint32_t (*word)(const uint8_t *work, uint8_t index);
    void (*wipe)(uint8_t *work);
    void (*begin)(uint8_t *work);
    void (*begin224)(uint8_t *work);
    void (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    const uint8_t *(*finish)(uint8_t *work);
    void (*hmac_begin)(uint8_t *work, const uint8_t *key, size_t len);
    const uint8_t *(*hmac_finish)(uint8_t *work);
    void (*stream_wipe)(uint8_t *work);
} Sha256Ns;
EMBED_TABLE_LAYOUT(Sha256Ns, digest, word, wipe, begin, begin224, take, finish, hmac_begin, hmac_finish, stream_wipe);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is
 *         still the whole surface: call through it.
 *  @{ */
void idemip_sha256_digest(uint8_t *work, const uint8_t *msg, size_t len);
uint32_t idemip_sha256_word(const uint8_t *work, uint8_t index);
void idemip_sha256_wipe(uint8_t *work);
void idemip_sha256_begin(uint8_t *work);
void idemip_sha256_begin224(uint8_t *work);
void idemip_sha256_take(uint8_t *work, const uint8_t *msg, size_t len);
const uint8_t *idemip_sha256_finish(uint8_t *work);
void idemip_sha256_hmac_begin(uint8_t *work, const uint8_t *key, size_t len);
const uint8_t *idemip_sha256_hmac_finish(uint8_t *work);
void idemip_sha256_stream_wipe(uint8_t *work);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's, so a call through it resolves to the function it names.
 */
EMBED_TABLE_STORAGE Sha256Ns sha256 EMBED_UNUSED = {
    .digest = idemip_sha256_digest,
    .word = idemip_sha256_word,
    .wipe = idemip_sha256_wipe,
    .begin = idemip_sha256_begin,
    .begin224 = idemip_sha256_begin224,
    .take = idemip_sha256_take,
    .finish = idemip_sha256_finish,
    .hmac_begin = idemip_sha256_hmac_begin,
    .hmac_finish = idemip_sha256_hmac_finish,
    .stream_wipe = idemip_sha256_stream_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_SHA256_H
