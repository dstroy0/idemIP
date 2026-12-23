// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_cmac.h
 * @brief AES-128 (FIPS 197) as the CMAC of NIST SP 800-38B and RFC 4493, for a protocol whose RFC names it.
 *
 * RFC 5926 sec 3.1.1.2 and sec 3.2.2 give the TCP Authentication Option this MAC, for the keys and for the segments.
 *
 * No table and no branch depends on the key or on the message, so the time of a call shows neither. The cipher keeps
 * its state as eight planes of bits, and the S-box is a circuit of logic gates over them.
 *
 * The caller hands a working set of IDEMIP_AES_CMAC_WORK_BYTES. Begin takes the key, take adds octets of the message,
 * and finish closes it. The message can come in parts of any length.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_AES_CMAC_H
#define IDEMIP_AES_CMAC_H

#include "src/common.h"

EMBED_BEGIN_DECLS

/** @brief Octets of the key of AES-128, of its block, and of the MAC. */
#define IDEMIP_AES_CMAC_LEN 16u

/**
 * @brief Octets of the working set: the planes, the eleven round keys, the chain value, the block in progress, its
 *        count and a pad.
 *
 * The working set must start on IDEMIP_ALIGN, because the planes are words.
 */
#define IDEMIP_AES_CMAC_WORK_BYTES (32u + (11u * IDEMIP_AES_CMAC_LEN) + (2u * IDEMIP_AES_CMAC_LEN) + 8u)

/**
 * @brief Dispatch table. The assert below holds its layout.
 *
 * @var AesCmacNs::begin  start a MAC under @p key, IDEMIP_AES_CMAC_LEN octets
 * @var AesCmacNs::take   add @p len octets at @p msg to it
 * @var AesCmacNs::finish close it. The return is the MAC, IDEMIP_AES_CMAC_LEN octets, in @p work until the next begin
 * or wipe
 * @var AesCmacNs::wipe   zero the working set, so nothing of a key is left in it
 */
typedef struct
{
    void (*begin)(uint8_t *work, const uint8_t *key);
    void (*take)(uint8_t *work, const uint8_t *msg, size_t len);
    const uint8_t *(*finish)(uint8_t *work);
    void (*wipe)(uint8_t *work);
} AesCmacNs;
EMBED_TABLE_LAYOUT(AesCmacNs, begin, take, finish, wipe);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is the surface.
 *  @{ */
void idemip_aes_cmac_begin(uint8_t *work, const uint8_t *key);
void idemip_aes_cmac_take(uint8_t *work, const uint8_t *msg, size_t len);
const uint8_t *idemip_aes_cmac_finish(uint8_t *work);
void idemip_aes_cmac_wipe(uint8_t *work);
/** @} */

EMBED_TABLE_STORAGE AesCmacNs aes_cmac EMBED_UNUSED = {
    .begin = idemip_aes_cmac_begin,
    .take = idemip_aes_cmac_take,
    .finish = idemip_aes_cmac_finish,
    .wipe = idemip_aes_cmac_wipe,
};

EMBED_END_DECLS

#endif // IDEMIP_AES_CMAC_H
