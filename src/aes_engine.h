// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file aes_engine.h
 * @brief The table of an AES accelerator, which the program defines where IDEMIP_AES_ENGINE is 1.
 *
 * An accelerator does one step: it encrypts blocks, each one for itself. The modes of operation stay in their modules.
 * Thus the accelerator and the software cipher give the same result.
 *
 * Where IDEMIP_AES_ENGINE is 0, the software cipher does that step and this file declares nothing. Where it is 1, the
 * library has no software cipher, and the link fails in a program that does not define the table.
 */

#ifndef IDEMIP_AES_ENGINE_H
#define IDEMIP_AES_ENGINE_H

#include "src/common.h"

#if IDEMIP_AES_ENGINE

EMBED_BEGIN_DECLS

/**
 * @brief The cipher of FIPS 197 sec 5.1, by the accelerator.
 *
 * @var AesEngine::encrypt encrypt @p blocks blocks of 16 octets at @p in under the key of @p key_len octets, 16 or 32,
 *                         and write them at @p out. The two can be the same address. Each address can have any
 *                         alignment.
 */
typedef struct
{
    void (*encrypt)(const embed_u8 *key, embed_word key_len, const embed_u8 *in, embed_u8 *out, embed_word blocks);
} AesEngine;
EMBED_TABLE_LAYOUT(AesEngine, encrypt);

/** @brief The accelerator of the program. The program defines this table, and its entry is a function. */
extern const AesEngine idemip_aes_engine;

EMBED_END_DECLS

#endif // IDEMIP_AES_ENGINE

#endif // IDEMIP_AES_ENGINE_H
