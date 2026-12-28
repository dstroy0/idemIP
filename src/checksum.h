// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file checksum.h
 * @brief The internet checksum, RFC 1071.
 *
 * RFC 791 sec 3.1 states the field this computes: "the 16 bit one's complement of the one's
 * complement sum of all 16 bit words in the header". RFC 1071 is where the arithmetic that gets
 * there is set out. Every header here carries one: the IPv4 header over itself (RFC 791 sec 3.1),
 * ICMP over its message (RFC 792), and TCP and UDP over a pseudo-header and their payload.
 *
 * Reads the caller's bytes and returns a number. Holds nothing.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_CHECKSUM_H
#define IDEMIP_CHECKSUM_H

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/common.h"

EMBED_BEGIN_DECLS

/** @brief Dispatch table. Addressed by offset, so the layout is asserted below. */
typedef struct
{
    embed_u32 (*accum)(embed_u32 sum, const embed_u8 *p, embed_word len);
    embed_u16 (*final)(embed_u32 sum);
    embed_u16 (*cksum)(const embed_u8 *p, embed_word len);
    embed_bool (*valid)(const embed_u8 *p, embed_word len);
} ChecksumNs;
EMBED_TABLE_LAYOUT(ChecksumNs, accum, final, cksum, valid);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is
 *         still the whole surface: call through it.
 *  @{ */
embed_u32 idemip_cksum_accum(embed_u32 sum, const embed_u8 *p, embed_word len);
embed_u16 idemip_cksum_final(embed_u32 sum);
embed_u16 idemip_cksum(const embed_u8 *p, embed_word len);
embed_bool idemip_cksum_valid(const embed_u8 *p, embed_word len);
/** @} */

/**
 * @brief Module namespace.
 *
 * static const, like every other module's. gcc devirtualizes a call through one down to the
 * inlined body and cannot do that through an extern one, where the table is in another
 * translation unit and every call is a load and an indirect jump.
 */
EMBED_TABLE_STORAGE ChecksumNs cksum EMBED_UNUSED = {
    .accum = idemip_cksum_accum,
    .final = idemip_cksum_final,
    .cksum = idemip_cksum,
    .valid = idemip_cksum_valid,
};

EMBED_END_DECLS

#endif // IDEMIP_CHECKSUM_H
