// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file endian.h
 * @brief Wire integers, read and written through MMgr's magna_extremitas and parva_extremitas.
 *
 * Every protocol here puts its multi-byte fields in network byte order, and lands them wherever the
 * preceding fields end - RFC 826 puts a 32-bit protocol address at offset 14, RFC 791 puts one at
 * 12 inside a header that itself starts 14 bytes into the frame. Neither is aligned for its width.
 *
 * magna_extremitas reads and writes the most significant byte first, through proxim's loads and
 * stores, which take any address. These calls give each width its own type, so a call site states the
 * width once.
 *
 * A name with "le" is for a field with its low byte first, which parva_extremitas moves: the CRC of RFC 9868
 * sec 11.3 and the samples of FIPS 203 and FIPS 204.
 *
 * Each read is a call where the compiler does not fold it. A loop that runs many times thus reads eight octets in one
 * call and takes its fields out of them.
 */

#ifndef IDEMIP_ENDIAN_H
#define IDEMIP_ENDIAN_H

#include "src/idemip_config.h"

#include "endian/endian.h"

EMBED_BEGIN_DECLS

/**
 * @brief Reads a 16-bit field in network byte order.
 * @param p The first of the two bytes [BORROWS].
 * @return  The field.
 */
EMBED_INLINE uint16_t idemip_rd16(const uint8_t *p)
{
    // Explicit cast narrows the 64-bit read to the 16 bits MMGR_ENDIAN_16 reads
    return (uint16_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p, .width = MMGR_ENDIAN_16);
}

/**
 * @brief Reads a 32-bit field in network byte order.
 * @param p The first of the four bytes [BORROWS].
 * @return  The field.
 */
EMBED_INLINE uint32_t idemip_rd32(const uint8_t *p)
{
    // Explicit cast narrows the 64-bit read to the 32 bits MMGR_ENDIAN_32 reads
    return (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p, .width = MMGR_ENDIAN_32);
}

/**
 * @brief Reads a 64-bit field in network byte order.
 * @param p The first of the eight bytes [BORROWS].
 * @return  The field.
 */
EMBED_INLINE uint64_t idemip_rd64(const uint8_t *p)
{
    return EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p, .width = MMGR_ENDIAN_64);
}

/**
 * @brief Reads a 24-bit field in network byte order.
 * @param p The first of the three bytes [BORROWS].
 * @return  The field.
 */
EMBED_INLINE uint32_t idemip_rd24(const uint8_t *p)
{
    // Explicit cast narrows the 64-bit read to the 24 bits MMGR_ENDIAN_24 reads
    return (uint32_t)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p, .width = MMGR_ENDIAN_24);
}

/**
 * @brief Reads @p len bytes as one number in network byte order.
 * @param p   The first of the bytes [BORROWS].
 * @param len How many, 1 to 8.
 * @return    The number.
 */
EMBED_INLINE uint64_t idemip_rd_be(const uint8_t *p, size_t len)
{
    // Explicit cast names the width: MMgr's widths are the counts of the bytes.
    return EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = p, .width = (mmgr_endian_width)len);
}

/**
 * @brief Reads a 32-bit field with its low byte first.
 * @param p The first of the four bytes [BORROWS].
 * @return  The field.
 */
EMBED_INLINE uint32_t idemip_rd32_le(const uint8_t *p)
{
    // Explicit cast narrows the 64-bit read to the 32 bits MMGR_ENDIAN_32 reads
    return (uint32_t)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = p, .width = MMGR_ENDIAN_32);
}

/**
 * @brief Reads a 64-bit field with its low byte first.
 * @param p The first of the eight bytes [BORROWS].
 * @return  The field.
 */
EMBED_INLINE uint64_t idemip_rd64_le(const uint8_t *p)
{
    return EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = p, .width = MMGR_ENDIAN_64);
}

/**
 * @brief Writes a 24-bit field in network byte order.
 * @param p The first of the three bytes [BORROWS].
 * @param v The field, in the low 24 bits.
 */
EMBED_INLINE void idemip_wr24(uint8_t *p, uint32_t v)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p, .val = v, .width = MMGR_ENDIAN_24);
}

/**
 * @brief Writes a 32-bit field with its low byte first.
 * @param p The first of the four bytes [BORROWS].
 * @param v The field.
 */
EMBED_INLINE void idemip_wr32_le(uint8_t *p, uint32_t v)
{
    EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = p, .val = v, .width = MMGR_ENDIAN_32);
}

/**
 * @brief Writes a 16-bit field in network byte order.
 * @param p The first of the two bytes [BORROWS].
 * @param v The field.
 */
EMBED_INLINE void idemip_wr16(uint8_t *p, uint16_t v)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p, .val = v, .width = MMGR_ENDIAN_16);
}

/**
 * @brief Writes a 32-bit field in network byte order.
 * @param p The first of the four bytes [BORROWS].
 * @param v The field.
 */
EMBED_INLINE void idemip_wr32(uint8_t *p, uint32_t v)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p, .val = v, .width = MMGR_ENDIAN_32);
}

/**
 * @brief Writes a 64-bit field in network byte order.
 * @param p The first of the eight bytes [BORROWS].
 * @param v The field.
 */
EMBED_INLINE void idemip_wr64(uint8_t *p, uint64_t v)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = p, .val = v, .width = MMGR_ENDIAN_64);
}

EMBED_END_DECLS

#endif // IDEMIP_ENDIAN_H
