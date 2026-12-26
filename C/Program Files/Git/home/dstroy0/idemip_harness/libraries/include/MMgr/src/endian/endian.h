/* MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file endian.h
 * @brief Endian reads and writes: the width enum, the argument type, the five entry points and the two
 *        order tables.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note parva_extremitas moves bytes little endian and magna_extremitas big endian, on each host. endian.c
 *       reads EMBED_BIG_ENDIAN to find which of the two is the host's own order, and reverses for the other.
 * @note The two tables share the table type and the rev entry. Their wr and rd differ, since one pair
 *       puts the low byte first and the other the high byte.
 */
#ifndef MMGR_ENDIAN_H
#define MMGR_ENDIAN_H

/** @addtogroup mod_endian
 *  @{ */

#include "mmgr.h"

EMBED_BEGIN_DECLS

/**
 * @brief Width of one endian read or write, counted in bytes.
 *
 * @note The enumerators are the byte counts themselves, and so endian.c tests their bits directly: 8 is one
 *       move, and 4, 2 and 1 each add a narrower one. A file field of any count from one to eight has a name.
 * @note One byte on every compiler, through EMBED_ENUM_BYTE.
 * @warning Nothing holds a value to these eight. A width with the 8 bit set moves eight bytes, and a
 *          width of 0 moves none.
 */
EMBED_ENUM_BYTE(mmgr_endian_width, MMGR_ENDIAN_8 = 1, /**< One byte. */
                MMGR_ENDIAN_16 = 2,                   /**< Two bytes. */
                MMGR_ENDIAN_24 = 3,                   /**< Three bytes. */
                MMGR_ENDIAN_32 = 4,                   /**< Four bytes. */
                MMGR_ENDIAN_40 = 5,                   /**< Five bytes. */
                MMGR_ENDIAN_48 = 6,                   /**< Six bytes. */
                MMGR_ENDIAN_56 = 7,                   /**< Seven bytes. */
                MMGR_ENDIAN_64 = 8                    /**< Eight bytes. */
);

/**
 * @brief Arguments for the endian calls, where each call reads only the members it needs.
 *
 * @note wr reads dst, val and width. rd reads src and width. rev reads val and width.
 * @note width is what bounds both pointers. The wr and rd entries touch that many bytes of the one they
 *       use, or eight when width has the 8 bit set. The rev entry reads neither pointer.
 * @warning Neither pointer has a check. endian.c passes them straight to proximus_operor, which
 *          dereferences them with no test and no assertion.
 */
typedef struct
{
    uint8_t *const dst;            /**< Destination for wr [BORROWS]. */
    const uint8_t *const src;      /**< Source for rd [BORROWS]. */
    const uint64_t val;            /**< Value for wr, or the value rev reverses. */
    const mmgr_endian_width width; /**< Bytes the call moves. */
} EndianCfg;

/**
 * @brief Type of an endian dispatch table.
 *
 * @note EMBED_TABLE_LAYOUT asserts the three members sit at consecutive EMBED_FUNCTION_POINTER_BYTES offsets, with
 * nothing else.
 * @note Two instances share this type, one per byte order. Which one a call goes through is what sets
 *       the order, and no member takes it as an argument.
 * @note wr passes back args->width as it came. The other two return the value they produced.
 */
typedef struct
{
    size_t (*wr)(const EndianCfg *args);    /**< Writes width bytes of val to dst in the table's order. */
    uint64_t (*rd)(const EndianCfg *args);  /**< Reads width bytes from src in the table's order. */
    uint64_t (*rev)(const EndianCfg *args); /**< Reverses val at width bytes. */
} EndianNs;
EMBED_TABLE_LAYOUT(EndianNs, wr, rd, rev);

/**
 * @brief Writes args->width bytes of args->val to args->dst, the low byte first.
 *
 * @param[in,out] args Destination, value and width [BORROWS].
 * @return             args->width.
 * @note A plain store on a little endian host. A big endian host reverses the value first.
 * @warning args->dst must be writable for args->width bytes. Nothing checks it. endian.c passes it to
 *          proxim.put16, put32 or put64, each of which stores through it with no test.
 * @warning args->width must be 1 through 8. A width with the 8 bit set writes eight bytes, and a width of 0
 *          writes nothing.
 */
EMBED_HOST_DEVICE size_t mmgr_wr_le(const EndianCfg *args);

/**
 * @brief Reads args->width bytes from args->src, the low byte first.
 *
 * @param[in] args Source and width [BORROWS].
 * @return         The value read, in the low args->width bytes.
 * @note A plain load on a little endian host. A big endian host reverses what it loaded.
 * @warning args->src must be readable for args->width bytes. Nothing checks it. endian.c passes it to
 *          proxim.load16, load32 or load64, each of which reads through it with no test.
 * @warning args->width must be 1 through 8. A width with the 8 bit set reads eight bytes, and a width of 0
 *          reads nothing and answers 0.
 */
EMBED_HOST_DEVICE uint64_t mmgr_rd_le(const EndianCfg *args);

/**
 * @brief Writes args->width bytes of args->val to args->dst, the high byte first.
 *
 * @param[in,out] args Destination, value and width [BORROWS].
 * @return             args->width.
 * @note A little endian host reverses the value first. A plain store on a big endian host.
 * @warning args->dst must be writable for args->width bytes. Nothing checks it. endian.c passes it to
 *          proxim.put16, put32 or put64, each of which stores through it with no test.
 * @warning args->width must be 1 through 8. A width with the 8 bit set writes eight bytes, and a width of 0
 *          writes nothing.
 */
EMBED_HOST_DEVICE size_t mmgr_wr_be(const EndianCfg *args);

/**
 * @brief Reads args->width bytes from args->src, the high byte first.
 *
 * @param[in] args Source and width [BORROWS].
 * @return         The value read, right-aligned into the low args->width bytes.
 * @note A little endian host reverses what it loaded. A plain load on a big endian host.
 * @warning args->src must be readable for args->width bytes. Nothing checks it. endian.c passes it to
 *          proxim.load16, load32 or load64, each of which reads through it with no test.
 * @warning args->width must be 1 through 8. A width with the 8 bit set reads eight bytes, and a width of 0
 *          reads nothing and answers 0.
 */
EMBED_HOST_DEVICE uint64_t mmgr_rd_be(const EndianCfg *args);

/**
 * @brief Reverses the byte order of args->val at args->width bytes.
 *
 * @param[in] args Value and width [BORROWS].
 * @return         The reversed value, right-aligned into the low args->width bytes.
 * @note Reads args->val and args->width, alone, and so it touches no buffer and dst and src take
 *       no part.
 * @note Both tables point rev at this one function, which reverses whatever it receives with no
 *       reference to either order.
 * @warning args->width must be 1 through 8. 8 minus it wraps as unsigned
 *          arithmetic does. A width above eight wraps into a very large shift count, and a width of 0
 *          shifts a 64-bit value by 64, which has no definition.
 */
EMBED_HOST_DEVICE uint64_t mmgr_endian_rev(const EndianCfg *args);

/**
 * @brief Dispatch table instance named parva_extremitas, the little endian order.
 *
 * @note wr and rd put the low byte first on each host. They move bytes as they lie on a little endian
 *       host, and reverse on a big endian one.
 * @note rev is the same function both tables use.
 */
EMBED_TABLE_STORAGE EndianNs parva_extremitas EMBED_UNUSED = {
    .wr = mmgr_wr_le,
    .rd = mmgr_rd_le,
    .rev = mmgr_endian_rev,
};

/**
 * @brief Dispatch table instance named magna_extremitas, the big endian order.
 *
 * @note wr and rd put the high byte first on each host. They reverse on a little endian host, and move
 *       bytes as they lie on a big endian one.
 * @note rev is the same function as in parva_extremitas.
 */
EMBED_TABLE_STORAGE EndianNs magna_extremitas EMBED_UNUSED = {
    .wr = mmgr_wr_be,
    .rd = mmgr_rd_be,
    .rev = mmgr_endian_rev,
};

EMBED_END_DECLS

/** @} */

#endif
