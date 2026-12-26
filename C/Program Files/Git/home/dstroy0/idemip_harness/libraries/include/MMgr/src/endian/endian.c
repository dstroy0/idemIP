/* MMgr - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
 * SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception OR LicenseRef-Commercial OR LicenseRef-Educational
 *
 * Every use falls under AGPL-3.0-or-later unless you hold explicit permission, which is either a
 * negotiated commercial licensing contract or an educator's license issued to you personally.
 */
/**
 * @file endian.c
 * @brief Reads and writes of one to eight bytes, little endian and big endian whatever the host.
 * @author dstroy0 (Douglas Quigg) <dquigg123@gmail.com>
 * @date 2026-08-29
 *
 * @note Each width moves in the widest loads or stores its bits allow, through proximus_operor, which moves each
 *       piece in the host's own order. A piece of the other order reverses at its own width, at the load or store
 *       that moves it, and the pieces join in the order the entry names. EMBED_BIG_ENDIAN tells which pieces
 *       reverse, and so the le entries are little endian on each host and the be entries big endian.
 * @note One reversal serves both orders: endian_rev reverses whatever it receives and carries no order of its
 *       own.
 */
#include "endian/endian.h"
#include "proximus_operor/proximus_operor.h"

/**
 * @brief Arguments for the endian backends.
 *
 * @note Mirrors EndianCfg with the top-level const dropped from every member, and one member more: the order,
 *       which each entry names and which every backend below it reads. The src member retains the const on what it
 *       points at, and so nothing here writes through it.
 * @note Every backend takes this one type through EMBED_CALL, and so the pointers and the width keep one meaning
 *       from the entry down to each load and store, and a constant width reaches each of them.
 * @note The wr backends read dst, val, width and high_first. The rd backends read src, width and high_first.
 *       endian_rev reads val and width. EMBED_CALL zeroes the members a call does not receive.
 */
typedef struct
{
    uint8_t *dst;            /**< Destination for the write calls [BORROWS]. */
    const uint8_t *src;      /**< Source for the read calls [BORROWS]. */
    uint64_t val;            /**< Value to write, or the value to reverse. */
    mmgr_endian_width width; /**< Bytes the call moves, 1 through 8. A width with the 8 bit set moves eight. */
    unsigned int high_first; /**< 1 for the high byte first, 0 for the low byte first. */
} EndianCtx;

/**
 * @brief Reverses the byte order of args->val and returns the low args->width bytes.
 *
 * @param[in] args Value and width [BORROWS].
 * @return         The reversed value, right-aligned into the low args->width bytes.
 * @note A width of two or four reverses in a 32-bit word: two bytes in one swap, four bytes at eight bits and then at
 *       sixteen. gcc vectorizes the loads of a block of words, and a reversal through 64 bits there leaves the halves
 *       swapped and taken back in every lane.
 * @note Each other width swaps at eight, then sixteen, then thirty-two bits, and so the whole 64-bit value reverses
 *       first. The final shift drops the 8 - width bytes the reversal moved above the result, which is a shift
 *       of 8 * (8 - width) bits.
 * @warning The expression 8u - args->width wraps as unsigned arithmetic does. An args->width above 8 wraps into a very
 * large shift count, and a width of 0 shifts a 64-bit value by 64, which has no definition.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t endian_rev(const EndianCtx *args)
{
    // A piece of two or four bytes reverses in a word of its own width. A vectorizer then has no 64-bit half to swap
    // and take back
    if (args->width == MMGR_ENDIAN_16)
    {
        const uint32_t half = (uint32_t)(args->val & 0xFFFFULL);
        return (uint64_t)(((half & 0x00FFU) << 8) | (half >> 8));
    }
    if (args->width == MMGR_ENDIAN_32)
    {
        uint32_t word = (uint32_t)(args->val & 0xFFFFFFFFULL);
        word = ((word & 0x00FF00FFU) << 8) | ((word >> 8) & 0x00FF00FFU);
        return (uint64_t)((word << 16) | (word >> 16));
    }
    uint64_t reversed = args->val;

    // Suffixed constants retain each mask at uint64_t, as the swapped value
    reversed = ((reversed & 0x00FF00FF00FF00FFULL) << 8) | ((reversed >> 8) & 0x00FF00FF00FF00FFULL);
    reversed = ((reversed & 0x0000FFFF0000FFFFULL) << 16) | ((reversed >> 16) & 0x0000FFFF0000FFFFULL);
    reversed = (reversed << 32) | (reversed >> 32);
    return reversed >> (8u * (8u - args->width));
}

/**
 * @brief A piece that one load or store of proximus_operor moves, put in the order args->high_first names.
 *
 * @param[in] args The piece in val, in the host's own order, its bytes in width, and the order [BORROWS].
 * @return         The piece as it is, where the host's order is the one asked for, or reversed at its own width.
 * @note Each piece reverses on its own, at the load or store that moves it, and so a compiler folds the two into
 *       one load or store of the other order.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t endian_piece(const EndianCtx *args)
{
    if ((args->high_first != 0u) == (EMBED_BIG_ENDIAN != 0))
    {
        return args->val;
    }
    return EMBED_CALL(endian_rev, EndianCtx, .val = args->val, .width = args->width);
}

/**
 * @brief One load of args->width bytes, 1, 2, 4 or 8, in the order args->high_first names.
 *
 * @param[in] args Source, width and order [BORROWS].
 * @return         The bytes, right-aligned into the low bytes of the result.
 * @note A width other than 1, 2 or 4 loads eight.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t endian_load(const EndianCtx *args)
{
    switch ((size_t)args->width)
    {
    case 1u:
        return (uint64_t)args->src[0];
    case 2u:
        return EMBED_CALL(endian_piece, EndianCtx,
                          .val = (uint64_t)EMBED_CALL(proxim.load16, ProximusCfg, .at = args->src),
                          .width = args->width, .high_first = args->high_first);
    case 4u:
        return EMBED_CALL(endian_piece, EndianCtx,
                          .val = (uint64_t)EMBED_CALL(proxim.load32, ProximusCfg, .at = args->src),
                          .width = args->width, .high_first = args->high_first);
    default:
        return EMBED_CALL(endian_piece, EndianCtx, .val = EMBED_CALL(proxim.load64, ProximusCfg, .at = args->src),
                          .width = MMGR_ENDIAN_64, .high_first = args->high_first);
    }
}

/**
 * @brief One store of args->width bytes of args->val, 1, 2, 4 or 8, in the order args->high_first names.
 *
 * @param[in,out] args Destination, value, width and order [BORROWS].
 * @note A width other than 1, 2 or 4 stores eight. A store keeps the low bytes of what it receives.
 */
EMBED_HOST_DEVICE EMBED_INLINE void endian_store(const EndianCtx *args)
{
    switch ((size_t)args->width)
    {
    case 1u:
        // Explicit cast narrows the value to the single low byte this store writes
        args->dst[0] = (uint8_t)args->val;
        break;
    case 2u:
        EMBED_CALL(proxim.put16, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(endian_piece, EndianCtx, .val = args->val & 0xFFFFULL, .width = args->width,
                                     .high_first = args->high_first));
        break;
    case 4u:
        EMBED_CALL(proxim.put32, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(endian_piece, EndianCtx, .val = args->val & 0xFFFFFFFFULL, .width = args->width,
                                     .high_first = args->high_first));
        break;
    default:
        EMBED_CALL(proxim.put64, ProximusCfg, .dst = args->dst,
                   .val = EMBED_CALL(endian_piece, EndianCtx, .val = args->val, .width = MMGR_ENDIAN_64,
                                     .high_first = args->high_first));
        break;
    }
}

/**
 * @brief Reads args->width bytes from args->src, in the order args->high_first names.
 *
 * @param[in] args Source, width and order [BORROWS].
 * @return         The value read, in the low args->width bytes of the result.
 * @note The bits of the width select the loads: 8 is one load, and 4, 2 and 1 each add a narrower one. Each
 *       piece comes in the order asked for, and the pieces join as one load of the whole width would answer.
 *       The body stays small whatever the width, and a constant width folds it to its loads.
 * @warning A width with the 8 bit set reads eight bytes. A width of 0 reads nothing and answers 0.
 * @warning args->src must be readable for args->width bytes. Nothing checks it here, and nothing checks it in
 *          proximus_operor either, where the load is a plain dereference.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t endian_gathered(const EndianCtx *args)
{
    if ((args->width & 8u) != 0u)
    {
        return EMBED_CALL(endian_load, EndianCtx, .src = args->src, .width = MMGR_ENDIAN_64,
                          .high_first = args->high_first);
    }

    // The cursor and the shift advance on lines of their own, apart from the join that reads them. High first,
    // each piece goes below what came before; low first, above it
    const uint8_t *at = args->src;
    uint64_t gathered = 0u;
    size_t shift = 0u;
    if ((args->width & 4u) != 0u)
    {
        gathered =
            EMBED_CALL(endian_load, EndianCtx, .src = at, .width = MMGR_ENDIAN_32, .high_first = args->high_first);
        at += 4;
        shift = 32u;
    }
    if ((args->width & 2u) != 0u)
    {
        const uint64_t piece =
            EMBED_CALL(endian_load, EndianCtx, .src = at, .width = MMGR_ENDIAN_16, .high_first = args->high_first);
        gathered = (args->high_first != 0u) ? ((gathered << 16) | piece) : (gathered | (piece << shift));
        at += 2;
        shift += 16u;
    }
    if ((args->width & 1u) != 0u)
    {
        const uint64_t piece = (uint64_t)at[0];
        gathered = (args->high_first != 0u) ? ((gathered << 8) | piece) : (gathered | (piece << shift));
    }
    return gathered;
}

/**
 * @brief Writes args->width bytes of args->val to args->dst, in the order args->high_first names.
 *
 * @param[in,out] args Destination, value, width and order [BORROWS].
 * @note The bits of the width select the stores as endian_gathered selects its loads: eight is one store,
 *       seven is three, and only an odd last byte is written alone. High first, each store takes the top of
 *       what is left; low first, the bottom.
 * @warning A width with the 8 bit set writes eight bytes. A width of 0 writes nothing.
 * @warning args->dst must be writable for args->width bytes. Nothing checks it here, and nothing checks it in
 *          proximus_operor either, where the store is a plain dereference.
 */
EMBED_HOST_DEVICE EMBED_INLINE void endian_scattered(const EndianCtx *args)
{
    if ((args->width & 8u) != 0u)
    {
        EMBED_CALL(endian_store, EndianCtx, .dst = args->dst, .val = args->val, .width = MMGR_ENDIAN_64,
                   .high_first = args->high_first);
        return;
    }

    // The bits not yet stored: high first counts down from the top of the width, low first shifts the stored
    // bytes away
    uint8_t *at = args->dst;
    size_t left = 8u * (size_t)args->width;
    uint64_t rest = args->val;
    if ((args->width & 4u) != 0u)
    {
        left -= 32u;
        EMBED_CALL(endian_store, EndianCtx, .dst = at, .val = (args->high_first != 0u) ? (args->val >> left) : rest,
                   .width = MMGR_ENDIAN_32, .high_first = args->high_first);
        at += 4;
        rest >>= 32;
    }
    if ((args->width & 2u) != 0u)
    {
        left -= 16u;
        EMBED_CALL(endian_store, EndianCtx, .dst = at, .val = (args->high_first != 0u) ? (args->val >> left) : rest,
                   .width = MMGR_ENDIAN_16, .high_first = args->high_first);
        at += 2;
        rest >>= 16;
    }
    if ((args->width & 1u) != 0u)
    {
        // Explicit cast narrows the value to the single byte this store writes
        at[0] = (uint8_t)((args->high_first != 0u) ? args->val : rest);
    }
}

/**
 * @brief Writes args->width bytes of args->val to args->dst, the low byte first.
 *
 * @param[in,out] args Destination, value and width [BORROWS].
 * @return             args->width.
 * @note Passes back args->width as it came, which is not what was written when the width is outside 1
 *       through 8.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t endian_wr_le(const EndianCtx *args)
{
    EMBED_CALL(endian_scattered, EndianCtx, .dst = args->dst, .val = args->val, .width = args->width, .high_first = 0u);
    return args->width;
}

/**
 * @brief Writes args->width bytes of args->val to args->dst, the high byte first.
 *
 * @param[in,out] args Destination, value and width [BORROWS].
 * @return             args->width.
 * @note Passes back args->width as it came, which is not what was written when the width is outside 1
 *       through 8.
 */
EMBED_HOST_DEVICE EMBED_INLINE size_t endian_wr_be(const EndianCtx *args)
{
    EMBED_CALL(endian_scattered, EndianCtx, .dst = args->dst, .val = args->val, .width = args->width, .high_first = 1u);
    return args->width;
}

/**
 * @brief Reads args->width bytes from args->src, the low byte first.
 *
 * @param[in] args Source and width [BORROWS].
 * @return         The value read, in the low args->width bytes, with the upper bytes zero.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t endian_rd_le(const EndianCtx *args)
{
    return EMBED_CALL(endian_gathered, EndianCtx, .src = args->src, .width = args->width, .high_first = 0u);
}

/**
 * @brief Reads args->width bytes from args->src, the high byte first.
 *
 * @param[in] args Source and width [BORROWS].
 * @return         The value read, right-aligned into the low args->width bytes, with the upper bytes zero.
 */
EMBED_HOST_DEVICE EMBED_INLINE uint64_t endian_rd_be(const EndianCtx *args)
{
    return EMBED_CALL(endian_gathered, EndianCtx, .src = args->src, .width = args->width, .high_first = 1u);
}

/**
 * @brief Binds the four order entries to EMBED_ENTRY.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] name_       Name after the mmgr_ and endian_ prefixes, which the two share.
 * @param[in] ...         Initializers for the EndianCtx literal, written from args.
 * @note The public prefix is mmgr_ on its own, and so these four have the names mmgr_wr_le and its kin instead
 *       of mmgr_endian_ anything. ENDIAN_REV_ENTRY carries the longer prefix for the one that needs it.
 */
#define ENDIAN_ENTRY(ReturnType_, name_, ...)                                                                          \
    EMBED_ENTRY(mmgr_, endian_, EndianCtx, EndianCfg, ReturnType_, name_, __VA_ARGS__)

/**
 * @brief Binds the reversal entry, which carries the longer public prefix.
 *
 * @param[in] ReturnType_ Return type of the entry point.
 * @param[in] name_       Name after the mmgr_endian_ and endian_ prefixes.
 * @param[in] ...         Initializers for the EndianCtx literal, written from args.
 * @note A second macro because this entry has the name mmgr_endian_rev while the four above have
 *       mmgr_wr_le and its kin. EMBED_ENTRY pastes one prefix onto one name, and so only the pair differs.
 */
#define ENDIAN_REV_ENTRY(ReturnType_, name_, ...)                                                                      \
    EMBED_ENTRY(mmgr_endian_, endian_, EndianCtx, EndianCfg, ReturnType_, name_, __VA_ARGS__)

/**
 * @brief The public surface, one line per entry point.
 *
 * @note endian.h describes each at its declaration.
 * @note args->width goes forward as it is. EndianCfg and EndianCtx both declare it mmgr_endian_width,
 *       and there is no conversion to make.
 * @note The four wr and rd lines pass args->dst or args->src through as they are [BORROWS]. EMBED_CALL
 *       builds its literal inside the emitted function, and so the literal lives for that call alone and the
 *       buffer has to outlive it. Nothing here copies the buffer or frees it.
 * @warning No line tests what it forwards. A null dst or src reaches a backend that dereferences it with
 *          no check and no assertion.
 */
ENDIAN_ENTRY(size_t, wr_le, .dst = args->dst, .val = args->val, .width = args->width)
ENDIAN_ENTRY(uint64_t, rd_le, .src = args->src, .width = args->width)
ENDIAN_ENTRY(size_t, wr_be, .dst = args->dst, .val = args->val, .width = args->width)
ENDIAN_ENTRY(uint64_t, rd_be, .src = args->src, .width = args->width)
ENDIAN_REV_ENTRY(uint64_t, rev, .val = args->val, .width = args->width)
