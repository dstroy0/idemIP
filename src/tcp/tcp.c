// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp.c
 * @brief The TCP header, RFC 9293 sec 3.1, read out of the caller's bytes and written into them.
 *
 * Every entry below takes one parameter, a pointer to TcpCtx. A header or option access is the
 * octets and, when it writes, what goes into them, so those are one context.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h" // the RFC 9293 field map, which this file is the first user of

#if IDEMIP_ENABLE_TCP

EMBED_BEGIN_DECLS

/** @brief One header or option access. */
typedef struct
{
    const embed_u8 *h;      /**< The header or option a read walks. */
    embed_u8 *w;            /**< The option region a build writes into. */
    IdemIpTcpOptWalk *walk; /**< The caller's walk position. */
    embed_word len;         /**< Octets the sum spans. */
    embed_u32 sum;          /**< A running checksum. */
    embed_u32 src;          /**< Source address, for the pseudo-header. */
    embed_u32 dst;          /**< Destination address, the same. */
    embed_u32 tsval;        /**< RFC 7323 TS Value a build writes. */
    embed_u32 tsecr;        /**< RFC 7323 TS Echo Reply a build writes. */
    embed_u16 seg_len;      /**< Segment length the pseudo-header carries. */
    embed_u16 mss;          /**< Maximum Segment Size a build writes. */
    embed_u8 shift;         /**< Window Scale shift.cnt a build writes. */
    embed_u8 index;         /**< Which SACK block a read asks for. */
} TcpCtx;

// --- reading a field -------------------------------------------------------

/** @brief Source Port. */
EMBED_INLINE embed_u16 tcp_src_port(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_SRC_PORT,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Destination Port. */
EMBED_INLINE embed_u16 tcp_dst_port(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_DST_PORT,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Sequence Number. */
EMBED_INLINE embed_u32 tcp_seq(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_SEQ,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Acknowledgment Number; significant only when ACK is set. */
EMBED_INLINE embed_u32 tcp_ack(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_ACK,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Data Offset, in 32-bit words. */
EMBED_INLINE embed_u8 tcp_doff(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u8)(((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_OFFS_FLAGS,
                                             .width = MMGR_ENDIAN_16) >>
                       IDEMIP_TCP_DOFF_SHIFT) &
                      IDEMIP_TCP_DOFF_MASK);
}

/** @brief The eight control bits, as the low octet of the offset/flags word. */
EMBED_INLINE embed_u8 tcp_flags(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u8)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_OFFS_FLAGS,
                                            .width = MMGR_ENDIAN_16) &
                      0xFFu);
}

/** @brief Window: octets this sender is willing to accept. */
EMBED_INLINE embed_u16 tcp_window(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_WINDOW,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Checksum as carried. */
EMBED_INLINE embed_u16 tcp_cksum_field(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_CKSUM,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Urgent Pointer; significant only when URG is set. */
EMBED_INLINE embed_u16 tcp_urgent(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OFF_URGENT,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Header octets, options included, from the Data Offset. */
EMBED_INLINE embed_word tcp_hdr_len(const TcpCtx *c)
{
    return IDEMIP_TCP_HDR_BYTES(tcp_doff(c));
}

/** @brief The options region, where the fixed fields end. */
EMBED_INLINE const embed_u8 *tcp_opts(const TcpCtx *c)
{
    return c->h + IDEMIP_TCP_OFF_OPTIONS;
}

/**
 * @brief Octets the Data Offset gives the options.
 *
 * RFC 9293 sec 3.1: "size(Options) == (DOffset-5)*32; present only when DOffset > 5", padding
 * included. A Data Offset below the five-word minimum names no options at all.
 */
EMBED_INLINE embed_word tcp_opts_len(const TcpCtx *c)
{
    embed_u8 doff = tcp_doff(c);
    if (doff <= IDEMIP_TCP_DOFF_MIN)
    {
        return 0u;
    }
    return (embed_word)(doff - IDEMIP_TCP_DOFF_MIN) << IDEMIP_TCP_WORD_SHIFT;
}

// --- the option walk -------------------------------------------------------

/** @brief Aim a walk at the options of the header. */
EMBED_INLINE void tcp_opt_walk(const TcpCtx *c)
{
    IdemIpTcpOptWalk *w = c->walk;
    w->opts = idemip_tcp_opts(c->h);
    w->end = idemip_tcp_opts_len(c->h);
    w->pos = 0u;
    w->opt = EMBED_NULL;
    w->kind = (embed_u8)IDEMIP_TCP_OPT_END;
    w->len = 0u;
    w->bad = EMBED_FALSE;
}

/**
 * @brief Step to the next option, reporting whether one was there.
 *
 * Kind 0 and kind 1 are one octet and carry no length. Kind 0 ends the list: RFC 9293 sec 3.2
 * "This option code indicates the end of the option list", and sec 3.1 MUST-69 makes the rest of
 * the region padding, so the walk stops on it after reporting it. Every other kind is stepped by
 * its own length octet, which is what lets an unimplemented option be ignored per MUST-6. The walk
 * reads single octets, so an option can start at any octet of a word (MUST-64).
 *
 * A length below two, or one reaching past the options, is the illegal length of MUST-7: the walk
 * sets bad and ends rather than reading outside the region.
 */
EMBED_INLINE embed_bool tcp_opt_next(const TcpCtx *c)
{
    IdemIpTcpOptWalk *w = c->walk;
    w->opt = EMBED_NULL;
    w->len = 0u;
    if (w->pos >= w->end)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *o = w->opts + w->pos;
    embed_u8 kind = o[IDEMIP_TCP_OPT_OFF_KIND];
    embed_word left = w->end - w->pos;
    embed_word len = 1u;
    if (kind != IDEMIP_TCP_OPT_END && kind != IDEMIP_TCP_OPT_NOP)
    {
        if (left < IDEMIP_TCP_OPT_LEN_MIN)
        {
            w->bad = EMBED_TRUE;
            w->pos = w->end;
            return EMBED_FALSE;
        }
        len = (embed_word)o[IDEMIP_TCP_OPT_OFF_LEN];
        if (len < IDEMIP_TCP_OPT_LEN_MIN || len > left)
        {
            w->bad = EMBED_TRUE;
            w->pos = w->end;
            return EMBED_FALSE;
        }
    }
    w->opt = o;
    w->kind = kind;
    w->len = (embed_u8)len;
    w->pos = (kind == IDEMIP_TCP_OPT_END) ? w->end : (w->pos + len);
    return EMBED_TRUE;
}

// --- reading option data ---------------------------------------------------

/** @brief Maximum Segment Size, the 2-byte value of kind 2 (RFC 9293 sec 3.2). */
EMBED_INLINE embed_u16 tcp_opt_mss(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OPT_OFF_DATA,
                                 .width = MMGR_ENDIAN_16);
}

/**
 * @brief shift.cnt of kind 3, clamped to fourteen.
 *
 * RFC 7323 sec 2.3: "If a Window Scale option is received with a shift.cnt value larger than 14,
 * the TCP SHOULD log the error but MUST use 14 instead of the specified value."
 */
EMBED_INLINE embed_u8 tcp_opt_ws(const TcpCtx *c)
{
    embed_u8 shift = c->h[IDEMIP_TCP_OPT_OFF_WS_SHIFT];
    return (shift > IDEMIP_TCP_WS_MAX) ? (embed_u8)IDEMIP_TCP_WS_MAX : shift;
}

/** @brief TSval, the first four-byte field of kind 8 (RFC 7323 sec 3.2). */
EMBED_INLINE embed_u32 tcp_opt_tsval(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OPT_OFF_TSVAL,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief TSecr, the second; valid only when the header's ACK bit is set (RFC 7323 sec 3.2). */
EMBED_INLINE embed_u32 tcp_opt_tsecr(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_TCP_OPT_OFF_TSECR,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Blocks kind 5 carries: its length less the two header octets, in eights. */
EMBED_INLINE embed_u8 tcp_opt_sack_blocks(const TcpCtx *c)
{
    embed_u8 len = c->h[IDEMIP_TCP_OPT_OFF_LEN];
    if (len < IDEMIP_TCP_OPT_LEN_MIN)
    {
        return 0u;
    }
    return (embed_u8)((embed_word)(len - IDEMIP_TCP_OPT_LEN_MIN) >> IDEMIP_TCP_SACK_BLOCK_SHIFT);
}

/** @brief Left Edge of the named block: "the first sequence number of this block" (RFC 2018 sec 3). */
EMBED_INLINE embed_u32 tcp_opt_sack_left(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                 .src = c->h + IDEMIP_TCP_OPT_OFF_DATA +
                                        ((embed_word)c->index << IDEMIP_TCP_SACK_BLOCK_SHIFT),
                                 .width = MMGR_ENDIAN_32);
}

/**
 * @brief Right Edge of the named block: "the sequence number immediately following the last sequence
 * number of this block" (RFC 2018 sec 3).
 */
EMBED_INLINE embed_u32 tcp_opt_sack_right(const TcpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                 .src = c->h + IDEMIP_TCP_OPT_OFF_DATA +
                                        ((embed_word)c->index << IDEMIP_TCP_SACK_BLOCK_SHIFT) + 4u,
                                 .width = MMGR_ENDIAN_32);
}

// --- writing an option -----------------------------------------------------

/** @brief End of Option List, one octet of kind 0 (RFC 9293 sec 3.2). */
EMBED_INLINE embed_word tcp_put_end(const TcpCtx *c)
{
    c->w[IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_END;
    return 1u;
}

/**
 * @brief No-Operation, one octet of kind 1.
 *
 * RFC 9293 sec 3.2: "This option code can be used between options, for example, to align the
 * beginning of a subsequent option on a word boundary."
 */
EMBED_INLINE embed_word tcp_put_nop(const TcpCtx *c)
{
    c->w[IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_NOP;
    return 1u;
}

/**
 * @brief Maximum Segment Size: kind 2, length 4, and the value.
 *
 * RFC 9293 sec 3.2 MUST-65: it "may be sent in the initial connection request (i.e., in segments
 * with the SYN control bit set) and MUST NOT be sent in other segments".
 */
EMBED_INLINE embed_word tcp_put_mss(const TcpCtx *c)
{
    c->w[IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_MSS;
    c->w[IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_OPT_MSS_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_TCP_OPT_OFF_DATA, .val = c->mss,
               .width = MMGR_ENDIAN_16);
    return IDEMIP_TCP_OPT_MSS_LEN;
}

/**
 * @brief Window Scale: kind 3, length 3, and the shift clamped to fourteen.
 *
 * RFC 7323 sec 2.2: "The three-byte Window Scale option MAY be sent in a <SYN> segment", and the
 * shift count "MUST be limited to 14" (sec 2.3).
 */
EMBED_INLINE embed_word tcp_put_ws(const TcpCtx *c)
{
    c->w[IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_WS;
    c->w[IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_OPT_WS_LEN;
    c->w[IDEMIP_TCP_OPT_OFF_WS_SHIFT] = (c->shift > IDEMIP_TCP_WS_MAX) ? (embed_u8)IDEMIP_TCP_WS_MAX : c->shift;
    return IDEMIP_TCP_OPT_WS_LEN;
}

/**
 * @brief Timestamps: kind 8, length 10, TSval then TSecr.
 *
 * RFC 7323 sec 3.2: "If the ACK bit is not set in the outgoing TCP header, the sender of that
 * segment SHOULD set the TSecr field to zero."
 */
EMBED_INLINE embed_word tcp_put_ts(const TcpCtx *c)
{
    c->w[IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_TS;
    c->w[IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_OPT_TS_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_TCP_OPT_OFF_TSVAL, .val = c->tsval,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_TCP_OPT_OFF_TSECR, .val = c->tsecr,
               .width = MMGR_ENDIAN_32);
    return IDEMIP_TCP_OPT_TS_LEN;
}

/**
 * @brief SACK-Permitted: kind 4, length 2, no data.
 *
 * RFC 2018 sec 2: "This two-byte option may be sent in a SYN by a TCP that has been extended to
 * receive (and presumably process) the SACK option once the connection has opened. It MUST NOT be
 * sent on non-SYN segments."
 */
EMBED_INLINE embed_word tcp_put_sack_perm(const TcpCtx *c)
{
    c->w[IDEMIP_TCP_OPT_OFF_KIND] = (embed_u8)IDEMIP_TCP_OPT_SACK_PERM;
    c->w[IDEMIP_TCP_OPT_OFF_LEN] = (embed_u8)IDEMIP_TCP_OPT_SACK_PERM_LEN;
    return IDEMIP_TCP_OPT_SACK_PERM_LEN;
}

// --- the checksum ----------------------------------------------------------

/**
 * @brief Accumulate the pseudo-header the checksum covers.
 *
 * The same shape as UDP's: the two addresses, a zero octet, the protocol, and the length of the
 * TCP segment - header and data, which is not a field of the header and so is passed in.
 */
EMBED_INLINE embed_u32 tcp_pseudo_accum(const TcpCtx *c)
{
    embed_u32 sum = c->sum;
    sum += (c->src >> 16) & 0xFFFFu;
    sum += c->src & 0xFFFFu;
    sum += (c->dst >> 16) & 0xFFFFu;
    sum += c->dst & 0xFFFFu;
    sum += (embed_u32)IDEMIP_TCP_PROTO; // the zero octet leaves the protocol as the low half
    sum += (embed_u32)c->seg_len;
    return sum;
}

/**
 * @brief The checksum to write, over the pseudo-header and the segment.
 *
 * The caller zeroes the checksum field first. Unlike UDP there is no "no checksum" encoding: a
 * result of zero is written as zero.
 */
EMBED_INLINE embed_u16 tcp_cksum_compute(const TcpCtx *c)
{
    embed_u32 sum = idemip_tcp_pseudo_accum(0u, c->src, c->dst, (embed_u16)c->len);
    return idemip_cksum_final(idemip_cksum_accum(sum, c->h, c->len));
}

/* The namespaces are tables of function pointers with the caller's argument lists in their types,
   so these are what they point at. Each builds the context and hands it to the body above. */

embed_u16 idemip_tcp_src_port(const embed_u8 *h)
{
    return EMBED_CALL(tcp_src_port, TcpCtx, .h = h);
}

embed_u16 idemip_tcp_dst_port(const embed_u8 *h)
{
    return EMBED_CALL(tcp_dst_port, TcpCtx, .h = h);
}

embed_u32 idemip_tcp_seq(const embed_u8 *h)
{
    return EMBED_CALL(tcp_seq, TcpCtx, .h = h);
}

embed_u32 idemip_tcp_ack(const embed_u8 *h)
{
    return EMBED_CALL(tcp_ack, TcpCtx, .h = h);
}

embed_u8 idemip_tcp_doff(const embed_u8 *h)
{
    return EMBED_CALL(tcp_doff, TcpCtx, .h = h);
}

embed_u8 idemip_tcp_flags(const embed_u8 *h)
{
    return EMBED_CALL(tcp_flags, TcpCtx, .h = h);
}

embed_u16 idemip_tcp_window(const embed_u8 *h)
{
    return EMBED_CALL(tcp_window, TcpCtx, .h = h);
}

embed_u16 idemip_tcp_cksum(const embed_u8 *h)
{
    return EMBED_CALL(tcp_cksum_field, TcpCtx, .h = h);
}

embed_u16 idemip_tcp_urgent(const embed_u8 *h)
{
    return EMBED_CALL(tcp_urgent, TcpCtx, .h = h);
}

embed_word idemip_tcp_hdr_len(const embed_u8 *h)
{
    return EMBED_CALL(tcp_hdr_len, TcpCtx, .h = h);
}

const embed_u8 *idemip_tcp_opts(const embed_u8 *h)
{
    return EMBED_CALL(tcp_opts, TcpCtx, .h = h);
}

embed_word idemip_tcp_opts_len(const embed_u8 *h)
{
    return EMBED_CALL(tcp_opts_len, TcpCtx, .h = h);
}

void idemip_tcp_opt_walk(IdemIpTcpOptWalk *w, const embed_u8 *h)
{
    EMBED_CALL(tcp_opt_walk, TcpCtx, .walk = w, .h = h);
}

embed_bool idemip_tcp_opt_next(IdemIpTcpOptWalk *w)
{
    return EMBED_CALL(tcp_opt_next, TcpCtx, .walk = w);
}

embed_u16 idemip_tcp_opt_mss(const embed_u8 *o)
{
    return EMBED_CALL(tcp_opt_mss, TcpCtx, .h = o);
}

embed_u8 idemip_tcp_opt_ws(const embed_u8 *o)
{
    return EMBED_CALL(tcp_opt_ws, TcpCtx, .h = o);
}

// The Window Scale shift for a receive window, RFC 7323 sec 2.3's R: the least one with which the 16-bit field of the
// header holds the window. Sec 2.3 limits it to 14, and a larger window is then offered in part.
//
// RFC 7323 sec 2.3: "the shift count MUST be limited to 14 (which allows windows of 2^30 = 1 GiB)."
embed_u8 idemip_tcp_wnd_shift(embed_u32 wnd)
{
    embed_u8 shift = 0u;
    while (shift < (embed_u8)IDEMIP_TCP_WS_MAX && (wnd >> shift) > 0xFFFFu)
    {
        shift++;
    }
    return shift;
}

embed_u32 idemip_tcp_opt_tsval(const embed_u8 *o)
{
    return EMBED_CALL(tcp_opt_tsval, TcpCtx, .h = o);
}

embed_u32 idemip_tcp_opt_tsecr(const embed_u8 *o)
{
    return EMBED_CALL(tcp_opt_tsecr, TcpCtx, .h = o);
}

embed_u8 idemip_tcp_opt_sack_blocks(const embed_u8 *o)
{
    return EMBED_CALL(tcp_opt_sack_blocks, TcpCtx, .h = o);
}

embed_u32 idemip_tcp_opt_sack_left(const embed_u8 *o, embed_u8 i)
{
    return EMBED_CALL(tcp_opt_sack_left, TcpCtx, .h = o, .index = i);
}

embed_u32 idemip_tcp_opt_sack_right(const embed_u8 *o, embed_u8 i)
{
    return EMBED_CALL(tcp_opt_sack_right, TcpCtx, .h = o, .index = i);
}

embed_word idemip_tcp_opt_put_end(embed_u8 *o)
{
    return EMBED_CALL(tcp_put_end, TcpCtx, .w = o);
}

embed_word idemip_tcp_opt_put_nop(embed_u8 *o)
{
    return EMBED_CALL(tcp_put_nop, TcpCtx, .w = o);
}

embed_word idemip_tcp_opt_put_mss(embed_u8 *o, embed_u16 mss)
{
    return EMBED_CALL(tcp_put_mss, TcpCtx, .w = o, .mss = mss);
}

embed_word idemip_tcp_opt_put_ws(embed_u8 *o, embed_u8 shift)
{
    return EMBED_CALL(tcp_put_ws, TcpCtx, .w = o, .shift = shift);
}

embed_word idemip_tcp_opt_put_ts(embed_u8 *o, embed_u32 tsval, embed_u32 tsecr)
{
    return EMBED_CALL(tcp_put_ts, TcpCtx, .w = o, .tsval = tsval, .tsecr = tsecr);
}

embed_word idemip_tcp_opt_put_sack_perm(embed_u8 *o)
{
    return EMBED_CALL(tcp_put_sack_perm, TcpCtx, .w = o);
}

embed_u32 idemip_tcp_pseudo_accum(embed_u32 sum, embed_u32 src, embed_u32 dst, embed_u16 seg_len)
{
    return EMBED_CALL(tcp_pseudo_accum, TcpCtx, .sum = sum, .src = src, .dst = dst, .seg_len = seg_len);
}

embed_u16 idemip_tcp_cksum_compute(const embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst)
{
    return EMBED_CALL(tcp_cksum_compute, TcpCtx, .h = h, .len = len, .src = src, .dst = dst);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP
