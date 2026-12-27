// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp.h
 * @brief The TCP header, RFC 9293 sec 3.1.
 *
 * Read out of the caller's bytes; holds nothing. The field offsets, the control bits and the option
 * kinds are tcp_defines.h, which a .c includes when it genuinely needs the numbers. A caller that
 * wants a field asks for it here.
 *
 * The tables are the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_TCP_H
#define IDEMIP_TCP_H

#include "src/checksum.h"
#include "src/common.h"

#if IDEMIP_ENABLE_TCP

EMBED_BEGIN_DECLS

/**
 * @brief Where a walk stands in one segment's options.
 *
 * The walk holds its position in the caller's own object; it borrows the segment and copies no byte
 * of it.
 *
 * @var IdemIpTcpOptWalk::opts the options region
 * @var IdemIpTcpOptWalk::end  octets the Data Offset gives it
 * @var IdemIpTcpOptWalk::pos  octets stepped over
 * @var IdemIpTcpOptWalk::opt  the option this step landed on, null before the first and after the
 *                             last
 * @var IdemIpTcpOptWalk::kind that option's option-kind
 * @var IdemIpTcpOptWalk::len  octets it occupies, its kind and length octets included
 * @var IdemIpTcpOptWalk::bad  a length below two, or one running past the region, ended the walk
 */
typedef struct
{
    const embed_u8 *opts;
    embed_word end;
    embed_word pos;
    const embed_u8 *opt;
    embed_u8 kind;
    embed_u8 len;
    embed_bool bad;
} IdemIpTcpOptWalk;

/**
 * @brief Reading a field out of the header.
 *
 * Sequence and acknowledgment sit at 4 and 8 of a header that starts 20 bytes into an IPv4 datagram
 * that itself starts 14 into a frame, so 32-bit fields land on a two-byte boundary and every
 * multi-octet field is assembled from its bytes.
 */
typedef struct
{
    embed_u16 (*src_port)(const embed_u8 *h);
    embed_u16 (*dst_port)(const embed_u8 *h);
    embed_u32 (*seq)(const embed_u8 *h);
    embed_u32 (*ack)(const embed_u8 *h);
    embed_u8 (*doff)(const embed_u8 *h);
    embed_u8 (*flags)(const embed_u8 *h);
    embed_u16 (*window)(const embed_u8 *h);
    embed_u16 (*cksum)(const embed_u8 *h);
    embed_u16 (*urgent)(const embed_u8 *h);
    embed_word (*hdr_len)(const embed_u8 *h);
    const embed_u8 *(*opts)(const embed_u8 *h);
    embed_word (*opts_len)(const embed_u8 *h);
} TcpReadNs;
EMBED_TABLE_LAYOUT(TcpReadNs, src_port, dst_port, seq, ack, doff, flags, window, cksum, urgent, hdr_len, opts,
                   opts_len);

/**
 * @brief The option walk, RFC 9293 sec 3.1: "There are two cases for the format of an option".
 *
 * Case 1 is a single octet of option-kind, which MUST-68 confines to kinds 0 and 1. Case 2 is a
 * kind octet, a length octet counting both of them, and the data.
 */
typedef struct
{
    void (*start)(IdemIpTcpOptWalk *w, const embed_u8 *h);
    embed_bool (*next)(IdemIpTcpOptWalk *w);
} TcpWalkNs;
EMBED_TABLE_LAYOUT(TcpWalkNs, start, next);

/**
 * @brief Reading the option a walk landed on.
 *
 * An option begins on any octet boundary (RFC 9293 sec 3.1), so every multi-octet field is
 * assembled from its bytes.
 */
typedef struct
{
    embed_u16 (*mss)(const embed_u8 *o);
    embed_u8 (*ws)(const embed_u8 *o);
    embed_u32 (*tsval)(const embed_u8 *o);
    embed_u32 (*tsecr)(const embed_u8 *o);
    embed_u8 (*sack_blocks)(const embed_u8 *o);
    embed_u32 (*sack_left)(const embed_u8 *o, embed_u8 i);
    embed_u32 (*sack_right)(const embed_u8 *o, embed_u8 i);
} TcpOptNs;
EMBED_TABLE_LAYOUT(TcpOptNs, mss, ws, tsval, tsecr, sack_blocks, sack_left, sack_right);

/**
 * @brief Writing one option into the caller's bytes.
 *
 * Each returns the octets it wrote, so a list is built by advancing the pointer by each return. The
 * caller sizes the region and sets Data Offset.
 */
typedef struct
{
    embed_word (*end)(embed_u8 *o);
    embed_word (*nop)(embed_u8 *o);
    embed_word (*mss)(embed_u8 *o, embed_u16 mss);
    embed_word (*ws)(embed_u8 *o, embed_u8 shift);
    embed_word (*ts)(embed_u8 *o, embed_u32 tsval, embed_u32 tsecr);
    embed_word (*sack_perm)(embed_u8 *o);
} TcpOptPutNs;
EMBED_TABLE_LAYOUT(TcpOptPutNs, end, nop, mss, ws, ts, sack_perm);

/** @brief The checksum, over the pseudo-header and the segment. */
typedef struct
{
    embed_u32 (*pseudo_accum)(embed_u32 sum, embed_u32 src, embed_u32 dst, embed_u16 seg_len);
    embed_u16 (*compute)(const embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);
} TcpCksumNs;
EMBED_TABLE_LAYOUT(TcpCksumNs, pseudo_accum, compute);

/** @name The entries the tables point at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The tables are
 *         still the whole surface: call through them.
 *  @{ */
embed_u16 idemip_tcp_src_port(const embed_u8 *h);
embed_u16 idemip_tcp_dst_port(const embed_u8 *h);
embed_u32 idemip_tcp_seq(const embed_u8 *h);
embed_u32 idemip_tcp_ack(const embed_u8 *h);
embed_u8 idemip_tcp_doff(const embed_u8 *h);
embed_u8 idemip_tcp_flags(const embed_u8 *h);
embed_u16 idemip_tcp_window(const embed_u8 *h);
embed_u16 idemip_tcp_cksum(const embed_u8 *h);
embed_u16 idemip_tcp_urgent(const embed_u8 *h);
embed_word idemip_tcp_hdr_len(const embed_u8 *h);
const embed_u8 *idemip_tcp_opts(const embed_u8 *h);
embed_word idemip_tcp_opts_len(const embed_u8 *h);

void idemip_tcp_opt_walk(IdemIpTcpOptWalk *w, const embed_u8 *h);
embed_bool idemip_tcp_opt_next(IdemIpTcpOptWalk *w);

embed_u16 idemip_tcp_opt_mss(const embed_u8 *o);
embed_u8 idemip_tcp_opt_ws(const embed_u8 *o);
embed_u8 idemip_tcp_wnd_shift(embed_u32 wnd);
embed_u32 idemip_tcp_opt_tsval(const embed_u8 *o);
embed_u32 idemip_tcp_opt_tsecr(const embed_u8 *o);
embed_u8 idemip_tcp_opt_sack_blocks(const embed_u8 *o);
embed_u32 idemip_tcp_opt_sack_left(const embed_u8 *o, embed_u8 i);
embed_u32 idemip_tcp_opt_sack_right(const embed_u8 *o, embed_u8 i);

embed_word idemip_tcp_opt_put_end(embed_u8 *o);
embed_word idemip_tcp_opt_put_nop(embed_u8 *o);
embed_word idemip_tcp_opt_put_mss(embed_u8 *o, embed_u16 mss);
embed_word idemip_tcp_opt_put_ws(embed_u8 *o, embed_u8 shift);
embed_word idemip_tcp_opt_put_ts(embed_u8 *o, embed_u32 tsval, embed_u32 tsecr);
embed_word idemip_tcp_opt_put_sack_perm(embed_u8 *o);

embed_u32 idemip_tcp_pseudo_accum(embed_u32 sum, embed_u32 src, embed_u32 dst, embed_u16 seg_len);
embed_u16 idemip_tcp_cksum_compute(const embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);
/** @} */

/**
 * @brief The module namespaces.
 *
 * static const, like every other module's. gcc devirtualizes a call through one down to the
 * inlined body and cannot do that through an extern one, where the table is in another
 * translation unit and every call is a load and an indirect jump.
 */
EMBED_TABLE_STORAGE TcpReadNs tcp_read EMBED_UNUSED = {
    .src_port = idemip_tcp_src_port,
    .dst_port = idemip_tcp_dst_port,
    .seq = idemip_tcp_seq,
    .ack = idemip_tcp_ack,
    .doff = idemip_tcp_doff,
    .flags = idemip_tcp_flags,
    .window = idemip_tcp_window,
    .cksum = idemip_tcp_cksum,
    .urgent = idemip_tcp_urgent,
    .hdr_len = idemip_tcp_hdr_len,
    .opts = idemip_tcp_opts,
    .opts_len = idemip_tcp_opts_len,
};

EMBED_TABLE_STORAGE TcpWalkNs tcp_walk EMBED_UNUSED = {
    .start = idemip_tcp_opt_walk,
    .next = idemip_tcp_opt_next,
};

EMBED_TABLE_STORAGE TcpOptNs tcp_opt EMBED_UNUSED = {
    .mss = idemip_tcp_opt_mss,
    .ws = idemip_tcp_opt_ws,
    .tsval = idemip_tcp_opt_tsval,
    .tsecr = idemip_tcp_opt_tsecr,
    .sack_blocks = idemip_tcp_opt_sack_blocks,
    .sack_left = idemip_tcp_opt_sack_left,
    .sack_right = idemip_tcp_opt_sack_right,
};

EMBED_TABLE_STORAGE TcpOptPutNs tcp_opt_put EMBED_UNUSED = {
    .end = idemip_tcp_opt_put_end,
    .nop = idemip_tcp_opt_put_nop,
    .mss = idemip_tcp_opt_put_mss,
    .ws = idemip_tcp_opt_put_ws,
    .ts = idemip_tcp_opt_put_ts,
    .sack_perm = idemip_tcp_opt_put_sack_perm,
};

EMBED_TABLE_STORAGE TcpCksumNs tcp_cksum EMBED_UNUSED = {
    .pseudo_accum = idemip_tcp_pseudo_accum,
    .compute = idemip_tcp_cksum_compute,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP

#endif // IDEMIP_TCP_H
