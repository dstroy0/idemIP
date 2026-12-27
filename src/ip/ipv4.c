// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ipv4.c
 * @brief The internet header, RFC 791 sec 3.1: read, written, verified.
 *
 * Every entry below takes one parameter, a pointer to Ip4Ctx. A header access is the octets and,
 * when it writes, what goes into them, so those are one context.
 *
 * The source and destination addresses sit at 12 and 16 of a header that itself starts 14 bytes
 * into an Ethernet frame, so neither is aligned for a 32-bit read in the frame it arrived in. Every
 * multi-byte field is therefore assembled from its bytes.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h" // the RFC 791 field map, which this file is the first user of

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief One header access. */
typedef struct
{
    const embed_u8 *h;        /**< The header a read takes its fields out of. */
    embed_u8 *w;              /**< The header a write puts them into. */
    const IdemIpIp4Fields *f; /**< The fields a build writes. */
    embed_word avail;         /**< Readable octets at the header, for the length checks. */
    embed_u32 addr;           /**< An address a write sends. */
    embed_u32 mask;           /**< A subnet mask the arithmetic reads. */
    embed_u16 v16;            /**< A 16-bit field a write sends. */
    embed_u8 v8;              /**< An 8-bit field a write sends. */
} Ip4Ctx;

// --- reading a field -------------------------------------------------------

/** @brief Version, the high nibble of the first octet. */
EMBED_INLINE embed_u8 ip4_version(const Ip4Ctx *c)
{
    return (embed_u8)((c->h[IDEMIP_IP4_OFF_VER_IHL] >> IDEMIP_IP4_VER_SHIFT) & IDEMIP_IP4_VER_MASK);
}

/** @brief IHL in 32-bit words, the low nibble of the first octet. */
EMBED_INLINE embed_u8 ip4_ihl(const Ip4Ctx *c)
{
    return (embed_u8)(c->h[IDEMIP_IP4_OFF_VER_IHL] & IDEMIP_IP4_IHL_MASK);
}

/** @brief Header octets: the IHL word count shifted up by two. */
EMBED_INLINE embed_word ip4_hdr_len(const Ip4Ctx *c)
{
    return IDEMIP_IP4_HDR_BYTES(ip4_ihl(c));
}

/** @brief Type of Service, the second octet. */
EMBED_INLINE embed_u8 ip4_tos(const Ip4Ctx *c)
{
    return c->h[IDEMIP_IP4_OFF_TOS];
}

/** @brief Total Length: the whole datagram, header included. */
EMBED_INLINE embed_u16 ip4_total_len(const Ip4Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_IP4_OFF_TOTAL_LEN,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Identification, the value fragments of one datagram share. */
EMBED_INLINE embed_u16 ip4_id(const Ip4Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_IP4_OFF_ID,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief The three flags and the fragment offset, as one field. */
EMBED_INLINE embed_u16 ip4_flags_frag(const Ip4Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_IP4_OFF_FLAGS_FRAG,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Flags bit 0, which RFC 791 sec 3.1 reserves and requires to be zero. */
EMBED_INLINE embed_bool ip4_reserved(const Ip4Ctx *c)
{
    return (embed_bool)((ip4_flags_frag(c) & IDEMIP_IP4_FLAG_RESERVED) != 0u);
}

/** @brief Flags bit 1: set means this datagram may not be fragmented. */
EMBED_INLINE embed_bool ip4_df(const Ip4Ctx *c)
{
    return (embed_bool)((ip4_flags_frag(c) & IDEMIP_IP4_FLAG_DF) != 0u);
}

/** @brief Flags bit 2: set means a later fragment follows. */
EMBED_INLINE embed_bool ip4_mf(const Ip4Ctx *c)
{
    return (embed_bool)((ip4_flags_frag(c) & IDEMIP_IP4_FLAG_MF) != 0u);
}

/** @brief The 13-bit fragment offset field, in units of eight octets. */
EMBED_INLINE embed_u16 ip4_frag_units(const Ip4Ctx *c)
{
    return (embed_u16)(ip4_flags_frag(c) & IDEMIP_IP4_FRAG_OFF_MASK);
}

/** @brief Fragment offset in bytes: the field counts units of eight octets. */
EMBED_INLINE embed_u32 ip4_frag_offset_bytes(const Ip4Ctx *c)
{
    return (embed_u32)ip4_frag_units(c) << IDEMIP_IP4_FRAG_SHIFT;
}

/**
 * @brief True when this datagram is a fragment.
 *
 * RFC 791 sec 3.2: "an unfragmented datagram has all zero fragmentation information (MF = 0,
 * fragment offset = 0)", so either one nonzero makes a fragment.
 */
EMBED_INLINE embed_bool ip4_is_fragment(const Ip4Ctx *c)
{
    return (embed_bool)((ip4_flags_frag(c) & (IDEMIP_IP4_FLAG_MF | IDEMIP_IP4_FRAG_OFF_MASK)) != 0u);
}

/** @brief Time to Live, decremented by every module that forwards the datagram. */
EMBED_INLINE embed_u8 ip4_ttl(const Ip4Ctx *c)
{
    return c->h[IDEMIP_IP4_OFF_TTL];
}

/** @brief Protocol carried in the data field. */
EMBED_INLINE embed_u8 ip4_proto(const Ip4Ctx *c)
{
    return c->h[IDEMIP_IP4_OFF_PROTO];
}

/** @brief Header Checksum, as the sender left it. */
EMBED_INLINE embed_u16 ip4_cksum(const Ip4Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_IP4_OFF_CKSUM,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Source address. */
EMBED_INLINE embed_u32 ip4_src(const Ip4Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_IP4_OFF_SRC,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Destination address. */
EMBED_INLINE embed_u32 ip4_dst(const Ip4Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->h + IDEMIP_IP4_OFF_DST,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Data octets: Total Length less the header. Reads a header a verify already accepted. */
EMBED_INLINE embed_u16 ip4_payload_len(const Ip4Ctx *c)
{
    return (embed_u16)(ip4_total_len(c) - (embed_u16)ip4_hdr_len(c));
}

/** @brief The option area, at offset 20. Empty when IHL is 5. */
EMBED_INLINE const embed_u8 *ip4_options(const Ip4Ctx *c)
{
    return c->h + IDEMIP_IP4_OFF_OPTIONS;
}

/** @brief Option octets: the header less its twenty fixed ones, padding included. */
EMBED_INLINE embed_word ip4_options_len(const Ip4Ctx *c)
{
    // Explicit cast narrows a length of 40 octets at most.
    return (embed_word)(ip4_hdr_len(c) - IDEMIP_IPV4_HDR_LEN);
}

/**
 * @brief Whether the option area carries the RFC 2113 sec 2.1 Router Alert.
 *
 * Each option is one step of the walk. RFC 791 sec 3.1: "This option indicates the end of the
 * option list", and No Operation "occupies only 1 octet". Every other option carries its length, and
 * the walk steps over it. A length under two, or one that runs past the header, ends the walk with
 * no alert, since the walk cannot find the next option. The caller has checked the header length.
 */
EMBED_INLINE embed_bool ip4_router_alert(const Ip4Ctx *c)
{
    const embed_u8 *opt = ip4_options(c);
    const embed_word len = ip4_options_len(c);
    embed_word at = 0u;
    while (at < len)
    {
        const embed_u8 type = opt[at];
        if (type == (embed_u8)IDEMIP_IP4_OPT_EOL)
        {
            return EMBED_FALSE;
        }
        if (type == (embed_u8)IDEMIP_IP4_OPT_NOP)
        {
            at++;
            continue;
        }
        if (at + 1u >= len)
        {
            return EMBED_FALSE;
        }
        const embed_word opt_len = opt[at + 1u];
        if (opt_len < (embed_word)IDEMIP_IP4_OPT_TLV_MIN || at + opt_len > len)
        {
            return EMBED_FALSE;
        }
        if (type == (embed_u8)IDEMIP_IP4_OPT_RA && opt_len == (embed_word)IDEMIP_IP4_OPT_RA_LEN)
        {
            return EMBED_TRUE;
        }
        at += opt_len;
    }
    return EMBED_FALSE;
}

// --- writing a field -------------------------------------------------------

/** @brief Version 4 in the high nibble, the given IHL words in the low one. */
EMBED_INLINE void ip4_set_ver_ihl(const Ip4Ctx *c)
{
    c->w[IDEMIP_IP4_OFF_VER_IHL] =
        (embed_u8)((IDEMIP_IP4_VERSION << IDEMIP_IP4_VER_SHIFT) | (c->v8 & IDEMIP_IP4_IHL_MASK));
}

/** @brief Type of Service. */
EMBED_INLINE void ip4_set_tos(const Ip4Ctx *c)
{
    c->w[IDEMIP_IP4_OFF_TOS] = c->v8;
}

/** @brief Total Length. */
EMBED_INLINE void ip4_set_total_len(const Ip4Ctx *c)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_IP4_OFF_TOTAL_LEN, .val = c->v16,
               .width = MMGR_ENDIAN_16);
}

/** @brief Identification. */
EMBED_INLINE void ip4_set_id(const Ip4Ctx *c)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_IP4_OFF_ID, .val = c->v16, .width = MMGR_ENDIAN_16);
}

/** @brief The three flags ORed with the 13-bit offset, written as one field. */
EMBED_INLINE void ip4_set_flags_frag(const Ip4Ctx *c)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_IP4_OFF_FLAGS_FRAG, .val = c->v16,
               .width = MMGR_ENDIAN_16);
}

/** @brief Time to Live. */
EMBED_INLINE void ip4_set_ttl(const Ip4Ctx *c)
{
    c->w[IDEMIP_IP4_OFF_TTL] = c->v8;
}

/** @brief Protocol. */
EMBED_INLINE void ip4_set_proto(const Ip4Ctx *c)
{
    c->w[IDEMIP_IP4_OFF_PROTO] = c->v8;
}

/** @brief Header Checksum. */
EMBED_INLINE void ip4_set_cksum(const Ip4Ctx *c)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_IP4_OFF_CKSUM, .val = c->v16,
               .width = MMGR_ENDIAN_16);
}

/** @brief Source Address. */
EMBED_INLINE void ip4_set_src(const Ip4Ctx *c)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_IP4_OFF_SRC, .val = c->addr,
               .width = MMGR_ENDIAN_32);
}

/** @brief Destination Address. */
EMBED_INLINE void ip4_set_dst(const Ip4Ctx *c)
{
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_IP4_OFF_DST, .val = c->addr,
               .width = MMGR_ENDIAN_32);
}

/**
 * @brief Recompute the Header Checksum over IHL words and store it.
 *
 * RFC 791 sec 3.1: "The checksum field is the 16 bit one's complement of the one's complement sum
 * of all 16 bit words in the header. For purposes of computing the checksum, the value of the
 * checksum field is zero." The field is zeroed, the sum taken over the whole header including the
 * options, and the result written back.
 */
EMBED_INLINE void ip4_recksum(const Ip4Ctx *c)
{
    idemip_ip4_set_cksum(c->w, 0u);
    idemip_ip4_set_cksum(c->w, idemip_cksum(c->w, idemip_ip4_hdr_len(c->w)));
}

/**
 * @brief Write the twenty octets of an option-free header and seal them with the checksum.
 *
 * Version is 4 and IHL is 5 (RFC 791 sec 3.1). A caller that appends options raises IHL with
 * set_ver_ihl and calls recksum again.
 */
EMBED_INLINE void ip4_build(const Ip4Ctx *c)
{
    idemip_ip4_set_ver_ihl(c->w, (embed_u8)IDEMIP_IP4_IHL_MIN);
    idemip_ip4_set_tos(c->w, c->f->tos);
    idemip_ip4_set_total_len(c->w, c->f->total_len);
    idemip_ip4_set_id(c->w, c->f->id);
    idemip_ip4_set_flags_frag(c->w, c->f->flags_frag);
    idemip_ip4_set_ttl(c->w, c->f->ttl);
    idemip_ip4_set_proto(c->w, c->f->proto);
    idemip_ip4_set_src(c->w, c->f->src);
    idemip_ip4_set_dst(c->w, c->f->dst);
    idemip_ip4_recksum(c->w);
}

// --- the checks RFC 1122 sec 3.2.1 puts on a received datagram --------------

/** @brief RFC 1122 sec 3.2.1.1: "A datagram whose version number is not 4 MUST be silently discarded." */
EMBED_INLINE embed_bool ip4_version_ok(const Ip4Ctx *c)
{
    return (embed_bool)(ip4_version(c) == IDEMIP_IP4_VERSION);
}

/** @brief RFC 791 sec 3.1: IHL is four bits and "the minimum value for a correct header is 5". */
EMBED_INLINE embed_bool ip4_ihl_ok(const Ip4Ctx *c)
{
    const embed_u8 ihl = ip4_ihl(c);
    // Not measured on the ceiling: the field is four bits, so ip4_ihl reports at most 15, which is
    // IDEMIP_IP4_IHL_MAX. It is written because the header length this reports on is what every
    // walk over the options is bounded by, and the two ends of sec 3.1's range are stated together
    // there.
    return (embed_bool)(ihl >= IDEMIP_IP4_IHL_MIN && ihl <= IDEMIP_IP4_IHL_MAX); // GCOVR_EXCL_BR_LINE
}

/**
 * @brief The header and Total Length both fit in the readable octets, and Total Length covers the
 *        header.
 *
 * RFC 791 sec 3.1 counts Total Length "including internet header and data", so it is never below
 * the header. RFC 894 pads a short frame and that padding "is not included in the total length
 * field of the IP header", so the readable count may exceed it. Reads IHL, which ihl_ok bounds
 * first.
 */
EMBED_INLINE embed_bool ip4_len_ok(const Ip4Ctx *c)
{
    const embed_word hdr = ip4_hdr_len(c);
    const embed_word total = (embed_word)ip4_total_len(c);
    return (embed_bool)(hdr <= c->avail && total >= hdr && total <= c->avail);
}

/**
 * @brief RFC 1122 sec 3.2.1.2: "A host MUST verify the IP header checksum on every received
 * datagram and silently discard every datagram that has a bad checksum."
 *
 * The sum runs over the header as it arrived, checksum field included, which RFC 1071 sec 1 makes
 * all ones on a good header. Reads IHL, which ihl_ok bounds first.
 */
EMBED_INLINE embed_bool ip4_cksum_ok(const Ip4Ctx *c)
{
    return idemip_cksum_valid(c->h, ip4_hdr_len(c));
}

/**
 * @brief Every check above, over the readable octets.
 *
 * OK when the header is version 4, its IHL is in range, its lengths agree, and its checksum holds.
 * ERR otherwise, and on fewer than twenty readable octets. Flags bit 0 is read by ip4_reserved and
 * not tested here: RFC 791 sec 3.1 requires a sender to zero it and neither RFC 791 nor RFC 1122
 * sec 3.2.1 makes a receiver discard a datagram carrying it set.
 */
EMBED_INLINE IdemIpStatus ip4_verify_all(const Ip4Ctx *c)
{
    if (c->avail < IDEMIP_IPV4_HDR_LEN)
    {
        return IDEMIP_ERR;
    }
    if (!ip4_version_ok(c) || !ip4_ihl_ok(c))
    {
        return IDEMIP_ERR;
    }
    if (!ip4_len_ok(c) || !ip4_cksum_ok(c))
    {
        return IDEMIP_ERR;
    }
    return IDEMIP_OK;
}

// --- arithmetic over a subnet mask -----------------------------------------

/** @brief Ones in the mask, folded in five steps. Shifts and masks only: no divide, no table. */
EMBED_INLINE embed_u8 ip4_mask_ones(const Ip4Ctx *c)
{
    embed_u32 n = c->mask - ((c->mask >> 1) & 0x55555555u);
    n = (n & 0x33333333u) + ((n >> 2) & 0x33333333u);
    n = (n + (n >> 4)) & 0x0F0F0F0Fu;
    n = n + (n >> 8);
    n = n + (n >> 16);
    return (embed_u8)(n & 0x3Fu);
}

/**
 * @brief True when the mask's ones are its leading bits, with no hole below them.
 *
 * Such a mask leaves a host part one below a power of two, so adding one to the complement clears
 * every bit but the carry. RFC 1122 sec 3.2.1.3 allows a mask with holes, which fails this test and
 * is reported rather than refused.
 */
EMBED_INLINE embed_bool ip4_mask_contiguous(const Ip4Ctx *c)
{
    embed_u32 host = (~c->mask) + 1u;
    return ((host & (host - 1u)) == 0u) ? EMBED_TRUE : EMBED_FALSE;
}

/* The namespaces are tables of function pointers with the caller's argument lists in their types,
   so these are what they point at. Each builds the context and hands it to the body above. */

embed_u8 idemip_ip4_version(const embed_u8 *h)
{
    return EMBED_CALL(ip4_version, Ip4Ctx, .h = h);
}

embed_u8 idemip_ip4_ihl(const embed_u8 *h)
{
    return EMBED_CALL(ip4_ihl, Ip4Ctx, .h = h);
}

embed_word idemip_ip4_hdr_len(const embed_u8 *h)
{
    return EMBED_CALL(ip4_hdr_len, Ip4Ctx, .h = h);
}

embed_u8 idemip_ip4_tos(const embed_u8 *h)
{
    return EMBED_CALL(ip4_tos, Ip4Ctx, .h = h);
}

embed_u16 idemip_ip4_total_len(const embed_u8 *h)
{
    return EMBED_CALL(ip4_total_len, Ip4Ctx, .h = h);
}

embed_u16 idemip_ip4_id(const embed_u8 *h)
{
    return EMBED_CALL(ip4_id, Ip4Ctx, .h = h);
}

embed_u16 idemip_ip4_flags_frag(const embed_u8 *h)
{
    return EMBED_CALL(ip4_flags_frag, Ip4Ctx, .h = h);
}

embed_bool idemip_ip4_reserved(const embed_u8 *h)
{
    return EMBED_CALL(ip4_reserved, Ip4Ctx, .h = h);
}

embed_bool idemip_ip4_df(const embed_u8 *h)
{
    return EMBED_CALL(ip4_df, Ip4Ctx, .h = h);
}

embed_bool idemip_ip4_mf(const embed_u8 *h)
{
    return EMBED_CALL(ip4_mf, Ip4Ctx, .h = h);
}

embed_u16 idemip_ip4_frag_units(const embed_u8 *h)
{
    return EMBED_CALL(ip4_frag_units, Ip4Ctx, .h = h);
}

embed_u32 idemip_ip4_frag_offset_bytes(const embed_u8 *h)
{
    return EMBED_CALL(ip4_frag_offset_bytes, Ip4Ctx, .h = h);
}

embed_bool idemip_ip4_is_fragment(const embed_u8 *h)
{
    return EMBED_CALL(ip4_is_fragment, Ip4Ctx, .h = h);
}

embed_u8 idemip_ip4_ttl(const embed_u8 *h)
{
    return EMBED_CALL(ip4_ttl, Ip4Ctx, .h = h);
}

embed_u8 idemip_ip4_proto(const embed_u8 *h)
{
    return EMBED_CALL(ip4_proto, Ip4Ctx, .h = h);
}

embed_u16 idemip_ip4_cksum(const embed_u8 *h)
{
    return EMBED_CALL(ip4_cksum, Ip4Ctx, .h = h);
}

embed_u32 idemip_ip4_src(const embed_u8 *h)
{
    return EMBED_CALL(ip4_src, Ip4Ctx, .h = h);
}

embed_u32 idemip_ip4_dst(const embed_u8 *h)
{
    return EMBED_CALL(ip4_dst, Ip4Ctx, .h = h);
}

embed_u16 idemip_ip4_payload_len(const embed_u8 *h)
{
    return EMBED_CALL(ip4_payload_len, Ip4Ctx, .h = h);
}

const embed_u8 *idemip_ip4_options(const embed_u8 *h)
{
    return EMBED_CALL(ip4_options, Ip4Ctx, .h = h);
}

embed_word idemip_ip4_options_len(const embed_u8 *h)
{
    return EMBED_CALL(ip4_options_len, Ip4Ctx, .h = h);
}

embed_bool idemip_ip4_router_alert(const embed_u8 *h)
{
    return EMBED_CALL(ip4_router_alert, Ip4Ctx, .h = h);
}

void idemip_ip4_set_ver_ihl(embed_u8 *h, embed_u8 ihl)
{
    EMBED_CALL(ip4_set_ver_ihl, Ip4Ctx, .w = h, .v8 = ihl);
}

void idemip_ip4_set_tos(embed_u8 *h, embed_u8 tos)
{
    EMBED_CALL(ip4_set_tos, Ip4Ctx, .w = h, .v8 = tos);
}

void idemip_ip4_set_total_len(embed_u8 *h, embed_u16 len)
{
    EMBED_CALL(ip4_set_total_len, Ip4Ctx, .w = h, .v16 = len);
}

void idemip_ip4_set_id(embed_u8 *h, embed_u16 id)
{
    EMBED_CALL(ip4_set_id, Ip4Ctx, .w = h, .v16 = id);
}

void idemip_ip4_set_flags_frag(embed_u8 *h, embed_u16 flags_frag)
{
    EMBED_CALL(ip4_set_flags_frag, Ip4Ctx, .w = h, .v16 = flags_frag);
}

void idemip_ip4_set_ttl(embed_u8 *h, embed_u8 ttl)
{
    EMBED_CALL(ip4_set_ttl, Ip4Ctx, .w = h, .v8 = ttl);
}

void idemip_ip4_set_proto(embed_u8 *h, embed_u8 proto)
{
    EMBED_CALL(ip4_set_proto, Ip4Ctx, .w = h, .v8 = proto);
}

void idemip_ip4_set_cksum(embed_u8 *h, embed_u16 sum)
{
    EMBED_CALL(ip4_set_cksum, Ip4Ctx, .w = h, .v16 = sum);
}

void idemip_ip4_set_src(embed_u8 *h, embed_u32 addr)
{
    EMBED_CALL(ip4_set_src, Ip4Ctx, .w = h, .addr = addr);
}

void idemip_ip4_set_dst(embed_u8 *h, embed_u32 addr)
{
    EMBED_CALL(ip4_set_dst, Ip4Ctx, .w = h, .addr = addr);
}

void idemip_ip4_recksum(embed_u8 *h)
{
    EMBED_CALL(ip4_recksum, Ip4Ctx, .w = h);
}

void idemip_ip4_build(embed_u8 *h, const IdemIpIp4Fields *f)
{
    EMBED_CALL(ip4_build, Ip4Ctx, .w = h, .f = f);
}

embed_bool idemip_ip4_version_ok(const embed_u8 *h)
{
    return EMBED_CALL(ip4_version_ok, Ip4Ctx, .h = h);
}

embed_bool idemip_ip4_ihl_ok(const embed_u8 *h)
{
    return EMBED_CALL(ip4_ihl_ok, Ip4Ctx, .h = h);
}

embed_bool idemip_ip4_len_ok(const embed_u8 *h, embed_word avail)
{
    return EMBED_CALL(ip4_len_ok, Ip4Ctx, .h = h, .avail = avail);
}

embed_bool idemip_ip4_cksum_ok(const embed_u8 *h)
{
    return EMBED_CALL(ip4_cksum_ok, Ip4Ctx, .h = h);
}

// RFC 791 sec 3.2: "In general, an implementation must be conservative in its sending behavior, and liberal in its
// receiving behavior."
//
// RFC 791 sec 3.2: "must accept any datagram that it can interpret (e.g., not object to technical errors where the
// meaning is still clear)"
// RFC 1812 sec 5.2.2: "Before a router can process any IP packet, it MUST perform a the following basic validity checks
// on the packet's IP header to ensure that the header is meaningful."
// RFC 1812 sec 5.2.2: "A router MUST NOT have a configuration option that allows disabling any of these tests."
IdemIpStatus idemip_ip4_verify(const embed_u8 *h, embed_word avail)
{
    return EMBED_CALL(ip4_verify_all, Ip4Ctx, .h = h, .avail = avail);
}

embed_u8 idemip_ip4_addr_mask_ones(embed_u32 mask)
{
    return EMBED_CALL(ip4_mask_ones, Ip4Ctx, .mask = mask);
}

embed_bool idemip_ip4_addr_mask_contiguous(embed_u32 mask)
{
    return EMBED_CALL(ip4_mask_contiguous, Ip4Ctx, .mask = mask);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
