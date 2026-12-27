// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_options.c
 * @brief The surplus area of RFC 9868: its checksum, its options and the fragments in it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/udp/udp_options.h"

#include "endian/endian.h"
#include "src/checksum.h"
#include "src/common.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"

#if IDEMIP_ENABLE_UDP

EMBED_BEGIN_DECLS

#if IDEMIP_ENABLE_UDP_OPTIONS

#define UDP_OPT_OCS_LEN 2u     ///< RFC 9868 sec 9, the checksum of the surplus area
#define UDP_OPT_HDR_LEN 2u     ///< Kind and Length
#define UDP_OPT_HDR_EXT_LEN 4u ///< Kind, 255 and the Extended Length
#define UDP_OPT_EXID_LEN 2u    ///< sec 11.10, the experiment identifier
#define UDP_OPT_NOP_RUN 7u     ///< sec 11.2, the most NOPs in succession

// Where one walk over the options is. Offsets count from the UDP header.
typedef struct
{
    const embed_u8 *udp;
    UdpOptions *out;
    embed_word at;    ///< the option
    embed_word limit; ///< the end of the options, which a FRAG option moves to the start of its data
    embed_word total; ///< the end of the IP payload
    embed_word len;   ///< the octets of the option
    embed_word head;  ///< its Kind and its Length
    embed_bool whole; ///< the datagram has user data, or came from fragments, so it is no fragment
} UdpOptWalk;

// What one option does to the walk.
EMBED_ENUM_BYTE(UdpOptStep,
                UDP_OPT_NEXT = 0,  ///< go to the next one
                UDP_OPT_MALFORMED, ///< discard all options
                UDP_OPT_UNSAFE);   ///< stop, and drop the user data

// The Length of an option, in one of the two formats of RFC 9868 sec 10 Figures 5 and 6. False for one that underruns
// the option or overruns the area. Sec 14 has an option that overruns ignored alone, and erratum 8834 corrects it to
// the rule of sec 10, which discards all options.
//
// RFC 9868 sec 10: "Any UDP Option other than NOP or EOL whose length is 254 or less MUST use the UDP Option default
// format shown in Figure 5."
// RFC 9868 sec 10: "Any UDP Option whose length is larger than 254 MUST use the UDP Option extended format shown in
// Figure 6."
// RFC 9868 sec 10: "Options with inherently invalid Length field values, i.e., those that indicate underruns of the
// option itself or overruns of the surplus area (pointing past the end of the IP payload), MUST be treated as an
// indication of a malformed surplus area, and all options MUST silently be discarded."
// RFC 9868 sec 14: "Any options whose length exceeds that of the UDP packet (i.e., intending to use data that would
// have been beyond the surplus area) SHOULD be silently ignored"
static embed_bool udp_opt_length(UdpOptWalk *walk)
{
    const embed_u8 *opt = walk->udp + walk->at;
    const embed_word room = walk->limit - walk->at;
    walk->head = UDP_OPT_HDR_LEN;
    if (room < UDP_OPT_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    walk->len = opt[1];
    if (opt[1] == IDEMIP_UDP_OPT_LEN_EXTENDED)
    {
        walk->head = UDP_OPT_HDR_EXT_LEN;
        if (room < UDP_OPT_HDR_EXT_LEN)
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows the read to its width.
        walk->len = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + UDP_OPT_HDR_LEN,
                                          .width = MMGR_ENDIAN_16);
    }
    return (embed_bool)(walk->len >= walk->head && walk->len <= room);
}

// RFC 9868 sec 11.4. The data starts behind the option and ends with the IP payload. A Length that is not one of the
// two makes the option an unsupported UNSAFE one, by sec 10.
//
// RFC 9868 sec 10: "A malformed FRAG Option is an exception to this rule; it SHALL be treated as an unsupported UNSAFE
// Option."
// RFC 9868 sec 10: "If FRAG occurs more than once, the options area MUST be considered malformed and MUST NOT be
// processed."
// RFC 9868 sec 11.4: "If the user data is not empty, all UDP Options MUST be silently ignored and the user data
// received MUST be sent to the user."
static UdpOptStep udp_opt_frag(UdpOptWalk *walk)
{
    const embed_u8 *opt = walk->udp + walk->at;
    UdpOptions *out = walk->out;
    if (walk->whole || (out->present & IDEMIP_UDP_HAS_FRAG) != 0u)
    {
        return UDP_OPT_MALFORMED;
    }
    const embed_bool last = (embed_bool)(opt[1] == IDEMIP_UDP_OPT_LEN_FRAG_LAST);
    if (!last && opt[1] != IDEMIP_UDP_OPT_LEN_FRAG)
    {
        return UDP_OPT_UNSAFE;
    }
    // Explicit cast narrows the read to its width.
    const embed_word start =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 2u, .width = MMGR_ENDIAN_16);
    if (start < walk->at + walk->len || start > walk->total)
    {
        return UDP_OPT_MALFORMED;
    }
    // Explicit cast narrows the read to its width.
    const embed_u16 offset =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 8u, .width = MMGR_ENDIAN_16);
    // Explicit cast narrows the read to its width.
    const embed_u16 rdos =
        last ? (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 10u, .width = MMGR_ENDIAN_16) : 0u;
    // The original datagram ends with the data of its terminal fragment, and its user data ends at the RDOS or before.
    if (last && (rdos < IDEMIP_UDP_HDR_LEN || rdos > IDEMIP_UDP_HDR_LEN + (embed_word)offset + (walk->total - start)))
    {
        return UDP_OPT_MALFORMED;
    }
    walk->limit = start;
    out->present |= (embed_u16)IDEMIP_UDP_HAS_FRAG;
    // Explicit cast narrows the read to its width.
    out->frag_id = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = opt + 4u, .width = MMGR_ENDIAN_32);
    out->frag_offset = offset;
    out->frag_last = last;
    out->rdos = rdos;
    // Explicit casts narrow two offsets in one IP payload, which has 16 bits.
    out->frag_start = (embed_u16)start;
    out->frag_len = (embed_u16)(walk->total - start);
    return UDP_OPT_NEXT;
}

// RFC 9868 sec 11.3. "UDP packets with unrecognized APC lengths MUST receive the same treatment as UDP packets with
// incorrect APC Option checksum fields", for a short one also, before the general rule of sec 10.
//
// RFC 9868 sec 11.3: "UDP packets with incorrect APC Option checksum fields SHOULD be passed to the application with an
// indication of APC Option checksum failure."
static void udp_opt_apc(const UdpOptWalk *walk)
{
    const embed_u8 *opt = walk->udp + walk->at;
    // Explicit cast narrows the data: the length of UDP has the header in it.
    const embed_word data = (embed_word)((embed_word)idemip_udp_len(walk->udp) - IDEMIP_UDP_HDR_LEN);
    walk->out->apc_failed = EMBED_TRUE;
    if (walk->head == UDP_OPT_HDR_LEN && walk->len == IDEMIP_UDP_OPT_LEN_APC)
    {
        // Explicit cast narrows the read to its width.
        const embed_u32 crc = idemip_udp_options_crc32c(walk->udp + IDEMIP_UDP_HDR_LEN, data);
        walk->out->apc_failed =
            (embed_bool)(crc != (embed_u32)EMBED_CALL(parva_extremitas.rd, EndianCfg, .src = opt + UDP_OPT_HDR_LEN,
                                                      .width = MMGR_ENDIAN_32));
    }
}

// The one Length that each option has, and its bit. Zero for a kind that this library does not know.
typedef struct
{
    embed_u8 len;
    embed_u8 has;
} UdpOptKind;

static const UdpOptKind s_udp_opt_kinds[IDEMIP_UDP_OPT_TIME + 1u] = {
    [IDEMIP_UDP_OPT_APC] = {IDEMIP_UDP_OPT_LEN_APC, IDEMIP_UDP_HAS_APC},
    [IDEMIP_UDP_OPT_MDS] = {IDEMIP_UDP_OPT_LEN_MDS, IDEMIP_UDP_HAS_MDS},
    [IDEMIP_UDP_OPT_MRDS] = {IDEMIP_UDP_OPT_LEN_MRDS, IDEMIP_UDP_HAS_MRDS},
    [IDEMIP_UDP_OPT_REQ] = {IDEMIP_UDP_OPT_LEN_REQ, IDEMIP_UDP_HAS_REQ},
    [IDEMIP_UDP_OPT_RES] = {IDEMIP_UDP_OPT_LEN_RES, IDEMIP_UDP_HAS_RES},
    [IDEMIP_UDP_OPT_TIME] = {IDEMIP_UDP_OPT_LEN_TIME, IDEMIP_UDP_HAS_TIME},
};

// The value of a known option whose Length is the one of its kind.
static void udp_opt_value(const UdpOptWalk *walk, embed_u8 kind)
{
    const embed_u8 *value = walk->udp + walk->at + UDP_OPT_HDR_LEN;
    UdpOptions *out = walk->out;
    switch (kind)
    {
    // Explicit cast narrows the read to its width.
    case IDEMIP_UDP_OPT_MDS:
        out->mds = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value, .width = MMGR_ENDIAN_16);
        break;
    // Explicit cast narrows the read to its width.
    case IDEMIP_UDP_OPT_MRDS:
        out->mrds = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value, .width = MMGR_ENDIAN_16);
        out->mrds_segs = value[2];
        break;
    // Explicit cast narrows the read to its width.
    case IDEMIP_UDP_OPT_REQ:
        out->req = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value, .width = MMGR_ENDIAN_32);
        break;
    // Explicit cast narrows the read to its width.
    case IDEMIP_UDP_OPT_RES:
        out->res = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value, .width = MMGR_ENDIAN_32);
        break;
    // Explicit cast narrows the read to its width.
    default:
        out->tsval = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value, .width = MMGR_ENDIAN_32);
        // Explicit cast narrows the read to its width.
        out->tsecr = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = value + 4u, .width = MMGR_ENDIAN_32);
        break;
    }
}

// One option that is not NOP and not EOL. RFC 9868 sec 10 has a Length below the least one of its Kind discard all
// options, and has another unknown Length pass over that option alone. Of two with one Kind, the first counts.
//
// RFC 9868 sec 10: "Option Lengths (or Extended Lengths, where applicable) smaller than the minimum for the
// corresponding Kind MUST be treated as an error."
// RFC 9868 sec 10: "Such errors call into question the remainder of the surplus area and thus MUST result in all UDP
// Options being silently discarded."
// RFC 9868 sec 10: "An endpoint supporting UDP Options MUST support those marked with an '*' above: EOL, NOP, APC,
// FRAG, MDS, MRDS, REQ, and RES."
// RFC 9868 sec 10: "Receivers supporting UDP Options MUST silently ignore unknown or malformed SAFE Options"
// RFC 9868 sec 10: "a receiver MUST interpret only the first instance of that option and MUST ignore later instances."
// RFC 9868 sec 11.10: "The length of the Experimental Option MUST be at least 4 to account for the Kind, Len, and
// 16-bit UDP ExID"
// RFC 9868 sec 14: "options MUST be processed by receivers, if present (presuming UDP Options are supported at that
// receiver)."
// RFC 9868 sec 19: "All UDP Options other than UNSAFE ones MUST be ignored if not supported or upon failure (e.g.,
// APC)."
static UdpOptStep udp_opt_one(UdpOptWalk *walk)
{
    const embed_u8 kind = walk->udp[walk->at];
    UdpOptions *out = walk->out;
    if (!udp_opt_length(walk))
    {
        return UDP_OPT_MALFORMED;
    }
    if (kind >= IDEMIP_UDP_OPT_UNSAFE)
    {
        return UDP_OPT_UNSAFE;
    }
    if (kind == IDEMIP_UDP_OPT_FRAG)
    {
        return udp_opt_frag(walk);
    }
    if (kind == IDEMIP_UDP_OPT_EXP)
    {
        if (walk->len < walk->head + UDP_OPT_EXID_LEN)
        {
            return UDP_OPT_MALFORMED;
        }
        if ((out->present & IDEMIP_UDP_HAS_EXP) == 0u)
        {
            out->present |= (embed_u16)IDEMIP_UDP_HAS_EXP;
            // Explicit casts narrow an offset and a length in one IP payload, which has 16 bits.
            out->exp_off = (embed_u16)walk->at;
            out->exp_len = (embed_u16)walk->len;
        }
        return UDP_OPT_NEXT;
    }
    if (kind > IDEMIP_UDP_OPT_TIME)
    {
        return UDP_OPT_NEXT;
    }
    const UdpOptKind *known = &s_udp_opt_kinds[kind];
    if (kind != IDEMIP_UDP_OPT_APC && walk->len < known->len)
    {
        return UDP_OPT_MALFORMED;
    }
    if ((out->present & known->has) != 0u)
    {
        return UDP_OPT_NEXT;
    }
    if (kind == IDEMIP_UDP_OPT_APC)
    {
        out->present |= known->has;
        udp_opt_apc(walk);
    }
    else if (walk->head == UDP_OPT_HDR_LEN && walk->len == known->len)
    {
        // Sec 10 has the extended format for a Length above 254 alone, so a known option in it is malformed.
        out->present |= known->has;
        udp_opt_value(walk, kind);
    }
    return UDP_OPT_NEXT;
}

// The options from walk->at on, in the order that they have.
//
// RFC 9868 sec 10: "UDP Options MUST be interpreted in the order in which they occur in the surplus area or, in the
// case of UDP fragments, in the order in which they appear in the UDP fragment option area"
// RFC 9868 sec 11.1: "Bytes after EOL in the surplus area or the options area of a UDP fragment MAY be checked as being
// zero on receipt but MUST NOT be otherwise processed (except for OCS calculation, which zeros would not affect) and
// MUST NOT be passed to the user."
// RFC 9868 sec 11.1: "If a receiver elects to check the bytes following EOL and finds that they are not all set to
// zero, it MUST silently discard the options area."
// RFC 9868 sec 14: "All options MUST be processed by receivers in the order encountered in the options area."
// RFC 9868 sec 25.2: "excessive sequences of valid repeating options (e.g., NOPs) SHOULD detect excessive numbers of
// such occurrences and limit resources they use"
// RFC 9868 sec 25.3: "SHOULD also limit processing of TLVs, in number of non-padding options, total length, or both."
static UdpOptStep udp_opt_walk(UdpOptWalk *walk)
{
    embed_word nops = 0u;
    embed_word count = 0u;
    while (walk->at < walk->limit)
    {
        const embed_u8 kind = walk->udp[walk->at];
        if (kind == IDEMIP_UDP_OPT_EOL)
        {
            // RFC 9868 sec 11.1: a receiver that finds "that they are not all set to zero, it MUST silently discard the
            // options area".
            return idemip_bytes_zero(walk->udp + walk->at, walk->limit - walk->at) ? UDP_OPT_NEXT : UDP_OPT_MALFORMED;
        }
        if (kind == IDEMIP_UDP_OPT_NOP)
        {
            walk->at++;
            nops++;
            if (nops > UDP_OPT_NOP_RUN)
            {
                walk->out->nop_run = EMBED_TRUE;
            }
            continue;
        }
        nops = 0u;
        // RFC 9868 sec 25.3 has a receiver "limit processing of TLVs, in number of non-padding options, total length,
        // or both".
        count++;
        if (count > IDEMIP_UDP_OPTIONS_LIMIT)
        {
            return UDP_OPT_MALFORMED;
        }
        const UdpOptStep step = udp_opt_one(walk);
        if (step != UDP_OPT_NEXT)
        {
            return step;
        }
        walk->at += walk->len;
    }
    return UDP_OPT_NEXT;
}

// RFC 9868 sec 8: "Option area bytes used for alignment before the OCS MUST be zero. If this is not the case, all
// options MUST be ignored and the surplus area silently discarded."
//
// RFC 9868 sec 8: "If this is not the case, all options MUST be ignored and the surplus area silently discarded."
// RFC 9868 sec 9: "If the receiver validation of the OCS fails, all options MUST be ignored and the surplus area
// silently discarded."
// RFC 9868 sec 10: "Receivers supporting UDP Options that receive unsupported options in the UNSAFE range MUST
// terminate all option processing and MUST silently drop all UDP Options in that datagram."
// RFC 9868 sec 15: "Options and their processing status (success/fail) MUST be available to the user (i.e., application
// layer or upper layer protocol/service), both for the packet and for the fragment set, except for FRAG, NOP, and EOL"
IdemIpUdpOptionsVerdict idemip_udp_options_read(const UdpOptionsReadArgs *args, UdpOptions *out)
{
    mmgr_buf_zero(out, EMBED_SIZEOF(*out));
    const embed_u8 *udp = args->udp;
    const embed_word end = idemip_udp_len(udp);
    if (end >= args->len)
    {
        return IDEMIP_UDP_OPTIONS_NONE;
    }
    // RFC 9868 sec 8: the OCS is at the first 2-byte boundary, and "Option area bytes used for alignment before the OCS
    // MUST be zero."
    const embed_word ocs = end + (end & 1u);
    if (args->len < ocs + UDP_OPT_OCS_LEN || !idemip_bytes_zero(udp + end, ocs - end))
    {
        return IDEMIP_UDP_OPTIONS_IGNORED;
    }
    // Sec 14: an OCS that fails, and a zero one with a UDP checksum, have the options ignored. The sum has the length
    // of the area in it. Explicit cast narrows that length, which one IP payload holds in 16 bits.
    const embed_bool good =
        ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = udp + ocs, .width = MMGR_ENDIAN_16) == 0u)
            ? (embed_bool)!idemip_udp_cksum_present(udp)
            : (embed_bool)(idemip_cksum_final(
                               idemip_cksum_accum((embed_u32)(args->len - end), udp + ocs, args->len - ocs)) == 0u);
    if (!good)
    {
        return IDEMIP_UDP_OPTIONS_IGNORED;
    }

    UdpOptWalk walk = {.udp = udp,
                       .out = out,
                       .at = ocs + UDP_OPT_OCS_LEN,
                       .limit = args->len,
                       .total = args->len,
                       .whole = (embed_bool)(end != IDEMIP_UDP_HDR_LEN || args->reassembled)};
    const UdpOptStep step = udp_opt_walk(&walk);
    const embed_bool frag = (embed_bool)((out->present & IDEMIP_UDP_HAS_FRAG) != 0u);
    if (step == UDP_OPT_MALFORMED)
    {
        mmgr_buf_zero(out, EMBED_SIZEOF(*out));
        return IDEMIP_UDP_OPTIONS_IGNORED;
    }
    if (step == UDP_OPT_UNSAFE)
    {
        // The reassembler needs the Identification to drop the datagram, and nothing else.
        const embed_u32 frag_id = out->frag_id;
        mmgr_buf_zero(out, EMBED_SIZEOF(*out));
        if (frag)
        {
            out->present = IDEMIP_UDP_HAS_FRAG;
            out->frag_id = frag_id;
        }
        return frag ? IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT : IDEMIP_UDP_OPTIONS_UNSAFE;
    }
    if (frag)
    {
        // Sec 11.3: the APC is "useful only per-datagram, because fragments have no UDP user data". Sec 11.4 has such
        // an option treated as an unknown one.
        out->present &= (embed_u16)~IDEMIP_UDP_HAS_APC;
        out->apc_failed = EMBED_FALSE;
        return IDEMIP_UDP_OPTIONS_FRAGMENT;
    }
    return IDEMIP_UDP_OPTIONS_READ;
}

// The octets that the options of @p set take, without the OCS.
embed_word idemip_udp_options_size(const UdpOptions *set)
{
    embed_word size = 0u;
    if ((set->present & IDEMIP_UDP_HAS_FRAG) != 0u)
    {
        // Explicit cast narrows a sum of the options, 80 octets at most.
        size = (embed_word)(size + (set->frag_last ? IDEMIP_UDP_OPT_LEN_FRAG_LAST : IDEMIP_UDP_OPT_LEN_FRAG));
    }
    for (embed_u8 kind = IDEMIP_UDP_OPT_APC; kind <= IDEMIP_UDP_OPT_TIME; kind++)
    {
        // Explicit cast narrows a sum of the options, 80 octets at most.
        size =
            (embed_word)(size + (((set->present & s_udp_opt_kinds[kind].has) != 0u) ? s_udp_opt_kinds[kind].len : 0u));
    }
    return size;
}

// Put one known option at @p opt.
//
// RFC 9868 sec 10: "Any UDP Option other than NOP or EOL whose length is 254 or less MUST use the UDP Option default
// format shown in Figure 5."
// RFC 9868 sec 10: "For compactness, UDP Options SHOULD use the smallest option format possible."
// RFC 9868 sec 10: "An endpoint supporting UDP Options MUST support those marked with an '*' above: EOL, NOP, APC,
// FRAG, MDS, MRDS, REQ, and RES."
// RFC 9868 sec 10: "Options other than OCS, AUTH, and UENC MUST NOT include fields whose values depend on the contents
// of the surplus area."
static void udp_opt_put(embed_u8 *opt, embed_u8 kind, const UdpOptions *set, embed_u32 crc)
{
    embed_u8 *value = opt + UDP_OPT_HDR_LEN;
    opt[0] = kind;
    opt[1] = s_udp_opt_kinds[kind].len;
    switch (kind)
    {
    case IDEMIP_UDP_OPT_APC:
        EMBED_CALL(parva_extremitas.wr, EndianCfg, .dst = value, .val = crc, .width = MMGR_ENDIAN_32);
        break;
    case IDEMIP_UDP_OPT_MDS:
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value, .val = set->mds, .width = MMGR_ENDIAN_16);
        break;
    case IDEMIP_UDP_OPT_MRDS:
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value, .val = set->mrds, .width = MMGR_ENDIAN_16);
        value[2] = set->mrds_segs;
        break;
    case IDEMIP_UDP_OPT_REQ:
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value, .val = set->req, .width = MMGR_ENDIAN_32);
        break;
    case IDEMIP_UDP_OPT_RES:
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value, .val = set->res, .width = MMGR_ENDIAN_32);
        break;
    default:
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value, .val = set->tsval, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = value + 4u, .val = set->tsecr, .width = MMGR_ENDIAN_32);
        break;
    }
}

// RFC 9868 sec 9: "UDP Option implementations MUST default to using the OCS (i.e., as a non-zero value)"
//
// RFC 9868 sec 10: "Other than FRAG, NOP, EXP, and UEXP, each option SHOULD NOT occur more than once in a single UDP
// datagram."
// RFC 9868 sec 10: "options other than NOP and EOL MUST be placed by the transmitter before other SAFE UDP Options."
// RFC 9868 sec 11.1: "When the UDP Options do not consume the entire surplus area or the options area of a UDP
// fragment, the last non-NOP Option MUST be EOL."
// RFC 9868 sec 11.1: "NOPs SHOULD NOT be used as padding before the EOL Option."
// RFC 9868 sec 11.1: "All bytes after EOL in the surplus area or the options area of a UDP fragment MUST be set to zero
// on transmit."
// RFC 9868 sec 11.2: "UDP packets SHOULD NOT use more than seven consecutive NOPs, i.e., to support alignment up to
// 8-byte boundaries."
// RFC 9868 sec 11.2: "UDP packets SHOULD NOT use NOPs at the end of the options area as a substitute for EOL followed
// by zero-fill."
// RFC 9868 sec 11.4: "When FRAG is present, it SHOULD come as early as possible in the UDP Options list."
// RFC 9868 sec 11.4: "When FRAG is present, the UDP user data MUST be empty."
// RFC 9868 sec 25.2: "Such implementations SHOULD return options in an order not related to their sequence in the
// received packet."
embed_word idemip_udp_options_build(const UdpOptionsBuildArgs *args)
{
    embed_u8 *udp = args->udp;
    UdpOptions set = *args->set;
    const embed_word end = idemip_udp_len(udp);
    const embed_bool frag = (embed_bool)((set.present & IDEMIP_UDP_HAS_FRAG) != 0u);
    if (frag)
    {
        // RFC 9868 sec 11.4: "When FRAG is present, the UDP user data MUST be empty." The APC has no user data there.
        if (end != IDEMIP_UDP_HDR_LEN ||
            (set.frag_last && (set.rdos < IDEMIP_UDP_HDR_LEN ||
                               set.rdos > IDEMIP_UDP_HDR_LEN + (embed_word)set.frag_offset + args->frag_len)))
        {
            return 0u;
        }
        set.present &= (embed_u16)~IDEMIP_UDP_HAS_APC;
    }
    const embed_word size = idemip_udp_options_size(&set);
    if (size == 0u && args->min_len <= end)
    {
        return end;
    }
    // Sec 9: "The OCS MUST be non-zero when the UDP checksum is non-zero."
    if (args->no_ocs && idemip_udp_cksum_present(udp))
    {
        return 0u;
    }
    // A length of the caller can be any number of the word. Thus each one is held against the room that is left, and no
    // sum comes before its test.
    const embed_word most = (args->cap < 0xFFFFu) ? args->cap : 0xFFFFu;
    // Explicit cast narrows the octet of alignment, the OCS and the options, 83 octets at most.
    const embed_word used = (embed_word)((end & 1u) + UDP_OPT_OCS_LEN + size);
    const embed_word more = frag ? args->frag_len : 0u;
    if (end > most || used > most - end || more > most - end - used || (!frag && args->min_len > most))
    {
        return 0u;
    }
    // Explicit casts narrow the offsets, which the test above holds at 65535 or less.
    const embed_word ocs = (embed_word)(end + (end & 1u));
    const embed_word behind = (embed_word)(end + used);
    const embed_word whole = (embed_word)(behind + more);
    const embed_word total = (!frag && args->min_len > whole) ? args->min_len : whole;

    // The zeros are the octet of alignment, the OCS that the sum starts with, EOL and the octets behind it.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = udp + end, .val = 0, .bytes = (embed_word)((frag ? behind : total) - end));
    embed_u8 *opt = udp + ocs + UDP_OPT_OCS_LEN;
    if (frag)
    {
        // "When FRAG is present, it SHOULD come as early as possible in the UDP Options list."
        opt[0] = (embed_u8)IDEMIP_UDP_OPT_FRAG;
        opt[1] = (embed_u8)(set.frag_last ? IDEMIP_UDP_OPT_LEN_FRAG_LAST : IDEMIP_UDP_OPT_LEN_FRAG);
        // Explicit cast narrows an offset that the test above holds at 16 bits.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 2u, .val = (embed_u16)behind, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 4u, .val = set.frag_id, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 8u, .val = set.frag_offset, .width = MMGR_ENDIAN_16);
        if (set.frag_last)
        {
            EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = opt + 10u, .val = set.rdos, .width = MMGR_ENDIAN_16);
        }
        opt += opt[1];
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = udp + behind, .src = args->frag_data, .bytes = args->frag_len);
    }
    const embed_u32 crc =
        ((set.present & IDEMIP_UDP_HAS_APC) != 0u)
            ? idemip_udp_options_crc32c(udp + IDEMIP_UDP_HDR_LEN, (embed_word)(end - IDEMIP_UDP_HDR_LEN))
            : 0u;
    // Sec 10 has the options that each receiver supports ahead of the others, and the order of the kinds does that.
    for (embed_u8 kind = IDEMIP_UDP_OPT_APC; kind <= IDEMIP_UDP_OPT_TIME; kind++)
    {
        if ((set.present & s_udp_opt_kinds[kind].has) != 0u)
        {
            udp_opt_put(opt, kind, &set, crc);
            opt += s_udp_opt_kinds[kind].len;
        }
    }
    if (!args->no_ocs)
    {
        // Explicit cast narrows the length of the area, which the test above holds at 16 bits.
        const embed_u16 sum =
            idemip_cksum_final(idemip_cksum_accum((embed_u32)(total - end), udp + ocs, (embed_word)(total - ocs)));
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = udp + ocs, .val = (sum == 0u) ? (embed_u16)0xFFFFu : sum,
                   .width = MMGR_ENDIAN_16);
    }
    return total;
}

// The CRC32c polynomial 0x11EDC6F41 of RFC 7143 sec 13.1, with its bits reversed, for four bits at a time.
static const embed_u32 s_udp_opt_crc[16] = {
    0x00000000u, 0x105EC76Fu, 0x20BD8EDEu, 0x30E349B1u, 0x417B1DBCu, 0x5125DAD3u, 0x61C69362u, 0x7198540Du,
    0x82F63B78u, 0x92A8FC17u, 0xA24BB5A6u, 0xB21572C9u, 0xC38D26C4u, 0xD3D3E1ABu, 0xE330A81Au, 0xF36E6F75u,
};

embed_u32 idemip_udp_options_crc32c(const embed_u8 *data, embed_word len)
{
    embed_u32 crc = 0xFFFFFFFFu;
    for (embed_word i = 0u; i < len; i++)
    {
        crc ^= data[i];
        crc = (crc >> 4) ^ s_udp_opt_crc[crc & 15u];
        crc = (crc >> 4) ^ s_udp_opt_crc[crc & 15u];
    }
    return ~crc;
}

#else

IdemIpUdpOptionsVerdict idemip_udp_options_read(const UdpOptionsReadArgs *args, UdpOptions *out)
{
    mmgr_buf_zero(out, EMBED_SIZEOF(*out));
    return ((embed_word)idemip_udp_len(args->udp) >= args->len) ? IDEMIP_UDP_OPTIONS_NONE : IDEMIP_UDP_OPTIONS_IGNORED;
}

embed_word idemip_udp_options_build(const UdpOptionsBuildArgs *args)
{
    (void)args;
    return 0u;
}

embed_word idemip_udp_options_size(const UdpOptions *set)
{
    (void)set;
    return 0u;
}

embed_u32 idemip_udp_options_crc32c(const embed_u8 *data, embed_word len)
{
    (void)data;
    (void)len;
    return 0u;
}

#endif // IDEMIP_ENABLE_UDP_OPTIONS

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_UDP
