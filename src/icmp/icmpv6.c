// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmpv6.c
 * @brief Internet control messages for IPv6, RFC 4443, read out of and built into the caller's bytes.
 *
 * Every entry below takes one parameter, a pointer to Icmp6Ctx. A message access is the octets and,
 * when it writes, the fields and the invoking packet going with them, so those are one context.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/common_defines.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/icmp/icmpv6.h"
#include "src/icmp/icmpv6_defines.h" // the message layouts, which this file is the first user of
#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

// The maps close on themselves. Here rather than in icmpv6_defines.h because several are stated
// against IdemIpIcmp6Type's constants and several against the defines, and this is the one
// translation unit that sees both.
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_CKSUM + 2u == IDEMIP_ICMP6_HDR_LEN,
                    "the fields every RFC 4443 message shares must sum to the common header length");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_BODY == IDEMIP_ICMP6_HDR_LEN,
                    "the RFC 4443 sec 2.1 Message Body starts where the common header ends");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_BODY + 4u == IDEMIP_ICMP6_ERR_HDR_LEN,
                    "the 32-bit field each RFC 4443 sec 3 error message carries must end the error header");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_SEQ + 2u == IDEMIP_ICMP6_ECHO_HDR_LEN,
                    "the RFC 4443 sec 4.1 echo fields must sum to the echo header length");
EMBED_STATIC_ASSERT(
    IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_ICMP6_ERR_QUOTE_MAX <= IDEMIP_IPV6_MIN_MTU,
    "RFC 4443 sec 2.4 (c): an error message carrying a full quote must not exceed the minimum IPv6 MTU");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ECHO_REQUEST >= IDEMIP_ICMP6_INFORMATIONAL,
                    "RFC 4443 sec 2.1 puts the informational types at 128 and above");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_PARAMETER_PROBLEM < IDEMIP_ICMP6_INFORMATIONAL,
                    "RFC 4443 sec 2.1 puts the error types below 128");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_MLD_QUERY >= IDEMIP_ICMP6_INFORMATIONAL,
                    "the RFC 2710 sec 3.1 types sit in the RFC 4443 sec 2.1 informational range");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ROUTER_SOLICIT >= IDEMIP_ICMP6_INFORMATIONAL,
                    "the RFC 4861 sec 4 types sit in the RFC 4443 sec 2.1 informational range");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_REDIRECT - IDEMIP_ICMP6_ROUTER_SOLICIT == 4,
                    "RFC 4861 sec 4.1 through sec 4.5 assign five consecutive types");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_MLD_GROUP + IDEMIP_IP6_ADDR_LEN == IDEMIP_ICMP6_MLD_MSG_LEN,
                    "the RFC 2710 sec 3 Multicast Address must end the MLD message");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_MLD2_FLAGS == IDEMIP_ICMP6_MLD_MSG_LEN &&
                        IDEMIP_ICMP6_OFF_MLD2_NSRC + 2u == IDEMIP_ICMP6_MLD2_QUERY_LEN &&
                        IDEMIP_ICMP6_OFF_MLD2_SOURCES == IDEMIP_ICMP6_MLD2_QUERY_LEN,
                    "RFC 9777 sec 5.1 puts its four fields after the Multicast Address, and the sources after them");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_MLD2_NREC + 2u == IDEMIP_ICMP6_MLD2_REPORT_HDR &&
                        IDEMIP_ICMP6_OFF_MLD2_REC_ADDR + IDEMIP_IP6_ADDR_LEN == IDEMIP_ICMP6_MLD2_REC_HDR,
                    "the RFC 9777 sec 5.2 Report header and record header must sum to their lengths");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_RS_RESERVED + 4u == IDEMIP_ICMP6_RS_HDR_LEN,
                    "RFC 4861 sec 4.1 puts the options where the 32-bit Reserved ends");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_RA_RETRANS + 4u == IDEMIP_ICMP6_RA_HDR_LEN,
                    "RFC 4861 sec 4.2 puts the options where Retrans Timer ends");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_NS_TARGET + IDEMIP_IP6_ADDR_LEN == IDEMIP_ICMP6_NS_HDR_LEN,
                    "RFC 4861 sec 4.3 puts the options where the Target Address ends");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_NA_TARGET + IDEMIP_IP6_ADDR_LEN == IDEMIP_ICMP6_NA_HDR_LEN,
                    "RFC 4861 sec 4.4 puts the options where the Target Address ends");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_RD_DEST + IDEMIP_IP6_ADDR_LEN == IDEMIP_ICMP6_RD_HDR_LEN,
                    "RFC 4861 sec 4.5 puts the options where the Destination Address ends");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_OFF_NS_TARGET == IDEMIP_ICMP6_OFF_NA_TARGET &&
                        IDEMIP_ICMP6_OFF_NS_TARGET == IDEMIP_ICMP6_OFF_RD_TARGET,
                    "one Target Address accessor serves sec 4.3, sec 4.4 and sec 4.5 only while they agree");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ND_OPT_OFF_VALUE == IDEMIP_ICMP6_ND_OPT_HDR_LEN,
                    "an RFC 4861 sec 4.6 option's value starts where its Type and Length end");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ND_OPT_OFF_PREFIX + IDEMIP_IP6_ADDR_LEN ==
                        (IDEMIP_ICMP6_ND_OPT_PREFIX_LEN << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT),
                    "RFC 4861 sec 4.6.2 gives Prefix Information a Length of 4, which is 32 octets");
EMBED_STATIC_ASSERT(IDEMIP_ICMP6_ND_OPT_OFF_MTU + 4u == (IDEMIP_ICMP6_ND_OPT_MTU_LEN << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT),
                    "RFC 4861 sec 4.6.4 gives MTU a Length of 1, which is 8 octets");

/** @brief One message access. */
typedef struct
{
    const embed_u8 *m;        /**< The message, option region or address a read walks. */
    embed_u8 *w;              /**< The message a build writes into. */
    const embed_u8 *invoking; /**< The packet that caused an error, quoted into the message. */
    const embed_u8 *data;     /**< Echo data carried through into a reply. */
    const embed_u8 *src;      /**< Source address, for the sec 8.1 pseudo-header. */
    const embed_u8 *dst;      /**< Destination address, the same. */
    embed_word len;           /**< Octets the sum spans, or the option region's length. */
    embed_word invoking_len;  /**< Octets of the invoking packet offered for the quote. */
    embed_word data_len;      /**< Octets of echo data. */
    embed_u32 word;           /**< The 32 bits at offset 4: Unused, MTU or Pointer. */
    embed_u16 id;             /**< Identifier a build writes. */
    embed_u16 seq;            /**< Sequence Number a build writes. */
    embed_u8 type;            /**< Type a build writes, or the one a class test asks about. */
    embed_u8 code;            /**< Code a build writes. */
    embed_u8 bit;             /**< The RFC 5175 sec 4 number of a Router Advertisement flag. */
} Icmp6Ctx;

// --- reading a message -----------------------------------------------------

/** @brief Type. */
EMBED_INLINE embed_u8 icmp6_type(const Icmp6Ctx *c)
{
    return c->m[IDEMIP_ICMP6_OFF_TYPE];
}

/** @brief Code; its meaning depends on the type. */
EMBED_INLINE embed_u8 icmp6_code(const Icmp6Ctx *c)
{
    return c->m[IDEMIP_ICMP6_OFF_CODE];
}

/** @brief Checksum as carried. */
EMBED_INLINE embed_u16 icmp6_cksum(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_CKSUM,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief True for types 128 through 255, which are informational rather than errors. */
EMBED_INLINE embed_bool icmp6_is_informational(const Icmp6Ctx *c)
{
    return (c->m[IDEMIP_ICMP6_OFF_TYPE] & IDEMIP_ICMP6_INFORMATIONAL) != 0u;
}

/** @brief Identifier (echo request and echo reply). */
EMBED_INLINE embed_u16 icmp6_id(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_ID,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Sequence Number (echo request and echo reply). */
EMBED_INLINE embed_u16 icmp6_seq(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_SEQ,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief MTU of the next-hop link (Packet Too Big). */
EMBED_INLINE embed_u32 icmp6_mtu(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_MTU,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Octet offset within the invoking packet where the fault was found (Parameter Problem). */
EMBED_INLINE embed_u32 icmp6_pointer(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_POINTER,
                                 .width = MMGR_ENDIAN_32);
}

// --- which sub-protocol a type belongs to ----------------------------------

/** @brief True for the five types RFC 4861 sec 4 defines. */
EMBED_INLINE embed_bool icmp6_is_nd(const Icmp6Ctx *c)
{
    return (c->type >= (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT && c->type <= (embed_u8)IDEMIP_ICMP6_REDIRECT)
               ? EMBED_TRUE
               : EMBED_FALSE;
}

/** @brief True for the three types RFC 2710 sec 3.1 defines. */
EMBED_INLINE embed_bool icmp6_is_mld(const Icmp6Ctx *c)
{
    return (c->type >= (embed_u8)IDEMIP_ICMP6_MLD_QUERY && c->type <= (embed_u8)IDEMIP_ICMP6_MLD_DONE) ? EMBED_TRUE
                                                                                                       : EMBED_FALSE;
}

/**
 * @brief The octets a message of this type carries before its options, and zero for a type that has
 * none.
 *
 * RFC 4861 sec 4.1 through sec 4.5 fix one length per type, which is also the shortest such a
 * message can be: sec 6.1.1 refuses a Router Solicitation under "8 or more octets" and sec 6.1.2 a
 * Router Advertisement under "16 or more octets".
 */
EMBED_INLINE embed_word icmp6_nd_hdr_len(const Icmp6Ctx *c)
{
    switch (c->type)
    {
    case IDEMIP_ICMP6_ROUTER_SOLICIT:
        return IDEMIP_ICMP6_RS_HDR_LEN;
    case IDEMIP_ICMP6_ROUTER_ADVERT:
        return IDEMIP_ICMP6_RA_HDR_LEN;
    case IDEMIP_ICMP6_NEIGHBOR_SOLICIT:
        return IDEMIP_ICMP6_NS_HDR_LEN;
    case IDEMIP_ICMP6_NEIGHBOR_ADVERT:
        return IDEMIP_ICMP6_NA_HDR_LEN;
    case IDEMIP_ICMP6_REDIRECT:
        return IDEMIP_ICMP6_RD_HDR_LEN;
    default:
        return 0u;
    }
}

// --- the MLD body (RFC 2710 sec 3) -----------------------------------------

/** @brief Maximum Response Delay, milliseconds (RFC 2710 sec 3.4). */
EMBED_INLINE embed_u16 icmp6_mld_max_resp(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_MLD_MAX_RESP,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief The Multicast Address, where it lies (RFC 2710 sec 3.6). */
EMBED_INLINE const embed_u8 *icmp6_mld_group(const Icmp6Ctx *c)
{
    return c->m + IDEMIP_ICMP6_OFF_MLD_GROUP;
}

// --- the MLDv2 Query body (RFC 9777 sec 5.1) -------------------------------

/**
 * @brief The Maximum Response Delay in milliseconds, out of the Maximum Response Code.
 *
 * RFC 9777 sec 5.1.3: "If Maximum Response Code < 32768, Maximum Response Delay = Maximum Response
 * Code". At or above it the code is "|1| exp | mant |", three bits of exp and twelve of mant, and
 * "Maximum Response Delay = (mant | 0x1000) << (exp+3)". The largest result is 0x1FFF << 10, which a
 * 32-bit word holds.
 */
EMBED_INLINE embed_u32 icmp6_mld2_max_resp_ms(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    const embed_u32 code = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                 .src = c->m + IDEMIP_ICMP6_OFF_MLD_MAX_RESP, .width = MMGR_ENDIAN_16);
    if (code < IDEMIP_ICMP6_MLD2_CODE_EXP)
    {
        return code;
    }
    const embed_u32 exp = (code >> 12) & 0x07u;
    const embed_u32 mant = code & 0x0FFFu;
    return (mant | 0x1000u) << (exp + 3u);
}

/** @brief The Querier's Robustness Variable, zero when the Querier's exceeds 7 (RFC 9777 sec 5.1.8). */
EMBED_INLINE embed_u8 icmp6_mld2_qrv(const Icmp6Ctx *c)
{
    // Explicit cast narrows the masked octet, which holds three bits.
    return (embed_u8)(c->m[IDEMIP_ICMP6_OFF_MLD2_FLAGS] & IDEMIP_ICMP6_MLD2_QRV_MASK);
}

/**
 * @brief The Querier's Query Interval in seconds, out of the QQIC.
 *
 * RFC 9777 sec 5.1.9: "If QQIC < 128, QQI = QQIC". At or above it the code is "|1| exp | mant |",
 * three bits of exp and four of mant, and "QQI = (mant | 0x10) << (exp + 3)".
 */
EMBED_INLINE embed_u32 icmp6_mld2_qqi_s(const Icmp6Ctx *c)
{
    const embed_u32 code = c->m[IDEMIP_ICMP6_OFF_MLD2_QQIC];
    if (code < IDEMIP_ICMP6_MLD2_QQIC_EXP)
    {
        return code;
    }
    const embed_u32 exp = (code >> 4) & 0x07u;
    const embed_u32 mant = code & 0x0Fu;
    return (mant | 0x10u) << (exp + 3u);
}

/** @brief Number of Sources (N): it "specifies how many source addresses are present in the Query" (sec 5.1.10). */
EMBED_INLINE embed_u16 icmp6_mld2_nsrc(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_MLD2_NSRC,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief The first Source Address, where it lies, with the others behind it (sec 5.1.11). */
EMBED_INLINE const embed_u8 *icmp6_mld2_sources(const Icmp6Ctx *c)
{
    return c->m + IDEMIP_ICMP6_OFF_MLD2_SOURCES;
}

// --- the Neighbor Discovery bodies (RFC 4861 sec 4.1 through sec 4.5) ------

/**
 * @brief The Target Address of a Neighbor Solicitation, Neighbor Advertisement or Redirect, where it
 * lies.
 *
 * RFC 4861 sec 4.3, sec 4.4 and sec 4.5 all put it at the same offset.
 */
EMBED_INLINE const embed_u8 *icmp6_nd_target(const Icmp6Ctx *c)
{
    return c->m + IDEMIP_ICMP6_OFF_NS_TARGET;
}

/** @brief The Destination Address a Redirect names (RFC 4861 sec 4.5). */
EMBED_INLINE const embed_u8 *icmp6_rd_dest(const Icmp6Ctx *c)
{
    return c->m + IDEMIP_ICMP6_OFF_RD_DEST;
}

/** @brief The R, S and O bits of a Neighbor Advertisement (RFC 4861 sec 4.4). */
EMBED_INLINE embed_u8 icmp6_na_flags(const Icmp6Ctx *c)
{
    return c->m[IDEMIP_ICMP6_OFF_NA_FLAGS];
}

/** @brief Cur Hop Limit (RFC 4861 sec 4.2). */
EMBED_INLINE embed_u8 icmp6_ra_cur_hop(const Icmp6Ctx *c)
{
    return c->m[IDEMIP_ICMP6_OFF_RA_CUR_HOP];
}

/** @brief The M and O bits of a Router Advertisement (RFC 4861 sec 4.2). */
EMBED_INLINE embed_u8 icmp6_ra_flags(const Icmp6Ctx *c)
{
    return c->m[IDEMIP_ICMP6_OFF_RA_FLAGS];
}

/** @brief Router Lifetime, seconds (RFC 4861 sec 4.2). */
EMBED_INLINE embed_u16 icmp6_ra_lifetime(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_RA_LIFETIME,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Reachable Time, milliseconds (RFC 4861 sec 4.2). */
EMBED_INLINE embed_u32 icmp6_ra_reachable(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_RA_REACHABLE,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Retrans Timer, milliseconds (RFC 4861 sec 4.2). */
EMBED_INLINE embed_u32 icmp6_ra_retrans(const Icmp6Ctx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP6_OFF_RA_RETRANS,
                                 .width = MMGR_ENDIAN_32);
}

// --- the Neighbor Discovery option format (RFC 4861 sec 4.6) ---------------

/** @brief An option's Type (RFC 4861 sec 4.6). */
EMBED_INLINE embed_u8 icmp6_nd_opt_type(const Icmp6Ctx *c)
{
    return c->m[IDEMIP_ICMP6_ND_OPT_OFF_TYPE];
}

/**
 * @brief An option's length in octets, its Length field shifted up three.
 *
 * RFC 4861 sec 4.6: "The length of the option (including the type and length fields) in units of 8
 * octets." Zero for a Length of zero, which sec 4.6 makes the whole packet's fault.
 */
EMBED_INLINE embed_word icmp6_nd_opt_len(const Icmp6Ctx *c)
{
    return (embed_word)c->m[IDEMIP_ICMP6_ND_OPT_OFF_LEN] << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT;
}

/**
 * @brief Every option in the region closes inside it and none has Length zero.
 *
 * RFC 4861 sec 4.6: "Nodes MUST silently discard an ND packet that contains an option with length
 * zero." An option whose Length runs past the message end is the same refusal, since the octets it
 * names are not there to read.
 */
EMBED_INLINE embed_bool icmp6_nd_opts_ok(const Icmp6Ctx *c)
{
    const embed_u8 *opts = c->m;
    const embed_word len = c->len;
    embed_word at = 0u;
    while (at != len)
    {
        if (len - at < (embed_word)IDEMIP_ICMP6_ND_OPT_HDR_LEN)
        {
            return EMBED_FALSE;
        }
        embed_word step = idemip_icmp6_nd_opt_len(opts + at);
        if (step == 0u || step > len - at)
        {
            return EMBED_FALSE;
        }
        at += step;
    }
    return EMBED_TRUE;
}

#if IDEMIP_ENABLE_ND6_RA_FLAGS
/**
 * @brief The octet that holds flag @c bit of the RFC 5175 option, or 0 where the message has no such option.
 *
 * RFC 5175 sec 4: a receiver "MUST ignore all instances of the option except the first one encountered in the
 * Router Advertisement message." The caller has proved that each option closes in the message, and that no
 * Length is zero.
 */
// RFC 5175 sec 4: "The length MUST be checked when processing the option in order to allow for future expansion of this
// option." RFC 5175 sec 4: "MUST ignore any unrecognized data, and MUST be able to recognize the specific length in
// order to skip over unrecognized bits."
EMBED_INLINE embed_u8 icmp6_ra_flags_ext(const Icmp6Ctx *c)
{
    embed_word at = (embed_word)IDEMIP_ICMP6_RA_HDR_LEN;
    while (at != c->len)
    {
        const embed_u8 *const option = c->m + at;
        if (option[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] == (embed_u8)IDEMIP_ICMP6_ND_OPT_RA_FLAGS)
        {
            return option[IDEMIP_ICMP6_ND_OPT_OFF_VALUE + ((c->bit - IDEMIP_ICMP6_RA_BIT_EXT) >> 3)];
        }
        at += idemip_icmp6_nd_opt_len(option);
    }
    return 0u;
}
#endif

/**
 * @brief One flag of a Router Advertisement by its RFC 5175 sec 4 number, the leftmost bit of an octet first.
 *
 * RFC 5175 sec 4: a receiver "MUST ignore the option if it occurs in a message other than a Router
 * Advertisement." RFC 4861 sec 6.1.2 discards a message whose options do not close.
 */
// RFC 5175 sec 4: "MUST ignore the option if the Length is less than 1."
// RFC 5175 sec 4: "MUST ignore any unknown flag bits."
EMBED_INLINE embed_bool icmp6_ra_flag(const Icmp6Ctx *c)
{
    if (c->len < (embed_word)IDEMIP_ICMP6_RA_HDR_LEN || c->bit > IDEMIP_ICMP6_RA_BIT_MAX ||
        c->m[IDEMIP_ICMP6_OFF_TYPE] != (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT ||
        !idemip_icmp6_nd_opts_ok(c->m + IDEMIP_ICMP6_RA_HDR_LEN, c->len - (embed_word)IDEMIP_ICMP6_RA_HDR_LEN))
    {
        return EMBED_FALSE;
    }
    embed_u8 flags = 0u;
    if (c->bit < IDEMIP_ICMP6_RA_BIT_EXT)
    {
        flags = c->m[IDEMIP_ICMP6_OFF_RA_FLAGS];
    }
#if IDEMIP_ENABLE_ND6_RA_FLAGS
    else
    {
        flags = icmp6_ra_flags_ext(c);
    }
#endif
    return ((flags & (0x80u >> (c->bit & 7u))) != 0u) ? EMBED_TRUE : EMBED_FALSE;
}

// --- building a message (RFC 4443 sec 3 and sec 4) -------------------------

/** @brief Type, Code, and a zero Checksum: the three fields sec 2.1 puts at the head of every message. */
EMBED_INLINE void icmp6_hdr_write(const Icmp6Ctx *c)
{
    c->w[IDEMIP_ICMP6_OFF_TYPE] = c->type;
    c->w[IDEMIP_ICMP6_OFF_CODE] = c->code;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
}

/**
 * @brief Octets of the invoking packet that an error message carries.
 *
 * RFC 4443 sec 2.4 (c): "Every ICMPv6 error message (type < 128) MUST include as much of the IPv6
 * offending (invoking) packet (the packet that caused the error) as possible without making the
 * error message packet exceed the minimum IPv6 MTU". Anything longer is truncated to what is left
 * of the 1280 once the IPv6 header and these eight octets are counted.
 */
EMBED_INLINE embed_word icmp6_err_quote_len(const Icmp6Ctx *c)
{
    return (c->invoking_len > (embed_word)IDEMIP_ICMP6_ERR_QUOTE_MAX) ? (embed_word)IDEMIP_ICMP6_ERR_QUOTE_MAX
                                                                      : c->invoking_len;
}

/**
 * @brief An error message: the three head fields, the type's 32-bit field, then the clamped quote.
 * @param c The build. @c word is what sec 3 puts at offset 4 for this type: Unused for Destination
 *          Unreachable and Time Exceeded, MTU for Packet Too Big, Pointer for Parameter Problem.
 * @return Bytes written, IDEMIP_ICMP6_ERR_HDR_LEN plus the quote.
 *
 * The invoking packet points at the IPv6 header of the packet that caused the error, and must not
 * overlap the message being built.
 */
EMBED_INLINE embed_word icmp6_err_build(const Icmp6Ctx *c)
{
    embed_word quote = idemip_icmp6_err_quote_len(c->invoking_len);
    idemip_icmp6_hdr_write(c->w, c->type, c->code);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP6_OFF_BODY, .val = c->word,
               .width = MMGR_ENDIAN_32);
    if (quote != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ICMP6_ERR_HDR_LEN, .at = c->invoking, .size = quote);
    }
    return (embed_word)IDEMIP_ICMP6_ERR_HDR_LEN + quote;
}

/** @brief Destination Unreachable, sec 3.1: Type 1, one of Codes 0 through 6, Unused zero. */
EMBED_INLINE embed_word icmp6_dest_unreach(const Icmp6Ctx *c)
{
    return idemip_icmp6_err_build(c->w, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, c->code, 0u, c->invoking,
                                  c->invoking_len);
}

/**
 * @brief Packet Too Big, sec 3.2: Type 2, Code 0, and the MTU, "The Maximum Transmission Unit of the
 * next-hop link".
 */
EMBED_INLINE embed_word icmp6_packet_too_big(const Icmp6Ctx *c)
{
    return idemip_icmp6_err_build(c->w, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB, c->word,
                                  c->invoking, c->invoking_len);
}

/** @brief Time Exceeded, sec 3.3: Type 3, Code 0 or 1, Unused zero. */
EMBED_INLINE embed_word icmp6_time_exceeded(const Icmp6Ctx *c)
{
    return idemip_icmp6_err_build(c->w, (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, c->code, 0u, c->invoking,
                                  c->invoking_len);
}

/**
 * @brief Parameter Problem, sec 3.4: Type 4, one of Codes 0 through 2, and the pointer, which
 * "Identifies the octet offset within the invoking packet where the error was detected".
 */
EMBED_INLINE embed_word icmp6_param_problem(const Icmp6Ctx *c)
{
    return idemip_icmp6_err_build(c->w, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, c->code, c->word, c->invoking,
                                  c->invoking_len);
}

/**
 * @brief Echo Reply, sec 4.2: Type 129, Code 0, the request's Identifier and Sequence Number, and
 * its data.
 * @return Bytes written, IDEMIP_ICMP6_ECHO_HDR_LEN plus the data length.
 *
 * RFC 4443 sec 4.2: the Identifier and Sequence Number are "from the invoking Echo Request message",
 * and "The data received in the ICMPv6 Echo Request message MUST be returned entirely and unmodified
 * in the ICMPv6 Echo Reply message". The data is IDEMIP_ICMP6_ECHO_HDR_LEN into the request and must
 * not overlap the message being built. Sec 4.1 allows "Zero or more octets", so it may be empty.
 */
EMBED_INLINE embed_word icmp6_echo_reply(const Icmp6Ctx *c)
{
    idemip_icmp6_hdr_write(c->w, (embed_u8)IDEMIP_ICMP6_ECHO_REPLY, IDEMIP_ICMP6_CODE_ECHO);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP6_OFF_ID, .val = c->id,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP6_OFF_SEQ, .val = c->seq,
               .width = MMGR_ENDIAN_16);
    if (c->data_len != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = c->w + IDEMIP_ICMP6_ECHO_HDR_LEN, .at = c->data,
                   .size = c->data_len);
    }
    return (embed_word)IDEMIP_ICMP6_ECHO_HDR_LEN + c->data_len;
}

/**
 * @brief The checksum to write over the message, between the two addresses.
 *
 * RFC 4443 sec 2.3: "the 16-bit one's complement of the one's complement sum of the entire ICMPv6
 * message, starting with the ICMPv6 message type field, and prepended with a 'pseudo-header' of
 * IPv6 header fields... The Next Header value used in the pseudo-header is 58."
 *
 * The caller zeroes the checksum field first. Unlike RFC 792, the addresses are covered, because
 * IPv6 carries no header checksum of its own.
 */
EMBED_INLINE embed_u16 icmp6_cksum_compute(const Icmp6Ctx *c)
{
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, c->src, c->dst, (embed_u32)c->len, IDEMIP_IP6_NH_ICMPV6);
    return idemip_cksum_final(idemip_cksum_accum(sum, c->m, c->len));
}

/* The namespaces are tables of function pointers with the caller's argument lists in their types,
   so these are what they point at. Each builds the context and hands it to the body above. */

embed_u8 idemip_icmp6_type(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_type, Icmp6Ctx, .m = m);
}

embed_u8 idemip_icmp6_code(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_code, Icmp6Ctx, .m = m);
}

embed_u16 idemip_icmp6_cksum(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_cksum, Icmp6Ctx, .m = m);
}

embed_bool idemip_icmp6_is_informational(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_is_informational, Icmp6Ctx, .m = m);
}

embed_u16 idemip_icmp6_id(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_id, Icmp6Ctx, .m = m);
}

embed_u16 idemip_icmp6_seq(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_seq, Icmp6Ctx, .m = m);
}

embed_u32 idemip_icmp6_mtu(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mtu, Icmp6Ctx, .m = m);
}

embed_u32 idemip_icmp6_pointer(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_pointer, Icmp6Ctx, .m = m);
}

embed_bool idemip_icmp6_is_nd(embed_u8 type)
{
    return EMBED_CALL(icmp6_is_nd, Icmp6Ctx, .type = type);
}

embed_bool idemip_icmp6_is_mld(embed_u8 type)
{
    return EMBED_CALL(icmp6_is_mld, Icmp6Ctx, .type = type);
}

embed_word idemip_icmp6_nd_hdr_len(embed_u8 type)
{
    return EMBED_CALL(icmp6_nd_hdr_len, Icmp6Ctx, .type = type);
}

embed_u16 idemip_icmp6_mld_max_resp(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mld_max_resp, Icmp6Ctx, .m = m);
}

const embed_u8 *idemip_icmp6_mld_group(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mld_group, Icmp6Ctx, .m = m);
}

embed_u32 idemip_icmp6_mld2_max_resp_ms(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mld2_max_resp_ms, Icmp6Ctx, .m = m);
}

embed_u8 idemip_icmp6_mld2_qrv(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mld2_qrv, Icmp6Ctx, .m = m);
}

embed_u32 idemip_icmp6_mld2_qqi_s(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mld2_qqi_s, Icmp6Ctx, .m = m);
}

embed_u16 idemip_icmp6_mld2_nsrc(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mld2_nsrc, Icmp6Ctx, .m = m);
}

const embed_u8 *idemip_icmp6_mld2_sources(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_mld2_sources, Icmp6Ctx, .m = m);
}

const embed_u8 *idemip_icmp6_nd_target(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_nd_target, Icmp6Ctx, .m = m);
}

const embed_u8 *idemip_icmp6_rd_dest(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_rd_dest, Icmp6Ctx, .m = m);
}

embed_u8 idemip_icmp6_na_flags(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_na_flags, Icmp6Ctx, .m = m);
}

embed_u8 idemip_icmp6_ra_cur_hop(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_ra_cur_hop, Icmp6Ctx, .m = m);
}

embed_u8 idemip_icmp6_ra_flags(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_ra_flags, Icmp6Ctx, .m = m);
}

embed_u16 idemip_icmp6_ra_lifetime(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_ra_lifetime, Icmp6Ctx, .m = m);
}

embed_u32 idemip_icmp6_ra_reachable(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_ra_reachable, Icmp6Ctx, .m = m);
}

embed_u32 idemip_icmp6_ra_retrans(const embed_u8 *m)
{
    return EMBED_CALL(icmp6_ra_retrans, Icmp6Ctx, .m = m);
}

embed_bool idemip_icmp6_ra_flag(const embed_u8 *m, embed_word len, embed_u8 bit)
{
    return EMBED_CALL(icmp6_ra_flag, Icmp6Ctx, .m = m, .len = len, .bit = bit);
}

embed_u8 idemip_icmp6_nd_opt_type(const embed_u8 *o)
{
    return EMBED_CALL(icmp6_nd_opt_type, Icmp6Ctx, .m = o);
}

embed_word idemip_icmp6_nd_opt_len(const embed_u8 *o)
{
    return EMBED_CALL(icmp6_nd_opt_len, Icmp6Ctx, .m = o);
}

embed_bool idemip_icmp6_nd_opts_ok(const embed_u8 *opts, embed_word len)
{
    return EMBED_CALL(icmp6_nd_opts_ok, Icmp6Ctx, .m = opts, .len = len);
}

void idemip_icmp6_hdr_write(embed_u8 *m, embed_u8 type, embed_u8 code)
{
    EMBED_CALL(icmp6_hdr_write, Icmp6Ctx, .w = m, .type = type, .code = code);
}

embed_word idemip_icmp6_err_quote_len(embed_word invoking_len)
{
    return EMBED_CALL(icmp6_err_quote_len, Icmp6Ctx, .invoking_len = invoking_len);
}

embed_word idemip_icmp6_err_build(embed_u8 *m, embed_u8 type, embed_u8 code, embed_u32 word, const embed_u8 *invoking,
                                  embed_word invoking_len)
{
    return EMBED_CALL(icmp6_err_build, Icmp6Ctx, .w = m, .type = type, .code = code, .word = word, .invoking = invoking,
                      .invoking_len = invoking_len);
}

embed_word idemip_icmp6_dest_unreach_build(embed_u8 *m, embed_u8 code, const embed_u8 *invoking,
                                           embed_word invoking_len)
{
    return EMBED_CALL(icmp6_dest_unreach, Icmp6Ctx, .w = m, .code = code, .invoking = invoking,
                      .invoking_len = invoking_len);
}

embed_word idemip_icmp6_packet_too_big_build(embed_u8 *m, embed_u32 mtu, const embed_u8 *invoking,
                                             embed_word invoking_len)
{
    return EMBED_CALL(icmp6_packet_too_big, Icmp6Ctx, .w = m, .word = mtu, .invoking = invoking,
                      .invoking_len = invoking_len);
}

embed_word idemip_icmp6_time_exceeded_build(embed_u8 *m, embed_u8 code, const embed_u8 *invoking,
                                            embed_word invoking_len)
{
    return EMBED_CALL(icmp6_time_exceeded, Icmp6Ctx, .w = m, .code = code, .invoking = invoking,
                      .invoking_len = invoking_len);
}

embed_word idemip_icmp6_param_problem_build(embed_u8 *m, embed_u8 code, embed_u32 pointer, const embed_u8 *invoking,
                                            embed_word invoking_len)
{
    return EMBED_CALL(icmp6_param_problem, Icmp6Ctx, .w = m, .code = code, .word = pointer, .invoking = invoking,
                      .invoking_len = invoking_len);
}

embed_word idemip_icmp6_echo_reply_build(embed_u8 *m, embed_u16 id, embed_u16 seq, const embed_u8 *data,
                                         embed_word data_len)
{
    return EMBED_CALL(icmp6_echo_reply, Icmp6Ctx, .w = m, .id = id, .seq = seq, .data = data, .data_len = data_len);
}

embed_word idemip_icmp6_neighbor_solicit_build(embed_u8 *m, const embed_u8 *target, const embed_u8 *lladdr)
{
    idemip_icmp6_hdr_write(m, (embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_NS_RESERVED, .val = 0u,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = m + IDEMIP_ICMP6_OFF_NS_TARGET, .src = target,
               .bytes = IDEMIP_IP6_ADDR_LEN);
    if (lladdr == EMBED_NULL)
    {
        return IDEMIP_ICMP6_NS_HDR_LEN;
    }
    embed_u8 *const option = m + IDEMIP_ICMP6_NS_HDR_LEN;
    option[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ND_OPT_SLLA;
    option[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 1u;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = option + IDEMIP_ICMP6_ND_OPT_OFF_LLADDR, .src = lladdr,
               .bytes = IDEMIP_MAC_LEN);
    return IDEMIP_ICMP6_NS_HDR_LEN + (1u << IDEMIP_ICMP6_ND_OPT_UNIT_SHIFT);
}

embed_u16 idemip_icmp6_cksum_compute(const embed_u8 *m, embed_word len, const embed_u8 *src, const embed_u8 *dst)
{
    return EMBED_CALL(icmp6_cksum_compute, Icmp6Ctx, .m = m, .len = len, .src = src, .dst = dst);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
