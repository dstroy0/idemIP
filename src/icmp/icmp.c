// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmp.c
 * @brief Internet control messages, RFC 792, read out of the caller's bytes and written into them.
 *
 * Every entry below takes one parameter, a pointer to IcmpCtx. A message access is the octets and,
 * when it writes, the fields going into them, so those are one context.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/icmp/icmp.h"
#include "src/icmp/icmp_defines.h" // the RFC 792 message layout, which this file is the first user of
#include "src/ip/ipv4_defines.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief One message access. */
typedef struct
{
    const embed_u8 *m; /**< The message a read takes its fields out of, or an internet header. */
    embed_u8 *w;       /**< The message a build writes into. */
    embed_word len;    /**< Octets the whole message occupies, which the checksum covers. */
    embed_u32 word;    /**< The 32 bits at IDEMIP_ICMP_OFF_UNUSED an error carries. */
    embed_u16 id;      /**< Identifier a build writes. */
    embed_u16 seq;     /**< Sequence Number a build writes. */
    embed_u8 type;     /**< Type a build writes. */
    embed_u8 code;     /**< Code a build writes. */
    embed_u8 pointer;  /**< The faulting octet a parameter problem reports. */
} IcmpCtx;

// --- reading a received message --------------------------------------------

/** @brief Type. */
EMBED_INLINE embed_u8 icmp_type(const IcmpCtx *c)
{
    return c->m[IDEMIP_ICMP_OFF_TYPE];
}

/** @brief Code; its meaning depends on the type. */
EMBED_INLINE embed_u8 icmp_code(const IcmpCtx *c)
{
    return c->m[IDEMIP_ICMP_OFF_CODE];
}

/** @brief Checksum as carried. */
EMBED_INLINE embed_u16 icmp_cksum(const IcmpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP_OFF_CKSUM,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Identifier (echo and echo reply). */
EMBED_INLINE embed_u16 icmp_id(const IcmpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP_OFF_ID,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Sequence Number (echo and echo reply). */
EMBED_INLINE embed_u16 icmp_seq(const IcmpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP_OFF_SEQ,
                                 .width = MMGR_ENDIAN_16);
}

/** @brief Pointer: the octet of the original header the fault was found at (parameter problem). */
EMBED_INLINE embed_u8 icmp_pointer(const IcmpCtx *c)
{
    return c->m[IDEMIP_ICMP_OFF_POINTER];
}

/** @brief Gateway Internet Address (redirect). */
EMBED_INLINE embed_u32 icmp_gateway(const IcmpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP_OFF_GATEWAY,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Originate Timestamp (timestamp and timestamp reply). */
EMBED_INLINE embed_u32 icmp_orig_ts(const IcmpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP_OFF_ORIG_TS,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Receive Timestamp (timestamp reply). */
EMBED_INLINE embed_u32 icmp_recv_ts(const IcmpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP_OFF_RECV_TS,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief Transmit Timestamp (timestamp reply). */
EMBED_INLINE embed_u32 icmp_xmit_ts(const IcmpCtx *c)
{
    // Explicit cast narrows the read to its width.
    return (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = c->m + IDEMIP_ICMP_OFF_XMIT_TS,
                                 .width = MMGR_ENDIAN_32);
}

/** @brief The quoted datagram an error message carries: its internet header, then its data. */
EMBED_INLINE const embed_u8 *icmp_quote(const IcmpCtx *c)
{
    return c->m + IDEMIP_ICMP_OFF_QUOTE;
}

/**
 * @brief True for the five types RFC 1122 sec 3.2.2 groups as errors.
 *
 * "ICMP error messages: Destination Unreachable, Redirect, Source Quench, Time Exceeded, Parameter
 * Problem." The remaining types are queries. Unlike RFC 4443 no bit sorts them, so the type is
 * matched against the list.
 */
EMBED_INLINE embed_bool icmp_is_error(const IcmpCtx *c)
{
    switch (c->m[IDEMIP_ICMP_OFF_TYPE])
    {
    case IDEMIP_ICMP_DEST_UNREACHABLE:
    case IDEMIP_ICMP_SOURCE_QUENCH:
    case IDEMIP_ICMP_REDIRECT:
    case IDEMIP_ICMP_TIME_EXCEEDED:
    case IDEMIP_ICMP_PARAMETER_PROBLEM:
        return EMBED_TRUE;
    default:
        return EMBED_FALSE;
    }
}

/**
 * @brief The checksum to write over the message.
 *
 * RFC 792: "The checksum is the 16-bit ones's complement of the one's complement sum of the ICMP
 * message starting with the ICMP Type. For computing the checksum, the checksum field should be
 * zero. If the total length is odd, the received data is padded with one octet of zeros for
 * computing the checksum."
 *
 * No pseudo-header: unlike UDP and TCP, this covers the message alone.
 */
EMBED_INLINE embed_u16 icmp_cksum_compute(const IcmpCtx *c)
{
    return idemip_cksum(c->m, c->len);
}

// --- writing a message -----------------------------------------------------

/**
 * @brief Write an echo or echo reply head, then its checksum over the whole message.
 *
 * RFC 792, Echo or Echo Reply: Type, Code 0, Checksum, Identifier, Sequence Number, then Data. The
 * data sits at IDEMIP_ICMP_ECHO_HDR_LEN and the length counts it.
 */
EMBED_INLINE void icmp_build_echo(const IcmpCtx *c)
{
    c->w[IDEMIP_ICMP_OFF_TYPE] = c->type;
    c->w[IDEMIP_ICMP_OFF_CODE] = IDEMIP_ICMP_CODE_ECHO;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP_OFF_ID, .val = c->id, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP_OFF_SEQ, .val = c->seq,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP_OFF_CKSUM,
               .val = idemip_icmp_cksum_compute(c->w, c->len), .width = MMGR_ENDIAN_16);
}

/**
 * @brief Turn the echo message into its reply, in place.
 *
 * RFC 792, Echo or Echo Reply: "To form an echo reply message, the source and destination addresses
 * are simply reversed, the type code changed to 0, and the checksum recomputed." The addresses are
 * the internet header's; this writes the ICMP message alone. The identifier, the sequence number and
 * the data are carried through. RFC 792: "The data received in the echo message must be returned in
 * the echo reply message." RFC 1122 sec 3.2.2.6: "Data received in an ICMP Echo
 * Request MUST be entirely included in the resulting Echo Reply."
 */
EMBED_INLINE void icmp_echo_reply(const IcmpCtx *c)
{
    idemip_icmp_build_echo(c->w, (embed_u8)IDEMIP_ICMP_ECHO_REPLY, idemip_icmp_id(c->w), idemip_icmp_seq(c->w), c->len);
}

/**
 * @brief Write an error message head, then its checksum over the whole message.
 *
 * The word is the 32 bits at IDEMIP_ICMP_OFF_UNUSED: zero for the types RFC 792 labels the field
 * unused, the Pointer in the top octet for parameter problem, the Gateway Internet Address for
 * redirect. The quoted datagram sits at IDEMIP_ICMP_OFF_QUOTE and the length counts it.
 */
EMBED_INLINE void icmp_build_error(const IcmpCtx *c)
{
    c->w[IDEMIP_ICMP_OFF_TYPE] = c->type;
    c->w[IDEMIP_ICMP_OFF_CODE] = c->code;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP_OFF_UNUSED, .val = c->word,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = c->w + IDEMIP_ICMP_OFF_CKSUM,
               .val = idemip_icmp_cksum_compute(c->w, c->len), .width = MMGR_ENDIAN_16);
}

/**
 * @brief Write a destination unreachable message, type 3.
 *
 * RFC 1122 sec 3.2.2.1: "A host SHOULD generate Destination Unreachable messages with code: 2
 * (Protocol Unreachable), when the designated transport protocol is not supported; or 3 (Port
 * Unreachable), when the designated transport protocol (e.g., UDP) is unable to demultiplex the
 * datagram but has no protocol mechanism to inform the sender."
 */
EMBED_INLINE void icmp_dest_unreachable(const IcmpCtx *c)
{
    idemip_icmp_build_error(c->w, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, c->code, 0u, c->len);
}

/**
 * @brief Write a time exceeded message, type 11.
 *
 * RFC 792: "If a host reassembling a fragmented datagram cannot complete the reassembly due to
 * missing fragments within its time limit it discards the datagram, and it may send a time exceeded
 * message", which is code 1.
 */
EMBED_INLINE void icmp_time_exceeded(const IcmpCtx *c)
{
    idemip_icmp_build_error(c->w, (embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, c->code, 0u, c->len);
}

/**
 * @brief Write a parameter problem message, type 12, faulting the pointed octet.
 *
 * RFC 792: "The pointer identifies the octet of the original datagram's header where the error was
 * detected", and it is the top octet of the word at offset 4.
 */
EMBED_INLINE void icmp_parameter_problem(const IcmpCtx *c)
{
    idemip_icmp_build_error(c->w, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, c->code,
                            (embed_u32)c->pointer << IDEMIP_ICMP_POINTER_SHIFT, c->len);
}

/**
 * @brief Bytes an error message quoting the datagram whose internet header is given occupies.
 *
 * The error head, then the quoted header of IHL 32-bit words (RFC 791 sec 3.1), then eight octets of
 * its data.
 */
EMBED_INLINE embed_word icmp_err_len(const IcmpCtx *c)
{
    // Explicit cast narrows a length of 76 octets at most.
    return (embed_word)(IDEMIP_ICMP_ERR_HDR_LEN + ((embed_u32)idemip_ip4_ihl(c->m) << IDEMIP_IP4_IHL_SHIFT) +
                        IDEMIP_ICMP_ERR_QUOTE_DATA);
}

/* The namespaces are tables of function pointers with the caller's argument lists in their types,
   so these are what they point at. Each builds the context and hands it to the body above. */

embed_u8 idemip_icmp_type(const embed_u8 *m)
{
    return EMBED_CALL(icmp_type, IcmpCtx, .m = m);
}

embed_u8 idemip_icmp_code(const embed_u8 *m)
{
    return EMBED_CALL(icmp_code, IcmpCtx, .m = m);
}

embed_u16 idemip_icmp_cksum(const embed_u8 *m)
{
    return EMBED_CALL(icmp_cksum, IcmpCtx, .m = m);
}

embed_u16 idemip_icmp_id(const embed_u8 *m)
{
    return EMBED_CALL(icmp_id, IcmpCtx, .m = m);
}

embed_u16 idemip_icmp_seq(const embed_u8 *m)
{
    return EMBED_CALL(icmp_seq, IcmpCtx, .m = m);
}

embed_u8 idemip_icmp_pointer(const embed_u8 *m)
{
    return EMBED_CALL(icmp_pointer, IcmpCtx, .m = m);
}

embed_u32 idemip_icmp_gateway(const embed_u8 *m)
{
    return EMBED_CALL(icmp_gateway, IcmpCtx, .m = m);
}

embed_u32 idemip_icmp_orig_ts(const embed_u8 *m)
{
    return EMBED_CALL(icmp_orig_ts, IcmpCtx, .m = m);
}

embed_u32 idemip_icmp_recv_ts(const embed_u8 *m)
{
    return EMBED_CALL(icmp_recv_ts, IcmpCtx, .m = m);
}

embed_u32 idemip_icmp_xmit_ts(const embed_u8 *m)
{
    return EMBED_CALL(icmp_xmit_ts, IcmpCtx, .m = m);
}

const embed_u8 *idemip_icmp_quote(const embed_u8 *m)
{
    return EMBED_CALL(icmp_quote, IcmpCtx, .m = m);
}

embed_bool idemip_icmp_is_error(const embed_u8 *m)
{
    return EMBED_CALL(icmp_is_error, IcmpCtx, .m = m);
}

embed_u16 idemip_icmp_cksum_compute(const embed_u8 *m, embed_word len)
{
    return EMBED_CALL(icmp_cksum_compute, IcmpCtx, .m = m, .len = len);
}

void idemip_icmp_build_echo(embed_u8 *m, embed_u8 type, embed_u16 id, embed_u16 seq, embed_word len)
{
    EMBED_CALL(icmp_build_echo, IcmpCtx, .w = m, .type = type, .id = id, .seq = seq, .len = len);
}

void idemip_icmp_echo_reply(embed_u8 *m, embed_word len)
{
    EMBED_CALL(icmp_echo_reply, IcmpCtx, .w = m, .len = len);
}

void idemip_icmp_build_error(embed_u8 *m, embed_u8 type, embed_u8 code, embed_u32 word, embed_word len)
{
    EMBED_CALL(icmp_build_error, IcmpCtx, .w = m, .type = type, .code = code, .word = word, .len = len);
}

void idemip_icmp_build_dest_unreachable(embed_u8 *m, embed_u8 code, embed_word len)
{
    EMBED_CALL(icmp_dest_unreachable, IcmpCtx, .w = m, .code = code, .len = len);
}

void idemip_icmp_build_time_exceeded(embed_u8 *m, embed_u8 code, embed_word len)
{
    EMBED_CALL(icmp_time_exceeded, IcmpCtx, .w = m, .code = code, .len = len);
}

void idemip_icmp_build_parameter_problem(embed_u8 *m, embed_u8 code, embed_u8 pointer, embed_word len)
{
    EMBED_CALL(icmp_parameter_problem, IcmpCtx, .w = m, .code = code, .pointer = pointer, .len = len);
}

embed_word idemip_icmp_err_len(const embed_u8 *ip)
{
    return EMBED_CALL(icmp_err_len, IcmpCtx, .m = ip);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
