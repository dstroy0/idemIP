// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmp_ext.h
 * @brief The RFC 4884 split of an extendable ICMP error message into its "original datagram" field
 *        and the ICMP Extension Structure behind it.
 *
 * RFC 4884 sec 4 adds a length attribute to ICMPv4 Destination Unreachable, Time Exceeded and
 * Parameter Problem, and to ICMPv6 Destination Unreachable and Time Exceeded. The caller reads the
 * attribute out of its own message and multiplies it by the unit of its version. The split then
 * reports where the field ends and where the structure begins, after the checks of sec 9: "Upon
 * receipt of an ICMP message, application software must check it for syntactic correctness. The
 * extension checksum must be verified."
 *
 * Reads the caller's bytes and returns a result. Holds nothing.
 *
 * The table is the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_ICMP_EXT_H
#define IDEMIP_ICMP_EXT_H

#include "src/checksum.h"

#if (IDEMIP_ENABLE_ICMP_MULTIPART || IDEMIP_ENABLE_ICMP_PROBE) && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

EMBED_BEGIN_DECLS

/**
 * @brief The least "original datagram" field that an extension structure may follow.
 *
 * RFC 4884 sec 4: when an extension structure follows the field, the field "MUST contain at least
 * 128 octets."
 */
#define IDEMIP_ICMP_EXT_QUOTE_MIN 128u

/** @brief RFC 4884 sec 7, Figure 6: Version, Reserved and Checksum. */
#define IDEMIP_ICMP_EXT_HDR_LEN 4u
#define IDEMIP_ICMP_EXT_OFF_CKSUM 2u     ///< the 16-bit Checksum of the extension structure
#define IDEMIP_ICMP_EXT_VERSION_SHIFT 4u ///< the Version is the top four bits of the first octet
#define IDEMIP_ICMP_EXT_VERSION 2u       ///< "ICMP extension version number. This is version 2."

/** @brief RFC 4884 sec 8, Figure 7: Length, Class-Num and C-Type. */
#define IDEMIP_ICMP_EXT_OBJ_HDR_LEN 4u
#define IDEMIP_ICMP_EXT_OBJ_OFF_CLASS 2u ///< the 8-bit Class-Num
#define IDEMIP_ICMP_EXT_OBJ_OFF_CTYPE 3u ///< the 8-bit C-Type
#define IDEMIP_ICMP_EXT_OBJ_UNIT 4u      ///< "Each extension object contains one or more 32-bit words"

/**
 * @brief Where an extendable error message ends its "original datagram" field.
 *
 * @var IdemIpIcmpExtSplit::quote_len octets of the "original datagram" field, from the first octet
 *                                    behind the 8-octet error head
 * @var IdemIpIcmpExtSplit::ext_len   octets of the ICMP Extension Structure behind that field, zero
 *                                    when the message carries none
 * @var IdemIpIcmpExtSplit::ok        the message passed every check. A refused message reports zero
 *                                    in both lengths.
 */
typedef struct
{
    embed_word quote_len;
    embed_word ext_len;
    embed_bool ok;
} IdemIpIcmpExtSplit;

/** @brief Dispatch table. Addressed by offset, so the layout is asserted below. */
typedef struct
{
    IdemIpIcmpExtSplit (*split)(const embed_u8 *body, embed_word body_len, embed_word field_len);
    embed_bool (*valid)(const embed_u8 *ext, embed_word ext_len);
} IcmpExtNs;
EMBED_TABLE_LAYOUT(IcmpExtNs, split, valid);

/** @name The entries the table points at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The table is
 *         still the whole surface: call through it.
 *  @{ */

/**
 * @brief Split the body of an extendable error message.
 *
 * @param body      the first octet behind the 8-octet error head
 * @param body_len  readable octets at @p body that the message covers
 * @param field_len the length attribute times the unit of its version, so zero when the attribute
 *                  is zero
 * @return The two lengths, or a refusal with @c ok clear.
 */
IdemIpIcmpExtSplit idemip_icmp_ext_split(const embed_u8 *body, embed_word body_len, embed_word field_len);

/**
 * @brief The checks of RFC 4884 sec 7 and sec 8 on one ICMP Extension Structure.
 *
 * @param ext     its extension header
 * @param ext_len the octets of the structure
 * @return True for version 2, a good checksum or none, and one or more objects that end where the structure ends.
 */
embed_bool idemip_icmp_ext_valid(const embed_u8 *ext, embed_word ext_len);
/** @} */

EMBED_TABLE_STORAGE IcmpExtNs icmp_ext EMBED_UNUSED = {
    .split = idemip_icmp_ext_split,
    .valid = idemip_icmp_ext_valid,
};

EMBED_END_DECLS

#endif // (IDEMIP_ENABLE_ICMP_MULTIPART || IDEMIP_ENABLE_ICMP_PROBE) && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

#endif // IDEMIP_ICMP_EXT_H
