// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmp_ext.c
 * @brief The RFC 4884 split of an extendable ICMP error message, read out of the caller's bytes.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/icmp/icmp_ext.h"

#if (IDEMIP_ENABLE_ICMP_MULTIPART || IDEMIP_ENABLE_ICMP_PROBE) && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)

EMBED_BEGIN_DECLS

// RFC 4884 sec 7: "The Extension Structure contains exactly one Extension Header followed by one or
// more objects." The header carries Version 2, and its Checksum holds unless it is zero: "An all-zero
// value means that no checksum was transmitted." Each object Length counts "the object header and
// object payload", and the objects end where the structure ends.
embed_bool idemip_icmp_ext_valid(const embed_u8 *ext, embed_word ext_len)
{
    if (ext_len < (embed_word)IDEMIP_ICMP_EXT_HDR_LEN + IDEMIP_ICMP_EXT_OBJ_HDR_LEN)
    {
        return EMBED_FALSE;
    }
    if ((ext[0] >> IDEMIP_ICMP_EXT_VERSION_SHIFT) != IDEMIP_ICMP_EXT_VERSION)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the read to its width.
    if ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ext + IDEMIP_ICMP_EXT_OFF_CKSUM,
                              .width = MMGR_ENDIAN_16) != 0u &&
        !idemip_cksum_valid(ext, ext_len))
    {
        return EMBED_FALSE;
    }
    // Each pass of the loop reads one object header, so the loop steps an object at a time.
    embed_word at = (embed_word)IDEMIP_ICMP_EXT_HDR_LEN;
    while (at < ext_len)
    {
        const embed_word left = ext_len - at;
        if (left < (embed_word)IDEMIP_ICMP_EXT_OBJ_HDR_LEN)
        {
            return EMBED_FALSE;
        }
        // Explicit cast widens the 16-bit Length to the width of the octet count.
        const embed_word obj_len =
            (embed_word)(embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = ext + at, .width = MMGR_ENDIAN_16);
        if (obj_len < (embed_word)IDEMIP_ICMP_EXT_OBJ_HDR_LEN || (obj_len % IDEMIP_ICMP_EXT_OBJ_UNIT) != 0u ||
            obj_len > left)
        {
            return EMBED_FALSE;
        }
        at += obj_len;
    }
    return EMBED_TRUE;
}

// RFC 4884 sec 5.4: "If the length attribute is zero, the compliant application MUST determine that
// the message contains no extensions." A length attribute past the body is the fault of sec 9:
// "Improperly specified length attributes and other syntax problems may result in buffer overruns."
// A field that fills the body carries no structure behind it. A structure behind a field shorter
// than IDEMIP_ICMP_EXT_QUOTE_MIN, or one that fails its checks, refuses the whole message.
// RFC 4884 sec 3: "the "original datagram" field MUST contain at least 128 octets."
// RFC 4884 sec 4: "the "original datagram" field MUST contain at least 128 octets."
IdemIpIcmpExtSplit idemip_icmp_ext_split(const embed_u8 *body, embed_word body_len, embed_word field_len)
{
    IdemIpIcmpExtSplit split = {.quote_len = 0u, .ext_len = 0u, .ok = EMBED_FALSE};
    if (field_len == 0u)
    {
        split.quote_len = body_len;
        split.ok = EMBED_TRUE;
        return split;
    }
    if (field_len > body_len)
    {
        return split;
    }
    const embed_word ext_len = body_len - field_len;
    if (ext_len != 0u &&
        (field_len < (embed_word)IDEMIP_ICMP_EXT_QUOTE_MIN || !idemip_icmp_ext_valid(body + field_len, ext_len)))
    {
        return split;
    }
    split.quote_len = field_len;
    split.ext_len = ext_len;
    split.ok = EMBED_TRUE;
    return split;
}

EMBED_END_DECLS

#endif // (IDEMIP_ENABLE_ICMP_MULTIPART || IDEMIP_ENABLE_ICMP_PROBE) && (IDEMIP_ENABLE_IPV4 || IDEMIP_ENABLE_IPV6)
