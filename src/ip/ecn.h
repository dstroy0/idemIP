// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ecn.h
 * @brief The ECN field of a packet that is put together from fragments, RFC 3168 sec 5.3.
 *
 * "Reassembly of a fragmented packet MUST NOT lose indications of congestion." A router can set CE on one fragment
 * alone, so each reassembler keeps the codepoints of the fragments that it holds, one bit for each codepoint.
 *
 * With CE on a fragment, one of two actions "MUST be taken": CE goes on the whole packet, or the packet is dropped. The
 * first "MUST NOT occur if any of the other fragments contributing to this reassembly carries the Not-ECT codepoint",
 * so those two codepoints together drop the packet.
 */

#ifndef IDEMIP_ECN_H
#define IDEMIP_ECN_H

#include "src/idemip_config.h"

#include "src/common_defines.h"

EMBED_BEGIN_DECLS

/**
 * @brief The bit of the codepoint that an octet has.
 * @param octet The TOS octet or the Traffic Class octet of a fragment.
 * @return      One bit, 1 << codepoint.
 */
EMBED_INLINE embed_u8 idemip_ecn_bit(embed_u8 octet)
{
    // Explicit cast narrows a bit from 0 to 3.
    return (embed_u8)(1u << (octet & IDEMIP_ECN_MASK));
}

/**
 * @brief Whether fragments with these codepoints cannot make a packet.
 * @param bits The bits of the fragments together.
 * @return     True when CE and Not-ECT are both there.
 */
EMBED_INLINE embed_bool idemip_ecn_conflict(embed_u8 bits)
{
    const embed_u8 pair = (embed_u8)((1u << IDEMIP_ECN_CE) | (1u << IDEMIP_ECN_NOT_ECT));
    return (embed_bool)((bits & pair) == pair);
}

/**
 * @brief The codepoint of the whole packet.
 * @param bits  The bits of the fragments together, with no conflict.
 * @param first The octet of the first fragment, whose header the packet has.
 * @return      CE where a fragment has it. If not, the codepoint of the first fragment: the section has one codepoint
 * on each fragment stay the same, and "does not place requirements" on a mixture.
 */
EMBED_INLINE embed_u8 idemip_ecn_whole(embed_u8 bits, embed_u8 first)
{
    // Explicit casts narrow a codepoint of two bits.
    return ((bits & (1u << IDEMIP_ECN_CE)) != 0u) ? (embed_u8)IDEMIP_ECN_CE : (embed_u8)(first & IDEMIP_ECN_MASK);
}

EMBED_END_DECLS

#endif // IDEMIP_ECN_H
