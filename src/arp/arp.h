// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file arp.h
 * @brief Address resolution, RFC 826: a protocol address to a 48-bit Ethernet address.
 *
 * The packet layout is arp_defines.h, which a .c includes when it genuinely needs the numbers. A
 * caller that wants a field asks for it here.
 *
 * The tables are the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_ARP_H
#define IDEMIP_ARP_H

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/ethernet/ethernet.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/** @brief Opcode (ar$op). RFC 826: ares_op$REQUEST | ares_op$REPLY. */
EMBED_ENUM_BYTE(IdemIpArpOp, IDEMIP_ARP_OP_REQUEST = 1, IDEMIP_ARP_OP_REPLY = 2, );

/**
 * @brief Reading the fields out of a received packet, and the questions RFC 826 "Packet Reception"
 *        asks of them.
 *
 * RFC 826 "Why is it done this way??": "The packet data should be viewed as a byte stream in which
 * only 3 byte pairs are defined to be words (ar$hrd, ar$pro and ar$op) which are sent most
 * significant byte first". Those three are assembled from their two octets; the addresses are byte
 * streams, so ar$spa and ar$tpa are assembled from their four and ar$sha and ar$tha stay where they
 * lie.
 */
typedef struct
{
    embed_u16 (*hrd)(const embed_u8 *h);
    embed_u16 (*pro)(const embed_u8 *h);
    embed_u8 (*hln)(const embed_u8 *h);
    embed_u8 (*pln)(const embed_u8 *h);
    embed_u16 (*op)(const embed_u8 *h);
    const embed_u8 *(*sha)(const embed_u8 *h);
    embed_u32 (*spa)(const embed_u8 *h);
    const embed_u8 *(*tha)(const embed_u8 *h);
    embed_u32 (*tpa)(const embed_u8 *h);
    embed_bool (*is_ethernet_ipv4)(const embed_u8 *h);
    embed_bool (*is_request)(const embed_u8 *h);
    embed_bool (*is_reply)(const embed_u8 *h);
    embed_bool (*is_target)(const embed_u8 *h, embed_u32 pa);
} ArpParseNs;
EMBED_TABLE_LAYOUT(ArpParseNs, hrd, pro, hln, pln, op, sha, spa, tha, tpa, is_ethernet_ipv4, is_request, is_reply,
                   is_target);

/**
 * @brief Writing a packet into the caller's bytes.
 *
 * The caller owns IDEMIP_ARP_LEN bytes and every entry here writes all of them.
 */
typedef struct
{
    void (*build)(embed_u8 *p, embed_u16 op, const embed_u8 *sha, embed_u32 spa, embed_u32 tpa);
    void (*request)(embed_u8 *p, const embed_u8 *sha, embed_u32 spa, embed_u32 tpa);
    void (*reply)(embed_u8 *p, const embed_u8 *sha, embed_u32 spa, const embed_u8 *tha, embed_u32 tpa);
    void (*reply_in_place)(embed_u8 *p, const embed_u8 *local_sha);
} ArpBuildNs;
EMBED_TABLE_LAYOUT(ArpBuildNs, build, request, reply, reply_in_place);

/** @name The entries the tables point at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The tables are
 *         still the whole surface: call through them.
 *  @{ */
embed_u16 idemip_arp_hrd(const embed_u8 *h);
embed_u16 idemip_arp_pro(const embed_u8 *h);
embed_u8 idemip_arp_hln(const embed_u8 *h);
embed_u8 idemip_arp_pln(const embed_u8 *h);
embed_u16 idemip_arp_op(const embed_u8 *h);
const embed_u8 *idemip_arp_sha(const embed_u8 *h);
embed_u32 idemip_arp_spa(const embed_u8 *h);
const embed_u8 *idemip_arp_tha(const embed_u8 *h);
embed_u32 idemip_arp_tpa(const embed_u8 *h);
embed_bool idemip_arp_is_ethernet_ipv4(const embed_u8 *h);
embed_bool idemip_arp_is_request(const embed_u8 *h);
embed_bool idemip_arp_is_reply(const embed_u8 *h);
embed_bool idemip_arp_is_target(const embed_u8 *h, embed_u32 pa);

void idemip_arp_build(embed_u8 *p, embed_u16 op, const embed_u8 *sha, embed_u32 spa, embed_u32 tpa);
void idemip_arp_build_request(embed_u8 *p, const embed_u8 *sha, embed_u32 spa, embed_u32 tpa);
void idemip_arp_build_reply(embed_u8 *p, const embed_u8 *sha, embed_u32 spa, const embed_u8 *tha, embed_u32 tpa);
void idemip_arp_reply_in_place(embed_u8 *p, const embed_u8 *local_sha);
/** @} */

/**
 * @brief The module namespaces.
 *
 * static const, like every other module's. gcc devirtualizes a call through one down to the
 * inlined body and cannot do that through an extern one, where the table is in another
 * translation unit and every call is a load and an indirect jump.
 */
EMBED_TABLE_STORAGE ArpParseNs arp_parse EMBED_UNUSED = {
    .hrd = idemip_arp_hrd,
    .pro = idemip_arp_pro,
    .hln = idemip_arp_hln,
    .pln = idemip_arp_pln,
    .op = idemip_arp_op,
    .sha = idemip_arp_sha,
    .spa = idemip_arp_spa,
    .tha = idemip_arp_tha,
    .tpa = idemip_arp_tpa,
    .is_ethernet_ipv4 = idemip_arp_is_ethernet_ipv4,
    .is_request = idemip_arp_is_request,
    .is_reply = idemip_arp_is_reply,
    .is_target = idemip_arp_is_target,
};

EMBED_TABLE_STORAGE ArpBuildNs arp_build EMBED_UNUSED = {
    .build = idemip_arp_build,
    .request = idemip_arp_build_request,
    .reply = idemip_arp_build_reply,
    .reply_in_place = idemip_arp_reply_in_place,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_ARP_H
