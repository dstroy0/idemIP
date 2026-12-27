// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ipv4.h
 * @brief The internet header, RFC 791 sec 3.1.
 *
 * Fields read out of and written into the caller's bytes. A build fills the twenty fixed octets and
 * seals them with the header checksum; a verify runs the checks RFC 1122 sec 3.2.1 puts on a
 * received datagram. Nothing here stores or moves anything.
 *
 * The field offsets and the masks that split the packed fields are ipv4_defines.h, which a .c
 * includes when it genuinely needs the numbers. A caller that wants a field asks for it here.
 *
 * The tables are the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_IPV4_H
#define IDEMIP_IPV4_H

#include "src/checksum.h"
#include "src/common.h"

#if IDEMIP_ENABLE_IPV4

EMBED_BEGIN_DECLS

/**
 * @brief The fields a build writes, in host order.
 *
 * @var IdemIpIp4Fields::tos        Type of Service
 * @var IdemIpIp4Fields::total_len  Total Length: header plus data
 * @var IdemIpIp4Fields::id         Identification
 * @var IdemIpIp4Fields::flags_frag the three flags ORed with the 13-bit offset in eight-octet units
 * @var IdemIpIp4Fields::ttl        Time to Live
 * @var IdemIpIp4Fields::proto      Protocol
 * @var IdemIpIp4Fields::src        Source Address
 * @var IdemIpIp4Fields::dst        Destination Address
 */
typedef struct
{
    embed_u8 tos;
    embed_u16 total_len;
    embed_u16 id;
    embed_u16 flags_frag;
    embed_u8 ttl;
    embed_u8 proto;
    embed_u32 src;
    embed_u32 dst;
} IdemIpIp4Fields;

// ---------------------------------------------------------------------------
// The tables
// ---------------------------------------------------------------------------
// Four, because these are four jobs over the same twenty octets. Each is a run of function pointers
// addressed by offset, so each has its layout asserted under it.

/** @brief Reading a field out of a header. Every multi-byte field is assembled from its bytes. */
typedef struct
{
    embed_u8 (*version)(const embed_u8 *h);
    embed_u8 (*ihl)(const embed_u8 *h);
    embed_word (*hdr_len)(const embed_u8 *h);
    embed_u8 (*tos)(const embed_u8 *h);
    embed_u16 (*total_len)(const embed_u8 *h);
    embed_u16 (*id)(const embed_u8 *h);
    embed_u16 (*flags_frag)(const embed_u8 *h);
    embed_bool (*reserved)(const embed_u8 *h);
    embed_bool (*df)(const embed_u8 *h);
    embed_bool (*mf)(const embed_u8 *h);
    embed_u16 (*frag_units)(const embed_u8 *h);
    embed_u32 (*frag_offset_bytes)(const embed_u8 *h);
    embed_bool (*is_fragment)(const embed_u8 *h);
    embed_u8 (*ttl)(const embed_u8 *h);
    embed_u8 (*proto)(const embed_u8 *h);
    embed_u16 (*cksum)(const embed_u8 *h);
    embed_u32 (*src)(const embed_u8 *h);
    embed_u32 (*dst)(const embed_u8 *h);
    embed_u16 (*payload_len)(const embed_u8 *h);
    const embed_u8 *(*options)(const embed_u8 *h);
    embed_word (*options_len)(const embed_u8 *h);
    embed_bool (*router_alert)(const embed_u8 *h);
} Ip4ReadNs;
EMBED_TABLE_LAYOUT(Ip4ReadNs, version, ihl, hdr_len, tos, total_len, id, flags_frag, reserved, df, mf, frag_units,
                   frag_offset_bytes, is_fragment, ttl, proto, cksum, src, dst, payload_len, options, options_len,
                   router_alert);

/** @brief Writing a field into a header, in network order, and sealing one. */
typedef struct
{
    void (*set_ver_ihl)(embed_u8 *h, embed_u8 ihl);
    void (*set_tos)(embed_u8 *h, embed_u8 tos);
    void (*set_total_len)(embed_u8 *h, embed_u16 len);
    void (*set_id)(embed_u8 *h, embed_u16 id);
    void (*set_flags_frag)(embed_u8 *h, embed_u16 flags_frag);
    void (*set_ttl)(embed_u8 *h, embed_u8 ttl);
    void (*set_proto)(embed_u8 *h, embed_u8 proto);
    void (*set_cksum)(embed_u8 *h, embed_u16 sum);
    void (*set_src)(embed_u8 *h, embed_u32 addr);
    void (*set_dst)(embed_u8 *h, embed_u32 addr);
    void (*recksum)(embed_u8 *h);
    void (*build)(embed_u8 *h, const IdemIpIp4Fields *f);
} Ip4WriteNs;
EMBED_TABLE_LAYOUT(Ip4WriteNs, set_ver_ihl, set_tos, set_total_len, set_id, set_flags_frag, set_ttl, set_proto,
                   set_cksum, set_src, set_dst, recksum, build);

/** @brief The checks RFC 1122 sec 3.2.1 puts on a received datagram. */
typedef struct
{
    embed_bool (*version_ok)(const embed_u8 *h);
    embed_bool (*ihl_ok)(const embed_u8 *h);
    embed_bool (*len_ok)(const embed_u8 *h, embed_word avail);
    embed_bool (*cksum_ok)(const embed_u8 *h);
    IdemIpStatus (*verify)(const embed_u8 *h, embed_word avail);
} Ip4VerifyNs;
EMBED_TABLE_LAYOUT(Ip4VerifyNs, version_ok, ihl_ok, len_ok, cksum_ok, verify);

/**
 * @brief Arithmetic over the mask itself, which both the address classifier and the routing table
 *        ask for.
 *
 * RFC 1122 sec 3.3.1.1 (a) makes it "a 32-bit mask that selects the network number and subnet
 * number fields", and RFC 1812 sec 5.2.4.3 rule 1 reads the same mask as "the most significant
 * route.length bits".
 *
 * They lived in ip4_addr.h. ip4_route has no reason to include a header about classifying
 * addresses, so it wrote its own copy of each, the same arithmetic character for character. Here
 * they are one copy, in the header both units already take.
 */
typedef struct
{
    embed_u8 (*ones)(embed_u32 mask);
    embed_bool (*contiguous)(embed_u32 mask);
} Ip4MaskNs;
EMBED_TABLE_LAYOUT(Ip4MaskNs, ones, contiguous);

/** @name The entries the tables point at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The tables are
 *         still the whole surface: call through them.
 *  @{ */
embed_u8 idemip_ip4_version(const embed_u8 *h);
embed_u8 idemip_ip4_ihl(const embed_u8 *h);
embed_word idemip_ip4_hdr_len(const embed_u8 *h);
embed_u8 idemip_ip4_tos(const embed_u8 *h);
embed_u16 idemip_ip4_total_len(const embed_u8 *h);
embed_u16 idemip_ip4_id(const embed_u8 *h);
embed_u16 idemip_ip4_flags_frag(const embed_u8 *h);
embed_bool idemip_ip4_reserved(const embed_u8 *h);
embed_bool idemip_ip4_df(const embed_u8 *h);
embed_bool idemip_ip4_mf(const embed_u8 *h);
embed_u16 idemip_ip4_frag_units(const embed_u8 *h);
embed_u32 idemip_ip4_frag_offset_bytes(const embed_u8 *h);
embed_bool idemip_ip4_is_fragment(const embed_u8 *h);
embed_u8 idemip_ip4_ttl(const embed_u8 *h);
embed_u8 idemip_ip4_proto(const embed_u8 *h);
embed_u16 idemip_ip4_cksum(const embed_u8 *h);
embed_u32 idemip_ip4_src(const embed_u8 *h);
embed_u32 idemip_ip4_dst(const embed_u8 *h);
embed_u16 idemip_ip4_payload_len(const embed_u8 *h);
const embed_u8 *idemip_ip4_options(const embed_u8 *h);
embed_word idemip_ip4_options_len(const embed_u8 *h);
embed_bool idemip_ip4_router_alert(const embed_u8 *h);

void idemip_ip4_set_ver_ihl(embed_u8 *h, embed_u8 ihl);
void idemip_ip4_set_tos(embed_u8 *h, embed_u8 tos);
void idemip_ip4_set_total_len(embed_u8 *h, embed_u16 len);
void idemip_ip4_set_id(embed_u8 *h, embed_u16 id);
void idemip_ip4_set_flags_frag(embed_u8 *h, embed_u16 flags_frag);
void idemip_ip4_set_ttl(embed_u8 *h, embed_u8 ttl);
void idemip_ip4_set_proto(embed_u8 *h, embed_u8 proto);
void idemip_ip4_set_cksum(embed_u8 *h, embed_u16 sum);
void idemip_ip4_set_src(embed_u8 *h, embed_u32 addr);
void idemip_ip4_set_dst(embed_u8 *h, embed_u32 addr);
void idemip_ip4_recksum(embed_u8 *h);
void idemip_ip4_build(embed_u8 *h, const IdemIpIp4Fields *f);

embed_bool idemip_ip4_version_ok(const embed_u8 *h);
embed_bool idemip_ip4_ihl_ok(const embed_u8 *h);
embed_bool idemip_ip4_len_ok(const embed_u8 *h, embed_word avail);
embed_bool idemip_ip4_cksum_ok(const embed_u8 *h);
IdemIpStatus idemip_ip4_verify(const embed_u8 *h, embed_word avail);

embed_u8 idemip_ip4_addr_mask_ones(embed_u32 mask);
embed_bool idemip_ip4_addr_mask_contiguous(embed_u32 mask);
/** @} */

/**
 * @brief The module namespaces.
 *
 * static const, like every other module's. gcc devirtualizes a call through one down to the
 * inlined body and cannot do that through an extern one, where the table is in another
 * translation unit and every call is a load and an indirect jump.
 */
EMBED_TABLE_STORAGE Ip4ReadNs ip4_read EMBED_UNUSED = {
    .version = idemip_ip4_version,
    .ihl = idemip_ip4_ihl,
    .hdr_len = idemip_ip4_hdr_len,
    .tos = idemip_ip4_tos,
    .total_len = idemip_ip4_total_len,
    .id = idemip_ip4_id,
    .flags_frag = idemip_ip4_flags_frag,
    .reserved = idemip_ip4_reserved,
    .df = idemip_ip4_df,
    .mf = idemip_ip4_mf,
    .frag_units = idemip_ip4_frag_units,
    .frag_offset_bytes = idemip_ip4_frag_offset_bytes,
    .is_fragment = idemip_ip4_is_fragment,
    .ttl = idemip_ip4_ttl,
    .proto = idemip_ip4_proto,
    .cksum = idemip_ip4_cksum,
    .src = idemip_ip4_src,
    .dst = idemip_ip4_dst,
    .payload_len = idemip_ip4_payload_len,
    .options = idemip_ip4_options,
    .options_len = idemip_ip4_options_len,
    .router_alert = idemip_ip4_router_alert,
};

EMBED_TABLE_STORAGE Ip4WriteNs ip4_write EMBED_UNUSED = {
    .set_ver_ihl = idemip_ip4_set_ver_ihl,
    .set_tos = idemip_ip4_set_tos,
    .set_total_len = idemip_ip4_set_total_len,
    .set_id = idemip_ip4_set_id,
    .set_flags_frag = idemip_ip4_set_flags_frag,
    .set_ttl = idemip_ip4_set_ttl,
    .set_proto = idemip_ip4_set_proto,
    .set_cksum = idemip_ip4_set_cksum,
    .set_src = idemip_ip4_set_src,
    .set_dst = idemip_ip4_set_dst,
    .recksum = idemip_ip4_recksum,
    .build = idemip_ip4_build,
};

EMBED_TABLE_STORAGE Ip4VerifyNs ip4_verify EMBED_UNUSED = {
    .version_ok = idemip_ip4_version_ok,
    .ihl_ok = idemip_ip4_ihl_ok,
    .len_ok = idemip_ip4_len_ok,
    .cksum_ok = idemip_ip4_cksum_ok,
    .verify = idemip_ip4_verify,
};

EMBED_TABLE_STORAGE Ip4MaskNs ip4_mask EMBED_UNUSED = {
    .ones = idemip_ip4_addr_mask_ones,
    .contiguous = idemip_ip4_addr_mask_contiguous,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4

#endif // IDEMIP_IPV4_H
