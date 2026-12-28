// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp.h
 * @brief The user datagram header, RFC 768, and the UDP-Lite variant of it, RFC 3828.
 *
 * The field offsets and the protocol numbers are udp_defines.h, which a .c includes when it
 * genuinely needs the numbers. A caller that wants a field asks for it here.
 *
 * The tables are the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_UDP_H
#define IDEMIP_UDP_H

#include "src/checksum.h"

#if IDEMIP_ENABLE_UDP

EMBED_BEGIN_DECLS

/**
 * @brief Reading a received datagram.
 *
 * The header starts 20 bytes into an option-free IPv4 header that itself starts 14 bytes into an
 * Ethernet frame, so a field lands at an even offset from an odd address and is assembled from its
 * bytes.
 */
typedef struct
{
    embed_u16 (*src_port)(const embed_u8 *h);
    embed_u16 (*dst_port)(const embed_u8 *h);
    embed_u16 (*len)(const embed_u8 *h);
    embed_u16 (*cksum)(const embed_u8 *h);
    embed_bool (*len_valid)(const embed_u8 *h);
    embed_u16 (*payload_len)(const embed_u8 *h);
    embed_bool (*cksum_present)(const embed_u8 *h);
} UdpReadNs;
EMBED_TABLE_LAYOUT(UdpReadNs, src_port, dst_port, len, cksum, len_valid, payload_len, cksum_present);

/** @brief Writing the four fields into the caller's bytes. */
typedef struct
{
    void (*set_src_port)(embed_u8 *h, embed_u16 port);
    void (*set_dst_port)(embed_u8 *h, embed_u16 port);
    void (*set_len)(embed_u8 *h, embed_u16 len);
    void (*set_cksum)(embed_u8 *h, embed_u16 cksum);
    void (*build)(embed_u8 *h, embed_u16 src_port, embed_u16 dst_port, embed_u16 len);
} UdpWriteNs;
EMBED_TABLE_LAYOUT(UdpWriteNs, set_src_port, set_dst_port, set_len, set_cksum, build);

/**
 * @brief The checksum RFC 768 "Fields" defines, over the pseudo-header and the datagram.
 *
 * The pseudo-header is not part of the datagram: it is summed, never sent.
 */
typedef struct
{
    embed_u32 (*pseudo_accum)(embed_u32 sum, embed_u32 src, embed_u32 dst, embed_u16 udp_len, embed_u8 proto);
    embed_u16 (*compute)(const embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);
    void (*write)(embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);
    embed_bool (*valid)(const embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);
} UdpCksumNs;
EMBED_TABLE_LAYOUT(UdpCksumNs, pseudo_accum, compute, write, valid);

/** @brief UDP-Lite, RFC 3828: Length becomes Checksum Coverage, and the sum spans only that. */
typedef struct
{
    embed_u16 (*cov)(const embed_u8 *h);
    void (*set_cov)(embed_u8 *h, embed_u16 cov);
    void (*build)(embed_u8 *h, embed_u16 src_port, embed_u16 dst_port, embed_u16 cov);
    embed_word (*cov_bytes)(embed_u16 cov, embed_u16 ip_payload_len);
    embed_bool (*cov_valid)(embed_u16 cov, embed_u16 ip_payload_len);
    embed_u16 (*compute)(const embed_u8 *h, embed_u16 cov, embed_u16 ip_payload_len, embed_u32 src, embed_u32 dst);
    void (*write)(embed_u8 *h, embed_u16 cov, embed_u16 ip_payload_len, embed_u32 src, embed_u32 dst);
    embed_bool (*valid)(const embed_u8 *h, embed_u16 cov, embed_u16 ip_payload_len, embed_u32 src, embed_u32 dst);
} UdpLiteWireNs;
EMBED_TABLE_LAYOUT(UdpLiteWireNs, cov, set_cov, build, cov_bytes, cov_valid, compute, write, valid);

/** @name The entries the tables point at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The tables are
 *         still the whole surface: call through them.
 *  @{ */
embed_u16 idemip_udp_src_port(const embed_u8 *h);
embed_u16 idemip_udp_dst_port(const embed_u8 *h);
embed_u16 idemip_udp_len(const embed_u8 *h);
embed_u16 idemip_udp_cksum(const embed_u8 *h);
embed_bool idemip_udp_len_valid(const embed_u8 *h);
embed_u16 idemip_udp_payload_len(const embed_u8 *h);
embed_bool idemip_udp_cksum_present(const embed_u8 *h);

void idemip_udp_set_src_port(embed_u8 *h, embed_u16 port);
void idemip_udp_set_dst_port(embed_u8 *h, embed_u16 port);
void idemip_udp_set_len(embed_u8 *h, embed_u16 len);
void idemip_udp_set_cksum(embed_u8 *h, embed_u16 cksum);
void idemip_udp_build(embed_u8 *h, embed_u16 src_port, embed_u16 dst_port, embed_u16 len);

embed_u32 idemip_udp_pseudo_accum(embed_u32 sum, embed_u32 src, embed_u32 dst, embed_u16 udp_len, embed_u8 proto);
embed_u16 idemip_udp_cksum_compute(const embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);
void idemip_udp_cksum_write(embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);
embed_bool idemip_udp_cksum_valid(const embed_u8 *h, embed_word len, embed_u32 src, embed_u32 dst);

embed_u16 idemip_udplite_cov(const embed_u8 *h);
void idemip_udplite_set_cov(embed_u8 *h, embed_u16 cov);
void idemip_udplite_build(embed_u8 *h, embed_u16 src_port, embed_u16 dst_port, embed_u16 cov);
embed_word idemip_udplite_cov_bytes(embed_u16 cov, embed_u16 ip_payload_len);
embed_bool idemip_udplite_cov_valid(embed_u16 cov, embed_u16 ip_payload_len);
embed_u16 idemip_udplite_cksum_compute(const embed_u8 *h, embed_u16 cov, embed_u16 ip_payload_len, embed_u32 src,
                                       embed_u32 dst);
void idemip_udplite_cksum_write(embed_u8 *h, embed_u16 cov, embed_u16 ip_payload_len, embed_u32 src, embed_u32 dst);
embed_bool idemip_udplite_cksum_valid(const embed_u8 *h, embed_u16 cov, embed_u16 ip_payload_len, embed_u32 src,
                                      embed_u32 dst);
/** @} */

/**
 * @brief The module namespaces.
 *
 * static const, like every other module's. gcc devirtualizes a call through one down to the
 * inlined body and cannot do that through an extern one, where the table is in another
 * translation unit and every call is a load and an indirect jump.
 */
EMBED_TABLE_STORAGE UdpReadNs udp_read EMBED_UNUSED = {
    .src_port = idemip_udp_src_port,
    .dst_port = idemip_udp_dst_port,
    .len = idemip_udp_len,
    .cksum = idemip_udp_cksum,
    .len_valid = idemip_udp_len_valid,
    .payload_len = idemip_udp_payload_len,
    .cksum_present = idemip_udp_cksum_present,
};

EMBED_TABLE_STORAGE UdpWriteNs udp_write EMBED_UNUSED = {
    .set_src_port = idemip_udp_set_src_port,
    .set_dst_port = idemip_udp_set_dst_port,
    .set_len = idemip_udp_set_len,
    .set_cksum = idemip_udp_set_cksum,
    .build = idemip_udp_build,
};

EMBED_TABLE_STORAGE UdpCksumNs udp_cksum EMBED_UNUSED = {
    .pseudo_accum = idemip_udp_pseudo_accum,
    .compute = idemip_udp_cksum_compute,
    .write = idemip_udp_cksum_write,
    .valid = idemip_udp_cksum_valid,
};

EMBED_TABLE_STORAGE UdpLiteWireNs udplite_wire EMBED_UNUSED = {
    .cov = idemip_udplite_cov,
    .set_cov = idemip_udplite_set_cov,
    .build = idemip_udplite_build,
    .cov_bytes = idemip_udplite_cov_bytes,
    .cov_valid = idemip_udplite_cov_valid,
    .compute = idemip_udplite_cksum_compute,
    .write = idemip_udplite_cksum_write,
    .valid = idemip_udplite_cksum_valid,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_UDP

#endif // IDEMIP_UDP_H
