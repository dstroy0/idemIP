// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file icmpv6.h
 * @brief Internet control messages for IPv6, RFC 4443.
 *
 * The same three leading fields as RFC 792, a renumbered type space, and a checksum that covers the
 * RFC 8200 sec 8.1 pseudo-header as well as the message. Read out of, and built into, the caller's
 * bytes; holds nothing.
 *
 * The message layouts are icmpv6_defines.h, which a .c includes when it genuinely needs the numbers.
 * A caller that wants a field asks for it here.
 *
 * The tables are the whole surface. There are no free functions to call.
 */

#ifndef IDEMIP_ICMPV6_H
#define IDEMIP_ICMPV6_H

#include "src/checksum.h"
#include "src/ip/ipv6.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/**
 * @brief Message types in the ICMPv6 space. Numbered apart from RFC 792's.
 *
 * RFC 4443 sec 2.1 assigns 1 through 4 and 128 through 129. Other documents assign into the same
 * space: RFC 2710 sec 3.1 takes 130 through 132 for MLD, which sec 3 calls "a sub-protocol of
 * ICMPv6, that is, MLD message types are a subset of the set of ICMPv6 messages", and RFC 4861
 * sec 4.1 through sec 4.5 take 133 through 137 for Neighbor Discovery.
 *
 * A type listed here is one this library implements, so sec 2.4 (b), "If an ICMPv6 informational
 * message of unknown type is received, it MUST be silently discarded", does not reach it.
 */
EMBED_ENUM_BYTE(IdemIpIcmp6Type,
                IDEMIP_ICMP6_DEST_UNREACHABLE = 1,   ///< sec 3.1
                IDEMIP_ICMP6_PACKET_TOO_BIG = 2,     ///< sec 3.2
                IDEMIP_ICMP6_TIME_EXCEEDED = 3,      ///< sec 3.3
                IDEMIP_ICMP6_PARAMETER_PROBLEM = 4,  ///< sec 3.4
                IDEMIP_ICMP6_ECHO_REQUEST = 128,     ///< sec 4.1
                IDEMIP_ICMP6_ECHO_REPLY = 129,       ///< sec 4.2
                IDEMIP_ICMP6_MLD_QUERY = 130,        ///< RFC 2710 sec 3.1, "Multicast Listener Query"
                IDEMIP_ICMP6_MLD_REPORT = 131,       ///< RFC 2710 sec 3.1, "Multicast Listener Report"
                IDEMIP_ICMP6_MLD_DONE = 132,         ///< RFC 2710 sec 3.1, "Multicast Listener Done"
                IDEMIP_ICMP6_ROUTER_SOLICIT = 133,   ///< RFC 4861 sec 4.1, "Router Solicitation"
                IDEMIP_ICMP6_ROUTER_ADVERT = 134,    ///< RFC 4861 sec 4.2, "Router Advertisement"
                IDEMIP_ICMP6_NEIGHBOR_SOLICIT = 135, ///< RFC 4861 sec 4.3, "Neighbor Solicitation"
                IDEMIP_ICMP6_NEIGHBOR_ADVERT = 136,  ///< RFC 4861 sec 4.4, "Neighbor Advertisement"
                IDEMIP_ICMP6_REDIRECT = 137,         ///< RFC 4861 sec 4.5, "Redirect"
);

/** @brief Reading the fields every message, and the echo and error bodies, carry. */
typedef struct
{
    embed_u8 (*type)(const embed_u8 *m);
    embed_u8 (*code)(const embed_u8 *m);
    embed_u16 (*cksum)(const embed_u8 *m);
    embed_bool (*is_informational)(const embed_u8 *m);
    embed_u16 (*id)(const embed_u8 *m);
    embed_u16 (*seq)(const embed_u8 *m);
    embed_u32 (*mtu)(const embed_u8 *m);
    embed_u32 (*pointer)(const embed_u8 *m);
} Icmp6ReadNs;
EMBED_TABLE_LAYOUT(Icmp6ReadNs, type, code, cksum, is_informational, id, seq, mtu, pointer);

/** @brief Which sub-protocol a type belongs to, and how long its fixed part is. */
typedef struct
{
    embed_bool (*is_nd)(embed_u8 type);
    embed_bool (*is_mld)(embed_u8 type);
    embed_word (*nd_hdr_len)(embed_u8 type);
} Icmp6ClassNs;
EMBED_TABLE_LAYOUT(Icmp6ClassNs, is_nd, is_mld, nd_hdr_len);

/**
 * @brief The Multicast Listener Discovery body, RFC 2710 sec 3, and the fields RFC 9777 sec 5.1 adds
 *        to the Query.
 *
 * The five MLDv2 reads are valid only over a Query of at least IDEMIP_ICMP6_MLD2_QUERY_LEN octets,
 * and @c sources only over the Number of Sources it carries.
 */
typedef struct
{
    embed_u16 (*max_resp)(const embed_u8 *m);
    const embed_u8 *(*group)(const embed_u8 *m);
    embed_u32 (*max_resp_ms)(const embed_u8 *m);
    embed_u8 (*qrv)(const embed_u8 *m);
    embed_u32 (*qqi_s)(const embed_u8 *m);
    embed_u16 (*nsrc)(const embed_u8 *m);
    const embed_u8 *(*sources)(const embed_u8 *m);
} Icmp6MldNs;
EMBED_TABLE_LAYOUT(Icmp6MldNs, max_resp, group, max_resp_ms, qrv, qqi_s, nsrc, sources);

/**
 * @brief The Neighbor Discovery bodies, RFC 4861 sec 4.1 through sec 4.5.
 *
 * @c ra_flag reads one flag of a Router Advertisement of @c len octets, options included. @c bit is the
 * RFC 5175 sec 4 number of the flag, IDEMIP_ICMP6_RA_BIT_M to IDEMIP_ICMP6_RA_BIT_MAX. The flags from
 * IDEMIP_ICMP6_RA_BIT_EXT up come from the Expanded Flags Option. A caller asks for the flags it knows, and
 * so it does "ignore any unknown flag bits". Each flag reads clear in another message type, in a message
 * whose options do not close, and past IDEMIP_ICMP6_RA_BIT_MAX.
 */
typedef struct
{
    const embed_u8 *(*target)(const embed_u8 *m);
    const embed_u8 *(*rd_dest)(const embed_u8 *m);
    embed_u8 (*na_flags)(const embed_u8 *m);
    embed_u8 (*ra_cur_hop)(const embed_u8 *m);
    embed_u8 (*ra_flags)(const embed_u8 *m);
    embed_u16 (*ra_lifetime)(const embed_u8 *m);
    embed_u32 (*ra_reachable)(const embed_u8 *m);
    embed_u32 (*ra_retrans)(const embed_u8 *m);
    embed_bool (*ra_flag)(const embed_u8 *m, embed_word len, embed_u8 bit);
} Icmp6NdNs;
EMBED_TABLE_LAYOUT(Icmp6NdNs, target, rd_dest, na_flags, ra_cur_hop, ra_flags, ra_lifetime, ra_reachable, ra_retrans,
                   ra_flag);

/** @brief The Neighbor Discovery option format, RFC 4861 sec 4.6. */
typedef struct
{
    embed_u8 (*type)(const embed_u8 *o);
    embed_word (*len)(const embed_u8 *o);
    embed_bool (*ok)(const embed_u8 *opts, embed_word len);
} Icmp6NdOptNs;
EMBED_TABLE_LAYOUT(Icmp6NdOptNs, type, len, ok);

/**
 * @brief Writing a message into the caller's bytes, and the checksum that seals it.
 *
 * Each build returns how many octets it wrote. The buffer is the caller's and is not held past the
 * call. The checksum field is left zero, so a caller finishes a message with cksum_compute.
 *
 * @c neighbor_solicit is the RFC 4861 sec 4.3 message about @c target. @c lladdr is the Source Link-Layer Address
 * option, IDEMIP_MAC_LEN octets, or null for none. sec 4.3 has none where the source is the unspecified address.
 */
typedef struct
{
    void (*hdr)(embed_u8 *m, embed_u8 type, embed_u8 code);
    embed_word (*quote_len)(embed_word invoking_len);
    embed_word (*err)(embed_u8 *m, embed_u8 type, embed_u8 code, embed_u32 word, const embed_u8 *invoking,
                      embed_word invoking_len);
    embed_word (*dest_unreach)(embed_u8 *m, embed_u8 code, const embed_u8 *invoking, embed_word invoking_len);
    embed_word (*packet_too_big)(embed_u8 *m, embed_u32 mtu, const embed_u8 *invoking, embed_word invoking_len);
    embed_word (*time_exceeded)(embed_u8 *m, embed_u8 code, const embed_u8 *invoking, embed_word invoking_len);
    embed_word (*param_problem)(embed_u8 *m, embed_u8 code, embed_u32 pointer, const embed_u8 *invoking,
                                embed_word invoking_len);
    embed_word (*echo_reply)(embed_u8 *m, embed_u16 id, embed_u16 seq, const embed_u8 *data, embed_word data_len);
    embed_word (*neighbor_solicit)(embed_u8 *m, const embed_u8 *target, const embed_u8 *lladdr);
    embed_u16 (*cksum_compute)(const embed_u8 *m, embed_word len, const embed_u8 *src, const embed_u8 *dst);
} Icmp6BuildNs;
EMBED_TABLE_LAYOUT(Icmp6BuildNs, hdr, quote_len, err, dest_unreach, packet_too_big, time_exceeded, param_problem,
                   echo_reply, neighbor_solicit, cksum_compute);

/** @name The entries the tables point at.
 *  @brief Nameable so a static const table can name them, and for no other reason. The tables are
 *         still the whole surface: call through them.
 *  @{ */
embed_u8 idemip_icmp6_type(const embed_u8 *m);
embed_u8 idemip_icmp6_code(const embed_u8 *m);
embed_u16 idemip_icmp6_cksum(const embed_u8 *m);
embed_bool idemip_icmp6_is_informational(const embed_u8 *m);
embed_u16 idemip_icmp6_id(const embed_u8 *m);
embed_u16 idemip_icmp6_seq(const embed_u8 *m);
embed_u32 idemip_icmp6_mtu(const embed_u8 *m);
embed_u32 idemip_icmp6_pointer(const embed_u8 *m);

embed_bool idemip_icmp6_is_nd(embed_u8 type);
embed_bool idemip_icmp6_is_mld(embed_u8 type);
embed_word idemip_icmp6_nd_hdr_len(embed_u8 type);

embed_u16 idemip_icmp6_mld_max_resp(const embed_u8 *m);
const embed_u8 *idemip_icmp6_mld_group(const embed_u8 *m);
embed_u32 idemip_icmp6_mld2_max_resp_ms(const embed_u8 *m);
embed_u8 idemip_icmp6_mld2_qrv(const embed_u8 *m);
embed_u32 idemip_icmp6_mld2_qqi_s(const embed_u8 *m);
embed_u16 idemip_icmp6_mld2_nsrc(const embed_u8 *m);
const embed_u8 *idemip_icmp6_mld2_sources(const embed_u8 *m);

const embed_u8 *idemip_icmp6_nd_target(const embed_u8 *m);
const embed_u8 *idemip_icmp6_rd_dest(const embed_u8 *m);
embed_u8 idemip_icmp6_na_flags(const embed_u8 *m);
embed_u8 idemip_icmp6_ra_cur_hop(const embed_u8 *m);
embed_u8 idemip_icmp6_ra_flags(const embed_u8 *m);
embed_u16 idemip_icmp6_ra_lifetime(const embed_u8 *m);
embed_u32 idemip_icmp6_ra_reachable(const embed_u8 *m);
embed_u32 idemip_icmp6_ra_retrans(const embed_u8 *m);
embed_bool idemip_icmp6_ra_flag(const embed_u8 *m, embed_word len, embed_u8 bit);

embed_u8 idemip_icmp6_nd_opt_type(const embed_u8 *o);
embed_word idemip_icmp6_nd_opt_len(const embed_u8 *o);
embed_bool idemip_icmp6_nd_opts_ok(const embed_u8 *opts, embed_word len);

void idemip_icmp6_hdr_write(embed_u8 *m, embed_u8 type, embed_u8 code);
embed_word idemip_icmp6_err_quote_len(embed_word invoking_len);
embed_word idemip_icmp6_err_build(embed_u8 *m, embed_u8 type, embed_u8 code, embed_u32 word, const embed_u8 *invoking,
                                  embed_word invoking_len);
embed_word idemip_icmp6_dest_unreach_build(embed_u8 *m, embed_u8 code, const embed_u8 *invoking,
                                           embed_word invoking_len);
embed_word idemip_icmp6_packet_too_big_build(embed_u8 *m, embed_u32 mtu, const embed_u8 *invoking,
                                             embed_word invoking_len);
embed_word idemip_icmp6_time_exceeded_build(embed_u8 *m, embed_u8 code, const embed_u8 *invoking,
                                            embed_word invoking_len);
embed_word idemip_icmp6_param_problem_build(embed_u8 *m, embed_u8 code, embed_u32 pointer, const embed_u8 *invoking,
                                            embed_word invoking_len);
embed_word idemip_icmp6_echo_reply_build(embed_u8 *m, embed_u16 id, embed_u16 seq, const embed_u8 *data,
                                         embed_word data_len);
embed_word idemip_icmp6_neighbor_solicit_build(embed_u8 *m, const embed_u8 *target, const embed_u8 *lladdr);
embed_u16 idemip_icmp6_cksum_compute(const embed_u8 *m, embed_word len, const embed_u8 *src, const embed_u8 *dst);
/** @} */

/**
 * @brief The module namespaces.
 *
 * static const, like every other module's. gcc devirtualizes a call through one down to the
 * inlined body and cannot do that through an extern one, where the table is in another
 * translation unit and every call is a load and an indirect jump.
 */
EMBED_TABLE_STORAGE Icmp6ReadNs icmp6_read EMBED_UNUSED = {
    .type = idemip_icmp6_type,
    .code = idemip_icmp6_code,
    .cksum = idemip_icmp6_cksum,
    .is_informational = idemip_icmp6_is_informational,
    .id = idemip_icmp6_id,
    .seq = idemip_icmp6_seq,
    .mtu = idemip_icmp6_mtu,
    .pointer = idemip_icmp6_pointer,
};

EMBED_TABLE_STORAGE Icmp6ClassNs icmp6_class EMBED_UNUSED = {
    .is_nd = idemip_icmp6_is_nd,
    .is_mld = idemip_icmp6_is_mld,
    .nd_hdr_len = idemip_icmp6_nd_hdr_len,
};

EMBED_TABLE_STORAGE Icmp6MldNs icmp6_mld EMBED_UNUSED = {
    .max_resp = idemip_icmp6_mld_max_resp,
    .group = idemip_icmp6_mld_group,
    .max_resp_ms = idemip_icmp6_mld2_max_resp_ms,
    .qrv = idemip_icmp6_mld2_qrv,
    .qqi_s = idemip_icmp6_mld2_qqi_s,
    .nsrc = idemip_icmp6_mld2_nsrc,
    .sources = idemip_icmp6_mld2_sources,
};

EMBED_TABLE_STORAGE Icmp6NdNs icmp6_nd EMBED_UNUSED = {
    .target = idemip_icmp6_nd_target,
    .rd_dest = idemip_icmp6_rd_dest,
    .na_flags = idemip_icmp6_na_flags,
    .ra_cur_hop = idemip_icmp6_ra_cur_hop,
    .ra_flags = idemip_icmp6_ra_flags,
    .ra_lifetime = idemip_icmp6_ra_lifetime,
    .ra_reachable = idemip_icmp6_ra_reachable,
    .ra_retrans = idemip_icmp6_ra_retrans,
    .ra_flag = idemip_icmp6_ra_flag,
};

EMBED_TABLE_STORAGE Icmp6NdOptNs icmp6_nd_opt EMBED_UNUSED = {
    .type = idemip_icmp6_nd_opt_type,
    .len = idemip_icmp6_nd_opt_len,
    .ok = idemip_icmp6_nd_opts_ok,
};

EMBED_TABLE_STORAGE Icmp6BuildNs icmp6_build EMBED_UNUSED = {
    .hdr = idemip_icmp6_hdr_write,
    .quote_len = idemip_icmp6_err_quote_len,
    .err = idemip_icmp6_err_build,
    .dest_unreach = idemip_icmp6_dest_unreach_build,
    .packet_too_big = idemip_icmp6_packet_too_big_build,
    .time_exceeded = idemip_icmp6_time_exceeded_build,
    .param_problem = idemip_icmp6_param_problem_build,
    .echo_reply = idemip_icmp6_echo_reply_build,
    .neighbor_solicit = idemip_icmp6_neighbor_solicit_build,
    .cksum_compute = idemip_icmp6_cksum_compute,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_ICMPV6_H
