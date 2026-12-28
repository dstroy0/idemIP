// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_options.h
 * @brief The transport options of UDP, RFC 9868: read them from a datagram, and put them behind one.
 *
 * The options are in the surplus area, the octets of the IP payload after the ones that the UDP Length has. RFC 9868
 * sec 9 starts the area with a checksum of its own, the OCS. A receiver without the options does not read the area.
 *
 * read gives a verdict and the options of one datagram. build puts options behind a datagram, or makes one fragment of
 * sec 11.4. Neither holds a state, so they take no borrow.
 *
 * Sec 11.4 has the Frag. Offset "measured from the start of the original UDP datagram's header". It also has the offset
 * of a single fragment as zero, and no fragment has a UDP header in its data (Figure 12, and the 8 octets of the
 * formula of sec 11.6). So here offset 0 is the first octet after that header. The RDOS counts the 8 octets of the
 * header.
 */

#ifndef IDEMIP_UDP_OPTIONS_H
#define IDEMIP_UDP_OPTIONS_H

#include "src/idemip_config.h"

#if IDEMIP_ENABLE_UDP

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The option kinds, RFC 9868 sec 10 Table 1
// ---------------------------------------------------------------------------

#define IDEMIP_UDP_OPT_EOL 0u      ///< End of Options List
#define IDEMIP_UDP_OPT_NOP 1u      ///< No Operation
#define IDEMIP_UDP_OPT_APC 2u      ///< Additional Payload Checksum
#define IDEMIP_UDP_OPT_FRAG 3u     ///< Fragmentation
#define IDEMIP_UDP_OPT_MDS 4u      ///< Maximum Datagram Size
#define IDEMIP_UDP_OPT_MRDS 5u     ///< Maximum Reassembled Datagram Size
#define IDEMIP_UDP_OPT_REQ 6u      ///< Echo Request
#define IDEMIP_UDP_OPT_RES 7u      ///< Echo Response
#define IDEMIP_UDP_OPT_TIME 8u     ///< Timestamp
#define IDEMIP_UDP_OPT_EXP 127u    ///< RFC 3692 experiments
#define IDEMIP_UDP_OPT_UNSAFE 192u ///< the first UNSAFE kind, which a receiver cannot pass over

#define IDEMIP_UDP_OPT_LEN_APC 6u
#define IDEMIP_UDP_OPT_LEN_FRAG 10u      ///< a fragment with more of them behind it
#define IDEMIP_UDP_OPT_LEN_FRAG_LAST 12u ///< the terminal fragment, with the RDOS
#define IDEMIP_UDP_OPT_LEN_MDS 4u
#define IDEMIP_UDP_OPT_LEN_MRDS 5u
#define IDEMIP_UDP_OPT_LEN_REQ 6u
#define IDEMIP_UDP_OPT_LEN_RES 6u
#define IDEMIP_UDP_OPT_LEN_TIME 10u
#define IDEMIP_UDP_OPT_LEN_EXTENDED 255u ///< the Length that has a 16-bit Extended Length behind it

/** @brief RFC 9868 sec 11.6, the sizes that each receiver takes: two fragments, and a datagram of these octets. */
#define IDEMIP_UDP_MRDS_IP4 2926u
#define IDEMIP_UDP_MRDS_IP6 2886u
#define IDEMIP_UDP_MRDS_SEGS 2u

/** @brief One bit for each option that a datagram has. */
#define IDEMIP_UDP_HAS_APC (1u << 0)
#define IDEMIP_UDP_HAS_MDS (1u << 1)
#define IDEMIP_UDP_HAS_MRDS (1u << 2)
#define IDEMIP_UDP_HAS_REQ (1u << 3)
#define IDEMIP_UDP_HAS_RES (1u << 4)
#define IDEMIP_UDP_HAS_TIME (1u << 5)
#define IDEMIP_UDP_HAS_EXP (1u << 6)
#define IDEMIP_UDP_HAS_FRAG (1u << 7)

/**
 * @brief The options of one datagram. RFC 9868 sec 15: "Options and their processing status (success/fail) MUST be
 *        available to the user".
 *
 * @var UdpOptions::present     the IDEMIP_UDP_HAS_ bits
 * @var UdpOptions::apc_failed  the APC does not match the user data, or its Length is unknown. Sec 11.3 gives the
 *                              datagram to the application with this flag. build does not read it
 * @var UdpOptions::nop_run     more than seven NOPs in succession, which sec 11.2 has a receiver log if they persist
 * @var UdpOptions::mds         the largest datagram that the peer takes without IP fragments, a hint
 * @var UdpOptions::mrds        the largest reassembled datagram that the peer takes, with its UDP header
 * @var UdpOptions::mrds_segs   the number of fragments that it takes for one
 * @var UdpOptions::req         the token of an Echo Request
 * @var UdpOptions::res         the token of an Echo Response. Sec 11.7: it "MUST be a token received in a REQ Option"
 * @var UdpOptions::tsval       the timestamp of the sender. Sec 11.8 has zero as no request
 * @var UdpOptions::tsecr       the timestamp that it echoes. Zero is no echo
 * @var UdpOptions::exp_off     the first EXP option, counted from the UDP header. build does not write one
 * @var UdpOptions::exp_len     its octets, with the Kind and the Length
 * @var UdpOptions::frag_id     the Identification of the original datagram
 * @var UdpOptions::frag_offset the place of the data in it. Offset 0 is the first octet after its UDP header
 * @var UdpOptions::frag_last   the terminal fragment, which has the RDOS
 * @var UdpOptions::rdos        the end of the original user data, counted from the original UDP header
 * @var UdpOptions::frag_start  the data of the fragment, counted from its UDP header. build computes it
 * @var UdpOptions::frag_len    its octets
 */
typedef struct
{
    embed_u32 req;
    embed_u32 res;
    embed_u32 tsval;
    embed_u32 tsecr;
    embed_u32 frag_id;
    embed_u16 present;
    embed_u16 mds;
    embed_u16 mrds;
    embed_u16 exp_off;
    embed_u16 exp_len;
    embed_u16 frag_offset;
    embed_u16 rdos;
    embed_u16 frag_start;
    embed_u16 frag_len;
    embed_u8 mrds_segs;
    embed_bool frag_last;
    embed_bool apc_failed;
    embed_bool nop_run;
} UdpOptions;

/** @brief What the caller does with a datagram whose UDP checksum is good, RFC 9868 sec 14. */
EMBED_ENUM_BYTE(IdemIpUdpOptionsVerdict,
                /** No surplus area. The user data goes to the application. */
                IDEMIP_UDP_OPTIONS_NONE = 0,
                /** The user data goes to the application, with the options. */
                IDEMIP_UDP_OPTIONS_READ,
                /** The area is not options, or has a fault. Sec 9: "all options MUST be ignored and the surplus area
                 *  silently discarded". The user data goes to the application. */
                IDEMIP_UDP_OPTIONS_IGNORED,
                /** A fragment. Sec 11.4: "Individual UDP fragments MUST NOT be forwarded to the user." */
                IDEMIP_UDP_OPTIONS_FRAGMENT,
                /** An UNSAFE option that this library does not support, or a FRAG with an unknown Length. The user data
                 *  does not go to the application. Sec 14 still delivers a datagram of zero octets, as a receiver
                 *  without options does. A datagram that came from fragments delivers nothing. */
                IDEMIP_UDP_OPTIONS_UNSAFE,
                /** The same in a fragment. Sec 12 drops the datagram that it is a part of. frag_id is set. */
                IDEMIP_UDP_OPTIONS_UNSAFE_FRAGMENT, );

/**
 * @brief What read takes.
 *
 * @var UdpOptionsReadArgs::udp         the UDP header, with its Length good and its checksum verified. For a datagram
 *                                      that came from fragments, a header with the RDOS as its Length and with the
 *                                      checksum zero
 * @var UdpOptionsReadArgs::len         the octets of the IP payload from there
 * @var UdpOptionsReadArgs::reassembled the datagram came from fragments, so a FRAG option in it has no meaning
 */
typedef struct
{
    const embed_u8 *udp;
    embed_word len;
    embed_bool reassembled;
} UdpOptionsReadArgs;

/**
 * @brief What build takes.
 *
 * @var UdpOptionsBuildArgs::udp       the UDP header and the user data. Its Length and its checksum are set, and the
 *                                     checksum does not have the surplus area in it
 * @var UdpOptionsBuildArgs::cap       the octets at @c udp
 * @var UdpOptionsBuildArgs::set       the options to put there
 * @var UdpOptionsBuildArgs::frag_data the data of a fragment, with IDEMIP_UDP_HAS_FRAG. It does not overlap @c udp
 * @var UdpOptionsBuildArgs::frag_len  its octets
 * @var UdpOptionsBuildArgs::min_len   the least octets of the IP payload. Sec 15 fills the rest with zeros, for a probe
 *                                     of the path MTU. A fragment does not read it
 * @var UdpOptionsBuildArgs::no_ocs    leave the OCS at zero. Sec 9 permits it for a datagram with a zero UDP checksum
 *                                     alone, such as an original datagram ahead of its fragments
 */
typedef struct
{
    embed_u8 *udp;
    embed_word cap;
    const UdpOptions *set;
    const embed_u8 *frag_data;
    embed_word frag_len;
    embed_word min_len;
    embed_bool no_ocs;
} UdpOptionsBuildArgs;

/**
 * @brief The options of RFC 9868.
 *
 * With IDEMIP_ENABLE_UDP_OPTIONS at 0, read reports IDEMIP_UDP_OPTIONS_IGNORED for each surplus area, as a receiver
 * without the options does, and build puts nothing.
 *
 * @var UdpOptionsNs::read  read the options of one datagram
 * @var UdpOptionsNs::build put options behind a datagram, or make a fragment
 * @var UdpOptionsNs::size  the octets that a set of options takes with no OCS
 * @var UdpOptionsNs::crc32c the CRC of the APC, over any octets
 */
typedef struct
{
    IdemIpUdpOptionsVerdict (*read)(const UdpOptionsReadArgs *args, UdpOptions *out);
    embed_word (*build)(const UdpOptionsBuildArgs *args);
    embed_word (*size)(const UdpOptions *set);
    embed_u32 (*crc32c)(const embed_u8 *data, embed_word len);
} UdpOptionsNs;
EMBED_TABLE_LAYOUT(UdpOptionsNs, read, build, size, crc32c);

/**
 * @brief Read the options of one datagram, by the rules of RFC 9868 sec 9, sec 10 and sec 14.
 *
 * @param args the datagram
 * @param out  its options. All zero for IDEMIP_UDP_OPTIONS_NONE, IDEMIP_UDP_OPTIONS_IGNORED and
 * IDEMIP_UDP_OPTIONS_UNSAFE
 * @return What the caller does with the datagram.
 */
IdemIpUdpOptionsVerdict idemip_udp_options_read(const UdpOptionsReadArgs *args, UdpOptions *out);

/**
 * @brief Put options behind a datagram.
 *
 * @param args the datagram and the options
 * @return The octets of the IP payload. Zero when they do not fit, for a FRAG option on a datagram with user data, for
 * a terminal fragment whose RDOS is not in the original datagram, and for @c no_ocs with a UDP checksum.
 */
embed_word idemip_udp_options_build(const UdpOptionsBuildArgs *args);

/** @brief The octets that the options of @p set take in a datagram, with no OCS and no alignment ahead of them. */
embed_word idemip_udp_options_size(const UdpOptions *set);

/**
 * @brief The CRC32c of RFC 9868 sec 11.3, "as used for iSCSI".
 *
 * @param data the octets
 * @param len  their count
 * @return The CRC as a number. The option has its low octet first, which is the order of RFC 7143 sec A.4.
 */
embed_u32 idemip_udp_options_crc32c(const embed_u8 *data, embed_word len);

EMBED_TABLE_STORAGE UdpOptionsNs udp_options EMBED_UNUSED = {
    .read = idemip_udp_options_read,
    .build = idemip_udp_options_build,
    .size = idemip_udp_options_size,
    .crc32c = idemip_udp_options_crc32c,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_UDP

#endif // IDEMIP_UDP_OPTIONS_H
