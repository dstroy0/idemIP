// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ip4_security.h
 * @brief The security options of IPv4, RFC 1108: a classification level and the authorities whose rules protect the
 * datagram.
 *
 * The parameters of a port are the policy, and the caller writes them. @ref Netif has one set for each interface. An
 * interface with none does not process the option, and its datagrams go through as they are. RFC 1108 sec 2.7: "all
 * systems must be capable of accepting datagrams containing this option, irrespective of whether the option is
 * processed or not."
 *
 * Reads and writes the header that the operands name. Holds nothing.
 */

#ifndef IDEMIP_IP4_SECURITY_H
#define IDEMIP_IP4_SECURITY_H

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY

EMBED_BEGIN_DECLS

/**
 * @name The classification levels of RFC 1108 sec 2.3 Table 1
 * The order is Top Secret, Secret, Confidential, Unclassified. The values have no order as numbers.
 * @{
 */
#define IDEMIP_IP4_SECURITY_TOP_SECRET 0x3Du
#define IDEMIP_IP4_SECURITY_SECRET 0x5Au
#define IDEMIP_IP4_SECURITY_CONFIDENTIAL 0x96u
#define IDEMIP_IP4_SECURITY_UNCLASSIFIED 0xABu
/** @} */

/**
 * @name The protection authorities of RFC 1108 sec 2.4 Table 2
 * Two octets as they are in the option. Bit 7 of each octet says that one more octet comes, so it is no flag.
 * @{
 */
#define IDEMIP_IP4_SECURITY_GENSER 0x8000u
#define IDEMIP_IP4_SECURITY_SIOP_ESI 0x4000u
#define IDEMIP_IP4_SECURITY_SCI 0x2000u
#define IDEMIP_IP4_SECURITY_NSA 0x1000u
#define IDEMIP_IP4_SECURITY_DOE 0x0800u
/** @} */

/**
 * @brief The label of a datagram.
 * @var Ip4SecurityLabel::authority the authorities, as the flags above
 * @var Ip4SecurityLabel::level     the classification level. Zero is no label
 */
typedef struct
{
    embed_u16 authority;
    embed_u8 level;
} Ip4SecurityLabel;

/**
 * @brief Some of the authority fields of a set: each one with every flag of @c all, and with no flag that is in neither
 * member.
 *
 * RFC 1108 sec 2.5 (c) recommends the notation COMB(GENSER,NSA,SCI), "in which 'COMB' means ANY combination of the
 * flags referenced as parameters of the COMB function are allowed". That is a term with these flags in @c any and none
 * in @c all. A term with no flag in @c any is one field.
 */
typedef struct
{
    embed_u16 all;
    embed_u16 any;
} Ip4SecurityTerm;

/**
 * @brief A set of authority fields: the fields of each term. The caller keeps the terms, so the set has no bound.
 *
 * RFC 1108 sec 2.5 (c): "A compliant implementation must be capable of representing at least 256 distinct Protection
 * Authority flag fields". A set of no terms has no field, and the field with no flag is in a set only where a term has
 * it.
 */
typedef struct
{
    const Ip4SecurityTerm *term;
    embed_u16 count;
} Ip4SecuritySet;

/**
 * @brief The parameters of the system, RFC 1108 sec 2.5 (a) to (d).
 * @var Ip4SecuritySystem::in        SYSTEM-AUTHORITY-IN
 * @var Ip4SecuritySystem::out       SYSTEM-AUTHORITY-OUT
 * @var Ip4SecuritySystem::level_max SYSTEM-LEVEL-MAX
 * @var Ip4SecuritySystem::level_min SYSTEM-LEVEL-MIN
 */
typedef struct
{
    Ip4SecuritySet in;
    Ip4SecuritySet out;
    embed_u8 level_max;
    embed_u8 level_min;
} Ip4SecuritySystem;

/**
 * @brief The parameters of an interface, RFC 1108 sec 2.5 (e) to (l).
 * @var Ip4SecurityPort::system            the parameters of the system. Each interface has the same ones
 * @var Ip4SecurityPort::in                PORT-AUTHORITY-IN
 * @var Ip4SecurityPort::out               PORT-AUTHORITY-OUT
 * @var Ip4SecurityPort::implicit          PORT-IMPLICIT-LABEL. It is the label of a datagram that has no option on this
 *                                         link, and the one of a datagram whose sender names none
 * @var Ip4SecurityPort::authority_error   PORT-AUTHORITY-ERROR
 * @var Ip4SecurityPort::level_max         PORT-LEVEL-MAX
 * @var Ip4SecurityPort::level_min         PORT-LEVEL-MIN
 * @var Ip4SecurityPort::required_receive  PORT-BSO-REQUIRED-RECEIVE
 * @var Ip4SecurityPort::required_transmit PORT-BSO-REQUIRED-TRANSMIT
 */
typedef struct
{
    const Ip4SecuritySystem *system;
    Ip4SecuritySet in;
    Ip4SecuritySet out;
    Ip4SecurityLabel implicit;
    embed_u16 authority_error;
    embed_u8 level_max;
    embed_u8 level_min;
    embed_bool required_receive;
    embed_bool required_transmit;
} Ip4SecurityPort;

/** @brief What the label of a received datagram is to its port. */
EMBED_ENUM_BYTE(IdemIpIp4SecurityKind,
                IDEMIP_IP4_SECURITY_OK = 0,    ///< the port takes the datagram
                IDEMIP_IP4_SECURITY_MISSING,   ///< sec 2.8.1: there is no option, and the port requires one
                IDEMIP_IP4_SECURITY_MALFORMED, ///< sec 2.8.1: an option is not well formed
                IDEMIP_IP4_SECURITY_RANGE,     ///< sec 2.8.2: the label is out of the range of the port
);

/**
 * @brief What a read takes.
 * @var Ip4SecurityReadArgs::hdr     a header that @ref idemip_ip4_verify passed
 * @var Ip4SecurityReadArgs::port    the parameters of the interface that it came by
 * @var Ip4SecurityReadArgs::label   takes the label of the option, or the implicit one. Its level is zero for a
 *                                   datagram that is missing an option or has one that is not well formed
 * @var Ip4SecurityReadArgs::problem takes the offset of the option that a Parameter Problem points at, from the start
 *                                   of the header. It is written for IDEMIP_IP4_SECURITY_MALFORMED alone
 */
typedef struct
{
    const embed_u8 *hdr;
    const Ip4SecurityPort *port;
    Ip4SecurityLabel *label;
    embed_u8 *problem;
} Ip4SecurityReadArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    embed_bool (*port_ok)(const Ip4SecurityPort *port);
    IdemIpIp4SecurityKind (*read)(const Ip4SecurityReadArgs *args);
    embed_bool (*may_send)(const Ip4SecurityPort *port, const Ip4SecurityLabel *label);
    embed_bool (*holds)(const embed_u8 *options, embed_word len);
    embed_word (*len)(const Ip4SecurityLabel *label);
    embed_word (*write)(embed_u8 *hdr, const Ip4SecurityLabel *label);
} Ip4SecurityNs;
EMBED_TABLE_LAYOUT(Ip4SecurityNs, port_ok, read, may_send, holds, len, write);

/**
 * @brief Whether the parameters of a port agree with each other and with the ones of the system (RFC 1108 sec 2.5).
 *
 * @param port the parameters
 * @return False where a relationship of sec 2.5 does not hold, where the port cannot send its error label or its
 *         implicit label, where it takes no datagram with its implicit label, and where it requires the option on
 *         receipt and not on transmission.
 */
embed_bool idemip_ip4_security_port_ok(const Ip4SecurityPort *port);

/**
 * @brief The input processing of RFC 1108 sec 2.7.2, over one header.
 *
 * @param args the header, the port, and where the label goes
 * @return What the label is to the port.
 */
IdemIpIp4SecurityKind idemip_ip4_security_read(const Ip4SecurityReadArgs *args);

/**
 * @brief The rule of RFC 1108 sec 2.7.3 for a datagram that goes out.
 *
 * @param port  the parameters of the interface
 * @param label the label of the datagram
 * @return Whether the label is in the range of the port.
 */
embed_bool idemip_ip4_security_may_send(const Ip4SecurityPort *port, const Ip4SecurityLabel *label);

/**
 * @brief Whether some options have a security option, or have an octet where no next option can be found.
 *
 * @param options the option octets of a header
 * @param len     how many there are
 * @return True for each of the two security options.
 */
embed_bool idemip_ip4_security_holds(const embed_u8 *options, embed_word len);

/**
 * @brief The octets that a label adds to a header, with the No Operations behind it.
 *
 * @param label the label
 * @return A multiple of four.
 */
embed_word idemip_ip4_security_len(const Ip4SecurityLabel *label);

/**
 * @brief Put a label in a header as its first option, and compute the checksum again.
 *
 * The payload starts @ref Ip4SecurityNs::len octets behind the header, and the write fills the gap.
 *
 * @param hdr   the header, with no security option
 * @param label the label
 * @return The octets that the header grew by. Zero where the options have no room for it or the datagram would be too
 *         long. The header then stays as it was.
 */
embed_word idemip_ip4_security_write(embed_u8 *hdr, const Ip4SecurityLabel *label);

EMBED_TABLE_STORAGE Ip4SecurityNs ip4_security EMBED_UNUSED = {
    .port_ok = idemip_ip4_security_port_ok,
    .read = idemip_ip4_security_read,
    .may_send = idemip_ip4_security_may_send,
    .holds = idemip_ip4_security_holds,
    .len = idemip_ip4_security_len,
    .write = idemip_ip4_security_write,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IP4_SECURITY

#endif // IDEMIP_IP4_SECURITY_H
