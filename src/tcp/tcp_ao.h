// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_ao.h
 * @brief The TCP Authentication Option of RFC 5925, with the algorithms of RFC 5926.
 *
 * This module holds the Master Key Tuples of RFC 5925 sec 3.1. The parameters of each connection are in its TCB, as
 * @ref TcpPcbAo, so they start and end with the connection. The traffic keys of sec 5.2 come new for each segment, and
 * no copy of one stays.
 *
 * An active OPEN calls @ref TcpAoNs::open once the connection-id is known. Each segment that goes out has the option of
 * IDEMIP_TCP_OUT_OPT_AO from TcpOut.build, and @ref TcpAoNs::sign then fills it. Dispatch calls @ref TcpAoNs::check for
 * each segment that comes in.
 *
 * A connection starts with the option or never has it, because RFC 5925 has no way to add it later.
 *
 * sec 7.8: with the option on a connection in a synchronized state, an implementation "MUST default to ignore incoming
 * ICMPv4 messages of Type 3 (destination unreachable), Codes 2-4" and ICMPv6 Type 1, Codes 1 and 4. Dispatch does so,
 * with IDEMIP_ENABLE_TCP_ICMP, and @ref TcpPcbAo::take_icmp turns it off for one connection. Without code 4, IPv4 path
 * MTU discovery has no message to work from, so such a connection needs the probes of RFC 4821. sec 7.7 recommends
 * keepalives, because a peer that restarts cannot sign a reset.
 *
 * The TCP MD5 option of RFC 2385 is not here. RFC 5925 obsoletes it.
 */

#ifndef IDEMIP_TCP_AO_H
#define IDEMIP_TCP_AO_H

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#if IDEMIP_ENABLE_TCP

#include "src/aes_cmac.h"
#include "src/sha1.h"
#include "src/tcp/tcp_pcb.h"

EMBED_BEGIN_DECLS

/** @brief Octets of an IPv6 address, which an IPv4 one uses the first four of. */
#define IDEMIP_TCP_AO_ADDR_BYTES 16u

/** @brief No key, where an entry gives the number of one. */
#define IDEMIP_TCP_AO_NONE 0xFFu

/** @brief The two algorithms that RFC 5926 sec 2.2 makes mandatory. Each one is a KDF and a MAC. */
typedef enum
{
    IDEMIP_TCP_AO_SHA1 = 0, ///< KDF_HMAC_SHA1 and HMAC-SHA-1-96 (sec 3.1.1.1, sec 3.2.1)
    IDEMIP_TCP_AO_AES128,   ///< KDF_AES_128_CMAC and AES-128-CMAC-96 (sec 3.1.1.2, sec 3.2.2)
    IDEMIP_TCP_AO_ALGS
} IdemIpTcpAoAlg;

/** @brief What a check found. The segment goes on to TCP for the first three and for no other. */
typedef enum
{
    IDEMIP_TCP_AO_ABSENT = 0,     ///< no option, and no key for the pair
    IDEMIP_TCP_AO_VALID,          ///< the MAC is that of the segment
    IDEMIP_TCP_AO_UNMATCHED,      ///< an option, and no key for the pair. sec 7.3 has the default accept it
    IDEMIP_TCP_AO_DROP_UNMATCHED, ///< the same, where the policy discards it
    IDEMIP_TCP_AO_DROP_OPTION,    ///< a short option, a second one, or one with the MD5 option (sec 2.2)
    IDEMIP_TCP_AO_DROP_MISSING,   ///< no option on a segment that must have one
    IDEMIP_TCP_AO_DROP_KEY,       ///< no key of the pair has this KeyID
    IDEMIP_TCP_AO_DROP_LENGTH,    ///< the length is not that of the algorithm (sec 7.5 step 2.a)
    IDEMIP_TCP_AO_DROP_MAC,       ///< another MAC, or the initial sequence numbers are not known
    IDEMIP_TCP_AO_VERDICTS
} IdemIpTcpAoVerdict;

/**
 * @brief A Master Key Tuple of RFC 5925 sec 3.1, for add.
 *
 * @var TcpAoKeyArgs::key          the master key, any octets. RFC 5926 sec 3.1.1.2 recommends 16 random ones
 * @var TcpAoKeyArgs::local_ip     the local address, or EMBED_NULL for each one
 * @var TcpAoKeyArgs::remote_ip    the remote address or prefix
 * @var TcpAoKeyArgs::key_len      octets of the key, 1 to IDEMIP_TCP_AO_KEY_MAX
 * @var TcpAoKeyArgs::local_port   the local port, or 0 for each one
 * @var TcpAoKeyArgs::remote_port  the remote port, or 0 for each one
 * @var TcpAoKeyArgs::ip_version   4 or 6
 * @var TcpAoKeyArgs::remote_bits  the bits of the remote prefix, 0 for each address
 * @var TcpAoKeyArgs::send_id      SendID, which goes out as the KeyID
 * @var TcpAoKeyArgs::recv_id      RecvID, which the KeyID of a segment must equal
 * @var TcpAoKeyArgs::alg          the KDF and the MAC
 * @var TcpAoKeyArgs::skip_options the TCP option flag, turned around: a zeroed member has the MAC cover the other
 *                                 options, which is the default of sec 5.1
 */
typedef struct
{
    const embed_u8 *key;
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
    embed_u16 key_len;
    embed_u16 local_port;
    embed_u16 remote_port;
    embed_u8 ip_version;
    embed_u8 remote_bits;
    embed_u8 send_id;
    embed_u8 recv_id;
    IdemIpTcpAoAlg alg;
    embed_bool skip_options;
} TcpAoKeyArgs;

/**
 * @brief A connection, for open and select.
 *
 * @var TcpAoConnArgs::state       the parameters of the connection, in its TcpPcbCtl
 * @var TcpAoConnArgs::local_ip    its local address
 * @var TcpAoConnArgs::remote_ip   its remote address
 * @var TcpAoConnArgs::local_port  its local port
 * @var TcpAoConnArgs::remote_port its remote port
 * @var TcpAoConnArgs::ip_version  4 or 6
 * @var TcpAoConnArgs::send_id     select: the SendID of the key to sign with, the current_key of sec 4
 * @var TcpAoConnArgs::recv_id     select: the RecvID of the key to ask the peer for, the rnext_key of sec 4
 */
typedef struct
{
    TcpPcbAo *state;
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
    embed_u16 local_port;
    embed_u16 remote_port;
    embed_u8 ip_version;
    embed_u8 send_id;
    embed_u8 recv_id;
} TcpAoConnArgs;

/**
 * @brief A segment, for sign and check.
 *
 * @var TcpAoSegArgs::seg       the segment from its Source Port. Sign writes in it, and check does not
 * @var TcpAoSegArgs::state     the parameters of the connection. A check with no TCB makes them here
 * @var TcpAoSegArgs::local_ip  the local address
 * @var TcpAoSegArgs::remote_ip the remote address
 * @var TcpAoSegArgs::len       octets of the segment
 * @var TcpAoSegArgs::iss       the ISS of the connection
 * @var TcpAoSegArgs::irs       its IRS
 * @var TcpAoSegArgs::ip_version 4 or 6
 * @var TcpAoSegArgs::held      check: a TCB holds the connection
 * @var TcpAoSegArgs::irs_known check: the TCB has the IRS, so it is past SYN-SENT
 */
typedef struct
{
    embed_u8 *seg;
    TcpPcbAo *state;
    const embed_u8 *local_ip;
    const embed_u8 *remote_ip;
    embed_word len;
    embed_u32 iss;
    embed_u32 irs;
    embed_u8 ip_version;
    embed_bool held;
    embed_bool irs_known;
} TcpAoSegArgs;

/**
 * @brief What info gives of one key. The key itself stays out of it.
 *
 * @var TcpAoInfo::counts  the checks with each verdict since the clear, for the STATUS of sec 7.3
 * @var TcpAoInfo::send_id the SendID
 * @var TcpAoInfo::recv_id the RecvID
 * @var TcpAoInfo::alg     the algorithm
 * @var TcpAoInfo::in_use  the place holds a key
 */
typedef struct
{
    embed_u32 counts[IDEMIP_TCP_AO_VERDICTS];
    embed_u8 send_id;
    embed_u8 recv_id;
    IdemIpTcpAoAlg alg;
    embed_bool in_use;
} TcpAoInfo;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var TcpAoIo::key_args  what an add takes
 * @var TcpAoIo::conn_args what an open and a select take
 * @var TcpAoIo::seg_args  what a sign and a check take
 * @var TcpAoIo::info      what an info gives
 * @var TcpAoIo::status    what the call came to
 * @var TcpAoIo::verdict   what a check found
 * @var TcpAoIo::index     the number of a key: add gives it, and remove and info take it
 * @var TcpAoIo::discard   what policy takes: discard a segment with an option that no key matches
 */
typedef struct
{
    TcpAoKeyArgs key_args;
    TcpAoConnArgs conn_args;
    TcpAoSegArgs seg_args;
    TcpAoInfo info;
    IdemIpStatus status;
    IdemIpTcpAoVerdict verdict;
    embed_u8 index;
    embed_bool discard;
} TcpAoIo;

#define IDEMIP_TCP_AO_OFF_IO 0u                                                     ///< the operand and result block
#define IDEMIP_TCP_AO_OFF_CTX IDEMIP_ROUND_UP(EMBED_SIZEOF(TcpAoIo), IDEMIP_ALIGN)  ///< the keys
#define IDEMIP_TCP_AO_OFF_WORK (IDEMIP_TCP_AO_CTX_BYTES)                            ///< the hash or the cipher
#define IDEMIP_TCP_AO_OFF_BLOCK (IDEMIP_TCP_AO_OFF_WORK + IDEMIP_TCP_AO_HASH_BYTES) ///< the input of a KDF, and its key

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_TCP_AO_IO(w) ((TcpAoIo *)(void *)((w) + IDEMIP_TCP_AO_OFF_IO))

/**
 * @brief Module namespace.
 *
 * With IDEMIP_ENABLE_TCP_AO at 0, each entry but clear is ERR, and a check has every segment as absent.
 *
 * @var TcpAoNs::clear  zero the keys and the counts. The policy is then to accept an unmatched option
 * @var TcpAoNs::policy take @ref TcpAoIo::discard
 * @var TcpAoNs::add    take a key. sec 3.1: "The IDs of MKTs MUST NOT overlap where their TCP connection identifiers
 *                      overlap", so such a key is ERR, and so is a bad operand. A full table is BUSY
 * @var TcpAoNs::remove zero the key at @ref TcpAoIo::index. A connection that signs with it cannot send until a select
 * @var TcpAoNs::info   read the parameters of a key, and the counts
 * @var TcpAoNs::open   start the option on an active OPEN where a key matches the pair, and leave it off where none
 * does
 * @var TcpAoNs::select change the key to sign with and the key to ask for. Each must be a key of the pair, or it is ERR
 *                      and nothing changes
 * @var TcpAoNs::sign   fill the option of a built segment, then its checksum (sec 7.4). A connection without the option
 *                      is OK with nothing done. ERR means that the segment must not go: its key is gone, or it has no
 *                      option of the right length
 * @var TcpAoNs::check  check a segment whose checksum is good (sec 7.5), and give @ref TcpAoIo::verdict. The state
 * moves for a valid segment alone
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const policy)(embed_u8 *work);
    void (*const add)(embed_u8 *work);
    void (*const remove)(embed_u8 *work);
    void (*const info)(embed_u8 *work);
    void (*const open)(embed_u8 *work);
    void (*const select)(embed_u8 *work);
    void (*const sign)(embed_u8 *work);
    void (*const check)(embed_u8 *work);
} TcpAoNs;

void idemip_tcp_ao_clear(embed_u8 *work);
void idemip_tcp_ao_policy(embed_u8 *work);
void idemip_tcp_ao_add(embed_u8 *work);
void idemip_tcp_ao_remove(embed_u8 *work);
void idemip_tcp_ao_info(embed_u8 *work);
void idemip_tcp_ao_open(embed_u8 *work);
void idemip_tcp_ao_select(embed_u8 *work);
void idemip_tcp_ao_sign(embed_u8 *work);
void idemip_tcp_ao_check(embed_u8 *work);

/** @brief The one symbol this module exports. Immutable, so it costs no RAM. */
EMBED_TABLE_STORAGE TcpAoNs TcpAo EMBED_UNUSED = {.clear = idemip_tcp_ao_clear,
                                                  .policy = idemip_tcp_ao_policy,
                                                  .add = idemip_tcp_ao_add,
                                                  .remove = idemip_tcp_ao_remove,
                                                  .info = idemip_tcp_ao_info,
                                                  .open = idemip_tcp_ao_open,
                                                  .select = idemip_tcp_ao_select,
                                                  .sign = idemip_tcp_ao_sign,
                                                  .check = idemip_tcp_ao_check};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP

#endif // IDEMIP_TCP_AO_H
