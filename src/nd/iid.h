// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iid.h
 * @brief The interface identifiers SLAAC forms addresses with: RFC 7217 sec 5 for a stable address,
 *        and RFC 8981 sec 3.3.2 for a temporary one.
 *
 * RFC 7217 sec 5: "The method specified in this document MUST be employed for generating the Interface
 * Identifiers with SLAAC for all the stable addresses, including IPv6 global, link-local, and
 * unique-local addresses." Its F() is "RID = F(Prefix, Net_Iface, Network_ID, DAD_Counter,
 * secret_key)", and RFC 8981 sec 3.3.2 adds Time for a temporary address: "RID = F(Prefix, Net_Iface,
 * Network_ID, Time, DAD_Counter, secret_key)". F() here is SHA-256 over the concatenation, which RFC
 * 7217 sec 5 names: "F() could be implemented as a cryptographic hash of the concatenation of each of
 * the function parameters."
 *
 * The identifier is the last 64 bits of the digest, since sec 5 takes "as many bits from the RID value
 * ... as necessary, starting from the least significant bit".
 *
 * The two keys are two keys. RFC 8981 sec 3.3.2: "implementations MUST NOT employ the same secret_key
 * for the generation of stable addresses [RFC7217] and the generation of temporary addresses via this
 * algorithm." A seed with two equal keys is refused.
 *
 * An identifier in the ranges RFC 5453 and RFC 7042 reserve is never given out. RFC 5453 sec 2: "such
 * reserved interface identifiers MUST NOT be used for autonomous autoconfiguration or for managed
 * address configuration." The generator steps DAD_Counter past one, as RFC 7217 sec 5 says to handle
 * it "in the same way as the case of duplicate addresses".
 *
 * A caller that turns these off forms its addresses from RFC 2464 sec 4's EUI-64, which RFC 7217 sec 5
 * asks for: "the means for a system administrator to enable or disable the use of this algorithm".
 */

#ifndef IDEMIP_IID_H
#define IDEMIP_IID_H

#include "src/ip/ipv6_defines.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

/**
 * @brief Octets of the identifier, the 64 bits RFC 4291 sec 2.5.1 gives a unicast address.
 *
 * RFC 7217 sec 5 notes that "[RFC4291] requires that the Interface IDs of all unicast addresses
 * (except those that start with the binary value 000) be 64 bits long."
 */
#define IDEMIP_IID_LEN 8u

/**
 * @brief What a seed takes: the two secret keys, IDEMIP_IID_SECRET_BYTES octets each.
 *
 * RFC 7217 sec 5: the key "MUST be initialized to a pseudo-random number (see [RFC4086] for randomness
 * requirements for security) when the operating system is installed or when the IPv6 protocol stack
 * is "bootstrapped" for the first time." A stable key that changes changes every stable address, so
 * the caller keeps it across boots.
 *
 * @var IidSeedArgs::stable_key    the RFC 7217 sec 5 secret_key
 * @var IidSeedArgs::temporary_key the RFC 8981 sec 3.3.2 secret_key, which must differ from the other
 */
typedef struct
{
    const embed_u8 *stable_key;
    const embed_u8 *temporary_key;
} IidSeedArgs;

/**
 * @brief What a stable or a temporary identifier takes: the parameters of F().
 *
 * @var IidGenArgs::prefix         "The prefix to be used for SLAAC", IDEMIP_IP6_ADDR_LEN octets. The
 *                                 bits past @ref IidGenArgs::prefix_len are not read.
 * @var IidGenArgs::net_iface      Net_Iface, "An implementation-dependent stable identifier associated
 *                                 with the network interface". It "MUST be different for each network
 *                                 interface simultaneously in use". RFC 8981 sec 3.3.2 uses "The MAC
 *                                 address" for a temporary identifier.
 * @var IidGenArgs::network_id     Network_ID, such as an SSID, or EMBED_NULL. RFC 7217 sec 5: "This
 *                                 parameter is OPTIONAL."
 * @var IidGenArgs::now_ms         Time, which only a temporary identifier reads: "An
 *                                 implementation-dependent representation of time"
 * @var IidGenArgs::prefix_len     the prefix length, 0 to 128
 * @var IidGenArgs::net_iface_len  octets of Net_Iface, 1 to IDEMIP_IID_NET_IFACE_MAX
 * @var IidGenArgs::network_id_len octets of Network_ID, 0 to IDEMIP_IID_NETWORK_ID_MAX
 * @var IidGenArgs::dad_counter    DAD_Counter. It "MUST be initialized to 0, and incremented by 1 for
 *                                 each new tentative address that is configured as a result of a DAD
 *                                 conflict." A stable identifier takes up to IDEMIP_IID_IDGEN_RETRIES
 *                                 and a temporary one up to IDEMIP_SLAAC_TEMP_IDGEN_RETRIES.
 */
typedef struct
{
    const embed_u8 *prefix;
    const embed_u8 *net_iface;
    const embed_u8 *network_id;
    embed_u32 now_ms;
    embed_u8 prefix_len;
    embed_u8 net_iface_len;
    embed_u8 network_id_len;
    embed_u8 dad_counter;
} IidGenArgs;

/** @brief What a reserved check takes: the identifier, IDEMIP_IID_LEN octets. */
typedef struct
{
    const embed_u8 *iid;
} IidCheckArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * Not on the namespace. An entry is a function of @c work alone, so everything a call reads and
 * everything it reports lives in the bytes the caller owns.
 *
 * @var IidIo::seed_args   the two keys a seed takes
 * @var IidIo::gen_args    the parameters of F() a stable or a temporary identifier takes
 * @var IidIo::check_args  the identifier a reserved check takes
 * @var IidIo::iid         the identifier a stable or a temporary call gave
 * @var IidIo::status      what the call reports: OK or ERR
 * @var IidIo::dad_counter the DAD_Counter that gave @ref IidIo::iid. It is past the one the caller gave
 *                         when that one gave a reserved identifier, and the caller starts its next
 *                         try from one past it.
 * @var IidIo::reserved    a reserved check found the identifier in a reserved range
 */
typedef struct
{
    IidSeedArgs seed_args;
    IidGenArgs gen_args;
    IidCheckArgs check_args;

    embed_u8 iid[IDEMIP_IID_LEN];
    IdemIpStatus status;
    embed_u8 dad_counter;
    embed_bool reserved;
} IidIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// Every offset is a constant. The two working regions start at IDEMIP_IID_CTX_BYTES, which
// idemip_config.h asserts is a multiple of IDEMIP_ALIGN, so a larger operand block or context does
// not move either.

#define IDEMIP_IID_OFF_IO 0u ///< the operand block
#define IDEMIP_IID_OFF_CTX                                                                                             \
    (IDEMIP_IID_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(IidIo), IDEMIP_ALIGN)) ///< the mark, the keys
#define IDEMIP_IID_OFF_BLOCK IDEMIP_IID_CTX_BYTES                            ///< the parameters F() is fed
#define IDEMIP_IID_OFF_HASH (IDEMIP_IID_OFF_BLOCK + IDEMIP_IID_BLOCK_BYTES)  ///< the PRF's working set

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_IID_IO(w) ((IidIo *)(void *)((w) + IDEMIP_IID_OFF_IO))

/**
 * @brief The RFC 7217 and RFC 8981 identifier generator.
 *
 *   Iid.clear(work);
 *   IDEMIP_IID_IO(work)->seed_args.stable_key = kept_key;
 *   IDEMIP_IID_IO(work)->seed_args.temporary_key = boot_key;
 *   Iid.seed(work);
 *   IDEMIP_IID_IO(work)->gen_args.prefix = pio_prefix;
 *   IDEMIP_IID_IO(work)->gen_args.prefix_len = 64u;
 *   IDEMIP_IID_IO(work)->gen_args.net_iface = mac;
 *   IDEMIP_IID_IO(work)->gen_args.net_iface_len = 6u;
 *   Iid.stable(work);
 *   if (IDEMIP_IID_IO(work)->status == IDEMIP_OK) { use IDEMIP_IID_IO(work)->iid; }
 *
 * @c work is IDEMIP_IID_BORROW bytes the CALLER took, at an address it knows. It is not held past the
 * call, so nothing here aliases it.
 *
 * Every member is `const`, and the struct holds no mutable state, so this symbol lives in rodata and
 * the module occupies no RAM of its own.
 *
 * Nothing here blocks. A borrow that was never cleared, a call before a seed, a parameter out of its
 * range, and a DAD_Counter past its limit are ERR. RFC 7217 sec 6: "hosts MUST limit the number of
 * tentative addresses that are tried".
 *
 * @var IidNs::clear     zero the context and both working regions, so no key is left in the borrow
 * @var IidNs::seed      take the two keys
 * @var IidNs::stable    the RFC 7217 sec 5 identifier for @ref IidIo::gen_args
 * @var IidNs::temporary the RFC 8981 sec 3.3.2 identifier for @ref IidIo::gen_args, Time included
 * @var IidNs::reserved  whether @ref IidCheckArgs::iid is in a range RFC 5453 or RFC 7042 reserves,
 *                       for an identifier from somewhere else, such as RFC 8981 sec 3.3.1's PRNG
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const seed)(embed_u8 *work);
    void (*const stable)(embed_u8 *work);
    void (*const temporary)(embed_u8 *work);
    void (*const reserved)(embed_u8 *work);
} IidNs;

// What the table binds. Each takes the one borrow and nothing else.
void idemip_iid_clear(embed_u8 *work);
void idemip_iid_seed(embed_u8 *work);
void idemip_iid_stable(embed_u8 *work);
void idemip_iid_temporary(embed_u8 *work);
void idemip_iid_reserved(embed_u8 *work);

/**
 * @brief The one symbol this module exports. Immutable, so it costs no RAM.
 *
 * Aggregate-initialized HERE, so `Iid.entry(w)` resolves to a named function and becomes a direct
 * call.
 */
EMBED_TABLE_STORAGE IidNs Iid EMBED_UNUSED = {.clear = idemip_iid_clear,
                                              .seed = idemip_iid_seed,
                                              .stable = idemip_iid_stable,
                                              .temporary = idemip_iid_temporary,
                                              .reserved = idemip_iid_reserved};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6

#endif // IDEMIP_IID_H
