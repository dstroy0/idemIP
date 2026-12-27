// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dnssl.h
 * @brief The DNS Search List of one interface, from the DNSSL option of RFC 8106 sec 5.2.
 *
 * RFC 8106 sec 6.1 has a name of the list as the "DNS suffix domain name that is used to perform DNS query searches for
 * short, unqualified domain names." The unit keeps the names and their lifetimes. The application puts a name behind a
 * short one, and gives the whole one to the resolver.
 */

#ifndef IDEMIP_DNSSL_H
#define IDEMIP_DNSSL_H

#include "src/idemip_config.h"

#include "src/ms.h"

EMBED_BEGIN_DECLS

// ---------------------------------------------------------------------------
// The option, RFC 8106 sec 5.2 Figure 2
// ---------------------------------------------------------------------------

#define IDEMIP_DNSSL_OPT_TYPE 31u        ///< "8-bit identifier of the DNSSL option type as assigned by IANA: 31"
#define IDEMIP_DNSSL_OPT_LEN_MIN 2u      ///< the least Length, in units of 8 octets
#define IDEMIP_DNSSL_OPT_OFF_LIFETIME 4u ///< 32-bit Lifetime, seconds
#define IDEMIP_DNSSL_OPT_OFF_NAMES 8u    ///< the names, and zeros up to the end
#define IDEMIP_DNSSL_LIFETIME_INFINITE 0xFFFFFFFFu ///< "all one bits (0xffffffff) represents infinity"

#define IDEMIP_DNSSL_LABEL_MAX 63u ///< RFC 1035 sec 3.1: the octets of a label
#define IDEMIP_DNSSL_NAME_MAX 255u ///< and those of a whole name, with the length octets and the root

/**
 * @brief The octets of the domain name at @p name, with its root, or 0 where no name for a search list is there.
 *
 * The root alone is no such name, and one with a compression pointer is none. RFC 2181 sec 11 has each octet in a
 * label.
 *
 * @param[in] name the name, in the form of RFC 1035 sec 3.1
 * @param[in] left the octets that the call can read there
 */
static inline embed_word idemip_dnssl_name_len(const embed_u8 *name, embed_word left)
{
    const embed_word most = (left < IDEMIP_DNSSL_NAME_MAX) ? left : IDEMIP_DNSSL_NAME_MAX;
    embed_word at = 0u;
    while (at < most && name[at] != 0u && name[at] <= IDEMIP_DNSSL_LABEL_MAX)
    {
        // Explicit cast narrows an offset in a name of IDEMIP_DNSSL_NAME_MAX octets.
        at = (embed_word)(at + (1u + (embed_word)name[at]));
    }
    return (at != 0u && at < most && name[at] == 0u) ? at + 1u : 0u;
}

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_DNSSL

/**
 * @brief What option_in takes: one DNSSL option, where it lies.
 *
 * @var DnsslOptionArgs::option the option, from its Type octet
 * @var DnsslOptionArgs::len    the octets that the call can read there
 * @var DnsslOptionArgs::now_ms the millisecond clock that the lifetime starts from
 */
typedef struct
{
    const embed_u8 *option;
    embed_word len;
    embed_u32 now_ms;
} DnsslOptionArgs;

/** @brief What a get takes. */
typedef struct
{
    embed_u8 index; ///< the slot, below IDEMIP_DNSSL_NAMES
} DnsslNameArgs;

/** @brief What a tick and a wait take. */
typedef struct
{
    embed_u32 now_ms; ///< the millisecond clock
} DnsslTickArgs;

/**
 * @brief The operands and results of a call, in the caller's borrow.
 *
 * @var DnsslIo::name     the name of a get, in the form of RFC 1035 sec 3.1. It is in the list, so the next option_in
 * and the next tick can change it
 * @var DnsslIo::until_ms what wait reports
 * @var DnsslIo::status   what the call reports: OK, BUSY, or ERR
 * @var DnsslIo::name_len the octets of that name, with its root
 * @var DnsslIo::names    the names that the list holds
 * @var DnsslIo::ignored  the option is not valid, so the list did not change
 * @var DnsslIo::changed  a name came into the list, or one went out
 */
typedef struct
{
    DnsslOptionArgs option_args;
    DnsslNameArgs name_args;
    DnsslTickArgs tick_args;

    const embed_u8 *name;
    embed_u32 until_ms;
    IdemIpStatus status;
    embed_u8 name_len;
    embed_u8 names;
    embed_bool ignored;
    embed_bool changed;
} DnsslIo;

// ---------------------------------------------------------------------------
// The borrow map
// ---------------------------------------------------------------------------
// IDEMIP_DNSSL_CTX_BYTES spans the operand block and the context together, so the list starts at a constant.

#define IDEMIP_DNSSL_OFF_IO 0u ///< the operand and result block
#define IDEMIP_DNSSL_OFF_CTX (IDEMIP_DNSSL_OFF_IO + IDEMIP_ROUND_UP(EMBED_SIZEOF(DnsslIo), IDEMIP_ALIGN))
#define IDEMIP_DNSSL_OFF_ENTRIES (IDEMIP_DNSSL_OFF_IO + IDEMIP_DNSSL_CTX_BYTES)
#define IDEMIP_DNSSL_OFF_END (IDEMIP_DNSSL_OFF_ENTRIES + (IDEMIP_DNSSL_NAMES * IDEMIP_DNSSL_ENTRY_BYTES))

/** @brief The operand block, at its offset in the caller's borrow. */
#define IDEMIP_DNSSL_IO(w) ((DnsslIo *)(void *)((w) + IDEMIP_DNSSL_OFF_IO))

/**
 * @brief The search list of one interface.
 *
 *   Dnssl.clear(work);
 *   give the borrow to NdpBindArgs::dnssl, and ndp.h has it each option and the clock
 *   for (i = 0; i < names; i++) { IDEMIP_DNSSL_IO(work)->name_args.index = i; Dnssl.get(work); ... }
 *
 * @c work is IDEMIP_DNSSL_BORROW bytes that the CALLER took. RFC 8106 sec 6.1 has an entry for "the same interface", so
 * each interface has its own.
 *
 * The slots have the order of RFC 8106 sec 6.2 step (d): the first name of the last option with new names is the first
 * one. A new name that finds the list full takes the place of the one that expires first.
 *
 * A null borrow, a borrow with no clear, a null option and a slot with no name report IDEMIP_ERR. An option to discard
 * is not a fault: the call reports IDEMIP_OK with @ref DnsslIo::ignored set.
 *
 * @var DnsslNs::clear     zero the context and the list, and mark the borrow cleared
 * @var DnsslNs::option_in one DNSSL option, by steps (a) to (d) of RFC 8106 sec 6.2
 * @var DnsslNs::get       report the name of a slot
 * @var DnsslNs::tick      take one expired name out. BUSY where none is
 * @var DnsslNs::wait      the milliseconds from @ref DnsslTickArgs::now_ms to the next work of tick, into @ref
 *                         DnsslIo::until_ms: 0 for work that is due, and IDEMIP_TIMEOUT_FOREVER for none
 */
typedef struct
{
    void (*const clear)(embed_u8 *work);
    void (*const option_in)(embed_u8 *work);
    void (*const get)(embed_u8 *work);
    void (*const tick)(embed_u8 *work);
    void (*const wait)(embed_u8 *work);
} DnsslNs;

void idemip_dnssl_clear(embed_u8 *work);
void idemip_dnssl_option_in(embed_u8 *work);
void idemip_dnssl_get(embed_u8 *work);
void idemip_dnssl_tick(embed_u8 *work);
void idemip_dnssl_wait(embed_u8 *work);

/** @brief The one symbol this module exports. It is constant, so it costs no RAM. */
EMBED_TABLE_STORAGE DnsslNs Dnssl EMBED_UNUSED = {.clear = idemip_dnssl_clear,
                                                  .option_in = idemip_dnssl_option_in,
                                                  .get = idemip_dnssl_get,
                                                  .tick = idemip_dnssl_tick,
                                                  .wait = idemip_dnssl_wait};

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_DNSSL

EMBED_END_DECLS

#endif // IDEMIP_DNSSL_H
