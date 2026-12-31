// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file iid.c
 * @brief RFC 7217 sec 5 and RFC 8981 sec 3.3.2 identifiers, in the caller's borrow.
 *
 * The context, the parameter block and the PRF's working set are regions of the one pointer each entry
 * is handed, at compile-time offsets.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/nd/iid.h"

#if IDEMIP_ENABLE_IPV6

#include "src/sha256.h" // F()

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry but clear refuses it.
typedef struct
{
    embed_u32 ready;
    embed_u8 stable_key[IDEMIP_IID_SECRET_BYTES];
    embed_u8 temporary_key[IDEMIP_IID_SECRET_BYTES];
    embed_bool keyed;
} IidCtx;

IDEMIP_ASSERT_REGION(IDEMIP_IID_OFF_CTX, EMBED_SIZEOF(IidCtx), IDEMIP_IID_CTX_BYTES, "iid's context");

EMBED_STATIC_ASSERT(IDEMIP_IID_OFF_HASH + IDEMIP_IID_HASH_BYTES <= IDEMIP_IID_BORROW,
                    "IDEMIP_IID_BORROW is short of the context, the block and the working set");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_WORK_BYTES <= IDEMIP_IID_HASH_BYTES,
                    "IDEMIP_IID_HASH_BYTES is short of the SHA-256 working set - raise it in idemip_config.h");
EMBED_STATIC_ASSERT((IDEMIP_IID_OFF_HASH & (IDEMIP_ALIGN - 1u)) == 0u,
                    "the working set must start on IDEMIP_ALIGN: the hash words are read as words");

// The prefix and its length, Net_Iface and Network_ID each behind its length, Time, DAD_Counter and
// the key.
EMBED_STATIC_ASSERT(IDEMIP_IID_BLOCK_BYTES >= IDEMIP_IP6_ADDR_LEN + 1u + (1u + IDEMIP_IID_NET_IFACE_MAX) +
                                                  (1u + IDEMIP_IID_NETWORK_ID_MAX) + 4u + 1u + IDEMIP_IID_SECRET_BYTES,
                    "IDEMIP_IID_BLOCK_BYTES is short of the parameters of F() - raise it in idemip_config.h");

// RFC 7217 sec 5: "The secret key SHOULD be of at least 128 bits."
EMBED_STATIC_ASSERT(IDEMIP_IID_SECRET_BYTES >= 16u, "RFC 7217 sec 5: the secret key is at least 128 bits");

// Net_Iface and Network_ID each go into the block behind one octet of length.
EMBED_STATIC_ASSERT(IDEMIP_IID_NET_IFACE_MAX <= 255u && IDEMIP_IID_NETWORK_ID_MAX <= 255u,
                    "a parameter length must fit the one octet that carries it");

// The identifier is the last two of the eight digest words.
EMBED_STATIC_ASSERT(IDEMIP_IID_LEN == 8u, "the identifier is two digest words");

// A DAD_Counter is one octet, and the loop that steps it must end below the octet's top.
EMBED_STATIC_ASSERT(IDEMIP_IID_IDGEN_RETRIES < 255u && IDEMIP_SLAAC_TEMP_IDGEN_RETRIES < 255u,
                    "a retry limit must sit below 255: DAD_Counter is one octet");

// Explicit cast narrows each limit to the octet DAD_Counter is, which the assert above holds.
#define IID_STABLE_LIMIT ((embed_u8)IDEMIP_IID_IDGEN_RETRIES)
#define IID_TEMPORARY_LIMIT ((embed_u8)IDEMIP_SLAAC_TEMP_IDGEN_RETRIES)

#define IID_READY 0x49494431u

#define IID_CTX(w) ((IidCtx *)(void *)((w) + IDEMIP_IID_OFF_CTX))
#define IID_IO(w) IDEMIP_IID_IO(w)
#define IID_BLOCK(w) ((w) + IDEMIP_IID_OFF_BLOCK)
#define IID_HASH(w) ((w) + IDEMIP_IID_OFF_HASH)

// Octets the context and both working regions span, which clear zeroes.
#define IID_STATE_BYTES ((embed_word)IDEMIP_IID_BORROW - (embed_word)IDEMIP_IID_OFF_CTX)

// The whole address, in bits.
#define IID_ADDR_BITS 128u

// --- reserved identifiers --------------------------------------------------

// RFC 5453 sec 3, Table 1: "0000:0000:0000:0000 | Subnet-Router Anycast".
static const embed_u8 iid_subnet_router[IDEMIP_IID_LEN] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};

// RFC 5453 sec 3, Table 1: "FDFF:FFFF:FFFF:FF80-FDFF:FFFF:FFFF:FFFF | Reserved Subnet Anycast". RFC 5453 erratum
// 5589 adds FFFF:FFFF:FFFF:FF80 to FFFF:FFFF:FFFF:FFFF, which RFC 2526 sec 2 reserves for an identifier that is no
// EUI-64. Octets one to six are fixed, the first is one of two values, and the last is 0x80 or above.
static const embed_u8 iid_subnet_anycast[6] = {0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu, 0xFFu};
#define IID_SUBNET_ANYCAST_EUI64 0xFDu
#define IID_SUBNET_ANYCAST_OTHER 0xFFu
#define IID_SUBNET_ANYCAST_LOW 0x80u

// RFC 7042 sec 2.2.2: "02-00-5E-FF-FE-00-00-00 to 02-00-5E-FF-FE-FF-FF-FF assigned for holders of
// EUI-48 identifiers under the IANA OUI". The IANA registry RFC 5453 opens reserves the whole block,
// so the first five octets decide it.
static const embed_u8 iid_iana_eui48[5] = {0x02u, 0x00u, 0x5Eu, 0xFFu, 0xFEu};

// RFC 7217 sec 5: "The resulting Interface Identifier SHOULD be compared against the reserved IPv6 Interface
// Identifiers [RFC5453] [IANA-RESERVED-IID] and against those Interface Identifiers already employed in an address of
// the same network interface and the same network prefix."
//
// RFC 2526 sec 2: "They MUST NOT be used for unicast addresses assigned to any interface."
//
// RFC 5453 sec 2: "such reserved interface identifiers MUST NOT be used for autonomous autoconfiguration or for managed
// address configuration."
static embed_bool iid_is_reserved(const embed_u8 *iid)
{
    if (idemip_bytes_eq(iid, iid_subnet_router, IDEMIP_IID_LEN) ||
        idemip_bytes_eq(iid, iid_iana_eui48, EMBED_SIZEOF(iid_iana_eui48)))
    {
        return EMBED_TRUE;
    }
    return (embed_bool)((iid[0] == IID_SUBNET_ANYCAST_EUI64 || iid[0] == IID_SUBNET_ANYCAST_OTHER) &&
                        idemip_bytes_eq(iid + 1u, iid_subnet_anycast, EMBED_SIZEOF(iid_subnet_anycast)) &&
                        iid[IDEMIP_IID_LEN - 1u] >= IID_SUBNET_ANYCAST_LOW);
}

// --- F() -------------------------------------------------------------------

// The parameters are in range: a prefix of 0 to 128 bits, a Net_Iface of 1 to its bound, and a
// Network_ID of 0 to its bound, which an EMBED_NULL pointer gives only at zero.
static embed_bool iid_args_ok(const IidGenArgs *a)
{
    return (embed_bool)(a->prefix != EMBED_NULL && a->prefix_len <= IID_ADDR_BITS && a->net_iface != EMBED_NULL &&
                        a->net_iface_len != 0u && a->net_iface_len <= IDEMIP_IID_NET_IFACE_MAX &&
                        a->network_id_len <= IDEMIP_IID_NETWORK_ID_MAX &&
                        (a->network_id != EMBED_NULL || a->network_id_len == 0u));
}

// One variable-length parameter, behind the octet of its length, so two splits of the same octets
// between Net_Iface and Network_ID feed F() two different blocks.
static embed_word iid_lay_counted(embed_u8 *blk, embed_word at, const embed_u8 *src, embed_u8 len)
{
    blk[at] = len;
    if (len != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at + 1u, .at = src, .size = (embed_word)len);
    }
    // Explicit cast narrows an offset in the block of the hash.
    return (embed_word)(at + 1u + (embed_word)len);
}

// RFC 7217 sec 5 step 1 and RFC 8981 sec 3.3.2 step 1, with the parameters in the order each states
// them. The prefix goes in with the bits past its length cleared, then its length, so a /48 and a /64
// that share their leading bits are two prefixes. @p key is the one secret_key the caller picks.
//
// RFC 8981 sec 3.3.2: "This parameter SHOULD be employed if some form of 'Network_ID' is available."
// RFC 7217 sec 5: "all of the parameters included in the expression below MUST be included when generating an Interface
// Identifier."
static embed_word iid_lay(embed_u8 *work, const embed_u8 *key, embed_u8 dad_counter, embed_bool with_time)
{
    const IidGenArgs *a = &IID_IO(work)->gen_args;
    embed_u8 *const blk = IID_BLOCK(work);
    const embed_word whole = (embed_word)(a->prefix_len >> 3);
    // Explicit cast narrows the bit count, which the mask holds below eight.
    const embed_u8 bits = (embed_u8)(a->prefix_len & 7u);

    mmgr_buf_zero(blk, IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk, .at = a->prefix, .size = whole);
    if (bits != 0u)
    {
        // Explicit cast narrows the mask, which holds the top bits of one octet.
        blk[whole] = (embed_u8)(a->prefix[whole] & (embed_u8)(0xFFu << (8u - bits)));
    }
    embed_word at = IDEMIP_IP6_ADDR_LEN;
    blk[at] = a->prefix_len;
    at++;
    at = iid_lay_counted(blk, at, a->net_iface, a->net_iface_len);
    at = iid_lay_counted(blk, at, a->network_id, a->network_id_len);
    if (with_time)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = blk + at, .val = a->now_ms, .width = MMGR_ENDIAN_32);
        at += 4u;
    }
    blk[at] = dad_counter;
    at++;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at, .at = key, .size = (embed_word)IDEMIP_IID_SECRET_BYTES);
    return at + (embed_word)IDEMIP_IID_SECRET_BYTES;
}

// RFC 7217 sec 5 step 2: the identifier is the least significant 64 bits of the RID, which are the
// last two words of the digest.
//
// RFC 8981 sec 3.3.2: "F() MUST also be difficult to reverse,"
// RFC 8981 sec 3.3.2: "F() SHOULD produce an output of at least as many bits as required for the IID."
// RFC 7217 sec 5: "F() SHOULD produce an output of at least 64 bits."
static void iid_derive(embed_u8 *work, const embed_u8 *key, embed_u8 dad_counter, embed_bool with_time)
{
    const embed_word len = iid_lay(work, key, dad_counter, with_time);
    sha256.digest(IID_HASH(work), IID_BLOCK(work), len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = IID_IO(work)->iid, .val = sha256.word(IID_HASH(work), 6u),
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = IID_IO(work)->iid + 4u, .val = sha256.word(IID_HASH(work), 7u),
               .width = MMGR_ENDIAN_32);
}

// One identifier, from the caller's DAD_Counter up to @p limit. A reserved identifier steps the
// counter, and RFC 7217 sec 6 has the host "limit the number of tentative addresses that are tried".
// RFC 7217 sec 5: "this situation SHOULD be handled in the same way as the case of duplicate addresses".
static void iid_generate(embed_u8 *work, const embed_u8 *key, embed_u8 limit, embed_bool with_time)
{
    IidIo *io = IID_IO(work);
    // Not measured on the second arm of the loop test, and not on the reserved arm of the identifier
    // test. Each needs a digest in a reserved range, which no chosen input gives. The reserved entry
    // runs the same test over chosen identifiers, so the test itself is measured there.
    for (embed_u8 counter = io->gen_args.dad_counter; counter <= limit; counter++) // GCOVR_EXCL_BR_LINE
    {
        iid_derive(work, key, counter, with_time);
        if (!iid_is_reserved(io->iid)) // GCOVR_EXCL_BR_LINE
        {
            io->dad_counter = counter;
            io->status = IDEMIP_OK;
            return;
        }
    }
    // GCOVR_EXCL_START
    mmgr_buf_zero(io->iid, EMBED_SIZEOF(io->iid));
    // GCOVR_EXCL_STOP
}

// The checks every F() entry shares: a cleared and seeded borrow, parameters in range, and a
// DAD_Counter inside @p limit.
static embed_bool iid_ready(embed_u8 *work, embed_u8 limit)
{
    IidIo *io = IID_IO(work);
    io->status = IDEMIP_ERR;
    io->dad_counter = 0u;
    mmgr_buf_zero(io->iid, EMBED_SIZEOF(io->iid));
    return (embed_bool)(IID_CTX(work)->ready == IID_READY && IID_CTX(work)->keyed && iid_args_ok(&io->gen_args) &&
                        io->gen_args.dad_counter <= limit);
}

// --- the entries -----------------------------------------------------------

void idemip_iid_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_IID_OFF_CTX, .val = 0, .bytes = IID_STATE_BYTES);
    IID_CTX(work)->ready = IID_READY;
    IID_IO(work)->status = IDEMIP_OK;
}

// RFC 8981 sec 3.3.2: "implementations MUST NOT employ the same secret_key for the generation of
// stable addresses [RFC7217] and the generation of temporary addresses via this algorithm." Two equal
// keys are ERR, and the borrow keeps the keys it held.
//
// RFC 8981 sec 3.3.2: "The secret key SHOULD be of at least 128 bits."
// RFC 8981 sec 3.3.2: "The secret_key MUST NOT be employed for any other purpose than the one discussed in this
// section."
void idemip_iid_seed(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IidIo *io = IID_IO(work);
    io->status = IDEMIP_ERR;
    const IidSeedArgs *a = &io->seed_args;
    if (IID_CTX(work)->ready != IID_READY || a->stable_key == EMBED_NULL || a->temporary_key == EMBED_NULL ||
        idemip_bytes_eq(a->stable_key, a->temporary_key, IDEMIP_IID_SECRET_BYTES))
    {
        return;
    }
    IidCtx *ctx = IID_CTX(work);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->stable_key, .at = a->stable_key,
               .size = (embed_word)IDEMIP_IID_SECRET_BYTES);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->temporary_key, .at = a->temporary_key,
               .size = (embed_word)IDEMIP_IID_SECRET_BYTES);
    ctx->keyed = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// RFC 7217 sec 5: "RID = F(Prefix, Net_Iface, Network_ID, DAD_Counter, secret_key)". sec 6: "Hosts
// SHOULD try at least IDGEN_RETRIES (see Section 7) tentative addresses".
//
// RFC 8504 sec 6.3: "nodes follow the procedure in [RFC7217] to generate SLAAC-based addresses, rather than use
// [RFC4862]."
void idemip_iid_stable(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    if (!iid_ready(work, IID_STABLE_LIMIT))
    {
        return;
    }
    iid_generate(work, IID_CTX(work)->stable_key, IID_STABLE_LIMIT, EMBED_FALSE);
}

// RFC 8981 sec 3.3.2: "RID = F(Prefix, Net_Iface, Network_ID, Time, DAD_Counter, secret_key)". sec
// 3.4 step 7 stops "after TEMP_IDGEN_RETRIES consecutive attempts".
void idemip_iid_temporary(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    if (!iid_ready(work, IID_TEMPORARY_LIMIT))
    {
        return;
    }
    iid_generate(work, IID_CTX(work)->temporary_key, IID_TEMPORARY_LIMIT, EMBED_TRUE);
}

// RFC 8981 sec 3.3.1 step 3: "The resulting IID MUST be compared against the reserved IPv6 IIDs". This
// is that comparison, for an identifier a caller drew somewhere else.
void idemip_iid_reserved(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    IidIo *io = IID_IO(work);
    io->status = IDEMIP_ERR;
    io->reserved = EMBED_FALSE;
    if (IID_CTX(work)->ready != IID_READY || io->check_args.iid == EMBED_NULL)
    {
        return;
    }
    io->reserved = iid_is_reserved(io->check_args.iid);
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
