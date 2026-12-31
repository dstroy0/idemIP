// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file ethip6.c
 * @brief The RFC 2464 address derivations, over the caller's borrow.
 *
 * Every entry is a function of the one pointer it is handed: the operand block and the context are
 * both regions of that borrow, at compile-time offsets, and no entry reads or writes a byte outside
 * it or the octets an operand points at. The module holds no address between calls.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/ethip6.h"

#if IDEMIP_ENABLE_IPV6

#include "src/ip/ipv6_defines.h"

EMBED_BEGIN_DECLS

// The running context. ready is the mark clear leaves, so a borrow no one cleared is refused.
typedef struct
{
    embed_u32 ready;
} Ethip6Ctx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_ETHIP6_OFF_CTX, EMBED_SIZEOF(Ethip6Ctx), IDEMIP_ETHIP6_OFF_END, "ethip6's context");

// The caller's borrow, split: the operand block, then the context. ethip6.h publishes the offsets;
// these two asserts prove the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_ETHIP6_OFF_CTX + EMBED_SIZEOF(Ethip6Ctx) <= IDEMIP_ETHIP6_OFF_END,
    "IDEMIP_ETHIP6_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_ETHIP6_OFF_END <= IDEMIP_ETHIP6_BORROW,
                    "IDEMIP_ETHIP6_BORROW is short of the map - raise IDEMIP_ETHIP6_CTX_BYTES in idemip_config.h");

// The regions, at their offsets in the caller's borrow.
#define ETHIP6_IO(w) IDEMIP_ETHIP6_IO(w)
#define ETHIP6_CTX(w) ((Ethip6Ctx *)(void *)((w) + IDEMIP_ETHIP6_OFF_CTX))

// The mark that clear leaves. A borrow of other octets does not have it.
#define ETHIP6_READY 0x45544836u

// Octets the context spans, which is what clear zeroes.
#define ETHIP6_STATE_BYTES (IDEMIP_ETHIP6_OFF_END - IDEMIP_ETHIP6_OFF_CTX)

// --- the derivations -------------------------------------------------------

// RFC 2464 sec 4: the OUI becomes the company_id, the fourth and fifth octets are FFFE, the last
// three octets of the Ethernet address become the last three, and the U/L bit is complemented.
static void ethip6_iid_from_mac(embed_u8 *iid, const embed_u8 *mac)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = iid, .at = mac, .size = IDEMIP_ETHIP6_OUI_LEN);
    iid[0] = (embed_u8)(iid[0] ^ IDEMIP_ETHIP6_UL_BIT);
    iid[IDEMIP_ETHIP6_OFF_FFFE] = IDEMIP_ETHIP6_EUI64_FF;
    iid[IDEMIP_ETHIP6_OFF_FFFE + 1u] = IDEMIP_ETHIP6_EUI64_FE;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = iid + IDEMIP_ETHIP6_IID_LEN - IDEMIP_ETHIP6_TAIL_LEN,
               .at = mac + IDEMIP_ETHIP6_OUI_LEN, .size = IDEMIP_ETHIP6_TAIL_LEN);
}

// RFC 2464 sec 4: a zero U/L bit in the built-in address signifies "a universally administered IEEE
// 802 address", which the complement turns into the one a globally unique identifier carries.
static embed_bool ethip6_is_universal(const embed_u8 *mac)
{
    return ((mac[0] & IDEMIP_ETHIP6_UL_BIT) == 0u) ? EMBED_TRUE : EMBED_FALSE;
}

// --- the entries -----------------------------------------------------------

void idemip_ethip6_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_ETHIP6_OFF_CTX, .val = 0, .bytes = ETHIP6_STATE_BYTES);
    ETHIP6_CTX(work)->ready = ETHIP6_READY;
    ETHIP6_IO(work)->status = IDEMIP_OK;
}

// RFC 2464 sec 7: "An IPv6 packet with a multicast destination address DST ... is transmitted to
// the Ethernet multicast address whose first two octets are the value 3333 hexadecimal and whose
// last four octets are the last four octets of DST." A destination that is not multicast (RFC 4291
// sec 2.7) is ERR: the mapping is stated for a multicast DST alone, and no retry changes an
// address.
void idemip_ethip6_multicast_map(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ethip6Io *io = ETHIP6_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(io->mac, IDEMIP_MAC_LEN);
    if (ETHIP6_CTX(work)->ready != ETHIP6_READY || io->multicast_args.dst == EMBED_NULL)
    {
        return;
    }
    const embed_u8 *dst = io->multicast_args.dst;
    if (dst[0] != IDEMIP_ETHIP6_MULTICAST_PREFIX)
    {
        return;
    }
    io->mac[0] = IDEMIP_ETHIP6_MCAST_0;
    io->mac[1] = IDEMIP_ETHIP6_MCAST_1;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->mac + IDEMIP_ETHIP6_MCAST_PREFIX_LEN,
               .at = dst + IDEMIP_IP6_ADDR_LEN - IDEMIP_ETHIP6_MCAST_TAIL_LEN, .size = IDEMIP_ETHIP6_MCAST_TAIL_LEN);
    io->status = IDEMIP_OK;
}

// RFC 2464 sec 4, the EUI-64 interface identifier of a built-in 48-bit address.
void idemip_ethip6_eui64(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ethip6Io *io = ETHIP6_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(io->iid, IDEMIP_ETHIP6_IID_LEN);
    io->universal = EMBED_FALSE;
    if (ETHIP6_CTX(work)->ready != ETHIP6_READY || io->mac_args.mac == EMBED_NULL)
    {
        return;
    }
    ethip6_iid_from_mac(io->iid, io->mac_args.mac);
    io->universal = ethip6_is_universal(io->mac_args.mac);
    io->status = IDEMIP_OK;
}

// RFC 2464 sec 5: "The IPv6 link-local address for an Ethernet interface is formed by appending the
// Interface Identifier, as defined above, to the prefix FE80::/64." The prefix is the 1111111010
// and 54 zero bits the sec 5 figure prints.
void idemip_ethip6_linklocal(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    Ethip6Io *io = ETHIP6_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(io->addr, IDEMIP_IP6_ADDR_LEN);
    io->universal = EMBED_FALSE;
    if (ETHIP6_CTX(work)->ready != ETHIP6_READY || io->mac_args.mac == EMBED_NULL)
    {
        return;
    }
    io->addr[0] = IDEMIP_ETHIP6_LINKLOCAL_0;
    io->addr[1] = IDEMIP_ETHIP6_LINKLOCAL_1;
    ethip6_iid_from_mac(io->addr + IDEMIP_ETHIP6_LINKLOCAL_PREFIX_LEN, io->mac_args.mac);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->iid, .at = io->addr + IDEMIP_ETHIP6_LINKLOCAL_PREFIX_LEN,
               .size = IDEMIP_ETHIP6_IID_LEN);
    io->universal = ethip6_is_universal(io->mac_args.mac);
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
