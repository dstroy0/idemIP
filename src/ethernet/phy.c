// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file phy.c
 * @brief The bound link driver, and the claim/release frame path over it.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the
 * operand block and the context are both regions of that borrow, at compile-time offsets, and no
 * entry reads or writes a byte outside it. Two borrows therefore share nothing, and the same call
 * on the same borrow does the same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ethernet/ethernet_defines.h"
#include "src/ethernet/mii_defines.h"
#include "src/ethernet/phy.h"

#if IDEMIP_ENABLE_ETHERNET

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A claimed descriptor is tracked so a release without a
// claim, and a second claim before a release, are both refused rather than handed to the engine.
typedef struct
{
    const IdemIpPhyDriver *drv;
    const embed_u8 *frame; ///< the buffer of the claim, which rx_release gives back to the driver
    embed_u8 addr;
    embed_bool claimed;
    embed_u32 ready;
} PhyCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_PHY_OFF_CTX, EMBED_SIZEOF(PhyCtx), IDEMIP_PHY_BORROW, "phy's context");

// The caller's borrow, split: the operand block, then the context. phy.h publishes the offsets; the
// assert below proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_PHY_OFF_CTX + EMBED_SIZEOF(PhyCtx) <= IDEMIP_PHY_BORROW,
                    "IDEMIP_PHY_BORROW is short of the operand block and the context - raise it in idemip_config.h");

// The region, at its offset in the caller's borrow.
#define PHY_CTX(w) ((PhyCtx *)(void *)((w) + IDEMIP_PHY_OFF_CTX))
#define PHY_IO(w) IDEMIP_PHY_IO(w)

// The mark that bind leaves. A borrow of other octets does not have it.
#define PHY_READY 0x50485920u

// --- the entries -----------------------------------------------------------

// Every member is called without a null test on the frame path, so an incomplete driver is
// refused here rather than faulting at the first frame.
void idemip_phy_bind(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    PhyIo *io = PHY_IO(work);
    io->status = IDEMIP_ERR;
    const IdemIpPhyDriver *drv = io->bind_args.drv;
    if (drv == EMBED_NULL || io->bind_args.addr >= IDEMIP_MII_PHY_ADDR_MAX)
    {
        return;
    }
    if (drv->link == EMBED_NULL || drv->mac == EMBED_NULL || drv->rx_claim == EMBED_NULL ||
        drv->rx_open == EMBED_NULL || drv->rx_release == EMBED_NULL || drv->tx_claim == EMBED_NULL ||
        drv->tx_commit == EMBED_NULL || drv->cache_invalidate == EMBED_NULL || drv->cache_clean == EMBED_NULL ||
        drv->mdio_read == EMBED_NULL || drv->mdio_write == EMBED_NULL)
    {
        return;
    }
    PhyCtx *ctx = PHY_CTX(work);
    ctx->drv = drv;
    ctx->addr = io->bind_args.addr;
    ctx->claimed = EMBED_FALSE;
    ctx->ready = PHY_READY;
    io->status = IDEMIP_OK;
}

void idemip_phy_poll_link(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PhyIo *io = PHY_IO(work);
    const PhyCtx *ctx = PHY_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != PHY_READY)
    {
        return;
    }
    io->link = ctx->drv->link();
    io->mac = ctx->drv->mac();
    io->status = IDEMIP_OK;
}

// The engine wrote the buffer, so any cached copy of it is stale and is discarded before the
// frame is read. An empty ring is BUSY: the caller comes back on a later tick.
void idemip_phy_rx_claim(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PhyIo *io = PHY_IO(work);
    PhyCtx *ctx = PHY_CTX(work);
    io->status = IDEMIP_ERR;
    io->frame = EMBED_NULL;
    io->len = 0;
    if (ctx->ready != PHY_READY || ctx->claimed)
    {
        return;
    }
    const embed_u8 *frame = EMBED_NULL;
    embed_word len = ctx->drv->rx_claim(&frame);
    if (len == 0 || frame == EMBED_NULL)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    ctx->drv->cache_invalidate(frame, len);
    ctx->claimed = EMBED_TRUE;
    ctx->frame = frame;
    io->frame = frame;
    io->len = len;
    io->status = IDEMIP_OK;
}

void idemip_phy_rx_release(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PhyIo *io = PHY_IO(work);
    PhyCtx *ctx = PHY_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != PHY_READY || !ctx->claimed)
    {
        return;
    }
    ctx->drv->rx_release(ctx->frame);
    ctx->claimed = EMBED_FALSE;
    ctx->frame = EMBED_NULL;
    io->frame = EMBED_NULL;
    io->len = 0;
    io->status = IDEMIP_OK;
}

// A full ring is BUSY, which is a retry on a later tick. A length no frame can ever carry (RFC 894)
// is ERR, which is not: the driver answers both with a null buffer, so the length is bounded here
// rather than letting a request that can never fit be retried forever.
void idemip_phy_tx_claim(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PhyIo *io = PHY_IO(work);
    const PhyCtx *ctx = PHY_CTX(work);
    io->status = IDEMIP_ERR;
    io->tx = EMBED_NULL;
    if (ctx->ready != PHY_READY || io->tx_args.len == 0 || io->tx_args.len > IDEMIP_ETH_FRAME_MAX)
    {
        return;
    }
    io->tx = ctx->drv->tx_claim(io->tx_args.len);
    io->status = (io->tx != EMBED_NULL) ? IDEMIP_OK : IDEMIP_BUSY;
}

// The engine reads the buffer, so what the build left in cache is written back before the
// descriptor is handed over. A driver that could not queue it reports BUSY.
void idemip_phy_tx_commit(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PhyIo *io = PHY_IO(work);
    const PhyCtx *ctx = PHY_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != PHY_READY || io->tx == EMBED_NULL || io->tx_args.len == 0)
    {
        return;
    }
    ctx->drv->cache_clean(io->tx, io->tx_args.len);
    if (!ctx->drv->tx_commit(io->tx_args.len))
    {
        // BUSY is "come back on a later tick", and coming back needs the buffer this claim holds.
        // Clearing io->tx here made the retry the contract asks for report ERR instead, on a frame
        // already built and cleaned: the caller would have had to claim again to get anywhere, and
        // ERR is not a status a retry follows. The claim stands until the MAC takes it.
        io->status = IDEMIP_BUSY;
        return;
    }
    io->tx = EMBED_NULL;
    io->status = IDEMIP_OK;
}

void idemip_phy_mdio_read(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PhyIo *io = PHY_IO(work);
    const PhyCtx *ctx = PHY_CTX(work);
    io->status = IDEMIP_ERR;
    io->reg = 0;
    if (ctx->ready != PHY_READY || io->reg_args.reg >= IDEMIP_MII_REG_MAX)
    {
        return;
    }
    io->status = ctx->drv->mdio_read(ctx->addr, io->reg_args.reg, &io->reg) ? IDEMIP_OK : IDEMIP_BUSY;
}

void idemip_phy_mdio_write(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PhyIo *io = PHY_IO(work);
    const PhyCtx *ctx = PHY_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->ready != PHY_READY || io->reg_args.reg >= IDEMIP_MII_REG_MAX)
    {
        return;
    }
    io->status = ctx->drv->mdio_write(ctx->addr, io->reg_args.reg, io->reg_args.val) ? IDEMIP_OK : IDEMIP_BUSY;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET
