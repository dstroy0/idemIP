// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dma.c
 * @brief One interface's descriptor rings, and the pin count on each receive descriptor.
 *
 * MMgr's ring has the locks of the receive buffers, and this file has who holds each one: the tick, and the units that
 * pin it. A buffer goes back to the engine when nobody does.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context and both rings are regions of that borrow, at compile-time offsets, and no entry
 * reads or writes a byte outside it. Two borrows therefore share nothing, and the same call on the
 * same borrow does the same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ethernet/ethernet_defines.h"
#include "src/netif/dma.h"

#if IDEMIP_ENABLE_ETHERNET

EMBED_BEGIN_DECLS

// The stamp clear writes into the context. Every other entry refuses a borrow without it, so bytes
// that were never cleared are refused rather than read as a ring.
#define DMA_READY 0x444D4131u

// The one definition, private to this TU. Each index of the transmit ring is masked to a position,
// its count being a power of two, and names where the next walk over the ring starts.
typedef struct
{
    const IdemIpPhyDriver *drv;
    const embed_u8 *rx_base; // the first receive buffer
    embed_u32 ready;         // DMA_READY once clear has run
    embed_u32 tx_head;       // one past the transmit descriptor last handed out
    embed_u32 tx_tail;       // transmit descriptors taken back from the engine
    embed_u16 pinned;        // receive descriptors pinned, bounded by IDEMIP_MAX_PINNED_FRAMES
} DmaCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_DMA_OFF_CTX, EMBED_SIZEOF(DmaCtx), IDEMIP_DMA_OFF_END, "dma's context");

// One transmit descriptor. buf is the driver's frame buffer, len the octets in it, and flags the
// IdemIpDmaFlag set.
typedef struct
{
    embed_u8 *buf;
    embed_u16 len;
    embed_u16 flags;
    embed_u8 pad[(1u << IDEMIP_DMA_DESC_ENTRY_SHIFT) - (EMBED_SIZEOF(embed_u8 *) + (2u * 2u))];
} DmaDesc;

// Who has a receive buffer: the units that pin it, and the tick between a take and its post. The
// loculus of the buffer is held as long as one of them does.
typedef struct
{
    embed_u8 pins;
    embed_u8 taken;
} DmaHold;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(DmaHold) * IDEMIP_RX_DESCRIPTORS <= IDEMIP_DMA_HOLD_BYTES,
                    "IDEMIP_DMA_HOLD_BYTES is short of one DmaHold for each receive buffer");

EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(DmaDesc) == (1u << IDEMIP_DMA_DESC_ENTRY_SHIFT),
    "a DmaDesc is not 1 << IDEMIP_DMA_DESC_ENTRY_SHIFT octets wide - raise the shift in idemip_config.h");

// The caller's borrow, split: the operand block, the context, the ring of MMgr, who has each receive
// buffer, then the transmit ring. dma.h publishes the offsets; the asserts below prove the span covers them and that
// each ring starts aligned before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_DMA_OFF_CTX + EMBED_SIZEOF(DmaCtx) <= IDEMIP_DMA_CTX_BYTES,
                    "IDEMIP_DMA_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_DMA_OFF_END <= IDEMIP_DMA_BORROW,
                    "IDEMIP_DMA_BORROW is short of the operand block, the context and both rings - raise "
                    "IDEMIP_DMA_CTX_BYTES in idemip_config.h");
EMBED_STATIC_ASSERT(((IDEMIP_DMA_OFF_RING | IDEMIP_DMA_OFF_RX | IDEMIP_DMA_OFF_TX) & (IDEMIP_ALIGN - 1u)) == 0u,
                    "a ring does not start on IDEMIP_ALIGN");

// A pin count is one octet, so the descriptors every retaining unit can hold at once has to fit in
// one.
EMBED_STATIC_ASSERT(IDEMIP_MAX_PINNED_FRAMES <= 0xFFu,
                    "IDEMIP_MAX_PINNED_FRAMES exceeds a one-octet pin count: widen DmaHold::pins");

// A descriptor index is the one octet of DmaDescArgs::index, and the entries refuse the first index
// past a ring, so both counts and the count itself have to fit in one.
EMBED_STATIC_ASSERT(IDEMIP_RX_DESCRIPTORS <= 0xFFu && IDEMIP_TX_DESCRIPTORS <= 0xFFu,
                    "a ring count exceeds a one-octet descriptor index: widen DmaDescArgs::index");

// A descriptor length is the 16-bit DmaDesc::len, and tx_post bounds a build against RFC 894's frame
// while tx_take claims IDEMIP_DMA_FRAME_MAX octets to build into.
EMBED_STATIC_ASSERT(IDEMIP_DMA_FRAME_MAX <= 0xFFFFu, "a frame is longer than the 16-bit DmaDesc::len");
EMBED_STATIC_ASSERT(IDEMIP_ETH_FRAME_MAX <= IDEMIP_DMA_FRAME_MAX,
                    "tx_post admits a length past the buffer tx_take claimed: raise IDEMIP_DMA_FRAME_MAX");

// A ring position is the low bits of a monotone count, the count of the ring being a power of two.
#define DMA_TX_MASK ((embed_u32)IDEMIP_TX_DESCRIPTORS - 1u)

// The regions, at their offsets in the caller's borrow.
#define DMA_IO(w) IDEMIP_DMA_IO(w)
#define DMA_CTX(w) ((DmaCtx *)(void *)((w) + IDEMIP_DMA_OFF_CTX))
#define DMA_RING(w) ((mmgr_ring *)(void *)((w) + IDEMIP_DMA_OFF_RING))
#define DMA_HOLD_AT(w, i) ((DmaHold *)(void *)((w) + IDEMIP_DMA_OFF_RX + ((embed_word)(i) * EMBED_SIZEOF(DmaHold))))
#define DMA_TX_AT(w, i)                                                                                                \
    ((DmaDesc *)(void *)((w) + IDEMIP_DMA_OFF_TX + ((embed_word)(i) << IDEMIP_DMA_DESC_ENTRY_SHIFT)))

// --- the statics -----------------------------------------------------------

// The transmit descriptor whose buffer is @p addr, or IDEMIP_TX_DESCRIPTORS when none was pointed at
// that address. The walk starts at @p start, where the last one left off, is bounded by the count and
// wraps with a mask.
static embed_u32 dma_tx_slot(embed_u8 *work, embed_u32 start, const embed_u8 *addr)
{
    for (embed_u32 n = 0u; n < (embed_u32)IDEMIP_TX_DESCRIPTORS; n++)
    {
        embed_u32 i = (start + n) & DMA_TX_MASK;
        if (DMA_TX_AT(work, i)->buf == addr)
        {
            return i;
        }
    }
    return (embed_u32)IDEMIP_TX_DESCRIPTORS;
}

// The receive buffer that starts at @p addr, or IDEMIP_RX_DESCRIPTORS for an address that none starts at.
static embed_word dma_rx_slot(const DmaCtx *ctx, const embed_u8 *addr)
{
    const embed_address base = (embed_address)ctx->rx_base;
    const embed_address at = (embed_address)addr;
    const embed_word slot =
        (at >= base) ? (embed_word)((at - base) / IDEMIP_DMA_BUF_STRIDE) : (embed_word)IDEMIP_RX_DESCRIPTORS;
    const embed_bool starts =
        (embed_bool)(slot < (embed_word)IDEMIP_RX_DESCRIPTORS && (slot * IDEMIP_DMA_BUF_STRIDE) == at - base);
    return starts ? slot : (embed_word)IDEMIP_RX_DESCRIPTORS;
}

// What the flags say of a receive buffer: the tick has it, a unit alone has it, or the engine has it.
static embed_u16 dma_rx_flags(const DmaHold *hold)
{
    if (hold->taken != 0u)
    {
        return (embed_u16)((embed_u16)IDEMIP_DMA_FLAG_HELD | (embed_u16)IDEMIP_DMA_FLAG_LAST);
    }
    return (hold->pins != 0u) ? (embed_u16)IDEMIP_DMA_FLAG_LAST : (embed_u16)IDEMIP_DMA_FLAG_OWN;
}

// Gives the buffer back to the engine where nobody has it any more. The lock ends ahead of the
// release, so a frame that the engine puts there at once finds the loculus free.
static void dma_rx_settle(embed_u8 *work, embed_word index)
{
    const DmaHold *const hold = DMA_HOLD_AT(work, index);
    if (hold->taken != 0u || hold->pins != 0u)
    {
        return;
    }
    const embed_u8 *const buf =
        EMBED_CALL(anularis.loculus_keepout, AnularisCfg, .ring = DMA_RING(work), .index = index)->buf;
    EMBED_CALL(anularis.loculus_drop, AnularisCfg, .ring = DMA_RING(work), .index = index);
    DMA_CTX(work)->drv->rx_release(buf);
}

// The frame of a buffer that this side has, as its loculus recorded it at the take.
static void dma_rx_report(embed_u8 *work, embed_word index)
{
    DmaIo *const io = DMA_IO(work);
    const mmgr_ring_span *const frame =
        EMBED_CALL(anularis.loculus_keepout, AnularisCfg, .ring = DMA_RING(work), .index = index);
    const DmaHold *const hold = DMA_HOLD_AT(work, index);
    io->buf = frame->buf;
    // Explicit cast narrows the length, which rx_take holds at IDEMIP_DMA_FRAME_MAX or less.
    io->len = (embed_u16)frame->bytes;
    // Explicit cast narrows the index, which the asserts above hold in one octet.
    io->index = (embed_u8)index;
    io->flags = dma_rx_flags(hold);
    io->pins = hold->pins;
    io->pinned = DMA_CTX(work)->pinned;
}

// --- the entries -----------------------------------------------------------

// Zeroes the context and both rings, then stamps the context. A zeroed ring has no loculus free, so a
// take ahead of the bind is refused. The operand block is the caller's and is left alone.
void idemip_dma_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_DMA_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_DMA_OFF_END - IDEMIP_DMA_OFF_CTX);
    DMA_CTX(work)->ready = DMA_READY;
    DMA_IO(work)->status = IDEMIP_OK;
}

// Both cache hooks are called without a null test on the frame path, so an incomplete driver is
// refused here rather than faulting at the first frame.
void idemip_dma_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    if (DMA_CTX(work)->ready != DMA_READY || io->bind_args.drv == EMBED_NULL || io->bind_args.rx_base == EMBED_NULL ||
        io->bind_args.tx_base == EMBED_NULL || io->bind_args.drv->cache_invalidate == EMBED_NULL ||
        io->bind_args.drv->cache_clean == EMBED_NULL)
    {
        return;
    }
    // The frame path calls these four as well, so a driver missing one is refused here too.
    if (io->bind_args.drv->rx_claim == EMBED_NULL || io->bind_args.drv->rx_release == EMBED_NULL ||
        io->bind_args.drv->tx_claim == EMBED_NULL || io->bind_args.drv->tx_commit == EMBED_NULL)
    {
        return;
    }
    // PLAN sec 3.5: a buffer starts on a cache line, because invalidating a partial line discards
    // whatever shares it. No retry moves the array, so a misplaced one is ERR.
    if ((((embed_address)io->bind_args.rx_base | (embed_address)io->bind_args.tx_base) &
         ((embed_address)IDEMIP_CACHE_LINE_BYTES - 1u)) != 0u)
    {
        return;
    }

    // PLAN sec 3.5: descriptor i points at its base plus i strides of IDEMIP_DMA_BUF_STRIDE. A
    // receive buffer is the engine's from here, a transmit descriptor is this side's. The init refuses
    // a size alone, and idemip_config.h holds each one.
    (void)EMBED_CALL(anularis.init, AnularisCfg, .ring = DMA_RING(work), .buf = io->bind_args.rx_base,
                     .capacity = (embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE,
                     .segment_count = IDEMIP_RX_DESCRIPTORS, .segment_bytes = IDEMIP_DMA_BUF_STRIDE);
    mmgr_buf_zero(work + IDEMIP_DMA_OFF_RX, IDEMIP_DMA_HOLD_BYTES);
    for (embed_u32 i = 0u; i < (embed_u32)IDEMIP_TX_DESCRIPTORS; i++)
    {
        DmaDesc *d = DMA_TX_AT(work, i);
        d->buf = io->bind_args.tx_base + ((embed_word)i * IDEMIP_DMA_BUF_STRIDE);
        d->len = 0u;
        d->flags = 0u;
    }

    DmaCtx *ctx = DMA_CTX(work);
    ctx->drv = io->bind_args.drv;
    ctx->rx_base = io->bind_args.rx_base;
    ctx->tx_head = 0u;
    ctx->tx_tail = 0u;
    ctx->pinned = 0u;
    io->status = IDEMIP_OK;
}

// The engine wrote the buffer, so any cached copy of it is discarded before the frame is read: the
// driver's claim, then cache_invalidate, then the operand block. Nothing waiting is BUSY, because a
// later tick finds a frame. A frame longer than one buffer goes straight back to the engine, and a
// buffer this ring never handed out or one whose descriptor this side still holds is left where it
// is: all three are ERR, and no retry makes any of them right.
void idemip_dma_rx_take(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    io->buf = EMBED_NULL;
    io->len = 0u;
    io->flags = 0u;
    io->pins = 0u;
    io->index = 0u;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL)
    {
        return;
    }
    const DmaCtx *const ctx = DMA_CTX(work);
    const embed_u8 *frame = EMBED_NULL;
    embed_word len = ctx->drv->rx_claim(&frame);
    if (len == 0u || frame == EMBED_NULL)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    if (len > IDEMIP_DMA_FRAME_MAX)
    {
        ctx->drv->rx_release(frame);
        io->flags = (embed_u16)IDEMIP_DMA_FLAG_ERR;
        return;
    }
    // A buffer this side still has was never given back, so a frame in it would be written over a
    // retained one. Its loculus is held, and the hold is refused. An address that no buffer starts at
    // names no loculus, and is refused too. The claim stays with the engine in both cases.
    const embed_word slot = dma_rx_slot(ctx, frame);
    if (!EMBED_CALL(anularis.loculus_hold, AnularisCfg, .ring = DMA_RING(work), .src = frame, .bytes = len,
                    .index = slot))
    {
        return;
    }
    ctx->drv->cache_invalidate(frame, len);
    DMA_HOLD_AT(work, slot)->taken = 1u;
    dma_rx_report(work, slot);
    io->status = IDEMIP_OK;
}

// A descriptor still pinned stays out of the engine's hands: the hold ends, the pin does not, and
// the last unpin returns it. A descriptor the engine already owns carries no hold, so a second post
// and a post of a descriptor never taken are both ERR: neither becomes right on a retry.
void idemip_dma_rx_post(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL ||
        io->desc_args.index >= IDEMIP_RX_DESCRIPTORS)
    {
        return;
    }
    DmaHold *const hold = DMA_HOLD_AT(work, io->desc_args.index);
    if (hold->taken == 0u)
    {
        return;
    }
    hold->taken = 0u;
    dma_rx_settle(work, io->desc_args.index);
    io->index = io->desc_args.index;
    io->flags = dma_rx_flags(hold);
    io->pins = hold->pins;
    io->pinned = DMA_CTX(work)->pinned;
    io->buf = EMBED_NULL;
    io->len = 0u;
    io->status = IDEMIP_OK;
}

// Raises the pin count on a descriptor this side holds. A pin past IDEMIP_MAX_PINNED_FRAMES is BUSY,
// because every retaining unit drops its pins on its own timer and the retry then succeeds. A
// descriptor the engine owns was never taken, and no retry makes it retainable, so that is ERR.
void idemip_dma_pin(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    io->pins = 0u;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL ||
        io->desc_args.index >= IDEMIP_RX_DESCRIPTORS)
    {
        return;
    }
    DmaCtx *ctx = DMA_CTX(work);
    DmaHold *const hold = DMA_HOLD_AT(work, io->desc_args.index);
    io->pinned = ctx->pinned;
    if (hold->taken == 0u && hold->pins == 0u)
    {
        return;
    }
    // idemip_config.h asserts IDEMIP_MAX_PINNED_FRAMES below IDEMIP_RX_DESCRIPTORS, so the ring
    // cannot starve. The count is held anyway, and a pin past it is refused rather than believed.
    if (ctx->pinned >= IDEMIP_MAX_PINNED_FRAMES)
    {
        io->pins = hold->pins;
        io->status = IDEMIP_BUSY;
        return;
    }
    hold->pins++;
    ctx->pinned++;
    // A unit that keeps a descriptor names it by index alone. The pin thus reports the frame, and a
    // caller reaches the octets that the unit keeps.
    dma_rx_report(work, io->desc_args.index);
    io->status = IDEMIP_OK;
}

// Lowers it, and the descriptor goes back to the engine when the last pin goes and the hold is
// already over. An unpin of a descriptor no unit holds is ERR: no retry gives it a pin to drop.
void idemip_dma_unpin(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    io->pins = 0u;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL ||
        io->desc_args.index >= IDEMIP_RX_DESCRIPTORS)
    {
        return;
    }
    DmaCtx *ctx = DMA_CTX(work);
    DmaHold *const hold = DMA_HOLD_AT(work, io->desc_args.index);
    io->pinned = ctx->pinned;
    if (hold->pins == 0u)
    {
        return;
    }
    hold->pins--;
    ctx->pinned--;
    dma_rx_settle(work, io->desc_args.index);
    io->index = io->desc_args.index;
    io->flags = dma_rx_flags(hold);
    io->pins = hold->pins;
    io->pinned = ctx->pinned;
    io->status = IDEMIP_OK;
}

// The buffer is claimed for the longest frame a descriptor can carry, because the build picks its
// length afterwards and tx_post bounds it against RFC 894 then. A driver with no room is BUSY: a
// later tick finds a freed descriptor. A buffer outside the array bind was handed, and one already
// handed out, are ERR.
void idemip_dma_tx_take(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    io->buf = EMBED_NULL;
    io->len = 0u;
    io->flags = 0u;
    io->pins = 0u;
    io->index = 0u;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL)
    {
        return;
    }
    DmaCtx *ctx = DMA_CTX(work);
    const embed_u8 *buf = ctx->drv->tx_claim((embed_word)IDEMIP_DMA_FRAME_MAX);
    if (buf == EMBED_NULL)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_u32 slot = dma_tx_slot(work, ctx->tx_head & DMA_TX_MASK, buf);
    if (slot >= (embed_u32)IDEMIP_TX_DESCRIPTORS)
    {
        return;
    }
    DmaDesc *d = DMA_TX_AT(work, slot);
    // A buffer already handed out is a driver handing the same storage to two builds.
    if ((d->flags & (embed_u16)((embed_u16)IDEMIP_DMA_FLAG_OWN | (embed_u16)IDEMIP_DMA_FLAG_HELD)) != 0u)
    {
        return;
    }
    d->len = 0u;
    d->flags = (embed_u16)IDEMIP_DMA_FLAG_HELD;
    ctx->tx_head = slot + 1u;
    io->buf = d->buf;
    io->index = (embed_u8)slot;
    io->flags = d->flags;
    io->status = IDEMIP_OK;
}

// The engine reads the buffer, so what the build left in cache is written back before the descriptor
// is handed over: the length, then cache_clean, then the driver's commit, then the ownership store.
// A driver that could not queue it leaves the hold in place, so the same descriptor is posted again
// on a later tick, which is BUSY. A length no frame can carry (RFC 894) and a descriptor never taken
// are ERR.
void idemip_dma_tx_post(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL ||
        io->desc_args.index >= IDEMIP_TX_DESCRIPTORS || io->desc_args.len == 0u ||
        io->desc_args.len > IDEMIP_DMA_FRAME_MAX)
    {
        return;
    }
    const DmaCtx *ctx = DMA_CTX(work);
    DmaDesc *d = DMA_TX_AT(work, io->desc_args.index);
    // Not measured on the buffer: idemip_dma_bind gives every transmit descriptor its buffer out of
    // the array the caller declared, and nothing clears it, so a descriptor the caller holds has one.
    // It is written because the buffer is what the frame was written into and what is handed to the
    // engine, and neither may be done through a null.
    if ((d->flags & (embed_u16)IDEMIP_DMA_FLAG_HELD) == 0u || d->buf == EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        return;
    }
    d->len = io->desc_args.len;
    ctx->drv->cache_clean(d->buf, (embed_word)d->len);
    io->index = io->desc_args.index;
    io->buf = d->buf;
    io->len = d->len;
    if (!ctx->drv->tx_commit((embed_word)d->len))
    {
        io->flags = d->flags;
        io->status = IDEMIP_BUSY;
        return;
    }
    d->flags = (embed_u16)((embed_u16)IDEMIP_DMA_FLAG_OWN | (embed_u16)IDEMIP_DMA_FLAG_LAST);
    io->flags = d->flags;
    io->status = IDEMIP_OK;
}

// Walks the whole transmit ring from tx_tail, clearing every descriptor the engine owns back to a
// buffer this side may build into. Nothing to take back is BUSY, the same answer a full ring gives:
// the caller comes back on a later tick.
void idemip_dma_tx_reap(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    io->buf = EMBED_NULL;
    io->len = 0u;
    io->flags = 0u;
    io->pins = 0u;
    io->index = 0u;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL)
    {
        return;
    }
    DmaCtx *ctx = DMA_CTX(work);
    embed_u32 taken = 0u;
    for (embed_u32 n = 0u; n < (embed_u32)IDEMIP_TX_DESCRIPTORS; n++)
    {
        embed_u32 slot = (ctx->tx_tail + n) & DMA_TX_MASK;
        DmaDesc *d = DMA_TX_AT(work, slot);
        if ((d->flags & (embed_u16)IDEMIP_DMA_FLAG_OWN) == 0u)
        {
            continue;
        }
        d->len = 0u;
        d->flags = 0u;
        io->index = (embed_u8)slot;
        taken++;
    }
    ctx->tx_tail += taken;
    io->status = (taken > 0u) ? IDEMIP_OK : IDEMIP_BUSY;
}

// A descriptor that this side has, taken or pinned, keeps its frame. One of the engine can change at any time, so it
// reports none.
void idemip_dma_frame(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *const io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    io->buf = EMBED_NULL;
    io->len = 0u;
    io->pins = 0u;
    if (DMA_CTX(work)->ready != DMA_READY || DMA_CTX(work)->drv == EMBED_NULL ||
        io->desc_args.index >= IDEMIP_RX_DESCRIPTORS)
    {
        return;
    }
    if (dma_rx_flags(DMA_HOLD_AT(work, io->desc_args.index)) == (embed_u16)IDEMIP_DMA_FLAG_OWN)
    {
        return;
    }
    dma_rx_report(work, io->desc_args.index);
    io->status = IDEMIP_OK;
}

// The pins over the whole receive ring, which is the count IDEMIP_MAX_PINNED_FRAMES bounds.
void idemip_dma_pinned(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DmaIo *io = DMA_IO(work);
    io->status = IDEMIP_ERR;
    io->pinned = 0u;
    if (DMA_CTX(work)->ready != DMA_READY)
    {
        return;
    }
    io->pinned = DMA_CTX(work)->pinned;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_ETHERNET
