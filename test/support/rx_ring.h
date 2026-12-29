// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The receive ring of a model of a host. A suite puts a frame into the next buffer, and the drain of the next tick
// takes it. A frame in the ring has a descriptor, so a table can hold it. A frame that a suite gives to dispatch has
// none.

#ifndef IDEMIP_TEST_SUPPORT_RX_RING_H
#define IDEMIP_TEST_SUPPORT_RX_RING_H

#include "src/idemip_config.h"
#include "unity.h"

static EMBED_ALIGN(
    IDEMIP_CACHE_LINE_BYTES) embed_u8 g_rx_bufs[(embed_word)IDEMIP_RX_DESCRIPTORS * IDEMIP_DMA_BUF_STRIDE];
static embed_u32 g_ring_head; // the next buffer that the link fills
static embed_u32 g_ring_tail; // the first frame that no tick took
static embed_word g_ring_len[IDEMIP_RX_DESCRIPTORS];

static inline void ring_reset(void)
{
    g_ring_head = 0u;
    g_ring_tail = 0u;
}

static inline embed_u8 *ring_at(embed_u32 slot)
{
    return g_rx_bufs + ((embed_word)(slot & (IDEMIP_RX_DESCRIPTORS - 1u)) * IDEMIP_DMA_BUF_STRIDE);
}

static inline embed_u8 *ring_buffer(void)
{
    TEST_ASSERT_LESS_THAN_UINT32_MESSAGE(IDEMIP_RX_DESCRIPTORS, g_ring_head - g_ring_tail, "the ring is full");
    return ring_at(g_ring_head);
}

static inline void ring_frame(embed_word len)
{
    g_ring_len[g_ring_head & (IDEMIP_RX_DESCRIPTORS - 1u)] = len;
    g_ring_head++;
}

// What the driver of the model gives for a claim of the next frame.
static inline embed_word ring_claim(const embed_u8 **frame)
{
    if (g_ring_tail == g_ring_head)
    {
        return 0u;
    }
    const embed_u32 slot = g_ring_tail;
    g_ring_tail++;
    *frame = ring_at(slot);
    return g_ring_len[slot & (IDEMIP_RX_DESCRIPTORS - 1u)];
}

#endif // IDEMIP_TEST_SUPPORT_RX_RING_H
