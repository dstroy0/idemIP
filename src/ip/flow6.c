// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file flow6.c
 * @brief The RFC 6437 sec 3 flow label, a keyed hash of the 5-tuple, in the caller's borrow.
 *
 * The block and the working set hold the key while the hash runs, so a label zeroes both before it
 * returns.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/flow6.h"
#include "src/sha256.h" // the hash

EMBED_BEGIN_DECLS

// The one definition, private to this TU. A borrow that was never cleared carries no mark.
typedef struct
{
    uint32_t ready;
    uint8_t key[IDEMIP_FLOW6_SECRET_BYTES];
    embed_bool keyed;
} Flow6Ctx;

IDEMIP_ASSERT_REGION(IDEMIP_FLOW6_OFF_CTX, sizeof(Flow6Ctx), IDEMIP_FLOW6_CTX_BYTES, "flow6's context");

EMBED_STATIC_ASSERT(IDEMIP_FLOW6_OFF_HASH + IDEMIP_FLOW6_HASH_BYTES <= IDEMIP_FLOW6_BORROW,
                    "IDEMIP_FLOW6_BORROW is short of the context, the block and the working set");
EMBED_STATIC_ASSERT(IDEMIP_SHA256_WORK_BYTES <= IDEMIP_FLOW6_HASH_BYTES,
                    "IDEMIP_FLOW6_HASH_BYTES is short of the SHA-256 working set - raise it in idemip_config.h");
EMBED_STATIC_ASSERT((IDEMIP_FLOW6_OFF_HASH & (IDEMIP_ALIGN - 1u)) == 0u,
                    "the working set must start on IDEMIP_ALIGN: the hash words are read as words");
EMBED_STATIC_ASSERT(IDEMIP_FLOW6_BLOCK_BYTES >= (2u * IDEMIP_IP6_ADDR_LEN) + 1u + 4u + IDEMIP_FLOW6_SECRET_BYTES,
                    "IDEMIP_FLOW6_BLOCK_BYTES is short of the 5-tuple and the key - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_FLOW6_SECRET_BYTES >= 16u, "the flow label key is at least 128 bits");

#define FLOW6_READY 0x464C3631u

#define FLOW6_CTX(w) ((Flow6Ctx *)(void *)((w) + IDEMIP_FLOW6_OFF_CTX))
#define FLOW6_IO(w) IDEMIP_FLOW6_IO(w)
#define FLOW6_BLOCK(w) ((w) + IDEMIP_FLOW6_OFF_BLOCK)
#define FLOW6_HASH(w) ((w) + IDEMIP_FLOW6_OFF_HASH)

// Octets the context and both working regions span, which clear zeroes.
#define FLOW6_STATE_BYTES ((size_t)IDEMIP_FLOW6_BORROW - (size_t)IDEMIP_FLOW6_OFF_CTX)

// Octets the two working regions span, which every label zeroes after the hash.
#define FLOW6_SCRATCH_BYTES ((size_t)IDEMIP_FLOW6_BORROW - (size_t)IDEMIP_FLOW6_OFF_BLOCK)

// RFC 6437 sec 3's 5-tuple "{dest addr, source addr, protocol, dest port, source port}", in that
// order, then the key. A port goes in as the two octets the transport header carries.
static size_t flow6_lay(uint8_t *work)
{
    const Flow6LabelArgs *a = &FLOW6_IO(work)->label_args;
    uint8_t *const blk = FLOW6_BLOCK(work);
    size_t at = 0u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at, .at = a->dst, .size = IDEMIP_IP6_ADDR_LEN);
    at += IDEMIP_IP6_ADDR_LEN;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at, .at = a->src, .size = IDEMIP_IP6_ADDR_LEN);
    at += IDEMIP_IP6_ADDR_LEN;
    blk[at] = a->protocol;
    at++;
    idemip_wr16(blk + at, a->dst_port);
    at += 2u;
    idemip_wr16(blk + at, a->src_port);
    at += 2u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = blk + at, .at = FLOW6_CTX(work)->key,
               .size = (size_t)IDEMIP_FLOW6_SECRET_BYTES);
    return at + (size_t)IDEMIP_FLOW6_SECRET_BYTES;
}

void idemip_flow6_clear(uint8_t *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_FLOW6_OFF_CTX, .val = 0, .bytes = FLOW6_STATE_BYTES);
    FLOW6_CTX(work)->ready = FLOW6_READY;
    FLOW6_IO(work)->label = 0u;
    FLOW6_IO(work)->status = IDEMIP_OK;
}

void idemip_flow6_seed(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    Flow6Io *io = FLOW6_IO(work);
    io->status = IDEMIP_ERR;
    if (FLOW6_CTX(work)->ready != FLOW6_READY || io->seed_args.key == NULL)
    {
        return;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = FLOW6_CTX(work)->key, .at = io->seed_args.key,
               .size = (size_t)IDEMIP_FLOW6_SECRET_BYTES);
    FLOW6_CTX(work)->keyed = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// The low 20 bits of the last digest word. RFC 6437 Appendix A step 6: "In the highly unlikely event
// that the result is exactly zero, set the flow label arbitrarily to the value 1."
//
// RFC 8504 sec 5.1: "source hosts support the flow label by setting the Flow Label field for all packets of a given
// flow to the same value chosen from an approximation to a discrete uniform distribution."
void idemip_flow6_label(uint8_t *work)
{
    if (!work)
    {
        return;
    }
    Flow6Io *io = FLOW6_IO(work);
    io->status = IDEMIP_ERR;
    io->label = 0u;
    if (FLOW6_CTX(work)->ready != FLOW6_READY || !FLOW6_CTX(work)->keyed || io->label_args.dst == NULL ||
        io->label_args.src == NULL)
    {
        return;
    }
    const size_t len = flow6_lay(work);
    sha256.digest(FLOW6_HASH(work), FLOW6_BLOCK(work), len);
    const uint32_t label = sha256.word(FLOW6_HASH(work), 7u) & IDEMIP_IP6_FLOW_MASK;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = FLOW6_BLOCK(work), .val = 0, .bytes = FLOW6_SCRATCH_BYTES);
    io->label = (label != 0u) ? label : 1u;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS
