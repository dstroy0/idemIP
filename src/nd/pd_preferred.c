// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pd_preferred.c
 * @brief The list of RFC 9762 sec 7.1: the prefixes with the P flag and a preferred lifetime that still runs.
 *
 * Each entry point is a function of its borrow alone.
 */

#include "src/idemip_config.h"

#include "endian/endian.h"
#include "src/ip/ip6_addr.h"
#include "src/nd/pd_preferred.h"

#if IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_PD_PREFERRED

#include "src/scale.h"

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define PD_PREFERRED_READY 0x50445031u

// One prefix.
typedef struct
{
    embed_stored_u64 end_at; ///< when its preferred lifetime ends
    embed_u8 prefix[IDEMIP_IP6_ADDR_LEN];
    embed_u8 len;
    embed_bool used;
    embed_bool infinite; ///< the lifetime has no end
    embed_u8 pad[(1u << IDEMIP_PD_PREFERRED_ENTRY_SHIFT) -
                 (EMBED_SIZEOF(IdemIpMs) + IDEMIP_IP6_ADDR_LEN + 1u + (2u * EMBED_SIZEOF(embed_bool)))];
} PdPreferredEntry;

// The mark, and the two readings that carry the caller's 32-bit clock across its wrap.
typedef struct
{
    embed_u32 ready;
    embed_u32 tick_ms;
    embed_u32 tick_hi;
    embed_u32 plain_end_s; ///< the second of that clock when the last prefix with no P flag ends
} PdPreferredCtx;

IDEMIP_ASSERT_REGION(IDEMIP_PD_PREFERRED_OFF_CTX, EMBED_SIZEOF(PdPreferredCtx), IDEMIP_PD_PREFERRED_OFF_ENTRIES,
                     "pd_preferred's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(PdPreferredEntry) == (1u << IDEMIP_PD_PREFERRED_ENTRY_SHIFT),
                    "a prefix entry must be 1 << IDEMIP_PD_PREFERRED_ENTRY_SHIFT wide");
EMBED_STATIC_ASSERT(IDEMIP_PD_PREFERRED_OFF_END <= IDEMIP_PD_PREFERRED_BORROW,
                    "IDEMIP_PD_PREFERRED_BORROW is short of the map - raise IDEMIP_PD_PREFERRED_CTX_BYTES");

// The regions, at their offsets in the caller's borrow.
#define PD_PREFERRED_IO(w) IDEMIP_PD_PREFERRED_IO(w)
#define PD_PREFERRED_CTX(w) ((PdPreferredCtx *)(void *)((w) + IDEMIP_PD_PREFERRED_OFF_CTX))
#define PD_PREFERRED_AT(w, i)                                                                                          \
    ((PdPreferredEntry *)(void *)((w) + IDEMIP_PD_PREFERRED_OFF_ENTRIES +                                              \
                                  ((embed_word)(i) << IDEMIP_PD_PREFERRED_ENTRY_SHIFT)))
#define PD_PREFERRED_STATE_BYTES ((embed_word)IDEMIP_PD_PREFERRED_OFF_END - (embed_word)IDEMIP_PD_PREFERRED_OFF_CTX)
#define PD_PREFERRED_ENTRIES ((embed_u8)IDEMIP_PD_PREFERRED_PREFIXES)
#define PD_PREFERRED_NONE ((embed_u8)0xFFu)
#define PD_PREFERRED_OPT_BYTES ((embed_word)IDEMIP_ICMP6_ND_OPT_PREFIX_LEN << 3u)
#define PD_PREFERRED_LEN_MAX 128u

// RFC 4861 sec 4.6.2: "A value of all one bits (0xffffffff) represents infinity."
#define PD_PREFERRED_INFINITE 0xFFFFFFFFu

static embed_u8 pd_preferred_count(embed_u8 *work)
{
    embed_u8 count = 0u;
    for (embed_u8 at = 0u; at < PD_PREFERRED_ENTRIES; at++)
    {
        if (PD_PREFERRED_AT(work, at)->used)
        {
            count++;
        }
    }
    return count;
}

// The slot of a prefix, or PD_PREFERRED_NONE. @p spare gets a slot that holds none, or PD_PREFERRED_NONE.
static embed_u8 pd_preferred_find(embed_u8 *work, const embed_u8 *prefix, embed_u8 len, embed_u8 *spare)
{
    *spare = PD_PREFERRED_NONE;
    for (embed_u8 at = 0u; at < PD_PREFERRED_ENTRIES; at++)
    {
        const PdPreferredEntry *const entry = PD_PREFERRED_AT(work, at);
        if (!entry->used)
        {
            *spare = at;
        }
        else if (entry->len == len && idemip_ip6_addr_prefix_eq(entry->prefix, prefix, len))
        {
            return at;
        }
    }
    return PD_PREFERRED_NONE;
}

// The start of a call: the results at zero, and the status at ERR. False for a borrow with no clear.
static embed_bool pd_preferred_begin(embed_u8 *work)
{
    PdPreferredIo *const io = PD_PREFERRED_IO(work);
    io->status = IDEMIP_ERR;
    io->prefixes = 0u;
    io->ignored = EMBED_FALSE;
    io->changed = EMBED_FALSE;
    io->started = EMBED_FALSE;
    io->stopped = EMBED_FALSE;
    if (PD_PREFERRED_CTX(work)->ready != PD_PREFERRED_READY)
    {
        return EMBED_FALSE;
    }
    io->prefixes = pd_preferred_count(work);
    return EMBED_TRUE;
}

static IdemIpMs pd_preferred_now(embed_u8 *work, embed_u32 now_ms)
{
    PdPreferredCtx *const ctx = PD_PREFERRED_CTX(work);
    return idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, now_ms);
}

// RFC 9762 sec 7.1: "if all PIOs processed by the client have the P bit set, the client SHOULD NOT request individual
// IPv6 addresses from DHCPv6". One time has the end of each prefix with no P flag, so a shorter lifetime does not bring
// it back, and the client then asks for an address longer than it has to. A lifetime of infinity stops at the last
// second that the count has, after 136 years.
static void pd_preferred_plain(embed_u8 *work, IdemIpMs now, embed_u32 preferred_s)
{
    PdPreferredCtx *const ctx = PD_PREFERRED_CTX(work);
    const embed_u32 now_s = idemip_ms_to_s(now);
    const embed_u32 end_s = idemip_sum(now_s, preferred_s);
    ctx->plain_end_s = (end_s > ctx->plain_end_s) ? end_s : ctx->plain_end_s;
    PD_PREFERRED_IO(work)->plain = (embed_bool)(now_s < ctx->plain_end_s);
}

// The end of a call that changed the list, against the count that it began with.
static void pd_preferred_publish(embed_u8 *work)
{
    PdPreferredIo *const io = PD_PREFERRED_IO(work);
    const embed_u8 before = io->prefixes;
    io->prefixes = pd_preferred_count(work);
    io->changed = (embed_bool)(io->prefixes != before);
    io->started = (embed_bool)(before == 0u && io->prefixes != 0u);
    io->stopped = (embed_bool)(before != 0u && io->prefixes == 0u);
}

// --- the entry points --------------------------------------------------------

void idemip_pd_preferred_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_PD_PREFERRED_OFF_CTX, .val = 0,
               .bytes = PD_PREFERRED_STATE_BYTES);
    PD_PREFERRED_CTX(work)->ready = PD_PREFERRED_READY;
    PD_PREFERRED_IO(work)->plain = EMBED_FALSE;
    PD_PREFERRED_IO(work)->status = IDEMIP_OK;
}

// RFC 9762 sec 7.1. "any PIO containing the link-local prefix MUST be ignored". An option with a zero preferred
// lifetime removes its prefix, whatever its P flag is. Another option needs the P flag to add a prefix or to refresh
// one.
//
// RFC 9762 sec 7.1: "the client MUST keep a list of every prefix that was received from a PIO with the P flag set"
void idemip_pd_preferred_option_in(embed_u8 *work)
{
    if (!work || !pd_preferred_begin(work))
    {
        return;
    }
    PdPreferredIo *const io = PD_PREFERRED_IO(work);
    const embed_u8 *const opt = io->option_args.option;
    if (opt == EMBED_NULL)
    {
        return;
    }
    io->status = IDEMIP_OK;
    io->ignored = EMBED_TRUE;
    if (io->option_args.len < PD_PREFERRED_OPT_BYTES || opt[0] != IDEMIP_ICMP6_ND_OPT_PREFIX ||
        opt[1] != IDEMIP_ICMP6_ND_OPT_PREFIX_LEN)
    {
        return;
    }
    const embed_u8 *const prefix = opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFIX;
    const embed_u8 len = opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_LEN];
    // Explicit cast narrows the read to its width.
    const embed_u32 preferred_s = (embed_u32)EMBED_CALL(
        magna_extremitas.rd, EndianCfg, .src = opt + IDEMIP_ICMP6_ND_OPT_OFF_PREFERRED, .width = MMGR_ENDIAN_32);
    const embed_bool flag =
        (embed_bool)((opt[IDEMIP_ICMP6_ND_OPT_OFF_PREFIX_FLAGS] & IDEMIP_ICMP6_ND_PREFIX_FLAG_P) != 0u);
    if (len > PD_PREFERRED_LEN_MAX || idemip_ip6_addr_type(prefix) == IDEMIP_IP6_TYPE_LINK_LOCAL)
    {
        return;
    }
    const IdemIpMs now = pd_preferred_now(work, io->option_args.now_ms);
    pd_preferred_plain(work, now, flag ? 0u : preferred_s);
    if (!flag && preferred_s != 0u)
    {
        return;
    }
    io->ignored = EMBED_FALSE;
    embed_u8 spare = PD_PREFERRED_NONE;
    embed_u8 index = pd_preferred_find(work, prefix, len, &spare);
    if (preferred_s == 0u)
    {
        if (index != PD_PREFERRED_NONE)
        {
            PD_PREFERRED_AT(work, index)->used = EMBED_FALSE;
            pd_preferred_publish(work);
        }
        return;
    }
    index = (index != PD_PREFERRED_NONE) ? index : spare;
    if (index == PD_PREFERRED_NONE)
    {
        io->status = IDEMIP_BUSY; // a slot is free again when a preferred lifetime ends
        return;
    }
    PdPreferredEntry *const entry = PD_PREFERRED_AT(work, index);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = entry->prefix, .at = prefix, .size = IDEMIP_IP6_ADDR_LEN);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &entry->end_at,
               .count = now + idemip_ms_from_s(preferred_s));
    entry->len = len;
    entry->infinite = (embed_bool)(preferred_s == PD_PREFERRED_INFINITE);
    entry->used = EMBED_TRUE;
    pd_preferred_publish(work);
}

// RFC 9762 sec 7.1: the prefix goes when "the preferred lifetime expires". One tick takes each expired one, so that the
// prefixes of one advertisement give one Rebind.
void idemip_pd_preferred_tick(embed_u8 *work)
{
    if (!work || !pd_preferred_begin(work))
    {
        return;
    }
    PdPreferredIo *const io = PD_PREFERRED_IO(work);
    const IdemIpMs now = pd_preferred_now(work, io->tick_args.now_ms);
    pd_preferred_plain(work, now, 0u);
    for (embed_u8 at = 0u; at < PD_PREFERRED_ENTRIES; at++)
    {
        PdPreferredEntry *const entry = PD_PREFERRED_AT(work, at);
        const IdemIpMs end_at = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &entry->end_at);
        if (entry->used && !entry->infinite && now >= end_at)
        {
            entry->used = EMBED_FALSE;
        }
    }
    pd_preferred_publish(work);
    io->status = io->changed ? IDEMIP_OK : IDEMIP_BUSY;
}

void idemip_pd_preferred_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    PdPreferredIo *const io = PD_PREFERRED_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (PD_PREFERRED_CTX(work)->ready != PD_PREFERRED_READY)
    {
        return;
    }
    embed_u32 last = PD_PREFERRED_CTX(work)->tick_ms;
    embed_u32 high = PD_PREFERRED_CTX(work)->tick_hi;
    const IdemIpMs now = idemip_ms_extend(&last, &high, io->tick_args.now_ms);
    for (embed_u8 at = 0u; at < PD_PREFERRED_ENTRIES; at++)
    {
        const PdPreferredEntry *const entry = PD_PREFERRED_AT(work, at);
        if (entry->used && !entry->infinite)
        {
            io->until_ms =
                ms.nearer(io->until_ms, now,
                          EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &entry->end_at));
        }
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6 && IDEMIP_ENABLE_PD_PREFERRED
