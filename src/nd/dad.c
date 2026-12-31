// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dad.c
 * @brief The RFC 4862 sec 5.4 machine over each tentative address, in the caller's borrow.
 *
 * The context holds the bound configuration and the mark clear leaves; the table holds one machine
 * per tentative address, each with its state, the solicitations sent and received, its RetransTimer
 * and its next deadline. Every entry is a function of the one pointer it is handed: the operand
 * block, the context and the table are all regions of that borrow, at compile-time offsets, and no
 * entry reads or writes a byte outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/ip/ipv6_defines.h"
#include "src/nd/dad.h"

#if IDEMIP_ENABLE_IPV6

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads something else here and
// every entry but clear refuses it.
#define DAD_READY 0x44414431u

// A deadline is one absolute millisecond on the 64-bit clock. RFC 4862 sec 5.4 waits RetransTimer
// milliseconds for a defence and RFC 4861 sec 6.3.4 lets a Router Advertisement set that timer, so the
// value reaching idemip_dad_start is a remote party's; it is served whole rather than held at a bound.

// One machine over one tentative address (RFC 4862 sec 5.4). sent counts the solicitations sec 5.4.2
// transmits, received the ones sec 5.4.3 counts against the loopback semantics, and hw_derived is
// sec 5.4.5's "interface identifier based on the hardware address". announced counts the RFC 9131
// sec 6.1.2 advertisements. optimistic marks an RFC 4429 Optimistic Address. A slot in use holds a
// state other than IDEMIP_DAD_STATE_FREE.
//
// RFC 7527 sec 4.1 runs the solicitations in rounds: goal is the count of the round, DupAddrDetectTransmits
// first and MAX_MULTICAST_SOLICIT after, round_sent the count sent in it, and looped the solicitations
// of this entry that came back in it. nonces holds the last IDEMIP_DAD_NONCES nonces, held of them
// written, next the slot the next one takes.
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
#define DAD_ENHANCED_BYTES (5u + ((embed_word)IDEMIP_DAD_NONCES * IDEMIP_DAD_NONCE_LEN))
#else
#define DAD_ENHANCED_BYTES 0u
#endif
#define DAD_ENTRY_USED                                                                                                 \
    (EMBED_SIZEOF(IdemIpMs) + 4u + IDEMIP_IP6_ADDR_LEN + EMBED_SIZEOF(IdemIpDadState) + 3u +                           \
     (2u * EMBED_SIZEOF(embed_bool)))
EMBED_STATIC_ASSERT(DAD_ENTRY_USED + DAD_ENHANCED_BYTES < (1u << IDEMIP_DAD_ENTRY_SHIFT),
                    "a DAD entry is short of its fields and nonces - raise IDEMIP_DAD_ENTRY_SHIFT in idemip_config.h");
typedef struct
{
    embed_stored_u64 deadline;
    embed_u32 retrans_ms;
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    IdemIpDadState state;
    embed_u8 sent;
    embed_u8 received;
    embed_u8 announced;
    embed_bool hw_derived;
    embed_bool optimistic;
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    embed_u8 goal;
    embed_u8 round_sent;
    embed_u8 looped;
    embed_u8 held;
    embed_u8 next;
    embed_u8 nonces[IDEMIP_DAD_NONCES][IDEMIP_DAD_NONCE_LEN];
#endif
    embed_u8 pad[(1u << IDEMIP_DAD_ENTRY_SHIFT) - (DAD_ENTRY_USED + DAD_ENHANCED_BYTES)];
} DadEntry;

// The running context: the sec 5.1 configuration this interface was bound to, and the mark.
typedef struct
{
    embed_u32 ready;
    const IdemIpDadCfg *cfg;
    embed_u32 tick_ms; // the last reading of the caller's 32-bit millisecond clock
    embed_u32 tick_hi; // its high word, raised each time that reading wraps
} DadCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_DAD_OFF_CTX, EMBED_SIZEOF(DadCtx), IDEMIP_DAD_OFF_ENTRIES, "dad's context");

// An index is (i << SHIFT), so each entry is exactly its width.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(DadEntry) == (1u << IDEMIP_DAD_ENTRY_SHIFT),
                    "a DAD entry must be 1 << IDEMIP_DAD_ENTRY_SHIFT wide");

// The caller's borrow, split: the operand block, the context, then the table. dad.h publishes the
// offsets; these two asserts prove the span covers them before anything runs. The first keeps the
// context inside the region ahead of the table, the second the whole map inside the borrow.
EMBED_STATIC_ASSERT(IDEMIP_DAD_OFF_CTX + EMBED_SIZEOF(DadCtx) <= IDEMIP_DAD_OFF_ENTRIES,
                    "IDEMIP_DAD_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_DAD_OFF_END <= IDEMIP_DAD_BORROW,
                    "IDEMIP_DAD_BORROW is short of the map - raise IDEMIP_DAD_CTX_BYTES in idemip_config.h");

// clear zeroes the table, so the state a cleared slot reads is the free one.
EMBED_STATIC_ASSERT(IDEMIP_DAD_STATE_FREE == 0, "IDEMIP_DAD_STATE_FREE must be zero: clear zeroes the table");

// The sec 5.4.2 delay is drawn over [0, MAX_RTR_SOLICITATION_DELAY] by scaling a 16-bit slice of a
// random word, so that bound times 2^16 stays inside 32 bits.
EMBED_STATIC_ASSERT(IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS < 0x10000u,
                    "the [0, MAX_RTR_SOLICITATION_DELAY] draw multiplies a 16-bit word by the bound + 1 in 32 bits");

// The regions, at their offsets in the caller's borrow.
#define DAD_IO(w) IDEMIP_DAD_IO(w)
#define DAD_CTX(w) ((DadCtx *)(void *)((w) + IDEMIP_DAD_OFF_CTX))
#define DAD_AT(w, i) ((DadEntry *)(void *)((w) + IDEMIP_DAD_OFF_ENTRIES + ((embed_word)(i) << IDEMIP_DAD_ENTRY_SHIFT)))

// Octets the context and the table span, which is what clear zeroes.
#define DAD_STATE_BYTES ((embed_word)IDEMIP_DAD_OFF_END - (embed_word)IDEMIP_DAD_OFF_CTX)

// The count as the octet an index is compared against.
#define DAD_ENTRIES ((embed_u8)IDEMIP_IP6_ADDRESSES)

// RFC 4291 sec 2.7.1: a solicited-node multicast address "is formed by taking the low-order 24 bits
// of an address (unicast or anycast) and appending those bits to the prefix
// FF02:0:0:0:0:1:FF00::/104", which is these 13 octets.
static const embed_u8 dad_solicited_prefix[13] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0x01u, 0xFFu};

// A borrow clear has not run on holds no mark, so every entry but clear refuses it.
static embed_bool dad_ready(embed_u8 *work)
{
    return (embed_bool)(DAD_CTX(work)->ready == DAD_READY);
}

// --- addresses -------------------------------------------------------------

static embed_bool dad_addr_eq(const embed_u8 *a, const embed_u8 *b)
{
    return (idemip_bytes_eq(a, b, IDEMIP_IP6_ADDR_LEN));
}

// RFC 4291 sec 2.7: a multicast address begins with FF.
static embed_bool dad_is_multicast(const embed_u8 *addr)
{
    return (embed_bool)(addr[0] == 0xFFu);
}

// RFC 4291 sec 2.5.2: "The address 0:0:0:0:0:0:0:0 is called the unspecified address."
static embed_bool dad_is_unspecified(const embed_u8 *addr)
{
    return idemip_bytes_zero(addr, IDEMIP_IP6_ADDR_LEN);
}

// RFC 4291 sec 2.5.6: the first ten bits of a link-local address are 1111111010.
static embed_bool dad_is_link_local(const embed_u8 *addr)
{
    return (embed_bool)(addr[0] == 0xFEu && (embed_u8)(addr[1] & 0xC0u) == 0x80u);
}

// RFC 4291 sec 2.7.1's FF02:0:0:0:0:1:FFXX:XXXX over the low-order 24 bits of @p addr.
static void dad_solicited(embed_u8 *out, const embed_u8 *addr)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = dad_solicited_prefix,
               .size = EMBED_SIZEOF(dad_solicited_prefix));
    out[13] = addr[13];
    out[14] = addr[14];
    out[15] = addr[15];
}

// --- the clock and the draw ------------------------------------------------

// True once @p now has reached @p deadline. Both sit on the same 64-bit millisecond clock, so this is
// one comparison and nothing wraps under it.
static embed_bool dad_due(IdemIpMs now, IdemIpMs deadline)
{
    return (now >= deadline) ? EMBED_TRUE : EMBED_FALSE;
}

// A draw over [0, span]. sec 5.4.2 delays "by a random delay between 0 and
// MAX_RTR_SOLICITATION_DELAY". The low 16 bits scale by span + 1 and shift back, so the result covers
// 0 through span and no divide runs.
static embed_u32 dad_draw(embed_u32 rand, embed_u32 range)
{
    return (embed_u32)(((rand & 0xFFFFu) * (range + 1u)) >> 16);
}

// --- the table -------------------------------------------------------------

// sec 5.4: an address is "tentative until the procedure has completed successfully", and these three
// states are the procedure.
static embed_bool dad_running(IdemIpDadState state)
{
    return (embed_bool)(state == IDEMIP_DAD_STATE_DELAY || state == IDEMIP_DAD_STATE_PROBING ||
                        state == IDEMIP_DAD_STATE_WAIT);
}

// The slot holding @p addr, or IDEMIP_DAD_NONE.
static embed_u8 dad_find_addr(embed_u8 *work, const embed_u8 *addr)
{
    for (embed_u8 i = 0; i < DAD_ENTRIES; i++)
    {
        const DadEntry *e = DAD_AT(work, i);
        if (e->state != IDEMIP_DAD_STATE_FREE && dad_addr_eq(e->addr, addr))
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_DAD_NONE;
}

// The lowest free slot, or IDEMIP_DAD_NONE.
static embed_u8 dad_free_slot(embed_u8 *work)
{
    for (embed_u8 i = 0; i < DAD_ENTRIES; i++)
    {
        if (DAD_AT(work, i)->state == IDEMIP_DAD_STATE_FREE)
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_DAD_NONE;
}

// Every result member, cleared, so an entry reports what this call found and never what the last one
// did.
static void dad_clear_results(DadIo *io)
{
    io->target = EMBED_NULL;
    io->nonce = EMBED_NULL;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->deadline, .count = 0u);
    mmgr_buf_zero(io->solicited, EMBED_SIZEOF(io->solicited));
    io->entry = (embed_u8)IDEMIP_DAD_NONE;
    io->state = IDEMIP_DAD_STATE_FREE;
    io->sent = 0u;
    io->received = 0u;
    io->owe.join = EMBED_FALSE;
    io->owe.ns = EMBED_FALSE;
    io->verdict.looped = EMBED_FALSE;
    io->verdict.unique = EMBED_FALSE;
    io->owe.na = EMBED_FALSE;
    io->verdict.duplicate = EMBED_FALSE;
    io->verdict.disable_ip = EMBED_FALSE;
    io->tentative = EMBED_FALSE;
    io->optimistic = EMBED_FALSE;
}

// One entry, into the result members of the operand block. target and solicited are what sec 5.4.2
// puts in a solicitation's Target Address and IP destination.
static void dad_publish(embed_u8 *work, embed_u8 index)
{
    DadIo *io = DAD_IO(work);
    const DadEntry *e = DAD_AT(work, index);
    io->entry = index;
    io->target = e->addr;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &io->deadline,
               .count = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &e->deadline));
    io->state = e->state;
    io->sent = e->sent;
    io->received = e->received;
    io->optimistic = (embed_bool)(e->optimistic && dad_running(e->state));
    dad_solicited(io->solicited, e->addr);
}

// --- the machine -----------------------------------------------------------

// sec 5.4.5: a duplicate "MUST NOT be assigned to an interface", and where it is "a link-local
// address formed from an interface identifier based on the hardware address ... IP operation on the
// interface SHOULD be disabled". The address stays in the table in the duplicate state, so a caller
// that asks again gets the same answer until it stops the machine.
static void dad_fail(embed_u8 *work, embed_u8 index)
{
    DadIo *io = DAD_IO(work);
    DadEntry *e = DAD_AT(work, index);
    e->state = IDEMIP_DAD_STATE_DUPLICATE;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->deadline, .count = 0u);
    io->verdict.duplicate = EMBED_TRUE;
    io->verdict.disable_ip = (embed_bool)(e->hw_derived && dad_is_link_local(e->addr));
}

#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
// RFC 9131 sec 6.1.2: "a node SHOULD send up to MAX_NEIGHBOR_ADVERTISEMENT Neighbor Advertisement
// messages", and "These advertisements MUST be separated by at least RetransTimer seconds." The
// deadline is the next one, or zero after the last.
static void dad_announce(embed_u8 *work, embed_u8 index, IdemIpMs now)
{
    DadEntry *e = DAD_AT(work, index);
    DAD_IO(work)->owe.na = EMBED_TRUE;
    e->announced++;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->deadline,
               .count = (e->announced < (embed_u8)IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT) ? now + (IdemIpMs)e->retrans_ms
                                                                                         : 0u);
}
#endif

// An entry in use with no deadline left to fire: a duplicate, or a unique address with no RFC 9131
// advertisement still owed.
static embed_bool dad_settled(const DadEntry *e)
{
    const embed_bool owed =
        (embed_bool)(e->announced != 0u && e->announced < (embed_u8)IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT);
    return (embed_bool)(e->state == IDEMIP_DAD_STATE_DUPLICATE || (e->state == IDEMIP_DAD_STATE_UNIQUE && !owed));
}

// RFC 4862 sec 5.4: the procedure ends when "none of the tests indicate the presence of a duplicate address
// within RetransTimer milliseconds after having sent DupAddrDetectTransmits Neighbor Solicitations",
// after which the address "may be assigned to an interface". RFC 9131 sec 6.1.2: without Optimistic
// DAD, the first advertisement "SHOULD be sent as soon as" "An address changes the state from tentative
// to preferred", and it is for "a new global IPv6 address", so a link-local address sends none. An
// optimistic address began its advertisements with its first solicitation, so it sends here only the
// ones it still owes.
static void dad_pass(embed_u8 *work, embed_u8 index, IdemIpMs now)
{
    DadEntry *e = DAD_AT(work, index);
    e->state = IDEMIP_DAD_STATE_UNIQUE;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->deadline, .count = 0u);
    DAD_IO(work)->verdict.unique = EMBED_TRUE;
#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
    if (!dad_is_link_local(e->addr) && e->announced < (embed_u8)IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT)
    {
        dad_announce(work, index, now);
    }
#else
    (void)now;
#endif
}

// RFC 4862 sec 5.4.2: "To check an address, a node sends DupAddrDetectTransmits Neighbor Solicitations, each
// separated by RetransTimer milliseconds", and sec 5.1 makes RetransTimer "the time a node waits
// after sending the last Neighbor Solicitation before ending the Duplicate Address Detection
// process", which is the WAIT the last transmission enters.
//
// RFC 7527 sec 4.1: the sender "MUST generate a random nonce associated with the interface address,
// MUST store the nonce internally, and MUST include the nonce in the Nonce option included in the
// NS(DAD)". The count of solicitations sent holds at its ceiling, since the rounds of sec 4.1 have no
// last one while the link loops them back.
// RFC 3971 sec 5.3.2: "The length of the random number MUST be at least 6 bytes."
// RFC 3971 sec 5.3.3: "the sender MUST store the nonce internally so that it can recognize any replies containing that
// particular nonce."
static void dad_send(embed_u8 *work, embed_u8 index, IdemIpMs now)
{
    DadIo *io = DAD_IO(work);
    DadEntry *e = DAD_AT(work, index);
    io->owe.ns = EMBED_TRUE;
    if (e->sent < 0xFFu)
    {
        e->sent++;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->deadline,
               .count = now + (IdemIpMs)e->retrans_ms);
#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA && IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
    // RFC 9131 sec 6.1.2 sends the first advertisement when "A new Optimistic Address is assigned to
    // the node interface", and "These advertisements MUST be separated by at least RetransTimer
    // seconds." The solicitations of RFC 4429 run RetransTimer apart from that same moment, so each
    // owed advertisement goes with one. The deadline stays the solicitation's.
    if (e->optimistic && !dad_is_link_local(e->addr) && e->announced < (embed_u8)IDEMIP_ND6_MAX_NEIGHBOR_ADVERTISEMENT)
    {
        io->owe.na = EMBED_TRUE;
        e->announced++;
    }
#endif
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    embed_u8 *const nonce = e->nonces[e->next];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = nonce, .at = io->tick_args.nonce, .size = IDEMIP_DAD_NONCE_LEN);
    io->nonce = nonce;
    // Explicit cast narrows the next slot, which stays below IDEMIP_DAD_NONCES and so inside one octet.
    e->next = (embed_u8)((e->next + 1u) % IDEMIP_DAD_NONCES);
    if (e->held < (embed_u8)IDEMIP_DAD_NONCES)
    {
        e->held++;
    }
    e->round_sent++;
    e->state = (e->round_sent >= e->goal) ? IDEMIP_DAD_STATE_WAIT : IDEMIP_DAD_STATE_PROBING;
#else
    e->state = (e->sent >= DAD_CTX(work)->cfg->transmits) ? IDEMIP_DAD_STATE_WAIT : IDEMIP_DAD_STATE_PROBING;
#endif
}

#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
// RFC 7527 sec 4.1: "If any probe is looped back within RetransTimer milliseconds after having sent
// DupAddrDetectTransmits NS(DAD) messages, the interface continues with another MAX_MULTICAST_SOLICIT
// number of NS(DAD) messages transmitted RetransTimer milliseconds apart." An interface that loops its
// own multicast back returns one copy of each solicitation of the round, which RFC 4862 sec 5.4.3
// expects, so only a copy past those counts.
static embed_bool dad_round_looped(embed_u8 *work, const DadEntry *e)
{
    const embed_u8 expected = DAD_CTX(work)->cfg->loopback ? e->round_sent : 0u;
    return (embed_bool)(e->looped > expected);
}

// The next round of sec 4.1, its first solicitation sent now, RetransTimer after the last.
static void dad_round(embed_u8 *work, embed_u8 index, IdemIpMs now)
{
    DadEntry *e = DAD_AT(work, index);
    e->goal = (embed_u8)IDEMIP_ND6_MAX_MULTICAST_SOLICIT;
    e->round_sent = 0u;
    e->looped = 0u;
    dad_send(work, index, now);
}

// RFC 7527 sec 4.2 compares "the nonce included in the message, with any stored nonce on the receiving interface". A
// nonce of another length is not one this entry sent.
//
// RFC 8504 sec 6.3: "Nodes SHOULD implement this behavior where such detection is beneficial."
static embed_bool dad_nonce_held(const DadEntry *e, const embed_u8 *nonce, embed_u8 nonce_len)
{
    if (nonce == EMBED_NULL || nonce_len != (embed_u8)IDEMIP_DAD_NONCE_LEN)
    {
        return EMBED_FALSE;
    }
    for (embed_u8 i = 0u; i < e->held; i++)
    {
        if (idemip_bytes_eq(e->nonces[i], nonce, IDEMIP_DAD_NONCE_LEN))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}
#endif

// The deadline that has passed on the lowest slot that holds one: sec 5.4.2's delay before the join
// and the first solicitation, the next of DupAddrDetectTransmits solicitations, the RetransTimer that
// ends the procedure, and the next RFC 9131 sec 6.1.2 advertisement.
//
// A slot whose deadline is still ahead is passed over, and a call that found none reports BUSY, since
// the same call on a later tick fires one.
static void dad_fire(embed_u8 *work)
{
    DadIo *io = DAD_IO(work);
    const IdemIpMs now = idemip_ms_extend(&DAD_CTX(work)->tick_ms, &DAD_CTX(work)->tick_hi, io->tick_args.now_ms);

    for (embed_u8 i = 0; i < DAD_ENTRIES; i++)
    {
        const DadEntry *e = DAD_AT(work, i);
        if (e->state == IDEMIP_DAD_STATE_FREE || dad_settled(e) ||
            !dad_due(now, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &e->deadline)))
        {
            continue;
        }
        // gcov counts a switch's arms on the switch line, so the line is out of the measurement: the
        // test above passes over FREE, DUPLICATE and a UNIQUE that owes nothing, which leaves the four
        // cases below and nothing for the default to take. It is written because the state is one
        // octet in an entry the caller's borrow holds, and a walk over it must say what it does with a
        // stranger.
        switch (e->state) // GCOVR_EXCL_BR_LINE
        {
        case IDEMIP_DAD_STATE_DELAY:
            // sec 5.4.2: "Before sending a Neighbor Solicitation, an interface MUST join the
            // all-nodes multicast address and the solicited-node multicast address of the tentative
            // address", the delay above having held the join back.
            io->owe.join = EMBED_TRUE;
            dad_send(work, i, now);
            break;
        case IDEMIP_DAD_STATE_PROBING:
            dad_send(work, i, now);
            break;
        case IDEMIP_DAD_STATE_WAIT:
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
            if (dad_round_looped(work, e))
            {
                dad_round(work, i, now);
                break;
            }
#endif
            dad_pass(work, i, now);
            break;
#if IDEMIP_ENABLE_ND6_GRATUITOUS_NA
        case IDEMIP_DAD_STATE_UNIQUE:
            dad_announce(work, i, now);
            break;
#endif
        default:   // GCOVR_EXCL_LINE
            break; // GCOVR_EXCL_LINE
        }
        dad_publish(work, i);
        io->status = IDEMIP_OK;
        return;
    }
    io->status = IDEMIP_BUSY;
}

// RFC 4862 sec 5.4.3's two tests over one solicitation whose IP source is the unspecified address, which is
// "from a node performing Duplicate Address Detection".
//
// The first: "If a Neighbor Solicitation for a tentative address is received before one is sent, the
// tentative address is a duplicate." The second: "If the actual number of Neighbor Solicitations
// received exceeds the number expected based on the loopback semantics (e.g., the interface does not
// loop back the packet, yet one or more solicitations was received), the tentative address is a
// duplicate." An interface that loops its own multicast back expects the ones it sent. RFC 7527 tells
// its own solicitations apart by their nonces, so a build with it has no use for the count.
#if !IDEMIP_ENABLE_ND6_ENHANCED_DAD
static void dad_solicitation(embed_u8 *work, embed_u8 index)
{
    DadEntry *e = DAD_AT(work, index);
    const DadCtx *ctx = DAD_CTX(work);
    if (e->sent == 0u)
    {
        dad_fail(work, index);
        return;
    }
    if (e->received < 0xFFu)
    {
        e->received++;
    }
    embed_u8 expected = ctx->cfg->loopback ? e->sent : 0u;
    if (e->received > expected)
    {
        dad_fail(work, index);
    }
}
#endif

// --- the entries -----------------------------------------------------------

// The context and the table, zeroed, then the mark. A zeroed slot is IDEMIP_DAD_STATE_FREE and holds
// no address. The operand block is the caller's and is left as it stands.
void idemip_dad_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_DAD_OFF_CTX, .val = 0, .bytes = DAD_STATE_BYTES);
    DAD_CTX(work)->ready = DAD_READY;
    DAD_IO(work)->status = IDEMIP_OK;
}

// sec 5.1's node configuration variables, which the caller holds in rodata.
//
// RFC 4862 sec 5.1: "A node MUST allow the following autoconfiguration-related variable to be configured by system
// management for each multicast-capable interface"
void idemip_dad_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    if (!dad_ready(work) || io->bind_args.cfg == EMBED_NULL)
    {
        return;
    }
    DAD_CTX(work)->cfg = io->bind_args.cfg;
    io->status = IDEMIP_OK;
}

// RFC 4862 sec 5.4: the procedure runs on a unicast address "prior to assigning them to an interface". A
// multicast or unspecified address carries no such assignment, and neither does an address already in
// the table, so all three are refused rather than retried.
//
// RFC 4862 sec 5.4: "An interface whose DupAddrDetectTransmits variable is set to zero does not perform
// Duplicate Address Detection", so the address is unique on the call that opened it.
// RFC 7527 sec 3.1: "A service provider router, such as an access concentrator, or network core router, SHOULD support
// the DAD deactivation per interface."
void idemip_dad_start(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    const DadCtx *ctx = DAD_CTX(work);
    if (!dad_ready(work) || ctx->cfg == EMBED_NULL || io->start_args.addr == EMBED_NULL)
    {
        return;
    }
    // sec 5.4: "Duplicate Address Detection MUST NOT be performed on anycast addresses (note that
    // anycast addresses cannot syntactically be distinguished from unicast addresses)." The octets
    // cannot say which it is, so the operand does.
    if (dad_is_multicast(io->start_args.addr) || dad_is_unspecified(io->start_args.addr) || io->start_args.anycast)
    {
        return;
    }
#if !IDEMIP_ENABLE_ND6_OPTIMISTIC_DAD
    // A build without RFC 4429 holds no Optimistic Address, so it refuses to open one.
    if (io->start_args.optimistic)
    {
        return;
    }
#endif
    if (dad_find_addr(work, io->start_args.addr) != (embed_u8)IDEMIP_DAD_NONE)
    {
        return;
    }
    // A full table frees a slot when the caller stops a machine, so this is a retry and not a fault.
    embed_u8 index = dad_free_slot(work);
    if (index == (embed_u8)IDEMIP_DAD_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }

    DadEntry *e = DAD_AT(work, index);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = e->addr, .at = io->start_args.addr, .size = IDEMIP_IP6_ADDR_LEN);
    const embed_u32 retrans =
        (io->start_args.retrans_ms != 0u) ? io->start_args.retrans_ms : (embed_u32)IDEMIP_ND6_RETRANS_TIMER_MS;
    e->retrans_ms = retrans;
    e->sent = 0u;
    e->received = 0u;
    e->announced = 0u;
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    e->goal = ctx->cfg->transmits;
    e->round_sent = 0u;
    e->looped = 0u;
    e->held = 0u;
    e->next = 0u;
#endif
    e->hw_derived = io->start_args.hw_derived;
    e->optimistic = io->start_args.optimistic;
    const IdemIpMs start = idemip_ms_extend(&DAD_CTX(work)->tick_ms, &DAD_CTX(work)->tick_hi, io->start_args.now_ms);
    if (ctx->cfg->transmits == 0u)
    {
        dad_pass(work, index, start);
    }
    else
    {
        e->state = IDEMIP_DAD_STATE_DELAY;
        // RFC 4862 sec 5.4.2 draws the delay "between 0 and MAX_RTR_SOLICITATION_DELAY"; without one the
        // first solicitation is due on the next tick. RFC 4429 sec 3.3: "The host SHOULD NOT delay
        // before sending Neighbor Solicitation messages" for an Optimistic Address.
        EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->deadline,
                   .count = (io->start_args.delay && !e->optimistic)
                                ? start + (IdemIpMs)dad_draw(io->start_args.rand,
                                                             (embed_u32)IDEMIP_ND6_MAX_RTR_SOLICITATION_DELAY_MS)
                                : start);
    }
    dad_publish(work, index);
    io->status = IDEMIP_OK;
}

// The machine over an address, dropped, freeing its slot.
void idemip_dad_stop(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    if (!dad_ready(work) || io->addr_args.addr == EMBED_NULL)
    {
        return;
    }
    embed_u8 index = dad_find_addr(work, io->addr_args.addr);
    if (index == (embed_u8)IDEMIP_DAD_NONE)
    {
        return;
    }
    io->entry = index;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = DAD_AT(work, index), .val = 0, .bytes = EMBED_SIZEOF(DadEntry));
    io->status = IDEMIP_OK;
}

void idemip_dad_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    if (!dad_ready(work) || io->addr_args.addr == EMBED_NULL)
    {
        return;
    }
    embed_u8 index = dad_find_addr(work, io->addr_args.addr);
    if (index == (embed_u8)IDEMIP_DAD_NONE)
    {
        return;
    }
    dad_publish(work, index);
    io->tentative = (embed_bool)(dad_running(io->state) && !io->optimistic);
    io->status = IDEMIP_OK;
}

// RFC 4862 sec 5.4.3: "If the target address is not tentative (i.e., it is assigned to the receiving
// interface), the solicitation is processed as described in [RFC4861]", which tentative false reports.
// "If the target address is tentative, and the source address is a unicast address, the solicitation's
// sender is performing address resolution on the target; the solicitation should be silently ignored."
// A node "MUST NOT respond to a Neighbor Solicitation for a tentative address" in any case.
//
// RFC 4429 sec 3.3 runs the same two tests on an Optimistic Address: "Receipt of such an NS indicates
// that the address is a duplicate", and the address is deconfigured as a tentative one is. A
// solicitation from a unicast address gets a reply with O=0, which optimistic true reports.
// RFC 4429 sec 3.3: "The node MUST NOT reply to a Neighbor Solicitation for an Optimistic Address from the unspecified
// address." RFC 4429 sec 3.3: "Receipt of such an NS indicates that the address is a duplicate, and it MUST be
// deconfigured".
// RFC 9131 sec 8.5: "the host SHOULD silently ignore the received Neighbor Solicitation from the router"
// RFC 7527 sec 4.2: "If a match is found, the node SHOULD log a system management message, SHOULD update any statistics
// counter, and MUST drop the received message." RFC 7527 sec 4.2: "If the received NS(DAD) message includes a nonce and
// no match is found with any stored nonce, the node SHOULD log a system management message for a DAD-failed state and
// SHOULD update any statistics counter."
void idemip_dad_ns_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    if (!dad_ready(work) || io->ns_in_args.target == EMBED_NULL)
    {
        return;
    }
    embed_u8 index = dad_find_addr(work, io->ns_in_args.target);
    if (index == (embed_u8)IDEMIP_DAD_NONE)
    {
        io->status = IDEMIP_OK;
        return;
    }
    const embed_bool running = dad_running(DAD_AT(work, index)->state);
    const embed_bool optimistic = (embed_bool)(running && DAD_AT(work, index)->optimistic);
    if (running && io->ns_in_args.unspecified)
    {
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
        // RFC 7527 sec 4.2: a solicitation that carries a nonce this entry sent is its own come back,
        // and the node "MUST drop the received message". Every other one is from another node, since
        // each solicitation this entry sends carries a nonce.
        DadEntry *e = DAD_AT(work, index);
        if (dad_nonce_held(e, io->ns_in_args.nonce, io->ns_in_args.nonce_len))
        {
            if (e->looped < 0xFFu)
            {
                e->looped++;
            }
            io->verdict.looped = EMBED_TRUE;
        }
        else
        {
            dad_fail(work, index);
        }
#else
        dad_solicitation(work, index);
#endif
    }
    dad_publish(work, index);
    io->tentative = (embed_bool)(running && !optimistic);
    io->optimistic = optimistic;
    io->status = IDEMIP_OK;
}

// RFC 4862 sec 5.4.4 (1): "If the target address is tentative, the tentative address is not unique." Case 2, a
// target matching an assigned address, is "beyond the scope of this document", and case 3 is
// RFC 4861's, which tentative false reports. RFC 4429 sec 4.2 treats an Optimistic Address the same
// way: "When an NA is received from the collidee defending the address, the ON immediately stops using
// the address and deconfigures it."
void idemip_dad_na_in(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    if (!dad_ready(work) || io->na_in_args.target == EMBED_NULL)
    {
        return;
    }
    embed_u8 index = dad_find_addr(work, io->na_in_args.target);
    if (index == (embed_u8)IDEMIP_DAD_NONE)
    {
        io->status = IDEMIP_OK;
        return;
    }
    const embed_bool running = dad_running(DAD_AT(work, index)->state);
    const embed_bool optimistic = (embed_bool)(running && DAD_AT(work, index)->optimistic);
    if (running)
    {
        dad_fail(work, index);
    }
    dad_publish(work, index);
    io->tentative = (embed_bool)(running && !optimistic);
    io->optimistic = optimistic;
    io->status = IDEMIP_OK;
}

// The solicitation goes back to the state before it. Its nonce stays, and no message has that nonce, so it matches
// none.
void idemip_dad_unsent(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *const io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    if (!dad_ready(work) || io->addr_args.addr == EMBED_NULL)
    {
        return;
    }
    const embed_u8 index = dad_find_addr(work, io->addr_args.addr);
    if (index == (embed_u8)IDEMIP_DAD_NONE || DAD_AT(work, index)->sent == 0u ||
        !dad_running(DAD_AT(work, index)->state))
    {
        return;
    }
    DadEntry *const e = DAD_AT(work, index);
    e->sent--;
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    e->round_sent--;
#endif
    e->state = (e->sent == 0u) ? IDEMIP_DAD_STATE_DELAY : IDEMIP_DAD_STATE_PROBING;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &e->deadline, .count = 0u);
    dad_publish(work, index);
    io->status = IDEMIP_OK;
}

// RFC 4429 sec 3.3: "The host MUST join the all-nodes multicast address and the solicited-node multicast address of the
// Tentative address."
void idemip_dad_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    dad_clear_results(io);
    if (!dad_ready(work) || DAD_CTX(work)->cfg == EMBED_NULL)
    {
        return;
    }
#if IDEMIP_ENABLE_ND6_ENHANCED_DAD
    // RFC 7527 sec 4.1: each solicitation carries a random nonce, so a tick that could send one and has
    // none to give is refused.
    if (io->tick_args.nonce == EMBED_NULL)
    {
        return;
    }
#endif
    dad_fire(work);
}

void idemip_dad_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    DadIo *const io = DAD_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!dad_ready(work))
    {
        return;
    }
    embed_u32 last = DAD_CTX(work)->tick_ms;
    embed_u32 high = DAD_CTX(work)->tick_hi;
    const IdemIpMs now = idemip_ms_extend(&last, &high, io->tick_args.now_ms);
    for (embed_u8 i = 0u; i < DAD_ENTRIES; i++)
    {
        const DadEntry *const e = DAD_AT(work, i);
        if (e->state != IDEMIP_DAD_STATE_FREE && !dad_settled(e))
        {
            io->until_ms =
                ms.nearer(io->until_ms, now,
                          EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &e->deadline));
        }
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
