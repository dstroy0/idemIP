// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file arp_table.c
 * @brief The rows of the RFC 826 translation table, and the holds waiting on them.
 *
 * The row and hold types are this file's. Every entry is a function of the one pointer it is handed:
 * the operand block, the context and both tables are regions of that borrow, at compile-time
 * offsets, and no entry reads or writes a byte outside it.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/arp/arp_defines.h"
#include "src/arp/arp_table.h"

#if IDEMIP_ENABLE_IPV4

#include "src/ethernet/ethernet_defines.h"

EMBED_BEGIN_DECLS

// The mark clear leaves in the context. A borrow that was never cleared reads zero here and every
// entry refuses it, because a zeroed borrow reads each list link as row zero and not as
// IDEMIP_ARP_INDEX_NONE.
#define ARP_READY 0x41525054u

// One row: the RFC 826 triplet <ar$pro, ar$spa, ar$sha>, the interface it was seen on, the head of
// the holds waiting on it, and the two millisecond stamps RFC 1122 sec 2.3.2.1 ages and rate limits
// by. Padded to 1 << IDEMIP_ARP_ENTRY_SHIFT so row i sits at (i << IDEMIP_ARP_ENTRY_SHIFT).
typedef struct
{
    embed_u32 spa;
    embed_u32 used_ms;
    embed_u32 req_ms;
    embed_u16 pro;
    embed_u8 sha[IDEMIP_ARP_HLN_ETHERNET];
    embed_u8 state;
    embed_u8 netif;
    embed_u8 pending;
    embed_u8 tries;
    embed_u8 reserved[8];
} ArpEntry;

// One hold: the pinned receive descriptor, its frame length, the address it waits on, the row it
// waits on, its deadline, and the next hold on that row. Padded to
// 1 << IDEMIP_ARP_PENDING_ENTRY_SHIFT.
typedef struct
{
    embed_u32 deadline_ms;
    embed_u32 spa;
    embed_u16 desc;
    embed_u16 len;
    embed_u8 entry;
    embed_u8 next;
    embed_u8 state;
    embed_u8 reserved[1];
} ArpPending;

// The context: the mark, the millisecond of the last sweep, and how many descriptors are held.
typedef struct
{
    embed_u32 ready;
    embed_u32 tick_ms;
    embed_u8 held;
    embed_u8 reserved[3];
} ArpCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_ARP_OFF_CTX, EMBED_SIZEOF(ArpCtx), IDEMIP_ARP_OFF_TAB, "arp_table's context");

// What a hold is doing. A hold off every row list still pins a descriptor, so it stays taken until
// tick hands the descriptor back.
EMBED_ENUM_BYTE(ArpHoldState,
                ARP_HOLD_FREE = 0, ///< no descriptor in this hold
                ARP_HOLD_WAIT,     ///< linked on row ArpPending::entry, waiting for its triplet
                ARP_HOLD_RECLAIM,  ///< off every row, its descriptor waiting to be handed back
);

// Row i is at (i << SHIFT), so the width has to be exactly the shift.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(ArpEntry) == (1u << IDEMIP_ARP_ENTRY_SHIFT),
                    "an ArpEntry must be exactly 1 << IDEMIP_ARP_ENTRY_SHIFT wide - pad it, or raise the shift");
EMBED_STATIC_ASSERT(
    EMBED_SIZEOF(ArpPending) == (1u << IDEMIP_ARP_PENDING_ENTRY_SHIFT),
    "an ArpPending must be exactly 1 << IDEMIP_ARP_PENDING_ENTRY_SHIFT wide - pad it, or raise the shift");

// The head region carries the operand block and the context, both outside either table.
EMBED_STATIC_ASSERT(IDEMIP_ARP_OFF_CTX + EMBED_SIZEOF(ArpCtx) <= IDEMIP_ARP_CTX_BYTES,
                    "IDEMIP_ARP_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");

// The caller's borrow, split: the head region, then the rows, then the holds. arp_table.h publishes
// the offsets; the assert proves the span covers them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_ARP_OFF_PENDING + (IDEMIP_ARP_PENDING << IDEMIP_ARP_PENDING_ENTRY_SHIFT) <=
                        IDEMIP_ARP_BORROW,
                    "IDEMIP_ARP_BORROW is short of the head region and both tables - raise it in idemip_config.h");

// clear zeroes both tables, so the empty row and the empty hold are the zero state.
EMBED_STATIC_ASSERT(IDEMIP_ARP_STATE_FREE == 0, "IDEMIP_ARP_STATE_FREE must be zero: clear zeroes the tables");
EMBED_STATIC_ASSERT(ARP_HOLD_FREE == 0, "ARP_HOLD_FREE must be zero: clear zeroes the tables");

// A hold count is the one octet of ArpCtx::held.
EMBED_STATIC_ASSERT(IDEMIP_ARP_PENDING <= 0xFFu, "IDEMIP_ARP_PENDING exceeds the one-octet ArpCtx::held");

// Every deadline is milliseconds (PLAN sec 5.2), and each span is compared as (now - stamp), so a
// span has to stay under half the range of the 32-bit stamp for the compare to survive a wrap.
#define ARP_MAXAGE_MS (IDEMIP_ARP_MAXAGE_S * 1000u)
#define ARP_MAXPENDING_MS (IDEMIP_ARP_MAXPENDING_S * 1000u)

// RFC 1122 sec 2.3.2.1: "A mechanism to prevent ARP flooding (repeatedly sending an ARP Request for
// the same IP address, at a high rate) MUST be included. The recommended maximum rate is 1 per
// second per destination."
#define ARP_REQUEST_MIN_MS 1000u

EMBED_STATIC_ASSERT(ARP_MAXAGE_MS < 0x80000000u,
                    "IDEMIP_ARP_MAXAGE_S past half the millisecond range breaks the wrap compare");
EMBED_STATIC_ASSERT(ARP_MAXPENDING_MS < 0x80000000u,
                    "IDEMIP_ARP_MAXPENDING_S past half the millisecond range breaks the wrap compare");

// The regions, at their offsets in the caller's borrow.
#define ARP_IO(w) IDEMIP_ARP_IO(w)
#define ARP_CTX(w) ((ArpCtx *)(void *)((w) + IDEMIP_ARP_OFF_CTX))
#define ARP_AT(w, i) ((ArpEntry *)(void *)((w) + IDEMIP_ARP_OFF_TAB + ((embed_word)(i) << IDEMIP_ARP_ENTRY_SHIFT)))
#define ARP_PENDING_AT(w, i)                                                                                           \
    ((ArpPending *)(void *)((w) + IDEMIP_ARP_OFF_PENDING + ((embed_word)(i) << IDEMIP_ARP_PENDING_ENTRY_SHIFT)))

#define ARP_NONE ((embed_u8)IDEMIP_ARP_INDEX_NONE)

// A borrow clear has not run on holds no list terminator, so every entry but clear refuses it.
static embed_bool arp_ready(embed_u8 *work)
{
    return (embed_bool)(ARP_CTX(work)->ready == ARP_READY);
}

// True when @p now_ms is at or past @p deadline_ms. The difference is read in the low half of the
// 32-bit range, so a clock that wrapped past the deadline still reads as due.
static embed_bool arp_due(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return (embed_bool)((now_ms - deadline_ms) < 0x80000000u);
}

// --- the statics -----------------------------------------------------------

// The row holding the RFC 826 key <ar$pro, ar$spa>, or ARP_NONE. RFC 826 "Packet Reception" keys on
// that pair alone, so a row matches whatever interface it was learned on. The walk is bounded by
// IDEMIP_ARP_ENTRIES.
static embed_u8 arp_row_find(embed_u8 *work, embed_u16 pro, embed_u32 spa, embed_u8 netif)
{
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_ENTRIES; i++)
    {
        const ArpEntry *e = ARP_AT(work, i);
        // RFC 3927 sec 3.2: an address can be a different host on each link, so the row is of one interface.
        const embed_bool here =
            (embed_bool)(e->state != (embed_u8)IDEMIP_ARP_STATE_FREE && e->spa == spa && e->netif == netif);
        // Not measured on the protocol: every entry refuses a pair whose protocol is not
        // IDEMIP_ARP_PRO_IPV4 before it reaches this walk, so every row in use is on that one and so
        // is every lookup. It is written because RFC 826 has its algorithm over the pair rather than
        // over the address alone, and a table that matched on the address would answer for the wrong
        // protocol the moment a second one was carried.
        if (here && e->pro == pro) // GCOVR_EXCL_BR_LINE
        {
            return i;
        }
    }
    return ARP_NONE;
}

// Every hold waiting on row @p i stops waiting and becomes reclaimable, so tick hands its pinned
// descriptor back; then the row is the zero state with a terminated list. The walk is bounded by
// IDEMIP_ARP_PENDING.
static void arp_row_free(embed_u8 *work, embed_u8 i)
{
    ArpEntry *e = ARP_AT(work, i);
    embed_u8 h = e->pending;
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_ARP_PENDING && h != ARP_NONE; n++)
    {
        ArpPending *p = ARP_PENDING_AT(work, h);
        embed_u8 next = p->next;
        p->entry = ARP_NONE;
        p->next = ARP_NONE;
        p->state = (embed_u8)ARP_HOLD_RECLAIM;
        h = next;
    }
    mmgr_buf_zero(e, EMBED_SIZEOF(*e));
    e->pending = ARP_NONE;
}

// A row for a triplet that is not in the table yet: a free one, else the row whose triplet has gone
// longest without being seen. A row carrying holds is never taken, because its pinned descriptors are
// handed back through tick and not through a row that vanished. ARP_NONE when every row carries holds.
//
// RFC 826 "Related issue": "if no packets are received from a host for a suitable length of time, the
// address resolution entry is forgotten."
static embed_u8 arp_row_take(embed_u8 *work, embed_u32 now_ms)
{
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_ENTRIES; i++)
    {
        if (ARP_AT(work, i)->state == (embed_u8)IDEMIP_ARP_STATE_FREE)
        {
            return i;
        }
    }
    embed_u8 victim = ARP_NONE;
    embed_u32 oldest = 0u;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_ENTRIES; i++)
    {
        const ArpEntry *e = ARP_AT(work, i);
        embed_u32 age = (now_ms - e->used_ms);
        if (e->pending == ARP_NONE && age >= oldest)
        {
            oldest = age;
            victim = i;
        }
    }
    // Not measured on the empty arm: a row is passed over here only while it is holding a packet,
    // and IDEMIP_ARP_PENDING holds cannot occupy more than that many of the IDEMIP_ARP_ENTRIES rows -
    // the table is the larger of the two, so a row is always free to take. It is written because the
    // walk reports ARP_NONE for a table with nothing to give and the caller must not free that.
    if (victim != ARP_NONE) // GCOVR_EXCL_BR_LINE
    {
        arp_row_free(work, victim);
    }
    return victim;
}

// The row, keyed and stamped, with no hardware address and no holds.
static void arp_row_open(embed_u8 *work, embed_u8 i, embed_u16 pro, embed_u32 spa, embed_u32 now_ms)
{
    ArpEntry *e = ARP_AT(work, i);
    mmgr_buf_zero(e, EMBED_SIZEOF(*e));
    e->pro = pro;
    e->spa = spa;
    e->used_ms = now_ms;
    e->pending = ARP_NONE;
}

// A row that waits for the REPLY about @p ip, with the interface that its REQUESTs go out on. ARP_NONE where the table
// has no row to give.
static embed_u8 arp_row_wait(embed_u8 *work, embed_u32 ip, embed_u8 netif, embed_u32 now_ms)
{
    const embed_u8 row = arp_row_take(work, now_ms);
    // Not measured, for the reason written at arp_row_take.
    if (row != ARP_NONE) // GCOVR_EXCL_BR_LINE
    {
        arp_row_open(work, row, (embed_u16)IDEMIP_ARP_PRO_IPV4, ip, now_ms);
        ARP_AT(work, row)->state = (embed_u8)IDEMIP_ARP_STATE_PENDING;
        ARP_AT(work, row)->netif = netif;
    }
    return row;
}

// RFC 826 "Packet Reception": "If the pair <protocol type, sender protocol address> is already in my
// translation table, update the sender hardware address field of the entry with the new information
// in the packet and set Merge_flag to true", then "If Merge_flag is false, add the triplet".
//
// @p add_absent is that second step's condition, "?Am I the target protocol address?". False leaves a
// pair that is not in the table out of it, which is what keeps a REQUEST for a third party from
// creating a row. Reports the row, or ARP_NONE when nothing was merged and nothing was added.
static embed_u8 arp_learn(embed_u8 *work, embed_u16 pro, embed_u32 spa, const embed_u8 *sha, embed_u8 netif,
                          embed_u32 now_ms, embed_bool add_absent, embed_bool *merged)
{
    // RFC 1812 sec 3.3.2: "A router MUST not believe any ARP reply that claims that the Link Layer
    // address of another host or router is a broadcast or multicast address." Bit 0 of the first
    // octet is the group bit, which the broadcast address and every multicast group address carry.
    if ((sha[0] & 0x01u) != 0u)
    {
        *merged = EMBED_FALSE;
        return ARP_NONE;
    }
    embed_u8 i = arp_row_find(work, pro, spa, netif);
    *merged = (embed_bool)(i != ARP_NONE);
    if (i == ARP_NONE)
    {
        if (!add_absent)
        {
            return ARP_NONE;
        }
        i = arp_row_take(work, now_ms);
        // Not measured, for the reason written at arp_row_take.
        if (i == ARP_NONE) // GCOVR_EXCL_BR_LINE
        {
            return ARP_NONE; // GCOVR_EXCL_LINE
        }
        arp_row_open(work, i, pro, spa, now_ms);
    }
    ArpEntry *e = ARP_AT(work, i);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = e->sha, .at = sha, .size = IDEMIP_ARP_HLN_ETHERNET);
    e->state = (embed_u8)IDEMIP_ARP_STATE_STABLE;
    e->netif = netif;
    e->used_ms = now_ms; // RFC 1122 sec 2.3.2.1: the timeout restarts when the entry is refreshed
    e->req_ms = 0u;
    e->tries = 0u;
    return i;
}

// The first hold in the zero state, or ARP_NONE. Nothing is claimed here, so a caller that cannot go
// on leaves the table as it found it.
static embed_u8 arp_hold_free(embed_u8 *work)
{
    for (embed_u8 h = 0u; h < (embed_u8)IDEMIP_ARP_PENDING; h++)
    {
        if (ARP_PENDING_AT(work, h)->state == (embed_u8)ARP_HOLD_FREE)
        {
            return h;
        }
    }
    return ARP_NONE;
}

// Hold @p h at the tail of row @p i's list, so holds come off in the order they went on. The walk is
// bounded by IDEMIP_ARP_PENDING.
static void arp_hold_link(embed_u8 *work, embed_u8 i, embed_u8 h)
{
    ArpEntry *e = ARP_AT(work, i);
    ARP_PENDING_AT(work, h)->next = ARP_NONE;
    if (e->pending == ARP_NONE)
    {
        e->pending = h;
        return;
    }
    embed_u8 cur = e->pending;
    // Not measured where the count runs out: a list holds packets drawn from a table of
    // IDEMIP_ARP_PENDING, each on one row's list at a time, so a walk of that many steps has been
    // over every hold there is and the link it followed ended first. The count is written because the
    // walk is over next fields a caller's borrow holds, and one that cannot end is one that hangs.
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_ARP_PENDING; n++) // GCOVR_EXCL_BR_LINE
    {
        ArpPending *p = ARP_PENDING_AT(work, cur);
        if (p->next == ARP_NONE)
        {
            p->next = h;
            return;
        }
        cur = p->next;
    }
}

// Hold @p h off row @p i's list, the list left terminated either way. The walk is bounded by
// IDEMIP_ARP_PENDING.
static void arp_hold_unlink(embed_u8 *work, embed_u8 i, embed_u8 h)
{
    ArpEntry *e = ARP_AT(work, i);
    embed_u8 cur = e->pending;
    embed_u8 prev = ARP_NONE;
    // Not measured where the count runs out, for the reason written at arp_hold_link.
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_ARP_PENDING && // GCOVR_EXCL_BR_LINE
                          cur != ARP_NONE;
         n++)
    {
        ArpPending *p = ARP_PENDING_AT(work, cur);
        if (cur == h)
        {
            if (prev == ARP_NONE)
            {
                e->pending = p->next;
            }
            else
            {
                ARP_PENDING_AT(work, prev)->next = p->next;
            }
            p->next = ARP_NONE;
            return;
        }
        prev = cur;
        cur = p->next;
    }
}

// Rows past their bound go free, their holds becoming reclaimable. A row RFC 1122 sec 2.3.2.1
// mechanism (1) timed out is one that has gone IDEMIP_ARP_MAXAGE_S without its triplet being seen;
// IDEMIP_ARP_STATE_PENDING carries the shorter IDEMIP_ARP_MAXPENDING_S, past which the REQUESTs
// stop.
//
// RFC 1122 sec 2.3.2.1: "An implementation of the Address Resolution Protocol (ARP) [LINK:2] MUST provide a mechanism
// to flush out-of-date cache entries."
static void arp_age_rows(embed_u8 *work, embed_u32 now_ms)
{
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_ENTRIES; i++)
    {
        const ArpEntry *e = ARP_AT(work, i);
        if (e->state == (embed_u8)IDEMIP_ARP_STATE_FREE)
        {
            continue;
        }
        embed_u32 age = (now_ms - e->used_ms);
        embed_u32 bound = (e->state == (embed_u8)IDEMIP_ARP_STATE_PENDING) ? ARP_MAXPENDING_MS : ARP_MAXAGE_MS;
        if (age >= bound)
        {
            arp_row_free(work, i);
        }
    }
}

// Holds past their deadline stop waiting and become reclaimable, their descriptors still pinned.
static void arp_expire_holds(embed_u8 *work, embed_u32 now_ms)
{
    for (embed_u8 h = 0u; h < (embed_u8)IDEMIP_ARP_PENDING; h++)
    {
        ArpPending *p = ARP_PENDING_AT(work, h);
        if (p->state != (embed_u8)ARP_HOLD_WAIT || !arp_due(now_ms, p->deadline_ms))
        {
            continue;
        }
        // Not measured on the empty arm: a hold is put on a row's list as it is allocated and the row
        // is cleared from it as it leaves ARP_HOLD_WAIT, which the test above has already read. It is
        // written because the row index is what the unlink is given, and unlinking from ARP_NONE
        // would walk a row that is not there.
        if (p->entry != ARP_NONE) // GCOVR_EXCL_BR_LINE
        {
            arp_hold_unlink(work, p->entry, h);
        }
        p->entry = ARP_NONE;
        p->state = (embed_u8)ARP_HOLD_RECLAIM;
    }
}

// One reclaimable hold's descriptor, into the operand block, and the hold goes free. len is the
// octets of a frame, never zero, so it is what tells a handed-back descriptor from a REQUEST report.
static embed_bool arp_report_reclaim(embed_u8 *work)
{
    ArpTableIo *io = ARP_IO(work);
    for (embed_u8 h = 0u; h < (embed_u8)IDEMIP_ARP_PENDING; h++)
    {
        ArpPending *p = ARP_PENDING_AT(work, h);
        if (p->state != (embed_u8)ARP_HOLD_RECLAIM)
        {
            continue;
        }
        io->desc = p->desc;
        io->len = p->len;
        io->ip = p->spa;
        mmgr_buf_zero(p, EMBED_SIZEOF(*p));
        // Not measured on the empty arm: the count rises with the hold that is being given back
        // here, so it cannot be at zero while one is in hand. It is written because the count is what
        // idemip_arp_queue reads to refuse a packet, and a count that wrapped would refuse every one.
        if (ARP_CTX(work)->held != 0u) // GCOVR_EXCL_BR_LINE
        {
            ARP_CTX(work)->held--;
        }
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// The address of one row a REQUEST is due for, into the operand block. RFC 1122 sec 2.3.2.1 holds the
// rate to one per second per destination, so a row that has had one inside ARP_REQUEST_MIN_MS is
// passed over; a row that has had none is due at once.
static embed_bool arp_report_request(embed_u8 *work, embed_u32 now_ms)
{
    ArpTableIo *io = ARP_IO(work);
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_ENTRIES; i++)
    {
        ArpEntry *e = ARP_AT(work, i);
        if (e->state != (embed_u8)IDEMIP_ARP_STATE_PENDING)
        {
            continue;
        }
        if (e->tries != 0u && (now_ms - e->req_ms) < ARP_REQUEST_MIN_MS)
        {
            continue;
        }
        e->req_ms = now_ms;
        // Not measured on the ceiling: RFC 1122 sec 2.3.2.1's flood limit puts ARP_REQUEST_MIN_MS
        // between two REQUESTs for one row, and a row waiting for an answer is freed after
        // IDEMIP_ARP_MAXPENDING_S, so the count cannot reach the top of its octet before the row is
        // gone. It is written because the count is one octet and a wrapped count would read as a row
        // that has just started asking.
        if (e->tries != 0xFFu) // GCOVR_EXCL_BR_LINE
        {
            e->tries++;
        }
        io->ip = e->spa;
        io->index = i;
        io->state = IDEMIP_ARP_STATE_PENDING;
        io->netif = e->netif;
        return EMBED_TRUE;
    }
    return EMBED_FALSE;
}

// --- the entries -----------------------------------------------------------

// The context and both tables, zeroed, then the mark. The operand block is the caller's and is left
// as it stands.
void idemip_arp_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_ARP_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_ARP_BORROW - IDEMIP_ARP_OFF_CTX);
    ARP_CTX(work)->ready = ARP_READY;
    ARP_IO(work)->status = IDEMIP_OK;
}

// RFC 826 "Packet Reception", the merge and the add over one triplet the caller already trusts. A
// full table whose every row carries pinned holds is BUSY, because a hold's deadline frees one; a
// triplet this end cannot key is ERR, because no retry changes the operands.
void idemip_arp_add(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->index = ARP_NONE;
    io->merged = EMBED_FALSE;
    if (!arp_ready(work))
    {
        return;
    }
    // RFC 826 "?Do I speak the protocol in ar$pro?": this end speaks IPv4, and a row keyed on
    // {0,0} names no host (RFC 1122 sec 3.2.1.3 (a)). arp_learn refuses a group ar$sha (RFC 1812
    // sec 3.3.2), and no retry changes the address, so that refusal is ERR here and not BUSY.
    if (io->add_args.sha == EMBED_NULL || io->add_args.pro != (embed_u16)IDEMIP_ARP_PRO_IPV4 ||
        io->add_args.spa == 0u || (io->add_args.sha[0] & 0x01u) != 0u)
    {
        return;
    }
    embed_bool merged = EMBED_FALSE;
    embed_u8 i = arp_learn(work, io->add_args.pro, io->add_args.spa, io->add_args.sha, io->add_args.netif, io->now_ms,
                           EMBED_TRUE, &merged);
    // Not measured: the test above refuses a group ar$sha, and arp_row_take finds a row for the rest,
    // for the reason written there. The arm stays because arp_learn reports ARP_NONE, and a full
    // table of held rows is a state that a retry can leave.
    if (i == ARP_NONE) // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_BUSY; // GCOVR_EXCL_LINE
        return;                   // GCOVR_EXCL_LINE
    }
    io->index = i;
    io->state = IDEMIP_ARP_STATE_STABLE;
    io->netif = ARP_AT(work, i)->netif;
    io->merged = merged;
    io->status = IDEMIP_OK;
}

// RFC 826 "Packet Generation": "The Address Resolution module tries to find this pair in a table. If
// it finds the pair, it gives the corresponding 48.bit Ethernet address back to the caller."
//
// A row still waiting for ar$sha is BUSY: the REPLY that completes it can land on a later tick. A
// pair with no row at all is ERR, because calling find again cannot put one there - the caller has to
// queue the frame, which opens the row and starts the REQUESTs. The timeout is not restarted here:
// RFC 1122 sec 2.3.2.1 mechanism (1) times an entry out "even if they are in use", and restarts only
// on observing the peer's own ARP.
void idemip_arp_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->mac = EMBED_NULL;
    io->index = ARP_NONE;
    io->state = IDEMIP_ARP_STATE_FREE;
    io->netif = 0;
    if (!arp_ready(work))
    {
        return;
    }
    if (io->find_args.pro != (embed_u16)IDEMIP_ARP_PRO_IPV4 || io->find_args.spa == 0u)
    {
        return;
    }
    embed_u8 i = arp_row_find(work, io->find_args.pro, io->find_args.spa, io->find_args.netif);
    if (i == ARP_NONE)
    {
        return;
    }
    const ArpEntry *e = ARP_AT(work, i);
    io->index = i;
    io->state = (IdemIpArpState)e->state;
    io->netif = e->netif;
    if (e->state == (embed_u8)IDEMIP_ARP_STATE_PENDING)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    io->mac = e->sha;
    io->status = IDEMIP_OK;
}

// One row by its place. The report does not touch the two stamps, so a reader does not keep a row that no traffic uses.
void idemip_arp_get(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *const io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->mac = EMBED_NULL;
    if (!arp_ready(work) || io->get_args.index >= (embed_u8)IDEMIP_ARP_ENTRIES)
    {
        return;
    }
    const ArpEntry *const row = ARP_AT(work, io->get_args.index);
    if (row->state == (embed_u8)IDEMIP_ARP_STATE_FREE)
    {
        return;
    }
    io->ip = row->spa;
    io->index = io->get_args.index;
    io->state = (IdemIpArpState)row->state;
    io->netif = row->netif;
    io->mac = (row->state == (embed_u8)IDEMIP_ARP_STATE_STABLE) ? row->sha : EMBED_NULL;
    io->status = IDEMIP_OK;
}

// RFC 1122 sec 2.3.2.1 mechanisms (3) and (4), the link-layer and higher-layer flush. The row goes,
// and whatever it held becomes reclaimable so tick hands each pinned descriptor back. A pair with no
// row is ERR: there is nothing to flush and no retry puts one there.
void idemip_arp_remove(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->index = ARP_NONE;
    if (!arp_ready(work))
    {
        return;
    }
    if (io->remove_args.pro != (embed_u16)IDEMIP_ARP_PRO_IPV4 || io->remove_args.spa == 0u)
    {
        return;
    }
    embed_u8 i = arp_row_find(work, io->remove_args.pro, io->remove_args.spa, io->remove_args.netif);
    if (i == ARP_NONE)
    {
        return;
    }
    io->index = i;
    io->state = IDEMIP_ARP_STATE_FREE;
    arp_row_free(work, i);
    io->status = IDEMIP_OK;
}

// RFC 826 "Packet Reception", in the order it states: the merge, then "?Am I the target protocol
// address?", then "(NOW look at the opcode!!)".
//
// The merge runs whoever the packet was for, and the add runs only for a packet whose ar$tpa is this
// end's, so a REQUEST between two other stations updates a row this end already has and creates
// none. A packet that is not the <Ethernet, IPv4> pairing is ERR: RFC 826 ends processing on a
// negative conditional, and the same octets stay the same pairing on a retry.
//
// A triplet that found no row reads as index IDEMIP_ARP_INDEX_NONE with merged false, and the call is
// still OK: the REPLY the packet may owe does not depend on the table, so reporting BUSY here would
// have the caller run the same packet again and answer it twice.
//
// RFC 919 sec 7.1 has the temptation to give "the mapping between an IP broadcast address and the hardware broadcast
// address", and: "This temptation must be resisted." The target is an address of this end, and a broadcast address is
// none.
void idemip_arp_input(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->merged = EMBED_FALSE;
    io->reply_owed = EMBED_FALSE;
    io->conflict = EMBED_FALSE;
    io->index = ARP_NONE;
    if (!arp_ready(work))
    {
        return;
    }
    const embed_u8 *packet = io->input_args.packet;
    if (packet == EMBED_NULL)
    {
        return;
    }
    // "?Do I have the hardware type in ar$hrd?", "?Do I speak the protocol in ar$pro?", and both
    // length checks the same paragraph offers.
    if (!idemip_arp_is_ethernet_ipv4(packet))
    {
        return;
    }
    // RFC 826: "?Am I the target protocol address?" RFC 1122 sec 3.2.1.3 (a) makes {0,0} no host's address,
    // so an end without one is the target of nothing.
    embed_u32 local_pa = io->input_args.local_pa;
    embed_bool target = (embed_bool)(local_pa != 0u && idemip_arp_is_target(packet, local_pa));
    embed_u32 spa = idemip_arp_spa(packet);
    // RFC 5227 sec 2.4: a packet whose sender IP address is this end's own is a conflicting ARP
    // packet. Keying a row on it would point this end's own address at another station's hardware
    // address, so it is reported to the caller for sec 2.4's (a), (b) or (c) and learned from never.
    io->conflict = (embed_bool)(local_pa != 0u && spa == local_pa);
    if (spa != 0u && !io->conflict)
    {
        embed_bool merged = EMBED_FALSE;
        embed_u8 i = arp_learn(work, idemip_arp_pro(packet), spa, idemip_arp_sha(packet), io->input_args.netif,
                               io->now_ms, target, &merged);
        io->merged = merged;
        io->index = i;
        if (i != ARP_NONE)
        {
            io->state = IDEMIP_ARP_STATE_STABLE;
            io->netif = io->input_args.netif;
        }
    }
    // An all-zero ar$spa is an RFC 5227 sec 2.1.1 ARP Probe, "set to all zeroes; this is to avoid
    // polluting ARP caches in other hosts", so no row is keyed on it. RFC 5227 sec 2.5 still owes it
    // a REPLY: the obligation "applies equally for both standard ARP Requests with non-zero sender
    // IP addresses and Probe Requests with all-zero sender IP addresses."
    // sec 2.5 carves the conflicting packet out of that obligation: the REPLY is owed "whenever a
    // host receives an ARP Request, that's not a conflicting ARP packet as described above in
    // Section 2.4".
    io->reply_owed = (embed_bool)(target && !io->conflict && idemip_arp_is_request(packet));
    io->status = IDEMIP_OK;
}

// RFC 826 "Packet Generation" throws a frame away when the pair is missing from the table, "on the
// assumption the packet will be retransmitted by a higher network layer". RFC 1122 sec 2.3.2.2 holds
// it instead: "The link layer SHOULD save (rather than discard) at least one (the latest) packet of
// each set of packets destined to the same unresolved IP address, and transmit the saved packet when
// the address has been resolved."
//
// What is held is the descriptor the caller pinned, so the octets stay in the engine's buffer. Every
// hold taken is BUSY, because a deadline or a REPLY frees one. A resolved address is ERR: the frame
// needs no hold and the caller transmits it, and holding it would pin a descriptor for nothing.
void idemip_arp_queue(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->index = ARP_NONE;
    if (!arp_ready(work))
    {
        return;
    }
    if (io->queue_args.ip == 0u || io->queue_args.len == 0u || io->queue_args.len > (embed_u16)IDEMIP_ETH_FRAME_MAX)
    {
        return;
    }
    embed_u8 i = arp_row_find(work, (embed_u16)IDEMIP_ARP_PRO_IPV4, io->queue_args.ip, io->queue_args.netif);
    if (i != ARP_NONE && ARP_AT(work, i)->state == (embed_u8)IDEMIP_ARP_STATE_STABLE)
    {
        io->index = i;
        io->state = IDEMIP_ARP_STATE_STABLE;
        return;
    }
    ArpCtx *ctx = ARP_CTX(work);
    embed_u8 h = arp_hold_free(work);
    // Not measured on the count: the walk above reports ARP_NONE exactly when every hold is taken,
    // which is when the count is at IDEMIP_ARP_PENDING, so the first test answers first. It is
    // written because the count is what the borrow carries and the walk is what the table says, and
    // a packet must not be saved against a count that has already been spent.
    if (h == ARP_NONE || ctx->held >= (embed_u8)IDEMIP_ARP_PENDING) // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    if (i == ARP_NONE)
    {
        i = arp_row_wait(work, io->queue_args.ip, io->queue_args.netif, io->now_ms);
        // Not measured, for the reason written at arp_row_take.
        if (i == ARP_NONE) // GCOVR_EXCL_BR_LINE
        {
            // GCOVR_EXCL_START
            io->status = IDEMIP_BUSY;
            return;
            // GCOVR_EXCL_STOP
        }
    }
    ArpPending *p = ARP_PENDING_AT(work, h);
    p->deadline_ms = io->now_ms + ARP_MAXPENDING_MS;
    p->spa = io->queue_args.ip;
    p->desc = io->queue_args.desc;
    p->len = io->queue_args.len;
    p->entry = i;
    p->state = (embed_u8)ARP_HOLD_WAIT;
    arp_hold_link(work, i, h);
    ctx->held++;
    io->index = i;
    io->state = IDEMIP_ARP_STATE_PENDING;
    io->status = IDEMIP_OK;
}

// RFC 826 "Packet Generation", for a caller that keeps its own frame. The row that waits is the record of the REQUEST,
// so a call for an address that has one opens no other.
void idemip_arp_resolve(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *const io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->mac = EMBED_NULL;
    io->index = ARP_NONE;
    io->state = IDEMIP_ARP_STATE_FREE;
    if (!arp_ready(work) || io->resolve_args.ip == 0u)
    {
        return;
    }
    embed_u8 row = arp_row_find(work, (embed_u16)IDEMIP_ARP_PRO_IPV4, io->resolve_args.ip, io->resolve_args.netif);
    if (row == ARP_NONE)
    {
        row = arp_row_wait(work, io->resolve_args.ip, io->resolve_args.netif, io->now_ms);
    }
    io->status = IDEMIP_BUSY;
    // Not measured, for the reason written at arp_row_take.
    if (row == ARP_NONE) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    const ArpEntry *const entry = ARP_AT(work, row);
    io->index = row;
    io->state = (IdemIpArpState)entry->state;
    io->netif = entry->netif;
    if (entry->state == (embed_u8)IDEMIP_ARP_STATE_STABLE)
    {
        io->mac = entry->sha;
        io->status = IDEMIP_OK;
    }
}

// RFC 1122 sec 2.3.2.2, "transmit the saved packet when the address has been resolved": one hold
// whose row now carries ar$sha, oldest first. Its descriptor and the hardware address to send it to
// go in the operand block, and the hold goes free. Nothing resolved is BUSY, because a REPLY can land
// on a later tick.
void idemip_arp_dequeue(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->desc = 0;
    io->len = 0;
    io->index = ARP_NONE;
    if (!arp_ready(work))
    {
        return;
    }
    io->status = IDEMIP_BUSY;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_ENTRIES; i++)
    {
        const ArpEntry *e = ARP_AT(work, i);
        if (e->state != (embed_u8)IDEMIP_ARP_STATE_STABLE || e->pending == ARP_NONE)
        {
            continue;
        }
        embed_u8 h = e->pending;
        ArpPending *p = ARP_PENDING_AT(work, h);
        arp_hold_unlink(work, i, h);
        io->desc = p->desc;
        io->len = p->len;
        io->ip = p->spa;
        io->index = i;
        io->state = IDEMIP_ARP_STATE_STABLE;
        io->netif = e->netif;
        io->mac = e->sha;
        mmgr_buf_zero(p, EMBED_SIZEOF(*p));
        // Not measured on the empty arm: the count rises with the hold that is being given back
        // here, so it cannot be at zero while one is in hand. It is written because the count is what
        // idemip_arp_queue reads to refuse a packet, and a count that wrapped would refuse every one.
        if (ARP_CTX(work)->held != 0u) // GCOVR_EXCL_BR_LINE
        {
            ARP_CTX(work)->held--;
        }
        io->status = IDEMIP_OK;
        return;
    }
}

// The sweep: RFC 1122 sec 2.3.2.1 mechanism (1) ages the rows, holds past their deadline give their
// descriptors up, and one row a REQUEST is due for is reported. One report per call, so a caller
// loops until BUSY.
//
// A report carrying a nonzero len is a pinned descriptor to hand back, in desc and len, with ip the
// address it was waiting on. A report with len zero is an address a REQUEST is due for, in ip, with
// index and netif naming its row. The row sweep runs at most once per IDEMIP_ARP_TMR_INTERVAL_MS;
// the holds and the REQUESTs are looked at on every call.
void idemip_arp_tick(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->ip = 0;
    io->desc = 0;
    io->len = 0;
    io->index = ARP_NONE;
    if (!arp_ready(work))
    {
        return;
    }
    ArpCtx *ctx = ARP_CTX(work);
    embed_u32 now_ms = io->now_ms;
    if (ctx->tick_ms == 0u || (now_ms - ctx->tick_ms) >= IDEMIP_ARP_TMR_INTERVAL_MS)
    {
        ctx->tick_ms = now_ms;
        arp_age_rows(work, now_ms);
    }
    arp_expire_holds(work, now_ms);
    if (arp_report_reclaim(work))
    {
        io->status = IDEMIP_OK;
        return;
    }
    if (arp_report_request(work, now_ms))
    {
        io->status = IDEMIP_OK;
        return;
    }
    io->status = IDEMIP_BUSY;
}

// The next work of the sweep, of the REQUESTs, of the holds and of dequeue. The sweep of the rows runs once in
// IDEMIP_ARP_TMR_INTERVAL_MS, so a row goes at the later of its own end and the next sweep.
void idemip_arp_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    ArpTableIo *const io = ARP_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!arp_ready(work))
    {
        return;
    }
    const embed_u32 now = io->now_ms;
    const embed_u32 swept = ARP_CTX(work)->tick_ms;
    const embed_u32 sweep =
        (swept == 0u) ? 0u : ms.sooner(IDEMIP_TIMEOUT_FOREVER, now, swept + IDEMIP_ARP_TMR_INTERVAL_MS);
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_ENTRIES; i++)
    {
        const ArpEntry *const row = ARP_AT(work, i);
        if (row->state == (embed_u8)IDEMIP_ARP_STATE_FREE)
        {
            continue;
        }
        const embed_bool pending = (embed_bool)(row->state == (embed_u8)IDEMIP_ARP_STATE_PENDING);
        const embed_u32 end =
            ms.sooner(IDEMIP_TIMEOUT_FOREVER, now, row->used_ms + (pending ? ARP_MAXPENDING_MS : ARP_MAXAGE_MS));
        const embed_u32 gone = (end > sweep) ? end : sweep;
        until = (gone < until) ? gone : until;
        if (pending)
        {
            until = ms.sooner(until, now, (row->tries == 0u) ? now : row->req_ms + ARP_REQUEST_MIN_MS);
        }
        else if (row->pending != ARP_NONE)
        {
            until = 0u; // dequeue has a frame
        }
    }
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_ARP_PENDING; i++)
    {
        const ArpPending *const hold = ARP_PENDING_AT(work, i);
        if (hold->state == (embed_u8)ARP_HOLD_WAIT)
        {
            until = ms.sooner(until, now, hold->deadline_ms);
        }
        else if (hold->state == (embed_u8)ARP_HOLD_RECLAIM)
        {
            until = 0u; // tick has a descriptor
        }
    }
    io->until_ms = until;
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
