// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_reass.c
 * @brief The rows of the UDP reassembler of RFC 9868 sec 11.4.
 *
 * A row has the octets of its datagram in their place, and the range of each fragment that it took. The ranges have no
 * octet in common, so the datagram is whole when their lengths add up to its end.
 */

#include "src/idemip_config.h"

#include "src/common.h"
#include "src/ip/ipv4_defines.h"
#include "src/ip/ipv6_defines.h"
#include "src/ms.h"
#include "src/udp/udp.h"
#include "src/udp/udp_defines.h"
#include "src/udp/udp_reass.h"

#if IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS

EMBED_BEGIN_DECLS

// The mark that clear leaves in the context.
#define UDP_REASS_READY 0x55524153u

#define UDP_REASS_ROWS ((embed_u8)IDEMIP_UDP_REASS_DATAGRAMS)

// The octets of an IPv4 address in an operand.
#define UDP_REASS_IP4_BYTES 4u

// What names one original datagram, and what its fragments gave so far.
typedef struct
{
    embed_u8 src[IDEMIP_UDP_REASS_ADDR_BYTES];
    embed_u8 dst[IDEMIP_UDP_REASS_ADDR_BYTES];
    UdpOptions options; ///< the ones of the fragments, and the Identification in frag_id
    embed_u32 tsval_min;
    embed_u32 tsecr_min;
    embed_u32 deadline_ms;
    embed_u16 src_port;
    embed_u16 dst_port;
    embed_u16 end;  ///< the octets of data, once the terminal fragment is here
    embed_u16 held; ///< the octets that are here
    embed_u8 ranges;
    embed_u8 last; ///< the range of the terminal fragment, or IDEMIP_UDP_REASS_NONE
    embed_u8 state;
    embed_u8 ip_version;
    embed_u8 netif;
} UdpReassRow;

// The place of one fragment in the data.
typedef struct
{
    embed_u16 off;
    embed_u16 len;
} UdpReassRange;

typedef struct
{
    embed_u32 ready;
} UdpReassCtx;

IDEMIP_ASSERT_REGION(IDEMIP_UDP_REASS_OFF_CTX, EMBED_SIZEOF(UdpReassCtx), IDEMIP_UDP_REASS_OFF_ROWS,
                     "udp_reass's context");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(UdpReassRow) <= IDEMIP_UDP_REASS_ROW_BYTES,
                    "IDEMIP_UDP_REASS_ROW_BYTES is short of a row - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(UdpReassRange) * IDEMIP_UDP_REASS_FRAGS <= IDEMIP_UDP_REASS_RANGE_BYTES,
                    "IDEMIP_UDP_REASS_RANGE_BYTES is short of one range for each fragment");
EMBED_STATIC_ASSERT(IDEMIP_UDP_REASS_OFF_END <= IDEMIP_UDP_REASS_BORROW,
                    "IDEMIP_UDP_REASS_BORROW is short of the map - raise IDEMIP_UDP_REASS_CTX_BYTES");
// The index of a range is one octet, and IDEMIP_UDP_REASS_NONE names no range.
EMBED_STATIC_ASSERT(IDEMIP_UDP_REASS_FRAGS <= IDEMIP_UDP_REASS_NONE, "the index of a range is one octet");

// The regions, at their offsets in the caller's borrow.
#define UDP_REASS_IO(w) IDEMIP_UDP_REASS_IO(w)
#define UDP_REASS_CTX(w) ((UdpReassCtx *)(void *)((w) + IDEMIP_UDP_REASS_OFF_CTX))
#define UDP_REASS_BASE(w, i) ((w) + IDEMIP_UDP_REASS_OFF_ROWS + ((embed_word)(i) * IDEMIP_UDP_REASS_STRIDE))
#define UDP_REASS_AT(w, i) ((UdpReassRow *)(void *)UDP_REASS_BASE(w, i))
#define UDP_REASS_RANGE_AT(w, i) ((UdpReassRange *)(void *)(UDP_REASS_BASE(w, i) + IDEMIP_UDP_REASS_ROW_BYTES))
#define UDP_REASS_DATA_AT(w, i) (UDP_REASS_BASE(w, i) + IDEMIP_UDP_REASS_ROW_BYTES + IDEMIP_UDP_REASS_RANGE_BYTES)

// The start of each call: no result, and the status at ERR. False when the borrow had no clear.
static embed_bool udp_reass_begin(embed_u8 *work)
{
    UdpReassIo *const io = UDP_REASS_IO(work);
    io->udp = EMBED_NULL;
    mmgr_buf_zero(&io->options, EMBED_SIZEOF(io->options));
    io->tsval_min = 0u;
    io->tsecr_min = 0u;
    io->len = 0u;
    io->status = IDEMIP_ERR;
    io->state = IDEMIP_UDP_REASS_FREE;
    io->index = (embed_u8)IDEMIP_UDP_REASS_NONE;
    io->expired = 0u;
    return (embed_bool)(UDP_REASS_CTX(work)->ready == UDP_REASS_READY);
}

// RFC 9868 sec 11.4: the Identification "when used in combination with the IP source address, UDP source port, IP
// destination address, and UDP destination port, uniquely identifies the original UDP datagram".
static embed_bool udp_reass_same(const UdpReassRow *row, const UdpReassHoldArgs *args, embed_word addr_len)
{
    return (embed_bool)(row->options.frag_id == args->options->frag_id && row->ip_version == args->ip_version &&
                        row->netif == args->netif && row->src_port == idemip_udp_src_port(args->udp) &&
                        row->dst_port == idemip_udp_dst_port(args->udp) &&
                        idemip_bytes_eq(row->src, args->src, addr_len) &&
                        idemip_bytes_eq(row->dst, args->dst, addr_len));
}

// The row of the datagram that a fragment is of. A free row starts it, and there is none when each has another
// datagram.
//
// RFC 9868 sec 11.4: "UDP reassembly space SHOULD be limited to reduce the impact of DoS attacks on resource use."
static embed_u8 udp_reass_row(embed_u8 *work, const UdpReassHoldArgs *args)
{
    const embed_word addr_len =
        (args->ip_version == IDEMIP_IP4_VERSION) ? UDP_REASS_IP4_BYTES : IDEMIP_UDP_REASS_ADDR_BYTES;
    embed_u8 empty = (embed_u8)IDEMIP_UDP_REASS_NONE;
    for (embed_u8 at = 0u; at < UDP_REASS_ROWS; at++)
    {
        const UdpReassRow *const row = UDP_REASS_AT(work, at);
        if (row->state == (embed_u8)IDEMIP_UDP_REASS_FREE)
        {
            empty = at;
        }
        else if (udp_reass_same(row, args, addr_len))
        {
            return at;
        }
    }
    if (empty != (embed_u8)IDEMIP_UDP_REASS_NONE)
    {
        UdpReassRow *const row = UDP_REASS_AT(work, empty);
        mmgr_buf_zero(row, EMBED_SIZEOF(*row));
        row->options.frag_id = args->options->frag_id;
        row->deadline_ms = args->now_ms + IDEMIP_UDP_REASS_MAXAGE_MS;
        row->src_port = idemip_udp_src_port(args->udp);
        row->dst_port = idemip_udp_dst_port(args->udp);
        row->last = (embed_u8)IDEMIP_UDP_REASS_NONE;
        row->state = (embed_u8)IDEMIP_UDP_REASS_HOLDING;
        row->ip_version = args->ip_version;
        row->netif = args->netif;
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->src, .src = args->src, .bytes = addr_len);
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = row->dst, .src = args->dst, .bytes = addr_len);
    }
    return empty;
}

// What a fragment is to the ones that its row has.
EMBED_ENUM_BYTE(UdpReassFit,
                UDP_REASS_NEW = 0,   ///< octets that are not here
                UDP_REASS_DUPLICATE, ///< a fragment that is here
                UDP_REASS_CONFLICT); ///< no datagram has the two of them

// RFC 9868 sec 11.4: "UDP fragments MUST NOT overlap", and an exact duplicate can be dropped. A copy with other octets,
// another RDOS or another format is not exact.
//
// RFC 9868 sec 11.4: "reassembly of that UDP packet MUST be abandoned and all the fragments that have been received for
// that UDP packet MUST be discarded, and no ICMP error messages are to be sent in this case"
static UdpReassFit udp_reass_fit(embed_u8 *work, embed_u8 index, const UdpReassHoldArgs *args)
{
    const UdpReassRow *const row = UDP_REASS_AT(work, index);
    const UdpReassRange *const ranges = UDP_REASS_RANGE_AT(work, index);
    const UdpOptions *const frag = args->options;
    const embed_u32 off = frag->frag_offset;
    const embed_u32 end = off + frag->frag_len;
    const embed_bool ended = (embed_bool)(row->last != (embed_u8)IDEMIP_UDP_REASS_NONE);
    if (IDEMIP_UDP_HDR_LEN + end > IDEMIP_UDP_REASS_BYTES || (ended && end > row->end))
    {
        return UDP_REASS_CONFLICT;
    }
    if (frag->frag_last && (frag->rdos < IDEMIP_UDP_HDR_LEN || frag->rdos > IDEMIP_UDP_HDR_LEN + end ||
                            (ended && (end != row->end || frag->rdos != row->options.rdos))))
    {
        return UDP_REASS_CONFLICT;
    }
    for (embed_u8 at = 0u; at < row->ranges; at++)
    {
        const UdpReassRange *const range = &ranges[at];
        const embed_u32 here = range->off;
        const embed_u32 here_end = here + range->len;
        if (off == here && end == here_end && frag->frag_last == (embed_bool)(at == row->last) &&
            idemip_bytes_eq(UDP_REASS_DATA_AT(work, index) + IDEMIP_UDP_HDR_LEN + off, args->udp + frag->frag_start,
                            frag->frag_len))
        {
            return UDP_REASS_DUPLICATE;
        }
        if ((off < here_end && here < end) || (frag->frag_last && here_end > end))
        {
            return UDP_REASS_CONFLICT;
        }
    }
    // RFC 9868 sec 11.6, the MRDS segs: one more fragment than the count of them makes no datagram here.
    return (row->ranges == IDEMIP_UDP_REASS_FRAGS) ? UDP_REASS_CONFLICT : UDP_REASS_NEW;
}

// Whether @p left is past @p right in the modular space of the timestamps, RFC 9868 sec 11.8.
static embed_bool udp_reass_past(embed_u32 left, embed_u32 right)
{
    return (embed_bool)((left - right) < 0x80000000u);
}

// Take one timestamp into the two ends of its values. RFC 9868 sec 11.8: "TIME values MUST NOT use zeros as valid time
// values", so a zero is no value.
static void udp_reass_time(embed_u32 *low, embed_u32 *high, embed_u32 value)
{
    if (value == 0u)
    {
        return;
    }
    if (*high == 0u || udp_reass_past(value, *high))
    {
        *high = value;
    }
    if (*low == 0u || udp_reass_past(*low, value))
    {
        *low = value;
    }
}

// The options of one fragment into the ones of its row. RFC 9868 sec 11.5 and sec 11.6 have the least value reported,
// sec 11.7 the newest token, and sec 11.8 the two ends.
//
// RFC 9868 sec 15: "Per-fragment option status reporting SHOULD default as needed (e.g., not computed and/or not passed
// up to the upper layers) to minimize overhead unless actively requested"
static void udp_reass_options(UdpReassRow *row, const UdpOptions *frag)
{
    UdpOptions *const sum = &row->options;
    if ((frag->present & IDEMIP_UDP_HAS_MDS) != 0u)
    {
        const embed_bool first = (embed_bool)((sum->present & IDEMIP_UDP_HAS_MDS) == 0u);
        sum->mds = (first || frag->mds < sum->mds) ? frag->mds : sum->mds;
    }
    if ((frag->present & IDEMIP_UDP_HAS_MRDS) != 0u)
    {
        const embed_bool first = (embed_bool)((sum->present & IDEMIP_UDP_HAS_MRDS) == 0u);
        sum->mrds = (first || frag->mrds < sum->mrds) ? frag->mrds : sum->mrds;
        sum->mrds_segs = (first || frag->mrds_segs < sum->mrds_segs) ? frag->mrds_segs : sum->mrds_segs;
    }
    if ((frag->present & IDEMIP_UDP_HAS_REQ) != 0u)
    {
        sum->req = frag->req;
    }
    if ((frag->present & IDEMIP_UDP_HAS_RES) != 0u)
    {
        sum->res = frag->res;
    }
    if ((frag->present & IDEMIP_UDP_HAS_TIME) != 0u)
    {
        udp_reass_time(&row->tsval_min, &sum->tsval, frag->tsval);
        udp_reass_time(&row->tsecr_min, &sum->tsecr, frag->tsecr);
    }
    // Sec 15 reports each option "except for FRAG, NOP, and EOL". The EXP option is in the fragment, which its own read
    // gives to the caller.
    sum->present |= frag->present & (IDEMIP_UDP_HAS_MDS | IDEMIP_UDP_HAS_MRDS | IDEMIP_UDP_HAS_REQ |
                                     IDEMIP_UDP_HAS_RES | IDEMIP_UDP_HAS_TIME);
    sum->nop_run = (embed_bool)(sum->nop_run || frag->nop_run);
}

// The data of a fragment into its place, with its range.
static void udp_reass_take(embed_u8 *work, embed_u8 index, const UdpReassHoldArgs *args)
{
    UdpReassRow *const row = UDP_REASS_AT(work, index);
    const UdpOptions *const frag = args->options;
    UDP_REASS_RANGE_AT(work, index)[row->ranges] = (UdpReassRange){.off = frag->frag_offset, .len = frag->frag_len};
    if (frag->frag_last)
    {
        row->last = row->ranges;
        // Explicit cast narrows a sum that udp_reass_fit holds below IDEMIP_UDP_REASS_BYTES.
        row->end = (embed_u16)(frag->frag_offset + frag->frag_len);
        row->options.rdos = frag->rdos;
    }
    row->ranges++;
    // Explicit cast narrows the octets that are here, which have no octet two times.
    row->held = (embed_u16)(row->held + frag->frag_len);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = UDP_REASS_DATA_AT(work, index) + IDEMIP_UDP_HDR_LEN + frag->frag_offset,
               .src = args->udp + frag->frag_start, .bytes = frag->frag_len);
    udp_reass_options(row, frag);
}

// The header of the whole datagram, and its report. RFC 9868 sec 11.4 Figure 12 has the RDOS as its UDP Length. The
// checksum is zero, as the one of each fragment covered its own octets.
static void udp_reass_whole(embed_u8 *work, embed_u8 index)
{
    UdpReassIo *const io = UDP_REASS_IO(work);
    UdpReassRow *const row = UDP_REASS_AT(work, index);
    embed_u8 *const udp = UDP_REASS_DATA_AT(work, index);
    idemip_udp_build(udp, row->src_port, row->dst_port, row->options.rdos);
    idemip_udp_set_cksum(udp, IDEMIP_UDP_CKSUM_NONE);
    row->state = (embed_u8)IDEMIP_UDP_REASS_COMPLETE;
    io->udp = udp;
    // Explicit cast narrows a length that udp_reass_fit holds at IDEMIP_UDP_REASS_BYTES.
    io->len = (embed_u16)(IDEMIP_UDP_HDR_LEN + row->end);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = &io->options, .src = &row->options, .bytes = EMBED_SIZEOF(io->options));
    io->options.frag_id = 0u;
    io->options.rdos = 0u;
    io->tsval_min = row->tsval_min;
    io->tsecr_min = row->tsecr_min;
}

// --- the entry points --------------------------------------------------------

void idemip_udp_reass_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    for (embed_u8 at = 0u; at < UDP_REASS_ROWS; at++)
    {
        mmgr_buf_zero(UDP_REASS_AT(work, at), EMBED_SIZEOF(*UDP_REASS_AT(work, at)));
    }
    UDP_REASS_CTX(work)->ready = UDP_REASS_READY;
    (void)udp_reass_begin(work);
    UDP_REASS_IO(work)->status = IDEMIP_OK;
}

// RFC 9868 sec 11.4: "Endpoints supporting UDP Options MUST be capable of fragmenting and reassembling at least two
// fragments, each of a size that will fit within the standard Ethernet MTU of 1,500 bytes."
void idemip_udp_reass_hold(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpReassIo *const io = UDP_REASS_IO(work);
    const UdpReassHoldArgs *const args = &io->hold_args;
    if (!udp_reass_begin(work) || !args->udp || !args->options || !args->src || !args->dst ||
        (args->ip_version != IDEMIP_IP4_VERSION && args->ip_version != IDEMIP_IP6_VERSION) ||
        (args->options->present & IDEMIP_UDP_HAS_FRAG) == 0u)
    {
        return;
    }
    // A fragment with no data that is not the terminal one adds nothing to a datagram.
    if (!args->unsafe && !args->options->frag_last && args->options->frag_len == 0u)
    {
        return;
    }
    const embed_u8 index = udp_reass_row(work, args);
    if (index == (embed_u8)IDEMIP_UDP_REASS_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    UdpReassRow *const row = UDP_REASS_AT(work, index);
    io->index = index;
    if (row->state == (embed_u8)IDEMIP_UDP_REASS_HOLDING)
    {
        // RFC 9868 sec 12 drops the datagram "if any fragment or the entire datagram includes an UNSAFE Option whose
        // Kind is not supported".
        const UdpReassFit fit = args->unsafe ? UDP_REASS_CONFLICT : udp_reass_fit(work, index, args);
        if (fit == UDP_REASS_CONFLICT)
        {
            row->state = (embed_u8)IDEMIP_UDP_REASS_ABANDONED;
        }
        else if (fit == UDP_REASS_NEW)
        {
            udp_reass_take(work, index, args);
            io->status = IDEMIP_OK;
            if (row->last != (embed_u8)IDEMIP_UDP_REASS_NONE && row->held == row->end)
            {
                udp_reass_whole(work, index);
            }
        }
    }
    io->state = (IdemIpUdpReassState)row->state;
}

void idemip_udp_reass_release(embed_u8 *work)
{
    if (!work || !udp_reass_begin(work))
    {
        return;
    }
    UdpReassIo *const io = UDP_REASS_IO(work);
    const embed_u8 index = io->release_args.index;
    if (index >= UDP_REASS_ROWS || UDP_REASS_AT(work, index)->state == (embed_u8)IDEMIP_UDP_REASS_FREE)
    {
        return;
    }
    UDP_REASS_AT(work, index)->state = (embed_u8)IDEMIP_UDP_REASS_FREE;
    io->index = index;
    io->status = IDEMIP_OK;
}

// RFC 9868 sec 11.4: "UDP reassembly expiration MUST NOT generate an ICMP error", so a tick reports a count alone.
// A row with a deadline. A whole datagram stays until its release.
static embed_bool udp_reass_ages(const UdpReassRow *row)
{
    return (embed_bool)(row->state == (embed_u8)IDEMIP_UDP_REASS_HOLDING ||
                        row->state == (embed_u8)IDEMIP_UDP_REASS_ABANDONED);
}

// RFC 9868 sec 11.4: "UDP reassembly expiration MUST NOT generate an ICMP error."
void idemip_udp_reass_tick(embed_u8 *work)
{
    if (!work || !udp_reass_begin(work))
    {
        return;
    }
    UdpReassIo *const io = UDP_REASS_IO(work);
    for (embed_u8 at = 0u; at < UDP_REASS_ROWS; at++)
    {
        UdpReassRow *const row = UDP_REASS_AT(work, at);
        if (udp_reass_ages(row) && udp_reass_past(io->tick_args.now_ms, row->deadline_ms))
        {
            row->state = (embed_u8)IDEMIP_UDP_REASS_FREE;
            io->expired++;
        }
    }
    io->status = (io->expired != 0u) ? IDEMIP_OK : IDEMIP_BUSY;
}

void idemip_udp_reass_wait(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpReassIo *const io = UDP_REASS_IO(work);
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (!udp_reass_begin(work))
    {
        return;
    }
    for (embed_u8 at = 0u; at < UDP_REASS_ROWS; at++)
    {
        const UdpReassRow *const row = UDP_REASS_AT(work, at);
        if (udp_reass_ages(row))
        {
            io->until_ms = ms.sooner(io->until_ms, io->tick_args.now_ms, row->deadline_ms);
        }
    }
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_UDP && IDEMIP_ENABLE_UDP_OPTIONS
