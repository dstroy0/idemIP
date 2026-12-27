// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file udp_pcb.c
 * @brief The RFC 768 binding table, in the caller's borrow.
 *
 * The context and the table are regions of the one pointer each entry is handed, at compile-time
 * offsets, and no entry reads or writes a byte outside it. Two borrows therefore share nothing, and
 * the same call on the same borrow does the same thing.
 */

#include "src/common.h"
#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "src/udp/udp_defines.h"
#include "src/udp/udp_options.h"
#include "src/udp/udp_pcb.h"

EMBED_BEGIN_DECLS

// The Checksum Coverage of RFC 3828 sec 3.1 and the zero checksum modes of RFC 6936 sec 4, each way.
typedef struct
{
    embed_u16 len_tx;
    embed_u16 len_rx;
    embed_bool zero_tx;
    embed_bool zero_rx;
} UdpPcbCksum;

// The time-to-live and the outgoing interface of RFC 1112 sec 6.1.
typedef struct
{
    embed_u8 ttl;
    embed_u8 pin;
} UdpPcbMcast;

// One binding: the RFC 768 Source Port and Destination Port with the addresses they belong to, the
// RFC 4007 sec 6 zone of each address, the RFC 1122 sec 3.4 Type-of-Service and Time-to-Live, the
// RFC 1112 sec 6.1 multicast time-to-live and outgoing interface, the two RFC 3828 sec 3.1
// Checksum Coverage lengths, and the two RFC 6936 sec 4 zero checksum modes.
typedef struct
{
#if IDEMIP_ENABLE_UDP_OPTIONS
    embed_u8 *reass;
#endif
    embed_u8 local_ip[IDEMIP_UDP_PCB_ADDR_BYTES];
    embed_u8 remote_ip[IDEMIP_UDP_PCB_ADDR_BYTES];
    embed_u16 local_port;
    embed_u16 remote_port;
    UdpPcbCksum cksum;
    embed_u8 local_zone;
    embed_u8 remote_zone;
    embed_u8 pin;
    embed_u8 tos;
    embed_u8 ttl;
    UdpPcbMcast mcast;
    embed_u8 flags;
    embed_u8 ip_version;
    embed_bool lite;
    embed_bool connected;
    embed_bool in_use;
#if IDEMIP_ENABLE_UDP_OPTIONS
    embed_u8 need; ///< UDP_PCB_REFUSE, or the options of a datagram
    embed_u8 need_frag;
#endif
} UdpPcbFields;

// A binding that takes no options. A FRAG option is not one that a binding can need, so its bit is free for this.
#define UDP_PCB_REFUSE IDEMIP_UDP_HAS_FRAG

// Entry i sits at (i << IDEMIP_UDP_PCB_ENTRY_SHIFT), so the entry is exactly that wide.
typedef union {
    UdpPcbFields f;
    embed_u8 raw[1u << IDEMIP_UDP_PCB_ENTRY_SHIFT];
} UdpPcbEntry;

EMBED_STATIC_ASSERT(EMBED_SIZEOF(UdpPcbEntry) == (1u << IDEMIP_UDP_PCB_ENTRY_SHIFT),
                    "a UDP binding must be 1 << IDEMIP_UDP_PCB_ENTRY_SHIFT wide - raise the shift in idemip_config.h");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(UdpPcbFields) <= EMBED_SIZEOF(UdpPcbEntry),
                    "the RFC 768 field set outgrew one entry - raise IDEMIP_UDP_PCB_ENTRY_SHIFT");

// The one definition, private to this TU. A borrow that was never cleared carries no mark, so every
// entry refuses it rather than reading a table that was never zeroed.
typedef struct
{
    embed_u32 ready;
} UdpPcbCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_UDP_PCB_OFF_CTX, EMBED_SIZEOF(UdpPcbCtx), IDEMIP_UDP_PCB_OFF_TAB, "udp_pcb's context");

// The mark clear leaves.
#define UDP_PCB_READY 0x55445050u

// The two versions a binding takes: RFC 791 sec 3.1 Version 4 and RFC 8200 sec 3 Version 6.
#define UDP_PCB_V4 4u
#define UDP_PCB_V6 6u

// RFC 791 sec 3.1 addresses are four octets; RFC 4291 sec 2 ones fill the field.
#define UDP_PCB_ADDR4_BYTES 4u

EMBED_STATIC_ASSERT(UDP_PCB_ADDR4_BYTES <= IDEMIP_UDP_PCB_ADDR_BYTES,
                    "an RFC 791 address must fit the field RFC 4291 sizes (IDEMIP_UDP_PCB_ADDR_BYTES)");

// The ephemeral range laid out as a base and a mask, so a candidate port is an OR and an AND.
#define UDP_PCB_PORT_MASK ((embed_u16)(IDEMIP_UDP_PCB_PORT_LAST - IDEMIP_UDP_PCB_PORT_FIRST))

EMBED_STATIC_ASSERT((IDEMIP_UDP_PCB_PORT_FIRST & UDP_PCB_PORT_MASK) == 0u,
                    "RFC 6335 sec 6's dynamic range must start on its own width for the mask to name it");
EMBED_STATIC_ASSERT(IDEMIP_UDP_PCB_PORT_LAST == 0xFFFFu,
                    "RFC 6335 sec 6: the dynamic range ends at the 16-bit maximum");
EMBED_STATIC_ASSERT(IDEMIP_UDP_PCBS <= UDP_PCB_PORT_MASK,
                    "the ephemeral walk is IDEMIP_UDP_PCBS + 1 candidates wide, and one of them is free only when the "
                    "table holds fewer bindings than RFC 6335 sec 6's range holds ports");

// The caller's borrow, split: the operand block, the context, then the table. udp_pcb.h publishes
// the offsets; the asserts below prove the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_UDP_PCB_OFF_CTX + EMBED_SIZEOF(UdpPcbCtx) <= IDEMIP_UDP_PCB_CTX_BYTES,
    "IDEMIP_UDP_PCB_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_UDP_PCB_OFF_TAB + (IDEMIP_UDP_PCBS << IDEMIP_UDP_PCB_ENTRY_SHIFT) <= IDEMIP_UDP_PCB_BORROW,
                    "IDEMIP_UDP_PCB_BORROW is short of the context and the table - raise it in idemip_config.h");

// Every index reported through the operand block is 16 bits, so the table may hold no more entries
// than that, and IDEMIP_UDP_PCB_NONE must name none of them.
EMBED_STATIC_ASSERT(IDEMIP_UDP_PCBS < IDEMIP_UDP_PCB_NONE,
                    "the table outgrew the 16-bit index the operand block reports");

// The regions, at their offsets in the caller's borrow.
#define UDP_PCB_CTX(w) ((UdpPcbCtx *)(void *)((w) + IDEMIP_UDP_PCB_OFF_CTX))
#define UDP_PCB_IO(w) IDEMIP_UDP_PCB_IO(w)
#define UDP_PCB_AT(w, i)                                                                                               \
    ((UdpPcbEntry *)(void *)((w) + IDEMIP_UDP_PCB_OFF_TAB + ((embed_word)(i) << IDEMIP_UDP_PCB_ENTRY_SHIFT)))

// --- the statics -----------------------------------------------------------

// The octets one version's address spans: RFC 791 sec 3.1 gives four, RFC 4291 sec 2 gives sixteen.
static embed_u8 udp_pcb_addr_len(embed_u8 ip_version)
{
    return (ip_version == UDP_PCB_V6) ? (embed_u8)IDEMIP_UDP_PCB_ADDR_BYTES : (embed_u8)UDP_PCB_ADDR4_BYTES;
}

// True when the two addresses hold the same @p n octets.
static embed_bool udp_pcb_addr_eq(const embed_u8 *a, const embed_u8 *b, embed_u8 n)
{
    return (idemip_bytes_eq(a, b, (embed_word)n)) ? EMBED_TRUE : EMBED_FALSE;
}

// True when the @p n octets are all zero: RFC 1122 sec 3.2.1.3's "{ 0, 0 } This host on this
// network", and RFC 4291 sec 2.5.2's "The address 0:0:0:0:0:0:0:0 ... indicates the absence of an
// address". A local address of that form is the wild one RFC 1122 sec 4.1.3.5 has an application
// leave unspecified.
static embed_bool udp_pcb_addr_any(const embed_u8 *a, embed_u8 n)
{
    return idemip_bytes_zero(a, (embed_word)n);
}

// Stores @p n octets and zeroes the rest of the field, so a version-4 address leaves behind no octet
// of a version-6 one.
static void udp_pcb_addr_store(embed_u8 *dst, const embed_u8 *src, embed_u8 n)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dst, .at = src, .size = (embed_word)n);
    mmgr_buf_zero(dst + n, (embed_word)IDEMIP_UDP_PCB_ADDR_BYTES - (embed_word)n);
}

// The first entry no binding holds, or IDEMIP_UDP_PCB_NONE when every one is open.
static embed_u16 udp_pcb_free_entry(embed_u8 *work)
{
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_UDP_PCBS; i++)
    {
        if (!UDP_PCB_AT(work, i)->f.in_use)
        {
            return i;
        }
    }
    return IDEMIP_UDP_PCB_NONE;
}

// True when an open entry other than @p skip carries @p port as its RFC 768 Source Port.
static embed_bool udp_pcb_port_held(embed_u8 *work, embed_u16 port, embed_u16 skip)
{
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_UDP_PCBS; i++)
    {
        const UdpPcbFields *f = &UDP_PCB_AT(work, i)->f;
        if (i != skip && f->in_use && f->local_port == port)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The first port in RFC 6335 sec 6's dynamic range no other open entry holds, or
// IDEMIP_UDP_PCB_PORT_ANY when the walk found none. RFC 6056 sec 3.3.1 Algorithm 1 places the first
// candidate at "min_ephemeral + (random() % num_ephemeral)" and walks from there, and sec 3.3 makes
// the obfuscation a SHOULD "since this helps to mitigate a number of attacks that depend on the
// attacker's ability to guess or know the five-tuple". The range is a power of two wide, so the
// modulo is an AND and the wrap is an AND and an OR: no divide runs. A walk from where the last
// assignment left off is guessable from one observed port.
static embed_u16 udp_pcb_free_port(embed_u8 *work, embed_u16 skip, embed_u32 rand)
{
    // Not measured where the walk runs out: it tries IDEMIP_UDP_PCBS + 1 ports in a range the
    // EMBED_STATIC_ASSERT below keeps at least that wide, and the other entries can hold at most
    // IDEMIP_UDP_PCBS - 1 of them, so one of the ports tried is always free. It is written because
    // the walk has to report something for a range with nothing left, and RFC 6335 sec 6's dynamic
    // ports are a bounded range whatever this build sizes the table at.
    for (embed_u16 n = 0u; n <= (embed_u16)IDEMIP_UDP_PCBS; n++) // GCOVR_EXCL_BR_LINE
    {
        embed_u16 step = (embed_u16)(((embed_u16)rand + n) & UDP_PCB_PORT_MASK);
        embed_u16 port = (embed_u16)(IDEMIP_UDP_PCB_PORT_FIRST | step);
        if (!udp_pcb_port_held(work, port, skip))
        {
            return port;
        }
    }
    return IDEMIP_UDP_PCB_PORT_ANY; // GCOVR_EXCL_LINE
}

// True when two endpoints name the same address in the same RFC 4007 sec 6 zone. Two unspecified
// addresses are the same endpoint; an unspecified one and a named one are not.
static embed_bool udp_pcb_addr_same(const embed_u8 *a, embed_u8 az, const embed_u8 *b, embed_u8 bz, embed_u8 n)
{
    return (udp_pcb_addr_eq(a, b, n) && az == bz) ? EMBED_TRUE : EMBED_FALSE;
}

// True when two pins admit a common datagram: either takes any interface, or both take the one.
static embed_bool udp_pcb_pins_overlap(embed_u8 a, embed_u8 b)
{
    return (a == 0u || b == 0u || a == b) ? EMBED_TRUE : EMBED_FALSE;
}

// Whether each of two bindings lets the other one have its endpoint.
static embed_bool udp_pcb_both_share(const UdpPcbFields *one, const UdpPcbFields *other)
{
    return (embed_bool)((one->flags & other->flags & IDEMIP_UDP_PCB_FLAG_SHARED) != 0u);
}

// True when an open entry other than @p skip already carries the identity a bind of @p port with
// operand @p a would give entry @p e: the same version, the same one of UDP and UDP-Lite, the same RFC 768 Source Port
// on the same address in the same zone, an overlapping interface, and the same Destination Port and address. Two
// entries carrying it rank the same in a find, so nothing separates them and the second is refused. Two that share are
// in one group, where each one gets the datagram.
// A Source Port of zero is RFC 768's "not used", so an entry no bind has named collides with none.
static embed_bool udp_pcb_bind_taken(embed_u8 *work, embed_u16 skip, const UdpPcbFields *e, const UdpPcbAddrArgs *a,
                                     embed_u16 port)
{
    embed_u8 n = udp_pcb_addr_len(e->ip_version);
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_UDP_PCBS; i++)
    {
        const UdpPcbFields *o = &UDP_PCB_AT(work, i)->f;
        if (i == skip || !o->in_use || o->ip_version != e->ip_version || o->lite != e->lite || o->local_port != port ||
            o->connected != e->connected || udp_pcb_both_share(o, e))
        {
            continue;
        }
        if (!udp_pcb_addr_same(o->local_ip, o->local_zone, a->ip, a->zone, n) || !udp_pcb_pins_overlap(o->pin, a->pin))
        {
            continue;
        }
        if (!e->connected || (udp_pcb_addr_same(o->remote_ip, o->remote_zone, e->remote_ip, e->remote_zone, n) &&
                              o->remote_port == e->remote_port))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// True when an open entry other than @p skip already carries the identity a connect with operand
// @p a would give entry @p e, on the same terms as udp_pcb_bind_taken.
static embed_bool udp_pcb_connect_taken(embed_u8 *work, embed_u16 skip, const UdpPcbFields *e, const UdpPcbAddrArgs *a)
{
    embed_u8 n = udp_pcb_addr_len(e->ip_version);
    const embed_u8 pin = (a->pin != 0u) ? a->pin : e->pin;
    if (e->local_port == (embed_u16)IDEMIP_UDP_PCB_PORT_ANY)
    {
        return EMBED_FALSE;
    }
    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_UDP_PCBS; i++)
    {
        const UdpPcbFields *o = &UDP_PCB_AT(work, i)->f;
        if (i == skip || !o->in_use || o->ip_version != e->ip_version || o->lite != e->lite ||
            o->local_port != e->local_port || !o->connected || o->remote_port != a->port || udp_pcb_both_share(o, e))
        {
            continue;
        }
        if (udp_pcb_addr_same(o->local_ip, o->local_zone, e->local_ip, e->local_zone, n) &&
            udp_pcb_addr_same(o->remote_ip, o->remote_zone, a->ip, a->zone, n) && udp_pcb_pins_overlap(o->pin, pin))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The entry's local endpoint admits the datagram's destination: an unspecified address takes any,
// which is RFC 1122 sec 4.1.3.5's wild local address, and a specific one takes only its own octets
// in its own RFC 4007 sec 6 zone.
static embed_bool udp_pcb_local_admits(const UdpPcbFields *f, const UdpPcbFindArgs *a, embed_u8 n)
{
    if (udp_pcb_addr_any(f->local_ip, n))
    {
        return EMBED_TRUE;
    }
    return (udp_pcb_addr_eq(f->local_ip, a->local_ip, n) && f->local_zone == a->local_zone) ? EMBED_TRUE : EMBED_FALSE;
}

// The entry's remote endpoint admits the datagram's source: a connected binding takes only the
// RFC 768 Source Port and address its connect set, in that address's zone.
static embed_bool udp_pcb_remote_admits(const UdpPcbFields *f, const UdpPcbFindArgs *a, embed_u8 n)
{
    return (f->remote_port == a->remote_port && udp_pcb_addr_eq(f->remote_ip, a->remote_ip, n) &&
            f->remote_zone == a->remote_zone)
               ? EMBED_TRUE
               : EMBED_FALSE;
}

// The entry accepts the coverage the datagram arrived with. RFC 3828 sec 3.1: "A Checksum Coverage
// of zero indicates that the entire UDP-Lite packet is covered by the checksum", so zero clears any
// minimum and is also what an RFC 768 datagram reports. A partial coverage reaches only a UDP-Lite
// binding, protocol 136 by RFC 3828 sec 7, and only one whose minimum it meets, sec 3.3 letting an
// application "block delivery of packets with coverage values less than a value provided by the
// application".
static embed_bool udp_pcb_cov_admits(const UdpPcbFields *f, embed_u16 cov)
{
    if (cov == (embed_u16)IDEMIP_UDPLITE_COV_ALL)
    {
        return EMBED_TRUE;
    }
    if (!f->lite)
    {
        return EMBED_FALSE;
    }
    // sec 3.3: "It is RECOMMENDED that the default behavior of UDP-Lite be set to mimic UDP by having
    // the Checksum Coverage field match the length of the UDP-Lite packet and verify the entire
    // packet", and "Applications that wish to receive payloads that were only partially covered by a
    // checksum should inform the receiving system by an explicit system call." A stored coverage of
    // IDEMIP_UDPLITE_COV_ALL is that default and admits nothing partial; a set_opts naming a minimum
    // is the explicit call that lowers it.
    if (f->cksum.len_rx == (embed_u16)IDEMIP_UDPLITE_COV_ALL)
    {
        return EMBED_FALSE;
    }
    return (cov >= f->cksum.len_rx) ? EMBED_TRUE : EMBED_FALSE;
}

// The binding a received datagram belongs to, IDEMIP_UDP_PCB_NONE when none does. Every open entry
// bound to the datagram's RFC 768 Destination Port on an admitting interface is ranked: a connected
// binding outranks an unconnected one, and a specific local address outranks the RFC 1122 sec
// 4.1.3.5 wild one, so the most specific binding takes the datagram and the lowest index wins a tie.
// An entry whose Source Port is still zero is not bound, RFC 768 reading that value as "not used",
// and is passed over.
//
// With each, the first entry from a place on that admits the datagram takes it, and no rank counts.
//
// RFC 3828 sec 5: "Since UDP-Lite has been assigned its own IP protocol identifier, there is no need to consider this
// possibility of delivery of a UDP-Lite packet to an unsuspecting UDP port." So a binding of the other protocol is
// none.
static embed_u16 udp_pcb_match(embed_u8 *work)
{
    const UdpPcbFindArgs *a = &UDP_PCB_IO(work)->find_args;
    embed_u8 n = udp_pcb_addr_len(a->ip_version);
    embed_u16 best = IDEMIP_UDP_PCB_NONE;
    embed_u8 best_rank = 0u;

    for (embed_u16 i = 0u; i < (embed_u16)IDEMIP_UDP_PCBS; i++)
    {
        const UdpPcbFields *f = &UDP_PCB_AT(work, i)->f;
        if (a->each && (i < a->from || best != IDEMIP_UDP_PCB_NONE))
        {
            continue;
        }
        if (!f->in_use || f->ip_version != a->ip_version || (f->lite ? 1u : 0u) != (a->lite ? 1u : 0u) ||
            f->local_port == (embed_u16)IDEMIP_UDP_PCB_PORT_ANY || f->local_port != a->local_port)
        {
            continue;
        }
        if (!idemip_pin_takes(f->pin, a->netif))
        {
            continue;
        }
        if (!udp_pcb_local_admits(f, a, n) || !udp_pcb_cov_admits(f, a->cksum_len))
        {
            continue;
        }
        if (f->connected && !udp_pcb_remote_admits(f, a, n))
        {
            continue;
        }

        embed_u8 rank = (embed_u8)((f->connected ? 2u : 0u) | (udp_pcb_addr_any(f->local_ip, n) ? 0u : 1u));
        if (best == IDEMIP_UDP_PCB_NONE || rank > best_rank)
        {
            best = i;
            best_rank = rank;
        }
    }
    return best;
}

// --- the entries -----------------------------------------------------------

// The context and the table are contiguous from IDEMIP_UDP_PCB_OFF_CTX to the end of the borrow, so
// one store covers both. The operand block is the caller's and is left as it was found, except for
// the members a call reports through.
void idemip_udp_pcb_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_UDP_PCB_OFF_CTX, .val = 0,
               .bytes = (embed_word)IDEMIP_UDP_PCB_BORROW - IDEMIP_UDP_PCB_OFF_CTX);
    UDP_PCB_CTX(work)->ready = UDP_PCB_READY;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = &io->info, .val = 0, .bytes = EMBED_SIZEOF(io->info));
    io->index = IDEMIP_UDP_PCB_NONE;
    io->port = IDEMIP_UDP_PCB_PORT_ANY;
    io->status = IDEMIP_OK;
}

// Takes a free entry and stamps the defaults onto it: RFC 1122 sec 3.2.1.7's configurable
// Time-to-Live, and RFC 1112 sec 6.1's multicast time-to-live, which "should default to 1 for all
// multicast IP datagrams". RFC 3828 sec 3.3 recommends "the default behavior of UDP-Lite be set to
// mimic UDP", which is the full coverage a Checksum Coverage of zero names. A version other than
// RFC 791 sec 3.1's 4 and RFC 8200 sec 3's 6 is ERR, no retry making it one of them. A table with
// every entry open is BUSY, since a close frees one.
void idemip_udp_pcb_open(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_UDP_PCB_NONE;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY)
    {
        return;
    }
    if (io->open_args.ip_version != UDP_PCB_V4 && io->open_args.ip_version != UDP_PCB_V6)
    {
        return;
    }
    // RFC 768 "the creation of new receive ports"
    embed_u16 i = udp_pcb_free_entry(work);
    if (i == IDEMIP_UDP_PCB_NONE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    UdpPcbEntry *e = UDP_PCB_AT(work, i);
    mmgr_buf_zero(e->raw, EMBED_SIZEOF(e->raw));
    e->f.ip_version = io->open_args.ip_version;
    e->f.lite = io->open_args.lite ? EMBED_TRUE : EMBED_FALSE;
    e->f.ttl = (embed_u8)IDEMIP_IP_DEFAULT_TTL;
    e->f.mcast.ttl = 1u;
    e->f.local_port = IDEMIP_UDP_PCB_PORT_ANY;
    e->f.remote_port = IDEMIP_UDP_PCB_PORT_ANY;
    e->f.cksum.len_tx = (embed_u16)IDEMIP_UDPLITE_COV_ALL;
    e->f.cksum.len_rx = (embed_u16)IDEMIP_UDPLITE_COV_ALL;
    e->f.in_use = EMBED_TRUE;
    io->index = i;
    io->status = IDEMIP_OK;
}

// Zeroes the entry, which is the state open reads as free. An entry that is not open is ERR: no
// retry opens it.
void idemip_udp_pcb_close(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || io->pcb_args.index >= IDEMIP_UDP_PCBS)
    {
        return;
    }
    UdpPcbEntry *e = UDP_PCB_AT(work, io->pcb_args.index);
    if (!e->f.in_use)
    {
        return;
    }
    // RFC 768, releasing a receive port
    mmgr_buf_zero(e->raw, EMBED_SIZEOF(e->raw));
    io->status = IDEMIP_OK;
}

// Sets the RFC 768 Source Port and the address it belongs to, that port having "a meaning within the
// context of a particular internet destination address", so the pair is the endpoint and not the port
// alone. An endpoint another entry already carries is ERR, since no retry frees it; a port of
// IDEMIP_UDP_PCB_PORT_ANY is assigned one no entry holds out of RFC 6335 sec 6's dynamic range, and a
// range with none left is BUSY, since a close frees one.
void idemip_udp_pcb_bind(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->port = IDEMIP_UDP_PCB_PORT_ANY;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || io->bind_args.index >= IDEMIP_UDP_PCBS ||
        io->bind_args.ip == EMBED_NULL)
    {
        return;
    }
    UdpPcbEntry *e = UDP_PCB_AT(work, io->bind_args.index);
    if (!e->f.in_use)
    {
        return;
    }
    // RFC 768 Source Port, "If not used, a value of zero is inserted"
    embed_u16 port = io->bind_args.port;
    if (port == (embed_u16)IDEMIP_UDP_PCB_PORT_ANY)
    {
        port = udp_pcb_free_port(work, io->bind_args.index, io->bind_args.rand);
        // Not measured, for the reason written at udp_pcb_free_port.
        if (port == (embed_u16)IDEMIP_UDP_PCB_PORT_ANY) // GCOVR_EXCL_BR_LINE
        {
            // GCOVR_EXCL_START
            io->status = IDEMIP_BUSY;
            return;
            // GCOVR_EXCL_STOP
        }
    }
    else if (udp_pcb_bind_taken(work, io->bind_args.index, &e->f, &io->bind_args, port))
    {
        return;
    }
    udp_pcb_addr_store(e->f.local_ip, io->bind_args.ip, udp_pcb_addr_len(e->f.ip_version));
    e->f.local_zone = io->bind_args.zone;
    e->f.pin = io->bind_args.pin;
    e->f.local_port = port;
    io->port = port;
    io->status = IDEMIP_OK;
}

// Sets the RFC 768 Destination Port and the address it belongs to. A port of zero is that field's
// "not used" value on the Source Port only, an unspecified address names no destination at all
// (RFC 4291 sec 2.5.2: it "must not be used as the destination address of IPv6 packets"), and an
// identity another entry already carries leaves the two indistinguishable to a find, so all three are
// ERR. A nonzero interface pins the binding to it.
void idemip_udp_pcb_connect(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || io->connect_args.index >= IDEMIP_UDP_PCBS ||
        io->connect_args.ip == EMBED_NULL || io->connect_args.port == (embed_u16)IDEMIP_UDP_PCB_PORT_ANY)
    {
        return;
    }
    UdpPcbEntry *e = UDP_PCB_AT(work, io->connect_args.index);
    if (!e->f.in_use)
    {
        return;
    }
    embed_u8 n = udp_pcb_addr_len(e->f.ip_version);
    if (udp_pcb_addr_any(io->connect_args.ip, n) ||
        udp_pcb_connect_taken(work, io->connect_args.index, &e->f, &io->connect_args))
    {
        return;
    }
    udp_pcb_addr_store(e->f.remote_ip, io->connect_args.ip, n);
    e->f.remote_zone = io->connect_args.zone;
    if (io->connect_args.pin != 0u)
    {
        e->f.pin = io->connect_args.pin;
    }
    e->f.remote_port = io->connect_args.port;
    e->f.connected = EMBED_TRUE;
    io->status = IDEMIP_OK;
}

// Zeroes the RFC 768 Destination Port and the address a connect set, leaving the local endpoint and
// its interface as the bind left them.
void idemip_udp_pcb_disconnect(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || io->pcb_args.index >= IDEMIP_UDP_PCBS)
    {
        return;
    }
    UdpPcbEntry *e = UDP_PCB_AT(work, io->pcb_args.index);
    if (!e->f.in_use)
    {
        return;
    }
    // RFC 768, clearing the Destination Port and address a connect set
    mmgr_buf_zero(e->f.remote_ip, EMBED_SIZEOF(e->f.remote_ip));
    e->f.remote_port = IDEMIP_UDP_PCB_PORT_ANY;
    e->f.remote_zone = 0u;
    e->f.connected = EMBED_FALSE;
    io->status = IDEMIP_OK;
}

// RFC 6936 sec 4 item 3 lets an application enable a zero Checksum for transmission, and item 6 for
// reception. RFC 1122 sec 4.1.3.4 gives IPv4 the first: "An application MAY optionally be able to
// control whether a UDP checksum will be generated". RFC 768 over IPv4 accepts a zero Checksum on
// every port, so a reception mode there adds nothing and the call refuses it. RFC 3828 sec 3.1 states
// that "the transmitted checksum MUST NOT be all zeroes", so a UDP-Lite binding takes neither mode.
static embed_bool udp_pcb_zero_ok(const UdpPcbFields *fields, embed_bool zero_tx, embed_bool zero_rx)
{
    const embed_bool any = (zero_tx || zero_rx) ? EMBED_TRUE : EMBED_FALSE;
#if IDEMIP_ENABLE_UDP_ZERO_CKSUM
    if (fields->lite && any)
    {
        return EMBED_FALSE;
    }
    return (zero_rx && fields->ip_version != UDP_PCB_V6) ? EMBED_FALSE : EMBED_TRUE;
#else
    (void)fields; // the build has no zero checksum mode, so the binding plays no part
    return any ? EMBED_FALSE : EMBED_TRUE;
#endif
}

// Sets the RFC 1122 sec 3.4 mechanisms of one binding. A Time-to-Live of zero is ERR, RFC 1122 sec
// 3.2.1.7 stating "A host MUST NOT send a datagram with a Time-to-Live (TTL) value of zero". A
// Checksum Coverage that is neither zero nor at least eight is ERR, RFC 3828 sec 3.1 stating "the
// value of the Checksum Coverage field MUST be either 0 or at least 8"; so is a nonzero coverage on
// a binding that is not UDP-Lite, RFC 768 carrying a Length in those octets.
//
// RFC 1122 sec 3.4: "The transport layer MUST either have mechanisms to set these interface parameters, or provide a
// path to pass them through from an application, or both."
// RFC 1122 sec 4.1.4: "The application interface to UDP MUST provide the full services of the IP/transport interface"
// RFC 1122 sec 4.1.4: "An application-layer program MUST be able to set the TTL and TOS values as well as IP options
// for sending a UDP datagram"
// RFC 6936 sec 4: "to indicate the set of ports that will be enabled to send datagrams with a zero UDP checksum."
// RFC 6936 sec 4: "to indicate the set of ports that will be enabled to receive datagrams with a zero UDP checksum."
void idemip_udp_pcb_set_opts(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || io->opt_args.index >= IDEMIP_UDP_PCBS)
    {
        return;
    }
    UdpPcbEntry *e = UDP_PCB_AT(work, io->opt_args.index);
    // RFC 1122 sec 3.2.1.7: "A host MUST NOT send a datagram with a Time-to-Live (TTL) value of
    // zero." RFC 1112 sec 6.1 calls the multicast operand "the IP time-to-live of an outgoing
    // multicast datagram", which is the same octet, so the same rule refuses it.
    if (!e->f.in_use || io->opt_args.ttl == 0u || io->opt_args.mcast_ttl == 0u)
    {
        return;
    }
    embed_u16 tx = io->opt_args.cksum_len_tx;
    embed_u16 rx = io->opt_args.cksum_len_rx;
    if ((tx != (embed_u16)IDEMIP_UDPLITE_COV_ALL && tx < (embed_u16)IDEMIP_UDPLITE_COV_MIN) ||
        (rx != (embed_u16)IDEMIP_UDPLITE_COV_ALL && rx < (embed_u16)IDEMIP_UDPLITE_COV_MIN))
    {
        return;
    }
    if (!e->f.lite && (tx != (embed_u16)IDEMIP_UDPLITE_COV_ALL || rx != (embed_u16)IDEMIP_UDPLITE_COV_ALL))
    {
        return;
    }
    if (!udp_pcb_zero_ok(&e->f, io->opt_args.zero_cksum_tx, io->opt_args.zero_cksum_rx))
    {
        return;
    }
    e->f.cksum.zero_tx = io->opt_args.zero_cksum_tx ? EMBED_TRUE : EMBED_FALSE;
    e->f.cksum.zero_rx = io->opt_args.zero_cksum_rx ? EMBED_TRUE : EMBED_FALSE;
    e->f.cksum.len_tx = tx;
    e->f.cksum.len_rx = rx;
    e->f.tos = io->opt_args.tos;
    e->f.ttl = io->opt_args.ttl;
    e->f.mcast.ttl = io->opt_args.mcast_ttl;
    e->f.mcast.pin = io->opt_args.mcast_pin;
    e->f.flags = io->opt_args.flags;
    io->status = IDEMIP_OK;
}

// Reports one binding. The two addresses point into the entry, which is a region of this borrow, so
// they stay valid until the next call that writes it.
#if IDEMIP_ENABLE_UDP_OPTIONS
// RFC 9868 sec 11.4: "UDP reassembly space limits SHOULD NOT be computed as a shared resource across multiple sockets,
// to avoid cross-socket pair DoS attacks."
void idemip_udp_pcb_set_options(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *const io = UDP_PCB_IO(work);
    const UdpPcbOptionArgs *const args = &io->option_args;
    io->status = IDEMIP_ERR;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || args->index >= IDEMIP_UDP_PCBS)
    {
        return;
    }
    UdpPcbFields *const row = &UDP_PCB_AT(work, args->index)->f;
    const embed_u32 need = (embed_u32)args->need | args->need_frag;
    // RFC 9868 sec 15 has FRAG handled "within UDP Option processing only", so a binding cannot need one.
    if (!row->in_use || row->lite || (need & IDEMIP_UDP_HAS_FRAG) != 0u || (args->refuse && need != 0u))
    {
        return;
    }
    row->reass = args->reass;
    row->need = args->refuse ? (embed_u8)UDP_PCB_REFUSE : args->need;
    row->need_frag = args->need_frag;
    io->status = IDEMIP_OK;
}
#endif

void idemip_udp_pcb_load(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    mmgr_buf_zero(&io->info, EMBED_SIZEOF(io->info));
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || io->pcb_args.index >= IDEMIP_UDP_PCBS)
    {
        return;
    }
    const UdpPcbEntry *e = UDP_PCB_AT(work, io->pcb_args.index);
    if (!e->f.in_use)
    {
        return;
    }
    // RFC 768 and RFC 1122 sec 4.1.4, reporting one binding's ports and options
    io->info.local_ip = e->f.local_ip;
    io->info.remote_ip = e->f.remote_ip;
    io->info.local_port = e->f.local_port;
    io->info.remote_port = e->f.remote_port;
    io->info.cksum_len_tx = e->f.cksum.len_tx;
    io->info.cksum_len_rx = e->f.cksum.len_rx;
    io->info.local_zone = e->f.local_zone;
    io->info.remote_zone = e->f.remote_zone;
    io->info.pin = e->f.pin;
    io->info.tos = e->f.tos;
    io->info.ttl = e->f.ttl;
    io->info.mcast_ttl = e->f.mcast.ttl;
    io->info.mcast_pin = e->f.mcast.pin;
    io->info.flags = e->f.flags;
    io->info.ip_version = e->f.ip_version;
    io->info.lite = e->f.lite;
    io->info.connected = e->f.connected;
    io->info.zero_cksum_tx = e->f.cksum.zero_tx;
    io->info.zero_cksum_rx = e->f.cksum.zero_rx;
#if IDEMIP_ENABLE_UDP_OPTIONS
    io->info.refuse = (embed_bool)(e->f.need == (embed_u8)UDP_PCB_REFUSE);
    io->info.need = io->info.refuse ? 0u : e->f.need;
    io->info.need_frag = e->f.need_frag;
    io->info.reass = e->f.reass;
#endif
    io->status = IDEMIP_OK;
}

// Matches a received datagram to a binding. A coverage of 1 through 7 is ERR, RFC 3828 sec 3.1
// stating "A UDP-Lite packet with a Checksum Coverage value of 1 to 7 MUST be discarded by the
// receiver", and so is a version other than 4 or 6. No binding is ERR too, not BUSY: nothing frees
// later, and it is the RFC 1122 sec 4.1.3.1 case where "UDP SHOULD send an ICMP Port Unreachable
// message".
void idemip_udp_pcb_find(embed_u8 *work)
{
    if (!work)
    {
        return;
    }
    UdpPcbIo *io = UDP_PCB_IO(work);
    io->status = IDEMIP_ERR;
    io->index = IDEMIP_UDP_PCB_NONE;
    if (UDP_PCB_CTX(work)->ready != UDP_PCB_READY || io->find_args.local_ip == EMBED_NULL ||
        io->find_args.remote_ip == EMBED_NULL)
    {
        return;
    }
    if (io->find_args.ip_version != UDP_PCB_V4 && io->find_args.ip_version != UDP_PCB_V6)
    {
        return;
    }
    if (io->find_args.cksum_len != (embed_u16)IDEMIP_UDPLITE_COV_ALL &&
        io->find_args.cksum_len < (embed_u16)IDEMIP_UDPLITE_COV_MIN)
    {
        return;
    }
    // RFC 768 Destination Port with RFC 1122 sec 4.1.3.5's specific-destination address
    embed_u16 i = udp_pcb_match(work);
    io->index = i;
    io->status = (i == IDEMIP_UDP_PCB_NONE) ? IDEMIP_ERR : IDEMIP_OK;
}

EMBED_END_DECLS
