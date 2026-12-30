// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dns.c
 * @brief The resolver's four tables, and the entries over them.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context, the questions, the answers, the names and the servers are all regions of that
 * borrow, at compile-time offsets, and no entry reads or writes a byte outside it. Every table entry
 * is a power of two wide, so entry i sits at (i << SHIFT) and no index is ever multiplied.
 *
 * A received message is read where the caller left it and never held: the 4 or 16 answer octets and
 * the name are copied into the cache inside the call, so no descriptor is pinned past dispatch.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "endian/endian.h"
#include "src/common.h"
#include "src/dns/dns.h"
#include "src/ms.h"

EMBED_BEGIN_DECLS

// The definitions, private to this TU.

/** @brief What the answer of a question gave. */
typedef struct
{
    embed_u8 row;   ///< with type PTR, the place of the name in its answer
    embed_u8 count; ///< the addresses in the row of this question
    embed_bool more;
} DnsAnswer;

/**
 * One outstanding question. RFC 5452 sec 9.1 matches a response on the query ID, the port the
 * question left from, the name, and the class and type, so each of those is here; the server index
 * names the address the same section matches the response's source against.
 */
typedef struct
{
    embed_u16 id;
    embed_u16 src_port;
    embed_u16 type;
    embed_u16 qclass;
    embed_u32 deadline_ms;
    embed_u8 server;
    embed_u8 retries;
    embed_u8 name; ///< the name region this question asked about
    IdemIpDnsQueryState state;
    /** The RFC 1035 sec 4.1.1 RCODE the last response to it carried, with the RFC 6891 sec 6.1.3
     *  EXTENDED-RCODE above it. */
    embed_u16 rcode;
    /** RFC 5452 sec 9.1 matches a response's "Destination address against query source address", so
     *  the address the question's datagram left from is kept here for that comparison. */
    embed_u8 local[IDEMIP_DNS_ADDR_LEN];
    embed_bool local_set;
    /** RFC 1123 sec 6.1.3.3 (2): the tries ran out with no response at all, as against a question a
     *  server answered with NXDOMAIN or with no record of the type. */
    embed_bool gave_up;
    /** RFC 2181 sec 9: a reply with TC set sends the client to "query again, using a mechanism, such as
     *  a TCP connection, that will permit larger replies". The question goes over TCP from then on. */
    embed_bool tcp;
    /** The last build wrote an RFC 6891 OPT record into the question. */
    embed_bool edns;
    /** RFC 6891 sec 6.2.2: "If a requestor detects that the remote end does not support EDNS(0), it MAY
     *  issue queries without an OPT record." The question goes without one from then on. */
    embed_bool plain;
    /** RFC 1035 sec 4.1.3 has an answer with a TTL of zero for the transaction in progress alone. The question holds it
     *  for one lookup. */
    embed_bool once;
    DnsAnswer answer;
    embed_u8 pad[21];
} DnsQuery;

// One cached answer: the count of its addresses, the RFC 1035 sec 4.1.3 TTL it was given, and the deadline that TTL
// runs out at.
typedef struct
{
    embed_u32 expire_ms;
    embed_u32 ttl_s;
    embed_u16 type;
    embed_u8 name;
    IdemIpDnsEntryState state;
    embed_bool ipv6;
    embed_u8 rcode; ///< the sec 4.1.1 RCODE a negative entry holds, zero for the no-record case
    embed_u8 count;
    embed_bool more;
    embed_u8 pad[16];
} DnsEntry;

// What the answer section gives: @p room places of IDEMIP_DNS_ADDR_LEN octets at @p out, or one name.
typedef struct
{
    embed_u8 *out;
    embed_u32 ttl;
    embed_u8 room;
    embed_u8 count;
    embed_bool more;
} DnsTaken;

// One server, from DHCP option 6, RFC 3646 sec 3, or RFC 8106 RDNSS.
typedef struct
{
    embed_u8 addr[IDEMIP_DNS_ADDR_LEN];
    embed_u32 zone;
    embed_u16 port;
    embed_bool ipv6;
    embed_bool used;
    embed_u8 pad[8];
} DnsServer;

// The running context, outside every table.
typedef struct
{
    const IdemIpDnsCfg *cfg;
    embed_u8 first; ///< the server that answered last, or 0 after a change of the table
    embed_u32 ready;
} DnsCtx;

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_DNS_OFF_CTX, EMBED_SIZEOF(DnsCtx), IDEMIP_DNS_OFF_ENTRIES, "dns's context");

// An index is a shift, so every entry width is a power of two and the struct is padded to it.
EMBED_STATIC_ASSERT(EMBED_SIZEOF(DnsQuery) == (1u << IDEMIP_DNS_QUERY_ENTRY_SHIFT),
                    "DnsQuery is not 1 << IDEMIP_DNS_QUERY_ENTRY_SHIFT wide: pad it, or raise the shift");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(DnsEntry) == (1u << IDEMIP_DNS_ENTRY_SHIFT),
                    "DnsEntry is not 1 << IDEMIP_DNS_ENTRY_SHIFT wide: pad it, or raise the shift");
EMBED_STATIC_ASSERT(EMBED_SIZEOF(DnsServer) == (1u << IDEMIP_DNS_SERVER_ENTRY_SHIFT),
                    "DnsServer is not 1 << IDEMIP_DNS_SERVER_ENTRY_SHIFT wide: pad it, or raise the shift");

// The caller's borrow, split: the operand block and the context in the first IDEMIP_DNS_CTX_BYTES
// octets, then the four tables. dns.h publishes the offsets; the asserts below prove the span covers
// them before anything runs.
EMBED_STATIC_ASSERT(IDEMIP_DNS_OFF_CTX + EMBED_SIZEOF(DnsCtx) <= IDEMIP_DNS_CTX_BYTES,
                    "IDEMIP_DNS_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_DNS_OFF_END <= IDEMIP_DNS_BORROW,
                    "IDEMIP_DNS_BORROW is short of the context region and the four tables");
EMBED_STATIC_ASSERT(((IDEMIP_DNS_OFF_CTX | IDEMIP_DNS_OFF_QUERIES | IDEMIP_DNS_OFF_ENTRIES | IDEMIP_DNS_OFF_NAMES |
                      IDEMIP_DNS_OFF_SERVERS) &
                     (IDEMIP_ALIGN - 1u)) == 0u,
                    "every region starts on IDEMIP_ALIGN");

// The regions, at their offsets in the caller's borrow.
#define DNS_CTX(w) ((DnsCtx *)(void *)((w) + IDEMIP_DNS_OFF_CTX))
#define DNS_QUERY_AT(w, i)                                                                                             \
    ((DnsQuery *)(void *)((w) + IDEMIP_DNS_OFF_QUERIES + ((embed_word)(i) << IDEMIP_DNS_QUERY_ENTRY_SHIFT)))
#define DNS_ENTRY_AT(w, i)                                                                                             \
    ((DnsEntry *)(void *)((w) + IDEMIP_DNS_OFF_ENTRIES + ((embed_word)(i) << IDEMIP_DNS_ENTRY_SHIFT)))
#define DNS_NAME_AT(w, i) ((char *)(void *)((w) + IDEMIP_DNS_OFF_NAMES + ((embed_word)(i) << IDEMIP_DNS_NAME_SHIFT)))
#define DNS_SERVER_AT(w, i)                                                                                            \
    ((DnsServer *)(void *)((w) + IDEMIP_DNS_OFF_SERVERS + ((embed_word)(i) << IDEMIP_DNS_SERVER_ENTRY_SHIFT)))
#define DNS_TEXT_AT(w, i) ((char *)(void *)((w) + IDEMIP_DNS_OFF_TEXTS + ((embed_word)(i) << IDEMIP_DNS_NAME_SHIFT)))
#define DNS_ROW_BYTES ((embed_word)IDEMIP_DNS_ADDRESSES * IDEMIP_DNS_ADDR_LEN)
#define DNS_ADDRS_AT(w, i) ((w) + IDEMIP_DNS_OFF_ADDRS + ((embed_word)(i) * DNS_ROW_BYTES))
#define DNS_IO(w) IDEMIP_DNS_IO(w)

// The mark that clear leaves. A borrow of other octets does not have it.
#define DNS_READY 0x444E5320u

// The start of each entry but clear. A null borrow has nowhere to report, and one with no clear reports ERR.
static embed_bool dns_ready(embed_u8 *work)
{
    if (!work)
    {
        return EMBED_FALSE;
    }
    if (DNS_CTX(work)->ready != DNS_READY)
    {
        DNS_IO(work)->status = IDEMIP_ERR;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Octets one name region spans.
#define DNS_NAME_BYTES ((embed_word)1u << IDEMIP_DNS_NAME_SHIFT)

// The name region a cached answer owns: query i owns name i, answer j owns name IDEMIP_DNS_QUERIES + j.
#define DNS_ENTRY_NAME_IDX(j) ((embed_word)IDEMIP_DNS_QUERIES + (embed_word)(j))

// --- the clock -------------------------------------------------------------

// A deadline is a millisecond count that wraps, so the comparison is on the signed difference and
// holds across the wrap (PLAN sec 5.2).
static embed_bool dns_reached(embed_u32 now_ms, embed_u32 deadline_ms)
{
    return ((embed_i32)(now_ms - deadline_ms) >= 0) ? EMBED_TRUE : EMBED_FALSE;
}

// --- names -----------------------------------------------------------------

// RFC 1035 sec 3.1: labels are compared "in a case-insensitive manner (i.e., A=a), assuming ASCII
// with zero parity. Non-alphabetic codes must match exactly."
//
// RFC 1035 sec 3.1: "Name servers and resolvers must compare labels in a case-insensitive manner (i.e., A=a), assuming
// ASCII with zero parity."
static embed_u8 dns_fold(embed_u8 c)
{
    return (embed_u8)(((c >= (embed_u8)'A') && (c <= (embed_u8)'Z')) ? (c + 0x20u) : c);
}

/**
 * Step over the RFC 1035 sec 4.1.4 pointers at @p off until a length octet stands there.
 *
 * A pointer must land strictly below itself, which sec 4.1.4's "a pointer to a prior occurance of
 * the same name" states, so the offset falls on every hop and a pointer at itself fails on the first
 * one. IDEMIP_DNS_PTR_HOPS_MAX bounds the count as well, which is what holds when a caller resumes
 * the walk at a higher offset after a label.
 */
static embed_bool dns_deref(const embed_u8 *msg, embed_word len, embed_word *off, embed_word *hops)
{
    // The exit arm is not measured, for the reason written at the return below it.
    while (*off < len) // GCOVR_EXCL_BR_LINE
    {
        embed_u8 n = msg[*off];
        if ((n & IDEMIP_DNS_LABEL_PTR) != IDEMIP_DNS_LABEL_PTR)
        {
            return EMBED_TRUE;
        }
        // Neither half is measured. Every caller reaches this walk through dns_name_end, which stops
        // at the first pointer and refuses one whose second octet is not there, so a pointer standing
        // at the last octet of the message is answered before the walk is entered. And the hop count
        // cannot be reached: each hop must land strictly below the one before it, so a chain is at
        // most as long as the offsets below where it started, and IDEMIP_DNS_PTR_HOPS_MAX is half of
        // the 255 octets sec 3.1 allows a name - a chain that long needs a message that could not
        // hold the name it is compressing. Both are written because a walk over a caller's octets
        // must be bounded whatever it is handed.
        if (((*off) + 1u) >= len || *hops >= IDEMIP_DNS_PTR_HOPS_MAX) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        // Explicit cast narrows the read to its width.
        embed_word next = (embed_word)((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + *off,
                                                             .width = MMGR_ENDIAN_16) &
                                       IDEMIP_DNS_LABEL_PTR_MASK);
        if (next >= *off)
        {
            return EMBED_FALSE;
        }
        *off = next;
        (*hops)++;
    }
    // The loop leaves only through a return above: an offset at or past the end is refused by the
    // caller before the walk is entered, for the reason written there. Not measured.
    return EMBED_FALSE; // GCOVR_EXCL_LINE
}

/**
 * Report the offset of the octet after the name encoded at @p off.
 *
 * The encoding a name occupies ends at its zero octet or at the second octet of its sec 4.1.4
 * pointer, so this walk never follows one and the offset only rises.
 *
 * RFC 1035 sec 4.1.4: "the label must begin with two zero bits because labels are restricted to 63 octets or less."
 */
static embed_bool dns_name_end(const embed_u8 *msg, embed_word len, embed_word off, embed_word *out_end)
{
    embed_word spent = 0;
    while (off < len)
    {
        embed_u8 n = msg[off];
        if ((n & IDEMIP_DNS_LABEL_PTR) == IDEMIP_DNS_LABEL_PTR)
        {
            if ((off + 2u) > len)
            {
                return EMBED_FALSE;
            }
            *out_end = off + 2u;
            return EMBED_TRUE;
        }
        if (n > IDEMIP_DNS_LABEL_MAX)
        {
            return EMBED_FALSE; // sec 4.1.4 reserves the 01 and 10 length forms
        }
        if (n == 0u)
        {
            *out_end = off + 1u;
            return EMBED_TRUE;
        }
        if ((off + 1u + (embed_word)n) > len)
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows a count that the bound of a name holds.
        spent = (embed_word)(spent + (1u + (embed_word)n));
        // sec 3.1 bounds a name at 255 octets counting every "label octets and label length octets",
        // and "every domain name ends with the null label of the root", whose length octet is one of
        // them. The root octet is consumed above without being counted, so it is added here.
        if ((spent + 1u) > IDEMIP_DNS_NAME_WIRE_MAX)
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows an offset that the test above holds in the message.
        off = (embed_word)(off + (1u + (embed_word)n));
    }
    return EMBED_FALSE;
}

/**
 * Compare the name at @p off against a NUL terminated dotted string.
 *
 * Case is folded per sec 2.3.3 and the sec 4.1.4 pointers are followed. The octets a name spends and
 * the hops it takes are both bounded, so the walk ends whatever the message holds.
 */
static embed_bool dns_name_eq_text(const embed_u8 *msg, embed_word len, embed_word off, const char *text)
{
    embed_word hops = 0;
    embed_word spent = 0;
    const char *t = text;
    for (;;)
    {
        if (!dns_deref(msg, len, &off, &hops))
        {
            return EMBED_FALSE;
        }
        embed_u8 n = msg[off];
        if (n > IDEMIP_DNS_LABEL_MAX)
        {
            return EMBED_FALSE;
        }
        if (n == 0u)
        {
            // The dotted form ends either at its terminator or at the separator standing for the root.
            // Not measured: the label walk below steps over the separator it stops on, so a caller's
            // trailing dot has been consumed by the time the wire's terminator is reached and only a
            // name carrying an empty label would stand on one here - which dns_text_wire_len refuses
            // where the name is taken in. The second reading is written because sec 3.1's root is
            // written as that separator and a caller may hand one over.
            return (embed_bool)((*t == '\0') || ((*t == '.') && (t[1] == '\0'))); // GCOVR_EXCL_BR_LINE
        }
        if ((off + 1u + (embed_word)n) > len)
        {
            return EMBED_FALSE;
        }
        // sec 3.1's bound on the encoding, tested against the message rather than against the name
        // this is comparing it to. Not measured: the dotted form was measured by dns_text_wire_len
        // before it was stored, so it spans at most IDEMIP_DNS_NAME_TEXT_MAX octets, and a message
        // name that runs past this bound while still matching that form octet for octet cannot
        // exist. The test is written because the walk is over a caller's octets.
        // Explicit cast narrows a count that the bound of a name holds.
        spent = (embed_word)(spent + (1u + (embed_word)n));
        if ((spent + 1u) > IDEMIP_DNS_NAME_WIRE_MAX) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        for (embed_u8 i = 0; i < n; i++)
        {
            if (*t == '\0')
            {
                return EMBED_FALSE; // a label octet may itself be zero, so the terminator is tested first
            }
            if (dns_fold(msg[off + 1u + (embed_word)i]) != dns_fold((embed_u8)*t))
            {
                return EMBED_FALSE;
            }
            t++;
        }
        if (*t == '.')
        {
            t++;
        }
        else if (*t != '\0')
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows an offset that the test above holds in the message.
        off = (embed_word)(off + (1u + (embed_word)n));
    }
}

/**
 * Compare two names in the same message, each following its own sec 4.1.4 pointers.
 *
 * This is what an answer record's owner NAME is checked against, so a record for a name nobody asked
 * about cannot reach the cache (RFC 5452 sec 6).
 */
static embed_bool dns_name_eq_wire(const embed_u8 *msg, embed_word len, embed_word a, embed_word b)
{
    embed_word hops_a = 0;
    embed_word hops_b = 0;
    embed_word spent = 0;
    for (;;)
    {
        if (!dns_deref(msg, len, &a, &hops_a) || !dns_deref(msg, len, &b, &hops_b))
        {
            return EMBED_FALSE;
        }
        embed_u8 na = msg[a];
        if (na != msg[b])
        {
            return EMBED_FALSE;
        }
        if (na == 0u)
        {
            return EMBED_TRUE;
        }
        // The three bounds below are written because this walk is over a caller's octets, and none of
        // them is measured. This is reached only for a message whose question already matched the
        // name asked about, so the question's length octets are all sec 2.3.4 legal and its encoding
        // is inside sec 3.1's 255; na equals the question's octet by the test above, so it is legal
        // too, and the same equality carries the length bound. A record whose owner runs past the
        // message is answered by dns_name_end before the comparison is made.
        if (na > IDEMIP_DNS_LABEL_MAX) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        if (((a + 1u + (embed_word)na) > len) || ((b + 1u + (embed_word)na) > len)) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        // Explicit cast narrows a count that the bound of a name holds.
        spent = (embed_word)(spent + (1u + (embed_word)na));
        if ((spent + 1u) > IDEMIP_DNS_NAME_WIRE_MAX) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        for (embed_u8 i = 0; i < na; i++)
        {
            if (dns_fold(msg[a + 1u + (embed_word)i]) != dns_fold(msg[b + 1u + (embed_word)i]))
            {
                return EMBED_FALSE;
            }
        }
        // Explicit cast narrows an offset that the test above holds in the message.
        a = (embed_word)(a + (1u + (embed_word)na));
        // Explicit cast narrows an offset that the test above holds in the message.
        b = (embed_word)(b + (1u + (embed_word)na));
    }
}

/**
 * Measure the dotted form of a name and report the octets its sec 3.1 encoding spans.
 *
 * RFC 2181 sec 11: "The length of any one label is limited to between 1 and 63 octets. A full domain
 * name is limited to 255 octets (including the separators)." An empty label, a label past
 * IDEMIP_DNS_LABEL_MAX, and an encoding past IDEMIP_DNS_NAME_WIRE_MAX are each refused.
 *
 * RFC 1035 sec 2.3.1: "Labels must be 63 characters or less."
 * RFC 1034 sec 3.5: "Labels must be 63 characters or less."
 *
 * RFC 1035 sec 3.1: "The high order two bits of every length octet must be zero"
 */
static embed_bool dns_text_wire_len(const char *text, embed_word *out_wire, embed_word *out_text)
{
    embed_word wire = 1u; // the root octet the encoding ends with
    embed_word at = 0;
    embed_word label = 0;
    if (text == EMBED_NULL || text[0] == '\0')
    {
        return EMBED_FALSE;
    }
    for (;;)
    {
        char c = text[at];
        if ((c != '\0') && (c != '.'))
        {
            label++;
            at++;
            if (at > IDEMIP_DNS_NAME_TEXT_MAX)
            {
                return EMBED_FALSE;
            }
            continue;
        }
        if ((label == 0u) || (label > IDEMIP_DNS_LABEL_MAX))
        {
            return EMBED_FALSE; // an empty label, or one past the sec 2.3.4 limit
        }
        // Not measured: the encoding is exactly two octets longer than the dotted form it is measured
        // from - one length octet replaces each separator and the root's is added - so this bound is
        // reached at the same name the IDEMIP_DNS_NAME_TEXT_MAX test above reaches one character
        // earlier. It is written because sec 3.1 states the bound on the encoding, and this is where
        // the encoding is counted.
        // Explicit cast narrows a count that the bound of a name holds.
        wire = (embed_word)(wire + (1u + label));
        if (wire > IDEMIP_DNS_NAME_WIRE_MAX) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        label = 0;
        if (c == '\0')
        {
            break;
        }
        at++;
        if (text[at] == '\0')
        {
            break; // the separator standing for the root, which the encoding's zero octet is
        }
    }
    if (out_wire != EMBED_NULL)
    {
        *out_wire = wire;
    }
    // Not measured on the empty arm: both callers want the text length, and it is the wire length
    // one of them has no use for. Each is written as its own request so a caller takes what it needs.
    if (out_text != EMBED_NULL) // GCOVR_EXCL_BR_LINE
    {
        *out_text = at;
    }
    return EMBED_TRUE;
}

// Put the dotted form in a name region, terminator included. The caller measured it first, so it
// fits.
//
// RFC 1035 sec 2.3.3: "Loss of case sensitive data must be minimized."
//
// RFC 4343 sec 4: "case MUST be preserved on output and preserved when convenient on input."
static void dns_name_store(embed_u8 *work, embed_word idx, const char *text, embed_word text_len)
{
    char *dst = DNS_NAME_AT(work, idx);
    mmgr_buf_zero(dst, DNS_NAME_BYTES);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dst, .at = text, .size = text_len);
}

#if IDEMIP_ENABLE_DNS_PTR
// The name at @p off as a dotted form with a terminator, which @p out has IDEMIP_DNS_NAME_MAX octets for. An octet that
// a dotted form cannot show is no part of a host name: a separator inside a label, a space, a control, a backslash, or
// one past ASCII. A name with one, and the root alone, is FALSE. RFC 1035 sec 4.1.4 has the pointers.
static embed_bool dns_name_read(const embed_u8 *msg, embed_word len, embed_word off, char *out)
{
    embed_word hops = 0;
    embed_word spent = 0;
    while (dns_deref(msg, len, &off, &hops))
    {
        const embed_u8 count = msg[off];
        if (count == 0u)
        {
            if (spent == 0u)
            {
                return EMBED_FALSE;
            }
            out[spent - 1u] = '\0'; // the separator behind the last label
            return EMBED_TRUE;
        }
        if (count > IDEMIP_DNS_LABEL_MAX || (off + 1u + (embed_word)count) > len ||
            (spent + (embed_word)count) > IDEMIP_DNS_NAME_TEXT_MAX)
        {
            return EMBED_FALSE;
        }
        for (embed_u8 i = 0u; i < count; i++)
        {
            const embed_u8 octet = msg[off + 1u + i];
            if (octet <= (embed_u8)' ' || octet > (embed_u8)'~' || octet == (embed_u8)'.' || octet == (embed_u8)'\\')
            {
                return EMBED_FALSE;
            }
            // Explicit cast keeps the value: the test above holds it in ASCII.
            out[spent] = (char)octet;
            spent++;
        }
        out[spent] = '.';
        spent++;
        // Explicit cast narrows an offset that the test above holds in the message.
        off = (embed_word)(off + (1u + (embed_word)count));
    }
    return EMBED_FALSE;
}

// The RDATA of a PTR record. RFC 1035 sec 3.3.12: it is "A <domain-name> which points to some location in the domain
// name space." So the name ends where the RDATA does.
static embed_bool dns_pointed_read(const embed_u8 *msg, embed_word len, embed_word rdata, embed_word rdlen, char *out)
{
    embed_word end = 0;
    return (embed_bool)(dns_name_end(msg, len, rdata, &end) && end == rdata + rdlen &&
                        dns_name_read(msg, len, rdata, out));
}
#endif

// --- the tables ------------------------------------------------------------

// Two names held as dotted forms, compared sec 2.3.3 case insensitively. The region is bounded, so a
// caller's string that never terminates inside it simply does not match.
//
// RFC 4343 sec 3: "the uppercase ASCII letters, MUST match the identical value and also match the corresponding value
// in the inclusive range from 0x61 to 0x7A, the lowercase ASCII letters." RFC 4343 sec 3: "A lookup string octet with a
// lowercase ASCII letter value MUST similarly match the identical value and also match the corresponding value in the
// uppercase ASCII letter range."
static embed_bool dns_held_eq(const char *held, const char *text)
{
    embed_word k = 0;
    // Not measured on the bound: a held name was measured before it was stored, so it spans at most
    // IDEMIP_DNS_NAME_TEXT_MAX octets and its terminator stands inside the region. The bound is
    // written because the region is fixed and the caller's string handed in against it is not.
    while ((k < DNS_NAME_BYTES) && // GCOVR_EXCL_BR_LINE
           (dns_fold((embed_u8)held[k]) == dns_fold((embed_u8)text[k])))
    {
        if (text[k] == '\0')
        {
            return EMBED_TRUE;
        }
        k++;
    }
    return EMBED_FALSE;
}

// The question asking about this name for this type, whatever state it is in, or IDEMIP_DNS_QUERIES.
//
// RFC 1035 sec 7.1: "This structure keeps track of the state of a request if it must wait for answers from foreign name
// servers."
static embed_u8 dns_query_find(embed_u8 *work, const char *text, embed_u16 type)
{
    for (embed_u8 i = 0; i < IDEMIP_DNS_QUERIES; i++)
    {
        const DnsQuery *q = DNS_QUERY_AT(work, i);
        if (q->state == IDEMIP_DNS_QUERY_FREE || q->type != type)
        {
            continue;
        }
        if (dns_held_eq(DNS_NAME_AT(work, i), text))
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_DNS_QUERIES;
}

#if IDEMIP_ENABLE_DNS_PTR
// The place for the name of the PTR question in @p slot, or IDEMIP_DNS_PTRS where the other questions have each one.
static embed_u8 dns_text_row(embed_u8 *work, embed_u8 slot)
{
    for (embed_u8 row = 0u; row < IDEMIP_DNS_PTRS; row++)
    {
        embed_bool held = EMBED_FALSE;
        for (embed_u8 i = 0u; i < IDEMIP_DNS_QUERIES; i++)
        {
            const DnsQuery *const q = DNS_QUERY_AT(work, i);
            // Not measured: with one place, which is the default, no question has another one.
            const embed_bool other = (embed_bool)(i != slot && q->type == (embed_u16)IDEMIP_DNS_TYPE_PTR);
            held |= (embed_bool)(other && q->answer.row == row); // GCOVR_EXCL_BR_LINE
        }
        if (!held)
        {
            return row;
        }
    }
    return (embed_u8)IDEMIP_DNS_PTRS;
}
#endif

// Whether this resolver asks for records of @p type.
// RFC 4213 sec 2.2: "DNS resolver libraries on IPv6/IPv4 nodes MUST be capable of handling both AAAA and A records."
// RFC 4213 sec 2.2: "The applications SHOULD be able to specify whether they want IPv4, IPv6, or both records
// [RFC3493]."
static embed_bool dns_type_ok(embed_u16 type)
{
    return (embed_bool)(type == (embed_u16)IDEMIP_DNS_TYPE_A || type == (embed_u16)IDEMIP_DNS_TYPE_AAAA ||
                        (IDEMIP_ENABLE_DNS_PTR && type == (embed_u16)IDEMIP_DNS_TYPE_PTR));
}

// One question slot and the name region it owns, back to the free state.
static void dns_query_free(embed_u8 *work, embed_u8 i)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = DNS_NAME_AT(work, i), .val = 0, .bytes = DNS_NAME_BYTES);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = DNS_QUERY_AT(work, i), .val = 0, .bytes = EMBED_SIZEOF(DnsQuery));
}

// Whether the question has its end, and its caller did not look it up yet.
static embed_bool dns_has_ended(const DnsQuery *q)
{
    return (embed_bool)(q->state == IDEMIP_DNS_QUERY_DONE || q->state == IDEMIP_DNS_QUERY_FAILED);
}

// The end of a question. Its deadline is now the one of the lookup.
static void dns_ends(embed_u8 *work, DnsQuery *q, IdemIpDnsQueryState state)
{
    q->state = state;
    q->deadline_ms = DNS_IO(work)->now_ms + IDEMIP_DNS_UNREAD_MS;
}

// The slots of the ends that no caller came back for.
static void dns_reclaim(embed_u8 *work)
{
    for (embed_u8 i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        const DnsQuery *const q = DNS_QUERY_AT(work, i);
        if (dns_has_ended(q) && dns_reached(DNS_IO(work)->now_ms, q->deadline_ms))
        {
            dns_query_free(work, i);
        }
    }
}

// The cached answer for this name and type that is still inside its TTL, or IDEMIP_DNS_ENTRIES.
//
// RFC 1123 sec 6.1.3.1: "Stub resolvers MAY implement caching if they choose, but if so, MUST timeout cached
// information."
static embed_u8 dns_cache_find(embed_u8 *work, const char *text, embed_u16 type, embed_u32 now_ms)
{
    for (embed_u8 j = 0; j < IDEMIP_DNS_ENTRIES; j++)
    {
        const DnsEntry *e = DNS_ENTRY_AT(work, j);
        if (e->state == IDEMIP_DNS_ENTRY_FREE || e->type != type || dns_reached(now_ms, e->expire_ms))
        {
            continue;
        }
        if (dns_held_eq(DNS_NAME_AT(work, DNS_ENTRY_NAME_IDX(j)), text))
        {
            return j;
        }
    }
    return (embed_u8)IDEMIP_DNS_ENTRIES;
}

/**
 * The cache slot an answer goes in.
 *
 * RFC 2181 sec 5.4: a response that "would form an RRSet with data in a server's cache" replaces the
 * cached set rather than merging with it, so a slot already holding this name and type is the one
 * taken. Failing that it is a free slot, and failing that the answer closest to expiry.
 */
// The entry of a name and a type, with its time over or not, or IDEMIP_DNS_ENTRIES for none.
static embed_u8 dns_cache_row(embed_u8 *work, const char *text, embed_u16 type)
{
    embed_u8 j = 0u;
    while (j < IDEMIP_DNS_ENTRIES &&
           (DNS_ENTRY_AT(work, j)->state == IDEMIP_DNS_ENTRY_FREE || DNS_ENTRY_AT(work, j)->type != type ||
            !dns_held_eq(DNS_NAME_AT(work, DNS_ENTRY_NAME_IDX(j)), text)))
    {
        j++;
    }
    return j;
}

// RFC 9520 sec 3.2: "resolvers SHOULD implement measures to mitigate resource exhaustion attacks on the failed
// resolution cache."
//
// RFC 9520 sec 5: "Resolvers SHOULD implement measures to protect themselves and bound the amount of memory devoted to
// caching resolution failures."
static embed_u8 dns_cache_slot(embed_u8 *work, const char *text, embed_u16 type, embed_u32 now_ms)
{
    const embed_u8 same = dns_cache_row(work, text, type);
    if (same < IDEMIP_DNS_ENTRIES)
    {
        return same;
    }
    embed_u8 oldest = 0;
    for (embed_u8 j = 0; j < IDEMIP_DNS_ENTRIES; j++)
    {
        const DnsEntry *e = DNS_ENTRY_AT(work, j);
        if (e->state == IDEMIP_DNS_ENTRY_FREE || dns_reached(now_ms, e->expire_ms))
        {
            return j;
        }
        if ((embed_i32)(e->expire_ms - DNS_ENTRY_AT(work, oldest)->expire_ms) < 0)
        {
            oldest = j;
        }
    }
    return oldest;
}

// RFC 1123 sec 6.1.3.3 (4): "All DNS name servers and resolvers SHOULD cache negative responses that
// indicate the specified name, or data of the specified type, does not exist". The slot holds the
// RCODE the server gave, so a repeated lookup is answered here instead of putting the same question
// on the wire again.
//
// RFC 1123 sec 6.1.3.3: "All DNS name servers and resolvers SHOULD cache negative responses that indicate the specified
// name, or data of the specified type, does not exist"
static void dns_cache_absence(embed_u8 *work, const DnsQuery *q, IdemIpDnsEntryState state, embed_u32 ttl_s)
{
    const embed_u32 now_ms = DNS_IO(work)->now_ms;
    const char *name = DNS_NAME_AT(work, q->name);
    embed_u8 j = dns_cache_slot(work, name, q->type, now_ms);
    DnsEntry *e = DNS_ENTRY_AT(work, j);
    embed_word text = 0;
    // Not measured on the bound, for the reason written at dns_held_eq.
    while ((text < (DNS_NAME_BYTES - 1u)) && (name[text] != '\0')) // GCOVR_EXCL_BR_LINE
    {
        text++;
    }
    mmgr_buf_zero(e, EMBED_SIZEOF(*e));
    e->expire_ms = now_ms + (ttl_s * IDEMIP_DNS_MS_PER_S);
    e->ttl_s = ttl_s;
    e->type = q->type;
    e->name = (embed_u8)DNS_ENTRY_NAME_IDX(j);
    e->state = state;
    // Explicit cast narrows the RCODE to the octet that an entry has for it.
    e->rcode = (embed_u8)q->rcode;
    dns_name_store(work, DNS_ENTRY_NAME_IDX(j), name, text);
}

// The next server at or after @p from that set_server filled, or IDEMIP_DNS_SERVERS when the table
// is empty.
static embed_u8 dns_server_used_from(embed_u8 *work, embed_u8 from)
{
    for (embed_u8 k = 0; k < IDEMIP_DNS_SERVERS; k++)
    {
        embed_u8 i = (embed_u8)((from + k) & (embed_u8)(IDEMIP_DNS_SERVERS - 1u));
        if (DNS_SERVER_AT(work, i)->used)
        {
            return i;
        }
    }
    return (embed_u8)IDEMIP_DNS_SERVERS;
}

EMBED_STATIC_ASSERT((IDEMIP_DNS_SERVERS & (IDEMIP_DNS_SERVERS - 1u)) == 0u,
                    "IDEMIP_DNS_SERVERS must be a power of two: the walk wraps with an AND, never a modulo");

/**
 * The TTL an answer is held for.
 *
 * RFC 2181 sec 8: a TTL is "an unsigned number, with a minimum value of 0, and a maximum value of
 * 2147483647", and "Implementations should treat TTL values received with the most significant bit
 * set as if the entire value received was zero". A larger value than the ceiling becomes the ceiling,
 * which the same section permits.
 */
static embed_u32 dns_ttl_clamp(embed_u32 raw)
{
    if ((raw & IDEMIP_DNS_TTL_SIGN) != 0u)
    {
        return 0u;
    }
    return (raw > IDEMIP_DNS_TTL_MAX_S) ? (embed_u32)IDEMIP_DNS_TTL_MAX_S : raw;
}

/**
 * Move a question on after a try that produced no answer.
 *
 * RFC 1035 sec 4.2.1: "The client should try other servers and server addresses before repeating a
 * query to a specific address of a server", so the next server the table holds is taken and a try is
 * counted only once the walk has come back round to where it started. The question lands in
 * IDEMIP_DNS_QUERY_NEW, which is the state build sends, or in IDEMIP_DNS_QUERY_FAILED once the
 * configured tries are spent.
 */
// RFC 9520 sec 3.2: "Resolvers MUST implement a cache for resolution failures."
// RFC 9520 sec 3.2: "Resolvers SHOULD employ an exponential or linear backoff algorithm to increase the cache duration
// for persistent resolution failures."
// RFC 1123 sec 6.1.3.3: "All DNS name servers and resolvers SHOULD cache temporary failures, with a timeout period of
// the order of minutes."
//
// RFC 9520 sec 3.2: "Resolvers MUST cache resolution failures for at least 1 second."
// RFC 9520 sec 3.2: "The minimum cache duration SHOULD be configurable by the operator."
static void dns_cache_failure(embed_u8 *work, const DnsQuery *q)
{
    const embed_u8 row = dns_cache_row(work, DNS_NAME_AT(work, q->name), q->type);
    embed_u32 ttl_s = IDEMIP_DNS_FAIL_TTL_S;
    if (row < IDEMIP_DNS_ENTRIES)
    {
        const DnsEntry *const e = DNS_ENTRY_AT(work, row);
        if (e->state == IDEMIP_DNS_ENTRY_FAILED)
        {
            ttl_s = (e->ttl_s < (IDEMIP_DNS_FAIL_TTL_MAX_S >> 1)) ? (e->ttl_s << 1) : IDEMIP_DNS_FAIL_TTL_MAX_S;
        }
        else if (!dns_reached(DNS_IO(work)->now_ms, e->expire_ms))
        {
            return; // an answer inside its time stays
        }
    }
    dns_cache_absence(work, q, IDEMIP_DNS_ENTRY_FAILED, ttl_s);
}

// RFC 1123 sec 6.1.3.1: "the stub resolver MUST be capable of directing its requests to redundant recursive name
// servers."
//
// RFC 1123 sec 6.1.3.3: "and MUST impose finite bounds on the resources consumed to respond to a single request."
// RFC 1123 sec 6.1.3.7: "DNS name servers and resolvers MUST continue to provide service for the reachable part of the
// name space, while giving temporary failures for the rest."
// RFC 1035 sec 7.1: "The amount of work which a resolver will do in response to a client request must be limited"
static void dns_advance(embed_u8 *work, DnsQuery *q)
{
    const DnsCtx *ctx = DNS_CTX(work);
    embed_u8 next = dns_server_used_from(work, (embed_u8)((q->server + 1u) & (embed_u8)(IDEMIP_DNS_SERVERS - 1u)));
    // The table can lose its servers while the question is out. A build then waits for one.
    if ((next >= IDEMIP_DNS_SERVERS) || (next <= q->server))
    {
        q->retries++;
    }
    if (q->retries >= ctx->cfg->retries)
    {
        // RFC 1123 sec 6.1.3.3 (2): "After a query has been retransmitted several times without a
        // response, an implementation MUST give up and return a soft error to the application." The
        // mark separates this from a question a server answered negatively, which FAILED also names.
        dns_cache_failure(work, q);
        dns_ends(work, q, IDEMIP_DNS_QUERY_FAILED);
        q->gave_up = EMBED_TRUE;
        return;
    }
    if (next < IDEMIP_DNS_SERVERS)
    {
        q->server = next;
    }
    q->state = IDEMIP_DNS_QUERY_NEW;
}

// --- the entries -----------------------------------------------------------

// Every byte of the borrow, the operand block included, which leaves every query and every cached
// answer at state zero: free.
void idemip_dns_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_DNS_BORROW);
    DNS_CTX(work)->ready = DNS_READY;
    DNS_IO(work)->status = IDEMIP_OK;
}

void idemip_dns_bind(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    io->status = IDEMIP_ERR;
    const IdemIpDnsCfg *cfg = io->bind_args.cfg;
    if (cfg == EMBED_NULL || cfg->netif >= IDEMIP_NETIF_COUNT || cfg->retries == 0u ||
        cfg->retries > IDEMIP_DNS_TRIES_MAX)
    {
        return;
    }
    DnsCtx *ctx = DNS_CTX(work);
    ctx->cfg = cfg;
    ctx->first = 0u;
    io->status = IDEMIP_OK;
}

// A failure is a result of the servers that the table had, so a change of the table ends each one.
static void dns_forget_failures(embed_u8 *work)
{
    for (embed_u8 j = 0u; j < IDEMIP_DNS_ENTRIES; j++)
    {
        DnsEntry *const e = DNS_ENTRY_AT(work, j);
        if (e->state == IDEMIP_DNS_ENTRY_FAILED)
        {
            mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        }
    }
}

// An IPv4 server occupies the first IDEMIP_DNS_A_RDLEN octets of the entry and an IPv6 one all
// IDEMIP_DNS_ADDR_LEN of them, so the entry is zeroed first and the rest of it stays zero.
void idemip_dns_set_server(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    DnsCtx *ctx = DNS_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->cfg == EMBED_NULL)
    {
        return;
    }
    const DnsServerArgs *a = &io->server_args;
    if (a->addr == EMBED_NULL || a->index >= IDEMIP_DNS_SERVERS)
    {
        return;
    }
    DnsServer *s = DNS_SERVER_AT(work, a->index);
    mmgr_buf_zero(s, EMBED_SIZEOF(*s));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = s->addr, .at = a->addr,
               .size = a->ipv6 ? (embed_word)IDEMIP_DNS_ADDR_LEN : (embed_word)IDEMIP_DNS_A_RDLEN);
    s->zone = a->zone;
    s->port = (embed_u16)((a->port != 0u) ? a->port : IDEMIP_DNS_PORT);
    s->ipv6 = a->ipv6;
    s->used = EMBED_TRUE;
    ctx->first = 0u;
    dns_forget_failures(work);
    io->status = IDEMIP_OK;
}

void idemip_dns_forget_servers(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *const io = DNS_IO(work);
    io->status = IDEMIP_ERR;
    if (DNS_CTX(work)->cfg == EMBED_NULL)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_DNS_OFF_SERVERS, .val = 0,
               .bytes = (embed_word)IDEMIP_DNS_SERVERS << IDEMIP_DNS_SERVER_ENTRY_SHIFT);
    DNS_CTX(work)->first = 0u;
    dns_forget_failures(work);
    io->status = IDEMIP_OK;
}

/**
 * Register one question, or hand back the slot one just like it already occupies.
 *
 * RFC 5452 sec 5: an attacker gains "if it can force the target resolver to have multiple equivalent
 * (identical QNAME, QTYPE, and QCLASS) outstanding queries at any one time to the same authoritative
 * server", so a second ask for a question already on the wire returns that slot and draws nothing.
 * A slot whose exchange finished is asked again with the new ID and port.
 */
// Whether a name is one of the link-local addresses of IPv4. @p text is its length, and a dot can be the last octet.
static embed_bool dns_is_link_local(const char *name, embed_word text)
{
    static const char domain[] = "254.169.in-addr.arpa";
    const embed_word len = EMBED_SIZEOF(domain) - 1u;
    if (text < len)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows a length of 1 or more less one point.
    const embed_word end = (embed_word)(text - ((name[text - 1u] == '.') ? 1u : 0u));
    if (end < len || (end > len && name[end - len - 1u] != '.'))
    {
        return EMBED_FALSE;
    }
    embed_word at = 0u;
    // Explicit casts read each letter as an octet.
    while (at < len && dns_fold((embed_u8)name[end - len + at]) == (embed_u8)domain[at])
    {
        at++;
    }
    return (embed_bool)(at == len);
}

// The ID of a new question: the one that the caller drew, or the next one that no question in flight has.
//
// RFC 7766 sec 6.2.1: "clients MUST NOT reuse the DNS Message ID of an in-flight query on that connection in order to
// avoid Message ID collisions."
static embed_u16 dns_own_id(embed_u8 *work, embed_u16 drawn)
{
    embed_u16 id = drawn;
    embed_u8 i = 0u;
    while (i < IDEMIP_DNS_QUERIES)
    {
        const DnsQuery *const q = DNS_QUERY_AT(work, i);
        const embed_bool out = (embed_bool)(q->state == IDEMIP_DNS_QUERY_NEW || q->state == IDEMIP_DNS_QUERY_SENT);
        const embed_bool taken = (embed_bool)(out && q->id == id);
        // Explicit casts keep the ID in its 16 bits and the index in its 8. A new ID starts the walk again.
        id = (embed_u16)(taken ? id + 1u : id);
        i = (embed_u8)(taken ? 0u : i + 1u);
    }
    return id;
}

// RFC 3927 sec 1.4: "DNS clients MUST NOT send DNS queries for any name that falls within the "254.169.in-addr.arpa."
// domain."
//
// RFC 1123 sec 6.1.3.1: "A name resolver SHOULD be able to multiplex concurrent requests if the host supports
// concurrent processes."
// RFC 1035 sec 7.1: "Since a resolver must be able to multiplex multiple requests if it is to perform its function
// efficiently"
static void dns_query_register(embed_u8 *work)
{
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    const DnsQueryArgs *a = &io->query_args;
    embed_word text = 0;

    io->query = (embed_u8)IDEMIP_DNS_QUERIES;
    if (!dns_type_ok(a->type))
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // RFC 5452 sec 9.2: a source port comes "from the range of available ports (53, or 1024 and above)".
    if ((a->src_port != (embed_u16)IDEMIP_DNS_PORT) && (a->src_port < IDEMIP_DNS_SRC_PORT_MIN))
    {
        io->status = IDEMIP_ERR;
        return;
    }
    if (!dns_text_wire_len(a->name, EMBED_NULL, &text))
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // RFC 3927 sec 1.4: "DNS clients MUST NOT send DNS queries for any name that falls within the
    // "254.169.in-addr.arpa." domain."
    if (dns_is_link_local(a->name, text))
    {
        io->status = IDEMIP_ERR;
        return;
    }

    dns_reclaim(work);
    embed_u8 slot = dns_query_find(work, a->name, a->type);
    if (slot < IDEMIP_DNS_QUERIES)
    {
        const DnsQuery *held = DNS_QUERY_AT(work, slot);
        if ((held->state == IDEMIP_DNS_QUERY_NEW) || (held->state == IDEMIP_DNS_QUERY_SENT))
        {
            io->query = slot;
            io->xid = held->id;
            io->src_port = held->src_port;
            io->status = IDEMIP_OK;
            return;
        }
    }
    else
    {
        for (embed_u8 i = 0; i < IDEMIP_DNS_QUERIES; i++)
        {
            if (DNS_QUERY_AT(work, i)->state == IDEMIP_DNS_QUERY_FREE)
            {
                slot = i;
                break;
            }
        }
    }
    if (slot >= IDEMIP_DNS_QUERIES)
    {
        // Each slot holds a question that is out, or an end that its caller did not read or cancel yet. Such an end
        // frees its slot after IDEMIP_DNS_UNREAD_MS, so this is BUSY and not ERR.
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_u8 row = 0u;
#if IDEMIP_ENABLE_DNS_PTR
    if (a->type == (embed_u16)IDEMIP_DNS_TYPE_PTR)
    {
        row = dns_text_row(work, slot);
        if (row >= IDEMIP_DNS_PTRS)
        {
            io->status = IDEMIP_BUSY; // the question that has the place gives it back as a slot
            return;
        }
    }
#endif

    DnsQuery *q = DNS_QUERY_AT(work, slot);
    mmgr_buf_zero(q, EMBED_SIZEOF(*q));
    q->answer.row = row;
    q->id = dns_own_id(work, a->xid);
    q->src_port = a->src_port;
    q->type = a->type;
    q->qclass = (embed_u16)IDEMIP_DNS_CLASS_IN;
    q->name = slot;
    q->server = ctx->first;
    q->state = IDEMIP_DNS_QUERY_NEW;
    dns_name_store(work, slot, a->name, text);

    io->query = slot;
    io->xid = q->id;
    io->src_port = q->src_port;
    io->status = IDEMIP_OK;
}

void idemip_dns_query(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dns_query_register(work);
}

// Report a row of addresses, which has one or more.
static void dns_report(DnsIo *io, const embed_u8 *row, embed_u8 count, embed_bool more)
{
    io->addrs = row;
    io->count = count;
    io->more = more;
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = io->addr, .src = row, .bytes = EMBED_SIZEOF(io->addr));
}

// The question of a lookup. One that has its end gives its slot back. Where the cache has no answer, the end itself is
// the result: an answer for one transaction, or no record of the type. An answer that left the cache since is none.
static void dns_lookup_ended(embed_u8 *work, embed_u8 query, embed_bool cached)
{
    DnsIo *const io = DNS_IO(work);
    const DnsQuery *const q = DNS_QUERY_AT(work, query);
    if (!dns_has_ended(q))
    {
        return;
    }
    if (!cached && q->state == IDEMIP_DNS_QUERY_FAILED)
    {
        io->status = IDEMIP_ERR;
    }
    if (!cached && q->once)
    {
        if (q->answer.count != 0u)
        {
            dns_report(io, DNS_ADDRS_AT(work, query), q->answer.count, q->answer.more);
        }
        io->type = q->type;
        io->ipv6 = (embed_bool)(q->type == (embed_u16)IDEMIP_DNS_TYPE_AAAA);
        io->text = (q->type == (embed_u16)IDEMIP_DNS_TYPE_PTR) ? DNS_TEXT_AT(work, q->answer.row) : EMBED_NULL;
        io->status = IDEMIP_OK;
    }
    dns_query_free(work, query);
}

// RFC 1035 sec 2.3.3, a cached answer matched on a case-insensitive name and its TYPE. A name that is
// not cached is BUSY, so a caller polls; io->query names the question working on it, or
// IDEMIP_DNS_QUERIES when nobody asked.
//
// RFC 9520 sec 3.2: "the resolver MUST NOT send any corresponding outgoing queries until after the cache entries
// expire."
static void dns_lookup_cached(embed_u8 *work)
{
    DnsIo *io = DNS_IO(work);
    const DnsLookupArgs *a = &io->lookup_args;

    mmgr_buf_zero(io->addr, EMBED_SIZEOF(io->addr));
    io->ipv6 = EMBED_FALSE;
    io->type = 0u;
    io->ttl_s = 0u;
    io->rcode = 0u;
    io->failed = EMBED_FALSE;
    io->text = EMBED_NULL;
    io->addrs = EMBED_NULL;
    io->count = 0u;
    io->more = EMBED_FALSE;
    io->query = (embed_u8)IDEMIP_DNS_QUERIES;
    io->status = IDEMIP_ERR;
    if (a->name == EMBED_NULL || a->name[0] == '\0')
    {
        return;
    }
    io->status = IDEMIP_BUSY;

    embed_u8 pending = dns_query_find(work, a->name, a->type);
    if (pending < IDEMIP_DNS_QUERIES)
    {
        io->query = pending;
        io->rcode = DNS_QUERY_AT(work, pending)->rcode;
        // RFC 1123 sec 6.1.3.3 (2): "After a query has been retransmitted several times without a
        // response, an implementation MUST give up and return a soft error to the application." ERR
        // is that error, and the slot goes back so the table is not held by a question nothing will
        // answer. Without this the caller sees the same BUSY a question still in flight gives.
        if (DNS_QUERY_AT(work, pending)->gave_up)
        {
            io->failed = EMBED_TRUE;
            dns_query_free(work, pending);
            io->status = IDEMIP_ERR;
            return;
        }
    }

    embed_u8 j = dns_cache_find(work, a->name, a->type, io->now_ms);
    embed_bool usable = (embed_bool)!a->fresh;
    if (pending < IDEMIP_DNS_QUERIES)
    {
        // A fresh lookup has the address that its own question put in the cache, and no other one.
        const DnsQuery *const q = DNS_QUERY_AT(work, pending);
        usable = (embed_bool)(usable || (q->state == IDEMIP_DNS_QUERY_DONE && !q->once));
        dns_lookup_ended(work, pending, (embed_bool)(j < IDEMIP_DNS_ENTRIES && usable));
    }
    if (j >= IDEMIP_DNS_ENTRIES || (!usable && DNS_ENTRY_AT(work, j)->state == IDEMIP_DNS_ENTRY_VALID))
    {
        return;
    }
    const DnsEntry *e = DNS_ENTRY_AT(work, j);
    io->type = e->type;
    io->ttl_s = e->ttl_s;
    // A cached negative answers the lookup without a question going out again: the name, or data of
    // the type, does not exist, which is not an address to hand back. A cached failure does the same.
    if (e->state != IDEMIP_DNS_ENTRY_VALID)
    {
        io->failed = (embed_bool)(e->state == IDEMIP_DNS_ENTRY_FAILED);
        io->rcode = e->rcode;
        io->status = IDEMIP_ERR;
        return;
    }
    dns_report(io, DNS_ADDRS_AT(work, DNS_ENTRY_NAME_IDX(j)), e->count, e->more);
    io->ipv6 = e->ipv6;
    io->status = IDEMIP_OK;
}

void idemip_dns_lookup(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dns_lookup_cached(work);
}

/**
 * Write the RFC 1035 sec 4.1.1 header and the sec 4.1.2 question of one registered slot.
 *
 * QR is zero and the Opcode is QUERY. RD is set, which sec 4.1.1 says "directs the name server to
 * pursue the query recursively", the only way a stub resolver gets an answer. QDCOUNT is one and the
 * other three counts are zero, since a query carries no records.
 *
 * RFC 1123 sec 6.1.2.2: "if the requestor is only interested in Internet data types, QCLASS=IN MUST be used."
 *
 * RFC 1123 sec 6.1.2.3: "Unused fields in a query or response message MUST be zero."
 *
 * RFC 1123 sec 6.1.3.3: "The resolver MUST implement retransmission controls to insure that it does not waste
 * communication bandwidth,"
 *
 * RFC 6891 sec 6.2.3: "The requestor SHOULD place a value in this field that it can actually receive."
 *
 * RFC 6891 sec 6.2.3: "a requestor SHOULD NOT choose a value that will cause fragmentation."
 *
 * RFC 6891 sec 6.2.3: "Implementations SHOULD use their largest configured or implemented values as a starting point in
 * an EDNS transaction in the absence of previous knowledge about the destination server."
 *
 * RFC 7050 sec 3: "a node MUST set the 'Checking Disabled (CD)' bit to zero"
 *
 * RFC 1035 sec 2.3: "he must observe these conventions in ALL behavior observed from other hosts."
 *
 * RFC 1035 sec 7.2: "in this case an expected round trip time of 5-10 seconds should be the worst case"
 */
static void dns_build_query(embed_u8 *work)
{
    DnsIo *io = DNS_IO(work);
    const DnsBuildArgs *a = &io->build_args;

    if (a->out == EMBED_NULL || a->query >= IDEMIP_DNS_QUERIES)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    DnsQuery *q = DNS_QUERY_AT(work, a->query);
    if (q->state != IDEMIP_DNS_QUERY_NEW)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    embed_u8 si = dns_server_used_from(work, q->server);
    if (si >= IDEMIP_DNS_SERVERS || (q->tcp && io->tcp_busy))
    {
        // DHCP option 6 or an RFC 8106 RDNSS option may still fill the table, so an empty one is BUSY. So is a
        // connection with no room.
        io->status = IDEMIP_BUSY;
        return;
    }
    q->server = si;

    // The measure is made again here because the two lengths it reports are what the question is
    // written from, and it is not measured: dns_query_register makes the same call on the caller's
    // name and refuses a slot to anything it turns down, so a stored name has already passed it.
    const char *name = DNS_NAME_AT(work, a->query);
    embed_word wire = 0;
    embed_word text = 0;
    if (!dns_text_wire_len(name, &wire, &text)) // GCOVR_EXCL_BR_LINE
    {
        // GCOVR_EXCL_START
        io->status = IDEMIP_ERR;
        return;
        // GCOVR_EXCL_STOP
    }
    // RFC 6891 sec 6.1.1: the OPT record goes in "the additional data section of a request".
    const embed_bool edns = (embed_bool)(IDEMIP_ENABLE_DNS_EDNS && !q->plain);
    // Explicit cast narrows the octets of a question, 282 at most.
    embed_word need = (embed_word)((embed_u32)IDEMIP_DNS_HDR_LEN + wire + (embed_word)IDEMIP_DNS_QFIXED_LEN +
                                   (edns ? IDEMIP_DNS_OPT_LEN : 0u));
    // Not measured on the second: sec 3.1 bounds a name at IDEMIP_DNS_NAME_WIRE_MAX octets, so the
    // largest question this can need is 282 and sec 4.2.1's 512 is not reachable from here. It is
    // written because the question is what the datagram carries and sec 4.2.1's bound is on that.
    // Over TCP, sec 4.2.2 puts the length field in front of the message.
    const embed_word frame = q->tcp ? (embed_word)IDEMIP_DNS_TCP_LEN_FIELD : 0u;
    if ((a->cap < frame + need) || (need > IDEMIP_DNS_MSG_MAX)) // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_ERR;
        return;
    }
    if (q->tcp)
    {
        // Explicit cast narrows the length, which the bound above holds under IDEMIP_DNS_MSG_MAX.
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = a->out, .val = (embed_u16)need, .width = MMGR_ENDIAN_16);
    }

    embed_u8 *out = a->out + frame;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DNS_HDR_OFF_ID, .val = q->id,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DNS_HDR_OFF_FLAGS,
               .val = (embed_u16)(((embed_u16)IDEMIP_DNS_OPCODE_QUERY << IDEMIP_DNS_OPCODE_SHIFT) | IDEMIP_DNS_FLAG_RD),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DNS_HDR_OFF_QDCOUNT, .val = 1u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DNS_HDR_OFF_ANCOUNT, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DNS_HDR_OFF_NSCOUNT, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DNS_HDR_OFF_ARCOUNT, .val = edns ? 1u : 0u,
               .width = MMGR_ENDIAN_16);

    // sec 4.1.2 QNAME: "each label consists of a length octet followed by that number of octets", and
    // "The domain name terminates with the zero length octet for the null label of the root."
    embed_word at = IDEMIP_DNS_HDR_LEN;
    embed_word k = 0;
    while (k < text)
    {
        embed_word label = 0;
        while (((k + label) < text) && (name[k + label] != '.'))
        {
            label++;
        }
        // Not measured: dns_text_wire_len refuses an empty label where the name is taken in, and it
        // reports a length that stops at the separator standing for the root, so the walk never
        // arrives at a run of no characters. The arm is written because a walk that counts to a
        // separator must say what it does when there is nothing before one.
        if (label == 0u) // GCOVR_EXCL_BR_LINE
        {
            break; // GCOVR_EXCL_LINE
        }
        out[at] = (embed_u8)label;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + at + 1u, .at = name + k, .size = label);
        // Explicit cast narrows an offset in a question of 282 octets at most.
        at = (embed_word)(at + (1u + label));
        k += label;
        // Not measured on the second: the label above ran to the separator or to the end of the
        // dotted form, so a walk that has not finished stands on a separator. It is written because
        // the step over one must not run off the end of a form that finished on a label.
        if ((k < text) && (name[k] == '.')) // GCOVR_EXCL_BR_LINE
        {
            k++;
        }
    }
    out[at] = 0u;
    at++;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DNS_RR_OFF_TYPE, .val = q->type,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DNS_RR_OFF_CLASS, .val = q->qclass,
               .width = MMGR_ENDIAN_16);
    at += IDEMIP_DNS_QFIXED_LEN;
    if (edns)
    {
        // RFC 6891 sec 6.1.2: NAME "MUST be 0 (root domain)", TYPE is OPT, CLASS is the "requestor's UDP
        // payload size", and the TTL holds the EXTENDED-RCODE, the VERSION, DO and Z. A request has no
        // RCODE to extend, this resolver asks for no DNSSEC data, and sec 6.1.4 sets Z to zero, so the
        // TTL is the VERSION alone. The question carries no options, so RDLEN is zero.
        out[at] = 0u;
        at++;
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DNS_RR_OFF_TYPE,
                   .val = (embed_u16)IDEMIP_DNS_TYPE_OPT, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DNS_RR_OFF_CLASS,
                   .val = (embed_u16)IDEMIP_DNS_EDNS_UDP_SIZE, .width = MMGR_ENDIAN_16);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DNS_RR_OFF_TTL,
                   .val = (embed_u32)IDEMIP_DNS_EDNS_VERSION << 16, .width = MMGR_ENDIAN_32);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DNS_RR_OFF_RDLENGTH, .val = 0u,
                   .width = MMGR_ENDIAN_16);
        at += IDEMIP_DNS_RR_FIXED_LEN;
    }
    q->edns = edns;

    const DnsServer *s = DNS_SERVER_AT(work, si);
    io->len = frame + at;
    io->tcp = q->tcp;
    io->edns = edns;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->dst, .at = s->addr, .size = EMBED_SIZEOF(io->dst));
    io->dst_zone = s->zone;
    io->dst_port = s->port;
    io->ipv6 = s->ipv6;
    io->src_port = q->src_port;
    io->xid = q->id;
    io->type = q->type;
    io->query = a->query;

    // RFC 5452 sec 9.1 matches a response's destination against this, so it is recorded as the
    // datagram leaves rather than looked up when one arrives.
    q->local_set = EMBED_FALSE;
    if (a->src != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = q->local, .at = a->src,
                   .size = s->ipv6 ? (embed_word)IDEMIP_DNS_ADDR_LEN : (embed_word)IDEMIP_DNS_A_RDLEN);
        q->local_set = EMBED_TRUE;
    }

    q->state = IDEMIP_DNS_QUERY_SENT;
    // RFC 1123 sec 6.1.3.3 (5): "the retry interval SHOULD be constrained by an exponential backoff
    // algorithm, and SHOULD also have upper and lower bounds." The interval doubles with each try, and dns.h has the
    // interval of the last one within IDEMIP_DNS_RETRY_MAX_MS.
    q->deadline_ms = io->now_ms + ((embed_u32)IDEMIP_DNS_RETRY_MS << q->retries);
    io->status = IDEMIP_OK;
}

void idemip_dns_build(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    io->len = 0;
    io->tcp = EMBED_FALSE;
    io->edns = EMBED_FALSE;
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dns_build_query(work);
}

/**
 * The question slot a received message answers, or IDEMIP_DNS_QUERIES.
 *
 * RFC 5452 sec 9.1 requires a match on the response's source address against the question's
 * destination, its destination address against the question's source address, its source and
 * destination ports, the query ID, the query name, and the query class and type. Each is tested here;
 * the question's own destination address is the server entry it was sent to, and its source address
 * is the one build recorded.
 *
 * A response answers only a question sent over the same transport. Over TCP, RFC 7766 sec 7 says
 * "clients MUST match responses to outstanding queries on the same TCP connection using the Message
 * ID", and "the client MUST match the QNAME, QCLASS, and QTYPE fields". The connection holds the
 * local port, so the question's source port is not compared.
 *
 * RFC 7766 sec 7: "Stub and recursive resolvers MUST be able to process responses that arrive in a different order than
 * that in which the requests were sent, regardless of the transport protocol in use."
 */
static embed_u8 dns_match(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    const DnsIo *io = DNS_IO(work);
    const DnsInputArgs *a = &io->input_args;
    // Explicit cast narrows the read to its width.
    embed_u16 id = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DNS_HDR_OFF_ID,
                                         .width = MMGR_ENDIAN_16);

    for (embed_u8 i = 0; i < IDEMIP_DNS_QUERIES; i++)
    {
        const DnsQuery *q = DNS_QUERY_AT(work, i);
        if (q->state != IDEMIP_DNS_QUERY_SENT || q->id != id || q->tcp != a->tcp ||
            (!a->tcp && q->src_port != a->dst_port))
        {
            continue;
        }
        // Not measured: a question reaches the sent state through idemip_dns_build, which answers BUSY
        // rather than sending when dns_server_used_from finds none, so a sent question has a server.
        // The test is written because the index is read out of the slot and used to index the table.
        if (q->server >= IDEMIP_DNS_SERVERS) // GCOVR_EXCL_BR_LINE
        {
            continue; // GCOVR_EXCL_LINE
        }
        const DnsServer *s = DNS_SERVER_AT(work, q->server);
        // The table can lose the server while the question is out, and no one answers for it then.
        if (!s->used || s->ipv6 != a->ipv6 || s->port != a->src_port)
        {
            continue;
        }
        embed_word alen = a->ipv6 ? (embed_word)IDEMIP_DNS_ADDR_LEN : (embed_word)IDEMIP_DNS_A_RDLEN;
        if (!idemip_bytes_eq(s->addr, a->src, alen))
        {
            continue;
        }
        // sec 9.1: "Destination address against query source address". A datagram addressed to
        // another of this host's addresses answers no question this host asked.
        if (q->local_set && a->dst != EMBED_NULL && !idemip_bytes_eq(q->local, a->dst, alen))
        {
            continue;
        }
        // The echoed question: its QNAME, then the QTYPE and QCLASS behind it (sec 4.1.2).
        embed_word qend = 0;
        if (!dns_name_eq_text(msg, len, IDEMIP_DNS_HDR_LEN, DNS_NAME_AT(work, i)))
        {
            continue;
        }
        // Not measured on the first: the comparison above walked this same name to its end and
        // moved to the next question when it could not, so the walk here is over octets already read.
        // It is written because the offset it reports is where the fixed fields are taken from.
        if (!dns_name_end(msg, len, IDEMIP_DNS_HDR_LEN, &qend) || // GCOVR_EXCL_BR_LINE
            ((qend + IDEMIP_DNS_QFIXED_LEN) > len))
        {
            continue;
        }
        // Explicit cast narrows the read to its width.
        if (((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + qend + IDEMIP_DNS_RR_OFF_TYPE,
                                   .width = MMGR_ENDIAN_16) != q->type) ||
            ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + qend + IDEMIP_DNS_RR_OFF_CLASS,
                                   .width = MMGR_ENDIAN_16) != q->qclass))
        {
            continue;
        }
        return i;
    }
    return (embed_u8)IDEMIP_DNS_QUERIES;
}

// Whether the RDATA of a record of @p type can have @p rdlen octets.
static embed_bool dns_rdlen_ok(embed_u16 type, embed_word rdlen)
{
    if (type == (embed_u16)IDEMIP_DNS_TYPE_PTR)
    {
        return (embed_bool)(rdlen != 0u);
    }
    return (embed_bool)(rdlen == ((type == (embed_u16)IDEMIP_DNS_TYPE_AAAA) ? (embed_word)IDEMIP_DNS_AAAA_RDLEN
                                                                            : (embed_word)IDEMIP_DNS_A_RDLEN));
}

// The answer of one record, to @p out. FALSE for a PTR record whose name is no host name.
static embed_bool dns_rdata_read(const embed_u8 *msg, embed_word len, embed_word rdata, embed_word rdlen,
                                 embed_u16 type, embed_u8 *out)
{
#if IDEMIP_ENABLE_DNS_PTR
    if (type == (embed_u16)IDEMIP_DNS_TYPE_PTR)
    {
        return dns_pointed_read(msg, len, rdata, rdlen, (char *)out);
    }
#endif
    (void)len;
    (void)type;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out, .at = msg + rdata, .size = rdlen);
    return EMBED_TRUE;
}

/**
 * Read the answer section for the address the question asked about.
 *
 * The name of interest starts as the echoed QNAME and a CNAME whose owner is that name moves it to
 * the RDATA name, which is RFC 1035 sec 3.3.1's alias. A record whose owner is not the name of
 * interest is skipped, which is RFC 5452 sec 6's "only accept data if it is part of the domain for
 * which the query was intended". The TTL reported is the lowest over the matching records, which RFC
 * 2181 sec 5.2 requires of a client seeing an RRSet with differing TTLs.
 *
 * The section is walked once forward, so an alias record stands before the record it names. The answer goes to
 * @p taken: each address that it has room for, or the name of the first good PTR record.
 *
 * RFC 1123 sec 6.1.4.2: "the basic interface MUST support a request for all information of a specific type and class
 * associated with a specific name,"
 */
static void dns_answers_read(const embed_u8 *msg, embed_word len, embed_word at, embed_u16 ancount, embed_u16 type,
                             DnsTaken *taken)
{
    embed_word interest = IDEMIP_DNS_HDR_LEN;

    for (embed_u16 n = 0; n < ancount; n++)
    {
        embed_word owner = at;
        embed_word fixed = 0;
        // Not measured: dns_opt_read went over each record to its end before this. The test is written because each
        // offset below comes from the message.
        if (!dns_name_end(msg, len, owner, &fixed) || ((fixed + IDEMIP_DNS_RR_FIXED_LEN) > len)) // GCOVR_EXCL_BR_LINE
        {
            return; // GCOVR_EXCL_LINE
        }
        // Explicit cast narrows the read to its width.
        embed_u16 rtype = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                .src = msg + fixed + IDEMIP_DNS_RR_OFF_TYPE, .width = MMGR_ENDIAN_16);
        // Explicit cast narrows the read to its width.
        embed_u16 rclass = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                 .src = msg + fixed + IDEMIP_DNS_RR_OFF_CLASS, .width = MMGR_ENDIAN_16);
        // Explicit cast narrows the read to its width.
        embed_u32 rttl = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                               .src = msg + fixed + IDEMIP_DNS_RR_OFF_TTL, .width = MMGR_ENDIAN_32);
        // Explicit cast narrows the read to its width.
        embed_word rdlen = (embed_word)(embed_u16)EMBED_CALL(
            magna_extremitas.rd, EndianCfg, .src = msg + fixed + IDEMIP_DNS_RR_OFF_RDLENGTH, .width = MMGR_ENDIAN_16);
        embed_word rdata = fixed + IDEMIP_DNS_RR_FIXED_LEN;
        if ((rdata + rdlen) > len) // GCOVR_EXCL_BR_LINE
        {
            return; // GCOVR_EXCL_LINE
        }
        at = rdata + rdlen;

        if ((rclass == (embed_u16)IDEMIP_DNS_CLASS_IN) && dns_name_eq_wire(msg, len, owner, interest))
        {
            if (rtype == type && dns_rdlen_ok(type, rdlen))
            {
                const embed_u32 clamped = dns_ttl_clamp(rttl);
                taken->ttl = (taken->count == 0u || clamped < taken->ttl) ? clamped : taken->ttl;
                const embed_bool full = (embed_bool)(taken->count == taken->room);
                const embed_bool read =
                    (embed_bool)(!full &&
                                 dns_rdata_read(msg, len, rdata, rdlen, type,
                                                taken->out + ((embed_word)taken->count * IDEMIP_DNS_ADDR_LEN)));
                taken->more = (embed_bool)(taken->more || full);
                taken->count = (embed_u8)(taken->count + (read ? 1u : 0u));
            }
            else if ((rtype == (embed_u16)IDEMIP_DNS_TYPE_CNAME) && (taken->count == 0u) && (rdlen != 0u))
            {
                interest = rdata; // sec 3.3.1: the RDATA of a CNAME is one domain name
            }
        }
    }
}

// Steps over the RFC 1035 sec 4.1.3 record at @p at, and reports the offset of its fixed fields. A
// record that runs past the message is FALSE.
static embed_bool dns_record_skip(const embed_u8 *msg, embed_word len, embed_word *at, embed_word *fixed)
{
    if (!dns_name_end(msg, len, *at, fixed) || ((*fixed + IDEMIP_DNS_RR_FIXED_LEN) > len))
    {
        return EMBED_FALSE;
    }
    // The length has 16 bits, so the end of the record can pass 65535. Explicit casts change the width of the offset,
    // and narrow the read to its width.
    const embed_u32 end =
        (embed_u32)*fixed + IDEMIP_DNS_RR_FIXED_LEN +
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + *fixed + IDEMIP_DNS_RR_OFF_RDLENGTH,
                              .width = MMGR_ENDIAN_16);
    if (end > len)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows an offset that the test above holds in the message.
    *at = (embed_word)end;
    return EMBED_TRUE;
}

/**
 * Find the RFC 6891 OPT record of a response and read its EXTENDED-RCODE.
 *
 * sec 6.1.1: "The OPT RR MAY be placed anywhere within the additional data section. When an OPT RR is
 * included within any DNS message, it MUST be the only OPT RR in that message." sec 6.1.2: its NAME
 * "MUST be 0 (root domain)". A second OPT record, an OPT record with another owner, or a record past
 * the end of the message makes the response FALSE. The walk steps over the answer and authority
 * sections first, @p skip records in all.
 *
 * RFC 6891 sec 6.1.2: "Any OPTION-CODE values not understood by a responder or requestor MUST be ignored."
 */
static embed_bool dns_opt_read(const embed_u8 *msg, embed_word len, embed_word at, embed_u32 skip, embed_u16 arcount,
                               embed_u8 *ext, embed_bool *seen)
{
    embed_word fixed = 0;
    *ext = 0u;
    *seen = EMBED_FALSE;
    for (embed_u32 n = 0u; n < skip; n++)
    {
        if (!dns_record_skip(msg, len, &at, &fixed))
        {
            return EMBED_FALSE;
        }
    }
    for (embed_u16 n = 0u; n < arcount; n++)
    {
        const embed_word owner = at;
        if (!dns_record_skip(msg, len, &at, &fixed))
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows the read to its width.
        if ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + fixed + IDEMIP_DNS_RR_OFF_TYPE,
                                  .width = MMGR_ENDIAN_16) != (embed_u16)IDEMIP_DNS_TYPE_OPT)
        {
            continue;
        }
        // The root name is the one zero octet, so the fixed fields stand right behind the owner.
        if (*seen || fixed != owner + 1u)
        {
            return EMBED_FALSE;
        }
        *seen = EMBED_TRUE;
        *ext = msg[fixed + IDEMIP_DNS_RR_OFF_TTL];
    }
    return EMBED_TRUE;
}

/**
 * Take one response.
 *
 * A message that matches nothing leaves every question exactly as it was, which is what RFC 5452 sec
 * 9.1's "A mismatch and the response MUST be considered invalid" requires: a forgery must not retire
 * the question the real answer is still coming for.
 *
 * RFC 1123 sec 6.1.2.1: "All DNS name servers and resolvers MUST properly handle RRs with a zero TTL: return the RR to
 * the client but do not cache it."
 *
 * RFC 1123 sec 6.1.3.2: "Truncated responses MUST NOT be saved (cached) and later used in such a way that the fact that
 * they are truncated is lost."
 *
 * RFC 6891 sec 7: "fall back gracefully to unextended DNS when needed."
 */
static void dns_take(embed_u8 *work)
{
    DnsIo *io = DNS_IO(work);
    const DnsInputArgs *a = &io->input_args;
    const embed_u8 *msg = a->msg;
    embed_word len = a->len;

    mmgr_buf_zero(io->addr, EMBED_SIZEOF(io->addr));
    io->ipv6 = EMBED_FALSE;
    io->type = 0u;
    io->ttl_s = 0u;
    io->answers = 0u;
    io->rcode = 0u;
    io->query = (embed_u8)IDEMIP_DNS_QUERIES;
    io->len = 0u;
    io->tcp = a->tcp;
    io->edns = EMBED_FALSE;
    io->addrs = EMBED_NULL;
    io->count = 0u;
    io->more = EMBED_FALSE;
    io->status = IDEMIP_ERR;

    if ((msg == EMBED_NULL) || (a->src == EMBED_NULL))
    {
        return;
    }
    // RFC 1035 sec 4.2.2: the length field "allows the low-level processing to assemble a complete
    // message before beginning to parse it". Octets short of that message are BUSY, and the caller
    // reads more from the connection. Once they hold it, len reports what the message took, so a
    // message this refuses is still one the caller steps past.
    if (a->tcp)
    {
        // Explicit cast narrows the read to its width.
        if ((len < (embed_word)IDEMIP_DNS_TCP_LEN_FIELD) ||
            (len < (embed_word)IDEMIP_DNS_TCP_LEN_FIELD + (embed_word)(embed_u16)EMBED_CALL(magna_extremitas.rd,
                                                                                            EndianCfg, .src = msg,
                                                                                            .width = MMGR_ENDIAN_16)))
        {
            io->status = IDEMIP_BUSY;
            return;
        }
        // Explicit cast narrows the read to its width.
        len = (embed_word)(embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg, .width = MMGR_ENDIAN_16);
        msg += IDEMIP_DNS_TCP_LEN_FIELD;
        io->len = (embed_word)IDEMIP_DNS_TCP_LEN_FIELD + len;
    }
    // The shortest response is a header, a root QNAME and its fixed fields, and sec 4.2.1 restricts a
    // UDP message to 512 octets. RFC 6891 sec 6.2.3 lets a question that advertises a larger payload
    // take a response of that size, and the question it answers is checked below. A TCP message has
    // the 65535 octets its length field can give.
    const embed_word udp_max =
        IDEMIP_ENABLE_DNS_EDNS ? (embed_word)IDEMIP_DNS_EDNS_UDP_SIZE : (embed_word)IDEMIP_DNS_MSG_MAX;
    if ((len < ((embed_word)IDEMIP_DNS_HDR_LEN + 1u + IDEMIP_DNS_QFIXED_LEN)) || (!a->tcp && (len > udp_max)))
    {
        return;
    }
    // Explicit cast narrows the read to its width.
    embed_u16 flags = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DNS_HDR_OFF_FLAGS,
                                            .width = MMGR_ENDIAN_16);
    if ((flags & IDEMIP_DNS_FLAG_QR) == 0u)
    {
        return; // sec 4.1.1 QR: a query, not a response
    }
    if (((flags & IDEMIP_DNS_FLAG_OPCODE) >> IDEMIP_DNS_OPCODE_SHIFT) != IDEMIP_DNS_OPCODE_QUERY)
    {
        return;
    }
    // Explicit cast narrows the read to its width.
    if ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DNS_HDR_OFF_QDCOUNT,
                              .width = MMGR_ENDIAN_16) != 1u)
    {
        return; // one question was asked, so one is echoed
    }

    embed_u8 i = dns_match(work, msg, len);
    if (i >= IDEMIP_DNS_QUERIES)
    {
        return;
    }
    DnsQuery *q = DNS_QUERY_AT(work, i);
    // A question without an OPT record offered no more than sec 4.2.1's 512 octets.
    if (!a->tcp && !q->edns && (len > IDEMIP_DNS_MSG_MAX))
    {
        return;
    }
    io->query = i;
    io->xid = q->id;
    io->src_port = q->src_port;
    // Explicit cast narrows the read to its width.
    io->answers = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DNS_HDR_OFF_ANCOUNT,
                                        .width = MMGR_ENDIAN_16);

    // RFC 2181 sec 9: a client that receives a reply with TC set "should ignore that response, and
    // query again, using a mechanism, such as a TCP connection, that will permit larger replies". RFC
    // 1123 sec 6.1.3.2: "If the Answer section of the response is truncated and if the requester
    // supports TCP, it SHOULD try the query again using TCP." So the question goes back to NEW over
    // TCP, at the same server, and the next build writes it. A TCP message has room for any RRSet, so
    // TC there is a fault of the server, and RFC 1035 sec 4.2.1's "try other servers" applies.
    if ((flags & IDEMIP_DNS_FLAG_TC) != 0u)
    {
        io->answers = 0u;
        if (q->tcp)
        {
            dns_advance(work, q);
        }
        else
        {
            q->tcp = EMBED_TRUE;
            q->state = IDEMIP_DNS_QUERY_NEW;
        }
        io->status = IDEMIP_OK;
        return;
    }

    // Not measured: the loop that picked this question made the same call on the same octets and
    // moved to the next question when it failed, so the name ends inside the message by the time the
    // answers are read. It is written because the offset it reports is where the answer section
    // starts, and an offset from a walk that the call did not check is a guess.
    embed_word at = 0;
    if (!dns_name_end(msg, len, IDEMIP_DNS_HDR_LEN, &at)) // GCOVR_EXCL_BR_LINE
    {
        return; // GCOVR_EXCL_LINE
    }
    // Explicit cast narrows the read to its width.
    at += IDEMIP_DNS_QFIXED_LEN;

    embed_u16 rcode = (embed_u16)(flags & IDEMIP_DNS_FLAG_RCODE);
    embed_u8 ext = 0u;
    embed_bool seen = EMBED_FALSE;
    // Explicit cast narrows the read to its width.
    const embed_u32 skip =
        (embed_u32)io->answers + (embed_u32)(embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                                  .src = msg + IDEMIP_DNS_HDR_OFF_NSCOUNT,
                                                                  .width = MMGR_ENDIAN_16);
    if (!dns_opt_read(msg, len, at, skip,
                      (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DNS_HDR_OFF_ARCOUNT,
                                            .width = MMGR_ENDIAN_16),
                      &ext, &seen))
    {
        // A malformed response changes no question, as a forgery does not. To end the question here would report that
        // the name has no record, and the message does not say that.
        io->query = (embed_u8)IDEMIP_DNS_QUERIES;
        io->answers = 0u;
        return;
    }
    if (q->edns)
    {
        // RFC 6891 sec 7: "Responders that choose not to implement the protocol extensions defined in
        // this document MUST respond with a return code (RCODE) of FORMERR to messages containing an
        // OPT record in the additional section and MUST NOT include an OPT record in the response."
        // sec 6.2.2 then lets the question go again without one, to the same server.
        if (!seen && rcode == (embed_u16)IDEMIP_DNS_RCODE_FORMAT_ERR)
        {
            io->answers = 0u;
            io->rcode = rcode;
            q->rcode = rcode;
            q->plain = EMBED_TRUE;
            q->state = IDEMIP_DNS_QUERY_NEW;
            io->status = IDEMIP_OK;
            return;
        }
        rcode = (embed_u16)(rcode | ((embed_u16)ext << IDEMIP_DNS_RCODE_BITS));
        io->edns = seen;
    }
    io->rcode = rcode;
    q->rcode = rcode;
    if (rcode != (embed_u16)IDEMIP_DNS_RCODE_NO_ERROR)
    {
        io->answers = 0u;
        // sec 4.1.1 says a Name Error is "Meaningful only for responses from an authoritative name
        // server", and a stub resolver asking a recursive one has nowhere better to go, so it is final.
        // Any other RCODE is a fault of the server asked, so sec 4.2.1's "try other servers" applies.
        if (rcode == (embed_u16)IDEMIP_DNS_RCODE_NAME_ERR)
        {
            DNS_CTX(work)->first = q->server;
            dns_ends(work, q, IDEMIP_DNS_QUERY_FAILED);
            dns_cache_absence(work, q, IDEMIP_DNS_ENTRY_NEGATIVE, IDEMIP_DNS_NEG_TTL_S);
        }
        else
        {
            dns_advance(work, q);
        }
        io->status = IDEMIP_OK;
        return;
    }

    DNS_CTX(work)->first = q->server;
    const embed_bool pointer = (embed_bool)(q->type == (embed_u16)IDEMIP_DNS_TYPE_PTR);
    embed_u8 *const row = DNS_ADDRS_AT(work, i);
    DnsTaken taken = {.out = pointer ? (embed_u8 *)(void *)DNS_TEXT_AT(work, q->answer.row) : row,
                      .room = pointer ? 1u : (embed_u8)IDEMIP_DNS_ADDRESSES};
    mmgr_buf_zero(row, DNS_ROW_BYTES);
    dns_answers_read(msg, len, at, io->answers, q->type, &taken);
    if (taken.count == 0u)
    {
        // The name exists and carries no record of the type asked for, so the exchange is over.
        // Nothing is cached from here: this path is also where a response whose records were refused
        // lands, a pointer ring or an out-of-domain owner among them, so caching it would let a
        // forged answer hold the name negative for the whole negative TTL. RFC 1123 sec 6.1.3.3 (4)
        // is taken on the Name Error alone, which is a server's own statement about the name.
        dns_ends(work, q, IDEMIP_DNS_QUERY_FAILED);
        io->status = IDEMIP_OK;
        return;
    }

    io->type = q->type;
    io->ipv6 = (embed_bool)((q->type == (embed_u16)IDEMIP_DNS_TYPE_AAAA) ? EMBED_TRUE : EMBED_FALSE);
    io->ttl_s = taken.ttl;
    io->more = taken.more;
    if (!pointer)
    {
        dns_report(io, row, taken.count, taken.more);
    }
    dns_ends(work, q, IDEMIP_DNS_QUERY_DONE);
    // The cache has a place for an address alone, so the question holds a name for one lookup.
    q->once = (embed_bool)(taken.ttl == 0u || pointer);
    q->answer.count = io->count;
    q->answer.more = taken.more;

    // sec 4.1.3: a zero TTL means "the RR can only be used for the transaction in progress, and should
    // not be cached", so it is reported and no slot is taken.
    if (!q->once)
    {
        const char *name = DNS_NAME_AT(work, i);
        embed_u8 j = dns_cache_slot(work, name, q->type, io->now_ms);
        DnsEntry *e = DNS_ENTRY_AT(work, j);
        embed_word text = 0;
        // Not measured on the bound, for the reason written at dns_held_eq.
        while ((text < (DNS_NAME_BYTES - 1u)) && (name[text] != '\0')) // GCOVR_EXCL_BR_LINE
        {
            text++;
        }
        mmgr_buf_zero(e, EMBED_SIZEOF(*e));
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = DNS_ADDRS_AT(work, DNS_ENTRY_NAME_IDX(j)), .src = row,
                   .bytes = DNS_ROW_BYTES);
        e->count = taken.count;
        e->more = taken.more;
        e->expire_ms = io->now_ms + (taken.ttl * IDEMIP_DNS_MS_PER_S);
        e->ttl_s = taken.ttl;
        e->type = q->type;
        e->name = (embed_u8)DNS_ENTRY_NAME_IDX(j);
        e->state = IDEMIP_DNS_ENTRY_VALID;
        e->ipv6 = io->ipv6;
        dns_name_store(work, DNS_ENTRY_NAME_IDX(j), name, text);
    }
    io->status = IDEMIP_OK;
}

void idemip_dns_input(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dns_take(work);
}

// Run the retry deadlines and the sec 4.1.3 TTLs. A question past its deadline moves on the way
// dns_advance describes; a cached answer past its TTL frees its slot and its name region.
static void dns_sweep(embed_u8 *work)
{
    DnsIo *io = DNS_IO(work);
    const embed_u32 now = io->now_ms;

    for (embed_u8 i = 0; i < IDEMIP_DNS_QUERIES; i++)
    {
        DnsQuery *q = DNS_QUERY_AT(work, i);
        if (q->state != IDEMIP_DNS_QUERY_SENT || !dns_reached(now, q->deadline_ms))
        {
            continue;
        }
        dns_advance(work, q);
    }

    for (embed_u8 j = 0; j < IDEMIP_DNS_ENTRIES; j++)
    {
        DnsEntry *e = DNS_ENTRY_AT(work, j);
        if (e->state != IDEMIP_DNS_ENTRY_VALID || !dns_reached(now, e->expire_ms))
        {
            continue;
        }
        EMBED_CALL(memor.set, MemoriaCfg, .dst = DNS_NAME_AT(work, DNS_ENTRY_NAME_IDX(j)), .val = 0,
                   .bytes = DNS_NAME_BYTES);
        mmgr_buf_zero(e, EMBED_SIZEOF(*e));
    }
    io->status = IDEMIP_OK;
}

void idemip_dns_tick(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dns_sweep(work);
}

void idemip_dns_wait(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *const io = DNS_IO(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (DNS_CTX(work)->cfg == EMBED_NULL)
    {
        return;
    }
    io->status = IDEMIP_OK;
    const embed_bool served = (embed_bool)(dns_server_used_from(work, 0u) < IDEMIP_DNS_SERVERS);
    for (embed_u8 i = 0u; i < IDEMIP_DNS_QUERIES; i++)
    {
        const DnsQuery *const q = DNS_QUERY_AT(work, i);
        if (q->state == IDEMIP_DNS_QUERY_NEW && served && !(q->tcp && io->tcp_busy))
        {
            io->until_ms = 0u;
        }
        if (q->state == IDEMIP_DNS_QUERY_SENT)
        {
            io->until_ms = ms.sooner(io->until_ms, io->now_ms, q->deadline_ms);
        }
    }
}

void idemip_dns_fail(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *const io = DNS_IO(work);
    const embed_u8 query = io->cancel_args.query;
    io->status = IDEMIP_ERR;
    if (DNS_CTX(work)->cfg == EMBED_NULL || query >= IDEMIP_DNS_QUERIES ||
        DNS_QUERY_AT(work, query)->state != IDEMIP_DNS_QUERY_SENT)
    {
        return;
    }
    dns_advance(work, DNS_QUERY_AT(work, query));
    io->status = IDEMIP_OK;
}

// A slot holding no question has nothing to drop, and asking again cannot change that, so it is ERR
// rather than BUSY.
void idemip_dns_cancel(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->cfg == EMBED_NULL || io->cancel_args.query >= IDEMIP_DNS_QUERIES)
    {
        return;
    }
    const DnsQuery *q = DNS_QUERY_AT(work, io->cancel_args.query);
    if (q->state == IDEMIP_DNS_QUERY_FREE)
    {
        return;
    }
    dns_query_free(work, io->cancel_args.query);
    io->status = IDEMIP_OK;
}

// The answer table and the name regions the answers own, which are the ones at and above
// IDEMIP_DNS_QUERIES. The questions and the servers are left as they are.
void idemip_dns_flush(embed_u8 *work)
{
    if (!dns_ready(work))
    {
        return;
    }
    DnsIo *io = DNS_IO(work);
    const DnsCtx *ctx = DNS_CTX(work);
    io->status = IDEMIP_ERR;
    if (ctx->cfg == EMBED_NULL)
    {
        return;
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_DNS_OFF_ENTRIES, .val = 0,
               .bytes = (embed_word)IDEMIP_DNS_ENTRIES << IDEMIP_DNS_ENTRY_SHIFT);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = DNS_NAME_AT(work, IDEMIP_DNS_QUERIES), .val = 0,
               .bytes = (embed_word)IDEMIP_DNS_ENTRIES << IDEMIP_DNS_NAME_SHIFT);
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS
