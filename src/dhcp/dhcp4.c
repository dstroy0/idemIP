// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dhcp4.c
 * @brief The RFC 2131 sec 4.4 client state, and the entries over it.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block and the context are both regions of that borrow, at compile-time offsets, and no entry reads
 * or writes a byte outside it. Two borrows therefore share nothing, and the same call on the same
 * borrow does the same thing.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "endian/endian.h"
#include "src/dhcp/dhcp4.h"

#if IDEMIP_ENABLE_IPV4

#include "src/md5.h"
#include "src/shuffle.h" // the order of the options, RFC 7844 sec 3.1

EMBED_BEGIN_DECLS

// The one definition, private to this TU. RFC 2131 sec 4.4.5 ages the lease off T1, T2 and the
// expiry, held here as millisecond deadlines, beside the sec 4.1 retransmission deadline and the
// millisecond the request went out that sec 4.4.5 measures the expiry from.
typedef struct
{
    const IdemIpDhcp4Cfg *cfg;
    IdemIpDhcp4State state;
    embed_u8 owed; ///< the option 53 value build still has to write, 0 when none
    embed_u8 sent; ///< the option 53 value of the request awaiting a reply, 0 when none
    embed_u8 retries;
    embed_u32 xid;
    embed_stored_u64 now_ms;
    embed_stored_u64 retry_ms;  ///< when the message goes out again (sec 4.1)
    embed_u32 tick_ms;          ///< the last reading of the caller's 32-bit millisecond clock
    embed_u32 tick_hi;          ///< its high word, raised each time that reading wraps
    embed_stored_u64 sent_ms;   ///< when it went out, the start of the expiry (sec 4.4.5)
    embed_stored_u64 t1_ms;     ///< the deadline RENEWING starts at
    embed_stored_u64 t2_ms;     ///< the deadline REBINDING starts at
    embed_stored_u64 expire_ms; ///< the deadline the lease ends at
    embed_stored_u64 first_ms;  ///< when the first message of the exchange went out, where @c counts is set
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    embed_stored_u64 discover_ms; ///< when the last DHCPDISCOVER with option 80 went out
#endif
    embed_u32 server_id; ///< option 54, the server a unicast request goes to
    embed_u32 offered_ip;
    embed_u32 subnet_mask;
    embed_u32 router;
    embed_u32 lease_s;
    embed_u32 t1_s;
    embed_u32 t2_s;
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    embed_u32 order; ///< the word that gives the options their order (RFC 7844 sec 3.1)
#endif
    embed_u16 secs;    ///< the sec 2 'secs' field, seconds since acquisition began
    embed_bool counts; ///< the first message of the exchange went out, so @c secs has a start
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    embed_bool rapid; ///< a DHCPDISCOVER with option 80 went out, and no lease has followed it
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    embed_bool nonce_due;    ///< the selected offer had option 145, so its DHCPACK must give a nonce
    embed_bool nonce_held;   ///< the three members below are those of a DHCPACK
    embed_u32 nonce_server;  ///< the server that gave the nonce
    embed_stored_u64 replay; ///< the last RFC 3118 replay detection value of that server
    embed_u8 nonce[IDEMIP_DHCP4_AUTH_VALUE_LEN];
    EMBED_ALIGN(IDEMIP_ALIGN) embed_u32 hash[IDEMIP_MD5_WORK_BYTES >> 2]; ///< the md5.h working set, zero between calls
#endif
    embed_u32 ready;
} Dhcp4Ctx;
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
EMBED_STATIC_ASSERT(EMBED_OFFSETOF(Dhcp4Ctx, hash) % IDEMIP_ALIGN == 0u, "md5.h has its working set on IDEMIP_ALIGN");
#endif

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_DHCP4_OFF_CTX, EMBED_SIZEOF(Dhcp4Ctx), IDEMIP_DHCP4_BORROW, "dhcp4's context");

// The caller's borrow, split: the operand block, then the context. dhcp4.h publishes the offsets;
// the asserts below prove the span covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_DHCP4_OFF_CTX + EMBED_SIZEOF(Dhcp4Ctx) <= IDEMIP_DHCP4_CTX_BYTES,
    "IDEMIP_DHCP4_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_OFF_CTX + EMBED_SIZEOF(Dhcp4Ctx) <= IDEMIP_DHCP4_BORROW,
                    "IDEMIP_DHCP4_BORROW is short of the operand block and the context - raise IDEMIP_DHCP4_CTX_BYTES");
EMBED_STATIC_ASSERT((IDEMIP_DHCP4_OFF_CTX & (IDEMIP_ALIGN - 1u)) == 0u,
                    "the context does not start on IDEMIP_ALIGN: the operand block is rounded up to it");

// The regions, at their offsets in the caller's borrow.
#define DHCP4_CTX(w) ((Dhcp4Ctx *)(void *)((w) + IDEMIP_DHCP4_OFF_CTX))
#define DHCP4_IO(w) IDEMIP_DHCP4_IO(w)

// The mark that clear leaves. A borrow of other octets does not have it.
#define DHCP4_READY 0x44484334u

// The start of each entry but clear. A null borrow has nowhere to report, and one with no clear reports ERR.
static embed_bool dhcp4_ready(embed_u8 *work)
{
    if (!work)
    {
        return EMBED_FALSE;
    }
    if (DHCP4_CTX(work)->ready != DHCP4_READY)
    {
        DHCP4_IO(work)->status = IDEMIP_ERR;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// RFC 2131 sec 2, Figure 1: the octets 'sname' and 'file' span, which RFC 2132 sec 9.3 lets a server
// fill with options instead.
#define DHCP4_SNAME_LEN (IDEMIP_DHCP4_MSG_OFF_FILE - IDEMIP_DHCP4_MSG_OFF_SNAME)
#define DHCP4_FILE_LEN (IDEMIP_DHCP4_MSG_OFF_COOKIE - IDEMIP_DHCP4_MSG_OFF_FILE)

// RFC 2132 sec 9.3: option 52 value 1 puts options in 'file', 2 in 'sname', 3 in both.
#define DHCP4_OVERLOAD_FILE 1u
#define DHCP4_OVERLOAD_SNAME 2u

// RFC 2131 sec 4.1 doubles the retransmission delay four times to reach its 64-second maximum.
#define DHCP4_RETRY_SHIFT_MAX 4u

// One bit for each option the message carried at least once, an instance of no octets included.
#define DHCP4_HAS_MSG_TYPE 0x0001u
#define DHCP4_HAS_MASK 0x0002u
#define DHCP4_HAS_ROUTER 0x0004u
#define DHCP4_HAS_DNS 0x0008u
#define DHCP4_HAS_LEASE 0x0010u
#define DHCP4_HAS_SERVER_ID 0x0020u
#define DHCP4_HAS_T1 0x0040u
#define DHCP4_HAS_T2 0x0080u
#define DHCP4_HAS_OVERLOAD 0x0100u
#define DHCP4_HAS_NTP 0x0200u
#define DHCP4_HAS_ROUTES 0x0400u
#define DHCP4_HAS_CLIENT_ID 0x0800u
#define DHCP4_HAS_V6ONLY 0x1000u
#define DHCP4_HAS_RAPID_COMMIT 0x2000u
#define DHCP4_HAS_FQDN 0x4000u
#define DHCP4_HAS_AUTH 0x8000u
#define DHCP4_HAS_NONCE_CAPABLE 0x10000u
#define DHCP4_HAS_SIXRD 0x20000u

// RFC 3442: a route has "one octet describing the width of the subnet mask", at most 4 octets of the
// subnet number, and the router's 4 octets.
#define DHCP4_ROUTE_WIDTH_MAX 32u
#define DHCP4_ROUTE_MIN 5u

// One option value that is a fixed count of octets.
typedef struct
{
    embed_u32 word; ///< the octets, folded
    embed_u16 len;  ///< their count
} Dhcp4Folded;

// Options 51, 58 and 59.
typedef struct
{
    Dhcp4Folded lease;
    Dhcp4Folded t1;
    Dhcp4Folded t2;
} Dhcp4Times;

// Options 3, 6 and 42: the address in progress, and the octets of the option.
typedef struct
{
    Dhcp4Folded router;
    Dhcp4Folded dns;
    Dhcp4Folded ntp;
} Dhcp4Lists;

// Option 121, one octet at a time (RFC 3442).
typedef struct
{
    embed_u32 dest;       ///< the subnet number of the route in progress
    embed_u32 gw;         ///< its router
    embed_u32 default_gw; ///< the router of the first route of width 0
    embed_u16 len;        ///< the octets of the option
    embed_u16 total;      ///< the whole routes it gave
    embed_u8 at;          ///< the octet of the route in progress, 0 at its width
    embed_u8 end;         ///< the octets of the route in progress
    embed_u8 width;
    embed_bool bad; ///< a width past 32
    embed_bool have_default;
} Dhcp4RouteOpt;

// Option 61, against the identifier that this client sends.
typedef struct
{
    embed_u16 len;  ///< its octets
    embed_bool bad; ///< one of them is not the one that this client sends
} Dhcp4ClientIdOpt;

// Option 81.
typedef struct
{
    embed_u16 len;  ///< its octets
    embed_u8 flags; ///< the first of them
} Dhcp4FqdnOpt;

// The options one message carried, gathered before any of them is committed, so a message that turns
// out to be malformed leaves the machine as it was. RFC 3396 sec 4: "when it receives two options of
// the same type, it should concatenate them." Each option folds the octets of every instance in the
// order of the aggregate option buffer. A fixed value folds into one word, and its octet count shows
// a wrong length. The lists decode into the operand block, and input publishes their counts only
// once the message stands. Scalars only: no array has automatic storage.
typedef struct
{
    Dhcp4Io *io;               ///< where the lists decode
    const IdemIpDhcp4Cfg *cfg; ///< the client identifier option 61 is compared against
    const embed_u8 *auth;      ///< the data of option 90 in one instance of IDEMIP_DHCP4_AUTH_LEN octets, or EMBED_NULL
    embed_u32 has;
    embed_u32 router_first; ///< the first address of option 3
    Dhcp4Folded subnet_mask;
    Dhcp4Folded server_id;
    Dhcp4Times time;
    Dhcp4Folded type;     ///< option 53
    Dhcp4Folded overload; ///< option 52
    Dhcp4Folded v6only;   ///< option 108
    Dhcp4Lists list;
    Dhcp4RouteOpt route;
    Dhcp4ClientIdOpt client_id;
    Dhcp4FqdnOpt fqdn;
    embed_u16 rapid_len; ///< option 80 octets, 0 in a valid one
    embed_u16 sixrd_len; ///< option 212 octets
    embed_u8 msg_type;
    embed_u8 regions;         ///< the fields that option 52 gives to options
    embed_bool nonce_capable; ///< option 145 named HMAC-MD5
} Dhcp4Opts;

// The option 55 codes this client asks for, which are the options input reads: RFC 2132 sec 3.3 the
// subnet mask, RFC 3442 the classless static routes, sec 3.5 the router list, sec 3.8 the domain name
// servers and sec 8.3 the NTP servers. RFC 8925 sec 3.1 adds option 108 for an IPv6-only-capable
// interface: "The client includes the Code in the Parameter Request List in DHCPDISCOVER and
// DHCPREQUEST messages". RFC 5969 sec 7.1.1 adds option 212 for a 6rd router.
#define DHCP4_PARAM_BASE 5u
#define DHCP4_SENT_OPTIONS 10u ///< the codes that dhcp4_write can list
#define DHCP4_PARAM_COUNT (DHCP4_PARAM_BASE + (embed_u32)IDEMIP_ENABLE_DHCP4_V6ONLY)

// The widest option set a message carries, which is that of the DHCPREQUEST out of SELECTING: sec 9.6 the
// type, sec 9.10 the maximum message size, sec 9.1 the requested address, sec 9.7 the server, sec 9.2 the
// lease, sec 9.8 the request list, and sec 3.2 the end. The 2 octets of RFC 4039 option 80 go in a
// DHCPDISCOVER alone, which has no server and no requested address, so they add nothing here.
#define DHCP4_OPTS_MAX (3u + 4u + 6u + 6u + 6u + (2u + DHCP4_PARAM_COUNT) + 1u)

// Why the client gives an address back, for the 'message' option (sec 9.9). RFC 2131 Table 2 has the words.
static const char dhcp4_in_use[] = "already in use";
static const char dhcp4_over[] = "relinquishing";
EMBED_STATIC_ASSERT(3u + 6u + 6u + 2u + (EMBED_SIZEOF(dhcp4_in_use) - 1u) + 1u <= DHCP4_OPTS_MAX,
                    "a DHCPDECLINE is no longer than the longest DHCPREQUEST");

// The octets of RFC 6704 option 145, which only a client that asks for the DHCPFORCERENEW sends.
#define DHCP4_NONCE_CAPABLE_SPAN 3u
// The octet of option 212 in the request list, which only a 6rd router has.
#define DHCP4_SIXRD_SPAN 1u
EMBED_STATIC_ASSERT(IDEMIP_DHCP4_FIXED_LEN + DHCP4_OPTS_MAX + DHCP4_NONCE_CAPABLE_SPAN + DHCP4_SIXRD_SPAN <=
                        IDEMIP_DHCP4_MSG_BOOTP_MIN,
                    "every option a client message carries fits the 300-octet minimal BOOTP header (RFC 1542 sec 2.1)");

// The RFC 4361 sec 6.1 client identifier ahead of its DUID: the tag, the length, the type and the
// IAID.
#define DHCP4_CLIENT_ID_HEAD (2u + IDEMIP_DHCP4_CLIENT_ID_OFF_DUID)

#if IDEMIP_ENABLE_DHCP4_FQDN
// RFC 3396 sec 4 splits an option longer than this into instances.
#define DHCP4_OPT_DATA_MAX 255u

// Whether @p len octets are a name in the RFC 1035 sec 3.1 wire format: whole labels, with the
// zero-length label at the end or, for a partial name, no such label. RFC 4702 sec 2.1 has the name
// "without compression", so a length octet past 63 is not one.
//
// RFC 4702 sec 2.3: "The data in the Domain Name field SHOULD appear in canonical wire format"
static embed_bool dhcp4_name_ok(const embed_u8 *name, embed_u32 len)
{
    embed_u32 at = 0u;
    while (at < len)
    {
        const embed_u8 label = name[at];
        if (label == 0u)
        {
            return (at + 1u == len) ? EMBED_TRUE : EMBED_FALSE;
        }
        if (label > IDEMIP_DHCP4_FQDN_LABEL_MAX)
        {
            return EMBED_FALSE;
        }
        at += 1u + (embed_u32)label;
    }
    return (at == len) ? EMBED_TRUE : EMBED_FALSE;
}

// The octets that option 81 of @p cfg spans, with the tag and the length of each instance.
static embed_word dhcp4_fqdn_span(const IdemIpDhcp4Cfg *cfg)
{
    if (cfg->fqdn_update == IDEMIP_DHCP4_FQDN_UPDATE_NONE)
    {
        return 0u;
    }
    const embed_word data = (embed_word)IDEMIP_DHCP4_FQDN_HEAD + (embed_word)cfg->fqdn_len;
    // Explicit cast narrows a span: the name has 255 octets at most.
    return (embed_word)(data + ((data > DHCP4_OPT_DATA_MAX) ? 4u : 2u));
}
#endif

// --- the clock -------------------------------------------------------------

// Whether @p now has reached @p deadline. Both sit on the same 64-bit millisecond clock, so this is
// one comparison and nothing wraps under it.
static embed_bool dhcp4_due(IdemIpMs now, IdemIpMs deadline)
{
    return (now >= deadline) ? EMBED_TRUE : EMBED_FALSE;
}

// Whether the clock of @p ctx is at or past the stored @p deadline.
static embed_bool dhcp4_reached(const Dhcp4Ctx *ctx, const embed_stored_u64 *deadline)
{
    return dhcp4_due(EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                     EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = deadline));
}

// A draw over [0, span] from one word: PLAN sec 3.4 masks to the power of two above the span and
// rejects an out-of-range draw. A second field of the same word is taken before falling back to the
// midpoint, so the draw is bounded and no divide appears. @p mask is 16 bits or fewer.
static embed_u32 dhcp4_draw(embed_u32 rand, embed_u32 range, embed_u32 mask)
{
    embed_u32 v = rand & mask;
    if (v <= range)
    {
        return v;
    }
    v = (rand >> 16) & mask;
    if (v <= range)
    {
        return v;
    }
    return range >> 1;
}

// Whether a sec 3.3 time value runs a deadline at all: zero names no duration and 0xffffffff is
// infinity, and neither ages the lease.
static embed_bool dhcp4_timed(embed_u32 seconds)
{
    return ((seconds != 0u) && (seconds != IDEMIP_DHCP4_TIME_INFINITE)) ? EMBED_TRUE : EMBED_FALSE;
}

// Half the time left to a deadline, floored at the sec 4.4.5 minimum of 60 seconds: "the client
// SHOULD wait one-half of the remaining time until T2 (in RENEWING state) and one-half of the
// remaining lease time (in REBINDING state), down to a minimum of 60 seconds".
static embed_u32 dhcp4_half_left(IdemIpMs now, IdemIpMs deadline, embed_bool timed)
{
    // The two readings that leave no time are written because the caller passes whatever the machine
    // holds. A lease with no duration gets here only when a DHCPFORCERENEW starts its renewal, and it
    // then waits the minimum.
    IdemIpMs left = 0;
    if (timed && !dhcp4_due(now, deadline))
    {
        left = deadline - now;
    }
    // The clamp is written because the interval this returns is one word and the time it is measured
    // from is not. It is not measured: the value halved is the distance to a deadline the same clock
    // holds, so it is inside one word already, and the lease that would carry it past one has a T1
    // this client could not reach - sec 4.4.5 measures the RENEWING interval from T1 to T2, which is
    // three eighths of a lease whose first half already outran the clock.
    IdemIpMs half = left >> 1;
    if (half > (IdemIpMs)0xFFFFFFFFu) // GCOVR_EXCL_BR_LINE
    {
        half = (IdemIpMs)0xFFFFFFFFu; // GCOVR_EXCL_LINE
    }
    return (half > (IdemIpMs)IDEMIP_DHCP4_RENEW_MIN_MS) ? (embed_u32)half : (embed_u32)IDEMIP_DHCP4_RENEW_MIN_MS;
}

// The delay before the message goes out again. sec 4.1: 4 seconds before the first retransmission,
// doubled with each one to a maximum of 64, "randomized by the value of a uniform random number
// chosen from the range -1 to +1". sec 4.4.5 replaces that in RENEWING and REBINDING with half the
// time left to T2 and to the expiry.
//
// RFC 2131 sec 4.1: "The client MUST adopt a retransmission strategy that incorporates a randomized exponential backoff
// algorithm to determine the delay between retransmissions."
// RFC 2131 sec 4.1: "The delay between retransmissions SHOULD be chosen to allow sufficient time for replies from the
// server to be delivered"
// RFC 2131 sec 4.1: "The delay before the next retransmission SHOULD be 8 seconds randomized by the value of a uniform
// number chosen from the range -1 to +1."
static embed_u32 dhcp4_backoff(const Dhcp4Ctx *ctx, embed_u32 rand)
{
    embed_u32 base;
    if (ctx->state == IDEMIP_DHCP4_RENEWING)
    {
        base = dhcp4_half_left(EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                               EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->t2_ms),
                               dhcp4_timed(ctx->t2_s));
    }
    else if (ctx->state == IDEMIP_DHCP4_REBINDING)
    {
        base = dhcp4_half_left(EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                               EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->expire_ms),
                               dhcp4_timed(ctx->lease_s));
    }
    else
    {
        embed_u32 shift = (ctx->retries < DHCP4_RETRY_SHIFT_MAX) ? (embed_u32)ctx->retries : DHCP4_RETRY_SHIFT_MAX;
        base = IDEMIP_DHCP4_RETRY_BASE_MS << shift;
    }
    embed_u32 out = (base - IDEMIP_DHCP4_JITTER_MS) + dhcp4_draw(rand, IDEMIP_DHCP4_JITTER_MS << 1u, 0x7FFu);
    // sec 4.4.5 floors the RENEWING and REBINDING interval at 60 seconds, "down to a minimum of 60
    // seconds", so the jitter is applied inside that floor rather than allowed to carry it under.
    if ((ctx->state == IDEMIP_DHCP4_RENEWING || ctx->state == IDEMIP_DHCP4_REBINDING) &&
        out < (embed_u32)IDEMIP_DHCP4_RENEW_MIN_MS)
    {
        out = (embed_u32)IDEMIP_DHCP4_RENEW_MIN_MS;
    }
    return out;
}

// --- the context -----------------------------------------------------------

// What the caller reads after a call: the sec 4.4 state, the sec 4.1 'xid', and the lease the machine
// holds. The received option 6 addresses are not here: they live in the caller's message octets and
// only input reports them.
static void dhcp4_publish(embed_u8 *work)
{
    Dhcp4Io *io = DHCP4_IO(work);
    const Dhcp4Ctx *ctx = DHCP4_CTX(work);
    io->state = ctx->state;
    io->xid = ctx->xid;
    io->offered_ip = ctx->offered_ip;
    io->subnet_mask = ctx->subnet_mask;
    io->router = ctx->router;
    io->server_id = ctx->server_id;
    io->lease_s = ctx->lease_s;
    io->t1_s = ctx->t1_s;
    io->t2_s = ctx->t2_s;
}

// sec 4.4.5's "Halt network" and its lease expiry, and Figure 5's DHCPNAK restart: the machine returns
// to the INIT of sec 4.4.1 holding no address, so nothing of the lease is left for a later message to
// quote. The retransmission deadline is left alone, since the wait after a DHCPDECLINE outlives it.
static void dhcp4_halt(embed_u8 *work)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    ctx->state = IDEMIP_DHCP4_INIT;
    ctx->owed = 0u;
    ctx->sent = 0u;
    ctx->retries = 0u;
    ctx->secs = 0u;
    ctx->counts = EMBED_FALSE;
    // No message waits for its retransmission now, so start has no wait. A caller with a rule for one sets it after.
    ctx->retry_ms = ctx->now_ms;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->sent_ms, .count = 0u);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->t1_ms, .count = 0u);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->t2_ms, .count = 0u);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->expire_ms, .count = 0u);
    ctx->server_id = 0u;
    ctx->offered_ip = 0u;
    ctx->subnet_mask = 0u;
    ctx->router = 0u;
    ctx->lease_s = 0u;
    ctx->t1_s = 0u;
    ctx->t2_s = 0u;
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    ctx->rapid = EMBED_FALSE;
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    ctx->nonce_due = EMBED_FALSE;
    ctx->nonce_held = EMBED_FALSE;
    mmgr_buf_zero(ctx->nonce, EMBED_SIZEOF(ctx->nonce));
#endif
    dhcp4_publish(work);
}

// --- the option walk (RFC 2132, RFC 3396) ----------------------------------

// One octet more of a fixed-length option, folded big-endian into @p option. The count shows a wrong
// length once the whole message is read.
static void dhcp4_fold(Dhcp4Folded *option, embed_u8 octet)
{
    option->word = (option->word << 8) | (embed_u32)octet;
    // Explicit cast narrows the count: input refuses a message past IDEMIP_DHCP4_MSG_MAX octets.
    option->len = (embed_u16)(option->len + 1u);
}

// One octet more of an address list. Each fourth octet ends an address, which goes into @p out at its
// place in the list while that place is under @p cap.
static void dhcp4_fold_list(Dhcp4Folded *option, embed_u8 octet, embed_u32 *out, embed_u16 cap)
{
    dhcp4_fold(option, octet);
    if ((option->len & 3u) == 0u)
    {
        // Explicit cast narrows the place: it is a quarter of a 16-bit count.
        const embed_u16 place = (embed_u16)((option->len >> 2) - 1u);
        if (place < cap)
        {
            out[place] = option->word;
        }
    }
}

// The route in progress is whole. RFC 3442: "the subnet number installed in the routing table is the
// logical AND of the subnet number and subnet mask". A width past 32 gives no mask, and the message
// that carried it is discarded.
// RFC 3442: "the DHCP client MUST zero any bits in the subnet number where the corresponding bit in the mask is zero."
static void dhcp4_route_done(Dhcp4Opts *o)
{
    o->route.at = 0u;
    if (o->route.bad)
    {
        return;
    }
    const embed_u32 mask = (o->route.width == 0u) ? 0u : (0xFFFFFFFFu << (DHCP4_ROUTE_WIDTH_MAX - o->route.width));
    if ((o->route.width == 0u) && !o->route.have_default)
    {
        o->route.default_gw = o->route.gw;
        o->route.have_default = EMBED_TRUE;
    }
    if (o->route.total < IDEMIP_DHCP4_ROUTE_MAX)
    {
        Dhcp4Route *const route = &o->io->routes[o->route.total];
        route->dest = o->route.dest & mask;
        route->netmask = mask;
        route->router = o->route.gw;
    }
    // Explicit cast narrows the count: a route is 5 octets at least, so a message holds fewer than 65536.
    o->route.total = (embed_u16)(o->route.total + 1u);
}

// One octet more of option 121. RFC 3442: a destination descriptor is "one octet describing the width
// of the subnet mask, followed by all the significant octets of the subnet number", and "The number of
// significant octets is the width of the subnet mask divided by eight, rounding up". The router's 4
// octets follow it.
// RFC 3442: "DHCP clients requesting this option, and DHCP servers sending this option, MUST implement DHCP option
// concatenation [5]."
static void dhcp4_fold_route(Dhcp4Opts *o, embed_u8 octet)
{
    // Explicit cast narrows the count: input refuses a message past IDEMIP_DHCP4_MSG_MAX octets.
    o->route.len = (embed_u16)(o->route.len + 1u);
    if (o->route.at == 0u)
    {
        if (octet > DHCP4_ROUTE_WIDTH_MAX)
        {
            o->route.bad = EMBED_TRUE;
        }
        o->route.width = octet;
        // Explicit cast narrows the length: a width of 255 gives 37 octets.
        o->route.end = (embed_u8)(1u + (((embed_u32)octet + 7u) >> 3) + 4u);
        o->route.dest = 0u;
        o->route.gw = 0u;
    }
    else if (o->route.at < (embed_u8)(o->route.end - 4u))
    {
        if (!o->route.bad)
        {
            o->route.dest |= (embed_u32)octet << (DHCP4_ROUTE_WIDTH_MAX - (8u * (embed_u32)o->route.at));
        }
    }
    else
    {
        o->route.gw = (o->route.gw << 8) | (embed_u32)octet;
    }
    o->route.at++;
    if (o->route.at == o->route.end)
    {
        dhcp4_route_done(o);
    }
}

// The bit of DHCP4_HAS_* an option code sets, or 0 for an option this client does not read.
//
// RFC 3442: "DHCP clients that support this option MUST NOT install the routes specified in the Static Routes option
// (option code 33) if both a Static Routes option and the Classless Static Routes option are provided." RFC 3442: "if
// the DHCP server returns both a Classless Static Routes option and a Static Routes option, the DHCP client MUST ignore
// the Static Routes option."
static embed_u32 dhcp4_bit(embed_u8 code)
{
    switch (code)
    {
    case IDEMIP_DHCP4_OPT_SUBNET_MASK:
        return DHCP4_HAS_MASK;
    case IDEMIP_DHCP4_OPT_ROUTER:
        return DHCP4_HAS_ROUTER;
    case IDEMIP_DHCP4_OPT_DNS_SERVER:
        return DHCP4_HAS_DNS;
    case IDEMIP_DHCP4_OPT_NTP_SERVER:
        return DHCP4_HAS_NTP;
    case IDEMIP_DHCP4_OPT_LEASE_TIME:
        return DHCP4_HAS_LEASE;
    case IDEMIP_DHCP4_OPT_OVERLOAD:
        return DHCP4_HAS_OVERLOAD;
    case IDEMIP_DHCP4_OPT_MSG_TYPE:
        return DHCP4_HAS_MSG_TYPE;
    case IDEMIP_DHCP4_OPT_SERVER_ID:
        return DHCP4_HAS_SERVER_ID;
    case IDEMIP_DHCP4_OPT_T1:
        return DHCP4_HAS_T1;
    case IDEMIP_DHCP4_OPT_T2:
        return DHCP4_HAS_T2;
    case IDEMIP_DHCP4_OPT_ROUTES:
        return DHCP4_HAS_ROUTES;
    case IDEMIP_DHCP4_OPT_CLIENT_ID:
        return DHCP4_HAS_CLIENT_ID;
#if IDEMIP_ENABLE_DHCP4_V6ONLY
    case IDEMIP_DHCP4_OPT_V6ONLY:
        return DHCP4_HAS_V6ONLY;
#endif
#if IDEMIP_RUNS_SIXRD
    case IDEMIP_SIXRD_DHCP4_OPTION:
        return DHCP4_HAS_SIXRD;
#endif
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    case IDEMIP_DHCP4_OPT_RAPID_COMMIT:
        return DHCP4_HAS_RAPID_COMMIT;
#endif
#if IDEMIP_ENABLE_DHCP4_FQDN
    case IDEMIP_DHCP4_OPT_FQDN:
        return DHCP4_HAS_FQDN;
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    case IDEMIP_DHCP4_OPT_AUTH:
        return DHCP4_HAS_AUTH;
    case IDEMIP_DHCP4_OPT_NONCE_CAPABLE:
        return DHCP4_HAS_NONCE_CAPABLE;
#endif
    default:
        return 0u;
    }
}

// One octet of option 61, against the same octet of the RFC 4361 sec 6.1 identifier this client
// sends: the type 255, the IAID, then the DUID. An octet that differs, or one past the end, is a
// mismatch. With IDEMIP_ENABLE_DHCP4_CLIENT_ID off, this client sends none, and the option alone is a
// mismatch, which dhcp4_whole reads off the bit.
static void dhcp4_fold_client_id(Dhcp4Opts *o, embed_u8 octet)
{
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    const IdemIpDhcp4Cfg *cfg = o->cfg;
    const embed_u16 at = o->client_id.len;
    o->client_id.len++;
    embed_u8 want = IDEMIP_DHCP4_CLIENT_ID_TYPE_DUID;
    if (at >= (embed_u16)IDEMIP_DHCP4_CLIENT_ID_OFF_DUID)
    {
        const embed_u16 duid_at = (embed_u16)(at - (embed_u16)IDEMIP_DHCP4_CLIENT_ID_OFF_DUID);
        if (duid_at >= cfg->duid_len)
        {
            o->client_id.bad = EMBED_TRUE;
            return;
        }
        want = cfg->duid[duid_at];
    }
    else if (at >= (embed_u16)IDEMIP_DHCP4_CLIENT_ID_OFF_IAID)
    {
        // The IAID in network order: the octet at offset 1 is its top eight bits.
        const embed_u32 shift = (embed_u32)(IDEMIP_DHCP4_CLIENT_ID_OFF_DUID - 1u - at) << 3;
        // Explicit cast narrows the word shifted down to its low eight bits, one octet of the IAID.
        want = (embed_u8)((cfg->iaid >> shift) & 0xFFu);
    }
    if (octet != want)
    {
        o->client_id.bad = EMBED_TRUE;
    }
#else
    (void)o;
    (void)octet;
#endif
}

#if IDEMIP_ENABLE_DHCP4_FQDN
// One octet of option 81. RFC 4702 sec 2.2: a client ignores the two RCODE octets behind the flags. The
// name goes into the operand block while it fits.
//
// RFC 4702 sec 2: "DHCP clients and servers supporting this option MUST implement DHCP option concatenation"
// RFC 4702 sec 2.2: "A client SHOULD set these to 0 when sending the option and SHOULD ignore them on receipt."
static void dhcp4_fold_fqdn(Dhcp4Opts *o, embed_u8 octet)
{
    const embed_u16 at = o->fqdn.len;
    // Explicit cast narrows the count: input refuses a message past IDEMIP_DHCP4_MSG_MAX octets.
    o->fqdn.len = (embed_u16)(at + 1u);
    if (at == 0u)
    {
        o->fqdn.flags = octet;
    }
    else if ((at >= IDEMIP_DHCP4_FQDN_HEAD) && (at < IDEMIP_DHCP4_FQDN_HEAD + IDEMIP_DHCP4_FQDN_MAX))
    {
        o->io->fqdn[at - IDEMIP_DHCP4_FQDN_HEAD] = octet;
    }
    else
    {
        // An RCODE octet, or one past the name that the operand block holds. The count shows the second.
    }
}
#endif

#if IDEMIP_RUNS_SIXRD
// One octet of option 212. The first ones go into the operand block, up to the first relay.
static void dhcp4_fold_sixrd(Dhcp4Opts *o, embed_u8 octet)
{
    if (o->sixrd_len < IDEMIP_SIXRD_DHCP4_OPTION_MIN)
    {
        o->io->sixrd_option[o->sixrd_len] = octet;
    }
    // Explicit cast narrows the count: input refuses a message past IDEMIP_DHCP4_MSG_MAX octets.
    o->sixrd_len = (embed_u16)(o->sixrd_len + 1u);
}

// RFC 5969 sec 7.1.1: "The CE MUST be able to configure the 6rd mechanism to be disabled, in which case the 6rd DHCP
// option, if received, is silently ignored."
static void dhcp4_report_sixrd(Dhcp4Io *io, const Dhcp4Opts *o)
{
    // Each relay past the first one has four octets, so the rest of that division says whether the option is whole.
    // Explicit cast narrows a sum that is 25 at the most.
    const embed_u8 len =
        (o->sixrd_len < IDEMIP_SIXRD_DHCP4_OPTION_MIN)
            ? 0u
            : (embed_u8)(IDEMIP_SIXRD_DHCP4_OPTION_MIN + ((o->sixrd_len - IDEMIP_SIXRD_DHCP4_OPTION_MIN) & 3u));
    io->sixrd_given = (embed_bool)(o->cfg->sixrd && sixrd_map.option(io->sixrd_option, len, &io->sixrd));
}
#endif

// One octet of an option this client reads, folded into what that option gathered so far.
//
// RFC 2132 sec 3.5: "Routers SHOULD be listed in order of preference."
// RFC 2132 sec 3.8: "Servers SHOULD be listed in order of preference."
// RFC 2132 sec 8.3: "Servers SHOULD be listed in order of preference."
static void dhcp4_octet(Dhcp4Opts *o, embed_u8 code, embed_u8 octet)
{
    switch (code)
    {
    case IDEMIP_DHCP4_OPT_SUBNET_MASK:
        dhcp4_fold(&o->subnet_mask, octet);
        break;
    case IDEMIP_DHCP4_OPT_ROUTER: // sec 3.5: "Routers SHOULD be listed in order of preference"
        dhcp4_fold_list(&o->list.router, octet, &o->router_first, 1u);
        break;
    case IDEMIP_DHCP4_OPT_DNS_SERVER:
        dhcp4_fold_list(&o->list.dns, octet, o->io->dns, IDEMIP_DHCP4_DNS_MAX);
        break;
    case IDEMIP_DHCP4_OPT_NTP_SERVER:
        dhcp4_fold_list(&o->list.ntp, octet, o->io->ntp, IDEMIP_DHCP4_NTP_MAX);
        break;
    case IDEMIP_DHCP4_OPT_LEASE_TIME:
        dhcp4_fold(&o->time.lease, octet);
        break;
    case IDEMIP_DHCP4_OPT_OVERLOAD:
        dhcp4_fold(&o->overload, octet);
        break;
    case IDEMIP_DHCP4_OPT_MSG_TYPE:
        dhcp4_fold(&o->type, octet);
        break;
    case IDEMIP_DHCP4_OPT_SERVER_ID:
        dhcp4_fold(&o->server_id, octet);
        break;
    case IDEMIP_DHCP4_OPT_T1:
        dhcp4_fold(&o->time.t1, octet);
        break;
    case IDEMIP_DHCP4_OPT_T2:
        dhcp4_fold(&o->time.t2, octet);
        break;
    case IDEMIP_DHCP4_OPT_CLIENT_ID:
        dhcp4_fold_client_id(o, octet);
        break;
#if IDEMIP_RUNS_SIXRD
    case IDEMIP_SIXRD_DHCP4_OPTION:
        dhcp4_fold_sixrd(o, octet);
        break;
#endif
#if IDEMIP_ENABLE_DHCP4_V6ONLY
    case IDEMIP_DHCP4_OPT_V6ONLY:
        dhcp4_fold(&o->v6only, octet);
        break;
#endif
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    case IDEMIP_DHCP4_OPT_RAPID_COMMIT: // RFC 4039 sec 4: the length is 0, so the count alone tells
        // Explicit cast narrows the count: input refuses a message past IDEMIP_DHCP4_MSG_MAX octets.
        o->rapid_len = (embed_u16)(o->rapid_len + 1u);
        break;
#endif
#if IDEMIP_ENABLE_DHCP4_FQDN
    case IDEMIP_DHCP4_OPT_FQDN:
        dhcp4_fold_fqdn(o, octet);
        break;
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    case IDEMIP_DHCP4_OPT_AUTH: // dhcp4_walk keeps the place of the option and not its octets
        break;
    case IDEMIP_DHCP4_OPT_NONCE_CAPABLE: // RFC 6704 sec 3.1.1: "a sequence of algorithms"
        if (octet == IDEMIP_DHCP4_AUTH_HMAC_MD5)
        {
            o->nonce_capable = EMBED_TRUE;
        }
        break;
#endif
    default: // IDEMIP_DHCP4_OPT_ROUTES, the one code left that dhcp4_bit names
        dhcp4_fold_route(o, octet);
        break;
    }
}

// One options region. RFC 2132 sec 2: every option begins with a tag octet, "All other options are
// variable-length with a length octet following the tag octet", and only sec 3.1's pad and sec 3.2's
// end are the tag alone. False when an option's length runs past the region, which makes the message
// one to discard. Option 52 says which other regions hold options, so only the 'options' field gives
// it.
//
// RFC 2131 sec 4.1: "Any individual option in the 'options', 'sname' and 'file' fields MUST be entirely contained in
// that field."
//
// RFC 3396 sec 1: "DHCP protocol agents MUST use this method whenever they receive a DHCP packet containing more than
// one occurrence of a certain type of option."
// RFC 3396 sec 4: "the agent MUST concatenate these separate instances of the same option in the way that we specify
// here."
// RFC 3396 sec 4: "an implementation which supports any concatenation-requiring option MUST be capable of concatenating
// received options for both concatenation-requiring and non-concatenation-requiring options."
// RFC 3396 sec 7: "When a decoding agent is scanning an incoming DHCP packet's option buffer and finds two or more
// options with the same option code, it MUST consider them to be split portions of an option as described in the
// preceding section."
// RFC 3396 sec 7: "it MUST treat the contents of that option as a single option, and the contents MUST be reassembled
// in the order that was described above under encoding agent behavior."
// RFC 3396 sec 7: "the decoding agent MUST reassemble the split option parts into a single object, and MUST NOT treat
// each split portion of the option as a separate object."
static embed_bool dhcp4_walk(const embed_u8 *base, embed_word bytes, Dhcp4Opts *o, embed_bool options_field)
{
    embed_word i = 0;
    while (i < bytes)
    {
        const embed_u8 code = base[i];
        if (code == IDEMIP_DHCP4_OPT_END)
        {
            return EMBED_TRUE;
        }
        if (code == IDEMIP_DHCP4_OPT_PAD)
        {
            i++;
            continue;
        }
        if ((i + 2u) > bytes)
        {
            return EMBED_FALSE;
        }
        const embed_word olen = (embed_word)base[i + 1u];
        if ((i + 2u + olen) > bytes)
        {
            return EMBED_FALSE;
        }
        const embed_u32 bit = dhcp4_bit(code);
        if ((bit != 0u) && (options_field || (code != IDEMIP_DHCP4_OPT_OVERLOAD)))
        {
            const embed_u8 *const v = base + i + 2u;
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
            // The digest in option 90 is over the message, so the option must lie in one place in it.
            if (code == IDEMIP_DHCP4_OPT_AUTH)
            {
                const embed_bool first = (o->has & DHCP4_HAS_AUTH) == 0u;
                o->auth = (first && (olen == IDEMIP_DHCP4_AUTH_LEN)) ? v : EMBED_NULL;
            }
#endif
            o->has |= bit;
            for (embed_word k = 0; k < olen; k++)
            {
                dhcp4_octet(o, code, v[k]);
            }
        }
        // Explicit cast narrows an offset that the test above holds in the options.
        i = (embed_word)(i + (2u + olen));
    }
    return EMBED_TRUE;
}

// Whether option @p bit, if the message carried it, came to @p want octets in all.
static embed_bool dhcp4_fixed_ok(embed_u32 has, embed_u32 bit, embed_u16 len, embed_u16 want)
{
    return (((has & bit) == 0u) || (len == want)) ? EMBED_TRUE : EMBED_FALSE;
}

// Whether address list @p bit, if the message carried it, came to whole addresses, one at least.
// RFC 2132 sec 3.5, sec 3.8 and sec 8.3: "Its minimum length is 4, and the length MUST be a multiple
// of 4."
//
// RFC 2132 sec 3.5: "The minimum length for the router option is 4 octets, and the length MUST always be a multiple of
// 4."
// RFC 2132 sec 3.8: "The minimum length for this option is 4 octets, and the length MUST always be a multiple of 4."
// RFC 2132 sec 8.3: "Its minimum length is 4, and the length MUST be a multiple of 4."
static embed_bool dhcp4_list_ok(embed_u32 has, embed_u32 bit, embed_u16 len)
{
    return (((has & bit) == 0u) || ((len >= 4u) && ((len & 3u) == 0u))) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 3396 sec 4 joins the instances first, and the lengths RFC 2132 and RFC 3442 give each option
// hold for the whole. A fixed option of another length, a list that is not whole addresses, or a route
// with a bad width or cut short makes the message one to discard.
//
// RFC 6842 sec 3: "not sent by client) When a client receives a DHCP message containing a 'client identifier' option,
// the client MUST compare that client identifier to the one it is configured to send."
static embed_bool dhcp4_whole(const Dhcp4Opts *o)
{
    const embed_bool fixed = dhcp4_fixed_ok(o->has, DHCP4_HAS_MSG_TYPE, o->type.len, 1u) &&       // sec 9.6
                             dhcp4_fixed_ok(o->has, DHCP4_HAS_MASK, o->subnet_mask.len, 4u) &&    // sec 3.3
                             dhcp4_fixed_ok(o->has, DHCP4_HAS_LEASE, o->time.lease.len, 4u) &&    // sec 9.2
                             dhcp4_fixed_ok(o->has, DHCP4_HAS_SERVER_ID, o->server_id.len, 4u) && // sec 9.7
                             dhcp4_fixed_ok(o->has, DHCP4_HAS_T1, o->time.t1.len, 4u) &&          // sec 9.11
                             dhcp4_fixed_ok(o->has, DHCP4_HAS_T2, o->time.t2.len, 4u);            // sec 9.12
    const embed_bool lists = dhcp4_list_ok(o->has, DHCP4_HAS_ROUTER, o->list.router.len) &&
                             dhcp4_list_ok(o->has, DHCP4_HAS_DNS, o->list.dns.len) &&
                             dhcp4_list_ok(o->has, DHCP4_HAS_NTP, o->list.ntp.len);
    // RFC 3442: "its minimum length is 5 bytes", and the last route ends where the option does.
    const embed_bool routes = ((o->has & DHCP4_HAS_ROUTES) == 0u) ||
                              ((o->route.len >= DHCP4_ROUTE_MIN) && (o->route.at == 0u) && !o->route.bad);
    // RFC 6842 sec 3: "When a client receives a DHCP message containing a 'client identifier' option,
    // the client MUST compare that client identifier to the one it is configured to send. If the two
    // client identifiers do not match, the client MUST silently discard the message."
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    const embed_bool client_id =
        ((o->has & DHCP4_HAS_CLIENT_ID) == 0u) ||
        (!o->client_id.bad && (o->client_id.len == (embed_u16)(IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + o->cfg->duid_len)));
#else
    const embed_bool client_id = (o->has & DHCP4_HAS_CLIENT_ID) == 0u;
#endif
    return (fixed && lists && routes && client_id) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 2131 sec 4.1: "The options in the 'options' field MUST be interpreted first, so that any
// 'option overload' options may be interpreted. The 'file' field MUST be interpreted next (if the
// 'option overload' option indicates that the 'file' field contains DHCP options), followed by the
// 'sname' field." RFC 3396 sec 5 gives the same order to "the aggregate option buffer".
//
// RFC 3396 sec 5: "the buffers MUST appear in the locations in the DHCP packet described in RFC 2131 [3]."
static embed_bool dhcp4_parse(const embed_u8 *msg, embed_word len, Dhcp4Opts *o, Dhcp4Io *io, const IdemIpDhcp4Cfg *cfg)
{
    mmgr_buf_zero(o, EMBED_SIZEOF(*o));
    o->io = io;
    o->cfg = cfg;
    // Explicit cast narrows the options: input refuses a message that is shorter than its fixed part.
    if (!dhcp4_walk(msg + IDEMIP_DHCP4_MSG_OFF_OPTIONS, (embed_word)(len - IDEMIP_DHCP4_MSG_OFF_OPTIONS), o,
                    EMBED_TRUE))
    {
        return EMBED_FALSE;
    }
    if ((o->has & DHCP4_HAS_OVERLOAD) != 0u)
    {
        // sec 9.3: length 1, and the values 1, 2 and 3.
        if ((o->overload.len != 1u) || (o->overload.word == 0u) ||
            (o->overload.word > (DHCP4_OVERLOAD_FILE | DHCP4_OVERLOAD_SNAME)))
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows the value: the test above holds it at 3 or less.
        o->regions = (embed_u8)o->overload.word;
        if (((o->regions & DHCP4_OVERLOAD_FILE) != 0u) &&
            !dhcp4_walk(msg + IDEMIP_DHCP4_MSG_OFF_FILE, DHCP4_FILE_LEN, o, EMBED_FALSE))
        {
            return EMBED_FALSE;
        }
        if (((o->regions & DHCP4_OVERLOAD_SNAME) != 0u) &&
            !dhcp4_walk(msg + IDEMIP_DHCP4_MSG_OFF_SNAME, DHCP4_SNAME_LEN, o, EMBED_FALSE))
        {
            return EMBED_FALSE;
        }
    }
    if (!dhcp4_whole(o))
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the type: dhcp4_whole holds option 53 at one octet.
    o->msg_type = (embed_u8)o->type.word;
    return EMBED_TRUE;
}

// --- what a received message changes ---------------------------------------

// The lesser of @p count and @p bound.
static embed_u16 dhcp4_least(embed_u16 count, embed_u16 bound)
{
    // Explicit cast narrows the promoted result back to the width of both operands.
    return (embed_u16)((count < bound) ? count : bound);
}

#if IDEMIP_ENABLE_DHCP4_FQDN
// Report the option 81 of the message. RFC 4702 sec 2 gives it 3 octets at least, and sec 2.1 has the
// server "use the same encoding as that used by the client", which is the wire format. An option that
// breaks one of these, or whose name is not whole labels, is ignored, and the lease stands without it. A
// client that sent no option 81 ignores one.
//
// RFC 4702 sec 2.1: "A server MUST use the same encoding as that used by the client."
// RFC 4702 sec 2.1: "DHCP clients and servers that send the Client FQDN option MUST clear the MBZ bits, and they MUST
// ignore these bits."
// RFC 4702 sec 2.3.1: "The use of ASCII encoding in this option SHOULD be considered deprecated."
static void dhcp4_report_fqdn(Dhcp4Io *io, const Dhcp4Opts *o)
{
    if ((o->cfg->fqdn_update == IDEMIP_DHCP4_FQDN_UPDATE_NONE) || (o->fqdn.len < IDEMIP_DHCP4_FQDN_HEAD) ||
        ((o->fqdn.flags & IDEMIP_DHCP4_FQDN_E) == 0u))
    {
        return;
    }
    const embed_u16 total = (embed_u16)(o->fqdn.len - IDEMIP_DHCP4_FQDN_HEAD);
    const embed_bool fits = (total <= IDEMIP_DHCP4_FQDN_MAX) ? EMBED_TRUE : EMBED_FALSE;
    if (fits && !dhcp4_name_ok(io->fqdn, total))
    {
        return;
    }
    io->fqdn_flags = o->fqdn.flags & IDEMIP_DHCP4_FQDN_MASK;
    io->fqdn_total = total;
    // Explicit cast narrows the promoted result back to the width of the count.
    io->fqdn_len = (embed_u16)(fits ? total : 0u);
}
#endif

// The parameters a DHCPOFFER or DHCPACK carried. An option the message left out leaves what the
// machine already holds: RFC 2132 sec 9.7 makes the server identifier optional in a DHCPACK, and
// RFC 2131 sec 3.1 says an ACK's parameters "SHOULD NOT conflict with those in the earlier DHCPOFFER".
static void dhcp4_adopt(embed_u8 *work, const Dhcp4Opts *o)
{
    Dhcp4Io *io = DHCP4_IO(work);
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if ((o->has & DHCP4_HAS_MASK) != 0u)
    {
        ctx->subnet_mask = o->subnet_mask.word;
    }
    if ((o->has & DHCP4_HAS_ROUTES) != 0u)
    {
        // RFC 3442: "If the DHCP server returns both a Classless Static Routes option and a Router
        // option, the DHCP client MUST ignore the Router option." The default route of option 121,
        // when it has one, names the router.
        ctx->router = o->route.default_gw;
        io->route_total = o->route.total;
        // Explicit cast narrows the promoted result back to the width of the count.
        io->route_count = (embed_u16)((o->route.total <= IDEMIP_DHCP4_ROUTE_MAX) ? o->route.total : 0u);
    }
    else if ((o->has & DHCP4_HAS_ROUTER) != 0u)
    {
        ctx->router = o->router_first;
    }
    if ((o->has & DHCP4_HAS_SERVER_ID) != 0u)
    {
        ctx->server_id = o->server_id.word;
    }
    // The addresses decoded into the operand block as the message was read. A list with more than
    // its bound reports the first of them, which are the ones the server prefers.
    // Explicit casts narrow the counts: each is a quarter of a 16-bit octet count.
    io->dns_total = (embed_u16)(o->list.dns.len >> 2);
    io->dns_count = dhcp4_least(io->dns_total, IDEMIP_DHCP4_DNS_MAX);
    io->ntp_total = (embed_u16)(o->list.ntp.len >> 2);
    io->ntp_count = dhcp4_least(io->ntp_total, IDEMIP_DHCP4_NTP_MAX);
#if IDEMIP_ENABLE_DHCP4_FQDN
    dhcp4_report_fqdn(io, o);
#endif
#if IDEMIP_RUNS_SIXRD
    dhcp4_report_sixrd(io, o);
#endif
}

#if IDEMIP_ENABLE_DHCP4_FORCERENEW
// Whether the message has an option 90 of the RFC 6704 sec 3.1.2 protocol with a value of type @p type.
static embed_bool dhcp4_auth_is(const Dhcp4Opts *o, embed_u8 type)
{
    const embed_u8 *const auth = o->auth;
    return ((auth != EMBED_NULL) && (auth[IDEMIP_DHCP4_AUTH_OFF_PROTOCOL] == IDEMIP_DHCP4_AUTH_PROTOCOL_KEY) &&
            (auth[IDEMIP_DHCP4_AUTH_OFF_ALGORITHM] == IDEMIP_DHCP4_AUTH_HMAC_MD5) &&
            (auth[IDEMIP_DHCP4_AUTH_OFF_RDM] == IDEMIP_DHCP4_AUTH_RDM_COUNTER) &&
            (auth[IDEMIP_DHCP4_AUTH_OFF_TYPE] == type))
               ? EMBED_TRUE
               : EMBED_FALSE;
}

// The 64-bit replay detection value of option 90.
static embed_u64 dhcp4_replay(const Dhcp4Opts *o)
{
    return EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = o->auth + IDEMIP_DHCP4_AUTH_OFF_REPLAY,
                      .width = MMGR_ENDIAN_64);
}

// Whether the replay detection value of option 90 is past the last one. RFC 3118 sec 2: "If the RDM field
// contains 0x00, the replay detection field MUST be set to the value of a monotonically increasing
// counter."
// RFC 3118 sec 2: "If the RDM field contains 0x00, the replay detection field MUST be set to the value of a
// monotonically increasing counter." RFC 3118 sec 2: "This method MUST be supported by all protocols."
static embed_bool dhcp4_replay_ok(const Dhcp4Ctx *ctx, const Dhcp4Opts *o)
{
    const embed_u64 last = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->replay);
    return (dhcp4_replay(o) > last) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 6704 sec 3.1.4: "The client MUST record the Forcerenew Nonce from any valid ACK it receives, if the ACK
// contains one." Sec 3.1.3 has a server leave the nonce out of the answer to a renewal, so a DHCPACK
// without one keeps the nonce that the client holds. The nonce is for "authenticating subsequent
// Forcerenew messages from that server", so the DHCPACK of another server drops it. A counter that did
// not move past the last one of the same server makes the option a replay.
static void dhcp4_nonce(Dhcp4Ctx *ctx, const Dhcp4Opts *o)
{
    ctx->nonce_due = EMBED_FALSE;
    if (ctx->nonce_server != ctx->server_id)
    {
        ctx->nonce_held = EMBED_FALSE;
    }
    if (!ctx->cfg->forcerenew || !dhcp4_auth_is(o, IDEMIP_DHCP4_AUTH_TYPE_NONCE) ||
        (ctx->nonce_held && !dhcp4_replay_ok(ctx, o)))
    {
        return;
    }
    ctx->nonce_held = EMBED_TRUE;
    ctx->nonce_server = ctx->server_id;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->replay, .count = dhcp4_replay(o));
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->nonce, .at = o->auth + IDEMIP_DHCP4_AUTH_OFF_VALUE,
               .size = EMBED_SIZEOF(ctx->nonce));
}
#endif

// One time of the lease with its random part. RFC 2131 sec 4.4.5: "Times T1 and T2 SHOULD be chosen with some random
// 'fuzz' around a fixed value, to avoid synchronization of client reacquisition." The part goes from 1/32 of the lease
// under @p middle to nearly 1/32 over it, so T1 stays less than T2, and T2 less than the lease. @p word has 16 bits.
static embed_u32 dhcp4_fuzz(embed_u32 middle, embed_u32 lease, embed_u32 word)
{
    const embed_u32 width = lease >> 4;
    // Explicit cast widens the width for the product, and the shift makes the product less than the width.
    return (middle - (width >> 1)) + (embed_u32)(((embed_u64)width * word) >> 16);
}

// The lease a DHCPACK carried, and the sec 4.4.5 times over it. T1 and T2 default to "(0.5 *
// duration_of_lease)" and "(0.875 * duration_of_lease)", both exact as shifts, and sec 4.4.5 requires
// "T1 MUST be earlier than T2, which, in turn, MUST be earlier than the time at which the client's
// lease will expire", so an offered pair that is not is replaced by the defaults.
static void dhcp4_lease(embed_u8 *work, const Dhcp4Opts *o, const embed_u8 *msg)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    // Explicit cast narrows the read to its width.
    ctx->offered_ip = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DHCP4_MSG_OFF_YIADDR,
                                            .width = MMGR_ENDIAN_32); // sec 2, 'yiaddr'
    if ((o->has & DHCP4_HAS_LEASE) != 0u)
    {
        ctx->lease_s = o->time.lease.word;
    }
    embed_u32 lease = ctx->lease_s;
    const embed_u32 word = DHCP4_IO(work)->input_args.rand;
    embed_u32 t1 = dhcp4_fuzz(lease >> 1, lease, word & 0xFFFFu);
    embed_u32 t2 = dhcp4_fuzz(lease - (lease >> 3), lease, word >> 16);
    if (dhcp4_timed(lease))
    {
        // sec 4.4.5 makes each of T1 and T2 "configurable by the server through options" with its own
        // default, so a present option 58 governs T1 whether or not option 59 came with it. The
        // ordering test then runs over whatever pair that leaves, and an inconsistent one falls back
        // to both defaults: "T1 MUST be earlier than T2, which, in turn, MUST be earlier than the
        // time at which the client's lease will expire."
        embed_u32 want_t1 = ((o->has & DHCP4_HAS_T1) != 0u) ? o->time.t1.word : t1;
        embed_u32 want_t2 = ((o->has & DHCP4_HAS_T2) != 0u) ? o->time.t2.word : t2;
        if ((want_t1 < want_t2) && (want_t2 < lease))
        {
            t1 = want_t1;
            t2 = want_t2;
        }
    }
    else
    {
        t1 = lease; // a lease of zero or of sec 3.3's infinity runs no T1 and no T2
        t2 = lease;
    }
    ctx->t1_s = t1;
    ctx->t2_s = t2;
    // sec 4.4.5: "the client computes the lease expiration time as the sum of the time at which the
    // client sent the DHCPREQUEST message and the duration of the lease in the DHCPACK message".
    // sec 4.4.5: "T1 MUST be earlier than T2, which, in turn, MUST be earlier than the time at
    // which the client's lease will expire." The deadlines sit on the 64-bit millisecond clock, so
    // the full 32-bit second range sec 3.3 gives option 51 is representable and the three never
    // collapse onto one instant.
    const IdemIpMs sent_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->sent_ms);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->t1_ms,
               .count = sent_ms + idemip_ms_from_s(t1));
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->t2_ms,
               .count = sent_ms + idemip_ms_from_s(t2));
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->expire_ms,
               .count = sent_ms + idemip_ms_from_s(lease));
    ctx->state = IDEMIP_DHCP4_BOUND;
    ctx->counts = EMBED_FALSE; // the renewal counts from its own first message
    ctx->owed = 0u;
    ctx->sent = 0u;
    ctx->retries = 0u;
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    ctx->rapid = EMBED_FALSE;
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    dhcp4_nonce(ctx, o);
#endif
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
               .count = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms));
}

#if IDEMIP_ENABLE_DHCP4_V6ONLY
// The RFC 8925 sec 3.2 V6ONLY_WAIT that option 108 gives, or 0 when this client ignores the option.
// sec 3.2: "If the client did not include the IPv6-Only Preferred option code in the Parameter Request
// List in the DHCPDISCOVER or DHCPREQUEST message, it MUST ignore the IPv6-Only Preferred option in
// any messages received from the server." sec 3.1: "The client MUST ignore the IPv6-Only Preferred
// option if the length field value is not 4." RFC 3396 sec 4 joins the instances before that test.
//
// RFC 8925 sec 3.1: "The client MUST process that field as described in Section 3.2."
// RFC 8925 sec 3.4: "The time for which the client SHOULD stop the DHCPv4 configuration process."
// RFC 8925 sec 3.4: "The value MUST NOT be less than MIN_V6ONLY_WAIT seconds."
// RFC 8925 sec 3.2: "and MUST ignore that option in packets received from DHCPv4 servers."
static embed_u32 dhcp4_v6only_wait(const Dhcp4Ctx *ctx, const Dhcp4Opts *o)
{
    if (!ctx->cfg->v6only || ((o->has & DHCP4_HAS_V6ONLY) == 0u) || (o->v6only.len != 4u))
    {
        return 0u;
    }
    // sec 3.2: "If the IPv6-Only Preferred option returned by the server contains a value greater than
    // or equal to MIN_V6ONLY_WAIT, the client SHOULD set the V6ONLY_WAIT timer to that value.
    // Otherwise, the client SHOULD set the V6ONLY_WAIT timer to MIN_V6ONLY_WAIT."
    return (o->v6only.word >= IDEMIP_DHCP4_V6ONLY_WAIT_MIN_S) ? o->v6only.word : IDEMIP_DHCP4_V6ONLY_WAIT_MIN_S;
}

// sec 3.2: "The client SHOULD stop the DHCPv4 configuration process for V6ONLY_WAIT seconds or until a
// network attachment event, whichever happens first." The machine halts in INIT and holds no address.
// Start is BUSY until the wait passes, and stop ends the wait at a network attachment event.
static void dhcp4_v6only_stop(embed_u8 *work, embed_u32 wait_s)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    dhcp4_halt(work);
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
               .count = now_ms + idemip_ms_from_s(wait_s));
    DHCP4_IO(work)->v6only_wait_s = wait_s;
}
#endif

// sec 4.4.1: an offer is collected in SELECTING, and the selected one supplies the 'server identifier'
// that sec 3.1 makes the DHCPREQUEST carry, so an offer without option 54 cannot be selected. The
// first acceptable offer is taken, which sec 4.4.1 permits: "e.g., the first DHCPOFFER message".
//
// RFC 2131 sec 3.1: "The 'requested IP address' option MUST be set to the value of 'yiaddr' in the DHCPOFFER message
// from the server."
// RFC 1542 sec 3.3: "The client SHOULD adopt the IP address specified in 'yiaddr' and begin using it as soon as
// possible."
// RFC 8925 sec 3.2: "the client MUST proceed as normal with a DHCPREQUEST."
static embed_bool dhcp4_offer(embed_u8 *work, const Dhcp4Opts *o, const embed_u8 *msg)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->state != IDEMIP_DHCP4_SELECTING)
    {
        return EMBED_FALSE; // Figure 5 discards an offer in every other state
    }
    if ((o->has & DHCP4_HAS_SERVER_ID) == 0u)
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_DHCP4_V6ONLY
    // RFC 8925 sec 3.2: "If the client includes the IPv6-Only Preferred option code in the Parameter
    // Request List and the DHCPOFFER message from the server contains a valid IPv6-Only Preferred
    // option, the client SHOULD NOT request the IPv4 address provided in the DHCPOFFER." The first
    // acceptable offer is the selected one, so its option governs.
    const embed_u32 wait_s = dhcp4_v6only_wait(ctx, o);
    if (wait_s != 0u)
    {
        dhcp4_v6only_stop(work, wait_s);
        return EMBED_TRUE;
    }
#endif
    dhcp4_adopt(work, o);
    if ((o->has & DHCP4_HAS_LEASE) != 0u)
    {
        ctx->lease_s = o->time.lease.word; // RFC 2132 sec 9.2: the lease "it is willing to offer"
    }
    // Explicit cast narrows the read to its width.
    ctx->offered_ip = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DHCP4_MSG_OFF_YIADDR,
                                            .width = MMGR_ENDIAN_32);
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    ctx->nonce_due = ctx->cfg->forcerenew && o->nonce_capable;
#endif
    // Figure 5: "Select offer/send DHCPREQUEST" moves SELECTING to REQUESTING.
    ctx->state = IDEMIP_DHCP4_REQUESTING;
    ctx->retries = 0u;
    ctx->sent = 0u;
    ctx->owed = (embed_u8)IDEMIP_DHCP4_REQUEST;
    return EMBED_TRUE;
}

#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
// Whether the message is the RFC 4039 answer to a DHCPDISCOVER of this client. The DHCPDISCOVER carried
// option 80, no lease has followed it, and the message has a valid option 80. sec 4 gives that option a
// length of 0, so one with data is not a Rapid Commit option.
static embed_bool dhcp4_is_rapid(const Dhcp4Ctx *ctx, const Dhcp4Opts *o)
{
    return (ctx->rapid && ((o->has & DHCP4_HAS_RAPID_COMMIT) != 0u) && (o->rapid_len == 0u)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 4039 sec 3: "if the client receives a DHCPACK message with a Rapid Commit option, it SHOULD process
// the DHCPACK immediately (without waiting for additional DHCPOFFER or DHCPACK messages) and use the
// address and configuration information contained therein." The machine can be in REQUESTING with the
// offer of another server, so nothing of that offer stays. RFC 2131 Table 3 makes the server identifier
// and the lease time a MUST in a DHCPACK, so the client discards a message without one. The lease runs from the
// DHCPDISCOVER, which is the request that this DHCPACK answers.
static embed_bool dhcp4_rapid_ack(embed_u8 *work, const Dhcp4Opts *o, const embed_u8 *msg)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (((o->has & DHCP4_HAS_SERVER_ID) == 0u) || ((o->has & DHCP4_HAS_LEASE) == 0u))
    {
        return EMBED_FALSE;
    }
    ctx->subnet_mask = 0u;
    ctx->router = 0u;
    ctx->sent_ms = ctx->discover_ms;
    dhcp4_adopt(work, o);
    dhcp4_lease(work, o, msg);
    return EMBED_TRUE;
}
#endif

#if IDEMIP_ENABLE_DHCP4_FORCERENEW
// Whether RFC 6704 sec 3.1.4 refuses a DHCPACK: "If the server has indicated capability for Forcerenew Nonce
// Authentication protocol in the DHCP OFFER and the subsequent ACK received by the client while in the
// selecting state omits a valid DHCP authentication option for the Forcerenew Nonce Authentication
// protocol, the client MUST discard the message and return to the INIT state." A rapid DHCPACK can come
// from a server that is not the one that offered, and that server has indicated nothing.
// RFC 6704 sec 3.1.4: "The client MUST validate the DHCP ACK message contains a Forcerenew Nonce in a DHCP
// authentication option."
static embed_bool dhcp4_nonce_missing(const Dhcp4Ctx *ctx, const Dhcp4Opts *o)
{
    if (!ctx->nonce_due || dhcp4_auth_is(o, IDEMIP_DHCP4_AUTH_TYPE_NONCE))
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    if (dhcp4_is_rapid(ctx, o) && (o->server_id.word != ctx->server_id))
    {
        return EMBED_FALSE;
    }
#endif
    return EMBED_TRUE;
}

// Whether the digest in option 90 is that of the message. RFC 6704 sec 3.1.4: the client computes the HMAC-MD5
// "over the DHCP Forcerenew message (after setting the HMAC-MD5 field in the Authentication option to
// zero), using the Forcerenew Nonce received from the server." RFC 3118 sec 3: "a DHCP relay agent may
// alter the values of the 'giaddr' and 'hops' fields in the DHCP message, the contents of those two fields
// MUST be set to zero for the computation". The message is the caller's, so the zeros come from here. The
// compare reads each octet, so its time does not show where the first difference is.
static embed_bool dhcp4_digest_ok(Dhcp4Ctx *ctx, const Dhcp4Opts *o, const embed_u8 *msg, embed_word len)
{
    static const embed_u8 zeros[IDEMIP_DHCP4_AUTH_VALUE_LEN] = {0u};
    embed_u8 *const hash = (embed_u8 *)(void *)ctx->hash;
    const embed_u8 *const digest = o->auth + IDEMIP_DHCP4_AUTH_OFF_VALUE;
    const embed_u8 *const behind = digest + IDEMIP_DHCP4_AUTH_VALUE_LEN;
    md5.hmac_begin(hash, ctx->nonce, EMBED_SIZEOF(ctx->nonce));
    md5.take(hash, msg, IDEMIP_DHCP4_MSG_OFF_HOPS);
    md5.take(hash, zeros, IDEMIP_DHCP4_MSG_OFF_XID - IDEMIP_DHCP4_MSG_OFF_HOPS);
    md5.take(hash, msg + IDEMIP_DHCP4_MSG_OFF_XID, IDEMIP_DHCP4_MSG_OFF_GIADDR - IDEMIP_DHCP4_MSG_OFF_XID);
    md5.take(hash, zeros, IDEMIP_DHCP4_MSG_OFF_CHADDR - IDEMIP_DHCP4_MSG_OFF_GIADDR);
    // Explicit casts widen each distance: option 90 is behind 'giaddr' and in the message, so none is negative.
    md5.take(hash, msg + IDEMIP_DHCP4_MSG_OFF_CHADDR, (embed_word)((digest - msg) - IDEMIP_DHCP4_MSG_OFF_CHADDR));
    md5.take(hash, zeros, IDEMIP_DHCP4_AUTH_VALUE_LEN);
    md5.take(hash, behind, len - (embed_word)(behind - msg));
    const embed_u8 *const want = md5.hmac_finish(hash);
    embed_u32 differ = 0u;
    for (embed_word at = 0u; at < IDEMIP_DHCP4_AUTH_VALUE_LEN; at++)
    {
        differ |= (embed_u32)want[at] ^ (embed_u32)digest[at];
    }
    return (differ == 0u) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 3203 sec 2.2: "Upon receipt of the unicast FORCERENEW message, the client will change its state to the
// RENEW state, and will then try to renew its lease according to normal DHCP procedures." RFC 3118 sec 5.3
// has the receiver check the replay detection value first and then the digest, and RFC 6704 sec 5: "FORCERENEW
// messages failing the authentication should be silently discarded by the client." A machine holds a nonce
// only with a lease. One with a DHCPRELEASE or a DHCPDECLINE to send gives the lease up and does not renew it.
// RFC 6704 sec 3: "The Forcerenew message MUST be authenticated using either"
// RFC 6704 sec 5: "the FORCERENEW message MUST be authenticated using the procedures"
static embed_bool dhcp4_forcerenew(embed_u8 *work, const Dhcp4Opts *o, const embed_u8 *msg, embed_word len)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (!DHCP4_IO(work)->input_args.unicast || !ctx->nonce_held ||
        ((ctx->owed != 0u) && (ctx->owed != (embed_u8)IDEMIP_DHCP4_REQUEST)) ||
        !dhcp4_auth_is(o, IDEMIP_DHCP4_AUTH_TYPE_DIGEST) || !dhcp4_replay_ok(ctx, o) ||
        !dhcp4_digest_ok(ctx, o, msg, len))
    {
        return EMBED_FALSE;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->replay, .count = dhcp4_replay(o));
    ctx->state = IDEMIP_DHCP4_RENEWING;
    ctx->sent = (embed_u8)IDEMIP_DHCP4_REQUEST;
    ctx->retries = 0u;
    ctx->owed = (embed_u8)IDEMIP_DHCP4_REQUEST;
    return EMBED_TRUE;
}
#endif

// Figure 5: a DHCPACK records the lease and sets T1 and T2 out of REQUESTING, REBOOTING, RENEWING and
// REBINDING. sec 4.4.3's DHCPACK answering a DHCPINFORM carries no lease, so it sets the parameters
// alone: "Once a DHCPACK message with an 'xid' field matching that in the client's DHCPINFORM message
// arrives from any server, the client is initialized."
static embed_bool dhcp4_ack(embed_u8 *work, const Dhcp4Opts *o, const embed_u8 *msg)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->sent == (embed_u8)IDEMIP_DHCP4_INFORM)
    {
        dhcp4_adopt(work, o);
        ctx->sent = 0u;
        ctx->owed = 0u;
        ctx->retries = 0u;
        return EMBED_TRUE;
    }
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    if (dhcp4_nonce_missing(ctx, o))
    {
        dhcp4_halt(work);
        return EMBED_TRUE;
    }
#endif
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    if (dhcp4_is_rapid(ctx, o))
    {
        return dhcp4_rapid_ack(work, o, msg);
    }
#endif
    // The four states are written out because Figure 5 draws an arrow into each of them.
    if ((ctx->state != IDEMIP_DHCP4_REQUESTING) && (ctx->state != IDEMIP_DHCP4_REBOOTING) &&
        (ctx->state != IDEMIP_DHCP4_RENEWING) && (ctx->state != IDEMIP_DHCP4_REBINDING))
    {
        return EMBED_FALSE; // sec 4.4.1 discards an ACK in SELECTING, Figure 5 discards one in BOUND
    }
#if IDEMIP_ENABLE_DHCP4_V6ONLY
    // RFC 8925 sec 3.2: "If the client is in the INIT-REBOOT state, it SHOULD stop the DHCPv4
    // configuration process or disable the IPv4 stack completely for V6ONLY_WAIT seconds or until the
    // network attachment event, whichever happens first." The ACK of that exchange arrives in
    // REBOOTING, as Figure 5 draws it. "If the client is in any other state, it SHOULD continue to use
    // the assigned IPv4 address until further DHCPv4 reconfiguration events."
    const embed_u32 wait_s = dhcp4_v6only_wait(ctx, o);
    if ((ctx->state == IDEMIP_DHCP4_REBOOTING) && (wait_s != 0u))
    {
        dhcp4_v6only_stop(work, wait_s);
        return EMBED_TRUE;
    }
#endif
    dhcp4_adopt(work, o);
    dhcp4_lease(work, o, msg);
    return EMBED_TRUE;
}

// Figure 5: a DHCPNAK restarts out of REQUESTING and REBOOTING and halts the network out of RENEWING
// and REBINDING, both of which hold no lease afterwards. sec 3.2: a client that cannot reuse its
// remembered address "must instead request a new address by restarting the configuration process",
// which is start with the fresh 'xid' sec 4.4.1 requires of it.
static embed_bool dhcp4_nak(embed_u8 *work)
{
    const Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if ((ctx->state != IDEMIP_DHCP4_REQUESTING) && (ctx->state != IDEMIP_DHCP4_REBOOTING) &&
        (ctx->state != IDEMIP_DHCP4_RENEWING) && (ctx->state != IDEMIP_DHCP4_REBINDING))
    {
        return EMBED_FALSE;
    }
    dhcp4_halt(work);
    return EMBED_TRUE;
}

// One received message. RFC 1542 sec 2.1 discards a message whose 'op' is neither code, sec 4.1 makes
// 'xid' what a reply is matched on, and sec 4.2 makes 'chaddr' the client's identity when no 'client
// identifier' was sent. A message that fails any test, or that this state discards, changes nothing.
//
// RFC 1542 sec 2.1: "are larger than the minimum size specified by [1] MUST also be accepted."
// RFC 1542 sec 3.1.2: "A client MUST ignore these bits in all BOOTREPLY messages it receives."
// RFC 1542 sec 3.4: "MUST NOT interpret the 'giaddr' field of a BOOTREPLY message to be the IP address of an IP
// router."
// RFC 1542 sec 3.4: "SHOULD completely ignore the contents of the 'giaddr' field in BOOTREPLY messages."
static embed_bool dhcp4_take(embed_u8 *work)
{
    Dhcp4Io *io = DHCP4_IO(work);
    const Dhcp4Ctx *ctx = DHCP4_CTX(work);
    const IdemIpDhcp4Cfg *cfg = ctx->cfg;
    const embed_u8 *msg = io->input_args.msg;
    // RFC 1542 sec 2.1: "The IP Total Length and UDP Length must be large enough to contain the
    // minimal BOOTP header of 300 octets (in the UDP data field)", and "BOOTP messages not meeting
    // these consistency checks MUST be silently discarded". The build path already holds to the same
    // 300 octets. No UDP datagram over IPv4 holds more than IDEMIP_DHCP4_MSG_MAX octets.
    if ((msg == EMBED_NULL) || (io->input_args.len < IDEMIP_DHCP4_MSG_BOOTP_MIN) ||
        (io->input_args.len > IDEMIP_DHCP4_MSG_MAX))
    {
        return EMBED_FALSE;
    }
    if (msg[IDEMIP_DHCP4_MSG_OFF_OP] != IDEMIP_DHCP4_OP_BOOTREPLY)
    {
        return EMBED_FALSE;
    }
    // RFC 2132 sec 2: the cookie "identifies the mode in which the succeeding data is to be
    // interpreted", so options are read only behind it.
    // Explicit cast narrows the read to its width.
    if ((embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DHCP4_MSG_OFF_COOKIE,
                              .width = MMGR_ENDIAN_32) != IDEMIP_DHCP4_MAGIC_COOKIE)
    {
        return EMBED_FALSE;
    }
    // Explicit cast narrows the read to its width.
    const embed_bool ours = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DHCP4_MSG_OFF_XID,
                                                  .width = MMGR_ENDIAN_32) == ctx->xid;
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    // A DHCPFORCERENEW answers no request, so RFC 3203 gives it no 'xid' to match. The digest proves its sender,
    // and only a machine that holds a nonce can check one.
    const embed_bool readable = ours || ctx->nonce_held;
#else
    const embed_bool readable = ours;
#endif
    if (!readable)
    {
        return EMBED_FALSE;
    }
    if ((msg[IDEMIP_DHCP4_MSG_OFF_HTYPE] != cfg->htype) || (msg[IDEMIP_DHCP4_MSG_OFF_HLEN] != cfg->hlen))
    {
        return EMBED_FALSE;
    }
    if (!idemip_bytes_eq(msg + IDEMIP_DHCP4_MSG_OFF_CHADDR, cfg->chaddr, cfg->hlen))
    {
        return EMBED_FALSE;
    }
    Dhcp4Opts o;
    if (!dhcp4_parse(msg, io->input_args.len, &o, io, cfg))
    {
        return EMBED_FALSE;
    }
    if ((o.has & DHCP4_HAS_MSG_TYPE) == 0u)
    {
        return EMBED_FALSE; // sec 4.1: the type is an option, and a message without one says nothing
    }
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    if (o.msg_type == (embed_u8)IDEMIP_DHCP4_FORCERENEW)
    {
        io->msg_type = o.msg_type;
        return dhcp4_forcerenew(work, &o, msg, io->input_args.len);
    }
    if (!ours)
    {
        return EMBED_FALSE;
    }
#endif
    io->msg_type = o.msg_type;
    switch (o.msg_type)
    {
    case (embed_u8)IDEMIP_DHCP4_OFFER:
        return dhcp4_offer(work, &o, msg);
    case (embed_u8)IDEMIP_DHCP4_ACK:
        return dhcp4_ack(work, &o, msg);
    case (embed_u8)IDEMIP_DHCP4_NAK:
        return dhcp4_nak(work);
    default:
        // sec 4.4: "A client can receive the following messages from a server:" DHCPOFFER, DHCPACK and
        // DHCPNAK. Every other type is a client's own and is discarded here.
        return EMBED_FALSE;
    }
}

// --- what a message to send looks like -------------------------------------

// RFC 2132 sec 2: a tag octet, a length octet, then that many octets of data.
static embed_word dhcp4_opt_u8(embed_u8 *out, embed_word at, embed_u8 code, embed_u8 v)
{
    out[at] = code;
    out[at + 1u] = 1u;
    out[at + 2u] = v;
    return at + 3u;
}

static embed_word dhcp4_opt_u16(embed_u8 *out, embed_word at, embed_u8 code, embed_u16 v)
{
    out[at] = code;
    out[at + 1u] = 2u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + 2u, .val = v, .width = MMGR_ENDIAN_16);
    return at + 4u;
}

static embed_word dhcp4_opt_u32(embed_u8 *out, embed_word at, embed_u8 code, embed_u32 v)
{
    out[at] = code;
    out[at + 1u] = 4u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + 2u, .val = v, .width = MMGR_ENDIAN_32);
    return at + 6u;
}

// One option of @p len octets of data.
static embed_word dhcp4_opt_octets(embed_u8 *out, embed_word at, embed_u8 code, const void *data, embed_u8 len)
{
    out[at] = code;
    out[at + 1u] = len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + at + 2u, .at = data, .size = len);
    // Explicit cast narrows an offset that the size of the message bounds.
    return (embed_word)(at + 2u + len);
}

#if IDEMIP_ENABLE_DHCP4_FQDN
// Option 81 in the one or two instances that its length needs. RFC 3396 sec 4 splits a long option and
// keeps the order of its octets. RFC 4702 sec 2.1 has the client set the O bit and the MBZ bits to 0, and
// the E bit to 1 for the wire format. The two RCODE octets are 0 by sec 2.2.
//
// RFC 4702 sec 2.1: "A client sets the bit to 0 to indicate the server SHOULD NOT perform the updates and 1 to indicate
// the server SHOULD perform the updates."
// RFC 4702 sec 2.1: "A client MUST set this bit to 0."
// RFC 4702 sec 2.1: "or to 1 to request that the server SHOULD NOT perform any DNS updates."
// RFC 4702 sec 2.1: "This encoding SHOULD be used by clients and MUST be supported by servers."
// RFC 4702 sec 2.1: "DHCP clients and servers that send the Client FQDN option MUST clear the MBZ bits, and they MUST
// ignore these bits."
// RFC 4702 sec 2.2: "A client SHOULD set these to 0 when sending the option and SHOULD ignore them on receipt."
// RFC 4702 sec 2.3: "If the DHCP client uses the canonical wire format, it MUST set the "E" bit in the Flags field to
// 1."
// RFC 4702 sec 2.3: "the client and server MUST NOT alter the Domain Name field contents unless the FQDN has actually
// changed."
// RFC 4702 sec 3.2: "The "S", "O", and "N" bits in the Flags field in the option MUST be 0."
// RFC 4702 sec 3.3: "The "S" bit in the Flags field in the option MUST be 1, and the "O" and "N" bits MUST be 0."
// RFC 4702 sec 3.4: "The "N" bit in the Flags field in the option MUST be 1, and the "S" and "O" bits MUST be 0."
// RFC 4702 sec 2.1: "A client sets this bit to 0 to request that the server SHOULD perform updates"
// RFC 4702 sec 2.1: "If the 'N' bit is 1, the 'S' bit MUST be 0."
// RFC 4702 sec 3.3: "in the option MUST be 1, and the 'O' and 'N' bits MUST be 0."
// RFC 4702 sec 3.4: "in the option MUST be 1, and the 'S' and 'O' bits MUST be 0."
//
// RFC 3396 sec 1: "We specify here the ordering that MUST be used by DHCP protocol agents when sending options with
// more than 255 bytes."
// RFC 3396 sec 1: "This method also MUST be used for splitting options that are shorter than 255 bytes, if for some
// reason the encoding agent needs to do so."
// RFC 3396 sec 4: "In this case, the encoding agent MUST follow the algorithm specified here."
// RFC 3396 sec 4: "A DHCP protocol agent SHOULD NOT split an option as described in this document unless it has no
// choice, or it knows that its peer can properly handle split options."
// RFC 3396 sec 6: "The split portions of the option MUST be stored in the aggregate option buffer in sequential order -
// the first split portion MUST be stored first in the aggregate option buffer, then the second portion, and so on."
// RFC 3396 sec 6: "Each split portion of an option MUST be stored in the aggregate option buffer as if it were a normal
// variable-length option as described in RFC 2132 [4]."
// RFC 3396 sec 6: "The length fields of each split portion of the option MUST add up to the total length of the option
// data."
// RFC 3396 sec 6: "For any given option being split, the option code field in each split portion MUST be the same."
static embed_word dhcp4_opt_fqdn(embed_u8 *out, embed_word at, const IdemIpDhcp4Cfg *cfg)
{
    const embed_word name_max = DHCP4_OPT_DATA_MAX - IDEMIP_DHCP4_FQDN_HEAD;
    const embed_word first = (cfg->fqdn_len > name_max) ? name_max : (embed_word)cfg->fqdn_len;
    const embed_word rest = (embed_word)cfg->fqdn_len - first;
    embed_u8 flags = IDEMIP_DHCP4_FQDN_E;
    if (cfg->fqdn_update == IDEMIP_DHCP4_FQDN_UPDATE_SERVER)
    {
        flags |= IDEMIP_DHCP4_FQDN_S;
    }
    else if (cfg->fqdn_update == IDEMIP_DHCP4_FQDN_UPDATE_OFF)
    {
        flags |= IDEMIP_DHCP4_FQDN_N;
    }
    else
    {
        // sec 3.2: a client that updates its own A RR leaves S and N at 0.
    }
    out[at] = IDEMIP_DHCP4_OPT_FQDN;
    // Explicit cast narrows the length: the first instance holds 255 octets at most.
    out[at + 1u] = (embed_u8)(IDEMIP_DHCP4_FQDN_HEAD + first);
    out[at + 2u] = flags;
    out[at + 3u] = 0u;
    out[at + 4u] = 0u;
    at += 5u;
    if (first != 0u)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + at, .at = cfg->fqdn, .size = first);
        at += first;
    }
    if (rest != 0u)
    {
        out[at] = IDEMIP_DHCP4_OPT_FQDN;
        // Explicit cast narrows the length: bind holds the name at 255 octets, so 3 are left at most.
        out[at + 1u] = (embed_u8)rest;
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + at + 2u, .at = cfg->fqdn + first, .size = rest);
        // Explicit cast narrows an offset that the size of the message bounds.
        at = (embed_word)(at + (2u + rest));
    }
    return at;
}
#endif

// The octets the widest message spans: every option, the RFC 4361 client identifier and the RFC 4702
// name included, and at least RFC 1542 sec 2.1's 300.
static embed_word dhcp4_need(const IdemIpDhcp4Cfg *cfg)
{
    embed_word widest = (embed_word)IDEMIP_DHCP4_FIXED_LEN + (embed_word)DHCP4_OPTS_MAX;
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    widest += DHCP4_CLIENT_ID_HEAD;
    widest += cfg->duid_len;
#endif
#if IDEMIP_ENABLE_DHCP4_FQDN
    widest += dhcp4_fqdn_span(cfg);
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    // Explicit cast narrows a sum of the options, each 257 octets at most.
    widest = (embed_word)(widest + (cfg->forcerenew ? DHCP4_NONCE_CAPABLE_SPAN : 0u));
#endif
#if IDEMIP_RUNS_SIXRD
    // Explicit cast narrows a sum of the options, each 257 octets at most.
    widest = (embed_word)(widest + (cfg->sixrd ? DHCP4_SIXRD_SPAN : 0u));
#endif
#if IDEMIP_ENABLE_DHCP4_VENDOR_CLASS
    // Explicit cast narrows a sum of the options, each 257 octets at most.
    widest = (embed_word)(widest + ((cfg->vendor_class_len != 0u) ? 2u + (embed_word)cfg->vendor_class_len : 0u));
#endif
    (void)cfg;
    return (widest > IDEMIP_DHCP4_MSG_BOOTP_MIN) ? widest : IDEMIP_DHCP4_MSG_BOOTP_MIN;
}

// Whether the client is under the RFC 7844 profile.
static embed_bool dhcp4_anonymous(const IdemIpDhcp4Cfg *cfg)
{
    return (embed_bool)(IDEMIP_ENABLE_DHCP_ANONYMITY && cfg->anonymous);
}

// One more code for the message, where @p wanted has it in.
static void dhcp4_add(embed_u8 *codes, embed_u8 *count, embed_u8 code, embed_bool wanted)
{
    if (wanted)
    {
        codes[*count] = code;
        *count += 1u;
    }
}

#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
// RFC 2131 sec 2: "The 'client identifier' chosen by a DHCP client MUST be unique to that client within the subnet to
// which the client is attached."
//
// RFC 2131 sec 2: "it MUST use that same identifier in all subsequent messages"
// RFC 2131 sec 3.1: "it MUST use the same 'client identifier' in the DHCPRELEASE message."
// RFC 2131 sec 3.2: "the client MUST use the same 'client identifier' in the DHCPREQUEST message."
// RFC 2131 sec 4.2: "the client MUST use the same 'client identifier' in all subsequent messages"
// RFC 4039 sec 3.1: "it MUST use the same 'client identifier' in the DHCPRELEASE message."
// RFC 4361 sec 6.4: "The client MUST explicitly provide a client identifier through the 'client identifier' option."
// RFC 4361 sec 6.4: "The DHCP client MUST NOT rely on the 'chaddr' field to identify it."
// RFC 4361 sec 6.4: "The client MUST include a unique identifier"
static embed_word dhcp4_opt_client_id(embed_u8 *out, embed_word at, const IdemIpDhcp4Cfg *cfg)
{
    out[at] = IDEMIP_DHCP4_OPT_CLIENT_ID;
    // Explicit cast narrows the length: dhcp4.h asserts the widest identifier fits one octet.
    out[at + 1u] = (embed_u8)(IDEMIP_DHCP4_CLIENT_ID_OFF_DUID + cfg->duid_len);
    out[at + 2u] = IDEMIP_DHCP4_CLIENT_ID_TYPE_DUID;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + 2u + IDEMIP_DHCP4_CLIENT_ID_OFF_IAID, .val = cfg->iaid,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + at + DHCP4_CLIENT_ID_HEAD, .at = cfg->duid,
               .size = cfg->duid_len);
    // Explicit cast narrows an offset that the size of the message bounds.
    return (embed_word)(at + DHCP4_CLIENT_ID_HEAD + cfg->duid_len);
}
#endif

#if IDEMIP_ENABLE_DHCP_ANONYMITY
// RFC 7844 sec 3.6: the client "SHOULD also randomly shuffle the ordering of option codes in the PRL". RFC 3442 still
// has the Classless Static Routes code before the Router code, so the two change places where the order has them wrong.
static void dhcp4_shuffle_params(Dhcp4Ctx *ctx, embed_u8 *list, embed_u8 count)
{
    EMBED_CALL(shuffle.run, IdemIpShuffleArgs, .list = list, .word = &ctx->order, .count = count);
    const embed_u8 *const router = (const embed_u8 *)EMBED_CALL(memor.chr, MemoriaCfg, .src = list, .bytes = count,
                                                                .val = IDEMIP_DHCP4_OPT_ROUTER);
    const embed_u8 *const routes = (const embed_u8 *)EMBED_CALL(memor.chr, MemoriaCfg, .src = list, .bytes = count,
                                                                .val = IDEMIP_DHCP4_OPT_ROUTES);
    if (router < routes)
    {
        list[router - list] = IDEMIP_DHCP4_OPT_ROUTES;
        list[routes - list] = IDEMIP_DHCP4_OPT_ROUTER;
    }
}
#endif

// RFC 2132 sec 9.8: "The list of requested parameters is specified as n octets, where each octet is
// a valid DHCP option code." RFC 3442: "The Classless Static Routes option code MUST appear in
// the parameter request list prior to both the Router option code and the Static Routes
// option code, if present."
//
// RFC 8925 sec 3.2: "A DHCPv4 client SHOULD allow a device administrator to configure IPv6-only capability either for a
// specific interface"
// RFC 8925 sec 3.2: "MUST NOT consider the host an IPv6-only-capable host for the purpose of sending/receiving DHCPv4
// packets over any other interfaces."
// RFC 8925 sec 3.2: "The DHCPv4 client on an IPv4-requiring host MUST NOT include the IPv6-Only Preferred option code
// in the Parameter Request List of any DHCPv4 packets"
// RFC 8925 sec 3.2: "The IPv6-Only Preferred option SHOULD be included in the Parameter Request List in DHCPREQUEST
// messages"
// RFC 4039 sec 3: "The Rapid Commit option MUST NOT appear in a Parameter Request List option [RFC2132]."
// RFC 3442: "DHCP clients that support this option and that send a DHCP Parameter Request List option MUST request both
// this option and the Router option [4] in the DHCP Parameter Request List."
// RFC 5969 sec 7.1.1: "The CE MUST include a Parameter Request List Option [RFC2132] for the OPTION_6RD."
static embed_word dhcp4_opt_params(Dhcp4Ctx *ctx, embed_u8 *out, embed_word at, embed_u8 type)
{
    const IdemIpDhcp4Cfg *const cfg = ctx->cfg;
    const embed_bool anonymous = dhcp4_anonymous(cfg);
    embed_u8 *const list = out + at + 2u;
    embed_u8 count = 0u;
    dhcp4_add(list, &count, IDEMIP_DHCP4_OPT_SUBNET_MASK, EMBED_TRUE);
    dhcp4_add(list, &count, IDEMIP_DHCP4_OPT_ROUTES, EMBED_TRUE);
    dhcp4_add(list, &count, IDEMIP_DHCP4_OPT_ROUTER, EMBED_TRUE);
    dhcp4_add(list, &count, IDEMIP_DHCP4_OPT_DNS_SERVER, EMBED_TRUE);
    // RFC 7844 sec 3.6: the client "SHOULD only request a minimal number of options in the PRL".
    dhcp4_add(list, &count, IDEMIP_DHCP4_OPT_NTP_SERVER, (embed_bool)!anonymous);
#if IDEMIP_ENABLE_DHCP4_V6ONLY
    // RFC 8925 sec 3.2: an IPv6-only-capable interface asks for option 108 "in DHCPDISCOVER and
    // DHCPREQUEST messages", and "The DHCPv4 client on an IPv4-requiring host MUST NOT include the
    // IPv6-Only Preferred option code in the Parameter Request List of any DHCPv4 packets".
    dhcp4_add(list, &count, IDEMIP_DHCP4_OPT_V6ONLY,
              (embed_bool)(cfg->v6only &&
                           ((type == (embed_u8)IDEMIP_DHCP4_DISCOVER) || (type == (embed_u8)IDEMIP_DHCP4_REQUEST))));
#else
    (void)type;
#endif
#if IDEMIP_RUNS_SIXRD
    dhcp4_add(list, &count, IDEMIP_SIXRD_DHCP4_OPTION, cfg->sixrd);
#endif
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    if (anonymous)
    {
        dhcp4_shuffle_params(ctx, list, count);
    }
#endif
    out[at] = IDEMIP_DHCP4_OPT_PARAM_LIST;
    out[at + 1u] = count;
    // Explicit cast narrows an offset that the size of the message bounds.
    return (embed_word)(at + 2u + (embed_word)count);
}

// One option of a message of type @p type, by its code. Returns the place of the next one.
//
// RFC 4039 sec 3.1: "The 'requested IP address' option MUST be set to the value of 'yiaddr' in the DHCPOFFER message
// from the server."
//
// RFC 3442: "clients implementing the Classless Static Route option SHOULD send a Maximum DHCP Message Size [4] option
// if the DHCP client's TCP/IP stack is capable of receiving larger IP datagrams." RFC 3442: "the client SHOULD set the
// value of this option to at least the MTU of the interface that the client is configuring."
static embed_word dhcp4_opt(embed_u8 *work, embed_u8 *out, embed_word at, embed_u8 code, embed_u8 type)
{
    Dhcp4Ctx *const ctx = DHCP4_CTX(work);
    switch (code)
    {
    case IDEMIP_DHCP4_OPT_MSG_TYPE:
        return dhcp4_opt_u8(out, at, code, type);
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    case IDEMIP_DHCP4_OPT_CLIENT_ID:
        return dhcp4_opt_client_id(out, at, ctx->cfg);
#endif
#if IDEMIP_ENABLE_DHCP4_FQDN
    case IDEMIP_DHCP4_OPT_FQDN:
        return dhcp4_opt_fqdn(out, at, ctx->cfg);
#endif
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    case IDEMIP_DHCP4_OPT_RAPID_COMMIT:
        out[at] = code;
        out[at + 1u] = 0u;
        return at + 2u;
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    case IDEMIP_DHCP4_OPT_NONCE_CAPABLE:
        return dhcp4_opt_u8(out, at, code, IDEMIP_DHCP4_AUTH_HMAC_MD5);
#endif
#if IDEMIP_ENABLE_DHCP4_VENDOR_CLASS
    case IDEMIP_DHCP4_OPT_VENDOR_CLASS:
        return dhcp4_opt_octets(out, at, code, ctx->cfg->vendor_class, ctx->cfg->vendor_class_len);
#endif
    case IDEMIP_DHCP4_OPT_MESSAGE:
        // Explicit casts narrow each length: the assert at the top holds them under one octet.
        return (type == (embed_u8)IDEMIP_DHCP4_DECLINE)
                   ? dhcp4_opt_octets(out, at, code, dhcp4_in_use, (embed_u8)(EMBED_SIZEOF(dhcp4_in_use) - 1u))
                   : dhcp4_opt_octets(out, at, code, dhcp4_over, (embed_u8)(EMBED_SIZEOF(dhcp4_over) - 1u));
    case IDEMIP_DHCP4_OPT_MAX_MSG_SIZE: // sec 9.10's minimum legal value is 576
    {
        const embed_u16 mtu = DHCP4_IO(work)->build_args.mtu;
        return dhcp4_opt_u16(out, at, code, (mtu > IDEMIP_DHCP4_MSG_MIN) ? mtu : (embed_u16)IDEMIP_DHCP4_MSG_MIN);
    }
    case IDEMIP_DHCP4_OPT_REQUESTED_IP:
        return dhcp4_opt_u32(out, at, code, ctx->offered_ip);
    case IDEMIP_DHCP4_OPT_SERVER_ID:
        return dhcp4_opt_u32(out, at, code, ctx->server_id);
    case IDEMIP_DHCP4_OPT_LEASE_TIME:
        return dhcp4_opt_u32(out, at, code, ctx->cfg->lease_s);
    default: // IDEMIP_DHCP4_OPT_PARAM_LIST, the one code left that dhcp4_write lists
        return dhcp4_opt_params(ctx, out, at, type);
    }
}

// The 'secs' field of the message that goes out at @p now. The DHCPREQUEST that answers an offer has the value of the
// DHCPDISCOVER (RFC 2131 sec 3.1).
//
// RFC 1542 sec 3.2: "SHOULD represent the elapsed time, in seconds, since the client sent its first BOOTREQUEST
// message."
// RFC 1542 sec 3.2: "the 'secs' field of the first BOOTREQUEST message SHOULD be set to zero."
// RFC 1542 sec 3.2: "Clients SHOULD NOT set the 'secs' field to a value which is constant for all BOOTREQUEST
// messages."
// RFC 4039 sec 3.1: "the DHCPREQUEST message MUST use the same value in the DHCP message header's 'secs' field"
static embed_u16 dhcp4_count_secs(Dhcp4Ctx *ctx, IdemIpMs now)
{
    if (!ctx->counts)
    {
        EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->first_ms, .count = now);
        ctx->counts = EMBED_TRUE;
    }
    if (ctx->state != IDEMIP_DHCP4_REQUESTING)
    {
        const embed_u32 past = idemip_ms_to_s(
            now - EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->first_ms));
        // Explicit cast narrows the seconds, which stop at the last value of the field.
        ctx->secs = (embed_u16)((past < 0xFFFFu) ? past : 0xFFFFu);
    }
    return ctx->secs;
}

// The message the state owes, as RFC 2131 Table 4 and Table 5 give its fields and options. Every
// octet past the last option is a sec 3.1 pad, left zero by mmgr_buf_zero, and the message spans at
// least the 300 octets RFC 1542 sec 2.1 checks for.
//
// RFC 1122 sec 3.3.6: "Hosts SHOULD use the Limited Broadcast address to broadcast to a connected network."
// RFC 1812 sec 4.2.3.1: "SHOULD (by default) use the limited broadcast address (255.255.255.255) when originating an IP
// broadcast destined for a connected (sub)network"
// RFC 2131 sec 2: "They MUST be set to zero by clients and ignored by servers and relay agents."
// RFC 2131 sec 2: "MBZ: MUST BE ZERO (reserved for future use)"
// RFC 2131 sec 3.1: "The client broadcasts a DHCPREQUEST message that MUST include the 'server identifier' option to
// indicate which server it has selected"
// RFC 2131 sec 3.1: "the DHCPREQUEST message MUST use the same value in the DHCP message header's 'secs' field and be
// sent to the same IP broadcast address as the original DHCPDISCOVER message."
// RFC 2131 sec 3.2: "As the client has not received its network address, it MUST NOT fill in the 'ciaddr' field."
// RFC 2131 sec 3.5: "If the client includes a list of parameters in a DHCPDISCOVER message, it MUST include that list
// in any subsequent DHCPREQUEST messages."
// RFC 2131 sec 3.5: "The client SHOULD include the 'maximum DHCP message size' option to let the server know how large
// the server may make its DHCP messages"
// RFC 2131 sec 4.1: "A client that can receive unicast IP datagrams before its protocol software has been configured
// SHOULD clear the BROADCAST bit to 0."
// RFC 2131 sec 4.2: "The client implementation of DHCP SHOULD provide a mechanism for the user to select directly the
// 'vendor class identifier' values."
// RFC 2131 sec 4.4.1: "The client MUST include its hardware address in the 'chaddr' field, if necessary for delivery of
// DHCP reply messages."
// RFC 2131 sec 4.4.1: "it MUST include that list in all subsequent messages."
// RFC 2131 sec 4.4.1: "Requested IP address MAY MUST (in MUST"
// RFC 2131 sec 4.4.1: "MUST NOT INIT-REBOOT) MUST NOT (INFORM) MUST NOT (in (DHCPRELEASE)"
// RFC 2131 sec 4.4.1: "IP address lease time MAY MAY MUST NOT (DISCOVER) MUST NOT (INFORM)"
// RFC 2131 sec 4.4.1: "Vendor class identifier MAY MAY MUST NOT"
// RFC 2131 sec 4.4.1: "Server identifier MUST NOT MUST (after MUST SELECTING) MUST NOT (after"
// RFC 2131 sec 4.4.1: "Parameter request list MAY MAY MUST NOT"
// RFC 2131 sec 4.4.1: "Maximum message size MAY MAY MUST NOT"
// RFC 2131 sec 4.4.1: "Message SHOULD NOT SHOULD NOT SHOULD"
// RFC 2131 sec 4.4.1: "Site-specific MAY MAY MUST NOT All others MAY MAY MUST NOT"
// RFC 2131 sec 4.4.2: "The client MUST insert its known network address as a 'requested IP address' option in the
// DHCPREQUEST message."
// RFC 2131 sec 4.4.2, sec 4.4.5: "MUST NOT include a 'server identifier' in the DHCPREQUEST message."
// RFC 2131 sec 4.4.3: "DHCPINFORM messages MUST be directed to the 'DHCP server' UDP port."
// RFC 7844 sec 3: "The anonymized DHCPDISCOVER messages MUST contain the Message Type option,"
// RFC 7844 sec 3: "The anonymized DHCPREQUEST messages MUST contain the Message Type option,"
// RFC 7844 sec 3: "it MUST contain the corresponding Server Identifier option and the Requested IP address option."
// RFC 7844 sec 3: "The anonymized DHCPDECLINE messages MUST contain the Message Type option, the Server Identifier
// option, and the Requested IP address option;"
// RFC 7844 sec 3: "The anonymized DHCPRELEASE messages MUST contain the Message Type option and the Server Identifier
// option,"
// RFC 7844 sec 3: "The anonymized DHCPINFORM messages MUST contain the Message Type option,"
// RFC 7844 sec 3: "Header fields and option values SHOULD be set in accordance with the DHCP specification, but some
// header fields and option values SHOULD be constructed per the following guidelines."
// RFC 7844 sec 3.1: "SHOULD limit the subset of options sent in messages to the subset listed in the remaining
// subsections."
// RFC 7844 sec 3.3: "clients SHOULD NOT use the Requested IP address option in DHCPDISCOVER messages."
// RFC 7844 sec 3.3: "They MUST use the option when mandated by DHCP"
// RFC 4702 sec 3.2: "the client MUST include the Client FQDN option in the DHCPREQUEST message originated by the
// client."
// RFC 4702 sec 3.3: "the client SHOULD include the Client FQDN option in its DHCPREQUEST message"
// RFC 4702 sec 3.4: "the client SHOULD include the Client FQDN option in its DHCPREQUEST message"
// RFC 1542 sec 2.2: "MBZ MUST BE ZERO (reserved for future use)"
// RFC 1542 sec 2.3: "in the 'chaddr' field SHOULD be the same as the ordering used for the ARP protocol"
// RFC 1542 sec 3.1.1: "it SHOULD set (to 1) the newly-defined BROADCAST flag in the 'flags' field"
// RFC 1542 sec 3.1.1: "it SHOULD NOT set the BROADCAST flag (i.e., it SHOULD clear the BROADCAST flag to 0)."
// RFC 1542 sec 3.1.2: "A client MUST set these bits to zero in all BOOTREQUEST messages it generates."
// RFC 1542 sec 3.3: "the client SHOULD set the 'ciaddr' field to 0.0.0.0."
// RFC 1542 sec 3.4: "A BOOTP client MUST set the 'giaddr' field to zero (0.0.0.0) in all BOOTREQUEST messages it
// generates."
// RFC 1542 sec 3.5: "It is RECOMMENDED that a BOOTP client always fill the first four octets of the 'vend' (vendor
// information) field" RFC 1542 sec 3.5: "A BOOTP client SHOULD do this even if it has no special information to
// communicate to the BOOTP server" RFC 1542 sec 3.5: "a BOOTP client SHOULD use the dotted decimal value 99.130.83.99"
// RFC 1542 sec 3.5: "the octet immediately following the magic cookie SHOULD be set to the 'End' tag (255) and the
// remaining octets of the 'vend' field SHOULD be set to zero."
// RFC 4039 sec 3.1: "MUST include the 'server identifier' option to indicate which server it has selected"
// RFC 4039 sec 4: "A client MUST include this option in a DHCPDISCOVER message"
// RFC 6704 sec 3.1.1: "A DHCP client MUST NOT send DHCP messages with authentication options where the protocol value
// is Forcerenew Nonce Authentication." RFC 6704 sec 3.1.3: "The DHCP Discovery or Request message from the client MUST
// contain the FORCERENEW_NONCE_CAPABLE (145) option if the Forcerenew Nonce Protocol is to be used by the server."
static void dhcp4_write(embed_u8 *work)
{
    Dhcp4Io *io = DHCP4_IO(work);
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    const IdemIpDhcp4Cfg *cfg = ctx->cfg;
    embed_u8 *out = io->build_args.out;
    embed_u8 type = ctx->owed;

    // Table 5 leaves 'hops', 'yiaddr', 'siaddr', 'giaddr', 'sname' and 'file' zero on every client
    // message, and every octet past the last option is a pad.
    mmgr_buf_zero(out, IDEMIP_DHCP4_MSG_BOOTP_MIN);

    // Table 4: 'ciaddr' holds the address in RENEWING and REBINDING and is zero in INIT-REBOOT and
    // SELECTING. Table 5: it holds the address in a DHCPINFORM and a DHCPRELEASE and is zero in a
    // DHCPDECLINE.
    embed_bool renewing =
        (ctx->state == IDEMIP_DHCP4_RENEWING) || (ctx->state == IDEMIP_DHCP4_REBINDING) ? EMBED_TRUE : EMBED_FALSE;
    embed_bool ciaddr = EMBED_FALSE;
    embed_bool want_server = EMBED_FALSE; // option 54
    embed_bool want_req_ip = EMBED_FALSE; // option 50
    embed_bool want_hints = EMBED_FALSE;  // options 55 and 57
    embed_bool want_flag = EMBED_FALSE;   // the Figure 2 BROADCAST bit
    // The clock is the one the last tick or start supplied.
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    embed_u16 secs = dhcp4_count_secs(ctx, now_ms);
    embed_u32 dst = 0xFFFFFFFFu; // sec 4.4.4 broadcasts unless the message names the server

    switch (type)
    {
    case (embed_u8)IDEMIP_DHCP4_DISCOVER:
        // Table 5: server identifier MUST NOT, requested address MAY, lease time MAY. The BROADCAST
        // bit goes with it for the sec 4.1 reason the Request case below quotes: a client that has no
        // address yet cannot receive a unicast reply.
        want_hints = EMBED_TRUE;
        want_flag = EMBED_TRUE;
        break;
    case (embed_u8)IDEMIP_DHCP4_REQUEST:
        // Table 4: the server identifier is MUST in SELECTING and MUST NOT elsewhere, and the
        // requested address is MUST in SELECTING and INIT-REBOOT and MUST NOT in RENEWING and
        // REBINDING.
        want_server = (ctx->state == IDEMIP_DHCP4_REQUESTING) ? EMBED_TRUE : EMBED_FALSE;
        want_req_ip = renewing ? EMBED_FALSE : EMBED_TRUE;
        want_hints = EMBED_TRUE;
        ciaddr = renewing;
        // sec 4.1: the BROADCAST bit is for "A client that cannot receive unicast IP datagrams until
        // its protocol software has been configured with an IP address", so a request that carries an
        // address in 'ciaddr' is past needing it.
        want_flag = renewing ? EMBED_FALSE : EMBED_TRUE;
        // sec 4.4.5: at T1 the client "sends (via unicast) a DHCPREQUEST message to the server", and
        // in REBINDING it "sends (via broadcast) a DHCPREQUEST message".
        if (ctx->state == IDEMIP_DHCP4_RENEWING)
        {
            dst = ctx->server_id;
        }
        break;
    case (embed_u8)IDEMIP_DHCP4_DECLINE:
        // Table 5: server identifier MUST, requested address MUST, 'ciaddr' zero, 'secs' 0, and the
        // lease time, request list and message size MUST NOT. sec 4.4.4 broadcasts it.
        want_server = EMBED_TRUE;
        want_req_ip = EMBED_TRUE;
        secs = 0u;
        break;
    case (embed_u8)IDEMIP_DHCP4_RELEASE:
        // Table 5: server identifier MUST, requested address MUST NOT, 'ciaddr' the address, 'secs' 0.
        // sec 4.4.4: "The client unicasts DHCPRELEASE messages to the server."
        want_server = EMBED_TRUE;
        ciaddr = EMBED_TRUE;
        secs = 0u;
        dst = ctx->server_id;
        break;
    default: // IDEMIP_DHCP4_INFORM
        // sec 4.4.3: "The client places its own network address in the 'ciaddr' field. The client
        // SHOULD NOT request lease time parameters", and it unicasts to a known server.
        ciaddr = EMBED_TRUE;
        want_hints = EMBED_TRUE;
        if (ctx->server_id != 0u)
        {
            dst = ctx->server_id;
        }
        break;
    }

    out[IDEMIP_DHCP4_MSG_OFF_OP] = IDEMIP_DHCP4_OP_BOOTREQUEST; // Table 5, every client message
    out[IDEMIP_DHCP4_MSG_OFF_HTYPE] = cfg->htype;
    out[IDEMIP_DHCP4_MSG_OFF_HLEN] = cfg->hlen;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_XID, .val = ctx->xid,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_SECS, .val = secs,
               .width = MMGR_ENDIAN_16);
    // Table 5 carries the flag on a DHCPDISCOVER and a DHCPREQUEST and clears 'flags' on a
    // DHCPDECLINE and a DHCPRELEASE, and sec 4.1 leaves the choice to the client.
    if (cfg->broadcast && want_flag)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_FLAGS,
                   .val = IDEMIP_DHCP4_FLAG_BROADCAST, .width = MMGR_ENDIAN_16);
    }
    if (ciaddr)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_CIADDR, .val = ctx->offered_ip,
                   .width = MMGR_ENDIAN_32);
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_CHADDR, .at = cfg->chaddr,
               .size = cfg->hlen); // sec 2, 'chaddr'
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DHCP4_MSG_OFF_COOKIE,
               .val = IDEMIP_DHCP4_MAGIC_COOKIE, .width = MMGR_ENDIAN_32);

    // The options of the message, in the order of the list.
    const embed_bool anonymous = dhcp4_anonymous(cfg);
    const embed_bool asks =
        (embed_bool)((type == (embed_u8)IDEMIP_DHCP4_DISCOVER) || (type == (embed_u8)IDEMIP_DHCP4_REQUEST));
    embed_u8 codes[DHCP4_SENT_OPTIONS];
    embed_u8 count = 0u;
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_MSG_TYPE, EMBED_TRUE); // sec 9.6
    // RFC 4361 sec 6.3 has the client "explicitly provide a client identifier through the 'client
    // identifier' option", and "The client MUST use the same 'client identifier' option for all
    // messages."
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_CLIENT_ID, IDEMIP_ENABLE_DHCP4_CLIENT_ID);
#if IDEMIP_ENABLE_DHCP4_FQDN
    // RFC 4702 sec 2: "If a client sends the Client FQDN option in its DHCPDISCOVER message, it MUST send
    // the option in subsequent DHCPREQUEST messages". This client sends it in both.
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_FQDN,
              (embed_bool)(asks && (cfg->fqdn_update != IDEMIP_DHCP4_FQDN_UPDATE_NONE)));
#endif
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    // RFC 4039 sec 3: a client that intends to use the rapid commit "includes a Rapid Commit option in
    // DHCPDISCOVER messages that it sends. The client MUST NOT include it in any other messages."
    const embed_bool rapid = cfg->rapid_commit && (type == (embed_u8)IDEMIP_DHCP4_DISCOVER);
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_RAPID_COMMIT, rapid);
#endif
#if IDEMIP_ENABLE_DHCP4_FORCERENEW
    // RFC 6704 sec 3.1.4: the client includes option 145 "in all DHCP Discover and Request messages".
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_NONCE_CAPABLE, (embed_bool)(asks && cfg->forcerenew));
#endif
    // RFC 2131 sec 3.5: "The client SHOULD include the 'maximum DHCP message size' option to let the
    // server know how large the server may make its DHCP messages". RFC 7844 sec 3 leaves it out.
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_MAX_MSG_SIZE, (embed_bool)(want_hints && !anonymous));
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_REQUESTED_IP, want_req_ip); // sec 9.1
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_SERVER_ID, want_server);    // sec 9.7
    // RFC 2132 sec 9.2: the option is "used in a client request (DHCPDISCOVER or DHCPREQUEST) to allow the client to
    // request a lease time for the IP address". A caller that wants none leaves it zero.
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_LEASE_TIME, (embed_bool)(asks && (cfg->lease_s != 0u)));
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_PARAM_LIST, want_hints);
#if IDEMIP_ENABLE_DHCP4_VENDOR_CLASS
    // RFC 2131 Table 5: the option is "MAY" in each message that asks, and "MUST NOT" in the two others.
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_VENDOR_CLASS, (embed_bool)(want_hints && (cfg->vendor_class_len != 0u)));
#endif
    // RFC 2131 Table 5: the 'message' option is "SHOULD" in a DHCPDECLINE and a DHCPRELEASE, and "SHOULD NOT" in the
    // others. RFC 7844 sec 3 leaves it out.
    dhcp4_add(codes, &count, IDEMIP_DHCP4_OPT_MESSAGE, (embed_bool)(!want_hints && !anonymous));
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    if (anonymous)
    {
        // RFC 7844 sec 3.1: "The client intending to protect its privacy SHOULD randomize the ordering of
        // options before sending any DHCPv4 message."
        EMBED_CALL(shuffle.run, IdemIpShuffleArgs, .list = codes, .word = &ctx->order, .count = count);
    }
#endif
    embed_word at = IDEMIP_DHCP4_MSG_OFF_OPTIONS;
    for (embed_u8 i = 0u; i < count; i++)
    {
        at = dhcp4_opt(work, out, at, codes[i], type);
    }
    out[at] = IDEMIP_DHCP4_OPT_END; // RFC 2131 sec 4.1: "The last option must always be the 'end' option"
    // A long DUID or a long name ends past the 300 octets, and the message ends at its end option.
    // Explicit cast narrows the length of the message.
    io->len = (embed_word)((at + 1u > IDEMIP_DHCP4_MSG_BOOTP_MIN) ? (at + 1u) : IDEMIP_DHCP4_MSG_BOOTP_MIN);
    io->dst = dst;
    io->dst_port = (embed_u16)IDEMIP_DHCP4_PORT_SERVER;
    io->src_port = (embed_u16)IDEMIP_DHCP4_PORT_CLIENT;
    io->msg_type = type;

    // sec 4.4.1 and sec 4.4.5: the client records the local time the message went out, which the
    // lease expiration is measured from.
    IdemIpMs next_ms = now_ms + (IdemIpMs)dhcp4_backoff(ctx, io->tick_args.rand);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->sent_ms, .count = now_ms);
    ctx->sent = type;
    ctx->owed = 0u;
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    if (rapid)
    {
        ctx->rapid = EMBED_TRUE;
        ctx->discover_ms = ctx->sent_ms;
    }
#endif
    // The counter is what sec 4.1's backoff shifts by and what the give-up counts, and it is held
    // below its own ceiling so a client that never gets an answer does not wrap back to its first
    // interval. Not measured: every exchange that counts gives up long before 255 tries, and the ones
    // that do not - sec 4.4.1's DHCPDISCOVER - cap the shift rather than the count.
    if (ctx->retries < 0xFFu) // GCOVR_EXCL_BR_LINE
    {
        ctx->retries++;
    }
    if (type == (embed_u8)IDEMIP_DHCP4_RELEASE)
    {
        // sec 4.4.6: the address is given up, and "the correct operation of DHCP does not depend on
        // the transmission of DHCPRELEASE messages", so nothing is retransmitted.
        dhcp4_halt(work);
        next_ms = now_ms;
    }
    else if (type == (embed_u8)IDEMIP_DHCP4_DECLINE)
    {
        // sec 3.1: the client "restarts the configuration process" and "SHOULD wait a minimum of ten
        // seconds before restarting", which start reports BUSY until.
        dhcp4_halt(work);
        next_ms = now_ms + (IdemIpMs)IDEMIP_DHCP4_DECLINE_WAIT_MS;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms, .count = next_ms);
}

// --- what a deadline does --------------------------------------------------

// A retransmission of the request still outstanding, or the end of the transmissions sec 3.1 allows
// it. sec 3.1: "If the client receives neither a DHCPACK or a DHCPNAK message after employing the
// retransmission algorithm, the client reverts to INIT state and restarts the initialization process."
static embed_bool dhcp4_retry(embed_u8 *work, embed_u8 tries)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if ((tries != 0u) && (ctx->retries >= tries))
    {
        dhcp4_halt(work);
        return EMBED_TRUE;
    }
    ctx->owed = ctx->sent;
    return EMBED_TRUE;
}

// The deadline that has passed, in the state it passed in.
static embed_bool dhcp4_run(embed_u8 *work)
{
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->owed != 0u)
    {
        return EMBED_FALSE; // build has not taken the message the last deadline owed
    }
    switch (ctx->state)
    {
    case IDEMIP_DHCP4_SELECTING:
        // sec 4.4.1: the DHCPDISCOVER goes out once the one-to-ten-second delay has passed, and again
        // on every sec 4.1 deadline after it. The client keeps trying, the delay capping at 64 seconds.
        if (!dhcp4_reached(ctx, &ctx->retry_ms))
        {
            return EMBED_FALSE;
        }
        ctx->sent = (embed_u8)IDEMIP_DHCP4_DISCOVER;
        return dhcp4_retry(work, 0u);
    case IDEMIP_DHCP4_INIT_REBOOT:
        // Figure 5: "-/Send DHCPREQUEST" moves INIT-REBOOT to REBOOTING. The wait is written because
        // every other state in this switch has one, and it is not measured: sec 4.4.1's "The client
        // SHOULD wait a random time between one and ten seconds to desynchronize the use of DHCP at
        // startup" is written of the DHCPDISCOVER alone, so a machine entering
        // INIT-REBOOT is due at the instant it is entered and the first tick after that sends.
        if (!dhcp4_reached(ctx, &ctx->retry_ms)) // GCOVR_EXCL_BR_LINE
        {
            return EMBED_FALSE; // GCOVR_EXCL_LINE
        }
        ctx->state = IDEMIP_DHCP4_REBOOTING;
        ctx->sent = (embed_u8)IDEMIP_DHCP4_REQUEST;
        ctx->retries = 0u;
        ctx->owed = (embed_u8)IDEMIP_DHCP4_REQUEST;
        return EMBED_TRUE;
    case IDEMIP_DHCP4_REQUESTING:
    case IDEMIP_DHCP4_REBOOTING:
        if (!dhcp4_reached(ctx, &ctx->retry_ms))
        {
            return EMBED_FALSE;
        }
        return dhcp4_retry(work, (embed_u8)IDEMIP_DHCP4_REQUEST_TRIES);
    case IDEMIP_DHCP4_BOUND:
    case IDEMIP_DHCP4_RENEWING:
    case IDEMIP_DHCP4_REBINDING:
        // sec 4.4.5: "If the lease expires before the client receives a DHCPACK, the client moves to
        // INIT state, MUST immediately stop any other network processing."
        if (dhcp4_timed(ctx->lease_s) && dhcp4_reached(ctx, &ctx->expire_ms))
        {
            dhcp4_halt(work);
            return EMBED_TRUE;
        }
        // "If no DHCPACK arrives before time T2, the client moves to REBINDING state and sends (via
        // broadcast) a DHCPREQUEST message to extend its lease."
        if ((ctx->state != IDEMIP_DHCP4_REBINDING) && dhcp4_timed(ctx->t2_s) && dhcp4_reached(ctx, &ctx->t2_ms))
        {
            ctx->state = IDEMIP_DHCP4_REBINDING;
            ctx->sent = (embed_u8)IDEMIP_DHCP4_REQUEST;
            ctx->retries = 0u;
            ctx->owed = (embed_u8)IDEMIP_DHCP4_REQUEST;
            return EMBED_TRUE;
        }
        // "At time T1 the client moves to RENEWING state and sends (via unicast) a DHCPREQUEST message
        // to the server to extend its lease."
        if ((ctx->state == IDEMIP_DHCP4_BOUND) && dhcp4_timed(ctx->t1_s) && dhcp4_reached(ctx, &ctx->t1_ms))
        {
            ctx->state = IDEMIP_DHCP4_RENEWING;
            ctx->sent = (embed_u8)IDEMIP_DHCP4_REQUEST;
            ctx->retries = 0u;
            ctx->owed = (embed_u8)IDEMIP_DHCP4_REQUEST;
            return EMBED_TRUE;
        }
        if (ctx->state == IDEMIP_DHCP4_BOUND)
        {
            return EMBED_FALSE; // Figure 5 leaves BOUND on T1, T2 or the expiry and on nothing else
        }
        if (!dhcp4_reached(ctx, &ctx->retry_ms))
        {
            return EMBED_FALSE;
        }
        return dhcp4_retry(work, 0u);
    default: // IDEMIP_DHCP4_INIT
        // sec 4.4.3's DHCPINFORM is the only exchange INIT runs, and it gives up after "60 seconds or
        // 4 tries".
        if ((ctx->sent != (embed_u8)IDEMIP_DHCP4_INFORM) || !dhcp4_reached(ctx, &ctx->retry_ms))
        {
            return EMBED_FALSE;
        }
        if (ctx->retries >= (embed_u8)IDEMIP_DHCP4_INFORM_TRIES)
        {
            ctx->sent = 0u;
            ctx->retries = 0u;
            return EMBED_TRUE;
        }
        ctx->owed = (embed_u8)IDEMIP_DHCP4_INFORM;
        return EMBED_TRUE;
    }
}

// --- the entries -----------------------------------------------------------

// Every byte of the borrow, the operand block included, which leaves the state at zero: the INIT
// sec 4.4.1 begins in.
void idemip_dhcp4_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_DHCP4_BORROW);
    DHCP4_CTX(work)->ready = DHCP4_READY;
    DHCP4_IO(work)->status = IDEMIP_OK;
}

// Whether the RFC 7844 profile can hold for a configuration. sec 3 has each message "SHOULD NOT contain any other
// option", so this refuses a configuration that asks for one. sec 3.5: "DHCP clients MUST use client identifiers based
// solely on the link-layer address that will be used in the underlying connection." A DUID-LL of chaddr is one.
//
// RFC 7844 sec 3.8: "DHCP clients SHOULD NOT include the Client FQDN option in their DHCP requests."
// RFC 7844 sec 3.10: "DHCPv4 clients SHOULD NOT use the Vendor-Specific Information option (code 43),"
// RFC 7844 sec 5: "Implementers SHOULD provide a way for clients to control when the anonymity profiles are used and
// when standard behavior is preferred."
static embed_bool dhcp4_anonymous_ok(const IdemIpDhcp4Cfg *cfg)
{
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    if ((cfg->lease_s != 0u) || cfg->rapid_commit || cfg->forcerenew ||
        (cfg->fqdn_update != IDEMIP_DHCP4_FQDN_UPDATE_NONE) || (cfg->vendor_class_len != 0u))
    {
        return EMBED_FALSE;
    }
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    return (embed_bool)((cfg->duid_len == IDEMIP_DHCP4_DUID_LL_HEAD + (embed_u32)cfg->hlen) &&
                        ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = cfg->duid,
                                               .width = MMGR_ENDIAN_16) == IDEMIP_DHCP4_DUID_TYPE_LL) &&
                        ((embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = cfg->duid + 2u,
                                               .width = MMGR_ENDIAN_16) == cfg->htype) &&
                        idemip_bytes_eq(cfg->duid + IDEMIP_DHCP4_DUID_LL_HEAD, cfg->chaddr, cfg->hlen));
#else
    return EMBED_TRUE;
#endif
#else
    (void)cfg;
    return EMBED_FALSE; // a build without RFC 7844 cannot keep the profile
#endif
}

// 'chaddr' is 16 octets and 'hlen' counts how many of them carry the address (RFC 2131 sec 2), so a
// length past that, or no address, is refused here and not read past at the first build.
//
// RFC 4361 sec 6.1: "Such clients SHOULD also provide a means by which the operator can configure the DUID."
void idemip_dhcp4_bind(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    io->status = IDEMIP_ERR;
    const IdemIpDhcp4Cfg *cfg = io->bind_args.cfg;
    if (cfg == EMBED_NULL || cfg->chaddr == EMBED_NULL || cfg->hlen == 0u || cfg->hlen > IDEMIP_DHCP4_CHADDR_LEN ||
        cfg->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
#if IDEMIP_ENABLE_DHCP4_CLIENT_ID
    // RFC 4361 sec 6.1: "DHCPv4 clients MUST send a 'client identifier' option containing an Identity
    // Association Unique Identifier, as defined in section 10 of RFC 3315, and a DHCP Unique
    // Identifier, as defined in section 9 of RFC 3315." A cfg without a DUID cannot send one.
    if (cfg->duid == EMBED_NULL || cfg->duid_len < IDEMIP_DHCP4_DUID_MIN || cfg->duid_len > IDEMIP_DHCP4_DUID_MAX)
    {
        return;
    }
#endif
#if !IDEMIP_RUNS_SIXRD
    // A build with no 6rd cannot ask for option 212, so a 6rd router is refused.
    if (cfg->sixrd)
    {
        return;
    }
#endif
#if !IDEMIP_ENABLE_DHCP4_V6ONLY
    // A build without RFC 8925 cannot ask for option 108, so an IPv6-only-capable interface is refused.
    if (cfg->v6only)
    {
        return;
    }
#endif
#if !IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    // A build without RFC 4039 cannot send option 80, so a configuration that asks for it is refused.
    if (cfg->rapid_commit)
    {
        return;
    }
#endif
#if !IDEMIP_ENABLE_DHCP4_FORCERENEW
    // A build without RFC 6704 cannot check a DHCPFORCERENEW, so this refuses a configuration that asks for one.
    if (cfg->forcerenew)
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_DHCP4_FQDN
    // RFC 1035 sec 2.3.4 limits a name to 255 octets.
    if ((cfg->fqdn_update > IDEMIP_DHCP4_FQDN_UPDATE_OFF) || (cfg->fqdn_len > IDEMIP_DHCP4_FQDN_WIRE_MAX) ||
        ((cfg->fqdn_len != 0u) && ((cfg->fqdn == EMBED_NULL) || !dhcp4_name_ok(cfg->fqdn, cfg->fqdn_len))))
    {
        return;
    }
#else
    // A build without RFC 4702 cannot send option 81, so a configuration that asks for it is refused.
    if (cfg->fqdn_update != IDEMIP_DHCP4_FQDN_UPDATE_NONE)
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_DHCP4_VENDOR_CLASS
    if ((cfg->vendor_class_len != 0u) && (cfg->vendor_class == EMBED_NULL))
    {
        return;
    }
#else
    // A build without option 60 refuses a configuration that asks for it.
    if (cfg->vendor_class_len != 0u)
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_DHCP4_FQDN || IDEMIP_ENABLE_DHCP4_VENDOR_CLASS
    // RFC 791 sec 3.1 limits the message, because no server has shown that it takes a datagram past 576 octets.
    if (dhcp4_need(cfg) > IDEMIP_DHCP4_MSG_SEND_MAX)
    {
        return;
    }
#endif
    if (cfg->anonymous && !dhcp4_anonymous_ok(cfg))
    {
        return;
    }
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    ctx->cfg = cfg;
    ctx->state = IDEMIP_DHCP4_INIT;
    io->state = IDEMIP_DHCP4_INIT;
    io->status = IDEMIP_OK;
}

// RFC 7844 sec 3.2: "DHCP clients SHOULD ensure that the field is cleared when they know that the network attachment
// has changed,"
//
// RFC 7844 sec 3.2: "MUST NOT include in the message a Client IP address that has been obtained with a different
// link-layer address."
// RFC 4039 sec 3.1: "The client SHOULD wait a minimum of ten seconds before restarting the configuration process"
void idemip_dhcp4_start(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // A machine already running a transaction is not restarted: sec 4.4 gives every state its own
    // exchange, and stop is what returns one to INIT.
    if (ctx->state != IDEMIP_DHCP4_INIT)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // RFC 7844 sec 3.3: a client that "is concerned with privacy SHOULD perform a complete four-way
    // handshake, starting with a DHCPDISCOVER, to obtain a new address lease". An old address shows the last place.
    if (dhcp4_anonymous(ctx->cfg) && (io->offered_ip != 0u))
    {
        io->status = IDEMIP_ERR;
        return;
    }
    const IdemIpMs now_ms = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->start_args.now_ms);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->now_ms, .count = now_ms);
    // sec 3.1: the ten seconds a DHCPDECLINE asks for before the configuration process restarts. A
    // later call makes progress, so this is BUSY.
    if (!dhcp4_reached(ctx, &ctx->retry_ms))
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    // sec 4.4.1: "The client generates and records a random transaction identifier."
    ctx->xid = io->start_args.xid;
    ctx->retries = 0u;
    ctx->owed = 0u;
    ctx->sent = 0u;
    ctx->secs = 0u; // Table 5: 'secs' is "0 or seconds since DHCP process started"
    ctx->counts = EMBED_FALSE;
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    ctx->order = io->start_args.rand;
#endif
#if IDEMIP_ENABLE_DHCP4_RAPID_COMMIT
    ctx->rapid = EMBED_FALSE; // no DHCPDISCOVER of this 'xid' has gone out
#endif
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->sent_ms, .count = now_ms);
    if (io->offered_ip != 0u)
    {
        // sec 4.4.2: "The client begins in INIT-REBOOT state and sends a DHCPREQUEST message. The
        // client MUST insert its known network address as a 'requested IP address' option."
        ctx->offered_ip = io->offered_ip;
        ctx->state = IDEMIP_DHCP4_INIT_REBOOT;
        EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms, .count = now_ms);
    }
    else
    {
        // sec 4.4.1: "The client SHOULD wait a random time between one and ten seconds to
        // desynchronize the use of DHCP at startup", and the DHCPDISCOVER goes out after it.
        ctx->state = IDEMIP_DHCP4_SELECTING;
        EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
                   .count = now_ms + IDEMIP_DHCP4_START_DELAY_MIN_MS +
                            dhcp4_draw(io->start_args.rand,
                                       IDEMIP_DHCP4_START_DELAY_MAX_MS - IDEMIP_DHCP4_START_DELAY_MIN_MS, 0x3FFFu));
    }
    dhcp4_publish(work);
    io->status = IDEMIP_OK;
}

void idemip_dhcp4_stop(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    const Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // sec 4.4.5's "Halt network": the machine holds no address and runs no exchange. A machine
    // already in INIT is left there, so the same call twice does the same thing. The retransmission
    // deadline moves to now, which ends the RFC 8925 V6ONLY_WAIT at a network attachment event.
    dhcp4_halt(work);
    io->v6only_wait_s = 0u;
    io->status = IDEMIP_OK;
}

void idemip_dhcp4_input(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    const Dhcp4Ctx *ctx = DHCP4_CTX(work);
    io->msg_type = 0u;
    io->dns_count = 0u;
    io->dns_total = 0u;
    io->ntp_count = 0u;
    io->ntp_total = 0u;
    io->route_count = 0u;
    io->route_total = 0u;
    io->v6only_wait_s = 0u;
#if IDEMIP_ENABLE_DHCP4_FQDN
    io->fqdn_len = 0u;
    io->fqdn_total = 0u;
    io->fqdn_flags = 0u;
#endif
#if IDEMIP_RUNS_SIXRD
    io->sixrd_given = EMBED_FALSE;
#endif
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // A message this machine discards reports ERR: sec 4.4.1 has the client discard one silently, and
    // the same octets on a later call are discarded again, so BUSY would spin the caller.
    embed_bool took = dhcp4_take(work);
    dhcp4_publish(work);
    io->status = took ? IDEMIP_OK : IDEMIP_ERR;
}

void idemip_dhcp4_build(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    const Dhcp4Ctx *ctx = DHCP4_CTX(work);
    io->len = 0;
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // A buffer shorter than RFC 1542 sec 2.1's minimal BOOTP header, or than the widest message with
    // this client's identifier, can never hold a message, so it is ERR and not BUSY.
    if ((io->build_args.out == EMBED_NULL) || (io->build_args.cap < dhcp4_need(ctx->cfg)))
    {
        io->status = IDEMIP_ERR;
        return;
    }
    if (ctx->owed == 0u)
    {
        io->status = IDEMIP_BUSY; // nothing owed now; a later tick owes one
        return;
    }
    // A unicast with no server to send to cannot be built: sec 4.1 requires that "DHCP clients MUST
    // use the IP address provided in the 'server identifier' option for any unicast requests".
    // Not measured. Every message this list names is owed only by a machine that already holds a
    // server identifier: sec 4.4.6's DHCPRELEASE and sec 3.1's DHCPDECLINE are refused at their own
    // entries without one, and the DHCPREQUEST of REQUESTING and RENEWING follows a DHCPOFFER or a
    // DHCPACK that carried one - Table 5 makes the option required of both. The test is written
    // because sec 4.1 requires that "DHCP clients MUST use the IP address provided in the 'server
    // identifier' option for any unicast requests", and a message with nowhere to go must not be
    // built as though it had somewhere.
    if ((ctx->server_id == 0u) && ((ctx->owed == (embed_u8)IDEMIP_DHCP4_RELEASE) || // GCOVR_EXCL_BR_LINE
                                   (ctx->owed == (embed_u8)IDEMIP_DHCP4_DECLINE) || // GCOVR_EXCL_BR_LINE
                                   ((ctx->owed == (embed_u8)IDEMIP_DHCP4_REQUEST) &&
                                    (ctx->state == IDEMIP_DHCP4_REQUESTING || // GCOVR_EXCL_BR_LINE
                                     ctx->state == IDEMIP_DHCP4_RENEWING))))  // GCOVR_EXCL_BR_LINE
    {
        // GCOVR_EXCL_START
        io->status = IDEMIP_ERR;
        return;
        // GCOVR_EXCL_STOP
    }
    dhcp4_write(work);
    dhcp4_publish(work);
    io->status = IDEMIP_OK;
}

void idemip_dhcp4_tick(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->now_ms,
               .count = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->tick_args.now_ms));
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    ctx->order ^= io->tick_args.rand;
#endif
    // No deadline has passed, so nothing moved and a later tick may: BUSY.
    embed_bool moved = dhcp4_run(work);
    dhcp4_publish(work);
    io->status = moved ? IDEMIP_OK : IDEMIP_BUSY;
}

// The nearest deadline that dhcp4_run has a step for. A deadline of a time that is infinite is none.
static embed_u32 dhcp4_until(const Dhcp4Ctx *ctx)
{
    const IdemIpMs now = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    const IdemIpMs retry = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->retry_ms);
    const embed_bool bound = (embed_bool)(ctx->state == IDEMIP_DHCP4_BOUND);
    if (ctx->owed != 0u)
    {
        return 0u;
    }
    if (ctx->state == IDEMIP_DHCP4_INIT && ctx->sent != (embed_u8)IDEMIP_DHCP4_INFORM && retry <= now)
    {
        return IDEMIP_TIMEOUT_FOREVER;
    }
    if (!bound && ctx->state != IDEMIP_DHCP4_RENEWING && ctx->state != IDEMIP_DHCP4_REBINDING)
    {
        return ms.nearer(IDEMIP_TIMEOUT_FOREVER, now, retry);
    }
    // T1 is not after T2, and T2 is not after the end of the lease.
    embed_u32 until = bound ? IDEMIP_TIMEOUT_FOREVER : ms.nearer(IDEMIP_TIMEOUT_FOREVER, now, retry);
    const embed_stored_u64 *const next = bound                                   ? &ctx->t1_ms
                                         : (ctx->state == IDEMIP_DHCP4_RENEWING) ? &ctx->t2_ms
                                                                                 : &ctx->expire_ms;
    if (dhcp4_timed(ctx->lease_s))
    {
        until = ms.nearer(until, now, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = next));
    }
    return until;
}

void idemip_dhcp4_wait(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *const io = DHCP4_IO(work);
    Dhcp4Ctx *const ctx = DHCP4_CTX(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->cfg == EMBED_NULL)
    {
        return;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->now_ms,
               .count = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->tick_args.now_ms));
    io->until_ms = dhcp4_until(ctx);
    io->status = IDEMIP_OK;
}

void idemip_dhcp4_release(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // sec 4.4.6: the client sends a DHCPRELEASE when it "no longer requires use of its assigned
    // network address", so only a machine holding one can, and Table 5 makes the server identifier
    // and 'ciaddr' both required.
    // Not measured on the last two of the five: a machine in one of the three states named reached it
    // through a DHCPACK, and Table 5 makes the server identifier required of one - so a machine
    // holding a lease holds both the identifier and the address. They are written because sec 4.4.6
    // makes both required of the DHCPRELEASE this builds.
    if (((ctx->state != IDEMIP_DHCP4_BOUND) && (ctx->state != IDEMIP_DHCP4_RENEWING) && // GCOVR_EXCL_BR_LINE
         (ctx->state != IDEMIP_DHCP4_REBINDING)) ||
        (ctx->server_id == 0u) || // GCOVR_EXCL_BR_LINE
        (ctx->offered_ip == 0u))  // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_ERR;
        return;
    }
    ctx->owed = (embed_u8)IDEMIP_DHCP4_RELEASE;
    ctx->retries = 0u;
    dhcp4_publish(work);
    io->status = IDEMIP_OK;
}

void idemip_dhcp4_decline(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // sec 3.1 point 5: the check follows the DHCPACK, and "If the client detects that the address is
    // already in use (e.g., through the use of ARP), the client MUST send a DHCPDECLINE message to
    // the server". Table 5 makes the server identifier and the requested address both required.
    // Not measured on the last two: a machine in BOUND reached it through a DHCPACK, and Table 5 makes
    // the server identifier required of one, so it holds both the identifier and the address. They are
    // written because sec 3.1 point 5 makes both required of the DHCPDECLINE this builds.
    if ((ctx->state != IDEMIP_DHCP4_BOUND) || (ctx->server_id == 0u) || // GCOVR_EXCL_BR_LINE
        (ctx->offered_ip == 0u))                                        // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_ERR;
        return;
    }
    ctx->owed = (embed_u8)IDEMIP_DHCP4_DECLINE;
    ctx->retries = 0u;
    dhcp4_publish(work);
    io->status = IDEMIP_OK;
}

void idemip_dhcp4_inform(embed_u8 *work)
{
    if (!dhcp4_ready(work))
    {
        return;
    }
    Dhcp4Io *io = DHCP4_IO(work);
    Dhcp4Ctx *ctx = DHCP4_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // sec 4.4.3: the address is one "obtained ... through some other means", so the machine holds no
    // lease and runs no other exchange, and 'ciaddr' has to carry that address.
    if ((ctx->state != IDEMIP_DHCP4_INIT) || (io->offered_ip == 0u))
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // "The client generates and records a random transaction identifier and inserts that identifier
    // into the 'xid' field. The client places its own network address in the 'ciaddr' field."
    ctx->xid = io->start_args.xid;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->now_ms,
               .count = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->start_args.now_ms));
    ctx->offered_ip = io->offered_ip;
    ctx->secs = 0u;
    ctx->counts = EMBED_FALSE;
    ctx->retries = 0u;
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    ctx->order = io->start_args.rand;
#endif
    ctx->owed = (embed_u8)IDEMIP_DHCP4_INFORM;
    ctx->sent = 0u;
    dhcp4_publish(work);
    io->status = IDEMIP_OK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV4
