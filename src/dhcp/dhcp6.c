// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file dhcp6.c
 * @brief The RFC 9915 client state, the server's DUID region, and the entries over both.
 *
 * The context is this file's. Every entry is a function of the one pointer it is handed: the operand
 * block, the context and the DUID region are all regions of that borrow, at compile-time offsets, and
 * no entry reads or writes a byte outside it. Two borrows therefore share nothing, and the same call
 * on the same borrow does the same thing.
 *
 * The message octets are never held. An arriving message is read where the caller left it and the
 * server's DUID, the address and the lifetimes are copied out of it before input returns, so nothing
 * here pins a descriptor.
 */

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#include "endian/endian.h"
#include "src/dhcp/dhcp6.h"

#if IDEMIP_ENABLE_IPV6

#include "src/ip/ipv6_defines.h"
#include "src/md5.h"
#include "src/ms.h"
#include "src/nd/dnssl.h"
#include "src/shuffle.h" // the order of the options, RFC 7844 sec 4.1

EMBED_BEGIN_DECLS

// The identity associations of one client: the sec 21.4 IA_NA, and the sec 21.21 IA_PD.
#define DHCP6_IA_NA 0u
#define DHCP6_IA_PD 1u
#define DHCP6_IA_COUNT (1u + IDEMIP_ENABLE_DHCP6_PD)

// The leases of them all. The first is the address, and the others are the delegated prefixes.
#define DHCP6_LEASE_COUNT (1u + (IDEMIP_ENABLE_DHCP6_PD * IDEMIP_DHCP6_PD_MAX))

// One address or one delegated prefix.
typedef struct
{
    embed_stored_u64 valid_ms; ///< the deadline at which the lease is no longer valid
    embed_u32 preferred_s;
    embed_u32 valid_s; ///< 0 in a slot that holds no lease
    embed_u8 addr[IDEMIP_IP6_ADDR_LEN];
    embed_u8 len;     ///< the prefix-length, 128 for an address
    embed_bool named; ///< the last message that carried the association carried this lease
    embed_bool ended; ///< with valid_s at 0, that message ended a delegated prefix
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    embed_u8 excluded_len; ///< the length of the RFC 6603 excluded prefix, 0 with none
    embed_u8 excluded[IDEMIP_IP6_ADDR_LEN];
#endif
} Dhcp6Lease;

// The T1 and the T2 of one association.
typedef struct
{
    embed_stored_u64 t1_ms; ///< the deadline RENEWING starts at
    embed_stored_u64 t2_ms; ///< the deadline REBINDING starts at
    embed_u32 t1_s;
    embed_u32 t2_s;
} Dhcp6Times;

// The two limits that a server can give, sec 21.24 and sec 21.25. A client with a lease has both, because a Reconfigure
// can ask it for an Information-request.
#define DHCP6_MAX_RT_SOL 0u
#define DHCP6_MAX_RT_INF 1u
#define DHCP6_MAX_RT_COUNT 2u

typedef struct
{
    embed_u32 mrt_ms; ///< the MRT that the client runs with
    embed_u32 seen_s; ///< the first value of an Advertise of this exchange, 0 when none has
    embed_bool split; ///< two of them disagreed, so sec 18.2.9 holds the default
} Dhcp6MaxRt;

// The option of each limit, and its default in sec 7.6 Table 1.
typedef struct
{
    embed_u32 mrt_ms;
    embed_u16 code;
} Dhcp6MaxRtRow;

static const Dhcp6MaxRtRow g_dhcp6_max_rt[DHCP6_MAX_RT_COUNT] = {
    {.mrt_ms = IDEMIP_DHCP6_SOL_MAX_RT_MS, .code = IDEMIP_DHCP6_OPT_SOL_MAX_RT},
    {.mrt_ms = IDEMIP_DHCP6_INF_MAX_RT_MS, .code = IDEMIP_DHCP6_OPT_INF_MAX_RT}};

// The one definition, private to this TU. The sec 15 retransmission variables RT and the retry count
// sit beside the T1, the T2 and the lifetimes, all as millisecond deadlines against the clock tick
// hands in. The server's DUID is its own region; only its length is here.
typedef struct
{
    const IdemIpDhcp6Cfg *cfg;
    IdemIpDhcp6State state;
    embed_u8 owed;  ///< the sec 7.3 message type build still has to write, 0 when none
    embed_u8 phase; ///< where in the sec 15 schedule the exchange is
    embed_u8 retries;
    embed_u8 pref;             ///< sec 21.8 pref-value of the recorded server, 0 when none was sent
    embed_u8 offers;           ///< the associations that server offers leases for
    embed_bool have_adv;       ///< a sec 18.2.9 usable Advertise is recorded
    embed_bool moved;          ///< REBINDING asks about a new link, at the pace of a Confirm (sec 18.2.12)
    embed_bool hold;           ///< BOUND with no renewal, until the leases end (RFC 9762 sec 7.1)
    embed_u16 server_duid_len; ///< octets of the region at IDEMIP_DHCP6_OFF_SERVER_DUID
    embed_u16 status_code;     ///< sec 21.13, what the last Reply carried
    embed_u32 xid;             ///< sec 8, the low 24 bits
    embed_stored_u64 now_ms;
    embed_u32 tick_ms;           ///< the last reading of the caller's 32-bit millisecond clock
    embed_u32 tick_hi;           ///< its high word, raised each time that reading wraps
    embed_u32 rt_ms;             ///< sec 15 RT, the current retransmission timeout
    embed_stored_u64 retry_ms;   ///< when the message goes out again
    embed_stored_u64 started_ms; ///< when the first message went out, which sec 21.9 elapsed-time counts from
    embed_stored_u64 full_ms;    ///< when the sec 14.1 bucket is full again
    Dhcp6MaxRt max_rt[DHCP6_MAX_RT_COUNT];
    Dhcp6Times times[DHCP6_IA_COUNT]; ///< a stateless client holds its refresh time in the first
    Dhcp6Lease lease[DHCP6_LEASE_COUNT];
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    embed_u32 order; ///< the word that gives the options their order (RFC 7844 sec 4.1)
#endif
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    embed_stored_u64 replay; ///< the last replay detection value of the server (sec 20.3)
    embed_u8 key[IDEMIP_DHCP6_AUTH_VALUE_LEN];
    embed_bool key_held; ///< the server of the recorded DUID gave the key
    embed_bool answers;  ///< the exchange that runs answers a Reconfigure
    EMBED_ALIGN(IDEMIP_ALIGN) embed_u32 hash[IDEMIP_MD5_WORK_BYTES >> 2]; ///< the md5.h working set, zero between calls
#endif
    embed_u32 ready;
} Dhcp6Ctx;
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
EMBED_STATIC_ASSERT(EMBED_OFFSETOF(Dhcp6Ctx, hash) % IDEMIP_ALIGN == 0u, "md5.h has its working set on IDEMIP_ALIGN");
#endif

// The context holds no address of the server. A client identifies its server by the sec 11.1 DUID, which
// each Request, Renew and Release has in its Server Identifier option. RFC 9915 sec 21.12 makes the Server
// Unicast option obsolete, so each message goes to All_DHCP_Relay_Agents_and_Servers.

// Where this unit's context sits, as a compile-time fact: on the alignment, and inside what
// holds it. common.h's IDEMIP_ASSERT_REGION states both.
IDEMIP_ASSERT_REGION(IDEMIP_DHCP6_OFF_CTX, EMBED_SIZEOF(Dhcp6Ctx), IDEMIP_DHCP6_BORROW, "dhcp6's context");

// The caller's borrow, split: the operand block and the context in the first IDEMIP_DHCP6_CTX_BYTES
// octets, then the server's DUID. dhcp6.h publishes the offsets; the asserts below prove the span
// covers them before anything runs.
EMBED_STATIC_ASSERT(
    IDEMIP_DHCP6_OFF_CTX + EMBED_SIZEOF(Dhcp6Ctx) <= IDEMIP_DHCP6_CTX_BYTES,
    "IDEMIP_DHCP6_CTX_BYTES is short of the operand block and the context - raise it in idemip_config.h");
EMBED_STATIC_ASSERT(IDEMIP_DHCP6_OFF_SERVER_DUID + IDEMIP_DHCP6_SERVER_DUID_BYTES <= IDEMIP_DHCP6_BORROW,
                    "IDEMIP_DHCP6_BORROW is short of the context region and the server DUID");
EMBED_STATIC_ASSERT((IDEMIP_DHCP6_OFF_CTX & (IDEMIP_ALIGN - 1u)) == 0u &&
                        (IDEMIP_DHCP6_OFF_SERVER_DUID & (IDEMIP_ALIGN - 1u)) == 0u,
                    "every region starts on IDEMIP_ALIGN");

// The regions, at their offsets in the caller's borrow.
#define DHCP6_CTX(w) ((Dhcp6Ctx *)(void *)((w) + IDEMIP_DHCP6_OFF_CTX))
#define DHCP6_SERVER_DUID(w) ((embed_u8 *)((w) + IDEMIP_DHCP6_OFF_SERVER_DUID))
#define DHCP6_IO(w) IDEMIP_DHCP6_IO(w)

// The mark that clear leaves. A borrow of other octets does not have it.
#define DHCP6_READY 0x44484336u

// The start of each entry but clear. A null borrow has nowhere to report, and one with no clear reports ERR.
static embed_bool dhcp6_ready(embed_u8 *work)
{
    if (!work)
    {
        return EMBED_FALSE;
    }
    if (DHCP6_CTX(work)->ready != DHCP6_READY)
    {
        DHCP6_IO(work)->status = IDEMIP_ERR;
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

// Where an exchange sits in the sec 15 schedule. NEW has no transaction-id yet, DELAY is running the
// sec 18.2 first-message delay, and RUN has the first message out and RT ticking.
#define DHCP6_PHASE_NEW 0u
#define DHCP6_PHASE_DELAY 1u
#define DHCP6_PHASE_RUN 2u

// --- arithmetic ------------------------------------------------------------

// A value in 0 through @p limit. The mask is @p limit smeared up to the next power of two less one,
// and a draw past the limit is rejected in favor of the next rotation of the word (PLAN sec 3.4).
static embed_u32 dhcp6_draw(embed_u32 rand, embed_u32 limit)
{
    if (limit == 0u)
    {
        return 0u;
    }
    embed_u32 mask = limit;
    mask |= mask >> 1;
    mask |= mask >> 2;
    mask |= mask >> 4;
    mask |= mask >> 8;
    mask |= mask >> 16;
    embed_u32 r = rand;
    for (embed_u8 i = 0u; i < 8u; i++)
    {
        embed_u32 v = r & mask;
        if (v <= limit)
        {
            return v;
        }
        r = (r >> 5) | (r << 27);
    }
    return limit >> 1;
}

// The largest x whose product with the widest draw still fits one word.
#define DHCP6_RAND_X_MAX (0xFFFFFFFFu / IDEMIP_DHCP6_RAND_K_MAX)

// The sec 15 RAND magnitude for @p x: (x * k) >> 10 with k drawn over 0 through
// IDEMIP_DHCP6_RAND_K_MAX, so it never passes 102/1024 of x and stays inside sec 15's tenth.
static embed_u32 dhcp6_rand_mag(embed_u32 x, embed_u32 rand)
{
    // The product passes 32 bits once x is above about 42107 seconds, which a server may set through
    // SOL_MAX_RT or INF_MAX_RT, and a wrapped product is neither uniform nor inside sec 15's tenth.
    // x is held at the largest value the multiply carries, so the magnitude saturates there instead
    // and the arithmetic stays one word wide. The sign is applied after, by dhcp6_rand_apply.
    embed_u32 capped = (x > DHCP6_RAND_X_MAX) ? (embed_u32)DHCP6_RAND_X_MAX : x;
    return (capped * dhcp6_draw(rand >> 1, IDEMIP_DHCP6_RAND_K_MAX)) >> IDEMIP_DHCP6_RAND_SHIFT;
}

// sec 15 puts RAND uniformly over -0.1 to +0.1, so the low bit of the word picks the side. Both sides
// saturate: a sum past the word or a difference below zero would wrap the interval to the far end of
// the range, which reads as a timer already due or one that never fires.
static embed_u32 dhcp6_rand_apply(embed_u32 base, embed_u32 mag, embed_u32 rand)
{
    // Neither saturation is measured: dhcp6_rand_mag draws the magnitude as a fraction of the base
    // with a numerator of at most IDEMIP_DHCP6_RAND_K_MAX over 1024, so it is at most about a tenth
    // of the base - never more than the base, and never more than the room left above a base that is
    // itself a millisecond count. They are written because sec 15 states RAND as a term applied to
    // whatever interval a caller is holding, and an interval that wrapped would read as a timer
    // already due or one that never fires.
    if ((rand & 1u) != 0u)
    {
        return (mag > (0xFFFFFFFFu - base)) ? 0xFFFFFFFFu : (base + mag); // GCOVR_EXCL_BR_LINE
    }
    return (mag > base) ? 0u : (base - mag); // GCOVR_EXCL_BR_LINE
}

// sec 15: RT for the first transmission is IRT + RAND*IRT. @p positive forces a magnitude of at least
// one and the additive side, which is sec 18.2.1's "the first RT MUST be selected to be strictly
// greater than IRT by choosing RAND to be strictly greater than 0".
static embed_u32 dhcp6_first_rt(embed_u32 irt_ms, embed_u32 rand, embed_bool positive)
{
    embed_u32 mag = dhcp6_rand_mag(irt_ms, rand);
    if (positive)
    {
        return irt_ms + ((mag == 0u) ? 1u : mag);
    }
    return dhcp6_rand_apply(irt_ms, mag, rand);
}

// sec 15: RT for each later transmission is 2*RTprev + RAND*RTprev, then bounded by
// "if (RT > MRT) RT = MRT + RAND*MRT". An MRT of zero is sec 15's "no upper limit on the value of RT".
static embed_u32 dhcp6_next_rt(embed_u32 prev_ms, embed_u32 mrt_ms, embed_u32 rand)
{
    embed_u32 rt = dhcp6_rand_apply(prev_ms << 1, dhcp6_rand_mag(prev_ms, rand), rand);
    if (mrt_ms != 0u && rt > mrt_ms)
    {
        rt = dhcp6_rand_apply(mrt_ms, dhcp6_rand_mag(mrt_ms, rand), rand);
    }
    return rt;
}

// sec 21.9: elapsed-time is "expressed in hundredths of a second", and "The client uses the value
// 0xffff to represent any elapsed-time values greater than the largest time value that can be
// represented". floor(ms/100) is the reciprocal multiply and shift below over that whole range.
static embed_u16 dhcp6_elapsed_cs(IdemIpMs now, IdemIpMs started)
{
    IdemIpMs elapsed = now - started;
    if (elapsed >= (IdemIpMs)IDEMIP_DHCP6_ELAPSED_MAX_MS)
    {
        return 0xFFFFu;
    }
    return (embed_u16)(((embed_u64)elapsed * (embed_u64)IDEMIP_DHCP6_CS_RECIP) >> IDEMIP_DHCP6_CS_SHIFT);
}

// A sec 7.7 lifetime in seconds as a millisecond deadline on the 64-bit clock, so the whole 32-bit
// second range the field can name is representable and T1, T2 and the valid lifetime never collapse
// onto one instant.
static IdemIpMs dhcp6_deadline(IdemIpMs now, embed_u32 seconds)
{
    return now + idemip_ms_from_s(seconds);
}

// The millisecond clock wraps, so a deadline is reached when the signed difference is not negative.
static embed_bool dhcp6_reached(IdemIpMs now, IdemIpMs deadline)
{
    return (now >= deadline) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 9915 sec 7.1: "All_DHCP_Relay_Agents_and_Servers (ff02::1:2)".
static void dhcp6_all_agents(embed_u8 *dst)
{
    mmgr_buf_zero(dst, IDEMIP_IP6_ADDR_LEN);
    dst[0] = 0xffu;
    dst[1] = 0x02u;
    dst[13] = 0x01u;
    dst[15] = 0x02u;
}

// --- the sec 15 parameters of each sec 18.2 exchange -----------------------

// sec 7.3, the type each exchange transmits.
static embed_u8 dhcp6_msg_for(embed_u8 state)
{
    // gcov counts a switch's arms on the switch line, so the line is out of the measurement and the
    // reason is written at the default below. Every arm that does run keeps its own line count.
    switch (state) // GCOVR_EXCL_BR_LINE
    {
    case IDEMIP_DHCP6_SOLICITING:
        return (embed_u8)IDEMIP_DHCP6_SOLICIT;
    case IDEMIP_DHCP6_REQUESTING:
        return (embed_u8)IDEMIP_DHCP6_REQUEST;
    case IDEMIP_DHCP6_CONFIRMING:
        return (embed_u8)IDEMIP_DHCP6_CONFIRM;
    case IDEMIP_DHCP6_RENEWING:
        return (embed_u8)IDEMIP_DHCP6_RENEW;
    case IDEMIP_DHCP6_REBINDING:
        return (embed_u8)IDEMIP_DHCP6_REBIND;
    case IDEMIP_DHCP6_INFO_REQUESTING:
        return (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST;
    case IDEMIP_DHCP6_RELEASING:
        return (embed_u8)IDEMIP_DHCP6_RELEASE;
    case IDEMIP_DHCP6_DECLINING:
        return (embed_u8)IDEMIP_DHCP6_DECLINE;
    // Every state that transmits is above, and the callers are dhcp6_arm_first and dhcp6_arm_again, which
    // run inside a running exchange. IDLE and BOUND are answered before the tick arms anything, so this arm
    // is unreachable and not measured.
    default:       // GCOVR_EXCL_LINE
        return 0u; // GCOVR_EXCL_LINE
    }
}

// IRT, from the sec 7.6 Table 1 value each sec 18.2 subsection names.
static embed_u32 dhcp6_irt_ms(embed_u8 state)
{
    // Not measured on this line, for the reason written at dhcp6_msg_for.
    switch (state) // GCOVR_EXCL_BR_LINE
    {
    case IDEMIP_DHCP6_SOLICITING:
        return IDEMIP_DHCP6_SOL_TIMEOUT_MS;
    case IDEMIP_DHCP6_REQUESTING:
        return IDEMIP_DHCP6_REQ_TIMEOUT_MS;
    case IDEMIP_DHCP6_CONFIRMING:
        return IDEMIP_DHCP6_CNF_TIMEOUT_MS;
    case IDEMIP_DHCP6_RENEWING:
        return IDEMIP_DHCP6_REN_TIMEOUT_MS;
    case IDEMIP_DHCP6_REBINDING:
        return IDEMIP_DHCP6_REB_TIMEOUT_MS;
    case IDEMIP_DHCP6_INFO_REQUESTING:
        return IDEMIP_DHCP6_INF_TIMEOUT_MS;
    case IDEMIP_DHCP6_RELEASING:
        return IDEMIP_DHCP6_REL_TIMEOUT_MS;
    case IDEMIP_DHCP6_DECLINING:
        return IDEMIP_DHCP6_DEC_TIMEOUT_MS;
    // As above: dhcp6_arm_first is the only caller and it arms an exchange that is already running.
    default:       // GCOVR_EXCL_LINE
        return 0u; // GCOVR_EXCL_LINE
    }
}

// MRT. sec 18.2.1 takes SOL_MAX_RT and sec 18.2.6 INF_MAX_RT from the running value, which sec 21.24
// and sec 21.25 let a server override. sec 18.2.7 and sec 18.2.8 name MRT 0, which sec 15 reads as no
// upper bound.
static embed_u32 dhcp6_mrt_ms(embed_u8 state, const Dhcp6Ctx *ctx)
{
    switch (state)
    {
    case IDEMIP_DHCP6_SOLICITING:
        return ctx->max_rt[DHCP6_MAX_RT_SOL].mrt_ms;
    case IDEMIP_DHCP6_INFO_REQUESTING:
        return ctx->max_rt[DHCP6_MAX_RT_INF].mrt_ms;
    case IDEMIP_DHCP6_REQUESTING:
        return IDEMIP_DHCP6_REQ_MAX_RT_MS;
    case IDEMIP_DHCP6_CONFIRMING:
        return IDEMIP_DHCP6_CNF_MAX_RT_MS;
    case IDEMIP_DHCP6_RENEWING:
        return IDEMIP_DHCP6_REN_MAX_RT_MS;
    case IDEMIP_DHCP6_REBINDING:
        return IDEMIP_DHCP6_REB_MAX_RT_MS;
    default:
        return 0u;
    }
}

// MRC. sec 18.2.2 takes REQ_MAX_RC, sec 18.2.7 REL_MAX_RC and sec 18.2.8 DEC_MAX_RC; every other
// exchange names 0, which sec 15 reads as no bound on the count.
//
// RFC 9915 sec 18.2.1: "A DHCP client SHOULD choose MRC and MRD values of 0."
// RFC 9915 sec 18.2.7: "Implementations SHOULD retransmit one or more times but MAY choose to terminate the
// retransmission procedure early."
static embed_u8 dhcp6_mrc(embed_u8 state)
{
    switch (state)
    {
    case IDEMIP_DHCP6_REQUESTING:
        return IDEMIP_DHCP6_REQ_MAX_RC;
    case IDEMIP_DHCP6_RELEASING:
        return IDEMIP_DHCP6_REL_MAX_RC;
    case IDEMIP_DHCP6_DECLINING:
        return IDEMIP_DHCP6_DEC_MAX_RC;
    default:
        return 0u;
    }
}

// The first-message delay. sec 18.2.1 SHOULD delay a first Solicit by 0 to SOL_MAX_DELAY, sec 18.2.3
// MUST delay a first Confirm by 0 to CNF_MAX_DELAY and sec 18.2.6 MUST delay a first
// Information-request by 0 to INF_MAX_DELAY. No other exchange names one.
static embed_u32 dhcp6_max_delay_ms(embed_u8 state)
{
    switch (state)
    {
    case IDEMIP_DHCP6_SOLICITING:
        return IDEMIP_DHCP6_SOL_MAX_DELAY_MS;
    case IDEMIP_DHCP6_CONFIRMING:
        return IDEMIP_DHCP6_CNF_MAX_DELAY_MS;
    case IDEMIP_DHCP6_INFO_REQUESTING:
        return IDEMIP_DHCP6_INF_MAX_DELAY_MS;
    default:
        return 0u;
    }
}

// --- options -------------------------------------------------------------

// sec 21.1, Figure 12: option-code, option-len, then option-len octets. A member whose option-len runs
// past the region is malformed and the walk stops.
//
// RFC 9915 sec 16: "Clients, relay agents, and servers MUST NOT discard messages that contain unknown options"
// RFC 9915 sec 21: "each instance is considered separate and the data areas of the options MUST NOT be concatenated or
// otherwise combined."
// RFC 9915 sec 21.12: "When any entity receives the Server Unicast option, the option SHOULD be ignored and the message
// processing should continue as usual."
static const embed_u8 *dhcp6_find(const embed_u8 *buf, embed_word len, embed_u16 code, embed_u16 *dlen)
{
    embed_word at = 0u;
    while (at + IDEMIP_DHCP6_OPT_HDR_LEN <= len)
    {
        // Explicit cast narrows the read to its width.
        embed_u16 c = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + at + IDEMIP_DHCP6_OPT_OFF_CODE,
                                            .width = MMGR_ENDIAN_16);
        // Explicit cast narrows the read to its width.
        embed_u16 l = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + at + IDEMIP_DHCP6_OPT_OFF_LEN,
                                            .width = MMGR_ENDIAN_16);
        // The length has 16 bits, so the end of the option can pass 65535. Explicit cast changes the width of the
        // offset.
        const embed_u32 next = (embed_u32)at + IDEMIP_DHCP6_OPT_HDR_LEN + l;
        if (next > len)
        {
            return EMBED_NULL;
        }
        if (c == code)
        {
            *dlen = l;
            return buf + at + IDEMIP_DHCP6_OPT_OFF_DATA;
        }
        // Explicit cast narrows an offset that the test above holds in @p len.
        at = (embed_word)next;
    }
    return EMBED_NULL;
}

// Every option-len in the region stays inside it. sec 16 keeps a client from discarding a message over
// an option it does not know, so only a length that runs off the end fails here.
static embed_bool dhcp6_opts_ok(const embed_u8 *buf, embed_word len)
{
    embed_word at = 0u;
    while (at + IDEMIP_DHCP6_OPT_HDR_LEN <= len)
    {
        // Explicit cast narrows the read to its width.
        const embed_u32 next =
            (embed_u32)at + IDEMIP_DHCP6_OPT_HDR_LEN +
            (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = buf + at + IDEMIP_DHCP6_OPT_OFF_LEN,
                                  .width = MMGR_ENDIAN_16);
        if (next > len)
        {
            return EMBED_FALSE;
        }
        // Explicit cast narrows an offset that the test above holds in @p len.
        at = (embed_word)next;
    }
    return EMBED_TRUE;
}

// One option written at @p at, with @p len octets reserved for its data and @p data copied in when it
// is given. Returns the offset past it, or 0 when the buffer is short; a 0 handed in comes back out,
// so a chain of these carries the one failure to the end.
static embed_word dhcp6_put(embed_u8 *out, embed_word cap, embed_word at, embed_u16 code, const embed_u8 *data,
                            embed_u16 len)
{
    if (at == 0u || at + IDEMIP_DHCP6_OPT_HDR_LEN + (embed_word)len > cap)
    {
        return 0u;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DHCP6_OPT_OFF_CODE, .val = code,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DHCP6_OPT_OFF_LEN, .val = len,
               .width = MMGR_ENDIAN_16);
    if (len != 0u && data != EMBED_NULL)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = out + at + IDEMIP_DHCP6_OPT_OFF_DATA, .at = data, .size = len);
    }
    // Explicit cast narrows an offset that the test above holds in the buffer.
    return (embed_word)(at + IDEMIP_DHCP6_OPT_HDR_LEN + (embed_word)len);
}

// --- the leases ------------------------------------------------------------

// The slots of an association, first and one past the last.
static embed_u8 dhcp6_slot_first(embed_u8 ia)
{
    // Explicit cast narrows the constant to the width of a slot number.
    return (embed_u8)((ia == DHCP6_IA_NA) ? 0u : 1u);
}

static embed_u8 dhcp6_slot_end(embed_u8 ia)
{
    // Explicit cast narrows the count: IDEMIP_DHCP6_PD_MAX is 64 at most.
    return (ia == DHCP6_IA_NA) ? 1u : (embed_u8)DHCP6_LEASE_COUNT;
}

static embed_bool dhcp6_holds(const Dhcp6Ctx *ctx, embed_u8 ia)
{
    for (embed_u8 at = dhcp6_slot_first(ia); at < dhcp6_slot_end(ia); at++)
    {
        if (ctx->lease[at].valid_s != 0u)
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

static embed_bool dhcp6_holds_any(const Dhcp6Ctx *ctx)
{
    embed_bool held = EMBED_FALSE;
    for (embed_u8 ia = 0u; ia < DHCP6_IA_COUNT; ia++)
    {
        held = held || dhcp6_holds(ctx, ia);
    }
    return held;
}

// Whether the configuration asks for leases of an association. A stateless client has no exchange that comes here.
static embed_bool dhcp6_wants(const Dhcp6Ctx *ctx, embed_u8 ia)
{
    return (ia == DHCP6_IA_NA) ? !ctx->cfg->prefix_only : ctx->cfg->prefix_delegation;
}

// Whether the times of an association run: it holds a lease, or it is the refresh time of a stateless
// client.
static embed_bool dhcp6_timed(const Dhcp6Ctx *ctx, embed_u8 ia)
{
    return ctx->cfg->stateless ? (embed_bool)(ia == DHCP6_IA_NA) : dhcp6_holds(ctx, ia);
}

// sec 18.2.4: "the client MUST select T1 and T2 times from all IA options that will guarantee that the
// client initiates transmissions of Renew/Rebind messages not later than at the T1/T2 times associated
// with any of the client's bindings (earliest T1/T2)." Whether the earliest T1, or the earliest T2 with
// @p rebind set, has come. sec 7.7's 0xffffffff is infinity, which never comes.
//
// RFC 9915 sec 14.2: "it SHOULD pick renew and/or rebind transmission times so all IA options are handled in one
// exchange, if possible."
// RFC 9915 sec 18.1: "a client MUST be prepared to select appropriate T1/T2 times as described in Section 18.2.4."
// RFC 9915 sec 18.2.4: "as the client SHOULD renew/ rebind all IAs from the server at the same time, the client MUST
// select T1 and T2 times from all IA options"
static embed_bool dhcp6_time_due(const Dhcp6Ctx *ctx, embed_bool rebind)
{
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    for (embed_u8 ia = 0u; ia < DHCP6_IA_COUNT; ia++)
    {
        const Dhcp6Times *const times = &ctx->times[ia];
        const embed_u32 seconds = rebind ? times->t2_s : times->t1_s;
        const embed_stored_u64 *const deadline = rebind ? &times->t2_ms : &times->t1_ms;
        if (dhcp6_timed(ctx, ia) && seconds != IDEMIP_DHCP6_INFINITY &&
            dhcp6_reached(now_ms, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = deadline)))
        {
            return EMBED_TRUE;
        }
    }
    return EMBED_FALSE;
}

// The earliest T1, or T2 with @p rebind set, in seconds as the server or the client chose it, and 0 when
// no time runs. The value for infinity is the largest there is.
static embed_u32 dhcp6_time_s(const Dhcp6Ctx *ctx, embed_bool rebind)
{
    embed_bool found = EMBED_FALSE;
    embed_u32 least = IDEMIP_DHCP6_INFINITY;
    for (embed_u8 ia = 0u; ia < DHCP6_IA_COUNT; ia++)
    {
        const embed_u32 seconds = rebind ? ctx->times[ia].t2_s : ctx->times[ia].t1_s;
        if (dhcp6_timed(ctx, ia))
        {
            found = EMBED_TRUE;
            least = (seconds < least) ? seconds : least;
        }
    }
    return found ? least : 0u;
}

// The T1 and the T2 of an association. The two "are the number of seconds until T1 and T2" (sec 21.4,
// sec 21.21), counted from the message in hand.
static void dhcp6_arm_times(Dhcp6Ctx *ctx, embed_u8 ia, embed_u32 t1_s, embed_u32 t2_s)
{
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    Dhcp6Times *const times = &ctx->times[ia];
    times->t1_s = t1_s;
    times->t2_s = t2_s;
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &times->t1_ms,
               .count = dhcp6_deadline(now_ms, t1_s));
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &times->t2_ms,
               .count = dhcp6_deadline(now_ms, t2_s));
}

static void dhcp6_drop_leases(Dhcp6Ctx *ctx)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->lease, .val = 0, .bytes = EMBED_SIZEOF(ctx->lease));
    EMBED_CALL(memor.set, MemoriaCfg, .dst = ctx->times, .val = 0, .bytes = EMBED_SIZEOF(ctx->times));
}

// Drops the leases that the last message did not carry. The leases of a Request are those that an
// Advertise offered, and only the Reply assigns them.
static void dhcp6_drop_unnamed(Dhcp6Ctx *ctx)
{
    for (embed_u8 at = 0u; at < DHCP6_LEASE_COUNT; at++)
    {
        if (!ctx->lease[at].named)
        {
            mmgr_buf_zero(&ctx->lease[at], EMBED_SIZEOF(ctx->lease[at]));
        }
    }
}

// Drops each lease whose valid lifetime has passed. True when one was dropped.
static embed_bool dhcp6_expire(Dhcp6Ctx *ctx)
{
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    embed_bool dropped = EMBED_FALSE;
    for (embed_u8 at = 0u; at < DHCP6_LEASE_COUNT; at++)
    {
        Dhcp6Lease *const lease = &ctx->lease[at];
        if (lease->valid_s != 0u && lease->valid_s != IDEMIP_DHCP6_INFINITY &&
            dhcp6_reached(now_ms,
                          EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &lease->valid_ms)))
        {
            mmgr_buf_zero(lease, EMBED_SIZEOF(*lease));
            dropped = EMBED_TRUE;
        }
    }
    return dropped;
}

// The octets of an IA Address option or of an IA Prefix option before its own options.
static embed_u16 dhcp6_lease_fixed(embed_u8 ia)
{
    return (ia == DHCP6_IA_NA) ? (embed_u16)IDEMIP_DHCP6_IAADDR_FIXED_LEN : (embed_u16)IDEMIP_DHCP6_IAPREFIX_FIXED_LEN;
}

#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
// The octets of the RFC 6603 sec 4.2 IPv6 subnet ID: the bits of the excluded prefix past the delegated one,
// to a full octet.
static embed_u8 dhcp6_subnet_octets(embed_u8 len, embed_u8 excluded_len)
{
    // Explicit cast narrows the count, which is 1 to 16.
    return (embed_u8)(((embed_u32)excluded_len - len + 7u) >> 3u);
}

// The octets of the RFC 6603 option in the IA Prefix option of a lease, with its header. sec 6.1 has a Release
// carry the prefixes "along with the excluded prefix included in the OPTION_PD_EXCLUDE option", and no other
// message carries it.
// RFC 6603 sec 6.1: "The prefix(es) to be released MUST be included in the IA_PDs along with the excluded prefix
// included in the OPTION_PD_EXCLUDE option." RFC 6603 sec 6.1: "The requesting router MUST NOT use the
// OPTION_PD_EXCLUDE option to introduce an additional excluded prefix in the Release message for which it originally
// got a valid binding."
static embed_u16 dhcp6_exclude_octets(embed_u8 type, const Dhcp6Lease *lease)
{
    if (type != (embed_u8)IDEMIP_DHCP6_RELEASE || lease->excluded_len == 0u)
    {
        return 0u;
    }
    // Explicit cast narrows the sum, which is 21 at most.
    return (embed_u16)(IDEMIP_DHCP6_OPT_HDR_LEN + 1u + dhcp6_subnet_octets(lease->len, lease->excluded_len));
}

// That option. sec 4.2: the subnet ID "MUST be left-shifted to start from a full octet boundary", and it is
// zero-padded because the excluded prefix has no bit past its length.
// RFC 6603 sec 4.2: "The extracted subnet ID MUST be left-shifted to start from a full octet boundary"
// RFC 6603 sec 4.2: "The subnet ID MUST be zero-padded to the next full octet boundary."
static void dhcp6_put_exclude(embed_u8 *to, const Dhcp6Lease *lease)
{
    const embed_u8 octets = dhcp6_subnet_octets(lease->len, lease->excluded_len);
    const embed_u8 first = (embed_u8)(lease->len >> 3u);
    const embed_u8 shift = (embed_u8)(lease->len & 7u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = to, .val = IDEMIP_DHCP6_OPT_PD_EXCLUDE, .width = MMGR_ENDIAN_16);
    // Explicit cast widens the count.
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = to + IDEMIP_DHCP6_OPT_OFF_LEN, .val = (embed_u16)(octets + 1u),
               .width = MMGR_ENDIAN_16);
    to[IDEMIP_DHCP6_OPT_OFF_DATA] = lease->excluded_len;
    for (embed_u8 at = 0u; at < octets; at++)
    {
        const embed_u32 past = (embed_u32)first + at + 1u;
        const embed_u32 next = (past < IDEMIP_IP6_ADDR_LEN) ? lease->excluded[past] : 0u;
        // The excluded prefix has 128 bits at most, so the place is in the address. The mask says the same thing.
        const embed_u32 here = lease->excluded[(past - 1u) & (IDEMIP_IP6_ADDR_LEN - 1u)];
        const embed_u32 both = (here << 8u) | next;
        // Explicit cast narrows to the octet that starts at the bit of the delegated length.
        to[IDEMIP_DHCP6_OPT_OFF_DATA + 1u + at] = (embed_u8)(both >> (8u - shift));
    }
}
#endif

// The octets of an IA Address option or of an IA Prefix option, with its header and its own options.
static embed_u16 dhcp6_lease_octets(embed_u8 type, embed_u8 ia, const Dhcp6Lease *lease)
{
    // Explicit cast narrows the sum, which is 50 at most.
    const embed_u16 octets = (embed_u16)(IDEMIP_DHCP6_OPT_HDR_LEN + dhcp6_lease_fixed(ia));
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    // Explicit cast narrows the sum, as above.
    return (embed_u16)(octets + dhcp6_exclude_octets(type, lease));
#else
    (void)type;
    (void)lease;
    return octets;
#endif
}

// The sec 21.6 IA Address option or the sec 21.22 IA Prefix option of one lease. Both sections have a
// client send its lifetimes as 0. The caller has the room for it.
//
// RFC 9915 sec 21.6: "In a message sent by a client to a server, the preferred-lifetime and valid-lifetime fields
// SHOULD be set to 0."
// RFC 9915 sec 21.22: "In a message sent by a client to a server, the preferred-lifetime and valid-lifetime fields
// SHOULD be set to 0."
// RFC 6603 sec 4.2: "The OPTION_PD_EXCLUDE option MUST only be included in the OPTION_IAPREFIX IAprefix-options
// [RFC3633] field." RFC 6603 sec 4.2: "Any prefix excluded from the delegated prefix MUST be contained in
// OPTION_PD_EXCLUDE options within the corresponding OPTION_IAPREFIX."
static embed_word dhcp6_put_lease(embed_u8 *out, embed_word cap, embed_word at, embed_u8 type, embed_u8 ia,
                                  const Dhcp6Lease *lease)
{
    const embed_u16 code =
        (ia == DHCP6_IA_NA) ? (embed_u16)IDEMIP_DHCP6_OPT_IAADDR : (embed_u16)IDEMIP_DHCP6_OPT_IAPREFIX;
    // Explicit cast narrows the difference, which is 46 at most.
    const embed_u16 body = (embed_u16)(dhcp6_lease_octets(type, ia, lease) - IDEMIP_DHCP6_OPT_HDR_LEN);
    embed_u8 *const data = out + at + IDEMIP_DHCP6_OPT_OFF_DATA;
    const embed_word past = dhcp6_put(out, cap, at, code, EMBED_NULL, body);
    mmgr_buf_zero(data, body);
    embed_u8 *to = data;
    if (ia != DHCP6_IA_NA)
    {
        data[IDEMIP_DHCP6_IAPREFIX_OFF_LEN] = lease->len;
        to = data + IDEMIP_DHCP6_IAPREFIX_OFF_PREFIX;
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = to, .at = lease->addr, .size = IDEMIP_IP6_ADDR_LEN);
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    if (dhcp6_exclude_octets(type, lease) != 0u)
    {
        dhcp6_put_exclude(data + IDEMIP_DHCP6_IAPREFIX_FIXED_LEN, lease);
    }
#endif
    return past;
}

// The sec 21.4 IA_NA or the sec 21.21 IA_PD: IAID, T1, T2, then its options. Both sections have a client
// send T1 and T2 as 0. sec 18.2.1 makes a lease in a Solicit a hint, and this client sends none there.
// sec 21.22: a client can send "a non-zero value in the "prefix-length" field and the unspecified value
// (::) in the "IPv6-prefix" field to indicate a preference for the size of the prefix to be delegated",
// which goes in an IA_PD with no prefix.
//
// RFC 9915 sec 18.2.3: "The client SHOULD set the T1 and T2 fields in any IA_NA options (see Section 21.4) and the
// preferred- lifetime and valid-lifetime fields in the IA Address options (see Section 21.6) to 0"
// RFC 9915 sec 18.2.4: "The client MUST NOT include addresses and prefixes in any IA option that the client did not
// obtain from the server or that are no longer valid (that have a valid lifetime of 0)."
// RFC 9915 sec 18.2.4: "The client SHOULD NOT include an IA Prefix option with the "IPv6-prefix" field set to 0 unless
// it is supplying a hint for the prefix length."
// RFC 9915 sec 18.2.7: "The leases to be released MUST be included in the IAs."
// RFC 9915 sec 18.2.8: "The addresses to be declined MUST be included in the IAs."
// RFC 9915 sec 21.4: "In a message sent by a client to a server, the T1 and T2 fields SHOULD be set to 0."
// RFC 9915 sec 21.6: "The client SHOULD NOT send the IA Address option with an unspecified address (::)."
// RFC 9915 sec 21.21: "In a message sent by a client to a server, the T1 and T2 fields SHOULD be set to 0."
// RFC 9915 sec 21.22: "The client SHOULD NOT send an IA Prefix option with 0 in the "prefix- length" field"
// RFC 7084 sec 4.2: "The router MUST act as a requesting router for the purposes of DHCPv6 prefix delegation
// ([RFC3633])."
// RFC 7844 sec 4.6.1: "clients SHOULD NOT include such instances of options,"
static embed_word dhcp6_put_ia(const Dhcp6Ctx *ctx, embed_u8 type, embed_u8 *out, embed_word cap, embed_word at,
                               embed_u8 ia)
{
    Dhcp6Lease any;
    mmgr_buf_zero(&any, EMBED_SIZEOF(any));
    any.len = ctx->cfg->pd_hint_len;
    const embed_bool leased = type != (embed_u8)IDEMIP_DHCP6_SOLICIT && dhcp6_holds(ctx, ia);
    const embed_bool hint = !leased && ia != DHCP6_IA_NA && ctx->cfg->pd_hint_len != 0u;
    embed_u16 body = IDEMIP_DHCP6_IA_NA_FIXED_LEN;
    for (embed_u8 slot = dhcp6_slot_first(ia); leased && slot < dhcp6_slot_end(ia); slot++)
    {
        const Dhcp6Lease *const lease = &ctx->lease[slot];
        // Explicit cast narrows the sum: IDEMIP_DHCP6_PD_MAX prefixes are 3200 octets at most.
        body = (embed_u16)(body + ((lease->valid_s != 0u) ? dhcp6_lease_octets(type, ia, lease) : 0u));
    }
    // Explicit cast narrows the sum, as above.
    body = (embed_u16)(body + (hint ? dhcp6_lease_octets(type, ia, &any) : 0u));

    const embed_u16 code = (ia == DHCP6_IA_NA) ? (embed_u16)IDEMIP_DHCP6_OPT_IA_NA : (embed_u16)IDEMIP_DHCP6_OPT_IA_PD;
    const embed_word past = dhcp6_put(out, cap, at, code, EMBED_NULL, body);
    if (past == 0u)
    {
        return 0u;
    }
    embed_u8 *const data = out + at + IDEMIP_DHCP6_OPT_OFF_DATA;
    mmgr_buf_zero(data, IDEMIP_DHCP6_IA_NA_FIXED_LEN);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = data,
               .val = (ia == DHCP6_IA_NA) ? ctx->cfg->iaid : ctx->cfg->pd_iaid, .width = MMGR_ENDIAN_32);
    embed_word sub = at + IDEMIP_DHCP6_OPT_HDR_LEN + IDEMIP_DHCP6_IA_NA_FIXED_LEN;
    for (embed_u8 slot = dhcp6_slot_first(ia); leased && slot < dhcp6_slot_end(ia); slot++)
    {
        const Dhcp6Lease *const lease = &ctx->lease[slot];
        if (lease->valid_s != 0u)
        {
            sub = dhcp6_put_lease(out, cap, sub, type, ia, lease);
        }
    }
    if (hint)
    {
        (void)dhcp6_put_lease(out, cap, sub, type, ia, &any);
    }
    return past;
}

// Whether a message of type @p type carries an association. sec 16.12 has a server discard an
// Information-request with one, and the stateless client that sends it wants none. A Confirm is about
// addresses, and sec 18.2.8: "the client MUST NOT include IA_PD options (see Section 21.21) in the
// Decline message." Those two and the Release name leases, so an association with none stays out of them.
// Each other message asks for every association that the client wants, held or not: sec 18.2.4 "The client
// MAY include an IA option for each binding it desires but has been unable to obtain."
//
// RFC 9915 sec 18.1: "a client SHOULD use a single transaction for all of the IA options required on an interface"
// RFC 9915 sec 18.2: "the client SHOULD use the best configuration available and continue to request the additional IAs
// in subsequent messages."
static embed_bool dhcp6_carries(const Dhcp6Ctx *ctx, embed_u8 type, embed_u8 ia)
{
    // sec 16.12 has a server discard an Information-request with an association.
    if (type == (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST)
    {
        return EMBED_FALSE;
    }
    const embed_bool addresses = type == (embed_u8)IDEMIP_DHCP6_CONFIRM || type == (embed_u8)IDEMIP_DHCP6_DECLINE;
    if (addresses && ia != DHCP6_IA_NA)
    {
        return EMBED_FALSE;
    }
    if (addresses || type == (embed_u8)IDEMIP_DHCP6_RELEASE)
    {
        return dhcp6_holds(ctx, ia);
    }
    return dhcp6_wants(ctx, ia);
}

// --- building ------------------------------------------------------------

#define DHCP6_SENT_OPTIONS 8u   ///< the codes that dhcp6_write can list
#define DHCP6_ORO_CODES 7u      ///< the codes that dhcp6_put_oro can list
#define DHCP6_AFTR_NAME_OVER 3u ///< an AFTR-Name option has more octets than this (RFC 6334 sec 3)

// Whether the client is under the RFC 7844 profile.
//
// RFC 7844 sec 4.2: "Clients interested in protecting their privacy SHOULD NOT send Confirm messages and instead SHOULD
// directly try to acquire addresses on the new link."
static embed_bool dhcp6_anonymous(const Dhcp6Ctx *ctx)
{
    return (embed_bool)(IDEMIP_ENABLE_DHCP_ANONYMITY && ctx->cfg->anonymous);
}

// Whether the messages have the Client Identifier. RFC 7844 sec 4.3.1: with stateless DHCPv6, a client that protects
// its privacy "SHOULD NOT include client identifiers in their Information-request messages". A stateless client sends
// no other message.
//
// RFC 9915 sec 18.2.6: "The client SHOULD include a Client Identifier option (see Section 21.2) to identify itself to
// the server"
static embed_bool dhcp6_names_client(const Dhcp6Ctx *ctx)
{
    return (embed_bool)(!dhcp6_anonymous(ctx) || !ctx->cfg->stateless);
}

// One more code for a list, where @p wanted has it in. Every code of this client fits one octet.
static void dhcp6_add(embed_u8 *codes, embed_u8 *count, embed_u8 code, embed_bool wanted)
{
    if (wanted)
    {
        codes[*count] = code;
        *count += 1u;
    }
}

// RFC 7844 sec 4.1 has the client "randomize the ordering of options before sending any DHCPv6 message", and sec 4.6
// has it "randomly shuffle the ordering of option codes in the ORO".
//
// RFC 7844 sec 4.6: "The client intending to protect its privacy SHOULD only request a minimal subset of options and
// SHOULD randomly shuffle the ordering of option codes in the ORO."
static void dhcp6_shuffle(Dhcp6Ctx *ctx, embed_u8 *codes, embed_u8 count)
{
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    if (ctx->cfg->anonymous)
    {
        EMBED_CALL(shuffle.run, IdemIpShuffleArgs, .list = codes, .word = &ctx->order, .count = count);
    }
#else
    (void)ctx;
    (void)codes;
    (void)count;
#endif
}

// sec 21.9, hundredths of a second since the first message of this exchange went out.
//
// RFC 9915 sec 15: "The client MUST update an "elapsed-time" value within an Elapsed Time option (see Section 21.9) in
// the retransmitted message."
static embed_word dhcp6_put_elapsed(const Dhcp6Ctx *ctx, embed_u8 *out, embed_word cap, embed_word at)
{
    const embed_word past =
        dhcp6_put(out, cap, at, IDEMIP_DHCP6_OPT_ELAPSED_TIME, EMBED_NULL, IDEMIP_DHCP6_ELAPSED_LEN);
    if (past == 0u)
    {
        return 0u;
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + past - IDEMIP_DHCP6_ELAPSED_LEN,
               .val = dhcp6_elapsed_cs(
                   EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                   EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->started_ms)),
               .width = MMGR_ENDIAN_16);
    return past;
}

// sec 21.7. sec 21.24 makes the SOL_MAX_RT code a MUST in a Solicit's ORO and sec 18.2.2 and
// sec 18.2.4 ask for it too; sec 21.25 makes INF_MAX_RT and sec 21.23 the Information Refresh Time
// a MUST in an Information-request's, and sec 21.23 forbids that code anywhere else. RFC 3646
// sec 3 and sec 4 and RFC 5908 sec 4 are the ones this client reads back out of a Reply. RFC 5908
// sec 5 lets the NTP code go in the Option Request option of each of these five messages. RFC 7844
// sec 4.6 has an anonymous client "only request a minimal subset of options".
//
// RFC 9915 sec 18.2.1: "The client MUST include an Option Request option (ORO) (see Section 21.7) to request the
// SOL_MAX_RT option (see Section 21.24) and any other options the client is interested in receiving."
// RFC 9915 sec 18.2.2: "The client MUST include an Option Request option (see Section 21.7) to request the SOL_MAX_RT
// option (see Section 21.24) and any other options the client is interested in receiving."
// RFC 9915 sec 18.2.6: "The client MUST include an Option Request option (see Section 21.7) to request the INF_MAX_RT
// option (see Section 21.25), the Information Refresh Time option (see Section 21.23), and any other options the client
// is interested in receiving."
// RFC 9915 sec 21.7: "The Option Request option MUST NOT include the following option codes:"
// RFC 9915 sec 21.7: "Option codes encapsulated in a container option SHOULD NOT appear in an Option Request option"
// RFC 9915 sec 21.23: "A DHCP client MUST request this option in the Option Request option (see Section 21.7) when
// sending Information-request messages."
// RFC 9915 sec 21.23: "A client MUST NOT request this option in the Option Request option in any other messages."
// RFC 9915 sec 21.24: "A DHCP client MUST include the SOL_MAX_RT option code in any Option Request option (see Section
// 21.7) it sends in a Solicit message."
// RFC 9915 sec 21.25: "A DHCP client MUST include the INF_MAX_RT option code in any Option Request option (see Section
// 21.7) it sends in an Information-request message."
// RFC 9915 sec 21.7: "Other top-level option codes MUST appear in the Option Request option or they will not be sent by
// the server."
// RFC 8504 sec 8.1: "If an IPv6 node implements DHCP, it MUST implement the DNS options [RFC3646] as most deployments
// will expect that these options are available."
// RFC 7844 sec 4.6: "The client intending to protect its privacy SHOULD only request a minimal subset of options and
// SHOULD randomly shuffle the ordering of option codes in the ORO."
// RFC 6603 sec 5.1: "the requesting router SHOULD include the OPTION_PD_EXCLUDE option code in the OPTION_ORO option in
// Solicit messages." RFC 6603 sec 6.1: "The requesting router SHOULD include the OPTION_PD_EXCLUDE option code in the
// OPTION_ORO option for DHCPv6 messages"
// RFC 6334 sec 5: "A client that supports the B4 functionality of DS-Lite (defined in [RFC6333]) and conforms to this
// specification MUST include OPTION_AFTR_NAME on its OPTION_ORO."
// RFC 6334 sec 3: "The AFTR-Name option SHOULD NOT appear in any DHCPv6 messages other than the following: Solicit,
// Advertise, Request, Renew, Rebind, Information-Request, and Reply."
static embed_word dhcp6_put_oro(Dhcp6Ctx *ctx, embed_u8 type, embed_u8 *out, embed_word cap, embed_word at)
{
    const embed_bool info = (embed_bool)(type == (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST);
    const embed_bool full = (embed_bool)!dhcp6_anonymous(ctx);
    embed_u8 codes[DHCP6_ORO_CODES];
    embed_u8 count = 0u;
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_INF_MAX_RT, info);
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_INFO_REFRESH, info);
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_SOL_MAX_RT, (embed_bool)!info);
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_DNS_SERVERS, EMBED_TRUE);
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_DOMAIN_LIST, full);
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_NTP_SERVER, full);
    // RFC 6603 sec 4.1 has the client name the option in a Solicit, a Request, a Renew and a Rebind, and in no
    // Information-request, so a list has five codes. The array has a place for the sixth, so its bound does
    // not need that rule.
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_AFTR_NAME, ctx->cfg->dslite);
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_PD_EXCLUDE,
              (embed_bool)(IDEMIP_ENABLE_DHCP6_PD_EXCLUDE && !info && dhcp6_wants(ctx, DHCP6_IA_PD)));
    dhcp6_shuffle(ctx, codes, count);
    // Explicit cast narrows the length, which is ten octets at most.
    const embed_word past = dhcp6_put(out, cap, at, IDEMIP_DHCP6_OPT_ORO, EMBED_NULL, (embed_u16)(count << 1u));
    for (embed_u8 i = 0u; past != 0u && i < count; i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + at + IDEMIP_DHCP6_OPT_OFF_DATA + ((embed_word)i << 1u),
                   .val = codes[i], .width = MMGR_ENDIAN_16);
    }
    return past;
}

// One option of a message of type @p type, by its code. Returns the place of the next one, or 0 where the buffer ends.
static embed_word dhcp6_put_code(embed_u8 *work, embed_u8 type, embed_u8 *out, embed_word cap, embed_word at,
                                 embed_u8 code)
{
    Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    switch (code)
    {
    case IDEMIP_DHCP6_OPT_SERVERID:
        return dhcp6_put(out, cap, at, code, DHCP6_SERVER_DUID(work), ctx->server_duid_len);
    case IDEMIP_DHCP6_OPT_CLIENTID:
        return dhcp6_put(out, cap, at, code, ctx->cfg->duid, ctx->cfg->duid_len);
    case IDEMIP_DHCP6_OPT_ELAPSED_TIME:
        return dhcp6_put_elapsed(ctx, out, cap, at);
    case IDEMIP_DHCP6_OPT_IA_NA:
        return dhcp6_put_ia(ctx, type, out, cap, at, DHCP6_IA_NA);
    case IDEMIP_DHCP6_OPT_IA_PD:
        return dhcp6_put_ia(ctx, type, out, cap, at, DHCP6_IA_PD);
    case IDEMIP_DHCP6_OPT_ORO:
        return dhcp6_put_oro(ctx, type, out, cap, at);
    // IDEMIP_DHCP6_OPT_RAPID_COMMIT and IDEMIP_DHCP6_OPT_RECONF_ACCEPT, the two codes left that dhcp6_write lists. sec
    // 21.14 and sec 21.20 have an option-len of 0.
    default:
        return dhcp6_put(out, cap, at, code, EMBED_NULL, 0u);
    }
}

// sec 8, Figure 2, then the sec 21 options each sec 18.2 exchange names. Returns the octets written,
// or 0 when the caller's buffer cannot carry them.
//
// RFC 9915 sec 18.2.1: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.1: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.1: "The client MUST NOT include any other options in the Solicit message, except as specifically
// allowed in the definition of individual options."
// RFC 9915 sec 18.2.2: "The client MUST include the identifier of the destination server in a Server Identifier option"
// RFC 9915 sec 18.2.2: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.2: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.3: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.3: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.4: "The client MUST include a Server Identifier option (see Section 21.3)"
// RFC 9915 sec 18.2.4: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.4: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.6: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.7: "The client MUST include a Server Identifier option (see Section 21.3)"
// RFC 9915 sec 18.2.7: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.7: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 18.2.8: "The client MUST include a Server Identifier option (see Section 21.3)"
// RFC 9915 sec 18.2.8: "The client MUST include a Client Identifier option (see Section 21.2) to identify itself to the
// server."
// RFC 9915 sec 18.2.8: "The client MUST include an Elapsed Time option (see Section 21.9) to indicate how long the
// client has been trying to complete the current DHCP message exchange."
// RFC 9915 sec 21.5: "The client SHOULD NOT send this option."
// RFC 9915 sec 21.7: "A client MUST include an Option Request option in a Solicit, Request, Renew, Rebind, or
// Information-request message to inform the server about options the client wants the server to send to the client."
// RFC 9915 sec 21.9: "A client MUST include an Elapsed Time option in messages to indicate how long the client has been
// trying to complete a DHCP message exchange."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST support DHCPv6 [RFC3315] client behavior."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST be able to support the following DHCPv6 options: Identity Association for
// Non-temporary Address (IA_NA), Reconfigure Accept [RFC3315], and DNS_SERVERS [RFC3646]."
// RFC 9915 sec 18.2.6: "When responding to a Reconfigure, the client MUST include a Server Identifier option (see
// Section 21.3) with the identifier from the Reconfigure message to which the client is responding."
// RFC 7844 sec 4.1: "SHOULD limit the subset of options sent in messages to the subset listed in the following
// sections."
// RFC 7844 sec 4.4: "DHCPv6 clients SHOULD use the Server Identifier option (code 2) as specified in [RFC3315]."
// RFC 7844 sec 4.5: "SHOULD request addresses using the IA for the Non-temporary Addresses option (IA_NA, code 3)
// [RFC3315]."
static embed_word dhcp6_write(embed_u8 *work, embed_u8 type, embed_u8 *out, embed_word cap)
{
    Dhcp6Ctx *const ctx = DHCP6_CTX(work);

    // sec 8: msg-type is one octet and transaction-id is the three that follow it.
    out[IDEMIP_DHCP6_MSG_OFF_TYPE] = type;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_DHCP6_MSG_OFF_XID, .val = ctx->xid,
               .width = MMGR_ENDIAN_24);

    embed_u8 codes[DHCP6_SENT_OPTIONS];
    embed_u8 count = 0u;
    // sec 21.3. sec 18.2.2, sec 18.2.4, sec 18.2.7 and sec 18.2.8 each make the Server Identifier a
    // MUST; sec 16.2, sec 16.5, sec 16.7 and sec 16.12 have a server discard the message when the
    // other exchanges carry one.
    embed_bool wants_server = (type == (embed_u8)IDEMIP_DHCP6_REQUEST) || (type == (embed_u8)IDEMIP_DHCP6_RENEW) ||
                              (type == (embed_u8)IDEMIP_DHCP6_RELEASE) || (type == (embed_u8)IDEMIP_DHCP6_DECLINE);
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    wants_server = wants_server || (ctx->answers && type == (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST);
#endif
    // sec 18.2.2 and sec 18.2.4 reach REQUESTING and RENEWING only through an Advertise or a Reply
    // whose Server Identifier was recorded, and sec 18.2.7 and sec 18.2.8 refuse a Release or a
    // Decline without one, so this holds a case the state machine does not produce, and it is not measured.
    if (wants_server && ctx->server_duid_len == 0u) // GCOVR_EXCL_BR_LINE
    {
        return 0u; // GCOVR_EXCL_LINE
    }
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_SERVERID, wants_server);
    // sec 21.2, the client's own DUID. A MUST in every exchange sec 18.2 names but the
    // Information-request of sec 18.2.6, where it is a SHOULD, and it goes out there too.
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_CLIENTID, dhcp6_names_client(ctx));
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_ELAPSED_TIME, EMBED_TRUE);
    // sec 21.4 and sec 21.21, each association that this message carries.
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_IA_NA, dhcp6_carries(ctx, type, DHCP6_IA_NA));
#if IDEMIP_ENABLE_DHCP6_PD
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_IA_PD, dhcp6_carries(ctx, type, DHCP6_IA_PD));
#endif
    const embed_bool asks =
        (embed_bool)((type == (embed_u8)IDEMIP_DHCP6_SOLICIT) || (type == (embed_u8)IDEMIP_DHCP6_REQUEST) ||
                     (type == (embed_u8)IDEMIP_DHCP6_RENEW) || (type == (embed_u8)IDEMIP_DHCP6_REBIND) ||
                     (type == (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST));
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_ORO, asks);
    // sec 21.20: the same messages say if the client accepts a Reconfigure, and with no option it does not.
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_RECONF_ACCEPT, (embed_bool)(asks && ctx->cfg->reconfigure));
    // sec 21.14. sec 18.2.1 puts it in a Solicit when the client wants the two-message exchange.
    dhcp6_add(codes, &count, IDEMIP_DHCP6_OPT_RAPID_COMMIT,
              (embed_bool)(type == (embed_u8)IDEMIP_DHCP6_SOLICIT && ctx->cfg->rapid_commit));
    dhcp6_shuffle(ctx, codes, count);

    // A put past the end of the buffer gives 0, and each put after it gives 0 as well.
    embed_word at = IDEMIP_DHCP6_MSG_OFF_OPTIONS;
    for (embed_u8 i = 0u; i < count; i++)
    {
        at = dhcp6_put_code(work, type, out, cap, at, codes[i]);
    }
    return at;
}

// --- the state machine ---------------------------------------------------

// The context's view of the exchange and the lease, out to the operand block the caller reads.
#if IDEMIP_ENABLE_DHCP6_PD
static void dhcp6_publish_prefix(Dhcp6Prefix *to, const Dhcp6Lease *lease)
{
    EMBED_CALL(proxim.read, ProximusCfg, .dst = to->prefix, .at = lease->addr, .size = IDEMIP_IP6_ADDR_LEN);
    to->preferred_s = lease->preferred_s;
    to->valid_s = lease->valid_s;
    to->len = lease->len;
#if IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    to->excluded_len = lease->excluded_len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = to->excluded, .at = lease->excluded, .size = IDEMIP_IP6_ADDR_LEN);
#endif
}
#endif

static void dhcp6_publish(embed_u8 *work)
{
    Dhcp6Io *io = DHCP6_IO(work);
    const Dhcp6Ctx *ctx = DHCP6_CTX(work);
    io->state = ctx->state;
    io->xid = ctx->xid;
    io->iaid = ctx->cfg->iaid;
    io->status_code = ctx->status_code;
    io->preferred_s = ctx->lease[0].preferred_s;
    io->valid_s = ctx->lease[0].valid_s;
    io->t1_s = dhcp6_time_s(ctx, EMBED_FALSE);
    io->t2_s = dhcp6_time_s(ctx, EMBED_TRUE);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = io->addr, .at = ctx->lease[0].addr, .size = IDEMIP_IP6_ADDR_LEN);
#if IDEMIP_ENABLE_DHCP6_PD
    embed_u8 count = 0u;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = io->prefixes, .val = 0, .bytes = EMBED_SIZEOF(io->prefixes));
    for (embed_u8 slot = dhcp6_slot_first(DHCP6_IA_PD); slot < dhcp6_slot_end(DHCP6_IA_PD); slot++)
    {
        const Dhcp6Lease *const lease = &ctx->lease[slot];
        if (lease->valid_s != 0u)
        {
            dhcp6_publish_prefix(&io->prefixes[count], lease);
            count++;
        }
    }
    io->prefix_count = count;
    for (embed_u8 slot = dhcp6_slot_first(DHCP6_IA_PD); slot < dhcp6_slot_end(DHCP6_IA_PD); slot++)
    {
        const Dhcp6Lease *const lease = &ctx->lease[slot];
        // Not measured on the count: a lease that ended has no valid lifetime, so each slot goes in one time. The test
        // is written because the count is an index.
        if (lease->ended && count < IDEMIP_DHCP6_PD_MAX) // GCOVR_EXCL_BR_LINE
        {
            dhcp6_publish_prefix(&io->prefixes[count], lease);
            count++;
        }
    }
    // Explicit cast narrows the difference of two counts of one octet.
    io->ended_count = (embed_u8)(count - io->prefix_count);
#endif
}

// The server that the key is of is no longer the server of the client.
static void dhcp6_drop_key(Dhcp6Ctx *ctx)
{
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    ctx->key_held = EMBED_FALSE;
    mmgr_buf_zero(ctx->key, EMBED_SIZEOF(ctx->key));
#else
    (void)ctx;
#endif
}

// Whether the Server Identifier of a message is the one that the client recorded.
static embed_bool dhcp6_is_server(const embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
    embed_u16 dlen = 0u;
    const embed_u8 *const duid = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_SERVERID, &dlen);
    return (embed_bool)(duid != EMBED_NULL && dlen == DHCP6_CTX(work)->server_duid_len &&
                        idemip_bytes_eq(duid, DHCP6_SERVER_DUID(work), dlen));
}

// The leases and the server they came from, dropped.
static void dhcp6_forget_lease(embed_u8 *work)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    dhcp6_drop_leases(ctx);
    dhcp6_drop_key(ctx);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = DHCP6_SERVER_DUID(work), .val = 0, .bytes = IDEMIP_DHCP6_DUID_MAX);
    ctx->server_duid_len = 0u;
    ctx->pref = 0u;
    ctx->offers = 0u;
    ctx->have_adv = EMBED_FALSE;
}

// A fresh exchange. rt_ms of 0 and phase NEW are what the arming tick reads as "no transaction-id and
// no first message yet", so sec 16.1's new random transaction-id is drawn there.
static void dhcp6_begin(Dhcp6Ctx *ctx, embed_u8 state)
{
    ctx->state = (IdemIpDhcp6State)state;
    ctx->phase = DHCP6_PHASE_NEW;
    ctx->owed = 0u;
    ctx->retries = 0u;
    ctx->rt_ms = 0u;
    // The Advertise messages of this exchange are the ones that must agree (sec 18.2.9).
    for (embed_u8 i = 0u; i < DHCP6_MAX_RT_COUNT; i++)
    {
        ctx->max_rt[i].seen_s = 0u;
        ctx->max_rt[i].split = EMBED_FALSE;
    }
    ctx->moved = EMBED_FALSE;
    ctx->hold = EMBED_FALSE;
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    ctx->answers = EMBED_FALSE;
#endif
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
               .count = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms));
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->started_ms,
               .count = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms));
    ctx->status_code = 0u;
}

// The defaults of sec 7.6 Table 1, which sec 21.24 and sec 21.25 let a server override.
static void dhcp6_default_max_rt(Dhcp6Ctx *ctx)
{
    for (embed_u8 i = 0u; i < DHCP6_MAX_RT_COUNT; i++)
    {
        ctx->max_rt[i] = (Dhcp6MaxRt){.mrt_ms = g_dhcp6_max_rt[i].mrt_ms};
    }
}

// sec 21.24 and sec 21.25: an override is taken only when "60 <= value <= 86400", and is otherwise
// ignored.
//
// RFC 9915 sec 21.24: "the client MUST set its internal SOL_MAX_RT parameter to the value contained in the SOL_MAX_RT
// option."
// RFC 9915 sec 21.25: "the client MUST set its internal INF_MAX_RT parameter to the value contained in the INF_MAX_RT
// option."
// RFC 9915 sec 18.2.9: "MUST process an included SOL_MAX_RT option"
// RFC 9915 sec 18.2.9: "MUST process an included INF_MAX_RT option"
// RFC 7084 sec 4.2: "The CE router MUST support the SOL_MAX_RT option"
static void dhcp6_take_max_rt(Dhcp6Ctx *ctx, embed_u8 which, embed_bool offers, const embed_u8 *opts, embed_word olen)
{
    embed_u16 dlen = 0u;
    Dhcp6MaxRt *const limit = &ctx->max_rt[which];
    const embed_u8 *d = dhcp6_find(opts, olen, g_dhcp6_max_rt[which].code, &dlen);
    if (d == EMBED_NULL || dlen != IDEMIP_DHCP6_MAX_RT_LEN)
    {
        return;
    }
    // Explicit cast narrows the read to its width.
    embed_u32 s = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = d, .width = MMGR_ENDIAN_32);
    if (s < IDEMIP_DHCP6_MAX_RT_MIN_S || s > IDEMIP_DHCP6_MAX_RT_MAX_S)
    {
        return;
    }
    // sec 18.2.9: "A client SHOULD only update its SOL_MAX_RT and INF_MAX_RT values if all received
    // Advertise messages that contained the corresponding option specified the same value; otherwise,
    // it should use the default value." The first value this exchange carried is remembered, and a
    // later one that differs puts the default back for the rest of it.
    // A Reply is the one message of its server, so its value is the one to run with.
    if (!offers)
    {
        limit->mrt_ms = s * 1000u;
        return;
    }
    if (limit->split)
    {
        return;
    }
    if (limit->seen_s != 0u && limit->seen_s != s)
    {
        limit->split = EMBED_TRUE;
        limit->mrt_ms = g_dhcp6_max_rt[which].mrt_ms;
        return;
    }
    limit->seen_s = s;
    limit->mrt_ms = s * 1000u;
}

// sec 21.3, the server's DUID out of the message and into its own region. sec 11.1 bounds it at
// "at least 1 octet and at most 128 octets" behind a 2-octet type code.
//
// RFC 9915 sec 11: "Clients and servers MUST NOT restrict DUIDs to the types defined in this document"
static embed_bool dhcp6_take_server_duid(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    embed_u16 dlen = 0u;
    const embed_u8 *d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_SERVERID, &dlen);
    // Not measured on the first: sec 16.10 has clients "discard any received Reply message" where "the
    // message does not include a Server Identifier option", and sec 16.3 says the same of an
    // Advertise, both of which idemip_dhcp6_input takes before any of this runs - so the option is
    // there by the time it is read for its DUID. It is written because this reads the option itself
    // rather than the finding that it exists.
    if (d == EMBED_NULL || dlen < 3u || dlen > IDEMIP_DHCP6_DUID_MAX) // GCOVR_EXCL_BR_LINE
    {
        return EMBED_FALSE;
    }
    if (!dhcp6_is_server(work, opts, olen))
    {
        dhcp6_drop_key(ctx); // the key is one of the server before this one
    }
    EMBED_CALL(proxim.read, ProximusCfg, .dst = DHCP6_SERVER_DUID(work), .at = d, .size = dlen);
    ctx->server_duid_len = dlen;
    return EMBED_TRUE;
}

// sec 16.3 and sec 16.10: a client discards a message whose Client Identifier does not carry its own
// DUID. sec 11.1 has DUIDs compared for equality and nothing else. sec 16.10: "If the client did not include a
// Client Identifier option in the original message, the Reply message MUST NOT include a Client Identifier option."
//
// RFC 9915 sec 16.3: "Clients MUST discard any received Advertise message that meets any of the following conditions",
// and two of the four are here.
// RFC 9915 sec 11: "Clients and servers MUST treat DUIDs as opaque values and MUST only compare DUIDs for equality."
// RFC 9915 sec 11: "Clients and servers SHOULD NOT in any other way interpret DUIDs."
// RFC 9915 sec 16.10: "the Reply message MUST include a Client Identifier option, and the contents of the Client
// Identifier option MUST match the DUID of the client."
static embed_bool dhcp6_client_id_matches(const Dhcp6Ctx *ctx, const embed_u8 *opts, embed_word olen)
{
    embed_u16 dlen = 0u;
    const embed_u8 *d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_CLIENTID, &dlen);
    if (!dhcp6_names_client(ctx))
    {
        return (embed_bool)(d == EMBED_NULL);
    }
    if (d == EMBED_NULL || dlen != ctx->cfg->duid_len)
    {
        return EMBED_FALSE;
    }
    return (idemip_bytes_eq(d, ctx->cfg->duid, dlen)) ? EMBED_TRUE : EMBED_FALSE;
}

// sec 21.13: "If the Status Code option does not appear in a message in which the option could appear,
// the status of the message is assumed to be Success."
static embed_u16 dhcp6_status_of(const embed_u8 *opts, embed_word olen)
{
    embed_u16 dlen = 0u;
    const embed_u8 *d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_STATUS_CODE, &dlen);
    if (d == EMBED_NULL || dlen < IDEMIP_DHCP6_STATUS_LEN)
    {
        return (embed_u16)IDEMIP_DHCP6_STATUS_SUCCESS;
    }
    // Explicit cast narrows the read to its width.
    return (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = d, .width = MMGR_ENDIAN_16);
}

// RFC 3646 sec 3: the DNS Recursive Name Server option carries one 16-octet address per server and its
// "option-len ... must be a multiple of 16". The addresses stay in the caller's message octets.
static void dhcp6_take_dns(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Io *io = DHCP6_IO(work);
    embed_u16 dlen = 0u;
    const embed_u8 *d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_DNS_SERVERS, &dlen);
    if (d == EMBED_NULL || dlen == 0u || (dlen & (IDEMIP_IP6_ADDR_LEN - 1u)) != 0u)
    {
        return;
    }
    embed_u16 n = (embed_u16)(dlen >> 4u);
    io->dns = d;
    // Not measured: 256 addresses is 4096 octets of one option, and sec 21.1 gives an option a
    // 16-bit length inside a datagram this client takes at IDEMIP_DHCP6_MSG_MAX. The clamp is written
    // because the count is reported in one octet and a wrapped count would name the wrong servers.
    io->dns_count = (n > 0xFFu) ? 0xFFu : (embed_u8)n; // GCOVR_EXCL_BR_LINE
}

// One domain name in the form of RFC 1035 sec 3.1, with a label at least and the root at its end. RFC 9915 sec 10: "The
// message compression scheme in Section 4.1.4 of [RFC1035] MUST NOT be used." A pointer has the two high bits, so it is
// more than the 63 octets of the longest label.
//
// RFC 5908 sec 4.3: "This field MUST be encoded as described in [RFC3315], Section 8."
static embed_bool dhcp6_name_ok(const embed_u8 *name, embed_u16 len)
{
    if (len > IDEMIP_DHCP6_NTP_FQDN_MAX)
    {
        return EMBED_FALSE;
    }
    embed_word at = 0u;
    while (at < len && name[at] != 0u && name[at] <= IDEMIP_DHCP6_LABEL_MAX)
    {
        // Explicit cast narrows an offset: the name has IDEMIP_DHCP6_NTP_FQDN_MAX octets at most.
        at = (embed_word)(at + (1u + (embed_word)name[at]));
    }
    // The root is the last octet of the option. For a label with an octet too many, or past the end, it is not.
    return (embed_bool)(at != 0u && at + 1u == len && name[at] == 0u);
}

// The search list of RFC 3646 sec 4, where each name of it is whole. A list with a fault gives none of its names.
//
// RFC 7084 sec 4.2: "The IPv6 CE router SHOULD be able to support the DNS Search List (DNSSL) option as specified in
// [RFC3646]."
//
// RFC 3646 sec 4: "The list of domain names in the 'searchlist' MUST be encoded as specified in section "Representation
// and use of domain names" of RFC 3315."
static void dhcp6_take_search(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Io *const io = DHCP6_IO(work);
    embed_u16 dlen = 0u;
    const embed_u8 *const d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_DOMAIN_LIST, &dlen);
    embed_bool ok = (embed_bool)(d != EMBED_NULL && dlen != 0u);
    for (embed_word at = 0u; ok && at < dlen;)
    {
        const embed_word len = idemip_dnssl_name_len(d + at, dlen - at);
        ok = (embed_bool)(len != 0u);
        at += len;
    }
    io->search = ok ? d : EMBED_NULL;
    io->search_len = ok ? dlen : 0u;
}

// The first name of the first AFTR-Name option. The walk of the options holds option-len inside the message, and a name
// of the root alone has no label.
//
// RFC 6334 sec 3: "the option-len is greater than 3"
// RFC 6334 sec 5: "If the client receives the AFTR-Name option, it MUST verify the option contents as described in
// Section 3."
// RFC 6334 sec 5: "If the B4 system receives more than one AFTR-Name option, it MUST use only the first instance of
// that option." RFC 6334 sec 5: "If the AFTR-Name option contains more than one FQDN, as distinguished by the presence
// of multiple root labels, the B4 system MUST use only the first FQDN listed in the configuration."
static void dhcp6_take_aftr(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
#if IDEMIP_RUNS_DSLITE
    Dhcp6Io *const io = DHCP6_IO(work);
    embed_u16 dlen = 0u;
    const embed_u8 *const d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_AFTR_NAME, &dlen);
    if (d == EMBED_NULL || dlen <= DHCP6_AFTR_NAME_OVER || !DHCP6_CTX(work)->cfg->dslite)
    {
        return;
    }
    const embed_word len = idemip_dnssl_name_len(d, dlen);
    io->aftr = (len > 1u) ? d : EMBED_NULL;
    // Explicit cast narrows the length of a name, which RFC 1035 sec 3.1 has at 255 octets at most.
    io->aftr_len = (len > 1u) ? (embed_u8)len : 0u;
#else
    (void)work;
    (void)opts;
    (void)olen;
#endif
}

// RFC 5908 sec 4: an instance "MUST include one, and only one, time source suboption". A suboption has
// the sec 21.1 layout, so the option walk reads it. Sec 4.1 gives a unicast address, sec 4.2 a
// multicast group address and sec 4.3 a name. An instance that does not hold exactly one valid source
// gives none.
static embed_bool dhcp6_ntp_source(const embed_u8 *d, embed_u16 dlen, Dhcp6NtpSource *src)
{
    if (!dhcp6_opts_ok(d, dlen))
    {
        return EMBED_FALSE;
    }
    embed_u8 found = 0u;
    embed_word at = 0u;
    while (at + IDEMIP_DHCP6_OPT_HDR_LEN <= dlen)
    {
        // Explicit cast narrows the read to its width.
        const embed_u16 code = (embed_u16)EMBED_CALL(
            magna_extremitas.rd, EndianCfg, .src = d + at + IDEMIP_DHCP6_OPT_OFF_CODE, .width = MMGR_ENDIAN_16);
        // Explicit cast narrows the read to its width.
        const embed_u16 len = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                    .src = d + at + IDEMIP_DHCP6_OPT_OFF_LEN, .width = MMGR_ENDIAN_16);
        if ((code == IDEMIP_DHCP6_NTP_SRV_ADDR) || (code == IDEMIP_DHCP6_NTP_MC_ADDR) ||
            (code == IDEMIP_DHCP6_NTP_SRV_FQDN))
        {
            found = (found == 0u) ? 1u : 2u;
            src->at = d + at + IDEMIP_DHCP6_OPT_OFF_DATA;
            src->len = len;
            // Explicit cast narrows the code: the test above holds it at 3 or less.
            src->kind = (embed_u8)code;
        }
        // Explicit cast narrows an offset that the walk above holds in the option.
        at = (embed_word)(at + (IDEMIP_DHCP6_OPT_HDR_LEN + (embed_word)len));
    }
    if (found != 1u)
    {
        return EMBED_FALSE;
    }
    if (src->kind == IDEMIP_DHCP6_NTP_SRV_FQDN)
    {
        return dhcp6_name_ok(src->at, src->len);
    }
    // RFC 4291 sec 2.7: a multicast address starts with the octet FF, and no unicast address does.
    const embed_bool multicast = (src->at[0] == 0xFFu) ? EMBED_TRUE : EMBED_FALSE;
    const embed_bool wants_multicast = (src->kind == IDEMIP_DHCP6_NTP_MC_ADDR) ? EMBED_TRUE : EMBED_FALSE;
    return ((src->len == IDEMIP_IP6_ADDR_LEN) && (multicast == wants_multicast)) ? EMBED_TRUE : EMBED_FALSE;
}

// RFC 5908 sec 5: "The OPTION_NTP_SERVER option can appear multiple times in a DHCPv6 message." Each
// valid instance gives one source, up to IDEMIP_DHCP6_NTP_MAX. The sources stay in the caller's
// message octets.
static void dhcp6_take_ntp(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Io *io = DHCP6_IO(work);
    embed_u16 dlen = 0u;
    const embed_u8 *d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_NTP_SERVER, &dlen);
    while ((d != EMBED_NULL) && (io->ntp_count < IDEMIP_DHCP6_NTP_MAX))
    {
        Dhcp6NtpSource src;
        mmgr_buf_zero(&src, EMBED_SIZEOF(src));
        if (dhcp6_ntp_source(d, dlen, &src))
        {
            io->ntp[io->ntp_count] = src;
            io->ntp_count++;
        }
        // Explicit cast widens the offset: dhcp6_find returns a pointer inside opts, so it is not
        // negative.
        const embed_word at = (embed_word)(d - opts) + (embed_word)dlen;
        d = dhcp6_find(opts + at, olen - at, IDEMIP_DHCP6_OPT_NTP_SERVER, &dlen);
    }
}

// The configuration a Reply carries beside its lease: RFC 3646 sec 3 the name servers and RFC 5908
// the time sources. The client asks for both in its Option Request option.
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE

// The Authentication option where it is one of the RKAP with a value of @p type, and null for another one (sec 20.4.1).
static const embed_u8 *dhcp6_auth(const embed_u8 *opts, embed_word olen, embed_u8 type)
{
    embed_u16 alen = 0u;
    const embed_u8 *const auth = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_AUTH, &alen);
    return (auth != EMBED_NULL && alen == IDEMIP_DHCP6_AUTH_LEN &&
            auth[IDEMIP_DHCP6_AUTH_OFF_PROTOCOL] == IDEMIP_DHCP6_AUTH_RKAP &&
            auth[IDEMIP_DHCP6_AUTH_OFF_ALGORITHM] == IDEMIP_DHCP6_AUTH_HMAC_MD5 &&
            auth[IDEMIP_DHCP6_AUTH_OFF_RDM] == IDEMIP_DHCP6_AUTH_RDM_COUNTER &&
            auth[IDEMIP_DHCP6_AUTH_OFF_TYPE] == type)
               ? auth
               : EMBED_NULL;
}

// RFC 9915 sec 20.3: "A client that receives a message with the RDM field set to 0x00 MUST compare its replay detection
// field with the previous value sent by that same server (based on the Server Identifier option; see Section 21.3) and
// only accept the message if the received value is greater and record this as the new value."
static embed_bool dhcp6_replay_ok(const Dhcp6Ctx *ctx, const embed_u8 *auth)
{
    return (embed_bool)(EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = auth + IDEMIP_DHCP6_AUTH_OFF_REPLAY,
                                   .width = MMGR_ENDIAN_64) >
                        EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->replay));
}

static void dhcp6_replay_set(Dhcp6Ctx *ctx, const embed_u8 *auth)
{
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->replay,
               .count = EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = auth + IDEMIP_DHCP6_AUTH_OFF_REPLAY,
                                   .width = MMGR_ENDIAN_64));
}

// The key of a Reply, sec 20.4.3. sec 21.20: "a server uses this option to tell the client whether or not to accept
// Reconfigure messages", so a key with no Reconfigure Accept option is no key. A stateless client has no server before.
//
// RFC 9915 sec 20.3: "If this is the first time a client processes an Authentication option sent by a server, the
// client MUST record the replay detection value and skip the replay detection check."
static void dhcp6_take_key(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    const embed_u8 *const auth = dhcp6_auth(opts, olen, IDEMIP_DHCP6_AUTH_TYPE_KEY);
    embed_u16 none = 0u;
    if (!ctx->cfg->reconfigure || auth == EMBED_NULL ||
        dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_RECONF_ACCEPT, &none) == EMBED_NULL)
    {
        return;
    }
    const embed_bool known =
        ctx->cfg->stateless ? dhcp6_take_server_duid(work, opts, olen) : dhcp6_is_server(work, opts, olen);
    if (!known || (ctx->key_held && !dhcp6_replay_ok(ctx, auth)))
    {
        return;
    }
    ctx->key_held = EMBED_TRUE;
    dhcp6_replay_set(ctx, auth);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = ctx->key, .at = auth + IDEMIP_DHCP6_AUTH_OFF_VALUE,
               .size = EMBED_SIZEOF(ctx->key));
}

// Whether the digest is the one of the message. sec 20.4.3: "the client computes an HMAC-MD5 over the Reconfigure
// message, with zeroes substituted for the HMAC-MD5 field, using the reconfigure key received from the server." The
// message is the caller's, so the zeros come from here. The compare reads each octet, so its time does not show where
// the first difference is.
static embed_bool dhcp6_digest_ok(Dhcp6Ctx *ctx, const embed_u8 *auth, const embed_u8 *msg, embed_word len)
{
    static const embed_u8 zeros[IDEMIP_DHCP6_AUTH_VALUE_LEN] = {0u};
    embed_u8 *const hash = (embed_u8 *)(void *)ctx->hash;
    const embed_u8 *const digest = auth + IDEMIP_DHCP6_AUTH_OFF_VALUE;
    const embed_u8 *const behind = digest + IDEMIP_DHCP6_AUTH_VALUE_LEN;
    md5.hmac_begin(hash, ctx->key, EMBED_SIZEOF(ctx->key));
    // Explicit casts widen each distance: the option is in the message, so none is negative.
    md5.take(hash, msg, (embed_word)(digest - msg));
    md5.take(hash, zeros, EMBED_SIZEOF(zeros));
    md5.take(hash, behind, len - (embed_word)(behind - msg));
    const embed_u8 *const want = md5.hmac_finish(hash);
    embed_u32 differ = 0u;
    for (embed_word at = 0u; at < IDEMIP_DHCP6_AUTH_VALUE_LEN; at++)
    {
        differ |= (embed_u32)want[at] ^ (embed_u32)digest[at];
    }
    return (embed_bool)(differ == 0u);
}

// The state that sends the message that a Reconfigure asks for, and IDLE for a message that the client does not have.
static embed_u8 dhcp6_asked(const Dhcp6Ctx *ctx, embed_u8 type)
{
    if (type == (embed_u8)IDEMIP_DHCP6_INFORMATION_REQUEST)
    {
        return (embed_u8)IDEMIP_DHCP6_INFO_REQUESTING;
    }
    const embed_bool held = dhcp6_holds_any(ctx);
    if (held && type == (embed_u8)IDEMIP_DHCP6_RENEW)
    {
        return (embed_u8)IDEMIP_DHCP6_RENEWING;
    }
    return (held && type == (embed_u8)IDEMIP_DHCP6_REBIND) ? (embed_u8)IDEMIP_DHCP6_REBINDING
                                                           : (embed_u8)IDEMIP_DHCP6_IDLE;
}

// A Reconfigure that passes the tests of sec 16.11 starts an exchange. The lease stays until a Reply changes it.
//
// RFC 9915 sec 15: "a client MUST listen for a Reconfigure if it has negotiated for its use with the server."
// RFC 9915 sec 16.11: "Clients MUST discard any Reconfigure message that meets any of the following conditions:"
// RFC 9915 sec 18.2: "The client SHOULD be suspicious of the Reconfigure message (they may be faked), and it MUST NOT
// abandon any resources it might have already obtained."
// RFC 9915 sec 18.2: "The client SHOULD treat the Reconfigure message as if the T1 timer had expired."
// RFC 9915 sec 18.2.11: "The message MUST be dropped if it doesn't pass the validation, as explained in Section 16.11"
// RFC 9915 sec 18.2.11: "the client MUST ignore any additional Reconfigure messages until the exchange is complete."
// RFC 9915 sec 22.3: "a DHCP client MUST discard any Reconfigure message that does not include authentication or that
// does not pass the validation process for the authentication protocol."
static embed_bool dhcp6_reconfigure(embed_u8 *work, const embed_u8 *msg, embed_word len)
{
    Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    const embed_u8 *const opts = msg + IDEMIP_DHCP6_MSG_OFF_OPTIONS;
    // Explicit cast narrows the options: input refuses a message that is shorter than its fixed part.
    const embed_word olen = (embed_word)(len - IDEMIP_DHCP6_FIXED_LEN);
    const embed_u8 *const auth = dhcp6_auth(opts, olen, IDEMIP_DHCP6_AUTH_TYPE_DIGEST);
    embed_u16 alen = 0u;
    const embed_u8 *const asked = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_RECONF_MSG, &alen);
    if (ctx->state != IDEMIP_DHCP6_BOUND || ctx->hold || !ctx->key_held || asked == EMBED_NULL || alen != 1u ||
        auth == EMBED_NULL || !dhcp6_is_server(work, opts, olen) || !dhcp6_client_id_matches(ctx, opts, olen) ||
        !dhcp6_replay_ok(ctx, auth) || !dhcp6_digest_ok(ctx, auth, msg, len))
    {
        return EMBED_FALSE;
    }
    const embed_u8 state = dhcp6_asked(ctx, asked[0]);
    if (state == (embed_u8)IDEMIP_DHCP6_IDLE)
    {
        return EMBED_FALSE;
    }
    dhcp6_replay_set(ctx, auth);
    dhcp6_begin(ctx, state);
    ctx->answers = EMBED_TRUE;
    return EMBED_TRUE;
}

#endif // IDEMIP_ENABLE_DHCP6_RECONFIGURE

static void dhcp6_take_config(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    dhcp6_take_key(work, opts, olen);
#endif
    dhcp6_take_dns(work, opts, olen);
    dhcp6_take_search(work, opts, olen);
    dhcp6_take_aftr(work, opts, olen);
    dhcp6_take_ntp(work, opts, olen);
    DHCP6_IO(work)->configured = EMBED_TRUE;
}

// No reported name server or time source, so none of a past message is left in the operand block.
//
// RFC 9915 sec 18.2.10.5: "a client that previously received an NTP server address from the DHCP server and does not
// receive it anymore MUST stop using the configured NTP server address."
static void dhcp6_drop_config(Dhcp6Io *io)
{
    io->dns = EMBED_NULL;
    io->dns_count = 0u;
    io->search = EMBED_NULL;
    io->search_len = 0u;
#if IDEMIP_RUNS_DSLITE
    io->aftr = EMBED_NULL;
    io->aftr_len = 0u;
#endif
    io->ntp_count = 0u;
    io->configured = EMBED_FALSE;
    EMBED_CALL(memor.set, MemoriaCfg, .dst = io->ntp, .val = 0, .bytes = EMBED_SIZEOF(io->ntp));
}

// sec 21.23: the refresh time a stateless client holds until its next Information-request. "If the
// Reply to an Information-request message does not contain this option, the client MUST behave as if
// the option with the value IRT_DEFAULT was provided", and the value is never under IRT_MINIMUM.
//
// RFC 9915 sec 21.23: "The option value MUST NOT be smaller than IRT_MINIMUM."
// RFC 9915 sec 21.23: "A client MUST use the refresh time IRT_MINIMUM if it receives the option with a value less than
// IRT_MINIMUM."
// RFC 7084 sec 4.2: "The IPv6 CE router SHOULD implement the Information Refresh Time option and associated client
// behavior"
static embed_u32 dhcp6_take_info_refresh(const embed_u8 *opts, embed_word olen)
{
    embed_u16 dlen = 0u;
    const embed_u8 *d = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_INFO_REFRESH, &dlen);
    if (d == EMBED_NULL || dlen != IDEMIP_DHCP6_INFO_REFRESH_LEN)
    {
        return IDEMIP_DHCP6_IRT_DEFAULT_S;
    }
    // Explicit cast narrows the read to its width.
    embed_u32 s = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = d, .width = MMGR_ENDIAN_32);
    if (s == IDEMIP_DHCP6_INFINITY)
    {
        return s;
    }
    return (s < IDEMIP_DHCP6_IRT_MINIMUM_S) ? IDEMIP_DHCP6_IRT_MINIMUM_S : s;
}

// One association as a message carries it, and where the walk over its leases is.
typedef struct
{
    const embed_u8 *subs; ///< the options of the association still to read
    embed_word len;
    embed_u32 t1_s;
    embed_u32 t2_s;
    embed_u8 ia;
} Dhcp6Ia;

// What a message says of an association.
#define DHCP6_SAYS_NOTHING 0u ///< no such option, or one to discard
#define DHCP6_SAYS_NO 1u      ///< a status that is not Success
#define DHCP6_SAYS_UNBOUND 2u ///< the status NoBinding
#define DHCP6_SAYS_YES 3u     ///< an option with no failure in it
#define DHCP6_SAYS_LEASED 4u  ///< and with a lease that the client recorded

// The IA_NA or the IA_PD whose IAID this client gave it. Its IAID tells it from another one of the same
// type. sec 21.4 and sec 21.21 each discard an option "with T1 greater than T2 and both T1 and T2 are
// greater than 0", and give the status of the association in its own options.
static embed_u8 dhcp6_ia_find(Dhcp6Ctx *ctx, embed_u8 ia, const embed_u8 *opts, embed_word olen, Dhcp6Ia *view)
{
    // Explicit cast narrows the read to its width.
    const embed_u16 code = (ia == DHCP6_IA_NA) ? (embed_u16)IDEMIP_DHCP6_OPT_IA_NA : (embed_u16)IDEMIP_DHCP6_OPT_IA_PD;
    const embed_u32 iaid = (ia == DHCP6_IA_NA) ? ctx->cfg->iaid : ctx->cfg->pd_iaid;
    embed_u16 dlen = 0u;
    const embed_u8 *data = dhcp6_find(opts, olen, code, &dlen);
    while (data != EMBED_NULL &&
           (dlen < IDEMIP_DHCP6_IA_NA_FIXED_LEN ||
            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = data, .width = MMGR_ENDIAN_32) != iaid))
    {
        // Explicit cast widens the distance: the option is in the region, so it is not negative.
        const embed_word past = (embed_word)(data - opts) + dlen;
        data = dhcp6_find(opts + past, olen - past, code, &dlen);
    }
    if (data == EMBED_NULL)
    {
        return DHCP6_SAYS_NOTHING;
    }
    view->ia = ia;
    // Explicit cast narrows the read to its width.
    view->t1_s = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = data + 4u, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    view->t2_s = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = data + 8u, .width = MMGR_ENDIAN_32);
    view->subs = data + IDEMIP_DHCP6_IA_NA_FIXED_LEN;
    // Explicit cast narrows the suboptions, which come behind the fixed part of the option.
    view->len = (embed_word)((embed_word)dlen - IDEMIP_DHCP6_IA_NA_FIXED_LEN);
    if (view->t1_s != 0u && view->t2_s != 0u && view->t1_s > view->t2_s)
    {
        return DHCP6_SAYS_NOTHING;
    }
    const embed_u16 status = dhcp6_status_of(view->subs, view->len);
    if (status != (embed_u16)IDEMIP_DHCP6_STATUS_SUCCESS)
    {
        ctx->status_code = status;
        return (status == (embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING) ? DHCP6_SAYS_UNBOUND : DHCP6_SAYS_NO;
    }
    return DHCP6_SAYS_YES;
}

#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
// The bits of an address past a length, cleared.
static void dhcp6_mask(embed_u8 *addr, embed_u8 len)
{
    const embed_u32 whole = (embed_u32)len >> 3u;
    if (whole < IDEMIP_IP6_ADDR_LEN)
    {
        // Explicit cast narrows to the octet that the length ends in.
        addr[whole] = (embed_u8)(addr[whole] & (0xFF00u >> (len & 7u)));
        // Explicit cast narrows the rest of an address, 15 octets at most.
        mmgr_buf_zero(addr + whole + 1u, (embed_word)(IDEMIP_IP6_ADDR_LEN - whole - 1u));
    }
}

// The RFC 6603 sec 4.2 option of a delegated prefix, from the options of its IA Prefix option. sec 4.1 has "at
// most one" there, and sec 4.2 bounds the prefix-len and gives the length of the subnet ID. False for an option
// that breaks these rules: the client then does not know which prefix the server keeps, so it cannot use the
// delegated one.
//
// RFC 7084 sec 4.2: "The IPv6 CE router SHOULD support the [RFC6603] Prefix Exclude option."
// RFC 6603 sec 4.2: "The prefix-len MUST be between 'OPTION_IAPREFIX prefix-length'+1 and 128."
// RFC 6603 sec 4.2: "The prefix in the OPTION_PD_EXCLUDE option MUST be part of the delegated prefix in the
// OPTION_IAPREFIX." RFC 6603 sec 5.1: "The requesting router MUST proceed to the Prefix Delegation procedure described
// in Section 6.1." RFC 6603 sec 5.1: "If the Advertise message did not include the OPTION_PD_EXCLUDE option, then the
// requesting router MUST fall back to normal behavior"
static embed_bool dhcp6_exclude_read(const embed_u8 *subs, embed_word len, Dhcp6Lease *out)
{
    embed_u16 dlen = 0u;
    embed_u16 extra = 0u;
    const embed_u8 *const data = dhcp6_find(subs, len, IDEMIP_DHCP6_OPT_PD_EXCLUDE, &dlen);
    if (data == EMBED_NULL)
    {
        return EMBED_TRUE;
    }
    // Explicit cast widens the distance: the option is in the region, so it is not negative.
    const embed_word past = (embed_word)(data - subs) + dlen;
    if (dhcp6_find(subs + past, len - past, IDEMIP_DHCP6_OPT_PD_EXCLUDE, &extra) != EMBED_NULL || dlen < 2u ||
        data[0] <= out->len || data[0] > IDEMIP_DHCP6_PREFIX_BITS_MAX ||
        dlen != dhcp6_subnet_octets(out->len, data[0]) + 1u)
    {
        return EMBED_FALSE;
    }
    const embed_u32 first = (embed_u32)out->len >> 3u;
    const embed_u32 shift = (embed_u32)out->len & 7u;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out->excluded, .at = out->addr, .size = IDEMIP_IP6_ADDR_LEN);
    dhcp6_mask(out->excluded, out->len);
    for (embed_u32 at = 0u; at + 1u < dlen; at++)
    {
        const embed_u32 both = ((embed_u32)data[1u + at] << 8u) >> shift;
        // Explicit casts narrow to the two octets that the shifted one falls in.
        out->excluded[first + at] = (embed_u8)(out->excluded[first + at] | (both >> 8u));
        if (first + at + 1u < IDEMIP_IP6_ADDR_LEN)
        {
            out->excluded[first + at + 1u] = (embed_u8)(both & 0xFFu);
        }
    }
    out->excluded_len = data[0];
    dhcp6_mask(out->excluded, out->excluded_len);
    return EMBED_TRUE;
}
#endif

// One lease out of the option that carries it. sec 21.6 and sec 21.22 discard one "for which the preferred
// lifetime is greater than the valid lifetime", and give its status in its own options. A prefix-length
// is 1 to 128, and :: is neither an address to assign nor a prefix to delegate.
static embed_bool dhcp6_lease_read(embed_u8 ia, const embed_u8 *data, embed_u16 dlen, Dhcp6Lease *out)
{
    const embed_u16 fixed = dhcp6_lease_fixed(ia);
    if (dlen < fixed)
    {
        return EMBED_FALSE;
    }
    const embed_u8 *addr = data;
    const embed_u8 *lifetimes = data + IDEMIP_IP6_ADDR_LEN;
    embed_u8 len = IDEMIP_DHCP6_PREFIX_BITS_MAX;
    if (ia != DHCP6_IA_NA)
    {
        addr = data + IDEMIP_DHCP6_IAPREFIX_OFF_PREFIX;
        lifetimes = data;
        len = data[IDEMIP_DHCP6_IAPREFIX_OFF_LEN];
    }
    mmgr_buf_zero(out, EMBED_SIZEOF(*out));
    // Explicit cast narrows the read to its width.
    out->preferred_s = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = lifetimes, .width = MMGR_ENDIAN_32);
    // Explicit cast narrows the read to its width.
    out->valid_s =
        (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = lifetimes + 4u, .width = MMGR_ENDIAN_32);
    out->len = len;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = out->addr, .at = addr, .size = IDEMIP_IP6_ADDR_LEN);
#if IDEMIP_ENABLE_DHCP6_PD && IDEMIP_ENABLE_DHCP6_PD_EXCLUDE
    // A valid lifetime of 0 withdraws the prefix, whatever the option says.
    if (ia != DHCP6_IA_NA && out->valid_s != 0u && !dhcp6_exclude_read(data + fixed, (embed_word)dlen - fixed, out))
    {
        return EMBED_FALSE;
    }
#endif
    return (out->preferred_s <= out->valid_s && len != 0u && len <= IDEMIP_DHCP6_PREFIX_BITS_MAX &&
            !idemip_bytes_zero(out->addr, IDEMIP_IP6_ADDR_LEN) &&
            dhcp6_status_of(data + fixed, (embed_word)dlen - fixed) == (embed_u16)IDEMIP_DHCP6_STATUS_SUCCESS)
               ? EMBED_TRUE
               : EMBED_FALSE;
}

// The next lease of an association that the client can read. The walk passes over each other one.
static embed_bool dhcp6_lease_next(Dhcp6Ia *view, Dhcp6Lease *out)
{
    const embed_u16 code =
        (view->ia == DHCP6_IA_NA) ? (embed_u16)IDEMIP_DHCP6_OPT_IAADDR : (embed_u16)IDEMIP_DHCP6_OPT_IAPREFIX;
    embed_u16 dlen = 0u;
    const embed_u8 *data = dhcp6_find(view->subs, view->len, code, &dlen);
    while (data != EMBED_NULL)
    {
        // Explicit cast widens the distance: the option is in the region, so it is not negative.
        const embed_word past = (embed_word)(data - view->subs) + dlen;
        view->subs += past;
        view->len -= past;
        if (dhcp6_lease_read(view->ia, data, dlen, out))
        {
            return EMBED_TRUE;
        }
        data = dhcp6_find(view->subs, view->len, code, &dlen);
    }
    return EMBED_FALSE;
}

// Whether a message gives a usable lease for an association that the client wants.
static embed_bool dhcp6_offers(Dhcp6Ctx *ctx, embed_u8 ia, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Ia view;
    mmgr_buf_zero(&view, EMBED_SIZEOF(view));
    Dhcp6Lease lease;
    mmgr_buf_zero(&lease, EMBED_SIZEOF(lease));
    embed_bool more = dhcp6_wants(ctx, ia) && dhcp6_ia_find(ctx, ia, opts, olen, &view) == DHCP6_SAYS_YES;
    while (more && lease.valid_s == 0u)
    {
        more = dhcp6_lease_next(&view, &lease);
    }
    return more;
}

// How many of the associations that the client wants a message gives a usable lease for.
//
// RFC 7084 sec 4.2: "it MUST accept an IA_PD option in DHCPv6 Advertise/Reply messages, even if the message does not
// contain any addresses"
static embed_u8 dhcp6_offer_count(Dhcp6Ctx *ctx, const embed_u8 *opts, embed_word olen)
{
    embed_u8 count = 0u;
    for (embed_u8 ia = 0u; ia < DHCP6_IA_COUNT; ia++)
    {
        count = (embed_u8)(count + (dhcp6_offers(ctx, ia, opts, olen) ? 1u : 0u));
    }
    return count;
}

// The slot for a lease of a message: the one that holds it, then a free one, then one that the message has
// not named. EMBED_NULL for a lease that is not held and has a valid lifetime of 0, and for one past the bound.
static Dhcp6Lease *dhcp6_slot(Dhcp6Ctx *ctx, embed_u8 ia, const Dhcp6Lease *lease)
{
    Dhcp6Lease *empty = EMBED_NULL;
    Dhcp6Lease *ended = EMBED_NULL;
    Dhcp6Lease *old = EMBED_NULL;
    for (embed_u8 at = dhcp6_slot_first(ia); at < dhcp6_slot_end(ia); at++)
    {
        Dhcp6Lease *const slot = &ctx->lease[at];
        if (slot->ended)
        {
            ended = slot;
        }
        else if (slot->valid_s == 0u)
        {
            empty = (empty == EMBED_NULL) ? slot : empty;
        }
        else if (slot->len == lease->len && idemip_bytes_eq(slot->addr, lease->addr, IDEMIP_IP6_ADDR_LEN))
        {
            return slot;
        }
        else if (!slot->named)
        {
            old = (old == EMBED_NULL) ? slot : old;
        }
        else
        {
            // This message gave the lease in the slot, so it stays.
        }
    }
    if (lease->valid_s == 0u || empty != EMBED_NULL)
    {
        return empty;
    }
    // A lease has more use than the news of one that ended.
    return (old != EMBED_NULL) ? old : ended;
}

// sec 14.2: a T1 or a T2 of 0 leaves the time to the client, which "MUST NOT transmit immediately".
// sec 21.4 and sec 21.21 recommend 0.5 and 0.8 of the shortest preferred lifetime, and an infinite
// preferred lifetime makes both infinite. Half is x >> 1 exactly; four fifths is taken as
// (x >> 1) + (x >> 2) + (x >> 5), which is 0.78125 and so never later than the recommendation. sec 14.1
// bounds the transmission rate, so a client-picked time of zero takes the sec 7.6 REN_TIMEOUT. The time
// that the client picks yields to the one that the server gave, so T1 is never past T2.
//
// RFC 9915 sec 14.2: "When T1 and/or T2 values are set to 0, the client MUST choose a time to avoid message storms."
// RFC 9915 sec 18.2.4: "The client MUST follow the rules defined in Section 14.2."
// RFC 9915 sec 21.4: "the client MUST use the values in the T1 and T2 fields for the T1 and T2 times, unless values in
// those fields are 0."
// RFC 9915 sec 21.4: "The client MUST follow the rules defined in Section 14.2."
// RFC 9915 sec 21.21: "the client MUST use the values in the T1 and T2 fields for the T1 and T2 timers, unless values
// in those fields are 0."
// RFC 9915 sec 21.21: "The client MUST follow the rules defined in Section 14.2."
static void dhcp6_choose_times(Dhcp6Ctx *ctx, const Dhcp6Ia *view, embed_u32 preferred_s)
{
    const embed_bool infinite = preferred_s == IDEMIP_DHCP6_INFINITY;
    const embed_u32 least_s = IDEMIP_DHCP6_REN_TIMEOUT_S;
    embed_u32 t1_s = view->t1_s;
    embed_u32 t2_s = view->t2_s;
    if (t2_s == 0u)
    {
        t2_s = infinite ? IDEMIP_DHCP6_INFINITY : ((preferred_s >> 1) + (preferred_s >> 2) + (preferred_s >> 5));
        t2_s = (t2_s == 0u) ? least_s : t2_s;
        t2_s = (t2_s < t1_s) ? t1_s : t2_s;
    }
    if (t1_s == 0u)
    {
        t1_s = infinite ? IDEMIP_DHCP6_INFINITY : (preferred_s >> 1);
        t1_s = (t1_s == 0u) ? least_s : t1_s;
        t1_s = (t1_s > t2_s) ? t2_s : t1_s;
    }
    dhcp6_arm_times(ctx, view->ia, t1_s, t2_s);
}

// One association of a message into the record. sec 18.2.10.1 has the client "Add any new leases in the IA
// option to the IA as recorded by the client", update the lifetimes of those it has, "Discard any leases from
// the IA, as recorded by the client, that have a valid lifetime of 0", and leave the others unchanged.
//
// RFC 9915 sec 21.6: "the client MUST use the values in the preferred-lifetime and valid-lifetime fields for the
// preferred and valid lifetimes."
// RFC 7084 sec 4.2: "The IPv6 CE router MUST support DHCPv6 prefix delegation requesting router behavior"
static embed_u8 dhcp6_take_ia(Dhcp6Ctx *ctx, embed_u8 ia, const embed_u8 *opts, embed_word olen)
{
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    for (embed_u8 at = dhcp6_slot_first(ia); at < dhcp6_slot_end(ia); at++)
    {
        ctx->lease[at].named = EMBED_FALSE;
        ctx->lease[at].ended = EMBED_FALSE;
    }
    Dhcp6Ia view;
    mmgr_buf_zero(&view, EMBED_SIZEOF(view));
    embed_u8 says = dhcp6_wants(ctx, ia) ? dhcp6_ia_find(ctx, ia, opts, olen, &view) : (embed_u8)DHCP6_SAYS_NOTHING;
    if (says != DHCP6_SAYS_YES)
    {
        return says;
    }
    embed_u32 preferred_s = IDEMIP_DHCP6_INFINITY;
    Dhcp6Lease lease;
    mmgr_buf_zero(&lease, EMBED_SIZEOF(lease));
    while (dhcp6_lease_next(&view, &lease))
    {
        Dhcp6Lease *const slot = dhcp6_slot(ctx, ia, &lease);
        if (slot == EMBED_NULL)
        {
            continue;
        }
        if (lease.valid_s == 0u)
        {
            // The address that ends has no use, and a delegated prefix goes to the hosts of this router.
            const embed_bool prefix = (embed_bool)(ia != DHCP6_IA_NA);
            mmgr_buf_zero(slot, EMBED_SIZEOF(*slot));
            if (prefix)
            {
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = slot, .src = &lease, .bytes = EMBED_SIZEOF(*slot));
            }
            slot->ended = prefix;
            slot->named = prefix;
            continue;
        }
        EMBED_CALL(memor.cpy, MemoriaCfg, .dst = slot, .src = &lease, .bytes = EMBED_SIZEOF(*slot));
        slot->named = EMBED_TRUE;
        EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &slot->valid_ms,
                   .count = dhcp6_deadline(now_ms, lease.valid_s));
        preferred_s = (lease.preferred_s < preferred_s) ? lease.preferred_s : preferred_s;
        says = DHCP6_SAYS_LEASED;
    }
    if (says == DHCP6_SAYS_LEASED)
    {
        dhcp6_choose_times(ctx, &view, preferred_s);
    }
    return says;
}

// The server and the leases of an Advertise, or of the Reply that a rapid commit gives, in place of those
// of a server before it. False, with the record as it was, for a message with no usable lease or no usable
// Server Identifier.
static embed_bool dhcp6_take_server(embed_u8 *work, embed_u8 offers, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (offers == 0u || !dhcp6_take_server_duid(work, opts, olen))
    {
        return EMBED_FALSE;
    }
    dhcp6_drop_leases(ctx);
    for (embed_u8 ia = 0u; ia < DHCP6_IA_COUNT; ia++)
    {
        (void)dhcp6_take_ia(ctx, ia, opts, olen);
    }
    return EMBED_TRUE;
}

// sec 18.2.9: "The client MUST ignore any Advertise message that contains no addresses" and "no delegated
// prefixes", and "Those Advertise messages with the highest server preference value SHOULD be preferred over
// all other Advertise messages." Of two with the same preference, the client takes the one that offers more
// of the associations it wants, and then the first. sec 21.8 gives an Advertise with no Preference option a
// preference of 0.
//
// RFC 9915 sec 18.2.9: "The client MUST ignore any Advertise message that contains no addresses"
// RFC 9915 sec 18.2.9: "The client ignoring an Advertise message MUST NOT restart the Solicit retransmission timer."
static embed_bool dhcp6_take_advertise(embed_u8 *work, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    embed_u16 plen = 0u;
    const embed_u8 *p = dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_PREFERENCE, &plen);
    const embed_u8 pref = (p != EMBED_NULL && plen >= IDEMIP_DHCP6_PREFERENCE_LEN) ? p[0] : 0u;
    const embed_u8 offers = dhcp6_offer_count(ctx, opts, olen);
    if (ctx->have_adv && (pref < ctx->pref || (pref == ctx->pref && offers <= ctx->offers)))
    {
        return EMBED_FALSE;
    }
    if (!dhcp6_take_server(work, offers, opts, olen))
    {
        return EMBED_FALSE;
    }
    ctx->pref = pref;
    ctx->offers = offers;
    ctx->have_adv = EMBED_TRUE;
    return EMBED_TRUE;
}

// --- the entries -----------------------------------------------------------

// Every byte of the borrow, the operand block and the DUID region included, which leaves the state at
// zero: IDLE, running no exchange.
void idemip_dhcp6_clear(embed_u8 *work)
{
    if (!work)
    {
        return; // no borrow, so nowhere to report
    }
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_DHCP6_BORROW);
    DHCP6_CTX(work)->ready = DHCP6_READY;
    DHCP6_IO(work)->status = IDEMIP_OK;
}

// RFC 9915 sec 11.1 puts a DUID at "at least 1 octet and at most 128 octets" behind a 2-octet type
// code, so a client DUID outside that, or a missing one, is refused here rather than written past at
// the first build.
//
// RFC 7844 sec 4.3: "DHCPv6 clients MUST use DUID format number 3 -- link-layer address."
// RFC 7844 sec 4.3: "The DUID type SHOULD be set to 1 (DUID-LLT)."
// RFC 4361 sec 6.2: "Such clients SHOULD also provide a means by which the operator can configure the DUID."
void idemip_dhcp6_bind(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    io->status = IDEMIP_ERR;
    const IdemIpDhcp6Cfg *cfg = io->bind_args.cfg;
    if (cfg == EMBED_NULL || cfg->duid == EMBED_NULL || cfg->duid_len < 3u || cfg->duid_len > IDEMIP_DHCP6_DUID_MAX ||
        cfg->netif >= IDEMIP_NETIF_COUNT)
    {
        return;
    }
#if IDEMIP_ENABLE_DHCP6_PD
    // sec 6.1 has no leases in it, so a stateless client asks for no prefix. One that wants no address and no
    // prefix wants nothing, and a prefix-length is 128 at most.
    if ((cfg->stateless && cfg->prefix_delegation) || (cfg->prefix_only && !cfg->prefix_delegation) ||
        cfg->pd_hint_len > IDEMIP_DHCP6_PREFIX_BITS_MAX)
    {
        return;
    }
#else
    // A build without prefix delegation refuses a configuration that asks for it.
    if (cfg->prefix_delegation || cfg->prefix_only)
    {
        return;
    }
#endif
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    // RFC 7844 sec 4.3 has the DUID-LL of a random address or a DUID-LLT of random octets. The other types name the
    // device. sec 4.5.2: a client that asks for one prefix "SHOULD set the IAID value to zero".
    const embed_u16 duid_type =
        (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = cfg->duid, .width = MMGR_ENDIAN_16);
    if (cfg->anonymous &&
        ((duid_type != IDEMIP_DHCP6_DUID_TYPE_LL && duid_type != IDEMIP_DHCP6_DUID_TYPE_LLT) || cfg->pd_iaid != 0u))
    {
        return;
    }
#else
    // A build without RFC 7844 cannot keep the profile, so bind refuses a configuration that asks for it.
    if (cfg->anonymous)
    {
        return;
    }
#endif
#if !IDEMIP_RUNS_DSLITE
    // A build without RFC 6333 has no use for the name of an AFTR, so bind refuses a configuration that asks for it.
    if (cfg->dslite)
    {
        return;
    }
#endif
    if (cfg->reconfigure && (!IDEMIP_ENABLE_DHCP6_RECONFIGURE || cfg->anonymous))
    {
        return;
    }
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    ctx->cfg = cfg;
    ctx->state = IDEMIP_DHCP6_IDLE;
    ctx->status_code = 0u;
    // The borrow can hold the server and the leases of another configuration.
    dhcp6_forget_lease(work);
    dhcp6_default_max_rt(ctx);
    dhcp6_publish(work);
    io->status = IDEMIP_OK;
}

// sec 18.2.1 Solicit for a stateful client, sec 18.2.6 Information-request for a stateless one. The
// transaction-id sec 16.1 asks for and the word the first-message delay is drawn from both arrive as
// operands, so this entry stays a function of the borrow. ERR from any state but IDLE: an exchange is
// already running and repeating the call cannot change that.
void idemip_dhcp6_start(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    if (ctx->state != IDEMIP_DHCP6_IDLE)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->now_ms,
               .count = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->start_args.now_ms));
    embed_u8 state = ctx->cfg->stateless ? (embed_u8)IDEMIP_DHCP6_INFO_REQUESTING : (embed_u8)IDEMIP_DHCP6_SOLICITING;
    dhcp6_begin(ctx, state);
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    ctx->order = io->start_args.rand;
#endif
    // sec 16.1: "A client SHOULD generate a random number that cannot easily be guessed or predicted
    // to use as the transaction ID", and sec 8 holds it in three octets.
    ctx->xid = io->start_args.xid & IDEMIP_DHCP6_XID_MASK;
    // sec 18.2.1 and sec 18.2.6: the first message is delayed by "a random amount of time between 0
    // and" the exchange's MAX_DELAY.
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
               .count = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms) +
                        dhcp6_draw(io->start_args.rand, dhcp6_max_delay_ms(state)));
    ctx->phase = DHCP6_PHASE_DELAY;
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

// sec 18.2 names no stop, so this is the unit's off switch: the running exchange ends and no lease is
// held. Idempotent, so an already-idle client reports OK.
void idemip_dhcp6_stop(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dhcp6_forget_lease(work);
    ctx->state = IDEMIP_DHCP6_IDLE;
    ctx->phase = DHCP6_PHASE_NEW;
    ctx->owed = 0u;
    ctx->retries = 0u;
    ctx->rt_ms = 0u;
    ctx->status_code = 0u;
    dhcp6_default_max_rt(ctx);
    io->msg_type = 0u;
    io->len = 0u;
    dhcp6_drop_config(io);
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

// sec 18.2.10.1: a Reply that assigns leases takes the client to BOUND with T1 and T2 running.
static void dhcp6_enter_bound(embed_u8 *work)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    ctx->state = IDEMIP_DHCP6_BOUND;
    ctx->phase = DHCP6_PHASE_NEW;
    ctx->owed = 0u;
    ctx->retries = 0u;
    ctx->rt_ms = 0u;
    ctx->moved = EMBED_FALSE;
}

// The end of an exchange that leaves the client with no lease and none asked for.
static void dhcp6_enter_idle(embed_u8 *work)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    dhcp6_forget_lease(work);
    ctx->state = IDEMIP_DHCP6_IDLE;
    ctx->phase = DHCP6_PHASE_NEW;
    ctx->owed = 0u;
    ctx->rt_ms = 0u;
}

// sec 18.2.8 has the client "treat the failure to acquire a binding (due to the conflict) as equivalent to
// not having received the binding", so the address goes. The delegated prefixes are no part of a Decline and
// stay, and the next Renew asks for an address again.
//
// RFC 9915 sec 18.2.8: "The client SHOULD NOT send a Release message for other bindings it may have received just
// because it sent a Decline message."
// RFC 9915 sec 18.2.8: "The client SHOULD retain the non-conflicting bindings."
static void dhcp6_enter_declined(embed_u8 *work)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    mmgr_buf_zero(&ctx->lease[0], EMBED_SIZEOF(ctx->lease[0]));
    if (dhcp6_holds_any(ctx))
    {
        dhcp6_enter_bound(work);
        return;
    }
    dhcp6_enter_idle(work);
}

// The Reply to a Request, a Renew or a Rebind, sec 18.2.10.1. True when it moved the client on.
static embed_bool dhcp6_take_reply(embed_u8 *work, embed_u16 status, const embed_u8 *opts, embed_word olen)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    const embed_bool request = ctx->state == IDEMIP_DHCP6_REQUESTING;
    embed_bool leased = EMBED_FALSE;
    embed_bool unbound = EMBED_FALSE;
    embed_bool silent = EMBED_FALSE;
    for (embed_u8 ia = 0u; ia < DHCP6_IA_COUNT; ia++)
    {
        const embed_u8 says = dhcp6_take_ia(ctx, ia, opts, olen);
        leased = leased || says == DHCP6_SAYS_LEASED;
        unbound = unbound || says == DHCP6_SAYS_UNBOUND;
        silent = silent || (says != DHCP6_SAYS_LEASED && dhcp6_holds(ctx, ia));
    }
    // The client "Sends a Request message to the server that responded if any of the IAs in the Reply message
    // contain the NoBinding status code. The client places IA options in this message for all IAs." Without this
    // the Renew or the Rebind goes on until its MRD ends, minutes to hours after one Request can restore the
    // binding.
    unbound = unbound || (!leased && status == (embed_u16)IDEMIP_DHCP6_STATUS_NO_BINDING);
    if (unbound && !request && dhcp6_take_server_duid(work, opts, olen))
    {
        dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_REQUESTING);
        return EMBED_TRUE;
    }
    // A server that gives each lease a valid lifetime of 0 withdraws them all, which is where the last lease of a
    // Rebind that expires also leaves the client: at discovery.
    if (!request && !dhcp6_holds_any(ctx))
    {
        dhcp6_forget_lease(work);
        dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_SOLICITING);
        return EMBED_TRUE;
    }
    if (!leased)
    {
        return EMBED_FALSE;
    }
    dhcp6_take_config(work, opts, olen);
    if (request)
    {
        dhcp6_drop_unnamed(ctx);
    }
    // sec 18.2.10.1, of an association that the Reply does not have: "the client MUST rate-limit its
    // transmissions (see Section 14.1) and MAY just wait for the normal retransmission time (as if the Reply
    // message had not been received)." So the exchange goes on for that one, with the others extended.
    if (request || !silent)
    {
        dhcp6_enter_bound(work);
    }
    return EMBED_TRUE;
}

// One received message, validated as sec 16 requires and acted on per sec 18.2.9 and sec 18.2.10. A
// message the RFC has the client discard is ERR: the same octets can never be accepted, so there is
// nothing for a caller to come back for.
//
// RFC 9915 sec 16: "A client or server MUST discard any received DHCP messages with an unknown message type."
// RFC 9915 sec 16.2: "Clients MUST discard any received Solicit messages."
// RFC 9915 sec 16.4: "Clients MUST discard any received Request messages."
// RFC 9915 sec 16.5: "Clients MUST discard any received Confirm messages."
// RFC 9915 sec 16.6: "Clients MUST discard any received Renew messages."
// RFC 9915 sec 16.7: "Clients MUST discard any received Rebind messages."
// RFC 9915 sec 16.8: "Clients MUST discard any received Decline messages."
// RFC 9915 sec 16.9: "Clients MUST discard any received Release messages."
// RFC 9915 sec 16.12: "Clients MUST discard any received Information-request messages."
// RFC 9915 sec 16.13: "Clients MUST discard any received Relay-forward messages."
// RFC 9915 sec 16.14: "Clients and servers MUST discard any received Relay-reply messages."
// RFC 9915 sec 16.11: "Clients MUST discard any Reconfigure message that meets any of the following conditions:"
// RFC 9915 sec 18.2.11: "The message MUST be dropped if it doesn't pass the validation, as explained in Section 16.11"
// RFC 5908 sec 5: "If this option appears in messages other than those specified above, the receiver MUST ignore it."
void idemip_dhcp6_input(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    io->status = IDEMIP_ERR;
    io->msg_type = 0u;
    dhcp6_drop_config(io);

    const embed_u8 *msg = io->input_args.msg;
    embed_word len = io->input_args.len;
    if (msg == EMBED_NULL || io->input_args.src == EMBED_NULL || len < IDEMIP_DHCP6_FIXED_LEN)
    {
        return;
    }
    // RFC 9915 sec 16: "Clients SHOULD NOT accept multicast messages."
    if (io->input_args.multicast)
    {
        return;
    }
    const embed_u8 *opts = msg + IDEMIP_DHCP6_MSG_OFF_OPTIONS;
    // Explicit cast narrows the options: the test above refuses a message that is shorter than its fixed part.
    embed_word olen = (embed_word)(len - IDEMIP_DHCP6_FIXED_LEN);
    if (!dhcp6_opts_ok(opts, olen))
    {
        return;
    }

    embed_u8 type = msg[IDEMIP_DHCP6_MSG_OFF_TYPE];
    io->msg_type = type;
    // sec 16.2 and sec 16.4 through sec 16.14: the only types a client does not discard outright are
    // Advertise, Reply and Reconfigure. A Reconfigure answers no message, so sec 18.2.11 has the client ignore its
    // transaction-id.
#if IDEMIP_ENABLE_DHCP6_RECONFIGURE
    if (type == (embed_u8)IDEMIP_DHCP6_RECONFIGURE)
    {
        if (dhcp6_reconfigure(work, msg, len))
        {
            io->status = IDEMIP_OK;
            dhcp6_publish(work);
        }
        return;
    }
#endif
    if (type != (embed_u8)IDEMIP_DHCP6_ADVERTISE && type != (embed_u8)IDEMIP_DHCP6_REPLY)
    {
        return;
    }
    // sec 16.3 and sec 16.10: the transaction-id must match the one the client sent.
    // Explicit cast narrows the read to its width.
    const embed_u32 xid = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = msg + IDEMIP_DHCP6_MSG_OFF_XID,
                                                .width = MMGR_ENDIAN_24);
    if (ctx->state == IDEMIP_DHCP6_IDLE || ctx->state == IDEMIP_DHCP6_BOUND || xid != ctx->xid)
    {
        return;
    }
    // sec 16.3 and sec 16.10: both need a Server Identifier, and both need a Client Identifier that
    // carries this client's DUID where the message of the client had one.
    embed_u16 dlen = 0u;
    if (dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_SERVERID, &dlen) == EMBED_NULL)
    {
        return;
    }
    if (!dhcp6_client_id_matches(ctx, opts, olen))
    {
        return;
    }

    // sec 18.2.9 and sec 18.2.10: the SOL_MAX_RT and INF_MAX_RT options are processed "even if the
    // message contains a Status Code option indicating a failure", and even when the message is then
    // discarded.
    const embed_bool offers = (embed_bool)(type == (embed_u8)IDEMIP_DHCP6_ADVERTISE);
    dhcp6_take_max_rt(ctx, DHCP6_MAX_RT_SOL, offers, opts, olen);
    dhcp6_take_max_rt(ctx, DHCP6_MAX_RT_INF, offers, opts, olen);
    embed_u16 status = dhcp6_status_of(opts, olen);

    if (type == (embed_u8)IDEMIP_DHCP6_ADVERTISE)
    {
        // sec 16.3 has a client discard an Advertise only on the four conditions checked above, and
        // sec 18.2.9 has it ignore one that carries no address. A Solicit is the only exchange an
        // Advertise answers.
        if (ctx->state != IDEMIP_DHCP6_SOLICITING)
        {
            return;
        }
        ctx->status_code = status;
        if (!dhcp6_take_advertise(work, opts, olen))
        {
            dhcp6_publish(work);
            return;
        }
        // sec 18.2.1: with a Preference of 255 "the client immediately begins a client-initiated message
        // exchange ... by sending a Request message to the server from which the Advertise message was
        // received", and past the first RT it "terminates the retransmission process as soon as it
        // receives any valid Advertise message".
        if (ctx->pref == IDEMIP_DHCP6_PREF_IMMEDIATE || ctx->retries > 1u)
        {
            dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_REQUESTING);
        }
        io->status = IDEMIP_OK;
        dhcp6_publish(work);
        return;
    }

    ctx->status_code = status;
    // sec 18.2.10: UnspecFail says the server "was unable to process the client's message due to an
    // unspecified failure condition". The exchange is left running, so the sec 15 backoff is the
    // rate limit sec 14.1 asks for.
    if (status == (embed_u16)IDEMIP_DHCP6_STATUS_UNSPEC_FAIL)
    {
        dhcp6_publish(work);
        return;
    }

    // Not measured on this line, for the reason written at dhcp6_msg_for.
    switch (ctx->state) // GCOVR_EXCL_BR_LINE
    {
    case IDEMIP_DHCP6_SOLICITING:
        // sec 18.2.1: with a Rapid Commit option in the Solicit the client takes a Reply that carries
        // one and "will discard any Reply messages that do not contain the Rapid Commit option".
        if (!ctx->cfg->rapid_commit || dhcp6_find(opts, olen, IDEMIP_DHCP6_OPT_RAPID_COMMIT, &dlen) == EMBED_NULL)
        {
            return;
        }
        if (!dhcp6_take_server(work, dhcp6_offer_count(ctx, opts, olen), opts, olen))
        {
            dhcp6_publish(work);
            return;
        }
        dhcp6_take_config(work, opts, olen);
        dhcp6_enter_bound(work);
        break;

    case IDEMIP_DHCP6_REQUESTING:
    case IDEMIP_DHCP6_RENEWING:
    case IDEMIP_DHCP6_REBINDING:
        // sec 18.2.10.1: a NotOnLink in answer to a Request has the client "either reissue the message
        // without specifying any addresses or restart the DHCP server discovery process".
        if (status == (embed_u16)IDEMIP_DHCP6_STATUS_NOT_ON_LINK)
        {
            dhcp6_forget_lease(work);
            dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_SOLICITING);
            io->status = IDEMIP_OK;
            dhcp6_publish(work);
            return;
        }
        if (ctx->state == IDEMIP_DHCP6_REBINDING && !dhcp6_take_server_duid(work, opts, olen))
        {
            dhcp6_publish(work);
            return;
        }
        if (!dhcp6_take_reply(work, status, opts, olen))
        {
            dhcp6_publish(work);
            return;
        }
        break;

    case IDEMIP_DHCP6_CONFIRMING:
        // sec 18.2.10.3: a Success, explicit or implicit, lets the client keep the addresses in the IA,
        // and a NotOnLink sends it to the sec 18 discovery process.
        if (status == (embed_u16)IDEMIP_DHCP6_STATUS_NOT_ON_LINK)
        {
            dhcp6_forget_lease(work);
            dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_SOLICITING);
            break;
        }
        dhcp6_enter_bound(work);
        break;

    case IDEMIP_DHCP6_INFO_REQUESTING:
        // sec 18.2.10.4 and sec 21.23: the configuration is taken and the refresh time becomes the next
        // scheduled contact, which BOUND holds as T1.
        dhcp6_take_config(work, opts, olen);
        // A client with leases has their T1, and its Information-request answered a Reconfigure.
        if (ctx->cfg->stateless)
        {
            dhcp6_arm_times(ctx, DHCP6_IA_NA, dhcp6_take_info_refresh(opts, olen), IDEMIP_DHCP6_INFINITY);
        }
        dhcp6_enter_bound(work);
        break;

    case IDEMIP_DHCP6_RELEASING:
        // sec 18.2.10.2: "the client considers the Release event completed, regardless of the Status
        // Code option ... returned by the server".
        dhcp6_enter_idle(work);
        break;

    case IDEMIP_DHCP6_DECLINING:
        // sec 18.2.10.2 completes the Decline event regardless of status.
        dhcp6_enter_declined(work);
        break;

    // sec 16.3 and sec 16.10 turn IDLE and BOUND away above, so the eight exchanges are every state
    // that reaches this switch.
    default:    // GCOVR_EXCL_LINE
        return; // GCOVR_EXCL_LINE
    }
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

// The time that the sec 14.1 bucket is short of full when one message is left in it.
#define DHCP6_RATE_SPAN_MS ((IdemIpMs)(IDEMIP_DHCP6_RATE_BUCKET - 1u) * (IdemIpMs)IDEMIP_DHCP6_RATE_TOKEN_MS)

// RFC 9915 sec 14.1: "A DHCPv6 client MUST limit the rate of DHCP messages it transmits or retransmits", by "a
// token bucket". The bucket is one deadline, the time at which it is full again, and each message moves that
// time one token later. A message goes only while the time is no more than a bucket of tokens ahead.
//
// RFC 9915 sec 14.2: "The client MUST choose renew and rebind times to not violate rate-limiting restrictions as
// defined in Section 14.1."
// RFC 9915 sec 18.2.10: "the client MUST limit the rate at which it retransmits the message and limit the duration of
// the time during which it retransmits the message"
static embed_bool dhcp6_rate_ok(const Dhcp6Ctx *ctx)
{
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    const IdemIpMs full_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->full_ms);
    return (embed_bool)(full_ms <= now_ms + DHCP6_RATE_SPAN_MS);
}

// Takes one message out of the bucket.
static void dhcp6_rate_take(Dhcp6Ctx *ctx)
{
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    const IdemIpMs full_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->full_ms);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->full_ms,
               .count = ((full_ms > now_ms) ? full_ms : now_ms) + (IdemIpMs)IDEMIP_DHCP6_RATE_TOKEN_MS);
}

// The message the state owes, into the caller's buffer. A message past the sec 14.1 limit is BUSY and stays owed.
// BUSY also tells that no message is owed: until a tick arms one, and after the caller took it. A buffer too
// short for the message is ERR, since the same buffer cannot hold it later.
void idemip_dhcp6_build(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    io->len = 0;
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    embed_u8 type = ctx->owed;
    if (type == 0u)
    {
        io->msg_type = 0u;
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_u8 *out = io->build_args.out;
    embed_word cap = io->build_args.cap;
    if (out == EMBED_NULL || cap < IDEMIP_DHCP6_FIXED_LEN)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    if (!dhcp6_rate_ok(ctx))
    {
        io->msg_type = 0u;
        io->status = IDEMIP_BUSY;
        return;
    }
    embed_word n = dhcp6_write(work, type, out, cap);
    if (n == 0u)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dhcp6_rate_take(ctx);
    ctx->owed = 0u;
    io->len = n;
    io->msg_type = type;
    dhcp6_all_agents(io->dst);
    io->dst_port = IDEMIP_DHCP6_PORT_SERVER;
    io->src_port = IDEMIP_DHCP6_PORT_CLIENT;
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

// The exchange whose sec 7.6 parameters the client keeps to. sec 18.2.12 has a client that can have moved to a
// new link with a delegated prefix send a Rebind, "with the exception that the retransmission parameters should
// be set as for the Confirm message (see Section 18.2.3)."
static embed_u8 dhcp6_pace(const Dhcp6Ctx *ctx)
{
    return ctx->moved ? (embed_u8)IDEMIP_DHCP6_CONFIRMING : (embed_u8)ctx->state;
}

// The first transmission of an exchange: sec 15's "RT for the first message transmission is based on
// IRT". sec 21.9 counts elapsed-time from here, so the exchange clock starts here too.
static void dhcp6_arm_first(Dhcp6Ctx *ctx, embed_u32 rand)
{
    embed_bool solicit = (ctx->state == IDEMIP_DHCP6_SOLICITING) ? EMBED_TRUE : EMBED_FALSE;
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->started_ms, .count = now_ms);
    ctx->rt_ms = dhcp6_first_rt(dhcp6_irt_ms(dhcp6_pace(ctx)), rand, solicit);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
               .count = now_ms + ctx->rt_ms);
    ctx->retries = 1u;
    ctx->owed = dhcp6_msg_for((embed_u8)ctx->state);
    ctx->phase = DHCP6_PHASE_RUN;
}

// A later transmission: sec 15's "RT = 2*RTprev + RAND*RTprev", bounded by MRT.
//
// RFC 9915 sec 16.1: "A client MUST leave the transaction ID unchanged in retransmissions of a message."
static void dhcp6_arm_again(Dhcp6Ctx *ctx, embed_u32 rand)
{
    ctx->rt_ms = dhcp6_next_rt(ctx->rt_ms, dhcp6_mrt_ms(dhcp6_pace(ctx), ctx), rand);
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
               .count =
                   EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms) + ctx->rt_ms);
    if (ctx->retries < 0xFFu)
    {
        ctx->retries++;
    }
    ctx->owed = dhcp6_msg_for((embed_u8)ctx->state);
}

// sec 15's MRD, which sec 18.2.3 states as a span and sec 18.2.4 as the time until the earliest T2. TRUE once
// the exchange has run out of time. That of sec 18.2.5, the "Remaining time until valid lifetimes of all leases in
// all IAs have expired", ends in dhcp6_expire with the last lease.
//
// sec 15 counts a span "since the client first transmitted the message". So a Confirm that has not gone out has spent
// none of it, however far the clock is past the last tick: a client that "returns from sleep mode" sends one
// (sec 18.2.12).
static embed_bool dhcp6_mrd_spent(const Dhcp6Ctx *ctx)
{
    if (dhcp6_pace(ctx) == (embed_u8)IDEMIP_DHCP6_CONFIRMING)
    {
        return ctx->phase == DHCP6_PHASE_RUN &&
               dhcp6_reached(EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                             EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->started_ms) +
                                 IDEMIP_DHCP6_CNF_MAX_RD_MS);
    }
    return ctx->state == IDEMIP_DHCP6_RENEWING && dhcp6_time_due(ctx, EMBED_TRUE);
}

// What each exchange does when sec 15's MRC or MRD runs out. sec 18.2.3 keeps the leases, and so does the Rebind of
// sec 18.2.12, sec 18.2.4 goes on to the Rebind of sec 18.2.5, and sec 18.2.2 takes one of the actions it lists,
// which here is a discovery restart.
//
// RFC 9915 sec 18.2.3: "the client SHOULD continue to use any leases, using the last known lifetimes for those leases,
// and SHOULD continue to use any other previously obtained configuration parameters."
static void dhcp6_exchange_failed(embed_u8 *work)
{
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    switch (dhcp6_pace(ctx))
    {
    case IDEMIP_DHCP6_CONFIRMING:
        dhcp6_enter_bound(work);
        return;
    case IDEMIP_DHCP6_RENEWING:
        dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_REBINDING);
        return;
    case IDEMIP_DHCP6_REQUESTING:
        dhcp6_forget_lease(work);
        dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_SOLICITING);
        return;
    case IDEMIP_DHCP6_DECLINING:
        dhcp6_enter_declined(work);
        return;
    default: // IDEMIP_DHCP6_RELEASING
        dhcp6_enter_idle(work);
        return;
    }
}

// A client with leases asks for its configuration alone, which only a Reconfigure starts.
static embed_bool dhcp6_informs(const Dhcp6Ctx *ctx)
{
    return (embed_bool)(IDEMIP_ENABLE_DHCP6_RECONFIGURE && !ctx->cfg->stateless &&
                        ctx->state == IDEMIP_DHCP6_INFO_REQUESTING);
}

// The sec 15 retransmission timer and the sec 21.4 T1 and T2 deadlines. OK when the tick moved the
// client on, BUSY when nothing was due yet, which is the ordinary answer on most ticks.
//
// RFC 9915 sec 18.2.1: "A client MUST collect valid Advertise messages for the first RT seconds, unless it receives a
// valid Advertise message with a preference value of 255."
// RFC 9915 sec 18.2.13: "The client SHOULD also try to obtain new bindings and other configuration information from a
// new server for the same interface."
// RFC 9915 sec 21.23: "it SHOULD try to update its configuration data by sending an Information- request as specified
// in Section 18.2.6, except that the client MUST delay sending the first Information-request by a random amount of time
// between 0 and INF_MAX_DELAY."
void idemip_dhcp6_tick(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->now_ms,
               .count = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->tick_args.now_ms));
    embed_u32 rand = io->tick_args.rand;
#if IDEMIP_ENABLE_DHCP_ANONYMITY
    ctx->order ^= rand;
#endif

    if (ctx->state == IDEMIP_DHCP6_IDLE)
    {
        io->status = IDEMIP_BUSY;
        return;
    }

    // sec 18.2.5: "the valid lifetimes of all leases across all IAs have expired, at which time the client uses the
    // Solicit message to locate a new DHCP server". One lease of several goes by itself, and its association stays in
    // the messages that follow.
    const embed_bool leased =
        !ctx->cfg->stateless && (ctx->state == IDEMIP_DHCP6_BOUND || ctx->state == IDEMIP_DHCP6_RENEWING ||
                                 ctx->state == IDEMIP_DHCP6_REBINDING || dhcp6_informs(ctx));
    if (leased && dhcp6_expire(ctx))
    {
        if (!dhcp6_holds_any(ctx))
        {
            // RFC 9762 sec 7.1: a client on hold has stopped its requests, so it locates no new server.
            if (ctx->hold)
            {
                dhcp6_enter_idle(work);
            }
            else
            {
                dhcp6_forget_lease(work);
                dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_SOLICITING);
            }
        }
        io->status = IDEMIP_OK;
        dhcp6_publish(work);
        return;
    }

    if (ctx->state == IDEMIP_DHCP6_BOUND)
    {
        // sec 18.2.4: "At time T1, the client initiates a Renew/Reply message exchange". sec 7.7 has a
        // client with T1 at infinity never extend the lifetimes. For a stateless client the deadline is
        // the sec 21.23 refresh, so the exchange is another Information-request.
        if (!ctx->hold && dhcp6_time_due(ctx, EMBED_FALSE))
        {
            embed_u8 next =
                ctx->cfg->stateless ? (embed_u8)IDEMIP_DHCP6_INFO_REQUESTING : (embed_u8)IDEMIP_DHCP6_RENEWING;
            dhcp6_begin(ctx, next);
            io->status = IDEMIP_OK;
            dhcp6_publish(work);
            return;
        }
        io->status = IDEMIP_BUSY;
        return;
    }

    // The Renew carries the same Option Request option, so it takes the place of an Information-request with no answer.
    if (dhcp6_informs(ctx) && dhcp6_time_due(ctx, EMBED_FALSE))
    {
        dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_RENEWING);
        io->status = IDEMIP_OK;
        dhcp6_publish(work);
        return;
    }

    // sec 15's MRD ends the exchange on its own deadline, whether or not an RT is due.
    if (dhcp6_mrd_spent(ctx))
    {
        dhcp6_exchange_failed(work);
        io->status = IDEMIP_OK;
        dhcp6_publish(work);
        return;
    }

    if (ctx->phase == DHCP6_PHASE_NEW)
    {
        // sec 16.1 wants a new transaction-id per new exchange, and sec 18.2 delays a first Confirm,
        // Solicit or Information-request; both come out of the one random word this tick carries, the
        // id from the low 24 bits and the delay from a rotation of it.
        ctx->xid = rand & IDEMIP_DHCP6_XID_MASK;
        embed_u32 delay = dhcp6_draw((rand >> 11) | (rand << 21), dhcp6_max_delay_ms(dhcp6_pace(ctx)));
        EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->retry_ms,
                   .count =
                       EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms) + delay);
        ctx->phase = DHCP6_PHASE_DELAY;
        if (delay != 0u)
        {
            io->status = IDEMIP_BUSY;
            dhcp6_publish(work);
            return;
        }
    }

    if (!dhcp6_reached(EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                       EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->retry_ms)))
    {
        io->status = IDEMIP_BUSY;
        return;
    }

    if (ctx->phase == DHCP6_PHASE_DELAY)
    {
        dhcp6_arm_first(ctx, rand);
        io->status = IDEMIP_OK;
        dhcp6_publish(work);
        return;
    }

    // sec 18.2.1: past the first RT a collected Advertise ends the Solicit exchange rather than
    // retransmitting it, since "If the first RT elapses and the client has received a valid Advertise
    // message, the client SHOULD continue with a client-initiated message exchange by sending a
    // Request message."
    if (ctx->state == IDEMIP_DHCP6_SOLICITING && ctx->have_adv)
    {
        dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_REQUESTING);
        io->status = IDEMIP_OK;
        dhcp6_publish(work);
        return;
    }

    // sec 15: "Unless MRC is zero, the message exchange fails once the client has transmitted the
    // message MRC times".
    embed_u8 mrc = dhcp6_mrc((embed_u8)ctx->state);
    if (mrc != 0u && ctx->retries >= mrc)
    {
        dhcp6_exchange_failed(work);
        io->status = IDEMIP_OK;
        dhcp6_publish(work);
        return;
    }
    dhcp6_arm_again(ctx, rand);
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

// The sooner of @p until and the time to a deadline of the 64-bit clock.
static embed_u32 dhcp6_nearer(const Dhcp6Ctx *ctx, embed_u32 until, const embed_stored_u64 *deadline)
{
    return ms.nearer(until, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                     EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = deadline));
}

// The earliest T1, or the earliest T2 with @p rebind set.
static embed_u32 dhcp6_until_time(const Dhcp6Ctx *ctx, embed_u32 until, embed_bool rebind)
{
    for (embed_u8 ia = 0u; ia < DHCP6_IA_COUNT; ia++)
    {
        const Dhcp6Times *const times = &ctx->times[ia];
        if (dhcp6_timed(ctx, ia) && (rebind ? times->t2_s : times->t1_s) != IDEMIP_DHCP6_INFINITY)
        {
            until = dhcp6_nearer(ctx, until, rebind ? &times->t2_ms : &times->t1_ms);
        }
    }
    return until;
}

// The next retransmission, and the end of the exchange.
static embed_u32 dhcp6_until_exchange(const Dhcp6Ctx *ctx, embed_u32 until)
{
    if (ctx->phase == DHCP6_PHASE_NEW)
    {
        return 0u;
    }
    until = dhcp6_nearer(ctx, until, &ctx->retry_ms);
    if (dhcp6_pace(ctx) == (embed_u8)IDEMIP_DHCP6_CONFIRMING && ctx->phase == DHCP6_PHASE_RUN)
    {
        until = ms.nearer(until, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                          EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->started_ms) +
                              IDEMIP_DHCP6_CNF_MAX_RD_MS);
    }
    until = dhcp6_informs(ctx) ? dhcp6_until_time(ctx, until, EMBED_FALSE) : until;
    return (ctx->state == IDEMIP_DHCP6_RENEWING) ? dhcp6_until_time(ctx, until, EMBED_TRUE) : until;
}

// Each deadline that the tick looks at in this state, and the message that waits for build.
static embed_u32 dhcp6_until(const Dhcp6Ctx *ctx)
{
    embed_u32 until = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->owed != 0u)
    {
        const IdemIpMs full_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->full_ms);
        until =
            dhcp6_rate_ok(ctx)
                ? 0u
                : ms.nearer(until, EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms),
                            full_ms - DHCP6_RATE_SPAN_MS);
    }
    if (ctx->state == IDEMIP_DHCP6_IDLE)
    {
        return until;
    }
    if (ctx->state == IDEMIP_DHCP6_BOUND || ctx->state == IDEMIP_DHCP6_RENEWING ||
        ctx->state == IDEMIP_DHCP6_REBINDING || dhcp6_informs(ctx))
    {
        for (embed_u8 at = 0u; at < DHCP6_LEASE_COUNT; at++)
        {
            const Dhcp6Lease *const lease = &ctx->lease[at];
            if (lease->valid_s != 0u && lease->valid_s != IDEMIP_DHCP6_INFINITY)
            {
                until = dhcp6_nearer(ctx, until, &lease->valid_ms);
            }
        }
    }
    if (ctx->state == IDEMIP_DHCP6_BOUND)
    {
        return ctx->hold ? until : dhcp6_until_time(ctx, until, EMBED_FALSE);
    }
    return dhcp6_until_exchange(ctx, until);
}

// The lifetimes of the address that are left. RFC 9915 sec 18.2.10.1 has them count from the Reply. A part of a second
// is a whole one of the valid lifetime, so the lease ends first here, and none of the preferred one.
static void dhcp6_age(embed_u8 *work)
{
    Dhcp6Io *const io = DHCP6_IO(work);
    const Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    const Dhcp6Lease *const lease = &ctx->lease[0];
    const IdemIpMs now_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &ctx->now_ms);
    const IdemIpMs valid_ms = EMBED_CALL(embed_stored_u64_table.get, EmbedStoredU64GetCfg, .stored = &lease->valid_ms);
    const IdemIpMs spent = now_ms + idemip_ms_from_s(lease->valid_s) - valid_ms;
    const IdemIpMs valid = idemip_ms_from_s(lease->valid_s);
    const IdemIpMs preferred = idemip_ms_from_s(lease->preferred_s);
    io->left_valid_s = (valid > spent) ? idemip_ms_to_s(valid - spent + 999u) : 0u;
    io->left_preferred_s = (preferred > spent) ? idemip_ms_to_s(preferred - spent) : 0u;
    if (lease->valid_s == IDEMIP_DHCP6_INFINITY)
    {
        io->left_valid_s = IDEMIP_DHCP6_INFINITY;
    }
    if (lease->preferred_s == IDEMIP_DHCP6_INFINITY)
    {
        io->left_preferred_s = IDEMIP_DHCP6_INFINITY;
    }
}

void idemip_dhcp6_wait(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *const io = DHCP6_IO(work);
    Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    io->status = IDEMIP_ERR;
    io->until_ms = IDEMIP_TIMEOUT_FOREVER;
    if (ctx->cfg == EMBED_NULL)
    {
        return;
    }
    EMBED_CALL(embed_stored_u64_table.set, EmbedStoredU64SetCfg, .stored = &ctx->now_ms,
               .count = idemip_ms_extend(&ctx->tick_ms, &ctx->tick_hi, io->tick_args.now_ms));
    io->until_ms = dhcp6_until(ctx);
    dhcp6_age(work);
    io->status = IDEMIP_OK;
}

// RFC 9915 sec 18.2.3, the Confirm that asks whether the addresses still suit this link. It carries the IAs
// "assigned to the interface", so ERR without a lease: there is nothing to confirm and repeating the
// call cannot produce one. sec 18.2.12: "If the client has any valid delegated prefixes obtained from the DHCP
// server, the client MUST initiate a Rebind/Reply message exchange" in its place.
//
// RFC 7844 sec 4.4: "Clients MUST only include server identifier values that were received with the current link-layer
// address,"
void idemip_dhcp6_confirm(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // RFC 7844 sec 4.2: such clients "SHOULD NOT send Confirm messages and instead SHOULD directly try to acquire
    // addresses on the new link", because the addresses in a Confirm show the last link.
    if (!dhcp6_holds_any(ctx) || dhcp6_anonymous(ctx))
    {
        io->status = IDEMIP_ERR;
        return;
    }
    const embed_bool prefixes = DHCP6_IA_COUNT > DHCP6_IA_PD && dhcp6_holds(ctx, DHCP6_IA_PD);
    dhcp6_begin(ctx, prefixes ? (embed_u8)IDEMIP_DHCP6_REBINDING : (embed_u8)IDEMIP_DHCP6_CONFIRMING);
    ctx->moved = prefixes;
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

// A new exchange of a client that is BOUND. BUSY where another one runs, and ERR for state IDLE, which is no exchange.
static void dhcp6_begin_now(embed_u8 *work, embed_u8 state)
{
    Dhcp6Io *const io = DHCP6_IO(work);
    Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    io->status = IDEMIP_ERR;
    if (state == (embed_u8)IDEMIP_DHCP6_IDLE || ctx->hold)
    {
        return;
    }
    if (ctx->state != IDEMIP_DHCP6_BOUND)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    dhcp6_begin(ctx, state);
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

void idemip_dhcp6_renew(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    const Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    const embed_bool held = (embed_bool)(ctx->cfg != EMBED_NULL && dhcp6_holds_any(ctx));
    dhcp6_begin_now(work, held ? (embed_u8)IDEMIP_DHCP6_RENEWING : (embed_u8)IDEMIP_DHCP6_IDLE);
}

// RFC 9915 sec 21.23: "it SHOULD also refresh all data covered by this option."
void idemip_dhcp6_refresh(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    const Dhcp6Ctx *const ctx = DHCP6_CTX(work);
    embed_u8 state = (embed_u8)IDEMIP_DHCP6_IDLE;
    if (ctx->cfg != EMBED_NULL && ctx->cfg->stateless && ctx->state != IDEMIP_DHCP6_IDLE)
    {
        state = (embed_u8)IDEMIP_DHCP6_INFO_REQUESTING;
    }
    else if (ctx->cfg != EMBED_NULL && dhcp6_holds_any(ctx))
    {
        const embed_bool prefixes = DHCP6_IA_COUNT > DHCP6_IA_PD && dhcp6_holds(ctx, DHCP6_IA_PD);
        state =
            (prefixes || dhcp6_anonymous(ctx)) ? (embed_u8)IDEMIP_DHCP6_RENEWING : (embed_u8)IDEMIP_DHCP6_CONFIRMING;
    }
    dhcp6_begin_now(work, state);
}

// RFC 9762 sec 7.1: a client that has no other reason to ask for prefixes "SHOULD stop requesting or renewing
// prefixes", and the lifetimes of those it has "are unaffected". A client with an address has another reason. While
// SOLICITING or REQUESTING the leases are only offered, so they go.
void idemip_dhcp6_hold(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    io->status = IDEMIP_ERR;
#if IDEMIP_ENABLE_PD_PREFERRED && IDEMIP_ENABLE_DHCP6_PD
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL || !ctx->cfg->prefix_only)
    {
        return;
    }
    if (ctx->state == IDEMIP_DHCP6_RELEASING)
    {
        io->status = IDEMIP_BUSY;
        return;
    }
    if (ctx->state == IDEMIP_DHCP6_BOUND || ctx->state == IDEMIP_DHCP6_RENEWING || ctx->state == IDEMIP_DHCP6_REBINDING)
    {
        dhcp6_enter_bound(work);
        ctx->hold = EMBED_TRUE;
    }
    else
    {
        dhcp6_enter_idle(work);
    }
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
#endif
}

// sec 18.2.7, the Release to the server that assigned the leases. The Server Identifier of sec 21.3 is
// a MUST here, so a client that never recorded one is refused.
//
// RFC 9915 sec 18.2.7: "Any leases for the IAs the client wishes to continue to use MUST NOT be added to the IAs."
void idemip_dhcp6_release(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // Not measured on the second: a lease is recorded by the Reply that assigned it, and that
    // same Reply is where the Server Identifier came from, so a client holding one holds both. It is
    // written because sec 18.2.7 and sec 18.2.8 make the Server Identifier a MUST in these two
    // messages and the message cannot be built without it.
    if (!dhcp6_holds_any(ctx) || ctx->server_duid_len == 0u) // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_RELEASING);
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

// sec 18.2.8, the Decline for an address already in use on the link. It names the server that
// allocated the address in a sec 21.3 Server Identifier, so a client without one is refused.
void idemip_dhcp6_decline(embed_u8 *work)
{
    if (!dhcp6_ready(work))
    {
        return;
    }
    Dhcp6Io *io = DHCP6_IO(work);
    Dhcp6Ctx *ctx = DHCP6_CTX(work);
    if (ctx->cfg == EMBED_NULL)
    {
        io->status = IDEMIP_ERR;
        return;
    }
    // Not measured on the second: an address is recorded by the Reply that assigned it, and that
    // same Reply is where the Server Identifier came from, so a client holding one holds both. It is
    // written because sec 18.2.7 and sec 18.2.8 make the Server Identifier a MUST in these two
    // messages and the message cannot be built without it.
    if (!dhcp6_holds(ctx, DHCP6_IA_NA) || ctx->server_duid_len == 0u) // GCOVR_EXCL_BR_LINE
    {
        io->status = IDEMIP_ERR;
        return;
    }
    dhcp6_begin(ctx, (embed_u8)IDEMIP_DHCP6_DECLINING);
    io->status = IDEMIP_OK;
    dhcp6_publish(work);
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_IPV6
