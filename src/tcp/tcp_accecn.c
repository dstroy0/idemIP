// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_accecn.c
 * @brief The negotiation, the counters and the option of Accurate ECN feedback (RFC 9768 sec 3).
 */

#include "src/idemip_config.h" // the entry point: the enable gate below

#include "src/tcp/tcp_accecn.h"

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN

EMBED_BEGIN_DECLS

// RFC 9768 sec 3.2.1: "it initializes its counters to r.cep = 5, r.e0b = r.e1b = 1, and r.ceb = 0", and the sender has
// the same values.
#define ACCECN_CEP_INIT 5u
#define ACCECN_BYTES_INIT 1u

// The handshake values of the three flags that have a rule of their own.
#define ACCECN_ACE_NONE 0u            // no ECN
#define ACCECN_ACE_CLASSIC_SYN 3u     // the ECN-setup SYN of RFC 3168
#define ACCECN_ACE_CLASSIC_SYN_ACK 1u // its ECN-setup SYN-ACK
#define ACCECN_ACE_NOT_ECT 2u         // the SYN or SYN,ACK came as Not-ECT
#define ACCECN_ACE_RESERVED 5u        // a SYN,ACK of a later protocol
#define ACCECN_ACE_CE 6u              // the SYN or SYN,ACK came with CE
#define ACCECN_ACE_BROKEN 7u          // a server that copies the flags of the SYN

// Sec 3.2.2.5.1: the CE marks that draw an ACK, with data that waits for one and without.
#define ACCECN_MARKS_WAITING 2u
#define ACCECN_MARKS_IDLE 3u

// Sec 3.2.3.2.2: the first SYN,ACK has the option, the second one has the flags alone, and the later ones have neither.
#define ACCECN_SYN_ACKS_WITH_FLAGS 2u

#define ACCECN_BYTES_MASK 0xFFFFFFu // a field of the option has 24 bits

#define ACCECN_FIELDS IDEMIP_TCP_OPT_ACCECN_FIELDS

// Sec 3.2.3 Figure 4: the fields of the two orders. The first index is one for AccECN1.
static const uint8_t accecn_order[2][ACCECN_FIELDS] = {
    {IDEMIP_TCP_ACCECN_E0B, IDEMIP_TCP_ACCECN_CEB, IDEMIP_TCP_ACCECN_E1B},
    {IDEMIP_TCP_ACCECN_E1B, IDEMIP_TCP_ACCECN_CEB, IDEMIP_TCP_ACCECN_E0B},
};

static void accecn_start(TcpPcbAccecn *state)
{
    state->mode = (uint8_t)IDEMIP_TCP_ACCECN_MODE_ON;
    state->r_cep = ACCECN_CEP_INIT;
    state->r_ceb = 0u;
    state->r_e0b = ACCECN_BYTES_INIT;
    state->r_e1b = ACCECN_BYTES_INIT;
    state->s_cep = ACCECN_CEP_INIT;
    state->s_ceb = 0u;
}

// Sec 3.1.5 has an implementation reset the connection where one handshake has a Classic ECN-setup segment and one for
// AccECN. @return true for that.
static embed_bool accecn_mixed(TcpPcbAccecn *state, embed_bool classic, embed_bool accurate)
{
    const uint16_t both = (uint16_t)(IDEMIP_TCP_ACCECN_SAW_CLASSIC | IDEMIP_TCP_ACCECN_SAW_ACCECN);
    if (classic)
    {
        state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_SAW_CLASSIC;
    }
    if (accurate)
    {
        state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_SAW_ACCECN;
    }
    return (embed_bool)((state->bits & both) == both);
}

// Payload octets by their codepoint (sec 3.2). Not-ECT has no counter.
static void accecn_count_octets(TcpPcbAccecn *state, uint8_t ecn, uint16_t data_len)
{
    if (data_len == 0u || ecn == (uint8_t)IDEMIP_ECN_NOT_ECT)
    {
        return;
    }
    uint8_t field = (uint8_t)IDEMIP_TCP_ACCECN_E0B;
    if (ecn == (uint8_t)IDEMIP_ECN_CE)
    {
        state->r_ceb += data_len;
        field = (uint8_t)IDEMIP_TCP_ACCECN_CEB;
    }
    else if (ecn == (uint8_t)IDEMIP_ECN_ECT1)
    {
        state->r_e1b += data_len;
        field = (uint8_t)IDEMIP_TCP_ACCECN_E1B;
    }
    else
    {
        state->r_e0b += data_len;
    }
    state->changed |= field;
    state->owed |= field;
}

TcpAccecnVerdict idemip_tcp_accecn_syn(TcpPcbAccecn *state, uint8_t ace, uint8_t ecn)
{
    const embed_bool classic = (embed_bool)(ace == ACCECN_ACE_CLASSIC_SYN);
    const embed_bool none = (embed_bool)(ace == ACCECN_ACE_NONE);
    // Sec 3.1.5: a host "MUST feed back the IP-ECN field on the latest valid SYN or acceptable SYN/ACK to arrive".
    state->ecn = ecn;
    if (accecn_mixed(state, classic, (embed_bool)(!classic && !none)))
    {
        return IDEMIP_TCP_ACCECN_RESET;
    }
    if (state->mode != (uint8_t)IDEMIP_TCP_ACCECN_MODE_NONE)
    {
        // A server in the AccECN mode "MUST NOT set ECT on any packet for the rest of the connection" after a SYN with
        // (0,0,0). RFC 3168 sec 6.1.1 has the same for the Classic mode, as a SHOULD.
        if (none)
        {
            state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_NO_ECT;
        }
        return IDEMIP_TCP_ACCECN_TAKEN;
    }
    if (none)
    {
        state->mode = (uint8_t)IDEMIP_TCP_ACCECN_MODE_NOT_ECN;
    }
    else if (classic)
    {
        state->mode = (uint8_t)IDEMIP_TCP_ACCECN_MODE_CLASSIC;
    }
    else
    {
        // Sec 3.1.3 has a combination with no row in Table 2 negotiate AccECN too. A CE mark on the SYN does not move
        // r.cep, because the SYN,ACK has it.
        accecn_start(state);
    }
    return IDEMIP_TCP_ACCECN_TAKEN;
}

TcpAccecnVerdict idemip_tcp_accecn_syn_ack(TcpPcbAccecn *state, uint8_t ace, uint8_t ecn, uint16_t data_len)
{
    const embed_bool classic = (embed_bool)(ace == ACCECN_ACE_CLASSIC_SYN_ACK);
    const embed_bool none = (embed_bool)(ace == ACCECN_ACE_NONE || ace == ACCECN_ACE_BROKEN);
    const embed_bool first = (embed_bool)(state->mode == (uint8_t)IDEMIP_TCP_ACCECN_MODE_NONE);
    TcpAccecnVerdict verdict = IDEMIP_TCP_ACCECN_TAKEN;
    state->ecn = ecn;
    if (accecn_mixed(state, classic, (embed_bool)(!classic && !none)))
    {
        return IDEMIP_TCP_ACCECN_RESET;
    }
    if (first && none)
    {
        state->mode = (uint8_t)IDEMIP_TCP_ACCECN_MODE_NOT_ECN;
    }
    else if (first && classic)
    {
        state->mode = (uint8_t)IDEMIP_TCP_ACCECN_MODE_CLASSIC;
    }
    else if (first)
    {
        accecn_start(state);
        accecn_count_octets(state, ecn, data_len);
        // Sec 3.2.2.3: the SYN went out as Not-ECT, and "the Not-ECT codepoint changes" is an invalid transition. The
        // client then "is advised to send non-ECN-capable packets", and still answers CE.
        if (ace != ACCECN_ACE_NOT_ECT && ace != ACCECN_ACE_RESERVED)
        {
            state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_NO_ECT;
        }
        if (ace == ACCECN_ACE_CE)
        {
            verdict = IDEMIP_TCP_ACCECN_CE;
        }
    }
    if (state->mode != (uint8_t)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return verdict;
    }
    state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_ACK_SYN_ACK;
    if (ecn == (uint8_t)IDEMIP_ECN_CE && (state->bits & IDEMIP_TCP_ACCECN_SYN_ACK_CE) == 0u)
    {
        state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_SYN_ACK_CE;
        state->r_cep++;
    }
    return verdict;
}

void idemip_tcp_accecn_cookie(TcpPcbAccecn *state)
{
    accecn_start(state);
    state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_SAW_ACCECN;
}

void idemip_tcp_accecn_received(TcpPcbAccecn *state, uint8_t ecn, uint16_t data_len, embed_bool waiting)
{
    if (state->mode != (uint8_t)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return;
    }
    accecn_count_octets(state, ecn, data_len);
    if (ecn != (uint8_t)IDEMIP_ECN_CE)
    {
        state->bits &= (uint16_t)~IDEMIP_TCP_ACCECN_LAST_CE;
        return;
    }
    state->r_cep++;
    // Sec 3.2.2.5.1, Increment-Triggered. The count stops at the limit, because the ACK then goes.
    const uint8_t limit = waiting ? (uint8_t)ACCECN_MARKS_WAITING : (uint8_t)ACCECN_MARKS_IDLE;
    if (state->marks < limit)
    {
        state->marks++;
    }
    // Change-Triggered: "whenever a data packet marked CE arrives after the previous packet was not CE".
    const embed_bool change = (embed_bool)(data_len != 0u && (state->bits & IDEMIP_TCP_ACCECN_LAST_CE) == 0u);
    if (change || state->marks >= limit)
    {
        state->ack_now = EMBED_TRUE;
    }
    state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_LAST_CE;
}

// Sec 3.2.3.2.4: the option of the first segments has an EE0B and an EE1B that are not zero. A zero shows a path that
// clears the option, and this end then reads none. @return whether this end reads the option of @p args.
static embed_bool accecn_reads_option(TcpPcbAccecn *state, const TcpAccecnAckArgs *args)
{
    if (args->zeroed)
    {
        state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_OPT_DEAF;
    }
    return (embed_bool)(args->option && (state->bits & IDEMIP_TCP_ACCECN_OPT_DEAF) == 0u);
}

// Sec 3.2.2.1 Table 4, the ACK of the SYN,ACK.
static embed_bool accecn_handshake_ack(TcpPcbAccecn *state, uint8_t ace)
{
    if (ace == ACCECN_ACE_NONE)
    {
        // Note 1: "for the rest of the connection the Server MUST NOT set ECT on outgoing packets and MUST NOT respond
        // to AccECN feedback."
        state->bits |= (uint16_t)(IDEMIP_TCP_ACCECN_NO_ECT | IDEMIP_TCP_ACCECN_DEAF);
        return EMBED_FALSE;
    }
    if (ace > ACCECN_ACE_NOT_ECT && ace <= ACCECN_ACE_CE && ace != ACCECN_ACE_RESERVED)
    {
        // Sec 3.2.2.3: the SYN,ACK went out as Not-ECT, and it came to the client with another codepoint.
        state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_NO_ECT;
    }
    if (ace != ACCECN_ACE_CE)
    {
        return EMBED_FALSE;
    }
    state->s_cep++;
    return EMBED_TRUE;
}

embed_bool idemip_tcp_accecn_feedback(TcpPcbAccecn *state, const TcpAccecnAckArgs *args)
{
    if (state->mode != (uint8_t)IDEMIP_TCP_ACCECN_MODE_ON || (state->bits & IDEMIP_TCP_ACCECN_DEAF) != 0u)
    {
        return EMBED_FALSE;
    }
    // Appendix A.1: "if ((newlyAckedB > 0) || (newlyAckedT > 0))". Any other ACK can be one that a later ACK
    // superseded. Explicit cast reads a distance between two timestamps as signed (RFC 7323 sec 5.2).
    const embed_bool newer = (embed_bool)(args->ts && (int32_t)(args->tsval - state->s_tsval) > 0);
    if (!args->handshake && !args->later && args->acked == 0u && !newer)
    {
        return EMBED_FALSE;
    }
    if (args->ts)
    {
        state->s_tsval = args->tsval;
    }
    const embed_bool reads = accecn_reads_option(state, args);
    if (args->handshake)
    {
        return accecn_handshake_ack(state, args->ace);
    }
    // Appendix A.2.1: the least increment that the three bits allow, and then the most that the packets allow with the
    // same three bits.
    // Explicit cast widens the field, so the subtraction wraps as unsigned.
    const uint32_t least = ((uint32_t)args->ace - state->s_cep) & IDEMIP_TCP_ACE_MASK;
    const uint32_t mss = args->mss;
    const uint32_t packets = (mss != 0u) ? (args->acked / mss) : 0u;
    uint32_t marks = least;
    if (packets > least)
    {
        marks = packets - ((packets - least) & IDEMIP_TCP_ACE_MASK);
    }
    // An option with no ECEB field says that the counter did not change, while no option had it (sec 3.2.3.3).
    const embed_bool has_ceb = (embed_bool)(reads && (args->fields & IDEMIP_TCP_ACCECN_CEB) != 0u);
    const uint32_t octets = has_ceb ? ((args->ceb - state->s_ceb) & ACCECN_BYTES_MASK) : 0u;
    if (has_ceb || (reads && state->s_ceb == 0u))
    {
        // Appendix A.2.2, with SAFETY_FACTOR 2: the least increment is right where the octets fit in that many packets,
        // and would make the larger count of packets less than half of a segment each.
        if (octets <= mss * least && (2u * octets) < mss * marks)
        {
            marks = least;
        }
        // Sec 3.2.3.2.5: octets with CE and no packet with CE come from a path that changes the feedback, and the
        // sender "MUST disable sending ECN-capable packets for the remainder of the half-connection".
        if (octets != 0u && marks == 0u)
        {
            state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_NO_ECT;
        }
    }
    // Explicit cast narrows the count to its 8 bits, which wrap.
    state->s_cep = (uint8_t)(state->s_cep + marks);
    state->s_ceb += octets;
    return (embed_bool)(marks != 0u || octets != 0u);
}

uint8_t idemip_tcp_accecn_reflect(uint8_t ecn)
{
    // Not-ECT, ECT(1), ECT(0) and CE, by the values of RFC 3168 sec 5.
    static const uint8_t ace[4] = {ACCECN_ACE_NOT_ECT, 3u, 4u, ACCECN_ACE_CE};
    return ace[ecn & IDEMIP_ECN_MASK];
}

uint8_t idemip_tcp_accecn_ace(const TcpPcbAccecn *state)
{
    if (state->mode != (uint8_t)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return 0u;
    }
    if ((state->bits & IDEMIP_TCP_ACCECN_ACK_SYN_ACK) != 0u)
    {
        return idemip_tcp_accecn_reflect(state->ecn);
    }
    // Explicit cast narrows a value of three bits.
    return (uint8_t)(state->r_cep & IDEMIP_TCP_ACE_MASK);
}

uint8_t idemip_tcp_accecn_syn_ack_ace(TcpPcbAccecn *state)
{
    if (state->mode != (uint8_t)IDEMIP_TCP_ACCECN_MODE_ON)
    {
        return 0u;
    }
    if (state->syn_acks == ACCECN_SYN_ACKS_WITH_FLAGS)
    {
        // Sec 3.1.5: a server that sent (0,0,0) sets no ECT after it.
        state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_NO_ECT;
        return ACCECN_ACE_NONE;
    }
    state->syn_acks++;
    return idemip_tcp_accecn_reflect(state->ecn);
}

// Whether the option goes to test the path, by sec 3.2.3.2.1: "in the first ACK at the end of the three-way handshake"
// and "on the first data segment it sends". It then has all three counters, so that the peer can see the initial
// values.
static embed_bool accecn_tests_path(const TcpPcbAccecn *state, const TcpAccecnSegArgs *seg)
{
    if (seg->syn || (state->bits & IDEMIP_TCP_ACCECN_ACK_SYN_ACK) != 0u)
    {
        return EMBED_TRUE;
    }
    return (embed_bool)(seg->len != 0u && (state->bits & IDEMIP_TCP_ACCECN_OPT_DATA) == 0u);
}

embed_bool idemip_tcp_accecn_option_owed(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg)
{
    if (state->mode != (uint8_t)IDEMIP_TCP_ACCECN_MODE_ON || (state->bits & IDEMIP_TCP_ACCECN_OPT_MUTE) != 0u)
    {
        return EMBED_FALSE;
    }
    if (seg->syn)
    {
        return (embed_bool)(state->syn_acks == 1u);
    }
    if (!seg->fresh)
    {
        // Sec 3.2.3.2.2: "If the TCP Client detects that the first data segment it sent with an AccECN Option was
        // lost", it "SHOULD fall back to no AccECN Option on the retransmission". Explicit casts read distances in the
        // sequence space as signed.
        if ((state->bits & IDEMIP_TCP_ACCECN_OPT_DATA) != 0u && (int32_t)(state->opt_end - seg->snd_una) > 0 &&
            (int32_t)(state->opt_end - seg->seq) > 0)
        {
            state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_OPT_MUTE;
        }
        return EMBED_FALSE;
    }
    return (embed_bool)(state->owed != 0u || accecn_tests_path(state, seg));
}

// The fields of @p order from the first one to the last one that @p fields names.
static uint8_t accecn_reach(const uint8_t *order, uint8_t fields)
{
    uint8_t count = 0u;
    for (uint8_t at = 0u; at < ACCECN_FIELDS; at++)
    {
        if ((order[at] & fields) != 0u)
        {
            count = (uint8_t)(at + 1u);
        }
    }
    return count;
}

uint8_t idemip_tcp_accecn_option_plan(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg)
{
    if (seg->space < IDEMIP_TCP_OPT_LEN_MIN)
    {
        return 0u;
    }
    const uint8_t room = (uint8_t)((seg->space - IDEMIP_TCP_OPT_LEN_MIN) / IDEMIP_TCP_OPT_ACCECN_FIELD);
    const uint8_t wanted = accecn_tests_path(state, seg)
                               ? (uint8_t)(IDEMIP_TCP_ACCECN_E0B | IDEMIP_TCP_ACCECN_CEB | IDEMIP_TCP_ACCECN_E1B)
                               : state->changed;
    // AccECN1 is the shorter one where ECT(1) came and ECT(0) did not. The other order goes only where the first one
    // cannot have each new counter.
    const uint8_t ends = (uint8_t)(wanted & (IDEMIP_TCP_ACCECN_E0B | IDEMIP_TCP_ACCECN_E1B));
    const uint8_t best = (ends == IDEMIP_TCP_ACCECN_E1B) ? 1u : 0u;
    for (uint8_t turn = 0u; turn < 2u; turn++)
    {
        const uint8_t which = best ^ turn;
        const uint8_t *const order = accecn_order[which];
        const uint8_t reach = accecn_reach(order, wanted);
        const uint8_t count = (reach < room) ? reach : room;
        if (count < accecn_reach(order, state->owed))
        {
            continue;
        }
        for (uint8_t at = 0u; at < count; at++)
        {
            state->owed &= (uint8_t)~order[at];
        }
        if (seg->len != 0u && (state->bits & IDEMIP_TCP_ACCECN_OPT_DATA) == 0u)
        {
            state->bits |= (uint16_t)IDEMIP_TCP_ACCECN_OPT_DATA;
            state->opt_end = seg->seq + seg->len;
        }
        state->kind = (which != 0u) ? (uint8_t)IDEMIP_TCP_OPT_ACCECN1 : (uint8_t)IDEMIP_TCP_OPT_ACCECN0;
        return (uint8_t)(IDEMIP_TCP_OPT_LEN_MIN + (count * IDEMIP_TCP_OPT_ACCECN_FIELD));
    }
    return 0u;
}

void idemip_tcp_accecn_option_put(const TcpPcbAccecn *state, uint8_t *at, uint8_t kind, uint8_t len)
{
    const uint8_t *const order = accecn_order[(kind == (uint8_t)IDEMIP_TCP_OPT_ACCECN1) ? 1u : 0u];
    const uint8_t count = (uint8_t)((len - IDEMIP_TCP_OPT_LEN_MIN) / IDEMIP_TCP_OPT_ACCECN_FIELD);
    at[IDEMIP_TCP_OPT_OFF_KIND] = kind;
    at[IDEMIP_TCP_OPT_OFF_LEN] = len;
    uint8_t *field = at + IDEMIP_TCP_OPT_OFF_DATA;
    for (uint8_t index = 0u; index < count; index++)
    {
        uint32_t value = state->r_e0b;
        if (order[index] == IDEMIP_TCP_ACCECN_CEB)
        {
            value = state->r_ceb;
        }
        else if (order[index] == IDEMIP_TCP_ACCECN_E1B)
        {
            value = state->r_e1b;
        }
        // Explicit casts narrow the 24 bits of a field, in network order.
        field[0] = (uint8_t)(value >> 16);
        idemip_wr16(field + 1, (uint16_t)value);
        field += IDEMIP_TCP_OPT_ACCECN_FIELD;
    }
}

void idemip_tcp_accecn_sent(TcpPcbAccecn *state)
{
    state->marks = 0u;
    state->ack_now = EMBED_FALSE;
    state->bits &= (uint16_t)~IDEMIP_TCP_ACCECN_ACK_SYN_ACK;
}

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN
