// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file tcp_accecn.h
 * @brief Accurate ECN feedback for TCP (RFC 9768), which updates RFC 3168.
 *
 * RFC 3168 gives a sender one congestion signal in a round trip. AccECN counts each CE packet, and sends the low three
 * bits of the count in the AE, CWR and ECE flags of each segment (sec 3.2.2). The AccECN Option can add the counts of
 * payload octets (sec 3.2.3).
 *
 * A connection asks for it with @ref TcpPcbOptArgs::ecn, and a listener takes it with @ref TcpPcbListenArgs::ecn. A
 * peer that has RFC 3168 alone gets RFC 3168, by Table 2 of sec 3.1.2. TcpIn, TcpOut and Dispatch call this table. Each
 * segment of such a connection goes through TcpOut.ecn before TcpOut.build.
 *
 * These parts are for the caller:
 *   - Sec 3.1.4.1 has an initiator remember a path on which the SYN with the three flags had no answer. The caller
 *     knows it from @ref TcpPcbCtl::nrtx, and can open the next connection with ecn off.
 *   - Sec 3.2.2.3 suggests a check for CE marks on all packets of the first round trips, and gives no rule for it.
 *     @ref TcpPcbAccecn::s_cep has the count for one.
 *
 * The state is a @ref TcpPcbAccecn, in the control block of the connection. The table holds nothing.
 */

#ifndef IDEMIP_TCP_ACCECN_H
#define IDEMIP_TCP_ACCECN_H

#include "src/idemip_config.h" // the entry point: the enable gate below, and the widths

#if IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN

#include "src/tcp/tcp_pcb.h" // TcpPcbAccecn

EMBED_BEGIN_DECLS

/**
 * @name The three flags as one field
 *
 * RFC 9768 sec 3.2.2 has the "ACE" field at the bits of AE, CWR and ECE, with ECE as the least significant one.
 * @{
 */
#define IDEMIP_TCP_ACE_SHIFT 6u
#define IDEMIP_TCP_ACE_MASK 7u
/** @brief The three flags of a control-bit word, as a number from 0 to 7. */
#define IDEMIP_TCP_ACE_OF(flags_) ((uint8_t)(((flags_) >> IDEMIP_TCP_ACE_SHIFT) & IDEMIP_TCP_ACE_MASK))
/** @brief The control bits of a number from 0 to 7. */
#define IDEMIP_TCP_ACE_FLAGS(ace_) ((uint16_t)(((uint32_t)(ace_) & IDEMIP_TCP_ACE_MASK) << IDEMIP_TCP_ACE_SHIFT))
/** @} */

/** @brief What a SYN or a SYN,ACK asks of the connection. */
typedef enum
{
    IDEMIP_TCP_ACCECN_TAKEN = 0, ///< nothing more
    IDEMIP_TCP_ACCECN_CE,        ///< the peer got the SYN with a CE mark, which is congestion
    IDEMIP_TCP_ACCECN_RESET,     ///< sec 3.1.5: the handshake has both kinds of ECN, so the connection ends
} TcpAccecnVerdict;

/**
 * @brief The feedback of one acknowledgment.
 *
 * @var TcpAccecnAckArgs::acked     octets that it acknowledges for the first time, the ones of SACK included
 * @var TcpAccecnAckArgs::tsval     its TSval, read with @ref TcpAccecnAckArgs::ts
 * @var TcpAccecnAckArgs::ceb       the ECEB field of its AccECN Option
 * @var TcpAccecnAckArgs::mss       the segment size of the sender, for the estimate of sec 3.2.2.5.2
 * @var TcpAccecnAckArgs::ace       its ACE field
 * @var TcpAccecnAckArgs::fields    the IDEMIP_TCP_ACCECN_ fields that its option has
 * @var TcpAccecnAckArgs::later     SND.UNA went up, so no later ACK came before this one
 * @var TcpAccecnAckArgs::zeroed    it ends SYN-RECEIVED, and an EE0B or EE1B field of its option is zero
 * @var TcpAccecnAckArgs::option    it has an AccECN Option
 * @var TcpAccecnAckArgs::ts        it has a timestamp, and the connection uses them
 * @var TcpAccecnAckArgs::handshake it is a pure ACK with no SACK block that ends SYN-RECEIVED, so sec 3.2.2.1 has Table
 * 4 for its ACE field
 */
typedef struct
{
    uint32_t acked;
    uint32_t tsval;
    uint32_t ceb;
    uint16_t mss;
    uint8_t ace;
    uint8_t fields;
    embed_bool later;
    embed_bool zeroed;
    embed_bool option;
    embed_bool ts;
    embed_bool handshake;
} TcpAccecnAckArgs;

/**
 * @brief What a segment that goes out has.
 *
 * @var TcpAccecnSegArgs::seq     its sequence number
 * @var TcpAccecnSegArgs::snd_una SND.UNA
 * @var TcpAccecnSegArgs::len     its data octets
 * @var TcpAccecnSegArgs::space   the option octets that are free in it
 * @var TcpAccecnSegArgs::syn     it is a SYN,ACK
 * @var TcpAccecnSegArgs::fresh   its data was not sent before. A segment with no data counts as fresh.
 */
typedef struct
{
    uint32_t seq;
    uint32_t snd_una;
    uint16_t len;
    uint8_t space;
    embed_bool syn;
    embed_bool fresh;
} TcpAccecnSegArgs;

/** @brief Dispatch table. A caller finds an entry by its offset, and the line below asserts the layout. */
typedef struct
{
    TcpAccecnVerdict (*syn)(TcpPcbAccecn *state, uint8_t ace, uint8_t ecn);
    TcpAccecnVerdict (*syn_ack)(TcpPcbAccecn *state, uint8_t ace, uint8_t ecn, uint16_t data_len);
    void (*cookie)(TcpPcbAccecn *state);
    void (*received)(TcpPcbAccecn *state, uint8_t ecn, uint16_t data_len, embed_bool waiting);
    embed_bool (*feedback)(TcpPcbAccecn *state, const TcpAccecnAckArgs *args);
    uint8_t (*reflect)(uint8_t ecn);
    uint8_t (*ace)(const TcpPcbAccecn *state);
    uint8_t (*syn_ack_ace)(TcpPcbAccecn *state);
    embed_bool (*option_owed)(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);
    uint8_t (*option_plan)(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);
    void (*option_put)(const TcpPcbAccecn *state, uint8_t *at, uint8_t kind, uint8_t len);
    void (*sent)(TcpPcbAccecn *state);
} TcpAccecnNs;
EMBED_TABLE_LAYOUT(TcpAccecnNs, syn, syn_ack, cookie, received, feedback, reflect, ace, syn_ack_ace, option_owed,
                   option_plan, option_put, sent);

/**
 * @brief Take a SYN. The first one sets the mode by Table 2 of sec 3.1.2, and a later one of the same handshake does
 * not change it (sec 3.1.5).
 *
 * @param state the state of the connection
 * @param ace   the three flags of the SYN
 * @param ecn   the ECN field of its IP header, which the SYN,ACK reflects
 */
TcpAccecnVerdict idemip_tcp_accecn_syn(TcpPcbAccecn *state, uint8_t ace, uint8_t ecn);

/** @brief Take a SYN,ACK, by the same two rules. @p data_len is its payload, which sec 3.2 has the counters include. */
TcpAccecnVerdict idemip_tcp_accecn_syn_ack(TcpPcbAccecn *state, uint8_t ace, uint8_t ecn, uint16_t data_len);

/** @brief Enter the AccECN mode at the ACK of a SYN cookie, whose ACE field is 2 to 7 (sec 5.1). */
void idemip_tcp_accecn_cookie(TcpPcbAccecn *state);

/**
 * @brief Count one acceptable packet that is no SYN (sec 3.2), and find whether it must have an ACK now
 * (sec 3.2.2.5.1), which @ref TcpPcbAccecn::ack_now then says.
 *
 * @param state    the state of the connection
 * @param ecn      the ECN field of its IP header
 * @param data_len its payload octets
 * @param waiting  received data still waits for an acknowledgment, that of this packet included
 */
void idemip_tcp_accecn_received(TcpPcbAccecn *state, uint8_t ecn, uint16_t data_len, embed_bool waiting);

/**
 * @brief Read the feedback of an ACK into the counters of the sender.
 *
 * @return True where it has a CE mark that the sender must answer as RFC 3168 sec 6.1.2 answers an ECN-Echo.
 */
embed_bool idemip_tcp_accecn_feedback(TcpPcbAccecn *state, const TcpAccecnAckArgs *args);

/** @brief The ACE value that reflects an ECN field in the handshake, from Tables 2 and 3. */
uint8_t idemip_tcp_accecn_reflect(uint8_t ecn);

/** @brief The ACE value of a pure ACK that goes out now. */
uint8_t idemip_tcp_accecn_ace(const TcpPcbAccecn *state);

/** @brief The ACE value of a SYN,ACK that goes out now, with the fallback of sec 3.2.3.2.2. */
uint8_t idemip_tcp_accecn_syn_ack_ace(TcpPcbAccecn *state);

/** @brief Whether this segment has a reason for the option, for which a third SACK block gives way (sec 3.2.3.3). */
embed_bool idemip_tcp_accecn_option_owed(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);

/**
 * @brief Choose the option of a segment, once option_owed is true.
 *
 * @return Its Length, 2, 5, 8 or 11, with the Kind in @ref TcpPcbAccecn::kind. Zero where the fields that must be in it
 *         do not fit.
 */
uint8_t idemip_tcp_accecn_option_plan(TcpPcbAccecn *state, const TcpAccecnSegArgs *seg);

/** @brief Write an option of @p kind and @p len at @p at, with the counters as they are now. */
void idemip_tcp_accecn_option_put(const TcpPcbAccecn *state, uint8_t *at, uint8_t kind, uint8_t len);

/** @brief A segment with ACK went out, so no CE mark waits for one, and the handshake encoding ends. */
void idemip_tcp_accecn_sent(TcpPcbAccecn *state);

EMBED_TABLE_STORAGE TcpAccecnNs tcp_accecn EMBED_UNUSED = {
    .syn = idemip_tcp_accecn_syn,
    .syn_ack = idemip_tcp_accecn_syn_ack,
    .cookie = idemip_tcp_accecn_cookie,
    .received = idemip_tcp_accecn_received,
    .feedback = idemip_tcp_accecn_feedback,
    .reflect = idemip_tcp_accecn_reflect,
    .ace = idemip_tcp_accecn_ace,
    .syn_ack_ace = idemip_tcp_accecn_syn_ack_ace,
    .option_owed = idemip_tcp_accecn_option_owed,
    .option_plan = idemip_tcp_accecn_option_plan,
    .option_put = idemip_tcp_accecn_option_put,
    .sent = idemip_tcp_accecn_sent,
};

EMBED_END_DECLS

#endif // IDEMIP_ENABLE_TCP && IDEMIP_ENABLE_TCP_ACCECN

#endif // IDEMIP_TCP_ACCECN_H
