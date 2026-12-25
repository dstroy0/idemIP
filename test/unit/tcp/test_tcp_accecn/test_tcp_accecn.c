// idemIP v0.3.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for Accurate ECN feedback (RFC 9768). The first cases give the table each row of the RFC tables and each
// worked example of its Appendix A. The others put two ends of a connection against each other, segment by segment, and
// take a SYN cookie through dispatch.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/tcp/tcp_in.h"

#include "src/checksum.h"
#include "src/core/dispatch.h"
#include "src/ethernet/ethernet_defines.h"
#include "src/ip/ipv4.h"
#include "src/tcp/tcp.h"
#include "src/tcp/tcp_defines.h"
#include "src/tcp/tcp_out.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

#define NOT_ECT ((uint8_t)IDEMIP_ECN_NOT_ECT)
#define ECT0 ((uint8_t)IDEMIP_ECN_ECT0)
#define ECT1 ((uint8_t)IDEMIP_ECN_ECT1)
#define CE ((uint8_t)IDEMIP_ECN_CE)
#define MSS 1000u

// RFC 5737 sec 3 has these addresses for documentation.
#define SERVER_IP4 0xC0000201u
#define CLIENT_IP4 0xC0000209u
static const uint8_t g_server_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
static const uint8_t g_client_mac[IDEMIP_MAC_LEN] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x09};
static const uint8_t g_isn_key[IDEMIP_TCP_ISN_SECRET_BYTES] = {0x5Au};

// One end of a connection, with the borrows that it runs in.
typedef struct
{
    uint8_t *in;
    uint8_t *out;
    uint8_t ip[4];
    IdemIpTcpVars vars;
    TcpPcbCtl ctl;
    IdemIpTcpState state;
    uint16_t listener;
    uint16_t port;
} Host;

static Host client;
static Host server;
static uint8_t g_wire[2048];
static uint16_t g_len;
static uint8_t g_ecn;
static uint32_t g_act;
static TcpInReply g_reply;

static uint8_t *work;
static uint8_t *netif_mem;
static uint8_t *vlan_mem;
static uint8_t *ip4_addr_mem;
static uint8_t *tcp_pcb_mem;
static uint8_t *tcp_isn_mem;
static uint8_t *phy_mem;

static void host_init(Host *h, uint32_t ip, uint16_t port, uint32_t iss, IdemIpTcpState state)
{
    TcpIn.clear(h->in);
    TcpOut.clear(h->out);
    idemip_wr32(h->ip, ip);
    h->port = port;
    h->vars = (IdemIpTcpVars){0};
    h->ctl = (TcpPcbCtl){0};
    h->vars.iss = iss;
    h->vars.snd_una = iss;
    h->vars.snd_nxt = iss + 1u;
    h->vars.rcv_wnd = 60000u;
    h->ctl.flags = (uint16_t)IDEMIP_TCP_CTL_ECN_SETUP;
    h->ctl.mss = MSS;
    h->state = state;
    h->listener = (state == IDEMIP_TCP_STATE_LISTEN) ? 0u : IDEMIP_TCP_PCB_NONE;
}

void setUp(void)
{
    idemip_test_borrow(&client.in, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&client.out, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    idemip_test_borrow(&server.in, IDEMIP_TCP_IN_BORROW, idemip_owner_tcp_in);
    idemip_test_borrow(&server.out, IDEMIP_TCP_OUT_BORROW, idemip_owner_tcp_out);
    host_init(&client, CLIENT_IP4, 5000u, 100u, IDEMIP_TCP_STATE_SYN_SENT);
    host_init(&server, SERVER_IP4, 5001u, 9000u, IDEMIP_TCP_STATE_LISTEN);
}

void tearDown(void)
{
}

// --- the negotiation --------------------------------------------------------------

// Sec 3.1.2 Table 2, the server. Sec 3.1.3 has each combination with no row "as if the three flags had been set to
// (1,1,1)".
void test_the_first_syn_sets_the_mode_of_a_server(void)
{
    for (uint8_t ace = 0u; ace < 8u; ace++)
    {
        const uint8_t want = (ace == 0u)   ? IDEMIP_TCP_ACCECN_MODE_NOT_ECN
                             : (ace == 3u) ? IDEMIP_TCP_ACCECN_MODE_CLASSIC
                                           : IDEMIP_TCP_ACCECN_MODE_ON;
        TcpPcbAccecn st = {0};
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ACCECN_TAKEN, tcp_accecn.syn(&st, ace, CE));
        TEST_ASSERT_EQUAL_UINT8(want, st.mode);
        // Sec 3.2.2.2: a server "MUST NOT increment r.cep" for a CE mark on the SYN.
        TEST_ASSERT_EQUAL_UINT32((want == IDEMIP_TCP_ACCECN_MODE_ON) ? 5u : 0u, st.r_cep);
    }
}

// Sec 3.1.2 Table 2, the client. (1,0,1) is reserved, and sec 3.1.3 has it "as if it fed back that the IP-ECN field on
// the SYN had arrived unchanged". The SYN went out as Not-ECT, so each other codepoint that comes back shows a path
// that changes the field (sec 3.2.2.3), and this end then sends no ECT.
void test_the_first_syn_ack_sets_the_mode_of_a_client(void)
{
    static const struct
    {
        uint8_t mode;
        TcpAccecnVerdict verdict;
        embed_bool no_ect;
    } want[8] = {
        {IDEMIP_TCP_ACCECN_MODE_NOT_ECN, IDEMIP_TCP_ACCECN_TAKEN, EMBED_FALSE},
        {IDEMIP_TCP_ACCECN_MODE_CLASSIC, IDEMIP_TCP_ACCECN_TAKEN, EMBED_FALSE},
        {IDEMIP_TCP_ACCECN_MODE_ON, IDEMIP_TCP_ACCECN_TAKEN, EMBED_FALSE},
        {IDEMIP_TCP_ACCECN_MODE_ON, IDEMIP_TCP_ACCECN_TAKEN, EMBED_TRUE},
        {IDEMIP_TCP_ACCECN_MODE_ON, IDEMIP_TCP_ACCECN_TAKEN, EMBED_TRUE},
        {IDEMIP_TCP_ACCECN_MODE_ON, IDEMIP_TCP_ACCECN_TAKEN, EMBED_FALSE},
        // The client "MUST NOT increment s.cep", and "still triggers the congestion control actions".
        {IDEMIP_TCP_ACCECN_MODE_ON, IDEMIP_TCP_ACCECN_CE, EMBED_TRUE},
        {IDEMIP_TCP_ACCECN_MODE_NOT_ECN, IDEMIP_TCP_ACCECN_TAKEN, EMBED_FALSE},
    };
    for (uint8_t ace = 0u; ace < 8u; ace++)
    {
        TcpPcbAccecn st = {0};
        TEST_ASSERT_EQUAL_INT(want[ace].verdict, tcp_accecn.syn_ack(&st, ace, NOT_ECT, 0u));
        TEST_ASSERT_EQUAL_UINT8(want[ace].mode, st.mode);
        TEST_ASSERT_EQUAL_INT(want[ace].no_ect, (st.bits & IDEMIP_TCP_ACCECN_NO_ECT) != 0u);
        if (st.mode == IDEMIP_TCP_ACCECN_MODE_ON)
        {
            // Sec 3.2.1 has the initial values.
            TEST_ASSERT_EQUAL_UINT32(5u, st.r_cep);
            TEST_ASSERT_EQUAL_UINT32(0u, st.r_ceb);
            TEST_ASSERT_EQUAL_UINT32(1u, st.r_e0b);
            TEST_ASSERT_EQUAL_UINT32(1u, st.r_e1b);
            TEST_ASSERT_EQUAL_UINT32(5u, st.s_cep);
            TEST_ASSERT_EQUAL_UINT32(0u, st.s_ceb);
        }
    }
}

// Tables 2 and 3 have one encoding of the ECN field.
void test_the_handshake_encoding_reflects_each_codepoint(void)
{
    TEST_ASSERT_EQUAL_UINT8(2u, tcp_accecn.reflect(NOT_ECT));
    TEST_ASSERT_EQUAL_UINT8(3u, tcp_accecn.reflect(ECT1));
    TEST_ASSERT_EQUAL_UINT8(4u, tcp_accecn.reflect(ECT0));
    TEST_ASSERT_EQUAL_UINT8(6u, tcp_accecn.reflect(CE));
}

// Sec 3.1.5: an implementation "MUST NOT switch into a different feedback mode from the one it first entered", and
// "MUST reset the connection with a RST packet" where one handshake has a Classic SYN and a SYN for AccECN. The first
// pair can also come after a SYN with no ECN.
void test_a_later_syn_changes_no_mode_and_a_mixed_handshake_ends(void)
{
    for (uint8_t first = 0u; first < 8u; first++)
    {
        for (uint8_t later = 0u; later < 8u; later++)
        {
            const embed_bool mixed =
                (first == 3u && later != 3u && later != 0u) || (later == 3u && first != 3u && first != 0u);
            TcpPcbAccecn st = {0};
            (void)tcp_accecn.syn(&st, first, NOT_ECT);
            const uint8_t mode = st.mode;
            TEST_ASSERT_EQUAL_INT(mixed ? IDEMIP_TCP_ACCECN_RESET : IDEMIP_TCP_ACCECN_TAKEN,
                                  tcp_accecn.syn(&st, later, NOT_ECT));
            TEST_ASSERT_EQUAL_UINT8(mode, st.mode);
            // A server that got a SYN with (0,0,0) "MUST NOT set ECT on any packet for the rest of the connection".
            if (mode == IDEMIP_TCP_ACCECN_MODE_ON && !mixed)
            {
                TEST_ASSERT_EQUAL_INT(later == 0u, (st.bits & IDEMIP_TCP_ACCECN_NO_ECT) != 0u);
            }
        }
    }
    TcpPcbAccecn st = {0};
    (void)tcp_accecn.syn(&st, 0u, NOT_ECT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ACCECN_TAKEN, tcp_accecn.syn(&st, 3u, NOT_ECT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ACCECN_RESET, tcp_accecn.syn(&st, 7u, NOT_ECT));
}

// The same rule has "'Classic' ECN-setup SYN/ACK" and a SYN,ACK "agreeing to use AccECN feedback".
void test_a_later_syn_ack_changes_no_mode_and_a_mixed_handshake_ends(void)
{
    TcpPcbAccecn st = {0};
    (void)tcp_accecn.syn_ack(&st, 2u, NOT_ECT, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ACCECN_TAKEN, tcp_accecn.syn_ack(&st, 0u, ECT0, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_ACCECN_MODE_ON, st.mode);
    TEST_ASSERT_EQUAL_UINT8(ECT0, st.ecn);
    TEST_ASSERT_TRUE_MESSAGE((st.bits & IDEMIP_TCP_ACCECN_NO_ECT) == 0u, "sec 3.1.5 has that rule for a server alone");
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_ACCECN_RESET, tcp_accecn.syn_ack(&st, 1u, NOT_ECT, 0u));
}

// Sec 3.2.2.2: a client "MUST increment r.cep, but no more than once no matter how many CE-marked SYN/ACKs it
// receives".
void test_ce_on_the_syn_ack_counts_one_time(void)
{
    TcpPcbAccecn st = {0};
    (void)tcp_accecn.syn_ack(&st, 2u, CE, 0u);
    TEST_ASSERT_EQUAL_UINT32(6u, st.r_cep);
    TEST_ASSERT_EQUAL_UINT8(6u, tcp_accecn.ace(&st));
    (void)tcp_accecn.syn_ack(&st, 2u, CE, 0u);
    TEST_ASSERT_EQUAL_UINT32(6u, st.r_cep);
    TcpPcbAccecn late = {0};
    (void)tcp_accecn.syn_ack(&late, 2u, NOT_ECT, 0u);
    (void)tcp_accecn.syn_ack(&late, 2u, CE, 0u);
    TEST_ASSERT_EQUAL_UINT32(6u, late.r_cep);
    // Sec 3.2 leaves out the payload of a SYN alone, so the one of a SYN,ACK counts.
    TcpPcbAccecn data = {0};
    (void)tcp_accecn.syn_ack(&data, 2u, CE, 10u);
    TEST_ASSERT_EQUAL_UINT32(10u, data.r_ceb);
}

// --- the receiver -----------------------------------------------------------------

static TcpPcbAccecn accecn_on(void)
{
    TcpPcbAccecn st = {0};
    (void)tcp_accecn.syn(&st, 7u, NOT_ECT);
    return st;
}

// Sec 3.2: each CE packet counts, with data or without, and the payload counts by its codepoint. The ACE field has the
// low three bits, so eight marks bring it back.
void test_the_receiver_counts_packets_and_octets(void)
{
    TcpPcbAccecn st = accecn_on();
    tcp_accecn.received(&st, NOT_ECT, 100u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(0u, st.changed);
    tcp_accecn.received(&st, ECT0, 100u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_ACCECN_E0B, st.changed);
    tcp_accecn.received(&st, ECT1, 30u, EMBED_TRUE);
    tcp_accecn.received(&st, CE, 7u, EMBED_TRUE);
    tcp_accecn.received(&st, CE, 0u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT32(101u, st.r_e0b);
    TEST_ASSERT_EQUAL_UINT32(31u, st.r_e1b);
    TEST_ASSERT_EQUAL_UINT32(7u, st.r_ceb);
    TEST_ASSERT_EQUAL_UINT32(7u, st.r_cep);
    TEST_ASSERT_EQUAL_UINT8(7u, tcp_accecn.ace(&st));
    tcp_accecn.received(&st, CE, 0u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8(0u, tcp_accecn.ace(&st));
    // The payload of no octets changes no byte counter.
    TcpPcbAccecn bare = accecn_on();
    tcp_accecn.received(&bare, ECT0, 0u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_UINT8(0u, bare.owed);
    // A connection without AccECN counts nothing.
    TcpPcbAccecn off = {0};
    tcp_accecn.received(&off, CE, 7u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT32(0u, off.r_cep);
    TEST_ASSERT_FALSE(off.ack_now);
}

// Sec 3.2.2.5.1, Change-Triggered: "a data packet marked CE arrives after the previous packet was not CE". The packet
// before can have no data.
void test_the_first_ce_data_packet_of_a_run_draws_an_ack(void)
{
    TcpPcbAccecn st = accecn_on();
    tcp_accecn.received(&st, ECT0, 100u, EMBED_TRUE);
    TEST_ASSERT_FALSE(st.ack_now);
    tcp_accecn.received(&st, CE, 100u, EMBED_TRUE);
    TEST_ASSERT_TRUE(st.ack_now);
    tcp_accecn.sent(&st);
    TEST_ASSERT_FALSE(st.ack_now);
    tcp_accecn.received(&st, CE, 100u, EMBED_TRUE);
    TEST_ASSERT_FALSE_MESSAGE(st.ack_now, "one mark in a run drew an ACK");
    tcp_accecn.received(&st, NOT_ECT, 0u, EMBED_TRUE);
    TEST_ASSERT_FALSE(st.ack_now);
    tcp_accecn.sent(&st);
    tcp_accecn.received(&st, CE, 100u, EMBED_TRUE);
    TEST_ASSERT_TRUE(st.ack_now);
}

// Increment-Triggered: "If there is unacknowledged data at the receiver, 'n' SHOULD be 2. If there is no unacknowledged
// data at the receiver, 'n' SHOULD be 3 and MUST be no less than 3."
void test_a_number_of_ce_marks_draws_an_ack(void)
{
    TcpPcbAccecn st = accecn_on();
    for (int round = 0; round < 3; round++)
    {
        tcp_accecn.received(&st, CE, 0u, EMBED_FALSE);
        tcp_accecn.received(&st, CE, 0u, EMBED_FALSE);
        TEST_ASSERT_FALSE(st.ack_now);
        tcp_accecn.received(&st, CE, 0u, EMBED_FALSE);
        TEST_ASSERT_TRUE(st.ack_now);
        tcp_accecn.sent(&st);
    }
    tcp_accecn.received(&st, CE, 0u, EMBED_TRUE);
    TEST_ASSERT_FALSE(st.ack_now);
    tcp_accecn.received(&st, CE, 0u, EMBED_TRUE);
    TEST_ASSERT_TRUE(st.ack_now);
    // The ACK of a batch goes later, and still owes one ACK.
    tcp_accecn.received(&st, CE, 0u, EMBED_TRUE);
    TEST_ASSERT_TRUE(st.ack_now);
    TEST_ASSERT_EQUAL_UINT8(2u, st.marks);
}

// --- the sender -------------------------------------------------------------------

// The s_cep of a new sender after one ACK whose ACE field went up by @p ce, over @p packets segments. With @p option it
// also has an ECEB field of @p ceb.
static uint32_t cep_after(uint8_t ce, uint32_t packets, uint16_t mss, embed_bool option, uint32_t ceb)
{
    TcpPcbAccecn st = accecn_on();
    const TcpAccecnAckArgs args = {.acked = packets * mss,
                                   .ceb = ceb,
                                   .mss = mss,
                                   .ace = (uint8_t)((5u + ce) & 7u),
                                   .fields = option ? (uint8_t)(IDEMIP_TCP_ACCECN_E0B | IDEMIP_TCP_ACCECN_CEB) : 0u,
                                   .option = option};
    const embed_bool marked = tcp_accecn.feedback(&st, &args);
    TEST_ASSERT_EQUAL_INT(st.s_cep != 5u || st.s_ceb != 0u, marked);
    return st.s_cep - 5u;
}

// Appendix A.2.1 has the two examples: 9 packets with an increment of 2 are 2 marks, and 10 packets are 10. An
// increment past the packets stays, as sec 3.2.2.5.2 has the sender "consider the ACE counter to be correct".
void test_the_ace_field_wraps_by_the_safest_likely_case(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u, cep_after(2u, 9u, MSS, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_UINT32(10u, cep_after(2u, 10u, MSS, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_UINT32(0u, cep_after(0u, 1u, MSS, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_UINT32(0u, cep_after(0u, 7u, MSS, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_UINT32(8u, cep_after(0u, 8u, MSS, EMBED_FALSE, 0u));
    TEST_ASSERT_EQUAL_UINT32(7u, cep_after(7u, 1u, MSS, EMBED_FALSE, 0u));
    // With no MSS there is no estimate of the packets, and the three bits stand alone.
    TcpPcbAccecn st = accecn_on();
    const TcpAccecnAckArgs args = {.acked = 9000u, .ace = 6u};
    TEST_ASSERT_TRUE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_EQUAL_UINT32(6u, st.s_cep);
}

// Appendix A.2.2 has these three examples, "assuming MSS=1460".
void test_the_option_settles_whether_the_ace_field_wrapped(void)
{
    TEST_ASSERT_EQUAL_UINT32(8u, cep_after(0u, 8u, 1460u, EMBED_TRUE, 1460u));
    TEST_ASSERT_EQUAL_UINT32(2u, cep_after(2u, 10u, 1460u, EMBED_TRUE, 1460u));
    TEST_ASSERT_EQUAL_UINT32(7u, cep_after(7u, 15u, 1460u, EMBED_TRUE, 10200u));
    // No CE octets in the option: nothing wrapped.
    TEST_ASSERT_EQUAL_UINT32(0u, cep_after(0u, 20u, 1460u, EMBED_TRUE, 0u));
    // Segments of a full size with marks on ten of them.
    TEST_ASSERT_EQUAL_UINT32(10u, cep_after(2u, 10u, 1460u, EMBED_TRUE, 14600u));
}

// Appendix A.1: "if s.ceb is 33,554,433 and ECEB is 1461 (both decimal)", the counter goes to 33,555,893.
void test_the_byte_counter_of_the_option_wraps_at_24_bits(void)
{
    TcpPcbAccecn st = accecn_on();
    st.s_ceb = 33554433u;
    const TcpAccecnAckArgs args = {
        .acked = 1460u, .ceb = 1461u, .mss = 1460u, .ace = 6u, .fields = 7u, .option = EMBED_TRUE};
    TEST_ASSERT_TRUE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_EQUAL_UINT32(33555893u, st.s_ceb);
    TEST_ASSERT_EQUAL_UINT32(6u, st.s_cep);
}

// Sec 3.2.2.2: an ACK that another one superseded gives no feedback. New octets show a later ACK, and so does a later
// timestamp (Appendix A.1).
void test_a_superseded_ack_gives_no_feedback(void)
{
    TcpPcbAccecn st = accecn_on();
    TcpAccecnAckArgs args = {.mss = MSS, .ace = 6u};
    TEST_ASSERT_FALSE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_EQUAL_UINT32(5u, st.s_cep);
    st.s_tsval = 0xFFFFFFFFu;
    args.ts = EMBED_TRUE;
    args.tsval = 0xFFFFFFFFu;
    TEST_ASSERT_FALSE(tcp_accecn.feedback(&st, &args));
    args.tsval = 0xFFFFFFF0u;
    TEST_ASSERT_FALSE(tcp_accecn.feedback(&st, &args));
    args.tsval = 3u;
    TEST_ASSERT_TRUE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_EQUAL_UINT32(6u, st.s_cep);
    TEST_ASSERT_EQUAL_UINT32(3u, st.s_tsval);
    // SND.UNA can go up over octets that SACK acknowledged before.
    args = (TcpAccecnAckArgs){.mss = MSS, .ace = 7u, .later = EMBED_TRUE};
    TEST_ASSERT_TRUE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_EQUAL_UINT32(7u, st.s_cep);
    TcpPcbAccecn off = {0};
    TEST_ASSERT_FALSE(tcp_accecn.feedback(&off, &args));
    TEST_ASSERT_EQUAL_UINT32(0u, off.s_cep);
}

// Sec 3.2.2.1 Table 4, the pure ACK that ends SYN-RECEIVED. The SYN,ACK went out as Not-ECT, so ECT and CE show a path
// that changes the field.
void test_the_ack_of_the_syn_ack_has_its_own_table(void)
{
    static const struct
    {
        uint32_t cep;
        embed_bool marked;
        embed_bool no_ect;
        embed_bool deaf;
    } want[8] = {{5u, EMBED_FALSE, EMBED_TRUE, EMBED_TRUE},   {5u, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE},
                 {5u, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE}, {5u, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE},
                 {5u, EMBED_FALSE, EMBED_TRUE, EMBED_FALSE},  {5u, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE},
                 {6u, EMBED_TRUE, EMBED_TRUE, EMBED_FALSE},   {5u, EMBED_FALSE, EMBED_FALSE, EMBED_FALSE}};
    for (uint8_t ace = 0u; ace < 8u; ace++)
    {
        TcpPcbAccecn st = accecn_on();
        TcpAccecnAckArgs args = {.acked = 1u, .mss = MSS, .ace = ace, .handshake = EMBED_TRUE};
        TEST_ASSERT_EQUAL_INT(want[ace].marked, tcp_accecn.feedback(&st, &args));
        TEST_ASSERT_EQUAL_UINT32(want[ace].cep, st.s_cep);
        TEST_ASSERT_EQUAL_INT(want[ace].no_ect, (st.bits & IDEMIP_TCP_ACCECN_NO_ECT) != 0u);
        TEST_ASSERT_EQUAL_INT(want[ace].deaf, (st.bits & IDEMIP_TCP_ACCECN_DEAF) != 0u);
        // Note 1: with zero, the server "MUST NOT respond to AccECN feedback", and still gives its own.
        args = (TcpAccecnAckArgs){.acked = MSS, .mss = MSS, .ace = (uint8_t)((want[ace].cep + 1u) & 7u)};
        TEST_ASSERT_EQUAL_INT(!want[ace].deaf, tcp_accecn.feedback(&st, &args));
        tcp_accecn.received(&st, CE, 1u, EMBED_TRUE);
        TEST_ASSERT_EQUAL_UINT8(6u, tcp_accecn.ace(&st));
    }
}

// Sec 3.2.3.2.4: a zeroed EE0B or EE1B shows a path that clears the option, so this end reads none of them. Sec
// 3.2.3.2.5: CE octets that went up with no CE packet show feedback that changed on the path, and the sender "MUST
// disable sending ECN-capable packets".
void test_feedback_that_the_path_changed(void)
{
    TcpPcbAccecn st = accecn_on();
    TcpAccecnAckArgs args = {
        .acked = MSS, .ceb = 500u, .mss = MSS, .ace = 5u, .fields = 7u, .zeroed = EMBED_TRUE, .option = EMBED_TRUE};
    TEST_ASSERT_FALSE(tcp_accecn.feedback(&st, &args));
    args.zeroed = EMBED_FALSE;
    TEST_ASSERT_FALSE_MESSAGE(tcp_accecn.feedback(&st, &args), "an option after a zeroed one was read");
    TEST_ASSERT_EQUAL_UINT32(0u, st.s_ceb);

    st = accecn_on();
    TEST_ASSERT_TRUE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_TRUE((st.bits & IDEMIP_TCP_ACCECN_NO_ECT) != 0u);

    st = accecn_on();
    args.ceb = 0u;
    TEST_ASSERT_FALSE(tcp_accecn.feedback(&st, &args));
    args.ceb = 100u;
    args.ace = 6u;
    TEST_ASSERT_TRUE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_EQUAL_UINT32(100u, st.s_ceb);
    // An option without the ECEB field after one with it says nothing of that counter.
    args = (TcpAccecnAckArgs){.acked = 8u * MSS, .mss = MSS, .ace = 6u, .fields = 1u, .option = EMBED_TRUE};
    TEST_ASSERT_TRUE(tcp_accecn.feedback(&st, &args));
    TEST_ASSERT_EQUAL_UINT32(14u, st.s_cep);
}

// --- the option -------------------------------------------------------------------

static uint8_t plan(TcpPcbAccecn *st, uint8_t space)
{
    const TcpAccecnSegArgs seg = {.space = space, .fresh = EMBED_TRUE};
    return tcp_accecn.option_owed(st, &seg) ? tcp_accecn.option_plan(st, &seg) : 0u;
}

// Sec 3.2.3.3: the option has each counter that changed in the connection, in the order that makes it shortest, and it
// goes only where one changed after the last option.
void test_the_option_has_the_counters_that_changed(void)
{
    static const struct
    {
        uint8_t first;
        uint8_t second;
        uint8_t kind;
        uint8_t len;
    } cases[] = {
        {ECT0, ECT0, IDEMIP_TCP_OPT_ACCECN0, 5u}, {ECT1, ECT1, IDEMIP_TCP_OPT_ACCECN1, 5u},
        {CE, CE, IDEMIP_TCP_OPT_ACCECN0, 8u},     {ECT0, CE, IDEMIP_TCP_OPT_ACCECN0, 8u},
        {ECT1, CE, IDEMIP_TCP_OPT_ACCECN1, 8u},   {ECT0, ECT1, IDEMIP_TCP_OPT_ACCECN0, 11u},
    };
    for (size_t i = 0u; i < sizeof cases / sizeof cases[0]; i++)
    {
        TcpPcbAccecn st = accecn_on();
        TEST_ASSERT_EQUAL_UINT8(0u, plan(&st, 40u));
        tcp_accecn.received(&st, cases[i].first, 10u, EMBED_TRUE);
        tcp_accecn.received(&st, cases[i].second, 10u, EMBED_TRUE);
        TEST_ASSERT_EQUAL_UINT8(cases[i].len, plan(&st, 40u));
        TEST_ASSERT_EQUAL_UINT8(cases[i].kind, st.kind);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, plan(&st, 40u), "an option went with no news");
    }
}

// Sec 3.2.3.3, Necessary Option Length: the option can lose fields from its end, "provided that the counter(s) that
// have changed since the previous AccECN TCP Option are not omitted". Else "the entire AccECN TCP Option MUST be
// omitted".
void test_a_short_option_keeps_the_counters_that_are_new(void)
{
    TcpPcbAccecn st = accecn_on();
    tcp_accecn.received(&st, ECT0, 10u, EMBED_TRUE);
    tcp_accecn.received(&st, CE, 10u, EMBED_TRUE);
    tcp_accecn.received(&st, ECT1, 10u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(0u, plan(&st, 10u));
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(7u, st.owed, "an option that did not fit went off the list");
    TEST_ASSERT_EQUAL_UINT8(11u, plan(&st, 11u));
    tcp_accecn.received(&st, ECT0, 10u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(8u, plan(&st, 10u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_ACCECN0, st.kind);
    // The other order puts ECT(1) first.
    tcp_accecn.received(&st, ECT1, 10u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(5u, plan(&st, 7u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_OPT_ACCECN1, st.kind);
    TEST_ASSERT_EQUAL_UINT8(0u, st.owed);
    tcp_accecn.received(&st, CE, 10u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_UINT8(0u, plan(&st, 7u));
}

// Sec 3.2.3.2.1 has the option on the first data segment, and sec 3.2.3.2.2 has the loss of that one segment stop it.
// Data after it carries the option for news alone, and its loss says nothing of the option.
void test_only_the_first_data_segment_tests_the_path(void)
{
    TcpPcbAccecn st = accecn_on();
    TcpAccecnSegArgs seg = {.seq = 50u, .snd_una = 50u, .len = 50u, .space = 40u};
    TEST_ASSERT_FALSE_MESSAGE(tcp_accecn.option_owed(&st, &seg), "a retransmission carried the option");
    TEST_ASSERT_TRUE((st.bits & IDEMIP_TCP_ACCECN_OPT_MUTE) == 0u);
    seg.fresh = EMBED_TRUE;
    TEST_ASSERT_TRUE(tcp_accecn.option_owed(&st, &seg));
    TEST_ASSERT_EQUAL_UINT8(11u, tcp_accecn.option_plan(&st, &seg));
    TEST_ASSERT_EQUAL_UINT32(100u, st.opt_end);
    seg.seq = 100u;
    TEST_ASSERT_FALSE(tcp_accecn.option_owed(&st, &seg));
    tcp_accecn.received(&st, ECT0, 10u, EMBED_TRUE);
    TEST_ASSERT_TRUE(tcp_accecn.option_owed(&st, &seg));
    TEST_ASSERT_EQUAL_UINT8(5u, tcp_accecn.option_plan(&st, &seg));
    TEST_ASSERT_EQUAL_UINT32(100u, st.opt_end);
    seg.fresh = EMBED_FALSE;
    TEST_ASSERT_FALSE(tcp_accecn.option_owed(&st, &seg));
    TEST_ASSERT_TRUE((st.bits & IDEMIP_TCP_ACCECN_OPT_MUTE) == 0u);
    seg.seq = 50u;
    TEST_ASSERT_FALSE(tcp_accecn.option_owed(&st, &seg));
    TEST_ASSERT_TRUE((st.bits & IDEMIP_TCP_ACCECN_OPT_MUTE) != 0u);
}

// Sec 3.2.3 Figure 4: 24 bits of each counter, in network order, in the order of the Kind.
void test_the_octets_of_the_option(void)
{
    TcpPcbAccecn st = accecn_on();
    st.r_e0b = 0x11223344u;
    st.r_ceb = 0x55667788u;
    st.r_e1b = 0x99AABBCCu;
    uint8_t o[12];
    static const uint8_t zero[11] = {172u, 11u, 0x22u, 0x33u, 0x44u, 0x66u, 0x77u, 0x88u, 0xAAu, 0xBBu, 0xCCu};
    static const uint8_t one[8] = {174u, 8u, 0xAAu, 0xBBu, 0xCCu, 0x66u, 0x77u, 0x88u};
    fill_bytes(o, 0xEEu, sizeof o);
    tcp_accecn.option_put(&st, o, IDEMIP_TCP_OPT_ACCECN0, 11u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(zero, o, 11u);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, o[11]);
    fill_bytes(o, 0xEEu, sizeof o);
    tcp_accecn.option_put(&st, o, IDEMIP_TCP_OPT_ACCECN1, 8u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(one, o, 8u);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, o[8]);
}

// --- two ends ---------------------------------------------------------------------

#define OPT_ALL ((uint16_t)IDEMIP_TCP_OUT_OPT_ACCECN)

// One segment of @p h on the wire. @p blocks SACK blocks and a timestamp go with it where @p opts asks for them.
static void send_segment(Host *h, uint32_t seq, uint16_t flags, uint16_t len, uint16_t opts, uint8_t blocks)
{
    static const uint8_t data[1460] = {0};
    const Host *const peer = (h == &client) ? &server : &client;
    TcpOutIo *const o = IDEMIP_TCP_OUT_IO(h->out);
    fill_bytes(g_wire, 0u, sizeof g_wire);
    o->build_args = (TcpOutBuildArgs){.buf = g_wire,
                                      .data = (len != 0u) ? data : NULL,
                                      .local_ip = h->ip,
                                      .remote_ip = peer->ip,
                                      .seq = seq,
                                      .ack = h->vars.rcv_nxt,
                                      .wnd = h->vars.rcv_wnd,
                                      .tsval = 7u,
                                      .cap = sizeof g_wire,
                                      .len = len,
                                      .local_port = h->port,
                                      .remote_port = peer->port,
                                      .opts = opts,
                                      .flags = flags,
                                      .sack_blocks = blocks,
                                      .ip_version = 4u};
    o->vars = h->vars;
    o->ctl = h->ctl;
    o->state = h->state;
    TcpOut.ecn(h->out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, o->status);
    TcpOut.build(h->out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, o->status);
    h->ctl = o->ctl;
    g_len = o->res.built;
    g_ecn = o->res.ecn;
    if (len != 0u && seq == h->vars.snd_nxt)
    {
        h->vars.snd_nxt += len;
    }
}

static void send_ack(Host *h)
{
    send_segment(h, h->vars.snd_nxt, IDEMIP_TCP_ACK, 0u, OPT_ALL, 0u);
}

static void send_data(Host *h, uint16_t len)
{
    send_segment(h, h->vars.snd_nxt, IDEMIP_TCP_ACK, len, OPT_ALL, 0u);
}

// The segment on the wire comes to @p h with @p ecn in its IP header.
static void take(Host *h, uint8_t ecn)
{
    const Host *const peer = (h == &client) ? &server : &client;
    TcpInIo *const in = IDEMIP_TCP_IN_IO(h->in);
    in->parse_args.seg = g_wire;
    in->parse_args.local_ip = h->ip;
    in->parse_args.remote_ip = peer->ip;
    in->parse_args.len = g_len;
    in->parse_args.ip_version = 4u;
    in->parse_args.snd_scale = 0u;
    in->parse_args.ecn = ecn;
    TcpIn.parse(h->in);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, in->status);
    in->vars = h->vars;
    in->ctl = h->ctl;
    in->state = h->state;
    in->listener = h->listener;
    in->now_ms = 0u;
    in->held = EMBED_FALSE;
    if (h->state == IDEMIP_TCP_STATE_LISTEN)
    {
        TcpIn.listen(h->in);
    }
    else if (h->state == IDEMIP_TCP_STATE_SYN_SENT)
    {
        TcpIn.syn_sent(h->in);
    }
    else
    {
        TcpIn.segment(h->in);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, in->status);
    h->vars = in->vars;
    h->ctl = in->ctl;
    h->state = in->state;
    g_act = in->res.act;
    g_reply = in->reply;
}

static uint16_t wire_flags(void)
{
    return (uint16_t)(idemip_rd16(g_wire + IDEMIP_TCP_OFF_OFFS_FLAGS) & 0x0FFFu);
}

static uint8_t wire_ace(void)
{
    return IDEMIP_TCP_ACE_OF(wire_flags());
}

// The option of @p kind in the segment on the wire, or NULL.
static const uint8_t *wire_opt(uint8_t kind)
{
    IdemIpTcpOptWalk walk;
    idemip_tcp_opt_walk(&walk, g_wire);
    while (idemip_tcp_opt_next(&walk))
    {
        if (walk.kind == kind)
        {
            return walk.opt;
        }
    }
    return NULL;
}

static embed_bool wire_accecn(void)
{
    return wire_opt(IDEMIP_TCP_OPT_ACCECN0) != NULL || wire_opt(IDEMIP_TCP_OPT_ACCECN1) != NULL;
}

static void send_syn(void)
{
    send_segment(&client, client.vars.iss, IDEMIP_TCP_SYN, 0u, OPT_ALL, 0u);
}

static void send_syn_ack(void)
{
    send_segment(&server, server.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 0u, OPT_ALL, 0u);
}

// The handshake, with the ECN field of each of its three segments as it arrives.
static void handshake(uint8_t syn_ecn, uint8_t syn_ack_ecn, uint8_t ack_ecn)
{
    send_syn();
    take(&server, syn_ecn);
    send_syn_ack();
    take(&client, syn_ack_ecn);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_ACK) != 0u);
    send_ack(&client);
    TEST_ASSERT_EQUAL_HEX16_MESSAGE(g_reply.flags, wire_flags(), "the reply and the segment have different marks");
    take(&server, ack_ecn);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, client.state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, server.state);
}

// Sec 3.1.1: the SYN has (1,1,1), the SYN,ACK reflects its ECN field, and the ACK reflects that of the SYN,ACK. No
// AccECN Option goes on the SYN (sec 3.2.3.2.1), and one goes on each of the other two. RFC 3168 sec 6.1.1 leaves the
// SYN and the SYN,ACK without ECT.
void test_the_handshake_on_the_wire(void)
{
    send_syn();
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_AE | IDEMIP_TCP_CWR | IDEMIP_TCP_ECE, wire_flags());
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    TEST_ASSERT_FALSE(wire_accecn());
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR, g_reply.flags);
    send_syn_ack();
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR, wire_flags());
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    static const uint8_t first[11] = {172u, 11u, 0u, 0u, 1u, 0u, 0u, 0u, 0u, 0u, 1u};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(first, wire_opt(IDEMIP_TCP_OPT_ACCECN0), sizeof first);
    take(&client, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_ECE) == 0u);
    send_ack(&client);
    TEST_ASSERT_EQUAL_UINT8(2u, wire_ace());
    TEST_ASSERT_TRUE(wire_accecn());
    take(&server, NOT_ECT);
    // Each end then counts from 5, and new data has ECT(0).
    send_data(&server, 100u);
    TEST_ASSERT_EQUAL_UINT8(5u, wire_ace());
    TEST_ASSERT_EQUAL_UINT8(ECT0, g_ecn);
    TEST_ASSERT_TRUE_MESSAGE(wire_accecn(), "sec 3.2.3.2.1 has the option on the first data segment");
    take(&client, ECT0);
    send_ack(&client);
    TEST_ASSERT_EQUAL_UINT8(5u, wire_ace());
    static const uint8_t e0b[5] = {172u, 5u, 0u, 0u, 101u};
    TEST_ASSERT_EQUAL_HEX8_ARRAY(e0b, wire_opt(IDEMIP_TCP_OPT_ACCECN0), sizeof e0b);
    take(&server, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & (IDEMIP_TCP_IN_ACT_ACKED | IDEMIP_TCP_IN_ACT_ECE)) == IDEMIP_TCP_IN_ACT_ACKED);
}

// The CE marks of the handshake, by sec 3.2.2.2: the SYN gives feedback in the SYN,ACK alone, and the SYN,ACK moves
// both counters to 6. A mark on the ACK counts as each other packet.
void test_ce_on_each_segment_of_the_handshake(void)
{
    send_syn();
    take(&server, CE);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_AE | IDEMIP_TCP_CWR, g_reply.flags);
    send_syn_ack();
    take(&client, CE);
    TEST_ASSERT_TRUE_MESSAGE((g_act & IDEMIP_TCP_IN_ACT_ECE) != 0u, "the client did not answer the CE mark of its SYN");
    TEST_ASSERT_EQUAL_UINT32(5u, client.ctl.accecn.s_cep);
    TEST_ASSERT_EQUAL_UINT32(6u, client.ctl.accecn.r_cep);
    send_ack(&client);
    TEST_ASSERT_EQUAL_UINT8(6u, wire_ace());
    take(&server, CE);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_ECE) != 0u);
    TEST_ASSERT_EQUAL_UINT32(6u, server.ctl.accecn.s_cep);
    TEST_ASSERT_EQUAL_UINT32(6u, server.ctl.accecn.r_cep);
    // Both ends saw a path that changes the field, so neither sends ECT, and both still count.
    send_data(&client, 10u);
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    TEST_ASSERT_EQUAL_UINT8(6u, wire_ace());
    take(&server, CE);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_ACK) != 0u);
    send_ack(&server);
    TEST_ASSERT_EQUAL_UINT8(7u, wire_ace());
    take(&client, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_ECE) != 0u);
}

// The fallback of Table 2 with each kind of peer. The peer without AccECN has the build of RFC 3168, so its flags are
// put on the wire by hand.
static void send_raw(Host *h, uint32_t seq, uint16_t flags)
{
    send_segment(h, seq, (uint16_t)(flags & 0x3Fu), 0u, 0u, 0u);
    idemip_wr16(g_wire + IDEMIP_TCP_OFF_OFFS_FLAGS,
                (uint16_t)((idemip_rd16(g_wire + IDEMIP_TCP_OFF_OFFS_FLAGS) & 0xF000u) | flags));
    const Host *const peer = (h == &client) ? &server : &client;
    idemip_wr16(g_wire + IDEMIP_TCP_OFF_CKSUM, 0u);
    idemip_wr16(g_wire + IDEMIP_TCP_OFF_CKSUM,
                idemip_tcp_cksum_compute(g_wire, g_len, idemip_rd32(h->ip), idemip_rd32(peer->ip)));
}

void test_a_peer_with_classic_ecn_gets_classic_ecn(void)
{
    send_raw(&client, client.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR));
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE, g_reply.flags);
    TEST_ASSERT_TRUE((server.ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u);
    send_syn_ack();
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE, wire_flags());
    TEST_ASSERT_FALSE(wire_accecn());
    // A client that asked for AccECN takes the same answer as RFC 3168, with its marks: ECE echoes, and no ACE counts.
    take(&client, NOT_ECT);
    TEST_ASSERT_TRUE((client.ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u);
    send_ack(&client);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK, wire_flags());
    take(&server, NOT_ECT);
    send_data(&client, 10u);
    TEST_ASSERT_EQUAL_UINT8(ECT0, g_ecn);
    TEST_ASSERT_FALSE(wire_accecn());
    take(&server, CE);
    send_ack(&server);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE, wire_flags());
    take(&client, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_ECE) != 0u);
}

void test_a_peer_without_ecn_gets_none(void)
{
    send_raw(&client, client.vars.iss, IDEMIP_TCP_SYN);
    take(&server, CE);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, g_reply.flags);
    send_syn_ack();
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, wire_flags());
    take(&client, CE);
    send_ack(&client);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK, wire_flags());
    take(&server, NOT_ECT);
    send_data(&client, 10u);
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK, wire_flags());
}

// "If for any reason a host is not willing to provide ECN feedback on a particular TCP connection, it SHOULD clear the
// AE, CWR, and ECE flags in all SYN and/or SYN/ACK packets that it sends."
void test_a_connection_that_does_not_take_part_has_no_marks(void)
{
    client.ctl.flags = 0u;
    send_syn();
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN, wire_flags());
    client.ctl.flags = (uint16_t)IDEMIP_TCP_CTL_ECN_SETUP;
    server.ctl.flags = 0u;
    send_syn();
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, g_reply.flags);
    send_syn_ack();
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, wire_flags());
}

// Sec 3.1.4.1: the first retransmission of the SYN asks again, and the later ones have (0,0,0). Sec 3.2.3.2.2: the
// first retransmission of the SYN,ACK has no option, and the later ones have (0,0,0) too. The server then stays in the
// AccECN mode and "MUST NOT set ECT".
void test_the_handshake_falls_back_when_no_answer_comes(void)
{
    for (uint8_t sent = 0u; sent < 4u; sent++)
    {
        client.ctl.nrtx = sent;
        send_syn();
        TEST_ASSERT_EQUAL_UINT8((sent < 2u) ? 7u : 0u, wire_ace());
    }
    client.ctl.nrtx = 0u;
    send_syn();
    take(&server, NOT_ECT);
    for (uint8_t sent = 0u; sent < 4u; sent++)
    {
        send_syn_ack();
        TEST_ASSERT_EQUAL_UINT8((sent < 2u) ? 2u : 0u, wire_ace());
        TEST_ASSERT_EQUAL_INT(sent == 0u, wire_accecn());
    }
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_ACCECN_MODE_ON, server.ctl.accecn.mode);
    TEST_ASSERT_TRUE((server.ctl.accecn.bits & IDEMIP_TCP_ACCECN_NO_ECT) != 0u);
    // The count stops at its limit, so no number of retransmissions starts the encoding again.
    for (int sent = 0; sent < 300; sent++)
    {
        send_syn_ack();
        TEST_ASSERT_EQUAL_UINT8(0u, wire_ace());
    }
}

// Sec 3.1.5: a server in the AccECN mode answers a valid SYN with an AccECN SYN,ACK that has "the IP-ECN field of this
// latest SYN". One with (0,0,0) stops ECT.
void test_a_syn_that_comes_again_gets_a_syn_ack(void)
{
    send_syn();
    take(&server, ECT0);
    send_syn();
    take(&server, ECT1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, server.state);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR | IDEMIP_TCP_ECE, g_reply.flags);
    TEST_ASSERT_EQUAL_UINT32(server.vars.iss, g_reply.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, g_reply.ack);
    TEST_ASSERT_TRUE((g_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_CHALLENGE)) == IDEMIP_TCP_IN_ACT_ACK);
    client.ctl.nrtx = 2u;
    send_syn();
    TEST_ASSERT_EQUAL_UINT8(0u, wire_ace());
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR, g_reply.flags);
    send_syn_ack();
    take(&client, NOT_ECT);
    send_ack(&client);
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, server.state);
    send_data(&server, 10u);
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    TEST_ASSERT_EQUAL_UINT8(5u, wire_ace());
    // The same SYN draws a challenge ACK once the connection is synchronized (RFC 5961 sec 4.2).
    send_syn();
    take(&server, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_CHALLENGE) != 0u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u), g_reply.flags);
}

// A server in the Not ECN mode answers each later SYN with (0,0,0), "even if the SYN is offering to negotiate Classic
// ECN or AccECN feedback mode".
void test_a_server_in_not_ecn_mode_stays_there(void)
{
    send_raw(&client, client.vars.iss, IDEMIP_TCP_SYN);
    take(&server, NOT_ECT);
    send_syn();
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK, g_reply.flags);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, server.state);
}

// RFC 9768 sec 3.1.5: a host that gets both kinds of SYN in one handshake "MUST reset the connection with a RST
// packet". The reset has the numbers that the client accepts in SYN-SENT, where RFC 9293 sec 3.10.7.3 needs the ACK,
// and in ESTABLISHED, where RFC 5961 sec 3.2 needs RCV.NXT. A SYN with another sequence number is not valid, and ends
// nothing.
void test_a_handshake_with_both_kinds_of_syn_is_reset(void)
{
    send_syn();
    take(&server, NOT_ECT);
    send_raw(&client, 50u, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR));
    take(&server, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_CHALLENGE) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, server.state);
    send_raw(&client, client.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR));
    take(&server, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_LISTEN) != 0u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_RST | IDEMIP_TCP_ACK, g_reply.flags);
    TEST_ASSERT_EQUAL_UINT32(server.vars.iss + 1u, g_reply.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, g_reply.ack);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_LISTEN, server.state);
}

// Simultaneous open, sec 3.1.2: the host "MUST then enter the same feedback mode as it would have entered had it been a
// responding host". A SYN,ACK of the other kind then ends the handshake.
void test_a_simultaneous_open(void)
{
    server.state = IDEMIP_TCP_STATE_SYN_SENT;
    server.listener = IDEMIP_TCP_PCB_NONE;
    send_syn();
    take(&server, ECT1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, server.state);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR | IDEMIP_TCP_ECE, g_reply.flags);
    // A SYN,ACK that acknowledges nothing of this end is not one of the handshake.
    client.vars.rcv_nxt = server.vars.iss + 700u;
    send_raw(&client, client.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE));
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_RECEIVED, server.state);
    client.vars.rcv_nxt = server.vars.iss + 1u;
    send_raw(&client, client.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR));
    take(&server, CE);
    // The ACK of a SYN,ACK has the handshake encoding.
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_AE | IDEMIP_TCP_CWR, g_reply.flags);
    send_raw(&client, client.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE));
    take(&server, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_RST) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, server.state);
}

// Sec 3.2.2.1: the client "MUST also use the handshake encoding for the pure ACK of any retransmitted SYN/ACK". Only
// the SYN,ACK of this connection does that. A forged one at another sequence number leaves the ACE field a counter, so
// no third party can give the server a wrong count.
void test_a_syn_ack_that_comes_again_gets_the_handshake_encoding(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    send_syn_ack();
    take(&client, ECT0);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(4u), g_reply.flags);
    send_ack(&client);
    TEST_ASSERT_EQUAL_UINT8(4u, wire_ace());
    send_ack(&client);
    TEST_ASSERT_EQUAL_UINT8(5u, wire_ace());
    send_raw(&server, server.vars.iss + 700u, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    take(&client, ECT0);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_CHALLENGE) != 0u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u), g_reply.flags);
    // One of the other kind draws the challenge ACK too. A synchronized connection does not end for it.
    send_raw(&server, server.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE));
    take(&client, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_CHALLENGE) != 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, client.state);
    // A server sent the SYN,ACK of its connection, so one that comes to it is not of the handshake.
    send_raw(&client, client.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_CWR));
    take(&server, CE);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u), g_reply.flags);
}

// Sec 3.2.2.1 has the encoding on a pure ACK with no SACK blocks alone, at both ends. The ACK with a block has the
// counter, and the server does not read Table 4 in it.
void test_a_last_ack_with_a_sack_block_has_the_counter(void)
{
    send_syn();
    take(&server, NOT_ECT);
    send_syn_ack();
    take(&client, ECT0);
    client.ctl.sack_left[0] = server.vars.iss + 100u;
    client.ctl.sack_right[0] = server.vars.iss + 200u;
    send_segment(&client, client.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, IDEMIP_TCP_OUT_OPT_SACK, 1u);
    TEST_ASSERT_EQUAL_UINT8(5u, wire_ace());
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, server.state);
    TEST_ASSERT_EQUAL_UINT32(5u, server.ctl.accecn.s_cep);
    TEST_ASSERT_TRUE((server.ctl.accecn.bits & IDEMIP_TCP_ACCECN_NO_ECT) == 0u);
}

// Sec 3.2.3.2.4: a client has the test of a zeroed EE0B or EE1B "on the SYN/ACK", and a server has it on the first
// segment that acknowledges its SYN. Appendix A.1 has the 24 bits of a field wrap, so a later zero is a count.
void test_a_zeroed_option_counts_on_the_first_segments_alone(void)
{
    const Host first_client = client;
    const Host first_server = server;
    for (int field = 0; field < 2; field++)
    {
        client = first_client;
        server = first_server;
        send_syn();
        take(&server, NOT_ECT);
        *((field == 0) ? &server.ctl.accecn.r_e0b : &server.ctl.accecn.r_e1b) = 0u;
        send_syn_ack();
        take(&client, NOT_ECT);
        TEST_ASSERT_TRUE_MESSAGE((client.ctl.accecn.bits & IDEMIP_TCP_ACCECN_OPT_DEAF) != 0u, "the client");
        *((field == 0) ? &client.ctl.accecn.r_e0b : &client.ctl.accecn.r_e1b) = 0u;
        send_ack(&client);
        TEST_ASSERT_EQUAL_HEX8(11u, wire_opt(IDEMIP_TCP_OPT_ACCECN0)[1]);
        take(&server, NOT_ECT);
        TEST_ASSERT_TRUE_MESSAGE((server.ctl.accecn.bits & IDEMIP_TCP_ACCECN_OPT_DEAF) != 0u, "the server");
    }
    client = first_client;
    server = first_server;
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    server.ctl.accecn.r_e0b = 0x01000000u;
    server.ctl.accecn.changed = IDEMIP_TCP_ACCECN_E0B;
    server.ctl.accecn.owed = IDEMIP_TCP_ACCECN_E0B;
    send_ack(&server);
    TEST_ASSERT_TRUE(wire_accecn());
    take(&client, NOT_ECT);
    TEST_ASSERT_TRUE_MESSAGE((client.ctl.accecn.bits & IDEMIP_TCP_ACCECN_OPT_DEAF) == 0u, "a counter that wrapped");
}

// Sec 3.2.2.1 has the encoding on a pure ACK with no SACK blocks alone. Data that goes first ends it, because the
// server leaves SYN-RECEIVED on that segment.
void test_data_in_place_of_the_last_ack_has_the_counter(void)
{
    send_syn();
    take(&server, NOT_ECT);
    send_syn_ack();
    take(&client, CE);
    send_data(&client, 10u);
    TEST_ASSERT_EQUAL_UINT8(6u, wire_ace());
    TEST_ASSERT_TRUE(wire_accecn());
    take(&server, ECT0);
    TEST_ASSERT_TRUE_MESSAGE((g_act & IDEMIP_TCP_IN_ACT_ECE) != 0u, "the counter of 6 is one CE mark");
    TEST_ASSERT_EQUAL_UINT32(6u, server.ctl.accecn.s_cep);
    TEST_ASSERT_TRUE((server.ctl.accecn.bits & IDEMIP_TCP_ACCECN_NO_ECT) == 0u);
    send_ack(&client);
    TEST_ASSERT_EQUAL_UINT8(6u, wire_ace());
}

// Sec 3.2.2.5.2 and Appendix A.1: the packets that an ACK covers are the ones of SACK too, one time each. Nine segments
// of a full size with one lost, and the marks on two of them: the ACK of the last eight has an increment of 2.
void test_the_octets_of_sack_count_one_time(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    client.ctl.flags |= (uint16_t)IDEMIP_TCP_CTL_SACK_OK;
    const uint32_t una = client.vars.snd_una;
    client.vars.snd_nxt = una + (9u * MSS);
    client.ctl.mss = MSS;
    server.ctl.accecn.r_cep = 7u;
    server.ctl.sack_left[0] = una + MSS;
    server.ctl.sack_right[0] = una + (9u * MSS);
    send_segment(&server, server.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, IDEMIP_TCP_OUT_OPT_SACK, 1u);
    take(&client, NOT_ECT);
    TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_ECE) != 0u);
    TEST_ASSERT_EQUAL_UINT32(7u, client.ctl.accecn.s_cep);
    // The same block again is nothing new, so an old ACE field in it changes nothing.
    server.ctl.accecn.r_cep = 6u;
    send_segment(&server, server.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, IDEMIP_TCP_OUT_OPT_SACK, 1u);
    take(&client, NOT_ECT);
    TEST_ASSERT_EQUAL_UINT32(7u, client.ctl.accecn.s_cep);
    // The ACK of all nine has one new segment, and its field counts because SND.UNA goes up.
    server.ctl.accecn.r_cep = 8u;
    server.vars.rcv_nxt = una + (9u * MSS);
    send_ack(&server);
    take(&client, NOT_ECT);
    TEST_ASSERT_EQUAL_UINT32(8u, client.ctl.accecn.s_cep);
}

// A full scoreboard drops its highest range for a lower one, so it can have fewer octets than before. The ACK then has
// no new ones, and its feedback waits for a later ACK.
void test_a_range_that_the_scoreboard_drops_is_no_new_octet(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    client.ctl.flags |= (uint16_t)IDEMIP_TCP_CTL_SACK_OK;
    const uint32_t una = client.vars.snd_una;
    client.vars.snd_nxt = una + 50000u;
    for (uint32_t i = 0u; i < IDEMIP_TCP_SACK_RANGES; i++)
    {
        client.ctl.sacked_left[i] = una + 1000u + (i * 1000u);
        client.ctl.sacked_right[i] = una + 1500u + (i * 1000u);
    }
    client.ctl.sacked_count = (uint8_t)IDEMIP_TCP_SACK_RANGES;
    server.ctl.accecn.r_cep = 6u;
    server.ctl.sack_left[0] = una + 100u;
    server.ctl.sack_right[0] = una + 200u;
    send_segment(&server, server.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, IDEMIP_TCP_OUT_OPT_SACK, 1u);
    take(&client, NOT_ECT);
    TEST_ASSERT_EQUAL_UINT32(5u, client.ctl.accecn.s_cep);
    server.vars.rcv_nxt = una + 300u;
    send_ack(&server);
    take(&client, NOT_ECT);
    TEST_ASSERT_EQUAL_UINT32(6u, client.ctl.accecn.s_cep);
}

// Two ends over 800 segments with a CE mark on each third one. Each ACK comes, so the count of the sender is exact, and
// the marks go past the three bits of the ACE field and past the width of each counter. The option has the octets.
void test_the_sender_has_the_count_of_the_receiver(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    uint32_t marks = 0u;
    for (uint32_t i = 0u; i < 800u; i++)
    {
        const embed_bool ce = (i % 3u) == 1u;
        server.vars.rcv_wnd = 60000u;
        send_data(&client, (uint16_t)(100u + (i % 40u)));
        TEST_ASSERT_EQUAL_UINT8(ECT0, g_ecn);
        take(&server, ce ? CE : ECT0);
        TEST_ASSERT_TRUE((g_act & IDEMIP_TCP_IN_ACT_TEXT) != 0u);
        marks += ce ? 1u : 0u;
        send_ack(&server);
        TEST_ASSERT_EQUAL_UINT8((5u + marks) & 7u, wire_ace());
        take(&client, NOT_ECT);
        TEST_ASSERT_EQUAL_INT_MESSAGE(ce, (g_act & IDEMIP_TCP_IN_ACT_ECE) != 0u, "the answer to a CE mark");
        TEST_ASSERT_EQUAL_UINT8(5u + marks, client.ctl.accecn.s_cep);
        TEST_ASSERT_EQUAL_UINT32(server.ctl.accecn.r_ceb, client.ctl.accecn.s_ceb);
    }
    TEST_ASSERT_EQUAL_UINT32(267u, marks);
}

// A receiver that delays its ACK does not delay it past the triggers of sec 3.2.2.5.1.
void test_a_ce_mark_does_not_wait_for_the_delayed_ack(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    server.ctl.delack_ms = 200u;
    send_data(&client, 10u);
    take(&server, ECT0);
    TEST_ASSERT_TRUE((g_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_DELACK)) == IDEMIP_TCP_IN_ACT_DELACK);
    send_ack(&server);
    server.ctl.ack_segs = 0u;
    send_data(&client, 10u);
    take(&server, CE);
    TEST_ASSERT_TRUE((g_act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_DELACK)) == IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(6u), g_reply.flags);
    send_ack(&server);
    // The third CE mark on a pure ACK draws an ACK of an ACK, with no SACK block.
    for (int i = 0; i < 3; i++)
    {
        send_ack(&client);
        take(&server, CE);
        TEST_ASSERT_EQUAL_INT(i == 2, (g_act & IDEMIP_TCP_IN_ACT_ACK) != 0u);
    }
}

// Only acceptable packets count (sec 3.2). A segment outside the window is not one.
void test_a_packet_that_is_not_acceptable_does_not_count(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    send_segment(&client, client.vars.snd_nxt - 50u, IDEMIP_TCP_ACK, 10u, 0u, 0u);
    take(&server, CE);
    TEST_ASSERT_EQUAL_UINT32(5u, server.ctl.accecn.r_cep);
    send_segment(&client, client.vars.snd_nxt + 70000u, IDEMIP_TCP_ACK, 10u, 0u, 0u);
    take(&server, CE);
    TEST_ASSERT_EQUAL_UINT32(5u, server.ctl.accecn.r_cep);
}

// RFC 3168 sec 6.1.4 to 6.1.6 stay (RFC 9768 sec 4): no ECT on a pure ACK, a retransmission or a window probe. Each
// one still has the latest count.
void test_ect_goes_on_new_data_alone(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    send_ack(&client);
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    send_data(&client, 10u);
    TEST_ASSERT_EQUAL_UINT8(ECT0, g_ecn);
    send_segment(&client, client.vars.snd_una, IDEMIP_TCP_ACK, 10u, OPT_ALL, 0u);
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    TEST_ASSERT_EQUAL_UINT8(5u, wire_ace());
    client.vars.snd_wnd = 0u;
    send_data(&client, 1u);
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
    // Sec 3.2.2 has the counter on each segment without SYN, a reset included.
    send_segment(&client, client.vars.snd_nxt, (uint16_t)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK), 0u, OPT_ALL, 0u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_RST | IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u), wire_flags());
    // A reset with no ACK acknowledges nothing, so the CE marks still wait for one.
    client.ctl.accecn.marks = 1u;
    send_segment(&client, client.vars.snd_nxt, IDEMIP_TCP_RST, 0u, OPT_ALL, 0u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_RST | IDEMIP_TCP_ACE_FLAGS(5u), wire_flags());
    TEST_ASSERT_EQUAL_UINT8(1u, client.ctl.accecn.marks);
}

// The acknowledgment that TcpOut forms by itself has the field too, and a SYN,ACK outside the AccECN mode has none.
void test_an_ack_that_the_send_path_forms_has_the_count(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    TcpOutIo *const o = IDEMIP_TCP_OUT_IO(client.out);
    o->vars = client.vars;
    o->ctl = client.ctl;
    TcpOut.ack(client.out);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u), o->reply.flags);
    TcpPcbAccecn off = {0};
    TEST_ASSERT_EQUAL_UINT8(0u, tcp_accecn.syn_ack_ace(&off));
    TEST_ASSERT_EQUAL_UINT8(0u, off.syn_acks);
    const TcpAccecnSegArgs seg = {.len = 1u, .space = 40u, .fresh = EMBED_TRUE};
    TEST_ASSERT_FALSE(tcp_accecn.option_owed(&off, &seg));
}

// RFC 3168 sec 6.1.1: "If a host has received at least one non-ECN-setup SYN or non-ECN-setup SYN-ACK packet, then it
// SHOULD NOT set ECT on data packets." A server in the Classic mode keeps the mode, and its data has no ECT.
void test_a_plain_syn_in_the_classic_mode_stops_ect(void)
{
    send_raw(&client, client.vars.iss, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR));
    take(&server, NOT_ECT);
    send_raw(&client, client.vars.iss, IDEMIP_TCP_SYN);
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE, g_reply.flags);
    send_syn_ack();
    take(&client, NOT_ECT);
    send_ack(&client);
    take(&server, NOT_ECT);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, server.state);
    send_data(&server, 10u);
    TEST_ASSERT_EQUAL_UINT8(NOT_ECT, g_ecn);
}

// Sec 3.2.3.2.2: the first data segment with the option is lost, so the retransmission has none, and this end sends
// none after it. With that segment acknowledged, a later loss changes nothing.
void test_lost_data_with_the_option_stops_the_option(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    const Host saved_client = client;
    const Host saved_server = server;
    send_data(&client, 10u);
    TEST_ASSERT_TRUE(wire_accecn());
    send_segment(&client, client.vars.snd_una, IDEMIP_TCP_ACK, 10u, OPT_ALL, 0u);
    TEST_ASSERT_FALSE(wire_accecn());
    tcp_accecn.received(&client.ctl.accecn, ECT0, 10u, EMBED_TRUE);
    send_ack(&client);
    TEST_ASSERT_FALSE(wire_accecn());

    client = saved_client;
    server = saved_server;
    send_data(&client, 10u);
    take(&server, ECT0);
    send_ack(&server);
    take(&client, NOT_ECT);
    const uint32_t lost = client.vars.snd_nxt;
    send_data(&client, 10u);
    send_segment(&client, lost, IDEMIP_TCP_ACK, 10u, OPT_ALL, 0u);
    tcp_accecn.received(&client.ctl.accecn, ECT0, 10u, EMBED_TRUE);
    send_ack(&client);
    TEST_ASSERT_TRUE(wire_accecn());
}

// Sec 3.2.3.3, Importance of Congestion Control: the option goes before a third SACK block, and the first two blocks go
// before the option. A timestamp takes 12 of the 40 octets, and two blocks take 20.
void test_the_option_shares_the_space_with_sack(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    const uint16_t opts = (uint16_t)(OPT_ALL | IDEMIP_TCP_OUT_OPT_TS | IDEMIP_TCP_OUT_OPT_SACK);
    tcp_accecn.received(&server.ctl.accecn, ECT0, 100u, EMBED_TRUE);
    tcp_accecn.received(&server.ctl.accecn, CE, 100u, EMBED_TRUE);
    const Host saved = server;
    send_segment(&server, server.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, opts, 3u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_SACK_BYTES(2u), wire_opt(IDEMIP_TCP_OPT_SACK)[1]);
    TEST_ASSERT_EQUAL_UINT8(8u, wire_opt(IDEMIP_TCP_OPT_ACCECN0)[1]);
    // With all three counters new, no option fits beside two blocks, and SACK keeps its third one.
    server = saved;
    tcp_accecn.received(&server.ctl.accecn, ECT1, 100u, EMBED_TRUE);
    send_segment(&server, server.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, opts, 3u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_SACK_BYTES(3u), wire_opt(IDEMIP_TCP_OPT_SACK)[1]);
    TEST_ASSERT_FALSE(wire_accecn());
    // Without news, SACK keeps its blocks.
    server = saved;
    server.ctl.accecn.owed = 0u;
    send_segment(&server, server.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, opts, 3u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_SACK_BYTES(3u), wire_opt(IDEMIP_TCP_OPT_SACK)[1]);
    // Without a timestamp, three blocks and two fields fit in 36 octets.
    server = saved;
    send_segment(&server, server.vars.snd_nxt, IDEMIP_TCP_ACK, 0u, (uint16_t)(OPT_ALL | IDEMIP_TCP_OUT_OPT_SACK), 3u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_SACK_BYTES(3u), wire_opt(IDEMIP_TCP_OPT_SACK)[1]);
    TEST_ASSERT_EQUAL_UINT8(8u, wire_opt(IDEMIP_TCP_OPT_ACCECN0)[1]);
}

// Sec 3.2.3: a reader takes "those whole 3-octet fields that fit within the length", for each Length. Sec 3.2.3.2.1: an
// option on a SYN "MUST be ignored".
void test_the_parse_takes_an_option_of_each_length(void)
{
    static const uint8_t body[14] = {0u, 0u, 9u, 0u, 1u, 2u, 0xFFu, 0xFEu, 0xFDu, 1u, 1u, 1u, 1u, 1u};
    for (uint8_t len = 2u; len <= 16u; len++)
    {
        for (uint8_t order = 0u; order < 2u; order++)
        {
            for (uint8_t syn = 0u; syn < 2u; syn++)
            {
                send_segment(&client, 1u, syn ? IDEMIP_TCP_SYN : IDEMIP_TCP_ACK, 0u, 0u, 0u);
                g_wire[20] = order ? IDEMIP_TCP_OPT_ACCECN1 : IDEMIP_TCP_OPT_ACCECN0;
                g_wire[21] = len;
                EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_wire + 22, .src = body, .bytes = len - 2u);
                g_len = (uint16_t)(20u + ((len + 3u) & ~3u));
                idemip_wr16(g_wire + IDEMIP_TCP_OFF_OFFS_FLAGS, (uint16_t)(((g_len >> 2) << IDEMIP_TCP_DOFF_SHIFT) |
                                                                           (syn ? IDEMIP_TCP_SYN : IDEMIP_TCP_ACK)));
                idemip_wr16(g_wire + IDEMIP_TCP_OFF_CKSUM, 0u);
                idemip_wr16(g_wire + IDEMIP_TCP_OFF_CKSUM,
                            idemip_tcp_cksum_compute(g_wire, g_len, CLIENT_IP4, SERVER_IP4));
                TcpInIo *const in = IDEMIP_TCP_IN_IO(server.in);
                in->parse_args = (TcpInParseArgs){
                    .seg = g_wire, .local_ip = server.ip, .remote_ip = client.ip, .len = g_len, .ip_version = 4u};
                TcpIn.parse(server.in);
                TEST_ASSERT_EQUAL_INT(IDEMIP_OK, in->status);
                TEST_ASSERT_EQUAL_INT(syn == 0u, (in->opts.present & IDEMIP_TCP_IN_OPT_ACCECN) != 0u);
                const uint8_t near = order ? IDEMIP_TCP_ACCECN_E1B : IDEMIP_TCP_ACCECN_E0B;
                const uint8_t far = order ? IDEMIP_TCP_ACCECN_E0B : IDEMIP_TCP_ACCECN_E1B;
                const uint8_t want = (uint8_t)(((len >= 5u) ? near : 0u) | ((len >= 8u) ? IDEMIP_TCP_ACCECN_CEB : 0u) |
                                               ((len >= 11u) ? far : 0u));
                TEST_ASSERT_EQUAL_HEX8(syn ? 0u : want, in->opts.accecn_fields);
                if (!syn && len >= 11u)
                {
                    TEST_ASSERT_EQUAL_HEX32(9u, order ? in->opts.accecn_e1b : in->opts.accecn_e0b);
                    TEST_ASSERT_EQUAL_HEX32(0x000102u, in->opts.accecn_ceb);
                    TEST_ASSERT_EQUAL_HEX32(0xFFFEFDu, order ? in->opts.accecn_e0b : in->opts.accecn_e1b);
                }
            }
        }
    }
}

// A host in the AccECN mode answers congestion as RFC 3168 sec 6.1.2 has it. RFC 9768 sec 3.1.5: it "MUST NOT set CWR
// to indicate that it has received and responded".
void test_the_window_goes_down_and_no_cwr_is_owed(void)
{
    handshake(NOT_ECT, NOT_ECT, NOT_ECT);
    TcpOutIo *const o = IDEMIP_TCP_OUT_IO(client.out);
    o->vars = client.vars;
    o->ctl = client.ctl;
    o->vars.snd_nxt = o->vars.snd_una + (10u * MSS);
    o->ctl.cwnd = 10u * MSS;
    o->ctl.ssthresh = 0xFFFFu;
    o->timer_args.smss = MSS;
    TcpOut.cc_ecn(client.out);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, o->status);
    TEST_ASSERT_LESS_THAN_UINT32(10u * MSS, o->ctl.cwnd);
    TEST_ASSERT_TRUE((o->ctl.flags & IDEMIP_TCP_CTL_CWR_OWED) == 0u);
    TEST_ASSERT_TRUE((o->ctl.flags & IDEMIP_TCP_CTL_ECN_RECOVER_SET) != 0u);
}

// RFC 9293 sec 3.7.1 MUST-16 counts the options, so a data segment that can carry this one keeps 12 octets free.
void test_an_mss_keeps_the_option_free(void)
{
    TcpOutIo *const o = IDEMIP_TCP_OUT_IO(client.out);
    o->mss_args = (TcpOutMssArgs){.send_mss = 1460u, .mms_s = 1480u, .emtu_r = 1500u, .ip_version = 4u};
    TcpOut.mss(client.out);
    const uint16_t bare = o->res.eff_snd_mss;
    o->mss_args.opts = OPT_ALL;
    TcpOut.mss(client.out);
    TEST_ASSERT_EQUAL_UINT16((bare != 0u) ? bare - 12u : 0u, o->res.eff_snd_mss);
}

// A build takes the four Lengths of Table 5 and the two Kinds alone.
void test_a_build_refuses_an_option_that_no_plan_makes(void)
{
    static const struct
    {
        uint8_t kind;
        uint8_t len;
        IdemIpStatus status;
    } cases[] = {{172u, 0u, IDEMIP_OK},  {172u, 2u, IDEMIP_OK},   {174u, 11u, IDEMIP_OK}, {172u, 3u, IDEMIP_ERR},
                 {172u, 1u, IDEMIP_ERR}, {174u, 14u, IDEMIP_ERR}, {173u, 5u, IDEMIP_ERR}};
    for (size_t i = 0u; i < sizeof cases / sizeof cases[0]; i++)
    {
        send_ack(&client);
        TcpOutIo *const o = IDEMIP_TCP_OUT_IO(client.out);
        o->build_args.accecn_kind = cases[i].kind;
        o->build_args.accecn_len = cases[i].len;
        TcpOut.build(client.out);
        TEST_ASSERT_EQUAL_INT(cases[i].status, o->status);
    }
}

// --- the SYN cookie ---------------------------------------------------------------

static uint8_t g_frame[128];
static uint8_t g_reply_frame[128];

static void dispatch_up(void)
{
    idemip_test_borrow(&work, IDEMIP_DISPATCH_BORROW, idemip_owner_dispatch);
    idemip_test_borrow(&netif_mem, IDEMIP_NETIF_BORROW, idemip_owner_netif);
    idemip_test_borrow(&vlan_mem, IDEMIP_VLAN_BORROW, idemip_owner_vlan);
    idemip_test_borrow(&ip4_addr_mem, IDEMIP_IP4_ADDR_BORROW, idemip_owner_ip4_addr);
    idemip_test_borrow(&tcp_pcb_mem, IDEMIP_TCP_PCB_BORROW, idemip_owner_tcp_pcb);
    idemip_test_borrow(&tcp_isn_mem, IDEMIP_TCP_ISN_BORROW, idemip_owner_tcp_isn);
    idemip_test_borrow(&phy_mem, IDEMIP_PHY_BORROW, idemip_owner_phy);
    Vlan.clear(vlan_mem);
    Ip4Addr.clear(ip4_addr_mem);
    TcpPcb.clear(tcp_pcb_mem);
    TcpIsnIo *const isn = IDEMIP_TCP_ISN_IO(tcp_isn_mem);
    TcpIsn.reset(tcp_isn_mem);
    isn->seed_args.key = g_isn_key;
    isn->seed_args.key_len = sizeof g_isn_key;
    TcpIsn.seed(tcp_isn_mem);
    Netif.clear(netif_mem);
    NetifIo *const ni = IDEMIP_NETIF_IO(netif_mem);
    ni->bind_args.phy = phy_mem;
    ni->bind_args.hwaddr = g_server_mac;
    ni->bind_args.mtu = 1500u;
    Netif.bind(netif_mem);
    ni->addr4_args.addr = SERVER_IP4;
    ni->addr4_args.mask = 0xFFFFFF00u;
    Netif.set_addr4(netif_mem);
    ni->if_args.set = (uint16_t)(IDEMIP_NETIF_FLAG_UP | IDEMIP_NETIF_FLAG_LINK_UP | IDEMIP_NETIF_FLAG_BROADCAST |
                                 IDEMIP_NETIF_FLAG_ETHARP);
    Netif.set_flags(netif_mem);
    Dispatch.clear(work);
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    io->bind_args = (DispatchBindArgs){.netif = netif_mem,
                                       .vlan = vlan_mem,
                                       .ip4_addr = ip4_addr_mem,
                                       .tcp_pcb = tcp_pcb_mem,
                                       .tcp_in = server.in,
                                       .tcp_isn = tcp_isn_mem};
    Dispatch.bind(work);
    io->if_args = (DispatchIfArgs){0};
    Dispatch.if_bind(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
}

static DispatchIo *segment_in(uint16_t port, uint32_t seq, uint32_t ack, uint16_t flags, uint8_t ecn)
{
    mmgr_buf_zero(g_frame, sizeof g_frame);
    idemip_eth_build(g_frame, g_server_mac, g_client_mac, (uint16_t)IDEMIP_ETHERTYPE_IPV4);
    const IdemIpIp4Fields fields = {.tos = ecn,
                                    .total_len = 40u,
                                    .id = 1u,
                                    .ttl = 64u,
                                    .proto = IDEMIP_IP4_PROTO_TCP,
                                    .src = CLIENT_IP4,
                                    .dst = SERVER_IP4};
    idemip_ip4_build(g_frame + IDEMIP_ETH_OFF_PAYLOAD, &fields);
    uint8_t *const seg = g_frame + IDEMIP_ETH_OFF_PAYLOAD + 20u;
    idemip_wr16(seg + IDEMIP_TCP_OFF_SRC_PORT, port);
    idemip_wr16(seg + IDEMIP_TCP_OFF_DST_PORT, 5001u);
    idemip_wr32(seg + IDEMIP_TCP_OFF_SEQ, seq);
    idemip_wr32(seg + IDEMIP_TCP_OFF_ACK, ack);
    idemip_wr16(seg + IDEMIP_TCP_OFF_OFFS_FLAGS, (uint16_t)((5u << IDEMIP_TCP_DOFF_SHIFT) | flags));
    idemip_wr16(seg + IDEMIP_TCP_OFF_WINDOW, 4096u);
    idemip_wr16(seg + IDEMIP_TCP_OFF_CKSUM, idemip_tcp_cksum_compute(seg, 20u, CLIENT_IP4, SERVER_IP4));
    DispatchIo *const io = IDEMIP_DISPATCH_IO(work);
    io->input_args = (DispatchInputArgs){.frame = g_frame,
                                         .len = IDEMIP_ETH_OFF_PAYLOAD + 40u,
                                         .out = g_reply_frame,
                                         .out_cap = sizeof g_reply_frame,
                                         .desc = IDEMIP_DISPATCH_DESC_NONE};
    Dispatch.input(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    return io;
}

// Sec 5.1. The SYN leaves no state, so the ACE field of the ACK says whether the SYN asked for AccECN: 2 to 7 say that
// it did. The SYN,ACK reflects the ECN field of the SYN, and a SYN for Classic ECN gets no ECN, because nothing would
// bring that back.
void test_a_syn_cookie_brings_the_mode_back(void)
{
    static const struct
    {
        uint8_t syn_ace;
        uint8_t ecn;
        uint8_t reply_ace;
        uint8_t ack_ace;
        embed_bool ecn_listener;
        uint8_t mode;
    } cases[] = {
        {7u, NOT_ECT, 2u, 2u, EMBED_TRUE, IDEMIP_TCP_ACCECN_MODE_ON},
        {7u, CE, 6u, 6u, EMBED_TRUE, IDEMIP_TCP_ACCECN_MODE_ON},
        {1u, NOT_ECT, 2u, 7u, EMBED_TRUE, IDEMIP_TCP_ACCECN_MODE_ON},
        {3u, NOT_ECT, 0u, 0u, EMBED_TRUE, IDEMIP_TCP_ACCECN_MODE_NONE},
        {0u, NOT_ECT, 0u, 1u, EMBED_TRUE, IDEMIP_TCP_ACCECN_MODE_NONE},
        {7u, NOT_ECT, 0u, 2u, EMBED_FALSE, IDEMIP_TCP_ACCECN_MODE_NONE},
    };
    for (size_t i = 0u; i < sizeof cases / sizeof cases[0]; i++)
    {
        dispatch_up();
        TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
        tp->listen_args = (TcpPcbListenArgs){.ip = server.ip,
                                             .port = 5001u,
                                             .backlog = 1u,
                                             .ip_version = 4u,
                                             .rcv_wnd = 4096u,
                                             .ecn = cases[i].ecn_listener};
        TcpPcb.listen(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, tp->status);
        // One half-open connection fills the backlog, so the next SYN gets a cookie.
        (void)segment_in(6000u, 1u, 0u, IDEMIP_TCP_SYN, NOT_ECT);
        const DispatchIo *io = segment_in(
            6001u, 100u, 0u, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACE_FLAGS(cases[i].syn_ace)), cases[i].ecn);
        TEST_ASSERT_EQUAL_INT(IDEMIP_DISPATCH_PCB_NONE, io->pcb_kind);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(cases[i].reply_ace),
                                io->reply.flags);
        io = segment_in(6001u, 101u, io->reply.seq + 1u,
                        (uint16_t)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(cases[i].ack_ace)), NOT_ECT);
        TEST_ASSERT_TRUE((io->tcp_act & IDEMIP_TCP_IN_ACT_ESTABLISHED) != 0u);
        TEST_ASSERT_EQUAL_INT(cases[i].ack_ace == 6u, (io->tcp_act & IDEMIP_TCP_IN_ACT_ECE) != 0u);
        tp->pcb_args.index = io->pcb;
        TcpPcb.load(tcp_pcb_mem);
        TEST_ASSERT_EQUAL_UINT8(cases[i].mode, tp->ctl.accecn.mode);
        TEST_ASSERT_EQUAL_UINT32((cases[i].ack_ace == 6u) ? 6u : (cases[i].mode != 0u) ? 5u : 0u, tp->ctl.accecn.s_cep);
    }
}

// The acknowledgment that dispatch gives for a batch of segments has the count too.
void test_the_acknowledgment_of_a_batch_has_the_count(void)
{
    dispatch_up();
    TcpPcbIo *const tp = IDEMIP_TCP_PCB_IO(tcp_pcb_mem);
    tp->listen_args = (TcpPcbListenArgs){
        .ip = server.ip, .port = 5001u, .backlog = 1u, .ip_version = 4u, .rcv_wnd = 4096u, .ecn = EMBED_TRUE};
    TcpPcb.listen(tcp_pcb_mem);
    const DispatchIo *io = segment_in(6000u, 100u, 0u, (uint16_t)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACE_FLAGS(7u)), NOT_ECT);
    const uint32_t iss = io->reply.seq;
    (void)segment_in(6000u, 101u, iss + 1u, (uint16_t)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(2u)), NOT_ECT);
    for (int i = 0; i < 3; i++)
    {
        io = segment_in(6000u, 101u, iss + 1u, (uint16_t)(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(5u)), CE);
    }
    TEST_ASSERT_TRUE((io->act & IDEMIP_DISPATCH_ACT_ACK_OWED) != 0u);
    Dispatch.tcp_ack(work);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_ACK | IDEMIP_TCP_ACE_FLAGS(8u), io->reply.flags);
}
