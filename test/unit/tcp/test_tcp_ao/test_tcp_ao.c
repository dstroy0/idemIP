// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the TCP Authentication Option of RFC 5925. The known answers come from three places:
//
//   1. the 32 packets of RFC 9235 sec 4 to sec 7, which each side signs and each side checks
//   2. the validation sequence of RFC 9187 sec 6 for the Sequence Number Extension
//   3. an independent TCP-AO over OpenSSL, for a 16-octet AES key, a SHA-1 key longer than its block, and an SNE that
//   is
//      not zero. It gives the MAC of each packet of RFC 9235 too
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/idemip_config.h"

#include "endian/endian.h"

#include "src/tcp/tcp_ao.h"

#include "src/checksum.h"
#include "src/ip/pseudo.h"
#include "src/tcp/tcp_defines.h"

#include "support/borrows.h"
#include <unity.h>

#if IDEMIP_ENABLE_TCP_AO
#include "rfc9235_packets.h"
#endif

// A canary follows the borrow, so a write past the map is visible.
#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_TCP_AO_BORROW + 16))
static embed_u8 *work_a;

static TcpPcbAo g_state;

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_BYTES, idemip_owner_tcp_ao);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = WORK_BYTES);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_TCP_AO_BORROW, .val = CANARY,
               .bytes = WORK_BYTES - IDEMIP_TCP_AO_BORROW);
    g_state = (TcpPcbAo){0};
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_TCP_AO_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work_a[i], "a write landed past IDEMIP_TCP_AO_BORROW");
    }
}

static TcpAoIo *io(void)
{
    return IDEMIP_TCP_AO_IO(work_a);
}

// --- every build -------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    TcpAo.clear(EMBED_NULL);
    TcpAo.policy(EMBED_NULL);
    TcpAo.add(EMBED_NULL);
    TcpAo.remove(EMBED_NULL);
    TcpAo.info(EMBED_NULL);
    TcpAo.open(EMBED_NULL);
    TcpAo.select(EMBED_NULL);
    TcpAo.sign(EMBED_NULL);
    TcpAo.check(EMBED_NULL);
    TEST_PASS();
}

void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_TCP_AO_OFF_IO);
    TEST_ASSERT_TRUE((embed_word)IDEMIP_TCP_AO_OFF_CTX >= EMBED_SIZEOF(TcpAoIo));
    TEST_ASSERT_TRUE((embed_word)IDEMIP_TCP_AO_OFF_WORK >= (embed_word)IDEMIP_TCP_AO_OFF_CTX);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_TCP_AO_BORROW,
                           (embed_word)IDEMIP_TCP_AO_OFF_BLOCK + IDEMIP_TCP_AO_BLOCK_BYTES);
}

// With the feature off, a check has each segment as one without the option, and no other entry but clear works.
void test_with_the_feature_off_a_check_passes_each_segment(void)
{
#if IDEMIP_ENABLE_TCP_AO
    TEST_IGNORE_MESSAGE("the feature is on");
#else
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TcpAo.check(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_ABSENT, io()->verdict);
    void (*const refused[])(embed_u8 *) = {TcpAo.policy, TcpAo.add,    TcpAo.remove, TcpAo.info,
                                           TcpAo.open,   TcpAo.select, TcpAo.sign};
    for (embed_word i = 0u; i < EMBED_SIZEOF(refused) / EMBED_SIZEOF(refused[0]); i++)
    {
        io()->status = IDEMIP_OK;
        refused[i](work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
#endif
}

#if IDEMIP_ENABLE_TCP_AO

#define CLIENT_ID 0x3Du // RFC 9235 sec 3.1.1
#define SERVER_ID 0x54u

static const embed_u8 g_master[10] = {'t', 'e', 's', 't', 'v', 'e', 'c', 't', 'o', 'r'};
static const embed_u8 g_client4[4] = {10u, 11u, 12u, 13u};
static const embed_u8 g_server4[4] = {172u, 27u, 28u, 29u};
static const embed_u8 g_client6[16] = {0xFDu, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 1u};
static const embed_u8 g_server6[16] = {0xFDu, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 2u};

static embed_u8 g_seg[176];

// --- helpers -----------------------------------------------------------------

// Adds a key, and gives the status.
static IdemIpStatus add(TcpAoKeyArgs args)
{
    io()->key_args = args;
    TcpAo.add(work_a);
    return io()->status;
}

// The key of RFC 9235 as one side has it.
static TcpAoKeyArgs rfc_key(const AoPacket *p, embed_bool at_server)
{
    const embed_bool six = (embed_bool)(p->ip_version == 6u);
    TcpAoKeyArgs args = {0};
    args.key = g_master;
    args.key_len = EMBED_SIZEOF(g_master);
    args.ip_version = p->ip_version;
    args.remote_bits = six ? 128u : 32u;
    args.alg = p->alg;
    args.skip_options = p->skip_options;
    if (at_server)
    {
        args.local_ip = six ? g_server6 : g_server4;
        args.remote_ip = six ? g_client6 : g_client4;
        args.local_port = 179u;
        args.send_id = SERVER_ID;
        args.recv_id = CLIENT_ID;
    }
    else
    {
        args.local_ip = six ? g_client6 : g_client4;
        args.remote_ip = six ? g_server6 : g_server4;
        args.remote_port = 179u;
        args.send_id = CLIENT_ID;
        args.recv_id = SERVER_ID;
    }
    return args;
}

// Loads the TCP segment of a packet in g_seg and names it for a sign or a check at one side.
static void load(const AoPacket *p, embed_bool at_server)
{
    const embed_bool six = (embed_bool)(p->ip_version == 6u);
    const embed_word start = six ? 40u : 20u;
    for (embed_word i = start; i < p->len; i++)
    {
        g_seg[i - start] = p->packet[i];
    }
    TcpAoSegArgs *const a = &io()->seg_args;
    a->seg = g_seg;
    a->len = (embed_word)p->len - start;
    a->state = &g_state;
    a->ip_version = p->ip_version;
    a->iss = at_server ? p->server_isn : p->client_isn;
    a->irs = at_server ? p->client_isn : p->server_isn;
    if (at_server)
    {
        a->local_ip = six ? g_server6 : g_server4;
        a->remote_ip = six ? g_client6 : g_client4;
    }
    else
    {
        a->local_ip = six ? g_client6 : g_client4;
        a->remote_ip = six ? g_server6 : g_server4;
    }
}

// The packet of a section.
static const AoPacket *packet(const char *section)
{
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_packets) / EMBED_SIZEOF(g_packets[0]); i++)
    {
        if (section[0] == g_packets[i].section[0] && section[2] == g_packets[i].section[2] &&
            section[4] == g_packets[i].section[4])
        {
            return &g_packets[i];
        }
    }
    TEST_FAIL_MESSAGE("no such section");
    return EMBED_NULL;
}

// The parameters that a connection has when a packet of RFC 9235 comes to its receiver.
static void arrive(const AoPacket *p)
{
    const char item = p->section[4];
    TcpAoSegArgs *const a = &io()->seg_args;
    a->held = (embed_bool)(item != '1');
    a->irs_known = (embed_bool)(item == '3' || item == '4');
    g_state = (TcpPcbAo){0};
    if (a->held)
    {
        g_state.on = EMBED_TRUE;
        g_state.send_id = p->from_server ? CLIENT_ID : SERVER_ID;
        g_state.recv_id = p->from_server ? SERVER_ID : CLIENT_ID;
        g_state.rcv_seq = a->irs_known ? a->irs : 0u;
        g_state.snd_seq = a->iss;
    }
}

static IdemIpTcpAoVerdict check(void)
{
    TcpAo.check(work_a);
    TEST_ASSERT_EQUAL_INT((io()->verdict <= IDEMIP_TCP_AO_UNMATCHED) ? IDEMIP_OK : IDEMIP_ERR, io()->status);
    return io()->verdict;
}

// A clean server with the key of a packet, and the packet at its door.
static const AoPacket *at_the_receiver(const char *section)
{
    const AoPacket *const p = packet(section);
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, !p->from_server)));
    load(p, !p->from_server);
    arrive(p);
    return p;
}

// Where the option is in g_seg.
static embed_word option_at(void)
{
    embed_word at = IDEMIP_TCP_HDR_LEN;
    while (g_seg[at] != IDEMIP_TCP_OPT_AO)
    {
        at = (embed_word)(at + ((g_seg[at] == IDEMIP_TCP_OPT_NOP) ? 1u : g_seg[at + 1u]));
    }
    return at;
}

// --- the packets of RFC 9235 -------------------------------------------------

// Each packet without its IDs, its MAC and its checksum is a segment that the sender built. Sign gives back each octet.
// The TCP checksum of each IPv4 packet in the RFC is not the sum of its octets, and that of each IPv6 packet is. The
// MAC has the checksum at zero, so it is good in both. For IPv4 the test thus sums the segment, which must come to
// zero.
//
// RFC 5925 sec 1.2: "TCP-AO SHOULD be implemented where the protection afforded by TCP authentication is needed,"
// RFC 5925 sec 7.4: "TCP-AO MUST be the last TCP option processed on outgoing segments,"
// RFC 5926 sec 2.2: "All four components MUST be implemented in order for the implementation to be fully compliant with
// this RFC." RFC 5926 sec 2.2: "MUST KDF_HMAC_SHA1 MUST KDF_AES_128_CMAC" RFC 5926 sec 2.2: "Requirement Authentication
// Algorithm ------------ ------------------------ MUST HMAC-SHA-1-96" RFC 5926 sec 2.2: "MUST AES-128-CMAC-96
// [NIST-SP800-38B][FIPS197] Requirement Key Derivation Function (KDF)"
void test_sign_gives_each_packet_of_rfc_9235(void)
{
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_packets) / EMBED_SIZEOF(g_packets[0]); i++)
    {
        const AoPacket *const p = &g_packets[i];
        TcpAo.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, p->from_server)));
        load(p, p->from_server);
        const embed_word start = p->len - io()->seg_args.len;
        g_state = (TcpPcbAo){.on = EMBED_TRUE,
                             .send_id = p->from_server ? SERVER_ID : CLIENT_ID,
                             .recv_id = p->from_server ? CLIENT_ID : SERVER_ID,
                             .snd_seq = io()->seg_args.iss};
        const embed_word at = option_at();
        for (embed_word octet = 2u; octet < IDEMIP_TCP_OPT_AO_LEN; octet++)
        {
            g_seg[at + octet] = 0u;
        }
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg + IDEMIP_TCP_OFF_CKSUM, .val = 0xFFFFu,
                   .width = MMGR_ENDIAN_16);
        TcpAo.sign(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io()->status, p->section);
        embed_u32 sum = 0u;
        TEST_ASSERT_TRUE(idemip_pseudo_accum(&sum, p->ip_version, (embed_u8)IDEMIP_TCP_PROTO, io()->seg_args.local_ip,
                                             io()->seg_args.remote_ip, (embed_u32)io()->seg_args.len));
        TEST_ASSERT_EQUAL_HEX16_MESSAGE(0u, idemip_cksum_final(idemip_cksum_accum(sum, g_seg, io()->seg_args.len)),
                                        p->section);
        if (p->ip_version == 4u)
        {
            g_seg[IDEMIP_TCP_OFF_CKSUM] = p->packet[start + IDEMIP_TCP_OFF_CKSUM];
            g_seg[IDEMIP_TCP_OFF_CKSUM + 1u] = p->packet[start + IDEMIP_TCP_OFF_CKSUM + 1u];
        }
        TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(p->packet + start, g_seg, io()->seg_args.len, p->section);
    }
}

void test_check_takes_each_packet_of_rfc_9235(void)
{
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_packets) / EMBED_SIZEOF(g_packets[0]); i++)
    {
        const AoPacket *const p = at_the_receiver(g_packets[i].section);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_AO_VALID, check(), p->section);
        TEST_ASSERT_EQUAL_UINT8(p->from_server ? SERVER_ID : CLIENT_ID, g_state.peer_key_id);
        TEST_ASSERT_EQUAL_UINT8(p->from_server ? CLIENT_ID : SERVER_ID, g_state.peer_next_id);
        TEST_ASSERT_TRUE(g_state.on);
    }
}

// The MAC covers each octet but the checksum, so no segment with one other bit is good. RFC 9235 sec 8.4 names the
// parts that an implementation can miss.
//
// RFC 5925 sec 1.2: "TCP-AO SHOULD be implemented where the protection afforded by TCP authentication is needed,"
// RFC 5925 sec 7.3: "TCP segments whose TCP-AO does not validate MUST be silently discarded."
void test_no_bit_of_a_packet_can_change(void)
{
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_packets) / EMBED_SIZEOF(g_packets[0]); i++)
    {
        const AoPacket *const p = &g_packets[i];
        if (p->skip_options)
        {
            continue;
        }
        const embed_word len = (embed_word)((embed_word)p->len - ((p->ip_version == 6u) ? 40u : 20u));
        for (embed_word octet = 0u; octet < len; octet++)
        {
            if (octet == IDEMIP_TCP_OFF_CKSUM || octet == IDEMIP_TCP_OFF_CKSUM + 1u || octet == 2u || octet == 3u)
            {
                continue; // the checksum, and the port of the key
            }
            (void)at_the_receiver(p->section);
            g_seg[octet] ^= (embed_u8)(1u << (octet & 7u));
            TcpAo.check(work_a);
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, p->section);
        }
    }
}

// sec 5.1: without the options, a middlebox can change one. With them, it cannot.
void test_the_option_flag_says_what_the_mac_covers(void)
{
    (void)at_the_receiver("4.2.1");
    g_seg[IDEMIP_TCP_HDR_LEN + 3u] ^= 1u; // the MSS
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, check());
    (void)at_the_receiver("4.1.1");
    g_seg[IDEMIP_TCP_HDR_LEN + 3u] ^= 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_DROP_MAC, check());
}

// The three cases of the independent implementation.
static void signs_as(const char *section, const embed_u8 *key, embed_u16 key_len, embed_u32 sne, const embed_u8 *mac)
{
    const AoPacket *const p = packet(section);
    TcpAoKeyArgs args = rfc_key(p, EMBED_FALSE);
    args.key = key;
    args.key_len = key_len;
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(args));
    load(p, EMBED_FALSE);
    // Explicit cast narrows the read to its width.
    g_state = (TcpPcbAo){.on = EMBED_TRUE,
                         .send_id = CLIENT_ID,
                         .recv_id = SERVER_ID,
                         .snd_sne = sne,
                         .snd_seq = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                          .src = g_seg + IDEMIP_TCP_OFF_SEQ, .width = MMGR_ENDIAN_32)};
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(mac, g_seg + option_at() + IDEMIP_TCP_OPT_AO_OFF_MAC, IDEMIP_TCP_OPT_AO_MAC_LEN);
}

void test_the_macs_of_an_independent_implementation(void)
{
    static const embed_u8 aes16[] = {0x3Du, 0x75u, 0x16u, 0x3Cu, 0x27u, 0x4Au,
                                     0xE1u, 0x80u, 0x28u, 0x3Eu, 0x7Eu, 0xA2u};
    static const embed_u8 sha80[] = {0x9Au, 0x62u, 0x0Eu, 0xD3u, 0xA6u, 0x2Eu,
                                     0x00u, 0x7Bu, 0xDAu, 0x4Bu, 0x3Bu, 0xE2u};
    static const embed_u8 sne1[] = {0x32u, 0x68u, 0x9Eu, 0xE0u, 0x89u, 0xE3u, 0x3Fu, 0xA8u, 0xFCu, 0x86u, 0xB4u, 0xA6u};
    static const embed_u8 sne4[] = {0xE6u, 0xB1u, 0xC2u, 0x7Fu, 0xDFu, 0x37u, 0xF0u, 0xBAu, 0xCCu, 0x87u, 0xDBu, 0xC8u};
    static embed_u8 counted[80];
    for (embed_word i = 0u; i < EMBED_SIZEOF(counted); i++)
    {
        counted[i] = (embed_u8)i;
    }
    signs_as("5.1.3", counted, 16u, 0u, aes16);
    if (IDEMIP_TCP_AO_KEY_MAX >= EMBED_SIZEOF(counted))
    {
        signs_as("4.1.3", counted, (embed_u16)EMBED_SIZEOF(counted), 0u, sha80);
    }
    signs_as("4.1.3", g_master, EMBED_SIZEOF(g_master), 1u, sne1);
    signs_as("7.1.3", g_master, EMBED_SIZEOF(g_master), 0x01020304u, sne4);
}

// --- the Sequence Number Extension -------------------------------------------

// RFC 9187 sec 6, in the order that the numbers come. A sender that has each extension signs, and a receiver that has
// only the numbers must find the same extension.
void test_the_receiver_extends_the_sequence_of_rfc_9187(void)
{
    static const embed_u32 sequence[][2] = {
        {0u, 0x00000000u}, {0u, 0x30000000u}, {0u, 0x90000000u}, {0u, 0x70000000u}, {0u, 0xA0000000u},
        {1u, 0x00000001u}, {0u, 0xE0000000u}, {1u, 0x00000000u}, {1u, 0x7FFFFFFFu}, {1u, 0x00000000u},
        {1u, 0x50000000u}, {1u, 0x80000000u}, {1u, 0x00000001u}, {1u, 0x40000000u}, {1u, 0x90000000u},
        {1u, 0xB0000000u}, {2u, 0x0FFFFFFFu}, {2u, 0x20000000u}, {2u, 0x90000000u}, {2u, 0x70000000u},
        {2u, 0xA0000000u}, {3u, 0x00004000u}, {2u, 0xD0000000u}, {3u, 0x20000000u}, {3u, 0x90000000u},
        {3u, 0x70000000u}, {3u, 0xA0000000u}, {4u, 0x00004000u}, {3u, 0xD0000000u}};
    const AoPacket *const p = packet("4.1.3");
    TcpPcbAo receiver = {.on = EMBED_TRUE, .send_id = SERVER_ID, .recv_id = CLIENT_ID};
    for (embed_word i = 0u; i < EMBED_SIZEOF(sequence) / EMBED_SIZEOF(sequence[0]); i++)
    {
        TcpAo.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, EMBED_FALSE)));
        load(p, EMBED_FALSE);
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg + IDEMIP_TCP_OFF_SEQ, .val = sequence[i][1],
                   .width = MMGR_ENDIAN_32);
        g_state = (TcpPcbAo){.on = EMBED_TRUE,
                             .send_id = CLIENT_ID,
                             .recv_id = SERVER_ID,
                             .snd_sne = sequence[i][0],
                             .snd_seq = sequence[i][1]};
        TcpAo.sign(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);

        TcpAo.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, EMBED_TRUE)));
        TcpAoSegArgs *const a = &io()->seg_args;
        a->local_ip = g_server4;
        a->remote_ip = g_client4;
        a->iss = p->server_isn;
        a->irs = p->client_isn;
        a->held = EMBED_TRUE;
        a->irs_known = EMBED_TRUE;
        a->state = &receiver;
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_AO_VALID, check(), "the receiver found another extension");
    }
    TEST_ASSERT_EQUAL_UINT32(4u, receiver.rcv_sne);
    TEST_ASSERT_EQUAL_UINT32(0x00004000u, receiver.rcv_seq);
}

// The sender's own extension: up at the wrap, and back down for a retransmission from before it.
void test_the_sender_extends_its_sequence_numbers(void)
{
    const AoPacket *const p = packet("4.1.3");
    static embed_u8 first[IDEMIP_TCP_OPT_AO_MAC_LEN];
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, EMBED_FALSE)));
    load(p, EMBED_FALSE);
    g_state = (TcpPcbAo){.on = EMBED_TRUE, .send_id = CLIENT_ID, .recv_id = SERVER_ID, .snd_seq = 0xFFFFFFF0u};
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg + IDEMIP_TCP_OFF_SEQ, .val = 0xFFFFFFF8u,
               .width = MMGR_ENDIAN_32);
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, g_state.snd_sne);
    for (embed_word i = 0u; i < EMBED_SIZEOF(first); i++)
    {
        first[i] = g_seg[option_at() + IDEMIP_TCP_OPT_AO_OFF_MAC + i];
    }
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg + IDEMIP_TCP_OFF_SEQ, .val = 0x10u,
               .width = MMGR_ENDIAN_32);
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_UINT32(1u, g_state.snd_sne);
    TEST_ASSERT_EQUAL_UINT32(0x10u, g_state.snd_seq);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg + IDEMIP_TCP_OFF_SEQ, .val = 0xFFFFFFF8u,
               .width = MMGR_ENDIAN_32);
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1u, g_state.snd_sne, "a retransmission moved the mark");
    TEST_ASSERT_EQUAL_HEX8_ARRAY_MESSAGE(first, g_seg + option_at() + IDEMIP_TCP_OPT_AO_OFF_MAC, EMBED_SIZEOF(first),
                                         "a retransmission got another extension");
}

// A bad segment moves nothing. Without that, one false segment could move the extension away from that of the peer.
void test_a_bad_segment_moves_no_state(void)
{
    // Explicit cast narrows the read to its width.
    (void)at_the_receiver("4.1.3");
    const TcpPcbAo before = g_state;
    g_seg[io()->seg_args.len - 1u] ^= 1u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg + IDEMIP_TCP_OFF_SEQ,
               .val = (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_seg + IDEMIP_TCP_OFF_SEQ,
                                            .width = MMGR_ENDIAN_32) +
                      0x70000000u,
               .width = MMGR_ENDIAN_32);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_DROP_MAC, check());
    TEST_ASSERT_EQUAL_UINT32(before.rcv_seq, g_state.rcv_seq);
    TEST_ASSERT_EQUAL_UINT8(before.peer_key_id, g_state.peer_key_id);
}

// --- the connection ----------------------------------------------------------

// sec 6.1: the first segment gives a connection its keys. The state has the ISN of the peer.
void test_a_syn_starts_the_parameters_of_its_connection(void)
{
    const AoPacket *const p = at_the_receiver("4.1.1");
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, check());
    TEST_ASSERT_EQUAL_UINT8(SERVER_ID, g_state.send_id);
    TEST_ASSERT_EQUAL_UINT8(CLIENT_ID, g_state.recv_id);
    TEST_ASSERT_EQUAL_UINT32(p->client_isn, g_state.rcv_seq);
    TEST_ASSERT_EQUAL_UINT32(0u, g_state.rcv_sne);
}

// sec 7.5 step 2.e: the peer asks for a key that this end does not have, so "no action is required". The connection
// keeps the key of its first segment.
void test_a_syn_that_asks_for_no_key_leaves_the_one_of_its_connection(void)
{
    static embed_u8 copy[EMBED_SIZEOF(g_seg)];
    const AoPacket *const p = packet("4.1.1");
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, EMBED_FALSE)));
    load(p, EMBED_FALSE);
    g_state = (TcpPcbAo){.on = EMBED_TRUE, .send_id = CLIENT_ID, .recv_id = 0x77u, .snd_seq = p->client_isn};
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = copy, .src = g_seg, .bytes = EMBED_SIZEOF(copy));
    (void)at_the_receiver("4.1.1");
    EMBED_CALL(memor.cpy, MemoriaCfg, .dst = g_seg, .src = copy, .bytes = EMBED_SIZEOF(copy));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, check());
    TEST_ASSERT_EQUAL_UINT8(0x77u, g_state.peer_next_id);
    TEST_ASSERT_EQUAL_UINT8(SERVER_ID, g_state.send_id);
}

// The ACK of a handshake with a SYN cookie has no TCB. It is one past the ISN of each side, and those give its keys.
void test_the_ack_of_a_cookie_checks_without_a_tcb(void)
{
    const AoPacket *const p = at_the_receiver("4.1.3");
    io()->seg_args.held = EMBED_FALSE;
    io()->seg_args.irs_known = EMBED_FALSE;
    // Explicit cast narrows the read to its width.
    g_state = (TcpPcbAo){0};
    TEST_ASSERT_EQUAL_UINT32(p->client_isn + 1u,
                             (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_seg + IDEMIP_TCP_OFF_SEQ,
                                                   .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, check());
    TEST_ASSERT_EQUAL_UINT32(p->server_isn, g_state.snd_seq);
    TEST_ASSERT_EQUAL_UINT32(p->client_isn + 1u, g_state.rcv_seq);
}

// A segment that must have the ISN pair and does not is never good, with any MAC.
void test_a_segment_with_no_isn_pair_is_not_good(void)
{
    (void)at_the_receiver("4.1.4");
    io()->seg_args.irs_known = EMBED_FALSE; // SYN-SENT, and no SYN
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_DROP_MAC, check());
    (void)at_the_receiver("4.1.3");
    io()->seg_args.held = EMBED_FALSE;
    g_seg[13] = IDEMIP_TCP_RST; // no TCB, and no ACK
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_DROP_MAC, check());
}

// Anyone can send an old SYN again. On a connection that has the ISN of its peer, a good one moves nothing.
void test_a_syn_on_a_connection_moves_no_state(void)
{
    const AoPacket *const p = at_the_receiver("4.1.1");
    io()->seg_args.held = EMBED_TRUE;
    io()->seg_args.irs_known = EMBED_TRUE;
    g_state = (TcpPcbAo){
        .on = EMBED_TRUE, .send_id = SERVER_ID, .recv_id = CLIENT_ID, .rcv_sne = 3u, .rcv_seq = p->client_isn - 100u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, check());
    TEST_ASSERT_EQUAL_UINT32(3u, g_state.rcv_sne);
    TEST_ASSERT_EQUAL_UINT32(p->client_isn - 100u, g_state.rcv_seq);
}

// RFC 5925 sec 7.1: "MUST be augmented so that an MKT can be configured."
void test_open_starts_the_option_where_a_key_matches(void)
{
    const AoPacket *const p = packet("4.1.1");
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, EMBED_FALSE)));
    TcpAoConnArgs *const c = &io()->conn_args;
    *c = (TcpAoConnArgs){.state = &g_state,
                         .local_ip = g_client4,
                         .remote_ip = g_server4,
                         .local_port = 59863u,
                         .remote_port = 179u,
                         .ip_version = 4u};
    TcpAo.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_TRUE(g_state.on);
    TEST_ASSERT_EQUAL_UINT8(CLIENT_ID, g_state.send_id);
    TEST_ASSERT_EQUAL_UINT8(SERVER_ID, g_state.recv_id);

    c->remote_port = 80u; // the key has port 179
    TcpAo.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_FALSE(g_state.on);

    const TcpAoConnArgs good = *c;
    TcpAoConnArgs bad[4] = {good, good, good, good};
    bad[0].state = EMBED_NULL;
    bad[1].local_ip = EMBED_NULL;
    bad[2].remote_ip = EMBED_NULL;
    bad[3].ip_version = 5u;
    for (embed_word i = 0u; i < 4u; i++)
    {
        *c = bad[i];
        TcpAo.open(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
}

// Two keys for the pair of RFC 9235, and the second has the IDs one above.
static void two_keys(embed_bool at_server)
{
    const AoPacket *const p = packet("4.1.3");
    TcpAoKeyArgs next = rfc_key(p, at_server);
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(next));
    next.send_id++;
    next.recv_id++;
    next.alg = IDEMIP_TCP_AO_AES128;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(next));
    TEST_ASSERT_EQUAL_UINT8(1u, io()->index);
}

// RFC 5925 sec 3.3: "An outgoing TCP segment MUST match at most one desired MKT, indicated by the segment's socket
// pair."
//
// RFC 5925 sec 4: "Every TCP connection in a non-IDLE state MUST have at most one current_key specified."
// RFC 5925 sec 4: "Each TCP connection in a non-IDLE state MUST have at most one rnext_key specified."
// RFC 5925 sec 7.1: "TCP STATUS SHOULD be augmented to allow the MKTs of a current or pending connection to be read
// (for confirmation)."
// RFC 5925 sec 7.1: "MUST be augmented so that the preferred outgoing MKT (current_key) and/or the preferred incoming
// MKT (rnext_key) of a connection can be indicated."
void test_select_changes_the_keys_of_a_connection(void)
{
    if (IDEMIP_TCP_AO_KEYS < 2u)
    {
        TEST_IGNORE_MESSAGE("one place for a key");
    }
    two_keys(EMBED_FALSE);
    TcpAoConnArgs *const c = &io()->conn_args;
    *c = (TcpAoConnArgs){.state = &g_state,
                         .local_ip = g_client4,
                         .remote_ip = g_server4,
                         .local_port = 59863u,
                         .remote_port = 179u,
                         .ip_version = 4u};
    TcpAo.open(work_a);
    c->send_id = CLIENT_ID;
    c->recv_id = SERVER_ID + 1u;
    TcpAo.select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_UINT8(CLIENT_ID, g_state.send_id);
    TEST_ASSERT_EQUAL_UINT8(SERVER_ID + 1u, g_state.recv_id);

    c->send_id = 0x77u;
    TcpAo.select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    c->send_id = CLIENT_ID + 1u;
    c->recv_id = 0x77u;
    TcpAo.select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(CLIENT_ID, g_state.send_id, "a refused select changed a key");

    c->recv_id = SERVER_ID;
    g_state.on = EMBED_FALSE;
    TcpAo.select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    c->state = EMBED_NULL;
    TcpAo.select(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// sec 7.5 step 2.e: the RNextKeyID of a good segment moves the key that signs, where the key is there.
//
// RFC 5925 sec 4: "Every TCP connection in a non-IDLE state MUST have at most one current_key specified."
// RFC 5925 sec 7.1: "MUST be augmented so that the KeyID and RNextKeyID of a recently received segment is available to
// the user out of band"
void test_the_next_key_of_the_peer_moves_the_current_key(void)
{
    if (IDEMIP_TCP_AO_KEYS < 2u)
    {
        TEST_IGNORE_MESSAGE("one place for a key");
    }
    static const struct
    {
        embed_u8 asked;
        embed_u8 send_id;
    } cases[] = {{SERVER_ID, SERVER_ID}, {SERVER_ID + 1u, SERVER_ID + 1u}, {0x77u, SERVER_ID}};
    const AoPacket *const p = packet("4.1.3");
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        TcpAo.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(p, EMBED_FALSE)));
        load(p, EMBED_FALSE);
        g_state =
            (TcpPcbAo){.on = EMBED_TRUE, .send_id = CLIENT_ID, .recv_id = cases[i].asked, .snd_seq = p->client_isn};
        TcpAo.sign(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);

        const TcpAoSegArgs sent = io()->seg_args;
        two_keys(EMBED_TRUE);
        io()->seg_args = sent;
        io()->seg_args.local_ip = g_server4;
        io()->seg_args.remote_ip = g_client4;
        io()->seg_args.iss = p->server_isn;
        io()->seg_args.irs = p->client_isn;
        arrive(p);
        TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_VALID, check());
        TEST_ASSERT_EQUAL_UINT8(cases[i].send_id, g_state.send_id);
        TEST_ASSERT_EQUAL_UINT8(cases[i].asked, g_state.peer_next_id);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(CLIENT_ID, g_state.recv_id, "the peer moved the key that only the user moves");
    }
}

// --- the verdicts ------------------------------------------------------------

// Rewrites the options of g_seg: octets, then NOP up to the length of the header.
static void set_options(const embed_u8 *octets, embed_word len)
{
    const embed_word hdr_len = (embed_word)(g_seg[12] >> 4) << 2;
    for (embed_word i = IDEMIP_TCP_HDR_LEN; i < hdr_len; i++)
    {
        g_seg[i] = (i - IDEMIP_TCP_HDR_LEN < len) ? octets[i - IDEMIP_TCP_HDR_LEN] : IDEMIP_TCP_OPT_NOP;
    }
}

// sec 2.2 and sec 7.5, each segment that must go, with the reason for it.
//
// RFC 5925 sec 2.2: "An endpoint MUST NOT use TCP-AO for the same connection in which TCP MD5 is used."
// RFC 5925 sec 2.2: "When both options appear, TCP MUST silently discard the segment."
// RFC 5925 sec 2.2: "A single TCP segment MUST NOT have more than one TCP-AO in its options sequence."
// RFC 5925 sec 2.2: "When multiple TCP-AOs appear, TCP MUST discard the segment."
// RFC 5925 sec 2.2: "The Length value MUST be greater than or equal to 4."
// RFC 5925 sec 2.2: "When the Length value is less than 4, TCP MUST discard the segment."
// RFC 5925 sec 2.2: "The Length value MUST be consistent with the TCP header length."
// RFC 5925 sec 2.2: "When the Length value is invalid, TCP MUST discard the segment."
void test_a_bad_option_drops_the_segment(void)
{
    static const embed_u8 two[] = {29u, 4u, CLIENT_ID, SERVER_ID, 29u, 4u, CLIENT_ID, SERVER_ID};
    static const embed_u8 three_long[] = {29u, 3u, CLIENT_ID};
    static const embed_u8 with_md5[] = {29u, 4u, CLIENT_ID, SERVER_ID, 19u, 18u, 0u, 0u, 0u, 0u, 0u,
                                        0u,  0u, 0u,        0u,        0u,  0u,  0u, 0u, 0u, 0u, 0u};
    static const embed_u8 md5_first[] = {19u, 2u, 29u, 4u, CLIENT_ID, SERVER_ID};
    static const embed_u8 short_mac[] = {29u, 8u, CLIENT_ID, SERVER_ID, 0u, 0u, 0u, 0u};
    static const embed_u8 other_key[] = {29u, 16u, 0x77u, SERVER_ID, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 no_option[] = {8u, 10u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 after_the_end[] = {0u, 29u, 4u, CLIENT_ID, SERVER_ID};
    static const embed_u8 after_a_short_one[] = {8u, 1u, 29u, 4u, CLIENT_ID, SERVER_ID};
    static const embed_u8 past_the_header[] = {29u, 60u, CLIENT_ID, SERVER_ID};
    static const embed_u8 no_length[] = {29u, 0u, CLIENT_ID, SERVER_ID};
    static const embed_u8 length_of_one[] = {29u, 1u, CLIENT_ID, SERVER_ID};
    static const embed_u8 second_is_bad[] = {29u, 4u, CLIENT_ID, SERVER_ID, 29u, 0u};
    static const struct
    {
        const embed_u8 *octets;
        embed_word len;
        IdemIpTcpAoVerdict verdict;
    } cases[] = {{two, EMBED_SIZEOF(two), IDEMIP_TCP_AO_DROP_OPTION},
                 {three_long, EMBED_SIZEOF(three_long), IDEMIP_TCP_AO_DROP_OPTION},
                 {with_md5, EMBED_SIZEOF(with_md5), IDEMIP_TCP_AO_DROP_OPTION},
                 {md5_first, EMBED_SIZEOF(md5_first), IDEMIP_TCP_AO_DROP_OPTION},
                 {short_mac, EMBED_SIZEOF(short_mac), IDEMIP_TCP_AO_DROP_LENGTH},
                 {other_key, EMBED_SIZEOF(other_key), IDEMIP_TCP_AO_DROP_KEY},
                 {no_option, EMBED_SIZEOF(no_option), IDEMIP_TCP_AO_DROP_MISSING},
                 {after_the_end, EMBED_SIZEOF(after_the_end), IDEMIP_TCP_AO_DROP_MISSING},
                 {after_a_short_one, EMBED_SIZEOF(after_a_short_one), IDEMIP_TCP_AO_DROP_MISSING},
                 {past_the_header, EMBED_SIZEOF(past_the_header), IDEMIP_TCP_AO_DROP_OPTION},
                 {no_length, EMBED_SIZEOF(no_length), IDEMIP_TCP_AO_DROP_OPTION},
                 {length_of_one, EMBED_SIZEOF(length_of_one), IDEMIP_TCP_AO_DROP_OPTION},
                 {second_is_bad, EMBED_SIZEOF(second_is_bad), IDEMIP_TCP_AO_DROP_OPTION}};
    for (embed_word held = 0u; held < 2u; held++)
    {
        for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
        {
            (void)at_the_receiver("4.1.3");
            io()->seg_args.held = (embed_bool)(held != 0u);
            set_options(cases[i].octets, cases[i].len);
            TEST_ASSERT_EQUAL_INT(cases[i].verdict, check());
        }
    }
    // A kind in the last octet of the header has no room for its length.
    (void)at_the_receiver("4.1.3");
    set_options(EMBED_NULL, 0u);
    g_seg[((embed_word)(g_seg[12] >> 4) << 2) - 1u] = IDEMIP_TCP_OPT_AO;
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_DROP_OPTION, check());
    // sec 2.2 discards such a segment with no key for its pair too.
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_DROP_OPTION, check());
}

// sec 7.3: a segment with the option and no key for its pair is good by default, and the policy can discard it.
//
// RFC 5925 sec 7.3: "All TCP segments MUST be checked against the set of MKTs for matching TCP connection identifiers."
// RFC 5925 sec 7.3: "A TCP-AO implementation MUST allow for configuration of the behavior of segments with TCP-AO but
// that do not match an MKT."
// RFC 5925 sec 7.3: "The initial default of this configuration SHOULD be to silently accept such connections."
// RFC 5925 sec 7.3: "Silent discard events SHOULD be signaled to the user as a warning,"
// RFC 5925 sec 7.3: "Both warnings, if available, MUST be accessible via the STATUS interface."
void test_the_policy_says_what_an_unmatched_option_is(void)
{
    (void)at_the_receiver("4.1.1");
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_UNMATCHED, check());
    TEST_ASSERT_FALSE(g_state.on);
    io()->discard = EMBED_TRUE;
    TcpAo.policy(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_DROP_UNMATCHED, check());
    set_options(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_ABSENT, check());

    io()->index = 0u;
    TcpAo.info(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_FALSE(io()->info.in_use);
    TEST_ASSERT_EQUAL_UINT32(1u, io()->info.counts[IDEMIP_TCP_AO_UNMATCHED]);
    TEST_ASSERT_EQUAL_UINT32(1u, io()->info.counts[IDEMIP_TCP_AO_DROP_UNMATCHED]);
    TEST_ASSERT_EQUAL_UINT32(1u, io()->info.counts[IDEMIP_TCP_AO_ABSENT]);
    TEST_ASSERT_EQUAL_UINT32(0u, io()->info.counts[IDEMIP_TCP_AO_VALID]);
}

// A connection that started without the option goes on without it, where a key for its pair comes later.
void test_a_key_does_not_change_a_connection_without_the_option(void)
{
    (void)at_the_receiver("4.1.3");
    g_state.on = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_UNMATCHED, check());
    set_options(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_ABSENT, check());
}

// --- the keys ----------------------------------------------------------------

// The pair of a segment against the parts of a connection identifier: sec 3.1 has a range or a wildcard for each part.
//
// RFC 5925 sec 3.3: "such information MUST NOT include values in any TCP option fields."
// RFC 5925 sec 3.3: "An incoming TCP segment including TCP-AO MUST match exactly one MKT, indicated solely by the
// segment's socket pair and its TCP-AO KeyID."
// RFC 5925 sec 7.1: "TCP STATUS SHOULD be augmented to allow the MKTs of a current or pending connection to be read
// (for confirmation)."
void test_a_key_matches_by_each_part_of_its_connection_identifier(void)
{
    static const embed_u8 near4[4] = {10u, 11u, 8u, 1u}; // the same first 20 bits as 10.11.12.13, and no more than 21
    static const embed_u8 other4[4] = {10u, 12u, 12u, 13u};
    const TcpAoKeyArgs base = rfc_key(packet("4.1.1"), EMBED_TRUE);
    TcpAoKeyArgs keys[11];
    embed_bool matches[11];
    embed_word count = 0u;
#define CASE(member_, value_, matches_)                                                                                \
    keys[count] = base;                                                                                                \
    keys[count].member_ = (value_);                                                                                    \
    matches[count] = (matches_);                                                                                       \
    count++
    CASE(local_ip, EMBED_NULL, EMBED_TRUE);
    CASE(local_ip, other4, EMBED_FALSE);
    CASE(remote_ip, other4, EMBED_FALSE);
    CASE(remote_bits, 0u, EMBED_TRUE);
    CASE(local_port, 0u, EMBED_TRUE);
    CASE(local_port, 180u, EMBED_FALSE);
    CASE(remote_port, 59863u, EMBED_TRUE);
    CASE(remote_port, 59864u, EMBED_FALSE);
    CASE(remote_ip, near4, EMBED_TRUE);
    keys[count - 1u].remote_bits = 20u;
    CASE(remote_ip, near4, EMBED_FALSE);
    keys[count - 1u].remote_bits = 22u;
    CASE(remote_ip, other4, EMBED_FALSE);
    keys[count - 1u].remote_bits = 20u;
#undef CASE
    for (embed_word i = 0u; i < count; i++)
    {
        (void)at_the_receiver("4.1.1");
        io()->index = 0u;
        TcpAo.remove(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(keys[i]));
        TEST_ASSERT_EQUAL_INT(matches[i] ? IDEMIP_TCP_AO_VALID : IDEMIP_TCP_AO_UNMATCHED, check());
    }
    // A key of the other version never matches.
    (void)at_the_receiver("4.1.1");
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(rfc_key(packet("6.1.1"), EMBED_TRUE)));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_UNMATCHED, check());
}

// sec 3.1: "The IDs of MKTs MUST NOT overlap where their TCP connection identifiers overlap."
//
// RFC 5925 sec 3.1: "MKT IDs MUST support any value, 0-255 inclusive."
// RFC 5925 sec 3.1: "IDs MUST NOT be assumed to be randomly assigned."
// RFC 5925 sec 3.1: "Components of an MKT MUST NOT change during a connection."
// RFC 5925 sec 3.3: "An outgoing TCP segment MUST match at most one desired MKT, indicated by the segment's socket
// pair."
// RFC 5925 sec 7.1: "TCP STATUS SHOULD be augmented to allow the MKTs of a current or pending connection to be read
// (for confirmation)."
void test_add_refuses_an_id_that_overlaps(void)
{
    static const embed_u8 other4[4] = {10u, 12u, 12u, 13u};
    if (IDEMIP_TCP_AO_KEYS < 2u)
    {
        TEST_IGNORE_MESSAGE("one place for a key");
    }
    TcpAoKeyArgs base = rfc_key(packet("4.1.1"), EMBED_TRUE);
    base.remote_port = 5000u;
    TcpAoKeyArgs apart[5] = {base, base, base, base, base};
    apart[0].remote_ip = other4;
    apart[1].local_ip = other4;
    apart[2].local_port = 180u;
    apart[3].remote_port = 5001u;
    apart[4].send_id++;
    apart[4].recv_id++;
    TcpAoKeyArgs over[7] = {base, base, base, base, base, base, base};
    over[1].send_id++; // the RecvID is the same
    over[2].recv_id++;
    over[3].local_ip = EMBED_NULL;
    over[4].local_port = 0u;
    over[5].remote_port = 0u;
    over[6].remote_ip = other4;
    over[6].remote_bits = 8u; // 10.0.0.0/8 has 10.11.12.13
    for (embed_word i = 0u; i < 5u; i++)
    {
        TcpAo.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(base));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(apart[i]));
    }
    for (embed_word i = 0u; i < 7u; i++)
    {
        TcpAo.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(base));
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, add(over[i]));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_AO_NONE, io()->index);
        // The same two the other way round.
        TcpAo.clear(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(over[i]));
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, add(base));
    }
    TcpAo.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(base));
    TcpAoKeyArgs six = rfc_key(packet("6.1.1"), EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, add(six), "the two versions overlap");
}

void test_add_refuses_a_bad_operand(void)
{
    const TcpAoKeyArgs base = rfc_key(packet("4.1.1"), EMBED_TRUE);
    TcpAoKeyArgs bad[7] = {base, base, base, base, base, base, base};
    bad[0].key = EMBED_NULL;
    bad[1].remote_ip = EMBED_NULL;
    bad[2].ip_version = 0u;
    bad[3].key_len = 0u;
    bad[4].key_len = IDEMIP_TCP_AO_KEY_MAX + 1u;
    bad[5].alg = IDEMIP_TCP_AO_ALGS;
    bad[6].remote_bits = 33u;
    TcpAo.clear(work_a);
    for (embed_word i = 0u; i < 7u; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, add(bad[i]));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_AO_NONE, io()->index);
    }
}

// RFC 5925 sec 7.1: "A TCP-AO implementation MUST allow the set of MKTs for ongoing TCP connections (i.e., not in the
// CLOSED state) to be modified."
//
// RFC 5925 sec 7.1: "TCP STATUS SHOULD be augmented to allow the MKTs of a current or pending connection to be read
// (for confirmation)."
void test_a_full_table_is_busy_and_a_remove_frees_a_place(void)
{
    TcpAoKeyArgs args = rfc_key(packet("4.1.1"), EMBED_TRUE);
    TcpAo.clear(work_a);
    for (embed_u8 i = 0u; i < IDEMIP_TCP_AO_KEYS; i++)
    {
        args.send_id = i;
        args.recv_id = i;
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(args));
        TEST_ASSERT_EQUAL_UINT8(i, io()->index);
    }
    args.send_id = 0xF0u;
    args.recv_id = 0xF1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, add(args));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_TCP_AO_NONE, io()->index);
    io()->index = 0u;
    TcpAo.remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TcpAo.remove(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a place with no key");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, add(args));
    TcpAo.info(work_a);
    TEST_ASSERT_TRUE(io()->info.in_use);
    TEST_ASSERT_EQUAL_UINT8(0xF0u, io()->info.send_id);
    TEST_ASSERT_EQUAL_UINT8(0xF1u, io()->info.recv_id);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_AO_SHA1, io()->info.alg);
    io()->index = IDEMIP_TCP_AO_KEYS;
    TcpAo.info(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    TcpAo.remove(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// --- what is refused ---------------------------------------------------------

void test_a_borrow_that_was_not_cleared_is_refused(void)
{
    load(packet("4.1.1"), EMBED_TRUE);
    io()->conn_args =
        (TcpAoConnArgs){.state = &g_state, .local_ip = g_server4, .remote_ip = g_client4, .ip_version = 4u};
    io()->key_args = rfc_key(packet("4.1.1"), EMBED_TRUE);
    void (*const refused[])(embed_u8 *) = {TcpAo.policy, TcpAo.add,    TcpAo.remove, TcpAo.info,
                                           TcpAo.open,   TcpAo.select, TcpAo.sign,   TcpAo.check};
    for (embed_word i = 0u; i < EMBED_SIZEOF(refused) / EMBED_SIZEOF(refused[0]); i++)
    {
        io()->status = IDEMIP_OK;
        io()->index = 0u;
        refused[i](work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
}

void test_a_bad_segment_operand_is_refused(void)
{
    (void)at_the_receiver("4.1.3");
    const TcpAoSegArgs good = io()->seg_args;
    TcpAoSegArgs bad[7] = {good, good, good, good, good, good, good};
    bad[0].seg = EMBED_NULL;
    bad[1].state = EMBED_NULL;
    bad[2].local_ip = EMBED_NULL;
    bad[3].remote_ip = EMBED_NULL;
    bad[4].ip_version = 5u;
    bad[5].len = IDEMIP_TCP_HDR_LEN - 1u;
#if EMBED_WORD_BITS > 16
    bad[6].len = 0x10000u;
#else
    bad[6].len = 0u;
#endif
    for (embed_word i = 0u; i < 7u; i++)
    {
        io()->seg_args = bad[i];
        TcpAo.check(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
        TcpAo.sign(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    }
    io()->seg_args = good;
    g_seg[12] = 0x40u; // a header of sixteen octets
    TcpAo.check(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    g_seg[12] = 0xF0u; // a header longer than the segment
    io()->seg_args.len = 40u;
    TcpAo.check(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
}

// A segment that has no option must not go on a connection that needs it, and so sign is ERR for each such segment.
void test_sign_refuses_a_segment_that_it_cannot_sign(void)
{
    const AoPacket *const p = at_the_receiver("4.1.4"); // the client signs here, and its key is there
    // Explicit cast narrows the read to its width.
    static const embed_u8 two[] = {29u, 4u, 0u, 0u, 29u, 4u, 0u, 0u};
    load(p, EMBED_FALSE);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg, .val = 59863u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_seg + 2u, .val = 179u, .width = MMGR_ENDIAN_16);
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    g_state.send_id = 0x77u;
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a key that is gone signed");
    g_state.send_id = CLIENT_ID;
    set_options(EMBED_NULL, 0u);
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io()->status, "a segment with no option is signed");
    set_options(two, EMBED_SIZEOF(two));
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io()->status);
    // Without the option on the connection, the segment goes as it is.
    g_state.on = EMBED_FALSE;
    // Explicit cast narrows the read to its width.
    const embed_u16 sum = (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_seg + IDEMIP_TCP_OFF_CKSUM,
                                                .width = MMGR_ENDIAN_16);
    TcpAo.sign(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io()->status);
    TEST_ASSERT_EQUAL_HEX16(sum, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                       .src = g_seg + IDEMIP_TCP_OFF_CKSUM, .width = MMGR_ENDIAN_16));
}

#endif // IDEMIP_ENABLE_TCP_AO
