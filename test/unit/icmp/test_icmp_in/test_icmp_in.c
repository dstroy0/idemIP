// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// icmp_in against RFC 792, RFC 1122 sec 3.2.2 and RFC 1122 sec 3.2.1.3.
//
// The shape checks are test_phy's, in the same order:
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. an entry is a function of its borrow alone, so the same call on the same bytes repeats
//   5. BUSY and ERR are separated by whether retrying can ever succeed
//
// RFC 792 prints field diagrams and no numeric example, and neither RFC 1122 sec 3.2.2 nor its
// subsections prints one, so there is no vector to copy. Every case below therefore asserts a
// property one of those texts states, quoted at the case.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/icmp/icmp_in.h"

#include "src/common_defines.h"
#include "src/icmp/icmp_defines.h"
#include "src/ip/ipv4_defines.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

// --- the borrow, the caller's ------------------------------------------------
// Two of them, because the borrow is the instance. A canary follows each so a write past the map is
// visible.

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_ICMP_IN_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_ICMP_IN_BORROW + 16))
static embed_u8 *work_b;

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_ICMP_IN_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_ICMP_IN_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_ICMP_IN_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_ICMP_IN_BORROW");
    }
}

// --- the wire ----------------------------------------------------------------

#define HOST_IP 0xC0A80105u   // 192.168.1.5
#define PEER_IP 0xC0A80101u   // 192.168.1.1
#define HOST_MASK 0xFFFFFF00u // /24
#define SUBNET_BCAST 0xC0A801FFu
#define LIMITED_BCAST 0xFFFFFFFFu
#define MCAST_IP 0xE0000001u // 224.0.0.1
#define CLASS_E_IP 0xF0000001u
#define LOOPBACK_IP 0x7F000001u

static embed_u8 dgram[512];
static embed_word dgram_len;
static embed_u8 out[512];

// One option-free header, then whatever the caller already placed at dgram + IDEMIP_IPV4_HDR_LEN.
static void put_ip(embed_u32 src, embed_u32 dst, embed_u8 proto, embed_u16 flags_frag, embed_word payload)
{
    IdemIpIp4Fields f;
    f = (IdemIpIp4Fields){0};
    f.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + payload);
    f.ttl = 64u;
    f.proto = proto;
    f.flags_frag = flags_frag;
    f.src = src;
    f.dst = dst;
    idemip_ip4_build(dgram, &f);
    dgram_len = IDEMIP_IPV4_HDR_LEN + payload;
}

// An RFC 792 echo or echo reply carrying @p data_len octets of 0xA5 data.
static embed_word put_echo(embed_u8 type, embed_u16 id, embed_u16 seq, embed_word data_len)
{
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    fill_bytes(m + IDEMIP_ICMP_ECHO_HDR_LEN, 0xA5, data_len);
    const embed_word len = IDEMIP_ICMP_ECHO_HDR_LEN + data_len;
    idemip_icmp_build_echo(m, type, id, seq, len);
    return len;
}

// An arriving RFC 792 error message quoting a UDP datagram, so the quoted Protocol is 17.
static embed_word put_error(embed_u8 type, embed_u8 code, embed_u32 word)
{
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    embed_u8 *quote = m + IDEMIP_ICMP_OFF_QUOTE;
    IdemIpIp4Fields f;
    f = (IdemIpIp4Fields){0};
    f.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + 8u);
    f.ttl = 64u;
    f.proto = IDEMIP_IP4_PROTO_UDP;
    f.src = HOST_IP;
    f.dst = PEER_IP;
    idemip_ip4_build(quote, &f);
    fill_bytes(quote + IDEMIP_IPV4_HDR_LEN, 0x11, 8u);
    const embed_word len = IDEMIP_ICMP_ERR_HDR_LEN + IDEMIP_IPV4_HDR_LEN + 8u;
    idemip_icmp_build_error(m, type, code, word, len);
    return len;
}

// A whole datagram to originate an error about: a UDP one from PEER_IP to HOST_IP.
static void put_victim(void)
{
    fill_bytes(dgram + IDEMIP_IPV4_HDR_LEN, 0x33, 16u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_UDP, 0u, 16u);
}

static void load_recv(embed_u8 *w)
{
    IcmpInIo *io = IDEMIP_ICMP_IN_IO(w);
    io->recv_args.datagram = dgram;
    io->recv_args.len = dgram_len;
    io->recv_args.out = out;
    io->recv_args.out_cap = EMBED_SIZEOF(out);
    io->recv_args.if_addr = HOST_IP;
    io->recv_args.if_mask = HOST_MASK;
    io->recv_args.link_bcast = EMBED_FALSE;
}

static void load_error(embed_u8 *w, embed_u8 type, embed_u8 code)
{
    IcmpInIo *io = IDEMIP_ICMP_IN_IO(w);
    io->err_args.datagram = dgram;
    io->err_args.len = dgram_len;
    io->err_args.out = out;
    io->err_args.out_cap = EMBED_SIZEOF(out);
    io->err_args.if_mask = HOST_MASK;
    io->err_args.word = 0u;
    io->err_args.type = type;
    io->err_args.code = code;
    io->err_args.link_bcast = EMBED_FALSE;
}

// The rule a call was refused by, after loading a victim datagram and asking for a port unreachable.
static embed_u8 suppress_of(embed_u8 *w)
{
    load_error(w, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(w);
    return IDEMIP_ICMP_IN_IO(w)->suppress;
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_icmp_in);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_icmp_in);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    mmgr_buf_zero(out, EMBED_SIZEOF(out));
    dgram_len = 0;
    IcmpIn.clear(work_a);
    IcmpIn.clear(work_b);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    IcmpIn.clear(EMBED_NULL);
    IcmpIn.recv(EMBED_NULL);
    IcmpIn.error(EMBED_NULL);
    TEST_PASS();
}

// A borrow clear has not run on carries no mark, so every entry refuses it rather than reading a
// context of whatever the caller's .bss held.
void test_uncleared_borrow_refuses_work(void)
{
    arm(work_a, WORK_A_BYTES);
    put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 8u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_ICMP_ECHO_HDR_LEN + 8u);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);

    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

void test_clear_reports_ok_and_zeroes_the_block(void)
{
    IDEMIP_ICMP_IN_IO(work_a)->act = 0xFFu;
    IDEMIP_ICMP_IN_IO(work_a)->out_len = 99u;
    IcmpIn.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
}

// The borrow IS the instance, and the operand block is in it, so two message paths share no byte.
// This is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_addr = HOST_IP;
    IDEMIP_ICMP_IN_IO(work_b)->recv_args.if_addr = PEER_IP;
    TEST_ASSERT_EQUAL_HEX32(HOST_IP, IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_addr);
    TEST_ASSERT_EQUAL_HEX32(PEER_IP, IDEMIP_ICMP_IN_IO(work_b)->recv_args.if_addr);

    put_echo((embed_u8)IDEMIP_ICMP_ECHO, 0x1234u, 7u, 8u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_ICMP_ECHO_HDR_LEN + 8u);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, IDEMIP_ICMP_IN_IO(work_a)->id);

    // b was never given a datagram, so its call is refused and a's result is untouched.
    IcmpIn.recv(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_b)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, IDEMIP_ICMP_IN_IO(work_a)->id);
}

// An entry is a function of its borrow alone, so a call interleaved on another borrow cannot change
// what this one reports. This is the determinism the design is named for.
void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    put_echo((embed_u8)IDEMIP_ICMP_ECHO, 0xBEEFu, 3u, 16u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_ICMP_ECHO_HDR_LEN + 16u);
    load_recv(work_a);
    load_recv(work_b);
    IDEMIP_ICMP_IN_IO(work_b)->recv_args.if_addr = PEER_IP;

    IcmpIn.recv(work_a);
    const embed_word first = IDEMIP_ICMP_IN_IO(work_a)->out_len;
    const embed_u32 first_src = IDEMIP_ICMP_IN_IO(work_a)->src;
    IcmpIn.recv(work_b);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_UINT(first, IDEMIP_ICMP_IN_IO(work_a)->out_len);
    TEST_ASSERT_EQUAL_HEX32(first_src, IDEMIP_ICMP_IN_IO(work_a)->src);
}

// --- RFC 792 Echo or Echo Reply ---------------------------------------------

// RFC 1122 sec 3.2.2.6: "Every host MUST implement an ICMP Echo server function that receives Echo
// Requests and sends corresponding Echo Replies." RFC 792: "the type code changed to 0".
void test_echo_request_is_answered_with_an_echo_reply(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 0x0102u, 0x0304u, 20u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_REPLY, io->act);
    TEST_ASSERT_EQUAL_UINT(len, io->out_len);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_ECHO_REPLY, idemip_icmp_type(out));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_CODE_ECHO, idemip_icmp_code(out));
    TEST_ASSERT_EQUAL_HEX16(0x0102u, idemip_icmp_id(out));
    TEST_ASSERT_EQUAL_HEX16(0x0304u, idemip_icmp_seq(out));
}

// RFC 1812 sec 4.2.2.11 of a source address of { 0, 0 }: "Otherwise, a router MUST silently discard any
// locally-delivered datagram whose source address is { 0, 0 }." An Echo Request from there has no one to answer, and an
// error message from there has no sender.
//
// RFC 1812 sec 4.2.2.11: "Otherwise, the router MUST discard it."
void test_a_message_from_no_address_is_discarded(void)
{
    static const embed_u32 from[2] = {0u, PEER_IP};
    for (unsigned i = 0u; i < 2u; i++)
    {
        embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 2u, 20u);
        put_ip(from[i], HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IcmpIn.recv(work_a);
        TEST_ASSERT_EQUAL_HEX8((i == 0u) ? IDEMIP_ICMP_IN_ACT_DISCARD : IDEMIP_ICMP_IN_ACT_REPLY,
                               IDEMIP_ICMP_IN_IO(work_a)->act);
        len = put_error((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, 0u);
        put_ip(from[i], HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IcmpIn.recv(work_a);
        TEST_ASSERT_EQUAL_HEX8((i == 0u) ? IDEMIP_ICMP_IN_ACT_DISCARD : IDEMIP_ICMP_IN_ACT_TRANSPORT,
                               IDEMIP_ICMP_IN_IO(work_a)->act);
        TEST_ASSERT_TRUE(IDEMIP_ICMP_IN_IO(work_a)->cksum_ok);
        TEST_ASSERT_FALSE(IDEMIP_ICMP_IN_IO(work_a)->bad_len);
    }
}

// RFC 1122 sec 3.2.2.6: "Data received in an ICMP Echo Request MUST be entirely included in the
// resulting Echo Reply."
void test_echo_reply_carries_the_data_entirely(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 40u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);

    TEST_ASSERT_FALSE(IDEMIP_ICMP_IN_IO(work_a)->truncated);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(dgram + IDEMIP_IPV4_HDR_LEN + IDEMIP_ICMP_ECHO_HDR_LEN,
                                  out + IDEMIP_ICMP_ECHO_HDR_LEN, 40u);
}

// RFC 792: "the checksum recomputed", over the reply as it will be sent.
void test_echo_reply_checksum_verifies(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 9u, 9u, 13u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_TRUE(idemip_cksum_valid(out, IDEMIP_ICMP_IN_IO(work_a)->out_len));
}

// RFC 1122 sec 3.2.2.6: "The IP source address in an ICMP Echo Reply MUST be the same as the
// specific-destination address ... of the corresponding ICMP Echo Request message", and sec 3.2.1.3
// makes the specific-destination the header's destination for a unicast datagram.
//
// RFC 1122 sec 3.3.4.2: "the source address for the response SHOULD be the specific-destination address of the
// request."
void test_echo_reply_source_is_the_specific_destination(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 4u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_HEX32(HOST_IP, IDEMIP_ICMP_IN_IO(work_a)->src);
    TEST_ASSERT_EQUAL_HEX32(PEER_IP, IDEMIP_ICMP_IN_IO(work_a)->dst);
}

// RFC 1122 sec 3.2.2.6: "An ICMP Echo Request destined to an IP broadcast or IP multicast address MAY
// be silently discarded." IDEMIP_ICMP_ECHO_BROADCAST is zero, so this build discards it.
void test_echo_to_a_broadcast_destination_is_discarded(void)
{
    TEST_ASSERT_EQUAL_INT(0, IDEMIP_ICMP_ECHO_BROADCAST);
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 4u);
    put_ip(PEER_IP, SUBNET_BCAST, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
}

// RFC 1812 sec 4.3.3.6: "A router SHOULD have a configuration option that, if enabled, causes the router to silently
// ignore all ICMP echo requests". An Echo Reply still goes to its user.
void test_the_option_to_ignore_each_echo_request(void)
{
    IcmpInIo *const io = IDEMIP_ICMP_IN_IO(work_a);
    embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 4u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    io->recv_args.ignore_echo = EMBED_TRUE;
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX(IDEMIP_ICMP_IN_ACT_DISCARD, io->act);
    TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
    TEST_ASSERT_TRUE(io->cksum_ok);
    TEST_ASSERT_FALSE(io->bad_len);

    len = put_echo((embed_u8)IDEMIP_ICMP_ECHO_REPLY, 1u, 1u, 4u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_USER, io->act);
}

void test_echo_to_a_multicast_destination_is_discarded(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 4u);
    put_ip(PEER_IP, MCAST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
}

// RFC 1122 sec 3.2.2.6: "if sending the Echo Reply requires intentional fragmentation that is not
// implemented, the datagram MUST be truncated to maximum transmission size ... and sent."
void test_echo_reply_is_truncated_to_the_maximum_transmission_size(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 2u, 100u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IDEMIP_ICMP_IN_IO(work_a)->recv_args.out_cap = 40u;
    IcmpIn.recv(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_REPLY, io->act);
    TEST_ASSERT_TRUE(io->truncated);
    TEST_ASSERT_EQUAL_UINT(40u, io->out_len);
    TEST_ASSERT_TRUE(idemip_cksum_valid(out, 40u));
}

// RFC 1122 sec 3.2.2.6: "Echo Reply messages MUST be passed to the ICMP user interface".
//
// RFC 1812 sec 4.3.3.6: "a router MUST also implement a user/application-layer interface for sending an Echo Request
// and receiving an Echo Reply, for diagnostic purposes."
// RFC 1812 sec 4.3.3.6: "All ICMP Echo Reply messages MUST be passed to this interface."
void test_an_arriving_echo_reply_goes_to_the_user(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO_REPLY, 0x55AAu, 4u, 8u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_USER, io->act);
    TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
    TEST_ASSERT_EQUAL_HEX16(0x55AAu, io->id);
    TEST_ASSERT_EQUAL_HEX16(4u, io->seq);
}

// RFC 792 fixes the checksum over "the ICMP message starting with the ICMP Type", so a message that
// does not sum is not the one that was sent.
void test_a_bad_checksum_is_discarded(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 8u);
    dgram[IDEMIP_IPV4_HDR_LEN + IDEMIP_ICMP_OFF_CKSUM] ^= 0xFFu;
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_FALSE(io->cksum_ok);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, io->act);
    TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
}

// RFC 1122 sec 3.2.2: "If an ICMP message of unknown type is received, it MUST be silently
// discarded."
//
// RFC 1122 sec 3.2.2.9: "any ICMP Address Mask Replies received for that local IP address MUST be (silently) ignored."
// RFC 1122 sec 3.2.2.9: "A system MUST NOT send an Address Mask Reply unless it is an authoritative agent for address
// masks."
void test_an_unknown_type_is_discarded(void)
{
    // 17 and 18 are the Address Mask messages, which RFC 6918 sec 2.4 and sec 2.5 have as obsolete.
    static const embed_u8 type[3] = {99u, 17u, 18u};
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    for (unsigned i = 0u; i < 3u; i++)
    {
        idemip_icmp_build_echo(m, type[i], 0u, 0u, IDEMIP_ICMP_ECHO_HDR_LEN);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_ICMP_ECHO_HDR_LEN);
        load_recv(work_a);
        IcmpIn.recv(work_a);
        TEST_ASSERT_EQUAL_HEX32(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
        TEST_ASSERT_EQUAL_UINT8(type[i], IDEMIP_ICMP_IN_IO(work_a)->type);
        TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
    }
}

// RFC 1122 sec 3.2.2.7: "A host SHOULD NOT implement these messages."
//
// RFC 1812 sec 4.3.3.7: "A router SHOULD NOT originate or respond to these messages."
void test_an_information_request_is_discarded(void)
{
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    idemip_icmp_build_echo(m, (embed_u8)IDEMIP_ICMP_INFO_REQUEST, 1u, 1u, IDEMIP_ICMP_INFO_LEN);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_ICMP_INFO_LEN);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
}

// RFC 1122 sec 3.2.2.8: "A host MAY implement Timestamp and Timestamp Reply." This build does not,
// so the message is discarded rather than answered.
void test_a_timestamp_request_is_discarded(void)
{
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    mmgr_buf_zero(m, IDEMIP_ICMP_TS_LEN);
    idemip_icmp_build_echo(m, (embed_u8)IDEMIP_ICMP_TIMESTAMP, 1u, 1u, IDEMIP_ICMP_TS_LEN);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_ICMP_TS_LEN);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
}

// RFC 792 puts Type, Code and Checksum at the head of every message, so anything shorter carries no
// message at all.
void test_a_message_shorter_than_the_common_header_is_discarded(void)
{
    dgram[IDEMIP_IPV4_HDR_LEN] = (embed_u8)IDEMIP_ICMP_ECHO;
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, 2u);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
}

// An Echo shorter than its own Identifier and Sequence Number carries neither.
void test_an_echo_shorter_than_its_header_is_discarded(void)
{
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    m[IDEMIP_ICMP_OFF_TYPE] = (embed_u8)IDEMIP_ICMP_ECHO;
    m[IDEMIP_ICMP_OFF_CODE] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP_OFF_CKSUM,
               .val = idemip_cksum(m, IDEMIP_ICMP_HDR_LEN), .width = MMGR_ENDIAN_16);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, IDEMIP_ICMP_HDR_LEN);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
}

// A datagram idemip_ip4_verify refuses never reaches ICMP, so handing one here is a caller fault and
// no later call on the same bytes succeeds.
void test_recv_refuses_a_datagram_the_internet_layer_would_discard(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 8u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    dgram[IDEMIP_IP4_OFF_CKSUM] ^= 0xFFu; // RFC 1122 sec 3.2.1.2
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

void test_recv_refuses_a_null_datagram_and_a_null_out(void)
{
    load_recv(work_a);
    IDEMIP_ICMP_IN_IO(work_a)->recv_args.datagram = EMBED_NULL;
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);

    load_recv(work_a);
    IDEMIP_ICMP_IN_IO(work_a)->recv_args.out = EMBED_NULL;
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// A buffer that cannot hold even an echo head can never hold a reply, so the refusal is ERR and not
// BUSY: retrying it forever makes no progress.
void test_recv_refuses_an_out_buffer_below_the_echo_header(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 8u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IDEMIP_ICMP_IN_IO(work_a)->recv_args.out_cap = IDEMIP_ICMP_ECHO_HDR_LEN - 1u;
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// --- RFC 792 error messages arriving -----------------------------------------

// RFC 1122 sec 3.2.2: "the IP protocol number MUST be extracted from the original header and used to
// select the appropriate transport protocol entity to handle the error."
//
// RFC 1122 sec 3.2.2.1: "A Destination Unreachable message that is received MUST be reported to the transport layer."
// RFC 1122 sec 3.4: "The IP layer MUST pass certain ICMP messages up to the appropriate transport-layer routine."
// RFC 1122 sec 3.4: "For an ICMP error message, the data that is passed up MUST include the original Internet header
// plus all the octets of the original message that are included in the ICMP message."
// RFC 1122 sec 4.1.3.3: "UDP MUST pass to the application layer all ICMP error messages that it receives from the IP
// layer."
void test_destination_unreachable_demuxes_on_the_quoted_protocol(void)
{
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, 0u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_TRANSPORT, io->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_UDP, io->proto);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DU_PORT, io->code);
    TEST_ASSERT_EQUAL_UINT(len - IDEMIP_ICMP_ERR_HDR_LEN, io->quote.len);
}

// The other two error types RFC 1122 sec 3.2.2.4 and sec 3.2.2.5 pass to the transport layer take the
// same path.
//
// RFC 1122 sec 3.2.2.4: "An incoming Time Exceeded message MUST be passed to the transport layer."
// RFC 1122 sec 3.2.2.5: "An incoming Parameter Problem message MUST be passed to the transport layer"
// RFC 1812 sec 4.3.3.4: "When the router receives (i.e., is destined for the router) a Time Exceeded message, it MUST
// comply with [INTRO:2]."
void test_time_exceeded_and_parameter_problem_reach_the_transport(void)
{
    const embed_u8 types[2] = {(embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM};
    for (int i = 0; i < 2; i++)
    {
        mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
        const embed_word len = put_error(types[i], 0u, 0u);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IcmpIn.recv(work_a);
        TEST_ASSERT_BITS_HIGH_MESSAGE(IDEMIP_ICMP_IN_ACT_TRANSPORT, IDEMIP_ICMP_IN_IO(work_a)->act,
                                      "an RFC 1122 sec 3.2.2 error type did not reach the transport layer");
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_UDP, IDEMIP_ICMP_IN_IO(work_a)->proto);
    }
}

// RFC 6633 sec 3: "If a Source Quench message is received, the IP layer MAY silently discard it", and
// sec 4.2.3.9 of RFC 1122 as it updates reads "TCP MUST silently discard any received ICMP Source
// Quench messages". RFC 9293 sec 3.9.2.2 has the same rule as MUST-55. No transport acts on one, so the IP layer
// discards it and passes it to none.
// RFC 6633 sec 3: "TCP MUST silently discard any received ICMP Source Quench messages."
// RFC 6633 sec 4: "A router MUST ignore any ICMP Source Quench messages it receives."
// RFC 6633 sec 5: "UDP endpoints MUST silently discard received ICMP Source Quench messages."
// RFC 6633 sec 5: "DCCP and SCTP endpoints MUST silently discard received ICMP Source Quench messages."
// RFC 6633 sec 6: "If a Source Quench message is received by any other transport- protocol instance, it MUST be
// silently ignored." RFC 6633 sec 8: "Hosts, security gateways, and firewalls MUST silently discard received ICMP
// Source Quench packets"
void test_a_source_quench_is_discarded_and_reaches_no_transport(void)
{
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_SOURCE_QUENCH, 0u, 0u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, io->act);
    TEST_ASSERT_BITS_LOW_MESSAGE(IDEMIP_ICMP_IN_ACT_TRANSPORT, io->act, "a Source Quench reached a transport");
    TEST_ASSERT_FALSE(io->bad_len);
    TEST_ASSERT_TRUE(io->cksum_ok);
}

// RFC 1122 sec 3.2.2.2: "A host receiving a Redirect message MUST update its routing information
// accordingly." RFC 792 puts the new first hop in the Gateway Internet Address.
//
// RFC 1122 sec 3.2.2.2: "Every host MUST be prepared to accept both Host and Network Redirects"
void test_a_redirect_reports_the_gateway(void)
{
    static const embed_u8 code[2] = {IDEMIP_ICMP_RD_NET, IDEMIP_ICMP_RD_HOST};
    for (unsigned i = 0u; i < 2u; i++)
    {
        const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, code[i], PEER_IP);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IcmpIn.recv(work_a);

        const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
        TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_ROUTE, io->act);
        TEST_ASSERT_BITS_LOW(IDEMIP_ICMP_IN_ACT_TRANSPORT, io->act);
        TEST_ASSERT_EQUAL_HEX32(PEER_IP, io->gateway);
        // RFC 4884 sec 4 gives a Redirect no length attribute, so its quote runs to the end of the message.
        TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV4_HDR_LEN + 8u, io->quote.len);
        TEST_ASSERT_EQUAL_UINT(0u, io->quote.ext_len);
    }
}

// RFC 1122 sec 3.2.2.2: "A Redirect message SHOULD be silently discarded if the new gateway address
// it specifies is not on the same connected (sub-) net through which the Redirect arrived", which the
// sec 4.2.2 requirements table lists as "Discard illegal Redirect".
void test_a_redirect_naming_an_off_link_gateway_is_discarded(void)
{
    const embed_u32 off_link = 0xCB007109u; // outside HOST_IP under HOST_MASK
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, off_link);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_LOW_MESSAGE(IDEMIP_ICMP_IN_ACT_ROUTE, io->act,
                                 "a gateway off the arrival subnet must not become a next hop");
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, io->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_REDIRECT, io->suppress);
}

// A gateway address that is on the subnet but names no single host is not a first hop either: RFC
// 1122 sec 3.2.1.3 (e) makes the all-ones host part the subnet's directed broadcast.
void test_a_redirect_naming_a_broadcast_or_multicast_gateway_is_discarded(void)
{
    const embed_u32 forms[2] = {0xC0A801FFu, 0xE0000001u};
    for (int i = 0; i < 2; i++)
    {
        mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
        const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, forms[i]);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IcmpIn.recv(work_a);
        TEST_ASSERT_BITS_LOW_MESSAGE(IDEMIP_ICMP_IN_ACT_ROUTE, IDEMIP_ICMP_IN_IO(work_a)->act,
                                     "a gateway address that names no single host is not a next hop");
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_REDIRECT, IDEMIP_ICMP_IN_IO(work_a)->suppress);
    }
}

// The second half of sec 3.2.2.2 is "or if the source of the Redirect is not the current first-hop
// gateway for the specified destination", which needs the route the caller holds. sec 3.3.1.2 (c)
// keys the route cache entry on the quoted datagram's Destination Address, so an accepted Redirect
// reports it.
void test_an_accepted_redirect_reports_the_destination_it_names(void)
{
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, PEER_IP);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_ROUTE, io->act);
    TEST_ASSERT_EQUAL_HEX32(PEER_IP, io->gateway);
    // put_error quotes a datagram from HOST_IP to PEER_IP.
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(PEER_IP, io->quote.dst, "the route cache entry keys on this address");
}

// RFC 1122 sec 3.2.2 demuxes on the quoted internet header, so an error carrying less than a whole
// one names no transport entity.
void test_an_error_without_a_whole_quoted_header_is_discarded(void)
{
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    const embed_word len = IDEMIP_ICMP_ERR_HDR_LEN + 4u;
    fill_bytes(m + IDEMIP_ICMP_OFF_QUOTE, 0x45, 4u);
    idemip_icmp_build_dest_unreachable(m, IDEMIP_ICMP_DU_PORT, len);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, IDEMIP_ICMP_IN_IO(work_a)->act);
}

// --- originating an error message --------------------------------------------

// RFC 1122 sec 3.2.2.1: a host "SHOULD generate Destination Unreachable messages with code ... 3
// (Port Unreachable)".
void test_a_port_unreachable_is_built(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);

    const IcmpInIo *io = IDEMIP_ICMP_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_NONE, io->suppress);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DEST_UNREACHABLE, idemip_icmp_type(out));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_DU_PORT, idemip_icmp_code(out));
}

// RFC 792: "The internet header plus the first 64 bits of the original datagram's data", which
// RFC 1122 sec 3.2.2 restates as "the Internet header and at least the first 8 data octets ... this
// header and data MUST be unchanged from the received datagram."
void test_an_error_quotes_a_short_datagram_whole(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);

    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP_ERR_HDR_LEN + dgram_len, IDEMIP_ICMP_IN_IO(work_a)->out_len);
    TEST_ASSERT_TRUE(IDEMIP_ICMP_IN_IO(work_a)->out_len >= idemip_icmp_err_len(dgram));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(dgram, out + IDEMIP_ICMP_OFF_QUOTE, dgram_len);
}

// RFC 792 recomputes the checksum over the whole message, quote included.
void test_an_error_checksum_verifies(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, IDEMIP_ICMP_TE_REASSEMBLY);
    IcmpIn.error(work_a);
    TEST_ASSERT_TRUE(idemip_cksum_valid(out, IDEMIP_ICMP_IN_IO(work_a)->out_len));
}

// RFC 792 sends every error to "The source network and address from the original datagram's data".
void test_an_error_goes_back_to_the_datagrams_source(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PROTOCOL);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_HEX32(PEER_IP, IDEMIP_ICMP_IN_IO(work_a)->dst);
    TEST_ASSERT_EQUAL_HEX32(HOST_IP, IDEMIP_ICMP_IN_IO(work_a)->src);
}

// RFC 792: "The pointer identifies the octet of the original datagram's header where the error was
// detected", carried as the top octet of the word at offset 4.
void test_a_parameter_problem_carries_the_pointer(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.word = (embed_u32)20u << IDEMIP_ICMP_POINTER_SHIFT;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(20u, idemip_icmp_pointer(out));
}

// --- the RFC 1122 sec 3.2.2 MUST NOT rules, one case each ---------------------

// "An ICMP error message MUST NOT be sent as the result of receiving: an ICMP error message".
void test_no_error_about_an_icmp_error_message(void)
{
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, 0u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_ICMP_ERROR, suppress_of(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
}

// RFC 1122 sec 3.2.2 names the five error types and groups the rest as queries, so an error about an
// Echo Request is allowed. RFC 792's introduction is wider: "no ICMP messages are sent about ICMP
// messages". RFC 1122 updates RFC 792 and states the narrower rule, so the narrower one is what runs.
void test_an_error_about_an_icmp_query_is_allowed(void)
{
    const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 8u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_NONE, suppress_of(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// "a datagram destined to an IP broadcast ... address", RFC 1122 sec 3.2.1.3 (c) "{ -1, -1 } Limited
// broadcast."
void test_no_error_about_a_limited_broadcast_destination(void)
{
    put_victim();
    idemip_ip4_set_dst(dgram, LIMITED_BCAST);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_DST_BCAST, suppress_of(work_a));
}

// RFC 1122 sec 3.2.1.3 (e) "{ <Network-number>, <Subnet-number>, -1 } Directed broadcast to the
// specified subnet", which is the interface's own mask.
void test_no_error_about_a_subnet_directed_broadcast_destination(void)
{
    put_victim();
    idemip_ip4_set_dst(dgram, SUBNET_BCAST);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_DST_BCAST, suppress_of(work_a));
}

// RFC 1122: "or IP multicast address", which RFC 1112 sec 4 gives the high-order four bits 1110.
void test_no_error_about_a_multicast_destination(void)
{
    put_victim();
    idemip_ip4_set_dst(dgram, MCAST_IP);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_DST_MCAST, suppress_of(work_a));
}

// "a datagram sent as a link-layer broadcast", which RFC 1122 sec 3.2.2 IMPLEMENTATION has the link
// layer report: "This requires that the link layer inform the IP layer when a link-layer broadcast
// datagram has been received".
void test_no_error_about_a_link_layer_broadcast(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.link_bcast = EMBED_TRUE;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_LINK_BCAST, IDEMIP_ICMP_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// RFC 1122: "a non-initial fragment", which RFC 792 states as "ICMP messages are only sent about errors in
// handling fragment zero of fragemented datagrams."
void test_no_error_about_a_non_initial_fragment(void)
{
    fill_bytes(dgram + IDEMIP_IPV4_HDR_LEN, 0x33, 16u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_UDP, (embed_u16)(IDEMIP_IP4_FLAG_MF | 2u), 16u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_FRAGMENT, suppress_of(work_a));
}

// Fragment zero is the one an error may be sent about, MF or not.
void test_an_error_about_the_first_fragment_is_allowed(void)
{
    fill_bytes(dgram + IDEMIP_IPV4_HDR_LEN, 0x33, 16u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_UDP, IDEMIP_IP4_FLAG_MF, 16u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_NONE, suppress_of(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// "a datagram whose source address does not define a single host -- e.g., a zero address".
void test_no_error_about_a_zero_source(void)
{
    put_victim();
    idemip_ip4_set_src(dgram, 0u);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_SRC, suppress_of(work_a));
}

// "a loopback address", RFC 1122 sec 3.2.1.3 (g) "{ 127, <any> }".
void test_no_error_about_a_loopback_source(void)
{
    put_victim();
    idemip_ip4_set_src(dgram, LOOPBACK_IP);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_SRC, suppress_of(work_a));
}

// "a broadcast address".
void test_no_error_about_a_broadcast_source(void)
{
    put_victim();
    idemip_ip4_set_src(dgram, SUBNET_BCAST);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_SRC, suppress_of(work_a));
}

// "a multicast address".
void test_no_error_about_a_multicast_source(void)
{
    put_victim();
    idemip_ip4_set_src(dgram, MCAST_IP);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_SRC, suppress_of(work_a));
}

// RFC 1122: "or a Class E address", which RFC 1112 sec 4 gives the high-order four bits 1111.
void test_no_error_about_a_class_e_source(void)
{
    put_victim();
    idemip_ip4_set_src(dgram, CLASS_E_IP);
    idemip_ip4_recksum(dgram);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_SRC, suppress_of(work_a));
}

// RFC 1122 sec 3.2.2.2: "A host SHOULD NOT send an ICMP Redirect message; Redirects are to be sent
// only by gateways."
void test_a_host_does_not_originate_a_redirect(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_REDIRECT, IDEMIP_ICMP_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// A query type is not one of the five RFC 1122 sec 3.2.2 groups as errors, so it is a bad argument
// rather than a suppression.
void test_error_refuses_a_query_type(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_ECHO, 0u);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_NONE, IDEMIP_ICMP_IN_IO(work_a)->suppress);
}

// A buffer that cannot hold the head and the quote RFC 1122 sec 3.2.2 requires can never hold them,
// so this is ERR and never BUSY.
void test_error_refuses_a_buffer_short_of_the_quote(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.out_cap = IDEMIP_ICMP_ERR_HDR_LEN + 4u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
}

void test_an_error_about_a_truncated_datagram_quotes_what_came(void)
{
    static const struct
    {
        embed_word len;
        IdemIpStatus status;
    } rows[] = {{19u, IDEMIP_ERR}, {IDEMIP_IPV4_HDR_LEN, IDEMIP_OK}, {IDEMIP_IPV4_HDR_LEN + 9u, IDEMIP_OK}};
    put_victim();
    for (unsigned i = 0u; i < 3u; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER);
        IDEMIP_ICMP_IN_IO(work_a)->err_args.word = (embed_u32)IDEMIP_IP4_OFF_TOTAL_LEN << IDEMIP_ICMP_POINTER_SHIFT;
        IDEMIP_ICMP_IN_IO(work_a)->err_args.len = rows[i].len;
        IcmpIn.error(work_a);
        TEST_ASSERT_EQUAL_INT(rows[i].status, IDEMIP_ICMP_IN_IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT((rows[i].status == IDEMIP_OK) ? IDEMIP_ICMP_ERR_HDR_LEN + rows[i].len : 0u,
                               IDEMIP_ICMP_IN_IO(work_a)->out_len);
    }
    // Any other message is about a whole datagram.
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.len = IDEMIP_IPV4_HDR_LEN + 9u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
    // A header that did not come whole has no checksum to verify.
    idemip_ip4_set_ver_ihl(dgram, 6u);
    load_error(work_a, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.word = (embed_u32)IDEMIP_IP4_OFF_TOTAL_LEN << IDEMIP_ICMP_POINTER_SHIFT;
    IDEMIP_ICMP_IN_IO(work_a)->err_args.len = IDEMIP_IPV4_HDR_LEN + 3u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// RFC 1122 sec 3.2.2: "An ICMP error message MUST NOT be sent as the result of receiving: ... an ICMP error message".
// The type of a message that was cut off before it is not known, so that one gets no error also.
void test_a_truncated_icmp_message_that_can_be_an_error_gets_none(void)
{
    static const struct
    {
        embed_u8 type;
        embed_word len;
        embed_u8 why;
    } rows[] = {{IDEMIP_ICMP_ECHO, IDEMIP_IPV4_HDR_LEN + 1u, IDEMIP_ICMP_IN_SUPPRESS_NONE},
                {IDEMIP_ICMP_ECHO, IDEMIP_IPV4_HDR_LEN, IDEMIP_ICMP_IN_SUPPRESS_ICMP_ERROR},
                {IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_IPV4_HDR_LEN + 1u, IDEMIP_ICMP_IN_SUPPRESS_ICMP_ERROR}};
    for (unsigned i = 0u; i < 3u; i++)
    {
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, 40u);
        dgram[IDEMIP_IPV4_HDR_LEN] = rows[i].type;
        load_error(work_a, (embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER);
        IDEMIP_ICMP_IN_IO(work_a)->err_args.word = (embed_u32)IDEMIP_IP4_OFF_TOTAL_LEN << IDEMIP_ICMP_POINTER_SHIFT;
        IDEMIP_ICMP_IN_IO(work_a)->err_args.len = rows[i].len;
        IcmpIn.error(work_a);
        TEST_ASSERT_EQUAL_INT(rows[i].why, IDEMIP_ICMP_IN_IO(work_a)->suppress);
    }
}

void test_error_refuses_a_datagram_the_internet_layer_would_discard(void)
{
    put_victim();
    dgram[IDEMIP_IP4_OFF_VER_IHL] = 0x54u; // version 5
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

void test_error_refuses_a_null_datagram_and_a_null_out(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.datagram = EMBED_NULL;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);

    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.out = EMBED_NULL;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
}

// Nothing here holds a resource a later call frees, so no entry ever reports BUSY: a refused error
// stays refused however many times it is asked for.
void test_a_suppressed_error_never_becomes_ok_on_a_retry(void)
{
    put_victim();
    idemip_ip4_set_dst(dgram, MCAST_IP);
    idemip_ip4_recksum(dgram);
    for (int i = 0; i < 4; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
        IcmpIn.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
        TEST_ASSERT_NOT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP_IN_IO(work_a)->status);
    }
}

// An error the rules allow is built the same way however many times it is asked for.
// RFC 1812 sec 4.3.2.8: "A router which sends ICMP Source Quench messages MUST be able to limit the
// rate at which the messages can be generated. A router SHOULD also be able to limit the rate at
// which it sends other sorts of ICMP error messages (Destination Unreachable, Redirect, Time
// Exceeded, Parameter Problem). The rate limit parameters SHOULD be settable as part of the
// configuration of the router."
void test_originated_errors_are_rate_limited(void)
{
    // A full bucket allows a burst. RFC 1812 leaves the mechanism to "the implementor's discretion";
    // the bucket is RFC 4443 sec 2.4 (f)'s recommendation for the IPv6 twin.
    put_victim();
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_ICMP4_ERR_BUCKET; n++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
        IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = 0u;
        IcmpIn.error(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status, "the burst is short of the bucket");
    }

    // The next one is refused, and BUSY because the clock refills the bucket.
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = 0u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_RATE, IDEMIP_ICMP_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len, "a refused call builds nothing");
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP_IN_IO(work_a)->tokens);

    // One token's worth of milliseconds later, exactly one more message goes out.
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP_IN_IO(work_a)->status);

    // A gap of a whole bucket refills it.
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms =
        (embed_u32)IDEMIP_ICMP4_ERR_BUCKET * (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS * 4u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP4_ERR_BUCKET - 1u, IDEMIP_ICMP_IN_IO(work_a)->tokens);
}

// RFC 6633 sec 3: "A host MUST NOT send ICMP Source Quench messages." The call is refused before the
// rate limit, so it spends no token and builds nothing.
//
// RFC 1812 sec 4.3.3.3: "A router SHOULD NOT originate ICMP Source Quench messages."
// RFC 1812 sec 5.3.6: "this document recommends that a router SHOULD NOT send a Source Quench to the sender of the
// packet that it is discarding."
void test_a_source_quench_is_never_sent(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_SOURCE_QUENCH, 0u);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = 0u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_IN_SUPPRESS_SOURCE_QUENCH, IDEMIP_ICMP_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len, "a Source Quench was built");

    // The bucket is whole: a full burst of other errors still goes out.
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_ICMP4_ERR_BUCKET; n++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
        IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = 0u;
        IcmpIn.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    }
}

// The bucket is one borrow's, so a burst through one does not spend another's tokens.
void test_the_rate_limit_is_per_borrow(void)
{
    put_victim();
    for (embed_u8 n = 0u; n < (embed_u8)IDEMIP_ICMP4_ERR_BUCKET; n++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
        IcmpIn.error(work_a);
    }
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP_IN_IO(work_a)->status);

    load_error(work_b, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_b)->status, "one borrow spent another's tokens");
}

// RFC 1122 sec 3.2.2: an error carries "the Internet header and at least the first 8 data octets of
// the datagram that triggered the error; ... this header and data MUST be unchanged from the received
// datagram", so a header carrying RFC 791 sec 3.1 options is quoted whole, options included.
//
// RFC 1812 sec 4.3.3.5: "The IP header field or IP option including the byte indicated by the pointer field MUST be
// included unchanged in the IP header returned with this ICMP message."
void test_an_error_quotes_a_header_with_options_whole(void)
{
    // A Router Alert option (RFC 2113), padded to the 32-bit boundary sec 3.1 requires.
    static const embed_u8 opts[4] = {0x94u, 0x04u, 0x00u, 0x00u};
    IdemIpIp4Fields f;
    f = (IdemIpIp4Fields){0};
    f.total_len = (embed_u16)(IDEMIP_IPV4_HDR_LEN + EMBED_SIZEOF(opts) + 16u);
    f.ttl = 64u;
    f.proto = IDEMIP_IP4_PROTO_UDP;
    f.src = PEER_IP;
    f.dst = HOST_IP;
    idemip_ip4_build(dgram, &f);
    // sec 3.1: a caller that appends options raises IHL and reseals the checksum.
    EMBED_CALL(proxim.read, ProximusCfg, .dst = dgram + IDEMIP_IPV4_HDR_LEN, .at = opts, .size = EMBED_SIZEOF(opts));
    idemip_ip4_set_ver_ihl(dgram, (embed_u8)((IDEMIP_IPV4_HDR_LEN + EMBED_SIZEOF(opts)) >> 2));
    idemip_ip4_recksum(dgram);
    fill_bytes(dgram + IDEMIP_IPV4_HDR_LEN + EMBED_SIZEOF(opts), 0x33, 16u);
    dgram_len = IDEMIP_IPV4_HDR_LEN + EMBED_SIZEOF(opts) + 16u;

    // The least that a buffer must hold counts the options too.
    const embed_word hdr = IDEMIP_IPV4_HDR_LEN + EMBED_SIZEOF(opts);
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.out_cap = IDEMIP_ICMP_ERR_HDR_LEN + hdr + 7u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP_IN_IO(work_a)->status);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.out_cap = IDEMIP_ICMP_ERR_HDR_LEN + hdr + 8u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);

    TEST_ASSERT_EQUAL_UINT_MESSAGE(IDEMIP_ICMP_ERR_HDR_LEN + hdr + 8u, IDEMIP_ICMP_IN_IO(work_a)->out_len,
                                   "the quote is the whole header, options included, plus 8 data octets");
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(dgram, out + IDEMIP_ICMP_OFF_QUOTE, hdr + 8u,
                                          "the quoted header and data MUST be unchanged");
}

void test_a_built_error_repeats(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    const embed_word first = IDEMIP_ICMP_IN_IO(work_a)->out_len;
    embed_u8 copy[64];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = copy, .at = out, .size = first);

    mmgr_buf_zero(out, EMBED_SIZEOF(out));
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_UINT(first, IDEMIP_ICMP_IN_IO(work_a)->out_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(copy, out, first);
}

// --- the classful forms behind the four broadcasts ------------------------------

// RFC 1122 sec 3.2.1.3 (d) and (f) are broadcasts under the network's own mask rather than the
// interface's, and RFC 791 sec 3.2 gives that mask by the leading bits: eight under a leading 0,
// sixteen under 10, twenty-four under 110. An interface that has not been given a mask yet leaves
// those the only forms there are, and a Redirect naming one of them names no single host.
void test_a_redirect_naming_a_classful_broadcast_is_discarded(void)
{
    // One address per class, each with its network part intact and its host part all ones.
    const embed_u32 gateway[3] = {0x0AFFFFFFu, 0x8001FFFFu, 0xC0A801FFu};
    for (int i = 0; i < 3; i++)
    {
        mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
        const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, gateway[i]);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_addr = 0u;
        IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_mask = 0u;
        IcmpIn.recv(work_a);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ICMP_IN_SUPPRESS_REDIRECT, IDEMIP_ICMP_IN_IO(work_a)->suppress,
                                        "a Redirect to a directed broadcast of the network was taken");
    }

    // A host address in each of those networks is a first hop, so the walk over the forms is what
    // separates them and not the leading bits alone.
    const embed_u32 host[3] = {0x0A000002u, 0x80010002u, 0xC0A80102u};
    for (int i = 0; i < 3; i++)
    {
        mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
        const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, host[i]);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_addr = 0u;
        IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_mask = 0u;
        IcmpIn.recv(work_a);
        TEST_ASSERT_BITS_HIGH_MESSAGE(IDEMIP_ICMP_IN_ACT_ROUTE, IDEMIP_ICMP_IN_IO(work_a)->act,
                                      "a Redirect to a host address was discarded as a broadcast");
    }

    // RFC 1112 sec 4's class D and the class E above it name no network, so neither carries a host
    // part that could be all ones: the broadcast forms pass them by, and what is left is sec
    // 3.2.2.2's own test of the gateway. A multicast address is not a first hop; an address in the
    // class E block is one this test does not reach, and it is left as the section leaves it.
    const embed_u32 not_hosts[2] = {0xE0000001u, 0xF0000001u};
    const embed_u8 expect[2] = {(embed_u8)IDEMIP_ICMP_IN_SUPPRESS_REDIRECT, 0u};
    for (int i = 0; i < 2; i++)
    {
        mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
        const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, not_hosts[i]);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_addr = not_hosts[i] + 1u;
        IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_mask = 0xFF000000u;
        IcmpIn.recv(work_a);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(expect[i], IDEMIP_ICMP_IN_IO(work_a)->suppress,
                                        "a Redirect naming an address in a reserved block was not answered as it is");
    }
}

// An interface whose mask is all ones has no host part of its own, so RFC 1122 sec 3.2.1.3 (e) names
// nothing there and the classful forms are the only ones left to test.
void test_a_single_host_interface_has_no_subnet_broadcast(void)
{
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, 0xC0A801FFu);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IDEMIP_ICMP_IN_IO(work_a)->recv_args.if_mask = 0xFFFFFFFFu;
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ICMP_IN_SUPPRESS_REDIRECT, IDEMIP_ICMP_IN_IO(work_a)->suppress,
                                    "a gateway off a single-host interface was taken as on it");
}

// RFC 3021 sec 2.1: "In a point-to-point link with a 31-bit subnet mask, the two addresses above MUST be interpreted as
// host addresses." RFC 4632 sec 3.1 has prefixes and no classes, so the last address of a class C network is one more
// host where the mask is shorter. Each of the three gets its reply, and the last address of the subnet gets none.
void test_a_host_whose_address_ends_in_ones_gets_its_echo_reply(void)
{
    static const struct
    {
        embed_u32 dst;
        embed_u32 netmask;
        embed_bool host;
    } rows[] = {
        {0x0A000005u, 0xFFFFFFFEu, EMBED_TRUE},  // 10.0.0.5/31
        {0xC0A801FFu, 0xFFFF0000u, EMBED_TRUE},  // 192.168.1.255/16
        {0xAC10FFFFu, 0xFFF00000u, EMBED_TRUE},  // 172.16.255.255/12
        {0xC0A8FFFFu, 0xFFFF0000u, EMBED_FALSE}, // 192.168.255.255/16
        {0x0AFFFFFFu, 0xFFFFFFFEu, EMBED_FALSE}, // 10.255.255.255, of the network that has the subnet
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(rows) / EMBED_SIZEOF(rows[0]); i++)
    {
        mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
        const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 4u);
        put_ip(PEER_IP, rows[i].dst, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        load_recv(work_a);
        IcmpInIo *const io = IDEMIP_ICMP_IN_IO(work_a);
        io->recv_args.if_addr = HOST_IP;
        io->recv_args.if_mask = rows[i].netmask;
        IcmpIn.recv(work_a);
        TEST_ASSERT_EQUAL(rows[i].host, io->out_len != 0u);
        TEST_ASSERT_EQUAL_HEX32(rows[i].host ? rows[i].dst : HOST_IP, io->src);
    }
}

// RFC 792's Redirect carries a gateway address and the datagram that provoked it. A message too
// short for the gateway field is not one, and one whose quote is not an IPv4 header names no
// destination for RFC 1122 sec 3.2.2.2's "first-hop gateway for the specified destination" to be tested on.
void test_a_redirect_with_no_gateway_field_or_no_readable_quote(void)
{
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    m[0] = (embed_u8)IDEMIP_ICMP_REDIRECT;
    m[1] = IDEMIP_ICMP_RD_HOST;
    m[IDEMIP_ICMP_OFF_CKSUM] = 0u;
    m[IDEMIP_ICMP_OFF_CKSUM + 1u] = 0u;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP_OFF_CKSUM, .val = idemip_cksum(m, 4u),
               .width = MMGR_ENDIAN_16);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, 4u);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_ICMP_IN_IO(work_a)->bad_len, "a Redirect with no gateway field was read");

    // The gateway is on this subnet and the quote behind it is not an IPv4 header at all.
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_REDIRECT, IDEMIP_ICMP_RD_HOST, PEER_IP);
    embed_u8 *msg = dgram + IDEMIP_IPV4_HDR_LEN;
    msg[IDEMIP_ICMP_OFF_QUOTE] = 0x00u; // version zero: not IPv4
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP_OFF_CKSUM, .val = idemip_cksum(msg, len),
               .width = MMGR_ENDIAN_16);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_BITS_HIGH_MESSAGE(IDEMIP_ICMP_IN_ACT_ROUTE, IDEMIP_ICMP_IN_IO(work_a)->act,
                                  "a Redirect with an unreadable quote was discarded rather than taken");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IDEMIP_ICMP_IN_IO(work_a)->quote.dst,
                                     "a destination was read out of a quote that is not a header");
}

// RFC 1122 sec 3.2.2 keeps an ICMP error from being sent about "an ICMP error message" and about "a
// non-initial fragment" of any datagram, which are its clauses (1) and (4). The
// message it would be about is read out of the datagram, so a datagram that is not carrying one -
// because it is a later fragment, or because it is too short to hold the header - is not one of
// those, and the error goes.
void test_the_icmp_error_suppression_reads_the_message_the_datagram_carries(void)
{
    // A later fragment of an ICMP datagram. sec 3.2.2 (4) refuses it for being a non-initial
    // fragment, and the ICMP-error rule above passes it by for the same reason: the message head is
    // in fragment zero, which this is not.
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    fill_bytes(dgram + IDEMIP_IPV4_HDR_LEN, 0x33, 16u);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 2u, 16u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(IDEMIP_ICMP_IN_SUPPRESS_FRAGMENT, suppress_of(work_a),
                                    "a later fragment was answered as something other than one");

    // An ICMP datagram with no room for a Type and Code at all.
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, 2u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, suppress_of(work_a),
                                    "a datagram too short to carry a message was read for one");
}

// RFC 792: an error message carries "the internet header plus the first 64 bits of the original
// datagram's data", and a datagram with fewer than 64 bits behind its header carries what there is.
void test_an_error_about_a_datagram_shorter_than_the_quote_carries_what_there_is(void)
{
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_UDP, 0u, 0u); // header only, no data at all
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT_MESSAGE((embed_word)IDEMIP_ICMP_ERR_HDR_LEN + IDEMIP_IPV4_HDR_LEN,
                                   IDEMIP_ICMP_IN_IO(work_a)->out_len,
                                   "the quote ran past the datagram it was taken from");
    TEST_ASSERT_TRUE(idemip_cksum_valid(out, IDEMIP_ICMP_IN_IO(work_a)->out_len));
}

// RFC 1812 sec 4.3.2.8's rate limit is a token bucket, and a bucket that is already full takes no
// more: the refill stops at the top whatever time has passed, so a gap long enough for two tokens
// with one to give back leaves the bucket full and not over.
void test_the_token_bucket_refill_stops_at_the_top(void)
{
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    put_victim();

    // One token spent.
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = 0u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);

    // A gap long enough for two tokens, but shorter than the one that refills the whole bucket. The
    // one that was spent comes back and the second has nowhere to go.
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.now_ms = 2u * (embed_u32)IDEMIP_ICMP4_ERR_TOKEN_MS;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status,
                                  "the token that was spent did not come back");
}

// RFC 791 sec 3.1 fixes the Internet Header Length at "the minimum value for a correct header is 5",
// so a quote claiming fewer than five words is not a header this stack can read a Protocol out of -
// the version alone is not enough to say it is one.
void test_a_quote_whose_header_length_is_below_the_minimum_names_no_protocol(void)
{
    mmgr_buf_zero(dgram, EMBED_SIZEOF(dgram));
    const embed_word len = put_error((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, 0u);
    embed_u8 *msg = dgram + IDEMIP_IPV4_HDR_LEN;
    msg[IDEMIP_ICMP_OFF_QUOTE] = 0x44u; // version 4, IHL 4: one word short of a header
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP_OFF_CKSUM, .val = idemip_cksum(msg, len),
               .width = MMGR_ENDIAN_16);
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IDEMIP_ICMP_IN_IO(work_a)->proto,
                                    "a Protocol was read out of a quote shorter than a header");
}

// --- RFC 4884, the length attribute and the extension structure ---------------

// A received error of @p type whose length attribute is @p length. Its "original datagram" field is
// @p field_len octets: the UDP quote of put_error, zero padded. Behind it lie @p ext_len octets of an
// extension structure: a version 2 header with no checksum, and one object that fills the rest.
static embed_word put_extended(embed_u8 type, embed_u8 length, embed_word field_len, embed_word ext_len)
{
    const embed_word quoted = put_error(type, 0u, 0u);
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    mmgr_buf_zero(m + quoted, (embed_word)(IDEMIP_ICMP_OFF_QUOTE + field_len - quoted));
    embed_u8 *ext = m + IDEMIP_ICMP_OFF_QUOTE + field_len;
    if (ext_len != 0u)
    {
        mmgr_buf_zero(ext, 4u);
        ext[0] = 0x20u; // version 2 in the top four bits
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = ext + 4u, .val = (embed_u16)(ext_len - 4u),
                   .width = MMGR_ENDIAN_16);
        ext[6] = 1u; // Class-Num
        ext[7] = 1u; // C-Type
        fill_bytes(ext + 8u, 0x77, (embed_word)(ext_len - 8u));
    }
    const embed_word len = (embed_word)(IDEMIP_ICMP_OFF_QUOTE + field_len + ext_len);
    idemip_icmp_build_error(m, type, 0u, (embed_u32)length << 16, len);
    return len;
}

// Receive the message put_extended built, @p len octets, from PEER_IP.
static const IcmpInIo *recv_extended(embed_word len)
{
    put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
    load_recv(work_a);
    IcmpIn.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    return IDEMIP_ICMP_IN_IO(work_a);
}

// sec 4.2: a Time Exceeded with a length attribute of 32 words carries a 128-octet field and the
// structure behind it. A build without IDEMIP_ENABLE_ICMP_MULTIPART reads the whole body as the field.
void test_an_extended_time_exceeded_reports_the_field_and_the_structure(void)
{
    const IcmpInIo *io = recv_extended(put_extended((embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, 32u, 128u, 12u));
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_TRANSPORT, io->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP4_PROTO_UDP, io->proto);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ENABLE_ICMP_MULTIPART ? 128u : 140u, io->quote.len);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ENABLE_ICMP_MULTIPART ? 12u : 0u, io->quote.ext_len);
}

// A length attribute that names the whole body leaves no structure behind the field.
void test_a_length_attribute_that_fills_the_message_reports_no_structure(void)
{
    const IcmpInIo *io = recv_extended(put_extended((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 7u, 28u, 0u));
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_TRANSPORT, io->act);
    TEST_ASSERT_EQUAL_UINT(28u, io->quote.len);
    TEST_ASSERT_EQUAL_UINT(0u, io->quote.ext_len);
}

// sec 9: "Improperly specified length attributes and other syntax problems may result in buffer
// overruns." A Parameter Problem whose length attribute runs past it is discarded.
void test_a_length_attribute_past_the_message_is_discarded(void)
{
    const IcmpInIo *io = recv_extended(put_extended((embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, 33u, 128u, 0u));
    TEST_ASSERT_BITS_HIGH(IDEMIP_ENABLE_ICMP_MULTIPART ? IDEMIP_ICMP_IN_ACT_DISCARD : IDEMIP_ICMP_IN_ACT_TRANSPORT,
                          io->act);
    TEST_ASSERT_EQUAL(IDEMIP_ENABLE_ICMP_MULTIPART, io->bad_len);
}

// sec 9: "The extension checksum must be verified." A structure of the wrong version fails the same
// checks, and the message goes with it.
void test_a_malformed_extension_structure_discards_the_message(void)
{
    const embed_word len = put_extended((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, 32u, 128u, 12u);
    embed_u8 *msg = dgram + IDEMIP_IPV4_HDR_LEN;
    msg[IDEMIP_ICMP_OFF_QUOTE + 128u] = 0x10u; // version 1
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP_OFF_CKSUM, .val = idemip_cksum(msg, len),
               .width = MMGR_ENDIAN_16);
    const IcmpInIo *io = recv_extended(len);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ENABLE_ICMP_MULTIPART ? IDEMIP_ICMP_IN_ACT_DISCARD : IDEMIP_ICMP_IN_ACT_TRANSPORT,
                          io->act);
    TEST_ASSERT_EQUAL(IDEMIP_ENABLE_ICMP_MULTIPART, io->bad_len);
}

// An error message that stops inside its own 8-octet head carries no field at all.
void test_an_error_shorter_than_its_head_is_discarded(void)
{
    embed_u8 *m = dgram + IDEMIP_IPV4_HDR_LEN;
    idemip_icmp_build_dest_unreachable(m, IDEMIP_ICMP_DU_PORT, 6u);
    const IcmpInIo *io = recv_extended(6u);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP_IN_ACT_DISCARD, io->act);
    TEST_ASSERT_TRUE(io->bad_len);
    TEST_ASSERT_EQUAL_UINT(0u, io->quote.len);
}

// The word at offset 4 of an originated error, and the status the build reports for it.
static IdemIpStatus build_with_word(embed_u8 type, embed_u8 code, embed_u32 word)
{
    put_victim();
    load_error(work_a, type, code);
    IDEMIP_ICMP_IN_IO(work_a)->err_args.word = word;
    IcmpIn.error(work_a);
    return IDEMIP_ICMP_IN_IO(work_a)->status;
}

// RFC 792: an unused field "is reserved for later extensions and must be zero when sent". RFC 1191
// sec 4 puts the Next-Hop MTU in the low 16 bits of a Code 4 Destination Unreachable, and "The
// high-order 16 bits remain unused, and MUST be set to zero." The RFC 4884 length attribute lies in
// those bits, so a message with no extension structure carries zero there.
void test_an_error_refuses_a_bit_in_a_field_its_type_leaves_unused(void)
{
    // Explicit cast narrows the read to its width.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_with_word((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT, 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR,
                          build_with_word((embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, IDEMIP_ICMP_TE_TTL, 1u << 16));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_with_word((embed_u8)IDEMIP_ICMP_PARAMETER_PROBLEM, IDEMIP_ICMP_PP_POINTER,
                                                      ((embed_u32)20u << IDEMIP_ICMP_POINTER_SHIFT) | 1u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, build_with_word((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE,
                                                      IDEMIP_ICMP_DU_FRAG_NEEDED, (1u << 16) | 1500u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK,
                          build_with_word((embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_FRAG_NEEDED, 1500u));
    TEST_ASSERT_EQUAL_HEX32(1500u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                         .src = out + IDEMIP_ICMP_OFF_UNUSED, .width = MMGR_ENDIAN_32));
}

// RFC 1812 sec 4.3.2.5: "An ICMP reply message MUST have its IP Precedence field set to the same value as the IP
// Precedence field in the ICMP request that provoked the reply", and its TOS bits SHOULD be the same. The low two bits
// are the ECN field of RFC 3168 sec 5, and no ICMP message takes part in ECN.
//
// RFC 1812 sec 4.3.2.5: "An ICMP reply message SHOULD have its TOS bits set to the same value as the TOS bits in the
// ICMP request that provoked the reply."
void test_a_reply_has_the_precedence_of_its_request(void)
{
    static const embed_u8 cases[][2] = {{0x00u, 0x00u}, {0xE0u, 0xE0u}, {0xB8u, 0xB8u}, {0x5Fu, 0x5Cu}, {0x03u, 0x00u}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const embed_word len = put_echo((embed_u8)IDEMIP_ICMP_ECHO, 1u, 1u, 8u);
        put_ip(PEER_IP, HOST_IP, IDEMIP_IP4_PROTO_ICMP, 0u, len);
        dgram[1] = cases[i][0];
        idemip_ip4_recksum(dgram);
        load_recv(work_a);
        IDEMIP_ICMP_IN_IO(work_a)->tos = 0xFFu;
        IcmpIn.recv(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
        TEST_ASSERT_TRUE(IDEMIP_ICMP_IN_IO(work_a)->act & IDEMIP_ICMP_IN_ACT_REPLY);
        TEST_ASSERT_EQUAL_HEX8(cases[i][1], IDEMIP_ICMP_IN_IO(work_a)->tos);
    }
}

// RFC 1812 sec 4.3.2.5: Destination Unreachable, Time Exceeded and Parameter Problem "SHOULD have their precedence
// value set to 6 (INTERNETWORK CONTROL) or 7 (NETWORK CONTROL)". The octet of the datagram in error gives nothing to
// it.
//
// RFC 1122 sec 3.2.2: "An ICMP error message SHOULD be sent with normal (i.e., zero) TOS bits."
void test_an_error_has_the_precedence_of_network_control(void)
{
    put_victim();
    dgram[1] = 0x5Fu;
    idemip_ip4_recksum(dgram);
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP4_ERR_TOS, IDEMIP_ICMP_IN_IO(work_a)->tos);
    TEST_ASSERT_TRUE(IDEMIP_ICMP_IN_IO(work_a)->tos >= 0xC0u);

    // A message that is refused leaves no octet of an earlier one.
    idemip_ip4_set_src(dgram, 0u);
    idemip_ip4_recksum(dgram);
    load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP_IN_IO(work_a)->out_len);
    TEST_ASSERT_EQUAL_HEX8(0u, IDEMIP_ICMP_IN_IO(work_a)->tos);
}

#define QUOTE_MAX (IDEMIP_ICMP4_ERR_DATAGRAM_MAX - IDEMIP_IPV4_HDR_LEN - IDEMIP_ICMP_ERR_HDR_LEN)

// RFC 1812 sec 4.3.2.3: "the ICMP datagram SHOULD contain as much of the original datagram as possible without the
// length of the ICMP datagram exceeding 576 bytes." RFC 1122 sec 3.2.2 has the header and 8 octets as the least of it.
void test_an_error_quotes_as_much_as_576_octets_hold(void)
{
    static embed_u8 victim[1500];
    static embed_u8 message[1500];
    static const embed_word totals[] = {IDEMIP_IPV4_HDR_LEN, 28u, 300u, QUOTE_MAX, QUOTE_MAX + 1u,
                                        EMBED_SIZEOF(victim)};
    IcmpInIo *const io = IDEMIP_ICMP_IN_IO(work_a);
    for (embed_word i = 0u; i < EMBED_SIZEOF(totals) / EMBED_SIZEOF(totals[0]); i++)
    {
        const embed_word want = (totals[i] > QUOTE_MAX) ? QUOTE_MAX : totals[i];
        const IdemIpIp4Fields fields = {.total_len = (embed_u16)totals[i],
                                        .ttl = 64u,
                                        .proto = IDEMIP_IP4_PROTO_UDP,
                                        .src = PEER_IP,
                                        .dst = HOST_IP};
        fill_bytes(victim, 0x33, EMBED_SIZEOF(victim));
        fill_bytes(message, 0xEE, EMBED_SIZEOF(message));
        idemip_ip4_build(victim, &fields);
        load_error(work_a, (embed_u8)IDEMIP_ICMP_DEST_UNREACHABLE, IDEMIP_ICMP_DU_PORT);
        io->err_args.datagram = victim;
        io->err_args.len = EMBED_SIZEOF(victim);
        io->err_args.out = message;
        io->err_args.out_cap = EMBED_SIZEOF(message);
        IcmpIn.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP_ERR_HDR_LEN + want, io->out_len);
        TEST_ASSERT_EQUAL_UINT8_ARRAY(victim, message + IDEMIP_ICMP_OFF_QUOTE, want);
        TEST_ASSERT_TRUE(idemip_cksum_valid(message, io->out_len));
        TEST_ASSERT_EQUAL_HEX8(0xEEu, message[io->out_len]);
    }

    // A buffer with less room gets what fits, down to the header and 8 octets.
    io->err_args.out_cap = IDEMIP_ICMP_ERR_HDR_LEN + 101u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP_ERR_HDR_LEN + 101u, io->out_len);
    TEST_ASSERT_TRUE(idemip_cksum_valid(message, io->out_len));
    io->err_args.out_cap = IDEMIP_ICMP_ERR_HDR_LEN + 27u;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
}

// RFC 1812 sec 5.2.7.2: "Routers MUST be able to generate the Redirect for Host message (Code 1)", and "Routers MUST
// NOT generate the Redirect for Network or Redirect for Network and Type of Service messages (Codes 0 and 2)".
void test_a_gateway_originates_a_redirect_for_a_host(void)
{
    static const embed_u8 codes[4] = {0u, IDEMIP_ICMP_RD_HOST, 2u, 3u};
    const embed_u32 better = (PEER_IP & HOST_MASK) | 0x77u;
    for (embed_word i = 0u; i < EMBED_SIZEOF(codes); i++)
    {
        const embed_bool allowed = (embed_bool)((codes[i] & 1u) != 0u);
        put_victim();
        load_error(work_a, (embed_u8)IDEMIP_ICMP_REDIRECT, codes[i]);
        IcmpInIo *const io = IDEMIP_ICMP_IN_IO(work_a);
        io->err_args.forwarded = EMBED_TRUE;
        io->err_args.word = better;
        IcmpIn.error(work_a);
        TEST_ASSERT_EQUAL_INT(allowed ? IDEMIP_OK : IDEMIP_ERR, io->status);
        if (allowed)
        {
            TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP_REDIRECT, idemip_icmp_type(out));
            TEST_ASSERT_EQUAL_UINT8(codes[i], idemip_icmp_code(out));
            TEST_ASSERT_EQUAL_HEX32(better, idemip_icmp_gateway(out));
            TEST_ASSERT_EQUAL_MEMORY(dgram, out + IDEMIP_ICMP_OFF_QUOTE, dgram_len);
            TEST_ASSERT_EQUAL_HEX32(PEER_IP, io->dst);
        }
    }
}

// RFC 1812 sec 4.3.2.4: the source address "MUST be one of the IP addresses associated with the physical interface over
// which the ICMP message is transmitted". The destination of a datagram for another host is no such address.
void test_an_error_of_a_gateway_has_no_address_of_another_host(void)
{
    put_victim();
    load_error(work_a, (embed_u8)IDEMIP_ICMP_TIME_EXCEEDED, 0u);
    IcmpInIo *const io = IDEMIP_ICMP_IN_IO(work_a);
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32(HOST_IP, io->src);
    io->err_args.forwarded = EMBED_TRUE;
    IcmpIn.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_HEX32(0u, io->src);
    TEST_ASSERT_EQUAL_HEX32(PEER_IP, io->dst);
}
