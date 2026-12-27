// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// icmp6_in against RFC 4443 sec 2.4, sec 3 and sec 4.
//
// The shape checks are test_phy's, in the same order:
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. an entry is a function of its borrow alone, so the same call on the same bytes repeats
//   5. BUSY and ERR are separated by whether retrying can ever succeed, which sec 2.4 (e) and
//      sec 2.4 (f) split exactly: a rule refuses forever, an empty token bucket refills
//
// RFC 4443 prints field diagrams and no numeric example, so there is no vector to copy. Every case
// below asserts a property the text states, quoted at the case.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/icmp/icmp6_in.h"

#include "src/common_defines.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv6_defines.h"
#include "support/borrows.h"
#include "support/fill_bytes.h"
#include <unity.h>

// --- the borrow, the caller's ------------------------------------------------

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_ICMP6_IN_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_ICMP6_IN_BORROW + 16))
static embed_u8 *work_b;

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_ICMP6_IN_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_ICMP6_IN_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_ICMP6_IN_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_ICMP6_IN_BORROW");
    }
}

// --- the wire ----------------------------------------------------------------
// RFC 3849 reserves 2001:db8::/32 for documentation, so the unicast addresses come out of it.

static const embed_u8 HOST6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x05};
static const embed_u8 PEER6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 IFADDR6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};
// RFC 4291 sec 2.7.1 link-local all-nodes.
static const embed_u8 MCAST6[16] = {0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 UNSPEC6[16] = {0};

static embed_u8 pkt[1600];
static embed_word pkt_len;
static embed_u8 out[1600];

// One fixed header with the message already placed at pkt + IDEMIP_IPV6_HDR_LEN.
static void put_ip6(const embed_u8 *src, const embed_u8 *dst, embed_u8 nh, embed_word payload)
{
    IdemIpIp6BuildArgs a;
    a = (IdemIpIp6BuildArgs){0};
    a.src = src;
    a.dst = dst;
    a.payload_len = (embed_u16)payload;
    a.next_hdr = nh;
    a.hop_limit = 64u;
    idemip_ip6_build(pkt, &a);
    pkt_len = IDEMIP_IPV6_HDR_LEN + payload;
}

// Seal an ICMPv6 message of @p len octets at pkt + IDEMIP_IPV6_HDR_LEN with the sec 2.3 checksum.
static void seal(embed_word len)
{
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(m, len, idemip_ip6_src(pkt), idemip_ip6_dst(pkt)),
               .width = MMGR_ENDIAN_16);
}

// An RFC 4443 sec 4.1 Echo Request or sec 4.2 Echo Reply carrying @p data_len octets of 0xA5.
static embed_word put_echo6(const embed_u8 *src, const embed_u8 *dst, embed_u8 type, embed_u16 id, embed_u16 seq,
                            embed_word data_len)
{
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN;
    const embed_word len = IDEMIP_ICMP6_ECHO_HDR_LEN + data_len;
    idemip_icmp6_hdr_write(m, type, IDEMIP_ICMP6_CODE_ECHO);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_ID, .val = id, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_SEQ, .val = seq, .width = MMGR_ENDIAN_16);
    fill_bytes(m + IDEMIP_ICMP6_ECHO_HDR_LEN, 0xA5, data_len);
    put_ip6(src, dst, IDEMIP_IP6_NH_ICMPV6, len);
    seal(len);
    return len;
}

// An arriving sec 3 error message whose body is a UDP packet, so sec 2.4 (d) retrieves 17.
static embed_word put_error6(embed_u8 type, embed_u8 code, embed_u32 word)
{
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *body = m + IDEMIP_ICMP6_ERR_HDR_LEN;
    IdemIpIp6BuildArgs a;
    a = (IdemIpIp6BuildArgs){0};
    a.src = HOST6;
    a.dst = PEER6;
    a.payload_len = 8u;
    a.next_hdr = IDEMIP_IP6_NH_UDP;
    a.hop_limit = 64u;
    idemip_ip6_build(body, &a);
    fill_bytes(body + IDEMIP_IPV6_HDR_LEN, 0x11, 8u);
    const embed_word len = IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 8u;
    idemip_icmp6_hdr_write(m, type, code);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_BODY, .val = word, .width = MMGR_ENDIAN_32);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_ICMPV6, len);
    seal(len);
    return len;
}

// A whole packet to originate an error about: a UDP one from PEER6 to HOST6.
static void put_victim6(const embed_u8 *src, const embed_u8 *dst)
{
    fill_bytes(pkt + IDEMIP_IPV6_HDR_LEN, 0x33, 16u);
    put_ip6(src, dst, IDEMIP_IP6_NH_UDP, 16u);
}

static void load_recv(embed_u8 *w)
{
    Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(w);
    io->recv_args.packet = pkt;
    io->recv_args.len = pkt_len;
    io->recv_args.out = out;
    io->recv_args.out_cap = EMBED_SIZEOF(out);
    io->recv_args.if_addr = IFADDR6;
    io->recv_args.dst_anycast = EMBED_FALSE;
}

// The invoking packet went to one of this node's own unicast addresses, which is RFC 4443 sec 2.2
// (a). Every case sec 2.2 (b) lists is loaded with load_error_foreign below.
static void load_error(embed_u8 *w, embed_u8 type, embed_u8 code)
{
    Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(w);
    io->err_args.invoking = pkt;
    io->err_args.len = pkt_len;
    io->err_args.out = out;
    io->err_args.out_cap = EMBED_SIZEOF(out);
    io->err_args.if_addr = IFADDR6;
    io->err_args.word = 0u;
    io->err_args.now_ms = 0u;
    io->err_args.type = type;
    io->err_args.code = code;
    io->err_args.link_mcast = EMBED_FALSE;
    io->err_args.link_bcast = EMBED_FALSE;
    io->err_args.src_anycast = EMBED_FALSE;
    io->err_args.dst_local_unicast = EMBED_TRUE;
}

// The invoking packet went somewhere sec 2.2 (b) covers: a multicast group, an anycast address the
// node implements, or a unicast address that is not the node's at all.
static void load_error_foreign(embed_u8 *w, embed_u8 type, embed_u8 code)
{
    load_error(w, type, code);
    IDEMIP_ICMP6_IN_IO(w)->err_args.dst_local_unicast = EMBED_FALSE;
}

static embed_u8 suppress_of(embed_u8 *w)
{
    load_error(w, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(w);
    return IDEMIP_ICMP6_IN_IO(w)->suppress;
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_icmp6_in);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_icmp6_in);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
    mmgr_buf_zero(pkt, EMBED_SIZEOF(pkt));
    mmgr_buf_zero(out, EMBED_SIZEOF(out));
    pkt_len = 0;
    Icmp6In.clear(work_a);
    Icmp6In.clear(work_b);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

// --- the borrow --------------------------------------------------------------

void test_every_entry_survives_a_null_borrow(void)
{
    Icmp6In.clear(EMBED_NULL);
    Icmp6In.recv(EMBED_NULL);
    Icmp6In.error(EMBED_NULL);
    TEST_PASS();
}

void test_uncleared_borrow_refuses_work(void)
{
    arm(work_a, WORK_A_BYTES);
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 8u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);

    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// RFC 4443 sec 2.4 (f) allows "up to B error messages to be transmitted in a burst", so a cleared
// borrow starts with a full bucket.
void test_clear_fills_the_token_bucket(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ERR_BUCKET - 1u, IDEMIP_ICMP6_IN_IO(work_a)->tokens);
}

void test_two_borrows_share_no_byte(void)
{
    IDEMIP_ICMP6_IN_IO(work_a)->recv_args.if_addr = HOST6;
    IDEMIP_ICMP6_IN_IO(work_b)->recv_args.if_addr = PEER6;
    TEST_ASSERT_EQUAL_PTR(HOST6, IDEMIP_ICMP6_IN_IO(work_a)->recv_args.if_addr);
    TEST_ASSERT_EQUAL_PTR(PEER6, IDEMIP_ICMP6_IN_IO(work_b)->recv_args.if_addr);

    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 0x1234u, 7u, 8u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, IDEMIP_ICMP6_IN_IO(work_a)->id);

    Icmp6In.recv(work_b); // b was given no packet, so its call is refused
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_b)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX16(0x1234u, IDEMIP_ICMP6_IN_IO(work_a)->id);
}

// The sec 2.4 (f) bucket lives in the borrow, so draining one leaves the other's full.
void test_the_token_bucket_is_per_borrow(void)
{
    put_victim6(PEER6, HOST6);
    for (unsigned i = 0; i < IDEMIP_ICMP6_ERR_BUCKET; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        Icmp6In.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    }
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP6_IN_IO(work_a)->status);

    load_error(work_b, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_b)->status);
}

void test_a_call_is_a_function_of_its_borrow_alone(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 0xBEEFu, 3u, 16u);
    load_recv(work_a);
    load_recv(work_b);

    Icmp6In.recv(work_a);
    const embed_word first = IDEMIP_ICMP6_IN_IO(work_a)->out_len;
    const embed_u8 *first_src = IDEMIP_ICMP6_IN_IO(work_a)->src;
    Icmp6In.recv(work_b);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_UINT(first, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
    TEST_ASSERT_EQUAL_PTR(first_src, IDEMIP_ICMP6_IN_IO(work_a)->src);
}

// --- RFC 4443 sec 4, the echo pair -------------------------------------------

// sec 4.1: "Every node MUST implement an ICMPv6 Echo responder function that receives Echo Requests
// and originates corresponding Echo Replies." sec 4.2 gives the reply Type 129.
//
// RFC 8504 sec 5.8: "ICMPv6 [RFC4443] MUST be supported."
//
// RFC 4443 sec 2: "MUST be fully implemented by every IPv6 node."
void test_an_echo_request_is_answered_with_an_echo_reply(void)
{
    const embed_word len = put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 0x0102u, 0x0304u, 20u);
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_REPLY, io->act);
    TEST_ASSERT_EQUAL_UINT(len, io->out_len);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ECHO_REPLY, idemip_icmp6_type(out));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_CODE_ECHO, idemip_icmp6_code(out));
    TEST_ASSERT_EQUAL_HEX16(0x0102u, idemip_icmp6_id(out));
    TEST_ASSERT_EQUAL_HEX16(0x0304u, idemip_icmp6_seq(out));
}

// sec 4.2: "The data received in the ICMPv6 Echo Request message MUST be returned entirely and
// unmodified in the ICMPv6 Echo Reply message."
void test_the_echo_reply_returns_the_data_entirely_and_unmodified(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 64u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(pkt + IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_ECHO_HDR_LEN,
                                  out + IDEMIP_ICMP6_ECHO_HDR_LEN, 64u);
}

// RFC 4291 sec 2.5.2: "The unspecified address must not be used as the destination address of IPv6 packets", so an Echo
// Request from there gets no reply.
void test_an_echo_request_from_the_unspecified_address_is_discarded(void)
{
    put_echo6(UNSPEC6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 5u, 6u, 4u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_ICMP6_IN_ACT_DISCARD, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
}

// sec 4.1: "Data: Zero or more octets of arbitrary data."
void test_an_echo_request_with_no_data_is_answered(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 5u, 6u, 0u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_REPLY, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ECHO_HDR_LEN, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
}

// sec 2.3 prepends the RFC 8200 sec 8.1 pseudo-header, so the reply's checksum only verifies against
// the addresses the reply will carry.
void test_the_echo_reply_checksum_covers_the_pseudo_header(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 13u);
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, io->src, io->dst, (embed_u32)io->out_len, IDEMIP_IP6_NH_ICMPV6);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(sum, out, io->out_len)));
}

// sec 4.2: "The source address of an Echo Reply sent in response to a unicast Echo Request message
// MUST be the same as the destination address of that Echo Request message."
//
// RFC 4443 sec 2.2: "If the node has more than one unicast address, it MUST choose the Source Address of the message as
// follows"
// RFC 4443 sec 2.2: "the Source Address of the reply MUST be that same address."
void test_the_reply_to_a_unicast_request_takes_its_destination_as_the_source(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 4u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(HOST6, IDEMIP_ICMP6_IN_IO(work_a)->src, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PEER6, IDEMIP_ICMP6_IN_IO(work_a)->dst, IDEMIP_IP6_ADDR_LEN);
}

// sec 4.2: "An Echo Reply SHOULD be sent in response to an Echo Request message sent to an IPv6
// multicast or anycast address. In this case, the source address of the reply MUST be a unicast
// address belonging to the interface on which the Echo Request message was received."
void test_a_multicast_echo_request_is_answered_from_the_interface_address(void)
{
    put_echo6(PEER6, MCAST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 4u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_REPLY, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(IFADDR6, IDEMIP_ICMP6_IN_IO(work_a)->src, IDEMIP_IP6_ADDR_LEN);
}

void test_an_anycast_echo_request_is_answered_from_the_interface_address(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 4u);
    load_recv(work_a);
    IDEMIP_ICMP6_IN_IO(work_a)->recv_args.dst_anycast = EMBED_TRUE;
    Icmp6In.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_REPLY, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(IFADDR6, IDEMIP_ICMP6_IN_IO(work_a)->src, IDEMIP_IP6_ADDR_LEN);
}

// sec 4.2: "Echo Reply messages MUST be passed to the process that originated an Echo Request
// message."
void test_an_arriving_echo_reply_goes_to_the_user(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REPLY, 0x55AAu, 4u, 8u);
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_USER, io->act);
    TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
    TEST_ASSERT_EQUAL_HEX16(0x55AAu, io->id);
}

// sec 4.2 states no truncation, so a buffer that cannot return the data entirely builds nothing, and
// no later call on the same operands succeeds.
void test_recv_refuses_an_out_buffer_short_of_the_whole_reply(void)
{
    const embed_word len = put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 64u);
    load_recv(work_a);
    IDEMIP_ICMP6_IN_IO(work_a)->recv_args.out_cap = (embed_word)((embed_word)len - 1u);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
}

// sec 2.3 covers the message and the pseudo-header, so a message that does not sum is not the one
// that was sent.
void test_a_bad_checksum_is_discarded(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 8u);
    pkt[IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_OFF_CKSUM] ^= 0xFFu;
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_FALSE(io->cksum_ok);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_DISCARD, io->act);
}

// sec 2.4 (b): "If an ICMPv6 informational message of unknown type is received, it MUST be silently
// discarded."
//
// RFC 4443 sec 2.4: "Implementations MUST observe the following rules when processing ICMPv6 messages"
void test_an_informational_message_of_unknown_type_is_discarded(void)
{
    put_echo6(PEER6, HOST6, 200u, 1u, 1u, 8u); // sec 2.1 reserves 200 for private experimentation
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_DISCARD, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT8(200u, IDEMIP_ICMP6_IN_IO(work_a)->type);
}

// sec 2.4 (a): "If an ICMPv6 error message of unknown type is received at its destination, it MUST be
// passed to the upper-layer process that originated the packet that caused the error".
//
// RFC 4443 sec 2.4: "If an ICMPv6 error message of unknown type is received at its destination, it MUST be passed to
// the upper-layer process that originated the packet that caused the error"
//
// RFC 4443 sec 2.4: "Implementations MUST observe the following rules when processing ICMPv6 messages"
void test_an_error_message_of_unknown_type_reaches_the_upper_layer(void)
{
    put_error6(100u, 0u, 0u); // sec 2.1 reserves 100 for private experimentation, an error type
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_TRANSPORT, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, IDEMIP_ICMP6_IN_IO(work_a)->proto);
}

// sec 2.4 (d): "the upper-layer protocol type is extracted from the original packet (contained in the
// body of the ICMPv6 error message) and used to select the appropriate upper-layer process".
//
// RFC 4443 sec 3.1: "A node receiving the ICMPv6 Destination Unreachable message MUST notify the upper-layer process if
// the relevant process can be identified"
void test_destination_unreachable_reaches_the_upper_layer_protocol(void)
{
    put_error6((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH, 0u);
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_TRANSPORT, io->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, io->proto);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_DU_PORT_UNREACH, io->code);
}

// RFC 4443 sec 2.4 (d): "In cases where it is not possible to retrieve the upper-layer protocol type from the
// ICMPv6 message, the ICMPv6 message is silently dropped after any IPv6-layer processing." A body too
// short to hold an IPv6 header at all is a length error of the message itself, which RFC 4293 counts:
// icmpStatsInErrors is "The number of ICMP messages that the entity received but determined as
// having ICMP-specific errors (bad ICMP checksums, bad length, etc.)".
void test_an_error_whose_body_is_shorter_than_an_ipv6_header_is_a_length_error(void)
{
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN;
    const embed_word len = IDEMIP_ICMP6_ERR_HDR_LEN + 4u; // less of the invoking packet than a header
    fill_bytes(m + IDEMIP_ICMP6_ERR_HDR_LEN, 0x60, 4u);
    idemip_icmp6_hdr_write(m, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_NO_ROUTE);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_BODY, .val = 0u, .width = MMGR_ENDIAN_32);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_ICMPV6, len);
    seal(len);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_DISCARD, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_TRUE(IDEMIP_ICMP6_IN_IO(work_a)->bad_len);
    TEST_ASSERT_FALSE(IDEMIP_ICMP6_IN_IO(work_a)->truncated);
}

// The two outcomes sec 2.4 (d) names as ordinary: a quote whose chain does not close, "One example of
// such a case is an ICMPv6 message with an unusually large amount of extension headers that does not
// have the upper-layer protocol type due to truncation of the original packet to meet the minimum IPv6
// MTU limit", and one whose Next Header is 59. sec 2.4 (c) makes the quote "as much of invoking packet
// as possible", so neither is an ICMP-specific error of the received message.
void test_a_truncated_quote_is_dropped_without_being_counted_an_error(void)
{
    // A Destination Options header whose Hdr Ext Len runs past the quote the message carries.
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN;
    embed_u8 *body = m + IDEMIP_ICMP6_ERR_HDR_LEN;
    mmgr_buf_zero(body, IDEMIP_IPV6_HDR_LEN + 8u);
    IdemIpIp6BuildArgs f;
    f = (IdemIpIp6BuildArgs){0};
    f.src = HOST6;
    f.dst = PEER6;
    f.payload_len = 8u;
    f.next_hdr = IDEMIP_IP6_NH_DSTOPTS;
    f.hop_limit = 64u;
    idemip_ip6_build(body, &f);
    body[IDEMIP_IPV6_HDR_LEN] = IDEMIP_IP6_NH_UDP;
    body[IDEMIP_IPV6_HDR_LEN + 1u] = 0xFFu; // 2048 octets, past what the quote carries
    const embed_word len = IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_IPV6_HDR_LEN + 8u;
    idemip_icmp6_hdr_write(m, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_BODY, .val = 1280u, .width = MMGR_ENDIAN_32);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_ICMPV6, len);
    seal(len);
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_DISCARD, io->act);
    TEST_ASSERT_BITS_LOW(IDEMIP_ICMP6_IN_ACT_TRANSPORT, io->act);
    TEST_ASSERT_TRUE(io->truncated);
    TEST_ASSERT_FALSE_MESSAGE(io->bad_len, "a legally truncated quote is no ICMP-specific error");
    TEST_ASSERT_TRUE_MESSAGE(io->cksum_ok, "the message itself is well formed");

    // The same through a quote whose own Next Header is 59, RFC 8200 sec 4.7's No Next Header.
    mmgr_buf_zero(body, IDEMIP_IPV6_HDR_LEN + 8u);
    f.next_hdr = IDEMIP_IP6_NH_NONE;
    idemip_ip6_build(body, &f);
    idemip_icmp6_hdr_write(m, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_BODY, .val = 1280u, .width = MMGR_ENDIAN_32);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_ICMPV6, len);
    seal(len);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_DISCARD, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_TRUE(IDEMIP_ICMP6_IN_IO(work_a)->truncated);
    TEST_ASSERT_FALSE(IDEMIP_ICMP6_IN_IO(work_a)->bad_len);
}

// sec 3.3, Upper Layer Notification: "An incoming Time Exceeded message MUST be passed to the
// upper-layer process if the relevant process can be identified (see Section 2.4, (d))."
void test_time_exceeded_reaches_the_upper_layer_process(void)
{
    put_error6((embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, IDEMIP_ICMP6_TE_HOP_LIMIT, 0u);
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_TRANSPORT, io->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, io->proto);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, io->type);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_TE_HOP_LIMIT, io->code);
}

// sec 3.2: "MTU: The Maximum Transmission Unit of the next-hop link."
void test_packet_too_big_reports_the_mtu(void)
{
    put_error6((embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB, 1400u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_UINT32(1400u, IDEMIP_ICMP6_IN_IO(work_a)->mtu);
    // sec 3.2: "An incoming Packet Too Big message MUST be passed to the upper-layer process."
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_TRANSPORT, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, IDEMIP_ICMP6_IN_IO(work_a)->proto);
    // RFC 4884 sec 4.6 defines no extension for a Packet Too Big, so its quote runs to the end.
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV6_HDR_LEN + 8u, IDEMIP_ICMP6_IN_IO(work_a)->quote_len);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_IN_IO(work_a)->ext_len);
}

// sec 3.4: "Pointer: Identifies the octet offset within the invoking packet where the error was
// detected."
void test_parameter_problem_reports_the_pointer(void)
{
    put_error6((embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_NEXT_HDR, 40u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_UINT32(40u, IDEMIP_ICMP6_IN_IO(work_a)->pointer);
    // sec 3.4: "A node receiving this ICMPv6 message MUST notify the upper-layer process."
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_TRANSPORT, IDEMIP_ICMP6_IN_IO(work_a)->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, IDEMIP_ICMP6_IN_IO(work_a)->proto);
}

// RFC 8200 sec 4: "the first one that is not an extension header indicates that the next item in the
// packet is the corresponding upper-layer header", so the message is found behind the chain.
void test_the_message_is_found_behind_an_extension_header(void)
{
    embed_u8 *hop = pkt + IDEMIP_IPV6_HDR_LEN;
    hop[0] = IDEMIP_IP6_NH_ICMPV6;
    hop[1] = 0u; // one 8-octet unit
    hop[2] = IDEMIP_IP6_OPT_PADN;
    hop[3] = 4u;
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_UNIT;
    const embed_word msg_len = IDEMIP_ICMP6_ECHO_HDR_LEN + 8u;
    idemip_icmp6_hdr_write(m, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, IDEMIP_ICMP6_CODE_ECHO);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_ID, .val = 0x77u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_SEQ, .val = 0x88u, .width = MMGR_ENDIAN_16);
    fill_bytes(m + IDEMIP_ICMP6_ECHO_HDR_LEN, 0xA5, 8u);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_HOPOPT, IDEMIP_IP6_EXT_UNIT + msg_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(m, msg_len, idemip_ip6_src(pkt), idemip_ip6_dst(pkt)),
               .width = MMGR_ENDIAN_16);
    load_recv(work_a);
    Icmp6In.recv(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV6_HDR_LEN + IDEMIP_IP6_EXT_UNIT, io->msg_off);
    TEST_ASSERT_EQUAL_UINT(msg_len, io->msg_len);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_REPLY, io->act);
    TEST_ASSERT_EQUAL_HEX16(0x77u, io->id);
}

void test_recv_refuses_a_packet_that_is_not_version_six(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 8u);
    pkt[0] = (embed_u8)(pkt[0] & 0x0Fu); // version 0
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

void test_recv_refuses_a_packet_whose_next_header_is_not_icmpv6(void)
{
    put_victim6(PEER6, HOST6);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

void test_recv_refuses_a_null_packet_and_a_null_out(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 8u);
    load_recv(work_a);
    IDEMIP_ICMP6_IN_IO(work_a)->recv_args.packet = EMBED_NULL;
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);

    load_recv(work_a);
    IDEMIP_ICMP6_IN_IO(work_a)->recv_args.out = EMBED_NULL;
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// A Payload Length naming more than the caller can read is a truncated packet, not a message.
void test_recv_refuses_a_payload_length_past_the_readable_octets(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 8u);
    idemip_ip6_set_payload_len(pkt, (embed_u16)(IDEMIP_ICMP6_ECHO_HDR_LEN + 200u));
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// --- originating an error message --------------------------------------------

// sec 3.1: "A destination node SHOULD originate a Destination Unreachable message with Code 4 in
// response to a packet for which the transport protocol (e.g., UDP) has no listener".
void test_a_port_unreachable_is_built(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, io->suppress);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_DEST_UNREACHABLE, idemip_icmp6_type(out));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_DU_PORT_UNREACH, idemip_icmp6_code(out));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + pkt_len, io->out_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(pkt, out + IDEMIP_ICMP6_ERR_HDR_LEN, pkt_len);
}

// sec 3.1: "Destination Address: Copied from the Source Address field of the invoking packet", and
// sec 2.2 (a) takes the invoking packet's own destination as the Source Address.
//
// RFC 4443 sec 2.2: "If the node has more than one unicast address, it MUST choose the Source Address of the message as
// follows"
// RFC 4443 sec 2.2: "the Source Address of the reply MUST be that same address."
void test_an_error_goes_back_to_the_invoking_source(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, IDEMIP_ICMP6_TE_REASSEMBLY);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PEER6, IDEMIP_ICMP6_IN_IO(work_a)->dst, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(HOST6, IDEMIP_ICMP6_IN_IO(work_a)->src, IDEMIP_IP6_ADDR_LEN);
}

// sec 2.2 (b): "If the message is a response to a message sent to any other address, such as - a
// multicast group address, - an anycast address implemented by the node, or - a unicast address that
// does not belong to the node ... the Source Address of the ICMPv6 packet MUST be a unicast address
// belonging to the node."
//
// The last of those three is the one that matters most: a packet this node only forwards toward
// carries a Destination Address that is somebody else's, and copying it into the Source Address of an
// error the node originates puts that party's address on a packet they did not send.
void test_an_error_for_a_destination_that_is_not_the_nodes_uses_the_interface_address(void)
{
    static const embed_u8 elsewhere[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0x99,
                                                            0,    0,    0,    0,    0, 0, 0, 0x77};
    put_victim6(PEER6, elsewhere);
    load_error_foreign(work_a, (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, IDEMIP_ICMP6_TE_HOP_LIMIT);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(PEER6, IDEMIP_ICMP6_IN_IO(work_a)->dst, IDEMIP_IP6_ADDR_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(IFADDR6, IDEMIP_ICMP6_IN_IO(work_a)->src, IDEMIP_IP6_ADDR_LEN,
                                          "sec 2.2 (b) requires a unicast address belonging to the node");
}

// The same rule over the anycast case sec 2.2 (b) names in its own words. An anycast address the node
// implements is reachable at this node, so the destination is not "somebody else's" - and sec 2.2 (b)
// still bars it, because the Source Address must be a unicast address.
void test_an_error_for_an_anycast_destination_uses_the_interface_address(void)
{
    static const embed_u8 anycast[IDEMIP_IP6_ADDR_LEN] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    put_victim6(PEER6, anycast);
    load_error_foreign(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_ADDR_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_ARRAY_MESSAGE(IFADDR6, IDEMIP_ICMP6_IN_IO(work_a)->src, IDEMIP_IP6_ADDR_LEN,
                                          "an anycast address is not a unicast address of the node");
}

// sec 2.3, over the message the caller will send between those two addresses.
void test_an_error_checksum_covers_the_pseudo_header(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_ADDR_UNREACH);
    Icmp6In.error(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, io->src, io->dst, (embed_u32)io->out_len, IDEMIP_IP6_NH_ICMPV6);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_cksum_final(idemip_cksum_accum(sum, out, io->out_len)));
}

// sec 2.4 (c): "Every ICMPv6 error message (type < 128) MUST include as much of the IPv6 offending
// (invoking) packet ... as possible without making the error message packet exceed the minimum IPv6
// MTU".
void test_the_quote_is_clamped_to_the_minimum_ipv6_mtu(void)
{
    fill_bytes(pkt + IDEMIP_IPV6_HDR_LEN, 0x33, 1400u);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_UDP, 1400u);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = 1280u;
    Icmp6In.error(work_a);

    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_ICMP6_ERR_QUOTE_MAX, io->out_len);
    TEST_ASSERT_TRUE(IDEMIP_IPV6_HDR_LEN + io->out_len <= IDEMIP_IPV6_MIN_MTU);
    // With the header, this Payload Length passes 65535. The octets that arrived are then the bound.
    idemip_ip6_set_payload_len(pkt, 0xFFFFu);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_ICMP6_ERR_QUOTE_MAX, io->out_len);
}

// A type outside sec 3 is a bad argument rather than a suppression.
void test_error_refuses_a_type_outside_section_three(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 0u);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
}

void test_error_refuses_a_buffer_short_of_the_message(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.out_cap = IDEMIP_ICMP6_ERR_HDR_LEN + 4u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
}

void test_error_refuses_a_null_invoking_packet_and_a_null_out(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.invoking = EMBED_NULL;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.out = EMBED_NULL;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// --- RFC 4443 sec 2.4 (e), one case per rule ---------------------------------

// (e.1) "An ICMPv6 error message."
void test_no_error_about_an_icmpv6_error_message(void)
{
    put_error6((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_NO_ROUTE, 0u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_ERROR, suppress_of(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
}

// sec 2.1 sorts the two classes by the high-order bit, so an informational message is not an error
// and (e.1) does not reach it.
void test_an_error_about_an_icmpv6_echo_request_is_allowed(void)
{
    put_echo6(PEER6, HOST6, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 1u, 1u, 8u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, suppress_of(work_a));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// RFC 4443 sec 2.4 (e.2): "An ICMPv6 redirect message [IPv6-DISC].", which RFC 4861 sec 4.5 gives Type 137.
void test_no_error_about_a_redirect(void)
{
    put_echo6(PEER6, HOST6, IDEMIP_ICMP6_IN_ND_REDIRECT, 0u, 0u, 32u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_REDIRECT, suppress_of(work_a));
}

// (e.3) "A packet destined to an IPv6 multicast address."
void test_no_error_about_a_multicast_destination(void)
{
    put_victim6(PEER6, MCAST6);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_DST_MCAST, suppress_of(work_a));
}

// (e.3) exception (1): "the Packet Too Big Message (Section 3.2) to allow Path MTU discovery to work
// for IPv6 multicast".
void test_packet_too_big_is_allowed_to_a_multicast_destination(void)
{
    put_victim6(PEER6, MCAST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = 1280u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// sec 2.2 (b): a reply to a packet sent to a multicast address takes "a unicast address belonging to
// the node" as its Source Address.
void test_the_multicast_exception_sources_the_error_from_the_interface(void)
{
    put_victim6(PEER6, MCAST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = 1280u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(IFADDR6, IDEMIP_ICMP6_IN_IO(work_a)->src, IDEMIP_IP6_ADDR_LEN);
}

// One hop-by-hop option whose Option Type carries the action bits @p action, and a Pointer naming its
// Option Type octet, which is what (e.3) exception (2) reads.
static void put_option_victim(const embed_u8 *dst, embed_u8 action)
{
    embed_u8 *hop = pkt + IDEMIP_IPV6_HDR_LEN;
    hop[0] = IDEMIP_IP6_NH_NONE;
    hop[1] = 0u;
    hop[2] = action;
    hop[3] = 4u;
    mmgr_buf_zero(hop + 4, 4u);
    put_ip6(PEER6, dst, IDEMIP_IP6_NH_HOPOPT, IDEMIP_IP6_EXT_UNIT);
}

// (e.3) exception (2): "the Parameter Problem Message, Code 2 (Section 3.4) reporting an unrecognized
// IPv6 option (see Section 4.2 of [IPv6]) that has the Option Type highest-order two bits set to 10".
void test_parameter_problem_code_two_is_allowed_for_an_option_typed_ten(void)
{
    put_option_victim(MCAST6, IDEMIP_IP6_OPT_ACT_DISCARD_ICMP);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = IDEMIP_IPV6_HDR_LEN + 2u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// RFC 8200 sec 4.2's "11" action sends the same message "only if the packet's Destination Address was
// not a multicast address", so the exception is not this one and (e.3) stands.
void test_parameter_problem_code_two_is_refused_for_an_option_typed_eleven(void)
{
    put_option_victim(MCAST6, IDEMIP_IP6_OPT_ACT_DISCARD_UNI);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = IDEMIP_IPV6_HDR_LEN + 2u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_DST_MCAST, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
}

// The same option to a unicast destination is answered whatever the action bits are.
void test_parameter_problem_code_two_is_allowed_to_a_unicast_destination(void)
{
    put_option_victim(HOST6, IDEMIP_IP6_OPT_ACT_DISCARD_UNI);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = IDEMIP_IPV6_HDR_LEN + 2u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
}

// (e.4) "A packet sent as a link-layer multicast"
void test_no_error_about_a_link_layer_multicast(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.link_mcast = EMBED_TRUE;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_LINK_MCAST, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// (e.5) "A packet sent as a link-layer broadcast"
void test_no_error_about_a_link_layer_broadcast(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.link_bcast = EMBED_TRUE;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_LINK_BCAST, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
}

// "(the exceptions from e.3 apply to this case, too)", stated for both (e.4) and (e.5).
void test_the_link_layer_exceptions_carry_from_e3(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_PACKET_TOO_BIG, IDEMIP_ICMP6_CODE_PTB);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = 1280u;
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.link_mcast = EMBED_TRUE;
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.link_bcast = EMBED_TRUE;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// (e.6) "the IPv6 Unspecified Address"
void test_no_error_about_an_unspecified_source(void)
{
    put_victim6(UNSPEC6, HOST6);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_SRC, suppress_of(work_a));
}

// (e.6) "an IPv6 multicast address"
void test_no_error_about_a_multicast_source(void)
{
    put_victim6(MCAST6, HOST6);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_SRC, suppress_of(work_a));
}

// (e.6) "an address known by the ICMP message originator to be an IPv6 anycast address"
void test_no_error_about_a_known_anycast_source(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.src_anycast = EMBED_TRUE;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_SRC, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
}

// The (e) rules refuse forever, so a retry with the same operands never becomes OK, and never BUSY.
void test_a_suppressed_error_never_becomes_ok_or_busy_on_a_retry(void)
{
    put_victim6(PEER6, MCAST6);
    for (int i = 0; i < 4; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = (embed_u32)(i * 1000);
        Icmp6In.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
    }
}

// A rule refusal never spends a token: sec 2.4 (f) limits what is originated, and nothing was.
void test_a_suppressed_error_spends_no_token(void)
{
    put_victim6(PEER6, MCAST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ERR_BUCKET, IDEMIP_ICMP6_IN_IO(work_a)->tokens);
}

// --- RFC 4443 sec 2.4 (f), the rate limit ------------------------------------

// "allowing up to B error messages to be transmitted in a burst, as long as the long-term average is
// not exceeded", so the B+1st in the same millisecond makes no progress now.
void test_the_bucket_allows_a_burst_of_b_and_then_reports_busy(void)
{
    put_victim6(PEER6, HOST6);
    for (unsigned i = 0; i < IDEMIP_ICMP6_ERR_BUCKET; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        Icmp6In.error(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                      "the burst RFC 4443 sec 2.4 (f) allows was cut short");
    }
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_RATE, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP6_IN_IO(work_a)->tokens);
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
}

// BUSY means a retry can succeed later, and the clock is what makes it so: one token lands every
// IDEMIP_ICMP6_ERR_TOKEN_MS. This is the line between BUSY and ERR.
void test_a_token_refills_and_the_retry_succeeds(void)
{
    put_victim6(PEER6, HOST6);
    for (unsigned i = 0; i <= IDEMIP_ICMP6_ERR_BUCKET; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        Icmp6In.error(work_a);
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP6_IN_IO(work_a)->status);

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = IDEMIP_ICMP6_ERR_TOKEN_MS - 1u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP6_IN_IO(work_a)->status);

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = IDEMIP_ICMP6_ERR_TOKEN_MS;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
}

// A gap of a whole bucket or longer refills it, and the count stops at B rather than running past it.
void test_a_long_gap_refills_the_bucket_to_b_and_no_further(void)
{
    put_victim6(PEER6, HOST6);
    for (unsigned i = 0; i <= IDEMIP_ICMP6_ERR_BUCKET; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        Icmp6In.error(work_a);
    }
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = 1000000u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ERR_BUCKET - 1u, IDEMIP_ICMP6_IN_IO(work_a)->tokens);
}

// The average sec 2.4 (f) holds to is N per second: ten tokens over ten intervals is one burst again.
//
// RFC 4443 sec 2.4: "an IPv6 node MUST limit the rate of ICMPv6 error messages it originates."
// RFC 4443 sec 2.4: "The rate-limiting parameters SHOULD be configurable."
void test_the_long_term_average_is_n_per_second(void)
{
    put_victim6(PEER6, HOST6);
    for (unsigned i = 0; i <= IDEMIP_ICMP6_ERR_BUCKET; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        Icmp6In.error(work_a);
    }
    // One token per interval, and no more than one.
    for (unsigned i = 1; i <= IDEMIP_ICMP6_ERR_BUCKET; i++)
    {
        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = i * IDEMIP_ICMP6_ERR_TOKEN_MS;
        Icmp6In.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);

        load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
        IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = i * IDEMIP_ICMP6_ERR_TOKEN_MS;
        Icmp6In.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IDEMIP_ICMP6_IN_IO(work_a)->status);
    }
}

// An error the rules allow is built the same way however many times it is asked for, once a token is
// there for it.
void test_a_built_error_repeats(void)
{
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    const embed_word first = IDEMIP_ICMP6_IN_IO(work_a)->out_len;
    embed_u8 copy[128];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = copy, .at = out, .size = first);

    mmgr_buf_zero(out, EMBED_SIZEOF(out));
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_UINT(first, IDEMIP_ICMP6_IN_IO(work_a)->out_len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(copy, out, first);
}

// --- the operands an entry cannot work from -------------------------------------

// Each entry works over a packet the caller holds, into a buffer the caller holds, on an interface
// address the caller holds. A call missing one of those has nothing to work from and no later call
// supplies it, so it is ERR rather than a message that came to nothing.
void test_the_entries_refuse_a_call_that_names_no_packet_or_nowhere_to_put_one(void)
{
    Icmp6In.clear(work_a);
    put_victim6(PEER6, HOST6);

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.out = EMBED_NULL;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "an error was built with nowhere to put it");

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.if_addr = EMBED_NULL;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "an error was built with no address to send it from");

    load_recv(work_a);
    IDEMIP_ICMP6_IN_IO(work_a)->recv_args.if_addr = EMBED_NULL;
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a message was taken with no address to answer from");
}

// RFC 8200 sec 3 gives the header a Version of 6, and an invoking packet that is not one is not a
// packet this node sent or received. RFC 4443 sec 3 defines four error types, so a type outside them
// is not an error message to originate.
void test_an_invoking_packet_that_is_not_ipv6_and_a_type_that_is_not_an_error(void)
{
    Icmp6In.clear(work_a);
    put_victim6(PEER6, HOST6);
    pkt[0] = 0x40u; // version 4 in an IPv6 header's first nibble

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "an error was built about a packet that is not IPv6");

    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, 0u);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a type sec 3 does not define was originated as an error");
}

// RFC 4443 sec 2.4 (e.1) and (e.2) read the type at the head of the invoking packet's own ICMPv6
// message. A packet that carries something else, one whose chain does not close, and a later
// fragment - which RFC 8200 sec 4.5 leaves without that head - each carry no type to read, so the
// rule that would have refused an error about an error has nothing to refuse.
void test_the_invoking_type_is_read_only_where_the_packet_carries_one(void)
{
    // A UDP packet: not an ICMPv6 message at all, so an error about it goes.
    Icmp6In.clear(work_a);
    put_victim6(PEER6, HOST6);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);

    // An ICMPv6 packet with no room for the two octets its type and code stand in.
    Icmp6In.clear(work_a);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_ICMPV6, 1u);
    pkt[IDEMIP_IPV6_HDR_LEN] = (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE;
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a type was read out of a packet too short to carry one");

    // A first fragment of an ICMPv6 error: this one does carry the head, and sec 2.4 (e.1) refuses
    // the error about it.
    Icmp6In.clear(work_a);
    embed_u8 *frag = pkt + IDEMIP_IPV6_HDR_LEN;
    mmgr_buf_zero(frag, IDEMIP_IP6_FRAG_HDR_LEN);
    frag[0] = IDEMIP_IP6_NH_ICMPV6;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = frag + 2u, .val = 0u,
               .width = MMGR_ENDIAN_16); // offset zero, more fragments clear
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = frag + 4u, .val = 0x1234u, .width = MMGR_ENDIAN_32);
    frag[IDEMIP_IP6_FRAG_HDR_LEN] = (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE;
    frag[IDEMIP_IP6_FRAG_HDR_LEN + 1u] = IDEMIP_ICMP6_DU_PORT_UNREACH;
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_FRAGMENT, IDEMIP_IP6_FRAG_HDR_LEN + 8u);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "an error was originated about an error in a first fragment");

    // A later fragment of the same: the head is in the fragment before it, so there is no type here.
    Icmp6In.clear(work_a);
    frag = pkt + IDEMIP_IPV6_HDR_LEN;
    mmgr_buf_zero(frag, IDEMIP_IP6_FRAG_HDR_LEN);
    frag[0] = IDEMIP_IP6_NH_ICMPV6;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = frag + 2u, .val = 8u,
               .width = MMGR_ENDIAN_16); // offset one unit on
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = frag + 4u, .val = 0x1234u, .width = MMGR_ENDIAN_32);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_FRAGMENT, IDEMIP_IP6_FRAG_HDR_LEN + 8u);
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a later fragment was read for a head only the first one carries");
}

// RFC 4443 sec 3.4's Pointer "identifies the octet offset within the invoking packet where the error
// was detected", and sec 2.4 (e.3)'s second exception is a Parameter Problem Code 2 about an option
// "that has the Option Type highest-order two bits set to 10". A pointer past the packet points at
// no option, and an option whose two bits are anything else is not that exception.
void test_the_unrecognized_option_exception_reads_the_octet_the_pointer_names(void)
{
    // The invoking packet went to a multicast group, so only sec 2.4 (e.3)'s exceptions answer.
    Icmp6In.clear(work_a);
    put_victim6(PEER6, MCAST6);
    pkt[IDEMIP_IPV6_HDR_LEN] = 0x80u;
    load_error_foreign(work_a, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION);
    // Each pointer is past the packet. The low 16 bits of the second one name an octet in it.
    static const embed_u32 past[] = {0xFFFFu, 0x10000u + IDEMIP_IPV6_HDR_LEN};
    for (embed_u32 i = 0u; i < 2u; i++)
    {
        IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = past[i];
        Icmp6In.error(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                      "a pointer past the packet was read as naming an option");
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_DST_MCAST, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
    }

    // A pointer inside the packet, at an octet whose two high bits are not 10.
    Icmp6In.clear(work_a);
    put_victim6(PEER6, MCAST6);
    pkt[IDEMIP_IPV6_HDR_LEN] = 0x00u;
    load_error_foreign(work_a, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = (embed_u32)IDEMIP_IPV6_HDR_LEN;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "an option whose action bits are not 10 was taken as the exception");

    // And at one whose two high bits are 10, which is the exception.
    Icmp6In.clear(work_a);
    put_victim6(PEER6, MCAST6);
    pkt[IDEMIP_IPV6_HDR_LEN] = IDEMIP_IP6_OPT_ACT_DISCARD_ICMP;
    load_error_foreign(work_a, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_UNREC_OPTION);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = (embed_u32)IDEMIP_IPV6_HDR_LEN;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "sec 2.4 (e.3)'s second exception was not taken");
}

// RFC 4443 sec 3 gives an error message four octets behind its type and code before the invoking
// packet starts, so a message shorter than that is not one of the four.
void test_an_error_message_shorter_than_its_own_header_is_discarded(void)
{
    Icmp6In.clear(work_a);
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN;
    idemip_icmp6_hdr_write(m, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_ICMPV6, IDEMIP_ICMP6_HDR_LEN);
    seal(IDEMIP_ICMP6_HDR_LEN);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_ICMP6_IN_IO(work_a)->bad_len,
                             "an error message with no room for its own four octets was read");
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_DISCARD, IDEMIP_ICMP6_IN_IO(work_a)->act);
}

// RFC 8200 sec 4 lays the extension headers out "between the IPv6 header and the upper-layer header",
// each naming the next, and a chain that runs off the end of the packet names no upper layer at all.
// Neither the reception path nor the origination path can read a type out of one.
void test_a_header_chain_that_runs_off_the_end_names_no_upper_layer(void)
{
    // A Hop-by-Hop header with fewer octets behind it than sec 4.3 gives one.
    Icmp6In.clear(work_a);
    mmgr_buf_zero(pkt + IDEMIP_IPV6_HDR_LEN, 4u);
    pkt[IDEMIP_IPV6_HDR_LEN] = IDEMIP_IP6_NH_ICMPV6;
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_HOPOPT, 4u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a message was read out of a chain that does not close");

    // The same packet as the invoking one: sec 2.4 (e.1) has no type to test, so the error goes.
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a chain that does not close was read for a type");
}

// RFC 4443 sec 2.4 (e.3)'s second exception is a Parameter Problem "Code 2 ... reporting an
// unrecognized IPv6 option", so a Parameter Problem of another code about a multicast packet is not
// it and the rule holds. sec 3 numbers the four error types 1 through 4, so a type below the first
// is not one of them, the same way a type above the last is not.
void test_the_exception_is_the_code_it_names_and_the_types_are_the_four_sec_3_defines(void)
{
    Icmp6In.clear(work_a);
    put_victim6(PEER6, MCAST6);
    load_error_foreign(work_a, (embed_u8)IDEMIP_ICMP6_PARAMETER_PROBLEM, IDEMIP_ICMP6_PP_ERRONEOUS_HDR);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a Parameter Problem of another code was taken as the option exception");

    Icmp6In.clear(work_a);
    put_victim6(PEER6, HOST6);
    load_error(work_a, 0u, 0u);
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a type below the first sec 3 defines was originated");
}

// RFC 8200 sec 3 fixes the header at forty octets, so fewer than that is not a packet either entry
// can read a source, a destination or a next header out of.
void test_a_call_with_fewer_octets_than_a_header_is_refused(void)
{
    Icmp6In.clear(work_a);
    put_victim6(PEER6, HOST6);

    load_recv(work_a);
    IDEMIP_ICMP6_IN_IO(work_a)->recv_args.len = (embed_word)IDEMIP_IPV6_HDR_LEN - 1u;
    Icmp6In.recv(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "a packet shorter than a header was read");

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.len = (embed_word)IDEMIP_IPV6_HDR_LEN - 1u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "an error was built about a packet shorter than a header");
}

// RFC 4443 sec 2.4 (f)'s rate limit is a token bucket, and a bucket that is already full takes no
// more: the refill stops at the top whatever time has passed.
void test_the_token_bucket_refill_stops_at_the_top(void)
{
    Icmp6In.clear(work_a);
    put_victim6(PEER6, HOST6);

    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = 0u;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status);

    // A gap long enough for two tokens, shorter than the one that refills the whole bucket: the one
    // that was spent comes back and the second has nowhere to go.
    load_error(work_a, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, IDEMIP_ICMP6_DU_PORT_UNREACH);
    IDEMIP_ICMP6_IN_IO(work_a)->err_args.now_ms = 2u * (embed_u32)IDEMIP_ICMP6_ERR_TOKEN_MS;
    Icmp6In.error(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_ICMP6_IN_IO(work_a)->status,
                                  "the token that was spent did not come back");
}

// --- RFC 4884, the length attribute and the extension structure ---------------

// A received error of @p type whose length attribute is @p length. Its quoted packet field is
// @p field_len octets: the UDP packet of put_error6, zero padded. Behind it lie @p ext_len octets of
// an extension structure: a version 2 header with no checksum, and one object that fills the rest.
static embed_word put_extended6(embed_u8 type, embed_u8 length, embed_word field_len, embed_word ext_len)
{
    const embed_word quoted = put_error6(type, 0u, 0u);
    embed_u8 *m = pkt + IDEMIP_IPV6_HDR_LEN;
    mmgr_buf_zero(m + quoted, (embed_word)(IDEMIP_ICMP6_ERR_HDR_LEN + field_len - quoted));
    embed_u8 *ext = m + IDEMIP_ICMP6_ERR_HDR_LEN + field_len;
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
    const embed_word len = (embed_word)(IDEMIP_ICMP6_ERR_HDR_LEN + field_len + ext_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = m + IDEMIP_ICMP6_OFF_BODY, .val = (embed_u32)length << 24,
               .width = MMGR_ENDIAN_32);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_ICMPV6, len);
    seal(len);
    return len;
}

// sec 4.4: a Destination Unreachable with a length attribute of 16 64-bit words carries a 128-octet
// field and the structure behind it. A build without IDEMIP_ENABLE_ICMP_MULTIPART reads the whole body
// as the quoted packet.
void test_an_extended_destination_unreachable_reports_the_field_and_the_structure(void)
{
    put_extended6((embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, 16u, 128u, 12u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ICMP6_IN_ACT_TRANSPORT, io->act);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_IP6_NH_UDP, io->proto);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ENABLE_ICMP_MULTIPART ? 128u : 140u, io->quote_len);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ENABLE_ICMP_MULTIPART ? 12u : 0u, io->ext_len);
}

// sec 9: "Improperly specified length attributes and other syntax problems may result in buffer
// overruns." A Time Exceeded whose length attribute runs past it is discarded.
void test_a_length_attribute_past_the_message_is_discarded(void)
{
    put_extended6((embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED, 17u, 128u, 0u);
    load_recv(work_a);
    Icmp6In.recv(work_a);
    const Icmp6InIo *io = IDEMIP_ICMP6_IN_IO(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_BITS_HIGH(IDEMIP_ENABLE_ICMP_MULTIPART ? IDEMIP_ICMP6_IN_ACT_DISCARD : IDEMIP_ICMP6_IN_ACT_TRANSPORT,
                          io->act);
    TEST_ASSERT_EQUAL(IDEMIP_ENABLE_ICMP_MULTIPART, io->bad_len);
}

// sec 3.1 and RFC 4443 sec 3.3 Unused: "It must be initialized to zero by the originator and ignored by the
// receiver." The RFC 4884 length attribute lies in it, so a message with no extension structure
// carries zero there.
void test_an_error_refuses_a_nonzero_unused_field(void)
{
    const embed_u8 types[2] = {(embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE, (embed_u8)IDEMIP_ICMP6_TIME_EXCEEDED};
    for (int i = 0; i < 2; i++)
    {
        put_victim6(PEER6, HOST6);
        load_error(work_a, types[i], 0u);
        IDEMIP_ICMP6_IN_IO(work_a)->err_args.word = 1u << 24;
        Icmp6In.error(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_ICMP6_IN_IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_NONE, IDEMIP_ICMP6_IN_IO(work_a)->suppress);
    }
}

// --- the Redirect of a router ------------------------------------------------

#if IDEMIP_ENABLE_FORWARD
static const embed_u8 ROUTER_LL[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};
static const embed_u8 BETTER_LL[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03};
static const embed_u8 BETTER_MAC[IDEMIP_MAC_LEN] = {0x02, 0, 0, 0, 0, 3};

static Icmp6InIo *load_redirect(const embed_u8 *target, const embed_u8 *target_ll)
{
    Icmp6InIo *const io = IDEMIP_ICMP6_IN_IO(work_a);
    io->redirect_args = (Icmp6InRedirectArgs){.packet = pkt,
                                              .len = pkt_len,
                                              .out = out,
                                              .out_cap = EMBED_SIZEOF(out),
                                              .src = ROUTER_LL,
                                              .target = target,
                                              .target_ll = target_ll};
    return io;
}

static IdemIpStatus redirect(void)
{
    fill_bytes(out, 0xEE, EMBED_SIZEOF(out));
    Icmp6In.redirect(work_a);
    return IDEMIP_ICMP6_IN_IO(work_a)->status;
}
#endif

// RFC 4861 sec 4.5 and sec 8.2: the target, the destination of the packet, the hardware address of the target "if
// known", and as much of the packet as the minimum MTU has room for.
//
// RFC 4861 sec 4.5: "It MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 4.5: "It SHOULD be included (if known)."
// RFC 4861 sec 4.6.3: "They MUST be initialized to zero by the sender and MUST be ignored by the receiver."
// RFC 4861 sec 9: "The amount of data to include in the Redirected Header option MUST be limited so that the entire
// redirect packet does not exceed the minimum MTU required to support IPv6 as specified in [IPv6]."
void test_the_redirect_of_a_router(void)
{
#if IDEMIP_ENABLE_FORWARD
    // The packet has 56 octets, which end on an option boundary.
    put_victim6(PEER6, HOST6);
    const Icmp6InIo *const io = load_redirect(BETTER_LL, BETTER_MAC);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect());
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_REDIRECT, out[0]);
    TEST_ASSERT_EQUAL_UINT8(0u, out[1]);
    TEST_ASSERT_EQUAL_HEX32(0u,
                            (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                  .src = out + IDEMIP_ICMP6_OFF_RD_RESERVED, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_MEMORY(BETTER_LL, out + IDEMIP_ICMP6_OFF_RD_TARGET, 16u);
    TEST_ASSERT_EQUAL_MEMORY(HOST6, out + IDEMIP_ICMP6_OFF_RD_DEST, 16u);
    const embed_u8 *const lladdr = out + IDEMIP_ICMP6_RD_HDR_LEN;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_TLLA, lladdr[0]);
    TEST_ASSERT_EQUAL_UINT8(1u, lladdr[1]);
    TEST_ASSERT_EQUAL_MEMORY(BETTER_MAC, lladdr + 2u, IDEMIP_MAC_LEN);
    const embed_u8 *const header = lladdr + 8u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_RD_HDR, header[0]);
    TEST_ASSERT_EQUAL_UINT8(8u, header[1]);
    TEST_ASSERT_EQUAL_HEX16(
        0u, (embed_u16)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = header + 2u, .width = MMGR_ENDIAN_16));
    TEST_ASSERT_EQUAL_HEX32(
        0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = header + 4u, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_MEMORY(pkt, header + 8u, 56u);
    TEST_ASSERT_EQUAL_UINT(40u + 8u + 8u + 56u, io->out_len);
    TEST_ASSERT_EQUAL_PTR(ROUTER_LL, io->src);
    TEST_ASSERT_EQUAL_MEMORY(PEER6, io->dst, 16u);
    TEST_ASSERT_TRUE(idemip_icmp6_nd_opts_ok(lladdr, (embed_word)(io->out_len - 40u)));
    const embed_u16 sum = idemip_icmp6_cksum(out);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = out + IDEMIP_ICMP6_OFF_CKSUM, .val = 0u, .width = MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_HEX16(sum, idemip_icmp6_cksum_compute(out, io->out_len, ROUTER_LL, PEER6));

    // A destination that is a neighbor is its own target. RFC 4861 sec 4.6 pads an option to 8 octets.
    fill_bytes(pkt + IDEMIP_IPV6_HDR_LEN, 0x44, 9u);
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_UDP, 9u);
    (void)load_redirect(HOST6, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect());
    TEST_ASSERT_EQUAL_MEMORY(HOST6, out + IDEMIP_ICMP6_OFF_RD_TARGET, 16u);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_RD_HDR, out[IDEMIP_ICMP6_RD_HDR_LEN]);
    TEST_ASSERT_EQUAL_UINT8(8u, out[IDEMIP_ICMP6_RD_HDR_LEN + 1u]);
    TEST_ASSERT_EQUAL_UINT(40u + 8u + 56u, io->out_len);
    TEST_ASSERT_EQUAL_UINT8(0x44u, out[IDEMIP_ICMP6_RD_HDR_LEN + 8u + 48u]);
    TEST_ASSERT_EACH_EQUAL_UINT8(0u, out + IDEMIP_ICMP6_RD_HDR_LEN + 8u + 49u, 7u);

    // A long packet is cut, so that the Redirect is a packet of 1280 octets at most.
    put_ip6(PEER6, HOST6, IDEMIP_IP6_NH_UDP, 1400u);
    (void)load_redirect(BETTER_LL, BETTER_MAC);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect());
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV6_MIN_MTU - IDEMIP_IPV6_HDR_LEN, io->out_len);
    // With the header, this Payload Length passes 65535.
    idemip_ip6_set_payload_len(pkt, 0xFFFFu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect());
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV6_MIN_MTU - IDEMIP_IPV6_HDR_LEN, io->out_len);
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 4861 sec 8.2: the target of a Redirect is the destination, or the link-local address of a router. A packet to a
// group gets none, and neither does one whose source is no single node.
void test_a_redirect_that_a_router_does_not_send(void)
{
#if IDEMIP_ENABLE_FORWARD
    put_victim6(PEER6, HOST6);
    (void)load_redirect(IFADDR6, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(), "the target is a global address of a router");
    Icmp6InIo *io = load_redirect(BETTER_LL, EMBED_NULL);
    io->redirect_args.src = IFADDR6;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(), "sec 4.5 has a link-local source address");
    io = load_redirect(BETTER_LL, EMBED_NULL);
    io->redirect_args.out_cap = 40u + 8u + 39u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(), "no room for the header of the packet");
    io->redirect_args.out_cap = 40u;
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(), "no room for an option");
    TEST_ASSERT_EACH_EQUAL_UINT8(0xEEu, out, EMBED_SIZEOF(out));
    io->redirect_args.out_cap = 40u + 8u + 47u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect());
    TEST_ASSERT_EQUAL_UINT(40u + 8u + 40u, io->out_len);

    put_victim6(PEER6, MCAST6);
    (void)load_redirect(BETTER_LL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect());
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_DST_MCAST, io->suppress);
    put_victim6(UNSPEC6, HOST6);
    (void)load_redirect(BETTER_LL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect());
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_SRC, io->suppress);
    put_victim6(MCAST6, HOST6);
    (void)load_redirect(BETTER_LL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect());
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_SRC, io->suppress);

    put_victim6(PEER6, HOST6);
    static const Icmp6InRedirectArgs none;
    for (unsigned i = 0u; i < 6u; i++)
    {
        io = load_redirect(BETTER_LL, EMBED_NULL);
        io->redirect_args.packet = (i == 0u) ? EMBED_NULL : pkt;
        io->redirect_args.out = (i == 1u) ? EMBED_NULL : out;
        io->redirect_args.src = (i == 2u) ? EMBED_NULL : ROUTER_LL;
        io->redirect_args.target = (i == 3u) ? EMBED_NULL : BETTER_LL;
        io->redirect_args.len = (i == 4u) ? 39u : pkt_len;
        pkt[0] = (i == 5u) ? 0x40u : 0x60u;
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, redirect());
    }
    io->redirect_args = none;
    pkt[0] = 0x60u;
    Icmp6In.redirect(EMBED_NULL);
    fill_bytes(work_a, 0u, IDEMIP_ICMP6_IN_BORROW);
    (void)load_redirect(BETTER_LL, EMBED_NULL);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, redirect(), "no clear has run");
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}

// RFC 4861 sec 8.2: "A router MUST limit the rate at which Redirect messages are sent".
void test_the_redirects_of_a_router_have_a_rate(void)
{
#if IDEMIP_ENABLE_FORWARD
    put_victim6(PEER6, HOST6);
    Icmp6InIo *const io = load_redirect(BETTER_LL, EMBED_NULL);
    for (unsigned i = 0u; i < IDEMIP_ICMP6_ERR_BUCKET; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect());
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, redirect());
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_IN_SUPPRESS_RATE, io->suppress);
    TEST_ASSERT_EQUAL_UINT(0u, io->out_len);
    io->redirect_args.now_ms = IDEMIP_ICMP6_ERR_TOKEN_MS;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, redirect());
#else
    TEST_IGNORE_MESSAGE("the build forwards nothing");
#endif
}
