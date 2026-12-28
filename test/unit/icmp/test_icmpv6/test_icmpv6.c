// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// RFC 4443, ICMPv6. Every vector is the RFC's own: the sec 2.1 general format figure, the code
// lists of sec 3.1 / 3.3 / 3.4, the worked Type 4 / Code 1 / Pointer 40 example of sec 3.4, the
// sec 4.1 and 4.2 echo figures, and the minimum-MTU bound of sec 2.4 (c). The MLD types come from
// RFC 2710 sec 3.1.
//
// RFC 4443 publishes no checksum example, so the sec 2.3 cases assert the two properties the text
// states instead: a message carrying its own checksum sums to zero (RFC 1071 sec 1), and the sum
// covers the IPv6 addresses through the sec 8.1 pseudo-header, which RFC 792 did not.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/icmp/icmpv6.h"

#include "src/common_defines.h"
#include "src/icmp/icmpv6_defines.h"
#include "src/ip/ipv6_defines.h"
#include "support/fill_bytes.h"
#include <unity.h>

// Big enough for a full error message: eight octets plus the largest quote sec 2.4 (c) allows.
static embed_u8 msg[IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_ICMP6_ERR_QUOTE_MAX + 64];
static embed_u8 invoking[2048];

// Arbitrary addresses. Nothing here asserts a published checksum value, only that the sum covers
// what sec 2.3 says it covers.
static const embed_u8 src6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
static const embed_u8 dst6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02};

void setUp(void)
{
    fill_bytes(msg, 0xEE, EMBED_SIZEOF(msg));
    for (embed_word i = 0; i < EMBED_SIZEOF(invoking); i++)
    {
        invoking[i] = (embed_u8)(i & 0xFFu);
    }
}
void tearDown(void)
{
    // Nothing to release: this suite holds no allocation, only file-scope storage.
}

// The 16-bit one's complement sum of the pseudo-header and the whole message, folded. RFC 1071
// sec 1: a span carrying its own checksum sums to all ones, whose complement is zero.
static embed_u16 verify(const embed_u8 *m, embed_word len)
{
    embed_u32 sum = idemip_ip6_pseudo_accum(0u, src6, dst6, (embed_u32)len, IDEMIP_IP6_NH_ICMPV6);
    return idemip_cksum_final(idemip_cksum_accum(sum, m, len));
}

// --- sec 2.1, message general format -----------------------------------------

// The figure is Type, Code, Checksum, then Message Body. These bytes are read out at those offsets.
void test_rfc4443_sec21_head_fields_read_out_of_the_message(void)
{
    const embed_u8 m[8] = {0x04, 0x01, 0x12, 0x34, 0x00, 0x00, 0x00, 0x28};
    TEST_ASSERT_EQUAL_UINT8(0x04u, idemip_icmp6_type(m));
    TEST_ASSERT_EQUAL_UINT8(0x01u, idemip_icmp6_code(m));
    TEST_ASSERT_EQUAL_HEX16(0x1234u, idemip_icmp6_cksum(m));
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_OFF_TYPE);
    TEST_ASSERT_EQUAL_UINT(1u, IDEMIP_ICMP6_OFF_CODE);
    TEST_ASSERT_EQUAL_UINT(2u, IDEMIP_ICMP6_OFF_CKSUM);
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_ICMP6_OFF_BODY);
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_ICMP6_HDR_LEN);
}

// sec 2.1: "error messages have message types from 0 to 127; informational messages have message
// types from 128 to 255."
void test_rfc4443_sec21_type_class_split(void)
{
    embed_u8 m[4] = {0, 0, 0, 0};
    for (unsigned t = 0; t <= 255u; t++)
    {
        m[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)t;
        if (t < 128u)
        {
            TEST_ASSERT_FALSE_MESSAGE(idemip_icmp6_is_informational(m), "a type below 128 is an error message");
        }
        else
        {
            TEST_ASSERT_TRUE_MESSAGE(idemip_icmp6_is_informational(m), "a type of 128 and above is informational");
        }
    }
    TEST_ASSERT_EQUAL_HEX8(0x80u, IDEMIP_ICMP6_INFORMATIONAL);
}

// The type numbers sec 2.1 lists for the messages sections 3 and 4 describe.
void test_rfc4443_sec21_assigned_types(void)
{
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ICMP6_DEST_UNREACHABLE);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_ICMP6_PACKET_TOO_BIG);
    TEST_ASSERT_EQUAL_UINT8(3u, IDEMIP_ICMP6_TIME_EXCEEDED);
    TEST_ASSERT_EQUAL_UINT8(4u, IDEMIP_ICMP6_PARAMETER_PROBLEM);
    TEST_ASSERT_EQUAL_UINT8(128u, IDEMIP_ICMP6_ECHO_REQUEST);
    TEST_ASSERT_EQUAL_UINT8(129u, IDEMIP_ICMP6_ECHO_REPLY);
}

// The 32-bit field sec 3 puts at offset 4 is one field under three names, so all three offsets are
// the head of the Message Body.
void test_rfc4443_sec3_body_word_is_one_field(void)
{
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_OFF_BODY, IDEMIP_ICMP6_OFF_MTU);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_OFF_BODY, IDEMIP_ICMP6_OFF_POINTER);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_OFF_BODY, IDEMIP_ICMP6_OFF_UNUSED);
    TEST_ASSERT_EQUAL_UINT(8u, IDEMIP_ICMP6_ERR_HDR_LEN);
}

// --- RFC 2710 sec 3.1, the MLD types ----------------------------------------

// RFC 2710: "Multicast Listener Query (Type = decimal 130) ... Multicast Listener Report (Type = decimal 131)
// ... Multicast Listener Done (Type = decimal 132)". All three are informational by RFC 4443
// sec 2.1, so a node that does not implement MLD silently discards them under sec 2.4 (b).
void test_rfc2710_sec31_mld_types(void)
{
    embed_u8 m[4] = {0, 0, 0, 0};
    TEST_ASSERT_EQUAL_UINT8(130u, IDEMIP_ICMP6_MLD_QUERY);
    TEST_ASSERT_EQUAL_UINT8(131u, IDEMIP_ICMP6_MLD_REPORT);
    TEST_ASSERT_EQUAL_UINT8(132u, IDEMIP_ICMP6_MLD_DONE);

    m[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_MLD_QUERY;
    TEST_ASSERT_TRUE(idemip_icmp6_is_informational(m));
    m[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_MLD_REPORT;
    TEST_ASSERT_TRUE(idemip_icmp6_is_informational(m));
    m[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_MLD_DONE;
    TEST_ASSERT_TRUE(idemip_icmp6_is_informational(m));
}

// --- sec 3, the codes --------------------------------------------------------

// sec 3.1: "0 - No route to destination / 1 - Communication with destination administratively
// prohibited / 2 - Beyond scope of source address / 3 - Address unreachable / 4 - Port unreachable /
// 5 - Source address failed ingress/egress policy / 6 - Reject route to destination".
void test_rfc4443_sec31_destination_unreachable_codes(void)
{
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP6_DU_NO_ROUTE);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ICMP6_DU_PROHIBITED);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_ICMP6_DU_BEYOND_SCOPE);
    TEST_ASSERT_EQUAL_UINT8(3u, IDEMIP_ICMP6_DU_ADDR_UNREACH);
    TEST_ASSERT_EQUAL_UINT8(4u, IDEMIP_ICMP6_DU_PORT_UNREACH);
    TEST_ASSERT_EQUAL_UINT8(5u, IDEMIP_ICMP6_DU_SRC_POLICY);
    TEST_ASSERT_EQUAL_UINT8(6u, IDEMIP_ICMP6_DU_REJECT_ROUTE);
}

// sec 3.3: "0 - Hop limit exceeded in transit / 1 - Fragment reassembly time exceeded".
void test_rfc4443_sec33_time_exceeded_codes(void)
{
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP6_TE_HOP_LIMIT);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ICMP6_TE_REASSEMBLY);
}

// sec 3.4: "0 - Erroneous header field encountered / 1 - Unrecognized Next Header type encountered /
// 2 - Unrecognized IPv6 option encountered".
void test_rfc4443_sec34_parameter_problem_codes(void)
{
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP6_PP_ERRONEOUS_HDR);
    TEST_ASSERT_EQUAL_UINT8(1u, IDEMIP_ICMP6_PP_UNREC_NEXT_HDR);
    TEST_ASSERT_EQUAL_UINT8(2u, IDEMIP_ICMP6_PP_UNREC_OPTION);
}

// sec 3.2: Code is "Set to 0 (zero) by the originator and ignored by the receiver". sec 4.1 and
// sec 4.2: "Code 0".
void test_rfc4443_sec32_and_sec4_codes_are_zero(void)
{
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP6_CODE_PTB);
    TEST_ASSERT_EQUAL_UINT8(0u, IDEMIP_ICMP6_CODE_ECHO);
}

// --- sec 3, building the four error types -------------------------------------

// sec 3.1: Type 1, the code, and an Unused field that "must be initialized to zero by the
// originator", then the quote.
void test_rfc4443_sec31_dest_unreach_build(void)
{
    // Explicit cast narrows the read to its width.
    embed_word len = idemip_icmp6_dest_unreach_build(msg, IDEMIP_ICMP6_DU_PORT_UNREACH, invoking, 64u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + 64u, len);
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_icmp6_type(msg));
    TEST_ASSERT_EQUAL_UINT8(4u, idemip_icmp6_code(msg));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum(msg));
    TEST_ASSERT_EQUAL_HEX32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = msg + IDEMIP_ICMP6_OFF_UNUSED, .width = MMGR_ENDIAN_32));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(invoking, msg + IDEMIP_ICMP6_ERR_HDR_LEN, 64u);
    TEST_ASSERT_FALSE(idemip_icmp6_is_informational(msg));
}

// RFC 4443 sec 3.2: Type 2, Code 0, and "The Maximum Transmission Unit of the next-hop link". The minimum
// IPv6 MTU of RFC 8200 sec 5 is the smallest a next hop can report.
void test_rfc4443_sec32_packet_too_big_build(void)
{
    embed_word len = idemip_icmp6_packet_too_big_build(msg, IDEMIP_IPV6_MIN_MTU, invoking, 32u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + 32u, len);
    TEST_ASSERT_EQUAL_UINT8(2u, idemip_icmp6_type(msg));
    TEST_ASSERT_EQUAL_UINT8(0u, idemip_icmp6_code(msg));
    TEST_ASSERT_EQUAL_UINT32(1280u, idemip_icmp6_mtu(msg));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(invoking, msg + IDEMIP_ICMP6_ERR_HDR_LEN, 32u);
}

// sec 3.3: Type 3, Code 1 for "Fragment reassembly time exceeded", Unused zero.
void test_rfc4443_sec33_time_exceeded_build(void)
{
    // Explicit cast narrows the read to its width.
    embed_word len = idemip_icmp6_time_exceeded_build(msg, IDEMIP_ICMP6_TE_REASSEMBLY, invoking, 16u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + 16u, len);
    TEST_ASSERT_EQUAL_UINT8(3u, idemip_icmp6_type(msg));
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_icmp6_code(msg));
    TEST_ASSERT_EQUAL_HEX32(0u, (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg,
                                                      .src = msg + IDEMIP_ICMP6_OFF_UNUSED, .width = MMGR_ENDIAN_32));
}

// sec 3.4's own example: "an ICMPv6 message with a Type field of 4, Code field of 1, and Pointer
// field of 40 would indicate that the IPv6 extension header following the IPv6 header of the
// original packet holds an unrecognized Next Header field value." 40 is IDEMIP_IPV6_HDR_LEN.
void test_rfc4443_sec34_pointer_example(void)
{
    embed_word len =
        idemip_icmp6_param_problem_build(msg, IDEMIP_ICMP6_PP_UNREC_NEXT_HDR, IDEMIP_IPV6_HDR_LEN, invoking, 128u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + 128u, len);
    TEST_ASSERT_EQUAL_UINT8(4u, idemip_icmp6_type(msg));
    TEST_ASSERT_EQUAL_UINT8(1u, idemip_icmp6_code(msg));
    TEST_ASSERT_EQUAL_UINT32(40u, idemip_icmp6_pointer(msg));
    // The pointer names an octet of the invoking packet the message carries, so the octet is there.
    TEST_ASSERT_EQUAL_UINT8(invoking[40], msg[IDEMIP_ICMP6_ERR_HDR_LEN + 40u]);
}

// The four error types write their 32-bit field at the same offset, so a Pointer read back as an
// MTU is the same number. This is the aliasing the figures show, checked on built bytes.
void test_rfc4443_sec3_the_body_word_is_written_at_offset_four(void)
{
    (void)idemip_icmp6_param_problem_build(msg, IDEMIP_ICMP6_PP_ERRONEOUS_HDR, 0x01020304u, invoking, 8u);
    TEST_ASSERT_EQUAL_UINT32(0x01020304u, idemip_icmp6_pointer(msg));
    TEST_ASSERT_EQUAL_UINT32(0x01020304u, idemip_icmp6_mtu(msg));
    TEST_ASSERT_EQUAL_HEX8(0x01u, msg[4]);
    TEST_ASSERT_EQUAL_HEX8(0x02u, msg[5]);
    TEST_ASSERT_EQUAL_HEX8(0x03u, msg[6]);
    TEST_ASSERT_EQUAL_HEX8(0x04u, msg[7]);
}

// --- sec 2.4 (c), the quote bound --------------------------------------------

// "as much of the IPv6 offending (invoking) packet ... as possible without making the error message
// packet exceed the minimum IPv6 MTU". The packet is the IPv6 header, the eight octets, and the
// quote, so the quote is 1280 - 40 - 8.
void test_rfc4443_sec24c_quote_max_derivation(void)
{
    TEST_ASSERT_EQUAL_UINT(1232u, (embed_word)IDEMIP_ICMP6_ERR_QUOTE_MAX);
    TEST_ASSERT_EQUAL_UINT(1280u,
                           (embed_word)IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_ICMP6_ERR_QUOTE_MAX);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV6_MIN_MTU,
                           (embed_word)IDEMIP_IPV6_HDR_LEN + IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_ICMP6_ERR_QUOTE_MAX);
}

// An invoking packet longer than the bound is truncated, and the message plus its IPv6 header lands
// exactly on the minimum MTU.
void test_rfc4443_sec24c_long_invoking_packet_is_truncated(void)
{
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_QUOTE_MAX, idemip_icmp6_err_quote_len(2000u));
    embed_word len = idemip_icmp6_dest_unreach_build(msg, IDEMIP_ICMP6_DU_NO_ROUTE, invoking, 2000u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + IDEMIP_ICMP6_ERR_QUOTE_MAX, len);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_IPV6_MIN_MTU, len + IDEMIP_IPV6_HDR_LEN);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(invoking, msg + IDEMIP_ICMP6_ERR_HDR_LEN, IDEMIP_ICMP6_ERR_QUOTE_MAX);
    // Nothing past the truncation point was written.
    TEST_ASSERT_EQUAL_HEX8(0xEEu, msg[len]);
}

// A packet at or below the bound is carried whole, and never padded up to it.
void test_rfc4443_sec24c_short_invoking_packet_is_carried_whole(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, idemip_icmp6_err_quote_len(0u));
    TEST_ASSERT_EQUAL_UINT(1u, idemip_icmp6_err_quote_len(1u));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_QUOTE_MAX, idemip_icmp6_err_quote_len(IDEMIP_ICMP6_ERR_QUOTE_MAX));
    embed_word len = idemip_icmp6_time_exceeded_build(msg, IDEMIP_ICMP6_TE_HOP_LIMIT, invoking, 40u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + 40u, len);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, msg[len]);
}

// --- sec 4, echo -------------------------------------------------------------

// The sec 4.1 figure puts Identifier at offset 4 and Sequence Number at offset 6, then Data.
void test_rfc4443_sec41_echo_field_offsets(void)
{
    const embed_u8 m[10] = {0x80, 0x00, 0x00, 0x00, 0xAB, 0xCD, 0x00, 0x07, 0x61, 0x62};
    TEST_ASSERT_EQUAL_UINT8(128u, idemip_icmp6_type(m));
    TEST_ASSERT_EQUAL_HEX16(0xABCDu, idemip_icmp6_id(m));
    TEST_ASSERT_EQUAL_HEX16(0x0007u, idemip_icmp6_seq(m));
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_ICMP6_OFF_ID);
    TEST_ASSERT_EQUAL_UINT(6u, IDEMIP_ICMP6_OFF_SEQ);
    TEST_ASSERT_EQUAL_UINT(8u, IDEMIP_ICMP6_ECHO_HDR_LEN);
}

// RFC 4861 sec 4.3 and sec 4.6.1: the Target Address, then the option with the hardware address of the sender.
void test_rfc4861_sec43_neighbor_solicit_build(void)
{
    static const embed_u8 target[16] = {0x20u, 0x01u, 0x0Du, 0xB8u, [15] = 9u};
    static const embed_u8 mac[6] = {0x02u, 0u, 0u, 0u, 0u, 1u};
    static const embed_u8 option[8] = {1u, 1u, 0x02u, 0u, 0u, 0u, 0u, 1u};
    TEST_ASSERT_EQUAL_UINT(32u, idemip_icmp6_neighbor_solicit_build(msg, target, mac));
    TEST_ASSERT_EQUAL_UINT8(135u, msg[0]);
    TEST_ASSERT_EACH_EQUAL_HEX8(0u, msg + 1, 7u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(target, msg + 8, 16u);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(option, msg + 24, 8u);
    TEST_ASSERT_EQUAL_HEX8(0xEEu, msg[32]);
    TEST_ASSERT_EQUAL_UINT(24u, idemip_icmp6_neighbor_solicit_build(msg, target, EMBED_NULL));
}

// sec 4.2: Type 129, Code 0, the Identifier and Sequence Number "from the invoking Echo Request
// message", and "The data received in the ICMPv6 Echo Request message MUST be returned entirely and
// unmodified".
void test_rfc4443_sec42_echo_reply_build(void)
{
    // A request, built as the sec 4.1 figure lays it out, then answered from its own fields.
    embed_u8 req[IDEMIP_ICMP6_ECHO_HDR_LEN + 24];
    idemip_icmp6_hdr_write(req, (embed_u8)IDEMIP_ICMP6_ECHO_REQUEST, IDEMIP_ICMP6_CODE_ECHO);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = req + IDEMIP_ICMP6_OFF_ID, .val = 0xABCDu,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = req + IDEMIP_ICMP6_OFF_SEQ, .val = 0x0007u,
               .width = MMGR_ENDIAN_16);
    for (embed_word i = 0; i < 24u; i++)
    {
        req[IDEMIP_ICMP6_ECHO_HDR_LEN + i] = (embed_u8)(0x40u + i);
    }

    embed_word len = idemip_icmp6_echo_reply_build(msg, idemip_icmp6_id(req), idemip_icmp6_seq(req),
                                                   req + IDEMIP_ICMP6_ECHO_HDR_LEN, 24u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ECHO_HDR_LEN + 24u, len);
    TEST_ASSERT_EQUAL_UINT8(129u, idemip_icmp6_type(msg));
    TEST_ASSERT_EQUAL_UINT8(0u, idemip_icmp6_code(msg));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum(msg));
    TEST_ASSERT_EQUAL_HEX16(0xABCDu, idemip_icmp6_id(msg));
    TEST_ASSERT_EQUAL_HEX16(0x0007u, idemip_icmp6_seq(msg));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(req + IDEMIP_ICMP6_ECHO_HDR_LEN, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, 24u);
    TEST_ASSERT_TRUE(idemip_icmp6_is_informational(msg));
}

// sec 4.1: "Data  Zero or more octets of arbitrary data", so a request with none is answered with
// none and nothing past the eight octets is written.
void test_rfc4443_sec42_echo_reply_with_no_data(void)
{
    embed_word len = idemip_icmp6_echo_reply_build(msg, 0u, 0u, EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ECHO_HDR_LEN, len);
    TEST_ASSERT_EQUAL_UINT8(129u, idemip_icmp6_type(msg));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_id(msg));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_seq(msg));
    TEST_ASSERT_EQUAL_HEX8(0xEEu, msg[IDEMIP_ICMP6_ECHO_HDR_LEN]);
}

// sec 4.2 returns the data "entirely and unmodified", so an odd-length payload is not padded and
// the last octet survives.
void test_rfc4443_sec42_echo_reply_data_of_odd_length(void)
{
    const embed_u8 data[5] = {0x11, 0x22, 0x33, 0x44, 0x55};
    embed_word len = idemip_icmp6_echo_reply_build(msg, 1u, 2u, data, EMBED_SIZEOF(data));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ECHO_HDR_LEN + 5u, len);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(data, msg + IDEMIP_ICMP6_ECHO_HDR_LEN, EMBED_SIZEOF(data));
    TEST_ASSERT_EQUAL_HEX8(0xEEu, msg[len]);
}

// --- sec 2.3, the checksum ---------------------------------------------------

// "For computing the checksum, the checksum field is first set to zero." Every build helper leaves
// it zero, so the sum a caller computes next covers a zeroed field.
void test_rfc4443_sec23_checksum_field_starts_zero(void)
{
    (void)idemip_icmp6_echo_reply_build(msg, 0x1234u, 0x5678u, invoking, 16u);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum(msg));
    (void)idemip_icmp6_dest_unreach_build(msg, IDEMIP_ICMP6_DU_ADDR_UNREACH, invoking, 16u);
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_icmp6_cksum(msg));
}

// RFC 4443: "the 16-bit one's complement of the one's complement sum of the entire ICMPv6 message, starting
// with the ICMPv6 message type field, and prepended with a 'pseudo-header' of IPv6 header fields".
// Summing a message that carries its own checksum therefore folds to zero (RFC 1071 sec 1).
void test_rfc4443_sec23_checksum_verifies_over_itself(void)
{
    embed_word len = idemip_icmp6_echo_reply_build(msg, 0xABCDu, 0x0007u, invoking, 24u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(msg, len, src6, dst6), .width = MMGR_ENDIAN_16);
    TEST_ASSERT_NOT_EQUAL_UINT16(0u, idemip_icmp6_cksum(msg));
    TEST_ASSERT_EQUAL_HEX16(0u, verify(msg, len));
}

// An error message with an odd-length quote checks out the same way: RFC 1071 sec 1 takes the final
// byte as [Z,0], and the pad is not sent.
void test_rfc4443_sec23_checksum_verifies_over_an_odd_length_message(void)
{
    embed_word len = idemip_icmp6_param_problem_build(msg, IDEMIP_ICMP6_PP_UNREC_OPTION, 41u, invoking, 41u);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_ERR_HDR_LEN + 41u, len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(msg, len, src6, dst6), .width = MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_HEX16(0u, verify(msg, len));
}

// The pseudo-header carries the addresses, so the same message between different addresses has a
// different checksum. This is what RFC 4443 sec 2.3 calls "a change from IPv4": RFC 792 covered the message
// alone.
void test_rfc4443_sec23_checksum_covers_the_addresses(void)
{
    embed_u8 other[16];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = other, .at = dst6, .size = EMBED_SIZEOF(other));
    other[15] = 0x03u;

    embed_word len = idemip_icmp6_echo_reply_build(msg, 1u, 1u, invoking, 8u);
    embed_u16 a = idemip_icmp6_cksum_compute(msg, len, src6, dst6);
    embed_u16 b = idemip_icmp6_cksum_compute(msg, len, src6, other);
    TEST_ASSERT_NOT_EQUAL_UINT16(a, b);

    // And the RFC 792 form, which sums the message alone, matches neither.
    TEST_ASSERT_NOT_EQUAL_UINT16(a, idemip_cksum(msg, len));
    TEST_ASSERT_NOT_EQUAL_UINT16(b, idemip_cksum(msg, len));
}

// "The Next Header value used in the pseudo-header is 58." A sum built with any other value differs,
// which is what makes 58 load-bearing rather than decorative.
void test_rfc4443_sec23_pseudo_header_next_header_is_58(void)
{
    TEST_ASSERT_EQUAL_UINT8(58u, IDEMIP_IP6_NH_ICMPV6);

    embed_word len = idemip_icmp6_echo_reply_build(msg, 1u, 1u, invoking, 8u);
    embed_u16 with58 = idemip_icmp6_cksum_compute(msg, len, src6, dst6);
    embed_u32 wrong = idemip_ip6_pseudo_accum(0u, src6, dst6, (embed_u32)len, IDEMIP_IP6_NH_ICMPV6 + 1u);
    TEST_ASSERT_NOT_EQUAL_UINT16(with58, idemip_cksum_final(idemip_cksum_accum(wrong, msg, len)));
}

// The sum covers "the entire ICMPv6 message", quote included, so a flipped octet in the quote is
// caught.
void test_rfc4443_sec23_checksum_covers_the_quote(void)
{
    embed_word len = idemip_icmp6_dest_unreach_build(msg, IDEMIP_ICMP6_DU_PORT_UNREACH, invoking, 64u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_CKSUM,
               .val = idemip_icmp6_cksum_compute(msg, len, src6, dst6), .width = MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_HEX16(0u, verify(msg, len));
    msg[len - 1u] = (embed_u8)(msg[len - 1u] ^ 0x01u);
    TEST_ASSERT_NOT_EQUAL_UINT16(0u, verify(msg, len));
}

// --- RFC 4861 sec 4, the five message bodies, and RFC 2710 sec 3 ------------
// These formats and their accessors are icmpv6.h's, which nd6.h:14 states, and dispatch classifies a
// message without reading past the type and the length. Reading the body is the CALLER's, exactly as
// an RFC 826 packet's body is, so every accessor below is one no library .c file names and only a
// case can hold to its offset.

// RFC 9777 sec 5.1: the Version 2 Query keeps the RFC 2710 fields and adds "Resv", "S", "QRV" at octet
// 24, "QQIC" at 25, "Number of Sources (N)" at 26, and the Source Addresses from 28. sec 5.1.3: "If
// Maximum Response Code >= 32768, Maximum Response Code represents a floating-point value as follows",
// with "Maximum Response Delay = (mant | 0x1000) << (exp+3)". sec 5.1.9 is the same for QQIC from 128,
// with "QQI = (mant | 0x10) << (exp + 3)".
void test_rfc9777_sec51_query_fields_and_their_codes(void)
{
    TEST_ASSERT_EQUAL_UINT(24u, IDEMIP_ICMP6_OFF_MLD2_FLAGS);
    TEST_ASSERT_EQUAL_UINT(25u, IDEMIP_ICMP6_OFF_MLD2_QQIC);
    TEST_ASSERT_EQUAL_UINT(26u, IDEMIP_ICMP6_OFF_MLD2_NSRC);
    TEST_ASSERT_EQUAL_UINT(28u, IDEMIP_ICMP6_OFF_MLD2_SOURCES);
    TEST_ASSERT_EQUAL_UINT(28u, IDEMIP_ICMP6_MLD2_QUERY_LEN);

    mmgr_buf_zero(msg, IDEMIP_ICMP6_MLD2_QUERY_LEN + 32u);
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_MLD_QUERY;

    // The Maximum Response Code: below 32768 it is the delay, and from it the code is exp and mant.
    static const struct
    {
        embed_u16 code;
        embed_u32 delay_ms;
    } codes[] = {{0u, 0u}, {10000u, 10000u}, {32767u, 32767u}, {0x8000u, 0x1000u << 3}, {0xFFFFu, 0x1FFFu << 10}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(codes) / EMBED_SIZEOF(codes[0]); i++)
    {
        EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_MLD_MAX_RESP, .val = codes[i].code,
                   .width = MMGR_ENDIAN_16);
        TEST_ASSERT_EQUAL_UINT32(codes[i].delay_ms, idemip_icmp6_mld2_max_resp_ms(msg));
    }

    // The QQIC: below 128 it is the interval in seconds, and from it the code is exp and mant.
    static const struct
    {
        embed_u8 code;
        embed_u32 s;
    } qqic[] = {{125u, 125u}, {127u, 127u}, {0x80u, 0x10u << 3}, {0xFFu, 0x1Fu << 10}};
    for (embed_word i = 0u; i < EMBED_SIZEOF(qqic) / EMBED_SIZEOF(qqic[0]); i++)
    {
        msg[IDEMIP_ICMP6_OFF_MLD2_QQIC] = qqic[i].code;
        TEST_ASSERT_EQUAL_UINT32(qqic[i].s, idemip_icmp6_mld2_qqi_s(msg));
    }

    // QRV is the low three bits, apart from the S flag and the Resv bits above it.
    msg[IDEMIP_ICMP6_OFF_MLD2_FLAGS] = 0xFAu;
    TEST_ASSERT_EQUAL_UINT8(2u, idemip_icmp6_mld2_qrv(msg));
    msg[IDEMIP_ICMP6_OFF_MLD2_FLAGS] = 0x0Fu;
    TEST_ASSERT_EQUAL_UINT8(7u, idemip_icmp6_mld2_qrv(msg));

    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_MLD2_NSRC, .val = 2u,
               .width = MMGR_ENDIAN_16);
    TEST_ASSERT_EQUAL_UINT16(2u, idemip_icmp6_mld2_nsrc(msg));
    TEST_ASSERT_EQUAL_PTR(msg + 28u, idemip_icmp6_mld2_sources(msg));
}

// sec 3: "Maximum Response Delay" at octet 4, "Reserved" at 6, "Multicast Address" at 8, and the
// message ends there. sec 3.5: the Reserved field is "ignored by receivers".
void test_rfc2710_sec3_mld_field_offsets(void)
{
    static const embed_u8 group[16] = {0xFF, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x09};
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_ICMP6_OFF_MLD_MAX_RESP);
    TEST_ASSERT_EQUAL_UINT(6u, IDEMIP_ICMP6_OFF_MLD_RESERVED);
    TEST_ASSERT_EQUAL_UINT(8u, IDEMIP_ICMP6_OFF_MLD_GROUP);
    TEST_ASSERT_EQUAL_UINT(24u, IDEMIP_ICMP6_MLD_MSG_LEN);

    mmgr_buf_zero(msg, IDEMIP_ICMP6_MLD_MSG_LEN);
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_MLD_QUERY;
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_MLD_MAX_RESP, .val = 10000u,
               .width = MMGR_ENDIAN_16); // sec 7.3's default, in milliseconds
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_MLD_RESERVED, .val = 0xFFFFu,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg + IDEMIP_ICMP6_OFF_MLD_GROUP, .at = group, .size = 16u);

    TEST_ASSERT_EQUAL_UINT16(10000u, idemip_icmp6_mld_max_resp(msg));
    TEST_ASSERT_EQUAL_UINT8_ARRAY(group, idemip_icmp6_mld_group(msg), 16u);
    TEST_ASSERT_TRUE(idemip_icmp6_is_mld((embed_u8)IDEMIP_ICMP6_MLD_QUERY));
    TEST_ASSERT_FALSE_MESSAGE(idemip_icmp6_is_nd((embed_u8)IDEMIP_ICMP6_MLD_QUERY),
                              "an MLD type is RFC 2710's, not one of RFC 4861 sec 4's five");
}

// sec 4.2's figure: Cur Hop Limit at octet 4, then M and O as the top two bits of octet 5, Router
// Lifetime at 6, Reachable Time at 8, Retrans Timer at 12, and the options after octet 16.
void test_rfc4861_sec42_router_advertisement_field_offsets(void)
{
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_ICMP6_OFF_RA_CUR_HOP);
    TEST_ASSERT_EQUAL_UINT(5u, IDEMIP_ICMP6_OFF_RA_FLAGS);
    TEST_ASSERT_EQUAL_UINT(6u, IDEMIP_ICMP6_OFF_RA_LIFETIME);
    TEST_ASSERT_EQUAL_UINT(8u, IDEMIP_ICMP6_OFF_RA_REACHABLE);
    TEST_ASSERT_EQUAL_UINT(12u, IDEMIP_ICMP6_OFF_RA_RETRANS);
    TEST_ASSERT_EQUAL_UINT(16u, IDEMIP_ICMP6_RA_HDR_LEN);
    // M is the first bit of the octet and O the second, so they are the top two, in that order.
    TEST_ASSERT_EQUAL_HEX8(0x80u, IDEMIP_ICMP6_RA_FLAG_M);
    TEST_ASSERT_EQUAL_HEX8(0x40u, IDEMIP_ICMP6_RA_FLAG_O);

    mmgr_buf_zero(msg, IDEMIP_ICMP6_RA_HDR_LEN);
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT;
    msg[IDEMIP_ICMP6_OFF_RA_CUR_HOP] = 64u;
    msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = (embed_u8)(IDEMIP_ICMP6_RA_FLAG_M | IDEMIP_ICMP6_RA_FLAG_O);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_RA_LIFETIME, .val = 1800u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_RA_REACHABLE, .val = 30000u,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = msg + IDEMIP_ICMP6_OFF_RA_RETRANS, .val = 1000u,
               .width = MMGR_ENDIAN_32);

    TEST_ASSERT_EQUAL_UINT8(64u, idemip_icmp6_ra_cur_hop(msg));
    TEST_ASSERT_EQUAL_HEX8(0xC0u, idemip_icmp6_ra_flags(msg));
    TEST_ASSERT_EQUAL_UINT16(1800u, idemip_icmp6_ra_lifetime(msg));
    TEST_ASSERT_EQUAL_UINT32(30000u, idemip_icmp6_ra_reachable(msg));
    TEST_ASSERT_EQUAL_UINT32(1000u, idemip_icmp6_ra_retrans(msg));

    // Each flag alone, so neither reads the other's bit.
    msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = IDEMIP_ICMP6_RA_FLAG_M;
    TEST_ASSERT_TRUE((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_M) != 0u);
    TEST_ASSERT_FALSE((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_O) != 0u);
    msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = IDEMIP_ICMP6_RA_FLAG_O;
    TEST_ASSERT_FALSE((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_M) != 0u);
    TEST_ASSERT_TRUE((idemip_icmp6_ra_flags(msg) & IDEMIP_ICMP6_RA_FLAG_O) != 0u);
}

// sec 4.4's figure: R, S and O are the top three bits of octet 4, and the Target Address runs from
// octet 8 to the end of the message at 24.
void test_rfc4861_sec44_neighbor_advertisement_field_offsets(void)
{
    static const embed_u8 target[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x77};
    TEST_ASSERT_EQUAL_UINT(4u, IDEMIP_ICMP6_OFF_NA_FLAGS);
    TEST_ASSERT_EQUAL_UINT(8u, IDEMIP_ICMP6_OFF_NA_TARGET);
    TEST_ASSERT_EQUAL_UINT(24u, IDEMIP_ICMP6_NA_HDR_LEN);
    TEST_ASSERT_EQUAL_HEX8(0x80u, IDEMIP_ICMP6_NA_FLAG_R);
    TEST_ASSERT_EQUAL_HEX8(0x40u, IDEMIP_ICMP6_NA_FLAG_S);
    TEST_ASSERT_EQUAL_HEX8(0x20u, IDEMIP_ICMP6_NA_FLAG_O);

    mmgr_buf_zero(msg, IDEMIP_ICMP6_NA_HDR_LEN);
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT;
    msg[IDEMIP_ICMP6_OFF_NA_FLAGS] = (embed_u8)(IDEMIP_ICMP6_NA_FLAG_S | IDEMIP_ICMP6_NA_FLAG_O);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg + IDEMIP_ICMP6_OFF_NA_TARGET, .at = target, .size = 16u);

    TEST_ASSERT_EQUAL_HEX8(0x60u, idemip_icmp6_na_flags(msg));
    TEST_ASSERT_FALSE_MESSAGE((idemip_icmp6_na_flags(msg) & IDEMIP_ICMP6_NA_FLAG_R) != 0u,
                              "sec 4.4's Router flag was not set and must not read as set");
    // sec 4.3 puts the Target Address of a Solicitation at octet 8 too, which nd_target reads for
    // both, so the same accessor answers a message of either type.
    TEST_ASSERT_EQUAL_UINT8_ARRAY(target, idemip_icmp6_nd_target(msg), 16u);
}

// sec 4.5's figure: Target at octet 8 and Destination at 24, the message ending at 40. The two are
// distinct addresses, so an accessor reading one must not answer with the other.
void test_rfc4861_sec45_redirect_field_offsets(void)
{
    static const embed_u8 target[16] = {0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01};
    static const embed_u8 dest[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x99};
    TEST_ASSERT_EQUAL_UINT(8u, IDEMIP_ICMP6_OFF_RD_TARGET);
    TEST_ASSERT_EQUAL_UINT(24u, IDEMIP_ICMP6_OFF_RD_DEST);
    TEST_ASSERT_EQUAL_UINT(40u, IDEMIP_ICMP6_RD_HDR_LEN);

    mmgr_buf_zero(msg, IDEMIP_ICMP6_RD_HDR_LEN);
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_REDIRECT;
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg + IDEMIP_ICMP6_OFF_RD_TARGET, .at = target, .size = 16u);
    EMBED_CALL(proxim.read, ProximusCfg, .dst = msg + IDEMIP_ICMP6_OFF_RD_DEST, .at = dest, .size = 16u);

    TEST_ASSERT_EQUAL_UINT8_ARRAY(target, idemip_icmp6_nd_target(msg), 16u);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(dest, idemip_icmp6_rd_dest(msg), 16u);
}

// sec 4.1 through sec 4.5 fix one length per type, which is what dispatch checks a message against
// before naming its module.
void test_rfc4861_sec4_each_type_has_its_own_length(void)
{
    TEST_ASSERT_EQUAL_UINT(8u, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT));
    TEST_ASSERT_EQUAL_UINT(16u, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT));
    TEST_ASSERT_EQUAL_UINT(24u, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
    TEST_ASSERT_EQUAL_UINT(24u, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT));
    TEST_ASSERT_EQUAL_UINT(40u, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_REDIRECT));

    for (embed_u8 t = 133u; t <= 137u; t++)
    {
        TEST_ASSERT_TRUE(idemip_icmp6_is_nd(t));
        TEST_ASSERT_FALSE(idemip_icmp6_is_mld(t));
    }
    TEST_ASSERT_FALSE(idemip_icmp6_is_nd(132u));
    TEST_ASSERT_FALSE(idemip_icmp6_is_nd(138u));
}

// sec 4.6: "The length of the option (including the type and length fields) in units of 8 octets."
void test_rfc4861_sec46_option_length_counts_eight_octet_units(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, IDEMIP_ICMP6_ND_OPT_OFF_TYPE);
    TEST_ASSERT_EQUAL_UINT(1u, IDEMIP_ICMP6_ND_OPT_OFF_LEN);
    TEST_ASSERT_EQUAL_UINT(2u, IDEMIP_ICMP6_ND_OPT_HDR_LEN);

    embed_u8 opt[16];
    mmgr_buf_zero(opt, EMBED_SIZEOF(opt));
    opt[IDEMIP_ICMP6_ND_OPT_OFF_TYPE] = IDEMIP_ICMP6_ND_OPT_SLLA;
    opt[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 1u;
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ICMP6_ND_OPT_SLLA, idemip_icmp6_nd_opt_type(opt));
    TEST_ASSERT_EQUAL_UINT_MESSAGE(8u, idemip_icmp6_nd_opt_len(opt), "a Length of 1 is eight octets");
    opt[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = 2u;
    TEST_ASSERT_EQUAL_UINT(16u, idemip_icmp6_nd_opt_len(opt));

    // sec 4.6.2's Prefix Information carries a Length of 4, which is the 32 octets its fields need.
    opt[IDEMIP_ICMP6_ND_OPT_OFF_LEN] = IDEMIP_ICMP6_ND_OPT_PREFIX_LEN;
    TEST_ASSERT_EQUAL_UINT(32u, idemip_icmp6_nd_opt_len(opt));
    TEST_ASSERT_EQUAL_UINT(32u, IDEMIP_ICMP6_ND_OPT_OFF_PREFIX + 16u);
}

// sec 4.6: "Nodes MUST silently discard an ND packet that contains an option with length zero." A
// zero also never advances a walk, so the same rule is what keeps the walk finite.
void test_rfc4861_sec46_the_option_walk_refuses_zero_and_overrun(void)
{
    embed_u8 opts[24];
    mmgr_buf_zero(opts, EMBED_SIZEOF(opts));

    // Two well-formed options, eight octets each.
    opts[0] = IDEMIP_ICMP6_ND_OPT_SLLA;
    opts[1] = 1u;
    opts[8] = IDEMIP_ICMP6_ND_OPT_TLLA;
    opts[9] = 1u;
    TEST_ASSERT_TRUE(idemip_icmp6_nd_opts_ok(opts, 16u));
    TEST_ASSERT_TRUE_MESSAGE(idemip_icmp6_nd_opts_ok(opts, 0u), "no options at all is a walk that ends");

    // A Length of zero, which sec 4.6 discards.
    opts[9] = 0u;
    TEST_ASSERT_FALSE(idemip_icmp6_nd_opts_ok(opts, 16u));

    // A Length reaching past the octets that arrived.
    opts[9] = 2u;
    TEST_ASSERT_FALSE(idemip_icmp6_nd_opts_ok(opts, 16u));

    // An option header split by the end of the message, so not even the Length is there to read.
    opts[9] = 1u;
    TEST_ASSERT_FALSE_MESSAGE(idemip_icmp6_nd_opts_ok(opts, 17u), "a trailing octet is not an option");
}

// RFC 4861 sec 4 defines five message types, and each one's fixed fields are a length of their own.
// A type outside those five is not one of them, so it has no such length.
void test_a_type_outside_the_five_has_no_neighbor_discovery_header(void)
{
    TEST_ASSERT_EQUAL_UINT_MESSAGE(0u, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_ECHO_REQUEST),
                                   "a type sec 4 does not define was given one of its headers");
    TEST_ASSERT_EQUAL_UINT(0u, idemip_icmp6_nd_hdr_len(0u));

    // The five it does define each carry their own.
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_RS_HDR_LEN, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_RA_HDR_LEN, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_NS_HDR_LEN, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_NEIGHBOR_SOLICIT));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_NA_HDR_LEN, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_NEIGHBOR_ADVERT));
    TEST_ASSERT_EQUAL_UINT(IDEMIP_ICMP6_RD_HDR_LEN, idemip_icmp6_nd_hdr_len((embed_u8)IDEMIP_ICMP6_REDIRECT));
}

// RFC 4443 sec 3.1: an error message carries "as much of invoking packet as possible without the
// ICMPv6 packet exceeding the minimum IPv6 MTU", and a packet of no octets leaves nothing to carry.
void test_an_error_about_a_packet_of_no_octets_carries_no_quote(void)
{
    embed_u8 out[IDEMIP_ICMP6_ERR_HDR_LEN + 8u];
    static const embed_u8 no_octets[8] = {0};
    fill_bytes(out, 0xEE, EMBED_SIZEOF(out));

    const embed_word len = idemip_icmp6_err_build(out, (embed_u8)IDEMIP_ICMP6_DEST_UNREACHABLE,
                                                  IDEMIP_ICMP6_DU_PORT_UNREACH, 0u, no_octets, 0u);
    TEST_ASSERT_EQUAL_UINT_MESSAGE((embed_word)IDEMIP_ICMP6_ERR_HDR_LEN, len,
                                   "an error about no octets carried a quote of some");
}

// --- RFC 5175, the Router Advertisement flags ---------------------------------

// A Router Advertisement with no flag set and no option in msg.
static void ra_begin(void)
{
    mmgr_buf_zero(msg, IDEMIP_ICMP6_RA_HDR_LEN + 24u);
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT;
}

// RFC 5175 sec 4: "Flag bits 0 to 7 are found in the Router Advertisement message header", M at 0, O at 1, H at 2 and P
// at 5, with bit 0 on the left. A build with no RFC 5175 reads these too.
void test_rfc5175_the_first_eight_flags_come_from_the_header(void)
{
    ra_begin();
    msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = 0xA4u;
    static const embed_u8 set[3] = {IDEMIP_ICMP6_RA_BIT_M, IDEMIP_ICMP6_RA_BIT_H, IDEMIP_ICMP6_RA_BIT_P};
    for (embed_word i = 0u; i < EMBED_SIZEOF(set); i++)
    {
        TEST_ASSERT_TRUE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN, set[i]));
    }
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN, IDEMIP_ICMP6_RA_BIT_O));
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN, 7u));
    TEST_ASSERT_FALSE_MESSAGE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN, IDEMIP_ICMP6_RA_BIT_EXT),
                              "a message with no option had an extended flag");
}

// The flags read clear in a message cut short, in another type, in one whose options do not close, and past bit 55. RFC
// 5175 sec 4: a receiver "MUST ignore the option if the Length is less than 1."
//
// RFC 5175 sec 4: "MUST ignore the option if it occurs in a message other than a Router Advertisement."
// RFC 5175 sec 4: "MUST ignore the option if the Length is less than 1."
void test_rfc5175_a_flag_of_no_router_advertisement_reads_clear(void)
{
    ra_begin();
    msg[IDEMIP_ICMP6_OFF_RA_FLAGS] = 0xFFu;
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN - 1u, IDEMIP_ICMP6_RA_BIT_M));
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ROUTER_SOLICIT;
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN, IDEMIP_ICMP6_RA_BIT_M));
    msg[IDEMIP_ICMP6_OFF_TYPE] = (embed_u8)IDEMIP_ICMP6_ROUTER_ADVERT;
    embed_u8 *const option = msg + IDEMIP_ICMP6_RA_HDR_LEN;
    fill_bytes(option, 0xFFu, 16u);
    option[0] = (embed_u8)IDEMIP_ICMP6_ND_OPT_RA_FLAGS;
    option[1] = 0u;
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN + 8u, IDEMIP_ICMP6_RA_BIT_EXT));
    option[1] = 2u;
    TEST_ASSERT_FALSE_MESSAGE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN + 16u, IDEMIP_ICMP6_RA_BIT_MAX + 1u),
                              "a bit past 55 was read from data that this RFC does not define");
}

// RFC 5175 sec 4: "The bit fields within the option are numbered from left to right, from 8 to 55 (starting as bit
// offset 16 in the option)". The table carries the same entry. With the feature off, the option is ignored.
//
// RFC 5175 sec 4: "MUST ignore any unknown flag bits."
void test_rfc5175_the_option_carries_flags_8_to_55(void)
{
    const embed_bool on = IDEMIP_ENABLE_ND6_RA_FLAGS ? EMBED_TRUE : EMBED_FALSE;
    ra_begin();
    embed_u8 *const option = msg + IDEMIP_ICMP6_RA_HDR_LEN;
    option[0] = (embed_u8)IDEMIP_ICMP6_ND_OPT_MTU;
    option[1] = 1u;
    option[8] = (embed_u8)IDEMIP_ICMP6_ND_OPT_RA_FLAGS;
    option[9] = 1u;
    option[10] = 0x80u;
    option[13] = 0x10u;
    option[15] = 0x01u;
    const embed_word len = IDEMIP_ICMP6_RA_HDR_LEN + 16u;
    for (embed_u8 bit = 0u; bit <= IDEMIP_ICMP6_RA_BIT_MAX; bit++)
    {
        const embed_bool want = (on && (bit == 8u || bit == 35u || bit == 55u)) ? EMBED_TRUE : EMBED_FALSE;
        TEST_ASSERT_EQUAL_INT(want, icmp6_nd.ra_flag(msg, len, bit));
    }
}

// An option of two units has the 48 flags in its first one. The octets behind them are no flags of the next option.
//
// RFC 5175 sec 4: "The length MUST be checked when processing the option in order to allow for future expansion of this
// option." RFC 5175 sec 4: "MUST ignore any unrecognized data, and MUST be able to recognize the specific length in
// order to skip over unrecognized bits."
void test_rfc5175_a_longer_flags_option_has_the_same_flags(void)
{
    ra_begin();
    embed_u8 *const option = msg + IDEMIP_ICMP6_RA_HDR_LEN;
    fill_bytes(option, 0xFFu, 16u);
    option[0] = (embed_u8)IDEMIP_ICMP6_ND_OPT_RA_FLAGS;
    option[1] = 2u;
    option[2] = 0x40u;
    option[7] = 0xFEu;
    option[16] = (embed_u8)IDEMIP_ICMP6_ND_OPT_MTU;
    option[17] = 1u;
    const embed_word len = IDEMIP_ICMP6_RA_HDR_LEN + 24u;
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, len, IDEMIP_ICMP6_RA_BIT_EXT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_ND6_RA_FLAGS, idemip_icmp6_ra_flag(msg, len, IDEMIP_ICMP6_RA_BIT_EXT + 1u));
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, len, IDEMIP_ICMP6_RA_BIT_MAX));
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, len, IDEMIP_ICMP6_RA_BIT_MAX + 1u));
}

// RFC 5175 sec 4: a receiver "MUST ignore all instances of the option except the first one encountered in the Router
// Advertisement message." The first option has the bit after that, and a build with the feature on reads it.
void test_rfc5175_a_second_flags_option_is_ignored(void)
{
    ra_begin();
    embed_u8 *const option = msg + IDEMIP_ICMP6_RA_HDR_LEN;
    option[0] = (embed_u8)IDEMIP_ICMP6_ND_OPT_RA_FLAGS;
    option[1] = 1u;
    option[8] = (embed_u8)IDEMIP_ICMP6_ND_OPT_RA_FLAGS;
    option[9] = 1u;
    option[10] = 0xFFu;
    TEST_ASSERT_FALSE(idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN + 16u, IDEMIP_ICMP6_RA_BIT_EXT));
    option[2] = 0xFFu;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_ND6_RA_FLAGS,
                          idemip_icmp6_ra_flag(msg, IDEMIP_ICMP6_RA_HDR_LEN + 16u, IDEMIP_ICMP6_RA_BIT_EXT));
}
