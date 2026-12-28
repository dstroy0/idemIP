// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the security options of RFC 1108: the label of a header, the parameters of a port, and the option that
// goes in a header.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/ip/ip4_security.h"
#include "src/ip/ipv4.h"
#include "src/ip/ipv4_defines.h"
#include <unity.h>

#define TOP IDEMIP_IP4_SECURITY_TOP_SECRET
#define SECRET IDEMIP_IP4_SECURITY_SECRET
#define CONFIDENTIAL IDEMIP_IP4_SECURITY_CONFIDENTIAL
#define OPEN IDEMIP_IP4_SECURITY_UNCLASSIFIED
#define GENSER IDEMIP_IP4_SECURITY_GENSER
#define SIOP IDEMIP_IP4_SECURITY_SIOP_ESI
#define SCI IDEMIP_IP4_SECURITY_SCI
#define NSA IDEMIP_IP4_SECURITY_NSA
#define DOE IDEMIP_IP4_SECURITY_DOE

// RFC 1108 sec 2.5 (c) has this notation: COMB(GENSER,NSA,SCI)+COMB(SIOP-ESI,NSA,SCI)
static const Ip4SecurityTerm g_every[] = {{.all = 0u, .any = IDEMIP_IP4_SECURITY_AUTHORITIES}};
static const Ip4SecurityTerm g_comb[] = {{.all = 0u, .any = GENSER | NSA | SCI}, {.all = 0u, .any = SIOP | NSA | SCI}};
static const Ip4SecurityTerm g_pair[] = {{.all = NSA | SCI, .any = 0u}};

static Ip4SecuritySystem g_system;
static Ip4SecurityPort g_port;
static embed_u8 g_hdr[IDEMIP_IP4_HDR_MAX + 8u];
static Ip4SecurityLabel g_label;
static embed_u8 g_problem;

static Ip4SecuritySet set_of(const Ip4SecurityTerm *term, embed_u16 count)
{
    const Ip4SecuritySet set = {.term = term, .count = count};
    return set;
}

void setUp(void)
{
    g_system =
        (Ip4SecuritySystem){.in = set_of(g_every, 1u), .out = set_of(g_every, 1u), .level_max = TOP, .level_min = OPEN};
    g_port = (Ip4SecurityPort){.system = &g_system,
                               .in = set_of(g_comb, 2u),
                               .out = set_of(g_comb, 2u),
                               .implicit = {.authority = 0u, .level = CONFIDENTIAL},
                               .authority_error = GENSER,
                               .level_max = SECRET,
                               .level_min = CONFIDENTIAL,
                               .required_receive = EMBED_FALSE,
                               .required_transmit = EMBED_FALSE};
    g_label = (Ip4SecurityLabel){.authority = 0xFFFFu, .level = 0xFFu};
    g_problem = 0xFFu;
}

void tearDown(void)
{
    // No case leaves a state behind it.
}

// A header with these options, filled to a boundary of 32 bits with End of Option List.
static void header(const embed_u8 *options, embed_word len)
{
    const embed_word words = (embed_word)((len + 3u) / 4u);
    const IdemIpIp4Fields fields = {.total_len = (embed_u16)(20u + words * 4u + 8u),
                                    .ttl = 64u,
                                    .proto = 17u,
                                    .src = 0xC0000201u,
                                    .dst = 0xC6336409u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_hdr); i++)
    {
        g_hdr[i] = 0u;
    }
    idemip_ip4_build(g_hdr, &fields);
    for (embed_word i = 0u; i < len; i++)
    {
        g_hdr[20u + i] = options[i];
    }
    idemip_ip4_set_ver_ihl(g_hdr, (embed_u8)(5u + words));
    idemip_ip4_recksum(g_hdr);
}

static IdemIpIp4SecurityKind read_it(void)
{
    const Ip4SecurityReadArgs args = {.hdr = g_hdr, .port = &g_port, .label = &g_label, .problem = &g_problem};
    return ip4_security.read(&args);
}

#define READ(...) (header((const embed_u8[]){__VA_ARGS__}, EMBED_SIZEOF(((const embed_u8[]){__VA_ARGS__}))), read_it())

// RFC 1108 sec 2.3 Table 1 and sec 2.4 Table 2, with "The minimum length of the option is 3 octets".
void test_a_label_in_range_is_read(void)
{
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(130u, 4u, 0x5Au, 0x90u));
    TEST_ASSERT_EQUAL_HEX8(SECRET, g_label.level);
    TEST_ASSERT_EQUAL_HEX16(GENSER | NSA, g_label.authority);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(130u, 3u, 0x96u));
    TEST_ASSERT_EQUAL_HEX8(CONFIDENTIAL, g_label.level);
    TEST_ASSERT_EQUAL_HEX16(0u, g_label.authority);
    // RFC 1108 sec 2.7.2 has no lower bound for a datagram that comes in.
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(130u, 3u, 0xABu));
    TEST_ASSERT_EQUAL_HEX8(OPEN, g_label.level);
    // The option can come behind others.
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(1u, 7u, 3u, 4u, 130u, 4u, 0x5Au, 0x20u));
    TEST_ASSERT_EQUAL_HEX16(SCI, g_label.authority);
}

// RFC 1108 sec 2.4 (a): "minimally compliant implementations must be capable of processing a protection authority field
// consisting of at least 2 octets". An octet with no flag says nothing more.
void test_the_field_of_the_authorities_can_have_more_octets(void)
{
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(130u, 5u, 0x5Au, 0x81u, 0x00u));
    TEST_ASSERT_EQUAL_HEX16(GENSER, g_label.authority);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(130u, 6u, 0x5Au, 0x81u, 0x01u, 0x00u));
    TEST_ASSERT_EQUAL_HEX16(GENSER, g_label.authority);
    // RFC 1108 sec 2.4 (b): "a datagram containing flags for unassigned bits in this field for this option is in error"
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 5u, 0x5Au, 0x81u, 0x80u));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 6u, 0x5Au, 0x81u, 0x01u, 0x02u));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 4u, 0x5Au, 0x04u));
}

// RFC 1108 sec 2.4 (a): "If the length of this field as indicated by this extensible encoding is not consistent with
// the length field for the option, the datagram is in error". The pointer names the option.
void test_an_option_that_is_not_well_formed_is_an_error(void)
{
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(1u, 130u, 4u, 0x5Au, 0x81u));
    TEST_ASSERT_EQUAL_UINT8(21u, g_problem);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 5u, 0x5Au, 0x80u, 0x00u));
    TEST_ASSERT_EQUAL_UINT8(20u, g_problem);
    // RFC 1108 sec 2.2: "A length indication of less than 3 octets should result in error processing"
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 2u));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 1u));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 9u, 0x5Au, 0x80u));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(1u, 1u, 1u, 130u));
    TEST_ASSERT_EQUAL_UINT8(23u, g_problem);
    // RFC 1108 sec 2: "This option appears at most once in a datagram."
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 3u, 0x5Au, 130u, 3u, 0x5Au));
    TEST_ASSERT_EQUAL_UINT8(23u, g_problem);
}

// RFC 1108 sec 2.3: "A datagram containing a value for this field which is either not in this table or which is listed
// as 'reserved' is in error"
void test_each_level_that_the_table_does_not_name_is_an_error(void)
{
    embed_u32 good = 0u;
    g_port.level_max = TOP;
    for (embed_u32 level = 0u; level < 256u; level++)
    {
        const embed_u8 option[] = {130u, 3u, (embed_u8)level};
        header(option, EMBED_SIZEOF(option));
        const IdemIpIp4SecurityKind kind = read_it();
        const embed_bool named = (embed_bool)(level == 0x3Du || level == 0x5Au || level == 0x96u || level == 0xABu);
        TEST_ASSERT_EQUAL(named ? IDEMIP_IP4_SECURITY_OK : IDEMIP_IP4_SECURITY_MALFORMED, kind);
        good += named ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT32(4u, good);
}

// RFC 1108 sec 2.7.2 steps 2 and 3
void test_a_label_past_the_port_is_out_of_range(void)
{
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_RANGE, READ(130u, 3u, 0x3Du));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_RANGE, READ(130u, 4u, 0x5Au, 0xC0u));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_RANGE, READ(130u, 4u, 0x5Au, 0x08u));
    g_port.in = set_of(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_RANGE, READ(130u, 3u, 0x5Au));
    g_port.in = set_of(g_pair, 1u);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_RANGE, READ(130u, 4u, 0x5Au, 0x10u));
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(130u, 4u, 0x5Au, 0x30u));
}

// RFC 1108 sec 2.7.2: "if PORT-BSO-REQUIRED-RECEIVE = TRUE for this port, then any received datagram must contain a
// Basic Security Option". sec 2.7 has the implicit label of the port on each other datagram with none.
void test_a_datagram_with_no_label(void)
{
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, READ(1u, 1u, 0u));
    TEST_ASSERT_EQUAL_HEX8(CONFIDENTIAL, g_label.level);
    TEST_ASSERT_EQUAL_HEX16(0u, g_label.authority);
    header(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_OK, read_it());
    g_port.required_receive = EMBED_TRUE;
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MISSING, read_it());
    // What comes behind the end of the options is no option.
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MISSING, READ(0u, 130u, 3u, 0x5Au));
    TEST_ASSERT_EQUAL_HEX8(0u, g_label.level);
}

// RFC 1108 sec 3.6: "Any datagram containing an Extended Security Option must also contain a Basic Security Option",
// and "If the datagram is received in which the Additional Security Info Format Code contains a non-registered value,
// the datagram is in error."
void test_an_extended_option_is_an_error(void)
{
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(1u, 133u, 3u, 1u));
    TEST_ASSERT_EQUAL_UINT8(21u, g_problem);
    TEST_ASSERT_EQUAL(IDEMIP_IP4_SECURITY_MALFORMED, READ(130u, 3u, 0x5Au, 133u, 3u, 1u));
    TEST_ASSERT_EQUAL_UINT8(23u, g_problem);
}

// RFC 1108 sec 2.7.3: "PORT-LEVEL-MAX >= DG-LEVEL >= PORT-LEVEL-MIN and DG-AUTHORITY =< PORT-AUTHORITY-OUT"
void test_what_a_port_can_send(void)
{
    Ip4SecurityLabel label = {.authority = GENSER, .level = SECRET};
    TEST_ASSERT_TRUE(ip4_security.may_send(&g_port, &label));
    label.level = CONFIDENTIAL;
    TEST_ASSERT_TRUE(ip4_security.may_send(&g_port, &label));
    label.level = TOP;
    TEST_ASSERT_FALSE(ip4_security.may_send(&g_port, &label));
    label.level = OPEN;
    TEST_ASSERT_FALSE(ip4_security.may_send(&g_port, &label));
    label.level = 0u;
    TEST_ASSERT_FALSE(ip4_security.may_send(&g_port, &label));
    label = (Ip4SecurityLabel){.authority = GENSER | SIOP, .level = SECRET};
    TEST_ASSERT_FALSE(ip4_security.may_send(&g_port, &label));
}

// RFC 1108 sec 2.5: "In every intermediate or end system, the following relationship must hold for these parameters for
// all network interfaces."
void test_the_parameters_of_a_port_agree_with_the_system(void)
{
    TEST_ASSERT_TRUE(ip4_security.port_ok(&g_port));
    g_system.level_max = CONFIDENTIAL;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_port.level_max = OPEN;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_system.level_min = SECRET;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_system.level_min = 1u;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_port.system = EMBED_NULL;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_system.in = set_of(g_comb, 1u);
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_system.out = set_of(g_comb, 1u);
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_port.in = set_of(EMBED_NULL, 1u);
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_port.out = set_of(EMBED_NULL, 1u);
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_system.in = set_of(EMBED_NULL, 1u);
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_system.out = set_of(EMBED_NULL, 1u);
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
}

// RFC 1108 sec 2.5 (i): "The PORT-AUTHORITY-ERROR value is selected from the set of values which constitute
// PORT-AUTHORITY-OUT." RFC 1108 sec 2.5 (l): "If this parameter is set to FALSE, then PORT-BSO-REQUIRED-RECEIVE should
// also be set to FALSE"
void test_the_labels_of_a_port_are_ones_that_it_can_use(void)
{
    g_port.authority_error = GENSER | SIOP;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_port.authority_error = 0x0400u;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_port.implicit.level = OPEN;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    setUp();
    g_port.required_receive = EMBED_TRUE;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
    g_port.required_transmit = EMBED_TRUE;
    TEST_ASSERT_TRUE(ip4_security.port_ok(&g_port));
    // A port that only sends takes no authority field at all.
    g_port.in = set_of(EMBED_NULL, 0u);
    TEST_ASSERT_TRUE(ip4_security.port_ok(&g_port));
    // The implicit label of a port that takes datagrams with no label is one that it takes.
    g_port.in = set_of(g_pair, 1u);
    TEST_ASSERT_TRUE(ip4_security.port_ok(&g_port));
    g_port.required_receive = EMBED_FALSE;
    TEST_ASSERT_FALSE(ip4_security.port_ok(&g_port));
}

// RFC 1108 sec 2.4 (a): "no trailing all-zero octets should be emitted". sec 2: "Some security systems require this to
// be the first option if more than one option is carried in the IP header".
void test_the_option_goes_first_in_the_header(void)
{
    const embed_u8 other[] = {7u, 3u, 4u};
    const embed_u8 with[] = {130u, 4u, 0x5Au, 0xA0u, 7u, 3u, 4u, 0u};
    const embed_u8 none[] = {130u, 3u, 0x96u, 1u};
    Ip4SecurityLabel label = {.authority = GENSER | SCI, .level = SECRET};
    header(other, EMBED_SIZEOF(other));
    TEST_ASSERT_EQUAL_UINT32(4u, ip4_security.len(&label));
    TEST_ASSERT_EQUAL_UINT32(4u, ip4_security.write(g_hdr, &label));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(with, g_hdr + 20u, EMBED_SIZEOF(with));
    TEST_ASSERT_EQUAL_UINT32(28u, idemip_ip4_hdr_len(g_hdr));
    TEST_ASSERT_EQUAL_UINT16(36u, idemip_ip4_total_len(g_hdr));
    TEST_ASSERT_TRUE(idemip_ip4_cksum_ok(g_hdr));
    label = (Ip4SecurityLabel){.authority = 0u, .level = CONFIDENTIAL};
    header(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_UINT32(4u, ip4_security.write(g_hdr, &label));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(none, g_hdr + 20u, EMBED_SIZEOF(none));
}

// RFC 1108 sec 2.5: "compliant implementations must allow a minimum of 14 distinct Protection Authority flags"
void test_a_flag_of_the_second_octet_makes_the_field_longer(void)
{
    const embed_u8 with[] = {130u, 5u, 0x3Du, 0x81u, 0x02u, 1u, 1u, 1u};
    const Ip4SecurityLabel label = {.authority = GENSER | 0x0002u, .level = TOP};
    header(EMBED_NULL, 0u);
    TEST_ASSERT_EQUAL_UINT32(8u, ip4_security.len(&label));
    TEST_ASSERT_EQUAL_UINT32(8u, ip4_security.write(g_hdr, &label));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(with, g_hdr + 20u, EMBED_SIZEOF(with));
}

void test_a_header_with_no_room_stays_as_it_was(void)
{
    embed_u8 full[40];
    const Ip4SecurityLabel label = {.authority = 0u, .level = SECRET};
    for (embed_word i = 0u; i < EMBED_SIZEOF(full); i++)
    {
        full[i] = 1u;
    }
    header(full, EMBED_SIZEOF(full));
    TEST_ASSERT_EQUAL_UINT32(0u, ip4_security.write(g_hdr, &label));
    TEST_ASSERT_EQUAL_UINT32(60u, idemip_ip4_hdr_len(g_hdr));
    TEST_ASSERT_TRUE(idemip_ip4_cksum_ok(g_hdr));
    header(EMBED_NULL, 0u);
    idemip_ip4_set_total_len(g_hdr, 65532u);
    TEST_ASSERT_EQUAL_UINT32(0u, ip4_security.write(g_hdr, &label));
    TEST_ASSERT_EQUAL_UINT32(20u, idemip_ip4_hdr_len(g_hdr));
}

void test_the_options_of_a_caller_can_hold_a_label(void)
{
    TEST_ASSERT_TRUE(ip4_security.holds((const embed_u8[]){1u, 130u, 3u, 0x5Au}, 4u));
    TEST_ASSERT_TRUE(ip4_security.holds((const embed_u8[]){133u, 3u, 1u, 0u}, 4u));
    TEST_ASSERT_FALSE(ip4_security.holds((const embed_u8[]){7u, 3u, 4u, 0u}, 4u));
    TEST_ASSERT_FALSE(ip4_security.holds(EMBED_NULL, 0u));
}
