// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for the UDP reassembler of RFC 9868 sec 11.4. Most cases give hold the place of a fragment directly. The
// first and the last send fragments that udp_options builds and reads.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/udp/udp_reass.h"

#include "src/udp/udp.h"
#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_BYTES ((embed_word)(IDEMIP_UDP_REASS_BORROW + 16))
#define IO(w) IDEMIP_UDP_REASS_IO(w)
#define NOW 1000u

static embed_u8 *work;
static embed_u8 g_frame[IDEMIP_UDP_REASS_BYTES + 64u];
static embed_u8 g_dgram[IDEMIP_UDP_REASS_BYTES];
static UdpOptions g_opts;
static UdpReassHoldArgs g_args;
static embed_u8 g_src[IDEMIP_UDP_REASS_ADDR_BYTES];
static embed_u8 g_dst[IDEMIP_UDP_REASS_ADDR_BYTES];

void setUp(void)
{
    idemip_test_borrow(&work, WORK_BYTES, idemip_owner_udp_reass);
    // A borrow that has other octets in it, as clear alone makes it usable.
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0xA5, .bytes = IDEMIP_UDP_REASS_BORROW);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work + IDEMIP_UDP_REASS_BORROW, .val = CANARY, .bytes = 16u);
    UdpReass.clear(work);
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_frame); i++)
    {
        g_frame[i] = (embed_u8)(i * 7u);
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(g_src); i++)
    {
        g_src[i] = (embed_u8)(0x20u + i);
        g_dst[i] = (embed_u8)(0x40u + i);
    }
    idemip_udp_build(g_frame, 1000u, 2000u, 8u);
    idemip_udp_set_cksum(g_frame, 0x1234u);
    g_args = (UdpReassHoldArgs){
        .udp = g_frame, .options = &g_opts, .src = g_src, .dst = g_dst, .now_ms = NOW, .ip_version = 6u, .netif = 1u};
    g_opts = (UdpOptions){.present = IDEMIP_UDP_HAS_FRAG, .frag_id = 7u};
}

void tearDown(void)
{
    for (embed_word i = IDEMIP_UDP_REASS_BORROW; i < WORK_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, work[i], "a write landed past IDEMIP_UDP_REASS_BORROW");
    }
}

static IdemIpStatus hold(void)
{
    IO(work)->hold_args = g_args;
    UdpReass.hold(work);
    return IO(work)->status;
}

// One fragment of datagram @p id: the octets from @p off. An RDOS that is not zero makes it the terminal one. The octet
// at place n of the original data is n * 7, from g_frame.
static IdemIpStatus frag(embed_u32 id, embed_u16 off, embed_u16 len, embed_u16 rdos)
{
    g_opts.frag_id = id;
    g_opts.frag_offset = off;
    g_opts.frag_len = len;
    g_opts.frag_start = (embed_u16)(32u + off);
    g_opts.frag_last = (rdos != 0u) ? EMBED_TRUE : EMBED_FALSE;
    g_opts.rdos = rdos;
    return hold();
}

static void expect_whole(embed_u16 data, embed_u16 rdos)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_COMPLETE, IO(work)->state);
    TEST_ASSERT_NOT_NULL(IO(work)->udp);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(8u + data), IO(work)->len);
    TEST_ASSERT_EQUAL_UINT16(1000u, idemip_udp_src_port(IO(work)->udp));
    TEST_ASSERT_EQUAL_UINT16(2000u, idemip_udp_dst_port(IO(work)->udp));
    TEST_ASSERT_EQUAL_UINT16(rdos, idemip_udp_len(IO(work)->udp));
    TEST_ASSERT_EQUAL_HEX16(0u, idemip_udp_cksum(IO(work)->udp));
    for (embed_word i = 0u; i < data; i++)
    {
        TEST_ASSERT_EQUAL_HEX8((embed_u8)((32u + i) * 7u), IO(work)->udp[8u + i]);
    }
}

static void expect_abandoned(IdemIpStatus status)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_ABANDONED, IO(work)->state);
    TEST_ASSERT_NULL(IO(work)->udp);
}

static void release(embed_u8 index)
{
    IO(work)->release_args.index = index;
    UdpReass.release(work);
}

static void tick(embed_u32 now_ms)
{
    IO(work)->tick_args.now_ms = now_ms;
    UdpReass.tick(work);
}

// RFC 9868 sec 11.6: "Endpoints supporting UDP Options MUST support a local MRDS size of at least 2,926 bytes for IPv4
// and 2,886 bytes for IPv6", in two fragments. The options of the datagram are in the two of them, by sec 11.4 step 3,
// and an OCS that is not zero still holds after the reassembly.
//
// RFC 9868 sec 11.6: "Endpoints supporting UDP Options MUST support a local MRDS size of at least 2,926 bytes for IPv4
// and 2,886 bytes for IPv6."
// RFC 9868 sec 11.6: "Endpoints supporting UDP Options MUST support a local MRDS segs value of at least 2."
void test_the_least_datagram_that_each_endpoint_takes_goes_through(void)
{
    const embed_word data = IDEMIP_UDP_MRDS_IP4 - 8u - 2u - 4u;
    idemip_udp_build(g_dgram, 1000u, 2000u, (embed_u16)(8u + data));
    idemip_udp_set_cksum(g_dgram, 0u);
    for (embed_word i = 0u; i < data; i++)
    {
        g_dgram[8u + i] = (embed_u8)(i * 13u);
    }
    const UdpOptions set = {.present = IDEMIP_UDP_HAS_MDS, .mds = 1472u};
    const embed_word total =
        udp_options.build(&(UdpOptionsBuildArgs){.udp = g_dgram, .cap = EMBED_SIZEOF(g_dgram), .set = &set});
    TEST_ASSERT_EQUAL_UINT(IDEMIP_UDP_MRDS_IP4, total);

    // An IPv4 packet of 1500 octets has 1480 for UDP. The header, the OCS and the FRAG option leave 1460 octets of data
    // in the first fragment and 1458 in the last, which are 2926 with the header of the datagram.
    const embed_word first = 1480u - 8u - 12u;
    const embed_word place[2] = {0u, first};
    const embed_word count[2] = {first, (embed_u16)((embed_u16)total - 8u - first)};
    for (embed_word i = 0u; i < 2u; i++)
    {
        const UdpOptions piece = {.present = IDEMIP_UDP_HAS_FRAG,
                                  .frag_id = 99u,
                                  .frag_offset = (embed_u16)place[i],
                                  .frag_last = (i == 1u) ? EMBED_TRUE : EMBED_FALSE,
                                  .rdos = (i == 1u) ? (embed_u16)(8u + data) : 0u};
        idemip_udp_build(g_frame, 1000u, 2000u, 8u);
        idemip_udp_set_cksum(g_frame, 0x1234u);
        const embed_word len = udp_options.build(&(UdpOptionsBuildArgs){
            .udp = g_frame, .cap = 1480u, .set = &piece, .frag_data = g_dgram + 8u + place[i], .frag_len = count[i]});
        TEST_ASSERT_NOT_EQUAL(0u, len);
        TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_OPTIONS_FRAGMENT,
                              udp_options.read(&(UdpOptionsReadArgs){.udp = g_frame, .len = len}, &g_opts));
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold());
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_COMPLETE, IO(work)->state);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)total, IO(work)->len);
    TEST_ASSERT_EQUAL_MEMORY(g_dgram, IO(work)->udp, total);
    UdpOptions got;
    TEST_ASSERT_EQUAL_INT(
        IDEMIP_UDP_OPTIONS_READ,
        udp_options.read(&(UdpOptionsReadArgs){.udp = IO(work)->udp, .len = IO(work)->len, .reassembled = EMBED_TRUE},
                         &got));
    TEST_ASSERT_EQUAL_UINT16(1472u, got.mds);
}

// Each order of three fragments gives one datagram, and nothing before the last one.
void test_fragments_come_in_each_order(void)
{
    static const embed_u8 order[6][3] = {{0, 1, 2}, {0, 2, 1}, {1, 0, 2}, {1, 2, 0}, {2, 0, 1}, {2, 1, 0}};
    static const embed_u16 place[3][3] = {{0u, 5u, 0u}, {5u, 1u, 0u}, {6u, 9u, 20u}};
    for (embed_word row = 0u; row < 6u; row++)
    {
        for (embed_word i = 0u; i < 3u; i++)
        {
            const embed_u16 *at = place[order[row][i]];
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag((embed_u32)row, at[0], at[1], at[2]));
            TEST_ASSERT_EQUAL_INT((i == 2u) ? IDEMIP_UDP_REASS_COMPLETE : IDEMIP_UDP_REASS_HOLDING, IO(work)->state);
            TEST_ASSERT_TRUE((IO(work)->udp != EMBED_NULL) == (i == 2u));
        }
        expect_whole(15u, 20u);
        release(IO(work)->index);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work)->status);
    }
}

// RFC 9868 sec 11.4: "The FRAG Option MAY be used on a single fragment; in this case, the Frag. Offset would be zero".
// A terminal fragment can have no data, and one that is not terminal and has none adds nothing.
void test_a_single_and_an_empty_fragment(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 0u, 4u, 12u));
    expect_whole(4u, 12u);
    release(IO(work)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(2u, 0u, 0u, 8u));
    expect_whole(0u, 8u);
    release(IO(work)->index);

    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(3u, 0u, 0u, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_UDP_REASS_NONE, IO(work)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(3u, 4u, 0u, 12u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_HOLDING, IO(work)->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(3u, 0u, 4u, 0u));
    expect_whole(4u, 12u);
}

// RFC 9868 sec 11.4: "an implementation MAY choose to detect this case and drop exact duplicate fragments while keeping
// the other fragments". A copy of a fragment of a whole datagram does not start another.
void test_an_exact_duplicate_is_dropped(void)
{
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 5u, 5u, 18u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(1u, 5u, 5u, 18u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_HOLDING, IO(work)->state);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 0u, 3u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(1u, 0u, 3u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 3u, 2u, 0u));
    expect_whole(10u, 18u);
    const embed_u8 whole = IO(work)->index;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(1u, 0u, 3u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_COMPLETE, IO(work)->state);
    TEST_ASSERT_EQUAL_UINT8(whole, IO(work)->index);
    TEST_ASSERT_NULL_MESSAGE(IO(work)->udp, "one datagram was reported two times");
}

// RFC 9868 sec 11.4: "if any of the fragments being reassembled overlap with any other fragments being reassembled for
// the same UDP packet, reassembly of that UDP packet MUST be abandoned". A copy with other octets, and one that is
// terminal where the first is not, are not exact duplicates. Each row is the fragment that is here, then the one that
// comes.
//
// RFC 9868 sec 11.4: "reassembly of that UDP packet MUST be abandoned and all the fragments that have been received for
// that UDP packet MUST be discarded, and no ICMP error messages are to be sent in this case"
void test_fragments_that_disagree_abandon_the_datagram(void)
{
    static const embed_u16 cases[][6] = {
        {4u, 4u, 0u, 6u, 4u, 0u},   // over its end
        {4u, 4u, 0u, 2u, 4u, 0u},   // over its start
        {4u, 4u, 0u, 5u, 2u, 0u},   // inside it
        {4u, 4u, 0u, 4u, 2u, 0u},   // its start, and shorter
        {4u, 4u, 0u, 4u, 6u, 0u},   // its start, and longer
        {4u, 4u, 0u, 2u, 8u, 0u},   // around it
        {4u, 4u, 0u, 4u, 4u, 16u},  // the same octets, as the end
        {4u, 4u, 16u, 4u, 4u, 0u},  // the same octets, and not as the end
        {4u, 4u, 16u, 4u, 4u, 15u}, // another RDOS
        {4u, 4u, 16u, 0u, 2u, 10u}, // a second end, ahead of the first
        {4u, 4u, 16u, 8u, 1u, 0u},  // past the end
        {4u, 4u, 0u, 0u, 2u, 10u},  // an end ahead of octets that are here
        {4u, 4u, 0u, 6u, 0u, 14u},  // an empty end inside octets that are here
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        const embed_u16 *at = cases[i];
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, at[0], at[1], at[2]));
        expect_abandoned(frag(1u, at[3], at[4], at[5]));
        // "all the fragments that have been received for that UDP packet MUST be discarded", and the later ones too.
        expect_abandoned(frag(1u, 0u, 4u, 0u));
        release(IO(work)->index);
    }

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 4u, 4u, 0u));
    g_frame[38] ^= 1u;
    expect_abandoned(frag(1u, 4u, 4u, 0u));
}

// An RDOS that is in the header or past the end of the datagram makes no datagram, for an operand that read did not
// give.
void test_an_rdos_outside_the_datagram_abandons_it(void)
{
    expect_abandoned(frag(1u, 0u, 4u, 7u));
    expect_abandoned(frag(2u, 0u, 4u, 13u));
}

// RFC 9868 sec 11.6: the MRDS has a size and a count, and a datagram past one of them cannot be whole here.
void test_a_datagram_past_the_mrds_is_abandoned(void)
{
    g_opts.frag_start = 32u;
    g_opts.frag_offset = (embed_u16)(IDEMIP_UDP_REASS_BYTES - 8u - 4u);
    g_opts.frag_len = 4u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, hold());
    g_opts.frag_id = 8u;
    g_opts.frag_len = 5u;
    expect_abandoned(hold());
    release(IO(work)->index);
    g_opts.frag_offset = 0xFFFFu;
    g_opts.frag_len = 0xFFFFu;
    expect_abandoned(hold());
    release(IO(work)->index);

    for (embed_u16 i = 0u; i < IDEMIP_UDP_REASS_FRAGS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(9u, i, 1u, 0u));
    }
    expect_abandoned(frag(9u, IDEMIP_UDP_REASS_FRAGS, 1u, (embed_u16)(9u + IDEMIP_UDP_REASS_FRAGS)));
}

// RFC 9868 sec 12: "Receivers supporting UDP Options MUST silently drop the UDP user data of the reassembled datagram
// if any fragment or the entire datagram includes an UNSAFE Option whose Kind is not supported". It can come first or
// last.
void test_an_unsafe_fragment_drops_the_datagram(void)
{
    g_args.unsafe = EMBED_TRUE;
    expect_abandoned(frag(1u, 0u, 0u, 0u));
    g_args.unsafe = EMBED_FALSE;
    expect_abandoned(frag(1u, 0u, 4u, 12u));

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(2u, 0u, 4u, 0u));
    g_args.unsafe = EMBED_TRUE;
    expect_abandoned(frag(2u, 0u, 0u, 0u));
    release(IO(work)->index);

    // A datagram that is whole already stays so.
    g_args.unsafe = EMBED_FALSE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(3u, 0u, 4u, 12u));
    g_args.unsafe = EMBED_TRUE;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(3u, 0u, 0u, 0u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_COMPLETE, IO(work)->state);
}

// RFC 9868 sec 11.4: the Identification with the two addresses and the two ports "uniquely identifies the original UDP
// datagram". One that differs in one of them is another datagram, and a full borrow takes no more of them.
void test_each_part_of_the_name_makes_another_datagram(void)
{
    for (int part = 0; part < 7; part++)
    {
        UdpReass.clear(work);
        g_args.netif = 1u;
        g_args.ip_version = 6u;
        idemip_udp_build(g_frame, 1000u, 2000u, 8u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 0u, 4u, 0u));
        const embed_u8 first = IO(work)->index;
        g_src[15] ^= (part == 0) ? 1u : 0u;
        g_dst[15] ^= (part == 1) ? 1u : 0u;
        g_args.netif = (part == 2) ? 2u : 1u;
        g_args.ip_version = (part == 3) ? 4u : 6u;
        idemip_udp_build(g_frame, (part == 4) ? 1001u : 1000u, (part == 5) ? 2001u : 2000u, 8u);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag((part == 6) ? 2u : 1u, 4u, 4u, 16u));
        TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_HOLDING, IO(work)->state);
        TEST_ASSERT_NOT_EQUAL(first, IO(work)->index);
    }

    // An IPv4 address is four octets, and the ones behind it are not in the name.
    UdpReass.clear(work);
    g_args.ip_version = 4u;
    idemip_udp_build(g_frame, 1000u, 2000u, 8u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 0u, 4u, 0u));
    g_src[4] ^= 1u;
    g_dst[4] ^= 1u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 4u, 4u, 16u));
    expect_whole(8u, 16u);
}

// RFC 9868 sec 11.4: "UDP reassembly space SHOULD be limited to reduce the impact of DoS attacks on resource use."
//
// RFC 9868 sec 25.4: "Implementations concerned with the potential for UDP fragmentation introducing a vulnerability
// SHOULD implement limits on the number of pending fragments."
void test_a_full_borrow_is_busy(void)
{
    for (embed_u32 i = 0u; i < IDEMIP_UDP_REASS_DATAGRAMS; i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(i, 0u, 4u, 0u));
    }
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, frag(100u, 0u, 4u, 0u));
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_UDP_REASS_NONE, IO(work)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(0u, 4u, 4u, 16u));
    expect_whole(8u, 16u);
}

// RFC 9868 sec 11.4: "The default UDP reassembly expiration timeout SHOULD be no more than 2 minutes." The first
// fragment starts it, a later one does not move it, and the clock can wrap. A whole datagram waits for its release.
static embed_u32 until(embed_u32 now_ms)
{
    IO(work)->tick_args.now_ms = now_ms;
    UdpReass.wait(work);
    return IO(work)->until_ms;
}

// RFC 9868 sec 11.4: "The default UDP reassembly expiration timeout SHOULD be no more than 2 minutes."
void test_a_datagram_that_is_not_whole_expires(void)
{
    g_args.now_ms = 0xFFFFFFF0u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 0u, 4u, 0u));
    g_args.now_ms += 1000u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 4u, 4u, 0u));
    tick(0xFFFFFFF0u + IDEMIP_UDP_REASS_MAXAGE_MS - 1u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work)->status);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work)->expired);
    tick(0xFFFFFFF0u + IDEMIP_UDP_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work)->status);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work)->expired);
    // The rest of it is a new datagram that has a hole.
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 8u, 4u, 20u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_HOLDING, IO(work)->state);

    UdpReass.clear(work);
    g_args.now_ms = NOW;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(2u, 0u, 4u, 12u));
    expect_abandoned(frag(3u, 0u, 4u, 7u));
    tick(NOW + IDEMIP_UDP_REASS_MAXAGE_MS);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IO(work)->expired, "the abandoned row alone goes");
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(2u, 0u, 4u, 12u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_COMPLETE, IO(work)->state);
}

// RFC 9868 sec 11.5 to sec 11.8: of the options that the fragments have, the report is the least MDS and MRDS, "the
// most recently received token", and "the minimum and maximum of each of the timestamp values". Sec 11.8 has zero as no
// value.
//
// RFC 9868 sec 11.8: "TIME values MUST NOT use zeros as valid time values, because they are used as indicators of
// requests and responses."
// RFC 9868 sec 15: "Per-fragment option status reporting SHOULD default as needed (e.g., not computed and/or not passed
// up to the upper layers) to minimize overhead unless actively requested"
void test_the_options_of_the_fragments_are_reported_together(void)
{
    const embed_u16 all = IDEMIP_UDP_HAS_FRAG | IDEMIP_UDP_HAS_MDS | IDEMIP_UDP_HAS_MRDS | IDEMIP_UDP_HAS_REQ |
                          IDEMIP_UDP_HAS_RES | IDEMIP_UDP_HAS_TIME;
    g_opts = (UdpOptions){.present = all,
                          .mds = 1400u,
                          .mrds = 3000u,
                          .mrds_segs = 9u,
                          .req = 1u,
                          .res = 2u,
                          .tsval = 0xFFFFFFFEu,
                          .tsecr = 0u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 0u, 1u, 0u));
    g_opts = (UdpOptions){.present = all,
                          .mds = 1500u,
                          .mrds = 4000u,
                          .mrds_segs = 3u,
                          .req = 3u,
                          .res = 4u,
                          .tsval = 5u,
                          .tsecr = 70u,
                          .nop_run = EMBED_TRUE};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 1u, 1u, 0u));
    g_opts = (UdpOptions){.present = all,
                          .mds = 1300u,
                          .mrds = 2926u,
                          .mrds_segs = 5u,
                          .req = 5u,
                          .res = 6u,
                          .tsval = 0xFFFFFFFCu,
                          .tsecr = 60u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 2u, 1u, 0u));
    g_opts = (UdpOptions){.present = IDEMIP_UDP_HAS_FRAG, .mds = 1u, .req = 9u};
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 3u, 1u, 12u));
    expect_whole(4u, 12u);
    const UdpOptions *got = &IO(work)->options;
    TEST_ASSERT_EQUAL_HEX16_MESSAGE(all & (embed_u16)~IDEMIP_UDP_HAS_FRAG, got->present, "sec 15 does not report FRAG");
    TEST_ASSERT_EQUAL_UINT16(1300u, got->mds);
    TEST_ASSERT_EQUAL_UINT16(2926u, got->mrds);
    TEST_ASSERT_EQUAL_UINT8(3u, got->mrds_segs);
    TEST_ASSERT_EQUAL_UINT32(5u, got->req);
    TEST_ASSERT_EQUAL_UINT32(6u, got->res);
    TEST_ASSERT_EQUAL_HEX32(5u, got->tsval);
    TEST_ASSERT_EQUAL_HEX32(0xFFFFFFFCu, IO(work)->tsval_min);
    TEST_ASSERT_EQUAL_HEX32(70u, got->tsecr);
    TEST_ASSERT_EQUAL_HEX32(60u, IO(work)->tsecr_min);
    TEST_ASSERT_TRUE(got->nop_run);

    // The next datagram in the row starts with none of them.
    release(IO(work)->index);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(2u, 0u, 1u, 9u));
    TEST_ASSERT_EQUAL_HEX16(0u, IO(work)->options.present);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work)->tsval_min);
}

void test_a_call_with_no_operand_changes_nothing(void)
{
    const UdpReassHoldArgs good = g_args;
    for (int part = 0; part < 6; part++)
    {
        g_args = good;
        g_args.udp = (part == 0) ? EMBED_NULL : good.udp;
        g_args.options = (part == 1) ? EMBED_NULL : good.options;
        g_args.src = (part == 2) ? EMBED_NULL : good.src;
        g_args.dst = (part == 3) ? EMBED_NULL : good.dst;
        g_args.ip_version = (part == 4) ? 5u : 6u;
        g_opts.present = (part == 5) ? 0u : IDEMIP_UDP_HAS_FRAG;
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(1u, 0u, 4u, 0u));
        TEST_ASSERT_EQUAL_UINT8(IDEMIP_UDP_REASS_NONE, IO(work)->index);
    }
    release(IDEMIP_UDP_REASS_DATAGRAMS);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work)->status);
    release(0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work)->status, "a free row was released");

    // A null borrow, and one that clear did not see.
    UdpReass.clear(EMBED_NULL);
    UdpReass.hold(EMBED_NULL);
    UdpReass.release(EMBED_NULL);
    UdpReass.tick(EMBED_NULL);
    UdpReass.wait(EMBED_NULL);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work, .val = 0, .bytes = IDEMIP_UDP_REASS_BORROW);
    g_args = good;
    g_opts.present = IDEMIP_UDP_HAS_FRAG;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, frag(1u, 0u, 4u, 0u));
    release(0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work)->status);
    tick(NOW);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work)->status);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until(NOW));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work)->status);
}

// The wait is the time to the first row that a tick frees. A whole datagram stays, so it has no time.
void test_the_wait_is_the_time_to_the_first_row_that_expires(void)
{
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until(NOW));
    g_args.now_ms = NOW;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(1u, 0u, 4u, 12u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_UDP_REASS_COMPLETE, IO(work)->state);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TIMEOUT_FOREVER, until(NOW));
    g_args.now_ms = NOW + 10u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, frag(2u, 0u, 4u, 0u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_UDP_REASS_MAXAGE_MS - 5u, until(NOW + 15u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, until(NOW + 10u + IDEMIP_UDP_REASS_MAXAGE_MS));

    UdpReass.clear(work);
    expect_abandoned(frag(3u, 0u, 4u, 7u));
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_UDP_REASS_MAXAGE_MS, until(NOW + 10u));
}
