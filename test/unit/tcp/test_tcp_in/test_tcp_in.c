// idemIP v0.4.2 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The suite for RFC 9293 sec 3.10.7 SEGMENT ARRIVES. It tests the contract and the protocol:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. the sequence-number traces printed in RFC 9293 sec 3.5 Figures 6, 7 and 8, sec 3.5.1 Figures
//      10 and 11, sec 3.6 Figures 12 and 13, and RFC 1337 Figure 1 are the vectors, quoted where they
//      are used
//   5. every security check has a case that fails if the check is removed
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/tcp/tcp_in.h"

#include "src/common_defines.h"
#include "src/tcp/tcp_defines.h"
#include "support/borrows.h"
#include <unity.h>

#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_TCP_IN_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_TCP_IN_BORROW + 16))
static embed_u8 *work_b;

#define IO(w) IDEMIP_TCP_IN_IO(w)

static const embed_u8 g_local[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 1u};
static const embed_u8 g_remote[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 9u};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_TCP_IN_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_TCP_IN_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_TCP_IN_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_TCP_IN_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_tcp_in);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_tcp_in);
    arm(work_a, WORK_A_BYTES);
    arm(work_b, WORK_B_BYTES);
}

void tearDown(void)
{
    check_canary(work_a, WORK_A_BYTES);
    check_canary(work_b, WORK_B_BYTES);
}

static void call_every_entry(embed_u8 *w)
{
    TcpIn.parse(w);
    TcpIn.acceptable(w);
    TcpIn.closed(w);
    TcpIn.listen(w);
    TcpIn.syn_sent(w);
    TcpIn.segment(w);
    TcpIn.abort(w);
}

// Every entry writes io->status, so one read after the seven would show only the last. Each is
// read before the next call overwrites it.
static void every_entry_refuses(embed_u8 *w)
{
    TcpIn.parse(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, "parse ran on a context that was never marked");
    TcpIn.acceptable(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, "acceptable ran on a context that was never marked");
    TcpIn.closed(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, "closed ran on a context that was never marked");
    TcpIn.listen(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, "listen ran on a context that was never marked");
    TcpIn.syn_sent(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, "syn_sent ran on a context that was never marked");
    TcpIn.segment(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, "segment ran on a context that was never marked");
    IO(w)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    TcpIn.abort(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(w)->status, "abort ran on a context that was never marked");
}

// A connection at rest, with the four variables every check below reads.
static void conn(embed_u8 *w, IdemIpTcpState st, embed_u32 una, embed_u32 nxt, embed_u32 rcv_nxt, embed_u32 rcv_wnd)
{
    TcpIn.clear(w);
    IO(w)->vars = (IdemIpTcpVars){0};
    IO(w)->ctl = (TcpPcbCtl){0};
    IO(w)->seg = (TcpInSegArgs){0};
    IO(w)->vars.snd_una = una;
    IO(w)->vars.snd_nxt = nxt;
    IO(w)->vars.snd_wnd = 4096u;
    IO(w)->vars.rcv_nxt = rcv_nxt;
    IO(w)->vars.rcv_wnd = rcv_wnd;
    IO(w)->ctl.max_snd_wnd = 4096u;
    IO(w)->state = st;
    IO(w)->listener = IDEMIP_TCP_PCB_NONE;
    IO(w)->now_ms = 0u;
    IO(w)->held = EMBED_FALSE;
}

// One arriving segment's RFC 9293 sec 3.3.1 Table 4 variables.
static void seg(embed_u8 *w, embed_u32 s, embed_u32 a, embed_u32 len, embed_u16 data, embed_u8 flags)
{
    IO(w)->seg.seq = s;
    IO(w)->seg.ack = a;
    IO(w)->seg.len = len;
    IO(w)->seg.data_len = data;
    IO(w)->seg.wnd = 4096u;
    IO(w)->seg.up = 0u;
    IO(w)->seg.flags = flags;
}

// A segment on the wire, its checksum over the RFC 9293 sec 3.1 pseudo-header, in the caller's bytes.
static embed_u8 g_wire[128];

typedef struct
{
    embed_u32 s;
    embed_u32 a;
    embed_u8 flags;
    embed_u16 win;
    const embed_u8 *opts;
    embed_u16 opts_len;
    const embed_u8 *data;
    embed_u16 data_len;
} WireArgs;

static embed_u16 wire_ctx(const WireArgs *args)
{
    mmgr_buf_zero(g_wire, EMBED_SIZEOF(g_wire));
    embed_u16 hdr = (embed_u16)(IDEMIP_TCP_HDR_LEN + args->opts_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_SRC_PORT, .val = 40000u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_DST_PORT, .val = 80u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_SEQ, .val = args->s,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_ACK, .val = args->a,
               .width = MMGR_ENDIAN_32);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)(((embed_u16)IDEMIP_TCP_DOFF_FROM_BYTES(hdr) << IDEMIP_TCP_DOFF_SHIFT) | args->flags),
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_WINDOW, .val = args->win,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_CKSUM, .val = 0u,
               .width = MMGR_ENDIAN_16);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_URGENT, .val = 0u,
               .width = MMGR_ENDIAN_16);
    if (args->opts_len != 0)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = g_wire + IDEMIP_TCP_OFF_OPTIONS, .at = args->opts,
                   .size = args->opts_len);
    }
    if (args->data_len != 0)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = g_wire + hdr, .at = args->data, .size = args->data_len);
    }
    // Explicit cast narrows the read to its width.
    embed_u16 total = (embed_u16)(hdr + args->data_len);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_CKSUM,
               .val = idemip_tcp_cksum_compute(
                   g_wire, total,
                   (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_remote, .width = MMGR_ENDIAN_32),
                   (embed_u32)EMBED_CALL(magna_extremitas.rd, EndianCfg, .src = g_local, .width = MMGR_ENDIAN_32)),
               .width = MMGR_ENDIAN_16);
    return total;
}

#define wire(...) EMBED_CALL(wire_ctx, WireArgs, __VA_ARGS__)

static void aim_parse(embed_u8 *w, embed_u16 total, embed_u8 scale)
{
    IO(w)->parse_args.seg = g_wire;
    IO(w)->parse_args.local_ip = g_local;
    IO(w)->parse_args.remote_ip = g_remote;
    IO(w)->parse_args.len = total;
    IO(w)->parse_args.ip_version = 4u;
    IO(w)->parse_args.snd_scale = scale;
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    TcpIn.clear(EMBED_NULL);
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The map is public, so a reader can place both regions without opening the .c.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_TCP_IN_OFF_IO);
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(TcpInIo), (embed_word)IDEMIP_TCP_IN_OFF_CTX);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_TCP_IN_OFF_CTX < (embed_word)IDEMIP_TCP_IN_BORROW,
                             "the context starts past IDEMIP_TCP_IN_BORROW");
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_TCP_IN_OFF_IO, IO(work_a));
}

// Zeroed, never cleared: every entry must refuse rather than run on a context that was never marked.
// RFC 9293 sec 3.10.7.1: "An incoming segment not containing a RST causes a RST to be sent in
// response", which TcpIn.closed would emit from an unmarked context if its refusal were missed.
void test_an_uncleared_borrow_is_refused(void)
{
    IO(work_a)->parse_args.seg = g_wire;
    IO(work_a)->parse_args.local_ip = g_local;
    IO(work_a)->parse_args.remote_ip = g_remote;
    IO(work_a)->parse_args.len = (embed_u16)IDEMIP_TCP_HDR_LEN;
    IO(work_a)->parse_args.ip_version = 4u;
    every_entry_refuses(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST,
                              "no reset is formed from a context that was never marked");
}

// An entry is a function of its borrow alone, so the same call on the same bytes repeats.
void test_clear_repeats(void)
{
    TcpIn.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u8 first[IDEMIP_TCP_IN_BORROW];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = first, .at = work_a, .size = EMBED_SIZEOF(first));
    TcpIn.clear(work_a);
    TEST_ASSERT_EQUAL_MEMORY(first, work_a, EMBED_SIZEOF(first));
}

// The borrow IS the instance, so a call on one leaves the other untouched.
void test_two_borrows_share_no_byte(void)
{
    TcpIn.clear(work_a);
    embed_u8 before[IDEMIP_TCP_IN_BORROW];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = before, .at = work_b, .size = EMBED_SIZEOF(before));
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 300u, 4096u);
    seg(work_a, 300u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY(before, work_b, EMBED_SIZEOF(before));
}

// --- the parse (RFC 9293 sec 3.1, sec 3.2) -----------------------------------

// RFC 9293 sec 3.5 Figure 6 line 3: "<SEQ=300><ACK=101><CTL=SYN,ACK>". Every field comes back where
// the figure puts it.
void test_parse_reads_the_section_3_1_header_fields(void)
{
    TcpIn.clear(work_a);
    embed_u16 total =
        wire(300u, 101u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 4096u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->seg.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->seg.ack);
    TEST_ASSERT_EQUAL_UINT32(4096u, IO(work_a)->seg.wnd);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), IO(work_a)->seg.flags);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_HDR_LEN, IO(work_a)->opts.hdr_len);
}

// RFC 9293 sec 3.2 MUST-64: "receivers MUST be prepared to process options even if they do not begin on a word
// boundary". The three options start at each of the four places in a word, and a parse reads the same values.
void test_parse_reads_options_that_begin_at_each_octet_of_a_word(void)
{
    static const embed_u8 options[] = {2u,    4u, 0x05u, 0xB4u, 8u, 10u, 0x11u, 0x22u, 0x33u,
                                       0x44u, 0u, 0u,    0u,    0u, 3u,  3u,    7u};
    for (embed_u16 shift = 0u; shift < 4u; shift++)
    {
        embed_u8 area[24];
        for (embed_u16 i = 0u; i < EMBED_SIZEOF(area); i++)
        {
            area[i] = (i < shift) ? (embed_u8)IDEMIP_TCP_OPT_NOP : (embed_u8)IDEMIP_TCP_OPT_END;
        }
        for (embed_u16 i = 0u; i < EMBED_SIZEOF(options); i++)
        {
            area[shift + i] = options[i];
        }
        TcpIn.clear(work_a);
        const embed_u16 total =
            wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, area, (embed_u16)EMBED_SIZEOF(area), EMBED_NULL, 0u);
        aim_parse(work_a, total, 0u);
        TcpIn.parse(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT16(1460u, IO(work_a)->opts.mss);
        TEST_ASSERT_EQUAL_HEX32(0x11223344u, IO(work_a)->opts.tsval);
        TEST_ASSERT_EQUAL_UINT8(7u, IO(work_a)->opts.ws);
        TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_IN_OPT_MSS | IDEMIP_TCP_IN_OPT_TS | IDEMIP_TCP_IN_OPT_WS,
                                IO(work_a)->opts.present);
    }
}

// RFC 9293 sec 3.4: "SEG.LEN = the number of octets occupied by the data in the segment (counting SYN
// and FIN)".
void test_parse_counts_the_syn_and_fin_in_seg_len(void)
{
    static const embed_u8 data[10] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u};
    TcpIn.clear(work_a);

    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_UINT32(1u, IO(work_a)->seg.len);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->seg.data_len);

    total = wire(100u, 300u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK), 4096u, EMBED_NULL, 0u, data, 10u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_UINT32(11u, IO(work_a)->seg.len);
    TEST_ASSERT_EQUAL_UINT16(10u, IO(work_a)->seg.data_len);

    total = wire(100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 4096u, EMBED_NULL, 0u, data, 10u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_UINT32(10u, IO(work_a)->seg.len);
}

// RFC 9293 sec 3.1: "The checksum field is the 16-bit ones' complement of the ones' complement sum of
// all 16-bit words in the header and text." One flipped bit and the segment is not read (MUST-3).
void test_parse_refuses_a_segment_whose_checksum_does_not_check_out(void)
{
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    g_wire[IDEMIP_TCP_OFF_SEQ] ^= 0x01u;
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->seg.seq);
}

// RFC 9293 sec 3.1: an option-free header is five 32-bit words, and the Data Offset "indicates where
// the data begins", so one naming fewer words or more octets than arrived names no header.
void test_parse_refuses_a_data_offset_that_names_no_header(void)
{
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)((4u << IDEMIP_TCP_DOFF_SHIFT) | (embed_u16)IDEMIP_TCP_SYN), .width = MMGR_ENDIAN_16);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    EMBED_CALL(magna_extremitas.wr, EndianCfg, .dst = g_wire + IDEMIP_TCP_OFF_OFFS_FLAGS,
               .val = (embed_u16)((10u << IDEMIP_TCP_DOFF_SHIFT) | (embed_u16)IDEMIP_TCP_SYN), .width = MMGR_ENDIAN_16);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    aim_parse(work_a, (embed_u16)(IDEMIP_TCP_HDR_LEN - 1u), 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.2's kind 2, RFC 7323 sec 2.2's kind 3 and sec 3.2's kind 8, and RFC 2018 sec 2's
// kind 4, read where the Data Offset puts them. RFC 9293 MUST-14 has the MSS option read.
//
// RFC 7323 sec 3.2: "When the ACK bit is not set, the receiver MUST ignore the value of the TSecr field."
void test_parse_reads_the_section_3_2_options(void)
{
    static const embed_u8 opts[24] = {2u,    4u,    0x05u, 0xB4u, // kind 2, length 4, MSS 1460
                                      4u,    2u,                  // kind 4, length 2
                                      1u,    3u,    3u,    7u,    // NOP, kind 3, length 3, shift.cnt 7
                                      1u,    1u,                  // NOP, NOP
                                      8u,    10u,                 // kind 8, length 10
                                      0x11u, 0x22u, 0x33u, 0x44u, // TSval
                                      0x55u, 0x66u, 0x77u, 0x88u, // TSecr
                                      0u,    0u};                 // End of Option List, then padding of zeros
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, opts, 24u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(
        (embed_u8)(IDEMIP_TCP_IN_OPT_MSS | IDEMIP_TCP_IN_OPT_WS | IDEMIP_TCP_IN_OPT_TS | IDEMIP_TCP_IN_OPT_SACK_PERM),
        IO(work_a)->opts.present);
    TEST_ASSERT_EQUAL_UINT16(1460u, IO(work_a)->opts.mss);
    TEST_ASSERT_EQUAL_UINT8(7u, IO(work_a)->opts.ws);
    TEST_ASSERT_EQUAL_UINT32(0x11223344u, IO(work_a)->opts.tsval);
    TEST_ASSERT_EQUAL_HEX32_MESSAGE(0u, IO(work_a)->opts.tsecr, "a segment with no ACK bit has no TSecr");

    total = wire(100u, 1u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 4096u, opts, 24u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_HEX32(0x55667788u, IO(work_a)->opts.tsecr);
}

// The header is read out of the caller's bytes and checksummed over sec 3.1's pseudo-header, so the
// segment and both addresses are all three required. A parse missing any one of them has nothing to
// check the checksum against and refuses rather than reading what it was not given.
void test_parse_refuses_a_call_missing_any_of_the_three_pointers(void)
{
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_ACK, 4096u, EMBED_NULL, 0u, EMBED_NULL, 0u);

    aim_parse(work_a, total, 0u);
    IO(work_a)->parse_args.seg = EMBED_NULL;
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a parse with no segment read something");

    aim_parse(work_a, total, 0u);
    IO(work_a)->parse_args.local_ip = EMBED_NULL;
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a parse with no local address checksummed one");

    aim_parse(work_a, total, 0u);
    IO(work_a)->parse_args.remote_ip = EMBED_NULL;
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a parse with no remote address checksummed one");

    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "the same call with all three is read");
}

// RFC 9293 sec 3.1: each option is "Kind" and "Length", and sec 3.2 gives every one of the four this
// build reads a fixed length. A kind arriving at some other length is not that option, so it is
// stepped over rather than read at the length it claims - the walk knows how far to step, the reader
// does not have to guess what the bytes meant.
// RFC 9293 MUST-68 gives each of these kinds a length field.
void test_an_option_of_a_known_kind_at_the_wrong_length_is_not_read(void)
{
    static const embed_u8 opts[24] = {
        2u, 5u, 0x05u, 0xB4u, 0u,           // kind 2 (MSS) at length 5, not sec 3.2's 4
        3u, 4u, 7u,    0u,                  // kind 3 (Window Scale) at length 4, not RFC 7323's 3
        4u, 3u, 0u,                         // kind 4 (SACK Permitted) at length 3, not RFC 2018's 2
        8u, 6u, 0x11u, 0x22u, 0x33u, 0x44u, // kind 8 (Timestamps) at length 6, not RFC 7323's 10
        1u, 1u, 1u,    1u,    1u,    1u};   // NOPs to the end of the option area
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, opts, 24u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "the walk still steps over every option");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->opts.present, "an option was read at a length it does not have");
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(0u, IO(work_a)->opts.mss, "an MSS was taken from an option of the wrong length");

    static const embed_u8 right[4] = {2u, 4u, 0x05u, 0xB4u};
    total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, right, 4u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(1460u, IO(work_a)->opts.mss, "an option at its right length was not read");
}

// RFC 2018 sec 3: "A SACK option that specifies n blocks will have a length of 8*n+2 bytes, so the 40
// bytes available for TCP options can specify a maximum of 4 blocks."
// The segment has no SYN, and RFC 9293 MUST-5 has an option in any segment.
void test_parse_reads_the_blocks_of_a_sack_option(void)
{
    static const embed_u8 four[36] = {
        5u,    34u,                                             // kind 5, length 34: four blocks
        0x00u, 0x00u, 0x0Bu, 0xB8u, 0x00u, 0x00u, 0x0Fu, 0xA0u, // 3000 to 4000
        0x00u, 0x00u, 0x13u, 0x88u, 0x00u, 0x00u, 0x17u, 0x70u, // 5000 to 6000
        0x00u, 0x00u, 0x1Bu, 0x58u, 0x00u, 0x00u, 0x1Fu, 0x40u, // 7000 to 8000
        0xFFu, 0xFFu, 0xFFu, 0xF0u, 0x00u, 0x00u, 0x00u, 0x10u, // 0xFFFFFFF0 to 16, across the wrap
        1u,    1u};                                             // NOP, NOP
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 2000u, (embed_u8)IDEMIP_TCP_ACK, 4096u, four, 36u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_IN_OPT_SACK, IO(work_a)->opts.present);
    TEST_ASSERT_EQUAL_UINT8(4u, IO(work_a)->opts.sack_blocks);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->opts.sack_left[0]);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->opts.sack_right[0]);
    TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->opts.sack_left[2]);
    TEST_ASSERT_EQUAL_UINT32(0xFFFFFFF0u, IO(work_a)->opts.sack_left[3]);
    TEST_ASSERT_EQUAL_UINT32(16u, IO(work_a)->opts.sack_right[3]);

    static const embed_u8 one[12] = {1u, 1u, 5u, 10u, 0x00u, 0x00u, 0x0Bu, 0xB8u, 0x00u, 0x00u, 0x0Fu, 0xA0u};
    TcpIn.clear(work_a);
    total = wire(100u, 2000u, (embed_u8)IDEMIP_TCP_ACK, 4096u, one, 12u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->opts.sack_blocks);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->opts.sack_right[0]);
}

// A kind 5 option at a length that is not 8*n+2 for n from one to four carries no whole block, so the
// walk steps over it and no block is read.
void test_a_sack_option_at_a_length_no_count_of_blocks_has_is_not_read(void)
{
    static const embed_u8 short_len[8] = {5u, 8u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 odd_len[12] = {5u, 12u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u};
    static const embed_u8 long_len[40] = {5u, 36u, [36] = 1u, 1u, 1u, 1u};
    const embed_u8 *const opts[3] = {short_len, odd_len, long_len};
    const embed_u16 lens[3] = {8u, 12u, 40u};
    for (int i = 0; i < 3; i++)
    {
        TcpIn.clear(work_a);
        embed_u16 total = wire(100u, 2000u, (embed_u8)IDEMIP_TCP_ACK, 4096u, opts[i], lens[i], EMBED_NULL, 0u);
        aim_parse(work_a, total, 0u);
        TcpIn.parse(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->opts.present, "a SACK option of no whole block was read");
        TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->opts.sack_blocks);
    }
}

// RFC 9293 sec 3.1 MUST-7: "TCP implementations MUST be prepared to handle an illegal option length
// (e.g., zero)." The walk stops on one and the parse says so.
void test_parse_refuses_an_illegal_option_length(void)
{
    static const embed_u8 opts[4] = {2u, 0u, 0u, 0u}; // kind 2 with option-length zero
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, opts, 4u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 7323 sec 2.3: "The window field (SEG.WND) in the header of every incoming segment, with the
// exception of <SYN> segments, MUST be left-shifted by Snd.Wind.Shift bits before updating SND.WND."
void test_parse_scales_every_window_but_a_syn_segments(void)
{
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 1000u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 7u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->seg.wnd);

    total = wire(100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 1000u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 7u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u << 7, IO(work_a)->seg.wnd);

    // sec 2.3 caps the shift: "the shift count MUST be limited to 14".
    aim_parse(work_a, total, 30u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u << IDEMIP_TCP_WS_MAX, IO(work_a)->seg.wnd);

    // sec 2.2: 14 gives "a maximum permissible receive window size of 1 GiB (2^(14+16))", which the
    // widest field at the largest shift comes one scale unit short of.
    total = wire(100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 0xFFFFu, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, (embed_u8)IDEMIP_TCP_WS_MAX);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_HEX32(0x3FFFC000u, IO(work_a)->seg.wnd);
}

// RFC 7323 sec 2.2: "A Window Scale option in a segment without a SYN bit MUST be ignored."
void test_parse_ignores_a_window_scale_option_without_a_syn_bit(void)
{
    static const embed_u8 opts[4] = {3u, 3u, 7u, 0u}; // kind 3, length 3, shift.cnt 7, then End of Option List
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 300u, (embed_u8)IDEMIP_TCP_ACK, 4096u, opts, 4u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->opts.present & IDEMIP_TCP_IN_OPT_WS,
                              "sec 2.2 ignores a Window Scale option in a segment without a SYN bit");
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->opts.ws);

    // The same option on a SYN,ACK is the one sec 2.2 does allow: "If a Window Scale option was
    // received in the initial <SYN> segment, then this option MAY be sent in the <SYN,ACK> segment."
    total = wire(100u, 300u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), 4096u, opts, 4u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    TcpIn.parse(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->opts.present & IDEMIP_TCP_IN_OPT_WS);
    TEST_ASSERT_EQUAL_UINT8(7u, IO(work_a)->opts.ws);
}

// --- the acceptability test (RFC 9293 sec 3.4, sec 3.10.7.4 Table 6) ----------

// The four rows of Table 6, each driven at its edges.
void test_the_four_acceptability_cases_of_table_6(void)
{
    // Row 1: SEG.LEN 0, RCV.WND 0 - "SEG.SEQ = RCV.NXT"
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 0u);
    seg(work_a, 500u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    seg(work_a, 501u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);

    // Row 2: SEG.LEN 0, RCV.WND > 0 - "RCV.NXT =< SEG.SEQ < RCV.NXT+RCV.WND"
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 100u);
    seg(work_a, 500u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    seg(work_a, 599u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    seg(work_a, 600u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    seg(work_a, 499u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);

    // Row 3: SEG.LEN > 0, RCV.WND 0 - "not acceptable"
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 0u);
    seg(work_a, 500u, 100u, 1u, 1u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);

    // Row 4: SEG.LEN > 0, RCV.WND > 0 - either edge inside the window
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 100u);
    seg(work_a, 490u, 100u, 20u, 20u, (embed_u8)IDEMIP_TCP_ACK); // ends inside
    TcpIn.acceptable(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    seg(work_a, 590u, 100u, 20u, 20u, (embed_u8)IDEMIP_TCP_ACK); // begins inside
    TcpIn.acceptable(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    seg(work_a, 470u, 100u, 20u, 20u, (embed_u8)IDEMIP_TCP_ACK); // entirely behind
    TcpIn.acceptable(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    seg(work_a, 600u, 100u, 20u, 20u, (embed_u8)IDEMIP_TCP_ACK); // entirely ahead
    TcpIn.acceptable(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
}

// RFC 9293 sec 3.4: "all arithmetic dealing with sequence numbers must be performed modulo 2^32. This
// unsigned arithmetic preserves the relationship of sequence numbers as they cycle from 2^32 - 1 to 0
// again." A window straddling the wrap accepts what lies inside it on both sides.
void test_the_acceptability_test_holds_across_the_sequence_space_wrap(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 0xFFFFFF00u, 512u);
    seg(work_a, 0xFFFFFF00u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    seg(work_a, 0x00000010u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    seg(work_a, 0x00000100u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.acceptable(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
}

// RFC 9293 sec 3.10.7.4 first: "If an incoming segment is not acceptable, an acknowledgment should be
// sent in reply ... <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>".
void test_an_unacceptable_segment_draws_an_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    seg(work_a, 900u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(140u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
}

// RFC 9293: "(unless the RST bit is set, if so drop the segment and return)". An out-of-window reset draws
// nothing at all, which is also RFC 5961 sec 3.2 step 1.
// RFC 5961 sec 3.2: "In all other cases, where the SEQ-field does not match and is outside the window, the receiver
// MUST silently discard the segment."
void test_an_unacceptable_reset_is_dropped_without_an_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    seg(work_a, 900u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    // The same place with data and no reset draws an acknowledgment.
    seg(work_a, 900u, 140u, 1u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
}

// --- RFC 9293 sec 3.8.4, the keep-alive interval -------------------------------

// MUST-26 counts the interval from the last data or acknowledgment the connection received. An
// acceptable segment starts it again from now, and the probes with no answer go back to zero.
void test_an_acceptable_segment_starts_the_keep_alive_interval_again(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 100u);
    IO(work_a)->ctl.keep_idle_ms = 7200000u;
    IO(work_a)->ctl.keep_deadline = 300u;
    IO(work_a)->ctl.keep_cnt_sent = 4u;
    IO(work_a)->now_ms = 2000u;
    seg(work_a, 500u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_UINT32(2000u + 7200000u, IO(work_a)->ctl.keep_deadline);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.keep_cnt_sent);

    // The deadline that falls on the stopped value takes the next millisecond.
    IO(work_a)->now_ms = 0u - 7200000u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF + 1u, IO(work_a)->ctl.keep_deadline);
}

// A segment outside the window answers nothing about the peer's state, so the interval stays where it
// is. A connection with keep-alives off keeps no deadline at all.
void test_an_unacceptable_segment_or_keep_alives_off_leave_the_keep_alive_deadline(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 100u);
    IO(work_a)->ctl.keep_idle_ms = 7200000u;
    IO(work_a)->ctl.keep_deadline = 300u;
    IO(work_a)->ctl.keep_cnt_sent = 4u;
    IO(work_a)->now_ms = 2000u;
    seg(work_a, 900u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->ctl.keep_deadline);
    TEST_ASSERT_EQUAL_UINT8(4u, IO(work_a)->ctl.keep_cnt_sent);

    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 100u);
    IO(work_a)->now_ms = 2000u;
    seg(work_a, 500u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.keep_deadline);
}

// --- RFC 9293 sec 3.8.6.3, the delayed acknowledgment --------------------------

// An established connection with a delay of 200 milliseconds, at 3000 milliseconds.
static void delack_conn(embed_u8 *w)
{
    conn(w, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 1000u);
    IO(w)->ctl.delack_ms = 200u;
    IO(w)->ctl.last_ack_sent = 500u;
    IO(w)->now_ms = 3000u;
}

// SHLD-18 delays the acknowledgment of the first in-order segment, and MUST-40 keeps the delay below
// 500 milliseconds. No acknowledgment goes, and Last.ACK.sent of RFC 7323 sec 4.3 stays where it was.
//
// RFC 5681 sec 4.2: "The delayed ACK algorithm specified in [RFC1122] SHOULD be used by a TCP receiver."
// RFC 5681 sec 4.2: "a TCP receiver MUST NOT excessively delay acknowledgments."
// RFC 5681 sec 4.2: "MUST be generated within 500 ms of the arrival of the first unacknowledged packet."
// RFC 5681 sec 4.2: "an ACK MUST NOT be delayed for more than 500 ms waiting on a second full-sized segment to arrive."
//
// RFC 3465 sec 3.2: "Furthermore, a receiver MUST NOT withhold an ACK for more than 500 ms."
void test_the_first_in_order_segment_waits_for_the_delayed_acknowledgment(void)
{
    delack_conn(work_a);
    seg(work_a, 500u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK, "the first segment got no delay");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELACK);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.ack_segs);
    TEST_ASSERT_EQUAL_UINT32(3200u, IO(work_a)->ctl.ack_deadline);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->ctl.last_ack_sent);
}

// SHLD-19: "An ACK SHOULD be generated for at least every second full-sized segment". The second
// segment takes the acknowledgment at once, and no delayed acknowledgment waits after it.
//
// RFC 5681 sec 4.2: "an ACK SHOULD be generated for at least every second full-sized segment,"
//
// RFC 3465 sec 3.2: "However, a receiver SHOULD send an ACK for every second full-sized segment that arrives."
void test_the_second_in_order_segment_takes_the_acknowledgment_at_once(void)
{
    delack_conn(work_a);
    seg(work_a, 500u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    seg(work_a, 504u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELACK);
    TEST_ASSERT_EQUAL_UINT32(508u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.ack_segs);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.ack_deadline);
    TEST_ASSERT_EQUAL_UINT32(508u, IO(work_a)->ctl.last_ack_sent);
}

// RFC 5681 sec 4.2: "the receiver SHOULD send an immediate duplicate ACK when it receives a data
// segment above a gap in the sequence space", and "an immediate ACK when it receives a data segment
// that fills in all or part of a gap in the sequence space."
//
// RFC 5681 sec 3.2: "A TCP receiver SHOULD send an immediate duplicate ACK when an out- of-order segment arrives."
// RFC 5681 sec 3.2: "a TCP receiver SHOULD send an immediate ACK when the incoming segment fills in all or part of a
// gap in the sequence space."
//
// RFC 6582 sec 5: "Out-of-order data segments SHOULD be acknowledged immediately, in order to accelerate loss recovery"
void test_a_segment_above_a_gap_or_into_a_gap_takes_the_acknowledgment_at_once(void)
{
    delack_conn(work_a);
    seg(work_a, 520u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_HOLD);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK, "a segment above the gap waited");
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);

    delack_conn(work_a);
    IO(work_a)->held = EMBED_TRUE;
    seg(work_a, 500u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK, "a segment into the gap waited");
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELACK);
}

// A deadline that falls on the value of a stopped timer takes the next millisecond, so the timer
// still runs.
void test_a_delayed_acknowledgment_deadline_on_the_stopped_value_takes_the_next_millisecond(void)
{
    delack_conn(work_a);
    IO(work_a)->now_ms = 0u - 200u;
    seg(work_a, 500u, 100u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF + 1u, IO(work_a)->ctl.ack_deadline);
}

// --- RFC 5961 sec 3, the blind reset attack using the RST bit -----------------

// RFC 5961 sec 3.2 step 3: "If the RST bit is set and the sequence number does not exactly match the
// next expected sequence value, yet is within the current receive window (RCV.NXT < SEG.SEQ <
// RCV.NXT+RCV.WND), TCP MUST send an acknowledgment (challenge ACK): <SEQ=SND.NXT><ACK=RCV.NXT>
// <CTL=ACK>. After sending the challenge ACK, TCP MUST drop the unacceptable segment and stop
// processing the incoming packet further."
//
// Remove that step and this connection is torn down by a reset whose sequence number was guessed
// rather than known, which is the blind reset attack of sec 3.1 and CVE-2004-0230.
// RFC 9293 sec 3.10.7.4: "TCP endpoints MUST send an acknowledgment (challenge ACK)", and "TCP endpoints MUST drop the
// unacceptable segment and stop processing the incoming packet further".
void test_an_in_window_reset_that_is_not_rcv_nxt_draws_a_challenge_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    seg(work_a, 550u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE,
                             "an in-window reset that is not RCV.NXT must draw RFC 5961 sec 3.2's challenge ACK");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(140u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state,
                                  "a guessed in-window reset must not tear the connection down");
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
}

// RFC 5961 sec 3.2 step 2: "If the RST bit is set and the sequence number exactly matches the next
// expected sequence number (RCV.NXT), then TCP MUST reset the connection."
// RFC 9293 MUST-12: the application hears of an abort.
// RFC 9293 sec 3.10.7.4: "TCP endpoints MUST reset the connection in the manner prescribed below".
// RFC 5961 sec 3.2: "implementations SHOULD implement the following steps in place of those specified in [RFC0793]".
// RFC 5961 sec 4.2: "Upon receipt of a valid RST, the local TCP endpoint MUST terminate its connection."
void test_a_reset_at_rcv_nxt_resets_the_connection(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    seg(work_a, 500u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RESET);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_FLUSH);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
}

// RFC 9293 sec 3.5.3 SHLD-2: "TCP implementations SHOULD allow a received RST segment to include data". The data goes
// to nobody, draws no acknowledgment and moves no window, and a shut window does not stop the reset.
void test_a_reset_that_carries_data_resets_the_connection(void)
{
    static const embed_u32 windows[] = {100u, 4u, 0u};
    for (embed_word i = 0u; i < EMBED_SIZEOF(windows) / EMBED_SIZEOF(windows[0]); i++)
    {
        conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, windows[i]);
        seg(work_a, 500u, 100u, 12u, 12u, (embed_u8)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK));
        TcpIn.segment(work_a);
        TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
        TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_RESET | IDEMIP_TCP_IN_ACT_DELETE | IDEMIP_TCP_IN_ACT_FLUSH,
                                IO(work_a)->res.act);
        TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.rcv_nxt);
    }
    // The answer to a SYN can carry data too.
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 0u, 101u, 12u, 12u, (embed_u8)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & (IDEMIP_TCP_IN_ACT_TEXT | IDEMIP_TCP_IN_ACT_ACK));
}

// RFC 9293 sec 3.10.7.4 second groups FIN-WAIT-1, FIN-WAIT-2 and CLOSE-WAIT with ESTABLISHED: "any
// outstanding RECEIVEs and SEND should receive 'reset' responses ... Enter the CLOSED state, delete
// the TCB, and return."
void test_a_reset_in_fin_wait_2_resets_the_user(void)
{
    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_2, 140u, 140u, 500u, 100u);
    seg(work_a, 500u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RESET);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_FLUSH);
}

// The CLOSING / LAST-ACK / TIME-WAIT arm carries no user signal: "If the RST bit is set, then enter
// the CLOSED state, delete the TCB, and return."
void test_a_reset_in_closing_and_last_ack_closes_without_a_user_signal(void)
{
    conn(work_a, IDEMIP_TCP_STATE_CLOSING, 140u, 141u, 500u, 100u);
    seg(work_a, 500u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_FLUSH);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RESET,
                              "the CLOSING arm names no 'connection reset' signal");

    conn(work_a, IDEMIP_TCP_STATE_LAST_ACK, 140u, 141u, 500u, 100u);
    seg(work_a, 500u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RESET);
}

// RFC 5961 sec 3.2 step 1: "If the RST bit is set and the sequence number is outside the current
// receive window, silently drop the segment." Not even a challenge ACK goes out, so the exchange sec
// 10 warns about cannot be provoked from outside the window.
// RFC 5961 sec 3.2: "In all other cases, where the SEQ-field does not match and is outside the window, the receiver
// MUST silently discard the segment."
void test_a_reset_outside_the_window_is_silently_dropped(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    seg(work_a, 700u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
}

// RFC 9293 sec 3.10.7.4 second, SYN-RECEIVED: "If this connection was initiated with a passive OPEN
// (i.e., came from the LISTEN state), then return this connection to LISTEN state and return."
void test_a_reset_in_syn_received_from_a_passive_open_returns_to_listen(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 300u, 301u, 101u, 4096u);
    IO(work_a)->listener = 2u;
    seg(work_a, 101u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_LISTEN, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_LISTEN);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_FLUSH);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
}

// "If this connection was initiated with an active OPEN (i.e., came from SYN-SENT state), then the
// connection was refused ... enter the CLOSED state and delete the TCB, and return."
void test_a_reset_in_syn_received_from_an_active_open_refuses_the_connection(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 300u, 301u, 101u, 4096u);
    seg(work_a, 101u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_REFUSED);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
}

// RFC 9293 sec 3.9.2.2 SHLD-26: a hard ICMP error aborts the connection. Each state ends as it does on a reset, and
// nothing goes out. CLOSED and LISTEN have no connection.
void test_an_abort_ends_each_state_as_a_reset_does(void)
{
    static const embed_u32 gone = IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_DELETE;
    static const struct
    {
        IdemIpTcpState from;
        embed_u16 listener;
        IdemIpTcpState to;
        embed_u32 act;
    } cases[] = {
        {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_PCB_NONE, IDEMIP_TCP_STATE_CLOSED, gone | IDEMIP_TCP_IN_ACT_RESET},
        {IDEMIP_TCP_STATE_SYN_RECEIVED, IDEMIP_TCP_PCB_NONE, IDEMIP_TCP_STATE_CLOSED, gone | IDEMIP_TCP_IN_ACT_REFUSED},
        {IDEMIP_TCP_STATE_SYN_RECEIVED, 1u, IDEMIP_TCP_STATE_LISTEN,
         IDEMIP_TCP_IN_ACT_FLUSH | IDEMIP_TCP_IN_ACT_LISTEN},
        {IDEMIP_TCP_STATE_ESTABLISHED, 1u, IDEMIP_TCP_STATE_CLOSED, gone | IDEMIP_TCP_IN_ACT_RESET},
        {IDEMIP_TCP_STATE_FIN_WAIT_1, 1u, IDEMIP_TCP_STATE_CLOSED, gone | IDEMIP_TCP_IN_ACT_RESET},
        {IDEMIP_TCP_STATE_FIN_WAIT_2, 1u, IDEMIP_TCP_STATE_CLOSED, gone | IDEMIP_TCP_IN_ACT_RESET},
        {IDEMIP_TCP_STATE_CLOSE_WAIT, 1u, IDEMIP_TCP_STATE_CLOSED, gone | IDEMIP_TCP_IN_ACT_RESET},
        {IDEMIP_TCP_STATE_CLOSING, 1u, IDEMIP_TCP_STATE_CLOSED, gone},
        {IDEMIP_TCP_STATE_LAST_ACK, 1u, IDEMIP_TCP_STATE_CLOSED, gone},
        {IDEMIP_TCP_STATE_TIME_WAIT, 1u, IDEMIP_TCP_STATE_CLOSED, gone},
    };
    for (embed_word i = 0u; i < EMBED_SIZEOF(cases) / EMBED_SIZEOF(cases[0]); i++)
    {
        conn(work_a, cases[i].from, 300u, 301u, 101u, 4096u);
        IO(work_a)->listener = cases[i].listener;
        TcpIn.abort(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_INT((int)cases[i].to, (int)IO(work_a)->state);
        TEST_ASSERT_EQUAL_HEX32(cases[i].act, IO(work_a)->res.act);
    }
    static const IdemIpTcpState none[] = {IDEMIP_TCP_STATE_CLOSED, IDEMIP_TCP_STATE_LISTEN,
                                          (IdemIpTcpState)(IDEMIP_TCP_STATE_TIME_WAIT + 1)};
    for (embed_word i = 0u; i < EMBED_SIZEOF(none) / EMBED_SIZEOF(none[0]); i++)
    {
        conn(work_a, none[i], 300u, 301u, 101u, 4096u);
        TcpIn.abort(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
        TEST_ASSERT_EQUAL_HEX32(0u, IO(work_a)->res.act);
    }
}

// --- RFC 5961 sec 4, the blind reset attack using the SYN bit ------------------

// RFC 5961 sec 4.2: "If the SYN bit is set, irrespective of the sequence number, TCP MUST send an ACK
// (also referred to as challenge ACK) to the remote peer ... After sending the acknowledgment, TCP
// MUST drop the unacceptable segment and stop processing further."
//
// Remove the challenge and the RFC 793 behavior sec 4.2 replaces takes over: an in-window SYN is
// answered with a reset, which is the tear-down sec 4.1 describes an attacker reaching by guessing.
// RFC 9293 sec 3.10.7.4: "TCP endpoints MUST send a 'challenge ACK' to the remote peer", and "TCP implementations MUST
// drop the unacceptable segment and stop processing further".
void test_a_syn_in_a_synchronized_state_draws_a_challenge_ack_not_a_reset(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    seg(work_a, 550u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE,
                             "an in-window SYN must draw RFC 5961 sec 4.2's challenge ACK");
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST,
                              "RFC 5961 sec 4.2 replaces the RFC 793 reset with a challenge ACK");
    TEST_ASSERT_EQUAL_UINT32(140u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
}

// "irrespective of the sequence number": a SYN outside the window is challenged too.
// RFC 5961 sec 4.2: "the handling of the SYN in the synchronized state SHOULD be performed as follows".
void test_a_syn_outside_the_window_draws_a_challenge_ack_too(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    seg(work_a, 9000u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
}

// RFC 9293 sec 3.10.7.4 fourth, SYN-RECEIVED: "If the connection was initiated with a passive OPEN,
// then return this connection to the LISTEN state and return."
void test_a_syn_in_syn_received_from_a_passive_open_returns_to_listen(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 300u, 301u, 101u, 4096u);
    IO(work_a)->listener = 0u;
    seg(work_a, 101u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_LISTEN, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_LISTEN);
}

// That bullet sits under sec 3.10.7.4 fourth, and RFC 9293 sec 3.10.7.4 first stops an unacceptable segment
// before that step is reached: "After sending the acknowledgment, drop the unacceptable segment and
// return." RFC 5961 sec 4.2's "irrespective of the sequence number" is written for the synchronized
// states, which SYN-RECEIVED is not, so a SYN outside the window draws the challenge and leaves the
// half-open connection standing. Without the window test, an off-path attacker who knows only the
// four-tuple tears down a pending passive open with one packet.
void test_a_syn_outside_the_window_does_not_return_syn_received_to_listen(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 300u, 301u, 101u, 4096u);
    IO(work_a)->listener = 0u;
    seg(work_a, 90000u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.acceptable, "the segment under test must be out of window");
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state,
                                  "a blind SYN tore down a half-open connection");
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_LISTEN,
                              "a blind SYN returned a passive open to LISTEN");
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE,
                             "an out-of-window SYN must draw RFC 5961 sec 4.2's challenge ACK");
}

// RFC 9293: "SYN-RECEIVED STATE: If the connection was initiated with a passive OPEN, then return this
// connection to the LISTEN state and return. Otherwise, handle per the directions for synchronized
// states below." A connection that reached SYN-RECEIVED through sec 3.10.7.3's simultaneous open has
// no listener to return to, so the SYN takes RFC 5961 sec 4.2's challenge like any other.
void test_a_syn_in_syn_received_from_an_active_open_draws_a_challenge_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 100u, 101u, 301u, 4096u);
    IO(work_a)->listener = IDEMIP_TCP_PCB_NONE;
    seg(work_a, 301u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state,
                                  "an active open has no LISTEN to return to");
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE, "the synchronized-state rule applies");
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_LISTEN);
}

// RFC 5961 sec 7: "in any 5 second window, no more than 10 challenge ACKs should be sent" and "no
// timer is needed to implement the above mechanism, instead a timestamp and a counter can be used."
// RFC 5961 sec 7: "The time limit SHOULD be tunable to help timeout brute force attacks faster than a potential
// legitimate flood of RSTs."
void test_the_challenge_ack_throttle_bounds_them_per_window(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    unsigned sent = 0;
    for (unsigned i = 0; i < IDEMIP_TCP_CHALLENGE_ACKS + 4u; i++)
    {
        IO(work_a)->now_ms = 1u;
        seg(work_a, 550u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
        TcpIn.segment(work_a);
        TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE);
        if (IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK)
        {
            sent++;
        }
        else
        {
            TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_THROTTLED);
        }
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_CHALLENGE_ACKS, sent);

    // The window moves on and the count starts over.
    IO(work_a)->now_ms = 1u + IDEMIP_TCP_CHALLENGE_WINDOW_MS;
    seg(work_a, 550u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_THROTTLED);
}

// RFC 5961 erratum 4772: the count is one connection's. A connection that has none left takes nothing from another one,
// and so shows nothing of it (CVE-2016-5696). The two share the borrow of tcp_in, as they do under dispatch.
void test_one_connection_does_not_use_up_the_challenges_of_another(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    IO(work_a)->now_ms = 1u;
    for (unsigned i = 0; i < IDEMIP_TCP_CHALLENGE_ACKS + 1u; i++)
    {
        seg(work_a, 550u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
        TcpIn.segment(work_a);
    }
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_THROTTLED);
    const TcpPcbCtl spent = IO(work_a)->ctl;

    IO(work_a)->ctl = (TcpPcbCtl){0};
    IO(work_a)->ctl.max_snd_wnd = 4096u;
    IO(work_a)->vars.rcv_nxt = 7500u;
    seg(work_a, 7550u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK,
                             "the challenges of one connection came out of the count of another");
    TEST_ASSERT_EQUAL_UINT32(1u, IO(work_a)->ctl.challenges);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_CHALLENGE_ACKS, spent.challenges);
}

// --- RFC 5961 sec 5, the blind data injection attack --------------------------

// RFC 5961 sec 5.2: "The ACK value is considered acceptable only if it is in the range of
// ((SND.UNA - MAX.SND.WND) <= SEG.ACK <= SND.NXT). All incoming segments whose ACK value doesn't
// satisfy the above condition MUST be discarded and an ACK sent back." RFC 9293 sec 3.10.7.4 has the same text.
//
// Remove that range and RFC 793's own rule takes over, under which "the ACK value of any data segment
// is considered valid as long as it does not acknowledge data ahead of the next segment to send"
// (sec 5.1), so an attacker has to guess only the sequence number and the data lands in the window.
// RFC 5961 sec 5.2: "TCP stacks that implement this mitigation MUST add an additional input check to any incoming
// segment."
void test_an_ack_outside_the_max_snd_wnd_range_is_discarded_and_acknowledged(void)
{
    static const char *why = "RFC 5961 sec 5.2's ACK range must reject an ACK below SND.UNA - MAX.SND.WND";
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100000u, 100000u, 500u, 1000u);
    IO(work_a)->ctl.max_snd_wnd = 4096u;
    seg(work_a, 500u, 100000u - 4097u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK, why);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT, why);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(500u, IO(work_a)->vars.rcv_nxt, why);
}

// The other edge of the same range: an ACK exactly at SND.UNA - MAX.SND.WND is inside it, and the
// segment is processed.
void test_an_ack_inside_the_max_snd_wnd_range_is_processed(void)
{
    static const embed_u8 data[4] = {1u, 2u, 3u, 4u};
    (void)data;
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100000u, 100000u, 500u, 1000u);
    IO(work_a)->ctl.max_snd_wnd = 4096u;
    seg(work_a, 500u, 100000u - 4096u, 4u, 4u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(504u, IO(work_a)->vars.rcv_nxt);
}

// RFC 5961 sec 5.2: "A new state variable MAX.SND.WND is defined as the largest window that the local
// sender has ever received from its peer." It rises with the windows this connection took and never
// falls back.
void test_max_snd_wnd_keeps_the_largest_window_ever_received(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 1000u);
    IO(work_a)->ctl.max_snd_wnd = 0u;
    seg(work_a, 500u, 120u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.wnd = 8000u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(8000u, IO(work_a)->ctl.max_snd_wnd);
    TEST_ASSERT_EQUAL_UINT32(8000u, IO(work_a)->vars.snd_wnd);

    seg(work_a, 501u, 130u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.wnd = 2000u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->vars.snd_wnd);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(8000u, IO(work_a)->ctl.max_snd_wnd,
                                     "MAX.SND.WND is the largest window ever received, so it does not fall back");
}

// --- RFC 7323 sec 5.3, PAWS ---------------------------------------------------

// One synchronized connection with Snd.TS.OK on and TS.Recent held, plus the arriving segment's
// Timestamps option, which TcpIn.parse would otherwise have read into io->opts.
static void paws(embed_u8 *w, embed_u32 ts_recent, embed_u32 ts_recent_ms, embed_u32 tsval, embed_u32 now_ms)
{
    IO(w)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_TS_OK;
    IO(w)->ctl.ts_recent = ts_recent;
    IO(w)->ctl.ts_recent_ms = ts_recent_ms;
    IO(w)->ctl.last_ack_sent = IO(w)->vars.rcv_nxt;
    IO(w)->opts.present = (embed_u8)IDEMIP_TCP_IN_OPT_TS;
    IO(w)->opts.tsval = tsval;
    IO(w)->now_ms = now_ms;
}

// RFC 7323 sec 5.3 R1: "If there is a Timestamps option in the arriving segment, SEG.TSval < TS.Recent, TS.Recent is
// valid ..., and if the RST bit is not set, then treat the arriving segment as not acceptable: Send
// an acknowledgment in reply as specified in Section 3.9 of [RFC0793], page 69, and drop the
// segment." sec 5.3 puts this ahead of Table 6, which would have taken the segment.
//
// RFC 7323 sec 3.2: "A TCP MUST NOT abort a TCP connection because any segment lacks an expected TSopt."
// RFC 7323 sec 3.2: "If a TSopt is received on a connection where TSopt was not negotiated in the initial three-way
// handshake, the TSopt MUST be ignored and the packet processed normally."
// RFC 7323 sec 5.3: "the following processing MUST be performed on all incoming segments for a synchronized
// connection."
// RFC 7323 sec 5.3: "the timestamp MUST be checked only when a segment first arrives at the receiver,"
void test_a_timestamp_behind_ts_recent_is_rejected_before_the_acceptability_test(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 1000u, 8999u, 2000u);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK, "R1 sends an acknowledgment in reply");
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT, "R1 drops the segment");
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(9000u, IO(work_a)->ctl.ts_recent, "a rejected segment does not update TS.Recent");
}

// sec 5.2's comparison is modular: "s < t if 0 < (t - s) < 2^31, computed in unsigned 32-bit
// arithmetic", so a TSval just past the wrap is ahead of a TS.Recent just before it.
void test_the_paws_comparison_is_modular(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 0xFFFFFFF0u, 1000u, 0x00000010u, 2000u);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS, "0x10 is ahead of 0xFFFFFFF0 modulo 2^32");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(0x00000010u, IO(work_a)->ctl.ts_recent);
}

// sec 5.2 defines the comparison as "s < t if 0 < (t - s) < 2^31", so a segment repeating the
// timestamp already recorded is not behind TS.Recent and R1 does not reject it. R2's "SEG.TSval >=
// TS.Recent" takes the equal case, which is the same value written back.
void test_a_timestamp_equal_to_ts_recent_is_not_behind_it(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 1000u, 9000u, 2000u);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS,
                              "the comparison is strict: a repeated timestamp is not less than TS.Recent");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(9000u, IO(work_a)->ctl.ts_recent);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2000u, IO(work_a)->ctl.ts_recent_ms, "R2 records it, so the idle clock restarts");
}

// R1 exempts the RST: "and if the RST bit is not set". sec 5.2 adds "When an <RST> segment is
// received, it MUST NOT be subjected to the PAWS check by verifying an acceptable value in SEG.TSval,
// and information from the Timestamps option MUST NOT be used to update connection state information."
void test_a_reset_is_not_subjected_to_the_paws_check(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    paws(work_a, 9000u, 1000u, 1u, 2000u);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state, "the reset still lands");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(9000u, IO(work_a)->ctl.ts_recent,
                                     "a reset's Timestamps option does not update connection state");
}

// R3: "If an arriving segment satisfies SEG.TSval >= TS.Recent and SEG.SEQ <= Last.ACK.sent, then
// record its timestamp in TS.Recent."
//
// RFC 7323 sec 3.2: "The exact rules on which TSval MUST be echoed are given in Section 4.3."
// RFC 7323 sec 4.3: "when delayed ACKs are in use, the receiver SHOULD reply with the TSval field from the earliest
// unacknowledged segment."
// RFC 7323 sec 4.3: "An <ACK> for an out-of-order segment SHOULD, therefore, contain the timestamp from the most recent
// segment that advanced RCV.NXT."
// RFC 7323 sec 4.3: "the timestamp from the latest segment (which filled the hole) MUST be echoed."
// RFC 7323 sec 5.2: "The choice of incoming timestamps to be saved for this comparison MUST guarantee a value that is
// monotonically non-decreasing."
void test_ts_recent_takes_a_forward_timestamp_at_or_behind_last_ack_sent(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 1000u, 9001u, 2000u);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(9001u, IO(work_a)->ctl.ts_recent);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2000u, IO(work_a)->ctl.ts_recent_ms, "sec 5.5's idle clock restarts with it");

    // A segment past Last.ACK.sent leaves TS.Recent alone, so the value stays monotonically
    // non-decreasing over the left window edge.
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 600u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 1000u, 9001u, 2000u);
    IO(work_a)->ctl.last_ack_sent = 500u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(9000u, IO(work_a)->ctl.ts_recent, "SEG.SEQ is past Last.ACK.sent");
}

// sec 5.5: "an implementation of PAWS include a mechanism to 'invalidate' the TS.Recent value when a
// connection is idle for more than 24 days ... If TS.Recent is found to be invalid, then the segment
// is accepted, regardless of the failure of the timestamp check, and rule R3 updates TS.Recent with
// the TSval from the new segment."
void test_ts_recent_is_invalidated_after_24_days_idle(void)
{
    // One millisecond short of 24 days: TS.Recent still holds, so R1 rejects.
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 0u, 8999u, (embed_u32)IDEMIP_TCP_TS_RECENT_MAX_MS);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS);

    // One past it: TS.Recent is invalid, the segment is accepted and R3 takes the new TSval.
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 0u, 8999u, (embed_u32)IDEMIP_TCP_TS_RECENT_MAX_MS + 1u);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(8999u, IO(work_a)->ctl.ts_recent);
}

// sec 5.3: "If the PAWS algorithm is used". With Snd.TS.OK clear, the check does not run at all.
//
// RFC 7323 sec 3.2: "If a TSopt is received on a connection where TSopt was not negotiated in the initial three-way
// handshake, the TSopt MUST be ignored and the packet processed normally."
void test_paws_does_not_run_without_snd_ts_ok(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 1000u, 8999u, 2000u);
    IO(work_a)->ctl.flags &= (embed_u16) ~(embed_u16)IDEMIP_TCP_CTL_TS_OK;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(9000u, IO(work_a)->ctl.ts_recent);
}

// RFC 7323 sec 3.2, once the two ends agreed on the option: "If a non-<RST> segment is received without a TSopt, a TCP
// SHOULD silently drop the segment. A TCP MUST NOT abort a TCP connection because any segment lacks an expected TSopt."
//
// RFC 7323 sec 3.2: "A TCP MUST NOT abort a TCP connection because any segment lacks an expected TSopt."
void test_a_segment_without_the_timestamps_option_is_silently_dropped(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 200u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_FIN));
    paws(work_a, 9000u, 1000u, 9001u, 2000u);
    IO(work_a)->opts.present = 0u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.act, "the drop is silent");
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->vars.snd_una);

    // "non-<RST>": a reset needs no option.
    seg(work_a, 500u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
}

// RFC 5961 sec 4.2: "If the SYN bit is set, irrespective of the sequence number, TCP MUST send an ACK". A peer that
// restarted sends a SYN that can lack the option, and this ACK shows it the old connection.
void test_a_syn_without_the_timestamps_option_still_draws_the_challenge(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 70000u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    paws(work_a, 9000u, 1000u, 9001u, 2000u);
    IO(work_a)->opts.present = 0u;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
}

// RFC 7323 sec 5.3 has R2, "If the segment is outside the window, reject it", ahead of R3, which saves the timestamp.
// With R3 first, one forged segment behind the window puts TS.Recent ahead of the peer, and R1 then drops each segment
// of the peer (CVE-2005-0356).
void test_a_segment_outside_the_window_does_not_move_ts_recent(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u - 0x10000000u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 1000u, 9000u + 0x7FFFFFFFu, 2000u);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(9000u, IO(work_a)->ctl.ts_recent, "a forged segment moved TS.Recent");
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.ts_recent_ms);

    // The peer's own next segment is still good.
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->opts.tsval = 9001u;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(9001u, IO(work_a)->ctl.ts_recent);
}

// The same with a TS.Recent that sec 5.5 has as invalid: "rule R3 updates TS.Recent with the TSval from the new
// segment", and R3 comes after R2 there too.
void test_a_segment_outside_the_window_does_not_replace_an_invalid_ts_recent(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 400u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 0u, 8999u, (embed_u32)IDEMIP_TCP_TS_RECENT_MAX_MS + 1u);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PAWS);
    TEST_ASSERT_EQUAL_UINT32(9000u, IO(work_a)->ctl.ts_recent);
}

// RFC 5961 sec 5.2: "All incoming segments whose ACK value doesn't satisfy the above condition MUST be discarded and an
// ACK sent back." A discarded segment moves no timestamp, starts no keep-alive interval, and gives no CE mark.
void test_a_segment_with_a_bad_ack_changes_no_state(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 201u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    paws(work_a, 9000u, 1000u, 9500u, 2000u);
    IO(work_a)->ctl.flags |= (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_CE;
    IO(work_a)->ctl.keep_idle_ms = 7200000u;
    IO(work_a)->ctl.keep_deadline = 5000u;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(9000u, IO(work_a)->ctl.ts_recent);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.keep_deadline);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) == 0u);
}

// RFC 7323 sec 5.2, on a reset: "information from the Timestamps option MUST NOT be used to update connection state
// information." This one is behind the window with a newer TSval, so the connection stays.
//
// RFC 7323 sec 5.2: "When an <RST> segment is received, it MUST NOT be subjected to the PAWS check by verifying an
// acceptable value in SEG.TSval, and information from the Timestamps option MUST NOT be used to update connection state
// information."
void test_a_reset_that_is_dropped_does_not_move_ts_recent(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 490u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    paws(work_a, 9000u, 1000u, 9500u, 2000u);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(9000u, IO(work_a)->ctl.ts_recent);
}

// RFC 7323 sec 4.3: "Last.ACK.sent holds the ACK field from the last segment sent", which is what
// the acknowledgment this module forms carries.
void test_last_ack_sent_follows_the_acknowledgment_that_goes_out(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(540u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT32(540u, IO(work_a)->ctl.last_ack_sent);

    // RFC 7323 Appendix A, the SYN,ACK of the fourth check: "Last.ACK.sent is set to RCV.NXT."
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->ctl.last_ack_sent);
}

// --- RFC 9293 sec 3.4 MUST-66, a zero receive window --------------------------

// "A TCP receiver MUST process the RST and URG fields of all incoming segments, even when the
// receive window is zero (MUST-66)." Table 6 row 3 refuses every SEG.LEN > 0 segment while RCV.WND
// is zero, so a zero-window probe carrying urgent data reaches only the unacceptable branch.
void test_the_urg_field_of_a_zero_window_probe_is_processed(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 1000u, 0u);
    IO(work_a)->vars.rcv_up = 1000u;
    seg(work_a, 1000u, 100u, 1u, 1u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 1u;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.acceptable, "Table 6 row 3 refuses a data segment with RCV.WND zero");
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT,
                             "MUST-66 processes the URG field even when the receive window is zero");
    TEST_ASSERT_EQUAL_UINT32(1001u, IO(work_a)->vars.rcv_up);
    // "If an incoming segment is not acceptable, an acknowledgment should be sent in reply."
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1000u, IO(work_a)->vars.rcv_nxt, "no octet is taken into a zero window");
}

// The other half of MUST-66, the RST field, at SEG.SEQ == RCV.NXT with the window shut.
void test_the_rst_field_of_a_zero_window_segment_is_processed(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 1000u, 0u);
    seg(work_a, 1000u, 100u, 1u, 1u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_RST));
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state,
                                  "MUST-66 processes the RST field even when the receive window is zero");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RESET);
}

// sec 3.10.7.4 first: "If the RCV.WND is zero, no segments will be acceptable, but special allowance
// should be made to accept valid ACKs, URGs, and RSTs", and sec 3.4: "it is possible for a TCP
// implementation to maintain a zero receive window while transmitting data and receiving ACKs."
void test_the_ack_riding_a_zero_window_probe_advances_snd_una(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 5000u, 6000u, 1000u, 0u);
    seg(work_a, 1000u, 6000u, 1u, 1u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACKED);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(6000u, IO(work_a)->vars.snd_una,
                                     "the ACK a zero-window probe carries still drains the retransmission queue");
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->res.acked);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
}

// The allowance is for "valid ACKs". A segment at a sequence number that the peer cannot send from has no valid one,
// although its SEG.ACK is good. Its SEG.SEQ in SND.WL1 would make each later window update of the peer look old.
void test_a_shut_window_takes_no_ack_from_another_sequence_number(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 5000u, 6000u, 1000u, 0u);
    IO(work_a)->vars.snd_wl1 = 1000u;
    IO(work_a)->vars.rcv_up = 1000u;
    seg(work_a, 0x40000000u, 6000u, 0u, 0u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.wnd = 0u;
    IO(work_a)->seg.up = 9u;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & (IDEMIP_TCP_IN_ACT_ACKED | IDEMIP_TCP_IN_ACT_WND));
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT, "a pointer past the window signalled");
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32(4096u, IO(work_a)->vars.snd_wnd);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->vars.snd_wl1);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);

    // After a probe of one octet, the SND.NXT of the peer is one past RCV.NXT, and its acknowledgments come from there.
    seg(work_a, 1001u, 6000u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACKED);
    TEST_ASSERT_EQUAL_UINT32(6000u, IO(work_a)->vars.snd_una);
}

// MUST-66 has the URG field of a refused segment processed, and RFC 5961 sec 5.2 has a segment with a bad ACK
// discarded. An old segment with a good ACK can still move RCV.UP, and one with a bad ACK or none cannot.
void test_the_urg_field_of_a_refused_segment_needs_a_good_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 1000u, 500u);
    IO(work_a)->vars.rcv_up = 1000u;
    seg(work_a, 900u, 201u, 10u, 10u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 200u;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);

    IO(work_a)->seg.flags = (embed_u8)IDEMIP_TCP_URG;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->vars.rcv_up);

    IO(work_a)->seg.flags = (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG);
    IO(work_a)->seg.ack = 100u;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT);
    TEST_ASSERT_EQUAL_UINT32(1100u, IO(work_a)->vars.rcv_up);
}

// RFC 5961 sec 7: "An implementation SHOULD include an ACK throttling mechanism to be conservative." Two ends that
// refuse the acknowledgments of each other answer each one with another. The count stops that, and a segment with data
// or a FIN still gets its answer each time.
void test_the_answers_to_refused_acknowledgments_are_counted(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 500u, 100u);
    IO(work_a)->now_ms = 1u;
    unsigned sent = 0u;
    for (unsigned i = 0u; i < IDEMIP_TCP_CHALLENGE_ACKS + 4u; i++)
    {
        seg(work_a, 9000u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
        TcpIn.segment(work_a);
        TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CHALLENGE);
        const embed_u32 both = IO(work_a)->res.act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_THROTTLED);
        TEST_ASSERT_TRUE(both == IDEMIP_TCP_IN_ACT_ACK || both == IDEMIP_TCP_IN_ACT_THROTTLED);
        sent += (both == IDEMIP_TCP_IN_ACT_ACK) ? 1u : 0u;
    }
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_CHALLENGE_ACKS, sent);

    seg(work_a, 9000u, 100u, 5u, 5u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    seg(work_a, 9000u, 100u, 1u, 0u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_FIN));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
}

// The fifth check's own replies stand. sec 3.10.7.4 fifth, TIME-WAIT: "The only thing that can arrive
// in this state is a retransmission of the remote FIN. Acknowledge it, and restart the 2 MSL
// timeout." The retransmitted FIN sits behind RCV.NXT, so Table 6 refuses it.
void test_a_retransmitted_fin_reaching_a_shut_window_in_time_wait_restarts_the_2msl(void)
{
    conn(work_a, IDEMIP_TCP_STATE_TIME_WAIT, 101u, 101u, 301u, 0u);
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);
}

// sec 3.10.7.4 fifth, SYN-RECEIVED: "If the segment acknowledgment is not acceptable, form a reset
// segment <SEQ=SEG.ACK><CTL=RST> and send it." That reset is the reply, not the plain acknowledgment
// the unacceptable segment would otherwise draw.
void test_the_reset_the_fifth_check_forms_survives_the_unacceptable_branch(void)
{
    // SEG.ACK 200 is inside RFC 5961 sec 5.2's range, whose left edge is SND.UNA - MAX.SND.WND, and
    // outside sec 3.4's "acceptable ack" SND.UNA < SEG.ACK =< SND.NXT.
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 300u, 301u, 101u, 0u);
    seg(work_a, 101u, 200u, 1u, 1u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_RST, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_UINT32(200u, IO(work_a)->reply.seq);
}

// The allowance is sec 3.10.7.4 first's, which names the zero window. A segment refused for lying
// outside a window that is open draws the plain acknowledgment and nothing else.
void test_an_out_of_window_ack_with_an_open_window_does_not_advance_snd_una(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 5000u, 6000u, 1000u, 100u);
    seg(work_a, 9000u, 6000u, 1u, 1u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACKED);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->vars.snd_una);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
}

// --- RFC 9293 sec 3.10.7.4 second, the TIME-WAIT arm --------------------------

// RFC 9293 sec 3.10.7.4 second groups "CLOSING STATE / LAST-ACK STATE / TIME-WAIT STATE" under one
// rule: "If the RST bit is set, then enter the CLOSED state, delete the TCB, and return."
//
// RFC 5961 sec 3.2 is what keeps a blind RST off this path: step 2 takes the RST only when
// "the sequence number exactly matches the next expected sequence number (RCV.NXT)", and this
// segment matches, so the rule applies.
void test_a_reset_at_rcv_nxt_in_time_wait_closes_the_connection(void)
{
    conn(work_a, IDEMIP_TCP_STATE_TIME_WAIT, 101u, 101u, 301u, 4096u);
    seg(work_a, 301u, 101u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state,
                                  "sec 3.10.7.4 second's TIME-WAIT bullet enters the CLOSED state");
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE,
                             "sec 3.10.7.4 second's TIME-WAIT bullet deletes the TCB");
}

// RFC 5961 sec 3.2 step 3: a RST inside the window but not at RCV.NXT draws a challenge ACK and the
// TIME-WAIT state stands, so only the exact match above closes it.
void test_a_reset_inside_the_window_in_time_wait_draws_a_challenge_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_TIME_WAIT, 101u, 101u, 301u, 4096u);
    seg(work_a, 400u, 101u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state,
                                  "RFC 5961 sec 3.2 step 3 drops the segment instead of resetting");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);
}

// RFC 1337 Figure 1, the whole assassination, run as the figure prints it. Segments 1 through 5 are
// RFC 9293 sec 3.10.7.4 eighth ends with three states in a row: "Remain in the CLOSE-WAIT state",
// "Remain in the CLOSING state", "Remain in the LAST-ACK state". A retransmitted FIN is what puts a
// connection in front of that sentence. CLOSE-WAIT is the only one of the three that reaches the
// eighth check: sec 3.10.7.4 fifth returns for CLOSING and LAST-ACK, so their FIN is answered there
// and each is left where the same sentence says to leave it. The three are asserted together because
// the RFC writes them together.
//
// SND.NXT is one ahead of SND.UNA in each, so the segment acknowledges nothing new. Without that the
// fifth check would move two of the three on its own - of CLOSING it says "if the ACK acknowledges
// our FIN, then enter the TIME-WAIT state", and LAST-ACK deletes the TCB on the same condition.
void test_a_fin_leaves_the_three_remaining_states_where_they_are(void)
{
    static const IdemIpTcpState states[3] = {IDEMIP_TCP_STATE_CLOSE_WAIT, IDEMIP_TCP_STATE_CLOSING,
                                             IDEMIP_TCP_STATE_LAST_ACK};
    for (int i = 0; i < 3; i++)
    {
        conn(work_a, states[i], 101u, 102u, 300u, 4096u);
        seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
        TcpIn.segment(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE((int)states[i], (int)IO(work_a)->state,
                                      "a retransmitted FIN moved a state that should remain");
    }
}

// RFC 1337: "copied exactly from Figure 13 of RFC-793"; 5.1 is "any old segment that is unacceptable to TCP A",
// 5.2 is the acknowledgment A sends for it, and 5.3 is the RST that "assassinates the TIME-WAIT state
// at A". RFC 9293 sec 3.10.7.4 second takes 5.3 and closes, as the figure's right column prints.
void test_the_time_wait_assassination_of_rfc_1337_figure_1(void)
{
    // 4. "TIME-WAIT <-- <SEQ=300><ACK=101><CTL=FIN,ACK> <-- LAST-ACK", reached from FIN-WAIT-2.
    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_2, 101u, 101u, 300u, 4096u);
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    // 5. "TIME-WAIT --> <SEQ=101><ACK=301><CTL=ACK> --> CLOSED"
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);

    // 5.1 "TIME-WAIT <-- <SEQ=255><ACK=33> ... old duplicate"
    seg(work_a, 255u, 33u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    // 5.2 "TIME-WAIT --> <SEQ=101><ACK=301><CTL=ACK> --> ????"
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);

    // 5.3 "CLOSED <-- <SEQ=301><CTL=RST> <-- ????  (prematurely)"
    seg(work_a, 301u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state,
                                  "RFC 9293 sec 3.10.7.4 second closes TIME-WAIT on a RST at RCV.NXT");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
}

// --- RFC 9293 sec 3.10.7.1, the CLOSED state ----------------------------------

// RFC 9293 sec 3.5.1 Figure 10 lines 2 and 3: TCP Peer A rebooted, so "the data arriving at TCP Peer A
// from TCP Peer B (line 2) is unacceptable because no such connection exists, so TCP Peer A sends a
// RST". <SEQ=300><ACK=100><DATA=10><CTL=ACK> is answered with <SEQ=100><CTL=RST>.
void test_the_closed_state_answers_the_segment_of_figure_10_with_a_reset(void)
{
    TcpIn.clear(work_a);
    IO(work_a)->seg = (TcpInSegArgs){0};
    seg(work_a, 300u, 100u, 10u, 10u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.closed(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_RST, IO(work_a)->reply.flags);
}

// "If the ACK bit is off, sequence number zero is used, <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>".
void test_the_closed_state_answers_a_segment_without_an_ack_from_sequence_zero(void)
{
    TcpIn.clear(work_a);
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.closed(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK), IO(work_a)->reply.flags);
}

// "An incoming segment containing a RST is discarded."
void test_the_closed_state_discards_a_reset(void)
{
    TcpIn.clear(work_a);
    seg(work_a, 300u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.closed(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
}

// --- RFC 9293 sec 3.10.7.2, the LISTEN state ----------------------------------

// RFC 2018 sec 4: a segment that joins blocks leaves one, which is the first. The places behind the last block are
// empty.
void test_a_joined_block_leaves_no_old_edge(void)
{
    TcpPcbCtl *const ctl = &IO(work_a)->ctl;
    *ctl = (TcpPcbCtl){.sack_left = {10u, 30u, 50u, 70u}, .sack_right = {20u, 40u, 60u, 80u}};
    tcp_sack.hold(ctl, 25u, 45u);
    static const embed_u32 left[IDEMIP_TCP_SACK_BLOCKS_MAX] = {25u, 10u, 50u, 70u};
    static const embed_u32 right[IDEMIP_TCP_SACK_BLOCKS_MAX] = {45u, 20u, 60u, 80u};
    TEST_ASSERT_EQUAL_UINT32_ARRAY(left, ctl->sack_left, IDEMIP_TCP_SACK_BLOCKS_MAX);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(right, ctl->sack_right, IDEMIP_TCP_SACK_BLOCKS_MAX);
    tcp_sack.hold(ctl, 5u, 75u);
    static const embed_u32 joined_left[IDEMIP_TCP_SACK_BLOCKS_MAX] = {5u, 70u};
    static const embed_u32 joined_right[IDEMIP_TCP_SACK_BLOCKS_MAX] = {75u, 80u};
    TEST_ASSERT_EQUAL_UINT32_ARRAY(joined_left, ctl->sack_left, IDEMIP_TCP_SACK_BLOCKS_MAX);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(joined_right, ctl->sack_right, IDEMIP_TCP_SACK_BLOCKS_MAX);
    // The data below RCV.NXT is in no block.
    TEST_ASSERT_EQUAL_UINT8(1u, tcp_sack.blocks(ctl, 60u));
    static const embed_u32 rest_left[IDEMIP_TCP_SACK_BLOCKS_MAX] = {70u};
    static const embed_u32 rest_right[IDEMIP_TCP_SACK_BLOCKS_MAX] = {80u};
    TEST_ASSERT_EQUAL_UINT32_ARRAY(rest_left, ctl->sack_left, IDEMIP_TCP_SACK_BLOCKS_MAX);
    TEST_ASSERT_EQUAL_UINT32_ARRAY(rest_right, ctl->sack_right, IDEMIP_TCP_SACK_BLOCKS_MAX);
}

#if IDEMIP_ENABLE_TCP_ACCECN
// RFC 9768 Appendix A.1 compares the timestamp of an ACK with the last one whose feedback counted. The SYN has the
// first.
void test_a_syn_has_the_first_timestamp_of_the_feedback(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    IO(work_a)->opts = (TcpInOpts){.present = (embed_u8)IDEMIP_TCP_IN_OPT_TS, .tsval = 0x01020304u};
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX32(0x01020304u, IO(work_a)->ctl.accecn.s_tsval);
}
#endif

// RFC 9293 sec 3.5 Figure 6 lines 2 and 3: "<SEQ=100><CTL=SYN>" arrives and "<SEQ=300><ACK=101>
// <CTL=SYN,ACK>" goes back, the listener taking ISS 300.
void test_listen_answers_the_syn_of_figure_6(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->vars.irs);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(300u, IO(work_a)->vars.snd_up, "SND.UP did not start at ISS");
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), IO(work_a)->reply.flags);
}

// RFC 9293 sec 3.5.1 Figure 11 lines 3 and 4: a SYN,ACK reaches a socket in LISTEN, and "Any
// acknowledgment is bad if it arrives on a connection still in the LISTEN state. An acceptable reset
// segment should be formed for any arriving ACK-bearing segment ... <SEQ=SEG.ACK><CTL=RST>".
void test_listen_answers_the_acknowledgment_of_figure_11_with_a_reset(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    // Z is the old duplicate's sequence number, so the ACK field is Z+1 and the reset takes it.
    seg(work_a, 5000u, 777u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.listen(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST);
    TEST_ASSERT_EQUAL_UINT32(777u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_RST, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_LISTEN, (int)IO(work_a)->state);
}

// "An incoming RST segment could not be valid since it could not have been sent in response to
// anything sent by this incarnation of the connection. An incoming RST should be ignored."
void test_listen_ignores_a_reset(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    seg(work_a, 5000u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_LISTEN, (int)IO(work_a)->state);
}

// "Fourth, other data or control: This should not be reached. Drop the segment and return."
void test_listen_drops_a_segment_with_neither_syn_nor_ack_nor_rst(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    seg(work_a, 5000u, 0u, 4u, 4u, 0u);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
}

// RFC 9293 sec 3.7.1: the MSS Option of the SYN gives the send MSS of the connection.
void test_listen_takes_the_send_mss_from_the_option_of_the_syn(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->parse_args.ip_version = 4u;
    IO(work_a)->opts = (TcpInOpts){0};
    IO(work_a)->opts.present = (embed_u8)IDEMIP_TCP_IN_OPT_MSS;
    IO(work_a)->opts.mss = 1460u;
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT16(1460u, IO(work_a)->ctl.mss);
}

// RFC 9293 sec 3.7.1 MUST-15: a SYN with no MSS Option gives the default of its IP version.
void test_listen_takes_the_default_send_mss_of_each_version(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->parse_args.ip_version = 4u;
    IO(work_a)->opts = (TcpInOpts){0};
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_MSS_DEFAULT_IP4, IO(work_a)->ctl.mss);

    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->parse_args.ip_version = 6u;
    IO(work_a)->opts = (TcpInOpts){0};
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_MSS_DEFAULT_IP6, IO(work_a)->ctl.mss);
}

// An MSS Option of zero names no segment size, so the SYN gives the default of its IP version.
void test_listen_takes_the_default_send_mss_for_an_option_of_zero(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->parse_args.ip_version = 4u;
    IO(work_a)->opts = (TcpInOpts){0};
    IO(work_a)->opts.present = (embed_u8)IDEMIP_TCP_IN_OPT_MSS;
    IO(work_a)->opts.mss = 0u;
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_MSS_DEFAULT_IP4, IO(work_a)->ctl.mss);
}

// --- the options of the SYN exchange ------------------------------------------

#define ALL_THREE (IDEMIP_TCP_IN_OPT_WS | IDEMIP_TCP_IN_OPT_TS | IDEMIP_TCP_IN_OPT_SACK_PERM)

typedef struct
{
    embed_u32 wnd;     // the receive window
    embed_u8 present;  // the options of the SYN
    embed_u8 ws;       // its shift count
    embed_u8 refuse;   // the options that this end does not use
    embed_u8 snd;      // Snd.Wind.Shift
    embed_u8 rcv;      // Rcv.Wind.Shift
    embed_u16 ctl_set; // the bits of the connection
} SynOptions;

static const SynOptions g_syn_options[] = {
    {1u << 20, ALL_THREE, 7u, 0u, 7u, 5u, IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK},
    // RFC 7323 sec 2.3 has 14 take the place of a larger count, and sec 2.2 has a count of zero offer the option too.
    {65535u, ALL_THREE, 15u, 0u, 14u, 0u, IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK},
    {0xFFFFFFFFu, ALL_THREE, 0u, 0u, 0u, 14u, IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK},
    {1u << 20, 0u, 7u, 0u, 0u, 0u, 0u},
    {1u << 20, IDEMIP_TCP_IN_OPT_WS, 3u, 0u, 3u, 5u, 0u},
    {1u << 20, IDEMIP_TCP_IN_OPT_TS, 3u, 0u, 0u, 0u, IDEMIP_TCP_CTL_TS_OK},
    {1u << 20, IDEMIP_TCP_IN_OPT_SACK_PERM, 3u, 0u, 0u, 0u, IDEMIP_TCP_CTL_SACK_OK},
    {1u << 20, ALL_THREE, 7u, IDEMIP_TCP_REFUSE_WS, 0u, 0u, IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK},
    {1u << 20, ALL_THREE, 7u, IDEMIP_TCP_REFUSE_TS, 7u, 5u, IDEMIP_TCP_CTL_SACK_OK},
    {1u << 20, ALL_THREE, 7u, IDEMIP_TCP_REFUSE_SACK, 7u, 5u, IDEMIP_TCP_CTL_TS_OK},
};

static void syn_options(const SynOptions *row)
{
    IO(work_a)->vars.rcv_wnd = row->wnd;
    IO(work_a)->ctl.refuse = row->refuse;
    // What the TCB had before says nothing about this SYN.
    IO(work_a)->ctl.snd_scale = 9u;
    IO(work_a)->ctl.flags = (embed_u16)(IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK);
    IO(work_a)->now_ms = 4242u;
    IO(work_a)->opts = (TcpInOpts){0};
    IO(work_a)->opts.present = row->present;
    IO(work_a)->opts.ws = row->ws;
    IO(work_a)->opts.tsval = 0x11223344u;
}

static void expect_options(const SynOptions *row)
{
    const embed_bool ts = (embed_bool)((row->ctl_set & IDEMIP_TCP_CTL_TS_OK) != 0u);
    TEST_ASSERT_EQUAL_UINT8(row->snd, IO(work_a)->ctl.snd_scale);
    TEST_ASSERT_EQUAL_UINT8(row->rcv, IO(work_a)->ctl.rcv_scale);
    TEST_ASSERT_EQUAL_HEX16(row->ctl_set, IO(work_a)->ctl.flags & (IDEMIP_TCP_CTL_TS_OK | IDEMIP_TCP_CTL_SACK_OK));
    TEST_ASSERT_EQUAL_HEX32(ts ? 0x11223344u : 0u, IO(work_a)->ctl.ts_recent);
    TEST_ASSERT_EQUAL_UINT32(ts ? 4242u : 0u, IO(work_a)->ctl.ts_recent_ms);
}

// RFC 7323 sec 2.3 and Appendix A, RFC 2018 sec 2: a SYN in the LISTEN state turns on each option that it has and that
// this end uses. A SYN with no Window Scale option leaves both shifts at zero.
//
// RFC 7323 sec 2.2: "both sides MUST send Window Scale options in their <SYN> segments to enable window scaling in
// either direction."
// RFC 7323 sec 2.3: "a TCP MUST set Snd.Wind.Shift to S and MUST set Rcv.Wind.Shift to R; otherwise, it MUST set both
// Snd.Wind.Shift and Rcv.Wind.Shift to zero."
// RFC 7323 sec 3.2: "The TCP SHOULD remember this state by setting a flag, referred to as Snd.TS.OK, to one."
void test_listen_takes_the_options_of_the_syn(void)
{
    for (unsigned i = 0u; i < EMBED_SIZEOF(g_syn_options) / EMBED_SIZEOF(g_syn_options[0]); i++)
    {
        conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
        IO(work_a)->vars.iss = 300u;
        syn_options(&g_syn_options[i]);
        seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
        TcpIn.listen(work_a);
        TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
        expect_options(&g_syn_options[i]);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(4096u, IO(work_a)->vars.snd_wnd, "the window of a SYN has no scale");
    }
}

// --- RFC 9293 sec 3.10.7.3, the SYN-SENT state --------------------------------

// The SYN,ACK, and the SYN of a simultaneous open, turn on the options of an active OPEN. Rcv.Wind.Shift is the count
// that the SYN of this end had, whatever the window is now.
//
// RFC 7323 sec 2.2: "both sides MUST send Window Scale options in their <SYN> segments to enable window scaling in
// either direction."
// RFC 7323 sec 2.3: "a TCP MUST set Snd.Wind.Shift to S and MUST set Rcv.Wind.Shift to R; otherwise, it MUST set both
// Snd.Wind.Shift and Rcv.Wind.Shift to zero."
// RFC 7323 sec 3.2: "The TCP SHOULD remember this state by setting a flag, referred to as Snd.TS.OK, to one."
void test_syn_sent_takes_the_options_of_the_answer(void)
{
    static const embed_u8 answers[] = {(embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), (embed_u8)IDEMIP_TCP_SYN};
    for (unsigned i = 0u; i < (EMBED_SIZEOF(g_syn_options) / EMBED_SIZEOF(g_syn_options[0])) * 2u; i++)
    {
        const SynOptions *const row = &g_syn_options[i >> 1];
        conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
        IO(work_a)->vars.iss = 100u;
        syn_options(row);
        IO(work_a)->ctl.rcv_scale = (row->rcv != 0u) ? row->rcv : 5u;
        IO(work_a)->vars.rcv_wnd = 100u;
        seg(work_a, 300u, 101u, 1u, 0u, answers[i & 1u]);
        TcpIn.syn_sent(work_a);
        TEST_ASSERT_EQUAL_INT((int)(((i & 1u) == 0u) ? IDEMIP_TCP_STATE_ESTABLISHED : IDEMIP_TCP_STATE_SYN_RECEIVED),
                              (int)IO(work_a)->state);
        SynOptions want = *row;
        if (row->rcv == 0u && (row->present & IDEMIP_TCP_IN_OPT_WS) != 0u && row->refuse != IDEMIP_TCP_REFUSE_WS)
        {
            want.rcv = 5u;
        }
        expect_options(&want);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(4096u, IO(work_a)->vars.snd_wnd, "the window of a SYN has no scale");
    }
}

// RFC 9293 sec 3.7.1: the MSS Option of the SYN,ACK gives the send MSS of an active OPEN.
void test_syn_sent_takes_the_send_mss_from_the_option_of_the_syn_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    IO(work_a)->parse_args.ip_version = 4u;
    IO(work_a)->opts = (TcpInOpts){0};
    IO(work_a)->opts.present = (embed_u8)IDEMIP_TCP_IN_OPT_MSS;
    IO(work_a)->opts.mss = 1400u;
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT16(1400u, IO(work_a)->ctl.mss);
}

// RFC 9293 sec 3.5 Figure 6 lines 2, 3 and 4: A sent "<SEQ=100><CTL=SYN>", so ISS is 100 and SND.NXT
// 101; "<SEQ=300><ACK=101><CTL=SYN,ACK>" arrives and A answers "<SEQ=101><ACK=301><CTL=ACK>".
void test_syn_sent_reaches_established_on_the_syn_ack_of_figure_6(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ESTABLISHED);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->vars.irs);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);
}

// RFC 9293 sec 3.10.7.3 fourth: "If there are other controls or text in the segment, then continue
// processing at the sixth step under Section 3.10.7.4 where the URG bit is checked; otherwise,
// return", and "it is legal to send and receive application data on SYN segments (this is the 'text
// in the segment' mentioned above)." sec 3.4 puts the SYN on SEG.SEQ, so the text starts one past it.
void test_syn_sent_takes_the_text_carried_on_the_syn_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 500u, 101u, 21u, 20u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_PSH));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT, "the sixth step is continued into");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PUSH);
    TEST_ASSERT_EQUAL_UINT32(501u, IO(work_a)->res.text_seq);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.text_off);
    TEST_ASSERT_EQUAL_UINT16(20u, IO(work_a)->res.text_len);
    TEST_ASSERT_EQUAL_UINT32(521u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(521u, IO(work_a)->reply.ack, "the acknowledgment covers the text");
}

// The eighth step of sec 3.10.7.4 on the same continuation: "advance RCV.NXT over the FIN, and send
// an acknowledgment for the FIN", then "Enter the CLOSE-WAIT state".
void test_syn_sent_takes_a_fin_carried_on_the_syn_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 500u, 101u, 22u, 20u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_FIN));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CLOSING);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSE_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(522u, IO(work_a)->vars.rcv_nxt, "RCV.NXT covers the SYN, the text and the FIN");
    TEST_ASSERT_EQUAL_UINT32(522u, IO(work_a)->reply.ack);
}

// The same continuation reached by a control alone. sec 3.10.7.3's fourth check says "if there are
// other controls or text in the segment, then continue processing at the sixth step", and a SYN,ACK
// with a FIN and no data is the other half of that sentence: SEG.LEN counts the SYN and the FIN, the
// text check has nothing to take, and the eighth check still passes RCV.NXT over the FIN.
void test_syn_sent_takes_a_fin_carried_on_the_syn_ack_without_text(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 500u, 101u, 2u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_FIN));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CLOSING);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSE_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(502u, IO(work_a)->vars.rcv_nxt, "RCV.NXT covers the SYN and the FIN");
    TEST_ASSERT_EQUAL_UINT32(502u, IO(work_a)->reply.ack);
}

// "otherwise, return": a bare SYN,ACK carries no controls or text, so nothing past the fourth check
// runs and the acknowledgment covers the SYN alone.
void test_syn_sent_stops_at_the_fourth_check_on_a_bare_syn_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 500u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CLOSING);
    TEST_ASSERT_EQUAL_UINT32(501u, IO(work_a)->vars.rcv_nxt);
}

// RFC 9293 sec 3.5 Figure 8 lines 4 and 5: an old duplicate SYN made B answer "<SEQ=300><ACK=91>
// <CTL=SYN,ACK>", and "TCP Peer A detects that the ACK field is incorrect and returns a RST with its
// SEQ field selected to make the segment believable": "<SEQ=91><CTL=RST>".
void test_syn_sent_resets_the_old_duplicate_of_figure_8(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 91u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST);
    TEST_ASSERT_EQUAL_UINT32(91u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_RST, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_SENT, (int)IO(work_a)->state);
}

// The same check at the other end of its span. "If SEG.ACK =< ISS ... send a reset" is closed at
// ISS, so an acknowledgment of exactly ISS - our SYN occupies ISS, and an acknowledgment names the
// next octet expected - has not acknowledged the SYN and is answered with a reset.
void test_syn_sent_resets_an_acknowledgment_of_the_initial_sequence_number_itself(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 100u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_RST, IO(work_a)->reply.flags);
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_SYN_SENT, (int)IO(work_a)->state,
                                  "an acknowledgment of ISS does not acknowledge the SYN at ISS");
}

// RFC 9293 sec 3.5 Figure 7 lines 2 and 3, the simultaneous open: A sent "<SEQ=100><CTL=SYN>" and
// "<SEQ=300><CTL=SYN>" arrives carrying no acknowledgment, so A enters SYN-RECEIVED and forms
// "<SEQ=100><ACK=301><CTL=SYN,ACK>".
// RFC 9293 MUST-10 has this open.
void test_syn_sent_enters_syn_received_on_the_simultaneous_open_of_figure_7(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), IO(work_a)->reply.flags);
}

// RFC 9293 sec 3.10.7.3: "If the ACK was acceptable, then signal to the user 'error: connection reset', drop the
// segment, enter CLOSED state, delete TCB, and return. Otherwise (no ACK), drop the segment and return." RFC 5961
// sec 3.2: "In all other cases the receiver MUST silently discard the segment."
void test_syn_sent_closes_only_on_a_reset_that_acknowledges_the_syn(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 0u, 0u, 0u, 0u, (embed_u8)IDEMIP_TCP_RST);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_SENT, (int)IO(work_a)->state);

    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 0u, 101u, 0u, 0u, (embed_u8)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RESET);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
}

// "If SEG.ACK =< ISS or SEG.ACK > SND.NXT, send a reset (unless the RST bit is set, if so drop the
// segment and return)".
void test_syn_sent_drops_a_reset_with_an_unacceptable_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 0u, 90u, 0u, 0u, (embed_u8)(IDEMIP_TCP_RST | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_SENT, (int)IO(work_a)->state);
}

// "Fifth, if neither of the SYN or RST bits is set, then drop the segment and return."
void test_syn_sent_drops_a_segment_with_neither_syn_nor_rst(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 101u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_SENT, (int)IO(work_a)->state);
}

// --- RFC 9293 sec 3.10.7.4 fifth, the ACK field -------------------------------

// RFC 9293 sec 3.5 Figure 6 line 4: "<SEQ=101><ACK=301><CTL=ACK>" reaches B in SYN-RECEIVED, whose
// ISS was 300, so "If SND.UNA < SEG.ACK =< SND.NXT, then enter ESTABLISHED state and continue
// processing with the variables below set to: SND.WND <- SEG.WND, SND.WL1 <- SEG.SEQ, SND.WL2 <-
// SEG.ACK".
void test_syn_received_reaches_established_on_the_acknowledgment_of_figure_6(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 300u, 301u, 101u, 4096u);
    IO(work_a)->vars.iss = 300u;
    seg(work_a, 101u, 301u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.wnd = 8192u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ESTABLISHED);
    TEST_ASSERT_EQUAL_UINT32(8192u, IO(work_a)->vars.snd_wnd);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_wl1);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.snd_wl2);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.snd_una);
}

// "If the segment acknowledgment is not acceptable, form a reset segment <SEQ=SEG.ACK><CTL=RST> and
// send it."
void test_syn_received_resets_an_unacceptable_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_RECEIVED, 300u, 301u, 101u, 4096u);
    IO(work_a)->ctl.max_snd_wnd = 65535u;
    seg(work_a, 101u, 250u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_RST);
    TEST_ASSERT_EQUAL_UINT32(250u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
}

// "If SND.UNA < SEG.ACK =< SND.NXT, then set SND.UNA <- SEG.ACK."
void test_an_acknowledgment_of_new_data_advances_snd_una(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 160u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACKED);
    TEST_ASSERT_EQUAL_UINT32(60u, IO(work_a)->res.acked);
    TEST_ASSERT_EQUAL_UINT32(160u, IO(work_a)->vars.snd_una);
}

// "If the ACK is a duplicate (SEG.ACK =< SND.UNA), it can be ignored", so SND.UNA does not move and
// processing goes on.
void test_a_duplicate_acknowledgment_is_reported_and_leaves_snd_una_alone(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DUPACK);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACKED);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->vars.snd_una);
}

// "If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK)), set SND.WND <- SEG.WND ...
// The check here prevents using old segments to update the window."
void test_an_old_segment_does_not_update_the_send_window(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->vars.snd_wl1 = 600u;
    IO(work_a)->vars.snd_wl2 = 200u;
    IO(work_a)->vars.snd_wnd = 4096u;
    seg(work_a, 550u, 150u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.wnd = 99u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4096u, IO(work_a)->vars.snd_wnd, "an old segment must not update SND.WND");
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_WND);

    // The same acknowledgment on a newer SEG.SEQ does update it.
    seg(work_a, 700u, 160u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->vars.rcv_wnd = 1000u;
    IO(work_a)->vars.rcv_nxt = 700u;
    IO(work_a)->seg.wnd = 99u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(99u, IO(work_a)->vars.snd_wnd);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_WND);
}

// The second half of "If (SND.WL1 < SEG.SEQ or (SND.WL1 = SEG.SEQ and SND.WL2 =< SEG.ACK))": a
// window update arriving on the sequence number already recorded is taken when its acknowledgment is
// at or past SND.WL2, and refused when it is behind. That is what lets a bare window update, which
// carries no new sequence number of its own, still move SND.WND.
void test_a_window_update_on_a_repeated_seq_turns_on_the_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->vars.snd_wl1 = 500u;
    IO(work_a)->vars.snd_wl2 = 150u;
    IO(work_a)->vars.snd_wnd = 4096u;
    seg(work_a, 500u, 140u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.wnd = 99u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(4096u, IO(work_a)->vars.snd_wnd,
                                     "SND.WL2 is 150: an acknowledgment of 140 is the older of the two");
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_WND);

    seg(work_a, 500u, 150u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.wnd = 99u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(99u, IO(work_a)->vars.snd_wnd, "SND.WL2 =< SEG.ACK takes the equal case");
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_WND);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.snd_wl1);
    TEST_ASSERT_EQUAL_UINT32(150u, IO(work_a)->vars.snd_wl2);
}

// "if the ACK bit is off, drop the segment and return"
void test_a_segment_without_an_ack_is_dropped(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 0u, 4u, 4u, 0u);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.rcv_nxt);
}

// RFC 9293: "If the ACK acks something not yet sent (SEG.ACK > SND.NXT), then send an ACK, drop the segment,
// and return." RFC 5961 sec 5.2 puts the same edge on the range it takes: "((SND.UNA - MAX.SND.WND)
// =< SEG.ACK =< SND.NXT)".
void test_an_ack_of_something_not_yet_sent_is_dropped_and_acknowledged(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 1000u, 1000u);
    seg(work_a, 1000u, 141u, 10u, 10u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT, "the segment is dropped, so no text lands");
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->vars.rcv_nxt);

    // SND.NXT itself is inside the range, so the same segment one octet lower runs through.
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 140u, 1000u, 1000u);
    seg(work_a, 1000u, 140u, 10u, 10u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(140u, IO(work_a)->vars.snd_una);
}

// --- RFC 9293 sec 3.10.7.4 sixth and seventh ----------------------------------

// "If the URG bit is set, RCV.UP <- max(RCV.UP,SEG.UP), and signal the user that the remote side has
// urgent data". sec 3.1 makes the Urgent Pointer "a positive offset from the sequence number in this
// segment".
// RFC 9293 MUST-33: RCV.UP less RCV.NXT is the urgent data that remains.
void test_the_urgent_pointer_advances_rcv_up_and_never_retreats(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 8u, 8u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 100u;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT);
    TEST_ASSERT_EQUAL_UINT32(600u, IO(work_a)->vars.rcv_up);
    TEST_ASSERT_EQUAL_UINT32(508u, IO(work_a)->vars.rcv_nxt);

    // A later segment whose pointer names an earlier octet, RCV.UP still being in advance of the data
    // consumed. max(RCV.UP,SEG.UP) keeps the one already held.
    seg(work_a, 508u, 100u, 8u, 8u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 2u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(600u, IO(work_a)->vars.rcv_up, "RCV.UP is the max, so it moves forward only");
    // sec 3.10.7.4 sixth: "If the user has already been signaled (or is still in the 'urgent mode')
    // for this continuous sequence of urgent data, do not signal the user again."
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT,
                              "the pointer did not advance, so the user is not signalled again");

    // sec 3.8.5 MUST-32's other half: "whenever the urgent pointer advances in the data stream".
    seg(work_a, 516u, 100u, 8u, 8u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 100u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32(616u, IO(work_a)->vars.rcv_up);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT,
                             "the pointer advanced, so the user is signalled");
}

// MUST-32 has the first urgent pointer of a connection signalled, for each IRS. An RCV.UP that starts at another value
// than RCV.NXT looks ahead of it for one half of the sequence space.
void test_the_first_urgent_pointer_signals_for_each_initial_sequence_number(void)
{
    static const embed_u32 irs[] = {0u, 0x7FFFFFFFu, 0x80000000u, 0xC0000000u, 0xFFFFFFFFu};
    for (embed_word i = 0u; i < EMBED_SIZEOF(irs) / EMBED_SIZEOF(irs[0]); i++)
    {
        for (int active = 0; active < 2; active++)
        {
            conn(work_a, active ? IDEMIP_TCP_STATE_SYN_SENT : IDEMIP_TCP_STATE_LISTEN, 100u, 101u, 0u, 4096u);
            IO(work_a)->vars.iss = 100u;
            seg(work_a, irs[i], active ? 101u : 0u, 1u, 0u,
                (embed_u8)(active ? IDEMIP_TCP_SYN | IDEMIP_TCP_ACK : IDEMIP_TCP_SYN));
            if (active)
            {
                TcpIn.syn_sent(work_a);
            }
            else
            {
                TcpIn.listen(work_a);
            }
            TEST_ASSERT_EQUAL_UINT32(irs[i] + 1u, IO(work_a)->vars.rcv_nxt);
            TEST_ASSERT_EQUAL_UINT32(irs[i] + 1u, IO(work_a)->vars.rcv_up);

            seg(work_a, irs[i] + 1u, 101u, 8u, 8u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
            IO(work_a)->seg.up = 20u;
            TcpIn.segment(work_a);
            TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT, "urgent data gave no signal");
            TEST_ASSERT_EQUAL_UINT32(irs[i] + 21u, IO(work_a)->vars.rcv_up);
        }
    }
}

// An RCV.UP that nothing moves follows RCV.NXT at IDEMIP_TCP_UP_BEHIND_MAX. It never looks ahead again, although more
// than 2^31 octets arrive with no urgent data.
void test_an_old_urgent_pointer_does_not_come_ahead_again(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->vars.rcv_up = 500u;
    for (unsigned i = 0u; i < 5u; i++)
    {
        IO(work_a)->vars.rcv_wnd = 0x3FFFFFFFu;
        idemip_tcp_rcv_advance(&IO(work_a)->vars, 0x3FFFFFFFu);
        TEST_ASSERT_TRUE(IO(work_a)->vars.rcv_nxt - IO(work_a)->vars.rcv_up <= IDEMIP_TCP_UP_BEHIND_MAX);
    }
    seg(work_a, IO(work_a)->vars.rcv_nxt, 100u, 8u, 8u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 8u;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT);
}

// RFC 9293 sec 3.8.5: "the urgent pointer cannot 'recede' in the sequence space, but a TCP receiver
// should be robust to invalid urgent pointer values." A segment straddling the left window edge puts
// SEG.SEQ+SEG.UP behind RCV.NXT, which names data already consumed.
void test_an_urgent_pointer_behind_rcv_nxt_neither_moves_rcv_up_nor_signals(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 1000u, 100u);
    IO(work_a)->vars.rcv_up = 1010u;
    // Table 6's second clause takes it: SEG.SEQ+SEG.LEN-1 = 1049, which is inside the window.
    seg(work_a, 900u, 100u, 150u, 150u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 5u; // SEG.SEQ+SEG.UP = 905, behind RCV.NXT
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(1010u, IO(work_a)->vars.rcv_up, "the urgent pointer cannot recede");
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT,
                              "a pointer behind RCV.NXT is not in advance of the data consumed");
}

// "Once the TCP endpoint takes responsibility for the data, it advances RCV.NXT over the data
// accepted, and adjusts RCV.WND as appropriate ... The total of RCV.NXT and RCV.WND should not be
// reduced." Then "Send an acknowledgment of the form: <SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>".
void test_the_segment_text_advances_rcv_nxt_and_draws_an_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    embed_u32 edge = IO(work_a)->vars.rcv_nxt + IO(work_a)->vars.rcv_wnd;
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_PSH));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_PUSH);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.text_off);
    TEST_ASSERT_EQUAL_UINT16(40u, IO(work_a)->res.text_len);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->res.text_seq);
    TEST_ASSERT_EQUAL_UINT32(540u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(960u, IO(work_a)->vars.rcv_wnd);
    TEST_ASSERT_EQUAL_UINT32(edge, IO(work_a)->vars.rcv_nxt + IO(work_a)->vars.rcv_wnd);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(540u, IO(work_a)->reply.ack);
}

// "If a segment's contents straddle the boundary between old and new, only the new parts are
// processed." A segment starting ten octets behind RCV.NXT contributes only what lies past it.
void test_text_straddling_the_left_edge_is_trimmed_to_the_new_part(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 490u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT16(10u, IO(work_a)->res.text_off);
    TEST_ASSERT_EQUAL_UINT16(30u, IO(work_a)->res.text_len);
    TEST_ASSERT_EQUAL_UINT32(530u, IO(work_a)->vars.rcv_nxt);
}

// sec 3.10.7.4 sixth and seventh are written for "ESTABLISHED STATE / FIN-WAIT-1 STATE / FIN-WAIT-2
// STATE", and the two after ESTABLISHED are the states this side is in once it has sent its own FIN.
// Our close says nothing about the peer's direction, so text and an urgent pointer keep arriving and
// keep being taken. SND.UNA is held short of SND.NXT in the FIN-WAIT-1 half so the fifth check leaves
// the connection where the test put it.
void test_text_and_urg_are_taken_in_both_fin_wait_states(void)
{
    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_1, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 8u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_FIN_WAIT_1, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT, "FIN-WAIT-1 still takes segment text");
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT, "FIN-WAIT-1 still signals the user");
    TEST_ASSERT_EQUAL_UINT32(540u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(508u, IO(work_a)->vars.rcv_up);

    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_2, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 8u;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_FIN_WAIT_2, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT, "FIN-WAIT-2 still takes segment text");
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT, "FIN-WAIT-2 still signals the user");
    TEST_ASSERT_EQUAL_UINT32(540u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(508u, IO(work_a)->vars.rcv_up);
}

// sec 3.8.5: "the urgent pointer cannot 'recede' in the sequence space", and sec 3.10.7.4 sixth
// signals the user only for urgent data "in advance of the data consumed". A pointer naming RCV.NXT
// itself names the octet not yet consumed, which is neither behind the window nor in advance of it,
// so it is the closed end of the same test and nothing is signalled.
void test_an_urgent_pointer_at_rcv_nxt_is_not_in_advance_of_the_data_consumed(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->vars.rcv_up = 480u;
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG));
    IO(work_a)->seg.up = 0u;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT,
                              "a pointer at RCV.NXT is not in advance of the data consumed");
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(480u, IO(work_a)->vars.rcv_up, "RCV.UP moved on a pointer that named RCV.NXT");
}

// "Segments with higher beginning sequence numbers SHOULD be held for later processing (SHLD-31)."
void test_text_beyond_the_left_edge_is_held_and_rcv_nxt_stays_put(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 540u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_HOLD);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(540u, IO(work_a)->res.text_seq);
    TEST_ASSERT_EQUAL_UINT16(40u, IO(work_a)->res.text_len);
    // "A TCP implementation MAY send an ACK segment acknowledging RCV.NXT when a valid segment arrives
    // that is in the window but not at the left window edge (MAY-13)."
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);
}

// The window bounds what is taken: octets past RCV.NXT+RCV.WND are left for later.
//
// RFC 7323 sec 2.4: "The receiver MUST honor, as in window, any segment that would have been in window for any <ACK>
// sent by the receiver."
void test_text_past_the_right_window_edge_is_left(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 16u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT16(16u, IO(work_a)->res.text_len);
    TEST_ASSERT_EQUAL_UINT32(516u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->vars.rcv_wnd);
}

// RFC 9293 sec 3.10.7.4 seventh and sixth, the CLOSE-WAIT / CLOSING / LAST-ACK / TIME-WAIT bullet:
// "This should not occur since a FIN has been received from the remote side. Ignore the segment
// text." The URG bit carries the same bullet.
void test_text_and_urg_after_a_fin_are_ignored(void)
{
    static const IdemIpTcpState after_fin[4] = {IDEMIP_TCP_STATE_CLOSE_WAIT, IDEMIP_TCP_STATE_CLOSING,
                                                IDEMIP_TCP_STATE_LAST_ACK, IDEMIP_TCP_STATE_TIME_WAIT};
    for (embed_word i = 0; i < 4u; i++)
    {
        conn(work_a, after_fin[i], 100u, 200u, 500u, 1000u);
        IO(work_a)->vars.rcv_up = 500u;
        seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_URG | IDEMIP_TCP_PSH));
        IO(work_a)->seg.up = 10u;
        TcpIn.segment(work_a);
        TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_TEXT, "the segment text is ignored");
        TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_URGENT, "the URG bit is ignored");
        TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.text_len);
        TEST_ASSERT_EQUAL_UINT32_MESSAGE(500u, IO(work_a)->vars.rcv_nxt, "no octet is taken after a FIN");
        TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.rcv_up);
    }
}

// --- RFC 9293 sec 3.10.7.4 eighth, the FIN bit --------------------------------

// RFC 9293 sec 3.6 Figure 12 line 2 from the closed-upon side: "<SEQ=100><ACK=300><CTL=FIN,ACK>"
// arrives on an ESTABLISHED connection, "advance RCV.NXT over the FIN, and send an acknowledgment for
// the FIN", and "Enter the CLOSE-WAIT state".
// RFC 9293 MUST-12: the application hears of a normal close.
void test_the_fin_of_figure_12_moves_established_to_close_wait(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 300u, 300u, 100u, 4096u);
    seg(work_a, 100u, 300u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSE_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CLOSING);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.rcv_nxt);
    // 3. "FIN-WAIT-2 <-- <SEQ=300><ACK=101><CTL=ACK> <-- CLOSE-WAIT"
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.ack);
}

// RFC 9293 sec 3.6 Figure 12 line 4 from the closing side: A is in FIN-WAIT-2 and
// "<SEQ=300><ACK=101><CTL=FIN,ACK>"
// arrives, so "Enter the TIME-WAIT state. Start the time-wait timer, turn off the other timers", and
// line 5 sends "<SEQ=101><ACK=301><CTL=ACK>".
void test_the_fin_of_figure_12_moves_fin_wait_2_to_time_wait(void)
{
    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_2, 101u, 101u, 300u, 4096u);
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);
}

// RFC 9293 sec 3.6 Figure 12 from the closing side, both segments in order: A sends its FIN (SND.NXT
// 101), line 3's
// bare ACK moves FIN-WAIT-1 to FIN-WAIT-2, and line 4's FIN,ACK moves it to TIME-WAIT.
void test_the_normal_close_of_figure_12_from_the_closing_side(void)
{
    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_1, 100u, 101u, 300u, 4096u);
    seg(work_a, 300u, 101u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_FIN_WAIT_2, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_una);

    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);
}

// "FIN-WAIT-1 STATE: If our FIN has been ACKed (perhaps in this segment), then enter TIME-WAIT ...
// otherwise, enter the CLOSING state." RFC 9293 sec 3.6 Figure 13, the simultaneous close: A's FIN is
// not yet acknowledged when B's FIN arrives, so A goes to CLOSING, and line 3's ACK takes it on to
// TIME-WAIT.
void test_the_simultaneous_close_of_figure_13_reaches_time_wait_through_closing(void)
{
    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_1, 100u, 101u, 300u, 4096u);
    // 2. "<-- <SEQ=300><ACK=100><CTL=FIN,ACK> <--", which does not acknowledge A's FIN at 100.
    seg(work_a, 300u, 100u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSING, (int)IO(work_a)->state);
    // 3. "CLOSING --> <SEQ=101><ACK=301><CTL=ACK>"
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);

    // 3. "<-- <SEQ=301><ACK=101><CTL=ACK> <--", which does acknowledge it.
    seg(work_a, 301u, 101u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
}

// "LAST-ACK STATE: The only thing that can arrive in this state is an acknowledgment of our FIN. If
// our FIN is now acknowledged, delete the TCB, enter the CLOSED state, and return."
void test_last_ack_deletes_the_tcb_when_its_fin_is_acknowledged(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LAST_ACK, 300u, 301u, 101u, 4096u);
    seg(work_a, 101u, 300u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_LAST_ACK, (int)IO(work_a)->state);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);

    seg(work_a, 101u, 301u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_CLOSED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DELETE);
}

// "TIME-WAIT STATE: The only thing that can arrive in this state is a retransmission of the remote
// FIN. Acknowledge it, and restart the 2 MSL timeout." That is the fifth check, so it is reached by a
// segment the first check accepted.
void test_an_acceptable_segment_in_time_wait_restarts_the_2msl(void)
{
    conn(work_a, IDEMIP_TCP_STATE_TIME_WAIT, 101u, 101u, 301u, 4096u);
    seg(work_a, 301u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);
}

// A bare acknowledgment is no retransmission of the FIN. Two ends that closed at the same time are both in TIME-WAIT
// (RFC 9293 sec 3.6 Figure 13). An answer to a bare acknowledgment there would draw the next one from the other end,
// with no end, and each would start the 2 MSL timeout again.
void test_a_bare_acknowledgment_in_time_wait_draws_no_answer(void)
{
    conn(work_a, IDEMIP_TCP_STATE_TIME_WAIT, 101u, 101u, 301u, 4096u);
    IO(work_a)->ctl.time_wait_deadline = 777u;
    IO(work_a)->now_ms = 90000u;
    seg(work_a, 301u, 101u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & (IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_2MSL));
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(777u, IO(work_a)->ctl.time_wait_deadline);
}

// RFC 9293 sec 3.6 MUST-13: "When a connection is closed actively, it MUST linger in the TIME-WAIT
// state for a time 2xMSL (Maximum Segment Lifetime)", and sec 3.4.2 puts the MSL at 2 minutes. The
// instant that linger ends at is the TCB's, and Figure 5's "Timeout=2MSL" leaves TIME-WAIT there.
void test_entering_time_wait_stamps_the_2msl_deadline(void)
{
    // FIN-WAIT-2 takes the peer's FIN into TIME-WAIT, which is where the linger starts.
    conn(work_a, IDEMIP_TCP_STATE_FIN_WAIT_2, 101u, 101u, 300u, 4096u);
    IO(work_a)->now_ms = 50000u;
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(50000u + (2u * (embed_u32)IDEMIP_TCP_MSL_MS), IO(work_a)->ctl.time_wait_deadline,
                                     "the linger runs 2xMSL from the instant TIME-WAIT was entered");

    // The FIN again, because the acknowledgment of it was lost, restarts it from that instant instead.
    IO(work_a)->now_ms = 90000u;
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
    TEST_ASSERT_EQUAL_UINT32(90000u + (2u * (embed_u32)IDEMIP_TCP_MSL_MS), IO(work_a)->ctl.time_wait_deadline);
}

// sec 3.4.2: "For this specification the MSL is taken to be 2 minutes."
void test_the_maximum_segment_lifetime_is_two_minutes(void)
{
    TEST_ASSERT_EQUAL_UINT32(2u * 60u * 1000u, (embed_u32)IDEMIP_TCP_MSL_MS);
}

// The peer's own retransmission of its FIN carries the FIN's sequence number, which RCV.NXT has
// already passed, so the sec 3.4 Table 6 test makes it unacceptable and the first check answers it:
// "<SEQ=SND.NXT><ACK=RCV.NXT><CTL=ACK>". That acknowledgment is what brings the peer out of LAST-ACK. The
// fifth check adds "and restart the 2 MSL timeout", and it is this FIN that it names.
void test_a_retransmitted_fin_in_time_wait_is_out_of_window_and_drawn_an_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_TIME_WAIT, 101u, 101u, 301u, 4096u);
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_TIME_WAIT, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.seq);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->reply.ack);

    // The last data of the peer with the same FIN ends at RCV.NXT too.
    seg(work_a, 290u, 101u, 11u, 10u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);

    // Old data, and a FIN that ends at another number, get the acknowledgment alone.
    seg(work_a, 290u, 101u, 10u, 10u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
    seg(work_a, 280u, 101u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_2MSL);
}

// RFC 5681 sec 4.2: "Out-of-order data segments SHOULD be acknowledged immediately, in order to accelerate loss
// recovery." A FIN alone past a gap shows the loss of the octets before it in the same way.
void test_a_bare_fin_past_a_gap_draws_an_immediate_acknowledgment(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 520u, 100u, 1u, 0u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.acceptable);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACK);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->reply.ack);
}

// "Do not process the FIN if the state is CLOSED, LISTEN, or SYN-SENT since the SEG.SEQ cannot be
// validated", and a segment held for later has octets before the FIN still missing, so its FIN waits
// too.
void test_a_fin_behind_missing_octets_is_not_processed(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 540u, 100u, 41u, 40u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_HOLD);
    TEST_ASSERT_FALSE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CLOSING);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(500u, IO(work_a)->vars.rcv_nxt);
}

// sec 3.10.7.4 seventh: "One could tailor actual segments to fit this assumption by trimming off any
// portions that lie outside the window (including SYN and FIN)". The FIN sits after the last data
// octet, so a segment carrying more text than the window has room for has its FIN outside it too, and
// RCV.NXT stops short of the FIN's sequence number rather than passing over it.
void test_a_fin_past_the_right_window_edge_is_trimmed_with_the_text(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 4u);
    seg(work_a, 500u, 100u, 11u, 10u, (embed_u8)(IDEMIP_TCP_FIN | IDEMIP_TCP_ACK));
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(504u, IO(work_a)->vars.rcv_nxt, "only the four octets the window held are taken");
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_CLOSING,
                              "a FIN outside the window closed the connection");
    TEST_ASSERT_EQUAL_INT_MESSAGE((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state,
                                  "the connection moved on a FIN it never passed over");
}

// --- what the entries refuse --------------------------------------------------

// sec 3.10.7.4 covers SYN-RECEIVED through TIME-WAIT; sec 3.10.7.1, sec 3.10.7.2 and sec 3.10.7.3
// hold the other three states, so segment refuses them rather than guessing.
void test_segment_refuses_the_three_states_the_other_sections_hold(void)
{
    conn(work_a, IDEMIP_TCP_STATE_CLOSED, 100u, 100u, 500u, 100u);
    seg(work_a, 500u, 100u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->state = IDEMIP_TCP_STATE_LISTEN;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->state = (IdemIpTcpState)(IDEMIP_TCP_STATE_TIME_WAIT + 1);
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// listen and syn_sent each hold one state and refuse every other.
void test_listen_and_syn_sent_each_hold_one_state(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 100u, 500u, 100u);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->state = IDEMIP_TCP_STATE_LISTEN;
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// A parse that names no address family reads nothing: no later call turns 5 into a pseudo-header.
void test_parse_refuses_a_version_that_names_no_pseudo_header(void)
{
    TcpIn.clear(work_a);
    embed_u16 total = wire(100u, 0u, (embed_u8)IDEMIP_TCP_SYN, 4096u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    IO(work_a)->parse_args.ip_version = 5u;
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->parse_args.ip_version = 4u;
    IO(work_a)->parse_args.seg = EMBED_NULL;
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// An entry is a function of its borrow alone, so the same segment on the same variables decides the
// same way however often it is run. The throttle counter is the one thing a repeat moves, and it is
// in the borrow, so a fresh borrow repeats exactly.
void test_the_same_segment_on_the_same_variables_decides_the_same_way(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 160u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    embed_u32 act = IO(work_a)->res.act;
    embed_u32 nxt = IO(work_a)->vars.rcv_nxt;
    embed_u32 una = IO(work_a)->vars.snd_una;

    conn(work_b, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_b, 500u, 160u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_b);
    TEST_ASSERT_EQUAL_UINT32(act, IO(work_b)->res.act);
    TEST_ASSERT_EQUAL_UINT32(nxt, IO(work_b)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(una, IO(work_b)->vars.snd_una);
}

// --- RFC 6675 sec 4, the scoreboard --------------------------------------------

// A connection with SACK: SND.UNA 2000 and SND.NXT 10000, so 8000 octets wait for an acknowledgment.
static void sack_conn(embed_u8 *w)
{
    conn(w, IDEMIP_TCP_STATE_ESTABLISHED, 2000u, 10000u, 5000u, 4096u);
    IO(w)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_SACK_OK;
}

// An ACK of @p ack with @p blocks SACK blocks, edges in pairs, run through the segment entry.
static void sack_seg(embed_u8 *w, embed_u32 ack, embed_u8 blocks, const embed_u32 *edges)
{
    seg(w, 5000u, ack, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(w)->opts.present = (blocks != 0u) ? (embed_u8)IDEMIP_TCP_IN_OPT_SACK : 0u;
    IO(w)->opts.sack_blocks = blocks;
    for (embed_u8 b = 0u; b < blocks; b++)
    {
        IO(w)->opts.sack_left[b] = edges[2u * b];
        IO(w)->opts.sack_right[b] = edges[(2u * b) + 1u];
    }
    TcpIn.segment(w);
}

// Update (): "each octet that is cumulatively ACKed or SACKed should be marked accordingly in the
// scoreboard data structure". A block joins each range it overlaps or touches. Only a block that marks
// a new octet makes the ACK an RFC 6675 sec 2 duplicate acknowledgment.
//
// RFC 2018 sec 5: "the data sender SHOULD record the selective acknowledgment for future reference."
// RFC 6675 sec 5: "Upon the receipt of any ACK containing SACK information, the scoreboard MUST be updated via the
// Update () routine."
// RFC 6675 sec 5: "Upon receipt of an ACK that does not cover RecoveryPoint, the following actions MUST be taken"
// RFC 8985 sec 4: "the sender MUST keep SACK scoreboard information on a per-connection basis"
void test_a_sack_block_marks_the_scoreboard_and_reports_new_information(void)
{
    sack_conn(work_a);
    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){3000u, 4000u});
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DUPACK) != 0u);
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) != 0u, "a new block was not reported");
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.sacked_left[0]);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.sacked_right[0]);

    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){3000u, 4000u});
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) == 0u, "a block seen before was new");

    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){3500u, 4500u});
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) != 0u);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32(4500u, IO(work_a)->ctl.sacked_right[0]);

    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){4500u, 5000u});
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(1u, IO(work_a)->ctl.sacked_count, "a touching block made a second range");
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.sacked_right[0]);

    sack_seg(work_a, 2000u, 2u, (const embed_u32[]){6000u, 7000u, 2100u, 2200u});
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.sacked_count);

    // One block across the gap between two ranges joins all three.
    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){2200u, 3000u});
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) != 0u);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32(6000u, IO(work_a)->ctl.sacked_left[0]);
    TEST_ASSERT_EQUAL_UINT32(7000u, IO(work_a)->ctl.sacked_right[0]);
    TEST_ASSERT_EQUAL_UINT32(2100u, IO(work_a)->ctl.sacked_left[1]);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.sacked_right[1]);
}

// An octet below SND.UNA is cumulatively acknowledged, so the scoreboard lets it go.
void test_a_cumulative_acknowledgment_trims_the_scoreboard(void)
{
    sack_conn(work_a);
    IO(work_a)->ctl.sacked_left[0] = 3000u;
    IO(work_a)->ctl.sacked_right[0] = 4000u;
    IO(work_a)->ctl.sacked_left[1] = 5000u;
    IO(work_a)->ctl.sacked_right[1] = 6000u;
    IO(work_a)->ctl.sacked_count = 2u;

    sack_seg(work_a, 3500u, 0u, EMBED_NULL);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACKED) != 0u);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) == 0u);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32(3500u, IO(work_a)->ctl.sacked_left[0]);

    sack_seg(work_a, 4000u, 0u, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.sacked_left[0]);

    sack_seg(work_a, 7000u, 0u, EMBED_NULL);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.sacked_count);
}

// A block outside SND.UNA to SND.NXT names no octet that waits for an acknowledgment. A block that
// starts below SND.UNA keeps only its octets above it.
void test_a_sack_block_outside_the_flight_is_not_kept(void)
{
    sack_conn(work_a);
    sack_seg(work_a, 2000u, 4u, (const embed_u32[]){1000u, 1500u, 9000u, 11000u, 1000u, 2000u, 3000u, 3000u});
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) == 0u);

    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){1500u, 2500u});
    TEST_ASSERT_EQUAL_UINT8(1u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32(2000u, IO(work_a)->ctl.sacked_left[0]);
    TEST_ASSERT_EQUAL_UINT32(2500u, IO(work_a)->ctl.sacked_right[0]);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) != 0u);
}

// IDEMIP_TCP_SACK_RANGES bounds the scoreboard. A block that does not fit takes the place of the
// highest range, or is not kept where it is the highest itself.
void test_a_full_scoreboard_gives_way_from_its_highest_range(void)
{
    TEST_ASSERT_EQUAL_UINT32(4u, (embed_u32)IDEMIP_TCP_SACK_RANGES);
    sack_conn(work_a);
    sack_seg(work_a, 2000u, 4u, (const embed_u32[]){3000u, 3100u, 4000u, 4100u, 5000u, 5100u, 6000u, 6100u});
    TEST_ASSERT_EQUAL_UINT8(4u, IO(work_a)->ctl.sacked_count);

    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){7000u, 7100u});
    TEST_ASSERT_TRUE_MESSAGE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) == 0u, "a block not kept was reported");
    TEST_ASSERT_EQUAL_UINT32(6000u, IO(work_a)->ctl.sacked_left[3]);

    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){2500u, 2600u});
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) != 0u);
    TEST_ASSERT_EQUAL_UINT8(4u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(2500u, IO(work_a)->ctl.sacked_left[3], "the highest range did not give way");

    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){2300u, 2400u});
    TEST_ASSERT_EQUAL_UINT32(2300u, IO(work_a)->ctl.sacked_left[2]);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.sacked_left[0]);
    TEST_ASSERT_EQUAL_UINT32(4000u, IO(work_a)->ctl.sacked_left[1]);
}

#if IDEMIP_ENABLE_TCP_DSACK
// The option has IDEMIP_TCP_SACK_BLOCKS_MAX blocks at most. A duplicate takes the place of one more block where there
// is room, and with none the blocks of the data above RCV.NXT go alone.
//
// RFC 2018 sec 4: "The data receiver SHOULD include as many distinct SACK blocks as possible in the SACK option."
void test_a_duplicate_takes_no_place_in_a_full_sack_option(void)
{
    TcpPcbCtl *const ctl = &IO(work_a)->ctl;
    for (embed_u8 blocks = 0u; blocks <= IDEMIP_TCP_SACK_BLOCKS_MAX; blocks++)
    {
        for (embed_u8 i = 0u; i < IDEMIP_TCP_SACK_BLOCKS_MAX; i++)
        {
            ctl->sack_left[i] = (i < blocks) ? 2000u + (i * 1000u) : 0u;
            ctl->sack_right[i] = (i < blocks) ? 2500u + (i * 1000u) : 0u;
        }
        ctl->dup_left = 500u;
        ctl->dup_right = 1000u;
        const embed_u8 want = (blocks < IDEMIP_TCP_SACK_BLOCKS_MAX) ? (embed_u8)(blocks + 1u) : blocks;
        TEST_ASSERT_EQUAL_UINT8(want, idemip_tcp_sack_blocks(ctl, 1000u));
        idemip_tcp_sack_sent(ctl);
        TEST_ASSERT_EQUAL_UINT8(blocks, idemip_tcp_sack_blocks(ctl, 1000u));
    }
}
#endif

// RFC 2883 sec 5: "If the SACK sequence space is less than this cumulative ACK, it is an indication that
// the segment identified by the SACK block has been received more than once by the receiver." Else the
// first block is a D-SACK block where the second block holds it. A first block that the second does not
// hold, and a lone block above the ACK, are no D-SACK. Without IDEMIP_ENABLE_TCP_RACK, tcp_in reports
// none.
//
// RFC 2883 sec 5: "An implementation MUST NOT compare the sequence space in the SACK block to the TCP state variable
// snd.una"
void test_a_dsack_block_is_reported_with_its_edges(void)
{
    const embed_u32 dsack = IDEMIP_ENABLE_TCP_RACK ? (embed_u32)IDEMIP_TCP_IN_ACT_DSACK : 0u;
    sack_conn(work_a);
    sack_seg(work_a, 3000u, 1u, (const embed_u32[]){2500u, 3000u});
    TEST_ASSERT_EQUAL_UINT32(dsack, IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DSACK);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_RACK ? 2500u : 0u, IO(work_a)->res.dsack_left);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_RACK ? 3000u : 0u, IO(work_a)->res.dsack_right);

    sack_seg(work_a, 3000u, 2u, (const embed_u32[]){4000u, 4500u, 3500u, 5000u});
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(dsack, IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DSACK, "the second block holds it");
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_RACK ? 4000u : 0u, IO(work_a)->res.dsack_left);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_ENABLE_TCP_RACK ? 4500u : 0u, IO(work_a)->res.dsack_right);

    sack_seg(work_a, 3000u, 2u, (const embed_u32[]){6000u, 6500u, 3500u, 5000u});
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DSACK, "past the second block");
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->res.dsack_left);
    sack_seg(work_a, 3000u, 2u, (const embed_u32[]){3000u, 5500u, 3500u, 5000u});
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DSACK, "below the second block");
    sack_seg(work_a, 3000u, 1u, (const embed_u32[]){6000u, 6500u});
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_DSACK, "a lone block above the ACK");
}

// RFC 2018 sec 2 enables SACK only where both SYNs carried SACK-permitted, so a connection without it
// keeps no scoreboard.
void test_a_connection_without_sack_keeps_no_scoreboard(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 2000u, 10000u, 5000u, 4096u);
    sack_seg(work_a, 2000u, 1u, (const embed_u32[]){3000u, 4000u});
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.sacked_count);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_SACKED) == 0u);
}

// --- RFC 3168, Explicit Congestion Notification ---------------------------------

#define ECN_SETUP_SYN ((embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE | IDEMIP_TCP_CWR))
#define ECN_SETUP_SYN_ACK ((embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | IDEMIP_TCP_ECE))

// RFC 3168 sec 5: the ECN field is two bits. The parse keeps the two low-order bits that the caller
// gives and no others.
void test_parse_keeps_the_two_bits_of_the_ecn_field(void)
{
    TcpIn.clear(work_a);
    embed_u16 total = wire(300u, 101u, (embed_u8)IDEMIP_TCP_ACK, 4096u, EMBED_NULL, 0u, EMBED_NULL, 0u);
    aim_parse(work_a, total, 0u);
    IO(work_a)->parse_args.ecn = 0xFEu;
    TcpIn.parse(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_HEX8((embed_u8)IDEMIP_ECN_ECT0, IO(work_a)->seg.ecn);
}

// RFC 3168 sec 6.1.1: "If a host has received an ECN-setup SYN packet, then it MAY send an ECN-setup
// SYN-ACK packet." "When Host B sends an ECN-setup SYN-ACK packet, it sets the ECE flag but not the
// CWR flag."
void test_a_listener_that_takes_part_answers_an_ecn_setup_syn_with_an_ecn_setup_syn_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    IO(work_a)->vars.iss = 300u;
    seg(work_a, 100u, 0u, 1u, 0u, ECN_SETUP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)ECN_SETUP_SYN_ACK, IO(work_a)->reply.flags);
}

// RFC 3168: "Otherwise, it MUST NOT send an ECN-setup SYN-ACK packet." A SYN with ECE alone is not the setup
// form, and a listener that does not take part never sets ECE.
//
// RFC 9768 sec 3.1.3 has a server with AccECN take each combination that it does not know as a SYN for AccECN. That
// SYN,ACK has CWR for a SYN that came as Not-ECT, and it is no ECN-setup SYN-ACK either.
// RFC 3168 sec 6.1.1: "A host that is not willing to use ECN on a TCP connection SHOULD clear both the ECE and CWR
// flags in all non-ECN-setup SYN and/or SYN-ACK packets that it sends to indicate this unwillingness."
// RFC 3168 sec 6.1.1: "Receivers MUST correctly handle all forms of the non-ECN-setup SYN and SYN-ACK packets."
void test_a_listener_sends_a_plain_syn_ack_unless_both_ends_take_part(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ECE));
    TcpIn.listen(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) == 0u);
    TEST_ASSERT_EQUAL_HEX16(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK | (IDEMIP_ENABLE_TCP_ACCECN ? IDEMIP_TCP_CWR : 0u),
                            IO(work_a)->reply.flags);

    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    seg(work_a, 100u, 0u, 1u, 0u, ECN_SETUP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) == 0u);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), IO(work_a)->reply.flags);
}

// "If a host has received at least one non-ECN-setup SYN or non-ECN-setup SYN-ACK packet, then it
// SHOULD NOT set ECT on data packets." An ECN-setup SYN-ACK has ECE without CWR, so a SYN-ACK with
// both is not one.
//
// RFC 3168 sec 6.1.1: "A host MUST NOT set ECT on data packets unless it has sent at least one ECN-setup SYN or
// ECN-setup SYN-ACK packet,"
// RFC 3168 sec 6.1.1: "that host MUST process these packets as specified for an ECN- capable connection."
// RFC 3168 sec 6.1.1: "Receivers MUST correctly handle all forms of the non-ECN-setup SYN and SYN-ACK packets."
void test_the_active_end_uses_ecn_only_after_an_ecn_setup_syn_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 101u, 1u, 0u, ECN_SETUP_SYN_ACK);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) != 0u);
    TEST_ASSERT_EQUAL_HEX16_MESSAGE((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags,
                                    "the third segment of the handshake echoes no congestion");

    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 101u, 1u, 0u, (embed_u8)(ECN_SETUP_SYN_ACK | IDEMIP_TCP_CWR));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_OK) == 0u);
}

// RFC 9293 sec 3.10.7.3 fourth: a SYN without ACK in SYN-SENT is a simultaneous open, and its
// SYN,ACK follows the rule of the passive end.
void test_a_simultaneous_open_answers_an_ecn_setup_syn_with_an_ecn_setup_syn_ack(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 100u, 101u, 0u, 4096u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_SETUP;
    IO(work_a)->vars.iss = 100u;
    seg(work_a, 300u, 0u, 1u, 0u, ECN_SETUP_SYN);
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)ECN_SETUP_SYN_ACK, IO(work_a)->reply.flags);
}

// RFC 3168 sec 6.1.3: the receiver "continues to set the ECN-Echo flag in all the ACK packets it
// sends ... until it receives a CWR packet". "If another CE packet is received by the data receiver,
// the receiver would once again send ACK packets with the ECN-Echo flag set."
//
// RFC 3168 sec 6.1.1: "that host MUST process these packets as specified for an ECN- capable connection."
// RFC 3168 sec 6.1.5: "the TCP data receiver SHOULD ignore the ECN field on arriving data packets that are outside of
// the receiver's current window."
// RFC 3168 sec 6.1.5: "the TCP data receiver SHOULD ignore the CE codepoint on out-of-window packets."
void test_a_ce_data_packet_starts_the_echo_and_a_cwr_packet_ends_it(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_CE;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) != 0u);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->reply.flags);

    seg(work_a, 540u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_ECT0;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_HEX16_MESSAGE((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->reply.flags,
                                    "the echo stopped before a CWR packet");

    seg(work_a, 580u, 100u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_CWR));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) == 0u);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);

    seg(work_a, 620u, 100u, 40u, 40u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_CWR));
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_CE;
    TcpIn.segment(work_a);
    TEST_ASSERT_EQUAL_HEX16_MESSAGE((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->reply.flags,
                                    "a CE packet with CWR did not start the echo again");
}

// RFC 3168 sec 6.1.4: "Current TCP receivers have no mechanisms for reducing traffic on the ACK-path in
// response to congestion notification." So CE on a pure ACK starts no echo. A connection without ECN
// keeps no echo.
void test_ce_on_a_pure_ack_or_off_an_ecn_connection_starts_no_echo(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    seg(work_a, 500u, 150u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_CE;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) == 0u);

    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 100u, 40u, 40u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_CE;
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) == 0u);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)IDEMIP_TCP_ACK, IO(work_a)->reply.flags);
}

// RFC 3168 sec 6.1.6: "if a window probe arrives with the CE codepoint set, then the receiver SHOULD
// respond to the ECN indications." A probe sits at RCV.NXT. Sec 6.1.5 has the receiver "ignore the CE
// codepoint on out-of-window packets", and another segment outside a shut window is not a probe.
void test_a_ce_window_probe_starts_the_echo(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 1000u, 0u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    seg(work_a, 1000u, 100u, 1u, 1u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_CE;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) != 0u);
    TEST_ASSERT_EQUAL_HEX16((embed_u16)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE), IO(work_a)->reply.flags);

    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 1000u, 0u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    seg(work_a, 990u, 100u, 5u, 5u, (embed_u8)IDEMIP_TCP_ACK);
    IO(work_a)->seg.ecn = (embed_u8)IDEMIP_ECN_CE;
    TcpIn.segment(work_a);
    TEST_ASSERT_FALSE(IO(work_a)->res.acceptable);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECE_OWED) == 0u);
}

// RFC 3168 sec 6.1.2: "If the sender receives an ECN-Echo (ECE) ACK packet ... then the sender knows
// that congestion was encountered in the network". The module reports it, and the caller cuts the
// window. Off an ECN connection, an ECE bit is not an echo.
void test_an_ece_ack_on_an_ecn_connection_reports_congestion(void)
{
    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    seg(work_a, 500u, 150u, 0u, 0u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ECE) != 0u);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ACKED) != 0u);

    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_ECN_OK;
    seg(work_a, 500u, 150u, 0u, 0u, (embed_u8)IDEMIP_TCP_ACK);
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ECE) == 0u);

    conn(work_a, IDEMIP_TCP_STATE_ESTABLISHED, 100u, 200u, 500u, 1000u);
    seg(work_a, 500u, 150u, 0u, 0u, (embed_u8)(IDEMIP_TCP_ACK | IDEMIP_TCP_ECE));
    TcpIn.segment(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->res.act & IDEMIP_TCP_IN_ACT_ECE) == 0u);
}

// --- RFC 7413 TCP Fast Open --------------------------------------------------

#if IDEMIP_ENABLE_TCP_FASTOPEN

// The parse of a SYN that carries @p opts_len octets of options.
static void fastopen_parse(embed_u8 *w, embed_u8 flags, const embed_u8 *opts, embed_u16 opts_len)
{
    TcpIn.clear(w);
    const embed_u16 total = wire(100u, 0u, flags, 4096u, opts, opts_len, EMBED_NULL, 0u);
    aim_parse(w, total, 0u);
    TcpIn.parse(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
}

// RFC 7413 sec 4.1.1: "Kind 1 byte: value = 34", and the Cookie is "0, or 4 to 16 bytes (Length - 2)". A parse reads
// the Cookie of a SYN, from the shortest to the longest.
// RFC 7413 sec 9: "Current and new implementations SHOULD use option (34)."
void test_parse_reads_the_fast_open_cookie_of_a_syn(void)
{
    static const embed_u8 eight[12] = {34u, 10u, 0xC0u, 0xC1u, 0xC2u, 0xC3u, 0xC4u, 0xC5u, 0xC6u, 0xC7u, 1u, 1u};
    fastopen_parse(work_a, (embed_u8)IDEMIP_TCP_SYN, eight, 12u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_IN_OPT_FASTOPEN, IO(work_a)->opts.present);
    TEST_ASSERT_EQUAL_UINT8(8u, IO(work_a)->opts.fastopen_len);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(eight + 2u, IO(work_a)->opts.fastopen_cookie, 8u);

    static const embed_u8 sixteen[20] = {34u,   18u,   0x00u, 0x01u, 0x02u, 0x03u, 0x04u, 0x05u, 0x06u, 0x07u,
                                         0x08u, 0x09u, 0x0Au, 0x0Bu, 0x0Cu, 0x0Du, 0x0Eu, 0x0Fu, 1u,    1u};
    fastopen_parse(work_a, (embed_u8)IDEMIP_TCP_SYN, sixteen, 20u);
    TEST_ASSERT_EQUAL_UINT8(16u, IO(work_a)->opts.fastopen_len);
    TEST_ASSERT_EQUAL_HEX8(0x0Fu, IO(work_a)->opts.fastopen_cookie[15]);

    static const embed_u8 four[8] = {34u, 6u, 0xA0u, 0xA1u, 0xA2u, 0xA3u, 1u, 1u};
    fastopen_parse(work_a, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK), four, 8u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(4u, IO(work_a)->opts.fastopen_len, "the cookie of a SYN,ACK was not read");
}

// RFC 7413 sec 4.2.1: the client "sends a SYN packet with a Fast Open option with a Length field of 0 (empty cookie
// field)". An option of Length 2 is that request, and carries no cookie.
void test_parse_reads_a_cookie_request(void)
{
    static const embed_u8 request[4] = {34u, 2u, 1u, 1u};
    fastopen_parse(work_a, (embed_u8)IDEMIP_TCP_SYN, request, 4u);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_IN_OPT_FASTOPEN, IO(work_a)->opts.present);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->opts.fastopen_len);
}

// RFC 7413 sec 4.1.1: "Options with invalid Length values or without the SYN flag set MUST be ignored."
// RFC 7413 sec 4.1.1: "limited by remaining space in the options field. The number MUST be even."
void test_parse_ignores_a_fast_open_option_at_an_invalid_length_or_without_a_syn(void)
{
    static const embed_u8 len4[4] = {34u, 4u, 0xA0u, 0xA1u};
    static const embed_u8 len7[8] = {34u, 7u, 0xA0u, 0xA1u, 0xA2u, 0xA3u, 0xA4u, 1u};
    static const embed_u8 len20[20] = {34u, 20u};
    static const embed_u8 len6[8] = {34u, 6u, 0xA0u, 0xA1u, 0xA2u, 0xA3u, 1u, 1u};
    fastopen_parse(work_a, (embed_u8)IDEMIP_TCP_SYN, len4, 4u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->opts.present, "a Length of 4 was read");
    fastopen_parse(work_a, (embed_u8)IDEMIP_TCP_SYN, len7, 8u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->opts.present, "an odd Length was read");
    fastopen_parse(work_a, (embed_u8)IDEMIP_TCP_SYN, len20, 20u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->opts.present, "a Length past 18 was read");
    fastopen_parse(work_a, (embed_u8)IDEMIP_TCP_ACK, len6, 8u);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->opts.present, "the option of a segment with no SYN was read");
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->opts.fastopen_len);
}

// RFC 7413 sec 4.2.2 step 4: "Buffer the data and notify the application", and step 5: "If the FastOpened flag is
// set, the packet acknowledges the SYN and data sequence."
void test_listen_takes_the_data_of_a_syn_that_fast_opened(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_FASTOPEN;
    seg(work_a, 100u, 0u, 6u, 5u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_PSH));
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_SYN_RECEIVED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_TEXT | IDEMIP_TCP_IN_ACT_PUSH,
                            IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->res.text_seq);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->res.text_off);
    TEST_ASSERT_EQUAL_UINT16(5u, IO(work_a)->res.text_len);
    TEST_ASSERT_EQUAL_UINT32(106u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(4091u, IO(work_a)->vars.rcv_wnd);
    TEST_ASSERT_EQUAL_UINT32(106u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT32(106u, IO(work_a)->ctl.last_ack_sent);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_FASTOPEN) != 0u);
}

// The data past RCV.WND is not taken, and the SYN,ACK acknowledges only what was.
void test_listen_takes_only_the_window_of_a_fast_open_syn(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 3u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_FASTOPEN;
    seg(work_a, 100u, 0u, 6u, 5u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_ACK | IDEMIP_TCP_IN_ACT_TEXT, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_UINT16(3u, IO(work_a)->res.text_len);
    TEST_ASSERT_EQUAL_UINT32(104u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->vars.rcv_wnd);
    TEST_ASSERT_EQUAL_UINT32(104u, IO(work_a)->reply.ack);
}

// RFC 7413 sec 4.2.2 step 5: "Otherwise, it acknowledges only the SYN sequence." A SYN with no FastOpened flag, and a
// FastOpened SYN with no data, take no text.
void test_listen_acknowledges_only_the_syn_without_fast_open_data(void)
{
    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    seg(work_a, 100u, 0u, 6u, 5u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_ACK, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.ack);

    conn(work_a, IDEMIP_TCP_STATE_LISTEN, 0u, 0u, 0u, 4096u);
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_FASTOPEN;
    seg(work_a, 100u, 0u, 1u, 0u, (embed_u8)IDEMIP_TCP_SYN);
    TcpIn.listen(work_a);
    TEST_ASSERT_EQUAL_HEX32(IDEMIP_TCP_IN_ACT_ACK, IO(work_a)->res.act);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->reply.ack);
    TEST_ASSERT_EQUAL_UINT32(4096u, IO(work_a)->vars.rcv_wnd);
}

// RFC 7413 sec 4.2.2: the client takes the SYN-ACK of a server that acknowledged only the SYN. SND.UNA moves to ISS+1,
// the data of the SYN stays unacknowledged, and the connection is ESTABLISHED.
void test_syn_sent_takes_a_syn_ack_that_acknowledges_only_the_syn(void)
{
    conn(work_a, IDEMIP_TCP_STATE_SYN_SENT, 1000u, 1006u, 0u, 4096u);
    IO(work_a)->vars.iss = 1000u;
    IO(work_a)->ctl.flags = (embed_u16)IDEMIP_TCP_CTL_FASTOPEN;
    seg(work_a, 5000u, 1001u, 1u, 0u, (embed_u8)(IDEMIP_TCP_SYN | IDEMIP_TCP_ACK));
    TcpIn.syn_sent(work_a);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATE_ESTABLISHED, (int)IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(1001u, IO(work_a)->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32(1006u, IO(work_a)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(1u, IO(work_a)->res.acked);
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN
