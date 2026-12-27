// idemIP v0.4.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for the RFC 9293 sec 3.3.1 Transmission Control Blocks. It tests the contract,
// not the protocol:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. the published offsets are ordered, non-overlapping, and inside IDEMIP_TCP_PCB_BORROW
//   5. clear zeroes the four tables and marks the borrow, and a borrow never cleared is refused
//   6. an index past a table, a missing address operand, and a state sec 3.3.2 does not name are
//      refused
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"
#include "src/tcp/tcp_pcb.h"

#include "src/tcp/tcp_defines.h"
#include "support/borrows.h"
#include "support/text_fields.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each so
// a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_TCP_PCB_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_TCP_PCB_BORROW + 16))
static embed_u8 *work_b;

#define TCB_BYTES ((embed_word)IDEMIP_TCP_PCBS << IDEMIP_TCP_PCB_ENTRY_SHIFT)
#define LISTEN_BYTES ((embed_word)IDEMIP_TCP_LISTEN_PCBS << IDEMIP_TCP_LISTEN_ENTRY_SHIFT)
#define SEG_BYTES ((embed_word)IDEMIP_TCP_SEGS << IDEMIP_TCP_SEG_ENTRY_SHIFT)
#define OOSEQ_ENTRIES ((embed_word)IDEMIP_TCP_PCBS * IDEMIP_TCP_OOSEQ_SEGS)
#define OOSEQ_BYTES (OOSEQ_ENTRIES << IDEMIP_TCP_OOSEQ_ENTRY_SHIFT)
#define FASTOPEN_BYTES ((embed_word)IDEMIP_TCP_FASTOPEN_ENTRIES << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT)
#define TABLES_BYTES (TCB_BYTES + LISTEN_BYTES + SEG_BYTES + OOSEQ_BYTES + FASTOPEN_BYTES)

// This suite is about the connection table and not about either IP version, so it runs on whichever
// family the build carries - IPv4 where there is one, IPv6 otherwise - and the few cases that are
// about one version's own address rules say which, and stand aside where that version is absent.
// The pair below is that family's documentation prefix: RFC 5737 sec 3's 192.0.2.0/24, or RFC 3849
// sec 4's 2001:DB8::/32.
#if IDEMIP_ENABLE_IPV4
#define G_IP_VERSION 4u
// The version this suite's records are NOT on, which is what a lookup uses to show that the version
// is part of the key. It names no layer this build has to carry, which is the point.
#define G_OTHER_VERSION 6u
#define G_ADDR_OCTETS 4u
static const embed_u8 g_local[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 1u};
static const embed_u8 g_remote[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 9u};
#else
#define G_IP_VERSION 6u
#define G_OTHER_VERSION 4u
#define G_ADDR_OCTETS 16u
static const embed_u8 g_local[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                            0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x01u};
static const embed_u8 g_remote[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                             0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x09u};
#endif

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_TCP_PCB_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_TCP_PCB_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_TCP_PCB_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_TCP_PCB_BORROW");
    }
}

static void check_zero(const embed_u8 *w, embed_word off, embed_word len, const char *what)
{
    for (embed_word i = 0; i < len; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, w[off + i], what);
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_tcp_pcb);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_tcp_pcb);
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
    TcpPcb.open(w);
    TcpPcb.opt(w);
    TcpPcb.route(w);
    TcpPcb.close(w);
    TcpPcb.bind(w);
    TcpPcb.connect(w);
    TcpPcb.load(w);
    TcpPcb.store(w);
    TcpPcb.accept(w);
    TcpPcb.listen(w);
    TcpPcb.unlisten(w);
    TcpPcb.find(w);
    TcpPcb.find_listener(w);
    TcpSeg.alloc(w);
    TcpSeg.load(w);
    TcpSeg.sent(w);
    TcpSeg.free(w);
    TcpOos.alloc(w);
    TcpOos.load(w);
    TcpOos.free(w);
    TcpFastopen.put(w);
    TcpFastopen.off(w);
    TcpFastopen.get(w);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    TcpPcb.clear(EMBED_NULL);
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The map is public, so a reader can place all five regions without opening the .c. Each starts where
// the one before it ends, and the last ends inside the borrow.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_TCP_PCB_OFF_IO);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_TCP_PCB_OFF_IO + EMBED_SIZEOF(TcpPcbIo), (embed_word)IDEMIP_TCP_PCB_OFF_CTX);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_TCP_PCB_OFF_TCB >= (embed_word)IDEMIP_TCP_PCB_OFF_CTX,
                             "the TCB table overlaps the context");
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_TCP_PCB_OFF_TCB + TCB_BYTES, (embed_word)IDEMIP_TCP_PCB_OFF_LISTEN);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_TCP_PCB_OFF_LISTEN + LISTEN_BYTES, (embed_word)IDEMIP_TCP_PCB_OFF_SEG);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_TCP_PCB_OFF_SEG + SEG_BYTES, (embed_word)IDEMIP_TCP_PCB_OFF_OOSEQ);
    TEST_ASSERT_EQUAL_UINT((embed_word)IDEMIP_TCP_PCB_OFF_OOSEQ + OOSEQ_BYTES, (embed_word)IDEMIP_TCP_PCB_OFF_FASTOPEN);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_TCP_PCB_OFF_FASTOPEN + FASTOPEN_BYTES <=
                                 (embed_word)IDEMIP_TCP_PCB_BORROW,
                             "the cookie cache runs past IDEMIP_TCP_PCB_BORROW");
    TEST_ASSERT_TRUE_MESSAGE(EMBED_SIZEOF(TcpPcbIo) <= (embed_word)IDEMIP_TCP_PCB_CTX_BYTES,
                             "the operand block runs into the TCB table");
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_TCP_PCB_OFF_IO, IDEMIP_TCP_PCB_IO(work_a));
}

// Zeroed, never cleared: every entry must refuse rather than read tables that were never zeroed.
void test_an_uncleared_borrow_is_refused(void)
{
    IDEMIP_TCP_PCB_IO(work_a)->addr.bind.ip = g_local;
    IDEMIP_TCP_PCB_IO(work_a)->addr.connect.ip = g_remote;
    IDEMIP_TCP_PCB_IO(work_a)->listen_args.ip = g_local;
    IDEMIP_TCP_PCB_IO(work_a)->find_args.local_ip = g_local;
    IDEMIP_TCP_PCB_IO(work_a)->find_args.remote_ip = g_remote;

    TcpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.unlisten(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpOos.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpOos.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.route(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpSeg.sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpFastopen.put(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpFastopen.off(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
}

// --- clear -------------------------------------------------------------------

void test_clear_zeroes_the_five_tables(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_TCP_PCB_OFF_CTX, .val = 0xEE,
               .bytes = (embed_word)IDEMIP_TCP_PCB_BORROW - IDEMIP_TCP_PCB_OFF_CTX);
    TcpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_a)->status);
    check_zero(work_a, IDEMIP_TCP_PCB_OFF_TCB, TCB_BYTES, "clear left a TCB unzeroed");
    check_zero(work_a, IDEMIP_TCP_PCB_OFF_LISTEN, LISTEN_BYTES, "clear left a listener unzeroed");
    check_zero(work_a, IDEMIP_TCP_PCB_OFF_SEG, SEG_BYTES, "clear left a send-queue segment unzeroed");
    check_zero(work_a, IDEMIP_TCP_PCB_OFF_OOSEQ, OOSEQ_BYTES, "clear left a held segment unzeroed");
    check_zero(work_a, IDEMIP_TCP_PCB_OFF_FASTOPEN, FASTOPEN_BYTES, "clear left a cookie cache entry unzeroed");
}

// A zeroed TCB is RFC 9293 sec 3.3.2's CLOSED, "the state when there is no TCB", so that is what a
// cleared borrow reports.
void test_clear_reports_no_connection(void)
{
    IDEMIP_TCP_PCB_IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IDEMIP_TCP_PCB_IO(work_a)->vars.snd_nxt = 0x11223344u;
    IDEMIP_TCP_PCB_IO(work_a)->ctl.cwnd = 4096u;
    TcpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, IDEMIP_TCP_PCB_IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_PCB_IO(work_a)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_PCB_IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IDEMIP_TCP_PCB_IO(work_a)->index);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_PORT_ANY, IDEMIP_TCP_PCB_IO(work_a)->port);
}

// A second clear is the same call on the same bytes, so it reports the same thing.
void test_clear_repeats(void)
{
    TcpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_a)->status);
}

// The operand block is the caller's. clear reports through the result members and leaves the operands
// where they were.
void test_clear_leaves_the_operands_alone(void)
{
    IDEMIP_TCP_PCB_IO(work_a)->addr.bind.port = 80u;
    IDEMIP_TCP_PCB_IO(work_a)->addr.bind.ip = g_local;
    IDEMIP_TCP_PCB_IO(work_a)->segment.args.seq = 0xDEADBEEFu;
    TcpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_UINT16(80u, IDEMIP_TCP_PCB_IO(work_a)->addr.bind.port);
    TEST_ASSERT_EQUAL_PTR(g_local, IDEMIP_TCP_PCB_IO(work_a)->addr.bind.ip);
    TEST_ASSERT_EQUAL_HEX32(0xDEADBEEFu, IDEMIP_TCP_PCB_IO(work_a)->segment.args.seq);
}

#define IO(w) IDEMIP_TCP_PCB_IO(w)

static embed_u16 open_pcb(embed_u8 *w)
{
    IO(w)->open_args.ip_version = G_IP_VERSION;
    TcpPcb.open(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(w)->index);
    return IO(w)->index;
}

// --- two borrows -------------------------------------------------------------

// The borrow IS the connection table, and the operand block is in it, so two tables share no byte at
// all. This is the property the whole storage model rests on: a call on one borrow reaches no byte
// of the other, and each holds its own RFC 9293 sec 3.3.1 TCBs.
void test_two_borrows_share_no_byte(void)
{
    TcpPcb.clear(work_a);
    TcpPcb.clear(work_b);

    // The same index in each borrow is a different TCB, so both can hold the same four-tuple.
    embed_u16 a = open_pcb(work_a);
    embed_u16 b = open_pcb(work_b);
    TEST_ASSERT_EQUAL_UINT16(a, b);

    IDEMIP_TCP_PCB_IO(work_a)->pcb_args.index = a;
    TcpPcb.load(work_a);
    IDEMIP_TCP_PCB_IO(work_a)->vars.snd_nxt = 1000u;
    IDEMIP_TCP_PCB_IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    IDEMIP_TCP_PCB_IO(work_a)->pcb_args.index = a;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_a)->status);

    IDEMIP_TCP_PCB_IO(work_b)->pcb_args.index = b;
    TcpPcb.load(work_b);
    IDEMIP_TCP_PCB_IO(work_b)->vars.snd_nxt = 2000u;
    IDEMIP_TCP_PCB_IO(work_b)->state = IDEMIP_TCP_STATE_LISTEN;
    IDEMIP_TCP_PCB_IO(work_b)->pcb_args.index = b;
    TcpPcb.store(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_b)->status);

    // b's store did not reach a's TCB.
    IDEMIP_TCP_PCB_IO(work_a)->pcb_args.index = a;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT32(1000u, IDEMIP_TCP_PCB_IO(work_a)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_PCB_IO(work_a)->state);

    // And a whole clear on a leaves b's TCB where b put it.
    TcpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_a)->status);
    IDEMIP_TCP_PCB_IO(work_b)->pcb_args.index = b;
    TcpPcb.load(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_b)->status);
    TEST_ASSERT_EQUAL_UINT32(2000u, IDEMIP_TCP_PCB_IO(work_b)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_LISTEN, IDEMIP_TCP_PCB_IO(work_b)->state);
}

// Every entry that names a row by index has two ways to be given one it cannot use: an index outside
// the table, which the suite covers elsewhere, and an index inside it naming a row nobody opened. The
// second is the one a caller reaches by holding an index across a close, and each entry has to refuse
// it rather than read the free row's fields. A cleared borrow has no row in use, so index zero is
// inside every table and open in none of them.
void test_every_entry_refuses_a_row_that_is_not_in_use(void)
{
    TcpPcb.clear(work_a);

    IO(work_a)->opt_args.index = 0u;
    IO(work_a)->opt_args.tos = 0u;
    IO(work_a)->opt_args.ttl = 64u;
    IO(work_a)->opt_args.r2 = 0u;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "opt took a TCB nobody opened");

    IO(work_a)->pcb_args.index = 0u;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "load took a TCB nobody opened");

    IO(work_a)->segment.args.index = 0u;
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "seg_load took a segment nobody allocated");

    IO(work_a)->segment.args.index = 0u;
    TcpSeg.sent(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "seg_sent took a segment nobody allocated");

    IO(work_a)->segment.args.index = 0u;
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "seg_free took a segment nobody allocated");

    IO(work_a)->held.args.index = 0u;
    TcpOos.load(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "oos_load took a hold nobody allocated");

    IO(work_a)->held.args.index = 0u;
    TcpOos.free(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "oos_free took a hold nobody allocated");

    IO(work_a)->accept_args.index = 0u;
    IO(work_a)->accept_args.listener = IDEMIP_TCP_PCB_NONE;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "accept took a TCB nobody opened");

    IO(work_a)->segment.args.pcb = 0u;
    IO(work_a)->segment.args.data = EMBED_NULL;
    IO(work_a)->segment.args.len = 0u;
    IO(work_a)->segment.args.seq = 100u;
    IO(work_a)->segment.args.flags = IDEMIP_TCP_ACK;
    IO(work_a)->segment.args.opts = 0u;
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "seg_alloc queued a segment on a TCB nobody opened");

    IO(work_a)->held.args.pcb = 0u;
    IO(work_a)->held.args.seq = 100u;
    IO(work_a)->held.args.desc = 1u;
    IO(work_a)->held.args.offset = 0u;
    IO(work_a)->held.args.len = 8u;
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "oos_alloc held a segment for a TCB nobody opened");
}

// A clear on one borrow reaches no byte of the other's tables.
void test_a_clear_on_one_borrow_leaves_the_other_tables_untouched(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + IDEMIP_TCP_PCB_OFF_TCB, .val = 0xC3, .bytes = TABLES_BYTES);
    TcpPcb.clear(work_a);
    for (embed_word i = 0; i < TABLES_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[IDEMIP_TCP_PCB_OFF_TCB + i], "a clear crossed into b's tables");
    }
    TcpPcb.clear(work_b);
    check_zero(work_b, IDEMIP_TCP_PCB_OFF_TCB, TABLES_BYTES, "clear left an entry unzeroed");
}

// --- the RFC 9293 sec 3.3.2 states -------------------------------------------

// The eleven states, CLOSED first because it "represents the state when there is no TCB", which is
// what a zeroed entry holds.
void test_the_eleven_states_of_section_3_3_2(void)
{
    TEST_ASSERT_EQUAL_INT(0, (int)IDEMIP_TCP_STATE_CLOSED);
    TEST_ASSERT_EQUAL_INT(1, (int)IDEMIP_TCP_STATE_LISTEN);
    TEST_ASSERT_EQUAL_INT(2, (int)IDEMIP_TCP_STATE_SYN_SENT);
    TEST_ASSERT_EQUAL_INT(3, (int)IDEMIP_TCP_STATE_SYN_RECEIVED);
    TEST_ASSERT_EQUAL_INT(4, (int)IDEMIP_TCP_STATE_ESTABLISHED);
    TEST_ASSERT_EQUAL_INT(5, (int)IDEMIP_TCP_STATE_FIN_WAIT_1);
    TEST_ASSERT_EQUAL_INT(6, (int)IDEMIP_TCP_STATE_FIN_WAIT_2);
    TEST_ASSERT_EQUAL_INT(7, (int)IDEMIP_TCP_STATE_CLOSE_WAIT);
    TEST_ASSERT_EQUAL_INT(8, (int)IDEMIP_TCP_STATE_CLOSING);
    TEST_ASSERT_EQUAL_INT(9, (int)IDEMIP_TCP_STATE_LAST_ACK);
    TEST_ASSERT_EQUAL_INT(10, IDEMIP_TCP_STATE_TIME_WAIT);
    TEST_ASSERT_EQUAL_INT((int)IDEMIP_TCP_STATES, (int)IDEMIP_TCP_STATE_TIME_WAIT + 1);
}

// A state no section 3.3.2 name maps to cannot be stored, and retrying it can never succeed.
void test_a_state_section_3_3_2_does_not_name_is_refused(void)
{
    TcpPcb.clear(work_a);
    IDEMIP_TCP_PCB_IO(work_a)->pcb_args.index = 0u;
    IDEMIP_TCP_PCB_IO(work_a)->state = (IdemIpTcpState)(IDEMIP_TCP_STATE_TIME_WAIT + 1);
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
}

// RFC 9293 sec 3.4: "the actual sequence number space is finite, though large. This space ranges from
// 0 to 2^32 - 1." Every one of the eleven sec 3.3.1 variables is that wide.
void test_the_section_3_3_1_variables_are_each_a_sequence_space_wide(void)
{
    TEST_ASSERT_EQUAL_UINT(11u * EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IdemIpTcpVars));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.snd_una));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.snd_nxt));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.snd_wnd));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.snd_up));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.snd_wl1));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.snd_wl2));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.iss));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.rcv_nxt));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.rcv_wnd));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.rcv_up));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IDEMIP_TCP_PCB_IO(work_a)->vars.irs));
}

// --- the bounds on an operand ------------------------------------------------

// An index no entry has is refused, and reporting it as BUSY would have the caller retry a call that
// can never succeed. Each of the four tables is bounded by its own count.
void test_an_index_past_a_table_is_refused(void)
{
    TcpPcb.clear(work_a);

    IDEMIP_TCP_PCB_IO(work_a)->pcb_args.index = (embed_u16)IDEMIP_TCP_PCBS;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);

    IDEMIP_TCP_PCB_IO(work_a)->pcb_args.index = (embed_u16)IDEMIP_TCP_LISTEN_PCBS;
    TcpPcb.unlisten(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);

    IDEMIP_TCP_PCB_IO(work_a)->segment.args.index = (embed_u16)IDEMIP_TCP_SEGS;
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);

    IDEMIP_TCP_PCB_IO(work_a)->held.args.index = (embed_u16)OOSEQ_ENTRIES;
    TcpOos.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpOos.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);

    // A queue entry names the TCB it belongs to, so that index is bounded too.
    IDEMIP_TCP_PCB_IO(work_a)->segment.args.pcb = (embed_u16)IDEMIP_TCP_PCBS;
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    IDEMIP_TCP_PCB_IO(work_a)->held.args.pcb = (embed_u16)IDEMIP_TCP_PCBS;
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
}

// A bind, a connect and a listen read IDEMIP_TCP_PCB_ADDR_BYTES from the operand, so a null one is
// refused rather than dereferenced.
void test_a_missing_address_operand_is_refused(void)
{
    TcpPcb.clear(work_a);
    IDEMIP_TCP_PCB_IO(work_a)->addr.bind.index = 0u;
    IDEMIP_TCP_PCB_IO(work_a)->addr.bind.ip = EMBED_NULL;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);

    IDEMIP_TCP_PCB_IO(work_a)->addr.connect.index = 0u;
    IDEMIP_TCP_PCB_IO(work_a)->addr.connect.ip = EMBED_NULL;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);

    IDEMIP_TCP_PCB_IO(work_a)->listen_args.ip = EMBED_NULL;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IDEMIP_TCP_PCB_IO(work_a)->index);

    IDEMIP_TCP_PCB_IO(work_a)->find_args.local_ip = g_local;
    IDEMIP_TCP_PCB_IO(work_a)->find_args.remote_ip = EMBED_NULL;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);

    IDEMIP_TCP_PCB_IO(work_a)->find_args.local_ip = EMBED_NULL;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
}

// A load that reports nothing leaves nothing of a former load behind.
void test_a_refused_load_reports_no_connection(void)
{
    TcpPcb.clear(work_a);
    IDEMIP_TCP_PCB_IO(work_a)->info.local_port = 80u;
    IDEMIP_TCP_PCB_IO(work_a)->info.local_ip = g_local;
    IDEMIP_TCP_PCB_IO(work_a)->vars.rcv_nxt = 7u;
    IDEMIP_TCP_PCB_IO(work_a)->ctl.rto = 3000u;
    IDEMIP_TCP_PCB_IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IDEMIP_TCP_PCB_IO(work_a)->pcb_args.index = (embed_u16)IDEMIP_TCP_PCBS;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_TCP_PCB_IO(work_a)->info.local_port);
    TEST_ASSERT_NULL(IDEMIP_TCP_PCB_IO(work_a)->info.local_ip);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_PCB_IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_PCB_IO(work_a)->ctl.rto);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, IDEMIP_TCP_PCB_IO(work_a)->state);
}

// A queue read that reports nothing leaves nothing of a former read behind.
void test_a_refused_queue_read_reports_no_segment(void)
{
    TcpPcb.clear(work_a);
    IDEMIP_TCP_PCB_IO(work_a)->segment.info.seq = 5u;
    IDEMIP_TCP_PCB_IO(work_a)->segment.info.len = 6u;
    IDEMIP_TCP_PCB_IO(work_a)->held.info.seq = 7u;
    IDEMIP_TCP_PCB_IO(work_a)->held.info.len = 8u;
    IDEMIP_TCP_PCB_IO(work_a)->segment.args.index = (embed_u16)IDEMIP_TCP_SEGS;
    IDEMIP_TCP_PCB_IO(work_a)->held.args.index = (embed_u16)OOSEQ_ENTRIES;
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TcpOos.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_TCP_PCB_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_PCB_IO(work_a)->segment.info.seq);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_TCP_PCB_IO(work_a)->segment.info.len);
    TEST_ASSERT_EQUAL_UINT32(0u, IDEMIP_TCP_PCB_IO(work_a)->held.info.seq);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_TCP_PCB_IO(work_a)->held.info.len);
}

// The out-of-order queue pins a receive descriptor per held segment, and idemip_config.h's
// IDEMIP_MAX_PINNED_FRAMES counts IDEMIP_TCP_PCBS times IDEMIP_TCP_OOSEQ_SEGS of them, so the table
// holds exactly that many.
void test_the_out_of_order_table_holds_what_the_pin_bound_counts(void)
{
    TEST_ASSERT_TRUE_MESSAGE(OOSEQ_ENTRIES <= IDEMIP_MAX_PINNED_FRAMES,
                             "the held-segment table outgrew the pin bound the receive ring is sized against");

    // What the module hands out, rather than what the macro says: every TCB fills its own hold, and
    // the next allocation on any of them is BUSY.
    TcpPcb.clear(work_a);
    embed_word held = 0u;
    for (embed_u16 p = 0u; p < (embed_u16)IDEMIP_TCP_PCBS; p++)
    {
        embed_u16 idx = open_pcb(work_a);
        TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, idx);
        for (embed_u16 n = 0u; n < (embed_u16)IDEMIP_TCP_OOSEQ_SEGS; n++)
        {
            IDEMIP_TCP_PCB_IO(work_a)->held.args.pcb = idx;
            IDEMIP_TCP_PCB_IO(work_a)->held.args.seq = 1000u + (embed_u32)(n * 100u);
            IDEMIP_TCP_PCB_IO(work_a)->held.args.len = 100u;
            IDEMIP_TCP_PCB_IO(work_a)->held.args.desc = 0u;
            IDEMIP_TCP_PCB_IO(work_a)->held.args.offset = 0u;
            TcpOos.alloc(work_a);
            TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_TCP_PCB_IO(work_a)->status,
                                          "a TCB refused a hold inside its own bound");
            held++;
        }
        // sec 3.10.7.4 SHLD-31 holds a segment for later processing; past the bound there is nowhere
        // to hold it, which is BUSY rather than ERR because an oos_free frees one.
        IDEMIP_TCP_PCB_IO(work_a)->held.args.pcb = idx;
        IDEMIP_TCP_PCB_IO(work_a)->held.args.seq = 9000u;
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IDEMIP_TCP_PCB_IO(work_a)->status,
                                      "a TCB took a hold past IDEMIP_TCP_OOSEQ_SEGS");
    }
    TEST_ASSERT_EQUAL_UINT_MESSAGE(OOSEQ_ENTRIES, held, "the table handed out a different count than it holds");
}

// =============================================================================
// The behavior. Everything above tests the phase-2 contract; everything below
// tests the RFC 9293 logic, with the vectors the RFC's own figures print.
// =============================================================================

// A store carries the whole variable set, so a caller loads, adjusts and stores. That is the shape
// every behavior case below uses.
static IdemIpStatus put_state(embed_u8 *w, embed_u16 idx, IdemIpTcpState s)
{
    IO(w)->pcb_args.index = idx;
    TcpPcb.load(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    IO(w)->state = s;
    IO(w)->pcb_args.index = idx;
    TcpPcb.store(w);
    return IO(w)->status;
}

static IdemIpTcpState get_state(embed_u8 *w, embed_u16 idx)
{
    IO(w)->pcb_args.index = idx;
    TcpPcb.load(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    return IO(w)->state;
}

// The legal path into each of the eleven states, so an edge test starts from a state the TCB reached
// the way RFC 9293 says it is reached. CLOSED needs no step; the rest are walked in order.
static const IdemIpTcpState g_path[IDEMIP_TCP_STATES][4] = {
    /* CLOSED       */ {IDEMIP_TCP_STATE_CLOSED},
    /* LISTEN       */ {IDEMIP_TCP_STATE_LISTEN},
    /* SYN-SENT     */ {IDEMIP_TCP_STATE_SYN_SENT},
    /* SYN-RECEIVED */ {IDEMIP_TCP_STATE_SYN_RECEIVED},
    /* ESTABLISHED  */ {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED},
    /* FIN-WAIT-1   */ {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_STATE_FIN_WAIT_1},
    /* FIN-WAIT-2   */
    {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_STATE_FIN_WAIT_1, IDEMIP_TCP_STATE_FIN_WAIT_2},
    /* CLOSE-WAIT   */ {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_STATE_CLOSE_WAIT},
    /* CLOSING      */
    {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_STATE_FIN_WAIT_1, IDEMIP_TCP_STATE_CLOSING},
    /* LAST-ACK     */
    {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_STATE_CLOSE_WAIT, IDEMIP_TCP_STATE_LAST_ACK},
    /* TIME-WAIT    */
    {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED, IDEMIP_TCP_STATE_FIN_WAIT_1, IDEMIP_TCP_STATE_TIME_WAIT},
};

static const embed_u8 g_path_len[IDEMIP_TCP_STATES] = {0u, 1u, 1u, 1u, 2u, 3u, 4u, 3u, 4u, 4u, 4u};

// A fresh borrow, one TCB, walked to the named state along the path above.
static embed_u16 reach(embed_u8 *w, IdemIpTcpState target)
{
    TcpPcb.clear(w);
    embed_u16 idx = open_pcb(w);
    for (embed_u8 i = 0; i < g_path_len[target]; i++)
    {
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, put_state(w, idx, g_path[target][i]),
                                      "a step of the legal path into the state was refused");
    }
    TEST_ASSERT_EQUAL_INT((int)target, (int)get_state(w, idx));
    return idx;
}

// The RFC 9293 transition relation, written here from the document rather than from tcp_pcb.c. A '1'
// is a transition some section of RFC 9293 states; a '.' is one no section states. Columns and rows
// are in the sec 3.3.2 order the enum uses.
//
// row = the state the TCB is in, column = the state the store asks for
//
//                        CLOSED  LISTEN  SYNSENT SYNRCVD ESTAB   FW1     FW2     CLWAIT  CLOSING LASTACK TIMEWAIT
static const char *g_edges[IDEMIP_TCP_STATES] = {
    /* CLOSED       */ "1111.......", // sec 3.10.1 LISTEN and SYN-SENT; sec 3.10.7.2 SYN-RECEIVED
    /* LISTEN       */ "1111.......", // sec 3.10.1 SYN-SENT; sec 3.10.7.2; sec 3.10.4 CLOSED
    /* SYN-SENT     */ "1.111.....1", // sec 3.10.7.3 fourth; sec 3.10.7.3 second; sec 3.5.2 TIME-WAIT
    /* SYN-RECEIVED */ "11.111.1..1", // sec 3.10.7.4 second/fourth/fifth/eighth; sec 3.10.4; sec 3.5.2
    /* ESTABLISHED  */ "1...11.1..1", // Figure 5 CLOSE and rcv FIN; sec 3.10.5; sec 3.5.2
    /* FIN-WAIT-1   */ "1....11.1.1", // Figure 5 rcv ACK of FIN, rcv FIN; note 2 TIME-WAIT; sec 3.10.5
    /* FIN-WAIT-2   */ "1.....1...1", // Figure 5 rcv FIN TIME-WAIT; sec 3.10.5 CLOSED
    /* CLOSE-WAIT   */ "1......1.11", // Figure 5 CLOSE LAST-ACK; sec 3.10.5; sec 3.5.2
    /* CLOSING      */ "1.......1.1", // Figure 5 rcv ACK of FIN TIME-WAIT; sec 3.10.5
    /* LAST-ACK     */ "1........11", // Figure 5 rcv ACK of FIN CLOSED; sec 3.5.2
    /* TIME-WAIT    */ "1.........1", // Figure 5 Timeout=2MSL CLOSED, the one way out
};

// --- open --------------------------------------------------------------------

// RFC 9293 sec 3.10.1: "Create a new transmission control block (TCB) to hold connection state
// information." It is created in sec 3.3.2's CLOSED, which "represents the state when there is no
// TCB", with all three queues empty.
void test_open_creates_a_tcb_in_the_state_that_has_no_connection(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT8(G_IP_VERSION, IO(work_a)->info.ip_version);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->info.unsent);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->info.unacked);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->info.ooseq);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->info.listener);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_IP_DEFAULT_TTL, IO(work_a)->info.ttl);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->vars.snd_nxt);
}

// A version naming neither RFC 791 sec 3.1 nor RFC 8200 sec 3 is refused, and no later call turns 5
// into an address family, so it is ERR rather than BUSY.
void test_open_refuses_a_version_that_names_no_address_family(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->open_args.ip_version = 0u;
    TcpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->open_args.ip_version = 5u;
    TcpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);
}

// A table with every TCB open is BUSY, since RFC 9293 sec 3.10.4's "Delete TCB" frees one. A close
// then makes the same call succeed, which is what separates BUSY from ERR.
void test_a_full_table_is_busy_and_a_close_makes_the_same_call_succeed(void)
{
    TcpPcb.clear(work_a);
    embed_u16 first = open_pcb(work_a);
    for (embed_u16 i = 1u; i < IDEMIP_TCP_PCBS; i++)
    {
        (void)open_pcb(work_a);
    }
    IO(work_a)->open_args.ip_version = G_IP_VERSION;
    TcpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);

    IO(work_a)->pcb_args.index = first;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->open_args.ip_version = G_IP_VERSION;
    TcpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(first, IO(work_a)->index);
}

// Every open reports a TCB no other open reported, which is what makes the reported index a name.
void test_every_open_reports_a_different_tcb(void)
{
    TcpPcb.clear(work_a);
    embed_u16 seen = 0u;
    for (embed_u16 i = 0u; i < IDEMIP_TCP_PCBS; i++)
    {
        embed_u16 idx = open_pcb(work_a);
        TEST_ASSERT_TRUE_MESSAGE((seen & (embed_u16)(1u << idx)) == 0u, "open reported a TCB twice");
        seen = (embed_u16)(seen | (embed_u16)(1u << idx));
    }
}

// RFC 9293 sec 3.10.4 CLOSED STATE: "return 'error: connection does not exist'". A TCB that is not
// open is that case, and no retry creates it.
void test_a_call_on_a_tcb_that_is_not_open_is_refused(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->pcb_args.index = 0u;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->state = IDEMIP_TCP_STATE_CLOSED;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->addr.bind.index = 0u;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 80u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->addr.connect.index = 0u;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// --- bind and connect --------------------------------------------------------

// The local half of what RFC 9293 sec 3.3.1 lists in the TCB, "the local and remote IP addresses and
// port numbers", which sec 3.10.1's OPEN fills in. Sec 3.9.1.1 MUST-43 has the application
// give the local address.
void test_bind_sets_the_local_half_of_the_four_tuple(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 80u;
    IO(work_a)->addr.bind.zone = 0u;
    IO(work_a)->addr.bind.pin = 3u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(80u, IO(work_a)->port);

    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(80u, IO(work_a)->info.local_port);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->info.pin);
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_local, IO(work_a)->info.local_ip, G_ADDR_OCTETS);
    // A bind reads its own version's address and no further: RFC 791 sec 3.1's four octets or
    // RFC 8200 sec 3's sixteen. Whatever the version does not reach stays zero.
    for (embed_word i = G_ADDR_OCTETS; i < IDEMIP_TCP_PCB_ADDR_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8(0u, IO(work_a)->info.local_ip[i]);
    }
}

// RFC 6056 sec 3.2: "ephemeral port selection algorithms should use the whole range 1024-65535", and
// "Ephemeral port selection algorithms SHOULD use the largest possible port range, since this reduces
// the chances of an off-path attacker of guessing the selected port numbers." A bind of
// IDEMIP_TCP_PCB_PORT_ANY draws inside the pool and never below 1024.
void test_a_bind_of_port_any_draws_from_the_ephemeral_pool(void)
{
    TcpPcb.clear(work_a);
    embed_u16 a = open_pcb(work_a);
    embed_u16 b = open_pcb(work_a);

    IO(work_a)->addr.bind.index = a;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0x1234ABCDu;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 p1 = IO(work_a)->port;

    IO(work_a)->addr.bind.index = b;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0x5678BEEFu;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 p2 = IO(work_a)->port;

    TEST_ASSERT_TRUE_MESSAGE(p1 >= IDEMIP_TCP_PCB_PORT_EPH_FIRST, "a drawn port fell below the pool");
    TEST_ASSERT_TRUE_MESSAGE(p2 >= IDEMIP_TCP_PCB_PORT_EPH_FIRST, "a drawn port fell below the pool");
    TEST_ASSERT_TRUE_MESSAGE(p1 != p2, "two draws handed out the same local port");
    // sec 3.2 bounds the pool below at the first non-System Port, and above at the last port there is.
    TEST_ASSERT_TRUE_MESSAGE(p1 >= 1024u && p2 >= 1024u, "an ephemeral port must not fall in the System Ports");

    // The pool is wider than RFC 6335 sec 6's Dynamic Ports alone, which sec 3.2 says an ephemeral
    // algorithm should not confine itself to.
    TEST_ASSERT_TRUE_MESSAGE(IDEMIP_TCP_PCB_PORT_EPH_COUNT > (65535u - 49152u + 1u),
                             "the pool is no larger than the Dynamic Ports");
}

// RFC 6056 sec 3.1: "Port numbers that are currently in use by a TCP in the LISTEN state should not
// be allowed for use as ephemeral ports. If this rule is not complied with, an attacker could
// potentially 'steal' an incoming connection to a local server application in at least two different
// ways." A word that lands on a listener's port must step past it.
void test_the_ephemeral_draw_steps_over_a_port_a_listener_holds(void)
{
    TcpPcb.clear(work_a);
    // The port a zero word lands on, so the draw's first candidate is the one the listener holds.
    embed_u16 served = (embed_u16)IDEMIP_TCP_PCB_PORT_EPH_FIRST;
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = served;
    IO(work_a)->listen_args.zone = 0u;
    IO(work_a)->listen_args.pin = 0u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_MESSAGE(served, IO(work_a)->port, "the draw handed out a port a listener is serving");
    TEST_ASSERT_TRUE(IO(work_a)->port >= IDEMIP_TCP_PCB_PORT_EPH_FIRST);

    // RFC 9293 sec 3.9.1.1 MUST-42 is the converse and still holds: a named bind of that same port
    // stands, because a LISTEN must be possible alongside a connection on the same local port.
    embed_u16 other = open_pcb(work_a);
    IO(work_a)->addr.bind.index = other;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = served;
    IO(work_a)->addr.bind.rand = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "MUST-42's named bind must not be refused");
    TEST_ASSERT_EQUAL_UINT16(served, IO(work_a)->port);
}

// RFC 6056 sec 3.3.1's check_suitable_port is what the walk asks of each candidate, and a port
// another connection already holds is not suitable: sec 2.3 wants a "Selection of ephemeral ports
// such that they result in unique instance-ids (five-tuples)", and two connections here cannot share
// a local port unless the rest of the tuple differs, which the draw cannot know yet: bind runs before
// connect. So the draw steps over it and hands out the next one that is free.
void test_the_ephemeral_draw_steps_over_a_port_another_connection_holds(void)
{
    TcpPcb.clear(work_a);
    // The port a zero word lands on, taken by a named bind before the draw is asked for one.
    const embed_u16 held = (embed_u16)IDEMIP_TCP_PCB_PORT_EPH_FIRST;
    embed_u16 first = open_pcb(work_a);
    IO(work_a)->addr.bind.index = first;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = held;
    IO(work_a)->addr.bind.rand = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    embed_u16 second = open_pcb(work_a);
    IO(work_a)->addr.bind.index = second;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_NOT_EQUAL_MESSAGE(held, IO(work_a)->port, "the draw handed out a port already bound");
    TEST_ASSERT_TRUE(IO(work_a)->port >= IDEMIP_TCP_PCB_PORT_EPH_FIRST);

    // The TCB doing the drawing is excepted from that test, so a re-bind of the same connection can
    // land where it already is rather than being refused by its own port.
    IO(work_a)->addr.bind.index = first;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(held, IO(work_a)->port, "a connection was refused by the port it already held");
}

// RFC 9293 sec 3.3.2 Figure 5 draws eleven states and no twelfth, so a store naming anything past
// TIME-WAIT names no state at all. Both ends of the move are read: the state the TCB is in and the
// one the caller is asking for, and a value outside the figure at either end is refused rather than
// indexed into the table of legal moves.
void test_a_store_naming_a_state_the_figure_does_not_draw_is_refused(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, IO(work_a)->state);

    IO(work_a)->state = (IdemIpTcpState)(IDEMIP_TCP_STATE_TIME_WAIT + 1);
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a state past TIME-WAIT was stored");

    // And the TCB is where it was, so nothing was written on the way to the refusal.
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_TCP_STATE_CLOSED, IO(work_a)->state, "the refused store moved the TCB");
}

// RFC 9293 sec 3.4.1: "A connection is defined by a pair of sockets", and how wide a socket's address
// is comes from the IP version. A version this build carries neither of names no width, so there is
// no pair to compare and the lookup refuses rather than comparing some number of octets it guessed.
void test_a_lookup_at_a_version_that_names_no_address_width_is_refused(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    IO(work_a)->addr.bind.index = pcb;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 5001u;
    IO(work_a)->addr.bind.rand = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.local_port = 5001u;
    IO(work_a)->find_args.remote_port = 5000u;
    IO(work_a)->find_args.local_zone = 0u;
    IO(work_a)->find_args.remote_zone = 0u;
    IO(work_a)->find_args.netif = 0u;
    IO(work_a)->find_args.ip_version = 5u; // neither 4 nor 6
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "find compared a pair of unknown width");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);

    IO(work_a)->find_args.ip_version = 5u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "find_listener compared an address of unknown width");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);
}

// RFC 6056 sec 3.3: "Ephemeral port selection algorithms SHOULD obfuscate the selection of their
// ephemeral ports, since this helps to mitigate a number of attacks that depend on the attacker's
// ability to guess or know the five-tuple that identifies the transport-protocol instance to be
// attacked." sec 3.3.1 Algorithm 1 draws the first candidate as
// "min_ephemeral + (random() % num_ephemeral)", so the caller's word is what places it and two
// different words on an empty table place it differently. A cursor walked from the last draw would
// hand out the next port every time, which one observed port tells an attacker.
void test_the_ephemeral_draw_follows_the_callers_random_word(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0x0F0F0F0Fu;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 first = IO(work_a)->port;
    TEST_ASSERT_TRUE(first >= IDEMIP_TCP_PCB_PORT_EPH_FIRST);

    // The same empty table, a different word: a cursor would hand out the same next port either way.
    TcpPcb.clear(work_a);
    idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0xF0F0F0F0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 second = IO(work_a)->port;
    TEST_ASSERT_TRUE(second >= IDEMIP_TCP_PCB_PORT_EPH_FIRST);
    TEST_ASSERT_NOT_EQUAL_MESSAGE(first, second, "the draw did not follow the caller's word");

    // And the same word twice on an empty table places it the same way, so the draw is a function of
    // the word rather than of a cursor the last call moved.
    TcpPcb.clear(work_a);
    idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->addr.bind.rand = 0x0F0F0F0Fu;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_UINT16(first, IO(work_a)->port);
}

// RFC 9293 sec 3.4.1: "A connection is defined by a pair of sockets." Two peers reaching one local
// socket are two connections, so both TCBs bind that port and the pair is what has to differ. A
// server that could not do this would serve one client per port for as long as that client stayed
// connected.
void test_two_connections_share_one_local_port_and_differ_by_the_remote_socket(void)
{
    static const embed_u8 peer_b[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 10u};
    TcpPcb.clear(work_a);
    embed_u16 a = open_pcb(work_a);
    embed_u16 b = open_pcb(work_a);

    IO(work_a)->addr.bind.index = a;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 80u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->addr.bind.index = b;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 80u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "a second connection could not take the local port the first holds");
    TEST_ASSERT_EQUAL_UINT16(80u, IO(work_a)->port);

    IO(work_a)->addr.connect.index = a;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 40000u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->addr.connect.index = b;
    IO(work_a)->addr.connect.ip = peer_b;
    IO(work_a)->addr.connect.port = 40001u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "two peers on one local socket are two connections");
}

// The pair is where uniqueness lives, so the same pair twice is BUSY: sec 3.10.4's "Delete TCB" frees
// it, and reporting ERR would abandon a four-tuple that is about to be free.
void test_the_same_pair_of_sockets_twice_is_busy(void)
{
    TcpPcb.clear(work_a);
    embed_u16 a = open_pcb(work_a);
    embed_u16 b = open_pcb(work_a);
    for (embed_u16 idx = a;; idx = b)
    {
        IO(work_a)->addr.bind.index = idx;
        IO(work_a)->addr.bind.ip = g_local;
        IO(work_a)->addr.bind.port = 80u;
        TcpPcb.bind(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        if (idx == b)
        {
            break;
        }
    }

    IO(work_a)->addr.connect.index = a;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 40000u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->addr.connect.index = b;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 40000u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "one pair of sockets was held twice");

    IO(work_a)->pcb_args.index = a;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->addr.connect.index = b;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 40000u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// A rebind of the same TCB to the port it already holds is the same call on the same bytes, so it
// reports the same thing rather than colliding with itself.
void test_a_rebind_of_the_same_tcb_repeats(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    for (int i = 0; i < 2; i++)
    {
        IO(work_a)->addr.bind.index = idx;
        IO(work_a)->addr.bind.ip = g_local;
        IO(work_a)->addr.bind.port = 443u;
        TcpPcb.bind(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT16(443u, IO(work_a)->port);
    }
}

// RFC 9293 sec 3.9.1.1 (MUST-45): "At all other times, a previous segment has either been sent or
// received on this connection, and TCP implementations MUST use the same local address that was used
// in those previous segments." The local socket is an OPEN parameter, so a TCB past sec 3.3.2's
// CLOSED refuses a bind and a connect, and no retry unsends that segment.
void test_the_local_socket_is_fixed_once_the_connection_left_closed(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_SYN_SENT));

    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 80u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.10.1: "if active and the remote socket is unspecified, return 'error: remote socket
// unspecified'". A remote port of zero is that, and no retry specifies it.
void test_connect_refuses_an_unspecified_remote_socket(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = IDEMIP_TCP_PCB_PORT_ANY;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.9.1.1 MUST-46: "A TCP implementation MUST reject as an error a local OPEN call for
// an invalid remote IP address (e.g., a broadcast or multicast address)". RFC 1122 sec 4.2.3.10
// carries the same sentence. RFC 1122 sec 3.2.1.3 adds the unspecified address, case (a), which
// "MUST NOT be sent, except as a source address as part of an initialization procedure by which the
// host learns its own IP address".
void test_connect_refuses_an_invalid_remote_ip_address(void)
{
#if !IDEMIP_ENABLE_IPV4
    // The rule is IPv4's own, over addresses this build has no layer to carry. Its IPv6 counterpart
    // below is the one that runs here.
    TEST_PASS();
#else
    static const embed_u8 all_hosts[IDEMIP_TCP_PCB_ADDR_BYTES] = {224u, 0u, 0u, 1u};     // class D
    static const embed_u8 limited[IDEMIP_TCP_PCB_ADDR_BYTES] = {255u, 255u, 255u, 255u}; // sec 3.2.1.3 (c)
    static const embed_u8 unspec4[IDEMIP_TCP_PCB_ADDR_BYTES] = {0u, 0u, 0u, 0u};
    static const embed_u8 *const bad4[3] = {all_hosts, limited, unspec4};

    for (embed_word i = 0; i < 3u; i++)
    {
        TcpPcb.clear(work_a);
        embed_u16 idx = open_pcb(work_a);
        IO(work_a)->addr.connect.index = idx;
        IO(work_a)->addr.connect.ip = bad4[i];
        IO(work_a)->addr.connect.port = 80u;
        TcpPcb.connect(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "MUST-46 rejects an invalid remote IP address");
    }

    // A unicast remote address at the same port is what MUST-46 leaves alone.
    TcpPcb.clear(work_a);
    embed_u16 ok = open_pcb(work_a);
    IO(work_a)->addr.connect.index = ok;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
#endif
}

// The same rule over RFC 4291: sec 2.7's FF00::/8 multicast and sec 2.5.2's unspecified address.
void test_connect_refuses_an_invalid_remote_ipv6_address(void)
{
#if !IDEMIP_ENABLE_IPV6
    // No IPv6 layer, so no v6 TCB to open and no such address to refuse.
    TEST_PASS();
#else
    static const embed_u8 all_nodes[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFFu, 0x02u, 0u, 0u, 0u, 0u, 0u, 0u,
                                                                  0u,    0u,    0u, 0u, 0u, 0u, 0u, 1u};
    static const embed_u8 unspec6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0u};
    static const embed_u8 global6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                                0u,    0u,    0u,    0u,    0u, 0u, 0u, 1u};
    static const embed_u8 *const bad6[2] = {all_nodes, unspec6};

    for (embed_word i = 0; i < 2u; i++)
    {
        TcpPcb.clear(work_a);
        IO(work_a)->open_args.ip_version = 6u;
        TcpPcb.open(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        IO(work_a)->addr.connect.index = IO(work_a)->index;
        IO(work_a)->addr.connect.ip = bad6[i];
        IO(work_a)->addr.connect.port = 80u;
        TcpPcb.connect(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "MUST-46 rejects an invalid remote IPv6 address");
    }

    TcpPcb.clear(work_a);
    IO(work_a)->open_args.ip_version = 6u;
    TcpPcb.open(work_a);
    IO(work_a)->addr.connect.index = IO(work_a)->index;
    IO(work_a)->addr.connect.ip = global6;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
#endif
}

// RFC 9293 sec 3.4.1: "A connection is defined by a pair of sockets." Two TCBs holding one pair are
// two records for one connection, and that is BUSY rather than ERR because closing the first frees
// the pair.
void test_a_four_tuple_another_open_tcb_holds_is_busy(void)
{
    TcpPcb.clear(work_a);
    embed_u16 a = open_pcb(work_a);
    embed_u16 b = open_pcb(work_a);

    // Both are left on the unbound local socket, so the pair the connect completes is the same one.
    IO(work_a)->addr.connect.index = a;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->addr.connect.index = b;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);

    // Closing the first frees the pair, which is why the refusal was BUSY and not ERR.
    IO(work_a)->pcb_args.index = a;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->addr.connect.index = b;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // A different remote port is a different pair, so it is not refused.
    embed_u16 c = open_pcb(work_a);
    IO(work_a)->addr.connect.index = c;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 443u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// --- the sec 3.3.1 variables round trip --------------------------------------

// RFC 9293 sec 3.3.1 Table 2 and Table 3, and the estimator and congestion state beside them, move
// between one TCB and the operand block whole.
void test_a_store_and_a_load_round_trip_every_variable(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);

    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->vars.snd_una = 100u;
    IO(work_a)->vars.snd_nxt = 101u;
    IO(work_a)->vars.snd_wnd = 65535u * 4u;
    IO(work_a)->vars.snd_up = 7u;
    IO(work_a)->vars.snd_wl1 = 300u;
    IO(work_a)->vars.snd_wl2 = 101u;
    IO(work_a)->vars.iss = 100u;
    IO(work_a)->vars.rcv_nxt = 301u;
    IO(work_a)->vars.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->vars.rcv_up = 9u;
    IO(work_a)->vars.irs = 300u;
    IO(work_a)->ctl.rto = 3000u;
    IO(work_a)->ctl.cwnd = 2u * IDEMIP_TCP_MSS;
    IO(work_a)->ctl.ssthresh = IDEMIP_TCP_WND;
    IO(work_a)->ctl.mss = IDEMIP_TCP_MSS;
    IO(work_a)->ctl.snd_scale = 7u;
    IO(work_a)->ctl.rcv_scale = 2u;
    IO(work_a)->ctl.sack_left[0] = 1000u;
    IO(work_a)->ctl.sack_right[0] = 1500u;
    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->vars = (IdemIpTcpVars){0};
    IO(work_a)->ctl = (TcpPcbCtl){0};
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->vars.snd_una);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(65535u * 4u, IO(work_a)->vars.snd_wnd);
    TEST_ASSERT_EQUAL_UINT32(7u, IO(work_a)->vars.snd_up);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->vars.snd_wl1);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_wl2);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->vars.iss);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_WND, IO(work_a)->vars.rcv_wnd);
    TEST_ASSERT_EQUAL_UINT32(9u, IO(work_a)->vars.rcv_up);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->vars.irs);
    TEST_ASSERT_EQUAL_UINT32(3000u, IO(work_a)->ctl.rto);
    TEST_ASSERT_EQUAL_UINT32(2u * IDEMIP_TCP_MSS, IO(work_a)->ctl.cwnd);
    TEST_ASSERT_EQUAL_UINT32(IDEMIP_TCP_WND, IO(work_a)->ctl.ssthresh);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_MSS, IO(work_a)->ctl.mss);
    TEST_ASSERT_EQUAL_UINT8(7u, IO(work_a)->ctl.snd_scale);
    TEST_ASSERT_EQUAL_UINT8(2u, IO(work_a)->ctl.rcv_scale);
    TEST_ASSERT_EQUAL_UINT32(1000u, IO(work_a)->ctl.sack_left[0]);
    TEST_ASSERT_EQUAL_UINT32(1500u, IO(work_a)->ctl.sack_right[0]);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_SYN_SENT, IO(work_a)->state);
}

// Every octet of TcpPcbCtl, not the handful the test above names. A store and a load are the only
// way the estimator, congestion, option and keepalive state of a TCB reaches a caller, so a field
// added to the struct or reordered inside it must still survive the trip.
void test_a_store_and_a_load_round_trip_every_octet_of_the_control_state(void)
{
    TcpPcbCtl want;
    for (embed_word i = 0; i < EMBED_SIZEOF(want); i++)
    {
        ((embed_u8 *)&want)[i] = (embed_u8)(0xA5u ^ (embed_u8)i); // distinct per octet, so a swap shows
    }
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->ctl = want;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->ctl = (TcpPcbCtl){0};
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_MEMORY_MESSAGE(&want, &IO(work_a)->ctl, EMBED_SIZEOF(want),
                                     "an octet of the control state did not survive a store and a load");
}

// RFC 9293 sec 3.8.3 MUST-21: "An application MUST be able to set the value for R2 for a particular
// connection", and sec 3.9.1.9 MUST-48: "The application layer MUST be able to specify the
// Differentiated Services field for segments that are sent on a connection." sec 3.10.1's OPEN fills
// both in.
void test_opt_sets_the_diffserv_field_and_the_r2_thresholds(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);

    // An open leaves R2 at the two bounds sec 3.8.3 asks for, and the Diffserv field at zero.
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_MAXRTX, IO(work_a)->ctl.r2);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_SYNMAXRTX, IO(work_a)->ctl.r2_syn);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->info.tos);

    IO(work_a)->opt_args.index = idx;
    IO(work_a)->opt_args.tos = 0xB8u; // RFC 2474 sec 4.2.1's EF codepoint in the six high bits
    IO(work_a)->opt_args.ttl = 32u;
    IO(work_a)->opt_args.r2 = 20u;
    IO(work_a)->opt_args.r2_syn = 10u;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0xB8u, IO(work_a)->info.tos, "MUST-48's Diffserv field is settable");
    // SHLD-21: the application can change it while the connection is open.
    static const IdemIpTcpState steps[] = {IDEMIP_TCP_STATE_SYN_SENT, IDEMIP_TCP_STATE_ESTABLISHED};
    for (embed_word i = 0u; i < EMBED_SIZEOF(steps) / EMBED_SIZEOF(steps[0]); i++)
    {
        IO(work_a)->state = steps[i];
        TcpPcb.store(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    IO(work_a)->opt_args.tos = 0x28u;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT8(0x28u, IO(work_a)->info.tos);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(32u, IO(work_a)->info.ttl, "MUST-49's Time to Live is settable");
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(20u, IO(work_a)->ctl.r2, "MUST-21's R2 is settable per connection");
    TEST_ASSERT_EQUAL_UINT8(10u, IO(work_a)->ctl.r2_syn);

    // Clause (d): "an interactive application might set R2 to 'infinity'", which is a threshold of
    // zero here.
    IO(work_a)->opt_args.index = idx;
    IO(work_a)->opt_args.r2 = 0u;
    IO(work_a)->opt_args.r2_syn = 0u;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.r2);

    // Clause (c) puts R2 above R1, so an R2 from 1 to R1 is refused, for data and for the SYN.
    IO(work_a)->opt_args.index = idx;
    IO(work_a)->opt_args.r2 = (embed_u8)IDEMIP_TCP_R1;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "an R2 at R1 was taken");
    IO(work_a)->opt_args.r2 = 0u;
    IO(work_a)->opt_args.r2_syn = 1u;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a SYN R2 below R1 was taken");
    IO(work_a)->opt_args.r2 = (embed_u8)(IDEMIP_TCP_R1 + 1u);
    IO(work_a)->opt_args.r2_syn = (embed_u8)(IDEMIP_TCP_R1 + 1u);
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->opt_args.r2 = 0u;
    IO(work_a)->opt_args.r2_syn = 0u;

    // An index that names no open TCB is ERR.
    IO(work_a)->opt_args.index = (embed_u16)IDEMIP_TCP_PCBS;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.8.4: "the application MUST be able to turn them on or off for each TCP connection
// (MUST-24), and they MUST default to off (MUST-25)", and the interval "MUST be configurable (MUST-27)
// and MUST default to no less than two hours (MUST-28)".
// RFC 9293 sec 3.8.6.3: "A TCP endpoint SHOULD implement a delayed ACK (SHLD-18)". An open gives the
// TCB the delay of IDEMIP_TCP_DELACK_MS, and opt turns it off and on again for the one connection.
void test_an_open_delays_the_acknowledgment_and_opt_turns_the_delay_off_and_on(void)
{
    TcpPcb.clear(work_a);
    const embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)IDEMIP_TCP_DELACK_MS, IO(work_a)->ctl.delack_ms,
                                     "an open TCB has no delayed ACK");

    IO(work_a)->opt_args = (TcpPcbOptArgs){0};
    IO(work_a)->opt_args.index = idx;
    IO(work_a)->opt_args.ack_now = EMBED_TRUE;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->ctl.delack_ms);

    IO(work_a)->opt_args.ack_now = EMBED_FALSE;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16((embed_u16)IDEMIP_TCP_DELACK_MS, IO(work_a)->ctl.delack_ms);
}

// RFC 3168 sec 6.1.1: "Before a TCP connection can use ECN, Host A sends an ECN-setup SYN packet".
// An open does not take part, and opt turns the part on and off for the one connection.
void test_an_open_does_not_use_ecn_and_opt_turns_it_on_and_off(void)
{
    TcpPcb.clear(work_a);
    const embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) == 0u);

    IO(work_a)->opt_args = (TcpPcbOptArgs){0};
    IO(work_a)->opt_args.index = idx;
    IO(work_a)->opt_args.ecn = EMBED_TRUE;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) != 0u);

    IO(work_a)->opt_args.ecn = EMBED_FALSE;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_TRUE((IO(work_a)->ctl.flags & IDEMIP_TCP_CTL_ECN_SETUP) == 0u);
}

void test_opt_turns_keep_alives_on_with_the_defaults_or_the_given_values_and_off_again(void)
{
    TcpPcb.clear(work_a);
    const embed_u16 idx = open_pcb(work_a);

    // An open leaves keep-alives off: MUST-25.
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(0u, IO(work_a)->ctl.keep_idle_ms, "an open TCB has keep-alives on");
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.keep_deadline);

    // On, with every value left at zero: the defaults, two hours first.
    IO(work_a)->opt_args = (TcpPcbOptArgs){0};
    IO(work_a)->opt_args.index = idx;
    IO(work_a)->opt_args.keepalive = EMBED_TRUE;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT32_MESSAGE(7200000u, IO(work_a)->ctl.keep_idle_ms, "MUST-28's two hours");
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_KEEP_INTVL_MS, IO(work_a)->ctl.keep_intvl_ms);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_TCP_KEEP_CNT, IO(work_a)->ctl.keep_cnt);

    // On, with the values the application gives: MUST-27.
    IO(work_a)->opt_args.keep_idle_ms = 60000u;
    IO(work_a)->opt_args.keep_intvl_ms = 5000u;
    IO(work_a)->opt_args.keep_cnt = 3u;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT32(60000u, IO(work_a)->ctl.keep_idle_ms);
    TEST_ASSERT_EQUAL_UINT32(5000u, IO(work_a)->ctl.keep_intvl_ms);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.keep_cnt);

    // A count of one is MUST-29's dead connection on one probe: ERR, and the TCB keeps what it had.
    IO(work_a)->opt_args.keep_cnt = 1u;
    IO(work_a)->opt_args.tos = 0xB8u;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT8(3u, IO(work_a)->ctl.keep_cnt);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->info.tos, "a refused opt changed the TCB");

    // Off again: MUST-24. The timer stops.
    IO(work_a)->ctl.keep_deadline = 12345u;
    IO(work_a)->ctl.keep_cnt_sent = 2u;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->opt_args = (TcpPcbOptArgs){0};
    IO(work_a)->opt_args.index = idx;
    TcpPcb.opt(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.keep_idle_ms);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->ctl.keep_intvl_ms);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.keep_cnt);
    TEST_ASSERT_EQUAL_UINT8(0u, IO(work_a)->ctl.keep_cnt_sent);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)IDEMIP_TCP_TIMER_OFF, IO(work_a)->ctl.keep_deadline);
}

// RFC 9293 sec 3.8.3 MUST-23: "R2 for a SYN segment MUST be set large enough to provide
// retransmission of the segment for at least 3 minutes." RFC 6298 (5.5) doubles RTO on each expiry
// from IDEMIP_TCP_RTO_INIT_MS under the IDEMIP_TCP_RTO_MAX_MS bound, so the default threshold has to
// carry the schedule past 180000 milliseconds. The thresholds are the ones of a TCB that the library opens.
void test_the_default_syn_r2_carries_three_minutes_of_retransmission(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->pcb_args.index = open_pcb(work_a);
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    const embed_u8 r2_syn = IO(work_a)->ctl.r2_syn;
    const embed_u8 r2 = IO(work_a)->ctl.r2;

    embed_u32 rto = (embed_u32)IDEMIP_TCP_RTO_INIT_MS;
    embed_u32 at = 0u;
    for (embed_u8 n = 0u; n < r2_syn; n++)
    {
        at += rto;
        rto <<= 1;
        if (rto > (embed_u32)IDEMIP_TCP_RTO_MAX_MS)
        {
            rto = (embed_u32)IDEMIP_TCP_RTO_MAX_MS;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(at >= 180000u, "MUST-23 wants at least 3 minutes before the SYN is given up on");

    // sec 3.8.3 SHLD-11: "The value of R2 SHOULD correspond to at least 100 seconds."
    rto = (embed_u32)IDEMIP_TCP_RTO_INIT_MS;
    at = 0u;
    for (embed_u8 n = 0u; n < r2; n++)
    {
        at += rto;
        rto <<= 1;
        if (rto > (embed_u32)IDEMIP_TCP_RTO_MAX_MS)
        {
            rto = (embed_u32)IDEMIP_TCP_RTO_MAX_MS;
        }
    }
    TEST_ASSERT_TRUE_MESSAGE(at >= 100000u, "SHLD-11 wants R2 to correspond to at least 100 seconds");
}

// RFC 7323 sec 2.2 shifts the 16-bit Window field left by Snd.Wind.Shift, up to
// IDEMIP_TCP_WS_MAX, so SND.WND must carry a value wider than the field it came from.
void test_the_send_window_carries_a_shifted_window_field(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    embed_u32 shifted = (embed_u32)0xFFFFu << IDEMIP_TCP_WS_MAX;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->vars.snd_wnd = shifted;
    IO(work_a)->state = IDEMIP_TCP_STATE_CLOSED;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_HEX32(shifted, IO(work_a)->vars.snd_wnd);
}

// A store whose state operand names none of the eleven is refused even on an open TCB, so the check
// on the operand is separate from the check on the entry.
void test_an_unnamed_state_is_refused_on_an_open_tcb(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    IO(work_a)->state = (IdemIpTcpState)(IDEMIP_TCP_STATE_TIME_WAIT + 1);
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_CLOSED, (int)get_state(work_a, idx));
}

// --- the sec 3.3.2 state machine ---------------------------------------------

// The relation table is read by column index, so a row of the wrong length would silently shift
// every destination after the typo.
void test_the_transition_relation_table_is_square(void)
{
    for (int from = 0; from < (int)IDEMIP_TCP_STATES; from++)
    {
        for (int to = 0; to < (int)IDEMIP_TCP_STATES; to++)
        {
            TEST_ASSERT_TRUE_MESSAGE(g_edges[from][to] == '1' || g_edges[from][to] == '.',
                                     "a cell of the transition relation is neither set nor clear");
        }
        // The eleven cells above hold no terminator. Thus the row is eleven wide when the next byte is
        // the terminator. A shorter row fails a cell check first, and this read stays in the row.
        TEST_ASSERT_TRUE_MESSAGE(g_edges[from][IDEMIP_TCP_STATES] == '\0',
                                 "a row of the transition relation is not eleven wide");
    }
}

// The whole eleven by eleven transition relation, checked against the table above, which was written
// from RFC 9293 rather than from the code. Figure 5 "is only a summary and must not be taken as the
// total specification", so the table also carries sec 3.5.2, sec 3.5.3 and sec 3.10 edges.
void test_every_transition_matches_the_relation_rfc_9293_states(void)
{
    for (int from = 0; from < (int)IDEMIP_TCP_STATES; from++)
    {
        for (int to = 0; to < (int)IDEMIP_TCP_STATES; to++)
        {
            embed_u16 idx = reach(work_a, (IdemIpTcpState)from);
            IdemIpStatus got = put_state(work_a, idx, (IdemIpTcpState)to);
            char msg[96];
            (void)TEXT_BUILD(msg, TEXT_SPEC(TEXT_LIT("transition "), MMGR_I64, TEXT_LIT(" -> "), MMGR_I64),
                             MMGR_VI64(from), MMGR_VI64(to));
            if (g_edges[from][to] == '1')
            {
                TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, got, msg);
                TEST_ASSERT_EQUAL_INT_MESSAGE(to, (int)get_state(work_a, idx), msg);
            }
            else
            {
                TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, got, msg);
                TEST_ASSERT_EQUAL_INT_MESSAGE(from, (int)get_state(work_a, idx), msg);
            }
        }
    }
}

// A store that does not change the state is a variable update, and RFC 9293 sec 3.10.7.4 updates
// variables in every one of the eight states it names, so it is permitted from all eleven.
void test_a_store_that_leaves_the_state_alone_is_permitted_everywhere(void)
{
    for (int s = 0; s < (int)IDEMIP_TCP_STATES; s++)
    {
        embed_u16 idx = reach(work_a, (IdemIpTcpState)s);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, (IdemIpTcpState)s));
    }
}

// RFC 9293 sec 3.5 Figure 6, the "simplest 3WHS", from the active peer's side: A picks ISS 100 and
// sends <SEQ=100><CTL=SYN>, receives <SEQ=300><ACK=101><CTL=SYN,ACK>, and reaches ESTABLISHED with
// SND.NXT 101 and RCV.NXT 301.
void test_the_three_way_handshake_of_figure_6_from_the_active_side(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);

    // Line 2: sec 3.10.1 "Set SND.UNA to ISS, SND.NXT to ISS+1, enter SYN-SENT state".
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->vars.iss = 100u;
    IO(work_a)->vars.snd_una = 100u;
    IO(work_a)->vars.snd_nxt = 101u;
    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_SENT;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // Line 3: sec 3.10.7.3 fourth "RCV.NXT is set to SEG.SEQ+1, IRS is set to SEG.SEQ. SND.UNA
    // should be advanced to equal SEG.ACK", then "change the connection state to ESTABLISHED".
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->vars.irs = 300u;
    IO(work_a)->vars.rcv_nxt = 301u;
    IO(work_a)->vars.snd_una = 101u;
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(100u, IO(work_a)->vars.iss);
    TEST_ASSERT_EQUAL_UINT32(300u, IO(work_a)->vars.irs);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_una);
}

// RFC 9293 sec 3.5 Figure 6 from the passive peer's side: B is reached through a listener, so its TCB
// enters the machine at SYN-RECEIVED per sec 3.10.7.2 "The connection state should be changed to
// SYN-RECEIVED", with "SND.NXT is set to ISS+1 and SND.UNA to ISS".
void test_the_three_way_handshake_of_figure_6_from_the_passive_side(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);

    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->vars.irs = 100u;
    IO(work_a)->vars.rcv_nxt = 101u;
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->vars.snd_una = 300u;
    IO(work_a)->vars.snd_nxt = 301u;
    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // Line 4: sec 3.10.7.4 fifth SYN-RECEIVED "If SND.UNA < SEG.ACK =< SND.NXT, then enter
    // ESTABLISHED state and continue processing with ... SND.WND <- SEG.WND, SND.WL1 <- SEG.SEQ,
    // SND.WL2 <- SEG.ACK".
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->vars.snd_una = 301u;
    IO(work_a)->vars.snd_wnd = 4096u;
    IO(work_a)->vars.snd_wl1 = 101u;
    IO(work_a)->vars.snd_wl2 = 301u;
    IO(work_a)->state = IDEMIP_TCP_STATE_ESTABLISHED;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_ESTABLISHED, IO(work_a)->state);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.snd_nxt);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.rcv_nxt);
    TEST_ASSERT_EQUAL_UINT32(101u, IO(work_a)->vars.snd_wl1);
    TEST_ASSERT_EQUAL_UINT32(301u, IO(work_a)->vars.snd_wl2);
}

// RFC 9293 sec 3.5 Figure 7: "Each TCP peer's connection state cycles from CLOSED to SYN-SENT to
// SYN-RECEIVED to ESTABLISHED." A TCP implementation MUST support simultaneous open (MUST-10).
void test_the_simultaneous_open_of_figure_7(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_SYN_SENT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_SYN_RECEIVED));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_ESTABLISHED));
}

// RFC 9293 sec 3.5 Figure 8 line 5: A sends <SEQ=91><CTL=RST> and B "on receiving the RST, returns to
// the LISTEN state", which sec 3.5.3 makes conditional on SYN-RECEIVED having come from LISTEN.
void test_the_old_duplicate_syn_recovery_of_figure_8(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->vars.irs = 90u;
    IO(work_a)->vars.rcv_nxt = 91u;
    IO(work_a)->vars.iss = 300u;
    IO(work_a)->vars.snd_nxt = 301u;
    IO(work_a)->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_LISTEN));
    TEST_ASSERT_EQUAL_INT(IDEMIP_TCP_STATE_LISTEN, (int)get_state(work_a, idx));
}

// RFC 9293 sec 3.6 Figure 12: A closes, so FIN-WAIT-1, then FIN-WAIT-2 on the ACK of its FIN, then
// TIME-WAIT on B's FIN, then CLOSED after 2 MSL. Every step is one store, and the last is a close.
void test_the_normal_close_of_figure_12_from_the_closing_side(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_SYN_SENT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_ESTABLISHED));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_FIN_WAIT_1));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_FIN_WAIT_2));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_TIME_WAIT));
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.6 Figure 12 from B's side: CLOSE-WAIT on A's FIN, LAST-ACK on its own CLOSE, then
// CLOSED on "rcv ACK of FIN".
void test_the_normal_close_of_figure_12_from_the_closed_upon_side(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_SYN_RECEIVED));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_ESTABLISHED));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_CLOSE_WAIT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_LAST_ACK));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_CLOSED));
}

// RFC 9293 sec 3.6 Figure 13: both peers close, so FIN-WAIT-1, CLOSING on the peer's FIN, TIME-WAIT
// on the ACK of the local FIN.
void test_the_simultaneous_close_of_figure_13(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_SYN_SENT));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_ESTABLISHED));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_FIN_WAIT_1));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_CLOSING));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_TIME_WAIT));
}

// RFC 9293 Figure 5 note 2: "The figure omits a transition from FIN-WAIT-1 to TIME-WAIT if a FIN is
// received and the local FIN is also acknowledged." sec 3.10.7.4 eighth states it.
void test_figure_5_note_2_reaches_time_wait_straight_from_fin_wait_1(void)
{
    embed_u16 idx = reach(work_a, IDEMIP_TCP_STATE_FIN_WAIT_1);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_TIME_WAIT));
}

// RFC 9293 sec 3.5.2: "The side of a connection issuing a reset should enter the TIME-WAIT state."
// Every synchronized state of sec 3.5.2 group 3, and SYN-SENT and SYN-RECEIVED of group 2, can
// therefore be left for TIME-WAIT.
void test_issuing_a_reset_reaches_time_wait_from_every_state_that_has_a_peer(void)
{
    static const IdemIpTcpState from[] = {
        IDEMIP_TCP_STATE_SYN_SENT,   IDEMIP_TCP_STATE_SYN_RECEIVED, IDEMIP_TCP_STATE_ESTABLISHED,
        IDEMIP_TCP_STATE_FIN_WAIT_1, IDEMIP_TCP_STATE_FIN_WAIT_2,   IDEMIP_TCP_STATE_CLOSE_WAIT,
        IDEMIP_TCP_STATE_CLOSING,    IDEMIP_TCP_STATE_LAST_ACK,     IDEMIP_TCP_STATE_TIME_WAIT,
    };
    for (embed_word i = 0; i < EMBED_SIZEOF(from) / EMBED_SIZEOF(from[0]); i++)
    {
        embed_u16 idx = reach(work_a, from[i]);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_TIME_WAIT));
    }
}

// RFC 9293 sec 3.5.2 group 1: a reset sent from CLOSED means "The connection remains in the CLOSED
// state", and group 2 keeps LISTEN in "the same state", so neither reaches TIME-WAIT.
void test_a_reset_from_closed_or_listen_does_not_reach_time_wait(void)
{
    embed_u16 idx = reach(work_a, IDEMIP_TCP_STATE_CLOSED);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, put_state(work_a, idx, IDEMIP_TCP_STATE_TIME_WAIT));
    idx = reach(work_a, IDEMIP_TCP_STATE_LISTEN);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, put_state(work_a, idx, IDEMIP_TCP_STATE_TIME_WAIT));
}

// RFC 9293 Figure 5: TIME-WAIT leaves for CLOSED on "Timeout=2MSL delete TCB" and nowhere else. That
// one exit is also why RFC 1337 sec 3 fix (F1), "Ignore RST segments in TIME-WAIT state", cannot be
// enforced here: the 2 MSL timeout and a RST would both ask for the same edge, and only the segment
// tells them apart.
void test_time_wait_leaves_only_for_closed(void)
{
    for (int to = 0; to < (int)IDEMIP_TCP_STATES; to++)
    {
        embed_u16 idx = reach(work_a, IDEMIP_TCP_STATE_TIME_WAIT);
        IdemIpStatus got = put_state(work_a, idx, (IdemIpTcpState)to);
        if (to == IDEMIP_TCP_STATE_TIME_WAIT || to == IDEMIP_TCP_STATE_CLOSED)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, got);
        }
        else
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, got);
        }
    }
}

// RFC 9293 sec 3.5.3: "If the receiver was in SYN-RECEIVED state and had previously been in the
// LISTEN state, then the receiver returns to the LISTEN state; otherwise, the receiver aborts the
// connection and goes to the CLOSED state." So SYN-RECEIVED is the only state that reaches LISTEN
// from inside the machine, which narrows Figure 5 note 3's "a transition to LISTEN or CLOSED".
void test_only_syn_received_returns_to_listen(void)
{
    for (int from = 0; from < (int)IDEMIP_TCP_STATES; from++)
    {
        embed_u16 idx = reach(work_a, (IdemIpTcpState)from);
        IdemIpStatus got = put_state(work_a, idx, IDEMIP_TCP_STATE_LISTEN);
        if (from == IDEMIP_TCP_STATE_SYN_RECEIVED || from == IDEMIP_TCP_STATE_LISTEN || from == IDEMIP_TCP_STATE_CLOSED)
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_OK, got);
        }
        else
        {
            TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, got);
        }
    }
}

// RFC 9293 sec 3.10.5 ABORT reaches CLOSED from every state, so a store to CLOSED is permitted from
// all eleven and a close is too.
void test_abort_reaches_closed_from_every_state(void)
{
    for (int from = 0; from < (int)IDEMIP_TCP_STATES; from++)
    {
        embed_u16 idx = reach(work_a, (IdemIpTcpState)from);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, idx, IDEMIP_TCP_STATE_CLOSED));
        idx = reach(work_a, (IdemIpTcpState)from);
        IO(work_a)->pcb_args.index = idx;
        TcpPcb.close(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
}

// --- find --------------------------------------------------------------------

// RFC 9293 sec 3.3.1 keys a TCB on "the local and remote IP addresses and port numbers", and an
// arriving segment's own pair is swapped against it: its Destination Port is the local port.
void test_find_matches_the_swapped_four_tuple_of_a_segment(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 1025u;
    IO(work_a)->addr.bind.pin = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.local_port = 1025u;
    IO(work_a)->find_args.remote_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    IO(work_a)->find_args.netif = 1u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(idx, IO(work_a)->index);

    // One field off in each direction, and the segment names no TCB.
    IO(work_a)->find_args.remote_port = 81u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->find_args.remote_port = 80u;
    IO(work_a)->find_args.local_port = 1026u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->find_args.local_port = 1025u;
    IO(work_a)->find_args.remote_ip = g_local;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.ip_version = G_OTHER_VERSION;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);
}

// A TCB pinned to an interface matches only segments that arrived on it; one pinned to none matches
// any. RFC 1122 sec 3.3.4.2 is what a multihomed host binds a connection to an interface for.
void test_find_honors_the_interface_a_connection_is_pinned_to(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 1025u;
    IO(work_a)->addr.bind.pin = idemip_pin(2u);
    TcpPcb.bind(work_a);
    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.local_port = 1025u;
    IO(work_a)->find_args.remote_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    IO(work_a)->find_args.netif = 2u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->find_args.netif = 3u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// The interface 0 has a pin as each other one has. A connection takes the pin of its listener.
void test_a_connection_has_the_pin_of_its_listener(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args = (TcpPcbListenArgs){.ip = g_local,
                                                 .port = 443u,
                                                 .pin = idemip_pin(0u),
                                                 .backlog = 1u,
                                                 .rcv_wnd = IDEMIP_TCP_WND,
                                                 .ip_version = G_IP_VERSION};
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    const embed_u16 listener = IO(work_a)->index;
    IO(work_a)->find_args = (TcpPcbFindArgs){.local_ip = g_local,
                                             .remote_ip = g_remote,
                                             .local_port = 443u,
                                             .remote_port = 5000u,
                                             .ip_version = G_IP_VERSION,
                                             .netif = 1u};
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a listener of interface 0 took interface 1");
    IO(work_a)->find_args.netif = 0u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    const embed_u16 idx = open_pcb(work_a);
    IO(work_a)->accept_args.index = idx;
    IO(work_a)->accept_args.listener = listener;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT8(idemip_pin(0u), IO(work_a)->info.pin);
}

// RFC 9293 sec 3.10.7.1: "If the state is CLOSED (i.e., TCB does not exist)". No TCB is that case,
// reported as ERR because the same segment matches no better on a later tick.
void test_a_segment_that_names_no_tcb_is_the_closed_case(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.local_port = 80u;
    IO(work_a)->find_args.remote_port = 1025u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);
}

// --- listeners ---------------------------------------------------------------

// RFC 9293 sec 3.9.1.1: "Every passive OPEN call either creates a new connection record in LISTEN
// state, or it returns an error; it MUST NOT affect any previously created connection record"
// (MUST-41).
void test_listen_creates_a_record_in_the_listen_state(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.zone = 0u;
    IO(work_a)->listen_args.pin = 0u;
    IO(work_a)->listen_args.backlog = 4u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 l = IO(work_a)->index;
    TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, l);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.local_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    IO(work_a)->find_args.netif = 1u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(l, IO(work_a)->index);

    IO(work_a)->pcb_args.index = l;
    TcpPcb.unlisten(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpPcb.unlisten(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// A passive OPEN names the local socket a segment must arrive on, so a port of zero names none and no
// retry names one. It is ERR, not BUSY.
void test_a_passive_open_on_port_zero_is_refused(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = IDEMIP_TCP_PCB_PORT_ANY;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.ip_version = 5u;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.3.1 takes RCV.WND from the receive buffer that the OPEN supplied. A passive OPEN with
// no window accepts no octet on any connection. It is thus ERR. A listener reports the window it took.
void test_a_listener_keeps_its_window_and_refuses_none(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    IO(work_a)->listen_args.rcv_wnd = 0u;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->listen_args.rcv_wnd = 1234u;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.local_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(1234u, IO(work_a)->listener.wnd);

    IO(work_a)->find_args.local_port = 81u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(0u, IO(work_a)->listener.wnd);
}

// RFC 3168 sec 6.1.1 lets a host send an ECN-setup SYN-ACK, so the passive OPEN says whether its
// connections take part. A listener reports what its OPEN gave, and a miss reports no part.
void test_a_listener_reports_whether_its_connections_use_ecn(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    IO(work_a)->listen_args.rcv_wnd = 1234u;
    IO(work_a)->listen_args.ecn = EMBED_TRUE;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->listen_args.port = 81u;
    IO(work_a)->listen_args.ecn = EMBED_FALSE;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.local_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_TRUE(IO(work_a)->listener.ecn);

    IO(work_a)->find_args.local_port = 81u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_FALSE(IO(work_a)->listener.ecn);

    IO(work_a)->find_args.local_port = 80u;
    TcpPcb.find_listener(work_a);
    IO(work_a)->find_args.local_port = 82u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->listener.ecn, "a miss kept the mark of the call before it");
}

// A second passive OPEN on one local socket is BUSY, since an unlisten frees it, and a table with
// every listener taken is BUSY for the same reason.
void test_a_second_passive_open_on_one_socket_is_busy(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 first = IO(work_a)->index;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);

    IO(work_a)->pcb_args.index = first;
    TcpPcb.unlisten(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// A listener table with every record taken is BUSY.
void test_a_full_listener_table_is_busy(void)
{
    TcpPcb.clear(work_a);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_LISTEN_PCBS; i++)
    {
        IO(work_a)->listen_args.ip = g_local;
        IO(work_a)->listen_args.port = (embed_u16)(1000u + i);
        IO(work_a)->listen_args.backlog = 1u;
        IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
        IO(work_a)->listen_args.ip_version = G_IP_VERSION;
        TcpPcb.listen(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    IO(work_a)->listen_args.port = 2000u;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);
}

// RFC 9293 sec 3.9.1.1: "If the parameter is unspecified, a passive OPEN will await an incoming
// connection request to any local IP address". An all-zero local address is that, and a listener
// bound to the destination is preferred over it.
void test_a_bound_listener_is_matched_before_an_unspecified_one(void)
{
    static const embed_u8 any[IDEMIP_TCP_PCB_ADDR_BYTES] = {0};
    TcpPcb.clear(work_a);

    IO(work_a)->listen_args.ip = any;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 wild = IO(work_a)->index;

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.local_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(wild, IO(work_a)->index);

    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 bound = IO(work_a)->index;
    TEST_ASSERT_TRUE(bound != wild);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.local_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(bound, IO(work_a)->index);

    // A destination the bound listener does not hold still reaches the unspecified one.
    IO(work_a)->find_args.local_ip = g_remote;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(wild, IO(work_a)->index);
}

// --- the send queue ----------------------------------------------------------

// RFC 9293 sec 3.3.1's "pointers to the retransmit queue and to the current segment". Segments queue
// in the order they were handed over, and a seg_load walks the queue by its next field.
void test_the_send_queue_keeps_the_order_segments_were_queued_in(void)
{
    static const embed_u8 data[8] = {1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u};
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 got[3];
    const embed_u32 seq[3] = {101u, 601u, 1101u};
    for (int i = 0; i < 3; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = data;
        IO(work_a)->segment.args.seq = seq[i];
        IO(work_a)->segment.args.len = 8u;
        IO(work_a)->segment.args.flags = IDEMIP_TCP_ACK;
        IO(work_a)->segment.args.opts = 0u;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        got[i] = IO(work_a)->index;
    }

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(got[0], IO(work_a)->info.unsent);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->info.unacked);

    embed_u16 at = got[0];
    for (int i = 0; i < 3; i++)
    {
        IO(work_a)->segment.args.index = at;
        TcpSeg.load(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT32(seq[i], IO(work_a)->segment.info.seq);
        TEST_ASSERT_EQUAL_UINT16(8u, IO(work_a)->segment.info.len);
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_ACK, IO(work_a)->segment.info.flags);
        TEST_ASSERT_EQUAL_PTR(data, IO(work_a)->segment.info.data);
        TEST_ASSERT_EQUAL_UINT16(pcb, IO(work_a)->segment.info.pcb);
        at = IO(work_a)->segment.info.next;
    }
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, at);
}

// RFC 9293 sec 3.3.1 Table 4 SEG.LEN counts the data octets, so a segment with octets must name them
// and a segment with none must not. Neither mistake becomes valid on a retry.
void test_a_segment_with_octets_must_name_them(void)
{
    static const embed_u8 data[4] = {1u, 2u, 3u, 4u};
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);

    IO(work_a)->segment.args.pcb = pcb;
    IO(work_a)->segment.args.data = EMBED_NULL;
    IO(work_a)->segment.args.len = 4u;
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->segment.args.data = data;
    IO(work_a)->segment.args.len = 0u;
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    // RFC 9293 sec 3.1: a segment that carries only control bits carries no data.
    IO(work_a)->segment.args.data = EMBED_NULL;
    IO(work_a)->segment.args.len = 0u;
    IO(work_a)->segment.args.flags = IDEMIP_TCP_SYN;
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// A table with every segment queued is BUSY, since RFC 9293 sec 3.4 case (b)'s removal from the
// retransmission queue frees one.
void test_a_full_segment_table_is_busy_and_a_free_makes_the_same_call_succeed(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 first = IDEMIP_TCP_PCB_NONE;
    for (embed_u16 i = 0u; i < IDEMIP_TCP_SEGS; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = EMBED_NULL;
        IO(work_a)->segment.args.len = 0u;
        IO(work_a)->segment.args.seq = i;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        if (i == 0u)
        {
            first = IO(work_a)->index;
        }
    }
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);

    IO(work_a)->segment.args.index = first;
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->segment.args.pcb = pcb;
    IO(work_a)->segment.args.data = EMBED_NULL;
    IO(work_a)->segment.args.len = 0u;
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// The same removal, of a segment further down the queue than the one behind the head. The walk that
// finds the entry pointing at it has to step, and the case above never made it take a second step:
// the queue was three long and the middle one came out, so the head pointed straight at it.
void test_a_segment_freed_from_the_tail_of_a_longer_queue_leaves_the_rest_linked(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 got[4];
    for (int i = 0; i < 4; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = EMBED_NULL;
        IO(work_a)->segment.args.len = 0u;
        IO(work_a)->segment.args.seq = (embed_u32)(200 + i);
        IO(work_a)->segment.args.flags = IDEMIP_TCP_ACK;
        IO(work_a)->segment.args.opts = 0u;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        got[i] = IO(work_a)->index;
    }

    IO(work_a)->segment.args.index = got[3];
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "the walk did not reach the last of four");

    // The three in front of it are still there, in order, and the queue ends where the fourth was.
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    embed_u16 at = IO(work_a)->info.unsent;
    for (int i = 0; i < 3; i++)
    {
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(got[i], at, "the queue was cut in front of the freed segment");
        IO(work_a)->segment.args.index = at;
        TcpSeg.load(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        at = IO(work_a)->segment.info.next;
    }
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, at, "the queue still runs past the segment freed");
}

// RFC 9293 sec 3.10.7.4 releases a held segment once RCV.NXT has passed it, and the queue is kept in
// sequence order rather than arrival order, so the entry released is not always the head. The list is
// re-threaded around it the same way the send queue is.
void test_a_held_segment_freed_from_the_middle_leaves_the_queue_linked(void)
{
    if (IDEMIP_TCP_OOSEQ_SEGS < 4u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer segments than the case needs");
    }
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 got[3];
    const embed_u32 seq[3] = {1000u, 2000u, 3000u};
    for (int i = 0; i < 3; i++)
    {
        IO(work_a)->held.args.pcb = pcb;
        IO(work_a)->held.args.seq = seq[i];
        IO(work_a)->held.args.desc = (embed_u16)(40 + i);
        IO(work_a)->held.args.offset = 0u;
        IO(work_a)->held.args.len = 100u;
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        got[i] = IO(work_a)->index;
    }

    IO(work_a)->held.args.pcb = pcb;
    IO(work_a)->held.args.index = got[2];
    TcpOos.free(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "the walk did not reach the last of three");

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    embed_u16 at = IO(work_a)->info.ooseq;
    for (int i = 0; i < 2; i++)
    {
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(got[i], at, "the held queue was cut in front of the entry freed");
        IO(work_a)->held.args.index = at;
        TcpOos.load(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        at = IO(work_a)->held.info.next;
    }
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(IDEMIP_TCP_PCB_NONE, at, "the queue still runs past the entry freed");

    // And a second free of the same entry is refused, since it is no longer in use.
    IO(work_a)->held.args.pcb = pcb;
    IO(work_a)->held.args.index = got[2];
    TcpOos.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.4 case (b), "to remove the segment from a retransmission queue". A segment taken out
// of the middle leaves the queue linked around it, and a second free of it is refused.
void test_a_segment_freed_from_the_middle_leaves_the_queue_linked(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 got[3];
    for (int i = 0; i < 3; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = EMBED_NULL;
        IO(work_a)->segment.args.len = 0u;
        IO(work_a)->segment.args.seq = (embed_u32)(100 + i);
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        got[i] = IO(work_a)->index;
    }

    IO(work_a)->segment.args.index = got[1];
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->segment.args.index = got[0];
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(got[2], IO(work_a)->segment.info.next);
    IO(work_a)->segment.args.index = got[2];
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->segment.info.next);
}

// A close takes the TCB's whole send queue with it, so the segments return to the table.
void test_a_close_frees_every_segment_the_connection_queued(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_SEGS; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = EMBED_NULL;
        IO(work_a)->segment.args.len = 0u;
        IO(work_a)->segment.args.seq = i;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    embed_u16 again = open_pcb(work_a);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_SEGS; i++)
    {
        IO(work_a)->segment.args.pcb = again;
        IO(work_a)->segment.args.data = EMBED_NULL;
        IO(work_a)->segment.args.len = 0u;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "a close leaked a send-queue segment");
    }
}

// --- the out-of-order queue --------------------------------------------------

// RFC 9293 sec 3.10.7.4: "Initial tests on arrival are used to discard old duplicates, but further
// processing is done in SEG.SEQ order." Held segments arriving out of order are linked in that order.
void test_held_segments_are_linked_in_seg_seq_order(void)
{
    if (IDEMIP_TCP_OOSEQ_SEGS < 4u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer segments than the case needs");
    }
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    IO(work_a)->vars.rcv_nxt = 1000u;
    IO(work_a)->state = IDEMIP_TCP_STATE_CLOSED;
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    const embed_u32 arrival[4] = {3000u, 1500u, 4000u, 2000u};
    const embed_u32 sorted[4] = {1500u, 2000u, 3000u, 4000u};
    for (int i = 0; i < 4; i++)
    {
        IO(work_a)->held.args.pcb = pcb;
        IO(work_a)->held.args.seq = arrival[i];
        IO(work_a)->held.args.desc = (embed_u16)i;
        IO(work_a)->held.args.offset = 54u;
        IO(work_a)->held.args.len = 500u;
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    embed_u16 at = IO(work_a)->info.ooseq;
    for (int i = 0; i < 4; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(at < OOSEQ_ENTRIES, "the held queue ended early");
        IO(work_a)->held.args.index = at;
        TcpOos.load(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT32(sorted[i], IO(work_a)->held.info.seq);
        TEST_ASSERT_EQUAL_UINT16(500u, IO(work_a)->held.info.len);
        TEST_ASSERT_EQUAL_UINT16(54u, IO(work_a)->held.info.offset);
        TEST_ASSERT_EQUAL_UINT16(pcb, IO(work_a)->held.info.pcb);
        at = IO(work_a)->held.info.next;
    }
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, at);
}

// RFC 9293 sec 3.4: "the actual sequence number space is finite, though large. This space ranges from
// 0 to 2^32 - 1... all arithmetic dealing with sequence numbers must be performed modulo 2^32." Held
// segments straddling the wrap order by their distance forward from RCV.NXT, so a segment at
// 0x00000040 follows one at 0xFFFFFFC0.
void test_held_segments_order_across_the_sequence_space_wrap(void)
{
    if (IDEMIP_TCP_OOSEQ_SEGS < 4u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer segments than the case needs");
    }
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    IO(work_a)->vars.rcv_nxt = 0xFFFFFF00u;
    IO(work_a)->state = IDEMIP_TCP_STATE_CLOSED;
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    const embed_u32 arrival[3] = {0x00000040u, 0xFFFFFF80u, 0xFFFFFFC0u};
    const embed_u32 sorted[3] = {0xFFFFFF80u, 0xFFFFFFC0u, 0x00000040u};
    for (int i = 0; i < 3; i++)
    {
        IO(work_a)->held.args.pcb = pcb;
        IO(work_a)->held.args.seq = arrival[i];
        IO(work_a)->held.args.len = 32u;
        IO(work_a)->held.args.desc = (embed_u16)i;
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    embed_u16 at = IO(work_a)->info.ooseq;
    for (int i = 0; i < 3; i++)
    {
        IO(work_a)->held.args.index = at;
        TcpOos.load(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_HEX32(sorted[i], IO(work_a)->held.info.seq);
        at = IO(work_a)->held.info.next;
    }
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, at);
}

#if IDEMIP_ENABLE_TCP_DSACK

// RFC 2883 sec 4.2.3 has the first duplicate octets of a segment, and the block of the queue that they are in. The held
// data is 100 to 200 in two segments, and 300 to 350.
void test_the_first_held_octets_of_a_range(void)
{
    if (IDEMIP_TCP_OOSEQ_SEGS < 4u)
    {
        TEST_IGNORE_MESSAGE("the build holds fewer segments than the case needs");
    }
    static const embed_u32 held[3][2] = {{100u, 50u}, {150u, 50u}, {300u, 50u}};
    static const struct
    {
        embed_u32 seq;
        embed_u16 len;
        embed_u32 dup[2];
        embed_u32 block[2];
    } ranges[] = {
        {120u, 60u, {120u, 180u}, {100u, 200u}},  {50u, 100u, {100u, 150u}, {100u, 200u}},
        {190u, 60u, {190u, 200u}, {100u, 200u}},  {50u, 400u, {100u, 200u}, {100u, 200u}},
        {200u, 200u, {300u, 350u}, {300u, 350u}}, {349u, 10u, {349u, 350u}, {300u, 350u}},
    };
    TcpPcb.clear(work_a);
    const embed_u16 pcb = open_pcb(work_a);
    IO(work_a)->held.args = (TcpPcbOosArgs){.pcb = pcb, .seq = 100u, .len = 10u};
    TcpOos.overlap(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT32(IO(work_a)->held.dup_left, IO(work_a)->held.dup_right);
    for (unsigned i = 0u; i < 3u; i++)
    {
        // Explicit cast narrows a length of the table.
        IO(work_a)->held.args = (TcpPcbOosArgs){.pcb = pcb, .seq = held[i][0], .len = (embed_u16)held[i][1]};
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    for (unsigned i = 0u; i < EMBED_SIZEOF(ranges) / EMBED_SIZEOF(ranges[0]); i++)
    {
        IO(work_a)->held.args = (TcpPcbOosArgs){.pcb = pcb, .seq = ranges[i].seq, .len = ranges[i].len};
        TcpOos.overlap(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT32(ranges[i].dup[0], IO(work_a)->held.dup_left);
        TEST_ASSERT_EQUAL_UINT32(ranges[i].dup[1], IO(work_a)->held.dup_right);
        TEST_ASSERT_EQUAL_UINT32(ranges[i].block[0], IO(work_a)->held.block_left);
        TEST_ASSERT_EQUAL_UINT32(ranges[i].block[1], IO(work_a)->held.block_right);
    }
    static const embed_u32 apart[] = {50u, 200u, 250u, 350u};
    for (unsigned i = 0u; i < EMBED_SIZEOF(apart) / EMBED_SIZEOF(apart[0]); i++)
    {
        IO(work_a)->held.args = (TcpPcbOosArgs){.pcb = pcb, .seq = apart[i], .len = 50u};
        TcpOos.overlap(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT32(IO(work_a)->held.dup_left, IO(work_a)->held.dup_right);
    }
}

// An overlap of no connection is an error, and so is one of a table that no clear made.
void test_an_overlap_needs_a_connection(void)
{
    TcpOos.overlap(EMBED_NULL);
    TcpPcb.clear(work_a);
    IO(work_a)->held.args = (TcpPcbOosArgs){.pcb = 0u, .seq = 1u, .len = 1u};
    TcpOos.overlap(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    IO(work_a)->held.args.pcb = IDEMIP_TCP_PCBS;
    TcpOos.overlap(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a, .val = 0, .bytes = IDEMIP_TCP_PCB_BORROW);
    TcpOos.overlap(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

#endif // IDEMIP_ENABLE_TCP_DSACK

// A held segment pins a receive descriptor, and PLAN sec 3.5 bounds the pins by
// IDEMIP_TCP_PCBS times IDEMIP_TCP_OOSEQ_SEGS, so one connection holds at most
// IDEMIP_TCP_OOSEQ_SEGS. Past that it is BUSY: an oos_free drops a pin and frees one.
void test_one_connection_holds_at_most_the_oos_bound_and_then_is_busy(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 first = IDEMIP_TCP_PCB_NONE;
    for (embed_u16 i = 0u; i < IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        IO(work_a)->held.args.pcb = pcb;
        IO(work_a)->held.args.seq = (embed_u32)(1000u + (i * 100u));
        IO(work_a)->held.args.len = 100u;
        IO(work_a)->held.args.desc = i;
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        if (i == 0u)
        {
            first = IO(work_a)->index;
        }
    }
    IO(work_a)->held.args.seq = 9000u;
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);

    IO(work_a)->held.args.index = first;
    TcpOos.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TcpOos.free(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->held.args.pcb = pcb;
    IO(work_a)->held.args.seq = 9000u;
    IO(work_a)->held.args.len = 100u;
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// The hold is per connection, so a second connection still has its own IDEMIP_TCP_OOSEQ_SEGS.
void test_the_hold_bound_is_per_connection(void)
{
    TcpPcb.clear(work_a);
    embed_u16 a = open_pcb(work_a);
    embed_u16 b = open_pcb(work_a);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        IO(work_a)->held.args.pcb = a;
        IO(work_a)->held.args.seq = (embed_u32)(1000u + (i * 100u));
        IO(work_a)->held.args.len = 100u;
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    IO(work_a)->held.args.pcb = a;
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, IO(work_a)->status);
    IO(work_a)->held.args.pcb = b;
    IO(work_a)->held.args.seq = 500u;
    IO(work_a)->held.args.len = 100u;
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// A held segment with no octets holds nothing, so it is refused.
void test_a_held_segment_with_no_octets_is_refused(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    IO(work_a)->held.args.pcb = pcb;
    IO(work_a)->held.args.seq = 1000u;
    IO(work_a)->held.args.len = 0u;
    TcpOos.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// A close cannot take the hold with it. Every held segment names a receive descriptor the caller
// pinned, and RFC 9293 sec 3.10.7.4's release is the only thing that reports one back, so sec 3.10.4's
// "Delete TCB" is BUSY while the hold is not empty and leaves every entry standing.
void test_a_close_is_busy_while_the_hold_still_names_a_pinned_descriptor(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        IO(work_a)->held.args.pcb = pcb;
        IO(work_a)->held.args.seq = (embed_u32)(1000u + (i * 100u));
        IO(work_a)->held.args.len = 100u;
        IO(work_a)->held.args.desc = (embed_u16)(i + 1u);
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "a close discarded the pinned frames");

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "a BUSY close deleted the TCB anyway");
    embed_u16 at = IO(work_a)->info.ooseq;
    for (embed_u16 i = 0u; i < IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(at < OOSEQ_ENTRIES, "a BUSY close shortened the hold");
        IO(work_a)->held.args.index = at;
        TcpOos.load(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)(i + 1u), IO(work_a)->held.info.desc,
                                         "a held segment lost the descriptor it pins");
        at = IO(work_a)->held.info.next;
    }
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, at);
}

// Draining the hold through oos_free reports every pinned descriptor back, one per call, and the
// close that was BUSY then completes sec 3.10.4's "Delete TCB" with the whole hold accounted for.
void test_a_close_succeeds_once_the_hold_is_drained(void)
{
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    for (embed_u16 i = 0u; i < IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        IO(work_a)->held.args.pcb = pcb;
        IO(work_a)->held.args.seq = (embed_u32)(1000u + (i * 100u));
        IO(work_a)->held.args.len = 100u;
        IO(work_a)->held.args.desc = (embed_u16)(i + 1u);
        TcpOos.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    for (embed_u16 i = 0u; i < IDEMIP_TCP_OOSEQ_SEGS; i++)
    {
        IO(work_a)->pcb_args.index = pcb;
        TcpPcb.load(work_a);
        embed_u16 head = IO(work_a)->info.ooseq;
        TEST_ASSERT_TRUE_MESSAGE(head < OOSEQ_ENTRIES, "the hold ran out before every frame came back");
        IO(work_a)->held.args.index = head;
        TcpOos.load(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        TEST_ASSERT_EQUAL_UINT16_MESSAGE((embed_u16)(i + 1u), IO(work_a)->held.info.desc,
                                         "the drain reported a descriptor that was never pinned");
        IO(work_a)->held.args.index = head;
        IO(work_a)->held.args.pcb = pcb;
        TcpOos.free(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }
    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "a drained connection would not close");
    for (embed_u16 i = 0u; i < OOSEQ_ENTRIES; i++)
    {
        IO(work_a)->held.args.index = i;
        TcpOos.load(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a held segment outlived the close");
    }
}

// --- two borrows -------------------------------------------------------------

// The borrow IS the table, so a connection opened in one is invisible in the other. This is the
// property the storage model rests on, checked here against logic rather than against a memset.
void test_a_connection_in_one_borrow_is_invisible_in_the_other(void)
{
    TcpPcb.clear(work_a);
    TcpPcb.clear(work_b);

    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 1025u;
    TcpPcb.bind(work_a);
    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_b)->find_args.local_ip = g_local;
    IO(work_b)->find_args.remote_ip = g_remote;
    IO(work_b)->find_args.local_port = 1025u;
    IO(work_b)->find_args.remote_port = 80u;
    IO(work_b)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_b)->status);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.local_port = 1025u;
    IO(work_a)->find_args.remote_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(idx, IO(work_a)->index);

    // The same local port is free in b, so its bind is not refused by a's.
    embed_u16 other = open_pcb(work_b);
    IO(work_b)->addr.bind.index = other;
    IO(work_b)->addr.bind.ip = g_local;
    IO(work_b)->addr.bind.port = 1025u;
    TcpPcb.bind(work_b);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_b)->status);
}

// --- an IPv6 connection ------------------------------------------------------

// RFC 4291 sec 2: "IPv6 addresses are 128-bit identifiers", so all sixteen octets are keyed on, and
// RFC 4007 sec 6 zone indices qualify a non-global one.
void test_an_ipv6_connection_keys_on_all_sixteen_octets_and_its_zone(void)
{
#if !IDEMIP_ENABLE_IPV6
    // No IPv6 layer, so no sixteen-octet key and no RFC 4007 zone to carry beside it.
    TEST_PASS();
#else
    static const embed_u8 l6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u};
    static const embed_u8 r6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02u};
    static const embed_u8 r6b[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03u};
    TcpPcb.clear(work_a);
    IO(work_a)->open_args.ip_version = 6u;
    TcpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 idx = IO(work_a)->index;

    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = l6;
    IO(work_a)->addr.bind.port = 1025u;
    IO(work_a)->addr.bind.zone = 2u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = r6;
    IO(work_a)->addr.connect.port = 80u;
    IO(work_a)->addr.connect.zone = 2u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->find_args.local_ip = l6;
    IO(work_a)->find_args.remote_ip = r6;
    IO(work_a)->find_args.local_port = 1025u;
    IO(work_a)->find_args.remote_port = 80u;
    IO(work_a)->find_args.ip_version = 6u;
    IO(work_a)->find_args.local_zone = 2u;
    IO(work_a)->find_args.remote_zone = 2u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(idx, IO(work_a)->index);

    // The sixteenth octet alone differs, so the segment names no TCB.
    IO(work_a)->find_args.remote_ip = r6b;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    // The zone alone differs, and RFC 4007 sec 6 makes that a different address. Both halves of the
    // pair carry one, so either of them differing is a different pair.
    IO(work_a)->find_args.remote_ip = r6;
    IO(work_a)->find_args.remote_zone = 3u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a remote zone that differs named the TCB anyway");

    IO(work_a)->find_args.remote_zone = 2u;
    IO(work_a)->find_args.local_zone = 3u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a local zone that differs named the TCB anyway");
#endif
}

// The listener half of the same. RFC 9293 sec 3.9.1.1's passive OPEN names a local socket, and over
// IPv6 that socket carries the zone the address is scoped in. RFC 4007 sec 5 assigns "within the
// node, a distinct 'zone index' to each zone of the same scope to which that node is attached", and
// a segment arriving in another zone is arriving at another address.
// The three fields ahead of it - the version, the port and the interface - each name the listener on
// their own, and a segment differing in any one of them reaches none.
void test_a_listener_is_matched_on_its_version_its_port_its_interface_and_its_zone(void)
{
#if !IDEMIP_ENABLE_IPV6
    TEST_PASS();
#else
    static const embed_u8 l6[IDEMIP_TCP_PCB_ADDR_BYTES] = {0xFEu, 0x80u, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01u};
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = l6;
    IO(work_a)->listen_args.port = 443u;
    IO(work_a)->listen_args.zone = 2u;
    IO(work_a)->listen_args.pin = idemip_pin(1u);
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = 6u;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    const embed_u16 idx = IO(work_a)->index;

    IO(work_a)->find_args.local_ip = l6;
    IO(work_a)->find_args.remote_ip = l6;
    IO(work_a)->find_args.local_port = 443u;
    IO(work_a)->find_args.remote_port = 5000u;
    IO(work_a)->find_args.local_zone = 2u;
    IO(work_a)->find_args.remote_zone = 2u;
    IO(work_a)->find_args.netif = 1u;
    IO(work_a)->find_args.ip_version = 6u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(idx, IO(work_a)->index);

    IO(work_a)->find_args.local_port = 444u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "another port reached the listener");

    IO(work_a)->find_args.local_port = 443u;
    IO(work_a)->find_args.ip_version = 4u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "another version reached the listener");

    IO(work_a)->find_args.ip_version = 6u;
    IO(work_a)->find_args.netif = 2u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "another interface reached a bound listener");

    IO(work_a)->find_args.netif = 1u;
    IO(work_a)->find_args.local_zone = 3u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "another zone reached the listener");

    IO(work_a)->find_args.local_zone = 2u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status, "the segment that matched before no longer does");
#endif
}

// --- MAX.SND.WND, the listener writer and the sent mark ------------------------

// RFC 9293 sec 3.3.1 names eleven variables and no more. RFC 5961 sec 5.2's MAX.SND.WND is not one of
// them, so it rides in the control state and the eleven stay eleven.
void test_max_snd_wnd_is_not_one_of_the_eleven_section_3_3_1_variables(void)
{
    TEST_ASSERT_EQUAL_UINT(11u * EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IdemIpTcpVars));
    TEST_ASSERT_EQUAL_UINT(EMBED_SIZEOF(embed_u32), EMBED_SIZEOF(IO(work_a)->ctl.max_snd_wnd));
}

// RFC 5961 sec 5.2: "A new state variable MAX.SND.WND is defined as the largest window that the local
// sender has ever received from its peer. This window may be scaled to a value larger than 65,535
// bytes", so it round-trips through a store at the full 32-bit width.
// RFC 9293 REC-1 has 32 bits for each window of the connection record.
void test_max_snd_wnd_round_trips_a_scaled_window(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    IO(work_a)->ctl.max_snd_wnd = 0xFFFFu << 14; // RFC 7323 sec 2.2's largest scaled window
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.store(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->ctl = (TcpPcbCtl){0};
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT32((embed_u32)0xFFFFu << 14, IO(work_a)->ctl.max_snd_wnd);
}

// RFC 9293 sec 3.5 (MUST-11): "a TCP implementation MUST keep track of whether a connection has
// reached SYN-RECEIVED state as the result of a passive OPEN or an active OPEN". A fresh TCB names no
// listener, an accept records one, and IDEMIP_TCP_PCB_NONE takes it back to the active OPEN.
void test_accept_records_the_listener_a_connection_came_through(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 lis = IO(work_a)->index;

    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->info.listener);

    IO(work_a)->accept_args.index = idx;
    IO(work_a)->accept_args.listener = lis;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(lis, IO(work_a)->info.listener);

    IO(work_a)->accept_args.index = idx;
    IO(work_a)->accept_args.listener = IDEMIP_TCP_PCB_NONE;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->pcb_args.index = idx;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->info.listener);
}

// Put the TCB @p idx into @p state, which is what a SYN or a handshake would have done to it.
static void set_state(embed_u8 *w, embed_u16 idx, IdemIpTcpState state)
{
    IO(w)->pcb_args.index = idx;
    TcpPcb.load(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    IO(w)->state = state;
    IO(w)->pcb_args.index = idx;
    TcpPcb.store(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
}

// The backlog a passive OPEN names bounds the connections that listener holds in SYN-RECEIVED, and
// accept is the one place a connection is bound to a listener, so it is the one place the bound can
// be applied. It was written at listen and read by nothing: with IDEMIP_TCP_PCBS connections in the
// whole build and IDEMIP_TCP_LISTEN_PCBS listeners competing for them, one listener could take every
// one whatever its passive OPEN had asked for.
void test_a_listener_at_its_backlog_refuses_a_further_connection(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 2u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 lis = IO(work_a)->index;

    embed_u16 held[2];
    for (unsigned i = 0u; i < 2u; i++)
    {
        held[i] = open_pcb(work_a);
        IO(work_a)->accept_args.index = held[i];
        IO(work_a)->accept_args.listener = lis;
        TcpPcb.accept(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        set_state(work_a, held[i], IDEMIP_TCP_STATE_SYN_RECEIVED);
    }

    // BUSY and not ERR: the listener is real and the request is well formed, there is just no room
    // for it now, and a place opening is what a retry waits on.
    embed_u16 third = open_pcb(work_a);
    IO(work_a)->accept_args.index = third;
    IO(work_a)->accept_args.listener = lis;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "a third connection went past a backlog of two");

    // A connection that leaves SYN-RECEIVED frees a place at once, because the count is taken over
    // the table rather than tallied: no close path can forget to give it back.
    set_state(work_a, held[0], IDEMIP_TCP_STATE_ESTABLISHED);
    IO(work_a)->accept_args.index = third;
    IO(work_a)->accept_args.listener = lis;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "the place an established connection left was never freed");
}

// Accepting the same connection onto the same listener twice counts the same as once, so a listener
// at its backlog does not refuse a connection it is already holding.
void test_accepting_one_connection_twice_is_the_same_as_once(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 1u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    embed_u16 lis = IO(work_a)->index;

    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->accept_args.index = idx;
    IO(work_a)->accept_args.listener = lis;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    set_state(work_a, idx, IDEMIP_TCP_STATE_SYN_RECEIVED);

    IO(work_a)->accept_args.index = idx;
    IO(work_a)->accept_args.listener = lis;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "a connection was counted against the backlog it already holds a place in");
}

// A passive OPEN that can hold no connection in SYN-RECEIVED can never accept one, so it is refused
// where a port of IDEMIP_TCP_PCB_PORT_ANY is: both name a listener that cannot listen.
void test_listen_refuses_a_backlog_of_zero(void)
{
    TcpPcb.clear(work_a);
    IO(work_a)->listen_args.ip = g_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.backlog = 0u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = G_IP_VERSION;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);
}

// A listener no passive OPEN took names nothing for the connection to have arrived through, and no
// retry makes it one.
void test_accept_refuses_a_listener_no_passive_open_took(void)
{
    TcpPcb.clear(work_a);
    embed_u16 idx = open_pcb(work_a);
    IO(work_a)->accept_args.index = idx;
    IO(work_a)->accept_args.listener = 0u;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->accept_args.listener = (embed_u16)IDEMIP_TCP_LISTEN_PCBS;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->accept_args.index = (embed_u16)IDEMIP_TCP_PCBS;
    IO(work_a)->accept_args.listener = IDEMIP_TCP_PCB_NONE;
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 9293 sec 3.3.1's "pointers to the retransmit queue". A sent segment leaves the head of the
// unsent queue for the tail of the retransmission queue, and both keep their order.
void test_seg_sent_moves_the_head_of_unsent_onto_the_retransmit_queue(void)
{
    static const embed_u8 data[4] = {9u, 9u, 9u, 9u};
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 got[3];
    for (int i = 0; i < 3; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = data;
        IO(work_a)->segment.args.seq = (embed_u32)(100 + (i * 4));
        IO(work_a)->segment.args.len = 4u;
        IO(work_a)->segment.args.flags = IDEMIP_TCP_ACK;
        IO(work_a)->segment.args.opts = 0u;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        got[i] = IO(work_a)->index;
    }

    for (int i = 0; i < 2; i++)
    {
        IO(work_a)->segment.args.index = got[i];
        TcpSeg.sent(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(got[2], IO(work_a)->info.unsent);
    TEST_ASSERT_EQUAL_UINT16(got[0], IO(work_a)->info.unacked);

    IO(work_a)->segment.args.index = got[0];
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(got[1], IO(work_a)->segment.info.next);
    IO(work_a)->segment.args.index = got[1];
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->segment.info.next);
    IO(work_a)->segment.args.index = got[2];
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->segment.info.next);
}

// Segments leave the queue in the order they were built, so anything but the head is a broken link.
void test_seg_sent_refuses_a_segment_that_is_not_the_head_of_unsent(void)
{
    static const embed_u8 data[4] = {1u, 1u, 1u, 1u};
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    embed_u16 got[2];
    for (int i = 0; i < 2; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = data;
        IO(work_a)->segment.args.seq = (embed_u32)(200 + (i * 4));
        IO(work_a)->segment.args.len = 4u;
        IO(work_a)->segment.args.flags = 0u;
        IO(work_a)->segment.args.opts = 0u;
        TcpSeg.alloc(work_a);
        got[i] = IO(work_a)->index;
    }

    IO(work_a)->segment.args.index = got[1];
    TcpSeg.sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    IO(work_a)->segment.args.index = (embed_u16)IDEMIP_TCP_SEGS;
    TcpSeg.sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);

    // A segment already marked sent is off the unsent queue, so a second mark is refused too.
    IO(work_a)->segment.args.index = got[0];
    TcpSeg.sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TcpSeg.sent(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// A close releases both queues, so a segment marked sent goes with the connection.
void test_a_close_frees_the_segments_on_the_retransmit_queue_too(void)
{
    static const embed_u8 data[4] = {2u, 2u, 2u, 2u};
    TcpPcb.clear(work_a);
    embed_u16 pcb = open_pcb(work_a);
    for (int i = 0; i < (int)IDEMIP_TCP_SEGS; i++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = data;
        IO(work_a)->segment.args.seq = (embed_u32)(300 + (i * 4));
        IO(work_a)->segment.args.len = 4u;
        IO(work_a)->segment.args.flags = 0u;
        IO(work_a)->segment.args.opts = 0u;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        embed_u16 seg = IO(work_a)->index;
        IO(work_a)->segment.args.index = seg;
        TcpSeg.sent(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }

    IO(work_a)->pcb_args.index = pcb;
    TcpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    embed_u16 again = open_pcb(work_a);
    IO(work_a)->segment.args.pcb = again;
    IO(work_a)->segment.args.data = data;
    IO(work_a)->segment.args.seq = 900u;
    IO(work_a)->segment.args.len = 4u;
    IO(work_a)->segment.args.flags = 0u;
    IO(work_a)->segment.args.opts = 0u;
    TcpSeg.alloc(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

// --- the parts of an operand a table reads ------------------------------------

// The entries that name a row take the index out of the operand block and use it to reach one, so
// each has to hold it against its own table's count before it is one. A bind, a connect and a
// segment mark are the three the suite had not asked, and a find with no local address to match on
// is the same refusal: the call cannot be completed and no retry supplies what it was not given.
void test_the_remaining_entries_refuse_an_index_past_their_table_and_a_lookup_with_no_address(void)
{
    TcpPcb.clear(work_a);

    IO(work_a)->addr.bind.index = (embed_u16)IDEMIP_TCP_PCBS;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 80u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a bind took an index past the table");

    IO(work_a)->addr.connect.index = (embed_u16)IDEMIP_TCP_PCBS;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a connect took an index past the table");

    IO(work_a)->segment.args.index = (embed_u16)IDEMIP_TCP_SEGS;
    TcpSeg.sent(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a segment mark took an index past the table");

    IO(work_a)->find_args.local_ip = EMBED_NULL;
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.local_port = 80u;
    IO(work_a)->find_args.remote_port = 40000u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a lookup with no local address was made");
}

// RFC 9293 sec 3.3.1 names the connection by "the local and remote IP addresses and port numbers",
// all four of them, and sec 3.10.7.1 has an arriving segment reach the connection whose TCB carries
// that name. A segment differing in any one of the four is not for this connection, so each part is
// checked here rather than trusted to the three beside it.
void test_a_lookup_differing_in_any_part_of_the_four_tuple_finds_nothing(void)
{
    TcpPcb.clear(work_a);
    const embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 40000u;
    IO(work_a)->addr.bind.zone = 0u;
    IO(work_a)->addr.bind.pin = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = g_remote;
    IO(work_a)->addr.connect.port = 80u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    // The name as it stands finds it.
    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.local_port = 40000u;
    IO(work_a)->find_args.remote_ip = g_remote;
    IO(work_a)->find_args.remote_port = 80u;
    IO(work_a)->find_args.ip_version = G_IP_VERSION;
    IO(work_a)->find_args.netif = 0u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(idx, IO(work_a)->index);

    // The same name with the local address moved by one octet is a different connection.
    embed_u8 other_local[IDEMIP_TCP_PCB_ADDR_BYTES];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = other_local, .at = g_local, .size = EMBED_SIZEOF(other_local));
    other_local[G_ADDR_OCTETS - 1u] = (embed_u8)(other_local[G_ADDR_OCTETS - 1u] + 1u);
    IO(work_a)->find_args.local_ip = other_local;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status,
                                  "a connection was found under a local address it does not hold");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_TCP_PCB_NONE, IO(work_a)->index);

    IO(work_a)->find_args.local_ip = g_local;
    IO(work_a)->find_args.local_port = 40001u;
    TcpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status,
                                  "a connection was found under a local port it does not hold");
}

// RFC 9293 sec 3.10.1 answers an active OPEN naming a connection that already stands with Return
// "error: connection already exists", where the four parts name one the table is already carrying. The scan that says
// so is over all four, so a table full of connections sharing three of them does not stand in the way of the fourth.
// Here it is BUSY rather than that error, because the connection holding the name can be closed.
void test_an_active_open_is_refused_only_where_all_four_parts_already_stand_together(void)
{
    TcpPcb.clear(work_a);
    embed_u8 other_remote[IDEMIP_TCP_PCB_ADDR_BYTES];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = other_remote, .at = g_remote, .size = EMBED_SIZEOF(other_remote));
    other_remote[G_ADDR_OCTETS - 1u] = (embed_u8)(other_remote[G_ADDR_OCTETS - 1u] + 1u);

    embed_u8 other_local[IDEMIP_TCP_PCB_ADDR_BYTES];
    EMBED_CALL(proxim.read, ProximusCfg, .dst = other_local, .at = g_local, .size = EMBED_SIZEOF(other_local));
    other_local[G_ADDR_OCTETS - 1u] = (embed_u8)(other_local[G_ADDR_OCTETS - 1u] + 1u);

    // Three connections, each differing from the fourth in exactly one of the four parts: the local
    // port, the local address, and the remote address. Each is passed over on its own part.
    const embed_u16 ports[3] = {40001u, 40000u, 40000u};
    const embed_u8 *locals[3] = {g_local, other_local, g_local};
    const embed_u8 *remotes[3] = {g_remote, other_remote, g_remote};
    const embed_u16 rports[3] = {80u, 81u, 81u};
    for (unsigned k = 0; k < 3u; k++)
    {
        const embed_u16 i = open_pcb(work_a);
        IO(work_a)->addr.bind.index = i;
        IO(work_a)->addr.bind.ip = locals[k];
        IO(work_a)->addr.bind.port = ports[k];
        IO(work_a)->addr.bind.zone = 0u;
        IO(work_a)->addr.bind.pin = 0u;
        TcpPcb.bind(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        IO(work_a)->addr.connect.index = i;
        IO(work_a)->addr.connect.ip = remotes[k];
        IO(work_a)->addr.connect.port = rports[k];
        TcpPcb.connect(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }

    // The fourth: every one of the three is passed over on a different part of the name.
    const embed_u16 idx = open_pcb(work_a);
    IO(work_a)->addr.bind.index = idx;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 40000u;
    IO(work_a)->addr.bind.zone = 0u;
    IO(work_a)->addr.bind.pin = 0u;
    TcpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    IO(work_a)->addr.connect.index = idx;
    IO(work_a)->addr.connect.ip = other_remote;
    IO(work_a)->addr.connect.port = 81u;
    TcpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "a connection differing in one part of the name was taken for a duplicate");

    // And the one that does repeat all four is refused, which is what the scan is for.
    const embed_u16 dup = open_pcb(work_a);
    IO(work_a)->addr.bind.index = dup;
    IO(work_a)->addr.bind.ip = g_local;
    IO(work_a)->addr.bind.port = 40000u;
    IO(work_a)->addr.bind.zone = 0u;
    IO(work_a)->addr.bind.pin = 0u;
    TcpPcb.bind(work_a);
    IO(work_a)->addr.connect.index = dup;
    IO(work_a)->addr.connect.ip = other_remote;
    IO(work_a)->addr.connect.port = 81u;
    TcpPcb.connect(work_a);
    // BUSY rather than ERR: sec 3.10.4's "Delete TCB" on the connection standing there frees the name.
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status,
                                  "the connection that already exists was opened twice");
}

// RFC 9293 sec 3.5 (MUST-11) has a connection remember the passive OPEN it came through, and sec
// 3.9.1.1 (MUST-41) keeps one passive OPEN from affecting "any previously created connection
// record". The backlog is therefore counted over the connections that name this listener, and a
// connection in SYN-RECEIVED under another listener is not one of them.
void test_a_backlog_counts_only_the_connections_that_came_through_that_listener(void)
{
    TcpPcb.clear(work_a);
    embed_u16 listener[2];
    for (unsigned k = 0; k < 2u; k++)
    {
        IO(work_a)->listen_args.ip = g_local;
        IO(work_a)->listen_args.port = (embed_u16)(80u + k);
        IO(work_a)->listen_args.zone = 0u;
        IO(work_a)->listen_args.pin = 0u;
        IO(work_a)->listen_args.backlog = 1u;
        IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
        IO(work_a)->listen_args.ip_version = G_IP_VERSION;
        TcpPcb.listen(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        listener[k] = IO(work_a)->index;
    }

    // One connection through the first listener, held in SYN-RECEIVED, which is its whole backlog.
    const embed_u16 first = open_pcb(work_a);
    IO(work_a)->accept_args.index = first;
    IO(work_a)->accept_args.listener = listener[0];
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, first, IDEMIP_TCP_STATE_SYN_RECEIVED));

    // The second listener's backlog is its own, so its first connection is taken.
    const embed_u16 second = open_pcb(work_a);
    IO(work_a)->accept_args.index = second;
    IO(work_a)->accept_args.listener = listener[1];
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "a connection held under one listener was counted against another");
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, put_state(work_a, second, IDEMIP_TCP_STATE_SYN_RECEIVED));

    // A second through the first listener is not: its backlog of one is already held.
    const embed_u16 third = open_pcb(work_a);
    IO(work_a)->accept_args.index = third;
    IO(work_a)->accept_args.listener = listener[0];
    TcpPcb.accept(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_BUSY, IO(work_a)->status, "a listener took more than its backlog");
}

// RFC 9293 sec 3.4 case (b) removes a segment "from a retransmission queue" once it is acknowledged,
// and the queue it is on is not the one it was allocated on: sec 3.10.7.4 moves it as it goes out.
// So the segment is looked for on both, and the one behind the head of the second is reached by the
// walk rather than by the head test.
void test_a_segment_is_taken_off_the_queue_it_moved_to(void)
{
    TcpPcb.clear(work_a);
    const embed_u16 pcb = open_pcb(work_a);
    embed_u16 seg[2];
    for (unsigned k = 0; k < 2u; k++)
    {
        IO(work_a)->segment.args.pcb = pcb;
        IO(work_a)->segment.args.data = EMBED_NULL;
        IO(work_a)->segment.args.len = 0u;
        IO(work_a)->segment.args.seq = (embed_u32)(100u + k);
        IO(work_a)->segment.args.flags = IDEMIP_TCP_ACK;
        IO(work_a)->segment.args.opts = 0u;
        TcpSeg.alloc(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        seg[k] = IO(work_a)->index;
    }
    for (unsigned k = 0; k < 2u; k++)
    {
        IO(work_a)->segment.args.index = seg[k];
        TcpSeg.sent(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    }

    // The second of the two, which stands behind the head of the queue they both moved to.
    IO(work_a)->segment.args.index = seg[1];
    TcpSeg.free(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "a sent segment was not found on the queue it moved to");
    IO(work_a)->segment.args.index = seg[1];
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "the freed segment is still allocated");

    // The first is still there, so the walk unlinked one segment and not the queue behind it.
    IO(work_a)->segment.args.index = seg[0];
    TcpSeg.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
}

#if IDEMIP_ENABLE_IPV4 && IDEMIP_ENABLE_IPV6
// The IP version is part of the name. RFC 9293 sec 3.3.1's four-tuple is over "the local and remote
// IP addresses", and an IPv4 address and an IPv6 address are not the same address whatever their
// octets say, so a passive OPEN on one version does not hold the socket on the other, and a
// connection on one version is not the connection the other's scan is looking for.
void test_the_ip_version_is_part_of_the_name_a_socket_is_held_under(void)
{
    static const embed_u8 v4_local[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 1u};
    static const embed_u8 v4_remote[IDEMIP_TCP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 9u};
    static const embed_u8 v6_local[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                                 0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x01u};
    static const embed_u8 v6_remote[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                                  0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x09u};
    TcpPcb.clear(work_a);

    // The same port, listened on over both versions. The second is not the socket the first holds.
    IO(work_a)->listen_args.ip = v4_local;
    IO(work_a)->listen_args.port = 80u;
    IO(work_a)->listen_args.zone = 0u;
    IO(work_a)->listen_args.pin = 0u;
    IO(work_a)->listen_args.backlog = 2u;
    IO(work_a)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(work_a)->listen_args.ip_version = 4u;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);

    IO(work_a)->listen_args.ip = v6_local;
    IO(work_a)->listen_args.ip_version = 6u;
    TcpPcb.listen(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                  "a passive OPEN over one version held the socket on the other");

    // One connection over each version, on the same four numbers. Neither is the other's duplicate.
    const embed_u8 versions[2] = {4u, 6u};
    const embed_u8 *locals[2] = {v4_local, v6_local};
    const embed_u8 *remotes[2] = {v4_remote, v6_remote};
    for (unsigned k = 0; k < 2u; k++)
    {
        IO(work_a)->open_args.ip_version = versions[k];
        TcpPcb.open(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        const embed_u16 i = IO(work_a)->index;
        IO(work_a)->addr.bind.index = i;
        IO(work_a)->addr.bind.ip = locals[k];
        IO(work_a)->addr.bind.port = 40000u;
        IO(work_a)->addr.bind.zone = 0u;
        IO(work_a)->addr.bind.pin = 0u;
        TcpPcb.bind(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
        IO(work_a)->addr.connect.index = i;
        IO(work_a)->addr.connect.ip = remotes[k];
        IO(work_a)->addr.connect.port = 80u;
        TcpPcb.connect(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IO(work_a)->status,
                                      "a connection over one version was taken for a duplicate of the other's");
    }
}
#endif

// --- RFC 7413 TCP Fast Open --------------------------------------------------

// With IDEMIP_ENABLE_TCP_FASTOPEN at 0 the three cache entries stay on the namespace and refuse each call.
void test_the_cookie_cache_refuses_each_call_with_the_feature_off(void)
{
#if IDEMIP_ENABLE_TCP_FASTOPEN
    TEST_IGNORE_MESSAGE("IDEMIP_ENABLE_TCP_FASTOPEN is 1");
#else
    TcpPcb.clear(work_a);
    TcpFastopen.put(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpFastopen.off(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
#endif
}

#if IDEMIP_ENABLE_TCP_FASTOPEN

// A passive OPEN on @p port with the RFC 7413 sec 4.2 FastOpenEnabled flag of @p fastopen.
static embed_u16 fastopen_listen(embed_u8 *w, embed_u16 port, embed_bool fastopen)
{
    IO(w)->listen_args = (TcpPcbListenArgs){0};
    IO(w)->listen_args.ip = g_local;
    IO(w)->listen_args.port = port;
    IO(w)->listen_args.backlog = (embed_u8)IDEMIP_TCP_PCBS;
    IO(w)->listen_args.rcv_wnd = IDEMIP_TCP_WND;
    IO(w)->listen_args.ip_version = G_IP_VERSION;
    IO(w)->listen_args.fastopen = fastopen;
    TcpPcb.listen(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    return IO(w)->index;
}

// The listener a segment to @p port finds, and whether it takes a Fast Open request now.
static embed_bool fastopen_open_on(embed_u8 *w, embed_u16 port)
{
    IO(w)->find_args.local_ip = g_local;
    IO(w)->find_args.local_port = port;
    IO(w)->find_args.ip_version = G_IP_VERSION;
    TcpPcb.find_listener(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    return IO(w)->listener.fastopen;
}

// A connection of @p listener in SYN-RECEIVED, with the FastOpened flag of @p fastopened.
static embed_u16 fastopen_half_open(embed_u8 *w, embed_u16 listener, embed_bool fastopened)
{
    const embed_u16 idx = open_pcb(w);
    IO(w)->accept_args.index = idx;
    IO(w)->accept_args.listener = listener;
    TcpPcb.accept(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    IO(w)->pcb_args.index = idx;
    TcpPcb.load(w);
    IO(w)->ctl.flags = fastopened ? (embed_u16)IDEMIP_TCP_CTL_FASTOPEN : 0u;
    IO(w)->state = IDEMIP_TCP_STATE_SYN_RECEIVED;
    IO(w)->pcb_args.index = idx;
    TcpPcb.store(w);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(w)->status);
    return idx;
}

// The path of the operands: this end to the server, at @p now_ms.
static void fastopen_path(embed_u8 *w, const embed_u8 *remote, embed_u16 port, embed_u32 now_ms)
{
    IO(w)->cookie.args = (TcpPcbFastOpenArgs){0};
    IO(w)->cookie.args.local_ip = g_local;
    IO(w)->cookie.args.remote_ip = remote;
    IO(w)->cookie.args.remote_port = port;
    IO(w)->cookie.args.ip_version = G_IP_VERSION;
    IO(w)->cookie.args.now_ms = now_ms;
}

// A put of @p len octets of a cookie that starts at @p first, with the MSS @p mss.
static IdemIpStatus fastopen_put(embed_u8 *w, embed_u8 first, embed_u8 len, embed_u16 mss)
{
    for (embed_u8 i = 0u; i < IDEMIP_TCP_FASTOPEN_COOKIE_MAX; i++)
    {
        IO(w)->cookie.args.cookie[i] = (embed_u8)(first + i);
    }
    IO(w)->cookie.args.cookie_len = len;
    IO(w)->cookie.args.mss = mss;
    TcpFastopen.put(w);
    return IO(w)->status;
}

// RFC 7413 sec 4.2: "FastOpenEnabled: default is off. It MUST be turned on explicitly by the application." A zeroed
// member is off, and a miss reports no Fast Open.
void test_a_listener_takes_fast_open_only_where_its_passive_open_turned_it_on(void)
{
    TcpPcb.clear(work_a);
    (void)fastopen_listen(work_a, 80u, EMBED_TRUE);
    (void)fastopen_listen(work_a, 81u, EMBED_FALSE);
    TEST_ASSERT_TRUE(fastopen_open_on(work_a, 80u));
    TEST_ASSERT_FALSE(fastopen_open_on(work_a, 81u));
    (void)fastopen_open_on(work_a, 80u);
    IO(work_a)->find_args.local_port = 82u;
    TcpPcb.find_listener(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->listener.fastopen, "a miss kept the mark of the call before it");
}

// RFC 7413 sec 4.2: past the limit, "the server MUST disable TFO for all new connection requests until
// PendingFastOpenRequests drops below the system limit." Only FastOpened connections in SYN-RECEIVED count, and one
// that leaves SYN-RECEIVED frees its place at once.
void test_a_listener_stops_fast_open_at_its_pending_limit(void)
{
    TcpPcb.clear(work_a);
    const embed_u16 lis = fastopen_listen(work_a, 80u, EMBED_TRUE);
    (void)fastopen_half_open(work_a, lis, EMBED_FALSE);
    embed_u16 first = IDEMIP_TCP_PCB_NONE;
    for (embed_u8 i = 0u; i < (embed_u8)IDEMIP_TCP_FASTOPEN_PENDING_MAX; i++)
    {
        TEST_ASSERT_TRUE_MESSAGE(fastopen_open_on(work_a, 80u), "the listener stopped Fast Open below its limit");
        const embed_u16 idx = fastopen_half_open(work_a, lis, EMBED_TRUE);
        first = (first == IDEMIP_TCP_PCB_NONE) ? idx : first;
    }
    TEST_ASSERT_FALSE_MESSAGE(fastopen_open_on(work_a, 80u), "the listener took Fast Open past its limit");
    set_state(work_a, first, IDEMIP_TCP_STATE_ESTABLISHED);
    TEST_ASSERT_TRUE_MESSAGE(fastopen_open_on(work_a, 80u), "an established connection kept its place");
}

// RFC 7413 sec 4.1.3: "the client should cache at most one (most recently received) cookie per client and server IP
// address pair", with the MSS that the server sent. The cookie holds for each port of the server.
void test_the_cache_keeps_the_most_recent_cookie_and_mss_of_a_pair(void)
{
    TcpPcb.clear(work_a);
    fastopen_path(work_a, g_remote, 443u, 1000u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->cookie.info.cookie_len, "an empty cache gave a cookie");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fastopen_put(work_a, 0x10u, 8u, 1400u));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fastopen_put(work_a, 0x40u, 4u, 0u));
    fastopen_path(work_a, g_remote, 80u, 2000u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT8(4u, IO(work_a)->cookie.info.cookie_len);
    TEST_ASSERT_EQUAL_HEX8(0x40u, IO(work_a)->cookie.info.cookie[0]);
    TEST_ASSERT_EQUAL_HEX8(0x43u, IO(work_a)->cookie.info.cookie[3]);
    TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, IO(work_a)->cookie.info.cookie[4], "an octet of the cookie before it stayed");
    TEST_ASSERT_EQUAL_UINT16(0u, IO(work_a)->cookie.info.mss);
    TEST_ASSERT_FALSE(IO(work_a)->cookie.info.off);
    for (embed_u16 i = 1u; i < IDEMIP_TCP_FASTOPEN_ENTRIES; i++)
    {
        check_zero(work_a,
                   (embed_word)(IDEMIP_TCP_PCB_OFF_FASTOPEN + ((embed_word)i << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT)),
                   (embed_word)1u << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT, "a pair took a second entry");
    }
}

// RFC 7413 sec 4.1.1: the Cookie is "0, or 4 to 16 bytes", and the Length "MUST be even". A put keeps a cookie, so it
// takes an even length from 4 to 16. A path with no address, or with a version that names none, is refused too.
void test_a_put_takes_only_a_cookie_length_that_sec_4_1_1_allows(void)
{
    static const embed_u8 refused[] = {0u, 2u, 5u, 15u, 18u};
    static const embed_u8 taken[] = {4u, 6u, 16u};
    TcpPcb.clear(work_a);
    fastopen_path(work_a, g_remote, 443u, 1000u);
    for (embed_word i = 0u; i < EMBED_SIZEOF(refused); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, fastopen_put(work_a, 1u, refused[i], 0u));
    }
    for (embed_word i = 0u; i < EMBED_SIZEOF(taken); i++)
    {
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fastopen_put(work_a, 1u, taken[i], 0u));
    }
    IO(work_a)->cookie.args.local_ip = EMBED_NULL;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, fastopen_put(work_a, 1u, 8u, 0u));
    fastopen_path(work_a, EMBED_NULL, 443u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, fastopen_put(work_a, 1u, 8u, 0u));
    fastopen_path(work_a, g_remote, 443u, 1000u);
    IO(work_a)->cookie.args.ip_version = 5u;
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, fastopen_put(work_a, 1u, 8u, 0u));
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
    TcpFastopen.off(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IO(work_a)->status);
}

// RFC 7413 sec 4.1.3.1: "the client SHOULD disable Fast Open on the specific path (the source and destination IP
// addresses and ports) at least temporarily." The path is off for IDEMIP_TCP_FASTOPEN_OFF_MS. The cookie of the pair
// stays, and another port of the server stays on.
void test_a_negative_response_stops_its_path_for_its_time(void)
{
    TcpPcb.clear(work_a);
    fastopen_path(work_a, g_remote, 443u, 1000u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fastopen_put(work_a, 0x10u, 8u, 1400u));
    TcpFastopen.off(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IO(work_a)->status);
    fastopen_path(work_a, g_remote, 0u, 1000u);
    TcpFastopen.off(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IO(work_a)->status, "a port of zero named a path");

    fastopen_path(work_a, g_remote, 443u, 1000u + IDEMIP_TCP_FASTOPEN_OFF_MS - 1u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_TRUE_MESSAGE(IO(work_a)->cookie.info.off, "the path came back on before its time");
    TEST_ASSERT_EQUAL_UINT8(8u, IO(work_a)->cookie.info.cookie_len);
    TEST_ASSERT_EQUAL_UINT16(1400u, IO(work_a)->cookie.info.mss);
    fastopen_path(work_a, g_remote, 80u, 1000u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->cookie.info.off, "another port of the server went off");

    fastopen_path(work_a, g_remote, 443u, 1000u + IDEMIP_TCP_FASTOPEN_OFF_MS);
    TcpFastopen.get(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->cookie.info.off, "the path stayed off past its time");
    fastopen_path(work_a, g_remote, 443u, 1000u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_FALSE_MESSAGE(IO(work_a)->cookie.info.off, "an expired entry stayed in the cache");
}

// A second negative response on a path takes the entry that the first one took, and starts its time again.
void test_a_second_negative_response_restarts_the_time_of_its_path(void)
{
    TcpPcb.clear(work_a);
    fastopen_path(work_a, g_remote, 443u, 1000u);
    TcpFastopen.off(work_a);
    fastopen_path(work_a, g_remote, 443u, 5000u);
    TcpFastopen.off(work_a);
    fastopen_path(work_a, g_remote, 443u, 1000u + IDEMIP_TCP_FASTOPEN_OFF_MS);
    TcpFastopen.get(work_a);
    TEST_ASSERT_TRUE(IO(work_a)->cookie.info.off);
    for (embed_u16 i = 1u; i < IDEMIP_TCP_FASTOPEN_ENTRIES; i++)
    {
        check_zero(work_a,
                   (embed_word)(IDEMIP_TCP_PCB_OFF_FASTOPEN + ((embed_word)i << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT)),
                   (embed_word)1u << IDEMIP_TCP_FASTOPEN_ENTRY_SHIFT, "a path took a second entry");
    }
}

// A full cache gives up its oldest entry, and keeps each other one.
void test_a_full_cache_gives_up_its_oldest_entry(void)
{
    embed_u8 servers[IDEMIP_TCP_FASTOPEN_ENTRIES + 1u][IDEMIP_TCP_PCB_ADDR_BYTES];
    TcpPcb.clear(work_a);
    for (embed_u16 i = 0u; i <= IDEMIP_TCP_FASTOPEN_ENTRIES; i++)
    {
        EMBED_CALL(proxim.read, ProximusCfg, .dst = servers[i], .at = g_remote, .size = IDEMIP_TCP_PCB_ADDR_BYTES);
        servers[i][G_ADDR_OCTETS - 1u] = (embed_u8)(100u + i);
        fastopen_path(work_a, servers[i], 443u, 1000u + i);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fastopen_put(work_a, (embed_u8)i, 4u, 0u));
    }
    fastopen_path(work_a, servers[0], 443u, 9000u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->cookie.info.cookie_len, "the oldest entry stayed");
    for (embed_u16 i = 1u; i <= IDEMIP_TCP_FASTOPEN_ENTRIES; i++)
    {
        fastopen_path(work_a, servers[i], 443u, 9000u);
        TcpFastopen.get(work_a);
        TEST_ASSERT_EQUAL_UINT8_MESSAGE(4u, IO(work_a)->cookie.info.cookie_len, "a newer entry went");
        TEST_ASSERT_EQUAL_HEX8((embed_u8)i, IO(work_a)->cookie.info.cookie[0]);
    }
}

// A cookie is for one client address, one server address and one version.
void test_the_cache_matches_on_the_version_and_both_addresses(void)
{
    static const embed_u8 other[IDEMIP_TCP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                              0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x77u};
    TcpPcb.clear(work_a);
    fastopen_path(work_a, g_remote, 443u, 1000u);
    IO(work_a)->cookie.args.ip_version = G_OTHER_VERSION;
    (void)fastopen_put(work_a, 0x10u, 4u, 0u);
    fastopen_path(work_a, g_remote, 443u, 1000u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->cookie.info.cookie_len, "a cookie crossed the versions");

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, fastopen_put(work_a, 0x20u, 4u, 0u));
    fastopen_path(work_a, other, 443u, 1000u);
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->cookie.info.cookie_len, "a cookie went to another server");
    fastopen_path(work_a, g_remote, 443u, 1000u);
    IO(work_a)->cookie.args.local_ip = other;
    TcpFastopen.get(work_a);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(0u, IO(work_a)->cookie.info.cookie_len, "a cookie went to another client address");
}

#endif // IDEMIP_ENABLE_TCP_FASTOPEN
