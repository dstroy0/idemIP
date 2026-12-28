// idemIP v0.4.1 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// The storage suite for the RFC 768 bindings. It tests the contract, not the protocol:
//
//   1. the borrow is the caller's, so the suite declares it and passes it to every entry
//   2. every entry is called with a null borrow and must refuse
//   3. the borrow IS the instance, so two borrows share not one byte
//   4. the published offsets are ordered, non-overlapping, and inside IDEMIP_UDP_PCB_BORROW
//   5. clear zeroes the regions and marks the borrow, and a borrow that was never cleared is refused
//   6. an index past the table and a missing address operand are refused
//
// The behavior section below it drives the protocol: RFC 768's receive ports, RFC 1122 sec 4.1.3's
// demultiplex, RFC 1122 sec 3.2.1.7's Time-to-Live, RFC 1112 sec 6.1's multicast defaults, RFC 6335
// sec 6's dynamic port range and RFC 3828 sec 3.1's Checksum Coverage. RFC 768, RFC 1122 sec 4.1 and
// RFC 3828 print no numeric datagram, so those cases assert the properties their text states rather
// than a vector; addresses come from RFC 5737 sec 3's 192.0.2.0/24 and RFC 3849 sec 2's
// 2001:db8::/32.
//
// test/ is exempt from the src/ style rules, so this reads as plain host C.

#include "src/common.h"
#include "src/udp/udp_pcb.h"

#include "src/udp/udp_defines.h"
#include "src/udp/udp_options.h"
#include "support/borrows.h"
#include <unity.h>

// The borrow, the caller's. Two of them, because the borrow is the instance. A canary follows each so
// a write past the map is visible.
#define CANARY 0x5Au
#define WORK_A_BYTES ((embed_word)(IDEMIP_UDP_PCB_BORROW + 16))
static embed_u8 *work_a;
#define WORK_B_BYTES ((embed_word)(IDEMIP_UDP_PCB_BORROW + 16))
static embed_u8 *work_b;

#define TAB_BYTES ((embed_word)IDEMIP_UDP_PCBS << IDEMIP_UDP_PCB_ENTRY_SHIFT)

static const embed_u8 g_local[IDEMIP_UDP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 1u};
static const embed_u8 g_remote[IDEMIP_UDP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 9u};

static void arm(embed_u8 *w, embed_word cap)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w, .val = 0, .bytes = cap);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = w + IDEMIP_UDP_PCB_BORROW, .val = CANARY,
               .bytes = (embed_word)(cap - IDEMIP_UDP_PCB_BORROW));
}

static void check_canary(const embed_u8 *w, embed_word cap)
{
    for (embed_word i = IDEMIP_UDP_PCB_BORROW; i < cap; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(CANARY, w[i], "a write landed past IDEMIP_UDP_PCB_BORROW");
    }
}

void setUp(void)
{
    idemip_test_borrow(&work_a, WORK_A_BYTES, idemip_owner_udp_pcb);
    idemip_test_borrow(&work_b, WORK_B_BYTES, idemip_owner_udp_pcb);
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
    UdpPcb.open(w);
    UdpPcb.close(w);
    UdpPcb.bind(w);
    UdpPcb.connect(w);
    UdpPcb.disconnect(w);
    UdpPcb.set_opts(w);
#if IDEMIP_ENABLE_UDP_OPTIONS
    UdpPcb.set_options(w);
#endif
    UdpPcb.load(w);
    UdpPcb.find(w);
}

// --- the borrow --------------------------------------------------------------

// Nothing to report into, so nothing is written and nothing faults.
void test_every_entry_survives_a_null_borrow(void)
{
    UdpPcb.clear(EMBED_NULL);
    call_every_entry(EMBED_NULL);
    TEST_PASS();
}

// The map is public, so a reader can place every region without opening the .c. Each region starts
// where the one before it ends, and the last one ends inside the borrow.
void test_the_published_offsets_are_ordered_and_do_not_overlap(void)
{
    TEST_ASSERT_EQUAL_UINT(0u, (embed_word)IDEMIP_UDP_PCB_OFF_IO);
    TEST_ASSERT_EQUAL_UINT(IDEMIP_UDP_PCB_OFF_IO + EMBED_SIZEOF(UdpPcbIo), (embed_word)IDEMIP_UDP_PCB_OFF_CTX);
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_UDP_PCB_OFF_TAB >= (embed_word)IDEMIP_UDP_PCB_OFF_CTX,
                             "the table overlaps the context");
    TEST_ASSERT_TRUE_MESSAGE((embed_word)IDEMIP_UDP_PCB_OFF_TAB + TAB_BYTES <= (embed_word)IDEMIP_UDP_PCB_BORROW,
                             "the table runs past IDEMIP_UDP_PCB_BORROW");
    TEST_ASSERT_TRUE_MESSAGE(EMBED_SIZEOF(UdpPcbIo) <= (embed_word)IDEMIP_UDP_PCB_CTX_BYTES,
                             "the operand block runs into the table");
    TEST_ASSERT_EQUAL_PTR(work_a + IDEMIP_UDP_PCB_OFF_IO, IDEMIP_UDP_PCB_IO(work_a));
}

// Zeroed, never cleared: every entry must refuse rather than read a table that was never zeroed.
void test_an_uncleared_borrow_is_refused(void)
{
    IDEMIP_UDP_PCB_IO(work_a)->bind_args.ip = g_local;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_a)->find_args.local_ip = g_local;
    IDEMIP_UDP_PCB_IO(work_a)->find_args.remote_ip = g_remote;

    UdpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.disconnect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
#if IDEMIP_ENABLE_UDP_OPTIONS
    UdpPcb.set_options(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
#endif
    UdpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
}

// --- clear -------------------------------------------------------------------

void test_clear_zeroes_the_table(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_a + IDEMIP_UDP_PCB_OFF_CTX, .val = 0xEE,
               .bytes = (embed_word)IDEMIP_UDP_PCB_BORROW - IDEMIP_UDP_PCB_OFF_CTX);
    UdpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    for (embed_word i = 0; i < TAB_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work_a[IDEMIP_UDP_PCB_OFF_TAB + i], "clear left a binding unzeroed");
    }
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, IDEMIP_UDP_PCB_IO(work_a)->index);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_PORT_ANY, IDEMIP_UDP_PCB_IO(work_a)->port);
}

// A second clear is the same call on the same bytes, so it reports the same thing.
void test_clear_repeats(void)
{
    UdpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
}

// The operand block is the caller's. clear reports through the result members and leaves the operands
// where they were.
void test_clear_leaves_the_operands_alone(void)
{
    IDEMIP_UDP_PCB_IO(work_a)->bind_args.port = 68u;
    IDEMIP_UDP_PCB_IO(work_a)->bind_args.ip = g_local;
    IDEMIP_UDP_PCB_IO(work_a)->opt_args.cksum_len_tx = 8u;
    UdpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_UINT16(68u, IDEMIP_UDP_PCB_IO(work_a)->bind_args.port);
    TEST_ASSERT_EQUAL_PTR(g_local, IDEMIP_UDP_PCB_IO(work_a)->bind_args.ip);
    TEST_ASSERT_EQUAL_UINT16(8u, IDEMIP_UDP_PCB_IO(work_a)->opt_args.cksum_len_tx);
}

// --- two borrows -------------------------------------------------------------

// The borrow IS the table, and the operand block is in it, so two tables share no byte at all. This
// is the property the whole storage model rests on.
void test_two_borrows_share_no_byte(void)
{
    IDEMIP_UDP_PCB_IO(work_a)->bind_args.port = 67u;
    IDEMIP_UDP_PCB_IO(work_a)->pcb_args.index = 1u;
    IDEMIP_UDP_PCB_IO(work_b)->bind_args.port = 68u;
    IDEMIP_UDP_PCB_IO(work_b)->pcb_args.index = 0u;

    // Setting b's operands did not disturb a's.
    TEST_ASSERT_EQUAL_UINT16(67u, IDEMIP_UDP_PCB_IO(work_a)->bind_args.port);
    TEST_ASSERT_EQUAL_UINT16(1u, IDEMIP_UDP_PCB_IO(work_a)->pcb_args.index);
    TEST_ASSERT_EQUAL_UINT16(68u, IDEMIP_UDP_PCB_IO(work_b)->bind_args.port);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_UDP_PCB_IO(work_b)->pcb_args.index);

    UdpPcb.clear(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);

    // And b's operands are still b's after a's call.
    TEST_ASSERT_EQUAL_UINT16(68u, IDEMIP_UDP_PCB_IO(work_b)->bind_args.port);
    TEST_ASSERT_EQUAL_UINT16(67u, IDEMIP_UDP_PCB_IO(work_a)->bind_args.port);
}

// A clear on one borrow reaches no byte of the other's table.
void test_a_clear_on_one_borrow_leaves_the_other_table_untouched(void)
{
    EMBED_CALL(memor.set, MemoriaCfg, .dst = work_b + IDEMIP_UDP_PCB_OFF_TAB, .val = 0xC3, .bytes = TAB_BYTES);
    UdpPcb.clear(work_a);
    for (embed_word i = 0; i < TAB_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0xC3u, work_b[IDEMIP_UDP_PCB_OFF_TAB + i], "a clear crossed into b's table");
    }
    UdpPcb.clear(work_b);
    for (embed_word i = 0; i < TAB_BYTES; i++)
    {
        TEST_ASSERT_EQUAL_HEX8_MESSAGE(0u, work_b[IDEMIP_UDP_PCB_OFF_TAB + i], "clear left a binding unzeroed");
    }
}

// --- the bounds on an operand ------------------------------------------------

// An index no entry has is refused, and reporting it as BUSY would have the caller retry a call that
// can never succeed.
void test_an_index_past_the_table_is_refused(void)
{
    UdpPcb.clear(work_a);
    IDEMIP_UDP_PCB_IO(work_a)->pcb_args.index = (embed_u16)IDEMIP_UDP_PCBS;
    UdpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.disconnect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    UdpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);

    IDEMIP_UDP_PCB_IO(work_a)->bind_args.index = (embed_u16)IDEMIP_UDP_PCBS;
    IDEMIP_UDP_PCB_IO(work_a)->bind_args.ip = g_local;
    UdpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);

    IDEMIP_UDP_PCB_IO(work_a)->opt_args.index = (embed_u16)IDEMIP_UDP_PCBS;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
}

// A bind and a connect read IDEMIP_UDP_PCB_ADDR_BYTES from the operand, so a null one is refused
// rather than dereferenced.
void test_a_missing_address_operand_is_refused(void)
{
    UdpPcb.clear(work_a);
    IDEMIP_UDP_PCB_IO(work_a)->bind_args.index = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->bind_args.ip = EMBED_NULL;
    UdpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);

    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = EMBED_NULL;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);

    IDEMIP_UDP_PCB_IO(work_a)->find_args.local_ip = EMBED_NULL;
    IDEMIP_UDP_PCB_IO(work_a)->find_args.remote_ip = g_remote;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, IDEMIP_UDP_PCB_IO(work_a)->index);
}

// A load that reports nothing leaves nothing of a former load behind.
void test_a_refused_load_reports_no_binding(void)
{
    UdpPcb.clear(work_a);
    IDEMIP_UDP_PCB_IO(work_a)->info.local_port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->info.local_ip = g_local;
    IDEMIP_UDP_PCB_IO(work_a)->pcb_args.index = (embed_u16)IDEMIP_UDP_PCBS;
    UdpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(0u, IDEMIP_UDP_PCB_IO(work_a)->info.local_port);
    TEST_ASSERT_NULL(IDEMIP_UDP_PCB_IO(work_a)->info.local_ip);
}

// =============================================================================
// The behavior: RFC 768's receive ports and RFC 1122 sec 4.1.3's demultiplex
// =============================================================================

// A second address on the same RFC 5737 sec 3 documentation network, and a second source.
static const embed_u8 g_local2[IDEMIP_UDP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 2u};
static const embed_u8 g_remote2[IDEMIP_UDP_PCB_ADDR_BYTES] = {192u, 0u, 2u, 10u};

// The wild local address: RFC 1122 sec 3.2.1.3's "{ 0, 0 }", which RFC 1122 sec 4.1.3.5 leaves
// unspecified.
static const embed_u8 g_any[IDEMIP_UDP_PCB_ADDR_BYTES] = {0u};

// 192.0.2.1 with a tail no version-4 compare may read.
static const embed_u8 g_local_tail[IDEMIP_UDP_PCB_ADDR_BYTES] = {
    192u, 0u, 2u, 1u, 0xAAu, 0xBBu, 0xCCu, 0xDDu, 0xEEu, 0xFFu, 0x11u, 0x22u, 0x33u, 0x44u, 0x55u, 0x66u};

// RFC 3849 sec 2's documentation prefix. The first two differ in the last octet only, so a compare
// that stops short of sixteen octets cannot tell them apart.
static const embed_u8 g_v6_a[IDEMIP_UDP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                           0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x01u};
static const embed_u8 g_v6_b[IDEMIP_UDP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                           0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x02u};
static const embed_u8 g_v6_r[IDEMIP_UDP_PCB_ADDR_BYTES] = {0x20u, 0x01u, 0x0Du, 0xB8u, 0u, 0u, 0u, 0u,
                                                           0u,    0u,    0u,    0u,    0u, 0u, 0u, 0x09u};

static embed_u16 open_binding(embed_u8 *w, embed_u8 version, embed_bool lite)
{
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(w);
    io->open_args.ip_version = version;
    io->open_args.lite = lite;
    UdpPcb.open(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "an open of a cleared table was refused");
    TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);
    return io->index;
}

static void bind_rand(embed_u8 *w, embed_u16 index, const embed_u8 *ip, embed_u16 port, embed_u8 zone, embed_u8 pin,
                      embed_u32 rand)
{
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(w);
    io->bind_args.index = index;
    io->bind_args.ip = ip;
    io->bind_args.port = port;
    io->bind_args.zone = zone;
    io->bind_args.pin = pin;
    io->bind_args.rand = rand;
    UdpPcb.bind(w);
}

static void bind_ok(embed_u8 *w, embed_u16 index, const embed_u8 *ip, embed_u16 port, embed_u8 zone, embed_u8 pin)
{
    bind_rand(w, index, ip, port, zone, pin, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_UDP_PCB_IO(w)->status, "a bind of a free port was refused");
}

static void connect_ok(embed_u8 *w, embed_u16 index, const embed_u8 *ip, embed_u16 port)
{
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(w);
    io->connect_args.index = index;
    io->connect_args.ip = ip;
    io->connect_args.port = port;
    io->connect_args.zone = 0u;
    io->connect_args.pin = 0u;
    UdpPcb.connect(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "a connect to a real destination was refused");
}

static void load_ok(embed_u8 *w, embed_u16 index)
{
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(w);
    io->pcb_args.index = index;
    UdpPcb.load(w);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "a load of an open entry was refused");
}

// The datagram a find matches: destination address and RFC 768 Destination Port, source address and
// Source Port, the RFC 3828 Checksum Coverage it arrived with, and the interface it arrived on.
typedef struct
{
    embed_u8 *w;
    embed_u8 version;
    const embed_u8 *local_ip;
    embed_u16 local_port;
    const embed_u8 *remote_ip;
    embed_u16 remote_port;
    embed_u16 cksum_len;
    embed_u8 netif;
} SetDatagramArgs;

static void set_datagram_ctx(const SetDatagramArgs *args)
{
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(args->w);
    io->find_args.ip_version = args->version;
    io->find_args.local_ip = args->local_ip;
    io->find_args.local_port = args->local_port;
    io->find_args.remote_ip = args->remote_ip;
    io->find_args.remote_port = args->remote_port;
    io->find_args.cksum_len = args->cksum_len;
    io->find_args.local_zone = 0u;
    io->find_args.remote_zone = 0u;
    io->find_args.netif = args->netif;
}

#define set_datagram(...) EMBED_CALL(set_datagram_ctx, SetDatagramArgs, __VA_ARGS__)

// --- open and close ----------------------------------------------------------

// RFC 768's user interface allows "the creation of new receive ports". Each open takes a different
// entry, and reports which.
void test_open_takes_a_free_entry_and_reports_it(void)
{
    UdpPcb.clear(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    TEST_ASSERT_NOT_EQUAL_UINT16(a, b);
    TEST_ASSERT_TRUE(a < (embed_u16)IDEMIP_UDP_PCBS);
    TEST_ASSERT_TRUE(b < (embed_u16)IDEMIP_UDP_PCBS);
}

// RFC 791 sec 3.1's Version is 4 and RFC 8200 sec 3's is 6. No other value is a binding, and no
// retry makes it one, so it is ERR.
void test_open_refuses_a_version_that_is_not_4_or_6(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    for (embed_u8 v = 0u; v < 8u; v++)
    {
        if (v == 4u || v == 6u)
        {
            continue;
        }
        io->open_args.ip_version = v;
        io->open_args.lite = EMBED_FALSE;
        UdpPcb.open(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a version that is neither 4 nor 6 was opened");
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);
    }
}

// RFC 1112 sec 6.1: a multicast time-to-live "should default to 1 for all multicast IP datagrams".
// RFC 3828 sec 3.3 recommends UDP-Lite default to "mimic UDP", which sec 3.1 makes a Checksum
// Coverage of zero.
void test_open_stamps_the_rfc1112_multicast_ttl_default_of_one(void)
{
    UdpPcb.clear(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_TRUE);
    load_ok(work_a, i);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    TEST_ASSERT_EQUAL_UINT8(1u, io->info.mcast.ttl);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_IP_DEFAULT_TTL, io->info.ttl);
    TEST_ASSERT_EQUAL_UINT16(0u, io->info.checksum.len_tx);
    TEST_ASSERT_EQUAL_UINT16(0u, io->info.checksum.len_rx);
    TEST_ASSERT_TRUE(io->info.lite);
    TEST_ASSERT_FALSE(io->info.connected);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_PORT_ANY, io->info.local_port);
}

// Every entry open is BUSY, not ERR: a close frees one and the same call then succeeds. Reported as
// ERR the caller would abandon a table that is about to have room.
void test_a_full_table_is_busy_and_a_close_makes_the_retry_succeed(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 last = IDEMIP_UDP_PCB_NONE;
    for (embed_u16 n = 0u; n < (embed_u16)IDEMIP_UDP_PCBS; n++)
    {
        last = open_binding(work_a, 4u, EMBED_FALSE);
    }
    io->open_args.ip_version = 4u;
    UdpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_BUSY, io->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);

    io->pcb_args.index = last;
    UdpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    io->open_args.ip_version = 4u;
    UdpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(last, io->index);
}

void test_close_frees_the_entry_and_a_load_then_refuses_it(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local, 53u, 0u, 0u);

    io->pcb_args.index = i;
    UdpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    io->pcb_args.index = i;
    UdpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(0u, io->info.local_port);
}

// An entry no open took is ERR everywhere: no retry opens it.
void test_an_entry_that_is_not_open_is_refused(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    io->pcb_args.index = 0u;
    UdpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    UdpPcb.disconnect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    UdpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    io->bind_args.index = 0u;
    io->bind_args.ip = g_local;
    io->bind_args.port = 53u;
    UdpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    io->connect_args.index = 0u;
    io->connect_args.ip = g_remote;
    io->connect_args.port = 53u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    io->opt_args.index = 0u;
    io->opt_args.ttl = 64u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// --- bind --------------------------------------------------------------------

// RFC 768's Source Port, as given. A load reports it back with the address it belongs to.
void test_bind_reports_the_port_it_was_given(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local, 69u, 0u, 3u);
    TEST_ASSERT_EQUAL_UINT16(69u, io->port);

    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT16(69u, io->info.local_port);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_local, io->info.local_ip, 4);
    TEST_ASSERT_EQUAL_UINT8(3u, io->info.pin);
}

// RFC 768: a Source Port of zero is "not used", so a bind of it asks for one. RFC 6335 sec 6 names
// the range it comes out of: "the Dynamic Ports ... from 49152-65535".
void test_bind_of_port_any_settles_in_the_rfc6335_dynamic_range(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_any, IDEMIP_UDP_PCB_PORT_ANY, 0u, 0u);
    TEST_ASSERT_GREATER_OR_EQUAL_UINT16((embed_u16)IDEMIP_UDP_PCB_PORT_FIRST, io->port);
    TEST_ASSERT_LESS_OR_EQUAL_UINT16((embed_u16)IDEMIP_UDP_PCB_PORT_LAST, io->port);

    embed_u16 settled = io->port;
    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT16(settled, io->info.local_port);
}

void test_two_binds_of_port_any_settle_on_different_ports(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_any, IDEMIP_UDP_PCB_PORT_ANY, 0u, 0u);
    embed_u16 first = io->port;
    bind_ok(work_a, b, g_any, IDEMIP_UDP_PCB_PORT_ANY, 0u, 0u);
    TEST_ASSERT_NOT_EQUAL_UINT16(first, io->port);
}

// RFC 6056 sec 3.3: "Ephemeral port selection algorithms SHOULD obfuscate the selection of their
// ephemeral ports, since this helps to mitigate a number of attacks that depend on the attacker's
// ability to guess or know the five-tuple that identifies the transport-protocol instance to be
// attacked", and sec 1 names UDP and UDP-Lite among the protocols it covers. sec 3.3.1 Algorithm 1
// places the first candidate at "min_ephemeral + (random() % num_ephemeral)", so the caller's word is
// what places it and a counter from a fixed origin is what it replaces.
void test_the_ephemeral_draw_follows_the_callers_random_word(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_rand(work_a, i, g_any, IDEMIP_UDP_PCB_PORT_ANY, 0u, 0u, 0x0F0F0F0Fu);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    const embed_u16 first = io->port;
    TEST_ASSERT_GREATER_OR_EQUAL_UINT16((embed_u16)IDEMIP_UDP_PCB_PORT_FIRST, first);

    // The same empty table, a different word: a counter would hand out the same port either way.
    UdpPcb.clear(work_a);
    i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_rand(work_a, i, g_any, IDEMIP_UDP_PCB_PORT_ANY, 0u, 0u, 0xF0F0F0F0u);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    const embed_u16 second = io->port;
    TEST_ASSERT_NOT_EQUAL_MESSAGE(first, second, "the draw did not follow the caller's word");

    // And the same word on the same empty table places it the same way, so the draw is a function of
    // the word rather than of a cursor the last call moved.
    UdpPcb.clear(work_a);
    i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_rand(work_a, i, g_any, IDEMIP_UDP_PCB_PORT_ANY, 0u, 0u, 0x0F0F0F0Fu);
    TEST_ASSERT_EQUAL_UINT16(first, io->port);
}

// An endpoint another binding already carries is ERR: no retry frees it, and reported as BUSY the
// caller would spin on a port that is not coming back.
void test_bind_refuses_an_endpoint_another_binding_carries(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_local, 161u, 0u, 0u);

    io->bind_args.index = b;
    io->bind_args.ip = g_local;
    io->bind_args.port = 161u;
    io->bind_args.zone = 0u;
    io->bind_args.pin = 0u;
    UdpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_PORT_ANY, io->port);
}

// RFC 768: a Destination Port "has a meaning within the context of a particular internet destination
// address", so the same port on two addresses is two bindings.
void test_bind_admits_the_same_port_on_two_different_addresses(void)
{
    UdpPcb.clear(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_local, 161u, 0u, 0u);
    bind_ok(work_a, b, g_local2, 161u, 0u, 0u);
}

// The wild address of RFC 1122 sec 4.1.3.5 and a named one are two local endpoints on one port, and a
// find ranks them, so both binds stand.
void test_a_wildcard_and_a_named_address_are_two_bindings_of_one_port(void)
{
    UdpPcb.clear(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_any, 514u, 0u, 0u);
    bind_ok(work_a, b, g_local, 514u, 0u, 0u);
}

// Two wild binds of one port are the same endpoint, and nothing in a find separates them.
void test_two_wildcard_binds_of_one_port_are_refused(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_any, 514u, 0u, 0u);

    io->bind_args.index = b;
    io->bind_args.ip = g_any;
    io->bind_args.port = 514u;
    io->bind_args.zone = 0u;
    io->bind_args.pin = 0u;
    UdpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// One endpoint on two interfaces is two bindings; one of them pinned to none overlaps both.
void test_one_endpoint_on_two_interfaces_is_two_bindings(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 c = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_any, 68u, 0u, 1u);
    bind_ok(work_a, b, g_any, 68u, 0u, 2u);

    io->bind_args.index = c;
    io->bind_args.ip = g_any;
    io->bind_args.port = 68u;
    io->bind_args.zone = 0u;
    io->bind_args.pin = 0u;
    UdpPcb.bind(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// Two connects to different destinations off one local endpoint are two bindings; a second connect to
// a destination another binding already names is refused.
void test_two_connects_off_one_local_endpoint_are_two_bindings(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_local, 4444u, 0u, 0u);
    connect_ok(work_a, a, g_remote, 53u);
    bind_ok(work_a, b, g_local, 4444u, 0u, 0u);
    connect_ok(work_a, b, g_remote2, 53u);

    embed_u16 c = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, c, g_local, 4444u, 0u, 0u);
    io->connect_args.index = c;
    io->connect_args.ip = g_remote;
    io->connect_args.port = 53u;
    io->connect_args.zone = 0u;
    io->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// A version-4 binding and a version-6 one share no address space, so they share no port.
void test_two_versions_do_not_conflict_on_one_port(void)
{
    UdpPcb.clear(work_a);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_a, 6u, EMBED_FALSE);
    bind_ok(work_a, a, g_local, 546u, 0u, 0u);
    bind_ok(work_a, b, g_v6_a, 546u, 0u, 0u);
}

// --- connect and disconnect --------------------------------------------------

void test_connect_sets_the_remote_pair(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local, 1024u, 0u, 0u);
    connect_ok(work_a, i, g_remote, 53u);

    load_ok(work_a, i);
    TEST_ASSERT_TRUE(io->info.connected);
    TEST_ASSERT_EQUAL_UINT16(53u, io->info.remote_port);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_remote, io->info.remote_ip, 4);
    TEST_ASSERT_EQUAL_UINT16(1024u, io->info.local_port);
}

// RFC 768 gives the "not used, a value of zero" reading to the Source Port alone. A Destination Port
// of zero names no port, and no retry changes the operand, so it is ERR.
void test_connect_refuses_a_destination_port_of_zero(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    io->connect_args.index = i;
    io->connect_args.ip = g_remote;
    io->connect_args.port = IDEMIP_UDP_PCB_PORT_ANY;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    load_ok(work_a, i);
    TEST_ASSERT_FALSE(io->info.connected);
}

// RFC 4291 sec 2.5.2: the unspecified address "must not be used as the destination address of IPv6
// packets". RFC 1122 sec 3.2.1.3 gives { 0, 0 } the same reading over version 4.
void test_connect_refuses_an_unspecified_destination_address(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    io->connect_args.index = i;
    io->connect_args.ip = g_any;
    io->connect_args.port = 53u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    load_ok(work_a, i);
    TEST_ASSERT_FALSE(io->info.connected);
}

void test_disconnect_clears_the_remote_pair_and_keeps_the_local_one(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local, 1025u, 0u, 7u);
    connect_ok(work_a, i, g_remote, 53u);

    io->pcb_args.index = i;
    UdpPcb.disconnect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    load_ok(work_a, i);
    TEST_ASSERT_FALSE(io->info.connected);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_PORT_ANY, io->info.remote_port);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_any, io->info.remote_ip, IDEMIP_UDP_PCB_ADDR_BYTES);
    TEST_ASSERT_EQUAL_UINT16(1025u, io->info.local_port);
    TEST_ASSERT_EQUAL_UINT8(7u, io->info.pin);
}

// --- set_opts ----------------------------------------------------------------

// RFC 1122 sec 4.1.4: "An application-layer program MUST be able to set the TTL and TOS values".
// RFC 1112 sec 6.1 adds the multicast time-to-live and the outgoing interface.
//
// RFC 1122 sec 3.4: "The transport layer MUST either have mechanisms to set these interface parameters, or provide a
// path to pass them through from an application, or both."
// RFC 1122 sec 4.1.4: "The application interface to UDP MUST provide the full services of the IP/transport interface"
void test_set_opts_stores_the_rfc1122_mechanisms(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    io->opt_args.index = i;
    io->opt_args.tos = 0xB8u;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 32u;
    io->opt_args.mcast_pin = 2u;
    io->opt_args.flags = 0x01u;
    io->opt_args.cksum_len_tx = 0u;
    io->opt_args.cksum_len_rx = 0u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_HEX8(0xB8u, io->info.tos);
    TEST_ASSERT_EQUAL_UINT8(64u, io->info.ttl);
    TEST_ASSERT_EQUAL_UINT8(32u, io->info.mcast.ttl);
    TEST_ASSERT_EQUAL_UINT8(2u, io->info.mcast.pin);
    TEST_ASSERT_EQUAL_HEX8(0x01u, io->info.flags);
}

// RFC 1122 sec 3.2.1.7: "A host MUST NOT send a datagram with a Time-to-Live (TTL) value of zero."
void test_set_opts_refuses_a_time_to_live_of_zero(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    io->opt_args.index = i;
    io->opt_args.ttl = 0u;
    io->opt_args.tos = 0u;
    io->opt_args.mcast_ttl = 1u;
    io->opt_args.mcast_pin = 0u;
    io->opt_args.flags = 0u;
    io->opt_args.cksum_len_tx = 0u;
    io->opt_args.cksum_len_rx = 0u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_IP_DEFAULT_TTL, io->info.ttl);

    // RFC 1112 sec 6.1 calls the multicast operand "the IP time-to-live of an outgoing multicast
    // datagram", the same octet of the header, so the same MUST NOT refuses it.
    io->opt_args.index = i;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 0u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a multicast time-to-live of zero is the same octet");
    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT8((embed_u8)IDEMIP_IP_DEFAULT_TTL, io->info.ttl);
    TEST_ASSERT_EQUAL_UINT8(1u, io->info.mcast.ttl);

    // sec 6.1: the multicast time-to-live "should default to 1", which is legal.
    io->opt_args.index = i;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 1u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT8(64u, io->info.ttl);
    TEST_ASSERT_EQUAL_UINT8(1u, io->info.mcast.ttl);
}

// RFC 3828 sec 3.1: "the value of the Checksum Coverage field MUST be either 0 or at least 8".
void test_set_opts_refuses_a_coverage_of_one_through_seven(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_TRUE);
    for (embed_u16 cov = 1u; cov < 8u; cov++)
    {
        io->opt_args.index = i;
        io->opt_args.ttl = 64u;
        io->opt_args.mcast_ttl = 1u;
        io->opt_args.tos = 0u;
        io->opt_args.mcast_pin = 0u;
        io->opt_args.flags = 0u;
        io->opt_args.cksum_len_tx = cov;
        io->opt_args.cksum_len_rx = 0u;
        UdpPcb.set_opts(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a Checksum Coverage of 1 to 7 was accepted");

        io->opt_args.cksum_len_tx = 0u;
        io->opt_args.cksum_len_rx = cov;
        UdpPcb.set_opts(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a Checksum Coverage of 1 to 7 was accepted");
    }
}

// Eight is the header RFC 3828 sec 3.1 says "MUST always be covered"; zero is the whole packet.
void test_set_opts_admits_a_coverage_of_zero_and_eight_on_a_lite_binding(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_TRUE);
    io->opt_args.index = i;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 1u;
    io->opt_args.tos = 0u;
    io->opt_args.mcast_pin = 0u;
    io->opt_args.flags = 0u;
    io->opt_args.cksum_len_tx = (embed_u16)IDEMIP_UDPLITE_COV_MIN;
    io->opt_args.cksum_len_rx = (embed_u16)IDEMIP_UDPLITE_COV_ALL;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT16(8u, io->info.checksum.len_tx);
    TEST_ASSERT_EQUAL_UINT16(0u, io->info.checksum.len_rx);
}

// RFC 768 carries a Length in the octets RFC 3828 sec 3 replaces with a Checksum Coverage, so a
// binding that is not UDP-Lite has no coverage to set.
void test_set_opts_refuses_a_coverage_on_a_binding_that_is_not_lite(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    io->opt_args.index = i;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 1u;
    io->opt_args.tos = 0u;
    io->opt_args.mcast_pin = 0u;
    io->opt_args.flags = 0u;
    io->opt_args.cksum_len_tx = 8u;
    io->opt_args.cksum_len_rx = 0u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// --- find: the demultiplex ---------------------------------------------------

void test_find_delivers_to_the_only_binding(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local, 69u, 0u, 0u);

    set_datagram(work_a, 4u, g_local, 69u, g_remote, 32000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(i, io->index);
}

// RFC 1122 sec 4.1.3.5 has an application either name a local address or leave it unspecified. The
// named one is the more specific binding, so it takes the datagram.
void test_find_prefers_a_specific_local_address_over_the_wildcard(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 wild = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 spec = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, wild, g_any, 123u, 0u, 0u);
    bind_ok(work_a, spec, g_local, 123u, 0u, 0u);

    set_datagram(work_a, 4u, g_local, 123u, g_remote, 40000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(spec, io->index);

    // A destination the specific binding does not name still reaches the wild one.
    set_datagram(work_a, 4u, g_local2, 123u, g_remote, 40000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(wild, io->index);
}

// A connect names the RFC 768 Destination Port and the address it belongs to, which is two more
// constraints than the local pair, so a connected binding is the more specific one.
void test_find_prefers_a_connected_binding_over_an_unconnected_one(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 open_pcb = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 conn_pcb = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, conn_pcb, g_local, 500u, 0u, 0u);
    connect_ok(work_a, conn_pcb, g_remote, 4500u);
    bind_ok(work_a, open_pcb, g_local, 500u, 0u, 0u);

    set_datagram(work_a, 4u, g_local, 500u, g_remote, 4500u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(conn_pcb, io->index);
}

// A connected binding takes only the source its connect named. Another source falls to the
// unconnected binding on the same port.
void test_find_passes_over_a_connected_binding_whose_remote_pair_differs(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 open_pcb = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 conn_pcb = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, conn_pcb, g_local, 500u, 0u, 0u);
    connect_ok(work_a, conn_pcb, g_remote, 4500u);
    bind_ok(work_a, open_pcb, g_local, 500u, 0u, 0u);

    // Same source address, another Source Port.
    set_datagram(work_a, 4u, g_local, 500u, g_remote, 4501u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(open_pcb, io->index);

    // Same Source Port, another source address.
    set_datagram(work_a, 4u, g_local, 500u, g_remote2, 4500u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(open_pcb, io->index);
}

// No binding is ERR, not BUSY: nothing frees later, and RFC 1122 sec 4.1.3.1 makes it the case where
// "UDP SHOULD send an ICMP Port Unreachable message".
void test_find_reports_no_binding_when_the_port_is_unbound(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local, 69u, 0u, 0u);

    set_datagram(work_a, 4u, g_local, 70u, g_remote, 32000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);
}

// RFC 768 reads a Source Port of zero as "not used", so an open entry no bind has named is not a
// receive port and no datagram reaches it.
void test_find_passes_over_an_open_entry_that_was_never_bound(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    (void)open_binding(work_a, 4u, EMBED_FALSE);

    set_datagram(work_a, 4u, g_local, IDEMIP_UDP_PCB_PORT_ANY, g_remote, 32000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);
}

// A binding pinned to an interface takes only what arrived on it; one pinned to none takes either.
void test_find_honors_the_interface_a_binding_is_pinned_to(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_any, 68u, 0u, idemip_pin(0u));
    set_datagram(work_a, 4u, g_local, 68u, g_remote, 67u, 0u, 0u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    IDEMIP_UDP_PCB_IO(work_a)->find_args.netif = 1u;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a pin to interface 0 took interface 1");
    bind_ok(work_a, i, g_any, 68u, 0u, idemip_pin(2u));

    set_datagram(work_a, 4u, g_local, 68u, g_remote, 67u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    set_datagram(work_a, 4u, g_local, 68u, g_remote, 67u, 0u, 2u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(i, io->index);
}

// RFC 3828 sec 3.1: "A UDP-Lite packet with a Checksum Coverage value of 1 to 7 MUST be discarded by
// the receiver."
void test_find_discards_a_coverage_of_one_through_seven(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_TRUE);
    bind_ok(work_a, i, g_any, 5004u, 0u, 0u);
    io->find_args.lite = EMBED_TRUE;

    for (embed_u16 cov = 1u; cov < 8u; cov++)
    {
        set_datagram(work_a, 4u, g_local, 5004u, g_remote, 40000u, cov, 1u);
        UdpPcb.find(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a Checksum Coverage of 1 to 7 was delivered");
        TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);
    }

    // RFC 3828 sec 3.3: "It is RECOMMENDED that the default behavior of UDP-Lite be set to mimic UDP
    // by having the Checksum Coverage field match the length of the UDP-Lite packet and verify the
    // entire packet", and "Applications that wish to receive payloads that were only partially
    // covered by a checksum should inform the receiving system by an explicit system call." A binding
    // that made no such call takes no partial coverage, the header-only 8 included.
    set_datagram(work_a, 4u, g_local, 5004u, g_remote, 40000u, 8u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a binding that asked for nothing partial must mimic UDP");
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);

    // sec 3.1: "A Checksum Coverage of zero indicates that the entire UDP-Lite packet is covered by
    // the checksum", which is what the default does verify.
    set_datagram(work_a, 4u, g_local, 5004u, g_remote, 40000u, (embed_u16)IDEMIP_UDPLITE_COV_ALL, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(i, io->index);

    // The explicit call is what opens it: a minimum of 8 admits the header-only coverage.
    io->opt_args.index = i;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 1u;
    io->opt_args.tos = 0u;
    io->opt_args.mcast_pin = 0u;
    io->opt_args.flags = 0u;
    io->opt_args.cksum_len_tx = (embed_u16)IDEMIP_UDPLITE_COV_ALL;
    io->opt_args.cksum_len_rx = 8u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    set_datagram(work_a, 4u, g_local, 5004u, g_remote, 40000u, 8u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, io->status, "the explicit call lets partial coverage through");
    TEST_ASSERT_EQUAL_UINT16(i, io->index);
}

// RFC 3828 sec 3.3: an application may "block delivery of packets with coverage values less than a
// value provided by the application". A coverage of zero is the whole packet (sec 3.1), so it always
// meets the minimum.
void test_find_blocks_a_coverage_under_the_bindings_minimum(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_TRUE);
    bind_ok(work_a, i, g_any, 5006u, 0u, 0u);
    io->opt_args.index = i;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 1u;
    io->opt_args.tos = 0u;
    io->opt_args.mcast_pin = 0u;
    io->opt_args.flags = 0u;
    io->opt_args.cksum_len_tx = 0u;
    io->opt_args.cksum_len_rx = 16u;
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    io->find_args.lite = EMBED_TRUE;
    set_datagram(work_a, 4u, g_local, 5006u, g_remote, 40000u, 8u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    set_datagram(work_a, 4u, g_local, 5006u, g_remote, 40000u, 16u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);

    set_datagram(work_a, 4u, g_local, 5006u, g_remote, 40000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(i, io->index);
}

// RFC 3828 sec 7 gives UDP-Lite protocol 136, its own protocol beside RFC 768's 17, so a partially
// covered datagram is not an RFC 768 binding's.
void test_find_keeps_a_partial_coverage_off_a_binding_that_is_not_lite(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_any, 5008u, 0u, 0u);

    set_datagram(work_a, 4u, g_local, 5008u, g_remote, 40000u, 8u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    set_datagram(work_a, 4u, g_local, 5008u, g_remote, 40000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(i, io->index);
}

// An RFC 791 sec 3.1 address is four octets, so the twelve after it are no part of the compare and
// no part of what a bind stored.
void test_find_compares_four_octets_for_version_4(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local_tail, 7u, 0u, 0u);

    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT8_ARRAY(g_local, io->info.local_ip, IDEMIP_UDP_PCB_ADDR_BYTES);

    set_datagram(work_a, 4u, g_local, 7u, g_remote, 40000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(i, io->index);

    set_datagram(work_a, 4u, g_local2, 7u, g_remote, 40000u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// An RFC 4291 sec 2 address is sixteen octets. Two that differ in the last one are two addresses.
void test_find_compares_sixteen_octets_for_version_6(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 6u, EMBED_FALSE);
    bind_ok(work_a, i, g_v6_a, 546u, 0u, 0u);

    set_datagram(work_a, 6u, g_v6_a, 546u, g_v6_r, 547u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(i, io->index);

    set_datagram(work_a, 6u, g_v6_b, 546u, g_v6_r, 547u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// RFC 4007 sec 6 has "all internal uses of an address to be qualified by a zone index", so the same
// octets in two zones are two local endpoints.
void test_find_separates_two_zones_of_one_address(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 one = open_binding(work_a, 6u, EMBED_FALSE);
    embed_u16 two = open_binding(work_a, 6u, EMBED_FALSE);
    bind_ok(work_a, one, g_v6_a, 5353u, 1u, 0u);
    bind_ok(work_a, two, g_v6_a, 5353u, 2u, 0u);

    set_datagram(work_a, 6u, g_v6_a, 5353u, g_v6_r, 5353u, 0u, 1u);
    io->find_args.local_zone = 2u;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(two, io->index);

    io->find_args.local_zone = 1u;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(one, io->index);

    io->find_args.local_zone = 3u;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

// A version-6 datagram is no version-4 binding's.
void test_find_refuses_a_version_the_binding_does_not_carry(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_any, 5060u, 0u, 0u);

    set_datagram(work_a, 6u, g_v6_a, 5060u, g_v6_r, 5060u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);

    // A version that is neither is refused before the walk.
    set_datagram(work_a, 5u, g_local, 5060u, g_remote, 5060u, 0u, 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);
}

// The same call on the same bytes reports the same binding.
void test_find_repeats(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, i, g_local, 161u, 0u, 0u);

    set_datagram(work_a, 4u, g_local, 161u, g_remote, 40000u, 0u, 1u);
    UdpPcb.find(work_a);
    embed_u16 first = io->index;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_UINT16(first, io->index);
    TEST_ASSERT_EQUAL_UINT16(i, first);
}

// A table is a borrow, so a binding in one is no binding in the other, and a find interleaved on the
// second cannot change what the first reports.
void test_a_find_is_a_function_of_its_borrow_alone(void)
{
    UdpPcb.clear(work_a);
    UdpPcb.clear(work_b);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_local, 161u, 0u, 0u);
    embed_u16 b0 = open_binding(work_b, 4u, EMBED_FALSE);
    embed_u16 b1 = open_binding(work_b, 4u, EMBED_FALSE);
    bind_ok(work_b, b1, g_local, 161u, 0u, 0u);
    (void)b0;

    set_datagram(work_a, 4u, g_local, 161u, g_remote, 40000u, 0u, 1u);
    set_datagram(work_b, 4u, g_local, 161u, g_remote, 40000u, 0u, 1u);

    UdpPcb.find(work_a);
    embed_u16 first = IDEMIP_UDP_PCB_IO(work_a)->index;
    UdpPcb.find(work_b);
    UdpPcb.find(work_a);

    TEST_ASSERT_EQUAL_UINT16(a, first);
    TEST_ASSERT_EQUAL_UINT16(first, IDEMIP_UDP_PCB_IO(work_a)->index);
    TEST_ASSERT_EQUAL_UINT16(b1, IDEMIP_UDP_PCB_IO(work_b)->index);
    TEST_ASSERT_NOT_EQUAL_UINT16(IDEMIP_UDP_PCB_IO(work_a)->index, IDEMIP_UDP_PCB_IO(work_b)->index);
}

// A bind in one table leaves the other's ports free.
void test_two_tables_do_not_share_a_port(void)
{
    UdpPcb.clear(work_a);
    UdpPcb.clear(work_b);
    embed_u16 a = open_binding(work_a, 4u, EMBED_FALSE);
    embed_u16 b = open_binding(work_b, 4u, EMBED_FALSE);
    bind_ok(work_a, a, g_local, 161u, 0u, 0u);
    bind_ok(work_b, b, g_local, 161u, 0u, 0u);
}

// --- the five-tuple a connect claims -------------------------------------------

// RFC 768 names a datagram by its Source Port, destination address and Destination Port, and a
// connected binding claims one whole five-tuple. Two bindings differing in any part of it stand
// together; two claiming the same one do not. A connect on a binding that has not been bound has no
// local half to claim the tuple with, so nothing is claimed and nothing conflicts.
void test_a_connect_claims_the_whole_five_tuple_and_not_a_part_of_it(void)
{
    UdpPcb.clear(work_a);

    // Bound and connected: 192.0.2.1:5000 to 192.0.2.9:53.
    const embed_u16 first = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, first, g_local, 5000u, 0u, 0u);
    connect_ok(work_a, first, g_remote, 53u);

    // The same local port to another remote port stands beside it, and so does the same remote
    // socket from another local address.
    const embed_u16 second = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, second, g_local, 5000u, 0u, 0u);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = second;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 54u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a connect to another remote port was taken for the same five-tuple");

    const embed_u16 third = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, third, g_local2, 5000u, 0u, 0u);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = third;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a connect from another local address was taken for the same five-tuple");

    // The one that repeats all of it is refused.
    const embed_u16 fourth = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, fourth, g_local, 5000u, 0u, 0u);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = fourth;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "two bindings took the same five-tuple");

    // A binding nobody bound has no local port to claim the tuple with.
    const embed_u16 loose = open_binding(work_a, 4u, EMBED_FALSE);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = loose;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a connect on an unbound binding was refused");

    // And an index past the table is refused whatever it names.
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = (embed_u16)IDEMIP_UDP_PCBS;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a connect took an index past the table");
}

// A connect names the interface the binding sends and receives on where the caller gives one, and
// keeps the one the bind set where it does not. Two bindings that are otherwise the same tuple but
// pinned to interfaces that admit no common datagram are not the same binding.
void test_a_connect_pins_the_interface_the_caller_names(void)
{
    UdpPcb.clear(work_a);
    const embed_u16 first = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, first, g_local, 5000u, 0u, 1u);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = first;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 2u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    load_ok(work_a, first);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(2u, IDEMIP_UDP_PCB_IO(work_a)->info.pin,
                                    "the connect did not pin the interface it was given");

    // The same five-tuple on a third interface: no datagram reaches both, so both bindings stand.
    const embed_u16 second = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, second, g_local, 5000u, 0u, 3u);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = second;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "two bindings on interfaces that share no datagram collided");
    load_ok(work_a, second);
    TEST_ASSERT_EQUAL_UINT8_MESSAGE(3u, IDEMIP_UDP_PCB_IO(work_a)->info.pin,
                                    "a connect with no interface named dropped the one the bind set");
}

// RFC 4007 sec 6: an address is meaningful only inside its zone, so two bindings connected to the
// same address in different zones are connected to different endpoints - and a datagram from one
// zone does not answer the binding waiting on the other.
void test_a_zone_is_part_of_the_endpoint_a_connect_names(void)
{
    UdpPcb.clear(work_a);
    const embed_u16 first = open_binding(work_a, 6u, EMBED_FALSE);
    bind_ok(work_a, first, g_v6_a, 5000u, 1u, 0u);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = first;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_v6_r;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 1u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);

    // The same datagram out of another zone is not from the endpoint this binding connected to.
    set_datagram(.w = work_a, .version = 6u, .local_ip = g_v6_a, .local_port = 5000u, .remote_ip = g_v6_r,
                 .remote_port = 53u, .cksum_len = IDEMIP_UDPLITE_COV_ALL, .netif = 0u);
    IDEMIP_UDP_PCB_IO(work_a)->find_args.local_zone = 1u;
    IDEMIP_UDP_PCB_IO(work_a)->find_args.remote_zone = 2u;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a datagram from another zone answered a connected binding");

    // In its own zone it is the endpoint, and the binding takes it.
    IDEMIP_UDP_PCB_IO(work_a)->find_args.remote_zone = 1u;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16(first, IDEMIP_UDP_PCB_IO(work_a)->index);
}

// A datagram reaching more than one binding goes to the most specific: RFC 1122 sec 4.1.3.5 has the
// connected binding take it over the listening one, and a binding on the address it arrived for take
// it over one on the wildcard. The walk keeps the best it has seen rather than the last.
void test_the_most_specific_binding_takes_a_datagram_whatever_order_the_table_holds_them(void)
{
    UdpPcb.clear(work_a);

    // The specific one first, so a walk that kept the last match would hand the datagram to the
    // wildcard standing behind it.
    const embed_u16 specific = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, specific, g_local, 5000u, 0u, 0u);
    const embed_u16 wildcard = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, wildcard, g_any, 5000u, 0u, 0u);

    set_datagram(.w = work_a, .version = 4u, .local_ip = g_local, .local_port = 5000u, .remote_ip = g_remote,
                 .remote_port = 53u, .cksum_len = IDEMIP_UDPLITE_COV_ALL, .netif = 0u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(specific, IDEMIP_UDP_PCB_IO(work_a)->index,
                                     "the wildcard binding took a datagram the named one was waiting for");
}

// A lookup is over a datagram, and a datagram has a source as well as a destination: without one
// there is nothing for RFC 1122 sec 4.1.3.5's connected binding to be matched against.
void test_a_lookup_with_no_source_address_is_refused(void)
{
    UdpPcb.clear(work_a);
    const embed_u16 idx = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, idx, g_local, 5000u, 0u, 0u);

    set_datagram(.w = work_a, .version = 4u, .local_ip = g_local, .local_port = 5000u, .remote_ip = g_remote,
                 .remote_port = 53u, .cksum_len = IDEMIP_UDPLITE_COV_ALL, .netif = 0u);
    IDEMIP_UDP_PCB_IO(work_a)->find_args.remote_ip = EMBED_NULL;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a datagram with no source was demultiplexed");
}

// RFC 3828 sec 3.1: "A Checksum Coverage of zero indicates that the entire UDP-Lite packet is covered
// by the checksum", which is what an RFC 768 datagram reports too. A binding that is not UDP-Lite has
// no partial coverage to set at either end of it, and sec 3.3's minimum is a UDP-Lite option.
void test_a_binding_that_is_not_udp_lite_takes_no_partial_coverage_at_either_end(void)
{
    UdpPcb.clear(work_a);
    const embed_u16 idx = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, idx, g_local, 5000u, 0u, 0u);

    for (unsigned k = 0; k < 2u; k++)
    {
        IDEMIP_UDP_PCB_IO(work_a)->opt_args.index = idx;
        IDEMIP_UDP_PCB_IO(work_a)->opt_args.tos = 0u;
        IDEMIP_UDP_PCB_IO(work_a)->opt_args.ttl = 64u;
        IDEMIP_UDP_PCB_IO(work_a)->opt_args.mcast_ttl = 1u;
        IDEMIP_UDP_PCB_IO(work_a)->opt_args.cksum_len_tx =
            (k == 0u) ? (embed_u16)IDEMIP_UDPLITE_COV_MIN : (embed_u16)IDEMIP_UDPLITE_COV_ALL;
        IDEMIP_UDP_PCB_IO(work_a)->opt_args.cksum_len_rx =
            (k == 0u) ? (embed_u16)IDEMIP_UDPLITE_COV_ALL : (embed_u16)IDEMIP_UDPLITE_COV_MIN;
        UdpPcb.set_opts(work_a);
        TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status,
                                      "a partial coverage was set on a binding that is not UDP-Lite");
    }
}

// A bind names a local endpoint, and a binding that is already connected keeps the remote half it
// connected to. So a rebind is refused only where the five-tuple it would land on is one another
// binding already holds: the same local endpoint with a different remote is not that, and the same
// remote on a different local address was not that either until the rebind moved it.
void test_a_rebind_of_a_connected_binding_is_refused_only_where_the_whole_tuple_would_repeat(void)
{
    UdpPcb.clear(work_a);
    const embed_u16 first = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, first, g_local, 5000u, 0u, 0u);
    connect_ok(work_a, first, g_remote, 53u);

    // A second binding on the same local endpoint, to another remote port.
    const embed_u16 second = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, second, g_local, 5000u, 0u, 0u);
    connect_ok(work_a, second, g_remote, 54u);

    // A third on that endpoint too, to another remote address altogether.
    const embed_u16 other = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, other, g_local, 5000u, 0u, 0u);
    connect_ok(work_a, other, g_remote2, 53u);

    // Rebinding the first to where it already stands: of the two bindings sharing its local
    // endpoint, one differs in the remote port and the other in the remote address, so the tuple is
    // still its own.
    bind_ok(work_a, first, g_local, 5000u, 0u, 0u);

    // A third on another local address, to the remote socket the first holds.
    const embed_u16 third = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, third, g_local2, 5000u, 0u, 0u);
    connect_ok(work_a, third, g_remote, 53u);

    // Moving it onto the first's local address would make the two the same five-tuple.
    bind_rand(work_a, third, g_local, 5000u, 0u, 0u, 0u);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_a)->status,
                                  "a rebind landed a second binding on a five-tuple already held");
}

// The scan a connect makes is over the bindings that could be the same tuple, and it passes over the
// ones that cannot: a binding of the other IP version is not on the same address at all, and one
// that is not connected has no remote half to be the same as. RFC 4007 sec 6 keeps a pinned
// interface part of the endpoint, so two bindings pinned to one interface share what two pinned to
// different interfaces do not.
void test_the_connect_scan_passes_over_what_cannot_be_the_same_tuple(void)
{
    UdpPcb.clear(work_a);

    // The other version, on the same port and the same numbers as far as they go.
    const embed_u16 sixer = open_binding(work_a, 6u, EMBED_FALSE);
    bind_ok(work_a, sixer, g_v6_a, 5000u, 0u, 0u);
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.index = sixer;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.ip = g_v6_r;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_a)->connect_args.pin = 0u;
    UdpPcb.connect(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);

    // A binding on the same local port that nobody connected. Its address is another of this
    // host's: two unconnected bindings on one endpoint rank the same in a find, so the table does
    // not carry both, and it is the port the scan below walks past it on.
    const embed_u16 listening = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, listening, g_local2, 5000u, 0u, 0u);

    // The connect that walks past both of them.
    const embed_u16 talker = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, talker, g_local, 5000u, 0u, 0u);
    connect_ok(work_a, talker, g_remote, 53u);

    // Two bindings pinned to one interface do share the endpoint, so the second is refused.
    UdpPcb.clear(work_b);
    const embed_u16 pinned = open_binding(work_b, 4u, EMBED_FALSE);
    bind_ok(work_b, pinned, g_local, 5000u, 0u, 2u);
    connect_ok(work_b, pinned, g_remote, 53u);
    const embed_u16 same_pin = open_binding(work_b, 4u, EMBED_FALSE);
    bind_ok(work_b, same_pin, g_local, 5000u, 0u, 2u);
    IDEMIP_UDP_PCB_IO(work_b)->connect_args.index = same_pin;
    IDEMIP_UDP_PCB_IO(work_b)->connect_args.ip = g_remote;
    IDEMIP_UDP_PCB_IO(work_b)->connect_args.port = 53u;
    IDEMIP_UDP_PCB_IO(work_b)->connect_args.zone = 0u;
    IDEMIP_UDP_PCB_IO(work_b)->connect_args.pin = 2u;
    UdpPcb.connect(work_b);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, IDEMIP_UDP_PCB_IO(work_b)->status,
                                  "two bindings on one interface took the same five-tuple");
}

// One set_opts that changes only the two RFC 6936 sec 4 modes, every other option at a legal value.
static IdemIpStatus set_zero_modes(embed_u8 *w, embed_u16 index, embed_bool zero_tx, embed_bool zero_rx)
{
    UdpPcbIo *io = IDEMIP_UDP_PCB_IO(w);
    io->opt_args.index = index;
    io->opt_args.cksum_len_tx = 0u;
    io->opt_args.cksum_len_rx = 0u;
    io->opt_args.tos = 0u;
    io->opt_args.ttl = 64u;
    io->opt_args.mcast_ttl = 1u;
    io->opt_args.mcast_pin = 0u;
    io->opt_args.flags = 0u;
    io->opt_args.zero_cksum_tx = zero_tx;
    io->opt_args.zero_cksum_rx = zero_rx;
    UdpPcb.set_opts(w);
    return io->status;
}

// RFC 6936 sec 4 item 2: "IPv6 nodes SHOULD, by default, NOT allow the zero UDP checksum method for
// transmission." Item 5 makes discard the default for reception. A binding opens with both modes off.
void test_a_binding_opens_with_both_zero_checksum_modes_off(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    const embed_u16 i = open_binding(work_a, 6u, EMBED_FALSE);
    load_ok(work_a, i);
    TEST_ASSERT_FALSE(io->info.checksum.zero_tx);
    TEST_ASSERT_FALSE(io->info.checksum.zero_rx);
}

// Items 3 and 6: the application names the ports that send and receive a zero Checksum. A second
// set_opts with both off restores the default.
void test_set_opts_enables_both_zero_checksum_modes_on_an_ipv6_binding(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    const embed_u16 i = open_binding(work_a, 6u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? IDEMIP_OK : IDEMIP_ERR,
                          set_zero_modes(work_a, i, EMBED_TRUE, EMBED_TRUE));
    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? 1u : 0u, io->info.checksum.zero_tx);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? 1u : 0u, io->info.checksum.zero_rx);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_zero_modes(work_a, i, EMBED_FALSE, EMBED_FALSE));
    load_ok(work_a, i);
    TEST_ASSERT_FALSE(io->info.checksum.zero_tx);
    TEST_ASSERT_FALSE(io->info.checksum.zero_rx);
}

// RFC 1122 sec 4.1.3.4: "An application MAY optionally be able to control whether a UDP checksum
// will be generated". RFC 768 over IPv4 accepts a zero Checksum on every port, so a reception mode
// there is refused and leaves the binding as it was.
void test_set_opts_takes_only_the_transmission_mode_on_an_ipv4_binding(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    const embed_u16 i = open_binding(work_a, 4u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? IDEMIP_OK : IDEMIP_ERR,
                          set_zero_modes(work_a, i, EMBED_TRUE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_zero_modes(work_a, i, EMBED_FALSE, EMBED_TRUE));
    load_ok(work_a, i);
    TEST_ASSERT_EQUAL_UINT8(IDEMIP_ENABLE_UDP_ZERO_CKSUM ? 1u : 0u, io->info.checksum.zero_tx);
    TEST_ASSERT_FALSE(io->info.checksum.zero_rx);
}

// RFC 3828 sec 3.1: "the transmitted checksum MUST NOT be all zeroes", so a UDP-Lite binding takes
// neither mode, over either version.
void test_set_opts_refuses_a_zero_checksum_mode_on_a_udp_lite_binding(void)
{
    UdpPcb.clear(work_a);
    const UdpPcbIo *io = IDEMIP_UDP_PCB_IO(work_a);
    const embed_u16 i = open_binding(work_a, 6u, EMBED_TRUE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_zero_modes(work_a, i, EMBED_TRUE, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_zero_modes(work_a, i, EMBED_FALSE, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_zero_modes(work_a, i, EMBED_FALSE, EMBED_FALSE));
    load_ok(work_a, i);
    TEST_ASSERT_FALSE(io->info.checksum.zero_tx);
    TEST_ASSERT_FALSE(io->info.checksum.zero_rx);
}

#if IDEMIP_ENABLE_UDP_OPTIONS
static IdemIpStatus set_options(embed_u16 index, embed_u8 *reass, embed_u8 need, embed_u8 need_frag, embed_bool refuse)
{
    IDEMIP_UDP_PCB_IO(work_a)->option_args =
        (UdpPcbOptionArgs){.reass = reass, .index = index, .need = need, .need_frag = need_frag, .refuse = refuse};
    UdpPcb.set_options(work_a);
    return IDEMIP_UDP_PCB_IO(work_a)->status;
}

static const UdpPcbInfo *loaded(embed_u16 index)
{
    IDEMIP_UDP_PCB_IO(work_a)->pcb_args.index = index;
    UdpPcb.load(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    return &IDEMIP_UDP_PCB_IO(work_a)->info;
}

static embed_u16 opened(embed_bool lite)
{
    IDEMIP_UDP_PCB_IO(work_a)->open_args = (UdpPcbOpenArgs){.ip_version = 4u, .lite = lite};
    UdpPcb.open(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
    return IDEMIP_UDP_PCB_IO(work_a)->index;
}

// RFC 9868 sec 15: "The default value for the setting to drop all packets containing UDP Options MUST be to process
// packets containing UDP Options normally"
//
// RFC 9868 sec 11.4: "UDP reassembly space limits SHOULD NOT be computed as a shared resource across multiple sockets,
// to avoid cross-socket pair DoS attacks."
// RFC 9868 sec 15: "The default value for the setting to drop all packets containing UDP Options MUST be to process
// packets containing UDP Options normally (i.e., not to discard them)."
void test_a_binding_keeps_what_it_does_with_options(void)
{
    embed_u8 reass[1] = {0u};
    UdpPcb.clear(work_a);
    const embed_u16 index = opened(EMBED_FALSE);
    const UdpPcbInfo *info = loaded(index);
    TEST_ASSERT_FALSE(info->refuse);
    TEST_ASSERT_EQUAL_HEX8(0u, info->need);
    TEST_ASSERT_EQUAL_HEX8(0u, info->need_frag);
    TEST_ASSERT_NULL(info->reass);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(index, reass, IDEMIP_UDP_HAS_APC, IDEMIP_UDP_HAS_MDS, EMBED_FALSE));
    info = loaded(index);
    TEST_ASSERT_FALSE(info->refuse);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_UDP_HAS_APC, info->need);
    TEST_ASSERT_EQUAL_HEX8(IDEMIP_UDP_HAS_MDS, info->need_frag);
    TEST_ASSERT_EQUAL_PTR(reass, info->reass);

    // A refusal has no other operand with it, and a FRAG option is not one to need. Neither changes the binding.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_options(index, EMBED_NULL, IDEMIP_UDP_HAS_APC, 0u, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_options(index, EMBED_NULL, 0u, IDEMIP_UDP_HAS_APC, EMBED_TRUE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_options(index, EMBED_NULL, IDEMIP_UDP_HAS_FRAG, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_options(index, EMBED_NULL, 0u, IDEMIP_UDP_HAS_FRAG, EMBED_FALSE));
    TEST_ASSERT_EQUAL_PTR(reass, loaded(index)->reass);

    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, set_options(index, EMBED_NULL, 0u, 0u, EMBED_TRUE));
    info = loaded(index);
    TEST_ASSERT_TRUE(info->refuse);
    TEST_ASSERT_EQUAL_HEX8(0u, info->need);
    TEST_ASSERT_NULL(info->reass);

    // UDP-Lite has no options, and neither has an entry that is not open or not there.
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_options(opened(EMBED_TRUE), EMBED_NULL, 0u, 0u, EMBED_FALSE));
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_options((embed_u16)IDEMIP_UDP_PCBS, EMBED_NULL, 0u, 0u, EMBED_FALSE));
    IDEMIP_UDP_PCB_IO(work_a)->pcb_args.index = index;
    UdpPcb.close(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, set_options(index, EMBED_NULL, 0u, 0u, EMBED_FALSE));
}
#endif

// RFC 3828 sec 5: "Since UDP-Lite has been assigned its own IP protocol identifier, there is no need to consider this
// possibility of delivery of a UDP-Lite packet to an unsuspecting UDP port."
void test_udp_and_udp_lite_have_ports_of_their_own(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *const io = IDEMIP_UDP_PCB_IO(work_a);
    io->find_args = (UdpPcbFindArgs){
        .local_ip = g_local, .remote_ip = g_remote, .local_port = 4001u, .remote_port = 9u, .ip_version = 4u};
    const embed_u16 lite = open_binding(work_a, 4u, EMBED_TRUE);
    bind_ok(work_a, lite, g_local, 4001u, 0u, 0u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, io->status, "a UDP datagram went to a UDP-Lite binding");
    const embed_u16 udp = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, udp, g_local, 4001u, 0u, 0u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(udp, io->index);
    io->find_args.lite = EMBED_TRUE;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(lite, io->index);

    // Each of the two can connect to one peer.
    const embed_u16 both[2] = {lite, udp};
    for (embed_word i = 0u; i < 2u; i++)
    {
        io->connect_args = (UdpPcbAddrArgs){.ip = g_remote, .index = both[i], .port = 9u};
        UdpPcb.connect(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    }
    io->pcb_args.index = udp;
    UdpPcb.close(work_a);
    io->find_args.lite = EMBED_FALSE;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}

static void share(embed_u16 index, embed_u8 flags)
{
    IDEMIP_UDP_PCB_IO(work_a)->opt_args = (UdpPcbOptArgs){.index = index, .flags = flags, .ttl = 1u, .mcast_ttl = 1u};
    UdpPcb.set_opts(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, IDEMIP_UDP_PCB_IO(work_a)->status);
}

static IdemIpStatus bind_again(embed_u16 index)
{
    IDEMIP_UDP_PCB_IO(work_a)->bind_args = (UdpPcbAddrArgs){.ip = g_local, .index = index, .port = 4001u};
    UdpPcb.bind(work_a);
    return IDEMIP_UDP_PCB_IO(work_a)->status;
}

// RFC 4607 sec 4.2 has "all sockets that have indicated (via Subscribe) a desire", so two of them can have one port.
// Both must say so, and a datagram to a host goes to the lower one of them.
void test_two_bindings_share_a_port_where_both_say_so(void)
{
    UdpPcb.clear(work_a);
    UdpPcbIo *const io = IDEMIP_UDP_PCB_IO(work_a);
    const embed_u16 first = open_binding(work_a, 4u, EMBED_FALSE);
    const embed_u16 second = open_binding(work_a, 4u, EMBED_FALSE);
    const embed_u16 third = open_binding(work_a, 4u, EMBED_FALSE);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind_again(first));
    share(second, IDEMIP_UDP_PCB_FLAG_SHARED);
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind_again(second), "the first one does not share");
    // The other bits of the flags are the caller's.
    share(first, (embed_u8)~IDEMIP_UDP_PCB_FLAG_SHARED);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, bind_again(second));
    share(first, IDEMIP_UDP_PCB_FLAG_SHARED);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, bind_again(second));
    TEST_ASSERT_EQUAL_INT_MESSAGE(IDEMIP_ERR, bind_again(third), "the third one does not share");
    io->find_args = (UdpPcbFindArgs){
        .local_ip = g_local, .remote_ip = g_remote, .local_port = 4001u, .remote_port = 9u, .ip_version = 4u};
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_UINT16(first, io->index);

    // Both can take the datagrams of one sender.
    for (embed_u8 sharing = 0u; sharing < 2u; sharing++)
    {
        share(second, sharing ? IDEMIP_UDP_PCB_FLAG_SHARED : 0u);
        io->connect_args = (UdpPcbAddrArgs){.ip = g_remote, .index = first, .port = 9u};
        UdpPcb.connect(work_a);
        TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
        io->connect_args.index = second;
        UdpPcb.connect(work_a);
        TEST_ASSERT_EQUAL_INT(sharing ? IDEMIP_OK : IDEMIP_ERR, io->status);
    }
}

// With each, a find goes over the bindings that admit a datagram in the order of the table, and it ranks none.
void test_a_find_gives_each_binding_in_turn(void)
{
    static const embed_u8 any[16] = {0u};
    UdpPcb.clear(work_a);
    UdpPcbIo *const io = IDEMIP_UDP_PCB_IO(work_a);
    const embed_u16 wild = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, wild, any, 4001u, 0u, 0u);
    const embed_u16 other = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, other, g_local, 4002u, 0u, 0u);
    const embed_u16 exact = open_binding(work_a, 4u, EMBED_FALSE);
    bind_ok(work_a, exact, g_local, 4001u, 0u, 0u);
    io->find_args = (UdpPcbFindArgs){
        .local_ip = g_local, .remote_ip = g_remote, .local_port = 4001u, .remote_port = 9u, .ip_version = 4u};
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_UINT16_MESSAGE(exact, io->index, "a find with no each gives the best one");
    io->find_args.each = EMBED_TRUE;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_UINT16(wild, io->index);
    io->find_args.from = (embed_u16)(wild + 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_OK, io->status);
    TEST_ASSERT_EQUAL_UINT16(exact, io->index);
    io->find_args.from = (embed_u16)(exact + 1u);
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
    TEST_ASSERT_EQUAL_UINT16(IDEMIP_UDP_PCB_NONE, io->index);
    io->find_args.from = 0xFFFFu;
    UdpPcb.find(work_a);
    TEST_ASSERT_EQUAL_INT(IDEMIP_ERR, io->status);
}
